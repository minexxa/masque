//! H3 连接池：多个 SOCKS5 请求（TCP CONNECT 与 UDP CONNECT-UDP）复用
//! QUIC/H3 连接，支持多连接与按需重连。
//!
//! - 池持有最多 N 个 Session（master SendRequest + driver 任务 + alive 标志 + dispatcher）
//! - acquire() 时：先剪除死连接；未达上限则懒建新连接；已满则轮询分配
//! - driver 任务跑 wait_idle()；连接关闭时把 alive 置 false，下次 acquire 剪除
//! - 开流失败时调用 invalidate() 主动标记失效，下次 acquire 重建
//! - datagram 由 quinn connection clone 直接发送（绕开 h3-datagram 0.0.2 的编码 bug）

use crate::{cert, client::ClientConfig, dispatch::DatagramDispatcher};
use anyhow::{Context, Result};
use bytes::Bytes;
use h3::client::Connection as H3ClientConn;
use h3_datagram::datagram_handler::HandleDatagramsExt;
use h3_quinn::Connection as H3QuinnConnection;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

pub type Conn = H3ClientConn<H3QuinnConnection, Bytes>;
pub type OpenStreams = <H3QuinnConnection as h3::quic::Connection<Bytes>>::OpenStreams;
pub type Sender = h3::client::SendRequest<OpenStreams, Bytes>;
/// 客户端 CONNECT 请求流（保留引用以维持 H3 流存活）
pub type ClientRequestStream =
    h3::client::RequestStream<<OpenStreams as h3::quic::OpenStreams<Bytes>>::BidiStream, Bytes>;

const KEEP_ALIVE: Duration = Duration::from_secs(5);
const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

struct Session {
    master: Sender,
    alive: Arc<AtomicBool>,
    driver: JoinHandle<()>,
    generation: u64,
    dispatcher: DatagramDispatcher,
    quinn_conn: quinn::Connection,
}

struct PoolInner {
    sessions: Vec<Session>,
    /// 轮询游标
    next_rr: usize,
    /// 全局代次计数（含已剪除的连接）
    generation: u64,
    /// 累计建立连接次数（统计用）
    connections: u64,
}

pub struct H3Pool {
    config: ClientConfig,
    max_connections: usize,
    inner: Mutex<PoolInner>,
}

pub struct Acquired {
    pub sender: Sender,
    pub generation: u64,
    pub dispatcher: DatagramDispatcher,
    quinn_conn: quinn::Connection,
}

impl Acquired {
    /// 直接经 QUIC DATAGRAM 发送，自行正确编码 quarter stream id。
    /// 绕开 h3-datagram 0.0.2 的 encode bug（quarter id 恒为 0）。
    pub fn send_datagram(&self, sid: h3::quic::StreamId, udp_payload: &[u8]) -> Result<()> {
        let data = crate::udp::encode_http_datagram(sid, udp_payload);
        self.quinn_conn
            .send_datagram(data)
            .context("QUIC send_datagram 失败")
    }

    /// 底层 QUIC 连接（CONNECT-UDP 流需在所属连接上发 datagram）
    pub fn conn(&self) -> &quinn::Connection {
        &self.quinn_conn
    }

    /// datagram 分发器（注册流路由用）
    pub fn dispatcher(&self) -> &DatagramDispatcher {
        &self.dispatcher
    }

    /// 本条连接的代次（invalidate 用）
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl H3Pool {
    pub fn new(config: ClientConfig) -> Self {
        let max = config.pool_connections.max(1);
        Self {
            config,
            max_connections: max,
            inner: Mutex::new(PoolInner {
                sessions: Vec::new(),
                next_rr: 0,
                generation: 0,
                connections: 0,
            }),
        }
    }

    /// Bearer token（供请求构造使用）
    pub fn token(&self) -> Option<&str> {
        self.config.token.as_deref()
    }

    /// SOCKS5 入站认证凭据（供 SOCKS5 握手校验使用）
    pub fn socks_auth(&self) -> Option<(&str, &str)> {
        self.config
            .socks_auth
            .as_ref()
            .map(|(u, p)| (u.as_str(), p.as_str()))
    }

    /// 分流引擎（未配置规则集时为 None，全部走 masque）
    pub fn router(&self) -> Option<&Arc<crate::router::Router>> {
        self.config.router.as_ref()
    }

    /// 是否启用流量嗅探
    pub fn sniff(&self) -> bool {
        self.config.sniff
    }

    /// 当前活跃连接数
    pub async fn connection_count(&self) -> u64 {
        self.inner.lock().await.sessions.len() as u64
    }

    /// 累计建立过的连接数
    pub async fn total_created(&self) -> u64 {
        self.inner.lock().await.connections
    }

    /// 获取一个可用的 SendRequest（轮询复用 / 懒建新连接 / 全死重建）
    pub async fn acquire(&self) -> Result<Acquired> {
        let mut inner = self.inner.lock().await;

        // 1. 剪除已死的连接（同时终止其 driver 任务）
        let before = inner.sessions.len();
        inner.sessions.retain(|s| {
            let alive = s.alive.load(Ordering::Acquire);
            if !alive {
                s.driver.abort();
            }
            alive
        });
        if inner.sessions.len() != before {
            log::info!(
                "[连接池] 剪除 {} 条死连接，剩 {} 条活跃",
                before - inner.sessions.len(),
                inner.sessions.len()
            );
            // 游标收缩，避免越界（取模后仍然安全，但归零更直观）
            inner.next_rr = 0;
        }

        // 2. 未达上限：懒建一条新连接（渐进扩容）
        if inner.sessions.len() < self.max_connections {
            let (master, driver, alive, dispatcher, quinn_conn) = self.new_connection().await?;
            inner.generation += 1;
            inner.connections += 1;
            log::info!(
                "[连接池] 新建连接 generation#{}（{}/{}，累计 {} 次）",
                inner.generation,
                inner.sessions.len() + 1,
                self.max_connections,
                inner.connections
            );
            let generation = inner.generation;
            let acquired = Acquired {
                sender: master.clone(),
                generation,
                dispatcher: dispatcher.clone(),
                quinn_conn: quinn_conn.clone(),
            };
            inner.sessions.push(Session {
                master,
                alive,
                driver,
                generation,
                dispatcher,
                quinn_conn,
            });
            return Ok(acquired);
        }

        // 3. 已达上限：轮询分配
        let idx = inner.next_rr % inner.sessions.len();
        inner.next_rr = inner.next_rr.wrapping_add(1);
        let s = &inner.sessions[idx];
        Ok(Acquired {
            sender: s.master.clone(),
            generation: s.generation,
            dispatcher: s.dispatcher.clone(),
            quinn_conn: s.quinn_conn.clone(),
        })
    }

    /// 标记指定代次连接失效（开流失败时调用）
    pub async fn invalidate(&self, generation: u64) {
        let inner = self.inner.lock().await;
        if let Some(s) = inner.sessions.iter().find(|s| s.generation == generation) {
            s.alive.store(false, Ordering::Release);
            log::info!("[连接池] 主动标记 generation#{} 失效", generation);
        }
    }

    async fn new_connection(
        &self,
    ) -> Result<(Sender, JoinHandle<()>, Arc<AtomicBool>, DatagramDispatcher, quinn::Connection)> {
        let (quinn_conn, h3_conn, send_request) = self.establish().await?;

        // 连接级 datagram reader → 分发器
        let reader = h3_conn.get_datagram_reader();
        let dispatcher = DatagramDispatcher::new(reader);

        let alive = Arc::new(AtomicBool::new(true));
        let alive_flag = alive.clone();
        let driver = tokio::spawn(async move {
            let mut c = h3_conn;
            let err = c.wait_idle().await;
            alive_flag.store(false, Ordering::Release);
            log::info!("[连接池] driver 结束，连接失效: {err}");
        });

        Ok((send_request, driver, alive, dispatcher, quinn_conn))
    }

    /// 建立一条 QUIC + H3 连接，返回 (quinn连接, h3连接, sender)
    ///
    /// TLS 模式：配置了 --ca 则真实验证；否则跳过校验（本地测试）
    pub async fn establish(&self) -> Result<(quinn::Connection, Conn, Sender)> {
        let tls = match &self.config.ca {
            Some(ca_path) => {
                let roots = cert::load_ca_roots(ca_path)?;
                log::info!("[TLS] 使用 CA {} 做真实验证", ca_path.display());
                cert::client_config_with_ca(roots)?
            }
            None => {
                log::warn!("[TLS] 未提供 --ca，跳过服务端证书校验（仅限测试）");
                cert::insecure_client_config()?
            }
        };
        let mut quic_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
        ));
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_idle_timeout(Some(MAX_IDLE_TIMEOUT.try_into()?))
            .keep_alive_interval(Some(KEEP_ALIVE));
        quic_config.transport_config(Arc::new(transport));

        let endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)
            .context("创建 QUIC 客户端 endpoint 失败")?;
        let conn = endpoint
            .connect_with(quic_config, self.config.server, &self.config.server_name)
            .context("QUIC connect 失败")?
            .await
            .context("QUIC 握手失败")?;

        let quinn_conn = conn.clone();
        let h3_quinn = H3QuinnConnection::new(conn);
        let (h3_conn, send_request) = h3::client::builder()
            .enable_extended_connect(true)
            .enable_datagram(true)
            .build(h3_quinn)
            .await
            .context("构建 H3 客户端失败")?;
        Ok((quinn_conn, h3_conn, send_request))
    }
}
