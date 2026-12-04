//! 客户端：SOCKS5 入站 (CONNECT + UDP ASSOCIATE) -> H3 连接池 -> 服务端
//!
//! - TCP：CONNECT-TCP (draft-ietf-masque-connect-tcp)，经 TunnelStream 桥接
//! - UDP：多目标复用 —— 一个 SOCKS5 UDP ASSOCIATE 会话按目标动态建立
//!   CONNECT-UDP 流（RFC 9298），每目标一条流，互不干扰

use crate::{pool::H3Pool, socks5, tunnel, udp, Target};
use anyhow::{Context, Result};
use bytes::Bytes;
use h3::quic::StreamId;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::dispatch::DatagramDispatcher;
use crate::pool::ClientRequestStream;

#[derive(Clone)]
pub struct ClientConfig {
    /// SOCKS5 监听地址
    pub listen: SocketAddr,
    /// MASQUE 服务端地址
    pub server: SocketAddr,
    /// 服务端域名（SNI）
    pub server_name: String,
    /// Bearer token（服务端启用认证时必填）
    pub token: Option<String>,
    /// CA 证书文件；None 时跳过服务端证书校验
    pub ca: Option<PathBuf>,
    /// 连接池最大连接数
    pub pool_connections: usize,
    /// SOCKS5 入站用户名密码认证；None 时匿名（仅对 client 子命令生效）
    pub socks_auth: Option<(String, String)>,
}

/// 单个 UDP 目标流：持有 H3 流维持存活 + 发 datagram 所在的连接
struct UdpFlow {
    stream: ClientRequestStream,
    stream_id: StreamId,
    dispatcher: DatagramDispatcher,
    quinn_conn: quinn::Connection,
}

/// 单个 ASSOCIATE 会话允许的最大并行 UDP 目标数
const MAX_UDP_FLOWS: usize = 64;

/// 运行客户端
pub async fn run(config: ClientConfig) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .context("绑定 SOCKS5 端口失败")?;
    log::info!("[SOCKS5 客户端] 监听 {}", config.listen);
    log::info!("[客户端] 上游 MASQUE 服务端 {}", config.server);
    log::info!(
        "[客户端] 模式：CONNECT-TCP(draft) + CONNECT-UDP 多目标，连接池上限 {}",
        config.pool_connections
    );

    // 全局连接池：所有请求共享若干条 H3 连接
    let pool = Arc::new(H3Pool::new(config.clone()));

    loop {
        let (socket, peer) = listener.accept().await.context("accept 失败")?;
        log::info!("[客户端] SOCKS5 接入 {peer}");
        let pool = pool.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_socks(socket, &pool).await {
                log::warn!("[客户端] 请求处理出错: {e:#}");
            }
        });
    }

    #[allow(unreachable_code)]
    Ok(())
}

/// 处理单个 SOCKS5 连接：按命令分派
async fn handle_socks(mut socket: TcpStream, pool: &Arc<H3Pool>) -> Result<()> {
    let auth = pool
        .socks_auth()
        .map(|(u, p)| (u.to_string(), p.to_string()));
    let (cmd, target) =
        socks5::handshake_and_command(&mut socket, auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str())))
            .await?;
    let peer_ip = socket.peer_addr()?.ip();
    match cmd {
        socks5::Command::Connect => handle_tcp_connect(socket, target, pool).await,
        socks5::Command::UdpAssociate => handle_udp_associate(socket, pool, peer_ip).await,
    }
}

/// CONNECT-TCP (draft)：SOCKS5 TCP -> 隧道（复用连接池，失败自动重连）
async fn handle_tcp_connect(
    mut socket: TcpStream,
    target: crate::Target,
    pool: &Arc<H3Pool>,
) -> Result<()> {
    socks5::send_connect_reply(&mut socket).await?;
    log::info!("[客户端] SOCKS5 CONNECT-TCP -> {}", target.display());
    proxy_tcp(socket, target, pool, None, None, None).await
}

/// 建流超时：超过该时间未拿到隧道即视为连接死亡，失效重建
const OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// 通用 TCP 隧道代理：HTTP CONNECT 与 SOCKS5 CONNECT 共用
///
/// - `reply`: 建流成功后写给本地客户端的确认（HTTP 200；SOCKS5 已在外部回复）
/// - `initial`: 建流成功后立即写入隧道的数据（HTTP absolute-form 的改写请求）
/// - `error_reply`: 尚未向客户端写过任何确认时，彻底失败后写的错误响应（HTTP 502）
pub(crate) async fn proxy_tcp(
    mut socket: TcpStream,
    target: crate::Target,
    pool: &Arc<H3Pool>,
    reply: Option<&'static [u8]>,
    initial: Option<Bytes>,
    error_reply: Option<&'static [u8]>,
) -> Result<()> {
    // 最多重试 3 次：开流失败时标记连接失效并重建
    let mut last_err = None;
    let mut committed = false;
    for attempt in 0..3 {
        let acquired = pool.acquire().await?;
        let result = async {
            let mut sender = acquired.sender.clone();
            let mut tunnel_stream = tokio::time::timeout(
                OPEN_TIMEOUT,
                tunnel::open_connect_tcp(&mut sender, &target, pool.token()),
            )
            .await
            .map_err(|_| anyhow::anyhow!("建流超时 {OPEN_TIMEOUT:?}（连接可能已死）"))??;
            if let Some(reply) = reply {
                socket.write_all(reply).await?;
            }
            if let Some(initial) = &initial {
                tunnel::TunnelStream::send(&mut tunnel_stream, initial.clone()).await?;
            }
            committed = true;
            tunnel::bridge(&mut socket, &mut tunnel_stream).await
        }
        .await;

        match result {
            Ok(()) => return Ok(()),
            Err(e) => {
                log::warn!("[客户端] CONNECT-TCP 第 {} 次失败: {e:#}", attempt + 1);
                // 开流/传输失败：让池失效该代次连接，下次重建
                pool.invalidate(acquired.generation).await;
                last_err = Some(e);
                // 已向客户端写过确认，不能再重试（会重复 200 / 重复请求）
                if committed {
                    break;
                }
            }
        }
    }
    if !committed {
        if let Some(reply) = error_reply {
            let _ = socket.write_all(reply).await;
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("CONNECT-TCP 失败")))
}

/// SOCKS5 UDP ASSOCIATE -> 多目标 CONNECT-UDP 中继
///
/// 为每个目标动态建立 CONNECT-UDP 流，首个包触发建流；
/// 之后同目标的包走已有流，不同目标的包互不影响。
async fn handle_udp_associate(mut tcp: TcpStream, pool: &Arc<H3Pool>, client_ip: std::net::IpAddr) -> Result<()> {
    // 1. 绑定本地 UDP 中继 socket，回复客户端中继地址
    let relay = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .context("绑定 UDP 中继失败")?,
    );
    let relay_addr = relay.local_addr()?;
    socks5::send_success_reply(&mut tcp, relay_addr).await?;
    log::info!("[客户端] UDP ASSOCIATE 中继 {relay_addr}（多目标模式）");

    // 2. 目标流表：target -> flow；最近 UDP 包来源（回包目的地）
    let flows: Arc<tokio::sync::Mutex<HashMap<Target, UdpFlow>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let last_addr: Arc<StdMutex<SocketAddr>> = Arc::new(StdMutex::new("127.0.0.1:0".parse()?));

    // 3. 主循环：出向按目标建流/发送；TCP 控制通道关闭则结束
    let mut buf = vec![0u8; 65535];
    let mut probe = [0u8; 1];
    let result = loop {
        tokio::select! {
            r = tcp.read(&mut probe) => {
                match r {
                    Ok(0) | Err(_) => { log::info!("[客户端] UDP 控制连接关闭"); break Ok(()); }
                    _ => {}
                }
            }
            r = relay.recv_from(&mut buf) => {
                let (n, from) = r?;
                // 来源校验：只接受与 ASSOCIATE 控制连接同源 IP 的包（防滥用）
                if from.ip() != client_ip {
                    log::warn!(
                        "[客户端] UDP 包来源 {from} 与 ASSOCIATE 会话 {client_ip} 不符，丢弃 {} 字节",
                        n
                    );
                    continue;
                }
                *last_addr.lock().unwrap() = from;
                let (target, payload) = match socks5::parse_udp_datagram(&buf[..n]) {
                    Ok(v) => v,
                    Err(e) => { log::debug!("[客户端] 非法 UDP 包: {e}"); continue; }
                };

                // 目标没有流则动态建立
                if !flows.lock().await.contains_key(&target) {
                    if flows.lock().await.len() >= MAX_UDP_FLOWS {
                        log::warn!(
                            "[客户端] UDP 目标数已达上限 {MAX_UDP_FLOWS}，丢弃 {}",
                            target.display()
                        );
                        continue;
                    }
                    match create_udp_flow(pool, &target).await {
                        Ok((flow, rx)) => {
                            let stream_id = flow.stream_id;
                            let dispatcher = flow.dispatcher.clone();
                            flows.lock().await.insert(target.clone(), flow);
                            log::info!(
                                "[客户端] 新建 UDP 流 {} -> stream={}",
                                target.display(),
                                stream_id.into_inner()
                            );
                            spawn_udp_pump(
                                rx,
                                target.clone(),
                                relay.clone(),
                                last_addr.clone(),
                                flows.clone(),
                                dispatcher,
                                stream_id,
                            );
                        }
                        Err(e) => {
                            log::warn!("[客户端] 为 {} 建 UDP 流失败: {e:#}", target.display());
                            continue;
                        }
                    }
                }

                // 发送 datagram（必须走该流所在的连接）
                let dest = {
                    let m = flows.lock().await;
                    m.get(&target).map(|f| (f.stream_id, f.quinn_conn.clone()))
                };
                let Some((stream_id, quinn_conn)) = dest else { continue };
                // 超过 QUIC DATAGRAM 容量的包无法承载（不分片），明确丢弃
                if payload.len() > udp::MAX_UDP_PAYLOAD {
                    log::warn!(
                        "[客户端] UDP payload {} 字节超过上限 {}，丢弃（目标 {}）",
                        payload.len(),
                        udp::MAX_UDP_PAYLOAD,
                        target.display()
                    );
                    continue;
                }
                let data = udp::encode_http_datagram(stream_id, payload);
                if let Err(e) = quinn_conn.send_datagram(data) {
                    log::warn!("[客户端] 发送 datagram 失败: {e}");
                }
            }
        }
    };

    // 4. 清理：注销所有路由（pump 随之退出），丢弃 H3 流
    let drained: Vec<_> = flows.lock().await.drain().collect();
    for (_, f) in drained {
        f.dispatcher.unregister(f.stream_id).await;
        drop(f.stream);
    }
    result
}

/// 为目标建立一条 CONNECT-UDP 流
async fn create_udp_flow(
    pool: &Arc<H3Pool>,
    target: &Target,
) -> Result<(UdpFlow, mpsc::Receiver<Bytes>)> {
    let acquired = pool.acquire().await?;
    let inner = async {
        let req = udp::build_connect_udp_request(target, pool.token())?;
        let mut stream = acquired
            .sender
            .clone()
            .send_request(req)
            .await
            .context("发送 CONNECT-UDP 请求失败")?;
        let resp = stream
            .recv_response()
            .await
            .context("接收 CONNECT-UDP 响应失败")?;
        if !resp.status().is_success() {
            anyhow::bail!("CONNECT-UDP 被拒绝: {}", resp.status());
        }
        let stream_id = stream.id();
        log::debug!(
            "[客户端] CONNECT-UDP 建立 stream={} target={}",
            stream_id.into_inner(),
            target.display()
        );
        let rx = acquired.dispatcher.register(stream_id).await;
        Ok((stream, stream_id, rx))
    };
    // 建流超时：连接可能已死（对端被强杀），失效并报错，下次重试重建
    let (stream, stream_id, rx) = match tokio::time::timeout(OPEN_TIMEOUT, inner).await {
        Ok(v) => v?,
        Err(_) => {
            pool.invalidate(acquired.generation).await;
            anyhow::bail!("CONNECT-UDP 建流超时 {OPEN_TIMEOUT:?}（连接可能已死）");
        }
    };
    let flow = UdpFlow {
        stream,
        stream_id,
        dispatcher: acquired.dispatcher.clone(),
        quinn_conn: acquired.conn().clone(),
    };
    Ok((flow, rx))
}

/// 单个 UDP 目标的接收泵：datagram -> SOCKS5 UDP 包发回客户端
///
/// pump 结束（服务端关流 / 会话清理）时把自己从 flows 表移除。
#[allow(clippy::too_many_arguments)]
fn spawn_udp_pump(
    mut rx: mpsc::Receiver<Bytes>,
    target: Target,
    relay: Arc<tokio::net::UdpSocket>,
    last_addr: Arc<StdMutex<SocketAddr>>,
    flows: Arc<tokio::sync::Mutex<HashMap<Target, UdpFlow>>>,
    dispatcher: DatagramDispatcher,
    stream_id: StreamId,
) {
    tokio::spawn(async move {
        while let Some(raw) = rx.recv().await {
            match udp::decode_http_datagram_payload(&raw) {
                Ok(payload) => {
                    let addr = *last_addr.lock().unwrap();
                    let pkt = socks5::build_udp_datagram(&target, payload);
                    if let Err(e) = relay.send_to(&pkt, addr).await {
                        log::warn!("[客户端] UDP 回包失败: {e}");
                    }
                }
                Err(e) => log::debug!("[客户端] 忽略非法 datagram: {e}"),
            }
        }
        // rx 关闭：仅当表中仍是本流时移除（避免误删同目标的新流）
        let mut m = flows.lock().await;
        if m.get(&target).map(|f| f.stream_id) == Some(stream_id) {
            m.remove(&target);
            log::info!("[客户端] UDP 目标 {} 会话结束", target.display());
        }
        drop(m);
        dispatcher.unregister(stream_id).await;
    });
}
