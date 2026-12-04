//! 客户端：SOCKS5 入站 (CONNECT + UDP ASSOCIATE) -> 分流引擎 -> 直连或 H3 连接池
//!
//! - 分流：命中直连规则集的流量本地直连（TCP/UDP），其余走 masque 隧道
//! - TCP：CONNECT-TCP (draft-ietf-masque-connect-tcp)，经 TunnelStream 桥接
//! - UDP：多目标复用 —— 一个 SOCKS5 UDP ASSOCIATE 会话按目标动态建立
//!   CONNECT-UDP 流（RFC 9298），每目标一条流，互不干扰

use crate::{pool::H3Pool, router::Verdict, socks5, tunnel, udp, Target};
use anyhow::{Context, Result};
use bytes::Bytes;
use h3::quic::StreamId;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::dispatch::DatagramDispatcher;
use crate::pool::ClientRequestStream;
use crate::router::Router;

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
    /// 分流引擎；None = 全部走 masque（未配置规则集时的旧行为）
    pub router: Option<Arc<Router>>,
    /// 是否启用流量嗅探（TLS SNI / HTTP Host / QUIC SNI，用于 IP 目标重新分流）
    pub sniff: bool,
}

/// 建流超时：超过该时间未拿到隧道即视为连接死亡，失效重建
const OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// 运行客户端
pub async fn run(config: ClientConfig) -> Result<()> {
    let pool = Arc::new(H3Pool::new(config.clone()));
    run_with_pool(config.listen, &pool).await
}

/// 以既有连接池运行 SOCKS5 入站（配置驱动模式共享池）
pub async fn run_with_pool(listen: SocketAddr, pool: &Arc<H3Pool>) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .context("绑定 SOCKS5 端口失败")?;
    log::info!("[SOCKS5 客户端] 监听 {listen}");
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
}

/// 分流决策（未配置规则集时全部走 masque）
pub(crate) fn decide(pool: &H3Pool, host: Option<&str>, ip: Option<IpAddr>) -> Verdict {
    match pool.router() {
        Some(r) => r.decide_with_lookup(host, ip),
        None => Verdict::Masque,
    }
}

/// 处理单个 SOCKS5 连接：按命令分派
async fn handle_socks(mut socket: TcpStream, pool: &Arc<H3Pool>) -> Result<()> {
    let auth = pool
        .socks_auth()
        .map(|(u, p)| (u.to_string(), p.to_string()));
    let (cmd, target) = socks5::handshake_and_command(
        &mut socket,
        auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
    )
    .await?;
    let peer_ip = socket.peer_addr()?.ip();
    match cmd {
        socks5::Command::Connect => handle_tcp_connect(socket, target, pool).await,
        socks5::Command::UdpAssociate => handle_udp_associate(socket, pool, peer_ip).await,
    }
}

/// SOCKS5 CONNECT：分流后直连或走 CONNECT-TCP 隧道
async fn handle_tcp_connect(
    mut socket: TcpStream,
    target: crate::Target,
    pool: &Arc<H3Pool>,
) -> Result<()> {
    let host = match &target {
        Target::Domain(d, _) => Some(d.clone()),
        Target::Ip(..) => None,
    };
    let ip = match &target {
        Target::Ip(ip, _) => Some(*ip),
        Target::Domain(..) => None,
    };
    let verdict = decide(pool, host.as_deref(), ip);
    log::info!(
        "[客户端] SOCKS5 CONNECT {} -> {} -> {}",
        target.display(),
        verdict.label(),
        match verdict {
            Verdict::Direct => "直连",
            Verdict::Masque => "masque 隧道",
        }
    );
    match verdict {
        Verdict::Direct => {
            socks5::send_connect_reply(&mut socket).await?;
            direct_tcp(socket, target).await
        }
        Verdict::Masque => {
            socks5::send_connect_reply(&mut socket).await?;
            proxy_tcp(socket, target, pool, None, None, None).await
        }
    }
}

/// 直连 TCP：解析目标 + copy_bidirectional
pub(crate) async fn direct_tcp(mut socket: TcpStream, target: crate::Target) -> Result<()> {
    let addr = target.resolve().await.context("解析直连目标失败")?;
    let mut upstream = TcpStream::connect(addr).await.context("直连目标失败")?;
    tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
    Ok(())
}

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
    // 分流：域名目标直接判定；IP 目标可嗅探后重判
    let mut verdict = decide(pool, target_host(&target).as_deref(), target_ip(&target));
    if verdict == Verdict::Masque && matches!(target, Target::Ip(..)) && pool.sniff() {
        if let Some(domain) = sniff_tcp(&mut socket).await {
            log::info!("[客户端] 嗅探到域名 {domain}");
            verdict = decide(pool, Some(&domain), target_ip(&target));
        }
    }
    if verdict == Verdict::Direct {
        if let Some(reply) = reply {
            socket.write_all(reply).await?;
        }
        return direct_tcp(socket, target).await;
    }

    // masque 隧道路径：最多重试 3 次，建流失败标记连接失效并重建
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
                pool.invalidate(acquired.generation).await;
                last_err = Some(e);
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

/// TCP 首包嗅探（TLS SNI / HTTP Host），300ms 窗口
async fn sniff_tcp(socket: &mut TcpStream) -> Option<String> {
    let mut peek = vec![0u8; 2048];
    if let Ok(Ok(n)) = tokio::time::timeout(std::time::Duration::from_millis(300), socket.peek(&mut peek)).await {
        sniffer::sniff_tcp_sni(&peek[..n]).and_then(|d| sniffer::clean_domain(&d))
    } else {
        None
    }
}

use crate::sniffer;

fn target_host(t: &Target) -> Option<String> {
    match t {
        Target::Domain(d, _) => Some(d.clone()),
        Target::Ip(..) => None,
    }
}

fn target_ip(t: &Target) -> Option<IpAddr> {
    match t {
        Target::Ip(ip, _) => Some(*ip),
        Target::Domain(..) => None,
    }
}

// ---------- UDP ----------

/// 单个 UDP 目标的出站通道：masque 隧道或直连 socket
enum FlowOut {
    Masque {
        stream_id: StreamId,
        quinn_conn: quinn::Connection,
        flow: UdpFlowTarget,
        rx: Option<mpsc::Receiver<Bytes>>,
        pump: Option<tokio::task::JoinHandle<()>>,
    },
    Direct {
        sock: Arc<tokio::net::UdpSocket>,
        pump: Option<tokio::task::JoinHandle<()>>,
    },
}

impl FlowOut {
    fn send_info(&self) -> Option<(Box<dyn FnOnce(&[u8]) -> futures::future::BoxFuture<'static, Result<()>> + Send>, bool)> {
        match self {
            FlowOut::Masque { stream_id, quinn_conn, .. } => {
                let sid = *stream_id;
                let conn = quinn_conn.clone();
                let f = move |payload: &[u8]| {
                    let data = udp::encode_http_datagram(sid, payload);
                    let conn = conn.clone();
                    async move { conn.send_datagram(data).map(|_| ()).map_err(Into::into) }.boxed()
                };
                Some((Box::new(f), true))
            }
            FlowOut::Direct { sock, .. } => {
                let sock = sock.clone();
                let f = move |payload: &[u8]| {
                    let sock = sock.clone();
                    let p = payload.to_vec();
                    async move { sock.send(&p).await.map(|_| ()).map_err(Into::into) }.boxed()
                };
                Some((Box::new(f), false))
            }
        }
    }

    fn take_rx(&mut self) -> Option<mpsc::Receiver<Bytes>> {
        match self {
            FlowOut::Masque { rx, .. } => rx.take(),
            _ => None,
        }
    }

    async fn shutdown(mut self) {
        if let Some(p) = self.pump_mut().take() {
            p.abort();
        }
        match self {
            FlowOut::Masque { flow, .. } => flow.close().await,
            FlowOut::Direct { .. } => {}
        }
    }

    fn pump_mut(&mut self) -> &mut Option<tokio::task::JoinHandle<()>> {
        match self {
            FlowOut::Masque { pump, .. } | FlowOut::Direct { pump, .. } => pump,
        }
    }

    fn set_pump(&mut self, pump: tokio::task::JoinHandle<()>) {
        *self.pump_mut() = Some(pump);
    }
}

use futures::future::FutureExt;

/// 单个 ASSOCIATE 会话允许的最大并行 UDP 目标数
const MAX_UDP_FLOWS: usize = 64;

/// SOCKS5 UDP ASSOCIATE -> 按目标分流的多目标中继
///
/// 每个目标动态建立出站通道（直连 socket 或 CONNECT-UDP 流），首个包触发；
/// 之后同目标的包走已有通道，不同目标的包互不影响。
async fn handle_udp_associate(
    mut tcp: TcpStream,
    pool: &Arc<H3Pool>,
    client_ip: IpAddr,
) -> Result<()> {
    // 1. 绑定本地 UDP 中继 socket，回复客户端中继地址
    let relay = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .context("绑定 UDP 中继失败")?,
    );
    let relay_addr = relay.local_addr()?;
    socks5::send_success_reply(&mut tcp, relay_addr).await?;
    log::info!("[客户端] UDP ASSOCIATE 中继 {relay_addr}（多目标分流模式）");

    // 2. 目标流表：target -> 出站通道；最近 UDP 包来源（回包目的地）
    let flows: Arc<tokio::sync::Mutex<HashMap<Target, FlowOut>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let last_addr: Arc<StdMutex<SocketAddr>> = Arc::new(StdMutex::new("127.0.0.1:0".parse()?));

    // 3. 主循环：出向按目标分流建通道/发送；TCP 控制通道关闭则结束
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

                // 目标没有通道则动态建立（分流决定直连或隧道）
                if !flows.lock().await.contains_key(&target) {
                    if flows.lock().await.len() >= MAX_UDP_FLOWS {
                        log::warn!(
                            "[客户端] UDP 目标数已达上限 {MAX_UDP_FLOWS}，丢弃 {}",
                            target.display()
                        );
                        continue;
                    }
                    match create_udp_flow(pool, &target).await {
                        Ok(mut flow) => {
                            let pump = spawn_flow_pump(&mut flow, target.clone(), relay.clone(), last_addr.clone());
                            flow.set_pump(pump);
                            flows.lock().await.insert(target.clone(), flow);
                            log::info!("[客户端] 新建 UDP 出站 {} ", target.display());
                        }
                        Err(e) => {
                            log::warn!("[客户端] 为 {} 建 UDP 通道失败: {e:#}", target.display());
                            continue;
                        }
                    }
                }

                // 发送（必须走该目标的通道）
                let sender = {
                    let m = flows.lock().await;
                    m.get(&target).and_then(|f| f.send_info())
                };
                if let Some((send_fn, payload_limit)) = sender {
                    if payload_limit && payload.len() > udp::MAX_UDP_PAYLOAD {
                        log::warn!(
                            "[客户端] UDP payload {} 字节超过上限 {}，丢弃（目标 {}）",
                            payload.len(),
                            udp::MAX_UDP_PAYLOAD,
                            target.display()
                        );
                        continue;
                    }
                    if let Err(e) = send_fn(payload).await {
                        log::warn!("[客户端] 发送 datagram 失败: {e}");
                    }
                }
            }
        }
    };

    // 4. 清理：终止泵、注销路由、丢弃通道
    let drained: Vec<_> = flows.lock().await.drain().collect();
    for (_, f) in drained {
        f.shutdown().await;
    }
    result
}

/// 为目标建立出站通道（分流：直连 socket 或 CONNECT-UDP 流），接收通道暂存于条目内
async fn create_udp_flow(pool: &Arc<H3Pool>, target: &Target) -> Result<FlowOut> {
    let host = target_host(target);
    let ip = target_ip(target);
    match decide(pool, host.as_deref(), ip) {
        Verdict::Direct => {
            let addr = target.resolve().await.context("解析直连 UDP 目标失败")?;
            let sock = Arc::new(tokio::net::UdpSocket::bind("0.0.0.0:0").await?);
            sock.connect(addr).await.context("连接直连 UDP 目标失败")?;
            Ok(FlowOut::Direct { sock, pump: None })
        }
        Verdict::Masque => {
            let (flow, rx) = UdpFlowTarget::open_with_rx(pool, target).await?;
            Ok(FlowOut::Masque {
                stream_id: flow.stream_id(),
                quinn_conn: flow.conn().clone(),
                flow,
                rx: Some(rx),
                pump: None,
            })
        }
    }
}

/// 启动接收泵：datagram -> SOCKS5 UDP 包发回客户端；返回泵句柄（写回 flow 条目）
fn spawn_flow_pump(
    flow: &mut FlowOut,
    target: Target,
    relay: Arc<tokio::net::UdpSocket>,
    last_addr: Arc<StdMutex<SocketAddr>>,
) -> tokio::task::JoinHandle<()> {
    let rx = flow.take_rx();
    let direct_sock = match &flow {
        FlowOut::Direct { sock, .. } => Some(sock.clone()),
        _ => None,
    };
    tokio::spawn(async move {
        let target = target;
        if let Some(mut rx) = rx {
            // masque 泵：dispatcher 通道 -> SOCKS5 UDP 包
            while let Some(raw) = rx.recv().await {
                match udp::decode_http_datagram_payload(&raw) {
                    Ok(payload) => {
                        let addr = *last_addr.lock().unwrap();
                        let pkt = socks5::build_udp_datagram(&target, &payload);
                        if let Err(e) = relay.send_to(&pkt, addr).await {
                            log::warn!("[客户端] UDP 回包失败: {e}");
                        }
                    }
                    Err(e) => log::debug!("[客户端] 忽略非法 datagram: {e}"),
                }
            }
            log::info!("[客户端] UDP 目标 {} 隧道结束", target.display());
        } else if let Some(sock) = direct_sock {
            // 直连泵：socket recv -> SOCKS5 UDP 包
            let mut buf = vec![0u8; 65535];
            loop {
                match sock.recv(&mut buf).await {
                    Ok(n) => {
                        let addr = *last_addr.lock().unwrap();
                        let pkt = socks5::build_udp_datagram(&target, &buf[..n]);
                        if let Err(e) = relay.send_to(&pkt, addr).await {
                            log::warn!("[客户端] UDP 回包失败: {e}");
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    })
}

// ---------- UdpFlowTarget：可复用的 CONNECT-UDP 隧道 ----------

/// 一条 CONNECT-UDP 隧道流（DNS 服务 / tproxy 复用）
pub struct UdpFlowTarget {
    _stream: ClientRequestStream,
    stream_id: StreamId,
    dispatcher: DatagramDispatcher,
    quinn_conn: quinn::Connection,
    rx: Option<mpsc::Receiver<Bytes>>,
}

impl UdpFlowTarget {
    /// 建立隧道（自持接收通道；DNS 服务 / tproxy 用）
    pub async fn open(pool: &Arc<H3Pool>, target: &Target) -> Result<Self> {
        let (mut this, rx) = Self::open_with_rx(pool, target).await?;
        this.rx = Some(rx);
        Ok(this)
    }

    /// 建立隧道并交出接收通道（供独立接收泵使用）
    pub async fn open_with_rx(
        pool: &Arc<H3Pool>,
        target: &Target,
    ) -> Result<(Self, mpsc::Receiver<Bytes>)> {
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
            let rx = acquired.dispatcher().register(stream_id).await;
            Ok::<_, anyhow::Error>((stream, stream_id, rx))
        };
        let (stream, stream_id, rx) = match tokio::time::timeout(OPEN_TIMEOUT, inner).await {
            Ok(v) => v?,
            Err(_) => {
                pool.invalidate(acquired.generation()).await;
                anyhow::bail!("CONNECT-UDP 建流超时 {OPEN_TIMEOUT:?}（连接可能已死）");
            }
        };
        Ok((
            Self {
                _stream: stream,
                stream_id,
                dispatcher: acquired.dispatcher().clone(),
                quinn_conn: acquired.conn().clone(),
                rx: None,
            },
            rx,
        ))
    }

    pub fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    pub fn conn(&self) -> &quinn::Connection {
        &self.quinn_conn
    }

    pub fn dispatcher(&self) -> &DatagramDispatcher {
        &self.dispatcher
    }

    /// 发送一个 UDP payload（HTTP Datagram 封装）
    pub async fn send(&self, payload: &[u8]) -> Result<()> {
        if payload.len() > udp::MAX_UDP_PAYLOAD {
            anyhow::bail!("payload {} 超过 QUIC datagram 上限 {}", payload.len(), udp::MAX_UDP_PAYLOAD);
        }
        let data = udp::encode_http_datagram(self.stream_id, payload);
        self.quinn_conn.send_datagram(data)?;
        Ok(())
    }

    /// 接收一个 UDP payload（None = 隧道关闭）
    pub async fn recv(&mut self) -> Option<Result<Vec<u8>>> {
        let rx = self.rx.as_mut()?;
        let raw = rx.recv().await?;
        Some(udp::decode_http_datagram_payload(&raw).map(|s| s.to_vec()))
    }

    /// 结束隧道：注销 datagram 路由并丢弃流
    pub async fn close(self) {
        self.dispatcher.unregister(self.stream_id).await;
        drop(self._stream);
    }
}
