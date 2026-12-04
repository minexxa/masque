//! Linux TProxy 透明代理入站：TCP（SO_ORIGINAL_DST）+ UDP（IP_RECVORIGDSTADDR
//! + raw socket 伪造回源）。需要 CAP_NET_ADMIN / CAP_NET_RAW（root）。
//!
//! UDP NAT：每 (peer, dest) 会话一个 worker；直连会话用普通 socket 转发，
//! masque 会话经 CONNECT-UDP 隧道；回程均经 raw socket 以原始目标地址伪造源。

use crate::pool::H3Pool;
use crate::router::{Router, Verdict};
use crate::sniffer;
use crate::{Target, UdpFlowTarget};
use anyhow::{bail, Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

const UDP_IDLE: Duration = Duration::from_secs(60);
const SNIFF_WINDOW: Duration = Duration::from_millis(300);

/// 运行 tproxy 入站（TCP + UDP）
pub async fn run_tproxy(
    bind: SocketAddr,
    pool: Arc<H3Pool>,
    router: Arc<Router>,
    sniff_enable: bool,
) -> Result<()> {
    let tcp = tokio::spawn({
        let (pool, router) = (pool.clone(), router.clone());
        async move { run_tproxy_tcp(bind, pool, router, sniff_enable).await }
    });
    let udp = tokio::spawn(async move {
        run_tproxy_udp(bind, pool, router, sniff_enable).await
    });
    let (r1, r2) = (tcp.await, udp.await);
    r1.and(r2)?
}

// ---------- TCP ----------

async fn run_tproxy_tcp(
    bind: SocketAddr,
    pool: Arc<H3Pool>,
    router: Arc<Router>,
    sniff_enable: bool,
) -> Result<()> {
    let listener = bind_tproxy_tcp(bind).context("tproxy TCP 绑定失败（需要 CAP_NET_ADMIN）")?;
    log::info!("[tproxy] TCP 监听 {bind}");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("[tproxy] TCP accept 失败: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (pool, router) = (pool.clone(), router.clone());
        tokio::spawn(async move {
            if let Err(e) = handle_tproxy_tcp(stream, peer, pool, router, sniff_enable).await {
                log::debug!("[tproxy] tcp {peer}: {e:#}");
            }
        });
    }
}

async fn handle_tproxy_tcp(
    mut stream: TcpStream,
    peer: SocketAddr,
    pool: Arc<H3Pool>,
    router: Arc<Router>,
    sniff_enable: bool,
) -> Result<()> {
    stream.set_nodelay(true)?;
    // 原始目标地址：优先 SO_ORIGINAL_DST
    let dest = original_dst(stream.as_raw_fd())
        .or_else(|| stream.local_addr().ok())
        .filter(|a| a.port() != 0)
        .unwrap_or(peer);

    // 嗅探：peek 首包等 SNI/Host
    let mut domain = None;
    if sniff_enable {
        let mut peek = vec![0u8; 2048];
        if let Ok(Ok(n)) = tokio::time::timeout(SNIFF_WINDOW, stream.peek(&mut peek)).await {
            if let Some(raw) = sniffer::sniff_tcp_sni(&peek[..n]) {
                if let Some(d) = sniffer::clean_domain(&raw) {
                    log::debug!("[tproxy] 嗅探 {dest} -> {d}");
                    domain = Some(d);
                }
            }
        }
    }

    let host = domain.clone();
    let verdict = router.decide_with_lookup(host.as_deref(), Some(dest.ip()));
    log::info!(
        "[tproxy] TCP {peer} -> {dest}{} [{verdict:?}]",
        domain.as_ref().map(|d| format!(" (域名 {d})")).unwrap_or_default()
    );

    match verdict {
        Verdict::Masque => crate::client::proxy_tcp(stream, to_target(dest), &pool, None, None, None).await,
        Verdict::Direct => {
            let addr = resolve_target(&Target::from_ip(dest))?;
            let mut upstream = TcpStream::connect(addr).await?;
            let _ = domain;
            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            Ok(())
        }
    }
}

fn bind_tproxy_tcp(addr: SocketAddr) -> Result<TcpListener> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    set_ip_transparent(socket.as_raw_fd(), addr.is_ipv6())?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    std_listener.set_nonblocking(true)?;
    Ok(TcpListener::from_std(std_listener)?)
}

// ---------- UDP ----------

type NatKey = (SocketAddr, SocketAddr);

async fn run_tproxy_udp(
    bind: SocketAddr,
    pool: Arc<H3Pool>,
    router: Arc<Router>,
    sniff_enable: bool,
) -> Result<()> {
    let sock = Arc::new(bind_tproxy_udp(bind).context("tproxy UDP 绑定失败（需要 CAP_NET_ADMIN）")?);
    let raw = Arc::new(RawSockets::new(bind)?);
    log::info!("[tproxy] UDP 监听 {bind}");

    let nat: Arc<tokio::sync::Mutex<HashMap<NatKey, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, peer, dest) = match recv_tproxy_udp(&sock, &mut buf).await {
            Ok(v) => v,
            Err(e) => {
                log::debug!("[tproxy] udp recv: {e:#}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        if dest.ip().is_multicast() {
            continue;
        }
        let data = buf[..n].to_vec();
        let key: NatKey = (peer, dest);
        let mut map = nat.lock().await;
        if let Some(tx) = map.get(&key) {
            match tx.try_send(data) {
                Ok(()) => continue,
                Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(d)) => {
                    map.remove(&key);
                    drop(map);
                    let (tx2, rx2) = mpsc::channel(64);
                    let _ = tx2.try_send(d);
                    spawn_udp_session(raw.clone(), pool.clone(), router.clone(), sniff_enable, peer, dest, rx2, nat.clone());
                    continue;
                }
            }
        }
        let (tx, rx) = mpsc::channel(64);
        let _ = tx.try_send(data);
        map.insert(key, tx);
        drop(map);
        spawn_udp_session(raw.clone(), pool.clone(), router.clone(), sniff_enable, peer, dest, rx, nat.clone());
    }
}

fn spawn_udp_session(
    raw: Arc<RawSockets>,
    pool: Arc<H3Pool>,
    router: Arc<Router>,
    sniff_enable: bool,
    peer: SocketAddr,
    dest: SocketAddr,
    rx: mpsc::Receiver<Vec<u8>>,
    nat: Arc<tokio::sync::Mutex<HashMap<NatKey, mpsc::Sender<Vec<u8>>>>>,
) {
    tokio::spawn(async move {
        let _ = udp_session(raw, pool, router, sniff_enable, peer, dest, rx).await;
        nat.lock().await.remove(&(peer, dest));
    });
}

/// 单个 UDP 会话：直连 socket 或 masque 隧道，回程经 raw socket 伪造源地址
async fn udp_session(
    raw: Arc<RawSockets>,
    pool: Arc<H3Pool>,
    router: Arc<Router>,
    sniff_enable: bool,
    peer: SocketAddr,
    dest: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let first = rx.recv().await.ok_or_else(|| anyhow::anyhow!("会话空"))?;

    // 嗅探 QUIC SNI
    let mut domain = None;
    if sniff_enable {
        if let Some(d) = sniffer::sniff_udp(&first) {
            if let Some(d) = sniffer::clean_domain(&d) {
                log::debug!("[tproxy] 嗅探 udp {dest} -> {d}");
                domain = Some(d);
            }
        }
    }

    let verdict = router.decide_with_lookup(domain.clone().as_deref(), Some(dest.ip()));
    log::info!("[tproxy] UDP {peer} -> {dest} [{verdict:?}]");

    enum Session {
        Direct(UdpSocket),
        Masque(Box<UdpFlowTarget>),
    }
    let mut session = match verdict {
        Verdict::Direct => {
            let addr = resolve_target(&Target::from_ip(dest))?;
            let s = UdpSocket::bind("0.0.0.0:0").await?;
            s.connect(addr).await?;
            Session::Direct(s)
        }
        Verdict::Masque => {
            let flow = UdpFlowTarget::open(&pool, &Target::from_ip(dest)).await?;
            Session::Masque(Box::new(flow))
        }
    };

    // 发送首包
    match &session {
        Session::Direct(s) => s.send(&first).await.map(|_| ())?,
        Session::Masque(f) => f.send(&first).await?,
    }

    let mut deadline = tokio::time::Instant::now() + UDP_IDLE;
    let mut rbuf = vec![0u8; 65535];
    loop {
        tokio::select! {
            pkt = rx.recv() => {
                match pkt {
                    Some(data) => {
                        match &session {
                            Session::Direct(s) => s.send(&data).await.map(|_| ())?,
                            Session::Masque(f) => f.send(&data).await?,
                        }
                        deadline = tokio::time::Instant::now() + UDP_IDLE;
                    }
                    None => break,
                }
            }
            resp = async {
                match &mut session {
                    Session::Direct(s) => s.recv(&mut rbuf).await.map(|n| rbuf[..n].to_vec()).map_err(anyhow::Error::from),
                    Session::Masque(f) => match f.recv().await {
                        Some(v) => v,
                        None => Err(anyhow::anyhow!("隧道关闭")),
                    },
                }
            } => {
                let data = resp?;
                sendto_with_src(&raw, &data, peer, dest)?;
                deadline = tokio::time::Instant::now() + UDP_IDLE;
            }
            _ = tokio::time::sleep_until(deadline) => break,
        }
    }
    Ok(())
}

fn bind_tproxy_udp(addr: SocketAddr) -> Result<UdpSocket> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    set_ip_transparent(socket.as_raw_fd(), addr.is_ipv6())?;
    set_recv_origdst(socket.as_raw_fd(), addr.is_ipv6())?;
    socket.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = socket.into();
    std_sock.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(std_sock)?)
}

async fn recv_tproxy_udp(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> Result<(usize, SocketAddr, SocketAddr)> {
    loop {
        let ready = sock.ready(Interest::READABLE).await?;
        if !ready.is_readable() {
            continue;
        }
        match sock.try_io(Interest::READABLE, || recvmsg_origdst(sock.as_raw_fd(), buf)) {
            Ok(v) => return Ok(v),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

fn recvmsg_origdst(fd: i32, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    unsafe {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut _,
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u8; 256];
        let mut src_storage: libc::sockaddr_storage = std::mem::zeroed();
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &mut src_storage as *mut _ as *mut _;
        msg.msg_namelen = std::mem::size_of_val(&src_storage) as u32;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut _;
        msg.msg_controllen = cmsg_buf.len() as _;

        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer = sockaddr_to_socket_addr(&src_storage, msg.msg_namelen)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad peer addr"))?;

        let mut dest = peer;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_IP
                && (*cmsg).cmsg_type == libc::IP_RECVORIGDSTADDR
            {
                let sa = *(libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in);
                dest = SocketAddr::new(
                    std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)).into(),
                    u16::from_be(sa.sin_port),
                );
                break;
            }
            if (*cmsg).cmsg_level == libc::IPPROTO_IPV6 && (*cmsg).cmsg_type == 74 {
                let sa = *(libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6);
                dest = SocketAddr::new(
                    std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr).into(),
                    u16::from_be(sa.sin6_port),
                );
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        Ok((n as usize, peer, dest))
    }
}

fn sockaddr_to_socket_addr(ss: &libc::sockaddr_storage, len: u32) -> Option<SocketAddr> {
    unsafe {
        match ss.ss_family as i32 {
            libc::AF_INET if len as usize >= std::mem::size_of::<libc::sockaddr_in>() => {
                let sa = &*(ss as *const _ as *const libc::sockaddr_in);
                Some(SocketAddr::new(
                    std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)).into(),
                    u16::from_be(sa.sin_port),
                ))
            }
            libc::AF_INET6 if len as usize >= std::mem::size_of::<libc::sockaddr_in6>() => {
                let sa = &*(ss as *const _ as *const libc::sockaddr_in6);
                Some(SocketAddr::new(
                    std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr).into(),
                    u16::from_be(sa.sin6_port),
                ))
            }
            _ => None,
        }
    }
}

// ---------- raw socket 回源 ----------

struct RawSockets {
    v4: Option<Socket>,
    v6: Option<Socket>,
}

impl RawSockets {
    fn new(bind: SocketAddr) -> Result<Self> {
        Ok(if bind.is_ipv4() {
            Self { v4: Some(new_raw_socket(false)?), v6: None }
        } else {
            Self { v4: None, v6: Some(new_raw_socket(true)?) }
        })
    }
}

fn new_raw_socket(v6: bool) -> Result<Socket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW)))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// 以指定源地址发送 UDP 包（构造裸 IP 包）
fn sendto_with_src(raw: &RawSockets, buf: &[u8], dst: SocketAddr, src: SocketAddr) -> Result<()> {
    use etherparse::PacketBuilder;
    let socket = match dst {
        SocketAddr::V4(_) => raw.v4.as_ref(),
        SocketAddr::V6(_) => raw.v6.as_ref(),
    }
    .context("缺少对应地址族的 raw socket")?;
    let packet = match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            let builder = PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64).udp(s.port(), d.port());
            let mut packet = Vec::with_capacity(builder.size(buf.len()));
            builder.write(&mut packet, buf).map_err(|e| anyhow::anyhow!("构造 UDP v4 包失败: {e}"))?;
            packet
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            let builder = PacketBuilder::ipv6(s.ip().octets(), d.ip().octets(), 64).udp(s.port(), d.port());
            let mut packet = Vec::with_capacity(builder.size(buf.len()));
            builder.write(&mut packet, buf).map_err(|e| anyhow::anyhow!("构造 UDP v6 包失败: {e}"))?;
            packet
        }
        _ => bail!("回源地址族不匹配: src={src} dst={dst}"),
    };
    let dst_sa = socket2::SockAddr::from(dst);
    let ret = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            dst_sa.as_ptr().cast(),
            dst_sa.len(),
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

// ---------- sockopt ----------

fn set_ip_transparent(fd: i32, v6: bool) -> Result<()> {
    unsafe {
        let opt: libc::c_int = 1;
        let (level, name) = if v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT)
        } else {
            (libc::SOL_IP, libc::IP_TRANSPARENT)
        };
        if libc::setsockopt(fd, level, name, &opt as *const _ as *const libc::c_void, std::mem::size_of_val(&opt) as libc::socklen_t) != 0 {
            log::warn!("IP_TRANSPARENT 设置失败（需要 CAP_NET_ADMIN）: {}", io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_recv_origdst(fd: i32, v6: bool) -> Result<()> {
    unsafe {
        let opt: libc::c_int = 1;
        let (level, name) = if v6 {
            (libc::IPPROTO_IPV6, 74) // IPV6_RECVORIGDSTADDR
        } else {
            (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
        };
        if libc::setsockopt(fd, level, name, &opt as *const _ as *const libc::c_void, std::mem::size_of_val(&opt) as libc::socklen_t) != 0 {
            log::warn!("IP_RECVORIGDSTADDR 设置失败: {}", io::Error::last_os_error());
        }
    }
    Ok(())
}

/// SO_ORIGINAL_DST 获取 tproxy TCP 原始目标
fn original_dst(fd: i32) -> Option<SocketAddr> {
    unsafe {
        let mut addr: libc::sockaddr_storage = std::mem::zeroed();
        let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
        // IPv4: SO_ORIGINAL_DST(80)；IPv6: IP6T_SO_ORIGINAL_DST(80)
        let ret = libc::getsockopt(fd, libc::SOL_IP, libc::SO_ORIGINAL_DST, &mut addr as *mut _ as *mut libc::c_void, &mut len);
        if ret != 0 {
            return None;
        }
        sockaddr_to_socket_addr(&addr, len)
    }
}

// ---------- 工具 ----------

fn to_target(addr: SocketAddr) -> Target {
    Target::Ip(addr.ip(), addr.port())
}

fn resolve_target(t: &Target) -> Result<SocketAddr> {
    // tproxy 目标总是 IP 形式；域名目标（不应出现）走阻塞解析
    match t {
        Target::Ip(ip, port) => Ok(SocketAddr::new(*ip, *port)),
        _ => bail!("tproxy 目标必须是 IP"),
    }
}
