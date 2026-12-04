//! 最小 SOCKS5 服务端实现（支持 CONNECT 与 UDP ASSOCIATE，无认证）
//!
//! TCP 控制通道协议流程：
//! 1. 握手: 客户端 [0x05, nmethods, methods...] -> 服务端 [0x05, 0x00]（无认证）
//! 2. 请求: 客户端 [0x05, CMD, 0x00, ATYP, ADDR, PORT]
//!    - CMD=0x01 CONNECT:      建立 TCP 隧道
//!    - CMD=0x03 UDP ASSOCIATE: 建立 UDP 中继，返回中继地址
//! 3. 回复: [0x05, 0x00, 0x00, ATYP, BND_ADDR, BND_PORT]
//!
//! UDP 数据报格式（RFC 1928 section 7）：
//!   [RSV(2)=0, FRAG(1)=0, ATYP(1), ADDR, PORT(2), DATA...]

use crate::Target;
use anyhow::{bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const SOCKS5_VERSION: u8 = 0x05;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const METHOD_USERPASS: u8 = 0x02;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// SOCKS5 请求命令
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Connect,
    UdpAssociate,
}

/// 处理 SOCKS5 握手，返回客户端选择的命令与目标地址
///
/// - `auth` 为 `Some((user, pass))` 时启用 RFC 1929 用户名密码认证（method 0x02），
///   认证失败直接断开；为 `None` 时使用无认证（method 0x00）。
/// 对 UDP ASSOCIATE，请求里的 ADDR/PORT 通常是客户端期望从中继接收数据的地址，
/// 我们忽略它，用中继 socket 的实际地址回复。成功后调用方接管后续逻辑。
pub async fn handshake_and_command<S>(
    socket: &mut S,
    auth: Option<(&str, &str)>,
) -> Result<(Command, Target)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // --- 1. 方法协商 ---
    let mut header = [0u8; 2];
    socket
        .read_exact(&mut header)
        .await
        .context("读取 SOCKS5 握手头失败")?;
    if header[0] != SOCKS5_VERSION {
        bail!("不支持的 SOCKS 版本: {}", header[0]);
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    socket
        .read_exact(&mut methods)
        .await
        .context("读取认证方法失败")?;

    match auth {
        Some((user, pass)) => {
            if !methods.contains(&METHOD_USERPASS) {
                // 无可接受认证方法
                let _ = socket.write_all(&[SOCKS5_VERSION, 0xFF]).await;
                bail!("客户端不支持用户名密码认证 (0x02)");
            }
            socket
                .write_all(&[SOCKS5_VERSION, METHOD_USERPASS])
                .await
                .context("发送方法选择失败")?;
            subnegotiate_userpass(socket, user, pass).await?;
        }
        None => {
            if !methods.contains(&0x00) {
                bail!("客户端不支持无认证方式");
            }
            socket
                .write_all(&[SOCKS5_VERSION, 0x00])
                .await
                .context("发送方法选择失败")?;
        }
    }

    // --- 2. 读取请求 ---
    let mut req = [0u8; 4];
    socket
        .read_exact(&mut req)
        .await
        .context("读取 SOCKS5 请求头失败")?;
    if req[0] != SOCKS5_VERSION {
        bail!("非法 SOCKS 版本: {}", req[0]);
    }
    let cmd = match req[1] {
        CMD_CONNECT => Command::Connect,
        CMD_UDP_ASSOCIATE => Command::UdpAssociate,
        other => {
            let _ = socket
                .write_all(&[SOCKS5_VERSION, 0x07, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("暂不支持 SOCKS 命令: 0x{:02x}", other);
        }
    };

    let target = read_address(socket, req[3]).await?;
    Ok((cmd, target))
}

/// RFC 1929 用户名密码子协商：读取 [ver, ulen, uname, plen, passwd] 并校验
async fn subnegotiate_userpass<S>(socket: &mut S, user: &str, pass: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ver = [0u8; 1];
    socket.read_exact(&mut ver).await?;
    if ver[0] != 0x01 {
        bail!("非法认证子协商版本: {}", ver[0]);
    }
    let mut ulen = [0u8; 1];
    socket.read_exact(&mut ulen).await?;
    let mut uname = vec![0u8; ulen[0] as usize];
    socket.read_exact(&mut uname).await?;
    let mut plen = [0u8; 1];
    socket.read_exact(&mut plen).await?;
    let mut passwd = vec![0u8; plen[0] as usize];
    socket.read_exact(&mut passwd).await?;

    if verify_credentials(&uname, &passwd, user, pass) {
        socket
            .write_all(&[0x01, 0x00])
            .await
            .context("发送认证成功回复失败")?;
        Ok(())
    } else {
        let _ = socket.write_all(&[0x01, 0x01]).await;
        bail!("SOCKS5 用户名或密码错误")
    }
}

/// 凭据校验（纯函数，便于单测）
fn verify_credentials(got_user: &[u8], got_pass: &[u8], user: &str, pass: &str) -> bool {
    got_user == user.as_bytes() && got_pass == pass.as_bytes()
}

/// 处理 SOCKS5 握手与 CONNECT 请求，返回目标地址（兼容旧调用）
pub async fn handshake_and_target<S>(socket: &mut S) -> Result<Target>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (cmd, target) = handshake_and_command(socket, None).await?;
    if cmd != Command::Connect {
        bail!("期望 CONNECT 命令，得到 {cmd:?}");
    }
    Ok(target)
}

/// 读取 ATYP + ADDR + PORT，返回 Target
pub async fn read_address<S: AsyncRead + Unpin>(socket: &mut S, atyp: u8) -> Result<Target> {
    match atyp {
        ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            socket.read_exact(&mut addr).await?;
            let port = read_port(socket).await?;
            Ok(Target::Ip(IpAddr::from(addr), port))
        }
        ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            socket.read_exact(&mut addr).await?;
            let port = read_port(socket).await?;
            Ok(Target::Ip(IpAddr::from(addr), port))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            socket.read_exact(&mut domain).await?;
            let port = read_port(socket).await?;
            let domain = String::from_utf8(domain).context("域名非 UTF-8")?;
            Ok(Target::Domain(domain, port))
        }
        other => bail!("非法地址类型: 0x{:02x}", other),
    }
}

async fn read_port<S: AsyncRead + Unpin>(socket: &mut S) -> Result<u16> {
    let mut port = [0u8; 2];
    socket.read_exact(&mut port).await?;
    Ok(u16::from_be_bytes(port))
}

/// 发送 SOCKS5 成功回复，绑定地址用指定的 SocketAddr
pub async fn send_success_reply<S: AsyncWrite + Unpin>(
    socket: &mut S,
    bind: SocketAddr,
) -> Result<()> {
    let mut reply = vec![SOCKS5_VERSION, 0x00, 0x00];
    match bind.ip() {
        IpAddr::V4(ip) => {
            reply.push(ATYP_IPV4);
            reply.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            reply.push(ATYP_IPV6);
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&bind.port().to_be_bytes());
    socket
        .write_all(&reply)
        .await
        .context("发送 SOCKS5 成功回复失败")?;
    Ok(())
}

/// 发送 SOCKS5 CONNECT 成功回复（绑定 0.0.0.0:0）
pub async fn send_connect_reply<S: AsyncWrite + Unpin>(socket: &mut S) -> Result<()> {
    send_success_reply(
        socket,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    )
    .await
}

// -------------------- UDP 数据报编解码 --------------------

/// 解析一个 SOCKS5 UDP 数据报，返回 (目标, UDP payload)
pub fn parse_udp_datagram(packet: &[u8]) -> Result<(Target, &[u8])> {
    if packet.len() < 4 {
        bail!("SOCKS5 UDP 包太短: {} 字节", packet.len());
    }
    if packet[0] != 0 || packet[1] != 0 {
        bail!("SOCKS5 UDP RSV 非 0");
    }
    if packet[2] != 0 {
        bail!("暂不支持 SOCKS5 UDP 分片 (FRAG={})", packet[2]);
    }
    let atyp = packet[3];
    let mut pos = 4usize;
    let target = match atyp {
        ATYP_IPV4 => {
            if packet.len() < pos + 4 + 2 {
                bail!("SOCKS5 UDP IPv4 包太短");
            }
            let mut addr = [0u8; 4];
            addr.copy_from_slice(&packet[pos..pos + 4]);
            pos += 4;
            let port = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
            pos += 2;
            Target::Ip(IpAddr::from(addr), port)
        }
        ATYP_IPV6 => {
            if packet.len() < pos + 16 + 2 {
                bail!("SOCKS5 UDP IPv6 包太短");
            }
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&packet[pos..pos + 16]);
            pos += 16;
            let port = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
            pos += 2;
            Target::Ip(IpAddr::from(addr), port)
        }
        ATYP_DOMAIN => {
            if packet.len() < pos + 1 {
                bail!("SOCKS5 UDP 域名包太短");
            }
            let len = packet[pos] as usize;
            pos += 1;
            if packet.len() < pos + len + 2 {
                bail!("SOCKS5 UDP 域名包太短");
            }
            let domain = std::str::from_utf8(&packet[pos..pos + len])
                .context("SOCKS5 UDP 域名非 UTF-8")?
                .to_string();
            pos += len;
            let port = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
            pos += 2;
            Target::Domain(domain, port)
        }
        other => bail!("非法 SOCKS5 UDP 地址类型: 0x{:02x}", other),
    };
    Ok((target, &packet[pos..]))
}

/// 构造一个 SOCKS5 UDP 数据报，把 UDP payload 发回客户端
///
/// 源地址用客户端原始的目标地址回显（SOCKS5 要求），这里传 target。
pub fn build_udp_datagram(target: &Target, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00, 0x00]; // RSV + FRAG
    match target {
        Target::Ip(IpAddr::V4(ip), port) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Target::Ip(IpAddr::V6(ip), port) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Target::Domain(domain, port) => {
            out.push(ATYP_DOMAIN);
            let d = domain.as_bytes();
            out.push(d.len() as u8);
            out.extend_from_slice(d);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_verify_credentials() {
        assert!(verify_credentials(b"alice", b"secret", "alice", "secret"));
        assert!(!verify_credentials(b"alice", b"wrong", "alice", "secret"));
        assert!(!verify_credentials(b"bob", b"secret", "alice", "secret"));
        assert!(!verify_credentials(b"", b"", "alice", "secret"));
    }

    #[test]
    fn test_parse_udp_datagram_ipv4() {
        // RSV=0,0 FRAG=0 ATYP=ipv4 1.2.3.4:53 payload="hi"
        let mut pkt = vec![0, 0, 0, ATYP_IPV4, 1, 2, 3, 4, 0, 53];
        pkt.extend_from_slice(b"hi");
        let (target, payload) = parse_udp_datagram(&pkt).unwrap();
        assert_eq!(
            target,
            Target::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 53)
        );
        assert_eq!(payload, b"hi");
    }

    #[test]
    fn test_parse_udp_datagram_domain() {
        let mut pkt = vec![0, 0, 0, ATYP_DOMAIN, 7];
        pkt.extend_from_slice(b"example");
        pkt.extend_from_slice(&[0, 80]);
        pkt.extend_from_slice(b"abc");
        let (target, payload) = parse_udp_datagram(&pkt).unwrap();
        assert_eq!(target, Target::Domain("example".into(), 80));
        assert_eq!(payload, b"abc");
    }

    #[test]
    fn test_build_roundtrip() {
        let target = Target::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        let pkt = build_udp_datagram(&target, b"query");
        let (t, p) = parse_udp_datagram(&pkt).unwrap();
        assert_eq!(t, target);
        assert_eq!(p, b"query");
    }
}
