//! HTTP 代理入站（clash-rs `proxy/http/inbound` 风格）
//!
//! 支持两种请求形态：
//! 1. `CONNECT host:port HTTP/1.1` — 隧道代理（HTTPS 场景），回 200 后双向桥接
//! 2. `GET http://host/path HTTP/1.1` — absolute-form 正向代理，改写为 origin-form
//!    经 CONNECT-TCP 隧道发往目标
//!
//! TCP only，无 SOCKS  framing；与 SOCKS5 入站共用 H3 连接池与 CONNECT-TCP 隧道。

use crate::client::ClientConfig;
use crate::{client, pool::H3Pool, Target};
use anyhow::{bail, Context, Result};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HEADER: usize = 64 * 1024;
const CONNECT_OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";

struct ParsedRequest {
    method: String,
    target: String,
    header_end: usize,
}

/// 运行 HTTP 入站
pub async fn run(config: ClientConfig) -> Result<()> {
    let pool = Arc::new(H3Pool::new(config.clone()));
    run_with_pool(config.listen, &pool).await
}

/// 以既有连接池运行 HTTP 入站（配置驱动模式共享池）
pub async fn run_with_pool(listen: std::net::SocketAddr, pool: &Arc<H3Pool>) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .context("绑定 HTTP 入站端口失败")?;
    log::info!("[HTTP 代理入站] 监听 {listen}");
    loop {
        let (socket, peer) = listener.accept().await.context("HTTP 入站 accept 失败")?;
        log::info!("[HTTP 代理入站] 接入 {peer}");
        let pool = pool.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_client(socket, &pool).await {
                log::debug!("[HTTP 代理入站] {peer} 处理出错: {e:#}");
            }
        });
    }
}

async fn handle_client(mut socket: TcpStream, pool: &Arc<H3Pool>) -> Result<()> {
    socket.set_nodelay(true)?;

    // 1. 读请求头（最多 64KB）
    let (buf, req) = match read_request(&mut socket).await {
        Ok(v) => v,
        Err(e) => {
            log::debug!("[HTTP 代理入站] 读请求失败: {e}");
            return Ok(());
        }
    };

    if req.method.eq_ignore_ascii_case("CONNECT") {
        // 2a. CONNECT：目标在请求行，回 200 后纯隧道
        let (host, port) = match parse_host_port(&req.target, 443) {
            Ok(v) => v,
            Err(e) => {
                log::debug!("[HTTP 代理入站] 非法 CONNECT 目标: {e}");
                let _ = socket.write_all(BAD_REQUEST).await;
                return Ok(());
            }
        };
        let target = match make_target(&host, port) {
            Ok(t) => t,
            Err(_) => {
                let _ = socket.write_all(BAD_REQUEST).await;
                return Ok(());
            }
        };
        log::info!("[HTTP 代理入站] CONNECT -> {}", target.display());
        match client::proxy_tcp(
            socket,
            target,
            pool,
            Some(CONNECT_OK),
            None,
            Some(BAD_GATEWAY),
        )
        .await
        {
            Ok(()) => Ok(()),
            Err(e) => {
                log::warn!("[HTTP 代理入站] CONNECT 失败: {e:#}");
                Ok(())
            }
        }
    } else {
        // 2b. absolute-form：改写为 origin-form，经隧道发往目标
        match rewrite_absolute(&buf, &req) {
            Ok((target, initial)) => {
                log::info!(
                    "[HTTP 代理入站] {} {} -> {}",
                    req.method,
                    req.target,
                    target.display()
                );
                match client::proxy_tcp(
                    socket,
                    target,
                    pool,
                    None,
                    Some(initial),
                    Some(BAD_GATEWAY),
                )
                .await
                {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        log::warn!("[HTTP 代理入站] 请求失败: {e:#}");
                        Ok(())
                    }
                }
            }
            Err(e) => {
                log::debug!("[HTTP 代理入站] 非法 absolute-form 请求: {e}");
                let _ = socket.write_all(BAD_REQUEST).await;
                Ok(())
            }
        }
    }
}

/// 读到完整的 HTTP 请求头（\r\n\r\n），保留已读 body
async fn read_request(stream: &mut TcpStream) -> Result<(Vec<u8>, ParsedRequest)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            bail!("客户端提前关闭");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_end = pos + 4;
            let header = String::from_utf8_lossy(&buf[..header_end]);
            let first_line = header.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().context("请求缺少方法")?.to_string();
            let target = parts.next().context("请求缺少目标")?.to_string();
            return Ok((buf, ParsedRequest { method, target, header_end }));
        }
        if buf.len() > MAX_HEADER {
            bail!("HTTP 头过大");
        }
    }
}

/// 解析 host:port；无端口时用 default_port（CONNECT=443，absolute=80）
fn parse_host_port(s: &str, default_port: u16) -> Result<(String, u16)> {
    // IPv6 带方括号：[::1]:443 或 [::1]
    if let Some(inner) = s.strip_prefix('[') {
        if let Some((h, p)) = inner.rsplit_once("]:") {
            return Ok((h.to_string(), p.parse()?));
        }
        // [::1] 无端口
        if let Some(h) = inner.strip_suffix(']') {
            return Ok((h.to_string(), default_port));
        }
        bail!("非法 IPv6 authority: {s}");
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.is_empty() && !p.is_empty() {
            return Ok((h.to_string(), p.parse()?));
        }
    }
    Ok((s.to_string(), default_port))
}

/// 由 host 字符串构造 Target（优先当 IP 解析，否则域名）
fn make_target(host: &str, port: u16) -> Result<Target> {
    if host.is_empty() {
        bail!("空主机名");
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(Target::Ip(ip, port))
    } else {
        Ok(Target::Domain(host.to_string(), port))
    }
}

/// absolute-form 请求 -> (目标, 改写后的请求字节)
///
/// 形如 `GET http://example.com:8080/a?b=1 HTTP/1.1` 改写为 `GET /a?b=1 HTTP/1.1`，
/// 并去掉逐代理的 `Proxy-Connection` / `Proxy-Authorization` 头。
fn rewrite_absolute(buf: &[u8], req: &ParsedRequest) -> Result<(Target, bytes::Bytes)> {
    let url = &req.target;
    let rest = url.strip_prefix("http://").context("仅支持 http:// absolute-URI（HTTPS 请用 CONNECT）")?;
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority); // 去掉 userinfo
    let path = rest.find('/').map(|i| &rest[i..]).unwrap_or("/");
    let (host, port) = parse_host_port(authority, 80)?;

    let header = String::from_utf8_lossy(&buf[..req.header_end]);
    let mut out = format!("{} {} HTTP/1.1\r\n", req.method, path);
    for line in header.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection") || lower.starts_with("proxy-authorization") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");

    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&buf[req.header_end..]); // body（如有）
    Ok((make_target(&host, port)?, bytes::Bytes::from(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_host_port() {
        assert_eq!(parse_host_port("example.com", 443).unwrap(), ("example.com".into(), 443));
        assert_eq!(parse_host_port("example.com:8080", 443).unwrap(), ("example.com".into(), 8080));
        assert_eq!(parse_host_port("[::1]:443", 80).unwrap(), ("::1".into(), 443));
        assert_eq!(parse_host_port("[::1]", 80).unwrap(), ("::1".into(), 80));
    }

    #[test]
    fn test_rewrite_absolute() {
        let raw = b"GET http://example.com:8080/a?b=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Connection: keep-alive\r\nX-Test: 1\r\n\r\nBODY";
        let req = ParsedRequest {
            method: "GET".into(),
            target: "http://example.com:8080/a?b=1".into(),
            header_end: raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4,
        };
        let (target, bytes) = rewrite_absolute(raw, &req).unwrap();
        assert_eq!(target, Target::Domain("example.com".into(), 8080));
        let s = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(s.starts_with("GET /a?b=1 HTTP/1.1\r\n"));
        assert!(!s.to_ascii_lowercase().contains("proxy-connection"));
        assert!(s.contains("X-Test: 1\r\n"));
        assert!(s.ends_with("BODY"));
    }

    #[test]
    fn test_rewrite_rejects_https() {
        let raw = b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let req = ParsedRequest {
            method: "GET".into(),
            target: "https://example.com/".into(),
            header_end: raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4,
        };
        assert!(rewrite_absolute(raw, &req).is_err());
    }
}
