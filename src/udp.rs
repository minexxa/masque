//! CONNECT-UDP (RFC 9298) 支持
//!
//! 数据封装层次（从外到内）：
//!   QUIC DATAGRAM
//!     -> HTTP Datagram [Quarter Stream ID(varint)]  <- h3-datagram 负责
//!       -> Context ID(varint=0) + UDP payload        <- 本模块负责
//!
//! CONNECT-UDP 请求使用 Extended CONNECT + :protocol: connect-udp，
//! URI 形如 /.well-known/masque/udp/{host}/{port}/

use crate::Target;
use anyhow::{bail, Context, Result};
use bytes::{BufMut, Bytes};
use h3::ext::Protocol;
use http::Request;

/// CONNECT-UDP 的 URI 路径前缀
const CONNECT_UDP_PREFIX: &str = "/.well-known/masque/udp";

/// 单个 UDP payload 经 QUIC DATAGRAM 承载的最大长度。
///
/// QUIC 初始 MTU 为 1200 字节，扣除 IP/UDP/QUIC 包头与 HTTP Datagram 封装
/// （quarter stream id + context id varint，最多约 16 字节）后，保守取 1100。
/// 超过的包不做分片，直接拒绝（QUIC DATAGRAM 本身也不可分片）。
pub const MAX_UDP_PAYLOAD: usize = 1100;

/// 构造 CONNECT-UDP 请求（Extended CONNECT）
///
/// `token`: 可选 Bearer token（服务端启用认证时必填）
pub fn build_connect_udp_request(target: &Target, token: Option<&str>) -> Result<Request<()>> {
    // 路径里的 host 需要 percent-encode（这里 MVP 只处理常见字符）
    let host = match target {
        Target::Domain(d, _) => d.clone(),
        Target::Ip(ip, _) => {
            // IPv6 需要方括号
            match ip {
                std::net::IpAddr::V6(_) => format!("[{ip}]"),
                _ => ip.to_string(),
            }
        }
    };
    let port = match target {
        Target::Domain(_, p) | Target::Ip(_, p) => *p,
    };
    let path = format!("{CONNECT_UDP_PREFIX}/{host}/{port}/");

    let mut builder = Request::builder()
        .method(http::Method::CONNECT)
        .uri(path)
        .header(http::header::HOST, "masque");
    if let Some(token) = token {
        builder = builder.header(http::header::AUTHORIZATION, crate::auth::bearer_header(token));
    }
    // RFC 8441 / 9298: :protocol 通过 h3 的 extension 传递
    builder
        .extension(Protocol::CONNECT_UDP)
        .body(())
        .context("构造 CONNECT-UDP 请求失败")
}

/// 从 CONNECT-UDP 请求的 URI 路径解析目标
///
/// 路径形如 /.well-known/masque/udp/example.com/443/
pub fn parse_connect_udp_target(path: &str) -> Result<Target> {
    let rest = path
        .strip_prefix(CONNECT_UDP_PREFIX)
        .with_context(|| format!("非 CONNECT-UDP 路径: {path}"))?;
    let rest = rest.trim_matches('/');

    // 处理 IPv6 [::1]/port 形式：先找结束方括号
    let host_port: (String, &str) = if let Some(inner) = rest.strip_prefix('[') {
        let (h, r) = inner
            .rsplit_once("]/")
            .context("非法 IPv6 CONNECT-UDP 路径")?;
        (format!("[{h}]"), r)
    } else {
        let (h, r) = rest.rsplit_once('/').context("非法 CONNECT-UDP 路径")?;
        (h.to_string(), r)
    };
    let (host, port_s) = host_port;
    let port_s = port_s.trim_matches('/');
    let port: u16 = port_s.parse().with_context(|| format!("非法端口: {port_s}"))?;

    let host = host.trim_matches('/');
    if let Some(ipv6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let ip: std::net::IpAddr = ipv6
            .parse()
            .with_context(|| format!("非法 IPv6 地址: {ipv6}"))?;
        Ok(Target::Ip(ip, port))
    } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Ok(Target::Ip(ip, port))
    } else {
        Ok(Target::Domain(host.to_string(), port))
    }
}

/// 封装 UDP payload 为 HTTP Datagram 的 payload 部分
///
/// 格式：Context ID(varint=0) + UDP payload
pub fn encode_http_datagram_payload(udp_payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(1 + udp_payload.len());
    out.put_u8(0x00); // context id = 0，varint 单字节
    out.extend_from_slice(udp_payload);
    Bytes::from(out)
}

/// 编码完整的 HTTP Datagram（含 Quarter Stream ID），用于直接经 QUIC DATAGRAM 发送。
///
/// 注意：h3-datagram 0.0.2 的 `Datagram::encode()` 存在 bug——它把 quarter stream id
/// 编码到临时 buffer 却构造了全 0 的 `EncodedDatagram`，导致所有 datagram 的
/// quarter stream id 都是 0。连接复用后第二个会话（stream 4/8/...）因此被错误路由。
/// 这里用 h3 的 VarInt 正确编码 quarter id，绕开该 bug。
pub fn encode_http_datagram(
    stream_id: h3::quic::StreamId,
    udp_payload: &[u8],
) -> Bytes {
    let quarter = h3::proto::varint::VarInt::from(stream_id) / 4;
    let mut out = Vec::with_capacity(8 + 1 + udp_payload.len());
    quarter.encode(&mut out);
    out.put_u8(0x00); // context id = 0
    out.extend_from_slice(udp_payload);
    Bytes::from(out)
}

/// 从 HTTP Datagram 的 payload 部分解出 UDP payload
pub fn decode_http_datagram_payload(payload: &[u8]) -> Result<&[u8]> {
    if payload.is_empty() {
        bail!("HTTP Datagram payload 为空");
    }
    // 解析 context id (varint)
    let first = payload[0];
    let prefix = first >> 6;
    let ctx_len = match prefix {
        0b00 => 1,
        0b01 => 2,
        0b10 => 4,
        _ => 8,
    };
    if payload.len() < ctx_len {
        bail!("HTTP Datagram context id 不完整");
    }
    // MVP 只接受 context id = 0（UDP payload）
    let context_id = match ctx_len {
        1 => first as u64 & 0x3f,
        _ => bail!("暂不支持非零/多字节 context id"),
    };
    if context_id != 0 {
        bail!("未知 context id: {context_id}");
    }
    Ok(&payload[ctx_len..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_parse_target_domain() {
        let t = parse_connect_udp_target("/.well-known/masque/udp/example.com/443/").unwrap();
        assert_eq!(t, Target::Domain("example.com".into(), 443));
    }

    #[test]
    fn test_parse_target_ipv4() {
        let t = parse_connect_udp_target("/.well-known/masque/udp/1.2.3.4/53/").unwrap();
        assert_eq!(t, Target::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 53));
    }

    #[test]
    fn test_parse_target_ipv6() {
        let t = parse_connect_udp_target("/.well-known/masque/udp/[::1]/443/").unwrap();
        assert_eq!(
            t,
            Target::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST), 443)
        );
    }

    #[test]
    fn test_datagram_payload_roundtrip() {
        let enc = encode_http_datagram_payload(b"hello udp");
        assert_eq!(enc[0], 0x00);
        assert_eq!(decode_http_datagram_payload(&enc).unwrap(), b"hello udp");
    }

    #[test]
    fn test_request_has_connect_udp_protocol() {
        let t = Target::Domain("dns.example".into(), 443);
        let req = build_connect_udp_request(&t, None).unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        assert!(req.uri().path().contains("dns.example/443"));
        assert_eq!(
            req.extensions().get::<Protocol>(),
            Some(&Protocol::CONNECT_UDP)
        );
    }

    #[test]
    fn test_request_with_token() {
        let t = Target::Domain("dns.example".into(), 443);
        let req = build_connect_udp_request(&t, Some("tk-1")).unwrap();
        assert_eq!(
            req.headers().get(http::header::AUTHORIZATION).unwrap(),
            "Bearer tk-1"
        );
    }
}

