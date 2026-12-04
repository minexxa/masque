//! UDP DNS 服务：按查询域名的分流双上游。
//!
//! - 查询域名命中直连规则集 → 直连 DNS（本地 UDP 直接查）
//! - 其余 → 代理 DNS（查询经 masque CONNECT-UDP 隧道出站）
//! - 回包中的 A/AAAA 记录写入 Router 的 IP→域名反查缓存
//!
//! 最小 DNS 消息解析（qname 提取 / answer IP 提取），不依赖 DNS 库。

use crate::pool::H3Pool;
use crate::router::{Router, Verdict};
use crate::{Target, UdpFlowTarget};
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// 运行 UDP DNS 服务
pub async fn run_dns_server(
    listen: SocketAddr,
    direct_upstream: SocketAddr,
    proxy_upstream: SocketAddr,
    pool: Arc<H3Pool>,
    router: Arc<Router>,
) -> Result<()> {
    let sock = Arc::new(UdpSocket::bind(listen).await.context("绑定 DNS 监听失败")?);
    log::info!(
        "[DNS 服务] 监听 {listen}，直连上游 {direct_upstream}，代理上游 {proxy_upstream}（经 masque）"
    );
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("[DNS 服务] recv 失败: {e}");
                continue;
            }
        };
        let query = buf[..n].to_vec();
        let sock = sock.clone();
        let router = router.clone();
        let pool = pool.clone();
        tokio::spawn(async move {
            if let Err(e) = answer(&sock, &query, peer, direct_upstream, proxy_upstream, &pool, &router).await {
                log::debug!("[DNS 服务] {peer} 查询失败: {e:#}");
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn answer(
    sock: &UdpSocket,
    query: &[u8],
    peer: SocketAddr,
    direct_upstream: SocketAddr,
    proxy_upstream: SocketAddr,
    pool: &Arc<H3Pool>,
    router: &Router,
) -> Result<()> {
    let qname = parse_qname(query);
    let verdict = match &qname {
        Some(name) => router.decide(Some(name), None),
        None => Verdict::Masque,
    };

    let resp = match verdict {
        Verdict::Direct => {
            log::debug!("[DNS 服务] {qname:?} -> direct 上游");
            query_direct(direct_upstream, query).await?
        }
        Verdict::Masque => {
            log::debug!("[DNS 服务] {qname:?} -> 代理上游（经 masque）");
            query_via_masque(pool, proxy_upstream, query).await?
        }
    };

    // 记录解析结果供连接分流反查
    if let Some(name) = &qname {
        for (ip, ttl) in extract_answer_ips(&resp) {
            router.record_ip(ip, name, ttl);
        }
    }

    sock.send_to(&resp, peer).await?;
    Ok(())
}

/// 直连上游查询：临时 socket，收发一个来回
async fn query_direct(upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(upstream).await.map_err(anyhow::Error::from).context("连接直连 DNS 失败")?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 65535];
    let n = tokio::time::timeout(QUERY_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("直连 DNS 查询超时"))??;
    Ok(buf[..n].to_vec())
}

/// 代理上游查询：经 masque CONNECT-UDP 隧道
async fn query_via_masque(
    pool: &Arc<H3Pool>,
    upstream: SocketAddr,
    query: &[u8],
) -> Result<Vec<u8>> {
    let target = Target::Ip(upstream.ip(), upstream.port());
    let mut flow = UdpFlowTarget::open(pool, &target).await?;
    flow.send(query).await?;
    let resp = tokio::time::timeout(QUERY_TIMEOUT, flow.recv())
        .await
        .map_err(|_| anyhow::anyhow!("代理 DNS 查询超时"))?
        .ok_or_else(|| anyhow::anyhow!("代理 DNS 隧道已关"))??;
    Ok(resp)
}

// ---------- 最小 DNS 消息解析 ----------

/// 提取查询的 qname（第一个 question）
pub fn parse_qname(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let mut labels = Vec::new();
    let mut i = 12usize;
    loop {
        if i >= packet.len() {
            return None;
        }
        let l = packet[i] as usize;
        if l == 0 {
            break;
        }
        // 高两位 11 = 压缩指针（question 里不应出现）
        if l & 0xC0 != 0 {
            return None;
        }
        i += 1;
        if i + l > packet.len() {
            return None;
        }
        match std::str::from_utf8(&packet[i..i + l]) {
            Ok(s) => labels.push(s.to_ascii_lowercase()),
            Err(_) => return None,
        }
        i += l;
    }
    if labels.is_empty() {
        return None;
    }
    Some(labels.join("."))
}

/// 从应答中提取 A/AAAA 记录 (ip, ttl)。跳过压缩指针形式的 owner name。
pub fn extract_answer_ips(resp: &[u8]) -> Vec<(std::net::IpAddr, Duration)> {
    let mut out = Vec::new();
    if resp.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut i = 12usize;
    // 跳过 question 区
    for _ in 0..qd {
        i = match skip_name(resp, i) {
            Some(v) => v + 4, // qtype + qclass
            None => return out,
        };
    }
    // 遍历 answer 区
    for _ in 0..an {
        i = match skip_name(resp, i) {
            Some(v) => v,
            None => return out,
        };
        if i + 10 > resp.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([resp[i], resp[i + 1]]);
        let ttl = u32::from_be_bytes(resp[i + 4..i + 8].try_into().unwrap());
        let rdlen = u16::from_be_bytes([resp[i + 8], resp[i + 9]]) as usize;
        i += 10;
        if i + rdlen > resp.len() {
            return out;
        }
        let rdata = &resp[i..i + rdlen];
        match rtype {
            1 if rdlen == 4 => {
                let mut o = [0u8; 4];
                o.copy_from_slice(rdata);
                out.push((std::net::IpAddr::V4(o.into()), Duration::from_secs(ttl as u64)))
            }
            28 if rdlen == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rdata);
                out.push((std::net::IpAddr::V6(o.into()), Duration::from_secs(ttl as u64)))
            }
            _ => {}
        }
        i += rdlen;
    }
    out
}

/// 跳过一个域名（处理压缩指针：指针指向的名字按 2 字节结束）
fn skip_name(packet: &[u8], mut i: usize) -> Option<usize> {
    loop {
        if i >= packet.len() {
            return None;
        }
        let l = packet[i] as usize;
        if l & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        if l == 0 {
            return Some(i + 1);
        }
        i += 1 + l;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(name: &str) -> Vec<u8> {
        let mut p = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0, 1, 0, 1]); // A IN
        p
    }

    #[test]
    fn qname_roundtrip() {
        assert_eq!(parse_qname(&build_query("www.example.com")).as_deref(), Some("www.example.com"));
        assert_eq!(parse_qname(&build_query("a.cn")), Some("a.cn".to_string()));
        assert_eq!(parse_qname(&[0, 1]), None);
        assert_eq!(parse_qname(&build_query("x")), Some("x".to_string()));
    }

    #[test]
    fn answer_ips() {
        // header + question a.cn A + answer a.cn A 1.2.3.4 ttl 300
        let mut p = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        for label in ["a", "cn"] {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0, 1, 0, 1]);
        p.push(1); p.extend_from_slice(b"a"); p.push(2); p.extend_from_slice(b"cn"); p.push(0);
        p.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
        let ips = extract_answer_ips(&p);
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0].0, "1.2.3.4".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(ips[0].1, Duration::from_secs(300));
    }
}
