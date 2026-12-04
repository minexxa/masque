//! 目标地址解析：支持 SOCKS5 的域名 / IPv4 / IPv6 三种形式

use anyhow::{bail, Context, Result};
use std::net::{IpAddr, SocketAddr};

/// 代理目标地址（域名或 IP + 端口）
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    Domain(String, u16),
    Ip(IpAddr, u16),
}

impl Target {
    /// 解析为具体的 SocketAddr（仅 IP 形式可直接解析，域名需 DNS）
    pub async fn resolve(&self) -> Result<SocketAddr> {
        match self {
            Target::Ip(ip, port) => Ok(SocketAddr::new(*ip, *port)),
            Target::Domain(domain, port) => {
                let addrs = tokio::net::lookup_host((domain.as_str(), *port))
                    .await
                    .with_context(|| format!("DNS 解析失败: {domain}"))?;
                addrs
                    .into_iter()
                    .next()
                    .with_context(|| format!("无解析结果: {domain}"))
            }
        }
    }

    /// 用于日志的可读描述
    /// 从 SocketAddr 构造（tproxy / UDP 目标）
    pub fn from_ip(addr: std::net::SocketAddr) -> Self {
        Target::Ip(addr.ip(), addr.port())
    }

    pub fn display(&self) -> String {
        self.authority()
    }

    /// 用于 H3 CONNECT 请求的 authority 头
    pub fn authority(&self) -> String {
        match self {
            Target::Domain(d, p) => format!("{d}:{p}"),
            Target::Ip(ip, p) => format!("{ip}:{p}"),
        }
    }

    /// 从 authority 字符串反序列化（服务端用）
    pub fn from_authority(s: &str) -> Result<Self> {
        // 支持 IPv6 带方括号的形式 [::1]:8080
        if let Some(rest) = s.strip_prefix('[') {
            let (ip, port) = rest
                .rsplit_once("]:")
                .with_context(|| format!("非法 IPv6 authority: {s}"))?;
            let ip: IpAddr = ip.parse().with_context(|| format!("非法 IPv6 地址: {ip}"))?;
            let port: u16 = port.parse().with_context(|| format!("非法端口: {port}"))?;
            return Ok(Target::Ip(ip, port));
        }

        let (host, port) = s
            .rsplit_once(':')
            .with_context(|| format!("非法 authority: {s}"))?;
        let port: u16 = port.parse().with_context(|| format!("非法端口: {port}"))?;

        match host.parse::<IpAddr>() {
            Ok(ip) => Ok(Target::Ip(ip, port)),
            Err(_) => {
                if host.is_empty() {
                    bail!("空主机名")
                }
                Ok(Target::Domain(host.to_string(), port))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_authority_domain() {
        assert_eq!(
            Target::from_authority("example.com:443").unwrap(),
            Target::Domain("example.com".into(), 443)
        );
    }

    #[test]
    fn test_from_authority_ipv4() {
        assert_eq!(
            Target::from_authority("1.2.3.4:8080").unwrap(),
            Target::Ip(IpAddr::from([1, 2, 3, 4]), 8080)
        );
    }

    #[test]
    fn test_from_authority_ipv6() {
        assert_eq!(
            Target::from_authority("[::1]:443").unwrap(),
            Target::Ip(IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]), 443)
        );
    }
}
