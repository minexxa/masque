//! 分流引擎：域名/IP → Verdict（direct / masque），含 IP→域名反查缓存。
//!
//! 规则语义：命中任一直连规则集 → direct；其余 → masque（默认出站）。
//! IP 目标先查 DNS 反查缓存拿域名，再用域名参与匹配；缓存未命中则按 CIDR。

use crate::ruleset::CompiledRuleSet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Direct,
    Masque,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Direct => "direct",
            Verdict::Masque => "masque",
        }
    }
}

/// IP→域名 反查缓存条目
struct NameEntry {
    domain: String,
    expire: Instant,
}

/// 分流器
pub struct Router {
    sets: Vec<CompiledRuleSet>,
    /// DNS 解析结果 IP→域名（TTL 缓存）
    names: Mutex<HashMap<IpAddr, NameEntry>>,
    /// 缓存条目 TTL（跟随 DNS 回包 TTL，上限取此值）
    name_ttl: Duration,
}

const NAME_CACHE_MAX: usize = 65_536;

impl Router {
    pub fn new(sets: Vec<CompiledRuleSet>, name_ttl: Duration) -> Self {
        Self {
            sets,
            names: Mutex::new(HashMap::new()),
            name_ttl,
        }
    }

    /// 记录 DNS 解析结果（供后续 IP 流量反查域名）
    pub fn record_ip(&self, ip: IpAddr, domain: &str, ttl: Duration) {
        if ip.is_loopback() || ip.is_unspecified() {
            return;
        }
        let ttl = ttl.min(self.name_ttl);
        let mut m = self.names.lock().unwrap();
        if m.len() >= NAME_CACHE_MAX {
            // 简单清理：丢弃全部过期条目，仍满则清空
            let now = Instant::now();
            m.retain(|_, e| e.expire > now);
            if m.len() >= NAME_CACHE_MAX {
                m.clear();
            }
        }
        m.insert(
            ip,
            NameEntry {
                domain: domain.to_string(),
                expire: Instant::now() + ttl,
            },
        );
    }

    /// 反查域名
    pub fn lookup_ip(&self, ip: IpAddr) -> Option<String> {
        let mut m = self.names.lock().unwrap();
        let e = m.get(&ip)?;
        if e.expire <= Instant::now() {
            m.remove(&ip);
            return None;
        }
        Some(e.domain.clone())
    }

    /// 分流决策：host（域名，可来自 SOCKS5/HTTP/嗅探/DNS 反查）+ 目标 IP
    pub fn decide(&self, host: Option<&str>, ip: Option<IpAddr>) -> Verdict {
        // 1. 域名匹配
        if let Some(h) = host {
            if self.sets.iter().any(|s| s.matches_domain(h)) {
                return Verdict::Direct;
            }
        }
        // 2. IP CIDR 匹配
        if let Some(ip) = ip {
            if self.sets.iter().any(|s| s.matches_ip(ip)) {
                return Verdict::Direct;
            }
        }
        Verdict::Masque
    }

    /// 带反查的完整决策：host 缺失时先尝试从 IP 反查
    pub fn decide_with_lookup(&self, host: Option<&str>, ip: Option<IpAddr>) -> Verdict {
        let host = match host {
            Some(h) => Some(h.to_string()),
            None => ip.and_then(|ip| self.lookup_ip(ip)),
        };
        self.decide(host.as_deref(), ip)
    }

    pub fn rule_count(&self) -> usize {
        self.sets.iter().map(|s| s.ip_rule_count()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ruleset::parse_source_text;

    fn router() -> Router {
        let raw = parse_source_text("cn\ninternal.net\n10.0.0.0/8\n").unwrap();
        let mut buf = Vec::new();
        raw.write_ars(&mut buf).unwrap();
        Router::new(vec![CompiledRuleSet::load_ars(&buf).unwrap()], Duration::from_secs(60))
    }

    #[test]
    fn verdicts() {
        let r = router();
        assert_eq!(r.decide(Some("www.cn"), None), Verdict::Direct);
        assert_eq!(r.decide(Some("internal.net"), None), Verdict::Direct);
        assert_eq!(r.decide(None, Some("10.1.2.3".parse().unwrap())), Verdict::Direct);
        assert_eq!(r.decide(Some("google.com"), None), Verdict::Masque);
        assert_eq!(r.decide(None, Some("8.8.8.8".parse().unwrap())), Verdict::Masque);
    }

    #[test]
    fn name_lookup() {
        let r = router();
        r.record_ip("1.2.3.4".parse().unwrap(), "site.cn", Duration::from_secs(30));
        // IP 本身不在 CIDR，但反查出 .cn 域名 → direct
        assert_eq!(
            r.decide_with_lookup(None, Some("1.2.3.4".parse().unwrap())),
            Verdict::Direct
        );
        assert_eq!(
            r.decide_with_lookup(None, Some("9.9.9.9".parse().unwrap())),
            Verdict::Masque
        );
    }
}
