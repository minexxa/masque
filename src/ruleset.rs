//! ARST 二进制规则集：加载、匹配与转换（与 silk 工具链兼容）。
//!
//! 格式（复用 silk 的 `--convert-ruleset` 输出）：
//!   魔数 "ARST" + version + section 列表：
//!   - SEC_DOMAIN_FST (0x05)：完整域名（反转标签）的 FST Set
//!   - SEC_SUFFIX_FST (0x06)：域名后缀（反转 + 末尾'.'）的 FST Set
//!   - SEC_V4 (0x10)：IPv4 CIDR 平铺（4 字节地址 + 1 字节前缀）
//!   - SEC_V6 (0x11)：IPv6 CIDR 平铺（16 字节地址 + 1 字节前缀）
//!
//! 匹配语义：域名 D 命中 ⟺ D 是 domain 集合精确成员，或存在后缀 S 使
//! D == S / D 以 ".S" 结尾；IP 命中 ⟺ 落在任一 CIDR 内。
//! 另支持文本规则集（纯列表 / sing-box JSON）用于运行时小集合与离线转换。

use anyhow::{bail, Context, Result};
use fst::SetBuilder;
use serde::Deserialize;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

const MAGIC: [u8; 4] = *b"ARST";
const VERSION: u8 = 0x01;
const SEC_DOMAIN_FST: u8 = 0x05;
const SEC_SUFFIX_FST: u8 = 0x06;
const SEC_V4: u8 = 0x10;
const SEC_V6: u8 = 0x11;

/// 编译后的规则集（可执行匹配）
pub struct CompiledRuleSet {
    domains: fst::Set<Vec<u8>>,
    suffixes: fst::Set<Vec<u8>>,
    ipv4_cidrs: Vec<(Ipv4Addr, u8)>,
    ipv6_cidrs: Vec<(Ipv6Addr, u8)>,
}

impl CompiledRuleSet {
    /// 加载 ARST 二进制
    pub fn load_ars(data: &[u8]) -> Result<Self> {
        const HEADER: usize = 14;
        const SEC_HEADER: usize = 9;
        if data.len() < HEADER || data[0..4] != MAGIC {
            bail!("不是 ARST 规则集（魔数不符）");
        }
        if data[4] != VERSION {
            bail!("不支持的 ARST 版本 {}", data[4]);
        }
        let sections = u32::from_le_bytes(data[6..10].try_into().unwrap()) as usize;
        let mut off = HEADER;
        let (mut domains, mut suffixes) = (None, None);
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for _ in 0..sections {
            if off + SEC_HEADER > data.len() {
                bail!("ARST section 头被截断");
            }
            let ty = data[off];
            let len = u32::from_le_bytes(data[off + 5..off + 9].try_into().unwrap()) as usize;
            off += SEC_HEADER;
            if off + len > data.len() {
                bail!("ARST section 体被截断");
            }
            let body = &data[off..off + len];
            match ty {
                SEC_DOMAIN_FST => domains = Some(fst::Set::new(body.to_vec())?),
                SEC_SUFFIX_FST => suffixes = Some(fst::Set::new(body.to_vec())?),
                SEC_V4 => {
                    for c in body.as_chunks::<5>().0 {
                        v4.push((Ipv4Addr::new(c[0], c[1], c[2], c[3]), c[4]));
                    }
                }
                SEC_V6 => {
                    for c in body.as_chunks::<17>().0 {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(&c[..16]);
                        v6.push((Ipv6Addr::from(o), c[16]));
                    }
                }
                _ => {}
            }
            off += len;
        }
        Ok(Self {
            domains: domains.unwrap_or_else(|| fst::Set::default()),
            suffixes: suffixes.unwrap_or_else(|| fst::Set::default()),
            ipv4_cidrs: v4,
            ipv6_cidrs: v6,
        })
    }

    /// 域名匹配（小写化后查 domain FST 与 suffix FST）
    pub fn matches_domain(&self, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        // 精确匹配：反转标签
        if self.domains.contains(domain_to_fst_key(&d).as_bytes()) {
            return true;
        }
        // 后缀匹配：对 D 的每个父后缀 S，查 rev(S)+'.' 是否存在
        let labels: Vec<&str> = d.split('.').collect();
        for i in 0..labels.len() {
            // 后缀 = labels[i..]，反转 + '.'
            let mut key = String::with_capacity(d.len() + 1);
            for l in labels[i..].iter().rev() {
                key.push_str(l);
                key.push('.');
            }
            if self.suffixes.contains(key.as_bytes()) {
                return true;
            }
        }
        false
    }

    /// IP 匹配 CIDR 列表
    pub fn matches_ip(&self, ip: std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(ip) => self
                .ipv4_cidrs
                .iter()
                .any(|(net, p)| u32::from(ip) & mask_v4(*p) == u32::from(*net) & mask_v4(*p)),
            std::net::IpAddr::V6(ip) => self.ipv6_cidrs.iter().any(|(net, p)| {
                u128::from(ip) & mask_v6(*p) == u128::from(*net) & mask_v6(*p)
            }),
        }
    }

    pub fn ip_rule_count(&self) -> usize {
        self.ipv4_cidrs.len() + self.ipv6_cidrs.len()
    }
}

fn mask_v4(p: u8) -> u32 {
    if p == 0 {
        0
    } else {
        u32::MAX << (32 - p)
    }
}

fn mask_v6(p: u8) -> u128 {
    if p == 0 {
        0
    } else {
        u128::MAX << (128 - p)
    }
}

// ---------- ARST 写入（离线转换用） ----------

/// 未编译的规则条目集合
#[derive(Debug, Default)]
pub struct RawRuleSet {
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub ipv4_cidrs: Vec<(Ipv4Addr, u8)>,
    pub ipv6_cidrs: Vec<(Ipv6Addr, u8)>,
}

impl RawRuleSet {
    /// 写成 ARST 二进制
    pub fn write_ars<W: Write>(&self, w: &mut W) -> Result<()> {
        let domain_keys: Vec<String> = self.domains.iter().map(|d| domain_to_fst_key(d)).collect();
        let suffix_keys: Vec<String> = self
            .domain_suffixes
            .iter()
            .map(|d| suffix_to_fst_key(d))
            .collect();
        let domain_fst = build_set(&domain_keys)?;
        let suffix_fst = build_set(&suffix_keys)?;
        let mut v4 = Vec::with_capacity(self.ipv4_cidrs.len() * 5);
        for (a, p) in &self.ipv4_cidrs {
            v4.extend_from_slice(&a.octets());
            v4.push(*p);
        }
        let mut v6 = Vec::with_capacity(self.ipv6_cidrs.len() * 17);
        for (a, p) in &self.ipv6_cidrs {
            v6.extend_from_slice(&a.octets());
            v6.push(*p);
        }
        let sections: Vec<(u8, usize, Vec<u8>)> = [
            (SEC_DOMAIN_FST, self.domains.len(), domain_fst),
            (SEC_SUFFIX_FST, self.domain_suffixes.len(), suffix_fst),
            (SEC_V4, self.ipv4_cidrs.len(), v4),
            (SEC_V6, self.ipv6_cidrs.len(), v6),
        ]
        .into_iter()
        .filter(|(_, _, data)| !data.is_empty())
        .collect();

        w.write_all(&MAGIC)?;
        w.write_all(&[VERSION])?;
        w.write_all(&[0x00])?;
        w.write_all(&(sections.len() as u32).to_le_bytes())?;
        w.write_all(&[0u8; 4])?;
        for (ty, count, data) in &sections {
            w.write_all(&[*ty])?;
            w.write_all(&(*count as u32).to_le_bytes())?;
            w.write_all(&(data.len() as u32).to_le_bytes())?;
            w.write_all(data)?;
        }
        Ok(())
    }
}

/// 反转标签："a.b.c" -> "c.b.a"
fn domain_to_fst_key(domain: &str) -> String {
    let mut labels: Vec<&str> = domain.split('.').filter(|s| !s.is_empty()).collect();
    labels.reverse();
    labels.join(".")
}

/// 后缀键：反转 + 末尾 '.'
fn suffix_to_fst_key(suffix: &str) -> String {
    let mut key = domain_to_fst_key(suffix);
    if !key.is_empty() {
        key.push('.');
    }
    key
}

fn build_set(keys: &[String]) -> Result<Vec<u8>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let mut sorted = keys.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut builder = SetBuilder::memory();
    for k in &sorted {
        builder.insert(k.as_bytes()).map_err(|e| anyhow::anyhow!("fst insert: {e}"))?;
    }
    builder.into_inner().map_err(|e| anyhow::anyhow!("fst finish: {e}"))
}

// ---------- 文本规则集解析（转换源） ----------

/// 解析文本规则集（纯列表 或 sing-box JSON source）为 RawRuleSet
pub fn parse_source_text(text: &str) -> Result<RawRuleSet> {
    let t = text.trim_start();
    if t.starts_with('{') {
        compile_singbox_json(text)
    } else {
        compile_list_text(text)
    }
}

/// 纯列表：每行一个域名后缀或 CIDR，# 开头为注释
fn compile_list_text(text: &str) -> Result<RawRuleSet> {
    let mut out = RawRuleSet::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let value = line.strip_prefix("+.").unwrap_or(line);
        if value.contains('/') {
            push_cidr(&mut out, value);
        } else {
            push_suffix(&mut out, value.trim_start_matches('.'));
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
struct SingboxSourceFile {
    #[serde(default)]
    rules: Vec<SingboxRule>,
}

#[derive(Deserialize)]
struct SingboxRule {
    #[serde(default)]
    domain: Vec<String>,
    #[serde(default)]
    domain_suffix: Vec<String>,
    #[serde(default)]
    ip_cidr: Vec<String>,
}

fn compile_singbox_json(src: &str) -> Result<RawRuleSet> {
    let file: SingboxSourceFile =
        serde_json::from_str(src).context("解析 sing-box 规则集 JSON 失败")?;
    let mut out = RawRuleSet::default();
    for rule in &file.rules {
        for d in &rule.domain {
            push_suffix(&mut out, d.trim_start_matches('.'));
        }
        for d in &rule.domain_suffix {
            push_suffix(&mut out, d.trim_start_matches('.'));
        }
        for c in &rule.ip_cidr {
            push_cidr(&mut out, c);
        }
    }
    Ok(out)
}

fn push_suffix(out: &mut RawRuleSet, s: &str) {
    let v = s.trim_matches('.').to_ascii_lowercase();
    if !v.is_empty() {
        out.domain_suffixes.push(v);
    }
}

fn push_cidr(out: &mut RawRuleSet, cidr: &str) {
    if let Ok((v4, p)) = parse_v4_cidr(cidr) {
        out.ipv4_cidrs.push((v4, p));
    } else if let Ok((v6, p)) = parse_v6_cidr(cidr) {
        out.ipv6_cidrs.push((v6, p));
    } else if let Ok(v4) = cidr.parse::<Ipv4Addr>() {
        out.ipv4_cidrs.push((v4, 32));
    } else if let Ok(v6) = cidr.parse::<Ipv6Addr>() {
        out.ipv6_cidrs.push((v6, 128));
    } else {
        log::warn!("跳过非法 CIDR: {cidr}");
    }
}

fn parse_v4_cidr(s: &str) -> Result<(Ipv4Addr, u8)> {
    let (addr, pref) = s.split_once('/').ok_or_else(|| anyhow::anyhow!("缺 /"))?;
    Ok((addr.parse()?, pref.parse()?))
}

fn parse_v6_cidr(s: &str) -> Result<(Ipv6Addr, u8)> {
    let (addr, pref) = s.split_once('/').ok_or_else(|| anyhow::anyhow!("缺 /"))?;
    Ok((addr.parse()?, pref.parse()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_match() {
        let src = "# comment\ncn\nexample.com\n1.2.3.0/24\n2001:db8::/32\n";
        let raw = parse_source_text(src).unwrap();
        let mut buf = Vec::new();
        raw.write_ars(&mut buf).unwrap();
        let set = CompiledRuleSet::load_ars(&buf).unwrap();

        assert!(set.matches_domain("foo.cn"));
        assert!(set.matches_domain("CN."));
        assert!(set.matches_domain("www.example.com"));
        assert!(set.matches_domain("example.com"));
        assert!(!set.matches_domain("evilcn.com"));
        assert!(!set.matches_domain("notcn.org"));

        assert!(set.matches_ip("1.2.3.44".parse().unwrap()));
        assert!(!set.matches_ip("1.2.4.44".parse().unwrap()));
        assert!(set.matches_ip("2001:db8::1".parse().unwrap()));
        assert!(!set.matches_ip("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn singbox_json() {
        let src = r#"{"version":1,"rules":[{"domain_suffix":["google.com"],"ip_cidr":["8.8.8.0/24"]}]}"#;
        let raw = parse_source_text(src).unwrap();
        let mut buf = Vec::new();
        raw.write_ars(&mut buf).unwrap();
        let set = CompiledRuleSet::load_ars(&buf).unwrap();
        assert!(set.matches_domain("mail.google.com"));
        assert!(set.matches_ip("8.8.8.8".parse().unwrap()));
    }
}
