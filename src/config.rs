//! TOML 配置文件（-c config.toml）：服务端 / DNS / 嗅探 / 规则 / 入站。

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

/// 完整配置
#[derive(Debug, Clone, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub server: ServerSection,
    #[serde(default)]
    pub dns: DnsSection,
    #[serde(default)]
    pub sniff: SniffSection,
    #[serde(default)]
    pub rules: RulesSection,
    #[serde(default)]
    pub inbounds: InboundSection,
    #[serde(default)]
    pub general: GeneralSection,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct GeneralSection {
    /// 日志等级：off/error/warn/info/debug（RUST_LOG 优先）
    pub log: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ServerSection {
    /// MASQUE 服务端地址（host:port）
    pub address: Option<SocketAddr>,
    /// SNI 域名（服务端证书域名）
    pub sni: Option<String>,
    /// Bearer token
    pub token: Option<String>,
    /// CA 证书（真实验证；缺省跳过校验）
    pub ca: Option<PathBuf>,
    /// 连接池上限（默认 2）
    pub pool: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DnsSection {
    /// DNS 监听地址（UDP）；不配置则不启动 DNS 服务
    pub listen: Option<SocketAddr>,
    /// 直连 DNS 上游（IP[:port]，默认 53）
    pub direct: Option<String>,
    /// 代理 DNS 上游（IP[:port] 或 [IPv6]:port，默认 53；查询经 masque 出站）
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SniffSection {
    /// 是否启用嗅探（TLS SNI / HTTP Host / QUIC SNI）
    #[serde(default = "default_true")]
    pub enable: bool,
    /// 嗅探窗口（毫秒，等首包）
    pub timeout_ms: Option<u64>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RulesSection {
    /// 直连规则集（ARST 二进制路径；可多个）。命中 → direct，其余 → masque
    #[serde(default)]
    pub direct: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct InboundSection {
    /// SOCKS5 监听（不配则不启动）
    pub socks5: Option<SocketAddr>,
    /// HTTP 代理监听（不配则不启动）
    pub http: Option<SocketAddr>,
    /// tproxy 监听（需 CAP_NET_ADMIN；不配则不启动）
    pub tproxy: Option<SocketAddr>,
    /// SOCKS5 用户名密码认证（[user, pass]）
    pub socks_auth: Option<Vec<String>>,
}

impl Config {
    /// 从文件加载并校验
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("读取配置文件失败: {}", path.display()))?;
        let cfg: Config = toml::from_str(&raw).context("解析 TOML 配置失败")?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.server.address.is_none() {
            bail!("配置缺少 [server].address（MASQUE 服务端地址）");
        }
        for p in &self.rules.direct {
            if !p.exists() {
                bail!("规则集文件不存在: {}", p.display());
            }
        }
        if let Some(a) = &self.inbounds.socks_auth {
            if a.len() != 2 {
                bail!("inbounds.socks_auth 需要 [用户名, 密码] 两项");
            }
        }
        Ok(())
    }
}
