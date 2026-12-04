//! masque: 基于 QUIC / HTTP/3 的代理（client + server 合一，支持分流/DNS/tproxy）

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use masque::{client, config::Config, http_inbound, ruleset, router::Router, server};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "masque", version, about = "MASQUE (HTTP/3) 代理")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 启动服务端（接受 H3 CONNECT，转发到目标）
    Server {
        /// 监听地址 (默认 0.0.0.0:4433)
        #[arg(long, default_value = "0.0.0.0:4433")]
        listen: SocketAddr,
        /// Bearer token；未设置则不启用认证
        #[arg(long)]
        token: Option<String>,
        /// PEM 证书链文件（未提供则生成自签名证书）
        #[arg(long)]
        cert: Option<PathBuf>,
        /// PEM 私钥文件
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// 启动客户端（SOCKS5 入站；-c 提供 TOML 配置则启用分流/DNS/tproxy 全家桶）
    Client {
        /// TOML 配置文件（分流、DNS、多入站）
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// SOCKS5 监听地址 (默认 127.0.0.1:1080)
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: SocketAddr,
        /// MASQUE 服务端地址 (默认 127.0.0.1:4433)
        #[arg(long, default_value = "127.0.0.1:4433")]
        server: SocketAddr,
        /// 服务端 SNI 域名 (默认 localhost)
        #[arg(long, default_value = "localhost")]
        server_name: String,
        /// Bearer token（与服务端 --token 一致）
        #[arg(long)]
        token: Option<String>,
        /// CA 证书 PEM 文件；提供后对服务端做真实验证
        #[arg(long)]
        ca: Option<PathBuf>,
        /// 连接池最大连接数 (默认 2)
        #[arg(long, default_value = "2")]
        pool_connections: usize,
        /// SOCKS5 用户名（与 --socks-pass 同时提供才启用入站认证）
        #[arg(long)]
        socks_user: Option<String>,
        /// SOCKS5 密码
        #[arg(long)]
        socks_pass: Option<String>,
    },
    /// 启动 HTTP 代理入站客户端（CONNECT + absolute-URI）
    Http {
        /// HTTP 代理监听地址 (默认 127.0.0.1:8080)
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        /// MASQUE 服务端地址 (默认 127.0.0.1:4433)
        #[arg(long, default_value = "127.0.0.1:4433")]
        server: SocketAddr,
        /// 服务端 SNI 域名 (默认 localhost)
        #[arg(long, default_value = "localhost")]
        server_name: String,
        /// Bearer token（与服务端 --token 一致）
        #[arg(long)]
        token: Option<String>,
        /// CA 证书 PEM 文件；提供后对服务端做真实验证
        #[arg(long)]
        ca: Option<PathBuf>,
        /// 连接池最大连接数 (默认 2)
        #[arg(long, default_value = "2")]
        pool_connections: usize,
    },
    /// 文本规则集 -> ARST 二进制规则集
    Convert {
        /// 输入：纯文本列表 或 sing-box JSON source
        input: PathBuf,
        /// 输出 ARST 二进制路径
        output: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // 显式安装 rustls 的 ring provider（避免 aws-lc-rs / ring 双 feature 冲突）
    let _ = rustls::crypto::ring::default_provider().install_default();

    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Server { listen, token, cert, key } => {
            server::run(server::ServerConfig { listen, token, cert, key }).await
        }
        Commands::Client {
            config,
            listen,
            server,
            server_name,
            token,
            ca,
            pool_connections,
            socks_user,
            socks_pass,
        } => match config {
            Some(path) => run_configured(Config::load(&path)?).await,
            None => {
                let socks_auth = match (socks_user, socks_pass) {
                    (Some(u), Some(p)) => Some((u, p)),
                    (None, None) => None,
                    _ => bail!("--socks-user 与 --socks-pass 必须同时提供"),
                };
                client::run(client::ClientConfig {
                    listen,
                    server,
                    server_name,
                    token,
                    ca,
                    pool_connections,
                    socks_auth,
                    router: None,
                    sniff: false,
                })
                .await
            }
        },
        Commands::Http { listen, server, server_name, token, ca, pool_connections } => {
            http_inbound::run(client::ClientConfig {
                listen,
                server,
                server_name,
                token,
                ca,
                pool_connections,
                socks_auth: None,
                router: None,
                sniff: false,
            })
            .await
        }
        Commands::Convert { input, output } => {
            let raw = std::fs::read_to_string(&input).context("读取规则集失败")?;
            let compiled = ruleset::parse_source_text(&raw)?;
            let mut out = std::fs::File::create(&output).context("创建输出失败")?;
            compiled.write_ars(&mut out)?;
            log::info!(
                "转换完成：{} 域名 / {} 后缀 / {} 条 CIDR -> {}",
                compiled.domains.len(),
                compiled.domain_suffixes.len(),
                compiled.ipv4_cidrs.len() + compiled.ipv6_cidrs.len(),
                output.display()
            );
            Ok(())
        }
    }
}

/// 解析 DNS 上游地址（IP[:port]，缺省 53）
fn parse_dns_addr(s: &str) -> Result<SocketAddr> {
    if let Ok(a) = s.parse() {
        return Ok(a);
    }
    let a: SocketAddr = format!("{s}:53").parse().context("非法 DNS 上游地址")?;
    Ok(a)
}

/// 配置驱动模式：分流 + DNS + 多入站
async fn run_configured(cfg: Config) -> Result<()> {
    let server_addr = cfg.server.address.unwrap();
    let server_name = cfg.server.sni.clone().unwrap_or_else(|| "localhost".into());
    let socks_auth = cfg
        .inbounds
        .socks_auth
        .as_ref()
        .map(|v| (v[0].clone(), v[1].clone()));

    // 加载规则集
    let mut sets = Vec::new();
    for p in &cfg.rules.direct {
        let data = std::fs::read(p).with_context(|| format!("读取规则集失败: {}", p.display()))?;
        let set = ruleset::CompiledRuleSet::load_ars(&data)
            .with_context(|| format!("加载规则集失败: {}", p.display()))?;
        log::info!("[分流] 规则集 {} 已加载", p.display());
        sets.push(set);
    }
    log::info!("[分流] 共 {} 个规则集；未命中 → masque 出站", sets.len());
    let router = Arc::new(Router::new(sets, Duration::from_secs(300)));

    let client_cfg = client::ClientConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        server: server_addr,
        server_name,
        token: cfg.server.token.clone(),
        ca: cfg.server.ca.clone(),
        pool_connections: cfg.server.pool.unwrap_or(2),
        socks_auth,
        router: Some(router.clone()),
        sniff: cfg.sniff.enable,
    };

    let pool = Arc::new(masque::pool::H3Pool::new(client_cfg));
    let mut tasks: Vec<tokio::task::JoinHandle<Result<()>>> = Vec::new();

    // SOCKS5 入站
    if let Some(addr) = cfg.inbounds.socks5 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move { client::run_with_pool(addr, &pool).await }));
    }
    // HTTP 入站
    if let Some(addr) = cfg.inbounds.http {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move { http_inbound::run_with_pool(addr, &pool).await }));
    }
    // tproxy 入站
    if let Some(addr) = cfg.inbounds.tproxy {
        let pool = pool.clone();
        let router = router.clone();
        let sniff = cfg.sniff.enable;
        tasks.push(tokio::spawn(async move {
            masque::tproxy::run_tproxy(addr, pool, router, sniff).await
        }));
    }
    // DNS 服务
    if let Some(listen) = cfg.dns.listen {
        let direct = parse_dns_addr(cfg.dns.direct.as_deref().unwrap_or("223.5.5.5"))?;
        let proxy = parse_dns_addr(cfg.dns.proxy.as_deref().unwrap_or("8.8.8.8"))?;
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            masque::dns_server::run_dns_server(listen, direct, proxy, pool, router).await
        }));
    }

    if tasks.is_empty() {
        bail!("配置未启用任何入站（inbounds.socks5 / http / tproxy / dns.listen 至少一项）");
    }

    log::info!(
        "[masque] 已启动：{} 个入站，上游 {}",
        tasks.len(),
        server_addr
    );
    for t in tasks {
        if let Err(e) = t.await? {
            bail!("任务失败: {e:#}");
        }
    }
    Ok(())
}
