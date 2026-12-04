//! masque: 基于 QUIC / HTTP/3 的 SOCKS5 代理（client + server 合一）

use anyhow::Result;
use clap::{Parser, Subcommand};
use masque::{client, http_inbound, server};
use std::net::SocketAddr;

#[derive(Parser)]
#[command(name = "masque", version, about = "MASQUE (HTTP/3) SOCKS5 代理")]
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
        cert: Option<std::path::PathBuf>,
        /// PEM 私钥文件
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
    /// 启动客户端（SOCKS5 入站）
    Client {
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
        ca: Option<std::path::PathBuf>,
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
        ca: Option<std::path::PathBuf>,
        /// 连接池最大连接数 (默认 2)
        #[arg(long, default_value = "2")]
        pool_connections: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // 显式安装 rustls 的 ring provider（避免 aws-lc-rs / ring 双 feature 冲突）
    let _ = rustls::crypto::ring::default_provider().install_default();

    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Server {
            listen,
            token,
            cert,
            key,
        } => {
            server::run(server::ServerConfig {
                listen,
                token,
                cert,
                key,
            })
            .await
        }
        Commands::Client {
            listen,
            server,
            server_name,
            token,
            ca,
            pool_connections,
            socks_user,
            socks_pass,
        } => {
            let socks_auth = match (socks_user, socks_pass) {
                (Some(u), Some(p)) => Some((u, p)),
                (None, None) => None,
                _ => anyhow::bail!("--socks-user 与 --socks-pass 必须同时提供"),
            };
            client::run(client::ClientConfig {
                listen,
                server,
                server_name,
                token,
                ca,
                pool_connections,
                socks_auth,
            })
            .await
        }
        Commands::Http {
            listen,
            server,
            server_name,
            token,
            ca,
            pool_connections,
        } => {
            http_inbound::run(client::ClientConfig {
                listen,
                server,
                server_name,
                token,
                ca,
                pool_connections,
                socks_auth: None,
            })
            .await
        }
    }
}
