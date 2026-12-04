//! masque: 一个基于 QUIC / HTTP/3 的 SOCKS5 代理（客户端 + 服务端合一）
//!
//! 架构：
//! - client: SOCKS5 入站 -> H3 CONNECT 隧道 -> 服务端
//! - server: H3 CONNECT 隧道 -> 目标服务器
//! - TunnelStream trait 抽象建流方式，便于将来切换到 CONNECT-TCP

pub mod auth;
pub mod cert;
pub mod client;
pub mod config;
pub mod dispatch;
pub mod dns_server;
pub mod http_inbound;
pub mod pool;
pub mod router;
pub mod ruleset;
pub mod server;
pub mod sniffer;
pub mod socks5;
pub mod target;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod tproxy;
pub mod tunnel;
pub mod udp;

pub use client::UdpFlowTarget;
pub use router::{Router, Verdict};
pub use target::Target;

pub use tunnel::{ClassicConnectStream, TunnelStream};
