//! masque: 一个基于 QUIC / HTTP/3 的 SOCKS5 代理（客户端 + 服务端合一）
//!
//! 架构：
//! - client: SOCKS5 入站 -> H3 CONNECT 隧道 -> 服务端
//! - server: H3 CONNECT 隧道 -> 目标服务器
//! - TunnelStream trait 抽象建流方式，便于将来切换到 CONNECT-TCP

pub mod auth;
pub mod cert;
pub mod client;
pub mod dispatch;
pub mod http_inbound;
pub mod pool;
pub mod server;
pub mod socks5;
pub mod target;
pub mod tunnel;
pub mod udp;

pub use target::Target;
pub use tunnel::{ClassicConnectStream, TunnelStream};
