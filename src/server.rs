//! 服务端：监听 QUIC/HTTP3，接受经典 CONNECT 与 CONNECT-UDP，转发到目标

use crate::{auth, cert, dispatch::DatagramDispatcher, udp, Target};
use anyhow::{bail, Context, Result};
use bytes::{Buf, Bytes};
use h3::ext::Protocol;
use h3::quic::OpenStreams;
use h3::server::RequestStream;
use h3_datagram::datagram_handler::HandleDatagramsExt;
use h3_quinn::Connection as H3QuinnConnection;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

pub struct ServerConfig {
    pub listen: SocketAddr,
    /// Bearer token；None 表示不启用认证
    pub token: Option<String>,
    /// PEM 证书链；None 时生成自签名证书
    pub cert: Option<PathBuf>,
    /// PEM 私钥
    pub key: Option<PathBuf>,
}

/// h3-quinn 的双向流类型（buffer 锁定为 Bytes）
type QuinnBidiStream = <H3QuinnConnection as OpenStreams<Bytes>>::BidiStream;
type H3ServerConnection = h3::server::Connection<H3QuinnConnection, Bytes>;
type H3RequestStream = RequestStream<QuinnBidiStream, Bytes>;

/// 运行服务端
pub async fn run(config: ServerConfig) -> Result<()> {
    let (cert_chain, key) = match (&config.cert, &config.key) {
        (Some(cert_path), Some(key_path)) => {
            log::info!("[H3 服务端] 使用真实证书 {} / {}", cert_path.display(), key_path.display());
            cert::load_server_identity(cert_path, key_path)?
        }
        _ => {
            log::info!("[H3 服务端] 未提供 --cert/--key，生成自签名证书（客户端需跳过校验）");
            cert::generate_self_signed("localhost")?
        }
    };
    let tls = cert::server_config(cert_chain, key)?;
    let quic_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));

    let endpoint = quinn::Endpoint::server(quic_config, config.listen)
        .context("创建 QUIC endpoint 失败")?;
    log::info!("[H3 服务端] 监听 {}", config.listen);
    if config.token.is_some() {
        log::info!("[H3 服务端] Bearer token 认证已启用");
    } else {
        log::warn!("[H3 服务端] 未配置 --token，任何客户端均可连接");
    }

    let token = config.token;
    loop {
        let Some(incoming) = endpoint.accept().await else {
            break;
        };
        let conn = match incoming.await {
            Ok(c) => c,
            Err(e) => {
                log::warn!("QUIC 连接建立失败: {e}");
                continue;
            }
        };
        let token = token.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(conn, token).await {
                log::warn!("连接处理出错: {e:#}");
            }
        });
    }
    Ok(())
}

async fn handle_connection(conn: quinn::Connection, token: Option<String>) -> Result<()> {
    let raw_conn = conn.clone();
    let quinn_conn = H3QuinnConnection::new(conn);
    let mut h3_conn: H3ServerConnection = h3::server::builder()
        .enable_datagram(true)
        .build(quinn_conn)
        .await?;

    // 连接级 datagram reader → 分发器：一条连接上多个 CONNECT-UDP 会话
    // 共享 reader，按 stream_id 路由，避免互相争抢串包。
    let reader = h3_conn.get_datagram_reader();
    let dispatcher = DatagramDispatcher::new(reader);

    // 持续 accept 驱动连接状态机并保持连接存活；
    // 每个请求 resolve 后 spawn 到独立任务处理。
    loop {
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                let (req, mut stream) = match resolver.resolve_request().await {
                    Ok(v) => v,
                    Err(e) => {
                        log::debug!("resolve 请求失败: {e}");
                        continue;
                    }
                };

                if req.method() != http::Method::CONNECT {
                    let resp = http::Response::builder()
                        .status(http::StatusCode::METHOD_NOT_ALLOWED)
                        .body(())
                        .unwrap();
                    let _ = stream.send_response(resp).await;
                    let _ = stream.finish().await;
                    continue;
                }

                // Bearer token 认证：配置了 token 则必须匹配，否则 407
                if let Some(expected) = &token {
                    if !auth::verify(req.headers().get(http::header::AUTHORIZATION), expected) {
                        log::warn!("[服务端] 认证失败，返回 407");
                        let resp = auth::proxy_auth_required();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                        continue;
                    }
                }

                // 按 :protocol 分派：connect-tcp / connect-udp / 经典 CONNECT
                match req.extensions().get::<Protocol>() {
                    Some(&Protocol::CONNECT_UDP) => {
                        let path = req.uri().path().to_string();
                        let stream_id = stream.id();
                        let rx = dispatcher.register(stream_id).await;
                        let dispatcher = dispatcher.clone();
                        let raw_conn = raw_conn.clone();
                        tokio::spawn(async move {
                            if let Err(e) =
                                handle_connect_udp(&path, &mut stream, raw_conn, stream_id, rx, dispatcher)
                                    .await
                            {
                                log::debug!("CONNECT-UDP 处理出错: {e:#}");
                            }
                        });
                    }
                    Some(&Protocol::CONNECT_TCP) | None => {
                        tokio::spawn(async move {
                            if let Err(e) = handle_classic_connect(&req, &mut stream).await {
                                log::debug!("CONNECT-TCP 处理出错: {e:#}");
                            }
                        });
                    }
                    Some(other) => {
                        log::warn!("[服务端] 不支持的 :protocol: {}", other.as_str());
                        let resp = http::Response::builder()
                            .status(http::StatusCode::NOT_IMPLEMENTED)
                            .body(())
                            .unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                    }
                }
            }
            Ok(None) => break,
            Err(e) => {
                log::debug!("accept 结束: {e}");
                break;
            }
        }
    }
    Ok(())
}

/// 发送一个空 body 的状态响应并结束流（用于目标连接失败等错误场景）
async fn send_status(stream: &mut H3RequestStream, status: http::StatusCode) {
    let resp = http::Response::builder().status(status).body(()).unwrap();
    let _ = stream.send_response(resp).await;
    let _ = stream.finish().await;
}

async fn handle_classic_connect(
    req: &http::Request<()>,
    stream: &mut H3RequestStream,
) -> Result<()> {
    let authority = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok().map(String::from))
        })
        .context("CONNECT 请求缺少 authority")?;
    let target = Target::from_authority(&authority)?;
    log::info!("[服务端] CONNECT -> {}", target.display());

    // 解析/连接失败：回 502 Bad Gateway 再关流，让客户端能区分失败原因
    let mut upstream = match async {
        let addr = target.resolve().await?;
        Ok::<_, anyhow::Error>(tokio::net::TcpStream::connect(addr).await?)
    }
    .await
    {
        Ok(u) => u,
        Err(e) => {
            let msg = format!("{}: {e:#}", target.display());
            log::warn!("[服务端] 目标连接失败，回 502: {msg}");
            send_status(stream, http::StatusCode::BAD_GATEWAY).await;
            anyhow::bail!("目标连接失败: {msg}");
        }
    };

    let resp = http::Response::builder()
        .status(http::StatusCode::OK)
        .body(())
        .unwrap();
    stream.send_response(resp).await?;

    let result = bridge_stream(stream, &mut upstream).await;
    let _ = stream.finish().await;
    result
}

async fn bridge_stream(stream: &mut H3RequestStream, tcp: &mut tokio::net::TcpStream) -> Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            data = stream.recv_data() => {
                match data {
                    Ok(Some(d)) => { tcp.write_all(d.chunk()).await?; }
                    Ok(None) => break,
                    Err(e) => bail!("H3 recv 错误: {e}"),
                }
            }
            n = tcp.read(&mut buf) => {
                match n {
                    Ok(0) => break,
                    Ok(n) => stream.send_data(Bytes::copy_from_slice(&buf[..n])).await?,
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    Ok(())
}

/// CONNECT-UDP：解析目标，建 UDP socket，双向转发 HTTP Datagram <-> UDP
async fn handle_connect_udp(
    path: &str,
    stream: &mut H3RequestStream,
    raw_conn: quinn::Connection,
    sid: h3::quic::StreamId,
    mut rx: mpsc::Receiver<Bytes>,
    dispatcher: DatagramDispatcher,
) -> Result<()> {
    let target = udp::parse_connect_udp_target(path)?;
    log::info!("[服务端] CONNECT-UDP -> {}", target.display());

    // 解析/绑定失败：回 502 再关流（dispatcher 路由需一并注销）
    let udp = match async {
        let addr = target.resolve().await?;
        let s = UdpSocket::bind("0.0.0.0:0").await?;
        s.connect(addr).await?;
        Ok::<_, anyhow::Error>(s)
    }
    .await
    {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("{}: {e:#}", target.display());
            log::warn!("[服务端] UDP 目标建立失败，回 502: {msg}");
            send_status(stream, http::StatusCode::BAD_GATEWAY).await;
            dispatcher.unregister(sid).await;
            anyhow::bail!("UDP 目标建立失败: {msg}");
        }
    };

    // 回 200 响应
    let resp = http::Response::builder()
        .status(http::StatusCode::OK)
        .body(())
        .unwrap();
    stream.send_response(resp).await?;

    let mut buf = vec![0u8; 65535];
    let result = loop {
        tokio::select! {
            // 从分发器收到客户端 datagram -> 发往目标 UDP
            d = rx.recv() => {
                match d {
                    Some(raw) => {
                        match udp::decode_http_datagram_payload(&raw) {
                            Ok(payload) => {
                                if let Err(e) = udp.send(payload).await {
                                    log::warn!("[服务端] UDP 发送失败: {e}");
                                }
                            }
                            Err(e) => log::debug!("[服务端] 忽略非法 datagram: {e}"),
                        }
                    }
                    None => break Err(anyhow::anyhow!("datagram 通道关闭")),
                }
            }
            // 收到目标 UDP 回包 -> 封装成 datagram 发回客户端（自行编码 quarter stream id）
            r = udp.recv(&mut buf) => {
                match r {
                    Ok(n) => {
                        // QUIC DATAGRAM 不可分片，超限的回包无法承载，直接丢弃
                        if n > udp::MAX_UDP_PAYLOAD + 16 {
                            log::debug!(
                                "[服务端] UDP 回包 {n} 字节超过 datagram 容量，丢弃"
                            );
                            continue;
                        }
                        let data = udp::encode_http_datagram(sid, &buf[..n]);
                        if let Err(e) = raw_conn.send_datagram(data) {
                            log::warn!("[服务端] 发送 datagram 失败: {e}");
                        }
                    }
                    Err(e) => break Err(anyhow::anyhow!("UDP 接收失败: {e}")),
                }
            }
        }
    };
    dispatcher.unregister(sid).await;
    let _ = stream.finish().await;
    result
}
