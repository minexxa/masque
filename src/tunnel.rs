//! TunnelStream 抽象层
//!
//! 将「如何建立隧道流」与「如何转发数据」解耦。
//! 当前实现 ClassicConnectStream（经典 H3 CONNECT, RFC 9114）。
//! 将来可加 ConnectTcpStream（CONNECT-TCP draft），只需实现本 trait，
//! SOCKS5 入站和桥接逻辑无需改动。

use crate::Target;
use anyhow::{anyhow, bail, Context, Result};
use bytes::{Buf, Bytes};
use h3::client::{RequestStream as H3RequestStream, SendRequest};
use h3::ext::Protocol;
use h3::quic::{BidiStream, OpenStreams};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 隧道流抽象：一条到目标的数据流
///
/// 上层（SOCKS5 桥接）只依赖这个 trait，不关心底层是
/// 经典 CONNECT 还是 CONNECT-TCP。
#[allow(async_fn_in_trait)]
pub trait TunnelStream: Send {
    /// 接收一段数据；Ok(None) 表示对端关闭
    async fn recv(&mut self) -> Result<Option<Bytes>>;
    /// 发送数据
    async fn send(&mut self, data: Bytes) -> Result<()>;
    /// 关闭写方向（发送 FIN）
    async fn close(&mut self) -> Result<()>;
}

/// 经典 H3 CONNECT 实现的隧道流（buffer 类型锁定为 Bytes）
pub struct ClassicConnectStream<S>
where
    S: BidiStream<Bytes>,
{
    stream: H3RequestStream<S, Bytes>,
}

impl<S> ClassicConnectStream<S>
where
    S: BidiStream<Bytes>,
{
    pub fn new(stream: H3RequestStream<S, Bytes>) -> Self {
        Self { stream }
    }
}

impl<S> TunnelStream for ClassicConnectStream<S>
where
    S: BidiStream<Bytes> + Send,
{
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        match self.stream.recv_data().await {
            Ok(Some(data)) => Ok(Some(Bytes::copy_from_slice(data.chunk()))),
            Ok(None) => Ok(None),
            Err(e) => Err(anyhow!("H3 流读取错误: {e}")),
        }
    }

    async fn send(&mut self, data: Bytes) -> Result<()> {
        self.stream
            .send_data(data)
            .await
            .map_err(|e| anyhow!("H3 流写入错误: {e}"))
    }

    async fn close(&mut self) -> Result<()> {
        self.stream
            .finish()
            .await
            .map_err(|e| anyhow!("H3 流关闭错误: {e}"))
    }
}

/// 在已建立的 H3 连接上发起一条经典 CONNECT 隧道
///
/// `token`: 可选 Bearer token（服务端启用认证时必填）
pub async fn open_classic_connect<O, S>(
    send_request: &mut SendRequest<O, Bytes>,
    target: &Target,
    token: Option<&str>,
) -> Result<ClassicConnectStream<S>>
where
    O: OpenStreams<Bytes, BidiStream = S> + Send,
    S: BidiStream<Bytes> + Send,
{
    let mut builder = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{}", target.authority()))
        .header(http::header::HOST, target.authority());
    if let Some(token) = token {
        builder = builder.header(http::header::AUTHORIZATION, crate::auth::bearer_header(token));
    }
    let req = builder.body(()).context("构造 CONNECT 请求失败")?;

    let mut stream = send_request
        .send_request(req)
        .await
        .context("发送 CONNECT 请求失败")?;

    let resp = stream
        .recv_response()
        .await
        .context("接收 CONNECT 响应失败")?;
    if !resp.status().is_success() {
        bail!("CONNECT 被拒绝: {}", resp.status());
    }

    Ok(ClassicConnectStream::new(stream))
}

/// 构造 CONNECT-TCP 请求（Extended CONNECT, draft-ietf-masque-connect-tcp）
///
/// 请求形态：
/// ```text
/// CONNECT
/// :protocol: connect-tcp
/// :authority: {target}      <- 目标 host:port 就在这里
/// :path: /
/// ```
pub fn build_connect_tcp_request(target: &Target, token: Option<&str>) -> Result<http::Request<()>> {
    let mut builder = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{}", target.authority()))
        .header(http::header::HOST, target.authority());
    if let Some(token) = token {
        builder = builder.header(http::header::AUTHORIZATION, crate::auth::bearer_header(token));
    }
    builder
        .extension(Protocol::CONNECT_TCP)
        .body(())
        .context("构造 CONNECT-TCP 请求失败")
}

/// 在已建立的 H3 连接上发起一条 CONNECT-TCP 隧道（draft）
///
/// 与经典 CONNECT 的差异：`:protocol: connect-tcp`，目标是 `:authority`
/// 而非 HTTP 方法语义本身；数据面完全一致。
pub async fn open_connect_tcp<O, S>(
    send_request: &mut SendRequest<O, Bytes>,
    target: &Target,
    token: Option<&str>,
) -> Result<ClassicConnectStream<S>>
where
    O: OpenStreams<Bytes, BidiStream = S> + Send,
    S: BidiStream<Bytes> + Send,
{
    let req = build_connect_tcp_request(target, token)?;

    let mut stream = send_request
        .send_request(req)
        .await
        .context("发送 CONNECT-TCP 请求失败")?;

    let resp = stream
        .recv_response()
        .await
        .context("接收 CONNECT-TCP 响应失败")?;
    if !resp.status().is_success() {
        bail!("CONNECT-TCP 被拒绝: {}", resp.status());
    }

    Ok(ClassicConnectStream::new(stream))
}

/// 通用双向桥接：在 SOCKS5 TCP 连接与隧道流之间转发数据
pub async fn bridge<T: TunnelStream>(tcp: &mut tokio::net::TcpStream, tunnel: &mut T) -> Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            n = tcp.read(&mut buf) => {
                match n {
                    Ok(0) => { let _ = tunnel.close().await; break; }
                    Ok(n) => { tunnel.send(Bytes::copy_from_slice(&buf[..n])).await?; }
                    Err(e) => return Err(e.into()),
                }
            }
            data = tunnel.recv() => {
                match data? {
                    Some(d) => tcp.write_all(&d).await?,
                    None => break,
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connect_tcp_request_form() {
        let t = Target::Domain("example.com".into(), 443);
        let req = build_connect_tcp_request(&t, Some("tk")).unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        assert_eq!(
            req.extensions().get::<Protocol>(),
            Some(&Protocol::CONNECT_TCP)
        );
        // CONNECT-TCP 的目标在 :authority
        assert_eq!(req.uri().authority().unwrap(), "example.com:443");
        assert_eq!(req.uri().path(), "/");
        assert_eq!(
            req.headers().get(http::header::AUTHORIZATION).unwrap(),
            "Bearer tk"
        );
    }
}
