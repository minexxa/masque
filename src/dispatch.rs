//! HTTP Datagram 分发器：一条 H3 连接上的多个 CONNECT-UDP 会话共享一个
//! 连接级 datagram reader，按 stream_id 把收到的 datagram 路由到对应会话。
//!
//! 若不分发而让每个会话各自持有 reader，它们会互相争抢 datagram 导致串包。

use bytes::Bytes;
use h3::quic::StreamId;
use h3_datagram::datagram_handler::DatagramReader;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

/// 每条连接一个的分发器
pub struct DatagramDispatcher {
    routes: Arc<Mutex<HashMap<StreamId, mpsc::Sender<Bytes>>>>,
}

impl DatagramDispatcher {
    /// 用连接级 reader 创建分发器，并 spawn 后台读取任务
    pub fn new(mut reader: DatagramReader<h3_quinn::datagram::RecvDatagramHandler>) -> Self {
        let routes: Arc<Mutex<HashMap<StreamId, mpsc::Sender<Bytes>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let routes_bg = routes.clone();
        tokio::spawn(async move {
            loop {
                match reader.read_datagram().await {
                    Ok(dg) => {
                        let sid = dg.stream_id();
                        let payload = dg.into_payload(); // Bytes: context_id + UDP payload
                        let sender = routes_bg.lock().await.get(&sid).cloned();
                        if let Some(tx) = sender {
                            if tx.send(payload).await.is_err() {
                                log::debug!("[dispatch] stream {} 接收端已关闭", sid.into_inner());
                            }
                        } else {
                            log::debug!("[dispatch] 丢弃无路由 datagram stream={}", sid.into_inner());
                        }
                    }
                    Err(e) => {
                        log::info!("[dispatch] reader 结束: {e}");
                        break;
                    }
                }
            }
        });
        Self { routes }
    }

    /// 注册一个 stream_id，返回该会话专属的接收 channel
    pub async fn register(&self, sid: StreamId) -> mpsc::Receiver<Bytes> {
        let (tx, rx) = mpsc::channel(128);
        self.routes.lock().await.insert(sid, tx);
        log::info!("[dispatch] 注册 stream {} -> channel", sid.into_inner());
        rx
    }

    /// 会话结束时注销路由
    pub async fn unregister(&self, sid: StreamId) {
        self.routes.lock().await.remove(&sid);
        log::info!("[dispatch] 注销 stream {}", sid.into_inner());
    }
}

impl Clone for DatagramDispatcher {
    fn clone(&self) -> Self {
        Self {
            routes: self.routes.clone(),
        }
    }
}
