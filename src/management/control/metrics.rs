use super::*;
use crate::consts::management as limits;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

async fn reply(mut socket: TcpStream, node: &Node) -> std::io::Result<()> {
    let mut req = vec![0u8; limits::METRICS_REQUEST_BYTES];
    let mut len = 0;
    while len < req.len() && !req[..len].windows(4).any(|s| s == b"\r\n\r\n") {
        let n = socket.read(&mut req[len..]).await?;
        if n == 0 {
            return Ok(());
        }
        len += n;
    }
    let (status, body) = if req[..len].starts_with(b"GET /debug/vars HTTP/1.") {
        (
            "200 OK",
            serde_json::json!({
                "observatory":{},
                "origin":{
                    "webhooks":crate::webhook::snapshot(),
                    "xhttp":crate::xhttp::snapshot(),
                    "connections":crate::logs::snapshot(),
                    "uptime":node.start.elapsed().as_secs(),
                    "uplink":node.out_meter.up.load(Relaxed),
                    "downlink":node.out_meter.down.load(Relaxed)
                }
            })
            .to_string(),
        )
    } else {
        ("404 Not Found", "{}".to_owned())
    };
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(msg.as_bytes()).await
}

pub async fn metrics(node: Arc<Node>, addr: Option<std::net::SocketAddr>) -> anyhow::Result<()> {
    let Some(addr) = addr else {
        return std::future::pending().await;
    };
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let slots = Arc::new(tokio::sync::Semaphore::new(limits::METRICS_CONNECTIONS));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let (socket, _) = listener.accept().await?;
        let node = node.clone();
        tokio::spawn(async move {
            let _slot = permit;
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(3), reply(socket, &node)).await;
        });
    }
}
