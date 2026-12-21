use crate::consts::MAX_CONFIG_BYTES;
use anyhow::{Context, Result, ensure};
use tokio::io::AsyncReadExt;
pub(crate) async fn load(path: &str) -> Result<Vec<u8>> {
    if path == "stdin:" {
        let mut b = vec![];
        tokio::io::stdin()
            .take(MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut b)
            .await?;
        ensure!(b.len() <= MAX_CONFIG_BYTES);
        return Ok(b);
    }
    if path.starts_with('@') || path.starts_with('/') && path.contains(":/") {
        let (socket, url) = crate::transport::unix::split(path)?;
        let sock = tokio::net::UnixStream::connect_addr(&socket.into())
            .await
            .context("config Unix connect")?;
        return fetch_config(sock, url).await;
    }
    let file = tokio::fs::File::open(path).await?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    ensure!(bytes.len() <= MAX_CONFIG_BYTES, "configuration too large");
    Ok(bytes)
}
async fn fetch_config<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static>(
    sock: S,
    url: &str,
) -> Result<Vec<u8>> {
    use http_body_util::{BodyExt, Empty, Limited};
    let (mut client, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(sock)).await?;
    tokio::spawn(conn);
    let req = hyper::Request::get(url)
        .header("host", "localhost")
        .header("connection", "close")
        .body(Empty::<bytes::Bytes>::new())?;
    let response = client.send_request(req).await?;
    ensure!(response.status() == 200, "config HTTP request failed");
    let bytes = Limited::new(response.into_body(), MAX_CONFIG_BYTES)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("invalid config body"))?
        .to_bytes();
    Ok(bytes.to_vec())
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn remna_http() {
        for status in ["200 OK", "403 Forbidden"] {
            let (client, mut server) = tokio::io::duplex(512);
            let peer = tokio::spawn(async move {
                let mut req = vec![0; 512];
                let n = server.read(&mut req).await.unwrap();
                assert!(
                    req[..n].starts_with(b"GET /internal/get-config?token=fixture HTTP/1.1\r\n")
                );
                server.write_all(format!("HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{{\r\n1\r\n}}\r\n0\r\n\r\n").as_bytes()).await.unwrap();
            });
            let config = fetch_config(client, "/internal/get-config?token=fixture").await;
            peer.await.unwrap();
            if status == "200 OK" {
                assert_eq!(config.unwrap(), b"{}")
            } else {
                assert!(config.is_err())
            }
        }
    }
}
