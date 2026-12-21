// Allocate only for pending bytes, with backpressure before copying the next frame.
use crate::consts::relay as limits;
use bytes::Bytes;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{io::AsyncWrite, sync::mpsc};
use tokio_util::sync::PollSender;

pub struct Download(PollSender<Bytes>);
pub fn channel() -> (Download, mpsc::Receiver<Bytes>) {
    let (tx, rx) = mpsc::channel(2);
    (Download(PollSender::new(tx)), rx)
}
impl Download {
    pub(crate) async fn frame(&mut self, data: Bytes) -> io::Result<()> {
        std::future::poll_fn(|cx| self.0.poll_reserve(cx))
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.0
            .send_item(data)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}
impl AsyncWrite for Download {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.0.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let n = buf.len().min(limits::DOWNLOAD_FRAME_BYTES);
        self.0
            .send_item(Bytes::copy_from_slice(&buf[..n]))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.close();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    #[tokio::test]
    async fn bounded_frames_and_fin() {
        let (mut output, mut input) = channel();
        output
            .write_all(&vec![1u8; 2 * limits::DOWNLOAD_FRAME_BYTES])
            .await
            .unwrap();
        assert_eq!(input.capacity(), 0);
        output.shutdown().await.unwrap();
        for _ in 0..2 {
            assert_eq!(
                input.recv().await.unwrap().len(),
                limits::DOWNLOAD_FRAME_BYTES
            );
        }
        assert!(input.recv().await.is_none());
    }
}
