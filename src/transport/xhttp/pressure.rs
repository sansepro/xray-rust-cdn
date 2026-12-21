//! A packet-up client can issue a new GET as soon as the previous headers
//! were written. A delayed response alone cannot pace such an HTTP/2 sender.
//! Briefly pause socket reads before the client exhausts its stream slots.
//! Writes remain live. Never apply this to known shared connections.
use super::*;
use std::{
    pin::Pin,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
};
use tokio::{io::ReadBuf, time::Sleep};

#[derive(Default)]
pub(super) struct Pressure {
    session: OnceLock<u64>,
    mixed: AtomicBool,
    count: AtomicUsize,
    reader: Mutex<Option<Waker>>,
}

impl Pressure {
    pub fn observe(&self, hash: u64) {
        if *self.session.get_or_init(|| hash) != hash && !self.mixed.swap(true, SeqCst) {
            self.wake();
        }
    }

    pub fn pending(&self) -> Pending<'_> {
        self.count.fetch_add(1, SeqCst);
        Pending(self)
    }

    fn paused(&self) -> bool {
        self.count.load(SeqCst) >= limits::HTTP2_PENDING_GETS && !self.mixed.load(SeqCst)
    }

    fn wake(&self) {
        let waker = self.reader.lock().unwrap().take();
        if let Some(w) = waker {
            w.wake();
        }
    }
}

pub(super) struct Pending<'a>(&'a Pressure);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, SeqCst) == limits::HTTP2_PENDING_GETS {
            self.0.wake();
        }
    }
}

pub(super) struct Socket<S> {
    stream: S,
    pressure: Option<Arc<Pressure>>,
    resume: Option<Pin<Box<Sleep>>>,
}
impl<S> Socket<S> {
    pub fn new(stream: S, pressure: Option<Arc<Pressure>>) -> Self {
        Self {
            stream,
            pressure,
            resume: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Socket<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(p) = &this.pressure
            && p.paused()
        {
            // Always allow progress on control frames or a late missing GET,
            // even when a stalled destination cannot release any queue slots.
            let delay = this.resume.get_or_insert_with(|| {
                Box::pin(tokio::time::sleep(Duration::from_millis(
                    limits::HTTP2_READ_PAUSE_MS,
                )))
            });
            if delay.as_mut().poll(cx).is_pending() {
                *p.reader.lock().unwrap() = Some(cx.waker().clone());
                if p.paused() {
                    return Poll::Pending;
                }
            }
        }
        this.resume = None;
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Socket<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[std::io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, data)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn pause_only_reads_until_admission_or_multiplexing() {
        let pressure = Arc::new(Pressure::default());
        pressure.observe(1);
        let mut pending = (0..limits::HTTP2_PENDING_GETS)
            .map(|_| pressure.pending())
            .collect::<Vec<_>>();
        let (stream, mut peer) = tokio::io::duplex(16);
        let mut socket = Socket::new(stream, Some(pressure.clone()));
        peer.write_all(b"abc").await.unwrap();
        socket.write_all(b"x").await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'x');
        let mut future = Box::pin(socket.read_u8());
        let waker = Waker::noop();
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(waker))
                .is_pending()
        );
        pending.pop();
        assert_eq!(future.await.unwrap(), b'a');
        pending.push(pressure.pending());
        pressure.observe(1);
        assert!(pressure.paused());
        pressure.observe(2);
        assert!(!pressure.paused());
        assert_eq!(socket.read_u8().await.unwrap(), b'b');
        drop(pending);
        assert_eq!(pressure.count.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn stalled_stream_still_reads_control_frames() {
        let pressure = Arc::new(Pressure::default());
        let _pending = (0..limits::HTTP2_PENDING_GETS)
            .map(|_| pressure.pending())
            .collect::<Vec<_>>();
        let (stream, mut peer) = tokio::io::duplex(16);
        let mut socket = Socket::new(stream, Some(pressure.clone()));
        peer.write_all(b"x").await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), socket.read_u8())
                .await
                .unwrap()
                .unwrap(),
            b'x'
        );
        assert!(pressure.paused());
    }
}
