// Single consumer per session. Packets may arrive on unrelated HTTP connections.
// A single read can drain multiple packets, with no intermediate upload pipe.
use super::*;
use std::{
    collections::BTreeMap,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use tokio::{
    io::ReadBuf,
    sync::{Notify, OwnedSemaphorePermit},
    time::Sleep,
};

pub(super) struct Packet {
    pub data: Vec<u8>,
    pub _budget: OwnedSemaphorePermit,
}
// Full-size packets only. At most two spare buffers per runtime worker.
// Packet data is not exposed until decoding overwrites the entire buffer.
thread_local! {
    static FREE: std::cell::RefCell<[Option<Vec<u8>>;2]> = const {std::cell::RefCell::new([None,None])};
}
impl Packet {
    pub(super) fn buffer(len: usize) -> Vec<u8> {
        if len == limits::POOLED_PACKET_BYTES
            && let Some(buf) = FREE.with_borrow_mut(|free| free.iter_mut().find_map(Option::take))
        {
            return buf;
        }
        vec![0; len]
    }
}
impl Drop for Packet {
    fn drop(&mut self) {
        if self.data.len() == limits::POOLED_PACKET_BYTES
            && self.data.capacity() == limits::POOLED_PACKET_BYTES
        {
            let _ = FREE.try_with(|free| {
                if let Some(slot) = free.borrow_mut().iter_mut().find(|x| x.is_none()) {
                    *slot = Some(std::mem::take(&mut self.data));
                }
            });
        }
    }
}
#[derive(Default)]
struct State {
    next: u64,
    contiguous: u64, // first missing sequence, independent of the consumer
    closed: bool,
    draining: bool,
    sealed: bool,
    highest: u64,
    // Bounded by the lookahead in attempt, including paced spillover. Each key
    // leaves when it enters the window, even if its HTTP task was cancelled.
    deferred: BTreeMap<u64, Arc<Notify>>,
    limit: usize,
    ring: Vec<Option<Packet>>,
    bytes: usize,
    waiting: Option<Waker>,
    sample: diag::StreamSample,
}
// Grow by depth, keeping the configured admission limit.
impl State {
    fn reserve_seq(&mut self, distance: usize) {
        let old = self.ring.len();
        if distance < old {
            return;
        }
        let size = (distance + 1).next_power_of_two().min(self.limit);
        let mut next: Vec<_> = (0..size).map(|_| None).collect();
        for i in 0..old {
            let seq = self.next.wrapping_add(i as u64);
            next[(seq % size as u64) as usize] = self.ring[(seq % old as u64) as usize].take();
        }
        self.ring = next;
    }
}
pub(super) struct Window {
    state: Mutex<State>,
    progress: tokio::sync::Notify,
    waiters: Semaphore,
    pending: std::sync::OnceLock<Arc<Semaphore>>,
    writing: std::sync::atomic::AtomicBool,
}
impl Window {
    pub fn new(size: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                limit: size,
                ring: (0..size.min(4)).map(|_| None).collect(),
                ..State::default()
            }),
            progress: tokio::sync::Notify::new(),
            waiters: Semaphore::new(size.min(limits::MAX_SESSION_WAITERS)),
            pending: Default::default(),
            writing: false.into(),
        })
    }
    pub fn progress(&self) -> impl Future<Output = ()> + '_ {
        self.progress.notified()
    }
    pub fn is_head(&self, seq: u64) -> Result<bool, u16> {
        let s = self.state.lock().unwrap();
        if s.closed {
            return Err(410);
        }
        Ok(seq == s.next && seq == s.contiguous)
    }
    // Wake only the GETs whose slots become available. Register under the
    // same lock as the reader so an advance cannot lose a notification.
    fn sequence_wait(&self, seq: u64) -> Option<impl Future<Output = ()> + use<>> {
        let mut s = self.state.lock().unwrap();
        if s.closed || seq.saturating_sub(s.next) < s.limit as u64 {
            return None;
        }
        let wait = s.deferred.entry(seq).or_default().clone().notified_owned();
        drop(s);
        Some(wait)
    }

    #[cfg(test)]
    pub async fn insert(&self, seq: u64, packet: Packet) -> u16 {
        self.admit(seq, packet, None).await
    }
    pub async fn admit(
        &self,
        seq: u64,
        mut packet: Packet,
        reads: Option<&pressure::Pressure>,
    ) -> u16 {
        let mut _blocked = None;
        let mut permit = None;
        let mut extra = None;
        let mut deadline = None;
        loop {
            let notified = self.progress.notified();
            match self.attempt(seq, packet) {
                Ok(status) => return status,
                Err(p) => packet = p,
            }
            if permit.is_none() && extra.is_none() {
                permit = self.waiters.try_acquire().ok();
                if permit.is_none() {
                    // Hold both the inbound byte permit and the shared overflow
                    // credit until admission, cancellation or timeout. Charging
                    // a full slot for tiny GETs bounds task count as well.
                    let cost = packet.data.len().max(limits::POOLED_PACKET_BYTES);
                    extra = self
                        .pending
                        .get()
                        .and_then(|pool| pool.clone().try_acquire_many_owned(cost as u32).ok());
                    if extra.is_none() {
                        diag::WAITERS.record();
                        return 503;
                    }
                    diag::PACED_WAIT.record();
                }
                if self.pending.get().is_some() {
                    _blocked = reads.map(pressure::Pressure::pending);
                }
                WAIT.fetch_add(1, Relaxed);
            }
            let wait = async {
                if let Some(slot) = self.sequence_wait(seq) {
                    slot.await;
                } else {
                    // In-window requests can still be waiting on the byte budget.
                    notified.await;
                }
            };
            if tokio::time::timeout_at(
                *deadline.get_or_insert_with(|| {
                    tokio::time::Instant::now() + Duration::from_secs(limits::PACKET_WAIT_SECS)
                }),
                wait,
            )
            .await
            .is_err()
            {
                diag::STALL.record();
                return 503;
            }
        }
    }
    fn attempt(&self, seq: u64, packet: Packet) -> Result<u16, Packet> {
        let mut s = self.state.lock().unwrap();
        if s.closed {
            return Ok(410);
        }
        if seq < s.next {
            DUP.fetch_add(1, Relaxed);
            return Ok(200);
        }
        let extra = if self.pending.get().is_some() {
            limits::MAX_PACED_PENDING_BYTES / limits::POOLED_PACKET_BYTES
        } else {
            0
        };
        if seq - s.next >= (s.limit * 4 + extra) as u64 {
            OUTSIDE.fetch_add(1, Relaxed);
            return Ok(409);
        }
        // During extended drain accept missing packets and pre-existing
        // waiters, but never let fresh traffic keep extending a closed stream.
        if s.sealed && seq > s.highest {
            return Ok(410);
        }
        s.highest = s.highest.max(seq);
        if seq - s.next >= s.limit as u64 {
            return Err(packet);
        }
        let distance = (seq - s.next) as usize;
        s.reserve_seq(distance);
        let idx = (seq % s.ring.len() as u64) as usize;
        if let Some(old) = &s.ring[idx] {
            if old.data != packet.data {
                diag::CONFLICT.record();
                return Ok(409);
            }
            DUP.fetch_add(1, Relaxed);
            return Ok(200);
        }
        let n = packet.data.len();
        if s.bytes + n > limits::SESSION_BUDGET_BYTES
            || (seq != s.next
                && s.bytes + n > limits::SESSION_BUDGET_BYTES - limits::SESSION_HEAD_RESERVE_BYTES)
        {
            return Err(packet);
        }
        // An in-order burst is not reordering just because the socket
        // is still writing an earlier packet.
        if seq > s.contiguous {
            REORDER.fetch_add(1, Relaxed);
        }
        let notify_reader = seq == s.next || s.bytes == 0;
        if s.draining {
            diag::LATE_INPUT.fetch_add(n as u64, Relaxed);
        }
        s.sample.receive(n);
        s.bytes += n;
        s.ring[idx] = Some(packet);
        let size = s.ring.len() as u64;
        while s.contiguous - s.next < size && s.ring[(s.contiguous % size) as usize].is_some() {
            s.contiguous += 1;
        }
        diag::BUFFERED.fetch_add(n as u64, Relaxed);
        UPLOAD.fetch_add(n as u64, Relaxed);
        let wake = if notify_reader {
            s.waiting.take()
        } else {
            None
        };
        drop(s);
        if let Some(w) = wake {
            w.wake()
        }
        Ok(200)
    }
}
// Inspect the receive queue without moving the reader out of a pending TCP
// write. Marking an empty queue closed shares the insertion lock, so a GET
// racing idle expiry cannot be acknowledged after the decision to stop.
pub(crate) struct DrainState(Arc<Window>);
impl DrainState {
    pub(crate) fn allow_pending(&self, budget: Arc<Semaphore>) {
        let _ = self.0.pending.set(budget);
    }

    pub(crate) fn begin(&self) {
        self.0.state.lock().unwrap().draining = true;
    }

    pub(crate) fn seal(&self) {
        self.0.state.lock().unwrap().sealed = true;
    }

    pub(crate) fn close_if_empty(&self) -> bool {
        let mut state = self.0.state.lock().unwrap();
        if state.bytes > 0 || self.0.writing.load(Relaxed) {
            return false;
        }
        state.closed = true;
        true
    }
}

pub(crate) struct Reader {
    window: Arc<Window>,
    partial: Option<Packet>,
    extra: std::collections::VecDeque<Packet>,
    offset: usize,
    gap: Option<Pin<Box<Sleep>>>,
    gap_wait: Option<diag::Watch>,
}
impl Reader {
    pub(super) fn new(window: Arc<Window>) -> Self {
        Self {
            window,
            partial: None,
            extra: Default::default(),
            offset: 0,
            gap: None,
            gap_wait: None,
        }
    }

    pub(crate) fn drain_state(&self) -> DrainState {
        DrainState(self.window.clone())
    }

    fn poll_packet(
        &mut self,
        cx: &mut Context<'_>,
        wait: bool,
        batch: bool,
    ) -> Poll<io::Result<()>> {
        if self.partial.is_some() {
            return Poll::Ready(Ok(()));
        }
        let mut s = self.window.state.lock().unwrap();
        let idx = (s.next % s.ring.len() as u64) as usize;
        if let Some(packet) = s.ring[idx].take() {
            let mut bytes = packet.data.len();
            s.next += 1;
            self.window.writing.store(true, Relaxed);
            // Never wait to fill a batch. Keep permits until TCP commits each packet.
            if batch {
                while s.next < s.contiguous && self.extra.len() + 1 < limits::WRITE_BATCH_PACKETS {
                    let i = (s.next % s.ring.len() as u64) as usize;
                    let len = s.ring[i].as_ref().unwrap().data.len();
                    if bytes + len > limits::WRITE_BATCH_BYTES {
                        break;
                    }
                    self.extra.push_back(s.ring[i].take().unwrap());
                    bytes += len;
                    s.next += 1;
                }
            }
            s.bytes -= bytes;
            let mut ready = smallvec::SmallVec::<[Arc<Notify>; limits::WRITE_BATCH_PACKETS]>::new();
            while let Some((&seq, _)) = s.deferred.first_key_value() {
                if seq.saturating_sub(s.next) >= s.limit as u64 {
                    break;
                }
                ready.push(s.deferred.pop_first().unwrap().1);
            }
            diag::BUFFERED.fetch_sub(bytes as u64, Relaxed);
            drop(s);
            for slot in ready {
                slot.notify_waiters();
            }
            self.window.progress.notify_waiters();
            self.partial = Some(packet);
            self.gap = None;
            self.gap_wait = None;
            return Poll::Ready(Ok(()));
        }
        if wait {
            s.waiting = Some(cx.waker().clone());
            if s.bytes > 0 {
                let timer = self.gap.get_or_insert_with(|| {
                    self.gap_wait = diag::sequence_gap();
                    Box::pin(tokio::time::sleep(Duration::from_secs(12)))
                });
                if timer.as_mut().poll(cx).is_ready() {
                    GAPS.fetch_add(1, Relaxed);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "XHTTP sequence gap",
                    )));
                }
            }
        }
        Poll::Pending
    }

    fn remaining(&self) -> &[u8] {
        &self.partial.as_ref().unwrap().data[self.offset..]
    }

    pub(crate) async fn chunk(&mut self, batch: bool) -> io::Result<&[u8]> {
        std::future::poll_fn(|cx| self.poll_packet(cx, true, batch)).await?;
        Ok(self.remaining())
    }

    pub(crate) async fn write_ready<W: AsyncWrite + Unpin>(
        &self,
        sink: &mut W,
    ) -> io::Result<usize> {
        use std::io::IoSlice;
        use tokio::io::AsyncWriteExt;
        if self.extra.is_empty() {
            return sink.write(self.remaining()).await;
        }
        let mut slices = [IoSlice::new(&[]); limits::WRITE_BATCH_PACKETS];
        slices[0] = IoSlice::new(self.remaining());
        for (slot, packet) in slices[1..].iter_mut().zip(&self.extra) {
            *slot = IoSlice::new(&packet.data);
        }
        sink.write_vectored(&slices[..=self.extra.len()]).await
    }
    pub(crate) fn advance(&mut self, mut n: usize) {
        while n > 0 {
            let remaining = self.remaining().len();
            if n < remaining {
                self.offset += n;
                return;
            }
            n -= remaining;
            self.offset = 0;
            self.partial = self.extra.pop_front();
            if self.partial.is_none() {
                self.window.writing.store(false, Relaxed);
            }
        }
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let initial = buf.remaining();
        while buf.remaining() > 0 {
            let wait = initial == buf.remaining();
            match me.poll_packet(cx, wait, false) {
                Poll::Pending if !wait => break,
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            let n = me.remaining().len().min(buf.remaining());
            buf.put_slice(&me.remaining()[..n]);
            me.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}
impl Drop for Reader {
    fn drop(&mut self) {
        let mut state = self.window.state.lock().unwrap();
        state.closed = true;
        let waiting = state.waiting.take();
        let deferred = std::mem::take(&mut state.deferred);
        let pending = state.bytes;
        let ring = std::mem::take(&mut state.ring);
        drop(state);
        drop(ring);
        drop(waiting);
        for slot in deferred.into_values() {
            slot.notify_waiters();
        }
        if let Some(watch) = self.gap_wait.take() {
            watch.cancel_gap();
        }
        let partial = self.extra.iter().map(|p| p.data.len()).sum::<usize>()
            + self
                .partial
                .as_ref()
                .map_or(0, |p| p.data.len() - self.offset);
        diag::BUFFERED.fetch_sub(pending as u64, Relaxed);
        diag::ABANDONED.fetch_add((pending + partial) as u64, Relaxed);
        self.window.progress.notify_waiters();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    #[tokio::test]
    async fn paced_waiters_share_credit_and_seal_the_tail() {
        let budget = Arc::new(Semaphore::new(8));
        let shared = Arc::new(Semaphore::new(limits::POOLED_PACKET_BYTES));
        let packet = |i| Packet {
            data: vec![i],
            _budget: budget.clone().try_acquire_owned().unwrap(),
        };
        let a = Window::new(1);
        let b = Window::new(1);
        let mut reader = Reader::new(a.clone());
        let other = Reader::new(b.clone());
        let drain = reader.drain_state();
        drain.allow_pending(shared.clone());
        other.drain_state().allow_pending(shared.clone());
        for q in [&a, &b] {
            assert_eq!(q.insert(0, packet(0)).await, 200);
        }
        let first = a.insert(1, packet(1));
        let far = a.insert(2, packet(2));
        let second = b.insert(1, packet(1));
        tokio::pin!(first, far, second);
        for pending in [&mut first, &mut far, &mut second] {
            assert!(timeout(Duration::from_millis(5), pending).await.is_err());
        }
        assert_eq!(shared.available_permits(), 0);
        assert_eq!(b.insert(2, packet(2)).await, 503);
        drain.begin();
        drain.seal();
        assert_eq!(a.insert(3, packet(3)).await, 410);
        assert_eq!(reader.chunk(false).await.unwrap(), &[0]);
        reader.advance(1);
        assert_eq!(timeout(Duration::from_secs(1), first).await.unwrap(), 200);
        assert_eq!(reader.read_u8().await.unwrap(), 1);
        assert_eq!(timeout(Duration::from_secs(1), far).await.unwrap(), 200);
        assert_eq!(shared.available_permits(), limits::POOLED_PACKET_BYTES);
        assert_eq!(reader.read_u8().await.unwrap(), 2);
        assert!(drain.close_if_empty());
        drop(other);
        assert_eq!(timeout(Duration::from_secs(1), second).await.unwrap(), 410);
        assert_eq!(budget.available_permits(), 8);
    }

    #[tokio::test]
    async fn paced_read_only_releases_one_slot() {
        let budget = Arc::new(Semaphore::new(4));
        let q = Window::new(4);
        let mut reader = Reader::new(q.clone());
        for seq in 0..4 {
            let packet = Packet {
                data: vec![seq as u8],
                _budget: budget.clone().try_acquire_owned().unwrap(),
            };
            assert_eq!(q.insert(seq, packet).await, 200);
        }
        assert_eq!(reader.chunk(false).await.unwrap(), &[0]);
        assert_eq!(q.state.lock().unwrap().next, 1);
        reader.advance(1);
        assert_eq!(reader.chunk(true).await.unwrap(), &[1]);
        assert_eq!(q.state.lock().unwrap().next, 4);
        drop(reader);
        assert_eq!(budget.available_permits(), 4);
    }

    #[tokio::test]
    async fn growth_wrap_vectored_short_write_and_drop() {
        let budget = Arc::new(Semaphore::new(32));
        let q = Window::new(13);
        let mut reader = Reader::new(q.clone());
        let make = |i: u8| Packet {
            data: vec![i, i],
            _budget: budget.clone().try_acquire_owned().unwrap(),
        };
        assert_eq!(q.state.lock().unwrap().ring.len(), 4);
        for i in 0..3 {
            assert_eq!(q.insert(i, make(i as u8)).await, 200);
            reader.read_u16().await.unwrap();
        }
        for i in [5, 4, 9, 15, 3, 6, 7, 8, 10, 11, 12, 13, 14] {
            assert_eq!(q.insert(i, make(i as u8)).await, 200);
        }
        let mut out = vec![];
        while out.len() < 26 {
            reader.chunk(true).await.unwrap();
            let mut buf = [0; 5];
            let (mut tx, mut rx) = tokio::io::duplex(5);
            let n = reader.write_ready(&mut tx).await.unwrap();
            rx.read_exact(&mut buf[..n]).await.unwrap();
            out.extend_from_slice(&buf[..n]);
            reader.advance(n);
        }
        assert_eq!(out, (3..16).flat_map(|i| [i, i]).collect::<Vec<_>>());
        for i in 16..22 {
            assert_eq!(q.insert(i, make(i as u8)).await, 200);
        }
        reader.chunk(true).await.unwrap();
        reader.advance(3);
        assert!(!reader.drain_state().close_if_empty());
        assert_eq!(budget.available_permits(), 27);
        drop(reader);
        assert_eq!(budget.available_permits(), 32);
    }
    #[tokio::test]
    async fn reorder_wrap_duplicates_and_budget() {
        let b = Arc::new(Semaphore::new(10));
        let packet = |v: &'static [u8]| Packet {
            data: v.to_vec(),
            _budget: b.clone().try_acquire_owned().unwrap(),
        };
        let q = Window::new(3);
        let mut r = Reader::new(q.clone());
        assert_eq!(q.insert(13, packet(b"d")).await, 409);
        assert_eq!(q.insert(1, packet(b"bc")).await, 200);
        assert_eq!(q.insert(1, packet(b"bc")).await, 200);
        assert_eq!(q.insert(1, packet(b"xx")).await, 409);
        assert_eq!(q.insert(0, packet(b"a")).await, 200);
        let mut out = [0; 2];
        r.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ab");
        assert_eq!(q.insert(0, packet(b"a")).await, 200);
        assert_eq!(q.insert(3, packet(b"e")).await, 200);
        assert_eq!(q.insert(2, packet(b"d")).await, 200);
        let mut end = [0; 3];
        r.read_exact(&mut end).await.unwrap();
        assert_eq!(&end, b"cde");
        assert_eq!(b.available_permits(), 10);
    }

    #[tokio::test]
    async fn track_first_missing_across_wrap_and_in_order_bursts() {
        let b = Arc::new(Semaphore::new(10));
        let q = Window::new(4);
        let mut r = Reader::new(q.clone());
        for (seq, expected) in [(0, 1), (1, 2), (3, 2), (2, 4), (5, 4), (4, 6)] {
            if seq == 5 {
                assert_eq!(r.read_u16().await.unwrap(), 1);
            }
            let p = Packet {
                data: vec![seq as u8],
                _budget: b.clone().try_acquire_owned().unwrap(),
            };
            assert_eq!(q.insert(seq, p).await, 200);
            assert_eq!(q.state.lock().unwrap().contiguous, expected);
        }
        assert_eq!(r.read_u32().await.unwrap(), 0x02030405);
    }
    #[tokio::test]
    async fn packet_permit_is_released_after_unlock() {
        use std::sync::atomic::AtomicBool;
        use std::task::Wake;

        struct Probe(Arc<Window>, AtomicBool);
        impl Wake for Probe {
            fn wake(self: Arc<Self>) {
                // Returning the permit synchronously wakes the next budget waiter.
                let state = self.0.state.try_lock().expect("queue still locked");
                assert!(state.closed && state.ring.is_empty());
                drop(state);
                self.1.store(true, Relaxed);
            }
        }

        let budget = Arc::new(Semaphore::new(1));
        let queue = Window::new(2);
        let reader = Reader::new(queue.clone());
        let packet = Packet {
            data: vec![1],
            _budget: budget.clone().try_acquire_owned().unwrap(),
        };
        assert_eq!(queue.insert(1, packet).await, 200);
        let probe = Arc::new(Probe(queue, AtomicBool::new(false)));
        let waker = Waker::from(probe.clone());
        let mut waiter = std::pin::pin!(budget.acquire());
        assert!(
            waiter
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(reader);
        assert!(probe.1.load(Relaxed));
    }

    #[tokio::test]
    async fn pressure_releases_on_read_and_close() {
        let b = Arc::new(Semaphore::new(4));
        let packet = || Packet {
            data: b"y".to_vec(),
            _budget: b.clone().try_acquire_owned().unwrap(),
        };
        let q = Window::new(1);
        let mut r = Reader::new(q.clone());
        assert_eq!(q.insert(0, packet()).await, 200);
        let wait = q.insert(1, packet());
        tokio::pin!(wait);
        assert!(timeout(Duration::from_millis(5), &mut wait).await.is_err());
        assert_eq!(r.read_u8().await.unwrap(), b'y');
        assert_eq!(wait.await, 200);
        drop(r);
        assert_eq!(q.insert(2, packet()).await, 410);
    }
    #[tokio::test]
    async fn switch_from_header_to_borrowed_packets_with_short_writes() {
        let budget = Arc::new(Semaphore::new(2));
        let q = Window::new(4);
        let mut reader = Reader::new(q.clone());
        let make = |data: &'static [u8]| Packet {
            data: data.to_vec(),
            _budget: budget.clone().try_acquire_owned().unwrap(),
        };
        assert_eq!(q.insert(0, make(b"hdrabc")).await, 200);
        let mut head = [0u8; 3];
        reader.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"hdr");
        assert_eq!(reader.chunk(true).await.unwrap(), b"abc");
        reader.advance(1);
        assert_eq!(budget.available_permits(), 1);
        assert_eq!(reader.chunk(true).await.unwrap(), b"bc");
        reader.advance(2);
        assert_eq!(budget.available_permits(), 2);
        assert_eq!(q.insert(2, make(b"ef")).await, 200);
        assert!(
            timeout(Duration::from_millis(12), reader.chunk(true))
                .await
                .is_err()
        );
        assert_eq!(q.insert(1, make(b"d")).await, 200);
        assert_eq!(reader.chunk(true).await.unwrap(), b"d");
        reader.advance(1);
        assert_eq!(reader.chunk(true).await.unwrap(), b"ef");
        reader.advance(1);
        drop(reader);
        assert_eq!(budget.available_permits(), 2);
    }
}
