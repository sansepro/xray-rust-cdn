// Keep room for the packet that unlocks an existing stream. Allocating all
// memory to later sequence numbers can otherwise prevent any stream draining.
use super::*;
use tokio::sync::OwnedSemaphorePermit;

pub(super) struct Budget {
    regular: Arc<Semaphore>,
    heads: Arc<Semaphore>,
    waiting: Semaphore,
}
impl Budget {
    pub fn new(header_limit: usize) -> Self {
        Self {
            regular: Arc::new(Semaphore::new(
                limits::UPLOAD_BUDGET_BYTES - limits::HEAD_RESERVE_BYTES,
            )),
            heads: Arc::new(Semaphore::new(limits::HEAD_RESERVE_BYTES)),
            waiting: Semaphore::new(
                (limits::WAIT_HEADER_BUDGET_BYTES / header_limit).min(limits::MAX_BUDGET_WAITERS),
            ),
        }
    }

    pub fn try_regular(&self, n: u32) -> Option<OwnedSemaphorePermit> {
        self.regular.clone().try_acquire_many_owned(n).ok()
    }

    // Only the already bound session can use the reserve. A waiter may
    // become the head while it waits. Keep its FIFO position in regular.
    pub async fn wait(
        &self,
        window: &Window,
        seq: u64,
        n: u32,
    ) -> Result<OwnedSemaphorePermit, u16> {
        let acquire = self.regular.clone().acquire_many_owned(n);
        tokio::pin!(acquire);
        let mut slot = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let progress = window.progress();
            let head = window.is_head(seq)?;
            if head && let Ok(p) = self.heads.clone().try_acquire_many_owned(n) {
                diag::PRIORITY.record();
                return Ok(p);
            }
            if slot.is_none() {
                slot = Some(self.waiting.try_acquire().map_err(|_| 503u16)?);
                diag::PRESSURE.record();
            }
            tokio::select! {
                biased;
                _=tokio::time::sleep_until(deadline)=>return Err(503),
                permit=&mut acquire=>return permit.map_err(|_|503),
                permit=self.heads.clone().acquire_many_owned(n), if head=>{
                    diag::PRIORITY.record();
                    return permit.map_err(|_|503)
                }
                _=progress=>{}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn future_packet_waits_until_it_becomes_head() {
        use tokio::io::AsyncReadExt;
        let budget = Budget::new(crate::consts::fixtures::HEADER_BYTES);
        let all = budget
            .try_regular((limits::UPLOAD_BUDGET_BYTES - limits::HEAD_RESERVE_BYTES) as u32)
            .unwrap();
        let q = Window::new(4);
        let mut r = window::Reader::new(q.clone());
        let next = budget.wait(&q, 1, 1);
        tokio::pin!(next);
        assert!(timeout(Duration::from_millis(5), &mut next).await.is_err());
        let p = budget.wait(&q, 0, 1).await.unwrap();
        assert_eq!(
            q.insert(
                0,
                Packet {
                    data: b"x".to_vec(),
                    _budget: p
                }
            )
            .await,
            200
        );
        assert_eq!(r.read_u8().await.unwrap(), b'x');
        drop(
            timeout(Duration::from_millis(100), &mut next)
                .await
                .unwrap()
                .unwrap(),
        );
        drop(all);
        assert_eq!(budget.heads.available_permits(), limits::HEAD_RESERVE_BYTES);
        assert_eq!(
            budget.regular.available_permits(),
            limits::UPLOAD_BUDGET_BYTES - limits::HEAD_RESERVE_BYTES
        );
    }
    #[tokio::test]
    async fn closed_reader_releases_pending_slot() {
        let b = Budget::new(crate::consts::fixtures::HEADER_BYTES);
        let _all = b
            .try_regular((limits::UPLOAD_BUDGET_BYTES - limits::HEAD_RESERVE_BYTES) as u32)
            .unwrap();
        let q = Window::new(4);
        let r = window::Reader::new(q.clone());
        let f = b.wait(&q, 2, 1);
        tokio::pin!(f);
        assert!(timeout(Duration::from_millis(5), &mut f).await.is_err());
        assert_eq!(b.waiting.available_permits(), 255);
        drop(r);
        assert_eq!(f.await.unwrap_err(), 410);
        assert_eq!(b.waiting.available_permits(), limits::MAX_BUDGET_WAITERS);
    }
}
