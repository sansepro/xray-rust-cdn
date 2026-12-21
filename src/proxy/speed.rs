//! FIFO pacing of authenticated VLESS payload. No timer task per user.
//! Queue a user before joining the channel so slow users never block other UUIDs.
use crate::consts::speed as limits;
use crate::consts::xhttp;
use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::{Mutex as Queue, MutexGuard, Semaphore};
use tokio::time::{Duration, Instant, sleep_until};
use uuid::Uuid;

fn parse(name: &str, value: &str) -> Result<u32> {
    let v = crate::config::cdn_env::scalar(value);
    if v.is_empty() {
        return Ok(0);
    }
    ensure!(
        v.bytes().all(|c| c.is_ascii_digit()),
        "{name} must be a nonnegative integer in Mbps"
    );
    v.parse()
        .with_context(|| format!("{name} outside supported Mbps range"))
}
fn setting(name: &str) -> Result<u32> {
    match std::env::var(name) {
        Ok(v) => parse(name, &v),
        Err(std::env::VarError::NotPresent) => Ok(0),
        Err(_) => anyhow::bail!("{name} must be UTF-8"),
    }
}

struct Clock {
    mbps: u32,
    next: Queue<Instant>,
}
impl Clock {
    fn new(mbps: u32) -> Self {
        Self {
            mbps,
            next: Queue::new(Instant::now()),
        }
    }
    async fn turn(&self) -> MutexGuard<'_, Instant> {
        let next = self.next.lock().await;
        if *next > Instant::now() {
            sleep_until(*next).await;
        }
        next
    }
    fn charge(&self, next: &mut Instant, now: Instant, bytes: usize) {
        // One byte at 1 decimal Mbit/s costs 8000 ns. Allow timer jitter
        // up to 6 ms, with no accumulation of credit over idle periods.
        let cost = (bytes as u64 * limits::NS_PER_BYTE_AT_1_MBPS).div_ceil(self.mbps as u64);
        *next = (*next).max(now.checked_sub(Duration::from_millis(6)).unwrap_or(now))
            + Duration::from_nanos(cost);
    }
}
struct Duplex {
    up: Clock,
    down: Clock,
    pending: Arc<Semaphore>,
}
impl Duplex {
    fn new(rate: u32) -> Self {
        Self {
            up: Clock::new(rate),
            down: Clock::new(rate),
            // Permits count bytes; this does not preallocate payload buffers.
            pending: Arc::new(Semaphore::new(
                (rate as usize)
                    .saturating_mul(xhttp::PACED_PENDING_BYTES_PER_MBPS)
                    .min(xhttp::MAX_PACED_PENDING_BYTES),
            )),
        }
    }
    fn lane(&self, up: bool) -> &Clock {
        if up { &self.up } else { &self.down }
    }
}

type Users = Mutex<HashMap<Uuid, Weak<User>>>;
pub(crate) struct User {
    id: Uuid,
    users: Arc<Users>,
    rates: Duplex,
}
impl Drop for User {
    fn drop(&mut self) {
        let mut users = self.users.lock().unwrap();
        // Another inbound may already have registered a fresh instance.
        if users
            .get(&self.id)
            .is_some_and(|p| std::ptr::eq(p.as_ptr(), self))
        {
            users.remove(&self.id);
        }
    }
}

pub(crate) struct Limits {
    per_user: u32,
    users: Arc<Users>,
    channel: Option<Duplex>,
    quantum: usize,
}
impl Limits {
    pub(crate) fn enabled(&self) -> bool {
        self.quantum != 0
    }
    pub(crate) fn load() -> Result<Arc<Self>> {
        Ok(Arc::new(Self::new(
            setting("SPEED_USER")?,
            setting("SPEED_CHANNEL")?,
        )))
    }
    fn new(per_user: u32, channel: u32) -> Self {
        // At most 12 ms of TCP payload per turn, capped at one common GET.
        let rate = [per_user, channel]
            .into_iter()
            .filter(|n| *n != 0)
            .min()
            .unwrap_or(0);
        Self {
            per_user,
            users: Default::default(),
            channel: (channel != 0).then(|| Duplex::new(channel)),
            quantum: (rate as usize)
                .saturating_mul(limits::QUANTUM_BYTES_PER_MBPS)
                .min(limits::MAX_QUANTUM_BYTES),
        }
    }
    fn for_uuid(&self, id: Uuid) -> Arc<User> {
        let mut users = self.users.lock().unwrap();
        if let Some(user) = users.get(&id).and_then(Weak::upgrade) {
            return user;
        }
        let user = Arc::new(User {
            id,
            users: self.users.clone(),
            rates: Duplex::new(self.per_user),
        });
        users.insert(id, Arc::downgrade(&user));
        user
    }
    pub(crate) fn bind<'a>(&'a self, client: &'a crate::control::Client) -> Option<Flow<'a>> {
        if self.quantum == 0 {
            return None;
        }
        let user = (self.per_user != 0)
            .then(|| &client.speed.get_or_init(|| self.for_uuid(client.id)).rates);
        Some(Flow {
            user,
            channel: self.channel.as_ref(),
            quantum: self.quantum,
        })
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Flow<'a> {
    user: Option<&'a Duplex>,
    channel: Option<&'a Duplex>,
    pub(crate) quantum: usize,
}
impl Flow<'_> {
    pub(crate) fn upload_budget(self) -> Arc<Semaphore> {
        // Share across sessions of this UUID, or across the whole process
        // when only SPEED_CHANNEL is configured.
        self.user
            .or(self.channel)
            .expect("active speed limit")
            .pending
            .clone()
    }

    pub(crate) async fn pace(self, up: bool, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let user = if let Some(r) = self.user {
            let lane = r.lane(up);
            Some((lane, lane.turn().await))
        } else {
            None
        };
        // Keep the async user guard while joining the channel to preserve FIFO order.
        let channel = if let Some(r) = self.channel {
            let lane = r.lane(up);
            Some((lane, lane.turn().await))
        } else {
            None
        };
        // One commit after both waits. Cancellation leaves no future debt.
        let now = Instant::now();
        if let Some((lane, mut next)) = user {
            lane.charge(&mut next, now, bytes);
        }
        if let Some((lane, mut next)) = channel {
            lane.charge(&mut next, now, bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rates_and_input() {
        for value in ["", "0", "  '0' "] {
            assert_eq!(parse("SPEED_USER", value).unwrap(), 0);
        }
        for value in [" 25 ", "\"25\"", "'25'"] {
            assert_eq!(parse("SPEED_USER", value).unwrap(), 25);
        }
        for value in ["-1", "1.5", "123mbps", "4294967296", "abc"] {
            assert!(parse("SPEED_CHANNEL", value).is_err());
        }
        let now = Instant::now();
        let mut next = now;
        Clock::new(25).charge(&mut next, now, crate::consts::fixtures::SPEED_SAMPLE_BYTES);
        assert_eq!(next - now, Duration::from_millis(10));
    }
    #[test]
    fn lifetime_across_inbounds() {
        let limits = Limits::new(25, 500);
        let id = Uuid::nil();
        let first = limits.for_uuid(id);
        let second = limits.for_uuid(id);
        assert!(Arc::ptr_eq(&first, &second));
        drop(first);
        assert_eq!(limits.users.lock().unwrap().len(), 1);
        drop(second);
        assert!(limits.users.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn cancelled_wait_does_not_charge_either_lane() {
        let user = Duplex::new(25);
        let channel = Duplex::new(500);
        let f = Flow {
            user: Some(&user),
            channel: Some(&channel),
            quantum: crate::consts::fixtures::SPEED_SAMPLE_BYTES,
        };
        let start = *user.up.next.lock().await;
        let hold = channel.up.next.lock().await;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(5),
                f.pace(true, crate::consts::fixtures::SPEED_SAMPLE_BYTES)
            )
            .await
            .is_err()
        );
        assert_eq!(start, *user.up.next.lock().await);
        f.pace(false, crate::consts::fixtures::SPEED_SAMPLE_BYTES)
            .await;
        drop(hold);
        f.pace(true, crate::consts::fixtures::SPEED_SAMPLE_BYTES)
            .await;
    }
}
