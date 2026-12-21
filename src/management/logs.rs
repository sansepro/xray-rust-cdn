// Keep synchronous filesystem I/O off the network runtime.
use crate::consts::management as limits;
use anyhow::{Context, Result};
use serde::Deserialize;
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    sync::{
        OnceLock,
        mpsc::{SyncSender, sync_channel},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Settings {
    access: Option<String>,
    error: Option<String>,
    loglevel: String,
}
enum Event {
    Message(bool, String),
    Reopen(tokio::sync::oneshot::Sender<Result<()>>),
    Flush(tokio::sync::oneshot::Sender<()>),
}
struct Logs {
    debug: bool,
    tx: SyncSender<Event>,
    access: bool,
    error: bool,
}
static LOGS: OnceLock<Logs> = OnceLock::new();
fn open(path: Option<String>) -> Result<Option<File>> {
    let Some(path) = path.filter(|s| !s.is_empty() && s != "none") else {
        return Ok(None);
    };
    Ok(Some(
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("cannot open log {path}"))?,
    ))
}
impl Settings {
    pub fn start(self) -> Result<()> {
        if self.loglevel == "none" {
            return Ok(());
        }
        let mut access = open(self.access.clone())?;
        let mut error = open(self.error.clone())?;
        if access.is_none() && error.is_none() {
            return Ok(());
        }
        let (tx, rx) = sync_channel::<Event>(limits::LOG_QUEUE);
        let _ = LOGS.set(Logs {
            debug: self.loglevel == "debug",
            tx,
            access: access.is_some(),
            error: error.is_some(),
        });
        std::thread::Builder::new()
            .name("origin-logs".into())
            .spawn(move || {
                for event in rx {
                    let (is_access, msg) = match event {
                        Event::Message(access, message) => (access, message),
                        Event::Flush(done) => {
                            let _ = done.send(());
                            continue;
                        }
                        Event::Reopen(done) => {
                            let _ = done.send((|| {
                                let next_access = open(self.access.clone())?;
                                let next_error = open(self.error.clone())?;
                                access = next_access;
                                error = next_error;
                                Ok(())
                            })());
                            continue;
                        }
                    };
                    let file = if is_access { &mut access } else { &mut error };
                    if let Some(f) = file {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default();
                        let _ = writeln!(
                            f,
                            "{}.{:03} {}",
                            now.as_secs(),
                            now.subsec_millis(),
                            msg.replace(['\n', '\r'], " ")
                        );
                    }
                }
            })?;
        Ok(())
    }
}
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
static EOF: AtomicU64 = AtomicU64::new(0);
static RESET: AtomicU64 = AtomicU64::new(0);
static PIPE: AtomicU64 = AtomicU64::new(0);
static UNREACHABLE: AtomicU64 = AtomicU64::new(0);
static HANDSHAKE_CLOSE: AtomicU64 = AtomicU64::new(0);
pub fn handshake_close() {
    HANDSHAKE_CLOSE.fetch_add(1, Relaxed);
}
static FAILED: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static SESSION: AtomicU64 = AtomicU64::new(0);
pub struct Active;
impl Active {
    pub fn enter() -> Self {
        SESSION.fetch_add(1, Relaxed);
        Self
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        SESSION.fetch_sub(1, Relaxed);
    }
}
pub fn snapshot() -> serde_json::Value {
    serde_json::json!({
        "unreachable":UNREACHABLE.load(Relaxed),
        "handshakeClosed":HANDSHAKE_CLOSE.load(Relaxed),
        "truncated":EOF.load(Relaxed),
        "resets":RESET.load(Relaxed),
        "brokenPipe":PIPE.load(Relaxed),
        "otherErrors":FAILED.load(Relaxed),
        "logQueueDrops":DROPPED.load(Relaxed),
        "sessions":SESSION.load(Relaxed)
    })
}
// Keep the first occurrence of unrelated errors visible even during reset storms.
static OTHER_BUCKETS: [std::sync::atomic::AtomicU64; limits::LOG_ERROR_BUCKETS] =
    [const { std::sync::atomic::AtomicU64::new(0) }; limits::LOG_ERROR_BUCKETS];
pub fn error(msg: &anyhow::Error) {
    use std::io::ErrorKind::*;
    let kind = msg.downcast_ref::<std::io::Error>().map(|e| e.kind());
    let (counter, network) = match kind {
        Some(ConnectionReset | ConnectionAborted) => (&RESET, true),
        Some(NetworkUnreachable | HostUnreachable) => (&UNREACHABLE, true),
        Some(BrokenPipe) => (&PIPE, true),
        Some(UnexpectedEof) => (&EOF, false),
        _ => (&FAILED, false),
    };
    let n = counter.fetch_add(1, Relaxed) + 1;
    if let Some(l) = LOGS.get().filter(|l| l.error) {
        // Peer resets and writes to a closed stream remain visible in metrics.
        if !l.debug && matches!(kind, Some(ConnectionReset | ConnectionAborted | BrokenPipe)) {
            return;
        }
        let repeats = if std::ptr::eq(counter, &FAILED) || std::ptr::eq(counter, &UNREACHABLE) {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            if network {
                format!("{msg:#}").hash(&mut h);
            } else {
                msg.root_cause().to_string().hash(&mut h);
            }
            OTHER_BUCKETS[(h.finish() % OTHER_BUCKETS.len() as u64) as usize].fetch_add(1, Relaxed)
                + 1
        } else {
            n
        };
        if !l.debug
            && ((network && repeats > 1 && !repeats.is_power_of_two())
                || (!network
                    && repeats > 32
                    && !repeats.is_power_of_two()
                    && repeats % limits::LOG_REPEAT_INTERVAL != 0))
        {
            return;
        }
        if l.tx
            .try_send(Event::Message(
                false,
                format!("connection [category_total={n}]: {msg:#}"),
            ))
            .is_err()
        {
            DROPPED.fetch_add(1, Relaxed);
        }
    }
}
pub fn access(
    peer: std::net::IpAddr,
    network: &str,
    host: &str,
    port: u16,
    node: &crate::control::Node,
    user: &crate::control::Client,
) {
    if let Some(l) = LOGS.get().filter(|l| l.access)
        && l.tx
            .try_send(Event::Message(
                true,
                format!(
                    "from {peer} accepted {network}:{host}:{port} [{} -> {}] email: {}",
                    node.tag, node.outbound, user.email
                ),
            ))
            .is_err()
    {
        DROPPED.fetch_add(1, Relaxed);
    }
}

pub async fn flush() {
    if let Some(logs) = LOGS.get() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if logs.tx.try_send(Event::Flush(tx)).is_ok() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), rx).await;
        }
    }
}
pub async fn reopen() -> Result<()> {
    if let Some(logs) = LOGS.get() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        logs.tx
            .try_send(Event::Reopen(tx))
            .map_err(|_| anyhow::anyhow!("logger busy"))?;
        rx.await??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_categories() {
        let before = snapshot();
        for (code, key) in [(101, "unreachable"), (104, "resets"), (32, "brokenPipe")] {
            error(
                &anyhow::Error::from(std::io::Error::from_raw_os_error(code))
                    .context("test connection"),
            );
            assert_eq!(snapshot()[key], before[key].as_u64().unwrap() + 1);
        }
        handshake_close();
        assert_eq!(
            snapshot()["handshakeClosed"],
            before["handshakeClosed"].as_u64().unwrap() + 1
        );
        assert_eq!(before["truncated"], snapshot()["truncated"]);
    }
}
