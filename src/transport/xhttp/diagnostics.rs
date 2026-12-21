//! Fixed-cardinality counters. Never include a URL, user ID, address or header.
use crate::consts::xhttp as limits;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub(crate) static ENABLED: LazyLock<bool> =
    LazyLock::new(crate::config::cdn_env::diagnostics_enabled);
static TIMING: LazyLock<bool> = LazyLock::new(crate::config::cdn_env::timing_enabled);

#[derive(Default)]
struct Timing {
    pending: AtomicU64,
    max_us: AtomicU64,
    slow: AtomicU64,
    cancelled: AtomicU64,
}

static PERIOD: AtomicU64 = AtomicU64::new(0);
static STREAMS: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
pub(super) struct StreamSample {
    period: u64,
    bytes: usize,
}

impl StreamSample {
    // Called with the per-session receive lock held, only for unique packets.
    pub(super) fn receive(&mut self, n: usize) {
        if *TIMING && self.crossed(PERIOD.load(Relaxed), n) {
            STREAMS.fetch_add(1, Relaxed);
        }
    }

    fn crossed(&mut self, period: u64, n: usize) -> bool {
        if self.period != period {
            self.period = period;
            self.bytes = 0;
        }
        if self.bytes >= limits::STREAM_SAMPLE_BYTES {
            return false;
        }
        self.bytes += n;
        self.bytes >= limits::STREAM_SAMPLE_BYTES
    }
}

static GAP: LazyLock<Timing> = LazyLock::new(Timing::default);
static PACE: LazyLock<Timing> = LazyLock::new(Timing::default);
static WRITE: LazyLock<Timing> = LazyLock::new(Timing::default);

pub(crate) struct Watch(&'static Timing, std::time::Instant, bool);
impl Watch {
    // A reader dropped with a hole never saw the missing sequence. Do not
    // attribute the drain timeout to packet latency.
    pub(super) fn cancel_gap(mut self) {
        self.0.cancelled.fetch_add(1, Relaxed);
        self.2 = true;
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        let us = self.1.elapsed().as_micros() as u64;
        self.0.pending.fetch_sub(1, Relaxed);
        if self.2 {
            return;
        }
        if us >= limits::SLOW_EVENT_US {
            self.0.slow.fetch_add(1, Relaxed);
        }
        self.0.max_us.fetch_max(us, Relaxed);
    }
}
impl Timing {
    fn start(&'static self) -> Watch {
        self.pending.fetch_add(1, Relaxed);
        Watch(self, std::time::Instant::now(), false)
    }
    fn append(&self, line: &mut String, prefix: &str) {
        use std::fmt::Write;
        let _ = write!(
            line,
            " {prefix}Pending={} {prefix}Over10ms={} {prefix}MaxMs={:.2}",
            self.pending.load(Relaxed),
            self.slow.swap(0, Relaxed),
            self.max_us.swap(0, Relaxed) as f64 / 1000.0
        );
    }
}
pub(crate) fn sequence_gap() -> Option<Watch> {
    (*TIMING).then(|| GAP.start())
}
pub(crate) fn upload_pace() -> Option<Watch> {
    (*TIMING).then(|| PACE.start())
}
pub(crate) fn tcp_write() -> Option<Watch> {
    (*TIMING).then(|| WRITE.start())
}

pub(crate) struct Event(&'static str, AtomicU64);
impl Event {
    pub(crate) fn record(&self) {
        let n = self.1.fetch_add(1, Relaxed).wrapping_add(1);
        if n.is_power_of_two() && *ENABLED {
            eprintln!("cdn {} total={n}", self.0);
        }
    }
    pub(super) fn reject(&self, code: u16) -> super::Reply {
        self.record();
        super::simple(code)
    }
}
macro_rules! counters {
    ($($name:ident => $key:literal),+ $(,)?) => {
        $(pub(crate) static $name: Event= Event($key, AtomicU64::new(0));)+
        pub(super) fn snapshot() -> serde_json::Value {
            serde_json::json!({$($key: $name.1.load(Relaxed)),+})
        }
    }
}
counters! {
    TCP => "tcpAccepted", DENIED => "tcpDenied",
    HTTP => "httpRequests", BAD_HOST => "hostMismatch", BAD_PATH => "pathMismatch",
    ID => "invalidSessionId", XFF => "invalidForwardedFor", SEQ => "invalidSequence",
    NO_SEQ => "payloadWithoutSequence", PAYLOAD => "invalidOrMissingPayload", LARGE => "payloadTooLarge",
    DOWNLOAD => "downloadOpened", FIRST => "uploadStarted", NO_DOWNLOAD => "downloadMissing",
    PACED_WAIT => "pacedWait", WAITERS => "waitersFull", STALL => "waitTimeout", SLOTS => "sessionLimit",
    MEMORY => "budgetRejected", PRESSURE => "budgetWait", PRIORITY => "priority",
    CONFLICT => "seqConflict", SECOND => "duplicateDownload", STRAY => "noSession",
    LATE => "late", GONE => "gone", CANCEL => "downloadClosed", RELAY_ERROR => "relayError",
    EARLY_CLOSE => "closeBeforeTcp", DRAIN => "drainStarted", DRAIN_CAP => "drainDeadline",
    PACED_DRAIN => "pacedDrain", ADAPTIVE => "drainAdaptive", HOLD => "drainExtended", RESUMED => "drainResumed",
    ADDED => "apiAdded", REMOVED => "apiRemoved",
    TIMEOUT => "vlessHeaderTimeout", USER => "unknownUser", AUTH => "vlessAccepted",
}

// Panel queries can reset traffic stats. This monotonic count only tracks
// completed outbound writes, independently of StatsService.
pub(super) static BUFFERED: AtomicU64 = AtomicU64::new(0);
pub(super) static ABANDONED: AtomicU64 = AtomicU64::new(0);
pub(crate) static AFTER_CLOSE: AtomicU64 = AtomicU64::new(0);
pub(super) static LATE_INPUT: AtomicU64 = AtomicU64::new(0);
const DETAILS: [&Event; 31] = [
    &PACED_DRAIN,
    &ADAPTIVE,
    &HOLD,
    &RESUMED,
    &EARLY_CLOSE,
    &DRAIN,
    &DRAIN_CAP,
    &ADDED,
    &REMOVED,
    &AUTH,
    &PACED_WAIT,
    &WAITERS,
    &STALL,
    &SLOTS,
    &MEMORY,
    &PRESSURE,
    &PRIORITY,
    &CONFLICT,
    &SECOND,
    &STRAY,
    &LATE,
    &GONE,
    &CANCEL,
    &RELAY_ERROR,
    &NO_DOWNLOAD,
    &TIMEOUT,
    &PAYLOAD,
    &USER,
    &TCP,
    &HTTP,
    &LARGE,
];
static FORWARDED: AtomicU64 = AtomicU64::new(0);

pub(crate) fn forwarded(n: usize) {
    if *ENABLED {
        FORWARDED.fetch_add(n as u64, Relaxed);
    }
}

#[derive(Default, Debug, PartialEq)]
struct Sample {
    accepted: u64,
    duplicates: u64,
    bytes: u64,
    sent: u64,
    errors: u64,
    waits: u64,
    gaps: u64,
    busy: u64,
    reordered: u64,
    outside: u64,
    details: [u64; DETAILS.len()],
    buffered: u64,
    abandoned: u64,
    after_close: u64,
    late_input: u64,
}
impl Sample {
    fn read() -> Self {
        Self {
            accepted: super::ACCEPTED.load(Relaxed),
            duplicates: super::DUP.load(Relaxed),
            bytes: super::UPLOAD.load(Relaxed),
            sent: FORWARDED.load(Relaxed),
            errors: super::REJECTED.load(Relaxed),
            waits: super::WAIT.load(Relaxed),
            gaps: super::GAPS.load(Relaxed),
            busy: super::BUSY.load(Relaxed),
            reordered: super::REORDER.load(Relaxed),
            outside: super::OUTSIDE.load(Relaxed),
            details: DETAILS.map(|e| e.1.load(Relaxed)),
            buffered: BUFFERED.load(Relaxed),
            abandoned: ABANDONED.load(Relaxed),
            after_close: AFTER_CLOSE.load(Relaxed),
            late_input: LATE_INPUT.load(Relaxed),
        }
    }

    fn line(&self, prev: &Self, seconds: f64, sessions: u64) -> Option<String> {
        if self == prev && sessions == 0 {
            return None;
        }
        let dup = self.duplicates.wrapping_sub(prev.duplicates);
        let packets = self
            .accepted
            .wrapping_sub(prev.accepted)
            .saturating_sub(dup);
        let bytes = self.bytes.wrapping_sub(prev.bytes);
        let sent = self.sent.wrapping_sub(prev.sent);
        let mbps = 8.0 / (seconds * 1e6);
        let mut line = format!(
            "cdn upload seconds={seconds:.2} sessions={sessions} packets={packets} pps={:.1} avgBytes={} inMbps={:.3} outMbps={:.3} httpErrors={} backpressure={} gapTimeouts={} overload={} duplicates={dup} reordered={} outsideWindow={} queuedMiB={:.2} discardedMiB={:.2} afterCloseMiB={:.3} receivedAfterCloseMiB={:.3}",
            packets as f64 / seconds,
            bytes.checked_div(packets).unwrap_or(0),
            bytes as f64 * mbps,
            sent as f64 * mbps,
            self.errors.wrapping_sub(prev.errors),
            self.waits.wrapping_sub(prev.waits),
            self.gaps.wrapping_sub(prev.gaps),
            self.busy.wrapping_sub(prev.busy),
            self.reordered.wrapping_sub(prev.reordered),
            self.outside.wrapping_sub(prev.outside),
            self.buffered as f64 / crate::consts::MIB as f64,
            self.abandoned.wrapping_sub(prev.abandoned) as f64 / crate::consts::MIB as f64,
            self.after_close.wrapping_sub(prev.after_close) as f64 / crate::consts::MIB as f64,
            self.late_input.wrapping_sub(prev.late_input) as f64 / crate::consts::MIB as f64,
        );
        use std::fmt::Write;
        for (i, event) in DETAILS.iter().enumerate() {
            let count = self.details[i].wrapping_sub(prev.details[i]);
            if count != 0 {
                let _ = write!(line, " {}={count}", event.0);
            }
        }
        Some(line)
    }
}

pub(crate) async fn report_upload() {
    let interval = std::time::Duration::from_secs(if *TIMING { 1 } else { 5 });
    let mut prev = Sample::default();
    let mut start = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(interval).await;
        let now = tokio::time::Instant::now();
        let sample = Sample::read();
        if let Some(mut line) = sample.line(
            &prev,
            (now - start).as_secs_f64(),
            super::ACTIVE.load(Relaxed),
        ) {
            if *TIMING {
                use std::fmt::Write;
                let end = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                let streams = STREAMS.swap(0, Relaxed);
                PERIOD.fetch_add(1, Relaxed);
                let _ = write!(line, " endMs={} streams128K={streams}", end.as_millis());
                GAP.append(&mut line, "gap");
                let _ = write!(line, " gapCancelled={}", GAP.cancelled.swap(0, Relaxed));
                WRITE.append(&mut line, "write");
                PACE.append(&mut line, "pace");
            }
            eprintln!("{line}");
        }
        prev = sample;
        start = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upload_report_counts_only_new_bytes_and_unique_packets() {
        let prev = Sample {
            accepted: 6,
            bytes: 42,
            sent: 10,
            ..Sample::default()
        };
        assert!(prev.line(&prev, 5.0, 0).is_none());
        let next = Sample {
            accepted: 27,
            duplicates: 1,
            bytes: 500042,
            sent: 400010,
            ..Sample::default()
        };
        let line = next.line(&prev, 4.0, 1).unwrap();
        assert!(line.contains("packets=20 pps=5.0 avgBytes=25000 inMbps=1.000 outMbps=0.800"));
        assert!(next.line(&next, 5.0, 1).unwrap().contains("avgBytes=0"));
    }

    #[test]
    fn stream_threshold_once_per_period() {
        let mut s = StreamSample::default();
        assert!(!s.crossed(0, limits::STREAM_SAMPLE_BYTES - 1));
        assert!(s.crossed(0, 1));
        assert!(!s.crossed(0, limits::STREAM_SAMPLE_BYTES));
        assert!(!s.crossed(1, 1));
        assert!(s.crossed(3, limits::STREAM_SAMPLE_BYTES));
    }

    #[test]
    fn cancelled_gap_is_not_counted_as_a_packet_arrival() {
        static PROBE: LazyLock<Timing> = LazyLock::new(Timing::default);
        let mut pending = PROBE.start();
        pending.1 -= std::time::Duration::from_millis(300);
        pending.cancel_gap();
        assert_eq!(PROBE.pending.load(Relaxed), 0);
        assert_eq!(PROBE.slow.load(Relaxed), 0);
        assert_eq!(PROBE.max_us.load(Relaxed), 0);
        assert_eq!(PROBE.cancelled.load(Relaxed), 1);
    }

    #[test]
    fn timing_resets_completed_events_and_keeps_live_waits() {
        static PROBE: LazyLock<Timing> = LazyLock::new(Timing::default);
        let watch = PROBE.start();
        let mut line = String::new();
        PROBE.append(&mut line, "probe");
        assert!(line.contains("probePending=1"));
        drop(watch);
        PROBE.slow.store(3, Relaxed);
        PROBE.max_us.store(21010, Relaxed);
        line.clear();
        PROBE.append(&mut line, "probe");
        assert_eq!(line, " probePending=0 probeOver10ms=3 probeMaxMs=21.01");
        line.clear();
        PROBE.append(&mut line, "probe");
        assert_eq!(line, " probePending=0 probeOver10ms=0 probeMaxMs=0.00");
    }
}
