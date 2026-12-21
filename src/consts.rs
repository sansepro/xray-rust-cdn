//! Static resource limits and defaults. Runtime settings remain in config.
pub(crate) const KIB: usize = 1024;
pub(crate) const MIB: usize = 1024 * KIB;
pub(crate) const MAX_CONFIG_BYTES: usize = 128 * MIB;

pub(crate) mod xhttp {
    use super::{KIB, MIB};

    pub const SHARDS: usize = 64;
    pub const CLOSED_PER_SHARD: usize = 256;
    pub const MAX_SESSIONS: usize = 4096;
    pub const MAX_SESSION_ID_BYTES: usize = 128;
    pub const MAX_BUFFERED_POSTS: usize = 256;
    pub const MAX_FIELDS: usize = 256;
    pub const MAX_STREAM_UP_SECS: usize = 86_400;
    pub const MAX_CHUNK_BYTES: usize = MIB;
    pub const DEFAULT_POST_BYTES: usize = 1_000_000;
    pub const MAX_POST_BYTES: usize = 4 * MIB;
    pub const DEFAULT_PADDING_BYTES: (usize, usize) = (100, 1000);
    pub const MAX_PADDING_BYTES: usize = 8 * KIB;

    pub const MIN_HEADER_BYTES: u32 = (8 * KIB) as u32;
    pub const DEFAULT_HEADER_BYTES: u32 = (32 * KIB) as u32;
    pub const MAX_HEADER_BYTES: u32 = MIB as u32;
    pub const HTTP1_MAX_HEADERS: usize = 320;
    pub const HTTP2_PENDING_GETS: usize = 8;
    pub const HTTP2_READ_PAUSE_MS: u64 = 20;
    pub const HTTP2_MAX_STREAMS: u32 = 128;
    // Leave room for GETs in TCP buffers before Go opens another H2 connection.
    pub const HTTP2_PACED_STREAMS: u32 = 256;
    pub const HTTP2_PACED_HEADER_BYTES: u32 = (64 * KIB) as u32;
    pub const HTTP2_SEND_BUFFER_BYTES: usize = 64 * KIB;

    // Reserve room for a missing packet even under upload pressure.
    pub const UPLOAD_BUDGET_BYTES: usize = 128 * MIB;
    pub const HEAD_RESERVE_BYTES: usize = 4 * MIB;
    pub const WAIT_HEADER_BUDGET_BYTES: usize = 16 * MIB;
    pub const MAX_BUDGET_WAITERS: usize = 256;
    pub const SESSION_BUDGET_BYTES: usize = 8 * MIB;
    pub const SESSION_HEAD_RESERVE_BYTES: usize = MIB;
    pub const MAX_SESSION_WAITERS: usize = 128;
    // Extra pending GETs after TCP authentication share a bounded rate budget.
    pub const MAX_PACED_PENDING_BYTES: usize = 16 * MIB;
    pub const PACED_PENDING_BYTES_PER_MBPS: usize = 6 * 125_000;
    pub const PACKET_WAIT_SECS: u64 = 8;
    pub const POOLED_PACKET_BYTES: usize = 32 * KIB;
    pub const WRITE_BATCH_BYTES: usize = 256 * KIB;
    pub const WRITE_BATCH_PACKETS: usize = 8;

    pub const STREAM_SAMPLE_BYTES: usize = 128 * KIB;
    pub const SLOW_EVENT_US: u64 = 10_000;

    const _: () =
        assert!(HEAD_RESERVE_BYTES >= MAX_POST_BYTES && HEAD_RESERVE_BYTES < UPLOAD_BUDGET_BYTES);
    const _: () = assert!(SESSION_HEAD_RESERVE_BYTES < SESSION_BUDGET_BYTES);
    const _: () = assert!(MAX_HEADER_BYTES as usize <= WAIT_HEADER_BUDGET_BYTES);
}

pub(crate) mod relay {
    use super::KIB;

    pub const MAX_CONNECTIONS: usize = 8192;
    pub const FAST_OPEN_QUEUE: i32 = 256;
    pub const LISTEN_BACKLOG: i32 = 1024;
    pub const SNIFF_THRESHOLD_BYTES: usize = 8 * KIB;
    pub const VLESS_READ_BYTES: usize = 2 * KIB;
    pub const INITIAL_DOWNLOAD_BYTES: usize = 2 * KIB;
    pub const LARGE_READ_BYTES: usize = 8 * KIB;
    pub const DOWNLOAD_FRAME_BYTES: usize = 16 * KIB;
    pub const UPLINK_GRACE_MS: u64 = 1500;
    pub const DRAIN_QUIET_MS: u64 = 300;
    pub const RECOVERED_DRAIN_SECS: u64 = 3;
    pub const PACED_DRAIN_MAX_SECS: u64 = 12;
    pub const UDP_BUFFER_BYTES: usize = u16::MAX as usize;
    pub const MAX_UDP_PAYLOAD_BYTES: usize = UDP_BUFFER_BYTES - 20 - 8; // IPv4 and UDP headers
}

pub(crate) mod speed {
    pub const NS_PER_BYTE_AT_1_MBPS: u64 = 8000;
    pub const QUANTUM_BYTES_PER_MBPS: usize = 1500; // 12 ms of payload
    pub const MAX_QUANTUM_BYTES: usize = 32 * super::KIB;
}

pub(crate) mod routing {
    pub const DNS_CACHE_ENTRIES: usize = 2048;
    pub const MAX_GEODATA_BYTES: usize = 128 * super::MIB;
    pub const REGEX_SIZE_BYTES: usize = 2 * super::MIB;
    pub const WEBHOOK_WORKERS: usize = 32;
    pub const WEBHOOK_QUEUE: usize = 256;
    pub const WEBHOOK_DEDUP_ENTRIES: usize = 65_536;
}

pub(crate) mod management {
    pub const METRICS_REQUEST_BYTES: usize = 4 * super::KIB;
    pub const METRICS_CONNECTIONS: usize = 64;
    pub const LOG_ERROR_BUCKETS: usize = 256;
    pub const LOG_QUEUE: usize = 4096;
    pub const LOG_REPEAT_INTERVAL: u64 = 1000;
}

#[cfg(test)]
pub(crate) mod fixtures {
    pub const HEADER_BYTES: usize = 64 * super::KIB;
    pub const FRAGMENT_BYTES: usize = 4 * super::KIB;
    pub const SPEED_SAMPLE_BYTES: usize = 31_250; // 10 ms at 25 Mbit/s
}
