use crate::config::cdn_env::SessionScope;
use crate::consts::xhttp as limits;
use crate::relay::{Peer, Service};
use crate::transport::download::{self, Download};
use anyhow::{Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response,
    body::{Frame, Incoming},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    convert::Infallible,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{self, AsyncRead, AsyncWrite},
    sync::{Semaphore, oneshot},
    time::timeout,
};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    path: String,
    #[serde(rename = "sessionIDTable", alias = "SessionIDTable")]
    _id_table: Option<String>,
    #[serde(rename = "sessionIDLength", alias = "SessionIDLength")]
    id_length: Option<serde_json::Value>,
    #[serde(rename = "sessionIDPlacement")]
    session_placement: String,
    #[serde(rename = "sessionIDKey")]
    session_key: String,
    seq_placement: String,
    seq_key: String,
    uplink_data_placement: String,
    uplink_data_key: String,
    uplink_chunk_size: Option<serde_json::Value>,
    sc_stream_up_server_secs: Option<serde_json::Value>,
    mode: String,
    host: String,
    #[serde(alias = "noGRPCHeader")]
    #[serde(rename = "noGrpcHeader")]
    _no_grpc_header: bool,
    #[serde(alias = "noSSEHeader")]
    no_sse_header: bool,
    sc_max_each_post_bytes: Option<serde_json::Value>,
    sc_max_buffered_posts: usize,
    server_max_header_bytes: u32,
    x_padding_bytes: Option<serde_json::Value>,
    extra: Option<Box<Settings>>,
    #[serde(alias = "uplinkHTTPMethod")]
    uplink_http_method: String,
    #[serde(rename = "xmux")]
    _xmux: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(rename = "scMinPostsIntervalMs")]
    _client_interval: Option<serde_json::Value>,
    headers: HashMap<String, String>,
}
type Body = UnsyncBoxBody<Bytes, io::Error>;
type Reply = Response<Body>;

pub(crate) mod diagnostics;
use diagnostics as diag;
mod base64url;
mod budget;
mod payload;
mod pressure;
mod window;
use ipnet::IpNet;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
pub(crate) use window::Reader;
use window::{Packet, Window};
static DUP: AtomicU64 = AtomicU64::new(0);
static REORDER: AtomicU64 = AtomicU64::new(0);
static WAIT: AtomicU64 = AtomicU64::new(0);
static OUTSIDE: AtomicU64 = AtomicU64::new(0);
static GAPS: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicU64 = AtomicU64::new(0);
static UPLOAD: AtomicU64 = AtomicU64::new(0);
static REJECTED: AtomicU64 = AtomicU64::new(0);
static BUSY: AtomicU64 = AtomicU64::new(0);
static ACCEPTED: AtomicU64 = AtomicU64::new(0);
pub fn snapshot() -> serde_json::Value {
    serde_json::json!({
        "sessions": ACTIVE.load(Relaxed),
        "acceptedPackets": ACCEPTED.load(Relaxed),
        "queuedTotalBytes": UPLOAD.load(Relaxed),
        "duplicates": DUP.load(Relaxed),
        "reordered": REORDER.load(Relaxed),
        "backpressure": WAIT.load(Relaxed),
        "outsideWindow": OUTSIDE.load(Relaxed),
        "gapTimeouts": GAPS.load(Relaxed),
        "httpErrors": REJECTED.load(Relaxed),
        "overload": BUSY.load(Relaxed),
        "afterCloseBytes":diag::AFTER_CLOSE.load(Relaxed),
        "receivedAfterCloseBytes":diag::LATE_INPUT.load(Relaxed),
        "bufferedBytes":diag::BUFFERED.load(Relaxed),
        "abandonedBytes":diag::ABANDONED.load(Relaxed),
        "diagnostics": diag::snapshot()
    })
}
#[derive(Hash, Eq, PartialEq, Clone)]
enum Scope {
    Direct(IpAddr),
    Forwarded(IpAddr),
    TrustedPool,
}
// Keep numeric IDs and canonical UUIDs inline. Longer IDs retain their full bytes.
type SessionId = smallvec::SmallVec<[u8; 36]>;
type Key = (Scope, SessionId);
struct Slot {
    download: Option<oneshot::Sender<(Download, oneshot::Receiver<()>)>>,
    window: Arc<Window>,
}
#[derive(Default)]
struct Shard {
    live: HashMap<Key, Slot>,
    // Delayed HTTP requests can outlive the session by several seconds.
    // Remember only bounded, keyed hashes. Do not retain request data.
    closed: std::collections::VecDeque<(u64, std::time::Instant)>,
}
impl Shard {
    fn finish(&mut self, key: &Key, hash: u64) {
        self.live.remove(key);
        if self.closed.len() == limits::CLOSED_PER_SHARD {
            self.closed.pop_front();
        }
        self.closed.push_back((hash, std::time::Instant::now()));
    }
    fn recent(
        closed: &mut std::collections::VecDeque<(u64, std::time::Instant)>,
        hash: u64,
    ) -> bool {
        let now = std::time::Instant::now();
        while closed
            .front()
            .is_some_and(|(_, time)| now.duration_since(*time) >= Duration::from_secs(12))
        {
            closed.pop_front();
        }
        closed.iter().rev().any(|(id, _)| *id == hash)
    }
}
pub struct Http {
    cfg: Settings,
    max_post: usize,
    padding: (usize, usize),
    budget: budget::Budget,
    slots: Arc<Semaphore>,
    sessions: [Mutex<Shard>; limits::SHARDS],
    hash: RandomState,
    trusted: Vec<IpNet>,
    pub(crate) session_scope: SessionScope,
}
fn simple(status: u16) -> Reply {
    if status == 410 {
        diag::GONE.record();
    }
    if status >= 400 {
        REJECTED.fetch_add(1, Relaxed);
    }
    if status == 503 {
        BUSY.fetch_add(1, Relaxed);
    }
    Response::builder()
        .status(status)
        .header("cache-control", "private, no-store")
        .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
        .unwrap()
}
fn bounds(
    raw: Option<serde_json::Value>,
    default: (usize, usize),
    limit: usize,
) -> Result<(usize, usize)> {
    let Some(value) = raw else { return Ok(default) };
    let v = value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string());
    let (a, b) = v.split_once('-').unwrap_or((&v, &v));
    let range = (a.parse()?, b.parse()?);
    if range == (0, 0) {
        return Ok(default);
    }
    ensure!(
        range.0 > 0 && range.0 <= range.1 && range.1 <= limit,
        "XHTTP range outside supported limits"
    );
    Ok(range)
}
fn field<'a>(req: &'a Request<Incoming>, place: &str, key: &str) -> Option<&'a str> {
    let pair = |s: &'a str| {
        s.trim()
            .split_once('=')
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
    };
    match place {
        "cookie" => req
            .headers()
            .get_all("cookie")
            .iter()
            .filter_map(|s| s.to_str().ok())
            .flat_map(|s| s.split(';'))
            .find_map(pair),
        "query" => req.uri().query()?.split('&').find_map(pair),
        "header" => req.headers().get(key)?.to_str().ok(),
        _ => None,
    }
}
fn pick((lo, hi): (usize, usize)) -> usize {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut r = [0; 4];
    let _ = SystemRandom::new().fill(&mut r);
    lo + u32::from_be_bytes(r) as usize % (hi - lo + 1)
}
impl Http {
    pub fn new(mut cfg: Settings, session_scope: SessionScope) -> Result<Self> {
        if let Some(extra) = cfg.extra.take() {
            ensure!(extra.extra.is_none(), "nested xhttpSettings.extra");
            cfg = Settings {
                host: cfg.host,
                path: cfg.path,
                mode: cfg.mode,
                ..*extra
            };
        }
        if let Some(map) = cfg._xmux.take() {
            let mut concurrency = false;
            let mut connections = false;
            for (k, v) in map {
                match k.as_str() {
                    "hKeepAlivePeriod" => ensure!(v.as_i64().is_some(), "invalid xmux keepalive"),
                    "maxConcurrency" | "maxConnections" | "hMaxRequestTimes" | "cMaxReuseTimes"
                    | "hMaxReusableSecs" => {
                        let enabled = bounds(Some(v), (0, 0), i32::MAX as usize)?.1 > 0;
                        concurrency |= enabled && k == "maxConcurrency";
                        connections |= enabled && k == "maxConnections";
                    }
                    _ => anyhow::bail!("unsupported xmux option {k}"),
                }
            }
            ensure!(
                !(connections && concurrency),
                "xmux maxConnections and maxConcurrency are mutually exclusive"
            );
        }
        if let Some(v) = cfg._client_interval.take() {
            if let Some(end) = v.as_str().and_then(|s| s.strip_prefix("0-")) {
                end.parse::<i32>()
                    .ok()
                    .filter(|n| *n >= 0)
                    .ok_or_else(|| anyhow::anyhow!("invalid interval"))?;
            } else {
                bounds(Some(v), (0, 0), i32::MAX as usize)?;
            }
        }
        for (place, key, h, q) in [
            (
                &mut cfg.session_placement,
                &mut cfg.session_key,
                "X-Session",
                "x_session",
            ),
            (&mut cfg.seq_placement, &mut cfg.seq_key, "X-Seq", "x_seq"),
        ] {
            if place.is_empty() {
                *place = "path".into();
            }
            ensure!(
                matches!(place.as_str(), "path" | "cookie" | "header" | "query"),
                "invalid XHTTP placement"
            );
            if key.is_empty() {
                *key = if place == "header" { h } else { q }.to_owned()
            }
            ensure!(
                key.len() <= 128
                    && key
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
                "invalid XHTTP key"
            );
        }

        bounds(
            cfg.sc_stream_up_server_secs.take(),
            (20, 80),
            limits::MAX_STREAM_UP_SECS,
        )?;
        bounds(cfg.id_length.take(), (0, 0), limits::MAX_SESSION_ID_BYTES)?;
        bounds(
            cfg.uplink_chunk_size.take(),
            (0, 0),
            limits::MAX_CHUNK_BYTES,
        )?;
        ensure!(
            cfg.mode == "packet-up",
            "CDN edition requires mode packet-up"
        );
        ensure!(
            cfg.uplink_http_method == "GET",
            "set uplinkHTTPMethod to GET"
        );
        ensure!(
            matches!(cfg.uplink_data_placement.as_str(), "header" | "cookie"),
            "expected header or cookie"
        );
        ensure!(
            cfg.seq_placement == "path"
                || cfg.seq_placement != cfg.session_placement
                || !cfg.seq_key.eq_ignore_ascii_case(&cfg.session_key),
            "use different keys for session and sequence"
        );
        if cfg.uplink_data_key.is_empty() {
            cfg.uplink_data_key = if cfg.uplink_data_placement == "cookie" {
                "x_data"
            } else {
                "X-Data"
            }
            .into()
        }
        ensure!(
            cfg.uplink_data_key.len() < 128
                && cfg
                    .uplink_data_key
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        );
        let max_post = bounds(
            cfg.sc_max_each_post_bytes.take(),
            (limits::DEFAULT_POST_BYTES, limits::DEFAULT_POST_BYTES),
            limits::MAX_POST_BYTES,
        )?
        .1;
        let padding = bounds(
            cfg.x_padding_bytes.take(),
            limits::DEFAULT_PADDING_BYTES,
            limits::MAX_PADDING_BYTES,
        )?;
        if cfg.sc_max_buffered_posts == 0 {
            cfg.sc_max_buffered_posts = 30
        }
        ensure!(
            cfg.sc_max_buffered_posts <= limits::MAX_BUFFERED_POSTS,
            "scMaxBufferedPosts limit {}",
            limits::MAX_BUFFERED_POSTS
        );
        if cfg.server_max_header_bytes == 0 {
            cfg.server_max_header_bytes = limits::DEFAULT_HEADER_BYTES
        }
        ensure!(
            (limits::MIN_HEADER_BYTES..=limits::MAX_HEADER_BYTES)
                .contains(&cfg.server_max_header_bytes),
            "unsupported serverMaxHeaderBytes"
        );
        ensure!(
            !cfg.headers.keys().any(|k| k.eq_ignore_ascii_case("host")),
            "set xhttpSettings.host directly"
        );
        ensure!(!cfg.path.contains('#'), "unsupported xhttp path parameters");
        if let Some(index) = cfg.path.find('?') {
            cfg.path.truncate(index)
        }
        if !cfg.path.starts_with('/') {
            cfg.path.insert(0, '/')
        }
        if (cfg.session_placement == "path" || cfg.seq_placement == "path")
            && !cfg.path.ends_with('/')
        {
            cfg.path.push('/')
        }

        let trusted = std::env::var("ORIGIN_CDN_PROXIES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::parse::<IpNet>)
            .collect::<Result<Vec<_>, _>>()?;
        ensure!(
            trusted.iter().all(|n| n.prefix_len() > 0),
            "refusing unrestricted proxy trust"
        );
        Ok(Self {
            session_scope,
            budget: budget::Budget::new(cfg.server_max_header_bytes as usize),
            cfg,
            max_post,
            padding,
            slots: Arc::new(Semaphore::new(limits::MAX_SESSIONS)),
            sessions: std::array::from_fn(|_| Mutex::default()),
            hash: RandomState::new(),
            trusted,
        })
    }
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
        srv: Arc<Service>,
        peer: Peer,
        mut stop: tokio::sync::watch::Receiver<()>,
    ) -> Result<()> {
        let direct = !self
            .trusted
            .iter()
            .any(|net| net.contains(&peer.remote.ip().to_canonical()));
        let reads =
            (direct && srv.speed.enabled()).then(|| Arc::new(pressure::Pressure::default()));
        let streams = if reads.is_some()
            && self.cfg.server_max_header_bytes <= limits::HTTP2_PACED_HEADER_BYTES
        {
            limits::HTTP2_PACED_STREAMS
        } else {
            limits::HTTP2_MAX_STREAMS
        };
        let stream = pressure::Socket::new(stream, reads.clone());
        let svc = service_fn(move |req: Request<Incoming>| {
            let reads = reads
                .as_ref()
                .filter(|_| req.version() == hyper::Version::HTTP_2)
                .cloned();
            let srv = srv.clone();
            async move {
                let reply = srv
                    .http
                    .request(req, srv.clone(), peer, reads.as_deref())
                    .await;
                Ok::<_, Infallible>(reply)
            }
        });
        let mut builder = Builder::new(TokioExecutor::new());
        builder
            .http2()
            .max_concurrent_streams(streams)
            .max_send_buf_size(limits::HTTP2_SEND_BUFFER_BYTES)
            .max_header_list_size(self.cfg.server_max_header_bytes);
        builder
            .http1()
            .max_headers(limits::HTTP1_MAX_HEADERS)
            .max_buf_size(self.cfg.server_max_header_bytes as usize)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(15));
        let connection = builder.serve_connection(TokioIo::new(stream), svc);
        tokio::pin!(connection);
        tokio::select! {
            result = &mut connection => result,
            _ = stop.changed() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
        }
        .map_err(|e| anyhow::anyhow!("{e}"))
    }
    fn response(
        &self,
        reader: tokio::sync::mpsc::Receiver<Bytes>,
        guard: oneshot::Sender<()>,
    ) -> Reply {
        let frames = ReceiverStream::new(reader).map(move |r| {
            let _keep = &guard;
            Ok::<_, io::Error>(Frame::data(r))
        });
        let len = pick(self.padding);
        let mut builder = Response::builder()
            .header("cache-control", "private, no-store, no-transform")
            .header("x-accel-buffering", "no")
            .header("x-padding", "X".repeat(len));
        if !self.cfg.no_sse_header {
            builder = builder.header("content-type", "text/event-stream")
        }
        builder
            .body(StreamBody::new(frames).boxed_unsync())
            .unwrap()
    }

    // Direct clients cannot select another client's source address. Only explicitly
    // trusted peers may forward XFF. Walk it from the origin towards the client.
    fn scope(&self, peer: &mut Peer, req: &Request<Incoming>, id: &str) -> Option<Scope> {
        let ip = peer.remote.ip().to_canonical();
        let trusted = |ip| self.trusted.iter().any(|net| net.contains(&ip));
        if !trusted(ip) {
            return Some(Scope::Direct(ip));
        }
        // A local reverse proxy may report a different CDN exit on each request.
        // Opt in only on loopback. Never merge unrelated TCP peers.
        let local = self.session_scope == SessionScope::Peer && ip.is_loopback();
        let mut hops = 0;
        for value in req.headers().get_all("x-forwarded-for").iter().rev() {
            for field in value.to_str().ok()?.rsplit(',') {
                hops += 1;
                if hops > 32 {
                    return None;
                }
                let forwarded = field.trim().parse::<IpAddr>().ok()?.to_canonical();
                if !trusted(forwarded) {
                    peer.remote.set_ip(forwarded);
                    return Some(if local {
                        Scope::Direct(ip)
                    } else {
                        Scope::Forwarded(forwarded)
                    });
                }
            }
        }
        // A shared origin pool without client metadata requires long session IDs.
        if !local && hops == 0 && id.len() >= 22 {
            Some(Scope::TrustedPool)
        } else {
            Some(Scope::Direct(ip))
        }
    }
    fn bound_window(&self, index: usize, key: &Key) -> Option<Arc<Window>> {
        let shard = self.sessions[index].lock().unwrap();
        let window = shard
            .live
            .get(key)
            .filter(|s| s.download.is_none())
            .map(|s| s.window.clone());
        drop(shard);
        window
    }

    async fn request(
        &self,
        req: Request<Incoming>,
        srv: Arc<Service>,
        mut peer: Peer,
        reads: Option<&pressure::Pressure>,
    ) -> Reply {
        diag::HTTP.record();
        if req.method() != Method::GET {
            return simple(405);
        }
        if req.headers().contains_key("transfer-encoding")
            || req
                .headers()
                .get("content-length")
                .is_some_and(|v| v != "0")
        {
            return simple(400);
        }
        let host = req
            .uri()
            .host()
            .or_else(|| req.headers().get("host")?.to_str().ok()?.split(':').next())
            .unwrap_or("");
        if !self.cfg.host.is_empty() && !self.cfg.host.eq_ignore_ascii_case(host) {
            return diag::BAD_HOST.reject(404);
        }
        let Some(rest) = req.uri().path().strip_prefix(&self.cfg.path) else {
            return diag::BAD_PATH.reject(404);
        };
        if !rest.is_empty() && !self.cfg.path.ends_with('/') && !rest.starts_with('/') {
            return diag::BAD_PATH.reject(404);
        }
        let mut path = rest.split('/').filter(|v| !v.is_empty());
        let mut read = |place: &str, key: &str| {
            if place == "path" {
                path.next()
            } else {
                field(&req, place, key)
            }
        };
        let id = read(&self.cfg.session_placement, &self.cfg.session_key).unwrap_or("");
        let seq = read(&self.cfg.seq_placement, &self.cfg.seq_key);
        if path.next().is_some() {
            return diag::BAD_PATH.reject(404);
        }

        if id.is_empty()
            || id.len() > limits::MAX_SESSION_ID_BYTES
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return diag::ID.reject(400);
        }
        let Some(scope) = self.scope(&mut peer, &req, id) else {
            return diag::XFF.reject(400);
        };
        let key = (scope, SessionId::from_slice(id.as_bytes()));
        let hash = self.hash.hash_one(&key);
        if let Some(p) = reads {
            p.observe(hash);
        }
        let index = hash as usize % limits::SHARDS;
        if seq.is_none() {
            let name = &self.cfg.uplink_data_key;
            let payload = if self.cfg.uplink_data_placement == "header" {
                req.headers().contains_key(format!("{name}-0"))
            } else {
                field(&req, "cookie", &format!("{name}_0")).is_some()
            };
            if payload {
                return diag::NO_SEQ.reject(400);
            }
        }
        let item = if let Some(value) = seq {
            let Ok(n) = value.parse::<u64>() else {
                return diag::SEQ.reject(400);
            };
            if n == u64::MAX {
                return diag::SEQ.reject(400);
            }
            let mut required = 0;
            let data = match payload::decode(
                req.headers(),
                &self.cfg.uplink_data_key,
                self.cfg.uplink_data_placement == "cookie",
                self.max_post,
                |bytes| {
                    required = bytes;
                    self.budget.try_regular(bytes)
                },
            ) {
                Ok(data) => data,
                Err(503) => {
                    // A saturated upload may only wait on its original, bound
                    // session. Never reattach to another session after awaiting.
                    let window = self.bound_window(index, &key);
                    let Some(window) = window else {
                        return diag::MEMORY.reject(503);
                    };
                    let permit = match self.budget.wait(&window, n, required).await {
                        Ok(p) => p,
                        Err(503) => return diag::MEMORY.reject(503),
                        Err(code) => return simple(code),
                    };
                    let packet = match payload::decode(
                        req.headers(),
                        &self.cfg.uplink_data_key,
                        self.cfg.uplink_data_placement == "cookie",
                        self.max_post,
                        |bytes| (bytes == required).then_some(permit),
                    ) {
                        Ok(p) => p,
                        Err(code) => return diag::PAYLOAD.reject(code),
                    };
                    drop(req);
                    return Self::enqueue(window, n, packet, reads).await;
                }
                Err(400) => return diag::PAYLOAD.reject(400),
                Err(413) => return diag::LARGE.reject(413),
                Err(code) => return simple(code),
            };
            Some((n, data))
        } else {
            None
        };
        // Keep the guard and entry borrows outside the async suspension point.
        let window = {
            let mut sessions = self.sessions[index].lock().unwrap();
            let Shard { live, closed } = &mut *sessions;
            let slot = match live.entry(key) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    if Shard::recent(closed, hash) {
                        return diag::LATE.reject(410);
                    }
                    if item
                        .as_ref()
                        .is_some_and(|(n, _)| *n >= self.cfg.sc_max_buffered_posts as u64)
                    {
                        return diag::STRAY.reject(409);
                    }
                    let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                        return diag::SLOTS.reject(503);
                    };
                    let window = Window::new(self.cfg.sc_max_buffered_posts);
                    let read = window::Reader::new(window.clone());
                    let (tx, rx) = oneshot::channel::<(Download, oneshot::Receiver<()>)>();
                    let key = e.key().clone();
                    ACTIVE.fetch_add(1, Relaxed);
                    tokio::spawn(async move {
                        let _permit = permit;
                        // Do not dial a target until the download side exists.
                        if let Ok(Ok((writer, closed))) = timeout(Duration::from_secs(12), rx).await
                        {
                            let result = srv.session_io(read, writer, peer, closed).await;
                            if result.is_err() {
                                diag::RELAY_ERROR.record();
                            }
                            report(result);
                        } else {
                            diag::NO_DOWNLOAD.record();
                        }
                        srv.http.sessions[index].lock().unwrap().finish(&key, hash);
                        ACTIVE.fetch_sub(1, Relaxed);
                    });
                    e.insert(Slot {
                        window,
                        download: Some(tx),
                    })
                }
            };
            if item.is_none() {
                let Some(tx) = slot.download.take() else {
                    return diag::SECOND.reject(409);
                };
                drop(sessions);
                let (writer, reader) = download::channel();
                let (guard, closed) = oneshot::channel();
                if tx.send((writer, closed)).is_err() {
                    return simple(410);
                }
                diag::DOWNLOAD.record();
                return self.response(reader, guard);
            }
            let window = slot.window.clone();
            drop(sessions);
            window
        };
        let (n, data) = item.unwrap();
        drop(req);
        Self::enqueue(window, n, data, reads).await
    }
    async fn enqueue(
        window: Arc<Window>,
        n: u64,
        data: Packet,
        reads: Option<&pressure::Pressure>,
    ) -> Reply {
        let status = window.admit(n, data, reads).await;
        if status == 200 {
            if n == 0 {
                diag::FIRST.record();
            }
            ACCEPTED.fetch_add(1, Relaxed);
        }
        simple(status)
    }
}
fn report(result: Result<()>) {
    if let Err(e) = result {
        crate::logs::error(&e);
        if *crate::config::cdn_env::DEBUG {
            eprintln!("xhttp: {e}")
        }
    }
}
