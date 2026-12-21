use crate::consts::routing as limits;
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Request, Uri,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixStream,
    sync::Semaphore,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    url: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    deduplication: u32,
}
pub struct Hook {
    url: Uri,
    socket: Option<tokio::net::unix::SocketAddr>,
    headers: HeaderMap,
    ttl: Duration,
    seen: Mutex<(Instant, HashMap<String, Option<Instant>>)>,
}
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
static JOBS: Semaphore = Semaphore::const_new(limits::WEBHOOK_WORKERS);
static QUEUE: Semaphore = Semaphore::const_new(limits::WEBHOOK_QUEUE);
static SENT: AtomicU64 = AtomicU64::new(0);
static FAIL: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static DUPLICATES: AtomicU64 = AtomicU64::new(0);
pub fn snapshot() -> serde_json::Value {
    serde_json::json!({"delivered":SENT.load(Relaxed),"failed":FAIL.load(Relaxed),
    "dropped":DROPPED.load(Relaxed),"duplicates":DUPLICATES.load(Relaxed),
    "pending":limits::WEBHOOK_QUEUE - QUEUE.available_permits()})
}
pub async fn drain() {
    // At shutdown do not hold up the process indefinitely on a slow receiver.
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        QUEUE.acquire_many(limits::WEBHOOK_QUEUE as u32),
    )
    .await;
}
pub struct Event<'a> {
    pub email: &'a str,
    pub inbound: &'a str,
    pub protocol: &'a str,
    pub source: SocketAddr,
    pub local: SocketAddr,
    pub network: &'a str,
    pub target: &'a str,
    pub original: &'a str,
    pub route: &'a str,
    pub route_only: bool,
    pub port: u16,
    pub name: &'a str,
}
fn address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
impl Hook {
    pub fn new(settings: Settings) -> Result<Arc<Self>> {
        let raw = settings
            .url
            .strip_prefix("unix://")
            .or_else(|| settings.url.strip_prefix("unix:"))
            .unwrap_or(&settings.url);
        if raw != settings.url {
            ensure!(raw.starts_with(['@', '/']), "invalid Unix webhook address");
        }
        let (url, socket) = if raw.starts_with(['@', '/']) {
            let (addr, resource) = crate::transport::unix::split(raw)?;
            (format!("http://localhost{resource}"), Some(addr.into()))
        } else {
            (settings.url, None)
        };
        ensure!(!url.contains('#'), "unexpected fragment in webhook URL");
        let url: Uri = url
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid webhook URL"))?;
        ensure!(
            matches!(url.scheme_str(), Some("http" | "https"))
                && url.host().is_some()
                && !url.authority().unwrap().as_str().contains('@'),
            "invalid webhook destination"
        );
        let mut headers = HeaderMap::new();
        for (k, v) in settings.headers {
            let k: HeaderName = k.parse()?;
            ensure!(
                !matches!(
                    k.as_str(),
                    "host" | "content-length" | "transfer-encoding" | "connection"
                ),
                "invalid webhook header"
            );
            headers.insert(k, HeaderValue::from_str(&v)?);
        }
        Ok(Arc::new(Self {
            url,
            socket,
            headers,
            ttl: Duration::from_secs(settings.deduplication.into()),
            seen: Mutex::new((Instant::now(), HashMap::new())),
        }))
    }
    pub fn fire(self: &Arc<Self>, ev: &Event<'_>, outbound: &str) {
        let dedup = !self.ttl.is_zero() && !ev.email.is_empty();
        let mut seen = dedup.then(|| self.seen.lock().unwrap());
        if let Some(cache) = &mut seen {
            let now = Instant::now();
            if cache.0 <= now {
                cache.1.retain(|_, t| t.is_none_or(|t| t > now));
                cache.0 = now + Duration::from_secs(30);
            }
            if cache
                .1
                .get(ev.email)
                .is_some_and(|t| t.is_none_or(|t| t > now))
            {
                DUPLICATES.fetch_add(1, Relaxed);
                return;
            }
        }
        let Ok(permit) = QUEUE.try_acquire() else {
            drop(seen);
            DROPPED.fetch_add(1, Relaxed);
            crate::logs::error(&anyhow::anyhow!("webhook queue full"));
            return;
        };
        let key = seen
            .as_mut()
            .filter(|cache| {
                cache.1.len() < limits::WEBHOOK_DEDUP_ENTRIES || cache.1.contains_key(ev.email)
            })
            .map(|cache| {
                cache.1.insert(ev.email.to_owned(), None);
                ev.email.to_owned()
            });
        drop(seen);
        let body = serde_json::json!({"email":(!ev.email.is_empty()).then_some(ev.email),"level":0,"protocol":ev.protocol,
            "network":ev.network,"source":ev.source.to_string(),"destination":address(ev.route,ev.port),
            "originalTarget":format!("{}:{}",ev.network,address(ev.original,ev.port)),
            "routeTarget":ev.route_only.then(||format!("{}:{}",ev.network,address(ev.route,ev.port))),
            "inboundTag":ev.inbound,"inboundName":ev.name,"inboundLocal":ev.local.to_string(),"outboundTag":outbound,
            "ts":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()});
        let hook = self.clone();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        tokio::spawn(async move {
            let _slot = permit;
            let post = async {
                let _active = JOBS.acquire().await?;
                hook.post(Bytes::from(body.to_string())).await
            };
            let result = tokio::time::timeout_at(deadline, post)
                .await
                .context("5s timeout")
                .and_then(|v| v);
            if let Some(key) = key {
                let mut seen = hook.seen.lock().unwrap();
                if result.is_ok() {
                    seen.1.insert(key, Some(Instant::now() + hook.ttl));
                } else {
                    seen.1.remove(&key);
                }
                drop(seen);
            }
            match result {
                Ok(()) => {
                    SENT.fetch_add(1, Relaxed);
                }
                Err(e) => {
                    FAIL.fetch_add(1, Relaxed);
                    let transport = if hook.socket.is_some() {
                        "unix"
                    } else {
                        hook.url.scheme_str().unwrap()
                    };
                    crate::logs::error(&anyhow::anyhow!(
                        "webhook delivery failed ({transport}): {e:#}"
                    ));
                }
            }
        });
    }
    async fn post(&self, data: Bytes) -> Result<()> {
        if let Some(path) = &self.socket {
            let socket = connect_retry(|| UnixStream::connect_addr(path))
                .await
                .context("Unix connect")?;
            return self.send(socket, data).await;
        }
        let host = self.url.host().unwrap().trim_matches(['[', ']']);
        let tls = self.url.scheme_str() == Some("https");
        let port = self.url.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let addrs = tokio::net::lookup_host((host, port))
            .await
            .context("webhook DNS")?
            .take(32)
            .collect::<Vec<_>>();
        let tcp = connect_retry(|| crate::transport::dial::connect(&addrs))
            .await
            .context("webhook TCP connect")?;
        if !tls {
            return self.send(tcp, data).await;
        }
        static TLS: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
        let conn = TLS.get_or_init(|| {
            let roots =
                rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
        });
        self.send(
            conn.connect(host.to_owned().try_into()?, tcp)
                .await
                .context("webhook TLS handshake")?,
            data,
        )
        .await
    }
    async fn send<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
        data: Bytes,
    ) -> Result<()> {
        let (mut client, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
        let mut req = Request::post(self.url.path_and_query().map_or("/", |v| v.as_str()))
            .header("host", self.url.authority().unwrap().as_str())
            .header("content-type", "application/json")
            .header("user-agent", concat!("Origin/", env!("CARGO_PKG_VERSION")))
            .header("content-length", data.len())
            .header("connection", "close")
            .body(Full::new(data))?;
        req.headers_mut().extend(self.headers.clone());
        let response = client.send_request(req);
        tokio::pin!(response);
        // A server can close immediately after its reply. The response is authoritative,
        // even when the connection future and response are ready in the same poll.
        let res = tokio::select! {
            result=&mut response=>result,
            _=conn=>response.await,
        }
        .map_err(|e| {
            anyhow::anyhow!(if e.is_incomplete_message() {
                "incomplete HTTP response (peer closed)"
            } else if e.is_parse() {
                "invalid HTTP response"
            } else {
                "HTTP exchange failed"
            })
        })?;
        ensure!(
            res.status().is_success(),
            "HTTP status {}",
            res.status().as_u16()
        );
        Ok(())
    }
}

// Only retry failures before sending any bytes, never replay a POST with unknown outcome.
async fn connect_retry<T, F: Future<Output = std::io::Result<T>>>(
    connect: impl Fn() -> F,
) -> std::io::Result<T> {
    match connect().await {
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::Interrupted
            ) =>
        {
            tokio::time::sleep(Duration::from_millis(150)).await;
            connect().await
        }
        result => result,
    }
}
