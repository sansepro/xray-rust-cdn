use crate::consts::relay as limits;
use crate::control::{Client, Node};
use crate::xhttp::diagnostics as diag;
use anyhow::{Context, Result, bail, ensure};
use bytes::BytesMut;

use std::{
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering::Relaxed},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    time::{Duration, timeout},
};

#[derive(Clone, Copy)]
pub(crate) struct Peer {
    pub remote: SocketAddr,
    pub local: SocketAddr,
}
impl Peer {
    fn ip(self) -> IpAddr {
        self.remote.ip()
    }
}

mod vless;
use vless::{Body, Input, Output};
#[derive(Clone, Copy)]
pub struct Policy {
    handshake: Duration,
    pub(crate) idle: Duration,
    pub(crate) uplink_only: Duration,
    paced_drain: Duration,
    pub(crate) downlink_only: Duration,
}
impl Policy {
    pub fn new(v: serde_json::Value) -> Result<Self> {
        let level = &v["levels"]["0"];
        let seconds = |field: &str, default: u64| -> Result<Duration> {
            if level[field].is_null() {
                return Ok(Duration::from_secs(default));
            }
            let n = level[field]
                .as_u64()
                .with_context(|| format!("invalid policy.levels.0.{field}"))?;
            ensure!(n <= u32::MAX as u64);
            Ok(Duration::from_secs(n))
        };
        let p = Self {
            handshake: seconds("handshake", 12)?,
            idle: seconds("connIdle", 300)?,
            uplink_only: seconds("uplinkOnly", 5)?,
            // Explicit policy still wins. Only a paced TCP half-close can use
            // the extended default and only while a queued write makes progress.
            paced_drain: seconds("uplinkOnly", limits::PACED_DRAIN_MAX_SECS)?
                .min(Duration::from_secs(limits::PACED_DRAIN_MAX_SECS)),
            downlink_only: seconds("downlinkOnly", 5)?,
        };
        ensure!(
            !p.idle.is_zero() && !p.handshake.is_zero(),
            "connIdle and handshake must be positive"
        );
        Ok(p)
    }
}
pub struct Service {
    pub(crate) speed: Arc<super::speed::Limits>,
    pub dns: Arc<crate::dns::Dns>,
    pub policy: Policy,
    pub listen: SocketAddr,
    pub http_sources: Vec<ipnet::IpNet>,
    pub node: Arc<Node>,

    pub allow_echo: bool,
    pub echo_udp: bool,
    pub opts: crate::sockopt::Options,
    pub route_strategy: crate::route::Strategy,
    pub rules: Arc<Vec<crate::route::Rule>>,
    pub http: crate::xhttp::Http,
    pub tls: Option<tokio_rustls::TlsAcceptor>,
    pub sniff: Option<crate::sniff::Sniff>,
}
pub(crate) fn permitted(ip: IpAddr, allow_echo: bool) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            if v.is_loopback() {
                allow_echo && v == std::net::Ipv4Addr::LOCALHOST
            } else {
                !(v.is_private()
                    || v.is_link_local()
                    || v.is_multicast()
                    || v.is_unspecified()
                    || v.is_broadcast()
                    || v.octets()[0] == 0
                    || v.octets()[0] >= 240
                    || v.octets()[0] == 100 && (64..=127).contains(&v.octets()[1]))
            }
        }
        IpAddr::V6(v) => {
            !(v.is_loopback()
                || v.is_unique_local()
                || v.is_unicast_link_local()
                || v.is_multicast()
                || v.is_unspecified())
        }
    }
}

impl Service {
    pub async fn run(self, stop: tokio::sync::watch::Receiver<()>) -> Result<()> {
        let listener = self.opts.listen(self.listen).context("bind inbound")?;
        if *diag::ENABLED {
            eprintln!(
                "cdn inbound={:?} listening={} tls={} users={} sessionScope={}",
                self.node.tag,
                self.listen,
                self.tls.is_some(),
                self.node.user_count(),
                self.http.session_scope.name()
            );
        }
        let srv = Arc::new(self);
        let slots = Arc::new(Semaphore::new(limits::MAX_CONNECTIONS));
        loop {
            let permit = slots.clone().acquire_owned().await?;
            let (socket, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::ConnectionAborted
                            | ErrorKind::Interrupted
                            | ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                    ) =>
                {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            if !srv.http_sources.is_empty() {
                let ip = peer.ip().to_canonical();
                if !srv.http_sources.iter().any(|net| net.contains(&ip)) {
                    diag::DENIED.record();
                    continue;
                }
            }
            diag::TCP.record();
            let srv = srv.clone();
            let stop = stop.clone();
            tokio::spawn(async move {
                let _permit = permit;

                if let Err(e) = srv
                    .clone()
                    .handle(socket, peer, stop)
                    .await
                    .with_context(|| format!("inbound {} / {}", srv.node.tag, "XHTTP"))
                {
                    crate::logs::error(&e);
                    if *crate::config::cdn_env::DEBUG {
                        eprintln!("connection: {e}")
                    }
                }
            });
        }
    }
    async fn handle(
        self: Arc<Self>,
        socket: TcpStream,
        peer: SocketAddr,
        stop: tokio::sync::watch::Receiver<()>,
    ) -> Result<()> {
        let peer = Peer {
            remote: peer,
            local: socket.local_addr()?,
        };
        socket.set_nodelay(self.opts.tcp_no_delay.unwrap_or(true))?;
        if let Some(acceptor) = &self.tls {
            let stream = match timeout(self.policy.handshake, acceptor.accept(socket)).await? {
                Ok(stream) => stream,
                Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
                    crate::logs::handshake_close();
                    return Ok(());
                }
                Err(err) => return Err(err.into()),
            };
            self.http.serve(stream, self.clone(), peer, stop).await
        } else {
            self.http.serve(socket, self.clone(), peer, stop).await
        }
    }
    pub async fn session_io(
        &self,
        wire: crate::xhttp::Reader,
        writer: crate::transport::download::Download,
        peer: Peer,
        mut closed: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<()> {
        // A vanished HTTP stream must not initiate an outbound connection.
        // UDP and the entire TCP setup phase keep immediate cancellation.
        let setup = async {
            let mut input = Input {
                wire,

                buf: BytesMut::new(),
            };
            let output = Output {
                wire: writer,

                first: true,
            };
            let Some((user, cmd, host, port)) = timeout(self.policy.handshake, async {
                if !input.more().await? {
                    return Ok(None);
                }
                input.header(&self.node).await.map(Some)
            })
            .await
            .inspect_err(|_| diag::TIMEOUT.record())?
            .context("VLESS header")?
            else {
                return Ok(None);
            };
            diag::AUTH.record();
            let _active = crate::logs::Active::enter();
            let _visit = user.meter.enter(peer.ip());
            let mut body = Body { input };
            if cmd != 1 {
                Box::pin(datagram::relay(
                    self,
                    &user,
                    body,
                    output,
                    peer,
                    (cmd == 2).then_some((host, port)),
                ))
                .await
                .context("VLESS UDP/XUDP")?;
                return Ok(None);
            }
            let mut pre = BytesMut::new();
            let mut sniffed = None;
            if let Some(sniff) = &self.sniff {
                // Keep partial data in Input across the sniffing timeout.
                let ready = if body.input.buf.is_empty() {
                    match timeout(Duration::from_millis(300), body.input.more()).await {
                        Ok(Ok(false)) => return Ok(None),
                        Ok(Ok(true)) => true,
                        Ok(Err(err)) => return Err(err).context("sniff first payload"),
                        Err(_) => false,
                    }
                } else {
                    true
                };
                if ready {
                    pre = timeout(self.policy.handshake, body.chunk()).await??;
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
                    while crate::sniff::partial(&pre) && pre.len() < limits::SNIFF_THRESHOLD_BYTES {
                        if body.input.buf.is_empty() {
                            match tokio::time::timeout_at(deadline, body.input.more()).await {
                                Ok(Ok(true)) => {}
                                Ok(Err(e)) => return Err(e).context("sniff fragmented payload"),
                                _ => break,
                            }
                        }
                        let data = timeout(self.policy.handshake, body.chunk()).await??;
                        pre.extend_from_slice(&data);
                        if tokio::time::Instant::now() >= deadline {
                            break;
                        }
                    }
                    sniffed = sniff.host(&pre);
                }
            }
            let event = self.event(
                &user,
                (&host, port),
                peer,
                false,
                crate::sniff::protocol(&pre, false),
                sniffed.as_deref(),
            );
            let remote = timeout(Duration::from_secs(12), async {
                let addrs = self.resolve(&event).await?;
                crate::transport::dial::connect(&addrs)
                    .await
                    .with_context(|| {
                        format!(
                            "outbound TCP connect ({})",
                            crate::transport::dial::family(&addrs)
                        )
                    })
            })
            .await
            .context("outbound TCP DNS/connect timeout")??;
            remote.set_nodelay(true)?;
            crate::logs::access(peer.ip(), "tcp", event.target, port, &self.node, &user);

            Ok::<_, anyhow::Error>(Some((remote, user, body, output, pre, _active, _visit)))
        };
        let Some((mut remote, user, body, mut output, pre, _active, _visit)) = (tokio::select! {
            biased;
            _=&mut closed=>{diag::CANCEL.record();diag::EARLY_CLOSE.record();return Ok(())}
            res=setup=>res?,
        }) else {
            return Ok(());
        };
        let speed = self.speed.bind(&user);
        let draining = std::sync::atomic::AtomicBool::new(false);
        let queue = body.input.wire.drain_state();
        if let Some(rate) = speed {
            queue.allow_pending(rate.upload_budget());
        }
        let same_user = || {
            self.node
                .lookup(&user.id)
                .is_some_and(|u| Arc::ptr_eq(&u, &user))
        };
        let waiting = std::sync::atomic::AtomicBool::new(false);
        let progress = tokio::sync::Notify::new();
        let recovered = std::sync::atomic::AtomicBool::new(false);
        let account_write = |n: usize| {
            self.count(&user, true, n);
            if draining.load(Relaxed) {
                diag::AFTER_CLOSE.fetch_add(n as u64, Relaxed);
                if waiting.swap(false, Relaxed) {
                    recovered.store(true, Relaxed);
                    diag::RESUMED.record();
                    progress.notify_one();
                }
            }
        };
        let (mut source, mut sink) = remote.split();
        let last = std::sync::atomic::AtomicU64::new(0);
        let epoch = tokio::time::Instant::now();
        let activity = || last.store(epoch.elapsed().as_millis() as u64, Relaxed);
        let idle = async {
            loop {
                let deadline = epoch + Duration::from_millis(last.load(Relaxed)) + self.policy.idle;
                if deadline <= tokio::time::Instant::now() {
                    break;
                }
                tokio::time::sleep_until(deadline).await;
            }
        };
        let uplink = async {
            // Charge payload already read during authentication and sniffing.
            for prefix in [pre, body.input.buf] {
                for part in prefix.chunks(speed.map_or(usize::MAX, |f| f.quantum)) {
                    if let Some(rate) = speed {
                        let pacing = diag::upload_pace();
                        rate.pace(true, part.len()).await;
                        drop(pacing);
                        if draining.load(Relaxed) && !same_user() {
                            return Ok(());
                        }
                    }
                    sink.write_all(part)
                        .await
                        .context("TCP uplink initial write")?;
                    account_write(part.len());
                    activity();
                }
            }
            let mut reader = body.input.wire;
            let mut grant = 0;
            loop {
                // A short write advances only its committed prefix. The reader
                // retains the packet and its budget across wakeups and FIN.
                // Release one XHTTP slot per paced packet. Vectored writes
                // still batch immediately available data on unlimited flows.
                let chunk = reader
                    .chunk(speed.is_none())
                    .await
                    .context("TCP uplink read")?;
                // Carry unused credit across short writes, accounting only
                // bytes committed to TCP. Deliberate pacing is not socket delay.
                if grant == 0
                    && let Some(rate) = speed
                {
                    grant = rate.quantum.min(chunk.len());
                    let pacing = diag::upload_pace();
                    rate.pace(true, grant).await;
                    drop(pacing);
                }
                if draining.load(Relaxed) && !same_user() {
                    return Ok(());
                }
                let timing = diag::tcp_write();
                let n = if grant > 0 {
                    let n = sink
                        .write(&chunk[..grant])
                        .await
                        .context("limited TCP uplink write")?;
                    grant -= n;
                    n
                } else {
                    reader
                        .write_ready(&mut sink)
                        .await
                        .context("TCP uplink write")?
                };
                drop(timing);
                if n == 0 {
                    return Err::<(), anyhow::Error>(
                        std::io::Error::from(ErrorKind::WriteZero).into(),
                    );
                }
                reader.advance(n);
                activity();
                account_write(n);
            }
        };
        let downlink = async {
            let mut buf = BytesMut::with_capacity(limits::INITIAL_DOWNLOAD_BYTES);
            let mut full_reads = 0;
            loop {
                let n = source
                    .read_buf(&mut buf)
                    .await
                    .context("TCP downlink read")?;
                if n == 0 {
                    break;
                }
                if let Some(rate) = speed {
                    if n > rate.quantum {
                        for part in buf[..n].chunks(rate.quantum) {
                            rate.pace(false, part.len()).await;
                            output
                                .send(&user, part)
                                .await
                                .context("limited TCP downlink write")?;
                            self.count(&user, false, part.len());
                            activity();
                        }
                        buf.clear();
                        continue;
                    }
                    rate.pace(false, n).await;
                }
                if !output.first && n >= limits::LARGE_READ_BYTES {
                    // Transfer full frames by ownership. Reuse scratch for short reads.
                    let frame = std::mem::take(&mut buf).freeze();
                    output
                        .wire
                        .frame(frame)
                        .await
                        .context("TCP downlink frame")?;
                    buf = BytesMut::with_capacity(limits::DOWNLOAD_FRAME_BYTES);
                } else {
                    output
                        .send(&user, &buf[..n])
                        .await
                        .context("TCP downlink write")?;
                }
                activity();
                self.count(&user, false, n);
                buf.clear();
                if buf.capacity() < limits::DOWNLOAD_FRAME_BYTES {
                    full_reads = if n == buf.capacity() {
                        full_reads + 1
                    } else {
                        0
                    };
                    if full_reads >= 3 {
                        buf.reserve(limits::DOWNLOAD_FRAME_BYTES);
                    }
                }
            }
            output
                .wire
                .shutdown()
                .await
                .context("TCP downlink shutdown")?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::pin!(uplink, downlink);
        tokio::select! {
            biased;
            _=&mut closed=>{
                diag::CANCEL.record();
                // Independent packet-up requests can lag the download FIN.
                // Keep the existing authenticated socket and the same reader,
                // including a partially written packet. Never redial.
                let hard = if speed.is_some() {
                    self.policy.paced_drain
                } else {
                    self.policy.uplink_only.min(Duration::from_secs(limits::RECOVERED_DRAIN_SECS))
                };
                let cap=hard.min(Duration::from_millis(limits::UPLINK_GRACE_MS));
                if !cap.is_zero() && same_user() {
                    queue.begin();
                    diag::DRAIN.record();
                    draining.store(true,Relaxed);
                    activity();
                    let quiet=async {
                        loop {
                            let end=epoch+Duration::from_millis(last.load(Relaxed))+Duration::from_millis(limits::DRAIN_QUIET_MS);
                            if end>tokio::time::Instant::now() {
                                tokio::time::sleep_until(end).await;
                                continue;
                            }
                            if queue.close_if_empty() || !same_user() { break; }
                            // The reader has later packets but no progress. Wait for
                            // a real TCP write, not another out-of-order arrival.
                            // The outer deadline still bounds the whole drain.
                            waiting.store(true,Relaxed);
                            diag::HOLD.record();
                            progress.notified().await;
                        }
                    };
                    let deadline = async {
                        let start = tokio::time::Instant::now();
                        let stop = start + hard;
                        tokio::time::sleep_until(start + cap).await;
                        if hard <= cap || !same_user() {
                            return;
                        }
                        if speed.is_none() {
                            // Existing one-time extension for a recovered CDN gap.
                            if recovered.load(Relaxed) {
                                diag::ADAPTIVE.record();
                                tokio::time::sleep_until(stop).await;
                            }
                            return;
                        }
                        // Freeze the tail. Only successful writes renew this
                        // idle deadline. Incoming GETs cannot prolong it.
                        queue.seal();
                        let mut extended = false;
                        loop {
                            let now = tokio::time::Instant::now();
                            let written = epoch + Duration::from_millis(last.load(Relaxed));
                            let until = (written + cap).min(stop);
                            if now >= until || !same_user() {
                                break;
                            }
                            if !extended {
                                diag::PACED_DRAIN.record();
                                extended = true;
                            }
                            tokio::time::sleep_until(until).await;
                        }
                    };
                    tokio::select!{
                        biased;
                        _=deadline=>diag::DRAIN_CAP.record(),
                        _=quiet=>{},
                        done=&mut uplink=>done?,
                    }
                }
            },
            _=idle=>{},
            done=&mut uplink=>{
                done?;
                if let Ok(r)=timeout(self.policy.downlink_only,downlink).await{r?}
            },
            done=&mut downlink=>{
                done?;
                if let Ok(r)=timeout(self.policy.uplink_only,uplink).await{r?}
            }
        }
        Ok(())
    }
    pub(crate) fn event<'a>(
        &'a self,
        user: &'a Client,
        (original, port): (&'a str, u16),
        peer: Peer,
        udp: bool,
        protocol: &'a str,
        sniffed: Option<&'a str>,
    ) -> crate::webhook::Event<'a> {
        let route_only = sniffed.is_some() && self.sniff.as_ref().is_some_and(|s| s.route_only);
        let route = sniffed.unwrap_or(original);
        let target = if route_only { original } else { route };
        crate::webhook::Event {
            route_only,
            email: &user.email,
            inbound: &self.node.tag,
            protocol,
            network: if udp { "udp" } else { "tcp" },
            source: peer.remote,
            local: peer.local,
            original,
            target,
            route,
            port,
            name: "vless",
        }
    }
    pub(crate) fn matches_route(
        &self,
        ev: &crate::webhook::Event<'_>,
        addr: SocketAddr,
        notify: bool,
    ) -> bool {
        let plain = ev.target.parse::<IpAddr>().is_ok();
        let known = if plain {
            std::slice::from_ref(&addr)
        } else {
            &[]
        };
        let initial = crate::route::Rule::select(&self.rules, ev, Some(known));
        let rule = match self.route_strategy {
            crate::route::Strategy::AsIs => initial,
            crate::route::Strategy::IpIfNonMatch if initial.is_some() => initial,
            _ => crate::route::Rule::select(&self.rules, ev, Some(&[addr])),
        };
        rule.is_none_or(|r| r.allows(ev, notify))
    }
    pub(crate) async fn resolve(&self, ev: &crate::webhook::Event<'_>) -> Result<Vec<SocketAddr>> {
        let (target, route, port, udp) = (ev.target, ev.route, ev.port, ev.network == "udp");
        use crate::route::{Rule, Strategy};
        let mut cached = None;
        if !self.rules.is_empty() {
            let explicit = target
                .parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, port));
            let original = explicit.as_slice();
            let domain = route.parse::<IpAddr>().is_err();
            let lookup = domain
                && self.route_strategy != Strategy::AsIs
                && self.rules.iter().any(Rule::needs_ip);
            let mut selected = if lookup && self.route_strategy == Strategy::IpOnDemand {
                Rule::select(&self.rules, ev, None)
            } else {
                Rule::select(&self.rules, ev, Some(original))
            };
            if lookup && selected.is_none() {
                // With routeOnly the sniffed domain is for policy only. Never
                // use its DNS results for the actual outbound connection.
                let result = self.dns.lookup(route, port).await;
                let addresses = result
                    .as_ref()
                    .map(Vec::as_slice)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .unwrap_or(original);
                selected = Rule::select(&self.rules, ev, Some(addresses));
                if route == target {
                    cached = Some(result);
                }
            }
            if let Some(rule) = selected {
                ensure!(rule.allows(ev, true), "destination denied by routing");
            }
        }
        let mut addrs = match cached {
            Some(result) => result,
            None => self.dns.lookup(target, port).await,
        }
        .context("outbound DNS lookup")?;
        ensure!(
            !addrs.is_empty(),
            "no destination addresses for DNS queryStrategy"
        );
        addrs
            .retain(|addr| permitted(addr.ip(), if udp { self.echo_udp } else { self.allow_echo }));
        ensure!(!addrs.is_empty(), "destination denied");
        Ok(addrs)
    }
    pub(crate) fn count(&self, user: &Client, up: bool, n: usize) {
        if up {
            crate::xhttp::diagnostics::forwarded(n);
        }
        for m in [user.meter.as_ref(), &self.node.total, &self.node.out_meter] {
            (if up { &m.up } else { &m.down }).fetch_add(n as i64, Relaxed);
        }
    }
}
pub(crate) mod datagram;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_policy() {
        for v in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
        ] {
            assert!(!permitted(v.parse().unwrap(), false))
        }
    }
}

#[cfg(test)]
mod drain_tests {
    use super::*;

    #[test]
    fn bounded_paced_drain_respects_explicit_policy() {
        let default = Policy::new(serde_json::Value::Null).unwrap();
        let max = limits::PACED_DRAIN_MAX_SECS;
        assert_eq!(default.paced_drain, Duration::from_secs(max));
        assert_eq!(default.uplink_only, Duration::from_secs(5));
        for value in [0, 1, 5, max + 1] {
            let config = serde_json::json!({"levels":{"0":{"uplinkOnly":value}}});
            let policy = Policy::new(config).unwrap();
            assert_eq!(policy.paced_drain, Duration::from_secs(value.min(max)));
            assert_eq!(policy.uplink_only, Duration::from_secs(value));
        }
    }
}
