// VLESS UDP and the UDP subset of Xray's mux framing (common/xudp).
use super::*;
use bytes::Buf;
use std::collections::HashMap;
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};
type Target = (String, u16);
fn target(mut meta: &[u8]) -> Result<Target> {
    ensure!(
        meta.len() >= 4 && meta.get_u8() == 2,
        "only XUDP sessions supported"
    );
    let port = meta.get_u16();
    ensure!(port > 0);
    let host = match meta.get_u8() {
        1 if meta.len() >= 4 => std::net::Ipv4Addr::from(meta.get_u32()).to_string(),
        3 if meta.len() >= 16 => std::net::Ipv6Addr::from(meta.get_u128()).to_string(),
        2 if !meta.is_empty() => {
            let n = meta.get_u8() as usize;
            ensure!(n > 0 && n <= meta.len());
            let name = std::str::from_utf8(&meta[..n])?;
            ensure!(
                name.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
            );
            meta.advance(n);
            name.to_owned()
        }
        _ => bail!("invalid XUDP target"),
    };
    ensure!(matches!(meta.len(), 0 | 8), "invalid XUDP global ID length");
    Ok((host, port))
}
fn encode(id: u16, addr: SocketAddr, xudp: bool, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 28);
    if xudp {
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&[2, 1, 2]);
        out.extend_from_slice(&addr.port().to_be_bytes());
        match addr.ip() {
            IpAddr::V4(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets())
            }
            IpAddr::V6(ip) => {
                out.push(3);
                out.extend_from_slice(&ip.octets())
            }
        }
        out[1] = (out.len() - 2) as u8;
    }
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}
// Only retain a read buffer per worker, never per destination.
pub(crate) fn receive(sock: &UdpSocket) -> std::io::Result<Vec<u8>> {
    thread_local! {static BUF:std::cell::RefCell<Box<[u8]>>=std::cell::RefCell::new(vec![0;limits::UDP_BUFFER_BYTES].into_boxed_slice());}
    BUF.with(|b| {
        let mut b = b.borrow_mut();
        let n = sock.try_recv(&mut b)?;
        Ok(b[..n].to_vec())
    })
}
pub(super) async fn relay(
    service: &Service,
    user: &Client,
    mut input: Body,
    mut output: Output,
    client: Peer,
    fixed: Option<Target>,
) -> Result<()> {
    let speed = service.speed.bind(user);
    let xudp = fixed.is_none();
    let (tx, mut rx) = mpsc::channel::<(u16, SocketAddr, Vec<u8>, std::sync::Weak<()>)>(16);
    let (activity, mut last) = tokio::sync::watch::channel(());
    let up = async {
        let mut targets = HashMap::<u16, Target>::new();
        let mut sockets =
            HashMap::<(u16, Target), (Arc<UdpSocket>, Arc<()>, tokio::task::AbortHandle)>::new();
        let mut jobs = JoinSet::new();
        loop {
            if input.input.buf.is_empty() && !input.input.more().await? {
                return Ok(());
            }
            let (id, addr) = if let Some(addr) = fixed.as_ref() {
                (0, addr.clone())
            } else {
                let n = input.take(2).await?.get_u16() as usize;
                ensure!((4..=512).contains(&n));
                let mut meta = input.take(n).await?;
                let id = meta.get_u16();
                let kind = meta.get_u8();
                let flags = meta.get_u8();
                ensure!(flags <= 3);
                if kind == 3 || kind == 4 {
                    if flags & 1 != 0 {
                        let n = input.take(2).await?.get_u16() as usize;
                        input.take(n).await?;
                    }
                    if kind == 3 {
                        targets.remove(&id);
                        sockets.retain(|(session, _), (_, _, job)| {
                            if *session == id {
                                job.abort();
                                false
                            } else {
                                true
                            }
                        });
                    }
                    continue;
                }
                ensure!(kind == 1 || kind == 2);
                if kind == 1 {
                    ensure!(targets.len() < 32 && !targets.contains_key(&id));
                    targets.insert(id, target(&meta)?);
                }
                let Some(default) = targets.get(&id) else {
                    bail!("unknown XUDP session")
                };
                if flags & 1 == 0 {
                    continue;
                }
                (
                    id,
                    if kind == 2 && !meta.is_empty() {
                        target(&meta)?
                    } else {
                        default.clone()
                    },
                )
            };
            let n = input.take(2).await?.get_u16() as usize;
            ensure!(n <= limits::MAX_UDP_PAYLOAD_BYTES);
            let packet = input.take(n).await?;
            if n == 0 {
                continue;
            }
            let key = (id, addr.clone());
            let torrent = crate::sniff::torrent(&packet, true);
            let event = || {
                service.event(
                    user,
                    (&addr.0, addr.1),
                    client,
                    true,
                    if torrent { "bittorrent" } else { "" },
                    None,
                )
            };
            let sock = if let Some((existing, _, _)) = sockets.get(&key) {
                if torrent && !service.matches_route(&event(), existing.peer_addr()?, true) {
                    continue;
                }
                existing.clone()
            } else {
                ensure!(sockets.len() < 32, "UDP destination limit");
                let Ok(addrs) = service.resolve(&event()).await else {
                    continue;
                };
                let (sock, peer) = crate::transport::dial::udp(&addrs).await?;
                let sock = Arc::new(sock);
                crate::logs::access(client.ip(), "udp", &addr.0, addr.1, &service.node, user);
                // Invalidate queued replies before reusing an XUDP session ID.
                let generation = Arc::new(());
                let valid = Arc::downgrade(&generation);
                let tx = tx.clone();
                while jobs.try_join_next().is_some() {}
                let receiver = sock.clone();
                let job = jobs.spawn(async move {
                    loop {
                        if receiver.readable().await.is_err() {
                            break;
                        }
                        match receive(&receiver) {
                            Ok(buf)
                                if !buf.is_empty()
                                    && buf.len() <= limits::MAX_UDP_PAYLOAD_BYTES =>
                            {
                                if tx.send((id, peer, buf, valid.clone())).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                            _ => {}
                        }
                    }
                });
                sockets.insert(key, (sock.clone(), generation, job));
                sock
            };
            if let Some(rate) = speed {
                rate.pace(true, n).await;
            }
            sock.send(&packet).await?;
            activity.send_replace(());
            service.count(user, true, n);
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    };
    let down = async {
        while let Some((id, peer, packet, valid)) = rx.recv().await {
            if valid.upgrade().is_none() {
                continue;
            }
            if let Some(rate) = speed {
                rate.pace(false, packet.len()).await;
                if valid.upgrade().is_none() {
                    continue;
                }
            }
            let response = encode(id, peer, xudp, &packet);
            for part in response.chunks(limits::DOWNLOAD_FRAME_BYTES) {
                output.send(user, part).await?;
            }
            activity.send_replace(());
            service.count(user, false, packet.len());
        }
        Ok::<_, anyhow::Error>(())
    };
    let idle = async {
        while matches!(
            timeout(service.policy.idle, last.changed()).await,
            Ok(Ok(()))
        ) {}
    };
    tokio::select! {result=up=>result,result=down=>result,_=idle=>Ok(())}
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing() {
        for addr in ["127.0.0.1:42", "[::1]:443"] {
            let a: SocketAddr = addr.parse().unwrap();
            let f = encode(7, a, true, b"abc");
            assert_eq!(
                target(&f[6..2 + f[1] as usize]).unwrap(),
                (a.ip().to_string(), a.port())
            );
            assert_eq!(&f[f.len() - 5..], b"\x00\x03abc");
        }
    }
}
