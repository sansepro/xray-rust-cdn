//! Binding for plaintext XHTTP behind a reverse proxy.
//! Source authorization uses only the transport peer, never HTTP metadata.
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const ENV: &str = "ORIGIN_CDN_HTTP_FROM";

fn sources(raw: &str) -> Result<Vec<IpNet>> {
    raw.split(',')
        .map(|s| {
            let s = s.trim();
            let net = match s.parse::<IpAddr>() {
                Ok(ip) => IpNet::from(ip.to_canonical()),
                Err(_) => s
                    .parse::<IpNet>()
                    .with_context(|| format!("{ENV}: expected IP or CIDR"))?,
            };
            ensure!(net.prefix_len() > 0, "{ENV}: /0 is not allowed");
            ensure!(
                net.addr().to_canonical() == net.addr(),
                "{ENV}: use IPv4 notation for mapped network addresses"
            );
            Ok(net)
        })
        .collect()
}

pub(super) fn binding(
    tag: &str,
    mut addr: SocketAddr,
    tls: bool,
    explicit: bool,
) -> Result<(SocketAddr, Vec<IpNet>)> {
    if tls || addr.ip().is_loopback() {
        return Ok((addr, vec![]));
    }
    if let Some(raw) = std::env::var_os(ENV) {
        let nets = sources(super::cdn_env::scalar(
            raw.to_str()
                .context("invalid ORIGIN_CDN_HTTP_FROM encoding")?,
        ))?;
        eprintln!(
            "warning: inbound {tag:?} uses plaintext HTTP on {addr}, restricted by {ENV} ({} sources)",
            nets.len()
        );
        return Ok((addr, nets));
    }
    if explicit {
        eprintln!(
            "warning: inbound {tag:?} listening on {addr} with plaintext HTTP and no source IP filter. Use TLS or restrict access to the origin port"
        );
    } else {
        addr.set_ip(Ipv4Addr::LOCALHOST.into());
        eprintln!(
            "warning: inbound {tag:?}: no listen specified for HTTP, using {addr}. Set listen explicitly for Docker bridge or host networking"
        );
    }
    Ok((addr, vec![]))
}

// An explicit wildcard and a concrete address on the same port would conflict
// at bind time even when the addresses differ in the JSON configuration.
pub(super) fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port()
        && a.is_ipv4() == b.is_ipv4()
        && (a.ip().is_unspecified() || b.ip().is_unspecified() || a.ip() == b.ip())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_or_unrestricted_sources() {
        for s in [
            "",
            "*",
            "0.0.0.0/0",
            "::/0",
            "127.0.0.1,",
            "127.0.0.1,garbage",
            "::ffff:192.0.2.0/120",
        ] {
            assert!(sources(s).is_err(), "{s}");
        }
    }
    #[test]
    fn exact_hosts_and_networks() {
        let nets = sources("::ffff:192.0.2.11, 198.51.100.0/24, 2001:db8::1").unwrap();
        let accepts = |ip: &str| {
            nets.iter()
                .any(|net| net.contains(&ip.parse::<IpAddr>().unwrap()))
        };
        assert!(accepts("192.0.2.11") && accepts("198.51.100.10") && accepts("2001:db8::1"));
        assert!(!accepts("192.0.2.12") && !accepts("2001:db8::2"));
    }
    #[test]
    fn wildcard_conflicts_only_with_overlapping_addresses() {
        let any = "0.0.0.0:8443".parse().unwrap();
        let local = "127.0.0.1:8443".parse().unwrap();
        assert!(overlaps(any, local) && overlaps(local, any));
        assert!(overlaps(local, local));
        assert!(!overlaps(any, "127.0.0.1:9443".parse().unwrap()));
        assert!(!overlaps(local, "127.0.0.2:8443".parse().unwrap()));
        assert!(overlaps(
            "[::]:8443".parse().unwrap(),
            "[::1]:8443".parse().unwrap()
        ));
    }
    #[test]
    fn tls_and_explicit_loopback_preserve_bind_address() {
        for (addr, tls) in [
            ("0.0.0.0:443", true),
            ("[::]:443", true),
            ("127.0.0.2:80", false),
            ("[::1]:80", false),
        ] {
            let addr = addr.parse().unwrap();
            assert_eq!(binding("test", addr, tls, true).unwrap(), (addr, vec![]));
        }
    }
}
