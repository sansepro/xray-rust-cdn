use anyhow::{Context, Result, bail, ensure};
use hickory_resolver::{
    TokioResolver,
    config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig},
    name_server::TokioConnectionProvider,
    proto::xfer::Protocol,
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    hosts: HashMap<String, Value>,
    servers: Vec<Value>,
    query_strategy: String,
    disable_cache: bool,
    use_system_hosts: bool,
}
pub struct Dns {
    hosts: HashMap<String, Vec<IpAddr>>,
    resolver: Option<TokioResolver>,
    prefer_v4: Option<bool>,
    strategy: LookupIpStrategy,
}
impl Dns {
    pub fn new(mut c: Settings, outbound: &str) -> Result<Self> {
        let prefer_v4 = match outbound {
            "" | "asis" | "forceip" | "useip" => None,
            "useipv4v6" | "forceipv4v6" => Some(true),
            "useipv6v4" | "forceipv6v4" => Some(false),
            "useipv4" | "forceipv4" | "useipv6" | "forceipv6" => {
                let family = if outbound.ends_with('4') {
                    "useipv4"
                } else {
                    "useipv6"
                };
                ensure!(
                    c.query_strategy.is_empty()
                        || c.query_strategy.eq_ignore_ascii_case("useip")
                        || c.query_strategy.eq_ignore_ascii_case(family),
                    "conflicting DNS and freedom address families"
                );
                c.query_strategy = family.to_owned();
                None
            }
            _ => bail!("unsupported freedom targetStrategy"),
        };
        let strategy = match c.query_strategy.to_lowercase().as_str() {
            "useipv4" => LookupIpStrategy::Ipv4Only,
            "useipv6" => LookupIpStrategy::Ipv6Only,
            "" | "useip" => LookupIpStrategy::Ipv4AndIpv6,
            _ => bail!("unsupported DNS queryStrategy"),
        };
        let mut hosts = HashMap::new();
        for (key, value) in c.hosts {
            let key = key
                .strip_prefix("full:")
                .unwrap_or(&key)
                .trim_end_matches('.')
                .to_ascii_lowercase();
            ensure!(!key.contains(':'), "only exact DNS hosts supported");
            let ips: Vec<IpAddr> = if let Some(addr) = value.as_str() {
                vec![addr.parse()?]
            } else {
                serde_json::from_value(value)?
            };
            ensure!(!ips.is_empty());
            hosts.insert(key, ips);
        }
        let mut cfg = ResolverConfig::new();
        let mut system = false;
        for v in c.servers {
            let (addr, port) = if let Some(s) = v.as_str() {
                (s, None)
            } else {
                ensure!(
                    v.as_object()
                        .context("DNS server")?
                        .keys()
                        .all(|k| matches!(k.as_str(), "address" | "port")),
                    "unsupported DNS server options"
                );
                (
                    v["address"].as_str().context("DNS address")?,
                    serde_json::from_value::<Option<u16>>(v["port"].clone())?,
                )
            };
            if addr == "localhost" {
                system = true;
                continue;
            }
            let (addr, proto) = if let Some(a) = addr.strip_prefix("tcp://") {
                (a, Protocol::Tcp)
            } else {
                (addr.strip_prefix("udp://").unwrap_or(addr), Protocol::Udp)
            };
            let mut socket = if let Ok(ip) = addr.parse::<IpAddr>() {
                SocketAddr::new(ip, 53)
            } else {
                addr.parse()
                    .context("expected DNS IP or udp://IP:port or tcp://IP:port")?
            };
            if let Some(port) = port {
                socket.set_port(port)
            }
            ensure!(socket.port() != 0);
            cfg.add_name_server(NameServerConfig::new(socket, proto));
        }
        let resolver = if cfg.name_servers().is_empty() {
            None
        } else {
            ensure!(!system, "mixed system and custom upstreams unsupported");
            let mut builder =
                TokioResolver::builder_with_config(cfg, TokioConnectionProvider::default());
            let opts = builder.options_mut();
            opts.ip_strategy = strategy;
            opts.cache_size = if c.disable_cache {
                0
            } else {
                crate::consts::routing::DNS_CACHE_ENTRIES
            };
            opts.use_hosts_file = if c.use_system_hosts {
                ResolveHosts::Always
            } else {
                ResolveHosts::Never
            };
            opts.timeout = Duration::from_secs(3);
            opts.attempts = 2;
            Some(builder.build())
        };
        Ok(Self {
            hosts,
            resolver,
            prefer_v4,
            strategy,
        })
    }
    pub async fn lookup(&self, name: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = name.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let lower = name.trim_end_matches('.').to_ascii_lowercase();
        ensure!(!lower.is_empty() && lower.len() <= 253);
        let ips = if let Some(ips) = self.hosts.get(&lower) {
            ips.clone()
        } else if let Some(dns) = &self.resolver {
            dns.lookup_ip(lower).await?.iter().collect()
        } else {
            tokio::net::lookup_host((name, port))
                .await?
                .map(|a| a.ip())
                .collect()
        };
        let mut addrs: Vec<_> = ips
            .into_iter()
            .filter(|a| match self.strategy {
                LookupIpStrategy::Ipv4Only => a.is_ipv4(),
                LookupIpStrategy::Ipv6Only => a.is_ipv6(),
                _ => true,
            })
            .take(32)
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        if let Some(v4) = self.prefer_v4 {
            addrs.sort_by_key(|addr| addr.is_ipv4() != v4);
        }
        Ok(addrs)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn preferred_and_forced_family() {
        let settings = || {
            serde_json::from_value(
                serde_json::json!({"hosts":{"host.test":["2001:db8::1","192.0.2.1"]}}),
            )
            .unwrap()
        };
        let dual = Dns::new(settings(), "useipv4v6")
            .unwrap()
            .lookup("host.test", 80)
            .await
            .unwrap();
        assert_eq!(dual.len(), 2);
        assert!(dual[0].is_ipv4());
        let v4 = Dns::new(settings(), "forceipv4").unwrap();
        assert_eq!(v4.lookup("host.test", 80).await.unwrap(), &dual[..1]);
        assert!(v4.lookup("2001:db8::1", 80).await.unwrap()[0].is_ipv6());
    }
}
