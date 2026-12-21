use crate::{
    geo::{Domains, Ranges},
    webhook::{Event, Hook, Settings},
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    #[default]
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}
impl Strategy {
    pub fn parse(v: &Value) -> Result<Self> {
        if v.is_null() {
            return Ok(Self::AsIs);
        }
        match v
            .as_str()
            .context("routing.domainStrategy")?
            .to_ascii_lowercase()
            .as_str()
        {
            "asis" | "" => Ok(Self::AsIs),
            "ipifnonmatch" => Ok(Self::IpIfNonMatch),
            "ipondemand" => Ok(Self::IpOnDemand),
            _ => anyhow::bail!("unsupported routing.domainStrategy"),
        }
    }
}

#[derive(Default)]
struct Ports(Vec<(u16, u16)>);
impl Ports {
    fn parse(value: &Value) -> Result<Self> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let mut out = Vec::new();
        let raw = value
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| value.to_string());
        for p in raw.split(',').map(str::trim) {
            let (lo, hi) = p.split_once('-').unwrap_or((p, p));
            let (lo, hi) = (lo.parse()?, hi.parse()?);
            ensure!(lo <= hi, "reversed port range");
            out.push((lo, hi))
        }
        Ok(Self(out))
    }
    fn matches(&self, n: u16) -> bool {
        self.0.is_empty() || self.0.iter().any(|&(lo, hi)| (lo..=hi).contains(&n))
    }
}
pub struct Rule {
    webhook: Option<Arc<Hook>>,
    outbound: String,
    block: bool,
    ports: Ports,
    source_ports: Ports,
    local_ports: Ports,
    ips: Ranges,
    source: Ranges,
    local: Ranges,
    networks: Vec<String>,
    tags: Vec<String>,
    domains: Domains,
    users: HashSet<String>,
    user_patterns: Vec<regex::Regex>,
    protocols: Vec<String>,
}
fn strings(v: &Value) -> Result<Vec<String>> {
    if v.is_null() {
        Ok(vec![])
    } else if let Some(s) = v.as_str() {
        Ok(s.split(',').map(str::to_owned).collect())
    } else {
        Ok(serde_json::from_value(v.clone())?)
    }
}

impl Rule {
    pub fn parse(v: Value, direct: &str, blocked: &[String]) -> Result<Self> {
        let tag = v["outboundTag"].as_str().context("missing outboundTag")?;
        ensure!(
            tag == direct || blocked.iter().any(|b| b == tag),
            "unknown outboundTag {tag}"
        );
        for (k, val) in v.as_object().unwrap() {
            ensure!(
                val.is_null()
                    || matches!(
                        k.as_str(),
                        "type"
                            | "ruleTag"
                            | "inboundTag"
                            | "network"
                            | "outboundTag"
                            | "ip"
                            | "source"
                            | "sourceIP"
                            | "sourcePort"
                            | "localIP"
                            | "localPort"
                            | "user"
                            | "port"
                            | "domain"
                            | "domains"
                            | "protocol"
                            | "webhook"
                    ),
                "unsupported routing.rules field {k}"
            );
        }
        let mut networks = strings(&v["network"])?;
        for n in &mut networks {
            *n = n.trim().to_ascii_lowercase();
            ensure!(matches!(n.as_str(), "tcp" | "udp"), "invalid network");
        }
        let protocols = strings(&v["protocol"])?;
        ensure!(
            protocols
                .iter()
                .all(|p| matches!(p.as_str(), "bittorrent" | "http" | "http1" | "tls")),
            "unsupported protocol match"
        );
        let mut users = HashSet::new();
        let mut user_patterns = vec![];
        for user in strings(&v["user"])? {
            ensure!(!user.is_empty(), "empty routing user");
            if let Some(expr) = user.strip_prefix("regexp:") {
                ensure!(!expr.is_empty(), "empty user regexp");
                user_patterns.push(
                    regex::RegexBuilder::new(expr)
                        .size_limit(crate::consts::routing::REGEX_SIZE_BYTES)
                        .build()
                        .context("invalid user regexp")?,
                );
            } else {
                users.insert(user);
            }
        }
        let hook: Option<Settings> = serde_json::from_value(v["webhook"].clone())?;
        let alias = |key: &str, other: &str| if v[key].is_null() { &v[other] } else { &v[key] };
        let rule = Self {
            webhook: hook.map(Hook::new).transpose()?,
            outbound: tag.to_owned(),
            block: tag != direct,
            ports: Ports::parse(&v["port"])?,
            local_ports: Ports::parse(&v["localPort"])?,
            source_ports: Ports::parse(&v["sourcePort"])?,
            ips: Ranges::parse(strings(&v["ip"])?)?,
            source: Ranges::parse(strings(alias("sourceIP", "source"))?)?,
            local: Ranges::parse(strings(&v["localIP"])?)?,
            domains: Domains::parse(strings(alias("domains", "domain"))?)?,
            tags: strings(&v["inboundTag"])?,
            networks,
            protocols,
            users,
            user_patterns,
        };
        ensure!(
            !(rule.ports.0.is_empty()
                && rule.local_ports.0.is_empty()
                && rule.source_ports.0.is_empty()
                && rule.ips.is_empty()
                && rule.source.is_empty()
                && rule.local.is_empty()
                && rule.domains.is_empty()
                && rule.tags.is_empty()
                && rule.networks.is_empty()
                && rule.protocols.is_empty()
                && rule.users.is_empty()
                && rule.user_patterns.is_empty()),
            "routing rule without conditions"
        );
        Ok(rule)
    }
    // None means DNS is pending. An empty slice means IP conditions
    // cannot match on this pass (AsIs or first pass of IPIfNonMatch).
    pub fn select<'a>(
        rules: &'a [Self],
        ev: &Event<'_>,
        addr: Option<&[SocketAddr]>,
    ) -> Option<&'a Self> {
        if rules.is_empty() {
            return None;
        }
        let host = ev.route.trim_end_matches('.');
        let lower;
        let host = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = host.to_ascii_lowercase();
            lower.as_str()
        } else {
            host
        };
        let is_domain = host.parse::<IpAddr>().is_err();
        let includes = |items: &[String], s: &str| items.is_empty() || items.iter().any(|t| t == s);
        rules
            .iter()
            .find(|r| {
                (r.protocols.is_empty() || r.protocols.iter().any(|p| ev.protocol.starts_with(p)))
                    && includes(&r.tags, ev.inbound)
                    && includes(&r.networks, ev.network)
                    && r.ports.matches(ev.port)
                    && r.source_ports.matches(ev.source.port())
                    && r.local_ports.matches(ev.local.port())
                    && r.source.matches(ev.source.ip())
                    && r.local.matches(ev.local.ip())
                    && (r.users.is_empty() && r.user_patterns.is_empty()
                        || !ev.email.is_empty()
                            && (r.users.contains(ev.email)
                                || r.user_patterns.iter().any(|re| re.is_match(ev.email))))
                    && (r.domains.is_empty() || is_domain && r.domains.matches(host))
                    && (r.ips.is_empty()
                        || addr.is_none_or(|ips| ips.iter().any(|ip| r.ips.matches(ip.ip()))))
            })
            .filter(|r| addr.is_some() || r.ips.is_empty())
    }
    pub fn needs_ip(&self) -> bool {
        !self.ips.is_empty()
    }
    pub fn allows(&self, ev: &Event<'_>, notify: bool) -> bool {
        if notify && let Some(hook) = &self.webhook {
            hook.fire(ev, &self.outbound);
        }
        !self.block
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn event() -> Event<'static> {
        Event {
            email: "user-22",
            inbound: "tag1",
            source: "127.0.0.1:1024".parse().unwrap(),
            local: "127.0.0.1:4444".parse().unwrap(),
            network: "tcp",
            protocol: "tls",
            target: "test.local",
            original: "test.local",
            route: "test.local",
            route_only: false,
            port: 443,
            name: "vless",
        }
    }
    #[test]
    fn fields_and_order() {
        let mut ev = event();
        let parse = |v| Rule::parse(v, "DIRECT", &["BLOCK".into()]).unwrap();
        let rules = [
            parse(json!({"ip":"geoip:private","outboundTag":"DIRECT"})),
            parse(
                json!({"protocol":["tls","http"],"network":["tcp","udp"],"localIP":"127.0.0.1","sourceIP":"127.0.0.0/8","sourcePort":"1020-1025","localPort":4444,"user":["other","regexp:^user-[0-9]+$"],"domains":"geosite:private","outboundTag":"BLOCK"}),
            ),
        ];
        assert!(Rule::select(&rules, &ev, None).is_none());
        assert!(
            !Rule::select(&rules, &ev, Some(&["10.0.0.1:443".parse().unwrap()]))
                .unwrap()
                .block
        );
        assert!(Rule::select(&rules[1..], &ev, None).unwrap().block);
        ev.email = "user-X";
        assert!(Rule::select(&rules[1..], &ev, None).is_none());
        ev.email = "other";
        ev.source.set_port(3000);
        assert!(Rule::select(&rules[1..], &ev, None).is_none());
    }
    #[test]
    fn address_set_respects_rule_order() {
        let ev = event();
        let parse = |v| Rule::parse(v, "DIRECT", &["BLOCK".into()]).unwrap();
        let rules = [
            parse(json!({"ip":["192.0.2.1"],"outboundTag":"BLOCK"})),
            parse(json!({"network":"tcp","outboundTag":"DIRECT"})),
        ];
        let ips = [
            "198.51.100.1:80".parse().unwrap(),
            "192.0.2.1:80".parse().unwrap(),
        ];
        assert!(!Rule::select(&rules, &ev, Some(&[])).unwrap().block);
        assert!(Rule::select(&rules, &ev, None).is_none());
        assert!(Rule::select(&rules, &ev, Some(&ips)).unwrap().block);
        assert!(Rule::parse(json!({"outboundTag":"DIRECT","domains":[]}), "DIRECT", &[]).is_err());
    }
    #[test]
    fn private() {
        for (k, v) in [
            ("domain", "geosite:private"),
            ("ip", "geoip:private"),
            ("protocol", "bittorrent"),
        ] {
            let rules = [Rule::parse(
                json!({(k):[v],"outboundTag":"BLOCK"}),
                "DIRECT",
                &["BLOCK".into()],
            )
            .unwrap()];
            let mut ev = event();
            ev.protocol = "bittorrent";
            assert!(
                Rule::select(&rules, &ev, Some(&["10.1.1.1:443".parse().unwrap()]))
                    .unwrap()
                    .block
            );
            ev.protocol = "";
            ev.route = "www.example.com";
            assert!(Rule::select(&rules, &ev, Some(&["1.1.1.1:443".parse().unwrap()])).is_none());
        }
    }
}
