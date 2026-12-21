use crate::consts::routing as limits;
use crate::xray::common::geodata::{GeoIp, GeoSite};
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use prost::Message;
use regex::Regex;
use std::{collections::HashSet, io::Read, net::IpAddr, path::PathBuf};

// Only decode the selected protobuf entry. The outer .dat is a list of
// length-delimited entries whose first field is the country/category code.
fn field<'a>(s: &mut &'a [u8]) -> Result<&'a [u8]> {
    ensure!(s.first() == Some(&10), "unexpected geodata tag");
    *s = &s[1..];
    let len = prost::decode_length_delimiter(&mut *s)?;
    let (b, rest) = s.split_at_checked(len).context("truncated geodata")?;
    *s = rest;
    Ok(b)
}
fn entry<M: Message + Default>(name: &str, code: &str, private: &[u8]) -> Result<M> {
    ensure!(
        !code.is_empty() && !code.starts_with('!'),
        "invalid geodata code"
    );
    let explicit = std::env::var_os("XRAY_LOCATION_ASSET");
    let path = explicit
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .unwrap_or_default()
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .to_owned()
        })
        .join(name);
    if !path.exists() && code.eq_ignore_ascii_case("private") {
        return Ok(M::decode(private)?);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .with_context(|| format!("cannot open {}", path.display()))?
        .take(limits::MAX_GEODATA_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limits::MAX_GEODATA_BYTES, "oversize geodata");
    let mut data = &bytes[..];
    while !data.is_empty() {
        let raw = field(&mut data)?;
        let mut fields = raw;
        if field(&mut fields)?.eq_ignore_ascii_case(code.as_bytes()) {
            return Ok(M::decode(raw)?);
        }
    }
    bail!("missing {code} in {name}")
}
#[derive(Default)]
pub struct Domains {
    suffix: HashSet<String>,
    exact: HashSet<String>,
    substring: Vec<String>,
    patterns: Vec<Regex>,
}
impl Domains {
    pub fn parse(entries: Vec<String>) -> Result<Self> {
        let mut out = Self::default();
        for d in entries {
            if let Some(code) = d.strip_prefix("geosite:") {
                let mut parts = code.split('@');
                let site: GeoSite = entry(
                    "geosite.dat",
                    parts.next().unwrap(),
                    include_bytes!("../../data/geosite-private.pb"),
                )?;
                let attrs: Vec<_> = parts.collect();
                let mut found = false;
                for item in site.domain {
                    if !attrs.iter().all(|key| {
                        item.attribute
                            .iter()
                            .any(|a| a.key.eq_ignore_ascii_case(key))
                    }) {
                        continue;
                    }
                    out.insert(item.r#type, &item.value)?;
                    found = true;
                }
                ensure!(found, "empty geosite category {code}")
            } else {
                let (kind, v) = d.split_once(':').unwrap_or(("keyword", &d));
                out.insert(
                    match kind {
                        "keyword" => 0,
                        "regexp" => 1,
                        "domain" => 2,
                        "full" => 3,
                        _ => bail!("unsupported domain type {kind}"),
                    },
                    v,
                )?;
            }
        }
        Ok(out)
    }
    fn insert(&mut self, kind: i32, text: &str) -> Result<()> {
        ensure!(!text.is_empty(), "empty domain");
        match kind {
            0 => self.substring.push(text.to_ascii_lowercase()),
            1 => self.patterns.push(
                regex::RegexBuilder::new(text)
                    .size_limit(limits::REGEX_SIZE_BYTES)
                    .build()
                    .context("invalid domain regexp")?,
            ),
            2 => {
                self.suffix.insert(text.to_ascii_lowercase());
            }
            3 => {
                self.exact.insert(text.to_ascii_lowercase());
            }
            _ => bail!("unsupported geosite entry"),
        }
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffix.is_empty()
            && self.substring.is_empty()
            && self.patterns.is_empty()
    }
    pub fn matches(&self, host: &str) -> bool {
        if self.is_empty() {
            return true;
        }
        if self.exact.contains(host) {
            return true;
        }
        let mut name = host;
        while !self.suffix.is_empty() {
            if self.suffix.contains(name) {
                return true;
            }
            let Some((_, next)) = name.split_once('.') else {
                break;
            };
            name = next;
        }
        self.substring.iter().any(|s| host.contains(s))
            || self.patterns.iter().any(|p| p.is_match(host))
    }
}
pub struct Ranges(Vec<IpNet>);
impl Ranges {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn parse(values: Vec<String>) -> Result<Self> {
        let mut ips = vec![];
        for ip in values {
            if let Some(code) = ip.strip_prefix("geoip:") {
                let set: GeoIp = entry(
                    "geoip.dat",
                    code,
                    include_bytes!("../../data/geoip-private.pb"),
                )?;
                ensure!(
                    !set.reverse_match && !set.cidr.is_empty(),
                    "unsupported or empty GeoIP entry"
                );
                for range in set.cidr {
                    let addr = match range.ip.len() {
                        4 => IpAddr::from(<[u8; 4]>::try_from(&range.ip[..])?),
                        16 => IpAddr::from(<[u8; 16]>::try_from(&range.ip[..])?),
                        _ => bail!("invalid CIDR"),
                    };
                    ips.push(IpNet::new(addr, range.prefix.try_into()?)?);
                }
            } else if let Ok(addr) = ip.parse::<IpAddr>() {
                ips.push(addr.into())
            } else {
                ips.push(
                    ip.parse::<IpNet>()
                        .context("expected CIDR or geoip:CODE")?
                        .trunc(),
                )
            }
        }
        let mut nets = IpNet::aggregate(&ips);
        nets.sort_unstable_by_key(IpNet::network);
        Ok(Self(nets))
    }
    pub fn matches(&self, ip: IpAddr) -> bool {
        let contains = |a: IpAddr| {
            let pos = self.0.partition_point(|net| net.network() <= a);
            pos > 0 && self.0[pos - 1].contains(&a)
        };
        self.0.is_empty()
            || contains(ip)
            || (ip != ip.to_canonical() && contains(ip.to_canonical()))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guard() {
        let d = Domains::parse(vec![
            r"regexp:^.{254,}$".into(),
            r"regexp:(^|\.)[^.]{64,}(\.|$)".into(),
        ])
        .unwrap();
        assert!(!d.matches(&format!("{}.com", "a".repeat(63))));
        assert!(d.matches(&format!("a.{}.com", "b".repeat(64))));
    }
    #[test]
    fn network() {
        let r = Ranges::parse(vec![
            "192.168.0.0/16".into(),
            "192.168.0.0/24".into(),
            "::1".into(),
        ])
        .unwrap();
        for ip in ["192.168.7.12", "::ffff:192.168.7.12", "::1"] {
            assert!(r.matches(ip.parse().unwrap()))
        }
        assert!(!r.matches("192.169.0.0".parse().unwrap()));
    }
}
