use crate::{control, dns, logs, relay, route, sniff, sockopt, xhttp};
pub(crate) mod cdn_env;
mod http;
mod json;
mod load;
use anyhow::{Context, Result, bail, ensure};
pub(crate) use load::load;
use serde::Deserialize;
use serde_json::Value;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    inbounds: Vec<Inbound>,
    outbounds: Vec<Value>,
    api: Option<Value>,
    metrics: Option<Value>,
    dns: Option<dns::Settings>,
    routing: Option<Value>,
    log: Option<logs::Settings>,
    policy: Option<Value>,
    #[serde(rename = "stats")]
    _stats: Option<Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Inbound {
    #[serde(default)]
    tag: String,
    listen: Option<String>,
    #[serde(default, deserialize_with = "port_number")]
    port: Option<u16>,
    protocol: String,
    settings: Option<Value>,
    stream_settings: Option<Stream>,
    sniffing: Option<Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[derive(Default)]
struct Stream {
    sockopt: Option<sockopt::Options>,
    #[serde(alias = "splithttpSettings")]
    xhttp_settings: Option<xhttp::Settings>,
    tls_settings: Option<Certificates>,
    network: Option<String>,
    security: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Users {
    #[serde(default)]
    pub(crate) flow: String,
    #[serde(default)]
    pub(crate) fallbacks: Vec<Value>,
    pub(crate) decryption: String,
    #[serde(default, alias = "users")]
    pub(crate) clients: Vec<Entry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) email: String,
    #[serde(default)]
    pub(crate) flow: String,
    #[serde(default)]
    pub(crate) level: u32,
}
fn port_number<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    match Option::<Value>::deserialize(d)? {
        Some(Value::String(s)) => s.parse().map(Some).map_err(serde::de::Error::custom),
        Some(v) => serde_json::from_value(v)
            .map(Some)
            .map_err(serde::de::Error::custom),
        None => Ok(None),
    }
}
fn socket(input: &Inbound) -> Result<SocketAddr> {
    let ip: IpAddr = input.listen.as_deref().unwrap_or("0.0.0.0").parse()?;
    let port = input.port.context("missing port")?;
    ensure!(port > 0);
    Ok(SocketAddr::new(ip, port))
}
pub(crate) struct Runtime {
    pub services: Vec<relay::Service>,
    pub api: Option<String>,
    pub metrics: Option<SocketAddr>,
    pub logs: logs::Settings,
}
pub(crate) fn parse(bytes: &mut [u8]) -> Result<Runtime> {
    json::clean(bytes)?;
    let mut cfg: Config = serde_json::from_slice(bytes)?;
    ensure!(
        !cfg.outbounds.is_empty() && cfg.outbounds[0]["protocol"] == "freedom",
        "expected default freedom outbound"
    );

    let policy = relay::Policy::new(cfg.policy.unwrap_or_default())?;
    let metrics = if let Some(v) = cfg.metrics {
        let addr: SocketAddr = v["listen"].as_str().context("metrics.listen")?.parse()?;
        ensure!(
            addr.ip().is_loopback() && addr.port() > 0,
            "local metrics only"
        );
        Some(addr)
    } else {
        None
    };
    let out = &cfg.outbounds[0];
    ensure!(
        out.as_object()
            .unwrap()
            .keys()
            .all(|k| matches!(k.as_str(), "protocol" | "settings" | "tag")),
        "unsupported outbound options"
    );
    let mut options = out["settings"].clone();
    let mut strategy = String::new();
    if let Some(fields) = options.as_object_mut() {
        for name in ["domainStrategy", "targetStrategy"] {
            if let Some(value) = fields.remove(name).filter(|v| !v.is_null()) {
                let raw = value.as_str().context("freedom targetStrategy")?;
                if !raw.is_empty() {
                    strategy = raw.to_ascii_lowercase();
                }
            }
        }
    }
    let dns = Arc::new(dns::Dns::new(cfg.dns.unwrap_or_default(), &strategy)?);
    let settings = &options;
    let echo_tcp = settings
        == &serde_json::json!({"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"network":["tcp"]}]});
    let echo_udp = settings
        == &serde_json::json!({"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"network":["tcp","udp"]}]});
    ensure!(
        echo_tcp || echo_udp || settings.is_null() || settings == &serde_json::json!({}),
        "unsupported freedom rules"
    );
    let tag = out["tag"].as_str().unwrap_or("direct").to_owned();
    let mut api = None;
    let mut api_inbound = None;
    let mut route_strategy = route::Strategy::default();
    let mut rules = match cfg.routing {
        Some(v) => {
            ensure!(
                v.as_object()
                    .context("routing")?
                    .keys()
                    .all(|k| k == "rules"
                        || v[k].is_null()
                        || (k == "script" && v[k] == "")
                        || (k == "balancers" && v[k] == serde_json::json!([]))
                        || k == "domainStrategy"),
                "unsupported routing options"
            );
            route_strategy = route::Strategy::parse(&v["domainStrategy"])?;
            if v["rules"].is_null() {
                Vec::new()
            } else {
                v["rules"].as_array().context("routing.rules")?.clone()
            }
        }
        None => vec![],
    };
    if let Some(info) = cfg.api {
        let api_tag = info["tag"].as_str().context("api.tag")?;
        let services = info["services"].as_array().context("api.services")?;
        ensure!(
            services.iter().any(|v| v == "StatsService")
                && services.iter().any(|v| v == "HandlerService"),
            "expected StatsService and HandlerService"
        );
        for service in services {
            match service.as_str() {
                Some("StatsService" | "HandlerService" | "LoggerService") => {}
                Some("RoutingService") => eprintln!(
                    "warning: gRPC RoutingService is not implemented. HandlerService and StatsService remain enabled"
                ),
                _ => eprintln!("warning: unsupported gRPC service {service} ignored"),
            }
        }
        if let Some(addr) = info["listen"].as_str().filter(|s| !s.is_empty()) {
            let listen: SocketAddr = addr.parse()?;
            ensure!(listen.ip().is_loopback());
            api = Some(listen.to_string())
        } else {
            let i = cfg
                .inbounds
                .iter()
                .position(|v| matches!(v.protocol.as_str(), "tunnel" | "dokodemo-door"))
                .context("missing API inbound")?;
            let entry = cfg.inbounds.remove(i);
            api_inbound = Some(entry.tag.clone());
            let ri = rules
                .iter()
                .position(|r| {
                    r["outboundTag"] == api_tag && r["inboundTag"] == serde_json::json!([entry.tag])
                })
                .context("missing API routing rule")?;
            let rule = rules.remove(ri);
            ensure!(
                rule.as_object().unwrap().keys().all(|k| matches!(
                    k.as_str(),
                    "type" | "inboundTag" | "outboundTag" | "source"
                )),
                "unsupported API rule"
            );
            if let Some(addr) = entry.listen.as_ref().filter(|s| s.starts_with('@')) {
                crate::transport::unix::address(addr)?;
                api = Some(addr.clone())
            } else {
                let listen = socket(&entry)?;
                ensure!(listen.ip().is_loopback(), "API must be local");
                if !rule["source"].is_null() {
                    ensure!(
                        rule["source"]
                            .as_array()
                            .context("API source")?
                            .iter()
                            .any(|s| s == &listen.ip().to_string()),
                        "API source restriction unsupported"
                    )
                }
                api = Some(listen.to_string())
            }
        }
    }

    let mut blocked = Vec::new();
    for b in &cfg.outbounds[1..] {
        ensure!(
            b["protocol"] == "blackhole"
                && (b["settings"].is_null() || b["settings"] == serde_json::json!({})),
            "only plain blackhole supported as secondary outbound"
        );
        let name = b["tag"]
            .as_str()
            .context("missing blackhole tag")?
            .to_owned();
        ensure!(
            name != tag && !blocked.contains(&name),
            "duplicate outbound tag"
        );
        blocked.push(name);
    }
    let rules = Arc::new(
        rules
            .into_iter()
            .enumerate()
            .map(|(i, r)| {
                route::Rule::parse(r, &tag, &blocked)
                    .with_context(|| format!("traffic rule #{}", i + 1))
            })
            .collect::<Result<Vec<_>>>()?,
    );
    ensure!(!cfg.inbounds.is_empty(), "missing inbound");
    let session_scope = cdn_env::SessionScope::load()?;
    let speed = crate::proxy::speed::Limits::load()?;
    let mut services = Vec::<relay::Service>::new();
    let meters = Arc::default();
    let out_meter = Arc::default();
    for mut v in cfg.inbounds {
        ensure!(v.protocol == "vless", "CDN edition requires VLESS");
        ensure!(
            !v.tag.contains(">>>") && !v.tag.contains(['\n', '\r']),
            "invalid inbound tag"
        );
        if v.listen.as_deref() == Some("") {
            v.listen = None;
        }
        let requested = socket(&v)?;
        let sniff = v
            .sniffing
            .map(serde_json::from_value::<sniff::Sniff>)
            .transpose()?
            .filter(|s| s.enabled && !s.metadata_only);
        if let Some(s) = &sniff {
            ensure!(
                s.dest_override
                    .iter()
                    .all(|v| matches!(v.as_str(), "http" | "tls" | "quic")),
                "unsupported destOverride"
            );
            if s.dest_override.iter().any(|k| k == "quic") {
                eprintln!(
                    "{}: QUIC destOverride unavailable, preserving UDP destination",
                    v.tag
                )
            }
        }
        let s = v.stream_settings.unwrap_or_default();

        ensure!(
            matches!(s.network.as_deref(), Some("xhttp" | "splithttp")),
            "CDN edition requires XHTTP"
        );
        let opts = s.sockopt.unwrap_or_default();
        opts.validate()?;
        let http = xhttp::Http::new(
            s.xhttp_settings.context("missing xhttpSettings")?,
            session_scope,
        )?;
        let tls = match s.security.as_deref() {
            Some("tls") => Some(s.tls_settings.context("missing tlsSettings")?.acceptor()?),
            Some("none" | "") | None if s.tls_settings.is_none() => None,
            _ => bail!("expected security tls or none"),
        };
        let (listen, http_sources) =
            http::binding(&v.tag, requested, tls.is_some(), v.listen.is_some())?;
        ensure!(
            !services
                .iter()
                .any(|e| e.node.tag == v.tag || http::overlaps(e.listen, listen)),
            "duplicate inbound tag or address"
        );
        ensure!(
            !(echo_tcp || echo_udp) || listen.ip().is_loopback(),
            "echo fixture requires loopback"
        );
        let mut settings = v.settings.context("settings")?;
        if let Some(obj) = settings.as_object_mut() {
            for key in ["clients", "users", "fallbacks"] {
                if obj.get(key).is_some_and(Value::is_null) {
                    obj.remove(key);
                }
            }
        }
        let users = serde_json::from_value::<Users>(settings)
            .with_context(|| format!("inbound {} settings", v.tag))?;
        ensure!(
            users.decryption == "none" && users.fallbacks.is_empty(),
            "only decryption none without fallbacks supported"
        );
        ensure!(users.flow.is_empty(), "XHTTP requires empty flow");
        ensure!(
            api_inbound.as_ref() != Some(&v.tag),
            "duplicate API inbound tag"
        );
        let mut node = control::Node::new(
            v.tag,
            tag.clone(),
            Arc::clone(&out_meter),
            Arc::clone(&meters),
        );
        node.api_inbound = api_inbound.clone();
        let node = Arc::new(node);
        for user in users.clients {
            ensure!(user.level == 0);
            node.add(&user.id, user.email, user.flow)?;
        }
        services.push(relay::Service {
            speed: speed.clone(),
            dns: dns.clone(),
            policy,
            listen,
            http_sources,
            node,
            tls,
            http,
            opts,
            sniff,
            rules: rules.clone(),
            route_strategy,
            allow_echo: echo_tcp || echo_udp,
            echo_udp,
        });
    }
    let _ = services[0]
        .node
        .others
        .set(services[1..].iter().map(|s| s.node.clone()).collect());
    Ok(Runtime {
        services,
        api,
        metrics,
        logs: cfg.log.unwrap_or_default(),
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Certificates {
    certificates: Vec<Cert>,
    alpn: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Cert {
    certificate_file: String,
    key_file: String,
}
impl Certificates {
    fn acceptor(self) -> Result<tokio_rustls::TlsAcceptor> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        ensure!(self.certificates.len() == 1, "single certificate required");
        let c = &self.certificates[0];
        let chain =
            CertificateDer::pem_file_iter(&c.certificate_file)?.collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(&c.key_file)?;
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
        config.alpn_protocols = self
            .alpn
            .unwrap_or_else(|| vec!["h2".into(), "http/1.1".into()])
            .into_iter()
            .map(String::into_bytes)
            .collect();
        Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
    }
}
