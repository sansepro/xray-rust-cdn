//! Small scalar flags passed through Compose, env files or a process supervisor.
//! Keep address allowlists separate, with their own strict validation.
use anyhow::{Result, bail};
use std::env;

pub(crate) fn scalar(value: &str) -> &str {
    let v = value.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = v.strip_prefix(quote).and_then(|s| s.strip_suffix(quote)) {
            return inner.trim();
        }
    }
    v
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionScope {
    Client,
    Peer,
}

impl SessionScope {
    pub(crate) fn load() -> Result<Self> {
        match env::var("ORIGIN_CDN_SESSION_SCOPE") {
            Err(env::VarError::NotPresent) => Ok(Self::Peer),
            Err(env::VarError::NotUnicode(_)) => {
                bail!("ORIGIN_CDN_SESSION_SCOPE must be UTF-8. Use client or peer")
            }
            Ok(raw) => Self::parse(&raw),
        }
    }

    fn parse(raw: &str) -> Result<Self> {
        let v = scalar(raw);
        if v.is_empty() {
            eprintln!("warning: empty ORIGIN_CDN_SESSION_SCOPE, using peer");
            return Ok(Self::Peer);
        }
        if v.eq_ignore_ascii_case("peer") {
            return Ok(Self::Peer);
        }
        if v.eq_ignore_ascii_case("client") {
            return Ok(Self::Client);
        }
        bail!(
            "invalid ORIGIN_CDN_SESSION_SCOPE. Use client or peer. Compose list example: - ORIGIN_CDN_SESSION_SCOPE=peer"
        )
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Peer => "peer",
        }
    }
}

pub(crate) static DEBUG: std::sync::LazyLock<bool> =
    std::sync::LazyLock::new(|| env::var("ORIGIN_DEBUG").is_ok_and(|s| scalar(&s) == "1"));

pub(crate) fn diagnostics_enabled() -> bool {
    env::var("ORIGIN_CDN_DIAGNOSTICS").is_ok_and(|s| matches!(scalar(&s), "1" | "2"))
}

pub(crate) fn timing_enabled() -> bool {
    env::var("ORIGIN_CDN_DIAGNOSTICS").is_ok_and(|s| scalar(&s) == "2")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compose_scalar_formats() {
        for raw in [
            "  ",
            "\r\n",
            "''",
            "peer",
            " PEER\r\n",
            "\"peer\"",
            "'peer'",
            "  ' PeEr ' \n",
        ] {
            assert_eq!(SessionScope::parse(raw).unwrap(), SessionScope::Peer);
        }
        for raw in ["client", "\"Client\"", "'CLIENT'"] {
            assert_eq!(SessionScope::parse(raw).unwrap(), SessionScope::Client);
        }
        assert_eq!(scalar("\"1\"\r\n"), "1");
    }
    #[test]
    fn malformed_modes_are_not_silently_accepted_or_logged() {
        for raw in [
            "'peer\"",
            "peer'",
            "pe er",
            "peer\nclient",
            "\"'peer'\"",
            "peer # note",
            "xyz-private",
        ] {
            let err = SessionScope::parse(raw).unwrap_err().to_string();
            assert!(err.contains("ORIGIN_CDN_SESSION_SCOPE"));
            assert!(!err.contains(raw));
        }
    }
}
