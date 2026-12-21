// Linux abstract names are byte strings, including any trailing zero bytes.
use anyhow::{Result, ensure};
use std::os::{linux::net::SocketAddrExt, unix::net::SocketAddr};

pub fn address(raw: &str) -> Result<SocketAddr> {
    ensure!(!raw.contains('\0'), "invalid Unix address");
    if let Some(name) = raw.strip_prefix('@') {
        let padded = name.starts_with('@');
        let mut bytes = name.strip_prefix('@').unwrap_or(name).as_bytes().to_vec();
        ensure!(
            (1..=107).contains(&bytes.len()),
            "invalid abstract socket length"
        );
        if padded {
            bytes.resize(107, 0);
        }
        Ok(SocketAddr::from_abstract_name(&bytes)?)
    } else {
        ensure!(
            raw.starts_with('/') && raw.len() > 1,
            "expected absolute socket path"
        );
        Ok(SocketAddr::from_pathname(raw)?)
    }
}

pub fn split(raw: &str) -> Result<(SocketAddr, &str)> {
    let (path, resource) = raw
        .split_once(":/")
        .map_or((raw, "/"), |(p, _)| (p, &raw[p.len() + 1..]));
    ensure!(
        !resource.contains(['\n', '\r', ' ', '#']),
        "invalid socket HTTP path"
    );
    Ok((address(path)?, resource))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linux_addresses() {
        let (socket, path) = split("@name:/internal/webhook?token=abc%2B1").unwrap();
        assert_eq!(path, "/internal/webhook?token=abc%2B1");
        assert_eq!(socket.as_abstract_name().unwrap(), b"name");
        let (socket, path) = split("@@name").unwrap();
        assert_eq!(path, "/");
        let bytes = socket.as_abstract_name().unwrap();
        assert_eq!(bytes.len(), 107);
        assert_eq!(&bytes[..4], b"name");
        assert!(bytes[4..].iter().all(|v| *v == 0));
        assert_eq!(
            split("/tmp/x.sock")
                .unwrap()
                .0
                .as_pathname()
                .unwrap()
                .to_str(),
            Some("/tmp/x.sock")
        );
        for bad in ["@", "@@", "/", "@ab\0c", "@abc:/foo\r\n"] {
            assert!(split(bad).is_err());
        }
    }
}
