use serde::Deserialize;
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Sniff {
    pub enabled: bool,
    pub route_only: bool,
    pub dest_override: Vec<String>,
    pub metadata_only: bool,
}
impl Sniff {
    pub fn host(&self, b: &[u8]) -> Option<String> {
        let raw = if b.first() == Some(&22) && self.dest_override.iter().any(|k| k == "tls") {
            sni(b)?
        } else if self.dest_override.iter().any(|k| k == "http") {
            let end = b.windows(4).position(|w| w == b"\r\n\r\n")?;
            let mut lines = std::str::from_utf8(&b[..end]).ok()?.lines();
            if !lines.next()?.contains(" HTTP/1.") {
                return None;
            }
            let host = lines.find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("host").then_some(v.trim())
            })?;
            host.split(':').next()?
        } else {
            return None;
        };
        if raw.is_empty()
            || raw.len() > 253
            || !raw
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
        {
            return None;
        }
        Some(raw.trim_end_matches('.').to_ascii_lowercase())
    }
}
fn take<'a>(s: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, b) = s.split_at_checked(n)?;
    *s = b;
    Some(a)
}
fn field<'a>(s: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let size = take(s, n)?
        .iter()
        .fold(0usize, |x, b| x * 256 + *b as usize);
    take(s, size)
}
fn sni(mut s: &[u8]) -> Option<&str> {
    take(&mut s, 3)?;
    let mut record = field(&mut s, 2)?;
    if take(&mut record, 1)? != [1] {
        return None;
    }
    let mut hello = field(&mut record, 3)?;
    take(&mut hello, 34)?;
    field(&mut hello, 1)?;
    field(&mut hello, 2)?;
    field(&mut hello, 1)?;
    let mut exts = field(&mut hello, 2)?;
    while !exts.is_empty() {
        let kind = take(&mut exts, 2)?;
        let mut ext = field(&mut exts, 2)?;
        if kind == [0, 0] {
            let mut names = field(&mut ext, 2)?;
            if take(&mut names, 1)? == [0] {
                return std::str::from_utf8(field(&mut names, 2)?).ok();
            }
        }
    }
    None
}
pub fn torrent(b: &[u8], udp: bool) -> bool {
    if !udp {
        return b.starts_with(b"\x13BitTorrent protocol");
    }
    if b.len() < 20 || b[0] != 0x41 || b[8..12] != [0; 4] {
        return false;
    }
    let (mut kind, mut pos) = (b[1], 20);
    while kind != 0 {
        if pos + 2 > b.len() {
            return false;
        }
        let n = b[pos + 1] as usize;
        if !matches!((kind, n), (2, 8)) && !(kind == 1 && n >= 4 && n.is_multiple_of(4)) {
            return false;
        }
        kind = b[pos];
        pos += 2 + n;
    }
    pos == b.len()
}

pub fn protocol(b: &[u8], udp: bool) -> &'static str {
    if torrent(b, udp) {
        return "bittorrent";
    }
    if udp {
        return "";
    }
    if b.starts_with(&[22, 3]) && b.get(5) == Some(&1) {
        return "tls";
    }
    if let Some(end) = b.windows(2).position(|w| w == b"\r\n")
        && b[..end]
            .split(|c| *c == b' ')
            .next_back()
            .is_some_and(|s| s.starts_with(b"HTTP/1."))
    {
        return "http1";
    }
    ""
}

// Wait only when the prefix can still become a recognized request.
pub fn partial(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    if b.len() < 20 && b"\x13BitTorrent protocol".starts_with(b) {
        return true;
    }
    if b[0] == 22 {
        return b.len() < 5
            || (b[1] == 3 && b.len() < 5 + u16::from_be_bytes([b[3], b[4]]) as usize);
    }
    const METHODS: [&[u8]; 9] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"OPTIONS ",
        b"CONNECT ",
        b"DELETE ",
        b"PATCH ",
        b"TRACE ",
    ];
    METHODS.iter().any(|m| b.starts_with(m) || m.starts_with(b))
        && !b.windows(4).any(|s| s == b"\r\n\r\n")
}
