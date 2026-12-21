use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::HeaderMap;

// Scan the header list once. Reassemble by numeric index even if a proxy
// reordered the fields. Missing, duplicate or empty fragments are errors.
pub(super) fn decode<'a>(
    headers: &'a HeaderMap,
    key: &str,
    cookie: bool,
    max: usize,
    acquire: impl FnOnce(u32) -> Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Packet, u16> {
    // A 32 KiB payload normally occupies 11 fields. Grow only for smaller chunks.
    let mut fields = smallvec::SmallVec::<[Option<&[u8]>; 16]>::new();
    let mut count = 0;
    let mut len = 0;
    let mut add = |name: &str, value: &'a [u8]| -> Result<(), u16> {
        let suffix = name.get(key.len() + 1..).ok_or(400u16)?;
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(());
        }
        let index = suffix.parse::<usize>().map_err(|_| 400u16)?;
        if index >= limits::MAX_FIELDS || value.is_empty() {
            return Err(400);
        }
        if index >= fields.len() {
            fields.resize(index + 1, None);
        }
        if fields[index].replace(value).is_some() {
            return Err(400);
        }
        count += 1;
        len += value.len();
        Ok(())
    };
    if cookie {
        for v in headers.get_all("cookie") {
            for part in v.to_str().map_err(|_| 400u16)?.split(';') {
                if let Some((name, val)) = part.trim().split_once('=')
                    && name.strip_prefix(key).is_some_and(|s| s.starts_with('_'))
                {
                    add(name, val.as_bytes())?
                }
            }
        }
    } else {
        for (k, v) in headers {
            let name = k.as_str();
            if name.as_bytes().get(key.len()) == Some(&b'-')
                && name[..key.len()].eq_ignore_ascii_case(key)
            {
                add(name, v.as_bytes())?
            }
        }
    }
    if count == 0 || count != fields.len() || len % 4 == 1 {
        return Err(400);
    }
    let n = len * 3 / 4;
    if n > max {
        return Err(413);
    }
    let permit = acquire(n.max(1) as u32).ok_or(503u16)?;
    let mut data = Packet::buffer(n);
    let mut offset = 0;
    let mut tail = [0u8; 4];
    let mut used = 0;
    for field in fields.iter().flatten() {
        let mut v = *field;
        if used > 0 {
            let take = (4 - used).min(v.len());
            tail[used..used + take].copy_from_slice(&v[..take]);
            used += take;
            v = &v[take..];
            if used < 4 {
                continue;
            }
            offset += URL_SAFE_NO_PAD
                .decode_slice(tail, &mut data[offset..])
                .map_err(|_| 400u16)?;
        }
        let whole = v.len() / 4 * 4;
        if whole > 0 {
            offset += super::base64url::decode(&v[..whole], &mut data[offset..])?;
        }
        used = v.len() - whole;
        tail[..used].copy_from_slice(&v[whole..]);
    }
    if used > 0 {
        offset += URL_SAFE_NO_PAD
            .decode_slice(&tail[..used], &mut data[offset..])
            .map_err(|_| 400u16)?
    }
    if offset != n {
        return Err(400);
    }
    Ok(Packet {
        data,
        _budget: permit,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn large_fragment_boundaries_reuse_and_rejection() {
        let budget = Arc::new(Semaphore::new(limits::POOLED_PACKET_BYTES));
        for seed in [11, 33, 255] {
            let raw: Vec<u8> = (0..limits::POOLED_PACKET_BYTES)
                .map(|i| (i * 7 + seed) as u8)
                .collect();
            let wire = URL_SAFE_NO_PAD.encode(&raw);
            let size = crate::consts::fixtures::FRAGMENT_BYTES;
            for size in [size - 1, size, size + 1] {
                let mut h = HeaderMap::new();
                for (i, c) in wire.as_bytes().chunks(size).enumerate().rev() {
                    let name =
                        hyper::header::HeaderName::from_bytes(format!("rand-{i}").as_bytes())
                            .unwrap();
                    h.append(name, hyper::header::HeaderValue::from_bytes(c).unwrap());
                }
                let acquire = |n| budget.clone().try_acquire_many_owned(n).ok();
                assert_eq!(
                    decode(&h, "rand", false, limits::POOLED_PACKET_BYTES, acquire)
                        .unwrap()
                        .data,
                    raw
                );
                h.insert("rand-1", "!".repeat(size).parse().unwrap());
                assert_eq!(
                    decode(&h, "rand", false, limits::POOLED_PACKET_BYTES, acquire).err(),
                    Some(400)
                );
                assert_eq!(budget.available_permits(), limits::POOLED_PACKET_BYTES);
            }
        }
    }
    #[test]
    fn all_fragment_slots_and_out_of_range_index() {
        let budget = Arc::new(Semaphore::new(192));
        let acquire = |n| budget.clone().try_acquire_many_owned(n).ok();
        let mut h = HeaderMap::new();
        for i in (0..256).rev() {
            h.append("cookie", format!("rand_{i}=A").parse().unwrap());
        }
        assert_eq!(
            decode(&h, "rand", true, 192, acquire).unwrap().data,
            [0; 192]
        );
        h.append("cookie", "rand_256=A".parse().unwrap());
        assert_eq!(decode(&h, "rand", true, 192, acquire).err(), Some(400));
        assert_eq!(budget.available_permits(), 192);
    }
    #[test]
    fn splits_and_invalid_fields() {
        let budget = Arc::new(Semaphore::new(crate::consts::KIB));
        let acquire = |n| budget.clone().try_acquire_many_owned(n).ok();
        for cookie in [true, false] {
            for chunk in 1..=24 {
                let mut h = HeaderMap::new();
                for (i, c) in URL_SAFE_NO_PAD
                    .encode(b"abcdefghijklmnopqrstuvwxyz")
                    .as_bytes()
                    .chunks(chunk)
                    .enumerate()
                    .rev()
                {
                    let v = std::str::from_utf8(c).unwrap();
                    if cookie {
                        h.append("cookie", format!("rand_{i}={v}").parse().unwrap());
                    } else {
                        h.append(
                            hyper::header::HeaderName::from_bytes(format!("rand-{i}").as_bytes())
                                .unwrap(),
                            v.parse().unwrap(),
                        );
                    }
                }
                assert_eq!(
                    &decode(&h, "rand", cookie, 26, acquire).unwrap().data[..],
                    b"abcdefghijklmnopqrstuvwxyz"
                );
                assert_eq!(decode(&h, "rand", cookie, 25, acquire).err(), Some(413));
            }
        }
        let mut h = HeaderMap::new();
        h.insert("rand-1", "AA".parse().unwrap());
        assert_eq!(decode(&h, "rand", false, 20, acquire).err(), Some(400));
        h.insert("rand-0", "AA".parse().unwrap());
        h.append("rand-1", "AA".parse().unwrap());
        assert_eq!(decode(&h, "rand", false, 20, acquire).err(), Some(400));
        assert_eq!(budget.available_permits(), crate::consts::KIB);
    }
}
