//! Strict unpadded base64url. Leave short fields and the final quantum to
//! the reference decoder, including its canonical trailing-bit checks.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
pub(super) fn decode(src: &[u8], dst: &mut [u8]) -> Result<usize, u16> {
    #[cfg(target_arch = "x86_64")]
    let written = if src.len() >= 128 && std::is_x86_feature_detected!("avx2") {
        // SAFETY: feature checked above, slice bounds checked in blocks.
        unsafe { blocks(src, dst) }?
    } else {
        0
    };
    #[cfg(not(target_arch = "x86_64"))]
    let written = 0;
    let read = written / 24 * 32;
    if read == src.len() {
        return Ok(written);
    }
    URL_SAFE_NO_PAD
        .decode_slice(&src[read..], &mut dst[written..])
        .map(|n| written + n)
        .map_err(|_| 400)
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn blocks(src: &[u8], dst: &mut [u8]) -> Result<usize, u16> {
    use std::arch::x86_64::*;
    // Each high nibble selects one inclusive interval of ASCII, except '_'.
    let lo = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        127, 127, 45, 48, 65, 80, 97, 112, 127, 127, 127, 127, 127, 127, 127, 127,
    ));
    let hi = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0, 0, 45, 57, 79, 90, 111, 122, 0, 0, 0, 0, 0, 0, 0, 0,
    ));
    let shift = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0, 0, 17, 4, -65, -65, -71, -71, 0, 0, 0, 0, 0, 0, 0, 0,
    ));
    let pack = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1,
    ));
    let mut total = 0;
    for (input, output) in src
        .as_chunks::<32>()
        .0
        .iter()
        .zip(dst.as_chunks_mut::<24>().0)
    {
        // SAFETY: as_chunks supplies exactly 32 readable bytes.
        let v = unsafe { _mm256_loadu_si256(input.as_ptr().cast()) };
        let idx = _mm256_and_si256(_mm256_srli_epi16::<4>(v), _mm256_set1_epi8(15));
        let special = _mm256_cmpeq_epi8(v, _mm256_set1_epi8(95));
        let invalid = _mm256_or_si256(
            _mm256_cmpgt_epi8(_mm256_shuffle_epi8(lo, idx), v),
            _mm256_cmpgt_epi8(v, _mm256_shuffle_epi8(hi, idx)),
        );
        if _mm256_movemask_epi8(_mm256_andnot_si256(special, invalid)) != 0 {
            return Err(400);
        }
        let values = _mm256_blendv_epi8(
            _mm256_add_epi8(v, _mm256_shuffle_epi8(shift, idx)),
            _mm256_set1_epi8(63),
            special,
        );
        // Merge pairs of 6-bit values, then pairs of 12-bit values.
        let pairs = _mm256_maddubs_epi16(values, _mm256_set1_epi16(0x0140));
        let words = _mm256_madd_epi16(pairs, _mm256_set1_epi32(0x00011000));
        let packed = _mm256_shuffle_epi8(words, pack);
        // SAFETY: both representations have 32 bytes and accept all bit patterns.
        let b = unsafe { std::mem::transmute::<__m256i, [u8; 32]>(packed) };
        output[..12].copy_from_slice(&b[..12]);
        output[12..].copy_from_slice(&b[16..28]);
        total += 24;
    }
    Ok(total)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_slices_and_tails() {
        let end = crate::consts::xhttp::POOLED_PACKET_BYTES;
        let data: Vec<u8> = (0..=end).map(|i| (i * 37 + i / 7) as u8).collect();
        for n in (0..400).chain(3066..3076).chain(end - 8..=end) {
            let mut out = vec![0xab; n + 2];
            let encoded = URL_SAFE_NO_PAD.encode(&data[..n]);
            assert_eq!(decode(encoded.as_bytes(), &mut out[1..=n]), Ok(n));
            assert_eq!(&out[1..=n], &data[..n]);
            assert_eq!((out[0], out[n + 1]), (0xab, 0xab));
        }
    }
    #[test]
    fn every_byte_and_lane_matches_reference() {
        for lane in 0..32 {
            for b in 0..=255 {
                let mut src = [b'A'; 128];
                src[64 + lane] = b;
                let mut out = [0; 96];
                match URL_SAFE_NO_PAD.decode(src) {
                    Ok(v) => {
                        assert_eq!(decode(&src, &mut out), Ok(96));
                        assert_eq!(out.as_slice(), v);
                    }
                    Err(_) => assert_eq!(decode(&src, &mut out), Err(400)),
                }
            }
        }
        let mut bad = [b'A'; 130];
        bad[129] = b'B';
        assert_eq!(decode(&bad, &mut [0; 97]), Err(400));
    }
}
