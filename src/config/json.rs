// Mask comments in place, preserving line/column information and quoted strings.
use anyhow::{Result, ensure};

pub(super) fn clean(data: &mut [u8]) -> Result<()> {
    let mut i = 0;
    while i < data.len() {
        let start = i;
        match data[i] {
            b'"' => {
                i += 1;
                while i < data.len() {
                    let byte = data[i];
                    i += 1;
                    match byte {
                        b'\\' => i += 1,
                        b'"' => break,
                        _ => (),
                    }
                }
                continue;
            }
            b'/' if data.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < data.len() && &data[i..i + 2] != b"*/" {
                    i += 1;
                }
                ensure!(
                    i + 1 < data.len(),
                    "unterminated block comment at byte {start}"
                );
                i += 2;
            }
            b'#' | b'/' if data[i] == b'#' || data.get(i + 1) == Some(&b'/') => {
                while i < data.len() && !matches!(data[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            _ => {
                i += 1;
                continue;
            }
        }
        for c in &mut data[start..i] {
            if !matches!(*c, b'\n' | b'\r') {
                *c = b' ';
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn comments_and_escapes() {
        let mut data = br#"# header
        { /* two
         lines */ "url":"https://localhost/a#b", // trailing
        "quote":"\"/*text*/", "slash":"\\"} # end"#
            .to_vec();
        let size = data.len();
        clean(&mut data).unwrap();
        assert_eq!(size, data.len());
        let v: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(v["url"], "https://localhost/a#b");
        assert_eq!(v["quote"], "\"/*text*/");
        assert_eq!(v["slash"], "\\");
    }
    #[test]
    fn incomplete_block_and_split_number_are_invalid() {
        assert!(clean(&mut b"{} /*".to_vec()).is_err());
        let mut data = b"1/**/2".to_vec();
        clean(&mut data).unwrap();
        assert!(serde_json::from_slice::<u32>(&data).is_err());
    }
}
