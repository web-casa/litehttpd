//! Strict RFC 4648 standard Base64 decoder (no URL-safe mixing, strict padding, bounded).

pub const MAX_B64_INPUT: usize = 8192;

fn decode_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decode standard RFC 4648 Base64.
/// Rejects empty input, non-multiple-of-4 length, URL-safe `-`/`_`, whitespace,
/// misplaced padding, non-zero canonical padding bits, and inputs > MAX_B64_INPUT.
#[allow(unknown_lints, clippy::manual_is_multiple_of)]
pub fn decode_strict(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() || input.len() > MAX_B64_INPUT || (input.len() % 4) != 0 {
        return Err("invalid base64 length");
    }

    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let chunks = input.len() / 4;
    for ci in 0..chunks {
        let off = ci * 4;
        let is_last = ci + 1 == chunks;
        let c0 = decode_char(input[off]).ok_or("invalid base64 char")?;
        let c1 = decode_char(input[off + 1]).ok_or("invalid base64 char")?;

        match (input[off + 2], input[off + 3]) {
            (b'=', b'=') => {
                if !is_last {
                    return Err("padding before final quantum");
                }
                if (c1 & 0x0f) != 0 {
                    return Err("non-canonical padding bits");
                }
                out.push((c0 << 2) | (c1 >> 4));
            }
            (b'=', _) => return Err("invalid padding sequence"),
            (x2, b'=') => {
                if !is_last {
                    return Err("padding before final quantum");
                }
                let c2 = decode_char(x2).ok_or("invalid base64 char")?;
                if (c2 & 0x03) != 0 {
                    return Err("non-canonical padding bits");
                }
                out.push((c0 << 2) | (c1 >> 4));
                out.push((c1 << 4) | (c2 >> 2));
            }
            (x2, x3) => {
                let c2 = decode_char(x2).ok_or("invalid base64 char")?;
                let c3 = decode_char(x3).ok_or("invalid base64 char")?;
                out.push((c0 << 2) | (c1 >> 4));
                out.push((c1 << 4) | (c2 >> 2));
                out.push((c2 << 6) | c3);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_valid_standard_b64() {
        assert_eq!(decode_strict(b"SGVsbG8=").unwrap(), b"Hello");
        assert_eq!(decode_strict(b"Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(decode_strict(b"YQ==").unwrap(), b"a");
    }

    #[test]
    fn rejects_malformed_and_urlsafe_b64() {
        assert!(decode_strict(b"").is_err());
        assert!(decode_strict(b"SGVsbG8").is_err()); // missing padding
        assert!(decode_strict(b"SGVs-G8=").is_err()); // URL-safe char
        assert!(decode_strict(b"SGVs_G8=").is_err()); // URL-safe char
        assert!(decode_strict(b"SG==SG==").is_err()); // mid padding
        assert!(decode_strict(b"YR==").is_err()); // non-zero pad bits
        assert!(decode_strict(b"SGVs bG8=").is_err()); // whitespace
    }
}
