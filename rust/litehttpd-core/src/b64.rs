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

const ENC_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const ENC_URL_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn decode_url_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strictly decode RFC 4648 §5 Base64url (unpadded, or canonically `=` padded).
/// Rejects empty input, `+`/`/`, invalid length `len % 4 == 1`, and non-zero pad bits.
pub fn decode_base64url(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() || input.len() > MAX_B64_INPUT {
        return Err("invalid base64url length");
    }
    let unpadded = match input.iter().position(|&b| b == b'=') {
        Some(idx) => {
            let pad_len = input.len() - idx;
            if (input.len() & 3) != 0 || pad_len > 2 || !input[idx..].iter().all(|&b| b == b'=') {
                return Err("invalid base64url padding");
            }
            &input[..idx]
        }
        None => input,
    };
    if unpadded.is_empty() || (unpadded.len() % 4) == 1 {
        return Err("invalid base64url quantum");
    }

    let mut out = Vec::with_capacity((unpadded.len() * 3) / 4);
    let full = unpadded.len() / 4;
    for ci in 0..full {
        let off = ci * 4;
        let c0 = decode_url_char(unpadded[off]).ok_or("invalid base64url char")?;
        let c1 = decode_url_char(unpadded[off + 1]).ok_or("invalid base64url char")?;
        let c2 = decode_url_char(unpadded[off + 2]).ok_or("invalid base64url char")?;
        let c3 = decode_url_char(unpadded[off + 3]).ok_or("invalid base64url char")?;
        out.push((c0 << 2) | (c1 >> 4));
        out.push((c1 << 4) | (c2 >> 2));
        out.push((c2 << 6) | c3);
    }
    let rem_off = full * 4;
    match unpadded.len() - rem_off {
        0 => {}
        2 => {
            let c0 = decode_url_char(unpadded[rem_off]).ok_or("invalid base64url char")?;
            let c1 = decode_url_char(unpadded[rem_off + 1]).ok_or("invalid base64url char")?;
            if (c1 & 0x0f) != 0 {
                return Err("non-canonical base64url bits");
            }
            out.push((c0 << 2) | (c1 >> 4));
        }
        3 => {
            let c0 = decode_url_char(unpadded[rem_off]).ok_or("invalid base64url char")?;
            let c1 = decode_url_char(unpadded[rem_off + 1]).ok_or("invalid base64url char")?;
            let c2 = decode_url_char(unpadded[rem_off + 2]).ok_or("invalid base64url char")?;
            if (c2 & 0x03) != 0 {
                return Err("non-canonical base64url bits");
            }
            out.push((c0 << 2) | (c1 >> 4));
            out.push((c1 << 4) | (c2 >> 2));
        }
        _ => unreachable!(),
    }
    Ok(out)
}

/// Encode bytes using unpadded RFC 4648 §5 Base64url.
pub fn encode_base64url_unpadded(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = Vec::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(ENC_URL_TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(ENC_URL_TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(ENC_URL_TABLE[((n >> 6) & 0x3f) as usize]);
        out.push(ENC_URL_TABLE[(n & 0x3f) as usize]);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(ENC_URL_TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(ENC_URL_TABLE[((n >> 12) & 0x3f) as usize]);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(ENC_URL_TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(ENC_URL_TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(ENC_URL_TABLE[((n >> 6) & 0x3f) as usize]);
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Encode bytes using standard RFC 4648 Base64 with `=` padding.
pub fn encode_standard(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(ENC_TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(ENC_TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(ENC_TABLE[((n >> 6) & 0x3f) as usize]);
        out.push(ENC_TABLE[(n & 0x3f) as usize]);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(ENC_TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(ENC_TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(b'=');
        out.push(b'=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(ENC_TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(ENC_TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(ENC_TABLE[((n >> 6) & 0x3f) as usize]);
        out.push(b'=');
    }
    // Safety: ENC_TABLE and '=' are strictly ASCII.
    String::from_utf8(out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_valid_standard_b64() {
        assert_eq!(encode_standard(b""), "");
        assert_eq!(encode_standard(b"a"), "YQ==");
        assert_eq!(encode_standard(b"Hello"), "SGVsbG8=");
        assert_eq!(encode_standard(b"foobar"), "Zm9vYmFy");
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
