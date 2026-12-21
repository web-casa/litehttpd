//! Pure-std BotChallenge untrusted input parsing, scoped HMAC-SHA256 salt/cookie
//! minting & verification, safe target URI sanitization, and HTML/JS challenge
//! rendering for LiteHTTPD.
//!
//! Zero external crates, MSRV Rust 1.75.0 (`edition = "2021"`).

use std::net::IpAddr;
use std::str::FromStr;

use crate::sha256::{ct_eq, hmac_sha256, zeroize_slice};
use crate::{LHT_RS_ERR_ARG, LHT_RS_ERR_BUF, LHT_RS_ERR_VERIFY, LHT_RS_OK};

const BC_QUERY_KEY_EQ: &[u8] = b"__lhc=";

/// Map client IP to canonical `/24` (IPv4 or IPv4-mapped IPv6) or `/64` (IPv6).
/// Falls back to `"unknown"` on empty input or the literal string on non-IP text.
pub fn ip_class_string(ip: &[u8]) -> String {
    if ip.is_empty() {
        return String::from("unknown");
    }
    let s = match core::str::from_utf8(ip) {
        Ok(v) => v,
        Err(_) => return String::from_utf8_lossy(ip).into_owned(),
    };
    match IpAddr::from_str(s) {
        Ok(IpAddr::V4(v4)) => {
            let b = v4.octets();
            format!("{}.{}.{}", b[0], b[1], b[2])
        }
        Ok(IpAddr::V6(v6)) => {
            let b = v6.octets();
            // Manual ::ffff:0:0/96 check (avoid Ipv6Addr::to_ipv4_mapped for MSRV 1.75).
            if b[0..10] == [0u8; 10] && b[10] == 0xff && b[11] == 0xff {
                format!("{}.{}.{}", b[12], b[13], b[14])
            } else {
                format!(
                    "v6:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
                )
            }
        }
        Err(_) => String::from(s),
    }
}

/// Normalize HTTP `Host` header: trim SP/HTAB, strip `:port` (preserving `[v6]`),
/// drop control chars and `'|'`, lowercase ASCII. Always NUL-terminates `out`.
pub fn normalize_host(raw: &[u8], out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    let mut start = 0usize;
    let mut end = raw.len();
    while start < end && (raw[start] == b' ' || raw[start] == b'\t') {
        start += 1;
    }
    while end > start && (raw[end - 1] == b' ' || raw[end - 1] == b'\t') {
        end -= 1;
    }
    let trimmed = &raw[start..end];
    if trimmed.is_empty() {
        out[0] = 0;
        return 0;
    }

    let stop = if trimmed[0] == b'[' {
        match trimmed.iter().position(|&b| b == b']') {
            Some(rb) => rb + 1,
            None => trimmed.len(),
        }
    } else {
        match trimmed.iter().position(|&b| b == b':') {
            Some(c) => c,
            None => trimmed.len(),
        }
    };

    let mut o = 0usize;
    let max_o = out.len() - 1;
    for &c in &trimmed[..stop] {
        if o >= max_o {
            break;
        }
        if c < 0x20 || c == b'|' || c == b'\r' || c == b'\n' {
            continue;
        }
        out[o] = c.to_ascii_lowercase();
        o += 1;
    }
    out[o] = 0;
    o
}

/// Build scoped PoW salt `"s<16-hex>"` bound to (ip_class, host, difficulty, bucket).
pub fn make_salt(
    secret: &[u8],
    ip: &[u8],
    host: &[u8],
    difficulty: i32,
    bucket: i64,
    out: &mut [u8],
) -> Result<usize, i32> {
    if out.len() < 18 {
        return Err(LHT_RS_ERR_BUF);
    }
    let cls = ip_class_string(ip);
    let host_s = String::from_utf8_lossy(host);
    let msg = format!("salt1|{}|{}|{}|{}", cls, host_s, difficulty, bucket);
    if msg.len() >= 320 {
        return Err(LHT_RS_ERR_ARG);
    }
    let mut mac = hmac_sha256(secret, msg.as_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out[0] = b's';
    for i in 0..8 {
        out[1 + i * 2] = HEX[(mac[i] >> 4) as usize];
        out[1 + i * 2 + 1] = HEX[(mac[i] & 0x0f) as usize];
    }
    out[17] = 0;
    zeroize_slice(&mut mac);
    Ok(17)
}

fn scoped_cookie_mac(secret: &[u8], cls: &str, host: &[u8], difficulty: i32, exp: i64) -> [u8; 32] {
    let host_s = String::from_utf8_lossy(host);
    let msg = format!("lhc2|{}|{}|{}|{}", cls, host_s, difficulty, exp);
    hmac_sha256(secret, msg.as_bytes())
}

/// Mint scoped credential cookie `"<exp>|<64-hex-mac>"`.
pub fn mint_cookie(
    secret: &[u8],
    ip: &[u8],
    host: &[u8],
    difficulty: i32,
    exp: i64,
    out: &mut [u8],
) -> Result<usize, i32> {
    if out.is_empty() {
        return Err(LHT_RS_ERR_BUF);
    }
    let cls = ip_class_string(ip);
    let mut mac = scoped_cookie_mac(secret, &cls, host, difficulty, exp);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = [0u8; 64];
    for i in 0..32 {
        hex[i * 2] = HEX[(mac[i] >> 4) as usize];
        hex[i * 2 + 1] = HEX[(mac[i] & 0x0f) as usize];
    }
    let exp_s = exp.to_string();
    let total = exp_s.len() + 1 + 64;
    if total + 1 > out.len() {
        zeroize_slice(&mut mac);
        return Err(LHT_RS_ERR_BUF);
    }
    out[..exp_s.len()].copy_from_slice(exp_s.as_bytes());
    out[exp_s.len()] = b'|';
    out[exp_s.len() + 1..total].copy_from_slice(&hex);
    out[total] = 0;
    zeroize_slice(&mut mac);
    Ok(total)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(10 + (c - b'a')),
        b'A'..=b'F' => Some(10 + (c - b'A')),
        _ => None,
    }
}

/// Verify scoped credential cookie with constant-time 32-byte MAC comparison.
/// Returns `LHT_RS_OK` (0) if valid and unexpired (`exp >= now_unix`), else `LHT_RS_ERR_VERIFY`.
pub fn check_cookie(
    secret: &[u8],
    ip: &[u8],
    host: &[u8],
    difficulty: i32,
    now_unix: i64,
    cookie: &[u8],
) -> i32 {
    let bar = match cookie.iter().position(|&b| b == b'|') {
        Some(pos) if pos > 0 => pos,
        _ => return LHT_RS_ERR_VERIFY,
    };
    let exp_bytes = &cookie[..bar];
    // Reject leading/trailing whitespace or invalid integer syntax.
    let exp_str = match core::str::from_utf8(exp_bytes) {
        Ok(s) => s,
        Err(_) => return LHT_RS_ERR_VERIFY,
    };
    if exp_str.bytes().any(|b| b.is_ascii_whitespace()) {
        return LHT_RS_ERR_VERIFY;
    }
    let exp = match exp_str.parse::<i64>() {
        Ok(v) => v,
        Err(_) => return LHT_RS_ERR_VERIFY,
    };
    if exp < now_unix {
        return LHT_RS_ERR_VERIFY;
    }

    let hex = &cookie[bar + 1..];
    if hex.len() != 64 {
        return LHT_RS_ERR_VERIFY;
    }
    let mut want = [0u8; 32];
    for i in 0..32 {
        let hi = match hex_nibble(hex[i * 2]) {
            Some(v) => v,
            None => return LHT_RS_ERR_VERIFY,
        };
        let lo = match hex_nibble(hex[i * 2 + 1]) {
            Some(v) => v,
            None => return LHT_RS_ERR_VERIFY,
        };
        want[i] = (hi << 4) | lo;
    }

    let cls = ip_class_string(ip);
    let mut mac = scoped_cookie_mac(secret, &cls, host, difficulty, exp);
    let ok = ct_eq(&mac, &want);
    zeroize_slice(&mut mac);
    zeroize_slice(&mut want);
    if ok {
        LHT_RS_OK
    } else {
        LHT_RS_ERR_VERIFY
    }
}

/// Escape bytes for safe embedding inside a single-quoted JS string literal in HTML.
pub fn js_escape_into(input: &[u8], out: &mut [u8], pos: &mut usize) -> Result<(), i32> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &c in input {
        let safe = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'/' | b'_' | b'?' | b'.' | b'=' | b'&' | b'%' | b'-' | b'~'
            );
        if safe {
            if *pos + 1 >= out.len() {
                return Err(LHT_RS_ERR_BUF);
            }
            out[*pos] = c;
            *pos += 1;
        } else {
            if *pos + 4 >= out.len() {
                return Err(LHT_RS_ERR_BUF);
            }
            out[*pos] = b'\\';
            out[*pos + 1] = b'x';
            out[*pos + 2] = HEX[(c >> 4) as usize];
            out[*pos + 3] = HEX[(c & 0x0f) as usize];
            *pos += 4;
        }
    }
    Ok(())
}

pub fn js_escape(input: &[u8], out: &mut [u8]) -> Result<usize, i32> {
    if out.is_empty() {
        return Err(LHT_RS_ERR_BUF);
    }
    let mut o = 0usize;
    js_escape_into(input, out, &mut o)?;
    out[o] = 0;
    Ok(o)
}

fn push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) -> Result<(), i32> {
    if *pos + src.len() >= out.len() {
        return Err(LHT_RS_ERR_BUF);
    }
    out[*pos..*pos + src.len()].copy_from_slice(src);
    *pos += src.len();
    Ok(())
}

/// Render the built-in FNV-1a JS PoW HTML page directly into `out` (zero large stack buffer).
pub fn build_challenge_page(
    uri: &[u8],
    salt: &[u8],
    difficulty: i32,
    out: &mut [u8],
) -> Result<usize, i32> {
    if out.is_empty() {
        return Err(LHT_RS_ERR_BUF);
    }
    let diff_s = difficulty.to_string();
    let mut o = 0usize;
    push_bytes(
        out,
        &mut o,
        b"<!DOCTYPE html><html><head><meta charset='utf-8'>\
<title>Verifying\xE2\x80\xA6</title></head><body>\
<noscript>JavaScript is required.</noscript>\
<script>\n\
function fnv(s){var h=2166136261;for(var i=0;i<s.length;i++)\
{h^=s.charCodeAt(i);h=Math.imul(h,16777619)>>>0;}return h;}\n\
var SALT='",
    )?;
    push_bytes(out, &mut o, salt)?;
    push_bytes(out, &mut o, b"',DIFF=")?;
    push_bytes(out, &mut o, diff_s.as_bytes())?;
    push_bytes(out, &mut o, b",URI='")?;
    js_escape_into(uri, out, &mut o)?;
    push_bytes(
        out,
        &mut o,
        b"';\n\
for(var n=0;;n++){var h=fnv(SALT+':'+n);var z=0;\
for(var b=31;b>=0;b--){if((h>>>b)&1)break;z++;}\
if(z>=DIFF){location.replace(URI+(URI.indexOf('?')<0?'?':'&')\
+'__lhc='+n);break;}}\n\
</script></body></html>",
    )?;
    out[o] = 0;
    Ok(o)
}

/// Render custom operator template expanding `%{SALT}`, `%{DIFF}`, and JS-escaped `%{URI}`.
pub fn render_template(
    tpl: &[u8],
    uri: &[u8],
    salt: &[u8],
    difficulty: i32,
    out: &mut [u8],
) -> Result<usize, i32> {
    if out.is_empty() {
        return Err(LHT_RS_ERR_BUF);
    }
    let diff_s = difficulty.to_string();
    let mut o = 0usize;
    let mut i = 0usize;
    while i < tpl.len() {
        if tpl[i] == b'%' && i + 1 < tpl.len() && tpl[i + 1] == b'{' {
            if let Some(rel_end) = tpl[i + 2..].iter().position(|&b| b == b'}') {
                let name = &tpl[i + 2..i + 2 + rel_end];
                if name == b"SALT" {
                    push_bytes(out, &mut o, salt)?;
                    i += 2 + rel_end + 1;
                    continue;
                } else if name == b"DIFF" {
                    push_bytes(out, &mut o, diff_s.as_bytes())?;
                    i += 2 + rel_end + 1;
                    continue;
                } else if name == b"URI" {
                    js_escape_into(uri, out, &mut o)?;
                    i += 2 + rel_end + 1;
                    continue;
                }
            }
        }
        if o + 1 >= out.len() {
            return Err(LHT_RS_ERR_BUF);
        }
        out[o] = tpl[i];
        o += 1;
        i += 1;
    }
    out[o] = 0;
    Ok(o)
}

/// Strip all `__lhc=...` query parameters from `qs`. Returns `(written_len, had_key)`.
pub fn strip_lhc_from_qs(qs: &[u8], out: &mut [u8]) -> (usize, bool) {
    if out.is_empty() {
        return (0, false);
    }
    out[0] = 0;
    if qs.is_empty() {
        return (0, false);
    }
    let mut qn = 0usize;
    let mut i = 0usize;
    let mut had = false;
    while i < qs.len() {
        let mut seg_end = i;
        while seg_end < qs.len() && qs[seg_end] != b'&' {
            seg_end += 1;
        }
        let seg = &qs[i..seg_end];
        let is_ans = seg.len() >= BC_QUERY_KEY_EQ.len() && seg.starts_with(BC_QUERY_KEY_EQ);
        if is_ans {
            had = true;
        } else if !seg.is_empty() {
            if qn > 0 && qn + 1 < out.len() {
                out[qn] = b'&';
                qn += 1;
            }
            if qn + seg.len() < out.len() {
                out[qn..qn + seg.len()].copy_from_slice(seg);
                qn += seg.len();
            }
        }
        i = seg_end + 1;
    }
    out[qn] = 0;
    (qn, had)
}

/// Validate RFC 3629 UTF-8 sequence length at `s[0..]`. Returns 1..=4 or 0 if invalid.
fn utf8_seq_len(s: &[u8]) -> usize {
    if s.is_empty() {
        return 0;
    }
    let c = s[0];
    if c < 0x80 {
        return 1;
    }
    if (c & 0xE0) == 0xC0 {
        if s.len() >= 2 && c >= 0xC2 && (s[1] & 0xC0) == 0x80 {
            return 2;
        }
        return 0;
    }
    if (c & 0xF0) == 0xE0 {
        if s.len() >= 3
            && (s[1] & 0xC0) == 0x80
            && (s[2] & 0xC0) == 0x80
            && !(c == 0xE0 && s[1] < 0xA0)
            && !(c == 0xED && s[1] >= 0xA0)
        {
            return 3;
        }
        return 0;
    }
    if (c & 0xF8) == 0xF0 {
        if s.len() >= 4
            && c <= 0xF4
            && (s[1] & 0xC0) == 0x80
            && (s[2] & 0xC0) == 0x80
            && (s[3] & 0xC0) == 0x80
            && !(c == 0xF0 && s[1] < 0x90)
            && !(c == 0xF4 && s[1] >= 0x90)
        {
            return 4;
        }
        return 0;
    }
    0
}

/// Build safe relative target URI, preventing protocol-relative open redirects
/// (`//evil`, `/\evil`, `/\t/evil`), stripping C0/DEL/malformed UTF-8, normalizing
/// `\` in path and `%5C`-encoding `\` in query, and stripping `__lhc=`.
pub fn build_safe_target_uri(uri: &[u8], qs: &[u8], out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    if out.len() == 1 {
        out[0] = 0;
        return 0;
    }

    let mut o = 0usize;
    if uri.is_empty() {
        out[0] = b'/';
        out[1] = 0;
        o = 1;
    } else {
        let mut start = 0usize;
        while start < uri.len() {
            let c = uri[start];
            if c == b'/' || c == b'\\' || c < 0x20 || c == 0x7f {
                start += 1;
                continue;
            }
            break;
        }
        out[o] = b'/';
        o += 1;
        let mut i = start;
        while i < uri.len() && o + 1 < out.len() {
            let mut c = uri[i];
            if c == b'?' {
                break;
            }
            if c < 0x20 || c == 0x7f {
                i += 1;
                continue;
            }
            if c >= 0x80 {
                let slen = utf8_seq_len(&uri[i..]);
                if slen == 0 {
                    i += 1;
                    continue;
                }
                if o + slen >= out.len() {
                    break;
                }
                out[o..o + slen].copy_from_slice(&uri[i..i + slen]);
                o += slen;
                i += slen;
                continue;
            }
            if c == b'\\' {
                c = b'/';
            }
            if c == b'/' && o == 1 {
                i += 1;
                continue;
            }
            out[o] = c;
            o += 1;
            i += 1;
        }
        out[o] = 0;
    }

    if !qs.is_empty() && o + 2 < out.len() {
        let mut clean_qs = vec![0u8; 2048];
        let (qn, _had) = strip_lhc_from_qs(qs, &mut clean_qs);
        if qn > 0 {
            let qmark_pos = o;
            out[o] = b'?';
            o += 1;
            let mut i = 0usize;
            while i < qn && o + 1 < out.len() {
                let c = clean_qs[i];
                if c < 0x20 || c == 0x7f {
                    i += 1;
                    continue;
                }
                if c == b'\\' {
                    if o + 3 < out.len() {
                        out[o] = b'%';
                        out[o + 1] = b'5';
                        out[o + 2] = b'C';
                        o += 3;
                    }
                    i += 1;
                    continue;
                }
                if c >= 0x80 {
                    let slen = utf8_seq_len(&clean_qs[i..qn]);
                    if slen == 0 {
                        i += 1;
                        continue;
                    }
                    if o + slen >= out.len() {
                        break;
                    }
                    out[o..o + slen].copy_from_slice(&clean_qs[i..i + slen]);
                    o += slen;
                    i += slen;
                    continue;
                }
                out[o] = c;
                o += 1;
                i += 1;
            }
            if o == qmark_pos + 1 {
                o = qmark_pos;
            }
            out[o] = 0;
        }
    }
    o
}

/// Extract numeric `__lhc=<nonce>` answer from query string. Returns `-1` when absent/invalid.
pub fn find_pow_answer(qs: &[u8]) -> i64 {
    if qs.len() < BC_QUERY_KEY_EQ.len() {
        return -1;
    }
    let nl = BC_QUERY_KEY_EQ.len();
    let mut i = 0usize;
    while i + nl <= qs.len() {
        if (i == 0 || qs[i - 1] == b'&') && &qs[i..i + nl] == BC_QUERY_KEY_EQ {
            let mut v: i64 = 0;
            let mut used = false;
            let mut p = i + nl;
            while p < qs.len() && qs[p].is_ascii_digit() {
                v = v * 10 + (qs[p] - b'0') as i64;
                if v > u32::MAX as i64 {
                    return -1;
                }
                used = true;
                p += 1;
            }
            if p < qs.len() && qs[p] != b'&' {
                return -1;
            }
            return if used { v } else { -1 };
        }
        i += 1;
    }
    -1
}

/// Extract cookie value for `name` from HTTP `Cookie` header.
/// Returns `Ok(len)` if found, `Err(LHT_RS_ERR_VERIFY)` if absent.
pub fn find_cookie(hdr: &[u8], name: &[u8], out: &mut [u8]) -> Result<usize, i32> {
    if out.is_empty() || hdr.is_empty() || name.is_empty() {
        return Err(LHT_RS_ERR_VERIFY);
    }
    let nl = name.len();
    let mut i = 0usize;
    while i + nl < hdr.len() {
        if (i == 0 || hdr[i - 1] == b';' || hdr[i - 1] == b' ')
            && hdr[i + nl] == b'='
            && hdr[i..i + nl].eq_ignore_ascii_case(name)
        {
            let v_start = i + nl + 1;
            let mut v_end = v_start;
            while v_end < hdr.len() && hdr[v_end] != b';' && hdr[v_end] != b' ' {
                v_end += 1;
            }
            let val = &hdr[v_start..v_end];
            let n = if val.len() >= out.len() {
                out.len() - 1
            } else {
                val.len()
            };
            out[..n].copy_from_slice(&val[..n]);
            out[n] = 0;
            return Ok(n);
        }
        i += 1;
    }
    Err(LHT_RS_ERR_VERIFY)
}

/// Extract and IP-validate the rightmost token of `X-Forwarded-For` without truncation.
pub fn xff_rightmost(xff: &[u8], out: &mut [u8]) -> Result<usize, i32> {
    if xff.is_empty() || out.is_empty() {
        return Err(LHT_RS_ERR_VERIFY);
    }
    let mut end = xff.len();
    while end > 0 && (xff[end - 1] == b' ' || xff[end - 1] == b'\t') {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && xff[start - 1] != b',' {
        start -= 1;
    }
    while start < end && (xff[start] == b' ' || xff[start] == b'\t') {
        start += 1;
    }
    let tok = &xff[start..end];
    if tok.is_empty() || tok.len() > 45 {
        return Err(LHT_RS_ERR_VERIFY);
    }
    let s = match core::str::from_utf8(tok) {
        Ok(v) => v,
        Err(_) => return Err(LHT_RS_ERR_VERIFY),
    };
    if IpAddr::from_str(s).is_err() {
        return Err(LHT_RS_ERR_VERIFY);
    }
    if tok.len() + 1 > out.len() {
        return Err(LHT_RS_ERR_BUF);
    }
    out[..tok.len()].copy_from_slice(tok);
    out[tok.len()] = 0;
    Ok(tok.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_class_handles_v4_v6_and_mapped() {
        assert_eq!(ip_class_string(b"203.0.113.42"), "203.0.113");
        assert_eq!(ip_class_string(b"::ffff:198.51.100.7"), "198.51.100");
        assert_eq!(
            ip_class_string(b"2001:db8:1:2::99"),
            "v6:2001:0db8:0001:0002"
        );
        assert_eq!(ip_class_string(b""), "unknown");
    }

    #[test]
    fn normalize_host_strips_port_and_pipe() {
        let mut out = [0u8; 64];
        let n = normalize_host(b"  Example.COM:8443 ", &mut out);
        assert_eq!(&out[..n], b"example.com");
        let n2 = normalize_host(b"[2001:DB8::1]:443", &mut out);
        assert_eq!(&out[..n2], b"[2001:db8::1]");
        let n3 = normalize_host(b"evil|host\r\n", &mut out);
        assert_eq!(&out[..n3], b"evilhost");
    }

    #[test]
    fn cookie_mint_verify_and_expiry() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let mut salt = [0u8; 32];
        let slen = make_salt(secret, b"1.2.3.4", b"example.com", 16, 42, &mut salt).unwrap();
        assert_eq!(slen, 17);
        assert_eq!(salt[0], b's');

        let mut cookie = [0u8; 128];
        let clen = mint_cookie(secret, b"1.2.3.4", b"example.com", 16, 2000, &mut cookie).unwrap();
        assert_eq!(
            check_cookie(
                secret,
                b"1.2.3.99",
                b"example.com",
                16,
                1500,
                &cookie[..clen]
            ),
            LHT_RS_OK
        );
        assert_eq!(
            check_cookie(
                secret,
                b"1.2.3.99",
                b"example.com",
                16,
                2001,
                &cookie[..clen]
            ),
            LHT_RS_ERR_VERIFY
        );
        assert_eq!(
            check_cookie(
                secret,
                b"1.2.4.1",
                b"example.com",
                16,
                1500,
                &cookie[..clen]
            ),
            LHT_RS_ERR_VERIFY
        );
        assert_eq!(
            check_cookie(secret, b"1.2.3.4", b"other.com", 16, 1500, &cookie[..clen]),
            LHT_RS_ERR_VERIFY
        );

        // Long hostnames differing only beyond byte 319 MUST NOT collide.
        let mut long_a = vec![b'a'; 340];
        let mut long_b = vec![b'a'; 340];
        long_b[339] = b'b';
        let clen_a = mint_cookie(secret, b"1.2.3.4", &long_a, 16, 2000, &mut cookie).unwrap();
        assert_eq!(
            check_cookie(secret, b"1.2.3.4", &long_a, 16, 1500, &cookie[..clen_a]),
            LHT_RS_OK
        );
        assert_eq!(
            check_cookie(secret, b"1.2.3.4", &long_b, 16, 1500, &cookie[..clen_a]),
            LHT_RS_ERR_VERIFY
        );
        long_a[339] = b'c';
        assert_eq!(
            check_cookie(secret, b"1.2.3.4", &long_a, 16, 1500, &cookie[..clen_a]),
            LHT_RS_ERR_VERIFY
        );
    }

    #[test]
    fn safe_target_uri_blocks_open_redirect_and_bad_utf8() {
        let mut out = [0u8; 256];
        let n = build_safe_target_uri(b"/\t/evil.com/p", b"a=1&__lhc=123&b=c\\d", &mut out);
        assert_eq!(&out[..n], b"/evil.com/p?a=1&b=c%5Cd");

        let n2 = build_safe_target_uri(b"//\\evil.com", b"__lhc=99", &mut out);
        assert_eq!(&out[..n2], b"/evil.com");

        // Invalid UTF-8 byte 0xff stripped, valid UTF-8 preserved
        let n3 = build_safe_target_uri(b"/\xff\xE4\xB8\xAD", b"", &mut out);
        assert_eq!(&out[..n3], "/中".as_bytes());
    }

    #[test]
    fn challenge_page_and_template_escape_uri() {
        let mut out = [0u8; 2048];
        let n = build_challenge_page(b"/a'</script>", b"s0123456789abcdef", 16, &mut out).unwrap();
        let html = core::str::from_utf8(&out[..n]).unwrap();
        assert!(html.contains("URI='/a\\x27\\x3C/script\\x3E'"));
        assert!(!html.contains("'</script>"));

        let n2 = render_template(
            b"S=%{SALT} D=%{DIFF} U=%{URI} K=%{KEEP}",
            b"/x'y",
            b"s123",
            12,
            &mut out,
        )
        .unwrap();
        assert_eq!(&out[..n2], b"S=s123 D=12 U=/x\\x27y K=%{KEEP}");
    }

    #[test]
    fn find_cookie_pow_and_xff_rightmost() {
        let mut out = [0u8; 128];
        let n = find_cookie(b"a=1; LHTTPD_BOT=123|abc; b=2", b"lhttpd_bot", &mut out).unwrap();
        assert_eq!(&out[..n], b"123|abc");

        assert_eq!(find_pow_answer(b"x=1&__lhc=42&y=2"), 42);
        assert_eq!(find_pow_answer(b"__lhc=42abc"), -1);
        assert_eq!(find_pow_answer(b"__lhc=9999999999"), -1);

        let xn = xff_rightmost(b"1.1.1.1, 2001:db8::5 ", &mut out).unwrap();
        assert_eq!(&out[..xn], b"2001:db8::5");
        assert!(xff_rightmost(b"1.1.1.1, not-an-ip", &mut out).is_err());
    }
}
