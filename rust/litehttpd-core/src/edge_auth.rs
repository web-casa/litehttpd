//! Pure-std Edge Authentication core: constant-time API key SHA-256 matching
//! and strict RFC 7519 JWT verification (EdDSA / Ed25519 and HS256).
//!
//! Security properties:
//! - Zero external crates, MSRV Rust 1.75.0 (`edition = "2021"`).
//! - API key verification hashes the presented token once and compares against
//!   EVERY configured 32-byte digest with `ct_eq` and branchless index selection
//!   (no early return / short-circuit on match).
//! - JWT verification enforces exact 3 unpadded Base64url segments (<= 8192B),
//!   strict UTF-8, bounded JSON parsing (max depth 4, max 8192B), duplicate-key
//!   rejection, strict `crit` rejection, strict `alg` pinning (`EdDSA` or
//!   `HS256`, unconditionally rejecting `"none"` and mismatches), cryptographic
//!   signature check BEFORE trusting claims, required positive RFC 7519 NumericDate
//!   `exp` checked with exact integer math and `checked_add` (`now < exp + leeway`),
//!   optional `nbf` checked with `checked_add` (`now + leeway >= nbf`), exact `iss`,
//!   strict RFC 7519 §4.1.3 `aud` validation (string/array max 32 elements; token `aud`
//!   rejected when unconfigured), RFC 8259 §7 UTF-16 surrogate pairs, and printable ASCII
//!   `sub` sanitization (max 127 bytes).
//! - Temporary digests/MACs and copied secret buffers are cleared via
//!   `sha256::zeroize_slice`.

use std::collections::BTreeSet;

use crate::b64;
use crate::ed25519;
use crate::sha256;

pub const LHT_JWT_ALG_EDDSA: u32 = 1;
pub const LHT_JWT_ALG_HS256: u32 = 2;
pub const LHT_EDGE_JWT_MAX_TOKEN_LEN: usize = 8192;
pub const LHT_EDGE_JWT_SUB_CAP: usize = 128;
pub const LHT_EDGE_JWT_REASON_CAP: usize = 64;
pub const LHT_EDGE_JWT_MAX_LEEWAY_SEC: i64 = 300;
const MAX_API_KEY_TOKEN_LEN: usize = 8192;
const MAX_API_KEY_HASH_COUNT: usize = 1024;
const MAX_HS256_KEY_LEN: usize = 4096;
const MIN_HS256_KEY_LEN: usize = 32;
const MAX_JSON_BYTES: usize = 8192;
const MAX_JSON_DEPTH: usize = 4;
const MAX_AUD_ARRAY_ITEMS: usize = 32;

#[repr(C)]
pub struct LhtEdgeJwtReq {
    pub token_ptr: *const u8,
    pub token_len: usize,
    pub key_ptr: *const u8,
    pub key_len: usize,
    pub iss_ptr: *const u8,
    pub iss_len: usize,
    pub aud_ptr: *const u8,
    pub aud_len: usize,
    pub now_unix: i64,
    pub leeway_sec: i64,
    pub alg_mode: u32,
    pub _pad: u32,
}

#[repr(C)]
pub struct LhtEdgeJwtRes {
    pub status: i32,
    pub _pad0: u32,
    pub exp_unix: i64,
    pub sub: [u8; LHT_EDGE_JWT_SUB_CAP],
    pub reason: [u8; LHT_EDGE_JWT_REASON_CAP],
}

impl LhtEdgeJwtRes {
    pub const ZERO: Self = Self {
        status: 0,
        _pad0: 0,
        exp_unix: 0,
        sub: [0u8; LHT_EDGE_JWT_SUB_CAP],
        reason: [0u8; LHT_EDGE_JWT_REASON_CAP],
    };
}

pub fn write_fixed_cstr(dst: &mut [u8], src: &[u8]) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let n = src.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&src[..n]);
}

/// Sanitize a JWT `sub` claim to printable non-CTL ASCII (`0x20..=0x7E`), max 127 bytes.
fn sanitize_sub(raw: &str, out: &mut [u8; LHT_EDGE_JWT_SUB_CAP]) {
    out.fill(0);
    let mut w = 0usize;
    for &b in raw.as_bytes() {
        if (0x20..=0x7e).contains(&b) {
            if w >= LHT_EDGE_JWT_SUB_CAP - 1 {
                break;
            }
            out[w] = b;
            w += 1;
        }
    }
}

/// Verify `token` against ALL `hash_count` 32-byte SHA-256 digests without
/// early exit. Returns `Some(matched_index)` on match or `None` otherwise.
pub fn verify_api_key(token: &[u8], hashes_32: &[u8], hash_count: usize) -> Option<usize> {
    if token.is_empty() || token.len() > MAX_API_KEY_TOKEN_LEN {
        return None;
    }
    if hash_count == 0 || hash_count > MAX_API_KEY_HASH_COUNT {
        return None;
    }
    let needed = hash_count.checked_mul(32)?;
    if hashes_32.len() < needed {
        return None;
    }

    let mut digest = sha256::sha256(token);
    let mut found: u8 = 0;
    let mut matched_idx: usize = 0;

    for idx in 0..hash_count {
        let off = idx * 32;
        let slot = &hashes_32[off..off + 32];
        let eq = sha256::ct_eq(&digest, slot) as u8;
        let take = eq & (found ^ 1);
        let mask = (0u8.wrapping_sub(take)) as usize;
        matched_idx = (matched_idx & !mask) | (idx & mask);
        found |= eq;
    }

    sha256::zeroize_slice(&mut digest);
    // Keep result check volatile to mirror ct_eq discipline.
    let v = unsafe { core::ptr::read_volatile(&found) };
    if v == 1 {
        Some(matched_idx)
    } else {
        None
    }
}

/* ── Bounded strict JSON parser for JWT headers & claims ─────────────────── */

struct JwtJsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

enum ClaimNum {
    NumericDate { secs: i64, has_frac: bool },
    Invalid,
}

struct ParsedHeader {
    alg: Option<String>,
    has_crit: bool,
}

enum ParsedAud {
    Absent,
    Single(String),
    Array(Vec<String>),
    Invalid,
}

struct ParsedClaims {
    exp: Option<ClaimNum>,
    nbf: Option<ClaimNum>,
    iss: Option<Result<String, ()>>,
    aud: ParsedAud,
    sub: Option<String>,
}

impl<'a> JwtJsonParser<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Result<u8, &'static str> {
        let b = *self.src.get(self.pos).ok_or("json_eof")?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        let mut v: u16 = 0;
        for _ in 0..4 {
            let b = self.next_byte()?;
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("json_bad_escape"),
            };
            v = (v << 4) | d;
        }
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.next_byte()? != b'"' {
            return Err("json_expect_quote");
        }
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("json_ctrl_char");
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.next_byte()?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let cp = self.parse_hex4()?;
                        if (0xd800..=0xdbff).contains(&cp) {
                            if self.pos + 2 > self.src.len()
                                || self.src[self.pos] != b'\\'
                                || self.src[self.pos + 1] != b'u'
                            {
                                return Err("json_surrogate");
                            }
                            self.pos += 2;
                            let lo = self.parse_hex4().map_err(|_| "json_surrogate")?;
                            if !(0xdc00..=0xdfff).contains(&lo) {
                                return Err("json_surrogate");
                            }
                            let scalar = 0x10000u32
                                + (((cp - 0xd800) as u32) << 10)
                                + ((lo - 0xdc00) as u32);
                            let ch = char::from_u32(scalar).ok_or("json_bad_unicode")?;
                            out.push(ch);
                        } else if (0xdc00..=0xdfff).contains(&cp) {
                            return Err("json_surrogate");
                        } else {
                            if cp < 0x20 || cp == 0x7f {
                                return Err("json_ctrl_escape");
                            }
                            let ch = char::from_u32(cp as u32).ok_or("json_bad_unicode")?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("json_bad_escape"),
                }
            } else {
                let start = self.pos;
                while self.pos < self.src.len()
                    && self.src[self.pos] >= 0x20
                    && self.src[self.pos] != b'"'
                    && self.src[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let s = core::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|_| "json_bad_utf8")?;
                out.push_str(s);
            }
        }
        Err("json_unterminated_str")
    }

    /// Skip any JSON number (including negative/float/exponent) while enforcing
    /// RFC 8259 lexical validity.
    fn skip_number(&mut self) -> Result<(), &'static str> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("json_leading_zero");
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("json_bad_number"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let fstart = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == fstart {
                return Err("json_bad_number");
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let estart = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == estart {
                return Err("json_bad_number");
            }
        }
        Ok(())
    }

    /// Parse a strictly positive RFC 7519 `NumericDate` claim (`exp`, `nbf`)
    /// using bounded pure-integer arithmetic (zero float rounding error).
    /// Supports positive integers, decimals (e.g. `1735689600.5`,
    /// `1735689600.000`), and reasonable scientific notation (e.g.
    /// `1.7356896e9`, `17356896e2`). Rejects `<= 0`, negatives, leading zeros,
    /// huge exponents, `i64` overflow, and non-numbers.
    fn parse_numeric_date_claim(&mut self) -> Result<ClaimNum, &'static str> {
        self.skip_ws();
        match self.peek().ok_or("json_eof")? {
            b'0'..=b'9' => {
                let int_start = self.pos;
                if self.src[self.pos] == b'0' {
                    self.pos += 1;
                    if matches!(self.peek(), Some(b'0'..=b'9')) {
                        return Err("json_leading_zero");
                    }
                } else {
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                }
                let int_end = self.pos;

                let mut frac_start = self.pos;
                let mut frac_end = self.pos;
                if self.peek() == Some(b'.') {
                    self.pos += 1;
                    frac_start = self.pos;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                    frac_end = self.pos;
                    if frac_end == frac_start {
                        return Err("json_bad_number");
                    }
                }

                let mut exp_val: i64 = 0;
                let mut exp_overflow = false;
                if matches!(self.peek(), Some(b'e' | b'E')) {
                    self.pos += 1;
                    let mut exp_neg = false;
                    if self.peek() == Some(b'-') {
                        exp_neg = true;
                        self.pos += 1;
                    } else if self.peek() == Some(b'+') {
                        self.pos += 1;
                    }
                    let estart = self.pos;
                    let mut eabs: i64 = 0;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        let d = (self.src[self.pos] - b'0') as i64;
                        self.pos += 1;
                        if !exp_overflow {
                            eabs = eabs.saturating_mul(10).saturating_add(d);
                            if eabs > 308 {
                                exp_overflow = true;
                            }
                        }
                    }
                    if self.pos == estart {
                        return Err("json_bad_number");
                    }
                    if !exp_overflow {
                        exp_val = if exp_neg { -eabs } else { eabs };
                    }
                }

                if exp_overflow {
                    return Ok(ClaimNum::Invalid);
                }

                let int_len = int_end - int_start;
                let frac_len = frac_end - frac_start;
                let total_digits = int_len + frac_len;
                let digit_at = |idx: usize| -> u8 {
                    if idx < int_len {
                        self.src[int_start + idx]
                    } else {
                        self.src[frac_start + (idx - int_len)]
                    }
                };

                let mut first_nz: Option<usize> = None;
                let mut last_nz: usize = 0;
                for idx in 0..total_digits {
                    if digit_at(idx) != b'0' {
                        if first_nz.is_none() {
                            first_nz = Some(idx);
                        }
                        last_nz = idx;
                    }
                }
                let first_nz = match first_nz {
                    Some(i) => i,
                    None => return Ok(ClaimNum::Invalid),
                };

                let sig_len = last_nz - first_nz + 1;
                let scale = match exp_val
                    .checked_add(int_len as i64)
                    .and_then(|v| v.checked_sub(1))
                    .and_then(|v| v.checked_sub(last_nz as i64))
                {
                    Some(v) => v,
                    None => return Ok(ClaimNum::Invalid),
                };

                if scale >= 0 {
                    if scale > 19 || (sig_len as i64) + scale > 19 {
                        return Ok(ClaimNum::Invalid);
                    }
                    let mut secs: i64 = 0;
                    for idx in first_nz..=last_nz {
                        let d = (digit_at(idx) - b'0') as i64;
                        secs = match secs.checked_mul(10).and_then(|v| v.checked_add(d)) {
                            Some(v) => v,
                            None => return Ok(ClaimNum::Invalid),
                        };
                    }
                    for _ in 0..scale {
                        secs = match secs.checked_mul(10) {
                            Some(v) => v,
                            None => return Ok(ClaimNum::Invalid),
                        };
                    }
                    if secs <= 0 {
                        return Ok(ClaimNum::Invalid);
                    }
                    Ok(ClaimNum::NumericDate {
                        secs,
                        has_frac: false,
                    })
                } else {
                    let frac_digits = (-scale) as usize;
                    // Trailing zeros were stripped so digit_at(last_nz) != b'0',
                    // guaranteeing a strictly non-zero fractional part (0 < frac < 1).
                    if frac_digits >= sig_len {
                        return Ok(ClaimNum::NumericDate {
                            secs: 0,
                            has_frac: true,
                        });
                    }
                    let int_sig_len = sig_len - frac_digits;
                    if int_sig_len > 19 {
                        return Ok(ClaimNum::Invalid);
                    }
                    let mut secs: i64 = 0;
                    for offset in 0..int_sig_len {
                        let d = (digit_at(first_nz + offset) - b'0') as i64;
                        secs = match secs.checked_mul(10).and_then(|v| v.checked_add(d)) {
                            Some(v) => v,
                            None => return Ok(ClaimNum::Invalid),
                        };
                    }
                    Ok(ClaimNum::NumericDate {
                        secs,
                        has_frac: true,
                    })
                }
            }
            b'-' => {
                self.skip_number()?;
                Ok(ClaimNum::Invalid)
            }
            _ => {
                self.skip_value(1)?;
                Ok(ClaimNum::Invalid)
            }
        }
    }

    fn skip_literal(&mut self, lit: &[u8]) -> Result<(), &'static str> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("json_bad_literal")
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("json_depth_exceeded");
        }
        self.skip_ws();
        match self.peek().ok_or("json_eof")? {
            b'"' => {
                let _ = self.parse_string()?;
                Ok(())
            }
            b'-' | b'0'..=b'9' => self.skip_number(),
            b't' => self.skip_literal(b"true"),
            b'f' => self.skip_literal(b"false"),
            b'n' => self.skip_literal(b"null"),
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.next_byte()? {
                        b',' => continue,
                        b']' => return Ok(()),
                        _ => return Err("json_bad_array"),
                    }
                }
            }
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                let mut seen = BTreeSet::new();
                loop {
                    self.skip_ws();
                    let k = self.parse_string()?;
                    if !seen.insert(k) {
                        return Err("json_dup_key");
                    }
                    self.skip_ws();
                    if self.next_byte()? != b':' {
                        return Err("json_expect_colon");
                    }
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.next_byte()? {
                        b',' => continue,
                        b'}' => return Ok(()),
                        _ => return Err("json_bad_object"),
                    }
                }
            }
            _ => Err("json_unexpected_token"),
        }
    }

    fn parse_aud(&mut self) -> Result<ParsedAud, &'static str> {
        self.skip_ws();
        match self.peek().ok_or("json_eof")? {
            b'"' => Ok(ParsedAud::Single(self.parse_string()?)),
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(ParsedAud::Array(Vec::new()));
                }
                let mut items = Vec::new();
                loop {
                    if items.len() >= MAX_AUD_ARRAY_ITEMS {
                        return Err("jwt_aud_too_many");
                    }
                    self.skip_ws();
                    if self.peek() != Some(b'"') {
                        return Err("jwt_aud_bad_type");
                    }
                    items.push(self.parse_string()?);
                    self.skip_ws();
                    match self.next_byte()? {
                        b',' => continue,
                        b']' => return Ok(ParsedAud::Array(items)),
                        _ => return Err("json_bad_array"),
                    }
                }
            }
            _ => {
                self.skip_value(1)?;
                Ok(ParsedAud::Invalid)
            }
        }
    }

    fn expect_end(&mut self) -> Result<(), &'static str> {
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err("json_trailing_tokens");
        }
        Ok(())
    }
}

fn parse_jwt_header(raw: &[u8]) -> Result<ParsedHeader, &'static str> {
    if raw.len() > MAX_JSON_BYTES {
        return Err("jwt_header_too_large");
    }
    let _ = core::str::from_utf8(raw).map_err(|_| "json_bad_utf8")?;
    let mut p = JwtJsonParser::new(raw);
    p.skip_ws();
    if p.next_byte()? != b'{' {
        return Err("json_expect_object");
    }
    let mut out = ParsedHeader {
        alg: None,
        has_crit: false,
    };
    let mut seen = BTreeSet::new();
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.pos += 1;
        p.expect_end()?;
        return Ok(out);
    }
    loop {
        p.skip_ws();
        let key = p.parse_string()?;
        if !seen.insert(key.clone()) {
            return Err("jwt_dup_header_key");
        }
        p.skip_ws();
        if p.next_byte()? != b':' {
            return Err("json_expect_colon");
        }
        p.skip_ws();
        match key.as_str() {
            "alg" => {
                if p.peek() != Some(b'"') {
                    return Err("jwt_alg_not_string");
                }
                out.alg = Some(p.parse_string()?);
            }
            "crit" => {
                // RFC 7515 §4.1.11: reject any non-empty (or unsupported) crit header.
                out.has_crit = true;
                p.skip_value(1)?;
            }
            _ => {
                p.skip_value(1)?;
            }
        }
        p.skip_ws();
        match p.next_byte()? {
            b',' => continue,
            b'}' => break,
            _ => return Err("json_bad_object"),
        }
    }
    p.expect_end()?;
    Ok(out)
}

fn parse_jwt_claims(raw: &[u8]) -> Result<ParsedClaims, &'static str> {
    if raw.len() > MAX_JSON_BYTES {
        return Err("jwt_payload_too_large");
    }
    let _ = core::str::from_utf8(raw).map_err(|_| "json_bad_utf8")?;
    let mut p = JwtJsonParser::new(raw);
    p.skip_ws();
    if p.next_byte()? != b'{' {
        return Err("json_expect_object");
    }
    let mut out = ParsedClaims {
        exp: None,
        nbf: None,
        iss: None,
        aud: ParsedAud::Absent,
        sub: None,
    };
    let mut seen = BTreeSet::new();
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.pos += 1;
        p.expect_end()?;
        return Ok(out);
    }
    loop {
        p.skip_ws();
        let key = p.parse_string()?;
        if !seen.insert(key.clone()) {
            return Err("jwt_dup_claim_key");
        }
        p.skip_ws();
        if p.next_byte()? != b':' {
            return Err("json_expect_colon");
        }
        p.skip_ws();
        match key.as_str() {
            "exp" => {
                out.exp = Some(p.parse_numeric_date_claim()?);
            }
            "nbf" => {
                out.nbf = Some(p.parse_numeric_date_claim()?);
            }
            "iss" => {
                if p.peek() == Some(b'"') {
                    out.iss = Some(Ok(p.parse_string()?));
                } else {
                    p.skip_value(1)?;
                    out.iss = Some(Err(()));
                }
            }
            "aud" => {
                out.aud = p.parse_aud()?;
            }
            "sub" if p.peek() == Some(b'"') => {
                out.sub = Some(p.parse_string()?);
            }
            _ => {
                p.skip_value(1)?;
            }
        }
        p.skip_ws();
        match p.next_byte()? {
            b',' => continue,
            b'}' => break,
            _ => return Err("json_bad_object"),
        }
    }
    p.expect_end()?;
    Ok(out)
}

fn decode_jwt_segment(seg: &[u8]) -> Result<Vec<u8>, &'static str> {
    if seg.is_empty() || seg.contains(&b'=') {
        return Err("jwt_bad_b64url");
    }
    b64::decode_base64url(seg).map_err(|_| "jwt_bad_b64url")
}

pub struct JwtVerifyParams<'a> {
    pub token: &'a [u8],
    pub key: &'a [u8],
    pub iss: Option<&'a str>,
    pub aud: Option<&'a str>,
    pub now_unix: i64,
    pub leeway_sec: i64,
    pub alg_mode: u32,
}

pub fn verify_jwt(params: &JwtVerifyParams<'_>, res: &mut LhtEdgeJwtRes) -> i32 {
    *res = LhtEdgeJwtRes::ZERO;
    res.status = crate::LHT_RS_ERR_VERIFY;

    let fail = |r: &mut LhtEdgeJwtRes, code: i32, msg: &str| -> i32 {
        r.status = code;
        write_fixed_cstr(&mut r.reason, msg.as_bytes());
        code
    };

    if params.token.is_empty() || params.token.len() > LHT_EDGE_JWT_MAX_TOKEN_LEN {
        return fail(res, crate::LHT_RS_ERR_VERIFY, "token_length");
    }
    if params.token.iter().any(|&b| b <= 0x20 || b >= 0x7f) {
        return fail(res, crate::LHT_RS_ERR_VERIFY, "token_chars");
    }
    if params.leeway_sec < 0 || params.leeway_sec > LHT_EDGE_JWT_MAX_LEEWAY_SEC {
        return fail(res, crate::LHT_RS_ERR_ARG, "invalid_leeway");
    }
    if params.now_unix < 0 {
        return fail(res, crate::LHT_RS_ERR_ARG, "invalid_clock");
    }
    if params.alg_mode != LHT_JWT_ALG_EDDSA && params.alg_mode != LHT_JWT_ALG_HS256 {
        return fail(res, crate::LHT_RS_ERR_ARG, "invalid_alg_mode");
    }

    // Validate key material before parsing token.
    let mut ed_pk = [0u8; 32];
    if params.alg_mode == LHT_JWT_ALG_EDDSA {
        if params.key.len() != 32 {
            return fail(res, crate::LHT_RS_ERR_ARG, "invalid_eddsa_key_len");
        }
        ed_pk.copy_from_slice(params.key);
        if !ed25519::pubkey_is_valid_strict(&ed_pk) {
            return fail(res, crate::LHT_RS_ERR_ARG, "invalid_eddsa_pubkey");
        }
    } else if params.key.len() < MIN_HS256_KEY_LEN || params.key.len() > MAX_HS256_KEY_LEN {
        return fail(res, crate::LHT_RS_ERR_ARG, "invalid_hs256_key_len");
    }

    // Split strictly into 3 segments (exactly two '.' delimiters).
    let mut dots = [0usize; 2];
    let mut dot_count = 0usize;
    for (i, &b) in params.token.iter().enumerate() {
        if b == b'.' {
            if dot_count >= 2 {
                return fail(res, crate::LHT_RS_ERR_VERIFY, "token_segments");
            }
            dots[dot_count] = i;
            dot_count += 1;
        }
    }
    if dot_count != 2 {
        return fail(res, crate::LHT_RS_ERR_VERIFY, "token_segments");
    }

    let hdr_b64 = &params.token[..dots[0]];
    let pay_b64 = &params.token[dots[0] + 1..dots[1]];
    let sig_b64 = &params.token[dots[1] + 1..];
    let signing_input = &params.token[..dots[1]];

    let hdr_raw = match decode_jwt_segment(hdr_b64) {
        Ok(v) => v,
        Err(e) => return fail(res, crate::LHT_RS_ERR_VERIFY, e),
    };
    let hdr = match parse_jwt_header(&hdr_raw) {
        Ok(h) => h,
        Err(e) => return fail(res, crate::LHT_RS_ERR_VERIFY, e),
    };
    if hdr.has_crit {
        return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_crit_unsupported");
    }

    let want_alg = if params.alg_mode == LHT_JWT_ALG_EDDSA {
        "EdDSA"
    } else {
        "HS256"
    };
    match hdr.alg.as_deref() {
        Some(a) if a == want_alg => {}
        Some("none") | Some("None") | Some("NONE") => {
            return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_alg_none");
        }
        _ => return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_alg_mismatch"),
    }

    let sig_raw = match decode_jwt_segment(sig_b64) {
        Ok(v) => v,
        Err(e) => return fail(res, crate::LHT_RS_ERR_VERIFY, e),
    };

    // Verify cryptographic signature BEFORE parsing/trusting payload claims.
    if params.alg_mode == LHT_JWT_ALG_EDDSA {
        if sig_raw.len() != 64 {
            return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_bad_sig_len");
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&sig_raw);
        if !ed25519::verify(&ed_pk, signing_input, &sig) {
            return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_bad_sig");
        }
    } else {
        if sig_raw.len() != 32 {
            return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_bad_sig_len");
        }
        let mut key_copy = params.key.to_vec();
        let mut expected = sha256::hmac_sha256(&key_copy, signing_input);
        sha256::zeroize_slice(&mut key_copy);
        let ok = sha256::ct_eq(&expected, &sig_raw);
        sha256::zeroize_slice(&mut expected);
        if !ok {
            return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_bad_sig");
        }
    }

    let pay_raw = match decode_jwt_segment(pay_b64) {
        Ok(v) => v,
        Err(e) => return fail(res, crate::LHT_RS_ERR_VERIFY, e),
    };
    let claims = match parse_jwt_claims(&pay_raw) {
        Ok(c) => c,
        Err(e) => return fail(res, crate::LHT_RS_ERR_VERIFY, e),
    };

    // exp is strictly required, positive NumericDate, and now < exp + leeway.
    let (exp_secs, exp_has_frac) = match claims.exp {
        Some(ClaimNum::NumericDate { secs, has_frac }) => (secs, has_frac),
        Some(ClaimNum::Invalid) => return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_exp_invalid"),
        None => return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_exp_missing"),
    };
    let exp_with_leeway = match exp_secs.checked_add(params.leeway_sec) {
        Some(v) => v,
        None => return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_exp_overflow"),
    };
    let expired = if exp_has_frac {
        params.now_unix > exp_with_leeway
    } else {
        params.now_unix >= exp_with_leeway
    };
    if expired {
        return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_expired");
    }

    // nbf is optional; when present must be positive NumericDate and now + leeway >= nbf.
    if let Some(nbf_claim) = claims.nbf {
        let (nbf_secs, nbf_has_frac) = match nbf_claim {
            ClaimNum::NumericDate { secs, has_frac } => (secs, has_frac),
            ClaimNum::Invalid => return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_nbf_invalid"),
        };
        let now_with_leeway = match params.now_unix.checked_add(params.leeway_sec) {
            Some(v) => v,
            None => return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_clock_overflow"),
        };
        let not_yet_valid = if nbf_has_frac {
            now_with_leeway <= nbf_secs
        } else {
            now_with_leeway < nbf_secs
        };
        if not_yet_valid {
            return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_not_yet_valid");
        }
    }

    if let Some(want_iss) = params.iss {
        match claims.iss {
            Some(Ok(ref got_iss)) if got_iss == want_iss => {}
            _ => return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_iss_mismatch"),
        }
    }

    match params.aud {
        Some(want_aud) => match claims.aud {
            ParsedAud::Single(ref s) if s == want_aud => {}
            ParsedAud::Array(ref arr) if arr.iter().any(|s| s == want_aud) => {}
            ParsedAud::Invalid => {
                return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_aud_invalid");
            }
            ParsedAud::Absent | ParsedAud::Single(_) | ParsedAud::Array(_) => {
                return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_aud_mismatch");
            }
        },
        None => match claims.aud {
            ParsedAud::Absent => {}
            ParsedAud::Invalid => {
                return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_aud_invalid");
            }
            ParsedAud::Single(_) | ParsedAud::Array(_) => {
                return fail(res, crate::LHT_RS_ERR_VERIFY, "jwt_aud_unconfigured");
            }
        },
    }

    if let Some(ref sub) = claims.sub {
        sanitize_sub(sub, &mut res.sub);
    }
    res.exp_unix = exp_secs;
    res.status = crate::LHT_RS_OK;
    crate::LHT_RS_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_jwt_hs256(header_json: &str, payload_json: &str, secret: &[u8]) -> String {
        let h = b64::encode_base64url_unpadded(header_json.as_bytes());
        let p = b64::encode_base64url_unpadded(payload_json.as_bytes());
        let signing_input = format!("{}.{}", h, p);
        let sig = sha256::hmac_sha256(secret, signing_input.as_bytes());
        let s = b64::encode_base64url_unpadded(&sig);
        format!("{}.{}", signing_input, s)
    }

    fn make_jwt_eddsa(header_json: &str, payload_json: &str, seed: &[u8; 32]) -> String {
        let h = b64::encode_base64url_unpadded(header_json.as_bytes());
        let p = b64::encode_base64url_unpadded(payload_json.as_bytes());
        let signing_input = format!("{}.{}", h, p);
        let sig = ed25519::sign(seed, signing_input.as_bytes());
        let s = b64::encode_base64url_unpadded(&sig);
        format!("{}.{}", signing_input, s)
    }

    #[test]
    fn apikey_verify_matches_all_indices_and_rejects_bad() {
        let h0 = sha256::sha256(b"key-alpha");
        let h1 = sha256::sha256(b"key-beta");
        let h2 = sha256::sha256(b"key-gamma");
        let mut table = Vec::new();
        table.extend_from_slice(&h0);
        table.extend_from_slice(&h1);
        table.extend_from_slice(&h2);

        assert_eq!(verify_api_key(b"key-alpha", &table, 3), Some(0));
        assert_eq!(verify_api_key(b"key-beta", &table, 3), Some(1));
        assert_eq!(verify_api_key(b"key-gamma", &table, 3), Some(2));
        assert_eq!(verify_api_key(b"key-wrong", &table, 3), None);
        assert_eq!(verify_api_key(b"", &table, 3), None);
        assert_eq!(verify_api_key(b"key-alpha", &table, 0), None);
        assert_eq!(verify_api_key(b"key-alpha", &table[..63], 2), None);

        // Duplicate digest returns first matching index deterministically.
        let mut dup = Vec::new();
        dup.extend_from_slice(&h1);
        dup.extend_from_slice(&h1);
        assert_eq!(verify_api_key(b"key-beta", &dup, 2), Some(0));
    }

    #[test]
    fn jwt_eddsa_valid_and_security_rejections() {
        let seed = [0x42u8; 32];
        let pk = ed25519::pubkey_from_seed(&seed);
        let tok = make_jwt_eddsa(
            r#"{"alg":"EdDSA","typ":"JWT","meta":{"nested":[1,2,{"ok":true}]}}"#,
            r#"{"iss":"https://auth.example","aud":["api","web"],"exp":2000,"nbf":1000,"sub":"alice\r\n\u00e9!"}"#,
            &seed,
        );
        let mut res = LhtEdgeJwtRes::ZERO;
        let rc = verify_jwt(
            &JwtVerifyParams {
                token: tok.as_bytes(),
                key: &pk,
                iss: Some("https://auth.example"),
                aud: Some("api"),
                now_unix: 1500,
                leeway_sec: 10,
                alg_mode: LHT_JWT_ALG_EDDSA,
            },
            &mut res,
        );
        assert_eq!(rc, crate::LHT_RS_OK);
        assert_eq!(res.exp_unix, 2000);
        let sub = core::str::from_utf8(&res.sub[..8]).unwrap();
        assert_eq!(sub, "alice!\0\0");

        // Control escape \u0007 in claims is strictly rejected.
        let ctrl_tok = make_jwt_eddsa(
            r#"{"alg":"EdDSA"}"#,
            r#"{"exp":2000,"sub":"alice\u0007"}"#,
            &seed,
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: ctrl_tok.as_bytes(),
                    key: &pk,
                    iss: None,
                    aud: None,
                    now_unix: 1500,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_EDDSA,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // Exact boundary: now == exp + leeway MUST fail (strict <).
        let rc_boundary = verify_jwt(
            &JwtVerifyParams {
                token: tok.as_bytes(),
                key: &pk,
                iss: Some("https://auth.example"),
                aud: Some("api"),
                now_unix: 2010,
                leeway_sec: 10,
                alg_mode: LHT_JWT_ALG_EDDSA,
            },
            &mut res,
        );
        assert_eq!(rc_boundary, crate::LHT_RS_ERR_VERIFY);

        // One second before boundary passes.
        let rc_ok = verify_jwt(
            &JwtVerifyParams {
                token: tok.as_bytes(),
                key: &pk,
                iss: Some("https://auth.example"),
                aud: Some("api"),
                now_unix: 2009,
                leeway_sec: 10,
                alg_mode: LHT_JWT_ALG_EDDSA,
            },
            &mut res,
        );
        assert_eq!(rc_ok, crate::LHT_RS_OK);

        // Wrong audience fails.
        let rc_aud = verify_jwt(
            &JwtVerifyParams {
                token: tok.as_bytes(),
                key: &pk,
                iss: None,
                aud: Some("admin"),
                now_unix: 1500,
                leeway_sec: 0,
                alg_mode: LHT_JWT_ALG_EDDSA,
            },
            &mut res,
        );
        assert_eq!(rc_aud, crate::LHT_RS_ERR_VERIFY);

        // Wrong nbf fails.
        let rc_nbf = verify_jwt(
            &JwtVerifyParams {
                token: tok.as_bytes(),
                key: &pk,
                iss: None,
                aud: None,
                now_unix: 989,
                leeway_sec: 10,
                alg_mode: LHT_JWT_ALG_EDDSA,
            },
            &mut res,
        );
        assert_eq!(rc_nbf, crate::LHT_RS_ERR_VERIFY);

        // nbf boundary passes (now + leeway == nbf).
        let rc_nbf_ok = verify_jwt(
            &JwtVerifyParams {
                token: tok.as_bytes(),
                key: &pk,
                iss: None,
                aud: Some("api"),
                now_unix: 990,
                leeway_sec: 10,
                alg_mode: LHT_JWT_ALG_EDDSA,
            },
            &mut res,
        );
        assert_eq!(rc_nbf_ok, crate::LHT_RS_OK);
    }

    #[test]
    fn jwt_hs256_strict_checks() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let mut res = LhtEdgeJwtRes::ZERO;

        // Valid HS256 token with string aud.
        let tok = make_jwt_hs256(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"iss":"issuer1","aud":"svc-a","exp":5000,"sub":"bob"}"#,
            secret,
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: tok.as_bytes(),
                    key: secret,
                    iss: Some("issuer1"),
                    aud: Some("svc-a"),
                    now_unix: 4999,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_OK
        );

        // Short secret (< 32B) rejected.
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: tok.as_bytes(),
                    key: b"too-short",
                    iss: None,
                    aud: None,
                    now_unix: 4999,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_ARG
        );

        // alg=none rejected unconditionally.
        let none_tok = format!(
            "{}.{}.",
            b64::encode_base64url_unpadded(br#"{"alg":"none"}"#),
            b64::encode_base64url_unpadded(br#"{"exp":9999}"#)
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: none_tok.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // alg mismatch (EdDSA token verified in HS256 mode) rejected.
        let seed = [0x11u8; 32];
        let ed_tok = make_jwt_eddsa(r#"{"alg":"EdDSA"}"#, r#"{"exp":9999}"#, &seed);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: ed_tok.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // crit header rejected.
        let crit_tok = make_jwt_hs256(
            r#"{"alg":"HS256","crit":["exp"]}"#,
            r#"{"exp":9999}"#,
            secret,
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: crit_tok.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // Duplicate keys in header and claims rejected.
        let dup_hdr = make_jwt_hs256(r#"{"alg":"none","alg":"HS256"}"#, r#"{"exp":9999}"#, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: dup_hdr.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        let dup_exp = make_jwt_hs256(r#"{"alg":"HS256"}"#, r#"{"exp":1,"exp":9999}"#, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: dup_exp.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // Missing, negative, zero, leading zero, huge exponent, overflow, non-number exp rejected.
        for bad_payload in [
            r#"{"sub":"x"}"#,
            r#"{"exp":-5}"#,
            r#"{"exp":0}"#,
            r#"{"exp":0.0}"#,
            r#"{"exp":01234}"#,
            r#"{"exp":1e309}"#,
            r#"{"exp":1e-309}"#,
            r#"{"exp":9223372036854775808}"#,
            r#"{"exp":9223372036854775808.5}"#,
            r#"{"exp":9223372036854775807}"#,
            r#"{"exp":"9999"}"#,
            r#"{"exp":1.}"#,
            r#"{"exp":1e}"#,
        ] {
            let t = make_jwt_hs256(r#"{"alg":"HS256"}"#, bad_payload, secret);
            assert_eq!(
                verify_jwt(
                    &JwtVerifyParams {
                        token: t.as_bytes(),
                        key: secret,
                        iss: None,
                        aud: None,
                        now_unix: 100,
                        leeway_sec: 1,
                        alg_mode: LHT_JWT_ALG_HS256,
                    },
                    &mut res,
                ),
                crate::LHT_RS_ERR_VERIFY,
                "expected failure for payload {}",
                bad_payload
            );
        }

        // JSON nesting > depth 4 rejected.
        let deep = make_jwt_hs256(
            r#"{"alg":"HS256"}"#,
            r#"{"exp":9999,"x":{"a":{"b":{"c":{"d":1}}}}}"#,
            secret,
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: deep.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // aud array > 32 elements rejected.
        let big_aud_items: Vec<String> = (0..33).map(|i| format!("\"a{}\"", i)).collect();
        let big_aud = format!(r#"{{"exp":9999,"aud":[{}]}}"#, big_aud_items.join(","));
        let big_aud_tok = make_jwt_hs256(r#"{"alg":"HS256"}"#, &big_aud, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: big_aud_tok.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: Some("a0"),
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // Base64url padding '=' rejected.
        let padded = format!("{}=", tok.trim_end_matches('='));
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: padded.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // Invalid UTF-8 in payload rejected.
        let bad_utf8_tok = {
            let h = b64::encode_base64url_unpadded(br#"{"alg":"HS256"}"#);
            let p = b64::encode_base64url_unpadded(b"{\"exp\":9999,\"x\":\"\xff\"}");
            let si = format!("{}.{}", h, p);
            let sig = sha256::hmac_sha256(secret, si.as_bytes());
            format!("{}.{}", si, b64::encode_base64url_unpadded(&sig))
        };
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: bad_utf8_tok.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );
    }

    #[test]
    fn jwt_strict_aud_rfc7519() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let mut res = LhtEdgeJwtRes::ZERO;
        let reason_str = |r: &LhtEdgeJwtRes| -> String {
            let end = r
                .reason
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(r.reason.len());
            core::str::from_utf8(&r.reason[..end]).unwrap().to_string()
        };

        // (a) Absent aud + no configured aud= -> pass.
        let no_aud = make_jwt_hs256(r#"{"alg":"HS256"}"#, r#"{"exp":5000}"#, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: no_aud.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_OK
        );

        // (b) Token carries aud (string, array, or empty array) + no configured aud= -> reject.
        for pay in [
            r#"{"exp":5000,"aud":"other-svc"}"#,
            r#"{"exp":5000,"aud":["svc-a","svc-b"]}"#,
            r#"{"exp":5000,"aud":[]}"#,
        ] {
            let tok = make_jwt_hs256(r#"{"alg":"HS256"}"#, pay, secret);
            assert_eq!(
                verify_jwt(
                    &JwtVerifyParams {
                        token: tok.as_bytes(),
                        key: secret,
                        iss: None,
                        aud: None,
                        now_unix: 100,
                        leeway_sec: 0,
                        alg_mode: LHT_JWT_ALG_HS256,
                    },
                    &mut res,
                ),
                crate::LHT_RS_ERR_VERIFY,
                "expected reject for {}",
                pay
            );
            assert_eq!(reason_str(&res), "jwt_aud_unconfigured");
        }

        // (c) Invalid aud type (123 or [123]) + no configured aud= -> reject.
        let num_aud = make_jwt_hs256(r#"{"alg":"HS256"}"#, r#"{"exp":5000,"aud":123}"#, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: num_aud.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );
        assert_eq!(reason_str(&res), "jwt_aud_invalid");

        let arr_num_aud =
            make_jwt_hs256(r#"{"alg":"HS256"}"#, r#"{"exp":5000,"aud":[123]}"#, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: arr_num_aud.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // (d) Matching / mismatched / absent aud when configured aud= is set.
        let with_aud = make_jwt_hs256(r#"{"alg":"HS256"}"#, r#"{"exp":5000,"aud":"api"}"#, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: with_aud.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: Some("api"),
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_OK
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: with_aud.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: Some("admin"),
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );
        assert_eq!(reason_str(&res), "jwt_aud_mismatch");
    }

    #[test]
    fn jwt_utf16_surrogate_pairs_rfc8259() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let mut res = LhtEdgeJwtRes::ZERO;

        // Valid paired surrogate U+1D11E (musical symbol G clef) in unrelated claim accepted.
        let ok_pair = make_jwt_hs256(
            r#"{"alg":"HS256"}"#,
            r#"{"exp":5000,"note":"clef \uD834\uDD1E ok"}"#,
            secret,
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: ok_pair.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_OK
        );

        // Unpaired high surrogates and lone low surrogate rejected with json_surrogate.
        for bad_pay in [
            r#"{"exp":5000,"note":"\uD834"}"#,
            r#"{"exp":5000,"note":"\uD834x"}"#,
            r#"{"exp":5000,"note":"\uD834\u0041"}"#,
            r#"{"exp":5000,"note":"\uD834\uD834"}"#,
            r#"{"exp":5000,"note":"\uD834\uDD"}"#,
            r#"{"exp":5000,"note":"\uDD1E"}"#,
        ] {
            let tok = make_jwt_hs256(r#"{"alg":"HS256"}"#, bad_pay, secret);
            assert_eq!(
                verify_jwt(
                    &JwtVerifyParams {
                        token: tok.as_bytes(),
                        key: secret,
                        iss: None,
                        aud: None,
                        now_unix: 100,
                        leeway_sec: 0,
                        alg_mode: LHT_JWT_ALG_HS256,
                    },
                    &mut res,
                ),
                crate::LHT_RS_ERR_VERIFY,
                "expected surrogate rejection for {}",
                bad_pay
            );
            let end = res
                .reason
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(res.reason.len());
            assert_eq!(
                core::str::from_utf8(&res.reason[..end]).unwrap(),
                "json_surrogate"
            );
        }
    }

    #[test]
    fn jwt_numeric_date_fractional_and_scientific() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let mut res = LhtEdgeJwtRes::ZERO;

        // Fractional exp=1735689600.5: at now == secs still valid, at now == secs + 1 expired.
        let frac_exp = make_jwt_hs256(r#"{"alg":"HS256"}"#, r#"{"exp":1735689600.5}"#, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: frac_exp.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 1735689600,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_OK
        );
        assert_eq!(res.exp_unix, 1735689600);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: frac_exp.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 1735689601,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // Zero-fraction exp=1735689600.000 behaves as exact integer: now == secs is expired.
        let zero_frac_exp =
            make_jwt_hs256(r#"{"alg":"HS256"}"#, r#"{"exp":1735689600.000}"#, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: zero_frac_exp.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 1735689599,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_OK
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: zero_frac_exp.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 1735689600,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );

        // Fractional nbf=1735689600.5: at now == secs not yet valid, at now == secs + 1 valid.
        let frac_nbf = make_jwt_hs256(
            r#"{"alg":"HS256"}"#,
            r#"{"exp":1735690000,"nbf":1735689600.5}"#,
            secret,
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: frac_nbf.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 1735689600,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: frac_nbf.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 1735689601,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_OK
        );

        // Zero-fraction nbf=1735689600.000: at now == secs valid.
        let zero_frac_nbf = make_jwt_hs256(
            r#"{"alg":"HS256"}"#,
            r#"{"exp":1735690000,"nbf":1735689600.000}"#,
            secret,
        );
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: zero_frac_nbf.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 1735689600,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_OK
        );

        // Scientific notation 1.7356896e9 and 17356896e2 both equal 1735689600.
        for sci in [r#"{"exp":1.7356896e9}"#, r#"{"exp":17356896e2}"#] {
            let tok = make_jwt_hs256(r#"{"alg":"HS256"}"#, sci, secret);
            assert_eq!(
                verify_jwt(
                    &JwtVerifyParams {
                        token: tok.as_bytes(),
                        key: secret,
                        iss: None,
                        aud: None,
                        now_unix: 1735689599,
                        leeway_sec: 0,
                        alg_mode: LHT_JWT_ALG_HS256,
                    },
                    &mut res,
                ),
                crate::LHT_RS_OK,
                "expected ok for {}",
                sci
            );
            assert_eq!(res.exp_unix, 1735689600);
            assert_eq!(
                verify_jwt(
                    &JwtVerifyParams {
                        token: tok.as_bytes(),
                        key: secret,
                        iss: None,
                        aud: None,
                        now_unix: 1735689600,
                        leeway_sec: 0,
                        alg_mode: LHT_JWT_ALG_HS256,
                    },
                    &mut res,
                ),
                crate::LHT_RS_ERR_VERIFY,
                "expected expired for {}",
                sci
            );
        }

        // Negative nbf rejected.
        let neg_nbf = make_jwt_hs256(r#"{"alg":"HS256"}"#, r#"{"exp":5000,"nbf":-1}"#, secret);
        assert_eq!(
            verify_jwt(
                &JwtVerifyParams {
                    token: neg_nbf.as_bytes(),
                    key: secret,
                    iss: None,
                    aud: None,
                    now_unix: 100,
                    leeway_sec: 0,
                    alg_mode: LHT_JWT_ALG_HS256,
                },
                &mut res,
            ),
            crate::LHT_RS_ERR_VERIFY
        );
    }
}
