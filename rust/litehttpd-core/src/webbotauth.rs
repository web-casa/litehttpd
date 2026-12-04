//! Pure-std RFC 9421 Web Bot Auth verifier/signer, trusted crawler CIDR bundle
//! compiler (`verified-bots.conf`), right-to-left multi-hop `X-Forwarded-For`
//! client IP extractor, and deterministic `BOT_SCORE` (`0..=100`) calculator.
//!
//! Zero external crates, MSRV Rust 1.75.0 (`edition = "2021"`).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::aipolicy::{
    LHT_AI_CAT_AI_INPUT, LHT_AI_CAT_AI_TRAIN, LHT_AI_CAT_NONE, LHT_AI_CAT_SEARCH,
};
use crate::b64::{decode_base64url, decode_strict, encode_standard};
use crate::ed25519;
use crate::sha256::Sha256;

pub const LHT_VB_CAT_NONE: u8 = LHT_AI_CAT_NONE;
pub const LHT_VB_CAT_SEARCH: u8 = LHT_AI_CAT_SEARCH;
pub const LHT_VB_CAT_AI_TRAIN: u8 = LHT_AI_CAT_AI_TRAIN;
pub const LHT_VB_CAT_AI_INPUT: u8 = LHT_AI_CAT_AI_INPUT;
pub const LHT_VB_CAT_OTHER: u8 = 4;

pub const LHT_VB_SIG_STRICT: u8 = 0;
pub const LHT_VB_SIG_COMPAT: u8 = 1;

pub const LHT_VB_RES_NO_SIG: i32 = 0;
pub const LHT_VB_RES_VERIFIED_RFC9421: i32 = 1;
pub const LHT_VB_RES_VERIFIED_CIDR: i32 = 2;
pub const LHT_VB_RES_SIG_REPLAYED: i32 = 3;
pub const LHT_VB_RES_SIG_INVALID: i32 = 4;
pub const LHT_VB_RES_INTERNAL_ERR: i32 = 5;

pub const LHT_VB_ASSURANCE_NONE: u8 = 0;
pub const LHT_VB_ASSURANCE_REQUEST: u8 = 1;
pub const LHT_VB_ASSURANCE_AUTHORITY: u8 = 2;
pub const LHT_VB_ASSURANCE_CIDR: u8 = 3;

pub const LHT_VB_MAX_BUNDLE_BYTES: usize = 512 * 1024;
pub const LHT_VB_MAX_BOTS: usize = 128;
pub const LHT_VB_MAX_KEYS: usize = 256;
pub const LHT_VB_MAX_CIDRS_V4: usize = 8192;
pub const LHT_VB_MAX_CIDRS_V6: usize = 4096;
pub const LHT_VB_MAX_SIG_HEADER_BYTES: usize = 8192;
pub const LHT_VB_MAX_DICT_MEMBERS: usize = 32;
pub const LHT_VB_MAX_CANDIDATES: usize = 4;
pub const LHT_VB_MAX_XFF_BYTES: usize = 2048;

pub const LHT_VB_BOT_ID_CAP: usize = 64;
pub const LHT_VB_REASONS_CAP: usize = 192;
pub const LHT_VB_REPLAY_KEY_CAP: usize = 56;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LhtVbHeader {
    pub name_ptr: *const u8,
    pub name_len: usize,
    pub val_ptr: *const u8,
    pub val_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LhtVbReqIn {
    pub method_ptr: *const u8,
    pub method_len: usize,
    pub scheme_ptr: *const u8,
    pub scheme_len: usize,
    pub org_uri_ptr: *const u8,
    pub org_uri_len: usize,
    pub client_ip_ptr: *const u8,
    pub client_ip_len: usize,
    pub headers_ptr: *const LhtVbHeader,
    pub headers_count: usize,
    pub now_unix: i64,
    pub clock_skew_sec: i64,
    pub max_window_sec: i64,
    pub sig_policy: u8,
    pub nonce_replay_on: u8,
    pub pow_or_altcha_cleared: u8,
    pub ip_currently_blocked: u8,
    pub shm_http_fails: u32,
    pub shm_challenge_fails: u32,
    pub _pad: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LhtVbEvalOut {
    pub result_code: i32,
    pub verified: u8,
    pub spoofed: u8,
    pub category: u8,
    pub assurance: u8,
    pub bot_score: u8,
    pub replayed_bot_score: u8,
    pub replay_check_needed: u8,
    pub _pad0: [u8; 5],
    pub replay_expires: i64,
    pub bot_id: [u8; LHT_VB_BOT_ID_CAP],
    pub replay_key: [u8; LHT_VB_REPLAY_KEY_CAP],
    pub reasons: [u8; LHT_VB_REASONS_CAP],
    pub replayed_reasons: [u8; LHT_VB_REASONS_CAP],
}

impl LhtVbEvalOut {
    pub const ZERO: Self = Self {
        result_code: LHT_VB_RES_NO_SIG,
        verified: 0,
        spoofed: 0,
        category: LHT_VB_CAT_NONE,
        assurance: LHT_VB_ASSURANCE_NONE,
        bot_score: 0,
        replayed_bot_score: 0,
        replay_check_needed: 0,
        _pad0: [0u8; 5],
        replay_expires: 0,
        bot_id: [0u8; LHT_VB_BOT_ID_CAP],
        replay_key: [0u8; LHT_VB_REPLAY_KEY_CAP],
        reasons: [0u8; LHT_VB_REASONS_CAP],
        replayed_reasons: [0u8; LHT_VB_REASONS_CAP],
    };
}

fn copy_cstr_trunc(dst: &mut [u8], src: &str) {
    dst.fill(0);
    let n = src.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&src.as_bytes()[..n]);
}

/* ── IP & CIDR Primitives (MSRV 1.75 pure std) ─────────────────────── */

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalIp {
    V4(u32),
    V6(u128),
}

fn ipv6_octets_to_mapped_v4(oct: &[u8; 16]) -> Option<u32> {
    if oct[..10] == [0u8; 10] && oct[10] == 0xff && oct[11] == 0xff {
        Some(u32::from_be_bytes([oct[12], oct[13], oct[14], oct[15]]))
    } else {
        None
    }
}

pub fn parse_canonical_ip(raw: &str) -> Option<CanonicalIp> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    if s.contains(':') {
        let v6 = Ipv6Addr::from_str(s).ok()?;
        let oct = v6.octets();
        if let Some(v4) = ipv6_octets_to_mapped_v4(&oct) {
            Some(CanonicalIp::V4(v4))
        } else {
            Some(CanonicalIp::V6(u128::from_be_bytes(oct)))
        }
    } else {
        let v4 = Ipv4Addr::from_str(s).ok()?;
        Some(CanonicalIp::V4(u32::from_be_bytes(v4.octets())))
    }
}

#[derive(Clone, Copy, Debug)]
enum CidrRange {
    V4(u32, u32),
    V6(u128, u128),
}

fn parse_cidr_strict(
    raw: &str,
    allow_zero_prefix: bool,
    require_slash: bool,
) -> Result<CidrRange, String> {
    let s = raw.trim();
    let (ip_part, pfx_opt) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => {
            if require_slash {
                return Err(format!("missing '/prefix' in CIDR '{s}'"));
            }
            (s, None)
        }
    };
    if ip_part.contains(':') {
        let v6 = Ipv6Addr::from_str(ip_part).map_err(|_| format!("invalid IPv6 '{ip_part}'"))?;
        let oct = v6.octets();
        if ipv6_octets_to_mapped_v4(&oct).is_some() {
            return Err(format!(
                "use IPv4 CIDR syntax instead of IPv4-mapped IPv6 '{s}'"
            ));
        }
        let pfx: u32 = match pfx_opt {
            Some(ps) => {
                if ps.is_empty() || !ps.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("invalid IPv6 prefix length in '{s}'"));
                }
                ps.parse::<u32>()
                    .map_err(|_| format!("invalid IPv6 prefix length in '{s}'"))?
            }
            None => 128,
        };
        let min_pfx = if allow_zero_prefix { 0 } else { 1 };
        if pfx < min_pfx || pfx > 128 {
            return Err(format!("IPv6 prefix /{pfx} out of allowed range in '{s}'"));
        }
        let addr = u128::from_be_bytes(oct);
        let mask: u128 = if pfx == 0 { 0 } else { (!0u128) << (128 - pfx) };
        if (addr & !mask) != 0 {
            return Err(format!("non-zero host bits in IPv6 CIDR '{s}'"));
        }
        let end = addr | !mask;
        Ok(CidrRange::V6(addr, end))
    } else {
        let v4 = Ipv4Addr::from_str(ip_part).map_err(|_| format!("invalid IPv4 '{ip_part}'"))?;
        let pfx: u32 = match pfx_opt {
            Some(ps) => {
                if ps.is_empty() || !ps.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("invalid IPv4 prefix length in '{s}'"));
                }
                ps.parse::<u32>()
                    .map_err(|_| format!("invalid IPv4 prefix length in '{s}'"))?
            }
            None => 32,
        };
        let min_pfx = if allow_zero_prefix { 0 } else { 1 };
        if pfx < min_pfx || pfx > 32 {
            return Err(format!("IPv4 prefix /{pfx} out of allowed range in '{s}'"));
        }
        let addr = u32::from_be_bytes(v4.octets());
        let mask: u32 = if pfx == 0 { 0 } else { (!0u32) << (32 - pfx) };
        if (addr & !mask) != 0 {
            return Err(format!("non-zero host bits in IPv4 CIDR '{s}'"));
        }
        let end = addr | !mask;
        Ok(CidrRange::V4(addr, end))
    }
}

fn merge_intervals_u32(mut v: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if v.len() <= 1 {
        return v;
    }
    v.sort_unstable_by_key(|&(s, _)| s);
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        if let Some(last) = out.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        out.push((s, e));
    }
    out
}

fn merge_intervals_u128(mut v: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if v.len() <= 1 {
        return v;
    }
    v.sort_unstable_by_key(|&(s, _)| s);
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        if let Some(last) = out.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        out.push((s, e));
    }
    out
}

fn intervals_contain_u32(ranges: &[(u32, u32)], ip: u32) -> bool {
    let idx = ranges.partition_point(|&(s, _)| s <= ip);
    idx > 0 && ip <= ranges[idx - 1].1
}

fn intervals_contain_u128(ranges: &[(u128, u128)], ip: u128) -> bool {
    let idx = ranges.partition_point(|&(s, _)| s <= ip);
    idx > 0 && ip <= ranges[idx - 1].1
}

#[derive(Default)]
pub struct TrustedProxyList {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl TrustedProxyList {
    pub fn parse_csv(spec: &str) -> Result<Self, String> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for tok in spec.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            // Allow bare IP or CIDR (including /0 only in admin trusted_proxies if explicitly needed,
            // though standard CIDRs have host bits 0). For convenience in admin env, mask host bits if needed?
            // No — strict CIDR/IP parsing avoids silent typos!
            match parse_cidr_strict(t, true, false)? {
                CidrRange::V4(s, e) => v4.push((s, e)),
                CidrRange::V6(s, e) => v6.push((s, e)),
            }
        }
        Ok(Self {
            v4: merge_intervals_u32(v4),
            v6: merge_intervals_u128(v6),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn contains(&self, ip: CanonicalIp) -> bool {
        match ip {
            CanonicalIp::V4(v) => intervals_contain_u32(&self.v4, v),
            CanonicalIp::V6(v) => intervals_contain_u128(&self.v6, v),
        }
    }
}

pub fn format_canonical_ip(ip: CanonicalIp) -> String {
    match ip {
        CanonicalIp::V4(v) => Ipv4Addr::from(v.to_be_bytes()).to_string(),
        CanonicalIp::V6(v) => Ipv6Addr::from(v.to_be_bytes()).to_string(),
    }
}

/// Walk `xff_values` right-to-left when `peer_ip` is in `trusted_proxies`.
/// Returns `(effective_ip_str, peer_was_trusted)`.
/// Fails closed (`Err`) if `peer_ip` is invalid, `xff_values` exceed 2048 bytes,
/// or any inspected `X-Forwarded-For` token is malformed/empty.
pub fn extract_trusted_client_ip(
    peer_ip_raw: &str,
    xff_values: &[&str],
    trusted_proxies: &TrustedProxyList,
) -> Result<(String, bool), String> {
    let peer = parse_canonical_ip(peer_ip_raw)
        .ok_or_else(|| format!("invalid peer IP '{peer_ip_raw}'"))?;
    if trusted_proxies.is_empty() || !trusted_proxies.contains(peer) {
        return Ok((format_canonical_ip(peer), false));
    }
    if xff_values.is_empty() {
        return Ok((format_canonical_ip(peer), true));
    }

    let mut total_len = 0usize;
    let mut hops: Vec<&str> = Vec::new();
    for hdr in xff_values {
        total_len = total_len.saturating_add(hdr.len() + 1);
        if total_len > LHT_VB_MAX_XFF_BYTES {
            return Err("X-Forwarded-For exceeds 2048-byte limit".to_string());
        }
        if hdr.trim().is_empty() {
            return Err("empty X-Forwarded-For header".to_string());
        }
        for part in hdr.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return Err("empty hop in X-Forwarded-For".to_string());
            }
            hops.push(trimmed);
        }
    }
    if hops.is_empty() {
        return Ok((format_canonical_ip(peer), true));
    }

    let mut leftmost_trusted = peer;
    for &hop_str in hops.iter().rev() {
        let hop_ip = parse_canonical_ip(hop_str)
            .ok_or_else(|| format!("malformed IP hop '{hop_str}' in X-Forwarded-For"))?;
        if trusted_proxies.contains(hop_ip) {
            leftmost_trusted = hop_ip;
            continue;
        }
        return Ok((format_canonical_ip(hop_ip), true));
    }
    Ok((format_canonical_ip(leftmost_trusted), true))
}

/* ── Trusted Verified-Bots Bundle (`verified-bots.conf`) ────────────── */

#[derive(Clone, Debug)]
pub struct BotEntry {
    pub id: String,
    pub category: u8,
    pub default_agent: Option<String>,
    pub ua_tokens_lower: Vec<String>,
    pub v4: Vec<(u32, u32)>,
    pub v6: Vec<(u128, u128)>,
    pub key_count: usize,
}

#[derive(Clone, Debug)]
pub struct BotPublicKey {
    pub keyid: String,
    pub bot_idx: usize,
    pub pubkey: [u8; 32],
    pub expires: i64,
    pub expected_agent: Option<String>,
}

#[derive(Clone, Debug)]
struct UaClaimRule {
    needle_lower: Vec<u8>,
    bot_idx: usize,
}

#[derive(Clone, Debug, Default)]
pub struct VerifiedBotBundle {
    pub bots: Vec<BotEntry>,
    pub keys: Vec<BotPublicKey>,
    ua_rules: Vec<UaClaimRule>,
}

fn is_valid_bot_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() < LHT_VB_BOT_ID_CAP
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn is_valid_keyid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

fn parse_category(s: &str) -> Option<u8> {
    if s.eq_ignore_ascii_case("search") {
        Some(LHT_VB_CAT_SEARCH)
    } else if s.eq_ignore_ascii_case("ai-train") {
        Some(LHT_VB_CAT_AI_TRAIN)
    } else if s.eq_ignore_ascii_case("ai-input") {
        Some(LHT_VB_CAT_AI_INPUT)
    } else if s.eq_ignore_ascii_case("other") {
        Some(LHT_VB_CAT_OTHER)
    } else {
        None
    }
}

fn tokenize_conf_line(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'#' {
            break;
        }
        let mut cur = String::new();
        while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\t' {
            if bytes[i] == b'"' {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i >= bytes.len() {
                            return Err("unterminated escape in quoted token".to_string());
                        }
                    }
                    cur.push(bytes[i] as char);
                    i += 1;
                }
                if i >= bytes.len() || bytes[i] != b'"' {
                    return Err("unterminated double quote".to_string());
                }
                i += 1;
            } else {
                cur.push(bytes[i] as char);
                i += 1;
            }
        }
        tokens.push(cur);
    }
    Ok(tokens)
}

fn decode_pubkey_32(raw: &str) -> Result<[u8; 32], String> {
    let decoded = if raw.contains('-') || raw.contains('_') || (raw.len() & 3) != 0 {
        decode_base64url(raw.as_bytes()).map_err(|e| format!("invalid base64url pubkey: {e}"))?
    } else {
        decode_strict(raw.as_bytes())
            .or_else(|_| decode_base64url(raw.as_bytes()))
            .map_err(|e| format!("invalid base64 pubkey: {e}"))?
    };
    if decoded.len() != 32 {
        return Err(format!(
            "Ed25519 pubkey must be 32 bytes, got {}",
            decoded.len()
        ));
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&decoded);
    if !ed25519::pubkey_is_valid_strict(&pk) {
        return Err("Ed25519 pubkey is non-canonical or small-order torsion point".to_string());
    }
    Ok(pk)
}

impl VerifiedBotBundle {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn has_verification_material(&self) -> bool {
        !self.keys.is_empty()
            || self
                .bots
                .iter()
                .any(|b| !b.v4.is_empty() || !b.v6.is_empty())
    }

    pub fn has_active_material(&self, now_unix: i64, clock_skew_sec: i64) -> bool {
        let skew = clock_skew_sec.clamp(0, 300);
        self.bots
            .iter()
            .any(|b| !b.v4.is_empty() || !b.v6.is_empty())
            || self
                .keys
                .iter()
                .any(|k| k.expires == 0 || now_unix <= k.expires.saturating_add(skew))
    }

    pub fn parse(text: &[u8]) -> Result<Self, String> {
        if text.len() > LHT_VB_MAX_BUNDLE_BYTES {
            return Err(format!(
                "bundle size {} exceeds limit {}",
                text.len(),
                LHT_VB_MAX_BUNDLE_BYTES
            ));
        }
        if text.contains(&0u8) {
            return Err("bundle contains NUL byte".to_string());
        }
        let s = core::str::from_utf8(text).map_err(|_| "bundle is not valid UTF-8".to_string())?;
        if !s.is_ascii() {
            return Err("bundle must be pure ASCII".to_string());
        }

        let mut bots: Vec<BotEntry> = Vec::new();
        let mut keys: Vec<BotPublicKey> = Vec::new();
        let mut total_v4 = 0usize;
        let mut total_v6 = 0usize;

        for (idx, raw_line) in s.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let toks = tokenize_conf_line(line).map_err(|e| format!("line {line_no}: {e}"))?;
            if toks.is_empty() {
                continue;
            }
            match toks[0].as_str() {
                "bot" => {
                    if bots.len() >= LHT_VB_MAX_BOTS {
                        return Err(format!(
                            "line {line_no}: exceeds max bots ({LHT_VB_MAX_BOTS})"
                        ));
                    }
                    if toks.len() < 4 {
                        return Err(format!(
                            "line {line_no}: usage: bot <id> category=<cat> ua=<tok1>[,<tok2>...] [agent=<str>]"
                        ));
                    }
                    let id = &toks[1];
                    if !is_valid_bot_id(id) {
                        return Err(format!("line {line_no}: invalid bot id '{id}'"));
                    }
                    if bots.iter().any(|b| b.id.eq_ignore_ascii_case(id)) {
                        return Err(format!("line {line_no}: duplicate bot id '{id}'"));
                    }
                    let mut cat_opt: Option<u8> = None;
                    let mut ua_list: Vec<String> = Vec::new();
                    let mut agent_opt: Option<String> = None;
                    for kv in &toks[2..] {
                        let (k, v) = kv.split_once('=').ok_or_else(|| {
                            format!("line {line_no}: expected key=value in '{kv}'")
                        })?;
                        match k {
                            "category" => {
                                if cat_opt.is_some() {
                                    return Err(format!("line {line_no}: duplicate category="));
                                }
                                cat_opt = Some(parse_category(v).ok_or_else(|| {
                                    format!("line {line_no}: invalid category '{v}'")
                                })?);
                            }
                            "ua" => {
                                if !ua_list.is_empty() {
                                    return Err(format!("line {line_no}: duplicate ua="));
                                }
                                for sub in v.split(',') {
                                    if sub.is_empty()
                                        || sub.len() > 63
                                        || !sub.bytes().all(|b| (0x21..=0x7e).contains(&b))
                                    {
                                        return Err(format!(
                                            "line {line_no}: invalid ua token '{sub}'"
                                        ));
                                    }
                                    let low = sub.to_ascii_lowercase();
                                    if bots.iter().any(|b| b.ua_tokens_lower.contains(&low)) {
                                        return Err(format!(
                                            "line {line_no}: duplicate ua token '{low}' across bots"
                                        ));
                                    }
                                    if !ua_list.contains(&low) {
                                        ua_list.push(low);
                                    }
                                }
                            }
                            "agent" => {
                                if agent_opt.is_some() {
                                    return Err(format!("line {line_no}: duplicate agent="));
                                }
                                if v.is_empty()
                                    || v.len() > 255
                                    || !v.bytes().all(|b| (0x20..=0x7e).contains(&b))
                                {
                                    return Err(format!("line {line_no}: invalid agent value"));
                                }
                                agent_opt = Some(v.to_string());
                            }
                            other => {
                                return Err(format!(
                                    "line {line_no}: unknown bot attribute '{other}'"
                                ));
                            }
                        }
                    }
                    let category = cat_opt
                        .ok_or_else(|| format!("line {line_no}: missing required category="))?;
                    if ua_list.is_empty() {
                        return Err(format!("line {line_no}: missing required ua="));
                    }
                    bots.push(BotEntry {
                        id: id.clone(),
                        category,
                        default_agent: agent_opt,
                        ua_tokens_lower: ua_list,
                        v4: Vec::new(),
                        v6: Vec::new(),
                        key_count: 0,
                    });
                }
                "key" => {
                    if keys.len() >= LHT_VB_MAX_KEYS {
                        return Err(format!(
                            "line {line_no}: exceeds max keys ({LHT_VB_MAX_KEYS})"
                        ));
                    }
                    if toks.len() < 5 {
                        return Err(format!(
                            "line {line_no}: usage: key <keyid> bot=<id> alg=ed25519 pub=<b64> [expires=<ts>] [agent=<str>]"
                        ));
                    }
                    let keyid = &toks[1];
                    if !is_valid_keyid(keyid) {
                        return Err(format!("line {line_no}: invalid keyid '{keyid}'"));
                    }
                    if keys.iter().any(|k| k.keyid == *keyid) {
                        return Err(format!("line {line_no}: duplicate keyid '{keyid}'"));
                    }
                    let mut bot_idx_opt: Option<usize> = None;
                    let mut alg_ok = false;
                    let mut pk_opt: Option<[u8; 32]> = None;
                    let mut expires = 0i64;
                    let mut seen_expires = false;
                    let mut agent_override: Option<String> = None;

                    for kv in &toks[2..] {
                        let (k, v) = kv.split_once('=').ok_or_else(|| {
                            format!("line {line_no}: expected key=value in '{kv}'")
                        })?;
                        match k {
                            "bot" => {
                                if bot_idx_opt.is_some() {
                                    return Err(format!("line {line_no}: duplicate bot="));
                                }
                                let bi = bots
                                    .iter()
                                    .position(|b| b.id == v)
                                    .ok_or_else(|| format!("line {line_no}: unknown bot '{v}'"))?;
                                bot_idx_opt = Some(bi);
                            }
                            "alg" => {
                                if alg_ok {
                                    return Err(format!("line {line_no}: duplicate alg="));
                                }
                                if v != "ed25519" {
                                    return Err(format!(
                                        "line {line_no}: unsupported key alg '{v}' (expected ed25519)"
                                    ));
                                }
                                alg_ok = true;
                            }
                            "pub" => {
                                if pk_opt.is_some() {
                                    return Err(format!("line {line_no}: duplicate pub="));
                                }
                                let raw_pk = v.strip_prefix("ed25519:").unwrap_or(v);
                                pk_opt = Some(
                                    decode_pubkey_32(raw_pk)
                                        .map_err(|e| format!("line {line_no}: {e}"))?,
                                );
                            }
                            "expires" => {
                                if seen_expires {
                                    return Err(format!("line {line_no}: duplicate expires="));
                                }
                                seen_expires = true;
                                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                                    return Err(format!("line {line_no}: invalid expires '{v}'"));
                                }
                                expires = v.parse::<i64>().map_err(|_| {
                                    format!("line {line_no}: invalid expires '{v}'")
                                })?;
                            }
                            "agent" => {
                                if agent_override.is_some() {
                                    return Err(format!("line {line_no}: duplicate agent="));
                                }
                                if v.is_empty()
                                    || v.len() > 255
                                    || !v.bytes().all(|b| (0x20..=0x7e).contains(&b))
                                {
                                    return Err(format!("line {line_no}: invalid agent value"));
                                }
                                agent_override = Some(v.to_string());
                            }
                            other => {
                                return Err(format!(
                                    "line {line_no}: unknown key attribute '{other}'"
                                ));
                            }
                        }
                    }
                    let bot_idx =
                        bot_idx_opt.ok_or_else(|| format!("line {line_no}: missing bot="))?;
                    if !alg_ok {
                        return Err(format!("line {line_no}: missing alg=ed25519"));
                    }
                    let pubkey = pk_opt.ok_or_else(|| format!("line {line_no}: missing pub="))?;
                    let expected_agent =
                        agent_override.or_else(|| bots[bot_idx].default_agent.clone());
                    bots[bot_idx].key_count += 1;
                    keys.push(BotPublicKey {
                        keyid: keyid.clone(),
                        bot_idx,
                        pubkey,
                        expires,
                        expected_agent,
                    });
                }
                "cidr" => {
                    if toks.len() != 3 {
                        return Err(format!(
                            "line {line_no}: usage: cidr <ip/prefix> bot=<bot_id>"
                        ));
                    }
                    let range = parse_cidr_strict(&toks[1], false, true)
                        .map_err(|e| format!("line {line_no}: {e}"))?;
                    let (bk, bv) = toks[2]
                        .split_once('=')
                        .ok_or_else(|| format!("line {line_no}: expected bot=<id>"))?;
                    if bk != "bot" {
                        return Err(format!("line {line_no}: expected bot=<id>, got '{bk}'"));
                    }
                    let bot_idx = bots
                        .iter()
                        .position(|b| b.id == bv)
                        .ok_or_else(|| format!("line {line_no}: unknown bot '{bv}'"))?;
                    match range {
                        CidrRange::V4(s4, e4) => {
                            total_v4 += 1;
                            if total_v4 > LHT_VB_MAX_CIDRS_V4 {
                                return Err(format!(
                                    "line {line_no}: exceeds max IPv4 CIDRs ({LHT_VB_MAX_CIDRS_V4})"
                                ));
                            }
                            bots[bot_idx].v4.push((s4, e4));
                        }
                        CidrRange::V6(s6, e6) => {
                            total_v6 += 1;
                            if total_v6 > LHT_VB_MAX_CIDRS_V6 {
                                return Err(format!(
                                    "line {line_no}: exceeds max IPv6 CIDRs ({LHT_VB_MAX_CIDRS_V6})"
                                ));
                            }
                            bots[bot_idx].v6.push((s6, e6));
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "line {line_no}: unknown directive '{other}' (expected bot, key, or cidr)"
                    ));
                }
            }
        }

        // Merge intervals per bot and build deterministic specificity-sorted UA index.
        let mut ua_indexed: Vec<(usize, usize, UaClaimRule)> = Vec::new();
        for (bi, bot) in bots.iter_mut().enumerate() {
            let v4 = core::mem::take(&mut bot.v4);
            let v6 = core::mem::take(&mut bot.v6);
            bot.v4 = merge_intervals_u32(v4);
            bot.v6 = merge_intervals_u128(v6);
            for (ti, tok) in bot.ua_tokens_lower.iter().enumerate() {
                ua_indexed.push((
                    bi,
                    ti,
                    UaClaimRule {
                        needle_lower: tok.as_bytes().to_vec(),
                        bot_idx: bi,
                    },
                ));
            }
        }
        ua_indexed.sort_by(|a, b| {
            b.2.needle_lower
                .len()
                .cmp(&a.2.needle_lower.len())
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        let ua_rules = ua_indexed.into_iter().map(|x| x.2).collect();

        Ok(Self {
            bots,
            keys,
            ua_rules,
        })
    }

    fn match_ua_claim(&self, ua_lower: &[u8]) -> Option<usize> {
        for r in &self.ua_rules {
            if contains_subslice(ua_lower, &r.needle_lower) {
                return Some(r.bot_idx);
            }
        }
        None
    }

    fn bot_has_active_material(&self, bot_idx: usize, now_unix: i64, skew: i64) -> bool {
        let b = &self.bots[bot_idx];
        if !b.v4.is_empty() || !b.v6.is_empty() {
            return true;
        }
        self.keys.iter().any(|k| {
            k.bot_idx == bot_idx && (k.expires == 0 || now_unix <= k.expires.saturating_add(skew))
        })
    }

    fn bot_matches_ip(&self, bot_idx: usize, ip: CanonicalIp) -> bool {
        let b = &self.bots[bot_idx];
        match ip {
            CanonicalIp::V4(v) => intervals_contain_u32(&b.v4, v),
            CanonicalIp::V6(v) => intervals_contain_u128(&b.v6, v),
        }
    }
}

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

/* ── RFC 8941 Structured Fields Subset (RFC 9421 §2 & §4) ───────────── */

fn trim_ows(mut b: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = b.split_first() {
        if first == b' ' || first == b'\t' {
            b = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = b.split_last() {
        if last == b' ' || last == b'\t' {
            b = rest;
        } else {
            break;
        }
    }
    b
}

fn is_sf_key_start(b: u8) -> bool {
    b.is_ascii_lowercase() || b == b'*'
}

fn is_sf_key_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*')
}

struct SfCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SfCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn skip_ows(&mut self) {
        while self.pos < self.buf.len()
            && (self.buf[self.pos] == b' ' || self.buf[self.pos] == b'\t')
        {
            self.pos += 1;
        }
    }

    fn skip_sp(&mut self) {
        while self.pos < self.buf.len() && self.buf[self.pos] == b' ' {
            self.pos += 1;
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn parse_key(&mut self) -> Result<String, &'static str> {
        let start = self.pos;
        match self.peek() {
            Some(b) if is_sf_key_start(b) => self.pos += 1,
            _ => return Err("invalid sf-key start"),
        }
        while let Some(b) = self.peek() {
            if is_sf_key_char(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
        let len = self.pos - start;
        if len > 64 {
            return Err("sf-key too long");
        }
        Ok(String::from_utf8_lossy(&self.buf[start..self.pos]).into_owned())
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"' for sf-string");
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = self.peek().ok_or("unterminated escape in sf-string")?;
                if esc != b'"' && esc != b'\\' {
                    return Err("invalid escape in sf-string");
                }
                self.pos += 1;
                out.push(esc as char);
            } else if (0x20..=0x7e).contains(&b) {
                out.push(b as char);
            } else {
                return Err("invalid byte in sf-string");
            }
            if out.len() > 512 {
                return Err("sf-string too long");
            }
        }
        Err("unterminated sf-string")
    }

    fn parse_integer(&mut self) -> Result<i64, &'static str> {
        let neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let digits = &self.buf[start..self.pos];
        if digits.is_empty() || digits.len() > 15 {
            return Err("invalid sf-integer");
        }
        if self.peek() == Some(b'.') {
            return Err("sf-decimal not allowed where sf-integer required");
        }
        let s = core::str::from_utf8(digits).map_err(|_| "invalid digits")?;
        let val = s.parse::<i64>().map_err(|_| "sf-integer overflow")?;
        Ok(if neg { -val } else { val })
    }

    fn parse_byte_sequence(&mut self) -> Result<Vec<u8>, &'static str> {
        if self.peek() != Some(b':') {
            return Err("expected ':' for sf-binary");
        }
        self.pos += 1;
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b':' {
                let raw = &self.buf[start..self.pos];
                self.pos += 1;
                if raw.is_empty() {
                    return Ok(Vec::new());
                }
                return decode_strict(raw);
            }
            if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
                self.pos += 1;
            } else {
                return Err("invalid char in sf-binary");
            }
        }
        Err("unterminated sf-binary")
    }
}

fn serialize_sf_string(s: &str, out: &mut String) {
    out.push('"');
    for b in s.bytes() {
        if b == b'"' || b == b'\\' {
            out.push('\\');
        }
        out.push(b as char);
    }
    out.push('"');
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CoveredComp {
    name: String,
    key_param: Option<String>,
}

#[derive(Clone, Debug)]
enum SigParamVal {
    Str(String),
    Int(i64),
}

#[derive(Clone, Debug)]
struct SigInputMember {
    label: String,
    components: Vec<CoveredComp>,
    params: Vec<(String, SigParamVal)>,
    created: Option<i64>,
    expires: Option<i64>,
    keyid: Option<String>,
    alg: Option<String>,
    tag: Option<String>,
    nonce: Option<String>,
}

impl SigInputMember {
    fn serialize_signature_params(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push('(');
        for (idx, comp) in self.components.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            serialize_sf_string(&comp.name, &mut out);
            if let Some(ref k) = comp.key_param {
                out.push_str(";key=");
                serialize_sf_string(k, &mut out);
            }
        }
        out.push(')');
        for (pk, pv) in &self.params {
            out.push(';');
            out.push_str(pk);
            out.push('=');
            match pv {
                SigParamVal::Str(s) => serialize_sf_string(s, &mut out),
                SigParamVal::Int(n) => out.push_str(&n.to_string()),
            }
        }
        out
    }
}

fn is_valid_component_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    if let Some(rest) = s.strip_prefix('@') {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    } else {
        s.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    }
}

fn parse_signature_input_dict(input: &[u8]) -> Result<Vec<SigInputMember>, &'static str> {
    if input.len() > LHT_VB_MAX_SIG_HEADER_BYTES {
        return Err("Signature-Input too large");
    }
    let mut cur = SfCursor::new(input);
    cur.skip_ows();
    if cur.is_eof() {
        return Err("empty Signature-Input");
    }

    let mut members: Vec<SigInputMember> = Vec::new();
    loop {
        if members.len() >= LHT_VB_MAX_DICT_MEMBERS {
            return Err("too many Signature-Input dictionary members");
        }
        let label = cur.parse_key()?;
        if members.iter().any(|m| m.label == label) {
            return Err("duplicate Signature-Input dictionary key");
        }
        if cur.peek() != Some(b'=') {
            return Err("expected '=' after Signature-Input key");
        }
        cur.pos += 1;
        if cur.peek() != Some(b'(') {
            return Err("Signature-Input member must be an Inner List");
        }
        cur.pos += 1;
        cur.skip_sp();

        let mut comps: Vec<CoveredComp> = Vec::new();
        while cur.peek() != Some(b')') {
            if comps.len() >= 32 {
                return Err("too many covered components");
            }
            let cname = cur.parse_string()?;
            if !is_valid_component_name(&cname) {
                return Err("invalid covered component identifier");
            }
            let mut key_param: Option<String> = None;
            while cur.peek() == Some(b';') {
                cur.pos += 1;
                let pk = cur.parse_key()?;
                if pk != "key" {
                    return Err("unsupported component parameter");
                }
                if key_param.is_some() || cname.starts_with('@') {
                    return Err("invalid or duplicate ;key component parameter");
                }
                if cur.peek() != Some(b'=') {
                    return Err("component ;key parameter requires string value");
                }
                cur.pos += 1;
                let kv = cur.parse_string()?;
                if kv.is_empty()
                    || !kv.bytes().next().map(is_sf_key_start).unwrap_or(false)
                    || !kv.bytes().all(is_sf_key_char)
                {
                    return Err("component ;key value must be a valid dictionary key");
                }
                key_param = Some(kv);
            }
            let cand = CoveredComp {
                name: cname,
                key_param,
            };
            if comps.contains(&cand) {
                return Err("duplicate covered component in inner list");
            }
            comps.push(cand);

            if cur.peek() == Some(b')') {
                break;
            }
            if cur.peek() != Some(b' ') {
                return Err("expected SP or ')' in inner list");
            }
            cur.skip_sp();
        }
        if cur.peek() != Some(b')') {
            return Err("unclosed inner list");
        }
        cur.pos += 1;

        let mut params: Vec<(String, SigParamVal)> = Vec::new();
        let mut created = None;
        let mut expires = None;
        let mut keyid = None;
        let mut alg = None;
        let mut tag = None;
        let mut nonce = None;

        while cur.peek() == Some(b';') {
            cur.pos += 1;
            if params.len() >= 16 {
                return Err("too many signature parameters");
            }
            let pk = cur.parse_key()?;
            if params.iter().any(|(k, _)| k == &pk) {
                return Err("duplicate signature parameter");
            }
            if cur.peek() != Some(b'=') {
                return Err("boolean signature parameters are not supported");
            }
            cur.pos += 1;
            let pv = match cur.peek() {
                Some(b'"') => SigParamVal::Str(cur.parse_string()?),
                Some(b) if b.is_ascii_digit() || b == b'-' => {
                    SigParamVal::Int(cur.parse_integer()?)
                }
                _ => return Err("unsupported signature parameter value type"),
            };
            match (pk.as_str(), &pv) {
                ("created", SigParamVal::Int(v)) => created = Some(*v),
                ("created", _) => return Err("created must be integer"),
                ("expires", SigParamVal::Int(v)) => expires = Some(*v),
                ("expires", _) => return Err("expires must be integer"),
                ("keyid", SigParamVal::Str(s)) => keyid = Some(s.clone()),
                ("keyid", _) => return Err("keyid must be string"),
                ("alg", SigParamVal::Str(s)) => alg = Some(s.clone()),
                ("alg", _) => return Err("alg must be string"),
                ("tag", SigParamVal::Str(s)) => tag = Some(s.clone()),
                ("tag", _) => return Err("tag must be string"),
                ("nonce", SigParamVal::Str(s)) => nonce = Some(s.clone()),
                ("nonce", _) => return Err("nonce must be string"),
                _ => {}
            }
            params.push((pk, pv));
        }

        members.push(SigInputMember {
            label,
            components: comps,
            params,
            created,
            expires,
            keyid,
            alg,
            tag,
            nonce,
        });

        cur.skip_ows();
        if cur.is_eof() {
            break;
        }
        if cur.peek() != Some(b',') {
            return Err("expected ',' between dictionary members");
        }
        cur.pos += 1;
        cur.skip_ows();
        if cur.is_eof() {
            return Err("trailing ',' in Signature-Input");
        }
    }
    Ok(members)
}

fn parse_signature_dict(input: &[u8]) -> Result<Vec<(String, Vec<u8>)>, &'static str> {
    if input.len() > LHT_VB_MAX_SIG_HEADER_BYTES {
        return Err("Signature header too large");
    }
    let mut cur = SfCursor::new(input);
    cur.skip_ows();
    if cur.is_eof() {
        return Err("empty Signature header");
    }

    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        if out.len() >= LHT_VB_MAX_DICT_MEMBERS {
            return Err("too many Signature dictionary members");
        }
        let label = cur.parse_key()?;
        if out.iter().any(|(k, _)| k == &label) {
            return Err("duplicate Signature dictionary key");
        }
        if cur.peek() != Some(b'=') {
            return Err("expected '=' in Signature dictionary");
        }
        cur.pos += 1;
        let bytes = cur.parse_byte_sequence()?;
        if cur.peek() == Some(b';') {
            return Err("parameters on Signature byte sequence are not permitted");
        }
        out.push((label, bytes));

        cur.skip_ows();
        if cur.is_eof() {
            break;
        }
        if cur.peek() != Some(b',') {
            return Err("expected ',' in Signature dictionary");
        }
        cur.pos += 1;
        cur.skip_ows();
        if cur.is_eof() {
            return Err("trailing ',' in Signature dictionary");
        }
    }
    Ok(out)
}

/// Parse an RFC 8941 String-only header (`Signature-Agent: "https://chatgpt.com"`).
fn parse_sf_bare_string_header(input: &[u8]) -> Result<String, &'static str> {
    let mut cur = SfCursor::new(input);
    cur.skip_ows();
    let val = cur.parse_string()?;
    if cur.peek() == Some(b';') {
        return Err("unexpected parameters on bare Signature-Agent string");
    }
    cur.skip_ows();
    if !cur.is_eof() {
        return Err("trailing bytes after Signature-Agent string");
    }
    Ok(val)
}

/// Parse an RFC 8941 Dictionary of Strings (`Signature-Agent: sig1="https://chatgpt.com"`)
/// and return `(unquoted_value, canonical_serialized_member_item)`.
fn parse_sf_string_dict_member(
    input: &[u8],
    wanted_key: &str,
) -> Result<(String, String), &'static str> {
    let mut cur = SfCursor::new(input);
    cur.skip_ows();
    if cur.is_eof() {
        return Err("empty dictionary header");
    }
    let mut seen: Vec<String> = Vec::new();
    let mut found: Option<(String, String)> = None;
    loop {
        if seen.len() >= LHT_VB_MAX_DICT_MEMBERS {
            return Err("too many dictionary members");
        }
        let k = cur.parse_key()?;
        if seen.contains(&k) {
            return Err("duplicate key in dictionary header");
        }
        seen.push(k.clone());
        if cur.peek() != Some(b'=') {
            return Err("non-string member in Signature-Agent dictionary");
        }
        cur.pos += 1;
        let val = cur.parse_string()?;
        if cur.peek() == Some(b';') {
            return Err("unexpected parameters on Signature-Agent dictionary member");
        }
        if k == wanted_key {
            let mut ser = String::with_capacity(val.len() + 2);
            serialize_sf_string(&val, &mut ser);
            found = Some((val, ser));
        }
        cur.skip_ows();
        if cur.is_eof() {
            break;
        }
        if cur.peek() != Some(b',') {
            return Err("expected ',' in dictionary header");
        }
        cur.pos += 1;
        cur.skip_ows();
        if cur.is_eof() {
            return Err("trailing ',' in dictionary header");
        }
    }
    found.ok_or("requested ;key member not found in dictionary header")
}

/* ── Authority & Request Target Canonicalization (RFC 9421 §2.2) ────── */

fn normalize_authority(raw_host: &str, scheme: &str) -> Result<String, &'static str> {
    let h = raw_host.trim();
    if h.is_empty() || h.len() > 255 {
        return Err("empty or oversized Host");
    }
    if h.bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        return Err("invalid characters in Host");
    }

    let (host_part, port_opt) = if h.starts_with('[') {
        let close = h.find(']').ok_or("unclosed IPv6 literal in Host")?;
        let ipv6_inner = &h[1..close];
        Ipv6Addr::from_str(ipv6_inner).map_err(|_| "invalid IPv6 literal in Host")?;
        let rest = &h[close + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(ps) = rest.strip_prefix(':') {
            Some(ps)
        } else {
            return Err("invalid suffix after IPv6 literal in Host");
        };
        (&h[..=close], port)
    } else if let Some((hp, ps)) = h.rsplit_once(':') {
        if hp.contains(':') {
            return Err("unbracketed IPv6 in Host");
        }
        (hp, Some(ps))
    } else {
        (h, None)
    };

    if host_part.is_empty() {
        return Err("empty host component");
    }
    if !host_part.starts_with('[')
        && !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err("invalid hostname characters");
    }

    let mut out = host_part.to_ascii_lowercase();
    if let Some(ps) = port_opt {
        if ps.is_empty() || ps.len() > 5 || !ps.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid port in Host");
        }
        let port: u16 = ps.parse::<u16>().map_err(|_| "port out of range")?;
        if port == 0 {
            return Err("port 0 invalid");
        }
        let is_default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
        if !is_default {
            out.push(':');
            out.push_str(&port.to_string());
        }
    }
    Ok(out)
}

struct ParsedTarget<'a> {
    path: &'a str,
    has_qmark: bool,
    query: &'a str,
    abs_scheme: Option<String>,
    abs_authority: Option<String>,
}

fn parse_org_uri<'a>(org_uri: &'a str) -> Result<ParsedTarget<'a>, &'static str> {
    if org_uri.is_empty() || org_uri.len() > 8192 {
        return Err("empty or oversized request target");
    }
    if org_uri.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#') {
        return Err("control/fragment byte in request target");
    }

    if let Some(after_scheme) = org_uri
        .strip_prefix("http://")
        .or_else(|| org_uri.strip_prefix("https://"))
        .or_else(|| {
            // Case-insensitive scheme check for absolute-form
            if org_uri.len() > 8 && org_uri[..7].eq_ignore_ascii_case("http://") {
                Some(&org_uri[7..])
            } else if org_uri.len() > 9 && org_uri[..8].eq_ignore_ascii_case("https://") {
                Some(&org_uri[8..])
            } else {
                None
            }
        })
    {
        let colon = org_uri.find(':').unwrap();
        let scheme = org_uri[..colon].to_ascii_lowercase();
        let auth_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
        let raw_auth = &after_scheme[..auth_end];
        let norm_auth = normalize_authority(raw_auth, &scheme)?;
        let rest = &after_scheme[auth_end..];
        if rest.is_empty() {
            return Ok(ParsedTarget {
                path: "/",
                has_qmark: false,
                query: "",
                abs_scheme: Some(scheme),
                abs_authority: Some(norm_auth),
            });
        }
        if let Some(q) = rest.strip_prefix('?') {
            return Ok(ParsedTarget {
                path: "/",
                has_qmark: true,
                query: q,
                abs_scheme: Some(scheme),
                abs_authority: Some(norm_auth),
            });
        }
        if let Some((p, q)) = rest.split_once('?') {
            Ok(ParsedTarget {
                path: if p.is_empty() { "/" } else { p },
                has_qmark: true,
                query: q,
                abs_scheme: Some(scheme),
                abs_authority: Some(norm_auth),
            })
        } else {
            Ok(ParsedTarget {
                path: rest,
                has_qmark: false,
                query: "",
                abs_scheme: Some(scheme),
                abs_authority: Some(norm_auth),
            })
        }
    } else {
        if !org_uri.starts_with('/') {
            return Err("origin-form URI must start with '/'");
        }
        if let Some((p, q)) = org_uri.split_once('?') {
            Ok(ParsedTarget {
                path: if p.is_empty() { "/" } else { p },
                has_qmark: true,
                query: q,
                abs_scheme: None,
                abs_authority: None,
            })
        } else {
            Ok(ParsedTarget {
                path: org_uri,
                has_qmark: false,
                query: "",
                abs_scheme: None,
                abs_authority: None,
            })
        }
    }
}

/* ── Header View & Combined Canonicalization (RFC 9421 §2.1) ────────── */

pub struct WireHeader<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
}

fn combine_header_values(
    headers: &[WireHeader<'_>],
    lower_name: &str,
) -> Result<Option<Vec<u8>>, &'static str> {
    let mut combined: Vec<u8> = Vec::new();
    let mut found = false;
    for h in headers {
        if h.name.eq_ignore_ascii_case(lower_name.as_bytes()) {
            if h.value
                .iter()
                .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
            {
                return Err("control byte in header value");
            }
            let trimmed = trim_ows(h.value);
            if found {
                combined.extend_from_slice(b", ");
            }
            combined.extend_from_slice(trimmed);
            found = true;
            if combined.len() > LHT_VB_MAX_SIG_HEADER_BYTES {
                return Err("combined header value exceeds 8 KiB");
            }
        }
    }
    if found {
        Ok(Some(combined))
    } else {
        Ok(None)
    }
}

/* ── Deterministic BOT_SCORE Calculator ─────────────────────────────── */

const AUTOMATED_UA_NEEDLES: &[&[u8]] = &[
    b"curl/",
    b"wget/",
    b"python-requests",
    b"python-urllib",
    b"aiohttp/",
    b"httpx/",
    b"go-http-client",
    b"java/",
    b"okhttp/",
    b"scrapy",
    b"headlesschrome",
    b"playwright",
    b"puppeteer",
    b"phantomjs",
    b"selenium",
];

struct ScoreInputs<'a> {
    verified: bool,
    assurance: u8,
    nonce_replay_on: bool,
    spoofed: bool,
    sig_failed_or_replayed: bool,
    method: &'a str,
    ua_lower: &'a [u8],
    ai_cat_from_ua: u8,
    has_accept: bool,
    has_accept_lang: bool,
    pow_or_altcha_cleared: bool,
    ip_currently_blocked: bool,
    shm_http_fails: u32,
    shm_challenge_fails: u32,
}

fn compute_bot_score(inp: &ScoreInputs<'_>) -> (u8, String) {
    if inp.verified {
        if inp.assurance == LHT_VB_ASSURANCE_AUTHORITY && !inp.nonce_replay_on {
            return (10, "verified_bot,authority_only_sig".to_string());
        }
        return (0, "verified_bot".to_string());
    }

    let mut score: i32 = 0;
    let mut reasons: Vec<&'static str> = Vec::new();

    if inp.spoofed {
        score += 75;
        reasons.push("ua_spoofed_bot");
    }
    if inp.sig_failed_or_replayed {
        score += 40;
        reasons.push("invalid_bot_signature");
    }
    if inp.ua_lower.is_empty() {
        score += 25;
        reasons.push("missing_ua");
    } else {
        let is_auto = inp.spoofed
            || inp.ai_cat_from_ua != LHT_VB_CAT_NONE
            || AUTOMATED_UA_NEEDLES
                .iter()
                .any(|n| contains_subslice(inp.ua_lower, n));
        if is_auto {
            score += 45;
            reasons.push("automated_ua");
        } else {
            let claims_browser = contains_subslice(inp.ua_lower, b"mozilla/5.0")
                && (contains_subslice(inp.ua_lower, b"chrome/")
                    || contains_subslice(inp.ua_lower, b"firefox/")
                    || contains_subslice(inp.ua_lower, b"safari/"))
                && !contains_subslice(inp.ua_lower, b"bot")
                && !contains_subslice(inp.ua_lower, b"spider")
                && !contains_subslice(inp.ua_lower, b"crawler");
            if claims_browser && !inp.has_accept_lang {
                score += 10;
                reasons.push("browser_missing_lang");
            }
        }
    }

    if (inp.method == "GET" || inp.method == "HEAD") && !inp.has_accept {
        score += 15;
        reasons.push("missing_accept");
    }
    if inp.shm_http_fails >= 5 {
        score += 25;
        reasons.push("http_error_burst");
    }
    if inp.ip_currently_blocked || inp.shm_challenge_fails >= 2 {
        score += 35;
        reasons.push("challenge_failures");
    } else if inp.pow_or_altcha_cleared {
        score -= 35;
        reasons.push("challenge_cleared");
    }

    let clamped = score.clamp(0, 100) as u8;
    let rstr = if reasons.is_empty() {
        "none".to_string()
    } else {
        reasons.join(",")
    };
    (clamped, rstr)
}

/* ── Main Request Evaluation Engine ─────────────────────────────────── */

pub struct EvalParams<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub org_uri: &'a str,
    pub client_ip: &'a str,
    pub headers: &'a [WireHeader<'a>],
    pub now_unix: i64,
    pub clock_skew_sec: i64,
    pub max_window_sec: i64,
    pub sig_policy: u8,
    pub nonce_replay_on: bool,
    pub pow_or_altcha_cleared: bool,
    pub ip_currently_blocked: bool,
    pub shm_http_fails: u32,
    pub shm_challenge_fails: u32,
}

fn make_replay_key(bot_id: &str, keyid: &str, nonce: &str) -> String {
    let mut h = Sha256::new();
    h.update(bot_id.as_bytes());
    h.update(&[0u8]);
    h.update(keyid.as_bytes());
    h.update(&[0u8]);
    h.update(nonce.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(50);
    out.push_str("v:");
    for b in &digest[..24] {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn evaluate_request(bundle: &VerifiedBotBundle, p: &EvalParams<'_>) -> LhtVbEvalOut {
    let mut out = LhtVbEvalOut::ZERO;

    // Gather UA, Accept, Accept-Language, Host count
    let mut host_count = 0usize;
    let mut single_host_raw: Option<&[u8]> = None;
    let mut has_accept = false;
    let mut has_accept_lang = false;
    for h in p.headers {
        if h.name.eq_ignore_ascii_case(b"host") {
            host_count += 1;
            single_host_raw = Some(trim_ows(h.value));
        } else if h.name.eq_ignore_ascii_case(b"accept") && !trim_ows(h.value).is_empty() {
            has_accept = true;
        } else if h.name.eq_ignore_ascii_case(b"accept-language") && !trim_ows(h.value).is_empty() {
            has_accept_lang = true;
        }
    }

    let (ua_prefix_buf, ua_invalid_or_oversized) =
        match combine_header_values(p.headers, "user-agent") {
            Ok(Some(v)) => (v, false),
            Ok(None) => (Vec::new(), false),
            Err(_) => {
                // Preserve bounded 64 KiB span across User-Agent headers so oversized
                // or malformed UAs ("GPTBot/1.2 " + 9000*'A' or 9000*'A' + " GPTBot/1.2")
                // STILL trigger spoof detection while never qualifying for verification.
                const MAX_SPOOF_UA_SCAN: usize = 65536;
                let mut pfx: Vec<u8> = Vec::new();
                for h in p.headers {
                    if h.name.eq_ignore_ascii_case(b"user-agent") {
                        let t = trim_ows(h.value);
                        if !pfx.is_empty() && pfx.len() + 2 <= MAX_SPOOF_UA_SCAN {
                            pfx.extend_from_slice(b", ");
                        }
                        let rem = MAX_SPOOF_UA_SCAN.saturating_sub(pfx.len());
                        if rem == 0 {
                            break;
                        }
                        pfx.extend_from_slice(&t[..t.len().min(rem)]);
                    }
                }
                (pfx, true)
            }
        };
    let ua_bytes: &[u8] = &ua_prefix_buf;
    let mut ua_lower = vec![0u8; ua_bytes.len()];
    for i in 0..ua_bytes.len() {
        ua_lower[i] = ua_bytes[i].to_ascii_lowercase();
    }

    let ai_ua = crate::aipolicy::classify_ua(ua_bytes, &[]);

    let claimed_bot_idx = bundle.match_ua_claim(&ua_lower);
    let skew = p.clock_skew_sec.clamp(0, 300);
    let max_win = p.max_window_sec.clamp(1, 3600);

    // Step 1: Check RFC 9421 Signature-Input & Signature
    let sig_in_res = combine_header_values(p.headers, "signature-input");
    let sig_res = combine_header_values(p.headers, "signature");

    let rfc9421_outcome;
    let mut verified_bot_idx: Option<usize> = None;
    let mut verified_assurance = LHT_VB_ASSURANCE_NONE;
    let mut cross_bot_spoof = false;

    match (sig_in_res, sig_res) {
        (Ok(None), Ok(None)) => {
            rfc9421_outcome = LHT_VB_RES_NO_SIG;
        }
        (Err(_), _) | (_, Err(_)) | (Ok(Some(_)), Ok(None)) | (Ok(None), Ok(Some(_))) => {
            rfc9421_outcome = LHT_VB_RES_SIG_INVALID;
        }
        (Ok(Some(sig_in_bytes)), Ok(Some(sig_bytes))) => {
            match (
                parse_signature_input_dict(&sig_in_bytes),
                parse_signature_dict(&sig_bytes),
            ) {
                (Ok(in_members), Ok(sig_members)) => {
                    // Identify applicable web-bot-auth members (or registered bot key missing tag!)
                    let mut candidates: Vec<&SigInputMember> = Vec::new();
                    let mut tag_strip_detected = false;
                    for m in &in_members {
                        match m.tag.as_deref() {
                            Some("web-bot-auth") => candidates.push(m),
                            Some(_) => {
                                // Different RFC 9421 application tag — ignore unless using a bot key!
                                if let Some(ref kid) = m.keyid {
                                    if bundle.keys.iter().any(|k| &k.keyid == kid) {
                                        tag_strip_detected = true;
                                    }
                                }
                            }
                            None => {
                                if let Some(ref kid) = m.keyid {
                                    if bundle.keys.iter().any(|k| &k.keyid == kid) {
                                        tag_strip_detected = true;
                                    }
                                }
                            }
                        }
                    }

                    if tag_strip_detected
                        || ua_invalid_or_oversized
                        || candidates.len() > LHT_VB_MAX_CANDIDATES
                    {
                        rfc9421_outcome = LHT_VB_RES_SIG_INVALID;
                    } else if candidates.is_empty() {
                        rfc9421_outcome = LHT_VB_RES_NO_SIG;
                    } else if (p.method != "GET" && p.method != "HEAD")
                        || (p.scheme != "http" && p.scheme != "https")
                        || host_count != 1
                    {
                        rfc9421_outcome = LHT_VB_RES_SIG_INVALID;
                    } else {
                        let raw_host_str = single_host_raw
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .unwrap_or("");
                        match (
                            normalize_authority(raw_host_str, p.scheme),
                            parse_org_uri(p.org_uri),
                        ) {
                            (Ok(norm_auth), Ok(target)) => {
                                let abs_conflict = target
                                    .abs_scheme
                                    .as_deref()
                                    .map(|s| s != p.scheme)
                                    .unwrap_or(false)
                                    || target
                                        .abs_authority
                                        .as_deref()
                                        .map(|a| a != norm_auth)
                                        .unwrap_or(false);
                                if abs_conflict {
                                    rfc9421_outcome = LHT_VB_RES_SIG_INVALID;
                                } else {
                                    let mut matched = LHT_VB_RES_SIG_INVALID;
                                    for cand in candidates {
                                        if let Some(cm) = verify_single_candidate(
                                            bundle,
                                            cand,
                                            &sig_members,
                                            p,
                                            &norm_auth,
                                            &target,
                                            skew,
                                            max_win,
                                        ) {
                                            // Cross-bot UA consistency check:
                                            if let Some(c_idx) = claimed_bot_idx {
                                                if c_idx != cm.bot_idx {
                                                    cross_bot_spoof = true;
                                                    continue;
                                                }
                                            }
                                            verified_bot_idx = Some(cm.bot_idx);
                                            verified_assurance = cm.assurance;
                                            matched = LHT_VB_RES_VERIFIED_RFC9421;
                                            if let Some((rkey, rexp)) = cm.replay_info {
                                                out.replay_check_needed = 1;
                                                out.replay_expires = rexp;
                                                copy_cstr_trunc(&mut out.replay_key, &rkey);
                                            }
                                            break;
                                        }
                                    }
                                    rfc9421_outcome = matched;
                                }
                            }
                            _ => {
                                rfc9421_outcome = LHT_VB_RES_SIG_INVALID;
                            }
                        }
                    }
                }
                _ => {
                    rfc9421_outcome = LHT_VB_RES_SIG_INVALID;
                }
            }
        }
    }

    // Step 2: Six-state transition — ONLY LHT_VB_RES_NO_SIG with a valid bounded UA
    // may fall back to CIDR!
    let mut final_res = rfc9421_outcome;
    if final_res == LHT_VB_RES_NO_SIG
        && !ua_invalid_or_oversized
        && (p.method == "GET" || p.method == "HEAD")
    {
        if let (Some(c_idx), Some(cip)) = (claimed_bot_idx, parse_canonical_ip(p.client_ip)) {
            if bundle.bot_matches_ip(c_idx, cip) {
                verified_bot_idx = Some(c_idx);
                verified_assurance = LHT_VB_ASSURANCE_CIDR;
                final_res = LHT_VB_RES_VERIFIED_CIDR;
            }
        }
    }

    let is_verified = verified_bot_idx.is_some();
    let is_spoofed = !is_verified
        && (cross_bot_spoof
            || claimed_bot_idx
                .map(|bi| bundle.bot_has_active_material(bi, p.now_unix, skew))
                .unwrap_or(false));

    out.result_code = final_res;
    out.verified = u8::from(is_verified);
    out.spoofed = u8::from(is_spoofed);
    out.assurance = verified_assurance;

    if let Some(bi) = verified_bot_idx {
        let bot = &bundle.bots[bi];
        out.category = bot.category;
        copy_cstr_trunc(&mut out.bot_id, &bot.id);
    }

    let (score, reasons) = compute_bot_score(&ScoreInputs {
        verified: is_verified,
        assurance: verified_assurance,
        nonce_replay_on: p.nonce_replay_on,
        spoofed: is_spoofed,
        sig_failed_or_replayed: final_res == LHT_VB_RES_SIG_INVALID
            || final_res == LHT_VB_RES_SIG_REPLAYED,
        method: p.method,
        ua_lower: &ua_lower,
        ai_cat_from_ua: ai_ua.category,
        has_accept,
        has_accept_lang,
        pow_or_altcha_cleared: p.pow_or_altcha_cleared,
        ip_currently_blocked: p.ip_currently_blocked,
        shm_http_fails: p.shm_http_fails,
        shm_challenge_fails: p.shm_challenge_fails,
    });
    out.bot_score = score;
    copy_cstr_trunc(&mut out.reasons, &reasons);

    // Pre-compute fallback score & reasons in case C SHM replay check detects a duplicate nonce!
    if out.replay_check_needed == 1 {
        let replay_spoofed = claimed_bot_idx
            .map(|bi| bundle.bot_has_active_material(bi, p.now_unix, skew))
            .unwrap_or(false);
        let (r_score, r_reasons) = compute_bot_score(&ScoreInputs {
            verified: false,
            assurance: LHT_VB_ASSURANCE_NONE,
            nonce_replay_on: p.nonce_replay_on,
            spoofed: replay_spoofed,
            sig_failed_or_replayed: true,
            method: p.method,
            ua_lower: &ua_lower,
            ai_cat_from_ua: ai_ua.category,
            has_accept,
            has_accept_lang,
            pow_or_altcha_cleared: p.pow_or_altcha_cleared,
            ip_currently_blocked: p.ip_currently_blocked,
            shm_http_fails: p.shm_http_fails,
            shm_challenge_fails: p.shm_challenge_fails,
        });
        out.replayed_bot_score = r_score;
        copy_cstr_trunc(&mut out.replayed_reasons, &r_reasons);
    }

    out
}

struct CandidateMatch {
    bot_idx: usize,
    assurance: u8,
    replay_info: Option<(String, i64)>,
}

#[allow(clippy::too_many_arguments)]
fn verify_single_candidate(
    bundle: &VerifiedBotBundle,
    cand: &SigInputMember,
    sig_members: &[(String, Vec<u8>)],
    p: &EvalParams<'_>,
    norm_auth: &str,
    target: &ParsedTarget<'_>,
    skew: i64,
    max_win: i64,
) -> Option<CandidateMatch> {
    // Reject unknown parameters on web-bot-auth signatures
    for (pk, _) in &cand.params {
        if !matches!(
            pk.as_str(),
            "created" | "expires" | "keyid" | "alg" | "tag" | "nonce"
        ) {
            return None;
        }
    }
    if let Some(ref alg) = cand.alg {
        if alg != "ed25519" {
            return None;
        }
    }
    let created = cand.created?;
    let expires = cand.expires?;
    if created > expires || expires.saturating_sub(created) > max_win {
        return None;
    }
    if created > p.now_unix.saturating_add(skew) || p.now_unix > expires.saturating_add(skew) {
        return None;
    }
    let keyid = cand.keyid.as_deref()?;
    let key_entry = bundle.keys.iter().find(|k| k.keyid == keyid)?;
    if key_entry.expires > 0 && p.now_unix > key_entry.expires.saturating_add(skew) {
        return None;
    }

    if p.nonce_replay_on {
        match cand.nonce.as_deref() {
            Some(n) if !n.is_empty() && n.len() <= 128 => {}
            _ => return None,
        }
    }

    // Component coverage & assurance policy check
    let has_comp = |n: &str| {
        cand.components
            .iter()
            .any(|c| c.name == n && c.key_param.is_none())
    };
    let has_target_uri = has_comp("@target-uri");
    let has_authority = has_comp("@authority");
    if !has_authority && !has_target_uri {
        return None;
    }
    let full_uri_covered = has_target_uri
        || (has_comp("@scheme") && has_authority && has_comp("@request-target"))
        || (has_comp("@scheme")
            && has_authority
            && has_comp("@path")
            && has_comp("@query")
            && target.has_qmark
            && !target.query.is_empty());
    let full_request_bound = has_comp("@method") && full_uri_covered;

    let assurance = if full_request_bound {
        LHT_VB_ASSURANCE_REQUEST
    } else if p.sig_policy == LHT_VB_SIG_COMPAT {
        LHT_VB_ASSURANCE_AUTHORITY
    } else {
        return None;
    };

    // Mandatory Signature-Agent check when configured on key/bot
    if let Some(ref exp_agent) = key_entry.expected_agent {
        let sa_comp = cand
            .components
            .iter()
            .find(|c| c.name == "signature-agent")?;
        let raw_sa = combine_header_values(p.headers, "signature-agent").ok()??;
        let actual_agent = match sa_comp.key_param.as_deref() {
            None => parse_sf_bare_string_header(&raw_sa).ok()?,
            Some(dict_key) => {
                if dict_key != cand.label {
                    return None;
                }
                parse_sf_string_dict_member(&raw_sa, dict_key).ok()?.0
            }
        };
        if &actual_agent != exp_agent {
            return None;
        }
    }

    // Locate 64-byte signature in Signature dictionary
    let (_, sig_vec) = sig_members.iter().find(|(lbl, _)| lbl == &cand.label)?;
    if sig_vec.len() != 64 {
        return None;
    }
    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(sig_vec);

    // Construct RFC 9421 §2.5 canonical signature base
    let mut base = String::with_capacity(512);
    for comp in &cand.components {
        serialize_sf_string(&comp.name, &mut base);
        if let Some(ref kp) = comp.key_param {
            base.push_str(";key=");
            serialize_sf_string(kp, &mut base);
        }
        base.push_str(": ");
        if comp.name.starts_with('@') {
            match comp.name.as_str() {
                "@method" => base.push_str(p.method),
                "@scheme" => base.push_str(p.scheme),
                "@authority" => base.push_str(norm_auth),
                "@path" => base.push_str(target.path),
                "@query" => {
                    base.push('?');
                    base.push_str(target.query);
                }
                "@request-target" => {
                    // RFC 9421 §2.2.5: exact wire request-target from HTTP/1.1 request line
                    // (preserves origin-form `/p` vs `/p?` vs absolute-form `https://host/p`).
                    base.push_str(p.org_uri);
                }
                "@target-uri" => {
                    base.push_str(p.scheme);
                    base.push_str("://");
                    base.push_str(norm_auth);
                    base.push_str(target.path);
                    if target.has_qmark {
                        base.push('?');
                        base.push_str(target.query);
                    }
                }
                _ => return None, // Reject unsupported @status / @request-target / etc.
            }
        } else {
            let raw_val = combine_header_values(p.headers, &comp.name).ok()??;
            let val_str = core::str::from_utf8(&raw_val).ok()?;
            if let Some(ref kp) = comp.key_param {
                let (_, ser_item) = parse_sf_string_dict_member(&raw_val, kp).ok()?;
                base.push_str(&ser_item);
            } else {
                base.push_str(val_str);
            }
        }
        base.push('\n');
    }
    let sig_params_str = cand.serialize_signature_params();
    base.push_str("\"@signature-params\": ");
    base.push_str(&sig_params_str);

    if !ed25519::verify(&key_entry.pubkey, base.as_bytes(), &sig64) {
        return None;
    }

    let rep = if p.nonce_replay_on {
        let nonce = cand.nonce.as_deref()?;
        let bot_id = &bundle.bots[key_entry.bot_idx].id;
        // Exclusive upper bound (expires + skew + 1) so SHM `blocked_until > now`
        // blocks replays across the ENTIRE inclusive `now <= expires + skew` window.
        Some((
            make_replay_key(bot_id, keyid, nonce),
            expires.saturating_add(skew).saturating_add(1),
        ))
    } else {
        None
    };

    Some(CandidateMatch {
        bot_idx: key_entry.bot_idx,
        assurance,
        replay_info: rep,
    })
}

/* ── Offline CLI Helper: RFC 9421 Web Bot Auth Request Signer ───────── */

pub struct BotSignRequest<'a> {
    pub label: &'a str,
    pub keyid: &'a str,
    pub method: &'a str,
    pub scheme: &'a str,
    pub authority: &'a str,
    pub org_uri: &'a str,
    pub signature_agent: Option<&'a str>,
    pub signature_agent_dict: bool,
    pub authority_only: bool,
    pub created: i64,
    pub expires: i64,
    pub nonce: Option<&'a str>,
}

/// Returns `(signature_input_header_val, signature_header_val, optional_signature_agent_val)`.
pub fn sign_bot_request(
    seed: &[u8; 32],
    req: &BotSignRequest<'_>,
) -> Result<(String, String, Option<String>), String> {
    if req.label.is_empty()
        || !req
            .label
            .bytes()
            .next()
            .map(is_sf_key_start)
            .unwrap_or(false)
        || !req.label.bytes().all(is_sf_key_char)
    {
        return Err("invalid signature label".to_string());
    }
    if !is_valid_keyid(req.keyid) {
        return Err("invalid keyid".to_string());
    }
    if req.scheme != "http" && req.scheme != "https" {
        return Err("scheme must be http or https".to_string());
    }
    if req.created > req.expires {
        return Err("created must be <= expires".to_string());
    }
    let norm_auth = normalize_authority(req.authority, req.scheme).map_err(String::from)?;
    let target = parse_org_uri(req.org_uri).map_err(String::from)?;

    let mut comps: Vec<CoveredComp> = Vec::new();
    if req.authority_only {
        comps.push(CoveredComp {
            name: "@authority".to_string(),
            key_param: None,
        });
    } else {
        comps.push(CoveredComp {
            name: "@method".to_string(),
            key_param: None,
        });
        comps.push(CoveredComp {
            name: "@target-uri".to_string(),
            key_param: None,
        });
    }

    let sa_header_val = if let Some(sa) = req.signature_agent {
        let mut quoted = String::new();
        serialize_sf_string(sa, &mut quoted);
        if req.signature_agent_dict {
            comps.push(CoveredComp {
                name: "signature-agent".to_string(),
                key_param: Some(req.label.to_string()),
            });
            Some(format!("{}={}", req.label, quoted))
        } else {
            comps.push(CoveredComp {
                name: "signature-agent".to_string(),
                key_param: None,
            });
            Some(quoted)
        }
    } else {
        None
    };

    let mut params: Vec<(String, SigParamVal)> = vec![
        ("created".to_string(), SigParamVal::Int(req.created)),
        ("expires".to_string(), SigParamVal::Int(req.expires)),
        ("keyid".to_string(), SigParamVal::Str(req.keyid.to_string())),
        ("alg".to_string(), SigParamVal::Str("ed25519".to_string())),
        (
            "tag".to_string(),
            SigParamVal::Str("web-bot-auth".to_string()),
        ),
    ];
    if let Some(n) = req.nonce {
        params.push(("nonce".to_string(), SigParamVal::Str(n.to_string())));
    }

    let member = SigInputMember {
        label: req.label.to_string(),
        components: comps,
        params,
        created: Some(req.created),
        expires: Some(req.expires),
        keyid: Some(req.keyid.to_string()),
        alg: Some("ed25519".to_string()),
        tag: Some("web-bot-auth".to_string()),
        nonce: req.nonce.map(String::from),
    };

    let sig_params_str = member.serialize_signature_params();
    let mut base = String::with_capacity(512);
    for comp in &member.components {
        serialize_sf_string(&comp.name, &mut base);
        if let Some(ref kp) = comp.key_param {
            base.push_str(";key=");
            serialize_sf_string(kp, &mut base);
        }
        base.push_str(": ");
        match comp.name.as_str() {
            "@authority" => base.push_str(&norm_auth),
            "@method" => base.push_str(req.method),
            "@target-uri" => {
                base.push_str(req.scheme);
                base.push_str("://");
                base.push_str(&norm_auth);
                base.push_str(target.path);
                if target.has_qmark {
                    base.push('?');
                    base.push_str(target.query);
                }
            }
            "signature-agent" => {
                let mut q = String::new();
                serialize_sf_string(req.signature_agent.unwrap(), &mut q);
                base.push_str(&q);
            }
            _ => unreachable!(),
        }
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(&sig_params_str);

    let sig64 = ed25519::sign(seed, base.as_bytes());
    let sig_b64 = encode_standard(&sig64);
    let sig_input_hdr = format!("{}={}", req.label, sig_params_str);
    let sig_hdr = format!("{}=:{}:", req.label, sig_b64);
    Ok((sig_input_hdr, sig_hdr, sa_header_val))
}

/* ── Unit Tests ─────────────────────────────────────────────────────── */

#[cfg(test)]
mod tests {
    use super::*;
    use crate::b64::encode_base64url_unpadded;

    fn cstr_to_str(buf: &[u8]) -> &str {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        core::str::from_utf8(&buf[..end]).unwrap()
    }

    #[test]
    fn strict_vs_compat_rfc9421_and_signature_agent_binding() {
        let seed = [0x42u8; 32];
        let pk = ed25519::pubkey_from_seed(&seed);
        let pk_b64url = encode_base64url_unpadded(&pk);

        let conf = format!(
            "bot OAI-SearchBot category=search ua=oai-searchbot agent=\"https://chatgpt.com\"\n\
             key k-oai-1 bot=OAI-SearchBot alg=ed25519 pub={pk_b64url} expires=0\n"
        );
        let bundle = VerifiedBotBundle::parse(conf.as_bytes()).unwrap();

        // 1. Full request-bound signature with dictionary Signature-Agent (;key="sig1")
        let (sig_in, sig, sa_opt) = sign_bot_request(
            &seed,
            &BotSignRequest {
                label: "sig1",
                keyid: "k-oai-1",
                method: "GET",
                scheme: "https",
                authority: "Example.COM:443",
                org_uri: "/docs/index.html?",
                signature_agent: Some("https://chatgpt.com"),
                signature_agent_dict: true,
                authority_only: false,
                created: 1_700_000_000,
                expires: 1_700_000_120,
                nonce: Some("n-123"),
            },
        )
        .unwrap();
        let sa = sa_opt.unwrap();

        let hdrs = [
            WireHeader {
                name: b"Host",
                value: b"example.com",
            },
            WireHeader {
                name: b"User-Agent",
                value: b"Mozilla/5.0 OAI-SearchBot/1.0",
            },
            WireHeader {
                name: b"Signature-Agent",
                value: sa.as_bytes(),
            },
            WireHeader {
                name: b"Signature-Input",
                value: sig_in.as_bytes(),
            },
            WireHeader {
                name: b"Signature",
                value: sig.as_bytes(),
            },
        ];

        let out = evaluate_request(
            &bundle,
            &EvalParams {
                method: "GET",
                scheme: "https",
                org_uri: "/docs/index.html?",
                client_ip: "203.0.113.9",
                headers: &hdrs,
                now_unix: 1_700_000_050,
                clock_skew_sec: 60,
                max_window_sec: 300,
                sig_policy: LHT_VB_SIG_STRICT,
                nonce_replay_on: true,
                pow_or_altcha_cleared: false,
                ip_currently_blocked: false,
                shm_http_fails: 0,
                shm_challenge_fails: 0,
            },
        );
        assert_eq!(out.result_code, LHT_VB_RES_VERIFIED_RFC9421);
        assert_eq!(out.verified, 1);
        assert_eq!(out.spoofed, 0);
        assert_eq!(out.assurance, LHT_VB_ASSURANCE_REQUEST);
        assert_eq!(out.bot_score, 0);
        assert_eq!(cstr_to_str(&out.bot_id), "OAI-SearchBot");
        assert_eq!(out.replay_check_needed, 1);
        assert!(cstr_to_str(&out.replay_key).starts_with("v:"));
        // Verify /docs/index.html (without trailing '?') fails strict target-uri match!
        let out_wrong_q = evaluate_request(
            &bundle,
            &EvalParams {
                org_uri: "/docs/index.html",
                ..EvalParams {
                    method: "GET",
                    scheme: "https",
                    org_uri: "/docs/index.html",
                    client_ip: "203.0.113.9",
                    headers: &hdrs,
                    now_unix: 1_700_000_050,
                    clock_skew_sec: 60,
                    max_window_sec: 300,
                    sig_policy: LHT_VB_SIG_STRICT,
                    nonce_replay_on: true,
                    pow_or_altcha_cleared: false,
                    ip_currently_blocked: false,
                    shm_http_fails: 0,
                    shm_challenge_fails: 0,
                }
            },
        );
        assert_eq!(out_wrong_q.result_code, LHT_VB_RES_SIG_INVALID);
        assert_eq!(out_wrong_q.verified, 0);
        assert_eq!(out_wrong_q.spoofed, 1);

        // 2. Authority-only signature MUST be rejected in STRICT mode (Codex P0 #1)
        //    and accepted with LHT_VB_ASSURANCE_AUTHORITY (score=10 stateless) in COMPAT mode!
        let (ao_in, ao_sig, ao_sa) = sign_bot_request(
            &seed,
            &BotSignRequest {
                label: "sig1",
                keyid: "k-oai-1",
                method: "GET",
                scheme: "https",
                authority: "example.com",
                org_uri: "/robots.txt",
                signature_agent: Some("https://chatgpt.com"),
                signature_agent_dict: false,
                authority_only: true,
                created: 1_700_000_000,
                expires: 1_700_000_120,
                nonce: None,
            },
        )
        .unwrap();
        let ao_sa_s = ao_sa.unwrap();
        let ao_hdrs = [
            WireHeader {
                name: b"Host",
                value: b"example.com",
            },
            WireHeader {
                name: b"User-Agent",
                value: b"OAI-SearchBot/1.0",
            },
            WireHeader {
                name: b"Signature-Agent",
                value: ao_sa_s.as_bytes(),
            },
            WireHeader {
                name: b"Signature-Input",
                value: ao_in.as_bytes(),
            },
            WireHeader {
                name: b"Signature",
                value: ao_sig.as_bytes(),
            },
        ];
        let strict_ao = evaluate_request(
            &bundle,
            &EvalParams {
                method: "GET",
                scheme: "https",
                org_uri: "/other-page",
                client_ip: "203.0.113.9",
                headers: &ao_hdrs,
                now_unix: 1_700_000_050,
                clock_skew_sec: 60,
                max_window_sec: 300,
                sig_policy: LHT_VB_SIG_STRICT,
                nonce_replay_on: false,
                pow_or_altcha_cleared: false,
                ip_currently_blocked: false,
                shm_http_fails: 0,
                shm_challenge_fails: 0,
            },
        );
        assert_eq!(strict_ao.result_code, LHT_VB_RES_SIG_INVALID);
        assert_eq!(strict_ao.verified, 0);

        let compat_ao = evaluate_request(
            &bundle,
            &EvalParams {
                method: "GET",
                scheme: "https",
                org_uri: "/other-page",
                client_ip: "203.0.113.9",
                headers: &ao_hdrs,
                now_unix: 1_700_000_050,
                clock_skew_sec: 60,
                max_window_sec: 300,
                sig_policy: LHT_VB_SIG_COMPAT,
                nonce_replay_on: false,
                pow_or_altcha_cleared: false,
                ip_currently_blocked: false,
                shm_http_fails: 0,
                shm_challenge_fails: 0,
            },
        );
        assert_eq!(compat_ao.result_code, LHT_VB_RES_VERIFIED_RFC9421);
        assert_eq!(compat_ao.verified, 1);
        assert_eq!(compat_ao.assurance, LHT_VB_ASSURANCE_AUTHORITY);
        assert_eq!(compat_ao.bot_score, 10);
    }

    #[test]
    fn invalid_signature_never_falls_back_to_cidr_and_shared_cidrs_work() {
        let conf = b"\
            bot Google-Extended category=ai-train ua=google-extended\n\
            bot Googlebot       category=search   ua=googlebot\n\
            cidr 66.249.64.0/19 bot=Googlebot\n\
            cidr 66.249.64.0/19 bot=Google-Extended\n\
        ";
        let bundle = VerifiedBotBundle::parse(conf).unwrap();

        // 1. Clean Google-Extended from 66.249.66.1 -> verified as Google-Extended (specificity!)
        let hdrs_ge = [
            WireHeader {
                name: b"Host",
                value: b"example.com",
            },
            WireHeader {
                name: b"User-Agent",
                value: b"Mozilla/5.0 (compatible; Googlebot/2.1; Google-Extended)",
            },
            WireHeader {
                name: b"Accept",
                value: b"*/*",
            },
        ];
        let ok_ge = evaluate_request(
            &bundle,
            &EvalParams {
                method: "GET",
                scheme: "https",
                org_uri: "/article",
                client_ip: "66.249.66.1",
                headers: &hdrs_ge,
                now_unix: 1_700_000_000,
                clock_skew_sec: 60,
                max_window_sec: 300,
                sig_policy: LHT_VB_SIG_STRICT,
                nonce_replay_on: false,
                pow_or_altcha_cleared: false,
                ip_currently_blocked: false,
                shm_http_fails: 0,
                shm_challenge_fails: 0,
            },
        );
        assert_eq!(ok_ge.result_code, LHT_VB_RES_VERIFIED_CIDR);
        assert_eq!(cstr_to_str(&ok_ge.bot_id), "Google-Extended");
        assert_eq!(ok_ge.category, LHT_VB_CAT_AI_TRAIN);

        // 2. Invalid Signature header from matching IP 66.249.66.1 MUST NOT fall back to CIDR!
        let hdrs_badsig = [
            WireHeader {
                name: b"Host",
                value: b"example.com",
            },
            WireHeader {
                name: b"User-Agent",
                value: b"Mozilla/5.0 (compatible; Googlebot/2.1)",
            },
            WireHeader {
                name: b"Signature-Input",
                value: b"sig1=(\"@method\" \"@target-uri\");created=1700000000;expires=1700000100;keyid=\"unknown\";tag=\"web-bot-auth\"",
            },
            WireHeader {
                name: b"Signature",
                value: b"sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:",
            },
        ];
        let bad = evaluate_request(
            &bundle,
            &EvalParams {
                method: "GET",
                scheme: "https",
                org_uri: "/article",
                client_ip: "66.249.66.1",
                headers: &hdrs_badsig,
                now_unix: 1_700_000_050,
                clock_skew_sec: 60,
                max_window_sec: 300,
                sig_policy: LHT_VB_SIG_STRICT,
                nonce_replay_on: false,
                pow_or_altcha_cleared: false,
                ip_currently_blocked: false,
                shm_http_fails: 0,
                shm_challenge_fails: 0,
            },
        );
        assert_eq!(bad.result_code, LHT_VB_RES_SIG_INVALID);
        assert_eq!(bad.verified, 0);
        assert_eq!(bad.spoofed, 1);
        assert_eq!(bad.bot_score, 100);
    }

    #[test]
    fn right_to_left_multi_hop_xff_peeling() {
        let proxies =
            TrustedProxyList::parse_csv("127.0.0.1, 10.0.0.0/8, 2001:db8:1::/48").unwrap();

        // Untrusted peer -> ignores spoofed XFF completely
        let (ip1, t1) =
            extract_trusted_client_ip("198.51.100.7", &["66.249.66.1"], &proxies).unwrap();
        assert_eq!(ip1, "198.51.100.7");
        assert!(!t1);

        // Multi-header XFF: attacker injects fake Googlebot on left, CDN (10.1.2.3) appends real client (203.0.113.55), local nginx (127.0.0.1) forwards
        let (ip2, t2) = extract_trusted_client_ip(
            "127.0.0.1",
            &["66.249.66.1, 203.0.113.55", "10.1.2.3"],
            &proxies,
        )
        .unwrap();
        assert_eq!(ip2, "203.0.113.55");
        assert!(t2);

        // Malformed hop on right -> fails closed
        assert!(
            extract_trusted_client_ip("127.0.0.1", &["203.0.113.55, not_an_ip"], &proxies).is_err()
        );
    }

    #[test]
    fn oversized_or_ctl_user_agent_still_flags_spoof_and_never_verifies() {
        let bundle_src = "bot gptbot category=ai-train ua=\"GPTBot\"\n\
                          cidr 20.171.206.0/24 bot=gptbot\n";
        let bundle = VerifiedBotBundle::parse(bundle_src.as_bytes()).unwrap();

        for huge_ua in [
            format!("Mozilla/5.0 (compatible; GPTBot/1.2) {}", "A".repeat(9000)),
            format!("{} GPTBot/1.2", "A".repeat(9000)),
            "GPTBot/1.2\x01badctl".to_string(),
        ] {
            let hdrs = [
                WireHeader {
                    name: b"Host",
                    value: b"example.com",
                },
                WireHeader {
                    name: b"User-Agent",
                    value: huge_ua.as_bytes(),
                },
            ];
            let out = evaluate_request(
                &bundle,
                &EvalParams {
                    method: "GET",
                    scheme: "https",
                    org_uri: "/x",
                    client_ip: "20.171.206.10", // even from official CIDR!
                    headers: &hdrs,
                    now_unix: 1_700_000_050,
                    clock_skew_sec: 60,
                    max_window_sec: 300,
                    sig_policy: LHT_VB_SIG_STRICT,
                    nonce_replay_on: false,
                    pow_or_altcha_cleared: false,
                    ip_currently_blocked: false,
                    shm_http_fails: 0,
                    shm_challenge_fails: 0,
                },
            );
            assert_eq!(out.verified, 0);
            assert_eq!(out.spoofed, 1);
            assert!(out.bot_score >= 95);
        }
    }

    #[test]
    fn split_path_query_cannot_cross_authenticate_absent_vs_empty_query() {
        let seed = [0x42u8; 32];
        let pk = ed25519::pubkey_from_seed(&seed);
        let pub_b64 = encode_standard(&pk);
        let bundle_src = format!(
            "bot gptbot category=ai-train ua=\"GPTBot\"\n\
             key k1 bot=gptbot alg=ed25519 pub={pub_b64}\n"
        );
        let bundle = VerifiedBotBundle::parse(bundle_src.as_bytes()).unwrap();

        // Split @scheme + @authority + @path + @query with empty query ("?") MUST NOT
        // qualify for strict/request-level assurance because RFC 9421 §2.2.7 serializes
        // both `/p` and `/p?` as `@query: ?`!
        let params = "(\"@method\" \"@scheme\" \"@authority\" \"@path\" \"@query\");created=1700000000;expires=1700000100;keyid=\"k1\";tag=\"web-bot-auth\"";
        let base_empty = format!(
            "\"@method\": GET\n\"@scheme\": https\n\"@authority\": example.com\n\"@path\": /p\n\"@query\": ?\n\"@signature-params\": {params}"
        );
        let sig_empty = encode_standard(&ed25519::sign(&seed, base_empty.as_bytes()));
        let si_val = format!("sig1={params}");
        let sg_val = format!("sig1=:{sig_empty}:");

        for uri in ["/p", "/p?"] {
            let hdrs = [
                WireHeader {
                    name: b"Host",
                    value: b"example.com",
                },
                WireHeader {
                    name: b"User-Agent",
                    value: b"GPTBot/1.2",
                },
                WireHeader {
                    name: b"Signature-Input",
                    value: si_val.as_bytes(),
                },
                WireHeader {
                    name: b"Signature",
                    value: sg_val.as_bytes(),
                },
            ];
            let strict_out = evaluate_request(
                &bundle,
                &EvalParams {
                    method: "GET",
                    scheme: "https",
                    org_uri: uri,
                    client_ip: "198.51.100.1",
                    headers: &hdrs,
                    now_unix: 1_700_000_050,
                    clock_skew_sec: 30,
                    max_window_sec: 300,
                    sig_policy: LHT_VB_SIG_STRICT,
                    nonce_replay_on: false,
                    pow_or_altcha_cleared: false,
                    ip_currently_blocked: false,
                    shm_http_fails: 0,
                    shm_challenge_fails: 0,
                },
            );
            assert_eq!(strict_out.verified, 0);
        }

        // By contrast, @scheme + @authority + @request-target distinguishes `/p` vs `/p?` cleanly!
        let rt_params = "(\"@method\" \"@scheme\" \"@authority\" \"@request-target\");created=1700000000;expires=1700000100;keyid=\"k1\";tag=\"web-bot-auth\"";
        let rt_base = format!(
            "\"@method\": GET\n\"@scheme\": https\n\"@authority\": example.com\n\"@request-target\": /p?\n\"@signature-params\": {rt_params}"
        );
        let rt_sig = encode_standard(&ed25519::sign(&seed, rt_base.as_bytes()));
        let rt_si = format!("sig1={rt_params}");
        let rt_sg = format!("sig1=:{rt_sig}:");
        let rt_hdrs = [
            WireHeader {
                name: b"Host",
                value: b"example.com",
            },
            WireHeader {
                name: b"User-Agent",
                value: b"GPTBot/1.2",
            },
            WireHeader {
                name: b"Signature-Input",
                value: rt_si.as_bytes(),
            },
            WireHeader {
                name: b"Signature",
                value: rt_sg.as_bytes(),
            },
        ];
        let ok_qmark = evaluate_request(
            &bundle,
            &EvalParams {
                method: "GET",
                scheme: "https",
                org_uri: "/p?",
                client_ip: "198.51.100.1",
                headers: &rt_hdrs,
                now_unix: 1_700_000_050,
                clock_skew_sec: 30,
                max_window_sec: 300,
                sig_policy: LHT_VB_SIG_STRICT,
                nonce_replay_on: false,
                pow_or_altcha_cleared: false,
                ip_currently_blocked: false,
                shm_http_fails: 0,
                shm_challenge_fails: 0,
            },
        );
        assert_eq!(ok_qmark.verified, 1);
        assert_eq!(ok_qmark.assurance, LHT_VB_ASSURANCE_REQUEST);

        let fail_plain = evaluate_request(
            &bundle,
            &EvalParams {
                method: "GET",
                scheme: "https",
                org_uri: "/p",
                client_ip: "198.51.100.1",
                headers: &rt_hdrs,
                now_unix: 1_700_000_050,
                clock_skew_sec: 30,
                max_window_sec: 300,
                sig_policy: LHT_VB_SIG_STRICT,
                nonce_replay_on: false,
                pow_or_altcha_cleared: false,
                ip_currently_blocked: false,
                shm_http_fails: 0,
                shm_challenge_fails: 0,
            },
        );
        assert_eq!(fail_plain.verified, 0);

        // And origin-form `@request-target: /p?` MUST NOT verify absolute-form `https://example.com/p?`!
        let fail_abs_form = evaluate_request(
            &bundle,
            &EvalParams {
                method: "GET",
                scheme: "https",
                org_uri: "https://example.com/p?",
                client_ip: "198.51.100.1",
                headers: &rt_hdrs,
                now_unix: 1_700_000_050,
                clock_skew_sec: 30,
                max_window_sec: 300,
                sig_policy: LHT_VB_SIG_STRICT,
                nonce_replay_on: false,
                pow_or_altcha_cleared: false,
                ip_currently_blocked: false,
                shm_http_fails: 0,
                shm_challenge_fails: 0,
            },
        );
        assert_eq!(fail_abs_form.verified, 0);
    }
}
