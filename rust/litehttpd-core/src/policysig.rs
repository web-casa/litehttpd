//! Pure-std policy signature (`LHTSIG-V1`), public keyring, and read-only
//! policy manifest parser/verifier for LiteHTTPD `.htaccess` integrity.
//!
//! Security contract:
//! - Domain-separated canonical payload binds `domain`, normalized `scope`,
//!   monotonic `version`, `kid`, `expires`, and lowercase SHA-256 of raw
//!   `.htaccess` bytes under RFC 8032 PureEd25519.
//! - All-or-nothing strict parsing (rejects duplicate keys, unknown keys,
//!   control bytes, embedded NUL, invalid Base64, small-order public keys,
//!   and capacity overflows).

use crate::b64::{decode_strict, encode_standard};
use crate::ed25519;
use crate::sha256::{ct_eq, sha256, to_hex as hex_encode_lower};

pub const LHT_POLICY_MAX_KEYS: usize = 16;
pub const LHT_POLICY_MAX_MANIFEST_ENTRIES: usize = 512;
pub const LHT_POLICY_MAX_SIG_BYTES: usize = 4096;
pub const LHT_POLICY_MAX_KEYRING_BYTES: usize = 16384;
pub const LHT_POLICY_MAX_MANIFEST_BYTES: usize = 65536;
pub const LHT_POLICY_KID_MAX: usize = 32;
pub const LHT_POLICY_DOMAIN_MAX: usize = 64;
pub const LHT_POLICY_SCOPE_MAX: usize = 256;
pub const LHT_POLICY_MAX_CLOCK_SKEW_SEC: i64 = 300;

/* Structured verification failure reason codes (0 = OK). */
pub const LHT_PSIG_OK: i32 = 0;
pub const LHT_PSIG_ERR_FORMAT: i32 = 1;
pub const LHT_PSIG_ERR_DOMAIN_MISMATCH: i32 = 2;
pub const LHT_PSIG_ERR_SCOPE_MISMATCH: i32 = 3;
pub const LHT_PSIG_ERR_HASH_MISMATCH: i32 = 4;
pub const LHT_PSIG_ERR_EXPIRED: i32 = 5;
pub const LHT_PSIG_ERR_UNKNOWN_KID: i32 = 6;
pub const LHT_PSIG_ERR_BAD_SIGNATURE: i32 = 7;
pub const LHT_PSIG_ERR_CLOCK_INVALID: i32 = 8;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LhtPolicyPubkey {
    pub kid: [u8; 33],       /* NUL-terminated 1..=32 ASCII */
    pub pubkey: [u8; 32],    /* canonical non-small-order Ed25519 public key */
    pub pubkey_fp: [u8; 32], /* SHA-256(pubkey) for exact fingerprint revocation */
    pub _pad: [u8; 7],
}

impl LhtPolicyPubkey {
    pub const ZERO: Self = Self {
        kid: [0u8; 33],
        pubkey: [0u8; 32],
        pubkey_fp: [0u8; 32],
        _pad: [0u8; 7],
    };

    pub fn kid_str(&self) -> &str {
        let len = self
            .kid
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.kid.len());
        core::str::from_utf8(&self.kid[..len]).unwrap_or("")
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LhtPolicyManifestEntry {
    pub domain: [u8; 65], /* NUL-terminated 1..=64 */
    pub scope: [u8; 257], /* NUL-terminated normalized path 1..=256 */
    pub required: u8,     /* 1 = file must exist & verify, 0 = min_version only */
    pub _pad: [u8; 5],
    pub min_version: u64, /* minimum acceptable LHTSIG-V1 version (>= 1) */
}

impl LhtPolicyManifestEntry {
    pub const ZERO: Self = Self {
        domain: [0u8; 65],
        scope: [0u8; 257],
        required: 0,
        _pad: [0u8; 5],
        min_version: 0,
    };
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LhtPolicyVerifyOut {
    pub reason_code: i32,
    pub _pad0: u32,
    pub version: u64,
    pub expires: i64,
    pub kid: [u8; 33],
    pub pubkey_fp: [u8; 32],
    pub _pad1: [u8; 7],
}

impl LhtPolicyVerifyOut {
    pub const ZERO: Self = Self {
        reason_code: 0,
        _pad0: 0,
        version: 0,
        expires: 0,
        kid: [0u8; 33],
        pubkey_fp: [0u8; 32],
        _pad1: [0u8; 7],
    };
}

pub fn is_valid_ident(s: &str, max_len: usize) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > max_len {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'_' || c == b'-')
}

/// Validate canonical normalized scope path: starts with `/`, length 1..=256,
/// no NUL/control/whitespace, no `//`, no `..` segment, no `\`.
pub fn is_valid_scope(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 || b.len() > LHT_POLICY_SCOPE_MAX || b[0] != b'/' {
        return false;
    }
    if b[b.len() - 1] == b'/' {
        return false;
    }
    for &c in b {
        if c <= 0x20 || c >= 0x7f || c == b'\\' {
            return false;
        }
    }
    for seg in s[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Normalize a relative scope path into canonical `/a/b/.htaccess` form.
pub fn normalize_scope(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty()
        || raw
            .as_bytes()
            .iter()
            .any(|&c| c <= 0x20 || c >= 0x7f || c == b'\\')
    {
        return Err("invalid characters in scope");
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err("dot segment forbidden in scope");
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err("empty scope");
    }
    let mut out = String::new();
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    if !is_valid_scope(&out) {
        return Err("scope exceeds limit");
    }
    Ok(out)
}

/// Build the domain-separated canonical byte payload signed by Ed25519.
pub fn build_canonical_payload(
    domain: &str,
    scope: &str,
    version: u64,
    kid: &str,
    expires: i64,
    sha256_hex: &str,
) -> String {
    format!(
        "litehttpd-htaccess-sig-v1\n\
         domain={domain}\n\
         scope={scope}\n\
         version={version}\n\
         kid={kid}\n\
         expires={expires}\n\
         sha256={sha256_hex}\n"
    )
}

/// Sign `.htaccess` bytes and render a complete `LHTSIG-V1` file.
pub fn sign_bundle(
    seed: &[u8; 32],
    domain: &str,
    scope: &str,
    version: u64,
    kid: &str,
    expires: i64,
    htaccess_bytes: &[u8],
) -> Result<String, &'static str> {
    if !is_valid_ident(domain, LHT_POLICY_DOMAIN_MAX) {
        return Err("invalid domain");
    }
    if !is_valid_scope(scope) {
        return Err("invalid scope");
    }
    if version == 0 {
        return Err("version must be >= 1");
    }
    if !is_valid_ident(kid, LHT_POLICY_KID_MAX) {
        return Err("invalid kid");
    }
    if expires < 0 {
        return Err("negative expires");
    }
    let digest = sha256(htaccess_bytes);
    let digest_hex = hex_encode_lower(&digest);
    let payload = build_canonical_payload(domain, scope, version, kid, expires, &digest_hex);
    let sig = ed25519::sign(seed, payload.as_bytes());
    let sig_b64 = encode_standard(&sig);
    Ok(format!(
        "LHTSIG-V1\n\
         domain={domain}\n\
         scope={scope}\n\
         version={version}\n\
         kid={kid}\n\
         alg=ed25519\n\
         sha256={digest_hex}\n\
         expires={expires}\n\
         sig={sig_b64}\n"
    ))
}

#[derive(Debug, Clone)]
pub struct ParsedSignature {
    pub domain: String,
    pub scope: String,
    pub version: u64,
    pub kid: String,
    pub sha256_hex: String,
    pub expires: i64,
    pub sig: [u8; 64],
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strictly parse an `LHTSIG-V1` signature bundle (all-or-nothing).
pub fn parse_signature(sig_bytes: &[u8]) -> Result<ParsedSignature, &'static str> {
    if sig_bytes.is_empty() || sig_bytes.len() > LHT_POLICY_MAX_SIG_BYTES {
        return Err("signature file empty or oversized");
    }
    if sig_bytes.contains(&0u8) {
        return Err("embedded NUL in signature");
    }
    let text = core::str::from_utf8(sig_bytes).map_err(|_| "non-utf8 signature")?;

    let mut lines = text.split('\n');
    let first = lines.next().ok_or("missing header")?;
    let first = first.strip_suffix('\r').unwrap_or(first);
    if first != "LHTSIG-V1" {
        return Err("invalid signature header");
    }

    let mut domain: Option<String> = None;
    let mut scope: Option<String> = None;
    let mut version: Option<u64> = None;
    let mut kid: Option<String> = None;
    let mut alg_seen = false;
    let mut sha256_hex: Option<String> = None;
    let mut expires: Option<i64> = None;
    let mut sig_arr: Option<[u8; 64]> = None;

    for raw_line in lines {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
            return Err("control character in signature");
        }
        let eq = line.find('=').ok_or("missing '=' in signature line")?;
        let key = &line[..eq];
        let val = &line[eq + 1..];
        match key {
            "domain" => {
                if domain.is_some() || !is_valid_ident(val, LHT_POLICY_DOMAIN_MAX) {
                    return Err("invalid or duplicate domain");
                }
                domain = Some(val.to_string());
            }
            "scope" => {
                if scope.is_some() || !is_valid_scope(val) {
                    return Err("invalid or duplicate scope");
                }
                scope = Some(val.to_string());
            }
            "version" => {
                if version.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid or duplicate version");
                }
                let v = val.parse::<u64>().map_err(|_| "version overflow")?;
                if v == 0 {
                    return Err("version must be >= 1");
                }
                version = Some(v);
            }
            "kid" => {
                if kid.is_some() || !is_valid_ident(val, LHT_POLICY_KID_MAX) {
                    return Err("invalid or duplicate kid");
                }
                kid = Some(val.to_string());
            }
            "alg" => {
                if alg_seen || val != "ed25519" {
                    return Err("invalid or duplicate alg");
                }
                alg_seen = true;
            }
            "sha256" => {
                if sha256_hex.is_some() || !is_lower_hex64(val) {
                    return Err("invalid or duplicate sha256");
                }
                sha256_hex = Some(val.to_string());
            }
            "expires" => {
                if expires.is_some() || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid or duplicate expires");
                }
                let ex = val.parse::<i64>().map_err(|_| "expires overflow")?;
                if ex < 0 {
                    return Err("negative expires");
                }
                expires = Some(ex);
            }
            "sig" => {
                if sig_arr.is_some() {
                    return Err("duplicate sig");
                }
                let decoded = decode_strict(val.as_bytes()).map_err(|_| "invalid sig base64")?;
                if decoded.len() != 64 {
                    return Err("sig must decode to 64 bytes");
                }
                let mut arr = [0u8; 64];
                arr.copy_from_slice(&decoded);
                sig_arr = Some(arr);
            }
            _ => return Err("unknown field in signature"),
        }
    }

    if !alg_seen {
        return Err("missing alg");
    }
    Ok(ParsedSignature {
        domain: domain.ok_or("missing domain")?,
        scope: scope.ok_or("missing scope")?,
        version: version.ok_or("missing version")?,
        kid: kid.ok_or("missing kid")?,
        sha256_hex: sha256_hex.ok_or("missing sha256")?,
        expires: expires.ok_or("missing expires")?,
        sig: sig_arr.ok_or("missing sig")?,
    })
}

/// Strictly parse `policy-pubkeys.txt` (all-or-nothing, rejects duplicates,
/// non-canonical/small-order public keys, empty keyrings, or overflows).
pub fn parse_keyring(text_bytes: &[u8]) -> Result<Vec<LhtPolicyPubkey>, &'static str> {
    if text_bytes.is_empty() || text_bytes.len() > LHT_POLICY_MAX_KEYRING_BYTES {
        return Err("keyring empty or oversized");
    }
    if text_bytes.contains(&0u8) {
        return Err("embedded NUL in keyring");
    }
    let text = core::str::from_utf8(text_bytes).map_err(|_| "non-utf8 keyring")?;

    let mut out: Vec<LhtPolicyPubkey> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
            return Err("control character in keyring");
        }
        let eq = line.find('=').ok_or("missing '=' in keyring line")?;
        let kid = line[..eq].trim();
        let rhs = line[eq + 1..].trim();
        if !is_valid_ident(kid, LHT_POLICY_KID_MAX) {
            return Err("invalid kid in keyring");
        }
        if out.iter().any(|k| k.kid_str() == kid) {
            return Err("duplicate kid in keyring");
        }
        if out.len() >= LHT_POLICY_MAX_KEYS {
            return Err("too many keys in keyring");
        }
        let b64 = rhs
            .strip_prefix("ed25519:")
            .ok_or("unsupported key algorithm prefix")?;
        let decoded = decode_strict(b64.as_bytes()).map_err(|_| "invalid pubkey base64")?;
        if decoded.len() != 32 {
            return Err("pubkey must be 32 bytes");
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&decoded);
        if !ed25519::pubkey_is_valid_strict(&pk) {
            return Err("non-canonical or small-order pubkey");
        }

        let mut entry = LhtPolicyPubkey::ZERO;
        entry.kid[..kid.len()].copy_from_slice(kid.as_bytes());
        entry.pubkey = pk;
        entry.pubkey_fp = sha256(&pk);
        out.push(entry);
    }

    if out.is_empty() {
        return Err("keyring contains zero active keys");
    }
    Ok(out)
}

/// Strictly parse `policy-manifest.txt` (all-or-nothing).
/// Line syntax: `<domain> <scope> min_version=<u64> [required=0|1]`
pub fn parse_manifest(text_bytes: &[u8]) -> Result<Vec<LhtPolicyManifestEntry>, &'static str> {
    if text_bytes.len() > LHT_POLICY_MAX_MANIFEST_BYTES {
        return Err("manifest oversized");
    }
    if text_bytes.contains(&0u8) {
        return Err("embedded NUL in manifest");
    }
    let text = core::str::from_utf8(text_bytes).map_err(|_| "non-utf8 manifest")?;

    let mut out: Vec<LhtPolicyManifestEntry> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
            return Err("control character in manifest");
        }
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() < 3 || parts.len() > 4 {
            return Err("invalid manifest line token count");
        }
        let domain = parts[0];
        let scope = parts[1];
        if !is_valid_ident(domain, LHT_POLICY_DOMAIN_MAX) {
            return Err("invalid manifest domain");
        }
        if !is_valid_scope(scope) {
            return Err("invalid manifest scope");
        }
        if out.len() >= LHT_POLICY_MAX_MANIFEST_ENTRIES {
            return Err("too many manifest entries");
        }
        // Reject duplicate (domain, scope)
        for existing in &out {
            let ed_len = existing.domain.iter().position(|&b| b == 0).unwrap_or(0);
            let es_len = existing.scope.iter().position(|&b| b == 0).unwrap_or(0);
            if &existing.domain[..ed_len] == domain.as_bytes()
                && &existing.scope[..es_len] == scope.as_bytes()
            {
                return Err("duplicate manifest (domain, scope)");
            }
        }

        let mut min_version: Option<u64> = None;
        let mut required: Option<u8> = None;
        for &tok in &parts[2..] {
            if let Some(v) = tok.strip_prefix("min_version=") {
                if min_version.is_some() || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid min_version");
                }
                let parsed = v.parse::<u64>().map_err(|_| "min_version overflow")?;
                if parsed == 0 {
                    return Err("min_version must be >= 1");
                }
                min_version = Some(parsed);
            } else if let Some(r) = tok.strip_prefix("required=") {
                if required.is_some() {
                    return Err("duplicate required");
                }
                match r {
                    "0" => required = Some(0),
                    "1" => required = Some(1),
                    _ => return Err("required must be 0 or 1"),
                }
            } else {
                return Err("unknown manifest token");
            }
        }

        let mut entry = LhtPolicyManifestEntry::ZERO;
        entry.domain[..domain.len()].copy_from_slice(domain.as_bytes());
        entry.scope[..scope.len()].copy_from_slice(scope.as_bytes());
        entry.min_version = min_version.ok_or("missing min_version")?;
        entry.required = required.unwrap_or(1);
        out.push(entry);
    }
    Ok(out)
}

/// Verify an `.htaccess` + `.htaccess.sig` bundle against expected `(domain, scope)`,
/// keyring, and current unix timestamp.
pub fn verify_bundle(
    htaccess_bytes: &[u8],
    sig_bytes: &[u8],
    expected_domain: &str,
    expected_scope: &str,
    keys: &[LhtPolicyPubkey],
    now_unix: i64,
    clock_skew_sec: i64,
) -> LhtPolicyVerifyOut {
    let mut out = LhtPolicyVerifyOut::ZERO;

    if !is_valid_ident(expected_domain, LHT_POLICY_DOMAIN_MAX) || !is_valid_scope(expected_scope) {
        out.reason_code = LHT_PSIG_ERR_FORMAT;
        return out;
    }

    let parsed = match parse_signature(sig_bytes) {
        Ok(p) => p,
        Err(_) => {
            out.reason_code = LHT_PSIG_ERR_FORMAT;
            return out;
        }
    };

    if parsed.domain != expected_domain {
        out.reason_code = LHT_PSIG_ERR_DOMAIN_MISMATCH;
        return out;
    }
    if parsed.scope != expected_scope {
        out.reason_code = LHT_PSIG_ERR_SCOPE_MISMATCH;
        return out;
    }

    let skew = clock_skew_sec.clamp(0, LHT_POLICY_MAX_CLOCK_SKEW_SEC);
    if parsed.expires > 0 {
        if now_unix <= 0 {
            out.reason_code = LHT_PSIG_ERR_CLOCK_INVALID;
            return out;
        }
        let effective_deadline = parsed.expires.saturating_add(skew);
        if now_unix > effective_deadline {
            out.reason_code = LHT_PSIG_ERR_EXPIRED;
            return out;
        }
    }

    // Constant-time SHA-256 check on the exact `.htaccess` bytes being parsed.
    let actual_hex = hex_encode_lower(&sha256(htaccess_bytes));
    if !ct_eq(actual_hex.as_bytes(), parsed.sha256_hex.as_bytes()) {
        out.reason_code = LHT_PSIG_ERR_HASH_MISMATCH;
        return out;
    }

    let key = match keys.iter().find(|k| k.kid_str() == parsed.kid) {
        Some(k) => k,
        None => {
            out.reason_code = LHT_PSIG_ERR_UNKNOWN_KID;
            return out;
        }
    };

    let payload = build_canonical_payload(
        &parsed.domain,
        &parsed.scope,
        parsed.version,
        &parsed.kid,
        parsed.expires,
        &parsed.sha256_hex,
    );
    if !ed25519::verify(&key.pubkey, payload.as_bytes(), &parsed.sig) {
        out.reason_code = LHT_PSIG_ERR_BAD_SIGNATURE;
        return out;
    }

    out.reason_code = LHT_PSIG_OK;
    out.version = parsed.version;
    out.expires = parsed.expires;
    out.kid[..parsed.kid.len()].copy_from_slice(parsed.kid.as_bytes());
    out.pubkey_fp = key.pubkey_fp;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keyring(kid: &str, seed: &[u8; 32]) -> Vec<LhtPolicyPubkey> {
        let pk = ed25519::pubkey_from_seed(seed);
        let text = format!("# test ring\n{kid}=ed25519:{}\n", encode_standard(&pk));
        parse_keyring(text.as_bytes()).unwrap()
    }

    #[test]
    fn sign_and_verify_roundtrip_and_scope_binding() {
        let seed = [0x11u8; 32];
        let keys = test_keyring("prod-1", &seed);
        let content = b"Require all denied\n";
        let sig_txt = sign_bundle(
            &seed,
            "tenant-a",
            "/admin/.htaccess",
            3,
            "prod-1",
            2_000_000_000,
            content,
        )
        .unwrap();

        let ok = verify_bundle(
            content,
            sig_txt.as_bytes(),
            "tenant-a",
            "/admin/.htaccess",
            &keys,
            1_700_000_000,
            0,
        );
        assert_eq!(ok.reason_code, LHT_PSIG_OK);
        assert_eq!(ok.version, 3);
        assert_eq!(ok.expires, 2_000_000_000);
        assert_eq!(ok.pubkey_fp, keys[0].pubkey_fp);

        // Cross-directory copy attack MUST fail with SCOPE_MISMATCH
        let bad_scope = verify_bundle(
            content,
            sig_txt.as_bytes(),
            "tenant-a",
            "/public/.htaccess",
            &keys,
            1_700_000_000,
            0,
        );
        assert_eq!(bad_scope.reason_code, LHT_PSIG_ERR_SCOPE_MISMATCH);

        // Cross-tenant copy attack MUST fail with DOMAIN_MISMATCH
        let bad_dom = verify_bundle(
            content,
            sig_txt.as_bytes(),
            "tenant-b",
            "/admin/.htaccess",
            &keys,
            1_700_000_000,
            0,
        );
        assert_eq!(bad_dom.reason_code, LHT_PSIG_ERR_DOMAIN_MISMATCH);

        // Tampered content MUST fail with HASH_MISMATCH
        let bad_hash = verify_bundle(
            b"Require all granted\n",
            sig_txt.as_bytes(),
            "tenant-a",
            "/admin/.htaccess",
            &keys,
            1_700_000_000,
            0,
        );
        assert_eq!(bad_hash.reason_code, LHT_PSIG_ERR_HASH_MISMATCH);

        // Expired signature MUST fail
        let exp = verify_bundle(
            content,
            sig_txt.as_bytes(),
            "tenant-a",
            "/admin/.htaccess",
            &keys,
            2_000_000_001,
            0,
        );
        assert_eq!(exp.reason_code, LHT_PSIG_ERR_EXPIRED);

        // Invalid clock (now_unix <= 0) when expires > 0 MUST fail closed
        let clk = verify_bundle(
            content,
            sig_txt.as_bytes(),
            "tenant-a",
            "/admin/.htaccess",
            &keys,
            0,
            0,
        );
        assert_eq!(clk.reason_code, LHT_PSIG_ERR_CLOCK_INVALID);

        // Empty 0-byte .htaccess signs and verifies cleanly
        let empty_sig = sign_bundle(&seed, "tenant-a", "/.htaccess", 1, "prod-1", 0, b"").unwrap();
        let empty_ok = verify_bundle(
            b"",
            empty_sig.as_bytes(),
            "tenant-a",
            "/.htaccess",
            &keys,
            0,
            0,
        );
        assert_eq!(empty_ok.reason_code, LHT_PSIG_OK);
    }

    #[test]
    fn keyring_and_manifest_reject_duplicates_and_malformed() {
        let pk = ed25519::pubkey_from_seed(&[0x22u8; 32]);
        let b64 = encode_standard(&pk);
        let dup = format!("k1=ed25519:{b64}\nk1=ed25519:{b64}\n");
        assert!(parse_keyring(dup.as_bytes()).is_err());

        // Small-order identity key rejected in keyring
        let mut id = [0u8; 32];
        id[0] = 1;
        let bad_ring = format!("k1=ed25519:{}\n", encode_standard(&id));
        assert!(parse_keyring(bad_ring.as_bytes()).is_err());

        // Manifest valid + duplicate rejection
        let m_ok = b"# comment\ndefault /.htaccess min_version=1 required=1\ndefault /admin/.htaccess min_version=5\n";
        let entries = parse_manifest(m_ok).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].min_version, 5);
        assert_eq!(entries[1].required, 1);

        let m_dup = b"default /.htaccess min_version=1\ndefault /.htaccess min_version=2\n";
        assert!(parse_manifest(m_dup).is_err());
        assert!(parse_manifest(b"default /../.htaccess min_version=1\n").is_err());
    }
}
