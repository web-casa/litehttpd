//! Classic ALTCHA v1 challenge creation, payload/target verification, and zero-CDN page rendering.

use std::net::{IpAddr, Ipv4Addr};

use crate::b64;
use crate::json::{self, JsonVal};
use crate::sha256::{ct_eq, hmac_sha256, sha256, to_hex};

pub const MAX_BODY_BYTES: usize = 8192;
pub const EXPIRES_SKEW_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPayload {
    pub challenge_hash_32hex: String,
    pub expires_unix: i64,
    pub clean_target: String,
}

/// Normalize client IP to a privacy-preserving /24 (IPv4) or /64 (IPv6) class string.
pub fn ip_class(ip: &str) -> String {
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(v6)) => {
            // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) using Edition-2021-compatible octets.
            let o = v6.octets();
            if o[0..10].iter().all(|&b| b == 0) && o[10] == 0xff && o[11] == 0xff {
                let v4 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
                let b = v4.octets();
                return format!("{}.{}.{}.0/24", b[0], b[1], b[2]);
            }
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Err(_) => "unknown".to_string(),
    }
}

fn short_hash8_hex(data: &[u8]) -> String {
    let d = sha256(data);
    to_hex(&d[..8])
}

/// Domain-separated target signature preventing open redirects.
pub fn sign_target(secret: &[u8], target: &str) -> String {
    let mut msg = Vec::with_capacity(7 + target.len());
    msg.extend_from_slice(b"target:");
    msg.extend_from_slice(target.as_bytes());
    to_hex(&hmac_sha256(secret, &msg))
}

/// Validate a safe relative target URI (starts with `/`, no `//`, `\`, C0/DEL control chars, or `..` segment).
pub fn validate_safe_target(target: &str) -> bool {
    if target.is_empty() || target.len() > 2047 {
        return false;
    }
    let bytes = target.as_bytes();
    if bytes[0] != b'/' {
        return false;
    }
    if bytes.len() >= 2 && (bytes[1] == b'/' || bytes[1] == b'\\') {
        return false;
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    let path_only = match target.find('?') {
        Some(q) => &target[..q],
        None => target,
    };
    for seg in path_only.split('/') {
        if seg == ".." {
            return false;
        }
    }
    true
}

/// Build an ALTCHA v1 JSON challenge using 24 CSPRNG bytes supplied by caller.
pub fn create_challenge(
    secret: &[u8],
    host: &str,
    ip: &str,
    now_unix: i64,
    ttl_secs: i64,
    maxnumber: u64,
    rand24: &[u8; 24],
) -> Result<String, &'static str> {
    if secret.is_empty() || !(1000..=10_000_000).contains(&maxnumber) {
        return Err("invalid challenge parameters");
    }
    let ttl = ttl_secs.clamp(60, 3600);
    let expires = now_unix.saturating_add(ttl);
    let salt_base = to_hex(&rand24[0..16]);
    let host_h = short_hash8_hex(host.as_bytes());
    let ip_c = ip_class(ip);
    let ip_h = short_hash8_hex(ip_c.as_bytes());

    let salt = format!("{}?expires={}&h={}&i={}", salt_base, expires, host_h, ip_h);
    let mut rnum = [0u8; 8];
    rnum.copy_from_slice(&rand24[16..24]);
    let number = u64::from_le_bytes(rnum) % maxnumber;

    let mut preimage = Vec::with_capacity(salt.len() + 24);
    preimage.extend_from_slice(salt.as_bytes());
    preimage.extend_from_slice(number.to_string().as_bytes());
    let challenge = to_hex(&sha256(&preimage));
    let signature = to_hex(&hmac_sha256(secret, challenge.as_bytes()));

    Ok(format!(
        "{{\"algorithm\":\"SHA-256\",\"challenge\":\"{}\",\"maxnumber\":{},\"salt\":\"{}\",\"signature\":\"{}\"}}",
        challenge, maxnumber, salt, signature
    ))
}

fn percent_decode(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= raw.len() {
                    return Err("truncated percent escape");
                }
                let hi = hex_nibble(raw[i + 1]).ok_or("bad percent hex")?;
                let lo = hex_nibble(raw[i + 2]).ok_or("bad percent hex")?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

struct SaltParams<'a> {
    expires: i64,
    h: &'a str,
    i: &'a str,
}

fn parse_salt_params(salt: &str) -> Result<SaltParams<'_>, &'static str> {
    let qpos = salt.find('?').ok_or("salt missing params")?;
    let query = &salt[qpos + 1..];
    let mut expires: Option<i64> = None;
    let mut h: Option<&str> = None;
    let mut ip_h: Option<&str> = None;

    for pair in query.split('&') {
        let eq = pair.find('=').ok_or("malformed salt param")?;
        let k = &pair[..eq];
        let v = &pair[eq + 1..];
        match k {
            "expires" => {
                if expires.is_some() {
                    return Err("duplicate expires");
                }
                expires = Some(v.parse::<i64>().map_err(|_| "bad expires")?);
            }
            "h" => {
                if h.is_some() {
                    return Err("duplicate h");
                }
                h = Some(v);
            }
            "i" => {
                if ip_h.is_some() {
                    return Err("duplicate i");
                }
                ip_h = Some(v);
            }
            _ => {}
        }
    }

    Ok(SaltParams {
        expires: expires.ok_or("missing expires")?,
        h: h.ok_or("missing h")?,
        i: ip_h.ok_or("missing i")?,
    })
}

/// Verify an ALTCHA v1 POST body (either `application/x-www-form-urlencoded` or raw `application/json`).
pub fn verify_post(
    body: &[u8],
    is_json_ct: bool,
    secret: &[u8],
    host: &str,
    ip: &str,
    now_unix: i64,
    maxnumber: u64,
) -> Result<VerifiedPayload, &'static str> {
    if secret.is_empty() || body.is_empty() || body.len() > MAX_BODY_BYTES {
        return Err("invalid body size or secret");
    }

    let (json_bytes, clean_target) = if is_json_ct {
        (body.to_vec(), "/".to_string())
    } else {
        let mut payload_b64: Option<Vec<u8>> = None;
        let mut target_val: Option<String> = None;
        let mut target_sig: Option<String> = None;

        for pair in body.split(|&b| b == b'&') {
            if pair.is_empty() {
                continue;
            }
            let eq = match pair.iter().position(|&b| b == b'=') {
                Some(p) => p,
                None => return Err("malformed form field"),
            };
            let k = percent_decode(&pair[..eq])?;
            let v = percent_decode(&pair[eq + 1..])?;
            match k.as_slice() {
                b"payload" => {
                    if payload_b64.is_some() {
                        return Err("duplicate payload field");
                    }
                    payload_b64 = Some(v);
                }
                b"target" => {
                    if target_val.is_some() {
                        return Err("duplicate target field");
                    }
                    target_val = Some(String::from_utf8(v).map_err(|_| "non-utf8 target")?);
                }
                b"target_sig" => {
                    if target_sig.is_some() {
                        return Err("duplicate target_sig field");
                    }
                    target_sig = Some(String::from_utf8(v).map_err(|_| "non-utf8 target_sig")?);
                }
                _ => {}
            }
        }

        let b64_raw = payload_b64.ok_or("missing payload")?;
        let decoded = b64::decode_strict(&b64_raw)?;

        let tgt = target_val.ok_or("missing target")?;
        let sig = target_sig.ok_or("missing target_sig")?;
        if !validate_safe_target(&tgt) || !is_lower_hex64(&sig) {
            return Err("invalid target or target_sig");
        }
        let expected_tsig = sign_target(secret, &tgt);
        if !ct_eq(expected_tsig.as_bytes(), sig.as_bytes()) {
            return Err("target signature mismatch");
        }
        (decoded, tgt)
    };

    let obj = json::parse_flat_object(&json_bytes)?;

    let algorithm = match obj.get("algorithm") {
        Some(JsonVal::Str(s)) => s.as_str(),
        _ => return Err("missing algorithm"),
    };
    if algorithm != "SHA-256" {
        return Err("unsupported algorithm");
    }

    let challenge = match obj.get("challenge") {
        Some(JsonVal::Str(s)) if is_lower_hex64(s) => s.as_str(),
        _ => return Err("invalid challenge"),
    };
    let salt = match obj.get("salt") {
        Some(JsonVal::Str(s)) if !s.is_empty() && s.len() <= 256 => s.as_str(),
        _ => return Err("invalid salt"),
    };
    let signature = match obj.get("signature") {
        Some(JsonVal::Str(s)) if is_lower_hex64(s) => s.as_str(),
        _ => return Err("invalid signature"),
    };
    let number = match obj.get("number") {
        Some(JsonVal::Int(n)) if *n >= 0 && (*n as u64) <= maxnumber => *n as u64,
        _ => return Err("invalid or out-of-range number"),
    };
    if let Some(took) = obj.get("took") {
        if !matches!(took, JsonVal::Int(_)) {
            return Err("invalid took field");
        }
    }

    let sp = parse_salt_params(salt)?;
    if now_unix > sp.expires.saturating_add(EXPIRES_SKEW_SECS) {
        return Err("challenge expired");
    }
    if sp.expires > now_unix.saturating_add(86400) {
        return Err("challenge expiry unreasonably far");
    }

    let expected_h = short_hash8_hex(host.as_bytes());
    let expected_i = short_hash8_hex(ip_class(ip).as_bytes());
    if !ct_eq(sp.h.as_bytes(), expected_h.as_bytes()) {
        return Err("host mismatch");
    }
    if !ct_eq(sp.i.as_bytes(), expected_i.as_bytes()) {
        return Err("ip class mismatch");
    }

    let mut preimage = Vec::with_capacity(salt.len() + 24);
    preimage.extend_from_slice(salt.as_bytes());
    preimage.extend_from_slice(number.to_string().as_bytes());
    let expected_challenge = to_hex(&sha256(&preimage));
    if !ct_eq(expected_challenge.as_bytes(), challenge.as_bytes()) {
        return Err("challenge mismatch");
    }

    let expected_sig = to_hex(&hmac_sha256(secret, challenge.as_bytes()));
    if !ct_eq(expected_sig.as_bytes(), signature.as_bytes()) {
        return Err("signature mismatch");
    }

    let ch_hash = sha256(challenge.as_bytes());
    let challenge_hash_32hex = to_hex(&ch_hash[..16]);

    Ok(VerifiedPayload {
        challenge_hash_32hex,
        expires_unix: sp.expires,
        clean_target,
    })
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn js_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\x27"),
            b'"' => out.push_str("\\x22"),
            b'<' => out.push_str("\\x3c"),
            b'>' => out.push_str("\\x3e"),
            b'&' => out.push_str("\\x26"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{:02x}", b)),
        }
    }
    out
}

/// Render self-hosted, zero-CDN inline ALTCHA v1 HTML page using same-path `?__lha=` endpoints.
pub fn render_page(
    action_path: &str,
    target: &str,
    target_sig_hex: &str,
    invisible: bool,
) -> Result<String, &'static str> {
    if !validate_safe_target(action_path)
        || !validate_safe_target(target)
        || !is_lower_hex64(target_sig_hex)
    {
        return Err("invalid render parameters");
    }

    let path_only = match action_path.find('?') {
        Some(q) => &action_path[..q],
        None => action_path,
    };
    let html_action = html_escape(&format!("{}?__lha=verify", path_only));
    let js_challenge_url = js_escape(&format!("{}?__lha=challenge", path_only));
    let html_target = html_escape(target);
    let auto_flag = if invisible { "true" } else { "false" };

    Ok(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Verification Required</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#f7f8fa;color:#111;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}}
.card{{background:#fff;border:1px solid #e2e6ec;border-radius:12px;padding:28px;max-width:380px;width:92%;box-shadow:0 4px 16px rgba(0,0,0,.06)}}
h1{{font-size:18px;margin:0 0 8px}}
p{{font-size:14px;color:#555;margin:0 0 18px}}
.box{{display:flex;align-items:center;gap:12px;border:1px solid #cfd6df;border-radius:8px;padding:12px 14px;background:#fafbfc}}
button{{background:#111;color:#fff;border:0;border-radius:6px;padding:8px 16px;font-size:14px;cursor:pointer}}
button:disabled{{opacity:.55;cursor:wait}}
#status{{font-size:13px;color:#333}}
</style>
</head>
<body>
<div class="card">
<h1>Checking your browser</h1>
<p>Complete this quick privacy-friendly verification to continue.</p>
<form id="altcha-form" method="POST" action="{html_action}">
<input type="hidden" name="target" value="{html_target}">
<input type="hidden" name="target_sig" value="{target_sig_hex}">
<input type="hidden" name="payload" id="payload" value="">
<div class="box">
<button type="button" id="solve">Verify I am human</button>
<span id="status">Ready</span>
</div>
</form>
</div>
<script>
(function(){{
var CHALLENGE_URL='{js_challenge_url}';
var AUTO={auto_flag};
var btn=document.getElementById('solve');
var st=document.getElementById('status');
var form=document.getElementById('altcha-form');
var payloadEl=document.getElementById('payload');
function hex(buf){{var a=new Uint8Array(buf),s='';for(var i=0;i<a.length;i++)s+=(a[i]<16?'0':'')+a[i].toString(16);return s;}}
async function solveDirect(c){{
var enc=new TextEncoder(),t0=Date.now();
for(var n=0;n<=c.maxnumber;n++){{
var d=await crypto.subtle.digest('SHA-256',enc.encode(c.salt+n));
if(hex(d)===c.challenge)return{{number:n,took:Date.now()-t0}};
if((n&255)===0)await new Promise(function(r){{setTimeout(r,0);}});
}}
throw new Error('not found');
}}
function solveWithWorker(c){{
return new Promise(function(resolve,reject){{
try{{
var src="self.onmessage=async function(e){{var c=e.data,enc=new TextEncoder(),t0=Date.now();function hx(b){{var a=new Uint8Array(b),s='';for(var i=0;i<a.length;i++)s+=(a[i]<16?'0':'')+a[i].toString(16);return s;}}for(var n=0;n<=c.maxnumber;n++){{var d=await crypto.subtle.digest('SHA-256',enc.encode(c.salt+n));if(hx(d)===c.challenge){{self.postMessage({{ok:true,number:n,took:Date.now()-t0}});return;}}}}self.postMessage({{ok:false}});}};";
var u=URL.createObjectURL(new Blob([src],{{type:'text/javascript'}}));
var w=new Worker(u);
w.onmessage=function(e){{w.terminate();URL.revokeObjectURL(u);if(e.data&&e.data.ok)resolve(e.data);else reject(new Error('not found'));}};
w.onerror=function(){{w.terminate();URL.revokeObjectURL(u);solveDirect(c).then(resolve,reject);}};
w.postMessage(c);
}}catch(_e){{solveDirect(c).then(resolve,reject);}}
}});
}}
async function run(){{
btn.disabled=true;st.textContent='Verifying...';
try{{
var res=await fetch(CHALLENGE_URL,{{cache:'no-store'}});
if(!res.ok)throw new Error('HTTP '+res.status);
var c=await res.json();
var ans=await solveWithWorker(c);
var obj={{algorithm:c.algorithm,challenge:c.challenge,number:ans.number,salt:c.salt,signature:c.signature,took:ans.took}};
payloadEl.value=btoa(JSON.stringify(obj));
st.textContent='Verified';
form.submit();
}}catch(e){{
btn.disabled=false;st.textContent='Failed, click to retry';
}}
}}
btn.addEventListener('click',run);
if(AUTO){{if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',run);else run();}}
}})();
</script>
</body>
</html>
"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64_encode(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                T[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn url_enc(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            if matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    }

    #[test]
    fn full_altcha_v1_roundtrip_and_tamper_rejection() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let host = "example.com";
        let ip = "203.0.113.42";
        let now = 1_700_000_000i64;
        let mut rand24 = [0x11u8; 24];
        rand24[16..24].copy_from_slice(&42u64.to_le_bytes());

        let chal_json = create_challenge(secret, host, ip, now, 600, 1000, &rand24).unwrap();
        let parsed = json::parse_flat_object(chal_json.as_bytes()).unwrap();
        let salt = match parsed.get("salt").unwrap() {
            JsonVal::Str(s) => s.clone(),
            _ => panic!(),
        };
        let challenge = match parsed.get("challenge").unwrap() {
            JsonVal::Str(s) => s.clone(),
            _ => panic!(),
        };
        let signature = match parsed.get("signature").unwrap() {
            JsonVal::Str(s) => s.clone(),
            _ => panic!(),
        };

        let target = "/blog/post?p=7";
        let tsig = sign_target(secret, target);
        let payload_json = format!(
            "{{\"algorithm\":\"SHA-256\",\"challenge\":\"{}\",\"number\":42,\"salt\":\"{}\",\"signature\":\"{}\",\"took\":5}}",
            challenge, salt, signature
        );
        let form = format!(
            "target={}&target_sig={}&payload={}",
            url_enc(target),
            tsig,
            url_enc(&b64_encode(payload_json.as_bytes()))
        );

        let v = verify_post(form.as_bytes(), false, secret, host, ip, now + 10, 1000).unwrap();
        assert_eq!(v.clean_target, target);
        assert_eq!(v.challenge_hash_32hex.len(), 32);

        // Wrong host rejected
        assert!(verify_post(
            form.as_bytes(),
            false,
            secret,
            "evil.com",
            ip,
            now + 10,
            1000
        )
        .is_err());
        // Wrong IP class rejected
        assert!(verify_post(
            form.as_bytes(),
            false,
            secret,
            host,
            "198.51.100.1",
            now + 10,
            1000
        )
        .is_err());
        // Same /24 IP class accepted (matches BotChallenge cookie policy)
        assert!(verify_post(
            form.as_bytes(),
            false,
            secret,
            host,
            "203.0.113.99",
            now + 10,
            1000
        )
        .is_ok());
        // Expired past 60s skew rejected
        assert!(verify_post(form.as_bytes(), false, secret, host, ip, now + 661, 1000).is_err());
        // Within 60s skew accepted
        assert!(verify_post(form.as_bytes(), false, secret, host, ip, now + 660, 1000).is_ok());
        // Open redirect / control-char targets rejected
        assert!(!validate_safe_target("//evil.com"));
        assert!(!validate_safe_target("/\t/evil.com"));
        assert!(!validate_safe_target("/a/../b"));
        assert!(!validate_safe_target("/a\r\nb"));
        assert!(!validate_safe_target("/a\x01b"));
        assert!(!validate_safe_target("/a\x7fb"));
        assert!(!validate_safe_target("/a?x=\\"));
        assert!(validate_safe_target("/blog/post?a=1"));
    }

    #[test]
    fn render_page_escapes_and_uses_same_path_query() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let target = "/blog/a'b?x=1";
        let tsig = sign_target(secret, target);
        let html = render_page("/blog/a'b", target, &tsig, true).unwrap();
        assert!(html.contains("id=\"altcha-form\""));
        assert!(html.contains("?__lha=verify"));
        assert!(html.contains("?__lha=challenge"));
        assert!(html.contains("var AUTO=true;"));
        assert!(!html.contains("cdn.jsdelivr.net"));
        assert!(html.contains("\\x27"));
    }
}
