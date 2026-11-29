//! Pure-std zero-dependency Rust security core for LiteHTTPD (`staticlib`).
//!
//! All FFI entrypoints wrap execution in `std::panic::catch_unwind` and use
//! caller-provided buffers so no Rust panic or heap allocation crosses the FFI
//! boundary into OLS.

mod altcha;
mod b64;
mod json;
mod sha256;

use std::panic::catch_unwind;
use std::slice;

pub const LHT_RS_OK: i32 = 0;
pub const LHT_RS_ERR_ARG: i32 = -1;
pub const LHT_RS_ERR_BUF: i32 = -2;
pub const LHT_RS_ERR_VERIFY: i32 = -3;
pub const LHT_RS_ERR_PANIC: i32 = -99;

#[repr(C)]
pub struct LhtAltchaVerifyOut {
    pub challenge_hash_hex: [u8; 33],
    pub expires_unix: i64,
    pub clean_target: [u8; 2048],
    pub clean_target_len: usize,
}

unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(LHT_RS_ERR_ARG);
    }
    Ok(slice::from_raw_parts(ptr, len))
}

unsafe fn write_c_buf(src: &[u8], dst: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
    if dst.is_null() || cap == 0 || src.len() + 1 > cap {
        return LHT_RS_ERR_BUF;
    }
    core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
    *dst.add(src.len()) = 0;
    if !out_len.is_null() {
        *out_len = src.len();
    }
    LHT_RS_OK
}

#[no_mangle]
pub extern "C" fn lht_rs_abi_version() -> u32 {
    1
}

/// # Safety
/// Caller must pass valid pointers for the declared lengths and output buffer.
#[no_mangle]
pub unsafe extern "C" fn lht_altcha_create_challenge(
    secret_ptr: *const u8,
    secret_len: usize,
    host_ptr: *const u8,
    host_len: usize,
    ip_ptr: *const u8,
    ip_len: usize,
    now_unix: i64,
    ttl_secs: i64,
    maxnumber: u64,
    rand24_ptr: *const u8,
    out_json: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let res = catch_unwind(|| unsafe {
        if rand24_ptr.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let secret = match slice_from_raw(secret_ptr, secret_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let host_b = match slice_from_raw(host_ptr, host_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let ip_b = match slice_from_raw(ip_ptr, ip_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let host = match core::str::from_utf8(host_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        let ip = match core::str::from_utf8(ip_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        let mut rand24 = [0u8; 24];
        core::ptr::copy_nonoverlapping(rand24_ptr, rand24.as_mut_ptr(), 24);

        match altcha::create_challenge(secret, host, ip, now_unix, ttl_secs, maxnumber, &rand24) {
            Ok(json) => write_c_buf(json.as_bytes(), out_json, out_cap, out_len),
            Err(_) => LHT_RS_ERR_ARG,
        }
    });
    res.unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid pointers for the declared lengths and output buffer.
#[no_mangle]
pub unsafe extern "C" fn lht_altcha_sign_target(
    secret_ptr: *const u8,
    secret_len: usize,
    target_ptr: *const u8,
    target_len: usize,
    out_sig_hex: *mut u8,
    out_cap: usize,
) -> i32 {
    let res = catch_unwind(|| unsafe {
        let secret = match slice_from_raw(secret_ptr, secret_len) {
            Ok(s) if !s.is_empty() => s,
            _ => return LHT_RS_ERR_ARG,
        };
        let target_b = match slice_from_raw(target_ptr, target_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let target = match core::str::from_utf8(target_b) {
            Ok(s) if altcha::validate_safe_target(s) => s,
            _ => return LHT_RS_ERR_ARG,
        };
        let sig = altcha::sign_target(secret, target);
        write_c_buf(sig.as_bytes(), out_sig_hex, out_cap, core::ptr::null_mut())
    });
    res.unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid pointers for the declared lengths and output struct.
#[no_mangle]
pub unsafe extern "C" fn lht_altcha_verify_post(
    body_ptr: *const u8,
    body_len: usize,
    is_json_ct: i32,
    secret_ptr: *const u8,
    secret_len: usize,
    host_ptr: *const u8,
    host_len: usize,
    ip_ptr: *const u8,
    ip_len: usize,
    now_unix: i64,
    maxnumber: u64,
    out: *mut LhtAltchaVerifyOut,
) -> i32 {
    let res = catch_unwind(|| unsafe {
        if out.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let body = match slice_from_raw(body_ptr, body_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let secret = match slice_from_raw(secret_ptr, secret_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let host_b = match slice_from_raw(host_ptr, host_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let ip_b = match slice_from_raw(ip_ptr, ip_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let host = match core::str::from_utf8(host_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        let ip = match core::str::from_utf8(ip_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };

        let verified =
            match altcha::verify_post(body, is_json_ct != 0, secret, host, ip, now_unix, maxnumber)
            {
                Ok(v) => v,
                Err(_) => return LHT_RS_ERR_VERIFY,
            };

        let o = &mut *out;
        o.challenge_hash_hex = [0u8; 33];
        let hb = verified.challenge_hash_32hex.as_bytes();
        if hb.len() != 32 {
            return LHT_RS_ERR_VERIFY;
        }
        o.challenge_hash_hex[..32].copy_from_slice(hb);
        o.expires_unix = verified.expires_unix;

        let tb = verified.clean_target.as_bytes();
        if tb.len() + 1 > o.clean_target.len() {
            return LHT_RS_ERR_BUF;
        }
        o.clean_target[..tb.len()].copy_from_slice(tb);
        o.clean_target[tb.len()] = 0;
        o.clean_target_len = tb.len();
        LHT_RS_OK
    });
    res.unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid pointers for the declared lengths and output buffer.
#[no_mangle]
pub unsafe extern "C" fn lht_altcha_render_page(
    action_path_ptr: *const u8,
    action_path_len: usize,
    target_ptr: *const u8,
    target_len: usize,
    target_sig_ptr: *const u8,
    target_sig_len: usize,
    invisible: i32,
    out_html: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let res = catch_unwind(|| unsafe {
        let path_b = match slice_from_raw(action_path_ptr, action_path_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let tgt_b = match slice_from_raw(target_ptr, target_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let sig_b = match slice_from_raw(target_sig_ptr, target_sig_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let path = match core::str::from_utf8(path_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        let tgt = match core::str::from_utf8(tgt_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        let sig = match core::str::from_utf8(sig_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        match altcha::render_page(path, tgt, sig, invisible != 0) {
            Ok(html) => write_c_buf(html.as_bytes(), out_html, out_cap, out_len),
            Err(_) => LHT_RS_ERR_ARG,
        }
    });
    res.unwrap_or(LHT_RS_ERR_PANIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_abi_version() {
        assert_eq!(lht_rs_abi_version(), 1);
    }
}
