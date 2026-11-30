//! Pure-std zero-dependency Rust security core for LiteHTTPD (`staticlib`).
//!
//! All FFI entrypoints wrap execution in `std::panic::catch_unwind` and use
//! caller-provided buffers so no Rust panic or heap allocation crosses the FFI
//! boundary into OLS.

mod altcha;
mod auth;
mod b64;
mod botchallenge;
mod esi;
mod esi_http;
mod expr;
#[cfg(test)]
mod fuzz_tests;
mod json;
mod sha256;

use std::panic::{catch_unwind, AssertUnwindSafe};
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
    3
}

/// Validate an Apache `ap_expr` byte slice using the exact same parser used by
/// `lht_expr_parse` at runtime (heap-allocated IR to avoid placing ~12 KiB on
/// caller stacks).
pub fn validate_expr(input: &[u8]) -> Result<(), i32> {
    let mut ir = Box::new(expr::LhtExprIr {
        nodes: [expr::LhtExprIrNode::ZERO; expr::LHT_EXPR_MAX_NODES],
        str_pool: [0u8; expr::LHT_EXPR_STR_POOL_CAP],
        root: expr::LHT_EXPR_NODE_NONE,
        node_count: 0,
        str_used: 0,
    });
    expr::parse_expr(input, &mut ir)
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

/* ── Wave 2A: ESI FFI entrypoints ─────────────────────────────────── */

pub type LhtEsiEmitCb =
    Option<unsafe extern "C" fn(*mut core::ffi::c_void, *const u8, usize) -> i32>;
pub type LhtEsiIncludeCb =
    Option<unsafe extern "C" fn(*mut core::ffi::c_void, *const u8, usize) -> i32>;

/// # Safety
/// Caller must pass valid pointer/length pair.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_content_has_tags(data_ptr: *const u8, len: usize) -> i32 {
    catch_unwind(|| unsafe {
        match slice_from_raw(data_ptr, len) {
            Ok(s) => i32::from(esi::content_has_tags(s)),
            Err(_) => 0,
        }
    })
    .unwrap_or(0)
}

/// # Safety
/// Caller must pass valid pointer/length pairs.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_should_process(
    ct_ptr: *const u8,
    ct_len: usize,
    ce_ptr: *const u8,
    ce_len: usize,
) -> i32 {
    catch_unwind(|| unsafe {
        let ct = match slice_from_raw(ct_ptr, ct_len) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        let ce = match slice_from_raw(ce_ptr, ce_len) {
            Ok(s) => s,
            Err(_) => &[],
        };
        i32::from(esi::should_process(ct, ce))
    })
    .unwrap_or(0)
}

/// # Safety
/// Caller must pass valid pointer/length pair.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_dyn_uri_valid(uri_ptr: *const u8, uri_len: usize) -> i32 {
    catch_unwind(|| unsafe {
        match slice_from_raw(uri_ptr, uri_len) {
            Ok(s) => i32::from(esi::dyn_uri_valid(s)),
            Err(_) => 0,
        }
    })
    .unwrap_or(0)
}

/// # Safety
/// `nonce_ptr` must point to 8 readable bytes and `out_ph` to 16 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_format_placeholder(
    nonce_ptr: *const u8,
    idx: i32,
    out_ph: *mut u8,
) -> i32 {
    catch_unwind(|| unsafe {
        if nonce_ptr.is_null() || out_ph.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let mut nonce = [0u8; esi::ESI_PH_NONCE_LEN];
        core::ptr::copy_nonoverlapping(nonce_ptr, nonce.as_mut_ptr(), esi::ESI_PH_NONCE_LEN);
        match esi::format_placeholder(&nonce, idx) {
            Some(ph) => {
                core::ptr::copy_nonoverlapping(ph.as_ptr(), out_ph, esi::ESI_PH_LEN);
                LHT_RS_OK
            }
            None => LHT_RS_ERR_ARG,
        }
    })
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `nonce_ptr` must point to 8 readable bytes and `at_ptr` to `at_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_match_placeholder(
    nonce_ptr: *const u8,
    at_ptr: *const u8,
    at_len: usize,
) -> i32 {
    catch_unwind(|| unsafe {
        if nonce_ptr.is_null() || at_ptr.is_null() || at_len < esi::ESI_PH_LEN {
            return -1;
        }
        let mut nonce = [0u8; esi::ESI_PH_NONCE_LEN];
        core::ptr::copy_nonoverlapping(nonce_ptr, nonce.as_mut_ptr(), esi::ESI_PH_NONCE_LEN);
        let at = slice::from_raw_parts(at_ptr, at_len);
        esi::match_placeholder(&nonce, at).unwrap_or(-1)
    })
    .unwrap_or(-1)
}

/// # Safety
/// Caller must pass valid pointers for input, vars, and output buffer.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_substitute_vars(
    input_ptr: *const u8,
    input_len: usize,
    vars_ptr: *const esi::LhtEsiVars,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if out_buf.is_null() || out_cap == 0 || out_len.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let input = match slice_from_raw(input_ptr, input_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let out = slice::from_raw_parts_mut(out_buf, out_cap);
        let vars_ref = if vars_ptr.is_null() {
            None
        } else {
            Some(&*vars_ptr)
        };
        let written = esi::substitute_vars(
            input,
            |name| {
                let v = vars_ref?;
                let (ptr, len) = if name.eq_ignore_ascii_case(b"HTTP_USER_AGENT") {
                    (v.user_agent, v.user_agent_len)
                } else if name.eq_ignore_ascii_case(b"HTTP_COOKIE") {
                    (v.cookie, v.cookie_len)
                } else if name.eq_ignore_ascii_case(b"HTTP_REFERER") {
                    (v.referer, v.referer_len)
                } else if name.eq_ignore_ascii_case(b"HTTP_HOST") {
                    (v.host, v.host_len)
                } else if name.eq_ignore_ascii_case(b"QUERY_STRING") {
                    (v.query_string, v.query_string_len)
                } else if name.eq_ignore_ascii_case(b"REQUEST_METHOD") {
                    (v.request_method, v.request_method_len)
                } else if name.eq_ignore_ascii_case(b"REMOTE_ADDR") {
                    (v.remote_addr, v.remote_addr_len)
                } else {
                    return None;
                };
                if ptr.is_null() {
                    None
                } else {
                    Some(slice::from_raw_parts(ptr, len))
                }
            },
            out,
        );
        *out_len = written;
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid state, hold buffer, input slice, callbacks, and output consumed pointer.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lht_esi_process_chunk(
    st_ptr: *mut esi::LhtEsiState,
    hold_buf: *mut u8,
    hold_cap: usize,
    hold_len_ptr: *mut usize,
    input_ptr: *const u8,
    input_len: usize,
    max_emit: usize,
    emit_cb: LhtEsiEmitCb,
    include_cb: LhtEsiIncludeCb,
    user: *mut core::ffi::c_void,
    out_consumed: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if st_ptr.is_null()
            || hold_buf.is_null()
            || hold_len_ptr.is_null()
            || out_consumed.is_null()
        {
            return LHT_RS_ERR_ARG;
        }
        let emit_fn = match emit_cb {
            Some(f) => f,
            None => return LHT_RS_ERR_ARG,
        };
        let input = match slice_from_raw(input_ptr, input_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let st = &mut *st_ptr;
        let hold = slice::from_raw_parts_mut(hold_buf, hold_cap);
        let hold_len = &mut *hold_len_ptr;

        let res = esi::process_chunk(
            st,
            hold,
            hold_len,
            input,
            max_emit,
            |bytes| {
                let rc = emit_fn(user, bytes.as_ptr(), bytes.len());
                if rc == LHT_RS_OK {
                    Ok(())
                } else {
                    Err(rc)
                }
            },
            |src| {
                if let Some(inc_fn) = include_cb {
                    let rc = inc_fn(user, src.as_ptr(), src.len());
                    if rc == LHT_RS_OK {
                        Ok(())
                    } else {
                        Err(rc)
                    }
                } else {
                    Ok(())
                }
            },
        );
        match res {
            Ok(consumed) => {
                *out_consumed = consumed;
                LHT_RS_OK
            }
            Err(code) => {
                *out_consumed = 0;
                code
            }
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid nonce, hold slice, and output pointers.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_dyn_splice_calc(
    nonce_ptr: *const u8,
    idx: i32,
    hold_ptr: *const u8,
    hold_len: usize,
    body_len: usize,
    out_matches: *mut usize,
    out_cap: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if nonce_ptr.is_null() || out_matches.is_null() || out_cap.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let hold = match slice_from_raw(hold_ptr, hold_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut nonce = [0u8; esi::ESI_PH_NONCE_LEN];
        core::ptr::copy_nonoverlapping(nonce_ptr, nonce.as_mut_ptr(), esi::ESI_PH_NONCE_LEN);
        let (matches, cap) = match esi::dyn_splice_calc(&nonce, idx, hold, body_len) {
            Ok(v) => v,
            Err(code) => return code,
        };
        *out_matches = matches;
        *out_cap = cap;
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid nonce, hold, body, and caller-owned output buffer.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lht_esi_dyn_splice(
    nonce_ptr: *const u8,
    idx: i32,
    hold_ptr: *const u8,
    hold_len: usize,
    body_ptr: *const u8,
    body_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if nonce_ptr.is_null() || out_buf.is_null() || out_len.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let hold = match slice_from_raw(hold_ptr, hold_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let body = match slice_from_raw(body_ptr, body_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut nonce = [0u8; esi::ESI_PH_NONCE_LEN];
        core::ptr::copy_nonoverlapping(nonce_ptr, nonce.as_mut_ptr(), esi::ESI_PH_NONCE_LEN);
        let out = slice::from_raw_parts_mut(out_buf, out_cap);
        *out_len = esi::dyn_splice_into(&nonce, idx, hold, body, out);
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid nonce, mutable buffer, and output length pointer.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_dyn_strip_remaining(
    nonce_ptr: *const u8,
    buf_ptr: *mut u8,
    len: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if nonce_ptr.is_null() || out_len.is_null() {
            return LHT_RS_ERR_ARG;
        }
        if len == 0 {
            *out_len = 0;
            return LHT_RS_OK;
        }
        if buf_ptr.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let mut nonce = [0u8; esi::ESI_PH_NONCE_LEN];
        core::ptr::copy_nonoverlapping(nonce_ptr, nonce.as_mut_ptr(), esi::ESI_PH_NONCE_LEN);
        let buf = slice::from_raw_parts_mut(buf_ptr, len);
        *out_len = esi::dyn_strip_remaining_in_place(&nonce, buf);
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/* ── Wave 2B: Pure-std Rust ap_expr parser FFI ──────────────────────────── */

/// # Safety
/// Caller must pass a valid input slice (may be empty) and non-null `out` IR buffer.
#[no_mangle]
pub unsafe extern "C" fn lht_expr_parse(
    input_ptr: *const u8,
    input_len: usize,
    out: *mut expr::LhtExprIr,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if out.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let input = match slice_from_raw(input_ptr, input_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        match expr::parse_expr(input, &mut *out) {
            Ok(()) => LHT_RS_OK,
            Err(code) => code,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/* ── Wave 3A: Unified crypto & Basic Auth / htpasswd FFI ────────────────── */

/// # Safety
/// `out` must point to a writable 32-byte buffer; `data` may be NULL only when `len == 0`.
#[no_mangle]
pub unsafe extern "C" fn lht_sha256(data: *const u8, len: usize, out: *mut u8) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if out.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let s = match slice_from_raw(data, len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let digest = sha256::sha256(s);
        core::ptr::copy_nonoverlapping(digest.as_ptr(), out, 32);
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `out` must point to a writable 32-byte buffer; input pointers may be NULL only when len == 0.
#[no_mangle]
pub unsafe extern "C" fn lht_hmac_sha256(
    key: *const u8,
    key_len: usize,
    msg: *const u8,
    msg_len: usize,
    out: *mut u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if out.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let k = match slice_from_raw(key, key_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let m = match slice_from_raw(msg, msg_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut digest = sha256::hmac_sha256(k, m);
        core::ptr::copy_nonoverlapping(digest.as_ptr(), out, 32);
        sha256::zeroize_slice(&mut digest);
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `a` and `b` must be valid for `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn lht_ct_eq(a: *const u8, b: *const u8, len: usize) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let sa = match slice_from_raw(a, len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sb = match slice_from_raw(b, len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if sha256::ct_eq(sa, sb) {
            1
        } else {
            0
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `salt` may be NULL only when `salt_len == 0`.
#[no_mangle]
pub unsafe extern "C" fn lht_fnv1a_pow_ok(
    salt: *const u8,
    salt_len: usize,
    nonce: u32,
    difficulty: i32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let s = match slice_from_raw(salt, salt_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if sha256::fnv1a_pow_ok(s, nonce, difficulty) {
            1
        } else {
            0
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid output buffers (`user_cap > 0`, `pass_cap > 0`).
/// On any failure or panic, both output buffers are zeroized. Caller must wipe
/// `pass_out` after use.
#[no_mangle]
pub unsafe extern "C" fn lht_auth_parse_basic(
    hdr: *const u8,
    hdr_len: usize,
    user_out: *mut u8,
    user_cap: usize,
    user_len: *mut usize,
    pass_out: *mut u8,
    pass_cap: usize,
    pass_len: *mut usize,
) -> i32 {
    let rc = catch_unwind(AssertUnwindSafe(|| unsafe {
        if !user_len.is_null() {
            *user_len = 0;
        }
        if !pass_len.is_null() {
            *pass_len = 0;
        }
        if user_out.is_null() || pass_out.is_null() || user_cap == 0 || pass_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let h = match slice_from_raw(hdr, hdr_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let ubuf = slice::from_raw_parts_mut(user_out, user_cap);
        let pbuf = slice::from_raw_parts_mut(pass_out, pass_cap);
        match auth::parse_basic_auth(h, ubuf, pbuf) {
            Ok((ul, pl)) => {
                if !user_len.is_null() {
                    *user_len = ul;
                }
                if !pass_len.is_null() {
                    *pass_len = pl;
                }
                LHT_RS_OK
            }
            Err(code) => {
                sha256::zeroize_slice(ubuf);
                sha256::zeroize_slice(pbuf);
                code
            }
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC);

    if rc != LHT_RS_OK {
        if !user_out.is_null() && user_cap > 0 {
            sha256::zeroize_slice(slice::from_raw_parts_mut(user_out, user_cap));
        }
        if !pass_out.is_null() && pass_cap > 0 {
            sha256::zeroize_slice(slice::from_raw_parts_mut(pass_out, pass_cap));
        }
        if !user_len.is_null() {
            *user_len = 0;
        }
        if !pass_len.is_null() {
            *pass_len = 0;
        }
    }
    rc
}

/// # Safety
/// Input pointers may be NULL only when their paired lengths are 0.
#[no_mangle]
pub unsafe extern "C" fn lht_htpasswd_verify_apr1(
    hash: *const u8,
    hash_len: usize,
    pass: *const u8,
    pass_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let h = match slice_from_raw(hash, hash_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let p = match slice_from_raw(pass, pass_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        auth::verify_apr1(h, p)
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Input pointers may be NULL only when their paired lengths are 0.
#[no_mangle]
pub unsafe extern "C" fn lht_htpasswd_verify_sha1(
    hash: *const u8,
    hash_len: usize,
    pass: *const u8,
    pass_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let h = match slice_from_raw(hash, hash_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let p = match slice_from_raw(pass, pass_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        auth::verify_sha1(h, p)
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `hash` may be NULL only when `hash_len == 0`; output pointers may be NULL.
#[no_mangle]
pub unsafe extern "C" fn lht_htpasswd_parse_cost(
    hash: *const u8,
    hash_len: usize,
    out_bcrypt_cost: *mut i32,
    out_shacrypt_rounds: *mut i64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_bcrypt_cost.is_null() {
            *out_bcrypt_cost = -1;
        }
        if !out_shacrypt_rounds.is_null() {
            *out_shacrypt_rounds = -1;
        }
        let h = match slice_from_raw(hash, hash_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if !out_bcrypt_cost.is_null() {
            *out_bcrypt_cost = auth::parse_bcrypt_cost(h);
        }
        if !out_shacrypt_rounds.is_null() {
            *out_shacrypt_rounds = auth::parse_shacrypt_rounds(h);
        }
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/* ── Wave 3B: Pure-std Rust BotChallenge parser, signer & safe renderer ── */

/// # Safety
/// Output buffer must be valid for `out_cap` bytes; input may be NULL only when `raw_len == 0`.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_normalize_host(
    raw: *const u8,
    raw_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let r = match slice_from_raw(raw, raw_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        let n = botchallenge::normalize_host(r, dst);
        if !out_len.is_null() {
            *out_len = n;
        }
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Pointers must match their declared lengths; `out` must have `out_cap >= 18`.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_make_salt(
    secret: *const u8,
    secret_len: usize,
    ip: *const u8,
    ip_len: usize,
    host: *const u8,
    host_len: usize,
    difficulty: i32,
    bucket: i64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let sec = match slice_from_raw(secret, secret_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let ip_s = match slice_from_raw(ip, ip_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let host_s = match slice_from_raw(host, host_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        match botchallenge::make_salt(sec, ip_s, host_s, difficulty, bucket, dst) {
            Ok(n) => {
                if !out_len.is_null() {
                    *out_len = n;
                }
                LHT_RS_OK
            }
            Err(e) => e,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Pointers must match their declared lengths; `out` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_mint_cookie(
    secret: *const u8,
    secret_len: usize,
    ip: *const u8,
    ip_len: usize,
    host: *const u8,
    host_len: usize,
    difficulty: i32,
    exp_unix: i64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let sec = match slice_from_raw(secret, secret_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let ip_s = match slice_from_raw(ip, ip_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let host_s = match slice_from_raw(host, host_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        match botchallenge::mint_cookie(sec, ip_s, host_s, difficulty, exp_unix, dst) {
            Ok(n) => {
                if !out_len.is_null() {
                    *out_len = n;
                }
                LHT_RS_OK
            }
            Err(e) => e,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Input pointers may be NULL only when their paired lengths are 0.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_check_cookie(
    secret: *const u8,
    secret_len: usize,
    ip: *const u8,
    ip_len: usize,
    host: *const u8,
    host_len: usize,
    difficulty: i32,
    now_unix: i64,
    cookie: *const u8,
    cookie_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let sec = match slice_from_raw(secret, secret_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let ip_s = match slice_from_raw(ip, ip_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let host_s = match slice_from_raw(host, host_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let ck = match slice_from_raw(cookie, cookie_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        botchallenge::check_cookie(sec, ip_s, host_s, difficulty, now_unix, ck)
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_js_escape(
    input: *const u8,
    input_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let s = match slice_from_raw(input, input_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        match botchallenge::js_escape(s, dst) {
            Ok(n) => {
                if !out_len.is_null() {
                    *out_len = n;
                }
                LHT_RS_OK
            }
            Err(e) => e,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_build_challenge_page(
    uri: *const u8,
    uri_len: usize,
    salt: *const u8,
    salt_len: usize,
    difficulty: i32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let u = match slice_from_raw(uri, uri_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let s = match slice_from_raw(salt, salt_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        match botchallenge::build_challenge_page(u, s, difficulty, dst) {
            Ok(n) => {
                if !out_len.is_null() {
                    *out_len = n;
                }
                LHT_RS_OK
            }
            Err(e) => e,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_render_template(
    tpl: *const u8,
    tpl_len: usize,
    uri: *const u8,
    uri_len: usize,
    salt: *const u8,
    salt_len: usize,
    difficulty: i32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let t = match slice_from_raw(tpl, tpl_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let u = match slice_from_raw(uri, uri_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let s = match slice_from_raw(salt, salt_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        match botchallenge::render_template(t, u, s, difficulty, dst) {
            Ok(n) => {
                if !out_len.is_null() {
                    *out_len = n;
                }
                LHT_RS_OK
            }
            Err(e) => e,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_strip_lhc_from_qs(
    qs: *const u8,
    qs_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    had_key_out: *mut i32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if !had_key_out.is_null() {
            *had_key_out = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let q = match slice_from_raw(qs, qs_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        let (n, had) = botchallenge::strip_lhc_from_qs(q, dst);
        if !out_len.is_null() {
            *out_len = n;
        }
        if !had_key_out.is_null() {
            *had_key_out = if had { 1 } else { 0 };
        }
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_build_safe_target_uri(
    uri: *const u8,
    uri_len: usize,
    qs: *const u8,
    qs_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let u = match slice_from_raw(uri, uri_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let q = match slice_from_raw(qs, qs_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        let n = botchallenge::build_safe_target_uri(u, q, dst);
        if !out_len.is_null() {
            *out_len = n;
        }
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `qs` may be NULL only when `qs_len == 0`.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_find_pow_answer(qs: *const u8, qs_len: usize) -> i64 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        let q = match slice_from_raw(qs, qs_len) {
            Ok(v) => v,
            Err(_) => return -1,
        };
        botchallenge::find_pow_answer(q)
    }))
    .unwrap_or(-1)
}

/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_find_cookie(
    hdr: *const u8,
    hdr_len: usize,
    name: *const u8,
    name_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let h = match slice_from_raw(hdr, hdr_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let nm = match slice_from_raw(name, name_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        match botchallenge::find_cookie(h, nm, dst) {
            Ok(n) => {
                if !out_len.is_null() {
                    *out_len = n;
                }
                LHT_RS_OK
            }
            Err(e) => e,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_bc_xff_rightmost(
    xff: *const u8,
    xff_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        if out.is_null() || out_cap == 0 {
            return LHT_RS_ERR_ARG;
        }
        let x = match slice_from_raw(xff, xff_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let dst = slice::from_raw_parts_mut(out, out_cap);
        match botchallenge::xff_rightmost(x, dst) {
            Ok(n) => {
                if !out_len.is_null() {
                    *out_len = n;
                }
                LHT_RS_OK
            }
            Err(e) => e,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/* ── Wave 3C: Bounded incremental HTTP/1.1 + Chunked parser FFI ────────── */

/// # Safety
/// `st` must point to a valid writable `LhtEsiHttpState`.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_http_init(st: *mut esi_http::LhtEsiHttpState) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if st.is_null() {
            return LHT_RS_ERR_ARG;
        }
        (*st).init();
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// All non-null pointers must be valid for their declared capacities.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_http_feed(
    st: *mut esi_http::LhtEsiHttpState,
    scratch: *mut u8,
    scratch_cap: usize,
    input: *const u8,
    input_len: usize,
    body_out: *mut u8,
    body_cap: usize,
    err_buf: *mut u8,
    err_cap: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if st.is_null() || scratch.is_null() || body_out.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let inp = match slice_from_raw(input, input_len) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let sc = slice::from_raw_parts_mut(scratch, scratch_cap);
        let body = slice::from_raw_parts_mut(body_out, body_cap);
        let err = if !err_buf.is_null() && err_cap > 0 {
            slice::from_raw_parts_mut(err_buf, err_cap)
        } else {
            &mut []
        };
        esi_http::feed(&mut *st, sc, inp, body, err)
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `st` must be valid; `err_buf` may be NULL if `err_cap == 0`.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_http_finish(
    st: *mut esi_http::LhtEsiHttpState,
    saw_eof: i32,
    err_buf: *mut u8,
    err_cap: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if st.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let err = if !err_buf.is_null() && err_cap > 0 {
            slice::from_raw_parts_mut(err_buf, err_cap)
        } else {
            &mut []
        };
        esi_http::finish(&mut *st, saw_eof != 0, err)
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_abi_version() {
        assert_eq!(lht_rs_abi_version(), 3);
    }

    #[test]
    fn ffi_crypto_and_auth_roundtrip() {
        let mut out = [0u8; 32];
        let rc = unsafe { lht_sha256(b"abc".as_ptr(), 3, out.as_mut_ptr()) };
        assert_eq!(rc, LHT_RS_OK);
        assert_eq!(
            sha256::to_hex(&out),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // NULL with len==0 must succeed (empty SHA-256)
        assert_eq!(
            unsafe { lht_sha256(core::ptr::null(), 0, out.as_mut_ptr()) },
            LHT_RS_OK
        );
        assert_eq!(
            sha256::to_hex(&out),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // NULL with len>0 must return LHT_RS_ERR_ARG
        assert_eq!(
            unsafe { lht_sha256(core::ptr::null(), 1, out.as_mut_ptr()) },
            LHT_RS_ERR_ARG
        );

        let mut u = [0xAAu8; 32];
        let mut p = [0xBBu8; 32];
        let mut ul = 99usize;
        let mut pl = 99usize;
        // Failure must zero output buffers and reset lengths
        let bad = unsafe {
            lht_auth_parse_basic(
                b"Basic !!!".as_ptr(),
                9,
                u.as_mut_ptr(),
                u.len(),
                &mut ul,
                p.as_mut_ptr(),
                p.len(),
                &mut pl,
            )
        };
        assert_eq!(bad, LHT_RS_ERR_VERIFY);
        assert_eq!(ul, 0);
        assert_eq!(pl, 0);
        assert!(u.iter().all(|&b| b == 0));
        assert!(p.iter().all(|&b| b == 0));
    }
}
