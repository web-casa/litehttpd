//! Pure-std zero-dependency Rust security core for LiteHTTPD (`staticlib`).
//!
//! All FFI entrypoints wrap execution in `std::panic::catch_unwind` and use
//! caller-provided buffers so no Rust panic or heap allocation crosses the FFI
//! boundary into OLS.

pub mod aipolicy;
mod altcha;
mod auth;
pub mod b64;
mod botchallenge;
pub mod ed25519;
pub mod edge_auth;
mod esi;
mod esi_http;
mod expr;
#[cfg(test)]
mod fuzz_tests;
mod json;
pub mod policysig;
pub mod sha256;
pub mod sha512;
pub mod webbotauth;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

pub const LHT_RS_OK: i32 = 0;
pub const LHT_RS_AGAIN: i32 = 1;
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
    if ptr.is_null() || len > isize::MAX as usize {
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
    catch_unwind(|| 7u32).unwrap_or(0u32)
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
        core::ptr::write_bytes(out, 0, 1);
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
pub type LhtEsiIncludeCb = Option<
    unsafe extern "C" fn(*mut core::ffi::c_void, *const u8, usize, usize, *mut usize) -> i32,
>;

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
        let resolver = esi::EsiVarResolver::new(vars_ref);
        let written = esi::substitute_vars(input, |name| resolver.resolve(name), out);
        *out_len = written;
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid input slice, optional vars struct, emit callback, and out_consumed.
#[no_mangle]
pub unsafe extern "C" fn lht_esi_flush_vars(
    input_ptr: *const u8,
    input_len: usize,
    max_emit: usize,
    vars_ptr: *const esi::LhtEsiVars,
    emit_cb: LhtEsiEmitCb,
    user: *mut core::ffi::c_void,
    out_consumed: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if out_consumed.is_null() {
            return LHT_RS_ERR_ARG;
        }
        *out_consumed = 0;
        let emit_fn = match emit_cb {
            Some(f) => f,
            None => return LHT_RS_ERR_ARG,
        };
        let input = match slice_from_raw(input_ptr, input_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let vars_ref = if vars_ptr.is_null() {
            None
        } else {
            Some(&*vars_ptr)
        };
        let resolver = esi::EsiVarResolver::new(vars_ref);
        let mut emitted = 0usize;
        let res = esi::emit_substituted_step(
            input,
            &|name| resolver.resolve(name),
            &mut |bytes| {
                let rc = emit_fn(user, bytes.as_ptr(), bytes.len());
                if rc == LHT_RS_OK {
                    Ok(())
                } else {
                    Err(rc)
                }
            },
            &mut emitted,
            max_emit,
        );
        match res {
            Ok(step) => {
                *out_consumed = step.min(input.len());
                LHT_RS_OK
            }
            Err(code) => code,
        }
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
    lht_esi_process_chunk_vars(
        st_ptr,
        hold_buf,
        hold_cap,
        hold_len_ptr,
        input_ptr,
        input_len,
        max_emit,
        core::ptr::null(),
        emit_cb,
        include_cb,
        user,
        out_consumed,
    )
}

/// # Safety
/// Caller must pass valid state, hold buffer, input slice, optional vars struct, callbacks, and output consumed pointer.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lht_esi_process_chunk_vars(
    st_ptr: *mut esi::LhtEsiState,
    hold_buf: *mut u8,
    hold_cap: usize,
    hold_len_ptr: *mut usize,
    input_ptr: *const u8,
    input_len: usize,
    max_emit: usize,
    vars_ptr: *const esi::LhtEsiVars,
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
        let vars_ref = if vars_ptr.is_null() {
            None
        } else {
            Some(&*vars_ptr)
        };

        let resolver = esi::EsiVarResolver::new(vars_ref);
        let res = esi::process_chunk_with_vars(
            st,
            hold,
            hold_len,
            input,
            max_emit,
            |name| resolver.resolve(name),
            |bytes| {
                let rc = emit_fn(user, bytes.as_ptr(), bytes.len());
                if rc == LHT_RS_OK {
                    Ok(())
                } else {
                    Err(rc)
                }
            },
            |src, max_avail| {
                if let Some(inc_fn) = include_cb {
                    let mut inc_emitted = 0usize;
                    let rc = inc_fn(
                        user,
                        src.as_ptr(),
                        src.len(),
                        max_avail,
                        &mut inc_emitted as *mut usize,
                    );
                    if rc == LHT_RS_OK {
                        if inc_emitted > max_avail {
                            Err(LHT_RS_ERR_BUF)
                        } else {
                            Ok(Some(inc_emitted))
                        }
                    } else if rc == LHT_RS_AGAIN {
                        Ok(None)
                    } else {
                        Err(rc)
                    }
                } else {
                    Ok(Some(0))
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

/* ── Wave 4 (ABI v4): Ed25519, PolicySig / Keyring / Manifest, AIPolicy ── */

/// # Safety
/// `seed32` and `out_pk32` must each point to 32 valid bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_ed25519_pubkey_from_seed(seed32: *const u8, out_pk32: *mut u8) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if seed32.is_null() || out_pk32.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let mut seed = [0u8; 32];
        core::ptr::copy_nonoverlapping(seed32, seed.as_mut_ptr(), 32);
        let pk = ed25519::pubkey_from_seed(&seed);
        ed25519::zeroize_bytes(&mut seed);
        core::ptr::copy_nonoverlapping(pk.as_ptr(), out_pk32, 32);
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `seed32` must point to 32 bytes, `msg` to `msg_len` bytes, and `out_sig64` to 64 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_ed25519_sign(
    seed32: *const u8,
    msg: *const u8,
    msg_len: usize,
    out_sig64: *mut u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if seed32.is_null() || out_sig64.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let m = match slice_from_raw(msg, msg_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut seed = [0u8; 32];
        core::ptr::copy_nonoverlapping(seed32, seed.as_mut_ptr(), 32);
        let sig = ed25519::sign(&seed, m);
        ed25519::zeroize_bytes(&mut seed);
        core::ptr::copy_nonoverlapping(sig.as_ptr(), out_sig64, 64);
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// Returns 1 if signature is strictly valid, 0 if invalid, or negative `LHT_RS_ERR_*`.
///
/// # Safety
/// `pk32` must point to 32 bytes, `msg` to `msg_len` bytes, and `sig64` to 64 bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_ed25519_verify(
    pk32: *const u8,
    msg: *const u8,
    msg_len: usize,
    sig64: *const u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if pk32.is_null() || sig64.is_null() {
            return LHT_RS_ERR_ARG;
        }
        let m = match slice_from_raw(msg, msg_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut pk = [0u8; 32];
        let mut sig = [0u8; 64];
        core::ptr::copy_nonoverlapping(pk32, pk.as_mut_ptr(), 32);
        core::ptr::copy_nonoverlapping(sig64, sig.as_mut_ptr(), 64);
        i32::from(ed25519::verify(&pk, m, &sig))
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// All non-null pointers must be valid for their declared lengths/capacities.
#[no_mangle]
pub unsafe extern "C" fn lht_policysig_parse_keyring(
    text: *const u8,
    text_len: usize,
    out_keys: *mut policysig::LhtPolicyPubkey,
    max_keys: usize,
    out_count: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_count.is_null() {
            *out_count = 0;
        }
        if out_keys.is_null() || out_count.is_null() || max_keys == 0 {
            return LHT_RS_ERR_ARG;
        }
        let raw = match slice_from_raw(text, text_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let keys = match policysig::parse_keyring(raw) {
            Ok(k) => k,
            Err(_) => return LHT_RS_ERR_VERIFY,
        };
        if keys.len() > max_keys {
            return LHT_RS_ERR_BUF;
        }
        let dst = slice::from_raw_parts_mut(out_keys, max_keys);
        for (i, k) in keys.iter().enumerate() {
            dst[i] = *k;
        }
        *out_count = keys.len();
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// All non-null pointers must be valid for their declared lengths/capacities.
#[no_mangle]
pub unsafe extern "C" fn lht_policysig_parse_manifest(
    text: *const u8,
    text_len: usize,
    out_entries: *mut policysig::LhtPolicyManifestEntry,
    max_entries: usize,
    out_count: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_count.is_null() {
            *out_count = 0;
        }
        if out_entries.is_null() || out_count.is_null() || max_entries == 0 {
            return LHT_RS_ERR_ARG;
        }
        let raw = match slice_from_raw(text, text_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let entries = match policysig::parse_manifest(raw) {
            Ok(v) => v,
            Err(_) => return LHT_RS_ERR_VERIFY,
        };
        if entries.len() > max_entries {
            return LHT_RS_ERR_BUF;
        }
        let dst = slice::from_raw_parts_mut(out_entries, max_entries);
        for (i, e) in entries.iter().enumerate() {
            dst[i] = *e;
        }
        *out_count = entries.len();
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// All non-null pointers must be valid for their declared lengths; `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn lht_policysig_verify_bundle(
    htaccess_bytes: *const u8,
    htaccess_len: usize,
    sig_bytes: *const u8,
    sig_len: usize,
    expected_domain: *const u8,
    expected_domain_len: usize,
    expected_scope: *const u8,
    expected_scope_len: usize,
    keys: *const policysig::LhtPolicyPubkey,
    key_count: usize,
    now_unix: i64,
    clock_skew_sec: i64,
    out: *mut policysig::LhtPolicyVerifyOut,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if out.is_null() {
            return LHT_RS_ERR_ARG;
        }
        *out = policysig::LhtPolicyVerifyOut::ZERO;

        let ht = match slice_from_raw(htaccess_bytes, htaccess_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let sig = match slice_from_raw(sig_bytes, sig_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let dom_b = match slice_from_raw(expected_domain, expected_domain_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let scp_b = match slice_from_raw(expected_scope, expected_scope_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let dom = match core::str::from_utf8(dom_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        let scp = match core::str::from_utf8(scp_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        if key_count > policysig::LHT_POLICY_MAX_KEYS || (key_count > 0 && keys.is_null()) {
            return LHT_RS_ERR_ARG;
        }
        let key_slice = if key_count == 0 {
            &[]
        } else {
            slice::from_raw_parts(keys, key_count)
        };

        let res = policysig::verify_bundle(ht, sig, dom, scp, key_slice, now_unix, clock_skew_sec);
        *out = res;
        if res.reason_code == policysig::LHT_PSIG_OK {
            LHT_RS_OK
        } else {
            LHT_RS_ERR_VERIFY
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// All non-null pointers must be valid for their declared lengths; `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn lht_ai_classify_ua(
    ua: *const u8,
    ua_len: usize,
    custom_rules: *const aipolicy::LhtAiCustomRule,
    custom_count: usize,
    out: *mut aipolicy::LhtAiClassifyOut,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if out.is_null() {
            return LHT_RS_ERR_ARG;
        }
        *out = aipolicy::LhtAiClassifyOut::ZERO;
        let ua_slice = match slice_from_raw(ua, ua_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        if custom_count > 1024 || (custom_count > 0 && custom_rules.is_null()) {
            return LHT_RS_ERR_ARG;
        }
        let mut rules: Vec<(u8, &[u8])> = Vec::with_capacity(custom_count);
        if custom_count > 0 {
            let raw_rules = slice::from_raw_parts(custom_rules, custom_count);
            for r in raw_rules {
                let tok = match slice_from_raw(r.token_ptr, r.token_len) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
                rules.push((r.category, tok));
            }
        }
        *out = aipolicy::classify_ua(ua_slice, &rules);
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `out_buf` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_ai_format_content_signal(
    search_act: u8,
    train_act: u8,
    input_act: u8,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        match aipolicy::format_content_signal(search_act, train_act, input_act) {
            Ok(s) => write_c_buf(s.as_bytes(), out_buf, out_cap, out_len),
            Err(_) => LHT_RS_ERR_ARG,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `url` must point to `url_len` bytes; `out_buf` must be writable for `out_cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn lht_ai_format_rsl_link(
    url: *const u8,
    url_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        let u_b = match slice_from_raw(url, url_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let u = match core::str::from_utf8(u_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        match aipolicy::format_rsl_link(u) {
            Ok(s) => write_c_buf(s.as_bytes(), out_buf, out_cap, out_len),
            Err(_) => LHT_RS_ERR_VERIFY,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// All non-null pointers must be valid for their declared lengths/capacities.
#[no_mangle]
pub unsafe extern "C" fn lht_ai_format_json_response(
    status_code: u16,
    category: u8,
    bot_name: *const u8,
    bot_name_len: usize,
    license_url: *const u8,
    license_url_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_len.is_null() {
            *out_len = 0;
        }
        let bot_b = match slice_from_raw(bot_name, bot_name_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let bot = match core::str::from_utf8(bot_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        let lic = if license_url_len == 0 {
            None
        } else {
            let lb = match slice_from_raw(license_url, license_url_len) {
                Ok(s) => s,
                Err(e) => return e,
            };
            match core::str::from_utf8(lb) {
                Ok(s) => Some(s),
                Err(_) => return LHT_RS_ERR_ARG,
            }
        };
        let json = aipolicy::format_json_response(status_code, category, bot, lic);
        write_c_buf(json.as_bytes(), out_buf, out_cap, out_len)
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/* ── Wave 5 (ABI v5): RFC 9421 Web Bot Auth, CIDR Bundle, BOT_SCORE ─── */

#[repr(C)]
pub struct LhtVbBundleOpaque {
    inner: webbotauth::VerifiedBotBundle,
}

/// # Safety
/// Caller must pass valid `text_ptr`/`text_len`, non-null `out_bundle`, and optional `err_buf`.
/// Ownership of `*out_bundle` on `LHT_RS_OK` must be released via `lht_vb_bundle_free`.
#[no_mangle]
pub unsafe extern "C" fn lht_vb_bundle_parse(
    text_ptr: *const u8,
    text_len: usize,
    out_bundle: *mut *mut LhtVbBundleOpaque,
    err_buf: *mut u8,
    err_cap: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if out_bundle.is_null() {
            return LHT_RS_ERR_ARG;
        }
        *out_bundle = core::ptr::null_mut();
        if !err_buf.is_null() && err_cap > 0 {
            *err_buf = 0;
        }
        let bytes = match slice_from_raw(text_ptr, text_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        match webbotauth::VerifiedBotBundle::parse(bytes) {
            Ok(bundle) => {
                let boxed = Box::new(LhtVbBundleOpaque { inner: bundle });
                *out_bundle = Box::into_raw(boxed);
                LHT_RS_OK
            }
            Err(msg) => {
                if !err_buf.is_null() && err_cap > 1 {
                    let b = msg.as_bytes();
                    let n = b.len().min(err_cap - 1);
                    core::ptr::copy_nonoverlapping(b.as_ptr(), err_buf, n);
                    *err_buf.add(n) = 0;
                }
                LHT_RS_ERR_VERIFY
            }
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `bundle` must be either null or a pointer previously returned by `lht_vb_bundle_parse`.
#[no_mangle]
pub unsafe extern "C" fn lht_vb_bundle_free(bundle: *mut LhtVbBundleOpaque) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        if !bundle.is_null() {
            drop(Box::from_raw(bundle));
        }
    }));
}

/// # Safety
/// `bundle` must be null or a valid `LhtVbBundleOpaque` pointer.
#[no_mangle]
pub unsafe extern "C" fn lht_vb_bundle_has_material(bundle: *const LhtVbBundleOpaque) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if bundle.is_null() {
            0
        } else {
            i32::from((*bundle).inner.has_verification_material())
        }
    }))
    .unwrap_or(0)
}

/// # Safety
/// `bundle` must be null or a valid `LhtVbBundleOpaque` pointer.
#[no_mangle]
pub unsafe extern "C" fn lht_vb_bundle_has_active_material(
    bundle: *const LhtVbBundleOpaque,
    now_unix: i64,
    clock_skew_sec: i64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if bundle.is_null() {
            0
        } else {
            i32::from(
                (*bundle)
                    .inner
                    .has_active_material(now_unix, clock_skew_sec),
            )
        }
    }))
    .unwrap_or(0)
}

/// # Safety
/// Caller must pass valid pointers and flat output buffers.
#[no_mangle]
pub unsafe extern "C" fn lht_vb_extract_client_ip(
    peer_ip: *const u8,
    peer_ip_len: usize,
    headers: *const webbotauth::LhtVbHeader,
    headers_count: usize,
    trusted_proxies_csv: *const u8,
    trusted_proxies_len: usize,
    out_ip: *mut u8,
    out_ip_cap: usize,
    out_ip_len: *mut usize,
    out_peer_trusted: *mut u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_ip_len.is_null() {
            *out_ip_len = 0;
        }
        if !out_peer_trusted.is_null() {
            *out_peer_trusted = 0;
        }
        let peer_b = match slice_from_raw(peer_ip, peer_ip_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let peer_str = match core::str::from_utf8(peer_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        let proxies_b = match slice_from_raw(trusted_proxies_csv, trusted_proxies_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let proxies_str = match core::str::from_utf8(proxies_b) {
            Ok(s) => s,
            Err(_) => return LHT_RS_ERR_ARG,
        };
        let proxies = match webbotauth::TrustedProxyList::parse_csv(proxies_str) {
            Ok(p) => p,
            Err(_) => return LHT_RS_ERR_VERIFY,
        };

        if headers_count > 256 || (headers_count > 0 && headers.is_null()) {
            return LHT_RS_ERR_ARG;
        }
        let raw_hdrs = if headers_count == 0 {
            &[]
        } else {
            slice::from_raw_parts(headers, headers_count)
        };
        let mut xff_vals: Vec<&str> = Vec::new();
        for h in raw_hdrs {
            let nb = match slice_from_raw(h.name_ptr, h.name_len) {
                Ok(s) => s,
                Err(e) => return e,
            };
            if nb.eq_ignore_ascii_case(b"x-forwarded-for") {
                let vb = match slice_from_raw(h.val_ptr, h.val_len) {
                    Ok(s) => s,
                    Err(e) => return e,
                };
                match core::str::from_utf8(vb) {
                    Ok(s) => xff_vals.push(s),
                    Err(_) => return LHT_RS_ERR_VERIFY,
                }
            }
        }

        match webbotauth::extract_trusted_client_ip(peer_str, &xff_vals, &proxies) {
            Ok((ip_s, trusted)) => {
                if !out_peer_trusted.is_null() {
                    *out_peer_trusted = u8::from(trusted);
                }
                write_c_buf(ip_s.as_bytes(), out_ip, out_ip_cap, out_ip_len)
            }
            Err(_) => LHT_RS_ERR_VERIFY,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// `bundle` may be null (empty heuristic-only bundle) or a valid `LhtVbBundleOpaque` pointer;
/// `req` and `out` must be valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn lht_vb_evaluate(
    bundle: *const LhtVbBundleOpaque,
    req: *const webbotauth::LhtVbReqIn,
    out: *mut webbotauth::LhtVbEvalOut,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if req.is_null() || out.is_null() {
            return LHT_RS_ERR_ARG;
        }
        *out = webbotauth::LhtVbEvalOut::ZERO;
        let r = &*req;

        if r.headers_count > 256 || (r.headers_count > 0 && r.headers_ptr.is_null()) {
            return LHT_RS_ERR_ARG;
        }
        let method_b = match slice_from_raw(r.method_ptr, r.method_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let scheme_b = match slice_from_raw(r.scheme_ptr, r.scheme_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let uri_b = match slice_from_raw(r.org_uri_ptr, r.org_uri_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let ip_b = match slice_from_raw(r.client_ip_ptr, r.client_ip_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let (Ok(method), Ok(scheme), Ok(org_uri), Ok(client_ip)) = (
            core::str::from_utf8(method_b),
            core::str::from_utf8(scheme_b),
            core::str::from_utf8(uri_b),
            core::str::from_utf8(ip_b),
        ) else {
            return LHT_RS_ERR_ARG;
        };

        let raw_hdrs = if r.headers_count == 0 {
            &[]
        } else {
            slice::from_raw_parts(r.headers_ptr, r.headers_count)
        };
        let mut wire_hdrs: Vec<webbotauth::WireHeader<'_>> = Vec::with_capacity(raw_hdrs.len());
        for h in raw_hdrs {
            let nb = match slice_from_raw(h.name_ptr, h.name_len) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let vb = match slice_from_raw(h.val_ptr, h.val_len) {
                Ok(s) => s,
                Err(e) => return e,
            };
            wire_hdrs.push(webbotauth::WireHeader {
                name: nb,
                value: vb,
            });
        }

        let empty_bundle = webbotauth::VerifiedBotBundle::empty();
        let active_bundle = if bundle.is_null() {
            &empty_bundle
        } else {
            &(*bundle).inner
        };

        let res = webbotauth::evaluate_request(
            active_bundle,
            &webbotauth::EvalParams {
                method,
                scheme,
                org_uri,
                client_ip,
                headers: &wire_hdrs,
                now_unix: r.now_unix,
                clock_skew_sec: r.clock_skew_sec,
                max_window_sec: r.max_window_sec,
                sig_policy: r.sig_policy,
                nonce_replay_on: r.nonce_replay_on != 0,
                pow_or_altcha_cleared: r.pow_or_altcha_cleared != 0,
                ip_currently_blocked: r.ip_currently_blocked != 0,
                shm_http_fails: r.shm_http_fails,
                shm_challenge_fails: r.shm_challenge_fails,
            },
        );
        *out = res;
        LHT_RS_OK
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid pointers for the declared lengths and optional output index.
#[no_mangle]
pub unsafe extern "C" fn lht_edge_apikey_verify(
    token: *const u8,
    token_len: usize,
    hashes_32: *const u8,
    hash_count: usize,
    out_matched_idx: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if !out_matched_idx.is_null() {
            *out_matched_idx = 0;
        }
        if token_len == 0 || hash_count == 0 {
            return LHT_RS_ERR_ARG;
        }
        let tok_slice = match slice_from_raw(token, token_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let hashes_len = match hash_count.checked_mul(32) {
            Some(n) => n,
            None => return LHT_RS_ERR_ARG,
        };
        let hashes_slice = match slice_from_raw(hashes_32, hashes_len) {
            Ok(s) => s,
            Err(e) => return e,
        };
        match edge_auth::verify_api_key(tok_slice, hashes_slice, hash_count) {
            Some(idx) => {
                if !out_matched_idx.is_null() {
                    *out_matched_idx = idx;
                }
                LHT_RS_OK
            }
            None => LHT_RS_ERR_VERIFY,
        }
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

/// # Safety
/// Caller must pass valid non-NULL request and response pointers.
#[no_mangle]
pub unsafe extern "C" fn lht_edge_jwt_verify(
    req: *const edge_auth::LhtEdgeJwtReq,
    res: *mut edge_auth::LhtEdgeJwtRes,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| unsafe {
        if req.is_null() || res.is_null() {
            return LHT_RS_ERR_ARG;
        }
        *res = edge_auth::LhtEdgeJwtRes::ZERO;
        let r = &*req;
        let out = &mut *res;
        let token = match slice_from_raw(r.token_ptr, r.token_len) {
            Ok(s) => s,
            Err(e) => {
                out.status = e;
                edge_auth::write_fixed_cstr(&mut out.reason, b"bad_token_ptr");
                return e;
            }
        };
        let key = match slice_from_raw(r.key_ptr, r.key_len) {
            Ok(s) => s,
            Err(e) => {
                out.status = e;
                edge_auth::write_fixed_cstr(&mut out.reason, b"bad_key_ptr");
                return e;
            }
        };
        let iss = if r.iss_len == 0 {
            None
        } else {
            let b = match slice_from_raw(r.iss_ptr, r.iss_len) {
                Ok(s) => s,
                Err(e) => {
                    out.status = e;
                    edge_auth::write_fixed_cstr(&mut out.reason, b"bad_iss_ptr");
                    return e;
                }
            };
            match core::str::from_utf8(b) {
                Ok(s) => Some(s),
                Err(_) => {
                    out.status = LHT_RS_ERR_ARG;
                    edge_auth::write_fixed_cstr(&mut out.reason, b"bad_iss_utf8");
                    return LHT_RS_ERR_ARG;
                }
            }
        };
        let aud = if r.aud_len == 0 {
            None
        } else {
            let b = match slice_from_raw(r.aud_ptr, r.aud_len) {
                Ok(s) => s,
                Err(e) => {
                    out.status = e;
                    edge_auth::write_fixed_cstr(&mut out.reason, b"bad_aud_ptr");
                    return e;
                }
            };
            match core::str::from_utf8(b) {
                Ok(s) => Some(s),
                Err(_) => {
                    out.status = LHT_RS_ERR_ARG;
                    edge_auth::write_fixed_cstr(&mut out.reason, b"bad_aud_utf8");
                    return LHT_RS_ERR_ARG;
                }
            }
        };
        edge_auth::verify_jwt(
            &edge_auth::JwtVerifyParams {
                token,
                key,
                iss,
                aud,
                now_unix: r.now_unix,
                leeway_sec: r.leeway_sec,
                alg_mode: r.alg_mode,
            },
            out,
        )
    }))
    .unwrap_or(LHT_RS_ERR_PANIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_abi_version() {
        assert_eq!(lht_rs_abi_version(), 7);
    }

    #[test]
    fn ffi_ed25519_policysig_and_aipolicy_roundtrip() {
        let seed = [0x33u8; 32];
        let mut pk = [0u8; 32];
        let mut sig = [0u8; 64];
        assert_eq!(
            unsafe { lht_ed25519_pubkey_from_seed(seed.as_ptr(), pk.as_mut_ptr()) },
            LHT_RS_OK
        );
        assert_eq!(
            unsafe { lht_ed25519_sign(seed.as_ptr(), b"hello".as_ptr(), 5, sig.as_mut_ptr()) },
            LHT_RS_OK
        );
        assert_eq!(
            unsafe { lht_ed25519_verify(pk.as_ptr(), b"hello".as_ptr(), 5, sig.as_ptr()) },
            1
        );
        assert_eq!(
            unsafe { lht_ed25519_verify(pk.as_ptr(), b"world".as_ptr(), 5, sig.as_ptr()) },
            0
        );

        let ring_txt = format!("k1=ed25519:{}\n", b64::encode_standard(&pk));
        let mut keys = [policysig::LhtPolicyPubkey::ZERO; policysig::LHT_POLICY_MAX_KEYS];
        let mut kcnt = 0usize;
        assert_eq!(
            unsafe {
                lht_policysig_parse_keyring(
                    ring_txt.as_ptr(),
                    ring_txt.len(),
                    keys.as_mut_ptr(),
                    keys.len(),
                    &mut kcnt,
                )
            },
            LHT_RS_OK
        );
        assert_eq!(kcnt, 1);

        let ht = b"AIPolicy ai-train=payment\n";
        let sig_bundle =
            policysig::sign_bundle(&seed, "default", "/.htaccess", 2, "k1", 0, ht).unwrap();
        let mut vout = policysig::LhtPolicyVerifyOut::ZERO;
        assert_eq!(
            unsafe {
                lht_policysig_verify_bundle(
                    ht.as_ptr(),
                    ht.len(),
                    sig_bundle.as_ptr(),
                    sig_bundle.len(),
                    b"default".as_ptr(),
                    7,
                    b"/.htaccess".as_ptr(),
                    10,
                    keys.as_ptr(),
                    kcnt,
                    1_700_000_000,
                    0,
                    &mut vout,
                )
            },
            LHT_RS_OK
        );
        assert_eq!(vout.version, 2);
        assert_eq!(vout.pubkey_fp, keys[0].pubkey_fp);

        let mut ai_out = aipolicy::LhtAiClassifyOut::ZERO;
        assert_eq!(
            unsafe {
                lht_ai_classify_ua(
                    b"GPTBot/1.0".as_ptr(),
                    10,
                    core::ptr::null(),
                    0,
                    &mut ai_out,
                )
            },
            LHT_RS_OK
        );
        assert_eq!(ai_out.category, aipolicy::LHT_AI_CAT_AI_TRAIN);

        let mut sig_hdr = [0u8; 128];
        let mut sig_hdr_len = 0usize;
        assert_eq!(
            unsafe {
                lht_ai_format_content_signal(
                    aipolicy::LHT_AI_ACT_ALLOW,
                    aipolicy::LHT_AI_ACT_PAYMENT,
                    aipolicy::LHT_AI_ACT_UNSET,
                    sig_hdr.as_mut_ptr(),
                    sig_hdr.len(),
                    &mut sig_hdr_len,
                )
            },
            LHT_RS_OK
        );
        assert_eq!(&sig_hdr[..sig_hdr_len], b"search=yes, ai-train=no");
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

        // Oversized len > isize::MAX must be rejected with LHT_RS_ERR_ARG.
        assert_eq!(
            unsafe { lht_sha256(b"a".as_ptr(), (isize::MAX as usize) + 1, out.as_mut_ptr()) },
            LHT_RS_ERR_ARG
        );

        // lht_altcha_verify_post must zero *out on entry even when verification fails early.
        let mut altcha_out = LhtAltchaVerifyOut {
            challenge_hash_hex: [0xAA; 33],
            expires_unix: 12345,
            clean_target: [0xBB; 2048],
            clean_target_len: 99,
        };
        let rc_alt = unsafe {
            lht_altcha_verify_post(
                core::ptr::null(),
                1,
                0,
                b"secret".as_ptr(),
                6,
                b"example.com".as_ptr(),
                11,
                b"203.0.113.1".as_ptr(),
                11,
                1_700_000_000,
                1000,
                &mut altcha_out,
            )
        };
        assert_eq!(rc_alt, LHT_RS_ERR_ARG);
        assert!(altcha_out.challenge_hash_hex.iter().all(|&b| b == 0));
        assert_eq!(altcha_out.expires_unix, 0);
        assert!(altcha_out.clean_target.iter().all(|&b| b == 0));
        assert_eq!(altcha_out.clean_target_len, 0);
    }
}
