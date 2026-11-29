//! Pure-`std` Rust ESI (Edge Side Includes) byte-stream state machine,
//! quote-aware `<esi:include>` parser, `$(VAR)` substitution, URI containment
//! validation, and nonce-authenticated dynamic placeholder splice engine.
//!
//! MSRV: Rust 1.75.0 (edition 2021, zero external crates).

pub const ESI_MAX_BUFFER: usize = 1024 * 1024;
pub const ESI_HOLD_MAX: usize = 8192;
pub const ESI_PH_NONCE_LEN: usize = 8;
pub const ESI_PH_LEN: usize = 16;

pub const ESI_STATE_PASSTHROUGH: u32 = 0;
pub const ESI_STATE_STRIP: u32 = 2;
pub const ESI_STATE_VARS: u32 = 3;

const ESI_TAG_PREFIX: &[u8] = b"<esi:";
const ESI_REMOVE_CLOSE: &[u8] = b"</esi:remove>";
const ESI_COMMENT_CLOSE: &[u8] = b"</esi:comment>";
const ESI_REMOVE_OPEN: &[u8] = b"<esi:remove";
const ESI_COMMENT_OPEN: &[u8] = b"<esi:comment";
const ESI_VARS_CLOSE: &[u8] = b"</esi:vars>";

#[repr(C)]
pub struct LhtEsiState {
    pub state: u32,
    pub strip_depth: i32,
    pub strip_is_comment: u8,
    pub subrequest: u8,
    pub dyn_enabled: u8,
    pub _pad: u8,
    pub dyn_count: i32,
    pub dyn_nonce: [u8; ESI_PH_NONCE_LEN],
}

#[repr(C)]
pub struct LhtEsiVars {
    pub user_agent: *const u8,
    pub user_agent_len: usize,
    pub cookie: *const u8,
    pub cookie_len: usize,
    pub referer: *const u8,
    pub referer_len: usize,
    pub host: *const u8,
    pub host_len: usize,
    pub query_string: *const u8,
    pub query_string_len: usize,
    pub request_method: *const u8,
    pub request_method_len: usize,
    pub remote_addr: *const u8,
    pub remote_addr_len: usize,
}

/// Full-slice scan for `<esi:` (lowercase XML namespace prefix per W3C ESI,
/// never truncated to a prefix window so late `<esi:remove>` blocks are never missed).
pub fn content_has_tags(data: &[u8]) -> bool {
    find_bytes(data, ESI_TAG_PREFIX).is_some()
}

/// Check whether response Content-Type and Content-Encoding allow ESI.
/// Rejects any non-empty Content-Encoding other than `identity`.
pub fn should_process(content_type: &[u8], content_encoding: &[u8]) -> bool {
    if content_type.is_empty() {
        return false;
    }
    let ce = trim_ows(content_encoding);
    if !ce.is_empty() && !ce.eq_ignore_ascii_case(b"identity") {
        return false;
    }
    starts_with_media_type(content_type, b"text/html")
        || starts_with_media_type(content_type, b"application/xhtml+xml")
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn starts_with_media_type(ct: &[u8], expected: &[u8]) -> bool {
    if ct.len() < expected.len() {
        return false;
    }
    if !ct[..expected.len()].eq_ignore_ascii_case(expected) {
        return false;
    }
    if ct.len() == expected.len() {
        return true;
    }
    matches!(ct[expected.len()], b';' | b' ' | b'\t')
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + (b - b'a')),
        b'A'..=b'F' => Some(10 + (b - b'A')),
        _ => None,
    }
}

/// Validate a dynamic `<esi:include src="...">` URI for loopback sub-request.
/// Enforces `/`-rooted relative path, rejects `//`, whitespace/CTL, backslash,
/// hidden/dotfile segments (`/.env`, `/.git`, `/.htaccess`, `/..`), and encoded
/// `%00`/`%2e`/`%2f`/`%5c` in the path portion.
pub fn dyn_uri_valid(uri: &[u8]) -> bool {
    if uri.is_empty() || uri[0] != b'/' || uri.len() > 2048 {
        return false;
    }
    if uri.len() >= 2 && uri[1] == b'/' {
        return false;
    }
    let mut in_path = true;
    let mut seg_start = true;
    let mut i = 0usize;
    while i < uri.len() {
        let c = uri[i];
        if c <= 0x20 || c == 0x7f {
            return false;
        }
        if in_path {
            if c == b'?' || c == b'#' {
                in_path = false;
                i += 1;
                continue;
            }
            if c == b'\\' {
                return false;
            }
            if c == b'/' {
                seg_start = true;
                i += 1;
                continue;
            }
            if c == b'.' && (seg_start || (i + 1 < uri.len() && uri[i + 1] == b'.')) {
                return false;
            }
            if c == b'%' {
                if i + 2 >= uri.len() {
                    return false;
                }
                let hi = match hex_val(uri[i + 1]) {
                    Some(v) => v,
                    None => return false,
                };
                let lo = match hex_val(uri[i + 2]) {
                    Some(v) => v,
                    None => return false,
                };
                let dec = (hi << 4) | lo;
                if dec == 0x00 || dec == b'.' || dec == b'/' || dec == b'\\' {
                    return false;
                }
                i += 3;
                seg_start = false;
                continue;
            }
            seg_start = false;
        }
        i += 1;
    }
    true
}

/// Format 16-byte per-context nonce-protected dynamic placeholder:
///   0x01 'L' 'H' 'E' <8-byte nonce> <3-byte LE idx> 0x02
pub fn format_placeholder(nonce: &[u8; ESI_PH_NONCE_LEN], idx: i32) -> Option<[u8; ESI_PH_LEN]> {
    if !(0..=0x00ff_ffff).contains(&idx) {
        return None;
    }
    let u = idx as u32;
    let mut ph = [0u8; ESI_PH_LEN];
    ph[0] = 0x01;
    ph[1] = b'L';
    ph[2] = b'H';
    ph[3] = b'E';
    ph[4..12].copy_from_slice(nonce);
    ph[12] = (u & 0xff) as u8;
    ph[13] = ((u >> 8) & 0xff) as u8;
    ph[14] = ((u >> 16) & 0xff) as u8;
    ph[15] = 0x02;
    Some(ph)
}

/// Match a 16-byte nonce-authenticated placeholder at `at[0..16]`.
/// Returns slot index `Some(idx)` or `None`.
pub fn match_placeholder(nonce: &[u8; ESI_PH_NONCE_LEN], at: &[u8]) -> Option<i32> {
    if at.len() < ESI_PH_LEN {
        return None;
    }
    if at[0] != 0x01 || at[1] != b'L' || at[2] != b'H' || at[3] != b'E' || at[15] != 0x02 {
        return None;
    }
    if &at[4..12] != nonce {
        return None;
    }
    let idx = (at[12] as u32) | ((at[13] as u32) << 8) | ((at[14] as u32) << 16);
    Some(idx as i32)
}

/// Compute exact spliced output length and count of matches for `idx` in `hold`.
/// Returns `Err(LHT_RS_ERR_BUF)` if splicing would exceed `ESI_MAX_BUFFER` so
/// callers fail cleanly instead of truncating mid-fragment.
pub fn dyn_splice_calc(
    nonce: &[u8; ESI_PH_NONCE_LEN],
    idx: i32,
    hold: &[u8],
    body_len: usize,
) -> Result<(usize, usize), i32> {
    let mut matches = 0usize;
    let mut i = 0usize;
    while i + ESI_PH_LEN <= hold.len() {
        if match_placeholder(nonce, &hold[i..]) == Some(idx) {
            matches += 1;
            i += ESI_PH_LEN;
        } else {
            i += 1;
        }
    }
    if matches == 0 {
        return Ok((0, 0));
    }
    let base_len = hold.len() - matches * ESI_PH_LEN;
    if base_len > ESI_MAX_BUFFER {
        return Err(crate::LHT_RS_ERR_BUF);
    }
    let rem = ESI_MAX_BUFFER - base_len;
    if body_len > 0 && body_len > rem / matches {
        return Err(crate::LHT_RS_ERR_BUF);
    }
    let alloc_cap = base_len + matches * body_len;
    Ok((matches, alloc_cap))
}

/// Splice `body` over every occurrence of `idx`'s nonce-authenticated placeholder
/// in `hold`, writing into `out` (returns bytes written).
pub fn dyn_splice_into(
    nonce: &[u8; ESI_PH_NONCE_LEN],
    idx: i32,
    hold: &[u8],
    body: &[u8],
    out: &mut [u8],
) -> usize {
    let cap = out.len().min(ESI_MAX_BUFFER);
    let mut o = 0usize;
    let mut i = 0usize;
    while i + ESI_PH_LEN <= hold.len() {
        if match_placeholder(nonce, &hold[i..]) == Some(idx) {
            if !body.is_empty() && o < cap {
                let copy = body.len().min(cap - o);
                out[o..o + copy].copy_from_slice(&body[..copy]);
                o += copy;
            }
            i += ESI_PH_LEN;
            continue;
        }
        if o < cap {
            out[o] = hold[i];
            o += 1;
        }
        i += 1;
    }
    while i < hold.len() && o < cap {
        out[o] = hold[i];
        o += 1;
        i += 1;
    }
    o
}

/// Strip all remaining valid placeholders for `nonce` in place.
pub fn dyn_strip_remaining_in_place(nonce: &[u8; ESI_PH_NONCE_LEN], buf: &mut [u8]) -> usize {
    let mut o = 0usize;
    let mut i = 0usize;
    while i < buf.len() {
        if i + ESI_PH_LEN <= buf.len() && match_placeholder(nonce, &buf[i..]).is_some() {
            i += ESI_PH_LEN;
            continue;
        }
        buf[o] = buf[i];
        o += 1;
        i += 1;
    }
    o
}

/// Substitute `$(VAR)` references into `out` (reserving 1 byte for NUL terminator).
pub fn substitute_vars<'a>(
    input: &[u8],
    lookup: impl Fn(&[u8]) -> Option<&'a [u8]>,
    out: &mut [u8],
) -> usize {
    if out.is_empty() {
        return 0;
    }
    let max_write = out.len() - 1;
    let mut opos = 0usize;
    let mut ipos = 0usize;

    while ipos < input.len() && opos < max_write {
        if input[ipos] == b'$' && ipos + 1 < input.len() && input[ipos + 1] == b'(' {
            let mut close = ipos + 2;
            while close < input.len() && input[close] != b')' {
                close += 1;
            }
            if close < input.len() {
                let name = &input[ipos + 2..close];
                if let Some(val) = lookup(name) {
                    let avail = max_write - opos;
                    let copy = val.len().min(avail);
                    out[opos..opos + copy].copy_from_slice(&val[..copy]);
                    opos += copy;
                }
                ipos = close + 1;
            } else {
                out[opos] = input[ipos];
                opos += 1;
                ipos += 1;
            }
        } else {
            out[opos] = input[ipos];
            opos += 1;
            ipos += 1;
        }
    }
    out[opos] = 0;
    opos
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if hay.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let limit = hay.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        if hay[i] == first && &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_bytes_ascii_nocase(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if hay.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let limit = hay.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        if hay[i].eq_ignore_ascii_case(&first)
            && hay[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Longest `k` (`1..pfx.len()`) such that the last `k` bytes of `data` equal `pfx[..k]`.
fn partial_prefix_tail(data: &[u8], pfx: &[u8]) -> usize {
    if data.is_empty() || pfx.len() <= 1 {
        return 0;
    }
    let max_k = data.len().min(pfx.len() - 1);
    let mut k = max_k;
    while k >= 1 {
        if data[data.len() - k..] == pfx[..k] {
            return k;
        }
        k -= 1;
    }
    0
}

/// Longest `k` (`1..pfx.len()`) such that the last `k` bytes of `data` equal
/// `pfx[..k]` (ASCII case-insensitive).
fn partial_prefix_tail_nocase(data: &[u8], pfx: &[u8]) -> usize {
    if data.is_empty() || pfx.len() <= 1 {
        return 0;
    }
    let max_k = data.len().min(pfx.len() - 1);
    let mut k = max_k;
    while k >= 1 {
        if data[data.len() - k..].eq_ignore_ascii_case(&pfx[..k]) {
            return k;
        }
        k -= 1;
    }
    0
}

/// Locate the closing `>` of an `<esi:...>` tag outside single/double quotes.
fn find_tag_close_quote_aware(tag_slice: &[u8]) -> Option<usize> {
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < tag_slice.len() {
        let b = tag_slice[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

/// Quote-aware attribute tokenizer for `<esi:include ...>`.
/// Extracts the `src` attribute value only when `src` is a standalone attribute
/// name (preceded by ASCII whitespace), ignoring `data-src=`/`x-src=` and
/// attributes inside quoted strings.
pub fn extract_include_src(tag: &[u8]) -> Option<&[u8]> {
    // Expect tag to start with `<esi:include` (12 bytes)
    if tag.len() < 13 || !tag[..12].eq_ignore_ascii_case(b"<esi:include") {
        return None;
    }
    let mut i = 12usize;
    // Strip trailing `>` and optional `/`
    let mut end = tag.len();
    if end > 0 && tag[end - 1] == b'>' {
        end -= 1;
    }
    if end > i && tag[end - 1] == b'/' {
        end -= 1;
    }
    let body = &tag[..end];

    while i < body.len() {
        // Must see at least one whitespace separating attributes
        let ws_start = i;
        while i < body.len() && is_ascii_ws(body[i]) {
            i += 1;
        }
        if i == ws_start || i >= body.len() {
            break;
        }
        // Read attribute name
        let name_start = i;
        while i < body.len() && !is_ascii_ws(body[i]) && body[i] != b'=' && body[i] != b'/' {
            i += 1;
        }
        let name = &body[name_start..i];
        while i < body.len() && is_ascii_ws(body[i]) {
            i += 1;
        }
        if i >= body.len() || body[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < body.len() && is_ascii_ws(body[i]) {
            i += 1;
        }
        if i >= body.len() {
            break;
        }
        let val = if body[i] == b'"' || body[i] == b'\'' {
            let q = body[i];
            i += 1;
            let v_start = i;
            while i < body.len() && body[i] != q {
                i += 1;
            }
            if i >= body.len() {
                return None; // unclosed quote
            }
            let slice = &body[v_start..i];
            i += 1; // skip closing quote
            slice
        } else {
            let v_start = i;
            while i < body.len() && !is_ascii_ws(body[i]) {
                i += 1;
            }
            &body[v_start..i]
        };

        if name.eq_ignore_ascii_case(b"src") && !val.is_empty() && val.len() < 4096 {
            return Some(val);
        }
    }
    None
}

fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn tag_name_matches(tag_rem: &[u8], expected: &[u8]) -> bool {
    if tag_rem.len() < expected.len() {
        return false;
    }
    if !tag_rem[..expected.len()].eq_ignore_ascii_case(expected) {
        return false;
    }
    if tag_rem.len() == expected.len() {
        return true;
    }
    matches!(
        tag_rem[expected.len()],
        b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>'
    )
}

/// Process one input chunk through the ESI state machine.
///
/// Ownership invariant:
/// - `hold_buf[..*hold_len]` is owned by the C caller (`esi_ctx_t::hold`).
/// - Output bytes are streamed directly to `emit` (C `buf_append`), so no
///   output buffer ownership crosses the FFI boundary.
/// - `<esi:include src="...">` tags invoke `on_include(src)` so C handles
///   POSIX file I/O (`esi_include_read`) and dynamic placeholder registration.
///
/// Returns `Ok(consumed_from_input)` or `Err(code)` on emit/callback error.
#[allow(clippy::too_many_arguments)]
pub fn process_chunk(
    st: &mut LhtEsiState,
    hold_buf: &mut [u8],
    hold_len: &mut usize,
    input: &[u8],
    max_emit: usize,
    mut emit: impl FnMut(&[u8]) -> Result<(), i32>,
    mut on_include: impl FnMut(&[u8]) -> Result<(), i32>,
) -> Result<usize, i32> {
    let hold_cap = hold_buf.len().min(ESI_HOLD_MAX);
    let prev_hold = (*hold_len).min(hold_cap);

    let joined_storage: Vec<u8>;
    let data: &[u8] = if prev_hold > 0 {
        let total = prev_hold
            .checked_add(input.len())
            .ok_or(crate::LHT_RS_ERR_BUF)?;
        let mut v = Vec::new();
        if v.try_reserve_exact(total).is_err() {
            return Err(crate::LHT_RS_ERR_BUF);
        }
        v.extend_from_slice(&hold_buf[..prev_hold]);
        v.extend_from_slice(input);
        *hold_len = 0;
        joined_storage = v;
        &joined_storage
    } else {
        input
    };

    let mut consumed = 0usize;
    let mut emitted = 0usize;

    let mut save_hold = |bytes: &[u8]| {
        let n = bytes.len().min(hold_cap);
        hold_buf[..n].copy_from_slice(&bytes[..n]);
        *hold_len = n;
    };

    while consumed < data.len() {
        let chunk = &data[consumed..];
        let remaining = chunk.len();

        match st.state {
            ESI_STATE_PASSTHROUGH => {
                if let Some(pos) = find_bytes(chunk, ESI_TAG_PREFIX) {
                    let avail = max_emit.saturating_sub(emitted);
                    if pos > avail {
                        if avail > 0 {
                            emit(&chunk[..avail])?;
                        }
                        consumed += avail;
                        break;
                    }
                    let tag_slice = &chunk[pos..];
                    let gt_rel = match find_tag_close_quote_aware(tag_slice) {
                        Some(idx) => idx,
                        None => {
                            if pos > 0 {
                                emit(&chunk[..pos])?;
                                emitted += pos;
                            }
                            let tail = tag_slice.len();
                            if tail <= hold_cap {
                                save_hold(tag_slice);
                                consumed = data.len();
                                break;
                            } else {
                                let rem_avail = max_emit.saturating_sub(emitted);
                                let take = tail.min(rem_avail);
                                if take > 0 {
                                    emit(&tag_slice[..take])?;
                                }
                                consumed += pos + take;
                                break;
                            }
                        }
                    };

                    if pos > 0 {
                        emit(&chunk[..pos])?;
                        emitted += pos;
                    }
                    consumed += pos;

                    let full_tag_len = gt_rel + 1;
                    let full_tag = &tag_slice[..full_tag_len];
                    let tag_rem = &full_tag[ESI_TAG_PREFIX.len()..];
                    let self_closing = gt_rel > 0 && tag_slice[gt_rel - 1] == b'/';

                    if tag_name_matches(tag_rem, b"remove") {
                        consumed += full_tag_len;
                        if !self_closing {
                            st.state = ESI_STATE_STRIP;
                            st.strip_depth = 1;
                            st.strip_is_comment = 0;
                        }
                    } else if tag_name_matches(tag_rem, b"comment") {
                        consumed += full_tag_len;
                        if !self_closing {
                            st.state = ESI_STATE_STRIP;
                            st.strip_depth = 1;
                            st.strip_is_comment = 1;
                        }
                    } else if tag_name_matches(tag_rem, b"include") {
                        if let Some(src) = extract_include_src(full_tag) {
                            on_include(src)?;
                        }
                        consumed += full_tag_len;
                    } else if tag_name_matches(tag_rem, b"vars") {
                        consumed += full_tag_len;
                        if !self_closing {
                            st.state = ESI_STATE_VARS;
                        }
                    } else {
                        let rem_avail = max_emit.saturating_sub(emitted);
                        if ESI_TAG_PREFIX.len() > rem_avail {
                            break;
                        }
                        emit(&full_tag[..ESI_TAG_PREFIX.len()])?;
                        emitted += ESI_TAG_PREFIX.len();
                        consumed += ESI_TAG_PREFIX.len();
                    }
                } else {
                    let k = partial_prefix_tail(chunk, ESI_TAG_PREFIX);
                    let emit_len = remaining - k;
                    let avail = max_emit.saturating_sub(emitted);
                    if emit_len > avail {
                        if avail > 0 {
                            emit(&chunk[..avail])?;
                        }
                        consumed += avail;
                        break;
                    }
                    if emit_len > 0 {
                        emit(&chunk[..emit_len])?;
                        emitted += emit_len;
                    }
                    if k > 0 {
                        save_hold(&chunk[emit_len..]);
                    }
                    consumed = data.len();
                }
            }
            ESI_STATE_STRIP => {
                let (want_close, want_open) = if st.strip_is_comment != 0 {
                    (ESI_COMMENT_CLOSE, ESI_COMMENT_OPEN)
                } else {
                    (ESI_REMOVE_CLOSE, ESI_REMOVE_OPEN)
                };
                let close_pos = find_bytes_ascii_nocase(chunk, want_close);
                let nested_pos = find_bytes_ascii_nocase(chunk, want_open);

                if let Some(npos) = nested_pos {
                    let nested_first = match close_pos {
                        Some(cpos) => npos < cpos,
                        None => true,
                    };
                    if nested_first {
                        let sub = &chunk[npos..];
                        if let Some(gt_rel) = find_tag_close_quote_aware(sub) {
                            let self_closing = gt_rel > 0 && sub[gt_rel - 1] == b'/';
                            if !self_closing {
                                st.strip_depth = st.strip_depth.saturating_add(1);
                            }
                            consumed += npos + gt_rel + 1;
                        } else {
                            if sub.len() <= hold_cap {
                                save_hold(sub);
                            }
                            consumed = data.len();
                        }
                        continue;
                    }
                }

                if let Some(cpos) = close_pos {
                    consumed += cpos + want_close.len();
                    if st.strip_depth > 1 {
                        st.strip_depth -= 1;
                    } else {
                        st.strip_depth = 0;
                        st.state = ESI_STATE_PASSTHROUGH;
                    }
                } else {
                    let k1 = partial_prefix_tail_nocase(chunk, want_close);
                    let k2 = partial_prefix_tail_nocase(chunk, want_open);
                    let k = k1.max(k2);
                    if k > 0 {
                        save_hold(&chunk[remaining - k..]);
                    }
                    consumed = data.len();
                }
            }
            ESI_STATE_VARS => {
                if let Some(cpos) = find_bytes_ascii_nocase(chunk, ESI_VARS_CLOSE) {
                    let avail = max_emit.saturating_sub(emitted);
                    if cpos > avail {
                        if avail > 0 {
                            emit(&chunk[..avail])?;
                        }
                        consumed += avail;
                        break;
                    }
                    if cpos > 0 {
                        emit(&chunk[..cpos])?;
                        emitted += cpos;
                    }
                    consumed += cpos + ESI_VARS_CLOSE.len();
                    st.state = ESI_STATE_PASSTHROUGH;
                } else {
                    let k = partial_prefix_tail_nocase(chunk, ESI_VARS_CLOSE);
                    let emit_len = remaining - k;
                    let avail = max_emit.saturating_sub(emitted);
                    if emit_len > avail {
                        if avail > 0 {
                            emit(&chunk[..avail])?;
                        }
                        consumed += avail;
                        break;
                    }
                    if emit_len > 0 {
                        emit(&chunk[..emit_len])?;
                        emitted += emit_len;
                    }
                    if k > 0 {
                        save_hold(&chunk[emit_len..]);
                    }
                    consumed = data.len();
                }
            }
            _ => {
                let avail = max_emit.saturating_sub(emitted);
                let take = remaining.min(avail);
                if take > 0 {
                    emit(&chunk[..take])?;
                    emitted += take;
                }
                consumed += take;
                if take < remaining {
                    break;
                }
            }
        }
    }

    let consumed_from_input = if prev_hold > 0 {
        if consumed < prev_hold {
            let rem_hold = &data[consumed..prev_hold];
            save_hold(rem_hold);
            0
        } else {
            (consumed - prev_hold).min(input.len())
        }
    } else {
        consumed.min(input.len())
    };
    Ok(consumed_from_input)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_state() -> LhtEsiState {
        LhtEsiState {
            state: ESI_STATE_PASSTHROUGH,
            strip_depth: 0,
            strip_is_comment: 0,
            subrequest: 0,
            dyn_enabled: 1,
            _pad: 0,
            dyn_count: 0,
            dyn_nonce: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        }
    }

    #[test]
    fn quote_aware_src_extraction_ignores_data_src_and_gt_inside_quotes() {
        assert_eq!(
            extract_include_src(b"<esi:include src=\"/frag.html\"/>"),
            Some(&b"/frag.html"[..])
        );
        assert_eq!(
            extract_include_src(b"<esi:include data-src=\"/evil.html\" src='/real.html'/>"),
            Some(&b"/real.html"[..])
        );
        assert_eq!(
            extract_include_src(b"<esi:include data-src=\"/only-data.html\"/>"),
            None
        );
        assert_eq!(
            extract_include_src(b"<esi:include alt=\"a>b\" src=\"/ok.html\"/>"),
            Some(&b"/ok.html"[..])
        );
    }

    #[test]
    fn full_scan_finds_late_esi_tags_past_4kb() {
        let mut buf = vec![b'A'; 8192];
        buf.extend_from_slice(b"<esi:remove>SECRET</esi:remove>");
        assert!(content_has_tags(&buf));
    }

    #[test]
    fn uri_validation_blocks_traversal_dotfiles_and_encoded_bypasses() {
        assert!(dyn_uri_valid(b"/dyn/frag.php?n=7&foo=bar"));
        assert!(!dyn_uri_valid(b"//evil.com/x"));
        assert!(!dyn_uri_valid(b"/.env"));
        assert!(!dyn_uri_valid(b"/a/.git/config"));
        assert!(!dyn_uri_valid(b"/a/../secret"));
        assert!(!dyn_uri_valid(b"/a/%2e%2e/secret"));
        assert!(!dyn_uri_valid(b"/a/%2fsecret"));
        assert!(!dyn_uri_valid(b"/a/%5csecret"));
        assert!(!dyn_uri_valid(b"/a/%00.php"));
        assert!(!dyn_uri_valid(b"/a\\b"));
    }

    #[test]
    fn split_chunk_remove_comment_and_vars_preserve_bytes() {
        let mut st = mk_state();
        let mut hold = [0u8; ESI_HOLD_MAX];
        let mut hold_len = 0usize;
        let mut out = Vec::new();
        let chunks: &[&[u8]] = &[
            b"1<esi:rem",
            b"ove>secret<esi:remove>nested</esi:remove>tail</esi:rem",
            b"ove>2<esi:comment text=\"x>y\"/>3<esi:va",
            b"rs>val</esi:va",
            b"rs>4",
        ];
        for c in chunks {
            let consumed = process_chunk(
                &mut st,
                &mut hold,
                &mut hold_len,
                c,
                ESI_MAX_BUFFER,
                |b| {
                    out.extend_from_slice(b);
                    Ok(())
                },
                |_| Ok(()),
            )
            .unwrap();
            assert_eq!(consumed, c.len());
        }
        assert_eq!(out, b"123val4");
        assert_eq!(st.state, ESI_STATE_PASSTHROUGH);
        assert_eq!(hold_len, 0);
    }

    #[test]
    fn splice_and_strip_enforce_nonce_and_cap() {
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
        let ph = format_placeholder(&nonce, 0).unwrap();
        assert_eq!(match_placeholder(&nonce, &ph), Some(0));
        let forged = [
            0x01, b'L', b'H', b'E', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
        ];
        assert_eq!(match_placeholder(&nonce, &forged), None);

        let mut hold = Vec::new();
        hold.extend_from_slice(b"A");
        hold.extend_from_slice(&ph);
        hold.extend_from_slice(b"B");
        hold.extend_from_slice(&ph);
        hold.extend_from_slice(b"C");

        let (matches, cap) = dyn_splice_calc(&nonce, 0, &hold, 3).unwrap();
        assert_eq!(matches, 2);
        assert_eq!(cap, 9);
        let mut out = vec![0u8; cap];
        let written = dyn_splice_into(&nonce, 0, &hold, b"XYZ", &mut out);
        assert_eq!(&out[..written], b"AXYZBXYZC");

        // Overflowing ESI_MAX_BUFFER must fail cleanly with LHT_RS_ERR_BUF (no mid-body truncation)
        assert_eq!(
            dyn_splice_calc(&nonce, 0, &hold, ESI_MAX_BUFFER),
            Err(crate::LHT_RS_ERR_BUF)
        );

        let remaining = dyn_strip_remaining_in_place(&nonce, &mut hold);
        assert_eq!(&hold[..remaining], b"ABC");
    }

    #[test]
    fn mixed_case_remove_comment_and_vars_tags_match_cleanly() {
        let mut st = LhtEsiState {
            state: ESI_STATE_PASSTHROUGH,
            strip_depth: 0,
            strip_is_comment: 0,
            subrequest: 0,
            dyn_enabled: 0,
            _pad: 0,
            dyn_count: 0,
            dyn_nonce: [0; 8],
        };
        let mut hold = [0u8; ESI_HOLD_MAX];
        let mut hold_len = 0usize;
        let mut out = Vec::new();
        let chunks: &[&[u8]] = &[
            b"A<esi:REMOVE>gone</esi:RE",
            b"MOVE>B<esi:Comment>c</esi:COMMENT>C<esi:VARS>ok</esi:Va",
            b"Rs>D",
        ];
        for c in chunks {
            let consumed = process_chunk(
                &mut st,
                &mut hold,
                &mut hold_len,
                c,
                ESI_MAX_BUFFER,
                |b| {
                    out.extend_from_slice(b);
                    Ok(())
                },
                |_| Ok(()),
            )
            .unwrap();
            assert_eq!(consumed, c.len());
        }
        assert_eq!(out, b"ABCokD");
        assert_eq!(st.state, ESI_STATE_PASSTHROUGH);
        assert_eq!(hold_len, 0);
        assert!(content_has_tags(b"prefix <esi:REMOVE>x</esi:REMOVE>"));
        assert!(!content_has_tags(b"prefix <ESI:remove>x</ESI:remove>"));
    }

    #[test]
    fn should_process_rejects_compressed_and_non_html() {
        assert!(should_process(b"text/html; charset=utf-8", b""));
        assert!(should_process(b"application/xhtml+xml", b"  identity  "));
        assert!(!should_process(b"text/html", b"gzip"));
        assert!(!should_process(b"text/html", b"zstd"));
        assert!(!should_process(b"text/html-evil", b""));
    }
}
