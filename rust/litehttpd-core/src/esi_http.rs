//! Pure-std, zero-allocation, bounded incremental HTTP/1.1 + RFC 9112 Chunked
//! response parser for dynamic ESI loopback sub-requests.
//!
//! Security & resource bounds (strictly enforced):
//! - Decoded body hard cap: `LHT_ESI_HTTP_MAX_BODY_BYTES` = 64 KiB (`ESI_DYN_BODY_MAX`).
//! - Header block hard cap: `LHT_ESI_HTTP_MAX_HEADER_BYTES` = 8 KiB.
//! - Total wire bytes hard cap: `LHT_ESI_HTTP_MAX_WIRE_BYTES` = 128 KiB (defeats
//!   1-byte chunk-framing & trailer amplification DoS).
//! - Max chunk count: `LHT_ESI_HTTP_MAX_CHUNKS` = 4096.
//! - Anti-smuggling: rejects `Content-Length` + `Transfer-Encoding` conflict,
//!   duplicate `Content-Length`, duplicate/compound `Transfer-Encoding`, bare LF,
//!   obs-fold headers, NUL bytes in headers/framing, and non-identity `Content-Encoding`.

use crate::{LHT_RS_ERR_ARG, LHT_RS_ERR_BUF, LHT_RS_ERR_VERIFY, LHT_RS_OK};

pub const LHT_ESI_HTTP_MAX_HEADER_BYTES: usize = 8192;
pub const LHT_ESI_HTTP_MAX_BODY_BYTES: usize = 65536;
pub const LHT_ESI_HTTP_MAX_WIRE_BYTES: usize = 131072;
pub const LHT_ESI_HTTP_MAX_CHUNKS: u32 = 4096;
pub const LHT_ESI_HTTP_MAX_LINE_BYTES: usize = 2048;

pub const LHT_ESI_HTTP_NEED_MORE: i32 = 0;
pub const LHT_ESI_HTTP_COMPLETE: i32 = 1;

pub const LHT_ESI_HTTP_FLAG_CHUNKED: u32 = 1 << 0;
pub const LHT_ESI_HTTP_FLAG_HAS_CL: u32 = 1 << 1;

pub const PHASE_HEADERS: u32 = 0;
pub const PHASE_BODY_CL: u32 = 1;
pub const PHASE_BODY_EOF: u32 = 2;
pub const PHASE_CHUNK_SIZE: u32 = 3;
pub const PHASE_CHUNK_DATA: u32 = 4;
pub const PHASE_CHUNK_DATA_CR: u32 = 5;
pub const PHASE_CHUNK_DATA_LF: u32 = 6;
pub const PHASE_CHUNK_TRAILER: u32 = 7;
pub const PHASE_DONE: u32 = 8;
pub const PHASE_ERROR: u32 = 9;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LhtEsiHttpState {
    pub phase: u32,
    pub flags: u32,
    pub status_code: u32,
    pub chunk_count: u32,
    pub expected_cl: u64,
    pub body_received: u64,
    pub wire_received: u64,
    pub chunk_rem: u64,
    pub line_len: u32,
    pub _pad: u32,
}

impl LhtEsiHttpState {
    pub fn init(&mut self) {
        *self = Self {
            phase: PHASE_HEADERS,
            flags: 0,
            status_code: 0,
            chunk_count: 0,
            expected_cl: 0,
            body_received: 0,
            wire_received: 0,
            chunk_rem: 0,
            line_len: 0,
            _pad: 0,
        };
    }
}

fn write_err(err_out: &mut [u8], msg: &str) {
    if err_out.is_empty() {
        return;
    }
    let bytes = msg.as_bytes();
    let n = if bytes.len() >= err_out.len() {
        err_out.len() - 1
    } else {
        bytes.len()
    };
    err_out[..n].copy_from_slice(&bytes[..n]);
    err_out[n] = 0;
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while !s.is_empty() && (s[0] == b' ' || s[0] == b'\t') {
        s = &s[1..];
    }
    while !s.is_empty() && (s[s.len() - 1] == b' ' || s[s.len() - 1] == b'\t') {
        s = &s[..s.len() - 1];
    }
    s
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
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
}

fn parse_headers(
    st: &mut LhtEsiHttpState,
    hdr_block: &[u8],
    err_out: &mut [u8],
) -> Result<(), i32> {
    // Reject any NUL bytes inside the header block.
    if hdr_block.contains(&0u8) {
        write_err(err_out, "nul in headers");
        return Err(LHT_RS_ERR_VERIFY);
    }

    // Split status line and header lines strictly on "\r\n".
    let first_end = match find_crlf(hdr_block, 0) {
        Some(i) => i,
        None => hdr_block.len(),
    };
    let status_line = &hdr_block[..first_end];
    if status_line.contains(&b'\r') || status_line.contains(&b'\n') {
        write_err(err_out, "bare cr/lf in status line");
        return Err(LHT_RS_ERR_VERIFY);
    }
    if status_line.len() < 12
        || !(status_line.starts_with(b"HTTP/1.1 ") || status_line.starts_with(b"HTTP/1.0 "))
    {
        write_err(err_out, "non-http status line");
        return Err(LHT_RS_ERR_VERIFY);
    }
    if !status_line[9].is_ascii_digit()
        || !status_line[10].is_ascii_digit()
        || !status_line[11].is_ascii_digit()
    {
        write_err(err_out, "invalid status code");
        return Err(LHT_RS_ERR_VERIFY);
    }
    if status_line.len() > 12 && status_line[12] != b' ' {
        write_err(err_out, "invalid status delimiter");
        return Err(LHT_RS_ERR_VERIFY);
    }
    let code = ((status_line[9] - b'0') as u32) * 100
        + ((status_line[10] - b'0') as u32) * 10
        + ((status_line[11] - b'0') as u32);
    st.status_code = code;
    if code != 200 {
        let msg = format!("status={}", code);
        write_err(err_out, &msg);
        return Err(LHT_RS_ERR_VERIFY);
    }

    let mut has_cl = false;
    let mut expected_cl: u64 = 0;
    let mut has_te = false;

    if first_end < hdr_block.len() {
        let mut pos = first_end + 2;
        while pos < hdr_block.len() {
            let line_end = match find_crlf(hdr_block, pos) {
                Some(i) => i,
                None => hdr_block.len(),
            };
            let line = &hdr_block[pos..line_end];
            if line.is_empty() {
                write_err(err_out, "empty header line");
                return Err(LHT_RS_ERR_VERIFY);
            }
            if line.contains(&b'\r') || line.contains(&b'\n') {
                write_err(err_out, "bare cr/lf in header");
                return Err(LHT_RS_ERR_VERIFY);
            }
            if line[0] == b' ' || line[0] == b'\t' {
                write_err(err_out, "obs-fold header rejected");
                return Err(LHT_RS_ERR_VERIFY);
            }
            let colon = match line.iter().position(|&b| b == b':') {
                Some(c) if c > 0 => c,
                _ => {
                    write_err(err_out, "malformed header");
                    return Err(LHT_RS_ERR_VERIFY);
                }
            };
            let name = &line[..colon];
            if !name.iter().all(|&b| is_tchar(b)) {
                write_err(err_out, "invalid header name");
                return Err(LHT_RS_ERR_VERIFY);
            }
            let val = trim_ows(&line[colon + 1..]);

            if name.eq_ignore_ascii_case(b"Transfer-Encoding") {
                if has_te {
                    write_err(err_out, "duplicate transfer-encoding");
                    return Err(LHT_RS_ERR_VERIFY);
                }
                if !val.eq_ignore_ascii_case(b"chunked") {
                    write_err(err_out, "unsupported transfer-encoding");
                    return Err(LHT_RS_ERR_VERIFY);
                }
                has_te = true;
            } else if name.eq_ignore_ascii_case(b"Content-Encoding") {
                if !val.is_empty() && !val.eq_ignore_ascii_case(b"identity") {
                    write_err(err_out, "compressed fragment rejected");
                    return Err(LHT_RS_ERR_VERIFY);
                }
            } else if name.eq_ignore_ascii_case(b"Content-Length") {
                if has_cl {
                    write_err(err_out, "duplicate content-length");
                    return Err(LHT_RS_ERR_VERIFY);
                }
                if val.is_empty() || !val.iter().all(|b| b.is_ascii_digit()) {
                    write_err(err_out, "invalid content-length");
                    return Err(LHT_RS_ERR_VERIFY);
                }
                let mut cl: u64 = 0;
                for &b in val {
                    cl = match cl
                        .checked_mul(10)
                        .and_then(|x| x.checked_add((b - b'0') as u64))
                    {
                        Some(v) => v,
                        None => {
                            write_err(err_out, "content-length overflow");
                            return Err(LHT_RS_ERR_VERIFY);
                        }
                    };
                }
                if cl > LHT_ESI_HTTP_MAX_BODY_BYTES as u64 {
                    write_err(err_out, "content-length exceeds limit");
                    return Err(LHT_RS_ERR_VERIFY);
                }
                has_cl = true;
                expected_cl = cl;
            }

            if line_end >= hdr_block.len() {
                break;
            }
            pos = line_end + 2;
        }
    }

    if has_te && has_cl {
        write_err(err_out, "cl+te conflict");
        return Err(LHT_RS_ERR_VERIFY);
    }

    if has_te {
        st.flags |= LHT_ESI_HTTP_FLAG_CHUNKED;
        st.phase = PHASE_CHUNK_SIZE;
    } else if has_cl {
        st.flags |= LHT_ESI_HTTP_FLAG_HAS_CL;
        st.expected_cl = expected_cl;
        st.phase = if expected_cl == 0 {
            PHASE_DONE
        } else {
            PHASE_BODY_CL
        };
    } else {
        st.phase = PHASE_BODY_EOF;
    }
    Ok(())
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    if buf.len() < start + 2 {
        return None;
    }
    let mut i = start;
    while i + 1 < buf.len() {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_chunk_size_line(line: &[u8], err_out: &mut [u8]) -> Result<u64, i32> {
    if line.is_empty() {
        write_err(err_out, "empty chunk size");
        return Err(LHT_RS_ERR_VERIFY);
    }
    if line.contains(&0u8) || line.contains(&b'\r') || line.contains(&b'\n') {
        write_err(err_out, "invalid control in chunk size");
        return Err(LHT_RS_ERR_VERIFY);
    }
    let (size_raw, ext_opt) = match line.iter().position(|&b| b == b';') {
        Some(semi) => (&line[..semi], Some(&line[semi + 1..])),
        None => (line, None),
    };
    // Reject leading whitespace; allow RFC 9112 BWS only immediately before `;ext`.
    if size_raw.is_empty() || size_raw[0] == b' ' || size_raw[0] == b'\t' {
        write_err(err_out, "invalid chunk size whitespace");
        return Err(LHT_RS_ERR_VERIFY);
    }
    let mut size_part = size_raw;
    if ext_opt.is_some() {
        while !size_part.is_empty()
            && (size_part[size_part.len() - 1] == b' ' || size_part[size_part.len() - 1] == b'\t')
        {
            size_part = &size_part[..size_part.len() - 1];
        }
    }
    if size_part.is_empty() {
        write_err(err_out, "empty chunk size");
        return Err(LHT_RS_ERR_VERIFY);
    }
    if let Some(ext) = ext_opt {
        for &b in ext {
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                write_err(err_out, "invalid chunk extension");
                return Err(LHT_RS_ERR_VERIFY);
            }
        }
    }

    let mut val: u64 = 0;
    for &b in size_part {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => 10 + (b - b'a') as u64,
            b'A'..=b'F' => 10 + (b - b'A') as u64,
            _ => {
                write_err(err_out, "invalid chunk hex digit");
                return Err(LHT_RS_ERR_VERIFY);
            }
        };
        val = match val.checked_mul(16).and_then(|x| x.checked_add(digit)) {
            Some(v) => v,
            None => {
                write_err(err_out, "chunk size overflow");
                return Err(LHT_RS_ERR_VERIFY);
            }
        };
        if val > LHT_ESI_HTTP_MAX_BODY_BYTES as u64 {
            write_err(err_out, "chunk size exceeds limit");
            return Err(LHT_RS_ERR_VERIFY);
        }
    }
    Ok(val)
}

fn validate_trailer_line(line: &[u8], err_out: &mut [u8]) -> Result<(), i32> {
    if line.contains(&0u8) || line.contains(&b'\r') || line.contains(&b'\n') {
        write_err(err_out, "invalid control in trailer");
        return Err(LHT_RS_ERR_VERIFY);
    }
    if line[0] == b' ' || line[0] == b'\t' {
        write_err(err_out, "obs-fold trailer rejected");
        return Err(LHT_RS_ERR_VERIFY);
    }
    let colon = match line.iter().position(|&b| b == b':') {
        Some(c) if c > 0 => c,
        _ => {
            write_err(err_out, "malformed trailer");
            return Err(LHT_RS_ERR_VERIFY);
        }
    };
    if !line[..colon].iter().all(|&b| is_tchar(b)) {
        write_err(err_out, "invalid trailer name");
        return Err(LHT_RS_ERR_VERIFY);
    }
    Ok(())
}

/// Feed one received wire chunk into the incremental HTTP/1.1 + Chunked parser.
///
/// Decoded body bytes are appended to `body_out[st.body_received..]`.
/// Returns:
/// - `LHT_ESI_HTTP_NEED_MORE` (0) when more bytes are required;
/// - `LHT_ESI_HTTP_COMPLETE` (1) when a full valid response has been parsed;
/// - negative `LHT_RS_ERR_*` on protocol/limit violation (`st.phase` set to `PHASE_ERROR`).
pub fn feed(
    st: &mut LhtEsiHttpState,
    scratch: &mut [u8],
    input: &[u8],
    body_out: &mut [u8],
    err_out: &mut [u8],
) -> i32 {
    if scratch.len() < LHT_ESI_HTTP_MAX_HEADER_BYTES {
        st.phase = PHASE_ERROR;
        write_err(err_out, "scratch too small");
        return LHT_RS_ERR_BUF;
    }
    if st.phase == PHASE_DONE {
        return LHT_ESI_HTTP_COMPLETE;
    }
    if st.phase == PHASE_ERROR {
        return LHT_RS_ERR_VERIFY;
    }

    let body_cap = body_out.len().min(LHT_ESI_HTTP_MAX_BODY_BYTES);
    let mut idx = 0usize;

    while idx < input.len() {
        if st.phase == PHASE_DONE {
            return LHT_ESI_HTTP_COMPLETE;
        }
        // Account wire bytes up front per consumed unit to bound total amplification.
        if st.wire_received >= LHT_ESI_HTTP_MAX_WIRE_BYTES as u64 {
            st.phase = PHASE_ERROR;
            write_err(err_out, "wire response exceeds limit");
            return LHT_RS_ERR_VERIFY;
        }

        match st.phase {
            PHASE_HEADERS => {
                let b = input[idx];
                idx += 1;
                st.wire_received += 1;

                let cur = st.line_len as usize;
                if cur >= LHT_ESI_HTTP_MAX_HEADER_BYTES {
                    st.phase = PHASE_ERROR;
                    write_err(err_out, "headers exceed limit");
                    return LHT_RS_ERR_VERIFY;
                }
                scratch[cur] = b;
                st.line_len = (cur + 1) as u32;
                let new_len = cur + 1;
                if new_len >= 4
                    && scratch[new_len - 4] == b'\r'
                    && scratch[new_len - 3] == b'\n'
                    && scratch[new_len - 2] == b'\r'
                    && scratch[new_len - 1] == b'\n'
                {
                    let hdr_len = new_len - 4;
                    st.line_len = 0;
                    if let Err(code) = parse_headers(st, &scratch[..hdr_len], err_out) {
                        st.phase = PHASE_ERROR;
                        return code;
                    }
                    if st.phase == PHASE_DONE {
                        return LHT_ESI_HTTP_COMPLETE;
                    }
                }
            }

            PHASE_BODY_CL => {
                let rem_cl = (st.expected_cl - st.body_received) as usize;
                let avail = input.len() - idx;
                let wire_rem = (LHT_ESI_HTTP_MAX_WIRE_BYTES as u64 - st.wire_received) as usize;
                let take = avail.min(rem_cl);
                if take > wire_rem {
                    st.phase = PHASE_ERROR;
                    write_err(err_out, "wire response exceeds limit");
                    return LHT_RS_ERR_VERIFY;
                }
                let dst_off = st.body_received as usize;
                if dst_off + take > body_cap {
                    st.phase = PHASE_ERROR;
                    write_err(err_out, "body exceeds limit");
                    return LHT_RS_ERR_BUF;
                }
                body_out[dst_off..dst_off + take].copy_from_slice(&input[idx..idx + take]);
                st.body_received += take as u64;
                st.wire_received += take as u64;
                idx += take;
                if st.body_received == st.expected_cl {
                    st.phase = PHASE_DONE;
                    return LHT_ESI_HTTP_COMPLETE;
                }
            }

            PHASE_BODY_EOF => {
                let avail = input.len() - idx;
                let wire_rem = (LHT_ESI_HTTP_MAX_WIRE_BYTES as u64 - st.wire_received) as usize;
                if avail > wire_rem {
                    st.phase = PHASE_ERROR;
                    write_err(err_out, "wire response exceeds limit");
                    return LHT_RS_ERR_VERIFY;
                }
                let dst_off = st.body_received as usize;
                if dst_off + avail > body_cap {
                    st.phase = PHASE_ERROR;
                    write_err(err_out, "body exceeds limit");
                    return LHT_RS_ERR_VERIFY;
                }
                body_out[dst_off..dst_off + avail].copy_from_slice(&input[idx..idx + avail]);
                st.body_received += avail as u64;
                st.wire_received += avail as u64;
                idx += avail;
            }

            PHASE_CHUNK_SIZE => {
                let b = input[idx];
                idx += 1;
                st.wire_received += 1;

                let cur = st.line_len as usize;
                if b == b'\n' {
                    if cur == 0 || scratch[cur - 1] != b'\r' {
                        st.phase = PHASE_ERROR;
                        write_err(err_out, "bare lf in chunk size");
                        return LHT_RS_ERR_VERIFY;
                    }
                    let line_end = cur - 1;
                    st.line_len = 0;
                    let sz = match parse_chunk_size_line(&scratch[..line_end], err_out) {
                        Ok(v) => v,
                        Err(code) => {
                            st.phase = PHASE_ERROR;
                            return code;
                        }
                    };
                    if sz == 0 {
                        st.phase = PHASE_CHUNK_TRAILER;
                    } else {
                        st.chunk_count = st.chunk_count.saturating_add(1);
                        if st.chunk_count > LHT_ESI_HTTP_MAX_CHUNKS {
                            st.phase = PHASE_ERROR;
                            write_err(err_out, "too many chunks");
                            return LHT_RS_ERR_VERIFY;
                        }
                        if st.body_received + sz > body_cap as u64 {
                            st.phase = PHASE_ERROR;
                            write_err(err_out, "chunked body exceeds limit");
                            return LHT_RS_ERR_VERIFY;
                        }
                        st.chunk_rem = sz;
                        st.phase = PHASE_CHUNK_DATA;
                    }
                } else {
                    if cur >= LHT_ESI_HTTP_MAX_LINE_BYTES {
                        st.phase = PHASE_ERROR;
                        write_err(err_out, "chunk size line too long");
                        return LHT_RS_ERR_VERIFY;
                    }
                    scratch[cur] = b;
                    st.line_len = (cur + 1) as u32;
                }
            }

            PHASE_CHUNK_DATA => {
                let rem = st.chunk_rem as usize;
                let avail = input.len() - idx;
                let wire_rem = (LHT_ESI_HTTP_MAX_WIRE_BYTES as u64 - st.wire_received) as usize;
                let take = avail.min(rem);
                if take > wire_rem {
                    st.phase = PHASE_ERROR;
                    write_err(err_out, "wire response exceeds limit");
                    return LHT_RS_ERR_VERIFY;
                }
                let dst_off = st.body_received as usize;
                if dst_off + take > body_cap {
                    st.phase = PHASE_ERROR;
                    write_err(err_out, "chunked body exceeds limit");
                    return LHT_RS_ERR_BUF;
                }
                body_out[dst_off..dst_off + take].copy_from_slice(&input[idx..idx + take]);
                st.body_received += take as u64;
                st.wire_received += take as u64;
                st.chunk_rem -= take as u64;
                idx += take;
                if st.chunk_rem == 0 {
                    st.phase = PHASE_CHUNK_DATA_CR;
                }
            }

            PHASE_CHUNK_DATA_CR => {
                let b = input[idx];
                idx += 1;
                st.wire_received += 1;
                if b != b'\r' {
                    st.phase = PHASE_ERROR;
                    write_err(err_out, "missing cr after chunk data");
                    return LHT_RS_ERR_VERIFY;
                }
                st.phase = PHASE_CHUNK_DATA_LF;
            }

            PHASE_CHUNK_DATA_LF => {
                let b = input[idx];
                idx += 1;
                st.wire_received += 1;
                if b != b'\n' {
                    st.phase = PHASE_ERROR;
                    write_err(err_out, "missing lf after chunk data");
                    return LHT_RS_ERR_VERIFY;
                }
                st.phase = PHASE_CHUNK_SIZE;
            }

            PHASE_CHUNK_TRAILER => {
                let b = input[idx];
                idx += 1;
                st.wire_received += 1;

                let cur = st.line_len as usize;
                if b == b'\n' {
                    if cur == 0 || scratch[cur - 1] != b'\r' {
                        st.phase = PHASE_ERROR;
                        write_err(err_out, "bare lf in chunk trailer");
                        return LHT_RS_ERR_VERIFY;
                    }
                    let line_end = cur - 1;
                    st.line_len = 0;
                    if line_end == 0 {
                        st.phase = PHASE_DONE;
                        return LHT_ESI_HTTP_COMPLETE;
                    }
                    if let Err(code) = validate_trailer_line(&scratch[..line_end], err_out) {
                        st.phase = PHASE_ERROR;
                        return code;
                    }
                } else {
                    if cur >= LHT_ESI_HTTP_MAX_LINE_BYTES {
                        st.phase = PHASE_ERROR;
                        write_err(err_out, "chunk trailer line too long");
                        return LHT_RS_ERR_VERIFY;
                    }
                    scratch[cur] = b;
                    st.line_len = (cur + 1) as u32;
                }
            }

            _ => {
                st.phase = PHASE_ERROR;
                write_err(err_out, "invalid parser phase");
                return LHT_RS_ERR_ARG;
            }
        }
    }

    if st.phase == PHASE_DONE {
        LHT_ESI_HTTP_COMPLETE
    } else {
        LHT_ESI_HTTP_NEED_MORE
    }
}

/// Finalize parsing once the socket closes (`saw_eof != 0`) or times out (`saw_eof == 0`).
pub fn finish(st: &mut LhtEsiHttpState, saw_eof: bool, err_out: &mut [u8]) -> i32 {
    match st.phase {
        PHASE_DONE => LHT_RS_OK,
        PHASE_BODY_EOF if saw_eof => {
            st.phase = PHASE_DONE;
            LHT_RS_OK
        }
        PHASE_BODY_EOF => {
            st.phase = PHASE_ERROR;
            write_err(err_out, "truncated body (timeout)");
            LHT_RS_ERR_VERIFY
        }
        PHASE_HEADERS => {
            st.phase = PHASE_ERROR;
            write_err(err_out, "incomplete headers");
            LHT_RS_ERR_VERIFY
        }
        PHASE_BODY_CL => {
            st.phase = PHASE_ERROR;
            write_err(err_out, "truncated body");
            LHT_RS_ERR_VERIFY
        }
        PHASE_CHUNK_SIZE | PHASE_CHUNK_DATA | PHASE_CHUNK_DATA_CR | PHASE_CHUNK_DATA_LF
        | PHASE_CHUNK_TRAILER => {
            st.phase = PHASE_ERROR;
            write_err(err_out, "truncated chunked response");
            LHT_RS_ERR_VERIFY
        }
        _ => LHT_RS_ERR_VERIFY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_split(raw: &[u8], step: usize, saw_eof: bool) -> (i32, Vec<u8>, u32, String) {
        let mut st = LhtEsiHttpState {
            phase: 0,
            flags: 0,
            status_code: 0,
            chunk_count: 0,
            expected_cl: 0,
            body_received: 0,
            wire_received: 0,
            chunk_rem: 0,
            line_len: 0,
            _pad: 0,
        };
        st.init();
        let mut scratch = vec![0u8; LHT_ESI_HTTP_MAX_HEADER_BYTES];
        let mut body = vec![0u8; LHT_ESI_HTTP_MAX_BODY_BYTES];
        let mut err = [0u8; 128];

        let mut rc = LHT_ESI_HTTP_NEED_MORE;
        let mut off = 0usize;
        while off < raw.len() {
            let end = (off + step).min(raw.len());
            rc = feed(&mut st, &mut scratch, &raw[off..end], &mut body, &mut err);
            if rc != LHT_ESI_HTTP_NEED_MORE {
                break;
            }
            off = end;
        }
        if rc >= 0 {
            rc = finish(&mut st, saw_eof, &mut err);
        }
        let err_len = err.iter().position(|&b| b == 0).unwrap_or(err.len());
        let err_s = String::from_utf8_lossy(&err[..err_len]).into_owned();
        body.truncate(st.body_received as usize);
        (rc, body, st.flags, err_s)
    }

    #[test]
    fn parses_chunked_across_1byte_splits_with_ext_and_trailers() {
        let raw = b"HTTP/1.1 200 OK\r\n\
Transfer-Encoding: chunked\r\n\
Content-Type: text/html\r\n\
\r\n\
5;ext=1\r\nHello\r\n\
7\r\n, world\r\n\
1\r\n!\r\n\
0;final=yes\r\n\
X-Checksum: abc123\r\n\
\r\n";
        for step in [1usize, 3, 17, 4096] {
            let (rc, body, flags, err) = run_split(raw, step, false);
            assert_eq!(rc, LHT_RS_OK, "step={} err={}", step, err);
            assert_eq!(body, b"Hello, world!");
            assert_eq!(flags & LHT_ESI_HTTP_FLAG_CHUNKED, LHT_ESI_HTTP_FLAG_CHUNKED);
        }
    }

    #[test]
    fn parses_exact_64kib_chunked_body_without_premature_truncation() {
        // 64 chunks * 1024 bytes = exact 65536 bytes (+ framing overhead > 64 KiB)
        let mut raw = Vec::new();
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        let chunk = vec![b'A'; 1024];
        for _ in 0..64 {
            raw.extend_from_slice(b"400\r\n");
            raw.extend_from_slice(&chunk);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");

        let (rc, body, flags, err) = run_split(&raw, 512, false);
        assert_eq!(rc, LHT_RS_OK, "err={}", err);
        assert_eq!(body.len(), LHT_ESI_HTTP_MAX_BODY_BYTES);
        assert_eq!(flags & LHT_ESI_HTTP_FLAG_CHUNKED, LHT_ESI_HTTP_FLAG_CHUNKED);
    }

    #[test]
    fn rejects_smuggling_truncation_and_limits() {
        // CL + TE smuggling conflict
        let cl_te = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let (rc, _, _, err) = run_split(cl_te, 64, true);
        assert_eq!(rc, LHT_RS_ERR_VERIFY);
        assert!(err.contains("cl+te"), "err={}", err);

        // Truncated chunked (missing terminating 0\r\n\r\n)
        let trunc = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
        let (rc2, _, _, err2) = run_split(trunc, 64, true);
        assert_eq!(rc2, LHT_RS_ERR_VERIFY);
        assert!(err2.contains("truncated chunked"), "err={}", err2);

        // Compound TE rejected
        let comp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(run_split(comp, 64, true).0, LHT_RS_ERR_VERIFY);

        // Non-200 status (and "2000" smuggling)
        let s404 = b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope";
        assert_eq!(run_split(s404, 64, true).0, LHT_RS_ERR_VERIFY);
        let s2000 = b"HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(run_split(s2000, 64, true).0, LHT_RS_ERR_VERIFY);

        // Compressed rejected, identity accepted
        let gz = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nhi";
        assert_eq!(run_split(gz, 64, true).0, LHT_RS_ERR_VERIFY);
        let id = b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\nhi";
        let (rc_id, b_id, _, _) = run_split(id, 64, true);
        assert_eq!(rc_id, LHT_RS_OK);
        assert_eq!(b_id, b"hi");

        // > 64 KiB chunked body rejected
        let mut over = Vec::new();
        over.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        over.extend_from_slice(b"10000\r\n");
        over.extend_from_slice(&vec![b'X'; 65536]);
        over.extend_from_slice(b"\r\n1\r\nY\r\n0\r\n\r\n");
        assert_eq!(run_split(&over, 1024, true).0, LHT_RS_ERR_VERIFY);

        // > 4096 tiny 1-byte chunks rejected
        let mut many = Vec::new();
        many.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        for _ in 0..4097 {
            many.extend_from_slice(b"1\r\na\r\n");
        }
        many.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(run_split(&many, 256, true).0, LHT_RS_ERR_VERIFY);
    }
}
