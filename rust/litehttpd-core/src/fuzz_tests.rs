//! Pure-`std` deterministic mutation fuzz tests for all 6 untrusted parsing
//! surfaces in `litehttpd-core`:
//!   1. `altcha` (Base64 + JSON + HMAC/PoW payload verification + challenge render)
//!   2. `esi` (streaming ESI tag/comment/remove/include + variable substitution)
//!   3. `expr` (Apache `ap_expr` lexer + recursive-descent parser + IR bounds)
//!   4. `auth` (Basic Auth Base64/NUL/zeroization + `$apr1$` + `{SHA}` + cost)
//!   5. `botchallenge` (Host, Cookie, XFF, JS escape, template, open-redirect URI)
//!   6. `esi_http` (incremental RFC 9112 HTTP/1.1 + Chunked parser + anti-smuggling)
//!
//! Runs deterministically inside offline `cargo test --offline` (~1s at default
//! 2000 iterations/module). Override iteration count with `LHT_FUZZ_ITERS=N`.

use crate::*;

const DEFAULT_ITERS: usize = 2000;
const INTERESTING_BYTES: [u8; 24] = [
    0x00, b'\r', b'\n', b'\t', b' ', b'"', b'\'', b'\\', b':', b';', b'=', b'/', b'%', b'<', b'>',
    b'&', b'|', b'!', b'(', b')', b'{', b'}', b'[', 0xff,
];

fn fuzz_iters() -> usize {
    std::env::var("LHT_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_ITERS)
}

/// Deterministic xorshift64* PRNG (zero external dependencies, MSRV 1.75 safe).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn next_byte(&mut self) -> u8 {
        if self.next_usize(3) == 0 {
            INTERESTING_BYTES[self.next_usize(INTERESTING_BYTES.len())]
        } else {
            (self.next_u64() & 0xff) as u8
        }
    }

    fn mutate(&mut self, corpus: &[&[u8]], max_len: usize) -> Vec<u8> {
        let seed = corpus[self.next_usize(corpus.len())];
        let mut buf = seed.to_vec();
        let ops = 1 + self.next_usize(6);
        for _ in 0..ops {
            match self.next_usize(7) {
                0 => {
                    // Bit flip
                    if !buf.is_empty() {
                        let idx = self.next_usize(buf.len());
                        let bit = 1u8 << self.next_usize(8);
                        buf[idx] ^= bit;
                    }
                }
                1 => {
                    // Byte replace with interesting or random byte
                    if !buf.is_empty() {
                        let idx = self.next_usize(buf.len());
                        buf[idx] = self.next_byte();
                    }
                }
                2 => {
                    // Insert 1..8 bytes
                    if buf.len() < max_len {
                        let pos = self.next_usize(buf.len() + 1);
                        let n = (1 + self.next_usize(8)).min(max_len - buf.len());
                        for _ in 0..n {
                            let b = self.next_byte();
                            buf.insert(pos, b);
                        }
                    }
                }
                3 => {
                    // Delete slice
                    if !buf.is_empty() {
                        let start = self.next_usize(buf.len());
                        let rem = buf.len() - start;
                        let del = 1 + self.next_usize(rem.min(16));
                        buf.drain(start..start + del);
                    }
                }
                4 => {
                    // Duplicate slice
                    if !buf.is_empty() && buf.len() < max_len {
                        let start = self.next_usize(buf.len());
                        let len = (1 + self.next_usize((buf.len() - start).min(24)))
                            .min(max_len - buf.len());
                        let chunk = buf[start..start + len].to_vec();
                        let dst = self.next_usize(buf.len() + 1);
                        buf.splice(dst..dst, chunk);
                    }
                }
                5 => {
                    // Splice with another seed
                    let other = corpus[self.next_usize(corpus.len())];
                    if !other.is_empty() && buf.len() < max_len {
                        let split_a = self.next_usize(buf.len() + 1);
                        let split_b = self.next_usize(other.len());
                        buf.truncate(split_a);
                        let take = (other.len() - split_b).min(max_len - buf.len());
                        buf.extend_from_slice(&other[split_b..split_b + take]);
                    }
                }
                _ => {
                    // Truncate or extend with repeated byte
                    if self.next_usize(2) == 0 && !buf.is_empty() {
                        let new_len = self.next_usize(buf.len());
                        buf.truncate(new_len);
                    } else if buf.len() < max_len {
                        let add = (1 + self.next_usize(32)).min(max_len - buf.len());
                        let b = self.next_byte();
                        buf.resize(buf.len() + add, b);
                    }
                }
            }
        }
        buf
    }
}

#[test]
fn fuzz_altcha_verify_and_json_b64_never_panic() {
    let corpus: &[&[u8]] = &[
        b"altcha=eyJhbGdvcml0aG0iOiJTSEEtMjU2IiwiY2hhbGxlbmdlIjoiMDBhYiIsIm51bWJlciI6MTIsInNhbHQiOiJhYmM/ZXhwaXJlcz0xNzAwMDAwMTAwIiwic2lnbmF0dXJlIjoiMDAifQ==&target=%2Fhome&sig=00",
        b"{\"payload\":\"eyJ0IjoxfQ==\",\"target\":\"/admin\",\"sig\":\"deadbeef\"}",
        b"altcha=%%%&target=//evil.com&sig=",
        b"{\"a\":{\"b\":{\"c\":[1,2,3,\"\\u0041\\n\\\"\"]}}}",
        b"",
    ];
    let mut rng = Rng::new(0x2800_0001_a17c_ba01);
    let secret = b"0123456789abcdef0123456789abcdef";
    let iters = fuzz_iters();

    for i in 0..iters {
        let mutated = rng.mutate(corpus, 1024);
        let is_json = i32::from(i % 2 == 0);
        let mut out = LhtAltchaVerifyOut {
            challenge_hash_hex: [0u8; 33],
            expires_unix: 0,
            clean_target: [0u8; 2048],
            clean_target_len: 0,
        };
        let rc = unsafe {
            lht_altcha_verify_post(
                mutated.as_ptr(),
                mutated.len(),
                is_json,
                secret.as_ptr(),
                secret.len(),
                b"example.com".as_ptr(),
                11,
                b"203.0.113.9".as_ptr(),
                11,
                1_700_000_000,
                50_000,
                &mut out,
            )
        };
        assert_ne!(rc, LHT_RS_ERR_PANIC, "altcha verify panicked on iter {}", i);
        if rc == LHT_RS_OK {
            assert!(out.clean_target_len < out.clean_target.len());
            assert_eq!(out.clean_target[out.clean_target_len], 0);
        }

        // Also fuzz JSON and Base64 primitives directly.
        let _ = b64::decode_strict(&mutated);
        let _ = json::parse_flat_object(&mutated);
    }
}

#[test]
fn fuzz_esi_streaming_and_vars_stay_bounded() {
    let corpus: &[&[u8]] = &[
        b"<html><esi:include src=\"/frag/nav.html\"/><esi:comment text=\"hi\"/><esi:remove>gone</esi:remove>$(HTTP_HOST)</html>",
        b"<esi:include src=\"/a?x=1&y=2\" onerror=\"continue\"/>",
        b"<esi:remove><esi:remove>nested</esi:remove></esi:remove>",
        b"<esi:include src=\"//evil.com/ssrf\"/>",
        b"$(QUERY_STRING)$(HTTP_USER_AGENT)$(REQUEST_URI)$(HTTP_COOKIE{sid})",
        b"<esi:",
    ];
    let mut rng = Rng::new(0x2800_0002_e510_0002);
    let iters = fuzz_iters();
    let vars = esi::LhtEsiVars {
        user_agent: b"Mozilla/5.0".as_ptr(),
        user_agent_len: 11,
        cookie: b"sid=abc".as_ptr(),
        cookie_len: 7,
        referer: b"https://example.com/".as_ptr(),
        referer_len: 20,
        host: b"example.com".as_ptr(),
        host_len: 11,
        query_string: b"a=1".as_ptr(),
        query_string_len: 3,
        request_method: b"GET".as_ptr(),
        request_method_len: 3,
        remote_addr: b"203.0.113.1".as_ptr(),
        remote_addr_len: 11,
    };

    for i in 0..iters {
        let mutated = rng.mutate(corpus, 1024);
        let _ = esi::content_has_tags(&mutated);
        let _ = esi::dyn_uri_valid(&mutated);

        // Fuzz variable substitution with varying output buffer caps.
        let out_cap = 1 + rng.next_usize(128);
        let mut out_buf = vec![0xAAu8; out_cap];
        let mut out_len = 0usize;
        let rc_vars = unsafe {
            lht_esi_substitute_vars(
                mutated.as_ptr(),
                mutated.len(),
                &vars,
                out_buf.as_mut_ptr(),
                out_cap,
                &mut out_len,
            )
        };
        assert_ne!(rc_vars, LHT_RS_ERR_PANIC, "esi vars panicked on iter {}", i);
        if rc_vars == LHT_RS_OK {
            assert!(out_len < out_cap);
            assert_eq!(out_buf[out_len], 0);
        }

        // Fuzz chunked streaming state machine across random slice splits.
        let mut st = esi::LhtEsiState {
            state: esi::ESI_STATE_PASSTHROUGH,
            strip_depth: 0,
            strip_is_comment: 0,
            subrequest: 0,
            dyn_enabled: 0,
            _pad: 0,
            dyn_count: 0,
            dyn_nonce: [0u8; esi::ESI_PH_NONCE_LEN],
        };
        let mut hold = [0u8; 256];
        let mut hold_len = 0usize;
        let mut off = 0usize;
        let mut emitted = 0usize;
        while off < mutated.len() {
            let step = (1 + rng.next_usize(31)).min(mutated.len() - off);
            let chunk = &mutated[off..off + step];
            let max_emit = 1 + rng.next_usize(64);
            let res = esi::process_chunk(
                &mut st,
                &mut hold,
                &mut hold_len,
                chunk,
                max_emit,
                |bytes| {
                    emitted += bytes.len();
                    Ok(())
                },
                |_src, avail| {
                    if avail >= 4 {
                        Ok(Some(4))
                    } else if avail == max_emit {
                        Ok(Some(0))
                    } else {
                        Ok(None)
                    }
                },
            );
            assert!(hold_len <= hold.len());
            if let Ok(consumed) = res {
                assert!(consumed <= chunk.len());
                if consumed == 0 {
                    break;
                }
                off += consumed;
            } else {
                break;
            }
        }
        assert!(emitted <= 1024 * 64);
    }
}

#[test]
fn fuzz_expr_parser_maintains_ir_invariants() {
    let corpus: &[&[u8]] = &[
        b"%{REQUEST_URI} == '/admin' && %{REQUEST_METHOD} != 'GET'",
        b"\"%{REQUEST_URI}\" == \"/wp-login.php\" || %{HTTP:User-Agent} =~ /curl|wget/i",
        b"!(-f %{REQUEST_FILENAME} || -d %{REQUEST_FILENAME})",
        b"-R '192.168.0.0/16' && tolower(%{HTTP_HOST}) == 'example.com'",
        b"%{CONTENT_LENGTH} -gt 1024 && %{SERVER_PORT} -eq 443",
        b"((((%{HTTPS} == 'on'))))",
        b"%{REQUEST_URI} !~ m#^/static/#",
        b"",
    ];
    let mut rng = Rng::new(0x2800_0003_e890_0003);
    let iters = fuzz_iters();
    let mut ir = Box::new(expr::LhtExprIr {
        nodes: [expr::LhtExprIrNode::ZERO; expr::LHT_EXPR_MAX_NODES],
        str_pool: [0u8; expr::LHT_EXPR_STR_POOL_CAP],
        root: expr::LHT_EXPR_NODE_NONE,
        node_count: 0,
        str_used: 0,
    });

    for i in 0..iters {
        let mutated = rng.mutate(corpus, 512);
        let rc = unsafe { lht_expr_parse(mutated.as_ptr(), mutated.len(), &mut *ir) };
        assert_ne!(rc, LHT_RS_ERR_PANIC, "expr parse panicked on iter {}", i);
        if rc == LHT_RS_OK {
            let count = ir.node_count as usize;
            assert!(count > 0 && count <= expr::LHT_EXPR_MAX_NODES);
            assert!((ir.root as usize) < count);
            assert!((ir.str_used as usize) <= expr::LHT_EXPR_STR_POOL_CAP);
            for idx in 0..count {
                let n = &ir.nodes[idx];
                if n.left != expr::LHT_EXPR_NODE_NONE {
                    assert!((n.left as usize) < count);
                }
                if n.right != expr::LHT_EXPR_NODE_NONE {
                    assert!((n.right as usize) < count);
                }
                let end = (n.str_off as usize).saturating_add(n.str_len as usize);
                assert!(end <= ir.str_used as usize);
            }
        } else {
            assert_eq!(ir.node_count, 0);
            assert_eq!(ir.root, expr::LHT_EXPR_NODE_NONE);
        }
    }
}

#[test]
fn fuzz_auth_basic_and_htpasswd_zeroize_on_error() {
    let corpus_hdr: &[&[u8]] = &[
        b"Basic dXNlcjpwYXNz",
        b"basic Y29sb246cDphOnM6cw==",
        b"Basic YXByAHg6cGFzcw==",
        b"Basic YR==",
        b"Bearer token",
        b"Basic ",
        b"",
    ];
    let corpus_hash: &[&[u8]] = &[
        b"$apr1$12345678$4GdAkRFE4EJOZKwlclo3v1",
        b"{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=",
        b"$2y$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
        b"$6$rounds=5000$saltsalt$hashhash",
        b"$5$rounds=99999999999999999999$s$h",
        b"$apr1$$",
        b"",
    ];
    let mut rng = Rng::new(0x2800_0004_a074_0004);
    let iters = fuzz_iters();

    for i in 0..iters {
        let hdr = rng.mutate(corpus_hdr, 512);
        let ucap = 1 + rng.next_usize(64);
        let pcap = 1 + rng.next_usize(64);
        let mut user = vec![0x5Au8; ucap];
        let mut pass = vec![0xA5u8; pcap];
        let mut ulen = 999usize;
        let mut plen = 999usize;

        let rc = unsafe {
            lht_auth_parse_basic(
                hdr.as_ptr(),
                hdr.len(),
                user.as_mut_ptr(),
                ucap,
                &mut ulen,
                pass.as_mut_ptr(),
                pcap,
                &mut plen,
            )
        };
        assert_ne!(rc, LHT_RS_ERR_PANIC, "auth basic panicked on iter {}", i);
        if rc == LHT_RS_OK {
            assert!(ulen < ucap);
            assert!(plen < pcap);
            assert_eq!(user[ulen], 0);
            assert_eq!(pass[plen], 0);
            assert!(!user[..ulen].contains(&0));
            assert!(!pass[..plen].contains(&0));
        } else {
            // Security invariant: failed parses MUST zeroize both sensitive output buffers.
            assert_eq!(ulen, 0);
            assert_eq!(plen, 0);
            assert!(user.iter().all(|&b| b == 0));
            assert!(pass.iter().all(|&b| b == 0));
        }

        let hash = rng.mutate(corpus_hash, 256);
        let pw = rng.mutate(&[b"myPassword", b"password", b"", b"a:b:c\0d"], 128);
        let rc_apr1 =
            unsafe { lht_htpasswd_verify_apr1(hash.as_ptr(), hash.len(), pw.as_ptr(), pw.len()) };
        assert_ne!(rc_apr1, LHT_RS_ERR_PANIC);
        let rc_sha1 =
            unsafe { lht_htpasswd_verify_sha1(hash.as_ptr(), hash.len(), pw.as_ptr(), pw.len()) };
        assert_ne!(rc_sha1, LHT_RS_ERR_PANIC);
        let mut bc_cost = 0i32;
        let mut sha_rounds = 0i64;
        let rc_cost = unsafe {
            lht_htpasswd_parse_cost(hash.as_ptr(), hash.len(), &mut bc_cost, &mut sha_rounds)
        };
        assert_ne!(rc_cost, LHT_RS_ERR_PANIC);
    }
}

#[test]
fn fuzz_botchallenge_parsers_and_safe_target_uri_invariants() {
    let corpus_uri: &[&[u8]] = &[
        b"/wp-login.php",
        b"//evil.com/phish",
        b"/\\evil.com/phish",
        b"http://evil.com/",
        b"/ok\r\nSet-Cookie: evil=1",
        b"/path?a=1&__lhc=12345&b=2",
        b"",
    ];
    let corpus_hdr: &[&[u8]] = &[
        b"__lhc=1700000100.abcdef0123456789; foo=bar",
        b"[2001:db8::1]:8443",
        b"EXAMPLE.COM:443",
        b"198.51.100.1, 203.0.113.5, ::ffff:192.0.2.9",
        b"<html>{{CHALLENGE}} {{TARGET}} {{SALT}} {{DIFFICULTY}}</html>",
        b"__lhc=9999999999&x=1",
    ];
    let mut rng = Rng::new(0x2800_0005_b07c_0005);
    let iters = fuzz_iters();
    let secret = b"botchallenge-fuzz-secret-32bytes";

    for i in 0..iters {
        let uri = rng.mutate(corpus_uri, 256);
        let qs = rng.mutate(corpus_uri, 256);
        let hdr = rng.mutate(corpus_hdr, 256);

        // Safe target URI invariant: must NEVER produce open-redirect (// or /\) or CRLF.
        let mut out = [0u8; 512];
        let mut out_len = 0usize;
        let rc_uri = unsafe {
            lht_bc_build_safe_target_uri(
                uri.as_ptr(),
                uri.len(),
                qs.as_ptr(),
                qs.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut out_len,
            )
        };
        assert_ne!(rc_uri, LHT_RS_ERR_PANIC, "safe uri panicked on iter {}", i);
        if rc_uri == LHT_RS_OK {
            let safe = &out[..out_len];
            assert!(safe.starts_with(b"/"), "safe uri must start with '/'");
            assert!(
                !safe.starts_with(b"//") && !safe.starts_with(b"/\\"),
                "open-redirect leak in safe uri: {:?}",
                String::from_utf8_lossy(safe)
            );
            assert!(
                !safe.contains(&b'\r') && !safe.contains(&b'\n') && !safe.contains(&0),
                "CRLF/NUL leak in safe uri"
            );
        }

        let mut tmp = [0u8; 256];
        let mut tlen = 0usize;
        assert_ne!(
            unsafe {
                lht_bc_normalize_host(
                    hdr.as_ptr(),
                    hdr.len(),
                    tmp.as_mut_ptr(),
                    tmp.len(),
                    &mut tlen,
                )
            },
            LHT_RS_ERR_PANIC
        );
        assert_ne!(
            unsafe {
                lht_bc_find_cookie(
                    hdr.as_ptr(),
                    hdr.len(),
                    b"__lhc".as_ptr(),
                    5,
                    tmp.as_mut_ptr(),
                    tmp.len(),
                    &mut tlen,
                )
            },
            LHT_RS_ERR_PANIC
        );
        assert_ne!(
            unsafe {
                lht_bc_xff_rightmost(
                    hdr.as_ptr(),
                    hdr.len(),
                    tmp.as_mut_ptr(),
                    tmp.len(),
                    &mut tlen,
                )
            },
            LHT_RS_ERR_PANIC
        );
        assert_ne!(
            unsafe {
                lht_bc_js_escape(
                    hdr.as_ptr(),
                    hdr.len(),
                    tmp.as_mut_ptr(),
                    tmp.len(),
                    &mut tlen,
                )
            },
            LHT_RS_ERR_PANIC
        );
        let mut had_key = 0i32;
        assert_ne!(
            unsafe {
                lht_bc_strip_lhc_from_qs(
                    qs.as_ptr(),
                    qs.len(),
                    tmp.as_mut_ptr(),
                    tmp.len(),
                    &mut tlen,
                    &mut had_key,
                )
            },
            LHT_RS_ERR_PANIC
        );
        let _ = unsafe { lht_bc_find_pow_answer(qs.as_ptr(), qs.len()) };
        assert_ne!(
            unsafe {
                lht_bc_check_cookie(
                    secret.as_ptr(),
                    secret.len(),
                    b"203.0.113.1".as_ptr(),
                    11,
                    b"example.com".as_ptr(),
                    11,
                    16,
                    1_700_000_000,
                    hdr.as_ptr(),
                    hdr.len(),
                )
            },
            LHT_RS_ERR_PANIC
        );
    }
}

#[test]
fn fuzz_esi_http_incremental_chunked_enforces_bounds_and_fail_closed() {
    let corpus: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\nX-Tr: 1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
        b"HTTP/1.0 200 OK\r\n\r\neof-body-data",
        b"HTTP/1.1 2000 Weird\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n",
        b"HTTP/1.1 200 OK\nContent-Length: 3\n\nabc",
    ];
    let mut rng = Rng::new(0x2800_0006_e514_7706);
    let iters = fuzz_iters();

    let mut scratch = vec![0u8; esi_http::LHT_ESI_HTTP_MAX_HEADER_BYTES];
    let mut body = vec![0u8; esi_http::LHT_ESI_HTTP_MAX_BODY_BYTES];
    let mut err_buf = [0u8; 128];

    for i in 0..iters {
        let mutated = rng.mutate(corpus, 2048);
        let mut st = esi_http::LhtEsiHttpState {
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
        assert_eq!(unsafe { lht_esi_http_init(&mut st) }, LHT_RS_OK);

        let mut off = 0usize;
        let mut errored = false;
        let mut completed = false;
        while off < mutated.len() {
            let step = (1 + rng.next_usize(37)).min(mutated.len() - off);
            let piece = &mutated[off..off + step];
            let rc = unsafe {
                lht_esi_http_feed(
                    &mut st,
                    scratch.as_mut_ptr(),
                    scratch.len(),
                    piece.as_ptr(),
                    piece.len(),
                    body.as_mut_ptr(),
                    body.len(),
                    err_buf.as_mut_ptr(),
                    err_buf.len(),
                )
            };
            assert_ne!(rc, LHT_RS_ERR_PANIC, "esi_http feed panicked on iter {}", i);
            assert!(st.body_received as usize <= esi_http::LHT_ESI_HTTP_MAX_BODY_BYTES);
            assert!(st.wire_received as usize <= esi_http::LHT_ESI_HTTP_MAX_WIRE_BYTES + 2048);
            off += step;
            if rc == esi_http::LHT_ESI_HTTP_COMPLETE {
                completed = true;
                break;
            }
            if rc < 0 {
                errored = true;
                // Fail-closed persistence invariant: feeding again after error must stay < 0.
                let rc2 = unsafe {
                    lht_esi_http_feed(
                        &mut st,
                        scratch.as_mut_ptr(),
                        scratch.len(),
                        b"x".as_ptr(),
                        1,
                        body.as_mut_ptr(),
                        body.len(),
                        err_buf.as_mut_ptr(),
                        err_buf.len(),
                    )
                };
                assert!(rc2 < 0);
                break;
            }
        }

        let fin = unsafe { lht_esi_http_finish(&mut st, 1, err_buf.as_mut_ptr(), err_buf.len()) };
        assert_ne!(fin, LHT_RS_ERR_PANIC);
        if errored {
            assert!(fin < 0, "errored stream must stay failed at finish");
        }
        if completed {
            assert_eq!(fin, LHT_RS_OK);
            assert_eq!(st.status_code, 200);
        }
    }
}

#[test]
fn fuzz_ed25519_policysig_and_aipolicy_never_panic() {
    let sig_corpus: &[&[u8]] = &[
        b"LHTSIG-V1\ndomain=default\nscope=/.htaccess\nversion=1\nkid=k1\nalg=ed25519\nsha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nexpires=0\nsig=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n",
        b"LHTSIG-V1\r\ndomain=x\r\nscope=/a/b\r\n",
        b"k1=ed25519:1111111111111111111111111111111111111111110=\n",
        b"default /admin/.htaccess min_version=1 required=1\n",
        b"",
    ];
    let ua_corpus: &[&[u8]] = &[
        b"Mozilla/5.0 (compatible; GPTBot/1.0)",
        b"Applebot-Extended/0.1",
        b"ChatGPT-User/1.0",
        b"Googlebot/2.1",
        b"/licenses/rsl.xml",
        b"https://example.com/rsl.xml\r\nInject: 1",
    ];
    let mut rng = Rng::new(0x2b11_0007_ed25_519a);
    let iters = fuzz_iters();
    let seed = [0x5au8; 32];
    let pk = ed25519::pubkey_from_seed(&seed);
    let ring = format!("k1=ed25519:{}\n", b64::encode_standard(&pk));
    let keys = policysig::parse_keyring(ring.as_bytes()).unwrap();

    for i in 0..iters {
        let mut_sig = rng.mutate(sig_corpus, 1024);
        let _ = policysig::parse_signature(&mut_sig);
        let _ = policysig::parse_keyring(&mut_sig);
        let _ = policysig::parse_manifest(&mut_sig);
        let mut vout = policysig::LhtPolicyVerifyOut::ZERO;
        let rc = unsafe {
            lht_policysig_verify_bundle(
                mut_sig.as_ptr(),
                mut_sig.len(),
                mut_sig.as_ptr(),
                mut_sig.len(),
                b"default".as_ptr(),
                7,
                b"/.htaccess".as_ptr(),
                10,
                keys.as_ptr(),
                keys.len(),
                1_700_000_000,
                0,
                &mut vout,
            )
        };
        assert_ne!(
            rc, LHT_RS_ERR_PANIC,
            "policysig verify panicked on iter {i}"
        );

        // Random Ed25519 verify on arbitrary 32B pk + 64B sig never panics
        let mut rand_pk = [0u8; 32];
        let mut rand_sig = [0u8; 64];
        for b in &mut rand_pk {
            *b = rng.next_byte();
        }
        for b in &mut rand_sig {
            *b = rng.next_byte();
        }
        let vrc = unsafe {
            lht_ed25519_verify(
                rand_pk.as_ptr(),
                mut_sig.as_ptr(),
                mut_sig.len(),
                rand_sig.as_ptr(),
            )
        };
        assert!(vrc == 0 || vrc == 1, "unexpected ed25519 rc {vrc}");

        // AIPolicy UA classifier, RSL link validator, and JSON renderer
        let mut_ua = rng.mutate(ua_corpus, 1536);
        let mut ai_out = aipolicy::LhtAiClassifyOut::ZERO;
        let arc = unsafe {
            lht_ai_classify_ua(
                mut_ua.as_ptr(),
                mut_ua.len(),
                core::ptr::null(),
                0,
                &mut ai_out,
            )
        };
        assert_eq!(arc, LHT_RS_OK);
        assert!(ai_out.category <= aipolicy::LHT_AI_CAT_AI_INPUT);
        assert!(ai_out.bot_name.contains(&0u8));

        let mut link_buf = [0u8; 640];
        let mut link_len = 0usize;
        let lrc = unsafe {
            lht_ai_format_rsl_link(
                mut_ua.as_ptr(),
                mut_ua.len(),
                link_buf.as_mut_ptr(),
                link_buf.len(),
                &mut link_len,
            )
        };
        assert_ne!(lrc, LHT_RS_ERR_PANIC);
        if lrc == LHT_RS_OK {
            assert!(!link_buf[..link_len].contains(&b'\r'));
            assert!(!link_buf[..link_len].contains(&b'\n'));
        }
    }
}

#[test]
fn fuzz_webbotauth_bundle_rfc9421_and_xff_never_panic() {
    let bundle_corpus: &[&[u8]] = &[
        b"bot OAI-SearchBot category=search ua=oai-searchbot agent=\"https://chatgpt.com\"\ncidr 66.249.64.0/19 bot=OAI-SearchBot\n",
        b"bot Googlebot category=search ua=googlebot\nkey k1 bot=Googlebot alg=ed25519 pub=dGhpcyBpcyBhIDMyIGJ5dGUgdGVzdCBwdWJrZXkgISE=\n",
        b"# empty\n",
    ];
    let sig_in_corpus: &[&[u8]] = &[
        b"sig1=(\"@method\" \"@target-uri\" \"signature-agent\";key=\"sig1\");created=1700000000;expires=1700000100;keyid=\"k1\";alg=\"ed25519\";tag=\"web-bot-auth\";nonce=\"abc\"",
        b"sig1=(\"@authority\");created=1700000000;expires=1700000100;keyid=\"k1\";tag=\"web-bot-auth\"",
        b"bad=();created=\"wrong\"",
    ];
    let sig_corpus: &[&[u8]] = &[
        b"sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:",
        b"sig1=:bad_b64:",
    ];

    let seed = [0x55u8; 32];
    let pk = ed25519::pubkey_from_seed(&seed);
    let valid_bundle_txt = format!(
        "bot Googlebot category=search ua=googlebot\nkey k1 bot=Googlebot alg=ed25519 pub={}\ncidr 66.249.64.0/19 bot=Googlebot\n",
        b64::encode_base64url_unpadded(&pk)
    );
    let mut valid_handle: *mut LhtVbBundleOpaque = core::ptr::null_mut();
    assert_eq!(
        unsafe {
            lht_vb_bundle_parse(
                valid_bundle_txt.as_ptr(),
                valid_bundle_txt.len(),
                &mut valid_handle,
                core::ptr::null_mut(),
                0,
            )
        },
        LHT_RS_OK
    );
    assert!(!valid_handle.is_null());

    let mut rng = Rng::new(0x2c00_0012_9421_b075);
    let iters = fuzz_iters();
    for _ in 0..iters {
        let mut_bundle = rng.mutate(bundle_corpus, 1024);
        let mut h: *mut LhtVbBundleOpaque = core::ptr::null_mut();
        let mut ebuf = [0u8; 128];
        let brc = unsafe {
            lht_vb_bundle_parse(
                mut_bundle.as_ptr(),
                mut_bundle.len(),
                &mut h,
                ebuf.as_mut_ptr(),
                ebuf.len(),
            )
        };
        assert_ne!(brc, LHT_RS_ERR_PANIC);
        if !h.is_null() {
            unsafe { lht_vb_bundle_free(h) };
        }

        let mut_sin = rng.mutate(sig_in_corpus, 512);
        let mut_sig = rng.mutate(sig_corpus, 256);
        let mut_ua = rng.mutate(
            &[b"Googlebot/2.1", b"curl/8.0", b"Mozilla/5.0 Chrome/120.0"],
            256,
        );

        let hdrs = [
            webbotauth::LhtVbHeader {
                name_ptr: b"Host".as_ptr(),
                name_len: 4,
                val_ptr: b"example.com".as_ptr(),
                val_len: 11,
            },
            webbotauth::LhtVbHeader {
                name_ptr: b"User-Agent".as_ptr(),
                name_len: 10,
                val_ptr: mut_ua.as_ptr(),
                val_len: mut_ua.len(),
            },
            webbotauth::LhtVbHeader {
                name_ptr: b"Signature-Input".as_ptr(),
                name_len: 15,
                val_ptr: mut_sin.as_ptr(),
                val_len: mut_sin.len(),
            },
            webbotauth::LhtVbHeader {
                name_ptr: b"Signature".as_ptr(),
                name_len: 9,
                val_ptr: mut_sig.as_ptr(),
                val_len: mut_sig.len(),
            },
            webbotauth::LhtVbHeader {
                name_ptr: b"X-Forwarded-For".as_ptr(),
                name_len: 15,
                val_ptr: mut_ua.as_ptr(),
                val_len: mut_ua.len(),
            },
        ];

        let mut ip_out = [0u8; 64];
        let mut ip_len = 0usize;
        let mut trusted = 0u8;
        let xrc = unsafe {
            lht_vb_extract_client_ip(
                b"127.0.0.1".as_ptr(),
                9,
                hdrs.as_ptr(),
                hdrs.len(),
                b"127.0.0.1, 10.0.0.0/8".as_ptr(),
                21,
                ip_out.as_mut_ptr(),
                ip_out.len(),
                &mut ip_len,
                &mut trusted,
            )
        };
        assert_ne!(xrc, LHT_RS_ERR_PANIC);

        let req = webbotauth::LhtVbReqIn {
            method_ptr: b"GET".as_ptr(),
            method_len: 3,
            scheme_ptr: b"https".as_ptr(),
            scheme_len: 5,
            org_uri_ptr: b"/test?a=1".as_ptr(),
            org_uri_len: 9,
            client_ip_ptr: b"66.249.66.1".as_ptr(),
            client_ip_len: 11,
            headers_ptr: hdrs.as_ptr(),
            headers_count: hdrs.len(),
            now_unix: 1_700_000_050,
            clock_skew_sec: 60,
            max_window_sec: 300,
            sig_policy: (mut_ua.first().copied().unwrap_or(0) & 1),
            nonce_replay_on: 0,
            pow_or_altcha_cleared: 0,
            ip_currently_blocked: 0,
            shm_http_fails: 0,
            shm_challenge_fails: 0,
            _pad: [0u8; 4],
        };
        let mut eval_out = webbotauth::LhtVbEvalOut::ZERO;
        let erc = unsafe { lht_vb_evaluate(valid_handle, &req, &mut eval_out) };
        assert_ne!(erc, LHT_RS_ERR_PANIC);
        assert!(eval_out.bot_score <= 100);
    }

    unsafe { lht_vb_bundle_free(valid_handle) };
}
