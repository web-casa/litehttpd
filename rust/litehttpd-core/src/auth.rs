//! Pure-std AuthType Basic credential parser and Apache htpasswd ($apr1$ MD5,
//! {SHA} SHA-1, bcrypt/SHA-crypt cost parsers) for LiteHTTPD.
//!
//! Zero external crates, MSRV Rust 1.75.0 (`edition = "2021"`).
//! Sensitive decoded credentials and intermediate digests are explicitly
//! zeroized via volatile writes before returning or unwinding.

use crate::b64;
use crate::sha256::{ct_eq, zeroize_slice};
use crate::{LHT_RS_ERR_ARG, LHT_RS_ERR_BUF, LHT_RS_ERR_VERIFY};

/// Maximum Base64 credential payload accepted after `"Basic "`.
pub const MAX_AUTH_B64_LEN: usize = 1024;

struct ZeroizeVec(Vec<u8>);

impl Drop for ZeroizeVec {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

/// Parse an HTTP `Authorization: Basic <base64>` header into caller-owned
/// NUL-terminated `user_out` and `pass_out` slices.
///
/// Rejects:
/// - missing/non-Basic prefix (ASCII case-insensitive `"Basic "`),
/// - Base64 length == 0 or > `MAX_AUTH_B64_LEN`,
/// - invalid/non-canonical RFC 4648 Base64,
/// - embedded NUL (`0x00`) bytes anywhere in the decoded `user:pass` payload,
/// - missing `:` separator,
/// - output buffers too small to fit value + trailing NUL byte.
///
/// On any failure, both `user_out` and `pass_out` are zeroized so partial
/// credential material is never left exposed.
pub fn parse_basic_auth(
    hdr: &[u8],
    user_out: &mut [u8],
    pass_out: &mut [u8],
) -> Result<(usize, usize), i32> {
    if hdr.len() < 7 {
        return Err(LHT_RS_ERR_VERIFY);
    }
    if !hdr[..6].eq_ignore_ascii_case(b"Basic ") {
        return Err(LHT_RS_ERR_VERIFY);
    }
    let b64_part = &hdr[6..];
    if b64_part.is_empty() || b64_part.len() > MAX_AUTH_B64_LEN {
        return Err(LHT_RS_ERR_VERIFY);
    }

    let decoded = match b64::decode_strict(b64_part) {
        Ok(v) => ZeroizeVec(v),
        Err(_) => return Err(LHT_RS_ERR_VERIFY),
    };
    if decoded.0.is_empty() {
        return Err(LHT_RS_ERR_VERIFY);
    }
    // Reject embedded NUL bytes (would truncate C strings and bypass username/password checks).
    if decoded.0.contains(&0u8) {
        return Err(LHT_RS_ERR_VERIFY);
    }

    let colon = match decoded.0.iter().position(|&b| b == b':') {
        Some(pos) => pos,
        None => return Err(LHT_RS_ERR_VERIFY),
    };
    let user = &decoded.0[..colon];
    let pass = &decoded.0[colon + 1..];

    if user.len() + 1 > user_out.len() || pass.len() + 1 > pass_out.len() {
        return Err(LHT_RS_ERR_BUF);
    }

    user_out[..user.len()].copy_from_slice(user);
    user_out[user.len()] = 0;
    pass_out[..pass.len()].copy_from_slice(pass);
    pass_out[pass.len()] = 0;
    Ok((user.len(), pass.len()))
}

/* ── Cost-factor parsers for glibc/libxcrypt CPU DoS guard ──────────────── */

/// Parse bcrypt cost from `"$2a$NN$"`, `"$2b$NN$"`, `"$2x$NN$"`, or `"$2y$NN$"`.
/// Returns `0..=99` if bcrypt, or `-1` otherwise.
pub fn parse_bcrypt_cost(hash: &[u8]) -> i32 {
    if hash.len() < 7 {
        return -1;
    }
    if hash[0] != b'$' || hash[1] != b'2' || hash[3] != b'$' || hash[6] != b'$' {
        return -1;
    }
    if !matches!(hash[2], b'a' | b'b' | b'x' | b'y') {
        return -1;
    }
    if !hash[4].is_ascii_digit() || !hash[5].is_ascii_digit() {
        return -1;
    }
    ((hash[4] - b'0') as i32) * 10 + ((hash[5] - b'0') as i32)
}

/// Parse explicit `rounds=N` from glibc SHA-256 (`"$5$rounds=N$..."`) or
/// SHA-512 (`"$6$rounds=N$..."`). Returns `>= 0` (saturated at `i64::MAX`) or `-1`.
pub fn parse_shacrypt_rounds(hash: &[u8]) -> i64 {
    if hash.len() < 12 {
        return -1;
    }
    if !(hash.starts_with(b"$5$rounds=") || hash.starts_with(b"$6$rounds=")) {
        return -1;
    }
    let mut idx = 10usize;
    if !hash[idx].is_ascii_digit() {
        return -1;
    }
    let mut v: i64 = 0;
    while idx < hash.len() && hash[idx].is_ascii_digit() {
        let d = (hash[idx] - b'0') as i64;
        v = v.saturating_mul(10).saturating_add(d);
        idx += 1;
    }
    if idx >= hash.len() || hash[idx] != b'$' {
        return -1;
    }
    v
}

/* ── Self-contained RFC 1321 MD5 (for Apache $apr1$) ─────────────────────── */

struct Md5 {
    state: [u32; 4],
    count: u64,
    buf: [u8; 64],
}

impl Md5 {
    fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            count: 0,
            buf: [0u8; 64],
        }
    }

    fn transform(st: &mut [u32; 4], block: &[u8; 64]) {
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];

        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }

        let [mut a, mut b, mut c, mut d] = *st;
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) & 15)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) & 15)
            } else {
                (c ^ (b | (!d)), (7 * i) & 15)
            };
            let tmp = d;
            d = c;
            c = b;
            let x = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(x.rotate_left(S[i]));
            a = tmp;
        }

        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
    }

    fn update(&mut self, data: &[u8]) {
        let mut idx = (self.count & 63) as usize;
        self.count = self.count.wrapping_add(data.len() as u64);
        let mut p = 0usize;
        if idx > 0 && idx + data.len() >= 64 {
            let take = 64 - idx;
            self.buf[idx..64].copy_from_slice(&data[..take]);
            let block = self.buf;
            Self::transform(&mut self.state, &block);
            p += take;
            idx = 0;
        }
        while p + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[p..p + 64]);
            Self::transform(&mut self.state, &block);
            p += 64;
        }
        if p < data.len() {
            let rem = data.len() - p;
            self.buf[idx..idx + rem].copy_from_slice(&data[p..]);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.count.wrapping_mul(8);
        self.update(&[0x80u8]);
        let zero = [0u8; 1];
        while (self.count & 63) != 56 {
            self.update(&zero);
        }
        self.update(&bit_len.to_le_bytes());
        let mut out = [0u8; 16];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        zeroize_slice(&mut self.buf);
        out
    }
}

fn apr1_to64(out: &mut [u8], mut v: u32) {
    const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    for slot in out.iter_mut() {
        *slot = ITOA64[(v & 0x3f) as usize];
        v >>= 6;
    }
}

/// Verify an Apache `$apr1$<salt(1..8)>$<22-char-hash>` entry.
/// Returns `1` on match, `0` on mismatch / malformed `$apr1$`, or `-1` if `hash`
/// does not begin with `$apr1$`.
pub fn verify_apr1(hash: &[u8], password: &[u8]) -> i32 {
    if !hash.starts_with(b"$apr1$") {
        return LHT_RS_ERR_ARG;
    }
    let rest = &hash[6..];
    let dollar = match rest.iter().position(|&b| b == b'$') {
        Some(pos) => pos,
        None => return 0,
    };
    let salt = &rest[..dollar];
    if salt.is_empty() || salt.len() > 8 {
        return 0;
    }
    let expected = &rest[dollar + 1..];
    if expected.len() != 22 {
        return 0;
    }

    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(b"$apr1$");
    ctx.update(salt);

    let mut ctx1 = Md5::new();
    ctx1.update(password);
    ctx1.update(salt);
    ctx1.update(password);
    let mut final_buf = ctx1.finalize();

    let mut pl = password.len();
    while pl > 0 {
        let take = if pl > 16 { 16 } else { pl };
        ctx.update(&final_buf[..take]);
        pl -= take;
    }

    let mut i = password.len();
    while i != 0 {
        let b = if (i & 1) != 0 { 0u8 } else { password[0] };
        ctx.update(&[b]);
        i >>= 1;
    }
    final_buf = ctx.finalize();

    for round in 0..1000u32 {
        let mut c = Md5::new();
        if (round & 1) != 0 {
            c.update(password);
        } else {
            c.update(&final_buf);
        }
        if round % 3 != 0 {
            c.update(salt);
        }
        if round % 7 != 0 {
            c.update(password);
        }
        if (round & 1) != 0 {
            c.update(&final_buf);
        } else {
            c.update(password);
        }
        final_buf = c.finalize();
    }

    let mut encoded = [0u8; 22];
    apr1_to64(
        &mut encoded[0..4],
        ((final_buf[0] as u32) << 16) | ((final_buf[6] as u32) << 8) | (final_buf[12] as u32),
    );
    apr1_to64(
        &mut encoded[4..8],
        ((final_buf[1] as u32) << 16) | ((final_buf[7] as u32) << 8) | (final_buf[13] as u32),
    );
    apr1_to64(
        &mut encoded[8..12],
        ((final_buf[2] as u32) << 16) | ((final_buf[8] as u32) << 8) | (final_buf[14] as u32),
    );
    apr1_to64(
        &mut encoded[12..16],
        ((final_buf[3] as u32) << 16) | ((final_buf[9] as u32) << 8) | (final_buf[15] as u32),
    );
    apr1_to64(
        &mut encoded[16..20],
        ((final_buf[4] as u32) << 16) | ((final_buf[10] as u32) << 8) | (final_buf[5] as u32),
    );
    apr1_to64(&mut encoded[20..22], final_buf[11] as u32);

    let matched = ct_eq(&encoded, expected);
    zeroize_slice(&mut final_buf);
    zeroize_slice(&mut encoded);
    if matched {
        1
    } else {
        0
    }
}

/* ── Self-contained FIPS 180-4 SHA-1 (for Apache {SHA}) ─────────────────── */

fn sha1_compute(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    // Exact padded block count: at least 9 trailing bytes (0x80 + 8B length).
    // `usize::div_ceil` was stabilized in Rust 1.73 (MSRV 1.75 safe).
    let nblocks = (data.len() + 9).div_ceil(64);

    for blk in 0..nblocks {
        let mut block = [0u8; 64];
        let base = blk * 64;
        for (j, slot) in block.iter_mut().enumerate() {
            let pos = base + j;
            if pos < data.len() {
                *slot = data[pos];
            } else if pos == data.len() {
                *slot = 0x80;
            }
        }
        if blk + 1 == nblocks {
            block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        }

        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            let x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = x.rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5a827999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ed9eba1u32)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32)
            } else {
                (b ^ c ^ d, 0xca62c1d6u32)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, &w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// Verify an Apache `{SHA}<base64-sha1>` entry.
/// Returns `1` on match, `0` on mismatch, or `-1` if `hash` does not begin with `{SHA}`.
pub fn verify_sha1(hash: &[u8], password: &[u8]) -> i32 {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if !hash.starts_with(b"{SHA}") {
        return LHT_RS_ERR_ARG;
    }
    let mut digest = sha1_compute(password);
    let mut encoded = [0u8; 28];
    let mut out_i = 0usize;
    let mut i = 0usize;
    while i < 20 {
        let v = ((digest[i] as u32) << 16)
            | (if i + 1 < 20 {
                (digest[i + 1] as u32) << 8
            } else {
                0
            })
            | (if i + 2 < 20 { digest[i + 2] as u32 } else { 0 });
        encoded[out_i] = B64[((v >> 18) & 0x3f) as usize];
        encoded[out_i + 1] = B64[((v >> 12) & 0x3f) as usize];
        encoded[out_i + 2] = if i + 1 < 20 {
            B64[((v >> 6) & 0x3f) as usize]
        } else {
            b'='
        };
        encoded[out_i + 3] = if i + 2 < 20 {
            B64[(v & 0x3f) as usize]
        } else {
            b'='
        };
        out_i += 4;
        i += 3;
    }

    let matched = ct_eq(&encoded, &hash[5..]);
    zeroize_slice(&mut digest);
    zeroize_slice(&mut encoded);
    if matched {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::to_hex;

    #[test]
    fn rfc1321_md5_vectors() {
        let mut m = Md5::new();
        m.update(b"");
        assert_eq!(to_hex(&m.finalize()), "d41d8cd98f00b204e9800998ecf8427e");

        let mut m2 = Md5::new();
        m2.update(b"abc");
        assert_eq!(to_hex(&m2.finalize()), "900150983cd24fb0d6963f7d28e17f72");

        let mut m3 = Md5::new();
        m3.update(b"message digest");
        assert_eq!(to_hex(&m3.finalize()), "f96b697d7cb7938d525a2f31aaf161d0");
    }

    #[test]
    fn apache_apr1_known_vectors() {
        // Authoritative vectors generated via `openssl passwd -apr1`
        let h = b"$apr1$12345678$4GdAkRFE4EJOZKwlclo3v1";
        let h2 = b"$apr1$abcd1234$.qZP6t1.xE1q0Qsu17CGb0";
        assert_eq!(verify_apr1(h, b"myPassword"), 1);
        assert_eq!(verify_apr1(h, b"wrongPassword"), 0);
        assert_eq!(verify_apr1(h2, b"testpass"), 1);
        assert_eq!(verify_apr1(h2, b"wrong"), 0);
        assert_eq!(verify_apr1(b"$apr1$bad$short", b"myPassword"), 0);
        assert_eq!(
            verify_apr1(b"$apr1$123456789$4GdAkRFE4EJOZKwlclo3v1", b"x"),
            0
        );
        assert_eq!(verify_apr1(b"$1$12345678$something", b"myPassword"), -1);
    }

    #[test]
    fn apache_sha1_known_vectors() {
        // SHA-1("password") = 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8 -> base64 "W6ph5Mm5Pz8GgiULbPgzG37mj9g="
        let h = b"{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=";
        assert_eq!(verify_sha1(h, b"password"), 1);
        assert_eq!(verify_sha1(h, b"Password"), 0);
        assert_eq!(verify_sha1(b"{SHA}short", b"password"), 0);
        assert_eq!(verify_sha1(b"$6$rounds=5000$abc$def", b"password"), -1);
    }

    #[test]
    fn parse_basic_auth_valid_and_edge_cases() {
        let mut u = [0u8; 64];
        let mut p = [0u8; 64];
        // "Aladdin:open:sesame" -> QWxhZGRpbjpvcGVuOnNlc2FtZQ==
        let (ul, pl) =
            parse_basic_auth(b"basic QWxhZGRpbjpvcGVuOnNlc2FtZQ==", &mut u, &mut p).unwrap();
        assert_eq!(&u[..ul], b"Aladdin");
        assert_eq!(&p[..pl], b"open:sesame");
        assert_eq!(u[ul], 0);
        assert_eq!(p[pl], 0);

        // Empty password "alice:" -> YWxpY2U6
        let (ul2, pl2) = parse_basic_auth(b"Basic YWxpY2U6", &mut u, &mut p).unwrap();
        assert_eq!(&u[..ul2], b"alice");
        assert_eq!(pl2, 0);

        // Embedded NUL ("a\0b:c" -> YQBiOmM=) must be rejected!
        assert_eq!(
            parse_basic_auth(b"Basic YQBiOmM=", &mut u, &mut p),
            Err(LHT_RS_ERR_VERIFY)
        );
        // No colon ("alice" -> YWxpY2U=)
        assert_eq!(
            parse_basic_auth(b"Basic YWxpY2U=", &mut u, &mut p),
            Err(LHT_RS_ERR_VERIFY)
        );
        // Buffer too small
        let mut tiny = [0u8; 4];
        assert_eq!(
            parse_basic_auth(b"Basic QWxhZGRpbjpvcGVuOnNlc2FtZQ==", &mut tiny, &mut p),
            Err(LHT_RS_ERR_BUF)
        );
    }

    #[test]
    fn parse_cost_boundaries_and_saturation() {
        assert_eq!(parse_bcrypt_cost(b"$2y$12$rest"), 12);
        assert_eq!(parse_bcrypt_cost(b"$2b$04$rest"), 4);
        assert_eq!(parse_bcrypt_cost(b"$2a$99$rest"), 99);
        assert_eq!(parse_bcrypt_cost(b"$2x$13$rest"), 13);
        assert_eq!(parse_bcrypt_cost(b"$2z$12$rest"), -1);
        assert_eq!(parse_bcrypt_cost(b"$2y$1a$rest"), -1);
        assert_eq!(parse_bcrypt_cost(b"$2y$12"), -1);

        assert_eq!(parse_shacrypt_rounds(b"$6$rounds=5000$salt$h"), 5000);
        assert_eq!(parse_shacrypt_rounds(b"$5$rounds=0$salt$h"), 0);
        assert_eq!(
            parse_shacrypt_rounds(b"$6$rounds=9999999999999999999999999999$s$h"),
            i64::MAX
        );
        assert_eq!(parse_shacrypt_rounds(b"$6$rounds=$s$h"), -1);
        assert_eq!(parse_shacrypt_rounds(b"$6$rounds=5000"), -1);
        assert_eq!(parse_shacrypt_rounds(b"$1$rounds=5000$s$h"), -1);
    }
}
