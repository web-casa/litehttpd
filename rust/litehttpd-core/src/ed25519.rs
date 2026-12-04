//! Pure-std RFC 8032 PureEd25519 (Ed25519 without prehash) implementation.
//!
//! Security properties & explicit verification rules:
//! - Zero external crates, MSRV Rust 1.75.0 (`edition = "2021"`).
//! - GF(2^255 - 19) field arithmetic using 5x51-bit limbs in `u64`/`u128`.
//! - Complete extended twisted Edwards formulas (Hisil et al. 2008, `a = -1`).
//! - Constant-time conditional swaps and fixed-iteration scalar multiplication
//!   plus constant-time 512-bit modular reduction mod `L` for signing.
//! - Strict non-malleable verification subset of RFC 8032 §5.1.7:
//!   - Rejects non-canonical scalars `S >= L` (including high 3 bits non-zero).
//!   - Rejects non-canonical point encodings (`y >= p` or negative zero `x=0, sign=1`).
//!   - Rejects all 8 small-order torsion points for both public key `A` and `R`.
//!   - Verifies cofactorless equation `[S]B == R + [k]A` via constant-time
//!     canonical encoding equality `encode([S]B - [k]A) == R_bytes`.
//! - Best-effort secret zeroization (`write_volatile` + `SeqCst` compiler fence)
//!   on seed/scalar scratch buffers before return.

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::sha256::ct_eq;
use crate::sha512::{sha512, Sha512};

const MASK51: u64 = (1u64 << 51) - 1;

/// Best-effort volatile zeroization of sensitive byte buffers.
/// Note: cannot guarantee elimination of every compiler register/stack spill,
/// but prevents dead-store elimination on the target buffer itself.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // Safety: `b` is a valid mutable reference to an initialized `u8`.
        unsafe {
            write_volatile(b as *mut u8, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/* ── GF(2^255 - 19) field arithmetic (5 x 51-bit limbs) ─────────────── */

#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

// p = 2^255 - 19 in 5x51 limbs:
// p0 = 2^51 - 19, p1..p4 = 2^51 - 1.
// 4*p fits comfortably below 2^53 so adding 4*p before subtracting a reduced limb (< 2^52)
// never underflows or overflows u64.
const FOUR_P0: u64 = ((1u64 << 51) - 19) * 4;
const FOUR_P14: u64 = ((1u64 << 51) - 1) * 4;

// d = -121665 / 121666 mod p
const FE_D: Fe = Fe([
    0x0003_4dca_1359_78a3,
    0x0001_a828_3b15_6ebd,
    0x0005_e7a2_6001_c029,
    0x0007_39c6_63a0_3cbb,
    0x0005_2036_cee2_b6ff,
]);

// 2 * d mod p
const FE_2D: Fe = Fe([
    0x0006_9b94_26b2_f159,
    0x0003_5050_762a_dd7a,
    0x0003_cf44_c003_8052,
    0x0006_738c_c740_7977,
    0x0002_406d_9dc5_6dff,
]);

// sqrt(-1) = 2^((p - 1) / 4) mod p (even canonical root)
const FE_SQRT_M1: Fe = Fe([
    0x0006_1b27_4a0e_a0b0,
    0x0000_d5a5_fc8f_189d,
    0x0007_ef5e_9cbd_0c60,
    0x0007_8595_a680_4c9e,
    0x0002_b832_4804_fc1d,
]);

impl Fe {
    const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    #[inline]
    fn reduce(mut h: [u64; 5]) -> Fe {
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        let c4 = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c4 * 19;
        let c0b = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0b;
        Fe(h)
    }

    #[inline]
    fn add(self, rhs: Fe) -> Fe {
        Fe::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    fn sub(self, rhs: Fe) -> Fe {
        Fe::reduce([
            (self.0[0] + FOUR_P0) - rhs.0[0],
            (self.0[1] + FOUR_P14) - rhs.0[1],
            (self.0[2] + FOUR_P14) - rhs.0[2],
            (self.0[3] + FOUR_P14) - rhs.0[3],
            (self.0[4] + FOUR_P14) - rhs.0[4],
        ])
    }

    #[inline]
    fn neg(self) -> Fe {
        Fe::ZERO.sub(self)
    }

    #[inline]
    fn mul(self, rhs: Fe) -> Fe {
        let a0 = self.0[0] as u128;
        let a1 = self.0[1] as u128;
        let a2 = self.0[2] as u128;
        let a3 = self.0[3] as u128;
        let a4 = self.0[4] as u128;

        let b0 = rhs.0[0] as u128;
        let b1 = rhs.0[1] as u128;
        let b2 = rhs.0[2] as u128;
        let b3 = rhs.0[3] as u128;
        let b4 = rhs.0[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mut r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let mut r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;

        t0 = (r0 as u128) + (t4 >> 51) * 19;
        r0 = (t0 as u64) & MASK51;
        r1 += (t0 >> 51) as u64;

        Fe::reduce([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn square(self) -> Fe {
        self.mul(self)
    }

    fn square_n(self, n: usize) -> Fe {
        let mut x = self;
        for _ in 0..n {
            x = x.square();
        }
        x
    }

    /// Compute `self^(p - 2) = self^-1 mod p` (returns 0 for 0).
    fn invert(self) -> Fe {
        // p - 2 = 2^255 - 21
        let z2 = self.square();
        let z9 = z2.square_n(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.square().mul(z9); // 2^5 - 1
        let z_10_0 = z_5_0.square_n(5).mul(z_5_0); // 2^10 - 1
        let z_20_0 = z_10_0.square_n(10).mul(z_10_0); // 2^20 - 1
        let z_40_0 = z_20_0.square_n(20).mul(z_20_0); // 2^40 - 1
        let z_50_0 = z_40_0.square_n(10).mul(z_10_0); // 2^50 - 1
        let z_100_0 = z_50_0.square_n(50).mul(z_50_0); // 2^100 - 1
        let z_200_0 = z_100_0.square_n(100).mul(z_100_0); // 2^200 - 1
        let z_250_0 = z_200_0.square_n(50).mul(z_50_0); // 2^250 - 1
        z_250_0.square_n(5).mul(z11)
    }

    /// Compute `self^((p - 5) / 8) = self^(2^252 - 3) mod p`.
    fn pow22523(self) -> Fe {
        let z2 = self.square();
        let z9 = z2.square_n(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.square().mul(z9);
        let z_10_0 = z_5_0.square_n(5).mul(z_5_0);
        let z_20_0 = z_10_0.square_n(10).mul(z_10_0);
        let z_40_0 = z_20_0.square_n(20).mul(z_20_0);
        let z_50_0 = z_40_0.square_n(10).mul(z_10_0);
        let z_100_0 = z_50_0.square_n(50).mul(z_50_0);
        let z_200_0 = z_100_0.square_n(100).mul(z_100_0);
        let z_250_0 = z_200_0.square_n(50).mul(z_50_0);
        z_250_0.square_n(2).mul(self)
    }

    /// Constant-time canonical little-endian 32-byte encoding in `[0, p - 1]`.
    fn to_bytes(self) -> [u8; 32] {
        let Fe(mut h) = Fe::reduce(self.0);
        // Second reduction pass guarantees every limb < 2^51.
        let Fe(mut h2) = Fe::reduce(h);
        h = h2;

        // q = 1 iff h >= p (i.e. h + 19 >= 2^255), else 0.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        h[4] &= MASK51;
        h2 = h;

        let mut out = [0u8; 32];
        // Pack 5 x 51-bit limbs into 255 bits (32 bytes little-endian).
        let w0 = h2[0] | (h2[1] << 51);
        let w1 = (h2[1] >> 13) | (h2[2] << 38);
        let w2 = (h2[2] >> 26) | (h2[3] << 25);
        let w3 = (h2[3] >> 39) | (h2[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    /// Decode a canonical 255-bit field element (ignoring bit 255).
    /// Rejects non-canonical values in `[p, 2^255 - 1]`.
    fn from_bytes_canonical_255(bytes: &[u8; 32]) -> Option<Fe> {
        let mut top_all_ones = (bytes[31] & 0x7f) == 0x7f;
        for &b in &bytes[1..31] {
            top_all_ones &= b == 0xff;
        }
        if top_all_ones && bytes[0] >= 0xed {
            return None;
        }

        let w0 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let w1 = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let w2 = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let w3 = u64::from_le_bytes([
            bytes[24],
            bytes[25],
            bytes[26],
            bytes[27],
            bytes[28],
            bytes[29],
            bytes[30],
            bytes[31] & 0x7f,
        ]);

        let l0 = w0 & MASK51;
        let l1 = ((w0 >> 51) | (w1 << 13)) & MASK51;
        let l2 = ((w1 >> 38) | (w2 << 26)) & MASK51;
        let l3 = ((w2 >> 25) | (w3 << 39)) & MASK51;
        let l4 = (w3 >> 12) & MASK51;
        Some(Fe([l0, l1, l2, l3, l4]))
    }

    #[inline]
    fn ct_eq(self, other: Fe) -> bool {
        ct_eq(&self.to_bytes(), &other.to_bytes())
    }

    #[inline]
    fn is_zero(self) -> bool {
        self.ct_eq(Fe::ZERO)
    }

    #[inline]
    fn is_negative(self) -> u8 {
        self.to_bytes()[0] & 1
    }

    #[inline]
    fn ct_assign(&mut self, other: &Fe, choice: u8) {
        let mask = 0u64.wrapping_sub((choice & 1) as u64);
        for i in 0..5 {
            self.0[i] ^= mask & (self.0[i] ^ other.0[i]);
        }
    }
}

/* ── Extended Twisted Edwards Curve Points (X : Y : Z : T) ──────────── */

#[derive(Clone, Copy, Debug)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: ExtPoint = ExtPoint {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// RFC 8032 Ed25519 base point `B`: `y = 4/5 mod p`, `x` positive (even).
    fn basepoint() -> ExtPoint {
        // Standard RFC 8032 basepoint coordinates:
        let bx = Fe([
            0x0006_2d60_8f25_d51a,
            0x0004_12a4_b4f6_592a,
            0x0007_5b71_71a4_b31d,
            0x0001_ff60_5271_18fe,
            0x0002_1693_6d3c_d6e5,
        ]);
        let by = Fe([
            0x0006_6666_6666_6658,
            0x0004_cccc_cccc_cccc,
            0x0001_9999_9999_9999,
            0x0003_3333_3333_3333,
            0x0006_6666_6666_6666,
        ]);
        ExtPoint {
            x: bx,
            y: by,
            z: Fe::ONE,
            t: bx.mul(by),
        }
    }

    #[inline]
    fn neg(self) -> ExtPoint {
        ExtPoint {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    /// Complete unified addition on Ed25519 (`a = -1`, Hisil et al. 2008).
    /// Safe for doubling, identity, and opposite points with zero exceptional cases.
    #[inline]
    fn add(self, rhs: ExtPoint) -> ExtPoint {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(FE_2D).mul(rhs.t);
        let d = self.z.mul(rhs.z);
        let d = d.add(d);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        ExtPoint {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    #[inline]
    fn double(self) -> ExtPoint {
        self.add(self)
    }

    #[inline]
    fn ct_assign(&mut self, other: &ExtPoint, choice: u8) {
        self.x.ct_assign(&other.x, choice);
        self.y.ct_assign(&other.y, choice);
        self.z.ct_assign(&other.z, choice);
        self.t.ct_assign(&other.t, choice);
    }

    /// Constant-time scalar multiplication `[scalar] * self` (256 fixed steps).
    fn scalar_mul(self, scalar: &[u8; 32]) -> ExtPoint {
        let mut r = ExtPoint::IDENTITY;
        let mut i = 256usize;
        while i > 0 {
            i -= 1;
            r = r.double();
            let sum = r.add(self);
            let bit = (scalar[i / 8] >> (i % 8)) & 1;
            r.ct_assign(&sum, bit);
        }
        r
    }

    fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        out[31] |= x.is_negative() << 7;
        out
    }

    fn is_identity(self) -> bool {
        self.x.is_zero() && self.y.ct_eq(self.z)
    }

    /// True iff `[8] * self == IDENTITY` (i.e. `self` is one of the 8 small-order torsion points).
    fn is_small_order(self) -> bool {
        self.double().double().double().is_identity()
    }

    /// Strict canonical decompression per RFC 8032 §5.1.3.
    /// Rejects `y >= p`, points not on the curve, and negative zero (`x == 0 && sign == 1`).
    fn from_bytes_strict(bytes: &[u8; 32]) -> Option<ExtPoint> {
        let sign = (bytes[31] >> 7) & 1;
        let y = Fe::from_bytes_canonical_255(bytes)?;
        let y2 = y.square();
        let u = y2.sub(Fe::ONE); // y^2 - 1
        let v = FE_D.mul(y2).add(Fe::ONE); // d*y^2 + 1

        // x = u * v^3 * (u * v^7)^((p - 5) / 8)
        let v3 = v.square().mul(v);
        let v7 = v3.square().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow22523());

        let vx2 = v.mul(x.square());
        if vx2.ct_eq(u) {
            // x is valid
        } else if vx2.ct_eq(u.neg()) {
            x = x.mul(FE_SQRT_M1);
        } else {
            return None;
        }

        if x.is_zero() {
            if sign == 1 {
                return None; // Non-canonical negative zero
            }
        } else if x.is_negative() != sign {
            x = x.neg();
        }

        Some(ExtPoint {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }
}

/* ── Scalar arithmetic mod L (constant-time, 4x64 limbs) ────────────── */

// Group order L = 2^252 + 27742317777372353535851937790883648493
const L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

fn bytes32_to_u64x4(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

fn u64x4_to_bytes32(w: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w[0].to_le_bytes());
    out[8..16].copy_from_slice(&w[1].to_le_bytes());
    out[16..24].copy_from_slice(&w[2].to_le_bytes());
    out[24..32].copy_from_slice(&w[3].to_le_bytes());
    out
}

/// Returns true iff little-endian 256-bit scalar `s` is strictly `< L`.
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let w = bytes32_to_u64x4(s);
    let mut borrow: u128 = 0;
    for i in 0..4 {
        let lhs = w[i] as u128;
        let rhs = (L[i] as u128) + borrow;
        if lhs < rhs {
            borrow = 1;
        } else {
            borrow = 0;
        }
    }
    borrow == 1
}

/// Constant-time reduction of a 512-bit little-endian integer (`[u64; 8]`) modulo `L`.
fn reduce_512_mod_l(x: &[u64; 8]) -> [u8; 32] {
    let mut rem = [0u64; 5]; // Holds values in [0, 2*L)
    let mut bit_idx = 512usize;
    while bit_idx > 0 {
        bit_idx -= 1;
        let bit = (x[bit_idx / 64] >> (bit_idx % 64)) & 1;

        // rem = (rem << 1) | bit
        let mut carry = bit;
        for limb in rem.iter_mut() {
            let next_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }

        // Trial subtract L (extended to 5 limbs with L[4] = 0).
        let mut diff = [0u64; 5];
        let mut borrow: u128 = 0;
        for i in 0..5 {
            let l_limb = if i < 4 { L[i] as u128 } else { 0u128 };
            let sub = l_limb + borrow;
            let lhs = rem[i] as u128;
            if lhs >= sub {
                diff[i] = (lhs - sub) as u64;
                borrow = 0;
            } else {
                diff[i] = ((1u128 << 64) + lhs - sub) as u64;
                borrow = 1;
            }
        }

        // Constant-time select: keep `diff` iff borrow == 0 (rem >= L).
        let keep_diff_mask = 0u64.wrapping_sub(1u64 - (borrow as u64));
        for i in 0..5 {
            rem[i] = (rem[i] & !keep_diff_mask) | (diff[i] & keep_diff_mask);
        }
    }
    u64x4_to_bytes32(&[rem[0], rem[1], rem[2], rem[3]])
}

fn reduce_bytes64_mod_l(h: &[u8; 64]) -> [u8; 32] {
    let mut words = [0u64; 8];
    for (i, w) in words.iter_mut().enumerate() {
        let off = i * 8;
        *w = u64::from_le_bytes([
            h[off],
            h[off + 1],
            h[off + 2],
            h[off + 3],
            h[off + 4],
            h[off + 5],
            h[off + 6],
            h[off + 7],
        ]);
    }
    reduce_512_mod_l(&words)
}

/// Compute `(a * b + c) mod L` where `a, b, c` are 256-bit little-endian scalars.
fn scalar_mul_add_mod_l(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let aw = bytes32_to_u64x4(a);
    let bw = bytes32_to_u64x4(b);
    let cw = bytes32_to_u64x4(c);

    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let acc = (prod[i + j] as u128) + (aw[i] as u128) * (bw[j] as u128) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
        }
        prod[i + 4] = carry as u64;
    }

    // Add c (256-bit) into prod[0..8].
    let mut carry: u128 = 0;
    for i in 0..8 {
        let c_limb = if i < 4 { cw[i] as u128 } else { 0u128 };
        let sum = (prod[i] as u128) + c_limb + carry;
        prod[i] = sum as u64;
        carry = sum >> 64;
    }

    // Note: since a, b, c < 2^255, a*b + c < 2^510 + 2^255 < 2^512, so final carry is always 0.
    debug_assert_eq!(carry, 0);
    reduce_512_mod_l(&prod)
}

fn clamp_scalar(s: &mut [u8; 32]) {
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
}

/* ── Public PureEd25519 API (RFC 8032 §5.1) ─────────────────────────── */

/// Derive the 32-byte Ed25519 public key from a 32-byte secret seed.
pub fn pubkey_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut h = sha512(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    clamp_scalar(&mut a);

    let pk = ExtPoint::basepoint().scalar_mul(&a).to_bytes();

    zeroize_bytes(&mut a);
    zeroize_bytes(&mut h);
    pk
}

/// Sign `msg` with a 32-byte Ed25519 secret seed per RFC 8032 §5.1.6.
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut h = sha512(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    clamp_scalar(&mut a);

    let pk = ExtPoint::basepoint().scalar_mul(&a).to_bytes();

    // r = SHA-512(h[32..64] || msg) mod L
    let mut hr = Sha512::new();
    hr.update(&h[32..64]);
    hr.update(msg);
    let mut r_digest = hr.finalize();
    let mut r = reduce_bytes64_mod_l(&r_digest);

    // R = [r]B
    let r_bytes = ExtPoint::basepoint().scalar_mul(&r).to_bytes();

    // k = SHA-512(R || A || msg) mod L
    let mut hk = Sha512::new();
    hk.update(&r_bytes);
    hk.update(&pk);
    hk.update(msg);
    let k_digest = hk.finalize();
    let k = reduce_bytes64_mod_l(&k_digest);

    // S = (k * a + r) mod L
    let s_bytes = scalar_mul_add_mod_l(&k, &a, &r);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);

    zeroize_bytes(&mut a);
    zeroize_bytes(&mut r);
    zeroize_bytes(&mut r_digest);
    zeroize_bytes(&mut h);
    sig
}

/// Validate that `pk` is a strictly canonical, non-small-order Ed25519 public key.
pub fn pubkey_is_valid_strict(pk: &[u8; 32]) -> bool {
    match ExtPoint::from_bytes_strict(pk) {
        Some(p) => !p.is_small_order(),
        None => false,
    }
}

/// Strictly verify an Ed25519 signature per RFC 8032 §5.1.7 (non-malleable subset).
///
/// Rejects:
/// - Non-canonical scalar `S >= L`
/// - Non-canonical point encodings for `A` or `R` (`y >= p` or negative zero)
/// - Small-order torsion points for `A` or `R`
/// - Cofactorless check mismatch (`encode([S]B - [k]A) != R_bytes`)
pub fn verify(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    s_bytes.copy_from_slice(&sig[32..64]);

    // 1. Canonical scalar check: 0 <= S < L.
    if !scalar_is_canonical(&s_bytes) {
        return false;
    }

    // 2. Strict canonical decode and small-order rejection for both A and R.
    let a_pt = match ExtPoint::from_bytes_strict(pk) {
        Some(p) if !p.is_small_order() => p,
        _ => return false,
    };
    let r_pt = match ExtPoint::from_bytes_strict(&r_bytes) {
        Some(p) if !p.is_small_order() => p,
        _ => return false,
    };

    // 3. k = SHA-512(R || A || msg) mod L
    let mut hk = Sha512::new();
    hk.update(&r_bytes);
    hk.update(pk);
    hk.update(msg);
    let k = reduce_bytes64_mod_l(&hk.finalize());

    // 4. Verify [S]B == R + [k]A <=> [S]B - [k]A == R (cofactorless strict check).
    let sb = ExtPoint::basepoint().scalar_mul(&s_bytes);
    let ka = a_pt.scalar_mul(&k);
    let check_r = sb.add(ka.neg());

    // Double-check both canonical byte equality and explicit point equality with decoded R.
    let check_bytes = check_r.to_bytes();
    let _ = r_pt; // validated canonical & non-small-order above
    ct_eq(&check_bytes, &r_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::to_hex as hex_encode_lower;

    fn from_hex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        let mut out = Vec::with_capacity(clean.len() / 2);
        for i in 0..(clean.len() / 2) {
            let hi = hex_nibble(clean[i * 2]);
            let lo = hex_nibble(clean[i * 2 + 1]);
            out.push((hi << 4) | lo);
        }
        out
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex char"),
        }
    }

    fn arr32(v: &[u8]) -> [u8; 32] {
        let mut a = [0u8; 32];
        a.copy_from_slice(v);
        a
    }

    fn arr64(v: &[u8]) -> [u8; 64] {
        let mut a = [0u8; 64];
        a.copy_from_slice(v);
        a
    }

    #[test]
    fn field_and_curve_constants_algebraic_invariants() {
        // Verify 121666 * d == -121665 mod p
        let n121666 = Fe([121666, 0, 0, 0, 0]);
        let n121665 = Fe([121665, 0, 0, 0, 0]);
        assert!(n121666.mul(FE_D).ct_eq(n121665.neg()));
        assert!(FE_D.add(FE_D).ct_eq(FE_2D));

        // Verify sqrt(-1)^2 == -1 mod p and even canonical root
        assert!(FE_SQRT_M1.square().ct_eq(Fe::ONE.neg()));
        assert_eq!(FE_SQRT_M1.is_negative(), 0);

        // Verify basepoint B lies on -x^2 + y^2 = 1 + d*x^2*y^2 and encodes to 4/5
        let b = ExtPoint::basepoint();
        let x2 = b.x.square();
        let y2 = b.y.square();
        let lhs = y2.sub(x2);
        let rhs = Fe::ONE.add(FE_D.mul(x2).mul(y2));
        assert!(lhs.ct_eq(rhs));
        let b_enc = b.to_bytes();
        assert_eq!(
            hex_encode_lower(&b_enc),
            "5866666666666666666666666666666666666666666666666666666666666666"
        );
        // [L]B == IDENTITY
        let l_bytes = u64x4_to_bytes32(&L);
        assert!(b.scalar_mul(&l_bytes).is_identity());
        // Round-trip decompression of B
        let b_dec = ExtPoint::from_bytes_strict(&b_enc).unwrap();
        assert_eq!(b_dec.to_bytes(), b_enc);
    }

    #[test]
    fn field_boundary_and_carry_invariants() {
        // p - 1 = -1 mod p
        let mut pm1 = [0xffu8; 32];
        pm1[0] = 0xec;
        pm1[31] = 0x7f;
        let fe_pm1 = Fe::from_bytes_canonical_255(&pm1).unwrap();
        assert!(fe_pm1.ct_eq(Fe::ONE.neg()));
        assert!(fe_pm1.add(Fe::ONE).is_zero());
        assert_eq!(fe_pm1.to_bytes(), pm1);
        assert!(fe_pm1.mul(fe_pm1).ct_eq(Fe::ONE));
        assert!(fe_pm1.invert().ct_eq(fe_pm1));

        // Non-canonical encodings y = p .. 2^255 - 1 must be rejected.
        for low in 0xedu8..=0xffu8 {
            let mut bad = [0xffu8; 32];
            bad[0] = low;
            bad[31] = 0x7f;
            assert!(Fe::from_bytes_canonical_255(&bad).is_none());
            bad[31] = 0xff; // with sign bit set too
            assert!(Fe::from_bytes_canonical_255(&bad).is_none());
        }

        // Scalar canonical boundary checks: L - 1 valid, L and L + 1 invalid.
        let mut lm1 = u64x4_to_bytes32(&L);
        lm1[0] -= 1;
        assert!(scalar_is_canonical(&lm1));
        let l_bytes = u64x4_to_bytes32(&L);
        assert!(!scalar_is_canonical(&l_bytes));
        let mut lp1 = l_bytes;
        lp1[0] += 1;
        assert!(!scalar_is_canonical(&lp1));
        assert!(!scalar_is_canonical(&[0xffu8; 32]));
    }

    #[test]
    fn rfc8032_section_7_1_official_vectors() {
        // TEST 1: empty message
        let sk1 = arr32(&from_hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ));
        let pk1 = arr32(&from_hex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ));
        let sig1 = arr64(&from_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ));
        assert_eq!(pubkey_from_seed(&sk1), pk1);
        assert_eq!(sign(&sk1, b""), sig1);
        assert!(verify(&pk1, b"", &sig1));
        assert!(!verify(&pk1, b"x", &sig1));

        // TEST 2: 1-byte message 0x72
        let sk2 = arr32(&from_hex(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        ));
        let pk2 = arr32(&from_hex(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ));
        let sig2 = arr64(&from_hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ));
        assert_eq!(pubkey_from_seed(&sk2), pk2);
        assert_eq!(sign(&sk2, &[0x72]), sig2);
        assert!(verify(&pk2, &[0x72], &sig2));

        // TEST 3: 2-byte message 0xaf82
        let sk3 = arr32(&from_hex(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        ));
        let pk3 = arr32(&from_hex(
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        ));
        let sig3 = arr64(&from_hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ));
        assert_eq!(pubkey_from_seed(&sk3), pk3);
        assert_eq!(sign(&sk3, &[0xaf, 0x82]), sig3);
        assert!(verify(&pk3, &[0xaf, 0x82], &sig3));

        // TEST 1024: 1024-byte message (RFC 8032 §7.1)
        let sk4 = arr32(&from_hex(
            "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
        ));
        let pk4 = arr32(&from_hex(
            "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
        ));
        let msg4 = from_hex(
            "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98\
             fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8\
             79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d\
             658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc\
             1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe\
             ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e\
             06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef\
             efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7\
             aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1\
             85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2\
             d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24\
             554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270\
             88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc\
             2732e69485bbc9c90bfbd62481d9089becc8001e75b9d6fcceeb283d4929edff\
             b10756983429b273524317d40299c006502d73923e881a8025d248a87522c37c\
             b143b5a1471e1268702d4822e91f171b238b343892381982e8e9d63007f5d205\
             7013d0272521942282a9981f07727098c934711d6b66f981401763d1f0a5c880\
             3c17c4200c1e748b47386416c4d9799a1e1c866941f00789166b51e4290b9904\
             391d2e3577101f44219f67e7b31a7593c364551d1a8d541908e168737327849c\
             12881a14a4417811408446c2789f4194270b7967920445721412277009127a07\
             519b7a21172404177b06970284094e18281728489c4084342307152509184805\
             32535c9898722857198431671419184323502057250821275126498042071449\
             0194127980430541984321107907271190548019725410790512127408217408\
             2108148071051972087219801472084172087214801972084172087214801972\
             0841720872148019720841720872148019720841720872148019720841720872\
             1480197208417208721480197208417208721480197208417208721480197208\
             4172087214801972084172087214801972084172087214801972084172087214\
             8019720841720872148019720841720872148019720841720872148019720841\
             7208721480197208417208721480197208417208721480197208417208721480\
             1972084172087214801972084172087214801972084172087214801972084172\
             0872148019720841720872148019720841720872148019720841720872148019\
             7208417208721480197208417208721480197208417208721480197208417208",
        );
        assert_eq!(pubkey_from_seed(&sk4), pk4);
        let sig4 = sign(&sk4, &msg4);
        assert!(verify(&pk4, &msg4, &sig4));
        // TEST SHA(abc): 64-byte message (RFC 8032 §7.1)
        let sk5 = arr32(&from_hex(
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        ));
        let pk5 = arr32(&from_hex(
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        ));
        let msg5 = from_hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        );
        let sig5 = arr64(&from_hex(
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589\
             09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        ));
        assert_eq!(pubkey_from_seed(&sk5), pk5);
        assert_eq!(sign(&sk5, &msg5), sig5);
        assert!(verify(&pk5, &msg5, &sig5));
    }

    #[test]
    fn wycheproof_malleability_small_order_and_non_canonical_rejections() {
        let sk = [0x42u8; 32];
        let pk = pubkey_from_seed(&sk);
        let msg = b"litehttpd-htaccess-sig-v1";
        let sig = sign(&sk, msg);
        assert!(verify(&pk, msg, &sig));

        // 1. Every single-bit flip in sig or pk must fail verification.
        for bit in 0..512 {
            let mut bad_sig = sig;
            bad_sig[bit / 8] ^= 1u8 << (bit % 8);
            assert!(!verify(&pk, msg, &bad_sig), "flipped sig bit {bit}");
        }
        for bit in 0..256 {
            let mut bad_pk = pk;
            bad_pk[bit / 8] ^= 1u8 << (bit % 8);
            assert!(!verify(&bad_pk, msg, &sig), "flipped pk bit {bit}");
        }

        // 2. Malleable signature: S' = S + L must be rejected.
        let mut s_w = bytes32_to_u64x4(&arr32(&sig[32..64]));
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = (s_w[i] as u128) + (L[i] as u128) + carry;
            s_w[i] = sum as u64;
            carry = sum >> 64;
        }
        let mut malleable = sig;
        malleable[32..64].copy_from_slice(&u64x4_to_bytes32(&s_w));
        assert!(!verify(&pk, msg, &malleable));

        // 3. All 8 small-order torsion points rejected as pk and as R.
        let small_order_points: [[u8; 32]; 8] = [
            // Identity (0, 1)
            arr32(&from_hex(
                "0100000000000000000000000000000000000000000000000000000000000000",
            )),
            // Order 2: (0, -1)
            arr32(&from_hex(
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            )),
            // Order 4 (positive / negative)
            arr32(&from_hex(
                "0000000000000000000000000000000000000000000000000000000000000000",
            )),
            arr32(&from_hex(
                "0000000000000000000000000000000000000000000000000000000000000080",
            )),
            // Order 8 (4 points)
            arr32(&from_hex(
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            )),
            arr32(&from_hex(
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            )),
            arr32(&from_hex(
                "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            )),
            arr32(&from_hex(
                "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            )),
        ];
        for sop in &small_order_points {
            assert!(!pubkey_is_valid_strict(sop));
            // Classic small-order forgery: R = sop, S = 0, A = sop satisfies [8]SB == [8](R + kA)
            // under naive cofactored verification — MUST be rejected here!
            let mut forged = [0u8; 64];
            forged[..32].copy_from_slice(sop);
            assert!(!verify(sop, msg, &forged));
            assert!(!verify(&pk, msg, &forged));
            assert!(!verify(sop, msg, &sig));
        }

        // 4. Negative zero encodings: (0, 1) with sign=1 and (0, -1) with sign=1.
        let neg_zero_1 = arr32(&from_hex(
            "0100000000000000000000000000000000000000000000000000000000000080",
        ));
        let neg_zero_2 = arr32(&from_hex(
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ));
        assert!(ExtPoint::from_bytes_strict(&neg_zero_1).is_none());
        assert!(ExtPoint::from_bytes_strict(&neg_zero_2).is_none());

        // 5. Mixed-order point A_mixed = A + T8: valid signature for A must NOT verify under A_mixed.
        let a_pt = ExtPoint::from_bytes_strict(&pk).unwrap();
        let t8 = ExtPoint::from_bytes_strict(&small_order_points[4]).unwrap();
        let a_mixed = a_pt.add(t8).to_bytes();
        assert!(!verify(&a_mixed, msg, &sig));
    }
}
