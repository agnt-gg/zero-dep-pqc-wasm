//! 100% From-Scratch Constant-Time Rigid Curve25519 (RFC 7748 X25519).
//!
//! Curve equation: y^2 = x^3 + 486662*x^2 + x over GF(2^255 - 19).
//! Zero unexplained/opaque seeds (unlike NIST P-curves): A = 486662 is the smallest
//! integer such that (A - 2) / 4 is an integer and both curve and quadratic twist
//! have prime-order subgroups.
//!
//! 5-limb radix-2^51 arithmetic using widening u128 products:
//! - zero branches on secret scalars or field elements
//! - zero division/remainder instructions
//! - volatile Drop zeroization on every `Fe` field element and secret buffer

use crate::ct::{copy_bytes, ct_zeroize_u64};
use crate::secret::{Choice, SecretBuf, SecretU64};

pub const CURVE25519_A: u64 = 486_662;
pub const CURVE25519_A24: u64 = (CURVE25519_A - 2) / 4; // 121665
const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone)]
struct Fe([u64; 5]);

impl Drop for Fe {
    fn drop(&mut self) {
        ct_zeroize_u64(&mut self.0);
    }
}

impl Fe {
    #[inline(always)]
    fn zero() -> Fe {
        Fe([0, 0, 0, 0, 0])
    }

    #[inline(always)]
    fn one() -> Fe {
        Fe([1, 0, 0, 0, 0])
    }

    #[inline]
    fn from_bytes(b: &[u8; 32]) -> Fe {
        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes([
                b[off], b[off + 1], b[off + 2], b[off + 3],
                b[off + 4], b[off + 5], b[off + 6], b[off + 7],
            ])
        };
        let l0 = load8(0) & MASK51;
        let l1 = (load8(6) >> 3) & MASK51;
        let l2 = (load8(12) >> 6) & MASK51;
        let l3 = (load8(19) >> 1) & MASK51;
        let l4 = (load8(24) >> 12) & MASK51; // RFC 7748: mask bit 255 to 0
        Fe([l0, l1, l2, l3, l4])
    }

    #[inline]
    fn to_bytes(&self) -> [u8; 32] {
        let mut h = self.0;
        // Full carry propagation (twice guarantees h < 2^255 + 19)
        let mut r = 0;
        while r < 2 {
            let c0 = h[0] >> 51; h[0] &= MASK51; h[1] += c0;
            let c1 = h[1] >> 51; h[1] &= MASK51; h[2] += c1;
            let c2 = h[2] >> 51; h[2] &= MASK51; h[3] += c2;
            let c3 = h[3] >> 51; h[3] &= MASK51; h[4] += c3;
            let c4 = h[4] >> 51; h[4] &= MASK51; h[0] += c4 * 19;
            r += 1;
        }
        // Conditional subtraction of p = 2^255 - 19:
        // Compute q = (h + 19) >> 255 (1 iff h >= p)
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c0 = h[0] >> 51; h[0] &= MASK51; h[1] += c0;
        let c1 = h[1] >> 51; h[1] &= MASK51; h[2] += c1;
        let c2 = h[2] >> 51; h[2] &= MASK51; h[3] += c2;
        let c3 = h[3] >> 51; h[3] &= MASK51; h[4] += c3;
        h[4] &= MASK51;

        // Pack 5 x 51-bit limbs into 32 little-endian bytes
        let mut out = [0u8; 32];
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        copy_bytes(&mut out[0..8], &w0.to_le_bytes());
        copy_bytes(&mut out[8..16], &w1.to_le_bytes());
        copy_bytes(&mut out[16..24], &w2.to_le_bytes());
        copy_bytes(&mut out[24..32], &w3.to_le_bytes());
        ct_zeroize_u64(&mut h);
        out
    }

    #[inline(always)]
    fn add(&self, rhs: &Fe) -> Fe {
        Fe([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline(always)]
    fn sub(&self, rhs: &Fe) -> Fe {
        // Add 2*p to prevent underflow (operands are < 2^52)
        const P4_0: u64 = 4 * ((1u64 << 51) - 19);
        const P4_I: u64 = 4 * ((1u64 << 51) - 1);
        let mut r = [
            (self.0[0] + P4_0) - rhs.0[0],
            (self.0[1] + P4_I) - rhs.0[1],
            (self.0[2] + P4_I) - rhs.0[2],
            (self.0[3] + P4_I) - rhs.0[3],
            (self.0[4] + P4_I) - rhs.0[4],
        ];
        // Reduce carries once so limbs stay < 2^52
        let c0 = r[0] >> 51; r[0] &= MASK51; r[1] += c0;
        let c1 = r[1] >> 51; r[1] &= MASK51; r[2] += c1;
        let c2 = r[2] >> 51; r[2] &= MASK51; r[3] += c2;
        let c3 = r[3] >> 51; r[3] &= MASK51; r[4] += c3;
        let c4 = r[4] >> 51; r[4] &= MASK51; r[0] += c4 * 19;
        Fe(r)
    }

    #[inline]
    fn mul(&self, rhs: &Fe) -> Fe {
        let a = &self.0;
        let b = &rhs.0;
        let b1_19 = (b[1] as u128) * 19;
        let b2_19 = (b[2] as u128) * 19;
        let b3_19 = (b[3] as u128) * 19;
        let b4_19 = (b[4] as u128) * 19;

        let t0 = (a[0] as u128) * (b[0] as u128)
            + (a[1] as u128) * b4_19
            + (a[2] as u128) * b3_19
            + (a[3] as u128) * b2_19
            + (a[4] as u128) * b1_19;
        let mut t1 = (a[0] as u128) * (b[1] as u128)
            + (a[1] as u128) * (b[0] as u128)
            + (a[2] as u128) * b4_19
            + (a[3] as u128) * b3_19
            + (a[4] as u128) * b2_19;
        let mut t2 = (a[0] as u128) * (b[2] as u128)
            + (a[1] as u128) * (b[1] as u128)
            + (a[2] as u128) * (b[0] as u128)
            + (a[3] as u128) * b4_19
            + (a[4] as u128) * b3_19;
        let mut t3 = (a[0] as u128) * (b[3] as u128)
            + (a[1] as u128) * (b[2] as u128)
            + (a[2] as u128) * (b[1] as u128)
            + (a[3] as u128) * (b[0] as u128)
            + (a[4] as u128) * b4_19;
        let mut t4 = (a[0] as u128) * (b[4] as u128)
            + (a[1] as u128) * (b[3] as u128)
            + (a[2] as u128) * (b[2] as u128)
            + (a[3] as u128) * (b[1] as u128)
            + (a[4] as u128) * (b[0] as u128);

        let mut r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let mut r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;
        let c4 = (t4 >> 51) as u64;
        r0 += c4 * 19;
        let c0 = r0 >> 51;
        r0 &= MASK51;
        r1 += c0;
        Fe([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn mul_a24(&self) -> Fe {
        let a24 = CURVE25519_A24 as u128;
        let t0 = (self.0[0] as u128) * a24;
        let mut t1 = (self.0[1] as u128) * a24;
        let mut t2 = (self.0[2] as u128) * a24;
        let mut t3 = (self.0[3] as u128) * a24;
        let mut t4 = (self.0[4] as u128) * a24;

        let mut r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let mut r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;
        let c4 = (t4 >> 51) as u64;
        r0 += c4 * 19;
        let c0 = r0 >> 51;
        r0 &= MASK51;
        r1 += c0;
        Fe([r0, r1, r2, r3, r4])
    }

    #[inline]
    fn sq(&self) -> Fe {
        self.mul(self)
    }

    fn sq_n(&self, n: usize) -> Fe {
        let mut r = self.clone();
        let mut i = 0;
        while i < n {
            r = r.sq();
            i += 1;
        }
        r
    }

    /// Compute self^(p - 2) = self^(2^255 - 21) mod p via constant-time addition chain.
    fn invert(&self) -> Fe {
        let z2 = self.sq();
        let z9 = z2.sq().sq().mul(self);
        let z11 = z9.mul(&z2);
        let z_5_0 = z11.sq().mul(&z9);
        let z_10_0 = z_5_0.sq_n(5).mul(&z_5_0);
        let z_20_0 = z_10_0.sq_n(10).mul(&z_10_0);
        let z_40_0 = z_20_0.sq_n(20).mul(&z_20_0);
        let z_50_0 = z_40_0.sq_n(10).mul(&z_10_0);
        let z_100_0 = z_50_0.sq_n(50).mul(&z_50_0);
        let z_200_0 = z_100_0.sq_n(100).mul(&z_100_0);
        let z_250_0 = z_200_0.sq_n(50).mul(&z_50_0);
        z_250_0.sq_n(5).mul(&z11)
    }

    #[inline]
    fn cswap(swap: Choice, a: &mut Fe, b: &mut Fe) {
        let mut i = 0;
        while i < 5 {
            let mut sa = SecretU64::new(a.0[i]);
            let mut sb = SecretU64::new(b.0[i]);
            SecretU64::ct_cswap(swap, &mut sa, &mut sb);
            a.0[i] = sa.declassify();
            b.0[i] = sb.declassify();
            i += 1;
        }
    }
}

/// Constant-time RFC 7748 X25519 scalar multiplication.
pub fn x25519_scalarmult(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k_buf = SecretBuf::from_array(*scalar);
    {
        let k = k_buf.as_mut_array();
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
    }

    let x1 = Fe::from_bytes(u_bytes);
    let mut x2 = Fe::one();
    let mut z2 = Fe::zero();
    let mut x3 = x1.clone();
    let mut z3 = Fe::one();

    let mut swap: u32 = 0;
    let mut t: i32 = 254;
    while t >= 0 {
        let kb = k_buf.as_array()[(t >> 3) as usize];
        let kt = ((kb >> (t & 7)) & 1) as u32;
        swap ^= kt;
        let c = Choice::from_u32_lsb(swap);
        Fe::cswap(c, &mut x2, &mut x3);
        Fe::cswap(c, &mut z2, &mut z3);
        swap = kt;

        let a = x2.add(&z2);
        let aa = a.sq();
        let b = x2.sub(&z2);
        let bb = b.sq();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);

        x3 = da.add(&cb).sq();
        z3 = x1.mul(&da.sub(&cb).sq());
        x2 = aa.mul(&bb);
        let ea24 = e.mul_a24();
        z2 = e.mul(&aa.add(&ea24));

        t -= 1;
    }

    let final_c = Choice::from_u32_lsb(swap);
    Fe::cswap(final_c, &mut x2, &mut x3);
    Fe::cswap(final_c, &mut z2, &mut z3);

    let inv = z2.invert();
    let prod = x2.mul(&inv);
    prod.to_bytes()
}

pub fn x25519_public_key(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_scalarmult(scalar, &base)
}

/// Constant-time check for all-zero X25519 shared secret (contributory check, RFC 7748 §6.1).
/// Returns 1 if all-zero (invalid low-order point), 0 if valid non-zero.
///
/// The result is a public verdict: with a clamped scalar the output is all-zero exactly when the
/// peer's public value is a low-order point, whatever the scalar is.
pub fn x25519_is_zero(ss: &[u8; 32]) -> u8 {
    let zeros = [0u8; 32];
    crate::ct::declassify_u8(crate::ct::ct_eq(ss, &zeros))
}
