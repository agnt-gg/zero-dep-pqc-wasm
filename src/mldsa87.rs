//! 100% From-Scratch NIST FIPS 204 ML-DSA-87 (CNSA 2.0 Category 5 Lattice Signatures).
//!
//! Parameters: q = 8380417 = 2^23 - 2^13 + 1, d = 13, k = 8, l = 7, tau = 60,
//! lambda = 256, gamma1 = 2^19, gamma2 = (q-1)/32 = 261888, eta = 2, beta = 120, omega = 75.
//!
//! - Matrix A_hat is generated freshly per keypair from random 32-byte rho via SHAKE128.
//! - All 256 NTT zetas are derived directly from primitive root 1753^br8(i) mod 8380417.
//! - Division-free Montgomery NTT, division-free Decompose, and verify-after-sign
//!   fault-injection protection.

use crate::ct::{
    copy_bytes, ct_abs_i32, ct_barrier_u32, ct_eq, ct_eq_u32, ct_ult_u32, ct_zeroize,
    ct_zeroize_i32,
};
use crate::keccak::Sponge;
use crate::secret::{Choice, SecretI32, SecretU32};

pub const Q: i32 = 8_380_417;
pub const N: usize = 256;
pub const D: u32 = 13;
pub const K: usize = 8;
pub const L: usize = 7;
pub const TAU: usize = 60;
pub const GAMMA1: i32 = 1 << 19; // 524288
pub const GAMMA2: i32 = (Q - 1) / 32; // 261888
pub const ETA: i32 = 2;
pub const BETA: i32 = (TAU as i32) * ETA; // 120
pub const OMEGA: usize = 75;
pub const C_TILDE_BYTES: usize = 64;

pub const PK_BYTES: usize = 32 + 320 * K; // 2592
pub const SK_BYTES: usize = 32 + 32 + 64 + 96 * L + 96 * K + 416 * K; // 4896
pub const SIG_BYTES: usize = C_TILDE_BYTES + 640 * L + OMEGA + K; // 4627

const QINV: i32 = 58_728_449; // Q * 58728449 == 1 mod 2^32

const fn bit_rev8(x: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 8 {
        r = (r << 1) | ((x >> i) & 1);
        i += 1;
    }
    r
}

const fn mod_q_u64(x: u64) -> u64 {
    // Barrett reduction mod Q = 8380417 for x < Q^2 (~7.02e13 < 2^47).
    // floor(2^48 / 8380417) = 33,587,228 -> remainder r < 2*Q (bounded single-if, zero div/rem!)
    let q = ((x as u128) * 33_587_228u128) >> 48;
    let mut r = x - (q as u64) * (Q as u64);
    if r >= Q as u64 {
        r -= Q as u64;
    }
    if r >= Q as u64 {
        r -= Q as u64;
    }
    r
}

const fn pow_mod_q(mut base: u64, mut exp: usize) -> u32 {
    let mut acc: u64 = 1;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = mod_q_u64(acc * base);
        }
        base = mod_q_u64(base * base);
        exp >>= 1;
    }
    acc as u32
}

/// Nothing-up-my-sleeve derivation of all 256 NTT zetas: 1753^br8(i) mod 8380417.
pub const fn compute_zetas_std() -> [u32; 256] {
    let mut z = [0u32; 256];
    let mut i = 1;
    while i < 256 {
        z[i] = pow_mod_q(1753, bit_rev8(i));
        i += 1;
    }
    z
}

const fn to_mont_centered(val: u32) -> i32 {
    let m = mod_q_u64((val as u64) << 32) as i32;
    if m > (Q - 1) / 2 { m - Q } else { m }
}

const fn compute_zetas_mont() -> [i32; 256] {
    let std = compute_zetas_std();
    let mut z = [0i32; 256];
    let mut i = 1;
    while i < 256 {
        z[i] = to_mont_centered(std[i]);
        i += 1;
    }
    z
}

pub const ZETAS_STD: [u32; 256] = compute_zetas_std();
const ZETAS_MONT: [i32; 256] = compute_zetas_mont();

// 256^-1 mod Q = (Q - (Q-1)/256) = 8347681
const INV_N_STD: u32 = (Q as u32) - ((Q as u32 - 1) >> 8);
// (256^-1 * 2^64) mod Q -> converts (x * R^-1) directly to (x * 256^-1) in standard domain!
const INV_N_FROM_INV_MONT: i32 = to_mont_centered(mod_q_u64((INV_N_STD as u64) << 32) as u32);

#[inline(always)]
fn mont_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64) * (Q as i64)) >> 32) as i32
}

#[inline(always)]
fn mont_mul(a: i32, b: i32) -> i32 {
    mont_reduce((a as i64) * (b as i64))
}

/// Reduce `a` to (-6283008, 6283008) (signed centered mod Q, exact Dilithium reduce32).
#[inline(always)]
fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// Canonical reduction from arbitrary i32 to [0, Q-1] without branches or division.
#[inline(always)]
pub(crate) fn freeze(a: i32) -> i32 {
    let mut r = reduce32(a);
    let m1 = ct_barrier_u32((r >> 31) as u32) as i32;
    r += m1 & Q;
    r -= Q;
    let m2 = ct_barrier_u32((r >> 31) as u32) as i32;
    r += m2 & Q;
    r
}

/// Forward NTT (FIPS 204 Algorithm 41, standard -> standard).
fn ntt(a: &mut [i32; N]) {
    let mut k: usize = 0;
    let mut len: usize = 128;
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    {
        if crate::simd::x86::has_avx2() {
            k = unsafe { crate::simd::x86::mldsa_ntt_upper_avx2(a, &ZETAS_MONT) };
            len = 4;
        }
    }
    while len >= 1 {
        let mut start = 0;
        while start < N {
            k += 1;
            let zeta = ZETAS_MONT[k];
            let mut j = start;
            while j < start + len {
                let t = mont_mul(zeta, a[j + len]);
                a[j + len] = a[j] - t;
                a[j] = a[j] + t;
                j += 1;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse NTT (FIPS 204 Algorithm 42) scaling by `scale_mont`.
/// Use `INV_N_FROM_INV_MONT` when input is `x * R^-1` (from pointwise `mont_mul`),
/// yielding `x * 256^-1` in standard domain.
fn inv_ntt_scaled(a: &mut [i32; N], scale_mont: i32) {
    let mut k: usize = 256;
    let mut len: usize = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            k -= 1;
            let zeta = -ZETAS_MONT[k];
            let mut j = start;
            while j < start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = mont_mul(zeta, t - a[j + len]);
                j += 1;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    let mut i = 0;
    while i < N {
        a[i] = mont_mul(a[i], scale_mont);
        i += 1;
    }
}

#[inline]
fn poly_pointwise_acc_mont(acc: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    {
        if crate::simd::x86::has_avx2() {
            unsafe { crate::simd::x86::mldsa_poly_pointwise_acc_mont_avx2(acc, a, b) };
            return;
        }
    }
    let mut i = 0;
    while i < N {
        acc[i] += mont_mul(a[i], b[i]);
        i += 1;
    }
}

#[inline]
fn poly_pointwise_mont(out: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    {
        if crate::simd::x86::has_avx2() {
            unsafe { crate::simd::x86::mldsa_poly_pointwise_mont_avx2(out, a, b) };
            return;
        }
    }
    let mut i = 0;
    while i < N {
        out[i] = mont_mul(a[i], b[i]);
        i += 1;
    }
}

#[inline]
fn poly_freeze(a: &mut [i32; N]) {
    let mut i = 0;
    while i < N {
        a[i] = freeze(a[i]);
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// FIPS 204 Rounding, Decompose, Hints (Division-Free)
// ---------------------------------------------------------------------------

/// FIPS 204 Algorithm 35: Power2Round(r) for r in [0, Q-1].
#[inline(always)]
pub(crate) fn power2round(r: i32) -> (i32, i32) {
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    let r0 = r - (r1 << D);
    (r1, r0)
}

/// FIPS 204 Algorithm 36: Decompose(r) for r in [0, Q-1] and gamma2 = (Q-1)/32 = 261888.
/// Division-free and branchless.
#[inline(always)]
pub fn decompose(r: i32) -> (i32, i32) {
    let mut r1 = (r + 127) >> 7;
    r1 = (r1 * 1025 + (1 << 21)) >> 22;
    r1 &= 15;
    let mut r0 = r - r1 * 2 * GAMMA2;
    let m = ct_barrier_u32((((Q - 1) / 2 - r0) >> 31) as u32) as i32;
    r0 -= m & Q;
    (r1, r0)
}

/// Branchless centering of arbitrary i32 modulo Q into [-(Q-1)/2, (Q-1)/2].
#[inline(always)]
pub(crate) fn center_q(a: i32) -> i32 {
    let r = freeze(a);
    let m = ct_barrier_u32((((Q - 1) / 2 - r) >> 31) as u32) as i32;
    r - (m & Q)
}

#[inline(always)]
pub(crate) fn make_hint(z: i32, r: i32) -> u8 {
    let r_f = freeze(r);
    let rz_f = freeze(r + z);
    let (r1, _) = decompose(r_f);
    let (v1, _) = decompose(rz_f);
    (ct_eq_u32(r1 as u32, v1 as u32) ^ 1) as u8
}

#[inline(always)]
pub(crate) fn use_hint(h: u8, r: i32) -> i32 {
    let (r1, r0) = decompose(freeze(r));
    if h == 0 {
        return r1;
    }
    if r0 > 0 {
        (r1 + 1) & 15
    } else {
        (r1 - 1) & 15
    }
}

/// Constant-time infinity-norm check: returns 1 iff all |c| < bound, else 0.
/// Scans all N coefficients with zero secret-dependent branches or early returns,
/// using `SecretI32`/`SecretU32`/`Choice` wrappers.
fn check_norm_ct(a: &[i32; N], bound: i32) -> u32 {
    let mut all_ok = Choice::from_u32_lsb(1);
    let sb = SecretU32::new(bound as u32);
    let mut i = 0;
    while i < N {
        let sc = SecretI32::new(center_q(a[i]));
        let abs = sc.ct_abs();
        all_ok = all_ok.and(abs.ct_lt(sb));
        i += 1;
    }
    all_ok.unwrap_u32()
}

/// Check infinity norm: returns true iff all |c| < bound (for centered c in [-(Q-1)/2, (Q-1)/2]).
fn check_norm(a: &[i32; N], bound: i32) -> bool {
    check_norm_ct(a, bound) == 1
}

// ---------------------------------------------------------------------------
// FIPS 204 Sampling (ExpandA, ExpandS, ExpandMask, SampleInBall)
// ---------------------------------------------------------------------------

/// RejNTTPoly (FIPS 204 Algorithm 30): SHAKE128(rho || j || i).
fn sample_a_poly(rho: &[u8; 32], row: u8, col: u8, out: &mut [i32; N]) {
    let mut sp = Sponge::shake128();
    sp.absorb(rho);
    sp.absorb_byte(col);
    sp.absorb_byte(row);
    sp.finalize(0x1F);

    let mut buf = [0u8; 168];
    let mut count = 0;
    while count < N {
        sp.squeeze_block(&mut buf);
        let mut pos = 0;
        while pos < 168 && count < N {
            let b0 = buf[pos] as u32;
            let b1 = buf[pos + 1] as u32;
            let b2 = (buf[pos + 2] & 0x7F) as u32;
            pos += 3;
            let val = b0 | (b1 << 8) | (b2 << 16);
            if val < Q as u32 {
                out[count] = val as i32;
                count += 1;
            }
        }
    }
}

/// RejBoundedPoly for eta = 2 (FIPS 204 Algorithm 31): SHAKE256(rho_prime || nonce_le16).
fn sample_s_poly(rho_prime: &[u8; 64], nonce: u16, out: &mut [i32; N]) {
    let mut sp = Sponge::shake256();
    sp.absorb(rho_prime);
    sp.absorb(&nonce.to_le_bytes());
    sp.finalize(0x1F);

    let mut buf = [0u8; 136];
    let mut count = 0;
    while count < N {
        sp.squeeze_block(&mut buf);
        let mut pos = 0;
        while pos < 136 && count < N {
            let z0 = (buf[pos] & 0x0F) as u32;
            let z1 = (buf[pos] >> 4) as u32;
            pos += 1;
            if z0 < 15 {
                // z0 mod 5 without division: q = (z0 * 205) >> 10
                let q = (z0 * 205) >> 10;
                out[count] = 2 - (z0 - 5 * q) as i32;
                count += 1;
            }
            if z1 < 15 && count < N {
                let q = (z1 * 205) >> 10;
                out[count] = 2 - (z1 - 5 * q) as i32;
                count += 1;
            }
        }
    }
    ct_zeroize(&mut buf);
}

/// ExpandMask (FIPS 204 Algorithm 34, gamma1 = 2^19 -> 20 bits/coeff = 640 bytes/poly).
fn expand_mask_poly(rho_pp: &[u8; 64], nonce: u16, out: &mut [i32; N]) {
    let mut sp = Sponge::shake256();
    sp.absorb(rho_pp);
    sp.absorb(&nonce.to_le_bytes());
    sp.finalize(0x1F);

    let mut buf = [0u8; 640];
    sp.squeeze(&mut buf);
    unpack_z_poly(&buf, out);
    ct_zeroize(&mut buf);
}

/// SampleInBall (FIPS 204 Algorithm 29, tau = 60) — public-input fast path for verification.
pub(crate) fn sample_in_ball(c_tilde: &[u8; C_TILDE_BYTES], out: &mut [i32; N]) {
    let mut i = 0;
    while i < N {
        out[i] = 0;
        i += 1;
    }
    let mut sp = Sponge::shake256();
    sp.absorb(c_tilde);
    sp.finalize(0x1F);

    let mut buf = [0u8; 136];
    sp.squeeze_block(&mut buf);

    let mut signs: u64 = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let mut pos: usize = 8;

    let mut idx = N - TAU;
    while idx < N {
        let j: usize;
        loop {
            if pos == 136 {
                sp.squeeze_block(&mut buf);
                pos = 0;
            }
            let b = buf[pos] as usize;
            pos += 1;
            if b <= idx {
                j = b;
                break;
            }
        }
        out[idx] = out[j];
        out[j] = 1 - 2 * ((signs & 1) as i32);
        signs >>= 1;
        idx += 1;
    }
}

/// One branchless step of FIPS 204 Algorithm 29 (SampleInBall) over a single candidate byte `b`.
/// Zero secret-dependent branches, zero secret-dependent memory indices, and zero variable shifts.
#[inline]
pub(crate) fn sample_in_ball_ct_byte(b: u8, out: &mut [i32; N], idx: &mut u32, signs: &mut u64) {
    let b32 = b as u32;
    let cur_idx = *idx;
    let need = ct_ult_u32(cur_idx, N as u32);
    let ok = ct_ult_u32(b32, cur_idx.wrapping_add(1));
    let accept = ct_barrier_u32(need & ok);
    let sign_val = 1i32 - 2i32 * ((*signs & 1) as i32);

    // Branchless read of out[b] across all 256 slots.
    let mut old_j: i32 = 0;
    let mut k = 0usize;
    while k < N {
        let eq_j = ct_eq_u32(k as u32, b32);
        let m_j = ct_barrier_u32(0u32.wrapping_sub(eq_j)) as i32;
        old_j |= out[k] & m_j;
        k += 1;
    }

    // Branchless write: out[cur_idx] = old_j, then out[b] = sign_val (handles b == cur_idx identically).
    k = 0;
    while k < N {
        let eq_idx = ct_eq_u32(k as u32, cur_idx);
        let m_idx = ct_barrier_u32(0u32.wrapping_sub(eq_idx & accept)) as i32;
        let eq_j = ct_eq_u32(k as u32, b32);
        let m_j = ct_barrier_u32(0u32.wrapping_sub(eq_j & accept)) as i32;
        let mut v = out[k];
        v = (v & !m_idx) | (old_j & m_idx);
        v = (v & !m_j) | (sign_val & m_j);
        out[k] = v;
        k += 1;
    }

    let smask = crate::ct::ct_barrier_u64(0u64.wrapping_sub(accept as u64));
    *signs = ((*signs >> 1) & smask) | (*signs & !smask);
    *idx = cur_idx.wrapping_add(accept);
}

/// Constant-time SampleInBall (FIPS 204 Algorithm 29, tau = 60) for signing.
/// On rejected signing iterations `c_tilde` is secret; this implementation performs zero
/// secret-dependent branches or table lookups and completes within a single SHAKE256 block
/// with probability > 1 - 10^-35, falling back cleanly if a second block is ever needed.
pub(crate) fn sample_in_ball_ct(c_tilde: &[u8; C_TILDE_BYTES], out: &mut [i32; N]) {
    let mut i = 0;
    while i < N {
        out[i] = 0;
        i += 1;
    }
    let mut sp = Sponge::shake256();
    sp.absorb(c_tilde);
    sp.finalize(0x1F);

    let mut buf = [0u8; 136];
    sp.squeeze_block(&mut buf);

    let mut signs: u64 = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let mut idx: u32 = (N - TAU) as u32;

    let mut pos = 8usize;
    while pos < 136 {
        sample_in_ball_ct_byte(buf[pos], out, &mut idx, &mut signs);
        pos += 1;
    }
    // Single-block completion check (true with probability > 1 - 10^-35 for random c_tilde).
    while crate::ct::declassify_u8(ct_eq_u32(idx, N as u32) as u8) == 0 {
        sp.squeeze_block(&mut buf);
        pos = 0;
        while pos < 136 {
            sample_in_ball_ct_byte(buf[pos], out, &mut idx, &mut signs);
            pos += 1;
        }
    }
    ct_zeroize(&mut buf);
}

// ---------------------------------------------------------------------------
// FIPS 204 Bit Packing / Unpacking
// ---------------------------------------------------------------------------

/// Pack t1 (10 bits/coeff -> 320 bytes/poly).
fn pack_t1_poly(p: &[i32; N], out: &mut [u8]) {
    let mut i = 0;
    while i < 64 {
        let c0 = p[4 * i] as u32;
        let c1 = p[4 * i + 1] as u32;
        let c2 = p[4 * i + 2] as u32;
        let c3 = p[4 * i + 3] as u32;
        let o = 5 * i;
        out[o] = (c0 & 0xFF) as u8;
        out[o + 1] = ((c0 >> 8) | ((c1 & 0x3F) << 2)) as u8;
        out[o + 2] = ((c1 >> 6) | ((c2 & 0x0F) << 4)) as u8;
        out[o + 3] = ((c2 >> 4) | ((c3 & 0x03) << 6)) as u8;
        out[o + 4] = (c3 >> 2) as u8;
        i += 1;
    }
}

fn unpack_t1_poly(inp: &[u8], out: &mut [i32; N]) {
    let mut i = 0;
    while i < 64 {
        let o = 5 * i;
        let b0 = inp[o] as u32;
        let b1 = inp[o + 1] as u32;
        let b2 = inp[o + 2] as u32;
        let b3 = inp[o + 3] as u32;
        let b4 = inp[o + 4] as u32;
        out[4 * i] = (b0 | ((b1 & 0x03) << 8)) as i32;
        out[4 * i + 1] = ((b1 >> 2) | ((b2 & 0x0F) << 6)) as i32;
        out[4 * i + 2] = ((b2 >> 4) | ((b3 & 0x3F) << 4)) as i32;
        out[4 * i + 3] = ((b3 >> 6) | (b4 << 2)) as i32;
        i += 1;
    }
}

/// Pack t0 (13 bits/coeff, encoded as 2^(d-1) - t0 -> 416 bytes/poly).
fn pack_t0_poly(p: &[i32; N], out: &mut [u8]) {
    let mut i = 0;
    while i < 32 {
        let mut t = [0u32; 8];
        let mut j = 0;
        while j < 8 {
            t[j] = ((1 << (D - 1)) - p[8 * i + j]) as u32;
            j += 1;
        }
        let o = 13 * i;
        out[o] = t[0] as u8;
        out[o + 1] = ((t[0] >> 8) | (t[1] << 5)) as u8;
        out[o + 2] = (t[1] >> 3) as u8;
        out[o + 3] = ((t[1] >> 11) | (t[2] << 2)) as u8;
        out[o + 4] = ((t[2] >> 6) | (t[3] << 7)) as u8;
        out[o + 5] = (t[3] >> 1) as u8;
        out[o + 6] = ((t[3] >> 9) | (t[4] << 4)) as u8;
        out[o + 7] = (t[4] >> 4) as u8;
        out[o + 8] = ((t[4] >> 12) | (t[5] << 1)) as u8;
        out[o + 9] = ((t[5] >> 7) | (t[6] << 6)) as u8;
        out[o + 10] = (t[6] >> 2) as u8;
        out[o + 11] = ((t[6] >> 10) | (t[7] << 3)) as u8;
        out[o + 12] = (t[7] >> 5) as u8;
        i += 1;
    }
}

fn unpack_t0_poly(inp: &[u8], out: &mut [i32; N]) {
    let mut i = 0;
    while i < 32 {
        let o = 13 * i;
        let b = &inp[o..o + 13];
        let mut t = [0u32; 8];
        t[0] = (b[0] as u32) | (((b[1] as u32) & 0x1F) << 8);
        t[1] = ((b[1] as u32) >> 5) | ((b[2] as u32) << 3) | (((b[3] as u32) & 0x03) << 11);
        t[2] = ((b[3] as u32) >> 2) | (((b[4] as u32) & 0x7F) << 6);
        t[3] = ((b[4] as u32) >> 7) | ((b[5] as u32) << 1) | (((b[6] as u32) & 0x0F) << 9);
        t[4] = ((b[6] as u32) >> 4) | ((b[7] as u32) << 4) | (((b[8] as u32) & 0x01) << 12);
        t[5] = ((b[8] as u32) >> 1) | (((b[9] as u32) & 0x3F) << 7);
        t[6] = ((b[9] as u32) >> 6) | ((b[10] as u32) << 2) | (((b[11] as u32) & 0x07) << 10);
        t[7] = ((b[11] as u32) >> 3) | ((b[12] as u32) << 5);
        let mut j = 0;
        while j < 8 {
            out[8 * i + j] = (1 << (D - 1)) - (t[j] as i32);
            j += 1;
        }
        i += 1;
    }
}

/// Pack s1 / s2 for eta = 2 (3 bits/coeff, encoded as eta - s -> 96 bytes/poly).
fn pack_eta2_poly(p: &[i32; N], out: &mut [u8]) {
    let mut i = 0;
    while i < 32 {
        let mut t = [0u8; 8];
        let mut j = 0;
        while j < 8 {
            t[j] = (ETA - p[8 * i + j]) as u8;
            j += 1;
        }
        let o = 3 * i;
        out[o] = t[0] | (t[1] << 3) | (t[2] << 6);
        out[o + 1] = (t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7);
        out[o + 2] = (t[5] >> 1) | (t[6] << 2) | (t[7] << 5);
        i += 1;
    }
}

fn unpack_eta2_poly(inp: &[u8], out: &mut [i32; N]) {
    let mut i = 0;
    while i < 32 {
        let o = 3 * i;
        let b0 = inp[o];
        let b1 = inp[o + 1];
        let b2 = inp[o + 2];
        out[8 * i] = ETA - (b0 & 7) as i32;
        out[8 * i + 1] = ETA - ((b0 >> 3) & 7) as i32;
        out[8 * i + 2] = ETA - (((b0 >> 6) | (b1 << 2)) & 7) as i32;
        out[8 * i + 3] = ETA - ((b1 >> 1) & 7) as i32;
        out[8 * i + 4] = ETA - ((b1 >> 4) & 7) as i32;
        out[8 * i + 5] = ETA - (((b1 >> 7) | (b2 << 1)) & 7) as i32;
        out[8 * i + 6] = ETA - ((b2 >> 2) & 7) as i32;
        out[8 * i + 7] = ETA - ((b2 >> 5) & 7) as i32;
        i += 1;
    }
}

/// Pack z for gamma1 = 2^19 (20 bits/coeff, encoded as gamma1 - z -> 640 bytes/poly).
fn pack_z_poly(p: &[i32; N], out: &mut [u8]) {
    let mut i = 0;
    while i < 128 {
        let t0 = (GAMMA1 - p[2 * i]) as u32;
        let t1 = (GAMMA1 - p[2 * i + 1]) as u32;
        let o = 5 * i;
        out[o] = t0 as u8;
        out[o + 1] = (t0 >> 8) as u8;
        out[o + 2] = ((t0 >> 16) | (t1 << 4)) as u8;
        out[o + 3] = (t1 >> 4) as u8;
        out[o + 4] = (t1 >> 12) as u8;
        i += 1;
    }
}

fn unpack_z_poly(inp: &[u8], out: &mut [i32; N]) {
    let mut i = 0;
    while i < 128 {
        let o = 5 * i;
        let b0 = inp[o] as u32;
        let b1 = inp[o + 1] as u32;
        let b2 = inp[o + 2] as u32;
        let b3 = inp[o + 3] as u32;
        let b4 = inp[o + 4] as u32;
        let t0 = b0 | (b1 << 8) | ((b2 & 0x0F) << 16);
        let t1 = (b2 >> 4) | (b3 << 4) | (b4 << 12);
        out[2 * i] = GAMMA1 - (t0 as i32);
        out[2 * i + 1] = GAMMA1 - (t1 as i32);
        i += 1;
    }
}

/// Pack w1 for gamma2 = (q-1)/32 (4 bits/coeff -> 128 bytes/poly).
fn pack_w1_poly(p: &[i32; N], out: &mut [u8]) {
    let mut i = 0;
    while i < 128 {
        out[i] = ((p[2 * i] as u8) & 0x0F) | (((p[2 * i + 1] as u8) & 0x0F) << 4);
        i += 1;
    }
}

fn pack_hints(h: &[[u8; N]; K], out: &mut [u8; OMEGA + K]) {
    let mut i = 0;
    while i < OMEGA + K {
        out[i] = 0;
        i += 1;
    }
    let mut idx = 0;
    let mut r = 0;
    while r < K {
        let mut j = 0;
        while j < N {
            // Only invoked after a signature attempt is accepted; hint bits are public signature output.
            if crate::ct::declassify_u8(h[r][j]) != 0 {
                out[idx] = j as u8;
                idx += 1;
            }
            j += 1;
        }
        out[OMEGA + r] = idx as u8;
        r += 1;
    }
}

/// Unpack FIPS 204 Algorithm 21 hint encoding (public input).
pub(crate) fn unpack_hints(inp: &[u8], h: &mut [[u8; N]; K]) -> bool {
    if inp.len() != OMEGA + K {
        return false;
    }
    let mut r = 0;
    while r < K {
        let mut j = 0;
        while j < N {
            h[r][j] = 0;
            j += 1;
        }
        r += 1;
    }
    let mut idx: usize = 0;
    r = 0;
    while r < K {
        let limit = inp[OMEGA + r] as usize;
        if limit < idx || limit > OMEGA {
            return false;
        }
        let first = idx;
        while idx < limit {
            let pos = inp[idx] as usize;
            if idx > first && pos <= inp[idx - 1] as usize {
                return false; // strictly increasing required by FIPS 204 Algorithm 21
            }
            h[r][pos] = 1;
            idx += 1;
        }
        r += 1;
    }
    // Unused hint slots must be zero (FIPS 204 Algorithm 21)
    while idx < OMEGA {
        if inp[idx] != 0 {
            return false;
        }
        idx += 1;
    }
    true
}

// ---------------------------------------------------------------------------
// FIPS 204 ML-DSA-87 Core Algorithms
// ---------------------------------------------------------------------------

/// FIPS 204 Algorithm 6: ML-DSA.KeyGen_internal(xi).
pub fn keygen_internal(xi: &[u8; 32], pk: &mut [u8; PK_BYTES], sk: &mut [u8; SK_BYTES]) {
    let mut expanded = [0u8; 128];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(xi);
        sp.absorb_byte(K as u8);
        sp.absorb_byte(L as u8);
        sp.finalize(0x1F);
        sp.squeeze(&mut expanded);
    }

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut k_seed = [0u8; 32];
    copy_bytes(&mut rho, &expanded[0..32]);
    copy_bytes(&mut rho_prime, &expanded[32..96]);
    copy_bytes(&mut k_seed, &expanded[96..128]);
    ct_zeroize(&mut expanded);

    let mut s1 = [[0i32; N]; L];
    let mut s2 = [[0i32; N]; K];
    let mut i = 0;
    while i < L {
        sample_s_poly(&rho_prime, i as u16, &mut s1[i]);
        i += 1;
    }
    i = 0;
    while i < K {
        sample_s_poly(&rho_prime, (L + i) as u16, &mut s2[i]);
        i += 1;
    }
    ct_zeroize(&mut rho_prime);

    let mut s1_hat = s1;
    i = 0;
    while i < L {
        ntt(&mut s1_hat[i]);
        i += 1;
    }

    // Compute t = inv_ntt(A_hat * s1_hat) + s2 and pack pk (rho || t1) + t0
    copy_bytes(&mut pk[0..32], &rho);

    let mut a_ij = [0i32; N];
    let mut t_i = [0i32; N];
    let mut t1_i = [0i32; N];
    let mut t0_i = [0i32; N];

    let t0_off = 32 + 32 + 64 + 96 * L + 96 * K;
    i = 0;
    while i < K {
        t_i = [0i32; N];
        let mut j = 0;
        while j < L {
            sample_a_poly(&rho, i as u8, j as u8, &mut a_ij);
            poly_pointwise_acc_mont(&mut t_i, &a_ij, &s1_hat[j]);
            j += 1;
        }
        inv_ntt_scaled(&mut t_i, INV_N_FROM_INV_MONT);
        let mut c = 0;
        while c < N {
            let sum = freeze(t_i[c] + s2[i][c]);
            let (r1, r0) = power2round(sum);
            t1_i[c] = r1;
            t0_i[c] = r0;
            c += 1;
        }
        pack_t1_poly(&t1_i, &mut pk[32 + i * 320..32 + (i + 1) * 320]);
        pack_t0_poly(&t0_i, &mut sk[t0_off + i * 416..t0_off + (i + 1) * 416]);
        i += 1;
    }

    // tr = SHAKE256(pk, 64)
    let mut tr = [0u8; 64];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(pk);
        sp.finalize(0x1F);
        sp.squeeze(&mut tr);
    }

    // Pack sk = rho || K || tr || s1 || s2 || t0 (t0 already written)
    copy_bytes(&mut sk[0..32], &rho);
    copy_bytes(&mut sk[32..64], &k_seed);
    copy_bytes(&mut sk[64..128], &tr);
    let mut off = 128;
    i = 0;
    while i < L {
        pack_eta2_poly(&s1[i], &mut sk[off..off + 96]);
        off += 96;
        i += 1;
    }
    i = 0;
    while i < K {
        pack_eta2_poly(&s2[i], &mut sk[off..off + 96]);
        off += 96;
        i += 1;
    }

    // Zeroize secrets
    ct_zeroize(&mut k_seed);
    i = 0;
    while i < L {
        ct_zeroize_i32(&mut s1[i]);
        ct_zeroize_i32(&mut s1_hat[i]);
        i += 1;
    }
    i = 0;
    while i < K {
        ct_zeroize_i32(&mut s2[i]);
        i += 1;
    }
    ct_zeroize_i32(&mut t_i);
    ct_zeroize_i32(&mut t0_i);
}

/// Core signing engine given pre-computed `mu[64]` and `rnd[32]`.
fn sign_from_mu(sk: &[u8; SK_BYTES], mu: &[u8; 64], rnd: &[u8; 32], sig: &mut [u8; SIG_BYTES]) -> bool {
    let mut rho = [0u8; 32];
    let mut k_seed = [0u8; 32];
    copy_bytes(&mut rho, &sk[0..32]);
    copy_bytes(&mut k_seed, &sk[32..64]);

    let mut s1_hat = [[0i32; N]; L];
    let mut s2_hat = [[0i32; N]; K];
    let mut t0_hat = [[0i32; N]; K];

    let mut off = 128;
    let mut i = 0;
    while i < L {
        unpack_eta2_poly(&sk[off..off + 96], &mut s1_hat[i]);
        ntt(&mut s1_hat[i]);
        off += 96;
        i += 1;
    }
    i = 0;
    while i < K {
        unpack_eta2_poly(&sk[off..off + 96], &mut s2_hat[i]);
        ntt(&mut s2_hat[i]);
        off += 96;
        i += 1;
    }
    i = 0;
    while i < K {
        unpack_t0_poly(&sk[off..off + 416], &mut t0_hat[i]);
        ntt(&mut t0_hat[i]);
        off += 416;
        i += 1;
    }

    // rho'' = SHAKE256(K || rnd || mu, 64)
    let mut rho_pp = [0u8; 64];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(&k_seed);
        sp.absorb(rnd);
        sp.absorb(mu);
        sp.finalize(0x1F);
        sp.squeeze(&mut rho_pp);
    }
    ct_zeroize(&mut k_seed);

    // Expand A_hat once per signature (K*L = 56 polynomials, about 57 KB of stack) rather than
    // once per rejection-loop attempt.
    let mut a_hat = [[[0i32; N]; L]; K];
    i = 0;
    while i < K {
        let mut j = 0;
        while j < L {
            sample_a_poly(&rho, i as u8, j as u8, &mut a_hat[i][j]);
            j += 1;
        }
        i += 1;
    }

    let mut y = [[0i32; N]; L];
    let mut y_hat = [[0i32; N]; L];
    let mut w = [[0i32; N]; K];
    let mut w1_packed = [0u8; 128 * K];
    let mut c_poly = [0i32; N];
    let mut z = [[0i32; N]; L];
    let mut cs2 = [[0i32; N]; K];
    let mut ct0 = [0i32; N];
    let mut h = [[0u8; N]; K];
    let mut c_tilde = [0u8; C_TILDE_BYTES];

    let mut kappa: u16 = 0;
    let mut success = false;

    // Bounded rejection loop (expected ~4-5 iterations; cap at 1000 for safety)
    let mut attempt = 0;
    while attempt < 1000 {
        attempt += 1;
        i = 0;
        while i < L {
            expand_mask_poly(&rho_pp, kappa + (i as u16), &mut y[i]);
            y_hat[i] = y[i];
            ntt(&mut y_hat[i]);
            i += 1;
        }
        kappa = kappa.wrapping_add(L as u16);

        // w = inv_ntt(A_hat * y_hat)
        i = 0;
        while i < K {
            w[i] = [0i32; N];
            let mut j = 0;
            while j < L {
                poly_pointwise_acc_mont(&mut w[i], &a_hat[i][j], &y_hat[j]);
                j += 1;
            }
            inv_ntt_scaled(&mut w[i], INV_N_FROM_INV_MONT);
            poly_freeze(&mut w[i]);
            let mut w1_i = [0i32; N];
            let mut c = 0;
            while c < N {
                let (hi, _) = decompose(w[i][c]);
                w1_i[c] = hi;
                c += 1;
            }
            pack_w1_poly(&w1_i, &mut w1_packed[i * 128..(i + 1) * 128]);
            i += 1;
        }

        // c_tilde = SHAKE256(mu || w1_packed, 64)
        {
            let mut sp = Sponge::shake256();
            sp.absorb(mu);
            sp.absorb(&w1_packed);
            sp.finalize(0x1F);
            sp.squeeze(&mut c_tilde);
        }

        sample_in_ball_ct(&c_tilde, &mut c_poly);
        ntt(&mut c_poly);

        // Evaluate ALL three rejection predicates (z, r0, ct0/h) across every
        // polynomial and every coefficient without early exit so neither the
        // failing stage nor the failing coefficient index leaks via timing.
        let mut reject: u32 = 0;

        // 1. z = y + inv_ntt(c_hat * s1_hat); check ||z||_inf < GAMMA1 - BETA
        i = 0;
        while i < L {
            poly_pointwise_mont(&mut z[i], &c_poly, &s1_hat[i]);
            inv_ntt_scaled(&mut z[i], INV_N_FROM_INV_MONT);
            let mut c = 0;
            while c < N {
                z[i][c] = reduce32(z[i][c] + y[i][c]);
                c += 1;
            }
            reject |= check_norm_ct(&z[i], GAMMA1 - BETA) ^ 1;
            i += 1;
        }

        // 2. r0 = LowBits(w - cs2); check ||r0||_inf < GAMMA2 - BETA
        let r0_bound = (GAMMA2 - BETA) as u32;
        i = 0;
        while i < K {
            poly_pointwise_mont(&mut cs2[i], &c_poly, &s2_hat[i]);
            inv_ntt_scaled(&mut cs2[i], INV_N_FROM_INV_MONT);
            let mut c = 0;
            while c < N {
                let (_, r0) = decompose(freeze(w[i][c] - cs2[i][c]));
                let abs = ct_abs_i32(r0);
                reject |= ct_ult_u32(abs, r0_bound) ^ 1;
                c += 1;
            }
            i += 1;
        }

        // 3. ct0 = inv_ntt(c_hat * t0_hat); check ||ct0||_inf < GAMMA2 & hint weight <= OMEGA
        let mut h_weight: u32 = 0;
        i = 0;
        while i < K {
            poly_pointwise_mont(&mut ct0, &c_poly, &t0_hat[i]);
            inv_ntt_scaled(&mut ct0, INV_N_FROM_INV_MONT);
            reject |= check_norm_ct(&ct0, GAMMA2) ^ 1;
            let mut c = 0;
            while c < N {
                let bit = make_hint(-ct0[c], w[i][c] - cs2[i][c] + ct0[c]);
                h[i][c] = bit;
                h_weight += bit as u32;
                c += 1;
            }
            i += 1;
        }
        // Reject iff h_weight > OMEGA, i.e., !(h_weight < OMEGA + 1)
        reject |= ct_ult_u32(h_weight, (OMEGA + 1) as u32) ^ 1;

        // Fiat-Shamir with Aborts: accept/reject verdict is public by design, while all
        // individual norm/hint checks and rejected c_tilde/y/z stay secret and branch-free.
        if crate::ct::declassify_u8(crate::ct::ct_barrier_u32(reject) as u8) != 0 {
            continue;
        }

        // Encode signature: c_tilde[64] || z[7*640] || hints[83]
        copy_bytes(&mut sig[0..C_TILDE_BYTES], &c_tilde);
        let mut soff = C_TILDE_BYTES;
        i = 0;
        while i < L {
            // Center z[i] coeffs branchlessly into [-(Q-1)/2, (Q-1)/2]
            let mut c = 0;
            while c < N {
                z[i][c] = center_q(z[i][c]);
                c += 1;
            }
            pack_z_poly(&z[i], &mut sig[soff..soff + 640]);
            soff += 640;
            i += 1;
        }
        let mut hint_buf = [0u8; OMEGA + K];
        pack_hints(&h, &mut hint_buf);
        copy_bytes(&mut sig[soff..soff + OMEGA + K], &hint_buf);
        ct_zeroize(&mut hint_buf);
        success = true;
        break;
    }

    // Zeroize all secret signing state
    ct_zeroize(&mut rho_pp);
    ct_zeroize(&mut c_tilde);
    ct_zeroize(&mut w1_packed);
    ct_zeroize_i32(&mut c_poly);
    i = 0;
    while i < L {
        ct_zeroize_i32(&mut s1_hat[i]);
        ct_zeroize_i32(&mut y[i]);
        ct_zeroize_i32(&mut y_hat[i]);
        ct_zeroize_i32(&mut z[i]);
        i += 1;
    }
    i = 0;
    while i < K {
        ct_zeroize_i32(&mut s2_hat[i]);
        ct_zeroize_i32(&mut t0_hat[i]);
        ct_zeroize_i32(&mut w[i]);
        ct_zeroize_i32(&mut cs2[i]);
        ct_zeroize(&mut h[i]);
        i += 1;
    }
    ct_zeroize_i32(&mut ct0);
    success
}

/// FIPS 204 Algorithm 7: ML-DSA.Sign_internal(sk, M', rnd) with optional external_mu.
pub fn sign_internal(
    sk: &[u8; SK_BYTES],
    msg_or_mu: &[u8],
    rnd: &[u8; 32],
    external_mu: bool,
    sig: &mut [u8; SIG_BYTES],
) -> bool {
    let mut mu = [0u8; 64];
    if external_mu {
        if msg_or_mu.len() != 64 {
            return false;
        }
        copy_bytes(&mut mu, msg_or_mu);
    } else {
        let mut sp = Sponge::shake256();
        sp.absorb(&sk[64..128]); // tr
        sp.absorb(msg_or_mu);
        sp.finalize(0x1F);
        sp.squeeze(&mut mu);
    }
    sign_from_mu(sk, &mu, rnd, sig)
}

/// FIPS 204 Algorithm 2: ML-DSA.Sign (External Pure interface: M' = 0x00 || len(ctx) || ctx || M).
pub fn sign_pure(
    sk: &[u8; SK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
    sig: &mut [u8; SIG_BYTES],
) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let mut mu = [0u8; 64];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(&sk[64..128]); // tr
        sp.absorb_byte(0x00);
        sp.absorb_byte(ctx.len() as u8);
        sp.absorb(ctx);
        sp.absorb(msg);
        sp.finalize(0x1F);
        sp.squeeze(&mut mu);
    }
    sign_from_mu(sk, &mu, rnd, sig)
}

/// Core verification engine given pre-computed `mu[64]`.
fn verify_from_mu(pk: &[u8; PK_BYTES], mu: &[u8; 64], sig: &[u8]) -> bool {
    if sig.len() != SIG_BYTES {
        return false;
    }
    let mut rho = [0u8; 32];
    copy_bytes(&mut rho, &pk[0..32]);

    let mut c_tilde = [0u8; C_TILDE_BYTES];
    copy_bytes(&mut c_tilde, &sig[0..C_TILDE_BYTES]);

    let mut z_hat = [[0i32; N]; L];
    let mut soff = C_TILDE_BYTES;
    let mut i = 0;
    while i < L {
        unpack_z_poly(&sig[soff..soff + 640], &mut z_hat[i]);
        if !check_norm(&z_hat[i], GAMMA1 - BETA) {
            return false;
        }
        ntt(&mut z_hat[i]);
        soff += 640;
        i += 1;
    }

    let mut h = [[0u8; N]; K];
    if !unpack_hints(&sig[soff..soff + OMEGA + K], &mut h) {
        return false;
    }

    let mut c_hat = [0i32; N];
    sample_in_ball(&c_tilde, &mut c_hat);
    ntt(&mut c_hat);

    let mut a_ij = [0i32; N];
    let mut t1_i = [0i32; N];
    let mut ct1 = [0i32; N];
    let mut w1_i = [0i32; N];
    let mut w1_packed = [0u8; 128 * K];

    i = 0;
    while i < K {
        let mut w_i = [0i32; N];
        let mut j = 0;
        while j < L {
            sample_a_poly(&rho, i as u8, j as u8, &mut a_ij);
            poly_pointwise_acc_mont(&mut w_i, &a_ij, &z_hat[j]);
            j += 1;
        }
        unpack_t1_poly(&pk[32 + i * 320..32 + (i + 1) * 320], &mut t1_i);
        let mut c = 0;
        while c < N {
            t1_i[c] <<= D;
            c += 1;
        }
        ntt(&mut t1_i);
        poly_pointwise_mont(&mut ct1, &c_hat, &t1_i);
        c = 0;
        while c < N {
            w_i[c] -= ct1[c];
            c += 1;
        }
        inv_ntt_scaled(&mut w_i, INV_N_FROM_INV_MONT);
        c = 0;
        while c < N {
            w1_i[c] = use_hint(h[i][c], w_i[c]);
            c += 1;
        }
        pack_w1_poly(&w1_i, &mut w1_packed[i * 128..(i + 1) * 128]);
        i += 1;
    }

    let mut c_tilde_prime = [0u8; C_TILDE_BYTES];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(mu);
        sp.absorb(&w1_packed);
        sp.finalize(0x1F);
        sp.squeeze(&mut c_tilde_prime);
    }

    ct_eq(&c_tilde, &c_tilde_prime) == 1
}

/// FIPS 204 Algorithm 8: ML-DSA.Verify_internal(pk, M', sig) with optional external_mu.
pub fn verify_internal(pk: &[u8; PK_BYTES], msg_or_mu: &[u8], sig: &[u8], external_mu: bool) -> bool {
    let mut mu = [0u8; 64];
    if external_mu {
        if msg_or_mu.len() != 64 {
            return false;
        }
        copy_bytes(&mut mu, msg_or_mu);
    } else {
        let mut tr = [0u8; 64];
        {
            let mut sp = Sponge::shake256();
            sp.absorb(pk);
            sp.finalize(0x1F);
            sp.squeeze(&mut tr);
        }
        let mut sp = Sponge::shake256();
        sp.absorb(&tr);
        sp.absorb(msg_or_mu);
        sp.finalize(0x1F);
        sp.squeeze(&mut mu);
    }
    verify_from_mu(pk, &mu, sig)
}

/// FIPS 204 Algorithm 3: ML-DSA.Verify (External Pure interface).
pub fn verify_pure(pk: &[u8; PK_BYTES], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let mut tr = [0u8; 64];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(pk);
        sp.finalize(0x1F);
        sp.squeeze(&mut tr);
    }
    let mut mu = [0u8; 64];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(&tr);
        sp.absorb_byte(0x00);
        sp.absorb_byte(ctx.len() as u8);
        sp.absorb(ctx);
        sp.absorb(msg);
        sp.finalize(0x1F);
        sp.squeeze(&mut mu);
    }
    verify_from_mu(pk, &mu, sig)
}

/// Fault-injection-hardened Pure Sign: signs AND verifies against `pk` before releasing `sig`.
/// If a transient hardware glitch corrupted signing, wipes `sig` and returns false.
pub fn sign_pure_verified(
    pk: &[u8; PK_BYTES],
    sk: &[u8; SK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
    sig: &mut [u8; SIG_BYTES],
) -> bool {
    if !sign_pure(sk, msg, ctx, rnd, sig) {
        ct_zeroize(sig);
        return false;
    }
    if !verify_pure(pk, msg, ctx, sig) {
        ct_zeroize(sig);
        return false;
    }
    true
}
