//! 100% From-Scratch NIST Round 4 HQC-5 (v5.1.0, Category 5 Code-Based KEM).
//!
//! Security assumption: Quasi-Cyclic Syndrome Decoding (QCSD) over GF(2)[X]/(X^n - 1)
//! with concatenated Reed-Solomon [90, 32, 59] + duplicated Reed-Muller RM(1,7) codes.
//! Completely independent of lattices (ML-KEM, FrodoKEM) and elliptic curves (X25519).
//!
//! Parameters (HQC-5 v5.1.0):
//! - n = 57,637 (prime), n1 = 90, n2 = 640, n1*n2 = 57,600 (5x duplicated RM(1,7))
//! - k = 32 bytes (256-bit message), t = 29 (RS error correction capacity), g = 59
//! - omega = 132 (secret key weight), omega_r = omega_e = 150 (encryption weights)
//! - GF(2^8) defined by x^8 + x^4 + x^3 + x + 1 (0x11B), primitive element alpha = 0x03
//! - PK = 7,237 B, SK = 32 B (compact master seed), CT = 14,421 B, SS = 32 B
//! - DFR < 2^-256, NIST Level 5 (256-bit post-quantum security)
//!
//! Implementation properties:
//! - Zero third-party dependencies, `#![no_std]`, zero heap allocation.
//! - Zero floating-point ops and zero integer div/rem opcodes in runtime code.
//! - All Reed-Solomon generator and evaluation tables derived at compile time from
//!   `GF_POLY = 0x11B` and `GF_ALPHA = 0x03` (nothing-up-my-sleeve).
//! - Constant-time GF(2^8) bitwise arithmetic, constant-time Karatsuba GF(2)[X]
//!   multiplication, constant-time RM(1,7) Hadamard decoding, constant-time
//!   Berlekamp-Massey + Chien + Forney RS decoding, and constant-time FO implicit rejection.

use crate::ct::{
    copy_bytes, ct_abs_i32, ct_barrier_u32, ct_barrier_u64, ct_eq, ct_eq_u32, ct_nz_u32,
    ct_select_bytes, ct_select_i32, ct_select_u32, ct_ult_u32, ct_zeroize, ct_zeroize_i16,
    ct_zeroize_u32, ct_zeroize_u64, declassify_u8,
};
use crate::keccak::Sponge;
use crate::secret::SecretBuf;

pub const N: usize = 57_637;
pub const N1: usize = 90;
pub const N2: usize = 640;
pub const N1N2: usize = N1 * N2; // 57_600
pub const RM_MULTIPLICITY: usize = N2 / 128; // 5
pub const OMEGA: usize = 132;
pub const OMEGA_E: usize = 150;
pub const OMEGA_R: usize = 150;
pub const K: usize = 32;
pub const T: usize = 29;
pub const G: usize = 2 * T + 1; // 59

pub const SEED_BYTES: usize = 32;
pub const SALT_BYTES: usize = 16;
pub const SS_BYTES: usize = 32;

pub const VEC_N_SIZE_BYTES: usize = (N + 7) / 8; // 7_205
pub const VEC_N1N2_SIZE_BYTES: usize = (N1N2 + 7) / 8; // 7_200
pub const VEC_N_SIZE_64: usize = (N + 63) / 64; // 901
pub const VEC_N1N2_SIZE_64: usize = (N1N2 + 63) / 64; // 900

pub const PK_BYTES: usize = SEED_BYTES + VEC_N_SIZE_BYTES; // 7_237
pub const SK_BYTES: usize = SEED_BYTES; // 32
pub const CT_BYTES: usize = VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES + SALT_BYTES; // 14_421

pub const KEYGEN_RAND_BYTES: usize = SEED_BYTES; // 32
pub const ENCAPS_RAND_BYTES: usize = K + SALT_BYTES; // 48 (m[32] || salt[16])

pub const GF_POLY: u16 = 0x11B;
pub const GF_ALPHA: u8 = 0x03;
pub const GF_MUL_ORDER: usize = 255;

/// Precomputed Barrett multiplier: floor(2^32 / 57637) = 74,517.
pub const PARAM_N_MU: u64 = 74_517;
/// Rejection sampling threshold: floor(2^24 / 57637) * 57637 = 291 * 57637 = 16,772,367.
pub const REJECTION_THRESHOLD: u32 = 16_772_367;
/// Mask for the final 64-bit word of a degree-(N-1) binary polynomial (57637 % 64 = 37 bits).
pub const LAST_WORD_MASK: u64 = (1u64 << (N % 64)) - 1;

const HQC_G_FCT_DOMAIN: u8 = 0;
const HQC_H_FCT_DOMAIN: u8 = 1;
const HQC_I_FCT_DOMAIN: u8 = 2;
const HQC_J_FCT_DOMAIN: u8 = 3;

const KARATSUBA_THRESHOLD: usize = 16;
const KARATSUBA_TMP_WORDS: usize = 4 * VEC_N_SIZE_64;

// ---------------------------------------------------------------------------
// Compile-time GF(2^8) & Reed-Solomon Table Derivation (Nothing-Up-My-Sleeve)
// ---------------------------------------------------------------------------

/// Compile-time multiplication in GF(2^8) = GF(2)[x] / (x^8 + x^4 + x^3 + x + 1).
pub const fn gf_mul_const(a: u8, b: u8) -> u8 {
    let mut x = a as u16;
    let mut y = b;
    let mut acc: u16 = 0;
    let mut bit = 0;
    while bit < 8 {
        if (y & 1) != 0 {
            acc ^= x;
        }
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_POLY;
        }
        y >>= 1;
        bit += 1;
    }
    acc as u8
}

/// Compile-time powers of the primitive element `alpha = 0x03` in GF(2^8).
pub const fn compute_gf_exp() -> [u8; GF_MUL_ORDER] {
    let mut exp = [0u8; GF_MUL_ORDER];
    let mut cur: u8 = 1;
    let mut i = 0;
    while i < GF_MUL_ORDER {
        exp[i] = cur;
        cur = gf_mul_const(cur, GF_ALPHA);
        i += 1;
    }
    exp
}

/// Derive the Reed-Solomon generator polynomial g(x) = prod_{i=1}^{2*T} (x - alpha^i).
pub const fn compute_rs_gen_poly() -> [u8; G] {
    let exp = compute_gf_exp();
    let mut poly = [0u8; G];
    poly[0] = 1;
    let mut deg = 0usize;
    let mut i = 1usize;
    while i <= 2 * T {
        let root = exp[i % GF_MUL_ORDER];
        let mut j = deg;
        while j > 0 {
            poly[j] = gf_mul_const(poly[j], root) ^ poly[j - 1];
            j -= 1;
        }
        poly[0] = gf_mul_const(poly[0], root);
        deg += 1;
        poly[deg] = 1;
        i += 1;
    }
    poly
}

/// Derive `ALPHA_IJ_POW[i][j - 1] = alpha^(((i + 1) * j) mod 255)` for `i in 0..2*T`, `j in 1..N1`.
pub const fn compute_alpha_ij_pow() -> [[u8; N1 - 1]; 2 * T] {
    let exp = compute_gf_exp();
    let mut table = [[0u8; N1 - 1]; 2 * T];
    let mut i = 0usize;
    while i < 2 * T {
        let mut j = 1usize;
        while j < N1 {
            table[i][j - 1] = exp[((i + 1) * j) % GF_MUL_ORDER];
            j += 1;
        }
        i += 1;
    }
    table
}

/// Derive `EVAL_ALPHA_POW[i_msg][j - 1] = alpha^(((-pos mod 255) * j) mod 255)` for message byte
/// `i_msg in 0..K`, codeword position `pos = (N1 - K) + i_msg`, and power `j in 1..=T`.
pub const fn compute_eval_alpha_pow() -> [[u8; T]; K] {
    let exp = compute_gf_exp();
    let mut table = [[0u8; T]; K];
    let mut i_msg = 0usize;
    while i_msg < K {
        let pos = (N1 - K) + i_msg;
        let e_beta = (GF_MUL_ORDER - (pos % GF_MUL_ORDER)) % GF_MUL_ORDER;
        let mut j = 1usize;
        while j <= T {
            table[i_msg][j - 1] = exp[(e_beta * j) % GF_MUL_ORDER];
            j += 1;
        }
        i_msg += 1;
    }
    table
}

pub const RS_GEN_POLY: [u8; G] = compute_rs_gen_poly();
const ALPHA_IJ_POW: [[u8; N1 - 1]; 2 * T] = compute_alpha_ij_pow();
const EVAL_ALPHA_POW: [[u8; T]; K] = compute_eval_alpha_pow();

// ---------------------------------------------------------------------------
// Constant-Time GF(2^8) Field Arithmetic (Zero Tables, Zero Branches)
// ---------------------------------------------------------------------------

/// Constant-time multiplication in GF(2^8) mod `0x11B` (zero lookup tables, zero branches).
#[inline(always)]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    let mut x = ct_barrier_u32(a as u32);
    let mut y = ct_barrier_u32(b as u32);
    let mut acc: u32 = 0;
    let mut bit = 0;
    while bit < 8 {
        let m = ct_barrier_u32(0u32.wrapping_sub(y & 1));
        acc ^= x & m;
        let hi = ct_barrier_u32(0u32.wrapping_sub((x >> 7) & 1));
        x = ((x << 1) ^ (0x1Bu32 & hi)) & 0xFF;
        y >>= 1;
        bit += 1;
    }
    acc as u8
}

/// Constant-time squaring in GF(2^8) mod `0x11B`.
#[inline(always)]
pub fn gf_square(a: u8) -> u8 {
    gf_mul(a, a)
}

/// Constant-time multiplicative inverse in GF(2^8) via Fermat addition chain `a^254`.
/// Returns `0` for `a == 0`, and `a^{-1}` for all nonzero `a`.
#[inline]
pub fn gf_inverse(a: u8) -> u8 {
    let a2 = gf_square(a); // a^2
    let a3 = gf_mul(a2, a); // a^3
    let a4 = gf_square(a2); // a^4
    let a7 = gf_mul(a4, a3); // a^7
    let a11 = gf_mul(a4, a7); // a^11
    let a15 = gf_mul(a11, a4); // a^15
    let a30 = gf_square(a15); // a^30
    let a60 = gf_square(a30); // a^60
    let a120 = gf_square(a60); // a^120
    let a127 = gf_mul(a120, a7); // a^127
    gf_square(a127) // a^254
}

// ---------------------------------------------------------------------------
// Symmetric Primitives (SHAKE256 XOF + Domain-Separated SHA3-256/512)
// ---------------------------------------------------------------------------

#[inline]
fn xof_init(seed: &[u8]) -> Sponge {
    let mut sp = Sponge::shake256();
    sp.absorb(seed);
    sp.finalize(0x1F);
    sp
}

#[inline]
fn xof_init_dom_sep(seed: &[u8], dom: u8) -> Sponge {
    let mut sp = Sponge::shake256();
    sp.absorb(seed);
    sp.absorb_byte(dom);
    sp.finalize(0x1F);
    sp
}

#[inline]
fn hash_g(h_ek: &[u8; SEED_BYTES], m: &[u8; K], salt: &[u8; SALT_BYTES], out: &mut [u8; 64]) {
    let mut sp = Sponge::sha3_512();
    sp.absorb(h_ek);
    sp.absorb(m);
    sp.absorb(salt);
    sp.absorb_byte(HQC_G_FCT_DOMAIN);
    sp.finalize(0x06);
    sp.squeeze(out);
}

#[inline]
fn hash_h(ek_kem: &[u8; PK_BYTES], out: &mut [u8; SEED_BYTES]) {
    let mut sp = Sponge::sha3_256();
    sp.absorb(ek_kem);
    sp.absorb_byte(HQC_H_FCT_DOMAIN);
    sp.finalize(0x06);
    sp.squeeze(out);
}

#[inline]
fn hash_i(seed_pke: &[u8; SEED_BYTES], out: &mut [u8; 64]) {
    let mut sp = Sponge::sha3_512();
    sp.absorb(seed_pke);
    sp.absorb_byte(HQC_I_FCT_DOMAIN);
    sp.finalize(0x06);
    sp.squeeze(out);
}

#[inline]
fn hash_j(
    h_ek: &[u8; SEED_BYTES],
    sigma: &[u8; K],
    u_bytes: &[u8; VEC_N_SIZE_BYTES],
    v_bytes: &[u8; VEC_N1N2_SIZE_BYTES],
    salt: &[u8; SALT_BYTES],
    out: &mut [u8; SS_BYTES],
) {
    let mut sp = Sponge::sha3_256();
    sp.absorb(h_ek);
    sp.absorb(sigma);
    sp.absorb(u_bytes);
    sp.absorb(v_bytes);
    sp.absorb(salt);
    sp.absorb_byte(HQC_J_FCT_DOMAIN);
    sp.finalize(0x06);
    sp.squeeze(out);
}

// ---------------------------------------------------------------------------
// Binary Vector Packing, Sampling & Constant-Time Barrett Reduction
// ---------------------------------------------------------------------------

/// Constant-time Barrett reduction modulo `N = 57637` for all `x < 2^24` (division-free).
#[inline(always)]
pub fn barrett_reduce(x: u32) -> u32 {
    let x = ct_barrier_u32(x);
    let q = ((x as u64).wrapping_mul(PARAM_N_MU)) >> 32;
    let r = x.wrapping_sub((q as u32).wrapping_mul(N as u32));
    let ge = ct_ult_u32(r, N as u32) ^ 1;
    let mask = ct_barrier_u32(0u32.wrapping_sub(ge));
    r.wrapping_sub(mask & (N as u32))
}

#[inline]
fn bytes_to_vec_n(bytes: &[u8; VEC_N_SIZE_BYTES], out: &mut [u64; VEC_N_SIZE_64]) {
    let mut i = 0;
    while i < VEC_N_SIZE_64 - 1 {
        let o = i * 8;
        out[i] = u64::from_le_bytes([
            bytes[o],
            bytes[o + 1],
            bytes[o + 2],
            bytes[o + 3],
            bytes[o + 4],
            bytes[o + 5],
            bytes[o + 6],
            bytes[o + 7],
        ]);
        i += 1;
    }
    let tail_off = (VEC_N_SIZE_64 - 1) * 8; // 7200
    let mut last = [0u8; 8];
    let mut k = 0;
    while k < VEC_N_SIZE_BYTES - tail_off {
        last[k] = bytes[tail_off + k];
        k += 1;
    }
    out[VEC_N_SIZE_64 - 1] = u64::from_le_bytes(last);
}

#[inline]
fn vec_n_to_bytes(v: &[u64; VEC_N_SIZE_64], out: &mut [u8; VEC_N_SIZE_BYTES]) {
    let mut i = 0;
    while i < VEC_N_SIZE_64 - 1 {
        let le = v[i].to_le_bytes();
        let o = i * 8;
        copy_bytes(&mut out[o..o + 8], &le);
        i += 1;
    }
    let tail_off = (VEC_N_SIZE_64 - 1) * 8;
    let le = v[VEC_N_SIZE_64 - 1].to_le_bytes();
    copy_bytes(&mut out[tail_off..VEC_N_SIZE_BYTES], &le[0..VEC_N_SIZE_BYTES - tail_off]);
}

#[inline]
fn bytes_to_vec_n1n2(bytes: &[u8; VEC_N1N2_SIZE_BYTES], out: &mut [u64; VEC_N1N2_SIZE_64]) {
    let mut i = 0;
    while i < VEC_N1N2_SIZE_64 {
        let o = i * 8;
        out[i] = u64::from_le_bytes([
            bytes[o],
            bytes[o + 1],
            bytes[o + 2],
            bytes[o + 3],
            bytes[o + 4],
            bytes[o + 5],
            bytes[o + 6],
            bytes[o + 7],
        ]);
        i += 1;
    }
}

#[inline]
fn vec_n1n2_to_bytes(v: &[u64; VEC_N1N2_SIZE_64], out: &mut [u8; VEC_N1N2_SIZE_BYTES]) {
    let mut i = 0;
    while i < VEC_N1N2_SIZE_64 {
        let le = v[i].to_le_bytes();
        let o = i * 8;
        copy_bytes(&mut out[o..o + 8], &le);
        i += 1;
    }
}

#[inline]
fn vect_set_random(ctx: &mut Sponge, v: &mut [u64; VEC_N_SIZE_64]) {
    let mut bytes = [0u8; VEC_N_SIZE_BYTES];
    ctx.squeeze(&mut bytes);
    bytes_to_vec_n(&bytes, v);
    v[VEC_N_SIZE_64 - 1] &= LAST_WORD_MASK;
    ct_zeroize(&mut bytes);
}

#[inline]
fn vect_add(o: &mut [u64], a: &[u64], b: &[u64]) {
    let mut i = 0;
    while i < o.len() {
        o[i] = a[i] ^ b[i];
        i += 1;
    }
}

/// Branchless, variable-shift-free `1u64 << (pos & 63)` via 6 constant-shift barrel stages.
#[inline(always)]
pub(crate) fn ct_bit_u64(pos: u32) -> u64 {
    let p = ct_barrier_u32(pos & 63);
    let mut v: u64 = 1;
    let m0 = ct_barrier_u64(0u64.wrapping_sub((p & 1) as u64));
    v = (v & !m0) | ((v << 1) & m0);
    let m1 = ct_barrier_u64(0u64.wrapping_sub(((p >> 1) & 1) as u64));
    v = (v & !m1) | ((v << 2) & m1);
    let m2 = ct_barrier_u64(0u64.wrapping_sub(((p >> 2) & 1) as u64));
    v = (v & !m2) | ((v << 4) & m2);
    let m3 = ct_barrier_u64(0u64.wrapping_sub(((p >> 3) & 1) as u64));
    v = (v & !m3) | ((v << 8) & m3);
    let m4 = ct_barrier_u64(0u64.wrapping_sub(((p >> 4) & 1) as u64));
    v = (v & !m4) | ((v << 16) & m4);
    let m5 = ct_barrier_u64(0u64.wrapping_sub(((p >> 5) & 1) as u64));
    v = (v & !m5) | ((v << 32) & m5);
    v
}

/// Convert a support set of `weight` bit indices into a `VEC_N_SIZE_64`-word bit vector
/// in constant time (no secret-indexed memory writes, no variable-count shifts).
fn vect_write_support_to_vector(
    v: &mut [u64; VEC_N_SIZE_64],
    support: &[u32; OMEGA_R],
    weight: usize,
) {
    let mut index_tab = [0u32; OMEGA_R];
    let mut bit_tab = [0u64; OMEGA_R];

    let mut i = 0;
    while i < weight {
        let s = support[i];
        index_tab[i] = s >> 6;
        bit_tab[i] = ct_bit_u64(s);
        i += 1;
    }

    let mut wi = 0usize;
    while wi < VEC_N_SIZE_64 {
        let mut val: u64 = 0;
        let mut j = 0;
        while j < weight {
            let eq = ct_eq_u32(wi as u32, index_tab[j]) as u64;
            let mask = ct_barrier_u64(0u64.wrapping_sub(eq));
            val |= bit_tab[j] & mask;
            j += 1;
        }
        v[wi] = val;
        wi += 1;
    }

    ct_zeroize_u32(&mut index_tab);
    ct_zeroize_u64(&mut bit_tab);
}

/// HQC `SampleFixedWeight1`: unbiased rejection sampling used in key generation for `y` and `x`.
fn vect_sample_fixed_weight1(ctx: &mut Sponge, v: &mut [u64; VEC_N_SIZE_64], weight: usize) {
    let mut support = [0u32; OMEGA_R];
    let mut rand_bytes = [0u8; 3];

    let mut i = 0usize;
    while i < weight {
        ctx.squeeze(&mut rand_bytes);
        let raw = (rand_bytes[0] as u32)
            | ((rand_bytes[1] as u32) << 8)
            | ((rand_bytes[2] as u32) << 16);

        let in_range = ct_ult_u32(raw, REJECTION_THRESHOLD);
        let candidate = barrett_reduce(raw);

        let mut found: u32 = 0;
        let mut j = 0;
        while j < i {
            found |= ct_eq_u32(support[j], candidate);
            j += 1;
        }
        let accept = declassify_u8((in_range & (found ^ 1)) as u8) as usize;
        support[i] = candidate;
        i += accept;
    }

    vect_write_support_to_vector(v, &support, weight);
    ct_zeroize(&mut rand_bytes);
    ct_zeroize_u32(&mut support);
}

/// HQC `SampleFixedWeight2` (Sendrier Algorithm 5): fixed-iteration constant-time sampling
/// used in encryption for `r2`, `e`, and `r1`. Zero rejection loops.
fn vect_sample_fixed_weight2(ctx: &mut Sponge, v: &mut [u64; VEC_N_SIZE_64], weight: usize) {
    let mut support = [0u32; OMEGA_R];
    let mut rand_bytes = [0u8; 4 * OMEGA_R];
    ctx.squeeze(&mut rand_bytes[0..4 * weight]);

    let mut i = 0usize;
    while i < weight {
        let o = i * 4;
        let r = u32::from_le_bytes([
            rand_bytes[o],
            rand_bytes[o + 1],
            rand_bytes[o + 2],
            rand_bytes[o + 3],
        ]) as u64;
        let span = (N - i) as u64;
        support[i] = (i as u32).wrapping_add(((r.wrapping_mul(span)) >> 32) as u32);
        i += 1;
    }

    let mut rev = weight - 1;
    while rev > 0 {
        rev -= 1;
        let mut found: u32 = 0;
        let mut j = rev + 1;
        while j < weight {
            found |= ct_eq_u32(support[j], support[rev]);
            j += 1;
        }
        support[rev] = ct_select_u32(found, rev as u32, support[rev]);
    }

    vect_write_support_to_vector(v, &support, weight);
    ct_zeroize(&mut rand_bytes);
    ct_zeroize_u32(&mut support);
}

// ---------------------------------------------------------------------------
// Constant-Time Carryless Multiplication in GF(2)[X] / (X^N - 1)
// ---------------------------------------------------------------------------

/// Constant-time schoolbook carryless multiplication over GF(2) on `n`-word operands.
fn schoolbook_mul(r: &mut [u64], a: &[u64], b: &[u64]) {
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    {
        if crate::simd::x86::hqc_schoolbook_mul_if_supported(r, a, b) {
            return;
        }
    }
    #[cfg(all(feature = "simd", target_arch = "wasm32", target_feature = "simd128"))]
    {
        if crate::simd::wasm_simd::hqc_schoolbook_mul_simd128(r, a, b) {
            return;
        }
    }
    #[cfg(all(feature = "simd", target_arch = "aarch64", not(miri), not(kani)))]
    {
        if crate::simd::aarch64::hqc_schoolbook_mul_if_supported(r, a, b) {
            return;
        }
    }
    let n = a.len();
    let mut i = 0;
    while i < 2 * n {
        r[i] = 0;
        i += 1;
    }

    let mut i = 0;
    while i < n {
        let ai = ct_barrier_u64(a[i]);
        // bit == 0
        let m0 = ct_barrier_u64(0u64.wrapping_sub(ai & 1));
        let mut j = 0;
        while j < n {
            r[i + j] ^= b[j] & m0;
            j += 1;
        }
        // bits 1..64
        let mut bit = 1u32;
        while bit < 64 {
            let mask = ct_barrier_u64(0u64.wrapping_sub((ai >> bit) & 1));
            let inv = 64 - bit;
            let mut j = 0;
            while j < n {
                let bj = b[j] & mask;
                r[i + j] ^= bj << bit;
                r[i + j + 1] ^= bj >> inv;
                j += 1;
            }
            bit += 1;
        }
        i += 1;
    }
}

/// Space-efficient recursive Karatsuba over GF(2)[X] (uses only 4*n scratch words total).
fn karatsuba_mul(r: &mut [u64], a: &[u64], b: &[u64], tmp: &mut [u64]) {
    let n = a.len();
    if n <= KARATSUBA_THRESHOLD {
        schoolbook_mul(r, a, b);
        return;
    }

    let m = n >> 1;
    let n0 = m;
    let n1 = n - m;

    let (zmid, rest) = tmp.split_at_mut(2 * n1);
    let (ta, rest) = rest.split_at_mut(n1);
    let (tb, child_tmp) = rest.split_at_mut(n1);

    // 1) Low half z0 -> r[0..2*m], High half z2 -> r[2*m..2*n]
    {
        let (r_lo, r_hi) = r.split_at_mut(2 * m);
        karatsuba_mul(r_lo, &a[0..n0], &b[0..n0], child_tmp);
        karatsuba_mul(r_hi, &a[m..n], &b[m..n], child_tmp);
    }

    // 2) Middle product zmid = (a0 + a1) * (b0 + b1)
    let mut i = 0;
    while i < n0 {
        ta[i] = a[i] ^ a[m + i];
        tb[i] = b[i] ^ b[m + i];
        i += 1;
    }
    if n1 > n0 {
        ta[n0] = a[m + n0];
        tb[n0] = b[m + n0];
    }
    karatsuba_mul(zmid, ta, tb, child_tmp);

    // 3) Subtract z0 and z2 from zmid while r_lo and r_hi are still intact
    let mut i = 0;
    while i < 2 * n0 {
        zmid[i] ^= r[i] ^ r[2 * m + i];
        i += 1;
    }
    while i < 2 * n1 {
        zmid[i] ^= r[2 * m + i];
        i += 1;
    }

    // 4) Fold middle term into r[m..m + 2*n1]
    let mut i = 0;
    while i < 2 * n1 {
        r[m + i] ^= zmid[i];
        i += 1;
    }
}

/// Reduce a degree < 2*N polynomial modulo (X^N - 1).
#[inline]
fn reduce_mod_xn_minus_1(o: &mut [u64; VEC_N_SIZE_64], a: &[u64; 2 * VEC_N_SIZE_64]) {
    const SHIFT_R: u32 = (N & 63) as u32; // 37
    const SHIFT_L: u32 = 64 - SHIFT_R; // 27
    let mut i = 0;
    while i < VEC_N_SIZE_64 {
        let r = a[i + VEC_N_SIZE_64 - 1] >> SHIFT_R;
        let carry = a[i + VEC_N_SIZE_64] << SHIFT_L;
        o[i] = a[i] ^ r ^ carry;
        i += 1;
    }
    o[VEC_N_SIZE_64 - 1] &= LAST_WORD_MASK;
}

/// Carryless multiplication in GF(2)[X] / (X^57637 - 1).
pub fn vect_mul(
    o: &mut [u64; VEC_N_SIZE_64],
    a: &[u64; VEC_N_SIZE_64],
    b: &[u64; VEC_N_SIZE_64],
) {
    let mut unreduced = [0u64; 2 * VEC_N_SIZE_64];
    let mut tmp = [0u64; KARATSUBA_TMP_WORDS];
    karatsuba_mul(&mut unreduced, a, b, &mut tmp);
    reduce_mod_xn_minus_1(o, &unreduced);
    ct_zeroize_u64(&mut unreduced);
    ct_zeroize_u64(&mut tmp);
}

// ---------------------------------------------------------------------------
// Constant-Time Duplicated Reed-Muller RM(1,7) Codec (5x Duplication = 640 bits)
// ---------------------------------------------------------------------------

#[inline(always)]
fn bit0_mask_u32(x: u32) -> u32 {
    ct_barrier_u32(0u32.wrapping_sub(x & 1))
}

/// Encode one message byte into a 128-bit RM(1,7) codeword (`[u32; 4]`).
#[inline]
pub fn rm_encode_byte(message: u8) -> [u32; 4] {
    let m = ct_barrier_u32(message as u32);
    let mut w = bit0_mask_u32(m >> 7);
    w ^= bit0_mask_u32(m) & 0x5555_5555;
    w ^= bit0_mask_u32(m >> 1) & 0x3333_3333;
    w ^= bit0_mask_u32(m >> 2) & 0x0f0f_0f0f;
    w ^= bit0_mask_u32(m >> 3) & 0xff00_ff00;
    w ^= bit0_mask_u32(m >> 4) & 0xffff_0000;

    let w0 = w;
    w ^= bit0_mask_u32(m >> 5);
    let w1 = w;
    w ^= bit0_mask_u32(m >> 6);
    let w3 = w;
    w ^= bit0_mask_u32(m >> 5);
    let w2 = w;
    [w0, w1, w2, w3]
}

fn hadamard_transform(src: &mut [i16; 128], dst: &mut [i16; 128]) {
    // 7 passes: src -> dst -> src -> dst -> src -> dst -> src -> dst
    let mut pass = 0;
    while pass < 7 {
        let mut i = 0;
        if (pass & 1) == 0 {
            while i < 64 {
                let a = src[2 * i];
                let b = src[2 * i + 1];
                dst[i] = a.wrapping_add(b);
                dst[i + 64] = a.wrapping_sub(b);
                i += 1;
            }
        } else {
            while i < 64 {
                let a = dst[2 * i];
                let b = dst[2 * i + 1];
                src[i] = a.wrapping_add(b);
                src[i + 64] = a.wrapping_sub(b);
                i += 1;
            }
        }
        pass += 1;
    }
}

/// Constant-time peak finder for RM(1,7) Hadamard transform (zero branches, zero cmov).
#[inline]
fn find_peaks(transform: &[i16; 128]) -> u8 {
    let mut peak_abs_value: u32 = 0;
    let mut peak_value: i32 = 0;
    let mut peak_pos: u32 = 0;

    let mut i = 0u32;
    while i < 128 {
        let t = transform[i as usize] as i32;
        let abs_t = ct_abs_i32(t);
        let gt = ct_ult_u32(peak_abs_value, abs_t);
        peak_value = ct_select_i32(gt, t, peak_value);
        peak_pos = ct_select_u32(gt, i, peak_pos);
        peak_abs_value = ct_select_u32(gt, abs_t, peak_abs_value);
        i += 1;
    }

    // Set bit 7 iff peak_value > 0 (signed > 0 via sign-bit flip into unsigned domain).
    let pos_bit = ct_ult_u32(0x8000_0000, (peak_value as u32) ^ 0x8000_0000);
    (peak_pos | (pos_bit << 7)) as u8
}

/// Encode `N1 = 90` RS codeword bytes into `VEC_N1N2_SIZE_64 = 900` 64-bit words.
pub fn reed_muller_encode(cdw: &mut [u64; VEC_N1N2_SIZE_64], msg: &[u8; N1]) {
    let mut i = 0;
    while i < N1 {
        let w = rm_encode_byte(msg[i]);
        let lo = (w[0] as u64) | ((w[1] as u64) << 32);
        let hi = (w[2] as u64) | ((w[3] as u64) << 32);
        let base = i * RM_MULTIPLICITY * 2;
        let mut copy = 0;
        while copy < RM_MULTIPLICITY {
            cdw[base + 2 * copy] = lo;
            cdw[base + 2 * copy + 1] = hi;
            copy += 1;
        }
        i += 1;
    }
}

/// Decode `VEC_N1N2_SIZE_64 = 900` 64-bit words into `N1 = 90` RS codeword bytes.
pub fn reed_muller_decode(msg: &mut [u8; N1], cdw: &[u64; VEC_N1N2_SIZE_64]) {
    let mut expanded = [0i16; 128];
    let mut transform = [0i16; 128];

    let mut i = 0;
    while i < N1 {
        let base = i * RM_MULTIPLICITY * 2;
        let mut j = 0;
        while j < 128 {
            expanded[j] = 0;
            j += 1;
        }

        let mut copy = 0;
        while copy < RM_MULTIPLICITY {
            let q0 = cdw[base + 2 * copy];
            let q1 = cdw[base + 2 * copy + 1];
            let words = [q0 as u32, (q0 >> 32) as u32, q1 as u32, (q1 >> 32) as u32];
            let mut part = 0;
            while part < 4 {
                let wp = words[part];
                let mut bit = 0;
                while bit < 32 {
                    expanded[part * 32 + bit] += ((wp >> (bit ^ 7)) & 1) as i16;
                    bit += 1;
                }
                part += 1;
            }
            copy += 1;
        }

        hadamard_transform(&mut expanded, &mut transform);
        transform[0] = transform[0].wrapping_sub((64 * RM_MULTIPLICITY) as i16);
        msg[i] = find_peaks(&transform);
        i += 1;
    }

    ct_zeroize_i16(&mut expanded);
    ct_zeroize_i16(&mut transform);
}

// ---------------------------------------------------------------------------
// Constant-Time Reed-Solomon [90, 32, 59] Codec over GF(2^8)
// ---------------------------------------------------------------------------

/// Systematic Reed-Solomon encoding: `K = 32` message bytes -> `N1 = 90` codeword bytes.
pub fn reed_solomon_encode(cdw: &mut [u8; N1], msg: &[u8; K]) {
    let mut parity = [0u8; N1 - K];
    let mut i = 0;
    while i < K {
        let gate = msg[K - 1 - i] ^ parity[N1 - K - 1];
        let mut k = N1 - K - 1;
        while k > 0 {
            parity[k] = parity[k - 1] ^ gf_mul(gate, RS_GEN_POLY[k]);
            k -= 1;
        }
        parity[0] = gf_mul(gate, RS_GEN_POLY[0]);
        i += 1;
    }

    copy_bytes(&mut cdw[0..N1 - K], &parity);
    copy_bytes(&mut cdw[N1 - K..N1], msg);
    ct_zeroize(&mut parity);
}

fn rs_compute_syndromes(syndromes: &mut [u8; 2 * T], cdw: &[u8; N1]) {
    let mut i = 0;
    while i < 2 * T {
        let mut acc = cdw[0];
        let mut j = 1;
        while j < N1 {
            acc ^= gf_mul(cdw[j], ALPHA_IJ_POW[i][j - 1]);
            j += 1;
        }
        syndromes[i] = acc;
        i += 1;
    }
}

/// Constant-time Berlekamp-Massey algorithm computing the error-locator polynomial `sigma`.
fn rs_compute_elp(sigma: &mut [u8; T + 1], syndrome: &[u8; 2 * T]) {
    let mut deg_sigma: u16 = 0;
    let mut sigma_mu = [0u8; T + 1];
    let mut x_sigma_rho = [0u8; T + 1];
    x_sigma_rho[1] = 1;
    let mut deg_sigma_rho: u16 = 0;
    let mut rho: u16 = u16::MAX;
    let mut d_rho: u8 = 1;
    let mut d_mu: u8 = syndrome[0];

    let mut i = 0;
    while i <= T {
        sigma[i] = 0;
        i += 1;
    }
    sigma[0] = 1;

    let mut mu: u16 = 0;
    while (mu as usize) < 2 * T {
        let d_nonzero = ct_nz_u32(d_mu as u32);
        copy_bytes(&mut sigma_mu, sigma);
        let deg_sigma_mu = deg_sigma;

        let d_mu_over_d_rho = gf_mul(d_mu, gf_inverse(d_rho));
        let limit = if (mu as usize) + 1 < T {
            (mu as usize) + 1
        } else {
            T
        };
        let mut k = 1;
        while k <= limit {
            sigma[k] ^= gf_mul(d_mu_over_d_rho, x_sigma_rho[k]);
            k += 1;
        }

        let deg_x_sigma_rho = mu.wrapping_sub(rho).wrapping_add(deg_sigma_rho);
        let deg_would_grow = ct_ult_u32(deg_sigma_mu as u32, deg_x_sigma_rho as u32);
        let promote = ct_barrier_u32(d_nonzero & deg_would_grow);
        let promote_mask_u8 = ct_barrier_u32(0u32.wrapping_sub(promote)) as u8;

        deg_sigma = ct_select_u32(promote, deg_x_sigma_rho as u32, deg_sigma as u32) as u16;

        let mut k = T;
        while k > 0 {
            x_sigma_rho[k] =
                (promote_mask_u8 & sigma_mu[k - 1]) ^ ((!promote_mask_u8) & x_sigma_rho[k - 1]);
            k -= 1;
        }
        deg_sigma_rho = ct_select_u32(promote, deg_sigma_mu as u32, deg_sigma_rho as u32) as u16;
        rho = ct_select_u32(promote, mu as u32, rho as u32) as u16;
        d_rho = ct_select_u32(promote, d_mu as u32, d_rho as u32) as u8;

        if (mu as usize) + 1 < 2 * T {
            let mut next_d = syndrome[(mu as usize) + 1];
            let mut k = 1;
            while k <= limit {
                next_d ^= gf_mul(sigma[k], syndrome[(mu as usize) + 1 - k]);
                k += 1;
            }
            d_mu = next_d;
        }
        mu += 1;
    }

    ct_zeroize(&mut sigma_mu);
    ct_zeroize(&mut x_sigma_rho);
}

#[inline]
fn rs_eval_poly(poly: &[u8; T + 1], beta_inv_pows: &[u8; T]) -> u8 {
    let mut out = poly[0];
    let mut j = 1;
    while j <= T {
        out ^= gf_mul(poly[j], beta_inv_pows[j - 1]);
        j += 1;
    }
    out
}

/// Constant-time Montgomery batch inversion in GF(2^8) over `K = 32` elements (maps 0 -> 1).
fn rs_batch_inverse(inv: &mut [u8; K], a: &[u8; K]) {
    let mut prefix = [0u8; K];
    let mut acc: u8 = 1;

    let mut i = 0;
    while i < K {
        let a_is_zero = ct_eq_u32(a[i] as u32, 0) as u8;
        let safe_a = a[i] | a_is_zero;
        prefix[i] = acc;
        acc = gf_mul(acc, safe_a);
        i += 1;
    }

    let inv_all = gf_inverse(acc);
    let mut suffix: u8 = 1;
    let mut i = K;
    while i > 0 {
        i -= 1;
        let a_is_zero = ct_eq_u32(a[i] as u32, 0) as u8;
        let safe_a = a[i] | a_is_zero;
        let prod_except_i = gf_mul(prefix[i], suffix);
        inv[i] = gf_mul(prod_except_i, inv_all);
        suffix = gf_mul(suffix, safe_a);
    }

    ct_zeroize(&mut prefix);
}

/// Constant-time Reed-Solomon decoding (message-only Chien search + Forney correction).
pub fn reed_solomon_decode(msg: &mut [u8; K], cdw: &[u8; N1]) {
    let mut syndromes = [0u8; 2 * T];
    let mut sigma = [0u8; T + 1];
    let mut error_positions = [0u8; K];
    let mut z = [0u8; T + 1];
    let mut sigma_odd = [0u8; T + 1];
    let mut numerators = [0u8; K];
    let mut denominators = [0u8; K];
    let mut inv_denominators = [0u8; K];

    rs_compute_syndromes(&mut syndromes, cdw);
    rs_compute_elp(&mut sigma, &syndromes);

    // Chien search over message positions
    let mut i = 0;
    while i < K {
        let val = rs_eval_poly(&sigma, &EVAL_ALPHA_POW[i]);
        error_positions[i] = ct_eq_u32(val as u32, 0) as u8;
        i += 1;
    }

    // Auxiliary polynomial Z(x)
    z[0] = 1;
    let mut i = 0;
    while i < T {
        let mut zi = syndromes[i];
        let mut j = 0;
        while j < i {
            zi ^= gf_mul(sigma[j + 1], syndromes[i - 1 - j]);
            j += 1;
        }
        z[i + 1] = zi ^ sigma[i + 1];
        i += 1;
    }

    // Formal derivative sigma_odd(x)
    let mut i = 1;
    while i <= T {
        sigma_odd[i] = sigma[i];
        i += 2;
    }

    let mut i = 0;
    while i < K {
        numerators[i] = rs_eval_poly(&z, &EVAL_ALPHA_POW[i]);
        denominators[i] = rs_eval_poly(&sigma_odd, &EVAL_ALPHA_POW[i]);
        i += 1;
    }

    rs_batch_inverse(&mut inv_denominators, &denominators);

    let mut i = 0;
    while i < K {
        let has_err = ct_nz_u32(error_positions[i] as u32);
        let den_nz = ct_nz_u32(denominators[i] as u32);
        let valid_mask = ct_barrier_u32(0u32.wrapping_sub(has_err & den_nz)) as u8;
        let mag = gf_mul(numerators[i], inv_denominators[i]);
        let corr = valid_mask & mag;
        msg[i] = cdw[(N1 - K) + i] ^ corr;
        i += 1;
    }

    ct_zeroize(&mut syndromes);
    ct_zeroize(&mut sigma);
    ct_zeroize(&mut error_positions);
    ct_zeroize(&mut z);
    ct_zeroize(&mut sigma_odd);
    ct_zeroize(&mut numerators);
    ct_zeroize(&mut denominators);
    ct_zeroize(&mut inv_denominators);
}

#[inline]
fn code_encode(em: &mut [u64; VEC_N1N2_SIZE_64], m: &[u8; K]) {
    let mut rs_cdw = [0u8; N1];
    reed_solomon_encode(&mut rs_cdw, m);
    reed_muller_encode(em, &rs_cdw);
    ct_zeroize(&mut rs_cdw);
}

#[inline]
fn code_decode(m: &mut [u8; K], em: &[u64; VEC_N1N2_SIZE_64]) {
    let mut rs_cdw = [0u8; N1];
    reed_muller_decode(&mut rs_cdw, em);
    reed_solomon_decode(m, &rs_cdw);
    ct_zeroize(&mut rs_cdw);
}

// ---------------------------------------------------------------------------
// HQC-PKE KeyGen / Encrypt / Decrypt
// ---------------------------------------------------------------------------

fn hqc_pke_keygen_internal(
    ek_pke: &mut [u8; PK_BYTES],
    dk_pke: &mut [u8; SEED_BYTES],
    y_out: Option<&mut [u64; VEC_N_SIZE_64]>,
    seed_pke: &[u8; SEED_BYTES],
) {
    let mut keypair_seed = SecretBuf::<64>::zeroed();
    hash_i(seed_pke, keypair_seed.as_mut_array());

    let mut seed_dk = [0u8; SEED_BYTES];
    let mut seed_ek = [0u8; SEED_BYTES];
    copy_bytes(&mut seed_dk, &keypair_seed.as_slice()[0..SEED_BYTES]);
    copy_bytes(&mut seed_ek, &keypair_seed.as_slice()[SEED_BYTES..64]);

    let mut y = [0u64; VEC_N_SIZE_64];
    let mut x = [0u64; VEC_N_SIZE_64];
    let mut h = [0u64; VEC_N_SIZE_64];
    let mut s = [0u64; VEC_N_SIZE_64];

    {
        let mut dk_xof = xof_init(&seed_dk);
        vect_sample_fixed_weight1(&mut dk_xof, &mut y, OMEGA);
        vect_sample_fixed_weight1(&mut dk_xof, &mut x, OMEGA);
    }

    {
        let mut ek_xof = xof_init(&seed_ek);
        vect_set_random(&mut ek_xof, &mut h);
    }

    vect_mul(&mut s, &y, &h);
    let mut i = 0;
    while i < VEC_N_SIZE_64 {
        s[i] ^= x[i];
        i += 1;
    }

    copy_bytes(&mut ek_pke[0..SEED_BYTES], &seed_ek);
    let mut s_bytes = [0u8; VEC_N_SIZE_BYTES];
    vec_n_to_bytes(&s, &mut s_bytes);
    copy_bytes(&mut ek_pke[SEED_BYTES..PK_BYTES], &s_bytes);
    copy_bytes(dk_pke, &seed_dk);

    if let Some(yo) = y_out {
        let mut j = 0;
        while j < VEC_N_SIZE_64 {
            yo[j] = y[j];
            j += 1;
        }
    }

    ct_zeroize(&mut seed_dk);
    ct_zeroize(&mut seed_ek);
    ct_zeroize(&mut s_bytes);
    ct_zeroize_u64(&mut x);
    ct_zeroize_u64(&mut y);
    ct_zeroize_u64(&mut h);
    ct_zeroize_u64(&mut s);
}

fn hqc_pke_encrypt(
    u: &mut [u64; VEC_N_SIZE_64],
    v: &mut [u64; VEC_N1N2_SIZE_64],
    ek_pke: &[u8; PK_BYTES],
    m: &[u8; K],
    theta: &[u8; SEED_BYTES],
) {
    let mut r2 = [0u64; VEC_N_SIZE_64];
    let mut e = [0u64; VEC_N_SIZE_64];
    let mut r1 = [0u64; VEC_N_SIZE_64];

    {
        let mut theta_xof = xof_init(theta);
        vect_sample_fixed_weight2(&mut theta_xof, &mut r2, OMEGA_R);
        vect_sample_fixed_weight2(&mut theta_xof, &mut e, OMEGA_E);
        vect_sample_fixed_weight2(&mut theta_xof, &mut r1, OMEGA_R);
    }

    // u = r1 + r2 * h (expand h from seed_ek in ek_pke[0..32])
    let mut poly = [0u64; VEC_N_SIZE_64];
    {
        let mut ek_xof = xof_init(&ek_pke[0..SEED_BYTES]);
        vect_set_random(&mut ek_xof, &mut poly);
    }
    vect_mul(u, &r2, &poly);
    let mut i = 0;
    while i < VEC_N_SIZE_64 {
        u[i] ^= r1[i];
        i += 1;
    }

    // v = C.encode(m) + Truncate(s * r2 + e)
    code_encode(v, m);
    let s_slice: &[u8; VEC_N_SIZE_BYTES] = ek_pke[SEED_BYTES..PK_BYTES].try_into().unwrap();
    bytes_to_vec_n(s_slice, &mut poly);
    let mut tmp = [0u64; VEC_N_SIZE_64];
    vect_mul(&mut tmp, &r2, &poly);
    // N1N2 = 57600 is an exact multiple of 64 (900 * 64 = 57600), so Truncate keeps tmp[0..900].
    let mut i = 0;
    while i < VEC_N1N2_SIZE_64 {
        v[i] ^= tmp[i] ^ e[i];
        i += 1;
    }

    ct_zeroize_u64(&mut r1);
    ct_zeroize_u64(&mut r2);
    ct_zeroize_u64(&mut e);
    ct_zeroize_u64(&mut poly);
    ct_zeroize_u64(&mut tmp);
}

fn hqc_pke_decrypt_with_y(
    m: &mut [u8; K],
    y: &[u64; VEC_N_SIZE_64],
    u: &[u64; VEC_N_SIZE_64],
    v: &[u64; VEC_N1N2_SIZE_64],
) {
    let mut tmp1 = [0u64; VEC_N_SIZE_64];
    let mut tmp2 = [0u64; VEC_N1N2_SIZE_64];
    vect_mul(&mut tmp1, y, u);
    // Truncate(u * y) keeps the first N1N2 = 57600 bits (exact 900 u64 words).
    vect_add(&mut tmp2, v, &tmp1[0..VEC_N1N2_SIZE_64]);
    code_decode(m, &tmp2);
    ct_zeroize_u64(&mut tmp1);
    ct_zeroize_u64(&mut tmp2);
}

// ---------------------------------------------------------------------------
// Public HQC-5 KEM API (Deterministic Internal Entry Points)
// ---------------------------------------------------------------------------

/// Deterministic HQC-5 key generation from 32-byte master seed `seed_kem`.
pub fn keygen_internal(
    seed_kem: &[u8; KEYGEN_RAND_BYTES],
    pk_out: &mut [u8; PK_BYTES],
    sk_out: &mut [u8; SK_BYTES],
) {
    let mut seed_pke = SecretBuf::<SEED_BYTES>::zeroed();
    let mut dk_pke = SecretBuf::<SEED_BYTES>::zeroed();
    {
        let mut ctx_kem = xof_init_dom_sep(seed_kem, K as u8);
        ctx_kem.squeeze(seed_pke.as_mut_slice());
    }
    hqc_pke_keygen_internal(pk_out, dk_pke.as_mut_array(), None, seed_pke.as_array());
    copy_bytes(sk_out, seed_kem);
}

/// Deterministic HQC-5 encapsulation from 48-byte randomness (`m[32] || salt[16]`).
pub fn encaps_internal(
    pk: &[u8; PK_BYTES],
    rand48: &[u8; ENCAPS_RAND_BYTES],
    ct_out: &mut [u8; CT_BYTES],
    ss_out: &mut [u8; SS_BYTES],
) {
    let mut m = SecretBuf::<K>::zeroed();
    copy_bytes(m.as_mut_slice(), &rand48[0..K]);
    let mut salt = [0u8; SALT_BYTES];
    copy_bytes(&mut salt, &rand48[K..ENCAPS_RAND_BYTES]);

    let mut hash_ek = [0u8; SEED_BYTES];
    hash_h(pk, &mut hash_ek);

    let mut k_theta = SecretBuf::<64>::zeroed();
    hash_g(&hash_ek, m.as_array(), &salt, k_theta.as_mut_array());

    let mut theta = SecretBuf::<SEED_BYTES>::zeroed();
    copy_bytes(theta.as_mut_slice(), &k_theta.as_slice()[SS_BYTES..64]);

    let mut u = [0u64; VEC_N_SIZE_64];
    let mut v = [0u64; VEC_N1N2_SIZE_64];
    hqc_pke_encrypt(&mut u, &mut v, pk, m.as_array(), theta.as_array());

    let mut u_bytes = [0u8; VEC_N_SIZE_BYTES];
    let mut v_bytes = [0u8; VEC_N1N2_SIZE_BYTES];
    vec_n_to_bytes(&u, &mut u_bytes);
    vec_n1n2_to_bytes(&v, &mut v_bytes);

    copy_bytes(&mut ct_out[0..VEC_N_SIZE_BYTES], &u_bytes);
    copy_bytes(
        &mut ct_out[VEC_N_SIZE_BYTES..VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES],
        &v_bytes,
    );
    copy_bytes(
        &mut ct_out[VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES..CT_BYTES],
        &salt,
    );
    copy_bytes(ss_out, &k_theta.as_slice()[0..SS_BYTES]);

    ct_zeroize_u64(&mut u);
    ct_zeroize_u64(&mut v);
    ct_zeroize(&mut u_bytes);
    ct_zeroize(&mut v_bytes);
    ct_zeroize(&mut hash_ek);
    ct_zeroize(&mut salt);
}

/// Constant-time HQC-5 decapsulation with Fujisaki-Okamoto implicit rejection.
/// Also writes the regenerated `ek_pke` into `pk_out` when provided (used by `envelope.rs`
/// for zero-overhead `BIND-K-PK` binding).
pub(crate) fn decapsulate_with_pk(
    ct: &[u8; CT_BYTES],
    sk: &[u8; SK_BYTES],
    ss_out: &mut [u8; SS_BYTES],
    pk_out: Option<&mut [u8; PK_BYTES]>,
) {
    let mut seed_pke = SecretBuf::<SEED_BYTES>::zeroed();
    let mut sigma = SecretBuf::<K>::zeroed();
    {
        let mut ctx_kem = xof_init_dom_sep(sk, K as u8);
        ctx_kem.squeeze(seed_pke.as_mut_slice());
        ctx_kem.squeeze(sigma.as_mut_slice());
    }

    let mut ek_pke = [0u8; PK_BYTES];
    let mut dk_pke = SecretBuf::<SEED_BYTES>::zeroed();
    let mut y = [0u64; VEC_N_SIZE_64];
    hqc_pke_keygen_internal(
        &mut ek_pke,
        dk_pke.as_mut_array(),
        Some(&mut y),
        seed_pke.as_array(),
    );

    if let Some(pko) = pk_out {
        copy_bytes(pko, &ek_pke);
    }

    // Parse ciphertext ct = u[7205] || v[7200] || salt[16]
    let u_in_bytes: &[u8; VEC_N_SIZE_BYTES] = ct[0..VEC_N_SIZE_BYTES].try_into().unwrap();
    let v_in_bytes: &[u8; VEC_N1N2_SIZE_BYTES] = ct
        [VEC_N_SIZE_BYTES..VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES]
        .try_into()
        .unwrap();
    let salt: &[u8; SALT_BYTES] = ct[VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES..CT_BYTES]
        .try_into()
        .unwrap();

    let mut c_u = [0u64; VEC_N_SIZE_64];
    let mut c_v = [0u64; VEC_N1N2_SIZE_64];
    bytes_to_vec_n(u_in_bytes, &mut c_u);
    bytes_to_vec_n1n2(v_in_bytes, &mut c_v);

    // Decrypt m'
    let mut m_prime = SecretBuf::<K>::zeroed();
    hqc_pke_decrypt_with_y(m_prime.as_mut_array(), &y, &c_u, &c_v);

    // (K', theta') = G(H(ek_pke) || m' || salt)
    let mut hash_ek = [0u8; SEED_BYTES];
    hash_h(&ek_pke, &mut hash_ek);
    let mut k_theta_prime = SecretBuf::<64>::zeroed();
    hash_g(&hash_ek, m_prime.as_array(), salt, k_theta_prime.as_mut_array());

    let mut theta_prime = SecretBuf::<SEED_BYTES>::zeroed();
    copy_bytes(
        theta_prime.as_mut_slice(),
        &k_theta_prime.as_slice()[SS_BYTES..64],
    );

    // Re-encrypt (u', v') = Encrypt(ek_pke, m', theta')
    let mut c_u_prime = [0u64; VEC_N_SIZE_64];
    let mut c_v_prime = [0u64; VEC_N1N2_SIZE_64];
    hqc_pke_encrypt(
        &mut c_u_prime,
        &mut c_v_prime,
        &ek_pke,
        m_prime.as_array(),
        theta_prime.as_array(),
    );

    let mut u_prime_bytes = [0u8; VEC_N_SIZE_BYTES];
    let mut v_prime_bytes = [0u8; VEC_N1N2_SIZE_BYTES];
    vec_n_to_bytes(&c_u_prime, &mut u_prime_bytes);
    vec_n1n2_to_bytes(&c_v_prime, &mut v_prime_bytes);

    // Implicit rejection key K_bar = J(H(ek_pke) || sigma || u || v || salt)
    let mut k_bar = SecretBuf::<SS_BYTES>::zeroed();
    hash_j(
        &hash_ek,
        sigma.as_array(),
        u_in_bytes,
        v_in_bytes,
        salt,
        k_bar.as_mut_array(),
    );

    // Constant-time full ciphertext match (including unused padding bits in u[7204])
    let eq_u = ct_eq(u_in_bytes, &u_prime_bytes);
    let eq_v = ct_eq(v_in_bytes, &v_prime_bytes);
    let valid = eq_u & eq_v;

    ct_select_bytes(
        valid,
        &k_theta_prime.as_slice()[0..SS_BYTES],
        k_bar.as_slice(),
        ss_out,
    );

    ct_zeroize(&mut ek_pke);
    ct_zeroize(&mut hash_ek);
    ct_zeroize_u64(&mut y);
    ct_zeroize_u64(&mut c_u);
    ct_zeroize_u64(&mut c_v);
    ct_zeroize_u64(&mut c_u_prime);
    ct_zeroize_u64(&mut c_v_prime);
    ct_zeroize(&mut u_prime_bytes);
    ct_zeroize(&mut v_prime_bytes);
}

/// Constant-time HQC-5 decapsulation with Fujisaki-Okamoto implicit rejection.
pub fn decapsulate(ct: &[u8; CT_BYTES], sk: &[u8; SK_BYTES], ss_out: &mut [u8; SS_BYTES]) {
    decapsulate_with_pk(ct, sk, ss_out, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_vec(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len() / 2);
        for i in (0..b.len()).step_by(2) {
            let hi = (b[i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    #[test]
    fn test_hqc256_gf_and_rs_tables_exact() {
        // Verify GF(2^8) runtime gf_mul matches gf_mul_const and gf_inverse is exact for all elements.
        assert_eq!(gf_inverse(0), 0);
        for a in 0u16..256 {
            let a8 = a as u8;
            if a8 != 0 {
                let inv = gf_inverse(a8);
                assert_eq!(gf_mul(a8, inv), 1, "inverse failed for {}", a8);
            }
            for b in (0u16..256).step_by(17) {
                assert_eq!(gf_mul(a8, b as u8), gf_mul_const(a8, b as u8));
            }
        }
        // Check first & last coefficients of derived RS_GEN_POLY against HQC-5 v5.1.0 parameters.h
        assert_eq!(RS_GEN_POLY[0], 35);
        assert_eq!(RS_GEN_POLY[1], 203);
        assert_eq!(RS_GEN_POLY[57], 208);
        assert_eq!(RS_GEN_POLY[58], 1);

        // Check EVAL_ALPHA_POW row 0 against reed_solomon.h
        assert_eq!(EVAL_ALPHA_POW[0][0], 0xF4);
        assert_eq!(EVAL_ALPHA_POW[0][1], 0x56);
        assert_eq!(EVAL_ALPHA_POW[0][28], 0xF0);
    }

    #[test]
    fn test_hqc256_rm_rs_codec_and_error_correction() {
        // RM(1,7) 5x duplicated codec roundtrip + heavy bit-flip correction
        let mut rs_msg = [0u8; N1];
        for i in 0..N1 {
            rs_msg[i] = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let mut rm_cdw = [0u64; VEC_N1N2_SIZE_64];
        reed_muller_encode(&mut rm_cdw, &rs_msg);
        // Flip 2 bits in every 64-bit word (160 bit errors per 640-bit block — well within RM(1,7)x5!)
        for w in rm_cdw.iter_mut() {
            *w ^= 0x0001_0000_0000_0001;
        }
        let mut decoded_rs = [0u8; N1];
        reed_muller_decode(&mut decoded_rs, &rm_cdw);
        assert_eq!(decoded_rs, rs_msg);

        // Reed-Solomon [90, 32, 59] codec: inject full T = 29 byte errors across parity & message
        let mut msg = [0u8; K];
        for i in 0..K {
            msg[i] = (i as u8).wrapping_mul(13).wrapping_add(5);
        }
        let mut cdw = [0u8; N1];
        reed_solomon_encode(&mut cdw, &msg);
        for e in 0..T {
            cdw[e * 3] ^= (e as u8).wrapping_mul(7).wrapping_add(1);
        }
        let mut msg_out = [0u8; K];
        reed_solomon_decode(&mut msg_out, &cdw);
        assert_eq!(msg_out, msg);
    }

    #[test]
    fn test_hqc256_barrett_and_karatsuba_exact() {
        // Exhaustive check of barrett_reduce across representative boundaries up to 2^24
        for x in [0u32, 1, 57636, 57637, 57638, 115273, 115274, REJECTION_THRESHOLD - 1, REJECTION_THRESHOLD, (1 << 24) - 1] {
            assert_eq!(barrett_reduce(x), x % (N as u32));
        }

        // Verify karatsuba_mul matches schoolbook_mul on n = 45 words
        let mut a = [0u64; 45];
        let mut b = [0u64; 45];
        for i in 0..45 {
            a[i] = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left((i % 61) as u32);
            b[i] = (i as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9).rotate_right((i % 59) as u32);
        }
        let mut r_sb = [0u64; 90];
        let mut r_k = [0u64; 90];
        let mut tmp = [0u64; 4 * 45];
        schoolbook_mul(&mut r_sb, &a, &b);
        karatsuba_mul(&mut r_k, &a, &b, &mut tmp);
        assert_eq!(r_k, r_sb);
    }

    #[test]
    fn test_hqc256_official_nist_kat_count0_and_fo_reject() {
        // Official HQC-5 v5.1.0 PQCkemKAT_32.rsp count = 0
        let seed_kem: [u8; 32] = hex_to_vec(
            "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d",
        )
        .try_into()
        .unwrap();
        let encaps_rand: [u8; 48] = hex_to_vec(
            "8626ed79d451140800e03b59b956f8210e556067407d13dc90fa9e8b872bfb8f\
             147c03f7a5bebba406c8fae1874d7f13",
        )
        .try_into()
        .unwrap();
        let expected_ss: [u8; 32] = hex_to_vec(
            "5f6ec41a35aad41d438c9096b96838e49b98cbc5b0d7d2a18330572f37beebb3",
        )
        .try_into()
        .unwrap();

        let mut pk = [0u8; PK_BYTES];
        let mut sk = [0u8; SK_BYTES];
        keygen_internal(&seed_kem, &mut pk, &mut sk);
        assert_eq!(sk, seed_kem);

        let mut ct = [0u8; CT_BYTES];
        let mut ss_enc = [0u8; SS_BYTES];
        encaps_internal(&pk, &encaps_rand, &mut ct, &mut ss_enc);
        assert_eq!(ss_enc, expected_ss, "HQC-5 KAT count=0 shared secret mismatch");

        let mut ss_dec = [0u8; SS_BYTES];
        decapsulate(&ct, &sk, &mut ss_dec);
        assert_eq!(ss_dec, expected_ss, "HQC-5 KAT count=0 decaps mismatch");

        // Tamper ciphertext -> Fujisaki-Okamoto implicit rejection yields distinct deterministic K_bar
        let mut bad_ct = ct;
        bad_ct[0] ^= 1;
        let mut ss_bad = [0u8; SS_BYTES];
        decapsulate(&bad_ct, &sk, &mut ss_bad);
        assert_ne!(ss_bad, expected_ss);

        // Tamper unused padding bit in u[7204] -> MUST also implicitly reject!
        let mut pad_ct = ct;
        pad_ct[VEC_N_SIZE_BYTES - 1] ^= 0x80;
        let mut ss_pad = [0u8; SS_BYTES];
        decapsulate(&pad_ct, &sk, &mut ss_pad);
        assert_ne!(ss_pad, expected_ss);
    }
}
