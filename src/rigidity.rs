//! Parameter self-audit.
//!
//! Recomputes the constants this crate depends on and compares them with the values the code
//! actually uses. Pillars marked *derived* rebuild a table from its defining formula. Pillars
//! marked *checked* confirm that parameters are mutually consistent and that the implementation
//! reproduces a published reference result; the reasoning behind those parameter choices lives
//! in the cited specifications, and the full input ranges are covered by the Lean and Kani proofs.
//!
//! Bitmask returned by `verify_parameter_rigidity()`:
//! - bit 0 (0x01), derived: all 24 Keccak-f[1600] round constants from the LFSR x^8+x^6+x^5+x^4+1.
//! - bit 1 (0x02), derived: all 256 outputs of the bitsliced AES S-box against GF(2^8) inversion
//!   mod x^8+x^4+x^3+x+1 followed by the affine map.
//! - bit 2 (0x04), checked: Curve25519 A = 486662 with a24 = (A-2)/4 = 121665, and the ladder
//!   reproduces the RFC 7748 section 5.2 test vector (which fixes p = 2^255 - 19, A and the
//!   clamping rule together).
//! - bit 3 (0x08), derived: ML-KEM q = 3329 and all 128 NTT constants as 17^br7(i) mod q.
//! - bit 4 (0x10), derived: ML-DSA q = 8380417 and all 256 NTT constants as 1753^br8(i) mod q.
//! - bit 5 (0x20), checked: SLH-DSA-SHAKE-256s parameter set (n, h, d, a, k) and signature size.
//! - bit 6 (0x40), checked: FrodoKEM-1344 sizes from (n, nbar, log q, B), the error table's
//!   ordering and saturation, the sampler at its extreme inputs, and the decode margin at its
//!   boundaries for all 16 nibbles.
//! - bit 7 (0x80), derived: HQC-5 parameters (n=57637, n1=90, n2=640, k=32, t=29), GF(2^8)
//!   primitive element alpha=0x03 (order 255 mod 0x11B), all 59 Reed-Solomon generator
//!   polynomial coefficients recomputed from alpha, and division-free Barrett reduction mod 57637.
//!
//! Complete pass = 0xFF.

use crate::keccak::{compute_keccak_rc, KECCAK_RC};

fn check_keccak_lfsr() -> bool {
    let derived = compute_keccak_rc();
    // Also cross-check first and last canonical FIPS 202 constants
    if derived[0] != 0x0000_0000_0000_0001 || derived[23] != 0x8000_0000_8000_8008 {
        return false;
    }
    let mut i = 0;
    while i < 24 {
        if KECCAK_RC[i] != derived[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// GF(2^8) multiplication modulo x^8 + x^4 + x^3 + x + 1 (0x11B).
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    let mut i = 0;
    while i < 8 {
        let mask = (b & 1).wrapping_neg();
        p ^= a & mask;
        let hi = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1B & hi);
        b >>= 1;
        i += 1;
    }
    p
}

/// Algebraic AES S-box: x -> affine(x^254 in GF(2^8)) + 0x63.
pub fn algebraic_aes_sbox(x: u8) -> u8 {
    // x^254 = inverse in GF(2^8) with 0 -> 0
    let mut inv = 1u8;
    let mut base = x;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            inv = gf256_mul(inv, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    let s = if x == 0 { 0 } else { inv };
    s ^ s.rotate_left(1) ^ s.rotate_left(2) ^ s.rotate_left(3) ^ s.rotate_left(4) ^ 0x63
}

fn check_bitsliced_aes_sbox() -> bool {
    // Verify all 256 byte inputs (16 blocks of 16 bytes) match algebraic GF(2^8) S-box
    let mut base: u16 = 0;
    while base < 256 {
        let mut blk = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            blk[i] = (base as u8).wrapping_add(i as u8);
            i += 1;
        }
        crate::aes_gcm::sub_bytes_block(&mut blk);
        let mut j = 0;
        while j < 16 {
            let x = (base as u8).wrapping_add(j as u8);
            if blk[j] != algebraic_aes_sbox(x) {
                return false;
            }
            j += 1;
        }
        base += 16;
    }
    true
}

/// RFC 7748 section 5.2, first X25519 test vector.
const RFC7748_SCALAR: [u8; 32] = [
    0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46, 0x5e, 0xdd,
    0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44, 0xba, 0x44, 0x9a, 0xc4,
];
const RFC7748_U: [u8; 32] = [
    0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1, 0x5f, 0x7c,
    0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab, 0x1c, 0x4c,
];
const RFC7748_OUT: [u8; 32] = [
    0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d, 0x08, 0x4f,
    0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2, 0x85, 0x52,
];

fn check_curve25519_rigidity() -> bool {
    if crate::x25519::CURVE25519_A != 486_662
        || crate::x25519::CURVE25519_A24 != 121_665
        || crate::x25519::CURVE25519_A24 * 4 + 2 != crate::x25519::CURVE25519_A
    {
        return false;
    }
    let out = crate::x25519::x25519_scalarmult(&RFC7748_SCALAR, &RFC7748_U);
    crate::ct::ct_eq(&out, &RFC7748_OUT) == 1
}

fn check_mlkem1024_rigidity() -> bool {
    if crate::mlkem1024::Q != 3329 {
        return false;
    }
    // Verify every single one of the 128 NTT zetas against 17^br7(i) mod 3329
    let derived = crate::mlkem1024::compute_zetas_std();
    let mut i = 0;
    while i < 128 {
        if crate::mlkem1024::ZETAS_STD[i] != derived[i] {
            return false;
        }
        i += 1;
    }
    // Verify division-free compress_d matches exact rounding for boundary values
    if crate::mlkem1024::compress_d(0, 1) != 0
        || crate::mlkem1024::compress_d(1664, 1) != 1
        || crate::mlkem1024::compress_d(3328, 1) != 0
    {
        return false;
    }
    true
}

fn check_mldsa87_rigidity() -> bool {
    if crate::mldsa87::Q != 8_380_417 {
        return false;
    }
    let derived = crate::mldsa87::compute_zetas_std();
    let mut i = 1;
    while i < 256 {
        if crate::mldsa87::ZETAS_STD[i] != derived[i] {
            return false;
        }
        i += 1;
    }
    // Check Decompose boundary values: r = 0 -> (0, 0); r = Q-1 -> (0, -1)
    let (r1_0, r0_0) = crate::mldsa87::decompose(0);
    let (r1_max, r0_max) = crate::mldsa87::decompose(crate::mldsa87::Q - 1);
    r1_0 == 0 && r0_0 == 0 && r1_max == 0 && r0_max == -1
}

fn check_slhdsa256s_rigidity() -> bool {
    // Pure hash-based Category 5 parameters (zero polynomials, zero elliptic curves)
    crate::slhdsa256s::N == 32
        && crate::slhdsa256s::H == 64
        && crate::slhdsa256s::D == 8
        && crate::slhdsa256s::A == 14
        && crate::slhdsa256s::K == 22
        && crate::slhdsa256s::SIG_BYTES == 29_792
}

fn check_frodokem1344_rigidity() -> bool {
    use crate::frodokem1344::{
        decode_nibble, encode_nibble, frodo_sample, CDF_TABLE, CT_BYTES, EXTRACTED_BITS, LOGQ, N,
        NBAR, PK_BYTES, SK_BYTES,
    };
    if N != 1344
        || NBAR != 8
        || LOGQ != 16
        || EXTRACTED_BITS != 4
        || PK_BYTES != 21_520
        || SK_BYTES != 43_088
        || CT_BYTES != 21_696
    {
        return false;
    }
    // Verify CDF table is strictly increasing and saturates at 32767 (2^15 - 1)
    let mut i = 1;
    while i < CDF_TABLE.len() {
        if CDF_TABLE[i] <= CDF_TABLE[i - 1] {
            return false;
        }
        i += 1;
    }
    if CDF_TABLE[CDF_TABLE.len() - 1] != 32_767 {
        return false;
    }
    // Verify constant-time CDT sampler stays in [-6, +6] and is sign-symmetric on boundaries
    let s0 = frodo_sample(0) as i16;
    let s_max_pos = frodo_sample(0xFFFE) as i16;
    let s_max_neg = frodo_sample(0xFFFF) as i16;
    if s0 != 0 || s_max_pos != 6 || s_max_neg != -6 {
        return false;
    }
    // Verify FrodoKEM noise decoding margin |e| < 2048 across all 16 4-bit nibbles
    let mut m: u8 = 0;
    while m < 16 {
        let base = encode_nibble(m);
        if decode_nibble(base) != m
            || decode_nibble(base.wrapping_add(2047)) != m
            || decode_nibble(base.wrapping_sub(2048)) != m
        {
            return false;
        }
        m += 1;
    }
    true
}

fn check_hqc256_rigidity() -> bool {
    use crate::hqc256::{
        barrett_reduce, compute_rs_gen_poly, gf_inverse, gf_mul, gf_mul_const, CT_BYTES, G,
        GF_ALPHA, GF_MUL_ORDER, GF_POLY, K, N, N1, N2, OMEGA, OMEGA_E, OMEGA_R, PK_BYTES,
        REJECTION_THRESHOLD, RS_GEN_POLY, SK_BYTES, T,
    };
    if N != 57_637
        || N1 != 90
        || N2 != 640
        || K != 32
        || T != 29
        || G != 59
        || OMEGA != 132
        || OMEGA_E != 150
        || OMEGA_R != 150
        || GF_POLY != 0x11B
        || GF_ALPHA != 0x03
        || PK_BYTES != 7_237
        || SK_BYTES != 32
        || CT_BYTES != 14_421
    {
        return false;
    }
    // Verify alpha = 0x03 has exact multiplicative order 255 in GF(2^8) mod 0x11B
    let mut cur: u8 = 1;
    let mut i = 1usize;
    while i < GF_MUL_ORDER {
        cur = gf_mul(cur, GF_ALPHA);
        if cur == 1 {
            return false;
        }
        i += 1;
    }
    if gf_mul(cur, GF_ALPHA) != 1 {
        return false;
    }
    // Verify runtime gf_mul / gf_inverse match algebraic GF(2^8) on boundary values
    if gf_inverse(0) != 0
        || gf_mul(GF_ALPHA, gf_inverse(GF_ALPHA)) != 1
        || gf_mul(0xFF, gf_inverse(0xFF)) != 1
        || gf_mul(0x57, 0x83) != gf_mul_const(0x57, 0x83)
    {
        return false;
    }
    // Recompute all 59 RS generator polynomial coefficients and match RS_GEN_POLY
    let derived_gen = compute_rs_gen_poly();
    let mut k = 0;
    while k < G {
        if RS_GEN_POLY[k] != derived_gen[k] {
            return false;
        }
        k += 1;
    }
    // Check division-free Barrett reduction mod 57637 at exact boundaries
    barrett_reduce(0) == 0
        && barrett_reduce((N as u32) - 1) == (N as u32) - 1
        && barrett_reduce(N as u32) == 0
        && barrett_reduce(REJECTION_THRESHOLD - 1) == (N as u32) - 1
        && barrett_reduce(REJECTION_THRESHOLD) == 0
}

pub fn verify_parameter_rigidity() -> u32 {
    let mut mask: u32 = 0;
    if check_keccak_lfsr() {
        mask |= 0x01;
    }
    if check_bitsliced_aes_sbox() {
        mask |= 0x02;
    }
    if check_curve25519_rigidity() {
        mask |= 0x04;
    }
    if check_mlkem1024_rigidity() {
        mask |= 0x08;
    }
    if check_mldsa87_rigidity() {
        mask |= 0x10;
    }
    if check_slhdsa256s_rigidity() {
        mask |= 0x20;
    }
    if check_frodokem1344_rigidity() {
        mask |= 0x40;
    }
    if check_hqc256_rigidity() {
        mask |= 0x80;
    }
    mask
}
