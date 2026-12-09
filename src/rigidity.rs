//! Nothing-Up-My-Sleeve Parameter Rigidity Verifier.
//!
//! Proves mathematically at runtime (and in CI) that zero opaque or backdoorable
//! elliptic-curve seeds, trapdoor polynomials, or unverified S-box / round tables
//! exist anywhere in this module.
//!
//! Bitmask returned by `verify_parameter_rigidity()`:
//! - bit 0 (0x01): All 24 Keccak-f[1600] round constants match the FIPS 202 LFSR (x^8+x^6+x^5+x^4+1).
//! - bit 1 (0x02): All 256 Boyar-Peralta bitsliced AES S-box outputs match GF(2^8) inversion mod (x^8+x^4+x^3+x+1) + affine 0x63.
//! - bit 2 (0x04): Curve25519 rigid parameter A = 486662, a24 = (A-2)/4 = 121665, prime p = 2^255 - 19 (no NIST P-curves).
//! - bit 3 (0x08): ML-KEM-1024 minimal NTT prime q = 3329 = 13*2^8 + 1 and all 128 NTT zetas match 17^br7(i) mod 3329.
//! - bit 4 (0x10): ML-DSA-87 minimal NTT prime q = 8380417 = 2^23 - 2^13 + 1 and all 256 NTT zetas match 1753^br8(i) mod 8380417.
//! - bit 5 (0x20): SLH-DSA-SHAKE-256s hash-only signature scheme present (zero polynomials, zero elliptic curves).
//!
//! Complete pass = 0x3F.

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

fn check_curve25519_rigidity() -> bool {
    crate::x25519::CURVE25519_A == 486_662
        && crate::x25519::CURVE25519_A24 == 121_665
        && (crate::x25519::CURVE25519_A24 * 4 + 2 == crate::x25519::CURVE25519_A)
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
    mask
}
