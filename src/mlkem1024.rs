//! 100% From-Scratch NIST FIPS 203 ML-KEM-1024 (Module-LWE, CNSA 2.0 Category 5).
//!
//! Parameters: n = 256, k = 4, q = 3329, eta1 = 2, eta2 = 2, du = 11, dv = 5.
//! - Matrix A_hat is generated freshly per keypair from random 32-byte rho via SHAKE128
//!   (zero global trusted matrix or backdoorable polynomial).
//! - NTT zetas are derived directly from primitive root 17^br7(i) mod 3329 at compile time.
//! - Branchless Montgomery/Barrett NTT & division-free compress (zero div/rem instructions).
//! - Constant-time Fujisaki-Okamoto implicit rejection + volatile zeroization of all secrets.

use crate::ct::{copy_bytes, ct_barrier_u16, ct_eq, ct_select_bytes, ct_zeroize, ct_zeroize_i16};
use crate::keccak::{sha3_256, sha3_512, shake256, Sponge};
use crate::secret::SecretBuf;

pub const Q: i32 = 3329;
pub const N: usize = 256;
pub const K: usize = 4;
pub const DU: u32 = 11;
pub const DV: u32 = 5;

pub const EK_BYTES: usize = 384 * K + 32; // 1568
pub const DK_BYTES: usize = 768 * K + 96; // 3168
pub const CT_BYTES: usize = 32 * ((DU as usize) * K + (DV as usize)); // 1568
pub const SS_BYTES: usize = 32;

const QINV: i16 = -3327; // Q * (-3327) == 1 mod 2^16
const MONT_R2: i32 = 1353; // (2^16)^2 mod 3329
const INV_N_MONT: i16 = 512; // 128^-1 * 2^16 mod 3329 = 512 (wait: verify 128*512 = 65536 == 2^16!)
const BARRETT_V: i32 = 20159; // floor((1 << 26) / 3329 + 0.5)
const COMPRESS_MUL: u64 = 10_321_341; // ceil(2^35 / 3329)

const fn bit_rev7(x: usize) -> usize {
    let mut r = 0;
    let mut i = 0;
    while i < 7 {
        r = (r << 1) | ((x >> i) & 1);
        i += 1;
    }
    r
}

const fn mod_q_u32(x: u32) -> u32 {
    // Barrett reduction mod 3329 for x < 3329*3329 = 11,082,241 (exact, zero div/rem)
    let q = ((x as u64) * 1_290_167) >> 32; // floor(2^32 / 3329) = 1,290,167
    let mut r = x - (q as u32) * 3329;
    if r >= 3329 {
        r -= 3329;
    }
    r
}

const fn pow_mod_q(mut base: u32, mut exp: usize) -> u32 {
    let mut acc: u32 = 1;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = mod_q_u32(acc * base);
        }
        base = mod_q_u32(base * base);
        exp >>= 1;
    }
    acc
}

/// Nothing-up-my-sleeve derivation of all 128 NTT zetas: 17^br7(i) mod 3329.
pub const fn compute_zetas_std() -> [u16; 128] {
    let mut z = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        z[i] = pow_mod_q(17, bit_rev7(i)) as u16;
        i += 1;
    }
    z
}

/// Zetas in Montgomery domain: (zeta * 2^16) mod 3329, centered in (-Q/2, Q/2].
const fn compute_zetas_mont() -> [i16; 128] {
    let std = compute_zetas_std();
    let mut z = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        let m = ((std[i] as u32) * 65536) % 3329;
        z[i] = if m > 1664 { (m as i32 - 3329) as i16 } else { m as i16 };
        i += 1;
    }
    z
}

/// Base-multiplication gammas in Montgomery domain: (17^(2*br7(i)+1) * 2^16) mod 3329.
const fn compute_gammas_mont() -> [i16; 128] {
    let mut g = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        let std = pow_mod_q(17, 2 * bit_rev7(i) + 1);
        let m = (std * 65536) % 3329;
        g[i] = if m > 1664 { (m as i32 - 3329) as i16 } else { m as i16 };
        i += 1;
    }
    g
}

pub const ZETAS_STD: [u16; 128] = compute_zetas_std();
const ZETAS_MONT: [i16; 128] = compute_zetas_mont();
const GAMMAS_MONT: [i16; 128] = compute_gammas_mont();

#[inline(always)]
fn mont_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV);
    ((a - (t as i32) * Q) >> 16) as i16
}

#[inline(always)]
fn fqmul(a: i16, b: i16) -> i16 {
    mont_reduce((a as i32) * (b as i32))
}

#[inline(always)]
pub(crate) fn barrett_reduce(a: i16) -> i16 {
    let t = (BARRETT_V * (a as i32) + (1 << 25)) >> 26;
    ((a as i32) - t * Q) as i16
}

/// Branchless canonical reduction into [0, 3328].
#[inline(always)]
pub(crate) fn csubq_to_u16(a: i16) -> u16 {
    let mut r = barrett_reduce(a);
    let m1 = ct_barrier_u16((r >> 15) as u16) as i16;
    r += m1 & (Q as i16);
    r -= Q as i16;
    let m2 = ct_barrier_u16((r >> 15) as u16) as i16;
    r += m2 & (Q as i16);
    r as u16
}

/// Forward NTT in-place (Cooley-Tukey, standard domain -> standard domain).
fn ntt(r: &mut [i16; N]) {
    let mut k: usize = 1;
    let mut len: usize = 128;
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    {
        if crate::simd::x86::has_avx2() {
            k = unsafe { crate::simd::x86::mlkem_ntt_upper_avx2(r, &ZETAS_MONT) };
            len = 8;
        }
    }
    while len >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS_MONT[k];
            k += 1;
            let mut j = start;
            while j < start + len {
                let t = fqmul(zeta, r[j + len]);
                r[j + len] = r[j] - t;
                r[j] = r[j] + t;
                j += 1;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    {
        if crate::simd::x86::has_avx2() {
            unsafe { crate::simd::x86::mlkem_poly_reduce_avx2(r) };
            return;
        }
    }
    #[cfg(all(feature = "simd", target_arch = "wasm32", target_feature = "simd128"))]
    {
        crate::simd::wasm_simd::mlkem_poly_reduce_simd128(r);
        return;
    }
    #[cfg(all(feature = "simd", target_arch = "aarch64", not(miri), not(kani)))]
    {
        crate::simd::aarch64::mlkem_poly_reduce_neon(r);
        return;
    }
    #[allow(unreachable_code)]
    {
        let mut i = 0;
        while i < N {
            r[i] = barrett_reduce(r[i]);
            i += 1;
        }
    }
}

/// Inverse NTT in-place (Gentleman-Sande, output scaled back to standard domain).
fn inv_ntt_to_std(r: &mut [i16; N]) {
    let mut k: usize = 127;
    let mut len: usize = 2;
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    let use_avx2 = crate::simd::x86::has_avx2();
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    let max_scalar_len = if use_avx2 { 8 } else { 128 };
    #[cfg(not(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani))))]
    let max_scalar_len = 128;

    while len <= max_scalar_len {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS_MONT[k];
            k -= 1;
            let mut j = start;
            while j < start + len {
                let t = r[j];
                r[j] = barrett_reduce(t + r[j + len]);
                r[j + len] = fqmul(zeta, r[j + len] - t);
                j += 1;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    #[cfg(all(feature = "simd", target_arch = "x86_64", not(miri), not(kani)))]
    {
        if use_avx2 {
            unsafe { crate::simd::x86::mlkem_inv_ntt_upper_avx2(r, &ZETAS_MONT, k, INV_N_MONT) };
            return;
        }
    }
    // Multiply by 128^-1 * R (fqmul cancels R, leaving exact 128^-1 in standard domain!)
    let mut i = 0;
    while i < N {
        r[i] = fqmul(r[i], INV_N_MONT);
        i += 1;
    }
}

/// Accumulate pointwise NTT product `a * b` into `acc` (all in standard domain;
/// result accumulated in Montgomery domain * R^-1, converted via `from_mont`?
/// Simpler and exact: multiply each pair via `fqmul`, which divides by R;
/// so `poly_basemul_acc` accumulates `a*b*R^-1`, and after accumulation we either
/// multiply by `MONT_R2` (giving `a*b*R`, which `inv_ntt` with `128^-1*R` or `from_mont` cancels)
/// OR `from_mont` via `fqmul(x, MONT_R2)` to stay in standard domain!).
fn poly_mul_acc_ntt(acc: &mut [i16; N], a: &[i16; N], b: &[i16; N]) {
    let mut i = 0;
    while i < 128 {
        let i2 = i << 1;
        let a0 = a[i2];
        let a1 = a[i2 + 1];
        let b0 = b[i2];
        let b1 = b[i2 + 1];
        let gamma = GAMMAS_MONT[i];

        // a1 * b1 * gamma_mont -> a1*b1*gamma_std (since fqmul divides by R)
        let t1 = fqmul(a1, b1); // a1*b1 * R^-1
        let c0 = fqmul(t1, gamma) + fqmul(a0, b0); // wait: t1*gamma_mont = a1*b1*gamma_std*R^-1!
        let c1 = fqmul(a0, b1) + fqmul(a1, b0); // (a0*b1 + a1*b0) * R^-1

        acc[i2] = barrett_reduce(acc[i2] + c0);
        acc[i2 + 1] = barrett_reduce(acc[i2 + 1] + c1);
        i += 1;
    }
}

/// Convert polynomial from `val * R^-1` back to standard domain (`val * R^-1 * R^2 * R^-1 = val`).
#[inline]
fn poly_from_inv_mont(r: &mut [i16; N]) {
    let mut i = 0;
    while i < N {
        r[i] = fqmul(r[i], MONT_R2 as i16);
        i += 1;
    }
}

#[inline]
fn poly_add_assign(dst: &mut [i16; N], src: &[i16; N]) {
    let mut i = 0;
    while i < N {
        dst[i] = barrett_reduce(dst[i] + src[i]);
        i += 1;
    }
}

#[inline]
fn poly_sub(a: &[i16; N], b: &[i16; N], out: &mut [i16; N]) {
    let mut i = 0;
    while i < N {
        out[i] = barrett_reduce(a[i] - b[i]);
        i += 1;
    }
}

/// Division-free FIPS 203 Compress_d(x) for canonical x in [0, 3328].
#[inline(always)]
pub fn compress_d(x: u16, d: u32) -> u16 {
    let num = ((x as u64) << d) + 1664;
    let q = (num * COMPRESS_MUL) >> 35;
    (q as u16) & (((1u32 << d) - 1) as u16)
}

/// Division-free FIPS 203 Decompress_d(y).
#[inline(always)]
pub fn decompress_d(y: u16, d: u32) -> u16 {
    ((((y as u32) * (Q as u32)) + (1u32 << (d - 1))) >> d) as u16
}

/// SampleNTT (FIPS 203 Algorithm 7): SHAKE128(rho || i_byte || j_byte).
fn sample_ntt(rho: &[u8; 32], b_i: u8, b_j: u8, out: &mut [i16; N]) {
    let mut sp = Sponge::shake128();
    sp.absorb(rho);
    sp.absorb_byte(b_i);
    sp.absorb_byte(b_j);
    sp.finalize(0x1F);

    let mut buf = [0u8; 168];
    let mut count = 0;
    while count < N {
        sp.squeeze_block(&mut buf);
        let mut pos = 0;
        while pos < 168 && count < N {
            let b0 = buf[pos] as u16;
            let b1 = buf[pos + 1] as u16;
            let b2 = buf[pos + 2] as u16;
            pos += 3;
            let d1 = b0 | ((b1 & 0x0F) << 8);
            let d2 = (b1 >> 4) | (b2 << 4);
            if d1 < (Q as u16) {
                out[count] = d1 as i16;
                count += 1;
            }
            if d2 < (Q as u16) && count < N {
                out[count] = d2 as i16;
                count += 1;
            }
        }
    }
}

/// SamplePolyCBD_2 (FIPS 203 Algorithm 8, eta = 2): SHAKE256(sigma || nonce).
fn sample_poly_cbd2(sigma: &[u8; 32], nonce: u8, out: &mut [i16; N]) {
    let mut seed = [0u8; 33];
    copy_bytes(&mut seed[..32], sigma);
    seed[32] = nonce;
    let mut buf = [0u8; 128];
    shake256(&seed, &mut buf);
    ct_zeroize(&mut seed);

    let mut i = 0;
    while i < 128 {
        let v = buf[i];
        let a0 = ((v & 1) + ((v >> 1) & 1)) as i16;
        let b0 = (((v >> 2) & 1) + ((v >> 3) & 1)) as i16;
        let a1 = (((v >> 4) & 1) + ((v >> 5) & 1)) as i16;
        let b1 = (((v >> 6) & 1) + ((v >> 7) & 1)) as i16;
        out[2 * i] = a0 - b0;
        out[2 * i + 1] = a1 - b1;
        i += 1;
    }
    ct_zeroize(&mut buf);
}

fn byte_encode_12(poly: &[i16; N], out: &mut [u8], base: usize) {
    let mut i = 0;
    while i < 128 {
        let c0 = csubq_to_u16(poly[2 * i]);
        let c1 = csubq_to_u16(poly[2 * i + 1]);
        let o = base + 3 * i;
        out[o] = (c0 & 0xFF) as u8;
        out[o + 1] = ((c0 >> 8) | ((c1 & 0x0F) << 4)) as u8;
        out[o + 2] = (c1 >> 4) as u8;
        i += 1;
    }
}

fn byte_decode_12(inp: &[u8], base: usize, out: &mut [i16; N]) {
    let mut i = 0;
    while i < 128 {
        let o = base + 3 * i;
        let b0 = inp[o] as u16;
        let b1 = inp[o + 1] as u16;
        let b2 = inp[o + 2] as u16;
        out[2 * i] = (b0 | ((b1 & 0x0F) << 8)) as i16;
        out[2 * i + 1] = ((b1 >> 4) | (b2 << 4)) as i16;
        i += 1;
    }
}

fn byte_encode_d(coeffs: &[u16; N], d: u32, out: &mut [u8]) {
    let mask = ((1u32 << d) - 1) as u32;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut pos: usize = 0;
    let mut i = 0;
    while i < N {
        acc |= ((coeffs[i] as u32) & mask) << bits;
        bits += d;
        while bits >= 8 {
            out[pos] = (acc & 0xFF) as u8;
            pos += 1;
            acc >>= 8;
            bits -= 8;
        }
        i += 1;
    }
}

fn byte_decode_d(inp: &[u8], d: u32, out: &mut [u16; N]) {
    let mask = ((1u32 << d) - 1) as u32;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut pos: usize = 0;
    let mut i = 0;
    while i < N {
        while bits < d {
            acc |= (inp[pos] as u32) << bits;
            pos += 1;
            bits += 8;
        }
        out[i] = (acc & mask) as u16;
        acc >>= d;
        bits -= d;
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// K-PKE (FIPS 203 §5)
// ---------------------------------------------------------------------------

fn kpke_keygen(d: &[u8; 32], ek: &mut [u8; EK_BYTES], dk_pke: &mut [u8; 384 * K]) {
    let mut d_k = [0u8; 33];
    copy_bytes(&mut d_k[..32], d);
    d_k[32] = K as u8;
    let mut g = sha3_512(&d_k);
    ct_zeroize(&mut d_k);

    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    copy_bytes(&mut rho, &g[..32]);
    copy_bytes(&mut sigma, &g[32..64]);
    ct_zeroize(&mut g);

    let mut s_hat = [[0i16; N]; K];
    let mut e_hat = [[0i16; N]; K];
    let mut nonce: u8 = 0;
    let mut i = 0;
    while i < K {
        sample_poly_cbd2(&sigma, nonce, &mut s_hat[i]);
        ntt(&mut s_hat[i]);
        nonce += 1;
        i += 1;
    }
    i = 0;
    while i < K {
        sample_poly_cbd2(&sigma, nonce, &mut e_hat[i]);
        ntt(&mut e_hat[i]);
        nonce += 1;
        i += 1;
    }
    ct_zeroize(&mut sigma);

    let mut a_ij = [0i16; N];
    let mut t_hat = [0i16; N];
    i = 0;
    while i < K {
        t_hat = [0i16; N];
        let mut j = 0;
        while j < K {
            sample_ntt(&rho, j as u8, i as u8, &mut a_ij);
            poly_mul_acc_ntt(&mut t_hat, &a_ij, &s_hat[j]);
            j += 1;
        }
        poly_from_inv_mont(&mut t_hat);
        poly_add_assign(&mut t_hat, &e_hat[i]);
        byte_encode_12(&t_hat, ek, i * 384);
        byte_encode_12(&s_hat[i], dk_pke, i * 384);
        i += 1;
    }
    copy_bytes(&mut ek[384 * K..384 * K + 32], &rho);

    // Zeroize all secret polynomials
    i = 0;
    while i < K {
        ct_zeroize_i16(&mut s_hat[i]);
        ct_zeroize_i16(&mut e_hat[i]);
        i += 1;
    }
    ct_zeroize_i16(&mut t_hat);
}

fn kpke_encrypt(ek: &[u8; EK_BYTES], m: &[u8; 32], r_seed: &[u8; 32], ct: &mut [u8; CT_BYTES]) {
    let mut t_hat = [[0i16; N]; K];
    let mut i = 0;
    while i < K {
        byte_decode_12(ek, i * 384, &mut t_hat[i]);
        i += 1;
    }
    let mut rho = [0u8; 32];
    copy_bytes(&mut rho, &ek[384 * K..384 * K + 32]);

    let mut y_hat = [[0i16; N]; K];
    let mut e1 = [[0i16; N]; K];
    let mut e2 = [0i16; N];
    let mut nonce: u8 = 0;
    i = 0;
    while i < K {
        sample_poly_cbd2(r_seed, nonce, &mut y_hat[i]);
        ntt(&mut y_hat[i]);
        nonce += 1;
        i += 1;
    }
    i = 0;
    while i < K {
        sample_poly_cbd2(r_seed, nonce, &mut e1[i]);
        nonce += 1;
        i += 1;
    }
    sample_poly_cbd2(r_seed, nonce, &mut e2);

    let mut a_ij = [0i16; N];
    let mut acc = [0i16; N];
    let mut comp = [0u16; N];
    let u_stride = 32 * (DU as usize);
    i = 0;
    while i < K {
        acc = [0i16; N];
        let mut j = 0;
        while j < K {
            sample_ntt(&rho, i as u8, j as u8, &mut a_ij);
            poly_mul_acc_ntt(&mut acc, &a_ij, &y_hat[j]);
            j += 1;
        }
        poly_from_inv_mont(&mut acc);
        inv_ntt_to_std(&mut acc);
        poly_add_assign(&mut acc, &e1[i]);
        let mut c = 0;
        while c < N {
            comp[c] = compress_d(csubq_to_u16(acc[c]), DU);
            c += 1;
        }
        byte_encode_d(&comp, DU, &mut ct[i * u_stride..(i + 1) * u_stride]);
        i += 1;
    }

    // v = inv_ntt(t_hat^T * y_hat) + e2 + mu
    let mut v_acc = [0i16; N];
    i = 0;
    while i < K {
        poly_mul_acc_ntt(&mut v_acc, &t_hat[i], &y_hat[i]);
        i += 1;
    }
    poly_from_inv_mont(&mut v_acc);
    inv_ntt_to_std(&mut v_acc);
    poly_add_assign(&mut v_acc, &e2);

    let mut m_bits = [0u16; N];
    byte_decode_d(m, 1, &mut m_bits);
    let mut c = 0;
    while c < N {
        let mu = decompress_d(m_bits[c], 1) as i16;
        let v_c = barrett_reduce(v_acc[c] + mu);
        comp[c] = compress_d(csubq_to_u16(v_c), DV);
        c += 1;
    }
    byte_encode_d(&comp, DV, &mut ct[K * u_stride..]);

    // Zeroize secret randomness intermediates
    i = 0;
    while i < K {
        ct_zeroize_i16(&mut y_hat[i]);
        ct_zeroize_i16(&mut e1[i]);
        i += 1;
    }
    ct_zeroize_i16(&mut e2);
    ct_zeroize_i16(&mut acc);
    ct_zeroize_i16(&mut v_acc);
    crate::ct::ct_zeroize_u16(&mut m_bits);
    crate::ct::ct_zeroize_u16(&mut comp);
}

fn kpke_decrypt(dk_pke: &[u8; 384 * K], ct: &[u8; CT_BYTES], m_out: &mut [u8; 32]) {
    let u_stride = 32 * (DU as usize);
    let mut acc = [0i16; N];
    let mut u_raw = [0u16; N];
    let mut u_poly = [0i16; N];
    let mut s_hat = [0i16; N];

    let mut i = 0;
    while i < K {
        byte_decode_d(&ct[i * u_stride..(i + 1) * u_stride], DU, &mut u_raw);
        let mut c = 0;
        while c < N {
            u_poly[c] = decompress_d(u_raw[c], DU) as i16;
            c += 1;
        }
        ntt(&mut u_poly);
        byte_decode_12(dk_pke, i * 384, &mut s_hat);
        poly_mul_acc_ntt(&mut acc, &s_hat, &u_poly);
        i += 1;
    }
    poly_from_inv_mont(&mut acc);
    inv_ntt_to_std(&mut acc);

    let mut v_raw = [0u16; N];
    let mut v_poly = [0i16; N];
    byte_decode_d(&ct[K * u_stride..], DV, &mut v_raw);
    let mut c = 0;
    while c < N {
        v_poly[c] = decompress_d(v_raw[c], DV) as i16;
        c += 1;
    }

    let mut w = [0i16; N];
    poly_sub(&v_poly, &acc, &mut w);

    let mut m_bits = [0u16; N];
    c = 0;
    while c < N {
        m_bits[c] = compress_d(csubq_to_u16(w[c]), 1);
        c += 1;
    }
    byte_encode_d(&m_bits, 1, m_out);

    ct_zeroize_i16(&mut acc);
    ct_zeroize_i16(&mut u_poly);
    ct_zeroize_i16(&mut s_hat);
    ct_zeroize_i16(&mut v_poly);
    ct_zeroize_i16(&mut w);
    crate::ct::ct_zeroize_u16(&mut m_bits);
}

// ---------------------------------------------------------------------------
// ML-KEM-1024 Public API (FIPS 203 §6 & §7)
// ---------------------------------------------------------------------------

/// FIPS 203 §7.2 Encapsulation Key Check (length + modulus < Q on every 12-bit coeff).
pub fn validate_ek(ek: &[u8]) -> bool {
    if ek.len() != EK_BYTES {
        return false;
    }
    let mut bad: u32 = 0;
    let mut i = 0;
    while i < 384 * K {
        let b0 = ek[i] as u32;
        let b1 = ek[i + 1] as u32;
        let b2 = ek[i + 2] as u32;
        let c0 = b0 | ((b1 & 0x0F) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);
        // c0 >= Q iff ct_ult_u32(c0, Q) == 0
        bad |= crate::ct::ct_ult_u32(c0, Q as u32) ^ 1;
        bad |= crate::ct::ct_ult_u32(c1, Q as u32) ^ 1;
        i += 3;
    }
    bad == 0
}

/// FIPS 203 §7.3 Decapsulation Key Check (length + canonical ek coeffs + H(ek) hash check).
pub fn validate_dk(dk: &[u8]) -> bool {
    if dk.len() != DK_BYTES {
        return false;
    }
    let ek = &dk[384 * K..768 * K + 32];
    if !validate_ek(ek) {
        return false;
    }
    let expected_h = &dk[768 * K + 32..768 * K + 64];
    let h = sha3_256(ek);
    ct_eq(&h, expected_h) == 1
}

pub fn keygen_internal(d: &[u8; 32], z: &[u8; 32], ek: &mut [u8; EK_BYTES], dk: &mut [u8; DK_BYTES]) {
    let mut dk_pke = [0u8; 384 * K];
    kpke_keygen(d, ek, &mut dk_pke);
    let h = sha3_256(ek);

    copy_bytes(&mut dk[0..384 * K], &dk_pke);
    copy_bytes(&mut dk[384 * K..768 * K + 32], ek);
    copy_bytes(&mut dk[768 * K + 32..768 * K + 64], &h);
    copy_bytes(&mut dk[768 * K + 64..768 * K + 96], z);

    ct_zeroize(&mut dk_pke);
}

pub fn encaps_internal(
    ek: &[u8; EK_BYTES],
    m: &[u8; 32],
    ct: &mut [u8; CT_BYTES],
    ss: &mut [u8; SS_BYTES],
) -> bool {
    if !validate_ek(ek) {
        return false;
    }
    let mut mh = [0u8; 64];
    copy_bytes(&mut mh[..32], m);
    let h = sha3_256(ek);
    copy_bytes(&mut mh[32..64], &h);
    let mut kr = sha3_512(&mh);
    ct_zeroize(&mut mh);

    copy_bytes(ss, &kr[..32]);
    let mut r_seed = [0u8; 32];
    copy_bytes(&mut r_seed, &kr[32..64]);
    ct_zeroize(&mut kr);

    kpke_encrypt(ek, m, &r_seed, ct);
    ct_zeroize(&mut r_seed);
    true
}

/// FIPS 203 ML-KEM.Decaps_internal with constant-time FO implicit rejection.
pub fn decapsulate(ct: &[u8; CT_BYTES], dk: &[u8; DK_BYTES], ss_out: &mut [u8; SS_BYTES]) -> bool {
    if !validate_dk(dk) {
        return false;
    }
    let mut dk_pke = SecretBuf::<{ 384 * K }>::zeroed();
    let mut ek_pke = [0u8; EK_BYTES];
    let mut h = [0u8; 32];
    let mut z = SecretBuf::<32>::zeroed();
    copy_bytes(dk_pke.as_mut_slice(), &dk[0..384 * K]);
    copy_bytes(&mut ek_pke, &dk[384 * K..768 * K + 32]);
    copy_bytes(&mut h, &dk[768 * K + 32..768 * K + 64]);
    copy_bytes(z.as_mut_slice(), &dk[768 * K + 64..768 * K + 96]);

    let mut m_prime = SecretBuf::<32>::zeroed();
    kpke_decrypt(dk_pke.as_array(), ct, m_prime.as_mut_array());

    let mut mh = SecretBuf::<64>::zeroed();
    copy_bytes(&mut mh.as_mut_slice()[..32], m_prime.as_slice());
    copy_bytes(&mut mh.as_mut_slice()[32..64], &h);
    let kr_prime = SecretBuf::from_array(sha3_512(mh.as_slice()));

    let mut k_prime = SecretBuf::<32>::zeroed();
    let mut r_prime = SecretBuf::<32>::zeroed();
    copy_bytes(k_prime.as_mut_slice(), &kr_prime.as_slice()[..32]);
    copy_bytes(r_prime.as_mut_slice(), &kr_prime.as_slice()[32..64]);

    // K_bar = J(z || c) = SHAKE256(z || ct, 32)
    let mut k_bar = SecretBuf::<32>::zeroed();
    {
        let mut sp = Sponge::shake256();
        sp.absorb(z.as_slice());
        sp.absorb(ct);
        sp.finalize(0x1F);
        sp.squeeze(k_bar.as_mut_slice());
    }

    let mut c_prime = [0u8; CT_BYTES];
    kpke_encrypt(&ek_pke, m_prime.as_array(), r_prime.as_array(), &mut c_prime);

    let valid = ct_eq(ct, &c_prime);
    ct_select_bytes(valid, k_prime.as_slice(), k_bar.as_slice(), ss_out);

    ct_zeroize(&mut c_prime);
    true
}
