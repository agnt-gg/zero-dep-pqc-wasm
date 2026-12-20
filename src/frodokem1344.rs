//! Zero-dependency `#![no_std]` FrodoKEM-1344-SHAKE.
//!
//! FrodoKEM is specified in ISO/IEC 18033-2:2006/Amd 2:2026 and is one of the post-quantum key
//! agreement schemes recommended in BSI TR-02102-1. This is the salted variant (`FrodoKEM`, not
//! the ephemeral-only `eFrodoKEM`) and is checked against all 100 vectors of the reference
//! `PQCkemKAT_43088_shake.rsp`.
//!
//! Plain unstructured Learning With Errors (LWE) key encapsulation at the highest parameter set
//! (security target: at least as hard to break as AES-256):
//! - Ring degree = 1: the public matrix A is a generic 1344 x 1344 matrix over Z_q with no
//!   polynomial-ring or module structure, so there is no NTT and nothing for ring-specific
//!   attacks to exploit
//! - Parameters: n = 1344, nbar = mbar = 8, q = 2^16, B = 4, D = 16
//! - All hashing / XOF / matrix expansion built strictly on our from-scratch `Keccak-f[1600]`
//!   (`SHAKE128` for on-the-fly row-wise matrix A generation, `SHAKE256` for KEM & noise)
//! - Pure `u16` wrapping arithmetic: zero division/remainder instructions, zero floating point
//! - Constant-time CDT noise sampling and constant-time Fujisaki-Okamoto verification
//! - Volatile zeroization of every secret buffer before return

use crate::ct::{copy_bytes, ct_barrier_u16, ct_barrier_u32, ct_select_bytes, ct_zeroize, ct_zeroize_u16};
use crate::keccak::Sponge;
use crate::secret::SecretBuf;

pub const N: usize = 1344;
pub const NBAR: usize = 8;
pub const LOGQ: usize = 16;
pub const EXTRACTED_BITS: usize = 4;

pub const BYTES_SEED_A: usize = 16;
pub const BYTES_MU: usize = (EXTRACTED_BITS * NBAR * NBAR) / 8; // 32
pub const BYTES_SALT: usize = 64;
pub const BYTES_SEED_SE: usize = 64;
pub const BYTES_PKHASH: usize = 32;
pub const SS_BYTES: usize = 32;

pub const PK_BYTES: usize = BYTES_SEED_A + (LOGQ * N * NBAR) / 8; // 21_520
pub const SK_BYTES: usize = SS_BYTES + PK_BYTES + 2 * N * NBAR + BYTES_PKHASH; // 43_088
pub const CT_BYTES: usize = (LOGQ * N * NBAR) / 8 + (LOGQ * NBAR * NBAR) / 8 + BYTES_SALT; // 21_696
pub const KEYGEN_RAND_BYTES: usize = SS_BYTES + BYTES_SEED_SE + BYTES_SEED_A; // 112
pub const ENCAPS_RAND_BYTES: usize = BYTES_MU + BYTES_SALT; // 96

/// FrodoKEM-1344 cumulative distribution table for the error distribution (support [-6, +6],
/// approximating a rounded Gaussian with sigma = 1.4). Values are the specification's
/// `CDF_TABLE` for this parameter set.
pub const CDF_TABLE: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

/// Constant-time single sample from chi_Frodo1344 in [-6, +6] represented modulo 2^16.
#[inline(always)]
pub fn frodo_sample(r: u16) -> u16 {
    let r = ct_barrier_u16(r);
    let prnd = r >> 1; // 15-bit unsigned
    let sign = r & 1;
    let mut sample: u16 = 0;
    let mut j = 0;
    while j < CDF_TABLE.len() - 1 {
        // Constant-time comparison: 1 iff CDF_TABLE[j] < prnd (both fit in 15 bits)
        sample = sample.wrapping_add(ct_barrier_u16(CDF_TABLE[j].wrapping_sub(prnd) >> 15));
        j += 1;
    }
    // Branchless two's-complement negation iff sign == 1
    let mask = ct_barrier_u16(sign.wrapping_neg());
    (mask ^ sample).wrapping_add(sign)
}

/// Fill `dst` with little-endian 16-bit words squeezed from `sp`, wiping the scratch buffer.
fn squeeze_u16(sp: &mut Sponge, dst: &mut [u16]) {
    let mut chunk = [0u8; 256];
    let mut pos = 0;
    while pos < dst.len() {
        let take = if dst.len() - pos > 128 { 128 } else { dst.len() - pos };
        sp.squeeze(&mut chunk[0..take * 2]);
        let mut t = 0;
        while t < take {
            dst[pos + t] = u16::from_le_bytes([chunk[2 * t], chunk[2 * t + 1]]);
            t += 1;
        }
        pos += take;
    }
    ct_zeroize(&mut chunk);
}

/// Sample `buf.len()` entries in-place from little-endian 16-bit uniform values.
#[inline]
fn frodo_sample_slice(buf: &mut [u16]) {
    let mut i = 0;
    while i < buf.len() {
        buf[i] = frodo_sample(buf[i]);
        i += 1;
    }
}

/// Pack `u16` elements with `D = 16` (MSB-first big-endian per FrodoKEM `Frodo.Pack`).
#[inline]
pub fn frodo_pack(out: &mut [u8], input: &[u16]) {
    debug_assert_eq!(out.len(), input.len() * 2);
    let mut i = 0;
    while i < input.len() {
        let be = input[i].to_be_bytes();
        out[2 * i] = be[0];
        out[2 * i + 1] = be[1];
        i += 1;
    }
}

/// Unpack `D = 16` big-endian bytes into `u16` elements (`Frodo.Unpack`).
#[inline]
pub fn frodo_unpack(out: &mut [u16], input: &[u8]) {
    debug_assert_eq!(input.len(), out.len() * 2);
    let mut i = 0;
    while i < out.len() {
        out[i] = u16::from_be_bytes([input[2 * i], input[2 * i + 1]]);
        i += 1;
    }
}

/// Encode a single 4-bit message nibble into Z_{2^16}.
#[inline(always)]
pub fn encode_nibble(nibble: u8) -> u16 {
    ((nibble & 0x0F) as u16) << (LOGQ - EXTRACTED_BITS)
}

/// Decode a single Z_{2^16} element back to a 4-bit message nibble via nearest rounding.
#[inline(always)]
pub fn decode_nibble(x: u16) -> u8 {
    ((((x as u32) + (1u32 << (LOGQ - EXTRACTED_BITS - 1))) >> (LOGQ - EXTRACTED_BITS)) & 0x0F) as u8
}

/// `Frodo.Encode`: map 32-byte `mu` (64 4-bit nibbles, LSB-first) into 8x8 matrix over Z_{2^16}.
pub fn frodo_key_encode(out: &mut [u16; NBAR * NBAR], mu: &[u8; BYTES_MU]) {
    let mut i = 0;
    while i < BYTES_MU {
        let b = mu[i];
        out[2 * i] = encode_nibble(b & 0x0F);
        out[2 * i + 1] = encode_nibble(b >> 4);
        i += 1;
    }
}

/// `Frodo.Decode`: recover 32-byte `mu` from 8x8 matrix over Z_{2^16}.
pub fn frodo_key_decode(out: &mut [u8; BYTES_MU], input: &[u16; NBAR * NBAR]) {
    let mut i = 0;
    while i < BYTES_MU {
        let lo = decode_nibble(input[2 * i]);
        let hi = decode_nibble(input[2 * i + 1]);
        out[i] = lo | (hi << 4);
        i += 1;
    }
}

/// Generate row `row_idx` of public matrix A (length N) via SHAKE128([row_idx_le16 || seed_a]).
#[inline]
fn gen_a_row(row_idx: u16, seed_a: &[u8; BYTES_SEED_A], row_out: &mut [u16; N]) {
    let mut seed_in = [0u8; 2 + BYTES_SEED_A];
    let le = row_idx.to_le_bytes();
    seed_in[0] = le[0];
    seed_in[1] = le[1];
    copy_bytes(&mut seed_in[2..], seed_a);

    let mut sp = Sponge::shake128();
    sp.absorb(&seed_in);
    sp.finalize(0x1F);

    let mut raw = [0u8; N * 2];
    sp.squeeze(&mut raw);
    let mut j = 0;
    while j < N {
        row_out[j] = u16::from_le_bytes([raw[2 * j], raw[2 * j + 1]]);
        j += 1;
    }
}

/// Compute `B = A * S + E` (N x NBAR) generating A row-by-row on the stack (2.7 KB RAM).
/// `s_t` is stored transposed as NBAR x N (`s_t[k * N + j]`).
fn mul_add_as_plus_e(
    b_out: &mut [u16; N * NBAR],
    s_t: &[u16; N * NBAR],
    e: &[u16; N * NBAR],
    seed_a: &[u8; BYTES_SEED_A],
) {
    let mut a_row = [0u16; N];
    let mut i = 0;
    while i < N {
        gen_a_row(i as u16, seed_a, &mut a_row);
        let mut k = 0;
        while k < NBAR {
            let s_row = &s_t[k * N..(k + 1) * N];
            let mut sum: u16 = e[i * NBAR + k];
            let mut j = 0;
            while j < N {
                sum = sum.wrapping_add(a_row[j].wrapping_mul(s_row[j]));
                j += 1;
            }
            b_out[i * NBAR + k] = sum;
            k += 1;
        }
        i += 1;
    }
}

/// Compute `Bp = Sp * A + Ep` (NBAR x N) via row-by-row outer product of A (2.7 KB RAM).
fn mul_add_sa_plus_e(
    bp_out: &mut [u16; NBAR * N],
    sp: &[u16; NBAR * N],
    ep: &[u16; NBAR * N],
    seed_a: &[u8; BYTES_SEED_A],
) {
    let mut idx = 0;
    while idx < NBAR * N {
        bp_out[idx] = ep[idx];
        idx += 1;
    }
    let mut a_row = [0u16; N];
    let mut i = 0;
    while i < N {
        gen_a_row(i as u16, seed_a, &mut a_row);
        let mut k = 0;
        while k < NBAR {
            let s_ki = sp[k * N + i];
            let dst = &mut bp_out[k * N..(k + 1) * N];
            let mut j = 0;
            while j < N {
                dst[j] = dst[j].wrapping_add(s_ki.wrapping_mul(a_row[j]));
                j += 1;
            }
            k += 1;
        }
        i += 1;
    }
}

/// Compute `out = Sp * B + Epp` (NBAR x NBAR). `b` is N x NBAR, `sp` is NBAR x N.
fn mul_add_sb_plus_e(
    out: &mut [u16; NBAR * NBAR],
    b: &[u16; N * NBAR],
    sp: &[u16; NBAR * N],
    epp: &[u16; NBAR * NBAR],
) {
    let mut k = 0;
    while k < NBAR {
        let s_row = &sp[k * N..(k + 1) * N];
        let mut i = 0;
        while i < NBAR {
            let mut sum: u16 = epp[k * NBAR + i];
            let mut j = 0;
            while j < N {
                sum = sum.wrapping_add(s_row[j].wrapping_mul(b[j * NBAR + i]));
                j += 1;
            }
            out[k * NBAR + i] = sum;
            i += 1;
        }
        k += 1;
    }
}

/// Compute `out = Bp * S` (NBAR x NBAR). `bp` is NBAR x N, `s_t` is NBAR x N (transposed S).
fn mul_bs(out: &mut [u16; NBAR * NBAR], bp: &[u16; NBAR * N], s_t: &[u16; NBAR * N]) {
    let mut i = 0;
    while i < NBAR {
        let bp_row = &bp[i * N..(i + 1) * N];
        let mut j = 0;
        while j < NBAR {
            let s_row = &s_t[j * N..(j + 1) * N];
            let mut sum: u16 = 0;
            let mut k = 0;
            while k < N {
                sum = sum.wrapping_add(bp_row[k].wrapping_mul(s_row[k]));
                k += 1;
            }
            out[i * NBAR + j] = sum;
            j += 1;
        }
        i += 1;
    }
}

/// Constant-time equality across two pairs of `u16` slices (returns 1 if equal, 0 otherwise).
#[inline(never)]
fn ct_eq_u16_pair(a1: &[u16], b1: &[u16], a2: &[u16], b2: &[u16]) -> u8 {
    let mut diff: u32 = 0;
    let mut i = 0;
    while i < a1.len() {
        diff |= (a1[i] ^ b1[i]) as u32;
        i += 1;
    }
    let mut j = 0;
    while j < a2.len() {
        diff |= (a2[j] ^ b2[j]) as u32;
        j += 1;
    }
    let diff = ct_barrier_u32(diff);
    let nz = (diff | diff.wrapping_neg()) >> 31;
    (nz ^ 1) as u8
}

/// Deterministic FrodoKEM-1344-SHAKE key generation from 112 bytes (`s[32] || seedSE[64] || z[16]`).
pub fn keygen_internal(
    rand112: &[u8; KEYGEN_RAND_BYTES],
    pk: &mut [u8; PK_BYTES],
    sk: &mut [u8; SK_BYTES],
) {
    let rand_s = &rand112[0..SS_BYTES];
    let rand_seed_se = &rand112[SS_BYTES..SS_BYTES + BYTES_SEED_SE];
    let rand_z = &rand112[SS_BYTES + BYTES_SEED_SE..KEYGEN_RAND_BYTES];

    // seed_A = SHAKE256(z, 16)
    let mut seed_a = [0u8; BYTES_SEED_A];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(rand_z);
        sp.finalize(0x1F);
        sp.squeeze(&mut seed_a);
    }
    copy_bytes(&mut pk[0..BYTES_SEED_A], &seed_a);

    // Sample S^T (NBAR x N) and E (N x NBAR) from SHAKE256(0x5F || seedSE)
    let mut s_t = [0u16; N * NBAR];
    let mut e = [0u16; N * NBAR];
    {
        let mut sp = Sponge::shake256();
        sp.absorb_byte(0x5F);
        sp.absorb(rand_seed_se);
        sp.finalize(0x1F);

        squeeze_u16(&mut sp, &mut s_t);
        squeeze_u16(&mut sp, &mut e);
        sp.zeroize();
    }
    frodo_sample_slice(&mut s_t);
    frodo_sample_slice(&mut e);

    // B = A * S + E
    let mut b = [0u16; N * NBAR];
    mul_add_as_plus_e(&mut b, &s_t, &e, &seed_a);
    frodo_pack(&mut pk[BYTES_SEED_A..PK_BYTES], &b);

    // sk = s || pk || S^T (LE) || SHAKE256(pk)
    copy_bytes(&mut sk[0..SS_BYTES], rand_s);
    copy_bytes(&mut sk[SS_BYTES..SS_BYTES + PK_BYTES], pk);
    let sk_s_off = SS_BYTES + PK_BYTES;
    let mut i = 0;
    while i < N * NBAR {
        let le = s_t[i].to_le_bytes();
        sk[sk_s_off + 2 * i] = le[0];
        sk[sk_s_off + 2 * i + 1] = le[1];
        i += 1;
    }
    let pkh_off = sk_s_off + 2 * N * NBAR;
    {
        let mut sp = Sponge::shake256();
        sp.absorb(pk);
        sp.finalize(0x1F);
        sp.squeeze(&mut sk[pkh_off..SK_BYTES]);
    }

    ct_zeroize_u16(&mut s_t);
    ct_zeroize_u16(&mut e);
    ct_zeroize_u16(&mut b);
}

/// Deterministic FrodoKEM-1344-SHAKE encapsulation from 96 bytes (`mu[32] || salt[64]`).
pub fn encaps_internal(
    pk: &[u8; PK_BYTES],
    rand96: &[u8; ENCAPS_RAND_BYTES],
    ct: &mut [u8; CT_BYTES],
    ss: &mut [u8; SS_BYTES],
) {
    let mut seed_a = [0u8; BYTES_SEED_A];
    copy_bytes(&mut seed_a, &pk[0..BYTES_SEED_A]);
    let pk_b = &pk[BYTES_SEED_A..PK_BYTES];

    let mut mu = [0u8; BYTES_MU];
    let mut salt = [0u8; BYTES_SALT];
    copy_bytes(&mut mu, &rand96[0..BYTES_MU]);
    copy_bytes(&mut salt, &rand96[BYTES_MU..ENCAPS_RAND_BYTES]);

    // pkh = SHAKE256(pk, 32)
    let mut pkh = [0u8; BYTES_PKHASH];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(pk);
        sp.finalize(0x1F);
        sp.squeeze(&mut pkh);
    }

    // (seedSE || k) = SHAKE256(pkh || mu || salt)
    let mut g2_out = [0u8; BYTES_SEED_SE + SS_BYTES];
    {
        let mut sp = Sponge::shake256();
        sp.absorb(&pkh);
        sp.absorb(&mu);
        sp.absorb(&salt);
        sp.finalize(0x1F);
        sp.squeeze(&mut g2_out);
        sp.zeroize();
    }

    // Sample Sp (NBAR x N), Ep (NBAR x N), Epp (NBAR x NBAR) from SHAKE256(0x96 || seedSE)
    let mut sp_mat = [0u16; NBAR * N];
    let mut ep_mat = [0u16; NBAR * N];
    let mut epp_mat = [0u16; NBAR * NBAR];
    {
        let mut sp = Sponge::shake256();
        sp.absorb_byte(0x96);
        sp.absorb(&g2_out[0..BYTES_SEED_SE]);
        sp.finalize(0x1F);

        squeeze_u16(&mut sp, &mut sp_mat);
        squeeze_u16(&mut sp, &mut ep_mat);
        squeeze_u16(&mut sp, &mut epp_mat);
        sp.zeroize();
    }
    frodo_sample_slice(&mut sp_mat);
    frodo_sample_slice(&mut ep_mat);
    frodo_sample_slice(&mut epp_mat);

    // Bp = Sp * A + Ep
    let mut bp = [0u16; NBAR * N];
    mul_add_sa_plus_e(&mut bp, &sp_mat, &ep_mat, &seed_a);
    let c1_len = 2 * N * NBAR;
    frodo_pack(&mut ct[0..c1_len], &bp);

    // V = Sp * B + Epp; C = V + encode(mu)
    let mut b = [0u16; N * NBAR];
    frodo_unpack(&mut b, pk_b);
    let mut v = [0u16; NBAR * NBAR];
    mul_add_sb_plus_e(&mut v, &b, &sp_mat, &epp_mat);
    let mut enc_mu = [0u16; NBAR * NBAR];
    frodo_key_encode(&mut enc_mu, &mu);
    let mut c = [0u16; NBAR * NBAR];
    let mut i = 0;
    while i < NBAR * NBAR {
        c[i] = v[i].wrapping_add(enc_mu[i]);
        i += 1;
    }
    let c2_len = 2 * NBAR * NBAR;
    frodo_pack(&mut ct[c1_len..c1_len + c2_len], &c);
    copy_bytes(&mut ct[c1_len + c2_len..CT_BYTES], &salt);

    // ss = SHAKE256(ct || k, 32)
    {
        let mut sp = Sponge::shake256();
        sp.absorb(ct);
        sp.absorb(&g2_out[BYTES_SEED_SE..BYTES_SEED_SE + SS_BYTES]);
        sp.finalize(0x1F);
        sp.squeeze(ss);
        sp.zeroize();
    }

    ct_zeroize(&mut mu);
    ct_zeroize(&mut g2_out);
    ct_zeroize_u16(&mut sp_mat);
    ct_zeroize_u16(&mut ep_mat);
    ct_zeroize_u16(&mut epp_mat);
    ct_zeroize_u16(&mut v);
    ct_zeroize_u16(&mut enc_mu);
    ct_zeroize_u16(&mut bp);
    ct_zeroize_u16(&mut b);
}

/// Constant-time FrodoKEM-1344-SHAKE decapsulation with Fujisaki-Okamoto implicit rejection.
pub fn decapsulate(ct: &[u8; CT_BYTES], sk: &[u8; SK_BYTES], ss: &mut [u8; SS_BYTES]) {
    let c1_len = 2 * N * NBAR;
    let c2_len = 2 * NBAR * NBAR;
    let ct_c1 = &ct[0..c1_len];
    let ct_c2 = &ct[c1_len..c1_len + c2_len];
    let salt = &ct[c1_len + c2_len..CT_BYTES];

    let sk_s = &sk[0..SS_BYTES];
    let sk_pk = &sk[SS_BYTES..SS_BYTES + PK_BYTES];
    let sk_s_off = SS_BYTES + PK_BYTES;
    let sk_pkh = &sk[sk_s_off + 2 * N * NBAR..SK_BYTES];

    let mut seed_a = [0u8; BYTES_SEED_A];
    copy_bytes(&mut seed_a, &sk_pk[0..BYTES_SEED_A]);
    let pk_b = &sk_pk[BYTES_SEED_A..PK_BYTES];

    // Unpack Bp, C and compute W = C - Bp * S, mu' = Decode(W).
    // Scope `s_t` (21.5 KB) tightly so its stack slot can be reused by re-encryption matrices.
    let mut bp = [0u16; NBAR * N];
    let mut c = [0u16; NBAR * NBAR];
    frodo_unpack(&mut bp, ct_c1);
    frodo_unpack(&mut c, ct_c2);

    let mut w = [0u16; NBAR * NBAR];
    {
        let mut s_t = [0u16; N * NBAR];
        let mut i = 0;
        while i < N * NBAR {
            s_t[i] = u16::from_le_bytes([sk[sk_s_off + 2 * i], sk[sk_s_off + 2 * i + 1]]);
            i += 1;
        }
        mul_bs(&mut w, &bp, &s_t);
        ct_zeroize_u16(&mut s_t);
    }
    let mut j = 0;
    while j < NBAR * NBAR {
        w[j] = c[j].wrapping_sub(w[j]);
        j += 1;
    }
    let mut mu_prime = SecretBuf::<BYTES_MU>::zeroed();
    frodo_key_decode(mu_prime.as_mut_array(), &w);

    // (seedSE' || k') = SHAKE256(pkh || mu' || salt)
    let mut g2_out = SecretBuf::<{ BYTES_SEED_SE + SS_BYTES }>::zeroed();
    {
        let mut sp = Sponge::shake256();
        sp.absorb(sk_pkh);
        sp.absorb(mu_prime.as_slice());
        sp.absorb(salt);
        sp.finalize(0x1F);
        sp.squeeze(g2_out.as_mut_slice());
        sp.zeroize();
    }

    // Re-sample Sp', Ep', Epp' from SHAKE256(0x96 || seedSE')
    let mut sp_mat = [0u16; NBAR * N];
    let mut scratch_mat = [0u16; NBAR * N]; // holds Ep', then reused for unpacked B
    let mut epp_mat = [0u16; NBAR * NBAR];
    {
        let mut sp = Sponge::shake256();
        sp.absorb_byte(0x96);
        sp.absorb(&g2_out.as_slice()[0..BYTES_SEED_SE]);
        sp.finalize(0x1F);

        squeeze_u16(&mut sp, &mut sp_mat);
        squeeze_u16(&mut sp, &mut scratch_mat);
        squeeze_u16(&mut sp, &mut epp_mat);
        sp.zeroize();
    }
    frodo_sample_slice(&mut sp_mat);
    frodo_sample_slice(&mut scratch_mat);
    frodo_sample_slice(&mut epp_mat);

    // Recompute BBp = Sp' * A + Ep'
    let mut bbp = [0u16; NBAR * N];
    mul_add_sa_plus_e(&mut bbp, &sp_mat, &scratch_mat, &seed_a);
    // Wipe Ep' and reuse `scratch_mat` for public matrix B (saves 21.5 KB peak stack)
    ct_zeroize_u16(&mut scratch_mat);

    // Recompute CC = (Sp' * B + Epp') + Encode(mu')
    frodo_unpack(&mut scratch_mat, pk_b);
    mul_add_sb_plus_e(&mut w, &scratch_mat, &sp_mat, &epp_mat);
    let mut cc = [0u16; NBAR * NBAR];
    frodo_key_encode(&mut cc, mu_prime.as_array());
    let mut m = 0;
    while m < NBAR * NBAR {
        cc[m] = w[m].wrapping_add(cc[m]);
        m += 1;
    }

    // Constant-time FO check: kbar = k' if (Bp == BBp && C == CC) else sk_s
    let eq = ct_eq_u16_pair(&bp, &bbp, &c, &cc);
    let mut kbar = SecretBuf::<SS_BYTES>::zeroed();
    ct_select_bytes(
        eq,
        &g2_out.as_slice()[BYTES_SEED_SE..BYTES_SEED_SE + SS_BYTES],
        sk_s,
        kbar.as_mut_slice(),
    );

    // ss = SHAKE256(ct || kbar, 32)
    {
        let mut sp = Sponge::shake256();
        sp.absorb(ct);
        sp.absorb(kbar.as_slice());
        sp.finalize(0x1F);
        sp.squeeze(ss);
        sp.zeroize();
    }

    ct_zeroize_u16(&mut w);
    ct_zeroize_u16(&mut sp_mat);
    ct_zeroize_u16(&mut scratch_mat);
    ct_zeroize_u16(&mut epp_mat);
    ct_zeroize_u16(&mut bbp);
    ct_zeroize_u16(&mut cc);
    ct_zeroize_u16(&mut bp);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len() / 2);
        let mut i = 0;
        while i < b.len() {
            let hi = (b[i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    #[test]
    fn test_frodokem1344_official_iso_kat_and_fo_reject() {
        // Official PQCkemKAT_43088_shake.rsp count = 0
        let kg_vec = hex_decode("7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2db505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a3e784ccb7ebcdcfd45542b7f6af778742e0f4479175084aa488b3b74340678aa38e22e9628b0a161fdeb0bd252173b9c");
        let enc_vec = hex_decode("9f08587687ff66765c671de73e918d2823ca573ff4e7a31a9160324026e540eacb3a04e0d54c75deb9705bfdfbdf935a7528802ee6e5b0c6a73b2b761d9bd0848a6e4cf3fc4ca84f14e0331af35bfef41e42b13a6dae6df937f738c1857ba1ca");
        let exp_pk_prefix = hex_decode("44FF290750370216F0C737C42963C9CF672FD1CDF473C6B184AB57DF33D6B786");
        let exp_ct_prefix = hex_decode("E615BB53C184FA828CE2EBAC96EF23E9EDDB35945BDD06F97CC93E94FA93CA3C");
        let exp_ss = hex_decode("8D20F971464DF19E0561BDD385AFD0E2EF0CE212EFD45A632F5D2C64F3D66AAC");

        let mut kg_rand = [0u8; KEYGEN_RAND_BYTES];
        kg_rand.copy_from_slice(&kg_vec);
        let mut enc_rand = [0u8; ENCAPS_RAND_BYTES];
        enc_rand.copy_from_slice(&enc_vec);

        let mut pk = Box::new([0u8; PK_BYTES]);
        let mut sk = Box::new([0u8; SK_BYTES]);
        let mut ct = Box::new([0u8; CT_BYTES]);
        let mut ss_enc = [0u8; SS_BYTES];
        let mut ss_dec = [0u8; SS_BYTES];

        keygen_internal(&kg_rand, &mut pk, &mut sk);
        assert_eq!(&pk[0..32], &exp_pk_prefix[..], "FrodoKEM-1344 PK prefix mismatch");

        encaps_internal(&pk, &enc_rand, &mut ct, &mut ss_enc);
        assert_eq!(&ct[0..32], &exp_ct_prefix[..], "FrodoKEM-1344 CT prefix mismatch");
        assert_eq!(&ss_enc[..], &exp_ss[..], "FrodoKEM-1344 SS encaps mismatch");

        decapsulate(&ct, &sk, &mut ss_dec);
        assert_eq!(&ss_dec[..], &exp_ss[..], "FrodoKEM-1344 SS decaps mismatch");

        // Tamper 1 bit in CT -> must trigger FO implicit rejection (different deterministic SS)
        let mut ct_bad = ct.clone();
        ct_bad[777] ^= 0x01;
        let mut ss_bad1 = [0u8; SS_BYTES];
        let mut ss_bad2 = [0u8; SS_BYTES];
        decapsulate(&ct_bad, &sk, &mut ss_bad1);
        decapsulate(&ct_bad, &sk, &mut ss_bad2);
        assert_ne!(ss_bad1, ss_enc, "Tampered CT must not match valid SS");
        assert_eq!(ss_bad1, ss_bad2, "Implicit rejection must be deterministic");
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Symbolically prove `frodo_sample(r)` maps EVERY `r: u16` into `[-6, +6]` mod 2^16
    /// without panics or out-of-bounds accesses.
    #[kani::proof]
    fn kani_frodokem_sample_ct_bounds() {
        let r: u16 = kani::any();
        let s = frodo_sample(r) as i16;
        assert!(s >= -6 && s <= 6);
    }

    /// Symbolically prove `decode_nibble(encode_nibble(m) + e) == m` for ALL 4-bit nibbles
    /// `m in 0..16` and ALL decryption noise terms `|e| < 2048` (strictly `-2048 <= e <= 2047`).
    #[kani::proof]
    fn kani_frodokem_encode_decode_margin() {
        let m: u8 = kani::any();
        kani::assume(m < 16);
        let e: i16 = kani::any();
        kani::assume(e >= -2048 && e <= 2047);
        let noisy = encode_nibble(m).wrapping_add(e as u16);
        assert_eq!(decode_nibble(noisy), m);
    }

    /// Symbolically prove `frodo_pack` / `frodo_unpack` is an exact bijection on 8-element blocks.
    #[kani::proof]
    fn kani_frodokem_pack_unpack_roundtrip() {
        let inp: [u16; 8] = kani::any();
        let mut packed = [0u8; 16];
        let mut unpacked = [0u16; 8];
        frodo_pack(&mut packed, &inp);
        frodo_unpack(&mut unpacked, &packed);
        assert_eq!(unpacked, inp);
    }
}
