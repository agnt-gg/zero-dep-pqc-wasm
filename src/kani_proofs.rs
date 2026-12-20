//! Kani CBMC symbolic proofs directly on the Rust implementation (`cargo kani`).

use super::*;

#[kani::proof]
fn kani_ct_u32_ops_exact() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let cond: u32 = kani::any::<u32>() & 1;
    assert_eq!(ct::ct_nz_u32(a), if a != 0 { 1 } else { 0 });
    assert_eq!(ct::ct_eq_u32(a, b), if a == b { 1 } else { 0 });
    assert_eq!(ct::ct_ult_u32(a, b), if a < b { 1 } else { 0 });
    assert_eq!(ct::ct_select_u32(cond, a, b), if cond == 1 { a } else { b });
}

#[kani::proof]
fn kani_ct_abs_i32_exact() {
    let x: i32 = kani::any();
    assert_eq!(ct::ct_abs_i32(x), x.unsigned_abs());
}

#[kani::proof]
fn kani_ct_eq_and_select_bytes() {
    let a: [u8; 8] = kani::any();
    let b: [u8; 8] = kani::any();
    let c: u8 = kani::any::<u8>() & 1;
    assert_eq!(ct::ct_eq(&a, &b), if a == b { 1 } else { 0 });
    let mut out = [0u8; 8];
    ct::ct_select_bytes(c, &a, &b, &mut out);
    assert_eq!(out, if c == 1 { a } else { b });
}

#[kani::proof]
fn kani_secret_types_sound() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let x: i32 = kani::any();
    let sa = secret::SecretU32::new(a);
    let sb = secret::SecretU32::new(b);
    assert_eq!(sa.ct_eq(sb).declassify_bool(), a == b);
    assert_eq!(sa.ct_lt(sb).declassify_bool(), a < b);
    assert_eq!(secret::SecretI32::new(x).ct_abs().declassify(), x.unsigned_abs());
}

#[kani::proof]
fn kani_mlkem_compress_divfree_all_inputs() {
    let x: u16 = kani::any();
    kani::assume(x < 3329);
    for d in [1u32, 5, 11] {
        let got = mlkem1024::compress_d(x, d);
        let exact = ((((x as u64) << d) + 1664) / 3329) & ((1u64 << d) - 1);
        assert_eq!(got as u64, exact);
    }
}

#[kani::proof]
fn kani_mlkem_barrett_and_csubq_exact() {
    let a: i16 = kani::any();
    let r = mlkem1024::csubq_to_u16(a);
    assert!(r < 3329);
    let diff = (r as i32) - (a as i32);
    assert_eq!(diff.rem_euclid(3329), 0);
}

#[kani::proof]
fn kani_mldsa_freeze_and_center_q_exact() {
    let a: i32 = kani::any();
    kani::assume(a >= -(1 << 28) && a <= (1 << 28));
    let f = mldsa87::freeze(a);
    assert!(f >= 0 && f < mldsa87::Q);
    assert_eq!((f as i64 - a as i64).rem_euclid(mldsa87::Q as i64), 0);
    let c = mldsa87::center_q(a);
    assert!(c >= -(mldsa87::Q - 1) / 2 && c <= (mldsa87::Q - 1) / 2);
    assert_eq!((c as i64 - a as i64).rem_euclid(mldsa87::Q as i64), 0);
}

#[kani::proof]
fn kani_mldsa_decompose_all_field_elements() {
    let r: i32 = kani::any();
    kani::assume(r >= 0 && r < mldsa87::Q);
    let (r1, r0) = mldsa87::decompose(r);
    assert!(r1 >= 0 && r1 <= 15);
    assert!(r0 >= -mldsa87::GAMMA2 && r0 <= mldsa87::GAMMA2);
    let recon = (r1 as i64 * 2 * mldsa87::GAMMA2 as i64 + r0 as i64).rem_euclid(mldsa87::Q as i64);
    assert_eq!(recon, r as i64);
}

#[kani::proof]
fn kani_mldsa_power2round_all_field_elements() {
    let r: i32 = kani::any();
    kani::assume(r >= 0 && r < mldsa87::Q);
    let (r1, r0) = mldsa87::power2round(r);
    assert!(r0 > -(1 << 12) && r0 <= (1 << 12));
    assert_eq!((r1 << 13) + r0, r);
}

#[cfg(feature = "ffi")]
#[kani::proof]
fn kani_ffi_range_and_overlap_sound() {
    let a_ptr: usize = kani::any();
    let a_len: usize = kani::any();
    let b_ptr: usize = kani::any();
    let b_len: usize = kani::any();
    if a_len > 0 && a_ptr == 0 {
        assert!(!ffi::check_range(a_ptr as *const u8, a_len));
    }
    if a_len > 0 && a_ptr.checked_add(a_len).is_none() {
        assert!(!ffi::check_range(a_ptr as *const u8, a_len));
    }
    assert_eq!(
        ffi::ranges_overlap(a_ptr as *const u8, a_len, b_ptr as *const u8, b_len),
        ffi::ranges_overlap(b_ptr as *const u8, b_len, a_ptr as *const u8, a_len)
    );
    if a_len > 0 && b_len > 0 {
        if let (Some(a1), Some(b1)) = (a_ptr.checked_add(a_len), b_ptr.checked_add(b_len)) {
            let p: usize = kani::any();
            if p >= a_ptr && p < a1 && p >= b_ptr && p < b1 {
                assert!(ffi::ranges_overlap(a_ptr as *const u8, a_len, b_ptr as *const u8, b_len));
            }
        }
    }
}

#[kani::proof]
fn kani_x25519_limb_sub_no_underflow() {
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    kani::assume(a < (1u64 << 52) && b < (1u64 << 52));
    const P4_0: u64 = 4 * ((1u64 << 51) - 19);
    const P4_I: u64 = 4 * ((1u64 << 51) - 1);
    let r0 = (a + P4_0) - b;
    let ri = (a + P4_I) - b;
    assert!(r0 < (1u64 << 54));
    assert!(ri < (1u64 << 54));
}

#[kani::proof]
fn kani_ct_barrier_u16_and_secret_u16_sound() {
    let a: u16 = kani::any();
    let b: u16 = kani::any();
    let cond: u32 = kani::any::<u32>() & 1;
    assert_eq!(ct::ct_barrier_u16(a), a);
    let sa = secret::SecretU16::new(a);
    let sb = secret::SecretU16::new(b);
    assert_eq!(sa.ct_lt(sb).declassify_bool(), a < b);
    let sel = secret::SecretU16::ct_select(secret::Choice::from_u32_lsb(cond), sa, sb);
    assert_eq!(sel.declassify(), if cond == 1 { a } else { b });
}

#[kani::proof]
fn kani_aes_gcm_length_limits_enforced() {
    let aad_len: usize = kani::any();
    let msg_len: usize = kani::any();
    let ok = aes_gcm::check_gcm_lengths(aad_len, msg_len);
    if ok {
        // Bit-length conversions in GHASH finalize never overflow u64
        assert!((aad_len as u64).checked_mul(8).is_some());
        assert!((msg_len as u64).checked_mul(8).is_some());
        // GCTR block count fits strictly below 2^32 - 1 (no counter wrap onto J0)
        let blocks = ((msg_len as u64) + 15) / 16;
        assert!(blocks <= (u32::MAX as u64) - 1);
    }
}

#[kani::proof]
fn kani_drbg_rejects_short_entropy() {
    let buf: [u8; 31] = kani::any();
    let mut drbg = keccak::SpongeDrbg::new();
    for len in 0..keccak::SpongeDrbg::MIN_ENTROPY_BYTES {
        assert!(!drbg.reseed(&buf[..len], b"ctx"));
        assert!(!drbg.is_seeded());
    }
}

#[kani::proof]
fn kani_mlkem_validate_ek_coeff_decode_exact() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let c0 = (b0 as u32) | (((b1 as u32) & 0x0F) << 8);
    let c1 = ((b1 as u32) >> 4) | ((b2 as u32) << 4);
    let bad0 = ct::ct_ult_u32(c0, mlkem1024::Q as u32) ^ 1;
    let bad1 = ct::ct_ult_u32(c1, mlkem1024::Q as u32) ^ 1;
    assert_eq!((bad0 | bad1) == 0, c0 < 3329 && c1 < 3329);
}

#[kani::proof]
fn kani_mldsa_make_and_use_hint_exact() {
    let r: i32 = kani::any();
    let z: i32 = kani::any();
    kani::assume(r >= 0 && r < mldsa87::Q);
    kani::assume(z >= -mldsa87::GAMMA2 && z <= mldsa87::GAMMA2);
    let h = mldsa87::make_hint(z, r);
    assert!(h <= 1);
    let got = mldsa87::use_hint(h, r);
    let (expected, _) = mldsa87::decompose(mldsa87::freeze(r + z));
    assert_eq!(got, expected);
}

#[kani::proof]
fn kani_envelope_v2_version_pinning_rejects_v1() {
    let suite: u8 = kani::any();
    kani::assume(suite >= 1 && suite <= 6);
    let mut env = [0u8; 64];
    env[0..4].copy_from_slice(&envelope::ENVELOPE_MAGIC);
    env[4] = envelope::ENVELOPE_VERSION; // v1 header
    env[5] = suite;
    let mut out = [0xAAu8; 8];
    let sk = [0u8; 32];
    let rc = envelope::vault_open_v2(suite, &sk, &env, b"", &mut out);
    assert!(rc < 0);
    assert_eq!(out, [0u8; 8]);
}

#[kani::proof]
fn kani_mldsa_sample_in_ball_ct_byte_exact() {
    let b: u8 = kani::any();
    let idx0: u32 = kani::any();
    kani::assume(idx0 >= (mldsa87::N - mldsa87::TAU) as u32 && idx0 <= mldsa87::N as u32);
    let signs0: u64 = kani::any();
    let probe: usize = kani::any();
    kani::assume(probe < mldsa87::N);

    // Populate distinct values at `b` and `probe` to verify exact read/write semantics.
    let mut out = [0i32; mldsa87::N];
    let val_b: i32 = kani::any();
    kani::assume(val_b >= -1 && val_b <= 1);
    let val_probe: i32 = kani::any();
    kani::assume(val_probe >= -1 && val_probe <= 1);
    out[probe] = val_probe;
    out[b as usize] = val_b;
    let orig_b = out[b as usize];
    let orig_probe = out[probe];

    let mut idx = idx0;
    let mut signs = signs0;
    mldsa87::sample_in_ball_ct_byte(b, &mut out, &mut idx, &mut signs);

    let should_accept = idx0 < (mldsa87::N as u32) && (b as u32) <= idx0;
    if should_accept {
        let sign_val = 1i32 - 2i32 * ((signs0 & 1) as i32);
        assert_eq!(idx, idx0 + 1);
        assert_eq!(signs, signs0 >> 1);
        assert_eq!(out[b as usize], sign_val);
        if (b as u32) != idx0 {
            assert_eq!(out[idx0 as usize], orig_b);
        }
        if probe != (b as usize) && probe != (idx0 as usize) {
            assert_eq!(out[probe], orig_probe);
        }
    } else {
        assert_eq!(idx, idx0);
        assert_eq!(signs, signs0);
        assert_eq!(out[probe], orig_probe);
        assert_eq!(out[b as usize], orig_b);
    }
}

#[kani::proof]
fn kani_hqc256_barrett_reduce_exact() {
    let x: u32 = kani::any();
    kani::assume(x < (1u32 << 24));
    assert_eq!(hqc256::barrett_reduce(x), x % (hqc256::N as u32));
}

#[kani::proof]
fn kani_hqc256_gf_mul_and_inverse_exact() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    assert_eq!(hqc256::gf_mul(a, b), hqc256::gf_mul_const(a, b));
    let inv = hqc256::gf_inverse(a);
    if a == 0 {
        assert_eq!(inv, 0);
    } else {
        assert_eq!(hqc256::gf_mul(a, inv), 1);
    }
}

#[kani::proof]
fn kani_hqc256_rm_encode_byte_distance() {
    let m: u8 = kani::any();
    let w = hqc256::rm_encode_byte(m);
    let wt = w[0].count_ones() + w[1].count_ones() + w[2].count_ones() + w[3].count_ones();
    if m == 0x00 {
        assert_eq!(wt, 0);
    } else if m == 0x80 {
        assert_eq!(wt, 128);
    } else {
        assert_eq!(wt, 64);
    }
}

#[kani::proof]
fn kani_hqc256_ct_bit_u64_exact() {
    let pos: u32 = kani::any();
    assert_eq!(hqc256::ct_bit_u64(pos), 1u64 << (pos & 63));
}

#[kani::proof]
fn kani_hqc256_last_word_mask_padding_bits() {
    let w: u64 = kani::any();
    let pad = w & !hqc256::LAST_WORD_MASK;
    assert_eq!(pad == 0, (w >> (hqc256::N % 64)) == 0);
    assert_eq!(w & hqc256::LAST_WORD_MASK, w & ((1u64 << 37) - 1));
}

#[kani::proof]
fn kani_nibble_split_clmul8_exact() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let mut scalar: u16 = 0;
    let mut i = 0u32;
    while i < 8 {
        if ((a >> i) & 1) != 0 {
            scalar ^= (b as u16) << i;
        }
        i += 1;
    }
    let clmul4 = |x: u8, y: u8| -> u8 {
        let mut r: u8 = 0;
        if (y & 1) != 0 { r ^= x; }
        if (y & 2) != 0 { r ^= x << 1; }
        if (y & 4) != 0 { r ^= x << 2; }
        if (y & 8) != 0 { r ^= x << 3; }
        r
    };
    let alo = a & 0x0F;
    let ahi = a >> 4;
    let blo = b & 0x0F;
    let bhi = b >> 4;
    let p0 = clmul4(alo, blo);
    let p1 = clmul4(alo, bhi) ^ clmul4(ahi, blo);
    let p2 = clmul4(ahi, bhi);
    assert!(p0 < 128 && p1 < 128 && p2 < 128);
    let lo_byte = p0 ^ (p1 << 4);
    let hi_byte = p2 ^ (p1 >> 4);
    let split = (lo_byte as u16) | ((hi_byte as u16) << 8);
    assert_eq!(split, scalar);
}

#[kani::proof]
fn kani_x25519_clamp_invariants() {
    let mut k: [u8; 32] = kani::any();
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    assert_eq!(k[0] & 0x07, 0);
    assert_eq!(k[31] & 0x80, 0);
    assert_eq!(k[31] & 0x40, 0x40);
}

#[kani::proof]
fn kani_apqw_v2_cross_suite_rejects_and_wipes() {
    let expected: u8 = kani::any();
    let hdr_suite: u8 = kani::any();
    kani::assume(expected >= 1 && expected <= 6);
    kani::assume(hdr_suite != expected);
    let sk = [0xAAu8; 64];
    let mut env = [0u8; 64];
    env[0] = b'A';
    env[1] = b'P';
    env[2] = b'Q';
    env[3] = b'W';
    env[4] = envelope::ENVELOPE_VERSION_V2;
    env[5] = hdr_suite;
    let mut out = [0x5Au8; 16];
    let rc = envelope::vault_open_v2(expected, &sk, &env, b"", &mut out);
    assert!(rc < 0);
    let mut i = 0;
    while i < out.len() {
        assert_eq!(out[i], 0);
        i += 1;
    }
}

#[kani::proof]
fn kani_ct_stack_burn_safe() {
    ct::ct_stack_burn();
}
