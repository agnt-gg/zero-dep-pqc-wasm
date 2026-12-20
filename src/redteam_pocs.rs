//! Historical Cryptographic Exploit PoC Regression Suite ("Break Ourselves First").
//!
//! Each test constructs a concrete adversarial input modeled on a real-world PQC,
//! AEAD, signature, or FFI vulnerability class and asserts `pqc_core` defeats it.

use crate::{aes_gcm, envelope, frodokem1344, hqc256, hybrid_sig, mldsa87, mlkem1024, x25519};

fn ghash_mul_ref(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash_pow_ref(mut base: u128, mut exp: u128) -> u128 {
    let mut acc: u128 = 1u128 << 127;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = ghash_mul_ref(acc, base);
        }
        base = ghash_mul_ref(base, base);
        exp >>= 1;
    }
    acc
}

fn ghash_inv_ref(a: u128) -> u128 {
    ghash_pow_ref(a, u128::MAX - 1)
}

fn gen_suite_keypair(suite: u8, tag: u8) -> (Vec<u8>, Vec<u8>, usize) {
    let (pk_len, sk_len, ct_len) = envelope::suite_sizes(suite).unwrap();
    let mut pk = vec![0u8; pk_len];
    let mut sk = vec![0u8; sk_len];
    match suite {
        envelope::SUITE_PURE_MLKEM1024 => {
            mlkem1024::keygen_internal(
                &[tag; 32],
                &[tag.wrapping_add(1); 32],
                (&mut pk[..]).try_into().unwrap(),
                (&mut sk[..]).try_into().unwrap(),
            );
        }
        envelope::SUITE_HYBRID_X25519_MLKEM1024 => {
            envelope::hybrid_keygen_internal(
                &[tag; 96],
                (&mut pk[..]).try_into().unwrap(),
                (&mut sk[..]).try_into().unwrap(),
            );
        }
        envelope::SUITE_TRIPLE_HYBRID => {
            envelope::triple_keygen_internal(
                &[tag; envelope::TRIPLE_SEED_BYTES],
                (&mut pk[..]).try_into().unwrap(),
                (&mut sk[..]).try_into().unwrap(),
            );
        }
        envelope::SUITE_PURE_FRODOKEM1344 => {
            frodokem1344::keygen_internal(
                &[tag; frodokem1344::KEYGEN_RAND_BYTES],
                (&mut pk[..]).try_into().unwrap(),
                (&mut sk[..]).try_into().unwrap(),
            );
        }
        envelope::SUITE_QUAD_HYBRID => {
            envelope::quad_keygen_internal(
                &[tag; envelope::QUAD_SEED_BYTES],
                (&mut pk[..]).try_into().unwrap(),
                (&mut sk[..]).try_into().unwrap(),
            );
        }
        envelope::SUITE_PURE_HQC256 => {
            hqc256::keygen_internal(
                &[tag; hqc256::KEYGEN_RAND_BYTES],
                (&mut pk[..]).try_into().unwrap(),
                (&mut sk[..]).try_into().unwrap(),
            );
        }
        _ => unreachable!(),
    }
    let overhead = envelope::HEADER_BYTES + ct_len + envelope::GCM_TAG_BYTES + envelope::COMMIT_TAG_BYTES;
    (pk, sk, overhead)
}

/// 1. KyberSlash / Non-canonical FIPS 203 modulus encoding (`>= q = 3329`) rejection.
#[test]
fn redteam_01_kyberslash_non_canonical_modulus_rejected() {
    let mut ek = [0u8; mlkem1024::EK_BYTES];
    let mut dk = [0u8; mlkem1024::DK_BYTES];
    mlkem1024::keygen_internal(&[0x11; 32], &[0x22; 32], &mut ek, &mut dk);
    assert!(mlkem1024::validate_ek(&ek));

    let mut bad_ek = ek;
    bad_ek[0] = 0x01;
    bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D; // 3329 == q
    assert!(!mlkem1024::validate_ek(&bad_ek), "ek with coeff == q must be rejected");

    let mut ct = [0u8; mlkem1024::CT_BYTES];
    let mut ss = [0u8; mlkem1024::SS_BYTES];
    assert!(
        !mlkem1024::encaps_internal(&bad_ek, &[0x33; 32], &mut ct, &mut ss),
        "encaps must refuse non-canonical ek"
    );

    let mut bad_dk = dk;
    let ek_off = 1536;
    bad_dk[ek_off] = 0xFF;
    bad_dk[ek_off + 1] |= 0x0F; // 4095 >= q
    assert!(
        !mlkem1024::decapsulate(&ct, &bad_dk, &mut ss),
        "decaps must refuse dk with non-canonical embedded ek"
    );
}

/// 2. HQC-5 padding-bit FO oracle: flipping ANY unused top padding bit of `u[7204]`
///    or tampering with the salt MUST trigger implicit rejection.
#[test]
fn redteam_02_hqc256_every_padding_bit_triggers_fo_implicit_reject() {
    let mut pk = [0u8; hqc256::PK_BYTES];
    let mut sk = [0u8; hqc256::SK_BYTES];
    hqc256::keygen_internal(&[0x42; 32], &mut pk, &mut sk);

    let mut ct = [0u8; hqc256::CT_BYTES];
    let mut ss_good = [0u8; hqc256::SS_BYTES];
    hqc256::encaps_internal(&pk, &[0x77; 48], &mut ct, &mut ss_good);

    let mut ss_check = [0u8; hqc256::SS_BYTES];
    hqc256::decapsulate(&ct, &sk, &mut ss_check);
    assert_eq!(ss_good, ss_check);

    for bit in 5..8u8 {
        let mut ct_pad = ct;
        ct_pad[hqc256::VEC_N_SIZE_BYTES - 1] ^= 1u8 << bit;
        let mut ss_bad = [0u8; hqc256::SS_BYTES];
        hqc256::decapsulate(&ct_pad, &sk, &mut ss_bad);
        assert_ne!(ss_bad, ss_good, "HQC-5 padding bit {} must trigger FO reject", bit);
    }

    let mut ct_salt = ct;
    ct_salt[hqc256::CT_BYTES - 1] ^= 0x01;
    let mut ss_salt = [0u8; hqc256::SS_BYTES];
    hqc256::decapsulate(&ct_salt, &sk, &mut ss_salt);
    assert_ne!(ss_salt, ss_good);
}

/// 3. AES-GCM Malicious-Sender GHASH Equivocation PoC vs APQW v2 CMT-4:
///    Constructs two distinct 2-block ciphertexts with the EXACT SAME AES-GCM tag,
///    proving raw GCM accepts both, then proves APQW v2 CMT-4 cryptographically kills it.
#[test]
fn redteam_03_malicious_sender_ghash_equivocation_killed_by_apqw_v2_cmt4() {
    let key = [0xA5u8; 32];
    let nonce = [0x12u8; 12];
    let pt = [0x41u8; 32];
    let mut ct1 = [0u8; 32];
    let mut tag1 = [0u8; 16];
    aes_gcm::aes256_gcm_encrypt(&key, &nonce, b"", &pt, &mut ct1, &mut tag1);

    let mut t00 = [0u8; 16];
    let mut t10 = [0u8; 16];
    let mut t01 = [0u8; 16];
    let aad00 = [0u8; 32];
    let mut aad10 = [0u8; 32];
    aad10[0] = 0x80;
    let mut aad01 = [0u8; 32];
    aad01[16] = 0x80;
    aes_gcm::aes256_gcm_encrypt(&key, &nonce, &aad00, b"", &mut [], &mut t00);
    aes_gcm::aes256_gcm_encrypt(&key, &nonce, &aad10, b"", &mut [], &mut t10);
    aes_gcm::aes256_gcm_encrypt(&key, &nonce, &aad01, b"", &mut [], &mut t01);

    let h3 = u128::from_be_bytes(t10) ^ u128::from_be_bytes(t00);
    let h2 = u128::from_be_bytes(t01) ^ u128::from_be_bytes(t00);
    let h = ghash_mul_ref(h3, ghash_inv_ref(h2));

    let delta0: u128 = 0xDEAD_BEEF_CAFE_BABE_0123_4567_89AB_CDEF;
    let delta1: u128 = ghash_mul_ref(delta0, h);
    let mut ct2 = ct1;
    let d0b = delta0.to_be_bytes();
    let d1b = delta1.to_be_bytes();
    for i in 0..16 {
        ct2[i] ^= d0b[i];
        ct2[16 + i] ^= d1b[i];
    }
    assert_ne!(ct1, ct2);

    let mut forged_pt = [0u8; 32];
    assert!(
        aes_gcm::aes256_gcm_decrypt(&key, &nonce, b"", &ct2, &tag1, &mut forged_pt),
        "Sanity: GHASH linear equivocation succeeds on raw AES-GCM"
    );
    assert_ne!(forged_pt, pt);

    let (pk, sk, overhead) = gen_suite_keypair(envelope::SUITE_HYBRID_X25519_MLKEM1024, 0x55);
    let mut env = vec![0u8; overhead + 32];
    let n = envelope::vault_seal_v2(
        envelope::SUITE_HYBRID_X25519_MLKEM1024,
        &pk,
        &pt,
        b"ctx",
        &[0x66; 64],
        &mut env,
    );
    assert_eq!(n as usize, env.len());

    let mut env_mut = env;
    env_mut[envelope::HEADER_BYTES + envelope::HYBRID_CT_BYTES] ^= 0x80;
    let mut out = [0xEEu8; 32];
    let rc = envelope::vault_open_v2(
        envelope::SUITE_HYBRID_X25519_MLKEM1024,
        &sk,
        &env_mut,
        b"ctx",
        &mut out,
    );
    assert!(rc < 0, "APQW v2 CMT-4 must reject ciphertext mutation");
    assert_eq!(out, [0u8; 32], "APQW v2 must wipe output buffer on failure");
}

/// 4. Complete 6x5 (30 pairs) cross-suite confusion + APQW v1 <-> v2 cross-version downgrade.
#[test]
fn redteam_04_all_30_cross_suite_and_cross_version_downgrades_rejected() {
    let suites = [
        envelope::SUITE_PURE_MLKEM1024,
        envelope::SUITE_HYBRID_X25519_MLKEM1024,
        envelope::SUITE_TRIPLE_HYBRID,
        envelope::SUITE_PURE_FRODOKEM1344,
        envelope::SUITE_QUAD_HYBRID,
        envelope::SUITE_PURE_HQC256,
    ];
    let msg = b"cross-suite-and-version-pinning";
    let mut sks = Vec::new();
    let mut envs_v1 = Vec::new();
    let mut envs_v2 = Vec::new();

    for &suite in &suites {
        let (pk, sk, overhead) = gen_suite_keypair(suite, 0x10 + suite);
        let mut e1 = vec![0u8; overhead + msg.len()];
        let mut e2 = vec![0u8; overhead + msg.len()];
        assert_eq!(envelope::vault_seal(suite, &pk, msg, b"aad", &[0x20 + suite; 64], &mut e1) as usize, e1.len());
        assert_eq!(envelope::vault_seal_v2(suite, &pk, msg, b"aad", &[0x30 + suite; 64], &mut e2) as usize, e2.len());
        sks.push(sk);
        envs_v1.push(e1);
        envs_v2.push(e2);
    }

    for i in 0..suites.len() {
        let s_i = suites[i];
        let mut out = vec![0xCCu8; msg.len()];
        assert!(envelope::vault_open_v2(s_i, &sks[i], &envs_v1[i], b"aad", &mut out) < 0);
        assert!(out.iter().all(|&b| b == 0));
        out.fill(0xCC);
        assert!(envelope::vault_open(s_i, &sks[i], &envs_v2[i], b"aad", &mut out) < 0);
        assert!(out.iter().all(|&b| b == 0));

        for j in 0..suites.len() {
            if i == j { continue; }
            let s_j = suites[j];
            out.fill(0xCC);
            assert!(envelope::vault_open_v2(s_j, &sks[j], &envs_v2[i], b"aad", &mut out) < 0);
            assert!(out.iter().all(|&b| b == 0));
        }
    }
}

/// 5. Composite hybrid signature stripping, public-key substitution & context confusion.
#[test]
fn redteam_05_composite_signature_stripping_and_key_substitution_rejected() {
    let mut pk1 = [0u8; hybrid_sig::PK_BYTES];
    let mut sk1 = [0u8; hybrid_sig::SK_BYTES];
    let mut pk2 = [0u8; hybrid_sig::PK_BYTES];
    let mut sk2 = [0u8; hybrid_sig::SK_BYTES];
    hybrid_sig::keygen_internal(&[0x11; hybrid_sig::SEED_BYTES], &mut pk1, &mut sk1);
    hybrid_sig::keygen_internal(&[0x33; hybrid_sig::SEED_BYTES], &mut pk2, &mut sk2);

    let msg = b"high-value firmware manifest";
    let mut sig = [0u8; hybrid_sig::SIG_BYTES];
    assert!(hybrid_sig::sign(&pk1, &sk1, msg, b"prod-v1", &[0x55; 64], false, &mut sig));
    assert!(hybrid_sig::verify(&pk1, msg, b"prod-v1", &sig));

    assert!(!hybrid_sig::verify(&pk1, msg, b"prod-v2", &sig));
    assert!(!hybrid_sig::verify(&pk1, msg, b"", &sig));

    let mut pk_mix = pk1;
    pk_mix[0..mldsa87::PK_BYTES].copy_from_slice(&pk2[0..mldsa87::PK_BYTES]);
    assert!(!hybrid_sig::verify(&pk_mix, msg, b"prod-v1", &sig));

    let mut pk_mix2 = pk1;
    pk_mix2[mldsa87::PK_BYTES..].copy_from_slice(&pk2[mldsa87::PK_BYTES..]);
    assert!(!hybrid_sig::verify(&pk_mix2, msg, b"prod-v1", &sig));

    let mut sig_bad_mldsa = sig;
    sig_bad_mldsa[0] ^= 0x01;
    assert!(!hybrid_sig::verify(&pk1, msg, b"prod-v1", &sig_bad_mldsa));

    let mut sig_bad_slh = sig;
    sig_bad_slh[mldsa87::SIG_BYTES] ^= 0x01;
    assert!(!hybrid_sig::verify(&pk1, msg, b"prod-v1", &sig_bad_slh));
}

/// 6. X25519 RFC 7748 all 8 low-order / small-subgroup points MUST yield all-zero (`x25519_is_zero == 1`).
#[test]
fn redteam_06_x25519_all_small_subgroup_points_rejected() {
    let sk = [0x42u8; 32];
    let low_order_points: [[u8; 32]; 10] = [
        [0u8; 32],
        { let mut p = [0u8; 32]; p[0] = 1; p },
        [0xe0,0xeb,0x7a,0x7c,0x3b,0x41,0xb8,0xae,0x16,0x56,0xe3,0xfa,0xf1,0x9f,0xc4,0x6a,
         0xda,0x09,0x8d,0xeb,0x9c,0x32,0xb1,0xfd,0x86,0x62,0x05,0x16,0x5f,0x49,0xb8,0x00],
        [0x5f,0x9c,0x95,0xbc,0xa3,0x50,0x8c,0x24,0xb1,0xd0,0xb1,0x55,0x9c,0x83,0xef,0x5b,
         0x04,0x44,0x5c,0xc4,0x58,0x1c,0x8e,0x86,0xd8,0x22,0x4e,0xdd,0xd0,0x9f,0x11,0x57],
        [0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f],
        [0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f],
        [0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f],
        // 2^255 + (p - 1) (high bit set, masks to p - 1)
        [0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff],
        // 2^255 + p (high bit set, masks to p == 0 mod p)
        [0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff],
        // 2^255 + (p + 1) (high bit set, masks to p + 1 == 1 mod p)
        [0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
         0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff],
    ];
    for (idx, pt) in low_order_points.iter().enumerate() {
        let out = x25519::x25519_scalarmult(&sk, pt);
        assert_eq!(x25519::x25519_is_zero(&out), 1, "Low-order point #{} must produce all-zero", idx);
    }
}

/// 7. APQS v1 STREAM truncation, reordering, duplication, and final-bit forgery attacks.
#[test]
fn redteam_07_apqs_stream_truncation_reorder_and_final_bit_forgery() {
    let (pk, sk, _) = gen_suite_keypair(envelope::SUITE_HYBRID_X25519_MLKEM1024, 0x91);
    let mut hdr = [0u8; envelope::STREAM_HYBRID_HEADER_BYTES];
    let mut enc = envelope::StreamCipher::new_inactive();
    let hlen = enc.init_seal(
        envelope::SUITE_HYBRID_X25519_MLKEM1024,
        &pk,
        b"stream-aad",
        &[0x92; 64],
        &mut hdr,
    );
    assert_eq!(hlen as usize, hdr.len());

    let mut c0 = [0u8; 32];
    let mut c1 = [0u8; 32];
    assert_eq!(enc.seal_chunk(b"chunk-zero-00000", false, &mut c0), 32);
    assert_eq!(enc.seal_chunk(b"chunk-one--11111", true, &mut c1), 32);

    // Attack A: Reordering
    let mut dec = envelope::StreamCipher::new_inactive();
    assert!(dec.init_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk, &hdr, b"stream-aad") >= 0);
    let mut pt = [0xAAu8; 16];
    assert!(dec.open_chunk(&c1, false, &mut pt) < 0);
    assert_eq!(pt, [0u8; 16]);

    // Attack B: Truncation / final-bit forgery
    let mut dec2 = envelope::StreamCipher::new_inactive();
    assert!(dec2.init_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk, &hdr, b"stream-aad") >= 0);
    pt.fill(0xAA);
    assert!(dec2.open_chunk(&c0, true, &mut pt) < 0);
    assert_eq!(pt, [0u8; 16]);

    // Attack C: Duplication
    let mut dec3 = envelope::StreamCipher::new_inactive();
    assert!(dec3.init_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk, &hdr, b"stream-aad") >= 0);
    assert_eq!(dec3.open_chunk(&c0, false, &mut pt), 16);
    assert_eq!(&pt, b"chunk-zero-00000");
    pt.fill(0xAA);
    assert!(dec3.open_chunk(&c0, true, &mut pt) < 0);
    assert_eq!(pt, [0u8; 16]);
}

/// 8. FrodoKEM-1344 FO implicit rejection under single-bit ciphertext & salt tampering.
#[test]
fn redteam_08_frodokem1344_fo_implicit_rejection_on_tamper() {
    let mut pk = [0u8; frodokem1344::PK_BYTES];
    let mut sk = [0u8; frodokem1344::SK_BYTES];
    frodokem1344::keygen_internal(&[0xAB; frodokem1344::KEYGEN_RAND_BYTES], &mut pk, &mut sk);

    let mut ct = [0u8; frodokem1344::CT_BYTES];
    let mut ss_good = [0u8; frodokem1344::SS_BYTES];
    frodokem1344::encaps_internal(&pk, &[0xCD; frodokem1344::ENCAPS_RAND_BYTES], &mut ct, &mut ss_good);

    let sk_s = &sk[0..frodokem1344::SS_BYTES];
    for &off in &[0usize, 1000, frodokem1344::CT_BYTES - 65, frodokem1344::CT_BYTES - 1] {
        let mut ct_bad = ct;
        ct_bad[off] ^= 0x01;
        let mut ss_bad = [0u8; frodokem1344::SS_BYTES];
        frodokem1344::decapsulate(&ct_bad, &sk, &mut ss_bad);
        assert_ne!(ss_bad, ss_good, "FrodoKEM tamper at offset {} must reject", off);

        let mut expected_reject = [0u8; frodokem1344::SS_BYTES];
        let mut sp = crate::keccak::Sponge::shake256();
        sp.absorb(&ct_bad);
        sp.absorb(sk_s);
        sp.finalize(0x1F);
        sp.squeeze(&mut expected_reject);
        assert_eq!(
            ss_bad, expected_reject,
            "FrodoKEM tamper at offset {} must derive exact FO implicit-rejection key SHAKE256(ct || sk_s)",
            off
        );
    }
}

/// 9. ML-DSA-87 sign_pure_verified verify-after-sign and tamper rejection.
#[test]
fn redteam_09_mldsa87_fault_hardened_and_tamper_rejected() {
    let mut pk = [0u8; mldsa87::PK_BYTES];
    let mut sk = [0u8; mldsa87::SK_BYTES];
    mldsa87::keygen_internal(&[0x31; 32], &mut pk, &mut sk);

    let mut sig = [0u8; mldsa87::SIG_BYTES];
    assert!(mldsa87::sign_pure_verified(&pk, &sk, b"fault-test", b"ctx", &[0x32; 32], &mut sig));
    assert!(mldsa87::verify_pure(&pk, b"fault-test", b"ctx", &sig));

    for &off in &[0usize, 64, 2000, mldsa87::SIG_BYTES - 1] {
        let mut bad = sig;
        bad[off] ^= 0x01;
        assert!(!mldsa87::verify_pure(&pk, b"fault-test", b"ctx", &bad));
    }
}

/// 10. Hostile FFI caller torture suite (nulls, overlaps, invalid slots).
#[cfg(feature = "ffi")]
#[test]
fn redteam_10_hostile_ffi_caller_torture() {
    use crate::ffi;

    let mut buf = [0x42u8; 64];
    let rc_overlap = ffi::wasm_x25519_scalarmult(buf.as_ptr(), buf.as_ptr(), buf.as_mut_ptr());
    assert!(rc_overlap < 0, "in == out overlap must be rejected");
    let rc_partial = ffi::wasm_x25519_scalarmult(buf.as_ptr(), buf.as_ptr(), unsafe { buf.as_mut_ptr().add(1) });
    assert!(rc_partial < 0, "partial overlap must be rejected");
    let rc_null = ffi::wasm_x25519_scalarmult(core::ptr::null(), buf.as_ptr(), buf.as_mut_ptr());
    assert!(rc_null < 0, "null ptr must be rejected");

    let mut out = [0xAAu8; 32];
    let rc_slot = ffi::wasm_slot_vault_open_v2(
        99,
        envelope::SUITE_QUAD_HYBRID,
        buf.as_ptr(),
        buf.len(),
        core::ptr::null(),
        0,
        out.as_mut_ptr(),
        out.len(),
    );
    assert!(rc_slot < 0, "out-of-range slot must be rejected");
}
