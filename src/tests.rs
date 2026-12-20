//! Unit and integration tests (`cargo test` and `cargo +nightly miri test`).

use super::*;

#[cfg(feature = "ffi")]
static SLOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn test_rigidity_all_eight_pillars() {
    let mask = rigidity::verify_parameter_rigidity();
    assert_eq!(mask, 0xff, "All 8 parameter rigidity pillars must pass");
}

#[test]
fn test_exhaustive_mlkem_compress_division_free() {
    for d in [1u32, 5, 11] {
        for x in 0u16..3329 {
            let got = mlkem1024::compress_d(x, d);
            let exact = ((((x as u64) << d) + 1664) / 3329) & ((1u64 << d) - 1);
            assert_eq!(got as u64, exact, "compress_d mismatch at x={x}, d={d}");
        }
    }
}

#[test]
fn test_exhaustive_mldsa_decompose_division_free() {
    let q = mldsa87::Q;
    let g2 = mldsa87::GAMMA2;
    for r in 0..q {
        let (r1, r0) = mldsa87::decompose(r);
        let mut r0_ref = r % (2 * g2);
        if r0_ref > g2 {
            r0_ref -= 2 * g2;
        }
        let r1_ref = if r - r0_ref == q - 1 {
            r0_ref -= 1;
            0
        } else {
            (r - r0_ref) / (2 * g2)
        };
        assert_eq!((r1, r0), (r1_ref, r0_ref), "decompose mismatch at r={r}");
    }
}

#[test]
fn test_mldsa87_fault_hardened_and_vault_e2e() {
    let seed = [0x5Au8; 32];
    let mut pk = [0u8; mldsa87::PK_BYTES];
    let mut sk = [0u8; mldsa87::SK_BYTES];
    mldsa87::keygen_internal(&seed, &mut pk, &mut sk);
    let mut sig = [0u8; mldsa87::SIG_BYTES];
    assert!(mldsa87::sign_pure_verified(&pk, &sk, b"state-level", b"ctx", &[0u8; 32], &mut sig));
    assert!(mldsa87::verify_pure(&pk, b"state-level", b"ctx", &sig));
    sig[100] ^= 1;
    assert!(!mldsa87::verify_pure(&pk, b"state-level", b"ctx", &sig));
}

#[test]
fn test_mlkem_validate_dk_rejects_corrupt_ek_modulus() {
    let mut ek = [0u8; mlkem1024::EK_BYTES];
    let mut dk = [0u8; mlkem1024::DK_BYTES];
    mlkem1024::keygen_internal(&[0x11u8; 32], &[0x22u8; 32], &mut ek, &mut dk);
    assert!(mlkem1024::validate_dk(&dk));
    // Set first 12-bit coefficient of embedded ek to 4095 (>= 3329) AND recompute H(ek)
    let ek_off = 384 * mlkem1024::K;
    dk[ek_off] = 0xFF;
    dk[ek_off + 1] |= 0x0F;
    let forged_h = keccak::sha3_256(&dk[ek_off..ek_off + mlkem1024::EK_BYTES]);
    ct::copy_bytes(&mut dk[ek_off + mlkem1024::EK_BYTES..ek_off + mlkem1024::EK_BYTES + 32], &forged_h);
    // Must STILL be rejected because embedded ek has coefficient >= Q
    assert!(!mlkem1024::validate_dk(&dk));
}

#[test]
fn test_sponge_drbg_ratchet_and_determinism() {
    let mut d1 = keccak::SpongeDrbg::new();
    let mut d2 = keccak::SpongeDrbg::new();
    assert!(!d1.generate(&[], &mut [0u8; 32]));
    d1.reseed(b"os-entropy-32-bytes-0123456789ab", b"domain-A");
    d2.reseed(b"os-entropy-32-bytes-0123456789ab", b"domain-A");
    let mut o1 = [0u8; 64];
    let mut o2 = [0u8; 64];
    let mut o3 = [0u8; 64];
    assert!(d1.generate(b"hedge", &mut o1));
    assert!(d2.generate(b"hedge", &mut o2));
    assert_eq!(o1, o2);
    assert!(d1.generate(b"hedge", &mut o3));
    assert_ne!(o1, o3);
}

#[test]
fn test_aes256_gcm_roundtrip_and_tamper() {
    let key = [0x42u8; 32];
    let iv = [0x11u8; 12];
    let aad = b"header";
    let pt = b"secret post-quantum payload";
    let mut ct = [0u8; 27];
    let mut tag = [0u8; 16];
    assert!(aes_gcm::aes256_gcm_encrypt(&key, &iv, aad, pt, &mut ct, &mut tag));
    let mut out = [0u8; 27];
    assert!(aes_gcm::aes256_gcm_decrypt(&key, &iv, aad, &ct, &tag, &mut out));
    assert_eq!(&out, pt);
    tag[0] ^= 1;
    assert!(!aes_gcm::aes256_gcm_decrypt(&key, &iv, aad, &ct, &tag, &mut out));
    assert_eq!(out, [0u8; 27]);
}

#[test]
fn test_vault_suites_3_and_4_triple_and_unstructured_frodo() {
    // Suite 3: Conservative Triple-Hybrid (X25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE)
    let mut t_pk = Box::new([0u8; envelope::TRIPLE_PK_BYTES]);
    let mut t_sk = Box::new([0u8; envelope::TRIPLE_SK_BYTES]);
    envelope::triple_keygen_internal(&[0x5Au8; envelope::TRIPLE_SEED_BYTES], &mut t_pk, &mut t_sk);
    let msg = b"triple-hybrid surviving elliptic-curve AND structured-lattice breaks";
    let aad = b"suite3-aad";
    let mut env = vec![0u8; envelope::TRIPLE_CT_BYTES + 256];
    let n = envelope::vault_seal(envelope::SUITE_TRIPLE_HYBRID, &t_pk[..], msg, aad, &[0xA5u8; 64], &mut env);
    assert!(n > 0);
    let env_len = n as usize;
    let mut out = vec![0u8; 128];
    let dec = envelope::vault_open(envelope::SUITE_TRIPLE_HYBRID, &t_sk[..], &env[..env_len], aad, &mut out);
    assert_eq!(dec as usize, msg.len());
    assert_eq!(&out[..msg.len()], msg);

    // Tamper 1 bit in FrodoKEM portion of Suite 3 ciphertext -> opaque ERR_AUTH_FAILED + zeroized out
    let mut bad = env[..env_len].to_vec();
    bad[envelope::HEADER_BYTES + envelope::HYBRID_CT_BYTES + 42] ^= 0x04;
    let rc_bad = envelope::vault_open(envelope::SUITE_TRIPLE_HYBRID, &t_sk[..], &bad, aad, &mut out);
    assert_eq!(rc_bad, envelope::ERR_AUTH_FAILED);
    assert!(out.iter().all(|&b| b == 0));

    // Suite 4: Zero-Ring / Zero-EC Pure Unstructured FrodoKEM-1344-SHAKE (single-shot + APQS stream)
    let mut f_pk = Box::new([0u8; frodokem1344::PK_BYTES]);
    let mut f_sk = Box::new([0u8; frodokem1344::SK_BYTES]);
    frodokem1344::keygen_internal(&[0x3Cu8; frodokem1344::KEYGEN_RAND_BYTES], &mut f_pk, &mut f_sk);
    let n4 = envelope::vault_seal(envelope::SUITE_PURE_FRODOKEM1344, &f_pk[..], msg, aad, &[0xC3u8; 64], &mut env);
    assert!(n4 > 0);
    let dec4 = envelope::vault_open(envelope::SUITE_PURE_FRODOKEM1344, &f_sk[..], &env[..n4 as usize], aad, &mut out);
    assert_eq!(dec4 as usize, msg.len());
    assert_eq!(&out[..msg.len()], msg);

    // APQS streaming with Suite 4
    let mut sealer = envelope::StreamCipher::new_inactive();
    let mut opener = envelope::StreamCipher::new_inactive();
    let mut hdr = vec![0u8; envelope::STREAM_FRODO_HEADER_BYTES];
    let hlen = sealer.init_seal(envelope::SUITE_PURE_FRODOKEM1344, &f_pk[..], aad, &[0x71u8; 64], &mut hdr);
    assert_eq!(hlen as usize, envelope::STREAM_FRODO_HEADER_BYTES);
    let mut c1 = vec![0u8; 64];
    let mut c2 = vec![0u8; 64];
    let l1 = sealer.seal_chunk(b"chunk-one-", false, &mut c1);
    let l2 = sealer.seal_chunk(b"chunk-two!", true, &mut c2);
    assert!(l1 > 0 && l2 > 0);
    assert_eq!(opener.init_open(envelope::SUITE_PURE_FRODOKEM1344, &f_sk[..], &hdr, aad), 0);
    let mut p1 = vec![0u8; 32];
    let mut p2 = vec![0u8; 32];
    let pl1 = opener.open_chunk(&c1[..l1 as usize], false, &mut p1);
    let pl2 = opener.open_chunk(&c2[..l2 as usize], true, &mut p2);
    assert_eq!(&p1[..pl1 as usize], b"chunk-one-");
    assert_eq!(&p2[..pl2 as usize], b"chunk-two!");
}

#[test]
fn test_triple_hybrid_rejects_tamper_in_every_component_and_suite_confusion() {
    let mut pk = Box::new([0u8; envelope::TRIPLE_PK_BYTES]);
    let mut sk = Box::new([0u8; envelope::TRIPLE_SK_BYTES]);
    envelope::triple_keygen_internal(&[0x17u8; envelope::TRIPLE_SEED_BYTES], &mut pk, &mut sk);
    let msg = b"every component is bound into the derived key";
    let mut env = vec![0u8; envelope::TRIPLE_CT_BYTES + 256];
    let n = envelope::vault_seal(envelope::SUITE_TRIPLE_HYBRID, &pk[..], msg, b"aad", &[0x29u8; 64], &mut env);
    assert!(n > 0);
    let env = &env[..n as usize];
    let mut out = vec![0xEEu8; 128];

    // One flipped bit in the X25519 share, the ML-KEM ciphertext, the FrodoKEM ciphertext,
    // the AEAD body, the GCM tag and the commitment tag must each be rejected identically.
    let offsets = [
        envelope::HEADER_BYTES + 3,
        envelope::HEADER_BYTES + 32 + 500,
        envelope::HEADER_BYTES + envelope::HYBRID_CT_BYTES + 9_000,
        envelope::HEADER_BYTES + envelope::TRIPLE_CT_BYTES + 1,
        env.len() - envelope::COMMIT_TAG_BYTES - 1,
        env.len() - 1,
    ];
    for &off in &offsets {
        let mut bad = env.to_vec();
        bad[off] ^= 0x80;
        let rc = envelope::vault_open(envelope::SUITE_TRIPLE_HYBRID, &sk[..], &bad, b"aad", &mut out);
        assert_eq!(rc, envelope::ERR_AUTH_FAILED, "tamper at offset {off} not rejected");
        assert!(out.iter().all(|&b| b == 0), "output not wiped after tamper at {off}");
        out.fill(0xEE);
    }

    // The suite byte is authenticated: an envelope cannot be reinterpreted as another suite.
    let mut relabelled = env.to_vec();
    relabelled[5] = envelope::SUITE_PURE_FRODOKEM1344;
    assert!(envelope::vault_open(envelope::SUITE_TRIPLE_HYBRID, &sk[..], &relabelled, b"aad", &mut out) < 0);
    assert!(envelope::vault_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk[..], env, b"aad", &mut out) < 0);
    assert!(envelope::vault_open(0, &sk[..], env, b"aad", &mut out) < 0);
    assert!(envelope::vault_open(5, &sk[..], env, b"aad", &mut out) < 0);

    // Wrong associated data and a different recipient key are rejected.
    assert_eq!(
        envelope::vault_open(envelope::SUITE_TRIPLE_HYBRID, &sk[..], env, b"AAD", &mut out),
        envelope::ERR_AUTH_FAILED
    );
    let mut pk2 = Box::new([0u8; envelope::TRIPLE_PK_BYTES]);
    let mut sk2 = Box::new([0u8; envelope::TRIPLE_SK_BYTES]);
    envelope::triple_keygen_internal(&[0x18u8; envelope::TRIPLE_SEED_BYTES], &mut pk2, &mut sk2);
    assert_eq!(
        envelope::vault_open(envelope::SUITE_TRIPLE_HYBRID, &sk2[..], env, b"aad", &mut out),
        envelope::ERR_AUTH_FAILED
    );

    // Sealing is deterministic in (key, message, aad, randomness) and sensitive to the randomness.
    let mut env_b = vec![0u8; envelope::TRIPLE_CT_BYTES + 256];
    let mut env_c = vec![0u8; envelope::TRIPLE_CT_BYTES + 256];
    let nb = envelope::vault_seal(envelope::SUITE_TRIPLE_HYBRID, &pk[..], msg, b"aad", &[0x29u8; 64], &mut env_b);
    let nc = envelope::vault_seal(envelope::SUITE_TRIPLE_HYBRID, &pk[..], msg, b"aad", &[0x2Au8; 64], &mut env_c);
    assert_eq!(&env_b[..nb as usize], env);
    assert_ne!(&env_c[..nc as usize], env);
}

#[test]
fn test_frodokem1344_building_blocks() {
    // Sampler: every 16-bit input maps into [-6, 6], and the sign bit mirrors the magnitude.
    let mut r: u32 = 0;
    while r <= 0xFFFF {
        let s = frodokem1344::frodo_sample(r as u16) as i16;
        assert!((-6..=6).contains(&s));
        let mirrored = frodokem1344::frodo_sample((r as u16) ^ 1) as i16;
        assert_eq!(s, -mirrored);
        r += 1;
    }
    // Encode / decode tolerates every error strictly inside the rounding interval.
    for m in 0u8..16 {
        for e in [-2048i32, -1, 0, 1, 2047] {
            let noisy = frodokem1344::encode_nibble(m).wrapping_add(e as u16);
            assert_eq!(frodokem1344::decode_nibble(noisy), m);
        }
        let just_outside = frodokem1344::encode_nibble(m).wrapping_add(2048);
        assert_ne!(frodokem1344::decode_nibble(just_outside), m);
    }
    // Pack / unpack are inverse and big-endian.
    let words = [0x0102u16, 0xFFFE, 0x8000, 0x0001];
    let mut bytes = [0u8; 8];
    frodokem1344::frodo_pack(&mut bytes, &words);
    assert_eq!(bytes, [0x01, 0x02, 0xFF, 0xFE, 0x80, 0x00, 0x00, 0x01]);
    let mut back = [0u16; 4];
    frodokem1344::frodo_unpack(&mut back, &bytes);
    assert_eq!(back, words);
}

#[cfg(feature = "ffi")]
#[test]
fn test_ffi_slots_hold_suite_3_and_4_keys() {
    let _guard = SLOT_TEST_LOCK.lock().unwrap();
    let pt = b"sealed to an opaque slot";
    let mut dec = [0u8; 64];
    for &(suite, seed_len, pk_len) in &[
        (envelope::SUITE_TRIPLE_HYBRID, envelope::TRIPLE_SEED_BYTES, envelope::TRIPLE_PK_BYTES),
        (envelope::SUITE_PURE_FRODOKEM1344, frodokem1344::KEYGEN_RAND_BYTES, frodokem1344::PK_BYTES),
    ] {
        let seed = vec![0x61u8; seed_len];
        let mut pk = vec![0u8; pk_len];
        // A seed of the wrong length is refused before anything is written.
        assert_eq!(wasm_slot_keygen_vault_v2(3, suite, seed.as_ptr(), 96, pk.as_mut_ptr(), pk.len()), -1);
        assert_eq!(
            wasm_slot_keygen_vault_v2(3, suite, seed.as_ptr(), seed.len(), pk.as_mut_ptr(), pk.len()),
            pk_len as i32
        );
        let mut env = vec![0u8; envelope::TRIPLE_CT_BYTES + 256];
        let n = envelope::vault_seal(suite, &pk, pt, b"ctx", &[0x52u8; 64], &mut env);
        assert!(n > 0);
        assert_eq!(
            wasm_slot_vault_open(3, suite, env.as_ptr(), n as usize, b"ctx".as_ptr(), 3, dec.as_mut_ptr(), dec.len()),
            pt.len() as i32
        );
        assert_eq!(&dec[..pt.len()], pt);
        // A slot only opens envelopes of the suite it was generated for.
        let other = if suite == envelope::SUITE_TRIPLE_HYBRID {
            envelope::SUITE_PURE_FRODOKEM1344
        } else {
            envelope::SUITE_TRIPLE_HYBRID
        };
        assert_eq!(
            wasm_slot_vault_open(3, other, env.as_ptr(), n as usize, b"ctx".as_ptr(), 3, dec.as_mut_ptr(), dec.len()),
            ERR_INVALID_SLOT
        );
        assert_eq!(wasm_slot_destroy(3), 0);
        assert_eq!(
            wasm_slot_vault_open(3, suite, env.as_ptr(), n as usize, b"ctx".as_ptr(), 3, dec.as_mut_ptr(), dec.len()),
            ERR_INVALID_SLOT
        );
    }
}

#[test]
fn test_vault_opaque_auth_error_codes() {
    let mut pk = [0u8; envelope::HYBRID_PK_BYTES];
    let mut sk = [0u8; envelope::HYBRID_SK_BYTES];
    envelope::hybrid_keygen_internal(&[0x33u8; 96], &mut pk, &mut sk);
    let mut env = [0u8; 2048];
    let len = envelope::vault_seal(
        envelope::SUITE_HYBRID_X25519_MLKEM1024,
        &pk,
        b"hello opaque errors",
        b"aad",
        &[0x77u8; 64],
        &mut env,
    );
    assert!(len > 0);
    let env_len = len as usize;
    let mut out = [0u8; 64];

    // 1. Low-order X25519 ephemeral key (all zeros)
    let mut bad_x = env;
    for b in &mut bad_x[envelope::HEADER_BYTES..envelope::HEADER_BYTES + 32] {
        *b = 0;
    }
    let rc1 = envelope::vault_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk, &bad_x[..env_len], b"aad", &mut out);

    // 2. Tampered commitment tag
    let mut bad_commit = env;
    bad_commit[env_len - 1] ^= 1;
    let rc2 = envelope::vault_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk, &bad_commit[..env_len], b"aad", &mut out);

    // 3. Tampered ciphertext body
    let mut bad_ct = env;
    bad_ct[envelope::HEADER_BYTES + envelope::HYBRID_CT_BYTES] ^= 1;
    let rc3 = envelope::vault_open(envelope::SUITE_HYBRID_X25519_MLKEM1024, &sk, &bad_ct[..env_len], b"aad", &mut out);

    assert_eq!(rc1, envelope::ERR_AUTH_FAILED);
    assert_eq!(rc2, envelope::ERR_AUTH_FAILED);
    assert_eq!(rc3, envelope::ERR_AUTH_FAILED);
}

#[test]
fn test_apqs_stream_roundtrip_and_reorder_rejection() {
    for &suite in &[envelope::SUITE_PURE_MLKEM1024, envelope::SUITE_HYBRID_X25519_MLKEM1024] {
        let mut pk = [0u8; envelope::HYBRID_PK_BYTES];
        let mut sk = [0u8; envelope::HYBRID_SK_BYTES];
        let (pk_slice, sk_slice): (&[u8], &[u8]) = if suite == envelope::SUITE_PURE_MLKEM1024 {
            let mut ek = [0u8; mlkem1024::EK_BYTES];
            let mut dk = [0u8; mlkem1024::DK_BYTES];
            mlkem1024::keygen_internal(&[0x12u8; 32], &[0x34u8; 32], &mut ek, &mut dk);
            pk[..mlkem1024::EK_BYTES].copy_from_slice(&ek);
            sk[..mlkem1024::DK_BYTES].copy_from_slice(&dk);
            (&pk[..mlkem1024::EK_BYTES], &sk[..mlkem1024::DK_BYTES])
        } else {
            envelope::hybrid_keygen_internal(&[0x56u8; 96], &mut pk, &mut sk);
            (&pk[..], &sk[..])
        };

        let mut seal = envelope::StreamCipher::new_inactive();
        let mut hdr = [0u8; envelope::STREAM_HYBRID_HEADER_BYTES];
        let hdr_len = seal.init_seal(suite, pk_slice, b"file-aad", &[0x99u8; 64], &mut hdr);
        assert!(hdr_len > 0);

        let mut c0 = [0u8; 64];
        let mut c1 = [0u8; 64];
        let n0 = seal.seal_chunk(b"chunk-zero-payload", false, &mut c0);
        let n1 = seal.seal_chunk(b"chunk-one-final!", true, &mut c1);
        assert_eq!(n0, (18 + 16) as i32);
        assert_eq!(n1, (16 + 16) as i32);
        // Reuse after final chunk must fail
        assert!(seal.seal_chunk(b"extra", true, &mut c0) < 0);

        // Valid open
        let mut open = envelope::StreamCipher::new_inactive();
        assert_eq!(open.init_open(suite, sk_slice, &hdr[..hdr_len as usize], b"file-aad"), 0);
        let mut p0 = [0u8; 64];
        let mut p1 = [0u8; 64];
        assert_eq!(open.open_chunk(&c0[..n0 as usize], false, &mut p0), 18);
        assert_eq!(&p0[..18], b"chunk-zero-payload");
        assert_eq!(open.open_chunk(&c1[..n1 as usize], true, &mut p1), 16);
        assert_eq!(&p1[..16], b"chunk-one-final!");

        // Truncation attack (treating c0 as final) must fail
        let mut open_trunc = envelope::StreamCipher::new_inactive();
        assert_eq!(open_trunc.init_open(suite, sk_slice, &hdr[..hdr_len as usize], b"file-aad"), 0);
        assert_eq!(open_trunc.open_chunk(&c0[..n0 as usize], true, &mut p0), envelope::ERR_AUTH_FAILED);

        // Reorder attack (c1 before c0) must fail
        let mut open_reord = envelope::StreamCipher::new_inactive();
        assert_eq!(open_reord.init_open(suite, sk_slice, &hdr[..hdr_len as usize], b"file-aad"), 0);
        assert_eq!(open_reord.open_chunk(&c1[..n1 as usize], false, &mut p0), envelope::ERR_AUTH_FAILED);
    }
}

#[cfg(feature = "ffi")]
#[test]
fn test_ffi_null_overlap_and_slots() {
    let _guard = SLOT_TEST_LOCK.lock().unwrap();
    let mut buf = [0xAAu8; 128];
    // Null output rejected
    assert_eq!(wasm_sha3_256(buf.as_ptr(), 32, core::ptr::null_mut()), ERR_INVALID_PTR);
    // Overlapping input/output rejected (prevents Rust aliasing UB)
    assert_eq!(wasm_sha3_256(buf.as_ptr(), 64, buf.as_mut_ptr()), ERR_INVALID_PTR);
    // Valid disjoint call succeeds
    let mut out = [0u8; 32];
    assert_eq!(wasm_sha3_256(buf.as_ptr(), 64, out.as_mut_ptr()), 0);
    // Zero-length null input is safe (does not pass null to from_raw_parts)
    assert_eq!(wasm_sha3_256(core::ptr::null(), 0, out.as_mut_ptr()), 0);
    assert_eq!(out, keccak::sha3_256(b""));

    // Opaque key slot roundtrip
    let seed = [0x44u8; 96];
    let mut pk = [0u8; envelope::HYBRID_PK_BYTES];
    assert_eq!(
        wasm_slot_keygen_vault(0, envelope::SUITE_HYBRID_X25519_MLKEM1024, seed.as_ptr(), pk.as_mut_ptr(), pk.len()),
        envelope::HYBRID_PK_BYTES as i32
    );
    let mut env = [0u8; 2048];
    let pt = b"sealed to opaque wasm slot";
    let env_len = envelope::vault_seal(
        envelope::SUITE_HYBRID_X25519_MLKEM1024,
        &pk,
        pt,
        b"ctx",
        &[0x88u8; 64],
        &mut env,
    );
    assert!(env_len > 0);
    let mut dec = [0u8; 64];
    assert_eq!(
        wasm_slot_vault_open(
            0,
            envelope::SUITE_HYBRID_X25519_MLKEM1024,
            env.as_ptr(),
            env_len as usize,
            b"ctx".as_ptr(),
            3,
            dec.as_mut_ptr(),
            dec.len(),
        ),
        pt.len() as i32
    );
    assert_eq!(&dec[..pt.len()], pt);
    assert_eq!(wasm_slot_destroy(0), 0);
    // Destroyed slot must reject open
    assert_eq!(
        wasm_slot_vault_open(
            0,
            envelope::SUITE_HYBRID_X25519_MLKEM1024,
            env.as_ptr(),
            env_len as usize,
            b"ctx".as_ptr(),
            3,
            dec.as_mut_ptr(),
            dec.len(),
        ),
        ERR_INVALID_SLOT
    );
}

#[test]
fn test_secret_types_ct_ops() {
    let a = secret::SecretI32::new(-12345);
    let b = secret::SecretI32::new(12345);
    assert_eq!(a.ct_abs().declassify(), 12345);
    assert_eq!(b.ct_abs().declassify(), 12345);
    let eq = secret::SecretU32::new(7).ct_eq(secret::SecretU32::new(7));
    assert!(eq.declassify_bool());
    let lt = secret::SecretU32::new(5).ct_lt(secret::SecretU32::new(9));
    assert!(lt.declassify_bool());
}

#[test]
fn test_simd_vs_scalar_aes256_gcm_bit_exact() {
    let mut drbg = keccak::SpongeDrbg::new();
    drbg.reseed(b"simd-diff-aes-seed-32-bytes-0001", b"aes-diff");
    for &len in &[0usize, 1, 7, 15, 16, 17, 31, 32, 48, 63, 64, 65, 127, 128, 255, 513, 1024, 4096] {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        let mut aad = [0u8; 37];
        drbg.generate(&[], &mut key);
        drbg.generate(&[], &mut iv);
        drbg.generate(&[], &mut aad);
        let mut pt = vec![0u8; len];
        if len > 0 {
            drbg.generate(&[], &mut pt);
        }
        let mut ct_simd = vec![0u8; len];
        let mut ct_scalar = vec![0u8; len];
        let mut tag_simd = [0u8; 16];
        let mut tag_scalar = [0u8; 16];

        assert!(aes_gcm::aes256_gcm_encrypt(&key, &iv, &aad[..len % 37], &pt, &mut ct_simd, &mut tag_simd));
        assert!(aes_gcm::aes256_gcm_encrypt_scalar(&key, &iv, &aad[..len % 37], &pt, &mut ct_scalar, &mut tag_scalar));
        assert_eq!(ct_simd, ct_scalar, "AES-GCM CT mismatch at len={len}");
        assert_eq!(tag_simd, tag_scalar, "AES-GCM tag mismatch at len={len}");

        let mut dec_simd = vec![0u8; len];
        let mut dec_scalar = vec![0u8; len];
        assert!(aes_gcm::aes256_gcm_decrypt(&key, &iv, &aad[..len % 37], &ct_simd, &tag_simd, &mut dec_simd));
        assert!(aes_gcm::aes256_gcm_decrypt_scalar(&key, &iv, &aad[..len % 37], &ct_scalar, &tag_scalar, &mut dec_scalar));
        assert_eq!(dec_simd, pt);
        assert_eq!(dec_scalar, pt);
    }
}

#[test]
fn test_drbg_min_entropy_and_gcm_length_checks() {
    let mut drbg = keccak::SpongeDrbg::new();
    assert!(!drbg.reseed(b"", b"p"));
    assert!(!drbg.reseed(&[0x42u8; 31], b"p"));
    let mut out = [0u8; 16];
    assert!(!drbg.generate(&[], &mut out));
    assert!(drbg.reseed(&[0x42u8; 32], b"p"));
    assert!(drbg.generate(&[], &mut out));

    // SP 800-38D length-guard helper check
    assert!(aes_gcm::check_gcm_lengths(0, 0));
    assert!(aes_gcm::check_gcm_lengths(1024, 65536));
    #[cfg(target_pointer_width = "64")]
    {
        assert!(aes_gcm::check_gcm_lengths(0, aes_gcm::MAX_PT_BYTES as usize));
        assert!(!aes_gcm::check_gcm_lengths(0, (aes_gcm::MAX_PT_BYTES + 1) as usize));
        assert!(!aes_gcm::check_gcm_lengths((aes_gcm::MAX_AAD_BYTES + 1) as usize, 0));
    }
}

#[test]
fn test_apqw_v2_cmt4_roundtrip_tamper_and_version_pinning() {
    let mut pk = [0u8; envelope::HYBRID_PK_BYTES];
    let mut sk = [0u8; envelope::HYBRID_SK_BYTES];
    let (suite, pk_slice, sk_slice, kem_ct_len): (u8, &[u8], &[u8], usize) = if cfg!(miri) {
        let mut ek = [0u8; mlkem1024::EK_BYTES];
        let mut dk = [0u8; mlkem1024::DK_BYTES];
        mlkem1024::keygen_internal(&[0x61u8; 32], &[0x62u8; 32], &mut ek, &mut dk);
        pk[..mlkem1024::EK_BYTES].copy_from_slice(&ek);
        sk[..mlkem1024::DK_BYTES].copy_from_slice(&dk);
        (
            envelope::SUITE_PURE_MLKEM1024,
            &pk[..mlkem1024::EK_BYTES],
            &sk[..mlkem1024::DK_BYTES],
            mlkem1024::CT_BYTES,
        )
    } else {
        envelope::hybrid_keygen_internal(&[0x61u8; 96], &mut pk, &mut sk);
        (
            envelope::SUITE_HYBRID_X25519_MLKEM1024,
            &pk[..],
            &sk[..],
            envelope::HYBRID_CT_BYTES,
        )
    };
    let msg = b"APQW v2 full CMT-4 authenticated payload";
    let aad = b"domain:v2-cmt4";
    let mut env_v2 = [0u8; 2048];
    let n_v2 = envelope::vault_seal_v2(
        suite,
        pk_slice,
        msg,
        aad,
        &[0x72u8; 64],
        &mut env_v2,
    );
    assert!(n_v2 > 0);
    let env_v2_len = n_v2 as usize;

    let mut pt = [0u8; 64];
    assert_eq!(
        envelope::vault_open_v2(suite, sk_slice, &env_v2[..env_v2_len], aad, &mut pt),
        msg.len() as i32
    );
    assert_eq!(&pt[..msg.len()], msg);

    // Version pinning: v1 opener must reject v2, and v2 opener must reject v1
    assert!(envelope::vault_open(suite, sk_slice, &env_v2[..env_v2_len], aad, &mut pt) < 0);
    let mut env_v1 = [0u8; 2048];
    let n_v1 = envelope::vault_seal(suite, pk_slice, msg, aad, &[0x72u8; 64], &mut env_v1);
    assert!(n_v1 > 0);
    assert!(envelope::vault_open_v2(suite, sk_slice, &env_v1[..n_v1 as usize], aad, &mut pt) < 0);

    // Tamper in header, KEM ct, AEAD ct, GCM tag, and CMT-4 tag must all fail and wipe output
    let tamper_sites: &[usize] = if cfg!(miri) {
        &[8 + kem_ct_len, env_v2_len - 1]
    } else {
        &[4usize, 5, 10, 8 + kem_ct_len, env_v2_len - 40, env_v2_len - 1]
    };
    for &idx in tamper_sites {
        let mut bad = env_v2;
        bad[idx] ^= 0x01;
        pt.fill(0xAA);
        let rc = envelope::vault_open_v2(suite, sk_slice, &bad[..env_v2_len], aad, &mut pt);
        assert!(rc < 0, "v2 tamper at idx={idx} accepted");
        assert!(pt.iter().all(|&b| b == 0), "v2 output not wiped after tamper at idx={idx}");
    }
}

#[test]
fn test_hybrid_sig_roundtrip_and_stripping_resistance() {
    let seed = [0x3Bu8; hybrid_sig::SEED_BYTES];
    let mut pk = Box::new([0u8; hybrid_sig::PK_BYTES]);
    let mut sk = Box::new([0u8; hybrid_sig::SK_BYTES]);
    hybrid_sig::keygen_internal(&seed, &mut pk, &mut sk);

    let mut sig = Box::new([0u8; hybrid_sig::SIG_BYTES]);
    let rand64 = [0x91u8; hybrid_sig::SIGN_RAND_BYTES];
    assert!(hybrid_sig::sign(&pk, &sk, b"post-quantum composite", b"doc-v1", &rand64, false, &mut sig));
    assert!(hybrid_sig::verify(&pk, b"post-quantum composite", b"doc-v1", &sig[..]));

    // Wrong context must fail
    assert!(!hybrid_sig::verify(&pk, b"post-quantum composite", b"doc-v2", &sig[..]));
    // Wrong message must fail
    assert!(!hybrid_sig::verify(&pk, b"post-quantum compositE", b"doc-v1", &sig[..]));
    // Flip 1 bit in ML-DSA half -> reject
    let mut bad_m = sig.clone();
    bad_m[42] ^= 1;
    assert!(!hybrid_sig::verify(&pk, b"post-quantum composite", b"doc-v1", &bad_m[..]));
    // Flip 1 bit in SLH-DSA half -> reject
    let mut bad_s = sig.clone();
    bad_s[mldsa87::SIG_BYTES + 42] ^= 1;
    assert!(!hybrid_sig::verify(&pk, b"post-quantum composite", b"doc-v1", &bad_s[..]));
}

#[cfg(feature = "ffi")]
#[test]
fn test_caller_owned_stream_ctx_ffi() {
    let mut pk = [0u8; envelope::HYBRID_PK_BYTES];
    let mut sk = [0u8; envelope::HYBRID_SK_BYTES];
    envelope::hybrid_keygen_internal(&[0x2Au8; 96], &mut pk, &mut sk);

    let mut seal_ctx = envelope::StreamCipher::new_inactive();
    let mut open_ctx = envelope::StreamCipher::new_inactive();
    assert_eq!(pqc_stream_state_size(), core::mem::size_of::<envelope::StreamCipher>());

    let mut hdr = [0u8; envelope::STREAM_HYBRID_HEADER_BYTES];
    let hdr_len = pqc_stream_seal_init_ctx(
        &mut seal_ctx,
        envelope::SUITE_HYBRID_X25519_MLKEM1024,
        pk.as_ptr(),
        pk.len(),
        b"ctx-aad".as_ptr(),
        7,
        [0x44u8; 64].as_ptr(),
        hdr.as_mut_ptr(),
        hdr.len(),
    );
    assert_eq!(hdr_len, envelope::STREAM_HYBRID_HEADER_BYTES as i32);

    let mut c0 = [0u8; 64];
    let n0 = pqc_stream_seal_chunk_ctx(&mut seal_ctx, b"thread-safe".as_ptr(), 11, 1, c0.as_mut_ptr(), c0.len());
    assert_eq!(n0, (11 + 16) as i32);

    assert_eq!(
        pqc_stream_open_init_ctx(
            &mut open_ctx,
            envelope::SUITE_HYBRID_X25519_MLKEM1024,
            sk.as_ptr(),
            sk.len(),
            hdr.as_ptr(),
            hdr.len(),
            b"ctx-aad".as_ptr(),
            7,
        ),
        0
    );
    let mut p0 = [0u8; 64];
    assert_eq!(pqc_stream_open_chunk_ctx(&mut open_ctx, c0.as_ptr(), n0 as usize, 1, p0.as_mut_ptr(), p0.len()), 11);
    assert_eq!(&p0[..11], b"thread-safe");
    assert_eq!(pqc_stream_zeroize_ctx(&mut seal_ctx), 0);
    assert_eq!(pqc_stream_zeroize_ctx(&mut open_ctx), 0);
    assert_eq!(pqc_stream_zeroize_ctx(core::ptr::null_mut()), ERR_INVALID_PTR);
}

#[test]
fn test_mldsa87_sample_in_ball_ct_matches_public() {
    // 1. Verify exact bit-for-bit equality against public SampleInBall across digests.
    let digests: u8 = if cfg!(miri) { 2 } else { 32 };
    for s in 0u8..digests {
        let mut c_tilde = [0u8; mldsa87::C_TILDE_BYTES];
        for (i, b) in c_tilde.iter_mut().enumerate() {
            *b = s.wrapping_mul(37).wrapping_add(i as u8);
        }
        let mut pub_out = [0i32; mldsa87::N];
        let mut ct_out = [0i32; mldsa87::N];
        mldsa87::sample_in_ball(&c_tilde, &mut pub_out);
        mldsa87::sample_in_ball_ct(&c_tilde, &mut ct_out);
        assert_eq!(ct_out, pub_out, "sample_in_ball_ct mismatch on digest {}", s);
        let mut nz = 0usize;
        for &c in ct_out.iter() {
            assert!(c == -1 || c == 0 || c == 1);
            if c != 0 {
                nz += 1;
            }
        }
        assert_eq!(nz, mldsa87::TAU);
    }

    // 2. Verify high-rejection / multi-block step behavior directly via sample_in_ball_ct_byte.
    let mut ct_out = [0i32; mldsa87::N];
    let mut ref_out = [0i32; mldsa87::N];
    let mut idx_ct: u32 = (mldsa87::N - mldsa87::TAU) as u32;
    let mut signs_ct: u64 = 0xA5A5_5A5A_1234_5678;
    let mut idx_ref: usize = mldsa87::N - mldsa87::TAU;
    let mut signs_ref: u64 = signs_ct;

    // Feed rejected 0xFF bytes followed by valid bytes including b == idx.
    let rej_steps: usize = if cfg!(miri) { 4 } else { 150 };
    let total_steps: usize = if cfg!(miri) { 70 } else { 240 };
    for step in 0usize..total_steps {
        let b: u8 = if step < rej_steps { 0xFF } else { ((step * 7) % 197) as u8 };
        mldsa87::sample_in_ball_ct_byte(b, &mut ct_out, &mut idx_ct, &mut signs_ct);
        if idx_ref < mldsa87::N && (b as usize) <= idx_ref {
            let j = b as usize;
            ref_out[idx_ref] = ref_out[j];
            ref_out[j] = 1 - 2 * ((signs_ref & 1) as i32);
            signs_ref >>= 1;
            idx_ref += 1;
        }
    }
    assert_eq!(idx_ct as usize, mldsa87::N);
    assert_eq!(idx_ref, mldsa87::N);
    assert_eq!(signs_ct, signs_ref);
    assert_eq!(ct_out, ref_out);
}

#[cfg(feature = "ffi")]
#[test]
fn test_ffi_slots_suite_3_and_4_miri_fast() {
    let _guard = SLOT_TEST_LOCK.lock().unwrap();
    // Fast Miri-safe test covering 100% of the unsafe 46 KB / 43 KB Suite 3 & 4 FFI slot surface
    // (pointer/overlap/length checks, slice creation over full slot backing buffers, version-pin
    // rejection + output zeroization, and volatile slot destruction) without slow FrodoKEM math.
    let seed3 = [0x11u8; envelope::TRIPLE_SEED_BYTES];
    let mut small_pk = [0u8; 64];

    // Keygen v2 validation paths (exercises slot.wipe() across the full 46,320 B slot buffer).
    assert_eq!(
        wasm_slot_keygen_vault_v2(MAX_KEY_SLOTS, envelope::SUITE_TRIPLE_HYBRID, seed3.as_ptr(), seed3.len(), small_pk.as_mut_ptr(), small_pk.len()),
        ERR_INVALID_SLOT
    );
    assert_eq!(
        wasm_slot_keygen_vault_v2(5, envelope::SUITE_TRIPLE_HYBRID, core::ptr::null(), seed3.len(), small_pk.as_mut_ptr(), small_pk.len()),
        ERR_INVALID_PTR
    );
    assert_eq!(
        wasm_slot_keygen_vault_v2(5, envelope::SUITE_TRIPLE_HYBRID, seed3.as_ptr(), 16, small_pk.as_mut_ptr(), small_pk.len()),
        -1
    );
    assert_eq!(
        wasm_slot_keygen_vault_v2(5, envelope::SUITE_TRIPLE_HYBRID, seed3.as_ptr(), seed3.len(), small_pk.as_mut_ptr(), small_pk.len()),
        -2
    );
    assert_eq!(
        wasm_slot_keygen_vault_v2(6, envelope::SUITE_PURE_FRODOKEM1344, seed3.as_ptr(), frodokem1344::KEYGEN_RAND_BYTES, small_pk.as_mut_ptr(), small_pk.len()),
        -2
    );

    // Populate 46,320 B Suite 3 slot (slot 5) and 43,088 B Suite 4 slot (slot 6).
    ffi::test_populate_vault_slot_raw(5, envelope::SUITE_TRIPLE_HYBRID);
    ffi::test_populate_vault_slot_raw(6, envelope::SUITE_PURE_FRODOKEM1344);

    let mut bad_env = [0u8; 64];
    bad_env[0..4].copy_from_slice(&envelope::ENVELOPE_MAGIC);
    bad_env[4] = envelope::ENVELOPE_VERSION; // v1 header rejected by v2 opener before Frodo decaps
    bad_env[5] = envelope::SUITE_TRIPLE_HYBRID;
    let mut out = [0xCCu8; 32];

    // Overlap check on slot opener
    assert_eq!(
        wasm_slot_vault_open_v2(5, envelope::SUITE_TRIPLE_HYBRID, bad_env.as_ptr(), bad_env.len(), core::ptr::null(), 0, bad_env.as_mut_ptr(), 32),
        ERR_INVALID_PTR
    );
    // Suite mismatch must return ERR_INVALID_SLOT and zeroize out
    assert_eq!(
        wasm_slot_vault_open_v2(5, envelope::SUITE_PURE_FRODOKEM1344, bad_env.as_ptr(), bad_env.len(), core::ptr::null(), 0, out.as_mut_ptr(), out.len()),
        ERR_INVALID_SLOT
    );
    assert_eq!(out, [0u8; 32]);

    // Valid slot dispatch over full 46,320 B Suite 3 slice and 43,088 B Suite 4 slice
    out.fill(0xDD);
    assert!(wasm_slot_vault_open_v2(5, envelope::SUITE_TRIPLE_HYBRID, bad_env.as_ptr(), bad_env.len(), b"aad".as_ptr(), 3, out.as_mut_ptr(), out.len()) < 0);
    assert_eq!(out, [0u8; 32]);

    bad_env[5] = envelope::SUITE_PURE_FRODOKEM1344;
    out.fill(0xEE);
    assert!(wasm_slot_vault_open_v2(6, envelope::SUITE_PURE_FRODOKEM1344, bad_env.as_ptr(), bad_env.len(), b"aad".as_ptr(), 3, out.as_mut_ptr(), out.len()) < 0);
    assert_eq!(out, [0u8; 32]);

    // v1 slot opener with truncated envelope exercises full slot slice creation + fail-closed wipe
    out.fill(0xBB);
    assert!(wasm_slot_vault_open(5, envelope::SUITE_TRIPLE_HYBRID, bad_env.as_ptr(), 8, core::ptr::null(), 0, out.as_mut_ptr(), out.len()) < 0);
    assert_eq!(out, [0u8; 32]);

    // Destroy slots (volatile zeroize across 46,320 B buffers) and confirm reuse is blocked
    assert_eq!(wasm_slot_destroy(5), 0);
    assert_eq!(wasm_slot_destroy(6), 0);
    out.fill(0x99);
    assert_eq!(
        wasm_slot_vault_open_v2(5, envelope::SUITE_TRIPLE_HYBRID, bad_env.as_ptr(), bad_env.len(), core::ptr::null(), 0, out.as_mut_ptr(), out.len()),
        ERR_INVALID_SLOT
    );
    assert_eq!(out, [0u8; 32]);
    wasm_slot_wipe_all();
}

#[test]
fn test_vault_suites_5_and_6_quad_and_pure_hqc() {
    let seed5 = [0x51u8; envelope::QUAD_SEED_BYTES];
    let mut pk5 = vec![0u8; envelope::QUAD_PK_BYTES];
    let mut sk5 = vec![0u8; envelope::QUAD_SK_BYTES];
    envelope::quad_keygen_internal(
        &seed5,
        pk5.as_mut_slice().try_into().unwrap(),
        sk5.as_mut_slice().try_into().unwrap(),
    );

    let pt = b"Suite 5 Quad-Hybrid: X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5";
    let aad = b"quad-hybrid-aad-v2";
    let r64 = [0x37u8; 64];

    // APQW v1 roundtrip
    let mut env1 = vec![0u8; envelope::HEADER_BYTES + envelope::QUAD_CT_BYTES + pt.len() + 48];
    let n1 = envelope::vault_seal(envelope::SUITE_QUAD_HYBRID, &pk5, pt, aad, &r64, &mut env1);
    assert_eq!(n1 as usize, env1.len());
    let mut out = vec![0u8; pt.len()];
    let o1 = envelope::vault_open(envelope::SUITE_QUAD_HYBRID, &sk5, &env1, aad, &mut out);
    assert_eq!(o1 as usize, pt.len());
    assert_eq!(&out[..], pt);

    // APQW v2 CMT-4 roundtrip + tamper in every one of the 4 KEM components!
    let mut env2 = vec![0u8; env1.len()];
    let n2 = envelope::vault_seal_v2(envelope::SUITE_QUAD_HYBRID, &pk5, pt, aad, &r64, &mut env2);
    assert_eq!(n2 as usize, env2.len());
    out.fill(0);
    let o2 = envelope::vault_open_v2(envelope::SUITE_QUAD_HYBRID, &sk5, &env2, aad, &mut out);
    assert_eq!(o2 as usize, pt.len());
    assert_eq!(&out[..], pt);

    // Flip 1 bit in each of X25519, ML-KEM-1024, FrodoKEM-1344, and HQC-5 ciphertext slices
    let offsets = [
        envelope::HEADER_BYTES + 4,                              // X25519
        envelope::HEADER_BYTES + 32 + 10,                        // ML-KEM-1024
        envelope::HEADER_BYTES + envelope::HYBRID_CT_BYTES + 10, // FrodoKEM-1344
        envelope::HEADER_BYTES + envelope::TRIPLE_CT_BYTES + 10, // HQC-5
    ];
    for off in offsets {
        let mut bad = env2.clone();
        bad[off] ^= 1;
        out.fill(0xAA);
        assert_eq!(
            envelope::vault_open_v2(envelope::SUITE_QUAD_HYBRID, &sk5, &bad, aad, &mut out),
            envelope::ERR_AUTH_FAILED
        );
        assert!(out.iter().all(|&b| b == 0));
    }

    // Suite 6 (Pure Code-Based HQC-5) APQW v2 + APQS v1 streaming roundtrip
    let seed6 = [0x61u8; hqc256::KEYGEN_RAND_BYTES];
    let mut pk6 = [0u8; hqc256::PK_BYTES];
    let mut sk6 = [0u8; hqc256::SK_BYTES];
    hqc256::keygen_internal(&seed6, &mut pk6, &mut sk6);

    let mut env6 = vec![0u8; envelope::HEADER_BYTES + hqc256::CT_BYTES + pt.len() + 48];
    let n6 = envelope::vault_seal_v2(envelope::SUITE_PURE_HQC256, &pk6, pt, aad, &r64, &mut env6);
    assert_eq!(n6 as usize, env6.len());
    out.fill(0);
    let o6 = envelope::vault_open_v2(envelope::SUITE_PURE_HQC256, &sk6, &env6, aad, &mut out);
    assert_eq!(o6 as usize, pt.len());
    assert_eq!(&out[..], pt);

    // Suite confusion (Suite 6 envelope fed to Suite 5 opener) must fail closed
    out.fill(0xCC);
    assert!(envelope::vault_open_v2(envelope::SUITE_QUAD_HYBRID, &sk5, &env6, aad, &mut out) < 0);
    assert!(out.iter().all(|&b| b == 0));

    // APQS v1 streaming for Suite 6
    let mut sender = envelope::StreamCipher::new_inactive();
    let mut receiver = envelope::StreamCipher::new_inactive();
    let mut hdr = vec![0u8; envelope::STREAM_HQC_HEADER_BYTES];
    assert_eq!(
        sender.init_seal(envelope::SUITE_PURE_HQC256, &pk6, aad, &r64, &mut hdr),
        envelope::STREAM_HQC_HEADER_BYTES as i32
    );
    assert_eq!(
        receiver.init_open(envelope::SUITE_PURE_HQC256, &sk6, &hdr, aad),
        0
    );
    let mut chunk_ct = vec![0u8; pt.len() + 16];
    let cn = sender.seal_chunk(pt, true, &mut chunk_ct);
    assert_eq!(cn as usize, pt.len() + 16);
    out.fill(0);
    let dn = receiver.open_chunk(&chunk_ct, true, &mut out);
    assert_eq!(dn as usize, pt.len());
    assert_eq!(&out[..], pt);
}

#[cfg(feature = "ffi")]
#[test]
fn test_ffi_slots_suite_5_and_6_miri_fast() {
    let _guard = SLOT_TEST_LOCK.lock().unwrap();
    let seed5 = [0x55u8; envelope::QUAD_SEED_BYTES];
    let mut small_pk = [0u8; 64];

    assert_eq!(
        wasm_slot_keygen_vault_v2(7, envelope::SUITE_QUAD_HYBRID, seed5.as_ptr(), 16, small_pk.as_mut_ptr(), small_pk.len()),
        -1
    );
    assert_eq!(
        wasm_slot_keygen_vault_v2(7, envelope::SUITE_QUAD_HYBRID, seed5.as_ptr(), seed5.len(), small_pk.as_mut_ptr(), small_pk.len()),
        -2
    );
    assert_eq!(
        wasm_slot_keygen_vault_v2(7, envelope::SUITE_PURE_HQC256, seed5.as_ptr(), hqc256::KEYGEN_RAND_BYTES, small_pk.as_mut_ptr(), small_pk.len()),
        -2
    );

    ffi::test_populate_vault_slot_raw(5, envelope::SUITE_QUAD_HYBRID);
    ffi::test_populate_vault_slot_raw(6, envelope::SUITE_PURE_HQC256);

    let mut bad_env = [0u8; 64];
    bad_env[0..4].copy_from_slice(&envelope::ENVELOPE_MAGIC);
    bad_env[4] = envelope::ENVELOPE_VERSION;
    bad_env[5] = envelope::SUITE_QUAD_HYBRID;
    let mut out = [0xCCu8; 32];

    assert_eq!(
        wasm_slot_vault_open_v2(5, envelope::SUITE_PURE_HQC256, bad_env.as_ptr(), bad_env.len(), core::ptr::null(), 0, out.as_mut_ptr(), out.len()),
        ERR_INVALID_SLOT
    );
    assert_eq!(out, [0u8; 32]);

    out.fill(0xDD);
    assert!(wasm_slot_vault_open_v2(5, envelope::SUITE_QUAD_HYBRID, bad_env.as_ptr(), bad_env.len(), b"aad".as_ptr(), 3, out.as_mut_ptr(), out.len()) < 0);
    assert_eq!(out, [0u8; 32]);

    bad_env[5] = envelope::SUITE_PURE_HQC256;
    out.fill(0xEE);
    assert!(wasm_slot_vault_open_v2(6, envelope::SUITE_PURE_HQC256, bad_env.as_ptr(), bad_env.len(), b"aad".as_ptr(), 3, out.as_mut_ptr(), out.len()) < 0);
    assert_eq!(out, [0u8; 32]);

    assert_eq!(wasm_slot_destroy(5), 0);
    assert_eq!(wasm_slot_destroy(6), 0);
    wasm_slot_wipe_all();
}
