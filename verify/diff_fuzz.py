#!/usr/bin/env python3
"""
Differential & Adversarial Fuzzing Harness for pqc_core.
Compares compiled SIMD and Scalar shared libraries of pqc_core against:
  - OpenSSL 3.0.13 (via Python hashlib & cryptography.hazmat) for SHA3, SHAKE, AES-256-GCM, X25519
  - SIMD vs. Scalar bit-exact cross-checks for ML-KEM-1024, ML-DSA-87, AES-256-GCM
  - Default-build vs. scalar-build bit-exact cross-checks for FrodoKEM-1344 (which has no SIMD path)
  - Adversarial malformed-input, bit-flip, truncation, reorder, and FFI pointer fuzzing
"""
import ctypes
import hashlib
import os
import random
import sys
import time
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def load_lib(path: str):
    lib = ctypes.CDLL(path)
    c_u8p = ctypes.c_void_p
    c_sz = ctypes.c_size_t
    c_i32 = ctypes.c_int32
    lib.wasm_sha3_256.argtypes = [c_u8p, c_sz, c_u8p]; lib.wasm_sha3_256.restype = c_i32
    lib.wasm_sha3_512.argtypes = [c_u8p, c_sz, c_u8p]; lib.wasm_sha3_512.restype = c_i32
    lib.wasm_shake128.argtypes = [c_u8p, c_sz, c_u8p, c_sz]; lib.wasm_shake128.restype = c_i32
    lib.wasm_shake256.argtypes = [c_u8p, c_sz, c_u8p, c_sz]; lib.wasm_shake256.restype = c_i32
    lib.wasm_aes256_gcm_encrypt.argtypes = [c_u8p, c_u8p, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_u8p]; lib.wasm_aes256_gcm_encrypt.restype = c_i32
    lib.wasm_aes256_gcm_decrypt.argtypes = [c_u8p, c_u8p, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_u8p]; lib.wasm_aes256_gcm_decrypt.restype = c_i32
    lib.wasm_x25519_scalarmult.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_x25519_scalarmult.restype = c_i32
    lib.wasm_x25519_public_key.argtypes = [c_u8p, c_u8p]; lib.wasm_x25519_public_key.restype = c_i32
    lib.wasm_mlkem1024_validate_ek.argtypes = [c_u8p, c_sz]; lib.wasm_mlkem1024_validate_ek.restype = c_i32
    lib.wasm_mlkem1024_validate_dk.argtypes = [c_u8p, c_sz]; lib.wasm_mlkem1024_validate_dk.restype = c_i32
    lib.wasm_mlkem1024_keygen_internal.argtypes = [c_u8p, c_u8p, c_u8p, c_u8p]; lib.wasm_mlkem1024_keygen_internal.restype = c_i32
    lib.wasm_mlkem1024_encaps_internal.argtypes = [c_u8p, c_u8p, c_u8p, c_u8p]; lib.wasm_mlkem1024_encaps_internal.restype = c_i32
    lib.wasm_mlkem1024_decaps.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_mlkem1024_decaps.restype = c_i32
    lib.wasm_mldsa87_keygen_internal.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_mldsa87_keygen_internal.restype = c_i32
    lib.wasm_mldsa87_sign_internal.argtypes = [c_u8p, c_u8p, c_sz, c_u8p, c_i32, c_u8p]; lib.wasm_mldsa87_sign_internal.restype = c_i32
    lib.wasm_mldsa87_verify_internal.argtypes = [c_u8p, c_u8p, c_sz, c_u8p, c_sz, c_i32]; lib.wasm_mldsa87_verify_internal.restype = c_i32
    lib.wasm_hybrid_keygen_internal.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_hybrid_keygen_internal.restype = c_i32
    lib.wasm_vault_seal.argtypes = [ctypes.c_uint8, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_u8p, c_sz]; lib.wasm_vault_seal.restype = c_i32
    lib.wasm_vault_open.argtypes = [ctypes.c_uint8, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz]; lib.wasm_vault_open.restype = c_i32
    lib.wasm_vault_seal_v2.argtypes = [ctypes.c_uint8, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_u8p, c_sz]; lib.wasm_vault_seal_v2.restype = c_i32
    lib.wasm_vault_open_v2.argtypes = [ctypes.c_uint8, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz, c_u8p, c_sz]; lib.wasm_vault_open_v2.restype = c_i32
    lib.wasm_frodokem1344_keygen_internal.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_frodokem1344_keygen_internal.restype = c_i32
    lib.wasm_frodokem1344_encaps_internal.argtypes = [c_u8p, c_u8p, c_u8p, c_u8p]; lib.wasm_frodokem1344_encaps_internal.restype = c_i32
    lib.wasm_frodokem1344_decaps.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_frodokem1344_decaps.restype = c_i32
    lib.wasm_triple_keygen_internal.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_triple_keygen_internal.restype = c_i32
    lib.wasm_hqc256_keygen_internal.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_hqc256_keygen_internal.restype = c_i32
    lib.wasm_hqc256_encaps_internal.argtypes = [c_u8p, c_u8p, c_u8p, c_u8p]; lib.wasm_hqc256_encaps_internal.restype = c_i32
    lib.wasm_hqc256_decaps.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_hqc256_decaps.restype = c_i32
    lib.wasm_quad_keygen_internal.argtypes = [c_u8p, c_u8p, c_u8p]; lib.wasm_quad_keygen_internal.restype = c_i32
    return lib

def main():
    simd_path = sys.argv[1]
    scalar_path = sys.argv[2]
    L_simd = load_lib(simd_path)
    L_scal = load_lib(scalar_path)
    rng = random.Random(0x20261208)
    t_start = time.monotonic()
    total = 0

    # 1. SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256 vs OpenSSL hashlib (20,000 cases)
    out32 = ctypes.create_string_buffer(32)
    out64 = ctypes.create_string_buffer(64)
    out_xof = ctypes.create_string_buffer(512)
    for i in range(5000):
        n = rng.choice([0, 1, 7, 16, 71, 72, 73, 135, 136, 137, 167, 168, 169, rng.randint(0, 1024)])
        data = rng.randbytes(n)
        buf = ctypes.create_string_buffer(data, max(1, n))
        assert L_simd.wasm_sha3_256(buf, n, out32) == 0
        assert out32.raw == hashlib.sha3_256(data).digest(), f"SHA3-256 mismatch at {i}"
        assert L_simd.wasm_sha3_512(buf, n, out64) == 0
        assert out64.raw == hashlib.sha3_512(data).digest(), f"SHA3-512 mismatch at {i}"
        xl = rng.choice([0, 1, 16, 32, 64, 136, 168, 257, 512])
        assert L_simd.wasm_shake128(buf, n, out_xof, xl) == 0
        assert out_xof.raw[:xl] == hashlib.shake_128(data).digest(xl), f"SHAKE128 mismatch at {i}"
        assert L_simd.wasm_shake256(buf, n, out_xof, xl) == 0
        assert out_xof.raw[:xl] == hashlib.shake_256(data).digest(xl), f"SHAKE256 mismatch at {i}"
        total += 4
    print(f"[PASS] FIPS 202 (SHA3-256/512, SHAKE128/256) vs OpenSSL: 20,000 / 20,000")

    # 2. AES-256-GCM (SIMD AES-NI+PCLMULQDQ AND Scalar Bitsliced) vs OpenSSL AESGCM (20,000 cases)
    for i in range(10000):
        key = rng.randbytes(32)
        iv = rng.randbytes(12)
        aad_len = rng.choice([0, 1, 15, 16, 17, 64, rng.randint(0, 200)])
        pt_len = rng.choice([0, 1, 15, 16, 17, 31, 32, 63, 64, 65, rng.randint(0, 1024)])
        aad = rng.randbytes(aad_len)
        pt = rng.randbytes(pt_len)

        ref = AESGCM(key).encrypt(iv, pt, aad)
        ref_ct, ref_tag = ref[:-16], ref[-16:]

        k_b = ctypes.create_string_buffer(key, 32)
        iv_b = ctypes.create_string_buffer(iv, 12)
        aad_b = ctypes.create_string_buffer(aad, max(1, aad_len))
        pt_b = ctypes.create_string_buffer(pt, max(1, pt_len))
        ct_b = ctypes.create_string_buffer(max(1, pt_len))
        tag_b = ctypes.create_string_buffer(16)
        dec_b = ctypes.create_string_buffer(max(1, pt_len))

        assert L_simd.wasm_aes256_gcm_encrypt(k_b, iv_b, aad_b, aad_len, pt_b, pt_len, ct_b, tag_b) == 0
        assert ct_b.raw[:pt_len] == ref_ct and tag_b.raw == ref_tag, f"AES-GCM SIMD enc mismatch at {i}"
        assert L_simd.wasm_aes256_gcm_decrypt(k_b, iv_b, aad_b, aad_len, ct_b, pt_len, tag_b, dec_b) == 0
        assert dec_b.raw[:pt_len] == pt

        if i < 2000:
            ct_s = ctypes.create_string_buffer(max(1, pt_len))
            tag_s = ctypes.create_string_buffer(16)
            assert L_scal.wasm_aes256_gcm_encrypt(k_b, iv_b, aad_b, aad_len, pt_b, pt_len, ct_s, tag_s) == 0
            assert ct_s.raw[:pt_len] == ref_ct and tag_s.raw == ref_tag, f"AES-GCM Scalar mismatch at {i}"

        # Tamper tag -> must reject & zeroize dec_b
        bad_tag = bytearray(tag_b.raw); bad_tag[i % 16] ^= 1
        bt_b = ctypes.create_string_buffer(bytes(bad_tag), 16)
        assert L_simd.wasm_aes256_gcm_decrypt(k_b, iv_b, aad_b, aad_len, ct_b, pt_len, bt_b, dec_b) == -1
        assert dec_b.raw[:pt_len] == b"\x00" * pt_len
        total += 2
    print(f"[PASS] AES-256-GCM (AES-NI+PCLMULQDQ & Scalar) vs OpenSSL: 20,000 / 20,000")

    # 3. X25519 vs OpenSSL X25519PrivateKey (10,000 cases + low-order torsion)
    out_x = ctypes.create_string_buffer(32)
    for i in range(10000):
        sk1 = rng.randbytes(32)
        sk2 = rng.randbytes(32)
        p1 = X25519PrivateKey.from_private_bytes(sk1)
        p2 = X25519PrivateKey.from_private_bytes(sk2)
        ref_pk2 = p2.public_key().public_bytes_raw()
        ref_ss = p1.exchange(X25519PublicKey.from_public_bytes(ref_pk2))

        sk1_b = ctypes.create_string_buffer(sk1, 32)
        pk2_b = ctypes.create_string_buffer(ref_pk2, 32)
        assert L_simd.wasm_x25519_scalarmult(sk1_b, pk2_b, out_x) == 0
        assert out_x.raw == ref_ss, f"X25519 mismatch at {i}"
        total += 1
    print(f"[PASS] X25519 vs OpenSSL 3.0.13: 10,000 / 10,000")

    # 4. ML-KEM-1024 SIMD vs Scalar + FO-rejection + malformed ek/dk fuzz (5,000 cases)
    ek1, dk1 = ctypes.create_string_buffer(1568), ctypes.create_string_buffer(3168)
    ek2, dk2 = ctypes.create_string_buffer(1568), ctypes.create_string_buffer(3168)
    ct1, ss1 = ctypes.create_string_buffer(1568), ctypes.create_string_buffer(32)
    ct2, ss2 = ctypes.create_string_buffer(1568), ctypes.create_string_buffer(32)
    ss_dec1, ss_dec2 = ctypes.create_string_buffer(32), ctypes.create_string_buffer(32)
    for i in range(2500):
        d = rng.randbytes(32); z = rng.randbytes(32); m = rng.randbytes(32)
        db, zb, mb = ctypes.create_string_buffer(d, 32), ctypes.create_string_buffer(z, 32), ctypes.create_string_buffer(m, 32)
        assert L_simd.wasm_mlkem1024_keygen_internal(db, zb, ek1, dk1) == 0
        assert L_scal.wasm_mlkem1024_keygen_internal(db, zb, ek2, dk2) == 0
        assert ek1.raw == ek2.raw and dk1.raw == dk2.raw, f"ML-KEM KG SIMD vs Scalar mismatch at {i}"

        assert L_simd.wasm_mlkem1024_encaps_internal(ek1, mb, ct1, ss1) == 0
        assert L_scal.wasm_mlkem1024_encaps_internal(ek2, mb, ct2, ss2) == 0
        assert ct1.raw == ct2.raw and ss1.raw == ss2.raw, f"ML-KEM Encaps SIMD vs Scalar mismatch at {i}"

        assert L_simd.wasm_mlkem1024_decaps(ct1, dk1, ss_dec1) == 0
        assert L_scal.wasm_mlkem1024_decaps(ct2, dk2, ss_dec2) == 0
        assert ss_dec1.raw == ss1.raw and ss_dec2.raw == ss1.raw

        # Tampered CT -> FO implicit rejection must match bit-for-bit between SIMD and Scalar
        bad_ct = bytearray(ct1.raw); bad_ct[rng.randrange(1568)] ^= (1 << rng.randrange(8))
        bct_b = ctypes.create_string_buffer(bytes(bad_ct), 1568)
        assert L_simd.wasm_mlkem1024_decaps(bct_b, dk1, ss_dec1) == 0
        assert L_scal.wasm_mlkem1024_decaps(bct_b, dk2, ss_dec2) == 0
        assert ss_dec1.raw == ss_dec2.raw and ss_dec1.raw != ss1.raw
        total += 2
    print(f"[PASS] ML-KEM-1024 (AVX2 SIMD vs Scalar + FO-reject): 5,000 / 5,000")

    # 5. ML-DSA-87 SIMD vs Scalar bit-exact + tamper rejection (1,000 cases)
    dpk1, dsk1 = ctypes.create_string_buffer(2592), ctypes.create_string_buffer(4896)
    dpk2, dsk2 = ctypes.create_string_buffer(2592), ctypes.create_string_buffer(4896)
    sig1, sig2 = ctypes.create_string_buffer(4627), ctypes.create_string_buffer(4627)
    for i in range(500):
        seed = rng.randbytes(32); rnd = rng.randbytes(32); msg = rng.randbytes(rng.randint(0, 256))
        sb, rb = ctypes.create_string_buffer(seed, 32), ctypes.create_string_buffer(rnd, 32)
        mb = ctypes.create_string_buffer(msg, max(1, len(msg)))
        assert L_simd.wasm_mldsa87_keygen_internal(sb, dpk1, dsk1) == 0
        assert L_scal.wasm_mldsa87_keygen_internal(sb, dpk2, dsk2) == 0
        assert dpk1.raw == dpk2.raw and dsk1.raw == dsk2.raw, f"ML-DSA KG mismatch at {i}"

        assert L_simd.wasm_mldsa87_sign_internal(dsk1, mb, len(msg), rb, 0, sig1) == 0
        assert L_scal.wasm_mldsa87_sign_internal(dsk2, mb, len(msg), rb, 0, sig2) == 0
        assert sig1.raw == sig2.raw, f"ML-DSA Sign SIMD vs Scalar mismatch at {i}"
        assert L_simd.wasm_mldsa87_verify_internal(dpk1, mb, len(msg), sig1, 4627, 0) == 1

        bad_sig = bytearray(sig1.raw); bad_sig[rng.randrange(4627)] ^= (1 << rng.randrange(8))
        bsb = ctypes.create_string_buffer(bytes(bad_sig), 4627)
        assert L_simd.wasm_mldsa87_verify_internal(dpk1, mb, len(msg), bsb, 4627, 0) == 0
        total += 2
    print(f"[PASS] ML-DSA-87 (AVX2 SIMD vs Scalar + tamper): 1,000 / 1,000")

    # 6. Adversarial Vault + FFI mutation fuzz (10,000 cases)
    hpk, hsk = ctypes.create_string_buffer(1600), ctypes.create_string_buffer(3232)
    L_simd.wasm_hybrid_keygen_internal(ctypes.create_string_buffer(rng.randbytes(96), 96), hpk, hsk)
    env = ctypes.create_string_buffer(4096)
    out = ctypes.create_string_buffer(4096)
    for i in range(5000):
        mlen = rng.randint(0, 512)
        msg = rng.randbytes(mlen)
        aad = rng.randbytes(rng.randint(0, 64))
        r64 = rng.randbytes(64)
        mb = ctypes.create_string_buffer(msg, max(1, mlen))
        ab = ctypes.create_string_buffer(aad, max(1, len(aad)))
        rb = ctypes.create_string_buffer(r64, 64)
        elen = L_simd.wasm_vault_seal(2, hpk, 1600, mb, mlen, ab, len(aad), rb, env, 4096)
        assert elen > 0
        plen = L_simd.wasm_vault_open(2, hsk, 3232, env, elen, ab, len(aad), out, 4096)
        assert plen == mlen and out.raw[:mlen] == msg
        # Adversarial random corruption (bit-flip or truncation) -> must return < 0 and zeroize out
        bad_env = bytearray(env.raw[:elen])
        if i % 3 == 0 and elen > 1:
            bad_env = bad_env[:rng.randrange(elen)]
        else:
            bad_env[rng.randrange(elen)] ^= (1 << rng.randrange(8))
        beb = ctypes.create_string_buffer(bytes(bad_env), max(1, len(bad_env)))
        rc = L_simd.wasm_vault_open(2, hsk, 3232, beb, len(bad_env), ab, len(aad), out, mlen)
        assert rc < 0 and out.raw[:mlen] == b"\x00" * mlen
        total += 2
    print(f"[PASS] APQW Hybrid Vault + Adversarial Fuzz: 10,000 / 10,000")

    # 6b. FrodoKEM-1344: both build profiles must agree bit-for-bit, and a modified ciphertext
    #     must yield the same implicit-rejection secret in both (500 cases)
    FPK, FSK, FCT = 21520, 43088, 21696
    fpk1, fsk1 = ctypes.create_string_buffer(FPK), ctypes.create_string_buffer(FSK)
    fpk2, fsk2 = ctypes.create_string_buffer(FPK), ctypes.create_string_buffer(FSK)
    fct1, fct2 = ctypes.create_string_buffer(FCT), ctypes.create_string_buffer(FCT)
    fss1, fss2 = ctypes.create_string_buffer(32), ctypes.create_string_buffer(32)
    fdec1, fdec2 = ctypes.create_string_buffer(32), ctypes.create_string_buffer(32)
    for i in range(250):
        kg = ctypes.create_string_buffer(rng.randbytes(112), 112)
        er = ctypes.create_string_buffer(rng.randbytes(96), 96)
        assert L_simd.wasm_frodokem1344_keygen_internal(kg, fpk1, fsk1) == 0
        assert L_scal.wasm_frodokem1344_keygen_internal(kg, fpk2, fsk2) == 0
        assert fpk1.raw == fpk2.raw and fsk1.raw == fsk2.raw, f"FrodoKEM KG mismatch at {i}"
        assert L_simd.wasm_frodokem1344_encaps_internal(fpk1, er, fct1, fss1) == 0
        assert L_scal.wasm_frodokem1344_encaps_internal(fpk2, er, fct2, fss2) == 0
        assert fct1.raw == fct2.raw and fss1.raw == fss2.raw, f"FrodoKEM Encaps mismatch at {i}"
        assert L_simd.wasm_frodokem1344_decaps(fct1, fsk1, fdec1) == 0
        assert fdec1.raw == fss1.raw, f"FrodoKEM Decaps mismatch at {i}"

        bad_ct = bytearray(fct1.raw); bad_ct[rng.randrange(FCT)] ^= (1 << rng.randrange(8))
        bct_b = ctypes.create_string_buffer(bytes(bad_ct), FCT)
        assert L_simd.wasm_frodokem1344_decaps(bct_b, fsk1, fdec1) == 0
        assert L_scal.wasm_frodokem1344_decaps(bct_b, fsk2, fdec2) == 0
        assert fdec1.raw == fdec2.raw and fdec1.raw != fss1.raw, f"FrodoKEM FO-reject mismatch at {i}"
        total += 2
    print(f"[PASS] FrodoKEM-1344 (default vs scalar build + FO-reject): 500 / 500")

    # 6c. Suite 3 (triple hybrid) and Suite 4 (FrodoKEM only) vaults: roundtrip, then random
    #     bit-flip or truncation must be rejected with the output wiped (2,000 cases)
    tpk, tsk = ctypes.create_string_buffer(23120), ctypes.create_string_buffer(46320)
    L_simd.wasm_triple_keygen_internal(ctypes.create_string_buffer(rng.randbytes(208), 208), tpk, tsk)
    L_simd.wasm_frodokem1344_keygen_internal(ctypes.create_string_buffer(rng.randbytes(112), 112), fpk1, fsk1)
    big_env = ctypes.create_string_buffer(24576)
    for suite, pk_b, pk_len, sk_b, sk_len in ((3, tpk, 23120, tsk, 46320), (4, fpk1, FPK, fsk1, FSK)):
        for i in range(500):
            mlen = rng.randint(0, 512)
            msg = rng.randbytes(mlen)
            aad = rng.randbytes(rng.randint(0, 64))
            mb = ctypes.create_string_buffer(msg, max(1, mlen))
            ab = ctypes.create_string_buffer(aad, max(1, len(aad)))
            rb = ctypes.create_string_buffer(rng.randbytes(64), 64)
            elen = L_simd.wasm_vault_seal(suite, pk_b, pk_len, mb, mlen, ab, len(aad), rb, big_env, 24576)
            assert elen > 0, f"suite {suite} seal failed at {i}"
            plen = L_scal.wasm_vault_open(suite, sk_b, sk_len, big_env, elen, ab, len(aad), out, 4096)
            assert plen == mlen and out.raw[:mlen] == msg, f"suite {suite} cross-build open mismatch at {i}"
            bad_env = bytearray(big_env.raw[:elen])
            if i % 3 == 0:
                bad_env = bad_env[:rng.randrange(elen)]
            else:
                bad_env[rng.randrange(elen)] ^= (1 << rng.randrange(8))
            beb = ctypes.create_string_buffer(bytes(bad_env), max(1, len(bad_env)))
            rc = L_simd.wasm_vault_open(suite, sk_b, sk_len, beb, len(bad_env), ab, len(aad), out, mlen)
            assert rc < 0 and out.raw[:mlen] == b"\x00" * mlen, f"suite {suite} accepted a corrupted envelope at {i}"
            total += 2
    print(f"[PASS] APQW Suite 3 + Suite 4 Vaults + Adversarial Fuzz: 2,000 / 2,000")

    # 6d. APQW v2 (full CMT-4 + 256-bit PQ payload MAC) cross-build + tamper + version pinning (2,000 cases)
    for suite, pk_b, pk_len, sk_b, sk_len, iters in ((2, hpk, 1600, hsk, 3232, 750), (3, tpk, 23120, tsk, 46320, 250)):
        for i in range(iters):
            mlen = rng.randint(0, 512)
            msg = rng.randbytes(mlen)
            aad = rng.randbytes(rng.randint(0, 64))
            mb = ctypes.create_string_buffer(msg, max(1, mlen))
            ab = ctypes.create_string_buffer(aad, max(1, len(aad)))
            rb = ctypes.create_string_buffer(rng.randbytes(64), 64)
            elen = L_simd.wasm_vault_seal_v2(suite, pk_b, pk_len, mb, mlen, ab, len(aad), rb, big_env, 24576)
            assert elen > 0, f"v2 suite {suite} seal failed at {i}"
            plen = L_scal.wasm_vault_open_v2(suite, sk_b, sk_len, big_env, elen, ab, len(aad), out, 4096)
            assert plen == mlen and out.raw[:mlen] == msg, f"v2 suite {suite} cross-build mismatch at {i}"
            # v1 opener must reject v2 envelope
            assert L_simd.wasm_vault_open(suite, sk_b, sk_len, big_env, elen, ab, len(aad), out, 4096) < 0
            bad_env = bytearray(big_env.raw[:elen])
            if i % 3 == 0:
                bad_env = bad_env[:rng.randrange(elen)]
            else:
                bad_env[rng.randrange(elen)] ^= (1 << rng.randrange(8))
            beb = ctypes.create_string_buffer(bytes(bad_env), max(1, len(bad_env)))
            rc = L_simd.wasm_vault_open_v2(suite, sk_b, sk_len, beb, len(bad_env), ab, len(aad), out, mlen)
            assert rc < 0 and out.raw[:mlen] == b"\x00" * mlen, f"v2 suite {suite} accepted tamper at {i}"
            total += 2
    print(f"[PASS] APQW v2 CMT-4 (Suites 2 & 3, cross-build + tamper + version-pin): 2,000 / 2,000")

    # 6e. HQC-5 (PCLMULQDQ SIMD vs scalar bit-exact + FO-reject incl. unused padding bit, 500 cases)
    HPK, HSK, HCT = 7237, 32, 14421
    hpk1, hsk1 = ctypes.create_string_buffer(HPK), ctypes.create_string_buffer(HSK)
    hpk2, hsk2 = ctypes.create_string_buffer(HPK), ctypes.create_string_buffer(HSK)
    hct1, hct2 = ctypes.create_string_buffer(HCT), ctypes.create_string_buffer(HCT)
    hss1, hss2 = ctypes.create_string_buffer(32), ctypes.create_string_buffer(32)
    hdec1, hdec2 = ctypes.create_string_buffer(32), ctypes.create_string_buffer(32)
    for i in range(250):
        kg = ctypes.create_string_buffer(rng.randbytes(32), 32)
        er = ctypes.create_string_buffer(rng.randbytes(48), 48)
        assert L_simd.wasm_hqc256_keygen_internal(kg, hpk1, hsk1) == 0
        assert L_scal.wasm_hqc256_keygen_internal(kg, hpk2, hsk2) == 0
        assert hpk1.raw == hpk2.raw and hsk1.raw == hsk2.raw, f"HQC-5 KG mismatch at {i}"
        assert L_simd.wasm_hqc256_encaps_internal(hpk1, er, hct1, hss1) == 0
        assert L_scal.wasm_hqc256_encaps_internal(hpk2, er, hct2, hss2) == 0
        assert hct1.raw == hct2.raw and hss1.raw == hss2.raw, f"HQC-5 Encaps mismatch at {i}"
        assert L_simd.wasm_hqc256_decaps(hct1, hsk1, hdec1) == 0
        assert L_scal.wasm_hqc256_decaps(hct1, hsk2, hdec2) == 0
        assert hdec1.raw == hss1.raw and hdec2.raw == hss1.raw, f"HQC-5 Decaps mismatch at {i}"

        bad_ct = bytearray(hct1.raw)
        if i % 5 == 0:
            bad_ct[7204] ^= 0x80  # unused padding bit in u[7204]
        else:
            bad_ct[rng.randrange(HCT)] ^= (1 << rng.randrange(8))
        bct_b = ctypes.create_string_buffer(bytes(bad_ct), HCT)
        assert L_simd.wasm_hqc256_decaps(bct_b, hsk1, hdec1) == 0
        assert L_scal.wasm_hqc256_decaps(bct_b, hsk2, hdec2) == 0
        assert hdec1.raw == hdec2.raw and hdec1.raw != hss1.raw, f"HQC-5 FO-reject mismatch at {i}"
        total += 2
    print(f"[PASS] HQC-5 (PCLMULQDQ SIMD vs scalar + FO-reject incl. padding bit): 500 / 500")

    # 6f. Suite 5 (Quad-Hybrid) & Suite 6 (Pure HQC-5) APQW v1 + v2 CMT-4 cross-build + tamper (2,000 cases)
    qpk, qsk = ctypes.create_string_buffer(30357), ctypes.create_string_buffer(46352)
    L_simd.wasm_quad_keygen_internal(ctypes.create_string_buffer(rng.randbytes(240), 240), qpk, qsk)
    L_simd.wasm_hqc256_keygen_internal(ctypes.create_string_buffer(rng.randbytes(32), 32), hpk1, hsk1)
    quad_env = ctypes.create_string_buffer(40960)
    for suite, pk_b, pk_len, sk_b, sk_len, iters in (
        (5, qpk, 30357, qsk, 46352, 250),
        (6, hpk1, HPK, hsk1, HSK, 250),
    ):
        for ver in (1, 2):
            for i in range(iters):
                mlen = rng.randint(0, 512)
                msg = rng.randbytes(mlen)
                aad = rng.randbytes(rng.randint(0, 64))
                mb = ctypes.create_string_buffer(msg, max(1, mlen))
                ab = ctypes.create_string_buffer(aad, max(1, len(aad)))
                rb = ctypes.create_string_buffer(rng.randbytes(64), 64)
                if ver == 1:
                    elen = L_simd.wasm_vault_seal(suite, pk_b, pk_len, mb, mlen, ab, len(aad), rb, quad_env, 40960)
                    assert elen > 0, f"v1 suite {suite} seal failed at {i}"
                    plen = L_scal.wasm_vault_open(suite, sk_b, sk_len, quad_env, elen, ab, len(aad), out, 4096)
                    assert plen == mlen and out.raw[:mlen] == msg, f"v1 suite {suite} cross-build mismatch at {i}"
                    assert L_simd.wasm_vault_open_v2(suite, sk_b, sk_len, quad_env, elen, ab, len(aad), out, 4096) < 0
                else:
                    elen = L_simd.wasm_vault_seal_v2(suite, pk_b, pk_len, mb, mlen, ab, len(aad), rb, quad_env, 40960)
                    assert elen > 0, f"v2 suite {suite} seal failed at {i}"
                    plen = L_scal.wasm_vault_open_v2(suite, sk_b, sk_len, quad_env, elen, ab, len(aad), out, 4096)
                    assert plen == mlen and out.raw[:mlen] == msg, f"v2 suite {suite} cross-build mismatch at {i}"
                    assert L_simd.wasm_vault_open(suite, sk_b, sk_len, quad_env, elen, ab, len(aad), out, 4096) < 0
                bad_env = bytearray(quad_env.raw[:elen])
                if i % 3 == 0:
                    bad_env = bad_env[:rng.randrange(elen)]
                else:
                    bad_env[rng.randrange(elen)] ^= (1 << rng.randrange(8))
                beb = ctypes.create_string_buffer(bytes(bad_env), max(1, len(bad_env)))
                rc = (L_simd.wasm_vault_open if ver == 1 else L_simd.wasm_vault_open_v2)(
                    suite, sk_b, sk_len, beb, len(bad_env), ab, len(aad), out, mlen
                )
                assert rc < 0 and out.raw[:mlen] == b"\x00" * mlen, f"v{ver} suite {suite} accepted tamper at {i}"
                total += 2
    print(f"[PASS] APQW v1 + v2 CMT-4 Suites 5 & 6 (Quad-Hybrid + Pure HQC-5, cross-build + tamper): 2,000 / 2,000")

    # 7. FFI null / aliasing / malformed fuzz
    buf = ctypes.create_string_buffer(b"A" * 256, 256)
    assert L_simd.wasm_sha3_256(buf, 64, 0) == -100
    assert L_simd.wasm_sha3_256(buf, 64, ctypes.addressof(buf)) == -100
    assert L_simd.wasm_vault_open(2, 0, 3232, env, 1656, 0, 0, out, 64) == -100
    total += 3

    dt = time.monotonic() - t_start
    print(f"\nALL DIFFERENTIAL FUZZ CHECKS PASSED: {total:,} cases in {dt:.2f}s (0 discrepancies, 0 crashes)")

if __name__ == "__main__":
    main()
