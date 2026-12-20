//! Key-Committing Authenticated Post-Quantum Vault Envelope (`APQW` v1 & `APQS` v1 Streaming).
//!
//! Supports six assumption-diverse cryptographic suites:
//! - Suite 1 (`SUITE_PURE_MLKEM1024`): Pure structured-lattice PQ (FIPS 203 ML-KEM-1024; zero EC).
//! - Suite 2 (`SUITE_HYBRID_X25519_MLKEM1024`): Rigid Curve25519 + ML-KEM-1024.
//! - Suite 3 (`SUITE_TRIPLE_HYBRID`): Conservative Triple-Hybrid
//!   (Curve25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE). Requires breaking all three
//!   independent hard problems simultaneously (elliptic curves, structured module lattices,
//!   and plain unstructured ring-degree-1 LWE).
//! - Suite 4 (`SUITE_PURE_FRODOKEM1344`): Pure unstructured-LWE PQ
//!   (ISO/BSI FrodoKEM-1344-SHAKE only; zero elliptic curves, zero polynomial rings, zero NTT).
//! - Suite 5 (`SUITE_QUAD_HYBRID`): Four-Family Quad-Hybrid
//!   (Curve25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE + HQC-5). Requires breaking four
//!   independent hard-problem families simultaneously (elliptic curves, structured module
//!   lattices, unstructured LWE, and quasi-cyclic binary error-correcting codes).
//! - Suite 6 (`SUITE_PURE_HQC256`): Pure code-based PQ
//!   (NIST Round 4 HQC-5 only; zero lattices, zero elliptic curves).
//!
//! Security properties:
//! - MAL-BIND-K-CT & BIND-K-PK KEM combiner via SP 800-185 KMAC256 (binds header,
//!   all KEM ciphertexts, and all recipient public keys).
//! - Constant-time AES-256-GCM (zero-table Boyar-Peralta bitsliced scalar + AES-NI/PCLMULQDQ).
//! - 256-bit KMAC256 key-commitment tag (defeats invisible-salamander / multi-key attacks).
//! - Volatile zeroization of all keys, shared secrets, and rejected plaintext buffers.

use crate::aes_gcm::{aes256_gcm_decrypt, aes256_gcm_encrypt};
use crate::ct::{copy_bytes, ct_eq, ct_zeroize, declassify_u8};
use crate::frodokem1344;
use crate::hqc256;
use crate::keccak::Kmac256;
use crate::mlkem1024;
use crate::secret::SecretBuf;
use crate::x25519;

pub const ENVELOPE_MAGIC: [u8; 4] = *b"APQW";
pub const STREAM_MAGIC: [u8; 4] = *b"APQS";
pub const ENVELOPE_VERSION: u8 = 1;
pub const ENVELOPE_VERSION_V2: u8 = 2;

pub const SUITE_PURE_MLKEM1024: u8 = 1;
pub const SUITE_HYBRID_X25519_MLKEM1024: u8 = 2;
pub const SUITE_TRIPLE_HYBRID: u8 = 3;
pub const SUITE_PURE_FRODOKEM1344: u8 = 4;
pub const SUITE_QUAD_HYBRID: u8 = 5;
pub const SUITE_PURE_HQC256: u8 = 6;

pub const HEADER_BYTES: usize = 8;
pub const GCM_TAG_BYTES: usize = 16;
pub const COMMIT_TAG_BYTES: usize = 32;
/// Opaque authentication failure code returned for all post-header cryptographic errors.
pub const ERR_AUTH_FAILED: i32 = -7;

pub const HYBRID_PK_BYTES: usize = 32 + mlkem1024::EK_BYTES; // 1_600
pub const HYBRID_SK_BYTES: usize = 64 + mlkem1024::DK_BYTES; // 3_232
pub const HYBRID_CT_BYTES: usize = 32 + mlkem1024::CT_BYTES; // 1_600

pub const TRIPLE_PK_BYTES: usize = HYBRID_PK_BYTES + frodokem1344::PK_BYTES; // 23_120
pub const TRIPLE_SK_BYTES: usize = HYBRID_SK_BYTES + frodokem1344::SK_BYTES; // 46_320
pub const TRIPLE_CT_BYTES: usize = HYBRID_CT_BYTES + frodokem1344::CT_BYTES; // 23_296
pub const TRIPLE_SEED_BYTES: usize = 96 + frodokem1344::KEYGEN_RAND_BYTES; // 208

pub const QUAD_PK_BYTES: usize = TRIPLE_PK_BYTES + hqc256::PK_BYTES; // 30_357
pub const QUAD_SK_BYTES: usize = TRIPLE_SK_BYTES + hqc256::SK_BYTES; // 46_352
pub const QUAD_CT_BYTES: usize = TRIPLE_CT_BYTES + hqc256::CT_BYTES; // 37_717
pub const QUAD_SEED_BYTES: usize = TRIPLE_SEED_BYTES + hqc256::KEYGEN_RAND_BYTES; // 240

pub const STREAM_PURE_HEADER_BYTES: usize = HEADER_BYTES + mlkem1024::CT_BYTES + COMMIT_TAG_BYTES;
pub const STREAM_HYBRID_HEADER_BYTES: usize = HEADER_BYTES + HYBRID_CT_BYTES + COMMIT_TAG_BYTES;
pub const STREAM_TRIPLE_HEADER_BYTES: usize = HEADER_BYTES + TRIPLE_CT_BYTES + COMMIT_TAG_BYTES;
pub const STREAM_FRODO_HEADER_BYTES: usize = HEADER_BYTES + frodokem1344::CT_BYTES + COMMIT_TAG_BYTES;
pub const STREAM_QUAD_HEADER_BYTES: usize = HEADER_BYTES + QUAD_CT_BYTES + COMMIT_TAG_BYTES;
pub const STREAM_HQC_HEADER_BYTES: usize = HEADER_BYTES + hqc256::CT_BYTES + COMMIT_TAG_BYTES;

/// Return `(pk_len, sk_len, kem_ct_len)` for a valid suite ID `1..=6`.
#[inline]
pub fn suite_sizes(suite: u8) -> Option<(usize, usize, usize)> {
    match suite {
        SUITE_PURE_MLKEM1024 => Some((mlkem1024::EK_BYTES, mlkem1024::DK_BYTES, mlkem1024::CT_BYTES)),
        SUITE_HYBRID_X25519_MLKEM1024 => Some((HYBRID_PK_BYTES, HYBRID_SK_BYTES, HYBRID_CT_BYTES)),
        SUITE_TRIPLE_HYBRID => Some((TRIPLE_PK_BYTES, TRIPLE_SK_BYTES, TRIPLE_CT_BYTES)),
        SUITE_PURE_FRODOKEM1344 => Some((frodokem1344::PK_BYTES, frodokem1344::SK_BYTES, frodokem1344::CT_BYTES)),
        SUITE_QUAD_HYBRID => Some((QUAD_PK_BYTES, QUAD_SK_BYTES, QUAD_CT_BYTES)),
        SUITE_PURE_HQC256 => Some((hqc256::PK_BYTES, hqc256::SK_BYTES, hqc256::CT_BYTES)),
        _ => None,
    }
}

/// Generate Hybrid X25519 + ML-KEM-1024 keypair from 96 bytes (`d[32] || z[32] || x_sk[32]`).
pub fn hybrid_keygen_internal(
    seed96: &[u8; 96],
    pk_out: &mut [u8; HYBRID_PK_BYTES],
    sk_out: &mut [u8; HYBRID_SK_BYTES],
) {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let mut x_sk = [0u8; 32];
    copy_bytes(&mut d, &seed96[0..32]);
    copy_bytes(&mut z, &seed96[32..64]);
    copy_bytes(&mut x_sk, &seed96[64..96]);

    let x_pk = x25519::x25519_public_key(&x_sk);
    let mut ek = [0u8; mlkem1024::EK_BYTES];
    let mut dk = [0u8; mlkem1024::DK_BYTES];
    mlkem1024::keygen_internal(&d, &z, &mut ek, &mut dk);

    copy_bytes(&mut pk_out[0..32], &x_pk);
    copy_bytes(&mut pk_out[32..HYBRID_PK_BYTES], &ek);

    copy_bytes(&mut sk_out[0..32], &x_sk);
    copy_bytes(&mut sk_out[32..64], &x_pk);
    copy_bytes(&mut sk_out[64..HYBRID_SK_BYTES], &dk);

    ct_zeroize(&mut d);
    ct_zeroize(&mut z);
    ct_zeroize(&mut x_sk);
    ct_zeroize(&mut dk);
}

/// Generate Conservative Triple-Hybrid keypair (X25519 + ML-KEM-1024 + FrodoKEM-1344-SHAKE)
/// from 208 bytes (`mlkem_d[32] || mlkem_z[32] || x_sk[32] || frodo_rand[112]`).
pub fn triple_keygen_internal(
    seed208: &[u8; TRIPLE_SEED_BYTES],
    pk_out: &mut [u8; TRIPLE_PK_BYTES],
    sk_out: &mut [u8; TRIPLE_SK_BYTES],
) {
    let hyb_seed: &[u8; 96] = seed208[0..96].try_into().unwrap();
    let frodo_seed: &[u8; frodokem1344::KEYGEN_RAND_BYTES] = seed208[96..TRIPLE_SEED_BYTES].try_into().unwrap();

    let hyb_pk: &mut [u8; HYBRID_PK_BYTES] = (&mut pk_out[0..HYBRID_PK_BYTES]).try_into().unwrap();
    let hyb_sk: &mut [u8; HYBRID_SK_BYTES] = (&mut sk_out[0..HYBRID_SK_BYTES]).try_into().unwrap();
    hybrid_keygen_internal(hyb_seed, hyb_pk, hyb_sk);

    let frodo_pk: &mut [u8; frodokem1344::PK_BYTES] =
        (&mut pk_out[HYBRID_PK_BYTES..TRIPLE_PK_BYTES]).try_into().unwrap();
    let frodo_sk: &mut [u8; frodokem1344::SK_BYTES] =
        (&mut sk_out[HYBRID_SK_BYTES..TRIPLE_SK_BYTES]).try_into().unwrap();
    frodokem1344::keygen_internal(frodo_seed, frodo_pk, frodo_sk);
}

/// Generate Four-Family Quad-Hybrid keypair (X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5)
/// from 240 bytes (`mlkem_d[32] || mlkem_z[32] || x_sk[32] || frodo_rand[112] || hqc_seed[32]`).
pub fn quad_keygen_internal(
    seed240: &[u8; QUAD_SEED_BYTES],
    pk_out: &mut [u8; QUAD_PK_BYTES],
    sk_out: &mut [u8; QUAD_SK_BYTES],
) {
    let triple_seed: &[u8; TRIPLE_SEED_BYTES] = seed240[0..TRIPLE_SEED_BYTES].try_into().unwrap();
    let hqc_seed: &[u8; hqc256::KEYGEN_RAND_BYTES] =
        seed240[TRIPLE_SEED_BYTES..QUAD_SEED_BYTES].try_into().unwrap();

    let triple_pk: &mut [u8; TRIPLE_PK_BYTES] =
        (&mut pk_out[0..TRIPLE_PK_BYTES]).try_into().unwrap();
    let triple_sk: &mut [u8; TRIPLE_SK_BYTES] =
        (&mut sk_out[0..TRIPLE_SK_BYTES]).try_into().unwrap();
    triple_keygen_internal(triple_seed, triple_pk, triple_sk);

    let hqc_pk: &mut [u8; hqc256::PK_BYTES] =
        (&mut pk_out[TRIPLE_PK_BYTES..QUAD_PK_BYTES]).try_into().unwrap();
    let hqc_sk: &mut [u8; hqc256::SK_BYTES] =
        (&mut sk_out[TRIPLE_SK_BYTES..QUAD_SK_BYTES]).try_into().unwrap();
    hqc256::keygen_internal(hqc_seed, hqc_pk, hqc_sk);
}

/// Envelope format selector for KDF and randomness-expansion domain separation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EnvelopeFormat {
    ApqwV1,
    ApqsV1,
    ApqwV2,
}

impl EnvelopeFormat {
    #[inline]
    fn kdf_domain(self, suite: u8) -> &'static [u8] {
        match (self, suite) {
            (EnvelopeFormat::ApqwV1, SUITE_PURE_MLKEM1024) => b"APQW-v1-PURE-KDF",
            (EnvelopeFormat::ApqwV1, SUITE_HYBRID_X25519_MLKEM1024) => b"APQW-v1-HYBRID-KDF",
            (EnvelopeFormat::ApqwV1, SUITE_TRIPLE_HYBRID) => b"APQW-v1-TRIPLE-KDF",
            (EnvelopeFormat::ApqwV1, SUITE_PURE_FRODOKEM1344) => b"APQW-v1-FRODO-KDF",
            (EnvelopeFormat::ApqwV1, SUITE_QUAD_HYBRID) => b"APQW-v1-QUAD-KDF",
            (EnvelopeFormat::ApqwV1, SUITE_PURE_HQC256) => b"APQW-v1-HQC-KDF",
            (EnvelopeFormat::ApqsV1, SUITE_PURE_MLKEM1024) => b"APQS-v1-PURE-KDF",
            (EnvelopeFormat::ApqsV1, SUITE_HYBRID_X25519_MLKEM1024) => b"APQS-v1-HYBRID-KDF",
            (EnvelopeFormat::ApqsV1, SUITE_TRIPLE_HYBRID) => b"APQS-v1-TRIPLE-KDF",
            (EnvelopeFormat::ApqsV1, SUITE_PURE_FRODOKEM1344) => b"APQS-v1-FRODO-KDF",
            (EnvelopeFormat::ApqsV1, SUITE_QUAD_HYBRID) => b"APQS-v1-QUAD-KDF",
            (EnvelopeFormat::ApqsV1, SUITE_PURE_HQC256) => b"APQS-v1-HQC-KDF",
            (EnvelopeFormat::ApqwV2, SUITE_PURE_MLKEM1024) => b"APQW-v2-PURE-KDF",
            (EnvelopeFormat::ApqwV2, SUITE_HYBRID_X25519_MLKEM1024) => b"APQW-v2-HYBRID-KDF",
            (EnvelopeFormat::ApqwV2, SUITE_TRIPLE_HYBRID) => b"APQW-v2-TRIPLE-KDF",
            (EnvelopeFormat::ApqwV2, SUITE_PURE_FRODOKEM1344) => b"APQW-v2-FRODO-KDF",
            (EnvelopeFormat::ApqwV2, SUITE_QUAD_HYBRID) => b"APQW-v2-QUAD-KDF",
            (EnvelopeFormat::ApqwV2, SUITE_PURE_HQC256) => b"APQW-v2-HQC-KDF",
            _ => b"",
        }
    }

    #[inline]
    fn seal_expand_domain(self) -> &'static [u8] {
        match self {
            EnvelopeFormat::ApqwV1 => b"APQW-v1-SEAL-EXPAND",
            EnvelopeFormat::ApqsV1 => b"APQS-v1-SEAL-EXPAND",
            EnvelopeFormat::ApqwV2 => b"APQW-v2-SEAL-EXPAND",
        }
    }
}

/// Expand 64-byte fresh seal entropy via KMAC256, domain-separated per envelope format and suite.
#[inline]
fn expand_seal_rand(rand64: &[u8; 64], format: EnvelopeFormat, suite: u8, out: &mut [u8]) {
    let mut kmac = Kmac256::new(rand64, format.seal_expand_domain());
    kmac.update(&[suite]);
    kmac.finalize(out);
}

/// Unified zero-copy KEM encapsulation + KMAC256 MAL-BIND-K-CT/PK key derivation for Suites 1..=4.
/// Writes the KEM ciphertext directly into `kem_ct_out` and fills `kdf_out` (`76` B for APQW or `71` B for APQS).
fn suite_encaps_and_kdf(
    suite: u8,
    format: EnvelopeFormat,
    header: &[u8; HEADER_BYTES],
    pk: &[u8],
    rand64: &[u8; 64],
    kem_ct_out: &mut [u8],
    kdf_out: &mut [u8],
) -> i32 {
    let dom = format.kdf_domain(suite);
    match suite {
        SUITE_PURE_MLKEM1024 => {
            let ek: &[u8; mlkem1024::EK_BYTES] = pk.try_into().unwrap();
            let ct_mlkem: &mut [u8; mlkem1024::CT_BYTES] = kem_ct_out.try_into().unwrap();
            let mut m_rand = SecretBuf::<32>::zeroed();
            copy_bytes(m_rand.as_mut_slice(), &rand64[0..32]);
            let mut ss_mlkem = SecretBuf::<32>::zeroed();
            let ok = mlkem1024::encaps_internal(ek, m_rand.as_array(), ct_mlkem, ss_mlkem.as_mut_array());
            if !ok {
                return -4;
            }
            let mut kmac = Kmac256::new(ss_mlkem.as_slice(), dom);
            kmac.update(header);
            kmac.update(ct_mlkem);
            kmac.update(ek);
            kmac.finalize(kdf_out);
            0
        }
        SUITE_HYBRID_X25519_MLKEM1024 => {
            let pk_x: &[u8; 32] = pk[0..32].try_into().unwrap();
            let ek: &[u8; mlkem1024::EK_BYTES] = pk[32..HYBRID_PK_BYTES].try_into().unwrap();

            let mut m_rand = SecretBuf::<32>::zeroed();
            let mut ephem_sk = SecretBuf::<32>::zeroed();
            copy_bytes(m_rand.as_mut_slice(), &rand64[0..32]);
            copy_bytes(ephem_sk.as_mut_slice(), &rand64[32..64]);

            let ct_x = x25519::x25519_public_key(ephem_sk.as_array());
            let ss_x = SecretBuf::from_array(x25519::x25519_scalarmult(ephem_sk.as_array(), pk_x));
            ephem_sk.zeroize();
            if x25519::x25519_is_zero(ss_x.as_array()) == 1 {
                return -5;
            }

            let ct_mlkem: &mut [u8; mlkem1024::CT_BYTES] =
                (&mut kem_ct_out[32..HYBRID_CT_BYTES]).try_into().unwrap();
            let mut ss_mlkem = SecretBuf::<32>::zeroed();
            let ok = mlkem1024::encaps_internal(ek, m_rand.as_array(), ct_mlkem, ss_mlkem.as_mut_array());
            if !ok {
                return -4;
            }
            copy_bytes(&mut kem_ct_out[0..32], &ct_x);

            let mut combined = SecretBuf::<64>::zeroed();
            copy_bytes(&mut combined.as_mut_slice()[0..32], ss_mlkem.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[32..64], ss_x.as_slice());
            let mut kmac = Kmac256::new(combined.as_slice(), dom);
            kmac.update(header);
            kmac.update(&ct_x);
            kmac.update(&kem_ct_out[32..HYBRID_CT_BYTES]);
            kmac.update(pk_x);
            kmac.update(ek);
            kmac.finalize(kdf_out);
            0
        }
        SUITE_TRIPLE_HYBRID => {
            let pk_x: &[u8; 32] = pk[0..32].try_into().unwrap();
            let ek: &[u8; mlkem1024::EK_BYTES] = pk[32..HYBRID_PK_BYTES].try_into().unwrap();
            let pk_frodo: &[u8; frodokem1344::PK_BYTES] =
                pk[HYBRID_PK_BYTES..TRIPLE_PK_BYTES].try_into().unwrap();

            let mut exp = SecretBuf::<160>::zeroed();
            expand_seal_rand(rand64, format, suite, exp.as_mut_array());
            let m_rand: &[u8; 32] = exp.as_slice()[0..32].try_into().unwrap();
            let ephem_sk: &[u8; 32] = exp.as_slice()[32..64].try_into().unwrap();
            let frodo_rand: &[u8; frodokem1344::ENCAPS_RAND_BYTES] =
                exp.as_slice()[64..160].try_into().unwrap();

            let ct_x = x25519::x25519_public_key(ephem_sk);
            let ss_x = SecretBuf::from_array(x25519::x25519_scalarmult(ephem_sk, pk_x));
            if x25519::x25519_is_zero(ss_x.as_array()) == 1 {
                return -5;
            }

            let mut ss_mlkem = SecretBuf::<32>::zeroed();
            {
                let ct_mlkem: &mut [u8; mlkem1024::CT_BYTES] =
                    (&mut kem_ct_out[32..HYBRID_CT_BYTES]).try_into().unwrap();
                if !mlkem1024::encaps_internal(ek, m_rand, ct_mlkem, ss_mlkem.as_mut_array()) {
                    return -4;
                }
            }
            let mut ss_frodo = SecretBuf::<32>::zeroed();
            {
                let ct_frodo: &mut [u8; frodokem1344::CT_BYTES] =
                    (&mut kem_ct_out[HYBRID_CT_BYTES..TRIPLE_CT_BYTES]).try_into().unwrap();
                frodokem1344::encaps_internal(pk_frodo, frodo_rand, ct_frodo, ss_frodo.as_mut_array());
            }
            exp.zeroize();
            copy_bytes(&mut kem_ct_out[0..32], &ct_x);

            let mut combined = SecretBuf::<96>::zeroed();
            copy_bytes(&mut combined.as_mut_slice()[0..32], ss_mlkem.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[32..64], ss_frodo.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[64..96], ss_x.as_slice());
            let mut kmac = Kmac256::new(combined.as_slice(), dom);
            kmac.update(header);
            kmac.update(kem_ct_out); // ct_x || ct_mlkem || ct_frodo
            kmac.update(pk); // pk_x || ek_mlkem || pk_frodo
            kmac.finalize(kdf_out);
            0
        }
        SUITE_PURE_FRODOKEM1344 => {
            let pk_frodo: &[u8; frodokem1344::PK_BYTES] = pk.try_into().unwrap();
            let ct_frodo: &mut [u8; frodokem1344::CT_BYTES] = kem_ct_out.try_into().unwrap();
            let mut exp = SecretBuf::<160>::zeroed();
            expand_seal_rand(rand64, format, suite, exp.as_mut_array());
            let frodo_rand: &[u8; frodokem1344::ENCAPS_RAND_BYTES] =
                exp.as_slice()[64..160].try_into().unwrap();
            let mut ss_frodo = SecretBuf::<32>::zeroed();
            frodokem1344::encaps_internal(pk_frodo, frodo_rand, ct_frodo, ss_frodo.as_mut_array());
            exp.zeroize();

            let mut kmac = Kmac256::new(ss_frodo.as_slice(), dom);
            kmac.update(header);
            kmac.update(ct_frodo);
            kmac.update(pk_frodo);
            kmac.finalize(kdf_out);
            0
        }
        SUITE_QUAD_HYBRID => {
            let pk_x: &[u8; 32] = pk[0..32].try_into().unwrap();
            let ek: &[u8; mlkem1024::EK_BYTES] = pk[32..HYBRID_PK_BYTES].try_into().unwrap();
            let pk_frodo: &[u8; frodokem1344::PK_BYTES] =
                pk[HYBRID_PK_BYTES..TRIPLE_PK_BYTES].try_into().unwrap();
            let pk_hqc: &[u8; hqc256::PK_BYTES] =
                pk[TRIPLE_PK_BYTES..QUAD_PK_BYTES].try_into().unwrap();

            let mut exp = SecretBuf::<208>::zeroed();
            expand_seal_rand(rand64, format, suite, exp.as_mut_slice());
            let m_rand: &[u8; 32] = exp.as_slice()[0..32].try_into().unwrap();
            let ephem_sk: &[u8; 32] = exp.as_slice()[32..64].try_into().unwrap();
            let frodo_rand: &[u8; frodokem1344::ENCAPS_RAND_BYTES] =
                exp.as_slice()[64..160].try_into().unwrap();
            let hqc_rand: &[u8; hqc256::ENCAPS_RAND_BYTES] =
                exp.as_slice()[160..208].try_into().unwrap();

            let ct_x = x25519::x25519_public_key(ephem_sk);
            let ss_x = SecretBuf::from_array(x25519::x25519_scalarmult(ephem_sk, pk_x));
            if x25519::x25519_is_zero(ss_x.as_array()) == 1 {
                return -5;
            }

            let mut ss_mlkem = SecretBuf::<32>::zeroed();
            {
                let ct_mlkem: &mut [u8; mlkem1024::CT_BYTES] =
                    (&mut kem_ct_out[32..HYBRID_CT_BYTES]).try_into().unwrap();
                if !mlkem1024::encaps_internal(ek, m_rand, ct_mlkem, ss_mlkem.as_mut_array()) {
                    return -4;
                }
            }
            let mut ss_frodo = SecretBuf::<32>::zeroed();
            {
                let ct_frodo: &mut [u8; frodokem1344::CT_BYTES] =
                    (&mut kem_ct_out[HYBRID_CT_BYTES..TRIPLE_CT_BYTES]).try_into().unwrap();
                frodokem1344::encaps_internal(pk_frodo, frodo_rand, ct_frodo, ss_frodo.as_mut_array());
            }
            let mut ss_hqc = SecretBuf::<32>::zeroed();
            {
                let ct_hqc: &mut [u8; hqc256::CT_BYTES] =
                    (&mut kem_ct_out[TRIPLE_CT_BYTES..QUAD_CT_BYTES]).try_into().unwrap();
                hqc256::encaps_internal(pk_hqc, hqc_rand, ct_hqc, ss_hqc.as_mut_array());
            }
            exp.zeroize();
            copy_bytes(&mut kem_ct_out[0..32], &ct_x);

            let mut combined = SecretBuf::<128>::zeroed();
            copy_bytes(&mut combined.as_mut_slice()[0..32], ss_mlkem.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[32..64], ss_frodo.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[64..96], ss_hqc.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[96..128], ss_x.as_slice());
            let mut kmac = Kmac256::new(combined.as_slice(), dom);
            kmac.update(header);
            kmac.update(kem_ct_out); // ct_x || ct_mlkem || ct_frodo || ct_hqc
            kmac.update(pk); // pk_x || ek_mlkem || pk_frodo || pk_hqc
            kmac.finalize(kdf_out);
            0
        }
        SUITE_PURE_HQC256 => {
            let pk_hqc: &[u8; hqc256::PK_BYTES] = pk.try_into().unwrap();
            let ct_hqc: &mut [u8; hqc256::CT_BYTES] = kem_ct_out.try_into().unwrap();
            let mut exp = SecretBuf::<{ hqc256::ENCAPS_RAND_BYTES }>::zeroed();
            expand_seal_rand(rand64, format, suite, exp.as_mut_slice());
            let mut ss_hqc = SecretBuf::<32>::zeroed();
            hqc256::encaps_internal(pk_hqc, exp.as_array(), ct_hqc, ss_hqc.as_mut_array());
            exp.zeroize();

            let mut kmac = Kmac256::new(ss_hqc.as_slice(), dom);
            kmac.update(header);
            kmac.update(ct_hqc);
            kmac.update(pk_hqc);
            kmac.finalize(kdf_out);
            0
        }
        _ => -2,
    }
}

/// Unified zero-copy KEM decapsulation + KMAC256 MAL-BIND-K-CT/PK key derivation for Suites 1..=4.
fn suite_decaps_and_kdf(
    suite: u8,
    format: EnvelopeFormat,
    header: &[u8; HEADER_BYTES],
    sk: &[u8],
    kem_ct: &[u8],
    kdf_out: &mut [u8],
) -> i32 {
    let dom = format.kdf_domain(suite);
    match suite {
        SUITE_PURE_MLKEM1024 => {
            let dk: &[u8; mlkem1024::DK_BYTES] = sk.try_into().unwrap();
            let ct_mlkem: &[u8; mlkem1024::CT_BYTES] = kem_ct.try_into().unwrap();
            let ek = &dk[384 * mlkem1024::K..768 * mlkem1024::K + 32];
            let mut ss_mlkem = SecretBuf::<32>::zeroed();
            if !mlkem1024::decapsulate(ct_mlkem, dk, ss_mlkem.as_mut_array()) {
                return ERR_AUTH_FAILED;
            }
            let mut kmac = Kmac256::new(ss_mlkem.as_slice(), dom);
            kmac.update(header);
            kmac.update(ct_mlkem);
            kmac.update(ek);
            kmac.finalize(kdf_out);
            0
        }
        SUITE_HYBRID_X25519_MLKEM1024 => {
            let x_sk: &[u8; 32] = sk[0..32].try_into().unwrap();
            let pk_x = &sk[32..64];
            let dk: &[u8; mlkem1024::DK_BYTES] = sk[64..HYBRID_SK_BYTES].try_into().unwrap();
            let ct_x: &[u8; 32] = kem_ct[0..32].try_into().unwrap();
            let ct_mlkem: &[u8; mlkem1024::CT_BYTES] = kem_ct[32..HYBRID_CT_BYTES].try_into().unwrap();
            let ek = &dk[384 * mlkem1024::K..768 * mlkem1024::K + 32];

            let ss_x = SecretBuf::from_array(x25519::x25519_scalarmult(x_sk, ct_x));
            let x_zero = x25519::x25519_is_zero(ss_x.as_array());
            let mut ss_mlkem = SecretBuf::<32>::zeroed();
            let ok = mlkem1024::decapsulate(ct_mlkem, dk, ss_mlkem.as_mut_array());
            if !ok || x_zero == 1 {
                return ERR_AUTH_FAILED;
            }

            let mut combined = SecretBuf::<64>::zeroed();
            copy_bytes(&mut combined.as_mut_slice()[0..32], ss_mlkem.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[32..64], ss_x.as_slice());
            let mut kmac = Kmac256::new(combined.as_slice(), dom);
            kmac.update(header);
            kmac.update(ct_x);
            kmac.update(ct_mlkem);
            kmac.update(pk_x);
            kmac.update(ek);
            kmac.finalize(kdf_out);
            0
        }
        SUITE_TRIPLE_HYBRID => {
            let x_sk: &[u8; 32] = sk[0..32].try_into().unwrap();
            let pk_x = &sk[32..64];
            let dk: &[u8; mlkem1024::DK_BYTES] = sk[64..HYBRID_SK_BYTES].try_into().unwrap();
            let sk_frodo: &[u8; frodokem1344::SK_BYTES] =
                sk[HYBRID_SK_BYTES..TRIPLE_SK_BYTES].try_into().unwrap();

            let ct_x: &[u8; 32] = kem_ct[0..32].try_into().unwrap();
            let ct_mlkem: &[u8; mlkem1024::CT_BYTES] = kem_ct[32..HYBRID_CT_BYTES].try_into().unwrap();
            let ct_frodo: &[u8; frodokem1344::CT_BYTES] =
                kem_ct[HYBRID_CT_BYTES..TRIPLE_CT_BYTES].try_into().unwrap();

            let ek = &dk[384 * mlkem1024::K..768 * mlkem1024::K + 32];
            let pk_frodo = &sk_frodo[frodokem1344::SS_BYTES..frodokem1344::SS_BYTES + frodokem1344::PK_BYTES];

            let ss_x = SecretBuf::from_array(x25519::x25519_scalarmult(x_sk, ct_x));
            let x_zero = x25519::x25519_is_zero(ss_x.as_array());
            let mut ss_mlkem = SecretBuf::<32>::zeroed();
            let ok = mlkem1024::decapsulate(ct_mlkem, dk, ss_mlkem.as_mut_array());
            let mut ss_frodo = SecretBuf::<32>::zeroed();
            frodokem1344::decapsulate(ct_frodo, sk_frodo, ss_frodo.as_mut_array());

            if !ok || x_zero == 1 {
                return ERR_AUTH_FAILED;
            }

            let mut combined = SecretBuf::<96>::zeroed();
            copy_bytes(&mut combined.as_mut_slice()[0..32], ss_mlkem.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[32..64], ss_frodo.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[64..96], ss_x.as_slice());
            let mut kmac = Kmac256::new(combined.as_slice(), dom);
            kmac.update(header);
            kmac.update(kem_ct);
            kmac.update(pk_x);
            kmac.update(ek);
            kmac.update(pk_frodo);
            kmac.finalize(kdf_out);
            0
        }
        SUITE_PURE_FRODOKEM1344 => {
            let sk_frodo: &[u8; frodokem1344::SK_BYTES] = sk.try_into().unwrap();
            let ct_frodo: &[u8; frodokem1344::CT_BYTES] = kem_ct.try_into().unwrap();
            let pk_frodo = &sk_frodo[frodokem1344::SS_BYTES..frodokem1344::SS_BYTES + frodokem1344::PK_BYTES];
            let mut ss_frodo = SecretBuf::<32>::zeroed();
            frodokem1344::decapsulate(ct_frodo, sk_frodo, ss_frodo.as_mut_array());

            let mut kmac = Kmac256::new(ss_frodo.as_slice(), dom);
            kmac.update(header);
            kmac.update(ct_frodo);
            kmac.update(pk_frodo);
            kmac.finalize(kdf_out);
            0
        }
        SUITE_QUAD_HYBRID => {
            let x_sk: &[u8; 32] = sk[0..32].try_into().unwrap();
            let pk_x = &sk[32..64];
            let dk: &[u8; mlkem1024::DK_BYTES] = sk[64..HYBRID_SK_BYTES].try_into().unwrap();
            let sk_frodo: &[u8; frodokem1344::SK_BYTES] =
                sk[HYBRID_SK_BYTES..TRIPLE_SK_BYTES].try_into().unwrap();
            let sk_hqc: &[u8; hqc256::SK_BYTES] =
                sk[TRIPLE_SK_BYTES..QUAD_SK_BYTES].try_into().unwrap();

            let ct_x: &[u8; 32] = kem_ct[0..32].try_into().unwrap();
            let ct_mlkem: &[u8; mlkem1024::CT_BYTES] = kem_ct[32..HYBRID_CT_BYTES].try_into().unwrap();
            let ct_frodo: &[u8; frodokem1344::CT_BYTES] =
                kem_ct[HYBRID_CT_BYTES..TRIPLE_CT_BYTES].try_into().unwrap();
            let ct_hqc: &[u8; hqc256::CT_BYTES] =
                kem_ct[TRIPLE_CT_BYTES..QUAD_CT_BYTES].try_into().unwrap();

            let ek = &dk[384 * mlkem1024::K..768 * mlkem1024::K + 32];
            let pk_frodo = &sk_frodo[frodokem1344::SS_BYTES..frodokem1344::SS_BYTES + frodokem1344::PK_BYTES];

            let ss_x = SecretBuf::from_array(x25519::x25519_scalarmult(x_sk, ct_x));
            let x_zero = x25519::x25519_is_zero(ss_x.as_array());
            let mut ss_mlkem = SecretBuf::<32>::zeroed();
            let ok = mlkem1024::decapsulate(ct_mlkem, dk, ss_mlkem.as_mut_array());
            let mut ss_frodo = SecretBuf::<32>::zeroed();
            frodokem1344::decapsulate(ct_frodo, sk_frodo, ss_frodo.as_mut_array());
            let mut ss_hqc = SecretBuf::<32>::zeroed();
            let mut pk_hqc = [0u8; hqc256::PK_BYTES];
            hqc256::decapsulate_with_pk(ct_hqc, sk_hqc, ss_hqc.as_mut_array(), Some(&mut pk_hqc));

            if !ok || x_zero == 1 {
                ct_zeroize(&mut pk_hqc);
                return ERR_AUTH_FAILED;
            }

            let mut combined = SecretBuf::<128>::zeroed();
            copy_bytes(&mut combined.as_mut_slice()[0..32], ss_mlkem.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[32..64], ss_frodo.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[64..96], ss_hqc.as_slice());
            copy_bytes(&mut combined.as_mut_slice()[96..128], ss_x.as_slice());
            let mut kmac = Kmac256::new(combined.as_slice(), dom);
            kmac.update(header);
            kmac.update(kem_ct);
            kmac.update(pk_x);
            kmac.update(ek);
            kmac.update(pk_frodo);
            kmac.update(&pk_hqc);
            kmac.finalize(kdf_out);
            ct_zeroize(&mut pk_hqc);
            0
        }
        SUITE_PURE_HQC256 => {
            let sk_hqc: &[u8; hqc256::SK_BYTES] = sk.try_into().unwrap();
            let ct_hqc: &[u8; hqc256::CT_BYTES] = kem_ct.try_into().unwrap();
            let mut ss_hqc = SecretBuf::<32>::zeroed();
            let mut pk_hqc = [0u8; hqc256::PK_BYTES];
            hqc256::decapsulate_with_pk(ct_hqc, sk_hqc, ss_hqc.as_mut_array(), Some(&mut pk_hqc));

            let mut kmac = Kmac256::new(ss_hqc.as_slice(), dom);
            kmac.update(header);
            kmac.update(ct_hqc);
            kmac.update(&pk_hqc);
            kmac.finalize(kdf_out);
            ct_zeroize(&mut pk_hqc);
            0
        }
        _ => -3,
    }
}

/// APQW v1 key-commitment tag (CMT-1: binds commit_key, header, kem_ct, gcm_tag, aad).
fn compute_key_commitment(
    commit_key: &[u8; 32],
    header: &[u8; HEADER_BYTES],
    kem_ct: &[u8],
    gcm_tag: &[u8; GCM_TAG_BYTES],
    aad: &[u8],
    out: &mut [u8; COMMIT_TAG_BYTES],
) {
    let mut kmac = Kmac256::new(commit_key, b"APQW-v1-KEY-COMMIT");
    kmac.update(header);
    kmac.update(kem_ct);
    kmac.update(gcm_tag);
    kmac.update(aad);
    kmac.finalize(out);
}

/// APQW v2 full CMT-4 commitment + 256-bit post-quantum payload MAC:
/// binds commit_key (hence aes_key, gcm_iv, pk), header, kem_ct, length-prefixed AAD,
/// length-prefixed AEAD ciphertext, and gcm_tag. Defeats malicious-sender GHASH equivocation
/// and upgrades payload integrity from 128-bit GHASH to 256-bit KMAC256.
fn compute_cmt4_tag(
    commit_key: &[u8; 32],
    header: &[u8; HEADER_BYTES],
    kem_ct: &[u8],
    aad: &[u8],
    aead_ct: &[u8],
    gcm_tag: &[u8; GCM_TAG_BYTES],
    out: &mut [u8; COMMIT_TAG_BYTES],
) {
    let mut kmac = Kmac256::new(commit_key, b"APQW-v2-CMT4");
    kmac.update(header);
    kmac.update(kem_ct);
    kmac.update(&(aad.len() as u64).to_le_bytes());
    kmac.update(aad);
    kmac.update(&(aead_ct.len() as u64).to_le_bytes());
    kmac.update(aead_ct);
    kmac.update(gcm_tag);
    kmac.finalize(out);
}

/// Checked `usize -> i32` conversion for public FFI return lengths (guards 64-bit native callers).
#[inline(always)]
fn checked_i32_len(n: usize) -> Option<i32> {
    if n <= i32::MAX as usize {
        Some(n as i32)
    } else {
        None
    }
}

/// Seal a plaintext into a key-committing authenticated post-quantum envelope (Suites 1..=4).
pub fn vault_seal(
    suite: u8,
    pk: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    rand64: &[u8; 64],
    out: &mut [u8],
) -> i32 {
    let (expected_pk, _, kem_ct_len) = match suite_sizes(suite) {
        Some(s) => s,
        None => return -2,
    };
    if pk.len() != expected_pk {
        return -1;
    }

    let overhead = HEADER_BYTES + kem_ct_len + GCM_TAG_BYTES + COMMIT_TAG_BYTES;
    let total_len = match plaintext.len().checked_add(overhead) {
        Some(n) => n,
        None => return -3,
    };
    let total_len_i32 = match checked_i32_len(total_len) {
        Some(v) => v,
        None => return -3,
    };
    if out.len() < total_len {
        return -3;
    }

    let header: [u8; HEADER_BYTES] = [
        ENVELOPE_MAGIC[0],
        ENVELOPE_MAGIC[1],
        ENVELOPE_MAGIC[2],
        ENVELOPE_MAGIC[3],
        ENVELOPE_VERSION,
        suite,
        0,
        0,
    ];
    copy_bytes(&mut out[0..HEADER_BYTES], &header);

    let mut raw = SecretBuf::<76>::zeroed(); // 32 aes_key || 12 gcm_iv || 32 commit_key
    let rc = suite_encaps_and_kdf(
        suite,
        EnvelopeFormat::ApqwV1,
        &header,
        pk,
        rand64,
        &mut out[HEADER_BYTES..HEADER_BYTES + kem_ct_len],
        raw.as_mut_slice(),
    );
    if rc != 0 {
        return rc;
    }

    let mut aes_key = SecretBuf::<32>::zeroed();
    let mut gcm_iv = SecretBuf::<12>::zeroed();
    let mut commit_key = SecretBuf::<32>::zeroed();
    copy_bytes(aes_key.as_mut_slice(), &raw.as_slice()[0..32]);
    copy_bytes(gcm_iv.as_mut_slice(), &raw.as_slice()[32..44]);
    copy_bytes(commit_key.as_mut_slice(), &raw.as_slice()[44..76]);
    raw.zeroize();

    let ct_off = HEADER_BYTES + kem_ct_len;
    let tag_off = ct_off + plaintext.len();
    let commit_off = tag_off + GCM_TAG_BYTES;

    let mut gcm_aad = [0u8; 64];
    {
        let mut sp = crate::keccak::Sponge::shake256();
        sp.absorb(b"APQW-v1-AAD");
        sp.absorb(&header);
        sp.absorb(&out[HEADER_BYTES..ct_off]);
        sp.absorb(&(aad.len() as u64).to_le_bytes());
        sp.absorb(aad);
        sp.finalize(0x1F);
        sp.squeeze(&mut gcm_aad);
    }

    let mut gcm_tag = [0u8; GCM_TAG_BYTES];
    let ok = aes256_gcm_encrypt(
        aes_key.as_array(),
        gcm_iv.as_array(),
        &gcm_aad,
        plaintext,
        &mut out[ct_off..tag_off],
        &mut gcm_tag,
    );
    copy_bytes(&mut out[tag_off..commit_off], &gcm_tag);

    let mut commit_tag = [0u8; COMMIT_TAG_BYTES];
    compute_key_commitment(
        commit_key.as_array(),
        &header,
        &out[HEADER_BYTES..ct_off],
        &gcm_tag,
        aad,
        &mut commit_tag,
    );
    copy_bytes(&mut out[commit_off..commit_off + COMMIT_TAG_BYTES], &commit_tag);

    if ok { total_len_i32 } else { -6 }
}

/// Open and authenticate a post-quantum envelope (Suites 1..=4).
/// Verifies both the 256-bit KMAC256 key-commitment tag and the 128-bit AES-256-GCM tag
/// in constant time. On any error the whole of `out` is wiped, not just the plaintext prefix.
pub fn vault_open(
    expected_suite: u8,
    sk: &[u8],
    envelope: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> i32 {
    if envelope.len() < HEADER_BYTES + GCM_TAG_BYTES + COMMIT_TAG_BYTES {
        ct_zeroize(out);
        return -1;
    }
    if ct_eq(&envelope[0..4], &ENVELOPE_MAGIC) != 1 {
        ct_zeroize(out);
        return -2;
    }
    if envelope[4] != ENVELOPE_VERSION || envelope[5] != expected_suite || envelope[6] != 0 || envelope[7] != 0 {
        ct_zeroize(out);
        return -3;
    }

    let (_, expected_sk, kem_ct_len) = match suite_sizes(expected_suite) {
        Some(s) => s,
        None => {
            ct_zeroize(out);
            return -3;
        }
    };
    if sk.len() != expected_sk {
        ct_zeroize(out);
        return -4;
    }

    let min_len = HEADER_BYTES + kem_ct_len + GCM_TAG_BYTES + COMMIT_TAG_BYTES;
    if envelope.len() < min_len {
        ct_zeroize(out);
        return -5;
    }
    let pt_len = envelope.len() - min_len;
    let pt_len_i32 = match checked_i32_len(pt_len) {
        Some(v) => v,
        None => {
            ct_zeroize(out);
            return -6;
        }
    };
    if out.len() < pt_len {
        ct_zeroize(out);
        return -6;
    }

    let mut header = [0u8; HEADER_BYTES];
    copy_bytes(&mut header, &envelope[0..HEADER_BYTES]);
    let kem_ct = &envelope[HEADER_BYTES..HEADER_BYTES + kem_ct_len];
    let aead_ct = &envelope[HEADER_BYTES + kem_ct_len..HEADER_BYTES + kem_ct_len + pt_len];
    let mut gcm_tag = [0u8; GCM_TAG_BYTES];
    copy_bytes(
        &mut gcm_tag,
        &envelope[HEADER_BYTES + kem_ct_len + pt_len..HEADER_BYTES + kem_ct_len + pt_len + GCM_TAG_BYTES],
    );
    let mut got_commit = [0u8; COMMIT_TAG_BYTES];
    copy_bytes(
        &mut got_commit,
        &envelope[envelope.len() - COMMIT_TAG_BYTES..envelope.len()],
    );

    let mut raw = SecretBuf::<76>::zeroed();
    let rc = suite_decaps_and_kdf(expected_suite, EnvelopeFormat::ApqwV1, &header, sk, kem_ct, raw.as_mut_slice());
    if rc != 0 {
        ct_zeroize(out);
        return ERR_AUTH_FAILED;
    }

    let mut aes_key = SecretBuf::<32>::zeroed();
    let mut gcm_iv = SecretBuf::<12>::zeroed();
    let mut commit_key = SecretBuf::<32>::zeroed();
    copy_bytes(aes_key.as_mut_slice(), &raw.as_slice()[0..32]);
    copy_bytes(gcm_iv.as_mut_slice(), &raw.as_slice()[32..44]);
    copy_bytes(commit_key.as_mut_slice(), &raw.as_slice()[44..76]);
    raw.zeroize();

    // Verify 256-bit KMAC256 key-commitment tag first (constant-time)
    let mut expected_commit = SecretBuf::<COMMIT_TAG_BYTES>::zeroed();
    compute_key_commitment(commit_key.as_array(), &header, kem_ct, &gcm_tag, aad, expected_commit.as_mut_array());
    let commit_ok = declassify_u8(ct_eq(expected_commit.as_slice(), &got_commit));
    expected_commit.zeroize();
    commit_key.zeroize();

    if commit_ok != 1 {
        ct_zeroize(out);
        return ERR_AUTH_FAILED;
    }

    let mut gcm_aad = [0u8; 64];
    {
        let mut sp = crate::keccak::Sponge::shake256();
        sp.absorb(b"APQW-v1-AAD");
        sp.absorb(&header);
        sp.absorb(kem_ct);
        sp.absorb(&(aad.len() as u64).to_le_bytes());
        sp.absorb(aad);
        sp.finalize(0x1F);
        sp.squeeze(&mut gcm_aad);
    }

    let dec_ok = aes256_gcm_decrypt(
        aes_key.as_array(),
        gcm_iv.as_array(),
        &gcm_aad,
        aead_ct,
        &gcm_tag,
        &mut out[0..pt_len],
    );

    if !dec_ok {
        ct_zeroize(out);
        return ERR_AUTH_FAILED;
    }
    pt_len_i32
}

/// Seal a plaintext into an `APQW` v2 full CMT-4 envelope (Suites 1..=4).
///
/// Identical wire overhead to `APQW` v1 (`8 + kem_ct + pt + 16 + 32`), but upgrades the
/// commitment tag to full CMT-4 (`APQW-v2-CMT4` over header, KEM ciphertext, length-prefixed
/// AAD, length-prefixed AEAD ciphertext, and GCM tag). This closes malicious-sender GHASH
/// equivocation, upgrades payload integrity to 256-bit post-quantum KMAC256, and eliminates
/// the failure-stage timing split between ciphertext tamper and header/tag tamper.
pub fn vault_seal_v2(
    suite: u8,
    pk: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    rand64: &[u8; 64],
    out: &mut [u8],
) -> i32 {
    let (expected_pk, _, kem_ct_len) = match suite_sizes(suite) {
        Some(s) => s,
        None => return -2,
    };
    if pk.len() != expected_pk {
        return -1;
    }

    let overhead = HEADER_BYTES + kem_ct_len + GCM_TAG_BYTES + COMMIT_TAG_BYTES;
    let total_len = match plaintext.len().checked_add(overhead) {
        Some(n) => n,
        None => return -3,
    };
    let total_len_i32 = match checked_i32_len(total_len) {
        Some(v) => v,
        None => return -3,
    };
    if out.len() < total_len {
        return -3;
    }

    let header: [u8; HEADER_BYTES] = [
        ENVELOPE_MAGIC[0],
        ENVELOPE_MAGIC[1],
        ENVELOPE_MAGIC[2],
        ENVELOPE_MAGIC[3],
        ENVELOPE_VERSION_V2,
        suite,
        0,
        0,
    ];
    copy_bytes(&mut out[0..HEADER_BYTES], &header);

    let mut raw = SecretBuf::<76>::zeroed(); // 32 aes_key || 12 gcm_iv || 32 commit_key
    let rc = suite_encaps_and_kdf(
        suite,
        EnvelopeFormat::ApqwV2,
        &header,
        pk,
        rand64,
        &mut out[HEADER_BYTES..HEADER_BYTES + kem_ct_len],
        raw.as_mut_slice(),
    );
    if rc != 0 {
        return rc;
    }

    let mut aes_key = SecretBuf::<32>::zeroed();
    let mut gcm_iv = SecretBuf::<12>::zeroed();
    let mut commit_key = SecretBuf::<32>::zeroed();
    copy_bytes(aes_key.as_mut_slice(), &raw.as_slice()[0..32]);
    copy_bytes(gcm_iv.as_mut_slice(), &raw.as_slice()[32..44]);
    copy_bytes(commit_key.as_mut_slice(), &raw.as_slice()[44..76]);
    raw.zeroize();

    let ct_off = HEADER_BYTES + kem_ct_len;
    let tag_off = ct_off + plaintext.len();
    let commit_off = tag_off + GCM_TAG_BYTES;

    let mut gcm_aad = [0u8; 64];
    {
        let mut sp = crate::keccak::Sponge::shake256();
        sp.absorb(b"APQW-v2-AAD");
        sp.absorb(&header);
        sp.absorb(&out[HEADER_BYTES..ct_off]);
        sp.absorb(&(aad.len() as u64).to_le_bytes());
        sp.absorb(aad);
        sp.finalize(0x1F);
        sp.squeeze(&mut gcm_aad);
    }

    let mut gcm_tag = [0u8; GCM_TAG_BYTES];
    let ok = aes256_gcm_encrypt(
        aes_key.as_array(),
        gcm_iv.as_array(),
        &gcm_aad,
        plaintext,
        &mut out[ct_off..tag_off],
        &mut gcm_tag,
    );
    copy_bytes(&mut out[tag_off..commit_off], &gcm_tag);

    let mut commit_tag = [0u8; COMMIT_TAG_BYTES];
    compute_cmt4_tag(
        commit_key.as_array(),
        &header,
        &out[HEADER_BYTES..ct_off],
        aad,
        &out[ct_off..tag_off],
        &gcm_tag,
        &mut commit_tag,
    );
    copy_bytes(&mut out[commit_off..commit_off + COMMIT_TAG_BYTES], &commit_tag);

    if ok { total_len_i32 } else { -6 }
}

/// Open and authenticate an `APQW` v2 full CMT-4 envelope (Suites 1..=4).
/// Rejects `APQW` v1 envelopes (no version downgrade). Authenticates the entire envelope
/// including `aead_ct` via 256-bit KMAC256 before decrypting; wipes `out` on any failure.
pub fn vault_open_v2(
    expected_suite: u8,
    sk: &[u8],
    envelope: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> i32 {
    if envelope.len() < HEADER_BYTES + GCM_TAG_BYTES + COMMIT_TAG_BYTES {
        ct_zeroize(out);
        return -1;
    }
    if ct_eq(&envelope[0..4], &ENVELOPE_MAGIC) != 1 {
        ct_zeroize(out);
        return -2;
    }
    if envelope[4] != ENVELOPE_VERSION_V2 || envelope[5] != expected_suite || envelope[6] != 0 || envelope[7] != 0 {
        ct_zeroize(out);
        return -3;
    }

    let (_, expected_sk, kem_ct_len) = match suite_sizes(expected_suite) {
        Some(s) => s,
        None => {
            ct_zeroize(out);
            return -3;
        }
    };
    if sk.len() != expected_sk {
        ct_zeroize(out);
        return -4;
    }

    let min_len = HEADER_BYTES + kem_ct_len + GCM_TAG_BYTES + COMMIT_TAG_BYTES;
    if envelope.len() < min_len {
        ct_zeroize(out);
        return -5;
    }
    let pt_len = envelope.len() - min_len;
    let pt_len_i32 = match checked_i32_len(pt_len) {
        Some(v) => v,
        None => {
            ct_zeroize(out);
            return -6;
        }
    };
    if out.len() < pt_len {
        ct_zeroize(out);
        return -6;
    }

    let mut header = [0u8; HEADER_BYTES];
    copy_bytes(&mut header, &envelope[0..HEADER_BYTES]);
    let kem_ct = &envelope[HEADER_BYTES..HEADER_BYTES + kem_ct_len];
    let aead_ct = &envelope[HEADER_BYTES + kem_ct_len..HEADER_BYTES + kem_ct_len + pt_len];
    let mut gcm_tag = [0u8; GCM_TAG_BYTES];
    copy_bytes(
        &mut gcm_tag,
        &envelope[HEADER_BYTES + kem_ct_len + pt_len..HEADER_BYTES + kem_ct_len + pt_len + GCM_TAG_BYTES],
    );
    let mut got_commit = [0u8; COMMIT_TAG_BYTES];
    copy_bytes(
        &mut got_commit,
        &envelope[envelope.len() - COMMIT_TAG_BYTES..envelope.len()],
    );

    let mut raw = SecretBuf::<76>::zeroed();
    let rc = suite_decaps_and_kdf(expected_suite, EnvelopeFormat::ApqwV2, &header, sk, kem_ct, raw.as_mut_slice());
    if rc != 0 {
        ct_zeroize(out);
        return ERR_AUTH_FAILED;
    }

    let mut aes_key = SecretBuf::<32>::zeroed();
    let mut gcm_iv = SecretBuf::<12>::zeroed();
    let mut commit_key = SecretBuf::<32>::zeroed();
    copy_bytes(aes_key.as_mut_slice(), &raw.as_slice()[0..32]);
    copy_bytes(gcm_iv.as_mut_slice(), &raw.as_slice()[32..44]);
    copy_bytes(commit_key.as_mut_slice(), &raw.as_slice()[44..76]);
    raw.zeroize();

    // Verify full 256-bit CMT-4 tag over header, kem_ct, aad, aead_ct, and gcm_tag BEFORE decrypting
    let mut expected_commit = SecretBuf::<COMMIT_TAG_BYTES>::zeroed();
    compute_cmt4_tag(
        commit_key.as_array(),
        &header,
        kem_ct,
        aad,
        aead_ct,
        &gcm_tag,
        expected_commit.as_mut_array(),
    );
    let commit_ok = declassify_u8(ct_eq(expected_commit.as_slice(), &got_commit));
    expected_commit.zeroize();
    commit_key.zeroize();

    if commit_ok != 1 {
        ct_zeroize(out);
        return ERR_AUTH_FAILED;
    }

    let mut gcm_aad = [0u8; 64];
    {
        let mut sp = crate::keccak::Sponge::shake256();
        sp.absorb(b"APQW-v2-AAD");
        sp.absorb(&header);
        sp.absorb(kem_ct);
        sp.absorb(&(aad.len() as u64).to_le_bytes());
        sp.absorb(aad);
        sp.finalize(0x1F);
        sp.squeeze(&mut gcm_aad);
    }

    let dec_ok = aes256_gcm_decrypt(
        aes_key.as_array(),
        gcm_iv.as_array(),
        &gcm_aad,
        aead_ct,
        &gcm_tag,
        &mut out[0..pt_len],
    );

    if !dec_ok {
        ct_zeroize(out);
        return ERR_AUTH_FAILED;
    }
    pt_len_i32
}

// ---------------------------------------------------------------------------
// APQS v1 — Chunked Streaming Authenticated Encryption (STREAM Construction)
// ---------------------------------------------------------------------------

/// Stateful chunked AEAD stream cipher (`APQS` v1, Suites 1..=4).
pub struct StreamCipher {
    active: bool,
    finished: bool,
    aes_key: [u8; 32],
    nonce_prefix: [u8; 7],
    stream_aad_hash: [u8; 32],
    counter: u32,
}

impl StreamCipher {
    pub const fn new_inactive() -> Self {
        Self {
            active: false,
            finished: false,
            aes_key: [0u8; 32],
            nonce_prefix: [0u8; 7],
            stream_aad_hash: [0u8; 32],
            counter: 0,
        }
    }

    pub fn zeroize(&mut self) {
        ct_zeroize(&mut self.aes_key);
        ct_zeroize(&mut self.nonce_prefix);
        ct_zeroize(&mut self.stream_aad_hash);
        self.counter = 0;
        self.active = false;
        self.finished = false;
    }

    #[inline]
    fn chunk_nonce(&self, is_final: bool) -> [u8; 12] {
        let mut iv = [0u8; 12];
        copy_bytes(&mut iv[0..7], &self.nonce_prefix);
        let ctr = self.counter.to_be_bytes();
        iv[7] = ctr[0];
        iv[8] = ctr[1];
        iv[9] = ctr[2];
        iv[10] = ctr[3];
        iv[11] = if is_final { 1 } else { 0 };
        iv
    }

    #[inline]
    fn chunk_aad(&self, is_final: bool) -> [u8; 37] {
        let mut aad = [0u8; 37];
        copy_bytes(&mut aad[0..32], &self.stream_aad_hash);
        let ctr = self.counter.to_be_bytes();
        aad[32] = ctr[0];
        aad[33] = ctr[1];
        aad[34] = ctr[2];
        aad[35] = ctr[3];
        aad[36] = if is_final { 1 } else { 0 };
        aad
    }

    /// Initialize a streaming encryption session (Suites 1..=4) and emit the `APQS` v1 header.
    pub fn init_seal(
        &mut self,
        suite: u8,
        pk: &[u8],
        aad: &[u8],
        rand64: &[u8; 64],
        hdr_out: &mut [u8],
    ) -> i32 {
        self.zeroize();
        let (expected_pk, _, kem_ct_len) = match suite_sizes(suite) {
            Some(s) => s,
            None => return -1,
        };
        if pk.len() != expected_pk {
            return -2;
        }
        let hdr_len = HEADER_BYTES + kem_ct_len + COMMIT_TAG_BYTES;
        if hdr_out.len() < hdr_len {
            return -3;
        }
        let header: [u8; HEADER_BYTES] = [
            STREAM_MAGIC[0], STREAM_MAGIC[1], STREAM_MAGIC[2], STREAM_MAGIC[3],
            ENVELOPE_VERSION, suite, 0, 0,
        ];
        copy_bytes(&mut hdr_out[0..HEADER_BYTES], &header);

        let mut raw = SecretBuf::<71>::zeroed(); // 32 aes_key || 7 nonce_prefix || 32 commit_key
        let rc = suite_encaps_and_kdf(
            suite,
            EnvelopeFormat::ApqsV1,
            &header,
            pk,
            rand64,
            &mut hdr_out[HEADER_BYTES..HEADER_BYTES + kem_ct_len],
            raw.as_mut_slice(),
        );
        if rc != 0 {
            return rc;
        }

        let mut commit_key = SecretBuf::<32>::zeroed();
        copy_bytes(&mut self.aes_key, &raw.as_slice()[0..32]);
        copy_bytes(&mut self.nonce_prefix, &raw.as_slice()[32..39]);
        copy_bytes(commit_key.as_mut_slice(), &raw.as_slice()[39..71]);
        raw.zeroize();

        let kem_ct = &hdr_out[HEADER_BYTES..HEADER_BYTES + kem_ct_len];
        {
            let mut sp = crate::keccak::Sponge::shake256();
            sp.absorb(b"APQS-v1-AAD");
            sp.absorb(&header);
            sp.absorb(kem_ct);
            sp.absorb(&(aad.len() as u64).to_le_bytes());
            sp.absorb(aad);
            sp.finalize(0x1F);
            sp.squeeze(&mut self.stream_aad_hash);
        }
        let mut commit_tag = [0u8; COMMIT_TAG_BYTES];
        {
            let mut kmac = Kmac256::new(commit_key.as_slice(), b"APQS-v1-KEY-COMMIT");
            kmac.update(&header);
            kmac.update(kem_ct);
            kmac.update(&self.stream_aad_hash);
            kmac.finalize(&mut commit_tag);
        }
        commit_key.zeroize();

        copy_bytes(&mut hdr_out[HEADER_BYTES + kem_ct_len..hdr_len], &commit_tag);
        self.counter = 0;
        self.finished = false;
        self.active = true;
        hdr_len as i32
    }

    /// Encrypt one chunk (`out.len() >= pt.len() + 16`).
    pub fn seal_chunk(&mut self, pt: &[u8], is_final: bool, out: &mut [u8]) -> i32 {
        if !self.active || self.finished {
            return ERR_AUTH_FAILED;
        }
        let needed = match pt.len().checked_add(GCM_TAG_BYTES) {
            Some(n) => n,
            None => return -6,
        };
        let needed_i32 = match checked_i32_len(needed) {
            Some(v) => v,
            None => return -6,
        };
        if out.len() < needed {
            return -6;
        }
        if !is_final && self.counter == u32::MAX {
            self.zeroize();
            return ERR_AUTH_FAILED;
        }
        let iv = self.chunk_nonce(is_final);
        let aad = self.chunk_aad(is_final);
        let mut tag = [0u8; GCM_TAG_BYTES];
        let ok = aes256_gcm_encrypt(&self.aes_key, &iv, &aad, pt, &mut out[0..pt.len()], &mut tag);
        if !ok {
            ct_zeroize(&mut out[0..needed]);
            self.zeroize();
            return ERR_AUTH_FAILED;
        }
        copy_bytes(&mut out[pt.len()..needed], &tag);
        if is_final {
            self.zeroize();
        } else {
            self.counter += 1;
        }
        needed_i32
    }

    /// Initialize a streaming decryption session (Suites 1..=4) and verify header commitment.
    pub fn init_open(&mut self, expected_suite: u8, sk: &[u8], hdr: &[u8], aad: &[u8]) -> i32 {
        self.zeroize();
        let (_, expected_sk, kem_ct_len) = match suite_sizes(expected_suite) {
            Some(s) => s,
            None => return -1,
        };
        let hdr_len = HEADER_BYTES + kem_ct_len + COMMIT_TAG_BYTES;
        if hdr.len() != hdr_len {
            return -2;
        }
        if ct_eq(&hdr[0..4], &STREAM_MAGIC) != 1 {
            return -3;
        }
        if hdr[4] != ENVELOPE_VERSION || hdr[5] != expected_suite || hdr[6] != 0 || hdr[7] != 0 {
            return -3;
        }
        if sk.len() != expected_sk {
            return -4;
        }

        let mut header = [0u8; HEADER_BYTES];
        copy_bytes(&mut header, &hdr[0..HEADER_BYTES]);
        let kem_ct = &hdr[HEADER_BYTES..HEADER_BYTES + kem_ct_len];
        let got_commit = &hdr[HEADER_BYTES + kem_ct_len..hdr_len];

        let mut raw = SecretBuf::<71>::zeroed();
        let rc = suite_decaps_and_kdf(expected_suite, EnvelopeFormat::ApqsV1, &header, sk, kem_ct, raw.as_mut_slice());
        if rc != 0 {
            return ERR_AUTH_FAILED;
        }

        let mut commit_key = SecretBuf::<32>::zeroed();
        copy_bytes(&mut self.aes_key, &raw.as_slice()[0..32]);
        copy_bytes(&mut self.nonce_prefix, &raw.as_slice()[32..39]);
        copy_bytes(commit_key.as_mut_slice(), &raw.as_slice()[39..71]);
        raw.zeroize();

        {
            let mut sp = crate::keccak::Sponge::shake256();
            sp.absorb(b"APQS-v1-AAD");
            sp.absorb(&header);
            sp.absorb(kem_ct);
            sp.absorb(&(aad.len() as u64).to_le_bytes());
            sp.absorb(aad);
            sp.finalize(0x1F);
            sp.squeeze(&mut self.stream_aad_hash);
        }
        let mut expected_commit = SecretBuf::<COMMIT_TAG_BYTES>::zeroed();
        {
            let mut kmac = Kmac256::new(commit_key.as_slice(), b"APQS-v1-KEY-COMMIT");
            kmac.update(&header);
            kmac.update(kem_ct);
            kmac.update(&self.stream_aad_hash);
            kmac.finalize(expected_commit.as_mut_slice());
        }
        commit_key.zeroize();
        let commit_ok = declassify_u8(ct_eq(expected_commit.as_slice(), got_commit));
        expected_commit.zeroize();

        if commit_ok != 1 {
            self.zeroize();
            return ERR_AUTH_FAILED;
        }
        self.counter = 0;
        self.finished = false;
        self.active = true;
        0
    }

    /// Authenticate and decrypt one chunk (`ct_and_tag.len() >= 16`).
    pub fn open_chunk(&mut self, ct_and_tag: &[u8], is_final: bool, out: &mut [u8]) -> i32 {
        if !self.active || self.finished {
            ct_zeroize(out);
            return ERR_AUTH_FAILED;
        }
        if ct_and_tag.len() < GCM_TAG_BYTES {
            ct_zeroize(out);
            self.zeroize();
            return ERR_AUTH_FAILED;
        }
        let pt_len = ct_and_tag.len() - GCM_TAG_BYTES;
        let pt_len_i32 = match checked_i32_len(pt_len) {
            Some(v) => v,
            None => {
                ct_zeroize(out);
                return -6;
            }
        };
        if out.len() < pt_len {
            ct_zeroize(out);
            return -6;
        }
        if !is_final && self.counter == u32::MAX {
            ct_zeroize(out);
            self.zeroize();
            return ERR_AUTH_FAILED;
        }
        let iv = self.chunk_nonce(is_final);
        let aad = self.chunk_aad(is_final);
        let mut tag = [0u8; GCM_TAG_BYTES];
        copy_bytes(&mut tag, &ct_and_tag[pt_len..]);
        let ok = aes256_gcm_decrypt(
            &self.aes_key,
            &iv,
            &aad,
            &ct_and_tag[0..pt_len],
            &tag,
            &mut out[0..pt_len],
        );
        if !ok {
            ct_zeroize(out);
            self.zeroize();
            return ERR_AUTH_FAILED;
        }
        if is_final {
            self.zeroize();
        } else {
            self.counter += 1;
        }
        pt_len_i32
    }
}
