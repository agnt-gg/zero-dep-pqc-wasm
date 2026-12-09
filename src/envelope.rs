//! State-Level Authenticated Vault Envelope (100% From-Scratch, Zero External Crypto).
//!
//! Supports two suites:
//! - Suite 1 (`SUITE_PURE_MLKEM1024`): Pure Post-Quantum (ZERO elliptic curves).
//! - Suite 2 (`SUITE_HYBRID_X25519_MLKEM1024`): Rigid Curve25519 + FIPS 203 ML-KEM-1024.
//!
//! Security properties:
//! - MAL-BIND-K-CT & BIND-K-PK KEM combiner via NIST SP 800-185 KMAC256 (binds header,
//!   all KEM ciphertexts, and all recipient public keys).
//! - Bitsliced constant-time AES-256-GCM (zero lookup tables).
//! - 256-bit KMAC256 key-commitment tag (defeats invisible-salamander / multi-key attacks).
//! - Volatile zeroization of all keys, shared secrets, and rejected plaintext buffers.

use crate::aes_gcm::{aes256_gcm_decrypt, aes256_gcm_encrypt};
use crate::ct::{copy_bytes, ct_eq, ct_zeroize};
use crate::keccak::Kmac256;
use crate::mlkem1024;
use crate::x25519;

pub const ENVELOPE_MAGIC: [u8; 4] = *b"APQW";
pub const STREAM_MAGIC: [u8; 4] = *b"APQS";
pub const ENVELOPE_VERSION: u8 = 1;
pub const SUITE_PURE_MLKEM1024: u8 = 1;
pub const SUITE_HYBRID_X25519_MLKEM1024: u8 = 2;

pub const HEADER_BYTES: usize = 8;
pub const GCM_TAG_BYTES: usize = 16;
pub const COMMIT_TAG_BYTES: usize = 32;
/// Opaque authentication failure code returned for all post-header cryptographic errors.
pub const ERR_AUTH_FAILED: i32 = -7;

pub const HYBRID_PK_BYTES: usize = 32 + mlkem1024::EK_BYTES; // 1600
pub const HYBRID_SK_BYTES: usize = 64 + mlkem1024::DK_BYTES; // 3232
pub const HYBRID_CT_BYTES: usize = 32 + mlkem1024::CT_BYTES; // 1600
pub const STREAM_PURE_HEADER_BYTES: usize = HEADER_BYTES + mlkem1024::CT_BYTES + COMMIT_TAG_BYTES;
pub const STREAM_HYBRID_HEADER_BYTES: usize = HEADER_BYTES + HYBRID_CT_BYTES + COMMIT_TAG_BYTES;

/// Generate Hybrid X25519 + ML-KEM-1024 keypair from 96 bytes of seed (`d[32] || z[32] || x_sk[32]`).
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

fn derive_keys_pure(
    ss_mlkem: &[u8; 32],
    header: &[u8; HEADER_BYTES],
    ct_mlkem: &[u8; mlkem1024::CT_BYTES],
    ek_mlkem: &[u8; mlkem1024::EK_BYTES],
    aes_key: &mut [u8; 32],
    gcm_iv: &mut [u8; 12],
    commit_key: &mut [u8; 32],
) {
    let mut kmac = Kmac256::new(ss_mlkem, b"APQW-v1-PURE-KDF");
    kmac.update(header);
    kmac.update(ct_mlkem);
    kmac.update(ek_mlkem);
    let mut raw = [0u8; 76];
    kmac.finalize(&mut raw);
    copy_bytes(aes_key, &raw[0..32]);
    copy_bytes(gcm_iv, &raw[32..44]);
    copy_bytes(commit_key, &raw[44..76]);
    ct_zeroize(&mut raw);
}

fn derive_keys_hybrid(
    ss_mlkem: &[u8; 32],
    ss_x: &[u8; 32],
    header: &[u8; HEADER_BYTES],
    ct_x: &[u8; 32],
    ct_mlkem: &[u8; mlkem1024::CT_BYTES],
    pk_x: &[u8; 32],
    ek_mlkem: &[u8; mlkem1024::EK_BYTES],
    aes_key: &mut [u8; 32],
    gcm_iv: &mut [u8; 12],
    commit_key: &mut [u8; 32],
) {
    let mut combined_key = [0u8; 64];
    copy_bytes(&mut combined_key[0..32], ss_mlkem);
    copy_bytes(&mut combined_key[32..64], ss_x);

    let mut kmac = Kmac256::new(&combined_key, b"APQW-v1-HYBRID-KDF");
    kmac.update(header);
    kmac.update(ct_x);
    kmac.update(ct_mlkem);
    kmac.update(pk_x);
    kmac.update(ek_mlkem);
    let mut raw = [0u8; 76];
    kmac.finalize(&mut raw);
    copy_bytes(aes_key, &raw[0..32]);
    copy_bytes(gcm_iv, &raw[32..44]);
    copy_bytes(commit_key, &raw[44..76]);

    ct_zeroize(&mut combined_key);
    ct_zeroize(&mut raw);
}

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

/// Seal a plaintext into a key-committing authenticated post-quantum envelope.
///
/// `rand64`: 64 fresh random bytes (`m[32]` for ML-KEM, `ephem_x_sk[32]` for hybrid X25519).
/// Returns total written envelope bytes, or negative error code on failure.
pub fn vault_seal(
    suite: u8,
    pk: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    rand64: &[u8; 64],
    out: &mut [u8],
) -> i32 {
    let kem_ct_len = match suite {
        SUITE_PURE_MLKEM1024 => {
            if pk.len() != mlkem1024::EK_BYTES {
                return -1;
            }
            mlkem1024::CT_BYTES
        }
        SUITE_HYBRID_X25519_MLKEM1024 => {
            if pk.len() != HYBRID_PK_BYTES {
                return -1;
            }
            HYBRID_CT_BYTES
        }
        _ => return -2,
    };

    let total_len = HEADER_BYTES + kem_ct_len + plaintext.len() + GCM_TAG_BYTES + COMMIT_TAG_BYTES;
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

    let mut m_rand = [0u8; 32];
    copy_bytes(&mut m_rand, &rand64[0..32]);

    let mut aes_key = [0u8; 32];
    let mut gcm_iv = [0u8; 12];
    let mut commit_key = [0u8; 32];

    let mut kem_ct_buf = [0u8; HYBRID_CT_BYTES];

    if suite == SUITE_PURE_MLKEM1024 {
        let mut ek = [0u8; mlkem1024::EK_BYTES];
        copy_bytes(&mut ek, pk);
        let mut ct_mlkem = [0u8; mlkem1024::CT_BYTES];
        let mut ss_mlkem = [0u8; 32];
        if !mlkem1024::encaps_internal(&ek, &m_rand, &mut ct_mlkem, &mut ss_mlkem) {
            ct_zeroize(&mut m_rand);
            return -4;
        }
        copy_bytes(&mut kem_ct_buf[0..mlkem1024::CT_BYTES], &ct_mlkem);
        derive_keys_pure(
            &ss_mlkem,
            &header,
            &ct_mlkem,
            &ek,
            &mut aes_key,
            &mut gcm_iv,
            &mut commit_key,
        );
        ct_zeroize(&mut ss_mlkem);
    } else {
        let mut pk_x = [0u8; 32];
        let mut ek = [0u8; mlkem1024::EK_BYTES];
        copy_bytes(&mut pk_x, &pk[0..32]);
        copy_bytes(&mut ek, &pk[32..HYBRID_PK_BYTES]);

        let mut ephem_sk = [0u8; 32];
        copy_bytes(&mut ephem_sk, &rand64[32..64]);
        let ct_x = x25519::x25519_public_key(&ephem_sk);
        let mut ss_x = x25519::x25519_scalarmult(&ephem_sk, &pk_x);
        ct_zeroize(&mut ephem_sk);

        if x25519::x25519_is_zero(&ss_x) == 1 {
            ct_zeroize(&mut m_rand);
            ct_zeroize(&mut ss_x);
            return -5;
        }

        let mut ct_mlkem = [0u8; mlkem1024::CT_BYTES];
        let mut ss_mlkem = [0u8; 32];
        if !mlkem1024::encaps_internal(&ek, &m_rand, &mut ct_mlkem, &mut ss_mlkem) {
            ct_zeroize(&mut m_rand);
            ct_zeroize(&mut ss_x);
            return -4;
        }
        copy_bytes(&mut kem_ct_buf[0..32], &ct_x);
        copy_bytes(&mut kem_ct_buf[32..HYBRID_CT_BYTES], &ct_mlkem);
        derive_keys_hybrid(
            &ss_mlkem,
            &ss_x,
            &header,
            &ct_x,
            &ct_mlkem,
            &pk_x,
            &ek,
            &mut aes_key,
            &mut gcm_iv,
            &mut commit_key,
        );
        ct_zeroize(&mut ss_x);
        ct_zeroize(&mut ss_mlkem);
    }
    ct_zeroize(&mut m_rand);

    copy_bytes(&mut out[HEADER_BYTES..HEADER_BYTES + kem_ct_len], &kem_ct_buf[0..kem_ct_len]);

    // Bind header || kem_ct || caller_aad into AES-256-GCM AAD via fixed KMAC256 digest
    // (avoids allocating a dynamic AAD buffer while cryptographically binding arbitrary-length AAD!)
    let mut gcm_aad = [0u8; 64];
    {
        let mut sp = crate::keccak::Sponge::shake256();
        sp.absorb(b"APQW-v1-AAD");
        sp.absorb(&header);
        sp.absorb(&kem_ct_buf[0..kem_ct_len]);
        sp.absorb(&(aad.len() as u64).to_le_bytes());
        sp.absorb(aad);
        sp.finalize(0x1F);
        sp.squeeze(&mut gcm_aad);
    }

    let ct_off = HEADER_BYTES + kem_ct_len;
    let tag_off = ct_off + plaintext.len();
    let commit_off = tag_off + GCM_TAG_BYTES;

    let mut gcm_tag = [0u8; GCM_TAG_BYTES];
    let ok = aes256_gcm_encrypt(
        &aes_key,
        &gcm_iv,
        &gcm_aad,
        plaintext,
        &mut out[ct_off..tag_off],
        &mut gcm_tag,
    );
    copy_bytes(&mut out[tag_off..commit_off], &gcm_tag);

    let mut commit_tag = [0u8; COMMIT_TAG_BYTES];
    compute_key_commitment(
        &commit_key,
        &header,
        &kem_ct_buf[0..kem_ct_len],
        &gcm_tag,
        aad,
        &mut commit_tag,
    );
    copy_bytes(&mut out[commit_off..commit_off + COMMIT_TAG_BYTES], &commit_tag);

    ct_zeroize(&mut aes_key);
    ct_zeroize(&mut gcm_iv);
    ct_zeroize(&mut commit_key);

    if ok { total_len as i32 } else { -6 }
}

/// Open and authenticate a post-quantum envelope.
/// Verifies both the 256-bit KMAC256 key-commitment tag and the 128-bit AES-256-GCM tag
/// in constant time; wipes `out` on any error.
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

    let kem_ct_len = match expected_suite {
        SUITE_PURE_MLKEM1024 => {
            if sk.len() != mlkem1024::DK_BYTES {
                ct_zeroize(out);
                return -4;
            }
            mlkem1024::CT_BYTES
        }
        SUITE_HYBRID_X25519_MLKEM1024 => {
            if sk.len() != HYBRID_SK_BYTES {
                ct_zeroize(out);
                return -4;
            }
            HYBRID_CT_BYTES
        }
        _ => {
            ct_zeroize(out);
            return -3;
        }
    };

    let min_len = HEADER_BYTES + kem_ct_len + GCM_TAG_BYTES + COMMIT_TAG_BYTES;
    if envelope.len() < min_len {
        ct_zeroize(out);
        return -5;
    }
    let pt_len = envelope.len() - min_len;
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

    let mut aes_key = [0u8; 32];
    let mut gcm_iv = [0u8; 12];
    let mut commit_key = [0u8; 32];

    if expected_suite == SUITE_PURE_MLKEM1024 {
        let mut dk = [0u8; mlkem1024::DK_BYTES];
        let mut ct_mlkem = [0u8; mlkem1024::CT_BYTES];
        copy_bytes(&mut dk, sk);
        copy_bytes(&mut ct_mlkem, kem_ct);
        let mut ek = [0u8; mlkem1024::EK_BYTES];
        copy_bytes(&mut ek, &dk[384 * mlkem1024::K..768 * mlkem1024::K + 32]);

        let mut ss_mlkem = [0u8; 32];
        let ok = mlkem1024::decapsulate(&ct_mlkem, &dk, &mut ss_mlkem);
        ct_zeroize(&mut dk);
        if !ok {
            ct_zeroize(&mut ss_mlkem);
            ct_zeroize(out);
            return ERR_AUTH_FAILED;
        }
        derive_keys_pure(
            &ss_mlkem,
            &header,
            &ct_mlkem,
            &ek,
            &mut aes_key,
            &mut gcm_iv,
            &mut commit_key,
        );
        ct_zeroize(&mut ss_mlkem);
    } else {
        let mut x_sk = [0u8; 32];
        let mut pk_x = [0u8; 32];
        let mut dk = [0u8; mlkem1024::DK_BYTES];
        copy_bytes(&mut x_sk, &sk[0..32]);
        copy_bytes(&mut pk_x, &sk[32..64]);
        copy_bytes(&mut dk, &sk[64..HYBRID_SK_BYTES]);

        let mut ct_x = [0u8; 32];
        let mut ct_mlkem = [0u8; mlkem1024::CT_BYTES];
        copy_bytes(&mut ct_x, &kem_ct[0..32]);
        copy_bytes(&mut ct_mlkem, &kem_ct[32..HYBRID_CT_BYTES]);

        let mut ek = [0u8; mlkem1024::EK_BYTES];
        copy_bytes(&mut ek, &dk[384 * mlkem1024::K..768 * mlkem1024::K + 32]);

        let mut ss_x = x25519::x25519_scalarmult(&x_sk, &ct_x);
        ct_zeroize(&mut x_sk);
        let x_zero = x25519::x25519_is_zero(&ss_x);

        let mut ss_mlkem = [0u8; 32];
        let ok = mlkem1024::decapsulate(&ct_mlkem, &dk, &mut ss_mlkem);
        ct_zeroize(&mut dk);
        if !ok || x_zero == 1 {
            ct_zeroize(&mut ss_x);
            ct_zeroize(&mut ss_mlkem);
            ct_zeroize(out);
            return ERR_AUTH_FAILED;
        }

        derive_keys_hybrid(
            &ss_mlkem,
            &ss_x,
            &header,
            &ct_x,
            &ct_mlkem,
            &pk_x,
            &ek,
            &mut aes_key,
            &mut gcm_iv,
            &mut commit_key,
        );
        ct_zeroize(&mut ss_x);
        ct_zeroize(&mut ss_mlkem);
    }

    // Verify 256-bit KMAC256 key-commitment tag first (constant-time)
    let mut expected_commit = [0u8; COMMIT_TAG_BYTES];
    compute_key_commitment(&commit_key, &header, kem_ct, &gcm_tag, aad, &mut expected_commit);
    let commit_ok = ct_eq(&expected_commit, &got_commit);
    ct_zeroize(&mut expected_commit);
    ct_zeroize(&mut commit_key);

    if commit_ok != 1 {
        ct_zeroize(&mut aes_key);
        ct_zeroize(&mut gcm_iv);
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

    let dec_ok = aes256_gcm_decrypt(&aes_key, &gcm_iv, &gcm_aad, aead_ct, &gcm_tag, &mut out[0..pt_len]);
    ct_zeroize(&mut aes_key);
    ct_zeroize(&mut gcm_iv);

    if !dec_ok {
        ct_zeroize(&mut out[0..pt_len]);
        return ERR_AUTH_FAILED;
    }
    pt_len as i32
}

// ---------------------------------------------------------------------------
// APQS v1: Chunked STREAM Authenticated Encryption (Arbitrary Payload Sizes)
// ---------------------------------------------------------------------------
//
// Wire header:  "APQS" (4) || ver=1 (1) || suite (1) || 0x00,0x00 (2)
//               || kem_ct (1568 or 1600) || header_commit_tag (32)
// Per-chunk:    ciphertext[chunk_len] || gcm_tag[16]
// Nonce(i,fin): nonce_prefix[7] || (i as u32).to_be_bytes()[4] || (if fin { 1 } else { 0 })[1]
// Max chunks:   u32::MAX (prevents counter wrap; forbids reuse after final chunk).

pub struct StreamCipher {
    aes_key: [u8; 32],
    nonce_prefix: [u8; 7],
    stream_aad_hash: [u8; 32],
    counter: u32,
    finished: bool,
    active: bool,
}

impl Drop for StreamCipher {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl StreamCipher {
    pub const fn new_inactive() -> Self {
        Self {
            aes_key: [0u8; 32],
            nonce_prefix: [0u8; 7],
            stream_aad_hash: [0u8; 32],
            counter: 0,
            finished: false,
            active: false,
        }
    }

    pub fn zeroize(&mut self) {
        ct_zeroize(&mut self.aes_key);
        ct_zeroize(&mut self.nonce_prefix);
        ct_zeroize(&mut self.stream_aad_hash);
        self.counter = 0;
        self.finished = false;
        self.active = false;
    }

    fn chunk_nonce(&self, is_final: bool) -> [u8; 12] {
        let mut iv = [0u8; 12];
        copy_bytes(&mut iv[0..7], &self.nonce_prefix);
        let ctr = self.counter.to_be_bytes();
        copy_bytes(&mut iv[7..11], &ctr);
        iv[11] = if is_final { 1 } else { 0 };
        iv
    }

    fn chunk_aad(&self, is_final: bool) -> [u8; 37] {
        let mut aad = [0u8; 37];
        copy_bytes(&mut aad[0..32], &self.stream_aad_hash);
        let ctr = self.counter.to_be_bytes();
        copy_bytes(&mut aad[32..36], &ctr);
        aad[36] = if is_final { 1 } else { 0 };
        aad
    }

    /// Initialize a streaming encryption session and emit the APQS v1 header into `hdr_out`.
    /// Returns header byte length on success or negative error code on failure.
    pub fn init_seal(
        &mut self,
        suite: u8,
        pk: &[u8],
        aad: &[u8],
        rand64: &[u8; 64],
        hdr_out: &mut [u8],
    ) -> i32 {
        self.zeroize();
        let (kem_ct_len, hdr_len) = match suite {
            SUITE_PURE_MLKEM1024 => {
                if pk.len() != mlkem1024::EK_BYTES {
                    return -2;
                }
                (mlkem1024::CT_BYTES, STREAM_PURE_HEADER_BYTES)
            }
            SUITE_HYBRID_X25519_MLKEM1024 => {
                if pk.len() != HYBRID_PK_BYTES {
                    return -2;
                }
                (HYBRID_CT_BYTES, STREAM_HYBRID_HEADER_BYTES)
            }
            _ => return -1,
        };
        if hdr_out.len() < hdr_len {
            return -3;
        }
        let header: [u8; HEADER_BYTES] = [
            STREAM_MAGIC[0], STREAM_MAGIC[1], STREAM_MAGIC[2], STREAM_MAGIC[3],
            ENVELOPE_VERSION, suite, 0, 0,
        ];

        let mut kem_ct = [0u8; HYBRID_CT_BYTES];
        let mut commit_key = [0u8; 32];
        let mut raw = [0u8; 71]; // 32 aes_key || 7 nonce_prefix || 32 commit_key
        let mut m_rand = [0u8; 32];
        copy_bytes(&mut m_rand, &rand64[0..32]);

        if suite == SUITE_PURE_MLKEM1024 {
            let mut ek = [0u8; mlkem1024::EK_BYTES];
            copy_bytes(&mut ek, pk);
            let mut ct_mlkem = [0u8; mlkem1024::CT_BYTES];
            let mut ss_mlkem = [0u8; 32];
            let ok = mlkem1024::encaps_internal(&ek, &m_rand, &mut ct_mlkem, &mut ss_mlkem);
            ct_zeroize(&mut m_rand);
            if !ok {
                ct_zeroize(&mut ss_mlkem);
                return -4;
            }
            copy_bytes(&mut kem_ct[0..mlkem1024::CT_BYTES], &ct_mlkem);
            let mut kmac = Kmac256::new(&ss_mlkem, b"APQS-v1-PURE-KDF");
            kmac.update(&header);
            kmac.update(&ct_mlkem);
            kmac.update(&ek);
            kmac.finalize(&mut raw);
            ct_zeroize(&mut ss_mlkem);
        } else {
            let mut pk_x = [0u8; 32];
            let mut ek = [0u8; mlkem1024::EK_BYTES];
            copy_bytes(&mut pk_x, &pk[0..32]);
            copy_bytes(&mut ek, &pk[32..HYBRID_PK_BYTES]);

            let mut ephem_sk = [0u8; 32];
            copy_bytes(&mut ephem_sk, &rand64[32..64]);
            let ct_x = x25519::x25519_public_key(&ephem_sk);
            let mut ss_x = x25519::x25519_scalarmult(&ephem_sk, &pk_x);
            ct_zeroize(&mut ephem_sk);
            if x25519::x25519_is_zero(&ss_x) == 1 {
                ct_zeroize(&mut m_rand);
                ct_zeroize(&mut ss_x);
                return -5;
            }
            let mut ct_mlkem = [0u8; mlkem1024::CT_BYTES];
            let mut ss_mlkem = [0u8; 32];
            let ok = mlkem1024::encaps_internal(&ek, &m_rand, &mut ct_mlkem, &mut ss_mlkem);
            ct_zeroize(&mut m_rand);
            if !ok {
                ct_zeroize(&mut ss_x);
                ct_zeroize(&mut ss_mlkem);
                return -4;
            }
            copy_bytes(&mut kem_ct[0..32], &ct_x);
            copy_bytes(&mut kem_ct[32..HYBRID_CT_BYTES], &ct_mlkem);

            let mut combined = [0u8; 64];
            copy_bytes(&mut combined[0..32], &ss_mlkem);
            copy_bytes(&mut combined[32..64], &ss_x);
            let mut kmac = Kmac256::new(&combined, b"APQS-v1-HYBRID-KDF");
            kmac.update(&header);
            kmac.update(&ct_x);
            kmac.update(&ct_mlkem);
            kmac.update(&pk_x);
            kmac.update(&ek);
            kmac.finalize(&mut raw);
            ct_zeroize(&mut combined);
            ct_zeroize(&mut ss_x);
            ct_zeroize(&mut ss_mlkem);
        }

        copy_bytes(&mut self.aes_key, &raw[0..32]);
        copy_bytes(&mut self.nonce_prefix, &raw[32..39]);
        copy_bytes(&mut commit_key, &raw[39..71]);
        ct_zeroize(&mut raw);

        // Compute stream AAD hash + header key-commitment tag
        {
            let mut sp = crate::keccak::Sponge::shake256();
            sp.absorb(b"APQS-v1-AAD");
            sp.absorb(&header);
            sp.absorb(&kem_ct[0..kem_ct_len]);
            sp.absorb(&(aad.len() as u64).to_le_bytes());
            sp.absorb(aad);
            sp.finalize(0x1F);
            sp.squeeze(&mut self.stream_aad_hash);
        }
        let mut commit_tag = [0u8; COMMIT_TAG_BYTES];
        {
            let mut kmac = Kmac256::new(&commit_key, b"APQS-v1-KEY-COMMIT");
            kmac.update(&header);
            kmac.update(&kem_ct[0..kem_ct_len]);
            kmac.update(&self.stream_aad_hash);
            kmac.finalize(&mut commit_tag);
        }
        ct_zeroize(&mut commit_key);

        copy_bytes(&mut hdr_out[0..HEADER_BYTES], &header);
        copy_bytes(&mut hdr_out[HEADER_BYTES..HEADER_BYTES + kem_ct_len], &kem_ct[0..kem_ct_len]);
        copy_bytes(
            &mut hdr_out[HEADER_BYTES + kem_ct_len..hdr_len],
            &commit_tag,
        );

        self.counter = 0;
        self.finished = false;
        self.active = true;
        hdr_len as i32
    }

    /// Seal one chunk into `out` (`pt.len() + 16` bytes: ciphertext || 16-byte GCM tag).
    pub fn seal_chunk(&mut self, pt: &[u8], is_final: bool, out: &mut [u8]) -> i32 {
        if !self.active || self.finished {
            return -1;
        }
        if out.len() < pt.len() + GCM_TAG_BYTES {
            return -2;
        }
        if !is_final && self.counter == u32::MAX {
            self.zeroize();
            return -3;
        }
        let iv = self.chunk_nonce(is_final);
        let aad = self.chunk_aad(is_final);
        let mut tag = [0u8; GCM_TAG_BYTES];
        let ok = aes256_gcm_encrypt(&self.aes_key, &iv, &aad, pt, &mut out[0..pt.len()], &mut tag);
        if !ok {
            self.zeroize();
            return -4;
        }
        copy_bytes(&mut out[pt.len()..pt.len() + GCM_TAG_BYTES], &tag);
        if is_final {
            self.zeroize();
        } else {
            self.counter += 1;
        }
        (pt.len() + GCM_TAG_BYTES) as i32
    }

    /// Initialize a streaming decryption session from an APQS v1 header.
    /// Returns 0 on success or negative error code on failure.
    pub fn init_open(
        &mut self,
        expected_suite: u8,
        sk: &[u8],
        hdr: &[u8],
        aad: &[u8],
    ) -> i32 {
        self.zeroize();
        let (kem_ct_len, expected_hdr_len) = match expected_suite {
            SUITE_PURE_MLKEM1024 => {
                if sk.len() != mlkem1024::DK_BYTES {
                    return -4;
                }
                (mlkem1024::CT_BYTES, STREAM_PURE_HEADER_BYTES)
            }
            SUITE_HYBRID_X25519_MLKEM1024 => {
                if sk.len() != HYBRID_SK_BYTES {
                    return -4;
                }
                (HYBRID_CT_BYTES, STREAM_HYBRID_HEADER_BYTES)
            }
            _ => return -3,
        };
        if hdr.len() != expected_hdr_len {
            return -5;
        }
        if ct_eq(&hdr[0..4], &STREAM_MAGIC) != 1 {
            return -2;
        }
        if hdr[4] != ENVELOPE_VERSION || hdr[5] != expected_suite || hdr[6] != 0 || hdr[7] != 0 {
            return -3;
        }

        let mut header = [0u8; HEADER_BYTES];
        copy_bytes(&mut header, &hdr[0..HEADER_BYTES]);
        let kem_ct = &hdr[HEADER_BYTES..HEADER_BYTES + kem_ct_len];
        let got_commit = &hdr[HEADER_BYTES + kem_ct_len..expected_hdr_len];

        let mut raw = [0u8; 71];
        if expected_suite == SUITE_PURE_MLKEM1024 {
            let mut dk = [0u8; mlkem1024::DK_BYTES];
            let mut ct_mlkem = [0u8; mlkem1024::CT_BYTES];
            copy_bytes(&mut dk, sk);
            copy_bytes(&mut ct_mlkem, kem_ct);
            let mut ek = [0u8; mlkem1024::EK_BYTES];
            copy_bytes(&mut ek, &dk[384 * mlkem1024::K..768 * mlkem1024::K + 32]);
            let mut ss_mlkem = [0u8; 32];
            let ok = mlkem1024::decapsulate(&ct_mlkem, &dk, &mut ss_mlkem);
            ct_zeroize(&mut dk);
            if !ok {
                ct_zeroize(&mut ss_mlkem);
                return ERR_AUTH_FAILED;
            }
            let mut kmac = Kmac256::new(&ss_mlkem, b"APQS-v1-PURE-KDF");
            kmac.update(&header);
            kmac.update(&ct_mlkem);
            kmac.update(&ek);
            kmac.finalize(&mut raw);
            ct_zeroize(&mut ss_mlkem);
        } else {
            let mut x_sk = [0u8; 32];
            let mut pk_x = [0u8; 32];
            let mut dk = [0u8; mlkem1024::DK_BYTES];
            copy_bytes(&mut x_sk, &sk[0..32]);
            copy_bytes(&mut pk_x, &sk[32..64]);
            copy_bytes(&mut dk, &sk[64..HYBRID_SK_BYTES]);
            let mut ct_x = [0u8; 32];
            let mut ct_mlkem = [0u8; mlkem1024::CT_BYTES];
            copy_bytes(&mut ct_x, &kem_ct[0..32]);
            copy_bytes(&mut ct_mlkem, &kem_ct[32..HYBRID_CT_BYTES]);
            let mut ek = [0u8; mlkem1024::EK_BYTES];
            copy_bytes(&mut ek, &dk[384 * mlkem1024::K..768 * mlkem1024::K + 32]);

            let mut ss_x = x25519::x25519_scalarmult(&x_sk, &ct_x);
            ct_zeroize(&mut x_sk);
            let x_zero = x25519::x25519_is_zero(&ss_x);
            let mut ss_mlkem = [0u8; 32];
            let ok = mlkem1024::decapsulate(&ct_mlkem, &dk, &mut ss_mlkem);
            ct_zeroize(&mut dk);
            if !ok || x_zero == 1 {
                ct_zeroize(&mut ss_x);
                ct_zeroize(&mut ss_mlkem);
                return ERR_AUTH_FAILED;
            }
            let mut combined = [0u8; 64];
            copy_bytes(&mut combined[0..32], &ss_mlkem);
            copy_bytes(&mut combined[32..64], &ss_x);
            let mut kmac = Kmac256::new(&combined, b"APQS-v1-HYBRID-KDF");
            kmac.update(&header);
            kmac.update(&ct_x);
            kmac.update(&ct_mlkem);
            kmac.update(&pk_x);
            kmac.update(&ek);
            kmac.finalize(&mut raw);
            ct_zeroize(&mut combined);
            ct_zeroize(&mut ss_x);
            ct_zeroize(&mut ss_mlkem);
        }

        let mut commit_key = [0u8; 32];
        copy_bytes(&mut self.aes_key, &raw[0..32]);
        copy_bytes(&mut self.nonce_prefix, &raw[32..39]);
        copy_bytes(&mut commit_key, &raw[39..71]);
        ct_zeroize(&mut raw);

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
        let mut expected_commit = [0u8; COMMIT_TAG_BYTES];
        {
            let mut kmac = Kmac256::new(&commit_key, b"APQS-v1-KEY-COMMIT");
            kmac.update(&header);
            kmac.update(kem_ct);
            kmac.update(&self.stream_aad_hash);
            kmac.finalize(&mut expected_commit);
        }
        ct_zeroize(&mut commit_key);
        let commit_ok = ct_eq(&expected_commit, got_commit);
        ct_zeroize(&mut expected_commit);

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
    /// On authentication failure, zeroizes `out` AND destroys stream state.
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
            ct_zeroize(&mut out[0..pt_len]);
            self.zeroize();
            return ERR_AUTH_FAILED;
        }
        if is_final {
            self.zeroize();
        } else {
            self.counter += 1;
        }
        pt_len as i32
    }
}
