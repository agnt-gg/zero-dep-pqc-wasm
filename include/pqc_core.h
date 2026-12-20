/*
 * pqc_core.h — C99 ABI for pqc_core v1.2.0 (Zero-Dependency Post-Quantum Cryptography Core)
 *
 * All pointer arguments are checked for null, length overflow, and input/output aliasing.
 * Invalid pointer arguments return PQC_ERR_INVALID_PTR (-100).
 * Authentication failures return opaque PQC_ERR_AUTH_FAILED (-7).
 */
#ifndef PQC_CORE_H
#define PQC_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQC_SUITE_PURE_MLKEM1024        1u
#define PQC_SUITE_HYBRID_X25519_MLKEM   2u
#define PQC_SUITE_TRIPLE_HYBRID         3u  /* X25519 + ML-KEM-1024 + FrodoKEM-1344 */
#define PQC_SUITE_PURE_FRODOKEM1344     4u  /* unstructured LWE only */
#define PQC_SUITE_QUAD_HYBRID           5u  /* X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5 */
#define PQC_SUITE_PURE_HQC256           6u  /* code-based QCSD only */

#define PQC_MLKEM1024_EK_BYTES          1568u
#define PQC_MLKEM1024_DK_BYTES          3168u
#define PQC_MLKEM1024_CT_BYTES          1568u
#define PQC_MLKEM1024_SS_BYTES          32u

#define PQC_HYBRID_PK_BYTES             1600u
#define PQC_HYBRID_SK_BYTES             3232u
#define PQC_HYBRID_CT_BYTES             1600u

#define PQC_FRODOKEM1344_PK_BYTES       21520u
#define PQC_FRODOKEM1344_SK_BYTES       43088u
#define PQC_FRODOKEM1344_CT_BYTES       21696u
#define PQC_FRODOKEM1344_SS_BYTES       32u
#define PQC_FRODOKEM1344_KEYGEN_RAND_BYTES 112u
#define PQC_FRODOKEM1344_ENCAPS_RAND_BYTES 96u

#define PQC_TRIPLE_PK_BYTES             23120u
#define PQC_TRIPLE_SK_BYTES             46320u
#define PQC_TRIPLE_CT_BYTES             23296u
#define PQC_TRIPLE_SEED_BYTES           208u

#define PQC_HQC256_PK_BYTES             7237u
#define PQC_HQC256_SK_BYTES             32u
#define PQC_HQC256_CT_BYTES             14421u
#define PQC_HQC256_SS_BYTES             32u
#define PQC_HQC256_KEYGEN_RAND_BYTES    32u
#define PQC_HQC256_ENCAPS_RAND_BYTES    48u

#define PQC_QUAD_PK_BYTES               30357u
#define PQC_QUAD_SK_BYTES               46352u
#define PQC_QUAD_CT_BYTES               37717u
#define PQC_QUAD_SEED_BYTES             240u

#define PQC_MLDSA87_PK_BYTES            2592u
#define PQC_MLDSA87_SK_BYTES            4896u
#define PQC_MLDSA87_SIG_BYTES           4627u

#define PQC_SLHDSA256S_PK_BYTES         64u
#define PQC_SLHDSA256S_SK_BYTES         128u
#define PQC_SLHDSA256S_SIG_BYTES        29792u

#define PQC_HYBRID_SIG_PK_BYTES         2656u
#define PQC_HYBRID_SIG_SK_BYTES         5024u
#define PQC_HYBRID_SIG_SIG_BYTES        34419u
#define PQC_HYBRID_SIG_SEED_BYTES       128u
#define PQC_HYBRID_SIG_RAND_BYTES       64u

#define PQC_STREAM_PURE_HEADER_BYTES    1608u
#define PQC_STREAM_HYBRID_HEADER_BYTES  1640u
#define PQC_STREAM_TRIPLE_HEADER_BYTES  23336u
#define PQC_STREAM_FRODO_HEADER_BYTES   21736u
#define PQC_STREAM_QUAD_HEADER_BYTES    37757u
#define PQC_STREAM_HQC_HEADER_BYTES     14461u
#define PQC_GCM_TAG_BYTES               16u
#define PQC_COMMIT_TAG_BYTES            32u

#define PQC_ERR_AUTH_FAILED             (-7)
#define PQC_ERR_INVALID_PTR             (-100)
#define PQC_ERR_INVALID_SLOT            (-101)

/* Live 8-pillar parameter rigidity audit (returns 0xff when all pass) */
uint32_t wasm_verify_parameter_rigidity(void);

/* FIPS 202 / SP 800-185 */
int32_t wasm_sha3_256(const uint8_t *in, size_t in_len, uint8_t *out32);
int32_t wasm_sha3_512(const uint8_t *in, size_t in_len, uint8_t *out64);
int32_t wasm_shake128(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);
int32_t wasm_shake256(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);
int32_t wasm_kmac256(const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len,
                     const uint8_t *cust, size_t cust_len,
                     uint8_t *out, size_t out_len);

/* SP 800-38D AES-256-GCM (AES-NI+PCLMULQDQ when available, bitsliced Boyar-Peralta fallback) */
int32_t wasm_aes256_gcm_encrypt(const uint8_t *key32, const uint8_t *iv12,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *pt, size_t pt_len,
                                uint8_t *ct, uint8_t *tag16);
int32_t wasm_aes256_gcm_decrypt(const uint8_t *key32, const uint8_t *iv12,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ct, size_t ct_len,
                                const uint8_t *tag16, uint8_t *pt);

/* RFC 7748 Rigid Curve25519 */
int32_t wasm_x25519_scalarmult(const uint8_t *sk32, const uint8_t *pk32, uint8_t *out32);
int32_t wasm_x25519_public_key(const uint8_t *sk32, uint8_t *out32);

/* FIPS 203 ML-KEM-1024 */
int32_t wasm_mlkem1024_validate_ek(const uint8_t *ek, size_t ek_len);
int32_t wasm_mlkem1024_validate_dk(const uint8_t *dk, size_t dk_len);
int32_t wasm_mlkem1024_keygen_internal(const uint8_t *d32, const uint8_t *z32, uint8_t *ek, uint8_t *dk);
int32_t wasm_mlkem1024_encaps_internal(const uint8_t *ek, const uint8_t *m32, uint8_t *ct, uint8_t *ss32);
int32_t wasm_mlkem1024_decaps(const uint8_t *ct, const uint8_t *dk, uint8_t *ss32);

/* FrodoKEM-1344-SHAKE (ISO/IEC 18033-2:2006/Amd 2:2026), unstructured LWE.
 * rand112 = s[32] || seedSE[64] || z[16]; rand96 = mu[32] || salt[64]. */
int32_t wasm_frodokem1344_keygen_internal(const uint8_t *rand112, uint8_t *pk, uint8_t *sk);
int32_t wasm_frodokem1344_encaps_internal(const uint8_t *pk, const uint8_t *rand96, uint8_t *ct, uint8_t *ss32);
int32_t wasm_frodokem1344_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss32);

/* HQC-5 (NIST Round 4 Code-Based KEM v5.1.0), quasi-cyclic syndrome decoding.
 * seed32 = seed_kem; rand48 = m[32] || salt[16]. */
int32_t wasm_hqc256_keygen_internal(const uint8_t *seed32, uint8_t *pk, uint8_t *sk);
int32_t wasm_hqc256_encaps_internal(const uint8_t *pk, const uint8_t *rand48, uint8_t *ct, uint8_t *ss32);
int32_t wasm_hqc256_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss32);

/* FIPS 204 ML-DSA-87 */
int32_t wasm_mldsa87_keygen_internal(const uint8_t *seed32, uint8_t *pk, uint8_t *sk);
int32_t wasm_mldsa87_sign_internal(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
                                   const uint8_t *rnd32, int32_t external_mu, uint8_t *sig);
int32_t wasm_mldsa87_sign_pure(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx, size_t ctx_len, const uint8_t *rnd32, uint8_t *sig);
int32_t wasm_mldsa87_verify_internal(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                                     const uint8_t *sig, size_t sig_len, int32_t external_mu);
int32_t wasm_mldsa87_verify_pure(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                                 const uint8_t *ctx, size_t ctx_len,
                                 const uint8_t *sig, size_t sig_len);

/* FIPS 205 SLH-DSA-SHAKE-256s */
int32_t wasm_slhdsa256s_keygen_internal(const uint8_t *sk_seed32, const uint8_t *sk_prf32,
                                        const uint8_t *pk_seed32, uint8_t *pk, uint8_t *sk);
int32_t wasm_slhdsa256s_sign_internal(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
                                      const uint8_t *rnd32, int32_t has_rnd, uint8_t *sig);
int32_t wasm_slhdsa256s_sign_pure(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
                                  const uint8_t *ctx, size_t ctx_len,
                                  const uint8_t *rnd32, int32_t has_rnd, uint8_t *sig);
int32_t wasm_slhdsa256s_verify_internal(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                                        const uint8_t *sig, size_t sig_len);
int32_t wasm_slhdsa256s_verify_pure(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                                    const uint8_t *ctx, size_t ctx_len,
                                    const uint8_t *sig, size_t sig_len);

/* Thread-safe caller-owned Sponge DRBG (allocate pqc_drbg_state_size() bytes, 8-byte aligned) */
size_t  pqc_drbg_state_size(void);
int32_t pqc_drbg_reseed_ctx(void *state, const uint8_t *entropy, size_t entropy_len,
                            const uint8_t *pers, size_t pers_len);
int32_t pqc_drbg_generate_ctx(void *state, const uint8_t *extra, size_t extra_len,
                              uint8_t *out, size_t out_len);
int32_t pqc_drbg_zeroize_ctx(void *state);

/* APQW v1 Single-Shot Key-Committing Vault (suites 1..4) */
int32_t wasm_hybrid_keygen_internal(const uint8_t *seed96, uint8_t *pk, uint8_t *sk);
/* seed208 = mlkem_d[32] || mlkem_z[32] || x25519_sk[32] || frodo_rand[112] */
int32_t wasm_triple_keygen_internal(const uint8_t *seed208, uint8_t *pk, uint8_t *sk);
/* seed240 = mlkem_d[32] || mlkem_z[32] || x25519_sk[32] || frodo_rand[112] || hqc_seed[32] */
int32_t wasm_quad_keygen_internal(const uint8_t *seed240, uint8_t *pk, uint8_t *sk);
int32_t wasm_vault_seal(uint8_t suite, const uint8_t *pk, size_t pk_len,
                        const uint8_t *pt, size_t pt_len,
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *rand64, uint8_t *out, size_t out_cap);
int32_t wasm_vault_open(uint8_t expected_suite, const uint8_t *sk, size_t sk_len,
                        const uint8_t *env, size_t env_len,
                        const uint8_t *aad, size_t aad_len,
                        uint8_t *out, size_t out_cap);

/* APQW v2 Single-Shot Full CMT-4 Vault (suites 1..4; 256-bit PQ payload MAC) */
int32_t wasm_vault_seal_v2(uint8_t suite, const uint8_t *pk, size_t pk_len,
                           const uint8_t *pt, size_t pt_len,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *rand64, uint8_t *out, size_t out_cap);
int32_t wasm_vault_open_v2(uint8_t expected_suite, const uint8_t *sk, size_t sk_len,
                           const uint8_t *env, size_t env_len,
                           const uint8_t *aad, size_t aad_len,
                           uint8_t *out, size_t out_cap);

/* Composite Hybrid Signatures (ML-DSA-87 + SLH-DSA-SHAKE-256s; stripping-resistant) */
int32_t wasm_hybrid_sig_keygen_internal(const uint8_t *seed128, uint8_t *pk, uint8_t *sk);
int32_t wasm_hybrid_sig_sign(const uint8_t *pk, const uint8_t *sk,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *ctx, size_t ctx_len,
                             const uint8_t *rand64, int32_t deterministic,
                             uint8_t *sig);
int32_t wasm_hybrid_sig_verify(const uint8_t *pk,
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx, size_t ctx_len,
                               const uint8_t *sig, size_t sig_len);

/* APQS v1 Chunked STREAM AEAD (suites 1..4) — single-threaded WASM global */
int32_t wasm_stream_seal_init(uint8_t suite, const uint8_t *pk, size_t pk_len,
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *rand64, uint8_t *hdr_out, size_t hdr_out_cap);
int32_t wasm_stream_seal_chunk(const uint8_t *pt, size_t pt_len, int32_t is_final,
                               uint8_t *out, size_t out_cap);
int32_t wasm_stream_open_init(uint8_t expected_suite, const uint8_t *sk, size_t sk_len,
                              const uint8_t *hdr, size_t hdr_len,
                              const uint8_t *aad, size_t aad_len);
int32_t wasm_stream_open_chunk(const uint8_t *ct_and_tag, size_t ct_len, int32_t is_final,
                               uint8_t *out, size_t out_cap);
void    wasm_stream_reset(void);

/* Thread-safe caller-owned APQS v1 StreamCipher (allocate pqc_stream_state_size() bytes, 4-byte aligned) */
size_t  pqc_stream_state_size(void);
int32_t pqc_stream_seal_init_ctx(void *state, uint8_t suite, const uint8_t *pk, size_t pk_len,
                                 const uint8_t *aad, size_t aad_len,
                                 const uint8_t *rand64, uint8_t *hdr_out, size_t hdr_out_cap);
int32_t pqc_stream_seal_chunk_ctx(void *state, const uint8_t *pt, size_t pt_len, int32_t is_final,
                                  uint8_t *out, size_t out_cap);
int32_t pqc_stream_open_init_ctx(void *state, uint8_t expected_suite, const uint8_t *sk, size_t sk_len,
                                 const uint8_t *hdr, size_t hdr_len,
                                 const uint8_t *aad, size_t aad_len);
int32_t pqc_stream_open_chunk_ctx(void *state, const uint8_t *ct_and_tag, size_t ct_len, int32_t is_final,
                                  uint8_t *out, size_t out_cap);
int32_t pqc_stream_zeroize_ctx(void *state);

#ifdef __cplusplus
}
#endif
#endif /* PQC_CORE_H */
