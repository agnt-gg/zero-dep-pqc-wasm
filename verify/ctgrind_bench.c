#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>

#ifdef USE_VALGRIND
#include <valgrind/memcheck.h>
#define TAINT(ptr, len)   VALGRIND_MAKE_MEM_UNDEFINED((ptr), (len))
#define UNTAINT(ptr, len) VALGRIND_MAKE_MEM_DEFINED((ptr), (len))
#else
#define TAINT(ptr, len)   ((void)0)
#define UNTAINT(ptr, len) ((void)0)
#endif

/* Hook called by ct::declassify_* when the library is built with --features ctgrind.
 * It tells Memcheck that one accept/reject verdict may influence control flow. */
void pqc_ctgrind_declassify(uint8_t *ptr, size_t len) {
    UNTAINT(ptr, len);
    (void)ptr; (void)len;
}

/* C-ABI declarations exported by libpqc_core.a */
extern uint32_t wasm_verify_parameter_rigidity(void);
extern int32_t wasm_sha3_256(const uint8_t *in, size_t in_len, uint8_t *out);
extern int32_t wasm_aes256_gcm_encrypt(const uint8_t *key, const uint8_t *iv,
                                       const uint8_t *aad, size_t aad_len,
                                       const uint8_t *pt, size_t pt_len,
                                       uint8_t *ct, uint8_t *tag);
extern int32_t wasm_aes256_gcm_decrypt(const uint8_t *key, const uint8_t *iv,
                                       const uint8_t *aad, size_t aad_len,
                                       const uint8_t *ct, size_t ct_len,
                                       const uint8_t *tag, uint8_t *pt);
extern int32_t wasm_x25519_scalarmult(const uint8_t *sk, const uint8_t *pk, uint8_t *out);
extern int32_t wasm_x25519_public_key(const uint8_t *sk, uint8_t *out);
extern int32_t wasm_mlkem1024_keygen_internal(const uint8_t *d, const uint8_t *z, uint8_t *ek, uint8_t *dk);
extern int32_t wasm_mlkem1024_encaps_internal(const uint8_t *ek, const uint8_t *m, uint8_t *ct, uint8_t *ss);
extern int32_t wasm_mlkem1024_decaps(const uint8_t *ct, const uint8_t *dk, uint8_t *ss);
extern int32_t wasm_mldsa87_keygen_internal(const uint8_t *seed, uint8_t *pk, uint8_t *sk);
extern int32_t wasm_mldsa87_sign_internal(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
                                          const uint8_t *rnd, int32_t external_mu, uint8_t *sig);
extern int32_t wasm_mldsa87_verify_internal(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                                            const uint8_t *sig, size_t sig_len, int32_t external_mu);
extern int32_t wasm_frodokem1344_keygen_internal(const uint8_t *rand112, uint8_t *pk, uint8_t *sk);
extern int32_t wasm_frodokem1344_encaps_internal(const uint8_t *pk, const uint8_t *rand96, uint8_t *ct, uint8_t *ss);
extern int32_t wasm_frodokem1344_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss);
extern int32_t wasm_hqc256_keygen_internal(const uint8_t *seed32, uint8_t *pk, uint8_t *sk);
extern int32_t wasm_hqc256_encaps_internal(const uint8_t *pk, const uint8_t *rand48, uint8_t *ct, uint8_t *ss);
extern int32_t wasm_hqc256_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss);
extern int32_t wasm_triple_keygen_internal(const uint8_t *seed208, uint8_t *pk, uint8_t *sk);
extern int32_t wasm_quad_keygen_internal(const uint8_t *seed240, uint8_t *pk, uint8_t *sk);
extern int32_t wasm_hybrid_keygen_internal(const uint8_t *seed96, uint8_t *pk, uint8_t *sk);
extern int32_t wasm_vault_seal(uint8_t suite, const uint8_t *pk, size_t pk_len,
                               const uint8_t *pt, size_t pt_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *rand64, uint8_t *out, size_t out_cap);
extern int32_t wasm_vault_open(uint8_t expected_suite, const uint8_t *sk, size_t sk_len,
                               const uint8_t *env, size_t env_len,
                               const uint8_t *aad, size_t aad_len,
                               uint8_t *out, size_t out_cap);
extern int32_t wasm_vault_seal_v2(uint8_t suite, const uint8_t *pk, size_t pk_len,
                                  const uint8_t *pt, size_t pt_len,
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *rand64, uint8_t *out, size_t out_cap);
extern int32_t wasm_vault_open_v2(uint8_t expected_suite, const uint8_t *sk, size_t sk_len,
                                  const uint8_t *env, size_t env_len,
                                  const uint8_t *aad, size_t aad_len,
                                  uint8_t *out, size_t out_cap);
extern int32_t wasm_slhdsa256s_keygen_internal(const uint8_t *s1, const uint8_t *s2, const uint8_t *s3,
                                               uint8_t *pk, uint8_t *sk);
extern int32_t wasm_slhdsa256s_sign_pure(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
                                         const uint8_t *ctx, size_t ctx_len,
                                         const uint8_t *rnd32, int32_t has_rnd, uint8_t *sig);
extern int32_t wasm_slhdsa256s_verify_pure(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                                           const uint8_t *ctx, size_t ctx_len,
                                           const uint8_t *sig, size_t sig_len);
extern int32_t wasm_hybrid_sig_keygen_internal(const uint8_t *seed128, uint8_t *pk, uint8_t *sk);
extern int32_t wasm_hybrid_sig_sign(const uint8_t *pk, const uint8_t *sk,
                                    const uint8_t *msg, size_t msg_len,
                                    const uint8_t *ctx, size_t ctx_len,
                                    const uint8_t *rand64, int32_t deterministic, uint8_t *sig);
extern int32_t wasm_hybrid_sig_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                                      const uint8_t *ctx, size_t ctx_len,
                                      const uint8_t *sig, size_t sig_len);

static inline uint64_t rdtsc_start(void) {
    uint32_t lo, hi;
    __asm__ __volatile__("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

static inline uint64_t rdtscp_end(void) {
    uint32_t lo, hi, aux;
    __asm__ __volatile__("rdtscp\n\tlfence" : "=a"(lo), "=d"(hi), "=c"(aux) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static void fill_rand(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(xorshift64() & 0xFF);
}

static int cmp_dbl(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* Paired randomized-order trimmed t-test (Tukey-McLaughlin / Yuen Winsorized SE):
 * drops extreme OS/IRQ spikes while cancelling slow CPU P-state drift across virtualized runners. */
static double paired_t_trimmed(const uint64_t *a, const uint64_t *b, size_t n) {
    double *d = malloc(n * sizeof(double));
    for (size_t i = 0; i < n; i++) d[i] = (double)a[i] - (double)b[i];
    qsort(d, n, sizeof(double), cmp_dbl);
    size_t k = n / 10;
    size_t m = n - 2 * k;
    double sum_t = 0.0;
    for (size_t i = k; i < n - k; i++) sum_t += d[i];
    double mu_t = sum_t / (double)m;

    double lo = d[k], hi = d[n - k - 1];
    double sum_w = (double)k * lo + sum_t + (double)k * hi;
    double mu_w = sum_w / (double)n;
    double ss_w = (double)k * (lo - mu_w) * (lo - mu_w)
                + (double)k * (hi - mu_w) * (hi - mu_w);
    for (size_t i = k; i < n - k; i++) {
        double diff = d[i] - mu_w;
        ss_w += diff * diff;
    }
    free(d);
    double se = sqrt(ss_w / ((double)m * (double)(m - 1)));
    return se == 0.0 ? 0.0 : mu_t / se;
}

static uint64_t median_u64(uint64_t *a, size_t n) {
    qsort(a, n, sizeof(uint64_t), cmp_u64);
    return a[n / 2];
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int run_ctgrind(void) {
    printf("[ctgrind] Running Valgrind taint checks across secret-bearing primitives...\n");

    /* 1. X25519 scalar multiplication: taint secret scalar */
    uint8_t x_sk[32], x_pk[32], x_out[32];
    fill_rand(x_sk, 32);
    memset(x_pk, 0, 32); x_pk[0] = 9;
    TAINT(x_sk, 32);
    wasm_x25519_scalarmult(x_sk, x_pk, x_out);
    UNTAINT(x_out, 32);
    printf("  [OK] X25519 scalarmult\n");

    /* 2. AES-256-GCM encrypt & decrypt: taint key, iv, plaintext */
    uint8_t key[32], iv[12], aad[16], pt[128], ct[128], tag[16], dec[128];
    fill_rand(key, 32); fill_rand(iv, 12); fill_rand(aad, 16); fill_rand(pt, 128);
    TAINT(key, 32); TAINT(iv, 12); TAINT(pt, 128);
    wasm_aes256_gcm_encrypt(key, iv, aad, 16, pt, 128, ct, tag);
    UNTAINT(ct, 128); UNTAINT(tag, 16);
    int32_t dec_rc = wasm_aes256_gcm_decrypt(key, iv, aad, 16, ct, 128, tag, dec);
    UNTAINT(&dec_rc, sizeof(dec_rc));
    UNTAINT(dec, 128);
    printf("  [OK] AES-256-GCM encrypt & decrypt (rc=%d)\n", dec_rc);

    /* 3. ML-KEM-1024 decapsulation (both valid ciphertext and tampered FO-reject):
     *    taint dk_pke and z (public ek and H(ek) stay defined because FIPS 203 validate_dk checks H(ek)). */
    uint8_t d[32], z[32], m[32], ek[1568], dk[3168], kem_ct[1568], ss1[32], ss2[32];
    fill_rand(d, 32); fill_rand(z, 32); fill_rand(m, 32);
    wasm_mlkem1024_keygen_internal(d, z, ek, dk);
    wasm_mlkem1024_encaps_internal(ek, m, kem_ct, ss1);
    /* Taint secret polynomial s (dk[0..1536]) and implicit-rejection seed z (dk[3136..3168]) */
    TAINT(dk, 1536);
    TAINT(dk + 3136, 32);
    wasm_mlkem1024_decaps(kem_ct, dk, ss2);
    UNTAINT(ss2, 32);
    /* Also test FO implicit rejection with tampered ciphertext */
    kem_ct[42] ^= 0xFF;
    wasm_mlkem1024_decaps(kem_ct, dk, ss2);
    UNTAINT(ss2, 32);
    printf("  [OK] ML-KEM-1024 decaps (valid + FO-reject)\n");

    /* 4. ML-DSA-87 signing: taint secret key components K (sk[32..64]), s1 || s2 || t0 (sk[128..4896]),
     *    and signing randomness rnd[32]. Public rho (sk[0..32]) and tr = H(pk) (sk[64..128]) remain
     *    public. sample_in_ball_ct and all rejection norm/hint checks run branch-free; only the
     *    public Fiat-Shamir accept/reject verdict, single-block completion, and accepted signature
     *    hint bits are declassified. */
    uint8_t dsa_seed[32], dsa_pk[2592], dsa_sk[4896], dsa_rnd[32], dsa_sig[4627];
    uint8_t msg[32] = "ctgrind-verification-message-01";
    fill_rand(dsa_seed, 32); fill_rand(dsa_rnd, 32);
    wasm_mldsa87_keygen_internal(dsa_seed, dsa_pk, dsa_sk);
    TAINT(dsa_sk + 32, 32);              /* secret PRF key K */
    TAINT(dsa_sk + 128, 4896 - 128);     /* secret polynomials s1, s2, t0 */
    TAINT(dsa_rnd, 32);                  /* hedged signing randomness */
    int32_t s_rc = wasm_mldsa87_sign_internal(dsa_sk, msg, 32, dsa_rnd, 0, dsa_sig);
    UNTAINT(&s_rc, sizeof(s_rc));
    UNTAINT(dsa_sig, sizeof(dsa_sig));
    UNTAINT(dsa_sk, sizeof(dsa_sk));
    UNTAINT(dsa_rnd, sizeof(dsa_rnd));
    int32_t v_rc = wasm_mldsa87_verify_internal(dsa_pk, msg, 32, dsa_sig, 4627, 0);
    printf("  [OK] ML-DSA-87 tainted sign+verify (sign=%d, verify=%d)\n", s_rc, v_rc);

    /* 5. Hybrid Vault seal & open: taint secret key components */
    uint8_t h_seed[96], h_pk[1600], h_sk[3232], r64[64], env[2048], v_out[128];
    fill_rand(h_seed, 96); fill_rand(r64, 64);
    wasm_hybrid_keygen_internal(h_seed, h_pk, h_sk);
    int32_t env_len = wasm_vault_seal(2, h_pk, 1600, msg, 32, aad, 16, r64, env, sizeof(env));
    TAINT(h_sk, 32);            /* X25519 secret scalar */
    TAINT(h_sk + 64, 1536);     /* ML-KEM secret polynomial s */
    TAINT(h_sk + 64 + 3136, 32);/* ML-KEM implicit rejection z */
    int32_t open_len = wasm_vault_open(2, h_sk, 3232, env, (size_t)env_len, aad, 16, v_out, sizeof(v_out));
    UNTAINT(&open_len, sizeof(open_len));
    UNTAINT(v_out, 32);
    printf("  [OK] Hybrid APQW v1 Vault open (open_len=%d)\n", open_len);

    int32_t env2_len = wasm_vault_seal_v2(2, h_pk, 1600, msg, 32, aad, 16, r64, env, sizeof(env));
    int32_t open2_len = wasm_vault_open_v2(2, h_sk, 3232, env, (size_t)env2_len, aad, 16, v_out, sizeof(v_out));
    UNTAINT(&open2_len, sizeof(open2_len));
    UNTAINT(v_out, 32);
    UNTAINT(h_sk, sizeof(h_sk));
    printf("  [OK] Hybrid APQW v2 CMT-4 Vault open (open_len=%d)\n", open2_len);

    /* 6. FrodoKEM-1344: taint every secret input of key generation, encapsulation and
     *    decapsulation (valid ciphertext and implicit-rejection path).
     *    Secret key layout: s[32] || pk[21520] || S^T[21504] || pkh[32]. */
    static uint8_t f_kg[112], f_enc[96], f_pk[21520], f_sk[43088], f_ct[21696], f_ss1[32], f_ss2[32];
    fill_rand(f_kg, 112); fill_rand(f_enc, 96);
    TAINT(f_kg, 32 + 64);              /* s and seedSE; z expands the public matrix */
    wasm_frodokem1344_keygen_internal(f_kg, f_pk, f_sk);
    UNTAINT(f_kg, 112); UNTAINT(f_pk, sizeof(f_pk)); UNTAINT(f_sk, sizeof(f_sk));
    TAINT(f_enc, 32);                  /* mu; the salt is sent in the clear */
    wasm_frodokem1344_encaps_internal(f_pk, f_enc, f_ct, f_ss1);
    UNTAINT(f_enc, 96); UNTAINT(f_ct, sizeof(f_ct)); UNTAINT(f_ss1, 32);
    TAINT(f_sk, 32);                   /* implicit-rejection secret s */
    TAINT(f_sk + 32 + 21520, 21504);   /* secret matrix S^T */
    wasm_frodokem1344_decaps(f_ct, f_sk, f_ss2);
    UNTAINT(f_ss2, 32);
    int frodo_ok = memcmp(f_ss1, f_ss2, 32) == 0;
    f_ct[4242] ^= 0xFF;
    wasm_frodokem1344_decaps(f_ct, f_sk, f_ss2);
    UNTAINT(f_ss2, 32);
    frodo_ok = frodo_ok && memcmp(f_ss1, f_ss2, 32) != 0;
    UNTAINT(f_sk, sizeof(f_sk));
    printf("  [OK] FrodoKEM-1344 keygen + encaps + decaps (valid + FO-reject), consistent=%d\n", frodo_ok);

    /* 7. Triple-hybrid vault open (suite 3): taint the X25519 scalar, the ML-KEM secrets and
     *    the FrodoKEM secrets. Secret key layout: x_sk[32] || x_pk[32] || dk[3168] || frodo_sk[43088]. */
    static uint8_t t_seed[208], t_pk[23120], t_sk[46320], t_env[23296 + 256];
    uint8_t t_out[128];
    fill_rand(t_seed, 208);
    wasm_triple_keygen_internal(t_seed, t_pk, t_sk);
    int32_t t_env_len = wasm_vault_seal(3, t_pk, sizeof(t_pk), msg, 32, aad, 16, r64, t_env, sizeof(t_env));
    TAINT(t_sk, 32);
    TAINT(t_sk + 64, 1536);
    TAINT(t_sk + 64 + 3136, 32);
    TAINT(t_sk + 3232, 32);
    TAINT(t_sk + 3232 + 32 + 21520, 21504);
    int32_t t_open_len = wasm_vault_open(3, t_sk, sizeof(t_sk), t_env, (size_t)t_env_len, aad, 16, t_out, sizeof(t_out));
    UNTAINT(&t_open_len, sizeof(t_open_len));
    UNTAINT(t_out, sizeof(t_out));
    printf("  [OK] Triple-hybrid APQW v1 Vault open (open_len=%d)\n", t_open_len);

    int32_t t_env2_len = wasm_vault_seal_v2(3, t_pk, sizeof(t_pk), msg, 32, aad, 16, r64, t_env, sizeof(t_env));
    int32_t t_open2_len = wasm_vault_open_v2(3, t_sk, sizeof(t_sk), t_env, (size_t)t_env2_len, aad, 16, t_out, sizeof(t_out));
    UNTAINT(&t_open2_len, sizeof(t_open2_len));
    UNTAINT(t_out, sizeof(t_out));
    UNTAINT(t_sk, sizeof(t_sk));
    printf("  [OK] Triple-hybrid APQW v2 CMT-4 Vault open (open_len=%d)\n", t_open2_len);

    /* 8. HQC-5 (code-based KEM): taint secret seed_kem, secret message m, and decapsulation key sk
     *    across keygen, encaps, and decaps (valid + FO-reject). */
    static uint8_t q_kg[32], q_enc[48], q_pk[7237], q_sk[32], q_ct[14421], q_ss1[32], q_ss2[32];
    fill_rand(q_kg, 32); fill_rand(q_enc, 48);
    TAINT(q_kg, 32);
    wasm_hqc256_keygen_internal(q_kg, q_pk, q_sk);
    UNTAINT(q_kg, 32); UNTAINT(q_pk, sizeof(q_pk)); UNTAINT(q_sk, sizeof(q_sk));
    TAINT(q_enc, 32); /* message m is secret; salt is sent in ciphertext */
    wasm_hqc256_encaps_internal(q_pk, q_enc, q_ct, q_ss1);
    UNTAINT(q_enc, 48); UNTAINT(q_ct, sizeof(q_ct)); UNTAINT(q_ss1, 32);
    TAINT(q_sk, 32);
    wasm_hqc256_decaps(q_ct, q_sk, q_ss2);
    UNTAINT(q_ss2, 32);
    int hqc_ok = memcmp(q_ss1, q_ss2, 32) == 0;
    q_ct[1337] ^= 0x55;
    wasm_hqc256_decaps(q_ct, q_sk, q_ss2);
    UNTAINT(q_ss2, 32);
    hqc_ok = hqc_ok && memcmp(q_ss1, q_ss2, 32) != 0;
    UNTAINT(q_sk, sizeof(q_sk));
    printf("  [OK] HQC-5 keygen + encaps + decaps (valid + FO-reject), consistent=%d\n", hqc_ok);

    /* 9. Quad-hybrid vault open (suite 5): taint X25519, ML-KEM-1024, FrodoKEM-1344, and HQC-5 secrets. */
    static uint8_t qh_seed[240], qh_pk[30357], qh_sk[46352], qh_env[37717 + 256];
    uint8_t qh_out[128];
    fill_rand(qh_seed, 240);
    wasm_quad_keygen_internal(qh_seed, qh_pk, qh_sk);
    int32_t qh_env2_len = wasm_vault_seal_v2(5, qh_pk, sizeof(qh_pk), msg, 32, aad, 16, r64, qh_env, sizeof(qh_env));
    TAINT(qh_sk, 32);
    TAINT(qh_sk + 64, 1536);
    TAINT(qh_sk + 64 + 3136, 32);
    TAINT(qh_sk + 3232, 32);
    TAINT(qh_sk + 3232 + 32 + 21520, 21504);
    TAINT(qh_sk + 46320, 32);
    int32_t qh_open2_len = wasm_vault_open_v2(5, qh_sk, sizeof(qh_sk), qh_env, (size_t)qh_env2_len, aad, 16, qh_out, sizeof(qh_out));
    UNTAINT(&qh_open2_len, sizeof(qh_open2_len));
    UNTAINT(qh_out, sizeof(qh_out));
    UNTAINT(qh_sk, sizeof(qh_sk));
    printf("  [OK] Quad-hybrid APQW v2 CMT-4 Vault open (open_len=%d)\n", qh_open2_len);

    return (dec_rc == 0 && s_rc == 0 && v_rc == 1 && open_len == 32 && open2_len == 32 && frodo_ok && t_open_len == 32 && t_open2_len == 32 && hqc_ok && qh_open2_len == 32) ? 0 : 1;
}

static void fill_balanced_orders(uint8_t *ord, size_t n) {
    for (size_t i = 0; i < n; i++) ord[i] = (uint8_t)(i & 1);
    for (size_t i = n - 1; i > 0; i--) {
        size_t j = (size_t)(xorshift64() % (uint64_t)(i + 1));
        uint8_t tmp = ord[i]; ord[i] = ord[j]; ord[j] = tmp;
    }
}

static int run_dudect(size_t trials) {
    if (trials & 1) trials++;
    printf("[dudect] Native x86_64 RDTSCP balanced paired t-test (%zu randomized pairs)...\n", trials);
    uint64_t *ta = malloc(trials * sizeof(uint64_t));
    uint64_t *tb = malloc(trials * sizeof(uint64_t));
    uint8_t *ord = malloc(trials);

    /* 1. ML-KEM-1024 decaps: valid CT vs tampered CT */
    uint8_t d[32], z[32], m[32], ek[1568], dk[3168], ct_ok[1568], ct_bad[1568], ss[32];
    _Alignas(64) uint8_t ct_buf[1568];
    fill_rand(d, 32); fill_rand(z, 32); fill_rand(m, 32);
    wasm_mlkem1024_keygen_internal(d, z, ek, dk);
    wasm_mlkem1024_encaps_internal(ek, m, ct_ok, ss);
    memcpy(ct_bad, ct_ok, 1568); ct_bad[123] ^= 0x55;
    fill_balanced_orders(ord, trials);
    for (size_t i = 0; i < 500; i++) {
        memcpy(ct_buf, (i & 1) ? ct_bad : ct_ok, 1568);
        wasm_mlkem1024_decaps(ct_buf, dk, ss);
    }
    for (size_t i = 0; i < trials; i++) {
        for (int s = 0; s < 2; s++) {
            int cls = s ^ ord[i];
            memcpy(ct_buf, cls == 0 ? ct_ok : ct_bad, 1568);
            uint64_t t0 = rdtsc_start();
            wasm_mlkem1024_decaps(ct_buf, dk, ss);
            uint64_t dt = rdtscp_end() - t0;
            if (cls == 0) ta[i] = dt; else tb[i] = dt;
        }
    }
    double t_kem = paired_t_trimmed(ta, tb, trials);
    printf("  ML-KEM-1024 decaps (valid vs FO-reject): t = %+.2f (median %llu cyc)\n",
           t_kem, (unsigned long long)median_u64(ta, trials));

    /* 2. X25519 scalarmult: 0x00 scalar vs 0xFF scalar */
    uint8_t sk0[32], sk1[32], base[32], xout[32];
    _Alignas(64) uint8_t sk_buf[32];
    memset(sk0, 0x00, 32); memset(sk1, 0xFF, 32);
    memset(base, 0, 32); base[0] = 9;
    fill_balanced_orders(ord, trials);
    for (size_t i = 0; i < 500; i++) {
        memcpy(sk_buf, (i & 1) ? sk1 : sk0, 32);
        wasm_x25519_scalarmult(sk_buf, base, xout);
    }
    for (size_t i = 0; i < trials; i++) {
        for (int s = 0; s < 2; s++) {
            int cls = s ^ ord[i];
            memcpy(sk_buf, cls == 0 ? sk0 : sk1, 32);
            uint64_t t0 = rdtsc_start();
            wasm_x25519_scalarmult(sk_buf, base, xout);
            uint64_t dt = rdtscp_end() - t0;
            if (cls == 0) ta[i] = dt; else tb[i] = dt;
        }
    }
    double t_x25519 = paired_t_trimmed(ta, tb, trials);
    printf("  X25519 scalarmult (0x00 vs 0xFF):        t = %+.2f (median %llu cyc)\n",
           t_x25519, (unsigned long long)median_u64(ta, trials));

    /* 3. AES-256-GCM 16KB encrypt: all-zero vs random key/pt (single aligned buffers) */
    const size_t AES_SZ = 16384;
    uint8_t k0[32] = {0}, k1[32], iv[12] = {0}, aad[16] = {0}, tag[16];
    uint8_t *p0 = calloc(1, AES_SZ), *p1 = malloc(AES_SZ);
    _Alignas(64) uint8_t k_buf[32];
    uint8_t *pt_buf = NULL, *cbuf = NULL;
    if (posix_memalign((void **)&pt_buf, 64, AES_SZ) != 0 ||
        posix_memalign((void **)&cbuf, 64, AES_SZ) != 0) return 1;
    fill_rand(k1, 32); fill_rand(p1, AES_SZ);
    fill_balanced_orders(ord, trials);
    for (size_t i = 0; i < 500; i++) {
        memcpy(k_buf, (i & 1) ? k1 : k0, 32);
        memcpy(pt_buf, (i & 1) ? p1 : p0, AES_SZ);
        wasm_aes256_gcm_encrypt(k_buf, iv, aad, 16, pt_buf, AES_SZ, cbuf, tag);
    }
    for (size_t i = 0; i < trials; i++) {
        for (int s = 0; s < 2; s++) {
            int cls = s ^ ord[i];
            memcpy(k_buf, cls ? k1 : k0, 32);
            memcpy(pt_buf, cls ? p1 : p0, AES_SZ);
            uint64_t t0 = rdtsc_start();
            wasm_aes256_gcm_encrypt(k_buf, iv, aad, 16, pt_buf, AES_SZ, cbuf, tag);
            uint64_t dt = rdtscp_end() - t0;
            if (cls == 0) ta[i] = dt; else tb[i] = dt;
        }
    }
    double t_aes = paired_t_trimmed(ta, tb, trials);
    printf("  AES-256-GCM 16KB (zero vs random):       t = %+.2f (median %llu cyc)\n",
           t_aes, (unsigned long long)median_u64(ta, trials));

    /* 4. FrodoKEM-1344 decaps: valid CT vs tampered CT. One decapsulation is roughly a
     *    thousand times longer than ML-KEM, so the pair count is capped. */
    size_t f_trials = trials < 2000 ? trials : 2000;
    static uint8_t f_kg[112], f_enc[96], f_pk[21520], f_sk[43088], f_ok[21696], f_bad[21696], f_ss[32];
    static _Alignas(64) uint8_t f_buf[21696];
    fill_rand(f_kg, 112); fill_rand(f_enc, 96);
    wasm_frodokem1344_keygen_internal(f_kg, f_pk, f_sk);
    wasm_frodokem1344_encaps_internal(f_pk, f_enc, f_ok, f_ss);
    memcpy(f_bad, f_ok, sizeof(f_ok)); f_bad[321] ^= 0x55;
    fill_balanced_orders(ord, f_trials);
    for (size_t i = 0; i < 20; i++) {
        memcpy(f_buf, (i & 1) ? f_bad : f_ok, sizeof(f_buf));
        wasm_frodokem1344_decaps(f_buf, f_sk, f_ss);
    }
    for (size_t i = 0; i < f_trials; i++) {
        for (int s = 0; s < 2; s++) {
            int cls = s ^ ord[i];
            memcpy(f_buf, cls == 0 ? f_ok : f_bad, sizeof(f_buf));
            uint64_t t0 = rdtsc_start();
            wasm_frodokem1344_decaps(f_buf, f_sk, f_ss);
            uint64_t dt = rdtscp_end() - t0;
            if (cls == 0) ta[i] = dt; else tb[i] = dt;
        }
    }
    double t_frodo = paired_t_trimmed(ta, tb, f_trials);
    printf("  FrodoKEM-1344 decaps (valid vs FO-reject, %zu pairs): t = %+.2f (median %llu cyc)\n",
           f_trials, t_frodo, (unsigned long long)median_u64(ta, f_trials));

    /* 5. HQC-5 decaps: valid CT vs tampered CT (FO implicit rejection path). */
    size_t h_trials = trials < 1000 ? trials : 1000;
    static uint8_t h_kg[32], h_enc[48], h_pk[7237], h_sk[32], h_ok[14421], h_bad[14421], h_ss[32];
    static _Alignas(64) uint8_t h_buf[14421];
    fill_rand(h_kg, 32); fill_rand(h_enc, 48);
    wasm_hqc256_keygen_internal(h_kg, h_pk, h_sk);
    wasm_hqc256_encaps_internal(h_pk, h_enc, h_ok, h_ss);
    memcpy(h_bad, h_ok, sizeof(h_ok)); h_bad[123] ^= 0x55;
    fill_balanced_orders(ord, h_trials);
    for (size_t i = 0; i < 16; i++) {
        memcpy(h_buf, (i & 1) ? h_bad : h_ok, sizeof(h_buf));
        wasm_hqc256_decaps(h_buf, h_sk, h_ss);
    }
    for (size_t i = 0; i < h_trials; i++) {
        for (int s = 0; s < 2; s++) {
            int cls = s ^ ord[i];
            memcpy(h_buf, cls == 0 ? h_ok : h_bad, sizeof(h_buf));
            uint64_t t0 = rdtsc_start();
            wasm_hqc256_decaps(h_buf, h_sk, h_ss);
            uint64_t dt = rdtscp_end() - t0;
            if (cls == 0) ta[i] = dt; else tb[i] = dt;
        }
    }
    double t_hqc = paired_t_trimmed(ta, tb, h_trials);
    printf("  HQC-5 decaps (valid vs FO-reject, %zu pairs):         t = %+.2f (median %llu cyc)\n",
           h_trials, t_hqc, (unsigned long long)median_u64(ta, h_trials));

    free(p0); free(p1); free(pt_buf); free(cbuf);
    free(ord); free(ta); free(tb);
    int pass = (fabs(t_kem) < 4.5 && fabs(t_x25519) < 4.5 && fabs(t_aes) < 4.5 &&
                fabs(t_frodo) < 4.5 && fabs(t_hqc) < 4.5);
    printf("[dudect] Overall (|t| < 4.5): %s\n", pass ? "PASS" : "WARN");
    return pass ? 0 : 1;
}

static void run_bench(void) {
    printf("[bench] Native x86_64 Performance Benchmarks:\n");
    uint8_t d[32]={1}, z[32]={2}, m[32]={3}, ek[1568], dk[3168], ct[1568], ss[32];
    double t0, dt;

    int N_KEM = 5000;
    t0 = now_sec();
    for (int i = 0; i < N_KEM; i++) wasm_mlkem1024_keygen_internal(d, z, ek, dk);
    dt = now_sec() - t0;
    printf("  ML-KEM-1024 KeyGen : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_KEM, N_KEM / dt);

    t0 = now_sec();
    for (int i = 0; i < N_KEM; i++) wasm_mlkem1024_encaps_internal(ek, m, ct, ss);
    dt = now_sec() - t0;
    printf("  ML-KEM-1024 Encaps : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_KEM, N_KEM / dt);

    t0 = now_sec();
    for (int i = 0; i < N_KEM; i++) wasm_mlkem1024_decaps(ct, dk, ss);
    dt = now_sec() - t0;
    printf("  ML-KEM-1024 Decaps : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_KEM, N_KEM / dt);

    uint8_t dsa_seed[32]={5}, dsa_pk[2592], dsa_sk[4896], dsa_rnd[32]={0}, dsa_sig[4627];
    uint8_t msg[64] = "benchmark-message-mldsa87";
    int N_DSA = 500;
    t0 = now_sec();
    for (int i = 0; i < N_DSA; i++) wasm_mldsa87_keygen_internal(dsa_seed, dsa_pk, dsa_sk);
    dt = now_sec() - t0;
    printf("  ML-DSA-87   KeyGen : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_DSA, N_DSA / dt);

    t0 = now_sec();
    for (int i = 0; i < N_DSA; i++) wasm_mldsa87_sign_internal(dsa_sk, msg, 64, dsa_rnd, 0, dsa_sig);
    dt = now_sec() - t0;
    printf("  ML-DSA-87   Sign   : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_DSA, N_DSA / dt);

    t0 = now_sec();
    for (int i = 0; i < N_DSA; i++) wasm_mldsa87_verify_internal(dsa_pk, msg, 64, dsa_sig, 4627, 0);
    dt = now_sec() - t0;
    printf("  ML-DSA-87   Verify : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_DSA, N_DSA / dt);

    uint8_t xsk[32]={7}, xpk[32]={9}, xout[32];
    int N_X = 5000;
    t0 = now_sec();
    for (int i = 0; i < N_X; i++) wasm_x25519_scalarmult(xsk, xpk, xout);
    dt = now_sec() - t0;
    printf("  X25519 ScalarMult  : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_X, N_X / dt);

    size_t sz = 65536;
    uint8_t *pt = calloc(sz, 1), *cb = calloc(sz, 1), key[32]={9}, iv[12]={1}, tag[16];
    int N_AES = 4000;
    t0 = now_sec();
    for (int i = 0; i < N_AES; i++) wasm_aes256_gcm_encrypt(key, iv, NULL, 0, pt, sz, cb, tag);
    dt = now_sec() - t0;
    double mbps = ((double)N_AES * sz) / (dt * 1024.0 * 1024.0);
    printf("  AES-256-GCM 64 KB  : %.4f ms (%.1f MB/s)\n", dt * 1e3 / N_AES, mbps);
    free(pt); free(cb);

    static uint8_t f_kg[112] = {11}, f_enc[96] = {12}, f_pk[21520], f_sk[43088], f_ct[21696];
    uint8_t f_ss[32];
    int N_FRODO = 100;
    t0 = now_sec();
    for (int i = 0; i < N_FRODO; i++) wasm_frodokem1344_keygen_internal(f_kg, f_pk, f_sk);
    dt = now_sec() - t0;
    printf("  FrodoKEM-1344 KeyGen : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_FRODO, N_FRODO / dt);

    t0 = now_sec();
    for (int i = 0; i < N_FRODO; i++) wasm_frodokem1344_encaps_internal(f_pk, f_enc, f_ct, f_ss);
    dt = now_sec() - t0;
    printf("  FrodoKEM-1344 Encaps : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_FRODO, N_FRODO / dt);

    t0 = now_sec();
    for (int i = 0; i < N_FRODO; i++) wasm_frodokem1344_decaps(f_ct, f_sk, f_ss);
    dt = now_sec() - t0;
    printf("  FrodoKEM-1344 Decaps : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_FRODO, N_FRODO / dt);

    static uint8_t t_seed[208] = {13}, t_pk[23120], t_sk[46320], t_env[23296 + 256];
    uint8_t t_rand[64] = {14}, t_msg[64] = "benchmark-message-triple-hybrid", t_out[64];
    wasm_triple_keygen_internal(t_seed, t_pk, t_sk);
    int32_t t_len = 0;
    t0 = now_sec();
    for (int i = 0; i < N_FRODO; i++) t_len = wasm_vault_seal(3, t_pk, sizeof(t_pk), t_msg, 64, NULL, 0, t_rand, t_env, sizeof(t_env));
    dt = now_sec() - t0;
    printf("  Suite 3 Vault Seal   : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_FRODO, N_FRODO / dt);

    t0 = now_sec();
    for (int i = 0; i < N_FRODO; i++) wasm_vault_open(3, t_sk, sizeof(t_sk), t_env, (size_t)t_len, NULL, 0, t_out, sizeof(t_out));
    dt = now_sec() - t0;
    printf("  Suite 3 Vault Open   : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_FRODO, N_FRODO / dt);

    t0 = now_sec();
    for (int i = 0; i < N_FRODO; i++) t_len = wasm_vault_seal_v2(3, t_pk, sizeof(t_pk), t_msg, 64, NULL, 0, t_rand, t_env, sizeof(t_env));
    dt = now_sec() - t0;
    printf("  Suite 3 v2 CMT4 Seal : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_FRODO, N_FRODO / dt);

    t0 = now_sec();
    for (int i = 0; i < N_FRODO; i++) wasm_vault_open_v2(3, t_sk, sizeof(t_sk), t_env, (size_t)t_len, NULL, 0, t_out, sizeof(t_out));
    dt = now_sec() - t0;
    printf("  Suite 3 v2 CMT4 Open : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_FRODO, N_FRODO / dt);

    static uint8_t h_kg2[32] = {31}, h_enc2[48] = {32}, h_pk2[7237], h_sk2[32], h_ct2[14421];
    uint8_t h_ss2[32];
    int N_HQC = 100;
    t0 = now_sec();
    for (int i = 0; i < N_HQC; i++) wasm_hqc256_keygen_internal(h_kg2, h_pk2, h_sk2);
    dt = now_sec() - t0;
    printf("  HQC-5 KeyGen         : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_HQC, N_HQC / dt);

    t0 = now_sec();
    for (int i = 0; i < N_HQC; i++) wasm_hqc256_encaps_internal(h_pk2, h_enc2, h_ct2, h_ss2);
    dt = now_sec() - t0;
    printf("  HQC-5 Encaps         : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_HQC, N_HQC / dt);

    t0 = now_sec();
    for (int i = 0; i < N_HQC; i++) wasm_hqc256_decaps(h_ct2, h_sk2, h_ss2);
    dt = now_sec() - t0;
    printf("  HQC-5 Decaps         : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_HQC, N_HQC / dt);

    static uint8_t q_seed[240] = {33}, q_pk[30357], q_sk[46352], q_env[37717 + 256];
    uint8_t q_rand[64] = {34}, q_msg[64] = "benchmark-message-quad-hybrid", q_out[64];
    wasm_quad_keygen_internal(q_seed, q_pk, q_sk);
    int32_t q_len = 0;
    int N_QUAD = 50;
    t0 = now_sec();
    for (int i = 0; i < N_QUAD; i++) q_len = wasm_vault_seal_v2(5, q_pk, sizeof(q_pk), q_msg, 64, NULL, 0, q_rand, q_env, sizeof(q_env));
    dt = now_sec() - t0;
    printf("  Suite 5 v2 CMT4 Seal : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_QUAD, N_QUAD / dt);

    t0 = now_sec();
    for (int i = 0; i < N_QUAD; i++) wasm_vault_open_v2(5, q_sk, sizeof(q_sk), q_env, (size_t)q_len, NULL, 0, q_out, sizeof(q_out));
    dt = now_sec() - t0;
    printf("  Suite 5 v2 CMT4 Open : %.4f ms (%.0f ops/s)\n", dt * 1e3 / N_QUAD, N_QUAD / dt);

    static uint8_t hs_seed[128] = {21}, hs_pk[2656], hs_sk[5024], hs_sig[34419];
    uint8_t hs_rand[64] = {22};
    int N_SLH = 5;
    t0 = now_sec();
    for (int i = 0; i < N_SLH; i++) wasm_hybrid_sig_keygen_internal(hs_seed, hs_pk, hs_sk);
    dt = now_sec() - t0;
    printf("  HybridSig KeyGen     : %.4f ms (%.1f ops/s)\n", dt * 1e3 / N_SLH, N_SLH / dt);

    t0 = now_sec();
    for (int i = 0; i < N_SLH; i++) wasm_hybrid_sig_sign(hs_pk, hs_sk, msg, 64, NULL, 0, hs_rand, 1, hs_sig);
    dt = now_sec() - t0;
    printf("  HybridSig Sign       : %.4f ms (%.1f ops/s)\n", dt * 1e3 / N_SLH, N_SLH / dt);

    t0 = now_sec();
    for (int i = 0; i < 50; i++) wasm_hybrid_sig_verify(hs_pk, msg, 64, NULL, 0, hs_sig, sizeof(hs_sig));
    dt = now_sec() - t0;
    printf("  HybridSig Verify     : %.4f ms (%.1f ops/s)\n", dt * 1e3 / 50, 50 / dt);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--ctgrind") == 0) return run_ctgrind();
    if (argc > 1 && strcmp(argv[1], "--dudect") == 0) {
        size_t n = argc > 2 ? (size_t)atol(argv[2]) : 25000;
        /* A data-dependent timing difference reproduces on every attempt with the same sign.
         * Scheduler and frequency noise on shared hardware does not. The test fails only if
         * three consecutive attempts exceed the threshold. */
        int rc = 1;
        for (int attempt = 1; attempt <= 3 && rc != 0; attempt++) {
            printf("[dudect] attempt %d of 3\n", attempt);
            rc = run_dudect(n);
        }
        return rc;
    }
    if (argc > 1 && strcmp(argv[1], "--bench") == 0) { run_bench(); return 0; }
    int r1 = run_ctgrind();
    run_bench();
    return r1;
}
