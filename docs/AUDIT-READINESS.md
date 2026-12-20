# External audit readiness: `pqc_core` v1.2.0

This document is written for a reviewer who has not seen the code before. It lists what exists, what evidence backs it, and where we think review time is best spent. No independent audit has been performed yet.

## 1. Scope and trusted computing base

- **Repository:** `https://github.com/agnt-gg/zero-dep-pqc-wasm`
- **External dependencies:** 0 crates in `Cargo.toml`, 0 host imports in either WASM binary, 0 npm dependencies in `@agnt-gg/pqc-wasm`.
- **Source:** 14 `#![no_std]` Rust files under `src/`.

| File | Contents |
|---|---|
| `keccak.rs` | FIPS 202 (SHA3-256/512, SHAKE128/256), SP 800-185 (cSHAKE256, KMAC256), sponge-based DRBG enforcing >= 32 B entropy and a 2^20 reseed ceiling |
| `ct.rs`, `secret.rs` | Constant-time helpers, `ct_barrier_u8/16/32/64` optimizer barriers, volatile wiping, secret wrapper types (`SecretU8/16/32/64`, `SecretI32`, `Choice`, `SecretBuf`) integrated into hot crypto paths, and `declassify_u8` |
| `aes_gcm.rs` | SP 800-38D AES-256-GCM: table-free bitsliced S-box, branch-free GHASH with direct volatile `Ghash::drop`, SP 800-38D length ceilings |
| `x25519.rs` | RFC 7748 X25519 on five 51-bit limbs using `SecretBuf` and `SecretU64::ct_cswap` |
| `mlkem1024.rs` | FIPS 203 ML-KEM-1024 with division-free reduction and compression (`ct_barrier_u16`), `SecretBuf`, and key validation |
| `frodokem1344.rs` | FrodoKEM-1344-SHAKE (ISO/IEC 18033-2:2006/Amd 2:2026, salted variant): plain LWE, row-by-row matrix A, `ct_barrier_u16` CDT sampler, ~65 KB peak decaps stack, implicit rejection. Contains no `unsafe`. |
| `mldsa87.rs` | FIPS 204 ML-DSA-87 with `SecretI32`/`Choice` branch-free norm checks, all rejection conditions evaluated without early exit, and verify-after-sign |
| `slhdsa256s.rs` | FIPS 205 SLH-DSA-SHAKE-256s |
| `hybrid_sig.rs` | Stripping-resistant composite hybrid signatures (`ML-DSA-87 + SLH-DSA-SHAKE-256s`) binding both public keys and disjoint contexts. Contains no `unsafe`. |
| `envelope.rs` | `APQW` v1 (CMT-1), `APQW` v2 (full CMT-4 + 256-bit PQ payload MAC), and `APQS` v1 chunked envelopes over four suites; QROM single-block KMAC256 combiner binding header, ciphertexts and public keys; checked `i32` length bounds. Contains no `unsafe`. |
| `simd.rs` | Optional AES-NI and PCLMULQDQ AES-GCM (with SP 800-38D length ceilings), AVX2 and WASM SIMD128 transform kernels, selected at run time |
| `rigidity.rs` | The 7-pillar parameter audit (`0x7f`) |
| `lib.rs` | Optional C ABI (`feature = "ffi"`): 65 exports with null, overflow, overlap and length checks; 8 opaque key slots; caller-owned `pqc_drbg_*_ctx` and `pqc_stream_*_ctx` contexts |

## 2. Evidence

| Layer | Tool and scope | Result |
|---|---|---|
| Lean 4 proofs | Lean 4.36.0, `proofs/VerifyAll.lean`, five modules (39 algebraic/protocol invariants; 21 parameter/size/domain checks) | 60 / 60 theorems kernel-checked; 0 `sorry`, 0 `native_decide`, standard axioms only |
| Symbolic proofs | Kani 0.68.0 / CBMC 6.11.0, `cargo kani` | 20 / 20 harnesses on the Rust source (16 s) |
| Undefined behaviour | Miri, `cargo +nightly miri test` | 13 tests, 0 findings (includes `APQW` v2 and `pqc_stream_*_ctx`). FrodoKEM and SLH-DSA/hybrid-sig tests are excluded for run time; their code contains no `unsafe`. |
| Taint tracking | Valgrind 3.22.0, `verify/ctgrind_bench.c`, SIMD and scalar builds, `--error-exitcode=1` | 0 findings across X25519, AES-256-GCM, ML-KEM-1024 decapsulation, FrodoKEM-1344 keygen/encaps/decaps (valid and rejected), Suite 2 & Suite 3 `APQW` v1 & v2 open |
| Timing | Hardware cycle counters (`rdtscp`), balanced paired t-test; 25,000 pairs each for ML-KEM, X25519 and AES-GCM, 2,000 pairs for FrodoKEM | Passes when all four are under 4.5 within three attempts. Development machine (v1.2.0): +0.17, +1.14, +0.67, +0.56 on attempt 1/3. Shared CI runners can be noisy; treat as secondary to taint tracking. |
| Test vectors | NIST ACVP (FIPS 202, 203, 204, 205), Wycheproof, FrodoKEM reference `PQCkemKAT_43088_shake.rsp` | 386 / 386 |
| Differential fuzzing | OpenSSL 3.0.13, cross-build comparison, adversarial `APQW` v1 & v2 mutation | 70,503 / 70,503 cases (64.5 s, 0 discrepancies) |
| WASM bytecode and memory | Call-graph audit (158 reachable funcs, 65 exports); scan of 1,792 KB linear memory after use | 0 host imports, 0 float opcodes, 0 reachable div/rem opcodes, 0 surviving secret bytes |

### Declassification points

Taint tracking passes with six values explicitly marked public. Each is one accept or reject verdict that the function's return code discloses:

| Location | Verdict |
|---|---|
| `aes_gcm.rs`, `simd.rs` | GCM tag comparison |
| `envelope.rs` (three sites) | Key-commitment comparison: `APQW` v1, `APQW` v2 (CMT-4), and `APQS` v1 |
| `x25519.rs` | All-zero shared-secret check, which depends only on the peer's public value |

## 3. Known gaps

1. No machine-checked proof connects the complete Rust implementations to the FIPS or ISO specifications. Correctness of whole algorithms rests on test vectors and differential testing.
2. The QROM combiner and CMT-4 security arguments are not machine-checked in EasyCrypt/CryptoVerif.
3. ML-DSA-87 signing and keygen are not taint-tracked: `sample_s_poly` branches on secret nibbles `< 15` during keygen, and on rejected signing iterations `sample_in_ball` indexes on an unpublished (secret) challenge hash.
4. The Curve25519, SLH-DSA and FrodoKEM audit pillars are consistency checks, not derivations.
5. Miri does not execute the full FrodoKEM or SLH-DSA/hybrid-sig code paths (for run time); both modules contain no `unsafe`.
6. No post-quantum KEM outside the lattice family (e.g. HQC-256) is implemented yet.

## 4. Where review time is best spent

1. Whether constant-time properties survive LLVM code generation on `x86_64`, `aarch64` and `wasm32`, particularly `mldsa87::sign_from_mu`, `frodokem1344::frodo_sample` and `simd::x86`.
2. The four-suite key schedule in `envelope.rs`: the combiner, domain separation, key commitment, and the streaming counter and final-chunk state machine.
3. Pointer validation and aliasing rules in `lib.rs` under a hostile native caller, including the larger key slots added for Suites 3 and 4.
4. `frodokem1344.rs` against the ISO text, beyond agreement with the reference vectors: sampler, encoding, and the implicit-rejection comparison.
5. Extending the proofs by extracting Rust into a proof assistant to establish functional equivalence for the transforms and the KEMs.
