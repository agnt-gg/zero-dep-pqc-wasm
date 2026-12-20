# External audit readiness: `pqc_core` v1.4.0

This document is written for a reviewer who has not seen the code before. It lists what exists, what evidence backs it, and where we think review time is best spent. No independent audit has been performed yet.

## 1. Scope and trusted computing base

- **Repository:** `https://github.com/agnt-gg/zero-dep-pqc-wasm`
- **External dependencies:** 0 crates in `Cargo.toml`, 0 host imports in either WASM binary, 0 npm dependencies in `@agnt-gg/pqc-wasm`.
- **Source:** 16 `#![no_std]` Rust source files under `src/` (plus separated `src/tests.rs`, `src/redteam_pocs.rs`, and `src/kani_proofs.rs`).

| File | Contents |
|---|---|
| `keccak.rs` | FIPS 202 (SHA3-256/512, SHAKE128/256), SP 800-185 (cSHAKE256, KMAC256), sponge-based DRBG enforcing >= 32 B entropy and a 2^20 reseed ceiling |
| `ct.rs`, `secret.rs` | Constant-time helpers, `ct_barrier_u8/16/32/64` optimizer barriers, volatile wiping, `ct_stack_burn` 4 KB post-operation caller stack-frame scrubbing, secret wrapper types (`SecretU8/16/32/64`, `SecretI32`, `Choice`, `SecretBuf`) integrated into hot crypto paths, and `declassify_u8` |
| `aes_gcm.rs` | SP 800-38D AES-256-GCM: table-free bitsliced S-box, branch-free GHASH with direct volatile `Ghash::drop`, SP 800-38D length ceilings |
| `x25519.rs` | RFC 7748 X25519 on five 51-bit limbs using `SecretBuf` and `SecretU64::ct_cswap` |
| `mlkem1024.rs` | FIPS 203 ML-KEM-1024 with division-free reduction and compression (`ct_barrier_u16`), `SecretBuf`, and key validation |
| `frodokem1344.rs` | FrodoKEM-1344-SHAKE (ISO/IEC 18033-2:2006/Amd 2:2026, salted variant): plain LWE, row-by-row matrix A, `ct_barrier_u16` CDT sampler, ~65 KB peak decaps stack, implicit rejection. Contains no `unsafe`. |
| `hqc256.rs` | NIST Round 4 HQC-5 (v5.1.0, Category 5 code-based KEM, QCSD): compile-time derived GF(2^8) / RS [90, 32, 59] + 5x duplicated RM(1,7) tables, division-free Barrett reduction, Karatsuba GF(2)[X] multiply (dispatched to x86_64 `PCLMULQDQ`, WASM SIMD128 `i8x16_swizzle`, or AArch64 NEON `vqtbl1q_u8` via safe `simd.rs` wrappers), 6-stage constant-shift barrel shifter (`ct_bit_u64`), constant-time Berlekamp-Massey / Chien / Forney decoding, FO implicit rejection checking unused padding bits. Contains no `unsafe`. |
| `mldsa87.rs` | FIPS 204 ML-DSA-87 with `SecretI32`/`Choice` branch-free norm checks, constant-time `sample_in_ball_ct`, all rejection conditions evaluated without early exit, and verify-after-sign |
| `slhdsa256s.rs` | FIPS 205 SLH-DSA-SHAKE-256s |
| `hybrid_sig.rs` | Stripping-resistant composite hybrid signatures (`ML-DSA-87 + SLH-DSA-SHAKE-256s`) binding both public keys and disjoint contexts. Contains no `unsafe`. |
| `envelope.rs` | `APQW` v1 (CMT-1), `APQW` v2 (full CMT-4 + 256-bit PQ payload MAC), and `APQS` v1 chunked envelopes over six suites (including Suite 5 Four-Family Quad-Hybrid and Suite 6 Pure HQC-5); single-block QROM KMAC256 combiner (`133 <= 136` B for Quad-Hybrid) binding header, ciphertexts and public keys; checked `i32` length bounds. Contains no `unsafe`. |
| `simd.rs` | Optional x86_64 AES-NI + PCLMULQDQ AES-GCM (with SP 800-38D length ceilings), x86_64 `PCLMULQDQ` + WASM SIMD128 `i8x16_swizzle` + AArch64 NEON `vqtbl1q_u8` carryless schoolbook multiply for HQC-5, AVX2, AArch64 NEON, and WASM SIMD128 transform kernels, selected at run time |
| `rigidity.rs` | The 8-pillar parameter audit (`0xff`) |
| `lib.rs`, `ffi.rs` | 55-line crate root (`lib.rs`); optional C ABI (`ffi.rs`, `feature = "ffi"`): 69 exports with null, overflow, overlap and length checks, post-op `ct_stack_burn()` on secret-bearing decaps/vault-open calls, 8 opaque key slots, and caller-owned `pqc_drbg_*_ctx` and `pqc_stream_*_ctx` contexts |

## 2. Evidence

| Layer | Tool and scope | Result |
|---|---|---|
| Lean 4 proofs | Lean 4.36.0, `proofs/VerifyAll.lean`, seven modules (incl. `Fortress.lean`: nibble-split CLMUL4/8, HQC mask/code bounds, Quad KMAC block, CMT-4, hybrid sig, STREAM, X25519 clamp, `ct_stack_burn`) | 75 / 75 theorems kernel-checked; 0 `sorry`, 0 `native_decide`, standard axioms only |
| Symbolic protocol proofs | ProVerif 2.05, `proofs/protocol/*.pv` (`apqw_v2_quad_hybrid.pv`, `apqs_v1_stream.pv`, `hybrid_sig_v1.pv`) | 10 / 10 queries TRUE (Dolev-Yao secrecy with any 3 of 4 families broken, CMT-4 non-equivocation, non-malleability, STREAM ordering/finality, composite sig unforgeability) |
| Symbolic code proofs | Kani 0.68.0 / CBMC 6.11.0, `cargo kani` (`src/kani_proofs.rs`, `src/frodokem1344.rs`) | 30 / 30 harnesses on the Rust source (incl. `sample_in_ball_ct_byte`, HQC-5 arithmetic/`LAST_WORD_MASK`, nibble-split `clmul8`, X25519 clamping, `APQW` v2 cross-suite rejection/wipe, `ct_stack_burn`) |
| Undefined behaviour | Miri, `cargo +nightly miri test` | 20 tests, 0 findings (covers `APQW` v2, `sample_in_ball_ct`, `pqc_stream_*_ctx`, HQC-5 GF/RS/RM/Karatsuba/Barrett, 46 KB Suite 3/4/5/6 FFI slots, and `redteam_10_hostile_ffi_caller_torture`). Full FrodoKEM, HQC-5 KEM, and SLH-DSA math loops are excluded for run time; their modules contain no `unsafe`. |
| Taint tracking | Valgrind 3.22.0, `verify/ctgrind_bench.c`, SIMD (`PCLMULQDQ` + AES-NI + AVX2) and scalar builds, `--error-exitcode=1` | 0 findings across X25519, AES-256-GCM, ML-KEM-1024 decapsulation, ML-DSA-87 signing, FrodoKEM-1344 keygen/encaps/decaps, **HQC-5 keygen/encaps/decaps (valid and rejected)**, and Suite 2, 3 & 5 `APQW` v1/v2 opens |
| Post-LLVM binary CT audit | `verify/binary_ct_audit.py` (`objdump -d` over compiled Linux `libpqc_core.a` SIMD & scalar archives) | SIMD: 210 funcs / 59,276 insns (`divOps=0, fpOps=0`); Scalar: 198 funcs / 60,956 insns (`divOps=0, fpOps=0`) |
| Mutation & red-team PoCs | `verify/mutation_audit.py` (10 security-guard mutants) + `src/redteam_pocs.rs` (10 historical exploit PoCs; 39 Rust tests total) | 10 / 10 mutants killed (100.0% kill rate); 39 / 39 unit & red-team tests passing |
| Timing | Hardware cycle counters (`rdtscp`), balanced paired t-test; 25,000 pairs each for ML-KEM, X25519 and AES-GCM, 2,000 for FrodoKEM, **1,000 for HQC-5** | Passes when all five are under 4.5 within three attempts. Development machine (v1.4.0): `+0.07`, `+0.50`, `+0.29`, `+1.62`, `-0.14` on attempt 1/3; WASM `\|t\| <= 1.47` (portable) and `<= 0.72` (SIMD128). Shared CI runners can be noisy; treat as secondary to taint tracking. |
| Test vectors | NIST ACVP (FIPS 202, 203, 204, 205), Wycheproof, FrodoKEM reference `PQCkemKAT_43088_shake.rsp`, **NIST Round 4 HQC-5 v5.1.0 `PQCkemKAT_32.rsp`** | 486 / 486 |
| Differential fuzzing | OpenSSL 3.0.13, SIMD (`PCLMULQDQ` + AES-NI + AVX2) vs scalar cross-build comparison, adversarial `APQW` v1 & v2 mutation across Suites 1--6 | 73,003 / 73,003 cases (0 discrepancies) |
| WASM bytecode and memory | Call-graph audit (184 reachable funcs, 69 exports); scan of 1,792 KB linear memory after ML-KEM, FrodoKEM & HQC-5 use | 0 host imports, 0 float opcodes, 0 reachable div/rem opcodes, 0 surviving secret bytes |

### Declassification points

Taint tracking passes with ten values explicitly marked public (`grep -rn declassify_u8 src/`). Each releases a single public accept/reject verdict, keygen rejection-sampling acceptance, single-block completion check, or already-accepted public signature byte:

| Location | Verdict |
|---|---|
| `aes_gcm.rs`, `simd.rs` | GCM tag comparison |
| `envelope.rs` (three sites) | Key-commitment comparison: `APQW` v1, `APQW` v2 (CMT-4), and `APQS` v1 |
| `x25519.rs` | All-zero shared-secret check, which depends only on the peer's public value |
| `mldsa87.rs` (three sites) | `sample_in_ball_ct` single-block completion (true w.p. `> 1 - 10^-35`), public Fiat-Shamir accept/reject verdict per attempt, and hint bits of the already-accepted public signature in `pack_hints` |
| `hqc256.rs` (line 473) | `vect_sample_fixed_weight1` unbiased rejection-sampling acceptance bit during HQC-5 key generation (`SampleFixedWeight1`, inherent to the NIST HQC spec; encryption/decapsulation `SampleFixedWeight2` uses Sendrier Algorithm 5 with zero rejection loops) |

## 3. Known gaps

1. No machine-checked proof connects the complete Rust implementations to the FIPS, ISO, or NIST Round 4 specifications. Correctness of whole algorithms rests on test vectors and differential testing.
2. ProVerif 2.05 verifies the protocol models (`APQW` v2 Quad-Hybrid, `APQS` v1 STREAM, composite hybrid signatures) in the symbolic Dolev-Yao model; computational QROM reductions are not yet mechanized in EasyCrypt/CryptoVerif.
3. ML-DSA-87 keygen (`sample_s_poly` nibble rejection `< 15`, inherent to FIPS 204) is not taint-tracked. ML-DSA-87 signing IS taint-tracked with constant-time `sample_in_ball_ct` and branch-free norm/hint checks.
4. The Curve25519, SLH-DSA, and FrodoKEM audit pillars are consistency checks rather than full derivations (Keccak, AES S-box, ML-KEM, ML-DSA, and HQC-5 GF(2^8)/RS tables are derived from defining formulas).
5. Miri does not execute the full FrodoKEM, HQC-5 KEM, or SLH-DSA/hybrid-sig math loops (for run time); all three modules contain no `unsafe`, HQC-5's GF/RS/RM/Barrett/Karatsuba unit tests run under Miri, and 100% of the `unsafe` 46 KB Suite 3/4/5/6 FFI slot surface plus `redteam_10_hostile_ffi_caller_torture` are covered under Miri.
6. Native SIMD covers `x86_64` (AES-NI, PCLMULQDQ, AVX2), `wasm32` (`simd128`, incl. `i8x16_swizzle` HQC-5 carryless multiply), and `aarch64` NEON (`mlkem_poly_reduce_neon` and `vqtbl1q_u8` HQC-5 carryless multiply); `aarch64` AES-GCM still uses the constant-time bitsliced scalar fallback (no ARMv8 Crypto Extensions yet).
7. HQC-5 implements NIST Round 4 v5.1.0 (selected for standardization, pending final FIPS publication; wire format may evolve when NIST publishes the final FIPS HQC draft).

## 4. Where review time is best spent

1. Whether constant-time properties survive LLVM code generation on `x86_64`, `aarch64` and `wasm32`, particularly `mldsa87::sign_from_mu`, `frodokem1344::frodo_sample`, `hqc256::reed_solomon_decode` / `vect_write_support_to_vector`, and `simd::x86`.
2. The six-suite key schedule in `envelope.rs`: the single-block QROM combiner (133 B key block for Suite 5 Quad-Hybrid), domain separation, key commitment, and the streaming counter and final-chunk state machine.
3. Pointer validation and aliasing rules in `ffi.rs` under a hostile native caller, including the 46 KB key slots for Suites 3--6.
4. `frodokem1344.rs` and `hqc256.rs` against the ISO and NIST Round 4 specifications beyond agreement with the 200 reference vectors: samplers, codecs, peak stack footprint, and implicit-rejection padding-bit checks.
5. Extending the proofs by extracting Rust into a proof assistant to establish functional equivalence for the transforms and the KEMs.
