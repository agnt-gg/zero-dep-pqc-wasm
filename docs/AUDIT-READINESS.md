# External audit readiness: `pqc_core` v1.1.1

This document is written for a reviewer who has not seen the code before. It lists what exists, what evidence backs it, and where we think review time is best spent. No independent audit has been performed yet.

## 1. Scope and trusted computing base

- **Repository:** `https://github.com/agnt-gg/zero-dep-pqc-wasm`
- **External dependencies:** 0 crates in `Cargo.toml`, 0 host imports in either WASM binary, 0 npm dependencies in `@agnt-gg/pqc-wasm`.
- **Source:** 13 `#![no_std]` Rust files under `src/`.

| File | Contents |
|---|---|
| `keccak.rs` | FIPS 202 (SHA3-256/512, SHAKE128/256), SP 800-185 (cSHAKE256, KMAC256), a sponge-based generator with a reseed ceiling of 2^20 requests |
| `ct.rs`, `secret.rs` | Constant-time helpers, optimizer barriers, volatile wiping, secret wrapper types without comparison or division operators, and the `declassify_u8` hook used by taint-tracking builds |
| `aes_gcm.rs` | SP 800-38D AES-256-GCM: table-free bitsliced S-box and branch-free GHASH |
| `x25519.rs` | RFC 7748 X25519 on five 51-bit limbs |
| `mlkem1024.rs` | FIPS 203 ML-KEM-1024 with division-free reduction and compression, and key validation |
| `frodokem1344.rs` | FrodoKEM-1344-SHAKE (ISO/IEC 18033-2:2006/Amd 2:2026, salted variant): plain LWE, public matrix generated row by row, constant-time table sampler, implicit rejection. Contains no `unsafe`. |
| `mldsa87.rs` | FIPS 204 ML-DSA-87 with branch-free norm checks, all rejection conditions evaluated without early exit, and a verify-after-sign check |
| `slhdsa256s.rs` | FIPS 205 SLH-DSA-SHAKE-256s |
| `envelope.rs` | `APQW` v1 single-shot and `APQS` v1 chunked envelopes over four suites; KMAC256 combiner binding the header, every KEM ciphertext and every recipient public key; 256-bit key commitment. Contains no `unsafe`. |
| `simd.rs` | Optional AES-NI and PCLMULQDQ AES-GCM, AVX2 and WASM SIMD128 transform kernels, selected at run time |
| `rigidity.rs` | The 7-pillar parameter audit (`0x7f`) |
| `lib.rs` | Optional C ABI (`feature = "ffi"`): 53 exports with null, overflow, overlap and length checks; 8 opaque key slots; caller-owned generator contexts |

## 2. Evidence

| Layer | Tool and scope | Result |
|---|---|---|
| Lean 4 proofs | Lean 4.36.0, `proofs/VerifyAll.lean`, five modules | 56 / 56 theorems kernel-checked; 0 `sorry`, 0 `native_decide`, standard axioms only |
| Symbolic proofs | Kani 0.68.0 / CBMC 6.11.0, `cargo kani` | 14 / 14 harnesses on the Rust source |
| Undefined behaviour | Miri, `cargo +nightly miri test` | 10 tests, 0 findings. The full FrodoKEM and Suite 3 and 4 tests are excluded for run time; their code contains no `unsafe`. |
| Taint tracking | Valgrind 3.22.0, `verify/ctgrind_bench.c`, SIMD and scalar builds, `--error-exitcode=1` | 0 findings across X25519, AES-256-GCM, ML-KEM-1024 decapsulation, FrodoKEM-1344 key generation, encapsulation and decapsulation (valid and rejected), Suite 2 open and Suite 3 open |
| Timing | Hardware cycle counters, balanced paired t-test; 25,000 pairs each for ML-KEM, X25519 and AES-GCM, 2,000 pairs for FrodoKEM | Passes when all four are under 4.5 within three attempts. Development machine: +0.26, -0.68, -0.86, +0.88. CI attempts are noisy: AES-GCM has measured +2.60, -3.15 and -8.72 on unchanged code, the changing sign indicating runner noise. Treat this as a secondary check; taint tracking is the primary evidence. |
| Test vectors | NIST ACVP (FIPS 202, 203, 204, 205), Wycheproof, FrodoKEM reference `PQCkemKAT_43088_shake.rsp` | 386 / 386 |
| Differential fuzzing | OpenSSL 3.0.13, cross-build comparison, adversarial envelope mutation | 68,503 / 68,503 cases |
| WASM bytecode and memory | Call-graph audit; scan of 1,792 KB linear memory after use | 0 host imports, 0 float opcodes, 0 reachable div/rem opcodes, 0 surviving secret bytes |

### Declassification points

Taint tracking passes with five values explicitly marked public. Each is one accept or reject verdict that the function's return code discloses:

| Location | Verdict |
|---|---|
| `aes_gcm.rs`, `simd.rs` | GCM tag comparison |
| `envelope.rs` (two sites) | Key-commitment comparison, single-shot and streaming |
| `x25519.rs` | All-zero shared-secret check, which depends only on the peer's public value |

## 3. Known gaps

1. No machine-checked proof connects the complete Rust implementations to the FIPS or ISO specifications. Correctness of whole algorithms rests on test vectors and differential testing.
2. The combiner's security argument (random-oracle model) is not machine-checked.
3. ML-DSA-87 signing is not taint-tracked. The harness runs it only for uninitialised-memory detection.
4. The Curve25519, SLH-DSA and FrodoKEM audit pillars are consistency checks, not derivations.
5. Miri does not execute the full FrodoKEM code path.
6. No post-quantum KEM outside the lattice family is implemented.

## 4. Where review time is best spent

1. Whether constant-time properties survive LLVM code generation on `x86_64`, `aarch64` and `wasm32`, particularly `mldsa87::sign_from_mu`, `frodokem1344::frodo_sample` and `simd::x86`.
2. The four-suite key schedule in `envelope.rs`: the combiner, domain separation, key commitment, and the streaming counter and final-chunk state machine.
3. Pointer validation and aliasing rules in `lib.rs` under a hostile native caller, including the larger key slots added for Suites 3 and 4.
4. `frodokem1344.rs` against the ISO text, beyond agreement with the reference vectors: sampler, encoding, and the implicit-rejection comparison.
5. Extending the proofs by extracting Rust into a proof assistant to establish functional equivalence for the transforms and the KEMs.
