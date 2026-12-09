# External Cryptographic Audit Readiness Package — `pqc_core` v1.0.0

## 1. Scope & Trusted Computing Base (TCB)

- **Repository:** `https://github.com/agnt-gg/zero-dep-pqc-wasm`
- **External Dependencies:** `0` crates in `Cargo.toml`, `0` host imports in `pqc_core.wasm` / `pqc_core_simd128.wasm`, `0` npm dependencies in `@agnt-gg/pqc-wasm`.
- **Source Footprint:** 11 `#![no_std]` Rust modules under `src/`:
  - `src/keccak.rs` — FIPS 202 (SHA3-256/512, SHAKE128/256), SP 800-185 (cSHAKE256, KMAC256), backtracking-resistant `SpongeDrbg` with mandatory reseed ceiling (\(2^{20}\) requests)
  - `src/ct.rs` & `src/secret.rs` — Constant-time primitives, `SecretU8`/`SecretU32`/`SecretI32`/`SecretU64` compile-time secret types, volatile zeroization, native `x86_64`/`aarch64` inline-asm optimizer barriers
  - `src/aes_gcm.rs` — SP 800-38D Boyar–Peralta 115-gate bitsliced AES-256-GCM + branchless \(\mathrm{GF}(2^{128})\) GHASH
  - `src/x25519.rs` — RFC 7748 5-limb radix-\(2^{51}\) Curve25519 (\(A=486662\)) with volatile `Drop` on field elements
  - `src/mlkem1024.rs` — FIPS 203 ML-KEM-1024 with division-free Barrett/Montgomery arithmetic, exact `compress_d`, and canonical `validate_ek` / `validate_dk`
  - `src/mldsa87.rs` — FIPS 204 ML-DSA-87 with branchless `center_q`, branchless `check_norm_ct`, uniform full-stage rejection evaluation, and verify-after-sign fault check
  - `src/slhdsa256s.rs` — FIPS 205 SLH-DSA-SHAKE-256s pure hash-tree signatures (zero polynomials, zero elliptic curves)
  - `src/envelope.rs` — `APQW` v1 single-shot key-committing vault (Suite 1 Pure-PQ, Suite 2 Hybrid X25519+ML-KEM-1024, `MAL-BIND-K-CT/PK` KMAC256 combiner, opaque auth error code) and `APQS` v1 chunked STREAM AEAD
  - `src/simd.rs` — Optional `#![no_std]` runtime-CPUID-cached `x86_64` AES-NI + PCLMULQDQ AES-256-GCM, AVX2 ML-KEM/ML-DSA NTT & pointwise kernels, and `wasm32` SIMD128 kernels
  - `src/rigidity.rs` — Live 6-pillar runtime parameter-rigidity verifier (`0x3f`)
  - `src/lib.rs` — Optional C-ABI / WASM FFI layer (`feature = "ffi"`) with centralized null/overflow/disjointness/arena checks, 8-slot opaque in-WASM key vault, and thread-safe caller-owned `pqc_drbg_*_ctx` API

## 2. Formal & Empirical Verification Evidence

| Verification Layer | Tool & Scope | Measured Result |
|---|---|---|
| **Lean 4 Formal Proofs** | Lean 4.36.0 (`proofs/VerifyAll.lean`) | **45 / 45** kernel-checked theorems (`0` `sorry`, `0` `native_decide`, `0` custom axioms) |
| **Symbolic Rust Proofs** | Kani 0.68.0 / CBMC 6.11.0 (`cargo kani`) | **11 / 11** harnesses verified directly on `src/*.rs` (`0` panics, `0` overflows) |
| **UB & Aliasing Check** | Rust Nightly Miri (`cargo +nightly miri test`) | **8 / 8** core + FFI tests passed (`0` UB, `0` aliasing violations) |
| **Binary Taint Analysis** | Valgrind 3.22.0 `ctgrind` (SIMD + Scalar Linux) | **0** secret-dependent leaks across X25519, AES-256-GCM, ML-KEM-1024 decaps, and KMAC256 |
| **Hardware Timing Test** | Native `x86_64` `rdtscp` `dudect` (50,000 trials/primitive) | ML-KEM `t = +2.73`, X25519 `t = -1.54`, AES-256-GCM `t = -2.80` (all `|t| < 4.5`) |
| **Official KATs** | NIST ACVP (FIPS 202/203/204/205) + C2SP Wycheproof | **286 / 286** bit-exact pass |
| **Differential Fuzzing** | OpenSSL 3.0.13 + SIMD-vs-Scalar + Adversarial FFI | **66,003 / 66,003** cases (`0` discrepancies, `0` crashes) |
| **WASM Bytecode & Hygiene** | Static call-graph audit + 1,344 KB linear-memory scan | `0` host imports, `0` float ops, `0` reachable div/rem ops, `0` surviving secret bytes |

## 3. Recommended Focus Areas for External Auditors

1. Constant-time codegen preservation under LLVM across `x86_64`, `aarch64`, and `wasm32` (especially `mldsa87::sign_from_mu` and `simd::x86`).
2. `APQW` v1 and `APQS` v1 domain separation, key-commitment composition, and streaming counter/finality state machine.
3. FFI pointer validation and aliasing invariants in `src/lib.rs` under hostile native C/C++ callers.
4. Extending formal proofs via mechanical Rust-to-Lean extraction (`hax`/`Aeneas`) to cover full multi-layer NTT and FIPS 203/204/205 functional equivalence.
