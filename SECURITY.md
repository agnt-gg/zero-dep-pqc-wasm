# Security Policy — `pqc_core` v1.0.0

## Supported Profiles & Assurance Boundaries

`pqc_core` ships two deployment profiles built from the same zero-dependency `#![no_std]` Rust codebase:

| Profile | Target | Recommended Scope | Hardware Side-Channel / Memory Locking |
|---|---|---|---|
| **Native SDK** (`pqc_core` crate / `libpqc_core.a` + `include/pqc_core.h`) | `x86_64`, `aarch64` | Server, desktop, CLI, embedded, high-throughput bulk encryption (AES-NI + PCLMULQDQ + AVX2) | Caller may lock key pages (`mlock` / `VirtualLock`); verified with Valgrind `ctgrind`, Miri, Kani CBMC, and hardware `rdtscp` `dudect`. |
| **Freestanding WASM** (`dist/pqc_core.wasm` & `dist/pqc_core_simd128.wasm`) | Browsers, Edge, WASI | Zero-trust client-side cryptography, portable hermetic execution (`0` host imports, opaque in-WASM key slots) | WebAssembly executes under a host JIT and cannot invoke `mlock` or defend against physical power/EM side channels. Use opaque key slots (`slotKeygenVault`, `slotKeygenMldsa87`) and `SecretBytes` (`Symbol.dispose`) to minimize JS heap exposure. |

## Verification Status

`pqc_core` v1.0.0 includes:
- 45 kernel-checked Lean 4.36.0 theorems (`0` `sorry`, `0` `native_decide`, `0` custom axioms)
- 11 Kani 0.68.0 (CBMC 6.11.0) symbolic bit-vector proofs directly on `src/*.rs`
- Miri undefined-behavior and pointer-aliasing verification
- Valgrind 3.22.0 `ctgrind` taint tracking and 50,000-trial hardware `rdtscp` `dudect`
- 286/286 official NIST ACVP & C2SP Wycheproof KATs
- 66,003-case differential fuzzing against OpenSSL 3.0.13 and SIMD-vs-scalar cross-checks

**External Audit Status:** Independent third-party cryptographic audit is scheduled prior to FIPS/regulated production certification. See `docs/AUDIT-READINESS.md` for the complete audit scope and verification manifest.

## Reporting a Vulnerability

Please report suspected cryptographic or memory-safety vulnerabilities privately to **security@agnt.gg** (do not open public issues for unpatched findings). Include a minimal reproducer, target profile (`native` or `wasm32`), and toolchain version. We acknowledge reports within 48 hours and coordinate disclosure after a verified fix is published.
