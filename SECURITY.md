# Security Policy: `pqc_core` v1.4.0

## Audit status

`pqc_core` has **not** been independently audited. The verification described below is reproducible self-verification. It reduces the space in which errors can hide; it does not replace review by people who did not write the code.

## What each suite depends on

| Suite | Key establishment | Confidentiality fails only if |
|---|---|---|
| 1 | ML-KEM-1024 | ML-KEM-1024 is broken |
| 2 | X25519 + ML-KEM-1024 | both are broken |
| 3 | X25519 + ML-KEM-1024 + FrodoKEM-1344 | all three are broken |
| 4 | FrodoKEM-1344 | FrodoKEM-1344 is broken |
| 5 | X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5 | all four families (EC, structured lattice, plain LWE, code-based QCSD) are broken |
| 6 | HQC-5 (NIST Round 4 v5.1.0) | code-based QCSD is broken |

All suites additionally depend on Keccak (SHAKE, KMAC256) and AES-256-GCM, on the quality of the sender's randomness for that envelope, and on the secrecy of the recipient's key. `APQW` v1 provides confidentiality, 128-bit GHASH integrity, CMT-1 key commitment and suite binding; `APQW` v2 upgrades commitment to full **CMT-4** and payload integrity to 256-bit post-quantum KMAC256 with identical wire overhead and strict version pinning. Neither provides forward secrecy or sender authentication; use the stripping-resistant composite hybrid signature API (`ML-DSA-87 + SLH-DSA-SHAKE-256s`) when you need sender authentication across two independent assumption families.

Suites 5 and 6 add code-based post-quantum key establishment (**NIST Round 4 HQC-5 v5.1.0**), independent of both lattices and elliptic curves. Note that HQC-5 is pending final NIST FIPS publication and its wire format may evolve when NIST finalizes the standard.

## Deployment profiles

| Profile | Target | What the platform adds or removes |
|---|---|---|
| **Native** (`pqc_core` crate, `libpqc_core.a` with `include/pqc_core.h`) | `x86_64`, `aarch64` | The caller may lock key pages (`mlock`, `VirtualLock`). Covered by Valgrind taint tracking, Miri, Kani and hardware-counter timing tests. |
| **Freestanding WASM** (`dist/pqc_core.wasm`, `dist/pqc_core_simd128.wasm`) | Browsers, edge runtimes, WASI hosts | Runs under a host JIT compiler with no way to lock memory. Keep secret keys inside the module with the opaque key slots (`slotKeygenVault`, `slotKeygenMldsa87`) and wrap any that must cross into JavaScript in `SecretBytes`. |

## In scope

- Incorrect output for any supported algorithm, or any divergence from the official test vectors.
- Acceptance of a modified, truncated, reordered or relabelled envelope.
- Secret-dependent branches or memory indices outside the ten documented declassification points (`grep -rn declassify_u8 src/`).
- Secret material remaining in memory after an operation returns.
- Memory-safety faults reachable through the C ABI with any combination of pointers and lengths.
- Any constant that the parameter audit accepts but that differs from its specification.

## Out of scope

- Power analysis, electromagnetic emanation, fault injection and speculative-execution attacks.
- Timing behaviour introduced by a WebAssembly JIT compiler.
- Compromise of the host's entropy source.
- Loss or theft of a recipient's secret key, and the absence of forward secrecy that follows from the design.

## Verification summary (v1.4.0)

- 75 kernel-checked Lean 4.36.0 theorems across 7 modules (0 `sorry`, 0 `native_decide`, standard axioms only)
- 10 mechanized ProVerif 2.05 symbolic protocol queries (`10/10` TRUE across `APQW` v2 Quad-Hybrid 3-of-4 compromise + CMT-4, `APQS` v1 streaming, and composite hybrid signatures)
- 30 Kani 0.68.0 (CBMC 6.11.0) symbolic proofs on the Rust source (incl. `sample_in_ball_ct_byte`, nibble-split `clmul8`, HQC-5 `LAST_WORD_MASK`, `APQW` v2 cross-suite rejection/wipe, and `ct_stack_burn`)
- Miri on 20 unit & red-team tests, including `APQW` v2, `sample_in_ball_ct`, `pqc_stream_*_ctx`, HQC-5 codecs/arithmetic, 46 KB Suite 3--6 FFI slots, and `redteam_10_hostile_ffi_caller_torture`
- Valgrind 3.22.0 taint tracking with a failing exit code, on SIMD (`PCLMULQDQ` + AES-NI + AVX2) and scalar builds (including ML-DSA-87 signing, HQC-5 KEM, and Suite 2/3/5 `APQW` v1 & v2 open)
- Post-LLVM binary constant-time disassembly audit (`verify/binary_ct_audit.py`: `0` division and `0` floating-point opcodes across `210` SIMD / `198` scalar secret-handling functions)
- 10-guard cryptographic security mutation audit (`verify/mutation_audit.py`: `10/10` = `100.0%` kill rate) plus 10 historical exploit PoC regression tests (`src/redteam_pocs.rs`, `39/39` Rust tests)
- Paired timing tests with hardware cycle counters and in WebAssembly (portable & SIMD128), including HQC-5 valid-vs-reject decapsulation
- 486 / 486 official test vectors (NIST ACVP, Wycheproof, all 100 FrodoKEM-1344 and all 100 NIST Round 4 HQC-5 v5.1.0 reference vectors)
- 73,003 differential and adversarial fuzz cases against OpenSSL and between SIMD/scalar build profiles across Suites 1--6

The README states what these do and do not establish. See also [docs/OBJECTIONS.md](docs/OBJECTIONS.md) and [docs/AUDIT-READINESS.md](docs/AUDIT-READINESS.md).

## Reporting a vulnerability

Report suspected cryptographic or memory-safety vulnerabilities privately to **security@agnt.gg**. Please do not open a public issue for an unpatched finding. Include a minimal reproducer, the profile (`native` or `wasm32`) and the toolchain version. We acknowledge reports within 48 hours and coordinate disclosure once a verified fix is published.
