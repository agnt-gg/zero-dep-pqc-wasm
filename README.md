# Zero-Dependency, Machine-Verified Post-Quantum Cryptography (`pqc_core` v1.0.0)

A **100% from-scratch, zero-dependency `#![no_std]` Rust** post-quantum cryptographic core (`0` external crates, `0` WASM host imports) shipping as:

- **Freestanding WebAssembly (`@agnt-gg/pqc-wasm`):** `195.8 KB` portable `dist/pqc_core.wasm` (`0` host imports, `48` C-ABI exports, `0` float opcodes, `0` reachable div/rem opcodes) + `232.3 KB` `dist/pqc_core_simd128.wasm`, with TypeScript types, `SecretBytes` (`Symbol.dispose`), 8 opaque in-WASM key slots, and `APQS` v1 chunked STREAM AEAD.
- **Native Rust Crate & C99 SDK (`include/pqc_core.h`):** Pure safe Rust API (`--no-default-features`) or runtime-CPUID hardware-accelerated `x86_64` (**1.39–1.50 GB/s** AES-NI + PCLMULQDQ AES-256-GCM, **0.049 ms** ML-KEM-1024 KeyGen, **0.273 ms** uniform constant-time ML-DSA-87 Sign, **0.059 ms** X25519) with thread-safe caller-owned DRBG contexts.

- **Technical Report (HTML + PDF + Artifacts):** https://agnt.gg/whitepapers/zero-dependency-verified-pqc-wasm
- **Interactive Zero-Network Browser WASM Demo:** https://agnt.gg/creation?id=IPfK1pfe
- **`dist/pqc_core.wasm` SHA-256:** `e0c7a3ce75d0194457387b877e627514d6a282186f00054dfc9dd99d32f766bb`
- **`dist/pqc_core_simd128.wasm` SHA-256:** `a56eb1d79a2fb0e92d3469eda20b82c0e3317f7321f25d57c475f998e7b64c32`

## Cryptographic Primitives (`0` Third-Party Crates)

| Module | Standard | Construction | Verification |
|---|---|---|---|
| `src/keccak.rs` | FIPS 202 / SP 800-185 | 64-bit `Keccak-f[1600]` → SHA3-256/512, SHAKE128/256, cSHAKE256, KMAC256, Sponge DRBG ($2^{20}$ reseed ceiling) | 53/53 NIST KATs · 20,000 OpenSSL fuzz |
| `src/aes_gcm.rs` + `simd.rs` | NIST SP 800-38D | Zero-table Boyar–Peralta bitsliced AES-256-GCM + AES-NI/PCLMULQDQ (1.50 GB/s) | 66/66 Wycheproof · 20,000 OpenSSL fuzz |
| `src/x25519.rs` | IETF RFC 7748 | 5-limb radix-$2^{51}$ Curve25519 ($A=486662$, $4p$ bias, zero-branch ladder, volatile `Drop`) | 60/60 Wycheproof · 10,000 OpenSSL fuzz |
| `src/mlkem1024.rs` | NIST FIPS 203 | Module-LWE KEM ($q=3329, k=4$), division-free Barrett/Montgomery, canonical `validate_ek/dk` | 40/40 NIST ACVP · 5,000 SIMD/scalar fuzz |
| `src/mldsa87.rs` | NIST FIPS 204 | Module-LWE Signature ($q=8380417$), branchless norm/centering, uniform full-stage rejection + fault check | 47/47 NIST ACVP · 1,000 SIMD/scalar fuzz |
| `src/slhdsa256s.rs` | NIST FIPS 205 | Stateless Hash-Based Signature (SLH-DSA-SHAKE-256s — zero polynomials, zero elliptic curves) | 20/20 NIST ACVP |
| `src/envelope.rs` | `APQW` / `APQS` v1 | Pure-PQ Suite 1 & Hybrid Suite 2, KMAC256 `MAL-BIND-K-CT/PK` + 256-bit key commitment + STREAM AEAD | 10,000 adversarial vault fuzz |
| `src/ct.rs` + `secret.rs` | Constant-Time / Hygiene | `SecretU8/U32/I32/U64` compile-time secret types, native `asm!` barriers, volatile zeroization | Valgrind `ctgrind` · 50k `rdtscp` `dudect` |

## Multi-Layer Formal & Empirical Verification

| Layer | Tool | Result |
|---|---|---|
| **Lean 4.36.0 Kernel Proofs** | `proofs/VerifyAll.lean` | **45 / 45 theorems** (0 `sorry`, 0 `native_decide`, 0 custom axioms) |
| **Symbolic Rust Proofs** | Kani 0.68.0 / CBMC 6.11.0 | **11 / 11 harnesses** directly on `src/*.rs` (0 panics, 0 overflows) |
| **Memory Model / UB** | Rust Nightly Miri | **8 / 8 tests** (0 UB, 0 pointer aliasing violations) |
| **Binary Taint Tracking** | Valgrind 3.22.0 `ctgrind` | **0 secret leaks** (SIMD & scalar Linux builds) |
| **Hardware Timing** | Native `x86_64` `rdtscp` `dudect` | 50,000 trials/primitive: ML-KEM `t=+2.73`, X25519 `t=-1.54`, AES-GCM `t=-2.80` |
| **Differential Fuzzing** | `verify/diff_fuzz.py` vs OpenSSL 3.0.13 | **66,003 / 66,003 cases** (0 discrepancies, 0 crashes) |
| **Official KATs** | NIST ACVP + C2SP Wycheproof | **286 / 286 pass** |

## Build & Verify

```bash
# 1. Pure safe Rust crate (zero FFI, pure scalar reference)
cargo test --release --lib --no-default-features

# 2. Native hardware-accelerated build (AES-NI + PCLMULQDQ + AVX2)
cargo test --release --lib

# 3. Freestanding WASM (portable + SIMD128) & 15-gate verification suite
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
node ratchet-checks.mjs

# 4. Re-verify all 45 Lean 4.36.0 theorems from scratch
cd proofs
lean -o PqcCore/Rigidity.olean PqcCore/Rigidity.lean
lean -o PqcCore/Arithmetic.olean PqcCore/Arithmetic.lean
lean -o PqcCore/Encryption.olean PqcCore/Encryption.lean
lean -o PqcCore/Hardening.olean PqcCore/Hardening.lean
LEAN_PATH=. lean VerifyAll.lean

# 5. Re-verify all 11 Kani CBMC symbolic proofs directly on src/*.rs
cargo kani --output-format=terse

# 6. Deterministic reproducible container build
docker build -f Dockerfile.reproducible .
```

See [SECURITY.md](SECURITY.md) and [docs/AUDIT-READINESS.md](docs/AUDIT-READINESS.md) for deployment threat models and external audit scope.
