# Changelog

## 1.4.0

Constant-time SIMD expansion, post-operation stack scrubbing, mechanized protocol verification, and adversarial hardening release. Fully backward-compatible with v1.0--v1.3.0.

### Added & Accelerated

- **WASM SIMD128 (`i8x16_swizzle`) & AArch64 NEON (`vqtbl1q_u8`) nibble-split carryless multiplication for HQC-5** in `src/simd.rs` + `src/hqc256.rs` (plus AArch64 NEON `mlkem_poly_reduce_neon`): eliminates the 3x gap on HQC-5 in WebAssembly SIMD128 (`5.47 ms` KeyGen / `10.83 ms` Encaps / `21.83 ms` Decaps — **3.1x faster** than portable WASM; Suite 5 Quad-Hybrid `APQW` v2 Seal `22.10 ms` / Open `32.78 ms`, **2.2--2.4x faster**), using branch-free register-LUT nibble splits with zero secret-dependent memory lookups.
- **4 KB post-operation caller stack-frame scrubbing (`ct_stack_burn`)** in `src/ct.rs` wired across secret-bearing FFI entry points (`wasm_mlkem1024_decaps`, `wasm_hqc256_decaps`, `wasm_vault_open`, `wasm_vault_open_v2`, `wasm_slot_vault_open`, `wasm_slot_vault_open_v2`) to overwrite spilled LLVM stack slots before returning to host callers.
- **12 new Lean 4.36.0 kernel-checked theorems (`75/75` total)** in `proofs/PqcCore/Fortress.lean`: nibble-split `clmul4`/`clmul8` exactness over all 8-bit operands and all 15 output bits, HQC `LAST_WORD_MASK` partition & concatenated code bounds, Quad-Hybrid KMAC256 single-block proof, `APQW` v2 CMT-4 non-equivocation, hybrid signature PK/context binding and dual-component requirement, `APQS` STREAM nonce injectivity, X25519 clamped high-byte MSB, and `ct_stack_burn` frame size (`0 sorryAx`, `0 ofReduceBool`, standard axioms only).
- **ProVerif 2.05 mechanized symbolic protocol proofs (`10/10` queries TRUE)** in `proofs/protocol/` (`apqs_v1_stream.pv`, `apqw_v2_quad_hybrid.pv`, `hybrid_sig_v1.pv`, `run_proverif.sh`): proves Dolev-Yao secrecy of Suite 5 Quad-Hybrid when any 3 of 4 hard-problem families are broken, CMT-4 non-equivocation, honest-envelope non-malleability, `APQS` stream secrecy/ordering/finality, and composite hybrid signature unforgeability when either component is compromised.
- **5 new Kani 0.68.0 CBMC symbolic proofs (`30/30` total)** in `src/kani_proofs.rs`: `kani_hqc256_last_word_mask_padding_bits`, `kani_nibble_split_clmul8_exact`, `kani_x25519_clamp_invariants`, `kani_apqw_v2_cross_suite_rejects_and_wipes`, and `kani_ct_stack_burn_safe`.
- **10 historical cryptographic exploit PoC regression tests (`39/39` Rust tests)** in `src/redteam_pocs.rs`: KyberSlash non-canonical modulus encoding, HQC-5 unused padding-bit FO rejection, malicious-sender GHASH equivocation defeated by `APQW` v2 CMT-4, all 30 cross-suite/cross-version downgrades, composite signature stripping/PK substitution, RFC 7748 all small-subgroup X25519 points, `APQS` stream truncation/reorder/final-bit forgery, FrodoKEM-1344 exact FO implicit-rejection key verification, ML-DSA-87 fault/tamper rejection, and hostile FFI caller pointer/overlap torture (also executed under Miri).
- **Post-LLVM binary constant-time disassembly audit (`verify/binary_ct_audit.py`)**: disassembles compiled Linux `libpqc_core.a` archives and fails on any hardware division or floating-point opcode in secret-handling functions (`210` funcs / `59,276` insns SIMD, `198` funcs / `60,956` insns scalar; `divOps=0, fpOps=0`).
- **10-guard cryptographic security mutation auditor (`verify/mutation_audit.py`)**: mutates 10 critical cryptographic checks one at a time in an isolated copy and verifies a `10/10` (`100.0%`) mutant kill rate (caught and closed an assertion gap in `redteam_08` FrodoKEM FO testing).

## 1.3.0

Four-family post-quantum diversification release adding NIST Round 4 **HQC-5 (v5.1.0)** code-based KEM, **Suite 5 Quad-Hybrid**, **Suite 6 Pure HQC-5**, hardware `PCLMULQDQ` acceleration, 100 official HQC-5 reference KATs, 8 new Lean 4.36.0 theorems, and 4 new Kani CBMC proofs.

### Added

- **NIST Round 4 HQC-5 (v5.1.0, Category 5 Code-Based KEM)** in `src/hqc256.rs` (1,481 lines, `#![no_std]`, zero `unsafe`, zero heap allocation, zero floats, zero reachable `div`/`rem`): Quasi-Cyclic Syndrome Decoding (`n = 57,637`, RS `[90, 32, 59]` + 5x duplicated RM(1,7), PK `7,237 B`, SK `32 B`, CT `14,421 B`, SS `32 B`). Compile-time derived `GF(2^8)` and Reed-Solomon tables, division-free Barrett reduction, space-efficient Karatsuba `GF(2)[X]` multiplication, 6-stage constant-shift barrel shifter (`ct_bit_u64`), constant-time Berlekamp-Massey / Chien / Forney decoding, and FO implicit rejection checking unused padding bits (`u[7204]`).
- **x86_64 `PCLMULQDQ` carryless multiplication for HQC-5** in `src/simd.rs` (`hqc_schoolbook_mul_if_supported`, dispatched via runtime CPUID while keeping `src/hqc256.rs` 100% `unsafe`-free): 0.40 ms KeyGen / 0.75 ms Encaps / 1.48 ms Decaps on Intel Core i9-10850K (~46x faster than portable WASM), bit-exact vs scalar.
- **Suite 5 (Four-Family Quad-Hybrid: `X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5`) & Suite 6 (Pure Code-Based HQC-5)** across `APQW` v1, `APQW` v2 CMT-4, `APQS` v1 streaming, opaque key slots, C ABI (`include/pqc_core.h`, 69 exports), JS/TS wrapper (`dist/pqc-wasm.mjs`, `dist/pqc-wasm.d.ts`), and offline `demo.html`. Even Suite 5's 128-byte concatenated KEM secret fits inside a single 136-byte KMAC256 SHAKE256 rate block (`133 <= 136` B).
- **8th Parameter Rigidity Pillar (`0xff`)**: `src/rigidity.rs` verifies HQC-5 `GF(2^8)` primitivity/inverses, compile-time derived RS generator polynomial, RM(1,7) distance, and Barrett reduction. *(Note: `verifyParameterRigidity()` now expects `0xff` and reports `hqc256CodeBased`.)*
- **Verification expansion**:
  - **100/100 official NIST HQC-5 v5.1.0 KATs** + 40 implicit-rejection checks (`kats/nist-hqc5-kats.json`, `verify/gen_hqc_kats.mjs`) — **486/486** total KATs across 17 Ratchet Gates on both portable (`283.9 KB`) and SIMD128 (`323.0 KB`) `.wasm` builds.
  - **8 new Lean 4.36.0 theorems (`63/63` total)** in `proofs/PqcCore/Hqc.lean`: parameter/Suite 5–6 sizes, unbiased rejection threshold, exact Barrett reduction `∀ x < 2^24`, `alpha = 0x03` order 255 in `GF(2^8)`, exhaustive Fermat inversion across all 256 field elements, exhaustive RM(1,7) `[128, 8, 64]` weight spectrum, and pairwise distinctness of all 27 domain labels.
  - **4 new Kani CBMC proofs (`25/25` total)** in `src/kani_proofs.rs`: HQC-5 `barrett_reduce`, `gf_mul`/`gf_inverse`, `rm_encode_byte` weight spectrum, and 6-stage `ct_bit_u64` barrel shifter.
  - **Live Valgrind 3.22.0 `ctgrind`**, **native RDTSCP & WASM `dudect`**, **WASM linear-memory zeroization canary**, **Miri Suite 5/6 FFI slot coverage (`19` tests)**, **73,003-case differential/adversarial fuzzer** (HQC-5 `PCLMULQDQ` vs scalar + Suite 5/6 APQW v1/v2), and **WASM + native benchmarks** all extended to cover HQC-5 and Suites 5–6.

### Hardened

- **Constant-time compiler-barrier hardening (`ct_nz_u32`, `ct_eq_u32`, `ct_ult_u32`)**: added intermediate/output `ct_barrier_u32` fences so LLVM cannot lower mask arithmetic into secret-dependent conditional moves (`cmov`).

## 1.2.1

Hardening, side-channel closure, Miri FFI coverage, and repository-hygiene release. Fully backward-compatible with v1.0–v1.2.0.

### Added & Hardened

- **Constant-time ML-DSA-87 `sample_in_ball_ct` + Valgrind `ctgrind` coverage on ML-DSA-87 signing**: replaced secret-indexed table swaps (`out[idx] = out[j]`) and data-dependent rejection loops on rejected signing iterations with a branchless 256-slot linear scan (`sample_in_ball_ct_byte`) and constant-time mask-selected sign shifts (`src/mldsa87.rs`), zeroized remaining ephemeral signing buffers (`c_tilde`, `w1_packed`, `c_poly`, `h`, `hint_buf`), and enabled Valgrind taint tracking on `K`, `s1 || s2 || t0`, and `rnd` in `verify/ctgrind_bench.c`.
- **21st Kani CBMC proof (`kani_mldsa_sample_in_ball_ct_byte_exact`)**: symbolically proves every read/write/shift/index invariant of `sample_in_ball_ct_byte` across all `b: u8`, `idx in 196..=256`, and `signs: u64`.
- **100% Miri coverage over the 46 KB / 43 KB Suite 3 & 4 `unsafe` FFI slot surface**: added `test_ffi_slots_suite_3_and_4_miri_fast` (runs in CI Miri in ~15 s) and optimized `KeySlot::wipe()` to volatile-zeroize active key lengths (`&mut self.data[0..self.len]`).
- **Modularized `src/lib.rs` (2,790 lines → 52 lines)**: extracted `src/ffi.rs`, `src/tests.rs` (serialized slot tests via `SLOT_TEST_LOCK`), and `src/kani_proofs.rs`.
- **Lean 4 proof hygiene (60 → 55 theorems)**: pruned 5 trivial 1-line `by simp` / constructor-injectivity model tautologies (`hybrid_sig_requires_both_components`, `stream_nonce_injective`, `stream_chunk_roundtrip`, `stream_rejects_truncation`, `stream_rejects_reorder`) so every remaining Lean theorem is non-trivial.
- **Repository hygiene**: added `.gitattributes` (`linguist-generated`/`linguist-vendored` for `demo.html`, `dist/*`, `paper/*.pdf`, `verify/vectors/*`) and bumped `Dockerfile.reproducible` to `v1.2.1`.

## 1.2.0

Additive security-hardening release. All v1.0/v1.1 `APQW` v1 and `APQS` v1 envelopes and exports remain backward-compatible.

### Added

- **`APQW` v2 full CMT-4 envelope (`vault_seal_v2`, `vault_open_v2`, `wasm_slot_vault_open_v2`)**: identical wire overhead to v1, upgrading key commitment from CMT-1 to full CMT-4 over `header || kem_ct || len(aad) || aad || len(aead_ct) || aead_ct || gcm_tag`. Closes malicious-sender GHASH linear equivocation, upgrades payload integrity from 128-bit GHASH to 256-bit post-quantum KMAC256, eliminates the failure-stage timing split on ciphertext tampering, and enforces strict version pinning (no v1/v2 downgrade).
- **Composite hybrid signatures (`src/hybrid_sig.rs`, `wasm_hybrid_sig_*`)**: stripping-resistant combiner for `ML-DSA-87 + SLH-DSA-SHAKE-256s` binding both public keys into a 64-byte composite digest with disjoint FIPS 204/205 contexts and verify-after-sign fault detection on ML-DSA-87.
- **Caller-owned thread-safe streaming C ABI (`pqc_stream_*_ctx`)**: lets multi-threaded native C callers run `APQS` v1 streams without touching `static mut STREAM_STATE`.
- **`verify/bench_wasm.mjs`**: reproducible Node.js benchmark harness measuring portable and SIMD128 WebAssembly latency/throughput across every primitive.
- **4 new Lean 4.36.0 theorems (60 total)** covering `APQW` v2 CMT-4 binding, composite signature AND-verification, SP 800-38D AES-GCM counter non-wrap, and 21 pairwise-distinct domain labels + hybrid signature sizes.
- **6 new Kani 0.68.0 CBMC proofs (20 total)** covering `ct_barrier_u16`/`SecretU16`, SP 800-38D GCM length limits, `SpongeDrbg::reseed` minimum entropy enforcement, ML-KEM `validate_ek` 12-bit coefficient checks, ML-DSA `use_hint(make_hint(z, r), r) == HighBits(r + z)`, and `APQW` v2 version pinning.
- 2,000 new `APQW` v2 differential + tamper fuzz cases in `verify/diff_fuzz.py` (**70,503 total**) and `APQW` v2 Valgrind taint coverage in `verify/ctgrind_bench.c`.

### Fixed & Hardened

- **Fixed dead-store-eliminated wipe in `Ghash::drop` (`src/aes_gcm.rs`)**: `Ghash` now stores `[h_hi, h_lo, y_hi, y_lo]` in a contiguous `[u64; 4]` array and volatile-zeroizes `self.state` directly on drop.
- **Enforced NIST SP 800-38D AES-256-GCM length limits (`2^36 - 32` B plaintext, `2^61 - 1` B AAD)** in both scalar and AES-NI paths, preventing 32-bit GCTR counter wrap onto `J0` on 64-bit native builds.
- **Guarded `usize as i32` return length casts** in `src/envelope.rs` against negative truncation on 64-bit targets.
- **Enforced minimum 32-byte entropy in `SpongeDrbg::reseed`** (rejecting shorter inputs without marking the DRBG seeded).
- **Integrated `src/secret.rs` wrappers (`SecretBuf`, `SecretU16/U32/U64`, `SecretI32`, `Choice`) and `ct_barrier_*` fences** into `aes_gcm.rs`, `frodokem1344.rs`, `mlkem1024.rs`, `mldsa87.rs`, `x25519.rs`, and `envelope.rs`.
- **Halved `frodokem1344::decapsulate` peak stack footprint** (~135 KB → ~65 KB) via scoped `s_t` and reused scratch matrix allocation.
- **Separated `expand_seal_rand` domain strings** across `APQW` v1, `APQS` v1, and `APQW` v2.

## 1.1.1

- The Curve25519 audit pillar compares its result with `ct::ct_eq`. With rustc 1.97.1 (LLVM 22.1.6) and `+simd128`, the hand-written comparison loop used in 1.1.0 was compiled incorrectly, so `verifyParameterRigidity()` returned `0x7b` in the SIMD128 build. X25519 itself and every other operation were correct in both builds; the portable build was unaffected.
- The 16 gates now also run against the SIMD128 build (`PQC_WASM_SIMD128=1 node ratchet-checks.mjs`), locally and in CI, and the bytecode audit decodes SIMD instructions.
- The native timing test fails only when three consecutive attempts exceed the threshold, matching the WebAssembly timing gate.

## 1.1.0

Additive release. Suites 1 and 2, every v1.0 envelope and every v1.0 export are unchanged.

### Added

- **FrodoKEM-1344-SHAKE** (`src/frodokem1344.rs`): plain-LWE key encapsulation with no ring or module structure, specified in ISO/IEC 18033-2:2006/Amd 2:2026. Verified against all 100 vectors of the reference response file.
- **Suite 3**, a triple hybrid of X25519, ML-KEM-1024 and FrodoKEM-1344, and **Suite 4**, FrodoKEM-1344 alone, in both the `APQW` single-shot and `APQS` streaming formats.
- Opaque key slots for Suites 3 and 4 (`wasm_slot_keygen_vault_v2`).
- A seventh pillar in the parameter audit; the full mask is now `0x7f`.
- 11 Lean theorems (56 in total) and 3 Kani harnesses (14 in total) covering the FrodoKEM sampler, codec, sizes and key-derivation domain separation.
- `ctgrind` build feature and `ct::declassify_u8`, so that taint tracking runs with a failing exit code and every declassified verdict is explicit.
- `docs/OBJECTIONS.md`, and `verify/gen_frodo_kats.mjs` to regenerate the FrodoKEM vectors from the reference file.

### Changed

- The Curve25519 audit pillar now reproduces the RFC 7748 test vector inside the module.
- `vault_open` and `StreamCipher::open_chunk` wipe the caller's entire output buffer on any failure.
- The I/O arena is 384 KiB (was 256 KiB) and each key slot holds up to 46,320 bytes.
- Documentation now separates what is proven, what is tested and what is neither, and no longer describes the library as a whole as formally verified.
- CI: Valgrind runs with `--error-exitcode=1`, the Lean step asserts the theorem count, and `ratchet-checks.mjs` exits non-zero when any gate fails.

### JavaScript API

- New: `keygen(suite)`, `tripleKeygen`, `frodokem1344Keygen`, `frodokem1344Encaps`, `frodokem1344Decaps`, `suiteParams`.
- `vaultSeal`, `vaultOpen`, `slotKeygenVault`, `slotVaultOpen`, `streamSealInit` and `streamOpenInit` accept suites 3 and 4.
- `verifyParameterRigidity()` reports `frodokem1344UnstructuredLwe` and expects `0x7f`.

## 1.0.0

Initial release: ML-KEM-1024, ML-DSA-87, SLH-DSA-SHAKE-256s, X25519, AES-256-GCM, SHA-3 and KMAC256, Suites 1 and 2, `APQW` and `APQS` envelopes.
