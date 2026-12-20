# Changelog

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
