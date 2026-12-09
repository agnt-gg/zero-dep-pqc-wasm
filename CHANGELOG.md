# Changelog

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
