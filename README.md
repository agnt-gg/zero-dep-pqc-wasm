# pqc_core: verify, don't trust

Post-quantum cryptography with no single point of trust. Not a standards body, not your operating system's crypto API, not a dependency tree, and not us.

`pqc_core` is a from-scratch `#![no_std]` Rust library with **zero external crates** that compiles to one hermetic WebAssembly module with **zero host imports**. It gives you key establishment, signatures and an authenticated envelope format, and it lets you choose which mathematical assumptions your data depends on. Every claim on this page is tied to a command you can run.

- Whitepaper: https://agnt.gg/whitepapers/zero-dependency-verified-pqc-wasm
- Live demo (runs offline, makes no network requests): https://agnt.gg/creation?id=IPfK1pfe
- Objections and answers: [docs/OBJECTIONS.md](docs/OBJECTIONS.md)

> **Status.** Version 1.4.0. This code has **not** been independently audited. Use it to learn, to experiment and to verify. Do not rely on it alone to protect anything whose loss you cannot accept until an external review exists. See [Known limits](#known-limits).

## The idea in three sentences

Standards are used here as **interoperability targets with public test vectors**, never as an argument from authority. The constants that could hide a trapdoor (round constants, the S-box, the NTT roots of unity) are rebuilt from their defining formulas when the module loads, and the remaining parameters are cross-checked against published reference results, so there is nowhere for an unexplained number to hide. And because no one can promise that a given hard problem stays hard, the envelope format lets you stack independent assumptions so that one break is not the end.

## Choose your assumptions

All six suites share one envelope architecture: `APQW` v1 (CMT-1, backward-compatible), **`APQW` v2** (full **CMT-4** + 256-bit post-quantum payload MAC with identical wire overhead, recommended for new deployments), and `APQS` v1 (chunked `STREAM` authenticated encryption). The version and suite identifiers are authenticated, and the receiver states which version and suite it expects, so an envelope cannot be reinterpreted or downgraded.

| Suite | Key establishment | Confidentiality fails only if | Public key | KEM ciphertext |
|---|---|---|---|---|
| 1 | ML-KEM-1024 | ML-KEM-1024 (structured lattice) is broken | 1,568 B | 1,568 B |
| 2 | X25519 + ML-KEM-1024 | X25519 **and** ML-KEM-1024 are both broken | 1,600 B | 1,600 B |
| 3 | X25519 + ML-KEM-1024 + FrodoKEM-1344 | X25519 **and** ML-KEM-1024 **and** FrodoKEM-1344 are all broken | 23,120 B | 23,296 B |
| 4 | FrodoKEM-1344 | FrodoKEM-1344 (plain LWE: no ring, no module structure) is broken | 21,520 B | 21,696 B |
| 5 | X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5 | Elliptic curves **and** structured lattices **and** plain LWE **and** code-based QCSD are **all** broken | 30,357 B | 37,717 B |
| 6 | HQC-5 (NIST Round 4 v5.1.0) | HQC-5 (code-based QCSD: zero lattices, zero elliptic curves) is broken | 7,237 B | 14,421 B |

Every suite also relies on Keccak (SHAKE, KMAC256) and AES-256-GCM.

**Which one?** Suite 2 is the compact default. Suite 3 hedges against structured-lattice cryptanalysis. **Suite 5 (Quad-Hybrid)** spans **four independent hard-problem families** (elliptic curves, structured lattices, unstructured plain LWE, and code-based QCSD) for secrets that must survive decades (~37.7 KB overhead, ~10 ms natively with `PCLMULQDQ` / **22--33 ms** in WASM SIMD128, paid once per file in streaming mode). Suite 6 removes lattices and elliptic curves completely.

Signatures follow the same principle. **ML-DSA-87** is a lattice scheme. **SLH-DSA-SHAKE-256s** uses hash functions only (no lattices, no polynomials, no curves) and is independent of it. Version 1.2.0 ships a stripping-resistant **composite hybrid signature combiner** (`hybridSigKeygen` / `hybridSigSign` / `hybridSigVerify`) that binds both public keys into a domain-separated digest so forgery requires breaking both.

### Why FrodoKEM is here

ML-KEM gets its speed from algebraic structure: polynomials of degree 256 arranged in a module. In November 2026 a new quantum algorithm was published whose cost grows more slowly in that ring degree than earlier attacks did. The public assessments agree that it is nowhere near threatening the standardized parameters (it would need far more than 2^1000 quantum operations against even the lowest level), that it does not improve classical attacks, and that it does not apply to unstructured lattices, which have ring degree 1. They also agree on the advice: use the highest security level, use hybrids, and keep the ability to swap algorithms.

This library already shipped only the highest ML-KEM and ML-DSA levels. Version 1.1 adds the rest of that advice. FrodoKEM-1344 is plain LWE over a generic 1344 x 1344 matrix: ring degree 1, no NTT, nothing for ring-specific cryptanalysis to grip. It is specified in ISO/IEC 18033-2:2006/Amd 2:2026 and recommended by BSI TR-02102-1. It is also about 150 times slower than ML-KEM and 14 times larger, which is exactly the price of having no structure.

## Check it yourself

You need Rust (with the `wasm32-unknown-unknown` target) and Node 18 or later. Lean 4.36.0 and Kani are needed only for the proof steps.

```bash
# 1. Unit tests: pure safe scalar build, then the default build (SIMD + C ABI)
cargo test --release --lib --no-default-features
cargo test --release --lib

# 2. Build the freestanding WASM and run all 17 gates
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
node ratchet-checks.mjs
PQC_WASM_SIMD128=1 node ratchet-checks.mjs   # the same 17 gates against the SIMD128 build

# 3. Kernel-check all 75 Lean theorems and print the axioms each one uses
cd proofs
for m in Rigidity Arithmetic Encryption Hardening Frodo Hqc Fortress; do lean -o PqcCore/$m.olean PqcCore/$m.lean; done
LEAN_PATH=. lean VerifyAll.lean
cd ..

# 4. Mechanized symbolic protocol proofs (ProVerif 2.05, 10 queries)
bash proofs/protocol/run_proverif.sh

# 5. Symbolic proofs on the Rust source itself (30 harnesses)
cargo kani --output-format=terse

# 6. Post-LLVM binary CT disassembly audit & 10-guard mutation audit
python3 verify/binary_ct_audit.py target/release/libpqc_core.a
python3 verify/mutation_audit.py

# 7. Reproducible WebAssembly benchmarks (portable + SIMD128)
node verify/bench_wasm.mjs

# 8. Regenerate the FrodoKEM & HQC-5 vectors from the reference response files
node verify/gen_frodo_kats.mjs
node verify/gen_hqc_kats.mjs

# 9. Reproducible container build with artifact hashes
docker build -f Dockerfile.reproducible .
```

What the 17 gates check, in order: no third-party crates; a WASM build with 0 imports; a bytecode audit (0 floating-point opcodes, 0 reachable division or remainder opcodes); the 8-pillar parameter audit (`0xff`); Keccak, AES-GCM and X25519 vectors; ML-KEM-1024 vectors; **all 100 FrodoKEM-1344 reference vectors**; **all 100 NIST HQC-5 v5.1.0 reference vectors**; ML-DSA-87 and SLH-DSA vectors; seal, open and tamper rejection for all six suites; a scan of the whole linear memory for surviving secrets (ML-KEM, FrodoKEM and HQC-5); timing tests; the native test suite; and an end-to-end run through the public JS wrapper and the demo page.

Continuous integration runs the same steps against both the portable and the SIMD128 build, plus Miri, Valgrind taint tracking with a failing exit code, post-LLVM binary disassembly auditing, ProVerif 2.05 protocol proofs, the 10-guard security mutation audit, and the 73,003-case differential fuzzer. Current published artifacts:

- `dist/pqc_core.wasm` (284.0 KB) SHA-256 `9b4553d19c5883ac098018e1bd18f83f2fe003b7ef777976c9814bd1209e7790`
- `dist/pqc_core_simd128.wasm` (324.8 KB) SHA-256 `7b80728b5468cc2a00f841780dc351e44bc4ae3ad4f8a983cd829127c7cd8b18`

### The 8-pillar parameter audit

`verifyParameterRigidity()` runs inside the module and compares its results with the constants the code actually uses. All eight passing returns `0xff`. "Derived" means the table is rebuilt from its defining formula. "Checked" means the parameters are confirmed to be mutually consistent and the implementation reproduces a published reference result; the reasoning behind those choices is in the cited specification, and the full input ranges are covered by the Lean and Kani proofs.

| Bit | Kind | What it does |
|---|---|---|
| `0x01` | Derived | All 24 Keccak round constants from the degree-8 LFSR |
| `0x02` | Derived | The bitsliced AES S-box against field inversion plus the affine map, for all 256 inputs |
| `0x04` | Checked | Curve25519 A = 486662 and a24 = (A - 2) / 4, and the ladder reproduces the RFC 7748 test vector, which pins the prime, the coefficient and the clamping rule together |
| `0x08` | Derived | ML-KEM q = 3329 and all 128 NTT constants as powers of 17 |
| `0x10` | Derived | ML-DSA q = 8380417 and all 256 NTT constants as powers of 1753 |
| `0x20` | Checked | The SLH-DSA-SHAKE-256s parameter set and signature size |
| `0x40` | Checked | FrodoKEM-1344 sizes from (n, nbar, q, B), the error table's ordering and saturation, the sampler at its extreme inputs, and the decode margin at its boundaries |
| `0x80` | Derived | HQC-5 `GF(2^8)` (`0x11B`, primitive `alpha = 0x03`) inverses, compile-time Reed-Solomon generator polynomial `g(x)`, RM(1,7) distance 64, and division-free Barrett reduction |

## What is proven, what is tested, what is neither

Being precise here matters more than a long list.

| Method | Scope | Result |
|---|---|---|
| **Lean 4.36.0** kernel proofs | 46 algebraic/codec/protocol invariants + 29 parameter/size/domain checks across 7 modules (incl. `Fortress.lean`: nibble-split `clmul4`/`clmul8`, HQC mask/code bounds, Quad KMAC block, CMT-4, hybrid sig, STREAM, X25519 clamp, `ct_stack_burn`) | 75 / 75 theorems; 0 `sorry`, 0 `native_decide`, standard axioms only |
| **ProVerif 2.05** protocol proofs | Mechanized Dolev-Yao symbolic proofs over `APQW` v2 Quad-Hybrid (secrecy under any 3-of-4 family compromise, CMT-4 non-equivocation, honest-envelope non-malleability), `APQS` v1 streaming, and composite hybrid signatures | 10 / 10 queries TRUE |
| **Kani** (CBMC) symbolic proofs | Bit-precise properties of real Rust functions for every possible input (CT helpers, reductions, ML-DSA `make_hint`/`use_hint` & `sample_in_ball_ct_byte`, FrodoKEM sampler/codec, HQC-5 arithmetic & `LAST_WORD_MASK`, nibble-split `clmul8`, X25519 clamping, SP 800-38D GCM limits, DRBG entropy floor, `APQW` v2 version & cross-suite pinning, `ct_stack_burn`, FFI overlap) | 30 / 30 harnesses |
| **Miri** | Undefined behaviour and aliasing in the test suite, including `APQW` v2, `sample_in_ball_ct`, `pqc_stream_*_ctx`, HQC-5 codecs/arithmetic, 46 KB Suite 3--6 FFI slot paths, and `redteam_10_hostile_ffi_caller_torture` | 20 tests, 0 findings |
| **Valgrind** taint tracking | Secret-dependent branches and memory indices in X25519, AES-GCM, ML-KEM, ML-DSA-87 signing, FrodoKEM, **HQC-5 (keygen, encaps, both decaps paths)**, and `APQW` v1 & v2 hybrid/triple/quad opens | 0 findings in SIMD (`PCLMULQDQ` + AES-NI + AVX2) and scalar builds |
| **Post-LLVM binary CT audit** | Machine-code disassembly audit (`verify/binary_ct_audit.py`) across compiled Linux SIMD (`210` funcs / `59,276` insns) and scalar (`198` funcs / `60,956` insns) archives | `divOps=0`, `fpOps=0` in both builds |
| **Mutation & red-team PoCs** | 10-guard security mutation audit (`verify/mutation_audit.py`) + 10 historical exploit PoCs (`src/redteam_pocs.rs`; 39 Rust tests total) | 10 / 10 mutants killed (100.0%); 39 / 39 tests pass |
| **Timing** (`rdtscp`, paired t-test) | Valid versus rejected ciphertexts, extreme versus random keys, for ML-KEM, FrodoKEM, **HQC-5**, X25519 and AES-GCM | Secondary check (threshold 4.5 within 3 attempts). Development machine (v1.4.0): `+0.07`, `+0.50`, `+0.29`, `+1.62`, `-0.14` on attempt 1/3; WASM `\|t\| <= 1.47` (portable) and `<= 0.72` (SIMD128). Taint tracking is primary evidence. |
| **Official test vectors** | NIST ACVP, Wycheproof, FrodoKEM reference file, and **NIST Round 4 HQC-5 v5.1.0 reference file** | 486 / 486 |
| **Differential fuzzing** | Against OpenSSL 3.0.13, SIMD (`PCLMULQDQ` + AES-NI + AVX2) vs scalar, and adversarial `APQW` v1 & v2 mutation across Suites 1--6 | 73,003 / 73,003 cases |
| **Memory hygiene** | Scan of all 1,792 KB of WASM linear memory after ML-KEM, FrodoKEM & HQC-5 use + 4 KB post-op caller stack scrubbing (`ct_stack_burn`) | 0 surviving secret bytes |

**Not covered, and we say so:**

- There is no machine-checked proof that the full Rust implementations equal the FIPS or ISO specifications. Functional correctness rests on the official vectors and differential tests. The Lean proofs establish mathematical/model facts; ProVerif establishes symbolic Dolev-Yao protocol properties; Kani establishes bit-precise properties on individual Rust functions.
- While ProVerif 2.05 mechanically verifies the symbolic Dolev-Yao protocol models, the computational QROM combiner and CMT-4 reductions are analytical, not mechanized in EasyCrypt/CryptoVerif.
- ML-DSA-87 signing runs under Valgrind taint tracking with constant-time `sample_in_ball_ct` and branch-free rejection checks; ML-DSA keygen (`sample_s_poly` nibble rejection `< 15`, inherent to FIPS 204) is not taint-tracked.
- Valgrind passes with ten explicit declassification points, each releasing a single public verdict, keygen rejection-sampling acceptance (`hqc256.rs:473`), or already-accepted public signature byte. Find them with `grep -rn declassify_u8 src/`.
- No tool here addresses power analysis, electromagnetic emanation, fault injection or speculative execution. In a browser, the JIT compiler is outside our control.
- SIMD accelerates `x86_64` (AES-NI, PCLMULQDQ, AVX2), `wasm32` (`simd128`, incl. `i8x16_swizzle` HQC-5 carryless multiply), and `aarch64` NEON (`mlkem_poly_reduce_neon` and `vqtbl1q_u8` HQC-5 carryless multiply); `aarch64` AES-GCM still uses the portable bitsliced fallback (no ARMv8 Crypto Extensions yet).

## Known limits

1. **No independent audit.** Everything above is self-verification that you can reproduce. It is not a substitute for review by people who did not write the code.
2. **HQC-5 is a NIST Round 4 selection (v5.1.0), not yet a final FIPS standard.** Suite 5 (Quad-Hybrid) and Suite 6 (Pure HQC-5) provide genuine code-based post-quantum diversity independent of lattices, but HQC's final wire format may evolve when NIST publishes the final FIPS HQC standard.
3. **No forward secrecy.** The envelope encrypts to a static public key, like `age` or HPKE base mode. Someone who records ciphertext now and steals the recipient's secret key later can decrypt. Rotate recipient keys if that matters to you.
4. **WebAssembly cannot lock memory or control the JIT.** Secrets are wiped after use and can be kept inside the module in opaque key slots, but a browser is not a hardware security module. Use the native build where the threat model demands more.
5. **Randomness is a single point of failure for every suite**, as it is for any KEM. The internal generator is reseeded from the platform's entropy source and hedged on every call.

## Use it

```js
import { loadPqcWasm, PARAMS } from '@agnt-gg/pqc-wasm';

const pqc = await loadPqcWasm();
console.log(pqc.verifyParameterRigidity().hex); // "0xff"
console.log(pqc.hostImportsCount);              // 0

// Four-family Quad-Hybrid (APQW v2 full CMT-4 + 256-bit PQ MAC):
// X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5
const suite = PARAMS.suite.QUAD_HYBRID;
const { publicKey, secretKey } = pqc.keygen(suite);
const envelope = pqc.vaultSealV2('long-lived secret', publicKey, { suite, aad: 'context' });
const plaintext = pqc.vaultOpenV2(envelope, secretKey, { suite, aad: 'context', asString: true });

// Keep the secret key inside WASM memory instead
const slot = pqc.slotKeygenVault(0, suite);
const sealed = pqc.vaultSealV2('for the slot', slot.publicKey, { suite });
pqc.slotVaultOpenV2(0, sealed, { suite, asString: true });
pqc.slotDestroy(0);

// Stripping-resistant composite hybrid signatures (ML-DSA-87 + SLH-DSA-SHAKE-256s)
const hyb = pqc.hybridSigKeygen();
const sig = pqc.hybridSigSign(hyb.publicKey, hyb.secretKey, 'document', { ctx: 'v1.2' });
pqc.hybridSigVerify(hyb.publicKey, 'document', sig, { ctx: 'v1.2' }); // true
```

The same functions are available to C and C++ through [`include/pqc_core.h`](include/pqc_core.h) (including thread-safe caller-owned `pqc_drbg_*_ctx` and `pqc_stream_*_ctx`), and to Rust directly (`--no-default-features` gives a crate with no FFI and no `unsafe` SIMD paths).

## What is inside

| Module | Interoperability target | Notes |
|---|---|---|
| `keccak.rs` | FIPS 202, SP 800-185 | SHA3, SHAKE, cSHAKE256, KMAC256, sponge-based DRBG (>= 32 B entropy floor) |
| `aes_gcm.rs`, `simd.rs` | SP 800-38D | Table-free bitsliced AES-256-GCM; AES-NI/PCLMULQDQ; SP 800-38D length bounds; direct volatile `Ghash::drop` |
| `x25519.rs` | RFC 7748 | Five-limb field arithmetic, `SecretBuf` scalar and `SecretU64::ct_cswap` ladder |
| `mlkem1024.rs` | FIPS 203 | Division-free arithmetic (`ct_barrier_u16`), `SecretBuf`, key validation |
| `frodokem1344.rs` | ISO/IEC 18033-2:2006/Amd 2:2026 | Plain LWE, salted variant, `ct_barrier_u16` sampler, ~65 KB peak decaps stack, no `unsafe` |
| `hqc256.rs` | NIST Round 4 HQC-5 (v5.1.0) | Code-based QCSD, compile-time RS/GF(2^8) tables, Karatsuba + x86_64 `PCLMULQDQ` / WASM SIMD128 `i8x16_swizzle` / AArch64 NEON `vqtbl1q_u8` dispatch, 6-stage `ct_bit_u64`, padding-bit FO rejection, no `unsafe` |
| `mldsa87.rs` | FIPS 204 | `SecretI32`/`Choice` branch-free norm checks, constant-time `sample_in_ball_ct`, verify-after-sign |
| `slhdsa256s.rs` | FIPS 205 | Hash-only signatures |
| `hybrid_sig.rs` | Composite ML-DSA + SLH-DSA | Public-key-bound stripping-resistant combiner, no `unsafe` |
| `envelope.rs` | `APQW` v1/v2, `APQS` v1 | Six suites (incl. Suite 5 Quad-Hybrid & Suite 6 Pure HQC-5), single-block QROM combiner, CMT-1 (v1) + CMT-4 (v2), `STREAM`, checked `i32` bounds, no `unsafe` |
| `ct.rs`, `secret.rs` | | `ct_barrier_u8/16/32/64`, secret wrapper types integrated into hot paths, volatile wiping, 4 KB `ct_stack_burn()` caller stack scrubbing |
| `rigidity.rs` | | The 8-pillar audit (`0xff`) |
| `lib.rs`, `ffi.rs` | C ABI | 55-line crate root; `ffi.rs` holds 69 exports with pointer, overlap and length checks, post-op `ct_stack_burn()`, 8 opaque key slots, and caller-owned DRBG & stream contexts (`tests.rs`, `redteam_pocs.rs`, and `kani_proofs.rs` separated) |

Performance on one Intel Core i9-10850K core (`rustc 1.97.1`, Node v22.16.0; reproduced via `verify/ctgrind_bench.c` and `verify/bench_wasm.mjs`): ML-KEM-1024 0.049--0.072 ms native / 0.067--0.099 ms portable WASM / 0.059--0.086 ms SIMD128 WASM; X25519 0.057 ms native / 0.271 ms WASM; AES-256-GCM 1,534.3 MB/s native (AES-NI) / 5.9 MB/s WASM (bitsliced); FrodoKEM-1344 8.4--8.6 ms native / 15.0--15.7 ms portable WASM / 9.9--10.2 ms SIMD128 WASM; **HQC-5 0.40 / 0.76 / 1.43 ms native (`PCLMULQDQ`) / 5.47 / 10.83 / 21.83 ms WASM SIMD128 (`i8x16_swizzle`, 3.1x faster than portable 17.2 / 34.3 / 68.7 ms)**; **Suite 5 Quad-Hybrid `APQW` v2 (CMT-4) seal/open 9.34 / 10.01 ms native / 22.10 / 32.78 ms SIMD128 WASM / 51.01 / 85.19 ms portable WASM**.

## Compatibility

Version 1.4.0 is fully backward-compatible on the wire and ABI with v1.0--v1.3.0: Suites 1--6, every `APQW` v1 / v2 / `APQS` v1 envelope, and all 69 exports remain compatible. `verifyParameterRigidity()` expects `0xff`. See [CHANGELOG.md](CHANGELOG.md).

## License

MIT. Security reports: see [SECURITY.md](SECURITY.md).
