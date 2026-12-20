# pqc_core: verify, don't trust

Post-quantum cryptography with no single point of trust. Not a standards body, not your operating system's crypto API, not a dependency tree, and not us.

`pqc_core` is a from-scratch `#![no_std]` Rust library with **zero external crates** that compiles to one hermetic WebAssembly module with **zero host imports**. It gives you key establishment, signatures and an authenticated envelope format, and it lets you choose which mathematical assumptions your data depends on. Every claim on this page is tied to a command you can run.

- Whitepaper: https://agnt.gg/whitepapers/zero-dependency-verified-pqc-wasm
- Live demo (runs offline, makes no network requests): https://agnt.gg/creation?id=IPfK1pfe
- Objections and answers: [docs/OBJECTIONS.md](docs/OBJECTIONS.md)

> **Status.** Version 1.2.1. This code has **not** been independently audited. Use it to learn, to experiment and to verify. Do not rely on it alone to protect anything whose loss you cannot accept until an external review exists. See [Known limits](#known-limits).

## The idea in three sentences

Standards are used here as **interoperability targets with public test vectors**, never as an argument from authority. The constants that could hide a trapdoor (round constants, the S-box, the NTT roots of unity) are rebuilt from their defining formulas when the module loads, and the remaining parameters are cross-checked against published reference results, so there is nowhere for an unexplained number to hide. And because no one can promise that a given hard problem stays hard, the envelope format lets you stack independent assumptions so that one break is not the end.

## Choose your assumptions

All four suites share one envelope architecture: `APQW` v1 (CMT-1, backward-compatible), **`APQW` v2** (full **CMT-4** + 256-bit post-quantum payload MAC with identical wire overhead, recommended for new deployments), and `APQS` v1 (chunked `STREAM` authenticated encryption). The version and suite identifiers are authenticated, and the receiver states which version and suite it expects, so an envelope cannot be reinterpreted or downgraded.

| Suite | Key establishment | Confidentiality fails only if | Public key | KEM ciphertext |
|---|---|---|---|---|
| 1 | ML-KEM-1024 | ML-KEM-1024 (structured lattice) is broken | 1,568 B | 1,568 B |
| 2 | X25519 + ML-KEM-1024 | X25519 **and** ML-KEM-1024 are both broken | 1,600 B | 1,600 B |
| 3 | X25519 + ML-KEM-1024 + FrodoKEM-1344 | X25519 **and** ML-KEM-1024 **and** FrodoKEM-1344 are all broken | 23,120 B | 23,296 B |
| 4 | FrodoKEM-1344 | FrodoKEM-1344 (plain LWE: no ring, no module structure) is broken | 21,520 B | 21,696 B |

Every suite also relies on Keccak (SHAKE, KMAC256) and AES-256-GCM.

**Which one?** Suite 2 is the compact default. Suite 3 is for secrets that must outlive today's cryptanalysis: it costs about 23 KB and 10 ms once per envelope or per file. Suite 4 exists for people who want no elliptic curves and no structured lattices at all.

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

# 2. Build the freestanding WASM and run all 16 gates
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
node ratchet-checks.mjs
PQC_WASM_SIMD128=1 node ratchet-checks.mjs   # the same 16 gates against the SIMD128 build

# 3. Kernel-check all 55 Lean theorems and print the axioms each one uses
cd proofs
for m in Rigidity Arithmetic Encryption Hardening Frodo; do lean -o PqcCore/$m.olean PqcCore/$m.lean; done
LEAN_PATH=. lean VerifyAll.lean
cd ..

# 4. Symbolic proofs on the Rust source itself (21 harnesses)
cargo kani --output-format=terse

# 5. Reproducible WebAssembly benchmarks (portable + SIMD128)
node verify/bench_wasm.mjs

# 6. Regenerate the FrodoKEM vectors from the reference response file
node verify/gen_frodo_kats.mjs

# 7. Reproducible container build with artifact hashes
docker build -f Dockerfile.reproducible .
```

What the 16 gates check, in order: no third-party crates; a WASM build with 0 imports; a bytecode audit (0 floating-point opcodes, 0 reachable division or remainder opcodes); the 7-pillar parameter audit (`0x7f`); Keccak, AES-GCM and X25519 vectors; ML-KEM-1024 vectors; **all 100 FrodoKEM-1344 reference vectors**; ML-DSA-87 and SLH-DSA vectors; seal, open and tamper rejection for all four suites; a scan of the whole linear memory for surviving secrets; timing tests; the native test suite; and an end-to-end run through the public JS wrapper and the demo page.

Continuous integration runs the same steps against both the portable and the SIMD128 build, plus Miri, Valgrind taint tracking with a failing exit code, and the differential fuzzer. Current published artifacts:

- `dist/pqc_core.wasm` (231.8 KB) SHA-256 `302e4fd8c97232c66cac7f859a2d647b76f1113a0b6f3d72e3d877873c2aaf71`
- `dist/pqc_core_simd128.wasm` (271.0 KB) SHA-256 `642c13bd1ef9cf2a9778e8de67e411bc5b5da62408234e0376c4e904b2200588`

### The 7-pillar parameter audit

`verifyParameterRigidity()` runs inside the module and compares its results with the constants the code actually uses. All seven passing returns `0x7f`. "Derived" means the table is rebuilt from its defining formula. "Checked" means the parameters are confirmed to be mutually consistent and the implementation reproduces a published reference result; the reasoning behind those choices is in the cited specification, and the full input ranges are covered by the Lean and Kani proofs.

| Bit | Kind | What it does |
|---|---|---|
| `0x01` | Derived | All 24 Keccak round constants from the degree-8 LFSR |
| `0x02` | Derived | The bitsliced AES S-box against field inversion plus the affine map, for all 256 inputs |
| `0x04` | Checked | Curve25519 A = 486662 and a24 = (A - 2) / 4, and the ladder reproduces the RFC 7748 test vector, which pins the prime, the coefficient and the clamping rule together |
| `0x08` | Derived | ML-KEM q = 3329 and all 128 NTT constants as powers of 17 |
| `0x10` | Derived | ML-DSA q = 8380417 and all 256 NTT constants as powers of 1753 |
| `0x20` | Checked | The SLH-DSA-SHAKE-256s parameter set and signature size |
| `0x40` | Checked | FrodoKEM-1344 sizes from (n, nbar, q, B), the error table's ordering and saturation, the sampler at its extreme inputs, and the decode margin at its boundaries |

## What is proven, what is tested, what is neither

Being precise here matters more than a long list.

| Method | Scope | Result |
|---|---|---|
| **Lean 4.36.0** kernel proofs | 34 algebraic/codec/protocol invariants + 21 parameter/size/domain checks (incl. `APQW` v2 CMT-4 binding, SP 800-38D GCTR non-wrap; trivial `by simp` tautologies pruned) | 55 / 55 theorems; 0 `sorry`, 0 `native_decide`, standard axioms only |
| **Kani** (CBMC) symbolic proofs | Bit-precise properties of real Rust functions for every possible input (CT helpers, reductions, ML-DSA `make_hint`/`use_hint` & `sample_in_ball_ct_byte`, FrodoKEM sampler/codec, SP 800-38D GCM limits, DRBG entropy floor, `APQW` v2 version pinning, FFI overlap) | 21 / 21 harnesses |
| **Miri** | Undefined behaviour and aliasing in the test suite, including `APQW` v2, `sample_in_ball_ct`, `pqc_stream_*_ctx`, and 46 KB Suite 3/4 FFI slot paths | 15 tests, 0 findings |
| **Valgrind** taint tracking | Secret-dependent branches and memory indices in X25519, AES-GCM, ML-KEM, **ML-DSA-87 signing**, FrodoKEM (keygen, encaps, both decaps paths), and `APQW` v1 & v2 hybrid/triple opens | 0 findings in SIMD and scalar builds |
| **Timing** (`rdtscp`, paired t-test) | Valid versus rejected ciphertexts, extreme versus random keys, for ML-KEM, FrodoKEM, X25519 and AES-GCM | Secondary check (threshold 4.5 within 3 attempts). Development machine (v1.2.0): `+0.17`, `+1.14`, `+0.67`, `+0.56` on attempt 1/3; WASM `|t| <= 1.03` (portable) and `<= 0.48` (SIMD128). Taint tracking is primary evidence. |
| **Official test vectors** | NIST ACVP, Wycheproof, and the FrodoKEM reference file | 386 / 386 |
| **Differential fuzzing** | Against OpenSSL 3.0.13, between build profiles, and adversarial `APQW` v1 & v2 mutation | 70,503 / 70,503 cases |
| **Memory hygiene** | Scan of all 1,792 KB of WASM linear memory after use | 0 surviving secret bytes |

**Not covered, and we say so:**

- There is no machine-checked proof that the full Rust implementations equal the FIPS or ISO specifications. Functional correctness rests on the official vectors and differential tests. The Lean proofs establish mathematical/model facts; Kani establishes bit-precise properties on individual Rust functions.
- The QROM single-block KMAC256 combiner and CMT-4 security arguments are analytical, not mechanized in EasyCrypt/CryptoVerif.
- ML-DSA-87 signing runs under Valgrind taint tracking with constant-time `sample_in_ball_ct` and branch-free rejection checks; ML-DSA keygen (`sample_s_poly` nibble rejection `< 15`, inherent to FIPS 204) is not taint-tracked.
- Valgrind passes with nine explicit declassification points, each releasing a single public verdict or already-accepted public signature byte. Find them with `grep -rn declassify_u8 src/`.
- No tool here addresses power analysis, electromagnetic emanation, fault injection or speculative execution. In a browser, the JIT compiler is outside our control.
- There is no post-quantum key establishment here that is not lattice-based. See below.

## Known limits

1. **No independent audit.** Everything above is self-verification that you can reproduce. It is not a substitute for review by people who did not write the code.
2. **Both post-quantum KEMs are lattice schemes.** FrodoKEM removes the ring and module structure that structured-lattice cryptanalysis targets. It does not remove the lattice assumption. A code-based KEM would add a genuinely different assumption and is not implemented yet. For signatures, the non-lattice option already exists (SLH-DSA).
3. **No forward secrecy.** The envelope encrypts to a static public key, like `age` or HPKE base mode. Someone who records ciphertext now and steals the recipient's secret key later can decrypt. Rotate recipient keys if that matters to you.
4. **WebAssembly cannot lock memory or control the JIT.** Secrets are wiped after use and can be kept inside the module in opaque key slots, but a browser is not a hardware security module. Use the native build where the threat model demands more.
5. **Randomness is a single point of failure for every suite**, as it is for any KEM. The internal generator is reseeded from the platform's entropy source and hedged on every call.

## Use it

```js
import { loadPqcWasm, PARAMS } from '@agnt-gg/pqc-wasm';

const pqc = await loadPqcWasm();
console.log(pqc.verifyParameterRigidity().hex); // "0x7f"
console.log(pqc.hostImportsCount);              // 0

// Triple hybrid (APQW v2 full CMT-4 + 256-bit PQ MAC): X25519 + ML-KEM-1024 + FrodoKEM-1344
const suite = PARAMS.suite.TRIPLE_HYBRID;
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
| `mldsa87.rs` | FIPS 204 | `SecretI32`/`Choice` branch-free norm checks, constant-time `sample_in_ball_ct`, verify-after-sign |
| `slhdsa256s.rs` | FIPS 205 | Hash-only signatures |
| `hybrid_sig.rs` | Composite ML-DSA + SLH-DSA | Public-key-bound stripping-resistant combiner, no `unsafe` |
| `envelope.rs` | `APQW` v1/v2, `APQS` v1 | Four suites, QROM combiner, CMT-1 (v1) + CMT-4 (v2), `STREAM`, checked `i32` bounds, no `unsafe` |
| `ct.rs`, `secret.rs` | | `ct_barrier_u8/16/32/64`, secret wrapper types integrated into hot paths, volatile wiping |
| `rigidity.rs` | | The 7-pillar audit |
| `lib.rs`, `ffi.rs` | C ABI | 52-line crate root; `ffi.rs` holds 65 exports with pointer, overlap and length checks, 8 opaque key slots, and caller-owned DRBG & stream contexts (`tests.rs` and `kani_proofs.rs` separated) |

Performance on one Intel Core i9-10850K core (`rustc 1.97.1`, Node v22.16.0; reproduced via `verify/ctgrind_bench.c` and `verify/bench_wasm.mjs`): ML-KEM-1024 ~0.065--0.088 ms native / 0.067--0.099 ms WASM; X25519 0.059 ms native / 0.273 ms WASM; AES-256-GCM 1,315 MB/s native (AES-NI) / 6.0 MB/s WASM (bitsliced); FrodoKEM-1344 9.3--10.1 ms native / 15.1--17.4 ms portable WASM / 10.0--12.2 ms SIMD128 WASM; Suite 3 `APQW` v2 (CMT-4) seal/open 10.1--10.4 ms native / 16.5--16.8 ms portable WASM / 11.0--11.2 ms SIMD128 WASM.

## Compatibility

Version 1.2 is additive. Suites 1--4, every `APQW` v1 / `APQS` v1 envelope, and every v1.0/v1.1 export remain compatible. See [CHANGELOG.md](CHANGELOG.md).

## License

MIT. Security reports: see [SECURITY.md](SECURITY.md).
