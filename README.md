# pqc_core: verify, don't trust

Post-quantum cryptography with no single point of trust. Not a standards body, not your operating system's crypto API, not a dependency tree, and not us.

`pqc_core` is a from-scratch `#![no_std]` Rust library with **zero external crates** that compiles to one hermetic WebAssembly module with **zero host imports**. It gives you key establishment, signatures and an authenticated envelope format, and it lets you choose which mathematical assumptions your data depends on. Every claim on this page is tied to a command you can run.

- Whitepaper: https://agnt.gg/whitepapers/zero-dependency-verified-pqc-wasm
- Live demo (runs offline, makes no network requests): https://agnt.gg/creation?id=IPfK1pfe
- Objections and answers: [docs/OBJECTIONS.md](docs/OBJECTIONS.md)

> **Status.** Version 1.1.1. This code has **not** been independently audited. Use it to learn, to experiment and to verify. Do not rely on it alone to protect anything whose loss you cannot accept until an external review exists. See [Known limits](#known-limits).

## The idea in three sentences

Standards are used here as **interoperability targets with public test vectors**, never as an argument from authority. The constants that could hide a trapdoor (round constants, the S-box, the NTT roots of unity) are rebuilt from their defining formulas when the module loads, and the remaining parameters are cross-checked against published reference results, so there is nowhere for an unexplained number to hide. And because no one can promise that a given hard problem stays hard, the envelope format lets you stack independent assumptions so that one break is not the end.

## Choose your assumptions

All four suites share one envelope format (`APQW` single-shot, `APQS` streaming). The suite identifier is authenticated, and the receiver states which suite it expects, so an envelope cannot be reinterpreted or downgraded.

| Suite | Key establishment | Confidentiality fails only if | Public key | KEM ciphertext |
|---|---|---|---|---|
| 1 | ML-KEM-1024 | ML-KEM-1024 (structured lattice) is broken | 1,568 B | 1,568 B |
| 2 | X25519 + ML-KEM-1024 | X25519 **and** ML-KEM-1024 are both broken | 1,600 B | 1,600 B |
| 3 | X25519 + ML-KEM-1024 + FrodoKEM-1344 | X25519 **and** ML-KEM-1024 **and** FrodoKEM-1344 are all broken | 23,120 B | 23,296 B |
| 4 | FrodoKEM-1344 | FrodoKEM-1344 (plain LWE: no ring, no module structure) is broken | 21,520 B | 21,696 B |

Every suite also relies on Keccak (SHAKE, KMAC256) and AES-256-GCM.

**Which one?** Suite 2 is the compact default. Suite 3 is for secrets that must outlive today's cryptanalysis: it costs about 23 KB and 10 ms once per envelope or per file. Suite 4 exists for people who want no elliptic curves and no structured lattices at all.

Signatures follow the same principle. **ML-DSA-87** is a lattice scheme. **SLH-DSA-SHAKE-256s** uses hash functions only (no lattices, no polynomials, no curves) and is independent of it. Sign with both if you want a forgery to require breaking both.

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

# 3. Kernel-check all 56 Lean theorems and print the axioms each one uses
cd proofs
for m in Rigidity Arithmetic Encryption Hardening Frodo; do lean -o PqcCore/$m.olean PqcCore/$m.lean; done
LEAN_PATH=. lean VerifyAll.lean
cd ..

# 4. Symbolic proofs on the Rust source itself (14 harnesses)
cargo kani --output-format=terse

# 5. Regenerate the FrodoKEM vectors from the reference response file
node verify/gen_frodo_kats.mjs

# 6. Reproducible container build with artifact hashes
docker build -f Dockerfile.reproducible .
```

What the 16 gates check, in order: no third-party crates; a WASM build with 0 imports; a bytecode audit (0 floating-point opcodes, 0 reachable division or remainder opcodes); the 7-pillar parameter audit (`0x7f`); Keccak, AES-GCM and X25519 vectors; ML-KEM-1024 vectors; **all 100 FrodoKEM-1344 reference vectors**; ML-DSA-87 and SLH-DSA vectors; seal, open and tamper rejection for all four suites; a scan of the whole linear memory for surviving secrets; timing tests; the native test suite; and an end-to-end run through the public JS wrapper and the demo page.

Continuous integration runs the same steps against both the portable and the SIMD128 build, plus Miri, Valgrind taint tracking with a failing exit code, and the differential fuzzer. Current published artifacts:

- `dist/pqc_core.wasm` (216.6 KB) SHA-256 `fdac953227183f8ed2330974523da587ec397ad8d4272f8872b73d180f2571ad`
- `dist/pqc_core_simd128.wasm` (260.4 KB) SHA-256 `b426efc44e47382d76bfd441944887878487ab042390c74be8e628883ba1ed05`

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
| **Lean 4.36.0** kernel proofs | Mathematical facts the code relies on: parameter derivations, primality, Montgomery and Barrett identities, compression exactness, sampler range, decode noise margin and its tightness, stream nonce uniqueness, domain separation | 56 / 56 theorems; 0 `sorry`, 0 `native_decide`, standard axioms only |
| **Kani** (CBMC) symbolic proofs | Bit-precise properties of the real Rust functions, for every possible input: constant-time helpers, reductions, decompositions, the FrodoKEM sampler and codec, pointer-range checks | 14 / 14 harnesses |
| **Miri** | Undefined behaviour and aliasing in the test suite, including the C ABI layer | 10 tests, 0 findings |
| **Valgrind** taint tracking | Secret-dependent branches and memory indices in X25519, AES-GCM, ML-KEM, FrodoKEM (key generation, encapsulation, both decapsulation paths) and both hybrid vault opens | 0 findings in SIMD and scalar builds |
| **Timing** (`rdtscp`, paired t-test) | Valid versus rejected ciphertexts, extreme versus random keys, for ML-KEM, FrodoKEM, X25519 and AES-GCM | A secondary check: it passes when all four are under the 4.5 threshold within three attempts. On the development machine \|t\| was at most 0.88. On shared CI hardware single attempts are noisy (AES-GCM has ranged from 2.6 to 8.7, changing sign between runs). Taint tracking above is the primary constant-time evidence. |
| **Official test vectors** | NIST ACVP, Wycheproof, and the FrodoKEM reference file | 386 / 386 |
| **Differential fuzzing** | Against OpenSSL, between build profiles, and adversarial envelope mutation | 68,503 / 68,503 cases |
| **Memory hygiene** | Scan of all 1,792 KB of WASM linear memory after use | 0 surviving secret bytes |

**Not covered, and we say so:**

- There is no machine-checked proof that the full Rust implementations equal the FIPS or ISO specifications. Functional correctness rests on the official vectors and differential tests. The Lean proofs establish facts about the mathematics; Kani establishes facts about individual functions.
- The hybrid combiner's security argument is a standard one in the random-oracle model. It is not machine-checked.
- ML-DSA signing is not taint-tracked. Its rejection loop branches on a public accept or reject decision by design, and the code evaluates every rejection condition without early exit, but that property is established by review and tests, not by a tool.
- Valgrind passes with five explicit declassification points, each a single accept or reject verdict that the caller's return code reveals anyway. Find them with `grep -rn declassify_u8 src/`.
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

// Triple hybrid: X25519 + ML-KEM-1024 + FrodoKEM-1344
const suite = PARAMS.suite.TRIPLE_HYBRID;
const { publicKey, secretKey } = pqc.keygen(suite);
const envelope = pqc.vaultSeal('long-lived secret', publicKey, { suite, aad: 'context' });
const plaintext = pqc.vaultOpen(envelope, secretKey, { suite, aad: 'context', asString: true });

// Keep the secret key inside WASM memory instead
const slot = pqc.slotKeygenVault(0, suite);
const sealed = pqc.vaultSeal('for the slot', slot.publicKey, { suite });
pqc.slotVaultOpen(0, sealed, { suite, asString: true });
pqc.slotDestroy(0);

// Two independent signature families
const dsa = pqc.mldsa87Keygen();
const slh = pqc.slhdsa256sKeygen();
const sigLattice = pqc.mldsa87Sign(dsa.secretKey, 'document');
const sigHash = pqc.slhdsa256sSign(slh.secretKey, 'document');
```

The same functions are available to C and C++ through [`include/pqc_core.h`](include/pqc_core.h), and to Rust directly (`--no-default-features` gives a crate with no FFI and no `unsafe` SIMD paths).

## What is inside

| Module | Interoperability target | Notes |
|---|---|---|
| `keccak.rs` | FIPS 202, SP 800-185 | SHA3, SHAKE, cSHAKE256, KMAC256, sponge-based generator |
| `aes_gcm.rs`, `simd.rs` | SP 800-38D | Table-free bitsliced AES-256-GCM; AES-NI and PCLMULQDQ when available |
| `x25519.rs` | RFC 7748 | Five-limb field arithmetic, branch-free ladder |
| `mlkem1024.rs` | FIPS 203 | Division-free arithmetic, key validation |
| `frodokem1344.rs` | ISO/IEC 18033-2:2006/Amd 2:2026 | Plain LWE, salted variant, matrix generated row by row, no `unsafe` |
| `mldsa87.rs` | FIPS 204 | Branch-free norm checks, all rejection conditions evaluated without early exit |
| `slhdsa256s.rs` | FIPS 205 | Hash-only signatures |
| `envelope.rs` | `APQW` / `APQS` v1 | Four suites, KMAC256 combiner binding every ciphertext and public key, 256-bit key commitment, chunked streaming |
| `ct.rs`, `secret.rs` | | Constant-time helpers, secret wrapper types, volatile wiping |
| `rigidity.rs` | | The 7-pillar audit |
| `lib.rs` | C ABI | 53 exports with pointer, overlap and length checks; 8 opaque key slots |

Native performance on one x86-64 core, measured with `verify/ctgrind_bench.c`: ML-KEM-1024 about 0.06 ms per operation; ML-DSA-87 sign 0.27 ms; X25519 0.07 ms; AES-256-GCM about 1.2 GB/s with AES-NI; FrodoKEM-1344 about 9 to 10 ms per operation; Suite 3 seal or open about 10 ms. In WebAssembly, FrodoKEM decapsulation takes about 16 ms.

## Compatibility

Version 1.1 is additive. Suites 1 and 2, every v1.0 envelope, and every v1.0 export are unchanged. See [CHANGELOG.md](CHANGELOG.md).

## License

MIT. Security reports: see [SECURITY.md](SECURITY.md).
