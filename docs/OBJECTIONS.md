# Objections and answers

These are the hard questions this project should expect, answered as directly as we can. Where the honest answer is "you are right", it says so.

## Trust

### "You implement NIST standards. NIST gave us Dual_EC_DRBG. Why should I trust any of this?"

You should not have to, and the design does not ask you to.

Dual_EC_DRBG could carry a backdoor because it contained two elliptic-curve points that nobody could explain. Whoever chose them could know a secret relationship between them. The defence against that class of attack is not a better institution. It is the absence of unexplained constants.

So this library treats each standard as an interoperability target with public test vectors, and treats its constants as things to be re-derived:

- The Keccak round constants, the AES S-box and the ML-KEM and ML-DSA roots of unity are rebuilt from their defining formulas inside the module every time it loads, then compared with the values the code uses. The same facts are proven in Lean.
- ML-KEM and ML-DSA have no hidden structure to choose. Their moduli are the small primes that make the number-theoretic transform work (3329 and 8380417), their transform constants are powers of a fixed root, and their public matrices are expanded from a seed by SHAKE, fresh for every key.
- SLH-DSA has no algebraic parameters at all. It is hash calls arranged in trees.

If that still leaves you uneasy about the lattice standards specifically, Suite 4 uses no NIST-selected key-establishment scheme. FrodoKEM was not chosen by NIST; it is specified by ISO and recommended by Germany's BSI.

What we cannot remove: every suite relies on Keccak and AES. Both came out of open international competitions, were designed by teams outside the United States, and are the most heavily analysed primitives of their kind. If you reject those too, this library is not for you, and we would rather say so than pretend otherwise.

### "Why should I trust you?"

Do not. That is the point of the title. Run the commands in the README. Every number on that page comes from a command in the repository, and CI reruns all of them on every push.

### "Has this been audited?"

No. It has not been independently audited, and no amount of self-verification replaces that. Treat it accordingly.

## Cryptanalysis

### "Didn't Anthropic's lattice papers break ML-KEM and ML-DSA?"

No. The November 2026 papers describe a quantum algorithm whose cost grows more slowly in the ring degree of a structured lattice than previously known attacks. Three points from the public assessments matter:

1. Against the standardized parameters it is far worse than existing attacks. The Cryptography Incident Review Group and IBM Research both state that even 2^1000 quantum operations would fall well short of what it needs against the lowest security level.
2. It does not improve classical attacks.
3. It does not apply to unstructured lattices, which have ring degree 1.

The recommended response was to keep migrating, choose the highest security level, use hybrids, and stay agile. This library ships only the highest ML-KEM and ML-DSA levels, offers hybrids as the default, and now includes an unstructured-lattice KEM that sits outside the scope of the result.

Sources: [IBM Research](https://research.ibm.com/blog/anthropic-pqc-security), [CIRG statement](https://cirg.org/statements/1/), [WIRED](https://www.wired.com/story/anthropic-lattice-post-quantum-encryption-research/), [the papers](https://github.com/anthropics/formal-math/tree/lattice-papers/lattices).

### "FrodoKEM is still a lattice scheme. You have not diversified anything."

That was true in v1.1--v1.2. FrodoKEM removes the ring and module structure that structured-lattice cryptanalysis targets, but it does not remove the lattice assumption itself.

As of **v1.3.0**, `pqc_core` ships **NIST Round 4 HQC-5 (v5.1.0)** — a code-based KEM resting on Quasi-Cyclic Syndrome Decoding (QCSD) over GF(2)[X], completely independent of both lattices and elliptic curves. **Suite 5 (Quad-Hybrid)** combines four independent hard-problem families (`X25519 + ML-KEM-1024 + FrodoKEM-1344 + HQC-5`), and **Suite 6 (Pure HQC-5)** removes lattices and elliptic curves completely. For signatures, SLH-DSA likewise provides a non-lattice (hash-only) fallback.

### "In Suite 3, if plain LWE falls then ML-KEM falls with it. Why carry both?"

Because the two fail differently in practice even where they are related in theory. The combiner keeps the envelope confidential as long as any one component remains secure, so ML-KEM costs 1.6 KB and a tenth of a millisecond for three things: protection if a flaw is found in the FrodoKEM implementation rather than in LWE, a FIPS-standard component for environments that require one, and independence from FrodoKEM's larger and less widely deployed code path.

### "FrodoKEM is enormous and slow."

Yes. A 21.5 KB public key, a 21.7 KB ciphertext, and roughly 10 ms per operation natively against 0.06 ms for ML-KEM. That is what no algebraic structure costs. It is why Suite 2 is the default and Suite 3 is described as the choice for long-lived secrets. In streaming mode the cost is paid once per file.

## The construction

### "How are the shared secrets combined, and why should I believe it is sound?"

Each component KEM produces a 32-byte secret. The envelope key is

```
KMAC256(key    = ss_mlkem || ss_frodo || ss_x25519,
        input  = header || all KEM ciphertexts || all recipient public keys,
        custom = a string unique to the suite and format)
```

The secrets have fixed lengths, so the concatenation is unambiguous. Even for Suite 5 (Quad-Hybrid, 128 bytes of concatenated KEM secrets), KMAC256's key block (`left_encode(136) || left_encode(1024) || K` = 133 B) still fits strictly inside one 136-byte SHAKE256 rate block. Binding every ciphertext and every public key into the derivation means an attacker cannot substitute one component's ciphertext or key and still arrive at the same envelope key. Each suite and each format uses a different customization string; a Lean theorem checks that all 27 domain strings in use are pairwise distinct.

The security argument is the standard one for concatenation combiners: if KMAC256 behaves as a random oracle, the output is unpredictable provided at least one input secret is. As of v1.4.0, ProVerif 2.05 mechanically verifies the symbolic Dolev-Yao model (`proofs/protocol/apqw_v2_quad_hybrid.pv`: secrecy survives breaking any 3 of 4 families, CMT-4 non-equivocation, and honest-envelope non-malleability); the computational QROM reduction itself is not mechanized in EasyCrypt/CryptoVerif and is stated as an assumption.

### "Encapsulation takes 64 random bytes and feeds three KEMs. Is that enough?"

The 64 bytes (512 bits of entropy) are expanded by KMAC256 under a dedicated customization string into the 160 bytes the three KEMs consume. The security target is 256 bits, so the entropy is sufficient, and the expansion keeps the three inputs independent of each other. In the JavaScript wrapper those bytes come from an internal generator that is seeded from the platform's entropy source and mixes fresh platform entropy into every request. Native callers supply the 64 bytes themselves.

A broken random source at the sender exposes that envelope. It does not expose the recipient's long-term key.

### "AES-GCM with a derived nonce. What about nonce reuse?"

The AES key and the nonce are both derived from the KEM secret, which is fresh for every envelope, so each key encrypts exactly one message. In streaming mode the nonce is a 7-byte derived prefix, a 32-bit chunk counter and a final-chunk flag; the counter refuses to wrap, and a Lean theorem shows the schedule never repeats. Truncating a stream or reordering its chunks is rejected.

### "GCM is not key-committing."

Correct. `APQW` v1 adds a 256-bit KMAC256 CMT-1 commitment over the header, KEM ciphertexts, GCM tag and AAD (retained for backward compatibility). `APQW` v2 (`vaultSealV2` / `vaultOpenV2`) upgrades this to full **CMT-4** by also binding length-prefixed AAD and the full AEAD ciphertext in the 256-bit KMAC256 tag before decryption—closing malicious-sender GHASH linear equivocation, upgrading payload integrity from 128-bit GHASH to 256-bit post-quantum KMAC256, and eliminating failure-stage timing differences, with zero extra wire overhead.

### "Can an attacker downgrade me to a weaker suite?"

There is no negotiation to attack. The suite identifier is part of the authenticated header, and the receiver must state which suite it expects. An envelope relabelled as another suite fails. Applications should pin the suite they accept.

### "Is there forward secrecy?"

No. This is encryption to a static public key, like `age` or HPKE base mode. Anyone who records ciphertext and later obtains the recipient's secret key can decrypt. If that is in your threat model, rotate recipient keys or put an ephemeral exchange on top.

### "Why X25519 and not P-256 or P-384?"

Curve25519's parameters are the smallest ones that satisfy published criteria, so there is no freedom in which to hide a choice. The NIST P-curves were generated from seeds whose origin has never been explained. If you want no classical component at all, use Suite 1 or Suite 4.

## Assurance

### "'Formally verified' is a stretch."

Agreed, and the documentation no longer uses that phrase for the library as a whole. What exists:

- **Lean** proves mathematical facts the code depends on (75 theorems across 7 modules): that parameters are what they are claimed to be, that reductions are congruent, that compression is exact, that the FrodoKEM sampler stays in range and its decoder tolerates exactly the stated noise, and that nibble-split `clmul8` equals bit-level carryless multiplication.
- **ProVerif** proves symbolic Dolev-Yao protocol properties (10 queries across `APQW` v2 Quad-Hybrid, `APQS` v1 streaming, and composite hybrid signatures).
- **Kani** proves properties of the real Rust functions over every possible input, at the bit level (30 harnesses).

What does not exist is a proof that the complete Rust implementations are equivalent to the FIPS, ISO, or NIST Round 4 specifications. That rests on 486 official test vectors, 73,003 differential fuzz cases, 10 historical exploit PoC regression tests, and a 10/10 security-guard mutation audit. Projects that extract Rust into a proof assistant go further than this one does, and we recommend them where that assurance is required.

### "Three of your 'rigidity pillars' just compare constants with themselves."

That was a fair reading of version 1.0. As of v1.1--v1.3 the documentation separates pillars that derive tables from defining formulas (Keccak, the AES S-box, both sets of NTT constants, and HQC-5's GF(2^8) / Reed-Solomon tables) from pillars that check consistency (Curve25519, SLH-DSA, FrodoKEM). The Curve25519 pillar reproduces the RFC 7748 test vector inside the module, and the full input ranges for the FrodoKEM sampler/decoder and HQC-5 Barrett/GF(2^8)/RM(1,7) arithmetic are proven in Lean and Kani.

### "Valgrind says clean. Did you declassify your way there?"

There are ten declassification points and you can list them with `grep -rn declassify_u8 src/`: the GCM tag verdict in the two AES implementations, the commitment verdict in the three envelope formats (`APQW` v1, `APQW` v2 CMT-4, and `APQS` v1), the X25519 all-zero check, three sites in `mldsa87.rs` (single-block completion of `sample_in_ball_ct` which holds with probability `> 1 - 10^-35`, the public Fiat-Shamir accept/reject verdict per attempt, and the hint bits of the already-accepted public signature in `pack_hints`), and one site in `hqc256.rs` (`vect_sample_fixed_weight1` rejection-sampling acceptance during key generation, inherent to the NIST HQC spec). With those marked, Valgrind reports nothing in X25519, AES-GCM, ML-KEM, ML-DSA-87 signing, FrodoKEM, HQC-5 (keygen, encaps and both decaps paths), or `APQW` v1/v2 hybrid, triple-hybrid, and quad-hybrid opens. CI runs it with a failing exit code.

ML-DSA keygen (`sample_s_poly` nibble rejection `< 15`, inherent to FIPS 204) is not taint-tracked; see `docs/AUDIT-READINESS.md`.

### "Constant time cannot be guaranteed in WebAssembly."

Correct. The source has no secret-dependent branches or table lookups, both the compiled WASM bytecode (`ratchet-checks.mjs`) and compiled native x86_64 machine code (`verify/binary_ct_audit.py`) are audited for zero division and floating-point instructions on secret-handling paths, Valgrind taint tracking checks every secret path, `ct_stack_burn()` scrubs 4 KB of vacated stack frames after FFI decaps/vault-open calls, and timing tests run against native and WASM builds. None of that controls what a JIT compiler does after tier-up, and nothing here addresses speculative execution, power or electromagnetic leakage. The native build gives stronger guarantees. Where the threat model includes a co-located attacker, do not rely on a browser.

### "Don't roll your own crypto."

A sound rule, and one this project breaks deliberately in one respect and keeps in another. It invents no primitives: every algorithm is a published one, implemented to match official vectors bit for bit. What it does do is reimplement them, in order to have zero dependencies and one module that can be verified offline. The cost of that choice is that the implementation risk is ours, which is why the status line says "not audited" and why the verification is reproducible instead of asserted.

### "Why not liboqs, libcrux or AWS-LC?"

If they fit your constraints, use them. They have more reviewers, and in some cases deeper formal verification, than this does. This project occupies a narrower niche: a single hermetic WebAssembly module with no imports and no dependencies, assumption-diverse suites in one envelope format, and verification that runs offline on a laptop.
