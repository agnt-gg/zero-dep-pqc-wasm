/-!
  PqcCore/Hqc.lean — Kernel-checked Lean 4.36.0 proofs covering HQC-5 (v5.1.0,
  `src/hqc256.rs`) and Suites 5 & 6 (`src/envelope.rs`):
    1. Parameter-derived key, ciphertext, word, and bit-mask sizes
    2. Suite 5 (Four-Family Quad-Hybrid) and Suite 6 (Pure HQC-5) envelope sizes
    3. Unbiased rejection sampling threshold (`291 * 57637 = 16772367`)
    4. Exactness of division-free Barrett reduction mod `57637` for all `x < 2^24`
    5. Primitivity of `alpha = 0x03` (order 255) in `GF(2^8)` mod `0x11B`
    6. Completeness of Fermat inversion `a^254` across all 256 elements of `GF(2^8)`
    7. Exact weight / minimum-distance (64) spectrum of RM(1,7) encoding across all 256 bytes
    8. Pairwise distinctness of all 27 domain-separation strings across Suites 1..=6
  Zero `sorry`, zero `native_decide`, zero custom axioms.
-/

namespace PqcCore.Hqc

-- ===========================================================================
-- 1. HQC-5 Parameters & Derived Sizes
-- ===========================================================================

def N : Nat := 57637
def N1 : Nat := 90
def N2 : Nat := 640
def N1N2 : Nat := N1 * N2
def K : Nat := 32
def T : Nat := 29
def G : Nat := 2 * T + 1
def SEED_BYTES : Nat := 32
def SALT_BYTES : Nat := 16

def VEC_N_SIZE_BYTES : Nat := (N + 7) / 8
def VEC_N1N2_SIZE_BYTES : Nat := (N1N2 + 7) / 8
def VEC_N_SIZE_64 : Nat := (N + 63) / 64
def VEC_N1N2_SIZE_64 : Nat := (N1N2 + 63) / 64

def PK_BYTES : Nat := SEED_BYTES + VEC_N_SIZE_BYTES
def SK_BYTES : Nat := SEED_BYTES
def CT_BYTES : Nat := VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES + SALT_BYTES

/-- Theorem 56: HQC-5 byte/word sizes follow directly from `(N, N1, N2, SEED_BYTES, SALT_BYTES)`,
    and `N1N2 = 57600` is an exact multiple of 64 (so `vect_truncate` needs no partial-word mask). -/
theorem hqc_sizes_exact :
    VEC_N_SIZE_BYTES = 7205 ∧ VEC_N1N2_SIZE_BYTES = 7200 ∧
    VEC_N_SIZE_64 = 901 ∧ VEC_N1N2_SIZE_64 = 900 ∧
    PK_BYTES = 7237 ∧ SK_BYTES = 32 ∧ CT_BYTES = 14421 ∧
    N1N2 % 64 = 0 ∧ N % 64 = 37 ∧ G = 59 := by
  decide

-- ===========================================================================
-- 2. Suite 5 (Quad-Hybrid) & Suite 6 (Pure HQC-5) Sizes
-- ===========================================================================

def TRIPLE_PK_BYTES : Nat := 23120
def TRIPLE_SK_BYTES : Nat := 46320
def TRIPLE_CT_BYTES : Nat := 23296
def TRIPLE_SEED_BYTES : Nat := 208
def HEADER_BYTES : Nat := 8
def COMMIT_TAG_BYTES : Nat := 32

def QUAD_PK_BYTES : Nat := TRIPLE_PK_BYTES + PK_BYTES
def QUAD_SK_BYTES : Nat := TRIPLE_SK_BYTES + SK_BYTES
def QUAD_CT_BYTES : Nat := TRIPLE_CT_BYTES + CT_BYTES
def QUAD_SEED_BYTES : Nat := TRIPLE_SEED_BYTES + SEED_BYTES

/-- Theorem 57: Suite 5 (Quad-Hybrid) and Suite 6 (Pure HQC-5) key, ciphertext, seed,
    and streaming header sizes are exact. -/
theorem quad_hybrid_sizes_exact :
    QUAD_PK_BYTES = 30357 ∧ QUAD_SK_BYTES = 46352 ∧ QUAD_CT_BYTES = 37717 ∧
    QUAD_SEED_BYTES = 240 ∧
    HEADER_BYTES + QUAD_CT_BYTES + COMMIT_TAG_BYTES = 37757 ∧
    HEADER_BYTES + CT_BYTES + COMMIT_TAG_BYTES = 14461 := by
  decide

-- ===========================================================================
-- 3. Unbiased Rejection Threshold & Division-Free Barrett Reduction
-- ===========================================================================

def REJECTION_THRESHOLD : Nat := (2 ^ 24 / N) * N
def PARAM_N_MU : Nat := 2 ^ 32 / N

/-- Theorem 58: `REJECTION_THRESHOLD = 16772367 = 291 * 57637` is the largest multiple of `N`
    below `2^24`, and `PARAM_N_MU = 74517 = floor(2^32 / 57637)`. -/
theorem hqc_rejection_threshold_exact :
    REJECTION_THRESHOLD = 16772367 ∧
    REJECTION_THRESHOLD % N = 0 ∧
    REJECTION_THRESHOLD < 2 ^ 24 ∧
    2 ^ 24 ≤ REJECTION_THRESHOLD + N ∧
    PARAM_N_MU = 74517 := by
  decide

/-- Division-free Barrett reduction matching `hqc256::barrett_reduce`. -/
def barrettReduce (x : Nat) : Nat :=
  let q := (x * 74517) / 4294967296
  let r := x - q * 57637
  if r < 57637 then r else r - 57637

/-- Theorem 59: For every 24-bit input `x < 2^24`, division-free `barrettReduce x` equals `x % 57637`. -/
theorem hqc_barrett_reduce_exact (x : Nat) (hx : x < 16777216) :
    barrettReduce x = x % 57637 := by
  unfold barrettReduce
  dsimp only
  have h1 : (x * 74517) / 4294967296 ≤ x / 57637 := by omega
  have h2 : x / 57637 ≤ (x * 74517) / 4294967296 + 1 := by omega
  split <;> omega

-- ===========================================================================
-- 4. GF(2^8) Arithmetic mod 0x11B & Primitivity of alpha = 0x03
-- ===========================================================================

/-- Single step of `GF(2^8)` multiplication mod `0x11B`. -/
def gfStep (bit : Nat) (x y acc : Nat) : Nat × Nat :=
  let acc' := if (y / (2 ^ bit)) % 2 == 1 then Nat.xor acc x else acc
  let x2 := (x * 2) % 256
  let x' := if x >= 128 then Nat.xor x2 0x1B else x2
  (x', acc')

/-- Unrolled 8-bit carryless multiplication in `GF(2^8)` mod `0x11B` (zero recursion). -/
def gfMul (a b : Nat) : Nat :=
  let x0 := a % 256
  let y := b % 256
  let (x1, c1) := gfStep 0 x0 y 0
  let (x2, c2) := gfStep 1 x1 y c1
  let (x3, c3) := gfStep 2 x2 y c2
  let (x4, c4) := gfStep 3 x3 y c3
  let (x5, c5) := gfStep 4 x4 y c4
  let (x6, c6) := gfStep 5 x5 y c5
  let (x7, c7) := gfStep 6 x6 y c6
  let (_, c8) := gfStep 7 x7 y c7
  c8

def gfInv (a : Nat) : Nat :=
  let a2 := gfMul a a
  let a3 := gfMul a2 a
  let a4 := gfMul a2 a2
  let a7 := gfMul a4 a3
  let a11 := gfMul a4 a7
  let a15 := gfMul a11 a4
  let a30 := gfMul a15 a15
  let a60 := gfMul a30 a30
  let a120 := gfMul a60 a60
  let a127 := gfMul a120 a7
  gfMul a127 a127

/-- Binary-tree range check over `[lo, lo + 2^d)` (recursion depth `d ≤ 8`). -/
def allPow2 (f : Nat → Bool) : Nat → Nat → Bool
  | 0, lo => f lo
  | d + 1, lo => allPow2 f d lo && allPow2 f d (lo + 2 ^ d)

/-- Unrolled 8-bit square-and-multiply exponentiation `a^e` in `GF(2^8)` (zero recursion). -/
def gfPow8 (a e : Nat) : Nat :=
  let b0 := a % 256
  let r0 := if e % 2 == 1 then b0 else 1
  let b1 := gfMul b0 b0
  let r1 := if (e / 2) % 2 == 1 then gfMul r0 b1 else r0
  let b2 := gfMul b1 b1
  let r2 := if (e / 4) % 2 == 1 then gfMul r1 b2 else r1
  let b3 := gfMul b2 b2
  let r3 := if (e / 8) % 2 == 1 then gfMul r2 b3 else r2
  let b4 := gfMul b3 b3
  let r4 := if (e / 16) % 2 == 1 then gfMul r3 b4 else r3
  let b5 := gfMul b4 b4
  let r5 := if (e / 32) % 2 == 1 then gfMul r4 b5 else r4
  let b6 := gfMul b5 b5
  let r6 := if (e / 64) % 2 == 1 then gfMul r5 b6 else r5
  let b7 := gfMul b6 b6
  if (e / 128) % 2 == 1 then gfMul r6 b7 else r6

/-- Theorem 60: `alpha = 0x03` has exact multiplicative order 255 in `GF(2^8)` mod `0x11B`
    (by Lagrange's theorem on the cyclic group `GF(2^8)*` of order `255 = 3 * 5 * 17`:
    `alpha^255 = 1` and `alpha^85 ≠ 1`, `alpha^51 ≠ 1`, `alpha^15 ≠ 1`). -/
theorem hqc_gf_alpha_primitive_255 :
    gfPow8 3 255 = 1 ∧ gfPow8 3 85 ≠ 1 ∧ gfPow8 3 51 ≠ 1 ∧ gfPow8 3 15 ≠ 1 := by
  decide

/-- Theorem 61: The 11-step addition chain `gfInv` computes the exact multiplicative inverse
    for all 255 nonzero elements of `GF(2^8)` and maps `0` to `0`. -/
theorem hqc_gf_inverse_exact :
    allPow2 (fun a => if a == 0 then gfInv 0 == 0 else gfMul a (gfInv a) == 1) 8 0 = true := by
  decide

-- ===========================================================================
-- 5. Reed-Muller RM(1,7) Exact Minimum Distance (64)
-- ===========================================================================

/-- Constant-depth SWAR popcount for a 32-bit unsigned value. -/
def popcount32 (x : Nat) : Nat :=
  let v1 := x - Nat.land (x / 2) 0x55555555
  let v2 := Nat.land v1 0x33333333 + Nat.land (v1 / 4) 0x33333333
  let v3 := Nat.land (v2 + v2 / 16) 0x0F0F0F0F
  ((v3 * 0x01010101) % 0x100000000) / 0x01000000

def bitMask32 (b : Nat) : Nat :=
  if b % 2 == 1 then 0xFFFFFFFF else 0

def rmEncodeWeight (m : Nat) : Nat :=
  let w0 := Nat.xor (bitMask32 (m / 128))
            (Nat.xor (Nat.land (bitMask32 m) 0x55555555)
            (Nat.xor (Nat.land (bitMask32 (m / 2)) 0x33333333)
            (Nat.xor (Nat.land (bitMask32 (m / 4)) 0x0F0F0F0F)
            (Nat.xor (Nat.land (bitMask32 (m / 8)) 0xFF00FF00)
                     (Nat.land (bitMask32 (m / 16)) 0xFFFF0000)))))
  let w1 := Nat.xor w0 (bitMask32 (m / 32))
  let w3 := Nat.xor w1 (bitMask32 (m / 64))
  let w2 := Nat.xor w3 (bitMask32 (m / 32))
  popcount32 w0 + popcount32 w1 + popcount32 w2 + popcount32 w3

/-- Theorem 62: RM(1,7) encoding is an exact `[128, 8, 64]` linear code: codeword `0x00` has
    weight 0, `0x80` has weight 128, and all other 254 codewords have weight exactly 64. -/
theorem hqc_rm_code_distance :
    allPow2 (fun m =>
      if m == 0 then rmEncodeWeight m == 0
      else if m == 128 then rmEncodeWeight m == 128
      else rmEncodeWeight m == 64) 8 0 = true := by
  decide

-- ===========================================================================
-- 6. Six-Suite Domain Separation
-- ===========================================================================

def ALL_SUITE_DOMAINS : List String :=
  [ "APQW-v1-PURE-KDF", "APQW-v1-HYBRID-KDF", "APQW-v1-TRIPLE-KDF",
    "APQW-v1-FRODO-KDF", "APQW-v1-QUAD-KDF", "APQW-v1-HQC-KDF",
    "APQS-v1-PURE-KDF", "APQS-v1-HYBRID-KDF", "APQS-v1-TRIPLE-KDF",
    "APQS-v1-FRODO-KDF", "APQS-v1-QUAD-KDF", "APQS-v1-HQC-KDF",
    "APQW-v2-PURE-KDF", "APQW-v2-HYBRID-KDF", "APQW-v2-TRIPLE-KDF",
    "APQW-v2-FRODO-KDF", "APQW-v2-QUAD-KDF", "APQW-v2-HQC-KDF",
    "APQW-v1-KEY-COMMIT", "APQS-v1-KEY-COMMIT", "APQW-v2-CMT4",
    "APQW-v1-SEAL-EXPAND", "APQS-v1-SEAL-EXPAND", "APQW-v2-SEAL-EXPAND",
    "APQ-HYBRID-SIG-v1", "APQ-HYBRID-SIG-v1-MLDSA", "APQ-HYBRID-SIG-v1-SLHDSA" ]

def allDistinct : List String → Bool
  | [] => true
  | s :: rest => !(rest.contains s) && allDistinct rest

/-- Theorem 63: All 27 domain-separation strings across Suites 1..=6 (APQW v1, APQS v1,
    APQW v2 CMT-4, and composite hybrid signatures) are pairwise distinct. -/
theorem all_six_suite_kdf_domains_pairwise_distinct : allDistinct ALL_SUITE_DOMAINS = true := by
  decide

end PqcCore.Hqc
