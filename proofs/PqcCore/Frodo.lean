/-!
  PqcCore/Frodo.lean — Kernel-checked Lean 4.36.0 proofs covering FrodoKEM-1344-SHAKE
  (`src/frodokem1344.rs`) and the four-suite vault key schedule (`src/envelope.rs`):
    1. Parameter-derived key, ciphertext and secret sizes
    2. The error-distribution table: ordering, total probability mass, sampler range
    3. The branch-free comparison used by the sampler
    4. Message encoding: exact noise tolerance and its tightness
    5. 16-bit packing and flattened-matrix indexing
    6. Triple-hybrid sizes and key-derivation domain separation
  Zero `sorry`, zero `native_decide`, zero custom axioms.
-/

namespace PqcCore.Frodo

-- ===========================================================================
-- 1. Parameters and Derived Sizes
-- ===========================================================================

def N : Nat := 1344
def NBAR : Nat := 8
def LOGQ : Nat := 16
def EXTRACTED_BITS : Nat := 4
def Q : Nat := 2 ^ LOGQ

def BYTES_SEED_A : Nat := 16
def BYTES_MU : Nat := (EXTRACTED_BITS * NBAR * NBAR) / 8
def BYTES_SALT : Nat := 64
def BYTES_PKHASH : Nat := 32
def SS_BYTES : Nat := 32

def PK_BYTES : Nat := BYTES_SEED_A + (LOGQ * N * NBAR) / 8
def SK_BYTES : Nat := SS_BYTES + PK_BYTES + 2 * N * NBAR + BYTES_PKHASH
def CT_BYTES : Nat := (LOGQ * N * NBAR) / 8 + (LOGQ * NBAR * NBAR) / 8 + BYTES_SALT

/-- Theorem 46: The byte sizes used throughout the code follow from (n, nbar, log q, B). -/
theorem frodo_sizes_exact :
    PK_BYTES = 21520 ∧ SK_BYTES = 43088 ∧ CT_BYTES = 21696 ∧ BYTES_MU = 32 ∧ Q = 65536 := by
  decide

-- ===========================================================================
-- 2. Error Distribution Table
-- ===========================================================================

/-- `CDF_TABLE` for FrodoKEM-1344 (15-bit cumulative thresholds). -/
def CDF : List Nat := [9142, 23462, 30338, 32361, 32725, 32765, 32767]

def strictlyIncreasing : List Nat → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => decide (a < b) && strictlyIncreasing (b :: rest)

/-- Theorem 47: The table is strictly increasing and ends at 2^15 - 1. -/
theorem frodo_cdf_strictly_increasing_and_saturates :
    strictlyIncreasing CDF = true ∧ CDF.getLast? = some (2 ^ 15 - 1) := by
  decide

def cdfAt (i : Nat) : Nat := CDF.getD i 0

/-- Number of 15-bit inputs the sampler maps to magnitude `k`. -/
def mass (k : Nat) : Nat :=
  if k = 0 then cdfAt 0 + 1
  else if k < 6 then cdfAt k - cdfAt (k - 1)
  else if k = 6 then 2 ^ 15 - 1 - cdfAt 5
  else 0

/-- Theorem 48: The magnitudes 0..6 account for every one of the 2^15 sampler inputs,
    so the table defines a complete probability distribution with no unreachable mass. -/
theorem frodo_cdf_masses_cover_all_inputs :
    mass 0 + mass 1 + mass 2 + mass 3 + mass 4 + mass 5 + mass 6 = 2 ^ 15 := by
  decide

/-- Magnitude produced by `frodo_sample` for a 15-bit input: the number of the first six
    thresholds strictly below it. -/
def sampleMag (prnd : Nat) : Nat :=
  (if 9142 < prnd then 1 else 0) + (if 23462 < prnd then 1 else 0) +
  (if 30338 < prnd then 1 else 0) + (if 32361 < prnd then 1 else 0) +
  (if 32725 < prnd then 1 else 0) + (if 32765 < prnd then 1 else 0)

/-- Theorem 49: For every input the sampled magnitude is at most 6; it is 0 exactly on the
    first threshold interval and 6 exactly above the last used threshold. -/
theorem frodo_sample_magnitude_bounded (prnd : Nat) :
    sampleMag prnd ≤ 6 ∧ (sampleMag prnd = 0 ↔ prnd ≤ 9142) ∧ (sampleMag prnd = 6 ↔ 32765 < prnd) := by
  unfold sampleMag
  repeat' split
  all_goals omega

-- ===========================================================================
-- 3. Branch-Free Comparison
-- ===========================================================================

/-- Theorem 50: For 15-bit `c` and `p`, the top bit of the 16-bit wrapping difference
    `c - p` is 1 exactly when `c < p`. This is the comparison `frodo_sample` uses in place
    of a data-dependent branch. -/
theorem frodo_ct_less_than_exact (c p : Nat) (hc : c < 2 ^ 15) (hp : p < 2 ^ 15) :
    ((c + 2 ^ 16 - p) % 2 ^ 16) / 2 ^ 15 = if c < p then 1 else 0 := by
  split <;> omega

-- ===========================================================================
-- 4. Message Encoding
-- ===========================================================================

/-- Theorem 51: Decoding recovers every 4-bit message nibble `m` whenever the accumulated
    error `e` satisfies -2048 ≤ e < 2048, with all arithmetic modulo q = 2^16. -/
theorem frodo_decode_tolerates_noise (m e : Int)
    (hm0 : 0 ≤ m) (hm1 : m < 16) (he0 : -2048 ≤ e) (he1 : e < 2048) :
    (((m * 4096 + e) % 65536 + 2048) / 4096) % 16 = m := by
  omega

/-- Theorem 52: The bound is tight: an error of exactly +2048 decodes to the next nibble. -/
theorem frodo_decode_margin_tight (m : Int) :
    (((m * 4096 + 2048) % 65536 + 2048) / 4096) % 16 = (m + 1) % 16 := by
  omega

-- ===========================================================================
-- 5. Packing and Matrix Indexing
-- ===========================================================================

/-- Theorem 53: Splitting a 16-bit word into (high byte, low byte) and recombining is exact. -/
theorem frodo_pack_unpack_roundtrip (x : Nat) (h : x < 65536) :
    x / 256 < 256 ∧ x % 256 < 256 ∧ (x / 256) * 256 + x % 256 = x := by
  omega

/-- Theorem 54: Row-major indexing of the n x nbar matrices stays in bounds and never maps
    two different (row, column) pairs to the same element. -/
theorem frodo_matrix_index_in_bounds_and_injective (i k i' k' : Nat)
    (hi : i < 1344) (hk : k < 8) (hk' : k' < 8) :
    i * 8 + k < 1344 * 8 ∧ (i * 8 + k = i' * 8 + k' → i = i' ∧ k = k') := by
  omega

-- ===========================================================================
-- 6. Triple-Hybrid Sizes and Domain Separation
-- ===========================================================================

def X25519_BYTES : Nat := 32
def MLKEM_EK_BYTES : Nat := 1568
def MLKEM_DK_BYTES : Nat := 3168
def MLKEM_CT_BYTES : Nat := 1568
def HEADER_BYTES : Nat := 8
def COMMIT_TAG_BYTES : Nat := 32

def TRIPLE_PK_BYTES : Nat := X25519_BYTES + MLKEM_EK_BYTES + PK_BYTES
def TRIPLE_SK_BYTES : Nat := 2 * X25519_BYTES + MLKEM_DK_BYTES + SK_BYTES
def TRIPLE_CT_BYTES : Nat := X25519_BYTES + MLKEM_CT_BYTES + CT_BYTES

/-- Theorem 55: Suite 3 and Suite 4 key, ciphertext and stream-header sizes. -/
theorem triple_hybrid_sizes_exact :
    TRIPLE_PK_BYTES = 23120 ∧ TRIPLE_SK_BYTES = 46320 ∧ TRIPLE_CT_BYTES = 23296 ∧
    HEADER_BYTES + TRIPLE_CT_BYTES + COMMIT_TAG_BYTES = 23336 ∧
    HEADER_BYTES + CT_BYTES + COMMIT_TAG_BYTES = 21736 := by
  decide

/-- Domain customization strings passed across APQW v1, APQS v1, APQW v2, and Composite Hybrid Signatures. -/
def KDF_DOMAINS : List String :=
  [ "APQW-v1-PURE-KDF", "APQW-v1-HYBRID-KDF", "APQW-v1-TRIPLE-KDF", "APQW-v1-FRODO-KDF",
    "APQS-v1-PURE-KDF", "APQS-v1-HYBRID-KDF", "APQS-v1-TRIPLE-KDF", "APQS-v1-FRODO-KDF",
    "APQW-v2-PURE-KDF", "APQW-v2-HYBRID-KDF", "APQW-v2-TRIPLE-KDF", "APQW-v2-FRODO-KDF",
    "APQW-v1-KEY-COMMIT", "APQS-v1-KEY-COMMIT", "APQW-v2-CMT4",
    "APQW-v1-SEAL-EXPAND", "APQS-v1-SEAL-EXPAND", "APQW-v2-SEAL-EXPAND",
    "APQ-HYBRID-SIG-v1", "APQ-HYBRID-SIG-v1-MLDSA", "APQ-HYBRID-SIG-v1-SLHDSA" ]

def allDistinct : List String → Bool
  | [] => true
  | s :: rest => !(rest.contains s) && allDistinct rest

/-- Theorem 56: Every key-derivation, commitment, randomness-expansion, and hybrid-signature
    domain string is pairwise distinct across all formats and suites. -/
theorem kdf_domains_pairwise_distinct : allDistinct KDF_DOMAINS = true := by
  decide

/-- Composite Hybrid Signature (ML-DSA-87 + SLH-DSA-SHAKE-256s) key and signature sizes. -/
def HYBRID_SIG_PK_BYTES : Nat := 2592 + 64
def HYBRID_SIG_SK_BYTES : Nat := 4896 + 128
def HYBRID_SIG_SIG_BYTES : Nat := 4627 + 29792

theorem hybrid_sig_sizes_exact :
    HYBRID_SIG_PK_BYTES = 2656 ∧ HYBRID_SIG_SK_BYTES = 5024 ∧ HYBRID_SIG_SIG_BYTES = 34419 := by
  decide

end PqcCore.Frodo
