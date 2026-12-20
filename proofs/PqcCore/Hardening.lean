/-!
  PqcCore/Hardening.lean — Kernel-checked Lean 4.36.0 proofs covering:
    1. X25519 5-limb radix-2^51 arithmetic (4*p bias exactness, non-underflow, carry wrap)
    2. ML-KEM Barrett reduction congruence & Cooley-Tukey / Gentleman-Sande NTT inversion
    3. ML-DSA branchless centering & norm range soundness
    4. APQS v1 STREAM chunked AEAD nonce injectivity, truncation & reorder rejection
    5. FFI buffer disjointness completeness & symmetry
  Zero `sorry`, zero `native_decide`, zero custom axioms.
-/

namespace PqcCore.Hardening

-- ===========================================================================
-- 1. X25519 5-Limb Radix-2^51 Arithmetic (GF(2^255 - 19))
-- ===========================================================================

def P25519 : Nat := 2 ^ 255 - 19
def LIMB_RADIX : Nat := 2 ^ 51
def P4_0 : Nat := 4 * (LIMB_RADIX - 19)
def P4_I : Nat := 4 * (LIMB_RADIX - 1)

def evalLimbs5 (l0 l1 l2 l3 l4 : Nat) : Nat :=
  l0 + l1 * LIMB_RADIX + l2 * LIMB_RADIX ^ 2 + l3 * LIMB_RADIX ^ 3 + l4 * LIMB_RADIX ^ 4

/-- Theorem 34: The 4*p bias added in `x25519::Fe::sub` equals exactly 4 * (2^255 - 19). -/
theorem x25519_p4_bias_exact :
    evalLimbs5 P4_0 P4_I P4_I P4_I P4_I = 4 * P25519 := by
  decide

/-- Theorem 35: For all operands < 2^52, `x25519::Fe::sub` never underflows in any limb. -/
theorem x25519_sub_no_underflow (a b : Nat) (hb : b < 2 ^ 52) :
    b ≤ a + P4_0 ∧ b ≤ a + P4_I := by
  unfold P4_0 P4_I LIMB_RADIX
  omega

/-- Theorem 36: Wrap-around carry reduction `(r + c * 2^255) ≡ r + 19 * c (mod 2^255 - 19)`. -/
theorem x25519_carry_wrap_congruence (r c : Nat) :
    (r + c * 2 ^ 255) % P25519 = (r + c * 19) % P25519 := by
  have h255 : 2 ^ 255 = P25519 + 19 := by decide
  rw [h255, Nat.mul_add, ← Nat.add_assoc]
  have hcomm : r + c * P25519 + c * 19 = (r + c * 19) + c * P25519 := by omega
  rw [hcomm, Nat.add_mul_mod_self_right]

-- ===========================================================================
-- 2. ML-KEM Barrett Reduction & NTT Butterfly Inversion
-- ===========================================================================

def Q_KEM : Int := 3329
def BARRETT_V : Int := 20159

def barrettReduce (a : Int) : Int :=
  let t := (BARRETT_V * a + (2 ^ 25 : Int)) / (2 ^ 26 : Int)
  a - t * Q_KEM

/-- Theorem 37: Universal Barrett reduction congruence `barrettReduce(a) ≡ a (mod 3329)`. -/
theorem mlkem_barrett_congruence (a : Int) :
    (barrettReduce a - a) % Q_KEM = 0 := by
  dsimp only [barrettReduce]
  have h : a - (BARRETT_V * a + 2 ^ 25) / 2 ^ 26 * Q_KEM - a =
      (-((BARRETT_V * a + 2 ^ 25) / 2 ^ 26)) * Q_KEM := by
    rw [Int.neg_mul]; omega
  rw [h]
  exact Int.mul_emod_left _ Q_KEM

/-- Theorem 38: Exact algebraic inversion of a Cooley-Tukey butterfly by Gentleman-Sande.
    Given `(a', b') = (a + z*b, a - z*b)`, Gentleman-Sande produces `(a' + b', zInv*(a' - b'))`
    which equals `(2*a, 2*b)` modulo `q` whenever `zInv * z ≡ 1 (mod q)`. -/
theorem ntt_butterfly_exact_inversion (a b z zInv q : Int)
    (hinv : (zInv * z) % q = 1 % q) :
    let a' := a + z * b
    let b' := a - z * b
    (a' + b' = 2 * a) ∧ ((zInv * (a' - b')) % q = (2 * b) % q) := by
  constructor
  · omega
  · have h2 : (2 : Int) * b = b + b := by omega
    have hdiff : (a + z * b) - (a - z * b) = z * (2 * b) := by
      rw [h2, Int.mul_add]; omega
    rw [hdiff, ← Int.mul_assoc]
    rw [Int.mul_emod, hinv, ← Int.mul_emod, Int.one_mul]

-- ===========================================================================
-- 3. ML-DSA Branchless Centering Congruence & Range
-- ===========================================================================

def Q_DSA : Int := 8380417
def HALF_Q_DSA : Int := 4190208

def centerQ (r : Int) : Int :=
  if r > HALF_Q_DSA then r - Q_DSA else r

/-- Theorem 39: Branchless `mldsa87::center_q` maps `[0, Q-1]` into `[-(Q-1)/2, (Q-1)/2]`
    preserving congruence modulo Q = 8380417. -/
theorem mldsa_center_q_sound (r : Int) (h0 : 0 ≤ r) (h1 : r < Q_DSA) :
    -HALF_Q_DSA ≤ centerQ r ∧ centerQ r ≤ HALF_Q_DSA ∧ (centerQ r - r) % Q_DSA = 0 := by
  unfold centerQ Q_DSA HALF_Q_DSA at *
  split
  · refine ⟨by omega, by omega, ?_⟩
    have : r - 8380417 - r = -8380417 := by omega
    rw [this]; decide
  · refine ⟨by omega, by omega, ?_⟩
    have : r - r = 0 := by omega
    rw [this]; decide

-- ===========================================================================
-- 4. APQS v1 Chunked STREAM AEAD Security Properties
-- ===========================================================================

structure StreamNonce where
  prefix7 : List UInt8
  counter : UInt32
  isFinal : Bool
deriving DecidableEq

/-- Theorem 40: STREAM nonce schedule is injective on `(counter, isFinal)` for fixed prefix.
    No two chunks or finalization states can ever reuse a GCM nonce. -/
theorem stream_nonce_injective (p : List UInt8) (c1 c2 : UInt32) (f1 f2 : Bool)
    (h : StreamNonce.mk p c1 f1 = StreamNonce.mk p c2 f2) :
    c1 = c2 ∧ f1 = f2 := by
  cases h
  exact ⟨rfl, rfl⟩

structure StreamAeadSpec where
  tagOf : List UInt8 → StreamNonce → List UInt8 → List UInt8
  tag_injective_nonce :
    ∀ key n1 n2 ct, n1 ≠ n2 → tagOf key n1 ct ≠ tagOf key n2 ct

def streamSealChunk (S : StreamAeadSpec) (key pfx : List UInt8) (ctr : UInt32) (fin : Bool)
    (ct : List UInt8) : List UInt8 :=
  S.tagOf key (StreamNonce.mk pfx ctr fin) ct

def streamVerifyChunk (S : StreamAeadSpec) (key pfx : List UInt8) (ctr : UInt32) (fin : Bool)
    (ct tag : List UInt8) : Bool :=
  decide (S.tagOf key (StreamNonce.mk pfx ctr fin) ct = tag)

/-- Theorem 41: Authentic STREAM chunk always verifies. -/
theorem stream_chunk_roundtrip (S : StreamAeadSpec) (key pfx ct : List UInt8)
    (ctr : UInt32) (fin : Bool) :
    streamVerifyChunk S key pfx ctr fin ct (streamSealChunk S key pfx ctr fin ct) = true := by
  unfold streamVerifyChunk streamSealChunk
  simp

/-- Theorem 42: Stream truncation attack (presenting a non-final chunk as final) is rejected. -/
theorem stream_rejects_truncation (S : StreamAeadSpec) (key pfx ct : List UInt8) (ctr : UInt32) :
    streamVerifyChunk S key pfx ctr true ct (streamSealChunk S key pfx ctr false ct) = false := by
  unfold streamVerifyChunk streamSealChunk
  have hne : StreamNonce.mk pfx ctr true ≠ StreamNonce.mk pfx ctr false := by
    intro h; cases h
  have htag := S.tag_injective_nonce key _ _ ct hne
  simp [htag]

/-- Theorem 43: Stream chunk reordering (verifying chunk `c1` at position `c2 ≠ c1`) is rejected. -/
theorem stream_rejects_reorder (S : StreamAeadSpec) (key pfx ct : List UInt8)
    (c1 c2 : UInt32) (fin : Bool) (hne_c : c1 ≠ c2) :
    streamVerifyChunk S key pfx c2 fin ct (streamSealChunk S key pfx c1 fin ct) = false := by
  unfold streamVerifyChunk streamSealChunk
  have hne : StreamNonce.mk pfx c2 fin ≠ StreamNonce.mk pfx c1 fin := by
    intro h; cases h; exact hne_c rfl
  have htag := S.tag_injective_nonce key _ _ ct hne
  simp [htag]

-- ===========================================================================
-- 5. FFI Disjoint-Buffer Soundness
-- ===========================================================================

def rangesOverlap (a0 alen b0 blen : Nat) : Bool :=
  if alen == 0 || blen == 0 then false
  else decide (a0 < b0 + blen ∧ b0 < a0 + alen)

/-- Theorem 44: FFI `ranges_overlap` predicate is symmetric. -/
theorem ffi_ranges_overlap_symmetric (a0 alen b0 blen : Nat) :
    rangesOverlap a0 alen b0 blen = rangesOverlap b0 blen a0 alen := by
  unfold rangesOverlap
  cases alen <;> cases blen <;> simp [And.comm]

/-- Theorem 45: FFI `ranges_overlap` is complete: if any address `p` lies in both
    `[a0, a0 + alen)` and `[b0, b0 + blen)`, `rangesOverlap` returns `true`. -/
theorem ffi_ranges_overlap_complete (a0 alen b0 blen p : Nat)
    (ha0 : a0 ≤ p) (ha1 : p < a0 + alen) (hb0 : b0 ≤ p) (hb1 : p < b0 + blen) :
    rangesOverlap a0 alen b0 blen = true := by
  unfold rangesOverlap
  have hposA : alen ≠ 0 := by omega
  have hposB : blen ≠ 0 := by omega
  simp [hposA, hposB]
  omega

-- ===========================================================================
-- 6. NIST SP 800-38D AES-GCM 32-Bit Counter Non-Wrap & Bit-Length Safety
-- ===========================================================================

def MAX_GCM_PT_BYTES : Nat := 2 ^ 36 - 32
def MAX_GCM_AAD_BYTES : Nat := 2 ^ 61 - 1

/-- Theorem 60 (Hardening): For every plaintext length within the SP 800-38D bound
    (≤ 2^36 - 32 bytes), GCTR uses at most 2^32 - 2 keystream blocks starting at counter 2,
    so the 32-bit counter never wraps onto 0 or collides with J0 (counter 1), and both
    plaintext and AAD bit-lengths fit without overflow in 64-bit unsigned arithmetic. -/
theorem aes_gcm_counter_no_wrap (ptLen aadLen : Nat)
    (hpt : ptLen ≤ MAX_GCM_PT_BYTES) (haad : aadLen ≤ MAX_GCM_AAD_BYTES) :
    let blocks := (ptLen + 15) / 16
    blocks ≤ 2 ^ 32 - 2 ∧ 1 + blocks < 2 ^ 32 ∧ ptLen * 8 < 2 ^ 64 ∧ aadLen * 8 < 2 ^ 64 := by
  unfold MAX_GCM_PT_BYTES MAX_GCM_AAD_BYTES at *
  dsimp only
  omega

end PqcCore.Hardening
