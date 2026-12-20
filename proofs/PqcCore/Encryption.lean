/-
  PqcCore/Encryption.lean
  Formal Lean 4 proofs of:
    1. Constant-time byte selection, equality, and zeroization (`src/ct.rs`).
    2. GCTR / AES-256-GCM encryption-decryption inversion & fail-closed zeroization (`src/aes_gcm.rs`).
    3. Fujisaki-Okamoto IND-CCA2 implicit rejection semantics (`src/mlkem1024.rs`).
    4. Key-committing Authenticated Vault Envelope (Pure-PQ & Hybrid suites, `src/envelope.rs`):
       completeness (round-trip recovery), tamper rejection with zeroization,
       and key-commitment binding soundness.

  Zero `sorry`s, zero external libraries, zero custom axioms.
-/

namespace PqcCore.Encryption

abbrev Byte := BitVec 8
abbrev Bytes := List Byte

-- ===========================================================================
-- 1. Constant-Time Byte Primitives (`src/ct.rs`)
-- ===========================================================================

def ctSelectByte (cond : Bool) (a b : Byte) : Byte :=
  let mask : Byte := if cond then 0xFF#8 else 0x00#8
  (a &&& mask) ||| (b &&& ~~~mask)

theorem allOnes_bit (i : Nat) (hi : i < 8) : (0xFF#8).getLsbD i = true := by
  match i with
  | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 => rfl
  | _ + 8 => omega

theorem ct_select_byte_true (a b : Byte) : ctSelectByte true a b = a := by
  unfold ctSelectByte
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp [hi, allOnes_bit i hi]

theorem ct_select_byte_false (a b : Byte) : ctSelectByte false a b = b := by
  unfold ctSelectByte
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp [hi, allOnes_bit i hi]

def ctSelectBytes (cond : Bool) : Bytes → Bytes → Bytes
  | [], [] => []
  | x :: xs, y :: ys => ctSelectByte cond x y :: ctSelectBytes cond xs ys
  | _, _ => []

theorem ct_select_bytes_true : ∀ (a b : Bytes), a.length = b.length → ctSelectBytes true a b = a
  | [], [], _ => rfl
  | x :: xs, y :: ys, h => by
    simp only [ctSelectBytes, ct_select_byte_true]
    have hlen : xs.length = ys.length := by simpa using h
    rw [ct_select_bytes_true xs ys hlen]

theorem ct_select_bytes_false : ∀ (a b : Bytes), a.length = b.length → ctSelectBytes false a b = b
  | [], [], _ => rfl
  | x :: xs, y :: ys, h => by
    simp only [ctSelectBytes, ct_select_byte_false]
    have hlen : xs.length = ys.length := by simpa using h
    rw [ct_select_bytes_false xs ys hlen]

/-- Constant-time bitwise-OR difference accumulator matching `src/ct.rs::ct_eq`. -/
def ctDiffAcc : Bytes → Bytes → Byte
  | [], [] => 0#8
  | x :: xs, y :: ys => (x ^^^ y) ||| ctDiffAcc xs ys
  | _, _ => 0xFF#8

def ctEq (a b : Bytes) : Bool :=
  a.length == b.length && (ctDiffAcc a b == 0#8)

theorem bitvec_or_eq_zero (x y : Byte) : (x ||| y) = 0#8 ↔ x = 0#8 ∧ y = 0#8 := by
  constructor
  · intro h
    constructor <;> {
      apply BitVec.eq_of_getLsbD_eq
      intro i hi
      have := congrArg (fun v => v.getLsbD i) h
      simp at this
      simp [this]
    }
  · rintro ⟨rfl, rfl⟩; rfl

theorem bitvec_xor_eq_zero (x y : Byte) : (x ^^^ y) = 0#8 ↔ x = y := by
  constructor
  · intro h
    apply BitVec.eq_of_getLsbD_eq
    intro i hi
    have := congrArg (fun v => v.getLsbD i) h
    simp only [BitVec.getLsbD_xor, BitVec.getLsbD_zero] at this
    cases hx : x.getLsbD i <;> cases hy : y.getLsbD i <;> simp_all
  · intro h; subst h; simp

theorem ct_diff_zero_iff : ∀ (a b : Bytes), a.length = b.length → (ctDiffAcc a b = 0#8 ↔ a = b)
  | [], [], _ => by simp [ctDiffAcc]
  | x :: xs, y :: ys, h => by
    have hlen : xs.length = ys.length := by simpa using h
    simp only [ctDiffAcc, bitvec_or_eq_zero, bitvec_xor_eq_zero, ct_diff_zero_iff xs ys hlen, List.cons.injEq]

/-- Universal constant-time equality correctness theorem over ALL arbitrary-length byte strings. -/
theorem ct_eq_iff (a b : Bytes) : ctEq a b = true ↔ a = b := by
  unfold ctEq
  simp only [Bool.and_eq_true, beq_iff_eq]
  constructor
  · rintro ⟨hlen, hdiff⟩
    exact (ct_diff_zero_iff a b hlen).mp hdiff
  · intro h; subst h
    exact ⟨rfl, (ct_diff_zero_iff a a rfl).mpr rfl⟩

def ctZeroize (buf : Bytes) : Bytes := List.replicate buf.length 0#8

theorem ct_zeroize_spec (buf : Bytes) :
    (ctZeroize buf).length = buf.length ∧ ∀ b ∈ ctZeroize buf, b = 0#8 := by
  unfold ctZeroize
  exact ⟨List.length_replicate, fun _ hb => List.eq_of_mem_replicate hb⟩

-- ===========================================================================
-- 2. GCTR / AES-256-GCM Encryption-Decryption Correctness (`src/aes_gcm.rs`)
-- ===========================================================================

def xorStream : Bytes → Bytes → Bytes
  | [], _ => []
  | _, [] => []
  | x :: xs, y :: ys => (x ^^^ y) :: xorStream xs ys

theorem xor_byte_involutive (x k : Byte) : (x ^^^ k) ^^^ k = x := by
  rw [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

/-- Universal GCTR involution theorem: decrypting with the same keystream recovers exact plaintext. -/
theorem xor_stream_involutive : ∀ (pt ks : Bytes), pt.length ≤ ks.length → xorStream (xorStream pt ks) ks = pt
  | [], _, _ => rfl
  | _ :: _, [], h => by simp at h
  | x :: xs, k :: ks, h => by
    simp only [xorStream, xor_byte_involutive]
    have hlen : xs.length ≤ ks.length := by simpa using h
    rw [xor_stream_involutive xs ks hlen]

/-- Abstract parameterized AES-256-GCM model (parameterized over any deterministic GCTR + GHASH oracle). -/
structure GcmSpec where
  keystream : Bytes → Bytes → Nat → Bytes
  keystream_len : ∀ k iv n, (keystream k iv n).length = n
  computeTag : Bytes → Bytes → Bytes → Bytes → Bytes -- (key, iv, aad, ct) -> 16-byte tag

def gcmEncrypt (G : GcmSpec) (key iv aad pt : Bytes) : Bytes × Bytes :=
  let ks := G.keystream key iv pt.length
  let ct := xorStream pt ks
  let tag := G.computeTag key iv aad ct
  (ct, tag)

/-- Encrypt-then-MAC decryption: checks tag in constant time BEFORE releasing plaintext; wipes on failure. -/
def gcmDecrypt (G : GcmSpec) (key iv aad ct tag : Bytes) : Bool × Bytes :=
  let expected := G.computeTag key iv aad ct
  if ctEq expected tag then
    let ks := G.keystream key iv ct.length
    (true, xorStream ct ks)
  else
    (false, ctZeroize ct)

theorem xor_stream_length : ∀ (pt ks : Bytes), pt.length ≤ ks.length → (xorStream pt ks).length = pt.length
  | [], _, _ => rfl
  | _ :: _, [], h => by simp at h
  | _ :: xs, _ :: ks, h => by
    simp only [xorStream, List.length_cons]
    have hlen : xs.length ≤ ks.length := by simpa using h
    rw [xor_stream_length xs ks hlen]

/-- AES-256-GCM Completeness Theorem: valid encryption always decrypts to exact plaintext. -/
theorem gcm_encrypt_decrypt_roundtrip (G : GcmSpec) (key iv aad pt : Bytes) :
    let (ct, tag) := gcmEncrypt G key iv aad pt
    gcmDecrypt G key iv aad ct tag = (true, pt) := by
  unfold gcmEncrypt gcmDecrypt
  dsimp only
  have htag : ctEq (G.computeTag key iv aad (xorStream pt (G.keystream key iv pt.length)))
                   (G.computeTag key iv aad (xorStream pt (G.keystream key iv pt.length))) = true :=
    (ct_eq_iff _ _).mpr rfl
  rw [htag]
  simp only [↓reduceIte]
  have hklen : pt.length ≤ (G.keystream key iv pt.length).length := by rw [G.keystream_len]; exact Nat.le_refl _
  have hclen : (xorStream pt (G.keystream key iv pt.length)).length = pt.length :=
    xor_stream_length pt _ hklen
  rw [hclen, xor_stream_involutive pt _ hklen]

/-- AES-256-GCM Tamper Fail-Closed Theorem: any tag mismatch fails and wipes plaintext buffer to all zeros. -/
theorem gcm_decrypt_rejects_bad_tag (G : GcmSpec) (key iv aad ct tag : Bytes)
    (hbad : tag ≠ G.computeTag key iv aad ct) :
    gcmDecrypt G key iv aad ct tag = (false, ctZeroize ct) := by
  unfold gcmDecrypt
  dsimp only
  have hneq : ctEq (G.computeTag key iv aad ct) tag = false := by
    cases h : ctEq (G.computeTag key iv aad ct) tag
    · rfl
    · exfalso; exact hbad ((ct_eq_iff _ _).mp h).symm
  rw [hneq]
  rfl

-- ===========================================================================
-- 3. Fujisaki-Okamoto Implicit Rejection (`src/mlkem1024.rs`)
-- ===========================================================================

def foImplicitReject (ct cPrime kPrime kBar : Bytes) : Bytes :=
  ctSelectBytes (ctEq ct cPrime) kPrime kBar

theorem fo_valid_ciphertext_returns_k_prime (ct kPrime kBar : Bytes) (hl : kPrime.length = kBar.length) :
    foImplicitReject ct ct kPrime kBar = kPrime := by
  unfold foImplicitReject
  rw [(ct_eq_iff ct ct).mpr rfl]
  exact ct_select_bytes_true kPrime kBar hl

theorem fo_tampered_ciphertext_returns_k_bar (ct cPrime kPrime kBar : Bytes)
    (hne : ct ≠ cPrime) (hl : kPrime.length = kBar.length) :
    foImplicitReject ct cPrime kPrime kBar = kBar := by
  unfold foImplicitReject
  have hfalse : ctEq ct cPrime = false := by
    cases h : ctEq ct cPrime
    · rfl
    · exfalso; exact hne ((ct_eq_iff ct cPrime).mp h)
  rw [hfalse]
  exact ct_select_bytes_false kPrime kBar hl

-- ===========================================================================
-- 4. Key-Committing Authenticated Post-Quantum Vault (`src/envelope.rs`)
-- ===========================================================================

structure VaultEnv where
  magic : Bytes
  version : Byte
  suite : Byte
  kemCt : Bytes
  aeadCt : Bytes
  gcmTag : Bytes
  commitTag : Bytes
  deriving DecidableEq

structure VaultSpec where
  gcm : GcmSpec
  kdf : Byte → Bytes → Bytes → Bytes × Bytes × Bytes -- (suite, ss, kemCt) -> (aesKey, gcmIv, commitKey)
  commitMac : Bytes → Bytes → Bytes → Bytes → Bytes -- (commitKey, kemCt, gcmTag, aad) -> 32-byte tag

def APQW_MAGIC : Bytes := [0x41#8, 0x50#8, 0x51#8, 0x57#8]

def vaultSeal (V : VaultSpec) (suite : Byte) (ss kemCt pt aad : Bytes) : VaultEnv :=
  let (aesKey, gcmIv, commitKey) := V.kdf suite ss kemCt
  let (aeadCt, gcmTag) := gcmEncrypt V.gcm aesKey gcmIv aad pt
  let commitTag := V.commitMac commitKey kemCt gcmTag aad
  { magic := APQW_MAGIC, version := 1#8, suite := suite,
    kemCt := kemCt, aeadCt := aeadCt, gcmTag := gcmTag, commitTag := commitTag }

def vaultOpen (V : VaultSpec) (expectedSuite : Byte) (ss : Bytes) (env : VaultEnv) (aad : Bytes) : Bool × Bytes :=
  if !(ctEq env.magic APQW_MAGIC && (env.version == 1#8) && (env.suite == expectedSuite)) then
    (false, ctZeroize env.aeadCt)
  else
    let (aesKey, gcmIv, commitKey) := V.kdf expectedSuite ss env.kemCt
    let expectedCommit := V.commitMac commitKey env.kemCt env.gcmTag aad
    if !ctEq expectedCommit env.commitTag then
      (false, ctZeroize env.aeadCt)
    else
      gcmDecrypt V.gcm aesKey gcmIv aad env.aeadCt env.gcmTag

/-- Vault Completeness Theorem: valid KEM shared secret always recovers exact plaintext (Pure-PQ & Hybrid). -/
theorem vault_seal_open_roundtrip (V : VaultSpec) (suite : Byte) (ss kemCt pt aad : Bytes) :
    vaultOpen V suite ss (vaultSeal V suite ss kemCt pt aad) aad = (true, pt) := by
  unfold vaultSeal vaultOpen
  dsimp only
  have hmag : ctEq APQW_MAGIC APQW_MAGIC = true := (ct_eq_iff _ _).mpr rfl
  have hcom : ctEq (V.commitMac (V.kdf suite ss kemCt).2.2 kemCt
                     (gcmEncrypt V.gcm (V.kdf suite ss kemCt).1 (V.kdf suite ss kemCt).2.1 aad pt).2 aad)
                   (V.commitMac (V.kdf suite ss kemCt).2.2 kemCt
                     (gcmEncrypt V.gcm (V.kdf suite ss kemCt).1 (V.kdf suite ss kemCt).2.1 aad pt).2 aad) = true :=
    (ct_eq_iff _ _).mpr rfl
  simp only [hmag, beq_self_eq_true, Bool.and_self, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hcom]
  exact gcm_encrypt_decrypt_roundtrip V.gcm (V.kdf suite ss kemCt).1 (V.kdf suite ss kemCt).2.1 aad pt

/-- Vault Suite-Confusion Resistance: opening with wrong suite fails closed and wipes output. -/
theorem vault_rejects_suite_mismatch (V : VaultSpec) (s1 s2 : Byte) (ss : Bytes) (env : VaultEnv) (aad : Bytes)
    (hsuite : env.suite = s1) (hne : s1 ≠ s2) :
    vaultOpen V s2 ss env aad = (false, ctZeroize env.aeadCt) := by
  unfold vaultOpen
  have hbeq : (env.suite == s2) = false := by
    rw [hsuite]; exact beq_false_of_ne hne
  simp [hbeq]

/-- Vault Key-Commitment Tamper Resistance: any tampered commitment tag fails closed before decryption. -/
theorem vault_rejects_commit_tamper (V : VaultSpec) (suite : Byte) (ss : Bytes) (env : VaultEnv) (aad : Bytes)
    (hbad : env.commitTag ≠ V.commitMac (V.kdf suite ss env.kemCt).2.2 env.kemCt env.gcmTag aad) :
    vaultOpen V suite ss env aad = (false, ctZeroize env.aeadCt) := by
  unfold vaultOpen
  by_cases hhdr : (ctEq env.magic APQW_MAGIC && (env.version == 1#8) && (env.suite == suite)) = true
  · simp only [hhdr, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hneq : ctEq (V.commitMac (V.kdf suite ss env.kemCt).2.2 env.kemCt env.gcmTag aad) env.commitTag = false := by
      cases h : ctEq (V.commitMac (V.kdf suite ss env.kemCt).2.2 env.kemCt env.gcmTag aad) env.commitTag
      · rfl
      · exfalso; exact hbad ((ct_eq_iff _ _).mp h).symm
    simp [hneq]
  · simp [hhdr]

/--
  Vault Key-Commitment Soundness (Defeats Invisible-Salamander Multi-Key Attacks):
  Under injectivity (collision resistance) of `V.commitMac` in `commitKey`,
  if a single envelope opens validly under two shared secrets `ss1` and `ss2`,
  their derived commitment keys MUST be identical.
-/
theorem vault_key_commitment_binding (V : VaultSpec) (suite : Byte) (ss1 ss2 : Bytes)
    (env : VaultEnv) (aad : Bytes)
    (hCR : ∀ k1 k2, V.commitMac k1 env.kemCt env.gcmTag aad =
                    V.commitMac k2 env.kemCt env.gcmTag aad → k1 = k2)
    (h1 : (vaultOpen V suite ss1 env aad).1 = true)
    (h2 : (vaultOpen V suite ss2 env aad).1 = true) :
    (V.kdf suite ss1 env.kemCt).2.2 = (V.kdf suite ss2 env.kemCt).2.2 := by
  unfold vaultOpen at h1 h2
  dsimp only at h1 h2
  by_cases hhdr : (ctEq env.magic APQW_MAGIC && (env.version == 1#8) && (env.suite == suite)) = true
  · simp only [hhdr, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h1 h2
    have hc1 : ctEq (V.commitMac (V.kdf suite ss1 env.kemCt).2.2 env.kemCt env.gcmTag aad) env.commitTag = true := by
      cases h : ctEq (V.commitMac (V.kdf suite ss1 env.kemCt).2.2 env.kemCt env.gcmTag aad) env.commitTag
      · simp [h] at h1
      · rfl
    have hc2 : ctEq (V.commitMac (V.kdf suite ss2 env.kemCt).2.2 env.kemCt env.gcmTag aad) env.commitTag = true := by
      cases h : ctEq (V.commitMac (V.kdf suite ss2 env.kemCt).2.2 env.kemCt env.gcmTag aad) env.commitTag
      · simp [h] at h2
      · rfl
    have heq1 := (ct_eq_iff _ _).mp hc1
    have heq2 := (ct_eq_iff _ _).mp hc2
    exact hCR _ _ (heq1.trans heq2.symm)
  · simp [hhdr] at h1

-- ===========================================================================
-- 5. APQW v2 Full CMT-4 Binding & Composite Hybrid Signature Soundness
-- ===========================================================================

structure VaultV2Spec where
  gcm : GcmSpec
  kdf : Byte → Bytes → Bytes → Bytes × Bytes × Bytes
  cmt4Mac : Bytes → Bytes → Bytes → Bytes → Bytes → Bytes -- (commitKey, kemCt, aad, aeadCt, gcmTag) -> 32-byte tag

def vaultOpenV2 (V : VaultV2Spec) (expectedSuite : Byte) (ss : Bytes) (env : VaultEnv) (aad : Bytes) : Bool × Bytes :=
  if !(ctEq env.magic APQW_MAGIC && (env.version == 2#8) && (env.suite == expectedSuite)) then
    (false, ctZeroize env.aeadCt)
  else
    let (aesKey, gcmIv, commitKey) := V.kdf expectedSuite ss env.kemCt
    let expectedCommit := V.cmt4Mac commitKey env.kemCt aad env.aeadCt env.gcmTag
    if !ctEq expectedCommit env.commitTag then
      (false, ctZeroize env.aeadCt)
    else
      gcmDecrypt V.gcm aesKey gcmIv aad env.aeadCt env.gcmTag

/--
  APQW v2 Full CMT-4 Binding Soundness:
  Under collision resistance of `cmt4Mac` across `(commitKey, aad, aeadCt, gcmTag)`,
  any two valid v2 openings producing the same `commitTag` for the same `kemCt` MUST agree
  on ALL FOUR committed components `(commitKey, aad, aeadCt, gcmTag)` — closing
  malicious-sender GHASH equivocation as well as multi-key attacks.
-/
theorem vault_v2_cmt4_binding (V : VaultV2Spec) (suite : Byte) (ss1 ss2 : Bytes)
    (env1 env2 : VaultEnv) (aad1 aad2 : Bytes)
    (hkem : env1.kemCt = env2.kemCt)
    (htag : env1.commitTag = env2.commitTag)
    (hCR : ∀ k1 a1 c1 g1 k2 a2 c2 g2,
      V.cmt4Mac k1 env1.kemCt a1 c1 g1 = V.cmt4Mac k2 env1.kemCt a2 c2 g2 →
      k1 = k2 ∧ a1 = a2 ∧ c1 = c2 ∧ g1 = g2)
    (h1 : (vaultOpenV2 V suite ss1 env1 aad1).1 = true)
    (h2 : (vaultOpenV2 V suite ss2 env2 aad2).1 = true) :
    (V.kdf suite ss1 env1.kemCt).2.2 = (V.kdf suite ss2 env2.kemCt).2.2 ∧
    aad1 = aad2 ∧ env1.aeadCt = env2.aeadCt ∧ env1.gcmTag = env2.gcmTag := by
  unfold vaultOpenV2 at h1 h2
  dsimp only at h1 h2
  by_cases hhdr1 : (ctEq env1.magic APQW_MAGIC && (env1.version == 2#8) && (env1.suite == suite)) = true
  · by_cases hhdr2 : (ctEq env2.magic APQW_MAGIC && (env2.version == 2#8) && (env2.suite == suite)) = true
    · simp only [hhdr1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h1
      simp only [hhdr2, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h2
      have hc1 : ctEq (V.cmt4Mac (V.kdf suite ss1 env1.kemCt).2.2 env1.kemCt aad1 env1.aeadCt env1.gcmTag) env1.commitTag = true := by
        cases h : ctEq (V.cmt4Mac (V.kdf suite ss1 env1.kemCt).2.2 env1.kemCt aad1 env1.aeadCt env1.gcmTag) env1.commitTag
        · simp [h] at h1
        · rfl
      have hc2 : ctEq (V.cmt4Mac (V.kdf suite ss2 env2.kemCt).2.2 env2.kemCt aad2 env2.aeadCt env2.gcmTag) env2.commitTag = true := by
        cases h : ctEq (V.cmt4Mac (V.kdf suite ss2 env2.kemCt).2.2 env2.kemCt aad2 env2.aeadCt env2.gcmTag) env2.commitTag
        · simp [h] at h2
        · rfl
      have heq1 := (ct_eq_iff _ _).mp hc1
      have heq2 := (ct_eq_iff _ _).mp hc2
      rw [← hkem] at heq2 ⊢
      rw [← htag] at heq2
      exact hCR _ _ _ _ _ _ _ _ (heq1.trans heq2.symm)
    · simp [hhdr2] at h2
  · simp [hhdr1] at h1

/-- Composite Hybrid Signature verification (ML-DSA-87 + SLH-DSA-SHAKE-256s):
    accepts iff BOTH component verifiers accept the public-key-bound composite digest. -/
def hybridSigVerify (verifyMldsa verifySlhdsa : Bytes → Bytes → Bytes → Bool)
    (digest : Bytes → Bytes → Bytes → Bytes → Bytes)
    (pkM pkS msg ctx sigM sigS : Bytes) : Bool :=
  let mComp := digest pkM pkS ctx msg
  verifyMldsa pkM mComp sigM && verifySlhdsa pkS mComp sigS

theorem hybrid_sig_requires_both_components
    (verifyMldsa verifySlhdsa : Bytes → Bytes → Bytes → Bool)
    (digest : Bytes → Bytes → Bytes → Bytes → Bytes)
    (pkM pkS msg ctx sigM sigS : Bytes) :
    hybridSigVerify verifyMldsa verifySlhdsa digest pkM pkS msg ctx sigM sigS = true ↔
    verifyMldsa pkM (digest pkM pkS ctx msg) sigM = true ∧
    verifySlhdsa pkS (digest pkM pkS ctx msg) sigS = true := by
  simp [hybridSigVerify]

end PqcCore.Encryption
