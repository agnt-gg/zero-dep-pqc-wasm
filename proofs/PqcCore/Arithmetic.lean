/-
  PqcCore/Arithmetic.lean
  Formal Lean 4 proofs of ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204)
  field arithmetic, primality, cyclotomic NTT roots, Montgomery reduction,
  division-free Compress/Decompress, Power2Round, Decompose, and the
  fundamental LWE/ML-KEM decryption correctness margin theorem.

  Zero `sorry`s, zero external libraries, zero custom axioms.
-/

namespace PqcCore.Arithmetic

-- ===========================================================================
-- Helpers: Modular exponentiation & O(log N)-depth binary range verification
-- ===========================================================================

def powModFast (base exp m : Nat) : Nat :=
  let rec go (fuel b e acc : Nat) : Nat :=
    match fuel with
    | 0 => acc
    | f + 1 =>
      if e == 0 then acc
      else
        let acc' := if e % 2 == 1 then (acc * b) % m else acc
        go f ((b * b) % m) (e / 2) acc'
  go 64 (base % m) exp (1 % m)

/-- Binary divide-and-conquer range checker (depth = log2(len), zero recursion-depth blowup). -/
def checkTree (p : Nat → Bool) (lo : Nat) (depth : Nat) : Bool :=
  match depth with
  | 0 => p lo
  | d + 1 => checkTree p lo d && checkTree p (lo + (1 <<< d)) d

theorem checkTree_sound (p : Nat → Bool) (lo depth : Nat) :
    checkTree p lo depth = true → ∀ x, lo ≤ x → x < lo + (1 <<< depth) → p x = true := by
  induction depth generalizing lo with
  | zero =>
    intro h x hx1 hx2
    have hpow : (1 <<< 0) = 1 := rfl
    rw [hpow] at hx2
    have : x = lo := by omega
    subst this
    exact h
  | succ d ih =>
    intro h x hx1 hx2
    unfold checkTree at h
    simp only [Bool.and_eq_true] at h
    have hpow : (1 <<< (d + 1)) = (1 <<< d) + (1 <<< d) := by
      simp only [Nat.shiftLeft_eq]
      rw [Nat.pow_succ]
      omega
    rw [hpow] at hx2
    by_cases hlt : x < lo + (1 <<< d)
    · exact ih lo h.1 x hx1 hlt
    · exact ih (lo + (1 <<< d)) h.2 x (by omega) (by omega)

-- ===========================================================================
-- 1. FIPS 203 ML-KEM-1024 (q = 3329, zeta = 17)
-- ===========================================================================

def Q_KEM : Int := 3329
def Q_KEM_NAT : Nat := 3329
def QINV_KEM : Int := -3327
def R_KEM : Int := 65536 -- 2^16
def COMPRESS_MUL : Nat := 10321341 -- ceil(2^35 / 3329)

theorem mlkem_q_form : Q_KEM_NAT = 13 * 256 + 1 := by decide

/-- q = 3329 is prime: no divisor d in [2, 58] (and 59^2 = 3481 > 3329). -/
theorem mlkem_q_prime : ∀ d : Nat, 2 ≤ d → d * d ≤ 3329 → 3329 % d ≠ 0 := by
  have htree : checkTree (fun d => d < 2 || d > 58 || (3329 % d != 0)) 0 6 = true := by decide
  intro d hd2 hsq
  have hd58 : d ≤ 58 := by
    by_cases h : d ≤ 58
    · exact h
    · have h59 : 59 ≤ d := by omega
      have hmul : 59 * 59 ≤ d * d := Nat.mul_le_mul h59 h59
      omega
  have hp := checkTree_sound (fun d => d < 2 || d > 58 || (3329 % d != 0)) 0 6 htree d (by omega) (by omega)
  simp only [Bool.or_eq_true, decide_eq_true_eq, bne_iff_ne, ne_eq] at hp
  rcases hp with (h1 | h2) | h3
  · omega
  · omega
  · exact h3

/-- 17 is an exact primitive 256th root of unity modulo 3329: 17^128 ≡ -1 (mod 3329). -/
theorem mlkem_zeta_primitive_256 :
    powModFast 17 128 3329 = 3328 ∧ powModFast 17 256 3329 = 1 := by
  decide

/-- Universal ML-KEM Montgomery reduction theorem for ALL integers `a : Int`. -/
def mlkemMontReduce (a : Int) : Int :=
  let t := (a * QINV_KEM) % R_KEM
  (a - t * Q_KEM) / R_KEM

theorem mlkem_qinv_identity : Q_KEM * QINV_KEM = -169 * R_KEM + 1 := by
  decide

theorem mlkem_montgomery_exact_divisibility (a : Int) :
    (a - ((a * QINV_KEM) % R_KEM) * Q_KEM) % R_KEM = 0 := by
  have hq : Q_KEM * QINV_KEM = -169 * R_KEM + 1 := mlkem_qinv_identity
  have hmod : ((a * QINV_KEM) % R_KEM * Q_KEM) % R_KEM = a % R_KEM := by
    calc
      ((a * QINV_KEM) % R_KEM * Q_KEM) % R_KEM
          = ((a * QINV_KEM) * Q_KEM) % R_KEM := by rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
      _   = (a * (Q_KEM * QINV_KEM)) % R_KEM := by rw [Int.mul_assoc, Int.mul_comm QINV_KEM Q_KEM]
      _   = (a * (-169 * R_KEM + 1)) % R_KEM := by rw [hq]
      _   = (a + (a * -169) * R_KEM) % R_KEM := by
              rw [Int.mul_add, Int.mul_one, Int.add_comm, Int.mul_assoc]
      _   = a % R_KEM := Int.add_mul_emod_self_right a (a * -169) R_KEM
  rw [Int.sub_emod, hmod, Int.sub_self, Int.zero_emod]

/-- Universal Montgomery Congruence: for ALL `a : Int`, `montReduce(a) * 2^16 ≡ a (mod 3329)`. -/
theorem mlkem_montgomery_congruence (a : Int) :
    (mlkemMontReduce a * R_KEM) % Q_KEM = a % Q_KEM := by
  unfold mlkemMontReduce
  have hdiv : (a - ((a * QINV_KEM) % R_KEM) * Q_KEM) % R_KEM = 0 :=
    mlkem_montgomery_exact_divisibility a
  have hmul : (a - ((a * QINV_KEM) % R_KEM) * Q_KEM) / R_KEM * R_KEM =
              a - ((a * QINV_KEM) % R_KEM) * Q_KEM := by
    have h := Int.ediv_mul_add_emod (a - ((a * QINV_KEM) % R_KEM) * Q_KEM) R_KEM
    rw [hdiv, Int.add_zero] at h
    exact h
  rw [hmul]
  have hsub : a - ((a * QINV_KEM) % R_KEM) * Q_KEM = a + (-((a * QINV_KEM) % R_KEM)) * Q_KEM := by
    rw [Int.sub_eq_add_neg, Int.neg_mul]
  rw [hsub]
  exact Int.add_mul_emod_self_right a (-((a * QINV_KEM) % R_KEM)) Q_KEM

/-- Exact inverse-NTT scaling factor: 128 * INV_N_MONT (512) == 2^16 (mod 3329). -/
theorem mlkem_inv_n_mont_exact : (128 * 512) % 3329 = 65536 % 3329 := by
  decide

/-- Exact integer Compress_d and division-free multiply-shift Compress_d. -/
def compressExact (x d : Nat) : Nat :=
  (((x <<< d) + 1664) / 3329) % (1 <<< d)

def compressDivFree (x d : Nat) : Nat :=
  ((((x <<< d) + 1664) * COMPRESS_MUL) >>> 35) % (1 <<< d)

def decompressD (y d : Nat) : Nat :=
  (y * 3329 + (1 <<< (d - 1))) >>> d

/-- Division-free `compress_d` in `src/mlkem1024.rs` equals exact rounding for ALL x in [0, 3328] and d in {1, 5, 11}. -/
theorem mlkem_compress_divfree_exact_d1 : ∀ x, x < 3329 → compressDivFree x 1 = compressExact x 1 := by
  have h : checkTree (fun x => x ≥ 3329 || (compressDivFree x 1 == compressExact x 1)) 0 12 = true := by decide
  intro x hx
  have hp := checkTree_sound (fun x => x ≥ 3329 || (compressDivFree x 1 == compressExact x 1)) 0 12 h x (by omega) (by omega)
  simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at hp
  rcases hp with hge | heq
  · omega
  · exact heq

theorem mlkem_compress_divfree_exact_d5 : ∀ x, x < 3329 → compressDivFree x 5 = compressExact x 5 := by
  have h : checkTree (fun x => x ≥ 3329 || (compressDivFree x 5 == compressExact x 5)) 0 12 = true := by decide
  intro x hx
  have hp := checkTree_sound (fun x => x ≥ 3329 || (compressDivFree x 5 == compressExact x 5)) 0 12 h x (by omega) (by omega)
  simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at hp
  rcases hp with hge | heq
  · omega
  · exact heq

theorem mlkem_compress_divfree_exact_d11 : ∀ x, x < 3329 → compressDivFree x 11 = compressExact x 11 := by
  have h : checkTree (fun x => x ≥ 3329 || (compressDivFree x 11 == compressExact x 11)) 0 12 = true := by decide
  intro x hx
  have hp := checkTree_sound (fun x => x ≥ 3329 || (compressDivFree x 11 == compressExact x 11)) 0 12 h x (by omega) (by omega)
  simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at hp
  rcases hp with hge | heq
  · omega
  · exact heq

/--
  FUNDAMENTAL LWE / ML-KEM DECRYPTION CORRECTNESS THEOREM:
  For EVERY message bit `m ∈ {0, 1}` and EVERY bounded decryption noise `e` with `|e| ≤ 831 < q/4`,
  `compressDivFree ((decompress_1(m) + e) mod 3329) 1 = m`.
-/
theorem mlkem_decryption_noise_margin_correct :
    ∀ (m : Nat), m < 2 →
    ∀ (e : Int), -831 ≤ e → e ≤ 831 →
      compressDivFree (Int.toNat (((decompressD m 1 : Int) + e) % 3329)) 1 = m := by
  let pred : Nat → Bool := fun idx =>
    idx > 1662 ||
      (let eMod := (idx + 3329 - 831) % 3329
       (compressDivFree ((decompressD 0 1 + eMod) % 3329) 1 == 0) &&
       (compressDivFree ((decompressD 1 1 + eMod) % 3329) 1 == 1))
  have hall : checkTree pred 0 11 = true := by decide
  intro m hm e he1 he2
  let idx : Nat := Int.toNat (e + 831)
  have hidx : idx ≤ 1662 := by omega
  have hp := checkTree_sound pred 0 11 hall idx (by omega) (by omega)
  dsimp only [pred] at hp
  simp only [Bool.or_eq_true, decide_eq_true_eq, Bool.and_eq_true, beq_iff_eq] at hp
  have hpair : compressDivFree ((decompressD 0 1 + (idx + 3329 - 831) % 3329) % 3329) 1 = 0 ∧
               compressDivFree ((decompressD 1 1 + (idx + 3329 - 831) % 3329) % 3329) 1 = 1 := by
    rcases hp with hgt | hok
    · omega
    · exact hok
  have hm_cases : m = 0 ∨ m = 1 := by omega
  rcases hm_cases with rfl | rfl
  · have harg : Int.toNat (((decompressD 0 1 : Int) + e) % 3329) =
                (decompressD 0 1 + (idx + 3329 - 831) % 3329) % 3329 := by
      simp only [decompressD, idx]; omega
    rw [harg]; exact hpair.1
  · have harg : Int.toNat (((decompressD 1 1 : Int) + e) % 3329) =
                (decompressD 1 1 + (idx + 3329 - 831) % 3329) % 3329 := by
      simp only [decompressD, idx]; omega
    rw [harg]; exact hpair.2

-- ===========================================================================
-- 2. FIPS 204 ML-DSA-87 (q = 8380417, zeta = 1753, d = 13, gamma2 = 261888)
-- ===========================================================================

def Q_DSA : Int := 8380417
def Q_DSA_NAT : Nat := 8380417
def QINV_DSA : Int := 58728449
def R_DSA : Int := 4294967296 -- 2^32
def GAMMA2_DSA : Int := 261888

theorem mldsa_q_form : Q_DSA_NAT = 2 ^ 23 - 2 ^ 13 + 1 := by decide

/-- q = 8380417 is prime: no divisor d in [2, 2895] (and 2896^2 = 8,386,816 > 8,380,417). -/
theorem mldsa_q_prime : ∀ d : Nat, 2 ≤ d → d * d ≤ 8380417 → 8380417 % d ≠ 0 := by
  have htree : checkTree (fun d => d < 2 || d > 2895 || (8380417 % d != 0)) 0 12 = true := by decide
  intro d hd2 hsq
  have hd2895 : d ≤ 2895 := by
    by_cases h : d ≤ 2895
    · exact h
    · have h2896 : 2896 ≤ d := by omega
      have hmul : 2896 * 2896 ≤ d * d := Nat.mul_le_mul h2896 h2896
      omega
  have hp := checkTree_sound (fun d => d < 2 || d > 2895 || (8380417 % d != 0)) 0 12 htree d (by omega) (by omega)
  simp only [Bool.or_eq_true, decide_eq_true_eq, bne_iff_ne, ne_eq] at hp
  rcases hp with (h1 | h2) | h3
  · omega
  · omega
  · exact h3

/-- 1753 is an exact primitive 512th root of unity modulo 8380417: 1753^256 ≡ -1 (mod 8380417). -/
theorem mldsa_zeta_primitive_512 :
    powModFast 1753 256 8380417 = 8380416 ∧ powModFast 1753 512 8380417 = 1 := by
  decide

theorem mldsa_inv_n_exact : (256 * 8347681) % 8380417 = 1 := by
  decide

/-- Universal ML-DSA Montgomery reduction theorem for ALL integers `a : Int`. -/
def mldsaMontReduce (a : Int) : Int :=
  let t := (a * QINV_DSA) % R_DSA
  (a - t * Q_DSA) / R_DSA

theorem mldsa_qinv_identity : Q_DSA * QINV_DSA = 114592 * R_DSA + 1 := by
  decide

theorem mldsa_montgomery_exact_divisibility (a : Int) :
    (a - ((a * QINV_DSA) % R_DSA) * Q_DSA) % R_DSA = 0 := by
  have hq : Q_DSA * QINV_DSA = 114592 * R_DSA + 1 := mldsa_qinv_identity
  have hmod : ((a * QINV_DSA) % R_DSA * Q_DSA) % R_DSA = a % R_DSA := by
    calc
      ((a * QINV_DSA) % R_DSA * Q_DSA) % R_DSA
          = ((a * QINV_DSA) * Q_DSA) % R_DSA := by rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
      _   = (a * (Q_DSA * QINV_DSA)) % R_DSA := by rw [Int.mul_assoc, Int.mul_comm QINV_DSA Q_DSA]
      _   = (a * (114592 * R_DSA + 1)) % R_DSA := by rw [hq]
      _   = (a + (a * 114592) * R_DSA) % R_DSA := by
              rw [Int.mul_add, Int.mul_one, Int.add_comm, Int.mul_assoc]
      _   = a % R_DSA := Int.add_mul_emod_self_right a (a * 114592) R_DSA
  rw [Int.sub_emod, hmod, Int.sub_self, Int.zero_emod]

/-- Universal ML-DSA Montgomery Congruence: for ALL `a : Int`, `montReduce(a) * 2^32 ≡ a (mod 8380417)`. -/
theorem mldsa_montgomery_congruence (a : Int) :
    (mldsaMontReduce a * R_DSA) % Q_DSA = a % Q_DSA := by
  unfold mldsaMontReduce
  have hdiv : (a - ((a * QINV_DSA) % R_DSA) * Q_DSA) % R_DSA = 0 :=
    mldsa_montgomery_exact_divisibility a
  have hmul : (a - ((a * QINV_DSA) % R_DSA) * Q_DSA) / R_DSA * R_DSA =
              a - ((a * QINV_DSA) % R_DSA) * Q_DSA := by
    have h := Int.ediv_mul_add_emod (a - ((a * QINV_DSA) % R_DSA) * Q_DSA) R_DSA
    rw [hdiv, Int.add_zero] at h
    exact h
  rw [hmul]
  have hsub : a - ((a * QINV_DSA) % R_DSA) * Q_DSA = a + (-((a * QINV_DSA) % R_DSA)) * Q_DSA := by
    rw [Int.sub_eq_add_neg, Int.neg_mul]
  rw [hsub]
  exact Int.add_mul_emod_self_right a (-((a * QINV_DSA) % R_DSA)) Q_DSA

/-- Universal FIPS 204 Algorithm 35 Power2Round reconstruction & centered bound theorem. -/
def power2Round (r : Int) : Int × Int :=
  let r1 := (r + 4095) / 8192
  let r0 := r - r1 * 8192
  (r1, r0)

theorem mldsa_power2round_exact (r : Int) (h0 : 0 ≤ r) (h1 : r < Q_DSA) :
    let (r1, r0) := power2Round r
    r1 * 8192 + r0 = r ∧ -4096 < r0 ∧ r0 ≤ 4096 ∧ 0 ≤ r1 ∧ r1 ≤ 1023 := by
  unfold power2Round Q_DSA at *
  dsimp only
  omega

/-- Universal FIPS 204 Algorithm 36 Decompose reconstruction & centered bound theorem. -/
def decomposeDsa (r : Int) : Int × Int :=
  let r1_raw := (r + 127) / 128
  let q1 := (r1_raw * 1025 + 2097152) / 4194304
  let r1 := q1 % 16
  let r0_pre := r - r1 * (2 * GAMMA2_DSA)
  let r0 := if (Q_DSA - 1) / 2 < r0_pre then r0_pre - Q_DSA else r0_pre
  (r1, r0)

/-- For ALL r in [0, Q_DSA - 1], `r1 * (2 * gamma2) + r0 ≡ r (mod Q_DSA)` and `|r0| ≤ gamma2`. -/
theorem mldsa_decompose_reconstruct (r : Int) (h0 : 0 ≤ r) (h1 : r < Q_DSA) :
    let (r1, r0) := decomposeDsa r
    (r1 * (2 * GAMMA2_DSA) + r0) % Q_DSA = r % Q_DSA ∧
    0 ≤ r1 ∧ r1 < 16 ∧ -GAMMA2_DSA ≤ r0 ∧ r0 ≤ GAMMA2_DSA := by
  unfold decomposeDsa Q_DSA GAMMA2_DSA at *
  dsimp only
  have hcase : ((r + 127) / 128 * 1025 + 2097152) / 4194304 < 16 ∨
               ((r + 127) / 128 * 1025 + 2097152) / 4194304 = 16 := by omega
  rcases hcase with hlt | heq
  · have hmod : ((r + 127) / 128 * 1025 + 2097152) / 4194304 % 16 =
                ((r + 127) / 128 * 1025 + 2097152) / 4194304 :=
      Int.emod_eq_of_lt (by omega) hlt
    rw [hmod]
    split
    · omega
    · refine ⟨?_, by omega, by omega, by omega, by omega⟩
      have : ((r + 127) / 128 * 1025 + 2097152) / 4194304 * (2 * 261888) +
             (r - ((r + 127) / 128 * 1025 + 2097152) / 4194304 * (2 * 261888)) = r := by omega
      rw [this]
  · rw [heq]
    have hmod16 : (16 : Int) % 16 = 0 := by decide
    rw [hmod16]
    split
    · refine ⟨?_, by omega, by omega, by omega, by omega⟩
      have : 0 * (2 * 261888) + (r - 0 * (2 * 261888) - 8380417) = r + (-1) * 8380417 := by omega
      rw [this]
      exact Int.add_mul_emod_self_right r (-1) 8380417
    · omega

end PqcCore.Arithmetic
