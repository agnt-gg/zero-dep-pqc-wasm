/-
  PqcCore/Rigidity.lean
  Formal Lean 4 proofs of "Nothing-Up-My-Sleeve" parameter rigidity:
    1. Keccak-f[1600] 24 round constants match the FIPS 202 8-bit LFSR (x^8+x^6+x^5+x^4+1).
    2. Boyar-Peralta 115-gate bitsliced AES S-box matches algebraic GF(2^8) inversion
       mod (x^8+x^4+x^3+x+1) + affine 0x63 for ALL 256 byte values, and is a bijection.
    3. Curve25519 rigid constant A = 486662 = 4*121665 + 2, prime p = 2^255 - 19 ≡ 5 (mod 8),
       and RFC 7748 clamping cofactor-clearing & bit-length invariants.

  Zero `sorry`s, zero external libraries, zero custom axioms.
-/

namespace PqcCore.Rigidity

-- ===========================================================================
-- 1. FIPS 202 Keccak-f[1600] LFSR Round Constant Derivation
-- ===========================================================================

def lfsrStep (s : UInt8) : UInt8 :=
  let hi := (s >>> 7) &&& 1
  (s <<< 1) ^^^ (0x71 * hi)

def keccakRcInner (steps j : Nat) (st : UInt8) (val : UInt64) : UInt8 × UInt64 :=
  match steps with
  | 0 => (st, val)
  | k + 1 =>
    let bit := st &&& 1
    let st' := lfsrStep st
    let val' := if bit != 0 then val ||| ((1 : UInt64) <<< ((1 <<< j) - 1).toUInt64) else val
    keccakRcInner k (j + 1) st' val'

def keccakRcLoop (round : Nat) (lfsr : UInt8) (acc : List UInt64) : List UInt64 :=
  match round with
  | 0 => acc.reverse
  | r + 1 =>
    let (lfsr', rc) := keccakRcInner 7 0 lfsr 0
    keccakRcLoop r lfsr' (rc :: acc)

def derivedKeccakRC : List UInt64 := keccakRcLoop 24 0x01 []

def fips202KeccakRC : List UInt64 := [
  0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
  0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
  0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
  0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
  0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
  0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
]

/-- Every one of the 24 Keccak-f[1600] round constants matches the FIPS 202 LFSR. -/
theorem keccak_rc_matches_lfsr : derivedKeccakRC = fips202KeccakRC := by
  decide

-- ===========================================================================
-- 2. Boyar-Peralta Bitsliced AES S-Box == Algebraic GF(2^8) S-Box (All 256)
-- ===========================================================================

def gf256Mul (a b : BitVec 8) : BitVec 8 :=
  let rec go (i : Nat) (x y p : BitVec 8) : BitVec 8 :=
    match i with
    | 0 => p
    | k + 1 =>
      let p' := if y.getLsbD 0 then p ^^^ x else p
      let x' := if x.getLsbD 7 then (x <<< 1) ^^^ 0x1B#8 else x <<< 1
      go k x' (y >>> 1) p'
  go 8 a b 0#8

/-- Fast GF(2^8) inversion x^254 via addition chain (7 squarings + 6 multiplications). -/
def gf256Inv (x : BitVec 8) : BitVec 8 :=
  let x2 := gf256Mul x x
  let x3 := gf256Mul x2 x
  let x6 := gf256Mul x3 x3
  let x12 := gf256Mul x6 x6
  let x15 := gf256Mul x12 x3
  let x30 := gf256Mul x15 x15
  let x60 := gf256Mul x30 x30
  let x63 := gf256Mul x60 x3
  let x126 := gf256Mul x63 x63
  let x127 := gf256Mul x126 x
  gf256Mul x127 x127

def rotl8 (x : BitVec 8) (k : Nat) : BitVec 8 :=
  (x <<< k) ||| (x >>> (8 - k))

/-- Algebraic AES S-box: x -> affine(x^254 in GF(2^8)) ^^^ 0x63. -/
def algebraicAesSbox (x : BitVec 8) : BitVec 8 :=
  let s := gf256Inv x
  s ^^^ rotl8 s 1 ^^^ rotl8 s 2 ^^^ rotl8 s 3 ^^^ rotl8 s 4 ^^^ 0x63#8

/-- Algebraic inverse AES S-box: invert affine map (rot1 ^^^ rot3 ^^^ rot6 ^^^ 0x05), then x^254. -/
def algebraicAesInvSbox (y : BitVec 8) : BitVec 8 :=
  let s := rotl8 y 1 ^^^ rotl8 y 3 ^^^ rotl8 y 6 ^^^ 0x05#8
  gf256Inv s

/-- Exact 115-gate Boyar-Peralta (2010) bitsliced circuit matching `src/aes_gcm.rs`. -/
def boyarPeraltaSbox (byte : BitVec 8) : BitVec 8 :=
  let b (i : Nat) : Bool := byte.getLsbD i
  let x0 := b 7; let x1 := b 6; let x2 := b 5; let x3 := b 4
  let x4 := b 3; let x5 := b 2; let x6 := b 1; let x7 := b 0
  let y14 := xor x3 x5;  let y13 := xor x0 x6;  let y9  := xor x0 x3;  let y8  := xor x0 x5
  let t0  := xor x1 x2;  let y1  := xor t0 x7;  let y4  := xor y1 x3;  let y12 := xor y13 y14
  let y2  := xor y1 x0;  let y5  := xor y1 x6;  let y3  := xor y5 y8;  let t1  := xor x4 y12
  let y15 := xor t1 x5;  let y20 := xor t1 x1;  let y6  := xor y15 x7; let y10 := xor y15 t0
  let y11 := xor y20 y9; let y7  := xor x7 y11; let y17 := xor y10 y11; let y19 := xor y10 y8
  let y16 := xor t0 y11; let y21 := xor y13 y16; let y18 := xor x0 y16
  let t2  := y12 && y15; let t3  := y3 && y6;   let t4  := xor t3 t2;  let t5  := y4 && x7
  let t6  := xor t5 t2;  let t7  := y13 && y16; let t8  := y5 && y1;   let t9  := xor t8 t7
  let t10 := y2 && y7;   let t11 := xor t10 t7; let t12 := y9 && y11;  let t13 := y14 && y17
  let t14 := xor t13 t12; let t15 := y8 && y10; let t16 := xor t15 t12; let t17 := xor t4 t14
  let t18 := xor t6 t16; let t19 := xor t9 t14; let t20 := xor t11 t16; let t21 := xor t17 y20
  let t22 := xor t18 y19; let t23 := xor t19 y21; let t24 := xor t20 y18
  let t25 := xor t21 t22; let t26 := t21 && t23; let t27 := xor t24 t26; let t28 := t25 && t27
  let t29 := xor t28 t22; let t30 := xor t23 t24; let t31 := xor t22 t26; let t32 := t31 && t30
  let t33 := xor t32 t24; let t34 := xor t23 t33; let t35 := xor t27 t33; let t36 := t24 && t35
  let t37 := xor t36 t34; let t38 := xor t27 t36; let t39 := t29 && t38; let t40 := xor t25 t39
  let t41 := xor t40 t37; let t42 := xor t29 t33; let t43 := xor t29 t40; let t44 := xor t33 t37
  let t45 := xor t42 t41
  let z0  := t44 && y15; let z1  := t37 && y6;  let z2  := t33 && x7;  let z3  := t43 && y16
  let z4  := t40 && y1;  let z5  := t29 && y7;  let z6  := t42 && y11; let z7  := t45 && y17
  let z8  := t41 && y10; let z9  := t44 && y12; let z10 := t37 && y3;  let z11 := t33 && y4
  let z12 := t43 && y13; let z13 := t40 && y5;  let z14 := t29 && y2;  let z15 := t42 && y9
  let z16 := t45 && y14; let z17 := t41 && y8
  let t46 := xor z15 z16; let t47 := xor z10 z11; let t48 := xor z5 z13;  let t49 := xor z9 z10
  let t50 := xor z2 z12;  let t51 := xor z2 z5;   let t52 := xor z7 z8;   let t53 := xor z0 z3
  let t54 := xor z6 z7;   let t55 := xor z16 z17; let t56 := xor z12 t48; let t57 := xor t50 t53
  let t58 := xor z4 t46;  let t59 := xor z3 t54;  let t60 := xor t46 t57; let t61 := xor z14 t57
  let t62 := xor t52 t58; let t63 := xor t49 t58; let t64 := xor z4 t59;  let t65 := xor t61 t62
  let t66 := xor z1 t63
  let s0 := xor t59 t63
  let s6 := !(xor t56 t62)
  let s7 := !(xor t48 t60)
  let t67 := xor t64 t65
  let s3 := xor t53 t66
  let s4 := xor t51 t66
  let s5 := xor t47 t65
  let s1 := !(xor t64 s3)
  let s2 := !(xor t55 t67)
  let mk (bit : Bool) (pos : Nat) : BitVec 8 := if bit then (1#8 <<< pos) else 0#8
  mk s0 7 ||| mk s1 6 ||| mk s2 5 ||| mk s3 4 ||| mk s4 3 ||| mk s5 2 ||| mk s6 1 ||| mk s7 0

def checkTree8 (p : Nat → Bool) (lo depth : Nat) : Bool :=
  match depth with
  | 0 => p lo
  | d + 1 => checkTree8 p lo d && checkTree8 p (lo + (1 <<< d)) d

theorem checkTree8_sound (p : Nat → Bool) (lo depth : Nat) :
    checkTree8 p lo depth = true → ∀ x, lo ≤ x → x < lo + (1 <<< depth) → p x = true := by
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
    unfold checkTree8 at h
    simp only [Bool.and_eq_true] at h
    have hpow : (1 <<< (d + 1)) = (1 <<< d) + (1 <<< d) := by
      simp only [Nat.shiftLeft_eq]
      rw [Nat.pow_succ]
      omega
    rw [hpow] at hx2
    by_cases hlt : x < lo + (1 <<< d)
    · exact ih lo h.1 x hx1 hlt
    · exact ih (lo + (1 <<< d)) h.2 x (by omega) (by omega)

set_option maxRecDepth 8000 in
/-- For ALL 256 byte values, our zero-table Boyar-Peralta circuit equals the algebraic AES S-box. -/
theorem boyar_peralta_eq_algebraic :
    ∀ x : BitVec 8, boyarPeraltaSbox x = algebraicAesSbox x := by
  have h : checkTree8 (fun n => boyarPeraltaSbox (BitVec.ofNat 8 n) == algebraicAesSbox (BitVec.ofNat 8 n)) 0 8 = true := by
    decide
  intro x
  have hp := checkTree8_sound
    (fun n => boyarPeraltaSbox (BitVec.ofNat 8 n) == algebraicAesSbox (BitVec.ofNat 8 n)) 0 8 h x.toNat (by omega) (by omega)
  have heq : boyarPeraltaSbox (BitVec.ofNat 8 x.toNat) = algebraicAesSbox (BitVec.ofNat 8 x.toNat) := eq_of_beq hp
  simpa [BitVec.ofNat_toNat] using heq

set_option maxRecDepth 8000 in
theorem boyar_peralta_left_inverse :
    ∀ x : BitVec 8, algebraicAesInvSbox (boyarPeraltaSbox x) = x := by
  have h : checkTree8 (fun n => algebraicAesInvSbox (boyarPeraltaSbox (BitVec.ofNat 8 n)) == BitVec.ofNat 8 n) 0 8 = true := by
    decide
  intro x
  have hp := checkTree8_sound
    (fun n => algebraicAesInvSbox (boyarPeraltaSbox (BitVec.ofNat 8 n)) == BitVec.ofNat 8 n) 0 8 h x.toNat (by omega) (by omega)
  have heq : algebraicAesInvSbox (boyarPeraltaSbox (BitVec.ofNat 8 x.toNat)) = BitVec.ofNat 8 x.toNat := eq_of_beq hp
  simpa [BitVec.ofNat_toNat] using heq

/-- The bitsliced Boyar-Peralta AES S-box is injective (hence a bijection on GF(2^8)). -/
theorem boyar_peralta_injective :
    ∀ x y : BitVec 8, boyarPeraltaSbox x = boyarPeraltaSbox y → x = y := by
  intro x y hxy
  have h := congrArg algebraicAesInvSbox hxy
  rw [boyar_peralta_left_inverse x, boyar_peralta_left_inverse y] at h
  exact h

-- ===========================================================================
-- 3. Curve25519 Rigidity & RFC 7748 Clamping Invariants
-- ===========================================================================

def curve25519P : Nat := 2 ^ 255 - 19
def curve25519A : Nat := 486662
def curve25519A24 : Nat := 121665

theorem curve25519_a24_exact : 4 * curve25519A24 + 2 = curve25519A := by
  decide

theorem curve25519_prime_mod_8 : curve25519P % 8 = 5 := by
  decide

/-- RFC 7748 scalar clamping on low and high bytes clears the cofactor 8 and fixes bit 254. -/
theorem x25519_clamp_low_byte_divisible_by_8 (b0 : BitVec 8) :
    (b0 &&& 248#8).toNat % 8 = 0 := by
  have h : checkTree8 (fun n => ((BitVec.ofNat 8 n) &&& 248#8).toNat % 8 == 0) 0 8 = true := by decide
  have hp := checkTree8_sound (fun n => ((BitVec.ofNat 8 n) &&& 248#8).toNat % 8 == 0) 0 8 h b0.toNat (by omega) (by omega)
  have heq := eq_of_beq hp
  simpa [BitVec.ofNat_toNat] using heq

theorem x25519_clamp_high_byte_range (b31 : BitVec 8) :
    let h := ((b31 &&& 127#8) ||| 64#8).toNat
    64 ≤ h ∧ h < 128 := by
  have ht : checkTree8 (fun n =>
      let v := (((BitVec.ofNat 8 n) &&& 127#8) ||| 64#8).toNat
      (64 ≤ v) && (v < 128)) 0 8 = true := by decide
  have hp := checkTree8_sound (fun n =>
      let v := (((BitVec.ofNat 8 n) &&& 127#8) ||| 64#8).toNat
      (64 ≤ v) && (v < 128)) 0 8 ht b31.toNat (by omega) (by omega)
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hp
  simpa [BitVec.ofNat_toNat] using hp

end PqcCore.Rigidity
