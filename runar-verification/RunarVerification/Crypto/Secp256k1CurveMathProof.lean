/-
  RunarVerification/Crypto/Secp256k1CurveMathProof.lean

  Wave 49b: Pure Algebraic Proof of Weierstrass `affineAdd` Associativity on
  secp256k1 `E(F_p)` (`y² = x³ + 7 mod p`), Composed with Wave 49a's Unconditional
  Primality Proofs (`prime_fieldP`, `prime_curveN`)!

  Eliminates 3 of the 4 residual textbook hypotheses of `Secp256k1CurveMath`
  (`pPrime`, `nPrime`, and `addAssoc`) from scratch — zero axioms, zero `sorry`,
  zero `partial def`, zero `native_decide`:
  1. **Reflective Multivariate Polynomial Engine (`PExpr`, `Poly`, `pexpr_eq_of_sub_nil`):**
     Sparse sorted `(coeff : Int, exp : List Nat)` normalizer verifying arbitrary
     multivariate polynomial identities over `Int` via kernel reduction (`decide +kernel`).
  2. **Unified Chord/Tangent Slope Characterization (`IsSlope`):**
     Single two-equation predicate characterizing BOTH distinct-point chord addition
     and point doubling without any case split on `P = Q` vs `P ≠ Q`.
  3. **Complete 6-Case Proof of `affineAdd_assoc_of_prime`:**
     * Identity (`O`), `affineAdd_comm`, `affineNeg`, and cancellation `(P + Q) + (-Q) = P`.
     * Collinear (`s1 = s2`), double-tangent contradiction (`2·y2 ≡ 0 mod p` impossible),
       generic case (2 pure `Z[x1,x2,x3,s1,s2]` identities, ZERO curve equations), and
       unified tangent case (2 factored `rel2` identities covering BOTH `s1 ≠ 0` AND
       `s1 = 0` simultaneously!).
  4. **Capstones (`secp256k1CurveMath_of_groupOrder`, `secp256k1GroupLaw_of_groupOrder`):**
     Derives ALL 4 fields of `Secp256k1CurveMath` and ALL 5 fields of
     `EcOptimize.Secp256k1GroupLaw` from the SINGLE remaining textbook group-order
     hypothesis `Secp256k1GroupOrder` (`∀ P ∈ E(F_p), CURVE_N · P = O`).
-/

import RunarVerification.Crypto.Secp256k1GroupLaw
import RunarVerification.Crypto.Secp256k1Primality
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Crypto.Secp256k1CurveMathProof

open RunarVerification.Crypto.Secp256k1
open RunarVerification.Crypto.Secp256k1GroupLaw
open RunarVerification.Crypto.Secp256k1Primality (prime_fieldP prime_curveN)

/-! ## 1. Reflective Multivariate Polynomial Normalizer (`PExpr`, `Poly`) -/

abbrev Mono := List Nat
abbrev Poly := List (Int × Mono)

private def allZero : Mono → Bool
  | [] => true
  | x :: xs => x == 0 && allZero xs

private def monoCmp : Mono → Mono → Ordering
  | [], ys => if allZero ys then .eq else .lt
  | x :: xs, [] => if x == 0 && allZero xs then .eq else .gt
  | x :: xs, y :: ys =>
      if x < y then .lt
      else if x > y then .gt
      else monoCmp xs ys

private def monoMul : Mono → Mono → Mono
  | [], ys => ys
  | xs, [] => xs
  | x :: xs, y :: ys => (x + y) :: monoMul xs ys

private def intPow (a : Int) : Nat → Int
  | 0 => 1
  | n + 1 => a * intPow a n

private theorem intPow_add (a : Int) : ∀ m n : Nat, intPow a (m + n) = intPow a m * intPow a n
  | 0, n => by simp [intPow]
  | m + 1, n => by
      have h : m + 1 + n = (m + n) + 1 := by omega
      rw [h, intPow, intPow, intPow_add a m n, Int.mul_assoc]

private def monoEval (env : List Int) : Mono → Int
  | [] => 1
  | e :: es =>
      match env with
      | [] => 1
      | v :: vs => intPow v e * monoEval vs es

private theorem monoEval_allZero :
    ∀ (m : Mono) (env : List Int), allZero m = true → monoEval env m = 1
  | [], _, _ => by simp [monoEval]
  | x :: xs, env, h => by
      simp only [allZero, Bool.and_eq_true, beq_iff_eq] at h
      rcases h with ⟨hx, hxs⟩
      subst hx
      cases env with
      | nil => rfl
      | cons v vs =>
          simp only [monoEval, intPow, Int.one_mul]
          exact monoEval_allZero xs vs hxs

private theorem monoEval_eq_of_cmp_eq :
    ∀ (m1 m2 : Mono) (env : List Int), monoCmp m1 m2 = .eq → monoEval env m1 = monoEval env m2
  | [], ys, env, h => by
      unfold monoCmp at h
      cases hz : allZero ys with
      | false => simp [hz] at h
      | true =>
          rw [monoEval, monoEval_allZero ys env hz]
  | x :: xs, [], env, h => by
      unfold monoCmp at h
      cases hz : (x == 0 && allZero xs) with
      | false => simp [hz] at h
      | true =>
          have hAll : allZero (x :: xs) = true := hz
          rw [monoEval_allZero (x :: xs) env hAll, monoEval]
  | x :: xs, y :: ys, env, h => by
      unfold monoCmp at h
      by_cases hlt : x < y
      · simp [hlt] at h
      · by_cases hgt : x > y
        · simp [hlt, hgt] at h
        · have hEq : x = y := by omega
          subst hEq
          simp only [hlt, ↓reduceIte] at h
          cases env with
          | nil => rfl
          | cons v vs =>
              simp only [monoEval]
              rw [monoEval_eq_of_cmp_eq xs ys vs h]

private theorem monoEval_monoMul :
    ∀ (m1 m2 : Mono) (env : List Int),
      monoEval env (monoMul m1 m2) = monoEval env m1 * monoEval env m2
  | [], m2, env => by simp [monoMul, monoEval]
  | x :: xs, [], env => by simp [monoMul, monoEval]
  | x :: xs, y :: ys, env => by
      cases env with
      | nil => simp [monoMul, monoEval]
      | cons v vs =>
          simp only [monoMul, monoEval, intPow_add, monoEval_monoMul xs ys vs]
          ac_rfl

private def polyEval (env : List Int) : Poly → Int
  | [] => 0
  | (c, m) :: rest => c * monoEval env m + polyEval env rest

private def polyInsert (c : Int) (m : Mono) : Poly → Poly
  | [] => if c == 0 then [] else [(c, m)]
  | (c', m') :: rest =>
      if c == 0 then (c', m') :: rest
      else
        match monoCmp m m' with
        | .lt => (c, m) :: (c', m') :: rest
        | .eq =>
            let s := c + c'
            if s == 0 then rest else (s, m') :: rest
        | .gt => (c', m') :: polyInsert c m rest

private theorem polyEval_polyInsert (env : List Int) (c : Int) (m : Mono) :
    ∀ p : Poly, polyEval env (polyInsert c m p) = c * monoEval env m + polyEval env p
  | [] => by
      unfold polyInsert
      by_cases hc : c = 0
      · subst hc; simp [polyEval]
      · have hB : (c == 0) = false := beq_false_of_ne hc
        simp [hB, polyEval]
  | (c', m') :: rest => by
      unfold polyInsert
      by_cases hc : c = 0
      · subst hc; simp [polyEval]
      · have hB : (c == 0) = false := beq_false_of_ne hc
        simp only [hB, Bool.false_eq_true, ↓reduceIte]
        cases hCmp : monoCmp m m' with
        | lt => simp [polyEval]
        | gt =>
            simp only [polyEval, polyEval_polyInsert env c m rest]
            omega
        | eq =>
            have hMEq := monoEval_eq_of_cmp_eq m m' env hCmp
            by_cases hs : c + c' = 0
            · have hSB : (c + c' == 0) = true := beq_iff_eq.mpr hs
              simp only [hSB, ↓reduceIte, polyEval, hMEq]
              have hZero : c * monoEval env m' + c' * monoEval env m' = 0 := by
                rw [← Int.add_mul, hs, Int.zero_mul]
              omega
            · have hSB : (c + c' == 0) = false := beq_false_of_ne hs
              simp only [hSB, Bool.false_eq_true, ↓reduceIte, polyEval, hMEq, Int.add_mul]
              omega

private def polyAdd : Poly → Poly → Poly
  | [], q => q
  | (c, m) :: rest, q => polyInsert c m (polyAdd rest q)

private theorem polyEval_polyAdd (env : List Int) :
    ∀ p q : Poly, polyEval env (polyAdd p q) = polyEval env p + polyEval env q
  | [], q => by simp [polyAdd, polyEval]
  | (c, m) :: rest, q => by
      simp only [polyAdd, polyEval, polyEval_polyInsert, polyEval_polyAdd env rest q]
      omega

private def polyNeg : Poly → Poly
  | [] => []
  | (c, m) :: rest => (-c, m) :: polyNeg rest

private theorem polyEval_polyNeg (env : List Int) :
    ∀ p : Poly, polyEval env (polyNeg p) = -polyEval env p
  | [] => rfl
  | (c, m) :: rest => by
      simp only [polyNeg, polyEval, polyEval_polyNeg env rest, Int.neg_mul]
      omega

private def polySub (p q : Poly) : Poly := polyAdd p (polyNeg q)

private theorem polyEval_polySub (env : List Int) (p q : Poly) :
    polyEval env (polySub p q) = polyEval env p - polyEval env q := by
  unfold polySub; rw [polyEval_polyAdd, polyEval_polyNeg]; omega

private def polyScaleMono (c : Int) (m : Mono) : Poly → Poly
  | [] => []
  | (c', m') :: rest => polyInsert (c * c') (monoMul m m') (polyScaleMono c m rest)

private theorem polyEval_polyScaleMono (env : List Int) (c : Int) (m : Mono) :
    ∀ q : Poly, polyEval env (polyScaleMono c m q) = c * monoEval env m * polyEval env q
  | [] => by simp [polyScaleMono, polyEval]
  | (c', m') :: rest => by
      simp only [polyScaleMono, polyEval, polyEval_polyInsert,
        polyEval_polyScaleMono env c m rest, monoEval_monoMul, Int.mul_add]
      have hTerm : c * c' * (monoEval env m * monoEval env m') =
          c * monoEval env m * (c' * monoEval env m') := by ac_rfl
      rw [hTerm]

private def polyMul : Poly → Poly → Poly
  | [], _ => []
  | (c, m) :: rest, q => polyAdd (polyScaleMono c m q) (polyMul rest q)

private theorem polyEval_polyMul (env : List Int) :
    ∀ p q : Poly, polyEval env (polyMul p q) = polyEval env p * polyEval env q
  | [], q => by simp [polyMul, polyEval]
  | (c, m) :: rest, q => by
      simp only [polyMul, polyEval, polyEval_polyAdd, polyEval_polyScaleMono,
        polyEval_polyMul env rest q, Int.add_mul]

private def unitMono : Nat → Mono
  | 0 => [1]
  | n + 1 => 0 :: unitMono n

private theorem monoEval_unitMono :
    ∀ (idx : Nat) (env : List Int), monoEval env (unitMono idx) = env.getD idx 1
  | 0, [] => rfl
  | 0, v :: _ => by simp [unitMono, monoEval, intPow]
  | n + 1, [] => rfl
  | n + 1, _ :: vs => by
      simp only [unitMono, monoEval, intPow, Int.one_mul, List.getD_cons_succ]
      exact monoEval_unitMono n vs

private inductive PExpr where
  | const (c : Int)
  | var (i : Nat)
  | add (a b : PExpr)
  | sub (a b : PExpr)
  | neg (a : PExpr)
  | mul (a b : PExpr)

private def pexprEval (env : List Int) : PExpr → Int
  | .const c => c
  | .var i => env.getD i 1
  | .add a b => pexprEval env a + pexprEval env b
  | .sub a b => pexprEval env a - pexprEval env b
  | .neg a => -pexprEval env a
  | .mul a b => pexprEval env a * pexprEval env b

private def pexprToPoly : PExpr → Poly
  | .const c => if c == 0 then [] else [(c, [])]
  | .var i => [(1, unitMono i)]
  | .add a b => polyAdd (pexprToPoly a) (pexprToPoly b)
  | .sub a b => polySub (pexprToPoly a) (pexprToPoly b)
  | .neg a => polyNeg (pexprToPoly a)
  | .mul a b => polyMul (pexprToPoly a) (pexprToPoly b)

private theorem polyEval_pexprToPoly (env : List Int) :
    ∀ e : PExpr, polyEval env (pexprToPoly e) = pexprEval env e
  | .const c => by
      unfold pexprToPoly pexprEval
      by_cases hc : c = 0
      · subst hc; simp [polyEval]
      · have hB : (c == 0) = false := beq_false_of_ne hc
        simp [hB, polyEval, monoEval]
  | .var i => by
      simp [pexprToPoly, pexprEval, polyEval, monoEval_unitMono]
  | .add a b => by
      simp [pexprToPoly, pexprEval, polyEval_polyAdd, polyEval_pexprToPoly env a, polyEval_pexprToPoly env b]
  | .sub a b => by
      simp [pexprToPoly, pexprEval, polyEval_polySub, polyEval_pexprToPoly env a, polyEval_pexprToPoly env b]
  | .neg a => by
      simp [pexprToPoly, pexprEval, polyEval_polyNeg, polyEval_pexprToPoly env a]
  | .mul a b => by
      simp [pexprToPoly, pexprEval, polyEval_polyMul, polyEval_pexprToPoly env a, polyEval_pexprToPoly env b]

private theorem pexpr_eq_of_sub_nil (e1 e2 : PExpr)
    (h : polySub (pexprToPoly e1) (pexprToPoly e2) = []) (env : List Int) :
    pexprEval env e1 = pexprEval env e2 := by
  have hSub := polyEval_polySub env (pexprToPoly e1) (pexprToPoly e2)
  rw [h, polyEval_pexprToPoly, polyEval_pexprToPoly] at hSub
  simp only [polyEval] at hSub
  omega

private theorem pexpr_zero_of_nil (e : PExpr) (h : pexprToPoly e = []) (env : List Int) :
    pexprEval env e = 0 := by
  have hE := polyEval_pexprToPoly env e
  rw [h] at hE
  exact hE.symm

/-! ## 2. `F_p` Arithmetic Helpers (Using Unconditional `prime_fieldP`) -/

private theorem fieldP_pos : (0 : Int) < FIELD_P := by unfold FIELD_P; omega
private theorem two_mod_ne_zero : (2 : Int) % FIELD_P ≠ 0 := by unfold FIELD_P; decide +kernel

private theorem fieldMod_eq (a : Int) : fieldMod a = a % FIELD_P := by
  unfold fieldMod
  have hp := fieldP_pos
  rw [Int.add_emod_right, Int.emod_eq_of_lt (Int.emod_nonneg a (by omega)) (Int.emod_lt_of_pos a hp)]

private theorem fieldAdd_eq (a b : Int) : fieldAdd a b = (a + b) % FIELD_P := fieldMod_eq _
private theorem fieldSub_eq (a b : Int) : fieldSub a b = (a - b) % FIELD_P := fieldMod_eq _
private theorem fieldMul_eq (a b : Int) : fieldMul a b = (a * b) % FIELD_P := fieldMod_eq _

private theorem fieldMod_of_lt {a : Int} (h0 : 0 ≤ a) (h1 : a < FIELD_P) : fieldMod a = a := by
  rw [fieldMod_eq, Int.emod_eq_of_lt h0 h1]

private theorem mod_norm_add_l (a b : Int) : (a % FIELD_P + b) % FIELD_P = (a + b) % FIELD_P := by
  rw [Int.add_emod, Int.emod_emod, ← Int.add_emod]
private theorem mod_norm_add_r (a b : Int) : (a + b % FIELD_P) % FIELD_P = (a + b) % FIELD_P := by
  rw [Int.add_emod, Int.emod_emod, ← Int.add_emod]
private theorem mod_norm_sub_l (a b : Int) : (a % FIELD_P - b) % FIELD_P = (a - b) % FIELD_P := by
  rw [Int.sub_emod, Int.emod_emod, ← Int.sub_emod]
private theorem mod_norm_sub_r (a b : Int) : (a - b % FIELD_P) % FIELD_P = (a - b) % FIELD_P := by
  rw [Int.sub_emod, Int.emod_emod, ← Int.sub_emod]
private theorem mod_norm_mul_l (a b : Int) : (a % FIELD_P * b) % FIELD_P = (a * b) % FIELD_P := by
  rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
private theorem mod_norm_mul_r (a b : Int) : (a * (b % FIELD_P)) % FIELD_P = (a * b) % FIELD_P := by
  rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
private theorem mod_norm_neg (a : Int) : (-(a % FIELD_P)) % FIELD_P = (-a) % FIELD_P := by
  have h : -(a % FIELD_P) = 0 - a % FIELD_P := by omega
  have h2 : -a = 0 - a := by omega
  rw [h, mod_norm_sub_r, ← h2]

private theorem mod_eq_iff_sub_zero (a b : Int) :
    a % FIELD_P = b % FIELD_P ↔ (a - b) % FIELD_P = 0 := by
  have hp := fieldP_pos
  constructor
  · intro h
    rw [Int.sub_emod, h, Int.sub_self, Int.zero_emod]
  · intro h
    have ha0 : 0 ≤ a % FIELD_P := Int.emod_nonneg a (by omega)
    have ha1 : a % FIELD_P < FIELD_P := Int.emod_lt_of_pos a hp
    have hb0 : 0 ≤ b % FIELD_P := Int.emod_nonneg b (by omega)
    have hb1 : b % FIELD_P < FIELD_P := Int.emod_lt_of_pos b hp
    rw [Int.sub_emod] at h
    have hDvd : FIELD_P ∣ (a % FIELD_P - b % FIELD_P) := Int.dvd_of_emod_eq_zero h
    obtain ⟨k, hk⟩ := hDvd
    have hk0 : k = 0 := by
      by_cases hPos : k ≥ 1
      · have : FIELD_P * k ≥ FIELD_P * 1 := Int.mul_le_mul_of_nonneg_left hPos (by omega)
        omega
      · by_cases hNeg : k ≤ -1
        · have : FIELD_P * k ≤ FIELD_P * (-1) := Int.mul_le_mul_of_nonneg_left hNeg (by omega)
          omega
        · omega
    subst hk0; simp at hk; omega

private theorem mod_mul_eq_zero_iff (a b : Int) :
    (a * b) % FIELD_P = 0 ↔ a % FIELD_P = 0 ∨ b % FIELD_P = 0 := by
  have hp := fieldP_pos
  constructor
  · intro h
    have hNat : ((a % FIELD_P).toNat * (b % FIELD_P).toNat) % FIELD_P.toNat = 0 := by
      have ha0 : 0 ≤ a % FIELD_P := Int.emod_nonneg a (by omega)
      have hb0 : 0 ≤ b % FIELD_P := Int.emod_nonneg b (by omega)
      have hCast : ((((a % FIELD_P).toNat * (b % FIELD_P).toNat) % FIELD_P.toNat : Nat) : Int) = 0 := by
        rw [Int.natCast_emod, Int.natCast_mul, Int.toNat_of_nonneg ha0, Int.toNat_of_nonneg hb0,
            Int.toNat_of_nonneg (by omega), ← Int.mul_emod, h]
      exact Int.ofNat.inj hCast
    have hDvd : FIELD_P.toNat ∣ (a % FIELD_P).toNat * (b % FIELD_P).toNat :=
      Nat.dvd_of_mod_eq_zero hNat
    rcases prime_fieldP (a % FIELD_P).toNat (b % FIELD_P).toNat hDvd with hA | hB
    · left
      have ha0 : 0 ≤ a % FIELD_P := Int.emod_nonneg a (by omega)
      have ha1 : a % FIELD_P < FIELD_P := Int.emod_lt_of_pos a hp
      cases hEq : (a % FIELD_P).toNat with
      | zero => omega
      | succ n =>
          have hLe : FIELD_P.toNat ≤ n + 1 := Nat.le_of_dvd (Nat.succ_pos n) (hEq ▸ hA)
          omega
    · right
      have hb0 : 0 ≤ b % FIELD_P := Int.emod_nonneg b (by omega)
      have hb1 : b % FIELD_P < FIELD_P := Int.emod_lt_of_pos b hp
      cases hEq : (b % FIELD_P).toNat with
      | zero => omega
      | succ n =>
          have hLe : FIELD_P.toNat ≤ n + 1 := Nat.le_of_dvd (Nat.succ_pos n) (hEq ▸ hB)
          omega
  · rintro (ha | hb)
    · rw [Int.mul_emod, ha, Int.zero_mul, Int.zero_emod]
    · rw [Int.mul_emod, hb, Int.mul_zero, Int.zero_emod]

private theorem mod_mul_cancel_left {c a b : Int} (hc : c % FIELD_P ≠ 0)
    (h : (c * a) % FIELD_P = (c * b) % FIELD_P) : a % FIELD_P = b % FIELD_P := by
  have hSub : (c * (a - b)) % FIELD_P = 0 := by
    rw [Int.mul_sub]
    exact (mod_eq_iff_sub_zero _ _).mp h
  rcases (mod_mul_eq_zero_iff c (a - b)).mp hSub with hC0 | hAB0
  · exact False.elim (hc hC0)
  · exact (mod_eq_iff_sub_zero a b).mpr hAB0

private theorem mod_mul_cancel_right {c a b : Int} (hc : c % FIELD_P ≠ 0)
    (h : (a * c) % FIELD_P = (b * c) % FIELD_P) : a % FIELD_P = b % FIELD_P :=
  mod_mul_cancel_left hc (by rw [Int.mul_comm c a, Int.mul_comm c b]; exact h)

private theorem mod_sq_eq_iff (a b : Int) :
    (a * a) % FIELD_P = (b * b) % FIELD_P ↔ a % FIELD_P = b % FIELD_P ∨ a % FIELD_P = (-b) % FIELD_P := by
  constructor
  · intro h
    have hProd : ((a - b) * (a + b)) % FIELD_P = 0 := by
      have hId : (a - b) * (a + b) = a * a - b * b := by
        simp only [Int.sub_mul, Int.mul_add]; rw [Int.mul_comm b a]; omega
      rw [hId]
      exact (mod_eq_iff_sub_zero _ _).mp h
    rcases (mod_mul_eq_zero_iff (a - b) (a + b)).mp hProd with hM | hP
    · exact Or.inl ((mod_eq_iff_sub_zero a b).mpr hM)
    · right
      apply (mod_eq_iff_sub_zero a (-b)).mpr
      have : a - (-b) = a + b := by omega
      rw [this]; exact hP
  · rintro (h | h)
    · rw [Int.mul_emod, h, ← Int.mul_emod]
    · rw [Int.mul_emod, h, ← Int.mul_emod, Int.neg_mul_neg]

private theorem fieldP_sub_mod (a : Int) : (FIELD_P - a) % FIELD_P = (-a) % FIELD_P := by
  rw [Int.sub_emod, Int.emod_self, Int.zero_sub, mod_norm_neg]

private theorem fieldMul_inv_cancel_mod {a : Int} (ha : a % FIELD_P ≠ 0) :
    (a * fieldInv a) % FIELD_P = 1 := by
  have hp := fieldP_pos
  have ha0 : 0 ≤ a % FIELD_P := Int.emod_nonneg a (by omega)
  have ha1 : a % FIELD_P < FIELD_P := Int.emod_lt_of_pos a hp
  have haPos : 0 < a % FIELD_P := by omega
  have hInv := Secp256k1GroupLaw.fieldMul_fieldInv_self prime_fieldP (a % FIELD_P) haPos ha1
  have hFi : fieldInv (a % FIELD_P) = fieldInv a := by
    unfold fieldInv; rw [fieldMod_eq, fieldMod_eq, Int.emod_emod]
  rw [hFi, fieldMul_eq, mod_norm_mul_l] at hInv
  exact hInv

private theorem mod_eq_to_eq {a b : Int}
    (ha0 : 0 ≤ a) (ha1 : a < FIELD_P) (hb0 : 0 ≤ b) (hb1 : b < FIELD_P)
    (h : a % FIELD_P = b % FIELD_P) : a = b := by
  rw [Int.emod_eq_of_lt ha0 ha1, Int.emod_eq_of_lt hb0 hb1] at h
  exact h

private theorem onCurve_y_ne {px py : Int} (hP : OnCurve px py) : py ≠ 0 :=
  Secp256k1GroupLaw.onCurve_y_ne_zero prime_fieldP hP

private theorem onCurve_two_y_ne {px py : Int} (hP : OnCurve px py) :
    (2 * py) % FIELD_P ≠ 0 := by
  intro h0
  rcases (mod_mul_eq_zero_iff 2 py).mp h0 with h2 | hY
  · exact two_mod_ne_zero h2
  · rw [Int.emod_eq_of_lt hP.2.2.1 hP.2.2.2.1] at hY; exact onCurve_y_ne hP hY

private theorem onCurve_y_ne_of_add_zero {px py qx qy : Int}
    (_hP : OnCurve px py) (hQ : OnCurve qx qy) (hSum : (py + qy) % FIELD_P = 0) : py ≠ qy := by
  intro hEq
  apply onCurve_two_y_ne hQ
  have h2 : 2 * qy = qy + qy := by omega
  rw [hEq] at hSum; rw [h2]; exact hSum

private theorem affineAdd_zero_of_x_eq_y_ne {P Q : Int × Int}
    (hP : OnCurve P.1 P.2) (hQ : OnCurve Q.1 Q.2) (hX : P.1 = Q.1) (hY : P.2 ≠ Q.2) :
    affineAdd P.1 P.2 Q.1 Q.2 = (0, 0) := by
  have hPyNe := onCurve_y_ne hP
  have hQyNe := onCurve_y_ne hQ
  have hPym := fieldMod_of_lt hP.2.2.1 hP.2.2.2.1
  have hQxm := fieldMod_of_lt hQ.1 hQ.2.1
  have hQym := fieldMod_of_lt hQ.2.2.1 hQ.2.2.2.1
  unfold affineAdd
  simp only [hPyNe, hQyNe, hPym, hQxm, hQym, hX, hY, and_false, ↓reduceIte]

private theorem affineAdd_double_of_eq {P Q : Int × Int}
    (_hP : OnCurve P.1 P.2) (hQ : OnCurve Q.1 Q.2) (hX : P.1 = Q.1) (hY : P.2 = Q.2) :
    affineAdd P.1 P.2 Q.1 Q.2 = affineDouble P.1 P.2 := by
  have hQyNe := onCurve_y_ne hQ
  have hQxm := fieldMod_of_lt hQ.1 hQ.2.1
  have hQym := fieldMod_of_lt hQ.2.2.1 hQ.2.2.2.1
  unfold affineAdd
  simp only [hQyNe, hQxm, hQym, hX, hY, and_false, ↓reduceIte]

private theorem onCurve_eq_mod {px py : Int} (hP : OnCurve px py) :
    (py * py) % FIELD_P = (px * px * px + 7) % FIELD_P := by
  have hC := hP.2.2.2.2
  simp only [fieldMul_eq, fieldAdd_eq, mod_norm_mul_l, mod_norm_add_l] at hC
  exact hC

private theorem onCurve_x_eq_iff_y {px py qx qy : Int} (hP : OnCurve px py) (hQ : OnCurve qx qy)
    (hX : px = qx) : py = qy ∨ (py + qy) % FIELD_P = 0 := by
  have hY2 : (py * py) % FIELD_P = (qy * qy) % FIELD_P := by
    rw [onCurve_eq_mod hP, onCurve_eq_mod hQ, hX]
  rcases (mod_sq_eq_iff py qy).mp hY2 with hEq | hNeg
  · exact Or.inl (mod_eq_to_eq hP.2.2.1 hP.2.2.2.1 hQ.2.2.1 hQ.2.2.2.1 hEq)
  · right
    have h0 := (mod_eq_iff_sub_zero py (-qy)).mp hNeg
    have : py - (-qy) = py + qy := by omega
    rw [← this]; exact h0

/-! ## 3. Negation, Commutativity, & Cancellation on `E(F_p)` -/

/-- Additive inverse on `E(F_p) ∪ {(0, 0)}`. -/
def affineNeg (P : Int × Int) : Int × Int :=
  if P.2 == 0 then (0, 0) else (P.1, FIELD_P - P.2)

private theorem affineNeg_onCurve {px py : Int} (hP : OnCurve px py) :
    OnCurve (affineNeg (px, py)).1 (affineNeg (px, py)).2 := by
  have hNe : py ≠ 0 := onCurve_y_ne hP
  have hB : (py == 0) = false := beq_false_of_ne hNe
  have hy0 := hP.2.2.1; have hy1 := hP.2.2.2.1
  unfold affineNeg; simp only [hB, Bool.false_eq_true, ↓reduceIte]
  refine ⟨hP.1, hP.2.1, by omega, by omega, ?_⟩
  have hC := onCurve_eq_mod hP
  simp only [fieldMul_eq, fieldAdd_eq, mod_norm_mul_l, mod_norm_add_l]
  have hSq : ((FIELD_P - py) * (FIELD_P - py)) % FIELD_P = (py * py) % FIELD_P := by
    rw [Int.mul_emod, fieldP_sub_mod, ← Int.mul_emod, Int.neg_mul_neg]
  rw [hSq, hC]

private theorem affineNeg_onCurveOrInf {P : Int × Int} (hP : OnCurveOrInf P) :
    OnCurveOrInf (affineNeg P) := by
  rcases hP with ⟨h1, h2⟩ | hC
  · left; unfold affineNeg; simp [h2]
  · exact Or.inr (affineNeg_onCurve hC)

private theorem affineNeg_invol {P : Int × Int} (hP : OnCurveOrInf P) :
    affineNeg (affineNeg P) = P := by
  rcases hP with ⟨h1, h2⟩ | hC
  · unfold affineNeg; simp [h2]; exact Prod.ext h1.symm h2.symm
  · have hNe : P.2 ≠ 0 := onCurve_y_ne hC
    have hNe2 : FIELD_P - P.2 ≠ 0 := by have := hC.2.2.2.1; omega
    have hB1 : (P.2 == 0) = false := beq_false_of_ne hNe
    have hB2 : (FIELD_P - P.2 == 0) = false := beq_false_of_ne hNe2
    unfold affineNeg; simp only [hB1, hB2, Bool.false_eq_true, ↓reduceIte]
    exact Prod.ext rfl (by omega)

private theorem affineAdd_zero_left (Q : Int × Int) : affineAdd 0 0 Q.1 Q.2 = Q := by
  unfold affineAdd; simp

private theorem affineAdd_zero_right {P : Int × Int} (hP : OnCurveOrInf P) :
    affineAdd P.1 P.2 0 0 = P := by
  rcases hP with ⟨h1, h2⟩ | hC
  · unfold affineAdd; simp [h1, h2]; exact Prod.ext h1.symm h2.symm
  · have hNe : P.2 ≠ 0 := onCurve_y_ne hC
    unfold affineAdd; simp [hNe]

/-- Commutativity of Weierstrass `affineAdd` on `E(F_p) ∪ {(0, 0)}`. -/
theorem affineAdd_comm (P Q : Int × Int) (hP : OnCurveOrInf P) (hQ : OnCurveOrInf Q) :
    affineAdd P.1 P.2 Q.1 Q.2 = affineAdd Q.1 Q.2 P.1 P.2 := by
  rcases hP with ⟨hP1, hP2⟩ | hCP
  · rw [hP1, hP2, affineAdd_zero_left, affineAdd_zero_right hQ]
  · rcases hQ with ⟨hQ1, hQ2⟩ | hCQ
    · rw [hQ1, hQ2, affineAdd_zero_left, affineAdd_zero_right (Or.inr hCP)]
    · have hPyNe := onCurve_y_ne hCP
      have hQyNe := onCurve_y_ne hCQ
      have hPxm := fieldMod_of_lt hCP.1 hCP.2.1
      have hPym := fieldMod_of_lt hCP.2.2.1 hCP.2.2.2.1
      have hQxm := fieldMod_of_lt hCQ.1 hCQ.2.1
      have hQym := fieldMod_of_lt hCQ.2.2.1 hCQ.2.2.2.1
      unfold affineAdd
      simp only [hPyNe, hQyNe, hPxm, hPym, hQxm, hQym, and_false, ↓reduceIte]
      by_cases hX : P.1 = Q.1
      · rw [hX]; simp only [↓reduceIte]
        by_cases hY : P.2 = Q.2
        · rw [hY]
        · have hY' : Q.2 ≠ P.2 := Ne.symm hY
          simp only [hY, hY', ↓reduceIte]
      · have hX' : Q.1 ≠ P.1 := Ne.symm hX
        simp only [hX, hX', ↓reduceIte]
        let s1 := fieldMul (fieldSub Q.2 P.2) (fieldInv (fieldSub Q.1 P.1))
        let s2 := fieldMul (fieldSub P.2 Q.2) (fieldInv (fieldSub P.1 Q.1))
        have hDenNe : (Q.1 - P.1) % FIELD_P ≠ 0 := by
          intro h0
          exact hX (mod_eq_to_eq hCP.1 hCP.2.1 hCQ.1 hCQ.2.1 ((mod_eq_iff_sub_zero Q.1 P.1).mpr h0).symm)
        have hDenNe2 : (P.1 - Q.1) % FIELD_P ≠ 0 := by
          intro h0
          exact hX (mod_eq_to_eq hCP.1 hCP.2.1 hCQ.1 hCQ.2.1 ((mod_eq_iff_sub_zero P.1 Q.1).mpr h0))
        have hS1 : ((Q.1 - P.1) * s1) % FIELD_P = (Q.2 - P.2) % FIELD_P := by
          have hInv := fieldMul_inv_cancel_mod hDenNe
          have hFi : fieldInv ((Q.1 - P.1) % FIELD_P) = fieldInv (Q.1 - P.1) := by
            unfold fieldInv; rw [fieldMod_eq, fieldMod_eq, Int.emod_emod]
          simp only [s1, fieldMul_eq, fieldSub_eq, mod_norm_mul_l, mod_norm_mul_r, hFi]
          calc ((Q.1 - P.1) * ((Q.2 - P.2) * fieldInv (Q.1 - P.1))) % FIELD_P
              = ((Q.2 - P.2) * (((Q.1 - P.1) * fieldInv (Q.1 - P.1)) % FIELD_P)) % FIELD_P := by
                  rw [mod_norm_mul_r]; congr 1; ac_rfl
            _ = (Q.2 - P.2) % FIELD_P := by rw [hInv, Int.mul_one]
        have hS2 : ((P.1 - Q.1) * s2) % FIELD_P = (P.2 - Q.2) % FIELD_P := by
          have hInv := fieldMul_inv_cancel_mod hDenNe2
          have hFi : fieldInv ((P.1 - Q.1) % FIELD_P) = fieldInv (P.1 - Q.1) := by
            unfold fieldInv; rw [fieldMod_eq, fieldMod_eq, Int.emod_emod]
          simp only [s2, fieldMul_eq, fieldSub_eq, mod_norm_mul_l, mod_norm_mul_r, hFi]
          calc ((P.1 - Q.1) * ((P.2 - Q.2) * fieldInv (P.1 - Q.1))) % FIELD_P
              = ((P.2 - Q.2) * (((P.1 - Q.1) * fieldInv (P.1 - Q.1)) % FIELD_P)) % FIELD_P := by
                  rw [mod_norm_mul_r]; congr 1; ac_rfl
            _ = (P.2 - Q.2) % FIELD_P := by rw [hInv, Int.mul_one]
        have hSEq : s1 = s2 := by
          have hMulEq : ((Q.1 - P.1) * s1) % FIELD_P = ((Q.1 - P.1) * s2) % FIELD_P := by
            rw [hS1]
            have hNeg : (Q.1 - P.1) * s2 = -((P.1 - Q.1) * s2) := by
              have : Q.1 - P.1 = -(P.1 - Q.1) := by omega
              rw [this, Int.neg_mul]
            rw [hNeg, ← mod_norm_neg, hS2, mod_norm_neg]
            congr 1; omega
          have hModEq := mod_mul_cancel_left hDenNe hMulEq
          have hp := fieldP_pos
          have hb1 : 0 ≤ s1 ∧ s1 < FIELD_P := by
            simp only [s1, fieldMul_eq]; exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hp⟩
          have hb2 : 0 ≤ s2 ∧ s2 < FIELD_P := by
            simp only [s2, fieldMul_eq]; exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hp⟩
          exact mod_eq_to_eq hb1.1 hb1.2 hb2.1 hb2.2 hModEq
        have hXEq : fieldSub (fieldSub (fieldMul s1 s1) P.1) Q.1 =
            fieldSub (fieldSub (fieldMul s2 s2) Q.1) P.1 := by
          rw [← hSEq]
          simp only [fieldSub_eq, fieldMul_eq, mod_norm_sub_l]
          congr 1; omega
        have hYEq : fieldSub (fieldMul s1 (fieldSub P.1 (fieldSub (fieldSub (fieldMul s1 s1) P.1) Q.1))) P.2 =
            fieldSub (fieldMul s2 (fieldSub Q.1 (fieldSub (fieldSub (fieldMul s2 s2) Q.1) P.1))) Q.2 := by
          rw [← hSEq]
          let x3 := fieldSub (fieldSub (fieldMul s1 s1) P.1) Q.1
          have hx3' : fieldSub (fieldSub (fieldMul s1 s1) Q.1) P.1 = x3 := by
            simp only [x3, fieldSub_eq, fieldMul_eq, mod_norm_sub_l]; congr 1; omega
          change fieldSub (fieldMul s1 (fieldSub P.1 x3)) P.2 =
              fieldSub (fieldMul s1 (fieldSub Q.1 (fieldSub (fieldSub (fieldMul s1 s1) Q.1) P.1))) Q.2
          rw [hx3']
          simp only [fieldSub_eq, fieldMul_eq, mod_norm_sub_l, mod_norm_mul_r]
          apply (mod_eq_iff_sub_zero _ _).mpr
          have hDiff : (s1 * (P.1 - x3) - P.2) - (s1 * (Q.1 - x3) - Q.2) =
              (Q.2 - P.2) - (Q.1 - P.1) * s1 := by
            have h1 : s1 * (P.1 - x3) - s1 * (Q.1 - x3) = s1 * ((P.1 - x3) - (Q.1 - x3)) :=
              (Int.mul_sub _ _ _).symm
            have h2 : (P.1 - x3) - (Q.1 - x3) = -(Q.1 - P.1) := by omega
            have h3 : s1 * (-(Q.1 - P.1)) = -((Q.1 - P.1) * s1) := by rw [Int.mul_neg, Int.mul_comm]
            rw [h2, h3] at h1; omega
          rw [hDiff]
          exact (mod_eq_iff_sub_zero _ _).mp hS1.symm
        exact Prod.ext hXEq hYEq

private theorem affineAdd_neg_cancel {P : Int × Int} (hP : OnCurveOrInf P) :
    affineAdd P.1 P.2 (affineNeg P).1 (affineNeg P).2 = (0, 0) := by
  rcases hP with ⟨h1, h2⟩ | hC
  · unfold affineNeg affineAdd; simp [h1, h2]
  · have hNe : P.2 ≠ 0 := onCurve_y_ne hC
    have hB : (P.2 == 0) = false := beq_false_of_ne hNe
    have hYNe : P.2 ≠ FIELD_P - P.2 := by
      intro hEq; apply onCurve_two_y_ne hC
      have : 2 * P.2 = FIELD_P := by omega
      rw [this, Int.emod_self]
    have hCn := affineNeg_onCurve hC
    have h1 : (affineNeg P).1 = P.1 := by unfold affineNeg; simp [hB]
    have h2 : (affineNeg P).2 = FIELD_P - P.2 := by unfold affineNeg; simp [hB]
    exact affineAdd_zero_of_x_eq_y_ne hC hCn h1.symm (by rw [h2]; exact hYNe)

/-! ## 4. Unified Chord/Tangent Slope Predicate (`IsSlope`) -/

/-- Unified chord/tangent slope characterization on `y² = x³ + 7 (mod FIELD_P)`.
Holds identically for BOTH chord (`px ≠ qx`) AND tangent (`(px, py) = (qx, qy)`). -/
def IsSlope (px py qx qy s : Int) : Prop :=
  (qy - py) % FIELD_P = (s * (qx - px)) % FIELD_P ∧
  (2 * py * s + s * s * (qx - px)) % FIELD_P = (px * px + px * qx + qx * qx) % FIELD_P

private theorem isSlope_comm {px py qx qy s : Int} (h : IsSlope px py qx qy s) :
    IsSlope qx qy px py s := by
  refine ⟨?_, ?_⟩
  · have h1 : py - qy = -(qy - py) := by omega
    have h2 : s * (px - qx) = -(s * (qx - px)) := by
      have : px - qx = -(qx - px) := by omega
      rw [this, Int.mul_neg]
    rw [h1, h2, ← mod_norm_neg (qy - py), h.1, mod_norm_neg]
  · have hId : 2 * qy * s + s * s * (px - qx) =
        (2 * py * s + s * s * (qx - px)) + 2 * s * ((qy - py) - s * (qx - px)) := by
      simp only [Int.mul_sub]
      have a1 : 2 * s * qy = 2 * qy * s := by ac_rfl
      have a2 : 2 * s * py = 2 * py * s := by ac_rfl
      have a3 : 2 * s * (s * qx) = 2 * (s * s * qx) := by ac_rfl
      have a4 : 2 * s * (s * px) = 2 * (s * s * px) := by ac_rfl
      rw [a1, a2, a3, a4]; omega
    rw [hId, Int.add_emod, Int.mul_emod (2 * s), (mod_eq_iff_sub_zero _ _).mp h.1,
        Int.mul_zero, Int.zero_emod, Int.add_zero, Int.emod_emod, h.2]
    congr 1; rw [Int.mul_comm qx px]; omega

private theorem affineAdd_isSlope {P Q : Int × Int}
    (hP : OnCurve P.1 P.2) (hQ : OnCurve Q.1 Q.2)
    (hNe : affineAdd P.1 P.2 Q.1 Q.2 ≠ (0, 0)) :
    ∃ s : Int,
      IsSlope P.1 P.2 Q.1 Q.2 s ∧
      (affineAdd P.1 P.2 Q.1 Q.2).1 = (s * s - P.1 - Q.1) % FIELD_P ∧
      (affineAdd P.1 P.2 Q.1 Q.2).2 = (-P.2 - s * ((affineAdd P.1 P.2 Q.1 Q.2).1 - P.1)) % FIELD_P ∧
      (affineAdd P.1 P.2 Q.1 Q.2).2 = (-Q.2 - s * ((affineAdd P.1 P.2 Q.1 Q.2).1 - Q.1)) % FIELD_P := by
  have hPyNe := onCurve_y_ne hP
  have hQyNe := onCurve_y_ne hQ
  have hPxm := fieldMod_of_lt hP.1 hP.2.1
  have hPym := fieldMod_of_lt hP.2.2.1 hP.2.2.2.1
  have hQxm := fieldMod_of_lt hQ.1 hQ.2.1
  have hQym := fieldMod_of_lt hQ.2.2.1 hQ.2.2.2.1
  by_cases hX : P.1 = Q.1
  · by_cases hY : P.2 = Q.2
    · -- Tangent doubling case (`P = Q`)
      let s := fieldMul (fieldMul (fieldMul P.1 P.1) 3) (fieldInv (fieldMul P.2 2))
      have hAddEq : affineAdd P.1 P.2 Q.1 Q.2 =
          (fieldSub (fieldMul s s) (fieldMul P.1 2),
           fieldSub (fieldMul s (fieldSub P.1 (fieldSub (fieldMul s s) (fieldMul P.1 2)))) P.2) := by
        rw [affineAdd_double_of_eq hP hQ hX hY]; unfold affineDouble
        simp only [hPyNe, ↓reduceIte]; rfl
      have hDenNe : (P.2 * 2) % FIELD_P ≠ 0 := by
        rw [Int.mul_comm]; exact onCurve_two_y_ne hP
      have h2yS : (2 * P.2 * s) % FIELD_P = (3 * (P.1 * P.1)) % FIELD_P := by
        have hInv := fieldMul_inv_cancel_mod hDenNe
        have hFi : fieldInv ((P.2 * 2) % FIELD_P) = fieldInv (P.2 * 2) := by
          unfold fieldInv; rw [fieldMod_eq, fieldMod_eq, Int.emod_emod]
        simp only [s, fieldMul_eq, mod_norm_mul_l, mod_norm_mul_r, hFi]
        calc (2 * P.2 * (P.1 * P.1 * 3 * fieldInv (P.2 * 2))) % FIELD_P
            = (P.1 * P.1 * 3 * (((P.2 * 2) * fieldInv (P.2 * 2)) % FIELD_P)) % FIELD_P := by
                rw [mod_norm_mul_r]; congr 1; ac_rfl
          _ = (3 * (P.1 * P.1)) % FIELD_P := by rw [hInv, Int.mul_one]; congr 1; ac_rfl
      have hSlp : IsSlope P.1 P.2 Q.1 Q.2 s := by
        rw [← hX, ← hY]
        refine ⟨by simp, ?_⟩
        simp only [Int.sub_self, Int.mul_zero, Int.add_zero]
        rw [h2yS]; congr 1; omega
      have hXEq : (affineAdd P.1 P.2 Q.1 Q.2).1 = (s * s - P.1 - Q.1) % FIELD_P := by
        rw [hAddEq, ← hX]
        simp only [fieldSub_eq, fieldMul_eq, mod_norm_sub_l, mod_norm_sub_r]
        congr 1; omega
      have hYEqP : (affineAdd P.1 P.2 Q.1 Q.2).2 = (-P.2 - s * ((affineAdd P.1 P.2 Q.1 Q.2).1 - P.1)) % FIELD_P := by
        rw [hAddEq]
        let x3 := fieldSub (fieldMul s s) (fieldMul P.1 2)
        change fieldSub (fieldMul s (fieldSub P.1 x3)) P.2 = (-P.2 - s * (x3 - P.1)) % FIELD_P
        simp only [fieldSub_eq, fieldMul_eq, mod_norm_sub_l, mod_norm_mul_r]
        congr 1
        have : s * (P.1 - x3) = -(s * (x3 - P.1)) := by
          have h1 : P.1 - x3 = -(x3 - P.1) := by omega
          rw [h1, Int.mul_neg]
        omega
      refine ⟨s, hSlp, hXEq, hYEqP, ?_⟩
      rw [hYEqP, ← hX, ← hY]
    · exact False.elim (hNe (affineAdd_zero_of_x_eq_y_ne hP hQ hX hY))
  · -- Distinct-x chord case (`P.1 ≠ Q.1`)
    let s := fieldMul (fieldSub Q.2 P.2) (fieldInv (fieldSub Q.1 P.1))
    have hAddEq : affineAdd P.1 P.2 Q.1 Q.2 =
        (fieldSub (fieldSub (fieldMul s s) P.1) Q.1,
         fieldSub (fieldMul s (fieldSub P.1 (fieldSub (fieldSub (fieldMul s s) P.1) Q.1))) P.2) := by
      unfold affineAdd
      simp only [hPyNe, hQyNe, hPxm, hQxm, hX, and_false, ↓reduceIte]; rfl
    have hDenNe : (Q.1 - P.1) % FIELD_P ≠ 0 := by
      intro h0
      exact hX (mod_eq_to_eq hP.1 hP.2.1 hQ.1 hQ.2.1 ((mod_eq_iff_sub_zero Q.1 P.1).mpr h0).symm)
    have hS1 : (Q.2 - P.2) % FIELD_P = (s * (Q.1 - P.1)) % FIELD_P := by
      have hInv := fieldMul_inv_cancel_mod hDenNe
      have hFi : fieldInv ((Q.1 - P.1) % FIELD_P) = fieldInv (Q.1 - P.1) := by
        unfold fieldInv; rw [fieldMod_eq, fieldMod_eq, Int.emod_emod]
      simp only [s, fieldMul_eq, fieldSub_eq, mod_norm_mul_l, hFi]
      symm
      calc ((Q.2 - P.2) * fieldInv (Q.1 - P.1) * (Q.1 - P.1)) % FIELD_P
          = ((Q.2 - P.2) * (((Q.1 - P.1) * fieldInv (Q.1 - P.1)) % FIELD_P)) % FIELD_P := by
              rw [mod_norm_mul_r]; congr 1; ac_rfl
        _ = (Q.2 - P.2) % FIELD_P := by rw [hInv, Int.mul_one]
    have hS2 : (2 * P.2 * s + s * s * (Q.1 - P.1)) % FIELD_P = (P.1 * P.1 + P.1 * Q.1 + Q.1 * Q.1) % FIELD_P := by
      apply mod_mul_cancel_right hDenNe
      have hLHS : ((2 * P.2 * s + s * s * (Q.1 - P.1)) * (Q.1 - P.1)) % FIELD_P =
          (Q.2 * Q.2 - P.2 * P.2) % FIELD_P := by
        have hF : (2 * P.2 * s + s * s * (Q.1 - P.1)) * (Q.1 - P.1) =
            2 * P.2 * (s * (Q.1 - P.1)) + (s * (Q.1 - P.1)) * (s * (Q.1 - P.1)) := by
          rw [Int.add_mul]; congr 1 <;> ac_rfl
        rw [hF, Int.add_emod, Int.mul_emod (2 * P.2), Int.mul_emod (s * (Q.1 - P.1)), ← hS1,
            ← Int.mul_emod (2 * P.2), ← Int.mul_emod (Q.2 - P.2), ← Int.add_emod]
        congr 1
        simp only [Int.mul_sub, Int.sub_mul]
        have a1 : 2 * P.2 * Q.2 = 2 * (P.2 * Q.2) := by ac_rfl
        have a2 : Q.2 * P.2 = P.2 * Q.2 := Int.mul_comm _ _
        have a3 : 2 * P.2 * P.2 = 2 * (P.2 * P.2) := by ac_rfl
        rw [a1, a2, a3]; omega
      have hRHS : ((P.1 * P.1 + P.1 * Q.1 + Q.1 * Q.1) * (Q.1 - P.1)) % FIELD_P =
          (Q.1 * Q.1 * Q.1 - P.1 * P.1 * P.1) % FIELD_P := by
        congr 1
        simp only [Int.add_mul, Int.mul_sub]
        have b1 : P.1 * P.1 * Q.1 = P.1 * Q.1 * P.1 := by ac_rfl
        have b2 : P.1 * Q.1 * Q.1 = Q.1 * Q.1 * P.1 := by ac_rfl
        rw [b1, b2]; omega
      rw [hLHS, hRHS, Int.sub_emod, onCurve_eq_mod hQ, onCurve_eq_mod hP, ← Int.sub_emod]
      congr 1; omega
    have hXEq : (affineAdd P.1 P.2 Q.1 Q.2).1 = (s * s - P.1 - Q.1) % FIELD_P := by
      rw [hAddEq]; simp only [fieldSub_eq, fieldMul_eq, mod_norm_sub_l]
    have hYEqP : (affineAdd P.1 P.2 Q.1 Q.2).2 = (-P.2 - s * ((affineAdd P.1 P.2 Q.1 Q.2).1 - P.1)) % FIELD_P := by
      rw [hAddEq]
      let x3 := fieldSub (fieldSub (fieldMul s s) P.1) Q.1
      change fieldSub (fieldMul s (fieldSub P.1 x3)) P.2 = (-P.2 - s * (x3 - P.1)) % FIELD_P
      simp only [fieldSub_eq, fieldMul_eq, mod_norm_sub_l, mod_norm_mul_r]
      congr 1
      have : s * (P.1 - x3) = -(s * (x3 - P.1)) := by
        have h1 : P.1 - x3 = -(x3 - P.1) := by omega
        rw [h1, Int.mul_neg]
      omega
    have hYEqQ : (affineAdd P.1 P.2 Q.1 Q.2).2 = (-Q.2 - s * ((affineAdd P.1 P.2 Q.1 Q.2).1 - Q.1)) % FIELD_P := by
      rw [hYEqP]
      apply (mod_eq_iff_sub_zero _ _).mpr
      have hId : (-P.2 - s * ((affineAdd P.1 P.2 Q.1 Q.2).1 - P.1)) -
          (-Q.2 - s * ((affineAdd P.1 P.2 Q.1 Q.2).1 - Q.1)) =
          (Q.2 - P.2) - s * (Q.1 - P.1) := by
        simp only [Int.mul_sub]; omega
      rw [hId]; exact (mod_eq_iff_sub_zero _ _).mp hS1
    exact ⟨s, ⟨hS1, hS2⟩, hXEq, hYEqP, hYEqQ⟩

/-- Helper: distinct `x`-coordinates guarantee `affineAdd P Q` is `OnCurve` (never `(0, 0)`). -/
private theorem affineAdd_ne_zero_of_x_ne {P Q : Int × Int}
    (hP : OnCurve P.1 P.2) (hQ : OnCurve Q.1 Q.2) (hNeX : P.1 ≠ Q.1) :
    affineAdd P.1 P.2 Q.1 Q.2 ≠ (0, 0) := by
  intro hZ
  have hPyNe := onCurve_y_ne hP
  have hQyNe := onCurve_y_ne hQ
  have hPxm := fieldMod_of_lt hP.1 hP.2.1
  have hPym := fieldMod_of_lt hP.2.2.1 hP.2.2.2.1
  have hQxm := fieldMod_of_lt hQ.1 hQ.2.1
  have hQym := fieldMod_of_lt hQ.2.2.1 hQ.2.2.2.1
  have hD : (Q.1 - P.1) % FIELD_P ≠ 0 := by
    intro h0
    exact hNeX (mod_eq_to_eq hP.1 hP.2.1 hQ.1 hQ.2.1 ((mod_eq_iff_sub_zero Q.1 P.1).mpr h0).symm)
  let s := fieldMul (fieldSub Q.2 P.2) (fieldInv (fieldSub Q.1 P.1))
  have hAdd : affineAdd P.1 P.2 Q.1 Q.2 =
      (fieldSub (fieldSub (fieldMul s s) P.1) Q.1,
       fieldSub (fieldMul s (fieldSub P.1 (fieldSub (fieldSub (fieldMul s s) P.1) Q.1))) P.2) := by
    unfold affineAdd
    simp only [hPyNe, hQyNe, hPxm, hQxm, hNeX, and_false, ↓reduceIte]; rfl
  have hX0 : (s * s - P.1 - Q.1) % FIELD_P = 0 := by
    have h1 := congrArg Prod.fst hZ
    rw [hAdd] at h1; simpa [fieldSub_eq, fieldMul_eq, mod_norm_sub_l] using h1
  have hY0 : (s * (P.1 - (s * s - P.1 - Q.1)) - P.2) % FIELD_P = 0 := by
    have h2 := congrArg Prod.snd hZ
    rw [hAdd] at h2
    simp only [fieldSub_eq, fieldMul_eq, mod_norm_sub_l, mod_norm_mul_r] at h2
    rw [Int.sub_emod, Int.mul_emod s, mod_norm_sub_r P.1, ← Int.mul_emod, ← Int.sub_emod] at h2
    exact h2
  have hInv := fieldMul_inv_cancel_mod hD
  have hFi : fieldInv ((Q.1 - P.1) % FIELD_P) = fieldInv (Q.1 - P.1) := by
    unfold fieldInv; rw [fieldMod_eq, fieldMod_eq, Int.emod_emod]
  have hS : (Q.2 - P.2) % FIELD_P = ((Q.1 - P.1) * s) % FIELD_P := by
    simp only [s, fieldMul_eq, fieldSub_eq, mod_norm_mul_l, mod_norm_mul_r, hFi]
    symm
    calc ((Q.1 - P.1) * ((Q.2 - P.2) * fieldInv (Q.1 - P.1))) % FIELD_P
        = ((Q.2 - P.2) * (((Q.1 - P.1) * fieldInv (Q.1 - P.1)) % FIELD_P)) % FIELD_P := by
            rw [mod_norm_mul_r]; congr 1; ac_rfl
      _ = (Q.2 - P.2) % FIELD_P := by rw [hInv, Int.mul_one]
  have hYEq : P.2 % FIELD_P = (s * P.1) % FIELD_P := by
    have h1 : (s * (P.1 - (s * s - P.1 - Q.1))) % FIELD_P = (s * P.1) % FIELD_P := by
      rw [Int.mul_emod, Int.sub_emod, hX0, Int.sub_zero, Int.emod_emod, ← Int.mul_emod]
    have h2 := (mod_eq_iff_sub_zero _ _).mpr hY0
    rw [h1] at h2; exact h2.symm
  have hQ1 : Q.1 % FIELD_P = (s * s - P.1) % FIELD_P := by
    apply (mod_eq_iff_sub_zero _ _).mpr
    have : Q.1 - (s * s - P.1) = -(s * s - P.1 - Q.1) := by omega
    rw [this, ← mod_norm_neg, hX0]; simp
  have hQ2 : Q.2 % FIELD_P = (s * Q.1) % FIELD_P := by
    have h1 : Q.2 = P.2 + (Q.2 - P.2) := by omega
    rw [h1, Int.add_emod, hYEq, hS, ← Int.add_emod]
    congr 1; simp only [Int.sub_mul]; rw [Int.mul_comm s P.1, Int.mul_comm s Q.1]; omega
  have h7P : (P.1 * P.1 * Q.1) % FIELD_P = 7 % FIELD_P := by
    have h1 : (P.2 * P.2 - P.1 * P.1 * P.1) % FIELD_P = 7 % FIELD_P := by
      rw [Int.sub_emod, onCurve_eq_mod hP, ← Int.sub_emod]; congr 1; omega
    rw [← h1, Int.sub_emod, Int.mul_emod P.2 P.2, hYEq, ← Int.mul_emod, ← Int.sub_emod]
    have h2 : (s * P.1 * (s * P.1) - P.1 * P.1 * P.1) % FIELD_P =
        (P.1 * P.1 * (s * s - P.1)) % FIELD_P := by
      congr 1; rw [Int.mul_sub]; congr 1 <;> ac_rfl
    rw [h2, Int.mul_emod (P.1 * P.1), hQ1, ← Int.mul_emod]
  have h7Q : (Q.1 * Q.1 * P.1) % FIELD_P = 7 % FIELD_P := by
    have h1 : (Q.2 * Q.2 - Q.1 * Q.1 * Q.1) % FIELD_P = 7 % FIELD_P := by
      rw [Int.sub_emod, onCurve_eq_mod hQ, ← Int.sub_emod]; congr 1; omega
    rw [← h1, Int.sub_emod, Int.mul_emod Q.2 Q.2, hQ2, ← Int.mul_emod, ← Int.sub_emod]
    have hS2 : (s * s - Q.1) % FIELD_P = P.1 % FIELD_P := by
      apply (mod_eq_iff_sub_zero _ _).mpr
      have : s * s - Q.1 - P.1 = s * s - P.1 - Q.1 := by omega
      rw [this]; exact hX0
    have h2 : (s * Q.1 * (s * Q.1) - Q.1 * Q.1 * Q.1) % FIELD_P =
        (Q.1 * Q.1 * (s * s - Q.1)) % FIELD_P := by
      congr 1; rw [Int.mul_sub]; congr 1 <;> ac_rfl
    rw [h2, Int.mul_emod (Q.1 * Q.1), ← hS2, ← Int.mul_emod]
  have hProd0 : (P.1 * Q.1 * (P.1 - Q.1)) % FIELD_P = 0 := by
    have hId : P.1 * Q.1 * (P.1 - Q.1) = P.1 * P.1 * Q.1 - Q.1 * Q.1 * P.1 := by
      rw [Int.mul_sub]; congr 1 <;> ac_rfl
    rw [hId]; exact (mod_eq_iff_sub_zero _ _).mp (h7P.trans h7Q.symm)
  have hPQ0 : (P.1 * Q.1) % FIELD_P = 0 := by
    rcases (mod_mul_eq_zero_iff (P.1 * Q.1) (P.1 - Q.1)).mp hProd0 with hL | hR
    · exact hL
    · exfalso
      exact hNeX (mod_eq_to_eq hP.1 hP.2.1 hQ.1 hQ.2.1 ((mod_eq_iff_sub_zero P.1 Q.1).mpr hR))
  have h70 : (7 : Int) % FIELD_P = 0 := by
    rw [← h7P]
    have hId : P.1 * P.1 * Q.1 = P.1 * (P.1 * Q.1) := by ac_rfl
    rw [hId, Int.mul_emod, hPQ0, Int.mul_zero, Int.zero_emod]
  have h7Ne : (7 : Int) % FIELD_P ≠ 0 := by unfold FIELD_P; decide +kernel
  exact h7Ne h70

private theorem affineAdd_eq_zero_imp_neg {A B : Int × Int}
    (hCA : OnCurve A.1 A.2) (hCB : OnCurve B.1 B.2)
    (hZ : affineAdd A.1 A.2 B.1 B.2 = (0, 0)) : A = affineNeg B := by
  have hX : A.1 = B.1 := by
    apply Classical.byContradiction; intro hNeX
    exact affineAdd_ne_zero_of_x_ne hCA hCB hNeX hZ
  have hYNe : A.2 ≠ B.2 := by
    intro hY
    rw [affineAdd_double_of_eq hCA hCB hX hY] at hZ
    exact onCurve_y_ne (affineDouble_onCurve prime_fieldP hCA) (by rw [hZ])
  rcases onCurve_x_eq_iff_y hCA hCB hX with hEqY | hSum0
  · exact False.elim (hYNe hEqY)
  · have hNegY : A.2 = FIELD_P - B.2 := by
      have hMod : A.2 % FIELD_P = (FIELD_P - B.2) % FIELD_P := by
        apply (mod_eq_iff_sub_zero _ _).mpr
        have : A.2 - (FIELD_P - B.2) = (A.2 + B.2) - FIELD_P := by omega
        rw [this, Int.sub_emod, Int.emod_self, Int.sub_zero, Int.emod_emod]; exact hSum0
      have hb0 := hCB.2.2.1; have hb1 := hCB.2.2.2.1; have hbNe := onCurve_y_ne hCB
      exact mod_eq_to_eq hCA.2.2.1 hCA.2.2.2.1 (by omega) (by omega) hMod
    have hB : (B.2 == 0) = false := beq_false_of_ne (onCurve_y_ne hCB)
    unfold affineNeg; simp only [hB, Bool.false_eq_true, ↓reduceIte]
    exact Prod.ext hX hNegY

/-- Negation distributes over `affineAdd` on `OnCurve` points. -/
private theorem affineAdd_neg_eq {A B : Int × Int}
    (hCA : OnCurve A.1 A.2) (hCB : OnCurve B.1 B.2) :
    affineAdd (affineNeg A).1 (affineNeg A).2 (affineNeg B).1 (affineNeg B).2 =
    affineNeg (affineAdd A.1 A.2 B.1 B.2) := by
  by_cases hZ : affineAdd A.1 A.2 B.1 B.2 = (0, 0)
  · have hA : A = affineNeg B := affineAdd_eq_zero_imp_neg hCA hCB hZ
    rw [hZ, hA, affineNeg_invol (Or.inr hCB), affineAdd_neg_cancel (Or.inr hCB)]; rfl
  · have hCAB : OnCurve (affineAdd A.1 A.2 B.1 B.2).1 (affineAdd A.1 A.2 B.1 B.2).2 := by
      rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hCA) (Or.inr hCB) with ⟨h1, h2⟩ | hC
      · exact False.elim (hZ (Prod.ext h1 h2))
      · exact hC
    obtain ⟨s, hSlp, hABx, hAByA, _⟩ := affineAdd_isSlope hCA hCB hZ
    have hBA := beq_false_of_ne (onCurve_y_ne hCA)
    have hBB := beq_false_of_ne (onCurve_y_ne hCB)
    have hBAB := beq_false_of_ne (onCurve_y_ne hCAB)
    have hCnA := affineNeg_onCurve hCA
    have hCnB := affineNeg_onCurve hCB
    have hNZ2 : affineAdd (affineNeg A).1 (affineNeg A).2 (affineNeg B).1 (affineNeg B).2 ≠ (0, 0) := by
      intro hZ2
      have hEq := affineAdd_eq_zero_imp_neg hCnA hCnB hZ2
      rw [affineNeg_invol (Or.inr hCB)] at hEq
      have hEq2 : A = affineNeg B := by
        have := congrArg affineNeg hEq; rw [affineNeg_invol (Or.inr hCA)] at this; exact this
      rw [hEq2, affineAdd_comm (affineNeg B) B (Or.inr hCnB) (Or.inr hCB),
          affineAdd_neg_cancel (Or.inr hCB)] at hZ
      exact hZ rfl
    have hCR2 : OnCurve (affineAdd (affineNeg A).1 (affineNeg A).2 (affineNeg B).1 (affineNeg B).2).1
        (affineAdd (affineNeg A).1 (affineNeg A).2 (affineNeg B).1 (affineNeg B).2).2 := by
      rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hCnA) (Or.inr hCnB) with ⟨h1, h2⟩ | hC
      · exact False.elim (hNZ2 (Prod.ext h1 h2))
      · exact hC
    obtain ⟨s', hSlp', hX', hY', _⟩ := affineAdd_isSlope hCnA hCnB hNZ2
    have hS' : s' % FIELD_P = (-s) % FIELD_P := by
      unfold affineNeg at hSlp' hCnA hCnB
      simp only [hBA, hBB, Bool.false_eq_true, ↓reduceIte] at hSlp' hCnA hCnB
      by_cases hX : A.1 = B.1
      · have hY : A.2 = B.2 := by
          rcases onCurve_x_eq_iff_y hCA hCB hX with hEq | hSum
          · exact hEq
          · exact False.elim (hZ (affineAdd_zero_of_x_eq_y_ne hCA hCB hX
              (onCurve_y_ne_of_add_zero hCA hCB hSum)))
        apply mod_mul_cancel_left (onCurve_two_y_ne hCA)
        have h1 := hSlp.2; have h2 := hSlp'.2
        rw [hX, Int.sub_self, Int.mul_zero, Int.add_zero] at h1 h2
        have hNeg2 : (2 * (FIELD_P - A.2) * s') % FIELD_P = (-(2 * A.2 * s')) % FIELD_P := by
          have : 2 * (FIELD_P - A.2) * s' = -(2 * A.2 * s') + FIELD_P * (2 * s') := by
            simp only [Int.mul_sub, Int.sub_mul]
            have : 2 * FIELD_P * s' = FIELD_P * (2 * s') := by ac_rfl
            omega
          rw [this, Int.add_mul_emod_self_left]
        rw [hNeg2] at h2
        have h3 : (2 * A.2 * s') % FIELD_P = (-(2 * A.2 * s)) % FIELD_P := by
          rw [← mod_norm_neg, h1, ← h2, mod_norm_neg, Int.neg_neg]
        rw [Int.mul_neg]; exact h3
      · have hDNe : (B.1 - A.1) % FIELD_P ≠ 0 := by
          intro h0; exact hX (mod_eq_to_eq hCA.1 hCA.2.1 hCB.1 hCB.2.1 ((mod_eq_iff_sub_zero B.1 A.1).mpr h0).symm)
        apply mod_mul_cancel_right hDNe
        rw [← hSlp'.1, Int.neg_mul, ← mod_norm_neg, ← hSlp.1, mod_norm_neg]
        congr 1; omega
    have hXEq : (affineAdd (affineNeg A).1 (affineNeg A).2 (affineNeg B).1 (affineNeg B).2).1 =
        (affineNeg (affineAdd A.1 A.2 B.1 B.2)).1 := by
      have hCnAB := affineNeg_onCurve hCAB
      apply mod_eq_to_eq hCR2.1 hCR2.2.1 hCnAB.1 hCnAB.2.1
      unfold affineNeg at hX' ⊢
      simp only [hBA, hBB, hBAB, Bool.false_eq_true, ↓reduceIte] at hX' ⊢
      rw [hX', hABx, Int.emod_emod, Int.emod_emod]
      rw [Int.sub_emod, Int.sub_emod (s' * s'), Int.mul_emod s' s', hS', ← Int.mul_emod, Int.neg_mul_neg,
          ← Int.sub_emod (s * s), mod_norm_sub_l, mod_norm_sub_r]
    have hYEq : (affineAdd (affineNeg A).1 (affineNeg A).2 (affineNeg B).1 (affineNeg B).2).2 =
        (affineNeg (affineAdd A.1 A.2 B.1 B.2)).2 := by
      have hCnAB := affineNeg_onCurve hCAB
      apply mod_eq_to_eq hCR2.2.2.1 hCR2.2.2.2.1 hCnAB.2.2.1 hCnAB.2.2.2.1
      unfold affineNeg at hY' hXEq ⊢
      simp only [hBA, hBB, hBAB, Bool.false_eq_true, ↓reduceIte] at hY' hXEq ⊢
      rw [hY', hXEq, Int.emod_emod, fieldP_sub_mod, ← mod_norm_neg, hAByA, mod_norm_neg]
      rw [Int.sub_emod, Int.mul_emod s', hS', ← Int.mul_emod, ← Int.sub_emod]
      have hF : -(FIELD_P - A.2) - (-s) * ((affineAdd A.1 A.2 B.1 B.2).1 - A.1) =
          -(-A.2 - s * ((affineAdd A.1 A.2 B.1 B.2).1 - A.1)) - FIELD_P := by
        rw [Int.neg_mul]; omega
      rw [hF, Int.sub_emod, Int.emod_self, Int.sub_zero, Int.emod_emod, ← mod_norm_neg]
    exact Prod.ext hXEq hYEq

/-- Cancellation law: `(P + Q) + (-Q) = P` on `E(F_p) ∪ {(0, 0)}`. -/
private theorem affineAdd_cancel_right (P Q : Int × Int)
    (hP : OnCurveOrInf P) (hQ : OnCurveOrInf Q) :
    let PQ := affineAdd P.1 P.2 Q.1 Q.2
    let nQ := affineNeg Q
    affineAdd PQ.1 PQ.2 nQ.1 nQ.2 = P := by
  dsimp only
  rcases hP with ⟨hP1, hP2⟩ | hCP
  · rw [hP1, hP2, affineAdd_zero_left, affineAdd_neg_cancel hQ]
    exact Prod.ext hP1.symm hP2.symm
  · rcases hQ with ⟨hQ1, hQ2⟩ | hCQ
    · rw [hQ1, hQ2, affineAdd_zero_right (Or.inr hCP)]
      unfold affineNeg; simp [hQ2]
      exact affineAdd_zero_right (Or.inr hCP)
    · by_cases hZero : affineAdd P.1 P.2 Q.1 Q.2 = (0, 0)
      · rw [hZero, affineAdd_zero_left]
        exact (affineAdd_eq_zero_imp_neg hCP hCQ hZero).symm
      · let PQ := affineAdd P.1 P.2 Q.1 Q.2
        change affineAdd PQ.1 PQ.2 (affineNeg Q).1 (affineNeg Q).2 = P
        have hCPQ : OnCurve PQ.1 PQ.2 := by
          rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hCP) (Or.inr hCQ) with ⟨h1, h2⟩ | hC
          · exact False.elim (hZero (Prod.ext h1 h2))
          · exact hC
        have hCnQ : OnCurve (affineNeg Q).1 (affineNeg Q).2 := affineNeg_onCurve hCQ
        obtain ⟨s, hSlp, hPQx, hPQyP, hPQyQ⟩ := affineAdd_isSlope hCP hCQ hZero
        change PQ.1 = _ at hPQx
        change PQ.2 = (-P.2 - s * (PQ.1 - P.1)) % FIELD_P at hPQyP
        change PQ.2 = (-Q.2 - s * (PQ.1 - Q.1)) % FIELD_P at hPQyQ
        have hPQx_m : PQ.1 % FIELD_P = (s * s - P.1 - Q.1) % FIELD_P := by rw [hPQx, Int.emod_emod]
        have hPQyQ_m : PQ.2 % FIELD_P = (-Q.2 - s * (PQ.1 - Q.1)) % FIELD_P := by rw [hPQyQ, Int.emod_emod]
        have hQyNe := onCurve_y_ne hCQ
        have hBQ : (Q.2 == 0) = false := beq_false_of_ne hQyNe
        have hnQ1 : (affineNeg Q).1 = Q.1 := by unfold affineNeg; simp [hBQ]
        have hnQ2 : (affineNeg Q).2 = FIELD_P - Q.2 := by unfold affineNeg; simp [hBQ]
        have hNotNeg : PQ ≠ Q := by
          intro hEq
          have hPQy' : Q.2 = (-Q.2 - s * (Q.1 - Q.1)) % FIELD_P := by
            have h1 := hPQyQ; rw [hEq] at h1; exact h1
          simp only [Int.sub_self, Int.mul_zero, Int.sub_zero] at hPQy'
          apply onCurve_two_y_ne hCQ
          have h0 := (mod_eq_iff_sub_zero Q.2 (-Q.2)).mp
            (by rw [Int.emod_eq_of_lt hCQ.2.2.1 hCQ.2.2.2.1]; exact hPQy')
          have : Q.2 - (-Q.2) = 2 * Q.2 := by omega
          rw [← this]; exact h0
        have hSlpBack : IsSlope PQ.1 PQ.2 (affineNeg Q).1 (affineNeg Q).2 (-s) := by
          rw [hnQ1, hnQ2]
          refine ⟨?_, ?_⟩
          · rw [Int.sub_emod, fieldP_sub_mod, hPQyQ_m, ← Int.sub_emod]
            congr 1; simp only [Int.mul_sub, Int.neg_mul]; omega
          · have hCom := isSlope_comm hSlp
            have hEq1 : (2 * PQ.2 * (-s) + (-s) * (-s) * (Q.1 - PQ.1)) % FIELD_P =
                (2 * Q.2 * s + s * s * (PQ.1 - Q.1)) % FIELD_P := by
              rw [Int.neg_mul_neg, Int.add_emod, Int.mul_emod (2 * PQ.2), Int.mul_emod 2 PQ.2, hPQyQ_m,
                  ← Int.mul_emod 2, ← Int.mul_emod, ← Int.add_emod]
              congr 1
              simp only [Int.mul_sub, Int.sub_mul, Int.mul_neg, Int.neg_mul]
              have a1 : 2 * (s * PQ.1) * s = 2 * (s * s * PQ.1) := by ac_rfl
              have a2 : 2 * (s * Q.1) * s = 2 * (s * s * Q.1) := by ac_rfl
              rw [a1, a2]; omega
            rw [hEq1]
            apply (mod_eq_iff_sub_zero _ _).mpr
            have hDiff :
                ((2 * Q.2 * s + s * s * ((s * s - P.1 - Q.1) - Q.1)) -
                 ((s * s - P.1 - Q.1) * (s * s - P.1 - Q.1) + (s * s - P.1 - Q.1) * Q.1 + Q.1 * Q.1)) =
                (2 * Q.2 * s + s * s * (P.1 - Q.1)) - (Q.1 * Q.1 + Q.1 * P.1 + P.1 * P.1) := by
              exact pexpr_eq_of_sub_nil
                (.sub
                  (.add (.mul (.mul (.const 2) (.var 2)) (.var 3))
                        (.mul (.mul (.var 3) (.var 3))
                              (.sub (.sub (.sub (.mul (.var 3) (.var 3)) (.var 0)) (.var 1)) (.var 1))))
                  (.add (.add (.mul (.sub (.sub (.mul (.var 3) (.var 3)) (.var 0)) (.var 1))
                                    (.sub (.sub (.mul (.var 3) (.var 3)) (.var 0)) (.var 1)))
                              (.mul (.sub (.sub (.mul (.var 3) (.var 3)) (.var 0)) (.var 1)) (.var 1)))
                        (.mul (.var 1) (.var 1))))
                (.sub (.add (.mul (.mul (.const 2) (.var 2)) (.var 3))
                            (.mul (.mul (.var 3) (.var 3)) (.sub (.var 0) (.var 1))))
                      (.add (.add (.mul (.var 1) (.var 1)) (.mul (.var 1) (.var 0)))
                            (.mul (.var 0) (.var 0))))
                (by decide +kernel) [P.1, Q.1, Q.2, s]
            have hModPQ :
                ((2 * Q.2 * s + s * s * (PQ.1 - Q.1)) -
                 (PQ.1 * PQ.1 + PQ.1 * Q.1 + Q.1 * Q.1)) % FIELD_P =
                ((2 * Q.2 * s + s * s * ((s * s - P.1 - Q.1) - Q.1)) -
                 ((s * s - P.1 - Q.1) * (s * s - P.1 - Q.1) + (s * s - P.1 - Q.1) * Q.1 + Q.1 * Q.1)) % FIELD_P := by
              rw [Int.sub_emod, Int.add_emod (2 * Q.2 * s),
                  Int.mul_emod (s * s), Int.sub_emod PQ.1 Q.1, hPQx_m,
                  ← Int.sub_emod (s * s - P.1 - Q.1) Q.1, ← Int.mul_emod (s * s),
                  ← Int.add_emod (2 * Q.2 * s),
                  Int.add_emod _ (Q.1 * Q.1), Int.add_emod (PQ.1 * PQ.1),
                  Int.mul_emod PQ.1 PQ.1, Int.mul_emod PQ.1 Q.1, hPQx_m,
                  ← Int.mul_emod (s * s - P.1 - Q.1) (s * s - P.1 - Q.1),
                  ← Int.mul_emod (s * s - P.1 - Q.1) Q.1,
                  ← Int.add_emod (_ * _), ← Int.add_emod _ (Q.1 * Q.1), ← Int.sub_emod]
            rw [hModPQ, hDiff]
            exact (mod_eq_iff_sub_zero _ _).mp hCom.2
        have hResNe : affineAdd PQ.1 PQ.2 (affineNeg Q).1 (affineNeg Q).2 ≠ (0, 0) := by
          intro hZ
          have hEq := affineAdd_eq_zero_imp_neg hCPQ hCnQ hZ
          rw [affineNeg_invol (Or.inr hCQ)] at hEq
          exact hNotNeg hEq
        obtain ⟨s', hSlp', hRx, hRy1, hRy2⟩ := affineAdd_isSlope hCPQ hCnQ hResNe
        have hS'Eq : s' % FIELD_P = (-s) % FIELD_P := by
          by_cases hXEq : PQ.1 = (affineNeg Q).1
          · apply mod_mul_cancel_left (onCurve_two_y_ne hCPQ)
            have h1 := hSlp'.2; have h2 := hSlpBack.2
            rw [hXEq, Int.sub_self, Int.mul_zero, Int.add_zero] at h1 h2
            rw [h1, h2]
          · have hDNe : ((affineNeg Q).1 - PQ.1) % FIELD_P ≠ 0 := by
              intro h0
              exact hXEq (mod_eq_to_eq hCPQ.1 hCPQ.2.1 hCnQ.1 hCnQ.2.1 ((mod_eq_iff_sub_zero _ _).mpr h0).symm)
            apply mod_mul_cancel_right hDNe
            rw [← hSlp'.1, ← hSlpBack.1]
        have hCR : OnCurve (affineAdd PQ.1 PQ.2 (affineNeg Q).1 (affineNeg Q).2).1
            (affineAdd PQ.1 PQ.2 (affineNeg Q).1 (affineNeg Q).2).2 := by
          rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hCPQ) (Or.inr hCnQ) with ⟨h1, h2⟩ | hC
          · exact False.elim (hResNe (Prod.ext h1 h2))
          · exact hC
        have hFinalX : (affineAdd PQ.1 PQ.2 (affineNeg Q).1 (affineNeg Q).2).1 = P.1 := by
          apply mod_eq_to_eq hCR.1 hCR.2.1 hCP.1 hCP.2.1
          rw [hRx, hnQ1, Int.emod_emod]
          rw [Int.sub_emod, Int.sub_emod (s' * s'), Int.mul_emod s' s', hS'Eq, ← Int.mul_emod,
              Int.neg_mul_neg, hPQx_m, ← Int.sub_emod (s * s), ← Int.sub_emod]
          congr 1; omega
        have hFinalY : (affineAdd PQ.1 PQ.2 (affineNeg Q).1 (affineNeg Q).2).2 = P.2 := by
          apply mod_eq_to_eq hCR.2.2.1 hCR.2.2.2.1 hCP.2.2.1 hCP.2.2.2.1
          rw [hRy2, hFinalX, hnQ1, hnQ2, Int.emod_emod]
          have h1 : (-(FIELD_P - Q.2) - s' * (P.1 - Q.1)) % FIELD_P =
              (Q.2 + s * (P.1 - Q.1)) % FIELD_P := by
            rw [Int.sub_emod, Int.mul_emod s', hS'Eq, ← Int.mul_emod, Int.neg_mul, ← Int.sub_emod]
            have hF : -(FIELD_P - Q.2) - -(s * (P.1 - Q.1)) = (Q.2 + s * (P.1 - Q.1)) - FIELD_P := by omega
            rw [hF, Int.sub_emod, Int.emod_self, Int.sub_zero, Int.emod_emod]
          rw [h1, Int.add_emod]
          have hSlpC := (isSlope_comm hSlp).1
          rw [← hSlpC, ← Int.add_emod]
          congr 1; omega
        exact Prod.ext hFinalX hFinalY

/-! ## 5. Degree-≤4 Closed-Form Weierstrass Slope Identities (Instant Kernel Check) -/

-- Helper PExpr constructors for concise readable identities:
private abbrev P0 := PExpr.var 0
private abbrev P1 := PExpr.var 1
private abbrev P2 := PExpr.var 2
private abbrev P3 := PExpr.var 3
private abbrev P4 := PExpr.var 4
private def pAdd (a b : PExpr) : PExpr := .add a b
private def pSub (a b : PExpr) : PExpr := .sub a b
private def pMul (a b : PExpr) : PExpr := .mul a b
private def pNeg (a : PExpr) : PExpr := .neg a
private def pSq (a : PExpr) : PExpr := .mul a a

-- Variables: `[x1, x2, x3, s1, s2]` (`P0..P4`).
private def c3_D : PExpr :=
  pAdd (pSub (pMul (pSub P2 P0) (pAdd (pAdd P0 P1) P2)) (pMul (pSq P4) (pSub P2 P1)))
       (pMul (pSq P3) (pSub P0 P1))
private def c3_x12 : PExpr := pSub (pSub (pSq P3) P0) P1
private def c3_x23 : PExpr := pSub (pSub (pSq P4) P1) P2
private def c3_d3  : PExpr := pSub P2 c3_x12
private def c3_d4  : PExpr := pSub c3_x23 P0
private def c3_ds  : PExpr := pSub P4 P3
private def c3_n3  : PExpr := pAdd c3_D (pMul c3_ds (pAdd (pMul P4 (pSub P2 P1)) (pMul P3 (pSub c3_x12 P1))))
private def c3_n4  : PExpr := pNeg (pAdd c3_D (pMul c3_ds (pAdd (pMul P4 (pSub c3_x23 P1)) (pMul P3 (pSub P0 P1)))))
private def c3_m3  : PExpr := pAdd (pSub (pSq P3) (pMul P3 P4)) (pSub P2 P0)
private def c3_m4  : PExpr := pAdd (pSub (pMul P3 P4) (pSq P4)) (pSub P2 P0)

/-- Degree-4 factorization: `c3_n3 = d3 * (s1² - s1·s2 + x3 - x1)`. -/
private theorem poly_n3_factor (x1 x2 x3 s1 s2 : Int) :
    pexprEval [x1, x2, x3, s1, s2] c3_n3 =
    (x3 - (s1 * s1 - x1 - x2)) * (s1 * s1 - s1 * s2 + (x3 - x1)) :=
  pexpr_eq_of_sub_nil c3_n3 (pMul c3_d3 c3_m3) (by decide +kernel) [x1, x2, x3, s1, s2]

/-- Degree-4 factorization: `c3_n4 = d4 * (s1·s2 - s2² + x3 - x1)`. -/
private theorem poly_n4_factor (x1 x2 x3 s1 s2 : Int) :
    pexprEval [x1, x2, x3, s1, s2] c3_n4 =
    ((s2 * s2 - x2 - x3) - x1) * (s1 * s2 - s2 * s2 + (x3 - x1)) :=
  pexpr_eq_of_sub_nil c3_n4 (pMul c3_d4 c3_m4) (by decide +kernel) [x1, x2, x3, s1, s2]

/-- Universal degree-4 y-coordinate identity shared by BOTH generic (Case 3) AND tangent (Case 4)! -/
private theorem poly_y_closed (x1 x2 x3 s1 s2 : Int) :
    let ds := s2 - s1
    let m3 := s1 * s1 - s1 * s2 + (x3 - x1)
    let m4 := s1 * s2 - s2 * s2 + (x3 - x1)
    let x12 := s1 * s1 - x1 - x2
    ds * (s1 * (x1 - x2) - s2 * (x3 - x2)) - (m3 * m3 - ds * ds * (x12 + x3)) + m3 * x3 - m4 * x1 = 0 :=
  pexpr_zero_of_nil
    (pSub (pAdd (pSub (pMul c3_ds (pSub (pMul P3 (pSub P0 P1)) (pMul P4 (pSub P2 P1))))
                      (pSub (pSq c3_m3) (pMul (pSq c3_ds) (pAdd c3_x12 P2))))
                (pMul c3_m3 P2))
          (pMul c3_m4 P0))
    (by decide +kernel) [x1, x2, x3, s1, s2]

-- **Case 4 (Tangent: `P + Q = R`, variables `[x12, x2, s1, s2]`):**
private def c4_x1   : PExpr := pSub (pSub (pSq P2) P1) P0
private def c4_x23  : PExpr := pSub (pSub (pSq P3) P1) P0
private def c4_dx   : PExpr := pSub P0 P1
private def c4_rel2 : PExpr :=
  pAdd (pMul (pMul P2 P3) c4_dx) (pAdd (pAdd (pSq P1) (pMul P1 P0)) (pSq P0))
private def c4_m3   : PExpr := pAdd (pSub (pSq P2) (pMul P2 P3)) (pSub P0 c4_x1)
private def c4_m4   : PExpr := pAdd (pSub (pMul P2 P3) (pSq P3)) (pSub P0 c4_x1)

/-- Degree-3 tangent slope identity: `3·x12² - (x12 - x2)·m3 = rel2`. -/
private theorem poly_c4_s3 (x12 x2 s1 s2 : Int) :
    3 * (x12 * x12) - (x12 - x2) * (s1 * s1 - s1 * s2 + (x12 - (s1 * s1 - x2 - x12))) =
    pexprEval [x12, x2, s1, s2] c4_rel2 :=
  pexpr_eq_of_sub_nil (pSub (pMul (.const 3) (pSq P0)) (pMul c4_dx c4_m3)) c4_rel2
    (by decide +kernel) [x12, x2, s1, s2]

/-- Degree-3 tangent chord identity: `-( -(s1+s2)(x12-x2) ) - s2(x23-x2) - s1(x1-x2) = (s2+s1)·m4`. -/
private theorem poly_c4_s4 (x12 x2 s1 s2 : Int) :
    -(-(s1 + s2) * (x12 - x2)) - s2 * ((s2 * s2 - x2 - x12) - x2) - s1 * ((s1 * s1 - x2 - x12) - x2) =
    (s2 + s1) * (s1 * s2 - s2 * s2 + (x12 - (s1 * s1 - x2 - x12))) :=
  pexpr_eq_of_sub_nil
    (pSub (pSub (pNeg (pMul (pNeg (pAdd P2 P3)) c4_dx)) (pMul P3 (pSub c4_x23 P1)))
          (pMul P2 (pSub c4_x1 P1)))
    (pMul (pAdd P3 P2) c4_m4)
    (by decide +kernel) [x12, x2, s1, s2]

/-! ## 6. Complete Algebraic Proof of `affineAdd_assoc_of_prime` & Capstones -/

/-- **Unified Associativity Closer (shared by BOTH Generic Case 3 AND Tangent Case 4!):**
Whenever `(s2 - s1) ≠ 0 (mod p)` and the outer slopes satisfy the universal Weierstrass
closed form `(s2 - s1)·s3 ≡ s1² - s1·s2 + R.1 - P.1` and `(s2 - s1)·s4 ≡ s1·s2 - s2² + R.1 - P.1`,
it immediately follows that `(P + Q) + R = P + (Q + R)`! -/
private theorem affineAdd_eq_of_slope_closedForm
    {P Q R PQ QR L R' : Int × Int} {s1 s2 s3 s4 : Int}
    (hCL : OnCurve L.1 L.2) (hCR' : OnCurve R'.1 R'.2)
    (hDsNe : (s2 - s1) % FIELD_P ≠ 0)
    (hPQx_m : PQ.1 % FIELD_P = (s1 * s1 - Q.1 - P.1) % FIELD_P)
    (hQRx_m : QR.1 % FIELD_P = (s2 * s2 - Q.1 - R.1) % FIELD_P)
    (hLx : L.1 = (s3 * s3 - PQ.1 - R.1) % FIELD_P)
    (hLy : L.2 = (-R.2 - s3 * (L.1 - R.1)) % FIELD_P)
    (hRx : R'.1 = (s4 * s4 - P.1 - QR.1) % FIELD_P)
    (hRy : R'.2 = (-P.2 - s4 * (R'.1 - P.1)) % FIELD_P)
    (hM3 : ((s2 - s1) * s3) % FIELD_P = (s1 * s1 - s1 * s2 + (R.1 - P.1)) % FIELD_P)
    (hM4 : ((s2 - s1) * s4) % FIELD_P = (s1 * s2 - s2 * s2 + (R.1 - P.1)) % FIELD_P)
    (hP2mR2 : (P.2 - R.2) % FIELD_P = (s1 * (P.1 - Q.1) - s2 * (R.1 - Q.1)) % FIELD_P) :
    L = R' := by
  let ds := s2 - s1
  let m3 := s1 * s1 - s1 * s2 + (R.1 - P.1)
  let m4 := s1 * s2 - s2 * s2 + (R.1 - P.1)
  have hS3mS4 : (s3 - s4) % FIELD_P = ds % FIELD_P := by
    apply mod_mul_cancel_left hDsNe
    rw [Int.mul_sub, Int.sub_emod, hM3, hM4, ← Int.sub_emod]
    congr 1
    simp only [ds, Int.mul_sub, Int.sub_mul]
    rw [Int.mul_comm s2 s1]; omega
  have hS3pS4 : (ds * (s3 + s4)) % FIELD_P = (s1 * s1 - s2 * s2 + 2 * (R.1 - P.1)) % FIELD_P := by
    rw [Int.mul_add, Int.add_emod, hM3, hM4, ← Int.add_emod]
    congr 1; omega
  have hXEq : L.1 = R'.1 := by
    apply mod_eq_to_eq hCL.1 hCL.2.1 hCR'.1 hCR'.2.1
    apply mod_mul_cancel_left hDsNe
    rw [hLx, hRx, mod_norm_mul_r, mod_norm_mul_r]
    apply (mod_eq_iff_sub_zero _ _).mpr
    have hDiffS : (ds * (s3 * s3 - s4 * s4)) % FIELD_P = (ds * (s1 * s1 - s2 * s2 + 2 * (R.1 - P.1))) % FIELD_P := by
      have hF : ds * (s3 * s3 - s4 * s4) = (s3 - s4) * (ds * (s3 + s4)) := by
        simp only [Int.mul_sub, Int.sub_mul, Int.mul_add]
        have a1 : s3 * (ds * s3) = ds * (s3 * s3) := by ac_rfl
        have a2 : s3 * (ds * s4) = s4 * (ds * s3) := by ac_rfl
        have a3 : s4 * (ds * s4) = ds * (s4 * s4) := by ac_rfl
        rw [a1, a2, a3]; omega
      rw [hF, Int.mul_emod (s3 - s4), hS3mS4, hS3pS4, ← Int.mul_emod]
    have hDiffP : (PQ.1 + R.1 - P.1 - QR.1) % FIELD_P = (s1 * s1 - s2 * s2 + 2 * (R.1 - P.1)) % FIELD_P := by
      rw [Int.sub_emod _ QR.1, hQRx_m, Int.sub_emod _ P.1, Int.add_emod PQ.1, hPQx_m,
          ← Int.add_emod (s1 * s1 - Q.1 - P.1), ← Int.sub_emod _ P.1, ← Int.sub_emod]
      congr 1; omega
    have hRe : ds * (s3 * s3 - PQ.1 - R.1) - ds * (s4 * s4 - P.1 - QR.1) =
        ds * (s3 * s3 - s4 * s4) - ds * (PQ.1 + R.1 - P.1 - QR.1) := by
      simp only [Int.mul_sub, Int.mul_add]; omega
    rw [hRe, Int.sub_emod, hDiffS, Int.mul_emod ds (PQ.1 + R.1 - P.1 - QR.1), hDiffP,
        ← Int.mul_emod, Int.sub_self, Int.zero_emod]
  have hYEq : L.2 = R'.2 := by
    apply mod_eq_to_eq hCL.2.2.1 hCL.2.2.2.1 hCR'.2.2.1 hCR'.2.2.2.1
    apply mod_mul_cancel_left hDsNe
    rw [hLy, hRy, ← hXEq, mod_norm_mul_r, mod_norm_mul_r]
    apply (mod_eq_iff_sub_zero _ _).mpr
    have hDsX : (ds * ds * L.1) % FIELD_P = (m3 * m3 - ds * ds * ((s1 * s1 - P.1 - Q.1) + R.1)) % FIELD_P := by
      rw [hLx, mod_norm_mul_r]
      have h1 : (ds * ds * (s3 * s3)) % FIELD_P = (m3 * m3) % FIELD_P := by
        have hF : ds * ds * (s3 * s3) = (ds * s3) * (ds * s3) := by ac_rfl
        rw [hF, Int.mul_emod, hM3, ← Int.mul_emod]
      have hRe : ds * ds * (s3 * s3 - PQ.1 - R.1) = ds * ds * (s3 * s3) - ds * ds * (PQ.1 + R.1) := by
        simp only [Int.mul_sub, Int.mul_add]; omega
      rw [hRe, Int.sub_emod, h1, Int.mul_emod (ds * ds), Int.add_emod PQ.1, hPQx_m,
          ← Int.add_emod (s1 * s1 - Q.1 - P.1), ← Int.mul_emod (ds * ds), ← Int.sub_emod]
      congr 1
      have : s1 * s1 - Q.1 - P.1 = s1 * s1 - P.1 - Q.1 := by omega
      rw [this]
    have hSplit :
        ds * (-R.2 - s3 * (L.1 - R.1)) - ds * (-P.2 - s4 * (L.1 - P.1)) =
        ds * (P.2 - R.2) - (s3 - s4) * (ds * L.1) + (ds * s3) * R.1 - (ds * s4) * P.1 := by
      simp only [Int.mul_sub, Int.sub_mul, Int.mul_neg]
      have a1 : s3 * (ds * L.1) = ds * (s3 * L.1) := by ac_rfl
      have a2 : s4 * (ds * L.1) = ds * (s4 * L.1) := by ac_rfl
      have a3 : ds * s3 * R.1 = ds * (s3 * R.1) := by ac_rfl
      have a4 : ds * s4 * P.1 = ds * (s4 * P.1) := by ac_rfl
      rw [a1, a2, a3, a4]; omega
    have hMid : ((s3 - s4) * (ds * L.1)) % FIELD_P = (ds * ds * L.1) % FIELD_P := by
      rw [Int.mul_emod (s3 - s4), hS3mS4, ← Int.mul_emod, Int.mul_assoc]
    rw [hSplit, Int.sub_emod, Int.add_emod, Int.sub_emod (ds * (P.2 - R.2)),
        Int.mul_emod ds (P.2 - R.2), hP2mR2, ← Int.mul_emod ds,
        hMid, hDsX, ← Int.sub_emod (ds * _),
        Int.mul_emod (ds * s3), hM3, ← Int.mul_emod m3, ← Int.add_emod,
        Int.mul_emod (ds * s4), hM4, ← Int.mul_emod m4, ← Int.sub_emod,
        poly_y_closed P.1 Q.1 R.1 s1 s2, Int.zero_emod]
  exact Prod.ext hXEq hYEq

/-- Helper: tangent case `(P + Q) + R = P + (Q + R)` when `P + Q = R`, `Q + R ≠ O`, `P + Q ≠ O`,
and `(Q + R).1 ≠ P.1` (reduces directly to `affineAdd_eq_of_slope_closedForm` via `poly_c4_s3`/`poly_c4_s4`!). -/
private theorem affineAdd_assoc_tangent
    (P Q R : Int × Int) (hP : OnCurve P.1 P.2) (hQ : OnCurve Q.1 Q.2) (hR : OnCurve R.1 R.2)
    (hPQNe : affineAdd P.1 P.2 Q.1 Q.2 ≠ (0, 0))
    (hQRNe : affineAdd Q.1 Q.2 R.1 R.2 ≠ (0, 0))
    (hPQ_eq_R : affineAdd P.1 P.2 Q.1 Q.2 = R)
    (hD4Ne : (affineAdd Q.1 Q.2 R.1 R.2).1 ≠ P.1) :
    let PQ := affineAdd P.1 P.2 Q.1 Q.2
    let QR := affineAdd Q.1 Q.2 R.1 R.2
    affineAdd PQ.1 PQ.2 R.1 R.2 = affineAdd P.1 P.2 QR.1 QR.2 := by
  dsimp only
  let PQ := affineAdd P.1 P.2 Q.1 Q.2
  let QR := affineAdd Q.1 Q.2 R.1 R.2
  change affineAdd PQ.1 PQ.2 R.1 R.2 = affineAdd P.1 P.2 QR.1 QR.2
  have hPQ_R : PQ = R := hPQ_eq_R
  have hCPQ : OnCurve PQ.1 PQ.2 := by rw [hPQ_R]; exact hR
  have hCQR : OnCurve QR.1 QR.2 := by
    rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hQ) (Or.inr hR) with ⟨h1, h2⟩ | hC
    · exact False.elim (hQRNe (Prod.ext h1 h2))
    · exact hC
  have hLHSNe : affineAdd PQ.1 PQ.2 R.1 R.2 ≠ (0, 0) := by
    rw [hPQ_R, affineAdd_double_of_eq hR hR rfl rfl]
    intro hZ; exact onCurve_y_ne (affineDouble_onCurve prime_fieldP hR) (by rw [hZ])
  have hRHSNe : affineAdd P.1 P.2 QR.1 QR.2 ≠ (0, 0) :=
    affineAdd_ne_zero_of_x_ne hP hCQR (Ne.symm hD4Ne)
  have hCLHS : OnCurve (affineAdd PQ.1 PQ.2 R.1 R.2).1 (affineAdd PQ.1 PQ.2 R.1 R.2).2 := by
    rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hCPQ) (Or.inr hR) with ⟨h1, h2⟩ | hC
    · exact False.elim (hLHSNe (Prod.ext h1 h2))
    · exact hC
  have hCRHS : OnCurve (affineAdd P.1 P.2 QR.1 QR.2).1 (affineAdd P.1 P.2 QR.1 QR.2).2 := by
    rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hP) (Or.inr hCQR) with ⟨h1, h2⟩ | hC
    · exact False.elim (hRHSNe (Prod.ext h1 h2))
    · exact hC
  have hQPNe : affineAdd Q.1 Q.2 P.1 P.2 ≠ (0, 0) := by
    rw [affineAdd_comm Q P (Or.inr hQ) (Or.inr hP)]; exact hPQNe
  obtain ⟨s1, hSlp1, hPQx', hPQyQ', _⟩ := affineAdd_isSlope hQ hP hQPNe
  have hQP_eq_R : affineAdd Q.1 Q.2 P.1 P.2 = R := by
    rw [affineAdd_comm Q P (Or.inr hQ) (Or.inr hP)]; exact hPQ_eq_R
  rw [hQP_eq_R] at hPQx' hPQyQ'
  obtain ⟨s2, hSlp2, hQRx, hQRyQ, _⟩ := affineAdd_isSlope hQ hR hQRNe
  change QR.1 = _ at hQRx
  change QR.2 = (-Q.2 - s2 * (QR.1 - Q.1)) % FIELD_P at hQRyQ
  have hPQx_m : PQ.1 % FIELD_P = (s1 * s1 - Q.1 - P.1) % FIELD_P := by rw [hPQ_R, hPQx', Int.emod_emod]
  have hPQyQ_m : R.2 % FIELD_P = (-Q.2 - s1 * (R.1 - Q.1)) % FIELD_P := by rw [hPQyQ', Int.emod_emod]
  have hQRx_m : QR.1 % FIELD_P = (s2 * s2 - Q.1 - R.1) % FIELD_P := by rw [hQRx, Int.emod_emod]
  have hQRyQ_m : QR.2 % FIELD_P = (-Q.2 - s2 * (QR.1 - Q.1)) % FIELD_P := by rw [hQRyQ, Int.emod_emod]
  obtain ⟨s3, hSlp3, hLx, _, hLyR⟩ := affineAdd_isSlope hCPQ hR hLHSNe
  obtain ⟨s4, hSlp4, hRx, hRyP, _⟩ := affineAdd_isSlope hP hCQR hRHSNe
  have hDxNe : (R.1 - Q.1) % FIELD_P ≠ 0 := by
    intro h0
    have hXEq := mod_eq_to_eq hR.1 hR.2.1 hQ.1 hQ.2.1 ((mod_eq_iff_sub_zero R.1 Q.1).mpr h0)
    have hYEq : R.2 % FIELD_P = (-Q.2) % FIELD_P := by
      have h1 := hPQyQ_m; rw [hXEq, Int.sub_self, Int.mul_zero, Int.sub_zero] at h1; exact h1
    have hSum0 : (Q.2 + R.2) % FIELD_P = 0 := by
      rw [Int.add_emod, hYEq, ← Int.add_emod]
      have : Q.2 + (-Q.2) = 0 := by omega
      rw [this, Int.zero_emod]
    exact hQRNe (affineAdd_zero_of_x_eq_y_ne hQ hR hXEq.symm (onCurve_y_ne_of_add_zero hQ hR hSum0))
  have hP1Eq : P.1 % FIELD_P = (s1 * s1 - Q.1 - R.1) % FIELD_P := by
    apply (mod_eq_iff_sub_zero _ _).mpr
    have h0 := (mod_eq_iff_sub_zero R.1 (s1 * s1 - Q.1 - P.1)).mp (by rw [Int.emod_eq_of_lt hR.1 hR.2.1]; exact hPQx')
    have : P.1 - (s1 * s1 - Q.1 - R.1) = R.1 - (s1 * s1 - Q.1 - P.1) := by omega
    rw [this]; exact h0
  have hD4Eq : (QR.1 - P.1) % FIELD_P = (s2 * s2 - s1 * s1) % FIELD_P := by
    rw [Int.sub_emod, hQRx_m, hP1Eq, ← Int.sub_emod]; congr 1; omega
  have hD4ModNe : (s2 * s2 - s1 * s1) % FIELD_P ≠ 0 := by
    rw [← hD4Eq]; intro h0
    exact hD4Ne (mod_eq_to_eq hCQR.1 hCQR.2.1 hP.1 hP.2.1 ((mod_eq_iff_sub_zero QR.1 P.1).mpr h0))
  have hDsNe : (s2 - s1) % FIELD_P ≠ 0 := by
    intro h0; apply hD4ModNe
    have hF : s2 * s2 - s1 * s1 = (s2 - s1) * (s2 + s1) := by
      simp only [Int.sub_mul, Int.mul_add]; rw [Int.mul_comm s1 s2]; omega
    rw [hF, Int.mul_emod, h0, Int.zero_mul, Int.zero_emod]
  have hSpNe : (s2 + s1) % FIELD_P ≠ 0 := by
    intro h0; apply hD4ModNe
    have hF : s2 * s2 - s1 * s1 = (s2 - s1) * (s2 + s1) := by
      simp only [Int.sub_mul, Int.mul_add]; rw [Int.mul_comm s1 s2]; omega
    rw [hF, Int.mul_emod, h0, Int.mul_zero, Int.zero_emod]
  have h2Q2 : (2 * Q.2) % FIELD_P = (-(s1 + s2) * (R.1 - Q.1)) % FIELD_P := by
    have h1 := hSlp2.1
    rw [Int.sub_emod, hPQyQ_m, ← Int.sub_emod] at h1
    apply (mod_eq_iff_sub_zero _ _).mpr
    have h0 := (mod_eq_iff_sub_zero _ _).mp h1
    have hId : 2 * Q.2 - -(s1 + s2) * (R.1 - Q.1) = -((-Q.2 - s1 * (R.1 - Q.1) - Q.2) - s2 * (R.1 - Q.1)) := by
      simp only [Int.add_mul, Int.neg_mul]; omega
    rw [hId, ← mod_norm_neg, h0]; simp
  have h2R2 : (2 * R.2) % FIELD_P = ((s2 - s1) * (R.1 - Q.1)) % FIELD_P := by
    rw [Int.mul_emod 2 R.2, hPQyQ_m, ← Int.mul_emod]
    have hId : 2 * (-Q.2 - s1 * (R.1 - Q.1)) = -(2 * Q.2) - 2 * s1 * (R.1 - Q.1) := by
      rw [Int.mul_sub, Int.mul_neg, Int.mul_assoc]
    rw [hId, Int.sub_emod, ← mod_norm_neg (2 * Q.2), h2Q2, mod_norm_neg, ← Int.sub_emod]
    congr 1; simp only [Int.sub_mul, Int.add_mul, Int.neg_mul]; omega
  have hRel2 : (pexprEval [R.1, Q.1, s1, s2] c4_rel2) % FIELD_P = 0 := by
    have h2 := hSlp2.2
    rw [Int.add_emod, Int.mul_emod (2 * Q.2), h2Q2, ← Int.mul_emod, ← Int.add_emod] at h2
    change (s1 * s2 * (R.1 - Q.1) + (Q.1 * Q.1 + Q.1 * R.1 + R.1 * R.1)) % FIELD_P = 0
    have hId : s1 * s2 * (R.1 - Q.1) + (Q.1 * Q.1 + Q.1 * R.1 + R.1 * R.1) =
        (Q.1 * Q.1 + Q.1 * R.1 + R.1 * R.1) - (-(s1 + s2) * (R.1 - Q.1) * s2 + s2 * s2 * (R.1 - Q.1)) := by
      simp only [Int.add_mul, Int.neg_mul, Int.mul_sub, Int.sub_mul]
      have a1 : s1 * s2 * R.1 = s1 * R.1 * s2 := by ac_rfl
      have a2 : s1 * s2 * Q.1 = s1 * Q.1 * s2 := by ac_rfl
      have a3 : s2 * s2 * R.1 = s2 * R.1 * s2 := by ac_rfl
      have a4 : s2 * s2 * Q.1 = s2 * Q.1 * s2 := by ac_rfl
      rw [a1, a2, a3, a4]; omega
    rw [hId]; exact (mod_eq_iff_sub_zero _ _).mp h2.symm
  -- Closed-form outer slopes `hM3` and `hM4` (via degree-3 `poly_c4_s3` and `poly_c4_s4`!)
  have hM3 : ((s2 - s1) * s3) % FIELD_P = (s1 * s1 - s1 * s2 + (R.1 - P.1)) % FIELD_P := by
    apply mod_mul_cancel_left hDxNe
    have h3 := hSlp3.2
    rw [hPQ_R, Int.sub_self, Int.mul_zero, Int.add_zero] at h3
    have hLHS3 : ((R.1 - Q.1) * ((s2 - s1) * s3)) % FIELD_P = (3 * (R.1 * R.1)) % FIELD_P := by
      have hF : (R.1 - Q.1) * ((s2 - s1) * s3) = ((s2 - s1) * (R.1 - Q.1)) * s3 := by ac_rfl
      rw [hF, Int.mul_emod ((s2 - s1) * (R.1 - Q.1)), ← h2R2, ← Int.mul_emod, h3]
      congr 1; omega
    rw [hLHS3]
    have hRHS3 : ((R.1 - Q.1) * (s1 * s1 - s1 * s2 + (R.1 - P.1))) % FIELD_P =
        ((R.1 - Q.1) * (s1 * s1 - s1 * s2 + (R.1 - (s1 * s1 - Q.1 - R.1)))) % FIELD_P := by
      rw [Int.mul_emod (R.1 - Q.1), Int.add_emod, Int.sub_emod R.1 P.1, hP1Eq,
          ← Int.sub_emod R.1, ← Int.add_emod, ← Int.mul_emod]
    rw [hRHS3]
    apply (mod_eq_iff_sub_zero _ _).mpr
    rw [poly_c4_s3 R.1 Q.1 s1 s2]; exact hRel2
  have hM4 : ((s2 - s1) * s4) % FIELD_P = (s1 * s2 - s2 * s2 + (R.1 - P.1)) % FIELD_P := by
    apply mod_mul_cancel_left hSpNe
    have hLHS4 : ((s2 + s1) * ((s2 - s1) * s4)) % FIELD_P = (s4 * (QR.1 - P.1)) % FIELD_P := by
      rw [Int.mul_emod s4, hD4Eq, ← Int.mul_emod]; congr 1
      have hF : (s2 + s1) * (s2 - s1) = s2 * s2 - s1 * s1 := by
        simp only [Int.add_mul, Int.mul_sub]; rw [Int.mul_comm s1 s2]; omega
      calc (s2 + s1) * ((s2 - s1) * s4) = ((s2 + s1) * (s2 - s1)) * s4 := (Int.mul_assoc _ _ _).symm
        _ = (s2 * s2 - s1 * s1) * s4 := by rw [hF]
        _ = s4 * (s2 * s2 - s1 * s1) := Int.mul_comm _ _
    rw [hLHS4, ← hSlp4.1]
    have hP2Eq : P.2 % FIELD_P = (Q.2 + s1 * (P.1 - Q.1)) % FIELD_P := by
      have : P.2 = Q.2 + (P.2 - Q.2) := by omega
      rw [this, Int.add_emod, hSlp1.1, ← Int.add_emod]
    rw [Int.sub_emod, hQRyQ_m, hP2Eq, ← Int.sub_emod]
    have hStep : (-Q.2 - s2 * (QR.1 - Q.1) - (Q.2 + s1 * (P.1 - Q.1))) % FIELD_P =
        (-(2 * Q.2) - s2 * (s2 * s2 - Q.1 - R.1 - Q.1) - s1 * (s1 * s1 - Q.1 - R.1 - Q.1)) % FIELD_P := by
      have hRe : -Q.2 - s2 * (QR.1 - Q.1) - (Q.2 + s1 * (P.1 - Q.1)) =
          -(2 * Q.2) - s2 * (QR.1 - Q.1) - s1 * (P.1 - Q.1) := by omega
      rw [hRe, Int.sub_emod, Int.sub_emod (-(2 * Q.2)), Int.mul_emod s2, Int.sub_emod QR.1, hQRx_m,
          Int.mul_emod s1, Int.sub_emod P.1, hP1Eq,
          ← Int.sub_emod (s2 * s2 - Q.1 - R.1), ← Int.mul_emod s2,
          ← Int.sub_emod (s1 * s1 - Q.1 - R.1), ← Int.mul_emod s1,
          ← Int.sub_emod (-(2 * Q.2)), ← Int.sub_emod]
    rw [hStep, Int.sub_emod, Int.sub_emod (-(2 * Q.2)), ← mod_norm_neg (2 * Q.2), h2Q2, mod_norm_neg,
        ← Int.sub_emod (-(-(s1 + s2) * (R.1 - Q.1))), mod_norm_sub_l, mod_norm_sub_r,
        poly_c4_s4 R.1 Q.1 s1 s2]
    rw [Int.mul_emod (s2 + s1), Int.add_emod (s1 * s2 - s2 * s2), Int.sub_emod R.1, ← hP1Eq,
        ← Int.sub_emod R.1, ← Int.add_emod (s1 * s2 - s2 * s2), ← Int.mul_emod]
  have hP2mR2 : (P.2 - R.2) % FIELD_P = (s1 * (P.1 - Q.1) - s2 * (R.1 - Q.1)) % FIELD_P := by
    have : P.2 - R.2 = (P.2 - Q.2) - (R.2 - Q.2) := by omega
    rw [this, Int.sub_emod, hSlp1.1, hSlp2.1, ← Int.sub_emod]
  exact affineAdd_eq_of_slope_closedForm hCLHS hCRHS hDsNe hPQx_m hQRx_m hLx hLyR hRx hRyP hM3 hM4 hP2mR2

/-- **Wave 49b Headline Theorem 1 (`affineAdd_assoc_of_prime`):**
Unconditional, zero-axiom, zero-`native_decide` proof that Weierstrass chord-and-tangent
addition `affineAdd` is associative on `E(F_p) ∪ {(0, 0)}` for secp256k1! -/
theorem affineAdd_assoc_of_prime (P Q R : Int × Int)
    (hP : OnCurveOrInf P) (hQ : OnCurveOrInf Q) (hR : OnCurveOrInf R) :
    affineAdd (affineAdd P.1 P.2 Q.1 Q.2).1 (affineAdd P.1 P.2 Q.1 Q.2).2 R.1 R.2 =
    affineAdd P.1 P.2 (affineAdd Q.1 Q.2 R.1 R.2).1 (affineAdd Q.1 Q.2 R.1 R.2).2 := by
  -- 0. Identity cases: `P = O`, `Q = O`, or `R = O`
  rcases hP with ⟨hP1, hP2⟩ | hCP
  · rw [hP1, hP2, affineAdd_zero_left, affineAdd_zero_left]
  rcases hQ with ⟨hQ1, hQ2⟩ | hCQ
  · rw [hQ1, hQ2, affineAdd_zero_right (Or.inr hCP), affineAdd_zero_left]
  rcases hR with ⟨hR1, hR2⟩ | hCR
  · rw [hR1, hR2, affineAdd_zero_right (affineAdd_onCurveOrInf prime_fieldP (Or.inr hCP) (Or.inr hCQ)),
        affineAdd_zero_right (Or.inr hCQ)]
  -- 1. Degenerate zero-sum cases: `P + Q = O`, `Q + R = O`, `(P + Q) + R = O`, or `P + (Q + R) = O`
  by_cases hPQ0 : affineAdd P.1 P.2 Q.1 Q.2 = (0, 0)
  · have hPeq : P = affineNeg Q := affineAdd_eq_zero_imp_neg hCP hCQ hPQ0
    rw [hPQ0, affineAdd_zero_left, hPeq,
        affineAdd_comm (affineNeg Q) _ (affineNeg_onCurveOrInf (Or.inr hCQ))
          (affineAdd_onCurveOrInf prime_fieldP (Or.inr hCQ) (Or.inr hCR)),
        affineAdd_comm Q R (Or.inr hCQ) (Or.inr hCR),
        affineAdd_cancel_right R Q (Or.inr hCR) (Or.inr hCQ)]
  by_cases hQR0 : affineAdd Q.1 Q.2 R.1 R.2 = (0, 0)
  · have hReq : R = affineNeg Q := affineAdd_eq_zero_imp_neg hCR hCQ
      (by rw [affineAdd_comm R Q (Or.inr hCR) (Or.inr hCQ)]; exact hQR0)
    rw [hQR0, affineAdd_zero_right (Or.inr hCP), hReq,
        affineAdd_cancel_right P Q (Or.inr hCP) (Or.inr hCQ)]
  let PQ := affineAdd P.1 P.2 Q.1 Q.2
  let QR := affineAdd Q.1 Q.2 R.1 R.2
  change affineAdd PQ.1 PQ.2 R.1 R.2 = affineAdd P.1 P.2 QR.1 QR.2
  have hCPQ : OnCurve PQ.1 PQ.2 := by
    rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hCP) (Or.inr hCQ) with ⟨h1, h2⟩ | hC
    · exact False.elim (hPQ0 (Prod.ext h1 h2))
    · exact hC
  have hCQR : OnCurve QR.1 QR.2 := by
    rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hCQ) (Or.inr hCR) with ⟨h1, h2⟩ | hC
    · exact False.elim (hQR0 (Prod.ext h1 h2))
    · exact hC
  by_cases hL0 : affineAdd PQ.1 PQ.2 R.1 R.2 = (0, 0)
  · have hPQ_nR : PQ = affineNeg R := affineAdd_eq_zero_imp_neg hCPQ hCR hL0
    have hP_nQR : P = affineNeg QR := by
      have h1 := affineAdd_cancel_right P Q (Or.inr hCP) (Or.inr hCQ)
      dsimp only at h1
      change affineAdd PQ.1 PQ.2 (affineNeg Q).1 (affineNeg Q).2 = P at h1
      rw [hPQ_nR] at h1
      rw [← h1, affineAdd_neg_eq hCR hCQ, affineAdd_comm R Q (Or.inr hCR) (Or.inr hCQ)]
    rw [hL0, hP_nQR, affineAdd_comm (affineNeg QR) QR (Or.inr (affineNeg_onCurve hCQR)) (Or.inr hCQR),
        affineAdd_neg_cancel (Or.inr hCQR)]
  by_cases hR0 : affineAdd P.1 P.2 QR.1 QR.2 = (0, 0)
  · have hQR_nP : QR = affineNeg P := affineAdd_eq_zero_imp_neg hCQR hCP
      (by rw [affineAdd_comm QR P (Or.inr hCQR) (Or.inr hCP)]; exact hR0)
    have hR_nPQ : R = affineNeg PQ := by
      have h1 := affineAdd_cancel_right R Q (Or.inr hCR) (Or.inr hCQ)
      dsimp only at h1
      rw [affineAdd_comm R Q (Or.inr hCR) (Or.inr hCQ)] at h1
      change affineAdd QR.1 QR.2 (affineNeg Q).1 (affineNeg Q).2 = R at h1
      rw [hQR_nP] at h1
      rw [← h1, affineAdd_neg_eq hCP hCQ]
    rw [hR0, hR_nPQ, affineAdd_neg_cancel (Or.inr hCPQ)]
  -- 2. Now `PQ ≠ O`, `QR ≠ O`, `PQ + R ≠ O`, `P + QR ≠ O`!
  have hQP0 : affineAdd Q.1 Q.2 P.1 P.2 ≠ (0, 0) := by
    rw [affineAdd_comm Q P (Or.inr hCQ) (Or.inr hCP)]; exact hPQ0
  obtain ⟨s1, hSlp1, hPQx, hPQyQ, _⟩ := affineAdd_isSlope hCQ hCP hQP0
  have hQP_eq : affineAdd Q.1 Q.2 P.1 P.2 = PQ := affineAdd_comm Q P (Or.inr hCQ) (Or.inr hCP)
  rw [hQP_eq] at hPQx hPQyQ
  obtain ⟨s2, hSlp2, hQRx, hQRyQ, _⟩ := affineAdd_isSlope hCQ hCR hQR0
  change QR.1 = _ at hQRx
  change QR.2 = (-Q.2 - s2 * (QR.1 - Q.1)) % FIELD_P at hQRyQ
  have hPQx_m : PQ.1 % FIELD_P = (s1 * s1 - Q.1 - P.1) % FIELD_P := by rw [hPQx, Int.emod_emod]
  have hPQyQ_m : PQ.2 % FIELD_P = (-Q.2 - s1 * (PQ.1 - Q.1)) % FIELD_P := by rw [hPQyQ, Int.emod_emod]
  have hQRx_m : QR.1 % FIELD_P = (s2 * s2 - Q.1 - R.1) % FIELD_P := by rw [hQRx, Int.emod_emod]
  have hQRyQ_m : QR.2 % FIELD_P = (-Q.2 - s2 * (QR.1 - Q.1)) % FIELD_P := by rw [hQRyQ, Int.emod_emod]
  -- Case 2: Collinear (`s1 % p = s2 % p`)!
  by_cases hSCol : s1 % FIELD_P = s2 % FIELD_P
  · have hProd0 : ((R.1 - P.1) * (P.1 + Q.1 + R.1 - s1 * s1)) % FIELD_P = 0 := by
      have hSub : ((2 * Q.2 * s2 + s2 * s2 * (R.1 - Q.1)) - (2 * Q.2 * s1 + s1 * s1 * (P.1 - Q.1))) % FIELD_P =
          ((Q.1 * Q.1 + Q.1 * R.1 + R.1 * R.1) - (Q.1 * Q.1 + Q.1 * P.1 + P.1 * P.1)) % FIELD_P := by
        rw [Int.sub_emod, hSlp2.2, hSlp1.2, ← Int.sub_emod]
      have hLHS : ((2 * Q.2 * s2 + s2 * s2 * (R.1 - Q.1)) - (2 * Q.2 * s1 + s1 * s1 * (P.1 - Q.1))) % FIELD_P =
          (s1 * s1 * (R.1 - P.1)) % FIELD_P := by
        rw [Int.sub_emod, Int.add_emod (2 * Q.2 * s2), Int.mul_emod (2 * Q.2) s2, Int.mul_emod (s2 * s2),
            Int.mul_emod s2 s2, ← hSCol, ← Int.mul_emod s1 s1, ← Int.mul_emod (s1 * s1),
            ← Int.mul_emod (2 * Q.2) s1, ← Int.add_emod, ← Int.sub_emod]
        congr 1; simp only [Int.mul_sub]; omega
      have hRHS : ((Q.1 * Q.1 + Q.1 * R.1 + R.1 * R.1) - (Q.1 * Q.1 + Q.1 * P.1 + P.1 * P.1)) % FIELD_P =
          ((R.1 - P.1) * (P.1 + Q.1 + R.1)) % FIELD_P := by
        congr 1; simp only [Int.sub_mul, Int.mul_add]
        have a1 : R.1 * P.1 = P.1 * R.1 := Int.mul_comm _ _
        have a2 : R.1 * Q.1 = Q.1 * R.1 := Int.mul_comm _ _
        have a3 : P.1 * Q.1 = Q.1 * P.1 := Int.mul_comm _ _
        rw [a1, a2, a3]; omega
      rw [hLHS, hRHS] at hSub
      have h0 := (mod_eq_iff_sub_zero _ _).mp hSub.symm
      have hId : (R.1 - P.1) * (P.1 + Q.1 + R.1 - s1 * s1) =
          (R.1 - P.1) * (P.1 + Q.1 + R.1) - s1 * s1 * (R.1 - P.1) := by
        rw [Int.mul_sub, Int.mul_comm (R.1 - P.1) (s1 * s1)]
      rw [hId]; exact h0
    rcases (mod_mul_eq_zero_iff _ _).mp hProd0 with hXRP | hXSum
    · have hRPx : R.1 = P.1 := mod_eq_to_eq hCR.1 hCR.2.1 hCP.1 hCP.2.1 ((mod_eq_iff_sub_zero R.1 P.1).mpr hXRP)
      have hRPy : R.2 = P.2 := by
        apply mod_eq_to_eq hCR.2.2.1 hCR.2.2.2.1 hCP.2.2.1 hCP.2.2.2.1
        apply (mod_eq_iff_sub_zero R.2 P.2).mpr
        have : R.2 - P.2 = (R.2 - Q.2) - (P.2 - Q.2) := by omega
        rw [this, Int.sub_emod, hSlp2.1, hSlp1.1, Int.mul_emod s2, ← hSCol, ← Int.mul_emod, ← Int.sub_emod, hRPx]
        simp
      have hRP : R = P := Prod.ext hRPx hRPy
      rw [hRP]
      have hQR_PQ : QR = PQ := by
        change affineAdd Q.1 Q.2 R.1 R.2 = affineAdd P.1 P.2 Q.1 Q.2
        rw [hRP, affineAdd_comm Q P (Or.inr hCQ) (Or.inr hCP)]
      rw [hQR_PQ, affineAdd_comm PQ P (Or.inr hCPQ) (Or.inr hCP)]
    · exfalso; apply hL0
      have hXEq : PQ.1 = R.1 := by
        apply mod_eq_to_eq hCPQ.1 hCPQ.2.1 hCR.1 hCR.2.1
        rw [hPQx_m]; apply (mod_eq_iff_sub_zero _ _).mpr
        have : s1 * s1 - Q.1 - P.1 - R.1 = -(P.1 + Q.1 + R.1 - s1 * s1) := by omega
        rw [this, ← mod_norm_neg, hXSum]; simp
      have hSum0 : (PQ.2 + R.2) % FIELD_P = 0 := by
        have hR2 : R.2 % FIELD_P = (Q.2 + s2 * (R.1 - Q.1)) % FIELD_P := by
          have : R.2 = Q.2 + (R.2 - Q.2) := by omega
          rw [this, Int.add_emod, hSlp2.1, ← Int.add_emod]
        rw [Int.add_emod, hPQyQ_m, hR2, hXEq, Int.add_emod Q.2, Int.mul_emod s2, ← hSCol,
            ← Int.mul_emod s1, ← Int.add_emod Q.2, ← Int.add_emod]
        have : -Q.2 - s1 * (R.1 - Q.1) + (Q.2 + s1 * (R.1 - Q.1)) = 0 := by omega
        rw [this, Int.zero_emod]
      exact affineAdd_zero_of_x_eq_y_ne hCPQ hCR hXEq (onCurve_y_ne_of_add_zero hCPQ hCR hSum0)
  -- Now `s1 % p ≠ s2 % p`! Case split on `d3 := (PQ.1 = R.1)` and `d4 := (QR.1 = P.1)`!
  by_cases hD3 : PQ.1 = R.1
  · have hPQ_R : PQ = R := by
      rcases onCurve_x_eq_iff_y hCPQ hCR hD3 with hEqY | hSum0
      · exact Prod.ext hD3 hEqY
      · exact False.elim (hL0 (affineAdd_zero_of_x_eq_y_ne hCPQ hCR hD3 (onCurve_y_ne_of_add_zero hCPQ hCR hSum0)))
    by_cases hD4 : QR.1 = P.1
    · -- Case 6 (Double tangent `PQ = R ∧ QR = P`): IMPOSSIBLE since it forces `2*Q.2 ≡ 0 (mod p)`!
      exfalso
      have hS2Eq : (s2 * s2) % FIELD_P = (s1 * s1) % FIELD_P := by
        have h1 : (s1 * s1) % FIELD_P = (P.1 + Q.1 + R.1) % FIELD_P := by
          have h0 := (mod_eq_iff_sub_zero R.1 (s1 * s1 - Q.1 - P.1)).mp
            (by rw [Int.emod_eq_of_lt hCR.1 hCR.2.1, ← hD3]; exact hPQx)
          apply (mod_eq_iff_sub_zero _ _).mpr
          have : s1 * s1 - (P.1 + Q.1 + R.1) = -(R.1 - (s1 * s1 - Q.1 - P.1)) := by omega
          rw [this, ← mod_norm_neg, h0]; simp
        have h2 : (s2 * s2) % FIELD_P = (P.1 + Q.1 + R.1) % FIELD_P := by
          have h0 := (mod_eq_iff_sub_zero P.1 (s2 * s2 - Q.1 - R.1)).mp
            (by rw [Int.emod_eq_of_lt hCP.1 hCP.2.1, ← hD4]; exact hQRx)
          apply (mod_eq_iff_sub_zero _ _).mpr
          have : s2 * s2 - (P.1 + Q.1 + R.1) = -(P.1 - (s2 * s2 - Q.1 - R.1)) := by omega
          rw [this, ← mod_norm_neg, h0]; simp
        rw [h2, h1]
      have hS2Neg : s2 % FIELD_P = (-s1) % FIELD_P := by
        rcases (mod_sq_eq_iff s2 s1).mp hS2Eq with hEq | hNeg
        · exact False.elim (hSCol hEq.symm)
        · exact hNeg
      apply onCurve_two_y_ne hCQ
      have hR2a : R.2 % FIELD_P = (-Q.2 - s1 * (R.1 - Q.1)) % FIELD_P := by
        rw [← hPQ_R]; exact hPQyQ_m
      have hR2b : R.2 % FIELD_P = (Q.2 - s1 * (R.1 - Q.1)) % FIELD_P := by
        have : R.2 = Q.2 + (R.2 - Q.2) := by omega
        rw [this, Int.add_emod, hSlp2.1, Int.mul_emod s2, hS2Neg, ← Int.mul_emod, Int.neg_mul, ← Int.add_emod]
        congr 1
      have h0 := (mod_eq_iff_sub_zero _ _).mp (hR2b.symm.trans hR2a)
      have : (Q.2 - s1 * (R.1 - Q.1)) - (-Q.2 - s1 * (R.1 - Q.1)) = 2 * Q.2 := by omega
      rw [← this]; exact h0
    · -- Case 4 (Tangent `PQ = R ∧ QR.1 ≠ P.1`): handled in one shot by `affineAdd_assoc_tangent`!
      exact affineAdd_assoc_tangent P Q R hCP hCQ hCR hPQ0 hQR0 hPQ_R hD4
  · by_cases hD4 : QR.1 = P.1
    · -- Case 5 (Symmetric tangent `QR = P ∧ PQ.1 ≠ R.1`): reduce to Case 4 via `affineAdd_comm`!
      have hQR_P : QR = P := by
        rcases onCurve_x_eq_iff_y hCQR hCP hD4 with hEqY | hSum0
        · exact Prod.ext hD4 hEqY
        · exact False.elim (hR0 (affineAdd_zero_of_x_eq_y_ne hCP hCQR hD4.symm
            (Ne.symm (onCurve_y_ne_of_add_zero hCQR hCP hSum0))))
      have hSym := affineAdd_assoc_tangent R Q P hCR hCQ hCP
        (by rw [affineAdd_comm R Q (Or.inr hCR) (Or.inr hCQ)]; exact hQR0)
        (by rw [affineAdd_comm Q P (Or.inr hCQ) (Or.inr hCP)]; exact hPQ0)
        (by rw [affineAdd_comm R Q (Or.inr hCR) (Or.inr hCQ)]; exact hQR_P)
        (by rw [affineAdd_comm Q P (Or.inr hCQ) (Or.inr hCP)]; exact hD3)
      dsimp only at hSym
      rw [affineAdd_comm R Q (Or.inr hCR) (Or.inr hCQ),
          affineAdd_comm Q P (Or.inr hCQ) (Or.inr hCP)] at hSym
      rw [affineAdd_comm PQ R (Or.inr hCPQ) (Or.inr hCR),
          affineAdd_comm P QR (Or.inr hCP) (Or.inr hCQR)]
      exact hSym.symm
    · -- Case 3 (Generic: `s1 ≢ s2`, `PQ.1 ≠ R.1`, `QR.1 ≠ P.1`): degree-4 slope factorization + `affineAdd_eq_of_slope_closedForm`!
      have hCLHS : OnCurve (affineAdd PQ.1 PQ.2 R.1 R.2).1 (affineAdd PQ.1 PQ.2 R.1 R.2).2 := by
        rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hCPQ) (Or.inr hCR) with ⟨h1, h2⟩ | hC
        · exact False.elim (hL0 (Prod.ext h1 h2))
        · exact hC
      have hCRHS : OnCurve (affineAdd P.1 P.2 QR.1 QR.2).1 (affineAdd P.1 P.2 QR.1 QR.2).2 := by
        rcases affineAdd_onCurveOrInf prime_fieldP (Or.inr hCP) (Or.inr hCQR) with ⟨h1, h2⟩ | hC
        · exact False.elim (hR0 (Prod.ext h1 h2))
        · exact hC
      obtain ⟨s3, hSlp3, hLx, _, hLyR⟩ := affineAdd_isSlope hCPQ hCR hL0
      obtain ⟨s4, hSlp4, hRx, hRyP, _⟩ := affineAdd_isSlope hCP hCQR hR0
      let ds := s2 - s1
      let d3 := R.1 - (s1 * s1 - P.1 - Q.1)
      let d4 := (s2 * s2 - Q.1 - R.1) - P.1
      have hDsNe : ds % FIELD_P ≠ 0 := fun h0 => hSCol ((mod_eq_iff_sub_zero s2 s1).mpr h0).symm
      have hD3Eq : (R.1 - PQ.1) % FIELD_P = d3 % FIELD_P := by
        rw [Int.sub_emod, hPQx_m, ← Int.sub_emod]; congr 1; omega
      have hD4Eq : (QR.1 - P.1) % FIELD_P = d4 % FIELD_P := by
        rw [Int.sub_emod, hQRx_m, ← Int.sub_emod]
      have hD3Ne : d3 % FIELD_P ≠ 0 := by
        rw [← hD3Eq]; intro h0
        exact hD3 (mod_eq_to_eq hCPQ.1 hCPQ.2.1 hCR.1 hCR.2.1 ((mod_eq_iff_sub_zero R.1 PQ.1).mpr h0).symm)
      have hD4Ne : d4 % FIELD_P ≠ 0 := by
        rw [← hD4Eq]; intro h0
        exact hD4 (mod_eq_to_eq hCQR.1 hCQR.2.1 hCP.1 hCP.2.1 ((mod_eq_iff_sub_zero QR.1 P.1).mpr h0))
      have h2Q2ds : (2 * Q.2 * ds) % FIELD_P = (pexprEval [P.1, Q.1, R.1, s1, s2] c3_D) % FIELD_P := by
        have hSub : ((2 * Q.2 * s2 + s2 * s2 * (R.1 - Q.1)) - (2 * Q.2 * s1 + s1 * s1 * (P.1 - Q.1))) % FIELD_P =
            ((Q.1 * Q.1 + Q.1 * R.1 + R.1 * R.1) - (Q.1 * Q.1 + Q.1 * P.1 + P.1 * P.1)) % FIELD_P := by
          rw [Int.sub_emod, hSlp2.2, hSlp1.2, ← Int.sub_emod]
        apply (mod_eq_iff_sub_zero _ _).mpr
        have h0 := (mod_eq_iff_sub_zero _ _).mp hSub
        have hId : 2 * Q.2 * ds - pexprEval [P.1, Q.1, R.1, s1, s2] c3_D =
            ((2 * Q.2 * s2 + s2 * s2 * (R.1 - Q.1)) - (2 * Q.2 * s1 + s1 * s1 * (P.1 - Q.1))) -
            ((Q.1 * Q.1 + Q.1 * R.1 + R.1 * R.1) - (Q.1 * Q.1 + Q.1 * P.1 + P.1 * P.1)) := by
          exact pexpr_eq_of_sub_nil
            (pSub (pMul (pMul (.const 2) (.var 5)) (pSub P4 P3)) c3_D)
            (pSub (pSub (pAdd (pMul (pMul (.const 2) (.var 5)) P4) (pMul (pSq P4) (pSub P2 P1)))
                        (pAdd (pMul (pMul (.const 2) (.var 5)) P3) (pMul (pSq P3) (pSub P0 P1))))
                  (pSub (pAdd (pAdd (pSq P1) (pMul P1 P2)) (pSq P2))
                        (pAdd (pAdd (pSq P1) (pMul P1 P0)) (pSq P0))))
            (by decide +kernel) [P.1, Q.1, R.1, s1, s2, Q.2]
        rw [hId]; exact h0
      have hM3 : (ds * s3) % FIELD_P = (s1 * s1 - s1 * s2 + (R.1 - P.1)) % FIELD_P := by
        apply mod_mul_cancel_left hD3Ne
        have h1 : (d3 * (ds * s3)) % FIELD_P = (ds * (R.2 - PQ.2)) % FIELD_P := by
          have hF : d3 * (ds * s3) = ds * (s3 * d3) := by ac_rfl
          rw [hF, Int.mul_emod ds, Int.mul_emod s3, ← hD3Eq, ← Int.mul_emod s3, ← hSlp3.1, ← Int.mul_emod]
        rw [h1]
        have hR2 : R.2 % FIELD_P = (Q.2 + s2 * (R.1 - Q.1)) % FIELD_P := by
          have : R.2 = Q.2 + (R.2 - Q.2) := by omega
          rw [this, Int.add_emod, hSlp2.1, ← Int.add_emod]
        rw [Int.mul_emod ds, Int.sub_emod R.2, hR2, hPQyQ_m, ← Int.sub_emod, ← Int.mul_emod]
        have hRe : ds * (Q.2 + s2 * (R.1 - Q.1) - (-Q.2 - s1 * (PQ.1 - Q.1))) =
            2 * Q.2 * ds + ds * (s2 * (R.1 - Q.1) + s1 * (PQ.1 - Q.1)) := by
          simp only [Int.mul_add, Int.mul_sub, Int.mul_neg]
          have : 2 * Q.2 * ds = 2 * (ds * Q.2) := by ac_rfl
          omega
        rw [hRe, Int.add_emod, h2Q2ds, Int.mul_emod ds, Int.add_emod (s2 * _),
            Int.mul_emod s1, Int.sub_emod PQ.1, hPQx_m,
            ← Int.sub_emod (s1 * s1 - Q.1 - P.1), ← Int.mul_emod s1,
            ← Int.add_emod (s2 * _), ← Int.mul_emod ds, ← Int.add_emod]
        have hEqN3 : pexprEval [P.1, Q.1, R.1, s1, s2] c3_D +
            ds * (s2 * (R.1 - Q.1) + s1 * (s1 * s1 - Q.1 - P.1 - Q.1)) =
            pexprEval [P.1, Q.1, R.1, s1, s2] c3_n3 := by
          have hSw : s1 * s1 - Q.1 - P.1 = s1 * s1 - P.1 - Q.1 := by omega
          rw [hSw]; rfl
        rw [hEqN3, poly_n3_factor P.1 Q.1 R.1 s1 s2]
      have hM4 : (ds * s4) % FIELD_P = (s1 * s2 - s2 * s2 + (R.1 - P.1)) % FIELD_P := by
        apply mod_mul_cancel_left hD4Ne
        have h1 : (d4 * (ds * s4)) % FIELD_P = (ds * (QR.2 - P.2)) % FIELD_P := by
          have hF : d4 * (ds * s4) = ds * (s4 * d4) := by ac_rfl
          rw [hF, Int.mul_emod ds, Int.mul_emod s4, ← hD4Eq, ← Int.mul_emod s4, ← hSlp4.1, ← Int.mul_emod]
        rw [h1]
        have hP2 : P.2 % FIELD_P = (Q.2 + s1 * (P.1 - Q.1)) % FIELD_P := by
          have : P.2 = Q.2 + (P.2 - Q.2) := by omega
          rw [this, Int.add_emod, hSlp1.1, ← Int.add_emod]
        rw [Int.mul_emod ds, Int.sub_emod QR.2, hQRyQ_m, hP2, ← Int.sub_emod, ← Int.mul_emod]
        have hRe : ds * (-Q.2 - s2 * (QR.1 - Q.1) - (Q.2 + s1 * (P.1 - Q.1))) =
            -(2 * Q.2 * ds + ds * (s2 * (QR.1 - Q.1) + s1 * (P.1 - Q.1))) := by
          simp only [Int.mul_add, Int.mul_sub, Int.mul_neg]
          have : 2 * Q.2 * ds = 2 * (ds * Q.2) := by ac_rfl
          omega
        rw [hRe, ← mod_norm_neg, Int.add_emod, h2Q2ds, Int.mul_emod ds, Int.add_emod (s2 * _),
            Int.mul_emod s2, Int.sub_emod QR.1, hQRx_m,
            ← Int.sub_emod (s2 * s2 - Q.1 - R.1), ← Int.mul_emod s2,
            ← Int.add_emod (s2 * _), ← Int.mul_emod ds, ← Int.add_emod, mod_norm_neg]
        change (pexprEval [P.1, Q.1, R.1, s1, s2] c3_n4) % FIELD_P = _
        rw [poly_n4_factor P.1 Q.1 R.1 s1 s2]
      have hP2mR2 : (P.2 - R.2) % FIELD_P = (s1 * (P.1 - Q.1) - s2 * (R.1 - Q.1)) % FIELD_P := by
        have : P.2 - R.2 = (P.2 - Q.2) - (R.2 - Q.2) := by omega
        rw [this, Int.sub_emod, hSlp1.1, hSlp2.1, ← Int.sub_emod]
      exact affineAdd_eq_of_slope_closedForm hCLHS hCRHS hDsNe hPQx_m hQRx_m hLx hLyR hRx hRyP hM3 hM4 hP2mR2

/-- **Single Remaining Textbook Mathematical Hypothesis for secp256k1 (`Secp256k1GroupOrder`):**
Every affine point `P = (px, py) ∈ E(F_p)` satisfies `CURVE_N · P = O` (Lagrange's theorem
on `#E(F_p) = CURVE_N`). ALL other fields of `Secp256k1CurveMath` (`FIELD_P` prime, `CURVE_N`
prime, AND `affineAdd` associativity) are now unconditionally proven in Lean 4 core! -/
def Secp256k1GroupOrder : Prop :=
  ∀ px py : Int, OnCurve px py → affineScalarMul px py CURVE_N.toNat = (0, 0)

/-- **Wave 49b Headline Theorem 2 (`secp256k1CurveMath_of_groupOrder`):**
Derives the complete `Secp256k1CurveMath` structure from the single group-order hypothesis
`Secp256k1GroupOrder`! -/
theorem secp256k1CurveMath_of_groupOrder (hOrd : Secp256k1GroupOrder) : Secp256k1CurveMath where
  pPrime   := prime_fieldP
  nPrime   := prime_curveN
  addAssoc := affineAdd_assoc_of_prime
  orderN   := hOrd

/-- **Wave 49b Headline Theorem 3 (`secp256k1GroupLaw_of_groupOrder`):**
Derives ALL 5 fields of `EcOptimize.Secp256k1GroupLaw` (closing Pass 4.5 EC algebraic
optimization soundness) from ONLY the single textbook hypothesis `Secp256k1GroupOrder`! -/
theorem secp256k1GroupLaw_of_groupOrder (hOrd : Secp256k1GroupOrder) :
    ANF.EcOptimize.Secp256k1GroupLaw :=
  secp256k1GroupLaw_of_curveMath (secp256k1CurveMath_of_groupOrder hOrd)

/-! ## 7. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms affineAdd_comm
#audit_axioms affineAdd_assoc_of_prime
#audit_axioms secp256k1CurveMath_of_groupOrder
#audit_axioms secp256k1GroupLaw_of_groupOrder

end RunarVerification.Crypto.Secp256k1CurveMathProof
