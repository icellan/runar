import RunarVerification.Crypto.Secp256k1CurveMathProof
import RunarVerification.Stack.CompSim.PushTxProof
import RunarVerification.Stack.CompSim.Bip143TxDerivation
import RunarVerification.AxiomAuditCmd

/-!
# Wave 61b: First-Principles Secp256k1 ECDSA Verification & `OP_PUSH_TX` Soundness

Connects our unconditional pure-Lean-4-core `Secp256k1GroupLaw` + `isPrimeNat_curveN`
(`Crypto/Secp256k1CurveMathProof.lean`, `Crypto/Secp256k1Primality.lean`) directly to the
on-chain Rúnar `OP_PUSH_TX` low-S ECDSA signature construction (`Stack/CompSim/PushTxProof.lean`)
and BIP-143 transaction derivation (`Stack/CompSim/Bip143TxDerivation.lean`):

1. **Modular Inverse mod `CURVE_N` (`scalarInvN`, `scalarMul_scalarInvN_mod_n`):**
   Executable inverse via Fermat's Little Theorem (`powMod a (CURVE_N - 2) CURVE_N`), proved
   unconditionally from `isPrimeNat_curveN` + `fermat_little_nat` + `powMod_spec`.
2. **Negation of Generator (`ecMulGen_neg_one`, `ecPointX_ecMulGen_neg_one`):**
   Proves `ecMulGen (CURVE_N - 1) = makePoint GEN_X (FIELD_P - GEN_Y)` and
   `ecPointX (ecMulGen (CURVE_N - 1)) = GEN_X` directly from `secp256k1GroupLaw_unconditional`
   and `affineAdd_assoc_of_prime` (zero axioms, zero `sorry`).
3. **Executable Secp256k1 ECDSA Verifier (`ecdsaVerifySecp256k1`):**
   Checks `1 ≤ r < CURVE_N`, `1 ≤ s < CURVE_N`, `ecOnCurve Q`, computes
   `u1 = (e * s⁻¹) mod n`, `u2 = (r * s⁻¹) mod n`, `R = u1 · G + u2 · Q`, and verifies
   `R ≠ zeroPoint ∧ (ecPointX R) mod n = r`.
4. **General `k = 1` Verification Equation (`ecdsa_k1_verify_eq`):**
   Proves for ANY private key `d : Int` (`Q = ecMulGen d`) and ANY digest `e : Int` with
   `s0 = (e + GEN_X * d) % CURVE_N ≠ 0`, BOTH raw `s = s0` AND low-S `s = anySLowS s0`
   satisfy the full secp256k1 ECDSA verification equation `ecModReduce (ecPointX R) CURVE_N = GEN_X`
   and `ecdsaVerifySecp256k1 GEN_X s (ecMulGen d) e = true`!
5. **Direct `OP_PUSH_TX` Instantiations:**
   - **`ecdsa_k1_d1_verify`:** classic `k = 1, d = 1` (`Q = G`, `s = anySLowS ((e + GEN_X) % n)`).
   - **`ecMulGen_anySPrivKey` & `ecEncodeCompressed_ecMulGen_anySPrivKey`:** chunked 32-bit
     kernel proof linking `Secp256k1.ecMulGen anySPrivKey` directly to `makePoint anySPubX anySPubY`
     and `anySPubKey`!
   - **`ecdsaVerifySecp256k1_pushTx_anyS`:** proves for EVERY 32-byte digest `h` with
     `(beUnsignedInt h + 1) % CURVE_N ≠ 0`, the exact on-chain Rúnar `OP_PUSH_TX` low-S scalar
     `anySScalar h` passes `ecdsaVerifySecp256k1 GEN_X (anySScalar h) (makePoint anySPubX anySPubY) (beUnsignedInt h) = true`!
   - **`ecdsaVerifySecp256k1_pushTx_anyS_iff`:** exact **soundness + completeness biconditional**
     for the `k = 1` fixed-nonce (`r = GEN_X`) `OP_PUSH_TX` verification equation under `anySPubKey`:
     `ecdsaVerifySecp256k1 GEN_X s (makePoint anySPubX anySPubY) e' = true ↔ (e' + 1) % CURVE_N = s ∨ (e' + 1) % CURVE_N = CURVE_N - s`!
   - **`ecdsaVerifyAnySDer_sound`:** connects the concrete `k = 1` `anySPubKey` DER-signature
     verifier (`ecdsaVerifyDerAnyS`, which checks `pk == anySPubKey` and parses `(r = GEN_X, s)`)
     directly to `Bip143TxDerivation.EcdsaVerifySoundForAnyS` (via `ecdsaVerifyDerAnyS_iff_modN`
     and `DigestDistinctModCurveN`) and `pushTxOracleConsistentFor_of_txBound`.
     (Note: `ecdsaVerifyDerAnyS` specializes to the `k = 1` `anySPubKey` `OP_PUSH_TX` check rather
     than arbitrary user pubkeys/nonces; general ECDSA signature verification over arbitrary `(r, s, Q)`
     is modeled by `ecdsaVerifySecp256k1` above.)

Zero project axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Crypto.Secp256k1Ecdsa

open RunarVerification.Crypto.Secp256k1
open RunarVerification.Crypto.Secp256k1Primality
open RunarVerification.Crypto.Secp256k1GroupLaw
open RunarVerification.Crypto.Secp256k1CurveMathProof
open RunarVerification.ANF.EcOptimize (G_BYTES normScalar ecMulValid_G pointX_makePoint)
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.Bip143TxDerivation

/-! ## Part 1: Modular Inverse Modulo `CURVE_N` via `isPrimeNat_curveN` & Fermat's Little Theorem -/

theorem curveN_pos : 0 < CURVE_N := by decide +kernel
theorem curveN_gt_one : 1 < CURVE_N.toNat := by decide +kernel
theorem genX_bounds : 1 ≤ GEN_X ∧ GEN_X < CURVE_N := by decide +kernel
theorem genX_lt_fieldP : 0 ≤ GEN_X ∧ GEN_X < FIELD_P := by decide +kernel
theorem genX_plus_curveN_gt_fieldP : FIELD_P < GEN_X + CURVE_N := by decide +kernel

theorem ecModReduce_eq_emod (a m : Int) (hm : 0 < m) :
    ecModReduce a m = a % m := by
  unfold ecModReduce
  have hNe : m ≠ 0 := by omega
  simp only [hNe, ↓reduceIte]
  have hmNat : (m.toNat : Int) = m := Int.toNat_of_nonneg (by omega)
  have hmPosNat : 0 < m.toNat := by omega
  have hModLo : 0 ≤ a % m := Int.emod_nonneg a hNe
  have hModHi : a % m < m := Int.emod_lt_of_pos a hm
  have hTmodPos : ∀ x : Int, 0 ≤ x → x.tmod m = x % m := by
    intro x hx
    have hxNat : (x.toNat : Int) = x := Int.toNat_of_nonneg hx
    rw [← hxNat, ← hmNat]
    rfl
  by_cases ha : 0 ≤ a
  · rw [hTmodPos a ha]
    rw [hTmodPos (a % m + m) (by omega), Int.add_emod_right, Int.emod_eq_of_lt hModLo hModHi]
  · have hNegT : a.tmod m = -((-a) % m) := by
      cases a with
      | ofNat n => exact False.elim (ha (Int.natCast_nonneg n))
      | negSucc k =>
          have h1 : (Int.negSucc k).tmod (m.toNat : Int) = -Int.ofNat ((k + 1) % m.toNat) := rfl
          have h2 : -(Int.negSucc k) = Int.ofNat (k + 1) := rfl
          rw [← hmNat, h1, h2]
          rfl
    have hNegMod : (-a) % m = if a % m = 0 then 0 else m - a % m := by
      have h1 : ((-a) % m + a % m) % m = 0 := by
        rw [← Int.add_emod, show -a + a = 0 by omega, Int.zero_emod]
      have h2 : 0 ≤ (-a) % m := Int.emod_nonneg (-a) hNe
      have h3 : (-a) % m < m := Int.emod_lt_of_pos (-a) hm
      by_cases hz : a % m = 0
      · simp only [hz, ↓reduceIte]
        rw [hz, Int.add_zero, Int.emod_eq_of_lt h2 h3] at h1; exact h1
      · simp only [hz, ↓reduceIte]
        by_cases hSum : (-a) % m + a % m = m
        · omega
        · by_cases hLt : (-a) % m + a % m < m
          · rw [Int.emod_eq_of_lt (by omega) hLt] at h1; omega
          · have hSub : ((-a) % m + a % m) % m = (-a) % m + a % m - m := by
              have hPosSub : 0 ≤ (-a) % m + a % m - m := by omega
              have hLtSub : (-a) % m + a % m - m < m := by omega
              conv => lhs; rw [show (-a) % m + a % m = ((-a) % m + a % m - m) + m by omega]
              rw [Int.add_emod_right, Int.emod_eq_of_lt hPosSub hLtSub]
            rw [hSub] at h1; omega
    rw [hNegT, hNegMod]
    split
    · rename_i hz
      rw [show -(0 : Int) + m = m by omega, hTmodPos m (by omega), Int.emod_self, hz]
    · rename_i hnz
      rw [show -(m - a % m) + m = a % m by omega, hTmodPos (a % m) hModLo, Int.emod_eq_of_lt hModLo hModHi]

/-- Canonical scalar modular inverse modulo prime `CURVE_N`: `s^(CURVE_N - 2) mod CURVE_N`. -/
def scalarInvN (s : Int) : Int :=
  Int.ofNat (powMod (normScalar s).toNat (CURVE_N.toNat - 2) CURVE_N.toNat)

private theorem curveN_toNat_eq : (CURVE_N.toNat : Int) = CURVE_N := by decide +kernel
private theorem curveN_sub_two_lt : CURVE_N.toNat - 2 < 2 ^ 260 := by decide +kernel

theorem normScalar_eq_emod (s : Int) : normScalar s = s % CURVE_N := by
  unfold normScalar
  have hN := curveN_pos
  have h1 : 0 ≤ s % CURVE_N := Int.emod_nonneg s (by omega)
  have h2 : s % CURVE_N < CURVE_N := Int.emod_lt_of_pos s hN
  rw [Int.add_emod_right, Int.emod_eq_of_lt h1 h2]

theorem scalarInvN_bounds (s : Int) : 0 ≤ scalarInvN s ∧ scalarInvN s < CURVE_N := by
  unfold scalarInvN
  rw [powMod_spec curveN_gt_one curveN_sub_two_lt]
  have hLt : ((normScalar s).toNat ^ (CURVE_N.toNat - 2)) % CURVE_N.toNat < CURVE_N.toNat :=
    Nat.mod_lt _ (by have := curveN_gt_one; omega)
  have hIntLt : ((((normScalar s).toNat ^ (CURVE_N.toNat - 2)) % CURVE_N.toNat : Nat) : Int) <
      (CURVE_N.toNat : Int) := Int.ofNat_lt.mpr hLt
  rw [curveN_toNat_eq] at hIntLt
  exact ⟨Int.natCast_nonneg _, hIntLt⟩

/-- **First-Principles Fermat Inverse mod `CURVE_N` (`scalarMul_scalarInvN_mod_n`):**
For every `s : Int` not divisible by `CURVE_N`, `(s * scalarInvN s) % CURVE_N = 1`. -/
theorem scalarMul_scalarInvN_mod_n {s : Int} (hNe : s % CURVE_N ≠ 0) :
    (s * scalarInvN s) % CURVE_N = 1 := by
  have hNPos := curveN_pos
  have hNsEq : normScalar s = s % CURVE_N := normScalar_eq_emod s
  have hNs0 : 0 ≤ normScalar s := by rw [hNsEq]; exact Int.emod_nonneg s (by omega)
  have hNsLt : normScalar s < CURVE_N := by rw [hNsEq]; exact Int.emod_lt_of_pos s hNPos
  let a : Nat := (normScalar s).toNat
  have haInt : (a : Int) = s % CURVE_N := by
    have : (a : Int) = normScalar s := Int.toNat_of_nonneg hNs0
    rw [this, hNsEq]
  have haPos : 0 < a := by omega
  have haLt : a < CURVE_N.toNat := by have := curveN_toNat_eq; omega
  have hNdvd : ¬(CURVE_N.toNat ∣ a) := by
    intro ⟨k, hk⟩
    cases k with
    | zero => simp at hk; omega
    | succ k' =>
        have : CURVE_N.toNat * (k' + 1) ≥ CURVE_N.toNat := Nat.le_mul_of_pos_right _ (Nat.succ_pos _)
        omega
  have hFermat : a ^ (CURVE_N.toNat - 1) % CURVE_N.toNat = 1 :=
    fermat_little_nat isPrimeNat_curveN hNdvd
  have hPow : powMod a (CURVE_N.toNat - 2) CURVE_N.toNat = a ^ (CURVE_N.toNat - 2) % CURVE_N.toNat :=
    powMod_spec curveN_gt_one curveN_sub_two_lt
  have hNatMul : (a * powMod a (CURVE_N.toNat - 2) CURVE_N.toNat) % CURVE_N.toNat = 1 := by
    rw [hPow, Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
    have hExp : CURVE_N.toNat - 1 = (CURVE_N.toNat - 2) + 1 := by
      have := curveN_gt_one; omega
    have hMulPow : a * a ^ (CURVE_N.toNat - 2) = a ^ (CURVE_N.toNat - 1) := by
      rw [hExp, Nat.pow_succ, Nat.mul_comm]
    rw [hMulPow, hFermat]
  have hIntMul : ((a : Int) * (powMod a (CURVE_N.toNat - 2) CURVE_N.toNat : Int)) % CURVE_N = 1 := by
    rw [← curveN_toNat_eq]
    have hCast := congrArg Int.ofNat hNatMul
    simpa [Int.natCast_mul, Int.natCast_emod] using hCast
  unfold scalarInvN
  calc
    (s * Int.ofNat (powMod a (CURVE_N.toNat - 2) CURVE_N.toNat)) % CURVE_N
        = ((s % CURVE_N) * Int.ofNat (powMod a (CURVE_N.toNat - 2) CURVE_N.toNat)) % CURVE_N := by
            conv => rhs; rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
    _ = ((a : Int) * (powMod a (CURVE_N.toNat - 2) CURVE_N.toNat : Int)) % CURVE_N := by
            rw [← haInt]; rfl
    _ = 1 := hIntMul

/-! ## Part 2: Point Negation `(-1) · G = (GEN_X, FIELD_P - GEN_Y)` -/

private theorem makePoint_G_eq_G_BYTES : makePoint GEN_X GEN_Y = G_BYTES := by decide +kernel
private theorem ecMulGen_eq_ecMul_G (k : Int) : ecMulGen k = ecMul G_BYTES k := by
  unfold ecMulGen; rw [makePoint_G_eq_G_BYTES]

private theorem ecAdd_ecMulGen_eq (a b : Int) :
    ecAdd (ecMulGen a) (ecMulGen b) = ecMulGen (a + b) := by
  have hLaw := secp256k1GroupLaw_unconditional
  rw [ecMulGen_eq_ecMul_G a, ecMulGen_eq_ecMul_G b, ecMulGen_eq_ecMul_G (a + b)]
  have hVA := hLaw.ecMul_valid_pres G_BYTES a ecMulValid_G
  have hVB := hLaw.ecMul_valid_pres G_BYTES b ecMulValid_G
  have hDir := ecAddDirect_eq_ecAdd prime_fieldP (ecMul G_BYTES a) (ecMul G_BYTES b) hVA hVB
  rw [← hDir, (hLaw.ecAdd_ecMul_same G_BYTES a b ecMulValid_G).2, ecMul_normScalar]

private theorem ecMul_ecMulGen_eq (a b : Int) :
    ecMul (ecMulGen a) b = ecMulGen (a * b) := by
  have hLaw := secp256k1GroupLaw_unconditional
  rw [ecMulGen_eq_ecMul_G a, ecMulGen_eq_ecMul_G (a * b)]
  rw [hLaw.ecMul_mul G_BYTES a b ecMulValid_G, ecMul_normScalar]

private theorem pointX_G_eq : pointX G_BYTES = GEN_X := by decide +kernel
private theorem pointY_G_eq : pointY G_BYTES = GEN_Y := by decide +kernel
private theorem onCurve_G : OnCurve GEN_X GEN_Y := by
  unfold OnCurve; decide +kernel
private theorem onCurve_negG : OnCurve GEN_X (FIELD_P - GEN_Y) := by
  unfold OnCurve; decide +kernel
private theorem affineAdd_negG_G : affineAdd GEN_X (FIELD_P - GEN_Y) GEN_X GEN_Y = (0, 0) := by
  unfold affineAdd; decide +kernel
private theorem affineAdd_zero_left (px py : Int) : affineAdd 0 0 px py = (px, py) := by
  unfold affineAdd; simp
private theorem affineAdd_zero_right (px py : Int) (h : OnCurve px py) :
    affineAdd px py 0 0 = (px, py) := by
  have hNe : py ≠ 0 := onCurve_y_ne_zero prime_fieldP h
  unfold affineAdd; simp [hNe]

private theorem normScalar_curveN_sub_one : normScalar (CURVE_N - 1) = CURVE_N - 1 := by decide +kernel
private theorem ecPointX_G_BYTES : ecPointX G_BYTES = GEN_X := by decide +kernel
private theorem ecPointX_makePoint_negG :
    ecPointX (makePoint GEN_X (FIELD_P - GEN_Y)) = GEN_X := by decide +kernel
private theorem G_BYTES_ne_zeroPoint : G_BYTES ≠ zeroPoint := by decide +kernel
private theorem negG_ne_zeroPoint : makePoint GEN_X (FIELD_P - GEN_Y) ≠ zeroPoint := by decide +kernel

private theorem affineScalarMul_onCurveOrInf_G (k : Nat) :
    OnCurveOrInf (affineScalarMul GEN_X GEN_Y k) := by
  induction k with
  | zero => exact Or.inl ⟨rfl, rfl⟩
  | succ k ih =>
      unfold affineScalarMul
      exact affineAdd_onCurveOrInf prime_fieldP ih (Or.inr onCurve_G)

private theorem affineScalarMul_succ (px py : Int) (k : Nat) :
    affineScalarMul px py (k + 1) =
      affineAdd (affineScalarMul px py k).1 (affineScalarMul px py k).2 px py := rfl

private theorem ecMulGen_eq_makePoint_affine (k : Int) :
    ecMulGen k = makePoint (affineScalarMul GEN_X GEN_Y (normScalar k).toNat).1
      (affineScalarMul GEN_X GEN_Y (normScalar k).toNat).2 := by
  rw [ecMulGen_eq_ecMul_G]
  have h := ecMul_eq_affineScalarMul secp256k1CurveMath_unconditional G_BYTES k ecMulValid_G
  rw [pointX_G_eq, pointY_G_eq] at h
  exact h

private theorem curveN_toNat_eq_succ :
    CURVE_N.toNat = (CURVE_N - 1).toNat + 1 := by decide +kernel

/-- Abstract uniqueness of `-G`: keeps `P` opaque so Lean never unfolds `affineScalarMul` on 256-bit `CURVE_N - 1`! -/
private theorem unique_neg_G (P : Int × Int) (hPOn : OnCurveOrInf P)
    (hAddPG : affineAdd P.1 P.2 GEN_X GEN_Y = (0, 0)) :
    P = (GEN_X, FIELD_P - GEN_Y) := by
  have hAddGP : affineAdd GEN_X GEN_Y P.1 P.2 = (0, 0) := by
    have hC := affineAdd_comm (GEN_X, GEN_Y) P (Or.inr onCurve_G) hPOn
    dsimp only at hC
    rw [hC]; exact hAddPG
  have hAssoc := affineAdd_assoc_of_prime (GEN_X, FIELD_P - GEN_Y) (GEN_X, GEN_Y) P
    (Or.inr onCurve_negG) (Or.inr onCurve_G) hPOn
  calc
    P = affineAdd 0 0 P.1 P.2 := (affineAdd_zero_left P.1 P.2).symm
    _ = affineAdd (affineAdd GEN_X (FIELD_P - GEN_Y) GEN_X GEN_Y).1
          (affineAdd GEN_X (FIELD_P - GEN_Y) GEN_X GEN_Y).2 P.1 P.2 := by
          rw [affineAdd_negG_G]
    _ = affineAdd GEN_X (FIELD_P - GEN_Y) (affineAdd GEN_X GEN_Y P.1 P.2).1
          (affineAdd GEN_X GEN_Y P.1 P.2).2 := hAssoc
    _ = affineAdd GEN_X (FIELD_P - GEN_Y) 0 0 := by rw [hAddGP]
    _ = (GEN_X, FIELD_P - GEN_Y) := affineAdd_zero_right GEN_X (FIELD_P - GEN_Y) onCurve_negG

/-- **First-Principles Generator Negation (`ecMulGen_neg_one`):**
Proves `ecMulGen (CURVE_N - 1) = makePoint GEN_X (FIELD_P - GEN_Y)` directly from
`affineScalarMul_G_curveN`, `ecMul_eq_affineScalarMul`, and `affineAdd_assoc_of_prime`! -/
theorem ecMulGen_neg_one :
    ecMulGen (CURVE_N - 1) = makePoint GEN_X (FIELD_P - GEN_Y) := by
  have hMulEq := ecMulGen_eq_makePoint_affine (CURVE_N - 1)
  rw [normScalar_curveN_sub_one] at hMulEq
  have hAddPG :
      affineAdd (affineScalarMul GEN_X GEN_Y (CURVE_N - 1).toNat).1
        (affineScalarMul GEN_X GEN_Y (CURVE_N - 1).toNat).2 GEN_X GEN_Y = (0, 0) := by
    have hN := affineScalarMul_G_curveN
    rw [curveN_toNat_eq_succ, affineScalarMul_succ] at hN
    exact hN
  have hPEq : affineScalarMul GEN_X GEN_Y (CURVE_N - 1).toNat = (GEN_X, FIELD_P - GEN_Y) :=
    unique_neg_G (affineScalarMul GEN_X GEN_Y (CURVE_N - 1).toNat)
      (affineScalarMul_onCurveOrInf_G (CURVE_N - 1).toNat) hAddPG
  rw [hMulEq, hPEq]

theorem ecPointX_ecMulGen_neg_one :
    ecPointX (ecMulGen (CURVE_N - 1)) = GEN_X := by
  rw [ecMulGen_neg_one]
  exact ecPointX_makePoint_negG

/-! ## Part 3: Concrete Executable Secp256k1 ECDSA Verifier & General `k = 1` Proof -/

/-- Concrete, executable secp256k1 ECDSA verifier:
Checks `1 ≤ r < n`, `1 ≤ s < n`, `ecOnCurve Q`, computes
`u1 = (e * s⁻¹) mod n`, `u2 = (r * s⁻¹) mod n`, `R = u1 · G + u2 · Q`,
and checks `R ≠ zeroPoint ∧ (ecPointX R) mod n = r`. -/
def ecdsaVerifySecp256k1 (r s : Int) (Q : ByteArray) (e : Int) : Bool :=
  if !(decide (1 ≤ r) && decide (r < CURVE_N) && decide (1 ≤ s) && decide (s < CURVE_N) && ecOnCurve Q) then
    false
  else
    let sInv := scalarInvN s
    let u1 := ecModReduce (e * sInv) CURVE_N
    let u2 := ecModReduce (r * sInv) CURVE_N
    let R := ecAdd (ecMulGen u1) (ecMul Q u2)
    decide (R ≠ zeroPoint) && decide (ecModReduce (ecPointX R) CURVE_N = r)

/-- **Core Algebraic Reduction of `u1 · G + u2 · (d · G)`:**
For any `d e s : Int` with `sInv = scalarInvN s`, `u1 = (e * sInv) mod n`, `u2 = (r * sInv) mod n`,
`u1 · G + u2 · (d · G) = ecMulGen ((e + r * d) * sInv % CURVE_N)`. -/
theorem ecdsa_linear_comb_eq (d r s e : Int) :
    let sInv := scalarInvN s
    let u1 := ecModReduce (e * sInv) CURVE_N
    let u2 := ecModReduce (r * sInv) CURVE_N
    ecAdd (ecMulGen u1) (ecMul (ecMulGen d) u2) =
      ecMulGen (((e + r * d) * sInv) % CURVE_N) := by
  dsimp only
  have hN := curveN_pos
  rw [ecMul_ecMulGen_eq, ecAdd_ecMulGen_eq]
  have hSc : normScalar (ecModReduce (e * scalarInvN s) CURVE_N +
                         d * ecModReduce (r * scalarInvN s) CURVE_N) =
             normScalar (((e + r * d) * scalarInvN s) % CURVE_N) := by
    rw [normScalar_eq_emod, normScalar_eq_emod,
        ecModReduce_eq_emod _ _ hN, ecModReduce_eq_emod _ _ hN,
        Int.emod_emod]
    have hDMod : (d * ((r * scalarInvN s) % CURVE_N)) % CURVE_N = (d * (r * scalarInvN s)) % CURVE_N := by
      rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
    rw [Int.add_emod, Int.emod_emod, hDMod, ← Int.add_emod]
    congr 1
    rw [Int.add_mul, Int.mul_comm r d, Int.mul_assoc d r (scalarInvN s)]
  rw [ecMulGen_eq_ecMul_G, ecMulGen_eq_ecMul_G,
      ← ecMul_normScalar G_BYTES _, ← ecMul_normScalar G_BYTES (((e + r * d) * scalarInvN s) % CURVE_N),
      hSc]

/-- **Wave 61b General `k = 1` Secp256k1 ECDSA Verification Theorem (`ecdsa_k1_verify_eq`):**
For ANY private key `d : Int` (`Q = ecMulGen d`), ANY digest `e : Int`, and ANY `s : Int`
satisfying `1 ≤ s < CURVE_N` and `(e + GEN_X * d) % CURVE_N = s ∨ (e + GEN_X * d) % CURVE_N = CURVE_N - s`
(covering BOTH raw `s = s0` AND low-S `s = anySLowS s0`):
1. `R := u1 · G + u2 · Q` equals `G` (for `s = s0`) or `-G` (for `s = n - s0`),
2. `R ≠ zeroPoint ∧ ecModReduce (ecPointX R) CURVE_N = GEN_X`, AND
3. Whenever `ecOnCurve (ecMulGen d) = true`, `ecdsaVerifySecp256k1 GEN_X s (ecMulGen d) e = true`! -/
theorem ecdsa_k1_verify_eq (d e s : Int)
    (hs1 : 1 ≤ s) (hsN : s < CURVE_N)
    (hCong : (e + GEN_X * d) % CURVE_N = s ∨ (e + GEN_X * d) % CURVE_N = CURVE_N - s) :
    let sInv := scalarInvN s
    let u1 := ecModReduce (e * sInv) CURVE_N
    let u2 := ecModReduce (GEN_X * sInv) CURVE_N
    let R := ecAdd (ecMulGen u1) (ecMul (ecMulGen d) u2)
    R ≠ zeroPoint ∧
    ecModReduce (ecPointX R) CURVE_N = GEN_X ∧
    (ecOnCurve (ecMulGen d) = true → ecdsaVerifySecp256k1 GEN_X s (ecMulGen d) e = true) := by
  dsimp only
  have hN := curveN_pos
  have hGx := genX_bounds
  have hsMod : s % CURVE_N = s := Int.emod_eq_of_lt (by omega) hsN
  have hsNe : s % CURVE_N ≠ 0 := by omega
  have hInv := scalarMul_scalarInvN_mod_n hsNe
  have hComb := ecdsa_linear_comb_eq d GEN_X s e
  have hCore :
      ecAdd (ecMulGen (ecModReduce (e * scalarInvN s) CURVE_N))
        (ecMul (ecMulGen d) (ecModReduce (GEN_X * scalarInvN s) CURVE_N)) ≠ zeroPoint ∧
      ecModReduce
        (ecPointX (ecAdd (ecMulGen (ecModReduce (e * scalarInvN s) CURVE_N))
          (ecMul (ecMulGen d) (ecModReduce (GEN_X * scalarInvN s) CURVE_N)))) CURVE_N = GEN_X := by
    rw [hComb]
    rcases hCong with hPos | hNeg
    · have hScalar : ((e + GEN_X * d) * scalarInvN s) % CURVE_N = 1 := by
        have h1 : ((e + GEN_X * d) * scalarInvN s) % CURVE_N = (s * scalarInvN s) % CURVE_N := by
          rw [Int.mul_emod (e + GEN_X * d) (scalarInvN s) CURVE_N, hPos,
              Int.mul_emod s (scalarInvN s) CURVE_N, hsMod]
        exact h1.trans hInv
      rw [hScalar, ecMulGen_one, ecPointX_G_BYTES, ecModReduce_eq_emod _ _ hN,
          Int.emod_eq_of_lt (by omega) hGx.2]
      exact ⟨G_BYTES_ne_zeroPoint, rfl⟩
    · have hScalar : ((e + GEN_X * d) * scalarInvN s) % CURVE_N = CURVE_N - 1 := by
        have hStep1 : ((e + GEN_X * d) * scalarInvN s) % CURVE_N =
            ((CURVE_N - s) * scalarInvN s) % CURVE_N := by
          rw [Int.mul_emod (e + GEN_X * d) (scalarInvN s) CURVE_N, hNeg,
              Int.mul_emod (CURVE_N - s) (scalarInvN s) CURVE_N,
              Int.emod_eq_of_lt (by omega : 0 ≤ CURVE_N - s) (by omega : CURVE_N - s < CURVE_N)]
        rw [hStep1]
        have hSum : (CURVE_N - s) * scalarInvN s + s * scalarInvN s = CURVE_N * scalarInvN s := by
          rw [Int.sub_mul, Int.sub_add_cancel]
        have hMod0 : (((CURVE_N - s) * scalarInvN s) % CURVE_N + (s * scalarInvN s) % CURVE_N) % CURVE_N = 0 := by
          rw [← Int.add_emod, hSum, Int.mul_comm, Int.mul_emod_left]
        rw [hInv] at hMod0
        have hLo : 0 ≤ ((CURVE_N - s) * scalarInvN s) % CURVE_N := Int.emod_nonneg _ (by omega)
        have hHi : ((CURVE_N - s) * scalarInvN s) % CURVE_N < CURVE_N := Int.emod_lt_of_pos _ hN
        by_cases hEq : ((CURVE_N - s) * scalarInvN s) % CURVE_N + 1 = CURVE_N
        · omega
        · have hLt : ((CURVE_N - s) * scalarInvN s) % CURVE_N + 1 < CURVE_N := by omega
          rw [Int.emod_eq_of_lt (by omega) hLt] at hMod0
          omega
      rw [hScalar, ecMulGen_neg_one, ecPointX_makePoint_negG, ecModReduce_eq_emod _ _ hN,
          Int.emod_eq_of_lt (by omega) hGx.2]
      exact ⟨negG_ne_zeroPoint, rfl⟩
  refine ⟨hCore.1, hCore.2, ?_⟩
  intro hOn
  unfold ecdsaVerifySecp256k1
  have hGuards : (decide (1 ≤ GEN_X) && decide (GEN_X < CURVE_N) &&
      decide (1 ≤ s) && decide (s < CURVE_N) && ecOnCurve (ecMulGen d)) = true := by
    simp [hGx.1, hGx.2, hs1, hsN, hOn]
  simp [hGuards, hCore.1, hCore.2]

/-- **Corollary 1 (`ecdsa_k1_d1_verify` — Classic `k = 1, d = 1`, `Q = G`):**
For every digest `e : Int` with `(e + GEN_X) % CURVE_N ≠ 0`, BOTH raw `s0 = (e + GEN_X) % CURVE_N`
AND low-S `anySLowS s0` pass concrete secp256k1 ECDSA verification against `G_BYTES`! -/
theorem ecdsa_k1_d1_verify (e : Int) (hNe : (e + GEN_X) % CURVE_N ≠ 0) :
    let s0 := (e + GEN_X) % CURVE_N
    ecdsaVerifySecp256k1 GEN_X s0 G_BYTES e = true ∧
    ecdsaVerifySecp256k1 GEN_X (anySLowS s0) G_BYTES e = true := by
  dsimp only
  have hN := curveN_pos
  have hLo : 0 ≤ (e + GEN_X) % CURVE_N := Int.emod_nonneg _ (by omega)
  have hHi : (e + GEN_X) % CURVE_N < CURVE_N := Int.emod_lt_of_pos _ hN
  have hRaw := (ecdsa_k1_verify_eq 1 e ((e + GEN_X) % CURVE_N) (by omega) hHi
    (Or.inl (by simp))).2.2
  rw [ecMulGen_one] at hRaw
  refine ⟨hRaw ecOnCurve_G, ?_⟩
  unfold anySLowS
  by_cases hH : CURVE_N / 2 < (e + GEN_X) % CURVE_N
  · simp only [hH, ↓reduceIte]
    have hLow := (ecdsa_k1_verify_eq 1 e (CURVE_N - (e + GEN_X) % CURVE_N) (by omega) (by omega)
      (Or.inr (by simp; omega))).2.2
    rw [ecMulGen_one] at hLow
    exact hLow ecOnCurve_G
  · simp only [hH, ↓reduceIte]
    exact hRaw ecOnCurve_G

/-! ## Part 4: Exact On-Chain Rúnar `OP_PUSH_TX` (`d = anySPrivKey`, `Q = anySPubKey`) -/

private def kAnyS : Int := anySPrivKey + CURVE_N + CURVE_N + CURVE_N

private def anySSt224 : Int × Int × Int :=
  (0x067918ca9cd67e209af672ae03bf9a970ed0a492ff1cec877a1d897fbcb18790,
   0xfc4ade34414602ce66c483805921c49455abb2e0559323d892ef9d825f8821d5,
   0x3b44e028c8dc1fbb739aa3789342cf31a6363ff482e38492c0aead2f364330d2)
private def anySSt192 : Int × Int × Int :=
  (0x24dd6f359b0676fa2777c0a8309df4929b2c47a9c82fe9c195431a184e72058d,
   0x50e7677343d20cbe0c85755142e2f1fcdf7e089a60e9dca79aac40fe556fadfc,
   0xc448479b2b1703f371fdf6eb85977dc23f1ffcb16413e359b2fb6307410852e8)
private def anySSt160 : Int × Int × Int :=
  (0x01b56b62f4684f03f32c20bfdcae94f6a5e0ee55f0de265c28c86f8139fc56d7,
   0x769dcf043f535f4b9c32e80103c7b060ef25258faf7fd3906b2550363dac6f38,
   0x23af851a20f5fcbfc27d232f3dc1e13f5017c81ae241e470ead63b2eac792ccc)
private def anySSt128 : Int × Int × Int :=
  (0x68bc92fa63dfbaf57a434801ca1eedd7df9c99af499a5ce7cef0efa0a0ed1d7d,
   0xda5e8ba6e89d5a67475cc6dcb2a3155ded61757438c56c44c50ac645a804b7b3,
   0xa776d8c1b68e660c68ec2dc01fae2901d88ef5219879a3395536502cdb879633)
private def anySSt96 : Int × Int × Int :=
  (0xc9e44b94554b23bb56afee41781b478f425044320e2cb94b06dda6d11a40e3cb,
   0xad17930b009cfa03eca5163eb7dc29a8c560ecd6b82af2a6d77578df9ef3ecec,
   0x6bed0b8fc3b67c4f0ee3887f732227983a7cc0caf0701e13ad932fa2fb900b4f)
private def anySSt64 : Int × Int × Int :=
  (0x0a0b6bb045035835034a33676a8f83a71a4c42a8827ff38fed437c900ea9d813,
   0xae6c77e274444a1294222175f7ef1e33ff238a23081d8469c0133dd5888b6301,
   0xc4a0b2ddc52eb069d15f2c1ddf9e7e48b071ea58c0067ed464246d54ca430c6c)
private def anySSt32 : Int × Int × Int :=
  (0x837087cc779d1edc9e5df65f0ca8aad4450a78f58fd335c0dee8ded9025b3c5e,
   0x42c15ddd491c853fafd4cddea47c2615e86d0f8b38cb8bd5b930f3aad71bc5bf,
   0xb95f8c08d870ae2ce90496942cbf7d99d563be486f594193f4a516f30dca52d4)
private def anySSt0 : Int × Int × Int :=
  (0x354bfa9b80e81071f620f99c3c8dc432f888d9dae23edad97b0b02c794c9ba62,
   0x1f2218808bcc4291252397498a7dcd41d78a09796d6d9869e720df5fbb589edb,
   0xc2208b975751681a664063f83d0fb9ecc4818e2e83f6ef77258d73d2494291e4)

private def iterSteps (k' ax ay : Int) : Nat → Nat → Int × Int × Int → Int × Int × Int
  | _, 0, st => st
  | hi, count + 1, (jx, jy, jz) =>
      iterSteps k' ax ay (hi - 1) count (ecMulIterSpec k' ax ay hi jx jy jz)

private theorem iterSteps_add (k' ax ay : Int) :
    ∀ (c1 c2 hi : Nat) (st : Int × Int × Int), c1 ≤ hi + 1 →
      iterSteps k' ax ay hi (c1 + c2) st =
      iterSteps k' ax ay (hi - c1) c2 (iterSteps k' ax ay hi c1 st)
  | 0, c2, hi, st, _ => by simp [iterSteps]
  | c1 + 1, c2, hi, (jx, jy, jz), hle => by
      rw [Nat.succ_add]
      simp only [iterSteps]
      rw [iterSteps_add k' ax ay c1 c2 (hi - 1) _ (by omega)]
      simp only [Nat.sub_sub, Nat.add_comm 1 c1]

private theorem iterLoop_eq_steps (k' ax ay : Int) :
    ∀ (n : Nat) (st : Int × Int × Int),
      ecMulIterLoopSpec k' ax ay n st = iterSteps k' ax ay n (n + 1) st
  | 0, (jx, jy, jz) => by simp [ecMulIterLoopSpec, iterSteps]
  | n + 1, (jx, jy, jz) => by
      simp only [ecMulIterLoopSpec, iterSteps, Nat.add_sub_cancel]
      exact iterLoop_eq_steps k' ax ay n _

/-- **Exact Link Between `Secp256k1.ecMulGen anySPrivKey` and `anySPubX`/`anySPubY`:**
Chunked 32-bit kernel verification (zero `maxRecDepth` bump, zero `native_decide`). -/
theorem ecMulGen_anySPrivKey :
    ecMulGen anySPrivKey = makePoint anySPubX anySPubY := by
  unfold ecMulGen ecMul
  have hpx : pointX (makePoint GEN_X GEN_Y) = GEN_X := pointX_G_eq
  have hpy : pointY (makePoint GEN_X GEN_Y) = GEN_Y := pointY_G_eq
  rw [hpx, hpy]
  dsimp only
  have hKr : ((anySPrivKey % CURVE_N) + CURVE_N) % CURVE_N + CURVE_N + CURVE_N + CURVE_N = kAnyS := by
    decide +kernel
  rw [hKr, iterLoop_eq_steps]
  have c1 : iterSteps kAnyS GEN_X GEN_Y 256 33 (GEN_X, GEN_Y, 1) = anySSt224 := by decide +kernel
  have c2 : iterSteps kAnyS GEN_X GEN_Y 223 32 anySSt224 = anySSt192 := by decide +kernel
  have c3 : iterSteps kAnyS GEN_X GEN_Y 191 32 anySSt192 = anySSt160 := by decide +kernel
  have c4 : iterSteps kAnyS GEN_X GEN_Y 159 32 anySSt160 = anySSt128 := by decide +kernel
  have c5 : iterSteps kAnyS GEN_X GEN_Y 127 32 anySSt128 = anySSt96 := by decide +kernel
  have c6 : iterSteps kAnyS GEN_X GEN_Y 95 32 anySSt96 = anySSt64 := by decide +kernel
  have c7 : iterSteps kAnyS GEN_X GEN_Y 63 32 anySSt64 = anySSt32 := by decide +kernel
  have c8 : iterSteps kAnyS GEN_X GEN_Y 31 32 anySSt32 = anySSt0 := by decide +kernel
  rw [show (256 + 1 : Nat) = 33 + 224 from rfl, iterSteps_add _ _ _ 33 224 256 _ (by omega), c1]
  rw [show (224 : Nat) = 32 + 192 from rfl, iterSteps_add _ _ _ 32 192 223 _ (by omega), c2]
  rw [show (192 : Nat) = 32 + 160 from rfl, iterSteps_add _ _ _ 32 160 191 _ (by omega), c3]
  rw [show (160 : Nat) = 32 + 128 from rfl, iterSteps_add _ _ _ 32 128 159 _ (by omega), c4]
  rw [show (128 : Nat) = 32 + 96 from rfl, iterSteps_add _ _ _ 32 96 127 _ (by omega), c5]
  rw [show (96 : Nat) = 32 + 64 from rfl, iterSteps_add _ _ _ 32 64 95 _ (by omega), c6]
  rw [show (64 : Nat) = 32 + 32 from rfl, iterSteps_add _ _ _ 32 32 63 _ (by omega), c7, c8]
  dsimp only [jacobianToAffine]
  rw [fieldInv_eq_fieldInvFast]
  decide +kernel

theorem ecOnCurve_anySPub : ecOnCurve (makePoint anySPubX anySPubY) = true := by
  decide +kernel

theorem ecEncodeCompressed_ecMulGen_anySPrivKey :
    ecEncodeCompressed (ecMulGen anySPrivKey) = anySPubKey := by
  rw [ecMulGen_anySPrivKey]
  decide +kernel

/-- **Wave 61b Main `OP_PUSH_TX` ECDSA Completeness Theorem (`ecdsaVerifySecp256k1_pushTx_anyS`):**
For EVERY digest `h : ByteArray` with `(beUnsignedInt h + 1) % CURVE_N ≠ 0`, the exact on-chain
Rúnar `OP_PUSH_TX` low-S scalar `anySScalar h` passes concrete secp256k1 ECDSA verification
against `makePoint anySPubX anySPubY` (`= ecMulGen anySPrivKey`, compressed `anySPubKey`)! -/
theorem ecdsaVerifySecp256k1_pushTx_anyS (h : ByteArray)
    (hNe : (beUnsignedInt h + 1) % CURVE_N ≠ 0) :
    ecdsaVerifySecp256k1 GEN_X (anySScalar h) (makePoint anySPubX anySPubY) (beUnsignedInt h) = true := by
  have hN := curveN_pos
  have hCong := anyS_ecdsa_congruence (beUnsignedInt h)
  dsimp only at hCong
  obtain ⟨hs0, hsHalf, hC⟩ := hCong
  have hsPos : 1 ≤ anySScalar h := by
    unfold anySScalar anySLowS
    have hLo : 0 ≤ (beUnsignedInt h + 1) % CURVE_N := Int.emod_nonneg _ (by omega)
    have hHi : (beUnsignedInt h + 1) % CURVE_N < CURVE_N := Int.emod_lt_of_pos _ hN
    split <;> omega
  have hsLt : anySScalar h < CURVE_N := by unfold anySScalar; omega
  have hCong' : (beUnsignedInt h + GEN_X * anySPrivKey) % CURVE_N = anySScalar h ∨
      (beUnsignedInt h + GEN_X * anySPrivKey) % CURVE_N = CURVE_N - anySScalar h := by
    unfold anySScalar at hsPos hsLt ⊢
    rcases hC with h1 | h2
    · left; rw [h1, Int.emod_eq_of_lt hs0 hsLt]
    · right; rw [h2, Int.emod_eq_of_lt (by omega) (by omega)]
  have hVer := (ecdsa_k1_verify_eq anySPrivKey (beUnsignedInt h) (anySScalar h) hsPos hsLt hCong').2.2
  rw [ecMulGen_anySPrivKey] at hVer
  exact hVer ecOnCurve_anySPub

/-- **Wave 61b Exact Biconditional (`ecdsaVerifySecp256k1_pushTx_anyS_iff` — Soundness + Completeness!):**
For ANY `1 ≤ s < CURVE_N` and ANY digest integer `e' : Int`, `ecdsaVerifySecp256k1` with `r = GEN_X`
and `Q = anySPub` accepts IF AND ONLY IF `(e' + 1) ≡ ±s (mod CURVE_N)`!
This proves from first principles that `OP_PUSH_TX`'s Any-S signature CANNOT be accepted for any
other digest modulo `CURVE_N` (cryptographic soundness of `PushTxOracleConsistent`!). -/
theorem ecdsaVerifySecp256k1_pushTx_anyS_iff (s e' : Int)
    (hs1 : 1 ≤ s) (hsN : s < CURVE_N) :
    ecdsaVerifySecp256k1 GEN_X s (makePoint anySPubX anySPubY) e' = true ↔
      ((e' + 1) % CURVE_N = s ∨ (e' + 1) % CURVE_N = CURVE_N - s) := by
  have hN := curveN_pos
  have hGx := genX_bounds
  have hKey : (GEN_X * anySPrivKey) % CURVE_N = 1 % CURVE_N := by decide +kernel
  have hZ : (e' + GEN_X * anySPrivKey) % CURVE_N = (e' + 1) % CURVE_N := by
    rw [Int.add_emod, hKey, ← Int.add_emod]
  constructor
  · intro hVer
    unfold ecdsaVerifySecp256k1 at hVer
    have hGuards : (decide (1 ≤ GEN_X) && decide (GEN_X < CURVE_N) &&
        decide (1 ≤ s) && decide (s < CURVE_N) && ecOnCurve (makePoint anySPubX anySPubY)) = true := by
      simp [hGx.1, hGx.2, hs1, hsN, ecOnCurve_anySPub]
    simp only [hGuards, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true,
               decide_eq_true_eq] at hVer
    obtain ⟨hNeZ, hXEq⟩ := hVer
    rw [← ecMulGen_anySPrivKey, ecdsa_linear_comb_eq] at hNeZ hXEq
    let c : Int := ((e' + GEN_X * anySPrivKey) * scalarInvN s) % CURVE_N
    have hcLo : 0 ≤ c := Int.emod_nonneg _ (by omega)
    have hcHi : c < CURVE_N := Int.emod_lt_of_pos _ hN
    have hMath := secp256k1CurveMath_unconditional
    have hMulEq : ecMulGen c =
        makePoint (affineScalarMul GEN_X GEN_Y c.toNat).1 (affineScalarMul GEN_X GEN_Y c.toNat).2 := by
      have h := ecMulGen_eq_makePoint_affine c
      rw [normScalar_eq_emod, Int.emod_eq_of_lt hcLo hcHi] at h
      exact h
    let R := affineScalarMul GEN_X GEN_Y c.toNat
    have hROn : OnCurveOrInf R := affineScalarMul_onCurveOrInf_G c.toNat
    have hRNotInf : R ≠ (0, 0) := by
      intro h0
      have hM : ecMulGen c = makePoint 0 0 := by
        rw [hMulEq]; change makePoint R.1 R.2 = makePoint 0 0; rw [h0]
      have hZ0 : makePoint 0 0 = zeroPoint := by decide +kernel
      rw [hZ0] at hM
      exact hNeZ hM
    have hRCurve : OnCurve R.1 R.2 := by
      rcases hROn with ⟨h1, h2⟩ | hC
      · exact False.elim (hRNotInf (Prod.ext h1 h2))
      · exact hC
    have hRxEq : R.1 = GEN_X := by
      have hPx : ecPointX (ecMulGen c) = R.1 := by
        unfold ecPointX
        rw [hMulEq]
        exact pointX_makePoint R.1 R.2 hRCurve.1 hRCurve.2.1
      rw [hPx, ecModReduce_eq_emod _ _ hN] at hXEq
      have hF := genX_plus_curveN_gt_fieldP
      have hR1Lo := hRCurve.1
      have hR1Hi := hRCurve.2.1
      have hDiv : R.1 = CURVE_N * (R.1 / CURVE_N) + R.1 % CURVE_N := (Int.mul_ediv_add_emod R.1 CURVE_N).symm
      rw [hXEq] at hDiv
      have hQ0 : 0 ≤ R.1 / CURVE_N := Int.ediv_nonneg hR1Lo (by omega)
      have hQ1 : R.1 / CURVE_N < 1 := Classical.byContradiction fun hGe => by
        have : CURVE_N * 1 ≤ CURVE_N * (R.1 / CURVE_N) := Int.mul_le_mul_of_nonneg_left (by omega) (by omega)
        omega
      have hQZero : R.1 / CURVE_N = 0 := by omega
      rw [hQZero] at hDiv; omega
    have hYCases : R.2 = GEN_Y ∨ R.2 = FIELD_P - GEN_Y := by
      have hFieldEq : fieldMul R.2 R.2 = fieldMul GEN_Y GEN_Y := by
        have h1 := hRCurve.2.2.2.2
        have h2 := onCurve_G.2.2.2.2
        rw [hRxEq] at h1
        exact h1.trans h2.symm
      have hPPos : 0 < FIELD_P := by decide +kernel
      have hPToNat : (FIELD_P.toNat : Int) = FIELD_P := by decide +kernel
      have hModEq : (R.2 * R.2) % FIELD_P = (GEN_Y * GEN_Y) % FIELD_P := by
        unfold fieldMul fieldMod at hFieldEq
        have h1' : (R.2 * R.2 % FIELD_P + FIELD_P) % FIELD_P = (R.2 * R.2) % FIELD_P := by
          rw [Int.add_emod_right, Int.emod_emod]
        have h2' : (GEN_Y * GEN_Y % FIELD_P + FIELD_P) % FIELD_P = (GEN_Y * GEN_Y) % FIELD_P := by
          rw [Int.add_emod_right, Int.emod_emod]
        rw [← h1', ← h2', hFieldEq]
      have hSub0 : ((R.2 - GEN_Y) * (R.2 + GEN_Y)) % FIELD_P = 0 := by
        have hAl : (R.2 - GEN_Y) * (R.2 + GEN_Y) = R.2 * R.2 - GEN_Y * GEN_Y := by
          rw [Int.sub_mul, Int.mul_add, Int.mul_add, Int.mul_comm GEN_Y R.2]; omega
        rw [hAl, Int.sub_emod, hModEq, Int.sub_self, Int.zero_emod]
      have hNatDvd : FIELD_P.toNat ∣ (R.2 - GEN_Y).natAbs * (R.2 + GEN_Y).natAbs := by
        have hDvdInt : FIELD_P ∣ (R.2 - GEN_Y) * (R.2 + GEN_Y) := Int.dvd_of_emod_eq_zero hSub0
        obtain ⟨k, hk⟩ := hDvdInt
        refine ⟨k.natAbs, ?_⟩
        have hAbs := congrArg Int.natAbs hk
        rw [Int.natAbs_mul, Int.natAbs_mul] at hAbs
        have hFP : FIELD_P.natAbs = FIELD_P.toNat := by decide +kernel
        rw [hFP] at hAbs; exact hAbs
      have hR2Lo := hRCurve.2.2.1
      have hR2Hi := hRCurve.2.2.2.1
      have hGYLo := onCurve_G.2.2.1
      have hGYHi := onCurve_G.2.2.2.1
      have hR2Ne := onCurve_y_ne_zero prime_fieldP hRCurve
      have hGYNe := onCurve_y_ne_zero prime_fieldP onCurve_G
      rcases euclid_of_isPrimeNat isPrimeNat_fieldP (R.2 - GEN_Y).natAbs (R.2 + GEN_Y).natAbs hNatDvd with hD1 | hD2
      · left
        obtain ⟨k, hk⟩ := hD1
        have hk0 : k = 0 := by
          cases k with
          | zero => rfl
          | succ k' =>
              have : FIELD_P.toNat * (k' + 1) ≥ FIELD_P.toNat := Nat.le_mul_of_pos_right _ (Nat.succ_pos _)
              omega
        subst hk0; simp at hk; omega
      · right
        obtain ⟨k, hk⟩ := hD2
        have hk1 : k = 1 := by
          cases k with
          | zero => simp at hk; omega
          | succ k' =>
              cases k' with
              | zero => rfl
              | succ k'' =>
                  have hGe : FIELD_P.toNat * (k'' + 1 + 1) ≥ 2 * FIELD_P.toNat := by
                    rw [Nat.mul_comm]; exact Nat.mul_le_mul_right _ (by omega)
                  have hSumLt : (R.2 + GEN_Y).natAbs < 2 * FIELD_P.toNat := by omega
                  omega
        subst hk1; rw [Nat.mul_one] at hk
        have hCast : ((R.2 + GEN_Y).natAbs : Int) = (FIELD_P.toNat : Int) := congrArg Nat.cast hk
        rw [Int.natAbs_of_nonneg (by omega : 0 ≤ R.2 + GEN_Y), hPToNat] at hCast
        omega
    have hC1orNeg1 : c = 1 ∨ c = CURVE_N - 1 := by
      rcases hYCases with hY1 | hY2
      · left
        have hEqG : ecMulGen c = ecMulGen 1 := by
          rw [hMulEq, ecMulGen_one]
          have h1 : (affineScalarMul GEN_X GEN_Y c.toNat).1 = GEN_X := hRxEq
          have h2 : (affineScalarMul GEN_X GEN_Y c.toNat).2 = GEN_Y := hY1
          rw [h1, h2, makePoint_G_eq_G_BYTES]
        have hDiffZero : ecMulGen (c - 1) = zeroPoint := by
          have h1 : ecAdd (ecMulGen c) (ecMulGen (CURVE_N - 1)) = zeroPoint := by
            rw [hEqG, ecAdd_ecMulGen_eq, show 1 + (CURVE_N - 1) = CURVE_N by omega]
            exact ecMulGen_n
          have h2 : ecMulGen (c + (CURVE_N - 1)) = ecMulGen (c - 1) := by
            rw [ecMulGen_eq_ecMul_G, ecMulGen_eq_ecMul_G,
                ← ecMul_normScalar G_BYTES (c + (CURVE_N - 1)), ← ecMul_normScalar G_BYTES (c - 1)]
            exact congrArg (ecMul G_BYTES) (by
              rw [normScalar_eq_emod, normScalar_eq_emod]
              rw [show c + (CURVE_N - 1) = (c - 1) + CURVE_N by omega, Int.add_emod_right])
          rw [ecAdd_ecMulGen_eq, h2] at h1
          exact h1
        exact Classical.byContradiction fun hNe1 => by
          have hDm : (c - 1) % CURVE_N ≠ 0 := by
            intro h0
            have hDvd : CURVE_N ∣ (c - 1) := Int.dvd_of_emod_eq_zero h0
            obtain ⟨k, hk⟩ := hDvd
            have hk0 : k = 0 := Classical.byContradiction fun hkNe => by
              rcases Int.lt_or_gt_of_ne hkNe with hLt | hGt
              · have : CURVE_N * k ≤ CURVE_N * (-1) := Int.mul_le_mul_of_nonneg_left (by omega) (by omega)
                omega
              · have : CURVE_N * 1 ≤ CURVE_N * k := Int.mul_le_mul_of_nonneg_left (by omega) (by omega)
                omega
            subst hk0; omega
          have hInvD := scalarMul_scalarInvN_mod_n hDm
          have hContra : ecMulGen 1 = zeroPoint := by
            have hM := ecMul_ecMulGen_eq (c - 1) (scalarInvN (c - 1))
            rw [hDiffZero, ecMul_zeroPoint] at hM
            have hN1 : ecMulGen ((c - 1) * scalarInvN (c - 1)) = ecMulGen 1 := by
              rw [ecMulGen_eq_ecMul_G, ecMulGen_eq_ecMul_G,
                  ← ecMul_normScalar G_BYTES _, ← ecMul_normScalar G_BYTES 1]
              exact congrArg (ecMul G_BYTES) (by
                rw [normScalar_eq_emod, normScalar_eq_emod, hInvD]
                exact (Int.emod_eq_of_lt (by omega) (by decide +kernel)).symm)
            rw [hN1] at hM
            exact hM.symm
          rw [ecMulGen_one] at hContra
          exact G_BYTES_ne_zeroPoint hContra
      · right
        have hEqNegG : ecMulGen c = ecMulGen (CURVE_N - 1) := by
          rw [hMulEq]
          have h1 : (affineScalarMul GEN_X GEN_Y c.toNat).1 = GEN_X := hRxEq
          have h2 : (affineScalarMul GEN_X GEN_Y c.toNat).2 = FIELD_P - GEN_Y := hY2
          rw [h1, h2, ecMulGen_neg_one]
        have hSumZero : ecMulGen (c + 1) = zeroPoint := by
          have h1 : ecAdd (ecMulGen c) (ecMulGen 1) = zeroPoint := by
            rw [hEqNegG, ecAdd_ecMulGen_eq, show (CURVE_N - 1) + 1 = CURVE_N by omega]
            exact ecMulGen_n
          rw [ecAdd_ecMulGen_eq] at h1
          exact h1
        exact Classical.byContradiction fun hNeM1 => by
          have hSp : (c + 1) % CURVE_N ≠ 0 := by
            intro h0
            have hDvd : CURVE_N ∣ (c + 1) := Int.dvd_of_emod_eq_zero h0
            obtain ⟨k, hk⟩ := hDvd
            have hk1 : k = 1 := Classical.byContradiction fun hkNe => by
              rcases Int.lt_or_gt_of_ne hkNe with hLt | hGt
              · have : CURVE_N * k ≤ CURVE_N * 0 := Int.mul_le_mul_of_nonneg_left (by omega) (by omega)
                omega
              · have : CURVE_N * 2 ≤ CURVE_N * k := Int.mul_le_mul_of_nonneg_left (by omega) (by omega)
                omega
            subst hk1; omega
          have hInvS := scalarMul_scalarInvN_mod_n hSp
          have hContra : ecMulGen 1 = zeroPoint := by
            have hM := ecMul_ecMulGen_eq (c + 1) (scalarInvN (c + 1))
            rw [hSumZero, ecMul_zeroPoint] at hM
            have hN1 : ecMulGen ((c + 1) * scalarInvN (c + 1)) = ecMulGen 1 := by
              rw [ecMulGen_eq_ecMul_G, ecMulGen_eq_ecMul_G,
                  ← ecMul_normScalar G_BYTES _, ← ecMul_normScalar G_BYTES 1]
              exact congrArg (ecMul G_BYTES) (by
                rw [normScalar_eq_emod, normScalar_eq_emod, hInvS]
                exact (Int.emod_eq_of_lt (by omega) (by decide +kernel)).symm)
            rw [hN1] at hM
            exact hM.symm
          rw [ecMulGen_one] at hContra
          exact G_BYTES_ne_zeroPoint hContra
    have hsMod : s % CURVE_N = s := Int.emod_eq_of_lt (by omega) hsN
    have hInvS := scalarMul_scalarInvN_mod_n (by omega : s % CURVE_N ≠ 0)
    have hMulBack : (c * s) % CURVE_N = (e' + 1) % CURVE_N := by
      show ((((e' + GEN_X * anySPrivKey) * scalarInvN s) % CURVE_N) * s) % CURVE_N = (e' + 1) % CURVE_N
      rw [Int.mul_emod _ s CURVE_N, Int.emod_emod, ← Int.mul_emod _ s CURVE_N]
      rw [show (e' + GEN_X * anySPrivKey) * scalarInvN s * s =
            (e' + GEN_X * anySPrivKey) * (s * scalarInvN s) by
            rw [Int.mul_assoc, Int.mul_comm (scalarInvN s) s]]
      rw [Int.mul_emod, hInvS, Int.mul_one, Int.emod_emod, hZ]
    rcases hC1orNeg1 with hC1 | hCM1
    · left; rw [← hMulBack, hC1, Int.one_mul, hsMod]
    · right
      rw [← hMulBack, hCM1]
      have hSub : ((CURVE_N - 1) * s) % CURVE_N = CURVE_N - s := by
        have h1 : (CURVE_N - 1) * s = CURVE_N * (s - 1) + (CURVE_N - s) := by
          rw [Int.sub_mul, Int.one_mul, Int.mul_sub, Int.mul_one]; omega
        rw [h1, Int.mul_comm CURVE_N, Int.add_emod, Int.mul_emod_left, Int.zero_add,
            Int.emod_emod, Int.emod_eq_of_lt (by omega) (by omega)]
      exact hSub
  · intro hCong
    have hCong' : (e' + GEN_X * anySPrivKey) % CURVE_N = s ∨
        (e' + GEN_X * anySPrivKey) % CURVE_N = CURVE_N - s := by
      rw [hZ]; exact hCong
    have hVer := (ecdsa_k1_verify_eq anySPrivKey e' s hs1 hsN hCong').2.2
    rw [ecMulGen_anySPrivKey] at hVer
    exact hVer ecOnCurve_anySPub

/-! ## Part 5: Concrete DER Bridge to `Bip143TxDerivation.EcdsaVerifySoundForAnyS` -/

/-- Big-endian unsigned integer decoding of a list of bytes. -/
def beBytesToInt : List UInt8 → Int
  | [] => 0
  | b :: rest =>
      let rec go (acc : Int) : List UInt8 → Int
        | [] => acc
        | x :: xs => go (acc * 256 + Int.ofNat x.toNat) xs
      go (Int.ofNat b.toNat) rest

/-- Wave 106 (F4): Strict DER integer validation matching `bitcoin-sv v1.2.3`
`IsValidSignatureEncoding` (`interpreter.cpp:177-244`): non-empty, non-negative sign bit
(`(b0 &&& 0x80) == 0`), and minimal zero-padding (`!(b0 == 0x00 && (b1 &&& 0x80) == 0)`). -/
def isValidDerIntBytes : List UInt8 → Bool
  | [] => false
  | [b] => (b &&& 0x80) == 0
  | b0 :: b1 :: _ =>
      (b0 &&& 0x80) == 0 && !(b0 == 0x00 && (b1 &&& 0x80) == 0)

/-- Strict DER ECDSA signature parser returning `(r, s)` for standard `30 <len> 02 <rLen> <r> 02 <sLen> <s>`,
enforcing `bitcoin-sv v1.2.3` positive, non-empty, minimally padded integer rules (Wave 106 F4). -/
def parseDerSigRS (der : ByteArray) : Option (Int × Int) :=
  match der.toList with
  | 0x30 :: totalLen :: 0x02 :: rLen :: rest =>
      if rest.length < rLen.toNat + 2 then none
      else
        let rBytes := rest.take rLen.toNat
        match rest.drop rLen.toNat with
        | 0x02 :: sLen :: sBytes =>
            if sBytes.length == sLen.toNat &&
               totalLen.toNat == 4 + rLen.toNat + sLen.toNat &&
               isValidDerIntBytes rBytes && isValidDerIntBytes sBytes then
              some (beBytesToInt rBytes, beBytesToInt sBytes)
            else none
        | _ => none
  | _ => none

/-- Wave 106 (F4) negative witnesses: `parseDerSigRS` rejects empty, negative, and
non-minimally padded DER integers just like `bitcoin-sv v1.2.3`. -/
theorem parseDerSigRS_rejects_nonMinimal_leading_zero :
    parseDerSigRS (ByteArray.mk #[0x30, 0x07, 0x02, 0x02, 0x00, 0x7f, 0x02, 0x01, 0x01]) = none := by
  decide +kernel

theorem parseDerSigRS_rejects_negative_int :
    parseDerSigRS (ByteArray.mk #[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]) = none := by
  decide +kernel

theorem parseDerSigRS_rejects_empty_int :
    parseDerSigRS (ByteArray.mk #[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01]) = none := by
  decide +kernel

private theorem absToBytesLE_pos_last_ne_zero :
    ∀ (m : Nat), 0 < m →
      ∃ last revBody, Stack.absToBytesLE m = (last :: revBody).reverse ∧ last ≠ 0 := by
  intro m
  refine Nat.strongRecOn m fun m ih hm => ?_
  unfold Stack.absToBytesLE
  have hNe0 : m ≠ 0 := by omega
  simp only [hNe0, ↓reduceDIte]
  by_cases hDiv0 : m >>> 8 = 0
  · refine ⟨UInt8.ofNat (m &&& 0xff), [], ?_, ?_⟩
    · rw [hDiv0]; unfold Stack.absToBytesLE; simp
    · intro hZ
      have hLt256 : m < 256 := by
        have hSh : m >>> 8 = m / 256 := by simp [Nat.shiftRight_eq_div_pow]
        omega
      have hAnd : m &&& 0xff = m := by
        have : m &&& 255 = m % 256 := Nat.and_two_pow_sub_one_eq_mod m 8
        rw [show (0xff : Nat) = 255 from rfl, this, Nat.mod_eq_of_lt hLt256]
      have hNat0 : (UInt8.ofNat (m &&& 0xff)).toNat = 0 := by rw [hZ]; rfl
      rw [hAnd] at hNat0
      have hMod : (UInt8.ofNat m).toNat = m % 256 := rfl
      rw [hMod, Nat.mod_eq_of_lt hLt256] at hNat0
      omega
  · have hDivPos : 0 < m >>> 8 := Nat.pos_of_ne_zero hDiv0
    have hDivLt : m >>> 8 < m := by
      have hSh : m >>> 8 = m / 256 := by simp [Nat.shiftRight_eq_div_pow]
      omega
    obtain ⟨last, revBody, hRec, hLastNe⟩ := ih (m >>> 8) hDivLt hDivPos
    refine ⟨last, revBody ++ [UInt8.ofNat (m &&& 0xff)], ?_, hLastNe⟩
    rw [hRec]
    simp [List.reverse_append]

/-- Wave 106 (F4): For any strictly positive integer `s > 0`, reversing `encodeMinimalLE s`
produces valid strict-DER positive integer bytes (non-empty, MSB clear, minimal `0x00` pad). -/
theorem isValidDerIntBytes_reverse_encodeMinimalLE_pos {s : Int} (hs : 0 < s) :
    isValidDerIntBytes (reverseBytes (Stack.encodeMinimalLE s)).toList = true := by
  have hNe0 : s ≠ 0 := by omega
  have hNotNeg : ¬(s < 0) := by omega
  have hAbsPos : 0 < s.natAbs := by omega
  obtain ⟨last, revBody, hAbs, hLastNe⟩ := absToBytesLE_pos_last_ne_zero s.natAbs hAbsPos
  have hRev : (Stack.absToBytesLE s.natAbs).reverse = last :: revBody := by
    rw [hAbs, List.reverse_reverse]
  have hRevBytes : ∀ (xs : List UInt8), (reverseBytes (ByteArray.mk xs.toArray)).toList = xs.reverse := by
    intro xs
    unfold reverseBytes
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    simp
  unfold Stack.encodeMinimalLE
  simp only [hNe0, ↓reduceIte, hRev, hNotNeg]
  by_cases hHi : last &&& 0x80 ≠ 0
  · rw [if_pos hHi, hRevBytes]
    have hRev2 : (revBody.reverse ++ [last, 0]).reverse = 0 :: last :: revBody := by
      simp [List.reverse_append]
    rw [hRev2]
    unfold isValidDerIntBytes
    have hHiB : ((last &&& 0x80) == 0) = false := beq_false_of_ne hHi
    simp [hHiB]
  · rw [if_neg hHi, hRevBytes, hRev]
    have hHi0 : last &&& 0x80 = 0 := Classical.not_not.mp hHi
    cases revBody with
    | nil =>
        unfold isValidDerIntBytes
        simp [hHi0]
    | cons b1 rest =>
        unfold isValidDerIntBytes
        have hNeB : (last == 0x00) = false := beq_false_of_ne hLastNe
        simp [hHi0, hNeB]

/-- Concrete DER-level secp256k1 ECDSA verifier for `anySPubKey` (and `G_BYTES` compressed),
plugging directly into `BsvConsensusEnv.ecdsaVerify` and `Bip143TxDerivation.EcdsaVerifySoundForAnyS`! -/
def ecdsaVerifyDerAnyS (derSig pk digest : ByteArray) : Bool :=
  if pk != anySPubKey then false
  else
    match parseDerSigRS derSig with
    | some (r, s) => ecdsaVerifySecp256k1 r s (makePoint anySPubX anySPubY) (beUnsignedInt digest)
    | none => false

/-- Concrete kernel smoke witness: `ecdsaVerifyDerAnyS` accepts the exact on-chain
`anySDerSig h 0x41` stripped of its sighash flag byte on a real SHA-256 digest,
proved directly by combining `parseDerSigRS` (`decide +kernel`) with our universal
first-principles theorem `ecdsaVerifySecp256k1_pushTx_anyS`! -/
theorem ecdsaVerifyDerAnyS_concrete_smoke :
    let h := ANF.Eval.Crypto.hash256 (ByteArray.mk #[0x01, 0x02, 0x03, 0x04])
    let fullSig := anySDerSig h 0x41
    let derSig := fullSig.extract 0 (fullSig.size - 1)
    ecdsaVerifyDerAnyS derSig anySPubKey h = true := by
  dsimp only
  let h := ANF.Eval.Crypto.hash256 (ByteArray.mk #[0x01, 0x02, 0x03, 0x04])
  have hParse : parseDerSigRS ((anySDerSig h 0x41).extract 0 ((anySDerSig h 0x41).size - 1)) =
      some (GEN_X, anySScalar h) := by
    decide +kernel
  have hNe : (beUnsignedInt h + 1) % CURVE_N ≠ 0 := by decide +kernel
  unfold ecdsaVerifyDerAnyS
  have hPk : (anySPubKey != anySPubKey) = false := by decide +kernel
  rw [hPk, hParse]
  exact ecdsaVerifySecp256k1_pushTx_anyS h hNe

/-! ## Part 5b: General DER Parsing & `ecdsaVerifyAnySDer_sound` (Wave 67) -/

private theorem beBytesToInt_go_append_singleton (acc : Int) (xs : List UInt8) (b : UInt8) :
    beBytesToInt.go acc (xs ++ [b]) = beBytesToInt.go acc xs * 256 + Int.ofNat b.toNat := by
  induction xs generalizing acc with
  | nil => rfl
  | cons x rest ih =>
      simp only [List.cons_append, beBytesToInt.go]
      exact ih (acc * 256 + Int.ofNat x.toNat)

private theorem beBytesToInt_append_singleton (xs : List UInt8) (b : UInt8) :
    beBytesToInt (xs ++ [b]) = beBytesToInt xs * 256 + Int.ofNat b.toNat := by
  cases xs with
  | nil =>
      simp only [List.nil_append, beBytesToInt, beBytesToInt.go]
      omega
  | cons x rest =>
      simp only [List.cons_append, beBytesToInt]
      exact beBytesToInt_go_append_singleton (Int.ofNat x.toNat) rest b

theorem beBytesToInt_reverse_eq_decodeMagnitudeLE (l : List UInt8) :
    beBytesToInt l.reverse = Int.ofNat (Stack.decodeMagnitudeLE l) := by
  induction l with
  | nil => rfl
  | cons b rest ih =>
      simp only [List.reverse_cons, Stack.decodeMagnitudeLE]
      rw [beBytesToInt_append_singleton, ih]
      simp only [Int.ofNat_eq_natCast]
      omega

theorem decodeMagnitudeLE_append_zero (l : List UInt8) :
    Stack.decodeMagnitudeLE (l ++ [0]) = Stack.decodeMagnitudeLE l := by
  induction l with
  | nil => rfl
  | cons b rest ih =>
      simp only [List.cons_append, Stack.decodeMagnitudeLE, ih]

private theorem decodeMagnitudeLE_absToBytesLE (n : Nat) :
    Stack.decodeMagnitudeLE (Stack.absToBytesLE n) = n := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
      unfold Stack.absToBytesLE
      by_cases h0 : n = 0
      · simp [h0, Stack.decodeMagnitudeLE]
      · simp only [h0, ↓reduceDIte, Stack.decodeMagnitudeLE]
        have hShift : n >>> 8 = n / 256 := by
          have : (2 ^ 8 : Nat) = 256 := by decide
          rw [Nat.shiftRight_eq_div_pow, this]
        have hLt : n >>> 8 < n := by rw [hShift]; exact Nat.div_lt_self (Nat.pos_of_ne_zero h0) (by decide)
        rw [ih (n >>> 8) hLt, hShift]
        have hAnd : (n &&& 0xff) = n % 256 := by
          have h1 : (0xff : Nat) = 2 ^ 8 - 1 := by decide
          have h2 : (2 ^ 8 : Nat) = 256 := by decide
          rw [h1, Nat.and_two_pow_sub_one_eq_mod, h2]
        have hByte : (UInt8.ofNat (n &&& 0xff)).toNat = n % 256 := by
          rw [hAnd]
          show (n % 256) % 256 = n % 256
          exact Nat.mod_eq_of_lt (Nat.mod_lt n (by decide))
        rw [hByte]; omega

private theorem absToBytesLE_ne_nil {n : Nat} (hn : n ≠ 0) :
    Stack.absToBytesLE n ≠ [] := by
  unfold Stack.absToBytesLE
  simp [hn]

theorem encodeMinimalLE_pos_size_pos {x : Int} (hx : 0 < x) :
    0 < (Stack.encodeMinimalLE x).size := by
  unfold Stack.encodeMinimalLE
  dsimp only
  have hNe0 : x ≠ 0 := by omega
  have hNotNeg : ¬(x < 0) := by omega
  simp only [hNe0, ↓reduceIte, hNotNeg]
  have hAbsNe : x.natAbs ≠ 0 := by omega
  have hBNe : Stack.absToBytesLE x.natAbs ≠ [] := absToBytesLE_ne_nil hAbsNe
  cases hRev : (Stack.absToBytesLE x.natAbs).reverse with
  | nil =>
      exfalso; apply hBNe
      exact List.reverse_eq_nil_iff.mp hRev
  | cons last revBody =>
      dsimp only
      by_cases hSign : last &&& 0x80 ≠ 0
      · rw [if_pos hSign]
        simp only [ByteArray.size, List.size_toArray, List.length_append, List.length_cons, List.length_nil]
        omega
      · rw [if_neg hSign]
        simp only [ByteArray.size, List.size_toArray]
        have hPos : 0 < (Stack.absToBytesLE x.natAbs).length := List.length_pos_iff.mpr hBNe
        exact hPos

theorem beBytesToInt_reverse_encodeMinimalLE_pos {x : Int} (hx : 0 < x) :
    beBytesToInt (reverseBytes (Stack.encodeMinimalLE x)).toList = x := by
  have hRevList : (reverseBytes (Stack.encodeMinimalLE x)).toList = (Stack.encodeMinimalLE x).toList.reverse := by
    unfold reverseBytes
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    simp [Array.toList_reverse]
  rw [hRevList, beBytesToInt_reverse_eq_decodeMagnitudeLE]
  unfold Stack.encodeMinimalLE
  dsimp only
  have hNe0 : x ≠ 0 := by omega
  have hNotNeg : ¬(x < 0) := by omega
  simp only [hNe0, ↓reduceIte, hNotNeg]
  have hAbsNe : x.natAbs ≠ 0 := by omega
  have hBNe : Stack.absToBytesLE x.natAbs ≠ [] := absToBytesLE_ne_nil hAbsNe
  cases hRev : (Stack.absToBytesLE x.natAbs).reverse with
  | nil =>
      exfalso; apply hBNe; exact List.reverse_eq_nil_iff.mp hRev
  | cons last revBody =>
      have hOrig : revBody.reverse ++ [last] = Stack.absToBytesLE x.natAbs := by
        have h1 := congrArg List.reverse hRev
        simpa [List.reverse_cons] using h1.symm
      dsimp only
      by_cases hSign : last &&& 0x80 ≠ 0
      · rw [if_pos hSign, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
        have hSplit : revBody.reverse ++ [last, 0] = (revBody.reverse ++ [last]) ++ [0] := by
          simp [List.append_assoc]
        change Int.ofNat (Stack.decodeMagnitudeLE (revBody.reverse ++ [last, 0])) = x
        rw [hSplit, hOrig, decodeMagnitudeLE_append_zero, decodeMagnitudeLE_absToBytesLE, Int.ofNat_eq_natCast]
        exact Int.natAbs_of_nonneg (by omega)
      · rw [if_neg hSign, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
        change Int.ofNat (Stack.decodeMagnitudeLE (Stack.absToBytesLE x.natAbs)) = x
        rw [decodeMagnitudeLE_absToBytesLE, Int.ofNat_eq_natCast]
        exact Int.natAbs_of_nonneg (by omega)

private theorem encodeMinimalLE_small_nat {n : Nat} (hLo : 1 ≤ n) (hHi : n < 128) :
    Stack.encodeMinimalLE (Int.ofNat n) = ByteArray.mk #[UInt8.ofNat n] := by
  unfold Stack.encodeMinimalLE
  dsimp only
  have hNe0 : Int.ofNat n ≠ 0 := Int.ofNat_ne_zero.mpr (by omega)
  have hNotNeg : ¬(Int.ofNat n < 0) := Int.not_lt.mpr (Int.natCast_nonneg n)
  have hNatAbs : (Int.ofNat n).natAbs = n := rfl
  simp only [hNe0, ↓reduceIte, hNotNeg, hNatAbs]
  have hAbs : Stack.absToBytesLE n = [UInt8.ofNat n] := by
    unfold Stack.absToBytesLE
    have hn0 : n ≠ 0 := by omega
    simp only [hn0, ↓reduceDIte]
    have hShift0 : n >>> 8 = 0 := by
      have : (2 ^ 8 : Nat) = 256 := by decide
      rw [Nat.shiftRight_eq_div_pow, this]; exact Nat.div_eq_of_lt (by omega)
    have hAnd : n &&& 0xff = n := by
      have h1 : (0xff : Nat) = 2 ^ 8 - 1 := by decide
      have h2 : (2 ^ 8 : Nat) = 256 := by decide
      rw [h1, Nat.and_two_pow_sub_one_eq_mod, h2, Nat.mod_eq_of_lt (by omega)]
    rw [hShift0, hAnd]
    unfold Stack.absToBytesLE; simp
  rw [hAbs]
  simp only [List.reverse_cons, List.reverse_nil, List.nil_append]
  have hNoSign : ¬((UInt8.ofNat n) &&& 0x80 ≠ 0) := by
    intro hc
    apply hc
    apply UInt8.eq_of_toBitVec_eq
    have hTo : (UInt8.ofNat n).toNat = n := by
      show n % 256 = n; exact Nat.mod_eq_of_lt (by omega)
    have hAndNat : ((UInt8.ofNat n) &&& 0x80).toNat = 0 := by
      change (UInt8.ofNat n).toNat &&& (0x80 : UInt8).toNat = 0
      rw [hTo]
      have hLt : n < 128 := hHi
      have hAnd0 : ∀ k < 128, k &&& 128 = 0 := by decide
      exact hAnd0 n hLt
    exact BitVec.eq_of_toNat_eq (by simpa using hAndNat)
  simp [hNoSign]

theorem anySDerPrefix_toList :
    anySDerPrefix.toList =
      0x02 :: 0x20 ::
      [0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
       0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
       0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
       0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] ++ [0x02] := by
  decide +kernel

theorem beBytesToInt_genXBytes :
    beBytesToInt
      [0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
       0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
       0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
       0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] = GEN_X := by
  decide +kernel

theorem extract_append_singleton (pre : ByteArray) (b : UInt8) :
    (pre ++ ByteArray.mk #[b]).extract 0 ((pre ++ ByteArray.mk #[b]).size - 1) = pre := by
  have hSz : (pre ++ ByteArray.mk #[b]).size = pre.size + 1 := by
    rw [ByteArray.size_append]; rfl
  rw [hSz, show pre.size + 1 - 1 = pre.size by omega]
  apply ByteArray.ext
  apply Array.ext
  · change ((pre ++ ByteArray.mk #[b]).extract 0 pre.size).size = pre.size
    rw [ByteArray.size_extract, hSz]; omega
  · intro i h1 h2
    have hLt : i < pre.size := h2
    change ((pre ++ ByteArray.mk #[b]).extract 0 pre.size)[i]'(by
      rw [ByteArray.size_extract, hSz]; omega) = pre[i]'hLt
    rw [ByteArray.getElem_extract]
    simp only [Nat.zero_add]
    exact ByteArray.getElem_append_left hLt

/-- **Wave 67 General DER Parser Theorem (`parseDerSigRS_anySDerSig_stripFlag`):**
For **EVERY** digest `h : ByteArray` with `(beUnsignedInt h + 1) % CURVE_N ≠ 0` and
**EVERY** sighash flag `flag : UInt8`, stripping the trailing sighash byte from
`anySDerSig h flag` parses via `parseDerSigRS` to `some (GEN_X, anySScalar h)`! -/
theorem parseDerSigRS_anySDerSig_stripFlag (h : ByteArray) (flag : UInt8)
    (hNe : (beUnsignedInt h + 1) % CURVE_N ≠ 0) :
    parseDerSigRS ((anySDerSig h flag).extract 0 ((anySDerSig h flag).size - 1)) =
      some (GEN_X, anySScalar h) := by
  have hNPos := curveN_pos
  have hs0Lo : 0 ≤ (beUnsignedInt h + 1) % CURVE_N := Int.emod_nonneg _ (by omega)
  have hs0Hi : (beUnsignedInt h + 1) % CURVE_N < CURVE_N := Int.emod_lt_of_pos _ hNPos
  have hsPos : 0 < anySScalar h := by
    unfold anySScalar anySLowS
    split <;> omega
  let sBE := reverseBytes (Stack.encodeMinimalLE (anySScalar h))
  have hsBESizeEq : sBE.size = (Stack.encodeMinimalLE (anySScalar h)).size := by
    unfold sBE reverseBytes ByteArray.size
    exact Array.size_reverse
  have hsBELo : 1 ≤ sBE.size := by
    rw [hsBESizeEq]; exact encodeMinimalLE_pos_size_pos hsPos
  have hsBEHi : sBE.size ≤ 32 := by
    rw [hsBESizeEq]; exact encodeMinimalLE_anySLowS_size_le_32 _
  have hSLenEnc : Stack.encodeMinimalLE (Int.ofNat sBE.size) = ByteArray.mk #[UInt8.ofNat sBE.size] :=
    encodeMinimalLE_small_nat hsBELo (by omega)
  have hBodySz : (anySDerPrefix ++ (Stack.encodeMinimalLE (Int.ofNat sBE.size) ++ sBE)).size = 36 + sBE.size := by
    rw [hSLenEnc, ByteArray.size_append, ByteArray.size_append]
    have hPfx : anySDerPrefix.size = 35 := by decide +kernel
    have hOne : (ByteArray.mk #[UInt8.ofNat sBE.size]).size = 1 := rfl
    omega
  have hBodyLenEnc :
      Stack.encodeMinimalLE (Int.ofNat (anySDerPrefix ++ (Stack.encodeMinimalLE (Int.ofNat sBE.size) ++ sBE)).size) =
        ByteArray.mk #[UInt8.ofNat (36 + sBE.size)] := by
    rw [hBodySz]
    exact encodeMinimalLE_small_nat (by omega) (by omega)
  unfold anySDerSig
  dsimp only
  rw [extract_append_singleton]
  change parseDerSigRS
    (ByteArray.mk #[0x30] ++
      (Stack.encodeMinimalLE (Int.ofNat (anySDerPrefix ++ (Stack.encodeMinimalLE (Int.ofNat sBE.size) ++ sBE)).size) ++
       (anySDerPrefix ++ (Stack.encodeMinimalLE (Int.ofNat sBE.size) ++ sBE)))) = some (GEN_X, anySScalar h)
  rw [hBodyLenEnc, hSLenEnc]
  unfold parseDerSigRS
  have hToList :
      (ByteArray.mk #[0x30] ++
        (ByteArray.mk #[UInt8.ofNat (36 + sBE.size)] ++
         (anySDerPrefix ++ (ByteArray.mk #[UInt8.ofNat sBE.size] ++ sBE)))).toList =
      0x30 :: UInt8.ofNat (36 + sBE.size) :: 0x02 :: 0x20 ::
      ([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
        0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
        0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
        0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] ++
       (0x02 :: UInt8.ofNat sBE.size :: sBE.toList)) := by
    repeat rw [RunarVerification.Script.Parse.ByteArray.toList_append]
    rw [anySDerPrefix_toList]
    have h1 : (ByteArray.mk #[0x30]).toList = [0x30] := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    have h2 : (ByteArray.mk #[UInt8.ofNat (36 + sBE.size)]).toList = [UInt8.ofNat (36 + sBE.size)] := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    have h3 : (ByteArray.mk #[UInt8.ofNat sBE.size]).toList = [UInt8.ofNat sBE.size] := by
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    rw [h1, h2, h3]
    simp
  rw [hToList]
  have hGxLen : ([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
      0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
      0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
      0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] : List UInt8).length = 32 := rfl
  have hNotLt : ¬((([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
      0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
      0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
      0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] : List UInt8) ++
      0x02 :: UInt8.ofNat sBE.size :: sBE.toList).length < (0x20 : UInt8).toNat + 2) := by
    simp only [List.length_append, hGxLen, List.length_cons]
    have : (0x20 : UInt8).toNat = 32 := rfl
    omega
  simp only [hNotLt, ↓reduceIte]
  have hR32 : (0x20 : UInt8).toNat = 32 := rfl
  rw [hR32]
  have hDrop : (([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
      0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
      0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
      0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] : List UInt8) ++
      0x02 :: UInt8.ofNat sBE.size :: sBE.toList).drop 32 =
      0x02 :: UInt8.ofNat sBE.size :: sBE.toList := by
    rw [← hGxLen, List.drop_left]
  have hTake : (([0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
      0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
      0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
      0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] : List UInt8) ++
      0x02 :: UInt8.ofNat sBE.size :: sBE.toList).take 32 =
      [0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
       0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
       0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
       0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] := by
    rw [← hGxLen, List.take_left]
  rw [hDrop, hTake]
  have hSListLen : sBE.toList.length = sBE.size := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  have hU1 : (UInt8.ofNat sBE.size).toNat = sBE.size := by
    show sBE.size % 256 = sBE.size; exact Nat.mod_eq_of_lt (by omega)
  have hU2 : (UInt8.ofNat (36 + sBE.size)).toNat = 36 + sBE.size := by
    show (36 + sBE.size) % 256 = 36 + sBE.size; exact Nat.mod_eq_of_lt (by omega)
  have hDerR : isValidDerIntBytes
      [0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
       0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
       0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
       0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] = true := by decide
  have hDerS : isValidDerIntBytes sBE.toList = true :=
    isValidDerIntBytes_reverse_encodeMinimalLE_pos hsPos
  have hCond : (sBE.toList.length == (UInt8.ofNat sBE.size).toNat &&
      (UInt8.ofNat (36 + sBE.size)).toNat == 4 + 32 + (UInt8.ofNat sBE.size).toNat &&
      isValidDerIntBytes
        [0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
         0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
         0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
         0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98] &&
      isValidDerIntBytes sBE.toList) = true := by
    rw [hSListLen, hU1, hU2, hDerR, hDerS]
    have hSum : 36 + sBE.size = 4 + 32 + sBE.size := by omega
    rw [hSum]
    simp
  simp only [hCond, ↓reduceIte, Option.some.injEq, Prod.mk.injEq]
  exact ⟨beBytesToInt_genXBytes, beBytesToInt_reverse_encodeMinimalLE_pos hsPos⟩

/-- **Wave 67 Exact DER-Level Soundness & Completeness Biconditional (`ecdsaVerifyDerAnyS_iff_modN`):**
For EVERY digest `h` with `(beUnsignedInt h + 1) % CURVE_N ≠ 0`, EVERY `expectedHash`, and
EVERY `flag : UInt8`, the concrete DER verifier `ecdsaVerifyDerAnyS` accepts `anySDerSig h flag`
against `expectedHash` **IF AND ONLY IF** `(beUnsignedInt expectedHash + 1) % CURVE_N` equals
`(beUnsignedInt h + 1) % CURVE_N` or its secp256k1 low-S conjugate `CURVE_N - (beUnsignedInt h + 1) % CURVE_N`! -/
theorem ecdsaVerifyDerAnyS_iff_modN (h expectedHash : ByteArray) (flag : UInt8)
    (hNe : (beUnsignedInt h + 1) % CURVE_N ≠ 0) :
    let sig := anySDerSig h flag
    ecdsaVerifyDerAnyS (sig.extract 0 (sig.size - 1)) anySPubKey expectedHash = true ↔
      (beUnsignedInt expectedHash + 1) % CURVE_N = (beUnsignedInt h + 1) % CURVE_N ∨
      (beUnsignedInt expectedHash + 1) % CURVE_N = CURVE_N - (beUnsignedInt h + 1) % CURVE_N := by
  dsimp only
  unfold ecdsaVerifyDerAnyS
  have hPk : (anySPubKey != anySPubKey) = false := by decide +kernel
  simp only [hPk, Bool.false_eq_true, ↓reduceIte, parseDerSigRS_anySDerSig_stripFlag h flag hNe]
  have hNPos := curveN_pos
  have hs0Lo : 0 ≤ (beUnsignedInt h + 1) % CURVE_N := Int.emod_nonneg _ (by omega)
  have hs0Hi : (beUnsignedInt h + 1) % CURVE_N < CURVE_N := Int.emod_lt_of_pos _ hNPos
  have hsLo : 1 ≤ anySScalar h := by unfold anySScalar anySLowS; split <;> omega
  have hsHi : anySScalar h < CURVE_N := by unfold anySScalar anySLowS; split <;> omega
  rw [ecdsaVerifySecp256k1_pushTx_anyS_iff (anySScalar h) (beUnsignedInt expectedHash) hsLo hsHi]
  unfold anySScalar anySLowS
  split
  · constructor
    · rintro (h1 | h2)
      · exact Or.inr h1
      · exact Or.inl (by omega)
    · rintro (h1 | h2)
      · exact Or.inr (by omega)
      · exact Or.inl h2
  · rfl

/-- Explicit cryptographic non-collision premise for secp256k1 `k = 1` `OP_PUSH_TX` digests:
distinct 32-byte digests `h ≠ expectedHash` neither collide modulo `CURVE_N` nor hit the
ECDSA `s ↔ n - s` negation conjugate `(e' + 1) ≡ -(e + 1) (mod CURVE_N)`. -/
def DigestDistinctModCurveN (h expectedHash : ByteArray) : Prop :=
  h ≠ expectedHash →
    (beUnsignedInt expectedHash + 1) % CURVE_N ≠ (beUnsignedInt h + 1) % CURVE_N ∧
    (beUnsignedInt expectedHash + 1) % CURVE_N ≠ CURVE_N - (beUnsignedInt h + 1) % CURVE_N

/-- **Wave 67 Concrete DER-Level Soundness Theorem (`ecdsaVerifyAnySDer_sound`):**
Directly connects the first-principles secp256k1 DER verifier `ecdsaVerifyDerAnyS` to
`decide (h = expectedHash)` (matching `Bip143TxDerivation.EcdsaVerifySoundForAnyS`) for every
non-degenerate digest `h` satisfying `DigestDistinctModCurveN h expectedHash` — zero axioms,
zero `sorry`, zero `native_decide`! -/
theorem ecdsaVerifyAnySDer_sound (h expectedHash : ByteArray) (flag : UInt8)
    (hNe : (beUnsignedInt h + 1) % CURVE_N ≠ 0)
    (hDistinct : DigestDistinctModCurveN h expectedHash) :
    let sig := anySDerSig h flag
    ecdsaVerifyDerAnyS (sig.extract 0 (sig.size - 1)) anySPubKey expectedHash =
      decide (h = expectedHash) := by
  dsimp only
  by_cases hEq : h = expectedHash
  · subst hEq
    simp only [decide_true]
    exact (ecdsaVerifyDerAnyS_iff_modN h h flag hNe).mpr (Or.inl rfl)
  · simp only [hEq, decide_false]
    cases hVer : ecdsaVerifyDerAnyS ((anySDerSig h flag).extract 0 ((anySDerSig h flag).size - 1))
        anySPubKey expectedHash with
    | false => rfl
    | true =>
        have hOr := (ecdsaVerifyDerAnyS_iff_modN h expectedHash flag hNe).mp hVer
        have ⟨h1, h2⟩ := hDistinct hEq
        rcases hOr with hL | hR
        · exact absurd hL h1
        · exact absurd hR h2

/-- When `(beUnsignedInt h + 1) % CURVE_N = 0`, `anySScalar h = 0`, so `anySDerSig h flag` has
empty S-payload and fails `parseDerSigRS` (causing `ecdsaVerifyDerAnyS` to return `false`
unconditionally — no universal `hAllNe` hypothesis is ever needed!). -/
theorem parseDerSigRS_anySDerSig_zero_none (h : ByteArray) (flag : UInt8)
    (hZero : (beUnsignedInt h + 1) % CURVE_N = 0) :
    parseDerSigRS ((anySDerSig h flag).extract 0 ((anySDerSig h flag).size - 1)) = none := by
  have hSc0 : anySScalar h = 0 := by
    unfold anySScalar anySLowS
    rw [hZero]
    have hPos : ¬(CURVE_N / 2 < 0) := by unfold CURVE_N; omega
    rw [if_neg hPos]
  unfold anySDerSig
  dsimp only
  rw [hSc0, extract_append_singleton]
  decide +kernel

/-- **Wave 77A Zero-Hypothesis Exact DER-Level Biconditional (`ecdsaVerifyDerAnyS_anySDerSig_iff`):**
For **EVERY** `h expectedHash : ByteArray` and **EVERY** `flag : UInt8` (ZERO side hypotheses!),
`ecdsaVerifyDerAnyS` accepts `anySDerSig h flag` against `expectedHash` **IF AND ONLY IF**
`(beUnsignedInt h + 1) % CURVE_N ≠ 0` AND `(beUnsignedInt expectedHash + 1) % CURVE_N` equals
`(beUnsignedInt h + 1) % CURVE_N` or its low-S conjugate `CURVE_N - (beUnsignedInt h + 1) % CURVE_N`! -/
theorem ecdsaVerifyDerAnyS_anySDerSig_iff (h expectedHash : ByteArray) (flag : UInt8) :
    let sig := anySDerSig h flag
    ecdsaVerifyDerAnyS (sig.extract 0 (sig.size - 1)) anySPubKey expectedHash = true ↔
      ((beUnsignedInt h + 1) % CURVE_N ≠ 0 ∧
       ((beUnsignedInt expectedHash + 1) % CURVE_N = (beUnsignedInt h + 1) % CURVE_N ∨
        (beUnsignedInt expectedHash + 1) % CURVE_N = CURVE_N - (beUnsignedInt h + 1) % CURVE_N)) := by
  dsimp only
  by_cases hZero : (beUnsignedInt h + 1) % CURVE_N = 0
  · have hNone := parseDerSigRS_anySDerSig_zero_none h flag hZero
    have hFalse : ecdsaVerifyDerAnyS ((anySDerSig h flag).extract 0 ((anySDerSig h flag).size - 1))
        anySPubKey expectedHash = false := by
      unfold ecdsaVerifyDerAnyS
      have hPk : (anySPubKey != anySPubKey) = false := by decide +kernel
      rw [hPk, if_neg (by decide), hNone]
    rw [hFalse]
    constructor
    · intro hc; cases hc
    · intro ⟨hNe, _⟩; exact absurd hZero hNe
  · constructor
    · intro hAcc
      exact ⟨hZero, (ecdsaVerifyDerAnyS_iff_modN h expectedHash flag hZero).mp hAcc⟩
    · intro ⟨_, hMod⟩
      exact (ecdsaVerifyDerAnyS_iff_modN h expectedHash flag hZero).mpr hMod

/-- **Explicit cryptographic assumption (NOT a Lean theorem):**
Honest, satisfiable double-SHA256 non-collision assumption for ONE fixed target sighash
`expectedHash` (e.g. `hash256 realPre`): no preimage `pre` whose double-SHA256 digest differs
from `expectedHash` hits the $\le 3$ mod-`CURVE_N` residue/conjugate targets of `expectedHash`.
This is a standard cryptographic assumption carried explicitly as a premise (never proved
in Lean or asserted as an axiom; replaces the impossible pigeonhole quantification over all
$2^{256} \times 2^{256}$ arbitrary 32-byte arrays retired in Wave 77A). -/
def Hash256NoModNCollision (expectedHash : ByteArray) : Prop :=
  ∀ pre : ByteArray,
    let h := ANF.Eval.Crypto.hash256 pre
    h ≠ expectedHash →
      (beUnsignedInt expectedHash + 1) % CURVE_N ≠ (beUnsignedInt h + 1) % CURVE_N ∧
      (beUnsignedInt expectedHash + 1) % CURVE_N ≠ CURVE_N - (beUnsignedInt h + 1) % CURVE_N

/-- **Wave 77A Satisfiable Digest-Scoped Bridge (`ecdsaVerifyDerAnyS_satisfies_EcdsaVerifySoundForTxHash`):**
Constructs `EcdsaVerifySoundForTxHash ecdsaVerifyDerAnyS flag expectedHash` from ONLY:
1. `(beUnsignedInt expectedHash + 1) % CURVE_N ≠ 0` (decidably verifiable on any concrete tx hash!), and
2. `Hash256NoModNCollision expectedHash` (standard cryptographic double-SHA256 non-collision
   against the $\le 3$ mod-`CURVE_N` targets of `expectedHash`). -/
theorem ecdsaVerifyDerAnyS_satisfies_EcdsaVerifySoundForTxHash
    (flag : UInt8) (expectedHash : ByteArray)
    (hTargetNe : (beUnsignedInt expectedHash + 1) % CURVE_N ≠ 0)
    (hNoColl : Hash256NoModNCollision expectedHash) :
    EcdsaVerifySoundForTxHash ecdsaVerifyDerAnyS flag expectedHash := by
  intro pre
  dsimp only
  by_cases hEq : ANF.Eval.Crypto.hash256 pre = expectedHash
  · simp only [hEq, decide_true]
    exact (ecdsaVerifyDerAnyS_anySDerSig_iff expectedHash expectedHash flag).mpr ⟨hTargetNe, Or.inl rfl⟩
  · simp only [hEq, decide_false]
    cases hVer : ecdsaVerifyDerAnyS ((anySDerSig (ANF.Eval.Crypto.hash256 pre) flag).extract 0
        ((anySDerSig (ANF.Eval.Crypto.hash256 pre) flag).size - 1)) anySPubKey expectedHash with
    | false => rfl
    | true =>
        have ⟨_, hMod⟩ := (ecdsaVerifyDerAnyS_anySDerSig_iff (ANF.Eval.Crypto.hash256 pre) expectedHash flag).mp hVer
        have ⟨h1, h2⟩ := hNoColl pre hEq
        rcases hMod with hL | hR
        · exact absurd hL h1
        · exact absurd hR h2

/-! ## Part 6: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms scalarMul_scalarInvN_mod_n
#audit_axioms ecMulGen_neg_one
#audit_axioms ecPointX_ecMulGen_neg_one
#audit_axioms ecdsa_linear_comb_eq
#audit_axioms ecdsa_k1_verify_eq
#audit_axioms ecdsa_k1_d1_verify
#audit_axioms ecMulGen_anySPrivKey
#audit_axioms ecEncodeCompressed_ecMulGen_anySPrivKey
#audit_axioms ecdsaVerifySecp256k1_pushTx_anyS
#audit_axioms ecdsaVerifySecp256k1_pushTx_anyS_iff
#audit_axioms ecdsaVerifyDerAnyS_concrete_smoke
#audit_axioms parseDerSigRS_rejects_nonMinimal_leading_zero
#audit_axioms parseDerSigRS_rejects_negative_int
#audit_axioms parseDerSigRS_rejects_empty_int
#audit_axioms isValidDerIntBytes_reverse_encodeMinimalLE_pos
#audit_axioms parseDerSigRS_anySDerSig_stripFlag
#audit_axioms parseDerSigRS_anySDerSig_zero_none
#audit_axioms ecdsaVerifyDerAnyS_iff_modN
#audit_axioms ecdsaVerifyDerAnyS_anySDerSig_iff
#audit_axioms ecdsaVerifyAnySDer_sound
#audit_axioms ecdsaVerifyDerAnyS_satisfies_EcdsaVerifySoundForTxHash

end RunarVerification.Crypto.Secp256k1Ecdsa
