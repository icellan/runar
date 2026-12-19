/-
  RunarVerification/Crypto/Secp256k1GroupLaw.lean

  Wave 44a: Unconditional Concrete secp256k1 Identities & Full Algebraic
  Verification of Rúnar's Concrete Jacobian / Affine Implementations
  (`Secp256k1GroupLaw` Derived from Pure Textbook Elliptic-Curve Math).

  Zero axioms, zero `sorry`, zero `partial def`, zero `native_decide`.

  1. **Unconditional Concrete Theorems (0 hypotheses, 0 axioms):**
     * `ecOnCurve_G` — generator `G` lies on `y² = x³ + 7 (mod p)`.
     * `ecMul_zeroPoint` — `ecMul zeroPoint k = zeroPoint` for all `k : Int`.
     * `ecMul_normScalar` — `ecMul p (normScalar k) = ecMul p k`.
     * `ecMulGen_zero` — **Pass 4.5 Rule 5 unconditionally** (`ecMulGen 0 = zeroPoint`).
     * `ecMulGen_one` — **Pass 4.5 Rule 6 unconditionally** (`ecMulGen 1 = G_BYTES`).
     * `ecMulGen_n` — concrete kernel witness `n · G = O`.

  2. **Field `F_p` & Fermat's Little Theorem from `FieldPPrime`:**
     * Proves `(a + 1)^p ≡ a^p + 1 (mod p)` via binomial coefficients (`p ∣ choose p k`),
       deducing Fermat's Little Theorem `fieldMul a (fieldInv a) = 1` for all `0 < a < p`.
     * Proves `onCurve_y_ne_zero` via the kernel-checked cubic non-residue
       `(-7)^((p-1)/3) mod p ≠ 1`: NO point on secp256k1 has `y = 0`!
     * Proves `ecAddValid_of_ecMulValid`: ALL pairs of valid curve points pass `ecAddValid`.
     * Proves `ecAddDirect_eq_ecAdd`: straight-line `ecAddDirect` agrees identically with
       Weierstrass `ecAdd` on all `ecMulValid` points.

  3. **Exact Algebraic Verification of Jacobian Doubling, Mixed Addition, `AddOrDouble`,
     and the 257-Iteration `k' = kr + 3n` Scalar-Mul Loop:**
     * `affineDouble_onCurve`, `affineAdd_onCurveOrInf` — closure of `E(F_p)`.
     * `jacobianToAffine_of_represents`, `jacobianDouble_represents`,
       `jacobianAddAffine_represents`, `jacobianAddOrDouble_spec` — exact
       projective-to-affine homomorphism.
     * `ecMul_eq_affineScalarMul` — proves that Rúnar's concrete 257-step MSB-first
       `k' = kr + 3n` Jacobian loop NEVER hits an unexpected `Z = 0` or `H = 0` collision
       on bits `256..1`, handles `bit = 0` (`kr = 0 → O`, `kr = 2 → 2P`) cleanly, and
       computes exact mathematical scalar multiplication `affineScalarMul P (kr)`.

  4. **Capstone (`secp256k1GroupLaw_of_curveMath`):**
     Derives ALL 5 fields of `EcOptimize.Secp256k1GroupLaw` from pure textbook
     `Secp256k1CurveMath` (`FIELD_P` prime, `CURVE_N` prime, `affineAdd` associative,
     `CURVE_N · P = O`), leaving ZERO implementation assumptions about Rúnar's EC code.
-/

import RunarVerification.ANF.EcOptimizeProof
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Crypto.Secp256k1GroupLaw

open RunarVerification.Crypto.Secp256k1
open RunarVerification.ANF.EcOptimize (G_BYTES normScalar Secp256k1GroupLaw
  makePoint_pointX_pointY pointX_makePoint pointY_makePoint)

/-! ## 1. Chunked Kernel Evaluator Equivalent to `ecMul` (via `fieldInv_eq_fieldInvFast`) -/

private def jacobianToAffineFast (jx jy jz : Int) : Int × Int :=
  let zinv := fieldInvFast jz
  let zinv2 := fieldMul zinv zinv
  let zinv3 := fieldMul zinv zinv2
  (fieldMul jx zinv2, fieldMul jy zinv3)

private theorem jacobianToAffine_eq_fast (jx jy jz : Int) :
    jacobianToAffine jx jy jz = jacobianToAffineFast jx jy jz := by
  unfold jacobianToAffine jacobianToAffineFast
  rw [fieldInv_eq_fieldInvFast]

/-- Execute `count` iterations of `ecMulIterSpec` starting at bit `hi` downward:
`hi, hi - 1, ..., hi - count + 1`. -/
private def ecMulIterSteps (k' ax ay : Int) : Nat → Nat → Int × Int × Int → Int × Int × Int
  | _, 0, st => st
  | hi, count + 1, (jx, jy, jz) =>
      ecMulIterSteps k' ax ay (hi - 1) count (ecMulIterSpec k' ax ay hi jx jy jz)

private theorem ecMulIterSteps_add (k' ax ay : Int) :
    ∀ (c1 c2 hi : Nat) (st : Int × Int × Int),
      c1 ≤ hi →
      ecMulIterSteps k' ax ay hi (c1 + c2) st =
      ecMulIterSteps k' ax ay (hi - c1) c2 (ecMulIterSteps k' ax ay hi c1 st)
  | 0, c2, hi, st, _ => by simp [ecMulIterSteps]
  | c1 + 1, c2, hi, (jx, jy, jz), hle => by
      have hStep : c1 + 1 + c2 = (c1 + c2) + 1 := by omega
      rw [hStep]
      simp only [ecMulIterSteps]
      rw [ecMulIterSteps_add k' ax ay c1 c2 (hi - 1) _ (by omega)]
      have hSub : hi - 1 - c1 = hi - (c1 + 1) := by omega
      rw [hSub]

private theorem ecMulIterLoopSpec_eq_steps (k' ax ay : Int) :
    ∀ (n : Nat) (st : Int × Int × Int),
      ecMulIterLoopSpec k' ax ay n st = ecMulIterSteps k' ax ay n (n + 1) st
  | 0, (jx, jy, jz) => by simp [ecMulIterLoopSpec, ecMulIterSteps]
  | n + 1, (jx, jy, jz) => by
      simp only [ecMulIterLoopSpec, ecMulIterSteps, Nat.add_sub_cancel]
      exact ecMulIterLoopSpec_eq_steps k' ax ay n _

/-! ## 2. Unconditional Concrete secp256k1 Theorems (0 Hypotheses, 0 Axioms) -/

/-- Generator `G` satisfies `ecOnCurve G = true`. -/
theorem ecOnCurve_G : ecOnCurve G_BYTES = true := by decide +kernel

private theorem fieldP_pos : (0 : Int) < FIELD_P := by unfold FIELD_P; omega
private theorem fieldP_gt_7 : (7 : Int) < FIELD_P := by unfold FIELD_P; omega
private theorem curveN_pos : (0 : Int) < CURVE_N := by unfold CURVE_N; omega

private theorem fieldMod_eq_emod (a : Int) : fieldMod a = a % FIELD_P := by
  unfold fieldMod
  have hp := fieldP_pos
  have h0 : 0 ≤ a % FIELD_P := Int.emod_nonneg a (by omega)
  have h1 : a % FIELD_P < FIELD_P := Int.emod_lt_of_pos a hp
  rw [Int.add_emod_right, Int.emod_eq_of_lt h0 h1]

private theorem fieldMod_bounds (a : Int) : 0 ≤ fieldMod a ∧ fieldMod a < FIELD_P := by
  rw [fieldMod_eq_emod]
  have hp := fieldP_pos
  exact ⟨Int.emod_nonneg a (by omega), Int.emod_lt_of_pos a hp⟩

private theorem fieldMod_zero : fieldMod 0 = 0 := by rw [fieldMod_eq_emod]; simp
private theorem fieldAdd_zero : fieldAdd 0 0 = 0 := by unfold fieldAdd; simp [fieldMod_zero]
private theorem fieldSub_zero : fieldSub 0 0 = 0 := by unfold fieldSub; simp [fieldMod_zero]
private theorem fieldMul_zero_left (a : Int) : fieldMul 0 a = 0 := by unfold fieldMul; simp [fieldMod_zero]
private theorem fieldMul_zero_right (a : Int) : fieldMul a 0 = 0 := by unfold fieldMul; simp [fieldMod_zero]

private theorem fieldInv_zero : fieldInv 0 = 0 := by
  rw [fieldInv_eq_fieldInvFast]
  decide +kernel

private theorem jacobianDouble_zero (jz : Int) : jacobianDouble 0 0 jz = (0, 0, 0) := by
  simp [jacobianDouble, fieldMul_zero_left, fieldMul_zero_right, fieldSub_zero]

private theorem jacobianAddAffine_zero : jacobianAddAffine 0 0 0 0 0 = (0, 0, 0) := by
  simp [jacobianAddAffine, fieldMul_zero_left, fieldMul_zero_right, fieldSub_zero]

private theorem jacobianAddOrDouble_zero : jacobianAddOrDouble 0 0 0 0 0 = (0, 0, 0) := by
  simp [jacobianAddOrDouble, jacobianAddAffine_zero, jacobianDouble_zero,
        fieldMul_zero_left, fieldMul_zero_right, fieldSub_zero, fieldAdd_zero]

private theorem ecMulIterSpec_zero (k' : Int) (bit : Nat) (jz : Int) :
    ecMulIterSpec k' 0 0 bit 0 0 jz = (0, 0, 0) := by
  unfold ecMulIterSpec
  rw [jacobianDouble_zero]
  dsimp only
  split
  · split
    · exact jacobianAddOrDouble_zero
    · exact jacobianAddAffine_zero
  · rfl

private theorem ecMulIterLoopSpec_zero (k' : Int) :
    ∀ (n : Nat) (jz : Int), ecMulIterLoopSpec k' 0 0 n (0, 0, jz) = (0, 0, 0)
  | 0, jz => ecMulIterSpec_zero k' 0 jz
  | n + 1, jz => by
      simp only [ecMulIterLoopSpec]
      rw [ecMulIterSpec_zero]
      exact ecMulIterLoopSpec_zero k' n 0

/-- **Unconditional Zero-Point Scalar-Mul Theorem (0 hypotheses, 0 axioms):**
`ecMul zeroPoint k = zeroPoint` for EVERY `k : Int`. -/
theorem ecMul_zeroPoint (k : Int) : ecMul zeroPoint k = zeroPoint := by
  unfold ecMul
  have hx : pointX zeroPoint = 0 := by decide +kernel
  have hy : pointY zeroPoint = 0 := by decide +kernel
  rw [hx, hy]
  dsimp only
  rw [ecMulIterLoopSpec_zero]
  dsimp only [jacobianToAffine]
  rw [fieldInv_zero]
  simp only [fieldMul_zero_right]
  rfl

/-- **Unconditional Scalar-Normalization Invariance (0 hypotheses, 0 axioms):**
`ecMul p (normScalar k) = ecMul p k` for EVERY `p` and `k`. -/
theorem ecMul_normScalar (p : ByteArray) (k : Int) :
    ecMul p (normScalar k) = ecMul p k := by
  unfold ecMul normScalar
  have hN := curveN_pos
  have hMod : ((((k % CURVE_N + CURVE_N) % CURVE_N) % CURVE_N + CURVE_N) % CURVE_N) =
      (k % CURVE_N + CURVE_N) % CURVE_N := by
    have h0 : 0 ≤ (k % CURVE_N + CURVE_N) % CURVE_N := Int.emod_nonneg _ (by omega)
    have h1 : (k % CURVE_N + CURVE_N) % CURVE_N < CURVE_N := Int.emod_lt_of_pos _ hN
    rw [Int.emod_eq_of_lt h0 h1, Int.add_emod_right, Int.emod_eq_of_lt h0 h1]
  dsimp only
  rw [hMod]

-- Chunked 32-bit kernel verification of `ecMulGen 0`, `ecMulGen 1`, `ecMulGen CURVE_N`
-- (zero `maxRecDepth` bump, zero `native_decide`, zero hypotheses):
private def k3n : Int := 0 + CURVE_N + CURVE_N + CURVE_N
private def k3n1 : Int := 1 + CURVE_N + CURVE_N + CURVE_N

private def gSt224 : Int × Int × Int :=
  (0x84a2505c58316d3381fe754469ffabccd876e52062ffe8f144bf5740264b9f2c,
   0x10cedc707eb7ebc8dc285aa2cf23be8c5a96db0f96ece78cae1bb26473b1f4b9,
   0x6fb277a383beb2073147d64acdfa69a29366a59de1ff49fe923c2ac62ab00a9c)
private def gSt192 : Int × Int × Int :=
  (0x61b054dd494a2e09a1970c62ad9757322d7bcf1dbd72d4696932a907ebb98b5a,
   0xa357b3421077788248b863add9117cb952d36294d0f99f2ec05339bdf40f3b6b,
   0x654eec3b591c12218a19428c313599aa5823156f24ad88146441f33fbbeca4eb)
private def gSt160 : Int × Int × Int :=
  (0x5900c7ff282a45262b71bfd8510b5a9a03dbc792e234e8f8916495dc5ec08f5a,
   0xa96e066fa7a5148cf70aeed67d16d44878750a78a5e3208b4a2a2d298199cd65,
   0x5696cd1e5b6f3b9c04aa8ea2a3502ae5e215cdf49da87f96337cb5185eace668)
private def gSt128 : Int × Int × Int :=
  (0x5f2e7a37d095fd6d23c431e54b47436ad1a35dd1538fa11b487f49fe5ee8e43c,
   0x6bf2f4dccec898a8745f30e56ad6661f1545055c33c4410021369497c383ad79,
   0x93bd21b327477065b3f952cdf95306df821d4e2962806cb3c3c54880004d02d)
private def gSt96 : Int × Int × Int :=
  (0xea2477a11defc067702a4faf1cfbcf0849bb3a11715ba219431383f412f49275,
   0xc1ad80b03460a05085dea4dc71a6aa22aa0e2c806b7754ddcbd67edd4d2d4a6f,
   0x3fcf8abe0fb5ce8cce3b7e052ed9100824ecbfea89f04134d721c2701db3a090)
private def gSt64 : Int × Int × Int :=
  (0x37acfb9f6546e1298a2ec1b5d603241688d46f609d51d39bfe39ca2538e2ff3d,
   0x1ee39b6b2b510a753ce4ff926fb524a64853bcc44b5fdfba4b14e41edaf58587,
   0x67740dd059c709901d62adf5776f0cd779291ab9d9248109a0c878eeb8f91426)
private def gSt32 : Int × Int × Int :=
  (0x1a434cda544060264d15c88d79c3448cb7b74fde2ee6f3309d2125582ba54362,
   0x4c3230b2130f9485a5cd90f7dc5da47074528d462a30dcad1930a37e5c8e7e06,
   0x2c5b8e09303f4ec7c461d6c4d7192b204a6ca3c8848f65c3aa27bd6029a1917f)

private theorem gSteps_256_32_k0 :
    ecMulIterSteps k3n GEN_X GEN_Y 256 225 (GEN_X, GEN_Y, 1) = gSt32 := by
  have c1 : ecMulIterSteps k3n GEN_X GEN_Y 256 33 (GEN_X, GEN_Y, 1) = gSt224 := by decide +kernel
  have c2 : ecMulIterSteps k3n GEN_X GEN_Y 223 32 gSt224 = gSt192 := by decide +kernel
  have c3 : ecMulIterSteps k3n GEN_X GEN_Y 191 32 gSt192 = gSt160 := by decide +kernel
  have c4 : ecMulIterSteps k3n GEN_X GEN_Y 159 32 gSt160 = gSt128 := by decide +kernel
  have c5 : ecMulIterSteps k3n GEN_X GEN_Y 127 32 gSt128 = gSt96 := by decide +kernel
  have c6 : ecMulIterSteps k3n GEN_X GEN_Y 95 32 gSt96 = gSt64 := by decide +kernel
  have c7 : ecMulIterSteps k3n GEN_X GEN_Y 63 32 gSt64 = gSt32 := by decide +kernel
  rw [show (225 : Nat) = 33 + 192 from rfl, ecMulIterSteps_add _ _ _ 33 192 256 _ (by omega), c1]
  rw [show (192 : Nat) = 32 + 160 from rfl, ecMulIterSteps_add _ _ _ 32 160 223 _ (by omega), c2]
  rw [show (160 : Nat) = 32 + 128 from rfl, ecMulIterSteps_add _ _ _ 32 128 191 _ (by omega), c3]
  rw [show (128 : Nat) = 32 + 96 from rfl, ecMulIterSteps_add _ _ _ 32 96 159 _ (by omega), c4]
  rw [show (96 : Nat) = 32 + 64 from rfl, ecMulIterSteps_add _ _ _ 32 64 127 _ (by omega), c5]
  rw [show (64 : Nat) = 32 + 32 from rfl, ecMulIterSteps_add _ _ _ 32 32 95 _ (by omega), c6]
  exact c7

private theorem gSteps_256_32_k1 :
    ecMulIterSteps k3n1 GEN_X GEN_Y 256 225 (GEN_X, GEN_Y, 1) = gSt32 := by
  have c1 : ecMulIterSteps k3n1 GEN_X GEN_Y 256 33 (GEN_X, GEN_Y, 1) = gSt224 := by decide +kernel
  have c2 : ecMulIterSteps k3n1 GEN_X GEN_Y 223 32 gSt224 = gSt192 := by decide +kernel
  have c3 : ecMulIterSteps k3n1 GEN_X GEN_Y 191 32 gSt192 = gSt160 := by decide +kernel
  have c4 : ecMulIterSteps k3n1 GEN_X GEN_Y 159 32 gSt160 = gSt128 := by decide +kernel
  have c5 : ecMulIterSteps k3n1 GEN_X GEN_Y 127 32 gSt128 = gSt96 := by decide +kernel
  have c6 : ecMulIterSteps k3n1 GEN_X GEN_Y 95 32 gSt96 = gSt64 := by decide +kernel
  have c7 : ecMulIterSteps k3n1 GEN_X GEN_Y 63 32 gSt64 = gSt32 := by decide +kernel
  rw [show (225 : Nat) = 33 + 192 from rfl, ecMulIterSteps_add _ _ _ 33 192 256 _ (by omega), c1]
  rw [show (192 : Nat) = 32 + 160 from rfl, ecMulIterSteps_add _ _ _ 32 160 223 _ (by omega), c2]
  rw [show (160 : Nat) = 32 + 128 from rfl, ecMulIterSteps_add _ _ _ 32 128 191 _ (by omega), c3]
  rw [show (128 : Nat) = 32 + 96 from rfl, ecMulIterSteps_add _ _ _ 32 96 159 _ (by omega), c4]
  rw [show (96 : Nat) = 32 + 64 from rfl, ecMulIterSteps_add _ _ _ 32 64 127 _ (by omega), c5]
  rw [show (64 : Nat) = 32 + 32 from rfl, ecMulIterSteps_add _ _ _ 32 32 95 _ (by omega), c6]
  exact c7

private theorem pointX_G : pointX (makePoint GEN_X GEN_Y) = GEN_X := by decide +kernel
private theorem pointY_G : pointY (makePoint GEN_X GEN_Y) = GEN_Y := by decide +kernel

/-- Concrete kernel proof of **Pass 4.5 Rule 5 (`ecMulGen 0 = zeroPoint`)** with
ZERO hypotheses and ZERO axioms. -/
theorem ecMulGen_zero : ecMulGen 0 = zeroPoint := by
  unfold ecMulGen ecMul
  rw [pointX_G, pointY_G]
  dsimp only
  have hKr : ((0 % CURVE_N) + CURVE_N) % CURVE_N + CURVE_N + CURVE_N + CURVE_N = k3n := by
    decide +kernel
  rw [hKr, ecMulIterLoopSpec_eq_steps]
  rw [show (256 + 1 : Nat) = 225 + 32 from rfl, ecMulIterSteps_add _ _ _ 225 32 256 _ (by omega)]
  rw [gSteps_256_32_k0]
  have hEnd : ecMulIterSteps k3n GEN_X GEN_Y 31 32 gSt32 =
      (0x1730ea6d11510125aaa10b5f888d6eb9c23175402b922de65b5aa5a9c6b9ad2f,
       0xd89832cf25e4647e40d4b48f188a215ce0c2b4e698ef51ce847ae9355ac55e32, 0) := by
    decide +kernel
  rw [hEnd]
  dsimp only [jacobianToAffine]
  rw [fieldInv_zero]
  simp only [fieldMul_zero_right]
  rfl

/-- Concrete kernel proof of **Pass 4.5 Rule 6 (`ecMulGen 1 = G_BYTES`)** with
ZERO hypotheses and ZERO axioms. -/
theorem ecMulGen_one : ecMulGen 1 = G_BYTES := by
  unfold ecMulGen ecMul
  rw [pointX_G, pointY_G]
  dsimp only
  have hKr : ((1 % CURVE_N) + CURVE_N) % CURVE_N + CURVE_N + CURVE_N + CURVE_N = k3n1 := by
    decide +kernel
  rw [hKr, ecMulIterLoopSpec_eq_steps]
  rw [show (256 + 1 : Nat) = 225 + 32 from rfl, ecMulIterSteps_add _ _ _ 225 32 256 _ (by omega)]
  rw [gSteps_256_32_k1]
  have hEnd : ecMulIterSteps k3n1 GEN_X GEN_Y 31 32 gSt32 =
      (0x728f18020b5135dc2bd67ac81016272181ebaaaa697f1f0f6fa74993456e629f,
       0x260451358c6593fc475ee97b3b42615dbdc88efe859a0afe93a5fc0c2356f398,
       0x4267f639275e23c17172702c995fd2af68947af61d46d47e06208e35ca0959c3) := by
    decide +kernel
  rw [hEnd]
  dsimp only
  rw [jacobianToAffine_eq_fast]
  have hAff : jacobianToAffineFast
      0x728f18020b5135dc2bd67ac81016272181ebaaaa697f1f0f6fa74993456e629f
      0x260451358c6593fc475ee97b3b42615dbdc88efe859a0afe93a5fc0c2356f398
      0x4267f639275e23c17172702c995fd2af68947af61d46d47e06208e35ca0959c3 = (GEN_X, GEN_Y) := by
    decide +kernel
  rw [hAff]
  rfl

/-- Concrete kernel witness that `CURVE_N · G = O`. -/
theorem ecMulGen_n : ecMulGen CURVE_N = zeroPoint := by
  unfold ecMulGen
  rw [← ecMul_normScalar]
  have hN0 : normScalar CURVE_N = 0 := by decide +kernel
  rw [hN0]
  exact ecMulGen_zero

/-! ## 3. Field `F_p` Arithmetic & Fermat's Little Theorem from `FieldPPrime` -/

/-- Primality of `FIELD_P = 2^256 - 2^32 - 977` (Euclid's lemma form). -/
def FieldPPrime : Prop :=
  ∀ a b : Nat, FIELD_P.toNat ∣ a * b → FIELD_P.toNat ∣ a ∨ FIELD_P.toNat ∣ b

/-- Primality of `CURVE_N` (no nontrivial proper divisor). -/
def CurveNPrime : Prop :=
  ∀ d : Nat, 1 < d → d < CURVE_N.toNat → ¬(d ∣ CURVE_N.toNat)

private theorem fieldP_toNat_gt_1 : 1 < FIELD_P.toNat := by unfold FIELD_P; decide +kernel
private theorem fieldP_ofNat : (FIELD_P.toNat : Int) = FIELD_P := by unfold FIELD_P; rfl

private theorem fieldMod_of_bounds {a : Int} (h0 : 0 ≤ a) (h1 : a < FIELD_P) :
    fieldMod a = a := by
  rw [fieldMod_eq_emod, Int.emod_eq_of_lt h0 h1]

private theorem fieldMod_idem (a : Int) : fieldMod (fieldMod a) = fieldMod a := by
  rw [fieldMod_eq_emod, fieldMod_eq_emod, Int.emod_emod]

private theorem fieldAdd_eq_emod (a b : Int) : fieldAdd a b = (a + b) % FIELD_P := by
  unfold fieldAdd; exact fieldMod_eq_emod (a + b)

private theorem fieldSub_eq_emod (a b : Int) : fieldSub a b = (a - b) % FIELD_P := by
  unfold fieldSub; exact fieldMod_eq_emod (a - b)

private theorem fieldMul_eq_emod (a b : Int) : fieldMul a b = (a * b) % FIELD_P := by
  unfold fieldMul; exact fieldMod_eq_emod (a * b)

private theorem fieldPowNat_eq_emod (a : Int) :
    ∀ n : Nat, fieldPowNat a n = (a ^ n) % FIELD_P
  | 0 => by
      simp only [fieldPowNat, Int.pow_zero]
      have hp : (1 : Int) < FIELD_P := by unfold FIELD_P; omega
      exact (Int.emod_eq_of_lt (by omega) hp).symm
  | n + 1 => by
      simp only [fieldPowNat, fieldPowNat_eq_emod a n, fieldMul_eq_emod]
      rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod, Int.pow_succ, Int.mul_comm]

-- Binomial coefficients for Freshman's Dream `(a + 1)^p ≡ a^p + 1 (mod p)`:
private def binom : Nat → Nat → Nat
  | _, 0 => 1
  | 0, _ + 1 => 0
  | n + 1, k + 1 => binom n k + binom n (k + 1)

private theorem binom_gt : ∀ m j, m < j → binom m j = 0
  | 0, 0, h => absurd h (Nat.lt_irrefl 0)
  | 0, _ + 1, _ => rfl
  | m + 1, 0, h => absurd h (Nat.not_lt_zero _)
  | m + 1, j + 1, h => by
      simp only [binom, binom_gt m j (by omega), binom_gt m (j + 1) (by omega)]

private theorem binom_self : ∀ n : Nat, binom n n = 1
  | 0 => rfl
  | n + 1 => by simp only [binom, binom_self n, binom_gt n (n + 1) (by omega)]

private theorem binom_one : ∀ m : Nat, binom m 1 = m
  | 0 => rfl
  | m + 1 => by simp only [binom, binom_one m]; omega

private theorem binom_mul_eq : ∀ n k : Nat, (k + 1) * binom (n + 1) (k + 1) = (n + 1) * binom n k
  | 0, 0 => rfl
  | 0, k + 1 => by simp [binom]
  | n + 1, 0 => by
      rw [binom_one (n + 2)]
      simp [binom]
  | n + 1, k + 1 => by
      have ih1 := binom_mul_eq n k
      have ih2 := binom_mul_eq n (k + 1)
      have hStep : binom (n + 2) (k + 2) = binom (n + 1) (k + 1) + binom (n + 1) (k + 2) := rfl
      rw [hStep, Nat.mul_add]
      have hL1 : (k + 2) * binom (n + 1) (k + 1) = (k + 1) * binom (n + 1) (k + 1) + binom (n + 1) (k + 1) := by
        have : k + 2 = (k + 1) + 1 := by omega
        rw [this, Nat.add_mul, Nat.one_mul]
      rw [hL1, ih1, ih2]
      have hB : binom (n + 1) (k + 1) = binom n k + binom n (k + 1) := rfl
      rw [hB]
      have hR : (n + 2) * (binom n k + binom n (k + 1)) =
          (n + 1) * binom n k + binom n k + ((n + 1) * binom n (k + 1) + binom n (k + 1)) := by
        rw [Nat.mul_add]
        have h1 : (n + 2) * binom n k = (n + 1) * binom n k + binom n k := by
          have : n + 2 = (n + 1) + 1 := by omega
          rw [this, Nat.add_mul, Nat.one_mul]
        have h2 : (n + 2) * binom n (k + 1) = (n + 1) * binom n (k + 1) + binom n (k + 1) := by
          have : n + 2 = (n + 1) + 1 := by omega
          rw [this, Nat.add_mul, Nat.one_mul]
        rw [h1, h2]
      rw [hR]
      omega

private theorem prime_dvd_binom (hp : FieldPPrime) (k : Nat)
    (hk0 : 0 < k) (hkp : k < FIELD_P.toNat) :
    FIELD_P.toNat ∣ binom FIELD_P.toNat k := by
  have hp1 := fieldP_toNat_gt_1
  obtain ⟨k', rfl⟩ : ∃ k', k = k' + 1 := ⟨k - 1, by omega⟩
  obtain ⟨p', hp'⟩ : ∃ p', FIELD_P.toNat = p' + 1 := ⟨FIELD_P.toNat - 1, by omega⟩
  have hMul : (k' + 1) * binom (p' + 1) (k' + 1) = (p' + 1) * binom p' k' := binom_mul_eq p' k'
  rw [← hp'] at hMul
  have hDvd : FIELD_P.toNat ∣ (k' + 1) * binom FIELD_P.toNat (k' + 1) := ⟨binom p' k', hMul⟩
  rcases hp (k' + 1) (binom FIELD_P.toNat (k' + 1)) hDvd with hK | hB
  · exfalso
    obtain ⟨m, hm⟩ := hK
    cases m with
    | zero => simp at hm
    | succ m' =>
        have : FIELD_P.toNat ≤ FIELD_P.toNat * (m' + 1) := Nat.le_mul_of_pos_right _ (by omega)
        omega
  · exact hB

private def sumRange (f : Nat → Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => sumRange f n + f n

private theorem sumRange_add (f g : Nat → Nat) :
    ∀ n, sumRange (fun i => f i + g i) n = sumRange f n + sumRange g n
  | 0 => rfl
  | n + 1 => by simp only [sumRange, sumRange_add f g n]; omega

private theorem sumRange_shift (f : Nat → Nat) :
    ∀ n, sumRange f (n + 1) = f 0 + sumRange (fun i => f (i + 1)) n
  | 0 => by simp [sumRange]
  | n + 1 => by
      change sumRange f (n + 1) + f (n + 1) = f 0 + (sumRange (fun i => f (i + 1)) n + f (n + 1))
      rw [sumRange_shift f n]; omega

private theorem binom_expansion (a : Nat) :
    ∀ n, (a + 1) ^ n = sumRange (fun k => binom n k * a ^ k) (n + 1)
  | 0 => by simp [sumRange, binom]
  | n + 1 => by
      rw [Nat.pow_succ, binom_expansion a n, Nat.mul_add, Nat.mul_one]
      have hL : sumRange (fun k => binom n k * a ^ k) (n + 1) * a =
          sumRange (fun k => binom n k * a ^ (k + 1)) (n + 1) := by
        have hComm : ∀ m, sumRange (fun k => binom n k * a ^ k) m * a =
            sumRange (fun k => binom n k * a ^ (k + 1)) m := by
          intro m; induction m with
          | zero => simp [sumRange]
          | succ m' ih =>
              simp only [sumRange, Nat.add_mul, ih, Nat.mul_assoc, Nat.pow_succ]
        exact hComm (n + 1)
      rw [hL]
      rw [sumRange_shift (fun k => binom (n + 1) k * a ^ k) (n + 1)]
      simp only [binom, Nat.pow_zero, Nat.mul_one]
      have hSplit :
          sumRange (fun i => (binom n i + binom n (i + 1)) * a ^ (i + 1)) (n + 1) =
          sumRange (fun i => binom n i * a ^ (i + 1)) (n + 1) +
          sumRange (fun i => binom n (i + 1) * a ^ (i + 1)) (n + 1) := by
        have hEq : (fun i => (binom n i + binom n (i + 1)) * a ^ (i + 1)) =
            (fun i => binom n i * a ^ (i + 1) + binom n (i + 1) * a ^ (i + 1)) := by
          funext i; exact Nat.add_mul _ _ _
        rw [hEq, sumRange_add]
      rw [hSplit]
      have hRight :
          1 + sumRange (fun i => binom n (i + 1) * a ^ (i + 1)) (n + 1) =
          sumRange (fun k => binom n k * a ^ k) (n + 1) := by
        rw [sumRange_shift (fun k => binom n k * a ^ k) n]
        simp only [binom, Nat.pow_zero, Nat.mul_one]
        have hTail : sumRange (fun i => binom n (i + 1) * a ^ (i + 1)) (n + 1) =
            sumRange (fun i => binom n (i + 1) * a ^ (i + 1)) n := by
          simp only [sumRange, binom_gt n (n + 1) (by omega), Nat.zero_mul, Nat.add_zero]
        rw [hTail]
      omega

private theorem sumRange_dvd (p : Nat) (f : Nat → Nat) :
    ∀ n, (∀ i, i < n → p ∣ f i) → p ∣ sumRange f n
  | 0, _ => ⟨0, rfl⟩
  | n + 1, h => by
      simp only [sumRange]
      exact Nat.dvd_add (sumRange_dvd p f n (fun i hi => h i (by omega))) (h n (by omega))

private theorem freshman_dream (hp : FieldPPrime) (a : Nat) :
    (a + 1) ^ FIELD_P.toNat % FIELD_P.toNat = (a ^ FIELD_P.toNat + 1) % FIELD_P.toNat := by
  let p := FIELD_P.toNat
  change (a + 1) ^ p % p = (a ^ p + 1) % p
  have hp1 : 1 < p := fieldP_toNat_gt_1
  rw [binom_expansion a p]
  have hEnd : sumRange (fun k => binom p k * a ^ k) (p + 1) =
      sumRange (fun k => binom p k * a ^ k) p + a ^ p := by
    simp only [sumRange, binom_self p, Nat.one_mul]
  rw [hEnd]
  obtain ⟨p', hp'⟩ : ∃ p', p = p' + 1 := ⟨p - 1, by omega⟩
  have hShift : sumRange (fun k => binom p k * a ^ k) p =
      1 + sumRange (fun i => binom p (i + 1) * a ^ (i + 1)) p' := by
    have hS := sumRange_shift (fun k => binom p k * a ^ k) p'
    rw [← hp'] at hS
    rw [hS]; simp [binom]
  rw [hShift]
  have hMidDvd : p ∣ sumRange (fun i => binom p (i + 1) * a ^ (i + 1)) p' := by
    apply sumRange_dvd
    intro i hi
    exact Nat.dvd_mul_right_of_dvd (prime_dvd_binom hp (i + 1) (by omega) (by omega)) _
  obtain ⟨q, hq⟩ := hMidDvd
  rw [hq]
  have hRearr : 1 + p * q + a ^ p = (a ^ p + 1) + p * q := by omega
  rw [hRearr, Nat.add_mul_mod_self_left]

private theorem fermat_pow_p (hp : FieldPPrime) :
    ∀ a : Nat, a ^ FIELD_P.toNat % FIELD_P.toNat = a % FIELD_P.toNat
  | 0 => by
      have hp0 : FIELD_P.toNat ≠ 0 := by have := fieldP_toNat_gt_1; omega
      simp [Nat.zero_pow (Nat.pos_of_ne_zero hp0)]
  | a + 1 => by
      rw [freshman_dream hp a, Nat.add_mod, fermat_pow_p hp a, ← Nat.add_mod]

/-- **Fermat's Little Theorem on `F_p`:**
For any `0 < a < FIELD_P`, `fieldMul a (fieldInv a) = 1`! -/
theorem fieldMul_fieldInv_self (hp : FieldPPrime) (a : Int)
    (ha0 : 0 < a) (ha1 : a < FIELD_P) :
    fieldMul a (fieldInv a) = 1 := by
  unfold fieldInv
  rw [fieldMod_of_bounds (by omega) ha1, fieldPowNat_eq_emod, fieldMul_eq_emod]
  rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
  have hExp : a * a ^ (FIELD_P - 2).toNat = a ^ (FIELD_P - 1).toNat := by
    have hE : (FIELD_P - 1).toNat = (FIELD_P - 2).toNat + 1 := by unfold FIELD_P; omega
    rw [hE, Int.pow_succ, Int.mul_comm]
  rw [hExp]
  let p := FIELD_P.toNat
  have haNat : a = (a.toNat : Int) := (Int.toNat_of_nonneg (by omega)).symm
  have hFerm : a.toNat ^ p % p = a.toNat % p := fermat_pow_p hp a.toNat
  have hDvd : p ∣ a.toNat * (a.toNat ^ (p - 1) - 1) := by
    have hPowPos : 1 ≤ a.toNat ^ (p - 1) := Nat.one_le_pow _ _ (by omega)
    have hMul : a.toNat * (a.toNat ^ (p - 1) - 1) + a.toNat = a.toNat ^ p := by
      rw [Nat.mul_sub_left_distrib, Nat.mul_one]
      have hStep : a.toNat * a.toNat ^ (p - 1) = a.toNat ^ p := by
        have hp1 : p = (p - 1) + 1 := by have := fieldP_toNat_gt_1; omega
        conv => rhs; rw [hp1]
        rw [Nat.pow_succ, Nat.mul_comm]
      rw [hStep]
      have hGe : a.toNat ≤ a.toNat ^ p := by
        rw [← hStep]; exact Nat.le_mul_of_pos_right _ (by omega)
      omega
    have hMod0 : (a.toNat * (a.toNat ^ (p - 1) - 1)) % p = 0 := by
      have hEq : (a.toNat * (a.toNat ^ (p - 1) - 1) + a.toNat) % p = a.toNat % p := by
        rw [hMul, hFerm]
      have hp0 : 0 < p := by have := fieldP_toNat_gt_1; omega
      let x := a.toNat * (a.toNat ^ (p - 1) - 1)
      have hx : (x % p + a.toNat % p) % p = a.toNat % p := by
        rw [← Nat.add_mod]; exact hEq
      have h1 : x % p < p := Nat.mod_lt x hp0
      have h2 : a.toNat % p < p := Nat.mod_lt a.toNat hp0
      by_cases hSum : x % p + a.toNat % p < p
      · rw [Nat.mod_eq_of_lt hSum] at hx
        have hx0 : x % p = 0 := by omega
        exact hx0
      · have hSub : (x % p + a.toNat % p) % p = x % p + a.toNat % p - p := by
          have hE : x % p + a.toNat % p = (x % p + a.toNat % p - p) + p := by omega
          conv => lhs; rw [hE]
          rw [Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
        rw [hSub] at hx
        have hx0 : x % p = 0 := by omega
        exact hx0
    exact Nat.dvd_of_mod_eq_zero hMod0
  rcases hp a.toNat (a.toNat ^ (p - 1) - 1) hDvd with hA | hB
  · exfalso
    obtain ⟨m, hm⟩ := hA
    cases m with
    | zero => simp at hm; omega
    | succ m' =>
        have hGe : FIELD_P.toNat ≤ FIELD_P.toNat * (m' + 1) := Nat.le_mul_of_pos_right _ (by omega)
        have hLtP : a.toNat < FIELD_P.toNat := by
          have hpCast := fieldP_ofNat
          omega
        omega
  · have hPowPos : 1 ≤ a.toNat ^ (p - 1) := Nat.one_le_pow _ _ (by omega)
    obtain ⟨q, hq⟩ := hB
    have hEqNat : a.toNat ^ (p - 1) = p * q + 1 := by
      have hqp : a.toNat ^ (p - 1) - 1 = p * q := hq
      omega
    have hModNat : a.toNat ^ (p - 1) % p = 1 := by
      rw [hEqNat, Nat.mul_add_mod_self_left, Nat.mod_eq_of_lt fieldP_toNat_gt_1]
    have hExpEq : (FIELD_P - 1).toNat = p - 1 := by unfold p FIELD_P; omega
    rw [hExpEq, haNat, ← fieldP_ofNat]
    have hCast : ((a.toNat : Int) ^ (p - 1)) % (p : Int) = ((a.toNat ^ (p - 1) % p : Nat) : Int) := by
      rw [← Int.natCast_pow, ← Int.natCast_emod]
    rw [hCast, hModNat]; rfl

/-! ## 4. Non-Existence of 2-Torsion (`y ≠ 0`) & Unconditional `ecAddValid` / `ecAddDirect` -/

/-- Curve membership predicate `E(F_p)`: canonical coordinates in `[0, p)` satisfying
`y² ≡ x³ + 7 (mod p)`. -/
def OnCurve (x y : Int) : Prop :=
  0 ≤ x ∧ x < FIELD_P ∧ 0 ≤ y ∧ y < FIELD_P ∧
  fieldMul y y = fieldAdd (fieldMul (fieldMul x x) x) 7

/-- Curve or point-at-infinity sentinel `(0, 0)`. -/
def OnCurveOrInf (P : Int × Int) : Prop :=
  (P.1 = 0 ∧ P.2 = 0) ∨ OnCurve P.1 P.2

private theorem neg7_cubic_nonresidue :
    fieldPowFast 256 (fieldMod (FIELD_P - 7)) ((FIELD_P - 1) / 3).toNat ≠ 1 := by
  decide +kernel

private theorem fieldPowNat_pow (a : Int) (m : Nat) :
    ∀ n : Nat, fieldPowNat (fieldPowNat a m) n = fieldPowNat a (m * n)
  | 0 => by simp [fieldPowNat]
  | n + 1 => by
      simp only [fieldPowNat, fieldPowNat_pow a m n, Nat.mul_succ]
      rw [fieldPowNat_eq_emod, fieldPowNat_eq_emod, fieldPowNat_eq_emod, fieldMul_eq_emod]
      rw [Int.mul_emod (a ^ m % _) _, Int.emod_emod, ← Int.mul_emod]
      rw [Int.mul_emod _ (a ^ (m * n) % _), Int.emod_emod, ← Int.mul_emod]
      rw [← Int.pow_add, Nat.add_comm]

private theorem fieldPowFast_eq_powNat_gl (b : Int) :
    ∀ (fuel exp : Nat), exp < 2 ^ fuel → fieldPowFast fuel b exp = fieldPowNat b exp
  | 0, exp, hlt => by
      have hexp : exp = 0 := by omega
      subst hexp; rfl
  | fuel + 1, exp, hlt => by
      unfold fieldPowFast
      split
      · rename_i h0; subst h0; rfl
      · rename_i hne
        have hHalfLt : exp / 2 < 2 ^ fuel := by
          have hpow : 2 ^ (fuel + 1) = 2 * 2 ^ fuel := by rw [Nat.pow_succ, Nat.mul_comm]
          omega
        rw [fieldPowFast_eq_powNat_gl b fuel (exp / 2) hHalfLt]
        dsimp only
        have hSq : fieldMul (fieldPowNat b (exp / 2)) (fieldPowNat b (exp / 2)) =
            fieldPowNat b (exp / 2 + exp / 2) := by
          rw [fieldPowNat_eq_emod b (exp / 2), fieldPowNat_eq_emod b (exp / 2 + exp / 2), fieldMul_eq_emod]
          rw [Int.mul_emod (b ^ (exp / 2) % FIELD_P), Int.emod_emod,
              ← Int.mul_emod, ← Int.pow_add]
        rw [hSq]
        split
        · rename_i hodd
          rw [fieldPowNat_eq_emod b (exp / 2 + exp / 2), fieldPowNat_eq_emod b exp, fieldMul_eq_emod]
          rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod, ← Int.pow_succ]
          congr 2; omega
        · rename_i heven
          congr 1; omega

/-- **No 2-Torsion on secp256k1:**
Because `-7` is a cubic non-residue mod `FIELD_P`, NO point `(x, y) ∈ E(F_p)` has `y = 0`! -/
theorem onCurve_y_ne_zero (hp : FieldPPrime) {x y : Int} (h : OnCurve x y) : y ≠ 0 := by
  intro hy0
  rcases h with ⟨hx0, hx1, _, _, hEq⟩
  rw [hy0, fieldMul_zero_left] at hEq
  have hxNe0 : x ≠ 0 := by
    intro hx
    rw [hx] at hEq
    have h7 : fieldAdd (fieldMul (fieldMul 0 0) 0) 7 = 7 := by
      unfold fieldAdd; rw [fieldMul_zero_left, fieldMul_zero_left, Int.zero_add]
      exact fieldMod_of_bounds (by omega) fieldP_gt_7
    rw [h7] at hEq; omega
  have hCube : fieldPowNat x 3 = fieldMod (FIELD_P - 7) := by
    have h3 : fieldPowNat x 3 = fieldMul (fieldMul x x) x := by
      rw [fieldPowNat_eq_emod, fieldMul_eq_emod, fieldMul_eq_emod]
      rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
      congr 1
      rw [show (3 : Nat) = 2 + 1 from rfl, Int.pow_succ, show (2 : Nat) = 1 + 1 from rfl,
          Int.pow_succ, Int.pow_one]
    rw [h3]
    have hAdd0 : (fieldMul (fieldMul x x) x + 7) % FIELD_P = 0 := by
      rw [← fieldAdd_eq_emod, ← hEq]
    have hRng : 0 ≤ fieldMul (fieldMul x x) x ∧ fieldMul (fieldMul x x) x < FIELD_P :=
      fieldMod_bounds (fieldMul x x * x)
    have hp7g : (7 : Int) < FIELD_P := fieldP_gt_7
    rw [fieldMod_of_bounds (by omega) (by omega)]
    have hp7 : fieldMul (fieldMul x x) x + 7 = FIELD_P := by
      by_cases hLt : fieldMul (fieldMul x x) x + 7 < FIELD_P
      · rw [Int.emod_eq_of_lt (by omega) hLt] at hAdd0; omega
      · have hSub : (fieldMul (fieldMul x x) x + 7) % FIELD_P = fieldMul (fieldMul x x) x + 7 - FIELD_P := by
          have hE : fieldMul (fieldMul x x) x + 7 = (fieldMul (fieldMul x x) x + 7 - FIELD_P) + FIELD_P := by omega
          conv => lhs; rw [hE]
          rw [Int.add_emod_right, Int.emod_eq_of_lt (by omega) (by omega)]
        rw [hSub] at hAdd0; omega
    omega
  have hDiv3 : 3 * ((FIELD_P - 1) / 3).toNat = (FIELD_P - 1).toNat := by unfold FIELD_P; omega
  have hPow1 : fieldPowNat (fieldPowNat x 3) ((FIELD_P - 1) / 3).toNat = 1 := by
    rw [fieldPowNat_pow, hDiv3]
    have hF := fieldMul_fieldInv_self hp x (by omega) hx1
    unfold fieldInv at hF
    rw [fieldMod_of_bounds hx0 hx1] at hF
    have hStep : fieldPowNat x (FIELD_P - 1).toNat = fieldMul x (fieldPowNat x (FIELD_P - 2).toNat) := by
      have hE : (FIELD_P - 1).toNat = (FIELD_P - 2).toNat + 1 := by unfold FIELD_P; omega
      rw [hE, fieldPowNat]
    rw [hStep, hF]
  rw [hCube] at hPow1
  have hLt : ((FIELD_P - 1) / 3).toNat < 2 ^ 256 := by unfold FIELD_P; omega
  rw [← fieldPowFast_eq_powNat_gl _ 256 _ hLt] at hPow1
  exact neg7_cubic_nonresidue hPow1

private theorem pointX_nonneg (p : ByteArray) : 0 ≤ pointX p := by
  unfold pointX be32At
  dsimp only
  have hB : ∀ i : Nat, (0 : Int) ≤ (if 0 + i < p.size then ((p.get! (0 + i)).toNat : Int) else 0) := by
    intro i; split <;> omega
  have hS : ∀ (acc b : Int), 0 ≤ acc → 0 ≤ b → 0 ≤ acc * 256 + b := fun _ _ h1 h2 => by omega
  repeat (first | apply hS | exact hB _)

private theorem pointY_nonneg (p : ByteArray) : 0 ≤ pointY p := by
  unfold pointY be32At
  dsimp only
  have hB : ∀ i : Nat, (0 : Int) ≤ (if 32 + i < p.size then ((p.get! (32 + i)).toNat : Int) else 0) := by
    intro i; split <;> omega
  have hS : ∀ (acc b : Int), 0 ≤ acc → 0 ≤ b → 0 ≤ acc * 256 + b := fun _ _ h1 h2 => by omega
  repeat (first | apply hS | exact hB _)

private theorem clampBytes64_of_size64 (p : ByteArray) (hSz : p.size = 64) :
    clampBytes64 p = p := by
  unfold clampBytes64
  apply ByteArray.ext
  apply Array.ext
  · simp [hSz]
  · intro i hi1 hi2
    have hiP : i < p.size := by change i < p.data.size at hi2; exact hi2
    have hSzApp : (p ++ ByteArray.mk (Array.replicate 64 0)).size = p.size + 64 := by
      rw [ByteArray.size_append]; rfl
    have hExtr : ((p ++ ByteArray.mk (Array.replicate 64 0)).extract 0 64).data[i]'hi1 =
        (p ++ ByteArray.mk (Array.replicate 64 0)).data[0 + i]'(by
          change 0 + i < (p ++ ByteArray.mk (Array.replicate 64 0)).size; omega) :=
      ByteArray.getElem_extract hi1
    rw [hExtr]
    simp only [Nat.zero_add]
    exact ByteArray.getElem_append_left hiP

private theorem byteArray_eq_of_toList_gl {a b : ByteArray} (h : a.toList = b.toList) : a = b := by
  apply ByteArray.ext
  rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at h
  exact Array.ext' h

private theorem ecMulValid_iff (p : ByteArray) :
    ecMulValid p = true ↔
      p = zeroPoint ∨ (p.size = 64 ∧ OnCurve (pointX p) (pointY p)) := by
  unfold ecMulValid ecOnCurve
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
  constructor
  · rintro (hZ | ⟨hSz, ⟨hX, hY⟩, hEq⟩)
    · left
      have hZ0 : zeroPoint = ByteArray.mk (Array.replicate 64 0) := by decide +kernel
      rw [hZ0]
      exact byteArray_eq_of_toList_gl hZ
    · right
      rw [clampBytes64_of_size64 p hSz] at hX hY hEq
      exact ⟨hSz, pointX_nonneg p, hX, pointY_nonneg p, hY, hEq⟩
  · rintro (rfl | ⟨hSz, _, hX, _, hY, hEq⟩)
    · left; decide +kernel
    · right
      rw [clampBytes64_of_size64 p hSz]
      exact ⟨hSz, ⟨hX, hY⟩, hEq⟩

/-- **Universal `ecAddValid` Theorem:**
For ANY two valid secp256k1 points `p, q` (`ecMulValid p = true`, `ecMulValid q = true`),
`ecAddValid p q = true` (the vertical-tangent abort is unreachable on `E(F_p)`)! -/
theorem ecAddValid_of_ecMulValid (hp : FieldPPrime) (p q : ByteArray)
    (hP : ecMulValid p = true) (hQ : ecMulValid q = true) :
    ecAddValid p q = true := by
  have hPZ : zeroPoint.size = 64 := by decide +kernel
  have hPZX : pointX zeroPoint = 0 := by decide +kernel
  have hPZY : pointY zeroPoint = 0 := by decide +kernel
  have h0P : (0 : Int) < FIELD_P := fieldP_pos
  have hP' := (ecMulValid_iff p).mp hP
  have hQ' := (ecMulValid_iff q).mp hQ
  have hPSz : p.size = 64 := by rcases hP' with rfl | h; exact hPZ; exact h.1
  have hQSz : q.size = 64 := by rcases hQ' with rfl | h; exact hPZ; exact h.1
  have hPX : pointX p < FIELD_P := by rcases hP' with rfl | h; rw [hPZX]; exact h0P; exact h.2.2.1
  have hPY : pointY p < FIELD_P := by rcases hP' with rfl | h; rw [hPZY]; exact h0P; exact h.2.2.2.2.1
  have hQX : pointX q < FIELD_P := by rcases hQ' with rfl | h; rw [hPZX]; exact h0P; exact h.2.2.1
  have hQY : pointY q < FIELD_P := by rcases hQ' with rfl | h; rw [hPZY]; exact h0P; exact h.2.2.2.2.1
  unfold ecAddValid
  simp only [hPSz, hQSz, hPX, hPY, hQX, hQY, decide_true, Bool.true_and, Bool.and_true,
    Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_false_iff_not]
  rcases hP' with rfl | ⟨_, hCurve⟩
  · left; right; simp [hPZX]
  · right; exact onCurve_y_ne_zero hp hCurve

private theorem fieldAdd_zero_right (a : Int) : fieldAdd a 0 = fieldMod a := by
  unfold fieldAdd; rw [Int.add_zero]

private theorem fieldAdd_sub_cancel (a b : Int) :
    fieldAdd a (fieldSub b a) = fieldMod b := by
  rw [fieldAdd_eq_emod, fieldSub_eq_emod, Int.add_emod, Int.emod_emod, ← Int.add_emod]
  have h : a + (b - a) = b := by omega
  rw [h, fieldMod_eq_emod]

private theorem fieldMul_one_right_gl (a : Int) : fieldMul a 1 = fieldMod a := by
  unfold fieldMul; rw [Int.mul_one]

/-- **Exact `ecAddDirect = ecAdd` Theorem:**
On ALL `ecMulValid` points `p, q`, Rúnar's straight-line `ecAddDirect p q` agrees
identically with the mathematical Weierstrass `ecAdd p q`! -/
theorem ecAddDirect_eq_ecAdd (hp : FieldPPrime) (p q : ByteArray)
    (hP : ecMulValid p = true) (hQ : ecMulValid q = true) :
    ecAddDirect p q = ecAdd p q := by
  have hP' := (ecMulValid_iff p).mp hP
  have hQ' := (ecMulValid_iff q).mp hQ
  have hPZX : pointX zeroPoint = 0 := by decide +kernel
  have hPZY : pointY zeroPoint = 0 := by decide +kernel
  unfold ecAddDirect ecAdd
  rcases hP' with rfl | ⟨_, hCP⟩
  · rw [hPZX, hPZY]
    dsimp only [affineAddDirect, affineAdd]
    simp only [decide_true, Bool.true_and, Bool.true_or, Bool.not_true, Bool.and_false,
      Bool.false_eq_true, ↓reduceIte, Int.mul_zero, Int.mul_one, Int.zero_add, Int.add_zero, true_and]
  · rcases hQ' with rfl | ⟨_, hCQ⟩
    · rw [hPZX, hPZY]
      have hPyNe : pointY p ≠ 0 := onCurve_y_ne_zero hp hCP
      dsimp only [affineAddDirect, affineAdd]
      simp only [hPyNe, decide_false, Bool.and_false, Bool.not_false, decide_true, Bool.true_and,
        Bool.or_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Int.mul_zero, Int.mul_one,
        Int.add_zero, and_false, true_and]
    · have hPyNe : pointY p ≠ 0 := onCurve_y_ne_zero hp hCP
      have hQyNe : pointY q ≠ 0 := onCurve_y_ne_zero hp hCQ
      have hPxm : fieldMod (pointX p) = pointX p := fieldMod_of_bounds hCP.1 hCP.2.1
      have hPym : fieldMod (pointY p) = pointY p := fieldMod_of_bounds hCP.2.2.1 hCP.2.2.2.1
      have hQxm : fieldMod (pointX q) = pointX q := fieldMod_of_bounds hCQ.1 hCQ.2.1
      have hQym : fieldMod (pointY q) = pointY q := fieldMod_of_bounds hCQ.2.2.1 hCQ.2.2.2.1
      dsimp only [affineAddDirect, affineAdd, affineDouble]
      simp only [hPyNe, hQyNe, hPxm, hPym, hQxm, hQym, and_false, ↓reduceIte,
        decide_false, Bool.and_false, Bool.or_false, Bool.not_false, Bool.and_true,
        Bool.false_eq_true, Int.mul_zero, Int.zero_add]
      by_cases hX : pointX p = pointX q
      · by_cases hY : pointY p = pointY q
        · have hModSub : ∀ u v : Int, fieldMod (fieldSub u v) = fieldSub u v := fun _ _ => fieldMod_idem _
          simp only [hX, hY, decide_true, Bool.true_and, ↓reduceIte, Int.sub_self,
            Int.mul_one, fieldMul_one_right_gl, hModSub, fieldAdd_sub_cancel]
          have hM1 : fieldMod (fieldMul (fieldMul (pointX q) (pointX q)) 3) =
              fieldMul (fieldMul (pointX q) (pointX q)) 3 := fieldMod_idem _
          have hM2 : fieldMod (fieldMul (pointY q) 2) = fieldMul (pointY q) 2 := fieldMod_idem _
          rw [hM1, hM2]
          let s := fieldMul (fieldMul (fieldMul (pointX q) (pointX q)) 3) (fieldInv (fieldMul (pointY q) 2))
          have hSubX : ∀ u v : Int, fieldSub (fieldSub u v) v = fieldSub u (fieldMul v 2) := fun u v => by
            rw [fieldSub_eq_emod, fieldSub_eq_emod, fieldSub_eq_emod, fieldMul_eq_emod]
            rw [Int.sub_emod ((u - v) % FIELD_P) v, Int.emod_emod, ← Int.sub_emod]
            rw [Int.sub_emod u (v * 2 % FIELD_P), Int.emod_emod, ← Int.sub_emod]
            rw [Int.sub_sub, show v + v = v * 2 from by rw [show (2 : Int) = 1 + 1 from rfl, Int.mul_add, Int.mul_one]]
          change makePoint (fieldSub (fieldSub (fieldMul s s) (pointX q)) (pointX q))
              (fieldSub (fieldMul s (fieldSub (pointX q) (fieldSub (fieldSub (fieldMul s s) (pointX q)) (pointX q)))) (pointY q)) =
            makePoint (fieldSub (fieldMul s s) (fieldMul (pointX q) 2))
              (fieldSub (fieldMul s (fieldSub (pointX q) (fieldSub (fieldMul s s) (fieldMul (pointX q) 2)))) (pointY q))
          rw [hSubX]
        · simp only [hX, hY, decide_true, decide_false, Bool.and_false, Bool.false_eq_true,
            ↓reduceIte, Int.sub_zero]
          have h10 : ¬((1 : Int) = 0) := by omega
          simp [h10]
      · have hXne : ¬(pointX p = pointX q) := hX
        simp only [hXne, decide_false, Bool.false_and, Bool.false_eq_true, ↓reduceIte, Int.sub_self,
          decide_true, Int.mul_one, fieldMul_zero_right, fieldAdd_zero_right]
        have hM1 : fieldMod (fieldSub (pointY q) (pointY p)) = fieldSub (pointY q) (pointY p) :=
          fieldMod_idem _
        have hM2 : fieldMod (fieldSub (pointX q) (pointX p)) = fieldSub (pointX q) (pointX p) :=
          fieldMod_idem _
        rw [hM1, hM2]

/-! ## 5. Algebraic Soundness of Affine & Jacobian Operations on `E(F_p)` -/

private theorem mod_eq_iff_sub_mod_zero (a b : Int) :
    a % FIELD_P = b % FIELD_P ↔ (a - b) % FIELD_P = 0 := by
  constructor
  · intro h
    rw [Int.sub_emod, h, Int.sub_self, Int.zero_emod]
  · intro h
    have hp := fieldP_pos
    have h0a : 0 ≤ a % FIELD_P := Int.emod_nonneg a (by omega)
    have h1a : a % FIELD_P < FIELD_P := Int.emod_lt_of_pos a hp
    have h0b : 0 ≤ b % FIELD_P := Int.emod_nonneg b (by omega)
    have h1b : b % FIELD_P < FIELD_P := Int.emod_lt_of_pos b hp
    rw [Int.sub_emod] at h
    by_cases hGe : a % FIELD_P ≥ b % FIELD_P
    · have hLt : a % FIELD_P - b % FIELD_P < FIELD_P := by omega
      rw [Int.emod_eq_of_lt (by omega) hLt] at h; omega
    · have hRng0 : 0 ≤ a % FIELD_P - b % FIELD_P + FIELD_P := by omega
      have hRng1 : a % FIELD_P - b % FIELD_P + FIELD_P < FIELD_P := by omega
      have hM : (a % FIELD_P - b % FIELD_P) % FIELD_P = a % FIELD_P - b % FIELD_P + FIELD_P := by
        rw [← Int.add_emod_right, Int.emod_eq_of_lt hRng0 hRng1]
      rw [hM] at h; omega

private theorem mod_mul_cancel_of_prime (hp : FieldPPrime) {c a b : Int}
    (hc : c % FIELD_P ≠ 0) (h : (c * a) % FIELD_P = (c * b) % FIELD_P) :
    a % FIELD_P = b % FIELD_P := by
  have hSub : (c * (a - b)) % FIELD_P = 0 := by
    rw [Int.mul_sub]
    exact (mod_eq_iff_sub_mod_zero _ _).mp h
  have hPpos := fieldP_pos
  have hC0 : 0 ≤ c % FIELD_P := Int.emod_nonneg c (by omega)
  have hInv := fieldMul_fieldInv_self hp (c % FIELD_P) (by omega) (Int.emod_lt_of_pos c hPpos)
  rw [fieldMul_eq_emod, Int.mul_emod, Int.emod_emod, ← Int.mul_emod] at hInv
  have h1 : (fieldInv (c % FIELD_P) * (c * (a - b))) % FIELD_P = 0 := by
    rw [Int.mul_emod, hSub, Int.mul_zero, Int.zero_emod]
  have h2 : (fieldInv (c % FIELD_P) * (c * (a - b))) % FIELD_P = (a - b) % FIELD_P := by
    rw [← Int.mul_assoc, Int.mul_comm (fieldInv (c % FIELD_P)) c,
        Int.mul_emod, hInv, Int.one_mul, Int.emod_emod]
  rw [h2] at h1
  exact (mod_eq_iff_sub_mod_zero a b).mpr h1

private theorem fieldMul_inv_cancel_mod (hp : FieldPPrime) {d : Int} (hd : d % FIELD_P ≠ 0) :
    (d * fieldInv d) % FIELD_P = 1 := by
  have hPpos := fieldP_pos
  have hB0 : 0 ≤ d % FIELD_P := Int.emod_nonneg d (by omega)
  have hB1 : d % FIELD_P < FIELD_P := Int.emod_lt_of_pos d hPpos
  have hF := fieldMul_fieldInv_self hp (d % FIELD_P) (by omega) hB1
  unfold fieldInv at hF ⊢
  rw [fieldMod_eq_emod, Int.emod_emod] at hF
  rw [fieldMul_eq_emod, Int.mul_emod, Int.emod_emod, ← Int.mul_emod] at hF
  rw [fieldMod_eq_emod]
  exact hF

private theorem mod_mul_eq_zero_iff (hp : FieldPPrime) (a b : Int) :
    (a * b) % FIELD_P = 0 ↔ a % FIELD_P = 0 ∨ b % FIELD_P = 0 := by
  constructor
  · intro h
    by_cases ha : a % FIELD_P = 0
    · exact Or.inl ha
    · right
      have h0 : (a * b) % FIELD_P = (a * 0) % FIELD_P := by rw [h, Int.mul_zero, Int.zero_emod]
      have hEq := mod_mul_cancel_of_prime hp ha h0
      simpa using hEq
  · rintro (ha | hb)
    · rw [Int.mul_emod, ha, Int.zero_mul, Int.zero_emod]
    · rw [Int.mul_emod, hb, Int.mul_zero, Int.zero_emod]

private theorem two_mod_ne_zero : (2 : Int) % FIELD_P ≠ 0 := by unfold FIELD_P; decide +kernel

private theorem mod_norm_add (a b : Int) :
    (a % FIELD_P + b) % FIELD_P = (a + b) % FIELD_P := by
  rw [Int.add_emod, Int.emod_emod, ← Int.add_emod]

private theorem mod_norm_add_r (a b : Int) :
    (a + b % FIELD_P) % FIELD_P = (a + b) % FIELD_P := by
  rw [Int.add_emod, Int.emod_emod, ← Int.add_emod]

private theorem mod_norm_sub (a b : Int) :
    (a % FIELD_P - b) % FIELD_P = (a - b) % FIELD_P := by
  rw [Int.sub_emod, Int.emod_emod, ← Int.sub_emod]

private theorem mod_norm_sub_r (a b : Int) :
    (a - b % FIELD_P) % FIELD_P = (a - b) % FIELD_P := by
  rw [Int.sub_emod, Int.emod_emod, ← Int.sub_emod]

private theorem mod_norm_mul (a b : Int) :
    (a % FIELD_P * b) % FIELD_P = (a * b) % FIELD_P := by
  rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]

private theorem mod_norm_mul_r (a b : Int) :
    (a * (b % FIELD_P)) % FIELD_P = (a * b) % FIELD_P := by
  rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]

/-- Closure of `affineDouble` on `E(F_p)`. -/
theorem affineDouble_onCurve (hp : FieldPPrime) {px py : Int} (hP : OnCurve px py) :
    OnCurve (affineDouble px py).1 (affineDouble px py).2 := by
  have hPyNe : py ≠ 0 := onCurve_y_ne_zero hp hP
  rcases hP with ⟨hx0, hx1, hy0, hy1, hCurve⟩
  unfold affineDouble
  simp only [hPyNe, ↓reduceIte]
  refine ⟨(fieldMod_bounds _).1, (fieldMod_bounds _).2,
          (fieldMod_bounds _).1, (fieldMod_bounds _).2, ?_⟩
  let s := fieldMul (fieldMul (fieldMul px px) 3) (fieldInv (fieldMul py 2))
  have hDenNe : (py * 2) % FIELD_P ≠ 0 := by
    intro h0
    rcases (mod_mul_eq_zero_iff hp py 2).mp h0 with hY | h2
    · rw [Int.emod_eq_of_lt hy0 hy1] at hY; exact hPyNe hY
    · exact two_mod_ne_zero h2
  have hS : (2 * py * s) % FIELD_P = (3 * px * px) % FIELD_P := by
    have hInv := fieldMul_inv_cancel_mod hp hDenNe
    simp only [s, fieldMul_eq_emod, mod_norm_mul, mod_norm_mul_r]
    have hFi : fieldInv ((py * 2) % FIELD_P) = fieldInv (py * 2) := by
      unfold fieldInv; rw [fieldMod_eq_emod, fieldMod_eq_emod, Int.emod_emod]
    rw [hFi]
    calc (2 * py * (px * px * 3 * fieldInv (py * 2))) % FIELD_P
        = (px * px * 3 * (((py * 2) * fieldInv (py * 2)) % FIELD_P)) % FIELD_P := by
            rw [mod_norm_mul_r]; congr 1; ac_rfl
      _ = (3 * px * px) % FIELD_P := by
            rw [hInv, Int.mul_one]; congr 1; ac_rfl
  have hC : (py * py) % FIELD_P = (px * px * px + 7) % FIELD_P := by
    simpa [fieldMul_eq_emod, fieldAdd_eq_emod, mod_norm_mul, mod_norm_add] using hCurve
  change fieldMul (fieldSub (fieldMul s (fieldSub px (fieldSub (fieldMul s s) (fieldMul px 2)))) py)
      (fieldSub (fieldMul s (fieldSub px (fieldSub (fieldMul s s) (fieldMul px 2)))) py) =
    fieldAdd (fieldMul (fieldMul (fieldSub (fieldMul s s) (fieldMul px 2))
      (fieldSub (fieldMul s s) (fieldMul px 2))) (fieldSub (fieldMul s s) (fieldMul px 2))) 7
  simp only [fieldMul_eq_emod, fieldAdd_eq_emod, fieldSub_eq_emod,
    mod_norm_mul, mod_norm_mul_r, mod_norm_add, mod_norm_sub, mod_norm_sub_r]
  apply (mod_eq_iff_sub_mod_zero _ _).mpr
  have hIdent :
      (s * (px - (s * s - px * 2)) - py) * (s * (px - (s * s - px * 2)) - py) -
      ((s * s - px * 2) * (s * s - px * 2) * (s * s - px * 2) + 7) =
      (s * s - 3 * px) * (2 * py * s - 3 * px * px) + (py * py - (px * px * px + 7)) := by
    have h1 : s * (px - (s * s - px * 2)) = 3 * px * s - s * s * s := by
      have : px - (s * s - px * 2) = 3 * px - s * s := by omega
      rw [this, Int.mul_sub]; congr 1 <;> ac_rfl
    rw [h1]
    simp only [Int.sub_mul, Int.mul_sub]
    have e1 : 3 * px * s * (3 * px * s) = 9 * (px * px * (s * s)) := by ac_rfl
    have e2 : 3 * px * s * (s * s * s) = 3 * (px * (s * s * s * s)) := by ac_rfl
    have e3 : s * s * s * (3 * px * s) = 3 * (px * (s * s * s * s)) := by ac_rfl
    have e4 : 3 * px * s * py = 3 * (px * py * s) := by ac_rfl
    have e5 : py * (3 * px * s) = 3 * (px * py * s) := by ac_rfl
    have e6 : s * s * s * py = py * (s * s * s) := by ac_rfl
    have e8 : s * s * (s * s) * (s * s) = s * s * s * (s * s * s) := by ac_rfl
    have e9 : s * s * (px * 2) * (s * s) = 2 * (px * (s * s * s * s)) := by ac_rfl
    have e10 : px * 2 * (s * s) * (s * s) = 2 * (px * (s * s * s * s)) := by ac_rfl
    have e11 : s * s * (s * s) * (px * 2) = 2 * (px * (s * s * s * s)) := by ac_rfl
    have e12 : px * 2 * (px * 2) * (s * s) = 4 * (px * px * (s * s)) := by ac_rfl
    have e13 : s * s * (px * 2) * (px * 2) = 4 * (px * px * (s * s)) := by ac_rfl
    have e14 : px * 2 * (s * s) * (px * 2) = 4 * (px * px * (s * s)) := by ac_rfl
    have e15 : px * 2 * (px * 2) * (px * 2) = 8 * (px * px * px) := by ac_rfl
    have e16 : s * s * (2 * py * s) = 2 * (py * (s * s * s)) := by ac_rfl
    have e17 : 3 * px * (2 * py * s) = 6 * (px * py * s) := by ac_rfl
    have e18 : s * s * (3 * px * px) = 3 * (px * px * (s * s)) := by ac_rfl
    have e19 : 3 * px * (3 * px * px) = 9 * (px * px * px) := by ac_rfl
    rw [e1, e2, e3, e4, e5, e6, e8, e9, e10, e11, e12, e13, e14, e15, e16, e17, e18, e19]
    omega
  rw [hIdent, Int.add_emod, Int.mul_emod]
  rw [(mod_eq_iff_sub_mod_zero _ _).mp hS, (mod_eq_iff_sub_mod_zero _ _).mp hC]
  simp

/-- Closure of chord `affineAdd` on `E(F_p) ∪ {(0, 0)}`. -/
theorem affineAdd_onCurveOrInf (hp : FieldPPrime) {px py qx qy : Int}
    (hP : OnCurveOrInf (px, py)) (hQ : OnCurveOrInf (qx, qy)) :
    OnCurveOrInf (affineAdd px py qx qy) := by
  rcases hP with ⟨rfl, rfl⟩ | hCP
  · unfold affineAdd; simp [hQ]
  · rcases hQ with ⟨rfl, rfl⟩ | hCQ
    · have hPyNe : py ≠ 0 := onCurve_y_ne_zero hp hCP
      unfold affineAdd; simp [hPyNe]; exact Or.inr hCP
    · have hPyNe : py ≠ 0 := onCurve_y_ne_zero hp hCP
      have hQyNe : qy ≠ 0 := onCurve_y_ne_zero hp hCQ
      have hPxm : fieldMod px = px := fieldMod_of_bounds hCP.1 hCP.2.1
      have hPym : fieldMod py = py := fieldMod_of_bounds hCP.2.2.1 hCP.2.2.2.1
      have hQxm : fieldMod qx = qx := fieldMod_of_bounds hCQ.1 hCQ.2.1
      have hQym : fieldMod qy = qy := fieldMod_of_bounds hCQ.2.2.1 hCQ.2.2.2.1
      unfold affineAdd
      simp only [hPyNe, hQyNe, hPxm, hPym, hQxm, hQym, and_false, ↓reduceIte]
      by_cases hX : px = qx
      · simp only [hX, ↓reduceIte]
        by_cases hY : py = qy
        · simp only [hY, ↓reduceIte]
          exact Or.inr (affineDouble_onCurve hp hCQ)
        · simp only [hY, ↓reduceIte]; exact Or.inl ⟨rfl, rfl⟩
      · simp only [hX, ↓reduceIte]
        right
        refine ⟨(fieldMod_bounds _).1, (fieldMod_bounds _).2,
                (fieldMod_bounds _).1, (fieldMod_bounds _).2, ?_⟩
        let s := fieldMul (fieldSub qy py) (fieldInv (fieldSub qx px))
        have hDenNe : (qx - px) % FIELD_P ≠ 0 := by
          intro h0
          have hEq := (mod_eq_iff_sub_mod_zero qx px).mpr h0
          rw [Int.emod_eq_of_lt hCQ.1 hCQ.2.1, Int.emod_eq_of_lt hCP.1 hCP.2.1] at hEq
          exact hX hEq.symm
        have hS : ((qx - px) * s) % FIELD_P = (qy - py) % FIELD_P := by
          have hInv := fieldMul_inv_cancel_mod hp hDenNe
          simp only [s, fieldMul_eq_emod, fieldSub_eq_emod, mod_norm_mul, mod_norm_mul_r]
          have hFi : fieldInv ((qx - px) % FIELD_P) = fieldInv (qx - px) := by
            unfold fieldInv; rw [fieldMod_eq_emod, fieldMod_eq_emod, Int.emod_emod]
          rw [hFi]
          calc ((qx - px) * ((qy - py) * fieldInv (qx - px))) % FIELD_P
              = ((qy - py) * (((qx - px) * fieldInv (qx - px)) % FIELD_P)) % FIELD_P := by
                  rw [mod_norm_mul_r]; congr 1; ac_rfl
            _ = (qy - py) % FIELD_P := by rw [hInv, Int.mul_one]
        have hCPm : (py * py) % FIELD_P = (px * px * px + 7) % FIELD_P := by
          simpa [fieldMul_eq_emod, fieldAdd_eq_emod, mod_norm_mul, mod_norm_add] using hCP.2.2.2.2
        have hCQm : (qy * qy) % FIELD_P = (qx * qx * qx + 7) % FIELD_P := by
          simpa [fieldMul_eq_emod, fieldAdd_eq_emod, mod_norm_mul, mod_norm_add] using hCQ.2.2.2.2
        have hSlopeEq :
            (2 * py * s + (qx - px) * (s * s)) % FIELD_P =
            (qx * qx + qx * px + px * px) % FIELD_P := by
          apply mod_mul_cancel_of_prime hp hDenNe
          have hDiff : (qy * qy - py * py) % FIELD_P = (qx * qx * qx - px * px * px) % FIELD_P := by
            rw [Int.sub_emod, hCQm, hCPm, ← Int.sub_emod]
            congr 1; omega
          have hLhs : ((qx - px) * (2 * py * s + (qx - px) * (s * s))) % FIELD_P =
              (qy * qy - py * py) % FIELD_P := by
            have h1 : (qx - px) * (2 * py * s + (qx - px) * (s * s)) =
                ((qx - px) * s) * (2 * py + (qx - px) * s) := by
              simp only [Int.mul_add]; congr 1 <;> ac_rfl
            rw [h1, Int.mul_emod, Int.add_emod, hS, ← Int.add_emod, ← Int.mul_emod]
            have h2 : (qy - py) * (2 * py + (qy - py)) = qy * qy - py * py := by
              have : 2 * py + (qy - py) = qy + py := by omega
              rw [this, Int.sub_mul, Int.mul_add, Int.mul_add]
              have : py * qy = qy * py := Int.mul_comm _ _
              omega
            rw [h2]
          have hRhs : (qx - px) * (qx * qx + qx * px + px * px) = qx * qx * qx - px * px * px := by
            simp only [Int.sub_mul, Int.mul_add]
            have a1 : qx * (qx * px) = px * (qx * qx) := by ac_rfl
            have a2 : qx * (px * px) = px * (qx * px) := by ac_rfl
            have a3 : qx * (qx * qx) = qx * qx * qx := by ac_rfl
            have a4 : px * (px * px) = px * px * px := by ac_rfl
            rw [a1, a2, a3, a4]; omega
          rw [hLhs, hRhs, hDiff]
        change fieldMul (fieldSub (fieldMul s (fieldSub px (fieldSub (fieldSub (fieldMul s s) px) qx))) py)
            (fieldSub (fieldMul s (fieldSub px (fieldSub (fieldSub (fieldMul s s) px) qx))) py) =
          fieldAdd (fieldMul (fieldMul (fieldSub (fieldSub (fieldMul s s) px) qx)
            (fieldSub (fieldSub (fieldMul s s) px) qx)) (fieldSub (fieldSub (fieldMul s s) px) qx)) 7
        simp only [fieldMul_eq_emod, fieldAdd_eq_emod, fieldSub_eq_emod,
          mod_norm_mul, mod_norm_mul_r, mod_norm_add, mod_norm_sub, mod_norm_sub_r]
        apply (mod_eq_iff_sub_mod_zero _ _).mpr
        let rx := s * s - px - qx
        change ((s * (px - rx) - py) * (s * (px - rx) - py) - (rx * rx * rx + 7)) % FIELD_P = 0
        have hIdent :
            (s * (px - rx) - py) * (s * (px - rx) - py) - (rx * rx * rx + 7) =
            -(px - rx) * (2 * py * s + (qx - px) * (s * s) - (qx * qx + qx * px + px * px)) +
            (py * py - (px * px * px + 7)) := by
          have h1 : (s * (px - rx) - py) * (s * (px - rx) - py) - (rx * rx * rx + 7) -
              (py * py - (px * px * px + 7)) =
              (px - rx) * (s * s * (px - rx) - 2 * py * s + (px * px + px * rx + rx * rx)) := by
            simp only [Int.sub_mul, Int.mul_sub, Int.mul_add]
            have a1 : s * px * (s * px) = px * (s * s * px) := by ac_rfl
            have a2 : s * px * (s * rx) = px * (s * s * rx) := by ac_rfl
            have a3 : s * rx * (s * px) = rx * (s * s * px) := by ac_rfl
            have a4 : s * rx * (s * rx) = rx * (s * s * rx) := by ac_rfl
            have a5 : s * px * py = px * (py * s) := by ac_rfl
            have a6 : py * (s * px) = px * (py * s) := by ac_rfl
            have a7 : s * rx * py = rx * (py * s) := by ac_rfl
            have a8 : py * (s * rx) = rx * (py * s) := by ac_rfl
            have a9 : px * (2 * py * s) = 2 * (px * (py * s)) := by ac_rfl
            have a10 : rx * (2 * py * s) = 2 * (rx * (py * s)) := by ac_rfl
            have a11 : px * (px * px) = px * px * px := by ac_rfl
            have a12 : px * (px * rx) = rx * (px * px) := by ac_rfl
            have a13 : px * (rx * rx) = rx * (px * rx) := by ac_rfl
            have a14 : rx * (rx * rx) = rx * rx * rx := by ac_rfl
            rw [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14]
            omega
          have h2 : s * s * (px - rx) - 2 * py * s + (px * px + px * rx + rx * rx) =
              -(2 * py * s + (qx - px) * (s * s) - (qx * qx + qx * px + px * px)) := by
            have hSub : px - rx = 2 * px + qx - s * s := by unfold rx; omega
            have hRx : rx = s * s - px - qx := rfl
            rw [hSub, hRx]
            simp only [Int.sub_mul, Int.mul_sub, Int.mul_add]
            have b1 : s * s * (2 * px) = 2 * (px * (s * s)) := by ac_rfl
            have b2 : s * s * qx = qx * (s * s) := by ac_rfl
            have b4 : s * s * px = px * (s * s) := by ac_rfl
            have b5 : px * qx = qx * px := by ac_rfl
            rw [b1, b2, b4, b5]; omega
          rw [h2] at h1
          have h3 : (px - rx) * -(2 * py * s + (qx - px) * (s * s) - (qx * qx + qx * px + px * px)) =
              -(px - rx) * (2 * py * s + (qx - px) * (s * s) - (qx * qx + qx * px + px * px)) := by
            rw [Int.mul_neg, Int.neg_mul]
          rw [h3] at h1; omega
        rw [hIdent, Int.add_emod, Int.mul_emod]
        rw [(mod_eq_iff_sub_mod_zero _ _).mp hSlopeEq, (mod_eq_iff_sub_mod_zero _ _).mp hCPm]
        simp

/-! ## 6. Exact Jacobian ↔ Affine Homomorphism Verification -/

/-- Projective Jacobian point representation of an affine curve point `(px, py) ∈ E(F_p)`:
`Z % p ≠ 0`, `X ≡ px * Z² (mod p)`, and `Y ≡ py * Z³ (mod p)`. -/
def JacRepresents (jx jy jz px py : Int) : Prop :=
  jz % FIELD_P ≠ 0 ∧
  jx % FIELD_P = (px * (jz * jz)) % FIELD_P ∧
  jy % FIELD_P = (py * (jz * jz * jz)) % FIELD_P

private theorem mod_norm_mul2 (a b c : Int) :
    (a * ((b % FIELD_P) * (c % FIELD_P))) % FIELD_P = (a * (b * c)) % FIELD_P := by
  rw [Int.mul_emod a, Int.mul_emod (b % FIELD_P), Int.emod_emod, Int.emod_emod,
      ← Int.mul_emod b c, ← Int.mul_emod a]

private theorem mod_norm_mul3 (a b c d : Int) :
    (a * ((b % FIELD_P) * ((c % FIELD_P) * (d % FIELD_P)))) % FIELD_P =
    (a * (b * (c * d))) % FIELD_P := by
  rw [Int.mul_emod a, Int.mul_emod (b % FIELD_P), Int.mul_emod (c % FIELD_P),
      Int.emod_emod, Int.emod_emod, Int.emod_emod,
      ← Int.mul_emod c d, ← Int.mul_emod b (c * d), ← Int.mul_emod a]

/-- `jacobianToAffine` projects any `JacRepresents jx jy jz px py` (with canonical `(px, py)`)
exactly to `(px, py)`! -/
theorem jacobianToAffine_of_represents (hp : FieldPPrime) {jx jy jz px py : Int}
    (hPx : 0 ≤ px ∧ px < FIELD_P) (hPy : 0 ≤ py ∧ py < FIELD_P)
    (hRep : JacRepresents jx jy jz px py) :
    jacobianToAffine jx jy jz = (px, py) := by
  rcases hRep with ⟨hzNe, hX, hY⟩
  have hZinv := fieldMul_inv_cancel_mod hp hzNe
  unfold jacobianToAffine
  simp only [fieldMul_eq_emod, mod_norm_mul_r]
  have h1 : (jx * (fieldInv jz * fieldInv jz)) % FIELD_P = px := by
    rw [Int.mul_emod, hX, ← Int.mul_emod]
    calc (px * (jz * jz) * (fieldInv jz * fieldInv jz)) % FIELD_P
        = (px * ((jz * fieldInv jz) * (jz * fieldInv jz))) % FIELD_P := by congr 1; ac_rfl
      _ = (px * (((jz * fieldInv jz) % FIELD_P) * ((jz * fieldInv jz) % FIELD_P))) % FIELD_P :=
            (mod_norm_mul2 px _ _).symm
      _ = px % FIELD_P := by rw [hZinv, Int.mul_one, Int.mul_one]
      _ = px := Int.emod_eq_of_lt hPx.1 hPx.2
  have h2 : (jy * (fieldInv jz * (fieldInv jz * fieldInv jz))) % FIELD_P = py := by
    rw [Int.mul_emod, hY, ← Int.mul_emod]
    calc (py * (jz * jz * jz) * (fieldInv jz * (fieldInv jz * fieldInv jz))) % FIELD_P
        = (py * ((jz * fieldInv jz) * ((jz * fieldInv jz) * (jz * fieldInv jz)))) % FIELD_P := by
            congr 1; ac_rfl
      _ = (py * (((jz * fieldInv jz) % FIELD_P) *
                 (((jz * fieldInv jz) % FIELD_P) * ((jz * fieldInv jz) % FIELD_P)))) % FIELD_P :=
            (mod_norm_mul3 py _ _ _).symm
      _ = py % FIELD_P := by rw [hZinv, Int.mul_one, Int.mul_one, Int.mul_one]
      _ = py := Int.emod_eq_of_lt hPy.1 hPy.2
  exact Prod.ext h1 h2

/-- **Exact Soundness of `jacobianDouble`:**
If `(jx, jy, jz)` represents `(px, py) ∈ E(F_p)`, then `jacobianDouble jx jy jz`
represents `affineDouble px py` (with non-zero Z)! -/
theorem jacobianDouble_represents (hp : FieldPPrime) {jx jy jz px py : Int}
    (hP : OnCurve px py) (hRep : JacRepresents jx jy jz px py) :
    let (nx, ny, nz) := jacobianDouble jx jy jz
    let (dx, dy) := affineDouble px py
    JacRepresents nx ny nz dx dy := by
  have hPyNe : py ≠ 0 := onCurve_y_ne_zero hp hP
  rcases hRep with ⟨hzNe, hX, hY⟩
  have hDenNe : (py * 2) % FIELD_P ≠ 0 := by
    intro h0
    rcases (mod_mul_eq_zero_iff hp py 2).mp h0 with hY0 | h2
    · rw [Int.emod_eq_of_lt hP.2.2.1 hP.2.2.2.1] at hY0; exact hPyNe hY0
    · exact two_mod_ne_zero h2
  unfold jacobianDouble affineDouble
  simp only [hPyNe, ↓reduceIte]
  let s := fieldMul (fieldMul (fieldMul px px) 3) (fieldInv (fieldMul py 2))
  have hS : (2 * py * s) % FIELD_P = (3 * px * px) % FIELD_P := by
    have hInv := fieldMul_inv_cancel_mod hp hDenNe
    simp only [s, fieldMul_eq_emod, mod_norm_mul, mod_norm_mul_r]
    have hFi : fieldInv ((py * 2) % FIELD_P) = fieldInv (py * 2) := by
      unfold fieldInv; rw [fieldMod_eq_emod, fieldMod_eq_emod, Int.emod_emod]
    rw [hFi]
    calc (2 * py * (px * px * 3 * fieldInv (py * 2))) % FIELD_P
        = (px * px * 3 * (((py * 2) * fieldInv (py * 2)) % FIELD_P)) % FIELD_P := by
            rw [mod_norm_mul_r]; congr 1; ac_rfl
      _ = (3 * px * px) % FIELD_P := by rw [hInv, Int.mul_one]; congr 1; ac_rfl
  let nz0 := 2 * py * (jz * jz * jz * jz)
  have hNZ : (fieldMul (fieldMul jy jz) 2) % FIELD_P = nz0 % FIELD_P := by
    simp only [nz0, fieldMul_eq_emod, Int.emod_emod, mod_norm_mul]
    rw [Int.mul_emod (jy * jz) 2, Int.mul_emod jy jz, hY]
    simp only [mod_norm_mul, mod_norm_mul_r]; congr 1; ac_rfl
  have hNZne : (fieldMul (fieldMul jy jz) 2) % FIELD_P ≠ 0 := by
    rw [hNZ]
    intro h0
    rcases (mod_mul_eq_zero_iff hp (2 * py) (jz * jz * jz * jz)).mp h0 with h2py | hz4
    · have : (py * 2) % FIELD_P = 0 := by rw [Int.mul_comm]; exact h2py
      exact hDenNe this
    · rcases (mod_mul_eq_zero_iff hp (jz * jz * jz) jz).mp hz4 with hz3 | hz1
      · rcases (mod_mul_eq_zero_iff hp (jz * jz) jz).mp hz3 with hz2 | hz1
        · rcases (mod_mul_eq_zero_iff hp jz jz).mp hz2 with h | h <;> exact hzNe h
        · exact hzNe hz1
      · exact hzNe hz1
  have hD : (fieldMul (fieldMul jx jx) 3) % FIELD_P = (s * nz0) % FIELD_P := by
    simp only [nz0, fieldMul_eq_emod, Int.emod_emod, mod_norm_mul]
    rw [Int.mul_emod (jx * jx) 3, Int.mul_emod jx jx, hX]
    simp only [mod_norm_mul, mod_norm_mul_r]
    calc (px * (jz * jz) * (px * (jz * jz)) * 3) % FIELD_P
        = (((3 * px * px) % FIELD_P) * (jz * jz * jz * jz)) % FIELD_P := by
            rw [mod_norm_mul]; congr 1; ac_rfl
      _ = (((2 * py * s) % FIELD_P) * (jz * jz * jz * jz)) % FIELD_P := by rw [← hS]
      _ = (s * (2 * py * (jz * jz * jz * jz))) % FIELD_P := by
            rw [mod_norm_mul]; congr 1; ac_rfl
  have hA : (fieldMul jy jy) % FIELD_P = (py * py * (jz * jz * jz * jz * jz * jz)) % FIELD_P := by
    simp only [fieldMul_eq_emod, Int.emod_emod]
    rw [Int.mul_emod jy jy, hY]
    simp only [mod_norm_mul, mod_norm_mul_r]; congr 1; ac_rfl
  have hA' : (jy * jy) % FIELD_P = (py * py * (jz * jz * jz * jz * jz * jz)) % FIELD_P := by
    simpa [fieldMul_eq_emod, Int.emod_emod] using hA
  have hB : (fieldMul (fieldMul jx (fieldMul jy jy)) 4) % FIELD_P = (px * (nz0 * nz0)) % FIELD_P := by
    simp only [nz0, fieldMul_eq_emod, Int.emod_emod, mod_norm_mul, mod_norm_mul_r]
    rw [Int.mul_emod (jx * (jy * jy)) 4, Int.mul_emod jx (jy * jy), hX, hA']
    simp only [mod_norm_mul, mod_norm_mul_r]; congr 1; ac_rfl
  have hC : (fieldMul (fieldMul (fieldMul jy jy) (fieldMul jy jy)) 8) % FIELD_P =
      (py * (nz0 * nz0 * nz0)) % FIELD_P := by
    simp only [nz0, fieldMul_eq_emod, Int.emod_emod, mod_norm_mul, mod_norm_mul_r]
    rw [Int.mul_emod (jy * jy * (jy * jy)) 8, Int.mul_emod (jy * jy) (jy * jy), hA']
    simp only [mod_norm_mul, mod_norm_mul_r]; congr 1; ac_rfl
  have hD' : (jx * jx * 3) % FIELD_P = (s * nz0) % FIELD_P := by
    simpa [fieldMul_eq_emod, Int.emod_emod, mod_norm_mul] using hD
  have hB' : (jx * (jy * jy) * 4) % FIELD_P = (px * (nz0 * nz0)) % FIELD_P := by
    simpa [fieldMul_eq_emod, Int.emod_emod, mod_norm_mul, mod_norm_mul_r] using hB
  have hC' : (jy * jy * (jy * jy) * 8) % FIELD_P = (py * (nz0 * nz0 * nz0)) % FIELD_P := by
    simpa [fieldMul_eq_emod, Int.emod_emod, mod_norm_mul, mod_norm_mul_r] using hC
  let dx := fieldSub (fieldMul s s) (fieldMul px 2)
  let nx := fieldSub (fieldMul (fieldMul (fieldMul jx jx) 3) (fieldMul (fieldMul jx jx) 3))
    (fieldMul (fieldMul (fieldMul jx (fieldMul jy jy)) 4) 2)
  have hNX : nx % FIELD_P = (dx * (nz0 * nz0)) % FIELD_P := by
    simp only [nx, dx, fieldSub_eq_emod, fieldMul_eq_emod, Int.emod_emod,
      mod_norm_sub, mod_norm_sub_r, mod_norm_mul, mod_norm_mul_r]
    rw [Int.sub_emod, Int.mul_emod (jx * jx * 3) (jx * jx * 3), hD',
        Int.mul_emod (jx * (jy * jy) * 4) 2, hB']
    simp only [mod_norm_mul, mod_norm_mul_r, mod_norm_sub, mod_norm_sub_r]
    congr 1; rw [Int.sub_mul]; congr 1 <;> ac_rfl
  refine ⟨hNZne, ?_, ?_⟩
  · change nx % FIELD_P = (dx * (fieldMul (fieldMul jy jz) 2 * fieldMul (fieldMul jy jz) 2)) % FIELD_P
    rw [hNX]; symm
    rw [Int.mul_emod dx, Int.mul_emod (fieldMul (fieldMul jy jz) 2), hNZ]
    simp only [mod_norm_mul, mod_norm_mul_r]
  · change (fieldSub (fieldMul (fieldMul (fieldMul jx jx) 3)
        (fieldSub (fieldMul (fieldMul jx (fieldMul jy jy)) 4) nx))
        (fieldMul (fieldMul (fieldMul jy jy) (fieldMul jy jy)) 8)) % FIELD_P =
      ((fieldSub (fieldMul s (fieldSub px dx)) py) *
        (fieldMul (fieldMul jy jz) 2 * fieldMul (fieldMul jy jz) 2 * fieldMul (fieldMul jy jz) 2)) % FIELD_P
    have hYStep :
        (fieldSub (fieldMul (fieldMul (fieldMul jx jx) 3)
          (fieldSub (fieldMul (fieldMul jx (fieldMul jy jy)) 4) nx))
          (fieldMul (fieldMul (fieldMul jy jy) (fieldMul jy jy)) 8)) % FIELD_P =
        ((fieldSub (fieldMul s (fieldSub px dx)) py) * (nz0 * nz0 * nz0)) % FIELD_P := by
      simp only [fieldSub_eq_emod, fieldMul_eq_emod, Int.emod_emod,
        mod_norm_sub, mod_norm_sub_r, mod_norm_mul, mod_norm_mul_r]
      have hSubBN : (jx * (jy * jy) * 4 - nx) % FIELD_P = ((px - dx) * (nz0 * nz0)) % FIELD_P := by
        rw [Int.sub_emod, hB', hNX, ← Int.sub_emod, Int.sub_mul]
      rw [Int.sub_emod, Int.mul_emod (jx * jx * 3), hD', hSubBN, hC']
      simp only [mod_norm_mul, mod_norm_mul_r, mod_norm_sub, mod_norm_sub_r]
      congr 1; simp only [Int.sub_mul, Int.mul_sub]
      have p1 : s * nz0 * (px * (nz0 * nz0)) = s * px * (nz0 * nz0 * nz0) := by ac_rfl
      have p2 : s * nz0 * (dx * (nz0 * nz0)) = s * dx * (nz0 * nz0 * nz0) := by ac_rfl
      rw [p1, p2]
    rw [hYStep]; symm
    rw [Int.mul_emod _ (fieldMul (fieldMul jy jz) 2 * _ * _),
        Int.mul_emod (fieldMul (fieldMul jy jz) 2 * _),
        Int.mul_emod (fieldMul (fieldMul jy jz) 2), hNZ]
    simp only [mod_norm_mul, mod_norm_mul_r]

/-- **Exact Soundness of `jacobianAddAffine` (chord case `px ≠ ax`):**
If `(jx, jy, jz)` represents `(px, py) ∈ E(F_p)` and `(ax, ay) ∈ E(F_p)` with `px ≠ ax`,
then `jacobianAddAffine jx jy jz ax ay` represents `affineAdd px py ax ay`! -/
theorem jacobianAddAffine_represents (hp : FieldPPrime) {jx jy jz px py ax ay : Int}
    (hP : OnCurve px py) (hA : OnCurve ax ay) (hNeX : px ≠ ax)
    (hRep : JacRepresents jx jy jz px py) :
    let (nx, ny, nz) := jacobianAddAffine jx jy jz ax ay
    let (rx, ry) := affineAdd px py ax ay
    JacRepresents nx ny nz rx ry := by
  have hPyNe : py ≠ 0 := onCurve_y_ne_zero hp hP
  have hAyNe : ay ≠ 0 := onCurve_y_ne_zero hp hA
  rcases hRep with ⟨hzNe, hX, hY⟩
  have hDenNe : (ax - px) % FIELD_P ≠ 0 := by
    intro h0
    have hEq := (mod_eq_iff_sub_mod_zero ax px).mpr h0
    rw [Int.emod_eq_of_lt hA.1 hA.2.1, Int.emod_eq_of_lt hP.1 hP.2.1] at hEq
    exact hNeX hEq.symm
  have hPxm : fieldMod px = px := fieldMod_of_bounds hP.1 hP.2.1
  have hAxm : fieldMod ax = ax := fieldMod_of_bounds hA.1 hA.2.1
  unfold jacobianAddAffine affineAdd
  simp only [hPyNe, hAyNe, hPxm, hAxm, hNeX, and_false, ↓reduceIte]
  let s := fieldMul (fieldSub ay py) (fieldInv (fieldSub ax px))
  have hS : ((ax - px) * s) % FIELD_P = (ay - py) % FIELD_P := by
    have hInv := fieldMul_inv_cancel_mod hp hDenNe
    simp only [s, fieldMul_eq_emod, fieldSub_eq_emod, mod_norm_mul, mod_norm_mul_r]
    have hFi : fieldInv ((ax - px) % FIELD_P) = fieldInv (ax - px) := by
      unfold fieldInv; rw [fieldMod_eq_emod, fieldMod_eq_emod, Int.emod_emod]
    rw [hFi]
    calc ((ax - px) * ((ay - py) * fieldInv (ax - px))) % FIELD_P
        = ((ay - py) * (((ax - px) * fieldInv (ax - px)) % FIELD_P)) % FIELD_P := by
            rw [mod_norm_mul_r]; congr 1; ac_rfl
      _ = (ay - py) % FIELD_P := by rw [hInv, Int.mul_one]
  let H := fieldSub (fieldMul ax (fieldMul jz jz)) jx
  let R := fieldSub (fieldMul ay (fieldMul jz (fieldMul jz jz))) jy
  let nz0 := jz * ((ax - px) * (jz * jz))
  have hH : H % FIELD_P = ((ax - px) * (jz * jz)) % FIELD_P := by
    simp only [H, fieldSub_eq_emod, fieldMul_eq_emod, Int.emod_emod, mod_norm_sub, mod_norm_mul_r]
    rw [Int.sub_emod, hX, ← Int.sub_emod, Int.sub_mul]
  have hR : R % FIELD_P = (s * nz0) % FIELD_P := by
    simp only [R, nz0, fieldSub_eq_emod, fieldMul_eq_emod, Int.emod_emod, mod_norm_sub, mod_norm_mul_r]
    rw [Int.sub_emod, hY, ← Int.sub_emod]
    have h1 : ay * (jz * (jz * jz)) - py * (jz * jz * jz) = (ay - py) * (jz * jz * jz) := by
      rw [Int.sub_mul]; congr 1 <;> ac_rfl
    rw [h1, Int.mul_emod, ← hS, ← Int.mul_emod]
    congr 1; ac_rfl
  have hZ3 : (fieldMul jz H) % FIELD_P = nz0 % FIELD_P := by
    simp only [fieldMul_eq_emod, Int.emod_emod]
    rw [Int.mul_emod jz H, hH]; simp only [mod_norm_mul, mod_norm_mul_r]; rfl
  have hZ3ne : (fieldMul jz H) % FIELD_P ≠ 0 := by
    rw [hZ3]
    intro h0
    rcases (mod_mul_eq_zero_iff hp jz ((ax - px) * (jz * jz))).mp h0 with h1 | h2
    · exact hzNe h1
    · rcases (mod_mul_eq_zero_iff hp (ax - px) (jz * jz)).mp h2 with hD | hZ2
      · exact hDenNe hD
      · rcases (mod_mul_eq_zero_iff hp jz jz).mp hZ2 with h | h <;> exact hzNe h
  have hH3 : (H * (H * H)) % FIELD_P = ((ax - px) * (nz0 * nz0)) % FIELD_P := by
    rw [Int.mul_emod H (H * H), Int.mul_emod H H, hH]
    simp only [mod_norm_mul, mod_norm_mul_r]; congr 1; simp only [nz0]; ac_rfl
  have hU1H2 : (jx * (H * H)) % FIELD_P = (px * (nz0 * nz0)) % FIELD_P := by
    rw [Int.mul_emod jx (H * H), Int.mul_emod H H, hX, hH]
    simp only [mod_norm_mul, mod_norm_mul_r]; congr 1; simp only [nz0]; ac_rfl
  let rx := fieldSub (fieldSub (fieldMul s s) px) ax
  let X3 := fieldSub (fieldSub (fieldMul R R) (fieldMul H (fieldMul H H)))
    (fieldMul (fieldMul jx (fieldMul H H)) 2)
  have hX3 : X3 % FIELD_P = (rx * (nz0 * nz0)) % FIELD_P := by
    simp only [X3, rx, fieldSub_eq_emod, fieldMul_eq_emod, Int.emod_emod,
      mod_norm_sub, mod_norm_sub_r, mod_norm_mul, mod_norm_mul_r]
    rw [Int.sub_emod (R * R - H * (H * H)), Int.sub_emod (R * R),
        Int.mul_emod R R, hR, hH3, Int.mul_emod (jx * (H * H)) 2, hU1H2]
    simp only [mod_norm_mul, mod_norm_mul_r, mod_norm_sub, mod_norm_sub_r]
    congr 1; simp only [Int.sub_mul]
    have a1 : s * nz0 * (s * nz0) = s * s * (nz0 * nz0) := by ac_rfl
    have a2 : px * (nz0 * nz0) * 2 = 2 * (px * (nz0 * nz0)) := by ac_rfl
    rw [a1, a2]; omega
  refine ⟨hZ3ne, ?_, ?_⟩
  · change X3 % FIELD_P = (rx * (fieldMul jz H * fieldMul jz H)) % FIELD_P
    rw [hX3]; symm
    rw [Int.mul_emod rx, Int.mul_emod (fieldMul jz H) (fieldMul jz H), hZ3]
    simp only [mod_norm_mul, mod_norm_mul_r]
  · change (fieldSub (fieldMul R (fieldSub (fieldMul jx (fieldMul H H)) X3))
        (fieldMul jy (fieldMul H (fieldMul H H)))) % FIELD_P =
      ((fieldSub (fieldMul s (fieldSub px rx)) py) *
        (fieldMul jz H * fieldMul jz H * fieldMul jz H)) % FIELD_P
    have hY3 :
        (fieldSub (fieldMul R (fieldSub (fieldMul jx (fieldMul H H)) X3))
          (fieldMul jy (fieldMul H (fieldMul H H)))) % FIELD_P =
        ((fieldSub (fieldMul s (fieldSub px rx)) py) * (nz0 * nz0 * nz0)) % FIELD_P := by
      simp only [fieldSub_eq_emod, fieldMul_eq_emod, Int.emod_emod,
        mod_norm_sub, mod_norm_sub_r, mod_norm_mul, mod_norm_mul_r]
      have hSubUX : (jx * (H * H) - X3) % FIELD_P = ((px - rx) * (nz0 * nz0)) % FIELD_P := by
        rw [Int.sub_emod, hU1H2, hX3, ← Int.sub_emod, Int.sub_mul]
      have hJyH3 : (jy * (H * (H * H))) % FIELD_P = (py * (nz0 * nz0 * nz0)) % FIELD_P := by
        rw [Int.mul_emod jy _, hY, hH3]; simp only [mod_norm_mul, mod_norm_mul_r]
        congr 1; simp only [nz0]; ac_rfl
      rw [Int.sub_emod, Int.mul_emod R _, hR, hSubUX, hJyH3]
      simp only [mod_norm_mul, mod_norm_mul_r, mod_norm_sub, mod_norm_sub_r]
      congr 1; simp only [Int.sub_mul, Int.mul_sub]
      have p1 : s * nz0 * (px * (nz0 * nz0)) = s * px * (nz0 * nz0 * nz0) := by ac_rfl
      have p2 : s * nz0 * (rx * (nz0 * nz0)) = s * rx * (nz0 * nz0 * nz0) := by ac_rfl
      rw [p1, p2]
    rw [hY3]; symm
    rw [Int.mul_emod _ (fieldMul jz H * _ * _),
        Int.mul_emod (fieldMul jz H * _),
        Int.mul_emod (fieldMul jz H) (fieldMul jz H), hZ3]
    simp only [mod_norm_mul, mod_norm_mul_r]

private theorem jacRepresents_mod {jx jy jz px py : Int}
    (h : JacRepresents jx jy jz px py) :
    JacRepresents (fieldMod jx) (fieldMod jy) (fieldMod jz) px py := by
  rcases h with ⟨hz, hx, hy⟩
  refine ⟨?_, ?_, ?_⟩
  · rw [fieldMod_eq_emod, Int.emod_emod]; exact hz
  · rw [fieldMod_eq_emod, fieldMod_eq_emod, Int.emod_emod, hx]
    exact (mod_norm_mul2 px jz jz).symm
  · rw [fieldMod_eq_emod, fieldMod_eq_emod, Int.emod_emod, hy]
    have hAssoc : py * (jz * jz * jz) = py * (jz * (jz * jz)) := by ac_rfl
    have hAssoc2 : py * (jz % FIELD_P * (jz % FIELD_P) * (jz % FIELD_P)) =
        py * (jz % FIELD_P * (jz % FIELD_P * (jz % FIELD_P))) := by ac_rfl
    rw [hAssoc, hAssoc2]
    exact (mod_norm_mul3 py jz jz jz).symm

/-- **Exact Soundness of `jacobianAddOrDouble` (all 3 cases at `bit = 0`!):**
1. If `px ≠ ax`: represents `affineAdd px py ax ay` (chord addition).
2. If `px = ax ∧ py = ay`: represents `affineDouble px py` (doubling).
3. If `px = ax ∧ py ≠ ay`: returns `Z3 = 0` so `jacobianToAffine` produces `(0, 0) = affineAdd px py ax ay`! -/
theorem jacobianAddOrDouble_spec (hp : FieldPPrime) {jx jy jz px py ax ay : Int}
    (hP : OnCurve px py) (hA : OnCurve ax ay)
    (hRep : JacRepresents jx jy jz px py) :
    let (nx, ny, nz) := jacobianAddOrDouble jx jy jz ax ay
    jacobianToAffine nx ny nz = affineAdd px py ax ay := by
  have hPyNe : py ≠ 0 := onCurve_y_ne_zero hp hP
  have hAyNe : ay ≠ 0 := onCurve_y_ne_zero hp hA
  have ⟨hzNe, hX, hY⟩ := hRep
  have hHMod : (fieldSub (fieldMul ax (fieldMul jz jz)) jx) % FIELD_P =
      ((ax - px) * (jz * jz)) % FIELD_P := by
    simp only [fieldSub_eq_emod, fieldMul_eq_emod, mod_norm_sub, mod_norm_mul_r]
    rw [Int.emod_emod, Int.sub_emod, hX, ← Int.sub_emod, Int.sub_mul]
  have hRMod : (fieldSub (fieldMul ay (fieldMul jz (fieldMul jz jz))) jy) % FIELD_P =
      ((ay - py) * (jz * jz * jz)) % FIELD_P := by
    simp only [fieldSub_eq_emod, fieldMul_eq_emod, mod_norm_sub, mod_norm_mul_r]
    rw [Int.emod_emod, Int.sub_emod, hY, ← Int.sub_emod]
    have : ay * (jz * (jz * jz)) - py * (jz * jz * jz) = (ay - py) * (jz * jz * jz) := by
      rw [Int.sub_mul]; congr 1 <;> ac_rfl
    rw [this]
  have hHZeroIff : fieldSub (fieldMul ax (fieldMul jz jz)) jx = 0 ↔ px = ax := by
    have hB := fieldMod_bounds (fieldMul ax (fieldMul jz jz) - jx)
    have hM : fieldSub (fieldMul ax (fieldMul jz jz)) jx % FIELD_P =
        fieldSub (fieldMul ax (fieldMul jz jz)) jx := Int.emod_eq_of_lt hB.1 hB.2
    rw [← hM, hHMod]
    constructor
    · intro h0
      rcases (mod_mul_eq_zero_iff hp (ax - px) (jz * jz)).mp h0 with hD | hZ2
      · have hEq := (mod_eq_iff_sub_mod_zero ax px).mpr hD
        rw [Int.emod_eq_of_lt hA.1 hA.2.1, Int.emod_eq_of_lt hP.1 hP.2.1] at hEq
        exact hEq.symm
      · exfalso; rcases (mod_mul_eq_zero_iff hp jz jz).mp hZ2 with h | h <;> exact hzNe h
    · intro hEq; subst hEq; simp
  have hRZeroIff : fieldSub (fieldMul ay (fieldMul jz (fieldMul jz jz))) jy = 0 ↔ py = ay := by
    have hB := fieldMod_bounds (fieldMul ay (fieldMul jz (fieldMul jz jz)) - jy)
    have hM : fieldSub (fieldMul ay (fieldMul jz (fieldMul jz jz))) jy % FIELD_P =
        fieldSub (fieldMul ay (fieldMul jz (fieldMul jz jz))) jy := Int.emod_eq_of_lt hB.1 hB.2
    rw [← hM, hRMod]
    constructor
    · intro h0
      rcases (mod_mul_eq_zero_iff hp (ay - py) (jz * jz * jz)).mp h0 with hD | hZ3
      · have hEq := (mod_eq_iff_sub_mod_zero ay py).mpr hD
        rw [Int.emod_eq_of_lt hA.2.2.1 hA.2.2.2.1, Int.emod_eq_of_lt hP.2.2.1 hP.2.2.2.1] at hEq
        exact hEq.symm
      · exfalso
        rcases (mod_mul_eq_zero_iff hp (jz * jz) jz).mp hZ3 with hZ2 | hZ1
        · rcases (mod_mul_eq_zero_iff hp jz jz).mp hZ2 with h | h <;> exact hzNe h
        · exact hzNe hZ1
    · intro hEq; subst hEq; simp
  dsimp only [jacobianAddOrDouble]
  have hModSel0 : ∀ a d : Int, fieldAdd a (fieldMul (fieldSub d a) 0) = fieldMod a := by
    intro a d; rw [fieldMul_zero_right, fieldAdd_zero_right]
  have hModSel1 : ∀ a d : Int, fieldAdd a (fieldMul (fieldSub d a) 1) = fieldMod d := by
    intro a d; rw [fieldMul_one_right_gl]
    have hSubM : fieldMod (fieldSub d a) = fieldSub d a := fieldMod_idem _
    rw [hSubM, fieldAdd_sub_cancel]
  by_cases hXeq : px = ax
  · by_cases hYeq : py = ay
    · have hH0 : fieldSub (fieldMul ax (fieldMul jz jz)) jx = 0 := hHZeroIff.mpr hXeq
      have hR0 : fieldSub (fieldMul ay (fieldMul jz (fieldMul jz jz))) jy = 0 := hRZeroIff.mpr hYeq
      simp only [hH0, hR0, decide_true, Bool.true_and, ↓reduceIte, hModSel1]
      have hDRep := jacobianDouble_represents hp hP hRep
      have hDC := affineDouble_onCurve hp hP
      have hDRepMod := jacRepresents_mod hDRep
      have hEqAff : jacobianToAffine (fieldMod (jacobianDouble jx jy jz).1)
          (fieldMod (jacobianDouble jx jy jz).2.1) (fieldMod (jacobianDouble jx jy jz).2.2) =
          affineDouble px py :=
        jacobianToAffine_of_represents hp ⟨hDC.1, hDC.2.1⟩ ⟨hDC.2.2.1, hDC.2.2.2.1⟩ hDRepMod
      change jacobianToAffine (fieldMod (jacobianDouble jx jy jz).1)
        (fieldMod (jacobianDouble jx jy jz).2.1) (fieldMod (jacobianDouble jx jy jz).2.2) =
        affineAdd px py ax ay
      rw [hEqAff]
      unfold affineAdd
      have hPxm : fieldMod px = px := fieldMod_of_bounds hP.1 hP.2.1
      have hPym : fieldMod py = py := fieldMod_of_bounds hP.2.2.1 hP.2.2.2.1
      subst hXeq; subst hYeq
      simp [hPyNe, hPxm, hPym]
    · have hH0 : fieldSub (fieldMul ax (fieldMul jz jz)) jx = 0 := hHZeroIff.mpr hXeq
      have hRne : fieldSub (fieldMul ay (fieldMul jz (fieldMul jz jz))) jy ≠ 0 :=
        fun h => hYeq (hRZeroIff.mp h)
      simp only [hH0, hRne, decide_true, decide_false, Bool.true_and, Bool.false_eq_true,
        ↓reduceIte, hModSel0]
      have hZ3 : (jacobianAddAffine jx jy jz ax ay).2.2 = 0 := by
        unfold jacobianAddAffine; dsimp only; rw [hH0, fieldMul_zero_right]
      change jacobianToAffine (fieldMod (jacobianAddAffine jx jy jz ax ay).1)
        (fieldMod (jacobianAddAffine jx jy jz ax ay).2.1)
        (fieldMod (jacobianAddAffine jx jy jz ax ay).2.2) = affineAdd px py ax ay
      rw [hZ3, fieldMod_zero]
      unfold jacobianToAffine affineAdd
      have hPxm : fieldMod px = px := fieldMod_of_bounds hP.1 hP.2.1
      have hPym : fieldMod py = py := fieldMod_of_bounds hP.2.2.1 hP.2.2.2.1
      have hAym : fieldMod ay = ay := fieldMod_of_bounds hA.2.2.1 hA.2.2.2.1
      simp [fieldInv_zero, fieldMul_zero_right, hPyNe, hAyNe, hXeq, hYeq, hPym, hAym]
  · have hHne : fieldSub (fieldMul ax (fieldMul jz jz)) jx ≠ 0 :=
      fun h => hXeq (hHZeroIff.mp h)
    simp only [hHne, decide_false, Bool.false_and, Bool.false_eq_true, ↓reduceIte, hModSel0]
    have hARep := jacobianAddAffine_represents hp hP hA hXeq hRep
    have hAC := affineAdd_onCurveOrInf hp (Or.inr hP) (Or.inr hA)
    have hARepMod := jacRepresents_mod hARep
    have hB1 : 0 ≤ (affineAdd px py ax ay).1 ∧ (affineAdd px py ax ay).1 < FIELD_P := by
      rcases hAC with ⟨h1, _⟩ | hC
      · rw [h1]; exact ⟨Int.le_refl 0, fieldP_pos⟩
      · exact ⟨hC.1, hC.2.1⟩
    have hB2 : 0 ≤ (affineAdd px py ax ay).2 ∧ (affineAdd px py ax ay).2 < FIELD_P := by
      rcases hAC with ⟨_, h2⟩ | hC
      · rw [h2]; exact ⟨Int.le_refl 0, fieldP_pos⟩
      · exact ⟨hC.2.2.1, hC.2.2.2.1⟩
    exact jacobianToAffine_of_represents hp hB1 hB2 hARepMod

/-! ## 7. Pure Mathematical Scalar Multiplication & 257-Step `ecMul` Verification -/

/-- Mathematical repeated-addition scalar multiplication on `E(F_p) ∪ {(0, 0)}`. -/
def affineScalarMul (px py : Int) : Nat → Int × Int
  | 0 => (0, 0)
  | n + 1 =>
      let (rx, ry) := affineScalarMul px py n
      affineAdd rx ry px py

/-- **Pure Textbook Elliptic-Curve Mathematical Hypotheses (`Secp256k1CurveMath`):**
Contains ZERO implementation assumptions about Rúnar's `ecMul`, `ecAddDirect`,
`jacobianDouble`, `jacobianAddAffine`, `jacobianAddOrDouble`, `k' = kr + 3n`, or
257-step binary double-and-add! -/
structure Secp256k1CurveMath : Prop where
  pPrime   : FieldPPrime
  nPrime   : CurveNPrime
  addAssoc : ∀ P Q R : Int × Int, OnCurveOrInf P → OnCurveOrInf Q → OnCurveOrInf R →
    affineAdd (affineAdd P.1 P.2 Q.1 Q.2).1 (affineAdd P.1 P.2 Q.1 Q.2).2 R.1 R.2 =
    affineAdd P.1 P.2 (affineAdd Q.1 Q.2 R.1 R.2).1 (affineAdd Q.1 Q.2 R.1 R.2).2
  orderN   : ∀ px py : Int, OnCurve px py →
    affineScalarMul px py CURVE_N.toNat = (0, 0)

private theorem affineScalarMul_onCurveOrInf (hp : FieldPPrime) {px py : Int}
    (hP : OnCurve px py) : ∀ n : Nat, OnCurveOrInf (affineScalarMul px py n)
  | 0 => Or.inl ⟨rfl, rfl⟩
  | n + 1 => affineAdd_onCurveOrInf hp (affineScalarMul_onCurveOrInf hp hP n) (Or.inr hP)

private theorem affineAdd_zero_left (Q : Int × Int) : affineAdd 0 0 Q.1 Q.2 = Q := by
  unfold affineAdd; simp

private theorem affineAdd_zero_right (hp : FieldPPrime) {P : Int × Int} (hP : OnCurveOrInf P) :
    affineAdd P.1 P.2 0 0 = P := by
  rcases hP with ⟨h1, h2⟩ | hC
  · unfold affineAdd; simp [h1, h2]; exact Prod.ext h1.symm h2.symm
  · have hNe : P.2 ≠ 0 := onCurve_y_ne_zero hp hC
    unfold affineAdd; simp [hNe]

private theorem affineScalarMul_one (px py : Int) :
    affineScalarMul px py 1 = (px, py) := by
  simp [affineScalarMul, affineAdd]

private theorem affineScalarMul_add (hM : Secp256k1CurveMath) {px py : Int}
    (hP : OnCurve px py) (a : Nat) :
    ∀ b : Nat,
      affineAdd (affineScalarMul px py a).1 (affineScalarMul px py a).2
                (affineScalarMul px py b).1 (affineScalarMul px py b).2 =
      affineScalarMul px py (a + b)
  | 0 => by
      simp only [affineScalarMul, Nat.add_zero]
      exact affineAdd_zero_right hM.pPrime (affineScalarMul_onCurveOrInf hM.pPrime hP a)
  | b + 1 => by
      simp only [affineScalarMul]
      rw [← hM.addAssoc
            (affineScalarMul px py a) (affineScalarMul px py b) (px, py)
            (affineScalarMul_onCurveOrInf hM.pPrime hP a)
            (affineScalarMul_onCurveOrInf hM.pPrime hP b)
            (Or.inr hP)]
      rw [affineScalarMul_add hM hP a b]
      rfl

private theorem affineScalarMul_mul (hM : Secp256k1CurveMath) {px py : Int}
    (hP : OnCurve px py) (a : Nat) :
    ∀ b : Nat,
      affineScalarMul (affineScalarMul px py a).1 (affineScalarMul px py a).2 b =
      affineScalarMul px py (a * b)
  | 0 => by simp [affineScalarMul]
  | b + 1 => by
      simp only [affineScalarMul]
      rw [affineScalarMul_mul hM hP a b, affineScalarMul_add hM hP (a * b) a, Nat.mul_succ]

private theorem affineScalarMul_mod_n (hM : Secp256k1CurveMath) {px py : Int}
    (hP : OnCurve px py) (k : Nat) :
    affineScalarMul px py k = affineScalarMul px py (k % CURVE_N.toNat) := by
  let n := CURVE_N.toNat
  have hDiv : k = n * (k / n) + k % n := (Nat.div_add_mod k n).symm
  have hEq : affineScalarMul px py k = affineScalarMul px py (n * (k / n) + k % n) :=
    congrArg (affineScalarMul px py) hDiv
  rw [hEq, ← affineScalarMul_add hM hP (n * (k / n)) (k % n)]
  have hZero : affineScalarMul px py (n * (k / n)) = (0, 0) := by
    rw [← affineScalarMul_mul hM hP n (k / n)]
    rw [hM.orderN px py hP]
    induction (k / n) with
    | zero => rfl
    | succ q ih => simp [affineScalarMul, ih, affineAdd]
  rw [hZero, affineAdd_zero_left]

private theorem affineScalarMul_ne_zero_of_lt_n (hM : Secp256k1CurveMath) {px py : Int}
    (hP : OnCurve px py) {m : Nat} (hm0 : 0 < m) (hmn : m < CURVE_N.toNat) :
    affineScalarMul px py m ≠ (0, 0) := by
  intro hZero
  let n := CURVE_N.toNat
  have hGcd1 : Nat.gcd m n = 1 := by
    have hDvdN : Nat.gcd m n ∣ n := Nat.gcd_dvd_right m n
    have hDvdM : Nat.gcd m n ∣ m := Nat.gcd_dvd_left m n
    have hPos : 0 < Nat.gcd m n := Nat.gcd_pos_of_pos_left n hm0
    have hLe : Nat.gcd m n ≤ m := Nat.le_of_dvd hm0 hDvdM
    by_cases h1 : Nat.gcd m n = 1
    · exact h1
    · exfalso; exact hM.nPrime (Nat.gcd m n) (by omega) (by omega) hDvdN
  have hEuclid : ∀ (fuel a b : Nat), a + b < fuel →
      affineScalarMul px py a = (0, 0) →
      affineScalarMul px py b = (0, 0) →
      affineScalarMul px py (Nat.gcd a b) = (0, 0) := by
    intro fuel
    induction fuel with
    | zero => intro _ _ h; omega
    | succ f ih =>
        intro a b hLt ha hb
        cases a with
        | zero => simpa [Nat.gcd_zero_left] using hb
        | succ a' =>
            cases b with
            | zero => simpa [Nat.gcd_zero_right] using ha
            | succ b' =>
                by_cases hLeAB : a' + 1 ≤ b' + 1
                · have hMod : affineScalarMul px py ((b' + 1) % (a' + 1)) = (0, 0) := by
                    have hEq : b' + 1 = (a' + 1) * ((b' + 1) / (a' + 1)) + (b' + 1) % (a' + 1) :=
                      (Nat.div_add_mod (b' + 1) (a' + 1)).symm
                    have hMult : affineScalarMul px py ((a' + 1) * ((b' + 1) / (a' + 1))) = (0, 0) := by
                      rw [← affineScalarMul_mul hM hP (a' + 1) ((b' + 1) / (a' + 1)), ha]
                      induction ((b' + 1) / (a' + 1)) with
                      | zero => rfl
                      | succ q ihq => simp [affineScalarMul, ihq, affineAdd]
                    have hRewrite : affineScalarMul px py (b' + 1) =
                        affineScalarMul px py ((a' + 1) * ((b' + 1) / (a' + 1)) + (b' + 1) % (a' + 1)) :=
                      congrArg (affineScalarMul px py) hEq
                    rw [hRewrite, ← affineScalarMul_add hM hP, hMult, affineAdd_zero_left] at hb
                    exact hb
                  rw [Nat.gcd_rec (a' + 1) (b' + 1)]
                  have hModLt : (b' + 1) % (a' + 1) < a' + 1 := Nat.mod_lt _ (by omega)
                  exact ih ((b' + 1) % (a' + 1)) (a' + 1) (by omega) hMod ha
                · have hMod : affineScalarMul px py ((a' + 1) % (b' + 1)) = (0, 0) := by
                    have hEq : a' + 1 = (b' + 1) * ((a' + 1) / (b' + 1)) + (a' + 1) % (b' + 1) :=
                      (Nat.div_add_mod (a' + 1) (b' + 1)).symm
                    have hMult : affineScalarMul px py ((b' + 1) * ((a' + 1) / (b' + 1))) = (0, 0) := by
                      rw [← affineScalarMul_mul hM hP (b' + 1) ((a' + 1) / (b' + 1)), hb]
                      induction ((a' + 1) / (b' + 1)) with
                      | zero => rfl
                      | succ q ihq => simp [affineScalarMul, ihq, affineAdd]
                    have hRewrite : affineScalarMul px py (a' + 1) =
                        affineScalarMul px py ((b' + 1) * ((a' + 1) / (b' + 1)) + (a' + 1) % (b' + 1)) :=
                      congrArg (affineScalarMul px py) hEq
                    rw [hRewrite, ← affineScalarMul_add hM hP, hMult, affineAdd_zero_left] at ha
                    exact ha
                  rw [Nat.gcd_comm, Nat.gcd_rec (b' + 1) (a' + 1)]
                  have hModLt : (a' + 1) % (b' + 1) < b' + 1 := Nat.mod_lt _ (by omega)
                  exact ih ((a' + 1) % (b' + 1)) (b' + 1) (by omega) hMod hb
  have hOne : affineScalarMul px py 1 = (0, 0) := by
    rw [← hGcd1]
    exact hEuclid (m + n + 1) m n (by omega) hZero (hM.orderN px py hP)
  rw [affineScalarMul_one] at hOne
  have hPy0 : py = 0 := congrArg Prod.snd hOne
  exact onCurve_y_ne_zero hM.pPrime hP hPy0

private theorem affineScalarMul_onCurve_of_ndvd (hM : Secp256k1CurveMath) {px py : Int}
    (hP : OnCurve px py) {m : Nat} (hMod : m % CURVE_N.toNat ≠ 0) :
    OnCurve (affineScalarMul px py m).1 (affineScalarMul px py m).2 := by
  have hO := affineScalarMul_onCurveOrInf hM.pPrime hP m
  rcases hO with ⟨h1, h2⟩ | hC
  · exfalso
    have hZ : affineScalarMul px py (m % CURVE_N.toNat) = (0, 0) := by
      rw [← affineScalarMul_mod_n hM hP m]; exact Prod.ext h1 h2
    have hN : 0 < CURVE_N.toNat := by unfold CURVE_N; omega
    exact affineScalarMul_ne_zero_of_lt_n hM hP (by omega) (Nat.mod_lt m hN) hZ
  · exact hC

private theorem affineScalarMul_x_ne_of_not_pm1 (hM : Secp256k1CurveMath) {px py : Int}
    (hP : OnCurve px py) {m : Nat}
    (hNot0 : m % CURVE_N.toNat ≠ 0)
    (hNot1 : m % CURVE_N.toNat ≠ 1)
    (hNotM1 : m % CURVE_N.toNat ≠ CURVE_N.toNat - 1) :
    (affineScalarMul px py m).1 ≠ px := by
  intro hXeq
  let P := affineScalarMul px py m
  have hCP : OnCurve P.1 P.2 := affineScalarMul_onCurve_of_ndvd hM hP hNot0
  have hSq : (P.2 * P.2) % FIELD_P = (py * py) % FIELD_P := by
    have h1 := hCP.2.2.2.2
    have h2 := hP.2.2.2.2
    rw [show P.1 = px from hXeq] at h1
    simpa [fieldMul_eq_emod] using h1.trans h2.symm
  have hProd : ((P.2 - py) * (P.2 + py)) % FIELD_P = 0 := by
    have : (P.2 - py) * (P.2 + py) = P.2 * P.2 - py * py := by
      simp only [Int.sub_mul, Int.mul_add]
      have : py * P.2 = P.2 * py := Int.mul_comm _ _
      omega
    rw [this]
    exact (mod_eq_iff_sub_mod_zero _ _).mp hSq
  rcases (mod_mul_eq_zero_iff hM.pPrime (P.2 - py) (P.2 + py)).mp hProd with hEqY | hNegY
  · have hYeq : P.2 = py := by
      have h := (mod_eq_iff_sub_mod_zero P.2 py).mpr hEqY
      rw [Int.emod_eq_of_lt hCP.2.2.1 hCP.2.2.2.1, Int.emod_eq_of_lt hP.2.2.1 hP.2.2.2.1] at h
      exact h
    have hPEq : affineScalarMul px py (m % CURVE_N.toNat) = (px, py) := by
      rw [← affineScalarMul_mod_n hM hP m]; exact Prod.ext hXeq hYeq
    let r := m % CURVE_N.toNat
    have hrLt : r < CURVE_N.toNat := Nat.mod_lt m (by unfold CURVE_N; omega)
    have hSum : affineScalarMul px py (r + (CURVE_N.toNat - 1)) = (0, 0) := by
      rw [← affineScalarMul_add hM hP r (CURVE_N.toNat - 1), hPEq]
      have h1 : affineAdd px py (affineScalarMul px py (CURVE_N.toNat - 1)).1
          (affineScalarMul px py (CURVE_N.toNat - 1)).2 = affineScalarMul px py (1 + (CURVE_N.toNat - 1)) := by
        simpa [affineScalarMul_one] using affineScalarMul_add hM hP 1 (CURVE_N.toNat - 1)
      rw [h1]
      have hEqN : 1 + (CURVE_N.toNat - 1) = CURVE_N.toNat := by unfold CURVE_N; omega
      rw [hEqN, hM.orderN px py hP]
    rw [affineScalarMul_mod_n hM hP] at hSum
    have hModR : (r + (CURVE_N.toNat - 1)) % CURVE_N.toNat = r - 1 := by
      have : r + (CURVE_N.toNat - 1) = (r - 1) + CURVE_N.toNat := by omega
      rw [this, Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
    rw [hModR] at hSum
    exact affineScalarMul_ne_zero_of_lt_n hM hP (by omega) (by omega) hSum
  · have hYne : P.2 ≠ py := by
      intro hEq; rw [hEq] at hNegY
      have h2py : (py * 2) % FIELD_P = 0 := by
        have : py + py = py * 2 := by omega
        rw [← this]; exact hNegY
      rcases (mod_mul_eq_zero_iff hM.pPrime py 2).mp h2py with hY0 | h2
      · rw [Int.emod_eq_of_lt hP.2.2.1 hP.2.2.2.1] at hY0
        exact onCurve_y_ne_zero hM.pPrime hP hY0
      · exact two_mod_ne_zero h2
    have hZero : affineScalarMul px py (m + 1) = (0, 0) := by
      simp only [affineScalarMul]
      unfold affineAdd
      have hP1Ne : P.2 ≠ 0 := onCurve_y_ne_zero hM.pPrime hCP
      have hPyNe : py ≠ 0 := onCurve_y_ne_zero hM.pPrime hP
      have hXm1 : fieldMod P.1 = P.1 := fieldMod_of_bounds hCP.1 hCP.2.1
      have hYm1 : fieldMod P.2 = P.2 := fieldMod_of_bounds hCP.2.2.1 hCP.2.2.2.1
      have hXm2 : fieldMod px = px := fieldMod_of_bounds hP.1 hP.2.1
      have hYm2 : fieldMod py = py := fieldMod_of_bounds hP.2.2.1 hP.2.2.2.1
      simp [P, hP1Ne, hPyNe, hYm1, hXm2, hYm2, hXeq, hYne]
    rw [affineScalarMul_mod_n hM hP] at hZero
    have hModR : (m + 1) % CURVE_N.toNat = m % CURVE_N.toNat + 1 := by
      rw [Nat.add_mod]
      have h1 : 1 % CURVE_N.toNat = 1 := Nat.mod_eq_of_lt (by unfold CURVE_N; omega)
      rw [h1, Nat.mod_eq_of_lt (by have := Nat.mod_lt m (show 0 < CURVE_N.toNat by unfold CURVE_N; omega); omega)]
    rw [hModR] at hZero
    have hN : 0 < CURVE_N.toNat := by unfold CURVE_N; omega
    exact affineScalarMul_ne_zero_of_lt_n hM hP (by omega) (by have := Nat.mod_lt m hN; omega) hZero

private theorem ecMulIterLoopSpec_invariant (hM : Secp256k1CurveMath) {px py : Int}
    (hP : OnCurve px py) (k' : Nat)
    (hLo : 3 * CURVE_N.toNat ≤ k') (hHi : k' < 4 * CURVE_N.toNat) :
    ∀ (bit : Nat) (jx jy jz : Int),
      1 ≤ bit → bit ≤ 256 →
      (let pref := k' / 2 ^ (bit + 1)
       0 < pref ∧ pref < CURVE_N.toNat ∧
       JacRepresents jx jy jz (affineScalarMul px py pref).1 (affineScalarMul px py pref).2) →
      (let (fx, fy, fz) := ecMulIterLoopSpec (k' : Int) px py bit (jx, jy, jz)
       jacobianToAffine fx fy fz = affineScalarMul px py (k' % CURVE_N.toNat)) := by
  intro bit
  induction bit with
  | zero => intro _ _ _ h1; omega
  | succ b ih =>
      intro jx jy jz _ hLe hPre
      rcases hPre with ⟨hPrefPos, hPrefLt, hRep⟩
      let pref := k' / 2 ^ (b + 2)
      let bitVal := (k' / 2 ^ (b + 1)) % 2
      have hPrefStep : k' / 2 ^ (b + 1) = 2 * pref + bitVal := by
        have hDiv : k' / 2 ^ (b + 2) = (k' / 2 ^ (b + 1)) / 2 := by
          rw [Nat.pow_succ, ← Nat.div_div_eq_div_mul]
        change k' / 2 ^ (b + 1) = 2 * (k' / 2 ^ (b + 2)) + (k' / 2 ^ (b + 1)) % 2
        rw [hDiv]
        have := Nat.div_add_mod (k' / 2 ^ (b + 1)) 2
        omega
      have hPrefC : OnCurve (affineScalarMul px py pref).1 (affineScalarMul px py pref).2 :=
        affineScalarMul_onCurve_of_ndvd hM hP (by rw [Nat.mod_eq_of_lt hPrefLt]; omega)
      have hDblEq : affineDouble (affineScalarMul px py pref).1 (affineScalarMul px py pref).2 =
          affineScalarMul px py (2 * pref) := by
        have hAdd := affineScalarMul_add hM hP pref pref
        have h2 : pref + pref = 2 * pref := by omega
        rw [h2] at hAdd
        have hNeY := onCurve_y_ne_zero hM.pPrime hPrefC
        have hXm := fieldMod_of_bounds hPrefC.1 hPrefC.2.1
        have hYm := fieldMod_of_bounds hPrefC.2.2.1 hPrefC.2.2.2.1
        rw [← hAdd]; unfold affineAdd; simp [hNeY, hXm, hYm]
      have hDblRep : JacRepresents (jacobianDouble jx jy jz).1 (jacobianDouble jx jy jz).2.1
          (jacobianDouble jx jy jz).2.2
          (affineScalarMul px py (2 * pref)).1 (affineScalarMul px py (2 * pref)).2 := by
        rw [← hDblEq]; exact jacobianDouble_represents hM.pPrime hPrefC hRep
      have hIntBit : (((k' : Int) / (2 ^ (b + 1) : Int)) % 2 ≠ 0) ↔ bitVal = 1 := by
        have hCast : ((k' : Int) / (2 ^ (b + 1) : Int)) % 2 = ((bitVal : Nat) : Int) := by
          simp only [bitVal]
          have hP2 : ((2 ^ (b + 1) : Nat) : Int) = (2 : Int) ^ (b + 1) := by simp
          rw [← hP2, ← Int.natCast_ediv]
          exact (Int.natCast_emod (k' / 2 ^ (b + 1)) 2).symm
        rw [hCast]
        have hLt2 : bitVal < 2 := Nat.mod_lt _ (by omega)
        omega
      cases b with
      | zero =>
          have hPrefLo : (3 * CURVE_N.toNat) / 4 ≤ pref := Nat.div_le_div_right hLo
          have hPrefHi : pref < CURVE_N.toNat := hPrefLt
          have h2Mod : (2 * pref) % CURVE_N.toNat = 2 * pref - CURVE_N.toNat := by
            have hGe : CURVE_N.toNat ≤ 2 * pref := by unfold CURVE_N at hPrefLo ⊢; omega
            have hLt : 2 * pref < 2 * CURVE_N.toNat := by omega
            have hE : 2 * pref = (2 * pref - CURVE_N.toNat) + CURVE_N.toNat := by omega
            conv => lhs; rw [hE]
            rw [Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
          have h2Not0 : (2 * pref) % CURVE_N.toNat ≠ 0 := by rw [h2Mod]; unfold CURVE_N at hPrefLo ⊢; omega
          have h2Not1 : (2 * pref) % CURVE_N.toNat ≠ 1 := by rw [h2Mod]; unfold CURVE_N at hPrefLo ⊢; omega
          have h2NotM1 : (2 * pref) % CURVE_N.toNat ≠ CURVE_N.toNat - 1 := by
            rw [h2Mod]; unfold CURVE_N at hPrefLo hPrefHi ⊢; omega
          let m1 := ecMulIterSpec (k' : Int) px py 1 jx jy jz
          have hM1Rep : JacRepresents m1.1 m1.2.1 m1.2.2
              (affineScalarMul px py (k' / 2)).1 (affineScalarMul px py (k' / 2)).2 := by
            have hEq1 : k' / 2 = 2 * pref + bitVal := by simpa using hPrefStep
            rw [hEq1]
            unfold m1 ecMulIterSpec
            dsimp only
            split
            · rename_i hBit1
              have hb1 : bitVal = 1 := hIntBit.mp hBit1
              rw [hb1]
              have h2C := affineScalarMul_onCurve_of_ndvd hM hP h2Not0
              have hXne := affineScalarMul_x_ne_of_not_pm1 hM hP h2Not0 h2Not1 h2NotM1
              have hAddRep := jacobianAddAffine_represents hM.pPrime h2C hP hXne hDblRep
              simpa [affineScalarMul] using hAddRep
            · rename_i hBit0
              have hb0 : bitVal = 0 := by
                have hLt2 : bitVal < 2 := Nat.mod_lt _ (by omega)
                have hNe1 : bitVal ≠ 1 := fun h => hBit0 (hIntBit.mpr h)
                omega
              rw [hb0, Nat.add_zero]
              exact hDblRep
          have hHalfNot0 : (k' / 2) % CURVE_N.toNat ≠ 0 := by
            have hLo2 : (3 * CURVE_N.toNat) / 2 ≤ k' / 2 := Nat.div_le_div_right hLo
            have hHi2 : k' / 2 < 2 * CURVE_N.toNat := by omega
            have hMod2 : (k' / 2) % CURVE_N.toNat = k' / 2 - CURVE_N.toNat := by
              have hE : k' / 2 = (k' / 2 - CURVE_N.toNat) + CURVE_N.toNat := by unfold CURVE_N at hLo2 ⊢; omega
              conv => lhs; rw [hE]
              rw [Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
            rw [hMod2]; unfold CURVE_N at hLo2 ⊢; omega
          have hHalfC := affineScalarMul_onCurve_of_ndvd hM hP hHalfNot0
          have hDblHalfEq : affineDouble (affineScalarMul px py (k' / 2)).1
              (affineScalarMul px py (k' / 2)).2 = affineScalarMul px py (2 * (k' / 2)) := by
            have hAdd := affineScalarMul_add hM hP (k' / 2) (k' / 2)
            have h2 : k' / 2 + k' / 2 = 2 * (k' / 2) := by omega
            rw [h2] at hAdd
            have hNeY := onCurve_y_ne_zero hM.pPrime hHalfC
            have hXm := fieldMod_of_bounds hHalfC.1 hHalfC.2.1
            have hYm := fieldMod_of_bounds hHalfC.2.2.1 hHalfC.2.2.2.1
            rw [← hAdd]; unfold affineAdd; simp [hNeY, hXm, hYm]
          have hDblHalfRep : JacRepresents (jacobianDouble m1.1 m1.2.1 m1.2.2).1
              (jacobianDouble m1.1 m1.2.1 m1.2.2).2.1 (jacobianDouble m1.1 m1.2.1 m1.2.2).2.2
              (affineScalarMul px py (2 * (k' / 2))).1 (affineScalarMul px py (2 * (k' / 2))).2 := by
            rw [← hDblHalfEq]
            exact jacobianDouble_represents hM.pPrime hHalfC hM1Rep
          have h2HalfNot0 : (2 * (k' / 2)) % CURVE_N.toNat ≠ 0 := by
            have hNodd : CURVE_N.toNat % 2 = 1 := by unfold CURVE_N; decide +kernel
            intro h0
            obtain ⟨q, hq⟩ := Nat.dvd_of_mod_eq_zero h0
            have hLo3 : 3 * CURVE_N.toNat - 1 ≤ 2 * (k' / 2) := by omega
            have hHi3 : 2 * (k' / 2) < 4 * CURVE_N.toNat := by omega
            have hNgt : 2 < CURVE_N.toNat := by unfold CURVE_N; omega
            have hqGe3 : 3 ≤ q := by
              cases Nat.lt_or_ge q 3 with
              | inl hLt =>
                  have hqLe2 : q ≤ 2 := by omega
                  have hMul : CURVE_N.toNat * q ≤ CURVE_N.toNat * 2 := Nat.mul_le_mul_left _ hqLe2
                  omega
              | inr hGe => exact hGe
            have hqLt4 : q < 4 := by
              cases Nat.lt_or_ge q 4 with
              | inl hLt => exact hLt
              | inr hGe =>
                  have hMul : CURVE_N.toNat * 4 ≤ CURVE_N.toNat * q := Nat.mul_le_mul_left _ hGe
                  omega
            have hq3 : q = 3 := by omega
            subst hq3
            omega
          have h2HalfC := affineScalarMul_onCurve_of_ndvd hM hP h2HalfNot0
          change (let (fx, fy, fz) := ecMulIterSpec (k' : Int) px py 0 m1.1 m1.2.1 m1.2.2
                  jacobianToAffine fx fy fz = affineScalarMul px py (k' % CURVE_N.toNat))
          unfold ecMulIterSpec
          dsimp only
          have hBit0Iff : (((k' : Int) / (2 ^ 0 : Int)) % 2 ≠ 0) ↔ k' % 2 = 1 := by
            simp only [Int.pow_zero, Int.ediv_one]
            have hCast : (k' : Int) % 2 = ((k' % 2 : Nat) : Int) := (Int.natCast_emod k' 2).symm
            rw [hCast]; have := Nat.mod_lt k' (show 0 < 2 by omega); omega
          split
          · rename_i hOdd
            have hkOdd : k' % 2 = 1 := hBit0Iff.mp hOdd
            have hFinal := jacobianAddOrDouble_spec hM.pPrime h2HalfC hP hDblHalfRep
            simp only [↓reduceIte]
            dsimp only at hFinal ⊢
            rw [hFinal]
            have hEqK : 2 * (k' / 2) + 1 = k' := by omega
            rw [← affineScalarMul_mod_n hM hP k']
            conv => rhs; rw [← hEqK]
            rfl
          · rename_i hEven
            have hkEven : k' % 2 = 0 := by
              have hNe1 : k' % 2 ≠ 1 := fun h => hEven (hBit0Iff.mpr h)
              have := Nat.mod_lt k' (show 0 < 2 by omega); omega
            have hFinal := jacobianToAffine_of_represents hM.pPrime
              ⟨h2HalfC.1, h2HalfC.2.1⟩ ⟨h2HalfC.2.2.1, h2HalfC.2.2.2.1⟩ hDblHalfRep
            rw [hFinal, ← affineScalarMul_mod_n hM hP k']
            have hEqK : 2 * (k' / 2) = k' := by omega
            rw [hEqK]
      | succ b' =>
          have hNextLt : k' / 2 ^ (b' + 2) < CURVE_N.toNat := by
            have h4 : 4 ≤ 2 ^ (b' + 2) := by
              have hPow : 2 ^ (b' + 2) = 2 ^ b' * 4 := by rw [Nat.pow_add]
              have h1 : 1 ≤ 2 ^ b' := Nat.one_le_pow _ _ (by omega)
              omega
            have hMul : 4 * (k' / 2 ^ (b' + 2)) ≤ 2 ^ (b' + 2) * (k' / 2 ^ (b' + 2)) :=
              Nat.mul_le_mul_right _ h4
            have hLeK : 2 ^ (b' + 2) * (k' / 2 ^ (b' + 2)) ≤ k' := Nat.mul_div_le k' _
            omega
          have hPrefEqNext : k' / 2 ^ (b' + 2) = 2 * pref + bitVal := hPrefStep
          have hNextPos : 0 < k' / 2 ^ (b' + 2) := by
            have hPpos : 0 < pref := hPrefPos
            omega
          let mNext := ecMulIterSpec (k' : Int) px py (b' + 2) jx jy jz
          have hMNextRep : JacRepresents mNext.1 mNext.2.1 mNext.2.2
              (affineScalarMul px py (k' / 2 ^ (b' + 2))).1
              (affineScalarMul px py (k' / 2 ^ (b' + 2))).2 := by
            rw [hPrefEqNext]
            unfold mNext ecMulIterSpec
            dsimp only
            split
            · rename_i hBit1
              have hb1 : bitVal = 1 := hIntBit.mp hBit1
              rw [hb1]
              have hPpos : 0 < pref := hPrefPos
              have h2Lt : 2 * pref < CURVE_N.toNat - 1 := by omega
              have h2Ge : 2 ≤ 2 * pref := by omega
              have h2Mod : (2 * pref) % CURVE_N.toNat = 2 * pref := Nat.mod_eq_of_lt (by omega)
              have h2Not0 : (2 * pref) % CURVE_N.toNat ≠ 0 := by rw [h2Mod]; omega
              have h2Not1 : (2 * pref) % CURVE_N.toNat ≠ 1 := by rw [h2Mod]; omega
              have h2NotM1 : (2 * pref) % CURVE_N.toNat ≠ CURVE_N.toNat - 1 := by rw [h2Mod]; omega
              have h2C := affineScalarMul_onCurve_of_ndvd hM hP h2Not0
              have hXne := affineScalarMul_x_ne_of_not_pm1 hM hP h2Not0 h2Not1 h2NotM1
              have hAddRep := jacobianAddAffine_represents hM.pPrime h2C hP hXne hDblRep
              simpa [affineScalarMul] using hAddRep
            · rename_i hBit0
              have hb0 : bitVal = 0 := by
                have hLt2 : bitVal < 2 := Nat.mod_lt _ (by omega)
                have hNe1 : bitVal ≠ 1 := fun h => hBit0 (hIntBit.mpr h)
                omega
              rw [hb0, Nat.add_zero]
              exact hDblRep
          exact ih mNext.1 mNext.2.1 mNext.2.2 (by omega) (by omega) ⟨hNextPos, hNextLt, hMNextRep⟩

private theorem two_pow_succ_eq (n : Nat) : (2 : Nat) ^ (n + 1) = 2 * 2 ^ n := by
  rw [Nat.pow_succ, Nat.mul_comm]

private theorem ecMul_finalize_eq (t : Int × Int × Int) (res : Int × Int)
    (h : let (fx, fy, fz) := t; jacobianToAffine fx fy fz = res) :
    (let (jx, jy, jz) := t
     let (rx, ry) := jacobianToAffine jx jy jz
     makePoint rx ry) =
    (let (rx, ry) := res
     makePoint rx ry) := by
  rcases t with ⟨jx, jy, jz⟩
  rcases res with ⟨rx, ry⟩
  dsimp only at h ⊢
  rw [h]

private theorem ecMul_eq_of_loop (p : ByteArray) (k k' : Int) (res : Int × Int)
    (hk' : k' = ((k % CURVE_N) + CURVE_N) % CURVE_N + CURVE_N + CURVE_N + CURVE_N)
    (h : let (fx, fy, fz) := ecMulIterLoopSpec k' (pointX p) (pointY p) 256 (pointX p, pointY p, 1)
         jacobianToAffine fx fy fz = res) :
    ecMul p k = (let (rx, ry) := res; makePoint rx ry) := by
  unfold ecMul
  dsimp only
  subst hk'
  exact ecMul_finalize_eq _ res h

/-- **Main 257-Step `ecMul` Correctness Theorem:**
For EVERY valid curve point `p` (`ecMulValid p = true`) and EVERY scalar `k : Int`,
Rúnar's concrete 257-iteration Jacobian `ecMul p k` equals
`makePoint (affineScalarMul (pointX p) (pointY p) (normScalar k).toNat)`! -/
theorem ecMul_eq_affineScalarMul (hM : Secp256k1CurveMath) (p : ByteArray) (k : Int)
    (hV : ecMulValid p = true) :
    ecMul p k =
      let (rx, ry) := affineScalarMul (pointX p) (pointY p) (normScalar k).toNat
      makePoint rx ry := by
  rcases (ecMulValid_iff p).mp hV with rfl | ⟨_, hCP⟩
  · rw [ecMul_zeroPoint]
    have hx : pointX zeroPoint = 0 := by decide +kernel
    have hy : pointY zeroPoint = 0 := by decide +kernel
    rw [hx, hy]
    have hZ : ∀ n, affineScalarMul 0 0 n = (0, 0) := by
      intro n; induction n with
      | zero => rfl
      | succ n' ih => simp [affineScalarMul, ih, affineAdd]
    rw [hZ]; rfl
  · let kr := ((k % CURVE_N) + CURVE_N) % CURVE_N
    have hKr0 : 0 ≤ kr := Int.emod_nonneg _ (by have := curveN_pos; omega)
    have hKr1 : kr < CURVE_N := Int.emod_lt_of_pos _ curveN_pos
    let k' := kr.toNat + 3 * CURVE_N.toNat
    have hk'Cast : (k' : Int) = kr + CURVE_N + CURVE_N + CURVE_N := by
      have hCn : (CURVE_N.toNat : Int) = CURVE_N := Int.toNat_of_nonneg (by have := curveN_pos; omega)
      have hKrCast : (kr.toNat : Int) = kr := Int.toNat_of_nonneg hKr0
      simp only [k', Int.natCast_add, Int.natCast_mul, hCn, hKrCast]; omega
    have hLo : 3 * CURVE_N.toNat ≤ k' := by omega
    have hHi : k' < 4 * CURVE_N.toNat := by
      have hCn : (CURVE_N.toNat : Int) = CURVE_N := Int.toNat_of_nonneg (by have := curveN_pos; omega)
      have : kr.toNat < CURVE_N.toNat := by omega
      omega
    have hPref1 : k' / (2 * 2 ^ 256) = 1 := by
      have hPow : 2 * 2 ^ 256 < 3 * CURVE_N.toNat := by unfold CURVE_N; decide +kernel
      have hPow2 : 4 * CURVE_N.toNat < 2 * (2 * 2 ^ 256) := by unfold CURVE_N; decide +kernel
      have hPos256 : 0 < 2 * 2 ^ 256 := by decide +kernel
      have hGe1 : 1 ≤ k' / (2 * 2 ^ 256) := (Nat.le_div_iff_mul_le hPos256).mpr (by omega)
      have hLt2 : k' / (2 * 2 ^ 256) < 2 := (Nat.div_lt_iff_lt_mul hPos256).mpr (by omega)
      omega
    have hPrefS : k' / (2 ^ (256 + 1)) = 1 := by
      rw [two_pow_succ_eq 256]; exact hPref1
    have hRep0 : JacRepresents (pointX p) (pointY p) 1
        (affineScalarMul (pointX p) (pointY p) (k' / 2 ^ (256 + 1))).1
        (affineScalarMul (pointX p) (pointY p) (k' / 2 ^ (256 + 1))).2 := by
      rw [hPrefS, affineScalarMul_one]
      refine ⟨by unfold FIELD_P; decide +kernel, ?_, ?_⟩
      · simp [Int.mul_one]
      · simp [Int.mul_one]
    have hInv := ecMulIterLoopSpec_invariant hM hCP k' hLo hHi 256 (pointX p) (pointY p) 1
      (by omega) (by omega) ⟨by omega, by rw [hPrefS]; unfold CURVE_N; decide +kernel, hRep0⟩
    have hModK' : k' % CURVE_N.toNat = (normScalar k).toNat := by
      have hKrEq : kr.toNat = (normScalar k).toNat := rfl
      have hCn : (CURVE_N.toNat : Int) = CURVE_N := Int.toNat_of_nonneg (by have := curveN_pos; omega)
      have hKrLt : kr.toNat < CURVE_N.toNat := by omega
      change (kr.toNat + 3 * CURVE_N.toNat) % CURVE_N.toNat = (normScalar k).toNat
      rw [Nat.mul_comm 3 CURVE_N.toNat, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hKrLt, hKrEq]
    rw [hModK'] at hInv
    exact ecMul_eq_of_loop p k (k' : Int)
      (affineScalarMul (pointX p) (pointY p) (normScalar k).toNat) hk'Cast hInv

/-! ## 8. Capstone: Deriving ALL 5 Fields of `EcOptimize.Secp256k1GroupLaw` -/

private theorem makePoint_size (x y : Int) : (makePoint x y).size = 64 := by
  unfold makePoint intToBE32
  simp [ByteArray.size]

private theorem makePoint_onCurve_valid {x y : Int} (h : OnCurveOrInf (x, y)) :
    ecMulValid (makePoint x y) = true := by
  rw [ecMulValid_iff]
  rcases h with ⟨rfl, rfl⟩ | hC
  · exact Or.inl rfl
  · right
    have hX : pointX (makePoint x y) = x := pointX_makePoint x y hC.1 hC.2.1
    have hY : pointY (makePoint x y) = y := pointY_makePoint x y hC.2.2.1 hC.2.2.2.1
    exact ⟨makePoint_size x y, by rw [hX, hY]; exact hC⟩

private theorem ecMul_valid_of_curveMath (hM : Secp256k1CurveMath) (p : ByteArray) (k : Int)
    (hV : ecMulValid p = true) :
    ecMulValid (ecMul p k) = true := by
  rw [ecMul_eq_affineScalarMul hM p k hV]
  rcases (ecMulValid_iff p).mp hV with rfl | ⟨_, hC⟩
  · have hZ : ∀ n, affineScalarMul 0 0 n = (0, 0) := by
      intro n; induction n with | zero => rfl | succ n' ih => simp [affineScalarMul, ih, affineAdd]
    have hx : pointX zeroPoint = 0 := by decide +kernel
    have hy : pointY zeroPoint = 0 := by decide +kernel
    rw [hx, hy, hZ]; exact makePoint_onCurve_valid (Or.inl ⟨rfl, rfl⟩)
  · exact makePoint_onCurve_valid (affineScalarMul_onCurveOrInf hM.pPrime hC _)

/-- **Wave 44a Headline Capstone (`secp256k1GroupLaw_of_curveMath`):**
Derives **ALL FIVE fields** of `EcOptimize.Secp256k1GroupLaw` (`ecMul_zero`, `ecMul_one`,
`ecMul_mul`, `ecAdd_ecMul_same`, `ecMul_valid_pres`) directly from pure textbook
`Secp256k1CurveMath`, leaving **ZERO implementation assumptions** about Rúnar's concrete
257-step Jacobian `ecMul`, `jacobianAddOrDouble`, `ecAddValid`, or `ecAddDirect`! -/
theorem secp256k1GroupLaw_of_curveMath (hM : Secp256k1CurveMath) :
    Secp256k1GroupLaw where
  ecMul_zero := by
    intro p hV
    rw [ecMul_eq_affineScalarMul hM p 0 hV]
    have h0 : (normScalar 0).toNat = 0 := by decide +kernel
    rw [h0]; rfl
  ecMul_one := by
    intro p hV
    rw [ecMul_eq_affineScalarMul hM p 1 hV]
    have h1 : (normScalar 1).toNat = 1 := by decide +kernel
    rw [h1, affineScalarMul_one]
    rcases (ecMulValid_iff p).mp hV with rfl | ⟨hSz, hC⟩
    · decide +kernel
    · exact makePoint_pointX_pointY p hSz hC.2.1 hC.2.2.2.1
  ecMul_mul := by
    intro p k1 k2 hV
    have hV1 := ecMul_valid_of_curveMath hM p k1 hV
    rw [ecMul_eq_affineScalarMul hM (ecMul p k1) k2 hV1]
    rw [ecMul_eq_affineScalarMul hM p k1 hV]
    rw [ecMul_eq_affineScalarMul hM p (normScalar (k1 * k2)) hV]
    rcases (ecMulValid_iff p).mp hV with rfl | ⟨_, hC⟩
    · have hx : pointX zeroPoint = 0 := by decide +kernel
      have hy : pointY zeroPoint = 0 := by decide +kernel
      have hZ : ∀ n, affineScalarMul 0 0 n = (0, 0) := by
        intro n; induction n with | zero => rfl | succ n' ih => simp [affineScalarMul, ih, affineAdd]
      rw [hx, hy, hZ, hZ]; dsimp only
      have hx0 : pointX (makePoint 0 0) = 0 := by decide +kernel
      have hy0 : pointY (makePoint 0 0) = 0 := by decide +kernel
      rw [hx0, hy0, hZ]
    · let P1 := affineScalarMul (pointX p) (pointY p) (normScalar k1).toNat
      have hC1 := affineScalarMul_onCurveOrInf hM.pPrime hC (normScalar k1).toNat
      have hB1 : 0 ≤ P1.1 ∧ P1.1 < FIELD_P ∧ 0 ≤ P1.2 ∧ P1.2 < FIELD_P := by
        rcases hC1 with ⟨h1, h2⟩ | hc
        · rw [h1, h2]; exact ⟨Int.le_refl 0, fieldP_pos, Int.le_refl 0, fieldP_pos⟩
        · exact ⟨hc.1, hc.2.1, hc.2.2.1, hc.2.2.2.1⟩
      have hX1 : pointX (makePoint P1.1 P1.2) = P1.1 := pointX_makePoint P1.1 P1.2 hB1.1 hB1.2.1
      have hY1 : pointY (makePoint P1.1 P1.2) = P1.2 := pointY_makePoint P1.1 P1.2 hB1.2.2.1 hB1.2.2.2
      change (let (rx, ry) := affineScalarMul (pointX (makePoint P1.1 P1.2))
                (pointY (makePoint P1.1 P1.2)) (normScalar k2).toNat
              makePoint rx ry) =
             (let (rx, ry) := affineScalarMul (pointX p) (pointY p) (normScalar (normScalar (k1 * k2))).toNat
              makePoint rx ry)
      rw [hX1, hY1]
      have hMul := affineScalarMul_mul hM hC (normScalar k1).toNat (normScalar k2).toNat
      rw [show affineScalarMul P1.1 P1.2 (normScalar k2).toNat =
          affineScalarMul (pointX p) (pointY p) ((normScalar k1).toNat * (normScalar k2).toNat) from hMul]
      rw [affineScalarMul_mod_n hM hC]
      have hModEq : ((normScalar k1).toNat * (normScalar k2).toNat) % CURVE_N.toNat =
          (normScalar (normScalar (k1 * k2))).toNat := by
        have hN := curveN_pos
        have hNorm : ∀ x : Int, normScalar x = x % CURVE_N := by
          intro x; unfold normScalar
          have h0 : 0 ≤ x % CURVE_N := Int.emod_nonneg x (by omega)
          have h1 : x % CURVE_N < CURVE_N := Int.emod_lt_of_pos x hN
          rw [Int.add_emod_right, Int.emod_eq_of_lt h0 h1]
        rw [hNorm, hNorm, hNorm, hNorm, Int.emod_emod]
        have hGe1 : 0 ≤ k1 % CURVE_N := Int.emod_nonneg k1 (by omega)
        have hGe2 : 0 ≤ k2 % CURVE_N := Int.emod_nonneg k2 (by omega)
        have hGe3 : 0 ≤ (k1 * k2) % CURVE_N := Int.emod_nonneg _ (by omega)
        have hCast : ((((k1 % CURVE_N).toNat * (k2 % CURVE_N).toNat) % CURVE_N.toNat : Nat) : Int) =
            ((k1 * k2) % CURVE_N) := by
          rw [Int.natCast_emod, Int.natCast_mul, Int.toNat_of_nonneg hGe1,
              Int.toNat_of_nonneg hGe2,
              show (CURVE_N.toNat : Int) = CURVE_N from Int.toNat_of_nonneg (by omega),
              ← Int.mul_emod]
        omega
      rw [hModEq]
  ecAdd_ecMul_same := by
    intro p k1 k2 hV
    have hV1 := ecMul_valid_of_curveMath hM p k1 hV
    have hV2 := ecMul_valid_of_curveMath hM p k2 hV
    refine ⟨ecAddValid_of_ecMulValid hM.pPrime _ _ hV1 hV2, ?_⟩
    rw [ecAddDirect_eq_ecAdd hM.pPrime _ _ hV1 hV2]
    rw [ecMul_eq_affineScalarMul hM p k1 hV, ecMul_eq_affineScalarMul hM p k2 hV,
        ecMul_eq_affineScalarMul hM p (normScalar (k1 + k2)) hV]
    rcases (ecMulValid_iff p).mp hV with rfl | ⟨_, hC⟩
    · have hx : pointX zeroPoint = 0 := by decide +kernel
      have hy : pointY zeroPoint = 0 := by decide +kernel
      have hZ : ∀ n, affineScalarMul 0 0 n = (0, 0) := by
        intro n; induction n with | zero => rfl | succ n' ih => simp [affineScalarMul, ih, affineAdd]
      rw [hx, hy, hZ, hZ, hZ]; dsimp only; decide +kernel
    · let P1 := affineScalarMul (pointX p) (pointY p) (normScalar k1).toNat
      let P2 := affineScalarMul (pointX p) (pointY p) (normScalar k2).toNat
      have hC1 := affineScalarMul_onCurveOrInf hM.pPrime hC (normScalar k1).toNat
      have hC2 := affineScalarMul_onCurveOrInf hM.pPrime hC (normScalar k2).toNat
      have hB1 : 0 ≤ P1.1 ∧ P1.1 < FIELD_P ∧ 0 ≤ P1.2 ∧ P1.2 < FIELD_P := by
        rcases hC1 with ⟨h1, h2⟩ | hc
        · rw [h1, h2]; exact ⟨Int.le_refl 0, fieldP_pos, Int.le_refl 0, fieldP_pos⟩
        · exact ⟨hc.1, hc.2.1, hc.2.2.1, hc.2.2.2.1⟩
      have hB2 : 0 ≤ P2.1 ∧ P2.1 < FIELD_P ∧ 0 ≤ P2.2 ∧ P2.2 < FIELD_P := by
        rcases hC2 with ⟨h1, h2⟩ | hc
        · rw [h1, h2]; exact ⟨Int.le_refl 0, fieldP_pos, Int.le_refl 0, fieldP_pos⟩
        · exact ⟨hc.1, hc.2.1, hc.2.2.1, hc.2.2.2.1⟩
      have hX1 : pointX (makePoint P1.1 P1.2) = P1.1 := pointX_makePoint P1.1 P1.2 hB1.1 hB1.2.1
      have hY1 : pointY (makePoint P1.1 P1.2) = P1.2 := pointY_makePoint P1.1 P1.2 hB1.2.2.1 hB1.2.2.2
      have hX2 : pointX (makePoint P2.1 P2.2) = P2.1 := pointX_makePoint P2.1 P2.2 hB2.1 hB2.2.1
      have hY2 : pointY (makePoint P2.1 P2.2) = P2.2 := pointY_makePoint P2.1 P2.2 hB2.2.2.1 hB2.2.2.2
      unfold ecAdd
      change (let (rx, ry) := affineAdd (pointX (makePoint P1.1 P1.2)) (pointY (makePoint P1.1 P1.2))
                (pointX (makePoint P2.1 P2.2)) (pointY (makePoint P2.1 P2.2))
              makePoint rx ry) =
             (let (rx, ry) := affineScalarMul (pointX p) (pointY p) (normScalar (normScalar (k1 + k2))).toNat
              makePoint rx ry)
      rw [hX1, hY1, hX2, hY2]
      rw [show affineAdd P1.1 P1.2 P2.1 P2.2 =
          affineScalarMul (pointX p) (pointY p) ((normScalar k1).toNat + (normScalar k2).toNat)
          from affineScalarMul_add hM hC (normScalar k1).toNat (normScalar k2).toNat]
      rw [affineScalarMul_mod_n hM hC]
      have hModEq : ((normScalar k1).toNat + (normScalar k2).toNat) % CURVE_N.toNat =
          (normScalar (normScalar (k1 + k2))).toNat := by
        have hN := curveN_pos
        have hNorm : ∀ x : Int, normScalar x = x % CURVE_N := by
          intro x; unfold normScalar
          have h0 : 0 ≤ x % CURVE_N := Int.emod_nonneg x (by omega)
          have h1 : x % CURVE_N < CURVE_N := Int.emod_lt_of_pos x hN
          rw [Int.add_emod_right, Int.emod_eq_of_lt h0 h1]
        rw [hNorm, hNorm, hNorm, hNorm, Int.emod_emod]
        have hGe1 : 0 ≤ k1 % CURVE_N := Int.emod_nonneg k1 (by omega)
        have hGe2 : 0 ≤ k2 % CURVE_N := Int.emod_nonneg k2 (by omega)
        have hGe3 : 0 ≤ (k1 + k2) % CURVE_N := Int.emod_nonneg _ (by omega)
        have hCast : ((((k1 % CURVE_N).toNat + (k2 % CURVE_N).toNat) % CURVE_N.toNat : Nat) : Int) =
            ((k1 + k2) % CURVE_N) := by
          rw [Int.natCast_emod, Int.natCast_add, Int.toNat_of_nonneg hGe1,
              Int.toNat_of_nonneg hGe2,
              show (CURVE_N.toNat : Int) = CURVE_N from Int.toNat_of_nonneg (by omega),
              ← Int.add_emod]
        omega
      rw [hModEq]
  ecMul_valid_pres := ecMul_valid_of_curveMath hM

/-! ## 9. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms ecOnCurve_G
#audit_axioms ecMulGen_zero
#audit_axioms ecMulGen_one
#audit_axioms ecMulGen_n
#audit_axioms ecMul_zeroPoint
#audit_axioms ecMul_normScalar
#audit_axioms fieldMul_fieldInv_self
#audit_axioms onCurve_y_ne_zero
#audit_axioms ecAddValid_of_ecMulValid
#audit_axioms ecAddDirect_eq_ecAdd
#audit_axioms affineDouble_onCurve
#audit_axioms affineAdd_onCurveOrInf
#audit_axioms jacobianToAffine_of_represents
#audit_axioms jacobianDouble_represents
#audit_axioms jacobianAddAffine_represents
#audit_axioms jacobianAddOrDouble_spec
#audit_axioms ecMul_eq_affineScalarMul
#audit_axioms secp256k1GroupLaw_of_curveMath

end RunarVerification.Crypto.Secp256k1GroupLaw
