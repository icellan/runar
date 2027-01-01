import RunarVerification.ANF.EcOptimize
import RunarVerification.ANF.ConstantFoldEndToEnd
import RunarVerification.AxiomAuditCmd

/-!
# Soundness of Pass 4.5 ANF EC Algebraic Optimizer (`EcOptimizeProof`)

Zero-axiom, zero-`sorry`, zero-`native_decide` formal verification of Pass 4.5
(`RunarVerification.ANF.EcOptimize`, mirroring
`packages/runar-compiler/src/optimizer/anf-ec.ts`):

1. **Unconditional Concrete secp256k1 Identities (0 axioms, 0 hypotheses):**
   Proved directly on `RunarVerification.Crypto.Secp256k1`:
   * **Rule 1 (`rule1_ecAdd_zeroRight`):** `ecAdd(p, O)` has exact guard
     `p.size = 64 ∧ pointX p < p ∧ pointY p < p` (matching N-104) and returns `p`.
   * **Rule 2 (`rule2_ecAdd_zeroLeft`):** `ecAdd(O, q)` has exact guard
     `q.size = 64 ∧ pointX q < p ∧ pointY q < p` and returns `q`.
   * **Rule 7 (`rule7_ecNegate_involutive`):** For any canonical 64-byte point
     `p`, `ecNegateRaw (ecNegateRaw p) = p`.
   * **Rule 8 (`rule8_ecAdd_negRight`):** For any canonical 64-byte point `p`,
     `ecAddValid p (ecNegateRaw p) = true` iff `pointX p = 0 ∨ pointY p ≠ 0`
     (matching N-251), and `ecAddDirect p (ecNegateRaw p) = zeroPoint`.
   * **Rule 8r (`rule8r_ecAdd_negLeft`):** Mirror of Rule 8 for `ecAdd(ecNegate(p), p)`.
   * **Rule 12 (`rule12_ecMul_G`):** `ecMulValid G = true` and `ecMul G k = ecMulGen k`.

2. **Zero-Axiom Cyclic-Group Scalar-Mul Laws (`Secp256k1GroupLaw : Prop`):**
   Encapsulates the 5 standard cyclic-group scalar-mul laws on `ecMulValid p = true`
   as an explicit `Prop` hypothesis (0 axioms) and derives Rules 3, 4, 5, 6, 9, 10, 11.

3. **Full Pass 4.5 Semantic Preservation & End-to-End Compiler Composition:**
   * Soundness of N-104/N-251 operand gates (`eval_matchAddGate`,
     `eval_matchMulGate`, `eval_matchNegCancelGate`).
   * Soundness of single-sweep rewrites (`checkEcSweepProgB`), DCE prunes
     (reusing `ConstantFoldPrune`), and N-113 witness-subsumed EC call removal
     (`checkSubsumedProgB`) over BOTH stateless `evalBindingsP` and stateful
     `evalBindingsPS`.
   * Composed trace soundness (`evalBindingsP_optimizeEcProgram_isSome_eq`,
     `evalBindingsPS_optimizeEcProgram_isSome_eq`).
   * End-to-end Pass 4.25 + Pass 4.5 + Pass 5 + Pass 6 `compileSafe` theorems
     gated by `#audit_axioms` (`native_decide in TCB: false`).
-/

namespace RunarVerification.ANF
namespace EcOptimize

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.ConstantFold
open RunarVerification.Crypto
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState acceptAgrees)
open RunarVerification.Stack.CompSim

/-! ## Part 1: Unconditional Concrete secp256k1 Algebraic Laws (0 Axioms) -/

theorem zeroPoint_eq_rep64 :
    Secp256k1.zeroPoint = ByteArray.mk (Array.replicate 64 0) := by
  decide +kernel

theorem zeroPoint_size : Secp256k1.zeroPoint.size = 64 := by decide +kernel

theorem pointX_zeroPoint : Secp256k1.pointX Secp256k1.zeroPoint = 0 := by decide +kernel

theorem pointY_zeroPoint : Secp256k1.pointY Secp256k1.zeroPoint = 0 := by decide +kernel

theorem G_BYTES_size : G_BYTES.size = 64 := by decide +kernel

theorem ecMulValid_G : Secp256k1.ecMulValid G_BYTES = true := by decide +kernel

theorem ecMulValid_zeroPoint : Secp256k1.ecMulValid Secp256k1.zeroPoint = true := by decide +kernel

private theorem fieldP_pos : (0 : Int) < Secp256k1.FIELD_P := by
  unfold Secp256k1.FIELD_P; omega

private theorem fieldP_lt_256_32 : Secp256k1.FIELD_P < (256 : Int) ^ 32 := by
  unfold Secp256k1.FIELD_P; omega

private theorem fieldP_mod2 : Secp256k1.FIELD_P % 2 = 1 := by
  unfold Secp256k1.FIELD_P; decide +kernel

private theorem fieldMod_eq_emod (a : Int) :
    Secp256k1.fieldMod a = a % Secp256k1.FIELD_P := by
  unfold Secp256k1.fieldMod
  have hp := fieldP_pos
  have h0 : 0 ≤ a % Secp256k1.FIELD_P := Int.emod_nonneg a (by omega)
  have h1 : a % Secp256k1.FIELD_P < Secp256k1.FIELD_P := Int.emod_lt_of_pos a hp
  rw [Int.add_emod_right, Int.emod_eq_of_lt h0 h1]

private theorem fieldMod_of_bounds {a : Int} (h0 : 0 ≤ a) (h1 : a < Secp256k1.FIELD_P) :
    Secp256k1.fieldMod a = a := by
  rw [fieldMod_eq_emod, Int.emod_eq_of_lt h0 h1]

private theorem fieldSub_bounds (a b : Int) :
    0 ≤ Secp256k1.fieldSub a b ∧ Secp256k1.fieldSub a b < Secp256k1.FIELD_P := by
  unfold Secp256k1.fieldSub
  rw [fieldMod_eq_emod]
  have hp := fieldP_pos
  exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hp⟩

private theorem fieldSub_P_zero : Secp256k1.fieldSub Secp256k1.FIELD_P 0 = 0 := by
  unfold Secp256k1.fieldSub; rw [fieldMod_eq_emod]; simp [Int.emod_self]

private theorem fieldSub_P_sub_P (y : Int) (h0 : 0 ≤ y) (h1 : y < Secp256k1.FIELD_P) :
    Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.fieldSub Secp256k1.FIELD_P y) = y := by
  unfold Secp256k1.fieldSub
  rw [fieldMod_eq_emod, fieldMod_eq_emod]
  by_cases hy : y = 0
  · subst hy; simp [Int.emod_self]
  · have hpy0 : 0 ≤ Secp256k1.FIELD_P - y := by omega
    have hpy1 : Secp256k1.FIELD_P - y < Secp256k1.FIELD_P := by omega
    rw [Int.emod_eq_of_lt hpy0 hpy1]
    have hEq : Secp256k1.FIELD_P - (Secp256k1.FIELD_P - y) = y := by omega
    rw [hEq, Int.emod_eq_of_lt h0 h1]

/-! ### 32-Byte Big-Endian Round-Trip -/

private def beListAcc (acc : Nat) : List Nat → Nat
  | [] => acc
  | d :: ds => beListAcc (acc * 256 + d) ds

private def beList (xs : List Nat) : Nat := beListAcc 0 xs

private def ofBE : Nat → Nat → List Nat
  | 0, _ => []
  | k + 1, n => ofBE k (n / 256) ++ [n % 256]

private theorem beListAcc_eq (acc : Nat) (xs : List Nat) :
    beListAcc acc xs = acc * 256 ^ xs.length + beList xs := by
  induction xs generalizing acc with
  | nil => simp [beListAcc, beList]
  | cons d ds ih =>
      simp only [beListAcc, beList, List.length_cons]
      rw [ih (acc * 256 + d), ih (0 * 256 + d)]
      simp only [Nat.zero_mul, Nat.zero_add, Nat.pow_succ]
      rw [Nat.add_mul, Nat.mul_assoc, Nat.mul_comm 256 (256 ^ ds.length), Nat.add_assoc]

private theorem beList_append (xs ys : List Nat) :
    beList (xs ++ ys) = beList xs * 256 ^ ys.length + beList ys := by
  have hGo : ∀ acc, beListAcc acc (xs ++ ys) = beListAcc (beListAcc acc xs) ys := by
    induction xs with
    | nil => intro acc; rfl
    | cons x xs ih => intro acc; exact ih (acc * 256 + x)
  unfold beList
  rw [hGo 0, beListAcc_eq]
  rfl

private theorem beList_lt (xs : List Nat) (h : ∀ d ∈ xs, d < 256) :
    beList xs < 256 ^ xs.length := by
  induction xs with
  | nil => simp [beList, beListAcc]
  | cons d ds ih =>
      have hd : d < 256 := h d (by simp)
      have hds := ih (fun y hy => h y (by simp [hy]))
      have hStep : beList (d :: ds) = d * 256 ^ ds.length + beList ds := by
        unfold beList; simp only [beListAcc, Nat.zero_mul, Nat.zero_add]
        exact beListAcc_eq d ds
      rw [hStep, List.length_cons, Nat.pow_succ]
      have hMul : d * 256 ^ ds.length + 256 ^ ds.length = (d + 1) * 256 ^ ds.length := by
        rw [Nat.add_mul, Nat.one_mul]
      have hLe : (d + 1) * 256 ^ ds.length ≤ 256 * 256 ^ ds.length :=
        Nat.mul_le_mul_right _ (by omega)
      rw [Nat.mul_comm (256 ^ ds.length) 256]
      omega

private theorem beList_div_mod (xs ys : List Nat) (d : Nat)
    (hd : d < 256) (hys : ∀ y ∈ ys, y < 256) :
    (beList (xs ++ d :: ys) / 256 ^ ys.length) % 256 = d := by
  have hSplit : xs ++ d :: ys = (xs ++ [d]) ++ ys := by simp
  rw [hSplit, beList_append]
  have hLt := beList_lt ys hys
  have hPowPos : 0 < 256 ^ ys.length := Nat.pow_pos (by omega)
  have hDiv : (beList (xs ++ [d]) * 256 ^ ys.length + beList ys) / 256 ^ ys.length =
      beList (xs ++ [d]) := by
    rw [Nat.mul_comm (beList (xs ++ [d])) (256 ^ ys.length),
        Nat.mul_add_div hPowPos, Nat.div_eq_of_lt hLt, Nat.add_zero]
  rw [hDiv, beList_append]
  have hSing : beList [d] = d := by simp [beList, beListAcc]
  rw [hSing]
  simp only [List.length_singleton, Nat.pow_one]
  rw [Nat.mul_comm (beList xs) 256, Nat.mul_add_mod, Nat.mod_eq_of_lt hd]

private theorem beList_ofBE (k n : Nat) (h : n < 256 ^ k) :
    beList (ofBE k n) = n := by
  induction k generalizing n with
  | zero =>
      simp only [Nat.pow_zero] at h
      have : n = 0 := by omega
      subst this; rfl
  | succ k ih =>
      unfold ofBE
      have hDivLt : n / 256 < 256 ^ k := by
        rw [Nat.pow_succ] at h; exact Nat.div_lt_of_lt_mul (by omega)
      rw [beList_append, ih (n / 256) hDivLt]
      have hSing : beList [n % 256] = n % 256 := by simp [beList, beListAcc]
      rw [hSing]; simp only [List.length_singleton, Nat.pow_one]; omega

private theorem be32At_nonneg (b : ByteArray) (start : Nat) :
    0 ≤ Secp256k1.be32At b start := by
  unfold Secp256k1.be32At
  dsimp only
  have hStep : ∀ acc i, 0 ≤ acc →
      0 ≤ acc * 256 + (if start + i < b.size then ((b.get! (start + i)).toNat : Int) else 0) := by
    intro acc i hAcc; split <;> omega
  have h0 : 0 ≤ (if start + 0 < b.size then ((b.get! (start + 0)).toNat : Int) else 0) := by
    split <;> omega
  repeat (first | exact h0 | apply hStep)

private theorem beList_32_eq (f : Nat → Nat) :
    beList (List.ofFn fun i : Fin 32 => f i.val) =
      (((((((((((((((((((((((((((((((f 0 * 256 + f 1) * 256 + f 2) * 256 + f 3) * 256 + f 4) * 256 + f 5) * 256 + f 6) * 256 + f 7) * 256 + f 8) * 256 + f 9) * 256 + f 10) * 256 + f 11) * 256 + f 12) * 256 + f 13) * 256 + f 14) * 256 + f 15) * 256 + f 16) * 256 + f 17) * 256 + f 18) * 256 + f 19) * 256 + f 20) * 256 + f 21) * 256 + f 22) * 256 + f 23) * 256 + f 24) * 256 + f 25) * 256 + f 26) * 256 + f 27) * 256 + f 28) * 256 + f 29) * 256 + f 30) * 256 + f 31) := by
  unfold beList
  simp [List.ofFn_succ, List.ofFn_zero, beListAcc]

private theorem be32At_eq_beList (b : ByteArray) (start : Nat) :
    Secp256k1.be32At b start =
      ↑(beList (List.ofFn fun i : Fin 32 =>
        if start + i.val < b.size then (b.get! (start + i.val)).toNat else 0)) := by
  rw [beList_32_eq (fun j => if start + j < b.size then (b.get! (start + j)).toNat else 0)]
  unfold Secp256k1.be32At
  have hIte : ∀ i, ((if start + i < b.size then (b.get! (start + i)).toNat else 0 : Nat) : Int) =
      if start + i < b.size then ((b.get! (start + i)).toNat : Int) else 0 := fun i => by split <;> rfl
  simp only [Int.natCast_add, Int.natCast_mul, hIte]; rfl

private theorem be32At_natAbs_eq_beList (b : ByteArray) (start : Nat) :
    (Secp256k1.be32At b start).natAbs =
      beList (List.ofFn fun i : Fin 32 =>
        if start + i.val < b.size then (b.get! (start + i.val)).toNat else 0) := by
  rw [be32At_eq_beList]
  exact Int.natAbs_natCast _

private theorem beList_ofFn_byte (f : Nat → Nat) (hf : ∀ i, i < 32 → f i < 256) (i : Nat) (hi : i < 32) :
    (beList (List.ofFn fun j : Fin 32 => f j.val) / 2 ^ (8 * (31 - i))) % 256 = f i := by
  have hPow : 2 ^ (8 * (31 - i)) = 256 ^ (31 - i) := by rw [Nat.pow_mul]
  rw [hPow]
  let xs := List.ofFn fun j : Fin i => f j.val
  let ys := List.ofFn fun j : Fin (31 - i) => f (i + 1 + j.val)
  have hList : (List.ofFn fun j : Fin 32 => f j.val) = xs ++ f i :: ys := by
    apply List.ext_getElem
    · simp [xs, ys]; omega
    · intro k hk1 hk2
      have hk32 : k < 32 := by simpa using hk1
      simp only [List.getElem_ofFn]
      by_cases hLt : k < i
      · rw [List.getElem_append_left (by simp [xs]; omega)]; simp [xs]
      · rw [List.getElem_append_right (by simp [xs]; omega)]
        by_cases hEq : k = i
        · subst hEq; simp [xs]
        · have hIdx : k - xs.length = (k - i - 1) + 1 := by simp [xs]; omega
          have hStep : (f i :: ys)[k - xs.length]'(by simp [xs, ys]; omega) =
              (f i :: ys)[(k - i - 1) + 1]'(by simp [ys]; omega) := by congr 1
          rw [hStep]
          simp only [List.getElem_cons_succ, ys, List.getElem_ofFn]
          congr 1; omega
  rw [hList]
  have hYsLen : ys.length = 31 - i := by simp [ys]
  rw [← hYsLen]
  apply beList_div_mod xs ys (f i) (hf i hi)
  intro y hy
  simp only [ys, List.mem_ofFn] at hy
  rcases hy with ⟨j, rfl⟩
  exact hf (i + 1 + j.val) (by omega)

private theorem byteArray_get!_eq_data {b : ByteArray} {i : Nat} (h : i < b.size) :
    b.get! i = b.data[i]'h := by
  simp [ByteArray.get!, h]

private theorem byteArray_data_append (a b : ByteArray) :
    (a ++ b).data = a.data ++ b.data := by
  apply Array.ext'
  rw [← Script.Parse.ByteArray.toList_eq_data_toList,
      Script.Parse.ByteArray.toList_append,
      Script.Parse.ByteArray.toList_eq_data_toList,
      Script.Parse.ByteArray.toList_eq_data_toList,
      Array.toList_append]

private theorem byteArray_getElem_append_data (a b : ByteArray) (i : Nat) (h : i < (a ++ b).size) :
    (a ++ b).data[i]'h =
      if h1 : i < a.size then a.data[i]'h1
      else b.data[i - a.size]'(by
        have hSz : (a ++ b).size = a.size + b.size := ByteArray.size_append
        change i - a.size < b.size; omega) := by
  have hD := byteArray_data_append a b
  have h' : i < (a.data ++ b.data).size := by rw [← hD]; exact h
  have hArr := Array.getElem_append h'
  have hL : (a ++ b).data[i]'h = (a.data ++ b.data)[i]'h' := by simp [hD]
  rw [hL, hArr]
  rfl

private theorem byteArray_extract_data (b : ByteArray) (start stop : Nat) (h : stop ≤ b.size) (hLe : start ≤ stop) :
    (b.extract start stop).size = stop - start ∧
    ∀ i (hi : i < (b.extract start stop).size),
      (b.extract start stop).data[i]'hi = b.data[start + i]'(by
        have hSz : (b.extract start stop).size = stop - start := by
          simp [ByteArray.size_extract]; omega
        change start + i < b.size; omega) := by
  have hSz : (b.extract start stop).size = stop - start := by
    simp [ByteArray.size_extract]; omega
  refine ⟨hSz, fun i hi => ?_⟩
  exact ByteArray.getElem_extract (b := b) (start := start) (stop := stop) (i := i) hi

private theorem be32OfNat_be32At_extract (b : ByteArray) (start : Nat) (h : start + 32 ≤ b.size) :
    Secp256k1.be32OfNat (Secp256k1.be32At b start).natAbs = b.extract start (start + 32) := by
  rw [be32At_natAbs_eq_beList]
  let f : Nat → Nat := fun j => if start + j < b.size then (b.get! (start + j)).toNat else 0
  have hf : ∀ j, j < 32 → f j < 256 := fun j hj => by
    simp only [f, show start + j < b.size by omega, ↓reduceIte]
    exact (b.get! (start + j)).toNat_lt
  have hExt := byteArray_extract_data b start (start + 32) h (by omega)
  have hExtSz : (b.extract start (start + 32)).size = 32 := by omega
  apply ByteArray.ext
  apply Array.ext
  · change (Secp256k1.be32OfNat _).size = (b.extract start (start + 32)).size
    rw [hExtSz]; rfl
  · intro i hi1 hi2
    have hi32 : i < 32 := by change i < (Secp256k1.be32OfNat _).size at hi1; exact hi1
    rw [hExt.2 i hi2]
    have hLhs : (Secp256k1.be32OfNat (beList (List.ofFn fun j : Fin 32 => f j.val))).data[i]'hi1 =
        ((beList (List.ofFn fun j : Fin 32 => f j.val) / 2 ^ (8 * (31 - i))) % 256).toUInt8 := by
      have hCases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
                    i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
                    i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
                    i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 := by omega
      rcases hCases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
                         rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
                         rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
                         rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    rw [hLhs, beList_ofFn_byte f hf i hi32]
    have hIn : start + i < b.size := by omega
    simp only [f, hIn, ↓reduceIte, byteArray_get!_eq_data hIn]
    exact UInt8.ofNat_toNat

private theorem be32OfNat_eq_intToBE32_aux (a : Int) (h0 : 0 ≤ a) (h1 : a < Secp256k1.FIELD_P) :
    Secp256k1.intToBE32 a = Secp256k1.be32OfNat a.natAbs := by
  unfold Secp256k1.intToBE32 Secp256k1.be32OfNat
  rw [fieldMod_of_bounds h0 h1]
  have hA : a = (a.natAbs : Int) := (Int.natAbs_of_nonneg h0).symm
  conv => lhs; rw [hA]
  have hB : ∀ s : Nat,
      ((((a.natAbs : Int) / ((2 : Int) ^ s)) % 256).toNat).toUInt8 =
        ((a.natAbs / (2 ^ s)) % 256).toUInt8 := fun s => by
    congr 1
  dsimp only
  simp only [hB]

private theorem extract_0_32_append_32_64 (p : ByteArray) (hSz : p.size = 64) :
    p.extract 0 32 ++ p.extract 32 64 = p := by
  have hE1 := byteArray_extract_data p 0 32 (by omega) (by omega)
  have hE2 := byteArray_extract_data p 32 64 (by omega) (by omega)
  apply ByteArray.ext
  apply Array.ext
  · change (p.extract 0 32 ++ p.extract 32 64).size = p.size
    rw [ByteArray.size_append, hE1.1, hE2.1, hSz]
  · intro i hi1 hi2
    rw [byteArray_getElem_append_data (p.extract 0 32) (p.extract 32 64) i hi1]
    by_cases hLt : i < (p.extract 0 32).size
    · simp only [hLt, ↓reduceDIte]
      rw [hE1.2 i hLt]; simp
    · simp only [hLt, ↓reduceDIte]
      have hIdx : i - (p.extract 0 32).size < (p.extract 32 64).size := by
        rw [hE1.1, hE2.1]; change i < p.size at hi2; omega
      have h2 := hE2.2 (i - (p.extract 0 32).size) hIdx
      exact h2.trans (by congr 1; rw [hE1.1]; omega)

/-- **Point Round-Trip Theorem:** Any canonical 64-byte point `p` equals
`makePoint (pointX p) (pointY p)`. -/
theorem makePoint_pointX_pointY (p : ByteArray) (hSz : p.size = 64)
    (hX : Secp256k1.pointX p < Secp256k1.FIELD_P)
    (hY : Secp256k1.pointY p < Secp256k1.FIELD_P) :
    Secp256k1.makePoint (Secp256k1.pointX p) (Secp256k1.pointY p) = p := by
  unfold Secp256k1.makePoint Secp256k1.pointX Secp256k1.pointY
  rw [be32OfNat_eq_intToBE32_aux _ (be32At_nonneg p 0) hX,
      be32OfNat_eq_intToBE32_aux _ (be32At_nonneg p 32) hY,
      be32OfNat_be32At_extract p 0 (by omega),
      be32OfNat_be32At_extract p 32 (by omega),
      extract_0_32_append_32_64 p hSz]

private theorem ofBE_eq_ofFn (k m : Nat) :
    ofBE k m = List.ofFn fun j : Fin k => (m / 256 ^ (k - 1 - j.val)) % 256 := by
  induction k generalizing m with
  | zero => rfl
  | succ k ih =>
      unfold ofBE
      rw [ih (m / 256)]
      apply List.ext_getElem
      · simp
      · intro idx h1 h2
        simp only [List.getElem_ofFn]
        by_cases hLtIdx : idx < k
        · rw [List.getElem_append_left (by simp; exact hLtIdx)]
          simp only [List.getElem_ofFn, Nat.div_div_eq_div_mul, Nat.add_sub_cancel]
          have hEqExp : k - idx = (k - 1 - idx) + 1 := by omega
          rw [hEqExp, Nat.pow_succ, Nat.mul_comm 256 (256 ^ (k - 1 - idx))]
        · rw [List.getElem_append_right (by simp; omega)]
          have hEqIdx : idx = k := by simp at h2; omega
          subst hEqIdx; simp

private theorem be32At_be32OfNat_append (n : Nat) (hLt : n < 256 ^ 32) (rest : ByteArray) :
    Secp256k1.be32At (Secp256k1.be32OfNat n ++ rest) 0 = ↑n := by
  rw [be32At_eq_beList]
  have hSz : (Secp256k1.be32OfNat n).size = 32 := rfl
  have hOfBE : (List.ofFn fun i : Fin 32 =>
      if 0 + i.val < (Secp256k1.be32OfNat n ++ rest).size then
        ((Secp256k1.be32OfNat n ++ rest).get! (0 + i.val)).toNat
      else 0) = ofBE 32 n := by
    rw [ofBE_eq_ofFn]
    congr 1; funext i
    have hi : i.val < 32 := i.isLt
    have hIn : i.val < (Secp256k1.be32OfNat n ++ rest).size := by
      rw [ByteArray.size_append, hSz]; omega
    simp only [Nat.zero_add, hIn, ↓reduceIte]
    rw [byteArray_get!_eq_data hIn, byteArray_getElem_append_data _ _ _ hIn]
    have hiA : i.val < (Secp256k1.be32OfNat n).size := by rw [hSz]; exact hi
    simp only [hiA, ↓reduceDIte]
    have hPow : 256 ^ (32 - 1 - i.val) = 2 ^ (8 * (31 - i.val)) := by
      rw [Nat.pow_mul]
    rw [hPow]
    have hModLt : (n / 2 ^ (8 * (31 - i.val))) % 256 < 256 := Nat.mod_lt _ (by omega)
    have hMod : ((n / 2 ^ (8 * (31 - i.val))) % 256).toUInt8.toNat =
        (n / 2 ^ (8 * (31 - i.val))) % 256 := by
      simp [Nat.mod_eq_of_lt hModLt]
    have hGet : (Secp256k1.be32OfNat n).data[i.val]'hiA = ((n / 2 ^ (8 * (31 - i.val))) % 256).toUInt8 := by
      rcases i with ⟨iv, hiv⟩
      have hCases : iv = 0 ∨ iv = 1 ∨ iv = 2 ∨ iv = 3 ∨ iv = 4 ∨ iv = 5 ∨ iv = 6 ∨ iv = 7 ∨
                    iv = 8 ∨ iv = 9 ∨ iv = 10 ∨ iv = 11 ∨ iv = 12 ∨ iv = 13 ∨ iv = 14 ∨ iv = 15 ∨
                    iv = 16 ∨ iv = 17 ∨ iv = 18 ∨ iv = 19 ∨ iv = 20 ∨ iv = 21 ∨ iv = 22 ∨ iv = 23 ∨
                    iv = 24 ∨ iv = 25 ∨ iv = 26 ∨ iv = 27 ∨ iv = 28 ∨ iv = 29 ∨ iv = 30 ∨ iv = 31 := by omega
      rcases hCases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
                         rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
                         rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
                         rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    rw [hGet, hMod]
  rw [hOfBE, beList_ofBE 32 n hLt]

private theorem be32At_append_right (a b : ByteArray) (ha : a.size = 32) :
    Secp256k1.be32At (a ++ b) 32 = Secp256k1.be32At b 0 := by
  rw [be32At_eq_beList, be32At_eq_beList]
  congr 3; funext i
  have hSz : (a ++ b).size = 32 + b.size := by rw [ByteArray.size_append, ha]
  by_cases hIn : i.val < b.size
  · have hIn1 : 32 + i.val < (a ++ b).size := by omega
    simp only [Nat.zero_add, hIn1, hIn, ↓reduceIte]
    rw [byteArray_get!_eq_data hIn1, byteArray_get!_eq_data hIn, byteArray_getElem_append_data _ _ _ hIn1]
    have hNotLt : ¬ (32 + i.val < a.size) := by omega
    simp only [hNotLt, ↓reduceDIte]
    have hEqIdx : 32 + i.val - a.size = i.val := by omega
    congr 1; simp [hEqIdx]; rfl
  · have hOut1 : ¬ (32 + i.val < (a ++ b).size) := by omega
    simp only [Nat.zero_add, hOut1, hIn, ↓reduceIte]

/-- Extract the x-coordinate back from `makePoint x y` for canonical `0 ≤ x < FIELD_P`. -/
theorem pointX_makePoint (x y : Int) (hx0 : 0 ≤ x) (hx1 : x < Secp256k1.FIELD_P) :
    Secp256k1.pointX (Secp256k1.makePoint x y) = x := by
  unfold Secp256k1.pointX Secp256k1.makePoint
  have hXLt : x.natAbs < 256 ^ 32 := by
    have hF := fieldP_lt_256_32
    have hEq : (x.natAbs : Int) = x := Int.natAbs_of_nonneg hx0
    omega
  rw [be32OfNat_eq_intToBE32_aux x hx0 hx1, be32At_be32OfNat_append _ hXLt]
  exact Int.natAbs_of_nonneg hx0

/-- Extract the y-coordinate back from `makePoint x y` for canonical `0 ≤ y < FIELD_P`. -/
theorem pointY_makePoint (x y : Int) (hy0 : 0 ≤ y) (hy1 : y < Secp256k1.FIELD_P) :
    Secp256k1.pointY (Secp256k1.makePoint x y) = y := by
  unfold Secp256k1.pointY Secp256k1.makePoint
  have hYLt : y.natAbs < 256 ^ 32 := by
    have hF := fieldP_lt_256_32
    have hEq : (y.natAbs : Int) = y := Int.natAbs_of_nonneg hy0
    omega
  have hSzX : (Secp256k1.intToBE32 x).size = 32 := rfl
  rw [be32At_append_right _ _ hSzX, be32OfNat_eq_intToBE32_aux y hy0 hy1]
  have hApp : Secp256k1.be32OfNat y.natAbs = Secp256k1.be32OfNat y.natAbs ++ ByteArray.empty := by
    apply ByteArray.ext; simp
  conv => lhs; rw [hApp]
  rw [be32At_be32OfNat_append _ hYLt]
  exact Int.natAbs_of_nonneg hy0

private theorem ecNegateRaw_props (p : ByteArray) (_hSz : p.size = 64)
    (hX : Secp256k1.pointX p < Secp256k1.FIELD_P)
    (_hY : Secp256k1.pointY p < Secp256k1.FIELD_P) :
    (Secp256k1.ecNegateRaw p).size = 64 ∧
    Secp256k1.pointX (Secp256k1.ecNegateRaw p) = Secp256k1.pointX p ∧
    Secp256k1.pointY (Secp256k1.ecNegateRaw p) = Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p) := by
  unfold Secp256k1.ecNegateRaw
  have hX0 := be32At_nonneg p 0
  have hXLt : (Secp256k1.pointX p).natAbs < 256 ^ 32 := by
    have hF := fieldP_lt_256_32
    have hEq : ((Secp256k1.pointX p).natAbs : Int) = Secp256k1.pointX p := Int.natAbs_of_nonneg hX0
    omega
  have hSubB := fieldSub_bounds Secp256k1.FIELD_P (Secp256k1.pointY p)
  have hYLt : (Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p)).natAbs < 256 ^ 32 := by
    have hF := fieldP_lt_256_32
    have hEq : ((Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p)).natAbs : Int) =
        Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p) := Int.natAbs_of_nonneg hSubB.1
    omega
  have hIntY := be32OfNat_eq_intToBE32_aux _ hSubB.1 hSubB.2
  have hSzBe : ∀ n, (Secp256k1.be32OfNat n).size = 32 := fun _ => rfl
  have hSzInt : ∀ a, (Secp256k1.intToBE32 a).size = 32 := fun _ => rfl
  refine ⟨by rw [ByteArray.size_append, hSzBe, hSzInt], ?_, ?_⟩
  · change Secp256k1.be32At (Secp256k1.be32OfNat (Secp256k1.pointX p).natAbs ++ _) 0 = Secp256k1.pointX p
    rw [be32At_be32OfNat_append _ hXLt]
    exact Int.natAbs_of_nonneg hX0
  · change Secp256k1.be32At (Secp256k1.be32OfNat _ ++ Secp256k1.intToBE32 (Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p))) 32 = _
    rw [be32At_append_right _ _ (hSzBe _), hIntY]
    have hApp : Secp256k1.be32OfNat (Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p)).natAbs =
        Secp256k1.be32OfNat (Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p)).natAbs ++ ByteArray.empty := by
      apply ByteArray.ext; simp
    conv => lhs; rw [hApp]
    rw [be32At_be32OfNat_append _ hYLt]
    exact Int.natAbs_of_nonneg hSubB.1

/-! ### Unconditional Proofs of Rules 1, 2, 7, 8, 8r, 12 -/

/-- **Rule 1 (Unconditional):** `ecAddValid p zeroPoint = true` iff `p` passes N-104's
`ecAdd` operand gate (`p.size = 64 ∧ pointX p < FIELD_P ∧ pointY p < FIELD_P`), and
`ecAddDirect p zeroPoint = p`. -/
theorem rule1_ecAdd_zeroRight (p : ByteArray) :
    (Secp256k1.ecAddValid p Secp256k1.zeroPoint = true ↔
      p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P) ∧
    (Secp256k1.ecAddValid p Secp256k1.zeroPoint = true →
      Secp256k1.ecAddDirect p Secp256k1.zeroPoint = p) := by
  have hP := fieldP_pos
  constructor
  · unfold Secp256k1.ecAddValid
    rw [zeroPoint_size, pointX_zeroPoint, pointY_zeroPoint]
    simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq]
    constructor
    · intro h; exact ⟨h.1.1.1.1.1.1, h.1.1.1.1.2, h.1.1.1.2⟩
    · intro ⟨hSz, hX, hY⟩
      refine ⟨⟨⟨⟨⟨⟨hSz, trivial⟩, hX⟩, hY⟩, hP⟩, hP⟩, ?_⟩
      by_cases h0 : Secp256k1.pointX p = 0 ∧ Secp256k1.pointY p = 0
      · simp [h0.1, h0.2]
      · simp [h0]
  · intro hVal
    have hG : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P := by
      unfold Secp256k1.ecAddValid at hVal
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hVal
      exact ⟨hVal.1.1.1.1.1.1, hVal.1.1.1.1.2, hVal.1.1.1.2⟩
    unfold Secp256k1.ecAddDirect Secp256k1.affineAddDirect
    rw [pointX_zeroPoint, pointY_zeroPoint]
    by_cases hInf : Secp256k1.pointX p = 0 ∧ Secp256k1.pointY p = 0
    · simp only [hInf.1, hInf.2, decide_true, Bool.and_self, Bool.not_true, Bool.and_false,
        Bool.or_self, Bool.false_eq_true, ↓reduceIte, Int.mul_zero, Int.mul_one, Int.add_zero]
      have hMp := makePoint_pointX_pointY p hG.1 hG.2.1 hG.2.2
      rw [hInf.1, hInf.2] at hMp
      exact hMp
    · have hPinf : (decide (Secp256k1.pointX p = 0) && decide (Secp256k1.pointY p = 0)) = false := by
        cases h1 : decide (Secp256k1.pointX p = 0) <;> cases h2 : decide (Secp256k1.pointY p = 0) <;> simp_all
      simp only [decide_true, Bool.and_self, hPinf, Bool.not_false, Bool.or_true, Bool.not_true,
        Bool.and_false, Bool.false_eq_true, ↓reduceIte, Int.mul_one, Int.mul_zero, Int.add_zero]
      exact makePoint_pointX_pointY p hG.1 hG.2.1 hG.2.2

/-- **Rule 2 (Unconditional):** `ecAddValid zeroPoint q = true` iff `q` passes N-104's
`ecAdd` operand gate, and `ecAddDirect zeroPoint q = q`. -/
theorem rule2_ecAdd_zeroLeft (q : ByteArray) :
    (Secp256k1.ecAddValid Secp256k1.zeroPoint q = true ↔
      q.size = 64 ∧ Secp256k1.pointX q < Secp256k1.FIELD_P ∧ Secp256k1.pointY q < Secp256k1.FIELD_P) ∧
    (Secp256k1.ecAddValid Secp256k1.zeroPoint q = true →
      Secp256k1.ecAddDirect Secp256k1.zeroPoint q = q) := by
  have hP := fieldP_pos
  constructor
  · unfold Secp256k1.ecAddValid
    rw [zeroPoint_size, pointX_zeroPoint, pointY_zeroPoint]
    simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq]
    constructor
    · intro h; exact ⟨h.1.1.1.1.1.2, h.1.1.2, h.1.2⟩
    · intro ⟨hSz, hX, hY⟩
      refine ⟨⟨⟨⟨⟨⟨trivial, hSz⟩, hP⟩, hP⟩, hX⟩, hY⟩, ?_⟩
      simp
  · intro hVal
    have hG : q.size = 64 ∧ Secp256k1.pointX q < Secp256k1.FIELD_P ∧ Secp256k1.pointY q < Secp256k1.FIELD_P := by
      unfold Secp256k1.ecAddValid at hVal
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hVal
      exact ⟨hVal.1.1.1.1.1.2, hVal.1.1.2, hVal.1.2⟩
    unfold Secp256k1.ecAddDirect Secp256k1.affineAddDirect
    rw [pointX_zeroPoint, pointY_zeroPoint]
    simp only [decide_true, Bool.and_self, Bool.not_true, Bool.and_false, Bool.true_or,
      Bool.false_eq_true, ↓reduceIte, Int.mul_zero, Int.mul_one, Int.zero_add, Int.add_zero]
    exact makePoint_pointX_pointY q hG.1 hG.2.1 hG.2.2

/-- **Rule 7 (Unconditional):** `ecNegateRaw (ecNegateRaw p) = p` for every canonical 64-byte point. -/
theorem rule7_ecNegate_involutive (p : ByteArray) (hSz : p.size = 64)
    (hX : Secp256k1.pointX p < Secp256k1.FIELD_P)
    (hY : Secp256k1.pointY p < Secp256k1.FIELD_P) :
    Secp256k1.ecNegateRaw (Secp256k1.ecNegateRaw p) = p := by
  have ⟨_, hX1, hY1⟩ := ecNegateRaw_props p hSz hX hY
  have hY0 : 0 ≤ Secp256k1.pointY p := be32At_nonneg p 32
  have hX0 : 0 ≤ Secp256k1.pointX p := be32At_nonneg p 0
  have hUnf : Secp256k1.ecNegateRaw (Secp256k1.ecNegateRaw p) =
      Secp256k1.be32OfNat (Secp256k1.pointX (Secp256k1.ecNegateRaw p)).natAbs ++
      Secp256k1.intToBE32 (Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY (Secp256k1.ecNegateRaw p))) := rfl
  rw [hUnf, hX1, hY1, fieldSub_P_sub_P (Secp256k1.pointY p) hY0 hY, ← be32OfNat_eq_intToBE32_aux (Secp256k1.pointX p) hX0 hX]
  exact makePoint_pointX_pointY p hSz hX hY

private theorem fieldSub_P_eq_self_iff (y : Int) (h0 : 0 ≤ y) (h1 : y < Secp256k1.FIELD_P) :
    Secp256k1.fieldSub Secp256k1.FIELD_P y = y ↔ y = 0 := by
  unfold Secp256k1.fieldSub; rw [fieldMod_eq_emod]
  have hOdd := fieldP_mod2
  by_cases hy : y = 0
  · simp [hy, Int.emod_self]
  · rw [Int.emod_eq_of_lt (by omega) (by omega)]
    constructor
    · intro hEq; omega
    · intro h; exact absurd h hy

private theorem fieldSub_P_eq_zero_iff (y : Int) (h0 : 0 ≤ y) (h1 : y < Secp256k1.FIELD_P) :
    Secp256k1.fieldSub Secp256k1.FIELD_P y = 0 ↔ y = 0 := by
  unfold Secp256k1.fieldSub; rw [fieldMod_eq_emod]
  by_cases hy : y = 0
  · simp [hy, Int.emod_self]
  · rw [Int.emod_eq_of_lt (by omega) (by omega)]
    constructor
    · intro hEq; omega
    · intro h; exact absurd h hy

/-- **Rule 8 (Unconditional):** `ecAdd(p, ecNegate(p))` passes `ecAddValid` iff
`pointX p = 0 ∨ pointY p ≠ 0` (matching N-251 `emitNegCancelGate`), and yields `zeroPoint`. -/
theorem rule8_ecAdd_negRight (p : ByteArray) (hSz : p.size = 64)
    (hX : Secp256k1.pointX p < Secp256k1.FIELD_P)
    (hY : Secp256k1.pointY p < Secp256k1.FIELD_P) :
    (Secp256k1.ecAddValid p (Secp256k1.ecNegateRaw p) = true ↔
      Secp256k1.pointX p = 0 ∨ Secp256k1.pointY p ≠ 0) ∧
    (Secp256k1.pointX p = 0 ∨ Secp256k1.pointY p ≠ 0 →
      Secp256k1.ecAddDirect p (Secp256k1.ecNegateRaw p) = Secp256k1.zeroPoint) := by
  have ⟨hSzN, hXN, hYN⟩ := ecNegateRaw_props p hSz hX hY
  have hSubB := fieldSub_bounds Secp256k1.FIELD_P (Secp256k1.pointY p)
  have hY0 := be32At_nonneg p 32
  have hNegYEq := fieldSub_P_eq_self_iff (Secp256k1.pointY p) hY0 hY
  have hNegY0 := fieldSub_P_eq_zero_iff (Secp256k1.pointY p) hY0 hY
  constructor
  · unfold Secp256k1.ecAddValid
    rw [hSzN, hXN, hYN]
    simp only [hSz, hX, hY, hSubB.2, decide_true, Bool.true_and, Bool.and_true, Bool.not_eq_true']
    constructor
    · intro h
      by_cases hx : Secp256k1.pointX p = 0
      · exact Or.inl hx
      · by_cases hy : Secp256k1.pointY p = 0
        · rw [hNegYEq.mpr hy] at h; simp [hx, hy] at h
        · exact Or.inr hy
    · intro hOr
      rcases hOr with hx | hy
      · simp [hx]
      · simp [hy]
  · intro hOr
    unfold Secp256k1.ecAddDirect Secp256k1.affineAddDirect
    rw [hXN, hYN]
    by_cases hy : Secp256k1.pointY p = 0
    · have hx : Secp256k1.pointX p = 0 := by rcases hOr with h | h; exact h; exact absurd hy h
      simp [hx, hy, fieldSub_P_zero, Secp256k1.zeroPoint]
    · have hYne : Secp256k1.pointY p ≠ Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p) :=
        fun hEq => hy (hNegYEq.mp hEq.symm)
      have hNegNe0 : Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p) ≠ 0 :=
        fun h => hy (hNegY0.mp h)
      simp [hYne, hy, hNegNe0, Secp256k1.zeroPoint]

/-- **Rule 8r (Unconditional):** Mirror of Rule 8 for `ecAdd(ecNegate(p), p)`. -/
theorem rule8r_ecAdd_negLeft (p : ByteArray) (hSz : p.size = 64)
    (hX : Secp256k1.pointX p < Secp256k1.FIELD_P)
    (hY : Secp256k1.pointY p < Secp256k1.FIELD_P) :
    (Secp256k1.ecAddValid (Secp256k1.ecNegateRaw p) p = true ↔
      Secp256k1.pointX p = 0 ∨ Secp256k1.pointY p ≠ 0) ∧
    (Secp256k1.pointX p = 0 ∨ Secp256k1.pointY p ≠ 0 →
      Secp256k1.ecAddDirect (Secp256k1.ecNegateRaw p) p = Secp256k1.zeroPoint) := by
  have ⟨hSzN, hXN, hYN⟩ := ecNegateRaw_props p hSz hX hY
  have hSubB := fieldSub_bounds Secp256k1.FIELD_P (Secp256k1.pointY p)
  have hY0 := be32At_nonneg p 32
  have hNegYEq := fieldSub_P_eq_self_iff (Secp256k1.pointY p) hY0 hY
  have hNegY0 := fieldSub_P_eq_zero_iff (Secp256k1.pointY p) hY0 hY
  constructor
  · unfold Secp256k1.ecAddValid
    rw [hSzN, hXN, hYN]
    simp only [hSz, hX, hY, hSubB.2, decide_true, Bool.true_and, Bool.and_true, Bool.not_eq_true']
    constructor
    · intro h
      by_cases hx : Secp256k1.pointX p = 0
      · exact Or.inl hx
      · by_cases hy : Secp256k1.pointY p = 0
        · rw [hNegY0.mpr hy] at h; simp [hx, hy] at h
        · exact Or.inr hy
    · intro hOr
      rcases hOr with hx | hy
      · simp [hx]
      · have h0 : Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p) ≠ 0 :=
          fun h => hy (hNegY0.mp h)
        simp [h0]
  · intro hOr
    unfold Secp256k1.ecAddDirect Secp256k1.affineAddDirect
    rw [hXN, hYN]
    by_cases hy : Secp256k1.pointY p = 0
    · have hx : Secp256k1.pointX p = 0 := by rcases hOr with h | h; exact h; exact absurd hy h
      simp [hx, hy, fieldSub_P_zero, Secp256k1.zeroPoint]
    · have hYne : Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p) ≠ Secp256k1.pointY p :=
        fun hEq => hy (hNegYEq.mp hEq)
      have hNegNe0 : Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY p) ≠ 0 :=
        fun h => hy (hNegY0.mp h)
      simp [hYne, hy, hNegNe0, Secp256k1.zeroPoint]

/-- **Rule 12 (Unconditional):** `ecMul(G, k) = ecMulGen(k)` and `G` passes `ecMulValid`. -/
theorem rule12_ecMul_G (k : Int) :
    Secp256k1.ecMulValid G_BYTES = true ∧ Secp256k1.ecMul G_BYTES k = Secp256k1.ecMulGen k :=
  ⟨ecMulValid_G, rfl⟩

/-! ## Part 2: Zero-Axiom Cyclic-Group Scalar-Mul Hypothesis (`Secp256k1GroupLaw`) -/

/-- Standard cyclic-group scalar-multiplication laws for secp256k1 (`ecMul` on
valid curve points `O ∪ E(F_p)`). Stated as an explicit zero-axiom `Prop`
hypothesis for Rules 3, 4, 5, 6, 9, 10, 11 (Rules 1, 2, 7, 8, 8r, 12 hold
unconditionally above without this hypothesis). -/
structure Secp256k1GroupLaw : Prop where
  ecMul_zero : ∀ p, Secp256k1.ecMulValid p = true → Secp256k1.ecMul p 0 = Secp256k1.zeroPoint
  ecMul_one  : ∀ p, Secp256k1.ecMulValid p = true → Secp256k1.ecMul p 1 = p
  ecMul_mul  : ∀ p (k1 k2 : Int), Secp256k1.ecMulValid p = true →
    Secp256k1.ecMul (Secp256k1.ecMul p k1) k2 = Secp256k1.ecMul p (normScalar (k1 * k2))
  ecAdd_ecMul_same : ∀ p (k1 k2 : Int), Secp256k1.ecMulValid p = true →
    Secp256k1.ecAddValid (Secp256k1.ecMul p k1) (Secp256k1.ecMul p k2) = true ∧
    Secp256k1.ecAddDirect (Secp256k1.ecMul p k1) (Secp256k1.ecMul p k2) =
      Secp256k1.ecMul p (normScalar (k1 + k2))
  ecMul_valid_pres : ∀ p (k : Int), Secp256k1.ecMulValid p = true →
    Secp256k1.ecMulValid (Secp256k1.ecMul p k) = true

theorem rule5_ecMulGen_zero (hGL : Secp256k1GroupLaw) :
    Secp256k1.ecMulGen 0 = Secp256k1.zeroPoint :=
  hGL.ecMul_zero G_BYTES ecMulValid_G

theorem rule6_ecMulGen_one (hGL : Secp256k1GroupLaw) :
    Secp256k1.ecMulGen 1 = G_BYTES :=
  hGL.ecMul_one G_BYTES ecMulValid_G

theorem rule10_ecAdd_ecMulGen (hGL : Secp256k1GroupLaw) (k1 k2 : Int) :
    Secp256k1.ecAddValid (Secp256k1.ecMulGen k1) (Secp256k1.ecMulGen k2) = true ∧
    Secp256k1.ecAddDirect (Secp256k1.ecMulGen k1) (Secp256k1.ecMulGen k2) =
      Secp256k1.ecMulGen (normScalar (k1 + k2)) :=
  hGL.ecAdd_ecMul_same G_BYTES k1 k2 ecMulValid_G

/-! ## Part 3: Generic `EvalFam` Soundness for Operand Gates, Sweeps & N-113 Removal -/

/-- A value is not a 64-byte `.vOpaque` (true for all values except `array_literal`
encodings, which are exclusively used by `checkMultiSig`). -/
def NoOpaque64Val (v : Value) : Prop :=
  ∀ b, v = .vOpaque b → b.size ≠ 64

/-- A state contains no 64-byte `.vOpaque` values in bindings, params, or props. -/
def NoOpaque64State (s : State) : Prop :=
  (∀ kv ∈ s.bindings, NoOpaque64Val kv.2) ∧
  (∀ kv ∈ s.params, NoOpaque64Val kv.2) ∧
  (∀ kv ∈ s.props, NoOpaque64Val kv.2)

/-- Exact evaluation equations for the pure/EC leaf forms that Pass 4.5 rewrites
or emits (discharged uniformly on all 4 ANF evaluators). -/
structure EcEvalLaws (F : EvalFam) : Type where
  laws : F.Laws
  callErr : String → EvalError
  evLoadConst : ∀ s c,
    F.evV s (.loadConst c) =
      match c with
      | .int i => .ok (.vBigint i, s)
      | .bool b => .ok (.vBool b, s)
      | .bytes bs => .ok (.vBytes bs, s)
      | .refAlias r => do let v ← lookupRef s r; return (v, s)
      | .thisRef => .ok (.vThis, s)
  evBinOp : ∀ s op l r rt,
    F.evV s (.binOp op l r rt) =
      (do let lv ← lookupRef s l; let rv ← lookupRef s r
          let res ← evalBinOp op lv rv rt; return (res, s))
  evAssert : ∀ s ref,
    F.evV s (.assert ref) =
      (do let v ← lookupRef s ref
          match v with
          | .vBool true => return (.vBool true, s)
          | .vBool false => .error .assertFailed
          | _ => .error (.typeError "assert expects boolean"))
  evEcPointX : ∀ s q,
    F.evV s (.call "ecPointX" [q]) =
      (do let v ← lookupRef s q
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
                .ok (.vBigint (Secp256k1.pointX p), s)
              else .error .assertFailed
          | none => .error (callErr "ecPointX"))
  evEcPointY : ∀ s q,
    F.evV s (.call "ecPointY" [q]) =
      (do let v ← lookupRef s q
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
                .ok (.vBigint (Secp256k1.pointY p), s)
              else .error .assertFailed
          | none => .error (callErr "ecPointY"))
  evEcOnCurve : ∀ s q,
    F.evV s (.call "ecOnCurve" [q]) =
      (do let v ← lookupRef s q
          match v.asBytes? with
          | some p => .ok (.vBool (Secp256k1.ecOnCurve p), s)
          | none => .error (callErr "ecOnCurve"))
  evEcNegate : ∀ s q,
    F.evV s (.call "ecNegate" [q]) =
      (do let v ← lookupRef s q
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
                .ok (.vBytes (Secp256k1.ecNegateRaw p), s)
              else .error .assertFailed
          | none => .error (callErr "ecNegate"))
  evEcAdd : ∀ s l r,
    F.evV s (.call "ecAdd" [l, r]) =
      (do let lv ← lookupRef s l; let rv ← lookupRef s r
          match lv.asBytes?, rv.asBytes? with
          | some p, some q =>
              if Secp256k1.ecAddValid p q then .ok (.vBytes (Secp256k1.ecAddDirect p q), s)
              else .error .assertFailed
          | _, _ => .error (callErr "ecAdd"))
  evEcMul : ∀ s pArg kArg,
    F.evV s (.call "ecMul" [pArg, kArg]) =
      (do let pv ← lookupRef s pArg; let kv ← lookupRef s kArg
          match pv.asBytes?, kv with
          | some p, .vBigint k =>
              if Secp256k1.ecMulValid p then .ok (.vBytes (Secp256k1.ecMul p k), s)
              else .error .assertFailed
          | _, _ => .error (callErr "ecMul"))
  evEcMulGen : ∀ s kArg,
    F.evV s (.call "ecMulGen" [kArg]) =
      (do let kv ← lookupRef s kArg
          match kv with
          | .vBigint k => .ok (.vBytes (Secp256k1.ecMulGen k), s)
          | _ => .error (callErr "ecMulGen"))
  leafFrame : ∀ s v val s', isNonNest v = true → F.evV s v = .ok (val, s') →
    s'.bindings = s.bindings ∧ s'.params = s.params ∧ s'.shadowedIters = s.shadowedIters ∧
    match v with
    | .deserializeState _ => True
    | .methodCall _ _ _ => True
    | .updateProp p _ => ∀ x, x ≠ p → s'.lookupProp x = s.lookupProp x
    | _ => s'.props = s.props

/-- Non-nesting leaf values (other than `arrayLiteral`) preserve `NoOpaque64State`
and produce `NoOpaque64Val` results. -/
def LeafNoOpaque64 (F : EvalFam) : Prop :=
  ∀ s v val s', isNonNest v = true →
    (∀ es, v ≠ .arrayLiteral es) →
    NoOpaque64State s →
    F.evV s v = .ok (val, s') →
    NoOpaque64Val val ∧ NoOpaque64State s'

/-- Leaf congruence relation for Pass 4.5 sweeps (passes `NoOpaque64State s1` to
discharge nested `methodCall` sweep simulation). -/
structure SweepPairOK (F1 F2 : EvalFam) : Prop where
  L1 : F1.Laws
  L2 : F2.Laws
  leaf : ∀ v N s1 s2, isNonNest v = true → PRel (collectRefsFromValue v ++ N) s1 s2 →
    NoOpaque64State s1 → ResV true N (F1.evV s1 v) (F2.evV s2 v)

private theorem byteArray_eq_of_toList {a b : ByteArray} (h : a.toList = b.toList) : a = b := by
  apply ByteArray.ext
  apply Array.ext'
  rw [← Script.Parse.ByteArray.toList_eq_data_toList, ← Script.Parse.ByteArray.toList_eq_data_toList]
  exact h

private theorem lookupRef_addBinding_ne_ec {s : State} {nm x : String} {v : Value} (hNe : nm ≠ x) :
    lookupRef (s.addBinding nm v) x = lookupRef s x := by
  unfold lookupRef State.resolveRef
  rw [lookupBinding_addBinding, State.shadowedIters_contains_addBinding_ne s nm x v (Ne.symm hNe)]
  have hB : (nm == x) = false := beq_false_of_ne hNe
  simp [hB, State.addBinding, State.lookupParam, State.lookupProp]

private theorem lookupRef_addBinding_self_ec {s : State} {nm : String} {v : Value} :
    lookupRef (s.addBinding nm v) nm = .ok v := by
  unfold lookupRef State.resolveRef
  rw [lookupBinding_addBinding, State.shadowedIters_contains_addBinding_self]
  simp

private theorem count_filter_ne_other_ec (xs : List String) (nm x : String) (hne : x ≠ nm) :
    (xs.filter (· != nm)).count x = xs.count x := by
  induction xs with
  | nil => rfl
  | cons a as ih =>
      by_cases ha : a = nm
      · subst ha
        have hne2 : (a == x) = false := beq_false_of_ne (Ne.symm hne)
        simp [List.count_cons, hne2, ih]
      · have hne1 : (a != nm) = true := bne_iff_ne.mpr ha
        simp [hne1, List.count_cons, ih]

private theorem prelAddRight {N : List String} {s1 s2 : State} (h : PRel N s1 s2)
    (nm : String) (v : Value) (hn : nm ∉ N) : PRel N s1 (s2.addBinding nm v) := by
  refine ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, fun x hx => ?_⟩
  rw [lookupBinding_addBinding]
  have hNe : nm ≠ x := fun heq => hn (heq ▸ hx)
  have hB : (nm == x) = false := beq_false_of_ne hNe
  simp only [hB, Bool.false_eq_true, ↓reduceIte]
  refine ⟨(h.2.2.2.2 x hx).1, ?_⟩
  show s1.shadowedIters.count x = (s2.shadowedIters.filter (· != nm)).count x
  rw [count_filter_ne_other_ec _ nm x (Ne.symm hNe)]
  exact (h.2.2.2.2 x hx).2

private theorem evAssert_true {F : EvalFam} (E : EcEvalLaws F) {s : State} {ref : String}
    {b : Bool} (hLk : lookupRef s ref = .ok (.vBool b)) (hb : b = true) :
    F.evV s (.assert ref) = .ok (.vBool true, s) := by
  rw [E.evAssert, hLk, hb]; rfl

/-! ### Operand Gate Execution Soundness (N-104 & N-251) -/

/-- Evaluating a matched N-104 `ecAdd` operand gate succeeds iff `q` is a canonical
64-byte point, preserving `PRel origNames`. -/
private theorem eval_matchAddGate {F : EvalFam} (E : EcEvalLaws F)
    {origNames : List String} {q : String} {bs2 rest2 : List ANFBinding}
    (hGate : matchAddGate origNames q bs2 = some rest2)
    (hqIn : q ∈ origNames)
    {s1 s2 : State} (hRel : PRel origNames s1 s2) :
    ∃ pre, bs2 = pre ++ rest2 ∧
      match lookupRef s1 q with
      | .ok qv =>
          match qv.asBytes? with
          | some p =>
              if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
                ∃ s2', F.evB s2 pre = .ok s2' ∧ PRel origNames s1 s2'
              else
                ∃ err, F.evB s2 pre = .error err
          | none => ∃ err, F.evB s2 pre = .error err
      | .error _ => ∃ err, F.evB s2 pre = .error err := by
  unfold matchAddGate at hGate
  split at hGate
  · rename_i b1 b2 b3 b4 b5 b6 b7 rest
    dsimp only at hGate
    split at hGate
    · rename_i q1 q2 fp x1 fp1 y1 fp2 xk yk ok hv1 hv2 hv3 hv4 hv5 hv6 hv7
      split at hGate
      · rename_i hCond
        injection hGate with hR; subst hR
        simp only [Bool.and_eq_true, List.all_eq_true, List.mem_cons, List.not_mem_nil, or_false,
          Bool.not_eq_true', bne_iff_ne, beq_iff_eq] at hCond
        obtain ⟨hFr, ⟨⟨⟨⟨⟨⟨⟨⟨⟨hq1, hq2⟩, hfp⟩, hx1⟩, hfp1⟩, hy1⟩, hfp2⟩, hxk⟩, hyk⟩, hok⟩⟩ := hCond
        subst q1 q2 fp x1 fp1 y1 fp2 xk yk ok
        have hF : ∀ n ∈ [b1.name, b2.name, b3.name, b4.name, b5.name, b6.name, b7.name], n ∉ origNames := by
          intro n hn hIn
          have hAll := hFr.1.1.1.1.1.1.1.1.1.1.1.1.1 n (by simpa using hn)
          rw [List.contains_iff_mem.mpr hIn] at hAll; cases hAll
        have h12 : b1.name ≠ b2.name := hFr.1.1.1.1.1.1.1.1.1.1.1.1.2
        have h13 : b1.name ≠ b3.name := hFr.1.1.1.1.1.1.1.1.1.1.1.2
        have h23 : b2.name ≠ b3.name := hFr.1.1.1.1.1.1.1.1.1.1.2
        have h41 : b4.name ≠ b1.name := hFr.1.1.1.1.1.1.1.1.1.2
        have h42 : b4.name ≠ b2.name := hFr.1.1.1.1.1.1.1.1.2
        have h43 : b4.name ≠ b3.name := hFr.1.1.1.1.1.1.1.2
        have h51 : b5.name ≠ b1.name := hFr.1.1.1.1.1.1.2
        have h52 : b5.name ≠ b2.name := hFr.1.1.1.1.1.2
        have h53 : b5.name ≠ b3.name := hFr.1.1.1.1.2
        have h54 : b5.name ≠ b4.name := hFr.1.1.1.2
        have h64 : b6.name ≠ b4.name := hFr.1.1.2
        have h65 : b6.name ≠ b5.name := hFr.1.2
        have h76 : b7.name ≠ b6.name := hFr.2
        have hqEq : lookupRef s2 q = lookupRef s1 q := (hRel.lookupRef_eq hqIn).symm
        have hNeQ1 : b1.name ≠ q := fun h => hF b1.name (by simp) (h ▸ hqIn)
        refine ⟨[b1, b2, b3, b4, b5, b6, b7], rfl, ?_⟩
        cases hq : lookupRef s1 q with
        | error err =>
            cases b1; simp only [ANFBinding.value] at hv1 ⊢; subst hv1
            refine ⟨err, ?_⟩
            rw [E.laws.bCons, E.evEcPointX, hqEq, hq]; rfl
        | ok qv =>
            dsimp only
            cases hAs : qv.asBytes? with
            | none =>
                cases b1; simp only [ANFBinding.value] at hv1 ⊢; subst hv1
                refine ⟨E.callErr "ecPointX", ?_⟩
                rw [E.laws.bCons, E.evEcPointX, hqEq, hq]; simp [hAs, Bind.bind, Except.bind]
            | some p =>
                dsimp only
                by_cases hOk : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P
                · rcases b1 with ⟨n1, v1, l1⟩; rcases b2 with ⟨n2, v2, l2⟩; rcases b3 with ⟨n3, v3, l3⟩
                  rcases b4 with ⟨n4, v4, l4⟩; rcases b5 with ⟨n5, v5, l5⟩; rcases b6 with ⟨n6, v6, l6⟩
                  rcases b7 with ⟨n7, v7, l7⟩
                  simp only [ANFBinding.value, ANFBinding.name] at hv1 hv2 hv3 hv4 hv5 hv6 hv7 hF h12 h13 h23 h41 h42 h43 h51 h52 h53 h54 h64 h65 h76 hNeQ1 ⊢
                  subst hv1 hv2 hv3 hv4 hv5 hv6 hv7
                  have hStep1 : F.evV s2 (.call "ecPointX" [q]) = .ok (.vBigint (Secp256k1.pointX p), s2) := by
                    rw [E.evEcPointX, hqEq, hq]; simp [hAs, hOk.1, hOk.2.1, hOk.2.2, Bind.bind, Except.bind]
                  let s2_1 := s2.addBinding n1 (.vBigint (Secp256k1.pointX p))
                  have hStep2 : F.evV s2_1 (.call "ecPointY" [q]) = .ok (.vBigint (Secp256k1.pointY p), s2_1) := by
                    rw [E.evEcPointY, lookupRef_addBinding_ne_ec hNeQ1, hqEq, hq]; simp [hAs, hOk.1, hOk.2.1, hOk.2.2, Bind.bind, Except.bind]
                  let s2_2 := s2_1.addBinding n2 (.vBigint (Secp256k1.pointY p))
                  let s2_3 := s2_2.addBinding n3 (.vBigint Secp256k1.FIELD_P)
                  have hLkX : lookupRef s2_3 n1 = .ok (.vBigint (Secp256k1.pointX p)) := by
                    rw [lookupRef_addBinding_ne_ec (Ne.symm h13), lookupRef_addBinding_ne_ec (Ne.symm h12), lookupRef_addBinding_self_ec]
                  have hLkFP3 : lookupRef s2_3 n3 = .ok (.vBigint Secp256k1.FIELD_P) := lookupRef_addBinding_self_ec
                  have hStep4 : F.evV s2_3 (.binOp "<" n1 n3 none) =
                      .ok (.vBool (decide (Secp256k1.pointX p < Secp256k1.FIELD_P)), s2_3) := by
                    rw [E.evBinOp, hLkX, hLkFP3]; rfl
                  let s2_4 := s2_3.addBinding n4 (.vBool (decide (Secp256k1.pointX p < Secp256k1.FIELD_P)))
                  have hLkY : lookupRef s2_4 n2 = .ok (.vBigint (Secp256k1.pointY p)) := by
                    rw [lookupRef_addBinding_ne_ec h42, lookupRef_addBinding_ne_ec (Ne.symm h23), lookupRef_addBinding_self_ec]
                  have hLkFP4 : lookupRef s2_4 n3 = .ok (.vBigint Secp256k1.FIELD_P) := by
                    rw [lookupRef_addBinding_ne_ec h43, lookupRef_addBinding_self_ec]
                  have hStep5 : F.evV s2_4 (.binOp "<" n2 n3 none) =
                      .ok (.vBool (decide (Secp256k1.pointY p < Secp256k1.FIELD_P)), s2_4) := by
                    rw [E.evBinOp, hLkY, hLkFP4]; rfl
                  let s2_5 := s2_4.addBinding n5 (.vBool (decide (Secp256k1.pointY p < Secp256k1.FIELD_P)))
                  have hLkXk : lookupRef s2_5 n4 = .ok (.vBool (decide (Secp256k1.pointX p < Secp256k1.FIELD_P))) := by
                    rw [lookupRef_addBinding_ne_ec h54, lookupRef_addBinding_self_ec]
                  have hLkYk : lookupRef s2_5 n5 = .ok (.vBool (decide (Secp256k1.pointY p < Secp256k1.FIELD_P))) :=
                    lookupRef_addBinding_self_ec
                  have hStep6 : F.evV s2_5 (.binOp "&&" n4 n5 none) =
                      .ok (.vBool (decide (Secp256k1.pointX p < Secp256k1.FIELD_P) &&
                                   decide (Secp256k1.pointY p < Secp256k1.FIELD_P)), s2_5) := by
                    rw [E.evBinOp, hLkXk, hLkYk]; rfl
                  let s2_6 := s2_5.addBinding n6 (.vBool (decide (Secp256k1.pointX p < Secp256k1.FIELD_P) &&
                                                         decide (Secp256k1.pointY p < Secp256k1.FIELD_P)))
                  have hCondT : (decide (Secp256k1.pointX p < Secp256k1.FIELD_P) &&
                                 decide (Secp256k1.pointY p < Secp256k1.FIELD_P)) = true := by
                    simp [hOk.2.1, hOk.2.2]
                  simp only [hOk.1, hOk.2.1, hOk.2.2, and_self, ↓reduceIte]
                  refine ⟨s2_6.addBinding n7 (.vBool true), ?_, ?_⟩
                  · rw [E.laws.bCons, hStep1]; simp only [Except.bind]
                    rw [E.laws.bCons, hStep2]; simp only [Except.bind]
                    rw [E.laws.bCons, E.evLoadConst]; simp only [Except.bind]
                    rw [E.laws.bCons, hStep4]; simp only [Except.bind]
                    rw [E.laws.bCons, hStep5]; simp only [Except.bind]
                    rw [E.laws.bCons, hStep6]; simp only [Except.bind]
                    rw [E.laws.bCons, evAssert_true E lookupRef_addBinding_self_ec hCondT]
                    simp only [Except.bind]; exact E.laws.bNil _
                  · exact prelAddRight (prelAddRight (prelAddRight (prelAddRight (prelAddRight (prelAddRight (prelAddRight hRel _ _ (hF n1 (by simp))) _ _ (hF n2 (by simp))) _ _ (hF n3 (by simp))) _ _ (hF n4 (by simp))) _ _ (hF n5 (by simp))) _ _ (hF n6 (by simp))) _ _ (hF n7 (by simp))
                · simp only [if_neg hOk]
                  cases b1; simp only [ANFBinding.value] at hv1 ⊢; subst hv1
                  refine ⟨.assertFailed, ?_⟩
                  rw [E.laws.bCons, E.evEcPointX, hqEq, hq]; simp [hAs, hOk, Bind.bind, Except.bind]
      · cases hGate
    · simp at hGate
  · cases hGate

/-- Evaluating a matched N-104 `ecMul` operand gate succeeds iff `q` passes `ecMulValid`,
preserving `PRel origNames`. -/
private theorem eval_matchMulGate {F : EvalFam} (E : EcEvalLaws F)
    {origNames : List String} {q : String} {bs2 rest2 : List ANFBinding}
    (hGate : matchMulGate origNames q bs2 = some rest2)
    (hqIn : q ∈ origNames)
    {s1 s2 : State} (hRel : PRel origNames s1 s2) :
    ∃ pre, bs2 = pre ++ rest2 ∧
      match lookupRef s1 q with
      | .ok qv =>
          match qv.asBytes? with
          | some p =>
              if Secp256k1.ecMulValid p then
                ∃ s2', F.evB s2 pre = .ok s2' ∧ PRel origNames s1 s2'
              else
                ∃ err, F.evB s2 pre = .error err
          | none => ∃ err, F.evB s2 pre = .error err
      | .error _ => ∃ err, F.evB s2 pre = .error err := by
  unfold matchMulGate at hGate
  split at hGate
  · rename_i b1 b2 b3 b4 b5 rest
    dsimp only at hGate
    split at hGate
    · rename_i infBs q1 i1 q2 ii oc ok hv1 hv2 hv3 hv4 hv5
      split at hGate
      · rename_i hCond
        injection hGate with hR; subst hR
        simp only [Bool.and_eq_true, List.all_eq_true, List.mem_cons, List.not_mem_nil, or_false,
          Bool.not_eq_true', bne_iff_ne, beq_iff_eq, decide_eq_true_eq] at hCond
        obtain ⟨hFr, ⟨⟨⟨⟨⟨⟨hInf, hq1⟩, hi1⟩, hq2⟩, hii⟩, hoc⟩, hok⟩⟩ := hCond
        subst q1 i1 q2 ii oc ok
        have hInfEq : infBs = INFINITY_BYTES := byteArray_eq_of_toList hInf
        subst hInfEq
        have hF : ∀ n ∈ [b1.name, b2.name, b3.name, b4.name, b5.name], n ∉ origNames := by
          intro n hn hIn
          have hAll := hFr.1.1.1.1.1.1 n (by simpa using hn)
          rw [List.contains_iff_mem.mpr hIn] at hAll; cases hAll
        have h21 : b2.name ≠ b1.name := hFr.1.1.1.1.1.2
        have h31 : b3.name ≠ b1.name := hFr.1.1.1.1.2
        have h32 : b3.name ≠ b2.name := hFr.1.1.1.2
        have h42 : b4.name ≠ b2.name := hFr.1.1.2
        have h43 : b4.name ≠ b3.name := hFr.1.2
        have h54 : b5.name ≠ b4.name := hFr.2
        have hqEq : lookupRef s2 q = lookupRef s1 q := (hRel.lookupRef_eq hqIn).symm
        have hNeQ1 : b1.name ≠ q := fun h => hF b1.name (by simp) (h ▸ hqIn)
        have hNeQ2 : b2.name ≠ q := fun h => hF b2.name (by simp) (h ▸ hqIn)
        refine ⟨[b1, b2, b3, b4, b5], rfl, ?_⟩
        rcases b1 with ⟨n1, v1, l1⟩; rcases b2 with ⟨n2, v2, l2⟩; rcases b3 with ⟨n3, v3, l3⟩
        rcases b4 with ⟨n4, v4, l4⟩; rcases b5 with ⟨n5, v5, l5⟩
        simp only [ANFBinding.value, ANFBinding.name] at hv1 hv2 hv3 hv4 hv5 hF h21 h31 h32 h42 h43 h54 hNeQ1 hNeQ2 ⊢
        subst hv1 hv2 hv3 hv4 hv5
        cases hq : lookupRef s1 q with
        | error err =>
            refine ⟨err, ?_⟩
            rw [E.laws.bCons, E.evLoadConst]; simp only [Except.bind]
            rw [E.laws.bCons, E.evBinOp, lookupRef_addBinding_ne_ec hNeQ1, hqEq, hq]; rfl
        | ok qv =>
            dsimp only
            cases hAs : qv.asBytes? with
            | none =>
                dsimp only
                let s2_1 := s2.addBinding n1 (.vBytes INFINITY_BYTES)
                have hLkQ1 : lookupRef s2_1 q = .ok qv := by rw [lookupRef_addBinding_ne_ec hNeQ1, hqEq, hq]
                have hLkI1 : lookupRef s2_1 n1 = .ok (.vBytes INFINITY_BYTES) := lookupRef_addBinding_self_ec
                refine ⟨.typeError "===/bytes expects two byte values", ?_⟩
                rw [E.laws.bCons, E.evLoadConst]; simp only [Except.bind]
                rw [E.laws.bCons, E.evBinOp, hLkQ1, hLkI1]
                simp [evalBinOp, hAs, Bind.bind, Except.bind]
            | some p =>
                dsimp only
                let s2_1 := s2.addBinding n1 (.vBytes INFINITY_BYTES)
                have hLkQ1 : lookupRef s2_1 q = .ok qv := by rw [lookupRef_addBinding_ne_ec hNeQ1, hqEq, hq]
                have hLkI1 : lookupRef s2_1 n1 = .ok (.vBytes INFINITY_BYTES) := lookupRef_addBinding_self_ec
                have hEqBytes : evalBinOp "===" qv (.vBytes INFINITY_BYTES) (some "bytes") =
                    .ok (.vBool (decide (p.toList = (ByteArray.mk (Array.replicate 64 0)).toList))) := by
                  have hInf0 : INFINITY_BYTES = ByteArray.mk (Array.replicate 64 0) := zeroPoint_eq_rep64
                  rw [hInf0]
                  cases qv with
                  | vBytes b => simp [Value.asBytes?] at hAs; subst hAs; rfl
                  | vOpaque b => simp [Value.asBytes?] at hAs; subst hAs; rfl
                  | vBigint _ | vBool _ | vThis => simp [Value.asBytes?] at hAs
                let isInfB := decide (p.toList = (ByteArray.mk (Array.replicate 64 0)).toList)
                have hStep2 : F.evV s2_1 (.binOp "===" q n1 (some "bytes")) = .ok (.vBool isInfB, s2_1) := by
                  rw [E.evBinOp, hLkQ1, hLkI1]; simp [Bind.bind, Except.bind, Pure.pure, Except.pure, hEqBytes, isInfB]
                let s2_2 := s2_1.addBinding n2 (.vBool isInfB)
                have hStep3 : F.evV s2_2 (.call "ecOnCurve" [q]) = .ok (.vBool (Secp256k1.ecOnCurve p), s2_2) := by
                  rw [E.evEcOnCurve, lookupRef_addBinding_ne_ec hNeQ2, hLkQ1]; simp [hAs, Bind.bind, Except.bind]
                let s2_3 := s2_2.addBinding n3 (.vBool (Secp256k1.ecOnCurve p))
                have hLkII : lookupRef s2_3 n2 = .ok (.vBool isInfB) := by
                  rw [lookupRef_addBinding_ne_ec h32, lookupRef_addBinding_self_ec]
                have hLkOC : lookupRef s2_3 n3 = .ok (.vBool (Secp256k1.ecOnCurve p)) := lookupRef_addBinding_self_ec
                have hStep4 : F.evV s2_3 (.binOp "||" n2 n3 none) = .ok (.vBool (Secp256k1.ecMulValid p), s2_3) := by
                  rw [E.evBinOp, hLkII, hLkOC]; rfl
                let s2_4 := s2_3.addBinding n4 (.vBool (Secp256k1.ecMulValid p))
                cases hMV : Secp256k1.ecMulValid p with
                | true =>
                    simp only [↓reduceIte]
                    refine ⟨s2_4.addBinding n5 (.vBool true), ?_, ?_⟩
                    · rw [E.laws.bCons, E.evLoadConst]; simp only [Except.bind]
                      rw [E.laws.bCons, hStep2]; simp only [Except.bind]
                      rw [E.laws.bCons, hStep3]; simp only [Except.bind]
                      rw [E.laws.bCons, hStep4]; simp only [Except.bind]
                      rw [E.laws.bCons, evAssert_true E lookupRef_addBinding_self_ec hMV]
                      simp only [Except.bind]; exact E.laws.bNil _
                    · exact prelAddRight (prelAddRight (prelAddRight (prelAddRight (prelAddRight hRel _ _ (hF n1 (by simp))) _ _ (hF n2 (by simp))) _ _ (hF n3 (by simp))) _ _ (hF n4 (by simp))) _ _ (hF n5 (by simp))
                | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte]
                    refine ⟨.assertFailed, ?_⟩
                    rw [E.laws.bCons, E.evLoadConst]; simp only [Except.bind]
                    rw [E.laws.bCons, hStep2]; simp only [Except.bind]
                    rw [E.laws.bCons, hStep3]; simp only [Except.bind]
                    rw [E.laws.bCons, hStep4]; simp only [Except.bind]
                    rw [E.laws.bCons, E.evAssert, lookupRef_addBinding_self_ec, hMV]; rfl
      · cases hGate
    · simp at hGate
  · cases hGate

/-- Evaluating a matched N-251 `ecAdd(q, ecNegate(q))` gate succeeds iff `q` is a
64-byte point with `pointX p = 0 ∨ pointY p ≠ 0`, preserving `PRel origNames`. -/
private theorem eval_matchNegCancelGate {F : EvalFam} (E : EcEvalLaws F)
    {origNames : List String} {q : String} {bs2 rest2 : List ANFBinding}
    (hGate : matchNegCancelGate origNames q bs2 = some rest2)
    (hqIn : q ∈ origNames)
    {s1 s2 : State} (hRel : PRel origNames s1 s2)
    {qv : Value} {p : ByteArray} (hq : lookupRef s1 q = .ok qv) (hAs : qv.asBytes? = some p)
    (hSz : p.size = 64) (hX : Secp256k1.pointX p < Secp256k1.FIELD_P) (hY : Secp256k1.pointY p < Secp256k1.FIELD_P) :
    ∃ pre, bs2 = pre ++ rest2 ∧
      if Secp256k1.pointX p = 0 ∨ Secp256k1.pointY p ≠ 0 then
        ∃ s2', F.evB s2 pre = .ok s2' ∧ PRel origNames s1 s2'
      else
        ∃ err, F.evB s2 pre = .error err := by
  unfold matchNegCancelGate at hGate
  split at hGate
  · rename_i b1 b2 b3 b4 b5 b6 b7 rest
    dsimp only at hGate
    split at hGate
    · rename_i q1 q2 z x1 z1 y1 z2 xz ynz ok hv1 hv2 hv3 hv4 hv5 hv6 hv7
      split at hGate
      · rename_i hCond
        injection hGate with hR; subst hR
        simp only [Bool.and_eq_true, List.all_eq_true, List.mem_cons, List.not_mem_nil, or_false,
          Bool.not_eq_true', bne_iff_ne, beq_iff_eq] at hCond
        obtain ⟨hFr, ⟨⟨⟨⟨⟨⟨⟨⟨⟨hq1, hq2⟩, hz⟩, hx1⟩, hz1⟩, hy1⟩, hz2⟩, hxz⟩, hynz⟩, hok⟩⟩ := hCond
        subst q1 q2 z x1 z1 y1 z2 xz ynz ok
        have hF : ∀ n ∈ [b1.name, b2.name, b3.name, b4.name, b5.name, b6.name, b7.name], n ∉ origNames := by
          intro n hn hIn
          have hAll := hFr.1.1.1.1.1.1.1.1.1.1.1.1.1 n (by simpa using hn)
          rw [List.contains_iff_mem.mpr hIn] at hAll; cases hAll
        have h12 : b1.name ≠ b2.name := hFr.1.1.1.1.1.1.1.1.1.1.1.1.2
        have h13 : b1.name ≠ b3.name := hFr.1.1.1.1.1.1.1.1.1.1.1.2
        have h23 : b2.name ≠ b3.name := hFr.1.1.1.1.1.1.1.1.1.1.2
        have h41 : b4.name ≠ b1.name := hFr.1.1.1.1.1.1.1.1.1.2
        have h42 : b4.name ≠ b2.name := hFr.1.1.1.1.1.1.1.1.2
        have h43 : b4.name ≠ b3.name := hFr.1.1.1.1.1.1.1.2
        have h51 : b5.name ≠ b1.name := hFr.1.1.1.1.1.1.2
        have h52 : b5.name ≠ b2.name := hFr.1.1.1.1.1.2
        have h53 : b5.name ≠ b3.name := hFr.1.1.1.1.2
        have h54 : b5.name ≠ b4.name := hFr.1.1.1.2
        have h64 : b6.name ≠ b4.name := hFr.1.1.2
        have h65 : b6.name ≠ b5.name := hFr.1.2
        have h76 : b7.name ≠ b6.name := hFr.2
        have hqEq : lookupRef s2 q = .ok qv := (hRel.lookupRef_eq hqIn).symm.trans hq
        have hNeQ1 : b1.name ≠ q := fun h => hF b1.name (by simp) (h ▸ hqIn)
        refine ⟨[b1, b2, b3, b4, b5, b6, b7], rfl, ?_⟩
        rcases b1 with ⟨n1, v1, l1⟩; rcases b2 with ⟨n2, v2, l2⟩; rcases b3 with ⟨n3, v3, l3⟩
        rcases b4 with ⟨n4, v4, l4⟩; rcases b5 with ⟨n5, v5, l5⟩; rcases b6 with ⟨n6, v6, l6⟩
        rcases b7 with ⟨n7, v7, l7⟩
        simp only [ANFBinding.value, ANFBinding.name] at hv1 hv2 hv3 hv4 hv5 hv6 hv7 hF h12 h13 h23 h41 h42 h43 h51 h52 h53 h54 h64 h65 h76 hNeQ1 ⊢
        subst hv1 hv2 hv3 hv4 hv5 hv6 hv7
        have hStep1 : F.evV s2 (.call "ecPointX" [q]) = .ok (.vBigint (Secp256k1.pointX p), s2) := by
          rw [E.evEcPointX, hqEq]; simp [hAs, hSz, hX, hY, Bind.bind, Except.bind]
        let s2_1 := s2.addBinding n1 (.vBigint (Secp256k1.pointX p))
        have hStep2 : F.evV s2_1 (.call "ecPointY" [q]) = .ok (.vBigint (Secp256k1.pointY p), s2_1) := by
          rw [E.evEcPointY, lookupRef_addBinding_ne_ec hNeQ1, hqEq]; simp [hAs, hSz, hX, hY, Bind.bind, Except.bind]
        let s2_2 := s2_1.addBinding n2 (.vBigint (Secp256k1.pointY p))
        let s2_3 := s2_2.addBinding n3 (.vBigint 0)
        have hLkX : lookupRef s2_3 n1 = .ok (.vBigint (Secp256k1.pointX p)) := by
          rw [lookupRef_addBinding_ne_ec (Ne.symm h13), lookupRef_addBinding_ne_ec (Ne.symm h12), lookupRef_addBinding_self_ec]
        have hStep4 : F.evV s2_3 (.binOp "===" n1 n3 none) =
            .ok (.vBool (decide (Secp256k1.pointX p = 0)), s2_3) := by
          rw [E.evBinOp, hLkX, lookupRef_addBinding_self_ec]; rfl
        let s2_4 := s2_3.addBinding n4 (.vBool (decide (Secp256k1.pointX p = 0)))
        have hLkY : lookupRef s2_4 n2 = .ok (.vBigint (Secp256k1.pointY p)) := by
          rw [lookupRef_addBinding_ne_ec h42, lookupRef_addBinding_ne_ec (Ne.symm h23), lookupRef_addBinding_self_ec]
        have hLkZ : lookupRef s2_4 n3 = .ok (.vBigint 0) := by
          rw [lookupRef_addBinding_ne_ec h43, lookupRef_addBinding_self_ec]
        have hStep5 : F.evV s2_4 (.binOp "!==" n2 n3 none) =
            .ok (.vBool (decide (Secp256k1.pointY p ≠ 0)), s2_4) := by
          rw [E.evBinOp, hLkY, hLkZ]; simp [evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
        let s2_5 := s2_4.addBinding n5 (.vBool (decide (Secp256k1.pointY p ≠ 0)))
        have hLkXZ : lookupRef s2_5 n4 = .ok (.vBool (decide (Secp256k1.pointX p = 0))) := by
          rw [lookupRef_addBinding_ne_ec h54, lookupRef_addBinding_self_ec]
        have hStep6 : F.evV s2_5 (.binOp "||" n4 n5 none) =
            .ok (.vBool (decide (Secp256k1.pointX p = 0) || decide (Secp256k1.pointY p ≠ 0)), s2_5) := by
          rw [E.evBinOp, hLkXZ, lookupRef_addBinding_self_ec]; rfl
        let s2_6 := s2_5.addBinding n6 (.vBool (decide (Secp256k1.pointX p = 0) || decide (Secp256k1.pointY p ≠ 0)))
        by_cases hOr : Secp256k1.pointX p = 0 ∨ Secp256k1.pointY p ≠ 0
        · have hOrT : (decide (Secp256k1.pointX p = 0) || decide (Secp256k1.pointY p ≠ 0)) = true := by
            rcases hOr with hx | hy
            · simp [hx]
            · simp [hy]
          simp only [hOr, ↓reduceIte]
          refine ⟨s2_6.addBinding n7 (.vBool true), ?_, ?_⟩
          · rw [E.laws.bCons, hStep1]; simp only [Except.bind]
            rw [E.laws.bCons, hStep2]; simp only [Except.bind]
            rw [E.laws.bCons, E.evLoadConst]; simp only [Except.bind]
            rw [E.laws.bCons, hStep4]; simp only [Except.bind]
            rw [E.laws.bCons, hStep5]; simp only [Except.bind]
            rw [E.laws.bCons, hStep6]; simp only [Except.bind]
            rw [E.laws.bCons, evAssert_true E lookupRef_addBinding_self_ec hOrT]
            simp only [Except.bind]; exact E.laws.bNil _
          · exact prelAddRight (prelAddRight (prelAddRight (prelAddRight (prelAddRight (prelAddRight (prelAddRight hRel _ _ (hF n1 (by simp))) _ _ (hF n2 (by simp))) _ _ (hF n3 (by simp))) _ _ (hF n4 (by simp))) _ _ (hF n5 (by simp))) _ _ (hF n6 (by simp))) _ _ (hF n7 (by simp))
        · have hOrF : (decide (Secp256k1.pointX p = 0) || decide (Secp256k1.pointY p ≠ 0)) = false := by
            cases hx : decide (Secp256k1.pointX p = 0) <;>
            cases hy : decide (Secp256k1.pointY p ≠ 0) <;> simp_all
          simp only [hOr, ↓reduceIte]
          refine ⟨.assertFailed, ?_⟩
          rw [E.laws.bCons, hStep1]; simp only [Except.bind]
          rw [E.laws.bCons, hStep2]; simp only [Except.bind]
          rw [E.laws.bCons, E.evLoadConst]; simp only [Except.bind]
          rw [E.laws.bCons, hStep4]; simp only [Except.bind]
          rw [E.laws.bCons, hStep5]; simp only [Except.bind]
          rw [E.laws.bCons, hStep6]; simp only [Except.bind]
          rw [E.laws.bCons, E.evAssert, lookupRef_addBinding_self_ec, hOrF]; rfl
      · cases hGate
    · simp at hGate
  · cases hGate

/-! ### Symbolic Environment Soundness & Frame Preservation -/

/-- Semantic meaning of a symbolic fact `(nm, f)` in state `s`. -/
def SymFactSound (s : State) (nm : String) : EcSymFact → Prop
  | .constInt k => lookupRef s nm = .ok (.vBigint k)
  | .isInf => lookupRef s nm = .ok (.vBytes INFINITY_BYTES)
  | .isG => lookupRef s nm = .ok (.vBytes G_BYTES)
  | .alias y => lookupRef s nm = lookupRef s y
  | .isNeg x =>
      ∃ qv p, lookupRef s x = .ok qv ∧ qv.asBytes? = some p ∧
        p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P ∧
        lookupRef s nm = .ok (.vBytes (Secp256k1.ecNegateRaw p))
  | .isMul p k =>
      ∃ qv pt, lookupRef s p = .ok qv ∧ qv.asBytes? = some pt ∧
        Secp256k1.ecMulValid pt = true ∧
        lookupRef s nm = .ok (.vBytes (Secp256k1.ecMul pt k))
  | .isMulGen k => lookupRef s nm = .ok (.vBytes (Secp256k1.ecMulGen k))

/-- Every entry in `env` holds in state `s` (stated over all entries so
`dropEnvAffected` filtering preserves soundness directly). -/
def SymEnvSound (env : EcSymEnv) (s : State) : Prop :=
  ∀ nm f, (nm, f) ∈ env → SymFactSound s nm f

private theorem sizeOf_binding_val (b : ANFBinding) : sizeOf b.value < sizeOf b := by
  cases b; simp only [ANFBinding.value, ANFBinding.mk.sizeOf_spec]; omega

private theorem prelAddBothEq {N : List String} {s1 s2 : State} (h : PRel N s1 s2)
    (nm : String) (v : Value) : PRel N (s1.addBinding nm v) (s2.addBinding nm v) :=
  h.addBoth nm v v (fun _ => rfl)

private theorem symLookup_mem {env : EcSymEnv} {nm : String} {f : EcSymFact}
    (h : symLookup env nm = some f) : (nm, f) ∈ env := by
  induction env with
  | nil => simp [symLookup] at h
  | cons hd tl ih =>
      rcases hd with ⟨k, v⟩
      unfold symLookup at h
      simp only [List.find?] at h
      cases hEq : (k == nm) with
      | true =>
          rw [hEq] at h; injection h with hS
          have hK : k = nm := beq_iff_eq.mp hEq
          subst hK hS; exact List.Mem.head _
      | false =>
          rw [hEq] at h
          exact List.Mem.tail _ (ih h)

private theorem symEnvSound_lookup {env : EcSymEnv} {s : State}
    (hEnv : SymEnvSound env s) {nm : String} {f : EcSymFact}
    (hLk : symLookup env nm = some f) : SymFactSound s nm f :=
  hEnv nm f (symLookup_mem hLk)

private theorem symCanonGo_sound {env : EcSymEnv} {s : State}
    (hEnv : SymEnvSound env s) :
    ∀ fuel x, lookupRef s (symCanonGo env fuel x) = lookupRef s x
  | 0, _ => rfl
  | fuel + 1, x => by
      unfold symCanonGo
      cases hLk : symLookup env x with
      | none => rfl
      | some f =>
          cases f with
          | alias y =>
              have hF : lookupRef s x = lookupRef s y := symEnvSound_lookup hEnv hLk
              rw [symCanonGo_sound hEnv fuel y, ← hF]
          | constInt _ | isInf | isG | isNeg _ | isMul _ _ | isMulGen _ => rfl

private theorem symCanon_sound {env : EcSymEnv} {s : State}
    (hEnv : SymEnvSound env s) (x : String) :
    lookupRef s (symCanon env x) = lookupRef s x :=
  symCanonGo_sound hEnv _ x

private theorem symFactOf_sound {env : EcSymEnv} {s : State}
    (hEnv : SymEnvSound env s) {x : String} {f : EcSymFact}
    (h : symFactOf env x = some f) : SymFactSound s (symCanon env x) f :=
  symEnvSound_lookup hEnv h

private theorem symIsConstInt_sound {env : EcSymEnv} {s : State}
    (hEnv : SymEnvSound env s) {x : String} {k : Int}
    (h : symIsConstInt env x = some k) : lookupRef s x = .ok (.vBigint k) := by
  unfold symIsConstInt at h
  cases hF : symFactOf env x with
  | none => rw [hF] at h; cases h
  | some f =>
      rw [hF] at h
      cases f with
      | constInt k' =>
          injection h with hk; subst hk
          have hS := symFactOf_sound hEnv hF
          rw [← symCanon_sound hEnv x]
          exact hS
      | isInf | isG | isNeg _ | isMul _ _ | isMulGen _ | alias _ => cases h

private theorem symIsInf_sound (hGL : Secp256k1GroupLaw) {env : EcSymEnv} {s : State}
    (hEnv : SymEnvSound env s) {x : String}
    (h : symIsInf env x = true) : lookupRef s x = .ok (.vBytes INFINITY_BYTES) := by
  unfold symIsInf at h
  cases hF : symFactOf env x with
  | none => rw [hF] at h; cases h
  | some f =>
      rw [hF] at h
      cases f with
      | isInf =>
          rw [← symCanon_sound hEnv x]
          exact symFactOf_sound hEnv hF
      | isMulGen k =>
          cases k with
          | ofNat n =>
              cases n with
              | zero =>
                  rw [← symCanon_sound hEnv x]
                  have hS : lookupRef s (symCanon env x) = .ok (.vBytes (Secp256k1.ecMulGen 0)) :=
                    symFactOf_sound hEnv hF
                  rw [hS, rule5_ecMulGen_zero hGL]; rfl
              | succ _ => cases h
          | negSucc _ => cases h
      | constInt _ | isG | isNeg _ | isMul _ _ | alias _ => cases h

private theorem symIsG_sound (hGL : Secp256k1GroupLaw) {env : EcSymEnv} {s : State}
    (hEnv : SymEnvSound env s) {x : String}
    (h : symIsG env x = true) : lookupRef s x = .ok (.vBytes G_BYTES) := by
  unfold symIsG at h
  cases hF : symFactOf env x with
  | none => rw [hF] at h; cases h
  | some f =>
      rw [hF] at h
      cases f with
      | isG =>
          rw [← symCanon_sound hEnv x]
          exact symFactOf_sound hEnv hF
      | isMulGen k =>
          cases k with
          | ofNat n =>
              cases n with
              | zero => cases h
              | succ m =>
                  cases m with
                  | zero =>
                      rw [← symCanon_sound hEnv x]
                      have hS : lookupRef s (symCanon env x) = .ok (.vBytes (Secp256k1.ecMulGen 1)) :=
                        symFactOf_sound hEnv hF
                      rw [hS, rule6_ecMulGen_one hGL]
                  | succ _ => cases h
          | negSucc _ => cases h
      | constInt _ | isInf | isNeg _ | isMul _ _ | alias _ => cases h

private theorem symFactSound_congr {s s' : State} {nm : String} {f : EcSymFact}
    (hF : SymFactSound s nm f)
    (hNm : lookupRef s' nm = lookupRef s nm)
    (hRef : ∀ x, symFactMentions x f = true → lookupRef s' x = lookupRef s x) :
    SymFactSound s' nm f := by
  cases f with
  | constInt k => dsimp only [SymFactSound] at hF ⊢; rw [hNm]; exact hF
  | isInf => dsimp only [SymFactSound] at hF ⊢; rw [hNm]; exact hF
  | isG => dsimp only [SymFactSound] at hF ⊢; rw [hNm]; exact hF
  | isMulGen k => dsimp only [SymFactSound] at hF ⊢; rw [hNm]; exact hF
  | alias y =>
      dsimp only [SymFactSound] at hF ⊢
      rw [hNm, hRef y (by simp [symFactMentions])]
      exact hF
  | isNeg x =>
      obtain ⟨qv, p, h1, h2, h3, h4, h5, h6⟩ := hF
      refine ⟨qv, p, ?_, h2, h3, h4, h5, ?_⟩
      · rw [hRef x (by simp [symFactMentions])]; exact h1
      · rw [hNm]; exact h6
  | isMul p k =>
      obtain ⟨qv, pt, h1, h2, h3, h4⟩ := hF
      refine ⟨qv, pt, ?_, h2, h3, ?_⟩
      · rw [hRef p (by simp [symFactMentions])]; exact h1
      · rw [hNm]; exact h4

private theorem dropEnvAffected_sound {xs : List String} {env : EcSymEnv} {s s' : State}
    (hEnv : SymEnvSound env s)
    (hFrame : ∀ x, x ∉ xs → lookupRef s' x = lookupRef s x) :
    SymEnvSound (dropEnvAffected xs env) s' := by
  intro nm f hMem
  simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true',
    List.all_eq_true] at hMem
  obtain ⟨hIn, hNotNm, hAll⟩ := hMem
  have hNmNotIn : nm ∉ xs := fun h => by rw [List.contains_iff_mem.mpr h] at hNotNm; cases hNotNm
  apply symFactSound_congr (hEnv nm f hIn) (hFrame nm hNmNotIn)
  intro x hMent
  apply hFrame x
  intro hXIn
  have hBad := hAll x hXIn
  rw [hMent] at hBad; cases hBad

private theorem symSet_sound {env : EcSymEnv} {s : State} {nm : String} {f : EcSymFact}
    (hEnv : SymEnvSound env s) (hF : SymFactSound s nm f) :
    SymEnvSound (symSet env nm f) s := by
  intro nm' f' hMem
  simp only [symSet, List.mem_cons, Prod.mk.injEq] at hMem
  rcases hMem with ⟨rfl, rfl⟩ | hTail
  · exact hF
  · exact hEnv nm' f' hTail

private theorem lookupRef_congr_of_fields {s1 s2 : State} {x : String}
    (hB : s1.lookupBinding x = s2.lookupBinding x)
    (hPa : s1.lookupParam x = s2.lookupParam x)
    (hPr : s1.lookupProp x = s2.lookupProp x)
    (hSh : s1.shadowedIters.contains x = s2.shadowedIters.contains x) :
    lookupRef s1 x = lookupRef s2 x := by
  unfold lookupRef State.resolveRef
  rw [hB, hPa, hPr, hSh]

private theorem find?_filter_ne_iv (xs : List (String × Value)) {x iv : String} (hNe : x ≠ iv) :
    (xs.filter (·.fst != iv)).find? (·.fst == x) = xs.find? (·.fst == x) := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
      rcases hd with ⟨k, v⟩
      by_cases hkx : k = x
      · subst hkx
        have hKNe : (k != iv) = true := by simp [hNe]
        simp only [List.filter_cons, hKNe, ↓reduceIte, List.find?_cons, beq_self_eq_true]
      · have hKFx : (k == x) = false := beq_false_of_ne hkx
        cases hkiv : (k != iv) with
        | true => simp only [List.filter_cons, hkiv, ↓reduceIte, List.find?_cons, hKFx, ih]
        | false => simp only [List.filter_cons, hkiv, Bool.false_eq_true, ↓reduceIte, List.find?_cons, hKFx, ih]

private theorem evB_frame_nonMutated_runL {F : EvalFam} (E : EcEvalLaws F)
    (bd : List ANFBinding) (iv : String)
    (hBody : ∀ s s', F.evB s bd = .ok s' →
      mayClearPropsBindings bd = false →
      ∀ x, x ∉ collectMutatedNamesBindings bd → lookupRef s' x = lookupRef s x) :
    ∀ (n : Nat) (s s' : State) (cur step : Int),
      F.runL bd iv n s cur step = .ok s' →
      mayClearPropsBindings bd = false →
      ∀ x, x ≠ iv → x ∉ collectMutatedNamesBindings bd → lookupRef s' x = lookupRef s x
  | 0, s, s', _, _, h, _, x, _, _ => by
      rw [E.laws.run0] at h; injection h with h; subst h; rfl
  | n + 1, s, s', cur, step, h, hClr, x, hNeIv, hNotBd => by
      rw [E.laws.runS] at h
      obtain ⟨s1, h1, h2⟩ := bindOk h
      have hStep1 := hBody _ s1 h1 hClr x hNotBd
      have hStep2 := evB_frame_nonMutated_runL E bd iv hBody n _ s' _ _ h2 hClr x hNeIv hNotBd
      have hPush : lookupRef (s.enterLoopIter iv cur) x = lookupRef s x := by
        unfold lookupRef; rw [State.resolveRef_enterLoopIter_ne s iv x cur hNeIv]
      have hPop : lookupRef (s1.exitLoopIter iv) x = lookupRef s1 x := by
        unfold lookupRef; rw [State.resolveRef_exitLoopIter_ne s1 iv x hNeIv]
      rw [hStep2, hPop, hStep1, hPush]

/-- Frame theorem for binding lists: evaluating `bs` preserves `lookupRef` on every name
outside `collectMutatedNamesBindings bs` whenever `mayClearPropsBindings bs = false`. -/
private theorem evB_frame_nonMutated_list {F : EvalFam} (E : EcEvalLaws F) :
    ∀ (bs : List ANFBinding) (s s' : State),
      F.evB s bs = .ok s' →
      mayClearPropsBindings bs = false →
      ∀ x, x ∉ collectMutatedNamesBindings bs → lookupRef s' x = lookupRef s x
  | [], s, s', hEv, _, _, _ => by
      rw [E.laws.bNil] at hEv; injection hEv with h; subst h; rfl
  | ⟨nm, v, loc⟩ :: rest, s, s', hEv, hClr, x, hNot => by
      rw [E.laws.bCons] at hEv
      obtain ⟨⟨val, s1⟩, hV, hRest⟩ := bindOk hEv
      simp only [mayClearPropsBindings, Bool.or_eq_false_iff] at hClr
      simp only [collectMutatedNamesBindings, List.mem_append, not_or] at hNot
      have hTail := evB_frame_nonMutated_list E rest (s1.addBinding nm val) s' hRest hClr.2 x hNot.2
      rw [hTail]
      cases v with
      | ifVal c t e r =>
          have hClrB := hClr.1
          have hNotB := hNot.1
          simp only [mayClearPropsBinding, ANFBinding.value, Bool.or_eq_false_iff] at hClrB
          simp only [collectMutatedNamesBinding, ANFBinding.value, ANFBinding.name, List.mem_cons, List.mem_append, not_or] at hNotB
          rw [lookupRef_addBinding_ne_ec (Ne.symm hNotB.1)]
          by_cases hCT : lookupRef s c = .ok (.vBool true)
          · rw [E.laws.ifT s c t e r hCT] at hV
            obtain ⟨st, hSt, hRes⟩ := bindOk hV
            rw [ifRes_eq] at hRes; injection hRes with hEq
            have hS1 : st = s1 := congrArg Prod.snd hEq
            subst hS1
            exact evB_frame_nonMutated_list E t s st hSt hClrB.1 x hNotB.2.1
          · by_cases hCF : lookupRef s c = .ok (.vBool false)
            · rw [E.laws.ifF s c t e r hCF] at hV
              obtain ⟨st, hSt, hRes⟩ := bindOk hV
              rw [ifRes_eq] at hRes; injection hRes with hEq
              have hS1 : st = s1 := congrArg Prod.snd hEq
              subst hS1
              exact evB_frame_nonMutated_list E e s st hSt hClrB.2 x hNotB.2.2
            · have ⟨err, hErr⟩ := E.laws.ifBad s c t e r (fun bb => by cases bb <;> assumption)
              rw [hErr] at hV; cases hV
      | loop cnt bd iv st sp =>
          have hClrB := hClr.1
          have hNotB := hNot.1
          simp only [mayClearPropsBinding, ANFBinding.value] at hClrB
          simp only [collectMutatedNamesBinding, ANFBinding.value, ANFBinding.name, List.mem_cons, not_or] at hNotB
          rw [lookupRef_addBinding_ne_ec (Ne.symm hNotB.1)]
          rw [E.laws.loopEq] at hV
          obtain ⟨sL, hSL, hOk⟩ := bindOk hV
          injection hOk with hEq
          have hS1 : sL = s1 := congrArg Prod.snd hEq
          subst hS1
          exact evB_frame_nonMutated_runL E bd iv (fun a a' hEv' hC' y hN' => evB_frame_nonMutated_list E bd a a' hEv' hC' y hN') cnt s sL st sp hSL hClrB x hNotB.2.1 hNotB.2.2
      | deserializeState _ =>
          have hClrB := hClr.1; unfold mayClearPropsBinding at hClrB; cases hClrB
      | methodCall _ _ _ =>
          have hClrB := hClr.1; unfold mayClearPropsBinding at hClrB; cases hClrB
      | updateProp p r =>
          have hNotB := hNot.1
          simp only [collectMutatedNamesBinding, ANFBinding.value, ANFBinding.name, List.mem_cons, List.not_mem_nil, or_false, not_or] at hNotB
          rw [lookupRef_addBinding_ne_ec (Ne.symm hNotB.1)]
          have ⟨hB, hPa, hSh, hPr⟩ := E.leafFrame s (.updateProp p r) val s1 rfl hV
          exact lookupRef_congr_of_fields (by simp [State.lookupBinding, hB]) (by simp [State.lookupParam, hPa]) (hPr x hNotB.2) (by rw [hSh])
      | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _ | call _ _ | assert _ | getStateScript | checkPreimage _ _ _ | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _ | rawScript _ _ _ =>
          have hNotB := hNot.1
          simp only [collectMutatedNamesBinding, ANFBinding.value, ANFBinding.name, List.mem_cons, List.not_mem_nil, or_false] at hNotB
          rw [lookupRef_addBinding_ne_ec (Ne.symm hNotB)]
          have ⟨hB, hPa, hSh, hPr⟩ := E.leafFrame s _ val s1 rfl hV
          exact lookupRef_congr_of_fields (by simp [State.lookupBinding, hB]) (by simp [State.lookupParam, hPa]) (by simp [State.lookupProp, hPr]) (by rw [hSh])
termination_by bs => sizeOf bs

private theorem evB_frame_nonMutated_single {F : EvalFam} (E : EcEvalLaws F)
    (b : ANFBinding) (s s' : State)
    (hEv : F.evB s [b] = .ok s') (hClr : mayClearPropsBinding b = false)
    (x : String) (hNot : x ∉ collectMutatedNamesBinding b) :
    lookupRef s' x = lookupRef s x :=
  evB_frame_nonMutated_list E [b] s s' hEv (by simp [mayClearPropsBindings, hClr]) x (by simp [collectMutatedNamesBindings, hNot])

private theorem invalidateEnvAfter_sound {F : EvalFam} (E : EcEvalLaws F)
    {env : EcSymEnv} {b : ANFBinding} {s s' : State}
    (hEnv : SymEnvSound env s) (hEv : F.evB s [b] = .ok s') :
    SymEnvSound (invalidateEnvAfter b env) s' := by
  unfold invalidateEnvAfter
  cases hClr : mayClearPropsBinding b with
  | true =>
      intro _ _ h; cases h
  | false =>
      exact dropEnvAffected_sound hEnv (evB_frame_nonMutated_single E b s s' hEv hClr)

private theorem recordSymFact_sound {F : EvalFam} (E : EcEvalLaws F)
    {rebound : List String} {env : EcSymEnv} {b : ANFBinding} {s s' : State}
    (hEnv : SymEnvSound env s) (hEv : F.evB s [b] = .ok s') :
    SymEnvSound (recordSymFact rebound env b) s' := by
  have hBase : SymEnvSound (invalidateEnvAfter b env) s' := invalidateEnvAfter_sound E hEnv hEv
  rcases b with ⟨nm, v, loc⟩
  rw [E.laws.bCons] at hEv
  obtain ⟨⟨val, s1⟩, hV, hNil⟩ := bindOk hEv
  rw [E.laws.bNil] at hNil; injection hNil with hEq; subst hEq
  cases v with
  | loadConst c =>
      cases c with
      | int k =>
          rw [E.evLoadConst] at hV; injection hV with hV; cases hV
          unfold recordSymFact; dsimp only [ANFBinding.name, ANFBinding.value]
          split
          · exact hBase
          · exact symSet_sound hBase lookupRef_addBinding_self_ec
      | bytes bs =>
          rw [E.evLoadConst] at hV; injection hV with hV; cases hV
          unfold recordSymFact; dsimp only [ANFBinding.name, ANFBinding.value]
          split
          · exact hBase
          · split
            · rename_i hInf
              have hEq : bs = INFINITY_BYTES := byteArray_eq_of_toList (by simpa using hInf)
              subst hEq
              exact symSet_sound hBase lookupRef_addBinding_self_ec
            · split
              · rename_i hG
                have hEq : bs = G_BYTES := byteArray_eq_of_toList (by simpa using hG)
                subst hEq
                exact symSet_sound hBase lookupRef_addBinding_self_ec
              · exact hBase
      | refAlias y =>
          rw [E.evLoadConst] at hV
          obtain ⟨vy, hLk, hOk⟩ := bindOk hV
          injection hOk with hOk
          have hVal : val = vy := (congrArg Prod.fst hOk).symm
          have hS1 : s1 = s := (congrArg Prod.snd hOk).symm
          subst val s1
          unfold recordSymFact; dsimp only [ANFBinding.name, ANFBinding.value]
          split
          · exact hBase
          · split
            · rename_i hCond
              simp only [Bool.and_eq_true, bne_iff_ne] at hCond
              have hNe : nm ≠ y := Ne.symm hCond.1.2
              apply symSet_sound hBase
              show lookupRef (s.addBinding nm vy) nm = lookupRef (s.addBinding nm vy) y
              rw [lookupRef_addBinding_self_ec, lookupRef_addBinding_ne_ec hNe, hLk]
            · exact hBase
      | bool _ | thisRef =>
          unfold recordSymFact; dsimp only [ANFBinding.name, ANFBinding.value]
          split <;> exact hBase
  | call func args =>
      unfold recordSymFact; dsimp only [ANFBinding.name, ANFBinding.value]
      split
      · exact hBase
      · split
        · rename_i hEq; cases hEq
        · rename_i hEq; cases hEq
        · rename_i hEq; cases hEq
        · rename_i x hEq
          injection hEq with hFn hA; subst func args
          rw [E.evEcNegate] at hV
          obtain ⟨vx, hLk, hBody⟩ := bindOk hV
          cases hAs : vx.asBytes? with
          | none => rw [hAs] at hBody; cases hBody
          | some p =>
              rw [hAs] at hBody
              by_cases hOk : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P
              · simp only [hOk, and_self, ↓reduceIte] at hBody
                injection hBody with hBody
                have hVal : val = .vBytes (Secp256k1.ecNegateRaw p) := (congrArg Prod.fst hBody).symm
                have hS1 : s1 = s := (congrArg Prod.snd hBody).symm
                subst val s1
                split
                · rename_i hCond
                  simp only [Bool.and_eq_true, bne_iff_ne] at hCond
                  have hNe : nm ≠ symCanon env x := Ne.symm hCond.2
                  apply symSet_sound hBase
                  refine ⟨vx, p, ?_, hAs, hOk.1, hOk.2.1, hOk.2.2, lookupRef_addBinding_self_ec⟩
                  rw [lookupRef_addBinding_ne_ec hNe, symCanon_sound hEnv x, hLk]
                · exact hBase
              · simp only [hOk, ↓reduceIte] at hBody; cases hBody
        · rename_i kArg hEq
          injection hEq with hFn hA; subst func args
          rw [E.evEcMulGen] at hV
          obtain ⟨vk, hLk, hBody⟩ := bindOk hV
          cases hK : symIsConstInt env kArg with
          | none => exact hBase
          | some k =>
              have hLkK := symIsConstInt_sound hEnv hK
              rw [hLkK] at hLk; injection hLk with hLk; subst vk
              injection hBody with hBody
              have hVal : val = .vBytes (Secp256k1.ecMulGen k) := (congrArg Prod.fst hBody).symm
              have hS1 : s1 = s := (congrArg Prod.snd hBody).symm
              subst val s1
              exact symSet_sound hBase lookupRef_addBinding_self_ec
        · rename_i pArg kArg hEq
          injection hEq with hFn hA; subst func args
          rw [E.evEcMul] at hV
          obtain ⟨vp, hLkP, hRest⟩ := bindOk hV
          obtain ⟨vk, hLkK, hBody⟩ := bindOk hRest
          split
          · rename_i hCond
            simp only [Bool.and_eq_true, bne_iff_ne] at hCond
            cases hK : symIsConstInt env kArg with
            | none => exact hBase
            | some k =>
                have hLkK' := symIsConstInt_sound hEnv hK
                rw [hLkK'] at hLkK; injection hLkK with hLkK; subst vk
                cases hAs : vp.asBytes? with
                | none => rw [hAs] at hBody; cases hBody
                | some pt =>
                    rw [hAs] at hBody
                    cases hMV : Secp256k1.ecMulValid pt with
                    | false => simp [hMV] at hBody
                    | true =>
                        simp only [hMV, ↓reduceIte] at hBody
                        injection hBody with hBody
                        have hVal : val = .vBytes (Secp256k1.ecMul pt k) := (congrArg Prod.fst hBody).symm
                        have hS1 : s1 = s := (congrArg Prod.snd hBody).symm
                        subst val s1
                        have hNe : nm ≠ symCanon env pArg := Ne.symm hCond.2
                        apply symSet_sound hBase
                        refine ⟨vp, pt, ?_, hAs, hMV, lookupRef_addBinding_self_ec⟩
                        rw [lookupRef_addBinding_ne_ec hNe, symCanon_sound hEnv pArg, hLkP]
          · exact hBase
        · exact hBase
  | loadParam _ | loadProp _ | binOp _ _ _ _ | unaryOp _ _ _ | methodCall _ _ _ | ifVal _ _ _ _ | loop _ _ _ _ _ | assert _ | updateProp _ _ | getStateScript | checkPreimage _ _ _ | deserializeState _ | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _ | rawScript _ _ _ =>
      unfold recordSymFact; dsimp only [ANFBinding.name, ANFBinding.value]
      split <;> exact hBase

private theorem recordSubFact_sound {F : EvalFam} (E : EcEvalLaws F)
    {rebound : List String} {env : EcSymEnv} {b : ANFBinding} {s s' : State}
    (hEnv : SymEnvSound env s) (hEv : F.evB s [b] = .ok s') :
    SymEnvSound (recordSubFact rebound env b) s' := by
  have hBase : SymEnvSound (invalidateEnvAfter b env) s' := invalidateEnvAfter_sound E hEnv hEv
  rcases b with ⟨nm, v, loc⟩
  rw [E.laws.bCons] at hEv
  obtain ⟨⟨val, s1⟩, hV, hNil⟩ := bindOk hEv
  rw [E.laws.bNil] at hNil; injection hNil with hEq; subst hEq
  cases v with
  | loadConst c =>
      cases c with
      | int k =>
          rw [E.evLoadConst] at hV; injection hV with hV; cases hV
          unfold recordSubFact; dsimp only [ANFBinding.name, ANFBinding.value]
          split
          · exact hBase
          · exact symSet_sound hBase lookupRef_addBinding_self_ec
      | refAlias y =>
          rw [E.evLoadConst] at hV
          obtain ⟨vy, hLk, hOk⟩ := bindOk hV
          injection hOk with hOk
          have hVal : val = vy := (congrArg Prod.fst hOk).symm
          have hS1 : s1 = s := (congrArg Prod.snd hOk).symm
          subst val s1
          unfold recordSubFact; dsimp only [ANFBinding.name, ANFBinding.value]
          split
          · exact hBase
          · split
            · rename_i hCond
              simp only [Bool.and_eq_true, bne_iff_ne] at hCond
              have hNe : nm ≠ y := Ne.symm hCond.1.2
              apply symSet_sound hBase
              show lookupRef (s.addBinding nm vy) nm = lookupRef (s.addBinding nm vy) y
              rw [lookupRef_addBinding_self_ec, lookupRef_addBinding_ne_ec hNe, hLk]
            · exact hBase
      | bool _ | bytes _ | thisRef =>
          unfold recordSubFact; dsimp only [ANFBinding.name, ANFBinding.value]
          split <;> exact hBase
  | _ =>
      unfold recordSubFact; dsimp only [ANFBinding.name, ANFBinding.value]
      split <;> exact hBase

/-! ### Single-Rewrite Step Soundness (All 13 Rules) -/

private theorem evB_append {F : EvalFam} (L : F.Laws) :
    ∀ (xs ys : List ANFBinding) (s : State),
      F.evB s (xs ++ ys) = Except.bind (F.evB s xs) (fun s' => F.evB s' ys)
  | [], ys, s => by simp [L.bNil, Except.bind]
  | ⟨nm, v, loc⟩ :: xs, ys, s => by
      simp only [List.cons_append, L.bCons]
      cases F.evV s v with
      | error e => rfl
      | ok p => exact evB_append L xs ys (p.2.addBinding nm p.1)

private theorem isInfinityVal_sound {v : ANFValue} (h : isInfinityVal v = true) :
    v = .loadConst (.bytes INFINITY_BYTES) := by
  cases v with
  | loadConst c =>
      cases c with
      | bytes bs =>
          simp only [isInfinityVal, isConstBytes, decide_eq_true_eq] at h
          rw [byteArray_eq_of_toList h]
      | _ => unfold isInfinityVal isConstBytes at h; cases h
  | _ => unfold isInfinityVal isConstBytes at h; cases h

private theorem noOpaque64_lookupRef {s : State} (hNo : NoOpaque64State s)
    {x : String} {v : Value} (hLk : lookupRef s x = .ok v) : NoOpaque64Val v := by
  have hFind : ∀ (xs : List (String × Value)), (∀ kv ∈ xs, NoOpaque64Val kv.2) →
      ∀ v, (xs.find? (·.fst == x)).map Prod.snd = some v → NoOpaque64Val v := by
    intro xs hAll v hM
    cases hF : xs.find? (·.fst == x) with
    | none => rw [hF] at hM; cases hM
    | some kv =>
        rw [hF] at hM; injection hM with hEq; subst hEq
        exact hAll kv (List.mem_of_find?_eq_some hF)
  unfold lookupRef State.resolveRef at hLk
  by_cases hSh : s.shadowedIters.contains x = true
  · rw [hSh] at hLk
    cases hPa : s.lookupParam x with
    | some vp =>
        rw [hPa] at hLk; simp only [↓reduceIte] at hLk
        injection hLk with hEq; subst hEq
        exact hFind s.params hNo.2.1 vp hPa
    | none =>
        rw [hPa] at hLk; simp only [↓reduceIte] at hLk
        cases hB : s.lookupBinding x with
        | some vb =>
            rw [hB] at hLk; injection hLk with hEq; subst hEq
            exact hFind s.bindings hNo.1 vb hB
        | none =>
            rw [hB] at hLk
            cases hPr : s.lookupProp x with
            | some vpr =>
                rw [hPr] at hLk; injection hLk with hEq; subst hEq
                exact hFind s.props hNo.2.2 vpr hPr
            | none => rw [hPr] at hLk; cases hLk
  · have hShF : s.shadowedIters.contains x = false := Bool.eq_false_iff.mpr hSh
    rw [hShF] at hLk; simp only [Bool.false_eq_true, ↓reduceIte] at hLk
    cases hB : s.lookupBinding x with
    | some vb =>
        rw [hB] at hLk; injection hLk with hEq; subst hEq
        exact hFind s.bindings hNo.1 vb hB
    | none =>
        rw [hB] at hLk
        cases hPa : s.lookupParam x with
        | some vp =>
            rw [hPa] at hLk; injection hLk with hEq; subst hEq
            exact hFind s.params hNo.2.1 vp hPa
        | none =>
            rw [hPa] at hLk
            cases hPr : s.lookupProp x with
            | some vpr =>
                rw [hPr] at hLk; injection hLk with hEq; subst hEq
                exact hFind s.props hNo.2.2 vpr hPr
            | none => rw [hPr] at hLk; cases hLk

private theorem noOpaque64_addBinding {s : State} (hNo : NoOpaque64State s)
    (nm : String) {v : Value} (hv : NoOpaque64Val v) :
    NoOpaque64State (s.addBinding nm v) :=
  ⟨fun kv hMem => by
      simp only [State.addBinding, List.mem_cons] at hMem
      rcases hMem with rfl | hTl
      · exact hv
      · exact hNo.1 kv hTl,
   hNo.2.1, hNo.2.2⟩

private theorem noOpaque64_of_asBytes64 {s : State} (hNo : NoOpaque64State s)
    {x : String} {qv : Value} {p : ByteArray}
    (hLk : lookupRef s x = .ok qv) (hAs : qv.asBytes? = some p) (hSz : p.size = 64) :
    qv = .vBytes p := by
  have hV := noOpaque64_lookupRef hNo hLk
  cases qv with
  | vBytes b => simp [Value.asBytes?] at hAs; subst hAs; rfl
  | vOpaque b =>
      simp [Value.asBytes?] at hAs; subst hAs
      exact absurd hSz (hV b rfl)
  | vBigint _ | vBool _ | vThis => simp [Value.asBytes?] at hAs

private theorem ecMulValid_size_64 {p : ByteArray} (h : Secp256k1.ecMulValid p = true) :
    p.size = 64 := by
  unfold Secp256k1.ecMulValid at h
  simp only [Bool.or_eq_true, decide_eq_true_eq] at h
  rcases h with hInf | hOn
  · have hEq : p = ByteArray.mk (Array.replicate 64 0) := byteArray_eq_of_toList hInf
    rw [hEq]; rfl
  · unfold Secp256k1.ecOnCurve at hOn
    by_cases hSz : p.size = 64
    · exact hSz
    · simp [hSz] at hOn

private theorem evB_noOpaque64_runL {F : EvalFam} (E : EcEvalLaws F)
    (bd : List ANFBinding) (iv : String)
    (hBody : ∀ s s', NoOpaque64State s → F.evB s bd = .ok s' → NoOpaque64State s') :
    ∀ (n : Nat) (s s' : State) (cur step : Int),
      NoOpaque64State s → F.runL bd iv n s cur step = .ok s' → NoOpaque64State s'
  | 0, s, s', _, _, hNo, h => by
      rw [E.laws.run0] at h; injection h with h; subst h; exact hNo
  | n + 1, s, s', cur, step, hNo, h => by
      rw [E.laws.runS] at h
      obtain ⟨s1, h1, h2⟩ := bindOk h
      have hPush : NoOpaque64State (s.enterLoopIter iv cur) :=
        ⟨hNo.1, fun kv hm => by
            simp only [State.enterLoopIter, List.mem_cons] at hm
            rcases hm with rfl | htl
            · intro _ hc; cases hc
            · exact hNo.2.1 kv htl,
         hNo.2.2⟩
      have hS1 := hBody _ s1 hPush h1
      have hPop : NoOpaque64State (s1.exitLoopIter iv) :=
        ⟨hS1.1, fun kv hm => hS1.2.1 kv (List.mem_filter.mp hm).1, hS1.2.2⟩
      exact evB_noOpaque64_runL E bd iv hBody n _ s' _ _ hPop h2

private theorem evB_noOpaque64 {F : EvalFam} (E : EcEvalLaws F) (hNoL : LeafNoOpaque64 F) :
    ∀ (bs : List ANFBinding) (s s' : State),
      noArrayLiteralBindings bs = true →
      NoOpaque64State s →
      F.evB s bs = .ok s' →
      NoOpaque64State s'
  | [], s, s', _, hNo, hEv => by
      rw [E.laws.bNil] at hEv; injection hEv with h; subst h; exact hNo
  | ⟨nm, v, loc⟩ :: rest, s, s', hNAL, hNo, hEv => by
      rw [E.laws.bCons] at hEv
      obtain ⟨⟨val, s1⟩, hV, hRest⟩ := bindOk hEv
      simp only [noArrayLiteralBindings, Bool.and_eq_true] at hNAL
      have hNALb := hNAL.1
      have hStep : NoOpaque64Val val ∧ NoOpaque64State s1 := by
        cases v with
        | arrayLiteral _ => unfold noArrayLiteralBinding at hNALb; cases hNALb
        | ifVal c t e r =>
            simp only [noArrayLiteralBinding, ANFBinding.value, Bool.and_eq_true] at hNALb
            by_cases hCT : lookupRef s c = .ok (.vBool true)
            · rw [E.laws.ifT s c t e r hCT] at hV
              obtain ⟨st, hSt, hRes⟩ := bindOk hV
              rw [ifRes_eq] at hRes; injection hRes with hEq
              have hS1 : s1 = st := (congrArg Prod.snd hEq).symm
              have hVal : val = ifValOf t true st := (congrArg Prod.fst hEq).symm
              subst s1 val
              have hStNo := evB_noOpaque64 E hNoL t s st hNALb.1 hNo hSt
              refine ⟨?_, hStNo⟩
              unfold ifValOf
              cases hLast : t.getLast? with
              | none => intro _ hc; cases hc
              | some lb =>
                  dsimp only
                  cases hLk : st.lookupBinding lb.name with
                  | none => simp only [Option.getD]; intro _ hc; cases hc
                  | some lv =>
                      simp only [Option.getD]
                      cases hF : st.bindings.find? (·.fst == lb.name) with
                      | none => unfold State.lookupBinding at hLk; rw [hF] at hLk; cases hLk
                      | some kv =>
                          unfold State.lookupBinding at hLk; rw [hF] at hLk; injection hLk with hKv; subst lv
                          exact hStNo.1 kv (List.mem_of_find?_eq_some hF)
            · by_cases hCF : lookupRef s c = .ok (.vBool false)
              · rw [E.laws.ifF s c t e r hCF] at hV
                obtain ⟨st, hSt, hRes⟩ := bindOk hV
                rw [ifRes_eq] at hRes; injection hRes with hEq
                have hS1 : s1 = st := (congrArg Prod.snd hEq).symm
                have hVal : val = ifValOf e false st := (congrArg Prod.fst hEq).symm
                subst s1 val
                have hStNo := evB_noOpaque64 E hNoL e s st hNALb.2 hNo hSt
                refine ⟨?_, hStNo⟩
                unfold ifValOf
                cases hLast : e.getLast? with
                | none => intro _ hc; cases hc
                | some lb =>
                    dsimp only
                    cases hLk : st.lookupBinding lb.name with
                    | none => simp only [Option.getD]; intro _ hc; cases hc
                    | some lv =>
                        simp only [Option.getD]
                        cases hF : st.bindings.find? (·.fst == lb.name) with
                        | none => unfold State.lookupBinding at hLk; rw [hF] at hLk; cases hLk
                        | some kv =>
                            unfold State.lookupBinding at hLk; rw [hF] at hLk; injection hLk with hKv; subst lv
                            exact hStNo.1 kv (List.mem_of_find?_eq_some hF)
              · have ⟨err, hErr⟩ := E.laws.ifBad s c t e r (fun bb => by cases bb <;> assumption)
                rw [hErr] at hV; cases hV
        | loop cnt bd iv st sp =>
            simp only [noArrayLiteralBinding, ANFBinding.value] at hNALb
            rw [E.laws.loopEq] at hV
            obtain ⟨sL, hSL, hOk⟩ := bindOk hV
            injection hOk with hEq
            have hS1 : s1 = sL := (congrArg Prod.snd hEq).symm
            have hVal : val = .vBool true := (congrArg Prod.fst hEq).symm
            subst s1 val
            refine ⟨(fun _ hc => by cases hc), ?_⟩
            exact evB_noOpaque64_runL E bd iv (fun a a' hn he => evB_noOpaque64 E hNoL bd a a' hNALb hn he) cnt s sL st sp hNo hSL
        | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _ | call _ _ | methodCall _ _ _ | assert _ | updateProp _ _ | getStateScript | checkPreimage _ _ _ | deserializeState _ | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | rawScript _ _ _ =>
            exact hNoL s _ val s1 rfl (fun _ hc => by cases hc) hNo hV
      exact evB_noOpaque64 E hNoL rest (s1.addBinding nm val) s' hNAL.2 (noOpaque64_addBinding hStep.2 nm hStep.1) hRest
termination_by bs => sizeOf bs

private theorem zeroPoint_eq_infinity : Secp256k1.zeroPoint = INFINITY_BYTES :=
  zeroPoint_eq_rep64

private theorem lastBindingName?_append_ne {xs ys : List ANFBinding} (hy : ys ≠ []) :
    lastBindingName? (xs ++ ys) = lastBindingName? ys := by
  unfold lastBindingName?
  rw [List.getLast?_append]
  cases h : ys.getLast? with
  | none => exact absurd (List.getLast?_eq_none_iff.mp h) hy
  | some _ => rfl

/-- Helper for Rule 12: `ecMul(G, sArg) → ecMulGen(sArg)`. -/
private theorem eval_rule12 {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2) (hGL : Secp256k1GroupLaw)
    {origNames rebound : List String} {env : EcSymEnv}
    {nm pArg sArg : String} {l1 l2 : Option SourceLoc}
    {s1 s2 : State} (hRel : PRel origNames s1 s2) (hEnv : SymEnvSound env s1)
    (hsIn : sArg ∈ origNames) (hG : symIsG env pArg = true) :
    ((∃ e1, F1.evB s1 [⟨nm, .call "ecMul" [pArg, sArg], l1⟩] = .error e1) ∧
     (∃ e2, F2.evB s2 [⟨nm, .call "ecMulGen" [sArg], l2⟩] = .error e2)) ∨
    ∃ s1' s2',
      F1.evB s1 [⟨nm, .call "ecMul" [pArg, sArg], l1⟩] = .ok s1' ∧
      F2.evB s2 [⟨nm, .call "ecMulGen" [sArg], l2⟩] = .ok s2' ∧
      PRel origNames s1' s2' ∧
      SymEnvSound (recordSymFact rebound env ⟨nm, .call "ecMulGen" [sArg], l2⟩) s1' := by
  have hLkG := symIsG_sound hGL hEnv hG
  have hsEq : lookupRef s2 sArg = lookupRef s1 sArg := (hRel.lookupRef_eq hsIn).symm
  cases hS : lookupRef s1 sArg with
  | error err =>
      refine Or.inl ⟨⟨err, ?_⟩, ⟨err, ?_⟩⟩
      · rw [E1.laws.bCons, E1.evEcMul, hLkG, hS]; rfl
      · rw [E2.laws.bCons, E2.evEcMulGen, hsEq, hS]; rfl
  | ok sv =>
      cases sv with
      | vBigint k =>
          have h1 : F1.evB s1 [⟨nm, .call "ecMul" [pArg, sArg], l1⟩] =
              .ok (s1.addBinding nm (.vBytes (Secp256k1.ecMulGen k))) := by
            rw [E1.laws.bCons, E1.evEcMul, hLkG, hS]
            simp only [Value.asBytes?, ecMulValid_G, ↓reduceIte, Bind.bind, Except.bind, (rule12_ecMul_G k).2]
            exact E1.laws.bNil _
          have h2 : F2.evB s2 [⟨nm, .call "ecMulGen" [sArg], l2⟩] =
              .ok (s2.addBinding nm (.vBytes (Secp256k1.ecMulGen k))) := by
            rw [E2.laws.bCons, E2.evEcMulGen, hsEq, hS]
            simp only [Bind.bind, Except.bind]; exact E2.laws.bNil _
          have h1G : F1.evB s1 [⟨nm, .call "ecMulGen" [sArg], l2⟩] =
              .ok (s1.addBinding nm (.vBytes (Secp256k1.ecMulGen k))) := by
            rw [E1.laws.bCons, E1.evEcMulGen, hS]
            simp only [Bind.bind, Except.bind]; exact E1.laws.bNil _
          exact Or.inr ⟨_, _, h1, h2, prelAddBothEq hRel nm _, recordSymFact_sound E1 hEnv h1G⟩
      | vBool _ | vBytes _ | vOpaque _ | vThis =>
          refine Or.inl ⟨⟨E1.callErr "ecMul", ?_⟩, ⟨E2.callErr "ecMulGen", ?_⟩⟩
          · rw [E1.laws.bCons, E1.evEcMul, hLkG, hS]; rfl
          · rw [E2.laws.bCons, E2.evEcMulGen, hsEq, hS]; rfl

/-- Rules 5 & 6 (`ecMulGen`) soundness helper. -/
private theorem eval_matchRewriteStep_ecMulGen {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2) (hGL : Secp256k1GroupLaw)
    {origNames rebound : List String} {env env2 : EcSymEnv}
    {nm : String} {sArg : TempRef} {l1 : Option SourceLoc} {bs2 rest2 : List ANFBinding}
    (hStep : matchRewriteEcMulGen origNames rebound env nm sArg bs2 = some (env2, rest2))
    {s1 s2 : State} (hRel : PRel origNames s1 s2)
    (hEnv : SymEnvSound env s1) :
    ∃ pre, bs2 = pre ++ rest2 ∧
      pre ≠ [] ∧ lastBindingName? pre = some nm ∧
      ((∃ e1, F1.evB s1 [⟨nm, .call "ecMulGen" [sArg], l1⟩] = .error e1) ∧ (∃ e2, F2.evB s2 pre = .error e2) ∨
       ∃ s1' s2', F1.evB s1 [⟨nm, .call "ecMulGen" [sArg], l1⟩] = .ok s1' ∧ F2.evB s2 pre = .ok s2' ∧
         PRel origNames s1' s2' ∧ SymEnvSound env2 s1') := by
  have hInv : ∀ (s1' : State), F1.evB s1 [⟨nm, .call "ecMulGen" [sArg], l1⟩] = .ok s1' →
      mayClearPropsBinding ⟨nm, .call "ecMulGen" [sArg], l1⟩ = false →
      collectMutatedNamesBinding ⟨nm, .call "ecMulGen" [sArg], l1⟩ = [nm] →
      SymEnvSound (dropEnvAffected [nm] env) s1' := by
    intro s1' hEv hClr hMut
    have hI := invalidateEnvAfter_sound E1 hEnv hEv
    unfold invalidateEnvAfter at hI; rw [hClr, hMut] at hI; exact hI
  unfold matchRewriteEcMulGen at hStep
  dsimp only at hStep
  cases bs2 with
        | nil => cases hStep
        | cons b2 r2 =>
            rcases b2 with ⟨n2, v2, l2⟩
            dsimp only [ANFBinding.name, ANFBinding.value] at hStep
            by_cases hBad : (n2 != nm || !origNames.contains sArg) = true
            · rw [if_pos hBad] at hStep; cases hStep
            · rw [if_neg hBad] at hStep
              simp only [Bool.or_eq_true, bne_iff_ne, Bool.not_eq_true', not_or] at hBad
              have hNm : n2 = nm := Classical.not_not.mp hBad.1; subst n2
              cases hK : symIsConstInt env sArg with
              | none => rw [hK] at hStep; cases hStep
              | some k =>
                  rw [hK] at hStep
                  have hLkK := symIsConstInt_sound hEnv hK
                  cases v2 with
                  | loadConst c2 =>
                      cases c2 with
                      | bytes bs =>
                          by_cases hk0 : k = 0
                          · subst hk0
                            simp only [decide_eq_true_eq] at hStep
                            split at hStep
                            · rename_i hBs
                              injection hStep with hP; cases hP
                              have hBsEq : bs = INFINITY_BYTES := byteArray_eq_of_toList hBs
                              subst hBsEq
                              refine ⟨[⟨nm, .loadConst (.bytes INFINITY_BYTES), l2⟩], rfl, by simp, rfl, Or.inr ?_⟩
                              have h1 : F1.evB s1 [⟨nm, .call "ecMulGen" [sArg], l1⟩] =
                                  .ok (s1.addBinding nm (.vBytes INFINITY_BYTES)) := by
                                rw [E1.laws.bCons, E1.evEcMulGen, hLkK]
                                simp only [Bind.bind, Except.bind, rule5_ecMulGen_zero hGL]
                                exact E1.laws.bNil _
                              have h2 : F2.evB s2 [⟨nm, .loadConst (.bytes INFINITY_BYTES), l2⟩] =
                                  .ok (s2.addBinding nm (.vBytes INFINITY_BYTES)) := by
                                rw [E2.laws.bCons, E2.evLoadConst]; simp only [Except.bind]; exact E2.laws.bNil _
                              refine ⟨_, _, h1, h2, prelAddBothEq hRel nm _, ?_⟩
                              have hB := hInv _ h1 (by unfold mayClearPropsBinding; rfl) (by unfold collectMutatedNamesBinding; rfl)
                              split
                              · exact hB
                              · exact symSet_sound hB lookupRef_addBinding_self_ec
                            · cases hStep
                          · by_cases hk1 : k = 1
                            · subst hk1
                              simp only [decide_eq_true_eq] at hStep
                              split at hStep
                              · rename_i hBs
                                injection hStep with hP; cases hP
                                have hBsEq : bs = G_BYTES := byteArray_eq_of_toList hBs
                                subst hBsEq
                                refine ⟨[⟨nm, .loadConst (.bytes G_BYTES), l2⟩], rfl, by simp, rfl, Or.inr ?_⟩
                                have h1 : F1.evB s1 [⟨nm, .call "ecMulGen" [sArg], l1⟩] =
                                    .ok (s1.addBinding nm (.vBytes G_BYTES)) := by
                                  rw [E1.laws.bCons, E1.evEcMulGen, hLkK]
                                  simp only [Bind.bind, Except.bind, rule6_ecMulGen_one hGL]
                                  exact E1.laws.bNil _
                                have h2 : F2.evB s2 [⟨nm, .loadConst (.bytes G_BYTES), l2⟩] =
                                    .ok (s2.addBinding nm (.vBytes G_BYTES)) := by
                                  rw [E2.laws.bCons, E2.evLoadConst]; simp only [Except.bind]; exact E2.laws.bNil _
                                refine ⟨_, _, h1, h2, prelAddBothEq hRel nm _, ?_⟩
                                have hB := hInv _ h1 (by unfold mayClearPropsBinding; rfl) (by unfold collectMutatedNamesBinding; rfl)
                                split
                                · exact hB
                                · exact symSet_sound hB lookupRef_addBinding_self_ec
                              · cases hStep
                            · cases k with
                              | ofNat n =>
                                  cases n with
                                  | zero => exact absurd rfl hk0
                                  | succ m =>
                                      cases m with
                                      | zero => exact absurd rfl hk1
                                      | succ _ => cases hStep
                              | negSucc _ => cases hStep
                      | _ => simp at hStep
                  | _ => simp at hStep

/-- Rules 3, 4, 9, 12 (`ecMul`) soundness helper. -/
private theorem eval_matchRewriteStep_ecMul {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2) (hGL : Secp256k1GroupLaw)
    {origNames rebound : List String} {env env2 : EcSymEnv}
    {nm : String} {pArg sArg : TempRef} {l1 : Option SourceLoc} {bs2 rest2 : List ANFBinding}
    (hStep : matchRewriteEcMul origNames rebound env nm pArg sArg bs2 = some (env2, rest2))
    {s1 s2 : State} (hRel : PRel origNames s1 s2)
    (hEnv : SymEnvSound env s1) (hNo : NoOpaque64State s1) :
    ∃ pre, bs2 = pre ++ rest2 ∧
      pre ≠ [] ∧ lastBindingName? pre = some nm ∧
      ((∃ e1, F1.evB s1 [⟨nm, .call "ecMul" [pArg, sArg], l1⟩] = .error e1) ∧ (∃ e2, F2.evB s2 pre = .error e2) ∨
       ∃ s1' s2', F1.evB s1 [⟨nm, .call "ecMul" [pArg, sArg], l1⟩] = .ok s1' ∧ F2.evB s2 pre = .ok s2' ∧
         PRel origNames s1' s2' ∧ SymEnvSound env2 s1') := by
  have hInv : ∀ (s1' : State), F1.evB s1 [⟨nm, .call "ecMul" [pArg, sArg], l1⟩] = .ok s1' →
      mayClearPropsBinding ⟨nm, .call "ecMul" [pArg, sArg], l1⟩ = false →
      collectMutatedNamesBinding ⟨nm, .call "ecMul" [pArg, sArg], l1⟩ = [nm] →
      SymEnvSound (dropEnvAffected [nm] env) s1' := by
    intro s1' hEv hClr hMut
    have hI := invalidateEnvAfter_sound E1 hEnv hEv
    unfold invalidateEnvAfter at hI; rw [hClr, hMut] at hI; exact hI
  unfold matchRewriteEcMul at hStep
  dsimp only at hStep
  by_cases hIn : (!origNames.contains pArg || !origNames.contains sArg) = true
  · rw [if_pos hIn] at hStep; cases hStep
  ·       rw [if_neg hIn] at hStep
          simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_false] at hIn
          have hpIn : pArg ∈ origNames := List.contains_iff_mem.mp hIn.1
          have hsIn : sArg ∈ origNames := List.contains_iff_mem.mp hIn.2
          split at hStep
          · -- Rule 4: ecMul(p, 0) → mulGate(p) ++ [O]
            rename_i hK
            have hLkK := symIsConstInt_sound hEnv hK
            cases hG : matchMulGate origNames pArg bs2 with
            | none => rw [hG] at hStep; cases hStep
            | some tail =>
                rw [hG] at hStep
                cases tail with
                | nil => cases hStep
                | cons b2 r2 =>
                    rcases b2 with ⟨n2, v2, l2⟩
                    dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                    split at hStep
                    · rename_i hC
                      injection hStep with hP; cases hP
                      simp only [Bool.and_eq_true, beq_iff_eq] at hC
                      have hV2 := isInfinityVal_sound hC.2
                      subst v2; have hNm : n2 = nm := hC.1; subst n2
                      obtain ⟨gPre, hBs2, hGateEv⟩ := eval_matchMulGate E2 hG hpIn hRel
                      refine ⟨gPre ++ [⟨nm, .loadConst (.bytes INFINITY_BYTES), l2⟩], ?_, by simp, ?_, ?_⟩
                      · rw [hBs2]; simp
                      · rw [lastBindingName?_append_ne (by simp)]; rfl
                      · cases hP : lookupRef s1 pArg with
                        | error err =>
                            rw [hP] at hGateEv; obtain ⟨e2, hE2⟩ := hGateEv
                            refine Or.inl ⟨⟨err, ?_⟩, ⟨e2, ?_⟩⟩
                            · rw [E1.laws.bCons, E1.evEcMul, hP]; rfl
                            · rw [evB_append E2.laws, hE2]; rfl
                        | ok qv =>
                            rw [hP] at hGateEv; dsimp only at hGateEv
                            cases hAs : qv.asBytes? with
                            | none =>
                                rw [hAs] at hGateEv; obtain ⟨e2, hE2⟩ := hGateEv
                                refine Or.inl ⟨⟨E1.callErr "ecMul", ?_⟩, ⟨e2, ?_⟩⟩
                                · rw [E1.laws.bCons, E1.evEcMul, hP, hLkK]; simp only [Bind.bind, Except.bind]; rw [hAs]
                                · rw [evB_append E2.laws, hE2]; rfl
                            | some pt =>
                                rw [hAs] at hGateEv; dsimp only at hGateEv
                                cases hMV : Secp256k1.ecMulValid pt with
                                | false =>
                                    simp only [hMV, Bool.false_eq_true, ↓reduceIte] at hGateEv
                                    obtain ⟨e2, hE2⟩ := hGateEv
                                    refine Or.inl ⟨⟨.assertFailed, ?_⟩, ⟨e2, ?_⟩⟩
                                    · rw [E1.laws.bCons, E1.evEcMul, hP, hLkK]; simp only [Bind.bind, Except.bind]; rw [hAs]; simp [hMV]
                                    · rw [evB_append E2.laws, hE2]; rfl
                                | true =>
                                    simp only [hMV, ↓reduceIte] at hGateEv
                                    obtain ⟨s2g, hG2, hRelG⟩ := hGateEv
                                    have h1 : F1.evB s1 [⟨nm, .call "ecMul" [pArg, sArg], l1⟩] =
                                        .ok (s1.addBinding nm (.vBytes INFINITY_BYTES)) := by
                                      rw [E1.laws.bCons, E1.evEcMul, hP, hLkK]
                                      simp only [Bind.bind, Except.bind]; rw [hAs]
                                      simp only [hMV, ↓reduceIte, hGL.ecMul_zero pt hMV]
                                      exact E1.laws.bNil _
                                    have h2 : F2.evB s2 (gPre ++ [⟨nm, .loadConst (.bytes INFINITY_BYTES), l2⟩]) =
                                        .ok (s2g.addBinding nm (.vBytes INFINITY_BYTES)) := by
                                      rw [evB_append E2.laws, hG2]; simp only [Except.bind]
                                      rw [E2.laws.bCons, E2.evLoadConst]; simp only [Except.bind]; exact E2.laws.bNil _
                                    refine Or.inr ⟨_, _, h1, h2, prelAddBothEq hRelG nm _, ?_⟩
                                    have hB := hInv _ h1 (by unfold mayClearPropsBinding; rfl) (by unfold collectMutatedNamesBinding; rfl)
                                    split
                                    · exact hB
                                    · exact symSet_sound hB lookupRef_addBinding_self_ec
                    · cases hStep
          · -- Rule 3: ecMul(p, 1) → mulGate(p) ++ [@ref:p]
            rename_i hK
            have hLkK := symIsConstInt_sound hEnv hK
            cases hG : matchMulGate origNames pArg bs2 with
            | none => rw [hG] at hStep; cases hStep
            | some tail =>
                rw [hG] at hStep
                cases tail with
                | nil => cases hStep
                | cons b2 r2 =>
                    rcases b2 with ⟨n2, v2, l2⟩
                    dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                    split at hStep
                    · rename_i hNmB; have hNm : n2 = nm := beq_iff_eq.mp hNmB; subst n2
                      cases v2 with
                      | loadConst c2 =>
                          cases c2 with
                          | refAlias r =>
                              dsimp only at hStep
                              split at hStep
                              · rename_i hrEq; have hr : r = pArg := beq_iff_eq.mp hrEq; subst r
                                injection hStep with hP; cases hP
                                obtain ⟨gPre, hBs2, hGateEv⟩ := eval_matchMulGate E2 hG hpIn hRel
                                refine ⟨gPre ++ [⟨nm, .loadConst (.refAlias pArg), l2⟩], ?_, by simp, ?_, ?_⟩
                                · rw [hBs2]; simp
                                · rw [lastBindingName?_append_ne (by simp)]; rfl
                                · cases hP : lookupRef s1 pArg with
                                  | error err =>
                                      rw [hP] at hGateEv; obtain ⟨e2, hE2⟩ := hGateEv
                                      refine Or.inl ⟨⟨err, ?_⟩, ⟨e2, ?_⟩⟩
                                      · rw [E1.laws.bCons, E1.evEcMul, hP]; rfl
                                      · rw [evB_append E2.laws, hE2]; rfl
                                  | ok qv =>
                                      rw [hP] at hGateEv; dsimp only at hGateEv
                                      cases hAs : qv.asBytes? with
                                      | none =>
                                          rw [hAs] at hGateEv; obtain ⟨e2, hE2⟩ := hGateEv
                                          refine Or.inl ⟨⟨E1.callErr "ecMul", ?_⟩, ⟨e2, ?_⟩⟩
                                          · rw [E1.laws.bCons, E1.evEcMul, hP, hLkK]; simp only [Bind.bind, Except.bind]; rw [hAs]
                                          · rw [evB_append E2.laws, hE2]; rfl
                                      | some pt =>
                                          rw [hAs] at hGateEv; dsimp only at hGateEv
                                          cases hMV : Secp256k1.ecMulValid pt with
                                          | false =>
                                              simp only [hMV, Bool.false_eq_true, ↓reduceIte] at hGateEv
                                              obtain ⟨e2, hE2⟩ := hGateEv
                                              refine Or.inl ⟨⟨.assertFailed, ?_⟩, ⟨e2, ?_⟩⟩
                                              · rw [E1.laws.bCons, E1.evEcMul, hP, hLkK]; simp only [Bind.bind, Except.bind]; rw [hAs]; simp [hMV]
                                              · rw [evB_append E2.laws, hE2]; rfl
                                          | true =>
                                              simp only [hMV, ↓reduceIte] at hGateEv
                                              obtain ⟨s2g, hG2, hRelG⟩ := hGateEv
                                              have hQvEq := noOpaque64_of_asBytes64 hNo hP hAs (ecMulValid_size_64 hMV)
                                              subst hQvEq
                                              have h1 : F1.evB s1 [⟨nm, .call "ecMul" [pArg, sArg], l1⟩] =
                                                  .ok (s1.addBinding nm (.vBytes pt)) := by
                                                rw [E1.laws.bCons, E1.evEcMul, hP, hLkK]
                                                simp only [Value.asBytes?, hMV, ↓reduceIte, Bind.bind, Except.bind, hGL.ecMul_one pt hMV]
                                                exact E1.laws.bNil _
                                              have h2 : F2.evB s2 (gPre ++ [⟨nm, .loadConst (.refAlias pArg), l2⟩]) =
                                                  .ok (s2g.addBinding nm (.vBytes pt)) := by
                                                rw [evB_append E2.laws, hG2]; simp only [Except.bind]
                                                rw [E2.laws.bCons, E2.evLoadConst]; dsimp only
                                                rw [(hRelG.lookupRef_eq hpIn).symm, hP]
                                                simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]; exact E2.laws.bNil _
                                              have h1Alias : F1.evB s1 [⟨nm, .loadConst (.refAlias pArg), l2⟩] =
                                                  .ok (s1.addBinding nm (.vBytes pt)) := by
                                                rw [E1.laws.bCons, E1.evLoadConst]; dsimp only
                                                rw [hP]
                                                simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]; exact E1.laws.bNil _
                                              exact Or.inr ⟨_, _, h1, h2, prelAddBothEq hRelG nm _, recordSymFact_sound E1 hEnv h1Alias⟩
                              · cases hStep
                          | _ => cases hStep
                      | _ => cases hStep
                    · cases hStep
          · -- k2 ≠ 0 ∧ k2 ≠ 1: Rule 12 or Rule 9
            rename_i k2 hk0 hk1 hK
            have hLkK := symIsConstInt_sound hEnv hK
            have hAfterK := hStep
            cases hG : symIsG env pArg with
                  | true =>
                      rw [hG] at hAfterK; simp only [↓reduceIte] at hAfterK
                      cases bs2 with
                      | nil => cases hAfterK
                      | cons b2 r2 =>
                          rcases b2 with ⟨n2, v2, l2⟩
                          dsimp only [ANFBinding.name, ANFBinding.value] at hAfterK
                          split at hAfterK
                          · rename_i hNmB; have hNm : n2 = nm := beq_iff_eq.mp hNmB; subst n2
                            cases v2 with
                            | call fn2 a2 =>
                                split at hAfterK
                                · rename_i s2a hC2
                                  injection hC2 with _ hA2; subst fn2 a2
                                  split at hAfterK
                                  · rename_i hsEq; have hs : s2a = sArg := beq_iff_eq.mp hsEq; subst s2a
                                    injection hAfterK with hP; cases hP
                                    exact ⟨[⟨nm, .call "ecMulGen" [sArg], l2⟩], rfl, by simp, rfl,
                                      eval_rule12 E1 E2 hGL hRel hEnv hsIn hG⟩
                                  · cases hAfterK
                                · cases hAfterK
                            | _ => cases hAfterK
                          · cases hAfterK
                  | false =>
                      -- Rule 9: ecMul(ecMul(p, k1), k2) → [bk = normScalar(k1*k2), b2 = ecMul(pOut, bk)]
                      rw [hG] at hAfterK; simp only [Bool.false_eq_true, ↓reduceIte] at hAfterK
                      cases hF : symFactOf env pArg with
                      | none => rw [hF] at hAfterK; cases hAfterK
                      | some fact =>
                          rw [hF] at hAfterK
                          cases fact with
                          | isMul pCanon k1 =>
                              cases bs2 with
                              | nil => cases hAfterK
                              | cons bk tail =>
                                  cases tail with
                                  | nil => cases hAfterK
                                  | cons b2 r2 =>
                                      rcases bk with ⟨nk, vk, lk⟩
                                      rcases b2 with ⟨n2, v2, l2⟩
                                      dsimp only [ANFBinding.name, ANFBinding.value] at hAfterK
                                      split at hAfterK
                                      · rename_i hFresh
                                        simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hFresh
                                        have hNm : n2 = nm := hFresh.2; subst n2
                                        have hNkNotIn : nk ∉ origNames := fun h => by
                                          rw [List.contains_iff_mem.mpr h] at hFresh; cases hFresh.1
                                        split at hAfterK
                                        · rename_i prod pOut kOut
                                          split at hAfterK
                                          · rename_i hCond
                                            injection hAfterK with hP; cases hP
                                            simp only [Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at hCond
                                            obtain ⟨⟨⟨⟨hProd, hKOut⟩, hpOutInB⟩, _⟩, hCan⟩ := hCond
                                            subst prod kOut
                                            have hpOutIn : pOut ∈ origNames := List.contains_iff_mem.mp hpOutInB
                                            have hFact := symFactOf_sound hEnv hF
                                            obtain ⟨qv, pt, hLkPC, hAs, hMV, hLkPArgC⟩ := hFact
                                            have hLkPArg : lookupRef s1 pArg = .ok (.vBytes (Secp256k1.ecMul pt k1)) := by
                                              rw [← symCanon_sound hEnv pArg]; exact hLkPArgC
                                            have hLkPOut1 : lookupRef s1 pOut = .ok qv := by
                                              rw [← symCanon_sound hEnv pOut, hCan]; exact hLkPC
                                            have hLkPOut2 : lookupRef s2 pOut = .ok qv :=
                                              (hRel.lookupRef_eq hpOutIn).symm.trans hLkPOut1
                                            have hNePOut : nk ≠ pOut := fun h => hNkNotIn (h ▸ hpOutIn)
                                            have hMV1 : Secp256k1.ecMulValid (Secp256k1.ecMul pt k1) = true :=
                                              hGL.ecMul_valid_pres pt k1 hMV
                                            have h1 : F1.evB s1 [⟨nm, .call "ecMul" [pArg, sArg], l1⟩] =
                                                .ok (s1.addBinding nm (.vBytes (Secp256k1.ecMul pt (normScalar (k1 * k2))))) := by
                                              rw [E1.laws.bCons, E1.evEcMul, hLkPArg, hLkK]
                                              simp only [Value.asBytes?, hMV1, ↓reduceIte, Bind.bind, Except.bind,
                                                hGL.ecMul_mul pt k1 k2 hMV]
                                              exact E1.laws.bNil _
                                            have h2 : F2.evB s2 [⟨nk, .loadConst (.int (normScalar (k1 * k2))), lk⟩,
                                                                  ⟨nm, .call "ecMul" [pOut, nk], l2⟩] =
                                                .ok ((s2.addBinding nk (.vBigint (normScalar (k1 * k2)))).addBinding nm
                                                  (.vBytes (Secp256k1.ecMul pt (normScalar (k1 * k2))))) := by
                                              rw [E2.laws.bCons, E2.evLoadConst]; simp only [Except.bind]
                                              rw [E2.laws.bCons, E2.evEcMul, lookupRef_addBinding_ne_ec hNePOut, hLkPOut2,
                                                lookupRef_addBinding_self_ec]
                                              simp only [Bind.bind, Except.bind]; rw [hAs]
                                              simp only [hMV, ↓reduceIte]; exact E2.laws.bNil _
                                            refine ⟨[⟨nk, .loadConst (.int (normScalar (k1 * k2))), lk⟩,
                                                     ⟨nm, .call "ecMul" [pOut, nk], l2⟩], rfl, by simp, rfl,
                                                    Or.inr ⟨_, _, h1, h2, prelAddBothEq (prelAddRight hRel nk _ hNkNotIn) nm _, ?_⟩⟩
                                            have hB := hInv _ h1 (by unfold mayClearPropsBinding; rfl) (by unfold collectMutatedNamesBinding; rfl)
                                            split
                                            · rename_i hNePC
                                              have hNe : nm ≠ pCanon := Ne.symm (bne_iff_ne.mp hNePC)
                                              split
                                              · exact hB
                                              · apply symSet_sound hB
                                                refine ⟨qv, pt, ?_, hAs, hMV, lookupRef_addBinding_self_ec⟩
                                                rw [lookupRef_addBinding_ne_ec hNe]; exact hLkPC
                                            · exact hB
                                          · cases hAfterK
                                        · cases hAfterK
                                      · cases hAfterK
                          | _ => cases hAfterK
          · -- Rule 12 (non-constant scalar)
              cases hG : symIsG env pArg with
              | false => rw [hG] at hStep; cases hStep
              | true =>
                  rw [hG] at hStep; simp only [↓reduceIte] at hStep
                  cases bs2 with
                  | nil => cases hStep
                  | cons b2 r2 =>
                      rcases b2 with ⟨n2, v2, l2⟩
                      dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                      split at hStep
                      · rename_i hNmB; have hNm : n2 = nm := beq_iff_eq.mp hNmB; subst n2
                        cases v2 with
                        | call fn2 a2 =>
                            split at hStep
                            · rename_i s2a hC2
                              injection hC2 with _ hA2; subst fn2 a2
                              split at hStep
                              · rename_i hsEq; have hs : s2a = sArg := beq_iff_eq.mp hsEq; subst s2a
                                injection hStep with hP; cases hP
                                exact ⟨[⟨nm, .call "ecMulGen" [sArg], l2⟩], rfl, by simp, rfl,
                                  eval_rule12 E1 E2 hGL hRel hEnv hsIn hG⟩
                              · cases hStep
                            · cases hStep
                        | _ => cases hStep
                      · cases hStep

private theorem eval_ecAdd_ok {F1 : EvalFam} (E1 : EcEvalLaws F1)
    {s1 : State} {nm : String} {lArg rArg : TempRef} {l1 : Option SourceLoc}
    {lv rv : Value} {p q res : ByteArray}
    (hL : lookupRef s1 lArg = .ok lv) (hR : lookupRef s1 rArg = .ok rv)
    (hAsL : lv.asBytes? = some p) (hAsR : rv.asBytes? = some q)
    (hAV : Secp256k1.ecAddValid p q = true) (hAD : Secp256k1.ecAddDirect p q = res) :
    F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] = .ok (s1.addBinding nm (.vBytes res)) := by
  have hV : F1.evV s1 (.call "ecAdd" [lArg, rArg]) = .ok (.vBytes res, s1) := by
    rw [E1.evEcAdd, hL, hR]
    simp only [Bind.bind, Except.bind, hAsL, hAsR, hAV, ↓reduceIte, hAD]
  rw [E1.laws.bCons, hV]
  exact E1.laws.bNil _

private theorem eval_ecAdd_fail {F1 : EvalFam} (E1 : EcEvalLaws F1)
    {s1 : State} {nm : String} {lArg rArg : TempRef} {l1 : Option SourceLoc}
    {lv rv : Value} {p q : ByteArray}
    (hL : lookupRef s1 lArg = .ok lv) (hR : lookupRef s1 rArg = .ok rv)
    (hAsL : lv.asBytes? = some p) (hAsR : rv.asBytes? = some q)
    (hAV : Secp256k1.ecAddValid p q = false) :
    F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] = .error .assertFailed := by
  have hV : F1.evV s1 (.call "ecAdd" [lArg, rArg]) = .error .assertFailed := by
    rw [E1.evEcAdd, hL, hR]
    simp only [Bind.bind, Except.bind, hAsL, hAsR, hAV, Bool.false_eq_true, ↓reduceIte]
  rw [E1.laws.bCons, hV]; rfl

private theorem eval_ecNegate_ok {F1 : EvalFam} (E1 : EcEvalLaws F1)
    {s1 : State} {nm : String} {xArg : TempRef} {l1 : Option SourceLoc}
    {q res : ByteArray}
    (hLkX : lookupRef s1 xArg = .ok (.vBytes q))
    (hSz : q.size = 64)
    (hX : Secp256k1.pointX q < Secp256k1.FIELD_P)
    (hY : Secp256k1.pointY q < Secp256k1.FIELD_P)
    (hRes : Secp256k1.ecNegateRaw q = res) :
    F1.evB s1 [⟨nm, .call "ecNegate" [xArg], l1⟩] = .ok (s1.addBinding nm (.vBytes res)) := by
  have hV : F1.evV s1 (.call "ecNegate" [xArg]) = .ok (.vBytes res, s1) := by
    rw [E1.evEcNegate, hLkX]
    change (if q.size = 64 ∧ Secp256k1.pointX q < Secp256k1.FIELD_P ∧ Secp256k1.pointY q < Secp256k1.FIELD_P then
      Except.ok (Value.vBytes (Secp256k1.ecNegateRaw q), s1) else Except.error EvalError.assertFailed) =
      Except.ok (Value.vBytes res, s1)
    rw [if_pos ⟨hSz, hX, hY⟩, hRes]
  rw [E1.laws.bCons, hV]
  exact E1.laws.bNil _

/-- Rules 1, 2, 8, 8r, 10, 11 (`ecAdd`) soundness helper. -/
private theorem eval_matchRewriteStep_ecAdd {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2) (hGL : Secp256k1GroupLaw)
    {origNames rebound : List String} {env env2 : EcSymEnv}
    {nm : String} {lArg rArg : TempRef} {l1 : Option SourceLoc} {bs2 rest2 : List ANFBinding}
    (hStep : matchRewriteEcAdd origNames rebound env nm lArg rArg bs2 = some (env2, rest2))
    {s1 s2 : State} (hRel : PRel origNames s1 s2)
    (hEnv : SymEnvSound env s1) (hNo : NoOpaque64State s1) :
    ∃ pre, bs2 = pre ++ rest2 ∧
      pre ≠ [] ∧ lastBindingName? pre = some nm ∧
      ((∃ e1, F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] = .error e1) ∧ (∃ e2, F2.evB s2 pre = .error e2) ∨
       ∃ s1' s2', F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] = .ok s1' ∧ F2.evB s2 pre = .ok s2' ∧
         PRel origNames s1' s2' ∧ SymEnvSound env2 s1') := by
  have hInv : ∀ (s1' : State), F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] = .ok s1' →
      mayClearPropsBinding ⟨nm, .call "ecAdd" [lArg, rArg], l1⟩ = false →
      collectMutatedNamesBinding ⟨nm, .call "ecAdd" [lArg, rArg], l1⟩ = [nm] →
      SymEnvSound (dropEnvAffected [nm] env) s1' := by
    intro s1' hEv hClr hMut
    have hI := invalidateEnvAfter_sound E1 hEnv hEv
    unfold invalidateEnvAfter at hI; rw [hClr, hMut] at hI; exact hI
  unfold matchRewriteEcAdd at hStep
  dsimp only at hStep
  by_cases hIn : (!origNames.contains lArg || !origNames.contains rArg) = true
  · rw [if_pos hIn] at hStep; cases hStep
  ·       rw [if_neg hIn] at hStep
          simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_false] at hIn
          have hlIn : lArg ∈ origNames := List.contains_iff_mem.mp hIn.1
          have hrIn : rArg ∈ origNames := List.contains_iff_mem.mp hIn.2
          cases hRInf : symIsInf env rArg with
          | true =>
              -- Rule 1: ecAdd(lArg, O) → addGate(lArg) ++ [@ref:lArg]
              rw [hRInf] at hStep; simp only [↓reduceIte] at hStep
              have hLkR := symIsInf_sound hGL hEnv hRInf
              cases hG : matchAddGate origNames lArg bs2 with
              | none => rw [hG] at hStep; cases hStep
              | some tail =>
                  rw [hG] at hStep
                  cases tail with
                  | nil => cases hStep
                  | cons b2 r2 =>
                      rcases b2 with ⟨n2, v2, l2⟩
                      dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                      split at hStep
                      · rename_i hNmB; have hNm : n2 = nm := beq_iff_eq.mp hNmB; subst n2
                        split at hStep
                        · rename_i r
                          split at hStep
                          ·       rename_i hrEq; have hr : r = lArg := beq_iff_eq.mp hrEq; subst r
                                  injection hStep with hP; cases hP
                                  obtain ⟨gPre, hBs2, hGateEv⟩ := eval_matchAddGate E2 hG hlIn hRel
                                  refine ⟨gPre ++ [⟨nm, .loadConst (.refAlias lArg), l2⟩], ?_, by simp, ?_, ?_⟩
                                  · rw [hBs2]; simp
                                  · rw [lastBindingName?_append_ne (by simp)]; rfl
                                  · cases hL : lookupRef s1 lArg with
                                    | error err =>
                                        rw [hL] at hGateEv; obtain ⟨e2, hE2⟩ := hGateEv
                                        refine Or.inl ⟨⟨err, ?_⟩, ⟨e2, ?_⟩⟩
                                        · rw [E1.laws.bCons, E1.evEcAdd, hL]; rfl
                                        · rw [evB_append E2.laws, hE2]; rfl
                                    | ok qv =>
                                        rw [hL] at hGateEv; dsimp only at hGateEv
                                        cases hAs : qv.asBytes? with
                                        | none =>
                                            rw [hAs] at hGateEv; obtain ⟨e2, hE2⟩ := hGateEv
                                            refine Or.inl ⟨⟨E1.callErr "ecAdd", ?_⟩, ⟨e2, ?_⟩⟩
                                            · rw [E1.laws.bCons, E1.evEcAdd, hL, hLkR]; simp only [Bind.bind, Except.bind]; rw [hAs]
                                            · rw [evB_append E2.laws, hE2]; rfl
                                        | some p =>
                                            rw [hAs] at hGateEv; dsimp only at hGateEv
                                            have ⟨hR1V, hR1D⟩ := rule1_ecAdd_zeroRight p
                                            by_cases hOk : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P
                                            · simp only [hOk] at hGateEv
                                              obtain ⟨s2g, hG2, hRelG⟩ := hGateEv
                                              have hQvEq := noOpaque64_of_asBytes64 hNo hL hAs hOk.1
                                              subst hQvEq
                                              have hAV : Secp256k1.ecAddValid p Secp256k1.zeroPoint = true := hR1V.mpr hOk
                                              have h1 : F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] =
                                                  .ok (s1.addBinding nm (.vBytes p)) :=
                                                eval_ecAdd_ok E1 hL (zeroPoint_eq_infinity ▸ hLkR) rfl rfl hAV (hR1D hAV)
                                              have h2 : F2.evB s2 (gPre ++ [⟨nm, .loadConst (.refAlias lArg), l2⟩]) =
                                                  .ok (s2g.addBinding nm (.vBytes p)) := by
                                                rw [evB_append E2.laws, hG2]; simp only [Except.bind]
                                                rw [E2.laws.bCons, E2.evLoadConst]; dsimp only
                                                rw [(hRelG.lookupRef_eq hlIn).symm, hL]
                                                simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]; exact E2.laws.bNil _
                                              have h1Alias : F1.evB s1 [⟨nm, .loadConst (.refAlias lArg), l2⟩] =
                                                  .ok (s1.addBinding nm (.vBytes p)) := by
                                                rw [E1.laws.bCons, E1.evLoadConst]; dsimp only
                                                rw [hL]
                                                simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]; exact E1.laws.bNil _
                                              exact Or.inr ⟨_, _, h1, h2, prelAddBothEq hRelG nm _, recordSymFact_sound E1 hEnv h1Alias⟩
                                            · simp only [hOk, ↓reduceIte] at hGateEv
                                              obtain ⟨e2, hE2⟩ := hGateEv
                                              have hAVF : Secp256k1.ecAddValid p Secp256k1.zeroPoint = false := by
                                                cases hV : Secp256k1.ecAddValid p Secp256k1.zeroPoint
                                                · rfl
                                                · exact absurd (hR1V.mp hV) hOk
                                              refine Or.inl ⟨⟨.assertFailed, eval_ecAdd_fail E1 hL (zeroPoint_eq_infinity ▸ hLkR) hAs rfl hAVF⟩, ⟨e2, ?_⟩⟩
                                              · rw [evB_append E2.laws, hE2]; rfl
                          · cases hStep
                        · cases hStep
                      · cases hStep
          | false =>
              rw [hRInf] at hStep; simp only [Bool.false_eq_true, ↓reduceIte] at hStep
              cases hLInf : symIsInf env lArg with
              | true =>
                  -- Rule 2: ecAdd(O, rArg) → addGate(rArg) ++ [@ref:rArg]
                  rw [hLInf] at hStep; simp only [↓reduceIte] at hStep
                  have hLkL := symIsInf_sound hGL hEnv hLInf
                  cases hG : matchAddGate origNames rArg bs2 with
                  | none => rw [hG] at hStep; cases hStep
                  | some tail =>
                      rw [hG] at hStep
                      cases tail with
                      | nil => cases hStep
                      | cons b2 r2 =>
                          rcases b2 with ⟨n2, v2, l2⟩
                          dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                          split at hStep
                          · rename_i hNmB; have hNm : n2 = nm := beq_iff_eq.mp hNmB; subst n2
                            split at hStep
                            · rename_i r
                              split at hStep
                              ·       rename_i hrEq; have hr : r = rArg := beq_iff_eq.mp hrEq; subst r
                                      injection hStep with hP; cases hP
                                      obtain ⟨gPre, hBs2, hGateEv⟩ := eval_matchAddGate E2 hG hrIn hRel
                                      refine ⟨gPre ++ [⟨nm, .loadConst (.refAlias rArg), l2⟩], ?_, by simp, ?_, ?_⟩
                                      · rw [hBs2]; simp
                                      · rw [lastBindingName?_append_ne (by simp)]; rfl
                                      · cases hR : lookupRef s1 rArg with
                                        | error err =>
                                            rw [hR] at hGateEv; obtain ⟨e2, hE2⟩ := hGateEv
                                            refine Or.inl ⟨⟨err, ?_⟩, ⟨e2, ?_⟩⟩
                                            · rw [E1.laws.bCons, E1.evEcAdd, hLkL, hR]; rfl
                                            · rw [evB_append E2.laws, hE2]; rfl
                                        | ok qv =>
                                            rw [hR] at hGateEv; dsimp only at hGateEv
                                            cases hAs : qv.asBytes? with
                                            | none =>
                                                rw [hAs] at hGateEv; obtain ⟨e2, hE2⟩ := hGateEv
                                                refine Or.inl ⟨⟨E1.callErr "ecAdd", ?_⟩, ⟨e2, ?_⟩⟩
                                                · rw [E1.laws.bCons, E1.evEcAdd, hLkL, hR]; simp only [Bind.bind, Except.bind]; rw [hAs]; rfl
                                                · rw [evB_append E2.laws, hE2]; rfl
                                            | some q =>
                                                rw [hAs] at hGateEv; dsimp only at hGateEv
                                                have ⟨hR2V, hR2D⟩ := rule2_ecAdd_zeroLeft q
                                                by_cases hOk : q.size = 64 ∧ Secp256k1.pointX q < Secp256k1.FIELD_P ∧ Secp256k1.pointY q < Secp256k1.FIELD_P
                                                · simp only [hOk] at hGateEv
                                                  obtain ⟨s2g, hG2, hRelG⟩ := hGateEv
                                                  have hQvEq := noOpaque64_of_asBytes64 hNo hR hAs hOk.1
                                                  subst hQvEq
                                                  have hAV : Secp256k1.ecAddValid Secp256k1.zeroPoint q = true := hR2V.mpr hOk
                                                  have h1 : F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] =
                                                      .ok (s1.addBinding nm (.vBytes q)) :=
                                                    eval_ecAdd_ok E1 (zeroPoint_eq_infinity ▸ hLkL) hR rfl rfl hAV (hR2D hAV)
                                                  have h2 : F2.evB s2 (gPre ++ [⟨nm, .loadConst (.refAlias rArg), l2⟩]) =
                                                      .ok (s2g.addBinding nm (.vBytes q)) := by
                                                    rw [evB_append E2.laws, hG2]; simp only [Except.bind]
                                                    rw [E2.laws.bCons, E2.evLoadConst]; dsimp only
                                                    rw [(hRelG.lookupRef_eq hrIn).symm, hR]
                                                    simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]; exact E2.laws.bNil _
                                                  have h1Alias : F1.evB s1 [⟨nm, .loadConst (.refAlias rArg), l2⟩] =
                                                      .ok (s1.addBinding nm (.vBytes q)) := by
                                                    rw [E1.laws.bCons, E1.evLoadConst]; dsimp only
                                                    rw [hR]
                                                    simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]; exact E1.laws.bNil _
                                                  exact Or.inr ⟨_, _, h1, h2, prelAddBothEq hRelG nm _, recordSymFact_sound E1 hEnv h1Alias⟩
                                                · simp only [hOk, ↓reduceIte] at hGateEv
                                                  obtain ⟨e2, hE2⟩ := hGateEv
                                                  have hAVF : Secp256k1.ecAddValid Secp256k1.zeroPoint q = false := by
                                                    cases hV : Secp256k1.ecAddValid Secp256k1.zeroPoint q
                                                    · rfl
                                                    · exact absurd (hR2V.mp hV) hOk
                                                  refine Or.inl ⟨⟨.assertFailed, eval_ecAdd_fail E1 (zeroPoint_eq_infinity ▸ hLkL) hR rfl hAs hAVF⟩, ⟨e2, ?_⟩⟩
                                                  · rw [evB_append E2.laws, hE2]; rfl
                              · cases hStep
                            · cases hStep
                          · cases hStep
              | false =>
                  rw [hLInf] at hStep; simp only [Bool.false_eq_true, ↓reduceIte] at hStep
                  -- Rules 8, 8r, 10, 11
                  split at hStep
                  · -- Rule 8: ecAdd(x, ecNegate(x)) → negCancelGate(lArg) ++ [O]
                    rename_i xCanon hRF
                    split at hStep
                    · rename_i hCan
                      simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hCan
                      cases hG : matchNegCancelGate origNames lArg bs2 with
                      | none => rw [hG] at hStep; cases hStep
                      | some tail =>
                          rw [hG] at hStep
                          cases tail with
                          | nil => cases hStep
                          | cons b2 r2 =>
                              rcases b2 with ⟨n2, v2, l2⟩
                              dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                              split at hStep
                              · rename_i hC
                                injection hStep with hP; cases hP
                                simp only [Bool.and_eq_true, beq_iff_eq] at hC
                                have hV2 := isInfinityVal_sound hC.2
                                subst v2; have hNm : n2 = nm := hC.1; subst n2
                                obtain ⟨qv, p, hLkXC, hAs, hSz, hX, hY, hLkNegC⟩ := symFactOf_sound hEnv hRF
                                have hLkL : lookupRef s1 lArg = .ok qv := by
                                  rw [← symCanon_sound hEnv lArg, hCan.2]; exact hLkXC
                                have hLkR : lookupRef s1 rArg = .ok (.vBytes (Secp256k1.ecNegateRaw p)) := by
                                  rw [← symCanon_sound hEnv rArg]; exact hLkNegC
                                obtain ⟨gPre, hBs2, hGateEv⟩ := eval_matchNegCancelGate E2 hG hlIn hRel hLkL hAs hSz hX hY
                                have ⟨hR8V, hR8D⟩ := rule8_ecAdd_negRight p hSz hX hY
                                refine ⟨gPre ++ [⟨nm, .loadConst (.bytes INFINITY_BYTES), l2⟩], ?_, by simp, ?_, ?_⟩
                                · rw [hBs2]; simp
                                · rw [lastBindingName?_append_ne (by simp)]; rfl
                                · by_cases hOr : Secp256k1.pointX p = 0 ∨ Secp256k1.pointY p ≠ 0
                                  · simp only [hOr, ↓reduceIte] at hGateEv
                                    obtain ⟨s2g, hG2, hRelG⟩ := hGateEv
                                    have hAV := hR8V.mpr hOr
                                    have h1 : F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] =
                                        .ok (s1.addBinding nm (.vBytes INFINITY_BYTES)) :=
                                      eval_ecAdd_ok E1 hLkL hLkR hAs rfl hAV ((hR8D hOr).trans zeroPoint_eq_infinity)
                                    have h2 : F2.evB s2 (gPre ++ [⟨nm, .loadConst (.bytes INFINITY_BYTES), l2⟩]) =
                                        .ok (s2g.addBinding nm (.vBytes INFINITY_BYTES)) := by
                                      rw [evB_append E2.laws, hG2]; simp only [Except.bind]
                                      rw [E2.laws.bCons, E2.evLoadConst]; simp only [Except.bind]; exact E2.laws.bNil _
                                    refine Or.inr ⟨_, _, h1, h2, prelAddBothEq hRelG nm _, ?_⟩
                                    have hB := hInv _ h1 (by unfold mayClearPropsBinding; rfl) (by unfold collectMutatedNamesBinding; rfl)
                                    split
                                    · exact hB
                                    · exact symSet_sound hB lookupRef_addBinding_self_ec
                                  · simp only [hOr, ↓reduceIte] at hGateEv
                                    obtain ⟨e2, hE2⟩ := hGateEv
                                    have hAVF : Secp256k1.ecAddValid p (Secp256k1.ecNegateRaw p) = false := by
                                      cases hV : Secp256k1.ecAddValid p (Secp256k1.ecNegateRaw p)
                                      · rfl
                                      · exact absurd (hR8V.mp hV) hOr
                                    refine Or.inl ⟨⟨.assertFailed, eval_ecAdd_fail E1 hLkL hLkR hAs rfl hAVF⟩, ⟨e2, ?_⟩⟩
                                    · rw [evB_append E2.laws, hE2]; rfl
                              · cases hStep
                    · cases hStep
                  · -- Rules 8r, 10, 11
                    split at hStep
                    · -- Rule 8r: ecAdd(ecNegate(x), x) → negCancelGate(qGate) ++ [O]
                      rename_i xCanon hLF
                      split at hStep
                      · rename_i hCanR
                        simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hCanR
                        cases bs2 with
                        | nil => cases hStep
                        | cons b1g r1g =>
                            rcases b1g with ⟨n1g, v1g, l1g⟩
                            dsimp only [ANFBinding.value] at hStep
                            split at hStep
                            · rename_i qGate
                              split at hStep
                              ·     rename_i hCanQ
                                    simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hCanQ
                                    have hqIn : qGate ∈ origNames := List.contains_iff_mem.mp hCanQ.1.1
                                    cases hG : matchNegCancelGate origNames qGate (⟨n1g, .call "ecPointX" [qGate], l1g⟩ :: r1g) with
                                    | none => rw [hG] at hStep; cases hStep
                                    | some tail =>
                                        rw [hG] at hStep
                                        cases tail with
                                        | nil => cases hStep
                                        | cons b2 r2 =>
                                            rcases b2 with ⟨n2, v2, l2⟩
                                            dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                                            split at hStep
                                            · rename_i hC
                                              injection hStep with hP; cases hP
                                              simp only [Bool.and_eq_true, beq_iff_eq] at hC
                                              have hV2 := isInfinityVal_sound hC.2
                                              subst v2; have hNm : n2 = nm := hC.1; subst n2
                                              obtain ⟨qv, p, hLkXC, hAs, hSz, hX, hY, hLkNegC⟩ := symFactOf_sound hEnv hLF
                                              have hLkL : lookupRef s1 lArg = .ok (.vBytes (Secp256k1.ecNegateRaw p)) := by
                                                rw [← symCanon_sound hEnv lArg]; exact hLkNegC
                                              have hLkR : lookupRef s1 rArg = .ok qv := by
                                                rw [← symCanon_sound hEnv rArg, hCanR.2]; exact hLkXC
                                              have hLkQ : lookupRef s1 qGate = .ok qv := by
                                                rw [← symCanon_sound hEnv qGate, hCanQ.2]; exact hLkXC
                                              obtain ⟨gPre, hBs2, hGateEv⟩ := eval_matchNegCancelGate E2 hG hqIn hRel hLkQ hAs hSz hX hY
                                              have ⟨hR8V, hR8D⟩ := rule8r_ecAdd_negLeft p hSz hX hY
                                              refine ⟨gPre ++ [⟨nm, .loadConst (.bytes INFINITY_BYTES), l2⟩], ?_, by simp, ?_, ?_⟩
                                              · rw [hBs2]; simp
                                              · rw [lastBindingName?_append_ne (by simp)]; rfl
                                              · by_cases hOr : Secp256k1.pointX p = 0 ∨ Secp256k1.pointY p ≠ 0
                                                · simp only [hOr, ↓reduceIte] at hGateEv
                                                  obtain ⟨s2g, hG2, hRelG⟩ := hGateEv
                                                  have hAV := hR8V.mpr hOr
                                                  have h1 : F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] =
                                                      .ok (s1.addBinding nm (.vBytes INFINITY_BYTES)) :=
                                                    eval_ecAdd_ok E1 hLkL hLkR rfl hAs hAV ((hR8D hOr).trans zeroPoint_eq_infinity)
                                                  have h2 : F2.evB s2 (gPre ++ [⟨nm, .loadConst (.bytes INFINITY_BYTES), l2⟩]) =
                                                      .ok (s2g.addBinding nm (.vBytes INFINITY_BYTES)) := by
                                                    rw [evB_append E2.laws, hG2]; simp only [Except.bind]
                                                    rw [E2.laws.bCons, E2.evLoadConst]; simp only [Except.bind]; exact E2.laws.bNil _
                                                  refine Or.inr ⟨_, _, h1, h2, prelAddBothEq hRelG nm _, ?_⟩
                                                  have hB := hInv _ h1 (by unfold mayClearPropsBinding; rfl) (by unfold collectMutatedNamesBinding; rfl)
                                                  split
                                                  · exact hB
                                                  · exact symSet_sound hB lookupRef_addBinding_self_ec
                                                · simp only [hOr, ↓reduceIte] at hGateEv
                                                  obtain ⟨e2, hE2⟩ := hGateEv
                                                  have hAVF : Secp256k1.ecAddValid (Secp256k1.ecNegateRaw p) p = false := by
                                                    cases hV : Secp256k1.ecAddValid (Secp256k1.ecNegateRaw p) p
                                                    · rfl
                                                    · exact absurd (hR8V.mp hV) hOr
                                                  refine Or.inl ⟨⟨.assertFailed, eval_ecAdd_fail E1 hLkL hLkR rfl hAs hAVF⟩, ⟨e2, ?_⟩⟩
                                                  · rw [evB_append E2.laws, hE2]; rfl
                                            · cases hStep
                              · cases hStep
                            · cases hStep
                      · cases hStep
                    · -- Rule 10: ecAdd(ecMulGen k1, ecMulGen k2) → [bk = normScalar(k1+k2), b2 = ecMulGen bk]
                      rename_i k1 k2 hLF hRF
                      cases bs2 with
                      | nil => cases hStep
                      | cons bk tail =>
                          cases tail with
                          | nil => cases hStep
                          | cons b2 r2 =>
                              rcases bk with ⟨nk, vk, lk⟩
                              rcases b2 with ⟨n2, v2, l2⟩
                              dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                              split at hStep
                              · rename_i hFresh
                                simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hFresh
                                have hNm : n2 = nm := hFresh.2; subst n2
                                have hNkNotIn : nk ∉ origNames := fun h => by
                                  rw [List.contains_iff_mem.mpr h] at hFresh; cases hFresh.1
                                split at hStep
                                · rename_i sum kOut
                                  split at hStep
                                  · rename_i hCond
                                    injection hStep with hP; cases hP
                                    simp only [Bool.and_eq_true, beq_iff_eq] at hCond
                                    obtain ⟨hSum, hKOut⟩ := hCond; subst sum kOut
                                    have hLkL : lookupRef s1 lArg = .ok (.vBytes (Secp256k1.ecMulGen k1)) := by
                                      rw [← symCanon_sound hEnv lArg]; exact symFactOf_sound hEnv hLF
                                    have hLkR : lookupRef s1 rArg = .ok (.vBytes (Secp256k1.ecMulGen k2)) := by
                                      rw [← symCanon_sound hEnv rArg]; exact symFactOf_sound hEnv hRF
                                    have ⟨hAV, hAD⟩ := rule10_ecAdd_ecMulGen hGL k1 k2
                                    have h1 : F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] =
                                        .ok (s1.addBinding nm (.vBytes (Secp256k1.ecMulGen (normScalar (k1 + k2))))) :=
                                      eval_ecAdd_ok E1 hLkL hLkR rfl rfl hAV hAD
                                    have h2 : F2.evB s2 [⟨nk, .loadConst (.int (normScalar (k1 + k2))), lk⟩,
                                                          ⟨nm, .call "ecMulGen" [nk], l2⟩] =
                                        .ok ((s2.addBinding nk (.vBigint (normScalar (k1 + k2)))).addBinding nm
                                          (.vBytes (Secp256k1.ecMulGen (normScalar (k1 + k2))))) := by
                                      rw [E2.laws.bCons, E2.evLoadConst]; simp only [Except.bind]
                                      rw [E2.laws.bCons, E2.evEcMulGen, lookupRef_addBinding_self_ec]
                                      simp only [Bind.bind, Except.bind]; exact E2.laws.bNil _
                                    refine ⟨[⟨nk, .loadConst (.int (normScalar (k1 + k2))), lk⟩,
                                             ⟨nm, .call "ecMulGen" [nk], l2⟩], rfl, by simp, rfl,
                                            Or.inr ⟨_, _, h1, h2, prelAddBothEq (prelAddRight hRel nk _ hNkNotIn) nm _, ?_⟩⟩
                                    have hB := hInv _ h1 (by unfold mayClearPropsBinding; rfl) (by unfold collectMutatedNamesBinding; rfl)
                                    split
                                    · exact hB
                                    · exact symSet_sound hB lookupRef_addBinding_self_ec
                                  · cases hStep
                                · cases hStep
                              · cases hStep
                    · -- Rule 11: ecAdd(ecMul p k1, ecMul p k2) → [bk = normScalar(k1+k2), b2 = ecMul(pOut, bk)]
                      rename_i p1 k1 p2 k2 hLF hRF
                      split at hStep
                      · rename_i hpEq; have hp12 : p1 = p2 := beq_iff_eq.mp hpEq; subst hp12
                        cases bs2 with
                        | nil => cases hStep
                        | cons bk tail =>
                            cases tail with
                            | nil => cases hStep
                            | cons b2 r2 =>
                                rcases bk with ⟨nk, vk, lk⟩
                                rcases b2 with ⟨n2, v2, l2⟩
                                dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                                split at hStep
                                · rename_i hFresh
                                  simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hFresh
                                  have hNm : n2 = nm := hFresh.2; subst n2
                                  have hNkNotIn : nk ∉ origNames := fun h => by
                                    rw [List.contains_iff_mem.mpr h] at hFresh; cases hFresh.1
                                  split at hStep
                                  · rename_i sum pOut kOut
                                    split at hStep
                                    · rename_i hCond
                                      injection hStep with hP; cases hP
                                      simp only [Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at hCond
                                      obtain ⟨⟨⟨⟨hSum, hKOut⟩, hpOutInB⟩, _⟩, hCan⟩ := hCond
                                      subst sum kOut
                                      have hpOutIn : pOut ∈ origNames := List.contains_iff_mem.mp hpOutInB
                                      obtain ⟨qv1, pt1, hLkP1, hAs1, hMV1, hLkL0⟩ := symFactOf_sound hEnv hLF
                                      obtain ⟨qv2, pt2, hLkP2, hAs2, _, hLkR0⟩ := symFactOf_sound hEnv hRF
                                      rw [hLkP1] at hLkP2; injection hLkP2 with hqv; subst hqv
                                      rw [hAs1] at hAs2; injection hAs2 with hpt; subst hpt
                                      have hLkL : lookupRef s1 lArg = .ok (.vBytes (Secp256k1.ecMul pt1 k1)) := by
                                        rw [← symCanon_sound hEnv lArg]; exact hLkL0
                                      have hLkR : lookupRef s1 rArg = .ok (.vBytes (Secp256k1.ecMul pt1 k2)) := by
                                        rw [← symCanon_sound hEnv rArg]; exact hLkR0
                                      have hLkPOut1 : lookupRef s1 pOut = .ok qv1 := by
                                        rw [← symCanon_sound hEnv pOut, hCan]; exact hLkP1
                                      have hLkPOut2 : lookupRef s2 pOut = .ok qv1 :=
                                        (hRel.lookupRef_eq hpOutIn).symm.trans hLkPOut1
                                      have hNePOut : nk ≠ pOut := fun h => hNkNotIn (h ▸ hpOutIn)
                                      have ⟨hAV, hAD⟩ := hGL.ecAdd_ecMul_same pt1 k1 k2 hMV1
                                      have h1 : F1.evB s1 [⟨nm, .call "ecAdd" [lArg, rArg], l1⟩] =
                                          .ok (s1.addBinding nm (.vBytes (Secp256k1.ecMul pt1 (normScalar (k1 + k2))))) :=
                                        eval_ecAdd_ok E1 hLkL hLkR rfl rfl hAV hAD
                                      have h2 : F2.evB s2 [⟨nk, .loadConst (.int (normScalar (k1 + k2))), lk⟩,
                                                            ⟨nm, .call "ecMul" [pOut, nk], l2⟩] =
                                          .ok ((s2.addBinding nk (.vBigint (normScalar (k1 + k2)))).addBinding nm
                                            (.vBytes (Secp256k1.ecMul pt1 (normScalar (k1 + k2))))) := by
                                        rw [E2.laws.bCons, E2.evLoadConst]; simp only [Except.bind]
                                        rw [E2.laws.bCons, E2.evEcMul, lookupRef_addBinding_ne_ec hNePOut, hLkPOut2,
                                          lookupRef_addBinding_self_ec]
                                        simp only [Bind.bind, Except.bind]; rw [hAs1]
                                        simp only [hMV1, ↓reduceIte]; exact E2.laws.bNil _
                                      refine ⟨[⟨nk, .loadConst (.int (normScalar (k1 + k2))), lk⟩,
                                               ⟨nm, .call "ecMul" [pOut, nk], l2⟩], rfl, by simp, rfl,
                                              Or.inr ⟨_, _, h1, h2, prelAddBothEq (prelAddRight hRel nk _ hNkNotIn) nm _, ?_⟩⟩
                                      have hB := hInv _ h1 (by unfold mayClearPropsBinding; rfl) (by unfold collectMutatedNamesBinding; rfl)
                                      split
                                      · rename_i hNePC
                                        have hNe : nm ≠ p1 := Ne.symm (bne_iff_ne.mp hNePC)
                                        split
                                        · exact hB
                                        · apply symSet_sound hB
                                          refine ⟨qv1, pt1, ?_, hAs1, hMV1, lookupRef_addBinding_self_ec⟩
                                          rw [lookupRef_addBinding_ne_ec hNe]; exact hLkP1
                                      · exact hB
                                    · cases hStep
                                  · cases hStep
                                · cases hStep
                      · cases hStep
                    · cases hStep

private theorem eval_ecNegate_twice {F1 : EvalFam} (E1 : EcEvalLaws F1)
    {s1 : State} {nm : String} {xArg : TempRef} {l1 : Option SourceLoc} {p : ByteArray}
    (hLkX : lookupRef s1 xArg = .ok (.vBytes (Secp256k1.ecNegateRaw p)))
    (hSz : p.size = 64)
    (hX : Secp256k1.pointX p < Secp256k1.FIELD_P)
    (hY : Secp256k1.pointY p < Secp256k1.FIELD_P) :
    F1.evB s1 [⟨nm, .call "ecNegate" [xArg], l1⟩] = .ok (s1.addBinding nm (.vBytes p)) := by
  have ⟨hSzN, hXN, hYN⟩ := ecNegateRaw_props p hSz hX hY
  have hSubB := fieldSub_bounds Secp256k1.FIELD_P (Secp256k1.pointY p)
  exact eval_ecNegate_ok E1 hLkX hSzN (by rw [hXN]; exact hX) (by rw [hYN]; exact hSubB.2)
    (rule7_ecNegate_involutive p hSz hX hY)

/-- Rule 7 (`ecNegate`) soundness helper. -/
private theorem eval_matchRewriteStep_ecNegate {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2)
    {origNames rebound : List String} {env env2 : EcSymEnv}
    {nm : String} {xArg : TempRef} {l1 : Option SourceLoc} {bs2 rest2 : List ANFBinding}
    (hStep : matchRewriteEcNegate origNames rebound env nm xArg bs2 = some (env2, rest2))
    {s1 s2 : State} (hRel : PRel origNames s1 s2)
    (hEnv : SymEnvSound env s1) (hNo : NoOpaque64State s1) :
    ∃ pre, bs2 = pre ++ rest2 ∧
      pre ≠ [] ∧ lastBindingName? pre = some nm ∧
      ((∃ e1, F1.evB s1 [⟨nm, .call "ecNegate" [xArg], l1⟩] = .error e1) ∧ (∃ e2, F2.evB s2 pre = .error e2) ∨
       ∃ s1' s2', F1.evB s1 [⟨nm, .call "ecNegate" [xArg], l1⟩] = .ok s1' ∧ F2.evB s2 pre = .ok s2' ∧
         PRel origNames s1' s2' ∧ SymEnvSound env2 s1') := by
  unfold matchRewriteEcNegate at hStep
  dsimp only at hStep
  by_cases hIn : (!origNames.contains xArg) = true
  · rw [if_pos hIn] at hStep; cases hStep
  · rw [if_neg hIn] at hStep
    cases hF : symFactOf env xArg with
    | none => rw [hF] at hStep; cases hStep
    | some fct =>
        rw [hF] at hStep
        cases fct with
        | isNeg xCanon =>
            cases bs2 with
            | nil => cases hStep
            | cons b2 r2 =>
                rcases b2 with ⟨n2, v2, l2⟩
                dsimp only [ANFBinding.name, ANFBinding.value] at hStep
                by_cases hNmB : (n2 == nm) = true
                · rw [if_pos hNmB] at hStep
                  have hNm : n2 = nm := beq_iff_eq.mp hNmB; subst n2
                  cases v2 with
                  | loadConst c2 =>
                      cases c2 with
                      | refAlias r =>
                          dsimp only at hStep
                          by_cases hCond : (origNames.contains r && !rebound.contains r && symCanon env r == xCanon) = true
                          · rw [if_pos hCond] at hStep
                            injection hStep with hP; cases hP
                            simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hCond
                            have hrIn : r ∈ origNames := List.contains_iff_mem.mp hCond.1.1
                            obtain ⟨qv, p, hLkXC, hAs, hSz, hX, hY, hLkNegC⟩ := symFactOf_sound hEnv hF
                            have hLkX : lookupRef s1 xArg = .ok (.vBytes (Secp256k1.ecNegateRaw p)) := by
                              rw [← symCanon_sound hEnv xArg]; exact hLkNegC
                            have hLkR1 : lookupRef s1 r = .ok qv := by
                              rw [← symCanon_sound hEnv r, hCond.2]; exact hLkXC
                            have hQvEq := noOpaque64_of_asBytes64 hNo hLkR1 hAs hSz
                            subst hQvEq
                            have hLkR2 : lookupRef s2 r = .ok (.vBytes p) :=
                              (hRel.lookupRef_eq hrIn).symm.trans hLkR1
                            have h1 := eval_ecNegate_twice E1 (nm := nm) (l1 := l1) hLkX hSz hX hY
                            have h2 : F2.evB s2 [⟨nm, .loadConst (.refAlias r), l2⟩] =
                                .ok (s2.addBinding nm (.vBytes p)) := by
                              rw [E2.laws.bCons, E2.evLoadConst]; dsimp only; rw [hLkR2]
                              simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]; exact E2.laws.bNil _
                            have h1Alias : F1.evB s1 [⟨nm, .loadConst (.refAlias r), l2⟩] =
                                .ok (s1.addBinding nm (.vBytes p)) := by
                              rw [E1.laws.bCons, E1.evLoadConst]; dsimp only; rw [hLkR1]
                              simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]; exact E1.laws.bNil _
                            exact ⟨[⟨nm, .loadConst (.refAlias r), l2⟩], rfl, by simp, rfl,
                              Or.inr ⟨_, _, h1, h2, prelAddBothEq hRel nm _, recordSymFact_sound E1 hEnv h1Alias⟩⟩
                          · rw [if_neg hCond] at hStep; cases hStep
                      | _ => cases hStep
                  | _ => cases hStep
                · rw [if_neg hNmB] at hStep; cases hStep
        | _ => cases hStep

/-- **All 13 Pass 4.5 Rewrite Rules Soundness:**
If `matchRewriteStep origNames rebound env b1 bs2 = some (env2, rest2)`, then
`bs2 = pre ++ rest2` where `pre` evaluates in lockstep with `[b1]`:
- Either BOTH abort, OR
- BOTH succeed, yielding `s1', s2'` satisfying `PRel origNames s1' s2'` and `SymEnvSound env2 s1'`. -/
private theorem eval_matchRewriteStep {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2) (hGL : Secp256k1GroupLaw)
    {origNames rebound : List String} {env env2 : EcSymEnv}
    {b1 : ANFBinding} {bs2 rest2 : List ANFBinding}
    (hStep : matchRewriteStep origNames rebound env b1 bs2 = some (env2, rest2))
    {s1 s2 : State} (hRel : PRel origNames s1 s2)
    (hEnv : SymEnvSound env s1) (hNo : NoOpaque64State s1) :
    ∃ pre, bs2 = pre ++ rest2 ∧
      pre ≠ [] ∧ lastBindingName? pre = some b1.name ∧
      ((∃ e1, F1.evB s1 [b1] = .error e1) ∧ (∃ e2, F2.evB s2 pre = .error e2) ∨
       ∃ s1' s2', F1.evB s1 [b1] = .ok s1' ∧ F2.evB s2 pre = .ok s2' ∧
         PRel origNames s1' s2' ∧ SymEnvSound env2 s1') := by
  rcases b1 with ⟨nm, v1, l1⟩
  unfold matchRewriteStep at hStep
  dsimp only [ANFBinding.name, ANFBinding.value] at hStep ⊢
  split at hStep
  · exact eval_matchRewriteStep_ecMulGen E1 E2 hGL hStep hRel hEnv
  · exact eval_matchRewriteStep_ecMul E1 E2 hGL hStep hRel hEnv hNo
  · exact eval_matchRewriteStep_ecAdd E1 E2 hGL hStep hRel hEnv hNo
  · exact eval_matchRewriteStep_ecNegate E1 E2 hStep hRel hEnv hNo
  · cases hStep

/-! ### Single-Sweep Soundness (`checkEcSweepBindingsB_sound`) -/

private theorem checkEcSweepBindingsB_cons_nil {origNames rebound env b rest} :
    checkEcSweepBindingsB origNames rebound env (b :: rest) [] = false := by
  unfold checkEcSweepBindingsB; dsimp only
  cases b.value <;> rfl

private theorem dropEnvAffected_of_params_iv {env : EcSymEnv} {s : State} {iv : String}
    {xs : List String} {cur : Int}
    (hEnv : SymEnvSound (dropEnvAffected (iv :: xs) env) s) :
    SymEnvSound (dropEnvAffected (iv :: xs) env) (s.enterLoopIter iv cur) := by
  intro nm f hMem
  simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true',
    List.all_eq_true] at hMem
  have hNmNe : nm ≠ iv := fun h => by
    have hIn : nm ∈ iv :: xs := h ▸ List.Mem.head _
    rw [List.contains_iff_mem.mpr hIn] at hMem; cases hMem.2.1
  have hPush : ∀ x, x ≠ iv → lookupRef (s.enterLoopIter iv cur) x = lookupRef s x := by
    intro x hNe; unfold lookupRef; rw [State.resolveRef_enterLoopIter_ne s iv x cur hNe]
  apply symFactSound_congr (hEnv nm f (by
    simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true]
    exact hMem)) (hPush nm hNmNe)
  intro x hMent
  apply hPush x
  intro hEq
  have hBad := hMem.2.2 iv (List.Mem.head _)
  rw [← hEq, hMent] at hBad; cases hBad

private theorem dropEnvAffected_of_pop_iv {env : EcSymEnv} {s : State} {iv : String}
    {xs : List String}
    (hEnv : SymEnvSound (dropEnvAffected (iv :: xs) env) s) :
    SymEnvSound (dropEnvAffected (iv :: xs) env) (s.exitLoopIter iv) := by
  intro nm f hMem
  simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true',
    List.all_eq_true] at hMem
  have hNmNe : nm ≠ iv := fun h => by
    have hIn : nm ∈ iv :: xs := h ▸ List.Mem.head _
    rw [List.contains_iff_mem.mpr hIn] at hMem; cases hMem.2.1
  have hPop : ∀ x, x ≠ iv → lookupRef (s.exitLoopIter iv) x = lookupRef s x := by
    intro x hNe; unfold lookupRef; rw [State.resolveRef_exitLoopIter_ne s iv x hNe]
  apply symFactSound_congr (hEnv nm f (by
    simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true]
    exact hMem)) (hPop nm hNmNe)
  intro x hMent
  apply hPop x
  intro hEq
  have hBad := hMem.2.2 iv (List.Mem.head _)
  rw [← hEq, hMent] at hBad; cases hBad

private theorem symEnv_after_dropAffected_loop {F : EvalFam} (E : EcEvalLaws F)
    {env : EcSymEnv} {bd : List ANFBinding} {iv : String} {s s' : State}
    (hClr : mayClearPropsBindings bd = false)
    (hEnv : SymEnvSound (dropEnvAffected (iv :: collectMutatedNamesBindings bd) env) s)
    (hEv : F.evB s bd = .ok s') :
    SymEnvSound (dropEnvAffected (iv :: collectMutatedNamesBindings bd) env) s' := by
  intro nm f hMem
  simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true',
    List.all_eq_true] at hMem
  have hNmNot : nm ∉ collectMutatedNamesBindings bd := fun h => by
    have hIn : nm ∈ iv :: collectMutatedNamesBindings bd := List.Mem.tail _ h
    rw [List.contains_iff_mem.mpr hIn] at hMem; cases hMem.2.1
  apply symFactSound_congr (hEnv nm f (by
    simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true]
    exact hMem)) (evB_frame_nonMutated_list E bd s s' hEv hClr nm hNmNot)
  intro x hMent
  apply evB_frame_nonMutated_list E bd s s' hEv hClr x
  intro hXIn
  have hBad := hMem.2.2 x (List.Mem.tail _ hXIn)
  rw [hMent] at hBad; cases hBad

private theorem evB_sweep_runL {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2) (hNoL : LeafNoOpaque64 F1)
    {origNames : List String} {envLoop : EcSymEnv} {bd1 bd2 : List ANFBinding} {iv : String}
    (hNAL : noArrayLiteralBindings bd1 = true)
    (hLoopEnv : ∀ s, SymEnvSound envLoop s →
      ∀ cur : Int, SymEnvSound envLoop (s.enterLoopIter iv cur))
    (hLoopPop : ∀ s, SymEnvSound envLoop s →
      SymEnvSound envLoop (s.exitLoopIter iv))
    (hLoopPres : ∀ s s', SymEnvSound envLoop s → F1.evB s bd1 = .ok s' → SymEnvSound envLoop s')
    (hStep : ∀ s1 s2, PRel origNames s1 s2 → SymEnvSound envLoop s1 → NoOpaque64State s1 →
      ((∃ e1, F1.evB s1 bd1 = .error e1) ∧ (∃ e2, F2.evB s2 bd2 = .error e2)) ∨
      ∃ s1' s2', F1.evB s1 bd1 = .ok s1' ∧ F2.evB s2 bd2 = .ok s2' ∧ PRel origNames s1' s2') :
    ∀ (n : Nat) (s1 s2 : State) (cur step : Int),
      PRel origNames s1 s2 → SymEnvSound envLoop s1 → NoOpaque64State s1 →
      ((∃ e1, F1.runL bd1 iv n s1 cur step = .error e1) ∧
       (∃ e2, F2.runL bd2 iv n s2 cur step = .error e2)) ∨
      ∃ s1' s2', F1.runL bd1 iv n s1 cur step = .ok s1' ∧
        F2.runL bd2 iv n s2 cur step = .ok s2' ∧ PRel origNames s1' s2'
  | 0, s1, s2, _, _, hRel, _, _ =>
      Or.inr ⟨s1, s2, E1.laws.run0 .., E2.laws.run0 .., hRel⟩
  | n + 1, s1, s2, cur, step, hRel, hEnv, hNo => by
      have hRelP : PRel origNames (s1.enterLoopIter iv cur) (s2.enterLoopIter iv cur) :=
        hRel.enterLoopIter iv cur
      have hNoP : NoOpaque64State (s1.enterLoopIter iv cur) :=
        ⟨hNo.1, fun kv hm => by
            simp only [State.enterLoopIter, List.mem_cons] at hm
            rcases hm with rfl | htl
            · intro _ hc; cases hc
            · exact hNo.2.1 kv htl,
         hNo.2.2⟩
      rcases hStep _ _ hRelP (hLoopEnv s1 hEnv cur) hNoP with ⟨⟨e1, he1⟩, ⟨e2, he2⟩⟩ | ⟨t1, t2, ht1, ht2, hRelT⟩
      · refine Or.inl ⟨⟨e1, ?_⟩, ⟨e2, ?_⟩⟩
        · rw [E1.laws.runS, he1]; rfl
        · rw [E2.laws.runS, he2]; rfl
      · have hRelPop : PRel origNames (t1.exitLoopIter iv) (t2.exitLoopIter iv) :=
          hRelT.exitLoopIter iv
        have hEnvT := hLoopPop t1 (hLoopPres _ t1 (hLoopEnv s1 hEnv cur) ht1)
        have hNoT1 := evB_noOpaque64 E1 hNoL bd1 _ t1 hNAL hNoP ht1
        have hNoPop : NoOpaque64State (t1.exitLoopIter iv) :=
          ⟨hNoT1.1, fun kv hm => hNoT1.2.1 kv (List.mem_filter.mp hm).1, hNoT1.2.2⟩
        rcases evB_sweep_runL E1 E2 hNoL hNAL hLoopEnv hLoopPop hLoopPres hStep n _ _ (cur + step) step hRelPop hEnvT hNoPop with
          ⟨⟨e1, he1⟩, ⟨e2, he2⟩⟩ | ⟨u1, u2, hu1, hu2, hRelU⟩
        · refine Or.inl ⟨⟨e1, ?_⟩, ⟨e2, ?_⟩⟩
          · rw [E1.laws.runS, ht1]; exact he1
          · rw [E2.laws.runS, ht2]; exact he2
        · refine Or.inr ⟨u1, u2, ?_, ?_, hRelU⟩
          · rw [E1.laws.runS, ht1]; exact hu1
          · rw [E2.laws.runS, ht2]; exact hu2

/-- **Single-Sweep Soundness Theorem (`checkEcSweepBindingsB_sound`):**
Every verified Pass 4.5 algebraic sweep preserves exact execution outcomes
(both abort or both succeed with matching `PRel origNames` and identical last
binding name) over any `SweepPairOK` evaluator pair (`core`, `program`, `noCall`, `stateful`). -/
private theorem checkEcSweepBindingsB_sound {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2) (hNoL : LeafNoOpaque64 F1)
    (P : SweepPairOK F1 F2) (hGL : Secp256k1GroupLaw)
    {origNames rebound : List String} :
    ∀ (env : EcSymEnv) (bs1 bs2 : List ANFBinding),
      checkEcSweepBindingsB origNames rebound env bs1 bs2 = true →
      noArrayLiteralBindings bs1 = true →
      ∀ s1 s2, PRel origNames s1 s2 → SymEnvSound env s1 → NoOpaque64State s1 →
        ((∃ e1, F1.evB s1 bs1 = .error e1) ∧ (∃ e2, F2.evB s2 bs2 = .error e2)) ∨
        ∃ s1' s2', F1.evB s1 bs1 = .ok s1' ∧ F2.evB s2 bs2 = .ok s2' ∧
          PRel origNames s1' s2' ∧ lastBindingName? bs1 = lastBindingName? bs2
  | _, [], [], _, _, s1, s2, hRel, _, _ =>
      Or.inr ⟨s1, s2, E1.laws.bNil s1, E2.laws.bNil s2, hRel, rfl⟩
  | _, [], _ :: _, h, _, _, _, _, _, _ => by unfold checkEcSweepBindingsB at h; cases h
  | env, b1 :: rest1, bs2, h, hNAL, s1, s2, hRel, hEnv, hNo => by
      simp only [noArrayLiteralBindings, Bool.and_eq_true] at hNAL
      have hNAL1 := hNAL.1; have hNALR := hNAL.2
      unfold checkEcSweepBindingsB at h
      dsimp only at h
      split at h
      · -- ifVal
        rename_i c1 t1 e1 r1 b2 rest2 hV1
        have hTsz : sizeOf t1 < sizeOf (b1 :: rest1) := by
          have h1 := sizeOf_binding_val b1; rw [hV1] at h1
          simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
        have hEsz : sizeOf e1 < sizeOf (b1 :: rest1) := by
          have h1 := sizeOf_binding_val b1; rw [hV1] at h1
          simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
        cases hV2 : b2.value with
        | ifVal c2 t2 e2 r2 =>
            rw [hV2] at h
            simp only [Bool.and_eq_true, beq_iff_eq] at h
            obtain ⟨⟨⟨⟨⟨⟨⟨⟨hNm, hCeq⟩, hReq⟩, hcInB⟩, hTLst⟩, hELst⟩, hCT⟩, hCE⟩, hCR⟩ := h
            subst hCeq hReq
            have hcIn : c1 ∈ origNames := List.contains_iff_mem.mp hcInB
            rcases b1 with ⟨nm1, v1, loc1⟩; rcases b2 with ⟨nm2, v2, loc2⟩
            simp only [ANFBinding.name, ANFBinding.value] at hV1 hV2 hNm hNAL1 ⊢
            subst hV1 hV2 hNm
            simp only [noArrayLiteralBinding, ANFBinding.value, Bool.and_eq_true] at hNAL1
            have hCeqLk : lookupRef s2 c1 = lookupRef s1 c1 := (hRel.lookupRef_eq hcIn).symm
            -- Evaluate the ifVal step on both sides
            have hIfStep :
                ((∃ err1, F1.evV s1 (.ifVal c1 t1 e1 r1) = .error err1) ∧
                 (∃ err2, F2.evV s2 (.ifVal c1 t2 e2 r1) = .error err2)) ∨
                ∃ val s1' s2',
                  F1.evV s1 (.ifVal c1 t1 e1 r1) = .ok (val, s1') ∧
                  F2.evV s2 (.ifVal c1 t2 e2 r1) = .ok (val, s2') ∧
                  PRel origNames s1' s2' := by
              by_cases hT : lookupRef s1 c1 = .ok (.vBool true)
              · rw [E1.laws.ifT s1 c1 t1 e1 r1 hT, E2.laws.ifT s2 c1 t2 e2 r1 (hCeqLk.trans hT)]
                rcases checkEcSweepBindingsB_sound E1 E2 hNoL P hGL env t1 t2 hCT hNAL1.1 s1 s2 hRel hEnv hNo with
                  ⟨⟨ea, hea⟩, ⟨eb, heb⟩⟩ | ⟨st1, st2, hst1, hst2, hRelT, hLastT⟩
                · exact Or.inl ⟨⟨ea, by rw [hea]; rfl⟩, ⟨eb, by rw [heb]; rfl⟩⟩
                · rw [hst1, hst2]; simp only [Except.bind, ifRes_eq]
                  have hAg : ifValOf t1 true st1 = ifValOf t2 true st2 := by
                    apply ifValOf_agree hLastT
                    intro ln hln
                    rw [← hLastT] at hln
                    unfold lastBindingName? at hln
                    cases hG : t1.getLast? with
                    | none => rw [hG] at hln; cases hln
                    | some lb =>
                        rw [hG] at hln hTLst; simp at hln; subst hln
                        exact (hRelT.2.2.2.2 lb.name (List.contains_iff_mem.mp hTLst)).1
                  rw [hAg]
                  exact Or.inr ⟨_, st1, st2, rfl, rfl, hRelT⟩
              · by_cases hF : lookupRef s1 c1 = .ok (.vBool false)
                · rw [E1.laws.ifF s1 c1 t1 e1 r1 hF, E2.laws.ifF s2 c1 t2 e2 r1 (hCeqLk.trans hF)]
                  rcases checkEcSweepBindingsB_sound E1 E2 hNoL P hGL env e1 e2 hCE hNAL1.2 s1 s2 hRel hEnv hNo with
                    ⟨⟨ea, hea⟩, ⟨eb, heb⟩⟩ | ⟨st1, st2, hst1, hst2, hRelE, hLastE⟩
                  · exact Or.inl ⟨⟨ea, by rw [hea]; rfl⟩, ⟨eb, by rw [heb]; rfl⟩⟩
                  · rw [hst1, hst2]; simp only [Except.bind, ifRes_eq]
                    have hAg : ifValOf e1 false st1 = ifValOf e2 false st2 := by
                      apply ifValOf_agree hLastE
                      intro ln hln
                      rw [← hLastE] at hln
                      unfold lastBindingName? at hln
                      cases hG : e1.getLast? with
                      | none => rw [hG] at hln; cases hln
                      | some lb =>
                          rw [hG] at hln hELst; simp at hln; subst hln
                          exact (hRelE.2.2.2.2 lb.name (List.contains_iff_mem.mp hELst)).1
                    rw [hAg]
                    exact Or.inr ⟨_, st1, st2, rfl, rfl, hRelE⟩
                · have hBad1 := E1.laws.ifBad s1 c1 t1 e1 r1 (fun bb => by cases bb <;> assumption)
                  have hBad2 := E2.laws.ifBad s2 c1 t2 e2 r1 (fun bb => by rw [hCeqLk]; cases bb <;> assumption)
                  exact Or.inl ⟨hBad1, hBad2⟩
            rcases hIfStep with ⟨⟨ea, hea⟩, ⟨eb, heb⟩⟩ | ⟨val, st1, st2, hst1, hst2, hRelSt⟩
            · refine Or.inl ⟨⟨ea, ?_⟩, ⟨eb, ?_⟩⟩
              · rw [E1.laws.bCons, hea]; rfl
              · rw [E2.laws.bCons, heb]; rfl
            · have hOne1 : F1.evB s1 [⟨nm1, .ifVal c1 t1 e1 r1, loc1⟩] = .ok (st1.addBinding nm1 val) := by
                rw [E1.laws.bCons, hst1]; simp only [Except.bind]; exact E1.laws.bNil _
              have hEnv' := @recordSymFact_sound _ E1 rebound _ _ _ _ hEnv hOne1
              have hNo' := evB_noOpaque64 E1 hNoL [⟨nm1, .ifVal c1 t1 e1 r1, loc1⟩] s1 _
                (by simp only [noArrayLiteralBindings, hNAL.1, Bool.and_true]) hNo hOne1
              rcases checkEcSweepBindingsB_sound E1 E2 hNoL P hGL _ rest1 rest2 hCR hNALR
                  (st1.addBinding nm1 val) (st2.addBinding nm1 val) (prelAddBothEq hRelSt nm1 val) hEnv' hNo' with
                ⟨⟨ea, hea⟩, ⟨eb, heb⟩⟩ | ⟨u1, u2, hu1, hu2, hRelU, hLastU⟩
              · refine Or.inl ⟨⟨ea, ?_⟩, ⟨eb, ?_⟩⟩
                · rw [E1.laws.bCons, hst1]; exact hea
                · rw [E2.laws.bCons, hst2]; exact heb
              · refine Or.inr ⟨u1, u2, ?_, ?_, hRelU, ?_⟩
                · rw [E1.laws.bCons, hst1]; exact hu1
                · rw [E2.laws.bCons, hst2]; exact hu2
                · cases rest1 with
                  | nil =>
                      cases rest2 with
                      | nil => rfl
                      | cons _ _ => unfold checkEcSweepBindingsB at hCR; cases hCR
                  | cons _ _ =>
                      cases rest2 with
                      | nil => rw [checkEcSweepBindingsB_cons_nil] at hCR; cases hCR
                      | cons _ _ => simp only [lastBindingName?, List.getLast?_cons_cons] at hLastU ⊢; exact hLastU
        | _ => rw [hV2] at h; cases h
      · -- loop
        rename_i cnt1 bd1 iv1 st1 sp1 b2 rest2 hV1
        have hLsz : sizeOf bd1 < sizeOf (b1 :: rest1) := by
          have h1 := sizeOf_binding_val b1; rw [hV1] at h1
          simp only [ANFValue.loop.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
        cases hV2 : b2.value with
        | loop cnt2 bd2 iv2 st2 sp2 =>
            rw [hV2] at h
            simp only [Bool.and_eq_true, beq_iff_eq] at h
            obtain ⟨⟨⟨⟨⟨⟨hNm, hCnt⟩, hIv⟩, hSt⟩, hSp⟩, hCB⟩, hCR⟩ := h
            subst hCnt hIv hSt hSp
            rcases b1 with ⟨nm1, v1, loc1⟩; rcases b2 with ⟨nm2, v2, loc2⟩
            simp only [ANFBinding.name, ANFBinding.value] at hV1 hV2 hNm hNAL1 ⊢
            subst hV1 hV2 hNm
            simp only [noArrayLiteralBinding, ANFBinding.value] at hNAL1
            let envLoop :=
              if mayClearPropsBindings bd1 then []
              else dropEnvAffected (iv1 :: collectMutatedNamesBindings bd1) env
            have hEnvL0 : SymEnvSound envLoop s1 := by
              dsimp only [envLoop]
              split
              · intro _ _ hm; cases hm
              · exact dropEnvAffected_sound hEnv (fun _ _ => rfl)
            have hEnvPush : ∀ s, SymEnvSound envLoop s →
                ∀ cur : Int, SymEnvSound envLoop (s.enterLoopIter iv1 cur) := by
              intro s hEs cur; dsimp only [envLoop] at hEs ⊢
              cases hC : mayClearPropsBindings bd1
              · simp only [hC, Bool.false_eq_true, ↓reduceIte] at hEs ⊢
                exact dropEnvAffected_of_params_iv hEs
              · simp only [↓reduceIte]; intro _ _ hm; cases hm
            have hEnvPop : ∀ s, SymEnvSound envLoop s →
                SymEnvSound envLoop (s.exitLoopIter iv1) := by
              intro s hEs; dsimp only [envLoop] at hEs ⊢
              cases hC : mayClearPropsBindings bd1
              · simp only [hC, Bool.false_eq_true, ↓reduceIte] at hEs ⊢
                exact dropEnvAffected_of_pop_iv hEs
              · simp only [↓reduceIte]; intro _ _ hm; cases hm
            have hEnvPres : ∀ s s', SymEnvSound envLoop s → F1.evB s bd1 = .ok s' → SymEnvSound envLoop s' := by
              intro s s' hEs hEv; dsimp only [envLoop] at hEs ⊢
              cases hC : mayClearPropsBindings bd1
              · simp only [hC, Bool.false_eq_true, ↓reduceIte] at hEs ⊢
                exact symEnv_after_dropAffected_loop E1 hC hEs hEv
              · simp only [↓reduceIte]; intro _ _ hm; cases hm
            have hStepB : ∀ a1 a2, PRel origNames a1 a2 → SymEnvSound envLoop a1 → NoOpaque64State a1 →
                ((∃ e1, F1.evB a1 bd1 = .error e1) ∧ (∃ e2, F2.evB a2 bd2 = .error e2)) ∨
                ∃ a1' a2', F1.evB a1 bd1 = .ok a1' ∧ F2.evB a2 bd2 = .ok a2' ∧ PRel origNames a1' a2' := by
              intro a1 a2 hRa hEa hNa
              rcases checkEcSweepBindingsB_sound E1 E2 hNoL P hGL envLoop bd1 bd2 hCB hNAL1 a1 a2 hRa hEa hNa with
                hErr | ⟨x1, x2, hx1, hx2, hRx, _⟩
              · exact Or.inl hErr
              · exact Or.inr ⟨x1, x2, hx1, hx2, hRx⟩
            rcases evB_sweep_runL E1 E2 hNoL hNAL1 hEnvPush hEnvPop hEnvPres hStepB cnt1 s1 s2 st1 sp1 hRel hEnvL0 hNo with
              ⟨⟨ea, hea⟩, ⟨eb, heb⟩⟩ | ⟨s1L, s2L, hL1, hL2, hRelL⟩
            · refine Or.inl ⟨⟨ea, ?_⟩, ⟨eb, ?_⟩⟩
              · rw [E1.laws.bCons, E1.laws.loopEq, hea]; rfl
              · rw [E2.laws.bCons, E2.laws.loopEq, heb]; rfl
            · have hV1Ok : F1.evV s1 (.loop cnt1 bd1 iv1 st1 sp1) = .ok (.vBool true, s1L) := by
                rw [E1.laws.loopEq, hL1]; rfl
              have hV2Ok : F2.evV s2 (.loop cnt1 bd2 iv1 st1 sp1) = .ok (.vBool true, s2L) := by
                rw [E2.laws.loopEq, hL2]; rfl
              have hOne1 : F1.evB s1 [⟨nm1, .loop cnt1 bd1 iv1 st1 sp1, loc1⟩] = .ok (s1L.addBinding nm1 (.vBool true)) := by
                rw [E1.laws.bCons, hV1Ok]; simp only [Except.bind]; exact E1.laws.bNil _
              have hEnv' := @recordSymFact_sound _ E1 rebound _ _ _ _ hEnv hOne1
              have hNo' := evB_noOpaque64 E1 hNoL [⟨nm1, .loop cnt1 bd1 iv1 st1 sp1, loc1⟩] s1 _
                (by simp only [noArrayLiteralBindings, hNAL.1, Bool.and_true]) hNo hOne1
              rcases checkEcSweepBindingsB_sound E1 E2 hNoL P hGL _ rest1 rest2 hCR hNALR
                  (s1L.addBinding nm1 (.vBool true)) (s2L.addBinding nm1 (.vBool true)) (prelAddBothEq hRelL nm1 _) hEnv' hNo' with
                ⟨⟨ea, hea⟩, ⟨eb, heb⟩⟩ | ⟨u1, u2, hu1, hu2, hRelU, hLastU⟩
              · refine Or.inl ⟨⟨ea, ?_⟩, ⟨eb, ?_⟩⟩
                · rw [E1.laws.bCons, hV1Ok]; exact hea
                · rw [E2.laws.bCons, hV2Ok]; exact heb
              · refine Or.inr ⟨u1, u2, ?_, ?_, hRelU, ?_⟩
                · rw [E1.laws.bCons, hV1Ok]; exact hu1
                · rw [E2.laws.bCons, hV2Ok]; exact hu2
                · cases rest1 with
                  | nil =>
                      cases rest2 with
                      | nil => rfl
                      | cons _ _ => unfold checkEcSweepBindingsB at hCR; cases hCR
                  | cons _ _ =>
                      cases rest2 with
                      | nil => rw [checkEcSweepBindingsB_cons_nil] at hCR; cases hCR
                      | cons _ _ => simp only [lastBindingName?, List.getLast?_cons_cons] at hLastU ⊢; exact hLastU
        | _ => rw [hV2] at h; cases h
      · -- non-nested leaf or algebraic rewrite
        rename_i bs2a _ _ _
        cases bs2a with
        | nil => cases h
        | cons b2 rest2 =>
            dsimp only at h
            split at h
            · -- Identical non-nested binding
              rename_i hId
              simp only [Bool.and_eq_true, beq_iff_eq, List.all_eq_true] at hId
              obtain ⟨⟨hNm, hVeqB⟩, hRefs⟩ := hId
              have hNN := nonNestValEq_isNonNest hVeqB
              have hVeq := nonNestValEq_sound hVeqB
              rcases b1 with ⟨nm1, v1, loc1⟩; rcases b2 with ⟨nm2, v2, loc2⟩
              simp only [ANFBinding.name, ANFBinding.value] at hNm hVeq hNN hRefs hNAL1 ⊢
              subst hNm hVeq
              have hRelSub : PRel (collectRefsFromValue v1 ++ origNames) s1 s2 :=
                hRel.mono (fun x hx => by
                  simp only [List.mem_append] at hx
                  rcases hx with hR | hO
                  · exact List.contains_iff_mem.mp (hRefs x hR)
                  · exact hO)
              have hLeaf := P.leaf v1 origNames s1 s2 hNN hRelSub hNo
              cases hEv1 : F1.evV s1 v1 with
              | error e1 =>
                  rw [hEv1] at hLeaf
                  cases hEv2 : F2.evV s2 v1 with
                  | error e2 =>
                      refine Or.inl ⟨⟨e1, ?_⟩, ⟨e2, ?_⟩⟩
                      · rw [E1.laws.bCons, hEv1]; rfl
                      · rw [E2.laws.bCons, hEv2]; rfl
                  | ok _ => rw [hEv2] at hLeaf; simp [ResV] at hLeaf
              | ok p1 =>
                  rw [hEv1] at hLeaf
                  cases hEv2 : F2.evV s2 v1 with
                  | error _ => rw [hEv2] at hLeaf; simp [ResV] at hLeaf
                  | ok p2 =>
                      rw [hEv2] at hLeaf; simp only [ResV] at hLeaf
                      rcases p1 with ⟨pv1, ps1⟩; rcases p2 with ⟨pv2, ps2⟩
                      have hValEq : pv1 = pv2 := hLeaf.1 trivial
                      subst pv2
                      have hOne1 : F1.evB s1 [⟨nm1, v1, loc1⟩] = .ok (ps1.addBinding nm1 pv1) := by
                        rw [E1.laws.bCons, hEv1]; simp only [Except.bind]; exact E1.laws.bNil _
                      have hEnv' := @recordSymFact_sound _ E1 rebound _ _ _ _ hEnv hOne1
                      have hNo' := evB_noOpaque64 E1 hNoL [⟨nm1, v1, loc1⟩] s1 _
                        (by simp only [noArrayLiteralBindings, hNAL.1, Bool.and_true]) hNo hOne1
                      rcases checkEcSweepBindingsB_sound E1 E2 hNoL P hGL _ rest1 rest2 h hNALR
                          (ps1.addBinding nm1 pv1) (ps2.addBinding nm1 pv1) (prelAddBothEq hLeaf.2 nm1 pv1) hEnv' hNo' with
                        ⟨⟨ea, hea⟩, ⟨eb, heb⟩⟩ | ⟨u1, u2, hu1, hu2, hRelU, hLastU⟩
                      · refine Or.inl ⟨⟨ea, ?_⟩, ⟨eb, ?_⟩⟩
                        · rw [E1.laws.bCons, hEv1]; exact hea
                        · rw [E2.laws.bCons, hEv2]; exact heb
                      · refine Or.inr ⟨u1, u2, ?_, ?_, hRelU, ?_⟩
                        · rw [E1.laws.bCons, hEv1]; exact hu1
                        · rw [E2.laws.bCons, hEv2]; exact hu2
                        · cases rest1 with
                          | nil =>
                              cases rest2 with
                              | nil => rfl
                              | cons _ _ => unfold checkEcSweepBindingsB at h; cases h
                          | cons _ _ =>
                              cases rest2 with
                              | nil => rw [checkEcSweepBindingsB_cons_nil] at h; cases h
                              | cons _ _ => simp only [lastBindingName?, List.getLast?_cons_cons] at hLastU ⊢; exact hLastU
            · -- Rewrite step via `matchRewriteStep`
              cases hM : matchRewriteStep origNames rebound env b1 (b2 :: rest2) with
              | none => rw [hM] at h; cases h
              | some pair =>
                  rw [hM] at h
                  rcases pair with ⟨env2, rest2'⟩
                  obtain ⟨pre, hSplit, hPreNe, hPreLast, hEvPair⟩ :=
                    eval_matchRewriteStep E1 E2 hGL hM hRel hEnv hNo
                  have hApp1 : F1.evB s1 (b1 :: rest1) =
                      Except.bind (F1.evB s1 [b1]) (fun s1' => F1.evB s1' rest1) := by
                    simpa using evB_append E1.laws [b1] rest1 s1
                  have hApp2 : F2.evB s2 (b2 :: rest2) =
                      Except.bind (F2.evB s2 pre) (fun s2' => F2.evB s2' rest2') := by
                    rw [hSplit]; exact evB_append E2.laws pre rest2' s2
                  rcases hEvPair with ⟨⟨e1, he1⟩, ⟨e2, he2⟩⟩ | ⟨s1', s2', hs1', hs2', hRel', hEnv'⟩
                  · refine Or.inl ⟨⟨e1, ?_⟩, ⟨e2, ?_⟩⟩
                    · rw [hApp1, he1]; rfl
                    · rw [hApp2, he2]; rfl
                  · have hNo' := evB_noOpaque64 E1 hNoL [b1] s1 s1' (by simp [noArrayLiteralBindings, hNAL1]) hNo hs1'
                    rcases checkEcSweepBindingsB_sound E1 E2 hNoL P hGL env2 rest1 rest2' h hNALR s1' s2' hRel' hEnv' hNo' with
                      ⟨⟨ea, hea⟩, ⟨eb, heb⟩⟩ | ⟨u1, u2, hu1, hu2, hRelU, hLastU⟩
                    · refine Or.inl ⟨⟨ea, ?_⟩, ⟨eb, ?_⟩⟩
                      · rw [hApp1, hs1']; exact hea
                      · rw [hApp2, hs2']; exact heb
                    · refine Or.inr ⟨u1, u2, ?_, ?_, hRelU, ?_⟩
                      · rw [hApp1, hs1']; exact hu1
                      · rw [hApp2, hs2']; exact hu2
                      · rw [hSplit]
                        cases rest1 with
                        | nil =>
                            cases rest2' with
                            | nil =>
                                simp only [List.append_nil, hPreLast]
                                rfl
                            | cons _ _ => unfold checkEcSweepBindingsB at h; cases h
                        | cons a1 as1 =>
                            cases rest2' with
                            | nil => simp [lastBindingName?] at hLastU
                            | cons a2 as2 =>
                                rw [lastBindingName?_append_ne (by simp)]
                                simp only [lastBindingName?, List.getLast?_cons_cons] at hLastU ⊢
                                exact hLastU
termination_by _ bs1 _ => sizeOf bs1

/-! ### N-113 Subsumed EC Call Removal Soundness (Unconditional, 0 Group-Law Hypotheses!) -/

/-- Every canonical point name in `gated` currently resolves to a valid `ecMul` point in `s`. -/
def GatedSound (gated : List String) (s : State) : Prop :=
  ∀ c ∈ gated, ∃ qv pt, lookupRef s c = .ok qv ∧ qv.asBytes? = some pt ∧ Secp256k1.ecMulValid pt = true

private theorem gatedSound_filter_nonMutated {F : EvalFam} (E : EcEvalLaws F)
    {gated : List String} {b : ANFBinding} {s s' : State}
    (hG : GatedSound gated s) (hEv : F.evB s [b] = .ok s') :
    GatedSound (if mayClearPropsBinding b then [] else gated.filter (fun g => !(collectMutatedNamesBinding b).contains g)) s' := by
  cases hClr : mayClearPropsBinding b with
  | true => intro _ hm; cases hm
  | false =>
      intro c hc
      simp only [Bool.false_eq_true, ↓reduceIte, List.mem_filter, Bool.not_eq_true'] at hc
      have hcNot : c ∉ collectMutatedNamesBinding b := fun hIn => by
        rw [List.contains_iff_mem.mpr hIn] at hc; cases hc.2
      obtain ⟨qv, pt, hLk, hAs, hMV⟩ := hG c hc.1
      refine ⟨qv, pt, ?_, hAs, hMV⟩
      rw [evB_frame_nonMutated_single E b s s' hEv hClr c hcNot]
      exact hLk

private theorem hasLaterEcMulWitness_aborts {F : EvalFam} (E : EcEvalLaws F)
    {refs2 : List String} :
    ∀ (env : EcSymEnv) (c : String) (bs2 : List ANFBinding) (s1 s2 : State),
      hasLaterEcMulWitness refs2 env c bs2 = true →
      PRel refs2 s1 s2 →
      SymEnvSound env s1 → SymEnvSound env s2 →
      (∀ qv pt, lookupRef s1 c = .ok qv → qv.asBytes? = some pt → Secp256k1.ecMulValid pt = false) →
      ∃ err, F.evB s2 bs2 = .error err := by
  -- First extract `pW ∈ refs2` from `hasLaterEcMulWitness` (or pass `lookupRef s2 c` directly!)
  -- Even simpler: prove a 6-line lemma `hasLaterEcMulWitness_exists_ref` giving `lookupRef s2 c = lookupRef s1 c`!
  have hRefEq : ∀ (env : EcSymEnv) (c : String) (bs2 : List ANFBinding) (s1 s2 : State),
      hasLaterEcMulWitness refs2 env c bs2 = true →
      PRel refs2 s1 s2 → SymEnvSound env s1 → SymEnvSound env s2 →
      lookupRef s2 c = lookupRef s1 c := by
    intro env c bs2
    induction bs2 generalizing env with
    | nil => intro _ _ h; simp [hasLaterEcMulWitness] at h
    | cons b rest ih =>
        intro s1 s2 h hRel hE1 hE2
        unfold hasLaterEcMulWitness at h
        have hSub :
            (mayClearPropsBinding b || (collectMutatedNamesBinding b).contains c) = false →
            hasLaterEcMulWitness refs2 (invalidateEnvAfter b env) c rest = true →
            lookupRef s2 c = lookupRef s1 c := by
          intro hNM hRec
          have hEnvSub : ∀ s, SymEnvSound env s → SymEnvSound (invalidateEnvAfter b env) s := by
            intro s hEs; unfold invalidateEnvAfter
            cases mayClearPropsBinding b with
            | true => intro _ _ hm; cases hm
            | false => exact dropEnvAffected_sound hEs (fun _ _ => rfl)
          exact ih (invalidateEnvAfter b env) s1 s2 hRec hRel (hEnvSub s1 hE1) (hEnvSub s2 hE2)
        split at h
        · rename_i pW _ _
          split at h
          · rename_i hC
            simp only [Bool.and_eq_true, beq_iff_eq] at hC
            have hpIn : pW ∈ refs2 := List.contains_iff_mem.mp hC.1
            rw [← hC.2, symCanon_sound hE2 pW, symCanon_sound hE1 pW]
            exact (hRel.lookupRef_eq hpIn).symm
          · split at h
            · cases h
            · exact hSub (by cases hB : (mayClearPropsBinding b || (collectMutatedNamesBinding b).contains c) <;> simp_all) h
        · split at h
          · cases h
          · exact hSub (by cases hB : (mayClearPropsBinding b || (collectMutatedNamesBinding b).contains c) <;> simp_all) h
  have hAbortS2 : ∀ (env : EcSymEnv) (c : String) (bs2 : List ANFBinding) (s2 : State),
      hasLaterEcMulWitness refs2 env c bs2 = true →
      SymEnvSound env s2 →
      (∀ qv pt, lookupRef s2 c = .ok qv → qv.asBytes? = some pt → Secp256k1.ecMulValid pt = false) →
      ∃ err, F.evB s2 bs2 = .error err := by
    intro env c bs2
    induction bs2 generalizing env with
    | nil => intro _ h; simp [hasLaterEcMulWitness] at h
    | cons b rest ih =>
        intro s2 h hEnv hBad
        have hStepRest :
            (mayClearPropsBinding b || (collectMutatedNamesBinding b).contains c) = false →
            hasLaterEcMulWitness refs2 (invalidateEnvAfter b env) c rest = true →
            ∃ err, F.evB s2 (b :: rest) = .error err := by
          intro hNoMut hRec
          simp only [Bool.or_eq_false_iff] at hNoMut
          have hcNot : c ∉ collectMutatedNamesBinding b := fun hIn => by
            rw [List.contains_iff_mem.mpr hIn] at hNoMut; cases hNoMut.2
          have hApp : F.evB s2 (b :: rest) = Except.bind (F.evB s2 [b]) (fun s2' => F.evB s2' rest) := by
            simpa using evB_append E.laws [b] rest s2
          rw [hApp]
          cases hEv1 : F.evB s2 [b] with
          | error e => exact ⟨e, rfl⟩
          | ok s2' =>
              have hEnv' := invalidateEnvAfter_sound E hEnv hEv1
              have hEqC := evB_frame_nonMutated_single E b s2 s2' hEv1 hNoMut.1 c hcNot
              have hBad' : ∀ qv pt, lookupRef s2' c = .ok qv → qv.asBytes? = some pt → Secp256k1.ecMulValid pt = false := by
                rw [hEqC]; exact hBad
              exact ih (invalidateEnvAfter b env) s2' hRec hEnv' hBad'
        unfold hasLaterEcMulWitness at h
        split at h
        · rename_i pW kW hV
          split at h
          · rename_i hCan
            simp only [Bool.and_eq_true, beq_iff_eq] at hCan
            have hLkPW : lookupRef s2 pW = lookupRef s2 c := by
              rw [← symCanon_sound hEnv pW, hCan.2]
            rcases b with ⟨nm, v, loc⟩
            dsimp only [ANFBinding.value] at hV; subst hV
            cases hC : lookupRef s2 c with
            | error e =>
                refine ⟨e, ?_⟩
                rw [E.laws.bCons, E.evEcMul, hLkPW, hC]; rfl
            | ok qv =>
                cases hK : lookupRef s2 kW with
                | error e =>
                    refine ⟨e, ?_⟩
                    rw [E.laws.bCons, E.evEcMul, hLkPW, hC, hK]; rfl
                | ok kv =>
                    cases kv with
                    | vBigint k =>
                        cases hAs : qv.asBytes? with
                        | none =>
                            refine ⟨E.callErr "ecMul", ?_⟩
                            rw [E.laws.bCons, E.evEcMul, hLkPW, hC, hK]; simp [hAs, Bind.bind, Except.bind]
                        | some pt =>
                            have hMVF := hBad qv pt hC hAs
                            refine ⟨.assertFailed, ?_⟩
                            rw [E.laws.bCons, E.evEcMul, hLkPW, hC, hK]; simp [hAs, hMVF, Bind.bind, Except.bind]
                    | vBool _ | vBytes _ | vOpaque _ | vThis =>
                        refine ⟨E.callErr "ecMul", ?_⟩
                        rw [E.laws.bCons, E.evEcMul, hLkPW, hC, hK]
                        cases qv.asBytes? <;> simp [Bind.bind, Except.bind]
          · split at h
            · cases h
            · exact hStepRest (by cases hB : (mayClearPropsBinding b || (collectMutatedNamesBinding b).contains c) <;> simp_all) h
        · split at h
          · cases h
          · exact hStepRest (by cases hB : (mayClearPropsBinding b || (collectMutatedNamesBinding b).contains c) <;> simp_all) h
  intro env c bs2 s1 s2 h hRel hE1 hE2 hBad1
  have hEqC := hRefEq env c bs2 s1 s2 h hRel hE1 hE2
  exact hAbortS2 env c bs2 s2 h hE2 (by rw [hEqC]; exact hBad1)

private theorem checkSubsumedBindingsB_true_nil {rebound refs2 : List String}
    {env : EcSymEnv} {gated protect : List String} {bs1 : List ANFBinding}
    (h : checkSubsumedBindingsB rebound refs2 env gated protect true bs1 [] = true) :
    bs1 = [] := by
  cases bs1 with
  | nil => rfl
  | cons b rest =>
      unfold checkSubsumedBindingsB at h
      cases rest with
      | nil => simp at h
      | cons b' rest' =>
          simp only [Bool.and_eq_true] at h
          have hSub := checkSubsumedBindingsB_true_nil h.2
          cases hSub

private theorem resB_sub_lift_keep {rebound refs2 : List String}
    {env : EcSymEnv} {gated protect : List String} {nl : Bool}
    {nm : String} {v1 v2 : ANFValue} {src1 src2 : Option SourceLoc}
    {rest1 rest2 : List ANFBinding} {s1' s2' : State} {val1 val2 : Value}
    {r1 r2 : EvalResult State}
    (hCheck : checkSubsumedBindingsB rebound refs2 env gated protect nl rest1 rest2 = true)
    (hR : ResB nl rest1 rest2 refs2 r1 r2)
    (hr1 : rest1 = [] → r1 = .ok (s1'.addBinding nm val1))
    (hr2 : rest2 = [] → r2 = .ok (s2'.addBinding nm val2))
    (hVal : (nl && rest2.isEmpty) = true → val1 = val2) :
    ResB nl (.mk nm v1 src1 :: rest1) (.mk nm v2 src2 :: rest2) refs2 r1 r2 := by
  cases r1 with
  | error _ => cases r2 <;> simp_all [ResB]
  | ok t1 =>
      cases r2 with
      | error _ => simp_all [ResB]
      | ok t2 =>
          simp only [ResB] at hR ⊢
          refine ⟨hR.1, fun hnl => ?_⟩
          subst hnl
          cases rest1 with
          | nil =>
              cases rest2 with
              | nil =>
                  have e1 := hr1 rfl; have e2 := hr2 rfl
                  injection e1 with e1; injection e2 with e2; subst e1 e2
                  have hv := hVal (by simp); subst hv
                  refine ⟨rfl, fun ln hln => ?_⟩
                  simp only [lastBindingName?, List.getLast?_singleton, Option.map_some,
                    Option.some.injEq, ANFBinding.name] at hln; subst hln
                  simp [lookupBinding_addBinding]
              | cons _ _ => simp [checkSubsumedBindingsB] at hCheck
          | cons b1 rest1' =>
              cases rest2 with
              | nil =>
                  have := checkSubsumedBindingsB_true_nil hCheck; cases this
              | cons b2 rest2' =>
                  obtain ⟨hL, hA⟩ := hR.2 rfl
                  have k1 : lastBindingName? (ANFBinding.mk nm v1 src1 :: b1 :: rest1') =
                      lastBindingName? (b1 :: rest1') := by simp [lastBindingName?, List.getLast?_cons_cons]
                  have k2 : lastBindingName? (ANFBinding.mk nm v2 src2 :: b2 :: rest2') =
                      lastBindingName? (b2 :: rest2') := by simp [lastBindingName?, List.getLast?_cons_cons]
                  rw [k1, k2]; exact ⟨hL, hA⟩

private theorem evB_sub_runL {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2)
    {R : List String} {envL : EcSymEnv} {gatedL : List String} {bd1 bd2 : List ANFBinding} {iv : String}
    (hLoopEnv : ∀ s, SymEnvSound envL s → ∀ cur : Int, SymEnvSound envL (s.enterLoopIter iv cur))
    (hLoopPop : ∀ s, SymEnvSound envL s → SymEnvSound envL (s.exitLoopIter iv))
    (hLoopPres1 : ∀ s s', SymEnvSound envL s → F1.evB s bd1 = .ok s' → SymEnvSound envL s')
    (hLoopPres2 : ∀ s s', SymEnvSound envL s → F2.evB s bd2 = .ok s' → SymEnvSound envL s')
    (hGatedPush : ∀ s, GatedSound gatedL s → ∀ cur : Int, GatedSound gatedL (s.enterLoopIter iv cur))
    (hGatedPop : ∀ s, GatedSound gatedL s → GatedSound gatedL (s.exitLoopIter iv))
    (hGatedPres : ∀ s s', GatedSound gatedL s → F1.evB s bd1 = .ok s' → GatedSound gatedL s')
    (hStep : ∀ s1 s2, PRel R s1 s2 → SymEnvSound envL s1 → SymEnvSound envL s2 → GatedSound gatedL s1 →
      ResB false bd1 bd2 R (F1.evB s1 bd1) (F2.evB s2 bd2)) :
    ∀ (n : Nat) (s1 s2 : State) (cur step : Int),
      PRel R s1 s2 → SymEnvSound envL s1 → SymEnvSound envL s2 → GatedSound gatedL s1 →
      ResB false bd1 bd2 R (F1.runL bd1 iv n s1 cur step) (F2.runL bd2 iv n s2 cur step)
  | 0, s1, s2, _, _, hRel, _, _, _ => by
      rw [E1.laws.run0, E2.laws.run0]
      exact ⟨hRel, fun hc => by cases hc⟩
  | n + 1, s1, s2, cur, step, hRel, hE1, hE2, hG => by
      rw [E1.laws.runS, E2.laws.runS]
      have hRelP : PRel R (s1.enterLoopIter iv cur) (s2.enterLoopIter iv cur) :=
        hRel.enterLoopIter iv cur
      have hS := hStep _ _ hRelP (hLoopEnv s1 hE1 cur) (hLoopEnv s2 hE2 cur) (hGatedPush s1 hG cur)
      cases h1 : F1.evB (s1.enterLoopIter iv cur) bd1 with
      | error e1 =>
          rw [h1] at hS
          cases h2 : F2.evB (s2.enterLoopIter iv cur) bd2 with
          | error e2 => simp [Except.bind, ResB]
          | ok _ => rw [h2] at hS; simp [ResB] at hS
      | ok t1 =>
          rw [h1] at hS
          cases h2 : F2.evB (s2.enterLoopIter iv cur) bd2 with
          | error _ => rw [h2] at hS; simp [ResB] at hS
          | ok t2 =>
              rw [h2] at hS; simp only [ResB, Except.bind] at hS ⊢
              exact evB_sub_runL E1 E2 hLoopEnv hLoopPop hLoopPres1 hLoopPres2 hGatedPush hGatedPop hGatedPres hStep
                n _ _ (cur + step) step
                (hS.1.exitLoopIter iv)
                (hLoopPop t1 (hLoopPres1 _ t1 (hLoopEnv s1 hE1 cur) h1))
                (hLoopPop t2 (hLoopPres2 _ t2 (hLoopEnv s2 hE2 cur) h2))
                (hGatedPop t1 (hGatedPres _ t1 (hGatedPush s1 hG cur) h1))

private theorem checkSubsumedBindingsB_rest_nil_iff {rebound refs2 : List String}
    {env : EcSymEnv} {gated protect : List String} {rest1 : List ANFBinding}
    (h : checkSubsumedBindingsB rebound refs2 env gated protect true rest1 [] = true) :
    rest1.isEmpty = true := by
  rw [checkSubsumedBindingsB_true_nil h]; rfl

private theorem gatedAfterKeep_sound {F : EvalFam} (E : EcEvalLaws F)
    {env : EcSymEnv} {gated : List String} {b : ANFBinding} {s s' : State}
    (hEnv : SymEnvSound env s) (hG : GatedSound gated s) (hEv : F.evB s [b] = .ok s') :
    let mut1 := collectMutatedNamesBinding b
    let clr1 := mayClearPropsBinding b
    let gatedAfterDrop := if clr1 then [] else gated.filter (fun g => !mut1.contains g)
    let gatedAfterKeep :=
      match b.value with
      | .call "ecMul" [pArg, _] =>
          let c := symCanon env pArg
          if !clr1 && !mut1.contains c then c :: gatedAfterDrop else gatedAfterDrop
      | _ => gatedAfterDrop
    GatedSound gatedAfterKeep s' := by
  dsimp only
  have hBase := gatedSound_filter_nonMutated E hG hEv
  rcases b with ⟨nm, v, loc⟩
  dsimp only [ANFBinding.value] at *
  split
  · rename_i pArg kArg
    split
    · rename_i hCond
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hCond
      intro c hc
      simp only [List.mem_cons] at hc
      rcases hc with rfl | hTl
      · rw [E.laws.bCons, E.evEcMul] at hEv
        obtain ⟨⟨val, s1⟩, hVM, hNil⟩ := bindOk hEv
        rw [E.laws.bNil] at hNil; injection hNil with hEq; subst hEq
        obtain ⟨vp, hLkP, hR1⟩ := bindOk hVM
        obtain ⟨vk, hLkK, hR2⟩ := bindOk hR1
        cases hAs : vp.asBytes? with
        | none => rw [hAs] at hR2; cases hR2
        | some pt =>
            rw [hAs] at hR2
            cases vk with
            | vBigint k =>
                cases hMV : Secp256k1.ecMulValid pt with
                | false => simp [hMV] at hR2
                | true =>
                    simp only [hMV, ↓reduceIte] at hR2; injection hR2 with hE; cases hE
                    have hcNot : symCanon env pArg ∉ collectMutatedNamesBinding ⟨nm, .call "ecMul" [pArg, kArg], loc⟩ :=
                      fun hIn => by rw [List.contains_iff_mem.mpr hIn] at hCond; cases hCond.2
                    have hNe : nm ≠ symCanon env pArg := fun h => hcNot (by simp [collectMutatedNamesBinding, ANFBinding.name, ANFBinding.value, h])
                    refine ⟨vp, pt, ?_, hAs, hMV⟩
                    rw [lookupRef_addBinding_ne_ec hNe, symCanon_sound hEnv pArg, hLkP]
            | _ => cases hR2
      · exact hBase c hTl
    · exact hBase
  · exact hBase

private theorem gated_push_iv {gated : List String} {iv : String} {xs : List String} {s : State} {cur : Int}
    (hG : GatedSound (gated.filter (fun g => !(iv :: xs).contains g)) s) :
    GatedSound (gated.filter (fun g => !(iv :: xs).contains g))
      (s.enterLoopIter iv cur) := by
  intro c hc
  obtain ⟨qv, pt, hLk, hAs, hMV⟩ := hG c hc
  simp only [List.mem_filter, Bool.not_eq_true'] at hc
  have hNe : c ≠ iv := fun h => by
    have hIn : c ∈ iv :: xs := h ▸ List.Mem.head _
    rw [List.contains_iff_mem.mpr hIn] at hc; cases hc.2
  refine ⟨qv, pt, ?_, hAs, hMV⟩
  have hPush : lookupRef (s.enterLoopIter iv cur) c = lookupRef s c := by
    unfold lookupRef; rw [State.resolveRef_enterLoopIter_ne s iv c cur hNe]
  rw [hPush]; exact hLk

private theorem gated_pop_iv {gated : List String} {iv : String} {xs : List String} {s : State}
    (hG : GatedSound (gated.filter (fun g => !(iv :: xs).contains g)) s) :
    GatedSound (gated.filter (fun g => !(iv :: xs).contains g))
      (s.exitLoopIter iv) := by
  intro c hc
  obtain ⟨qv, pt, hLk, hAs, hMV⟩ := hG c hc
  simp only [List.mem_filter, Bool.not_eq_true'] at hc
  have hNe : c ≠ iv := fun h => by
    have hIn : c ∈ iv :: xs := h ▸ List.Mem.head _
    rw [List.contains_iff_mem.mpr hIn] at hc; cases hc.2
  refine ⟨qv, pt, ?_, hAs, hMV⟩
  have hPop : lookupRef (s.exitLoopIter iv) c = lookupRef s c := by
    unfold lookupRef; rw [State.resolveRef_exitLoopIter_ne s iv c hNe]
  rw [hPop]; exact hLk

private theorem gated_pres_loop {F : EvalFam} (E : EcEvalLaws F)
    {gated : List String} {bd : List ANFBinding} {iv : String} {s s' : State}
    (hClr : mayClearPropsBindings bd = false)
    (hG : GatedSound (gated.filter (fun g => !(iv :: collectMutatedNamesBindings bd).contains g)) s)
    (hEv : F.evB s bd = .ok s') :
    GatedSound (gated.filter (fun g => !(iv :: collectMutatedNamesBindings bd).contains g)) s' := by
  intro c hc
  obtain ⟨qv, pt, hLk, hAs, hMV⟩ := hG c hc
  simp only [List.mem_filter, Bool.not_eq_true'] at hc
  have hcNot : c ∉ collectMutatedNamesBindings bd := fun hIn => by
    have hM : c ∈ iv :: collectMutatedNamesBindings bd := List.Mem.tail _ hIn
    rw [List.contains_iff_mem.mpr hM] at hc; cases hc.2
  refine ⟨qv, pt, ?_, hAs, hMV⟩
  rw [evB_frame_nonMutated_list E bd s s' hEv hClr c hcNot]; exact hLk

private theorem ite_false_eq_true {c t : Bool} (h : (if c = true then t else false) = true) :
    c = true ∧ t = true := by
  cases c with
  | true => exact ⟨rfl, h⟩
  | false => cases h

private theorem mayClearPropsBinding_loc_irrel (nm : String) (v : ANFValue) (l1 l2 : Option SourceLoc) :
    mayClearPropsBinding ⟨nm, v, l1⟩ = mayClearPropsBinding ⟨nm, v, l2⟩ := by
  rw [mayClearPropsBinding, mayClearPropsBinding]; cases v <;> rfl

private theorem collectMutatedNamesBinding_loc_irrel (nm : String) (v : ANFValue) (l1 l2 : Option SourceLoc) :
    collectMutatedNamesBinding ⟨nm, v, l1⟩ = collectMutatedNamesBinding ⟨nm, v, l2⟩ := by
  rw [collectMutatedNamesBinding, collectMutatedNamesBinding]; cases v <;> rfl

private theorem mayClearPropsBinding_ifVal (nm : String) (c : TempRef) (t e : List ANFBinding) (r : List String) (loc : Option SourceLoc) :
    mayClearPropsBinding ⟨nm, .ifVal c t e r, loc⟩ = (mayClearPropsBindings t || mayClearPropsBindings e) := by
  rw [mayClearPropsBinding]; rfl

private theorem mayClearPropsBinding_loop (nm : String) (cnt : Nat) (bd : List ANFBinding) (iv : String) (st sp : Int) (loc : Option SourceLoc) :
    mayClearPropsBinding ⟨nm, .loop cnt bd iv st sp, loc⟩ = mayClearPropsBindings bd := by
  rw [mayClearPropsBinding]; rfl

private theorem collectMutatedNamesBinding_ifVal (nm : String) (c : TempRef) (t e : List ANFBinding) (r : List String) (loc : Option SourceLoc) :
    collectMutatedNamesBinding ⟨nm, .ifVal c t e r, loc⟩ =
      nm :: (collectMutatedNamesBindings t ++ collectMutatedNamesBindings e) := by
  rw [collectMutatedNamesBinding]; rfl

private theorem collectMutatedNamesBinding_loop (nm : String) (cnt : Nat) (bd : List ANFBinding) (iv : String) (st sp : Int) (loc : Option SourceLoc) :
    collectMutatedNamesBinding ⟨nm, .loop cnt bd iv st sp, loc⟩ =
      nm :: iv :: collectMutatedNamesBindings bd := by
  rw [collectMutatedNamesBinding]; rfl

private theorem checkSubsumedBindingsB_mut_subset :
    ∀ {rebound refs2 : List String} {env : EcSymEnv} {gated protect : List String} {nl : Bool}
      {bs1 bs2 : List ANFBinding},
      checkSubsumedBindingsB rebound refs2 env gated protect nl bs1 bs2 = true →
      (mayClearPropsBindings bs1 = false → mayClearPropsBindings bs2 = false) ∧
      (∀ x, x ∈ collectMutatedNamesBindings bs2 → x ∈ collectMutatedNamesBindings bs1)
  | _, _, _, _, _, _, [], [], _ => ⟨fun _ => by unfold mayClearPropsBindings; rfl, fun _ h => h⟩
  | _, _, _, _, _, _, [], _ :: _, h => by unfold checkSubsumedBindingsB at h; cases h
  | rebound, refs2, env, gated, protect, nl, b1 :: rest1, bs2, h => by
      unfold checkSubsumedBindingsB at h
      dsimp only at h
      cases bs2 with
      | nil =>
          simp only [Bool.and_eq_true] at h
          exact ⟨fun _ => by simp [mayClearPropsBindings], fun _ hm => by simp [collectMutatedNamesBindings] at hm⟩
      | cons b2 rest2 =>
          dsimp only at h
          split at h
          · rename_i hNmB
            have hNm : b1.name = b2.name := beq_iff_eq.mp hNmB
            split at h
            · -- ifVal
              rename_i c1 t1 e1 r1 c2 t2 e2 r2 hV1 hV2
              have hTsz : sizeOf t1 < sizeOf (b1 :: rest1) := by
                have h1 := sizeOf_binding_val b1; rw [hV1] at h1
                simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
              have hEsz : sizeOf e1 < sizeOf (b1 :: rest1) := by
                have h1 := sizeOf_binding_val b1; rw [hV1] at h1
                simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
              simp only [Bool.and_eq_true] at h
              have ⟨hCTc, hCTm⟩ := checkSubsumedBindingsB_mut_subset h.1.1.2
              have ⟨hCEc, hCEm⟩ := checkSubsumedBindingsB_mut_subset h.1.2
              have ⟨hCRc, hCRm⟩ := checkSubsumedBindingsB_mut_subset h.2
              rcases b1 with ⟨n1, v1, l1⟩; rcases b2 with ⟨n2, v2, l2⟩
              simp only [ANFBinding.name, ANFBinding.value] at hV1 hV2 hNm ⊢
              subst hV1 hV2 hNm
              constructor
              · intro hC
                simp only [mayClearPropsBindings, mayClearPropsBinding, ANFBinding.value, Bool.or_eq_false_iff] at hC ⊢
                exact ⟨⟨hCTc hC.1.1, hCEc hC.1.2⟩, hCRc hC.2⟩
              · intro x hx
                simp only [collectMutatedNamesBindings, collectMutatedNamesBinding, ANFBinding.name, ANFBinding.value, List.mem_append, List.mem_cons] at hx ⊢
                rcases hx with (rfl | hxT | hxE) | hxR
                · exact Or.inl (Or.inl rfl)
                · exact Or.inl (Or.inr (Or.inl (hCTm x hxT)))
                · exact Or.inl (Or.inr (Or.inr (hCEm x hxE)))
                · exact Or.inr (hCRm x hxR)
            · -- loop
              rename_i cnt1 bd1 iv1 st1 sp1 cnt2 bd2 iv2 st2 sp2 hV1 hV2
              have hLsz : sizeOf bd1 < sizeOf (b1 :: rest1) := by
                have h1 := sizeOf_binding_val b1; rw [hV1] at h1
                simp only [ANFValue.loop.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
              simp only [Bool.and_eq_true, beq_iff_eq] at h
              have hIv : iv1 = iv2 := h.1.1.1.1.2
              have ⟨hCBc, hCBm⟩ := checkSubsumedBindingsB_mut_subset h.1.2
              have ⟨hCRc, hCRm⟩ := checkSubsumedBindingsB_mut_subset h.2
              rcases b1 with ⟨n1, v1, l1⟩; rcases b2 with ⟨n2, v2, l2⟩
              simp only [ANFBinding.name, ANFBinding.value] at hV1 hV2 hNm ⊢
              subst hV1 hV2 hNm hIv
              constructor
              · intro hC
                simp only [mayClearPropsBindings, mayClearPropsBinding, ANFBinding.value, Bool.or_eq_false_iff] at hC ⊢
                exact ⟨hCBc hC.1, hCRc hC.2⟩
              · intro x hx
                simp only [collectMutatedNamesBindings, collectMutatedNamesBinding, ANFBinding.name, ANFBinding.value, List.mem_append, List.mem_cons] at hx ⊢
                rcases hx with (rfl | rfl | hxB) | hxR
                · exact Or.inl (Or.inl rfl)
                · exact Or.inl (Or.inr (Or.inl rfl))
                · exact Or.inl (Or.inr (Or.inr (hCBm x hxB)))
                · exact Or.inr (hCRm x hxR)
            · -- non-nested keep or drop
              split at h
              · rename_i hKeep
                simp only [Bool.and_eq_true] at hKeep
                have hVeq := nonNestValEq_sound hKeep.1
                have ⟨hCRc, hCRm⟩ := checkSubsumedBindingsB_mut_subset h
                rcases b1 with ⟨n1, u1, l1⟩; rcases b2 with ⟨n2, u2, l2⟩
                simp only [ANFBinding.name, ANFBinding.value] at hNm hVeq ⊢
                subst hNm hVeq
                constructor
                · intro hC
                  simp only [mayClearPropsBindings, Bool.or_eq_false_iff] at hC ⊢
                  have hEqClr : mayClearPropsBinding ⟨n1, u1, l2⟩ = mayClearPropsBinding ⟨n1, u1, l1⟩ := by
                    unfold mayClearPropsBinding; rfl
                  rw [hEqClr]; exact ⟨hC.1, hCRc hC.2⟩
                · intro x hx
                  simp only [collectMutatedNamesBindings, List.mem_append] at hx ⊢
                  have hEqMut : collectMutatedNamesBinding ⟨n1, u1, l2⟩ = collectMutatedNamesBinding ⟨n1, u1, l1⟩ := by
                    unfold collectMutatedNamesBinding; rfl
                  rw [hEqMut] at hx
                  rcases hx with hx1 | hx2
                  · exact Or.inl hx1
                  · exact Or.inr (hCRm x hx2)
              · obtain ⟨_, h⟩ := ite_false_eq_true h
                have ⟨hCRc, hCRm⟩ := checkSubsumedBindingsB_mut_subset h
                constructor
                · intro hC
                  simp only [mayClearPropsBindings, Bool.or_eq_false_iff] at hC
                  exact hCRc hC.2
                · intro x hx
                  simp only [collectMutatedNamesBindings, List.mem_append]
                  exact Or.inr (hCRm x hx)
          · obtain ⟨_, h⟩ := ite_false_eq_true h
            have ⟨hCRc, hCRm⟩ := checkSubsumedBindingsB_mut_subset h
            constructor
            · intro hC
              simp only [mayClearPropsBindings, Bool.or_eq_false_iff] at hC
              exact hCRc hC.2
            · intro x hx
              simp only [collectMutatedNamesBindings, List.mem_append]
              exact Or.inr (hCRm x hx)
termination_by _ _ _ _ _ _ bs1 _ => sizeOf bs1

/-- **N-113 Subsumed EC Call Removal Soundness (`checkSubsumedBindingsB_sound`):**
Unconditional (0 group-law hypotheses!) soundness of dropping dead `ecMulGen(const)`
and witness-subsumed `ecMul(p, const)` bindings over any `PairOK` evaluator pair. -/
private theorem checkSubsumedBindingsB_sound {F1 F2 : EvalFam}
    (E1 : EcEvalLaws F1) (E2 : EcEvalLaws F2) (P : PairOK F1 F2)
    {rebound refs2 : List String} :
    ∀ (env : EcSymEnv) (gated protect : List String) (nl : Bool) (bs1 bs2 : List ANFBinding),
      checkSubsumedBindingsB rebound refs2 env gated protect nl bs1 bs2 = true →
      ∀ s1 s2, PRel refs2 s1 s2 →
        SymEnvSound env s1 → SymEnvSound env s2 → GatedSound gated s1 →
        ResB nl bs1 bs2 refs2 (F1.evB s1 bs1) (F2.evB s2 bs2)
  | _, _, _, _, [], [], _, s1, s2, hRel, _, _, _ => by
      rw [E1.laws.bNil, E2.laws.bNil]
      exact ⟨hRel, fun _ => ⟨rfl, fun _ h => by cases h⟩⟩
  | _, _, _, _, [], _ :: _, h, _, _, _, _, _, _ => by simp [checkSubsumedBindingsB] at h
  | env, gated, protect, nl, b1 :: rest1, bs2, h, s1, s2, hRel, hE1, hE2, hG => by
      have hDropCase :
          ∀ (hDrop : (!(nl && rest1.isEmpty) && !refs2.contains b1.name && !protect.contains b1.name &&
              match b1.value with
              | .call "ecMulGen" [kArg] => (symIsConstInt env kArg).isSome
              | .call "ecMul" [pArg, kArg] =>
                  (symIsConstInt env kArg).isSome &&
                  (gated.contains (symCanon env pArg) || hasLaterEcMulWitness refs2 env (symCanon env pArg) bs2)
              | _ => false) = true)
            (hTail : checkSubsumedBindingsB rebound refs2 (invalidateEnvAfter b1 env)
              (if mayClearPropsBinding b1 then [] else gated.filter (fun g => !(collectMutatedNamesBinding b1).contains g))
              protect nl rest1 bs2 = true),
          ResB nl (b1 :: rest1) bs2 refs2 (F1.evB s1 (b1 :: rest1)) (F2.evB s2 bs2) := by
        intro hDrop hTail
        simp only [Bool.and_eq_true, Bool.not_eq_true'] at hDrop
        obtain ⟨⟨⟨hNE, hNotR⟩, hNotP⟩, hKind⟩ := hDrop
        have hNotIn : b1.name ∉ refs2 := fun hR => by rw [List.contains_iff_mem.mpr hR] at hNotR; cases hNotR
        have hInv2 : SymEnvSound (invalidateEnvAfter b1 env) s2 := by
          unfold invalidateEnvAfter
          cases mayClearPropsBinding b1 with
          | true => intro _ _ hm; cases hm
          | false => exact dropEnvAffected_sound hE2 (fun _ _ => rfl)
        rcases b1 with ⟨nm, v1, loc1⟩
        dsimp only [ANFBinding.name, ANFBinding.value] at hKind hNotIn hTail hInv2 ⊢
        split at hKind
        · rename_i kArg
          cases hK : symIsConstInt env kArg with
          | none => rw [hK] at hKind; cases hKind
          | some k =>
              have hLkK := symIsConstInt_sound hE1 hK
              have hVOk : F1.evV s1 (.call "ecMulGen" [kArg]) = .ok (.vBytes (Secp256k1.ecMulGen k), s1) := by
                rw [E1.evEcMulGen, hLkK]; rfl
              have hOne1 : F1.evB s1 [⟨nm, .call "ecMulGen" [kArg], loc1⟩] =
                  .ok (s1.addBinding nm (.vBytes (Secp256k1.ecMulGen k))) := by
                rw [E1.laws.bCons, hVOk]; simp only [Except.bind]; exact E1.laws.bNil _
              rw [E1.laws.bCons, hVOk]; simp only [Except.bind]
              have hRec := checkSubsumedBindingsB_sound E1 E2 P _ _ protect nl rest1 bs2 hTail
                (s1.addBinding nm (.vBytes (Secp256k1.ecMulGen k))) s2
                (hRel.addLeft nm _ hNotIn)
                (invalidateEnvAfter_sound E1 hE1 hOne1) hInv2
                (gatedSound_filter_nonMutated E1 hG hOne1)
              exact ResB.lift_drop hRec hNE
        · rename_i pArg kArg
          simp only [Bool.and_eq_true, Bool.or_eq_true] at hKind
          obtain ⟨hKSome, hWit⟩ := hKind
          cases hK : symIsConstInt env kArg with
          | none => rw [hK] at hKSome; cases hKSome
          | some k =>
              have hLkK := symIsConstInt_sound hE1 hK
              have hOkCase : ∀ pt qv, lookupRef s1 pArg = .ok qv → qv.asBytes? = some pt →
                  Secp256k1.ecMulValid pt = true →
                  ResB nl (⟨nm, .call "ecMul" [pArg, kArg], loc1⟩ :: rest1) bs2 refs2
                    (F1.evB s1 (⟨nm, .call "ecMul" [pArg, kArg], loc1⟩ :: rest1)) (F2.evB s2 bs2) := by
                intro pt qv hLk hAs hMV
                have hVOk : F1.evV s1 (.call "ecMul" [pArg, kArg]) = .ok (.vBytes (Secp256k1.ecMul pt k), s1) := by
                  rw [E1.evEcMul, hLk, hLkK]; simp [hAs, hMV, Bind.bind, Except.bind]
                have hOne1 : F1.evB s1 [⟨nm, .call "ecMul" [pArg, kArg], loc1⟩] =
                    .ok (s1.addBinding nm (.vBytes (Secp256k1.ecMul pt k))) := by
                  rw [E1.laws.bCons, hVOk]; simp only [Except.bind]; exact E1.laws.bNil _
                rw [E1.laws.bCons, hVOk]; simp only [Except.bind]
                have hRec := checkSubsumedBindingsB_sound E1 E2 P _ _ protect nl rest1 bs2 hTail
                  (s1.addBinding nm (.vBytes (Secp256k1.ecMul pt k))) s2
                  (hRel.addLeft nm _ hNotIn)
                  (invalidateEnvAfter_sound E1 hE1 hOne1) hInv2
                  (gatedSound_filter_nonMutated E1 hG hOne1)
                exact ResB.lift_drop hRec hNE
              rcases hWit with hAlready | hLater
              · obtain ⟨qv, pt, hLkC, hAs, hMV⟩ := hG (symCanon env pArg) (List.contains_iff_mem.mp hAlready)
                exact hOkCase pt qv ((symCanon_sound hE1 pArg).symm.trans hLkC) hAs hMV
              · have hAbortsBoth :
                    (∀ qv pt, lookupRef s1 (symCanon env pArg) = .ok qv → qv.asBytes? = some pt → Secp256k1.ecMulValid pt = false) →
                    (∃ e1, F1.evB s1 (⟨nm, .call "ecMul" [pArg, kArg], loc1⟩ :: rest1) = .error e1) →
                    ResB nl (⟨nm, .call "ecMul" [pArg, kArg], loc1⟩ :: rest1) bs2 refs2
                      (F1.evB s1 (⟨nm, .call "ecMul" [pArg, kArg], loc1⟩ :: rest1)) (F2.evB s2 bs2) := by
                  intro hBad1 ⟨e1, he1⟩
                  obtain ⟨e2, he2⟩ := hasLaterEcMulWitness_aborts E2 env (symCanon env pArg) bs2 s1 s2 hLater hRel hE1 hE2 hBad1
                  rw [he1, he2]; trivial
                cases hP : lookupRef s1 pArg with
                | error err =>
                    apply hAbortsBoth
                    · intro qv _ hLkC; rw [symCanon_sound hE1 pArg, hP] at hLkC; cases hLkC
                    · exact ⟨err, by rw [E1.laws.bCons, E1.evEcMul, hP]; rfl⟩
                | ok qv =>
                    cases hAs : qv.asBytes? with
                    | none =>
                        apply hAbortsBoth
                        · intro qv' pt hLkC hAs'
                          rw [symCanon_sound hE1 pArg, hP] at hLkC; injection hLkC with hEq; subst hEq
                          rw [hAs] at hAs'; cases hAs'
                        · exact ⟨E1.callErr "ecMul", by rw [E1.laws.bCons, E1.evEcMul, hP, hLkK]; simp [hAs, Bind.bind, Except.bind]⟩
                    | some pt =>
                        cases hMV : Secp256k1.ecMulValid pt with
                        | true => exact hOkCase pt qv hP hAs hMV
                        | false =>
                            apply hAbortsBoth
                            · intro qv' pt' hLkC hAs'
                              rw [symCanon_sound hE1 pArg, hP] at hLkC; injection hLkC with hEq; subst hEq
                              rw [hAs] at hAs'; injection hAs' with hEqP; subst hEqP; exact hMV
                            · exact ⟨.assertFailed, by rw [E1.laws.bCons, E1.evEcMul, hP, hLkK]; simp [hAs, hMV, Bind.bind, Except.bind]⟩
        · cases hKind
      unfold checkSubsumedBindingsB at h
      dsimp only at h
      cases bs2 with
      | nil =>
          have hPair := Bool.and_eq_true_iff.mp h
          exact hDropCase hPair.1 hPair.2
      | cons b2 rest2 =>
          dsimp only at h
          split at h
          · rename_i hNmB
            have hNm : b1.name = b2.name := beq_iff_eq.mp hNmB
            split at h
            · -- ifVal
              rename_i c1 t1 e1 r1 c2 t2 e2 r2 hV1 hV2
              have hTsz : sizeOf t1 < sizeOf (b1 :: rest1) := by
                have h1 := sizeOf_binding_val b1; rw [hV1] at h1
                simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
              have hEsz : sizeOf e1 < sizeOf (b1 :: rest1) := by
                have h1 := sizeOf_binding_val b1; rw [hV1] at h1
                simp only [ANFValue.ifVal.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
              simp only [Bool.and_eq_true, beq_iff_eq] at h
              obtain ⟨⟨⟨⟨⟨hCeq, hReq⟩, hcInB⟩, hCT⟩, hCE⟩, hCR⟩ := h
              subst hCeq hReq
              have hcIn : c1 ∈ refs2 := List.contains_iff_mem.mp hcInB
              rcases b1 with ⟨nm1, v1, loc1⟩; rcases b2 with ⟨nm2, v2, loc2⟩
              simp only [ANFBinding.name, ANFBinding.value] at hV1 hV2 hNm ⊢
              subst hV1 hV2 hNm
              let needVal := (nl && rest1.isEmpty) || refs2.contains nm1 || protect.contains nm1
              have hCeqLk : lookupRef s2 c1 = lookupRef s1 c1 := (hRel.lookupRef_eq hcIn).symm
              have hIfRes : ResV needVal refs2 (F1.evV s1 (.ifVal c1 t1 e1 r1)) (F2.evV s2 (.ifVal c1 t2 e2 r1)) := by
                by_cases hT : lookupRef s1 c1 = .ok (.vBool true)
                · rw [E1.laws.ifT s1 c1 t1 e1 r1 hT, E2.laws.ifT s2 c1 t2 e2 r1 (hCeqLk.trans hT)]
                  exact resV_of_arm (checkSubsumedBindingsB_sound E1 E2 P env gated (protect ++ r1) needVal t1 t2 hCT s1 s2 hRel hE1 hE2 hG)
                · by_cases hF : lookupRef s1 c1 = .ok (.vBool false)
                  · rw [E1.laws.ifF s1 c1 t1 e1 r1 hF, E2.laws.ifF s2 c1 t2 e2 r1 (hCeqLk.trans hF)]
                    exact resV_of_arm (checkSubsumedBindingsB_sound E1 E2 P env gated (protect ++ r1) needVal e1 e2 hCE s1 s2 hRel hE1 hE2 hG)
                  · obtain ⟨e1', he1'⟩ := E1.laws.ifBad s1 c1 t1 e1 r1 (fun bb => by cases bb <;> assumption)
                    obtain ⟨e2', he2'⟩ := E2.laws.ifBad s2 c1 t2 e2 r1 (fun bb => by rw [hCeqLk]; cases bb <;> assumption)
                    rw [he1', he2']; trivial
              rw [E1.laws.bCons, E2.laws.bCons]
              cases hEv1 : F1.evV s1 (.ifVal c1 t1 e1 r1) with
              | error e1' =>
                  rw [hEv1] at hIfRes
                  cases hEv2 : F2.evV s2 (.ifVal c1 t2 e2 r1) with
                  | error e2' => simp [Except.bind, ResB]
                  | ok _ => rw [hEv2] at hIfRes; simp [ResV] at hIfRes
              | ok p1 =>
                  rw [hEv1] at hIfRes
                  cases hEv2 : F2.evV s2 (.ifVal c1 t2 e2 r1) with
                  | error _ => rw [hEv2] at hIfRes; simp [ResV] at hIfRes
                  | ok p2 =>
                      rw [hEv2] at hIfRes; simp only [ResV, Except.bind] at hIfRes ⊢
                      have hRelNext : PRel refs2 (p1.2.addBinding nm1 p1.1) (p2.2.addBinding nm1 p2.1) := by
                        by_cases hInR : nm1 ∈ refs2
                        · have hNV : needVal = true := by
                            dsimp only [needVal]; rw [List.contains_iff_mem.mpr hInR]; simp
                          rw [hIfRes.1 hNV]; exact prelAddBothEq hIfRes.2 nm1 p2.1
                        · exact prelAddRight (hIfRes.2.addLeft nm1 p1.1 hInR) nm1 p2.1 hInR
                      have hOne1 : F1.evB s1 [⟨nm1, .ifVal c1 t1 e1 r1, loc1⟩] = .ok (p1.2.addBinding nm1 p1.1) := by
                        rw [E1.laws.bCons, hEv1]; simp only [Except.bind]; exact E1.laws.bNil _
                      have hOne2 : F2.evB s2 [⟨nm1, .ifVal c1 t2 e2 r1, loc2⟩] = .ok (p2.2.addBinding nm1 p2.1) := by
                        rw [E2.laws.bCons, hEv2]; simp only [Except.bind]; exact E2.laws.bNil _
                      have hE2' : SymEnvSound (recordSubFact rebound env ⟨nm1, .ifVal c1 t1 e1 r1, loc1⟩) (p2.2.addBinding nm1 p2.1) := by
                        have hSubT := checkSubsumedBindingsB_mut_subset hCT
                        have hSubE := checkSubsumedBindingsB_mut_subset hCE
                        have hEnv2 := invalidateEnvAfter_sound E2 hE2 hOne2
                        unfold recordSubFact; dsimp only [ANFBinding.name, ANFBinding.value]
                        simp only [ite_self]
                        unfold invalidateEnvAfter at hEnv2 ⊢
                        cases hClr1 : mayClearPropsBinding ⟨nm1, .ifVal c1 t1 e1 r1, loc1⟩ with
                        | true => intro _ _ hm; cases hm
                        | false =>
                            rw [mayClearPropsBinding_ifVal, Bool.or_eq_false_iff] at hClr1
                            have hClr2 : mayClearPropsBinding ⟨nm1, .ifVal c1 t2 e2 r1, loc2⟩ = false := by
                              rw [mayClearPropsBinding_ifVal]; simp [hSubT.1 hClr1.1, hSubE.1 hClr1.2]
                            rw [hClr2] at hEnv2; simp only [Bool.false_eq_true, ↓reduceIte] at hEnv2 ⊢
                            intro nm f hm
                            apply hEnv2 nm f
                            simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true] at hm ⊢
                            have hMutSub : ∀ y, y ∈ collectMutatedNamesBinding ⟨nm1, .ifVal c1 t2 e2 r1, loc2⟩ →
                                y ∈ collectMutatedNamesBinding ⟨nm1, .ifVal c1 t1 e1 r1, loc1⟩ := by
                              intro y hy
                              rw [collectMutatedNamesBinding_ifVal] at hy ⊢
                              simp only [List.mem_cons, List.mem_append] at hy ⊢
                              rcases hy with rfl | hyT | hyE
                              · exact Or.inl rfl
                              · exact Or.inr (Or.inl (hSubT.2 y hyT))
                              · exact Or.inr (Or.inr (hSubE.2 y hyE))
                            refine ⟨hm.1, ?_, fun x hx => hm.2.2 x (hMutSub x hx)⟩
                            cases hC : (collectMutatedNamesBinding ⟨nm1, .ifVal c1 t2 e2 r1, loc2⟩).contains nm with
                            | false => rfl
                            | true =>
                                have hIn1 := hMutSub nm (List.contains_iff_mem.mp hC)
                                rw [List.contains_iff_mem.mpr hIn1] at hm; cases hm.2.1
                      have hRec := checkSubsumedBindingsB_sound E1 E2 P _ _ protect nl rest1 rest2 hCR
                        (p1.2.addBinding nm1 p1.1) (p2.2.addBinding nm1 p2.1) hRelNext
                        (recordSubFact_sound E1 hE1 hOne1) hE2'
                        (gatedAfterKeep_sound E1 hE1 hG hOne1)
                      exact resB_sub_lift_keep hCR hRec
                        (fun hE => by subst hE; exact E1.laws.bNil _)
                        (fun hE => by subst hE; exact E2.laws.bNil _)
                        (fun hNL2 => by
                          simp only [Bool.and_eq_true] at hNL2
                          have hR1E : rest1 = [] := by
                            cases rest2 with
                            | nil => exact checkSubsumedBindingsB_true_nil (hNL2.1 ▸ hCR)
                            | cons _ _ => simp at hNL2
                          have hNV : needVal = true := by simp [needVal, hNL2.1, hR1E]
                          exact hIfRes.1 hNV)
            · -- loop
              rename_i cnt1 bd1 iv1 st1 sp1 cnt2 bd2 iv2 st2 sp2 hV1 hV2
              have hLsz : sizeOf bd1 < sizeOf (b1 :: rest1) := by
                have h1 := sizeOf_binding_val b1; rw [hV1] at h1
                simp only [ANFValue.loop.sizeOf_spec, List.cons.sizeOf_spec] at h1 ⊢; omega
              simp only [Bool.and_eq_true, beq_iff_eq] at h
              obtain ⟨⟨⟨⟨⟨hCnt, hIv⟩, hSt⟩, hSp⟩, hCB⟩, hCR⟩ := h
              subst hCnt hIv hSt hSp
              rcases b1 with ⟨nm1, v1, loc1⟩; rcases b2 with ⟨nm2, v2, loc2⟩
              simp only [ANFBinding.name, ANFBinding.value] at hV1 hV2 hNm ⊢
              subst hV1 hV2 hNm
              have ⟨hSubBc, hSubBm⟩ := checkSubsumedBindingsB_mut_subset hCB
              let mutL := iv1 :: collectMutatedNamesBindings bd1
              let clrL := mayClearPropsBindings bd1
              let envL := if clrL then [] else dropEnvAffected mutL env
              let gatedL := if clrL then [] else gated.filter (fun g => !mutL.contains g)
              have hEL1 : SymEnvSound envL s1 := by
                dsimp only [envL]; split
                · intro _ _ hm; cases hm
                · exact dropEnvAffected_sound hE1 (fun _ _ => rfl)
              have hEL2 : SymEnvSound envL s2 := by
                dsimp only [envL]; split
                · intro _ _ hm; cases hm
                · exact dropEnvAffected_sound hE2 (fun _ _ => rfl)
              have hGL0 : GatedSound gatedL s1 := by
                dsimp only [gatedL]; split
                · intro _ hm; cases hm
                · intro c hc; simp only [List.mem_filter] at hc; exact hG c hc.1
              have hRun := evB_sub_runL E1 E2 (R := refs2) (envL := envL) (gatedL := gatedL) (bd1 := bd1) (bd2 := bd2) (iv := iv1)
                (fun s hEs cur => by
                  by_cases hC : mayClearPropsBindings bd1 = true
                  · simp only [envL, clrL, hC, ↓reduceIte] at hEs ⊢; intro _ _ hm; cases hm
                  · simp only [envL, clrL, hC] at hEs ⊢; exact dropEnvAffected_of_params_iv hEs)
                (fun s hEs => by
                  by_cases hC : mayClearPropsBindings bd1 = true
                  · simp only [envL, clrL, hC, ↓reduceIte] at hEs ⊢; intro _ _ hm; cases hm
                  · simp only [envL, clrL, hC] at hEs ⊢; exact dropEnvAffected_of_pop_iv hEs)
                (fun s s' hEs hEv => by
                  by_cases hC : mayClearPropsBindings bd1 = true
                  · simp only [envL, clrL, hC, ↓reduceIte] at hEs ⊢; intro _ _ hm; cases hm
                  · have hCF : mayClearPropsBindings bd1 = false := Bool.eq_false_iff.mpr hC
                    simp only [envL, clrL, hC] at hEs ⊢; exact symEnv_after_dropAffected_loop E1 hCF hEs hEv)
                (fun s s' hEs hEv => by
                  by_cases hC : mayClearPropsBindings bd1 = true
                  · simp only [envL, clrL, hC, ↓reduceIte] at hEs ⊢; intro _ _ hm; cases hm
                  · have hCF : mayClearPropsBindings bd1 = false := Bool.eq_false_iff.mpr hC
                    dsimp only [envL, clrL, mutL] at hEs ⊢
                    rw [if_neg hC] at hEs ⊢
                    have hC2 := hSubBc hCF
                    intro nm f hm
                    simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true] at hm
                    have hNmNot : nm ∉ collectMutatedNamesBindings bd2 := fun hIn => by
                      have hIn1 : nm ∈ iv1 :: collectMutatedNamesBindings bd1 := List.Mem.tail _ (hSubBm nm hIn)
                      rw [List.contains_iff_mem.mpr hIn1] at hm; cases hm.2.1
                    apply symFactSound_congr (hEs nm f (by
                      simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true]
                      exact hm)) (evB_frame_nonMutated_list E2 bd2 s s' hEv hC2 nm hNmNot)
                    intro x hMent
                    apply evB_frame_nonMutated_list E2 bd2 s s' hEv hC2 x
                    intro hXIn
                    have hBad := hm.2.2 x (List.Mem.tail _ (hSubBm x hXIn))
                    rw [hMent] at hBad; cases hBad)
                (fun s hGs cur => by
                  by_cases hC : mayClearPropsBindings bd1 = true
                  · simp only [gatedL, clrL, hC, ↓reduceIte] at hGs ⊢; intro _ hm; cases hm
                  · simp only [gatedL, clrL, hC] at hGs ⊢; exact gated_push_iv hGs)
                (fun s hGs => by
                  by_cases hC : mayClearPropsBindings bd1 = true
                  · simp only [gatedL, clrL, hC, ↓reduceIte] at hGs ⊢; intro _ hm; cases hm
                  · simp only [gatedL, clrL, hC] at hGs ⊢; exact gated_pop_iv hGs)
                (fun s s' hGs hEv => by
                  by_cases hC : mayClearPropsBindings bd1 = true
                  · simp only [gatedL, clrL, hC, ↓reduceIte] at hGs ⊢; intro _ hm; cases hm
                  · have hCF : mayClearPropsBindings bd1 = false := Bool.eq_false_iff.mpr hC
                    simp only [gatedL, clrL, hC] at hGs ⊢; exact gated_pres_loop E1 hCF hGs hEv)
                (fun a1 a2 hRa hEa1 hEa2 hGa => checkSubsumedBindingsB_sound E1 E2 P envL gatedL protect false bd1 bd2 hCB a1 a2 hRa hEa1 hEa2 hGa)
                cnt1 s1 s2 st1 sp1 hRel hEL1 hEL2 hGL0
              rw [E1.laws.bCons, E2.laws.bCons, E1.laws.loopEq, E2.laws.loopEq]
              cases hL1 : F1.runL bd1 iv1 cnt1 s1 st1 sp1 with
              | error _ =>
                  rw [hL1] at hRun
                  cases hL2 : F2.runL bd2 iv1 cnt1 s2 st1 sp1 with
                  | error _ => simp [Except.bind, ResB]
                  | ok _ => rw [hL2] at hRun; simp [ResB] at hRun
              | ok s1L =>
                  rw [hL1] at hRun
                  cases hL2 : F2.runL bd2 iv1 cnt1 s2 st1 sp1 with
                  | error _ => rw [hL2] at hRun; simp [ResB] at hRun
                  | ok s2L =>
                      rw [hL2] at hRun; simp only [ResB, Except.bind] at hRun ⊢
                      have hOne1 : F1.evB s1 [⟨nm1, .loop cnt1 bd1 iv1 st1 sp1, loc1⟩] = .ok (s1L.addBinding nm1 (.vBool true)) := by
                        rw [E1.laws.bCons, E1.laws.loopEq, hL1]; simp only [Except.bind]; exact E1.laws.bNil _
                      have hOne2 : F2.evB s2 [⟨nm1, .loop cnt1 bd2 iv1 st1 sp1, loc2⟩] = .ok (s2L.addBinding nm1 (.vBool true)) := by
                        rw [E2.laws.bCons, E2.laws.loopEq, hL2]; simp only [Except.bind]; exact E2.laws.bNil _
                      have hE2' : SymEnvSound (recordSubFact rebound env ⟨nm1, .loop cnt1 bd1 iv1 st1 sp1, loc1⟩) (s2L.addBinding nm1 (.vBool true)) := by
                        have hEnv2 := invalidateEnvAfter_sound E2 hE2 hOne2
                        unfold recordSubFact; dsimp only [ANFBinding.name, ANFBinding.value]
                        simp only [ite_self]
                        unfold invalidateEnvAfter at hEnv2 ⊢
                        cases hClr1 : mayClearPropsBinding ⟨nm1, .loop cnt1 bd1 iv1 st1 sp1, loc1⟩ with
                        | true => intro _ _ hm; cases hm
                        | false =>
                            rw [mayClearPropsBinding_loop] at hClr1
                            have hClr2 : mayClearPropsBinding ⟨nm1, .loop cnt1 bd2 iv1 st1 sp1, loc2⟩ = false := by
                              rw [mayClearPropsBinding_loop]; exact hSubBc hClr1
                            rw [hClr2] at hEnv2; simp only [Bool.false_eq_true, ↓reduceIte] at hEnv2 ⊢
                            intro nm f hm
                            apply hEnv2 nm f
                            simp only [dropEnvAffected, List.mem_filter, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true] at hm ⊢
                            have hMutSub : ∀ y, y ∈ collectMutatedNamesBinding ⟨nm1, .loop cnt1 bd2 iv1 st1 sp1, loc2⟩ →
                                y ∈ collectMutatedNamesBinding ⟨nm1, .loop cnt1 bd1 iv1 st1 sp1, loc1⟩ := by
                              intro y hy
                              rw [collectMutatedNamesBinding_loop] at hy ⊢
                              simp only [List.mem_cons] at hy ⊢
                              rcases hy with rfl | rfl | hyB
                              · exact Or.inl rfl
                              · exact Or.inr (Or.inl rfl)
                              · exact Or.inr (Or.inr (hSubBm y hyB))
                            refine ⟨hm.1, ?_, fun x hx => hm.2.2 x (hMutSub x hx)⟩
                            cases hC : (collectMutatedNamesBinding ⟨nm1, .loop cnt1 bd2 iv1 st1 sp1, loc2⟩).contains nm with
                            | false => rfl
                            | true =>
                                have hIn1 := hMutSub nm (List.contains_iff_mem.mp hC)
                                rw [List.contains_iff_mem.mpr hIn1] at hm; cases hm.2.1
                      have hRec := checkSubsumedBindingsB_sound E1 E2 P _ _ protect nl rest1 rest2 hCR
                        (s1L.addBinding nm1 (.vBool true)) (s2L.addBinding nm1 (.vBool true)) (prelAddBothEq hRun.1 nm1 _)
                        (recordSubFact_sound E1 hE1 hOne1) hE2'
                        (gatedAfterKeep_sound E1 hE1 hG hOne1)
                      exact resB_sub_lift_keep hCR hRec
                        (fun hE => by subst hE; exact E1.laws.bNil _)
                        (fun hE => by subst hE; exact E2.laws.bNil _)
                        (fun _ => rfl)
            · -- non-nested keep OR drop
              split at h
              · rename_i hKeep
                simp only [Bool.and_eq_true, List.all_eq_true] at hKeep
                have hNN := nonNestValEq_isNonNest hKeep.1
                have hVeq := nonNestValEq_sound hKeep.1
                rcases b1 with ⟨nm1, u1, loc1⟩; rcases b2 with ⟨nm2, u2, loc2⟩
                simp only [ANFBinding.name, ANFBinding.value] at hNm hVeq ⊢
                subst hNm hVeq
                have hRelSub : PRel (collectRefsFromValue u1 ++ refs2) s1 s2 :=
                  hRel.mono (fun x hx => by
                    simp only [List.mem_append] at hx
                    rcases hx with hR | hO
                    · exact List.contains_iff_mem.mp (hKeep.2 x hR)
                    · exact hO)
                have hLeaf := P.leaf u1 refs2 s1 s2 hNN hRelSub
                rw [E1.laws.bCons, E2.laws.bCons]
                cases hEv1 : F1.evV s1 u1 with
                | error _ =>
                    rw [hEv1] at hLeaf
                    cases hEv2 : F2.evV s2 u1 with
                    | error _ => simp [Except.bind, ResB]
                    | ok _ => rw [hEv2] at hLeaf; simp [ResV] at hLeaf
                | ok p1 =>
                    rw [hEv1] at hLeaf
                    cases hEv2 : F2.evV s2 u1 with
                    | error _ => rw [hEv2] at hLeaf; simp [ResV] at hLeaf
                    | ok p2 =>
                        rw [hEv2] at hLeaf; simp only [ResV, Except.bind] at hLeaf ⊢
                        rcases p1 with ⟨pv1, ps1⟩; rcases p2 with ⟨pv2, ps2⟩
                        have hValEq : pv1 = pv2 := hLeaf.1 trivial
                        subst pv2
                        have hOne1 : F1.evB s1 [⟨nm1, u1, loc1⟩] = .ok (ps1.addBinding nm1 pv1) := by
                          rw [E1.laws.bCons, hEv1]; simp only [Except.bind]; exact E1.laws.bNil _
                        have hOne2 : F2.evB s2 [⟨nm1, u1, loc2⟩] = .ok (ps2.addBinding nm1 pv1) := by
                          rw [E2.laws.bCons, hEv2]; simp only [Except.bind]; exact E2.laws.bNil _
                        have hRecEq : recordSubFact rebound env ⟨nm1, u1, loc1⟩ = recordSubFact rebound env ⟨nm1, u1, loc2⟩ := by
                          unfold recordSubFact invalidateEnvAfter
                          dsimp only [ANFBinding.name, ANFBinding.value]
                          rw [mayClearPropsBinding_loc_irrel nm1 u1 loc1 loc2,
                              collectMutatedNamesBinding_loc_irrel nm1 u1 loc1 loc2]
                          rfl
                        have hRec := checkSubsumedBindingsB_sound E1 E2 P _ _ protect nl rest1 rest2 h
                          (ps1.addBinding nm1 pv1) (ps2.addBinding nm1 pv1) (prelAddBothEq hLeaf.2 nm1 pv1)
                          (recordSubFact_sound E1 hE1 hOne1) (hRecEq ▸ recordSubFact_sound E2 hE2 hOne2)
                          (gatedAfterKeep_sound E1 hE1 hG hOne1)
                        exact resB_sub_lift_keep h hRec
                          (fun hE => by subst hE; exact E1.laws.bNil _)
                          (fun hE => by subst hE; exact E2.laws.bNil _)
                          (fun _ => rfl)
              · obtain ⟨hD, hT⟩ := ite_false_eq_true h
                exact hDropCase hD hT
          · obtain ⟨hD, hT⟩ := ite_false_eq_true h
            exact hDropCase hD hT
termination_by _ _ _ _ bs1 _ => sizeOf bs1




/-! ## Part 4: Evaluator Instances, Full Trace Soundness & End-to-End Compiler Composition -/

private theorem noOpaque64_empty : NoOpaque64Val (.vOpaque ByteArray.empty) := by
  intro b h; injection h with h; subst h; decide

private theorem noOpaque64_setProp {s : State} (hNo : NoOpaque64State s) (nm : String)
    {v : Value} (hv : NoOpaque64Val v) : NoOpaque64State (s.setProp nm v) := by
  refine ⟨hNo.1, hNo.2.1, fun kv hm => ?_⟩
  unfold State.setProp at hm
  simp only [List.mem_cons] at hm
  rcases hm with rfl | htl
  · exact hv
  · exact hNo.2.2 kv (List.mem_filter.mp htl).1

private theorem noOpaque64_foldl_setProp :
    ∀ (xs : List (String × Value)) (s : State),
      NoOpaque64State s → (∀ kv ∈ xs, NoOpaque64Val kv.2) →
      NoOpaque64State (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s)
  | [], s, hNo, _ => hNo
  | (nm, val) :: rest, s, hNo, hxs => by
      simp only [List.foldl_cons]
      exact noOpaque64_foldl_setProp rest (s.setProp nm val)
        (noOpaque64_setProp hNo nm (hxs (nm, val) (by simp)))
        (fun kv hm => hxs kv (by simp [hm]))

private theorem noOpaque64_bindCallArgs {s : State} (hNo : NoOpaque64State s) :
    ∀ (args names : List String) (bp : List (String × Value)),
      bindCallArgs s args names = .ok bp → ∀ kv ∈ bp, NoOpaque64Val kv.2
  | [], _, _, h => by simp [bindCallArgs] at h; subst h; intro _ hm; cases hm
  | _ :: _, [], _, h => by simp [bindCallArgs] at h; subst h; intro _ hm; cases hm
  | a :: ra, p :: rp, bp, h => by
      unfold bindCallArgs at h
      obtain ⟨v, hv, hRest⟩ := bindOk h
      obtain ⟨rest, hR, hEq⟩ := bindOk hRest
      injection hEq with hEq; subst bp
      intro kv hm
      simp only [List.mem_cons] at hm
      rcases hm with rfl | htl
      · exact noOpaque64_lookupRef hNo hv
      · exact noOpaque64_bindCallArgs hNo ra rp rest hR kv htl

private theorem noOpaque64_evalBinOp (op : String) (l r : Value) (rt : Option String) {v : Value}
    (h : evalBinOp op l r rt = .ok v) : NoOpaque64Val v :=
  fun b hb => absurd hb (evalBinOp_not_vOpaque op l r rt h b)

private theorem noOpaque64_evalUnaryOp (op : String) (a : Value) (rt : Option String) {v : Value}
    (h : evalUnaryOp op a rt = .ok v) : NoOpaque64Val v :=
  fun b hb => absurd hb (evalUnaryOp_not_vOpaque op a rt h b)

private theorem noOpaque64_evalUnaryOpStateful (op : String) (a : Value) (rt : Option String) {v : Value}
    (h : evalUnaryOpStateful op a rt = .ok v) : NoOpaque64Val v :=
  fun b hb => absurd hb (evalUnaryOpStateful_not_vOpaque op a rt h b)

private theorem noOpaque64_callBuiltin (fn : String) (args : List Value)
    (txCtx : ByteArray := ByteArray.empty) {v : Value}
    (h : callBuiltin? fn args txCtx = .ok (some v)) : NoOpaque64Val v :=
  fun b hb => absurd hb (callBuiltin?_not_vOpaque fn args txCtx h b)

private theorem noOpaque64_evalExtractor (fn : String) (args : List Value) {v : Value}
    (h : evalExtractor? fn args = .ok (some v)) : NoOpaque64Val v := by
  intro b hb; subst hb
  unfold evalExtractor? at h
  repeat (any_goals split at h)
  all_goals simp only [Except.ok.injEq, Option.some.injEq, reduceCtorEq] at h

private theorem noOpaque64_callBuiltinStateful (cp : ByteArray) (fn : String) (args : List Value)
    (txCtx : ByteArray := ByteArray.empty) (hasState : Bool := true) {v : Value}
    (h : callBuiltinStateful? cp fn args txCtx hasState = .ok (some v)) : NoOpaque64Val v := by
  unfold callBuiltinStateful? at h
  split at h
  · exact noOpaque64_evalExtractor fn args h
  · split at h
    · intro b hb; subst hb
      cases args with
      | cons _ r1 => cases r1 with
        | cons stateV r2 => cases r2 with
          | cons amtV r3 => cases r3 with
            | nil =>
                dsimp only at h
                cases h1 : valueAsBytesNum? stateV <;> cases h2 : valueAsNum? amtV <;>
                  simp only [h1, h2] at h <;> try (cases h)
                obtain ⟨_, _, h3⟩ := bindOk h; cases h3
            | cons _ _ => cases h
          | nil => cases h
        | nil => cases h
      | nil => cases h
    · intro b hb; subst hb
      cases args with
      | cons preV r1 => cases r1 with
        | cons stateV r2 => cases r2 with
          | nil =>
              dsimp only at h
              cases h1 : valueAsBytesNum? preV <;> cases h2 : valueAsBytesNum? stateV <;>
                simp only [h1, h2] at h <;> try (cases h)
              obtain ⟨_, _, h3⟩ := bindOk h; cases h3
          | cons _ _ => cases h
        | nil => cases h
      | nil => cases h
    · intro b hb; subst hb
      cases args with
      | cons pkhV r1 => cases r1 with
        | cons amtV r2 => cases r2 with
          | nil =>
              dsimp only at h
              cases h1 : valueAsBytesNum? pkhV <;> cases h2 : valueAsNum? amtV <;>
                simp only [h1, h2] at h <;> try (cases h)
              obtain ⟨_, _, h3⟩ := bindOk h; cases h3
          | cons _ _ => cases h
        | nil => cases h
      | nil => cases h
    · intro b hb; subst hb
      repeat (any_goals split at h)
      all_goals cases h
    · intro b hb; subst hb
      split at h
      · unfold powStateful at h; split at h <;> cases h
      · cases h
    · intro b hb; subst hb
      split at h
      · unfold sqrtStateful at h; repeat (any_goals split at h)
        all_goals cases h
      · cases h
    · intro b hb; subst hb
      split at h
      · unfold gcdStateful at h; dsimp only at h; split at h <;> cases h
      · cases h
    · intro b hb; subst hb
      split at h
      · unfold log2Stateful at h; split at h <;> cases h
      · cases h
    · exact noOpaque64_callBuiltin fn args txCtx h

private theorem noOpaque64_splitFixedStateFields :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (out : List (String × Value)),
      splitFixedStateFields ps bs = .ok out → ∀ kv ∈ out, NoOpaque64Val kv.2
  | [], _, _, h => by simp [splitFixedStateFields] at h; subst h; intro _ hm; cases hm
  | [p], bs, _, h => by
      simp only [splitFixedStateFields, Except.ok.injEq] at h; subst h
      intro kv hm; simp only [List.mem_singleton] at hm; subst hm
      split <;> (intro _ hc; cases hc)
  | p :: p2 :: ps, bs, out, h => by
      unfold splitFixedStateFields at h
      dsimp only at h
      by_cases hLt : bs.size < statePropFixedSize p.type
      · rw [if_pos hLt] at h; cases h
      · rw [if_neg hLt] at h
        cases hRec : splitFixedStateFields (p2 :: ps) (bs.extract (statePropFixedSize p.type) bs.size) with
        | error e => rw [hRec] at h; cases h
        | ok more =>
            rw [hRec] at h; injection h with h; subst out
            intro kv hm; simp only [List.mem_cons] at hm
            rcases hm with rfl | htl
            · split <;> (intro _ hc; cases hc)
            · exact noOpaque64_splitFixedStateFields (p2 :: ps) _ more hRec kv htl

private theorem noOpaque64_splitVarStateFields :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (out : List (String × Value)),
      splitVarStateFields ps bs = .ok out → ∀ kv ∈ out, NoOpaque64Val kv.2
  | [], _, _, h => by simp [splitVarStateFields] at h; subst h; intro _ hm; cases hm
  | [p], bs, out, h => by
      unfold splitVarStateFields at h; dsimp only at h
      by_cases hBS : p.type = .byteString
      · rw [if_pos hBS] at h
        cases hD : decodePushDataChecked bs with
        | error _ => rw [hD] at h; cases h
        | ok pr =>
            rw [hD] at h
            rcases pr with ⟨data, rem⟩
            dsimp only at h
            by_cases hRem : rem.toList ≠ []
            · rw [if_pos hRem] at h; cases h
            · rw [if_neg hRem] at h; injection h with h; subst out
              intro kv hm; simp only [List.mem_singleton] at hm; subst hm; intro _ hc; cases hc
      · rw [if_neg hBS] at h
        by_cases hLt : bs.size < statePropFixedSize p.type
        · rw [if_pos hLt] at h; cases h
        · rw [if_neg hLt] at h
          by_cases hRem : (bs.extract (statePropFixedSize p.type) bs.size).toList ≠ []
          · rw [if_pos hRem] at h; cases h
          · rw [if_neg hRem] at h; injection h with h; subst out
            intro kv hm; simp only [List.mem_singleton] at hm; subst hm
            split <;> (intro _ hc; cases hc)
  | p :: p2 :: ps, bs, out, h => by
      unfold splitVarStateFields at h; dsimp only at h
      by_cases hBS : p.type = .byteString
      · rw [if_pos hBS] at h
        cases hD : decodePushDataChecked bs with
        | error _ => rw [hD] at h; cases h
        | ok pr =>
            rw [hD] at h
            rcases pr with ⟨data, rem⟩
            dsimp only at h
            cases hRec : splitVarStateFields (p2 :: ps) rem with
            | error _ => rw [hRec] at h; cases h
            | ok more =>
                rw [hRec] at h; injection h with h; subst out
                intro kv hm; simp only [List.mem_cons] at hm
                rcases hm with rfl | htl
                · intro _ hc; cases hc
                · exact noOpaque64_splitVarStateFields (p2 :: ps) rem more hRec kv htl
      · rw [if_neg hBS] at h
        by_cases hLt : bs.size < statePropFixedSize p.type
        · rw [if_pos hLt] at h; cases h
        · rw [if_neg hLt] at h
          cases hRec : splitVarStateFields (p2 :: ps) (bs.extract (statePropFixedSize p.type) bs.size) with
          | error _ => rw [hRec] at h; cases h
          | ok more =>
              rw [hRec] at h; injection h with h; subst out
              intro kv hm; simp only [List.mem_cons] at hm
              rcases hm with rfl | htl
              · split <;> (intro _ hc; cases hc)
              · exact noOpaque64_splitVarStateFields (p2 :: ps) _ more hRec kv htl

private theorem noOpaque64_deserializeStateChecked (props : List ANFProperty) (uc : Bool)
    (cp pre : ByteArray) {out : List (String × Value)}
    (h : deserializeStateChecked props uc cp pre = .ok out) : ∀ kv ∈ out, NoOpaque64Val kv.2 := by
  unfold deserializeStateChecked at h; dsimp only at h
  split at h
  · unfold deserializeFixedStateChecked at h; dsimp only at h
    cases hSP : props.filter (fun p => !p.readonly) with
    | nil => rw [hSP] at h; injection h with h; subst out; intro _ hm; cases hm
    | cons p ps =>
        rw [hSP] at h
        by_cases h156 : pre.size < 156
        · rw [if_pos h156] at h; cases h
        · rw [if_neg h156] at h; dsimp only at h
          split at h
          · cases h
          · exact noOpaque64_splitFixedStateFields (p :: ps) _ out h
  · unfold deserializeVarStateChecked at h; dsimp only at h
    cases hSP : props.filter (fun p => !p.readonly) with
    | nil => rw [hSP] at h; injection h with h; subst out; intro _ hm; cases hm
    | cons p ps =>
        rw [hSP] at h
        by_cases h156 : pre.size < 156
        · rw [if_pos h156] at h; cases h
        · rw [if_neg h156] at h
          cases uc with
          | false =>
              simp only [Bool.not_false, ↓reduceIte] at h
              injection h with h; subst out; intro _ hm; cases hm
          | true =>
              simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
              cases hSV : stripVarIntChecked (pre.extract 104 (pre.size - 52)) with
              | error _ => rw [hSV] at h; cases h
              | ok sc =>
                  rw [hSV] at h; dsimp only at h
                  by_cases hLt : sc.size < cp.size
                  · rw [if_pos hLt] at h; cases h
                  · rw [if_neg hLt] at h
                    exact noOpaque64_splitVarStateFields (p :: ps) _ out (by simpa [hSP] using h)

/-! ### `EcEvalLaws` & `LeafNoOpaque64` Instances for All 4 Evaluators -/

private theorem find?_filter_eq_of_ne {α : Type} (p q : String) (hne : q ≠ p) :
    ∀ (xs : List (String × α)),
      (xs.filter (·.fst != p)).find? (·.fst == q) = xs.find? (·.fst == q)
  | [] => rfl
  | (k, v) :: rest => by
      rw [List.filter_cons, List.find?_cons]
      by_cases hkp : k = p
      · subst hkp
        have h1 : (k != k) = false := by simp
        have h2 : (k == q) = false := beq_false_of_ne (Ne.symm hne)
        simp only [h1, h2, Bool.false_eq_true, ↓reduceIte]
        exact find?_filter_eq_of_ne k q hne rest
      · have h1 : (k != p) = true := bne_iff_ne.mpr hkp
        simp only [h1, ↓reduceIte, List.find?_cons]
        cases (k == q)
        · exact find?_filter_eq_of_ne p q hne rest
        · rfl

private theorem coreLeafFrame :
    ∀ (s : State) (v : ANFValue) (val : Value) (s' : State),
      isNonNest v = true → evalValue s v = .ok (val, s') →
      s'.bindings = s.bindings ∧ s'.params = s.params ∧ s'.shadowedIters = s.shadowedIters ∧
      match v with
      | .deserializeState _ => True
      | .methodCall _ _ _ => True
      | .updateProp p _ => ∀ x, x ≠ p → s'.lookupProp x = s.lookupProp x
      | _ => s'.props = s.props := by
  intro s v val s' hNN hEv
  cases v with
  | ifVal _ _ _ _ | loop _ _ _ _ _ => simp [isNonNest] at hNN
  | updateProp p ref =>
      unfold evalValue at hEv
      obtain ⟨w, _, hEq⟩ := bindOk hEv
      injection hEq with hEq
      have hS : s' = s.setProp p w := (congrArg Prod.snd hEq).symm
      subst hS
      refine ⟨rfl, rfl, rfl, fun x hne => ?_⟩
      unfold State.lookupProp State.setProp
      rw [List.find?_cons, beq_false_of_ne (Ne.symm hne)]
      simp only [find?_filter_eq_of_ne p x hne]
  | deserializeState _ =>
      unfold evalValue at hEv; injection hEv with hEq
      have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, trivial⟩
  | methodCall _ _ _ => unfold evalValue at hEv; cases hEv
  | addOutput _ _ _ =>
      rw [evalValue_addOutput_eq] at hEv
      obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
      injection h2 with hEq; have hS := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
  | addRawOutput _ _ =>
      rw [evalValue_addRawOutput_eq] at hEv
      obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
      injection h2 with hEq; have hS := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
  | addDataOutput _ _ =>
      rw [evalValue_addDataOutput_eq] at hEv
      obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
      injection h2 with hEq; have hS := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
  | loadParam nm =>
      unfold evalValue at hEv
      cases hP : s.lookupParam nm with
      | none => rw [hP] at hEv; cases hEv
      | some _ => rw [hP] at hEv; injection hEv with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
  | loadProp nm =>
      unfold evalValue at hEv
      cases hP : s.lookupProp nm with
      | none => rw [hP] at hEv; cases hEv
      | some _ => rw [hP] at hEv; injection hEv with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
  | loadConst c =>
      unfold evalValue at hEv
      cases c with
      | int _ | bool _ | bytes _ | thisRef =>
          injection hEv with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
      | refAlias _ =>
          obtain ⟨_, _, hEq⟩ := bindOk hEv
          injection hEq with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
  | binOp _ _ _ _ =>
      unfold evalValue at hEv
      obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1; obtain ⟨_, _, h3⟩ := bindOk h2
      injection h3 with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
  | unaryOp _ _ _ =>
      unfold evalValue at hEv
      obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
      injection h2 with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
  | call _ _ =>
      unfold evalValue at hEv
      obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨r, _, h2⟩ := bindOk h1
      cases r with
      | none => cases h2
      | some _ => injection h2 with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
  | assert _ =>
      unfold evalValue at hEv
      obtain ⟨w, _, h1⟩ := bindOk hEv
      cases w with
      | vBool b =>
          cases b with
          | false => cases h1
          | true => injection h1 with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
      | _ => cases h1
  | getStateScript | rawScript _ _ _ =>
      unfold evalValue at hEv
      injection hEv with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
  | checkPreimage _ _ _ =>
      unfold evalValue at hEv
      obtain ⟨w, _, h1⟩ := bindOk hEv
      cases hAs : w.asBytes? with
      | none => rw [hAs] at h1; cases h1
      | some _ => rw [hAs] at h1; injection h1 with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩
  | arrayLiteral _ =>
      unfold evalValue at hEv
      obtain ⟨_, _, h1⟩ := bindOk hEv
      split at h1 <;>
        (injection h1 with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst s'; exact ⟨rfl, rfl, rfl, rfl⟩)

private theorem coreLeafNoOpaque64 : LeafNoOpaque64 coreFam := by
  intro s v val s' hNN hNoArr hNo hEv
  change evalValue s v = .ok (val, s') at hEv
  cases v with
  | ifVal _ _ _ _ | loop _ _ _ _ _ => simp [isNonNest] at hNN
  | arrayLiteral es => exact absurd rfl (hNoArr es)
  | loadParam nm =>
      unfold evalValue at hEv
      cases hP : s.lookupParam nm with
      | none => rw [hP] at hEv; cases hEv
      | some pv =>
          rw [hP] at hEv; injection hEv with hEq
          have hV : val = pv := (congrArg Prod.fst hEq).symm
          have hS : s' = s := (congrArg Prod.snd hEq).symm
          subst val s'
          unfold State.lookupParam at hP
          cases hF : s.params.find? (·.fst == nm) with
          | none => rw [hF] at hP; cases hP
          | some kv => rw [hF] at hP; injection hP with hP; subst pv; exact ⟨hNo.2.1 kv (List.mem_of_find?_eq_some hF), hNo⟩
  | loadProp nm =>
      unfold evalValue at hEv
      cases hP : s.lookupProp nm with
      | none => rw [hP] at hEv; cases hEv
      | some pv =>
          rw [hP] at hEv; injection hEv with hEq
          have hV : val = pv := (congrArg Prod.fst hEq).symm
          have hS : s' = s := (congrArg Prod.snd hEq).symm
          subst val s'
          unfold State.lookupProp at hP
          cases hF : s.props.find? (·.fst == nm) with
          | none => rw [hF] at hP; cases hP
          | some kv => rw [hF] at hP; injection hP with hP; subst pv; exact ⟨hNo.2.2 kv (List.mem_of_find?_eq_some hF), hNo⟩
  | loadConst c =>
      unfold evalValue at hEv
      cases c with
      | int _ | bool _ | bytes _ | thisRef =>
          injection hEv with hEq
          have hV := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hV s'
          exact ⟨(fun _ hc => by cases hc), hNo⟩
      | refAlias r =>
          obtain ⟨rv, hLk, hEq⟩ := bindOk hEv; injection hEq with hEq
          have hV : val = rv := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
          exact ⟨noOpaque64_lookupRef hNo hLk, hNo⟩
  | binOp op l r rt =>
      unfold evalValue at hEv
      obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1; obtain ⟨res, hRes, h3⟩ := bindOk h2
      injection h3 with hEq
      have hV : val = res := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
      exact ⟨noOpaque64_evalBinOp op _ _ rt hRes, hNo⟩
  | unaryOp op a rt =>
      unfold evalValue at hEv
      obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨res, hRes, h2⟩ := bindOk h1
      injection h2 with hEq
      have hV : val = res := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
      exact ⟨noOpaque64_evalUnaryOp op _ rt hRes, hNo⟩
  | call fn args =>
      unfold evalValue at hEv
      obtain ⟨vs, _, h1⟩ := bindOk hEv; obtain ⟨res, hRes, h2⟩ := bindOk h1
      cases res with
      | none => cases h2
      | some w =>
          injection h2 with hEq
          have hV : val = w := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
          exact ⟨noOpaque64_callBuiltin fn vs s.txCtx hRes, hNo⟩
  | methodCall _ _ _ => unfold evalValue at hEv; cases hEv
  | assert ref =>
      unfold evalValue at hEv
      obtain ⟨w, _, h1⟩ := bindOk hEv
      cases w with
      | vBool b =>
          cases b with
          | false => cases h1
          | true =>
              injection h1 with hEq
              have hV := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hV s'
              exact ⟨(fun _ hc => by cases hc), hNo⟩
      | _ => cases h1
  | updateProp nm ref =>
      unfold evalValue at hEv
      obtain ⟨w, hLk, h1⟩ := bindOk hEv
      injection h1 with hEq
      have hV : val = w := (congrArg Prod.fst hEq).symm; have hS : s' = s.setProp nm w := (congrArg Prod.snd hEq).symm; subst val s'
      have hw := noOpaque64_lookupRef hNo hLk
      exact ⟨hw, noOpaque64_setProp hNo nm hw⟩
  | getStateScript | deserializeState _ =>
      unfold evalValue at hEv; injection hEv with hEq
      have hV := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hV s'
      exact ⟨noOpaque64_empty, hNo⟩
  | rawScript _ _ _ =>
      unfold evalValue at hEv; injection hEv with hEq
      have hV := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hV s'
      exact ⟨(fun _ hc => by cases hc), hNo⟩
  | checkPreimage pre _ _ =>
      unfold evalValue at hEv
      obtain ⟨w, _, h1⟩ := bindOk hEv
      cases hAs : w.asBytes? with
      | none => rw [hAs] at h1; cases h1
      | some _ =>
          rw [hAs] at h1; injection h1 with hEq
          have hV := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hV s'
          exact ⟨(fun _ hc => by cases hc), hNo⟩
  | addOutput _ _ _ =>
      rw [evalValue_addOutput_eq] at hEv
      obtain ⟨w1, _, h1⟩ := bindOk hEv; obtain ⟨w2, _, h2⟩ := bindOk h1
      injection h2 with hEq
      have hV : val = .vOpaque ByteArray.empty := (congrArg Prod.fst hEq).symm
      have hS : s' = { s with outputs := s.outputs ++ [Output.state w1 w2] } := (congrArg Prod.snd hEq).symm
      subst val s'
      exact ⟨noOpaque64_empty, hNo⟩
  | addRawOutput _ _ =>
      rw [evalValue_addRawOutput_eq] at hEv
      obtain ⟨w1, _, h1⟩ := bindOk hEv; obtain ⟨w2, _, h2⟩ := bindOk h1
      injection h2 with hEq
      have hV : val = .vOpaque ByteArray.empty := (congrArg Prod.fst hEq).symm
      have hS : s' = { s with outputs := s.outputs ++ [Output.rawScript w1 w2] } := (congrArg Prod.snd hEq).symm
      subst val s'
      exact ⟨noOpaque64_empty, hNo⟩
  | addDataOutput _ _ =>
      rw [evalValue_addDataOutput_eq] at hEv
      obtain ⟨w1, _, h1⟩ := bindOk hEv; obtain ⟨w2, _, h2⟩ := bindOk h1
      injection h2 with hEq
      have hV : val = .vOpaque ByteArray.empty := (congrArg Prod.fst hEq).symm
      have hS : s' = { s with outputs := s.outputs ++ [Output.dataOnly w1 w2] } := (congrArg Prod.snd hEq).symm
      subst val s'
      exact ⟨noOpaque64_empty, hNo⟩

private def coreCallErr (fn : String) : EvalError :=
  .unsupported s!"builtin {fn} (axiomatized — see Crypto)"

private def stCallErr (fn : String) : EvalError :=
  .unsupported s!"call {fn}"

private theorem callBuiltin?_ecPointX (v : Value) {txCtx : ByteArray} :
    callBuiltin? "ecPointX" [v] txCtx =
      match v.asBytes? with
      | some p =>
          if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
            .ok (some (.vBigint (Secp256k1.pointX p)))
          else .error .assertFailed
      | none => .ok none := rfl

private theorem callBuiltin?_ecPointY (v : Value) {txCtx : ByteArray} :
    callBuiltin? "ecPointY" [v] txCtx =
      match v.asBytes? with
      | some p =>
          if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
            .ok (some (.vBigint (Secp256k1.pointY p)))
          else .error .assertFailed
      | none => .ok none := rfl

private theorem callBuiltin?_ecOnCurve (v : Value) {txCtx : ByteArray} :
    callBuiltin? "ecOnCurve" [v] txCtx =
      match v.asBytes? with
      | some p => .ok (some (.vBool (Secp256k1.ecOnCurve p)))
      | none => .ok none := rfl

private theorem callBuiltin?_ecNegate (v : Value) {txCtx : ByteArray} :
    callBuiltin? "ecNegate" [v] txCtx =
      match v.asBytes? with
      | some p =>
          if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
            .ok (some (.vBytes (Secp256k1.ecNegateRaw p)))
          else .error .assertFailed
      | none => .ok none := rfl

private theorem callBuiltin?_ecAdd (lv rv : Value) {txCtx : ByteArray} :
    callBuiltin? "ecAdd" [lv, rv] txCtx =
      match lv.asBytes?, rv.asBytes? with
      | some p, some q =>
          if Secp256k1.ecAddValid p q then .ok (some (.vBytes (Secp256k1.ecAddDirect p q)))
          else .error .assertFailed
      | _, _ => .ok none := rfl

private theorem callBuiltin?_ecMul (pv kv : Value) {txCtx : ByteArray} :
    callBuiltin? "ecMul" [pv, kv] txCtx =
      match pv.asBytes?, kv with
      | some p, .vBigint k =>
          if Secp256k1.ecMulValid p then .ok (some (.vBytes (Secp256k1.ecMul p k)))
          else .error .assertFailed
      | _, _ => .ok none := by
  cases kv <;> cases pv <;> rfl

private theorem callBuiltin?_ecMulGen (kv : Value) {txCtx : ByteArray} :
    callBuiltin? "ecMulGen" [kv] txCtx =
      match kv with
      | .vBigint k => .ok (some (.vBytes (Secp256k1.ecMulGen k)))
      | _ => .ok none := by
  cases kv <;> rfl

private theorem evalValue_ecPointX (s : State) (q : TempRef) :
    evalValue s (.call "ecPointX" [q]) =
      (do let v ← lookupRef s q
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
                .ok (.vBigint (Secp256k1.pointX p), s)
              else .error .assertFailed
          | none => .error (coreCallErr "ecPointX")) := by
  unfold evalValue coreCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
  cases lookupRef s q with
  | error _ => rfl
  | ok v =>
      dsimp only; rw [callBuiltin?_ecPointX]
      cases v.asBytes? with
      | none => rfl
      | some p => dsimp only; by_cases hc : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P <;> simp only [hc, ↓reduceIte] <;> rfl

private theorem evalValue_ecPointY (s : State) (q : TempRef) :
    evalValue s (.call "ecPointY" [q]) =
      (do let v ← lookupRef s q
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
                .ok (.vBigint (Secp256k1.pointY p), s)
              else .error .assertFailed
          | none => .error (coreCallErr "ecPointY")) := by
  unfold evalValue coreCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
  cases lookupRef s q with
  | error _ => rfl
  | ok v =>
      dsimp only; rw [callBuiltin?_ecPointY]
      cases v.asBytes? with
      | none => rfl
      | some p => dsimp only; by_cases hc : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P <;> simp only [hc, ↓reduceIte] <;> rfl

private theorem evalValue_ecOnCurve (s : State) (q : TempRef) :
    evalValue s (.call "ecOnCurve" [q]) =
      (do let v ← lookupRef s q
          match v.asBytes? with
          | some p => .ok (.vBool (Secp256k1.ecOnCurve p), s)
          | none => .error (coreCallErr "ecOnCurve")) := by
  unfold evalValue coreCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
  cases lookupRef s q with
  | error _ => rfl
  | ok v => dsimp only; rw [callBuiltin?_ecOnCurve]; cases v.asBytes? <;> rfl

private theorem evalValue_ecNegate (s : State) (q : TempRef) :
    evalValue s (.call "ecNegate" [q]) =
      (do let v ← lookupRef s q
          match v.asBytes? with
          | some p =>
              if p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P then
                .ok (.vBytes (Secp256k1.ecNegateRaw p), s)
              else .error .assertFailed
          | none => .error (coreCallErr "ecNegate")) := by
  unfold evalValue coreCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
  cases lookupRef s q with
  | error _ => rfl
  | ok v =>
      dsimp only; rw [callBuiltin?_ecNegate]
      cases v.asBytes? with
      | none => rfl
      | some p =>
          dsimp only
          by_cases hc : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P
          · rw [if_pos hc, if_pos hc]
          · rw [if_neg hc, if_neg hc]

private theorem evalValue_ecAdd (s : State) (l r : TempRef) :
    evalValue s (.call "ecAdd" [l, r]) =
      (do let lv ← lookupRef s l; let rv ← lookupRef s r
          match lv.asBytes?, rv.asBytes? with
          | some p, some q =>
              if Secp256k1.ecAddValid p q then .ok (.vBytes (Secp256k1.ecAddDirect p q), s)
              else .error .assertFailed
          | _, _ => .error (coreCallErr "ecAdd")) := by
  unfold evalValue coreCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
  cases lookupRef s l with
  | error _ => rfl
  | ok lv =>
      dsimp only
      cases lookupRef s r with
      | error _ => rfl
      | ok rv =>
          dsimp only; rw [callBuiltin?_ecAdd]
          cases lv.asBytes? <;> cases rv.asBytes? <;> try rfl
          rename_i p q; dsimp only
          by_cases hc : Secp256k1.ecAddValid p q = true
          · rw [if_pos hc, if_pos hc]
          · rw [if_neg hc, if_neg hc]

private theorem evalValue_ecMul (s : State) (pArg kArg : TempRef) :
    evalValue s (.call "ecMul" [pArg, kArg]) =
      (do let pv ← lookupRef s pArg; let kv ← lookupRef s kArg
          match pv.asBytes?, kv with
          | some p, .vBigint k =>
              if Secp256k1.ecMulValid p then .ok (.vBytes (Secp256k1.ecMul p k), s)
              else .error .assertFailed
          | _, _ => .error (coreCallErr "ecMul")) := by
  unfold evalValue coreCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
  cases lookupRef s pArg with
  | error _ => rfl
  | ok pv =>
      dsimp only
      cases lookupRef s kArg with
      | error _ => rfl
      | ok kv =>
          dsimp only; rw [callBuiltin?_ecMul]
          cases kv with
          | vBigint k =>
              cases pv.asBytes? with
              | none => rfl
              | some p =>
                  dsimp only
                  by_cases hc : Secp256k1.ecMulValid p = true
                  · rw [if_pos hc, if_pos hc]
                  · rw [if_neg hc, if_neg hc]
          | _ => cases pv.asBytes? <;> rfl

private theorem evalValue_ecMulGen (s : State) (kArg : TempRef) :
    evalValue s (.call "ecMulGen" [kArg]) =
      (do let kv ← lookupRef s kArg
          match kv with
          | .vBigint k => .ok (.vBytes (Secp256k1.ecMulGen k), s)
          | _ => .error (coreCallErr "ecMulGen")) := by
  unfold evalValue coreCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
  cases lookupRef s kArg with
  | error _ => rfl
  | ok kv => dsimp only; rw [callBuiltin?_ecMulGen]; cases kv <;> rfl

private def coreEcLaws : EcEvalLaws coreFam where
  laws := coreLaws
  callErr := coreCallErr
  evLoadConst _ c := by cases c <;> (show evalValue _ _ = _; unfold evalValue; rfl)
  evBinOp _ _ _ _ _ := by show evalValue _ _ = _; unfold evalValue; rfl
  evAssert _ _ := by show evalValue _ _ = _; unfold evalValue; rfl
  evEcPointX := evalValue_ecPointX
  evEcPointY := evalValue_ecPointY
  evEcOnCurve := evalValue_ecOnCurve
  evEcNegate := evalValue_ecNegate
  evEcAdd := evalValue_ecAdd
  evEcMul := evalValue_ecMul
  evEcMulGen := evalValue_ecMulGen
  leafFrame := coreLeafFrame

private theorem callBuiltinStateful?_eq_core (cp : ByteArray) (fn : String) (vs : List Value)
    (txCtx : ByteArray := ByteArray.empty) {hasState : Bool}
    (h1 : fn.startsWith "extract" = false) (h2 : fn ≠ "computeStateOutput")
    (h3 : fn ≠ "buildChangeOutput") (h4 : fn ≠ "len") (h5 : fn ≠ "pow")
    (h6 : fn ≠ "sqrt") (h7 : fn ≠ "gcd") (h8 : fn ≠ "log2")
    (h2b : fn ≠ "computeStateOutputHash" := by decide) :
    callBuiltinStateful? cp fn vs txCtx hasState = callBuiltin? fn vs txCtx := by
  unfold callBuiltinStateful?
  simp only [h1, Bool.false_eq_true, ↓reduceIte]

private def ncEcLaws (props : List ANFProperty) (uc : Bool) (cp : ByteArray) :
    EcEvalLaws (ncFam props uc cp) where
  laws := ncLaws props uc cp
  callErr := stCallErr
  evLoadConst _ c := by cases c <;> (show evalValuePSNoCall props uc cp _ _ = _; unfold evalValuePSNoCall; rfl)
  evBinOp _ _ _ _ _ := by show evalValuePSNoCall props uc cp _ _ = _; unfold evalValuePSNoCall; rfl
  evAssert _ _ := by show evalValuePSNoCall props uc cp _ _ = _; unfold evalValuePSNoCall; rfl
  evEcPointX s q := by
    show evalValuePSNoCall props uc cp s _ = _
    unfold evalValuePSNoCall stCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
    cases lookupRef s q with
    | error _ => rfl
    | ok v =>
        dsimp only
        rw [callBuiltinStateful?_eq_core cp "ecPointX" [v] s.txCtx (by decide +kernel) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide),
            callBuiltin?_ecPointX]
        cases v.asBytes? with
        | none => rfl
        | some p => dsimp only; by_cases hc : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P <;> simp only [hc, ↓reduceIte] <;> rfl
  evEcPointY s q := by
    show evalValuePSNoCall props uc cp s _ = _
    unfold evalValuePSNoCall stCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
    cases lookupRef s q with
    | error _ => rfl
    | ok v =>
        dsimp only
        rw [callBuiltinStateful?_eq_core cp "ecPointY" [v] s.txCtx (by decide +kernel) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide),
            callBuiltin?_ecPointY]
        cases v.asBytes? with
        | none => rfl
        | some p => dsimp only; by_cases hc : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P <;> simp only [hc, ↓reduceIte] <;> rfl
  evEcOnCurve s q := by
    show evalValuePSNoCall props uc cp s _ = _
    unfold evalValuePSNoCall stCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
    cases lookupRef s q with
    | error _ => rfl
    | ok v =>
        dsimp only
        rw [callBuiltinStateful?_eq_core cp "ecOnCurve" [v] s.txCtx (by decide +kernel) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide),
            callBuiltin?_ecOnCurve]
        cases v.asBytes? <;> rfl
  evEcNegate s q := by
    show evalValuePSNoCall props uc cp s _ = _
    unfold evalValuePSNoCall stCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
    cases lookupRef s q with
    | error _ => rfl
    | ok v =>
        dsimp only
        rw [callBuiltinStateful?_eq_core cp "ecNegate" [v] s.txCtx (by decide +kernel) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide),
            callBuiltin?_ecNegate]
        cases v.asBytes? with
        | none => rfl
        | some p =>
            dsimp only
            by_cases hc : p.size = 64 ∧ Secp256k1.pointX p < Secp256k1.FIELD_P ∧ Secp256k1.pointY p < Secp256k1.FIELD_P
            · rw [if_pos hc, if_pos hc]
            · rw [if_neg hc, if_neg hc]
  evEcAdd s l r := by
    show evalValuePSNoCall props uc cp s _ = _
    unfold evalValuePSNoCall stCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
    cases lookupRef s l with
    | error _ => rfl
    | ok lv =>
        dsimp only
        cases lookupRef s r with
        | error _ => rfl
        | ok rv =>
            dsimp only
            rw [callBuiltinStateful?_eq_core cp "ecAdd" [lv, rv] s.txCtx (by decide +kernel) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide),
                callBuiltin?_ecAdd]
            cases lv.asBytes? <;> cases rv.asBytes? <;> try rfl
            rename_i p q; dsimp only
            by_cases hc : Secp256k1.ecAddValid p q = true
            · rw [if_pos hc, if_pos hc]
            · rw [if_neg hc, if_neg hc]
  evEcMul s pArg kArg := by
    show evalValuePSNoCall props uc cp s _ = _
    unfold evalValuePSNoCall stCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
    cases lookupRef s pArg with
    | error _ => rfl
    | ok pv =>
        dsimp only
        cases lookupRef s kArg with
        | error _ => rfl
        | ok kv =>
            dsimp only
            rw [callBuiltinStateful?_eq_core cp "ecMul" [pv, kv] s.txCtx (by decide +kernel) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide),
                callBuiltin?_ecMul]
            cases kv with
            | vBigint k =>
                cases pv.asBytes? with
                | none => rfl
                | some p =>
                    dsimp only
                    by_cases hc : Secp256k1.ecMulValid p = true
                    · rw [if_pos hc, if_pos hc]
                    · rw [if_neg hc, if_neg hc]
            | _ => cases pv.asBytes? <;> rfl
  evEcMulGen s kArg := by
    show evalValuePSNoCall props uc cp s _ = _
    unfold evalValuePSNoCall stCallErr; simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Except.bind, pure, Except.pure]
    cases lookupRef s kArg with
    | error _ => rfl
    | ok kv =>
        dsimp only
        rw [callBuiltinStateful?_eq_core cp "ecMulGen" [kv] s.txCtx (by decide +kernel) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide),
            callBuiltin?_ecMulGen]
        cases kv <;> rfl
  leafFrame s v val s' hNN hEv := by
    change evalValuePSNoCall props uc cp s v = .ok (val, s') at hEv
    by_cases hC : isCoreLeafNC v = true
    · rw [evalValuePSNoCall_eq_core props uc cp s v hC] at hEv
      exact coreLeafFrame s v val s' hNN hEv
    · cases v with
      | ifVal _ _ _ _ | loop _ _ _ _ _ => simp [isNonNest] at hNN
      | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | assert _ | updateProp _ _ | rawScript _ _ _ | arrayLiteral _ =>
          simp [isCoreLeafNC] at hC
      | unaryOp _ _ _ =>
          unfold evalValuePSNoCall at hEv
          obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
          injection h2 with hEq; have hS := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
      | methodCall _ _ _ => unfold evalValuePSNoCall at hEv; cases hEv
      | call fn args =>
          unfold evalValuePSNoCall at hEv
          obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨res, _, h2⟩ := bindOk h1
          cases res with
          | none => cases h2
          | some _ => injection h2 with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
      | getStateScript =>
          unfold evalValuePSNoCall at hEv
          obtain ⟨_, _, h1⟩ := bindOk hEv; injection h1 with hEq
          have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
      | checkPreimage pre _ _ =>
          unfold evalValuePSNoCall at hEv
          obtain ⟨w, _, h1⟩ := bindOk hEv
          cases hAs : w.asBytes? with
          | none => rw [hAs] at h1; cases h1
          | some bytes =>
              rw [hAs] at h1; dsimp only at h1
              by_cases hCP : (!Crypto.checkPreimageTx s.txCtx bytes) = true
              · rw [if_pos hCP] at h1; injection h1 with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
              · rw [if_neg hCP] at h1
                cases uc with
                | false => simp only [Bool.false_eq_true, ↓reduceIte] at h1; injection h1 with hEq; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
                | true =>
                    simp only [↓reduceIte] at h1
                    obtain ⟨_, _, h2⟩ := bindOk h1; injection h2 with hEq
                    have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
      | deserializeState pre =>
          unfold evalValuePSNoCall at hEv
          obtain ⟨w, _, h1⟩ := bindOk hEv
          cases hAs : w.asBytes? with
          | none => rw [hAs] at h1; cases h1
          | some _ =>
              rw [hAs] at h1; dsimp only at h1
              obtain ⟨dec, _, h2⟩ := bindOk h1
              injection h2 with hEq
              have hS : s' = dec.foldl (fun st (nm, val) => st.setProp nm val) s := (congrArg Prod.snd hEq).symm
              subst hS
              have hBind : ∀ (xs : List (String × Value)) (t : State),
                  (xs.foldl (fun st (nm, val) => st.setProp nm val) t).bindings = t.bindings := by
                intro xs; induction xs with
                | nil => intro _; rfl
                | cons p rest ih => intro t; exact ih (t.setProp p.1 p.2)
              have hPar' : ∀ (xs : List (String × Value)) (t : State),
                  (xs.foldl (fun st (nm, val) => st.setProp nm val) t).params = t.params := by
                intro xs; induction xs with
                | nil => intro _; rfl
                | cons p rest ih => intro t; exact ih (t.setProp p.1 p.2)
              have hSh' : ∀ (xs : List (String × Value)) (t : State),
                  (xs.foldl (fun st (nm, val) => st.setProp nm val) t).shadowedIters = t.shadowedIters := by
                intro xs; induction xs with
                | nil => intro _; rfl
                | cons p rest ih => intro t; exact ih (t.setProp p.1 p.2)
              exact ⟨hBind dec s, hPar' dec s, hSh' dec s, trivial⟩
      | addOutput _ _ _ =>
          unfold evalValuePSNoCall at hEv
          obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
          split at h2
          · cases h2
          · obtain ⟨_, _, h3⟩ := bindOk h2; obtain ⟨_, _, h4⟩ := bindOk h3
            injection h4 with hEq; have hS := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
      | addRawOutput _ _ =>
          unfold evalValuePSNoCall at hEv
          obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
          split at h2
          · obtain ⟨_, _, h3⟩ := bindOk h2; injection h3 with hEq; have hS := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
          · cases h2
      | addDataOutput _ _ =>
          unfold evalValuePSNoCall at hEv
          obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
          split at h2
          · obtain ⟨_, _, h3⟩ := bindOk h2; injection h3 with hEq; have hS := (congrArg Prod.snd hEq).symm; subst hS; exact ⟨rfl, rfl, rfl, rfl⟩
          · cases h2

private theorem ncLeafNoOpaque64 (props : List ANFProperty) (uc : Bool) (cp : ByteArray) :
    LeafNoOpaque64 (ncFam props uc cp) := by
  intro s v val s' hNN hNoArr hNo hEv
  change evalValuePSNoCall props uc cp s v = .ok (val, s') at hEv
  by_cases hC : isCoreLeafNC v = true
  · rw [evalValuePSNoCall_eq_core props uc cp s v hC] at hEv
    exact coreLeafNoOpaque64 s v val s' hNN hNoArr hNo hEv
  · cases v with
    | ifVal _ _ _ _ | loop _ _ _ _ _ => simp [isNonNest] at hNN
    | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | assert _ | updateProp _ _ | rawScript _ _ _ | arrayLiteral _ =>
        simp [isCoreLeafNC] at hC
    | unaryOp op _ rt =>
        unfold evalValuePSNoCall at hEv
        obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨res, hRes, h2⟩ := bindOk h1
        injection h2 with hEq
        have hV : val = res := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
        exact ⟨noOpaque64_evalUnaryOpStateful op _ rt hRes, hNo⟩
    | methodCall _ _ _ => unfold evalValuePSNoCall at hEv; cases hEv
    | call fn args =>
        unfold evalValuePSNoCall at hEv
        obtain ⟨vs, _, h1⟩ := bindOk hEv; obtain ⟨res, hRes, h2⟩ := bindOk h1
        cases res with
        | none => cases h2
        | some w =>
            injection h2 with hEq
            have hV : val = w := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
            exact ⟨noOpaque64_callBuiltinStateful cp fn vs s.txCtx (props.any (fun p => !p.readonly)) hRes, hNo⟩
    | getStateScript =>
        unfold evalValuePSNoCall at hEv
        obtain ⟨bs, _, h1⟩ := bindOk hEv; injection h1 with hEq
        have hV : val = .vBytes bs := (congrArg Prod.fst hEq).symm; have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
        exact ⟨(fun _ hc => by cases hc), hNo⟩
    | checkPreimage pre _ _ =>
        unfold evalValuePSNoCall at hEv
        obtain ⟨w, _, h1⟩ := bindOk hEv
        cases hAs : w.asBytes? with
        | none => rw [hAs] at h1; cases h1
        | some bytes =>
            rw [hAs] at h1; dsimp only at h1
            by_cases hCP : (!Crypto.checkPreimageTx s.txCtx bytes) = true
            · rw [if_pos hCP] at h1; injection h1 with hEq
              have hV : val = .vBool false := (congrArg Prod.fst hEq).symm
              have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
              exact ⟨(fun _ hc => by cases hc), hNo⟩
            · rw [if_neg hCP] at h1
              cases uc with
              | false =>
                  simp only [Bool.false_eq_true, ↓reduceIte] at h1; injection h1 with hEq
                  have hV : val = .vBool (Eval.castToBoolBytes bytes) := (congrArg Prod.fst hEq).symm
                  have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
                  exact ⟨(fun _ hc => by cases hc), hNo⟩
              | true =>
                  simp only [↓reduceIte] at h1
                  obtain ⟨_, _, h2⟩ := bindOk h1; injection h2 with hEq
                  have hV : val = .vBool (Eval.castToBoolBytes bytes) := (congrArg Prod.fst hEq).symm
                  have hS : s' = s := (congrArg Prod.snd hEq).symm; subst val s'
                  exact ⟨(fun _ hc => by cases hc), hNo⟩
    | deserializeState pre =>
        unfold evalValuePSNoCall at hEv
        obtain ⟨w, _, h1⟩ := bindOk hEv
        cases hAs : w.asBytes? with
        | none => rw [hAs] at h1; cases h1
        | some bytes =>
            rw [hAs] at h1; dsimp only at h1
            obtain ⟨dec, hDec, h2⟩ := bindOk h1
            injection h2 with hEq
            have hV : val = .vOpaque ByteArray.empty := (congrArg Prod.fst hEq).symm
            have hS : s' = dec.foldl (fun st (nm, val) => st.setProp nm val) s := (congrArg Prod.snd hEq).symm
            subst val s'
            exact ⟨noOpaque64_empty, noOpaque64_foldl_setProp dec s hNo (noOpaque64_deserializeStateChecked props uc cp bytes hDec)⟩
    | addOutput _ _ _ =>
        unfold evalValuePSNoCall at hEv
        obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
        split at h2
        · cases h2
        · obtain ⟨_, _, h3⟩ := bindOk h2; obtain ⟨outB, _, h4⟩ := bindOk h3
          injection h4 with hEq
          have hV : val = .vBytes outB := (congrArg Prod.fst hEq).symm
          have hS := (congrArg Prod.snd hEq).symm; dsimp only at hS
          rw [hV, hS]; exact ⟨(fun _ hc => by cases hc), hNo⟩
    | addRawOutput _ _ =>
        unfold evalValuePSNoCall at hEv
        obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
        split at h2
        · obtain ⟨outB, _, h3⟩ := bindOk h2; injection h3 with hEq
          have hV : val = .vBytes outB := (congrArg Prod.fst hEq).symm
          have hS := (congrArg Prod.snd hEq).symm; dsimp only at hS
          rw [hV, hS]; exact ⟨(fun _ hc => by cases hc), hNo⟩
        · cases h2
    | addDataOutput _ _ =>
        unfold evalValuePSNoCall at hEv
        obtain ⟨_, _, h1⟩ := bindOk hEv; obtain ⟨_, _, h2⟩ := bindOk h1
        split at h2
        · obtain ⟨outB, _, h3⟩ := bindOk h2; injection h3 with hEq
          have hV : val = .vBytes outB := (congrArg Prod.fst hEq).symm
          have hS := (congrArg Prod.snd hEq).symm; dsimp only at hS
          rw [hV, hS]; exact ⟨(fun _ hc => by cases hc), hNo⟩
        · cases h2

private def pEcLaws (ms : List ANFMethod) : EcEvalLaws (pFam ms) where
  laws := pLaws ms
  callErr := coreCallErr
  evLoadConst _ c := by cases c <;> (show evalValueP ms _ _ = _; unfold evalValueP; rfl)
  evBinOp _ _ _ _ _ := by show evalValueP ms _ _ = _; unfold evalValueP; rfl
  evAssert _ _ := by show evalValueP ms _ _ = _; unfold evalValueP; rfl
  evEcPointX s q := by
    show evalValueP ms s _ = _
    rw [evalValueP_eq_core ms s _ rfl (fun _ _ _ h => by cases h)]; exact evalValue_ecPointX s q
  evEcPointY s q := by
    show evalValueP ms s _ = _
    rw [evalValueP_eq_core ms s _ rfl (fun _ _ _ h => by cases h)]; exact evalValue_ecPointY s q
  evEcOnCurve s q := by
    show evalValueP ms s _ = _
    rw [evalValueP_eq_core ms s _ rfl (fun _ _ _ h => by cases h)]; exact evalValue_ecOnCurve s q
  evEcNegate s q := by
    show evalValueP ms s _ = _
    rw [evalValueP_eq_core ms s _ rfl (fun _ _ _ h => by cases h)]; exact evalValue_ecNegate s q
  evEcAdd s l r := by
    show evalValueP ms s _ = _
    rw [evalValueP_eq_core ms s _ rfl (fun _ _ _ h => by cases h)]; exact evalValue_ecAdd s l r
  evEcMul s p k := by
    show evalValueP ms s _ = _
    rw [evalValueP_eq_core ms s _ rfl (fun _ _ _ h => by cases h)]; exact evalValue_ecMul s p k
  evEcMulGen s k := by
    show evalValueP ms s _ = _
    rw [evalValueP_eq_core ms s _ rfl (fun _ _ _ h => by cases h)]; exact evalValue_ecMulGen s k
  leafFrame s v val s' hNN hEv := by
    change evalValueP ms s v = .ok (val, s') at hEv
    by_cases hMC : ∃ o m a, v = .methodCall o m a
    · obtain ⟨o, m, a, rfl⟩ := hMC
      unfold evalValueP evalMethodCall at hEv
      cases hM : lookupMethod ms m with
      | none => rw [hM] at hEv; cases hEv
      | some cm =>
          rw [hM] at hEv
          obtain ⟨bp, _, h1⟩ := bindOk hEv; obtain ⟨cs, _, h2⟩ := bindOk h1
          cases hLast : cm.body.getLast? with
          | none => rw [hLast] at h2; cases h2
          | some lb =>
              rw [hLast] at h2; dsimp only at h2
              cases hLk : cs.lookupBinding lb.name with
              | none => rw [hLk] at h2; cases h2
              | some _ =>
                  rw [hLk] at h2; injection h2 with hEq
                  have hS : s' = s := (congrArg Prod.snd hEq).symm; subst hS
                  exact ⟨rfl, rfl, rfl, trivial⟩
    · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
      rw [evalValueP_eq_core ms s v hNN hNM] at hEv
      exact coreLeafFrame s v val s' hNN hEv

private theorem pLeafNoOpaque64 (ms : List ANFMethod)
    (hNoArr : ms.all (fun m => noArrayLiteralBindings m.body) = true) :
    LeafNoOpaque64 (pFam ms) := by
  intro s v val s' hNN hNoArrV hNo hEv
  change evalValueP ms s v = .ok (val, s') at hEv
  by_cases hMC : ∃ o m a, v = .methodCall o m a
  · obtain ⟨o, m, a, rfl⟩ := hMC
    unfold evalValueP evalMethodCall at hEv
    cases hM : lookupMethod ms m with
    | none => rw [hM] at hEv; cases hEv
    | some cm =>
        rw [hM] at hEv
        obtain ⟨bp, hBp, h1⟩ := bindOk hEv; obtain ⟨cs, hCs, h2⟩ := bindOk h1
        have hCmMem : cm ∈ ms := List.mem_of_find?_eq_some hM
        have hCmNoArr : noArrayLiteralBindings cm.body = true := (List.all_eq_true.mp hNoArr) cm hCmMem
        have hCalleeNo0 : NoOpaque64State { params := bp, props := s.props, txCtx := s.txCtx } :=
          ⟨(fun _ hm => by cases hm), noOpaque64_bindCallArgs hNo _ _ bp hBp, hNo.2.2⟩
        have hCalleeNo := evB_noOpaque64 coreEcLaws coreLeafNoOpaque64 cm.body _ cs hCmNoArr hCalleeNo0 hCs
        cases hLast : cm.body.getLast? with
        | none => rw [hLast] at h2; cases h2
        | some lb =>
            rw [hLast] at h2; dsimp only at h2
            cases hLk : cs.lookupBinding lb.name with
            | none => rw [hLk] at h2; cases h2
            | some rv =>
                rw [hLk] at h2; injection h2 with hEq
                have hV : val = rv := (congrArg Prod.fst hEq).symm
                have hS : s' = s := (congrArg Prod.snd hEq).symm
                subst val s'
                unfold State.lookupBinding at hLk
                cases hF : cs.bindings.find? (·.fst == lb.name) with
                | none => rw [hF] at hLk; cases hLk
                | some kv =>
                    rw [hF] at hLk; injection hLk with hLk; subst rv
                    exact ⟨hCalleeNo.1 kv (List.mem_of_find?_eq_some hF), hNo⟩
  · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
    rw [evalValueP_eq_core ms s v hNN hNM] at hEv
    exact coreLeafNoOpaque64 s v val s' hNN hNoArrV hNo hEv

private def psEcLaws (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) : EcEvalLaws (psFam props uc cp ms) where
  laws := psLaws props uc cp ms
  callErr := stCallErr
  evLoadConst _ c := by cases c <;> (show evalValuePS props uc cp ms _ _ = _; unfold evalValuePS; rfl)
  evBinOp _ _ _ _ _ := by show evalValuePS props uc cp ms _ _ = _; unfold evalValuePS; rfl
  evAssert _ _ := by show evalValuePS props uc cp ms _ _ = _; unfold evalValuePS; rfl
  evEcPointX s q := by
    show evalValuePS props uc cp ms s _ = _
    rw [evalValuePS_eq_noCall props uc cp ms s _ rfl (fun _ _ _ h => by cases h)]
    exact (ncEcLaws props uc cp).evEcPointX s q
  evEcPointY s q := by
    show evalValuePS props uc cp ms s _ = _
    rw [evalValuePS_eq_noCall props uc cp ms s _ rfl (fun _ _ _ h => by cases h)]
    exact (ncEcLaws props uc cp).evEcPointY s q
  evEcOnCurve s q := by
    show evalValuePS props uc cp ms s _ = _
    rw [evalValuePS_eq_noCall props uc cp ms s _ rfl (fun _ _ _ h => by cases h)]
    exact (ncEcLaws props uc cp).evEcOnCurve s q
  evEcNegate s q := by
    show evalValuePS props uc cp ms s _ = _
    rw [evalValuePS_eq_noCall props uc cp ms s _ rfl (fun _ _ _ h => by cases h)]
    exact (ncEcLaws props uc cp).evEcNegate s q
  evEcAdd s l r := by
    show evalValuePS props uc cp ms s _ = _
    rw [evalValuePS_eq_noCall props uc cp ms s _ rfl (fun _ _ _ h => by cases h)]
    exact (ncEcLaws props uc cp).evEcAdd s l r
  evEcMul s p k := by
    show evalValuePS props uc cp ms s _ = _
    rw [evalValuePS_eq_noCall props uc cp ms s _ rfl (fun _ _ _ h => by cases h)]
    exact (ncEcLaws props uc cp).evEcMul s p k
  evEcMulGen s k := by
    show evalValuePS props uc cp ms s _ = _
    rw [evalValuePS_eq_noCall props uc cp ms s _ rfl (fun _ _ _ h => by cases h)]
    exact (ncEcLaws props uc cp).evEcMulGen s k
  leafFrame s v val s' hNN hEv := by
    change evalValuePS props uc cp ms s v = .ok (val, s') at hEv
    by_cases hMC : ∃ o m a, v = .methodCall o m a
    · obtain ⟨o, m, a, rfl⟩ := hMC
      unfold evalValuePS evalMethodCallPS at hEv
      cases hM : lookupMethod ms m with
      | none => rw [hM] at hEv; cases hEv
      | some cm =>
          rw [hM] at hEv
          obtain ⟨bp, _, h1⟩ := bindOk hEv; obtain ⟨cs, _, h2⟩ := bindOk h1
          cases hLast : cm.body.getLast? with
          | none => rw [hLast] at h2; cases h2
          | some lb =>
              rw [hLast] at h2; dsimp only at h2
              cases hLk : cs.lookupBinding lb.name with
              | none => rw [hLk] at h2; cases h2
              | some _ =>
                  rw [hLk] at h2; injection h2 with hEq
                  have hS : s' = { s with
                    props := if ((!props.any fun x => x.name == "txPreimage") && (s.lookupParam "txPreimage").isSome) = true
                             then cs.props.filter (·.fst != "txPreimage") else cs.props
                    outputs := cs.outputs } := (congrArg Prod.snd hEq).symm
                  subst s'; exact ⟨rfl, rfl, rfl, trivial⟩
    · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
      rw [evalValuePS_eq_noCall props uc cp ms s v hNN hNM] at hEv
      exact (ncEcLaws props uc cp).leafFrame s v val s' hNN hEv

private theorem psLeafNoOpaque64 (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (hNoArr : ms.all (fun m => noArrayLiteralBindings m.body) = true) :
    LeafNoOpaque64 (psFam props uc cp ms) := by
  intro s v val s' hNN hNoArrV hNo hEv
  change evalValuePS props uc cp ms s v = .ok (val, s') at hEv
  by_cases hMC : ∃ o m a, v = .methodCall o m a
  · obtain ⟨o, m, a, rfl⟩ := hMC
    unfold evalValuePS evalMethodCallPS at hEv
    cases hM : lookupMethod ms m with
    | none => rw [hM] at hEv; cases hEv
    | some cm =>
        rw [hM] at hEv
        obtain ⟨bp, hBp, h1⟩ := bindOk hEv; obtain ⟨cs, hCs, h2⟩ := bindOk h1
        have hCmMem : cm ∈ ms := List.mem_of_find?_eq_some hM
        have hCmNoArr : noArrayLiteralBindings cm.body = true := (List.all_eq_true.mp hNoArr) cm hCmMem
        have hPropsNo : ∀ kv ∈ (if (!props.any fun x => x.name == "txPreimage") = true then
            match s.lookupParam "txPreimage" with
            | some preV => ("txPreimage", preV) :: s.props
            | none => s.props
          else s.props), NoOpaque64Val kv.2 := by
          split
          · cases hTP : s.lookupParam "txPreimage" with
            | none => exact hNo.2.2
            | some pv =>
                intro kv hm; simp only [List.mem_cons] at hm
                rcases hm with rfl | htl
                · unfold State.lookupParam at hTP
                  cases hF : s.params.find? (·.fst == "txPreimage") with
                  | none => rw [hF] at hTP; cases hTP
                  | some pkv => rw [hF] at hTP; injection hTP with hTP; subst pv; exact hNo.2.1 pkv (List.mem_of_find?_eq_some hF)
                · exact hNo.2.2 kv htl
          · exact hNo.2.2
        have hCalleeNo0 : NoOpaque64State
            { params := bp
              props := if (!props.any fun x => x.name == "txPreimage") = true then
                match s.lookupParam "txPreimage" with
                | some preV => ("txPreimage", preV) :: s.props
                | none => s.props
              else s.props
              outputs := s.outputs
              txCtx := s.txCtx } :=
          ⟨(fun _ hm => by cases hm), noOpaque64_bindCallArgs hNo _ _ bp hBp, hPropsNo⟩
        have hCalleeNo := evB_noOpaque64 (ncEcLaws props uc cp) (ncLeafNoOpaque64 props uc cp)
          cm.body _ cs hCmNoArr hCalleeNo0 hCs
        cases hLast : cm.body.getLast? with
        | none => rw [hLast] at h2; cases h2
        | some lb =>
            rw [hLast] at h2; dsimp only at h2
            cases hLk : cs.lookupBinding lb.name with
            | none => rw [hLk] at h2; cases h2
            | some rv =>
                rw [hLk] at h2; injection h2 with hEq
                have hV : val = rv := (congrArg Prod.fst hEq).symm
                have hS : s' = { s with
                  props := if ((!props.any fun x => x.name == "txPreimage") && (s.lookupParam "txPreimage").isSome) = true
                           then cs.props.filter (·.fst != "txPreimage") else cs.props
                  outputs := cs.outputs } := (congrArg Prod.snd hEq).symm
                subst val s'
                unfold State.lookupBinding at hLk
                cases hF : cs.bindings.find? (·.fst == lb.name) with
                | none => rw [hF] at hLk; cases hLk
                | some kv =>
                    rw [hF] at hLk; injection hLk with hLk; subst rv
                    refine ⟨hCalleeNo.1 kv (List.mem_of_find?_eq_some hF), hNo.1, hNo.2.1, ?_⟩
                    dsimp only
                    split
                    · intro pkv hm; exact hCalleeNo.2.2 pkv (List.mem_filter.mp hm).1
                    · exact hCalleeNo.2.2
  · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
    rw [evalValuePS_eq_noCall props uc cp ms s v hNN hNM] at hEv
    exact ncLeafNoOpaque64 props uc cp s v val s' hNN hNoArrV hNo hEv

/-! ### `SweepPairOK` and `PairOK` Instances for Method-Call Lifting -/

private theorem sweepPair_of_pairOK {F1 F2 : EvalFam} (P : PairOK F1 F2) : SweepPairOK F1 F2 where
  L1 := P.L1
  L2 := P.L2
  leaf v N s1 s2 hNN hRel _ := P.leaf v N s1 s2 hNN hRel

private theorem lookupMethod_pair_gen {R : ANFMethod → ANFMethod → Prop}
    (hSameName : ∀ m1 m2, R m1 m2 → m1.name = m2.name)
    (P : List ANFMethod → List ANFMethod → Prop)
    (hNil : ∀ ms2, P [] ms2 → ms2 = [])
    (hCons : ∀ m1 ms1 ms2, P (m1 :: ms1) ms2 → ∃ m2 ms2', ms2 = m2 :: ms2' ∧ R m1 m2 ∧ P ms1 ms2') :
    ∀ (ms1 ms2 : List ANFMethod) (n : String), P ms1 ms2 →
      (lookupMethod ms1 n = none ∧ lookupMethod ms2 n = none) ∨
      ∃ m1 m2, lookupMethod ms1 n = some m1 ∧ lookupMethod ms2 n = some m2 ∧ R m1 m2
  | [], ms2, _, hP => by have hE := hNil ms2 hP; subst ms2; exact Or.inl ⟨rfl, rfl⟩
  | m1 :: ms1, ms2, n, hP => by
      obtain ⟨m2, ms2', rfl, hR, hRest⟩ := hCons m1 ms1 ms2 hP
      unfold lookupMethod
      simp only [List.find?_cons, hSameName m1 m2 hR]
      cases (m2.name == n)
      · exact lookupMethod_pair_gen hSameName P hNil hCons ms1 ms2' n hRest
      · exact Or.inr ⟨m1, m2, rfl, rfl, hR⟩

private theorem lookupMethod_sweep_pair (props : List ANFProperty) (ms1 ms2 : List ANFMethod) (n : String)
    (hms : checkEcSweepMethodsB props ms1 ms2 = true) :
    (lookupMethod ms1 n = none ∧ lookupMethod ms2 n = none) ∨
    ∃ m1 m2, lookupMethod ms1 n = some m1 ∧ lookupMethod ms2 n = some m2 ∧
      checkEcSweepMethodB props m1 m2 = true := by
  refine lookupMethod_pair_gen (R := fun m1 m2 => checkEcSweepMethodB props m1 m2 = true) ?_
    (fun a b => checkEcSweepMethodsB props a b = true) ?_ ?_ ms1 ms2 n hms
  · intro m1 m2 hm
    unfold checkEcSweepMethodB at hm
    simp only [Bool.and_eq_true, beq_iff_eq] at hm; exact hm.1.1.1.1
  · intro ms2 h
    cases ms2 with
    | nil => rfl
    | cons _ _ => unfold checkEcSweepMethodsB at h; cases h
  · intro m1 ms1 ms2 h
    cases ms2 with
    | nil => unfold checkEcSweepMethodsB at h; cases h
    | cons m2 ms2' =>
        simp only [checkEcSweepMethodsB, Bool.and_eq_true] at h
        exact ⟨m2, ms2', rfl, h.1, h.2⟩

private theorem lookupMethod_subsumed_pair (props : List ANFProperty) (ms1 ms2 : List ANFMethod) (n : String)
    (hms : checkSubsumedMethodsB props ms1 ms2 = true) :
    (lookupMethod ms1 n = none ∧ lookupMethod ms2 n = none) ∨
    ∃ m1 m2, lookupMethod ms1 n = some m1 ∧ lookupMethod ms2 n = some m2 ∧
      checkSubsumedMethodB props m1 m2 = true := by
  refine lookupMethod_pair_gen (R := fun m1 m2 => checkSubsumedMethodB props m1 m2 = true) ?_
    (fun a b => checkSubsumedMethodsB props a b = true) ?_ ?_ ms1 ms2 n hms
  · intro m1 m2 hm
    unfold checkSubsumedMethodB at hm
    simp only [Bool.and_eq_true, beq_iff_eq] at hm; exact hm.1.1.1
  · intro ms2 h
    cases ms2 with
    | nil => rfl
    | cons _ _ => unfold checkSubsumedMethodsB at h; cases h
  · intro m1 ms1 ms2 h
    cases ms2 with
    | nil => unfold checkSubsumedMethodsB at h; cases h
    | cons m2 ms2' =>
        simp only [checkSubsumedMethodsB, Bool.and_eq_true] at h
        exact ⟨m2, ms2', rfl, h.1, h.2⟩

private theorem anfTypeBeq_eq : ∀ {t1 t2 : ANFType}, (t1 == t2) = true → t1 = t2 := by
  intro t1
  induction t1 with
  | array e1 ih =>
      intro t2 h
      cases t2 with
      | array e2 => exact congrArg ANFType.array (ih h)
      | _ => cases h
  | _ =>
      intro t2 h
      cases t2 <;> first | rfl | cases h

private theorem anfParamBeq_eq {a b : ANFParam} (h : (a == b) = true) : a = b := by
  rcases a with ⟨n1, t1⟩; rcases b with ⟨n2, t2⟩
  change (n1 == n2 && t1 == t2) = true at h
  simp only [Bool.and_eq_true, beq_iff_eq] at h
  rw [h.1, anfTypeBeq_eq h.2]

private theorem paramsBeq_eq : ∀ {ps1 ps2 : List ANFParam}, (ps1 == ps2) = true → ps1 = ps2
  | [], [], _ => rfl
  | [], _ :: _, h => by cases h
  | _ :: _, [], h => by cases h
  | a :: xs, b :: ys, h => by
      change (a == b && xs == ys) = true at h
      simp only [Bool.and_eq_true] at h
      rw [anfParamBeq_eq h.1, paramsBeq_eq h.2]

private theorem leaf_of_leafRel_one {F1 F2 : EvalFam} (L1 : F1.Laws) (L2 : F2.Laws)
    {v : ANFValue} {N : List String} {s1 s2 : State}
    (hNN : isNonNest v = true) (hP : PRel (collectRefsFromValue v ++ N) s1 s2)
    (hl : LeafRel (F1.evV s1 v) (F2.evV s2 v)) :
    ResV true N (F1.evV s1 v) (F2.evV s2 v) := by
  cases e1 : F1.evV s1 v with
  | error _ =>
      cases e2 : F2.evV s2 v with
      | error _ => exact trivial
      | ok _ => rw [e1, e2] at hl; exact absurd hl id
  | ok q1 =>
      cases e2 : F2.evV s2 v with
      | error _ => rw [e1, e2] at hl; exact absurd hl id
      | ok q2 =>
          obtain ⟨val1, t1⟩ := q1; obtain ⟨val2, t2⟩ := q2
          rw [e1, e2] at hl; obtain ⟨hv, hpa, hpr, ho, htx⟩ := hl
          have hb1 := L1.leafBind s1 v val1 t1 hNN e1
          have hb2 := L2.leafBind s2 v val2 t2 hNN e2
          refine ⟨fun _ => hv, hpa, hpr, ho, htx, fun x hx => ?_⟩
          have hx' := hP.2.2.2.2 x (by simp [hx])
          unfold State.lookupBinding at hx' ⊢
          rw [hb1.1, hb2.1, hb1.2, hb2.2]; exact hx'

private theorem pSweepPair (hGL : Secp256k1GroupLaw) (props : List ANFProperty)
    (ms1 ms2 : List ANFMethod)
    (hNoArr : ms1.all (fun m => noArrayLiteralBindings m.body) = true)
    (hms : checkEcSweepMethodsB props ms1 ms2 = true) :
    SweepPairOK (pFam ms1) (pFam ms2) where
  L1 := pLaws ms1
  L2 := pLaws ms2
  leaf v N s1 s2 hNN hRel hNo := by
    apply leaf_of_leafRel_one (pLaws ms1) (pLaws ms2) hNN hRel
    show LeafRel (evalValueP ms1 s1 v) (evalValueP ms2 s2 v)
    by_cases hMC : ∃ o m a, v = .methodCall o m a
    · obtain ⟨o, m, a, rfl⟩ := hMC
      unfold evalValueP evalMethodCall
      have hP : PRel (o :: a) s1 s2 := hRel.mono (fun x hx => List.mem_append.mpr (Or.inl hx))
      rcases lookupMethod_sweep_pair props ms1 ms2 m hms with ⟨h1, h2⟩ | ⟨m1, m2, h1, h2, hc⟩
      · rw [h1, h2]; exact trivial
      · rw [h1, h2]
        unfold checkEcSweepMethodB at hc
        simp only [Bool.and_eq_true, beq_iff_eq] at hc
        obtain ⟨⟨⟨⟨_, hparB⟩, _⟩, hLastIn⟩, hbody⟩ := hc
        have hpar : m1.params = m2.params := paramsBeq_eq hparB
        dsimp only
        rw [← hpar, ← bindCallArgs_congr a _ (fun x hx => hP.lookupRef_eq (by simp [hx])), ← hP.2.1, ← hP.2.2.2.1]
        cases hBp : bindCallArgs s1 a (m1.params.map (·.name)) with
        | error _ => exact trivial
        | ok bp =>
            dsimp only [Bind.bind, Except.bind]
            have hCmNoArr := (List.all_eq_true.mp hNoArr) m1 (List.mem_of_find?_eq_some h1)
            have hCalleeNo : NoOpaque64State { params := bp, props := s1.props, txCtx := s1.txCtx } :=
              ⟨(fun _ hm => by cases hm), noOpaque64_bindCallArgs hNo _ _ bp hBp, hNo.2.2⟩
            rcases checkEcSweepBindingsB_sound coreEcLaws coreEcLaws coreLeafNoOpaque64
                (sweepPair_of_pairOK corePair) hGL [] m1.body m2.body hbody hCmNoArr
                { params := bp, props := s1.props, txCtx := s1.txCtx } { params := bp, props := s1.props, txCtx := s1.txCtx }
                (PRel.refl _ _) (fun _ _ hm => by cases hm) hCalleeNo with
              ⟨⟨e1, he1⟩, ⟨e2, he2⟩⟩ | ⟨c1, c2, hc1, hc2, hRelC, hLastC⟩
            · simp only [coreFam] at he1 he2; rw [he1, he2]; exact trivial
            · simp only [coreFam] at hc1 hc2; rw [hc1, hc2]
              dsimp only [Bind.bind, Except.bind]
              unfold lastBindingName? at hLastC
              cases g1 : m1.body.getLast? <;> cases g2 : m2.body.getLast? <;>
                simp only [g1, g2, Option.map_some, Option.map_none, Option.some.injEq, reduceCtorEq] at hLastC hLastIn ⊢
              · exact trivial
              · rename_i b1 b2
                have hAg := hRelC.2.2.2.2 b1.name (List.contains_iff_mem.mp hLastIn)
                rw [← hLastC, hAg.1]
                cases c2.lookupBinding b1.name with
                | none => exact trivial
                | some _ => exact ⟨rfl, hP.1, hP.2.1, hP.2.2.1, hP.2.2.2.1⟩
    · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
      rw [evalValueP_eq_core ms1 s1 v hNN hNM, evalValueP_eq_core ms2 s2 v hNN hNM]
      exact leafRel_core v s1 s2 hNN (hRel.mono (fun x hx => by simp [hx]))

private theorem psSweepPair (hGL : Secp256k1GroupLaw) (propsCheck props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms1 ms2 : List ANFMethod)
    (hNoArr : ms1.all (fun m => noArrayLiteralBindings m.body) = true)
    (hms : checkEcSweepMethodsB propsCheck ms1 ms2 = true) :
    SweepPairOK (psFam props uc cp ms1) (psFam props uc cp ms2) where
  L1 := psLaws props uc cp ms1
  L2 := psLaws props uc cp ms2
  leaf v N s1 s2 hNN hRel hNo := by
    apply leaf_of_leafRel_one (psLaws props uc cp ms1) (psLaws props uc cp ms2) hNN hRel
    show LeafRel (evalValuePS props uc cp ms1 s1 v) (evalValuePS props uc cp ms2 s2 v)
    by_cases hMC : ∃ o m a, v = .methodCall o m a
    · obtain ⟨o, m, a, rfl⟩ := hMC
      unfold evalValuePS evalMethodCallPS
      have hP : PRel (o :: a) s1 s2 := hRel.mono (fun x hx => List.mem_append.mpr (Or.inl hx))
      rcases lookupMethod_sweep_pair propsCheck ms1 ms2 m hms with ⟨h1, h2⟩ | ⟨m1, m2, h1, h2, hc⟩
      · rw [h1, h2]; exact trivial
      · rw [h1, h2]
        unfold checkEcSweepMethodB at hc
        simp only [Bool.and_eq_true, beq_iff_eq] at hc
        obtain ⟨⟨⟨⟨_, hparB⟩, _⟩, hLastIn⟩, hbody⟩ := hc
        have hpar : m1.params = m2.params := paramsBeq_eq hparB
        dsimp only
        rw [← hpar, ← bindCallArgs_congr a _ (fun x hx => hP.lookupRef_eq (by simp [hx])),
          lookupParam_congr hP "txPreimage", ← hP.2.1, ← hP.2.2.1, ← hP.2.2.2.1]
        cases hBp : bindCallArgs s1 a (m1.params.map (·.name)) with
        | error _ => exact trivial
        | ok bp =>
            dsimp only [Bind.bind, Except.bind]
            have hCmNoArr := (List.all_eq_true.mp hNoArr) m1 (List.mem_of_find?_eq_some h1)
            have hPropsNo : ∀ kv ∈ (if (!props.any fun x => x.name == "txPreimage") = true then
                match s1.lookupParam "txPreimage" with
                | some preV => ("txPreimage", preV) :: s1.props
                | none => s1.props
              else s1.props), NoOpaque64Val kv.2 := by
              split
              · cases hTP : s1.lookupParam "txPreimage" with
                | none => exact hNo.2.2
                | some pv =>
                    intro kv hm; simp only [List.mem_cons] at hm
                    rcases hm with rfl | htl
                    · unfold State.lookupParam at hTP
                      cases hF : s1.params.find? (·.fst == "txPreimage") with
                      | none => rw [hF] at hTP; cases hTP
                      | some pkv => rw [hF] at hTP; injection hTP with hTP; subst pv; exact hNo.2.1 pkv (List.mem_of_find?_eq_some hF)
                    · exact hNo.2.2 kv htl
              · exact hNo.2.2
            let initC : State :=
              { params := bp
                props := if (!props.any fun x => x.name == "txPreimage") = true then
                  match s1.lookupParam "txPreimage" with
                  | some preV => ("txPreimage", preV) :: s1.props
                  | none => s1.props
                else s1.props
                outputs := s1.outputs
                txCtx := s1.txCtx }
            have hCalleeNo : NoOpaque64State initC :=
              ⟨(fun _ hm => by cases hm), noOpaque64_bindCallArgs hNo _ _ bp hBp, hPropsNo⟩
            have hSweep := checkEcSweepBindingsB_sound (ncEcLaws props uc cp) (ncEcLaws props uc cp)
              (ncLeafNoOpaque64 props uc cp) (sweepPair_of_pairOK (ncPair props uc cp)) hGL
              [] m1.body m2.body hbody hCmNoArr initC initC
              (PRel.refl _ _) (fun _ _ hm => by cases hm) hCalleeNo
            change LeafRel (Except.bind (evalBindingsPSNoCall props uc cp initC m1.body) _)
              (Except.bind (evalBindingsPSNoCall props uc cp initC m2.body) _)
            rcases hSweep with ⟨⟨e1, he1⟩, ⟨e2, he2⟩⟩ | ⟨c1, c2, hc1, hc2, hRelC, hLastC⟩
            · simp only [ncFam] at he1 he2; rw [he1, he2]; exact trivial
            · simp only [ncFam] at hc1 hc2; rw [hc1, hc2]
              dsimp only [Bind.bind, Except.bind]
              unfold lastBindingName? at hLastC
              cases g1 : m1.body.getLast? <;> cases g2 : m2.body.getLast? <;>
                simp only [g1, g2, Option.map_some, Option.map_none, Option.some.injEq, reduceCtorEq] at hLastC hLastIn ⊢
              · exact trivial
              · rename_i b1 b2
                have hAg := hRelC.2.2.2.2 b1.name (List.contains_iff_mem.mp hLastIn)
                rw [← hLastC, hAg.1]
                cases c2.lookupBinding b1.name with
                | none => exact trivial
                | some _ => refine ⟨rfl, hP.1, ?_, hRelC.2.2.1, rfl⟩; simp only [hRelC.2.1]
    · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
      rw [evalValuePS_eq_noCall props uc cp ms1 s1 v hNN hNM, evalValuePS_eq_noCall props uc cp ms2 s2 v hNN hNM]
      exact leafRel_noCall props uc cp v s1 s2 hNN (hRel.mono (fun x hx => by simp [hx]))

private theorem pSubPair (props : List ANFProperty) (ms1 ms2 : List ANFMethod)
    (hms : checkSubsumedMethodsB props ms1 ms2 = true) :
    PairOK (pFam ms1) (pFam ms2) where
  L1 := pLaws ms1
  L2 := pLaws ms2
  leaf := leaf_of_leafRel (pLaws ms1) (pLaws ms2) (fun v s1 s2 hNN hP => by
    show LeafRel (evalValueP ms1 s1 v) (evalValueP ms2 s2 v)
    by_cases hMC : ∃ o m a, v = .methodCall o m a
    · obtain ⟨o, m, a, rfl⟩ := hMC
      unfold evalValueP evalMethodCall
      have hPa : PRel (o :: a) s1 s2 := by simpa [collectRefsFromValue] using hP
      rcases lookupMethod_subsumed_pair props ms1 ms2 m hms with ⟨h1, h2⟩ | ⟨m1, m2, h1, h2, hc⟩
      · rw [h1, h2]; exact trivial
      · rw [h1, h2]
        unfold checkSubsumedMethodB at hc
        simp only [Bool.and_eq_true, beq_iff_eq] at hc
        obtain ⟨⟨⟨_, hparB⟩, _⟩, hbody⟩ := hc
        have hpar : m1.params = m2.params := paramsBeq_eq hparB
        dsimp only
        rw [← hpar, ← bindCallArgs_congr a _ (fun x hx => hPa.lookupRef_eq (by simp [hx])), ← hPa.2.1, ← hPa.2.2.2.1]
        refine LeafRel.bind fun bp => ?_
        have hSim := checkSubsumedBindingsB_sound coreEcLaws coreEcLaws corePair [] [] [] true
          m1.body m2.body hbody { params := bp, props := s1.props, txCtx := s1.txCtx } { params := bp, props := s1.props, txCtx := s1.txCtx }
          (PRel.refl _ _) (fun _ _ hm => by cases hm) (fun _ _ hm => by cases hm) (fun _ hm => by cases hm)
        simp only [coreFam] at hSim
        cases hE1 : evalBindings { params := bp, props := s1.props, txCtx := s1.txCtx } m1.body with
        | error _ =>
            cases hE2 : evalBindings { params := bp, props := s1.props, txCtx := s1.txCtx } m2.body with
            | error _ => exact trivial
            | ok _ => rw [hE1, hE2] at hSim; exact absurd hSim id
        | ok c1 =>
            cases hE2 : evalBindings { params := bp, props := s1.props, txCtx := s1.txCtx } m2.body with
            | error _ => rw [hE1, hE2] at hSim; exact absurd hSim id
            | ok c2 =>
                rw [hE1, hE2] at hSim; obtain ⟨_, hImp⟩ := hSim; obtain ⟨hLast, hAg⟩ := hImp rfl
                dsimp only [Bind.bind, Except.bind]
                unfold lastBindingName? at hLast hAg
                cases g1 : m1.body.getLast? with
                | none =>
                    cases g2 : m2.body.getLast? with
                    | none => exact trivial
                    | some _ => simp [g1, g2] at hLast
                | some b1 =>
                    cases g2 : m2.body.getLast? with
                    | none => simp [g1, g2] at hLast
                    | some b2 =>
                        simp only [g1, g2, Option.map_some, Option.some.injEq] at hLast hAg
                        have hg := hAg b2.name rfl
                        dsimp only; rw [hLast, hg]
                        cases c2.lookupBinding b2.name
                        · exact trivial
                        · exact ⟨rfl, hPa.1, hPa.2.1, hPa.2.2.1, hPa.2.2.2.1⟩
    · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
      rw [evalValueP_eq_core ms1 s1 v hNN hNM, evalValueP_eq_core ms2 s2 v hNN hNM]
      exact leafRel_core v s1 s2 hNN hP)

private theorem psSubPair (propsCheck props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms1 ms2 : List ANFMethod) (hms : checkSubsumedMethodsB propsCheck ms1 ms2 = true) :
    PairOK (psFam props uc cp ms1) (psFam props uc cp ms2) where
  L1 := psLaws props uc cp ms1
  L2 := psLaws props uc cp ms2
  leaf := leaf_of_leafRel (psLaws props uc cp ms1) (psLaws props uc cp ms2) (fun v s1 s2 hNN hP => by
    show LeafRel (evalValuePS props uc cp ms1 s1 v) (evalValuePS props uc cp ms2 s2 v)
    by_cases hMC : ∃ o m a, v = .methodCall o m a
    · obtain ⟨o, m, a, rfl⟩ := hMC
      unfold evalValuePS evalMethodCallPS
      have hPa : PRel (o :: a) s1 s2 := by simpa [collectRefsFromValue] using hP
      rcases lookupMethod_subsumed_pair propsCheck ms1 ms2 m hms with ⟨h1, h2⟩ | ⟨m1, m2, h1, h2, hc⟩
      · rw [h1, h2]; exact trivial
      · rw [h1, h2]
        unfold checkSubsumedMethodB at hc
        simp only [Bool.and_eq_true, beq_iff_eq] at hc
        obtain ⟨⟨⟨_, hparB⟩, _⟩, hbody⟩ := hc
        have hpar : m1.params = m2.params := paramsBeq_eq hparB
        dsimp only
        rw [← hpar, ← bindCallArgs_congr a _ (fun x hx => hPa.lookupRef_eq (by simp [hx])),
          lookupParam_congr hPa "txPreimage", ← hPa.2.1, ← hPa.2.2.1, ← hPa.2.2.2.1]
        refine LeafRel.bind fun bp => ?_
        let initC : State :=
          { params := bp
            props := if (!props.any fun x => x.name == "txPreimage") = true then
              match s1.lookupParam "txPreimage" with
              | some preV => ("txPreimage", preV) :: s1.props
              | none => s1.props
            else s1.props
            outputs := s1.outputs
            txCtx := s1.txCtx }
        have hSim := checkSubsumedBindingsB_sound (ncEcLaws props uc cp) (ncEcLaws props uc cp)
          (ncPair props uc cp) [] [] [] true m1.body m2.body hbody initC initC
          (PRel.refl _ _) (fun _ _ hm => by cases hm) (fun _ _ hm => by cases hm) (fun _ hm => by cases hm)
        simp only [ncFam] at hSim
        change LeafRel (Except.bind (evalBindingsPSNoCall props uc cp initC m1.body) _)
          (Except.bind (evalBindingsPSNoCall props uc cp initC m2.body) _)
        cases hE1 : evalBindingsPSNoCall props uc cp initC m1.body with
        | error _ =>
            cases hE2 : evalBindingsPSNoCall props uc cp initC m2.body with
            | error _ => exact trivial
            | ok _ => rw [hE1, hE2] at hSim; exact absurd hSim id
        | ok c1 =>
            cases hE2 : evalBindingsPSNoCall props uc cp initC m2.body with
            | error _ => rw [hE1, hE2] at hSim; exact absurd hSim id
            | ok c2 =>
                rw [hE1, hE2] at hSim; obtain ⟨hPc, hImp⟩ := hSim; obtain ⟨hLast, hAg⟩ := hImp rfl
                dsimp only [Bind.bind, Except.bind]
                unfold lastBindingName? at hLast hAg
                cases g1 : m1.body.getLast? with
                | none =>
                    cases g2 : m2.body.getLast? with
                    | none => exact trivial
                    | some _ => simp [g1, g2] at hLast
                | some b1 =>
                    cases g2 : m2.body.getLast? with
                    | none => simp [g1, g2] at hLast
                    | some b2 =>
                        simp only [g1, g2, Option.map_some, Option.some.injEq] at hLast hAg
                        have hg := hAg b2.name rfl
                        dsimp only; rw [hLast, hg]
                        cases c2.lookupBinding b2.name
                        · exact trivial
                        · refine ⟨rfl, hPa.1, ?_, hPc.2.2.1, rfl⟩; simp only [hPc.2.1]
    · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
      rw [evalValuePS_eq_noCall props uc cp ms1 s1 v hNN hNM, evalValuePS_eq_noCall props uc cp ms2 s2 v hNN hNM]
      exact leafRel_noCall props uc cp v s1 s2 hNN hP)

/-! ### Single-Step Program Soundness & Trace Induction -/

private theorem optConstEqB_eq {a b : Option ConstValue} (h : optConstEqB a b = true) : a = b := by
  cases a <;> cases b <;> unfold optConstEqB at h <;> try cases h
  · rfl
  · rename_i c1 c2
    cases c1 <;> cases c2 <;> unfold constValEq at h <;> try cases h
    · rw [beq_iff_eq.mp h]
    · rw [beq_iff_eq.mp h]
    · rename_i ba bb; cases ba with
      | mk da => cases bb with
        | mk db =>
            change (da == db) = true at h
            rw [beq_iff_eq.mp h]
    · rw [beq_iff_eq.mp h]
    · rfl

private theorem propEqB_eq {a b : ANFProperty} (h : propEqB a b = true) : a = b := by
  rcases a with ⟨n1, t1, r1, iv1⟩; rcases b with ⟨n2, t2, r2, iv2⟩
  unfold propEqB at h; simp only [Bool.and_eq_true, beq_iff_eq] at h
  obtain ⟨⟨⟨hn, ht⟩, hr⟩, hiv⟩ := h
  rw [hn, anfTypeBeq_eq ht, hr, optConstEqB_eq hiv]

private theorem propsEqB_eq : ∀ {ps1 ps2 : List ANFProperty}, propsEqB ps1 ps2 = true → ps1 = ps2
  | [], [], _ => rfl
  | [], _ :: _, h => by simp [propsEqB] at h
  | _ :: _, [], h => by simp [propsEqB] at h
  | a :: xs, b :: ys, h => by
      simp only [propsEqB, Bool.and_eq_true] at h
      rw [propEqB_eq h.1, propsEqB_eq h.2]

private inductive ListRelEc {α β : Type} (R : α → β → Prop) : List α → List β → Prop where
  | nil : ListRelEc R [] []
  | cons {a b xs ys} : R a b → ListRelEc R xs ys → ListRelEc R (a :: xs) (b :: ys)

private def SameMethodSigEc (m1 m2 : ANFMethod) : Prop :=
  m1.name = m2.name ∧ m1.params = m2.params ∧ m1.isPublic = m2.isPublic

private theorem listRelEc_trans {α β γ : Type} {R1 : α → β → Prop} {R2 : β → γ → Prop} {R3 : α → γ → Prop}
    (hTr : ∀ a b c, R1 a b → R2 b c → R3 a c) :
    ∀ {xs : List α} {ys : List β} {zs : List γ}, ListRelEc R1 xs ys → ListRelEc R2 ys zs → ListRelEc R3 xs zs
  | _, _, _, .nil, .nil => .nil
  | _, _, _, .cons h1 t1, .cons h2 t2 => .cons (hTr _ _ _ h1 h2) (listRelEc_trans hTr t1 t2)

private theorem listRelEc_length {α β : Type} {R : α → β → Prop} :
    ∀ {xs : List α} {ys : List β}, ListRelEc R xs ys → xs.length = ys.length
  | _, _, .nil => rfl
  | _, _, .cons _ h => congrArg Nat.succ (listRelEc_length h)

private theorem listRelEc_filter_public {R : ANFMethod → ANFMethod → Prop}
    (hPub : ∀ m1 m2, R m1 m2 → m1.isPublic = m2.isPublic) :
    ∀ {ms1 ms2 : List ANFMethod}, ListRelEc R ms1 ms2 →
      ListRelEc R (ms1.filter (·.isPublic)) (ms2.filter (·.isPublic))
  | _, _, .nil => .nil
  | m1 :: _, _ :: _, .cons hH hT => by
      simp only [List.filter_cons, ← hPub _ _ hH]
      cases m1.isPublic with
      | false => exact listRelEc_filter_public hPub hT
      | true => exact .cons hH (listRelEc_filter_public hPub hT)

private theorem listRelEc_singleton_left {α β : Type} {R : α → β → Prop} {a : α} :
    ∀ {ys : List β}, ListRelEc R [a] ys → ∃ b, ys = [b] ∧ R a b
  | [], h => nomatch h
  | b :: ys, .cons hH hT =>
      match ys, hT with
      | [], .nil => ⟨b, rfl, hH⟩

private theorem listRelEc_getElem {α β : Type} {R : α → β → Prop} :
    ∀ {xs : List α} {ys : List β}, ListRelEc R xs ys →
      ∀ (i : Nat) (h1 : i < xs.length) (h2 : i < ys.length), R (xs[i]'h1) (ys[i]'h2)
  | [], [], .nil, _, h1, _ => absurd h1 (Nat.not_lt_zero _)
  | _ :: _, _ :: _, .cons hH _, 0, _, _ => hH
  | _ :: _, _ :: _, .cons _ hT, i + 1, h1, h2 =>
      listRelEc_getElem hT i (Nat.lt_of_succ_lt_succ h1) (Nat.lt_of_succ_lt_succ h2)

/-- Per-method step relation establishing both signature preservation and exact
`isSome` agreement under BOTH `evalBindingsP` and `evalBindingsPS`. -/
private def MethodStepOk (_hGL : Secp256k1GroupLaw) (p1 p2 : ANFProgram) (m1 m2 : ANFMethod) : Prop :=
  SameMethodSigEc m1 m2 ∧
  (∀ s, NoOpaque64State s →
    (evalBindingsP p1.methods s m1.body).toOption.isSome =
    (evalBindingsP p2.methods s m2.body).toOption.isSome) ∧
  (∀ props uc cp s, NoOpaque64State s →
    (evalBindingsPS props uc cp p1.methods s m1.body).toOption.isSome =
    (evalBindingsPS props uc cp p2.methods s m2.body).toOption.isSome)

private theorem checkEcSweepProgB_step_ok (hGL : Secp256k1GroupLaw) (p1 p2 : ANFProgram)
    (h : checkEcSweepProgB p1 p2 = true) :
    p1.properties = p2.properties ∧
    ListRelEc (MethodStepOk hGL p1 p2) p1.methods p2.methods := by
  unfold checkEcSweepProgB at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨hProps, hNoArr⟩, hMs⟩ := h
  refine ⟨propsEqB_eq hProps, ?_⟩
  have hGo : ∀ ms1 ms2,
      (∀ m ∈ ms1, noArrayLiteralBindings m.body = true) →
      checkEcSweepMethodsB p1.properties ms1 ms2 = true →
      ListRelEc (MethodStepOk hGL p1 p2) ms1 ms2 := by
    intro ms1
    induction ms1 with
    | nil =>
        intro ms2 _ hm
        cases ms2 with
        | nil => exact .nil
        | cons _ _ => unfold checkEcSweepMethodsB at hm; cases hm
    | cons m1 r1 ih =>
        intro ms2 hNA hm
        cases ms2 with
        | nil => unfold checkEcSweepMethodsB at hm; cases hm
        | cons m2 r2 =>
            simp only [checkEcSweepMethodsB, Bool.and_eq_true] at hm
            refine .cons ?_ (ih r2 (fun m hmem => hNA m (by simp [hmem])) hm.2)
            have hc := hm.1
            unfold checkEcSweepMethodB at hc
            simp only [Bool.and_eq_true, beq_iff_eq] at hc
            obtain ⟨⟨⟨⟨hNm, hParB⟩, hPub⟩, _⟩, hBody⟩ := hc
            refine ⟨⟨hNm, paramsBeq_eq hParB, hPub⟩, ?_, ?_⟩
            · intro s hNo
              rcases checkEcSweepBindingsB_sound (pEcLaws p1.methods) (pEcLaws p2.methods)
                  (pLeafNoOpaque64 p1.methods hNoArr) (pSweepPair hGL p1.properties p1.methods p2.methods hNoArr hMs)
                  hGL [] m1.body m2.body hBody (hNA m1 (by simp)) s s (PRel.refl _ _)
                  (fun _ _ hmem => by cases hmem) hNo with
                ⟨⟨e1, he1⟩, ⟨e2, he2⟩⟩ | ⟨s1', s2', hs1', hs2', _, _⟩
              · simp only [pFam] at he1 he2; rw [he1, he2]; rfl
              · simp only [pFam] at hs1' hs2'; rw [hs1', hs2']; rfl
            · intro props uc cp s hNo
              rcases checkEcSweepBindingsB_sound (psEcLaws props uc cp p1.methods) (psEcLaws props uc cp p2.methods)
                  (psLeafNoOpaque64 props uc cp p1.methods hNoArr)
                  (psSweepPair hGL p1.properties props uc cp p1.methods p2.methods hNoArr hMs)
                  hGL [] m1.body m2.body hBody (hNA m1 (by simp)) s s (PRel.refl _ _)
                  (fun _ _ hmem => by cases hmem) hNo with
                ⟨⟨e1, he1⟩, ⟨e2, he2⟩⟩ | ⟨s1', s2', hs1', hs2', _, _⟩
              · simp only [psFam] at he1 he2; rw [he1, he2]; rfl
              · simp only [psFam] at hs1' hs2'; rw [hs1', hs2']; rfl
  exact hGo p1.methods p2.methods (fun m hmem => (List.all_eq_true.mp hNoArr) m hmem) hMs

private theorem checkPruneProgB_step_ok (hGL : Secp256k1GroupLaw) (p1 p2 : ANFProgram)
    (hProps : propsEqB p1.properties p2.properties = true)
    (hParAll : methodsParamsEqB p1.methods p2.methods = true)
    (h : checkPruneProgB p1 p2 = true) :
    p1.properties = p2.properties ∧
    ListRelEc (MethodStepOk hGL p1 p2) p1.methods p2.methods := by
  unfold checkPruneProgB at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨_, hMs⟩ := h
  refine ⟨propsEqB_eq hProps, ?_⟩
  have hGo : ∀ ms1 ms2,
      methodsParamsEqB ms1 ms2 = true →
      checkPruneMethodsB ms1 ms2 = true →
      ListRelEc (MethodStepOk hGL p1 p2) ms1 ms2 := by
    intro ms1
    induction ms1 with
    | nil =>
        intro ms2 _ hm
        cases ms2 with
        | nil => exact .nil
        | cons _ _ => unfold checkPruneMethodsB at hm; cases hm
    | cons m1 r1 ih =>
        intro ms2 hp hm
        cases ms2 with
        | nil => unfold checkPruneMethodsB at hm; cases hm
        | cons m2 r2 =>
            simp only [methodsParamsEqB, Bool.and_eq_true] at hp
            simp only [checkPruneMethodsB, Bool.and_eq_true] at hm
            refine .cons ?_ (ih r2 hp.2 hm.2)
            obtain ⟨hNm, _, hPub, hBody⟩ := checkPruneMethodB_spec hm.1
            refine ⟨⟨hNm, paramsBeq_eq hp.1, hPub⟩, ?_, ?_⟩
            · intro s _
              exact evalBindingsP_prune_isSome p1.methods p2.methods hMs m1.body m2.body hBody s
            · intro props uc cp s _
              exact evalBindingsPS_prune_isSome props uc cp p1.methods p2.methods hMs m1.body m2.body hBody s
  exact hGo p1.methods p2.methods hParAll hMs

private theorem checkSubsumedProgB_step_ok (hGL : Secp256k1GroupLaw) (p1 p2 : ANFProgram)
    (h : checkSubsumedProgB p1 p2 = true) :
    p1.properties = p2.properties ∧
    ListRelEc (MethodStepOk hGL p1 p2) p1.methods p2.methods := by
  unfold checkSubsumedProgB at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨hProps, hMs⟩ := h
  refine ⟨propsEqB_eq hProps, ?_⟩
  have hGo : ∀ ms1 ms2,
      checkSubsumedMethodsB p1.properties ms1 ms2 = true →
      ListRelEc (MethodStepOk hGL p1 p2) ms1 ms2 := by
    intro ms1
    induction ms1 with
    | nil =>
        intro ms2 hm
        cases ms2 with
        | nil => exact .nil
        | cons _ _ => unfold checkSubsumedMethodsB at hm; cases hm
    | cons m1 r1 ih =>
        intro ms2 hm
        cases ms2 with
        | nil => unfold checkSubsumedMethodsB at hm; cases hm
        | cons m2 r2 =>
            simp only [checkSubsumedMethodsB, Bool.and_eq_true] at hm
            refine .cons ?_ (ih r2 hm.2)
            have hc := hm.1
            unfold checkSubsumedMethodB at hc
            simp only [Bool.and_eq_true, beq_iff_eq] at hc
            obtain ⟨⟨⟨hNm, hParB⟩, hPub⟩, hBody⟩ := hc
            refine ⟨⟨hNm, paramsBeq_eq hParB, hPub⟩, ?_, ?_⟩
            · intro s _
              have hSim := checkSubsumedBindingsB_sound (pEcLaws p1.methods) (pEcLaws p2.methods)
                (pSubPair p1.properties p1.methods p2.methods hMs) [] [] [] true
                m1.body m2.body hBody s s (PRel.refl _ _)
                (fun _ _ hmem => by cases hmem) (fun _ _ hmem => by cases hmem) (fun _ hmem => by cases hmem)
              simp only [pFam] at hSim
              cases hE1 : evalBindingsP p1.methods s m1.body <;>
                cases hE2 : evalBindingsP p2.methods s m2.body <;>
                simp only [hE1, hE2, ResB, Except.toOption, Option.isSome] at hSim ⊢
            · intro props uc cp s _
              have hSim := checkSubsumedBindingsB_sound (psEcLaws props uc cp p1.methods)
                (psEcLaws props uc cp p2.methods) (psSubPair p1.properties props uc cp p1.methods p2.methods hMs)
                [] [] [] true m1.body m2.body hBody s s (PRel.refl _ _)
                (fun _ _ hmem => by cases hmem) (fun _ _ hmem => by cases hmem) (fun _ hmem => by cases hmem)
              simp only [psFam] at hSim
              cases hE1 : evalBindingsPS props uc cp p1.methods s m1.body <;>
                cases hE2 : evalBindingsPS props uc cp p2.methods s m2.body <;>
                simp only [hE1, hE2, ResB, Except.toOption, Option.isSome] at hSim ⊢
  exact hGo p1.methods p2.methods hMs

private theorem checkEcStepB_ok (hGL : Secp256k1GroupLaw) (p1 : ANFProgram) (st : EcOptStep)
    (h : checkEcStepB p1 st = true) :
    p1.properties = st.target.properties ∧
    ListRelEc (MethodStepOk hGL p1 st.target) p1.methods st.target.methods := by
  cases st with
  | sweep p2 => exact checkEcSweepProgB_step_ok hGL p1 p2 h
  | prune p2 =>
      unfold checkEcStepB at h
      simp only [Bool.and_eq_true] at h
      exact checkPruneProgB_step_ok hGL p1 p2 h.1.1 h.1.2 h.2
  | removeSubsumed p2 => exact checkSubsumedProgB_step_ok hGL p1 p2 h

private theorem listRelEc_refl_step (hGL : Secp256k1GroupLaw) (p : ANFProgram) :
    ∀ ms, ListRelEc (MethodStepOk hGL p p) ms ms
  | [] => .nil
  | _ :: rest => .cons ⟨⟨rfl, rfl, rfl⟩, fun _ _ => rfl, fun _ _ _ _ _ => rfl⟩ (listRelEc_refl_step hGL p rest)

private theorem checkEcTraceB_ok (hGL : Secp256k1GroupLaw) :
    ∀ (cur : ANFProgram) (steps : List EcOptStep),
      checkEcTraceB cur steps = true →
      cur.properties = (traceFinal cur steps).properties ∧
      ListRelEc (MethodStepOk hGL cur (traceFinal cur steps)) cur.methods (traceFinal cur steps).methods
  | cur, [], _ => ⟨rfl, listRelEc_refl_step hGL cur cur.methods⟩
  | cur, st :: rest, h => by
      simp only [checkEcTraceB, Bool.and_eq_true] at h
      obtain ⟨hP1, hR1⟩ := checkEcStepB_ok hGL cur st h.1
      obtain ⟨hP2, hR2⟩ := checkEcTraceB_ok hGL st.target rest h.2
      refine ⟨hP1.trans hP2, ?_⟩
      exact listRelEc_trans (fun m1 m2 m3 a b =>
        ⟨⟨a.1.1.trans b.1.1, a.1.2.1.trans b.1.2.1, a.1.2.2.trans b.1.2.2⟩,
         fun s hNo => (a.2.1 s hNo).trans (b.2.1 s hNo),
         fun props uc cp s hNo => (a.2.2 props uc cp s hNo).trans (b.2.2 props uc cp s hNo)⟩) hR1 hR2

/-- **Pass 4.5 Properties Preservation:**
When `checkEcOptSafeB p = true`, `optimizeEcProgram p` has identical contract properties to `p`. -/
theorem optimizeEcProgram_properties (p : ANFProgram) (hGL : Secp256k1GroupLaw)
    (hSafe : checkEcOptSafeB p = true) :
    (optimizeEcProgram p).properties = p.properties :=
  (checkEcTraceB_ok hGL p (optimizeEcTrace p) hSafe).1.symm

/-- **Pass 4.5 Public Method Count Preservation.** -/
theorem optimizeEcProgram_public_length (p : ANFProgram) (hGL : Secp256k1GroupLaw)
    (hSafe : checkEcOptSafeB p = true) :
    ((optimizeEcProgram p).methods.filter (·.isPublic)).length =
    (p.methods.filter (·.isPublic)).length := by
  have hRel := listRelEc_filter_public (fun _ _ h => h.1.2.2)
    (checkEcTraceB_ok hGL p (optimizeEcTrace p) hSafe).2
  exact (listRelEc_length hRel).symm

/-- **Pass 4.5 Headline Preservation (Stateless `evalBindingsP`, Single Public Method):**
For every program `p` passing `checkEcOptSafeB p = true` with unique public method `m`,
`optimizeEcProgram p` has a unique public method `mOpt` with identical signature whose
stateless `evalBindingsP` acceptance agrees with `m` on every `NoOpaque64State s`. -/
theorem evalBindingsP_optimizeEcProgram_single_public
    (p : ANFProgram) (m : ANFMethod)
    (hGL : Secp256k1GroupLaw)
    (hSafe : checkEcOptSafeB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m]) :
    ∃ mOpt,
      (optimizeEcProgram p).methods.filter (·.isPublic) = [mOpt] ∧
      mOpt.name = m.name ∧
      mOpt.params = m.params ∧
      mOpt.isPublic = m.isPublic ∧
      (∀ s, NoOpaque64State s →
        (evalBindingsP p.methods s m.body).toOption.isSome =
        (evalBindingsP (optimizeEcProgram p).methods s mOpt.body).toOption.isSome) ∧
      (∀ props uc cp s, NoOpaque64State s →
        (evalBindingsPS props uc cp p.methods s m.body).toOption.isSome =
        (evalBindingsPS props uc cp (optimizeEcProgram p).methods s mOpt.body).toOption.isSome) := by
  have hRel := listRelEc_filter_public (fun _ _ h => h.1.2.2)
    (checkEcTraceB_ok hGL p (optimizeEcTrace p) hSafe).2
  rw [hPub] at hRel
  obtain ⟨mOpt, hEq, hStep⟩ := listRelEc_singleton_left hRel
  exact ⟨mOpt, hEq, hStep.1.1.symm, hStep.1.2.1.symm, hStep.1.2.2.symm, hStep.2.1, hStep.2.2⟩

/-- **Pass 4.5 Headline Preservation (Indexed Public Method, Dispatch):**
For every program `p` passing `checkEcOptSafeB p = true` and every public method index
`sel`, the `sel`-th public method of `optimizeEcProgram p` has identical signature and
exact `evalBindingsP` / `evalBindingsPS` acceptance agreement with `p`. -/
theorem evalBindingsP_optimizeEcProgram_public_getElem
    (p : ANFProgram) (hGL : Secp256k1GroupLaw)
    (hSafe : checkEcOptSafeB p = true)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length) :
    let hSelOpt : sel < ((optimizeEcProgram p).methods.filter (·.isPublic)).length := by
      rw [optimizeEcProgram_public_length p hGL hSafe]; exact hSel
    let m := (p.methods.filter (·.isPublic))[sel]'hSel
    let mOpt := ((optimizeEcProgram p).methods.filter (·.isPublic))[sel]'hSelOpt
    mOpt.name = m.name ∧
    mOpt.params = m.params ∧
    mOpt.isPublic = m.isPublic ∧
    (∀ s, NoOpaque64State s →
      (evalBindingsP p.methods s m.body).toOption.isSome =
      (evalBindingsP (optimizeEcProgram p).methods s mOpt.body).toOption.isSome) ∧
    (∀ props uc cp s, NoOpaque64State s →
      (evalBindingsPS props uc cp p.methods s m.body).toOption.isSome =
      (evalBindingsPS props uc cp (optimizeEcProgram p).methods s mOpt.body).toOption.isSome) := by
  have hRel := listRelEc_filter_public (fun _ _ h => h.1.2.2)
    (checkEcTraceB_ok hGL p (optimizeEcTrace p) hSafe).2
  have hSelOpt : sel < ((optimizeEcProgram p).methods.filter (·.isPublic)).length := by
    rw [optimizeEcProgram_public_length p hGL hSafe]; exact hSel
  have hEl := listRelEc_getElem hRel sel hSel hSelOpt
  exact ⟨hEl.1.1.symm, hEl.1.2.1.symm, hEl.1.2.2.symm, hEl.2.1, hEl.2.2⟩

/-! ### End-to-End Compiler Soundness Compositions (Pass 4.5 & Pass 4.25 + Pass 4.5 → Pass 5 → Pass 6) -/

private theorem acceptAgrees_of_isSome_eq_ec {a1 a2 : EvalResult State} {r : EvalResult StackState}
    (hEq : a1.toOption.isSome = a2.toOption.isSome) (hAcc : acceptAgrees a2 r) :
    acceptAgrees a1 r := by
  unfold acceptAgrees at hAcc ⊢; rw [hEq]; exact hAcc

/-- **1. Pass 4.5 + Straight-Line End-to-End Compiler Soundness.** -/
theorem compileSafe_ecOpt_compSim_straightLine_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hEcSafe : checkEcOptSafeB p = true)
    (hVer : compSimStraightLineVerifiedB (optimizeEcProgram p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (optimizeEcProgram p) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mOpt, hPubO, _, hParamsEq, _, hEqP, _⟩ :=
    evalBindingsP_optimizeEcProgram_single_public p m hGL hEcSafe hPub
  have hPropsO : PropsMatch (optimizeEcProgram p).properties initialAnf := by
    rw [optimizeEcProgram_properties p hGL hEcSafe]; exact hProps
  have hBase := compileSafe_compSim_straightLine_acceptAgrees
    (optimizeEcProgram p) mOpt Γ0 bytes initialAnf initialStack
    hVer hPubO (by rw [hParamsEq]; exact hΓ0) hComp
    (by rw [hParamsEq]; exact hInv) hT hPropsO (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq_ec (hEqP initialAnf hNo) hBase

/-- **2. Pass 4.5 + Control-Flow / Loops / Private Methods / Crypto End-to-End Soundness.** -/
theorem compileSafe_ecOpt_compSim_cf_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hEcSafe : checkEcOptSafeB p = true)
    (hVer : compSimCFVerifiedB (optimizeEcProgram p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (optimizeEcProgram p) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mOpt, hPubO, _, hParamsEq, _, hEqP, _⟩ :=
    evalBindingsP_optimizeEcProgram_single_public p m hGL hEcSafe hPub
  have hPropsO : PropsMatch (optimizeEcProgram p).properties initialAnf := by
    rw [optimizeEcProgram_properties p hGL hEcSafe]; exact hProps
  have hBase := compileSafe_compSim_cf_acceptAgrees
    (optimizeEcProgram p) mOpt Γ0 bytes initialAnf initialStack
    hVer hPubO (by rw [hParamsEq]; exact hΓ0) hComp
    (by rw [hParamsEq]; exact hInv) hAlt0 hT hPropsO (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq_ec (hEqP initialAnf hNo) hBase

/-- **3. Pass 4.5 + Multi-Method Dispatch End-to-End Compiler Soundness.** -/
theorem compileSafe_ecOpt_compSim_dispatch_acceptAgrees
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hEcSafe : checkEcOptSafeB p = true)
    (hVer : compSimDispatchVerifiedB (optimizeEcProgram p) = true)
    (hComp : Pipeline.compileSafe (optimizeEcProgram p) = .ok bytes)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelO : sel < ((optimizeEcProgram p).methods.filter (·.isPublic)).length := by
    rw [optimizeEcProgram_public_length p hGL hEcSafe]; exact hSel
  obtain ⟨_, hParamsEq, _, hEqP, _⟩ :=
    evalBindingsP_optimizeEcProgram_public_getElem p hGL hEcSafe sel hSel
  have hPropsO : PropsMatch (optimizeEcProgram p).properties initialAnf := by
    rw [optimizeEcProgram_properties p hGL hEcSafe]; exact hProps
  have hBase := compileSafe_compSim_dispatch_acceptAgrees
    (optimizeEcProgram p) bytes sel hSelO Γ0 initialAnf initialStack
    hVer hComp (by rw [hParamsEq]; exact hΓ0) (by rw [hParamsEq]; exact hInv)
    hAlt0 hT hPropsO (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq_ec (hEqP initialAnf hNo) hBase

/-- **4. Pass 4.5 + Stateful Single-Method End-to-End Compiler Soundness (`lowS`).** -/
theorem compileSafe_ecOpt_compSim_stateful_acceptAgrees_lowS
    (p : ANFProgram) (m mOpt : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hEcSafe : checkEcOptSafeB p = true)
    (hVer : compSimStatefulLowSVerifiedB (optimizeEcProgram p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hPubOpt : (optimizeEcProgram p).methods.filter (·.isPublic) = [mOpt])
    (hSplit : splitStatefulBody mOpt.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (optimizeEcProgram p) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (optimizeEcProgram p) mOpt
      (methodUsesCodePart (optimizeEcProgram p).methods (optimizeEcProgram p).properties mOpt)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart (optimizeEcProgram p).methods (optimizeEcProgram p).properties mOpt)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mOpt', hPubO, _, hParamsEq, _, _, hEqPS⟩ :=
    evalBindingsP_optimizeEcProgram_single_public p m hGL hEcSafe hPub
  rw [hPubOpt] at hPubO
  injection hPubO with hM
  subst mOpt'
  have hPropsEq := optimizeEcProgram_properties p hGL hEcSafe
  have hBase := compileSafe_compSim_stateful_acceptAgrees_lowS
    (optimizeEcProgram p) mOpt Γ0 codePart bytes sp initialAnf initialStack
    hVer hPubOpt hSplit (by rw [hParamsEq]; exact hΓ0) hComp hOracle hEntry
  rw [hPropsEq] at hBase ⊢
  exact acceptAgrees_of_isSome_eq_ec
    (hEqPS p.properties
      (methodUsesCodePart (optimizeEcProgram p).methods p.properties mOpt)
      codePart initialAnf hNo) hBase

/-- **5. Pass 4.25 (ConstantFold) + Pass 4.5 (EcOptimize) + CF End-to-End Compiler Soundness:**
Composes Pass 4.25 (`foldConstantsAndPrune`) followed by Pass 4.5 (`optimizeEcProgram`)
followed by Pass 5/5.5/6 (`compileSafe`) — exact match with the production TypeScript
compiler pipeline! -/
theorem compileSafe_foldOn_ecOpt_compSim_cf_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hFoldSafe : checkFoldPruneSafeB p = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune p) = true)
    (hVer : compSimCFVerifiedB (optimizeEcProgram (foldConstantsAndPrune p)) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (optimizeEcProgram (foldConstantsAndPrune p)) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold, hPubF, _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hFoldSafe hPub
  have hBase := compileSafe_ecOpt_compSim_cf_acceptAgrees
    (foldConstantsAndPrune p) mFold Γ0 bytes initialAnf initialStack
    hGL hNo hEcSafe hVer hPubF (by rw [hParamsEq]; exact hΓ0) hComp
    (by rw [hParamsEq]; exact hInv) hAlt0 hT hProps (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq_ec
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p m mFold initialAnf hFoldSafe hMFold) hBase

/-- **6. Pass 4.25 (ConstantFold) + Pass 4.5 (EcOptimize) + Multi-Method Dispatch End-to-End Soundness.** -/
theorem compileSafe_foldOn_ecOpt_compSim_dispatch_acceptAgrees
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hFoldSafe : checkFoldPruneSafeB p = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune p) = true)
    (hVer : compSimDispatchVerifiedB (optimizeEcProgram (foldConstantsAndPrune p)) = true)
    (hComp : Pipeline.compileSafe (optimizeEcProgram (foldConstantsAndPrune p)) = .ok bytes)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hFoldSafe]; exact hSel
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hFoldSafe sel hSel
  have hBase := compileSafe_ecOpt_compSim_dispatch_acceptAgrees
    (foldConstantsAndPrune p) bytes sel hSelF Γ0 initialAnf initialStack
    hGL hNo hEcSafe hVer hComp (by rw [hParamsEq]; exact hΓ0) (by rw [hParamsEq]; exact hInv)
    hAlt0 hT hProps (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq_ec
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p _ _ initialAnf hFoldSafe hMFold) hBase

/-- **7. Pass 4.25 (ConstantFold) + Pass 4.5 (EcOptimize) + Straight-Line End-to-End Soundness (Wave 84).** -/
theorem compileSafe_foldOn_ecOpt_compSim_straightLine_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hFoldSafe : checkFoldPruneSafeB p = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune p) = true)
    (hVer : compSimStraightLineVerifiedB (optimizeEcProgram (foldConstantsAndPrune p)) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (optimizeEcProgram (foldConstantsAndPrune p)) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold, hPubF, _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hFoldSafe hPub
  have hBase := compileSafe_ecOpt_compSim_straightLine_acceptAgrees
    (foldConstantsAndPrune p) mFold Γ0 bytes initialAnf initialStack
    hGL hNo hEcSafe hVer hPubF (by rw [hParamsEq]; exact hΓ0) hComp
    (by rw [hParamsEq]; exact hInv) hT hProps (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq_ec
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p m mFold initialAnf hFoldSafe hMFold) hBase

/-- **8. Pass 4.5 (EcOptimize) + Stateful Multi-Method Dispatch End-to-End Soundness (`lowS`, Wave 84).** -/
theorem compileSafe_ecOpt_compSim_statefulDispatch_acceptAgrees_lowS
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hEcSafe : checkEcOptSafeB p = true)
    (hVer : compSimStatefulDispatchVerifiedB (optimizeEcProgram p) = true)
    (hComp : Pipeline.compileSafe (optimizeEcProgram p) = .ok bytes)
    (hSplit : splitStatefulBody
      (((optimizeEcProgram p).methods.filter (·.isPublic))[sel]'(by
        rw [optimizeEcProgram_public_length p hGL hEcSafe]; exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (optimizeEcProgram p)
      (((optimizeEcProgram p).methods.filter (·.isPublic))[sel]'(by
        rw [optimizeEcProgram_public_length p hGL hEcSafe]; exact hSel))
      (methodUsesCodePart (optimizeEcProgram p).methods (optimizeEcProgram p).properties
        (((optimizeEcProgram p).methods.filter (·.isPublic))[sel]'(by
          rw [optimizeEcProgram_public_length p hGL hEcSafe]; exact hSel)))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart (optimizeEcProgram p).methods (optimizeEcProgram p).properties
          (((optimizeEcProgram p).methods.filter (·.isPublic))[sel]'(by
            rw [optimizeEcProgram_public_length p hGL hEcSafe]; exact hSel)))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelO : sel < ((optimizeEcProgram p).methods.filter (·.isPublic)).length := by
    rw [optimizeEcProgram_public_length p hGL hEcSafe]; exact hSel
  obtain ⟨_, hParamsEq, _, _, hEqPS⟩ :=
    evalBindingsP_optimizeEcProgram_public_getElem p hGL hEcSafe sel hSel
  have hPropsEq := optimizeEcProgram_properties p hGL hEcSafe
  have hBase := compileSafe_compSim_statefulDispatch_acceptAgrees_lowS
    (optimizeEcProgram p) bytes sel hSelO Γ0 codePart sp initialAnf initialStack
    hVer hComp hSplit (by rw [hParamsEq]; exact hΓ0) hOracle hEntry
  rw [hPropsEq] at hBase ⊢
  exact acceptAgrees_of_isSome_eq_ec
    (hEqPS p.properties
      (methodUsesCodePart (optimizeEcProgram p).methods p.properties
        (((optimizeEcProgram p).methods.filter (·.isPublic))[sel]'hSelO))
      codePart initialAnf hNo) hBase

/-- **9. Pass 4.25 (ConstantFold) + Pass 4.5 (EcOptimize) + Stateful Single-Method Soundness (`lowS`, Wave 84).** -/
theorem compileSafe_foldOn_ecOpt_compSim_stateful_acceptAgrees_lowS
    (p : ANFProgram) (m mOpt : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hFoldSafe : checkFoldPruneSafeB p = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune p) = true)
    (hVer : compSimStatefulLowSVerifiedB (optimizeEcProgram (foldConstantsAndPrune p)) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hPubOpt : (optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic) = [mOpt])
    (hSplit : splitStatefulBody mOpt.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (optimizeEcProgram (foldConstantsAndPrune p)) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (optimizeEcProgram (foldConstantsAndPrune p)) mOpt
      (methodUsesCodePart (optimizeEcProgram (foldConstantsAndPrune p)).methods
        (optimizeEcProgram (foldConstantsAndPrune p)).properties mOpt)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart (optimizeEcProgram (foldConstantsAndPrune p)).methods
          (optimizeEcProgram (foldConstantsAndPrune p)).properties mOpt)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold, hPubF, _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hFoldSafe hPub
  have hBase := compileSafe_ecOpt_compSim_stateful_acceptAgrees_lowS
    (foldConstantsAndPrune p) mFold mOpt Γ0 codePart bytes sp initialAnf initialStack
    hGL hNo hEcSafe hVer hPubF hPubOpt hSplit (by rw [hParamsEq]; exact hΓ0) hComp hOracle hEntry
  exact acceptAgrees_of_isSome_eq_ec
    (evalBindingsPS_foldConstantsAndPrune_isSome_eq p.properties
      (methodUsesCodePart (optimizeEcProgram (foldConstantsAndPrune p)).methods
        (optimizeEcProgram (foldConstantsAndPrune p)).properties mOpt)
      codePart p m mFold initialAnf hFoldSafe hMFold) hBase

/-- **10. Pass 4.25 (ConstantFold) + Pass 4.5 (EcOptimize) + Stateful Multi-Method Dispatch Soundness (`lowS`, Wave 84).** -/
theorem compileSafe_foldOn_ecOpt_compSim_statefulDispatch_acceptAgrees_lowS
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hNo : NoOpaque64State initialAnf)
    (hFoldSafe : checkFoldPruneSafeB p = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune p) = true)
    (hVer : compSimStatefulDispatchVerifiedB (optimizeEcProgram (foldConstantsAndPrune p)) = true)
    (hComp : Pipeline.compileSafe (optimizeEcProgram (foldConstantsAndPrune p)) = .ok bytes)
    (hSplit : splitStatefulBody
      (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'(by
        rw [optimizeEcProgram_public_length _ hGL hEcSafe, foldConstantsAndPrune_public_length p hFoldSafe]; exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (optimizeEcProgram (foldConstantsAndPrune p))
      (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'(by
        rw [optimizeEcProgram_public_length _ hGL hEcSafe, foldConstantsAndPrune_public_length p hFoldSafe]; exact hSel))
      (methodUsesCodePart (optimizeEcProgram (foldConstantsAndPrune p)).methods
        (optimizeEcProgram (foldConstantsAndPrune p)).properties
        (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'(by
          rw [optimizeEcProgram_public_length _ hGL hEcSafe, foldConstantsAndPrune_public_length p hFoldSafe]; exact hSel)))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart (optimizeEcProgram (foldConstantsAndPrune p)).methods
          (optimizeEcProgram (foldConstantsAndPrune p)).properties
          (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'(by
            rw [optimizeEcProgram_public_length _ hGL hEcSafe, foldConstantsAndPrune_public_length p hFoldSafe]; exact hSel)))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hFoldSafe]; exact hSel
  have hSelO : sel < ((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic)).length := by
    rw [optimizeEcProgram_public_length _ hGL hEcSafe]; exact hSelF
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hFoldSafe sel hSel
  let uc := methodUsesCodePart (optimizeEcProgram (foldConstantsAndPrune p)).methods
    (optimizeEcProgram (foldConstantsAndPrune p)).properties
    (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'hSelO)
  have hBase := compileSafe_ecOpt_compSim_statefulDispatch_acceptAgrees_lowS
    (foldConstantsAndPrune p) bytes sel hSelF Γ0 codePart sp initialAnf initialStack
    hGL hNo hEcSafe hVer hComp hSplit (by rw [hParamsEq]; exact hΓ0) hOracle hEntry
  have hFoldEq := evalBindingsPS_foldConstantsAndPrune_isSome_eq p.properties uc codePart
    p ((p.methods.filter (·.isPublic))[sel]'hSel)
    (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'hSelF)
    initialAnf hFoldSafe hMFold
  exact acceptAgrees_of_isSome_eq_ec hFoldEq hBase

/-! ### Zero-Axiom Audits (`#audit_axioms`) -/

#audit_axioms rule1_ecAdd_zeroRight
#audit_axioms rule2_ecAdd_zeroLeft
#audit_axioms rule7_ecNegate_involutive
#audit_axioms rule8_ecAdd_negRight
#audit_axioms rule8r_ecAdd_negLeft
#audit_axioms rule12_ecMul_G
#audit_axioms evalBindingsP_optimizeEcProgram_single_public
#audit_axioms evalBindingsP_optimizeEcProgram_public_getElem
#audit_axioms compileSafe_ecOpt_compSim_straightLine_acceptAgrees
#audit_axioms compileSafe_ecOpt_compSim_cf_acceptAgrees
#audit_axioms compileSafe_ecOpt_compSim_dispatch_acceptAgrees
#audit_axioms compileSafe_ecOpt_compSim_stateful_acceptAgrees_lowS
#audit_axioms compileSafe_ecOpt_compSim_statefulDispatch_acceptAgrees_lowS
#audit_axioms compileSafe_foldOn_ecOpt_compSim_straightLine_acceptAgrees
#audit_axioms compileSafe_foldOn_ecOpt_compSim_cf_acceptAgrees
#audit_axioms compileSafe_foldOn_ecOpt_compSim_dispatch_acceptAgrees
#audit_axioms compileSafe_foldOn_ecOpt_compSim_stateful_acceptAgrees_lowS
#audit_axioms compileSafe_foldOn_ecOpt_compSim_statefulDispatch_acceptAgrees_lowS

end EcOptimize
end RunarVerification.ANF
