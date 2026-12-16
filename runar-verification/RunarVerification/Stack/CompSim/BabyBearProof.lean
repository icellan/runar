import RunarVerification.Stack.BabyBear
import RunarVerification.Stack.CompSim.TrackerSim

/-!
# Compositional Simulation — BabyBear Prime-Field & Ext4 Builtins (`BabyBearProof`)

Zero-axiom, zero-`sorry`, zero-`native_decide` proof that all 12 BabyBear
codegen entry points in `RunarVerification.Stack.BabyBear`:
* `emitBBFieldAdd`, `emitBBFieldSub`, `emitBBFieldMul`, `emitBBFieldInv`
  (including the R-119 `[0, p)` canonical range checks on both success and
  `.assertFailed` error paths),
* `emitBBExt4Mul0..3`, `emitBBExt4Inv0..3`

simulate the concrete `ANF.Eval.Crypto.bbField*` / `bbExt4*` definitions
on every `StackState` and preserve `noFlatIfTokens = true`.

Also proves `bbFieldInvFast_eq_bbFieldInv`, connecting the 31-step executable
Fermat inverse directly to `ANF.Eval.Crypto.bbFieldInv` (and hence
`Crypto.Spec.bbInv`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace BabyBearProof

open RunarVerification.ANF.Eval (Value EvalError)
open RunarVerification.ANF.Eval.Crypto
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf runOpcode popN asNum? asInt? asBool?)
open RunarVerification.Stack.Ec (Tracker)
open RunarVerification.Stack.BabyBear
open RunarVerification.Stack.CompSim.TrackerSim

/-! ## 1. Field Arithmetic Algebra & `invLoopSpec` Equivalence -/

theorem fieldP_eq : BabyBear.fieldP = bbFieldPrime := rfl
theorem fieldW_eq : BabyBear.fieldW = bbFieldW := rfl

theorem fieldP_ne_zero : BabyBear.fieldP ≠ 0 := by decide

theorem bbFieldMod_eq_emod (a : Int) : bbFieldMod a = a % BabyBear.fieldP := by
  unfold bbFieldMod bbFieldPrime BabyBear.fieldP
  rw [Int.add_emod, Int.emod_self, Int.add_zero, Int.emod_emod, Int.emod_emod]

theorem bbFieldAdd_eq_emod (a b : Int) : bbFieldAdd a b = (a + b) % BabyBear.fieldP :=
  bbFieldMod_eq_emod (a + b)

theorem bbFieldSub_eq_emod (a b : Int) : bbFieldSub a b = (a - b) % BabyBear.fieldP :=
  bbFieldMod_eq_emod (a - b)

theorem bbFieldMul_eq_emod (a b : Int) : bbFieldMul a b = (a * b) % BabyBear.fieldP :=
  bbFieldMod_eq_emod (a * b)

theorem bbFieldMul_comm (a b : Int) : bbFieldMul a b = bbFieldMul b a := by
  simp only [bbFieldMul, Int.mul_comm]

theorem bbFieldMul_emod_left (a b : Int) :
    bbFieldMul (a % BabyBear.fieldP) b = bbFieldMul a b := by
  simp only [bbFieldMul_eq_emod]
  rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]

theorem bbFieldMul_emod_right (a b : Int) :
    bbFieldMul a (b % BabyBear.fieldP) = bbFieldMul a b := by
  simp only [bbFieldMul_eq_emod]
  rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]

/-- Symbolic specification matching `Stack.BabyBear.fieldInvLoop` step-for-step. -/
def invLoopSpec (steps : Nat) (acc a : Int) : Int :=
  match steps with
  | 0 => acc
  | k + 1 =>
      let acc1 := bbFieldMul acc acc
      let bitSet : Bool := ((BabyBear.fieldPMinus2 / (2 ^ k)) % 2) = 1
      let acc2 := if bitSet then bbFieldMul acc1 a else acc1
      invLoopSpec k acc2 a

private theorem invLoopSpec_emod_arg (steps : Nat) (acc a : Int) :
    invLoopSpec steps acc a = invLoopSpec steps acc (a % BabyBear.fieldP) := by
  induction steps generalizing acc with
  | zero => rfl
  | succ k ih =>
      simp only [invLoopSpec]
      split
      · rw [← bbFieldMul_emod_right]; exact ih _
      · exact ih _

private theorem invLoopSpec_succ_emod_acc (k : Nat) (acc a : Int) :
    invLoopSpec (k + 1) acc a = invLoopSpec (k + 1) (acc % BabyBear.fieldP) a := by
  simp only [invLoopSpec, bbFieldMul_emod_left, bbFieldMul_emod_right]

private theorem bitSet_eq_nat (k : Nat) :
    decide (((BabyBear.fieldPMinus2 / (2 ^ k)) % 2) = 1) =
    (((bbFieldPrime - 2).toNat / 2 ^ k) % 2 == 1) := by
  have hN : (bbFieldPrime - 2).toNat = 2013265919 := by decide
  have hP : BabyBear.fieldPMinus2 = Int.ofNat 2013265919 := rfl
  have hPow : ((2 : Int) ^ k) = Int.ofNat (2 ^ k) := by
    induction k with
    | zero => rfl
    | succ j ih =>
        rw [Int.pow_succ, Nat.pow_succ, ih]
        rfl
  rw [hN, hP, hPow]
  change decide (Int.ofNat (2013265919 / 2 ^ k % 2) = Int.ofNat 1) = _
  simp only [Int.ofNat.injEq]
  cases h : 2013265919 / 2 ^ k % 2 == 1 <;> simp_all

private theorem bbFieldPowFast_succ (fuel : Nat) (base : Int) (exp : Nat) :
    bbFieldPowFast (fuel + 1) base exp =
      if exp == 0 then 1
      else
        let half := bbFieldPowFast fuel base (exp / 2)
        let sq := bbFieldMul half half
        if exp % 2 == 1 then bbFieldMul sq base else sq := rfl

private theorem invLoopSpec_succ (k : Nat) (acc a : Int) :
    invLoopSpec (k + 1) acc a =
      let acc1 := bbFieldMul acc acc
      let bitSet : Bool := ((BabyBear.fieldPMinus2 / (2 ^ k)) % 2) = 1
      let acc2 := if bitSet then bbFieldMul acc1 a else acc1
      invLoopSpec k acc2 a := rfl

private theorem invLoopSpec_eq_powFast_aux (a : Int) :
    ∀ k : Nat, k ≤ 30 →
      invLoopSpec k (bbFieldPowFast (32 - k) (bbFieldMod a) ((bbFieldPrime - 2).toNat / 2 ^ k)) (bbFieldMod a) =
      bbFieldPowFast 32 (bbFieldMod a) (bbFieldPrime - 2).toNat
  | 0, _ => by simp [invLoopSpec]
  | k + 1, hk => by
      have hK30 : k ≤ 30 := by omega
      have hSub : 32 - k = (32 - (k + 1)) + 1 := by omega
      have hDivPos : (bbFieldPrime - 2).toNat / 2 ^ k ≠ 0 := by
        have hPowLe : 2 ^ k ≤ 2 ^ 29 := Nat.pow_le_pow_right (by omega) (by omega)
        have hGe : 2 ^ 29 ≤ (bbFieldPrime - 2).toNat := by decide
        exact Nat.ne_of_gt (Nat.div_pos (Nat.le_trans hPowLe hGe) (Nat.pow_pos (by omega)))
      have hDiv2 : ((bbFieldPrime - 2).toNat / 2 ^ k) / 2 = (bbFieldPrime - 2).toNat / 2 ^ (k + 1) := by
        rw [Nat.div_div_eq_div_mul, Nat.pow_succ]
      have hUnfold :
          bbFieldPowFast (32 - k) (bbFieldMod a) ((bbFieldPrime - 2).toNat / 2 ^ k) =
          let half := bbFieldPowFast (32 - (k + 1)) (bbFieldMod a) ((bbFieldPrime - 2).toNat / 2 ^ (k + 1))
          let sq := bbFieldMul half half
          if ((bbFieldPrime - 2).toNat / 2 ^ k) % 2 == 1 then bbFieldMul sq (bbFieldMod a) else sq := by
        have hBeq0 : ((bbFieldPrime - 2).toNat / 2 ^ k == 0) = false := beq_eq_false_iff_ne.mpr hDivPos
        rw [hSub, bbFieldPowFast_succ]
        simp only [hBeq0, Bool.false_eq_true, ↓reduceIte, hDiv2]
      have hStep :
          invLoopSpec (k + 1)
            (bbFieldPowFast (32 - (k + 1)) (bbFieldMod a) ((bbFieldPrime - 2).toNat / 2 ^ (k + 1)))
            (bbFieldMod a) =
          invLoopSpec k
            (bbFieldPowFast (32 - k) (bbFieldMod a) ((bbFieldPrime - 2).toNat / 2 ^ k))
            (bbFieldMod a) := by
        rw [hUnfold, invLoopSpec_succ, bitSet_eq_nat k]
      rw [hStep]
      exact invLoopSpec_eq_powFast_aux a k hK30

theorem invLoopSpec_30_eq (a : Int) :
    invLoopSpec 30 a a = bbFieldInvFast a := by
  rw [invLoopSpec_succ_emod_acc, invLoopSpec_emod_arg, ← bbFieldMod_eq_emod a]
  have hBase : bbFieldPowFast (32 - 30) (bbFieldMod a) ((bbFieldPrime - 2).toNat / 2 ^ 30) = bbFieldMod a := by
    have hE : (bbFieldPrime - 2).toNat / 2 ^ 30 = 1 := by decide
    have hF : (32 - 30 : Nat) = 1 + 1 := rfl
    rw [hE, hF, bbFieldPowFast_succ]
    have h0 : bbFieldPowFast 1 (bbFieldMod a) 0 = 1 := rfl
    have h1 : bbFieldMul 1 1 = 1 := by decide
    simp only [Nat.reduceDiv, Nat.reduceMod, h0, h1, beq_self_eq_true, ↓reduceIte,
      beq_iff_eq, Nat.one_ne_zero]
    simp only [bbFieldMul_eq_emod, Int.one_mul, bbFieldMod_eq_emod, Int.emod_emod]
  have hAux := invLoopSpec_eq_powFast_aux a 30 (Nat.le_refl 30)
  rw [hBase] at hAux
  exact hAux

/-- Link `bbFieldPowFast` to `bbFieldPowNat` for any fuel large enough (`exp < 2^fuel`). -/
theorem bbFieldPowNat_add (b : Int) (m n : Nat) :
    bbFieldPowNat b (m + n) = bbFieldMul (bbFieldPowNat b m) (bbFieldPowNat b n) := by
  induction m with
  | zero =>
      simp only [Nat.zero_add, bbFieldPowNat, bbFieldMul_eq_emod, Int.one_mul]
      cases n with
      | zero =>
          simp only [bbFieldPowNat]
          decide
      | succ n' =>
          simp only [bbFieldPowNat, bbFieldMul_eq_emod, Int.emod_emod]
  | succ m' ih =>
      rw [Nat.succ_add, bbFieldPowNat, bbFieldPowNat, ih]
      simp only [bbFieldMul_eq_emod]
      rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
      have hR : (b * bbFieldPowNat b m' % BabyBear.fieldP * bbFieldPowNat b n) % BabyBear.fieldP =
          (b * bbFieldPowNat b m' * bbFieldPowNat b n) % BabyBear.fieldP := by
        rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
      rw [hR, Int.mul_assoc]

theorem bbFieldPowFast_eq_powNat (b : Int) :
    ∀ (fuel exp : Nat), exp < 2 ^ fuel →
      bbFieldPowFast fuel b exp = bbFieldPowNat b exp
  | 0, exp, hLt => by
      have h0 : exp = 0 := by omega
      subst h0; rfl
  | fuel + 1, exp, hLt => by
      rw [bbFieldPowFast_succ]
      by_cases h0 : exp = 0
      · subst h0; simp [bbFieldPowNat]
      · have hBeq0 : (exp == 0) = false := beq_eq_false_iff_ne.mpr h0
        simp only [hBeq0, Bool.false_eq_true, ↓reduceIte]
        have hHalfLt : exp / 2 < 2 ^ fuel := by
          rw [Nat.pow_succ] at hLt; omega
        rw [bbFieldPowFast_eq_powNat b fuel (exp / 2) hHalfLt]
        rw [← bbFieldPowNat_add]
        by_cases hOdd : exp % 2 = 1
        · have hBeq1 : (exp % 2 == 1) = true := beq_iff_eq.mpr hOdd
          simp only [hBeq1, ↓reduceIte]
          have hExp : exp = (exp / 2 + exp / 2) + 1 := by omega
          have hStep : ∀ m : Nat, bbFieldPowNat b (m + 1) = bbFieldMul (bbFieldPowNat b m) b := by
            intro m
            have hOne : bbFieldPowNat b 1 = bbFieldMul b 1 := rfl
            rw [bbFieldPowNat_add, hOne]
            simp only [bbFieldMul_eq_emod, Int.mul_one]
            rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
          rw [← hStep (exp / 2 + exp / 2), ← hExp]
        · have hBeq1 : (exp % 2 == 1) = false := beq_eq_false_iff_ne.mpr hOdd
          simp only [hBeq1, Bool.false_eq_true, ↓reduceIte]
          have hExp : exp / 2 + exp / 2 = exp := by omega
          rw [hExp]

theorem bbFieldInvFast_eq_bbFieldInv (a : Int) :
    bbFieldInvFast a = bbFieldInv a :=
  bbFieldPowFast_eq_powNat (bbFieldMod a) 32 (bbFieldPrime - 2).toNat (by decide)

/-! ## 2. Prefix Append Helpers (for Error Propagation) -/

theorem ops_append_emit (t : Tracker) (op : StackOp) :
    (t.emit op).ops.toList = t.ops.toList ++ [op] := by
  simp [Tracker.emit, Array.toList_push]

theorem ops_append_roll (t : Tracker) (d : Nat) :
    ∃ suf, (t.roll d).ops.toList = t.ops.toList ++ suf := by
  cases d with
  | zero => exact ⟨[], by simp [Tracker.roll]⟩
  | succ d1 =>
      cases d1 with
      | zero => exact ⟨[.swap], by rw [Tracker.roll, tracker_swap_ops, ops_append_emit]⟩
      | succ d2 =>
          cases d2 with
          | zero => exact ⟨[.rot], by rw [Tracker.roll, tracker_rot_ops, ops_append_emit]⟩
          | succ k =>
              have hOps : (t.roll (k + 3)).ops = (t.emit (.roll (k + 3))).ops := by
                unfold Tracker.roll; dsimp only; split <;> rfl
              exact ⟨[.roll (k + 3)], by rw [hOps, ops_append_emit]⟩

theorem ops_append_pick (t : Tracker) (d : Nat) (n : String) :
    ∃ suf, (t.pick d n).ops.toList = t.ops.toList ++ suf := by
  cases d with
  | zero => exact ⟨[.dup], by simp [Tracker.pick, Tracker.dup, Tracker.emit]⟩
  | succ d1 =>
      cases d1 with
      | zero => exact ⟨[.over], by simp [Tracker.pick, Tracker.over, Tracker.emit]⟩
      | succ k => exact ⟨[.pickStruct (k + 2)], by simp [Tracker.pick, Tracker.emit]⟩

theorem ops_append_toTop (t : Tracker) (name : String) :
    ∃ suf, (t.toTop name).ops.toList = t.ops.toList ++ suf :=
  ops_append_roll t (t.findDepth name)

theorem ops_append_copyToTop (t : Tracker) (name newName : String) :
    ∃ suf, (t.copyToTop name newName).ops.toList = t.ops.toList ++ suf :=
  ops_append_pick t (t.findDepth name) newName

theorem ops_append_drop (t : Tracker) :
    ∃ suf, t.drop.ops.toList = t.ops.toList ++ suf :=
  ⟨[.drop], by simp [Tracker.drop, Tracker.emit]⟩

theorem ops_append_rename (t : Tracker) (n : String) :
    (t.rename n).ops.toList = t.ops.toList := by
  unfold Tracker.rename; dsimp only; split <;> rfl

theorem ops_append_rawBlock (t : Tracker) (k : Nat) (prod : Option String) (extras : List StackOp) :
    ∃ suf, (t.rawBlock k prod extras).ops.toList = t.ops.toList ++ suf :=
  ⟨extras, rawBlock_ops_toList t k prod extras⟩

theorem ops_append_trans {l1 l2 l3 : List StackOp}
    (h1 : ∃ s1, l2 = l1 ++ s1) (h2 : ∃ s2, l3 = l2 ++ s2) :
    ∃ s, l3 = l1 ++ s := by
  rcases h1 with ⟨s1, rfl⟩
  rcases h2 with ⟨s2, rfl⟩
  exact ⟨s1 ++ s2, by rw [List.append_assoc]⟩

theorem ops_append_fieldMod (t : Tracker) (a res : String) :
    ∃ suf, (fieldMod t a res).ops.toList = t.ops.toList ++ suf := by
  unfold fieldMod
  exact ops_append_trans (ops_append_toTop t a) (ops_append_rawBlock _ _ _ _)

theorem ops_append_fieldAdd (t : Tracker) (a b res : String) :
    ∃ suf, (fieldAdd t a b res).ops.toList = t.ops.toList ++ suf := by
  unfold fieldAdd
  exact ops_append_trans (ops_append_toTop t a) <|
    ops_append_trans (ops_append_toTop _ b) <|
    ops_append_trans (ops_append_rawBlock _ _ _ _) <|
    ops_append_trans (ops_append_toTop _ _) (ops_append_rawBlock _ _ _ _)

theorem ops_append_fieldSub (t : Tracker) (a b res : String) :
    ∃ suf, (fieldSub t a b res).ops.toList = t.ops.toList ++ suf := by
  unfold fieldSub
  exact ops_append_trans (ops_append_toTop t a) <|
    ops_append_trans (ops_append_toTop _ b) <|
    ops_append_trans (ops_append_rawBlock _ _ _ _) (ops_append_fieldMod _ _ _)

theorem ops_append_fieldMul (t : Tracker) (a b res : String) :
    ∃ suf, (fieldMul t a b res).ops.toList = t.ops.toList ++ suf := by
  unfold fieldMul
  exact ops_append_trans (ops_append_toTop t a) <|
    ops_append_trans (ops_append_toTop _ b) <|
    ops_append_trans (ops_append_rawBlock _ _ _ _) <|
    ops_append_trans (ops_append_toTop _ _) (ops_append_rawBlock _ _ _ _)

theorem ops_append_fieldSqr (t : Tracker) (a res : String) :
    ∃ suf, (fieldSqr t a res).ops.toList = t.ops.toList ++ suf := by
  unfold fieldSqr
  exact ops_append_trans (ops_append_copyToTop t a _) (ops_append_fieldMul _ _ _ _)

private theorem fieldInvLoop_succ (k : Nat) (t : Tracker) (aName : String) :
    fieldInvLoop (k + 1) t aName =
      let t := fieldSqr t "_inv_r" "_inv_r2"
      let t := t.rename "_inv_r"
      let bitSet : Bool := ((BabyBear.fieldPMinus2 / (2 ^ k)) % 2) = 1
      let t :=
        if bitSet then
          let t := t.copyToTop aName "_inv_a"
          let t := fieldMul t "_inv_r" "_inv_a" "_inv_m"
          t.rename "_inv_r"
        else t
      fieldInvLoop k t aName := rfl

theorem ops_append_fieldInvLoop : ∀ (steps : Nat) (t : Tracker) (aName : String),
    ∃ suf, (fieldInvLoop steps t aName).ops.toList = t.ops.toList ++ suf
  | 0, _, _ => ⟨[], by simp [fieldInvLoop]⟩
  | k + 1, t, aName => by
      rw [fieldInvLoop_succ]
      dsimp only
      have h1 : ∃ suf, ((fieldSqr t "_inv_r" "_inv_r2").rename "_inv_r").ops.toList = t.ops.toList ++ suf := by
        rw [ops_append_rename]; exact ops_append_fieldSqr t "_inv_r" "_inv_r2"
      split
      · have h2 : ∃ suf,
            ((fieldMul (((fieldSqr t "_inv_r" "_inv_r2").rename "_inv_r").copyToTop aName "_inv_a")
              "_inv_r" "_inv_a" "_inv_m").rename "_inv_r").ops.toList = t.ops.toList ++ suf := by
          rw [ops_append_rename]
          exact ops_append_trans h1 (ops_append_trans (ops_append_copyToTop _ _ _) (ops_append_fieldMul _ _ _ _))
        exact ops_append_trans h2 (ops_append_fieldInvLoop k _ aName)
      · exact ops_append_trans h1 (ops_append_fieldInvLoop k _ aName)

theorem ops_append_fieldInv (t : Tracker) (a res : String) :
    ∃ suf, (fieldInv t a res).ops.toList = t.ops.toList ++ suf := by
  unfold fieldInv
  rw [ops_append_rename]
  exact ops_append_trans (ops_append_copyToTop t a "_inv_r") <|
    ops_append_trans (ops_append_fieldInvLoop 30 _ a) <|
    ops_append_trans (ops_append_toTop _ a) <|
    ops_append_trans (ops_append_drop _) (ops_append_toTop _ "_inv_r")

theorem ops_append_emitCanonVerify (t : Tracker) (p : Int) : ∀ (ns : List String),
    ∃ suf, (emitCanonVerify t p ns).ops.toList = t.ops.toList ++ suf
  | [] => ⟨[], by simp [emitCanonVerify]⟩
  | n :: rest => by
      unfold emitCanonVerify
      exact ops_append_trans (ops_append_copyToTop t n "_cv") <|
        ops_append_trans (ops_append_rawBlock _ _ _ _) (ops_append_emitCanonVerify _ p rest)

theorem ops_append_pushInt (t : Tracker) (n : String) (v : Int) :
    ∃ suf, (t.pushInt n v).ops.toList = t.ops.toList ++ suf :=
  ⟨[.push (.bigint v)], by simp [Tracker.pushInt, Tracker.emit]⟩

theorem ops_append_fieldMulConst (t : Tracker) (a : String) (c : Int) (res : String) :
    ∃ suf, (fieldMulConst t a c res).ops.toList = t.ops.toList ++ suf := by
  unfold fieldMulConst
  exact ops_append_trans (ops_append_toTop t a) <|
    ops_append_trans (ops_append_rawBlock _ _ _ _) <|
    ops_append_trans (ops_append_toTop _ _) (ops_append_rawBlock _ _ _ _)

theorem ops_append_dropNames : ∀ (ns : List String) (t : Tracker),
    ∃ suf, (dropNames t ns).ops.toList = t.ops.toList ++ suf
  | [], _ => ⟨[], by simp [dropNames]⟩
  | n :: rest, t => by
      simp only [dropNames, List.foldl_cons]
      exact ops_append_trans (ops_append_toTop t n) <|
        ops_append_trans (ops_append_drop _) (ops_append_dropNames rest _)

theorem ops_append_ext4MulEpilogue (t : Tracker) :
    ∃ suf, (ext4MulEpilogue t).ops.toList = t.ops.toList ++ suf := by
  unfold ext4MulEpilogue
  dsimp only
  rw [ops_append_rename]
  exact ops_append_trans (ops_append_dropNames _ t) (ops_append_toTop _ "_r")

theorem ops_append_ext4InvEpilogue (t : Tracker) :
    ∃ suf, (ext4InvEpilogue t).ops.toList = t.ops.toList ++ suf := by
  unfold ext4InvEpilogue
  dsimp only
  rw [ops_append_rename]
  exact ops_append_trans (ops_append_dropNames _ t) (ops_append_toTop _ "_r")

theorem ops_append_ext4InvPrologue (t : Tracker) :
    ∃ suf, (ext4InvPrologue t).ops.toList = t.ops.toList ++ suf := by
  unfold ext4InvPrologue
  dsimp only
  exact ops_append_trans (ops_append_copyToTop t "a0" "_a0c") <|
    ops_append_trans (ops_append_fieldSqr _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_fieldSqr _ _ _) <|
    ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
    ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_fieldMul _ _ _ _) <|
    ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
    ops_append_trans (ops_append_fieldSub _ _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_fieldMul _ _ _ _) <|
    ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_fieldSqr _ _ _) <|
    ops_append_trans (ops_append_fieldSub _ _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_fieldSqr _ _ _) <|
    ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
    ops_append_trans (ops_append_fieldSub _ _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_fieldSqr _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_fieldSqr _ _ _) <|
    ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
    ops_append_trans (ops_append_fieldSub _ _ _ _) <|
    ops_append_trans (ops_append_fieldInv _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_fieldMul _ _ _ _) <|
    ops_append_trans (ops_append_copyToTop _ _ _) <|
    ops_append_trans (ops_append_pushInt _ _ _) <|
    ops_append_trans (ops_append_toTop _ _) <|
    ops_append_trans (ops_append_rawBlock _ _ _ _) <|
    ops_append_trans (ops_append_fieldMod _ _ _) <|
    ops_append_fieldMul _ _ _ _

/-! ## 3. Raw Micro-Block Execution Lemmas -/

private theorem bb_tmod_add_tmod_eq_emod (a m : Int) (hm : 0 < m) :
    Int.tmod (Int.tmod a m + m) m = a % m := by
  by_cases ha : 0 ≤ a
  · rw [Int.tmod_eq_emod_of_nonneg ha]
    have hGe : 0 ≤ a % m := Int.emod_nonneg a (by omega)
    rw [Int.tmod_eq_emod_of_nonneg (by omega), Int.add_emod_right, Int.emod_emod]
  · have hNeg : 0 ≤ -a := by omega
    have hT : a.tmod m = -((-a) % m) := by
      have := Int.neg_tmod (-a) m
      rw [Int.neg_neg] at this
      rw [this, Int.tmod_eq_emod_of_nonneg hNeg]
    rw [hT]
    have hLt : (-a) % m < m := Int.emod_lt_of_pos (-a) hm
    have hGe : 0 ≤ (-a) % m := Int.emod_nonneg (-a) (by omega)
    rw [Int.tmod_eq_emod_of_nonneg (by omega), Int.add_emod_right]
    have h1 := Int.emod_add_mul_ediv (-a) m
    by_cases hZ : (-a) % m = 0
    · rw [hZ] at h1 ⊢
      have hDiv : a % m = 0 := by
        have hEq : a = m * -((-a) / m) := by rw [Int.mul_neg]; omega
        rw [hEq, Int.mul_emod_right]
      simp [hDiv]
    · have hLhs : (-((-a) % m)) % m = m - (-a) % m := by
        rw [← Int.add_emod_right, show -((-a) % m) + m = m - (-a) % m by omega,
            Int.emod_eq_of_lt (by omega) (by omega)]
      have hRhs : a % m = m - (-a) % m := by
        have hEq : a = m * (-((-a) / m) - 1) + (m - (-a) % m) := by
          rw [Int.mul_sub, Int.mul_neg, Int.mul_one]; omega
        calc a % m = (m * (-((-a) / m) - 1) + (m - (-a) % m)) % m := congrArg (· % m) hEq
          _ = (m - (-a) % m) % m := Int.mul_add_emod_self_left _ _ _
          _ = m - (-a) % m := Int.emod_eq_of_lt (by omega) (by omega)
      rw [hLhs, hRhs]

private theorem int_mul_self_nonneg (a : Int) : 0 ≤ a * a := by
  by_cases h : 0 ≤ a
  · exact Int.mul_nonneg h h
  · have hN : 0 ≤ -a := by omega
    simpa [Int.neg_mul_neg] using Int.mul_nonneg hN hN

private theorem bbFieldMod_nonneg (x : Int) : 0 ≤ bbFieldMod x := by
  unfold bbFieldMod; exact Int.emod_nonneg _ (by decide)

private theorem bbFieldAdd_nonneg (a b : Int) : 0 ≤ bbFieldAdd a b := bbFieldMod_nonneg _
private theorem bbFieldSub_nonneg (a b : Int) : 0 ≤ bbFieldSub a b := bbFieldMod_nonneg _
private theorem bbFieldMul_nonneg (a b : Int) : 0 ≤ bbFieldMul a b := bbFieldMod_nonneg _

private theorem invLoopSpec_nonneg : ∀ (k : Nat) (acc a : Int),
    0 ≤ acc → 0 ≤ invLoopSpec k acc a
  | 0, _, _, h => h
  | k + 1, acc, a, _ => by
      unfold invLoopSpec; dsimp only
      split
      · exact invLoopSpec_nonneg k _ a (bbFieldMul_nonneg _ _)
      · exact invLoopSpec_nonneg k _ a (bbFieldMul_nonneg _ _)

private theorem bbFieldInvFast_nonneg (a : Int) : 0 ≤ bbFieldInvFast a := by
  rw [← invLoopSpec_30_eq]
  unfold invLoopSpec; dsimp only
  split
  · exact invLoopSpec_nonneg 29 _ a (bbFieldMul_nonneg _ _)
  · exact invLoopSpec_nonneg 29 _ a (bbFieldMul_nonneg _ _)

private theorem bbExt4InvNorms_fst_nonneg (a0 a1 a2 a3 : Int) :
    0 ≤ (bbExt4InvNorms a0 a1 a2 a3).1 := by
  unfold bbExt4InvNorms; exact bbFieldMul_nonneg _ _

private theorem bbExt4InvNorms_snd_nonneg (a0 a1 a2 a3 : Int) :
    0 ≤ (bbExt4InvNorms a0 a1 a2 a3).2 := by
  unfold bbExt4InvNorms; exact bbFieldMul_nonneg _ _

macro "bb_nn" : tactic =>
  `(tactic| first
    | omega
    | decide
    | apply bbFieldMod_nonneg
    | apply bbFieldAdd_nonneg
    | apply bbFieldSub_nonneg
    | apply bbFieldMul_nonneg
    | apply bbFieldInvFast_nonneg
    | apply bbExt4InvNorms_fst_nonneg
    | apply bbExt4InvNorms_snd_nonneg)

private theorem runOps_push_mod (s0 : StackState) (x : Int) (rest : List Value)
    (hx : 0 ≤ x) :
    runOps [.push (.bigint BabyBear.fieldP), .opcode "OP_MOD"]
      { s0 with stack := .vBigint x :: rest } =
    .ok { s0 with stack := .vBigint (x % BabyBear.fieldP) :: rest } := by
  simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asNum?, asInt?,
        fieldP_ne_zero, Int.tmod_eq_emod_of_nonneg hx]

private theorem runOps_fieldMod_raw (s0 : StackState) (x : Int) (rest : List Value) :
    runOps
      [ .push (.bigint BabyBear.fieldP), .opcode "OP_MOD"
      , .push (.bigint BabyBear.fieldP), .opcode "OP_ADD"
      , .push (.bigint BabyBear.fieldP), .opcode "OP_MOD" ]
      { s0 with stack := .vBigint x :: rest } =
    .ok { s0 with stack := .vBigint (bbFieldMod x) :: rest } := by
  have hPPos : 0 < bbFieldPrime := by decide
  have hP : bbFieldPrime ≠ 0 := by decide
  simp [runOps, stepNonIf, runOpcode, Stack.Eval.liftIntBinNum, popN,
    StackState.pop?, StackState.push, asNum?, asInt?, hP, bbFieldMod, fieldP_eq,
    bb_tmod_add_tmod_eq_emod x bbFieldPrime hPPos]

private theorem runOps_add_raw (s0 : StackState) (a b : Int) (rest : List Value) :
    runOps [.opcode "OP_ADD"]
      { s0 with stack := .vBigint b :: .vBigint a :: rest } =
    .ok { s0 with stack := .vBigint (a + b) :: rest } := by
  simp [runOps, stepNonIf, runOpcode, Stack.Eval.liftIntBinNum, popN,
    StackState.pop?, StackState.push, asNum?, asInt?]

private theorem runOps_sub_raw (s0 : StackState) (a b : Int) (rest : List Value) :
    runOps [.opcode "OP_SUB"]
      { s0 with stack := .vBigint b :: .vBigint a :: rest } =
    .ok { s0 with stack := .vBigint (a - b) :: rest } := by
  simp [runOps, stepNonIf, runOpcode, Stack.Eval.liftIntBinNum, popN,
    StackState.pop?, StackState.push, asNum?, asInt?]

private theorem runOps_mul_raw (s0 : StackState) (a b : Int) (rest : List Value) :
    runOps [.opcode "OP_MUL"]
      { s0 with stack := .vBigint b :: .vBigint a :: rest } =
    .ok { s0 with stack := .vBigint (a * b) :: rest } := by
  simp [runOps, stepNonIf, runOpcode, Stack.Eval.liftIntBinNum, popN,
    StackState.pop?, StackState.push, asNum?, asInt?]

private theorem runOps_mulConst_raw (s0 : StackState) (a c : Int) (rest : List Value) :
    runOps [.push (.bigint c), .opcode "OP_MUL"]
      { s0 with stack := .vBigint a :: rest } =
    .ok { s0 with stack := .vBigint (a * c) :: rest } := by
  simp [runOps, stepNonIf, runOpcode, Stack.Eval.liftIntBinNum, popN,
    StackState.pop?, StackState.push, asNum?, asInt?]

private theorem runOps_canonCheck_ok (s0 : StackState) (v p : Int) (rest : List Value)
    (hRange : 0 ≤ v ∧ v < p) :
    runOps [.push (.bigint 0), .push (.bigint p), .opcode "OP_WITHIN", .opcode "OP_VERIFY"]
      { s0 with stack := .vBigint v :: rest } =
    .ok { s0 with stack := rest } := by
  simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, asBool?, hRange]

private theorem runOps_canonCheck_err (s0 : StackState) (v p : Int) (rest : List Value)
    (hOut : ¬ (0 ≤ v ∧ v < p)) :
    runOps [.push (.bigint 0), .push (.bigint p), .opcode "OP_WITHIN", .opcode "OP_VERIFY"]
      { s0 with stack := .vBigint v :: rest } =
    .error .assertFailed := by
  simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, asBool?, hOut]

/-! ## 4. Compositional `TrackerRun` Lemmas for `Stack.BabyBear` Helpers -/

theorem trackerRun_fieldMod (aName res : String) {t : Tracker} {s0 : StackState}
    {vals rest : List Value} {da : Nat} {a : Int}
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hG : vals[da]? = some (.vBigint a)) :
    TrackerRun (fieldMod t aName res) s0 (.vBigint (bbFieldMod a) :: vals.eraseIdx da) rest ∧
    (fieldMod t aName res).nm.toList.reverse = some res :: t.nm.toList.reverse.eraseIdx da := by
  unfold fieldMod
  obtain ⟨hTop, hNmTop⟩ := trackerRun_toTop hRun hF hG
  have hSzTop : (t.toTop aName).nm.size = (vals.eraseIdx da).length.succ := by
    have := hTop.1; simp at this ⊢; omega
  refine ⟨?_, ?_⟩
  · apply trackerRun_rawBlock hTop
    · simp [hSzTop]; omega
    · exact runOps_fieldMod_raw s0 a (vals.eraseIdx da ++ rest)
  · rw [rawBlock_nm_reverse, hNmTop]
    rfl

theorem trackerRun_fieldAdd (aName bName res : String) {t : Tracker} {s0 : StackState}
    {vals rest : List Value} {da db : Nat} {a b : Int}
    (hNe : aName ≠ bName)
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (vals.eraseIdx da)[db]? = some (.vBigint b))
    (hSum : 0 ≤ a + b := by apply Int.add_nonneg <;> bb_nn) :
    TrackerRun (fieldAdd t aName bName res) s0
      (.vBigint (bbFieldAdd a b) :: (vals.eraseIdx da).eraseIdx db) rest ∧
    (fieldAdd t aName bName res).nm.toList.reverse =
      some res :: (t.nm.toList.reverse.eraseIdx da).eraseIdx db := by
  unfold fieldAdd
  obtain ⟨hTopA, hNmA⟩ := trackerRun_toTop hRun hFa hGa
  have hFb' : Tracker.findDepthAux bName (t.toTop aName).nm.toList.reverse = some (db + 1) := by
    rw [hNmA, findDepthAux_cons_ne _ (fun h => hNe (Option.some.inj h)), hFb]; rfl
  have hGb' : (.vBigint a :: vals.eraseIdx da)[db + 1]? = some (.vBigint b) := by
    simpa using hGb
  obtain ⟨hTopB, hNmB⟩ := trackerRun_toTop hTopA hFb' hGb'
  rw [hNmA] at hNmB
  simp only [List.eraseIdx_cons_succ] at hTopB hNmB
  have hAddRun : TrackerRun
      (((t.toTop aName).toTop bName).rawBlock 2 (some "_bb_add") [.opcode "OP_ADD"]) s0
      (.vBigint (a + b) :: (vals.eraseIdx da).eraseIdx db) rest := by
    apply trackerRun_rawBlock hTopB
    · have := hTopB.1; simp at this ⊢; omega
    · exact runOps_add_raw s0 a b ((vals.eraseIdx da).eraseIdx db ++ rest)
  have hAddNm :
      (((t.toTop aName).toTop bName).rawBlock 2 (some "_bb_add") [.opcode "OP_ADD"]).nm.toList.reverse =
      some "_bb_add" :: (t.nm.toList.reverse.eraseIdx da).eraseIdx db := by
    rw [rawBlock_nm_reverse, hNmB]; rfl
  obtain ⟨hTopAdd, hNmAdd⟩ := trackerRun_toTop hAddRun
    (by rw [hAddNm, findDepthAux_cons_eq]) (by rfl)
  rw [hAddNm] at hNmAdd
  simp only [List.eraseIdx_zero, List.tail_cons] at hTopAdd hNmAdd
  refine ⟨?_, ?_⟩
  · apply trackerRun_rawBlock hTopAdd
    · have := hTopAdd.1; simp at this ⊢; omega
    · rw [bbFieldAdd_eq_emod]
      exact runOps_push_mod s0 (a + b) ((vals.eraseIdx da).eraseIdx db ++ rest) hSum
  · rw [rawBlock_nm_reverse, hNmAdd]; rfl

theorem trackerRun_fieldSub (aName bName res : String) {t : Tracker} {s0 : StackState}
    {vals rest : List Value} {da db : Nat} {a b : Int}
    (hNe : aName ≠ bName)
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (vals.eraseIdx da)[db]? = some (.vBigint b)) :
    TrackerRun (fieldSub t aName bName res) s0
      (.vBigint (bbFieldSub a b) :: (vals.eraseIdx da).eraseIdx db) rest ∧
    (fieldSub t aName bName res).nm.toList.reverse =
      some res :: (t.nm.toList.reverse.eraseIdx da).eraseIdx db := by
  unfold fieldSub
  obtain ⟨hTopA, hNmA⟩ := trackerRun_toTop hRun hFa hGa
  have hFb' : Tracker.findDepthAux bName (t.toTop aName).nm.toList.reverse = some (db + 1) := by
    rw [hNmA, findDepthAux_cons_ne _ (fun h => hNe (Option.some.inj h)), hFb]; rfl
  have hGb' : (.vBigint a :: vals.eraseIdx da)[db + 1]? = some (.vBigint b) := by
    simpa using hGb
  obtain ⟨hTopB, hNmB⟩ := trackerRun_toTop hTopA hFb' hGb'
  rw [hNmA] at hNmB
  simp only [List.eraseIdx_cons_succ] at hTopB hNmB
  have hSubRun : TrackerRun
      (((t.toTop aName).toTop bName).rawBlock 2 (some "_bb_diff") [.opcode "OP_SUB"]) s0
      (.vBigint (a - b) :: (vals.eraseIdx da).eraseIdx db) rest := by
    apply trackerRun_rawBlock hTopB
    · have := hTopB.1; simp at this ⊢; omega
    · exact runOps_sub_raw s0 a b ((vals.eraseIdx da).eraseIdx db ++ rest)
  have hSubNm :
      (((t.toTop aName).toTop bName).rawBlock 2 (some "_bb_diff") [.opcode "OP_SUB"]).nm.toList.reverse =
      some "_bb_diff" :: (t.nm.toList.reverse.eraseIdx da).eraseIdx db := by
    rw [rawBlock_nm_reverse, hNmB]; rfl
  obtain ⟨hModRun, hModNm⟩ := trackerRun_fieldMod "_bb_diff" res hSubRun
    (by rw [hSubNm, findDepthAux_cons_eq]) (by rfl)
  rw [hSubNm] at hModNm
  simp only [List.eraseIdx_zero, List.tail_cons] at hModRun hModNm
  exact ⟨hModRun, hModNm⟩

theorem trackerRun_fieldMul (aName bName res : String) {t : Tracker} {s0 : StackState}
    {vals rest : List Value} {da db : Nat} {a b : Int}
    (hNe : aName ≠ bName)
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (vals.eraseIdx da)[db]? = some (.vBigint b))
    (hProd : 0 ≤ a * b := by apply Int.mul_nonneg <;> bb_nn) :
    TrackerRun (fieldMul t aName bName res) s0
      (.vBigint (bbFieldMul a b) :: (vals.eraseIdx da).eraseIdx db) rest ∧
    (fieldMul t aName bName res).nm.toList.reverse =
      some res :: (t.nm.toList.reverse.eraseIdx da).eraseIdx db := by
  unfold fieldMul
  obtain ⟨hTopA, hNmA⟩ := trackerRun_toTop hRun hFa hGa
  have hFb' : Tracker.findDepthAux bName (t.toTop aName).nm.toList.reverse = some (db + 1) := by
    rw [hNmA, findDepthAux_cons_ne _ (fun h => hNe (Option.some.inj h)), hFb]; rfl
  have hGb' : (.vBigint a :: vals.eraseIdx da)[db + 1]? = some (.vBigint b) := by
    simpa using hGb
  obtain ⟨hTopB, hNmB⟩ := trackerRun_toTop hTopA hFb' hGb'
  rw [hNmA] at hNmB
  simp only [List.eraseIdx_cons_succ] at hTopB hNmB
  have hMulRun : TrackerRun
      (((t.toTop aName).toTop bName).rawBlock 2 (some "_bb_prod") [.opcode "OP_MUL"]) s0
      (.vBigint (a * b) :: (vals.eraseIdx da).eraseIdx db) rest := by
    apply trackerRun_rawBlock hTopB
    · have := hTopB.1; simp at this ⊢; omega
    · exact runOps_mul_raw s0 a b ((vals.eraseIdx da).eraseIdx db ++ rest)
  have hMulNm :
      (((t.toTop aName).toTop bName).rawBlock 2 (some "_bb_prod") [.opcode "OP_MUL"]).nm.toList.reverse =
      some "_bb_prod" :: (t.nm.toList.reverse.eraseIdx da).eraseIdx db := by
    rw [rawBlock_nm_reverse, hNmB]; rfl
  obtain ⟨hTopMul, hNmMul⟩ := trackerRun_toTop hMulRun
    (by rw [hMulNm, findDepthAux_cons_eq]) (by rfl)
  rw [hMulNm] at hNmMul
  simp only [List.eraseIdx_zero, List.tail_cons] at hTopMul hNmMul
  refine ⟨?_, ?_⟩
  · apply trackerRun_rawBlock hTopMul
    · have := hTopMul.1; simp at this ⊢; omega
    · rw [bbFieldMul_eq_emod]
      exact runOps_push_mod s0 (a * b) ((vals.eraseIdx da).eraseIdx db ++ rest) hProd
  · rw [rawBlock_nm_reverse, hNmMul]; rfl

theorem trackerRun_fieldSqr (aName res : String) {t : Tracker} {s0 : StackState}
    {vals rest : List Value} {da : Nat} {a : Int}
    (hNe : aName ≠ "_bb_sqr_copy")
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a)) :
    TrackerRun (fieldSqr t aName res) s0
      (.vBigint (bbFieldMul a a) :: vals.eraseIdx da) rest ∧
    (fieldSqr t aName res).nm.toList.reverse =
      some res :: t.nm.toList.reverse.eraseIdx da := by
  unfold fieldSqr
  have hLk : lookupSlot t.nm.toList.reverse vals aName = some (.vBigint a) := by
    simp [lookupSlot, hFa, hGa]
  obtain ⟨hCopy, hNmCopy⟩ := trackerRun_copyToTop (name := aName) (newName := "_bb_sqr_copy") hRun hLk
  have hFa' : Tracker.findDepthAux aName (t.copyToTop aName "_bb_sqr_copy").nm.toList.reverse = some (da + 1) := by
    rw [hNmCopy, findDepthAux_cons_ne _ (fun h => hNe (Option.some.inj h).symm), hFa]; rfl
  have hGa' : (.vBigint a :: vals)[da + 1]? = some (.vBigint a) := by simpa using hGa
  have hFb' : Tracker.findDepthAux "_bb_sqr_copy"
      ((t.copyToTop aName "_bb_sqr_copy").nm.toList.reverse.eraseIdx (da + 1)) = some 0 := by
    rw [hNmCopy, List.eraseIdx_cons_succ, findDepthAux_cons_eq]
  have hGb' : ((.vBigint a :: vals).eraseIdx (da + 1))[0]? = some (.vBigint a) := by simp
  obtain ⟨hMul, hNmMul⟩ := trackerRun_fieldMul aName "_bb_sqr_copy" res hNe hCopy hFa' hGa' hFb' hGb'
    (int_mul_self_nonneg a)
  rw [hNmCopy] at hNmMul
  simpa only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] using And.intro hMul hNmMul

theorem trackerRun_fieldMulConst (aName : String) (c : Int) (res : String) {t : Tracker}
    {s0 : StackState} {vals rest : List Value} {da : Nat} {a : Int}
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hProd : 0 ≤ a * c := by apply Int.mul_nonneg <;> bb_nn) :
    TrackerRun (fieldMulConst t aName c res) s0
      (.vBigint (bbFieldMul a c) :: vals.eraseIdx da) rest ∧
    (fieldMulConst t aName c res).nm.toList.reverse =
      some res :: t.nm.toList.reverse.eraseIdx da := by
  unfold fieldMulConst
  obtain ⟨hTopA, hNmA⟩ := trackerRun_toTop hRun hFa hGa
  have hMcRun : TrackerRun
      ((t.toTop aName).rawBlock 1 (some "_bb_mc") [.push (.bigint c), .opcode "OP_MUL"]) s0
      (.vBigint (a * c) :: vals.eraseIdx da) rest := by
    apply trackerRun_rawBlock hTopA
    · have := hTopA.1; simp at this ⊢; omega
    · exact runOps_mulConst_raw s0 a c (vals.eraseIdx da ++ rest)
  have hMcNm :
      ((t.toTop aName).rawBlock 1 (some "_bb_mc") [.push (.bigint c), .opcode "OP_MUL"]).nm.toList.reverse =
      some "_bb_mc" :: t.nm.toList.reverse.eraseIdx da := by
    rw [rawBlock_nm_reverse, hNmA]; rfl
  obtain ⟨hTopMc, hNmMc⟩ := trackerRun_toTop hMcRun
    (by rw [hMcNm, findDepthAux_cons_eq]) (by rfl)
  rw [hMcNm] at hNmMc
  simp only [List.eraseIdx_zero, List.tail_cons] at hTopMc hNmMc
  refine ⟨?_, ?_⟩
  · apply trackerRun_rawBlock hTopMc
    · have := hTopMc.1; simp at this ⊢; omega
    · rw [bbFieldMul_eq_emod]
      exact runOps_push_mod s0 (a * c) (vals.eraseIdx da ++ rest) hProd
  · rw [rawBlock_nm_reverse, hNmMc]; rfl

theorem tracker_nm_rename_cons {t : Tracker} {x : Option String} {xs : List (Option String)}
    (hNm : t.nm.toList.reverse = x :: xs) (n : String) :
    (t.rename n).nm.toList.reverse = some n :: xs := by
  have hPos : 0 < t.nm.size := by
    have := congrArg List.length hNm; simp at this; omega
  unfold Tracker.rename
  simp only [hPos, ↓reduceIte, toList_reverse_set!_top t.nm (some n) hPos, hNm, List.tail_cons]

theorem trackerRun_fieldInvLoop :
    ∀ (steps : Nat) (t : Tracker) (s0 : StackState) (acc a : Int)
      (vs rest : List Value) (nms : List (Option String)) (aName : String),
      0 ≤ a →
      aName ≠ "_inv_r" →
      TrackerRun t s0 (.vBigint acc :: vs) rest →
      t.nm.toList.reverse = some "_inv_r" :: nms →
      lookupSlot nms vs aName = some (.vBigint a) →
      TrackerRun (fieldInvLoop steps t aName) s0 (.vBigint (invLoopSpec steps acc a) :: vs) rest ∧
      (fieldInvLoop steps t aName).nm.toList.reverse = some "_inv_r" :: nms
  | 0, t, _, _, _, _, _, _, _, _, _, hRun, hNm, _ => ⟨hRun, hNm⟩
  | k + 1, t, s0, acc, a, vs, rest, nms, aName, ha, hNeR, hRun, hNm, hLkA => by
      unfold fieldInvLoop invLoopSpec
      obtain ⟨hSqrRun, hSqrNm⟩ := trackerRun_fieldSqr "_inv_r" "_inv_r2"
        (by decide) hRun (by rw [hNm, findDepthAux_cons_eq]) (by rfl)
      rw [hNm] at hSqrNm
      simp only [List.eraseIdx_zero, List.tail_cons] at hSqrRun hSqrNm
      have hRen1Run := trackerRun_rename "_inv_r" hSqrRun
      have hRen1Nm := tracker_nm_rename_cons hSqrNm "_inv_r"
      dsimp only
      split
      · have hLk1 : lookupSlot ((fieldSqr t "_inv_r" "_inv_r2").rename "_inv_r").nm.toList.reverse
            (.vBigint (bbFieldMul acc acc) :: vs) aName = some (.vBigint a) := by
          rw [hRen1Nm, lookupSlot_cons_ne _ _ _ (fun h => hNeR (Option.some.inj h).symm)]
          exact hLkA
        obtain ⟨hCopyRun, hCopyNm⟩ := trackerRun_copyToTop (name := aName) (newName := "_inv_a") hRen1Run hLk1
        rw [hRen1Nm] at hCopyNm
        obtain ⟨hMulRun, hMulNm⟩ := trackerRun_fieldMul "_inv_r" "_inv_a" "_inv_m" (by decide) hCopyRun
          (by rw [hCopyNm, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl)
          (by rfl)
          (by rw [hCopyNm, List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons, findDepthAux_cons_eq])
          (by rfl)
        rw [hCopyNm] at hMulNm
        simp only [List.eraseIdx_cons_succ, List.eraseIdx_zero, List.tail_cons] at hMulRun hMulNm
        have hRen2Run := trackerRun_rename "_inv_r" hMulRun
        have hRen2Nm := tracker_nm_rename_cons hMulNm "_inv_r"
        exact trackerRun_fieldInvLoop k _ s0 (bbFieldMul (bbFieldMul acc acc) a) a vs rest nms aName
          ha hNeR hRen2Run hRen2Nm hLkA
      · exact trackerRun_fieldInvLoop k _ s0 (bbFieldMul acc acc) a vs rest nms aName
          ha hNeR hRen1Run hRen1Nm hLkA

theorem trackerRun_fieldInv (aName res : String) {t : Tracker} {s0 : StackState}
    {vals rest : List Value} {da : Nat} {a : Int}
    (hNeR : aName ≠ "_inv_r")
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (ha : 0 ≤ a := by bb_nn) :
    TrackerRun (fieldInv t aName res) s0
      (.vBigint (bbFieldInvFast a) :: vals.eraseIdx da) rest ∧
    (fieldInv t aName res).nm.toList.reverse =
      some res :: t.nm.toList.reverse.eraseIdx da := by
  unfold fieldInv
  have hLkA : lookupSlot t.nm.toList.reverse vals aName = some (.vBigint a) := by
    simp [lookupSlot, hFa, hGa]
  obtain ⟨hCopyRun, hCopyNm⟩ := trackerRun_copyToTop (name := aName) (newName := "_inv_r") hRun hLkA
  obtain ⟨hLoopRun, hLoopNm⟩ :=
    trackerRun_fieldInvLoop 30 _ s0 a a vals rest t.nm.toList.reverse aName ha hNeR hCopyRun hCopyNm hLkA
  rw [invLoopSpec_30_eq] at hLoopRun
  have hFa' : Tracker.findDepthAux aName
      (fieldInvLoop 30 (t.copyToTop aName "_inv_r") aName).nm.toList.reverse = some (da + 1) := by
    rw [hLoopNm, findDepthAux_cons_ne _ (fun h => hNeR (Option.some.inj h).symm), hFa]; rfl
  have hGa' : (.vBigint (bbFieldInvFast a) :: vals)[da + 1]? = some (.vBigint a) := by
    simpa using hGa
  obtain ⟨hTopA, hNmTopA⟩ := trackerRun_toTop hLoopRun hFa' hGa'
  rw [hLoopNm] at hNmTopA
  simp only [List.eraseIdx_cons_succ] at hTopA hNmTopA
  have hDropRun := trackerRun_drop hTopA
  have hDropNm :
      ((fieldInvLoop 30 (t.copyToTop aName "_inv_r") aName).toTop aName).drop.nm.toList.reverse =
      some "_inv_r" :: t.nm.toList.reverse.eraseIdx da := by
    simp only [Tracker.drop, Tracker.emit]
    rw [toList_reverse_pop, hNmTopA]; rfl
  obtain ⟨hTopR, hNmTopR⟩ := trackerRun_toTop hDropRun
    (by rw [hDropNm, findDepthAux_cons_eq]) (by rfl)
  rw [hDropNm] at hNmTopR
  simp only [List.eraseIdx_zero, List.tail_cons] at hTopR hNmTopR
  exact ⟨trackerRun_rename res hTopR, tracker_nm_rename_cons hNmTopR res⟩

/-! ## 5. `emitCanonVerify` (Success & Error Paths) -/

theorem trackerRun_emitCanonVerify_ok (p : Int) :
    ∀ (names : List String) (t : Tracker) (s0 : StackState) (vals rest : List Value),
      TrackerRun t s0 vals rest →
      (∀ n ∈ names, ∃ v : Int, lookupSlot t.nm.toList.reverse vals n = some (.vBigint v) ∧ 0 ≤ v ∧ v < p) →
      TrackerRun (emitCanonVerify t p names) s0 vals rest ∧
      (emitCanonVerify t p names).nm.toList.reverse = t.nm.toList.reverse
  | [], t, _, _, _, hRun, _ => ⟨hRun, rfl⟩
  | n :: ns, t, s0, vals, rest, hRun, hAll => by
      unfold emitCanonVerify
      obtain ⟨v, hLk, hRange⟩ := hAll n List.mem_cons_self
      obtain ⟨hCopyRun, hCopyNm⟩ := trackerRun_copyToTop (name := n) (newName := "_cv") hRun hLk
      have hBlkRun : TrackerRun
          ((t.copyToTop n "_cv").rawBlock 1 none
            [.push (.bigint 0), .push (.bigint p), .opcode "OP_WITHIN", .opcode "OP_VERIFY"])
          s0 vals rest := by
        apply trackerRun_rawBlock hCopyRun
        · have := hCopyRun.1; simp at this ⊢; omega
        · exact runOps_canonCheck_ok s0 v p (vals ++ rest) hRange
      have hBlkNm :
          ((t.copyToTop n "_cv").rawBlock 1 none
            [.push (.bigint 0), .push (.bigint p), .opcode "OP_WITHIN", .opcode "OP_VERIFY"]).nm.toList.reverse =
          t.nm.toList.reverse := by
        rw [rawBlock_nm_reverse, hCopyNm]; rfl
      obtain ⟨hRecRun, hRecNm⟩ := trackerRun_emitCanonVerify_ok p ns _ s0 vals rest hBlkRun
        (by
          intro m hm
          rw [hBlkNm]
          exact hAll m (List.mem_cons_of_mem n hm))
      rw [hBlkNm] at hRecNm
      exact ⟨hRecRun, hRecNm⟩

theorem runOps_emitCanonVerify_err_head {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {p v : Int} {n : String} {ns : List String}
    (hRun : TrackerRun t s0 vals rest)
    (hLk : lookupSlot t.nm.toList.reverse vals n = some (.vBigint v))
    (hOut : ¬ (0 ≤ v ∧ v < p)) :
    runOps (emitCanonVerify t p (n :: ns)).ops.toList s0 = .error .assertFailed := by
  unfold emitCanonVerify
  obtain ⟨hCopyRun, _⟩ := trackerRun_copyToTop (name := n) (newName := "_cv") hRun hLk
  obtain ⟨suf, hSuf⟩ := ops_append_emitCanonVerify
    ((t.copyToTop n "_cv").rawBlock 1 none
      [.push (.bigint 0), .push (.bigint p), .opcode "OP_WITHIN", .opcode "OP_VERIFY"]) p ns
  rw [hSuf, Stack.Eval.runOps_append, rawBlock_ops_toList, Stack.Eval.runOps_append, hCopyRun.2]
  simp only [List.cons_append]
  rw [runOps_canonCheck_err s0 v p (vals ++ rest) hOut]

theorem runOps_emitCanonVerify_err (p : Int) :
    ∀ (names : List String) (t : Tracker) (s0 : StackState) (vals rest : List Value),
      TrackerRun t s0 vals rest →
      (∀ n ∈ names, ∃ v : Int, lookupSlot t.nm.toList.reverse vals n = some (.vBigint v)) →
      ¬ (∀ n ∈ names, ∃ v : Int, lookupSlot t.nm.toList.reverse vals n = some (.vBigint v) ∧ 0 ≤ v ∧ v < p) →
      runOps (emitCanonVerify t p names).ops.toList s0 = .error .assertFailed
  | [], _, _, _, _, _, _, hNotAll =>
      False.elim (hNotAll (fun _ h => nomatch h))
  | n :: ns, t, s0, vals, rest, hRun, hPres, hNotAll => by
      obtain ⟨v, hLk⟩ := hPres n List.mem_cons_self
      by_cases hIn : 0 ≤ v ∧ v < p
      · unfold emitCanonVerify
        obtain ⟨hCopyRun, hCopyNm⟩ := trackerRun_copyToTop (name := n) (newName := "_cv") hRun hLk
        have hBlkRun : TrackerRun
            ((t.copyToTop n "_cv").rawBlock 1 none
              [.push (.bigint 0), .push (.bigint p), .opcode "OP_WITHIN", .opcode "OP_VERIFY"])
            s0 vals rest := by
          apply trackerRun_rawBlock hCopyRun
          · have := hCopyRun.1; simp at this ⊢; omega
          · exact runOps_canonCheck_ok s0 v p (vals ++ rest) hIn
        have hBlkNm :
            ((t.copyToTop n "_cv").rawBlock 1 none
              [.push (.bigint 0), .push (.bigint p), .opcode "OP_WITHIN", .opcode "OP_VERIFY"]).nm.toList.reverse =
            t.nm.toList.reverse := by
          rw [rawBlock_nm_reverse, hCopyNm]; rfl
        apply runOps_emitCanonVerify_err p ns _ s0 vals rest hBlkRun
        · intro m hm; rw [hBlkNm]; exact hPres m (List.mem_cons_of_mem n hm)
        · intro hRest
          apply hNotAll
          intro m hm
          rcases List.mem_cons.mp hm with rfl | hm'
          · exact ⟨v, hLk, hIn⟩
          · rw [← hBlkNm]; exact hRest m hm'
      · exact runOps_emitCanonVerify_err_head hRun hLk hIn

/-! ## 6. `dropNames`, `ext4MulEpilogue`, `ext4InvPrologue`, `ext4InvEpilogue` -/

theorem trackerRun_dropOne (n : String) {t : Tracker} {s0 : StackState}
    {vals rest : List Value} {d : Nat} {v : Value}
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux n t.nm.toList.reverse = some d)
    (hG : vals[d]? = some v) :
    TrackerRun (t.toTop n).drop s0 (vals.eraseIdx d) rest ∧
    (t.toTop n).drop.nm.toList.reverse = t.nm.toList.reverse.eraseIdx d := by
  obtain ⟨hTop, hNmTop⟩ := trackerRun_toTop hRun hF hG
  refine ⟨trackerRun_drop hTop, ?_⟩
  simp only [Tracker.drop, Tracker.emit]
  rw [toList_reverse_pop, hNmTop]; rfl

theorem trackerRun_ext4MulEpilogue {t : Tracker} {s0 : StackState} {rest : List Value}
    {r a0 a1 a2 a3 b0 b1 b2 b3 : Value}
    (hRun : TrackerRun t s0 [r, b3, b2, b1, b0, a3, a2, a1, a0] rest)
    (hNm : t.nm.toList.reverse =
      [some "_r", some "b3", some "b2", some "b1", some "b0",
       some "a3", some "a2", some "a1", some "a0"]) :
    TrackerRun (ext4MulEpilogue t) s0 [r] rest := by
  unfold ext4MulEpilogue dropNames
  dsimp only [List.foldl_cons, List.foldl_nil]
  obtain ⟨hR1, hN1⟩ := trackerRun_dropOne "a0" hRun (by rw [hNm]; rfl) (by rfl)
  rw [hNm] at hN1; dsimp only [List.eraseIdx] at hR1 hN1
  obtain ⟨hR2, hN2⟩ := trackerRun_dropOne "a1" hR1 (by rw [hN1]; rfl) (by rfl)
  rw [hN1] at hN2; dsimp only [List.eraseIdx] at hR2 hN2
  obtain ⟨hR3, hN3⟩ := trackerRun_dropOne "a2" hR2 (by rw [hN2]; rfl) (by rfl)
  rw [hN2] at hN3; dsimp only [List.eraseIdx] at hR3 hN3
  obtain ⟨hR4, hN4⟩ := trackerRun_dropOne "a3" hR3 (by rw [hN3]; rfl) (by rfl)
  rw [hN3] at hN4; dsimp only [List.eraseIdx] at hR4 hN4
  obtain ⟨hR5, hN5⟩ := trackerRun_dropOne "b0" hR4 (by rw [hN4]; rfl) (by rfl)
  rw [hN4] at hN5; dsimp only [List.eraseIdx] at hR5 hN5
  obtain ⟨hR6, hN6⟩ := trackerRun_dropOne "b1" hR5 (by rw [hN5]; rfl) (by rfl)
  rw [hN5] at hN6; dsimp only [List.eraseIdx] at hR6 hN6
  obtain ⟨hR7, hN7⟩ := trackerRun_dropOne "b2" hR6 (by rw [hN6]; rfl) (by rfl)
  rw [hN6] at hN7; dsimp only [List.eraseIdx] at hR7 hN7
  obtain ⟨hR8, hN8⟩ := trackerRun_dropOne "b3" hR7 (by rw [hN7]; rfl) (by rfl)
  rw [hN7] at hN8; dsimp only [List.eraseIdx] at hR8 hN8
  obtain ⟨hTopR, _⟩ := trackerRun_toTop (name := "_r") hR8 (by rw [hN8]; rfl) (by rfl)
  exact trackerRun_rename "result" hTopR

theorem trackerRun_ext4InvEpilogue {t : Tracker} {s0 : StackState} {rest : List Value}
    {r invN1 invN0 norm1 a3 a2 a1 a0 : Value}
    (hRun : TrackerRun t s0 [r, invN1, invN0, norm1, a3, a2, a1, a0] rest)
    (hNm : t.nm.toList.reverse =
      [some "_r", some "_inv_n1", some "_inv_n0", some "_norm1",
       some "a3", some "a2", some "a1", some "a0"]) :
    TrackerRun (ext4InvEpilogue t) s0 [r] rest := by
  unfold ext4InvEpilogue
  dsimp only
  have hNmList : t.nm.toList =
      [some "a0", some "a1", some "a2", some "a3",
       some "_norm1", some "_inv_n0", some "_inv_n1", some "_r"] := by
    have := congrArg List.reverse hNm; simpa using this
  rw [← Array.foldl_toList, hNmList]
  dsimp only [List.foldl_cons, List.foldl_nil, List.nil_append, List.cons_append]
  simp only [show ("a0" = "_r") = False from by decide,
    show ("a1" = "_r") = False from by decide,
    show ("a2" = "_r") = False from by decide,
    show ("a3" = "_r") = False from by decide,
    show ("_norm1" = "_r") = False from by decide,
    show ("_inv_n0" = "_r") = False from by decide,
    show ("_inv_n1" = "_r") = False from by decide,
    ↓reduceIte]
  unfold dropNames
  dsimp only [List.foldl_cons, List.foldl_nil]
  obtain ⟨hR1, hN1⟩ := trackerRun_dropOne "a0" hRun (by rw [hNm]; rfl) (by rfl)
  rw [hNm] at hN1; dsimp only [List.eraseIdx] at hR1 hN1
  obtain ⟨hR2, hN2⟩ := trackerRun_dropOne "a1" hR1 (by rw [hN1]; rfl) (by rfl)
  rw [hN1] at hN2; dsimp only [List.eraseIdx] at hR2 hN2
  obtain ⟨hR3, hN3⟩ := trackerRun_dropOne "a2" hR2 (by rw [hN2]; rfl) (by rfl)
  rw [hN2] at hN3; dsimp only [List.eraseIdx] at hR3 hN3
  obtain ⟨hR4, hN4⟩ := trackerRun_dropOne "a3" hR3 (by rw [hN3]; rfl) (by rfl)
  rw [hN3] at hN4; dsimp only [List.eraseIdx] at hR4 hN4
  obtain ⟨hR5, hN5⟩ := trackerRun_dropOne "_norm1" hR4 (by rw [hN4]; rfl) (by rfl)
  rw [hN4] at hN5; dsimp only [List.eraseIdx] at hR5 hN5
  obtain ⟨hR6, hN6⟩ := trackerRun_dropOne "_inv_n0" hR5 (by rw [hN5]; rfl) (by rfl)
  rw [hN5] at hN6; dsimp only [List.eraseIdx] at hR6 hN6
  obtain ⟨hR7, hN7⟩ := trackerRun_dropOne "_inv_n1" hR6 (by rw [hN6]; rfl) (by rfl)
  rw [hN6] at hN7; dsimp only [List.eraseIdx] at hR7 hN7
  obtain ⟨hTopR, _⟩ := trackerRun_toTop (name := "_r") hR7 (by rw [hN7]; rfl) (by rfl)
  exact trackerRun_rename "result" hTopR

private theorem trackerRun_pushInt_nm {t : Tracker} {s0 : StackState} {vals rest : List Value}
    (n : String) (v : Int) (hRun : TrackerRun t s0 vals rest) :
    TrackerRun (t.pushInt n v) s0 (.vBigint v :: vals) rest ∧
    (t.pushInt n v).nm.toList.reverse = some n :: t.nm.toList.reverse :=
  ⟨trackerRun_pushInt n v hRun, by simp [Tracker.pushInt, Tracker.emit]⟩

private theorem trackerRun_rawSub_nm {t : Tracker} {s0 : StackState} {a b : Int} {vs rest : List Value}
    (res : String) (hRun : TrackerRun t s0 (.vBigint b :: .vBigint a :: vs) rest) :
    TrackerRun (t.rawBlock 2 (some res) [.opcode "OP_SUB"]) s0 (.vBigint (a - b) :: vs) rest ∧
    (t.rawBlock 2 (some res) [.opcode "OP_SUB"]).nm.toList.reverse =
      some res :: t.nm.toList.reverse.drop 2 := by
  refine ⟨?_, rawBlock_nm_reverse t 2 (some res) [.opcode "OP_SUB"]⟩
  apply trackerRun_rawBlock hRun
  · have := hRun.1; simp at this ⊢; omega
  · exact runOps_sub_raw s0 a b (vs ++ rest)

theorem trackerRun_ext4InvPrologue {t0 : Tracker} (s0 : StackState) (a0 a1 a2 a3 : Int) (rest : List Value)
    (h0 : TrackerRun t0 s0 [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] rest)
    (hN0 : t0.nm.toList.reverse = [some "a3", some "a2", some "a1", some "a0"])
    (ha0 : 0 ≤ a0 := by bb_nn) (ha1 : 0 ≤ a1 := by bb_nn)
    (ha2 : 0 ≤ a2 := by bb_nn) (ha3 : 0 ≤ a3 := by bb_nn) :
    let (invN0, invN1) := bbExt4InvNorms a0 a1 a2 a3
    ∃ norm1 : Int,
      TrackerRun (ext4InvPrologue t0) s0
        [.vBigint invN1, .vBigint invN0, .vBigint norm1,
         .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] rest ∧
      (ext4InvPrologue t0).nm.toList.reverse =
        [some "_inv_n1", some "_inv_n0", some "_norm1",
         some "a3", some "a2", some "a1", some "a0"] := by
  dsimp only
  unfold ext4InvPrologue bbExt4InvNorms
  -- Step 1: norm0 = a0² + W*a2² - 2*W*a1*a3
  obtain ⟨h1, hN1⟩ := trackerRun_copyToTop (name := "a0") (newName := "_a0c") h0 (by rw [hN0]; rfl)
  rw [hN0] at hN1
  obtain ⟨h2, hN2⟩ := trackerRun_fieldSqr "_a0c" "_a0sq" (by decide) h1 (by rw [hN1]; rfl) (by rfl)
  rw [hN1] at hN2; dsimp only [List.eraseIdx] at h2 hN2
  obtain ⟨h3, hN3⟩ := trackerRun_copyToTop (name := "a2") (newName := "_a2c") h2 (by rw [hN2]; rfl)
  rw [hN2] at hN3
  obtain ⟨h4, hN4⟩ := trackerRun_fieldSqr "_a2c" "_a2sq" (by decide) h3 (by rw [hN3]; rfl) (by rfl)
  rw [hN3] at hN4; dsimp only [List.eraseIdx] at h4 hN4
  obtain ⟨h5, hN5⟩ := trackerRun_fieldMulConst "_a2sq" BabyBear.fieldW "_wa2sq" h4 (by rw [hN4]; rfl) (by rfl)
  rw [hN4] at hN5; dsimp only [List.eraseIdx] at h5 hN5
  obtain ⟨h6, hN6⟩ := trackerRun_fieldAdd "_a0sq" "_wa2sq" "_n0a" (by decide) h5 (by rw [hN5]; rfl) (by rfl)
    (by rw [hN5]; rfl) (by rfl)
  rw [hN5] at hN6; dsimp only [List.eraseIdx] at h6 hN6
  obtain ⟨h7, hN7⟩ := trackerRun_copyToTop (name := "a1") (newName := "_a1c") h6 (by rw [hN6]; rfl)
  rw [hN6] at hN7
  obtain ⟨h8, hN8⟩ := trackerRun_copyToTop (name := "a3") (newName := "_a3c") h7 (by rw [hN7]; rfl)
  rw [hN7] at hN8
  obtain ⟨h9, hN9⟩ := trackerRun_fieldMul "_a1c" "_a3c" "_a1a3" (by decide) h8 (by rw [hN8]; rfl) (by rfl)
    (by rw [hN8]; rfl) (by rfl)
  rw [hN8] at hN9; dsimp only [List.eraseIdx] at h9 hN9
  have hTwoW : (BabyBear.fieldW * 2) % BabyBear.fieldP = 22 := by decide
  obtain ⟨h10, hN10⟩ := trackerRun_fieldMulConst "_a1a3" ((BabyBear.fieldW * 2) % BabyBear.fieldP) "_2wa1a3"
    h9 (by rw [hN9]; rfl) (by rfl)
  rw [hN9] at hN10; dsimp only [List.eraseIdx] at h10 hN10
  obtain ⟨h11, hN11⟩ := trackerRun_fieldSub "_n0a" "_2wa1a3" "_norm0" (by decide) h10 (by rw [hN10]; rfl) (by rfl)
    (by rw [hN10]; rfl) (by rfl)
  rw [hN10] at hN11; dsimp only [List.eraseIdx] at h11 hN11
  -- Step 2: norm1 = 2*a0*a2 - a1² - W*a3²
  obtain ⟨h12, hN12⟩ := trackerRun_copyToTop (name := "a0") (newName := "_a0d") h11 (by rw [hN11]; rfl)
  rw [hN11] at hN12
  obtain ⟨h13, hN13⟩ := trackerRun_copyToTop (name := "a2") (newName := "_a2d") h12 (by rw [hN12]; rfl)
  rw [hN12] at hN13
  obtain ⟨h14, hN14⟩ := trackerRun_fieldMul "_a0d" "_a2d" "_a0a2" (by decide) h13 (by rw [hN13]; rfl) (by rfl)
    (by rw [hN13]; rfl) (by rfl)
  rw [hN13] at hN14; dsimp only [List.eraseIdx] at h14 hN14
  obtain ⟨h15, hN15⟩ := trackerRun_fieldMulConst "_a0a2" 2 "_2a0a2" h14 (by rw [hN14]; rfl) (by rfl)
  rw [hN14] at hN15; dsimp only [List.eraseIdx] at h15 hN15
  obtain ⟨h16, hN16⟩ := trackerRun_copyToTop (name := "a1") (newName := "_a1d") h15 (by rw [hN15]; rfl)
  rw [hN15] at hN16
  obtain ⟨h17, hN17⟩ := trackerRun_fieldSqr "_a1d" "_a1sq" (by decide) h16 (by rw [hN16]; rfl) (by rfl)
  rw [hN16] at hN17; dsimp only [List.eraseIdx] at h17 hN17
  obtain ⟨h18, hN18⟩ := trackerRun_fieldSub "_2a0a2" "_a1sq" "_n1a" (by decide) h17 (by rw [hN17]; rfl) (by rfl)
    (by rw [hN17]; rfl) (by rfl)
  rw [hN17] at hN18; dsimp only [List.eraseIdx] at h18 hN18
  obtain ⟨h19, hN19⟩ := trackerRun_copyToTop (name := "a3") (newName := "_a3d") h18 (by rw [hN18]; rfl)
  rw [hN18] at hN19
  obtain ⟨h20, hN20⟩ := trackerRun_fieldSqr "_a3d" "_a3sq" (by decide) h19 (by rw [hN19]; rfl) (by rfl)
  rw [hN19] at hN20; dsimp only [List.eraseIdx] at h20 hN20
  obtain ⟨h21, hN21⟩ := trackerRun_fieldMulConst "_a3sq" BabyBear.fieldW "_wa3sq" h20 (by rw [hN20]; rfl) (by rfl)
  rw [hN20] at hN21; dsimp only [List.eraseIdx] at h21 hN21
  obtain ⟨h22, hN22⟩ := trackerRun_fieldSub "_n1a" "_wa3sq" "_norm1" (by decide) h21 (by rw [hN21]; rfl) (by rfl)
    (by rw [hN21]; rfl) (by rfl)
  rw [hN21] at hN22; dsimp only [List.eraseIdx] at h22 hN22
  -- Step 3: scalar = (norm0² - W*norm1²)^(-1)
  obtain ⟨h23, hN23⟩ := trackerRun_copyToTop (name := "_norm0") (newName := "_n0copy") h22 (by rw [hN22]; rfl)
  rw [hN22] at hN23
  obtain ⟨h24, hN24⟩ := trackerRun_fieldSqr "_n0copy" "_n0sq" (by decide) h23 (by rw [hN23]; rfl) (by rfl)
  rw [hN23] at hN24; dsimp only [List.eraseIdx] at h24 hN24
  obtain ⟨h25, hN25⟩ := trackerRun_copyToTop (name := "_norm1") (newName := "_n1copy") h24 (by rw [hN24]; rfl)
  rw [hN24] at hN25
  obtain ⟨h26, hN26⟩ := trackerRun_fieldSqr "_n1copy" "_n1sq" (by decide) h25 (by rw [hN25]; rfl) (by rfl)
  rw [hN25] at hN26; dsimp only [List.eraseIdx] at h26 hN26
  obtain ⟨h27, hN27⟩ := trackerRun_fieldMulConst "_n1sq" BabyBear.fieldW "_wn1sq" h26 (by rw [hN26]; rfl) (by rfl)
  rw [hN26] at hN27; dsimp only [List.eraseIdx] at h27 hN27
  obtain ⟨h28, hN28⟩ := trackerRun_fieldSub "_n0sq" "_wn1sq" "_det" (by decide) h27 (by rw [hN27]; rfl) (by rfl)
    (by rw [hN27]; rfl) (by rfl)
  rw [hN27] at hN28; dsimp only [List.eraseIdx] at h28 hN28
  obtain ⟨h29, hN29⟩ := trackerRun_fieldInv "_det" "_scalar" (by decide) h28 (by rw [hN28]; rfl) (by rfl)
  rw [hN28] at hN29; dsimp only [List.eraseIdx] at h29 hN29
  -- Step 4: inv_n0 = norm0 * scalar, inv_n1 = ((p - norm1) mod p) * scalar
  obtain ⟨h30, hN30⟩ := trackerRun_copyToTop (name := "_scalar") (newName := "_sc0") h29 (by rw [hN29]; rfl)
  rw [hN29] at hN30
  obtain ⟨h31, hN31⟩ := trackerRun_fieldMul "_norm0" "_sc0" "_inv_n0" (by decide) h30 (by rw [hN30]; rfl) (by rfl)
    (by rw [hN30]; rfl) (by rfl)
  rw [hN30] at hN31; dsimp only [List.eraseIdx] at h31 hN31
  obtain ⟨h32, hN32⟩ := trackerRun_copyToTop (name := "_norm1") (newName := "_neg_n1_pre") h31 (by rw [hN31]; rfl)
  rw [hN31] at hN32
  obtain ⟨h33, hN33⟩ := trackerRun_pushInt_nm "_pval" BabyBear.fieldP h32
  rw [hN32] at hN33
  obtain ⟨h34, hN34⟩ := trackerRun_toTop (name := "_neg_n1_pre") h33 (by rw [hN33]; rfl) (by rfl)
  rw [hN33] at hN34; dsimp only [List.eraseIdx] at h34 hN34
  obtain ⟨h35, hN35⟩ := trackerRun_rawSub_nm "_neg_n1_sub" h34
  rw [hN34] at hN35; dsimp only [List.drop] at hN35
  obtain ⟨h36, hN36⟩ := trackerRun_fieldMod "_neg_n1_sub" "_neg_norm1" h35 (by rw [hN35]; rfl) (by rfl)
  rw [hN35] at hN36; dsimp only [List.eraseIdx] at h36 hN36
  obtain ⟨h37, hN37⟩ := trackerRun_fieldMul "_neg_norm1" "_scalar" "_inv_n1" (by decide) h36 (by rw [hN36]; rfl) (by rfl)
    (by rw [hN36]; rfl) (by rfl)
  rw [hN36] at hN37; dsimp only [List.eraseIdx] at h37 hN37
  -- Align constant-factor order (c * x vs x * c) and bbFieldSub vs bbFieldMod (p - norm1)
  rw [hTwoW] at h37
  simp only [fieldW_eq, fieldP_eq] at h37
  rw [bbFieldMul_comm (bbFieldMul a2 a2) bbFieldW,
      bbFieldMul_comm (bbFieldMul a1 a3) 22,
      bbFieldMul_comm (bbFieldMul a0 a2) 2,
      bbFieldMul_comm (bbFieldMul a3 a3) bbFieldW] at h37
  rw [bbFieldMul_comm (bbFieldMul _ _) bbFieldW] at h37
  exact ⟨_, h37, hN37⟩

/-! ## 7. Top-Level Soundness Theorems for All 12 BabyBear Builtins -/

theorem runOps_emitBBFieldAdd (s0 : StackState) (a b : Int) (rest : List Value)
    (hStk : s0.stack = .vBigint b :: .vBigint a :: rest) :
    runOps emitBBFieldAdd s0 =
      if 0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbFieldAdd a b) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBFieldAdd
  have h0 : TrackerRun (Tracker.init [some "a", some "b"]) s0 [.vBigint b, .vBigint a] rest :=
    trackerRun_init _ s0 _ rest rfl hStk
  have hN0 : (Tracker.init [some "a", some "b"]).nm.toList.reverse = [some "b", some "a"] := rfl
  by_cases hA : 0 ≤ a ∧ a < bbFieldPrime
  · by_cases hB : 0 ≤ b ∧ b < bbFieldPrime
    · have hCond : 0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime := ⟨hA.1, hA.2, hB.1, hB.2⟩
      rw [if_pos hCond]
      obtain ⟨hCv, hNCv⟩ := trackerRun_emitCanonVerify_ok BabyBear.fieldP ["a", "b"] _ s0 _ rest h0
        (by
          intro n hn
          rcases List.mem_cons.mp hn with rfl | hn'
          · exact ⟨a, by rw [hN0]; rfl, hA⟩
          · rcases List.mem_cons.mp hn' with rfl | hn''
            · exact ⟨b, by rw [hN0]; rfl, hB⟩
            · cases hn'')
      rw [hN0] at hNCv
      obtain ⟨hAdd, _⟩ := trackerRun_fieldAdd "a" "b" "result" (by decide) hCv
        (by rw [hNCv]; rfl) (by rfl) (by rw [hNCv]; rfl) (by rfl)
      exact hAdd.2
    · have hCond : ¬ (0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime) := fun h => hB ⟨h.2.2.1, h.2.2.2⟩
      rw [if_neg hCond]
      obtain ⟨hCvA, hNCvA⟩ := trackerRun_emitCanonVerify_ok BabyBear.fieldP ["a"] _ s0 _ rest h0
        (by
          intro n hn
          rcases List.mem_cons.mp hn with rfl | hn'
          · exact ⟨a, by rw [hN0]; rfl, hA⟩
          · cases hn')
      rw [hN0] at hNCvA
      have hErrB : runOps (emitCanonVerify (Tracker.init [some "a", some "b"]) BabyBear.fieldP ["a", "b"]).ops.toList s0 =
          .error .assertFailed := by
        simp only [emitCanonVerify] at hCvA hNCvA
        exact runOps_emitCanonVerify_err_head (ns := []) hCvA (by rw [hNCvA]; rfl) hB
      obtain ⟨suf, hSuf⟩ := ops_append_fieldAdd _ "a" "b" "result"
      rw [hSuf, Stack.Eval.runOps_append, hErrB]
  · have hCond : ¬ (0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime) := fun h => hA ⟨h.1, h.2.1⟩
    rw [if_neg hCond]
    have hErrA : runOps (emitCanonVerify (Tracker.init [some "a", some "b"]) BabyBear.fieldP ["a", "b"]).ops.toList s0 =
        .error .assertFailed :=
      runOps_emitCanonVerify_err_head (ns := ["b"]) h0 (by rw [hN0]; rfl) hA
    obtain ⟨suf, hSuf⟩ := ops_append_fieldAdd _ "a" "b" "result"
    rw [hSuf, Stack.Eval.runOps_append, hErrA]

theorem runOps_emitBBFieldSub (s0 : StackState) (a b : Int) (rest : List Value)
    (hStk : s0.stack = .vBigint b :: .vBigint a :: rest) :
    runOps emitBBFieldSub s0 =
      if 0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbFieldSub a b) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBFieldSub
  have h0 : TrackerRun (Tracker.init [some "a", some "b"]) s0 [.vBigint b, .vBigint a] rest :=
    trackerRun_init _ s0 _ rest rfl hStk
  have hN0 : (Tracker.init [some "a", some "b"]).nm.toList.reverse = [some "b", some "a"] := rfl
  by_cases hA : 0 ≤ a ∧ a < bbFieldPrime
  · by_cases hB : 0 ≤ b ∧ b < bbFieldPrime
    · have hCond : 0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime := ⟨hA.1, hA.2, hB.1, hB.2⟩
      rw [if_pos hCond]
      obtain ⟨hCv, hNCv⟩ := trackerRun_emitCanonVerify_ok BabyBear.fieldP ["a", "b"] _ s0 _ rest h0
        (by
          intro n hn
          rcases List.mem_cons.mp hn with rfl | hn'
          · exact ⟨a, by rw [hN0]; rfl, hA⟩
          · rcases List.mem_cons.mp hn' with rfl | hn''
            · exact ⟨b, by rw [hN0]; rfl, hB⟩
            · cases hn'')
      rw [hN0] at hNCv
      obtain ⟨hSub, _⟩ := trackerRun_fieldSub "a" "b" "result" (by decide) hCv
        (by rw [hNCv]; rfl) (by rfl) (by rw [hNCv]; rfl) (by rfl)
      exact hSub.2
    · have hCond : ¬ (0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime) := fun h => hB ⟨h.2.2.1, h.2.2.2⟩
      rw [if_neg hCond]
      obtain ⟨hCvA, hNCvA⟩ := trackerRun_emitCanonVerify_ok BabyBear.fieldP ["a"] _ s0 _ rest h0
        (by
          intro n hn
          rcases List.mem_cons.mp hn with rfl | hn'
          · exact ⟨a, by rw [hN0]; rfl, hA⟩
          · cases hn')
      rw [hN0] at hNCvA
      have hErrB : runOps (emitCanonVerify (Tracker.init [some "a", some "b"]) BabyBear.fieldP ["a", "b"]).ops.toList s0 =
          .error .assertFailed := by
        simp only [emitCanonVerify] at hCvA hNCvA
        exact runOps_emitCanonVerify_err_head (ns := []) hCvA (by rw [hNCvA]; rfl) hB
      obtain ⟨suf, hSuf⟩ := ops_append_fieldSub _ "a" "b" "result"
      rw [hSuf, Stack.Eval.runOps_append, hErrB]
  · have hCond : ¬ (0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime) := fun h => hA ⟨h.1, h.2.1⟩
    rw [if_neg hCond]
    have hErrA : runOps (emitCanonVerify (Tracker.init [some "a", some "b"]) BabyBear.fieldP ["a", "b"]).ops.toList s0 =
        .error .assertFailed :=
      runOps_emitCanonVerify_err_head (ns := ["b"]) h0 (by rw [hN0]; rfl) hA
    obtain ⟨suf, hSuf⟩ := ops_append_fieldSub _ "a" "b" "result"
    rw [hSuf, Stack.Eval.runOps_append, hErrA]

theorem runOps_emitBBFieldMul (s0 : StackState) (a b : Int) (rest : List Value)
    (hStk : s0.stack = .vBigint b :: .vBigint a :: rest) :
    runOps emitBBFieldMul s0 =
      if 0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbFieldMul a b) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBFieldMul
  have h0 : TrackerRun (Tracker.init [some "a", some "b"]) s0 [.vBigint b, .vBigint a] rest :=
    trackerRun_init _ s0 _ rest rfl hStk
  have hN0 : (Tracker.init [some "a", some "b"]).nm.toList.reverse = [some "b", some "a"] := rfl
  by_cases hA : 0 ≤ a ∧ a < bbFieldPrime
  · by_cases hB : 0 ≤ b ∧ b < bbFieldPrime
    · have hCond : 0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime := ⟨hA.1, hA.2, hB.1, hB.2⟩
      rw [if_pos hCond]
      obtain ⟨hCv, hNCv⟩ := trackerRun_emitCanonVerify_ok BabyBear.fieldP ["a", "b"] _ s0 _ rest h0
        (by
          intro n hn
          rcases List.mem_cons.mp hn with rfl | hn'
          · exact ⟨a, by rw [hN0]; rfl, hA⟩
          · rcases List.mem_cons.mp hn' with rfl | hn''
            · exact ⟨b, by rw [hN0]; rfl, hB⟩
            · cases hn'')
      rw [hN0] at hNCv
      obtain ⟨hMul, _⟩ := trackerRun_fieldMul "a" "b" "result" (by decide) hCv
        (by rw [hNCv]; rfl) (by rfl) (by rw [hNCv]; rfl) (by rfl)
      exact hMul.2
    · have hCond : ¬ (0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime) := fun h => hB ⟨h.2.2.1, h.2.2.2⟩
      rw [if_neg hCond]
      obtain ⟨hCvA, hNCvA⟩ := trackerRun_emitCanonVerify_ok BabyBear.fieldP ["a"] _ s0 _ rest h0
        (by
          intro n hn
          rcases List.mem_cons.mp hn with rfl | hn'
          · exact ⟨a, by rw [hN0]; rfl, hA⟩
          · cases hn')
      rw [hN0] at hNCvA
      have hErrB : runOps (emitCanonVerify (Tracker.init [some "a", some "b"]) BabyBear.fieldP ["a", "b"]).ops.toList s0 =
          .error .assertFailed := by
        simp only [emitCanonVerify] at hCvA hNCvA
        exact runOps_emitCanonVerify_err_head (ns := []) hCvA (by rw [hNCvA]; rfl) hB
      obtain ⟨suf, hSuf⟩ := ops_append_fieldMul _ "a" "b" "result"
      rw [hSuf, Stack.Eval.runOps_append, hErrB]
  · have hCond : ¬ (0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime) := fun h => hA ⟨h.1, h.2.1⟩
    rw [if_neg hCond]
    have hErrA : runOps (emitCanonVerify (Tracker.init [some "a", some "b"]) BabyBear.fieldP ["a", "b"]).ops.toList s0 =
        .error .assertFailed :=
      runOps_emitCanonVerify_err_head (ns := ["b"]) h0 (by rw [hN0]; rfl) hA
    obtain ⟨suf, hSuf⟩ := ops_append_fieldMul _ "a" "b" "result"
    rw [hSuf, Stack.Eval.runOps_append, hErrA]

theorem runOps_emitBBFieldInv (s0 : StackState) (a : Int) (rest : List Value)
    (hStk : s0.stack = .vBigint a :: rest) :
    runOps emitBBFieldInv s0 =
      if 0 ≤ a ∧ a < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbFieldInvFast a) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBFieldInv
  have h0 : TrackerRun (Tracker.init [some "a"]) s0 [.vBigint a] rest :=
    trackerRun_init _ s0 _ rest rfl hStk
  have hN0 : (Tracker.init [some "a"]).nm.toList.reverse = [some "a"] := rfl
  by_cases hA : 0 ≤ a ∧ a < bbFieldPrime
  · rw [if_pos hA]
    obtain ⟨hCv, hNCv⟩ := trackerRun_emitCanonVerify_ok BabyBear.fieldP ["a"] _ s0 _ rest h0
      (by
        intro n hn
        rcases List.mem_cons.mp hn with rfl | hn'
        · exact ⟨a, by rw [hN0]; rfl, hA⟩
        · cases hn')
    rw [hN0] at hNCv
    obtain ⟨hInv, _⟩ := trackerRun_fieldInv "a" "result" (by decide) hCv
      (by rw [hNCv]; rfl) (by rfl)
    exact hInv.2
  · rw [if_neg hA]
    have hErrA : runOps (emitCanonVerify (Tracker.init [some "a"]) BabyBear.fieldP ["a"]).ops.toList s0 =
        .error .assertFailed :=
      runOps_emitCanonVerify_err_head (ns := []) h0 (by rw [hN0]; rfl) hA
    obtain ⟨suf, hSuf⟩ := ops_append_fieldInv _ "a" "result"
    rw [hSuf, Stack.Eval.runOps_append, hErrA]

private theorem runOps_err_of_append {l1 l2 : List StackOp} {s0 : StackState} {e : EvalError}
    (hApp : ∃ suf, l2 = l1 ++ suf) (hErr : runOps l1 s0 = .error e) :
    runOps l2 s0 = .error e := by
  obtain ⟨suf, rfl⟩ := hApp
  rw [Stack.Eval.runOps_append, hErr]

private theorem trackerRun_ext4MulCanon_ok (s0 : StackState) (a0 a1 a2 a3 b0 b1 b2 b3 : Int)
    (rest : List Value)
    (hStk : s0.stack =
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest)
    (hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
          0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
          0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
          0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime) :
    let t0 := Tracker.init [some "a0", some "a1", some "a2", some "a3",
                            some "b0", some "b1", some "b2", some "b3"]
    let t1 := emitCanonVerify t0 BabyBear.fieldP ["a0", "a1", "a2", "a3", "b0", "b1", "b2", "b3"]
    TrackerRun t1 s0
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] rest ∧
    t1.nm.toList.reverse =
      [some "b3", some "b2", some "b1", some "b0",
       some "a3", some "a2", some "a1", some "a0"] := by
  dsimp only
  have h0 : TrackerRun (Tracker.init [some "a0", some "a1", some "a2", some "a3",
      some "b0", some "b1", some "b2", some "b3"]) s0
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] rest :=
    trackerRun_init _ s0 _ rest rfl hStk
  have hN0 : (Tracker.init [some "a0", some "a1", some "a2", some "a3",
      some "b0", some "b1", some "b2", some "b3"]).nm.toList.reverse =
      [some "b3", some "b2", some "b1", some "b0",
       some "a3", some "a2", some "a1", some "a0"] := rfl
  obtain ⟨hCv, hNCv⟩ := trackerRun_emitCanonVerify_ok BabyBear.fieldP
    ["a0", "a1", "a2", "a3", "b0", "b1", "b2", "b3"] _ s0 _ rest h0
    (by
      intro n hn
      rw [fieldP_eq]
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hn
      rcases hn with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
      · exact ⟨a0, by rw [hN0]; rfl, by omega⟩
      · exact ⟨a1, by rw [hN0]; rfl, by omega⟩
      · exact ⟨a2, by rw [hN0]; rfl, by omega⟩
      · exact ⟨a3, by rw [hN0]; rfl, by omega⟩
      · exact ⟨b0, by rw [hN0]; rfl, by omega⟩
      · exact ⟨b1, by rw [hN0]; rfl, by omega⟩
      · exact ⟨b2, by rw [hN0]; rfl, by omega⟩
      · exact ⟨b3, by rw [hN0]; rfl, by omega⟩)
  rw [hN0] at hNCv
  exact ⟨hCv, hNCv⟩

private theorem runOps_ext4MulCanon_err (s0 : StackState) (a0 a1 a2 a3 b0 b1 b2 b3 : Int)
    (rest : List Value)
    (hStk : s0.stack =
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest)
    (hNC : ¬ (0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
              0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
              0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
              0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime)) :
    let t0 := Tracker.init [some "a0", some "a1", some "a2", some "a3",
                            some "b0", some "b1", some "b2", some "b3"]
    runOps (emitCanonVerify t0 BabyBear.fieldP ["a0", "a1", "a2", "a3", "b0", "b1", "b2", "b3"]).ops.toList s0 =
      .error .assertFailed := by
  dsimp only
  have h0 : TrackerRun (Tracker.init [some "a0", some "a1", some "a2", some "a3",
      some "b0", some "b1", some "b2", some "b3"]) s0
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] rest :=
    trackerRun_init _ s0 _ rest rfl hStk
  have hN0 : (Tracker.init [some "a0", some "a1", some "a2", some "a3",
      some "b0", some "b1", some "b2", some "b3"]).nm.toList.reverse =
      [some "b3", some "b2", some "b1", some "b0",
       some "a3", some "a2", some "a1", some "a0"] := rfl
  apply runOps_emitCanonVerify_err BabyBear.fieldP
    ["a0", "a1", "a2", "a3", "b0", "b1", "b2", "b3"] _ s0 _ rest h0
  · intro n hn
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hn
    rcases hn with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    · exact ⟨a0, by rw [hN0]; rfl⟩
    · exact ⟨a1, by rw [hN0]; rfl⟩
    · exact ⟨a2, by rw [hN0]; rfl⟩
    · exact ⟨a3, by rw [hN0]; rfl⟩
    · exact ⟨b0, by rw [hN0]; rfl⟩
    · exact ⟨b1, by rw [hN0]; rfl⟩
    · exact ⟨b2, by rw [hN0]; rfl⟩
    · exact ⟨b3, by rw [hN0]; rfl⟩
  · intro hAll
    apply hNC
    have ha0 := hAll "a0" (by simp); rw [hN0] at ha0; obtain ⟨v, hv, hr⟩ := ha0; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have ha1 := hAll "a1" (by simp); rw [hN0] at ha1; obtain ⟨v, hv, hr1⟩ := ha1; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have ha2 := hAll "a2" (by simp); rw [hN0] at ha2; obtain ⟨v, hv, hr2⟩ := ha2; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have ha3 := hAll "a3" (by simp); rw [hN0] at ha3; obtain ⟨v, hv, hr3⟩ := ha3; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have hb0 := hAll "b0" (by simp); rw [hN0] at hb0; obtain ⟨v, hv, hr4⟩ := hb0; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have hb1 := hAll "b1" (by simp); rw [hN0] at hb1; obtain ⟨v, hv, hr5⟩ := hb1; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have hb2 := hAll "b2" (by simp); rw [hN0] at hb2; obtain ⟨v, hv, hr6⟩ := hb2; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have hb3 := hAll "b3" (by simp); rw [hN0] at hb3; obtain ⟨v, hv, hr7⟩ := hb3; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    exact ⟨hr.1, hr.2, hr1.1, hr1.2, hr2.1, hr2.2, hr3.1, hr3.2,
           hr4.1, hr4.2, hr5.1, hr5.2, hr6.1, hr6.2, hr7.1, hr7.2⟩

private theorem trackerRun_ext4InvCanon_ok (s0 : StackState) (a0 a1 a2 a3 : Int)
    (rest : List Value)
    (hStk : s0.stack = [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest)
    (hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
          0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime) :
    let t0 := Tracker.init [some "a0", some "a1", some "a2", some "a3"]
    let t1 := emitCanonVerify t0 BabyBear.fieldP ["a0", "a1", "a2", "a3"]
    TrackerRun t1 s0 [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] rest ∧
    t1.nm.toList.reverse = [some "a3", some "a2", some "a1", some "a0"] := by
  dsimp only
  have h0 : TrackerRun (Tracker.init [some "a0", some "a1", some "a2", some "a3"]) s0
      [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] rest :=
    trackerRun_init _ s0 _ rest rfl hStk
  have hN0 : (Tracker.init [some "a0", some "a1", some "a2", some "a3"]).nm.toList.reverse =
      [some "a3", some "a2", some "a1", some "a0"] := rfl
  obtain ⟨hCv, hNCv⟩ := trackerRun_emitCanonVerify_ok BabyBear.fieldP
    ["a0", "a1", "a2", "a3"] _ s0 _ rest h0
    (by
      intro n hn
      rw [fieldP_eq]
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hn
      rcases hn with rfl | rfl | rfl | rfl
      · exact ⟨a0, by rw [hN0]; rfl, by omega⟩
      · exact ⟨a1, by rw [hN0]; rfl, by omega⟩
      · exact ⟨a2, by rw [hN0]; rfl, by omega⟩
      · exact ⟨a3, by rw [hN0]; rfl, by omega⟩)
  rw [hN0] at hNCv
  exact ⟨hCv, hNCv⟩

private theorem runOps_ext4InvCanon_err (s0 : StackState) (a0 a1 a2 a3 : Int)
    (rest : List Value)
    (hStk : s0.stack = [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest)
    (hNC : ¬ (0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
              0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime)) :
    let t0 := Tracker.init [some "a0", some "a1", some "a2", some "a3"]
    runOps (emitCanonVerify t0 BabyBear.fieldP ["a0", "a1", "a2", "a3"]).ops.toList s0 =
      .error .assertFailed := by
  dsimp only
  have h0 : TrackerRun (Tracker.init [some "a0", some "a1", some "a2", some "a3"]) s0
      [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] rest :=
    trackerRun_init _ s0 _ rest rfl hStk
  have hN0 : (Tracker.init [some "a0", some "a1", some "a2", some "a3"]).nm.toList.reverse =
      [some "a3", some "a2", some "a1", some "a0"] := rfl
  apply runOps_emitCanonVerify_err BabyBear.fieldP
    ["a0", "a1", "a2", "a3"] _ s0 _ rest h0
  · intro n hn
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hn
    rcases hn with rfl | rfl | rfl | rfl
    · exact ⟨a0, by rw [hN0]; rfl⟩
    · exact ⟨a1, by rw [hN0]; rfl⟩
    · exact ⟨a2, by rw [hN0]; rfl⟩
    · exact ⟨a3, by rw [hN0]; rfl⟩
  · intro hAll
    apply hNC
    have ha0 := hAll "a0" (by simp); rw [hN0] at ha0; obtain ⟨v, hv, hr⟩ := ha0; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have ha1 := hAll "a1" (by simp); rw [hN0] at ha1; obtain ⟨v, hv, hr1⟩ := ha1; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have ha2 := hAll "a2" (by simp); rw [hN0] at ha2; obtain ⟨v, hv, hr2⟩ := ha2; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    have ha3 := hAll "a3" (by simp); rw [hN0] at ha3; obtain ⟨v, hv, hr3⟩ := ha3; simp [lookupSlot, Tracker.findDepthAux] at hv; subst hv
    exact ⟨hr.1, hr.2, hr1.1, hr1.2, hr2.1, hr2.2, hr3.1, hr3.2⟩

theorem runOps_emitBBExt4Mul0 (s0 : StackState) (a0 a1 a2 a3 b0 b1 b2 b3 : Int) (rest : List Value)
    (hStk : s0.stack =
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    runOps emitBBExt4Mul0 s0 =
      if 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
         0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
         0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
         0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbExt4Mul0 a0 a1 a2 a3 b0 b1 b2 b3) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBExt4Mul0 bbExt4Mul0
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
                0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
                0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime
  · rw [if_pos hC]
    obtain ⟨h0, hN0⟩ := trackerRun_ext4MulCanon_ok s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk hC
    obtain ⟨h1, hN1⟩ := trackerRun_copyToTop (name := "a0") (newName := "_a0") h0 (by rw [hN0]; rfl); rw [hN0] at hN1
    obtain ⟨h2, hN2⟩ := trackerRun_copyToTop (name := "b0") (newName := "_b0") h1 (by rw [hN1]; rfl); rw [hN1] at hN2
    obtain ⟨h3, hN3⟩ := trackerRun_fieldMul "_a0" "_b0" "_t0" (by decide) h2 (by rw [hN2]; rfl) (by rfl) (by rw [hN2]; rfl) (by rfl)
    rw [hN2] at hN3; dsimp only [List.eraseIdx] at h3 hN3
    obtain ⟨h4, hN4⟩ := trackerRun_copyToTop (name := "a1") (newName := "_a1") h3 (by rw [hN3]; rfl); rw [hN3] at hN4
    obtain ⟨h5, hN5⟩ := trackerRun_copyToTop (name := "b3") (newName := "_b3") h4 (by rw [hN4]; rfl); rw [hN4] at hN5
    obtain ⟨h6, hN6⟩ := trackerRun_fieldMul "_a1" "_b3" "_t1" (by decide) h5 (by rw [hN5]; rfl) (by rfl) (by rw [hN5]; rfl) (by rfl)
    rw [hN5] at hN6; dsimp only [List.eraseIdx] at h6 hN6
    obtain ⟨h7, hN7⟩ := trackerRun_copyToTop (name := "a2") (newName := "_a2") h6 (by rw [hN6]; rfl); rw [hN6] at hN7
    obtain ⟨h8, hN8⟩ := trackerRun_copyToTop (name := "b2") (newName := "_b2") h7 (by rw [hN7]; rfl); rw [hN7] at hN8
    obtain ⟨h9, hN9⟩ := trackerRun_fieldMul "_a2" "_b2" "_t2" (by decide) h8 (by rw [hN8]; rfl) (by rfl) (by rw [hN8]; rfl) (by rfl)
    rw [hN8] at hN9; dsimp only [List.eraseIdx] at h9 hN9
    obtain ⟨h10, hN10⟩ := trackerRun_fieldAdd "_t1" "_t2" "_t12" (by decide) h9 (by rw [hN9]; rfl) (by rfl) (by rw [hN9]; rfl) (by rfl)
    rw [hN9] at hN10; dsimp only [List.eraseIdx] at h10 hN10
    obtain ⟨h11, hN11⟩ := trackerRun_copyToTop (name := "a3") (newName := "_a3") h10 (by rw [hN10]; rfl); rw [hN10] at hN11
    obtain ⟨h12, hN12⟩ := trackerRun_copyToTop (name := "b1") (newName := "_b1") h11 (by rw [hN11]; rfl); rw [hN11] at hN12
    obtain ⟨h13, hN13⟩ := trackerRun_fieldMul "_a3" "_b1" "_t3" (by decide) h12 (by rw [hN12]; rfl) (by rfl) (by rw [hN12]; rfl) (by rfl)
    rw [hN12] at hN13; dsimp only [List.eraseIdx] at h13 hN13
    obtain ⟨h14, hN14⟩ := trackerRun_fieldAdd "_t12" "_t3" "_cross" (by decide) h13 (by rw [hN13]; rfl) (by rfl) (by rw [hN13]; rfl) (by rfl)
    rw [hN13] at hN14; dsimp only [List.eraseIdx] at h14 hN14
    obtain ⟨h15, hN15⟩ := trackerRun_fieldMulConst "_cross" BabyBear.fieldW "_wcross" h14 (by rw [hN14]; rfl) (by rfl)
    rw [hN14] at hN15; dsimp only [List.eraseIdx] at h15 hN15
    obtain ⟨h16, hN16⟩ := trackerRun_fieldAdd "_t0" "_wcross" "_r" (by decide) h15 (by rw [hN15]; rfl) (by rfl) (by rw [hN15]; rfl) (by rfl)
    rw [hN15] at hN16; dsimp only [List.eraseIdx] at h16 hN16
    have hFinal := trackerRun_ext4MulEpilogue h16 hN16
    rw [fieldW_eq, bbFieldMul_comm _ bbFieldW] at hFinal
    exact hFinal.2
  · rw [if_neg hC]
    apply runOps_err_of_append _ (runOps_ext4MulCanon_err s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk hC)
    exact ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_ext4MulEpilogue _

theorem runOps_emitBBExt4Mul1 (s0 : StackState) (a0 a1 a2 a3 b0 b1 b2 b3 : Int) (rest : List Value)
    (hStk : s0.stack =
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    runOps emitBBExt4Mul1 s0 =
      if 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
         0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
         0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
         0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbExt4Mul1 a0 a1 a2 a3 b0 b1 b2 b3) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBExt4Mul1 bbExt4Mul1
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
                0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
                0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime
  · rw [if_pos hC]
    obtain ⟨h0, hN0⟩ := trackerRun_ext4MulCanon_ok s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk hC
    obtain ⟨h1, hN1⟩ := trackerRun_copyToTop (name := "a0") (newName := "_a0") h0 (by rw [hN0]; rfl); rw [hN0] at hN1
    obtain ⟨h2, hN2⟩ := trackerRun_copyToTop (name := "b1") (newName := "_b1") h1 (by rw [hN1]; rfl); rw [hN1] at hN2
    obtain ⟨h3, hN3⟩ := trackerRun_fieldMul "_a0" "_b1" "_t0" (by decide) h2 (by rw [hN2]; rfl) (by rfl) (by rw [hN2]; rfl) (by rfl)
    rw [hN2] at hN3; dsimp only [List.eraseIdx] at h3 hN3
    obtain ⟨h4, hN4⟩ := trackerRun_copyToTop (name := "a1") (newName := "_a1") h3 (by rw [hN3]; rfl); rw [hN3] at hN4
    obtain ⟨h5, hN5⟩ := trackerRun_copyToTop (name := "b0") (newName := "_b0") h4 (by rw [hN4]; rfl); rw [hN4] at hN5
    obtain ⟨h6, hN6⟩ := trackerRun_fieldMul "_a1" "_b0" "_t1" (by decide) h5 (by rw [hN5]; rfl) (by rfl) (by rw [hN5]; rfl) (by rfl)
    rw [hN5] at hN6; dsimp only [List.eraseIdx] at h6 hN6
    obtain ⟨h7, hN7⟩ := trackerRun_fieldAdd "_t0" "_t1" "_direct" (by decide) h6 (by rw [hN6]; rfl) (by rfl) (by rw [hN6]; rfl) (by rfl)
    rw [hN6] at hN7; dsimp only [List.eraseIdx] at h7 hN7
    obtain ⟨h8, hN8⟩ := trackerRun_copyToTop (name := "a2") (newName := "_a2") h7 (by rw [hN7]; rfl); rw [hN7] at hN8
    obtain ⟨h9, hN9⟩ := trackerRun_copyToTop (name := "b3") (newName := "_b3") h8 (by rw [hN8]; rfl); rw [hN8] at hN9
    obtain ⟨h10, hN10⟩ := trackerRun_fieldMul "_a2" "_b3" "_t2" (by decide) h9 (by rw [hN9]; rfl) (by rfl) (by rw [hN9]; rfl) (by rfl)
    rw [hN9] at hN10; dsimp only [List.eraseIdx] at h10 hN10
    obtain ⟨h11, hN11⟩ := trackerRun_copyToTop (name := "a3") (newName := "_a3") h10 (by rw [hN10]; rfl); rw [hN10] at hN11
    obtain ⟨h12, hN12⟩ := trackerRun_copyToTop (name := "b2") (newName := "_b2") h11 (by rw [hN11]; rfl); rw [hN11] at hN12
    obtain ⟨h13, hN13⟩ := trackerRun_fieldMul "_a3" "_b2" "_t3" (by decide) h12 (by rw [hN12]; rfl) (by rfl) (by rw [hN12]; rfl) (by rfl)
    rw [hN12] at hN13; dsimp only [List.eraseIdx] at h13 hN13
    obtain ⟨h14, hN14⟩ := trackerRun_fieldAdd "_t2" "_t3" "_cross" (by decide) h13 (by rw [hN13]; rfl) (by rfl) (by rw [hN13]; rfl) (by rfl)
    rw [hN13] at hN14; dsimp only [List.eraseIdx] at h14 hN14
    obtain ⟨h15, hN15⟩ := trackerRun_fieldMulConst "_cross" BabyBear.fieldW "_wcross" h14 (by rw [hN14]; rfl) (by rfl)
    rw [hN14] at hN15; dsimp only [List.eraseIdx] at h15 hN15
    obtain ⟨h16, hN16⟩ := trackerRun_fieldAdd "_direct" "_wcross" "_r" (by decide) h15 (by rw [hN15]; rfl) (by rfl) (by rw [hN15]; rfl) (by rfl)
    rw [hN15] at hN16; dsimp only [List.eraseIdx] at h16 hN16
    have hFinal := trackerRun_ext4MulEpilogue h16 hN16
    rw [fieldW_eq, bbFieldMul_comm _ bbFieldW] at hFinal
    exact hFinal.2
  · rw [if_neg hC]
    apply runOps_err_of_append _ (runOps_ext4MulCanon_err s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk hC)
    exact ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_ext4MulEpilogue _

theorem runOps_emitBBExt4Mul2 (s0 : StackState) (a0 a1 a2 a3 b0 b1 b2 b3 : Int) (rest : List Value)
    (hStk : s0.stack =
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    runOps emitBBExt4Mul2 s0 =
      if 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
         0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
         0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
         0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbExt4Mul2 a0 a1 a2 a3 b0 b1 b2 b3) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBExt4Mul2 bbExt4Mul2
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
                0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
                0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime
  · rw [if_pos hC]
    obtain ⟨h0, hN0⟩ := trackerRun_ext4MulCanon_ok s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk hC
    obtain ⟨h1, hN1⟩ := trackerRun_copyToTop (name := "a0") (newName := "_a0") h0 (by rw [hN0]; rfl); rw [hN0] at hN1
    obtain ⟨h2, hN2⟩ := trackerRun_copyToTop (name := "b2") (newName := "_b2") h1 (by rw [hN1]; rfl); rw [hN1] at hN2
    obtain ⟨h3, hN3⟩ := trackerRun_fieldMul "_a0" "_b2" "_t0" (by decide) h2 (by rw [hN2]; rfl) (by rfl) (by rw [hN2]; rfl) (by rfl)
    rw [hN2] at hN3; dsimp only [List.eraseIdx] at h3 hN3
    obtain ⟨h4, hN4⟩ := trackerRun_copyToTop (name := "a1") (newName := "_a1") h3 (by rw [hN3]; rfl); rw [hN3] at hN4
    obtain ⟨h5, hN5⟩ := trackerRun_copyToTop (name := "b1") (newName := "_b1") h4 (by rw [hN4]; rfl); rw [hN4] at hN5
    obtain ⟨h6, hN6⟩ := trackerRun_fieldMul "_a1" "_b1" "_t1" (by decide) h5 (by rw [hN5]; rfl) (by rfl) (by rw [hN5]; rfl) (by rfl)
    rw [hN5] at hN6; dsimp only [List.eraseIdx] at h6 hN6
    obtain ⟨h7, hN7⟩ := trackerRun_fieldAdd "_t0" "_t1" "_sum01" (by decide) h6 (by rw [hN6]; rfl) (by rfl) (by rw [hN6]; rfl) (by rfl)
    rw [hN6] at hN7; dsimp only [List.eraseIdx] at h7 hN7
    obtain ⟨h8, hN8⟩ := trackerRun_copyToTop (name := "a2") (newName := "_a2") h7 (by rw [hN7]; rfl); rw [hN7] at hN8
    obtain ⟨h9, hN9⟩ := trackerRun_copyToTop (name := "b0") (newName := "_b0") h8 (by rw [hN8]; rfl); rw [hN8] at hN9
    obtain ⟨h10, hN10⟩ := trackerRun_fieldMul "_a2" "_b0" "_t2" (by decide) h9 (by rw [hN9]; rfl) (by rfl) (by rw [hN9]; rfl) (by rfl)
    rw [hN9] at hN10; dsimp only [List.eraseIdx] at h10 hN10
    obtain ⟨h11, hN11⟩ := trackerRun_fieldAdd "_sum01" "_t2" "_direct" (by decide) h10 (by rw [hN10]; rfl) (by rfl) (by rw [hN10]; rfl) (by rfl)
    rw [hN10] at hN11; dsimp only [List.eraseIdx] at h11 hN11
    obtain ⟨h12, hN12⟩ := trackerRun_copyToTop (name := "a3") (newName := "_a3") h11 (by rw [hN11]; rfl); rw [hN11] at hN12
    obtain ⟨h13, hN13⟩ := trackerRun_copyToTop (name := "b3") (newName := "_b3") h12 (by rw [hN12]; rfl); rw [hN12] at hN13
    obtain ⟨h14, hN14⟩ := trackerRun_fieldMul "_a3" "_b3" "_t3" (by decide) h13 (by rw [hN13]; rfl) (by rfl) (by rw [hN13]; rfl) (by rfl)
    rw [hN13] at hN14; dsimp only [List.eraseIdx] at h14 hN14
    obtain ⟨h15, hN15⟩ := trackerRun_fieldMulConst "_t3" BabyBear.fieldW "_wcross" h14 (by rw [hN14]; rfl) (by rfl)
    rw [hN14] at hN15; dsimp only [List.eraseIdx] at h15 hN15
    obtain ⟨h16, hN16⟩ := trackerRun_fieldAdd "_direct" "_wcross" "_r" (by decide) h15 (by rw [hN15]; rfl) (by rfl) (by rw [hN15]; rfl) (by rfl)
    rw [hN15] at hN16; dsimp only [List.eraseIdx] at h16 hN16
    have hFinal := trackerRun_ext4MulEpilogue h16 hN16
    rw [fieldW_eq, bbFieldMul_comm _ bbFieldW] at hFinal
    exact hFinal.2
  · rw [if_neg hC]
    apply runOps_err_of_append _ (runOps_ext4MulCanon_err s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk hC)
    exact ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_ext4MulEpilogue _

theorem runOps_emitBBExt4Mul3 (s0 : StackState) (a0 a1 a2 a3 b0 b1 b2 b3 : Int) (rest : List Value)
    (hStk : s0.stack =
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    runOps emitBBExt4Mul3 s0 =
      if 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
         0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
         0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
         0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbExt4Mul3 a0 a1 a2 a3 b0 b1 b2 b3) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBExt4Mul3 bbExt4Mul3
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
                0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
                0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime
  · rw [if_pos hC]
    obtain ⟨h0, hN0⟩ := trackerRun_ext4MulCanon_ok s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk hC
    obtain ⟨h1, hN1⟩ := trackerRun_copyToTop (name := "a0") (newName := "_a0") h0 (by rw [hN0]; rfl); rw [hN0] at hN1
    obtain ⟨h2, hN2⟩ := trackerRun_copyToTop (name := "b3") (newName := "_b3") h1 (by rw [hN1]; rfl); rw [hN1] at hN2
    obtain ⟨h3, hN3⟩ := trackerRun_fieldMul "_a0" "_b3" "_t0" (by decide) h2 (by rw [hN2]; rfl) (by rfl) (by rw [hN2]; rfl) (by rfl)
    rw [hN2] at hN3; dsimp only [List.eraseIdx] at h3 hN3
    obtain ⟨h4, hN4⟩ := trackerRun_copyToTop (name := "a1") (newName := "_a1") h3 (by rw [hN3]; rfl); rw [hN3] at hN4
    obtain ⟨h5, hN5⟩ := trackerRun_copyToTop (name := "b2") (newName := "_b2") h4 (by rw [hN4]; rfl); rw [hN4] at hN5
    obtain ⟨h6, hN6⟩ := trackerRun_fieldMul "_a1" "_b2" "_t1" (by decide) h5 (by rw [hN5]; rfl) (by rfl) (by rw [hN5]; rfl) (by rfl)
    rw [hN5] at hN6; dsimp only [List.eraseIdx] at h6 hN6
    obtain ⟨h7, hN7⟩ := trackerRun_fieldAdd "_t0" "_t1" "_sum01" (by decide) h6 (by rw [hN6]; rfl) (by rfl) (by rw [hN6]; rfl) (by rfl)
    rw [hN6] at hN7; dsimp only [List.eraseIdx] at h7 hN7
    obtain ⟨h8, hN8⟩ := trackerRun_copyToTop (name := "a2") (newName := "_a2") h7 (by rw [hN7]; rfl); rw [hN7] at hN8
    obtain ⟨h9, hN9⟩ := trackerRun_copyToTop (name := "b1") (newName := "_b1") h8 (by rw [hN8]; rfl); rw [hN8] at hN9
    obtain ⟨h10, hN10⟩ := trackerRun_fieldMul "_a2" "_b1" "_t2" (by decide) h9 (by rw [hN9]; rfl) (by rfl) (by rw [hN9]; rfl) (by rfl)
    rw [hN9] at hN10; dsimp only [List.eraseIdx] at h10 hN10
    obtain ⟨h11, hN11⟩ := trackerRun_fieldAdd "_sum01" "_t2" "_sum012" (by decide) h10 (by rw [hN10]; rfl) (by rfl) (by rw [hN10]; rfl) (by rfl)
    rw [hN10] at hN11; dsimp only [List.eraseIdx] at h11 hN11
    obtain ⟨h12, hN12⟩ := trackerRun_copyToTop (name := "a3") (newName := "_a3") h11 (by rw [hN11]; rfl); rw [hN11] at hN12
    obtain ⟨h13, hN13⟩ := trackerRun_copyToTop (name := "b0") (newName := "_b0") h12 (by rw [hN12]; rfl); rw [hN12] at hN13
    obtain ⟨h14, hN14⟩ := trackerRun_fieldMul "_a3" "_b0" "_t3" (by decide) h13 (by rw [hN13]; rfl) (by rfl) (by rw [hN13]; rfl) (by rfl)
    rw [hN13] at hN14; dsimp only [List.eraseIdx] at h14 hN14
    obtain ⟨h15, hN15⟩ := trackerRun_fieldAdd "_sum012" "_t3" "_r" (by decide) h14 (by rw [hN14]; rfl) (by rfl) (by rw [hN14]; rfl) (by rfl)
    rw [hN14] at hN15; dsimp only [List.eraseIdx] at h15 hN15
    exact (trackerRun_ext4MulEpilogue h15 hN15).2
  · rw [if_neg hC]
    apply runOps_err_of_append _ (runOps_ext4MulCanon_err s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk hC)
    exact ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_ext4MulEpilogue _

theorem runOps_emitBBExt4Inv0 (s0 : StackState) (a0 a1 a2 a3 : Int) (rest : List Value)
    (hStk : s0.stack = [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    runOps emitBBExt4Inv0 s0 =
      if 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
         0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbExt4Inv0 a0 a1 a2 a3) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBExt4Inv0 bbExt4Inv0
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime
  · rw [if_pos hC]
    obtain ⟨hCv, hNCv⟩ := trackerRun_ext4InvCanon_ok s0 a0 a1 a2 a3 rest hStk hC
    obtain ⟨norm1, hP, hNP⟩ := trackerRun_ext4InvPrologue s0 a0 a1 a2 a3 rest hCv hNCv
    obtain ⟨h1, hN1⟩ := trackerRun_copyToTop (name := "a0") (newName := "_ea0") hP (by rw [hNP]; rfl); rw [hNP] at hN1
    obtain ⟨h2, hN2⟩ := trackerRun_copyToTop (name := "_inv_n0") (newName := "_ein0") h1 (by rw [hN1]; rfl); rw [hN1] at hN2
    obtain ⟨h3, hN3⟩ := trackerRun_fieldMul "_ea0" "_ein0" "_ep0" (by decide) h2 (by rw [hN2]; rfl) (by rfl) (by rw [hN2]; rfl) (by rfl)
    rw [hN2] at hN3; dsimp only [List.eraseIdx] at h3 hN3
    obtain ⟨h4, hN4⟩ := trackerRun_copyToTop (name := "a2") (newName := "_ea2") h3 (by rw [hN3]; rfl); rw [hN3] at hN4
    obtain ⟨h5, hN5⟩ := trackerRun_copyToTop (name := "_inv_n1") (newName := "_ein1") h4 (by rw [hN4]; rfl); rw [hN4] at hN5
    obtain ⟨h6, hN6⟩ := trackerRun_fieldMul "_ea2" "_ein1" "_ep1" (by decide) h5 (by rw [hN5]; rfl) (by rfl) (by rw [hN5]; rfl) (by rfl)
    rw [hN5] at hN6; dsimp only [List.eraseIdx] at h6 hN6
    obtain ⟨h7, hN7⟩ := trackerRun_fieldMulConst "_ep1" BabyBear.fieldW "_wep1" h6 (by rw [hN6]; rfl) (by rfl)
    rw [hN6] at hN7; dsimp only [List.eraseIdx] at h7 hN7
    obtain ⟨h8, hN8⟩ := trackerRun_fieldAdd "_ep0" "_wep1" "_r" (by decide) h7 (by rw [hN7]; rfl) (by rfl) (by rw [hN7]; rfl) (by rfl)
    rw [hN7] at hN8; dsimp only [List.eraseIdx] at h8 hN8
    have hFinal := trackerRun_ext4InvEpilogue h8 hN8
    rw [fieldW_eq, bbFieldMul_comm _ bbFieldW] at hFinal
    exact hFinal.2
  · rw [if_neg hC]
    apply runOps_err_of_append _ (runOps_ext4InvCanon_err s0 a0 a1 a2 a3 rest hStk hC)
    exact ops_append_trans (ops_append_ext4InvPrologue _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_ext4InvEpilogue _

theorem runOps_emitBBExt4Inv1 (s0 : StackState) (a0 a1 a2 a3 : Int) (rest : List Value)
    (hStk : s0.stack = [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    runOps emitBBExt4Inv1 s0 =
      if 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
         0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbExt4Inv1 a0 a1 a2 a3) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBExt4Inv1 bbExt4Inv1
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime
  · rw [if_pos hC]
    obtain ⟨hCv, hNCv⟩ := trackerRun_ext4InvCanon_ok s0 a0 a1 a2 a3 rest hStk hC
    obtain ⟨norm1, hP, hNP⟩ := trackerRun_ext4InvPrologue s0 a0 a1 a2 a3 rest hCv hNCv
    obtain ⟨h1, hN1⟩ := trackerRun_copyToTop (name := "a1") (newName := "_oa1") hP (by rw [hNP]; rfl); rw [hNP] at hN1
    obtain ⟨h2, hN2⟩ := trackerRun_copyToTop (name := "_inv_n0") (newName := "_oin0") h1 (by rw [hN1]; rfl); rw [hN1] at hN2
    obtain ⟨h3, hN3⟩ := trackerRun_fieldMul "_oa1" "_oin0" "_op0" (by decide) h2 (by rw [hN2]; rfl) (by rfl) (by rw [hN2]; rfl) (by rfl)
    rw [hN2] at hN3; dsimp only [List.eraseIdx] at h3 hN3
    obtain ⟨h4, hN4⟩ := trackerRun_copyToTop (name := "a3") (newName := "_oa3") h3 (by rw [hN3]; rfl); rw [hN3] at hN4
    obtain ⟨h5, hN5⟩ := trackerRun_copyToTop (name := "_inv_n1") (newName := "_oin1") h4 (by rw [hN4]; rfl); rw [hN4] at hN5
    obtain ⟨h6, hN6⟩ := trackerRun_fieldMul "_oa3" "_oin1" "_op1" (by decide) h5 (by rw [hN5]; rfl) (by rfl) (by rw [hN5]; rfl) (by rfl)
    rw [hN5] at hN6; dsimp only [List.eraseIdx] at h6 hN6
    obtain ⟨h7, hN7⟩ := trackerRun_fieldMulConst "_op1" BabyBear.fieldW "_wop1" h6 (by rw [hN6]; rfl) (by rfl)
    rw [hN6] at hN7; dsimp only [List.eraseIdx] at h7 hN7
    obtain ⟨h8, hN8⟩ := trackerRun_fieldAdd "_op0" "_wop1" "_odd0" (by decide) h7 (by rw [hN7]; rfl) (by rfl) (by rw [hN7]; rfl) (by rfl)
    rw [hN7] at hN8; dsimp only [List.eraseIdx] at h8 hN8
    obtain ⟨h9, hN9⟩ := trackerRun_pushInt_nm "_zero1" 0 h8
    rw [hN8] at hN9
    obtain ⟨h10, hN10⟩ := trackerRun_fieldSub "_zero1" "_odd0" "_r" (by decide) h9 (by rw [hN9]; rfl) (by rfl) (by rw [hN9]; rfl) (by rfl)
    rw [hN9] at hN10; dsimp only [List.eraseIdx] at h10 hN10
    have hFinal := trackerRun_ext4InvEpilogue h10 hN10
    rw [fieldW_eq, bbFieldMul_comm _ bbFieldW] at hFinal
    exact hFinal.2
  · rw [if_neg hC]
    apply runOps_err_of_append _ (runOps_ext4InvCanon_err s0 a0 a1 a2 a3 rest hStk hC)
    exact ops_append_trans (ops_append_ext4InvPrologue _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldMulConst _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_pushInt _ _ _) <|
      ops_append_trans (ops_append_fieldSub _ _ _ _) <|
      ops_append_ext4InvEpilogue _

theorem runOps_emitBBExt4Inv2 (s0 : StackState) (a0 a1 a2 a3 : Int) (rest : List Value)
    (hStk : s0.stack = [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    runOps emitBBExt4Inv2 s0 =
      if 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
         0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbExt4Inv2 a0 a1 a2 a3) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBExt4Inv2 bbExt4Inv2
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime
  · rw [if_pos hC]
    obtain ⟨hCv, hNCv⟩ := trackerRun_ext4InvCanon_ok s0 a0 a1 a2 a3 rest hStk hC
    obtain ⟨norm1, hP, hNP⟩ := trackerRun_ext4InvPrologue s0 a0 a1 a2 a3 rest hCv hNCv
    obtain ⟨h1, hN1⟩ := trackerRun_copyToTop (name := "a0") (newName := "_ea0") hP (by rw [hNP]; rfl); rw [hNP] at hN1
    obtain ⟨h2, hN2⟩ := trackerRun_copyToTop (name := "_inv_n1") (newName := "_ein1") h1 (by rw [hN1]; rfl); rw [hN1] at hN2
    obtain ⟨h3, hN3⟩ := trackerRun_fieldMul "_ea0" "_ein1" "_ep0" (by decide) h2 (by rw [hN2]; rfl) (by rfl) (by rw [hN2]; rfl) (by rfl)
    rw [hN2] at hN3; dsimp only [List.eraseIdx] at h3 hN3
    obtain ⟨h4, hN4⟩ := trackerRun_copyToTop (name := "a2") (newName := "_ea2") h3 (by rw [hN3]; rfl); rw [hN3] at hN4
    obtain ⟨h5, hN5⟩ := trackerRun_copyToTop (name := "_inv_n0") (newName := "_ein0") h4 (by rw [hN4]; rfl); rw [hN4] at hN5
    obtain ⟨h6, hN6⟩ := trackerRun_fieldMul "_ea2" "_ein0" "_ep1" (by decide) h5 (by rw [hN5]; rfl) (by rfl) (by rw [hN5]; rfl) (by rfl)
    rw [hN5] at hN6; dsimp only [List.eraseIdx] at h6 hN6
    obtain ⟨h7, hN7⟩ := trackerRun_fieldAdd "_ep0" "_ep1" "_r" (by decide) h6 (by rw [hN6]; rfl) (by rfl) (by rw [hN6]; rfl) (by rfl)
    rw [hN6] at hN7; dsimp only [List.eraseIdx] at h7 hN7
    exact (trackerRun_ext4InvEpilogue h7 hN7).2
  · rw [if_neg hC]
    apply runOps_err_of_append _ (runOps_ext4InvCanon_err s0 a0 a1 a2 a3 rest hStk hC)
    exact ops_append_trans (ops_append_ext4InvPrologue _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_ext4InvEpilogue _

theorem runOps_emitBBExt4Inv3 (s0 : StackState) (a0 a1 a2 a3 : Int) (rest : List Value)
    (hStk : s0.stack = [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    runOps emitBBExt4Inv3 s0 =
      if 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
         0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime then
        .ok { s0 with stack := .vBigint (bbExt4Inv3 a0 a1 a2 a3) :: rest }
      else
        .error .assertFailed := by
  unfold emitBBExt4Inv3 bbExt4Inv3
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime
  · rw [if_pos hC]
    obtain ⟨hCv, hNCv⟩ := trackerRun_ext4InvCanon_ok s0 a0 a1 a2 a3 rest hStk hC
    obtain ⟨norm1, hP, hNP⟩ := trackerRun_ext4InvPrologue s0 a0 a1 a2 a3 rest hCv hNCv
    obtain ⟨h1, hN1⟩ := trackerRun_copyToTop (name := "a1") (newName := "_oa1") hP (by rw [hNP]; rfl); rw [hNP] at hN1
    obtain ⟨h2, hN2⟩ := trackerRun_copyToTop (name := "_inv_n1") (newName := "_oin1") h1 (by rw [hN1]; rfl); rw [hN1] at hN2
    obtain ⟨h3, hN3⟩ := trackerRun_fieldMul "_oa1" "_oin1" "_op0" (by decide) h2 (by rw [hN2]; rfl) (by rfl) (by rw [hN2]; rfl) (by rfl)
    rw [hN2] at hN3; dsimp only [List.eraseIdx] at h3 hN3
    obtain ⟨h4, hN4⟩ := trackerRun_copyToTop (name := "a3") (newName := "_oa3") h3 (by rw [hN3]; rfl); rw [hN3] at hN4
    obtain ⟨h5, hN5⟩ := trackerRun_copyToTop (name := "_inv_n0") (newName := "_oin0") h4 (by rw [hN4]; rfl); rw [hN4] at hN5
    obtain ⟨h6, hN6⟩ := trackerRun_fieldMul "_oa3" "_oin0" "_op1" (by decide) h5 (by rw [hN5]; rfl) (by rfl) (by rw [hN5]; rfl) (by rfl)
    rw [hN5] at hN6; dsimp only [List.eraseIdx] at h6 hN6
    obtain ⟨h7, hN7⟩ := trackerRun_fieldAdd "_op0" "_op1" "_odd1" (by decide) h6 (by rw [hN6]; rfl) (by rfl) (by rw [hN6]; rfl) (by rfl)
    rw [hN6] at hN7; dsimp only [List.eraseIdx] at h7 hN7
    obtain ⟨h8, hN8⟩ := trackerRun_pushInt_nm "_zero3" 0 h7
    rw [hN7] at hN8
    obtain ⟨h9, hN9⟩ := trackerRun_fieldSub "_zero3" "_odd1" "_r" (by decide) h8 (by rw [hN8]; rfl) (by rfl) (by rw [hN8]; rfl) (by rfl)
    rw [hN8] at hN9; dsimp only [List.eraseIdx] at h9 hN9
    exact (trackerRun_ext4InvEpilogue h9 hN9).2
  · rw [if_neg hC]
    apply runOps_err_of_append _ (runOps_ext4InvCanon_err s0 a0 a1 a2 a3 rest hStk hC)
    exact ops_append_trans (ops_append_ext4InvPrologue _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_copyToTop _ _ _) <|
      ops_append_trans (ops_append_fieldMul _ _ _ _) <|
      ops_append_trans (ops_append_fieldAdd _ _ _ _) <|
      ops_append_trans (ops_append_pushInt _ _ _) <|
      ops_append_trans (ops_append_fieldSub _ _ _ _) <|
      ops_append_ext4InvEpilogue _

/-! ## 8. `noFlatIfTokens` for All 12 BabyBear Builtins -/

theorem noFlatIfTokens_fieldMod {t : Tracker} (a res : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (fieldMod t a res).ops.toList = true :=
  noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ hT) (by simp [noFlatIfTokens])

theorem noFlatIfTokens_fieldAdd {t : Tracker} (a b res : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (fieldAdd t a b res).ops.toList = true :=
  noFlatIfTokens_rawBlock _ _ _
    (noFlatIfTokens_toTop _
      (noFlatIfTokens_rawBlock _ _ _
        (noFlatIfTokens_toTop _ (noFlatIfTokens_toTop _ hT))
        (by simp [noFlatIfTokens])))
    (by simp [noFlatIfTokens])

theorem noFlatIfTokens_fieldSub {t : Tracker} (a b res : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (fieldSub t a b res).ops.toList = true :=
  noFlatIfTokens_fieldMod _ _
    (noFlatIfTokens_rawBlock _ _ _
      (noFlatIfTokens_toTop _ (noFlatIfTokens_toTop _ hT))
      (by simp [noFlatIfTokens]))

theorem noFlatIfTokens_fieldMul {t : Tracker} (a b res : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (fieldMul t a b res).ops.toList = true :=
  noFlatIfTokens_rawBlock _ _ _
    (noFlatIfTokens_toTop _
      (noFlatIfTokens_rawBlock _ _ _
        (noFlatIfTokens_toTop _ (noFlatIfTokens_toTop _ hT))
        (by simp [noFlatIfTokens])))
    (by simp [noFlatIfTokens])

theorem noFlatIfTokens_fieldSqr {t : Tracker} (a res : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (fieldSqr t a res).ops.toList = true :=
  noFlatIfTokens_fieldMul _ _ _ (noFlatIfTokens_copyToTop _ _ hT)

theorem noFlatIfTokens_fieldMulConst {t : Tracker} (a : String) (c : Int) (res : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (fieldMulConst t a c res).ops.toList = true :=
  noFlatIfTokens_rawBlock _ _ _
    (noFlatIfTokens_toTop _
      (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ hT) (by simp [noFlatIfTokens])))
    (by simp [noFlatIfTokens])

theorem noFlatIfTokens_fieldInvLoop : ∀ (steps : Nat) (t : Tracker) (aName : String),
    noFlatIfTokens t.ops.toList = true →
    noFlatIfTokens (fieldInvLoop steps t aName).ops.toList = true
  | 0, _, _, hT => hT
  | k + 1, t, aName, hT => by
      unfold fieldInvLoop
      have h1 := noFlatIfTokens_rename "_inv_r" (noFlatIfTokens_fieldSqr "_inv_r" "_inv_r2" hT)
      apply noFlatIfTokens_fieldInvLoop k
      split
      · exact noFlatIfTokens_rename "_inv_r"
          (noFlatIfTokens_fieldMul "_inv_r" "_inv_a" "_inv_m" (noFlatIfTokens_copyToTop aName "_inv_a" h1))
      · exact h1

theorem noFlatIfTokens_fieldInv {t : Tracker} (a res : String)
    (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (fieldInv t a res).ops.toList = true :=
  noFlatIfTokens_rename _
    (noFlatIfTokens_toTop _
      (noFlatIfTokens_drop
        (noFlatIfTokens_toTop _
          (noFlatIfTokens_fieldInvLoop 30 _ _
            (noFlatIfTokens_copyToTop _ _ hT)))))

theorem noFlatIfTokens_emitCanonVerify (p : Int) : ∀ (ns : List String) (t : Tracker),
    noFlatIfTokens t.ops.toList = true →
    noFlatIfTokens (emitCanonVerify t p ns).ops.toList = true
  | [], _, hT => hT
  | _ :: rest, _, hT =>
      noFlatIfTokens_emitCanonVerify p rest _
        (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_copyToTop _ _ hT) (by simp [noFlatIfTokens]))

theorem noFlatIfTokens_dropNames : ∀ (ns : List String) (t : Tracker),
    noFlatIfTokens t.ops.toList = true →
    noFlatIfTokens (dropNames t ns).ops.toList = true
  | [], _, hT => hT
  | _ :: rest, t, hT => by
      simp only [dropNames, List.foldl_cons]
      exact noFlatIfTokens_dropNames rest (t.toTop _).drop (noFlatIfTokens_drop (noFlatIfTokens_toTop _ hT))

theorem noFlatIfTokens_ext4MulEpilogue {t : Tracker} (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (ext4MulEpilogue t).ops.toList = true := by
  unfold ext4MulEpilogue
  dsimp only
  apply noFlatIfTokens_rename
  apply noFlatIfTokens_toTop
  exact noFlatIfTokens_dropNames _ t hT

theorem noFlatIfTokens_ext4InvEpilogue {t : Tracker} (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (ext4InvEpilogue t).ops.toList = true := by
  unfold ext4InvEpilogue
  dsimp only
  apply noFlatIfTokens_rename
  apply noFlatIfTokens_toTop
  exact noFlatIfTokens_dropNames _ t hT

theorem noFlatIfTokens_ext4InvPrologue {t : Tracker} (hT : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (ext4InvPrologue t).ops.toList = true := by
  unfold ext4InvPrologue
  have h1 := noFlatIfTokens_copyToTop "a0" "_a0c" hT
  have h2 := noFlatIfTokens_fieldSqr "_a0c" "_a0sq" h1
  have h3 := noFlatIfTokens_copyToTop "a2" "_a2c" h2
  have h4 := noFlatIfTokens_fieldSqr "_a2c" "_a2sq" h3
  have h5 := noFlatIfTokens_fieldMulConst "_a2sq" BabyBear.fieldW "_wa2sq" h4
  have h6 := noFlatIfTokens_fieldAdd "_a0sq" "_wa2sq" "_n0a" h5
  have h7 := noFlatIfTokens_copyToTop "a1" "_a1c" h6
  have h8 := noFlatIfTokens_copyToTop "a3" "_a3c" h7
  have h9 := noFlatIfTokens_fieldMul "_a1c" "_a3c" "_a1a3" h8
  have h10 := noFlatIfTokens_fieldMulConst "_a1a3" ((BabyBear.fieldW * 2) % BabyBear.fieldP) "_2wa1a3" h9
  have h11 := noFlatIfTokens_fieldSub "_n0a" "_2wa1a3" "_norm0" h10
  have h12 := noFlatIfTokens_copyToTop "a0" "_a0d" h11
  have h13 := noFlatIfTokens_copyToTop "a2" "_a2d" h12
  have h14 := noFlatIfTokens_fieldMul "_a0d" "_a2d" "_a0a2" h13
  have h15 := noFlatIfTokens_fieldMulConst "_a0a2" 2 "_2a0a2" h14
  have h16 := noFlatIfTokens_copyToTop "a1" "_a1d" h15
  have h17 := noFlatIfTokens_fieldSqr "_a1d" "_a1sq" h16
  have h18 := noFlatIfTokens_fieldSub "_2a0a2" "_a1sq" "_n1a" h17
  have h19 := noFlatIfTokens_copyToTop "a3" "_a3d" h18
  have h20 := noFlatIfTokens_fieldSqr "_a3d" "_a3sq" h19
  have h21 := noFlatIfTokens_fieldMulConst "_a3sq" BabyBear.fieldW "_wa3sq" h20
  have h22 := noFlatIfTokens_fieldSub "_n1a" "_wa3sq" "_norm1" h21
  have h23 := noFlatIfTokens_copyToTop "_norm0" "_n0copy" h22
  have h24 := noFlatIfTokens_fieldSqr "_n0copy" "_n0sq" h23
  have h25 := noFlatIfTokens_copyToTop "_norm1" "_n1copy" h24
  have h26 := noFlatIfTokens_fieldSqr "_n1copy" "_n1sq" h25
  have h27 := noFlatIfTokens_fieldMulConst "_n1sq" BabyBear.fieldW "_wn1sq" h26
  have h28 := noFlatIfTokens_fieldSub "_n0sq" "_wn1sq" "_det" h27
  have h29 := noFlatIfTokens_fieldInv "_det" "_scalar" h28
  have h30 := noFlatIfTokens_copyToTop "_scalar" "_sc0" h29
  have h31 := noFlatIfTokens_fieldMul "_norm0" "_sc0" "_inv_n0" h30
  have h32 := noFlatIfTokens_copyToTop "_norm1" "_neg_n1_pre" h31
  have h33 := noFlatIfTokens_pushInt "_pval" BabyBear.fieldP h32
  have h34 := noFlatIfTokens_toTop "_neg_n1_pre" h33
  have h35 := noFlatIfTokens_rawBlock 2 (some "_neg_n1_sub") [.opcode "OP_SUB"] h34 (by simp [noFlatIfTokens])
  have h36 := noFlatIfTokens_fieldMod "_neg_n1_sub" "_neg_norm1" h35
  exact noFlatIfTokens_fieldMul "_neg_norm1" "_scalar" "_inv_n1" h36

theorem noFlatIfTokens_emitBBFieldAdd : noFlatIfTokens emitBBFieldAdd = true :=
  noFlatIfTokens_fieldAdd _ _ _ (noFlatIfTokens_emitCanonVerify _ _ _ (noFlatIfTokens_init _))

theorem noFlatIfTokens_emitBBFieldSub : noFlatIfTokens emitBBFieldSub = true :=
  noFlatIfTokens_fieldSub _ _ _ (noFlatIfTokens_emitCanonVerify _ _ _ (noFlatIfTokens_init _))

theorem noFlatIfTokens_emitBBFieldMul : noFlatIfTokens emitBBFieldMul = true :=
  noFlatIfTokens_fieldMul _ _ _ (noFlatIfTokens_emitCanonVerify _ _ _ (noFlatIfTokens_init _))

theorem noFlatIfTokens_emitBBFieldInv : noFlatIfTokens emitBBFieldInv = true :=
  noFlatIfTokens_fieldInv _ _ (noFlatIfTokens_emitCanonVerify _ _ _ (noFlatIfTokens_init _))

theorem noFlatIfTokens_emitBBExt4Mul0 : noFlatIfTokens emitBBExt4Mul0 = true := by
  unfold emitBBExt4Mul0
  exact noFlatIfTokens_ext4MulEpilogue <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMulConst _ _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_emitCanonVerify _ _ _ <|
    noFlatIfTokens_init _

theorem noFlatIfTokens_emitBBExt4Mul1 : noFlatIfTokens emitBBExt4Mul1 = true := by
  unfold emitBBExt4Mul1
  exact noFlatIfTokens_ext4MulEpilogue <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMulConst _ _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_emitCanonVerify _ _ _ <|
    noFlatIfTokens_init _

theorem noFlatIfTokens_emitBBExt4Mul2 : noFlatIfTokens emitBBExt4Mul2 = true := by
  unfold emitBBExt4Mul2
  exact noFlatIfTokens_ext4MulEpilogue <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMulConst _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_emitCanonVerify _ _ _ <|
    noFlatIfTokens_init _

theorem noFlatIfTokens_emitBBExt4Mul3 : noFlatIfTokens emitBBExt4Mul3 = true := by
  unfold emitBBExt4Mul3
  exact noFlatIfTokens_ext4MulEpilogue <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_emitCanonVerify _ _ _ <|
    noFlatIfTokens_init _

theorem noFlatIfTokens_emitBBExt4Inv0 : noFlatIfTokens emitBBExt4Inv0 = true := by
  unfold emitBBExt4Inv0
  exact noFlatIfTokens_ext4InvEpilogue <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMulConst _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_ext4InvPrologue <| noFlatIfTokens_emitCanonVerify _ _ _ <| noFlatIfTokens_init _

theorem noFlatIfTokens_emitBBExt4Inv1 : noFlatIfTokens emitBBExt4Inv1 = true := by
  unfold emitBBExt4Inv1
  exact noFlatIfTokens_ext4InvEpilogue <|
    noFlatIfTokens_fieldSub _ _ _ <|
    noFlatIfTokens_pushInt _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMulConst _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_ext4InvPrologue <| noFlatIfTokens_emitCanonVerify _ _ _ <| noFlatIfTokens_init _

theorem noFlatIfTokens_emitBBExt4Inv2 : noFlatIfTokens emitBBExt4Inv2 = true := by
  unfold emitBBExt4Inv2
  exact noFlatIfTokens_ext4InvEpilogue <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_ext4InvPrologue <| noFlatIfTokens_emitCanonVerify _ _ _ <| noFlatIfTokens_init _

theorem noFlatIfTokens_emitBBExt4Inv3 : noFlatIfTokens emitBBExt4Inv3 = true := by
  unfold emitBBExt4Inv3
  exact noFlatIfTokens_ext4InvEpilogue <|
    noFlatIfTokens_fieldSub _ _ _ <|
    noFlatIfTokens_pushInt _ _ <|
    noFlatIfTokens_fieldAdd _ _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_fieldMul _ _ _ <|
    noFlatIfTokens_copyToTop _ _ <| noFlatIfTokens_copyToTop _ _ <|
    noFlatIfTokens_ext4InvPrologue <| noFlatIfTokens_emitCanonVerify _ _ _ <| noFlatIfTokens_init _

/-! ## 9. Unified BabyBear Builtin Dispatch Helper (for `MethodExt` & `StatefulCrypto`) -/

/-- Arity of each of the 12 BabyBear builtins (`none` for all other names). -/
def babyBearArity (func : String) : Option Nat :=
  if func == "bbFieldAdd" || func == "bbFieldSub" || func == "bbFieldMul" then some 2
  else if func == "bbFieldInv" then some 1
  else if func == "bbExt4Mul0" || func == "bbExt4Mul1" ||
          func == "bbExt4Mul2" || func == "bbExt4Mul3" then some 8
  else if func == "bbExt4Inv0" || func == "bbExt4Inv1" ||
          func == "bbExt4Inv2" || func == "bbExt4Inv3" then some 4
  else none

/-- Exact body op list emitted by `Lower.lowerBabyBearBuiltinOpsLive` for `func`. -/
def babyBearBody (func : String) : List StackOp :=
  if func = "bbFieldAdd" then emitBBFieldAdd
  else if func = "bbFieldSub" then emitBBFieldSub
  else if func = "bbFieldMul" then emitBBFieldMul
  else if func = "bbFieldInv" then emitBBFieldInv
  else if func = "bbExt4Mul0" then emitBBExt4Mul0
  else if func = "bbExt4Mul1" then emitBBExt4Mul1
  else if func = "bbExt4Mul2" then emitBBExt4Mul2
  else if func = "bbExt4Mul3" then emitBBExt4Mul3
  else if func = "bbExt4Inv0" then emitBBExt4Inv0
  else if func = "bbExt4Inv1" then emitBBExt4Inv1
  else if func = "bbExt4Inv2" then emitBBExt4Inv2
  else if func = "bbExt4Inv3" then emitBBExt4Inv3
  else [.opcode "OP_RUNAR_UNKNOWN_BABYBEAR_BUILTIN"]

theorem lowerValueP_call_babyBear (progMethods : List ANF.ANFMethod) (props : List ANF.ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : Lower.StackMap) (bn func : String)
    (args : List String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    {k : Nat} (h : babyBearArity func = some k) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call func args) rawSlots insideBranch arrayElems =
      let (ops, sm') := Lower.lowerBabyBearBuiltinOpsLive sm bn func args idx lu outerProt
      (ops, sm', lb) := by
  have hStep : ∀ (s : String),
      s.startsWith "extract" = false →
      (s = "bbFieldAdd" ∨ s = "bbFieldSub" ∨ s = "bbFieldMul" ∨ s = "bbFieldInv" ∨
       s = "bbExt4Mul0" ∨ s = "bbExt4Mul1" ∨ s = "bbExt4Mul2" ∨ s = "bbExt4Mul3" ∨
       s = "bbExt4Inv0" ∨ s = "bbExt4Inv1" ∨ s = "bbExt4Inv2" ∨ s = "bbExt4Inv3") →
      Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
        (.call s args) rawSlots insideBranch arrayElems =
        let (ops, sm') := Lower.lowerBabyBearBuiltinOpsLive sm bn s args idx lu outerProt
        (ops, sm', lb) := by
    intro s hExt hIn
    rcases hIn with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> (
      unfold Lower.lowerValueP Lower.isExtractor
      simp only [hExt, String.reduceEq, decide_false, decide_true,
        Bool.or_false, Bool.or_true, Bool.false_eq_true, ↓reduceIte])
  unfold babyBearArity at h
  split at h
  · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc
    rcases hc with (rfl | rfl) | rfl
    · exact hStep _ (by decide +kernel) (by simp)
    · exact hStep _ (by decide +kernel) (by simp)
    · exact hStep _ (by decide +kernel) (by simp)
  · split at h
    · rename_i hc; simp only [beq_iff_eq] at hc; subst hc
      exact hStep _ (by decide +kernel) (by simp)
    · split at h
      · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc
        rcases hc with ((rfl | rfl) | rfl) | rfl
        · exact hStep _ (by decide +kernel) (by simp)
        · exact hStep _ (by decide +kernel) (by simp)
        · exact hStep _ (by decide +kernel) (by simp)
        · exact hStep _ (by decide +kernel) (by simp)
      · split at h
        · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc
          rcases hc with ((rfl | rfl) | rfl) | rfl
          · exact hStep _ (by decide +kernel) (by simp)
          · exact hStep _ (by decide +kernel) (by simp)
          · exact hStep _ (by decide +kernel) (by simp)
          · exact hStep _ (by decide +kernel) (by simp)
        · cases h

theorem isBabyBear_disj_of_arity_some {func : String} {k : Nat} (h : babyBearArity func = some k) :
    (func == "bbFieldAdd" || func == "bbFieldSub" || func == "bbFieldMul" || func == "bbFieldInv" ||
     func == "bbExt4Mul0" || func == "bbExt4Mul1" || func == "bbExt4Mul2" || func == "bbExt4Mul3" ||
     func == "bbExt4Inv0" || func == "bbExt4Inv1" || func == "bbExt4Inv2" || func == "bbExt4Inv3") = true := by
  unfold babyBearArity at h
  split at h
  · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc ⊢; rcases hc with (rfl | rfl) | rfl <;> simp
  · split at h
    · rename_i hc; simp only [beq_iff_eq] at hc; subst hc; rfl
    · split at h
      · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc ⊢
        rcases hc with ((rfl | rfl) | rfl) | rfl <;> simp
      · split at h
        · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc ⊢
          rcases hc with ((rfl | rfl) | rfl) | rfl <;> simp
        · cases h

theorem lowerBabyBearBuiltinOpsLive_eq (sm : Lower.StackMap) (bn func : String)
    (args : List String) (idx : Nat) (lu : List (String × Nat)) (outerProt : List String) :
    Lower.lowerBabyBearBuiltinOpsLive sm bn func args idx lu outerProt =
      let (argOps, sm1) := Lower.lowerArgsLive idx lu outerProt args sm args
      (argOps ++ babyBearBody func, (sm1.popN args.length).push bn) := rfl

theorem noFlatIfTokens_babyBearBody {func : String} {k : Nat}
    (h : babyBearArity func = some k) :
    noFlatIfTokens (babyBearBody func) = true := by
  unfold babyBearArity at h
  split at h
  · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc
    rcases hc with (rfl | rfl) | rfl
    · exact noFlatIfTokens_emitBBFieldAdd
    · exact noFlatIfTokens_emitBBFieldSub
    · exact noFlatIfTokens_emitBBFieldMul
  · split at h
    · rename_i hc; simp only [beq_iff_eq] at hc; subst hc
      exact noFlatIfTokens_emitBBFieldInv
    · split at h
      · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc
        rcases hc with ((rfl | rfl) | rfl) | rfl
        · exact noFlatIfTokens_emitBBExt4Mul0
        · exact noFlatIfTokens_emitBBExt4Mul1
        · exact noFlatIfTokens_emitBBExt4Mul2
        · exact noFlatIfTokens_emitBBExt4Mul3
      · split at h
        · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc
          rcases hc with ((rfl | rfl) | rfl) | rfl
          · exact noFlatIfTokens_emitBBExt4Inv0
          · exact noFlatIfTokens_emitBBExt4Inv1
          · exact noFlatIfTokens_emitBBExt4Inv2
          · exact noFlatIfTokens_emitBBExt4Inv3
        · cases h

theorem isStatefulBuiltinOverride_false_of_babyBear {func : String} {k : Nat}
    (h : babyBearArity func = some k) :
    ANF.Eval.isStatefulBuiltinOverride func = false := by
  unfold babyBearArity at h
  split at h
  · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc
    rcases hc with (rfl | rfl) | rfl <;> decide +kernel
  · split at h
    · rename_i hc; simp only [beq_iff_eq] at hc; subst hc; decide +kernel
    · split at h
      · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc
        rcases hc with ((rfl | rfl) | rfl) | rfl <;> decide +kernel
      · split at h
        · rename_i hc; simp only [Bool.or_eq_true, beq_iff_eq] at hc
          rcases hc with ((rfl | rfl) | rfl) | rfl <;> decide +kernel
        · cases h

private theorem runOps_babyBearBody_sim_ext4Mul {func : String} {a0 a1 a2 a3 b0 b1 b2 b3 : Int}
    {rest : List Value} {s0 : StackState}
    (hc : func = "bbExt4Mul0" ∨ func = "bbExt4Mul1" ∨ func = "bbExt4Mul2" ∨ func = "bbExt4Mul3")
    (hStk' : s0.stack =
      [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
       .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    (∃ vRes, ANF.Eval.callBuiltin? func
               [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3,
                .vBigint b0, .vBigint b1, .vBigint b2, .vBigint b3] = .ok (some vRes) ∧
             runOps (babyBearBody func) s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func
                [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3,
                 .vBigint b0, .vBigint b1, .vBigint b2, .vBigint b3] = .error e1 ∧
              runOps (babyBearBody func) s0 = .error e2) := by
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime ∧
                0 ≤ b0 ∧ b0 < bbFieldPrime ∧ 0 ≤ b1 ∧ b1 < bbFieldPrime ∧
                0 ≤ b2 ∧ b2 < bbFieldPrime ∧ 0 ≤ b3 ∧ b3 < bbFieldPrime
  · rcases hc with rfl | rfl | rfl | rfl
    · left; refine ⟨.vBigint (bbExt4Mul0 a0 a1 a2 a3 b0 b1 b2 b3), by simp only [ANF.Eval.callBuiltin?, Pure.pure, Except.pure]; rw [if_pos hC], ?_, trivial⟩
      have hR := runOps_emitBBExt4Mul0 s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk'; rw [if_pos hC] at hR; exact hR
    · left; refine ⟨.vBigint (bbExt4Mul1 a0 a1 a2 a3 b0 b1 b2 b3), by simp only [ANF.Eval.callBuiltin?, Pure.pure, Except.pure]; rw [if_pos hC], ?_, trivial⟩
      have hR := runOps_emitBBExt4Mul1 s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk'; rw [if_pos hC] at hR; exact hR
    · left; refine ⟨.vBigint (bbExt4Mul2 a0 a1 a2 a3 b0 b1 b2 b3), by simp only [ANF.Eval.callBuiltin?, Pure.pure, Except.pure]; rw [if_pos hC], ?_, trivial⟩
      have hR := runOps_emitBBExt4Mul2 s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk'; rw [if_pos hC] at hR; exact hR
    · left; refine ⟨.vBigint (bbExt4Mul3 a0 a1 a2 a3 b0 b1 b2 b3), by simp only [ANF.Eval.callBuiltin?, Pure.pure, Except.pure]; rw [if_pos hC], ?_, trivial⟩
      have hR := runOps_emitBBExt4Mul3 s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk'; rw [if_pos hC] at hR; exact hR
  · rcases hc with rfl | rfl | rfl | rfl
    · right; refine ⟨.assertFailed, .assertFailed, by simp only [ANF.Eval.callBuiltin?]; rw [if_neg hC], ?_⟩
      have hR := runOps_emitBBExt4Mul0 s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk'; rw [if_neg hC] at hR; exact hR
    · right; refine ⟨.assertFailed, .assertFailed, by simp only [ANF.Eval.callBuiltin?]; rw [if_neg hC], ?_⟩
      have hR := runOps_emitBBExt4Mul1 s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk'; rw [if_neg hC] at hR; exact hR
    · right; refine ⟨.assertFailed, .assertFailed, by simp only [ANF.Eval.callBuiltin?]; rw [if_neg hC], ?_⟩
      have hR := runOps_emitBBExt4Mul2 s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk'; rw [if_neg hC] at hR; exact hR
    · right; refine ⟨.assertFailed, .assertFailed, by simp only [ANF.Eval.callBuiltin?]; rw [if_neg hC], ?_⟩
      have hR := runOps_emitBBExt4Mul3 s0 a0 a1 a2 a3 b0 b1 b2 b3 rest hStk'; rw [if_neg hC] at hR; exact hR

private theorem runOps_babyBearBody_sim_ext4Inv {func : String} {a0 a1 a2 a3 : Int}
    {rest : List Value} {s0 : StackState}
    (hc : func = "bbExt4Inv0" ∨ func = "bbExt4Inv1" ∨ func = "bbExt4Inv2" ∨ func = "bbExt4Inv3")
    (hStk' : s0.stack = [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest) :
    (∃ vRes, ANF.Eval.callBuiltin? func [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3] = .ok (some vRes) ∧
             runOps (babyBearBody func) s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func [.vBigint a0, .vBigint a1, .vBigint a2, .vBigint a3] = .error e1 ∧
              runOps (babyBearBody func) s0 = .error e2) := by
  by_cases hC : 0 ≤ a0 ∧ a0 < bbFieldPrime ∧ 0 ≤ a1 ∧ a1 < bbFieldPrime ∧
                0 ≤ a2 ∧ a2 < bbFieldPrime ∧ 0 ≤ a3 ∧ a3 < bbFieldPrime
  · rcases hc with rfl | rfl | rfl | rfl
    · left; refine ⟨.vBigint (bbExt4Inv0 a0 a1 a2 a3), by simp only [ANF.Eval.callBuiltin?, Pure.pure, Except.pure]; rw [if_pos hC], ?_, trivial⟩
      have hR := runOps_emitBBExt4Inv0 s0 a0 a1 a2 a3 rest hStk'; rw [if_pos hC] at hR; exact hR
    · left; refine ⟨.vBigint (bbExt4Inv1 a0 a1 a2 a3), by simp only [ANF.Eval.callBuiltin?, Pure.pure, Except.pure]; rw [if_pos hC], ?_, trivial⟩
      have hR := runOps_emitBBExt4Inv1 s0 a0 a1 a2 a3 rest hStk'; rw [if_pos hC] at hR; exact hR
    · left; refine ⟨.vBigint (bbExt4Inv2 a0 a1 a2 a3), by simp only [ANF.Eval.callBuiltin?, Pure.pure, Except.pure]; rw [if_pos hC], ?_, trivial⟩
      have hR := runOps_emitBBExt4Inv2 s0 a0 a1 a2 a3 rest hStk'; rw [if_pos hC] at hR; exact hR
    · left; refine ⟨.vBigint (bbExt4Inv3 a0 a1 a2 a3), by simp only [ANF.Eval.callBuiltin?, Pure.pure, Except.pure]; rw [if_pos hC], ?_, trivial⟩
      have hR := runOps_emitBBExt4Inv3 s0 a0 a1 a2 a3 rest hStk'; rw [if_pos hC] at hR; exact hR
  · rcases hc with rfl | rfl | rfl | rfl
    · right; refine ⟨.assertFailed, .assertFailed, by simp only [ANF.Eval.callBuiltin?]; rw [if_neg hC], ?_⟩
      have hR := runOps_emitBBExt4Inv0 s0 a0 a1 a2 a3 rest hStk'; rw [if_neg hC] at hR; exact hR
    · right; refine ⟨.assertFailed, .assertFailed, by simp only [ANF.Eval.callBuiltin?]; rw [if_neg hC], ?_⟩
      have hR := runOps_emitBBExt4Inv1 s0 a0 a1 a2 a3 rest hStk'; rw [if_neg hC] at hR; exact hR
    · right; refine ⟨.assertFailed, .assertFailed, by simp only [ANF.Eval.callBuiltin?]; rw [if_neg hC], ?_⟩
      have hR := runOps_emitBBExt4Inv2 s0 a0 a1 a2 a3 rest hStk'; rw [if_neg hC] at hR; exact hR
    · right; refine ⟨.assertFailed, .assertFailed, by simp only [ANF.Eval.callBuiltin?]; rw [if_neg hC], ?_⟩
      have hR := runOps_emitBBExt4Inv3 s0 a0 a1 a2 a3 rest hStk'; rw [if_neg hC] at hR; exact hR

theorem runOps_babyBearBody_sim {func : String} {k : Nat} {argVals rest : List Value}
    {s0 : StackState}
    (hAr : babyBearArity func = some k)
    (hLen : argVals.length = k)
    (hInts : ∀ v ∈ argVals, valMatchesType v .tInt)
    (hStk : s0.stack = argVals.reverse ++ rest) :
    (∃ vRes, ANF.Eval.callBuiltin? func argVals = .ok (some vRes) ∧
             runOps (babyBearBody func) s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func argVals = .error e1 ∧
              runOps (babyBearBody func) s0 = .error e2) := by
  have hBig : ∀ v ∈ argVals, ∃ i : Int, v = .vBigint i := by
    intro v hv
    have hm := hInts v hv
    rcases v with i | _ | _ | _ | _ <;> try exact False.elim hm
    exact ⟨i, rfl⟩
  unfold babyBearArity at hAr
  split at hAr
  · rename_i hc
    injection hAr with hk; subst hk
    rcases argVals with _ | ⟨v0, _ | ⟨v1, _ | _⟩⟩ <;> try (simp at hLen)
    obtain ⟨a, rfl⟩ := hBig v0 (by simp)
    obtain ⟨b, rfl⟩ := hBig v1 (by simp)
    simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append] at hStk
    simp only [Bool.or_eq_true, beq_iff_eq] at hc
    rcases hc with (rfl | rfl) | rfl
    · by_cases hC : 0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime
      · left
        refine ⟨.vBigint (bbFieldAdd a b), ?_, ?_, trivial⟩
        · simp [ANF.Eval.callBuiltin?, Pure.pure, Except.pure, hC]
        · have hR := runOps_emitBBFieldAdd s0 a b rest hStk
          rw [if_pos hC] at hR; exact hR
      · right
        refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
        · simp [ANF.Eval.callBuiltin?, hC]
        · have hR := runOps_emitBBFieldAdd s0 a b rest hStk
          rw [if_neg hC] at hR; exact hR
    · by_cases hC : 0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime
      · left
        refine ⟨.vBigint (bbFieldSub a b), ?_, ?_, trivial⟩
        · simp [ANF.Eval.callBuiltin?, Pure.pure, Except.pure, hC]
        · have hR := runOps_emitBBFieldSub s0 a b rest hStk
          rw [if_pos hC] at hR; exact hR
      · right
        refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
        · simp [ANF.Eval.callBuiltin?, hC]
        · have hR := runOps_emitBBFieldSub s0 a b rest hStk
          rw [if_neg hC] at hR; exact hR
    · by_cases hC : 0 ≤ a ∧ a < bbFieldPrime ∧ 0 ≤ b ∧ b < bbFieldPrime
      · left
        refine ⟨.vBigint (bbFieldMul a b), ?_, ?_, trivial⟩
        · simp [ANF.Eval.callBuiltin?, Pure.pure, Except.pure, hC]
        · have hR := runOps_emitBBFieldMul s0 a b rest hStk
          rw [if_pos hC] at hR; exact hR
      · right
        refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
        · simp [ANF.Eval.callBuiltin?, hC]
        · have hR := runOps_emitBBFieldMul s0 a b rest hStk
          rw [if_neg hC] at hR; exact hR
  · split at hAr
    · rename_i hc
      injection hAr with hk; subst hk
      rcases argVals with _ | ⟨v0, _ | _⟩ <;> try (simp at hLen)
      obtain ⟨a, rfl⟩ := hBig v0 (by simp)
      simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append] at hStk
      simp only [beq_iff_eq] at hc; subst hc
      by_cases hC : 0 ≤ a ∧ a < bbFieldPrime
      · left
        refine ⟨.vBigint (bbFieldInvFast a), ?_, ?_, trivial⟩
        · simp [ANF.Eval.callBuiltin?, Pure.pure, Except.pure, hC]
        · have hR := runOps_emitBBFieldInv s0 a rest hStk
          rw [if_pos hC] at hR; exact hR
      · right
        refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
        · simp [ANF.Eval.callBuiltin?, hC]
        · have hR := runOps_emitBBFieldInv s0 a rest hStk
          rw [if_neg hC] at hR; exact hR
    · split at hAr
      · rename_i hc
        injection hAr with hk; subst hk
        rcases argVals with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, _ | ⟨v3, _ | ⟨v4, _ | ⟨v5, _ | ⟨v6, _ | ⟨v7, _ | _⟩⟩⟩⟩⟩⟩⟩⟩ <;> try (simp at hLen)
        obtain ⟨a0, rfl⟩ := hBig v0 (by simp)
        obtain ⟨a1, rfl⟩ := hBig v1 (by simp)
        obtain ⟨a2, rfl⟩ := hBig v2 (by simp)
        obtain ⟨a3, rfl⟩ := hBig v3 (by simp)
        obtain ⟨b0, rfl⟩ := hBig v4 (by simp)
        obtain ⟨b1, rfl⟩ := hBig v5 (by simp)
        obtain ⟨b2, rfl⟩ := hBig v6 (by simp)
        obtain ⟨b3, rfl⟩ := hBig v7 (by simp)
        have hStk' : s0.stack =
            [.vBigint b3, .vBigint b2, .vBigint b1, .vBigint b0,
             .vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest := by
          simpa using hStk
        simp only [Bool.or_eq_true, beq_iff_eq] at hc
        exact runOps_babyBearBody_sim_ext4Mul (by rcases hc with ((h | h) | h) | h <;> simp [h]) hStk'
      · split at hAr
        · rename_i hc
          injection hAr with hk; subst hk
          rcases argVals with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, _ | ⟨v3, _ | _⟩⟩⟩⟩ <;> try (simp at hLen)
          obtain ⟨a0, rfl⟩ := hBig v0 (by simp)
          obtain ⟨a1, rfl⟩ := hBig v1 (by simp)
          obtain ⟨a2, rfl⟩ := hBig v2 (by simp)
          obtain ⟨a3, rfl⟩ := hBig v3 (by simp)
          have hStk' : s0.stack = [.vBigint a3, .vBigint a2, .vBigint a1, .vBigint a0] ++ rest := by
            simpa using hStk
          simp only [Bool.or_eq_true, beq_iff_eq] at hc
          exact runOps_babyBearBody_sim_ext4Inv (by rcases hc with ((h | h) | h) | h <;> simp [h]) hStk'
        · cases hAr

end BabyBearProof
end CompSim
end RunarVerification.Stack
