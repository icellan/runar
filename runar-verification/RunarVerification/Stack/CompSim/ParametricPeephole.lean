import RunarVerification.Stack.CompSim.PeepholeIf
import RunarVerification.Stack.CompSim.EmitParseExt
import RunarVerification.Stack.CompSim.DeploymentSplicing
import RunarVerification.Pipeline.Soundness
import RunarVerification.AxiomAuditCmd

/-!
# Wave 88 Part 1: Universal Parametric Peephole & Spliced Emit/Parse Soundness

Proves that `Pipeline.peepholeMethodOps`, `Emit.emitOpsFast`, `Parse.parseScript`, and
`DeploymentSplicing.spliceConstructorSlots` preserve exact `Stack.Eval.runOps` semantics
**universally over ALL well-typed constructor arguments `ctorArgs : Nat → PushVal`**
spliced into an unbound contract template's `.placeholder idx name` slots.

## Key Structural Insight (Zero Duplication of Peephole Rules)

None of the 22 flat peephole passes in `Pipeline.peepholeMethodOps` ever matches
`StackOp.placeholder _ _` in any pattern position. Therefore every pass distributes
strictly across `.placeholder idx name` barriers (just as `PeepholeIf.lean` proves for
`.ifOp`). Splitting any op tree at `.placeholder` (and `.ifOp` containing `.placeholder`)
reduces each placeholder-free segment `seg` directly to the already-proved theorems in
`PeepholeIf.lean`, while each `.placeholder idx _` barrier simply pushes a value of type
`ctorTy idx` onto the abstract stack.

Similarly, for emit/parse/run canonicalization (`EmitParseExt.lean`), `checkCanonOp (.push pv)`
depends ONLY on the finite `CanonTag` class of `pv` (1 tag for fixed-width bytes & bools,
2 tags for bigints, 3 tags for variable-length `ByteString`s). Checking `checkCanonOpsParam`
over all allowed tag classes for the contract's unbound readonly properties proves
`runParsedBytes (spliceConstructorSlots ...) = runOps (substitutePlaceholdersTree ...)`
universally over **every** valid constructor argument assignment.

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ParametricPeephole

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Peephole
open RunarVerification.Script
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.DeploymentSplicing

/-! ## 1. Placeholder Presence Predicate, Helpers & Substitution Identity -/

private theorem nat_strong_ind {P : Nat → Prop}
    (step : ∀ n, (∀ m < n, P m) → P n) : ∀ n, P n :=
  fun n => Nat.strongRecOn n step

private def pushValEqP : PushVal → PushVal → Bool
  | .bigint a, .bigint b => a == b
  | .bool a, .bool b => a == b
  | .bytes a, .bytes b => a.data == b.data
  | _, _ => false

private theorem pushValEqP_sound : ∀ {a b : PushVal}, pushValEqP a b = true → a = b
  | .bigint a, .bigint b, h => by simp [pushValEqP] at h; subst h; rfl
  | .bool a, .bool b, h => by simp [pushValEqP] at h; subst h; rfl
  | .bytes ⟨a⟩, .bytes ⟨b⟩, h => by simp [pushValEqP] at h; subst h; rfl

mutual
def stackOpEqP : StackOp → StackOp → Bool
  | .push a, .push b => pushValEqP a b
  | .dup, .dup => true
  | .swap, .swap => true
  | .roll a, .roll b => a == b
  | .pick a, .pick b => a == b
  | .pickStruct a, .pickStruct b => a == b
  | .drop, .drop => true
  | .nip, .nip => true
  | .over, .over => true
  | .rot, .rot => true
  | .tuck, .tuck => true
  | .opcode a, .opcode b => a == b
  | .ifOp t1 none, .ifOp t2 none => stackOpsEqP t1 t2
  | .ifOp t1 (some e1), .ifOp t2 (some e2) => stackOpsEqP t1 t2 && stackOpsEqP e1 e2
  | .placeholder i1 n1, .placeholder i2 n2 => (i1 == i2) && (n1 == n2)
  | .pushCodesepIndex, .pushCodesepIndex => true
  | .rawBytes a, .rawBytes b => a.data == b.data
  | _, _ => false

def stackOpsEqP : List StackOp → List StackOp → Bool
  | [], [] => true
  | a :: as, b :: bs => stackOpEqP a b && stackOpsEqP as bs
  | _, _ => false
end

mutual
theorem stackOpEqP_sound : ∀ (a b : StackOp), stackOpEqP a b = true → a = b
  | .push x, .push y, h => congrArg StackOp.push (pushValEqP_sound h)
  | .dup, .dup, _ => rfl
  | .swap, .swap, _ => rfl
  | .roll x, .roll y, h => by simp [stackOpEqP] at h; subst h; rfl
  | .pick x, .pick y, h => by simp [stackOpEqP] at h; subst h; rfl
  | .pickStruct x, .pickStruct y, h => by simp [stackOpEqP] at h; subst h; rfl
  | .drop, .drop, _ => rfl
  | .nip, .nip, _ => rfl
  | .over, .over, _ => rfl
  | .rot, .rot, _ => rfl
  | .tuck, .tuck, _ => rfl
  | .opcode x, .opcode y, h => by simp [stackOpEqP] at h; subst h; rfl
  | .ifOp t1 none, .ifOp t2 none, h => congrArg (StackOp.ifOp · none) (stackOpsEqP_sound t1 t2 h)
  | .ifOp t1 (some e1), .ifOp t2 (some e2), h => by
      simp only [stackOpEqP, Bool.and_eq_true] at h
      rw [stackOpsEqP_sound t1 t2 h.1, stackOpsEqP_sound e1 e2 h.2]
  | .placeholder i1 n1, .placeholder i2 n2, h => by
      simp [stackOpEqP] at h; obtain ⟨rfl, rfl⟩ := h; rfl
  | .pushCodesepIndex, .pushCodesepIndex, _ => rfl
  | .rawBytes ⟨a⟩, .rawBytes ⟨b⟩, h => by simp [stackOpEqP] at h; subst h; rfl

theorem stackOpsEqP_sound : ∀ (a b : List StackOp), stackOpsEqP a b = true → a = b
  | [], [], _ => rfl
  | a :: as, b :: bs, h => by
      simp only [stackOpsEqP, Bool.and_eq_true] at h
      rw [stackOpEqP_sound a b h.1, stackOpsEqP_sound as bs h.2]
end

mutual

def hasPlaceholderOp : StackOp → Bool
  | .placeholder _ _ => true
  | .ifOp thn none => hasPlaceholderOps thn
  | .ifOp thn (some els) => hasPlaceholderOps thn || hasPlaceholderOps els
  | _ => false

def hasPlaceholderOps : List StackOp → Bool
  | [] => false
  | op :: rest => hasPlaceholderOp op || hasPlaceholderOps rest

end

theorem hasPlaceholderOps_append (a b : List StackOp) :
    hasPlaceholderOps (a ++ b) = (hasPlaceholderOps a || hasPlaceholderOps b) := by
  induction a with
  | nil => simp [hasPlaceholderOps]
  | cons op r ih => simp [hasPlaceholderOps, ih, Bool.or_assoc]

mutual

theorem substitutePlaceholdersTreeOp_eq_self (args : Nat → PushVal) :
    (op : StackOp) → hasPlaceholderOp op = false →
    substitutePlaceholdersTreeOp args op = op
  | .placeholder _ _, h => by simp [hasPlaceholderOp] at h
  | .ifOp thn none, h => by
      simp only [hasPlaceholderOp] at h
      simp [substitutePlaceholdersTreeOp, substitutePlaceholdersTree_eq_self args thn h]
  | .ifOp thn (some els), h => by
      simp only [hasPlaceholderOp, Bool.or_eq_false_iff] at h
      simp [substitutePlaceholdersTreeOp,
        substitutePlaceholdersTree_eq_self args thn h.1,
        substitutePlaceholdersTree_eq_self args els h.2]
  | .push _, _ | .dup, _ | .swap, _ | .roll _, _ | .pick _, _ | .pickStruct _, _
    | .drop, _ | .nip, _ | .over, _ | .rot, _ | .tuck, _
    | .opcode _, _ | .pushCodesepIndex, _ | .rawBytes _, _ => rfl

theorem substitutePlaceholdersTree_eq_self (args : Nat → PushVal) :
    (ops : List StackOp) → hasPlaceholderOps ops = false →
    substitutePlaceholdersTree args ops = ops
  | [], _ => rfl
  | op :: rest, h => by
      simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h
      simp [substitutePlaceholdersTree,
        substitutePlaceholdersTreeOp_eq_self args op h.1,
        substitutePlaceholdersTree_eq_self args rest h.2]

end

private theorem substTreeOp_ifOp (args : Nat → PushVal) (thn : List StackOp) (els : Option (List StackOp)) :
    substitutePlaceholdersTreeOp args (.ifOp thn els) =
      .ifOp (substitutePlaceholdersTree args thn)
        (match els with | none => none | some elsB => some (substitutePlaceholdersTree args elsB)) := by
  unfold substitutePlaceholdersTreeOp; rfl

theorem substitutePlaceholdersTree_append (args : Nat → PushVal) (a b : List StackOp) :
    substitutePlaceholdersTree args (a ++ b) =
      substitutePlaceholdersTree args a ++ substitutePlaceholdersTree args b := by
  induction a with
  | nil => rfl
  | cons op r ih => simp [substitutePlaceholdersTree, ih]

theorem substitutePlaceholdersTree_length (args : Nat → PushVal) :
    ∀ ops, (substitutePlaceholdersTree args ops).length = ops.length
  | [] => rfl
  | _ :: r => by simp [substitutePlaceholdersTree, substitutePlaceholdersTree_length args r]

/-! ## 2. Flat Peephole Barrier-Splitting Across `.placeholder i n` -/

private theorem applyDropAfterPush_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyDropAfterPush (pre ++ .placeholder i n :: rest) =
      applyDropAfterPush pre ++ .placeholder i n :: applyDropAfterPush rest := by
  induction pre using applyDropAfterPush.induct with
  | case1 => rfl
  | case2 v r ih => simp only [List.cons_append, applyDropAfterPush]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDropAfterPush.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro v s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot v r2 h1 (by rw [h2.1])),
          applyDropAfterPush.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDupDrop_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyDupDrop (pre ++ .placeholder i n :: rest) =
      applyDupDrop pre ++ .placeholder i n :: applyDupDrop rest := by
  induction pre using applyDupDrop.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDupDrop]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDupDrop.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyDupDrop.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleSwap_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyDoubleSwap (pre ++ .placeholder i n :: rest) =
      applyDoubleSwap pre ++ .placeholder i n :: applyDoubleSwap rest := by
  induction pre using applyDoubleSwap.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleSwap]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleSwap.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleSwap.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyEqualVerifyFuse_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyEqualVerifyFuse (pre ++ .placeholder i n :: rest) =
      applyEqualVerifyFuse pre ++ .placeholder i n :: applyEqualVerifyFuse rest := by
  induction pre using applyEqualVerifyFuse.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyEqualVerifyFuse]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyEqualVerifyFuse.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyEqualVerifyFuse.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyCheckSigVerifyFuse_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyCheckSigVerifyFuse (pre ++ .placeholder i n :: rest) =
      applyCheckSigVerifyFuse pre ++ .placeholder i n :: applyCheckSigVerifyFuse rest := by
  induction pre using applyCheckSigVerifyFuse.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyCheckSigVerifyFuse]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyCheckSigVerifyFuse.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyCheckSigVerifyFuse.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyNumEqualVerifyFuse_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyNumEqualVerifyFuse (pre ++ .placeholder i n :: rest) =
      applyNumEqualVerifyFuse pre ++ .placeholder i n :: applyNumEqualVerifyFuse rest := by
  induction pre using applyNumEqualVerifyFuse.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyNumEqualVerifyFuse]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyNumEqualVerifyFuse.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyNumEqualVerifyFuse.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyOneAdd_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyOneAdd (pre ++ .placeholder i n :: rest) =
      applyOneAdd pre ++ .placeholder i n :: applyOneAdd rest := by
  induction pre using applyOneAdd.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyOneAdd]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyOneAdd.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyOneAdd.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushOneAdd_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyPushOneAdd (pre ++ .placeholder i n :: rest) =
      applyPushOneAdd pre ++ .placeholder i n :: applyPushOneAdd rest := by
  induction pre using applyPushOneAdd.induct with
  | case1 => rfl
  | case2 a r ih => simp only [List.cons_append, applyPushOneAdd]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushOneAdd.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro a s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot a r2 h1 (by rw [h2.1])),
          applyPushOneAdd.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushOneSub_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyPushOneSub (pre ++ .placeholder i n :: rest) =
      applyPushOneSub pre ++ .placeholder i n :: applyPushOneSub rest := by
  induction pre using applyPushOneSub.induct with
  | case1 => rfl
  | case2 a r ih => simp only [List.cons_append, applyPushOneSub]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushOneSub.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro a s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot a r2 h1 (by rw [h2.1])),
          applyPushOneSub.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleSha256_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyDoubleSha256 (pre ++ .placeholder i n :: rest) =
      applyDoubleSha256 pre ++ .placeholder i n :: applyDoubleSha256 rest := by
  induction pre using applyDoubleSha256.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleSha256]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleSha256.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleSha256.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyOneSub_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyOneSub (pre ++ .placeholder i n :: rest) =
      applyOneSub pre ++ .placeholder i n :: applyOneSub rest := by
  induction pre using applyOneSub.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyOneSub]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyOneSub.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyOneSub.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleOver_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyDoubleOver (pre ++ .placeholder i n :: rest) =
      applyDoubleOver pre ++ .placeholder i n :: applyDoubleOver rest := by
  induction pre using applyDoubleOver.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleOver]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleOver.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleOver.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleDrop_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyDoubleDrop (pre ++ .placeholder i n :: rest) =
      applyDoubleDrop pre ++ .placeholder i n :: applyDoubleDrop rest := by
  induction pre using applyDoubleDrop.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleDrop]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleDrop.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleDrop.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyCheckMultiSigVerifyFuse_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyCheckMultiSigVerifyFuse (pre ++ .placeholder i n :: rest) =
      applyCheckMultiSigVerifyFuse pre ++ .placeholder i n :: applyCheckMultiSigVerifyFuse rest := by
  induction pre using applyCheckMultiSigVerifyFuse.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyCheckMultiSigVerifyFuse]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyCheckMultiSigVerifyFuse.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyCheckMultiSigVerifyFuse.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyZeroNumEqual_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyZeroNumEqual (pre ++ .placeholder i n :: rest) =
      applyZeroNumEqual pre ++ .placeholder i n :: applyZeroNumEqual rest := by
  induction pre using applyZeroNumEqual.induct with
  | case1 => rfl
  | case2 r ih =>
      simp only [List.cons_append, applyZeroNumEqual]
      exact congrArg _ (congrArg _ (congrArg _ ih))
  | case3 r hNotV ih =>
      simp only [List.cons_append]
      rw [applyZeroNumEqual.eq_3 (r ++ .placeholder i n :: rest) (by
            intro s hEq; cases r with | nil => cases hEq | cons o2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at hEq
              exact hNotV r2 (by rw [hEq.1])),
          applyZeroNumEqual.eq_3 r hNotV, List.cons_append]
      exact congrArg (.opcode "OP_NOT" :: ·) ih
  | case4 op r hNot1 hNot2 ih =>
      simp only [List.cons_append]
      rw [applyZeroNumEqual.eq_4 op (r ++ .placeholder i n :: rest)
            (by intro s h1 h2
                cases r with | nil => cases h2 | cons op2 r2 =>
                  simp only [List.cons_append, List.cons.injEq] at h2
                  cases r2 with | nil => cases h2.2 | cons op3 r3 =>
                    simp only [List.cons_append, List.cons.injEq] at h2
                    exact hNot1 r3 h1 (by rw [h2.1, h2.2.1]))
            (by intro s h1 h2
                cases r with | nil => cases h2 | cons op2 r2 =>
                  simp only [List.cons_append, List.cons.injEq] at h2
                  exact hNot2 r2 h1 (by rw [h2.1])),
          applyZeroNumEqual.eq_4 op r hNot1 hNot2, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushPushAdd_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyPushPushAdd (pre ++ .placeholder i n :: rest) =
      applyPushPushAdd pre ++ .placeholder i n :: applyPushPushAdd rest := by
  induction pre using applyPushPushAdd.induct with
  | case1 => rfl
  | case2 a b r ih => simp only [List.cons_append, applyPushPushAdd]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushPushAdd.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro a b s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              cases r2 with | nil => cases h2.2 | cons op3 r3 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot a b r3 h1 (by rw [h2.1, h2.2.1])),
          applyPushPushAdd.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushPushSub_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyPushPushSub (pre ++ .placeholder i n :: rest) =
      applyPushPushSub pre ++ .placeholder i n :: applyPushPushSub rest := by
  induction pre using applyPushPushSub.induct with
  | case1 => rfl
  | case2 a b r ih => simp only [List.cons_append, applyPushPushSub]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushPushSub.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro a b s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              cases r2 with | nil => cases h2.2 | cons op3 r3 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot a b r3 h1 (by rw [h2.1, h2.2.1])),
          applyPushPushSub.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushPushMul_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyPushPushMul (pre ++ .placeholder i n :: rest) =
      applyPushPushMul pre ++ .placeholder i n :: applyPushPushMul rest := by
  induction pre using applyPushPushMul.induct with
  | case1 => rfl
  | case2 a b r ih => simp only [List.cons_append, applyPushPushMul]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushPushMul.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro a b s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              cases r2 with | nil => cases h2.2 | cons op3 r3 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot a b r3 h1 (by rw [h2.1, h2.2.1])),
          applyPushPushMul.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushAddPushAdd_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyPushAddPushAdd (pre ++ .placeholder i n :: rest) =
      applyPushAddPushAdd pre ++ .placeholder i n :: applyPushAddPushAdd rest := by
  induction pre using applyPushAddPushAdd.induct with
  | case1 => rfl
  | case2 a b r ih =>
      simp only [List.cons_append, applyPushAddPushAdd]
      exact congrArg (.push (.bigint (a + b)) :: ·) (congrArg (.opcode "OP_ADD" :: ·) ih)
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushAddPushAdd.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro a b s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              cases r2 with | nil => cases h2.2 | cons op3 r3 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                cases r3 with | nil => cases h2.2.2 | cons op4 r4 =>
                  simp only [List.cons_append, List.cons.injEq] at h2
                  exact hNot a b r4 h1 (by rw [h2.1, h2.2.1, h2.2.2.1])),
          applyPushAddPushAdd.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushAddPushSub_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyPushAddPushSub (pre ++ .placeholder i n :: rest) =
      applyPushAddPushSub pre ++ .placeholder i n :: applyPushAddPushSub rest := by
  induction pre using applyPushAddPushSub.induct with
  | case1 => rfl
  | case2 a b r ih =>
      simp only [List.cons_append, applyPushAddPushSub]
      rw [ih]
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushAddPushSub.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro a b s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              cases r2 with | nil => cases h2.2 | cons op3 r3 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                cases r3 with | nil => cases h2.2.2 | cons op4 r4 =>
                  simp only [List.cons_append, List.cons.injEq] at h2
                  exact hNot a b r4 h1 (by rw [h2.1, h2.2.1, h2.2.2.1])),
          applyPushAddPushSub.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyRollPickFold_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyRollPickFold (pre ++ .placeholder i n :: rest) =
      applyRollPickFold pre ++ .placeholder i n :: applyRollPickFold rest := by
  induction pre with
  | nil => rfl
  | cons op r ih => simp only [List.cons_append, applyRollPickFold, ih, List.append_assoc]

private theorem applyRot3Elim_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyRot3Elim (pre ++ .placeholder i n :: rest) =
      applyRot3Elim pre ++ .placeholder i n :: applyRot3Elim rest := by
  induction pre using applyRot3Elim.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyRot3Elim]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyRot3Elim.eq_3 op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              cases r2 with | nil => cases h2.2 | cons op3 r3 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r3 h1 (by rw [h2.1, h2.2.1])),
          applyRot3Elim.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyGuardedDoubleNotAux_append_ph (prev : Bool) (pre : List StackOp)
    (i : Nat) (n : String) (rest : List StackOp) :
    applyGuardedDoubleNotAux prev (pre ++ .placeholder i n :: rest) =
      applyGuardedDoubleNotAux prev pre ++ .placeholder i n :: applyGuardedDoubleNot rest := by
  induction prev, pre using applyGuardedDoubleNotAux.induct with
  | case1 prev => rfl
  | case2 r ih => simp only [List.cons_append, applyGuardedDoubleNotAux]; exact ih
  | case3 prev r hF ih =>
      simp only [List.cons_append, applyGuardedDoubleNotAux, hF]
      exact congrArg (.opcode "OP_NOT" :: ·) ih
  | case4 prev op r hNot ih =>
      simp only [List.cons_append]
      rw [applyGuardedDoubleNotAux.eq_3 prev op (r ++ .placeholder i n :: rest) (by
            intro s h1 h2
            cases r with | nil => cases h2 | cons op2 r2 =>
              simp only [List.cons_append, List.cons.injEq] at h2
              exact hNot r2 h1 (by rw [h2.1])),
          applyGuardedDoubleNotAux.eq_3 prev op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyGuardedDoubleNot_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyGuardedDoubleNot (pre ++ .placeholder i n :: rest) =
      applyGuardedDoubleNot pre ++ .placeholder i n :: applyGuardedDoubleNot rest :=
  applyGuardedDoubleNotAux_append_ph false pre i n rest

theorem passAllInner15_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    passAllInner15 (pre ++ .placeholder i n :: rest) =
      passAllInner15 pre ++ .placeholder i n :: passAllInner15 rest := by
  simp only [passAllInner15_def, passStage4_def, passStage3_def, passStage2_def, passStage1_def]
  rw [applyDropAfterPush_append_ph, applyDupDrop_append_ph, applyDoubleSwap_append_ph,
      applyPushPushAdd_append_ph, applyPushPushSub_append_ph, applyPushPushMul_append_ph,
      applyOneAdd_append_ph, applyOneSub_append_ph, applyGuardedDoubleNot_append_ph,
      applyDoubleOver_append_ph, applyDoubleDrop_append_ph, applyDoubleSha256_append_ph,
      applyCheckMultiSigVerifyFuse_append_ph]

theorem peepholePassAllFlat_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    peepholePassAllFlat (pre ++ .placeholder i n :: rest) =
      peepholePassAllFlat pre ++ .placeholder i n :: peepholePassAllFlat rest := by
  rw [peepholePassAllFlat_eq_outer_inner, peepholePassAllFlat_eq_outer_inner, peepholePassAllFlat_eq_outer_inner]
  rw [passAllInner15_append_ph, applyZeroNumEqual_append_ph, applyNumEqualVerifyFuse_append_ph,
      applyCheckSigVerifyFuse_append_ph, applyEqualVerifyFuse_append_ph]

theorem postFoldFlat_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyPushOneSub (applyPushOneAdd (pre ++ .placeholder i n :: rest)) =
      applyPushOneSub (applyPushOneAdd pre) ++ .placeholder i n :: applyPushOneSub (applyPushOneAdd rest) := by
  rw [applyPushOneAdd_append_ph, applyPushOneSub_append_ph]

theorem chainFoldStep_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    applyPushAddPushSub (applyPushAddPushAdd (pre ++ .placeholder i n :: rest)) =
      applyPushAddPushSub (applyPushAddPushAdd pre) ++ .placeholder i n ::
        applyPushAddPushSub (applyPushAddPushAdd rest) := by
  rw [applyPushAddPushAdd_append_ph, applyPushAddPushSub_append_ph]

theorem rollPickFixpointFlat_append_ph (fuel : Nat) (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    rollPickFixpointFlat fuel (pre ++ .placeholder i n :: rest) =
      rollPickFixpointFlat fuel pre ++ .placeholder i n :: rollPickFixpointFlat fuel rest := by
  unfold rollPickFixpointFlat
  rw [applyRollPickFold_append_ph, applyRot3Elim_append_ph]

/-! ## 3. Full-Stage Barrier-Splitting (`peepholePassAll`, `peepholePostFold`, `peepholeRollPickFold`, `peepholeChainFold`) -/

private theorem preprocessOpListReversedAux_eq (ops acc : List StackOp) :
    preprocessOpListReversedAux ops acc = (ops.map preprocessOp).reverse ++ acc := by
  induction ops generalizing acc with
  | nil => simp [preprocessOpListReversedAux]
  | cons op r ih =>
      simp only [preprocessOpListReversedAux, List.map_cons, List.reverse_cons, List.append_assoc]
      exact ih (preprocessOp op :: acc)

private theorem preprocessIfOps_eq_map_ph (ops : List StackOp) :
    preprocessIfOps ops = ops.map preprocessOp := by
  unfold preprocessIfOps
  rw [preprocessOpListReversedAux_eq, List.append_nil, List.reverse_reverse]

private theorem postFoldList_eq_map_ph : ∀ (ops : List StackOp), postFoldList ops = ops.map postFoldOp
  | [] => rfl
  | op :: r => by simp [postFoldList, postFoldList_eq_map_ph r]

private theorem chainFoldListTRgo_eq_ph (ops acc : List StackOp) :
    chainFoldListTRgo ops acc = acc.reverse ++ ops.map chainFoldOp := by
  induction ops generalizing acc with
  | nil => simp [chainFoldListTRgo]
  | cons op r ih =>
      simp only [chainFoldListTRgo, ih, List.reverse_cons, List.append_assoc, List.map_cons]
      rfl

private theorem rollPickListTRgo_eq_ph (ops acc : List StackOp) :
    rollPickListTRgo ops acc = acc.reverse ++ ops.map rollPickOp := by
  induction ops generalizing acc with
  | nil => simp [rollPickListTRgo]
  | cons op r ih =>
      simp only [rollPickListTRgo, ih, List.reverse_cons, List.append_assoc, List.map_cons]
      rfl

theorem peepholePassAll_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    peepholePassAll (pre ++ .placeholder i n :: rest) =
      peepholePassAll pre ++ .placeholder i n :: peepholePassAll rest := by
  unfold peepholePassAll
  rw [preprocessIfOps_eq_map_ph, preprocessIfOps_eq_map_ph, preprocessIfOps_eq_map_ph,
      List.map_append, List.map_cons]
  exact peepholePassAllFlat_append_ph _ i n _

theorem peepholePassAll_append_ifOp (pre thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    peepholePassAll (pre ++ .ifOp thn els :: rest) =
      peepholePassAll pre ++ .ifOp (peepholePassAll thn) (els.map peepholePassAll) :: peepholePassAll rest := by
  have hIf : preprocessOp (.ifOp thn els) = .ifOp (peepholePassAll thn) (els.map peepholePassAll) := by
    cases els with
    | none => simp [preprocessOp, peepholePassAll, preprocessIfOps]
    | some e => simp [preprocessOp, peepholePassAll, preprocessIfOps]
  conv => lhs; unfold peepholePassAll; rw [preprocessIfOps_eq_map_ph, List.map_append, List.map_cons, hIf]
  rw [peepholePassAllFlat_append_ifOp]
  simp only [peepholePassAll, preprocessIfOps_eq_map_ph]

theorem peepholePostFold_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    peepholePostFold (pre ++ .placeholder i n :: rest) =
      peepholePostFold pre ++ .placeholder i n :: peepholePostFold rest := by
  unfold peepholePostFold
  rw [postFoldList_eq_map_ph, postFoldList_eq_map_ph, postFoldList_eq_map_ph,
      List.map_append, List.map_cons]
  exact postFoldFlat_append_ph _ i n _

theorem peepholePostFold_append_ifOp (pre thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    peepholePostFold (pre ++ .ifOp thn els :: rest) =
      peepholePostFold pre ++ .ifOp (peepholePostFold thn) (els.map peepholePostFold) :: peepholePostFold rest := by
  have hIf : postFoldOp (.ifOp thn els) = .ifOp (peepholePostFold thn) (els.map peepholePostFold) := by
    cases els with
    | none => simp [postFoldOp, peepholePostFold]
    | some e => simp [postFoldOp, peepholePostFold]
  conv => lhs; unfold peepholePostFold; rw [postFoldList_eq_map_ph, List.map_append, List.map_cons, hIf]
  rw [postFoldFlat_append_ifOp]
  simp only [peepholePostFold, postFoldList_eq_map_ph]

theorem peepholeRollPickFold_append_ph (pre : List StackOp) (i : Nat) (n : String) (rest : List StackOp) :
    peepholeRollPickFold (pre ++ .placeholder i n :: rest) =
      peepholeRollPickFold pre ++ .placeholder i n :: peepholeRollPickFold rest := by
  unfold peepholeRollPickFold
  rw [rollPickListTRgo_eq_ph, rollPickListTRgo_eq_ph, rollPickListTRgo_eq_ph,
      List.reverse_nil, List.nil_append, List.nil_append, List.nil_append,
      List.map_append, List.map_cons]
  exact rollPickFixpointFlat_append_ph 64 _ i n _

theorem peepholeRollPickFold_append_ifOp (pre thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    peepholeRollPickFold (pre ++ .ifOp thn els :: rest) =
      peepholeRollPickFold pre ++ .ifOp (peepholeRollPickFold thn) (els.map peepholeRollPickFold) :: peepholeRollPickFold rest := by
  have hIf : rollPickOp (.ifOp thn els) = .ifOp (peepholeRollPickFold thn) (els.map peepholeRollPickFold) := by
    cases els with
    | none => simp [rollPickOp, peepholeRollPickFold]
    | some e => simp [rollPickOp, peepholeRollPickFold]
  conv => lhs; unfold peepholeRollPickFold; rw [rollPickListTRgo_eq_ph, List.reverse_nil, List.nil_append, List.map_append, List.map_cons, hIf]
  rw [rollPickFixpointFlat_append_ifOp]
  simp only [peepholeRollPickFold, rollPickListTRgo_eq_ph, List.reverse_nil, List.nil_append]

/-! ### Preservation of `hasPlaceholderOps = false` Through Peephole Passes -/

private theorem applyDropAfterPush_noPH : ∀ ops, hasPlaceholderOps ops = false → hasPlaceholderOps (applyDropAfterPush ops) = false
  | [], _ => rfl
  | .push _ :: .drop :: r, h => by
      simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h
      exact applyDropAfterPush_noPH r h.2.2
  | op :: r, h => by
      by_cases hMatch : ∃ v r', op = .push v ∧ r = .drop :: r'
      · rcases hMatch with ⟨v, r', rfl, rfl⟩
        simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h
        exact applyDropAfterPush_noPH r' h.2.2
      · rw [applyDropAfterPush.eq_3 op r (by intro v s h1 h2; exact hMatch ⟨v, s, h1, h2⟩)]
        simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢
        exact ⟨h.1, applyDropAfterPush_noPH r h.2⟩

/-! ### Generic Barrier-Preserving Soundness for `peepholeMethodOps` Under Placeholder Substitution -/

/-- Exact value-type match between a `PushVal` and an abstract `ValType`. -/
def pushValHasValType (pv : PushVal) (t : ValType) : Prop :=
  match pv, t with
  | .bigint _, .tInt => True
  | .bool _, .tBool => True
  | .bytes _, .tBytes => True
  | _, _ => False

/-- Convert a `PushVal` directly to its runtime `ANF.Eval.Value`. -/
def pushValToVal : PushVal → ANF.Eval.Value
  | .bigint n => .vBigint n
  | .bool b => .vBool b
  | .bytes bs => .vBytes bs

theorem valMatchesType_pushValToVal {pv : PushVal} {t : ValType} (h : pushValHasValType pv t) :
    valMatchesType (pushValToVal pv) t := by
  cases pv <;> cases t <;> simp [pushValHasValType, pushValToVal, valMatchesType] at h ⊢

/-- Split `ops` at the FIRST top-level `.placeholder` or `.ifOp` containing a `.placeholder`.
Returns `(prefixWithoutPH, none)` if `ops` has no placeholder anywhere, or
`(prefixWithoutPH, some (barrierOp, rest))` with `hasPlaceholderOps prefixWithoutPH = false`. -/
def splitAtPlaceholder : List StackOp → List StackOp × Option (StackOp × List StackOp)
  | [] => ([], none)
  | op :: rest =>
      if hasPlaceholderOp op then ([], some (op, rest))
      else
        let (pre, tail) := splitAtPlaceholder rest
        (op :: pre, tail)

/-- O(1)-stack tail-recursive runtime implementation of `splitAtPlaceholder`
(prevents C stack overflow on multi-MB crypto templates such as P-384 / SLH-DSA). -/
def splitAtPlaceholderGo (acc : List StackOp) :
    List StackOp → List StackOp × Option (StackOp × List StackOp)
  | [] => (acc.reverse, none)
  | op :: rest =>
      if hasPlaceholderOp op then (acc.reverse, some (op, rest))
      else splitAtPlaceholderGo (op :: acc) rest

def splitAtPlaceholderFast (ops : List StackOp) :
    List StackOp × Option (StackOp × List StackOp) :=
  splitAtPlaceholderGo [] ops

private theorem splitAtPlaceholderGo_eq (ops acc : List StackOp) :
    splitAtPlaceholderGo acc ops =
      let (pre, tail) := splitAtPlaceholder ops
      (acc.reverse ++ pre, tail) := by
  induction ops generalizing acc with
  | nil => simp [splitAtPlaceholderGo, splitAtPlaceholder]
  | cons op rest ih =>
      unfold splitAtPlaceholderGo splitAtPlaceholder
      cases hasPlaceholderOp op with
      | true => simp
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          rw [ih (op :: acc)]
          simp [List.reverse_cons, List.append_assoc]

theorem splitAtPlaceholder_eq_fast : splitAtPlaceholder = splitAtPlaceholderFast := by
  funext ops
  unfold splitAtPlaceholderFast
  rw [splitAtPlaceholderGo_eq ops []]
  simp

attribute [csimp] splitAtPlaceholder_eq_fast

theorem splitAtPlaceholder_spec :
    ∀ ops, match splitAtPlaceholder ops with
      | (pre, none) => pre = ops ∧ hasPlaceholderOps pre = false
      | (pre, some (op, rest)) =>
          ops = pre ++ op :: rest ∧ hasPlaceholderOps pre = false ∧ hasPlaceholderOp op = true ∧
          ( (∃ idx nm, op = .placeholder idx nm) ∨ (∃ thn els, op = .ifOp thn els) )
  | [] => by simp [splitAtPlaceholder, hasPlaceholderOps]
  | op :: rest => by
      unfold splitAtPlaceholder
      cases hPH : hasPlaceholderOp op with
      | true =>
          simp only [↓reduceIte, List.nil_append, hasPlaceholderOps, hPH, true_and]
          cases op with
          | placeholder i nm => exact Or.inl ⟨i, nm, rfl⟩
          | ifOp thn els => exact Or.inr ⟨thn, els, rfl⟩
          | _ => simp [hasPlaceholderOp] at hPH
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          have ih := splitAtPlaceholder_spec rest
          cases hS : splitAtPlaceholder rest with
          | mk pre tail =>
              rw [hS] at ih
              cases tail with
              | none =>
                  obtain ⟨rfl, hPre⟩ := ih
                  exact ⟨rfl, by simp [hasPlaceholderOps, hPH, hPre]⟩
              | some pair =>
                  rcases pair with ⟨bOp, bRest⟩
                  obtain ⟨hEq, hPre, hB, hKind⟩ := ih
                  refine ⟨by simp [hEq], by simp [hasPlaceholderOps, hPH, hPre], hB, hKind⟩

theorem splitAtPlaceholder_size_lt {ops pre : List StackOp} {op : StackOp} {rest : List StackOp}
    (h : splitAtPlaceholder ops = (pre, some (op, rest))) :
    sizeOf op < sizeOf ops ∧ sizeOf rest < sizeOf ops := by
  have hSpec := splitAtPlaceholder_spec ops
  rw [h] at hSpec
  have hEq := hSpec.1
  subst hEq
  have hApp : ∀ (a : List StackOp) (b : StackOp) (c : List StackOp),
      sizeOf b < sizeOf (a ++ b :: c) ∧ sizeOf c < sizeOf (a ++ b :: c) := by
    intro a b c
    induction a with
    | nil => simp; omega
    | cons x xs ih => simp only [List.cons_append, List.cons.sizeOf_spec]; omega
  exact hApp pre op rest

private theorem sizeOf_lt_append_cons (pre : List StackOp) (b : StackOp) (rest : List StackOp) :
    sizeOf pre < sizeOf (pre ++ b :: rest) := by
  have hb : 0 < sizeOf b := by cases b <;> simp <;> omega
  induction pre with
  | nil => simp [List.cons.sizeOf_spec]; omega
  | cons x xs ih => simp only [List.cons_append, List.cons.sizeOf_spec]; omega

private theorem optMap_match_eq (f : List StackOp → List StackOp) (els : Option (List StackOp)) :
    (match els with | none => none | some eb => some (f eb)) = els.map f := by
  cases els <;> rfl

/-- Unconditional soundness of `peepholePostFold` under ANY placeholder substitution
(since `peepholePostFold` never matches `.placeholder` and `peepholePostFold_runOps_eq_any`
holds on all placeholder-free segments without any type requirement!). -/
theorem peepholePostFold_subst_runOps_eq (args : Nat → PushVal) :
    ∀ (ops : List StackOp) (s : StackState),
      runOps (substitutePlaceholdersTree args (peepholePostFold ops)) s =
      runOps (substitutePlaceholdersTree args ops) s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → ∀ s,
      runOps (substitutePlaceholdersTree args (peepholePostFold ops)) s =
      runOps (substitutePlaceholdersTree args ops) s :=
    nat_strong_ind fun sz ih ops hSz s => by
      have hSpec := splitAtPlaceholder_spec ops
      cases hS : splitAtPlaceholder ops with
      | mk pre tail =>
          rw [hS] at hSpec
          cases tail with
          | none =>
              obtain ⟨rfl, hNoPH⟩ := hSpec
              -- `pre` has no placeholders; `peepholePostFold pre` also has no placeholders
              -- because `postFoldOp` / `applyPushOneAdd` / `applyPushOneSub` never introduce placeholders.
              have hPostNoPH : hasPlaceholderOps (peepholePostFold pre) = false := by
                -- Prove directly by induction: `postFoldList` & `applyPushOneAdd/Sub` preserve `hasPlaceholderOps = false`.
                have hAdd : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyPushOneAdd l) = false := by
                  intro l; induction l using applyPushOneAdd.induct with
                  | case1 => intro _; rfl
                  | case2 a r ihA =>
                      intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ihA h
                  | case3 o r hN ihA =>
                      intro h; rw [applyPushOneAdd.eq_3 o r hN]
                      simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢
                      exact ⟨h.1, ihA h.2⟩
                have hSub : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyPushOneSub l) = false := by
                  intro l; induction l using applyPushOneSub.induct with
                  | case1 => intro _; rfl
                  | case2 a r ihS =>
                      intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ihS h
                  | case3 o r hN ihS =>
                      intro h; rw [applyPushOneSub.eq_3 o r hN]
                      simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢
                      exact ⟨h.1, ihS h.2⟩
                have hPF : ∀ m, ∀ l, sizeOf l ≤ m → hasPlaceholderOps l = false → hasPlaceholderOps (postFoldList l) = false :=
                  nat_strong_ind fun m ihM l hLm hL => by
                    cases l with
                    | nil => rfl
                    | cons o r =>
                        simp only [postFoldList, hasPlaceholderOps, Bool.or_eq_false_iff] at hL ⊢
                        constructor
                        · cases o with
                          | ifOp thn els =>
                              cases els with
                              | none =>
                                  simp only [hasPlaceholderOp] at hL
                                  simp only [postFoldOp, hasPlaceholderOp]
                                  exact hSub _ (hAdd _ (ihM (sizeOf thn) (by simp at hLm; omega) thn (Nat.le_refl _) hL.1))
                              | some e =>
                                  simp only [hasPlaceholderOp, Bool.or_eq_false_iff] at hL
                                  simp only [postFoldOp, hasPlaceholderOp, Bool.or_eq_false_iff]
                                  exact ⟨hSub _ (hAdd _ (ihM (sizeOf thn) (by simp at hLm; omega) thn (Nat.le_refl _) hL.1.1)),
                                    hSub _ (hAdd _ (ihM (sizeOf e) (by simp at hLm; omega) e (Nat.le_refl _) hL.1.2))⟩
                          | _ => exact hL.1
                        · exact ihM (sizeOf r) (by simp at hLm; omega) r (Nat.le_refl _) hL.2
                exact hSub _ (hAdd _ (hPF (sizeOf pre) pre (Nat.le_refl _) hNoPH))
              rw [substitutePlaceholdersTree_eq_self args _ hPostNoPH,
                  substitutePlaceholdersTree_eq_self args _ hNoPH]
              exact peepholePostFold_runOps_eq_any pre s
          | some pair =>
              rcases pair with ⟨bOp, rest⟩
              obtain ⟨hEq, hPreNoPH, _, hKind⟩ := hSpec
              have ⟨hOpLt, hRestLt⟩ := splitAtPlaceholder_size_lt hS
              rw [hEq]
              rcases hKind with ⟨idx, nm, rfl⟩ | ⟨thn, els, rfl⟩
              · rw [peepholePostFold_append_ph, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append]
                rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                have hPreLt : sizeOf pre < sizeOf ops := hEq ▸ sizeOf_lt_append_cons pre _ rest
                have hPreEq : runOps (substitutePlaceholdersTree args (peepholePostFold pre)) s =
                    runOps (substitutePlaceholdersTree args pre) s :=
                  ih (sizeOf pre) (by omega) pre (Nat.le_refl _) s
                rw [hPreEq]
                cases runOps (substitutePlaceholdersTree args pre) s with
                | error e => rfl
                | ok s1 =>
                    dsimp only
                    simp only [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
                    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ s1 (by intro _ _ h; cases h),
                        Stack.Eval.runOps_cons_nonIf_eq _ _ s1 (by intro _ _ h; cases h)]
                    cases stepNonIf (.push (args idx)) s1 with
                    | error e => rfl
                    | ok s2 => exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) s2
              · rw [peepholePostFold_append_ifOp, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append]
                rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                have hPreLt : sizeOf pre < sizeOf ops := hEq ▸ sizeOf_lt_append_cons pre _ rest
                have hPreEq : runOps (substitutePlaceholdersTree args (peepholePostFold pre)) s =
                    runOps (substitutePlaceholdersTree args pre) s :=
                  ih (sizeOf pre) (by omega) pre (Nat.le_refl _) s
                rw [hPreEq]
                cases runOps (substitutePlaceholdersTree args pre) s with
                | error e => rfl
                | ok s1 =>
                    dsimp only
                    simp only [substitutePlaceholdersTree]
                    rw [substTreeOp_ifOp, substTreeOp_ifOp]
                    have hIfRun : ∀ (t : List StackOp) (eo : Option (List StackOp)) (r : List StackOp) (st : StackState),
                        runOps (.ifOp t eo :: r) st =
                          match st.pop? with
                          | none => .error (.unsupported "OP_IF: empty stack")
                          | some (c, st') =>
                              match asBool? c with
                              | some true => match runOps t st' with | .error e => .error e | .ok st'' => runOps r st''
                              | some false =>
                                  match eo with
                                  | none => runOps r st'
                                  | some eb => match runOps eb st' with | .error e => .error e | .ok st'' => runOps r st''
                              | none => .error (.typeError "OP_IF: non-bool condition") := by
                      intro t eo r st; rw [runOps]; rfl
                    rw [hIfRun, hIfRun]
                    cases s1.pop? with
                    | none => rfl
                    | some pairC =>
                        rcases pairC with ⟨c, s'⟩
                        dsimp only
                        cases asBool? c with
                        | none => rfl
                        | some b =>
                            cases b with
                            | true =>
                                have hThnLt : sizeOf thn < sizeOf (StackOp.ifOp thn els) := by
                                  simp [StackOp.ifOp.sizeOf_spec]; omega
                                rw [ih (sizeOf thn) (by omega) thn (Nat.le_refl _) s']
                                cases runOps (substitutePlaceholdersTree args thn) s' with
                                | error e => rfl
                                | ok s'' => exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) s''
                            | false =>
                                cases els with
                                | none =>
                                    dsimp only [Option.map_none]
                                    exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) s'
                                | some eb =>
                                    have hElsLt : sizeOf eb < sizeOf (StackOp.ifOp thn (some eb)) := by
                                      simp [StackOp.ifOp.sizeOf_spec]; omega
                                    dsimp only [Option.map_some]
                                    rw [ih (sizeOf eb) (by omega) eb (Nat.le_refl _) s']
                                    cases runOps (substitutePlaceholdersTree args eb) s' with
                                    | error e => rfl
                                    | ok s'' => exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) s''
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

/-! ## 4. Parametric Decidable Checker for `peepholePassAll` and `peepholeRollPickFold` -/

/-- Check a single placeholder-free segment under `peepholePassAll`: reuses the exact
stage-1 gates of `PeepholeIf.lean`! -/
def checkStagePassSeg (seg : List StackOp) (ts : List ValType) : Bool :=
  let stagePass := peepholePassAll seg
  let st0 := (ts, [])
  stackOpsEqP stagePass seg ||
  (noIfOpBool seg && checkMultiSigFusePreOK seg && stackOpsEqP stagePass (applyCheckMultiSigVerifyFuse seg)) ||
  checkCMSFlatPassOK seg ts ||
  checkSwapNumEqFuseOK seg ts ||
  checkPassAllIf seg st0 ||
  checkOptPass2OK seg ts

theorem peepholePassAll_runOps_eq_of_checkStagePassSeg
    (seg : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts) (hAlt : s.altstack = [])
    (hOK : checkStagePassSeg seg ts = true) :
    runOps (peepholePassAll seg) s = runOps seg s := by
  have hAltMatch : StackAltMatch s (ts, []) := ⟨hMatch, by simp [hAlt, StackMatchesTypes]⟩
  unfold checkStagePassSeg at hOK
  simp only [Bool.or_eq_true, Bool.and_eq_true] at hOK
  rcases hOK with ((((hEq | ⟨⟨hNoIfB, hCMSPre⟩, hEqCMS⟩) | hCMSFlat) | hSwapNE) | hChk) | hOpt2
  · rw [stackOpsEqP_sound _ _ hEq]
  · rw [stackOpsEqP_sound _ _ hEqCMS]
    exact applyCheckMultiSigVerifyFuse_sound_of_preOK seg ((noIfOpBool_iff seg).mp hNoIfB) hCMSPre s
  · exact peepholePassAll_runOps_eq_of_checkCMSFlatPassOK seg ts s hMatch hAlt hCMSFlat
  · exact peepholePassAll_runOps_eq_of_checkSwapNumEqFuseOK seg ts s hMatch hSwapNE
  · exact peepholePassAll_runOps_eq_of_checkPassAllIf seg (ts, []) s hChk hAltMatch
  · exact peepholePassAll_runOps_eq_of_checkOptPass2OK seg ts s hMatch hOpt2

/-- Preservation of `hasPlaceholderOps = false` under `peepholePassAll`. -/
theorem peepholePassAll_noPH (ops : List StackOp) (h : hasPlaceholderOps ops = false) :
    hasPlaceholderOps (peepholePassAll ops) = false := by
  have hFlat : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (peepholePassAllFlat l) = false := by
    have h1 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyDupDrop l) = false := by
      intro l; induction l using applyDupDrop.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyDupDrop.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h2 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyDoubleSwap l) = false := by
      intro l; induction l using applyDoubleSwap.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyDoubleSwap.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h3 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyPushPushAdd l) = false := by
      intro l; induction l using applyPushPushAdd.induct with
      | case1 => intro _; rfl
      | case2 a b r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyPushPushAdd.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h4 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyPushPushSub l) = false := by
      intro l; induction l using applyPushPushSub.induct with
      | case1 => intro _; rfl
      | case2 a b r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyPushPushSub.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h5 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyPushPushMul l) = false := by
      intro l; induction l using applyPushPushMul.induct with
      | case1 => intro _; rfl
      | case2 a b r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyPushPushMul.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h6 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyOneAdd l) = false := by
      intro l; induction l using applyOneAdd.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyOneAdd.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h7 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyOneSub l) = false := by
      intro l; induction l using applyOneSub.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyOneSub.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h8 : ∀ prev l, hasPlaceholderOps l = false → hasPlaceholderOps (applyGuardedDoubleNotAux prev l) = false := by
      intro prev l; induction prev, l using applyGuardedDoubleNotAux.induct with
      | case1 _ => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 _ r hF ih => intro h; simp only [applyGuardedDoubleNotAux, hF]; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih (by simp [hasPlaceholderOps, hasPlaceholderOp, h])
      | case4 prev o r hN ih => intro h; rw [applyGuardedDoubleNotAux.eq_3 prev o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h9 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyDoubleOver l) = false := by
      intro l; induction l using applyDoubleOver.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyDoubleOver.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h10 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyDoubleDrop l) = false := by
      intro l; induction l using applyDoubleDrop.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyDoubleDrop.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h11 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyDoubleSha256 l) = false := by
      intro l; induction l using applyDoubleSha256.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyDoubleSha256.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h12 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyCheckMultiSigVerifyFuse l) = false := by
      intro l; induction l using applyCheckMultiSigVerifyFuse.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyCheckMultiSigVerifyFuse.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h13 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyZeroNumEqual l) = false := by
      intro l; induction l using applyZeroNumEqual.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 r hNotV ih => intro h; rw [applyZeroNumEqual.eq_3 r hNotV]; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case4 o r hN1 hN2 ih => intro h; rw [applyZeroNumEqual.eq_4 o r hN1 hN2]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h14 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyNumEqualVerifyFuse l) = false := by
      intro l; induction l using applyNumEqualVerifyFuse.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyNumEqualVerifyFuse.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h15 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyCheckSigVerifyFuse l) = false := by
      intro l; induction l using applyCheckSigVerifyFuse.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyCheckSigVerifyFuse.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    have h16 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyEqualVerifyFuse l) = false := by
      intro l; induction l using applyEqualVerifyFuse.induct with
      | case1 => intro _; rfl
      | case2 r ih => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ih h
      | case3 o r hN ih => intro h; rw [applyEqualVerifyFuse.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ih h.2⟩
    intro l hL
    rw [peepholePassAllFlat_eq_outer_inner]
    simp only [passAllInner15_def, passStage4_def, passStage3_def, passStage2_def, passStage1_def]
    exact h16 _ (h15 _ (h14 _ (h13 _ (h12 _ (h11 _ (h10 _ (h9 _ (h8 false _ (h7 _ (h6 _ (h5 _ (h4 _ (h3 _ (h2 _ (h1 _ (applyDropAfterPush_noPH _ hL))))))))))))))))
  have hPre : ∀ m, ∀ l, sizeOf l ≤ m → hasPlaceholderOps l = false → hasPlaceholderOps (preprocessIfOps l) = false :=
    nat_strong_ind fun m ihM l hLm hL => by
      rw [preprocessIfOps_eq_map_ph]
      cases l with
      | nil => rfl
      | cons o r =>
          simp only [List.map_cons, hasPlaceholderOps, Bool.or_eq_false_iff] at hL ⊢
          constructor
          · cases o with
            | ifOp thn els =>
                cases els with
                | none =>
                    simp only [hasPlaceholderOp] at hL
                    simp only [preprocessOp, hasPlaceholderOp]
                    exact hFlat _ (by
                      have := ihM (sizeOf thn) (by simp at hLm; omega) thn (Nat.le_refl _) hL.1
                      simpa [preprocessIfOps] using this)
                | some e =>
                    simp only [hasPlaceholderOp, Bool.or_eq_false_iff] at hL
                    simp only [preprocessOp, hasPlaceholderOp, Bool.or_eq_false_iff]
                    exact ⟨hFlat _ (by simpa [preprocessIfOps] using ihM (sizeOf thn) (by simp at hLm; omega) thn (Nat.le_refl _) hL.1.1),
                      hFlat _ (by simpa [preprocessIfOps] using ihM (sizeOf e) (by simp at hLm; omega) e (Nat.le_refl _) hL.1.2)⟩
            | _ => exact hL.1
          · have hRec := ihM (sizeOf r) (by simp at hLm; omega) r (Nat.le_refl _) hL.2
            rwa [preprocessIfOps_eq_map_ph] at hRec
  unfold peepholePassAll
  exact hFlat _ (hPre (sizeOf ops) ops (Nat.le_refl _) h)

theorem peepholeRollPickFold_noPH (ops : List StackOp) (h : hasPlaceholderOps ops = false) :
    hasPlaceholderOps (peepholeRollPickFold ops) = false := by
  have hRF : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyRollPickFold l) = false := by
    intro l; induction l with
    | nil => intro _; rfl
    | cons o r ih =>
        intro hL; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at hL
        simp only [applyRollPickFold, hasPlaceholderOps_append, Bool.or_eq_false_iff]
        refine ⟨?_, ih hL.2⟩
        cases o with
        | roll d =>
            cases d with | zero => rfl | succ d1 => cases d1 with | zero => rfl | succ d2 => cases d2 <;> rfl
        | pick d =>
            cases d with | zero => rfl | succ d1 => cases d1 <;> rfl
        | ifOp thn els =>
            simpa [rollPickRewriteOne, hasPlaceholderOps] using hL.1
        | placeholder _ _ => simp [hasPlaceholderOp] at hL
        | _ => rfl
  have hR3 : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyRot3Elim l) = false := by
    intro l; induction l using applyRot3Elim.induct with
    | case1 => intro _; rfl
    | case2 r ih => intro hL; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at hL; exact ih hL.2.2.2
    | case3 o r hN ih => intro hL; rw [applyRot3Elim.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at hL ⊢; exact ⟨hL.1, ih hL.2⟩
  have hInd : ∀ m, ∀ l, sizeOf l ≤ m → hasPlaceholderOps l = false → hasPlaceholderOps (peepholeRollPickFold l) = false :=
    nat_strong_ind fun m ihM l hLm hL => by
      have hStep : peepholeRollPickFold l = applyRot3Elim (applyRollPickFold (l.map rollPickOp)) := by
        unfold peepholeRollPickFold rollPickFixpointFlat
        rw [rollPickListTRgo_eq_ph, List.reverse_nil, List.nil_append]
      rw [hStep]
      apply hR3; apply hRF
      have hMap : ∀ xs, sizeOf xs ≤ m → hasPlaceholderOps xs = false → hasPlaceholderOps (xs.map rollPickOp) = false := by
        intro xs; induction xs with
        | nil => intro _ _; rfl
        | cons o r ihX =>
            intro hXm hX; simp only [hasPlaceholderOps, Bool.or_eq_false_iff, List.map_cons] at hX ⊢
            refine ⟨?_, ihX (by simp at hXm; omega) hX.2⟩
            cases o with
            | ifOp thn els =>
                have hIfEq : rollPickOp (.ifOp thn els) = .ifOp (peepholeRollPickFold thn) (els.map peepholeRollPickFold) := by
                  cases els <;> simp [rollPickOp, peepholeRollPickFold]
                rw [hIfEq]
                cases els with
                | none =>
                    simp only [hasPlaceholderOp] at hX
                    simpa [hasPlaceholderOp] using ihM (sizeOf thn) (by simp at hXm; omega) thn (Nat.le_refl _) hX.1
                | some e =>
                    simp only [hasPlaceholderOp, Bool.or_eq_false_iff] at hX
                    simp only [Option.map_some, hasPlaceholderOp, Bool.or_eq_false_iff]
                    exact ⟨ihM (sizeOf thn) (by simp at hXm; omega) thn (Nat.le_refl _) hX.1.1,
                           ihM (sizeOf e) (by simp at hXm; omega) e (Nat.le_refl _) hX.1.2⟩
            | _ => simpa [rollPickOp] using hX.1
      exact hMap l hLm hL
  exact hInd (sizeOf ops) ops (Nat.le_refl _) h

/-- Parametric type-checker across `.placeholder` and `.ifOp` barriers. -/
def checkStackTypesIfIfParam (ctorTy : Nat → ValType) (ops : List StackOp) (ts : List ValType) :
    Option (List ValType) :=
  match _h2 : splitAtPlaceholder ops with
  | (pre, none) =>
      match checkStackTypesIf pre (ts, []) with
      | some (ts', []) => some ts'
      | _ => none
  | (pre, some (.placeholder idx _, rest)) =>
      match checkStackTypesIf pre (ts, []) with
      | some (ts1, []) => checkStackTypesIfIfParam ctorTy rest (ctorTy idx :: ts1)
      | _ => none
  | (pre, some (.ifOp thn none, rest)) =>
      match checkStackTypesIf pre (ts, []) with
      | some (.tBool :: tsB, []) =>
          match checkStackTypesIfIfParam ctorTy thn tsB with
          | some tT => if tT == tsB then checkStackTypesIfIfParam ctorTy rest tT else none
          | none => none
      | _ => none
  | (pre, some (.ifOp thn (some eb), rest)) =>
      match checkStackTypesIf pre (ts, []) with
      | some (.tBool :: tsB, []) =>
          match checkStackTypesIfIfParam ctorTy thn tsB, checkStackTypesIfIfParam ctorTy eb tsB with
          | some tT, some tE => if tT == tE then checkStackTypesIfIfParam ctorTy rest tT else none
          | _, _ => none
      | _ => none
  | (_, some (_, _)) => none
termination_by sizeOf ops
decreasing_by
  all_goals
    have ⟨hOpLt, hRestLt⟩ := splitAtPlaceholder_size_lt _h2
    first
    | exact hRestLt
    | (have : sizeOf thn < sizeOf (StackOp.ifOp thn none) := by simp [StackOp.ifOp.sizeOf_spec]; omega
       omega)
    | (have : sizeOf thn < sizeOf (StackOp.ifOp thn (some eb)) := by simp [StackOp.ifOp.sizeOf_spec]; omega
       omega)
    | (have : sizeOf eb < sizeOf (StackOp.ifOp thn (some eb)) := by simp [StackOp.ifOp.sizeOf_spec]; omega
       omega)

/-- Generic parametric barrier checker parameterized by a segment checker `segOK`:
splits `ops` at top-level `.placeholder` and `.ifOp` containing `.placeholder`, checks
`segOK` on each placeholder-free segment, advances types via `checkStackTypesIf` (with
empty altstack) across barriers, and recurses into `.ifOp` arms containing placeholders. -/
def checkParamBarrier (ctorTy : Nat → ValType)
    (segOK : List StackOp → List ValType → Bool)
    (ops : List StackOp) (ts : List ValType) : Bool :=
  match _h : splitAtPlaceholder ops with
  | (pre, none) => segOK pre ts
  | (pre, some (.placeholder idx _, rest)) =>
      segOK pre ts &&
      match checkStackTypesIf pre (ts, []) with
      | some (ts1, []) => checkParamBarrier ctorTy segOK rest (ctorTy idx :: ts1)
      | _ => false
  | (pre, some (.ifOp thn none, rest)) =>
      segOK pre ts &&
      match checkStackTypesIf pre (ts, []) with
      | some (.tBool :: tsB, []) =>
          checkParamBarrier ctorTy segOK thn tsB &&
          (if rest.isEmpty then true
           else
             match checkStackTypesIfIfParam ctorTy thn tsB with
             | some tT => if tT == tsB then checkParamBarrier ctorTy segOK rest tT else false
             | none => false)
      | _ => false
  | (pre, some (.ifOp thn (some eb), rest)) =>
      segOK pre ts &&
      match checkStackTypesIf pre (ts, []) with
      | some (.tBool :: tsB, []) =>
          checkParamBarrier ctorTy segOK thn tsB &&
          checkParamBarrier ctorTy segOK eb tsB &&
          (if rest.isEmpty then true
           else
             match checkStackTypesIfIfParam ctorTy thn tsB, checkStackTypesIfIfParam ctorTy eb tsB with
             | some tT, some tE => if tT == tE then checkParamBarrier ctorTy segOK rest tT else false
             | _, _ => false)
      | _ => false
  | (_, some (_, _)) => false
termination_by sizeOf ops
decreasing_by
  all_goals
    have ⟨hOpLt, hRestLt⟩ := splitAtPlaceholder_size_lt _h
    first
    | exact hRestLt
    | (have : sizeOf thn < sizeOf (StackOp.ifOp thn none) := by simp [StackOp.ifOp.sizeOf_spec]; omega
       omega)
    | (have : sizeOf thn < sizeOf (StackOp.ifOp thn (some eb)) := by simp [StackOp.ifOp.sizeOf_spec]; omega
       omega)
    | (have : sizeOf eb < sizeOf (StackOp.ifOp thn (some eb)) := by simp [StackOp.ifOp.sizeOf_spec]; omega
       omega)

theorem checkStackTypesIfIfParam_preserves
    (ctorTy : Nat → ValType) (args : Nat → PushVal)
    (hArgs : ∀ i, pushValHasValType (args i) (ctorTy i)) :
    ∀ (ops : List StackOp) (ts ts' : List ValType) (s s' : StackState),
      StackMatchesTypes s.stack ts → s.altstack = [] →
      checkStackTypesIfIfParam ctorTy ops ts = some ts' →
      runOps (substitutePlaceholdersTree args ops) s = .ok s' →
      StackMatchesTypes s'.stack ts' ∧ s'.altstack = [] := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → ∀ ts ts' s s',
      StackMatchesTypes s.stack ts → s.altstack = [] →
      checkStackTypesIfIfParam ctorTy ops ts = some ts' →
      runOps (substitutePlaceholdersTree args ops) s = .ok s' →
      StackMatchesTypes s'.stack ts' ∧ s'.altstack = [] :=
    nat_strong_ind fun sz ih ops hSz ts ts' s s' hM hAlt hChk hRun => by
      have hSpec := splitAtPlaceholder_spec ops
      rw [checkStackTypesIfIfParam] at hChk
      split at hChk
      · rename_i pre hS
        rw [hS] at hSpec
        obtain ⟨rfl, hNoPH⟩ := hSpec
        rw [substitutePlaceholdersTree_eq_self args pre hNoPH] at hRun
        cases hC : checkStackTypesIf pre (ts, []) with
        | none => simp [hC] at hChk
        | some st1 =>
            rcases st1 with ⟨ts1, alt1⟩
            cases alt1 with
            | cons _ _ => simp [hC] at hChk
            | nil =>
                simp only [hC, Option.some.injEq] at hChk; subst hChk
                have hPres := checkStackTypesIf_preserves pre (ts, []) (ts1, []) s s'
                  ⟨hM, by simp [hAlt, StackMatchesTypes]⟩ hC hRun
                refine ⟨hPres.1, ?_⟩
                cases hA : s'.altstack with | nil => rfl | cons _ _ => have := hPres.2; simp [hA, StackMatchesTypes] at this
      · rename_i pre idx nm rest hS
        rw [hS] at hSpec
        obtain ⟨hEq, hPreNoPH, _, _⟩ := hSpec
        have ⟨hOpLt, hRestLt⟩ := splitAtPlaceholder_size_lt hS
        rw [hEq, substitutePlaceholdersTree_append, Stack.Eval.runOps_append,
            substitutePlaceholdersTree_eq_self args pre hPreNoPH] at hRun
        cases hPreRun : runOps pre s with
        | error e => rw [hPreRun] at hRun; cases hRun
        | ok s1 =>
            rw [hPreRun] at hRun; dsimp only at hRun
            cases hC : checkStackTypesIf pre (ts, []) with
            | none => simp [hC] at hChk
            | some st1 =>
                rcases st1 with ⟨ts1, alt1⟩
                cases alt1 with
                | cons _ _ => simp [hC] at hChk
                | nil =>
                    simp only [hC] at hChk
                    have hPres := checkStackTypesIf_preserves pre (ts, []) (ts1, []) s s1
                      ⟨hM, by simp [hAlt, StackMatchesTypes]⟩ hC hPreRun
                    have hAlt1 : s1.altstack = [] := by
                      cases hA : s1.altstack with | nil => rfl | cons _ _ => have := hPres.2; simp [hA, StackMatchesTypes] at this
                    simp only [substitutePlaceholdersTree, substitutePlaceholdersTreeOp] at hRun
                    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ s1 (by intro _ _ h; cases h)] at hRun
                    have hStep : stepNonIf (.push (args idx)) s1 = .ok (s1.push (pushValToVal (args idx))) := by
                      cases args idx <;> rfl
                    rw [hStep] at hRun; dsimp only at hRun
                    exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) (ctorTy idx :: ts1) ts' (s1.push (pushValToVal (args idx))) s'
                      (by simp only [StackState.push, StackMatchesTypes]; exact ⟨valMatchesType_pushValToVal (hArgs idx), hPres.1⟩) hAlt1 hChk hRun
      · rename_i pre thn rest hS
        rw [hS] at hSpec
        obtain ⟨hEq, hPreNoPH, _, _⟩ := hSpec
        have ⟨hOpLt, hRestLt⟩ := splitAtPlaceholder_size_lt hS
        rw [hEq, substitutePlaceholdersTree_append, Stack.Eval.runOps_append,
            substitutePlaceholdersTree_eq_self args pre hPreNoPH] at hRun
        cases hPreRun : runOps pre s with
        | error e => rw [hPreRun] at hRun; cases hRun
        | ok s1 =>
            rw [hPreRun] at hRun; dsimp only at hRun
            cases hC : checkStackTypesIf pre (ts, []) with
            | none => simp [hC] at hChk
            | some st1 =>
                rcases st1 with ⟨ts1, alt1⟩
                cases ts1 with
                | nil => simp [hC] at hChk
                | cons tHead tsB =>
                    cases tHead with
                    | tInt | tBytes => simp [hC] at hChk
                    | tBool =>
                        cases alt1 with
                        | cons _ _ => simp [hC] at hChk
                        | nil =>
                            simp only [hC] at hChk
                            have hPres := checkStackTypesIf_preserves pre (ts, []) (.tBool :: tsB, []) s s1
                              ⟨hM, by simp [hAlt, StackMatchesTypes]⟩ hC hPreRun
                            have hAlt1 : s1.altstack = [] := by
                              cases hA : s1.altstack with | nil => rfl | cons _ _ => have := hPres.2; simp [hA, StackMatchesTypes] at this
                            cases hCT : checkStackTypesIfIfParam ctorTy thn tsB with
                            | none => simp [hCT] at hChk
                            | some tT =>
                                simp only [hCT] at hChk
                                by_cases hEqTE : tT = tsB
                                · subst hEqTE
                                  have hBeq : (tT == tT) = true := beq_self_eq_true tT
                                  simp only [hBeq, ↓reduceIte] at hChk
                                  cases hStk1 : s1.stack with
                                  | nil => have := hPres.1; simp [hStk1, StackMatchesTypes] at this
                                  | cons vC stkB =>
                                      have hM1 := hPres.1; simp only [hStk1, StackMatchesTypes] at hM1
                                      obtain ⟨hVC, hMB⟩ := hM1
                                      cases vC with
                                      | vBigint _ | vBytes _ | vThis | vOpaque _ => simp [valMatchesType] at hVC
                                      | vBool bC =>
                                          simp only [substitutePlaceholdersTree, substitutePlaceholdersTreeOp] at hRun
                                          rw [runOps] at hRun; simp only [StackState.pop?, hStk1, asBool?] at hRun
                                          cases bC with
                                          | true =>
                                              cases hTR : runOps (substitutePlaceholdersTree args thn) { s1 with stack := stkB } with
                                              | error e => rw [hTR] at hRun; cases hRun
                                              | ok s2 =>
                                                  rw [hTR] at hRun; dsimp only at hRun
                                                  have hThnLt : sizeOf thn < sizeOf (StackOp.ifOp thn none) := by simp [StackOp.ifOp.sizeOf_spec]; omega
                                                  have ⟨hM2, hA2⟩ := ih (sizeOf thn) (by omega) thn (Nat.le_refl _) tT tT { s1 with stack := stkB } s2 hMB hAlt1 hCT hTR
                                                  exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) tT ts' s2 s' hM2 hA2 hChk hRun
                                          | false =>
                                              exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) tT ts' { s1 with stack := stkB } s' hMB hAlt1 hChk hRun
                                · have hF : (tT == tsB) = false := beq_false_of_ne hEqTE
                                  simp [hF] at hChk
      · rename_i pre thn eb rest hS
        rw [hS] at hSpec
        obtain ⟨hEq, hPreNoPH, _, _⟩ := hSpec
        have ⟨hOpLt, hRestLt⟩ := splitAtPlaceholder_size_lt hS
        rw [hEq, substitutePlaceholdersTree_append, Stack.Eval.runOps_append,
            substitutePlaceholdersTree_eq_self args pre hPreNoPH] at hRun
        cases hPreRun : runOps pre s with
        | error e => rw [hPreRun] at hRun; cases hRun
        | ok s1 =>
            rw [hPreRun] at hRun; dsimp only at hRun
            cases hC : checkStackTypesIf pre (ts, []) with
            | none => simp [hC] at hChk
            | some st1 =>
                rcases st1 with ⟨ts1, alt1⟩
                cases ts1 with
                | nil => simp [hC] at hChk
                | cons tHead tsB =>
                    cases tHead with
                    | tInt | tBytes => simp [hC] at hChk
                    | tBool =>
                        cases alt1 with
                        | cons _ _ => simp [hC] at hChk
                        | nil =>
                            simp only [hC] at hChk
                            have hPres := checkStackTypesIf_preserves pre (ts, []) (.tBool :: tsB, []) s s1
                              ⟨hM, by simp [hAlt, StackMatchesTypes]⟩ hC hPreRun
                            have hAlt1 : s1.altstack = [] := by
                              cases hA : s1.altstack with | nil => rfl | cons _ _ => have := hPres.2; simp [hA, StackMatchesTypes] at this
                            cases hCT : checkStackTypesIfIfParam ctorTy thn tsB with
                            | none => simp [hCT] at hChk
                            | some tT =>
                                simp only [hCT] at hChk
                                cases hCE : checkStackTypesIfIfParam ctorTy eb tsB with
                                | none => simp [hCE] at hChk
                                | some tE =>
                                    simp only [hCE] at hChk
                                    by_cases hEqTE : tT = tE
                                    · subst hEqTE
                                      have hBeq : (tT == tT) = true := beq_self_eq_true tT
                                      simp only [hBeq, ↓reduceIte] at hChk
                                      cases hStk1 : s1.stack with
                                      | nil => have := hPres.1; simp [hStk1, StackMatchesTypes] at this
                                      | cons vC stkB =>
                                          have hM1 := hPres.1; simp only [hStk1, StackMatchesTypes] at hM1
                                          obtain ⟨hVC, hMB⟩ := hM1
                                          cases vC with
                                          | vBigint _ | vBytes _ | vThis | vOpaque _ => simp [valMatchesType] at hVC
                                          | vBool bC =>
                                              simp only [substitutePlaceholdersTree, substitutePlaceholdersTreeOp] at hRun
                                              rw [runOps] at hRun; simp only [StackState.pop?, hStk1, asBool?] at hRun
                                              cases bC with
                                              | true =>
                                                  cases hTR : runOps (substitutePlaceholdersTree args thn) { s1 with stack := stkB } with
                                                  | error e => rw [hTR] at hRun; cases hRun
                                                  | ok s2 =>
                                                      rw [hTR] at hRun; dsimp only at hRun
                                                      have hThnLt : sizeOf thn < sizeOf (StackOp.ifOp thn (some eb)) := by simp [StackOp.ifOp.sizeOf_spec]; omega
                                                      have ⟨hM2, hA2⟩ := ih (sizeOf thn) (by omega) thn (Nat.le_refl _) tsB tT { s1 with stack := stkB } s2 hMB hAlt1 hCT hTR
                                                      exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) tT ts' s2 s' hM2 hA2 hChk hRun
                                              | false =>
                                                  cases hER : runOps (substitutePlaceholdersTree args eb) { s1 with stack := stkB } with
                                                  | error e => rw [hER] at hRun; cases hRun
                                                  | ok s2 =>
                                                      rw [hER] at hRun; dsimp only at hRun
                                                      have hElsLt : sizeOf eb < sizeOf (StackOp.ifOp thn (some eb)) := by simp [StackOp.ifOp.sizeOf_spec]; omega
                                                      have ⟨hM2, hA2⟩ := ih (sizeOf eb) (by omega) eb (Nat.le_refl _) tsB tT { s1 with stack := stkB } s2 hMB hAlt1 hCE hER
                                                      exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) tT ts' s2 s' hM2 hA2 hChk hRun
                                    · have hF : (tT == tE) = false := beq_false_of_ne hEqTE
                                      simp [hF] at hChk
      · cases hChk
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

/-- **Generic Parametric Barrier Soundness Theorem:**
Any pass `f` that distributes across `.placeholder` and `.ifOp`, preserves `hasPlaceholderOps = false`,
and is sound on placeholder-free segments under `segOK` is unconditionally sound under
**ANY** well-typed placeholder substitution `args` whenever `checkParamBarrier ctorTy segOK ops ts = true`! -/
theorem paramBarrier_subst_runOps_eq
    (f : List StackOp → List StackOp)
    (segOK : List StackOp → List ValType → Bool)
    (ctorTy : Nat → ValType) (args : Nat → PushVal)
    (hNil : f [] = [])
    (hPH : ∀ pre i n rest, f (pre ++ .placeholder i n :: rest) = f pre ++ .placeholder i n :: f rest)
    (hIf : ∀ pre thn els rest, f (pre ++ .ifOp thn els :: rest) = f pre ++ .ifOp (f thn) (els.map f) :: f rest)
    (hNoPH : ∀ seg, hasPlaceholderOps seg = false → hasPlaceholderOps (f seg) = false)
    (hSeg : ∀ seg ts s, hasPlaceholderOps seg = false → segOK seg ts = true →
      StackMatchesTypes s.stack ts → s.altstack = [] → runOps (f seg) s = runOps seg s)
    (hArgs : ∀ i, pushValHasValType (args i) (ctorTy i)) :
    ∀ (ops : List StackOp) (ts : List ValType) (s : StackState),
      checkParamBarrier ctorTy segOK ops ts = true →
      StackMatchesTypes s.stack ts → s.altstack = [] →
      runOps (substitutePlaceholdersTree args (f ops)) s =
      runOps (substitutePlaceholdersTree args ops) s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → ∀ ts s,
      checkParamBarrier ctorTy segOK ops ts = true →
      StackMatchesTypes s.stack ts → s.altstack = [] →
      runOps (substitutePlaceholdersTree args (f ops)) s =
      runOps (substitutePlaceholdersTree args ops) s :=
    nat_strong_ind fun sz ih ops hSz ts s hOK hM hAlt => by
      have hSpec := splitAtPlaceholder_spec ops
      rw [checkParamBarrier] at hOK
      split at hOK
      · rename_i pre hS
        rw [hS] at hSpec
        obtain ⟨rfl, hPreNoPH⟩ := hSpec
        rw [substitutePlaceholdersTree_eq_self args _ (hNoPH pre hPreNoPH),
            substitutePlaceholdersTree_eq_self args _ hPreNoPH]
        exact hSeg pre ts s hPreNoPH hOK hM hAlt
      · rename_i pre idx nm rest hS
        rw [hS] at hSpec
        obtain ⟨hEq, hPreNoPH, _, _⟩ := hSpec
        have ⟨hOpLt, hRestLt⟩ := splitAtPlaceholder_size_lt hS
        rw [hEq, hPH, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append,
            Stack.Eval.runOps_append, Stack.Eval.runOps_append,
            substitutePlaceholdersTree_eq_self args _ (hNoPH pre hPreNoPH),
            substitutePlaceholdersTree_eq_self args _ hPreNoPH]
        simp only [Bool.and_eq_true] at hOK
        obtain ⟨hSegOK, hRestOK⟩ := hOK
        rw [hSeg pre ts s hPreNoPH hSegOK hM hAlt]
        cases hC : checkStackTypesIf pre (ts, []) with
        | none => simp [hC] at hRestOK
        | some st1 =>
            rcases st1 with ⟨ts1, alt1⟩
            cases alt1 with
            | cons _ _ => simp [hC] at hRestOK
            | nil =>
                simp only [hC] at hRestOK
                cases hPreR : runOps pre s with
                | error e => rfl
                | ok s1 =>
                    have hPres := checkStackTypesIf_preserves pre (ts, []) (ts1, []) s s1
                      ⟨hM, by simp [hAlt, StackMatchesTypes]⟩ hC hPreR
                    have hAlt1 : s1.altstack = [] := by
                      cases hA : s1.altstack with | nil => rfl | cons _ _ => have := hPres.2; simp [hA, StackMatchesTypes] at this
                    simp only [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
                    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ s1 (by intro _ _ h; cases h),
                        Stack.Eval.runOps_cons_nonIf_eq _ _ s1 (by intro _ _ h; cases h)]
                    have hStep : stepNonIf (.push (args idx)) s1 = .ok (s1.push (pushValToVal (args idx))) := by
                      cases args idx <;> rfl
                    rw [hStep]
                    exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) (ctorTy idx :: ts1) (s1.push (pushValToVal (args idx))) hRestOK
                      (by simp only [StackState.push, StackMatchesTypes]; exact ⟨valMatchesType_pushValToVal (hArgs idx), hPres.1⟩) hAlt1
      · rename_i pre thn rest hS
        rw [hS] at hSpec
        obtain ⟨hEq, hPreNoPH, _, _⟩ := hSpec
        have ⟨hOpLt, hRestLt⟩ := splitAtPlaceholder_size_lt hS
        rw [hEq, hIf, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append,
            Stack.Eval.runOps_append, Stack.Eval.runOps_append,
            substitutePlaceholdersTree_eq_self args _ (hNoPH pre hPreNoPH),
            substitutePlaceholdersTree_eq_self args _ hPreNoPH]
        simp only [Bool.and_eq_true] at hOK
        obtain ⟨hSegOK, hRestOK⟩ := hOK
        rw [hSeg pre ts s hPreNoPH hSegOK hM hAlt]
        cases hC : checkStackTypesIf pre (ts, []) with
        | none => simp [hC] at hRestOK
        | some st1 =>
            rcases st1 with ⟨ts1, alt1⟩
            cases ts1 with
            | nil => simp [hC] at hRestOK
            | cons tHead tsB =>
                cases tHead with
                | tInt | tBytes => simp [hC] at hRestOK
                | tBool =>
                    cases alt1 with
                    | cons _ _ => simp [hC] at hRestOK
                    | nil =>
                        simp only [hC, Bool.and_eq_true] at hRestOK
                        obtain ⟨hThnOK, hTailOK⟩ := hRestOK
                        cases hPreR : runOps pre s with
                        | error e => rfl
                        | ok s1 =>
                            have hPres := checkStackTypesIf_preserves pre (ts, []) (.tBool :: tsB, []) s s1
                              ⟨hM, by simp [hAlt, StackMatchesTypes]⟩ hC hPreR
                            have hAlt1 : s1.altstack = [] := by
                              cases hA : s1.altstack with | nil => rfl | cons _ _ => have := hPres.2; simp [hA, StackMatchesTypes] at this
                            cases hStk1 : s1.stack with
                            | nil => have := hPres.1; simp [hStk1, StackMatchesTypes] at this
                            | cons vC stkB =>
                                have hM1 := hPres.1; simp only [hStk1, StackMatchesTypes] at hM1
                                obtain ⟨hVC, hMB⟩ := hM1
                                cases vC with
                                | vBigint _ | vBytes _ | vThis | vOpaque _ => simp [valMatchesType] at hVC
                                | vBool bC =>
                                    simp only [Option.map_none, substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
                                    rw [runOps, runOps]; simp only [StackState.pop?, hStk1, asBool?]
                                    have hThnLt : sizeOf thn < sizeOf (StackOp.ifOp thn none) := by simp [StackOp.ifOp.sizeOf_spec]; omega
                                    have hThnEq := ih (sizeOf thn) (by omega) thn (Nat.le_refl _) tsB { s1 with stack := stkB } hThnOK hMB hAlt1
                                    cases bC with
                                    | true =>
                                        rw [hThnEq]
                                        cases hTR : runOps (substitutePlaceholdersTree args thn) { s1 with stack := stkB } with
                                        | error e => rfl
                                        | ok s2 =>
                                            cases hRestNil : rest with
                                            | nil => rw [hNil]
                                            | cons _ _ =>
                                                simp only [hRestNil, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at hTailOK
                                                cases hCT : checkStackTypesIfIfParam ctorTy thn tsB with
                                                | none => simp [hCT] at hTailOK
                                                | some tT =>
                                                    simp only [hCT] at hTailOK
                                                    by_cases hEqTE : tT = tsB
                                                    · subst hEqTE
                                                      have hBeq : (tT == tT) = true := beq_self_eq_true tT
                                                      simp only [hBeq, ↓reduceIte] at hTailOK
                                                      have ⟨hM2, hA2⟩ := checkStackTypesIfIfParam_preserves ctorTy args hArgs thn tT tT { s1 with stack := stkB } s2 hMB hAlt1 hCT hTR
                                                      rw [← hRestNil]
                                                      exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) tT s2 (by rwa [hRestNil]) hM2 hA2
                                                    · have hF : (tT == tsB) = false := beq_false_of_ne hEqTE
                                                      simp [hF] at hTailOK
                                    | false =>
                                        cases hRestNil : rest with
                                        | nil => rw [hNil]
                                        | cons _ _ =>
                                            simp only [hRestNil, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at hTailOK
                                            cases hCT : checkStackTypesIfIfParam ctorTy thn tsB with
                                            | none => simp [hCT] at hTailOK
                                            | some tT =>
                                                simp only [hCT] at hTailOK
                                                by_cases hEqTE : tT = tsB
                                                · subst hEqTE
                                                  have hBeq : (tT == tT) = true := beq_self_eq_true tT
                                                  simp only [hBeq, ↓reduceIte] at hTailOK
                                                  rw [← hRestNil]
                                                  exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) tT { s1 with stack := stkB } (by rwa [hRestNil]) hMB hAlt1
                                                · have hF : (tT == tsB) = false := beq_false_of_ne hEqTE
                                                  simp [hF] at hTailOK
      · rename_i pre thn eb rest hS
        rw [hS] at hSpec
        obtain ⟨hEq, hPreNoPH, _, _⟩ := hSpec
        have ⟨hOpLt, hRestLt⟩ := splitAtPlaceholder_size_lt hS
        rw [hEq, hIf, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append,
            Stack.Eval.runOps_append, Stack.Eval.runOps_append,
            substitutePlaceholdersTree_eq_self args _ (hNoPH pre hPreNoPH),
            substitutePlaceholdersTree_eq_self args _ hPreNoPH]
        simp only [Bool.and_eq_true] at hOK
        obtain ⟨hSegOK, hRestOK⟩ := hOK
        rw [hSeg pre ts s hPreNoPH hSegOK hM hAlt]
        cases hC : checkStackTypesIf pre (ts, []) with
        | none => simp [hC] at hRestOK
        | some st1 =>
            rcases st1 with ⟨ts1, alt1⟩
            cases ts1 with
            | nil => simp [hC] at hRestOK
            | cons tHead tsB =>
                cases tHead with
                | tInt | tBytes => simp [hC] at hRestOK
                | tBool =>
                    cases alt1 with
                    | cons _ _ => simp [hC] at hRestOK
                    | nil =>
                        simp only [hC, Bool.and_eq_true] at hRestOK
                        obtain ⟨⟨hThnOK, hElsOK⟩, hTailOK⟩ := hRestOK
                        cases hPreR : runOps pre s with
                        | error e => rfl
                        | ok s1 =>
                            have hPres := checkStackTypesIf_preserves pre (ts, []) (.tBool :: tsB, []) s s1
                              ⟨hM, by simp [hAlt, StackMatchesTypes]⟩ hC hPreR
                            have hAlt1 : s1.altstack = [] := by
                              cases hA : s1.altstack with | nil => rfl | cons _ _ => have := hPres.2; simp [hA, StackMatchesTypes] at this
                            cases hStk1 : s1.stack with
                            | nil => have := hPres.1; simp [hStk1, StackMatchesTypes] at this
                            | cons vC stkB =>
                                have hM1 := hPres.1; simp only [hStk1, StackMatchesTypes] at hM1
                                obtain ⟨hVC, hMB⟩ := hM1
                                cases vC with
                                | vBigint _ | vBytes _ | vThis | vOpaque _ => simp [valMatchesType] at hVC
                                | vBool bC =>
                                    simp only [Option.map_some, substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
                                    rw [runOps, runOps]; simp only [StackState.pop?, hStk1, asBool?]
                                    have hThnLt : sizeOf thn < sizeOf (StackOp.ifOp thn (some eb)) := by simp [StackOp.ifOp.sizeOf_spec]; omega
                                    have hElsLt : sizeOf eb < sizeOf (StackOp.ifOp thn (some eb)) := by simp [StackOp.ifOp.sizeOf_spec]; omega
                                    cases bC with
                                    | true =>
                                        have hThnEq := ih (sizeOf thn) (by omega) thn (Nat.le_refl _) tsB { s1 with stack := stkB } hThnOK hMB hAlt1
                                        rw [hThnEq]
                                        cases hTR : runOps (substitutePlaceholdersTree args thn) { s1 with stack := stkB } with
                                        | error e => rfl
                                        | ok s2 =>
                                            cases hRestNil : rest with
                                            | nil => rw [hNil]
                                            | cons _ _ =>
                                                simp only [hRestNil, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at hTailOK
                                                cases hCT : checkStackTypesIfIfParam ctorTy thn tsB with
                                                | none => simp [hCT] at hTailOK
                                                | some tT =>
                                                    simp only [hCT] at hTailOK
                                                    cases hCE : checkStackTypesIfIfParam ctorTy eb tsB with
                                                    | none => simp [hCE] at hTailOK
                                                    | some tE =>
                                                        simp only [hCE] at hTailOK
                                                        by_cases hEqTE : tT = tE
                                                        · subst hEqTE
                                                          have hBeq : (tT == tT) = true := beq_self_eq_true tT
                                                          simp only [hBeq, ↓reduceIte] at hTailOK
                                                          have ⟨hM2, hA2⟩ := checkStackTypesIfIfParam_preserves ctorTy args hArgs thn tsB tT { s1 with stack := stkB } s2 hMB hAlt1 hCT hTR
                                                          rw [← hRestNil]
                                                          exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) tT s2 (by rwa [hRestNil]) hM2 hA2
                                                        · have hF : (tT == tE) = false := beq_false_of_ne hEqTE
                                                          simp [hF] at hTailOK
                                    | false =>
                                        have hElsEq := ih (sizeOf eb) (by omega) eb (Nat.le_refl _) tsB { s1 with stack := stkB } hElsOK hMB hAlt1
                                        rw [hElsEq]
                                        cases hER : runOps (substitutePlaceholdersTree args eb) { s1 with stack := stkB } with
                                        | error e => rfl
                                        | ok s2 =>
                                            cases hRestNil : rest with
                                            | nil => rw [hNil]
                                            | cons _ _ =>
                                                simp only [hRestNil, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at hTailOK
                                                cases hCT : checkStackTypesIfIfParam ctorTy thn tsB with
                                                | none => simp [hCT] at hTailOK
                                                | some tT =>
                                                    simp only [hCT] at hTailOK
                                                    cases hCE : checkStackTypesIfIfParam ctorTy eb tsB with
                                                    | none => simp [hCE] at hTailOK
                                                    | some tE =>
                                                        simp only [hCE] at hTailOK
                                                        by_cases hEqTE : tT = tE
                                                        · subst hEqTE
                                                          have hBeq : (tT == tT) = true := beq_self_eq_true tT
                                                          simp only [hBeq, ↓reduceIte] at hTailOK
                                                          have ⟨hM2, hA2⟩ := checkStackTypesIfIfParam_preserves ctorTy args hArgs eb tsB tT { s1 with stack := stkB } s2 hMB hAlt1 hCE hER
                                                          rw [← hRestNil]
                                                          exact ih (sizeOf rest) (by omega) rest (Nat.le_refl _) tT s2 (by rwa [hRestNil]) hM2 hA2
                                                        · have hF : (tT == tE) = false := beq_false_of_ne hEqTE
                                                          simp [hF] at hTailOK
      · cases hOK
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

/-! ## 5. Full 4-Stage `Pipeline.peepholeMethodOps` Parametric Gate & Theorem -/

/-- Segment gate for `peepholeRollPickFold` (reuses `PeepholeIf.checkRollPickIf`). -/
def checkStageRollSeg (seg : List StackOp) (ts : List ValType) : Bool :=
  stackOpsEqP (peepholeRollPickFold seg) seg || checkRollPickIf seg (ts, [])

theorem peepholeRollPickFold_runOps_eq_of_checkStageRollSeg
    (seg : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts) (hAlt : s.altstack = [])
    (hOK : checkStageRollSeg seg ts = true) :
    runOps (peepholeRollPickFold seg) s = runOps seg s := by
  unfold checkStageRollSeg at hOK
  rw [Bool.or_eq_true] at hOK
  rcases hOK with hEq | hChk
  · rw [stackOpsEqP_sound _ _ hEq]
  · exact peepholeRollPickFold_runOps_eq_of_checkRollPickIf seg (ts, []) s hChk
      ⟨hMatch, by simp [hAlt, StackMatchesTypes]⟩

/-- Segment gate for `peepholeChainFold` (reuses `PeepholeIf.checkChainFoldIf`). -/
def checkStageChainSeg (seg : List StackOp) (ts : List ValType) : Bool :=
  stackOpsEqP (peepholeChainFold seg) seg || checkChainFoldIf seg (ts, [])

theorem peepholeChainFold_runOps_eq_of_checkStageChainSeg
    (seg : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts) (hAlt : s.altstack = [])
    (hOK : checkStageChainSeg seg ts = true) :
    runOps (peepholeChainFold seg) s = runOps seg s := by
  unfold checkStageChainSeg at hOK
  rw [Bool.or_eq_true] at hOK
  rcases hOK with hEq | hChk
  · rw [stackOpsEqP_sound _ _ hEq]
  · exact peepholeChainFold_runOps_eq_of_checkChainFoldIf seg (ts, []) s hChk
      ⟨hMatch, by simp [hAlt, StackMatchesTypes]⟩

private theorem applyPushAddPushAdd_len_le :
    ∀ l, (applyPushAddPushAdd l).length ≤ l.length := by
  intro l; induction l using applyPushAddPushAdd.induct with
  | case1 => simp [applyPushAddPushAdd]
  | case2 a b r ih => simp [applyPushAddPushAdd]; omega
  | case3 o r hN ih => rw [applyPushAddPushAdd.eq_3 o r hN]; simp; omega

private theorem applyPushAddPushAdd_eq_of_len :
    ∀ l, (applyPushAddPushAdd l).length = l.length → applyPushAddPushAdd l = l := by
  intro l; induction l using applyPushAddPushAdd.induct with
  | case1 => intro _; rfl
  | case2 a b r _ =>
      intro h; simp only [applyPushAddPushAdd, List.length_cons] at h
      have := applyPushAddPushAdd_len_le r; omega
  | case3 o r hN ih =>
      intro h; rw [applyPushAddPushAdd.eq_3 o r hN] at h ⊢
      simp only [List.length_cons, Nat.add_right_cancel_iff] at h
      rw [ih h]

private theorem applyPushAddPushSub_len_le :
    ∀ l, (applyPushAddPushSub l).length ≤ l.length := by
  intro l; induction l using applyPushAddPushSub.induct with
  | case1 => simp [applyPushAddPushSub]
  | case2 a b r ih => simp [applyPushAddPushSub]; omega
  | case3 o r hN ih => rw [applyPushAddPushSub.eq_3 o r hN]; simp; omega

private theorem applyPushAddPushSub_eq_of_len :
    ∀ l, (applyPushAddPushSub l).length = l.length → applyPushAddPushSub l = l := by
  intro l; induction l using applyPushAddPushSub.induct with
  | case1 => intro _; rfl
  | case2 a b r _ =>
      intro h; simp only [applyPushAddPushSub, List.length_cons] at h
      have := applyPushAddPushSub_len_le r; omega
  | case3 o r hN ih =>
      intro h; rw [applyPushAddPushSub.eq_3 o r hN] at h ⊢
      simp only [List.length_cons, Nat.add_right_cancel_iff] at h
      rw [ih h]

private theorem applyPushAddPushAdd_append_barrier (bOp : StackOp)
    (hNoPush : ∀ a, bOp ≠ .push (.bigint a)) (hNoAdd : bOp ≠ .opcode "OP_ADD") :
    ∀ pre rest, applyPushAddPushAdd (pre ++ bOp :: rest) =
      applyPushAddPushAdd pre ++ bOp :: applyPushAddPushAdd rest := by
  intro pre; induction pre using applyPushAddPushAdd.induct with
  | case1 =>
      intro rest; simp only [List.nil_append, applyPushAddPushAdd]
      rw [applyPushAddPushAdd.eq_3 bOp rest (fun a b r h1 _ => hNoPush a h1)]
  | case2 a b r ih =>
      intro rest; simp only [List.cons_append, applyPushAddPushAdd]; rw [ih rest]
  | case3 o r hN ih =>
      intro rest
      have hN' : ∀ a b r', o = .push (.bigint a) → r ++ bOp :: rest = .opcode "OP_ADD" :: .push (.bigint b) :: .opcode "OP_ADD" :: r' → False := by
        intro a b r' ho hR
        cases r with
        | nil => simp only [List.nil_append, List.cons.injEq] at hR; exact hNoAdd hR.1
        | cons x1 xs1 =>
            simp only [List.cons_append, List.cons.injEq] at hR; rcases hR with ⟨rfl, hR⟩
            cases xs1 with
            | nil => simp only [List.nil_append, List.cons.injEq] at hR; exact hNoPush b hR.1
            | cons x2 xs2 =>
                simp only [List.cons_append, List.cons.injEq] at hR; rcases hR with ⟨rfl, hR⟩
                cases xs2 with
                | nil => simp only [List.nil_append, List.cons.injEq] at hR; exact hNoAdd hR.1
                | cons x3 xs3 =>
                    simp only [List.cons_append, List.cons.injEq] at hR; rcases hR with ⟨rfl, _⟩
                    exact hN a b xs3 ho rfl
      simp only [List.cons_append]
      rw [applyPushAddPushAdd.eq_3 o (r ++ bOp :: rest) hN',
          applyPushAddPushAdd.eq_3 o r hN, ih rest]; rfl

private theorem applyPushAddPushSub_append_barrier (bOp : StackOp)
    (hNoPush : ∀ a, bOp ≠ .push (.bigint a)) (hNoSub : bOp ≠ .opcode "OP_SUB") :
    ∀ pre rest, applyPushAddPushSub (pre ++ bOp :: rest) =
      applyPushAddPushSub pre ++ bOp :: applyPushAddPushSub rest := by
  intro pre; induction pre using applyPushAddPushSub.induct with
  | case1 =>
      intro rest; simp only [List.nil_append, applyPushAddPushSub]
      rw [applyPushAddPushSub.eq_3 bOp rest (fun a b r h1 _ => hNoPush a h1)]
  | case2 a b r ih =>
      intro rest; simp only [List.cons_append, applyPushAddPushSub]; rw [ih rest]
  | case3 o r hN ih =>
      intro rest
      have hN' : ∀ a b r', o = .push (.bigint a) → r ++ bOp :: rest = .opcode "OP_SUB" :: .push (.bigint b) :: .opcode "OP_SUB" :: r' → False := by
        intro a b r' ho hR
        cases r with
        | nil => simp only [List.nil_append, List.cons.injEq] at hR; exact hNoSub hR.1
        | cons x1 xs1 =>
            simp only [List.cons_append, List.cons.injEq] at hR; rcases hR with ⟨rfl, hR⟩
            cases xs1 with
            | nil => simp only [List.nil_append, List.cons.injEq] at hR; exact hNoPush b hR.1
            | cons x2 xs2 =>
                simp only [List.cons_append, List.cons.injEq] at hR; rcases hR with ⟨rfl, hR⟩
                cases xs2 with
                | nil => simp only [List.nil_append, List.cons.injEq] at hR; exact hNoSub hR.1
                | cons x3 xs3 =>
                    simp only [List.cons_append, List.cons.injEq] at hR; rcases hR with ⟨rfl, _⟩
                    exact hN a b xs3 ho rfl
      simp only [List.cons_append]
      rw [applyPushAddPushSub.eq_3 o (r ++ bOp :: rest) hN',
          applyPushAddPushSub.eq_3 o r hN, ih rest]; rfl

private theorem chainFoldFixpointFlat_fixed (x : List StackOp)
    (hFix : applyPushAddPushSub (applyPushAddPushAdd x) = x) :
    ∀ k, chainFoldFixpointFlat k x = x
  | 0 => by unfold chainFoldFixpointFlat; rfl
  | k + 1 => by unfold chainFoldFixpointFlat; simp [hFix]

private theorem chainFoldFixpointFlat_append_barrier (bOp : StackOp)
    (hNoPush : ∀ a, bOp ≠ .push (.bigint a)) (hNoAdd : bOp ≠ .opcode "OP_ADD") (hNoSub : bOp ≠ .opcode "OP_SUB") :
    ∀ k pre rest, chainFoldFixpointFlat k (pre ++ bOp :: rest) =
      chainFoldFixpointFlat k pre ++ bOp :: chainFoldFixpointFlat k rest := by
  intro k; induction k with
  | zero => intro pre rest; unfold chainFoldFixpointFlat; rfl
  | succ k ih =>
      intro pre rest
      unfold chainFoldFixpointFlat
      rw [applyPushAddPushAdd_append_barrier bOp hNoPush hNoAdd,
          applyPushAddPushSub_append_barrier bOp hNoPush hNoSub]
      dsimp only
      let sPre := applyPushAddPushSub (applyPushAddPushAdd pre)
      let sRest := applyPushAddPushSub (applyPushAddPushAdd rest)
      have hLePre : sPre.length ≤ pre.length :=
        Nat.le_trans (applyPushAddPushSub_len_le _) (applyPushAddPushAdd_len_le _)
      have hLeRest : sRest.length ≤ rest.length :=
        Nat.le_trans (applyPushAddPushSub_len_le _) (applyPushAddPushAdd_len_le _)
      have hEqPre : sPre.length = pre.length → sPre = pre := fun h => by
        dsimp only [sPre] at h ⊢
        have h1 : (applyPushAddPushAdd pre).length = pre.length := by
          have := applyPushAddPushSub_len_le (applyPushAddPushAdd pre)
          have := applyPushAddPushAdd_len_le pre; omega
        have h2 := applyPushAddPushAdd_eq_of_len pre h1
        have h3 : (applyPushAddPushSub pre).length = pre.length := by
          simpa [h2] using h
        simpa [h2] using applyPushAddPushSub_eq_of_len pre h3
      have hEqRest : sRest.length = rest.length → sRest = rest := fun h => by
        dsimp only [sRest] at h ⊢
        have h1 : (applyPushAddPushAdd rest).length = rest.length := by
          have := applyPushAddPushSub_len_le (applyPushAddPushAdd rest)
          have := applyPushAddPushAdd_len_le rest; omega
        have h2 := applyPushAddPushAdd_eq_of_len rest h1
        have h3 : (applyPushAddPushSub rest).length = rest.length := by
          simpa [h2] using h
        simpa [h2] using applyPushAddPushSub_eq_of_len rest h3
      change (if (sPre ++ bOp :: sRest).length = (pre ++ bOp :: rest).length then pre ++ bOp :: rest
              else chainFoldFixpointFlat k (sPre ++ bOp :: sRest)) =
             (if sPre.length = pre.length then pre else chainFoldFixpointFlat k sPre) ++ bOp ::
             (if sRest.length = rest.length then rest else chainFoldFixpointFlat k sRest)
      by_cases hP : sPre.length = pre.length
      · by_cases hR : sRest.length = rest.length
        · have hBoth : (sPre ++ bOp :: sRest).length = (pre ++ bOp :: rest).length := by simp [hP, hR]
          simp only [hP, hR, hBoth, ↓reduceIte]
        · have hNotBoth : (sPre ++ bOp :: sRest).length ≠ (pre ++ bOp :: rest).length := by simp; omega
          have hPreId : sPre = pre := hEqPre hP
          simp only [hP, hR, hNotBoth, ↓reduceIte]
          rw [ih sPre sRest, hPreId, chainFoldFixpointFlat_fixed pre hPreId k]
      · by_cases hR : sRest.length = rest.length
        · have hNotBoth : (sPre ++ bOp :: sRest).length ≠ (pre ++ bOp :: rest).length := by simp; omega
          have hRestId : sRest = rest := hEqRest hR
          simp only [hP, hR, hNotBoth, ↓reduceIte]
          rw [ih sPre sRest, hRestId, chainFoldFixpointFlat_fixed rest hRestId k]
        · have hNotBoth : (sPre ++ bOp :: sRest).length ≠ (pre ++ bOp :: rest).length := by simp; omega
          simp only [hP, hR, hNotBoth, ↓reduceIte]
          exact ih sPre sRest

private theorem peepholeChainFold_def_map (xs : List StackOp) :
    peepholeChainFold xs = chainFoldFixpointFlat 64 (xs.map chainFoldOp) := by
  unfold peepholeChainFold; rw [chainFoldListTRgo_eq_ph]; simp

private theorem peepholeChainFold_append_ph (pre : List StackOp) (idx : Nat) (nm : String) (rest : List StackOp) :
    peepholeChainFold (pre ++ .placeholder idx nm :: rest) =
    peepholeChainFold pre ++ .placeholder idx nm :: peepholeChainFold rest := by
  rw [peepholeChainFold_def_map, peepholeChainFold_def_map pre, peepholeChainFold_def_map rest]
  simp only [List.map_append, List.map_cons]
  have hOp : chainFoldOp (.placeholder idx nm) = .placeholder idx nm := by simp [chainFoldOp]
  rw [hOp]
  exact chainFoldFixpointFlat_append_barrier (.placeholder idx nm) (fun _ h => by cases h) (by intro h; cases h) (by intro h; cases h) 64 _ _

private theorem peepholeChainFold_append_ifOp (pre thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    peepholeChainFold (pre ++ .ifOp thn els :: rest) =
    peepholeChainFold pre ++ .ifOp (peepholeChainFold thn) (els.map peepholeChainFold) :: peepholeChainFold rest := by
  rw [peepholeChainFold_def_map (pre ++ _), peepholeChainFold_def_map pre, peepholeChainFold_def_map rest]
  simp only [List.map_append, List.map_cons]
  have hOp : chainFoldOp (.ifOp thn els) = .ifOp (peepholeChainFold thn) (els.map peepholeChainFold) := by
    cases els <;> simp [chainFoldOp, peepholeChainFold]
  rw [hOp]
  exact chainFoldFixpointFlat_append_barrier (.ifOp (peepholeChainFold thn) (els.map peepholeChainFold))
    (fun _ h => by cases h) (by intro h; cases h) (by intro h; cases h) 64 _ _

private theorem peepholeChainFold_noPH :
    ∀ ops, hasPlaceholderOps ops = false → hasPlaceholderOps (peepholeChainFold ops) = false := by
  have hAdd : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyPushAddPushAdd l) = false := by
    intro l; induction l using applyPushAddPushAdd.induct with
    | case1 => intro _; rfl
    | case2 a b r ihA => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ihA h
    | case3 o r hN ihA => intro h; rw [applyPushAddPushAdd.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ihA h.2⟩
  have hSub : ∀ l, hasPlaceholderOps l = false → hasPlaceholderOps (applyPushAddPushSub l) = false := by
    intro l; induction l using applyPushAddPushSub.induct with
    | case1 => intro _; rfl
    | case2 a b r ihS => intro h; simp [hasPlaceholderOps, hasPlaceholderOp] at h ⊢; exact ihS h
    | case3 o r hN ihS => intro h; rw [applyPushAddPushSub.eq_3 o r hN]; simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at h ⊢; exact ⟨h.1, ihS h.2⟩
  have hFix : ∀ k l, hasPlaceholderOps l = false → hasPlaceholderOps (chainFoldFixpointFlat k l) = false := by
    intro k; induction k with
    | zero => intro l hL; unfold chainFoldFixpointFlat; exact hL
    | succ k ihK =>
        intro l hL; unfold chainFoldFixpointFlat; dsimp only
        split
        · exact hL
        · exact ihK _ (hSub _ (hAdd _ hL))
  have hCF : ∀ m, ∀ l, sizeOf l ≤ m → hasPlaceholderOps l = false → hasPlaceholderOps (peepholeChainFold l) = false :=
    nat_strong_ind fun m ihM l hLm hL => by
      unfold peepholeChainFold
      rw [chainFoldListTRgo_eq_ph, List.reverse_nil, List.nil_append]
      apply hFix
      have hMap : ∀ xs, sizeOf xs ≤ m → hasPlaceholderOps xs = false → hasPlaceholderOps (xs.map chainFoldOp) = false := by
        intro xs; induction xs with
        | nil => intro _ _; rfl
        | cons o r ihX =>
            intro hXm hX; simp only [hasPlaceholderOps, Bool.or_eq_false_iff, List.map_cons] at hX ⊢
            refine ⟨?_, ihX (by simp at hXm; omega) hX.2⟩
            cases o with
            | ifOp thn els =>
                cases els with
                | none =>
                    simp only [hasPlaceholderOp] at hX
                    have hT := ihM (sizeOf thn) (by simp at hXm; omega) thn (Nat.le_refl _) hX.1
                    simpa [chainFoldOp, hasPlaceholderOp] using hT
                | some e =>
                    simp only [hasPlaceholderOp, Bool.or_eq_false_iff] at hX
                    have hT := ihM (sizeOf thn) (by simp at hXm; omega) thn (Nat.le_refl _) hX.1.1
                    have hE := ihM (sizeOf e) (by simp at hXm; omega) e (Nat.le_refl _) hX.1.2
                    simpa [chainFoldOp, hasPlaceholderOp, Bool.or_eq_false_iff] using ⟨hT, hE⟩
            | _ => simpa [chainFoldOp] using hX.1
      exact hMap l hLm hL
  intro ops h; exact hCF (sizeOf ops) ops (Nat.le_refl _) h

/-- Segment gate for a single `chainFoldStep` (`applyPushAddPushSub ∘ applyPushAddPushAdd`). -/
def chainFoldStepFn (ops : List StackOp) : List StackOp :=
  applyPushAddPushSub (applyPushAddPushAdd ops)

/-- Wave 90: Parametric scalar-depth step treating `.placeholder` identically to `.push`. -/
def stepScalarDepthParam (op : StackOp) (d : Nat) : Option Nat :=
  match op with
  | .placeholder _ _ => some (d + 1)
  | _ => stepScalarDepth op d

def checkScalarDepthParam : List StackOp → Nat → Bool
  | [], _ => true
  | op :: rest, d =>
      match stepScalarDepthParam op d with
      | some d' => checkScalarDepthParam rest d'
      | none => false

private theorem stepScalarDepth_subst_eq_param (args : Nat → PushVal) (op : StackOp) (d : Nat) :
    stepScalarDepth (substitutePlaceholdersTreeOp args op) d = stepScalarDepthParam op d := by
  cases op with
  | placeholder idx _ =>
      simp only [substitutePlaceholdersTreeOp, stepScalarDepthParam]
      cases args idx <;> rfl
  | ifOp _ _ =>
      rw [substTreeOp_ifOp]; rfl
  | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
    | opcode _ | pushCodesepIndex | rawBytes _ => rfl

private theorem checkScalarDepth_subst_eq_param (args : Nat → PushVal) :
    ∀ ops d, checkScalarDepth (substitutePlaceholdersTree args ops) d = checkScalarDepthParam ops d
  | [], _ => rfl
  | op :: rest, d => by
      simp only [substitutePlaceholdersTree, checkScalarDepth, checkScalarDepthParam,
        stepScalarDepth_subst_eq_param]
      cases stepScalarDepthParam op d with
      | none => rfl
      | some d' => exact checkScalarDepth_subst_eq_param args rest d'

private theorem applyDoubleSwap_subst_comm (args : Nat → PushVal) :
    ∀ ops, applyDoubleSwap (substitutePlaceholdersTree args ops) =
      substitutePlaceholdersTree args (applyDoubleSwap ops) := by
  intro ops
  induction ops using applyDoubleSwap.induct with
  | case1 => rfl
  | case2 rest ih =>
      simp only [substitutePlaceholdersTree, substitutePlaceholdersTreeOp, applyDoubleSwap]
      exact ih
  | case3 op rest hNot2 ih =>
      rw [applyDoubleSwap.eq_3 op rest hNot2]
      simp only [substitutePlaceholdersTree]
      have hNot2Sub : ∀ r, substitutePlaceholdersTreeOp args op = .swap →
          substitutePlaceholdersTree args rest = .swap :: r → False := by
        intro r h1 h2
        have hOpSw : op = .swap := by
          cases op with
          | swap => rfl
          | ifOp _ _ => rw [substTreeOp_ifOp] at h1; cases h1
          | placeholder _ _ => simp [substitutePlaceholdersTreeOp] at h1
          | push _ | dup | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
            | opcode _ | pushCodesepIndex | rawBytes _ => simp [substitutePlaceholdersTreeOp] at h1
        subst hOpSw
        cases rest with
        | nil => simp [substitutePlaceholdersTree] at h2
        | cons op2 rest2 =>
            simp only [substitutePlaceholdersTree] at h2
            injection h2 with h2a _
            have hOp2Sw : op2 = .swap := by
              cases op2 with
              | swap => rfl
              | ifOp _ _ => rw [substTreeOp_ifOp] at h2a; cases h2a
              | placeholder _ _ => simp [substitutePlaceholdersTreeOp] at h2a
              | push _ | dup | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
                | opcode _ | pushCodesepIndex | rawBytes _ => simp [substitutePlaceholdersTreeOp] at h2a
            subst hOp2Sw
            exact hNot2 rest2 rfl rfl
      rw [applyDoubleSwap.eq_3 (substitutePlaceholdersTreeOp args op) (substitutePlaceholdersTree args rest) hNot2Sub]
      exact congrArg (substitutePlaceholdersTreeOp args op :: ·) ih

private theorem applyNumEqualVerifyFuse_subst_comm (args : Nat → PushVal) :
    ∀ ops, applyNumEqualVerifyFuse (substitutePlaceholdersTree args ops) =
      substitutePlaceholdersTree args (applyNumEqualVerifyFuse ops) := by
  intro ops
  induction ops using applyNumEqualVerifyFuse.induct with
  | case1 => rfl
  | case2 rest ih =>
      simp only [substitutePlaceholdersTree, substitutePlaceholdersTreeOp, applyNumEqualVerifyFuse]
      exact congrArg (.opcode "OP_NUMEQUALVERIFY" :: ·) ih
  | case3 op rest hNot2 ih =>
      rw [applyNumEqualVerifyFuse.eq_3 op rest hNot2]
      simp only [substitutePlaceholdersTree]
      have hNot2Sub : ∀ r, substitutePlaceholdersTreeOp args op = .opcode "OP_NUMEQUAL" →
          substitutePlaceholdersTree args rest = .opcode "OP_VERIFY" :: r → False := by
        intro r h1 h2
        have hOp1 : op = .opcode "OP_NUMEQUAL" := by
          cases op with
          | opcode s => simp [substitutePlaceholdersTreeOp] at h1; subst h1; rfl
          | ifOp _ _ => rw [substTreeOp_ifOp] at h1; cases h1
          | placeholder _ _ => simp [substitutePlaceholdersTreeOp] at h1
          | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
            | pushCodesepIndex | rawBytes _ => simp [substitutePlaceholdersTreeOp] at h1
        subst hOp1
        cases rest with
        | nil => simp [substitutePlaceholdersTree] at h2
        | cons op2 rest2 =>
            simp only [substitutePlaceholdersTree] at h2
            injection h2 with h2a _
            have hOp2 : op2 = .opcode "OP_VERIFY" := by
              cases op2 with
              | opcode s => simp [substitutePlaceholdersTreeOp] at h2a; subst h2a; rfl
              | ifOp _ _ => rw [substTreeOp_ifOp] at h2a; cases h2a
              | placeholder _ _ => simp [substitutePlaceholdersTreeOp] at h2a
              | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
                | pushCodesepIndex | rawBytes _ => simp [substitutePlaceholdersTreeOp] at h2a
            subst hOp2
            exact hNot2 rest2 rfl rfl
      rw [applyNumEqualVerifyFuse.eq_3 (substitutePlaceholdersTreeOp args op) (substitutePlaceholdersTree args rest) hNot2Sub]
      exact congrArg (substitutePlaceholdersTreeOp args op :: ·) ih

/-- Wave 90: Parametric Stage-1 gate for flat `SWAP SWAP` + `OP_NUMEQUAL OP_VERIFY`
across `.placeholder` ops (covers mixed `tInt`/`tBytes` bitwise contracts like `bitwise-ops`). -/
def checkSwapNumEqFuseParamOK (ops : List StackOp) (ts : List ValType) : Bool :=
  noIfOpBool ops &&
  checkScalarDepthParam ops ts.length &&
  stackOpsEqP (peepholePassAll ops) (applyNumEqualVerifyFuse (applyDoubleSwap ops))

theorem peepholePassAll_subst_runOps_eq_of_checkSwapNumEqFuseParamOK
    (args : Nat → PushVal) (ops : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hOK : checkSwapNumEqFuseParamOK ops ts = true) :
    runOps (substitutePlaceholdersTree args (peepholePassAll ops)) s =
    runOps (substitutePlaceholdersTree args ops) s := by
  unfold checkSwapNumEqFuseParamOK at hOK
  simp only [Bool.and_eq_true] at hOK
  obtain ⟨⟨_, hDepthP⟩, hEq⟩ := hOK
  rw [stackOpsEqP_sound _ _ hEq,
      ← applyNumEqualVerifyFuse_subst_comm args (applyDoubleSwap ops),
      ← applyDoubleSwap_subst_comm args ops]
  have hDepthSub : checkScalarDepth (substitutePlaceholdersTree args ops) ts.length = true := by
    rw [checkScalarDepth_subst_eq_param]; exact hDepthP
  exact runOps_swapNumEqFuse_eq_of_scalarDepth (substitutePlaceholdersTree args ops) ts s hMatch hDepthSub

/-- **Full Parametric 4-Stage Peephole Gate (`checkParametricPeephole`):**
Checks all 4 stages of `Pipeline.peepholeMethodOps` (`peepholePassAll`, `peepholePostFold`,
`peepholeChainFold`, `peepholeRollPickFold`) across `.placeholder` barriers using the
declared constructor types `ctorTy : Nat → ValType`. -/
def checkParametricPeephole (ctorTy : Nat → ValType) (ops : List StackOp) (ts : List ValType) : Bool :=
  let s1 := peepholePassAll ops
  let s2 := peepholePostFold s1
  let s3 := peepholeChainFold s2
  let passOK := stackOpsEqP s1 ops || checkSwapNumEqFuseParamOK ops ts || checkParamBarrier ctorTy checkStagePassSeg ops ts
  let chainOK := stackOpsEqP s3 s2 || checkParamBarrier ctorTy checkStageChainSeg s2 ts
  let rollOK := stackOpsEqP (peepholeRollPickFold s3) s3 || checkParamBarrier ctorTy checkStageRollSeg s3 ts
  passOK && chainOK && rollOK

/-- **Headline Parametric Peephole Theorem (`peepholeMethodOps_subst_runOps_eq_of_paramOK`):**
Whenever `checkParametricPeephole ctorTy ops ts = true`, for **EVERY** constructor argument
assignment `args : Nat → PushVal` matching `ctorTy` and **EVERY** symbolic `StackState` `s`
matching `ts` with `s.altstack = []`:
```
runOps (substitutePlaceholdersTree args (Pipeline.peepholeMethodOps ops)) s
  = runOps (substitutePlaceholdersTree args ops) s
```
Zero `sorry`, zero `native_decide`, zero axioms. -/
theorem peepholeMethodOps_subst_runOps_eq_of_paramOK
    (ctorTy : Nat → ValType) (args : Nat → PushVal)
    (ops : List StackOp) (ts : List ValType) (s : StackState)
    (hArgs : ∀ i, pushValHasValType (args i) (ctorTy i))
    (hOK : checkParametricPeephole ctorTy ops ts = true)
    (hMatch : StackMatchesTypes s.stack ts) (hAlt : s.altstack = []) :
    runOps (substitutePlaceholdersTree args (Pipeline.peepholeMethodOps ops)) s =
    runOps (substitutePlaceholdersTree args ops) s := by
  unfold checkParametricPeephole at hOK
  simp only [Bool.and_eq_true, Bool.or_eq_true] at hOK
  obtain ⟨⟨hPass, hChain⟩, hRoll⟩ := hOK
  unfold Pipeline.peepholeMethodOps
  have hPassNil : peepholePassAll [] = [] := by
    rw [peepholePassAll, preprocessIfOps_eq_map_ph, peepholePassAllFlat_eq_outer_inner]
    simp [passAllInner15_def, passStage4_def, passStage3_def, passStage2_def, passStage1_def]; rfl
  have hChainNil : peepholeChainFold [] = [] := by
    rw [peepholeChainFold, chainFoldListTRgo_eq_ph]; simp [chainFoldFixpointFlat, applyPushAddPushAdd, applyPushAddPushSub]
  have hRollNil : peepholeRollPickFold [] = [] := by
    rw [peepholeRollPickFold, rollPickListTRgo_eq_ph]; rfl
  -- Stage 1: `peepholePassAll`
  have h1 : runOps (substitutePlaceholdersTree args (peepholePassAll ops)) s =
      runOps (substitutePlaceholdersTree args ops) s := by
    rcases hPass with (hEq | hSwapNE) | hBar
    · rw [stackOpsEqP_sound _ _ hEq]
    · exact peepholePassAll_subst_runOps_eq_of_checkSwapNumEqFuseParamOK args ops ts s hMatch hSwapNE
    · exact paramBarrier_subst_runOps_eq peepholePassAll checkStagePassSeg ctorTy args
        hPassNil peepholePassAll_append_ph peepholePassAll_append_ifOp peepholePassAll_noPH
        (fun seg ts' s' _ hSeg hM' hA' => peepholePassAll_runOps_eq_of_checkStagePassSeg seg ts' s' hM' hA' hSeg)
        hArgs ops ts s hBar hMatch hAlt
  -- Stage 2: `peepholePostFold` (unconditional!)
  have h2 : runOps (substitutePlaceholdersTree args (peepholePostFold (peepholePassAll ops))) s =
      runOps (substitutePlaceholdersTree args (peepholePassAll ops)) s :=
    peepholePostFold_subst_runOps_eq args (peepholePassAll ops) s
  -- Stage 3: `peepholeChainFold`
  have h3 : runOps (substitutePlaceholdersTree args (peepholeChainFold (peepholePostFold (peepholePassAll ops)))) s =
      runOps (substitutePlaceholdersTree args (peepholePostFold (peepholePassAll ops))) s := by
    rcases hChain with hEq | hBar
    · rw [stackOpsEqP_sound _ _ hEq]
    · exact paramBarrier_subst_runOps_eq peepholeChainFold checkStageChainSeg ctorTy args
        hChainNil peepholeChainFold_append_ph peepholeChainFold_append_ifOp peepholeChainFold_noPH
        (fun seg ts' s' _ hSeg hM' hA' => peepholeChainFold_runOps_eq_of_checkStageChainSeg seg ts' s' hM' hA' hSeg)
        hArgs _ ts s hBar hMatch hAlt
  -- Stage 4: `peepholeRollPickFold`
  have h4 : runOps (substitutePlaceholdersTree args (peepholeRollPickFold (peepholeChainFold (peepholePostFold (peepholePassAll ops))))) s =
      runOps (substitutePlaceholdersTree args (peepholeChainFold (peepholePostFold (peepholePassAll ops)))) s := by
    rcases hRoll with hEq | hBar
    · rw [stackOpsEqP_sound _ _ hEq]
    · exact paramBarrier_subst_runOps_eq peepholeRollPickFold checkStageRollSeg ctorTy args
        hRollNil peepholeRollPickFold_append_ph peepholeRollPickFold_append_ifOp peepholeRollPickFold_noPH
        (fun seg ts' s' _ hSeg hM' hA' => peepholeRollPickFold_runOps_eq_of_checkStageRollSeg seg ts' s' hM' hA' hSeg)
        hArgs _ ts s hBar hMatch hAlt
  exact h4.trans (h3.trans (h2.trans h1))

/-! ## 6. Universal Parametric Emit / Parse / Canonicalization & SDK Splicing -/

/-- Check that no `.placeholder` is immediately followed by `OP_ROLL` or `OP_PICK`
(ensuring `foldPushRollPick` commutes identically with `substitutePlaceholdersTree`). -/
def noPlaceholderBeforeRollPick : List StackOp → Bool
  | [] => true
  | .placeholder _ _ :: .opcode "OP_ROLL" :: _ => false
  | .placeholder _ _ :: .opcode "OP_PICK" :: _ => false
  | .ifOp thn none :: rest => noPlaceholderBeforeRollPick thn && noPlaceholderBeforeRollPick rest
  | .ifOp thn (some els) :: rest =>
      noPlaceholderBeforeRollPick thn && noPlaceholderBeforeRollPick els && noPlaceholderBeforeRollPick rest
  | _ :: rest => noPlaceholderBeforeRollPick rest
termination_by ops => sizeOf ops

private theorem noPH_rest_nonIf (op : StackOp) (rest : List StackOp)
    (hPh : ∀ i n, op ≠ .placeholder i n) (hIf : ∀ t e, op ≠ .ifOp t e)
    (h : noPlaceholderBeforeRollPick (op :: rest) = true) :
    noPlaceholderBeforeRollPick rest = true := by
  rw [noPlaceholderBeforeRollPick.eq_6 op rest
        (fun i n _ h1 _ => hPh i n h1)
        (fun i n _ h1 _ => hPh i n h1)
        (fun t h1 => hIf t none h1)
        (fun t e h1 => hIf t (some e) h1)] at h
  exact h

private theorem substTreeOp_ne_opcode (args : Nat → PushVal) (op : StackOp) (c : String)
    (h : op ≠ .opcode c) : substitutePlaceholdersTreeOp args op ≠ .opcode c := by
  cases op with
  | opcode c' => exact h
  | placeholder _ _ => intro hc; unfold substitutePlaceholdersTreeOp at hc; cases hc
  | ifOp _ _ => intro hc; rw [substTreeOp_ifOp] at hc; cases hc
  | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
    | pushCodesepIndex | rawBytes _ => intro hc; unfold substitutePlaceholdersTreeOp at hc; cases hc

private theorem foldPushRollPick_cons_nonBigint (op : StackOp) (rest : List StackOp)
    (h : ∀ d, op ≠ .push (.bigint d)) :
    foldPushRollPick (op :: rest) = foldPushRollPickOp op :: foldPushRollPick rest :=
  foldPushRollPick.eq_4 op rest (fun d _ h1 _ => h d h1) (fun d _ h1 _ => h d h1)

private theorem foldPushRollPickOp_nonIf (op : StackOp) (h : ∀ t e, op ≠ .ifOp t e) :
    foldPushRollPickOp op = op := by
  cases op with
  | ifOp t e => exact absurd rfl (h t e)
  | _ => simp [foldPushRollPickOp]

private theorem substTreeOp_nonPhIf (args : Nat → PushVal) (op : StackOp)
    (h1 : ∀ i n, op ≠ .placeholder i n) (h2 : ∀ t e, op ≠ .ifOp t e) :
    substitutePlaceholdersTreeOp args op = op := by
  cases op with
  | placeholder i n => exact absurd rfl (h1 i n)
  | ifOp t e => exact absurd rfl (h2 t e)
  | _ => rfl

private theorem foldPushRollPick_cons_notRP (op : StackOp) (op2 : StackOp) (r2 : List StackOp)
    (h1 : op2 ≠ .opcode "OP_ROLL") (h2 : op2 ≠ .opcode "OP_PICK") :
    foldPushRollPick (op :: op2 :: r2) = foldPushRollPickOp op :: foldPushRollPick (op2 :: r2) :=
  foldPushRollPick.eq_4 op (op2 :: r2)
    (fun _ _ _ he => by injection he with ha _; exact h1 ha)
    (fun _ _ _ he => by injection he with ha _; exact h2 ha)

theorem foldPushRollPick_subst_comm (args : Nat → PushVal) :
    ∀ (ops : List StackOp), noPlaceholderBeforeRollPick ops = true →
    foldPushRollPick (substitutePlaceholdersTree args ops) =
      substitutePlaceholdersTree args (foldPushRollPick ops) := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → noPlaceholderBeforeRollPick ops = true →
      foldPushRollPick (substitutePlaceholdersTree args ops) =
        substitutePlaceholdersTree args (foldPushRollPick ops) :=
    nat_strong_ind fun sz ih ops hSz h => by
      cases ops with
      | nil => simp [substitutePlaceholdersTree, foldPushRollPick]
      | cons op rest =>
          have hRestLt : sizeOf rest < sz := by simp at hSz; omega
          cases op with
          | placeholder idx nm =>
              cases rest with
              | nil =>
                  simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp, foldPushRollPick, foldPushRollPickOp]
              | cons op2 r2 =>
                  have hNotRP : op2 ≠ .opcode "OP_ROLL" ∧ op2 ≠ .opcode "OP_PICK" := by
                    cases op2 with
                    | opcode c =>
                        by_cases h1 : c = "OP_ROLL"
                        · subst h1; simp [noPlaceholderBeforeRollPick] at h
                        · by_cases h2 : c = "OP_PICK"
                          · subst h2; simp [noPlaceholderBeforeRollPick] at h
                          · exact ⟨(fun he => by injection he with hc; exact h1 hc),
                                   (fun he => by injection he with hc; exact h2 hc)⟩
                    | _ => exact ⟨(fun he => by cases he), (fun he => by cases he)⟩
                  have hRest : noPlaceholderBeforeRollPick (op2 :: r2) = true := by
                    rw [noPlaceholderBeforeRollPick.eq_6 (.placeholder idx nm) (op2 :: r2)
                          (fun _ _ _ _ h2' => by injection h2' with ha _; exact hNotRP.1 ha)
                          (fun _ _ _ _ h2' => by injection h2' with ha _; exact hNotRP.2 ha)
                          (fun _ h1 => by cases h1)
                          (fun _ _ h1 => by cases h1)] at h
                    exact h
                  have hSubstR := substTreeOp_ne_opcode args op2 "OP_ROLL" hNotRP.1
                  have hSubstP := substTreeOp_ne_opcode args op2 "OP_PICK" hNotRP.2
                  rw [substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2]
                  have hPh : substitutePlaceholdersTreeOp args (.placeholder idx nm) = .push (args idx) := rfl
                  rw [hPh, foldPushRollPick_cons_notRP _ _ _ hSubstR hSubstP,
                      foldPushRollPick_cons_notRP _ _ _ hNotRP.1 hNotRP.2]
                  have hF1 : foldPushRollPickOp (.push (args idx)) = .push (args idx) := by simp [foldPushRollPickOp]
                  have hF2 : foldPushRollPickOp (.placeholder idx nm) = .placeholder idx nm := by simp [foldPushRollPickOp]
                  rw [hF1, hF2, substitutePlaceholdersTree.eq_2, hPh]
                  have hRec := ih (sizeOf (op2 :: r2)) hRestLt (op2 :: r2) (Nat.le_refl _) hRest
                  rw [substitutePlaceholdersTree.eq_2] at hRec
                  exact congrArg (.push (args idx) :: ·) hRec
          | push pv =>
              have hRest0 : noPlaceholderBeforeRollPick rest = true :=
                noPH_rest_nonIf (.push pv) rest (fun _ _ he => by cases he) (fun _ _ he => by cases he) h
              cases pv with
              | bigint d =>
                  cases rest with
                  | nil =>
                      simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp, foldPushRollPick, foldPushRollPickOp]
                  | cons op2 r2 =>
                      have hR2Lt : sizeOf r2 < sz := by simp at hSz; omega
                      by_cases hIsOpc : ∃ c, op2 = .opcode c
                      · rcases hIsOpc with ⟨c, rfl⟩
                        by_cases hR : c = "OP_ROLL"
                        · subst hR
                          have hR2 : noPlaceholderBeforeRollPick r2 = true :=
                            noPH_rest_nonIf (.opcode "OP_ROLL") r2 (fun _ _ he => by cases he) (fun _ _ he => by cases he) hRest0
                          rw [substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2]
                          have hP1 : substitutePlaceholdersTreeOp args (.push (.bigint d)) = .push (.bigint d) := rfl
                          have hP2 : substitutePlaceholdersTreeOp args (.opcode "OP_ROLL") = .opcode "OP_ROLL" := rfl
                          rw [hP1, hP2, foldPushRollPick.eq_2, foldPushRollPick.eq_2]
                          split
                          · rw [substitutePlaceholdersTree.eq_2]
                            have hR1 : substitutePlaceholdersTreeOp args (.roll d.toNat) = .roll d.toNat := rfl
                            rw [hR1, ih (sizeOf r2) hR2Lt r2 (Nat.le_refl _) hR2]
                          · rw [foldPushRollPick_cons_nonBigint (.opcode "OP_ROLL") _ (fun _ he => by cases he),
                                foldPushRollPick_cons_nonBigint (.opcode "OP_ROLL") _ (fun _ he => by cases he),
                                foldPushRollPickOp_nonIf (.opcode "OP_ROLL") (fun _ _ he => by cases he),
                                substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2, hP1, hP2,
                                ih (sizeOf r2) hR2Lt r2 (Nat.le_refl _) hR2]
                        · by_cases hP : c = "OP_PICK"
                          · subst hP
                            have hR2 : noPlaceholderBeforeRollPick r2 = true :=
                              noPH_rest_nonIf (.opcode "OP_PICK") r2 (fun _ _ he => by cases he) (fun _ _ he => by cases he) hRest0
                            rw [substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2]
                            have hP1 : substitutePlaceholdersTreeOp args (.push (.bigint d)) = .push (.bigint d) := rfl
                            have hP2 : substitutePlaceholdersTreeOp args (.opcode "OP_PICK") = .opcode "OP_PICK" := rfl
                            rw [hP1, hP2, foldPushRollPick.eq_3, foldPushRollPick.eq_3]
                            split
                            · rw [substitutePlaceholdersTree.eq_2]
                              have hR1 : substitutePlaceholdersTreeOp args (.pick d.toNat) = .pick d.toNat := rfl
                              rw [hR1, ih (sizeOf r2) hR2Lt r2 (Nat.le_refl _) hR2]
                            · rw [foldPushRollPick_cons_nonBigint (.opcode "OP_PICK") _ (fun _ he => by cases he),
                                  foldPushRollPick_cons_nonBigint (.opcode "OP_PICK") _ (fun _ he => by cases he),
                                  foldPushRollPickOp_nonIf (.opcode "OP_PICK") (fun _ _ he => by cases he),
                                  substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2, hP1, hP2,
                                  ih (sizeOf r2) hR2Lt r2 (Nat.le_refl _) hR2]
                          · have hNeR : StackOp.opcode c ≠ .opcode "OP_ROLL" := fun he => by injection he with hc; exact hR hc
                            have hNeP : StackOp.opcode c ≠ .opcode "OP_PICK" := fun he => by injection he with hc; exact hP hc
                            rw [substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2]
                            have hP1 : substitutePlaceholdersTreeOp args (.push (.bigint d)) = .push (.bigint d) := rfl
                            have hP2 : substitutePlaceholdersTreeOp args (.opcode c) = .opcode c := rfl
                            rw [hP1, hP2, foldPushRollPick_cons_notRP _ _ _ hNeR hNeP,
                                foldPushRollPick_cons_notRP _ _ _ hNeR hNeP]
                            have hF1 : foldPushRollPickOp (.push (.bigint d)) = .push (.bigint d) := by simp [foldPushRollPickOp]
                            rw [hF1, substitutePlaceholdersTree.eq_2, hP1]
                            have hRec := ih (sizeOf (.opcode c :: r2)) hRestLt (.opcode c :: r2) (Nat.le_refl _) hRest0
                            rw [substitutePlaceholdersTree.eq_2, hP2] at hRec
                            exact congrArg (.push (.bigint d) :: ·) hRec
                      · have hNeR : op2 ≠ .opcode "OP_ROLL" := fun hc => hIsOpc ⟨"OP_ROLL", hc⟩
                        have hNeP : op2 ≠ .opcode "OP_PICK" := fun hc => hIsOpc ⟨"OP_PICK", hc⟩
                        have hSubstR := substTreeOp_ne_opcode args op2 "OP_ROLL" hNeR
                        have hSubstP := substTreeOp_ne_opcode args op2 "OP_PICK" hNeP
                        rw [substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2]
                        have hP1 : substitutePlaceholdersTreeOp args (.push (.bigint d)) = .push (.bigint d) := rfl
                        rw [hP1, foldPushRollPick_cons_notRP _ _ _ hSubstR hSubstP,
                            foldPushRollPick_cons_notRP _ _ _ hNeR hNeP]
                        have hF1 : foldPushRollPickOp (.push (.bigint d)) = .push (.bigint d) := by simp [foldPushRollPickOp]
                        rw [hF1, substitutePlaceholdersTree.eq_2, hP1]
                        have hRec := ih (sizeOf (op2 :: r2)) hRestLt (op2 :: r2) (Nat.le_refl _) hRest0
                        rw [substitutePlaceholdersTree.eq_2] at hRec
                        exact congrArg (.push (.bigint d) :: ·) hRec
              | bool b =>
                  rw [substitutePlaceholdersTree.eq_2]
                  have hP1 : substitutePlaceholdersTreeOp args (.push (.bool b)) = .push (.bool b) := rfl
                  rw [hP1, foldPushRollPick_cons_nonBigint _ _ (fun _ he => by cases he),
                      foldPushRollPick_cons_nonBigint _ _ (fun _ he => by cases he)]
                  have hF1 : foldPushRollPickOp (.push (.bool b)) = .push (.bool b) := by simp [foldPushRollPickOp]
                  rw [hF1, substitutePlaceholdersTree.eq_2, hP1]
                  exact congrArg (.push (.bool b) :: ·) (ih (sizeOf rest) hRestLt rest (Nat.le_refl _) hRest0)
              | bytes bs =>
                  rw [substitutePlaceholdersTree.eq_2]
                  have hP1 : substitutePlaceholdersTreeOp args (.push (.bytes bs)) = .push (.bytes bs) := rfl
                  rw [hP1, foldPushRollPick_cons_nonBigint _ _ (fun _ he => by cases he),
                      foldPushRollPick_cons_nonBigint _ _ (fun _ he => by cases he)]
                  have hF1 : foldPushRollPickOp (.push (.bytes bs)) = .push (.bytes bs) := by simp [foldPushRollPickOp]
                  rw [hF1, substitutePlaceholdersTree.eq_2, hP1]
                  exact congrArg (.push (.bytes bs) :: ·) (ih (sizeOf rest) hRestLt rest (Nat.le_refl _) hRest0)
          | ifOp thn els =>
              rw [substitutePlaceholdersTree.eq_2,
                  foldPushRollPick_cons_nonBigint _ _ (fun _ h1 => by rw [substTreeOp_ifOp] at h1; cases h1),
                  foldPushRollPick_cons_nonBigint _ _ (fun _ h1 => by cases h1),
                  substitutePlaceholdersTree.eq_2]
              have hThnLt : sizeOf thn < sz := by simp at hSz; omega
              cases els with
              | none =>
                  rw [noPlaceholderBeforeRollPick.eq_4, Bool.and_eq_true] at h
                  have hNone : substitutePlaceholdersTreeOp args (.ifOp thn none) =
                      .ifOp (substitutePlaceholdersTree args thn) none := by rw [substTreeOp_ifOp]
                  have hNone2 : substitutePlaceholdersTreeOp args (.ifOp (foldPushRollPick thn) none) =
                      .ifOp (substitutePlaceholdersTree args (foldPushRollPick thn)) none := by rw [substTreeOp_ifOp]
                  rw [hNone, foldPushRollPickOp.eq_1, foldPushRollPickOp.eq_1, hNone2,
                      ih (sizeOf thn) hThnLt thn (Nat.le_refl _) h.1,
                      ih (sizeOf rest) hRestLt rest (Nat.le_refl _) h.2]
              | some eb =>
                  have hEbLt : sizeOf eb < sz := by simp at hSz; omega
                  rw [noPlaceholderBeforeRollPick.eq_5, Bool.and_eq_true, Bool.and_eq_true] at h
                  have hSome : substitutePlaceholdersTreeOp args (.ifOp thn (some eb)) =
                      .ifOp (substitutePlaceholdersTree args thn) (some (substitutePlaceholdersTree args eb)) := by rw [substTreeOp_ifOp]
                  have hSome2 : substitutePlaceholdersTreeOp args (.ifOp (foldPushRollPick thn) (some (foldPushRollPick eb))) =
                      .ifOp (substitutePlaceholdersTree args (foldPushRollPick thn)) (some (substitutePlaceholdersTree args (foldPushRollPick eb))) := by rw [substTreeOp_ifOp]
                  rw [hSome, foldPushRollPickOp.eq_2, foldPushRollPickOp.eq_2, hSome2,
                      ih (sizeOf thn) hThnLt thn (Nat.le_refl _) h.1.1,
                      ih (sizeOf eb) hEbLt eb (Nat.le_refl _) h.1.2,
                      ih (sizeOf rest) hRestLt rest (Nat.le_refl _) h.2]
          | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
            | opcode _ | pushCodesepIndex | rawBytes _ =>
              have hRest0 : noPlaceholderBeforeRollPick rest = true :=
                noPH_rest_nonIf _ rest (fun _ _ he => by cases he) (fun _ _ he => by cases he) h
              rw [substitutePlaceholdersTree.eq_2,
                  substTreeOp_nonPhIf args _ (fun _ _ he => by cases he) (fun _ _ he => by cases he),
                  foldPushRollPick_cons_nonBigint _ _ (fun _ he => by cases he),
                  foldPushRollPick_cons_nonBigint _ _ (fun _ he => by cases he),
                  foldPushRollPickOp_nonIf _ (fun _ _ he => by cases he),
                  substitutePlaceholdersTree.eq_2,
                  substTreeOp_nonPhIf args _ (fun _ _ he => by cases he) (fun _ _ he => by cases he)]
              exact congrArg (_ :: ·) (ih (sizeOf rest) hRestLt rest (Nat.le_refl _) hRest0)
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

/-! ### Parametric Emittability & `CanonTag` Checker -/

mutual

theorem compEmittableOpExt_subst (args : Nat → PushVal)
    (hArgs : ∀ i, compEmittablePushValExt (args i) = true) :
    (op : StackOp) → compEmittableOpExt op = true →
    compEmittableOpExt (substitutePlaceholdersTreeOp args op) = true
  | .placeholder i _, _ => by simpa [substitutePlaceholdersTreeOp, compEmittableOpExt] using hArgs i
  | .ifOp thn none, h => compEmittableOpsExt_subst args hArgs thn h
  | .ifOp thn (some []), h => compEmittableOpsExt_subst args hArgs thn h
  | .ifOp thn (some (e :: es)), h => by
      simp only [compEmittableOpExt, Bool.and_eq_true] at h
      simp only [substitutePlaceholdersTreeOp, substitutePlaceholdersTree, compEmittableOpExt, Bool.and_eq_true]
      exact ⟨compEmittableOpsExt_subst args hArgs thn h.1, compEmittableOpsExt_subst args hArgs (e :: es) h.2⟩
  | .push _, h | .dup, h | .swap, h | .roll _, h | .pick _, h | .pickStruct _, h
    | .drop, h | .nip, h | .over, h | .rot, h | .tuck, h
    | .opcode _, h | .pushCodesepIndex, h | .rawBytes _, h => h

theorem compEmittableOpsExt_subst (args : Nat → PushVal)
    (hArgs : ∀ i, compEmittablePushValExt (args i) = true) :
    (ops : List StackOp) → compEmittableOpsExt ops = true →
    compEmittableOpsExt (substitutePlaceholdersTree args ops) = true
  | [], _ => rfl
  | op :: r, h => by
      simp only [compEmittableOpsExt, Bool.and_eq_true] at h
      simp only [substitutePlaceholdersTree, compEmittableOpsExt, Bool.and_eq_true]
      exact ⟨compEmittableOpExt_subst args hArgs op h.1, compEmittableOpsExt_subst args hArgs r h.2⟩

end

/-- Extract the exact `CanonTag` assigned by `EmitParseExt.checkCanonOp` to `.push pv`. -/
def pushValCanonTag? (pv : PushVal) : Option CanonTag :=
  match checkCanonOp (.push pv) [] [] with
  | some ([t], []) => some t
  | _ => none

theorem checkCanonOp_push_eq_of_tag {pv : PushVal} {t : CanonTag}
    (hTag : pushValCanonTag? pv = some t) (tags altTags : List CanonTag) :
    checkCanonOp (.push pv) tags altTags = some (t :: tags, altTags) := by
  unfold pushValCanonTag? at hTag
  cases hC : checkCanonOp (.push pv) [] [] with
  | none => simp [hC] at hTag
  | some p =>
      rcases p with ⟨ts0, alts0⟩
      cases ts0 with
      | nil => simp [hC] at hTag
      | cons t0 rs0 =>
          cases rs0 with
          | cons _ _ => simp [hC] at hTag
          | nil =>
              cases alts0 with
              | cons _ _ => simp [hC] at hTag
              | nil =>
                  simp only [hC, Option.some.injEq] at hTag; subst hTag
                  cases pv with
                  | bool _ =>
                      unfold checkCanonOp at hC ⊢
                      simp only [Option.some.injEq, Prod.mk.injEq, List.cons.injEq] at hC
                      rcases hC with ⟨⟨rfl, _⟩, _⟩; rfl
                  | bigint i =>
                      unfold checkCanonOp at hC ⊢
                      split at hC
                      · rename_i hS; simp only [hS, ↓reduceIte]; simp only [Option.some.injEq, Prod.mk.injEq, List.cons.injEq] at hC; rcases hC with ⟨⟨rfl, _⟩, _⟩; rfl
                      · rename_i hS; simp only [hS, ↓reduceIte]
                        split at hC
                        · rename_i hL; simp only [hL, ↓reduceIte]; simp only [Option.some.injEq, Prod.mk.injEq, List.cons.injEq] at hC; rcases hC with ⟨⟨rfl, _⟩, _⟩; rfl
                        · cases hC
                  | bytes bs =>
                      unfold checkCanonOp at hC ⊢
                      split at hC
                      · rename_i h0; simp only [h0, ↓reduceIte]; simp only [Option.some.injEq, Prod.mk.injEq, List.cons.injEq] at hC; rcases hC with ⟨⟨rfl, _⟩, _⟩; rfl
                      · rename_i h0; simp only [h0, ↓reduceIte]
                        split at hC
                        · rename_i h1; simp only [h1, ↓reduceIte]
                          dsimp only at hC
                          split at hC
                          · rename_i hB; simp only [hB, ↓reduceIte]; simp only [Option.some.injEq, Prod.mk.injEq, List.cons.injEq] at hC; rcases hC with ⟨⟨rfl, _⟩, _⟩; rfl
                          · rename_i hB; simp only [hB, ↓reduceIte]; simp only [Option.some.injEq, Prod.mk.injEq, List.cons.injEq] at hC; rcases hC with ⟨⟨rfl, _⟩, _⟩; rfl
                        · rename_i h1; simp only [h1, ↓reduceIte]; simp only [Option.some.injEq, Prod.mk.injEq, List.cons.injEq] at hC; rcases hC with ⟨⟨rfl, _⟩, _⟩; rfl

-- Parametric version of `EmitParseExt.checkCanonOp` where `.placeholder idx _` pushes
-- `ctorTag idx` instead of `.exact`.
mutual

def checkCanonOpParam (ctorTag : Nat → CanonTag) (op : StackOp) (tags altTags : List CanonTag) :
    Option (List CanonTag × List CanonTag) :=
  match op with
  | .placeholder idx _ => some (ctorTag idx :: tags, altTags)
  | .ifOp thn els =>
      match tags with
      | [] => none
      | _ :: rest =>
          match checkCanonOpsParam ctorTag thn rest altTags with
          | none => none
          | some (tThn, aThn) =>
              match els with
              | none =>
                  match joinCanonTags tThn rest, joinCanonTags aThn altTags with
                  | some tOut, some aOut => some (tOut, aOut)
                  | _, _ => none
              | some [] =>
                  match joinCanonTags tThn rest, joinCanonTags aThn altTags with
                  | some tOut, some aOut => some (tOut, aOut)
                  | _, _ => none
              | some (e0 :: es) =>
                  match checkCanonOpsParam ctorTag (e0 :: es) rest altTags with
                  | none => none
                  | some (tEls, aEls) =>
                      match joinCanonTags tThn tEls, joinCanonTags aThn aEls with
                      | some tOut, some aOut => some (tOut, aOut)
                      | _, _ => none
  | other => checkCanonOp other tags altTags
termination_by sizeOf op

def checkCanonOpsParam (ctorTag : Nat → CanonTag) :
    List StackOp → List CanonTag → List CanonTag → Option (List CanonTag × List CanonTag)
  | [], tags, altTags => some (tags, altTags)
  | op :: rest, tags, altTags =>
      match checkCanonOpParam ctorTag op tags altTags with
      | none => none
      | some (tags', altTags') => checkCanonOpsParam ctorTag rest tags' altTags'
termination_by ops _ _ => sizeOf ops

end

mutual

theorem checkCanonOp_subst_eq_param (ctorTag : Nat → CanonTag) (args : Nat → PushVal)
    (hTag : ∀ i, pushValCanonTag? (args i) = some (ctorTag i)) :
    (op : StackOp) → (tags altTags : List CanonTag) →
    checkCanonOp (substitutePlaceholdersTreeOp args op) tags altTags =
      checkCanonOpParam ctorTag op tags altTags
  | .placeholder idx nm, tags, altTags => by
      simp only [substitutePlaceholdersTreeOp, checkCanonOpParam]
      exact checkCanonOp_push_eq_of_tag (hTag idx) tags altTags
  | .ifOp thn els, tags, altTags => by
      rw [substTreeOp_ifOp]
      unfold checkCanonOp checkCanonOpParam
      cases tags with
      | nil => rfl
      | cons t0 rest =>
          dsimp only
          rw [checkCanonOps_subst_eq_param ctorTag args hTag thn rest altTags]
          cases checkCanonOpsParam ctorTag thn rest altTags with
          | none => rfl
          | some pThn =>
              cases els with
              | none => rfl
              | some eb =>
                  cases eb with
                  | nil => rfl
                  | cons e0 es =>
                      dsimp only [substitutePlaceholdersTree]
                      have hRec := checkCanonOps_subst_eq_param ctorTag args hTag (e0 :: es) rest altTags
                      simp only [substitutePlaceholdersTree] at hRec
                      rw [hRec]; rfl
  | .push _, _, _ | .dup, _, _ | .swap, _, _ | .roll _, _, _ | .pick _, _, _ | .pickStruct _, _, _
    | .drop, _, _ | .nip, _, _ | .over, _, _ | .rot, _, _ | .tuck, _, _
    | .opcode _, _, _ | .pushCodesepIndex, _, _ | .rawBytes _, _, _ => by
      simp only [substitutePlaceholdersTreeOp, checkCanonOpParam]

theorem checkCanonOps_subst_eq_param (ctorTag : Nat → CanonTag) (args : Nat → PushVal)
    (hTag : ∀ i, pushValCanonTag? (args i) = some (ctorTag i)) :
    (ops : List StackOp) → (tags altTags : List CanonTag) →
    checkCanonOps (substitutePlaceholdersTree args ops) tags altTags =
      checkCanonOpsParam ctorTag ops tags altTags
  | [], _, _ => by simp [substitutePlaceholdersTree, checkCanonOps, checkCanonOpsParam]
  | op :: rest, tags, altTags => by
      simp only [substitutePlaceholdersTree, checkCanonOps, checkCanonOpsParam]
      rw [checkCanonOp_subst_eq_param ctorTag args hTag op tags altTags]
      cases checkCanonOpParam ctorTag op tags altTags with
      | none => rfl
      | some st' => exact checkCanonOps_subst_eq_param ctorTag args hTag rest st'.1 st'.2

end

/-- **Universal Parametric Spliced Emit/Parse/Run Equivalence (`runParsedBytes_splice_accepts_eq`):**
For ANY `finalOps` with `compEmittableOpsExt finalOps = true`, `noPlaceholderBeforeRollPick finalOps = true`,
and ANY `args : Nat → PushVal` with `compEmittablePushValExt (args i) = true` and `pushValCanonTag? (args i) = some (ctorTag i)`
such that `(checkCanonOpsParam ctorTag (foldPushRollPick finalOps) (List.replicate nParams .exact) []).isSome = true`:
executing the SDK-spliced deployed bytes `spliceConstructorSlots (opsToTemplatePartsTree finalOps) args`
has **exact `scriptAccepts` agreement** with `runOps (substitutePlaceholdersTree args finalOps)`! -/
theorem runParsedBytes_splice_accepts_eq
    (ctorTag : Nat → CanonTag) (args : Nat → PushVal)
    (finalOps : List StackOp) (nParams : Nat) (s : StackState)
    (hEmit : compEmittableOpsExt (foldPushRollPick finalOps) = true)
    (hNoRP : noPlaceholderBeforeRollPick finalOps = true)
    (hArgsEmit : ∀ i, compEmittablePushValExt (args i) = true)
    (hArgsTag : ∀ i, pushValCanonTag? (args i) = some (ctorTag i))
    (hCanon : (checkCanonOpsParam ctorTag (foldPushRollPick finalOps) (List.replicate nParams .exact) []).isSome = true)
    (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) args).toArray
    scriptAccepts (Pipeline.Soundness.runParsedBytes deployedBytes s) =
    scriptAccepts (runOps (substitutePlaceholdersTree args finalOps) s) := by
  dsimp only
  have hBytesEq : ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) args).toArray =
      Emit.emitOpsFast (substitutePlaceholdersTree args finalOps) := by
    rw [spliceConstructorSlots_tree_eq_directEmitFast]
    apply ByteArray.ext
    simp [Parse.ByteArray.toList_eq_data_toList]
  rw [hBytesEq]
  have hSubFold := foldPushRollPick_subst_comm args finalOps hNoRP
  have hEmitSub : compEmittableOpsExt (foldPushRollPick (substitutePlaceholdersTree args finalOps)) = true := by
    rw [hSubFold]
    exact compEmittableOpsExt_subst args hArgsEmit (foldPushRollPick finalOps) hEmit
  have hCanonSub : checkCanonMethod (foldPushRollPick (substitutePlaceholdersTree args finalOps)) nParams = true := by
    rw [hSubFold]
    unfold checkCanonMethod
    rw [checkCanonOps_subst_eq_param ctorTag args hArgsTag]
    simp [hCanon]
  rw [← emitOpsFast_foldPushRollPick (substitutePlaceholdersTree args finalOps)]
  unfold Pipeline.Soundness.runParsedBytes
  rw [parseScript_emitOpsFast_of_compEmittableExt _ hEmitSub]
  rw [← runOps_foldPushRollPick (substitutePlaceholdersTree args finalOps) s]
  have hAcc := runOps_canonOpsExt_accepts_eq_of_checkCanonMethod
    (foldPushRollPick (substitutePlaceholdersTree args finalOps)) nParams hCanonSub s hLen hAlt
  -- `scriptAccepts` agrees identically with `stackTopTruthy` on every `EvalResult StackState`
  have hEqAcc : ∀ r : EvalResult StackState,
      scriptAccepts r = (match r with | .ok s' => (match s'.stack with | [] => false | v :: _ => asBool? v == some true) | .error _ => false) := by
    intro r; cases r with
    | error _ => rfl
    | ok st =>
        unfold scriptAccepts Stack.Eval.topTruthy
        cases hS : st.stack with
        | nil => simp [hS]
        | cons v _ =>
            cases hB : asBool? v with
            | none => simp [hS, hB]
            | some b => cases b <;> simp [hS, hB]
  simpa [hEqAcc] using hAcc

#audit_axioms peepholePostFold_subst_runOps_eq
#audit_axioms peepholeMethodOps_subst_runOps_eq_of_paramOK
#audit_axioms runParsedBytes_splice_accepts_eq

end ParametricPeephole
end CompSim
end RunarVerification.Stack

