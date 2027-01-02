import RunarVerification.Stack.CompSim.PeepholeType

/-!
# Compositional Simulation — Recursive Peephole Soundness for Arbitrary Nested `.ifOp`

Wave 1b extension of `CompSim.PeepholeType`: lifts universal peephole soundness
from flat `noIfOp` sequences to arbitrary nested `.ifOp thn els` trees across all
four peephole passes (`peepholePassAll`, `peepholePostFold`, `peepholeChainFold`,
`peepholeRollPickFold`).

Key structural insight: NONE of the 25 flat peephole rules in `Stack/Peephole/Defs.lean`
ever match `.ifOp` in any pattern position. Therefore every flat pass distributes
strictly across `.ifOp` barriers:
  `f (pre ++ .ifOp thn els :: rest) = f pre ++ .ifOp thn els :: f rest`.
Combined with recursive branch descent (`preprocessIfOps`, `postFoldList`,
`chainFoldListTRgo`, `rollPickListTRgo`) and a recursive abstract stack typechecker
`checkStackTypesIf`, this discharges the full 4-phase peephole pipeline on every
branching contract universally over all symbolic inputs — with zero edits to
`Stack/Peephole/*.lean`, zero `sorry`, zero `native_decide`, and zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF.Eval
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Peephole

/-! ## Universal Barrier-Splitting Lemmas for All 25 Flat Peephole Rules -/


private theorem applyDropAfterPush_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyDropAfterPush (pre ++ .ifOp thn els :: rest) =
      applyDropAfterPush pre ++ .ifOp thn els :: applyDropAfterPush rest := by
  induction pre using applyDropAfterPush.induct with
  | case1 => rfl
  | case2 v r ih => simp only [List.cons_append, applyDropAfterPush]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDropAfterPush.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro v s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot v r2 h1 (by rw [h2.1])),
          applyDropAfterPush.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDupDrop_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyDupDrop (pre ++ .ifOp thn els :: rest) =
      applyDupDrop pre ++ .ifOp thn els :: applyDupDrop rest := by
  induction pre using applyDupDrop.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDupDrop]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDupDrop.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyDupDrop.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleSwap_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyDoubleSwap (pre ++ .ifOp thn els :: rest) =
      applyDoubleSwap pre ++ .ifOp thn els :: applyDoubleSwap rest := by
  induction pre using applyDoubleSwap.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleSwap]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleSwap.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleSwap.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyEqualVerifyFuse_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyEqualVerifyFuse (pre ++ .ifOp thn els :: rest) =
      applyEqualVerifyFuse pre ++ .ifOp thn els :: applyEqualVerifyFuse rest := by
  induction pre using applyEqualVerifyFuse.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyEqualVerifyFuse]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyEqualVerifyFuse.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyEqualVerifyFuse.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyCheckSigVerifyFuse_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyCheckSigVerifyFuse (pre ++ .ifOp thn els :: rest) =
      applyCheckSigVerifyFuse pre ++ .ifOp thn els :: applyCheckSigVerifyFuse rest := by
  induction pre using applyCheckSigVerifyFuse.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyCheckSigVerifyFuse]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyCheckSigVerifyFuse.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyCheckSigVerifyFuse.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyNumEqualVerifyFuse_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyNumEqualVerifyFuse (pre ++ .ifOp thn els :: rest) =
      applyNumEqualVerifyFuse pre ++ .ifOp thn els :: applyNumEqualVerifyFuse rest := by
  induction pre using applyNumEqualVerifyFuse.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyNumEqualVerifyFuse]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyNumEqualVerifyFuse.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyNumEqualVerifyFuse.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleNot_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyDoubleNot (pre ++ .ifOp thn els :: rest) =
      applyDoubleNot pre ++ .ifOp thn els :: applyDoubleNot rest := by
  induction pre using applyDoubleNot.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleNot]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleNot.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleNot.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleNegate_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyDoubleNegate (pre ++ .ifOp thn els :: rest) =
      applyDoubleNegate pre ++ .ifOp thn els :: applyDoubleNegate rest := by
  induction pre using applyDoubleNegate.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleNegate]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleNegate.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleNegate.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyAddZero_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyAddZero (pre ++ .ifOp thn els :: rest) =
      applyAddZero pre ++ .ifOp thn els :: applyAddZero rest := by
  induction pre using applyAddZero.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyAddZero]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyAddZero.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyAddZero.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyOneAdd_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyOneAdd (pre ++ .ifOp thn els :: rest) =
      applyOneAdd pre ++ .ifOp thn els :: applyOneAdd rest := by
  induction pre using applyOneAdd.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyOneAdd]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyOneAdd.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyOneAdd.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushOneAdd_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyPushOneAdd (pre ++ .ifOp thn els :: rest) =
      applyPushOneAdd pre ++ .ifOp thn els :: applyPushOneAdd rest := by
  induction pre using applyPushOneAdd.induct with
  | case1 => rfl
  | case2 a r ih => simp only [List.cons_append, applyPushOneAdd]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushOneAdd.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro a s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot a r2 h1 (by rw [h2.1])),
          applyPushOneAdd.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushOneSub_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyPushOneSub (pre ++ .ifOp thn els :: rest) =
      applyPushOneSub pre ++ .ifOp thn els :: applyPushOneSub rest := by
  induction pre using applyPushOneSub.induct with
  | case1 => rfl
  | case2 a r ih => simp only [List.cons_append, applyPushOneSub]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushOneSub.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro a s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot a r2 h1 (by rw [h2.1])),
          applyPushOneSub.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applySubZero_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applySubZero (pre ++ .ifOp thn els :: rest) =
      applySubZero pre ++ .ifOp thn els :: applySubZero rest := by
  induction pre using applySubZero.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applySubZero]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applySubZero.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applySubZero.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleSha256_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyDoubleSha256 (pre ++ .ifOp thn els :: rest) =
      applyDoubleSha256 pre ++ .ifOp thn els :: applyDoubleSha256 rest := by
  induction pre using applyDoubleSha256.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleSha256]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleSha256.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleSha256.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyOneSub_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyOneSub (pre ++ .ifOp thn els :: rest) =
      applyOneSub pre ++ .ifOp thn els :: applyOneSub rest := by
  induction pre using applyOneSub.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyOneSub]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyOneSub.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyOneSub.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleOver_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyDoubleOver (pre ++ .ifOp thn els :: rest) =
      applyDoubleOver pre ++ .ifOp thn els :: applyDoubleOver rest := by
  induction pre using applyDoubleOver.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleOver]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleOver.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleOver.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyDoubleDrop_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyDoubleDrop (pre ++ .ifOp thn els :: rest) =
      applyDoubleDrop pre ++ .ifOp thn els :: applyDoubleDrop rest := by
  induction pre using applyDoubleDrop.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyDoubleDrop]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyDoubleDrop.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyDoubleDrop.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyCheckMultiSigVerifyFuse_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyCheckMultiSigVerifyFuse (pre ++ .ifOp thn els :: rest) =
      applyCheckMultiSigVerifyFuse pre ++ .ifOp thn els :: applyCheckMultiSigVerifyFuse rest := by
  induction pre using applyCheckMultiSigVerifyFuse.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyCheckMultiSigVerifyFuse]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyCheckMultiSigVerifyFuse.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyCheckMultiSigVerifyFuse.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyZeroNumEqual_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyZeroNumEqual (pre ++ .ifOp thn els :: rest) =
      applyZeroNumEqual pre ++ .ifOp thn els :: applyZeroNumEqual rest := by
  induction pre using applyZeroNumEqual.induct with
  | case1 => rfl
  | case2 r ih =>
      simp only [List.cons_append, applyZeroNumEqual]
      exact congrArg _ (congrArg _ (congrArg _ ih))
  | case3 r hNotV ih =>
      simp only [List.cons_append]
      rw [applyZeroNumEqual.eq_3 (r ++ .ifOp thn els :: rest) (by
            intro s h
            cases r with
            | nil => cases h
            | cons op3 r3 =>
                simp only [List.cons_append, List.cons.injEq] at h
                exact hNotV r3 (by rw [h.1])),
          applyZeroNumEqual.eq_3 r hNotV, List.cons_append]
      exact congrArg _ ih
  | case4 op r hNot1 hNot2 ih =>
      simp only [List.cons_append]
      rw [applyZeroNumEqual.eq_4 op (r ++ .ifOp thn els :: rest)
            (by intro s h1 h2
                cases r with
                | nil => cases h2
                | cons op2 r2 =>
                    simp only [List.cons_append, List.cons.injEq] at h2
                    cases r2 with
                    | nil => cases h2.2
                    | cons op3 r3 =>
                        simp only [List.cons_append, List.cons.injEq] at h2
                        exact hNot1 r3 h1 (by rw [h2.1, h2.2.1]))
            (by intro s h1 h2
                cases r with
                | nil => cases h2
                | cons op2 r2 =>
                    simp only [List.cons_append, List.cons.injEq] at h2
                    exact hNot2 r2 h1 (by rw [h2.1])),
          applyZeroNumEqual.eq_4 op r hNot1 hNot2, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushPushAdd_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyPushPushAdd (pre ++ .ifOp thn els :: rest) =
      applyPushPushAdd pre ++ .ifOp thn els :: applyPushPushAdd rest := by
  induction pre using applyPushPushAdd.induct with
  | case1 => rfl
  | case2 a b r ih => simp only [List.cons_append, applyPushPushAdd]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushPushAdd.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro a b s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                cases r2 with
                | nil => cases h2.2
                | cons op3 r3 =>
                    simp only [List.cons_append, List.cons.injEq] at h2
                    exact hNot a b r3 h1 (by rw [h2.1, h2.2.1])),
          applyPushPushAdd.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushPushSub_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyPushPushSub (pre ++ .ifOp thn els :: rest) =
      applyPushPushSub pre ++ .ifOp thn els :: applyPushPushSub rest := by
  induction pre using applyPushPushSub.induct with
  | case1 => rfl
  | case2 a b r ih => simp only [List.cons_append, applyPushPushSub]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushPushSub.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro a b s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                cases r2 with
                | nil => cases h2.2
                | cons op3 r3 =>
                    simp only [List.cons_append, List.cons.injEq] at h2
                    exact hNot a b r3 h1 (by rw [h2.1, h2.2.1])),
          applyPushPushSub.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushPushMul_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyPushPushMul (pre ++ .ifOp thn els :: rest) =
      applyPushPushMul pre ++ .ifOp thn els :: applyPushPushMul rest := by
  induction pre using applyPushPushMul.induct with
  | case1 => rfl
  | case2 a b r ih => simp only [List.cons_append, applyPushPushMul]; exact congrArg _ ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushPushMul.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro a b s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                cases r2 with
                | nil => cases h2.2
                | cons op3 r3 =>
                    simp only [List.cons_append, List.cons.injEq] at h2
                    exact hNot a b r3 h1 (by rw [h2.1, h2.2.1])),
          applyPushPushMul.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushAddPushAdd_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyPushAddPushAdd (pre ++ .ifOp thn els :: rest) =
      applyPushAddPushAdd pre ++ .ifOp thn els :: applyPushAddPushAdd rest := by
  induction pre using applyPushAddPushAdd.induct with
  | case1 => rfl
  | case2 a b r ih => simp only [List.cons_append, applyPushAddPushAdd]; exact congrArg _ (congrArg _ ih)
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushAddPushAdd.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro a b s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                cases r2 with
                | nil => cases h2.2
                | cons op3 r3 =>
                    simp only [List.cons_append, List.cons.injEq] at h2
                    cases r3 with
                    | nil => cases h2.2.2
                    | cons op4 r4 =>
                        simp only [List.cons_append, List.cons.injEq] at h2
                        exact hNot a b r4 h1 (by rw [h2.1, h2.2.1, h2.2.2.1])),
          applyPushAddPushAdd.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyPushAddPushSub_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyPushAddPushSub (pre ++ .ifOp thn els :: rest) =
      applyPushAddPushSub pre ++ .ifOp thn els :: applyPushAddPushSub rest := by
  induction pre using applyPushAddPushSub.induct with
  | case1 => rfl
  | case2 a b r ih => simp only [List.cons_append, applyPushAddPushSub]; exact congrArg _ (congrArg _ ih)
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyPushAddPushSub.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro a b s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                cases r2 with
                | nil => cases h2.2
                | cons op3 r3 =>
                    simp only [List.cons_append, List.cons.injEq] at h2
                    cases r3 with
                    | nil => cases h2.2.2
                    | cons op4 r4 =>
                        simp only [List.cons_append, List.cons.injEq] at h2
                        exact hNot a b r4 h1 (by rw [h2.1, h2.2.1, h2.2.2.1])),
          applyPushAddPushSub.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyRollPickFold_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyRollPickFold (pre ++ .ifOp thn els :: rest) =
      applyRollPickFold pre ++ .ifOp thn els :: applyRollPickFold rest := by
  induction pre with
  | nil => rfl
  | cons op r ih =>
      simp only [List.cons_append, applyRollPickFold, ih, List.append_assoc]

private theorem applyRot3Elim_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyRot3Elim (pre ++ .ifOp thn els :: rest) =
      applyRot3Elim pre ++ .ifOp thn els :: applyRot3Elim rest := by
  induction pre using applyRot3Elim.induct with
  | case1 => rfl
  | case2 r ih => simp only [List.cons_append, applyRot3Elim]; exact ih
  | case3 op r hNot ih =>
      simp only [List.cons_append]
      rw [applyRot3Elim.eq_3 op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                cases r2 with
                | nil => cases h2.2
                | cons op3 r3 =>
                    simp only [List.cons_append, List.cons.injEq] at h2
                    exact hNot r3 h1 (by rw [h2.1, h2.2.1])),
          applyRot3Elim.eq_3 op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih


private theorem applyGuardedDoubleNotAux_append_ifOp (prev : Bool) (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyGuardedDoubleNotAux prev (pre ++ .ifOp thn els :: rest) =
      applyGuardedDoubleNotAux prev pre ++ .ifOp thn els :: applyGuardedDoubleNot rest := by
  induction prev, pre using applyGuardedDoubleNotAux.induct with
  | case1 prev => rfl
  | case2 r ih =>
      simp only [List.cons_append, applyGuardedDoubleNotAux]
      exact ih
  | case3 prev r hF ih =>
      simp only [List.cons_append, applyGuardedDoubleNotAux, hF]
      exact congrArg (.opcode "OP_NOT" :: ·) ih
  | case4 prev op r hNot ih =>
      simp only [List.cons_append]
      rw [applyGuardedDoubleNotAux.eq_3 prev op (r ++ .ifOp thn els :: rest) (by
            intro s h1 h2
            cases r with
            | nil => cases h2
            | cons op2 r2 =>
                simp only [List.cons_append, List.cons.injEq] at h2
                exact hNot r2 h1 (by rw [h2.1])),
          applyGuardedDoubleNotAux.eq_3 prev op r hNot, List.cons_append]
      exact congrArg (op :: ·) ih

private theorem applyGuardedDoubleNot_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyGuardedDoubleNot (pre ++ .ifOp thn els :: rest) =
      applyGuardedDoubleNot pre ++ .ifOp thn els :: applyGuardedDoubleNot rest :=
  applyGuardedDoubleNotAux_append_ifOp false pre thn els rest


/-! ## Composed Flat-Pass Barrier-Splitting Theorems -/

theorem passAllInner15_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    passAllInner15 (pre ++ .ifOp thn els :: rest) =
      passAllInner15 pre ++ .ifOp thn els :: passAllInner15 rest := by
  simp only [passAllInner15_def, passStage4_def, passStage3_def, passStage2_def, passStage1_def]
  rw [applyDropAfterPush_append_ifOp, applyDupDrop_append_ifOp, applyDoubleSwap_append_ifOp,
      applyPushPushAdd_append_ifOp, applyPushPushSub_append_ifOp, applyPushPushMul_append_ifOp,
      applyOneAdd_append_ifOp, applyOneSub_append_ifOp, applyGuardedDoubleNot_append_ifOp,
      applyDoubleOver_append_ifOp, applyDoubleDrop_append_ifOp, applyDoubleSha256_append_ifOp,
      applyCheckMultiSigVerifyFuse_append_ifOp]

theorem peepholePassAllFlat_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    peepholePassAllFlat (pre ++ .ifOp thn els :: rest) =
      peepholePassAllFlat pre ++ .ifOp thn els :: peepholePassAllFlat rest := by
  rw [peepholePassAllFlat_eq_outer_inner, peepholePassAllFlat_eq_outer_inner, peepholePassAllFlat_eq_outer_inner]
  rw [passAllInner15_append_ifOp, applyZeroNumEqual_append_ifOp, applyNumEqualVerifyFuse_append_ifOp,
      applyCheckSigVerifyFuse_append_ifOp, applyEqualVerifyFuse_append_ifOp]

theorem postFoldFlat_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyPushOneSub (applyPushOneAdd (pre ++ .ifOp thn els :: rest)) =
      applyPushOneSub (applyPushOneAdd pre) ++ .ifOp thn els :: applyPushOneSub (applyPushOneAdd rest) := by
  rw [applyPushOneAdd_append_ifOp, applyPushOneSub_append_ifOp]

theorem chainFoldStep_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    applyPushAddPushSub (applyPushAddPushAdd (pre ++ .ifOp thn els :: rest)) =
      applyPushAddPushSub (applyPushAddPushAdd pre) ++ .ifOp thn els ::
        applyPushAddPushSub (applyPushAddPushAdd rest) := by
  rw [applyPushAddPushAdd_append_ifOp, applyPushAddPushSub_append_ifOp]

theorem rollPickFixpointFlat_append_ifOp (fuel : Nat) (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    rollPickFixpointFlat fuel (pre ++ .ifOp thn els :: rest) =
      rollPickFixpointFlat fuel pre ++ .ifOp thn els :: rollPickFixpointFlat fuel rest := by
  unfold rollPickFixpointFlat
  rw [applyRollPickFold_append_ifOp, applyRot3Elim_append_ifOp]

/-! ## Recursive Abstract Stack Typechecker with `.ifOp` (`checkStackTypesIf`) -/

private instance : LawfulBEq ValType where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

private theorem runOps_cons_ifOp_eq (thn : List StackOp) (els : Option (List StackOp))
    (rest : List StackOp) (s : StackState) :
    runOps (.ifOp thn els :: rest) s =
      match s.pop? with
      | none => .error (.unsupported "OP_IF: empty stack")
      | some (condVal, s') =>
          match asBool? condVal with
          | some true =>
              match runOps thn s' with
              | .error e => .error e
              | .ok s'' => runOps rest s''
          | some false =>
              match els with
              | none => runOps rest s'
              | some eOps =>
                  match runOps eOps s' with
                  | .error e => .error e
                  | .ok s'' => runOps rest s''
          | none => .error (.typeError "OP_IF: non-bool condition") := by
  conv => lhs; unfold runOps
  rfl

private theorem noIfOp_nil : noIfOp ([] : List StackOp) := trivial

private theorem noIfOp_cons_iff (op : StackOp) (rest : List StackOp) :
    noIfOp (op :: rest) ↔ (∀ t e, op ≠ .ifOp t e) ∧ noIfOp rest := by
  cases op with
  | ifOp t e =>
      simp only [noIfOp, false_iff, not_and]
      intro h; exact False.elim (h t e rfl)
  | _ =>
      simp only [noIfOp, iff_and_self]
      intro _ t e h; cases h

private theorem nat_strong_ind {P : Nat → Prop} (h : ∀ n, (∀ m < n, P m) → P n) : ∀ n, P n :=
  fun n => Nat.strongRecOn n h

abbrev StackAltMatch (s : StackState) (st : List ValType × List ValType) : Prop :=
  StackMatchesTypes s.stack st.1 ∧ StackMatchesTypes s.altstack st.2

private def checkNonIfOpTypeAlt (op : StackOp) (st : List ValType × List ValType) :
    Option (List ValType × List ValType) :=
  match op with
  | .opcode "OP_NOT" =>
      -- `OP_NOT` calls `asBool?` which accepts both `.vBool` and `.vBigint`
      -- (e.g. after `applyZeroNumEqual` rewrites `[push 0, OP_NUMEQUAL]` → `OP_NOT`).
      match st.1 with
      | .tBool :: rest | .tInt :: rest => some (.tBool :: rest, st.2)
      | _ => none
  | other => checkStackOpTypeAlt other st

private theorem checkNonIfOpTypeAlt_preserves
    (op : StackOp) (st st1 : List ValType × List ValType) (s sMid : StackState)
    (hMatch : StackAltMatch s st)
    (h1 : checkNonIfOpTypeAlt op st = some st1)
    (hStep : stepNonIf op s = .ok sMid) :
    StackAltMatch sMid st1 := by
  by_cases hNot : op = .opcode "OP_NOT"
  · subst hNot
    unfold checkNonIfOpTypeAlt at h1
    rcases st with ⟨ts, alt⟩
    cases ts with
    | nil => simp at h1
    | cons t0 tr =>
        cases t0 with
        | tBytes => simp at h1
        | tBool =>
            simp only [Option.some.injEq] at h1; subst h1
            cases s with | mk stk sAlt o p pre =>
            cases stk with
            | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
            | cons v0 sr =>
                cases v0 with
                | vBool b =>
                    simp [stepNonIf, runOpcode, StackState.pop?, asBool?, StackState.push] at hStep
                    subst hStep; exact ⟨⟨trivial, hMatch.1.2⟩, hMatch.2⟩
                | _ => exact False.elim hMatch.1.1
        | tInt =>
            simp only [Option.some.injEq] at h1; subst h1
            cases s with | mk stk sAlt o p pre =>
            cases stk with
            | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
            | cons v0 sr =>
                cases v0 with
                | vBigint i =>
                    simp [stepNonIf, runOpcode, StackState.pop?, asBool?, StackState.push] at hStep
                    subst hStep; exact ⟨⟨trivial, hMatch.1.2⟩, hMatch.2⟩
                | _ => exact False.elim hMatch.1.1
  · have hEq : checkNonIfOpTypeAlt op st = checkStackOpTypeAlt op st := by
      cases op with
      | opcode code =>
          by_cases hc : code = "OP_NOT"
          · subst hc; exact absurd rfl hNot
          · unfold checkNonIfOpTypeAlt; simp
      | _ => unfold checkNonIfOpTypeAlt; rfl
    rw [hEq] at h1
    exact (checkStackOpTypeAlt_sound op st st1 s hMatch h1).2.2.2.2 sMid hStep

mutual

/-- Recursive altstack-aware abstract stack typechecker supporting arbitrary nested `.ifOp` trees. -/
def checkStackOpTypeIf (op : StackOp) (st : List ValType × List ValType) :
    Option (List ValType × List ValType) :=
  match op with
  | .ifOp thn els =>
      match st.1 with
      | _ :: rest =>
          let stBody := (rest, st.2)
          match checkStackTypesIf thn stBody with
          | none => none
          | some stThn =>
              match els with
              | none => if stThn == stBody then some stThn else none
              | some eOps =>
                  match checkStackTypesIf eOps stBody with
                  | some stEls => if stThn == stEls then some stThn else none
                  | none => none
      | [] => none
  | other => checkNonIfOpTypeAlt other st
termination_by sizeOf op

def checkStackTypesIf : List StackOp → List ValType × List ValType → Option (List ValType × List ValType)
  | [], st => some st
  | .push (.bigint d) :: .opcode "OP_ROLL" :: rest, st =>
      if 0 ≤ d then
        match st.1[d.toNat]? with
        | some t => checkStackTypesIf rest (t :: st.1.eraseIdx d.toNat, st.2)
        | none => none
      else none
  | .push (.bigint d) :: .opcode "OP_PICK" :: rest, st =>
      if 0 ≤ d then
        match st.1[d.toNat]? with
        | some t => checkStackTypesIf rest (t :: st.1, st.2)
        | none => none
      else none
  | op :: rest, st =>
      match checkStackOpTypeIf op st with
      | some st' => checkStackTypesIf rest st'
      | none => none
termination_by ops _ => sizeOf ops

end

private theorem checkStackOpTypeIf_nonIf_preserves
    (op : StackOp) (st st1 : List ValType × List ValType) (s sMid : StackState)
    (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (hMatch : StackAltMatch s st)
    (h1 : checkStackOpTypeIf op st = some st1)
    (hStep : stepNonIf op s = .ok sMid) :
    StackAltMatch sMid st1 := by
  have hEq : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
    cases op with
    | ifOp t e => exact absurd rfl (hNotIf t e)
    | _ => unfold checkStackOpTypeIf; rfl
  rw [hEq] at h1
  exact checkNonIfOpTypeAlt_preserves op st st1 s sMid hMatch h1 hStep

/-- Soundness of `checkStackTypesIf`: preserves `StackAltMatch` across arbitrary nested `.ifOp`. -/
theorem checkStackTypesIf_preserves :
    ∀ (ops : List StackOp) (st st' : List ValType × List ValType) (s s' : StackState),
      StackAltMatch s st →
      checkStackTypesIf ops st = some st' →
      runOps ops s = .ok s' →
      StackAltMatch s' st' := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → ∀ st st' s s',
      StackAltMatch s st →
      checkStackTypesIf ops st = some st' →
      runOps ops s = .ok s' →
      StackAltMatch s' st' :=
    nat_strong_ind fun sz ih ops hSz st st' s s' hMatch hChk hRun => by
      cases ops with
      | nil =>
          simp only [checkStackTypesIf, Option.some.injEq] at hChk
          rw [Stack.Eval.runOps_nil, Except.ok.injEq] at hRun
          subst hChk; subst hRun; exact hMatch
      | cons op rest =>
          have hRestLt : sizeOf rest < sz := by
            have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
            omega
          by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
          · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
            have hRest2Lt : sizeOf rest2 < sz := by
              have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) := by
                simp_wf; omega
              omega
            rw [checkStackTypesIf.eq_2] at hChk
            by_cases h0 : 0 ≤ d
            · rw [if_pos h0] at hChk
              cases hGet : st.1[d.toNat]? with
              | none => rw [hGet] at hChk; cases hChk
              | some t =>
                  rw [hGet] at hChk
                  rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h)] at hRun
                  cases hS1 : stepNonIf (.push (.bigint d)) s with
                  | error _ => rw [hS1] at hRun; cases hRun
                  | ok s1 =>
                      rw [hS1] at hRun; dsimp only at hRun
                      rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ROLL") _ s1 (by intro _ _ h; cases h)] at hRun
                      cases hS2 : stepNonIf (.opcode "OP_ROLL") s1 with
                      | error _ => rw [hS2] at hRun; cases hRun
                      | ok s2 =>
                          rw [hS2] at hRun; dsimp only at hRun
                          have hMid := stepNonIf_push_roll_matches d h0 st t s hMatch hGet s1 hS1 s2 hS2
                          exact ih (sizeOf rest2) hRest2Lt rest2 (Nat.le_refl _) _ st' s2 s' hMid hChk hRun
            · rw [if_neg h0] at hChk; cases hChk
          · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
            · rcases hPick with ⟨d, rest2, rfl, rfl⟩
              have hRest2Lt : sizeOf rest2 < sz := by
                have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_PICK" :: rest2) := by
                  simp_wf; omega
                omega
              rw [checkStackTypesIf.eq_3] at hChk
              by_cases h0 : 0 ≤ d
              · rw [if_pos h0] at hChk
                cases hGet : st.1[d.toNat]? with
                | none => rw [hGet] at hChk; cases hChk
                | some t =>
                    rw [hGet] at hChk
                    rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h)] at hRun
                    cases hS1 : stepNonIf (.push (.bigint d)) s with
                    | error _ => rw [hS1] at hRun; cases hRun
                    | ok s1 =>
                        rw [hS1] at hRun; dsimp only at hRun
                        rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_PICK") _ s1 (by intro _ _ h; cases h)] at hRun
                        cases hS2 : stepNonIf (.opcode "OP_PICK") s1 with
                        | error _ => rw [hS2] at hRun; cases hRun
                        | ok s2 =>
                            rw [hS2] at hRun; dsimp only at hRun
                            have hMid := stepNonIf_push_pick_matches d h0 st t s hMatch hGet s1 hS1 s2 hS2
                            exact ih (sizeOf rest2) hRest2Lt rest2 (Nat.le_refl _) _ st' s2 s' hMid hChk hRun
              · rw [if_neg h0] at hChk; cases hChk
            · rw [checkStackTypesIf.eq_4 st op rest
                    (fun d r h1 h2 => hRoll ⟨d, r, h1, h2⟩)
                    (fun d r h1 h2 => hPick ⟨d, r, h1, h2⟩)] at hChk
              cases h1 : checkStackOpTypeIf op st with
              | none => simp [h1] at hChk
              | some st1 =>
                  simp only [h1] at hChk
                  by_cases hIf : ∃ thn els, op = .ifOp thn els
                  · rcases hIf with ⟨thn, els, rfl⟩
                    have hThnLt : sizeOf thn < sz := by
                      have : sizeOf thn < sizeOf (StackOp.ifOp thn els :: rest) := by simp_wf; omega
                      omega
                    unfold checkStackOpTypeIf at h1
                    rcases st with ⟨ts, alt⟩
                    cases ts with
                    | nil => simp at h1
                    | cons t0 tRest =>
                        cases hThn : checkStackTypesIf thn (tRest, alt) with
                        | none => simp [hThn] at h1
                        | some stThn =>
                            simp only [hThn] at h1
                            cases hStk : s.stack with
                            | nil => simp [StackAltMatch, StackMatchesTypes, hStk] at hMatch
                            | cons v0 sRest =>
                                have hRestMatch : StackAltMatch { s with stack := sRest } (tRest, alt) :=
                                  ⟨by have h1 := hMatch.1; rw [hStk] at h1; exact h1.2, hMatch.2⟩
                                rw [runOps_cons_ifOp_eq] at hRun
                                simp only [StackState.pop?, hStk] at hRun
                                cases hb : asBool? v0 with
                                | none => simp [hb] at hRun
                                | some b =>
                                    simp only [hb] at hRun
                                    cases b with
                                    | true =>
                                        have hSt1Eq : st1 = stThn := by
                                          cases els with
                                          | none =>
                                              by_cases hE : (stThn == (tRest, alt)) = true
                                              · simp only [hE, ↓reduceIte, Option.some.injEq] at h1; exact h1.symm
                                              · simp [hE] at h1
                                          | some eOps =>
                                              cases hEls : checkStackTypesIf eOps (tRest, alt) with
                                              | none => simp [hEls] at h1
                                              | some stEls =>
                                                  simp only [hEls] at h1
                                                  by_cases hE : (stThn == stEls) = true
                                                  · simp only [hE, ↓reduceIte, Option.some.injEq] at h1; exact h1.symm
                                                  · simp [hE] at h1
                                        cases hT : runOps thn { s with stack := sRest } with
                                        | error e => simp [hT] at hRun
                                        | ok sMid =>
                                            simp only [hT] at hRun
                                            have hMid := ih (sizeOf thn) hThnLt thn (Nat.le_refl _) (tRest, alt) stThn
                                              { s with stack := sRest } sMid hRestMatch hThn hT
                                            rw [hSt1Eq] at hChk
                                            exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) stThn st' sMid s' hMid hChk hRun
                                    | false =>
                                        cases els with
                                        | none =>
                                            by_cases hE : (stThn == (tRest, alt)) = true
                                            · simp only [hE, ↓reduceIte, Option.some.injEq] at h1
                                              have hEqR : stThn = (tRest, alt) := beq_iff_eq.mp hE
                                              rw [← h1, hEqR] at hChk
                                              exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) (tRest, alt) st'
                                                { s with stack := sRest } s' hRestMatch hChk hRun
                                            · simp [hE] at h1
                                        | some eOps =>
                                            have hElsLt : sizeOf eOps < sz := by
                                              have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps) :: rest) := by simp_wf; omega
                                              omega
                                            cases hEls : checkStackTypesIf eOps (tRest, alt) with
                                            | none => simp [hEls] at h1
                                            | some stEls =>
                                                simp only [hEls] at h1
                                                by_cases hE : (stThn == stEls) = true
                                                · simp only [hE, ↓reduceIte, Option.some.injEq] at h1
                                                  have hEqE : stThn = stEls := beq_iff_eq.mp hE
                                                  cases hErun : runOps eOps { s with stack := sRest } with
                                                  | error e => simp [hErun] at hRun
                                                  | ok sMid =>
                                                      simp only [hErun] at hRun
                                                      have hMid := ih (sizeOf eOps) hElsLt eOps (Nat.le_refl _) (tRest, alt) stEls
                                                        { s with stack := sRest } sMid hRestMatch hEls hErun
                                                      rw [← h1, hEqE] at hChk
                                                      exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) stEls st' sMid s' hMid hChk hRun
                                                · simp [hE] at h1
                  · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
                    rw [Stack.Eval.runOps_cons_nonIf_eq op rest s hNotIf] at hRun
                    cases hStep : stepNonIf op s with
                    | error e => simp [hStep] at hRun
                    | ok sMid =>
                        simp only [hStep] at hRun
                        have hMid := checkStackOpTypeIf_nonIf_preserves op st st1 s sMid hNotIf hMatch h1 hStep
                        exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) st1 st' sMid s' hMid hChk hRun
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

/-! ## Split Any `List StackOp` at Its First `.ifOp` Barrier -/

private def splitFirstIf : List StackOp → Option (List StackOp × List StackOp × Option (List StackOp) × List StackOp)
  | [] => none
  | .ifOp thn els :: rest => some ([], thn, els, rest)
  | op :: rest =>
      match splitFirstIf rest with
      | none => none
      | some (pre, thn, els, suf) => some (op :: pre, thn, els, suf)

private def splitFirstIfTR.go : List StackOp → List StackOp → Option (List StackOp × List StackOp × Option (List StackOp) × List StackOp)
  | [], _ => none
  | .ifOp thn els :: rest, acc => some (acc.reverse, thn, els, rest)
  | op :: rest, acc => splitFirstIfTR.go rest (op :: acc)

private def splitFirstIfTR (ops : List StackOp) : Option (List StackOp × List StackOp × Option (List StackOp) × List StackOp) :=
  splitFirstIfTR.go ops []

private theorem splitFirstIfTR_go_eq :
    ∀ (ops acc : List StackOp),
      splitFirstIfTR.go ops acc =
        (splitFirstIf ops).map (fun (pre, thn, els, suf) => (acc.reverse ++ pre, thn, els, suf))
  | [], _ => rfl
  | .ifOp thn els :: rest, acc => by simp [splitFirstIfTR.go, splitFirstIf]
  | op :: rest, acc => by
      cases op with
      | ifOp thn els => simp [splitFirstIfTR.go, splitFirstIf]
      | _ =>
          simp only [splitFirstIfTR.go, splitFirstIf, splitFirstIfTR_go_eq rest]
          cases splitFirstIf rest with
          | none => rfl
          | some p => rcases p with ⟨pre, thn, els, suf⟩; simp [List.reverse_cons, List.append_assoc]

@[csimp] private theorem splitFirstIf_eq_splitFirstIfTR :
    splitFirstIf = splitFirstIfTR := by
  funext ops
  unfold splitFirstIfTR
  rw [splitFirstIfTR_go_eq]
  cases splitFirstIf ops with
  | none => rfl
  | some p => rcases p with ⟨pre, thn, els, suf⟩; simp

private theorem splitFirstIf_none_noIfOp :
    ∀ (ops : List StackOp), splitFirstIf ops = none → noIfOp ops
  | [], _ => noIfOp_nil
  | .ifOp _ _ :: _, h => by simp [splitFirstIf] at h
  | op :: rest, h => by
      have hNotIf : ∀ t e, op ≠ .ifOp t e := by
        intro t e heq; subst heq; simp [splitFirstIf] at h
      have hSp : splitFirstIf (op :: rest) =
          match splitFirstIf rest with
          | none => none
          | some (pre, thn, els, suf) => some (op :: pre, thn, els, suf) := by
        cases op with | ifOp t e => exact absurd rfl (hNotIf t e) | _ => rfl
      rw [hSp] at h
      cases hR : splitFirstIf rest with
      | some _ => simp [hR] at h
      | none => exact (noIfOp_cons_iff op rest).mpr ⟨hNotIf, splitFirstIf_none_noIfOp rest hR⟩

private theorem splitFirstIf_some :
    ∀ (ops pre thn : List StackOp) (els : Option (List StackOp)) (suf : List StackOp),
      splitFirstIf ops = some (pre, thn, els, suf) →
      ops = pre ++ .ifOp thn els :: suf ∧ noIfOp pre
  | [], _, _, _, _, h => by simp [splitFirstIf] at h
  | .ifOp t e :: r, pre, thn, els, suf, h => by
      simp only [splitFirstIf, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl, rfl⟩ := h
      exact ⟨rfl, noIfOp_nil⟩
  | op :: rest, pre, thn, els, suf, h => by
      by_cases hIf : ∃ t e, op = .ifOp t e
      · rcases hIf with ⟨t, e, rfl⟩
        simp only [splitFirstIf, Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl, rfl, rfl⟩ := h
        exact ⟨rfl, noIfOp_nil⟩
      · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e heq => hIf ⟨t, e, heq⟩
        have hSp : splitFirstIf (op :: rest) =
            match splitFirstIf rest with
            | none => none
            | some (p, t, e, s) => some (op :: p, t, e, s) := by
          cases op with | ifOp t e => exact absurd rfl (hNotIf t e) | _ => rfl
        rw [hSp] at h
        cases hR : splitFirstIf rest with
        | none => simp [hR] at h
        | some q =>
            rcases q with ⟨p', t', e', s'⟩
            simp only [hR, Option.some.injEq, Prod.mk.injEq] at h
            obtain ⟨rfl, rfl, rfl, rfl⟩ := h
            have ⟨hEq, hNoIf⟩ := splitFirstIf_some rest p' t' e' s' hR
            exact ⟨by rw [hEq]; rfl, (noIfOp_cons_iff op p').mpr ⟨hNotIf, hNoIf⟩⟩

/-! ## Generic Flat-Pass Lifting Across `.ifOp` Barriers -/

set_option linter.unusedVariables false in
/-- Decidable recursive checker that validates `segOK seg ts` on every flat `noIfOp`
segment between `.ifOp` barriers while tracking abstract stack types `ts` through each
`.ifOp` barrier. -/
def checkFlatSegsOK (segOK : List StackOp → List ValType × List ValType → Bool)
    (ops : List StackOp) (st : List ValType × List ValType) : Bool :=
  match h : splitFirstIf ops with
  | none => segOK ops st
  | some (pre, thn, els, suf) =>
      match checkStackTypesIf pre st with
      | none => false
      | some stBeforeIf =>
          match checkStackOpTypeIf (.ifOp thn els) stBeforeIf with
          | none => false
          | some stAfterIf =>
              segOK pre st && checkFlatSegsOK segOK suf stAfterIf
termination_by ops.length
decreasing_by
  have ⟨hEq, _⟩ := splitFirstIf_some ops pre thn els suf h
  rw [hEq, List.length_append, List.length_cons]
  omega

/-- **Universal barrier-lifting theorem:** any flat peephole transformation `f` that
splits across `.ifOp` barriers and preserves `runOps` on every flat `noIfOp` segment
satisfying `segOK` preserves `runOps` on EVERY arbitrary nested `.ifOp` list satisfying
`checkFlatSegsOK segOK ops st = true`. -/
theorem lift_flat_sound_across_ifOp
    (f : List StackOp → List StackOp)
    (segOK : List StackOp → List ValType × List ValType → Bool)
    (hSplit : ∀ pre thn els rest, f (pre ++ .ifOp thn els :: rest) = f pre ++ .ifOp thn els :: f rest)
    (hFlatSound : ∀ seg st s, noIfOp seg → segOK seg st = true → StackAltMatch s st →
      runOps (f seg) s = runOps seg s) :
    ∀ (ops : List StackOp) (st : List ValType × List ValType) (s : StackState),
      checkFlatSegsOK segOK ops st = true →
      StackAltMatch s st →
      runOps (f ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ n, ∀ ops, ops.length = n → ∀ st s,
      checkFlatSegsOK segOK ops st = true → StackAltMatch s st →
      runOps (f ops) s = runOps ops s :=
    nat_strong_ind fun n ih ops hLen st s hOK hMatch => by
      rw [checkFlatSegsOK] at hOK
      split at hOK
      · rename_i hSp
        exact hFlatSound ops st s (splitFirstIf_none_noIfOp ops hSp) hOK hMatch
      · rename_i pre thn els suf hSp
        have ⟨hEq, hPreNoIf⟩ := splitFirstIf_some ops pre thn els suf hSp
        cases hPreT : checkStackTypesIf pre st with
        | none => simp [hPreT] at hOK
        | some stBeforeIf =>
            simp only [hPreT] at hOK
            cases hIfT : checkStackOpTypeIf (.ifOp thn els) stBeforeIf with
            | none => simp [hIfT] at hOK
            | some stAfterIf =>
                simp only [hIfT, Bool.and_eq_true] at hOK
                obtain ⟨hSegOK, hSufOK⟩ := hOK
                have hSufLt : suf.length < n := by
                  rw [← hLen, hEq, List.length_append, List.length_cons]; omega
                rw [hEq, hSplit pre thn els suf]
                rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                rw [hFlatSound pre st s hPreNoIf hSegOK hMatch]
                cases hRunPre : runOps pre s with
                | error e => rfl
                | ok sBeforeIf =>
                    have hMatchBeforeIf :=
                      checkStackTypesIf_preserves pre st stBeforeIf s sBeforeIf hMatch hPreT hRunPre
                    have hIfRun :
                        ∀ sMid, runOps [.ifOp thn els] sBeforeIf = .ok sMid →
                          StackAltMatch sMid stAfterIf := by
                      intro sMid hRunIf
                      have hSingle : checkStackTypesIf [.ifOp thn els] stBeforeIf = some stAfterIf := by
                        simp [checkStackTypesIf, hIfT]
                      exact checkStackTypesIf_preserves [.ifOp thn els] stBeforeIf stAfterIf
                        sBeforeIf sMid hMatchBeforeIf hSingle hRunIf
                    change runOps ([.ifOp thn els] ++ f suf) sBeforeIf =
                           runOps ([.ifOp thn els] ++ suf) sBeforeIf
                    rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                    cases hRunIf : runOps [.ifOp thn els] sBeforeIf with
                    | error e => rfl
                    | ok sAfterIf =>
                        exact ih suf.length hSufLt suf rfl stAfterIf sAfterIf hSufOK (hIfRun sAfterIf hRunIf)
  exact hInd ops.length ops rfl

/-! ## Decidable Structural Equality for `List StackOp` (No-Op Stage Bypass) -/

private def pushValEqIf : PushVal → PushVal → Bool
  | .bigint a, .bigint b => a == b
  | .bool a, .bool b => a == b
  | .bytes a, .bytes b => a.data == b.data
  | _, _ => false

private theorem pushValEqIf_sound : ∀ {a b : PushVal}, pushValEqIf a b = true → a = b
  | .bigint a, .bigint b, h => by simp [pushValEqIf] at h; subst h; rfl
  | .bool a, .bool b, h => by simp [pushValEqIf] at h; subst h; rfl
  | .bytes ⟨a⟩, .bytes ⟨b⟩, h => by simp [pushValEqIf] at h; subst h; rfl

mutual
private def stackOpEqIf : StackOp → StackOp → Bool
  | .push a, .push b => pushValEqIf a b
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
  | .ifOp t1 none, .ifOp t2 none => stackOpsEqIf t1 t2
  | .ifOp t1 (some e1), .ifOp t2 (some e2) => stackOpsEqIf t1 t2 && stackOpsEqIf e1 e2
  | .placeholder i1 n1, .placeholder i2 n2 => (i1 == i2) && (n1 == n2)
  | .pushCodesepIndex, .pushCodesepIndex => true
  | .rawBytes a, .rawBytes b => a.data == b.data
  | _, _ => false

private def stackOpsEqIf : List StackOp → List StackOp → Bool
  | [], [] => true
  | a :: as, b :: bs => stackOpEqIf a b && stackOpsEqIf as bs
  | _, _ => false
end

mutual
private theorem stackOpEqIf_sound :
    ∀ (a b : StackOp), stackOpEqIf a b = true → a = b
  | .push x, .push y, h => congrArg StackOp.push (pushValEqIf_sound h)
  | .dup, .dup, _ => rfl
  | .swap, .swap, _ => rfl
  | .roll x, .roll y, h => by simp [stackOpEqIf] at h; subst h; rfl
  | .pick x, .pick y, h => by simp [stackOpEqIf] at h; subst h; rfl
  | .pickStruct x, .pickStruct y, h => by simp [stackOpEqIf] at h; subst h; rfl
  | .drop, .drop, _ => rfl
  | .nip, .nip, _ => rfl
  | .over, .over, _ => rfl
  | .rot, .rot, _ => rfl
  | .tuck, .tuck, _ => rfl
  | .opcode x, .opcode y, h => by simp [stackOpEqIf] at h; subst h; rfl
  | .ifOp t1 none, .ifOp t2 none, h =>
      congrArg (StackOp.ifOp · none) (stackOpsEqIf_sound t1 t2 h)
  | .ifOp t1 (some e1), .ifOp t2 (some e2), h => by
      simp only [stackOpEqIf, Bool.and_eq_true] at h
      rw [stackOpsEqIf_sound t1 t2 h.1, stackOpsEqIf_sound e1 e2 h.2]
  | .placeholder i1 n1, .placeholder i2 n2, h => by
      simp [stackOpEqIf] at h; obtain ⟨rfl, rfl⟩ := h; rfl
  | .pushCodesepIndex, .pushCodesepIndex, _ => rfl
  | .rawBytes ⟨x⟩, .rawBytes ⟨y⟩, h => by simp [stackOpEqIf] at h; subst h; rfl
termination_by a _ => sizeOf a
decreasing_by all_goals simp_wf; try omega

private theorem stackOpsEqIf_sound :
    ∀ (xs ys : List StackOp), stackOpsEqIf xs ys = true → xs = ys
  | [], [], _ => rfl
  | a :: as, b :: bs, h => by
      simp only [stackOpsEqIf, Bool.and_eq_true] at h
      rw [stackOpEqIf_sound a b h.1, stackOpsEqIf_sound as bs h.2]
termination_by xs _ => sizeOf xs
decreasing_by all_goals simp_wf; try omega
end

/-! ## Per-Pass Recursive Gates & Soundness Theorems -/

private theorem checkStackTypesIf_push_roll_step
    (d : Int) (rest : List StackOp) (st st' : List ValType × List ValType) (s : StackState)
    (hMatch : StackAltMatch s st)
    (hChk : checkStackTypesIf (.push (.bigint d) :: .opcode "OP_ROLL" :: rest) st = some st') :
    ∃ t, 0 ≤ d ∧ st.1[d.toNat]? = some t ∧
      checkStackTypesIf rest (t :: st.1.eraseIdx d.toNat, st.2) = some st' ∧
      ∀ sMid, runOps [.push (.bigint d), .opcode "OP_ROLL"] s = .ok sMid →
        StackAltMatch sMid (t :: st.1.eraseIdx d.toNat, st.2) := by
  by_cases hD : 0 ≤ d
  · simp only [checkStackTypesIf, hD, ↓reduceIte] at hChk
    cases hGet : st.1[d.toNat]? with
    | none => simp [hGet] at hChk
    | some t =>
        simp only [hGet] at hChk
        refine ⟨t, hD, rfl, hChk, fun sMid hRun => ?_⟩
        have hTwo : checkStackTypesIf [.push (.bigint d), .opcode "OP_ROLL"] st =
            some (t :: st.1.eraseIdx d.toNat, st.2) := by
          simp [checkStackTypesIf, hD, hGet]
        exact checkStackTypesIf_preserves _ st _ s sMid hMatch hTwo hRun
  · simp [checkStackTypesIf, hD] at hChk

private theorem checkStackTypesIf_push_pick_step
    (d : Int) (rest : List StackOp) (st st' : List ValType × List ValType) (s : StackState)
    (hMatch : StackAltMatch s st)
    (hChk : checkStackTypesIf (.push (.bigint d) :: .opcode "OP_PICK" :: rest) st = some st') :
    ∃ t, 0 ≤ d ∧ st.1[d.toNat]? = some t ∧
      checkStackTypesIf rest (t :: st.1, st.2) = some st' ∧
      ∀ sMid, runOps [.push (.bigint d), .opcode "OP_PICK"] s = .ok sMid →
        StackAltMatch sMid (t :: st.1, st.2) := by
  by_cases hD : 0 ≤ d
  · simp only [checkStackTypesIf, hD, ↓reduceIte] at hChk
    cases hGet : st.1[d.toNat]? with
    | none => simp [hGet] at hChk
    | some t =>
        simp only [hGet] at hChk
        refine ⟨t, hD, rfl, hChk, fun sMid hRun => ?_⟩
        have hTwo : checkStackTypesIf [.push (.bigint d), .opcode "OP_PICK"] st =
            some (t :: st.1, st.2) := by
          simp [checkStackTypesIf, hD, hGet]
        exact checkStackTypesIf_preserves _ st _ s sMid hMatch hTwo hRun
  · simp [checkStackTypesIf, hD] at hChk

private theorem applyNumEqualVerifyFuse_sound_of_checkIf :
    ∀ (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState),
      noIfOp ops →
      StackAltMatch s st →
      checkStackTypesIf ops st = some st' →
      runOps (applyNumEqualVerifyFuse ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → ∀ st st' s,
      noIfOp ops → StackAltMatch s st → checkStackTypesIf ops st = some st' →
      runOps (applyNumEqualVerifyFuse ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz st st' s hNoIf hMatch hChk => by
      cases ops with
      | nil => rfl
      | cons op rest =>
          have ⟨hOpNotIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
          by_cases hFuse : op = .opcode "OP_NUMEQUAL" ∧ ∃ rest2, rest = .opcode "OP_VERIFY" :: rest2
          · rcases hFuse with ⟨rfl, rest2, rfl⟩
            have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
            have hSz2 : sizeOf rest2 < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
            rcases st with ⟨ts, alt⟩
            cases ts with
            | nil => simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] at hChk
            | cons t0 tr0 =>
                cases tr0 with
                | nil => simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] at hChk
                | cons t1 tr =>
                    cases t0 <;> cases t1 <;>
                      try (simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] at hChk)
                    have hChkRest : checkStackTypesIf rest2 (tr, alt) = some st' := by
                      simpa [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] using hChk
                    cases s with | mk stk sAlt o p pre =>
                    cases stk with
                    | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                    | cons v0 sr0 =>
                        cases sr0 with
                        | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                        | cons v1 sr =>
                            cases v0 with
                            | vBigint b =>
                                cases v1 with
                                | vBigint a =>
                                    simp only [applyNumEqualVerifyFuse]
                                    have hAtom := numEqualVerifyFuse_atom_sound_int
                                      { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre }
                                      a b sr rfl
                                    have hL : runOps (.opcode "OP_NUMEQUALVERIFY" :: applyNumEqualVerifyFuse rest2)
                                        { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                        match runOps [.opcode "OP_NUMEQUALVERIFY"]
                                            { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                        | .error e => .error e
                                        | .ok s1 => runOps (applyNumEqualVerifyFuse rest2) s1 := by
                                      simpa using (Stack.Eval.runOps_append [.opcode "OP_NUMEQUALVERIFY"] (applyNumEqualVerifyFuse rest2) _)
                                    have hR : runOps (.opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: rest2)
                                        { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                        match runOps [.opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"]
                                            { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                        | .error e => .error e
                                        | .ok s1 => runOps rest2 s1 := by
                                      simpa using (Stack.Eval.runOps_append [.opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"] rest2 _)
                                    rw [hL, hR, hAtom]
                                    cases hStep : runOps [.opcode "OP_NUMEQUALVERIFY"]
                                        { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                    | error _ => rfl
                                    | ok s1 =>
                                        have hM1 := checkStackTypesIf_preserves [.opcode "OP_NUMEQUALVERIFY"]
                                          (.tInt :: .tInt :: tr, alt) (tr, alt) _ s1 hMatch
                                          (by simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig]) hStep
                                        exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) (tr, alt) st' s1 hRest2NoIf hM1 hChkRest
                                | _ => exact False.elim hMatch.1.2.1
                            | _ => exact False.elim hMatch.1.1
          · have hApp : applyNumEqualVerifyFuse (op :: rest) = op :: applyNumEqualVerifyFuse rest := by
              rw [applyNumEqualVerifyFuse.eq_3 op rest (by
                intro r2 h1 h2; exact hFuse ⟨h1, r2, h2⟩)]
            by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
            · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
              have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
              have hSz2 : sizeOf rest2 < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
              have hApp2 : applyNumEqualVerifyFuse (.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) =
                  [.push (.bigint d), .opcode "OP_ROLL"] ++ applyNumEqualVerifyFuse rest2 := by
                rw [hApp]; simp only [List.cons_append, List.nil_append]
                rw [applyNumEqualVerifyFuse.eq_3 (.opcode "OP_ROLL") rest2 (by intro _ h1 _; exact absurd (StackOp.opcode.inj h1) (by decide))]
              obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_roll_step d rest2 st st' s hMatch hChk
              rw [hApp2, Stack.Eval.runOps_append]
              change _ = runOps ([.push (.bigint d), .opcode "OP_ROLL"] ++ rest2) s
              rw [Stack.Eval.runOps_append]
              cases hR : runOps [.push (.bigint d), .opcode "OP_ROLL"] s with
              | error _ => rfl
              | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
            · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
              · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                have hSz2 : sizeOf rest2 < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
                have hApp2 : applyNumEqualVerifyFuse (.push (.bigint d) :: .opcode "OP_PICK" :: rest2) =
                    [.push (.bigint d), .opcode "OP_PICK"] ++ applyNumEqualVerifyFuse rest2 := by
                  rw [hApp]; simp only [List.cons_append, List.nil_append]
                  rw [applyNumEqualVerifyFuse.eq_3 (.opcode "OP_PICK") rest2 (by intro _ h1 _; exact absurd (StackOp.opcode.inj h1) (by decide))]
                obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_pick_step d rest2 st st' s hMatch hChk
                rw [hApp2, Stack.Eval.runOps_append]
                change _ = runOps ([.push (.bigint d), .opcode "OP_PICK"] ++ rest2) s
                rw [Stack.Eval.runOps_append]
                cases hR : runOps [.push (.bigint d), .opcode "OP_PICK"] s with
                | error _ => rfl
                | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
              · have hStepChk : ∃ st1, checkNonIfOpTypeAlt op st = some st1 ∧ checkStackTypesIf rest st1 = some st' := by
                  rw [checkStackTypesIf.eq_4 st op rest
                    (fun d r2 h1 h2 => hRoll ⟨d, r2, h1, h2⟩)
                    (fun d r2 h1 h2 => hPick ⟨d, r2, h1, h2⟩)] at hChk
                  have hEqOp : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
                    cases op with
                    | ifOp t e => exact absurd rfl (hOpNotIf t e)
                    | _ => unfold checkStackOpTypeIf; rfl
                  rw [hEqOp] at hChk
                  cases h1 : checkNonIfOpTypeAlt op st with
                  | none => simp [h1] at hChk
                  | some st1 => simp only [h1] at hChk; exact ⟨st1, rfl, hChk⟩
                obtain ⟨st1, h1, h2⟩ := hStepChk
                have hSz1 : sizeOf rest < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
                rw [hApp, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf]
                cases hS : stepNonIf op s with
                | error _ => rfl
                | ok s1 =>
                    exact ih (sizeOf rest) hSz1 rest (Nat.le_refl _) st1 st' s1 hRestNoIf
                      (checkNonIfOpTypeAlt_preserves op st st1 s s1 hMatch h1 hS) h2
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

private theorem applyCheckSigVerifyFuse_sound_of_checkIf :
    ∀ (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState),
      noIfOp ops →
      StackAltMatch s st →
      checkStackTypesIf ops st = some st' →
      runOps (applyCheckSigVerifyFuse ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → ∀ st st' s,
      noIfOp ops → StackAltMatch s st → checkStackTypesIf ops st = some st' →
      runOps (applyCheckSigVerifyFuse ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz st st' s hNoIf hMatch hChk => by
      cases ops with
      | nil => rfl
      | cons op rest =>
          have ⟨hOpNotIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
          by_cases hFuse : op = .opcode "OP_CHECKSIG" ∧ ∃ rest2, rest = .opcode "OP_VERIFY" :: rest2
          · rcases hFuse with ⟨rfl, rest2, rfl⟩
            have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
            have hSz2 : sizeOf rest2 < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
            rcases st with ⟨ts, alt⟩
            cases ts with
            | nil => simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] at hChk
            | cons t0 tr0 =>
                cases tr0 with
                | nil => simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] at hChk
                | cons t1 tr =>
                    cases t0 <;> cases t1 <;>
                      try (simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] at hChk)
                    have hChkRest : checkStackTypesIf rest2 (tr, alt) = some st' := by
                      simpa [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] using hChk
                    cases s with | mk stk sAlt o p pre =>
                    cases stk with
                    | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                    | cons v0 sr0 =>
                        cases sr0 with
                        | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                        | cons v1 sr =>
                            cases v0 with
                            | vBytes pk =>
                                cases v1 with
                                | vBytes sig =>
                                    simp only [applyCheckSigVerifyFuse]
                                    have hAtom := checkSigVerifyFuse_atom_sound_bytes
                                      { stack := .vBytes pk :: .vBytes sig :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre }
                                      sig pk sr rfl
                                    have hL : runOps (.opcode "OP_CHECKSIGVERIFY" :: applyCheckSigVerifyFuse rest2)
                                        { stack := .vBytes pk :: .vBytes sig :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                        match runOps [.opcode "OP_CHECKSIGVERIFY"]
                                            { stack := .vBytes pk :: .vBytes sig :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                        | .error e => .error e
                                        | .ok s1 => runOps (applyCheckSigVerifyFuse rest2) s1 := by
                                      simpa using (Stack.Eval.runOps_append [.opcode "OP_CHECKSIGVERIFY"] (applyCheckSigVerifyFuse rest2) _)
                                    have hR : runOps (.opcode "OP_CHECKSIG" :: .opcode "OP_VERIFY" :: rest2)
                                        { stack := .vBytes pk :: .vBytes sig :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                        match runOps [.opcode "OP_CHECKSIG", .opcode "OP_VERIFY"]
                                            { stack := .vBytes pk :: .vBytes sig :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                        | .error e => .error e
                                        | .ok s1 => runOps rest2 s1 := by
                                      simpa using (Stack.Eval.runOps_append [.opcode "OP_CHECKSIG", .opcode "OP_VERIFY"] rest2 _)
                                    rw [hL, hR, hAtom]
                                    cases hStep : runOps [.opcode "OP_CHECKSIGVERIFY"]
                                        { stack := .vBytes pk :: .vBytes sig :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                    | error _ => rfl
                                    | ok s1 =>
                                        have hM1 := checkStackTypesIf_preserves [.opcode "OP_CHECKSIGVERIFY"]
                                          (.tBytes :: .tBytes :: tr, alt) (tr, alt) _ s1 hMatch
                                          (by simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig]) hStep
                                        exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) (tr, alt) st' s1 hRest2NoIf hM1 hChkRest
                                | _ => exact False.elim hMatch.1.2.1
                            | _ => exact False.elim hMatch.1.1
          · have hApp : applyCheckSigVerifyFuse (op :: rest) = op :: applyCheckSigVerifyFuse rest := by
              rw [applyCheckSigVerifyFuse.eq_3 op rest (by
                intro r2 h1 h2; exact hFuse ⟨h1, r2, h2⟩)]
            by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
            · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
              have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
              have hSz2 : sizeOf rest2 < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
              have hApp2 : applyCheckSigVerifyFuse (.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) =
                  [.push (.bigint d), .opcode "OP_ROLL"] ++ applyCheckSigVerifyFuse rest2 := by
                rw [hApp]; simp only [List.cons_append, List.nil_append]
                rw [applyCheckSigVerifyFuse.eq_3 (.opcode "OP_ROLL") rest2 (by intro _ h1 _; exact absurd (StackOp.opcode.inj h1) (by decide))]
              obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_roll_step d rest2 st st' s hMatch hChk
              rw [hApp2, Stack.Eval.runOps_append]
              change _ = runOps ([.push (.bigint d), .opcode "OP_ROLL"] ++ rest2) s
              rw [Stack.Eval.runOps_append]
              cases hR : runOps [.push (.bigint d), .opcode "OP_ROLL"] s with
              | error _ => rfl
              | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
            · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
              · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                have hSz2 : sizeOf rest2 < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
                have hApp2 : applyCheckSigVerifyFuse (.push (.bigint d) :: .opcode "OP_PICK" :: rest2) =
                    [.push (.bigint d), .opcode "OP_PICK"] ++ applyCheckSigVerifyFuse rest2 := by
                  rw [hApp]; simp only [List.cons_append, List.nil_append]
                  rw [applyCheckSigVerifyFuse.eq_3 (.opcode "OP_PICK") rest2 (by intro _ h1 _; exact absurd (StackOp.opcode.inj h1) (by decide))]
                obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_pick_step d rest2 st st' s hMatch hChk
                rw [hApp2, Stack.Eval.runOps_append]
                change _ = runOps ([.push (.bigint d), .opcode "OP_PICK"] ++ rest2) s
                rw [Stack.Eval.runOps_append]
                cases hR : runOps [.push (.bigint d), .opcode "OP_PICK"] s with
                | error _ => rfl
                | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
              · have hStepChk : ∃ st1, checkNonIfOpTypeAlt op st = some st1 ∧ checkStackTypesIf rest st1 = some st' := by
                  rw [checkStackTypesIf.eq_4 st op rest
                    (fun d r2 h1 h2 => hRoll ⟨d, r2, h1, h2⟩)
                    (fun d r2 h1 h2 => hPick ⟨d, r2, h1, h2⟩)] at hChk
                  have hEqOp : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
                    cases op with
                    | ifOp t e => exact absurd rfl (hOpNotIf t e)
                    | _ => unfold checkStackOpTypeIf; rfl
                  rw [hEqOp] at hChk
                  cases h1 : checkNonIfOpTypeAlt op st with
                  | none => simp [h1] at hChk
                  | some st1 => simp only [h1] at hChk; exact ⟨st1, rfl, hChk⟩
                obtain ⟨st1, h1, h2⟩ := hStepChk
                have hSz1 : sizeOf rest < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
                rw [hApp, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf]
                cases hS : stepNonIf op s with
                | error _ => rfl
                | ok s1 =>
                    exact ih (sizeOf rest) hSz1 rest (Nat.le_refl _) st1 st' s1 hRestNoIf
                      (checkNonIfOpTypeAlt_preserves op st st1 s s1 hMatch h1 hS) h2
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

private theorem applyEqualVerifyFuse_sound_of_checkIf :
    ∀ (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState),
      noIfOp ops →
      StackAltMatch s st →
      checkStackTypesIf ops st = some st' →
      runOps (applyEqualVerifyFuse ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz → ∀ st st' s,
      noIfOp ops → StackAltMatch s st → checkStackTypesIf ops st = some st' →
      runOps (applyEqualVerifyFuse ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz st st' s hNoIf hMatch hChk => by
      cases ops with
      | nil => rfl
      | cons op rest =>
          have ⟨hOpNotIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
          by_cases hFuse : op = .opcode "OP_EQUAL" ∧ ∃ rest2, rest = .opcode "OP_VERIFY" :: rest2
          · rcases hFuse with ⟨rfl, rest2, rfl⟩
            have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
            have hSz2 : sizeOf rest2 < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
            rcases st with ⟨ts, alt⟩
            cases ts with
            | nil => simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] at hChk
            | cons t0 tr0 =>
                cases tr0 with
                | nil => simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] at hChk
                | cons t1 tr =>
                    cases t0 <;> cases t1 <;>
                      try (simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] at hChk)
                    · -- .tInt :: .tInt
                      have hChkRest : checkStackTypesIf rest2 (tr, alt) = some st' := by
                        simpa [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] using hChk
                      cases s with | mk stk sAlt o p pre =>
                      cases stk with
                      | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                      | cons v0 sr0 =>
                          cases sr0 with
                          | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                          | cons v1 sr =>
                              cases v0 with
                              | vBigint b =>
                                  cases v1 with
                                  | vBigint a =>
                                      simp only [applyEqualVerifyFuse]
                                      have hAtom := equalVerifyFuse_atom_sound_int
                                        { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre }
                                        a b sr rfl
                                      have hL : runOps (.opcode "OP_EQUALVERIFY" :: applyEqualVerifyFuse rest2)
                                          { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                          match runOps [.opcode "OP_EQUALVERIFY"]
                                              { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                          | .error e => .error e
                                          | .ok s1 => runOps (applyEqualVerifyFuse rest2) s1 := by
                                        simpa using (Stack.Eval.runOps_append [.opcode "OP_EQUALVERIFY"] (applyEqualVerifyFuse rest2) _)
                                      have hR : runOps (.opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest2)
                                          { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                          match runOps [.opcode "OP_EQUAL", .opcode "OP_VERIFY"]
                                              { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                          | .error e => .error e
                                          | .ok s1 => runOps rest2 s1 := by
                                        simpa using (Stack.Eval.runOps_append [.opcode "OP_EQUAL", .opcode "OP_VERIFY"] rest2 _)
                                      rw [hL, hR, hAtom]
                                      cases hStep : runOps [.opcode "OP_EQUALVERIFY"]
                                          { stack := .vBigint b :: .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                      | error _ => rfl
                                      | ok s1 =>
                                          have hM1 := checkStackTypesIf_preserves [.opcode "OP_EQUALVERIFY"]
                                            (.tInt :: .tInt :: tr, alt) (tr, alt) _ s1 hMatch
                                            (by simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig]) hStep
                                          exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) (tr, alt) st' s1 hRest2NoIf hM1 hChkRest
                                  | _ => exact False.elim hMatch.1.2.1
                              | _ => exact False.elim hMatch.1.1
                    · -- .tBytes :: .tBytes
                      have hChkRest : checkStackTypesIf rest2 (tr, alt) = some st' := by
                        simpa [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig] using hChk
                      cases s with | mk stk sAlt o p pre =>
                      cases stk with
                      | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                      | cons v0 sr0 =>
                          cases sr0 with
                          | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                          | cons v1 sr =>
                              cases v0 with
                              | vBytes b =>
                                  cases v1 with
                                  | vBytes a =>
                                      simp only [applyEqualVerifyFuse]
                                      have hAtom : runOps [.opcode "OP_EQUAL", .opcode "OP_VERIFY"]
                                          { stack := .vBytes b :: .vBytes a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                          runOps [.opcode "OP_EQUALVERIFY"]
                                          { stack := .vBytes b :: .vBytes a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                                        simp only [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asBytes?, asBool?]
                                        by_cases hEqB : a.toList = b.toList <;> simp [hEqB]
                                      have hL : runOps (.opcode "OP_EQUALVERIFY" :: applyEqualVerifyFuse rest2)
                                          { stack := .vBytes b :: .vBytes a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                          match runOps [.opcode "OP_EQUALVERIFY"]
                                              { stack := .vBytes b :: .vBytes a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                          | .error e => .error e
                                          | .ok s1 => runOps (applyEqualVerifyFuse rest2) s1 := by
                                        simpa using (Stack.Eval.runOps_append [.opcode "OP_EQUALVERIFY"] (applyEqualVerifyFuse rest2) _)
                                      have hR : runOps (.opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest2)
                                          { stack := .vBytes b :: .vBytes a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                          match runOps [.opcode "OP_EQUAL", .opcode "OP_VERIFY"]
                                              { stack := .vBytes b :: .vBytes a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                          | .error e => .error e
                                          | .ok s1 => runOps rest2 s1 := by
                                        simpa using (Stack.Eval.runOps_append [.opcode "OP_EQUAL", .opcode "OP_VERIFY"] rest2 _)
                                      rw [hL, hR, hAtom]
                                      cases hStep : runOps [.opcode "OP_EQUALVERIFY"]
                                          { stack := .vBytes b :: .vBytes a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } with
                                      | error _ => rfl
                                      | ok s1 =>
                                          have hM1 := checkStackTypesIf_preserves [.opcode "OP_EQUALVERIFY"]
                                            (.tBytes :: .tBytes :: tr, alt) (tr, alt) _ s1 hMatch
                                            (by simp [checkStackTypesIf, checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, opcodeSigTable, applyOpcodeSig]) hStep
                                          exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) (tr, alt) st' s1 hRest2NoIf hM1 hChkRest
                                  | _ => exact False.elim hMatch.1.2.1
                              | _ => exact False.elim hMatch.1.1
          · have hApp : applyEqualVerifyFuse (op :: rest) = op :: applyEqualVerifyFuse rest := by
              rw [applyEqualVerifyFuse.eq_3 op rest (by
                intro r2 h1 h2; exact hFuse ⟨h1, r2, h2⟩)]
            by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
            · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
              have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
              have hSz2 : sizeOf rest2 < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
              have hApp2 : applyEqualVerifyFuse (.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) =
                  [.push (.bigint d), .opcode "OP_ROLL"] ++ applyEqualVerifyFuse rest2 := by
                rw [hApp]; simp only [List.cons_append, List.nil_append]
                rw [applyEqualVerifyFuse.eq_3 (.opcode "OP_ROLL") rest2 (by intro _ h1 _; exact absurd (StackOp.opcode.inj h1) (by decide))]
              obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_roll_step d rest2 st st' s hMatch hChk
              rw [hApp2, Stack.Eval.runOps_append]
              change _ = runOps ([.push (.bigint d), .opcode "OP_ROLL"] ++ rest2) s
              rw [Stack.Eval.runOps_append]
              cases hR : runOps [.push (.bigint d), .opcode "OP_ROLL"] s with
              | error _ => rfl
              | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
            · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
              · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                have hSz2 : sizeOf rest2 < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
                have hApp2 : applyEqualVerifyFuse (.push (.bigint d) :: .opcode "OP_PICK" :: rest2) =
                    [.push (.bigint d), .opcode "OP_PICK"] ++ applyEqualVerifyFuse rest2 := by
                  rw [hApp]; simp only [List.cons_append, List.nil_append]
                  rw [applyEqualVerifyFuse.eq_3 (.opcode "OP_PICK") rest2 (by intro _ h1 _; exact absurd (StackOp.opcode.inj h1) (by decide))]
                obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_pick_step d rest2 st st' s hMatch hChk
                rw [hApp2, Stack.Eval.runOps_append]
                change _ = runOps ([.push (.bigint d), .opcode "OP_PICK"] ++ rest2) s
                rw [Stack.Eval.runOps_append]
                cases hR : runOps [.push (.bigint d), .opcode "OP_PICK"] s with
                | error _ => rfl
                | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
              · have hStepChk : ∃ st1, checkNonIfOpTypeAlt op st = some st1 ∧ checkStackTypesIf rest st1 = some st' := by
                  rw [checkStackTypesIf.eq_4 st op rest
                    (fun d r2 h1 h2 => hRoll ⟨d, r2, h1, h2⟩)
                    (fun d r2 h1 h2 => hPick ⟨d, r2, h1, h2⟩)] at hChk
                  have hEqOp : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
                    cases op with
                    | ifOp t e => exact absurd rfl (hOpNotIf t e)
                    | _ => unfold checkStackOpTypeIf; rfl
                  rw [hEqOp] at hChk
                  cases h1 : checkNonIfOpTypeAlt op st with
                  | none => simp [h1] at hChk
                  | some st1 => simp only [h1] at hChk; exact ⟨st1, rfl, hChk⟩
                obtain ⟨st1, h1, h2⟩ := hStepChk
                have hSz1 : sizeOf rest < sz := by simp only [List.cons.sizeOf_spec] at hSz; omega
                rw [hApp, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf]
                cases hS : stepNonIf op s with
                | error _ => rfl
                | ok s1 =>
                    exact ih (sizeOf rest) hSz1 rest (Nat.le_refl _) st1 st' s1 hRestNoIf
                      (checkNonIfOpTypeAlt_preserves op st st1 s s1 hMatch h1 hS) h2
  exact hInd (sizeOf ops) ops (Nat.le_refl _)

private theorem applyDoubleSwap_sound_of_checkIf :
    ∀ (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState),
      noIfOp ops →
      StackAltMatch s st →
      checkStackTypesIf ops st = some st' →
      runOps (applyDoubleSwap ops) s = runOps ops s := by
  intro ops
  suffices h : ∀ (sz : Nat) (ops : List StackOp), sizeOf ops ≤ sz →
      ∀ (st st' : List ValType × List ValType) (s : StackState),
        noIfOp ops → StackAltMatch s st → checkStackTypesIf ops st = some st' →
        runOps (applyDoubleSwap ops) s = runOps ops s from
    fun st st' s hNoIf hMatch hChk => h (sizeOf ops) ops (Nat.le_refl _) st st' s hNoIf hMatch hChk
  intro sz
  induction sz using Nat.strongRecOn with
  | ind n ih =>
      intro ops hSz st st' s hNoIf hMatch hChk
      cases ops with
      | nil => rfl
      | cons op rest =>
          have ⟨hOpNotIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
          by_cases hDsw : op = .swap ∧ ∃ rest2, rest = .swap :: rest2
          · obtain ⟨rfl, rest2, rfl⟩ := hDsw
            have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
            have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
            have hApp : applyDoubleSwap (.swap :: .swap :: rest2) = applyDoubleSwap rest2 := rfl
            rw [checkStackTypesIf.eq_4 st .swap (.swap :: rest2)
              (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
            rcases st with ⟨ts, alt⟩
            cases ts with
            | nil => simp [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType] at hChk
            | cons t0 tr1 =>
                cases tr1 with
                | nil => simp [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType] at hChk
                | cons t1 tr =>
                    simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
                    rw [checkStackTypesIf.eq_4 (t1 :: t0 :: tr, alt) .swap rest2
                      (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
                    simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
                    cases s with | mk stk sAlt o p pre =>
                    cases stk with
                    | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                    | cons v0 sr1 =>
                        cases sr1 with
                        | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                        | cons v1 sr =>
                            rw [hApp]
                            have hR : runOps (.swap :: .swap :: rest2)
                                { stack := v0 :: v1 :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                runOps rest2
                                { stack := v0 :: v1 :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                              rw [Stack.Eval.runOps_cons_nonIf_eq .swap _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, applySwap]
                              rw [Stack.Eval.runOps_cons_nonIf_eq .swap _ _ (fun _ _ h => by cases h)]
                              rfl
                            rw [hR]
                            exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) (t0 :: t1 :: tr, alt) st' _ hRest2NoIf hMatch hChk
          · have hApp : applyDoubleSwap (op :: rest) = op :: applyDoubleSwap rest := by
              rw [applyDoubleSwap.eq_3 op rest (by intro r2 h1 h2; exact hDsw ⟨h1, r2, h2⟩)]
            by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
            · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
              have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
              have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
              have hApp2 : applyDoubleSwap (.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) =
                  [.push (.bigint d), .opcode "OP_ROLL"] ++ applyDoubleSwap rest2 := by
                rw [hApp]; simp only [List.cons_append, List.nil_append]
                rw [applyDoubleSwap.eq_3 (.opcode "OP_ROLL") rest2 (by intro _ h1 _; cases h1)]
              obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_roll_step d rest2 st st' s hMatch hChk
              rw [hApp2, Stack.Eval.runOps_append]
              change _ = runOps ([.push (.bigint d), .opcode "OP_ROLL"] ++ rest2) s
              rw [Stack.Eval.runOps_append]
              cases hR : runOps [.push (.bigint d), .opcode "OP_ROLL"] s with
              | error _ => rfl
              | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
            · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
              · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                have hApp2 : applyDoubleSwap (.push (.bigint d) :: .opcode "OP_PICK" :: rest2) =
                    [.push (.bigint d), .opcode "OP_PICK"] ++ applyDoubleSwap rest2 := by
                  rw [hApp]; simp only [List.cons_append, List.nil_append]
                  rw [applyDoubleSwap.eq_3 (.opcode "OP_PICK") rest2 (by intro _ h1 _; cases h1)]
                obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_pick_step d rest2 st st' s hMatch hChk
                rw [hApp2, Stack.Eval.runOps_append]
                change _ = runOps ([.push (.bigint d), .opcode "OP_PICK"] ++ rest2) s
                rw [Stack.Eval.runOps_append]
                cases hR : runOps [.push (.bigint d), .opcode "OP_PICK"] s with
                | error _ => rfl
                | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
              · have hStepChk : ∃ st1, checkNonIfOpTypeAlt op st = some st1 ∧ checkStackTypesIf rest st1 = some st' := by
                  rw [checkStackTypesIf.eq_4 st op rest
                    (fun d r2 h1 h2 => hRoll ⟨d, r2, h1, h2⟩)
                    (fun d r2 h1 h2 => hPick ⟨d, r2, h1, h2⟩)] at hChk
                  have hEqOp : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
                    cases op with
                    | ifOp t e => exact absurd rfl (hOpNotIf t e)
                    | _ => unfold checkStackOpTypeIf; rfl
                  rw [hEqOp] at hChk
                  cases h1 : checkNonIfOpTypeAlt op st with
                  | none => simp [h1] at hChk
                  | some st1 => simp only [h1] at hChk; exact ⟨st1, rfl, hChk⟩
                obtain ⟨st1, h1, h2⟩ := hStepChk
                have hSz1 : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                rw [hApp, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf]
                cases hS : stepNonIf op s with
                | error _ => rfl
                | ok sMid =>
                    exact ih (sizeOf rest) hSz1 rest (Nat.le_refl _) st1 st' sMid hRestNoIf
                      (checkNonIfOpTypeAlt_preserves op st st1 s sMid hMatch h1 hS) h2

private theorem applyDoubleDrop_sound_of_checkIf :
    ∀ (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState),
      noIfOp ops →
      StackAltMatch s st →
      checkStackTypesIf ops st = some st' →
      runOps (applyDoubleDrop ops) s = runOps ops s := by
  intro ops
  suffices h : ∀ (sz : Nat) (ops : List StackOp), sizeOf ops ≤ sz →
      ∀ (st st' : List ValType × List ValType) (s : StackState),
        noIfOp ops → StackAltMatch s st → checkStackTypesIf ops st = some st' →
        runOps (applyDoubleDrop ops) s = runOps ops s from
    fun st st' s hNoIf hMatch hChk => h (sizeOf ops) ops (Nat.le_refl _) st st' s hNoIf hMatch hChk
  intro sz
  induction sz using Nat.strongRecOn with
  | ind n ih =>
      intro ops hSz st st' s hNoIf hMatch hChk
      cases ops with
      | nil => rfl
      | cons op rest =>
          have ⟨hOpNotIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
          by_cases hDdr : op = .drop ∧ ∃ rest2, rest = .drop :: rest2
          · obtain ⟨rfl, rest2, rfl⟩ := hDdr
            have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
            have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
            have hApp : applyDoubleDrop (.drop :: .drop :: rest2) = .opcode "OP_2DROP" :: applyDoubleDrop rest2 := rfl
            rw [checkStackTypesIf.eq_4 st .drop (.drop :: rest2)
              (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
            rcases st with ⟨ts, alt⟩
            cases ts with
            | nil => simp [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType] at hChk
            | cons t0 tr1 =>
                cases tr1 with
                | nil =>
                    simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
                    rw [checkStackTypesIf.eq_4 ([], alt) .drop rest2
                      (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
                    simp [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType] at hChk
                | cons t1 tr =>
                    simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
                    rw [checkStackTypesIf.eq_4 (t1 :: tr, alt) .drop rest2
                      (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
                    simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
                    cases s with | mk stk sAlt o p pre =>
                    cases stk with
                    | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                    | cons v0 sr1 =>
                        cases sr1 with
                        | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                        | cons v1 sr =>
                            rw [hApp]
                            have hL : runOps (.opcode "OP_2DROP" :: applyDoubleDrop rest2)
                                { stack := v0 :: v1 :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                runOps (applyDoubleDrop rest2)
                                { stack := sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_2DROP") _ _ (fun _ _ h => by cases h)]
                              rfl
                            have hR : runOps (.drop :: .drop :: rest2)
                                { stack := v0 :: v1 :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                runOps rest2
                                { stack := sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                              rw [Stack.Eval.runOps_cons_nonIf_eq .drop _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, applyDrop]
                              rw [Stack.Eval.runOps_cons_nonIf_eq .drop _ _ (fun _ _ h => by cases h)]
                              rfl
                            rw [hL, hR]
                            have hM2 : StackAltMatch { stack := sr, altstack := sAlt, outputs := o, props := p, preimage := pre } (tr, alt) :=
                              ⟨hMatch.1.2.2, hMatch.2⟩
                            exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) (tr, alt) st' _ hRest2NoIf hM2 hChk
          · have hApp : applyDoubleDrop (op :: rest) = op :: applyDoubleDrop rest := by
              rw [applyDoubleDrop.eq_3 op rest (by intro r2 h1 h2; exact hDdr ⟨h1, r2, h2⟩)]
            by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
            · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
              have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
              have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
              have hApp2 : applyDoubleDrop (.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) =
                  [.push (.bigint d), .opcode "OP_ROLL"] ++ applyDoubleDrop rest2 := by
                rw [hApp]; simp only [List.cons_append, List.nil_append]
                rw [applyDoubleDrop.eq_3 (.opcode "OP_ROLL") rest2 (by intro _ h1 _; cases h1)]
              obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_roll_step d rest2 st st' s hMatch hChk
              rw [hApp2, Stack.Eval.runOps_append]
              change _ = runOps ([.push (.bigint d), .opcode "OP_ROLL"] ++ rest2) s
              rw [Stack.Eval.runOps_append]
              cases hR : runOps [.push (.bigint d), .opcode "OP_ROLL"] s with
              | error _ => rfl
              | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
            · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
              · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                have hApp2 : applyDoubleDrop (.push (.bigint d) :: .opcode "OP_PICK" :: rest2) =
                    [.push (.bigint d), .opcode "OP_PICK"] ++ applyDoubleDrop rest2 := by
                  rw [hApp]; simp only [List.cons_append, List.nil_append]
                  rw [applyDoubleDrop.eq_3 (.opcode "OP_PICK") rest2 (by intro _ h1 _; cases h1)]
                obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_pick_step d rest2 st st' s hMatch hChk
                rw [hApp2, Stack.Eval.runOps_append]
                change _ = runOps ([.push (.bigint d), .opcode "OP_PICK"] ++ rest2) s
                rw [Stack.Eval.runOps_append]
                cases hR : runOps [.push (.bigint d), .opcode "OP_PICK"] s with
                | error _ => rfl
                | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
              · have hStepChk : ∃ st1, checkNonIfOpTypeAlt op st = some st1 ∧ checkStackTypesIf rest st1 = some st' := by
                  rw [checkStackTypesIf.eq_4 st op rest
                    (fun d r2 h1 h2 => hRoll ⟨d, r2, h1, h2⟩)
                    (fun d r2 h1 h2 => hPick ⟨d, r2, h1, h2⟩)] at hChk
                  have hEqOp : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
                    cases op with
                    | ifOp t e => exact absurd rfl (hOpNotIf t e)
                    | _ => unfold checkStackOpTypeIf; rfl
                  rw [hEqOp] at hChk
                  cases h1 : checkNonIfOpTypeAlt op st with
                  | none => simp [h1] at hChk
                  | some st1 => simp only [h1] at hChk; exact ⟨st1, rfl, hChk⟩
                obtain ⟨st1, h1, h2⟩ := hStepChk
                have hSz1 : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                rw [hApp, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf]
                cases hS : stepNonIf op s with
                | error _ => rfl
                | ok sMid =>
                    exact ih (sizeOf rest) hSz1 rest (Nat.le_refl _) st1 st' sMid hRestNoIf
                      (checkNonIfOpTypeAlt_preserves op st st1 s sMid hMatch h1 hS) h2

private theorem checkStackOpTypeIf_numEqual (ts alt : List ValType) :
    checkStackOpTypeIf (.opcode "OP_NUMEQUAL") (.tInt :: ts, alt) =
      match ts with | .tInt :: tr => some (.tBool :: tr, alt) | _ => none := by
  unfold checkStackOpTypeIf
  cases ts with
  | nil => rfl
  | cons t tr => cases t <;> rfl

private theorem checkStackOpTypeIf_verify (ts alt : List ValType) :
    checkStackOpTypeIf (.opcode "OP_VERIFY") (.tBool :: ts, alt) = some (ts, alt) := by
  unfold checkStackOpTypeIf; rfl

private theorem applyZeroNumEqual_sound_of_checkIf :
    ∀ (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState),
      noIfOp ops →
      StackAltMatch s st →
      checkStackTypesIf ops st = some st' →
      runOps (applyZeroNumEqual ops) s = runOps ops s := by
  intro ops
  suffices h : ∀ (sz : Nat) (ops : List StackOp), sizeOf ops ≤ sz →
      ∀ (st st' : List ValType × List ValType) (s : StackState),
        noIfOp ops → StackAltMatch s st → checkStackTypesIf ops st = some st' →
        runOps (applyZeroNumEqual ops) s = runOps ops s from
    fun st st' s hNoIf hMatch hChk => h (sizeOf ops) ops (Nat.le_refl _) st st' s hNoIf hMatch hChk
  intro sz
  induction sz using Nat.strongRecOn with
  | ind n ih =>
      intro ops hSz st st' s hNoIf hMatch hChk
      cases ops with
      | nil => rfl
      | cons op rest =>
          have ⟨hOpNotIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
          by_cases hV : op = .push (.bigint 0) ∧ ∃ rest3, rest = .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: rest3
          · obtain ⟨rfl, rest3, rfl⟩ := hV
            have hRest2NoIf : noIfOp (.opcode "OP_VERIFY" :: rest3) := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
            have hRest3NoIf : noIfOp rest3 := ((noIfOp_cons_iff _ _).mp hRest2NoIf).2
            have hSz3 : sizeOf rest3 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
            have hApp : applyZeroNumEqual (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: rest3) =
                [.push (.bigint 0), .opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"] ++ applyZeroNumEqual rest3 := rfl
            rw [checkStackTypesIf.eq_4 st (.push (.bigint 0)) _ (by intro _ _ _ h; simp at h) (by intro _ _ _ h; simp at h)] at hChk
            simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
            rw [checkStackTypesIf.eq_4 _ (.opcode "OP_NUMEQUAL") _ (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
            rcases st with ⟨ts, alt⟩
            rw [checkStackOpTypeIf_numEqual ts alt] at hChk
            cases ts with
            | nil => simp at hChk
            | cons t0 tr =>
                cases t0 with
                | tBool | tBytes => simp at hChk
                | tInt =>
                    simp only at hChk
                    rw [checkStackTypesIf.eq_4 _ (.opcode "OP_VERIFY") _ (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
                    rw [checkStackOpTypeIf_verify tr alt] at hChk
                    simp only at hChk
                    have hPre : checkStackTypesIf [.push (.bigint 0), .opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"] (.tInt :: tr, alt) = some (tr, alt) := by
                      rw [checkStackTypesIf.eq_4 _ (.push (.bigint 0)) _ (by intro _ _ _ h; simp at h) (by intro _ _ _ h; simp at h)]
                      simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some]
                      rw [checkStackTypesIf.eq_4 _ (.opcode "OP_NUMEQUAL") _ (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)]
                      rw [checkStackOpTypeIf_numEqual (.tInt :: tr) alt]
                      simp only
                      rw [checkStackTypesIf.eq_4 _ (.opcode "OP_VERIFY") _ (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)]
                      rw [checkStackOpTypeIf_verify tr alt]
                      simp [checkStackTypesIf]
                    rw [hApp, Stack.Eval.runOps_append]
                    change _ = runOps ([.push (.bigint 0), .opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"] ++ rest3) s
                    rw [Stack.Eval.runOps_append]
                    cases hR : runOps [.push (.bigint 0), .opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"] s with
                    | error _ => rfl
                    | ok sMid =>
                        exact ih (sizeOf rest3) hSz3 rest3 (Nat.le_refl _) (tr, alt) st' sMid hRest3NoIf
                          (checkStackTypesIf_preserves _ _ _ s sMid hMatch hPre hR) hChk
          · by_cases hZ : op = .push (.bigint 0) ∧ ∃ rest2, rest = .opcode "OP_NUMEQUAL" :: rest2
            · obtain ⟨rfl, rest2, rfl⟩ := hZ
              have hNoVer : ∀ rest3, rest2 ≠ .opcode "OP_VERIFY" :: rest3 := fun rest3 hEq =>
                hV ⟨rfl, rest3, congrArg (List.cons (.opcode "OP_NUMEQUAL")) hEq⟩
              have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
              have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
              have hApp : applyZeroNumEqual (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: rest2) =
                  .opcode "OP_NOT" :: applyZeroNumEqual rest2 :=
                applyZeroNumEqual.eq_3 rest2 (fun r3 hEq => hNoVer r3 hEq)
              rw [checkStackTypesIf.eq_4 st (.push (.bigint 0)) _ (by intro _ _ _ h; simp at h) (by intro _ _ _ h; simp at h)] at hChk
              simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
              rw [checkStackTypesIf.eq_4 _ (.opcode "OP_NUMEQUAL") _ (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
              rcases st with ⟨ts, alt⟩
              rw [checkStackOpTypeIf_numEqual ts alt] at hChk
              cases ts with
              | nil => simp at hChk
              | cons t0 tr =>
                  cases t0 with
                  | tBool | tBytes => simp at hChk
                  | tInt =>
                      simp only at hChk
                      cases s with | mk stk sAlt o p pre =>
                      cases stk with
                      | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                      | cons v0 sr =>
                          cases v0 with
                          | vBigint a =>
                              rw [hApp]
                              have hL : runOps (.opcode "OP_NOT" :: applyZeroNumEqual rest2)
                                  { stack := .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                  runOps (applyZeroNumEqual rest2)
                                  { stack := .vBool (decide (a = 0)) :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                                rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_NOT") _ _ (fun _ _ h => by cases h)]
                                simp [stepNonIf, runOpcode, StackState.pop?, asBool?, StackState.push]
                              have hR : runOps (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: rest2)
                                  { stack := .vBigint a :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                  runOps rest2
                                  { stack := .vBool (decide (a = 0)) :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                                rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint 0)) _ _ (fun _ _ h => by cases h)]
                                simp only [stepNonIf, StackState.push]
                                rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_NUMEQUAL") _ _ (fun _ _ h => by cases h)]
                                simp [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, asNum?, asInt?, StackState.push]
                              rw [hL, hR]
                              exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) (.tBool :: tr, alt) st' _ hRest2NoIf
                                ⟨⟨trivial, hMatch.1.2⟩, hMatch.2⟩ hChk
                          | _ => exact False.elim hMatch.1.1
            · have hApp : applyZeroNumEqual (op :: rest) = op :: applyZeroNumEqual rest := by
                rw [applyZeroNumEqual.eq_4 op rest
                  (fun r3 h1 h2 => hV ⟨h1, r3, h2⟩)
                  (fun r2 h1 h2 => hZ ⟨h1, r2, h2⟩)]
              by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
              · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
                have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                have hApp2 : applyZeroNumEqual (.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) =
                    [.push (.bigint d), .opcode "OP_ROLL"] ++ applyZeroNumEqual rest2 := by
                  rw [hApp]; simp only [List.cons_append, List.nil_append]
                  rw [applyZeroNumEqual.eq_4 (.opcode "OP_ROLL") rest2 (fun _ h1 _ => by cases h1) (fun _ h1 _ => by cases h1)]
                obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_roll_step d rest2 st st' s hMatch hChk
                rw [hApp2, Stack.Eval.runOps_append]
                change _ = runOps ([.push (.bigint d), .opcode "OP_ROLL"] ++ rest2) s
                rw [Stack.Eval.runOps_append]
                cases hR : runOps [.push (.bigint d), .opcode "OP_ROLL"] s with
                | error _ => rfl
                | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
              · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
                · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                  have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                  have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                  have hApp2 : applyZeroNumEqual (.push (.bigint d) :: .opcode "OP_PICK" :: rest2) =
                      [.push (.bigint d), .opcode "OP_PICK"] ++ applyZeroNumEqual rest2 := by
                    rw [hApp]; simp only [List.cons_append, List.nil_append]
                    rw [applyZeroNumEqual.eq_4 (.opcode "OP_PICK") rest2 (fun _ h1 _ => by cases h1) (fun _ h1 _ => by cases h1)]
                  obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_pick_step d rest2 st st' s hMatch hChk
                  rw [hApp2, Stack.Eval.runOps_append]
                  change _ = runOps ([.push (.bigint d), .opcode "OP_PICK"] ++ rest2) s
                  rw [Stack.Eval.runOps_append]
                  cases hR : runOps [.push (.bigint d), .opcode "OP_PICK"] s with
                  | error _ => rfl
                  | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
                · have hStepChk : ∃ st1, checkNonIfOpTypeAlt op st = some st1 ∧ checkStackTypesIf rest st1 = some st' := by
                    rw [checkStackTypesIf.eq_4 st op rest
                      (fun d r2 h1 h2 => hRoll ⟨d, r2, h1, h2⟩)
                      (fun d r2 h1 h2 => hPick ⟨d, r2, h1, h2⟩)] at hChk
                    have hEqOp : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
                      cases op with
                      | ifOp t e => exact absurd rfl (hOpNotIf t e)
                      | _ => unfold checkStackOpTypeIf; rfl
                    rw [hEqOp] at hChk
                    cases h1 : checkNonIfOpTypeAlt op st with
                    | none => simp [h1] at hChk
                    | some st1 => simp only [h1] at hChk; exact ⟨st1, rfl, hChk⟩
                  obtain ⟨st1, h1, h2⟩ := hStepChk
                  have hSz1 : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                  rw [hApp, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf]
                  cases hS : stepNonIf op s with
                  | error _ => rfl
                  | ok sMid =>
                      exact ih (sizeOf rest) hSz1 rest (Nat.le_refl _) st1 st' sMid hRestNoIf
                        (checkNonIfOpTypeAlt_preserves op st st1 s sMid hMatch h1 hS) h2

/-- Segment gate for `peepholePassAllFlat` on a flat `noIfOp` segment (altstack-aware). -/
def passAllSegOK (seg : List StackOp) (st : List ValType × List ValType) : Bool :=
  let stage16 := applyZeroNumEqual (passAllInner15 seg)
  let stage17 := applyNumEqualVerifyFuse stage16
  let stage18 := applyCheckSigVerifyFuse stage17
  let stage19 := applyEqualVerifyFuse stage18
  stackOpsEqIf (peepholePassAllFlat seg) seg ||
  (stackOpsEqIf stage16 (applyDoubleSwap seg) &&
   (checkStackTypesIf seg st).isSome &&
   (stackOpsEqIf stage19 stage16 ||
    ((checkStackTypesIf stage16 st).isSome &&
     (checkStackTypesIf stage17 st).isSome &&
     (checkStackTypesIf stage18 st).isSome))) ||
  (stackOpsEqIf stage16 (applyZeroNumEqual (applyDoubleSwap seg)) &&
   (checkStackTypesIf seg st).isSome &&
   (checkStackTypesIf (applyDoubleSwap seg) st).isSome &&
   (stackOpsEqIf stage19 stage16 ||
    ((checkStackTypesIf stage16 st).isSome &&
     (checkStackTypesIf stage17 st).isSome &&
     (checkStackTypesIf stage18 st).isSome))) ||
  (stackOpsEqIf stage16 (applyZeroNumEqual (applyDoubleDrop (applyDoubleSwap seg))) &&
   (checkStackTypesIf seg st).isSome &&
   (checkStackTypesIf (applyDoubleSwap seg) st).isSome &&
   (checkStackTypesIf (applyDoubleDrop (applyDoubleSwap seg)) st).isSome &&
   (stackOpsEqIf stage19 stage16 ||
    ((checkStackTypesIf stage16 st).isSome &&
     (checkStackTypesIf stage17 st).isSome &&
     (checkStackTypesIf stage18 st).isSome))) ||
  ((checkStackTypesAlt seg st).isSome &&
   (stackOpsEqIf stage19 stage16 ||
    ((checkStackTypesAlt stage16 st).isSome && (checkStackTypesAlt stage18 st).isSome) ||
    ((checkStackTypesIf stage16 st).isSome &&
     (checkStackTypesIf stage17 st).isSome &&
     (checkStackTypesIf stage18 st).isSome)))

/-- Local copy of the 16-rule inner chain soundness (avoiding edits to upstream `FlatAndShapes.lean`). -/
private theorem inner16_sound_and_preserves (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    noIfOp (applyZeroNumEqual (passAllInner15 ops)) ∧
    runOps (applyZeroNumEqual (passAllInner15 ops)) s = runOps ops s := by
  have stage1 : noIfOp (passStage1 ops) ∧ wellTypedRun (passStage1 ops) s ∧
      runOps (passStage1 ops) s = runOps ops s := by
    rw [passStage1_def]
    have s1 := dropAfterPush_pass_sound ops hNoIf s
    have n1 := applyDropAfterPush_preserves_noIfOp ops hNoIf
    have w1 := applyDropAfterPush_preserves_wellTypedRun ops hNoIf s hWT
    have s2 := dupDrop_pass_sound _ n1 s w1
    have n2 := applyDupDrop_preserves_noIfOp _ n1
    have w2 := applyDupDrop_preserves_wellTypedRun _ n1 s w1
    have s3 := doubleSwap_pass_sound _ n2 s w2
    have n3 := applyDoubleSwap_preserves_noIfOp _ n2
    have w3 := applyDoubleSwap_preserves_wellTypedRun _ n2 s w2
    have s4 := pushPushAdd_pass_sound _ n3 s w3
    have n4 := applyPushPushAdd_preserves_noIfOp _ n3
    have w4 := applyPushPushAdd_preserves_wellTypedRun _ n3 s w3
    exact ⟨n4, w4, s4.trans (s3.trans (s2.trans s1))⟩
  have stage2 : noIfOp (passStage2 (passStage1 ops)) ∧
      wellTypedRun (passStage2 (passStage1 ops)) s ∧
      runOps (passStage2 (passStage1 ops)) s = runOps (passStage1 ops) s := by
    rw [passStage2_def]
    have s1 := pushPushSub_pass_sound _ stage1.1 s stage1.2.1
    have n1 := applyPushPushSub_preserves_noIfOp _ stage1.1
    have w1 := applyPushPushSub_preserves_wellTypedRun _ stage1.1 s stage1.2.1
    have s2 := pushPushMul_pass_sound _ n1 s w1
    have n2 := applyPushPushMul_preserves_noIfOp _ n1
    have w2 := applyPushPushMul_preserves_wellTypedRun _ n1 s w1
    exact ⟨n2, w2, s2.trans s1⟩
  have stage3 : noIfOp (passStage3 (passStage2 (passStage1 ops))) ∧
      wellTypedRun (passStage3 (passStage2 (passStage1 ops))) s ∧
      runOps (passStage3 (passStage2 (passStage1 ops))) s = runOps (passStage2 (passStage1 ops)) s := by
    rw [passStage3_def]
    have s1 := oneAdd_pass_sound _ stage2.1 s stage2.2.1
    have n1 := applyOneAdd_preserves_noIfOp _ stage2.1
    have w1 := applyOneAdd_preserves_wellTypedRun _ stage2.1 s stage2.2.1
    have s2 := oneSub_pass_sound _ n1 s w1
    have n2 := applyOneSub_preserves_noIfOp _ n1
    have w2 := applyOneSub_preserves_wellTypedRun _ n1 s w1
    have s3 := guardedDoubleNot_pass_sound _ n2 s w2
    have n3 := applyGuardedDoubleNot_preserves_noIfOp _ n2
    have w3 := applyGuardedDoubleNot_preserves_wellTypedRun _ n2 s w2
    exact ⟨n3, w3, s3.trans (s2.trans s1)⟩
  have stage4 : noIfOp (passStage4 (passStage3 (passStage2 (passStage1 ops)))) ∧
      wellTypedRun (passStage4 (passStage3 (passStage2 (passStage1 ops)))) s ∧
      runOps (passStage4 (passStage3 (passStage2 (passStage1 ops)))) s =
        runOps (passStage3 (passStage2 (passStage1 ops))) s := by
    rw [passStage4_def]
    have s1 := doubleOver_pass_sound _ stage3.1 s stage3.2.1
    have n1 := applyDoubleOver_preserves_noIfOp _ stage3.1
    have w1 := applyDoubleOver_preserves_wellTypedRun _ stage3.1 s stage3.2.1
    have s2 := doubleDrop_pass_sound _ n1 s w1
    have n2 := applyDoubleDrop_preserves_noIfOp _ n1
    have w2 := applyDoubleDrop_preserves_wellTypedRun _ n1 s w1
    have s3 := doubleSha256_pass_sound _ n2 s w2
    have n3 := applyDoubleSha256_preserves_noIfOp _ n2
    have w3 := applyDoubleSha256_preserves_wellTypedRun _ n2 s w2
    have s4 := checkMultiSigVerifyFuse_pass_sound _ n3 s w3
    have n4 := applyCheckMultiSigVerifyFuse_preserves_noIfOp _ n3
    have w4 := applyCheckMultiSigVerifyFuse_preserves_wellTypedRun _ n3 s w3
    exact ⟨n4, w4, s4.trans (s3.trans (s2.trans s1))⟩
  rw [passAllInner15_def]
  have h16 := zeroNumEqual_pass_sound _ stage4.1 s stage4.2.1
  exact ⟨applyZeroNumEqual_preserves_noIfOp _ stage4.1,
    h16.trans (stage4.2.2.trans (stage3.2.2.trans (stage2.2.2.trans stage1.2.2)))⟩

private theorem passAllSegOK_flat_sound (seg : List StackOp) (st : List ValType × List ValType) (s : StackState)
    (hNoIf : noIfOp seg) (hOK : passAllSegOK seg st = true) (hMatch : StackAltMatch s st) :
    runOps (peepholePassAllFlat seg) s = runOps seg s := by
  unfold passAllSegOK at hOK
  simp only [Bool.and_eq_true, Bool.or_eq_true, Option.isSome_iff_exists] at hOK
  rcases hOK with (((hNoop | ⟨⟨hDswEq, ⟨t0, hChk0⟩⟩, hTailIf⟩) | ⟨⟨⟨hDswZneEq, ⟨t0, hChk0⟩⟩, ⟨t0b, hChk0b⟩⟩, hTailIf⟩) | ⟨⟨⟨⟨hDswDdrZneEq, ⟨t0, hChk0⟩⟩, ⟨t0b, hChk0b⟩⟩, ⟨t0c, hChk0c⟩⟩, hTailIf⟩) | ⟨⟨t1, h1⟩, hTail⟩
  · rw [stackOpsEqIf_sound _ _ hNoop]
  · have h16Eq : applyZeroNumEqual (passAllInner15 seg) = applyDoubleSwap seg :=
      stackOpsEqIf_sound _ _ hDswEq
    have hE16 : runOps (applyZeroNumEqual (passAllInner15 seg)) s = runOps seg s := by
      rw [h16Eq]; exact applyDoubleSwap_sound_of_checkIf seg st t0 s hNoIf hMatch hChk0
    have h16NoIf : noIfOp (applyZeroNumEqual (passAllInner15 seg)) := by
      rw [h16Eq]; exact applyDoubleSwap_preserves_noIfOp seg hNoIf
    rcases hTailIf with hEq19 | ⟨⟨⟨t16, h16⟩, ⟨t17, h17⟩⟩, ⟨t18, h18⟩⟩
    · have hEq : peepholePassAllFlat seg = applyZeroNumEqual (passAllInner15 seg) := by
        rw [peepholePassAllFlat_eq_outer_inner]
        exact stackOpsEqIf_sound _ _ hEq19
      rw [hEq]; exact hE16
    · rw [peepholePassAllFlat_eq_outer_inner]
      have h17NoIf := applyNumEqualVerifyFuse_preserves_noIfOp _ h16NoIf
      have h18NoIf := applyCheckSigVerifyFuse_preserves_noIfOp _ h17NoIf
      have hE17 := applyNumEqualVerifyFuse_sound_of_checkIf _ st t16 s h16NoIf hMatch h16
      have hE18 := applyCheckSigVerifyFuse_sound_of_checkIf _ st t17 s h17NoIf hMatch h17
      have hE19 := applyEqualVerifyFuse_sound_of_checkIf _ st t18 s h18NoIf hMatch h18
      exact hE19.trans (hE18.trans (hE17.trans hE16))
  · have h16Eq : applyZeroNumEqual (passAllInner15 seg) = applyZeroNumEqual (applyDoubleSwap seg) :=
      stackOpsEqIf_sound _ _ hDswZneEq
    have hDswNoIf := applyDoubleSwap_preserves_noIfOp seg hNoIf
    have hE16 : runOps (applyZeroNumEqual (passAllInner15 seg)) s = runOps seg s := by
      rw [h16Eq]
      exact (applyZeroNumEqual_sound_of_checkIf (applyDoubleSwap seg) st t0b s hDswNoIf hMatch hChk0b).trans
        (applyDoubleSwap_sound_of_checkIf seg st t0 s hNoIf hMatch hChk0)
    have h16NoIf : noIfOp (applyZeroNumEqual (passAllInner15 seg)) := by
      rw [h16Eq]; exact applyZeroNumEqual_preserves_noIfOp _ hDswNoIf
    rcases hTailIf with hEq19 | ⟨⟨⟨t16, h16⟩, ⟨t17, h17⟩⟩, ⟨t18, h18⟩⟩
    · have hEq : peepholePassAllFlat seg = applyZeroNumEqual (passAllInner15 seg) := by
        rw [peepholePassAllFlat_eq_outer_inner]
        exact stackOpsEqIf_sound _ _ hEq19
      rw [hEq]; exact hE16
    · rw [peepholePassAllFlat_eq_outer_inner]
      have h17NoIf := applyNumEqualVerifyFuse_preserves_noIfOp _ h16NoIf
      have h18NoIf := applyCheckSigVerifyFuse_preserves_noIfOp _ h17NoIf
      have hE17 := applyNumEqualVerifyFuse_sound_of_checkIf _ st t16 s h16NoIf hMatch h16
      have hE18 := applyCheckSigVerifyFuse_sound_of_checkIf _ st t17 s h17NoIf hMatch h17
      have hE19 := applyEqualVerifyFuse_sound_of_checkIf _ st t18 s h18NoIf hMatch h18
      exact hE19.trans (hE18.trans (hE17.trans hE16))
  · have h16Eq : applyZeroNumEqual (passAllInner15 seg) =
        applyZeroNumEqual (applyDoubleDrop (applyDoubleSwap seg)) :=
      stackOpsEqIf_sound _ _ hDswDdrZneEq
    have hDswNoIf := applyDoubleSwap_preserves_noIfOp seg hNoIf
    have hDdrNoIf := applyDoubleDrop_preserves_noIfOp _ hDswNoIf
    have hE16 : runOps (applyZeroNumEqual (passAllInner15 seg)) s = runOps seg s := by
      rw [h16Eq]
      exact (applyZeroNumEqual_sound_of_checkIf (applyDoubleDrop (applyDoubleSwap seg)) st t0c s hDdrNoIf hMatch hChk0c).trans
        ((applyDoubleDrop_sound_of_checkIf (applyDoubleSwap seg) st t0b s hDswNoIf hMatch hChk0b).trans
          (applyDoubleSwap_sound_of_checkIf seg st t0 s hNoIf hMatch hChk0))
    have h16NoIf : noIfOp (applyZeroNumEqual (passAllInner15 seg)) := by
      rw [h16Eq]; exact applyZeroNumEqual_preserves_noIfOp _ hDdrNoIf
    rcases hTailIf with hEq19 | ⟨⟨⟨t16, h16⟩, ⟨t17, h17⟩⟩, ⟨t18, h18⟩⟩
    · have hEq : peepholePassAllFlat seg = applyZeroNumEqual (passAllInner15 seg) := by
        rw [peepholePassAllFlat_eq_outer_inner]
        exact stackOpsEqIf_sound _ _ hEq19
      rw [hEq]; exact hE16
    · rw [peepholePassAllFlat_eq_outer_inner]
      have h17NoIf := applyNumEqualVerifyFuse_preserves_noIfOp _ h16NoIf
      have h18NoIf := applyCheckSigVerifyFuse_preserves_noIfOp _ h17NoIf
      have hE17 := applyNumEqualVerifyFuse_sound_of_checkIf _ st t16 s h16NoIf hMatch h16
      have hE18 := applyCheckSigVerifyFuse_sound_of_checkIf _ st t17 s h17NoIf hMatch h17
      have hE19 := applyEqualVerifyFuse_sound_of_checkIf _ st t18 s h18NoIf hMatch h18
      exact hE19.trans (hE18.trans (hE17.trans hE16))
  · have hs1 := checkStackTypesAlt_sound seg st t1 s hMatch h1
    rcases hTail with (hEq19 | ⟨⟨t2, h2⟩, ⟨t3, h3⟩⟩) | ⟨⟨⟨t16, h16⟩, ⟨t17, h17⟩⟩, ⟨t18, h18⟩⟩
    · have hEq : peepholePassAllFlat seg = applyZeroNumEqual (passAllInner15 seg) := by
        rw [peepholePassAllFlat_eq_outer_inner]
        exact stackOpsEqIf_sound _ _ hEq19
      rw [hEq]
      exact (inner16_sound_and_preserves seg hNoIf s hs1.1).2
    · have hs2 := checkStackTypesAlt_sound _ st t2 s hMatch h2
      have hs3 := checkStackTypesAlt_sound _ st t3 s hMatch h3
      exact peepholePassAllFlat_sound seg hNoIf s hs1.1 hs2.1 hs3.1 hs3.2.1
    · rw [peepholePassAllFlat_eq_outer_inner]
      have ⟨h16NoIf, hE16⟩ := inner16_sound_and_preserves seg hNoIf s hs1.1
      have h17NoIf := applyNumEqualVerifyFuse_preserves_noIfOp _ h16NoIf
      have h18NoIf := applyCheckSigVerifyFuse_preserves_noIfOp _ h17NoIf
      have hE17 := applyNumEqualVerifyFuse_sound_of_checkIf _ st t16 s h16NoIf hMatch h16
      have hE18 := applyCheckSigVerifyFuse_sound_of_checkIf _ st t17 s h17NoIf hMatch h17
      have hE19 := applyEqualVerifyFuse_sound_of_checkIf _ st t18 s h18NoIf hMatch h18
      exact hE19.trans (hE18.trans (hE17.trans hE16))

/-- Equivalence between `preprocessIfOps` and `List.map preprocessOp`. -/
private theorem preprocessOpListReversedAux_eq (ops acc : List StackOp) :
    preprocessOpListReversedAux ops acc = ops.reverse.map preprocessOp ++ acc := by
  induction ops generalizing acc with
  | nil => simp [preprocessOpListReversedAux]
  | cons op rest ih =>
      simp only [preprocessOpListReversedAux, List.reverse_cons, List.map_append, List.map_singleton,
        List.append_assoc, List.singleton_append]
      exact ih (preprocessOp op :: acc)

private theorem preprocessIfOps_eq_map (ops : List StackOp) :
    preprocessIfOps ops = ops.map preprocessOp := by
  unfold preprocessIfOps
  rw [preprocessOpListReversedAux_eq, List.append_nil, ← List.map_reverse, List.reverse_reverse]

private theorem postFoldList_eq_map : ∀ (ops : List StackOp), postFoldList ops = ops.map postFoldOp
  | [] => rfl
  | op :: rest => by simp [postFoldList, postFoldList_eq_map rest]

private theorem chainFoldListTRgo_eq (ops acc : List StackOp) :
    chainFoldListTRgo ops acc = acc.reverse ++ ops.map chainFoldOp := by
  induction ops generalizing acc with
  | nil => simp [chainFoldListTRgo]
  | cons op rest ih =>
      simp only [chainFoldListTRgo, ih, List.reverse_cons, List.map_cons, List.append_assoc,
        List.singleton_append]

private theorem rollPickListTRgo_eq (ops acc : List StackOp) :
    rollPickListTRgo ops acc = acc.reverse ++ ops.map rollPickOp := by
  induction ops generalizing acc with
  | nil => simp [rollPickListTRgo]
  | cons op rest ih =>
      simp only [rollPickListTRgo, ih, List.reverse_cons, List.map_cons, List.append_assoc,
        List.singleton_append]

mutual

/-- Recursive soundness gate for `peepholePassAll` across arbitrary nested `.ifOp` (altstack-aware). -/
def checkPassAllOp (op : StackOp) (st : List ValType × List ValType) :
    Option (List ValType × List ValType) :=
  match op with
  | .ifOp thn els =>
      match st.1 with
      | _ :: rest =>
          let stBody := (rest, st.2)
          if !checkPassAllIf thn stBody then none
          else
            match checkStackTypesIf thn stBody with
            | none => none
            | some stThn =>
                match els with
                | none => if stThn == stBody then some stThn else none
                | some eOps =>
                    if !checkPassAllIf eOps stBody then none
                    else
                      match checkStackTypesIf eOps stBody with
                      | some stEls => if stThn == stEls then some stThn else none
                      | none => none
      | [] => none
  | other => checkNonIfOpTypeAlt other st
termination_by (sizeOf op, 0)

def checkPassAllBranches : List StackOp → List ValType × List ValType → Option (List ValType × List ValType)
  | [], st => some st
  | .push (.bigint d) :: .opcode "OP_ROLL" :: rest, st =>
      if 0 ≤ d then
        match st.1[d.toNat]? with
        | some t => checkPassAllBranches rest (t :: st.1.eraseIdx d.toNat, st.2)
        | none => none
      else none
  | .push (.bigint d) :: .opcode "OP_PICK" :: rest, st =>
      if 0 ≤ d then
        match st.1[d.toNat]? with
        | some t => checkPassAllBranches rest (t :: st.1, st.2)
        | none => none
      else none
  | op :: rest, st =>
      match checkPassAllOp op st with
      | some st' => checkPassAllBranches rest st'
      | none => none
termination_by ops _ => (sizeOf ops, 0)

def checkPassAllIf (ops : List StackOp) (st : List ValType × List ValType) : Bool :=
  (checkPassAllBranches ops st).isSome &&
  checkFlatSegsOK passAllSegOK (preprocessIfOps ops) st
termination_by (sizeOf ops, 1)

end

private theorem checkPassAllOp_nonIf (op : StackOp) (st : List ValType × List ValType) (h : ∀ t e, op ≠ .ifOp t e) :
    checkPassAllOp op st = checkNonIfOpTypeAlt op st := by
  cases op with | ifOp t e => exact absurd rfl (h t e) | _ => unfold checkPassAllOp; rfl

private theorem preprocessOp_nonIf (op : StackOp) (h : ∀ t e, op ≠ .ifOp t e) :
    preprocessOp op = op := by
  cases op with | ifOp t e => exact absurd rfl (h t e) | _ => rfl

private theorem preprocessOp_ifOp (thn : List StackOp) (els : Option (List StackOp)) :
    preprocessOp (.ifOp thn els) = .ifOp (peepholePassAll thn) (els.map peepholePassAll) := by
  cases els <;> unfold preprocessOp peepholePassAll preprocessIfOps <;> rfl

private theorem postFoldOp_nonIf (op : StackOp) (h : ∀ t e, op ≠ .ifOp t e) :
    postFoldOp op = op := by
  cases op with | ifOp t e => exact absurd rfl (h t e) | _ => rfl

private theorem postFoldOp_ifOp (thn : List StackOp) (els : Option (List StackOp)) :
    postFoldOp (.ifOp thn els) = .ifOp (peepholePostFold thn) (els.map peepholePostFold) := by
  cases els <;> unfold postFoldOp peepholePostFold <;> rfl

private theorem chainFoldOp_nonIf (op : StackOp) (h : ∀ t e, op ≠ .ifOp t e) :
    chainFoldOp op = op := by
  cases op with | ifOp t e => exact absurd rfl (h t e) | _ => unfold chainFoldOp; rfl

private theorem chainFoldOp_ifOp (thn : List StackOp) (els : Option (List StackOp)) :
    chainFoldOp (.ifOp thn els) = .ifOp (peepholeChainFold thn) (els.map peepholeChainFold) := by
  cases els <;> unfold chainFoldOp peepholeChainFold <;> rfl

private theorem rollPickOp_nonIf (op : StackOp) (h : ∀ t e, op ≠ .ifOp t e) :
    rollPickOp op = op := by
  cases op with | ifOp t e => exact absurd rfl (h t e) | _ => rfl

private theorem rollPickOp_ifOp (thn : List StackOp) (els : Option (List StackOp)) :
    rollPickOp (.ifOp thn els) = .ifOp (peepholeRollPickFold thn) (els.map peepholeRollPickFold) := by
  cases els <;> unfold rollPickOp peepholeRollPickFold <;> rfl

/-- Recursive soundness of `peepholePassAll` on arbitrary nested `.ifOp` trees (altstack-aware). -/
theorem peepholePassAll_runOps_eq_of_checkPassAllIf :
    ∀ (ops : List StackOp) (st : List ValType × List ValType) (s : StackState),
      checkPassAllIf ops st = true →
      StackAltMatch s st →
      runOps (peepholePassAll ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops = sz → ∀ st s,
      checkPassAllIf ops st = true → StackAltMatch s st →
      runOps (peepholePassAll ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz st s hOK hMatch => by
      unfold checkPassAllIf at hOK
      simp only [Bool.and_eq_true, Option.isSome_iff_exists] at hOK
      obtain ⟨⟨stOut, hBr⟩, hFlat⟩ := hOK
      unfold peepholePassAll
      have hFlatEq := lift_flat_sound_across_ifOp peepholePassAllFlat passAllSegOK
        peepholePassAllFlat_append_ifOp passAllSegOK_flat_sound
        (preprocessIfOps ops) st s hFlat hMatch
      rw [hFlatEq, preprocessIfOps_eq_map]
      have hWalk : ∀ (n : Nat) (l : List StackOp), l.length ≤ n → sizeOf l ≤ sizeOf ops →
          ∀ (stl stl' : List ValType × List ValType) (sl : StackState),
            checkPassAllBranches l stl = some stl' →
            StackAltMatch sl stl →
            runOps (l.map preprocessOp) sl = runOps l sl := by
        intro n
        induction n with
        | zero =>
            intro l hLen _ _ _ _ _ _
            cases l with
            | nil => rfl
            | cons _ _ => simp at hLen
        | succ k ihr =>
            intro l hLen hLe stl stl' sl hB hM
            cases l with
            | nil => rfl
            | cons op rest =>
                have hRestLe : sizeOf rest ≤ sizeOf ops := by
                  have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
                  omega
                by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
                · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
                  rw [checkPassAllBranches.eq_2] at hB
                  by_cases h0 : 0 ≤ d
                  · rw [if_pos h0] at hB
                    cases hGet : stl.1[d.toNat]? with
                    | none => rw [hGet] at hB; cases hB
                    | some t =>
                        rw [hGet] at hB
                        have hLen2 : rest2.length ≤ k := by simp at hLen; omega
                        have hLe2 : sizeOf rest2 ≤ sizeOf ops := by
                          have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) := by simp_wf; omega
                          omega
                        simp only [List.map_cons, preprocessOp_nonIf (.push (.bigint d)) (by intro _ _ h; cases h),
                                   preprocessOp_nonIf (.opcode "OP_ROLL") (by intro _ _ h; cases h)]
                        rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ sl (by intro _ _ h; cases h),
                            Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ sl (by intro _ _ h; cases h)]
                        cases hS1 : stepNonIf (.push (.bigint d)) sl with
                        | error _ => rfl
                        | ok s1 =>
                            dsimp only
                            rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ROLL") _ s1 (by intro _ _ h; cases h),
                                Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ROLL") _ s1 (by intro _ _ h; cases h)]
                            cases hS2 : stepNonIf (.opcode "OP_ROLL") s1 with
                            | error _ => rfl
                            | ok s2 =>
                                have hM2 := stepNonIf_push_roll_matches d h0 stl t sl hM hGet s1 hS1 s2 hS2
                                exact ihr rest2 hLen2 hLe2 _ stl' s2 hB hM2
                  · rw [if_neg h0] at hB; cases hB
                · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
                  · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                    rw [checkPassAllBranches.eq_3] at hB
                    by_cases h0 : 0 ≤ d
                    · rw [if_pos h0] at hB
                      cases hGet : stl.1[d.toNat]? with
                      | none => rw [hGet] at hB; cases hB
                      | some t =>
                          rw [hGet] at hB
                          have hLen2 : rest2.length ≤ k := by simp at hLen; omega
                          have hLe2 : sizeOf rest2 ≤ sizeOf ops := by
                            have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_PICK" :: rest2) := by simp_wf; omega
                            omega
                          simp only [List.map_cons, preprocessOp_nonIf (.push (.bigint d)) (by intro _ _ h; cases h),
                                     preprocessOp_nonIf (.opcode "OP_PICK") (by intro _ _ h; cases h)]
                          rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ sl (by intro _ _ h; cases h),
                              Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ sl (by intro _ _ h; cases h)]
                          cases hS1 : stepNonIf (.push (.bigint d)) sl with
                          | error _ => rfl
                          | ok s1 =>
                              dsimp only
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_PICK") _ s1 (by intro _ _ h; cases h),
                                  Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_PICK") _ s1 (by intro _ _ h; cases h)]
                              cases hS2 : stepNonIf (.opcode "OP_PICK") s1 with
                              | error _ => rfl
                              | ok s2 =>
                                  have hM2 := stepNonIf_push_pick_matches d h0 stl t sl hM hGet s1 hS1 s2 hS2
                                  exact ihr rest2 hLen2 hLe2 _ stl' s2 hB hM2
                    · rw [if_neg h0] at hB; cases hB
                  · rw [checkPassAllBranches.eq_4 stl op rest
                          (fun d r h1 h2 => hRoll ⟨d, r, h1, h2⟩)
                          (fun d r h1 h2 => hPick ⟨d, r, h1, h2⟩)] at hB
                    have hRestLen : rest.length ≤ k := by simp at hLen; omega
                    cases hOp : checkPassAllOp op stl with
                    | none => simp [hOp] at hB
                    | some stl1 =>
                        simp only [hOp] at hB
                        by_cases hIf : ∃ thn els, op = .ifOp thn els
                        · rcases hIf with ⟨thn, els, rfl⟩
                          unfold checkPassAllOp at hOp
                          rcases stl with ⟨tl, alt⟩
                          cases tl with
                          | nil => simp at hOp
                          | cons t0 tRest =>
                                  cases hThnOK : checkPassAllIf thn (tRest, alt) with
                                  | false => simp [hThnOK] at hOp
                                  | true =>
                                      simp only [hThnOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                      cases hThnT : checkStackTypesIf thn (tRest, alt) with
                                      | none => simp [hThnT] at hOp
                                      | some stThn =>
                                          simp only [hThnT] at hOp
                                          have hThnLt : sizeOf thn < sz := by
                                            have : sizeOf thn < sizeOf (StackOp.ifOp thn els :: rest) := by simp_wf; omega
                                            omega
                                          cases hStk : sl.stack with
                                          | nil => simp [StackAltMatch, StackMatchesTypes, hStk] at hM
                                          | cons v0 sRest =>
                                              have hMrest : StackAltMatch { sl with stack := sRest } (tRest, alt) :=
                                                ⟨by have h1 := hM.1; rw [hStk] at h1; exact h1.2, hM.2⟩
                                              simp only [List.map_cons, preprocessOp_ifOp]
                                              rw [runOps_cons_ifOp_eq, runOps_cons_ifOp_eq]
                                              simp only [StackState.pop?, hStk]
                                              cases asBool? v0 with
                                              | none => rfl
                                              | some b =>
                                                  cases b with
                                                  | true =>
                                                      have hThnEq : runOps (peepholePassAll thn) { sl with stack := sRest } =
                                                          runOps thn { sl with stack := sRest } :=
                                                        ih (sizeOf thn) hThnLt thn rfl (tRest, alt) { sl with stack := sRest } hThnOK hMrest
                                                      change (match runOps (peepholePassAll thn) { sl with stack := sRest } with
                                                        | Except.error e => Except.error e | Except.ok s' => runOps (rest.map preprocessOp) s') = _
                                                      rw [hThnEq]
                                                      cases hRT : runOps thn { sl with stack := sRest } with
                                                      | error e => rfl
                                                      | ok s1 =>
                                                          have hStl1Eq : stl1 = stThn := by
                                                            cases els with
                                                            | none =>
                                                                by_cases hE : (stThn == (tRest, alt)) = true
                                                                · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                                · simp [hE] at hOp
                                                            | some eOps =>
                                                                cases hEOK : checkPassAllIf eOps (tRest, alt) with
                                                                | false => simp [hEOK] at hOp
                                                                | true =>
                                                                    simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                                    cases hET : checkStackTypesIf eOps (tRest, alt) with
                                                                    | none => simp [hET] at hOp
                                                                    | some stEls =>
                                                                        simp only [hET] at hOp
                                                                        by_cases hE : (stThn == stEls) = true
                                                                        · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                                        · simp [hE] at hOp
                                                          rw [hStl1Eq] at hB
                                                          have hM1 := checkStackTypesIf_preserves thn (tRest, alt) stThn
                                                            { sl with stack := sRest } s1 hMrest hThnT hRT
                                                          exact ihr rest hRestLen hRestLe stThn stl' s1 hB hM1
                                                  | false =>
                                                      cases els with
                                                      | none =>
                                                          by_cases hE : (stThn == (tRest, alt)) = true
                                                          · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                            have hEqR : stThn = (tRest, alt) := beq_iff_eq.mp hE
                                                            rw [← hOp, hEqR] at hB
                                                            exact ihr rest hRestLen hRestLe (tRest, alt) stl' { sl with stack := sRest } hB hMrest
                                                          · simp [hE] at hOp
                                                      | some eOps =>
                                                          cases hEOK : checkPassAllIf eOps (tRest, alt) with
                                                          | false => simp [hEOK] at hOp
                                                          | true =>
                                                              simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                              cases hET : checkStackTypesIf eOps (tRest, alt) with
                                                              | none => simp [hET] at hOp
                                                              | some stEls =>
                                                                  simp only [hET] at hOp
                                                                  by_cases hE : (stThn == stEls) = true
                                                                  · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                                    have hEqE : stThn = stEls := beq_iff_eq.mp hE
                                                                    have hElsLt : sizeOf eOps < sz := by
                                                                      have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps) :: rest) := by simp_wf; omega
                                                                      omega
                                                                    have hElsEq : runOps (peepholePassAll eOps) { sl with stack := sRest } =
                                                                        runOps eOps { sl with stack := sRest } :=
                                                                      ih (sizeOf eOps) hElsLt eOps rfl (tRest, alt) { sl with stack := sRest } hEOK hMrest
                                                                    dsimp only [Option.map]
                                                                    rw [hElsEq]
                                                                    cases hRE : runOps eOps { sl with stack := sRest } with
                                                                    | error e => rfl
                                                                    | ok s1 =>
                                                                        have hM1 := checkStackTypesIf_preserves eOps (tRest, alt) stEls
                                                                          { sl with stack := sRest } s1 hMrest hET hRE
                                                                        rw [← hOp, hEqE] at hB
                                                                        exact ihr rest hRestLen hRestLe stEls stl' s1 hB hM1
                                                                  · simp [hE] at hOp
                        · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
                          rw [checkPassAllOp_nonIf op stl hNotIf] at hOp
                          simp only [List.map_cons, preprocessOp_nonIf op hNotIf]
                          rw [Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf]
                          cases hStep : stepNonIf op sl with
                          | error e => rfl
                          | ok s1 =>
                              have hM1 := checkNonIfOpTypeAlt_preserves op stl stl1 sl s1 hM hOp hStep
                              exact ihr rest hRestLen hRestLe stl1 stl' s1 hB hM1
      exact hWalk ops.length ops (Nat.le_refl _) (Nat.le_refl _) st stOut s hBr hMatch
  exact hInd (sizeOf ops) ops rfl

private theorem postFoldList_eq_of_noIfOp (l : List StackOp) (h : noIfOp l) :
    postFoldList l = l := by
  rw [postFoldList_eq_map]
  induction l with
  | nil => rfl
  | cons op r ih =>
      have ⟨hOp, hR⟩ := (noIfOp_cons_iff op r).mp h
      simp [postFoldOp_nonIf op hOp, ih hR]

/-- Unconditional recursive soundness of `peepholePostFold` (needs NO type preconditions!). -/
theorem peepholePostFold_runOps_eq_any :
    ∀ (ops : List StackOp) (s : StackState),
      runOps (peepholePostFold ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops = sz → ∀ s,
      runOps (peepholePostFold ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz s => by
      unfold peepholePostFold
      have hFlat : ∀ (l : List StackOp) (sl : StackState),
          runOps (applyPushOneSub (applyPushOneAdd l)) sl = runOps l sl := by
        intro l
        have hFInd : ∀ m, ∀ l, l.length = m → ∀ sl,
            runOps (applyPushOneSub (applyPushOneAdd l)) sl = runOps l sl :=
          nat_strong_ind fun m ihm l hL sl => by
            cases hSp : splitFirstIf l with
            | none =>
                have hNoIf := splitFirstIf_none_noIfOp l hSp
                have hEq := peepholePostFold_runOps_eq l sl hNoIf
                unfold peepholePostFold at hEq
                rwa [postFoldList_eq_of_noIfOp l hNoIf] at hEq
            | some q =>
                rcases q with ⟨pre, thn, els, suf⟩
                have ⟨hEq, hNoIf⟩ := splitFirstIf_some l pre thn els suf hSp
                have hSufLt : suf.length < m := by
                  rw [← hL, hEq, List.length_append, List.length_cons]; omega
                rw [hEq, postFoldFlat_append_ifOp, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                have hPre : runOps (applyPushOneSub (applyPushOneAdd pre)) sl = runOps pre sl := by
                  have hP := peepholePostFold_runOps_eq pre sl hNoIf
                  unfold peepholePostFold at hP
                  rwa [postFoldList_eq_of_noIfOp pre hNoIf] at hP
                rw [hPre]
                cases runOps pre sl with
                | error e => rfl
                | ok s1 =>
                    change runOps ([.ifOp thn els] ++ applyPushOneSub (applyPushOneAdd suf)) s1 =
                           runOps ([.ifOp thn els] ++ suf) s1
                    rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                    cases runOps [.ifOp thn els] s1 with
                    | error e => rfl
                    | ok s2 => exact ihm suf.length hSufLt suf rfl s2
        exact hFInd l.length l rfl
      rw [hFlat, postFoldList_eq_map]
      have hMap : ∀ (l : List StackOp) (hLe : sizeOf l ≤ sizeOf ops) (sl : StackState),
          runOps (l.map postFoldOp) sl = runOps l sl := by
        intro l
        induction l with
        | nil => intros; rfl
        | cons op rest ihr =>
            intro hLe sl
            have hRestLe : sizeOf rest ≤ sizeOf ops := by
              have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
              omega
            by_cases hIf : ∃ thn els, op = .ifOp thn els
            · rcases hIf with ⟨thn, els, rfl⟩
              simp only [List.map_cons, postFoldOp_ifOp]
              rw [runOps_cons_ifOp_eq, runOps_cons_ifOp_eq]
              cases sl.pop? with
              | none => rfl
              | some p =>
                  rcases p with ⟨v, s1⟩
                  dsimp only
                  cases asBool? v with
                  | none => rfl
                  | some b =>
                      cases b with
                      | true =>
                          have hThnLt : sizeOf thn < sz := by
                            have : sizeOf thn < sizeOf (StackOp.ifOp thn els :: rest) := by simp_wf; omega
                            omega
                          have hT := ih (sizeOf thn) hThnLt thn rfl s1
                          dsimp only
                          rw [hT]
                          cases runOps thn s1 with
                          | error e => rfl
                          | ok s2 => exact ihr hRestLe s2
                      | false =>
                          cases els with
                          | none => exact ihr hRestLe s1
                          | some eOps =>
                              have hElsLt : sizeOf eOps < sz := by
                                have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps) :: rest) := by simp_wf; omega
                                omega
                              have hE := ih (sizeOf eOps) hElsLt eOps rfl s1
                              dsimp only [Option.map]
                              rw [hE]
                              cases runOps eOps s1 with
                              | error e => rfl
                              | ok s2 => exact ihr hRestLe s2
            · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
              simp only [List.map_cons, postFoldOp_nonIf op hNotIf]
              rw [Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf]
              cases stepNonIf op sl with
              | error e => rfl
              | ok s1 => exact ihr hRestLe s1
      exact hMap ops (Nat.le_refl _) s
  exact hInd (sizeOf ops) ops rfl

private theorem checkStackOpTypeIf_add (ts alt : List ValType) :
    checkStackOpTypeIf (.opcode "OP_ADD") (.tInt :: ts, alt) =
      match ts with
      | .tInt :: tr => some (.tInt :: tr, alt)
      | _ => none := by
  have hFind : opcodeSigTable.find? (fun e => e.1 == "OP_ADD") = some ("OP_ADD", .addInt) := by decide
  simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, applyOpcodeSig]
  cases ts with
  | nil => rfl
  | cons t tr => cases t <;> rfl

private theorem checkStackOpTypeIf_sub (ts alt : List ValType) :
    checkStackOpTypeIf (.opcode "OP_SUB") (.tInt :: ts, alt) =
      match ts with
      | .tInt :: tr => some (.tInt :: tr, alt)
      | _ => none := by
  have hFind : opcodeSigTable.find? (fun e => e.1 == "OP_SUB") = some ("OP_SUB", .addInt) := by decide
  simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, applyOpcodeSig]
  cases ts with
  | nil => rfl
  | cons t tr => cases t <;> rfl

private theorem applyPushAddPushAdd_sound_of_checkIf
    (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState)
    (hNoIf : noIfOp ops) (hMatch : StackAltMatch s st)
    (hChk : checkStackTypesIf ops st = some st') :
    runOps (applyPushAddPushAdd ops) s = runOps ops s := by
  have hInd : ∀ n, ∀ ops, sizeOf ops ≤ n → ∀ st st' s,
      noIfOp ops → StackAltMatch s st → checkStackTypesIf ops st = some st' →
      runOps (applyPushAddPushAdd ops) s = runOps ops s :=
    nat_strong_ind fun n ih ops hSz st st' s hNoIf hMatch hChk => by
      cases ops with
      | nil => rfl
      | cons op rest =>
          have ⟨hOpNotIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
          by_cases hP : ∃ a b rest4, op = .push (.bigint a) ∧
              rest = .opcode "OP_ADD" :: .push (.bigint b) :: .opcode "OP_ADD" :: rest4
          · rcases hP with ⟨a, b, rest4, rfl, rfl⟩
            have hRest4NoIf : noIfOp rest4 :=
              ((noIfOp_cons_iff _ _).mp ((noIfOp_cons_iff _ _).mp ((noIfOp_cons_iff _ _).mp hRestNoIf).2).2).2
            have hSz4 : sizeOf rest4 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
            rw [checkStackTypesIf.eq_4 st (.push (.bigint a)) _ (by intro _ _ _ h; simp at h) (by intro _ _ _ h; simp at h)] at hChk
            simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
            rw [checkStackTypesIf.eq_4 _ (.opcode "OP_ADD") _ (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
            rcases st with ⟨ts, alt⟩
            rw [checkStackOpTypeIf_add ts alt] at hChk
            cases ts with
            | nil => simp at hChk
            | cons t0 tr =>
                cases t0 with
                | tBool | tBytes => simp at hChk
                | tInt =>
                    simp only at hChk
                    rw [checkStackTypesIf.eq_4 _ (.push (.bigint b)) _ (by intro _ _ _ h; simp at h) (by intro _ _ _ h; simp at h)] at hChk
                    simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
                    rw [checkStackTypesIf.eq_4 _ (.opcode "OP_ADD") _ (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
                    rw [checkStackOpTypeIf_add (.tInt :: tr) alt] at hChk
                    simp only at hChk
                    cases s with | mk stk sAlt o p pre =>
                    cases stk with
                    | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                    | cons v0 sr =>
                        cases v0 with
                        | vBigint x =>
                            have hApp : applyPushAddPushAdd (.push (.bigint a) :: .opcode "OP_ADD" :: .push (.bigint b) :: .opcode "OP_ADD" :: rest4) =
                                .push (.bigint (a + b)) :: .opcode "OP_ADD" :: applyPushAddPushAdd rest4 := rfl
                            rw [hApp]
                            have hL : runOps (.push (.bigint (a + b)) :: .opcode "OP_ADD" :: applyPushAddPushAdd rest4)
                                { stack := .vBigint x :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                runOps (applyPushAddPushAdd rest4)
                                { stack := .vBigint (x + (a + b)) :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint (a + b))) _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, StackState.push]
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ADD") _ _ (fun _ _ h => by cases h)]
                              simp [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, asNum?, asInt?, StackState.push]
                            have hR : runOps (.push (.bigint a) :: .opcode "OP_ADD" :: .push (.bigint b) :: .opcode "OP_ADD" :: rest4)
                                { stack := .vBigint x :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                runOps rest4
                                { stack := .vBigint (x + a + b) :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint a)) _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, StackState.push]
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ADD") _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, asNum?, asInt?, StackState.push]
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint b)) _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, StackState.push]
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ADD") _ _ (fun _ _ h => by cases h)]
                              simp [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, asNum?, asInt?, StackState.push]
                            rw [hL, hR, show x + (a + b) = x + a + b by omega]
                            exact ih (sizeOf rest4) hSz4 rest4 (Nat.le_refl _) (.tInt :: tr, alt) st' _ hRest4NoIf
                              ⟨⟨trivial, hMatch.1.2⟩, hMatch.2⟩ hChk
                        | _ => exact False.elim hMatch.1.1
          · have hApp : applyPushAddPushAdd (op :: rest) = op :: applyPushAddPushAdd rest := by
              rw [applyPushAddPushAdd.eq_3 op rest (fun a b r4 h1 h2 => hP ⟨a, b, r4, h1, h2⟩)]
            by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
            · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
              have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
              have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
              have hApp2 : applyPushAddPushAdd (.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) =
                  [.push (.bigint d), .opcode "OP_ROLL"] ++ applyPushAddPushAdd rest2 := by
                rw [hApp]; simp only [List.cons_append, List.nil_append]
                rw [applyPushAddPushAdd.eq_3 (.opcode "OP_ROLL") rest2 (fun _ _ _ h1 _ => by cases h1)]
              obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_roll_step d rest2 st st' s hMatch hChk
              rw [hApp2, Stack.Eval.runOps_append]
              change _ = runOps ([.push (.bigint d), .opcode "OP_ROLL"] ++ rest2) s
              rw [Stack.Eval.runOps_append]
              cases hR : runOps [.push (.bigint d), .opcode "OP_ROLL"] s with
              | error _ => rfl
              | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
            · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
              · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                have hApp2 : applyPushAddPushAdd (.push (.bigint d) :: .opcode "OP_PICK" :: rest2) =
                    [.push (.bigint d), .opcode "OP_PICK"] ++ applyPushAddPushAdd rest2 := by
                  rw [hApp]; simp only [List.cons_append, List.nil_append]
                  rw [applyPushAddPushAdd.eq_3 (.opcode "OP_PICK") rest2 (fun _ _ _ h1 _ => by cases h1)]
                obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_pick_step d rest2 st st' s hMatch hChk
                rw [hApp2, Stack.Eval.runOps_append]
                change _ = runOps ([.push (.bigint d), .opcode "OP_PICK"] ++ rest2) s
                rw [Stack.Eval.runOps_append]
                cases hR : runOps [.push (.bigint d), .opcode "OP_PICK"] s with
                | error _ => rfl
                | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
              · have hStepChk : ∃ st1, checkNonIfOpTypeAlt op st = some st1 ∧ checkStackTypesIf rest st1 = some st' := by
                  rw [checkStackTypesIf.eq_4 st op rest
                    (fun d r2 h1 h2 => hRoll ⟨d, r2, h1, h2⟩)
                    (fun d r2 h1 h2 => hPick ⟨d, r2, h1, h2⟩)] at hChk
                  have hEqOp : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
                    cases op with
                    | ifOp t e => exact absurd rfl (hOpNotIf t e)
                    | _ => unfold checkStackOpTypeIf; rfl
                  rw [hEqOp] at hChk
                  cases h1 : checkNonIfOpTypeAlt op st with
                  | none => simp [h1] at hChk
                  | some st1 => simp only [h1] at hChk; exact ⟨st1, rfl, hChk⟩
                obtain ⟨st1, h1, h2⟩ := hStepChk
                have hSz1 : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                rw [hApp, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf]
                cases hS : stepNonIf op s with
                | error _ => rfl
                | ok sMid =>
                    exact ih (sizeOf rest) hSz1 rest (Nat.le_refl _) st1 st' sMid hRestNoIf
                      (checkNonIfOpTypeAlt_preserves op st st1 s sMid hMatch h1 hS) h2
  exact hInd (sizeOf ops) ops (Nat.le_refl _) st st' s hNoIf hMatch hChk

private theorem applyPushAddPushSub_sound_of_checkIf
    (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState)
    (hNoIf : noIfOp ops) (hMatch : StackAltMatch s st)
    (hChk : checkStackTypesIf ops st = some st') :
    runOps (applyPushAddPushSub ops) s = runOps ops s := by
  have hInd : ∀ n, ∀ ops, sizeOf ops ≤ n → ∀ st st' s,
      noIfOp ops → StackAltMatch s st → checkStackTypesIf ops st = some st' →
      runOps (applyPushAddPushSub ops) s = runOps ops s :=
    nat_strong_ind fun n ih ops hSz st st' s hNoIf hMatch hChk => by
      cases ops with
      | nil => rfl
      | cons op rest =>
          have ⟨hOpNotIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
          by_cases hP : ∃ a b rest4, op = .push (.bigint a) ∧
              rest = .opcode "OP_SUB" :: .push (.bigint b) :: .opcode "OP_SUB" :: rest4
          · rcases hP with ⟨a, b, rest4, rfl, rfl⟩
            have hRest4NoIf : noIfOp rest4 :=
              ((noIfOp_cons_iff _ _).mp ((noIfOp_cons_iff _ _).mp ((noIfOp_cons_iff _ _).mp hRestNoIf).2).2).2
            have hSz4 : sizeOf rest4 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
            rw [checkStackTypesIf.eq_4 st (.push (.bigint a)) _ (by intro _ _ _ h; simp at h) (by intro _ _ _ h; simp at h)] at hChk
            simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
            rw [checkStackTypesIf.eq_4 _ (.opcode "OP_SUB") _ (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
            rcases st with ⟨ts, alt⟩
            rw [checkStackOpTypeIf_sub ts alt] at hChk
            cases ts with
            | nil => simp at hChk
            | cons t0 tr =>
                cases t0 with
                | tBool | tBytes => simp at hChk
                | tInt =>
                    simp only at hChk
                    rw [checkStackTypesIf.eq_4 _ (.push (.bigint b)) _ (by intro _ _ _ h; simp at h) (by intro _ _ _ h; simp at h)] at hChk
                    simp only [checkStackOpTypeIf, checkNonIfOpTypeAlt, checkStackOpTypeAlt, checkStackOpType, Option.map_some] at hChk
                    rw [checkStackTypesIf.eq_4 _ (.opcode "OP_SUB") _ (fun _ _ h _ => by cases h) (fun _ _ h _ => by cases h)] at hChk
                    rw [checkStackOpTypeIf_sub (.tInt :: tr) alt] at hChk
                    simp only at hChk
                    cases s with | mk stk sAlt o p pre =>
                    cases stk with
                    | nil => simp [StackAltMatch, StackMatchesTypes] at hMatch
                    | cons v0 sr =>
                        cases v0 with
                        | vBigint x =>
                            have hApp : applyPushAddPushSub (.push (.bigint a) :: .opcode "OP_SUB" :: .push (.bigint b) :: .opcode "OP_SUB" :: rest4) =
                                .push (.bigint (a + b)) :: .opcode "OP_SUB" :: applyPushAddPushSub rest4 := rfl
                            rw [hApp]
                            have hL : runOps (.push (.bigint (a + b)) :: .opcode "OP_SUB" :: applyPushAddPushSub rest4)
                                { stack := .vBigint x :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                runOps (applyPushAddPushSub rest4)
                                { stack := .vBigint (x - (a + b)) :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint (a + b))) _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, StackState.push]
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_SUB") _ _ (fun _ _ h => by cases h)]
                              simp [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, asNum?, asInt?, StackState.push]
                            have hR : runOps (.push (.bigint a) :: .opcode "OP_SUB" :: .push (.bigint b) :: .opcode "OP_SUB" :: rest4)
                                { stack := .vBigint x :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } =
                                runOps rest4
                                { stack := .vBigint (x - a - b) :: sr, altstack := sAlt, outputs := o, props := p, preimage := pre } := by
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint a)) _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, StackState.push]
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_SUB") _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, asNum?, asInt?, StackState.push]
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint b)) _ _ (fun _ _ h => by cases h)]
                              simp only [stepNonIf, StackState.push]
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_SUB") _ _ (fun _ _ h => by cases h)]
                              simp [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, asNum?, asInt?, StackState.push]
                            rw [hL, hR, show x - (a + b) = x - a - b by omega]
                            exact ih (sizeOf rest4) hSz4 rest4 (Nat.le_refl _) (.tInt :: tr, alt) st' _ hRest4NoIf
                              ⟨⟨trivial, hMatch.1.2⟩, hMatch.2⟩ hChk
                        | _ => exact False.elim hMatch.1.1
          · have hApp : applyPushAddPushSub (op :: rest) = op :: applyPushAddPushSub rest := by
              rw [applyPushAddPushSub.eq_3 op rest (fun a b r4 h1 h2 => hP ⟨a, b, r4, h1, h2⟩)]
            by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
            · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
              have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
              have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
              have hApp2 : applyPushAddPushSub (.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) =
                  [.push (.bigint d), .opcode "OP_ROLL"] ++ applyPushAddPushSub rest2 := by
                rw [hApp]; simp only [List.cons_append, List.nil_append]
                rw [applyPushAddPushSub.eq_3 (.opcode "OP_ROLL") rest2 (fun _ _ _ h1 _ => by cases h1)]
              obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_roll_step d rest2 st st' s hMatch hChk
              rw [hApp2, Stack.Eval.runOps_append]
              change _ = runOps ([.push (.bigint d), .opcode "OP_ROLL"] ++ rest2) s
              rw [Stack.Eval.runOps_append]
              cases hR : runOps [.push (.bigint d), .opcode "OP_ROLL"] s with
              | error _ => rfl
              | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
            · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
              · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                have hSz2 : sizeOf rest2 < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                have hApp2 : applyPushAddPushSub (.push (.bigint d) :: .opcode "OP_PICK" :: rest2) =
                    [.push (.bigint d), .opcode "OP_PICK"] ++ applyPushAddPushSub rest2 := by
                  rw [hApp]; simp only [List.cons_append, List.nil_append]
                  rw [applyPushAddPushSub.eq_3 (.opcode "OP_PICK") rest2 (fun _ _ _ h1 _ => by cases h1)]
                obtain ⟨t, _, _, hChk2, hPres2⟩ := checkStackTypesIf_push_pick_step d rest2 st st' s hMatch hChk
                rw [hApp2, Stack.Eval.runOps_append]
                change _ = runOps ([.push (.bigint d), .opcode "OP_PICK"] ++ rest2) s
                rw [Stack.Eval.runOps_append]
                cases hR : runOps [.push (.bigint d), .opcode "OP_PICK"] s with
                | error _ => rfl
                | ok s1 => exact ih (sizeOf rest2) hSz2 rest2 (Nat.le_refl _) _ st' s1 hRest2NoIf (hPres2 s1 hR) hChk2
              · have hStepChk : ∃ st1, checkNonIfOpTypeAlt op st = some st1 ∧ checkStackTypesIf rest st1 = some st' := by
                  rw [checkStackTypesIf.eq_4 st op rest
                    (fun d r2 h1 h2 => hRoll ⟨d, r2, h1, h2⟩)
                    (fun d r2 h1 h2 => hPick ⟨d, r2, h1, h2⟩)] at hChk
                  have hEqOp : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
                    cases op with
                    | ifOp t e => exact absurd rfl (hOpNotIf t e)
                    | _ => unfold checkStackOpTypeIf; rfl
                  rw [hEqOp] at hChk
                  cases h1 : checkNonIfOpTypeAlt op st with
                  | none => simp [h1] at hChk
                  | some st1 => simp only [h1] at hChk; exact ⟨st1, rfl, hChk⟩
                obtain ⟨st1, h1, h2⟩ := hStepChk
                have hSz1 : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
                rw [hApp, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNotIf]
                cases hS : stepNonIf op s with
                | error _ => rfl
                | ok sMid =>
                    exact ih (sizeOf rest) hSz1 rest (Nat.le_refl _) st1 st' sMid hRestNoIf
                      (checkNonIfOpTypeAlt_preserves op st st1 s sMid hMatch h1 hS) h2
  exact hInd (sizeOf ops) ops (Nat.le_refl _) st st' s hNoIf hMatch hChk

/-- One chain-fold step gate on a flat `noIfOp` segment (altstack-aware). -/
private def chainStepSegOK (seg : List StackOp) (st : List ValType × List ValType) : Bool :=
  stackOpsEqIf (applyPushAddPushSub (applyPushAddPushAdd seg)) seg ||
  (checkStackTypesAlt seg st).isSome ||
  ((checkStackTypesIf seg st).isSome &&
   (checkStackTypesIf (applyPushAddPushAdd seg) st).isSome)

private theorem chainStepSegOK_flat_sound (seg : List StackOp) (st : List ValType × List ValType) (s : StackState)
    (hNoIf : noIfOp seg) (hOK : chainStepSegOK seg st = true) (hMatch : StackAltMatch s st) :
    runOps (applyPushAddPushSub (applyPushAddPushAdd seg)) s = runOps seg s := by
  unfold chainStepSegOK at hOK
  simp only [Bool.or_eq_true, Bool.and_eq_true, Option.isSome_iff_exists] at hOK
  rcases hOK with (hNoop | ⟨t1, h1⟩) | ⟨⟨t1, h1⟩, ⟨t2, h2⟩⟩
  · rw [stackOpsEqIf_sound _ _ hNoop]
  · have hWT := (checkStackTypesAlt_sound seg st t1 s hMatch h1).1
    have h1Eq := applyPushAddPushAdd_runOps_eq seg hNoIf s hWT
    have hNoIf1 := applyPushAddPushAdd_preserves_noIfOp seg hNoIf
    have hWT1 := applyPushAddPushAdd_preserves_wellTypedRun seg hNoIf s hWT
    have h2Eq := applyPushAddPushSub_runOps_eq (applyPushAddPushAdd seg) hNoIf1 s hWT1
    exact h2Eq.trans h1Eq
  · have h1Eq := applyPushAddPushAdd_sound_of_checkIf seg st t1 s hNoIf hMatch h1
    have hNoIf1 := applyPushAddPushAdd_preserves_noIfOp seg hNoIf
    have h2Eq := applyPushAddPushSub_sound_of_checkIf (applyPushAddPushAdd seg) st t2 s hNoIf1 hMatch h2
    exact h2Eq.trans h1Eq

/-- Recursive gate for `chainFoldFixpointFlat fuel ops` mirroring its exact iteration loop. -/
def checkChainFixpointIf : Nat → List StackOp → List ValType × List ValType → Bool
  | 0, _, _ => true
  | k + 1, ops, st =>
      let next := applyPushAddPushSub (applyPushAddPushAdd ops)
      if next.length = ops.length then true
      else checkFlatSegsOK chainStepSegOK ops st && checkChainFixpointIf k next st

private theorem chainFoldFixpointFlat_runOps_eq_of_check :
    ∀ (fuel : Nat) (ops : List StackOp) (st : List ValType × List ValType) (s : StackState),
      checkChainFixpointIf fuel ops st = true →
      StackAltMatch s st →
      runOps (chainFoldFixpointFlat fuel ops) s = runOps ops s
  | 0, _, _, _, _, _ => by unfold chainFoldFixpointFlat; rfl
  | k + 1, ops, st, s, hOK, hMatch => by
      unfold checkChainFixpointIf at hOK
      unfold chainFoldFixpointFlat
      dsimp only at hOK ⊢
      by_cases hLen : (applyPushAddPushSub (applyPushAddPushAdd ops)).length = ops.length
      · simp [hLen]
      · simp only [hLen, ↓reduceIte, Bool.and_eq_true] at hOK ⊢
        have hStep := lift_flat_sound_across_ifOp
          (fun l => applyPushAddPushSub (applyPushAddPushAdd l)) chainStepSegOK
          chainFoldStep_append_ifOp chainStepSegOK_flat_sound ops st s hOK.1 hMatch
        have hRec := chainFoldFixpointFlat_runOps_eq_of_check k
          (applyPushAddPushSub (applyPushAddPushAdd ops)) st s hOK.2 hMatch
        exact hRec.trans hStep

mutual

def checkChainFoldOp (op : StackOp) (st : List ValType × List ValType) :
    Option (List ValType × List ValType) :=
  match op with
  | .ifOp thn els =>
      match st.1 with
      | _ :: rest =>
          let stBody := (rest, st.2)
          if !checkChainFoldIf thn stBody then none
          else
            match checkStackTypesIf thn stBody with
            | none => none
            | some stThn =>
                match els with
                | none => if stThn == stBody then some stThn else none
                | some eOps =>
                    if !checkChainFoldIf eOps stBody then none
                    else
                      match checkStackTypesIf eOps stBody with
                      | some stEls => if stThn == stEls then some stThn else none
                      | none => none
      | [] => none
  | other => checkNonIfOpTypeAlt other st
termination_by (sizeOf op, 0)

def checkChainFoldBranches : List StackOp → List ValType × List ValType → Option (List ValType × List ValType)
  | [], st => some st
  | op :: rest, st =>
      match checkChainFoldOp op st with
      | some st' => checkChainFoldBranches rest st'
      | none => none
termination_by ops _ => (sizeOf ops, 0)

def checkChainFoldIf (ops : List StackOp) (st : List ValType × List ValType) : Bool :=
  (checkChainFoldBranches ops st).isSome &&
  checkChainFixpointIf 64 (chainFoldListTRgo ops []) st
termination_by (sizeOf ops, 1)

end

private theorem checkChainFoldOp_nonIf (op : StackOp) (st : List ValType × List ValType) (h : ∀ t e, op ≠ .ifOp t e) :
    checkChainFoldOp op st = checkNonIfOpTypeAlt op st := by
  cases op with | ifOp t e => exact absurd rfl (h t e) | _ => unfold checkChainFoldOp; rfl

/-- Recursive soundness of `peepholeChainFold` on arbitrary nested `.ifOp` trees (altstack-aware). -/
theorem peepholeChainFold_runOps_eq_of_checkChainFoldIf :
    ∀ (ops : List StackOp) (st : List ValType × List ValType) (s : StackState),
      checkChainFoldIf ops st = true →
      StackAltMatch s st →
      runOps (peepholeChainFold ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops = sz → ∀ st s,
      checkChainFoldIf ops st = true → StackAltMatch s st →
      runOps (peepholeChainFold ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz st s hOK hMatch => by
      unfold checkChainFoldIf at hOK
      simp only [Bool.and_eq_true, Option.isSome_iff_exists] at hOK
      obtain ⟨⟨stOut, hBr⟩, hFix⟩ := hOK
      unfold peepholeChainFold
      rw [chainFoldFixpointFlat_runOps_eq_of_check 64 (chainFoldListTRgo ops []) st s hFix hMatch]
      rw [chainFoldListTRgo_eq, List.reverse_nil, List.nil_append]
      have hWalk : ∀ (l : List StackOp) (hLe : sizeOf l ≤ sizeOf ops) (stl stl' : List ValType × List ValType) (sl : StackState),
          checkChainFoldBranches l stl = some stl' →
          StackAltMatch sl stl →
          runOps (l.map chainFoldOp) sl = runOps l sl := by
        intro l
        induction l with
        | nil => intros; rfl
        | cons op rest ihr =>
            intro hLe stl stl' sl hB hM
            unfold checkChainFoldBranches at hB
            cases hOp : checkChainFoldOp op stl with
            | none => simp [hOp] at hB
            | some stl1 =>
                simp only [hOp] at hB
                have hRestLe : sizeOf rest ≤ sizeOf ops := by
                  have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
                  omega
                by_cases hIf : ∃ thn els, op = .ifOp thn els
                · rcases hIf with ⟨thn, els, rfl⟩
                  unfold checkChainFoldOp at hOp
                  rcases stl with ⟨tl, alt⟩
                  cases tl with
                  | nil => simp at hOp
                  | cons t0 tRest =>
                          cases hThnOK : checkChainFoldIf thn (tRest, alt) with
                          | false => simp [hThnOK] at hOp
                          | true =>
                              simp only [hThnOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                              cases hThnT : checkStackTypesIf thn (tRest, alt) with
                              | none => simp [hThnT] at hOp
                              | some stThn =>
                                  simp only [hThnT] at hOp
                                  have hThnLt : sizeOf thn < sz := by
                                    have : sizeOf thn < sizeOf (StackOp.ifOp thn els :: rest) := by simp_wf; omega
                                    omega
                                  cases hStk : sl.stack with
                                  | nil => simp [StackAltMatch, StackMatchesTypes, hStk] at hM
                                  | cons v0 sRest =>
                                      have hMrest : StackAltMatch { sl with stack := sRest } (tRest, alt) :=
                                        ⟨by have h1 := hM.1; rw [hStk] at h1; exact h1.2, hM.2⟩
                                      simp only [List.map_cons, chainFoldOp_ifOp]
                                      rw [runOps_cons_ifOp_eq, runOps_cons_ifOp_eq]
                                      simp only [StackState.pop?, hStk]
                                      cases asBool? v0 with
                                      | none => rfl
                                      | some b =>
                                          cases b with
                                          | true =>
                                              have hThnEq := ih (sizeOf thn) hThnLt thn rfl (tRest, alt) { sl with stack := sRest } hThnOK hMrest
                                              change (match runOps (peepholeChainFold thn) { sl with stack := sRest } with
                                                | Except.error e => Except.error e | Except.ok s' => runOps (rest.map chainFoldOp) s') = _
                                              rw [hThnEq]
                                              cases hRT : runOps thn { sl with stack := sRest } with
                                              | error e => rfl
                                              | ok s1 =>
                                                  have hStl1Eq : stl1 = stThn := by
                                                    cases els with
                                                    | none =>
                                                        by_cases hE : (stThn == (tRest, alt)) = true
                                                        · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                        · simp [hE] at hOp
                                                    | some eOps =>
                                                        cases hEOK : checkChainFoldIf eOps (tRest, alt) with
                                                        | false => simp [hEOK] at hOp
                                                        | true =>
                                                            simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                            cases hET : checkStackTypesIf eOps (tRest, alt) with
                                                            | none => simp [hET] at hOp
                                                            | some stEls =>
                                                                simp only [hET] at hOp
                                                                by_cases hE : (stThn == stEls) = true
                                                                · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                                · simp [hE] at hOp
                                                  rw [hStl1Eq] at hB
                                                  have hM1 := checkStackTypesIf_preserves thn (tRest, alt) stThn
                                                    { sl with stack := sRest } s1 hMrest hThnT hRT
                                                  exact ihr hRestLe stThn stl' s1 hB hM1
                                          | false =>
                                              cases els with
                                              | none =>
                                                  by_cases hE : (stThn == (tRest, alt)) = true
                                                  · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                    have hEqR : stThn = (tRest, alt) := beq_iff_eq.mp hE
                                                    rw [← hOp, hEqR] at hB
                                                    exact ihr hRestLe (tRest, alt) stl' { sl with stack := sRest } hB hMrest
                                                  · simp [hE] at hOp
                                              | some eOps =>
                                                  cases hEOK : checkChainFoldIf eOps (tRest, alt) with
                                                  | false => simp [hEOK] at hOp
                                                  | true =>
                                                      simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                      cases hET : checkStackTypesIf eOps (tRest, alt) with
                                                      | none => simp [hET] at hOp
                                                      | some stEls =>
                                                          simp only [hET] at hOp
                                                          by_cases hE : (stThn == stEls) = true
                                                          · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                            have hEqE : stThn = stEls := beq_iff_eq.mp hE
                                                            have hElsLt : sizeOf eOps < sz := by
                                                              have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps) :: rest) := by simp_wf; omega
                                                              omega
                                                            have hElsEq := ih (sizeOf eOps) hElsLt eOps rfl (tRest, alt) { sl with stack := sRest } hEOK hMrest
                                                            dsimp only [Option.map]
                                                            rw [hElsEq]
                                                            cases hRE : runOps eOps { sl with stack := sRest } with
                                                            | error e => rfl
                                                            | ok s1 =>
                                                                have hM1 := checkStackTypesIf_preserves eOps (tRest, alt) stEls
                                                                  { sl with stack := sRest } s1 hMrest hET hRE
                                                                rw [← hOp, hEqE] at hB
                                                                exact ihr hRestLe stEls stl' s1 hB hM1
                                                          · simp [hE] at hOp
                · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
                  rw [checkChainFoldOp_nonIf op stl hNotIf] at hOp
                  simp only [List.map_cons, chainFoldOp_nonIf op hNotIf]
                  rw [Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf]
                  cases hStep : stepNonIf op sl with
                  | error e => rfl
                  | ok s1 =>
                      have hM1 := checkNonIfOpTypeAlt_preserves op stl stl1 sl s1 hM hOp hStep
                      exact ihr hRestLe stl1 stl' s1 hB hM1
      exact hWalk ops (Nat.le_refl _) st stOut s hBr hMatch
  exact hInd (sizeOf ops) ops rfl

private theorem checkStackTypesIf_rollPickDepthOK :
    ∀ (ops : List StackOp) (st st' : List ValType × List ValType) (s : StackState),
      noIfOp ops →
      StackAltMatch s st →
      checkStackTypesIf ops st = some st' →
      rollPickDepthOK ops s := by
  intro ops
  have hInd : ∀ n, ∀ ops, ops.length ≤ n → ∀ st st' s,
      noIfOp ops → StackAltMatch s st → checkStackTypesIf ops st = some st' →
      rollPickDepthOK ops s := by
    intro n
    induction n with
    | zero =>
        intro ops hLen st st' s _ _ _
        cases ops with
        | nil => exact rollPickDepthOK_nil s
        | cons _ _ => simp at hLen
    | succ k ih =>
        intro ops hLen st st' s hNoIf hMatch hChk
        cases ops with
        | nil => exact rollPickDepthOK_nil s
        | cons op rest =>
            have ⟨hOpNotIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
            by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
            · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
              have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
              obtain ⟨t, h0, hGet, hChk2, hPres2⟩ := checkStackTypesIf_push_roll_step d rest2 st st' s hMatch hChk
              have hLen2 : rest2.length ≤ k := by simp at hLen; omega
              refine ⟨fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h),
                fun s1 hS1 => ⟨fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h),
                fun s2 hS2 => ?_⟩⟩
              have hRun2 : runOps [.push (.bigint d), .opcode "OP_ROLL"] s = .ok s2 := by
                rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (fun _ _ h => by cases h), hS1]
                dsimp only
                rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ROLL") _ s1 (fun _ _ h => by cases h), hS2]
                simp [Stack.Eval.runOps_nil]
              exact ih rest2 hLen2 _ st' s2 hRest2NoIf (hPres2 s2 hRun2) hChk2
            · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
              · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                have hRest2NoIf : noIfOp rest2 := ((noIfOp_cons_iff _ _).mp hRestNoIf).2
                obtain ⟨t, h0, hGet, hChk2, hPres2⟩ := checkStackTypesIf_push_pick_step d rest2 st st' s hMatch hChk
                have hLen2 : rest2.length ≤ k := by simp at hLen; omega
                refine ⟨fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h),
                  fun s1 hS1 => ⟨fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h),
                  fun s2 hS2 => ?_⟩⟩
                have hRun2 : runOps [.push (.bigint d), .opcode "OP_PICK"] s = .ok s2 := by
                  rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (fun _ _ h => by cases h), hS1]
                  dsimp only
                  rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_PICK") _ s1 (fun _ _ h => by cases h), hS2]
                  simp [Stack.Eval.runOps_nil]
                exact ih rest2 hLen2 _ st' s2 hRest2NoIf (hPres2 s2 hRun2) hChk2
              · rw [checkStackTypesIf.eq_4 st op rest
                  (fun d r h1 h2 => hRoll ⟨d, r, h1, h2⟩)
                  (fun d r h1 h2 => hPick ⟨d, r, h1, h2⟩)] at hChk
                have hEqOp : checkStackOpTypeIf op st = checkNonIfOpTypeAlt op st := by
                  cases op with
                  | ifOp t e => exact absurd rfl (hOpNotIf t e)
                  | _ => unfold checkStackOpTypeIf; rfl
                rw [hEqOp] at hChk
                cases h1 : checkNonIfOpTypeAlt op st with
                | none => rw [h1] at hChk; cases hChk
                | some st1 =>
                    rw [h1] at hChk
                    have hLen1 : rest.length ≤ k := by simp at hLen; omega
                    have hRPRot : (∀ d, (op = .roll d ∨ op = .pick d) → d < s.stack.length) ∧
                        (op = .rot → 3 ≤ s.stack.length) := by
                      by_cases hNot : op = .opcode "OP_NOT"
                      · subst hNot
                        exact ⟨fun _ h => (by rcases h with h | h <;> cases h), fun h => (by cases h)⟩
                      · have hEqAlt : checkNonIfOpTypeAlt op st = checkStackOpTypeAlt op st := by
                          cases op with
                          | opcode code =>
                              by_cases hc : code = "OP_NOT"
                              · subst hc; exact absurd rfl hNot
                              · unfold checkNonIfOpTypeAlt; simp
                          | _ => unfold checkNonIfOpTypeAlt; rfl
                        rw [hEqAlt] at h1
                        have hSnd := checkStackOpTypeAlt_sound op st st1 s hMatch h1
                        exact ⟨hSnd.2.2.1, hSnd.2.2.2.1⟩
                    exact ⟨hRPRot.1, hRPRot.2, fun s' hStep =>
                      ih rest hLen1 st1 st' s' hRestNoIf
                        (checkNonIfOpTypeAlt_preserves op st st1 s s' hMatch h1 hStep) hChk⟩
  exact hInd ops.length ops (Nat.le_refl _)

/-- Segment gate for `rollPickFixpointFlat 64` on a flat `noIfOp` segment (altstack-aware). -/
private def rollPickSegOK (seg : List StackOp) (st : List ValType × List ValType) : Bool :=
  stackOpsEqIf (rollPickFixpointFlat 64 seg) seg ||
  (checkStackTypesIf seg st).isSome

private theorem rollPickSegOK_flat_sound (seg : List StackOp) (st : List ValType × List ValType) (s : StackState)
    (hNoIf : noIfOp seg) (hOK : rollPickSegOK seg st = true) (hMatch : StackAltMatch s st) :
    runOps (rollPickFixpointFlat 64 seg) s = runOps seg s := by
  unfold rollPickSegOK at hOK
  simp only [Bool.or_eq_true, Option.isSome_iff_exists] at hOK
  rcases hOK with hNoop | ⟨t1, h1⟩
  · rw [stackOpsEqIf_sound _ _ hNoop]
  · have hRP := checkStackTypesIf_rollPickDepthOK seg st t1 s hNoIf hMatch h1
    have hEq := peepholeRollPickFold_runOps_eq seg s hNoIf hRP
    unfold peepholeRollPickFold at hEq
    have hList : rollPickListTRgo seg [] = seg := by
      rw [rollPickListTRgo_eq, List.reverse_nil, List.nil_append]
      have hMapId : ∀ (l : List StackOp), noIfOp l → l.map rollPickOp = l := by
        intro l
        induction l with
        | nil => intro _; rfl
        | cons op r ih =>
            intro hN
            have ⟨hOp, hRest⟩ := (noIfOp_cons_iff op r).mp hN
            simp [rollPickOp_nonIf op hOp, ih hRest]
      exact hMapId seg hNoIf
    rwa [hList] at hEq

mutual

def checkRollPickOp (op : StackOp) (st : List ValType × List ValType) :
    Option (List ValType × List ValType) :=
  match op with
  | .ifOp thn els =>
      match st.1 with
      | _ :: rest =>
          let stBody := (rest, st.2)
          if !checkRollPickIf thn stBody then none
          else
            match checkStackTypesIf thn stBody with
            | none => none
            | some stThn =>
                match els with
                | none => if stThn == stBody then some stThn else none
                | some eOps =>
                    if !checkRollPickIf eOps stBody then none
                    else
                      match checkStackTypesIf eOps stBody with
                      | some stEls => if stThn == stEls then some stThn else none
                      | none => none
      | [] => none
  | other => checkNonIfOpTypeAlt other st
termination_by (sizeOf op, 0)

def checkRollPickBranches : List StackOp → List ValType × List ValType → Option (List ValType × List ValType)
  | [], st => some st
  | .push (.bigint d) :: .opcode "OP_ROLL" :: rest, st =>
      if 0 ≤ d then
        match st.1[d.toNat]? with
        | some t => checkRollPickBranches rest (t :: st.1.eraseIdx d.toNat, st.2)
        | none => none
      else none
  | .push (.bigint d) :: .opcode "OP_PICK" :: rest, st =>
      if 0 ≤ d then
        match st.1[d.toNat]? with
        | some t => checkRollPickBranches rest (t :: st.1, st.2)
        | none => none
      else none
  | op :: rest, st =>
      match checkRollPickOp op st with
      | some st' => checkRollPickBranches rest st'
      | none => none
termination_by ops _ => (sizeOf ops, 0)

def checkRollPickIf (ops : List StackOp) (st : List ValType × List ValType) : Bool :=
  (checkRollPickBranches ops st).isSome &&
  checkFlatSegsOK rollPickSegOK (rollPickListTRgo ops []) st
termination_by (sizeOf ops, 1)

end

private theorem checkRollPickOp_nonIf (op : StackOp) (st : List ValType × List ValType) (h : ∀ t e, op ≠ .ifOp t e) :
    checkRollPickOp op st = checkNonIfOpTypeAlt op st := by
  cases op with | ifOp t e => exact absurd rfl (h t e) | _ => unfold checkRollPickOp; rfl

/-- Recursive soundness of `peepholeRollPickFold` on arbitrary nested `.ifOp` trees (altstack-aware). -/
theorem peepholeRollPickFold_runOps_eq_of_checkRollPickIf :
    ∀ (ops : List StackOp) (st : List ValType × List ValType) (s : StackState),
      checkRollPickIf ops st = true →
      StackAltMatch s st →
      runOps (peepholeRollPickFold ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops = sz → ∀ st s,
      checkRollPickIf ops st = true → StackAltMatch s st →
      runOps (peepholeRollPickFold ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz st s hOK hMatch => by
      unfold checkRollPickIf at hOK
      simp only [Bool.and_eq_true, Option.isSome_iff_exists] at hOK
      obtain ⟨⟨stOut, hBr⟩, hFlat⟩ := hOK
      unfold peepholeRollPickFold
      rw [lift_flat_sound_across_ifOp (rollPickFixpointFlat 64) rollPickSegOK
        (rollPickFixpointFlat_append_ifOp 64) rollPickSegOK_flat_sound
        (rollPickListTRgo ops []) st s hFlat hMatch]
      rw [rollPickListTRgo_eq, List.reverse_nil, List.nil_append]
      have hWalk : ∀ (n : Nat) (l : List StackOp), l.length ≤ n → sizeOf l ≤ sizeOf ops →
          ∀ (stl stl' : List ValType × List ValType) (sl : StackState),
          checkRollPickBranches l stl = some stl' →
          StackAltMatch sl stl →
          runOps (l.map rollPickOp) sl = runOps l sl := by
        intro n
        induction n with
        | zero =>
            intro l hLen _ _ _ _ _ _
            cases l with
            | nil => rfl
            | cons _ _ => simp at hLen
        | succ k ihr =>
            intro l hLen hLe stl stl' sl hB hM
            cases l with
            | nil => rfl
            | cons op rest =>
                have hRestLe : sizeOf rest ≤ sizeOf ops := by
                  have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
                  omega
                by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
                · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
                  rw [checkRollPickBranches.eq_2] at hB
                  by_cases h0 : 0 ≤ d
                  · rw [if_pos h0] at hB
                    cases hGet : stl.1[d.toNat]? with
                    | none => rw [hGet] at hB; cases hB
                    | some t =>
                        rw [hGet] at hB
                        have hLen2 : rest2.length ≤ k := by simp at hLen; omega
                        have hLe2 : sizeOf rest2 ≤ sizeOf ops := by
                          have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) := by simp_wf; omega
                          omega
                        simp only [List.map_cons, rollPickOp_nonIf (.push (.bigint d)) (by intro _ _ h; cases h),
                                   rollPickOp_nonIf (.opcode "OP_ROLL") (by intro _ _ h; cases h)]
                        rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ sl (by intro _ _ h; cases h),
                            Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ sl (by intro _ _ h; cases h)]
                        cases hS1 : stepNonIf (.push (.bigint d)) sl with
                        | error _ => rfl
                        | ok s1 =>
                            dsimp only
                            rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ROLL") _ s1 (by intro _ _ h; cases h),
                                Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ROLL") _ s1 (by intro _ _ h; cases h)]
                            cases hS2 : stepNonIf (.opcode "OP_ROLL") s1 with
                            | error _ => rfl
                            | ok s2 =>
                                have hM2 := stepNonIf_push_roll_matches d h0 stl t sl hM hGet s1 hS1 s2 hS2
                                exact ihr rest2 hLen2 hLe2 _ stl' s2 hB hM2
                  · rw [if_neg h0] at hB; cases hB
                · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
                  · rcases hPick with ⟨d, rest2, rfl, rfl⟩
                    rw [checkRollPickBranches.eq_3] at hB
                    by_cases h0 : 0 ≤ d
                    · rw [if_pos h0] at hB
                      cases hGet : stl.1[d.toNat]? with
                      | none => rw [hGet] at hB; cases hB
                      | some t =>
                          rw [hGet] at hB
                          have hLen2 : rest2.length ≤ k := by simp at hLen; omega
                          have hLe2 : sizeOf rest2 ≤ sizeOf ops := by
                            have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_PICK" :: rest2) := by simp_wf; omega
                            omega
                          simp only [List.map_cons, rollPickOp_nonIf (.push (.bigint d)) (by intro _ _ h; cases h),
                                     rollPickOp_nonIf (.opcode "OP_PICK") (by intro _ _ h; cases h)]
                          rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ sl (by intro _ _ h; cases h),
                              Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ sl (by intro _ _ h; cases h)]
                          cases hS1 : stepNonIf (.push (.bigint d)) sl with
                          | error _ => rfl
                          | ok s1 =>
                              dsimp only
                              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_PICK") _ s1 (by intro _ _ h; cases h),
                                  Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_PICK") _ s1 (by intro _ _ h; cases h)]
                              cases hS2 : stepNonIf (.opcode "OP_PICK") s1 with
                              | error _ => rfl
                              | ok s2 =>
                                  have hM2 := stepNonIf_push_pick_matches d h0 stl t sl hM hGet s1 hS1 s2 hS2
                                  exact ihr rest2 hLen2 hLe2 _ stl' s2 hB hM2
                    · rw [if_neg h0] at hB; cases hB
                  · rw [checkRollPickBranches.eq_4 stl op rest
                          (fun d r h1 h2 => hRoll ⟨d, r, h1, h2⟩)
                          (fun d r h1 h2 => hPick ⟨d, r, h1, h2⟩)] at hB
                    have hRestLen : rest.length ≤ k := by simp at hLen; omega
                    cases hOp : checkRollPickOp op stl with
                    | none => simp [hOp] at hB
                    | some stl1 =>
                        simp only [hOp] at hB
                        by_cases hIf : ∃ thn els, op = .ifOp thn els
                        · rcases hIf with ⟨thn, els, rfl⟩
                          unfold checkRollPickOp at hOp
                          rcases stl with ⟨tl, alt⟩
                          cases tl with
                          | nil => simp at hOp
                          | cons t0 tRest =>
                                  cases hThnOK : checkRollPickIf thn (tRest, alt) with
                                  | false => simp [hThnOK] at hOp
                                  | true =>
                                      simp only [hThnOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                      cases hThnT : checkStackTypesIf thn (tRest, alt) with
                                      | none => simp [hThnT] at hOp
                                      | some stThn =>
                                          simp only [hThnT] at hOp
                                          have hThnLt : sizeOf thn < sz := by
                                            have : sizeOf thn < sizeOf (StackOp.ifOp thn els :: rest) := by simp_wf; omega
                                            omega
                                          cases hStk : sl.stack with
                                          | nil => simp [StackAltMatch, StackMatchesTypes, hStk] at hM
                                          | cons v0 sRest =>
                                              have hMrest : StackAltMatch { sl with stack := sRest } (tRest, alt) :=
                                                ⟨by have h1 := hM.1; rw [hStk] at h1; exact h1.2, hM.2⟩
                                              simp only [List.map_cons, rollPickOp_ifOp]
                                              rw [runOps_cons_ifOp_eq, runOps_cons_ifOp_eq]
                                              simp only [StackState.pop?, hStk]
                                              cases asBool? v0 with
                                              | none => rfl
                                              | some b =>
                                                  cases b with
                                                  | true =>
                                                      have hThnEq := ih (sizeOf thn) hThnLt thn rfl (tRest, alt) { sl with stack := sRest } hThnOK hMrest
                                                      change (match runOps (peepholeRollPickFold thn) { sl with stack := sRest } with
                                                        | Except.error e => Except.error e | Except.ok s' => runOps (rest.map rollPickOp) s') = _
                                                      rw [hThnEq]
                                                      cases hRT : runOps thn { sl with stack := sRest } with
                                                      | error e => rfl
                                                      | ok s1 =>
                                                          have hStl1Eq : stl1 = stThn := by
                                                            cases els with
                                                            | none =>
                                                                by_cases hE : (stThn == (tRest, alt)) = true
                                                                · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                                · simp [hE] at hOp
                                                            | some eOps =>
                                                                cases hEOK : checkRollPickIf eOps (tRest, alt) with
                                                                | false => simp [hEOK] at hOp
                                                                | true =>
                                                                    simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                                    cases hET : checkStackTypesIf eOps (tRest, alt) with
                                                                    | none => simp [hET] at hOp
                                                                    | some stEls =>
                                                                        simp only [hET] at hOp
                                                                        by_cases hE : (stThn == stEls) = true
                                                                        · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                                        · simp [hE] at hOp
                                                          rw [hStl1Eq] at hB
                                                          have hM1 := checkStackTypesIf_preserves thn (tRest, alt) stThn
                                                            { sl with stack := sRest } s1 hMrest hThnT hRT
                                                          exact ihr rest hRestLen hRestLe stThn stl' s1 hB hM1
                                                  | false =>
                                                      cases els with
                                                      | none =>
                                                          by_cases hE : (stThn == (tRest, alt)) = true
                                                          · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                            have hEqR : stThn = (tRest, alt) := beq_iff_eq.mp hE
                                                            rw [← hOp, hEqR] at hB
                                                            exact ihr rest hRestLen hRestLe (tRest, alt) stl' { sl with stack := sRest } hB hMrest
                                                          · simp [hE] at hOp
                                                      | some eOps =>
                                                          cases hEOK : checkRollPickIf eOps (tRest, alt) with
                                                          | false => simp [hEOK] at hOp
                                                          | true =>
                                                              simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                              cases hET : checkStackTypesIf eOps (tRest, alt) with
                                                              | none => simp [hET] at hOp
                                                              | some stEls =>
                                                                  simp only [hET] at hOp
                                                                  by_cases hE : (stThn == stEls) = true
                                                                  · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                                    have hEqE : stThn = stEls := beq_iff_eq.mp hE
                                                                    have hElsLt : sizeOf eOps < sz := by
                                                                      have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps) :: rest) := by simp_wf; omega
                                                                      omega
                                                                    have hElsEq := ih (sizeOf eOps) hElsLt eOps rfl (tRest, alt) { sl with stack := sRest } hEOK hMrest
                                                                    dsimp only [Option.map]
                                                                    rw [hElsEq]
                                                                    cases hRE : runOps eOps { sl with stack := sRest } with
                                                                    | error e => rfl
                                                                    | ok s1 =>
                                                                        have hM1 := checkStackTypesIf_preserves eOps (tRest, alt) stEls
                                                                          { sl with stack := sRest } s1 hMrest hET hRE
                                                                        rw [← hOp, hEqE] at hB
                                                                        exact ihr rest hRestLen hRestLe stEls stl' s1 hB hM1
                                                                  · simp [hE] at hOp
                        · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
                          rw [checkRollPickOp_nonIf op stl hNotIf] at hOp
                          simp only [List.map_cons, rollPickOp_nonIf op hNotIf]
                          rw [Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf]
                          cases hStep : stepNonIf op sl with
                          | error e => rfl
                          | ok s1 =>
                              have hM1 := checkNonIfOpTypeAlt_preserves op stl stl1 sl s1 hM hOp hStep
                              exact ihr rest hRestLen hRestLe stl1 stl' s1 hB hM1
      exact hWalk ops.length ops (Nat.le_refl _) (Nat.le_refl _) st stOut s hBr hMatch
  exact hInd (sizeOf ops) ops rfl

/-! ## Unconditional `OP_CHECKMULTISIG; OP_VERIFY` Fusion Soundness (Pre-Push Gate) -/

/-- Checks that every adjacent `OP_CHECKMULTISIG :: OP_VERIFY` pair in a flat op list
is immediately preceded by `.push (.bigint n)` with `0 ≤ n` (as emitted by `lowerCheckMultiSigOpsLive`). -/
def checkMultiSigFusePreOK : List StackOp → Bool
  | [] => true
  | .push (.bigint n) :: .opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest =>
      decide (0 ≤ n) && checkMultiSigFusePreOK rest
  | .opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: _ => false
  | _ :: rest => checkMultiSigFusePreOK rest

private theorem runOps_pushNonNeg_checkMultiSigVerify_eq (n : Int) (hn : 0 ≤ n) (s : StackState) :
    runOps [.push (.bigint n), .opcode "OP_CHECKMULTISIGVERIFY"] s =
    runOps [.push (.bigint n), .opcode "OP_CHECKMULTISIG", .opcode "OP_VERIFY"] s := by
  have hNN : asNonNegativeNat? (.vBigint n) = some n.toNat := by
    simp [asNonNegativeNat?, asInt?, hn]
  simp only [runOps, stepNonIf, runOpcode, runCheckMultiSig, runCheckMultiSigFull, StackState.push, hNN]
  cases parseCheckMultiSigFrame { s with stack := .vBigint n :: s.stack } with
  | error e => rfl
  | ok res =>
      rcases res with ⟨sigs, pubkeys, s'⟩
      cases hC : Crypto.checkMultiSigTx s.preimage sigs pubkeys <;>
        simp [hC, StackState.pop?, asBool?, Bool.false_eq_true]

theorem applyCheckMultiSigVerifyFuse_sound_of_preOK (ops : List StackOp)
    (hNoIf : noIfOp ops) (hPre : checkMultiSigFusePreOK ops = true) (s : StackState) :
    runOps (applyCheckMultiSigVerifyFuse ops) s = runOps ops s := by
  induction ops using checkMultiSigFusePreOK.induct generalizing s with
  | case1 => rfl
  | case2 n rest ih =>
      simp only [checkMultiSigFusePreOK, Bool.and_eq_true, decide_eq_true_eq] at hPre
      have hRestNoIf : noIfOp rest :=
        ((noIfOp_cons_iff _ _).mp ((noIfOp_cons_iff _ _).mp ((noIfOp_cons_iff _ _).mp hNoIf).2).2).2
      have hApp : applyCheckMultiSigVerifyFuse (.push (.bigint n) :: .opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest) =
          .push (.bigint n) :: .opcode "OP_CHECKMULTISIGVERIFY" :: applyCheckMultiSigVerifyFuse rest := rfl
      rw [hApp]
      change runOps ([.push (.bigint n), .opcode "OP_CHECKMULTISIGVERIFY"] ++ applyCheckMultiSigVerifyFuse rest) s =
             runOps ([.push (.bigint n), .opcode "OP_CHECKMULTISIG", .opcode "OP_VERIFY"] ++ rest) s
      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, runOps_pushNonNeg_checkMultiSigVerify_eq n hPre.1 s]
      cases runOps [.push (.bigint n), .opcode "OP_CHECKMULTISIG", .opcode "OP_VERIFY"] s with
      | error e => rfl
      | ok s1 => exact ih hRestNoIf hPre.2 s1
  | case3 rest =>
      simp [checkMultiSigFusePreOK] at hPre
  | case4 op rest hNot2 hNot3 ih =>
      have ⟨hOpNoIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
      have hPreRest : checkMultiSigFusePreOK rest = true := by
        rw [checkMultiSigFusePreOK.eq_4 op rest hNot2 hNot3] at hPre
        exact hPre
      have hApp : applyCheckMultiSigVerifyFuse (op :: rest) = op :: applyCheckMultiSigVerifyFuse rest := by
        exact applyCheckMultiSigVerifyFuse.eq_3 op rest (fun s' h1 h2 => hNot3 s' h1 h2)
      rw [hApp, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNoIf, Stack.Eval.runOps_cons_nonIf_eq op _ s hOpNoIf]
      cases stepNonIf op s with
      | error e => rfl
      | ok s1 => exact ih hRestNoIf hPreRest s1

/-! ## Flat `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` Peephole Split Gate (`checkCMSFlatPassOK`) -/

private abbrev ValHint := ValType × Option Int

private def valMatchesHint (v : Value) (h : ValHint) : Prop :=
  valMatchesType v h.1 ∧ (∀ k, h.2 = some k → v = .vBigint k)

private def StackMatchesHints : List Value → List ValHint → Prop
  | [], [] => True
  | v :: vs, h :: hs => valMatchesHint v h ∧ StackMatchesHints vs hs
  | _, _ => False

private theorem stackMatchesHints_map_fst :
    ∀ {vs : List Value} {hs : List ValHint},
      StackMatchesHints vs hs → StackMatchesTypes vs (hs.map Prod.fst)
  | [], [], _ => trivial
  | _ :: _, _ :: _, ⟨hH, hT⟩ => ⟨hH.1, stackMatchesHints_map_fst hT⟩
  | [], _ :: _, h => False.elim h
  | _ :: _, [], h => False.elim h

private theorem stackMatchesHints_of_types :
    ∀ {vs : List Value} {ts : List ValType},
      StackMatchesTypes vs ts → StackMatchesHints vs (ts.map (·, none))
  | [], [], _ => trivial
  | _ :: _, _ :: _, ⟨hH, hT⟩ => ⟨⟨hH, fun _ hk => by cases hk⟩, stackMatchesHints_of_types hT⟩
  | [], _ :: _, h => False.elim h
  | _ :: _, [], h => False.elim h

private theorem stackMatchesHints_getElem? :
    ∀ {vs : List Value} {hs : List ValHint}, StackMatchesHints vs hs → ∀ (d : Nat) (h : ValHint),
      hs[d]? = some h → ∃ v, vs[d]? = some v ∧ valMatchesHint v h
  | [], [], _, _, _, hAt => by simp at hAt
  | v :: _, h0 :: _, ⟨hH, _⟩, 0, h, hAt => by
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hAt; subst hAt
      exact ⟨v, rfl, hH⟩
  | _ :: vs, _ :: hs, ⟨_, hT⟩, d + 1, h, hAt =>
      stackMatchesHints_getElem? hT d h hAt
  | [], _ :: _, hM, _, _, _ => False.elim hM
  | _ :: _, [], hM, _, _, _ => False.elim hM

private theorem stackMatchesHints_eraseIdx :
    ∀ (d : Nat) {vs : List Value} {hs : List ValHint},
      StackMatchesHints vs hs → StackMatchesHints (vs.eraseIdx d) (hs.eraseIdx d)
  | _, [], [], _ => trivial
  | 0, _ :: _, _ :: _, ⟨_, hT⟩ => hT
  | d + 1, _ :: _, _ :: _, ⟨hH, hT⟩ => ⟨hH, stackMatchesHints_eraseIdx d hT⟩
  | _, [], _ :: _, hM => False.elim hM
  | _, _ :: _, [], hM => False.elim hM

private def checkHintOp (op : StackOp) (hs : List ValHint) : Option (List ValHint) :=
  match op with
  | .push (.bigint k) => some ((.tInt, some k) :: hs)
  | .push (.bool _)   => some ((.tBool, none) :: hs)
  | .push (.bytes _)  => some ((.tBytes, none) :: hs)
  | .dup => match hs with | h :: r => some (h :: h :: r) | _ => none
  | .drop => match hs with | _ :: r => some r | _ => none
  | .swap => match hs with | a :: b :: r => some (b :: a :: r) | _ => none
  | .nip => match hs with | a :: _ :: r => some (a :: r) | _ => none
  | .over => match hs with | a :: b :: r => some (b :: a :: b :: r) | _ => none
  | .tuck => match hs with | a :: b :: r => some (a :: b :: a :: r) | _ => none
  | .rot => match hs with | a :: b :: c :: r => some (c :: a :: b :: r) | _ => none
  | .pick d | .pickStruct d => match hs[d]? with | some h => some (h :: hs) | none => none
  | .roll d => match hs[d]? with | some h => some (h :: hs.eraseIdx d) | none => none
  | .ifOp _ _ => none
  | _ => (checkStackOpType op (hs.map Prod.fst)).map (fun ts' => ts'.map (·, none))

private def checkHintOps : List StackOp → List ValHint → Option (List ValHint)
  | [], hs => some hs
  | op :: rest, hs =>
      match checkHintOp op hs with
      | some hs' => checkHintOps rest hs'
      | none => none

private theorem checkHintOp_preserves (op : StackOp) (hs hs' : List ValHint) (s s' : StackState)
    (hM : StackMatchesHints s.stack hs) (hChk : checkHintOp op hs = some hs')
    (hStep : stepNonIf op s = .ok s') :
    StackMatchesHints s'.stack hs' ∧ s'.altstack = s.altstack := by
  cases op with
  | push pv =>
      cases pv with
      | bigint k =>
          simp only [checkHintOp, Option.some.injEq] at hChk; subst hChk
          cases s; simp [stepNonIf, StackState.push] at hStep; subst hStep
          exact ⟨⟨⟨trivial, fun _ hk => by injection hk with hk; subst hk; rfl⟩, hM⟩, rfl⟩
      | bool b =>
          simp only [checkHintOp, Option.some.injEq] at hChk; subst hChk
          cases s; simp [stepNonIf, StackState.push] at hStep; subst hStep
          exact ⟨⟨⟨trivial, fun _ hk => by cases hk⟩, hM⟩, rfl⟩
      | bytes bs =>
          simp only [checkHintOp, Option.some.injEq] at hChk; subst hChk
          cases s; simp [stepNonIf, StackState.push] at hStep; subst hStep
          exact ⟨⟨⟨trivial, fun _ hk => by cases hk⟩, hM⟩, rfl⟩
  | dup =>
      rcases hs with _ | ⟨h0, hr⟩ <;> simp only [checkHintOp, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesHints] at hM)
      simp [stepNonIf, applyDup] at hStep; subst hStep; exact ⟨⟨hM.1, hM.1, hM.2⟩, rfl⟩
  | drop =>
      rcases hs with _ | ⟨h0, hr⟩ <;> simp only [checkHintOp, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, sr⟩ <;> try (simp [StackMatchesHints] at hM)
      simp [stepNonIf, applyDrop] at hStep; subst hStep; exact ⟨hM.2, rfl⟩
  | swap =>
      rcases hs with _ | ⟨h0, _ | ⟨h1, hr⟩⟩ <;> simp only [checkHintOp, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesHints] at hM)
      simp [stepNonIf, applySwap] at hStep; subst hStep; exact ⟨⟨hM.2.1, hM.1, hM.2.2⟩, rfl⟩
  | nip =>
      rcases hs with _ | ⟨h0, _ | ⟨h1, hr⟩⟩ <;> simp only [checkHintOp, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesHints] at hM)
      simp [stepNonIf, applyNip] at hStep; subst hStep; exact ⟨⟨hM.1, hM.2.2⟩, rfl⟩
  | over =>
      rcases hs with _ | ⟨h0, _ | ⟨h1, hr⟩⟩ <;> simp only [checkHintOp, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesHints] at hM)
      simp [stepNonIf, applyOver] at hStep; subst hStep; exact ⟨⟨hM.2.1, hM.1, hM.2.1, hM.2.2⟩, rfl⟩
  | tuck =>
      rcases hs with _ | ⟨h0, _ | ⟨h1, hr⟩⟩ <;> simp only [checkHintOp, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, sr⟩⟩ <;> try (simp [StackMatchesHints] at hM)
      simp [stepNonIf, applyTuck] at hStep; subst hStep; exact ⟨⟨hM.1, hM.2.1, hM.1, hM.2.2⟩, rfl⟩
  | rot =>
      rcases hs with _ | ⟨h0, _ | ⟨h1, _ | ⟨h2, hr⟩⟩⟩ <;> simp only [checkHintOp, Option.some.injEq, reduceCtorEq] at hChk
      subst hChk; cases s with | mk st alt o p pre =>
      rcases st with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, sr⟩⟩⟩ <;> try (simp [StackMatchesHints] at hM)
      simp [stepNonIf, applyRot] at hStep; subst hStep; exact ⟨⟨hM.2.2.1, hM.1, hM.2.1, hM.2.2.2⟩, rfl⟩
  | pick d =>
      unfold checkHintOp at hChk
      cases hAt : hs[d]? with
      | none => simp [hAt] at hChk
      | some hd =>
          simp only [hAt, Option.some.injEq] at hChk; subst hChk
          obtain ⟨v, hvAt, hvM⟩ := stackMatchesHints_getElem? hM d hd hAt
          have hLt : d < s.stack.length := (List.getElem?_eq_some_iff.mp hvAt).1
          have hBang : s.stack[d]! = v := by rw [List.getElem!_eq_getElem?_getD, hvAt]; rfl
          unfold stepNonIf applyPick at hStep
          have hNotGe : ¬(d ≥ s.stack.length) := by omega
          simp only [hNotGe, ↓reduceIte, Except.ok.injEq] at hStep; subst hStep
          exact ⟨⟨by simpa [StackState.push, hBang] using hvM, hM⟩, rfl⟩
  | pickStruct d =>
      unfold checkHintOp at hChk
      cases hAt : hs[d]? with
      | none => simp [hAt] at hChk
      | some hd =>
          simp only [hAt, Option.some.injEq] at hChk; subst hChk
          obtain ⟨v, hvAt, hvM⟩ := stackMatchesHints_getElem? hM d hd hAt
          have hLt : d < s.stack.length := (List.getElem?_eq_some_iff.mp hvAt).1
          have hBang : s.stack[d]! = v := by rw [List.getElem!_eq_getElem?_getD, hvAt]; rfl
          unfold stepNonIf applyPickStruct at hStep
          have hNotGe : ¬(d ≥ s.stack.length) := by omega
          simp only [hNotGe, ↓reduceIte, Except.ok.injEq] at hStep; subst hStep
          exact ⟨⟨by simpa [StackState.push, hBang] using hvM, hM⟩, rfl⟩
  | roll d =>
      unfold checkHintOp at hChk
      cases hAt : hs[d]? with
      | none => simp [hAt] at hChk
      | some hd =>
          simp only [hAt, Option.some.injEq] at hChk; subst hChk
          obtain ⟨v, hvAt, hvM⟩ := stackMatchesHints_getElem? hM d hd hAt
          have hLt : d < s.stack.length := (List.getElem?_eq_some_iff.mp hvAt).1
          have hBang : s.stack[d]! = v := by rw [List.getElem!_eq_getElem?_getD, hvAt]; rfl
          unfold stepNonIf applyRoll at hStep
          have hNotGe : ¬(d ≥ s.stack.length) := by omega
          simp only [hNotGe, ↓reduceIte, Except.ok.injEq] at hStep; subst hStep
          exact ⟨⟨by simpa [hBang] using hvM, stackMatchesHints_eraseIdx d hM⟩, rfl⟩
  | ifOp _ _ => cases hChk
  | opcode code =>
      unfold checkHintOp at hChk
      cases hC : checkStackOpType (.opcode code) (hs.map Prod.fst) with
      | none => rw [hC] at hChk; cases hChk
      | some ts' =>
          rw [hC] at hChk; simp only [Option.map_some, Option.some.injEq] at hChk; subst hChk
          have ⟨hStk, hAlt⟩ := (checkStackOpType_sound_full (.opcode code) (hs.map Prod.fst) ts' s
            (stackMatchesHints_map_fst hM) hC).2.2.2.2 s' hStep
          exact ⟨stackMatchesHints_of_types hStk, hAlt⟩
  | placeholder i nm =>
      unfold checkHintOp at hChk
      cases hC : checkStackOpType (.placeholder i nm) (hs.map Prod.fst) with
      | none => rw [hC] at hChk; cases hChk
      | some ts' =>
          rw [hC] at hChk; simp only [Option.map_some, Option.some.injEq] at hChk; subst hChk
          have ⟨hStk, hAlt⟩ := (checkStackOpType_sound_full (.placeholder i nm) (hs.map Prod.fst) ts' s
            (stackMatchesHints_map_fst hM) hC).2.2.2.2 s' hStep
          exact ⟨stackMatchesHints_of_types hStk, hAlt⟩
  | pushCodesepIndex =>
      unfold checkHintOp at hChk
      cases hC : checkStackOpType .pushCodesepIndex (hs.map Prod.fst) with
      | none => rw [hC] at hChk; cases hChk
      | some ts' =>
          rw [hC] at hChk; simp only [Option.map_some, Option.some.injEq] at hChk; subst hChk
          have ⟨hStk, hAlt⟩ := (checkStackOpType_sound_full .pushCodesepIndex (hs.map Prod.fst) ts' s
            (stackMatchesHints_map_fst hM) hC).2.2.2.2 s' hStep
          exact ⟨stackMatchesHints_of_types hStk, hAlt⟩
  | rawBytes b =>
      unfold checkHintOp at hChk
      cases hC : checkStackOpType (.rawBytes b) (hs.map Prod.fst) with
      | none => rw [hC] at hChk; cases hChk
      | some ts' =>
          rw [hC] at hChk; simp only [Option.map_some, Option.some.injEq] at hChk; subst hChk
          have ⟨hStk, hAlt⟩ := (checkStackOpType_sound_full (.rawBytes b) (hs.map Prod.fst) ts' s
            (stackMatchesHints_map_fst hM) hC).2.2.2.2 s' hStep
          exact ⟨stackMatchesHints_of_types hStk, hAlt⟩

private theorem checkHintOps_preserves :
    ∀ (ops : List StackOp) (hs hs' : List ValHint) (s s' : StackState),
      noIfOp ops → StackMatchesHints s.stack hs → checkHintOps ops hs = some hs' →
      runOps ops s = .ok s' →
      StackMatchesHints s'.stack hs' ∧ s'.altstack = s.altstack
  | [], hs, hs', s, s', _, hM, hChk, hRun => by
      simp only [checkHintOps, Option.some.injEq] at hChk
      rw [Stack.Eval.runOps_nil, Except.ok.injEq] at hRun
      subst hChk; subst hRun; exact ⟨hM, rfl⟩
  | op :: rest, hs, hs', s, s', hNoIf, hM, hChk, hRun => by
      have ⟨hOpNoIf, hRestNoIf⟩ := (noIfOp_cons_iff op rest).mp hNoIf
      unfold checkHintOps at hChk
      cases h1 : checkHintOp op hs with
      | none => simp [h1] at hChk
      | some hs1 =>
          simp only [h1] at hChk
          rw [Stack.Eval.runOps_cons_nonIf_eq op rest s hOpNoIf] at hRun
          cases hStep : stepNonIf op s with
          | error e => simp [hStep] at hRun
          | ok sMid =>
              simp only [hStep] at hRun
              have ⟨hM1, hA1⟩ := checkHintOp_preserves op hs hs1 s sMid hM h1 hStep
              have ⟨hM2, hA2⟩ := checkHintOps_preserves rest hs1 hs' sMid s' hRestNoIf hM1 hChk hRun
              exact ⟨hM2, hA2.trans hA1⟩

private def popBytesHints : Nat → List ValHint → Option (List ValHint)
  | 0, hs => some hs
  | n + 1, (.tBytes, _) :: hs => popBytesHints n hs
  | _ + 1, _ => none

private theorem popBytesN_matchesHints :
    ∀ (role : String) (n : Nat) (hs hsRest : List ValHint) (s s' : StackState) (bs : List ByteArray),
      StackMatchesHints s.stack hs →
      popBytesHints n hs = some hsRest →
      popBytesN role n s = .ok (bs, s') →
      StackMatchesHints s'.stack hsRest ∧ s'.altstack = s.altstack
  | _, 0, hs, hsRest, s, s', _, hM, hPopH, hPop => by
      simp only [popBytesHints, Option.some.injEq] at hPopH; subst hPopH
      simp only [popBytesN, Except.ok.injEq, Prod.mk.injEq] at hPop
      obtain ⟨_, rfl⟩ := hPop; exact ⟨hM, rfl⟩
  | role, n + 1, hs, hsRest, s, s', bs, hM, hPopH, hPop => by
      rcases hs with _ | ⟨⟨t0, o0⟩, hr⟩
      · simp [popBytesHints] at hPopH
      · cases t0 with
        | tInt | tBool => simp [popBytesHints] at hPopH
        | tBytes =>
            simp only [popBytesHints] at hPopH
            cases s with | mk stk alt o p pre =>
            rcases stk with _ | ⟨v0, sr⟩
            · simp [StackMatchesHints] at hM
            · rcases v0 with _ | _ | b0 | _ | _ <;> try exact False.elim hM.1.1
              simp only [popBytesN, StackState.pop?, asBytes?] at hPop
              cases hRec : popBytesN role n { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre } with
              | error e => simp [hRec] at hPop
              | ok pr =>
                  rcases pr with ⟨bsR, s''⟩
                  simp only [hRec, Except.ok.injEq, Prod.mk.injEq] at hPop
                  obtain ⟨_, rfl⟩ := hPop
                  exact popBytesN_matchesHints role n hr hsRest
                    { stack := sr, altstack := alt, outputs := o, props := p, preimage := pre } s'' bsR hM.2 hPopH hRec

private def cmsPostTypes? (n : Nat) (fused : Bool) (hsMid : List ValHint) : Option (List ValType) :=
  match popBytesHints n hsMid with
  | none => none
  | some ((.tInt, some m) :: hsAfterM) =>
      if decide (0 ≤ m ∧ m ≤ Int.ofNat n) then
        match popBytesHints m.toNat hsAfterM with
        | some (_ :: hsRem) =>
            let base := hsRem.map Prod.fst
            some (if fused then base else .tBool :: base)
        | _ => none
      else none
  | _ => none

private theorem runOps_cms_matchesPostTypes (n : Int) (hn : 0 ≤ n) (fused : Bool)
    (hsMid : List ValHint) (tsPost : List ValType) (sMid sPost : StackState)
    (hM : StackMatchesHints sMid.stack hsMid)
    (hPostH : cmsPostTypes? n.toNat fused hsMid = some tsPost)
    (hRun : runOps (if fused then [.push (.bigint n), .opcode "OP_CHECKMULTISIG", .opcode "OP_VERIFY"]
                    else [.push (.bigint n), .opcode "OP_CHECKMULTISIG"]) sMid = .ok sPost) :
    StackMatchesTypes sPost.stack tsPost ∧ sPost.altstack = sMid.altstack := by
  unfold cmsPostTypes? at hPostH
  cases hPK : popBytesHints n.toNat hsMid with
  | none => simp [hPK] at hPostH
  | some hs1 =>
      rw [hPK] at hPostH; dsimp only at hPostH
      rcases hs1 with _ | ⟨⟨tM, optM⟩, hsAfterM⟩
      · simp at hPostH
      · cases tM with
        | tBool | tBytes => simp at hPostH
        | tInt =>
            cases optM with
            | none => simp at hPostH
            | some m =>
                simp only at hPostH
                cases hMBnd : decide (0 ≤ m ∧ m ≤ Int.ofNat n.toNat) with
                | false => rw [hMBnd] at hPostH; simp at hPostH
                | true =>
                    rw [hMBnd] at hPostH; simp only [↓reduceIte] at hPostH
                    have hMRange : 0 ≤ m ∧ m ≤ Int.ofNat n.toNat := decide_eq_true_eq.mp hMBnd
                    cases hSig : popBytesHints m.toNat hsAfterM with
                    | none => rw [hSig] at hPostH; simp at hPostH
                    | some hs2 =>
                        rw [hSig] at hPostH
                        rcases hs2 with _ | ⟨_, hsRem⟩
                        · simp at hPostH
                        · simp only [Option.some.injEq] at hPostH; subst hPostH
                          have hNN : asNonNegativeNat? (.vBigint n) = some n.toNat := by
                            simp [asNonNegativeNat?, asInt?, hn]
                          have hRunFrame :
                              (match parseCheckMultiSigFrame { sMid with stack := .vBigint n :: sMid.stack } with
                              | Except.error e => Except.error e
                              | Except.ok (sigs, pks, s5) =>
                                  if fused then
                                    if Crypto.checkMultiSigTx sMid.preimage sigs pks then Except.ok s5 else Except.error EvalError.assertFailed
                                  else Except.ok (s5.push (.vBool (Crypto.checkMultiSigTx sMid.preimage sigs pks))))
                              = Except.ok sPost := by
                            cases fused with
                            | false =>
                                simp only [Bool.false_eq_true, ↓reduceIte] at hRun ⊢
                                simp only [runOps, stepNonIf, runOpcode, runCheckMultiSig,
                                  runCheckMultiSigFull, StackState.push, hNN] at hRun
                                cases hF : parseCheckMultiSigFrame { sMid with stack := .vBigint n :: sMid.stack } with
                                | error e => simp [hF] at hRun
                                | ok res => rcases res with ⟨sigs, pks, s5⟩; simpa [hF] using hRun
                            | true =>
                                simp only [↓reduceIte] at hRun ⊢
                                rw [← runOps_pushNonNeg_checkMultiSigVerify_eq n hn sMid] at hRun
                                simp only [runOps, stepNonIf, runOpcode, runCheckMultiSig,
                                  runCheckMultiSigFull, StackState.push, hNN] at hRun
                                cases hF : parseCheckMultiSigFrame { sMid with stack := .vBigint n :: sMid.stack } with
                                | error e => simp [hF] at hRun
                                | ok res =>
                                    rcases res with ⟨sigs, pks, s5⟩
                                    dsimp only at hRun ⊢
                                    cases hC : Crypto.checkMultiSigTx sMid.preimage sigs pks with
                                    | false => simp [hF, hC] at hRun
                                    | true => simp [hF, hC] at hRun ⊢; exact hRun
                          cases hF : parseCheckMultiSigFrame { sMid with stack := .vBigint n :: sMid.stack } with
                          | error e => simp [hF] at hRunFrame
                          | ok res =>
                              rcases res with ⟨sigs, pks, s5⟩
                              simp only [hF] at hRunFrame
                              -- Unpack `parseCheckMultiSigFrame`
                              unfold parseCheckMultiSigFrame at hF
                              have hNNNum : asNonNegativeNatNum? (.vBigint n) = some n.toNat := by
                                simp [asNonNegativeNatNum?, asNum?, asInt?, Int.not_lt.mpr hn]
                              simp only [StackState.pop?, hNNNum] at hF
                              cases hP1 : popBytesN "OP_CHECKMULTISIG pubkeys" n.toNat sMid with
                              | error e => simp [hP1] at hF
                              | ok r1 =>
                                  rcases r1 with ⟨pkPop, s2⟩
                                  simp only [hP1] at hF
                                  have ⟨hM2, hA2⟩ := popBytesN_matchesHints _ n.toNat hsMid _ sMid s2 pkPop hM hPK hP1
                                  cases hS2 : s2.stack with
                                  | nil => simp [StackMatchesHints, hS2] at hM2
                                  | cons vM sr2 =>
                                      rw [hS2] at hM2
                                      have hVMEq : vM = .vBigint m := hM2.1.2 m rfl
                                      subst hVMEq
                                      have hMNN : asNonNegativeNatNum? (.vBigint m) = some m.toNat := by
                                        simp [asNonNegativeNatNum?, asNum?, asInt?, hMRange.1]
                                      have hNotGt : ¬(m.toNat > n.toNat) := by
                                        simp only [Int.ofNat_eq_natCast] at hMRange; omega
                                      simp only [hS2, hMNN, hNotGt, ↓reduceIte] at hF
                                      cases hP2 : popBytesN "OP_CHECKMULTISIG signatures" m.toNat { s2 with stack := sr2 } with
                                      | error e => simp [hP2] at hF
                                      | ok r2 =>
                                          rcases r2 with ⟨sigPop, s4⟩
                                          simp only [hP2] at hF
                                          have ⟨hM4, hA4⟩ := popBytesN_matchesHints _ m.toNat hsAfterM _
                                            { s2 with stack := sr2 } s4 sigPop hM2.2 hSig hP2
                                          cases hS4 : s4.stack with
                                          | nil => simp [StackMatchesHints, hS4] at hM4
                                          | cons vDum sr4 =>
                                              rw [hS4] at hM4
                                              simp only [hS4, Except.ok.injEq, Prod.mk.injEq] at hF
                                              obtain ⟨_, _, rfl⟩ := hF
                                              have hBase : StackMatchesTypes sr4 (hsRem.map Prod.fst) :=
                                                stackMatchesHints_map_fst hM4.2
                                              have hAlt5 : s4.altstack = sMid.altstack := hA4.trans hA2
                                              cases fused with
                                              | false =>
                                                  simp only [Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hRunFrame
                                                  subst hRunFrame
                                                  exact ⟨⟨trivial, hBase⟩, hAlt5⟩
                                              | true =>
                                                  simp only [↓reduceIte] at hRunFrame
                                                  cases hC : Crypto.checkMultiSigTx sMid.preimage sigs pks with
                                                  | false => simp [hC] at hRunFrame
                                                  | true =>
                                                      simp only [hC, ↓reduceIte, Except.ok.injEq] at hRunFrame
                                                      subst hRunFrame
                                                      exact ⟨hBase, hAlt5⟩

private def splitFirstCMS : List StackOp → Option (List StackOp × Int × Bool × List StackOp)
  | [] => none
  | .push (.bigint n) :: .opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest =>
      some ([], n, true, rest)
  | .push (.bigint n) :: .opcode "OP_CHECKMULTISIG" :: rest =>
      some ([], n, false, rest)
  | op :: rest =>
      match splitFirstCMS rest with
      | none => none
      | some (pre, n, fused, suf) => some (op :: pre, n, fused, suf)

private def splitFirstCMSTR.go : List StackOp → List StackOp → Option (List StackOp × Int × Bool × List StackOp)
  | [], _ => none
  | .push (.bigint n) :: .opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest, acc =>
      some (acc.reverse, n, true, rest)
  | .push (.bigint n) :: .opcode "OP_CHECKMULTISIG" :: rest, acc =>
      some (acc.reverse, n, false, rest)
  | op :: rest, acc => splitFirstCMSTR.go rest (op :: acc)

private def splitFirstCMSTR (ops : List StackOp) : Option (List StackOp × Int × Bool × List StackOp) :=
  splitFirstCMSTR.go ops []

private theorem splitFirstCMSTR_go_eq :
    ∀ (ops acc : List StackOp),
      splitFirstCMSTR.go ops acc =
        (splitFirstCMS ops).map (fun (pre, n, fused, suf) => (acc.reverse ++ pre, n, fused, suf))
  | [], _ => rfl
  | op :: rest, acc => by
      by_cases h2 : ∃ n r, op = .push (.bigint n) ∧ rest = .opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: r
      · rcases h2 with ⟨n, r, rfl, rfl⟩
        simp [splitFirstCMSTR.go, splitFirstCMS]
      · have hNot2 : ∀ n r, op = .push (.bigint n) → rest = .opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: r → False :=
          fun n r h1 h2' => h2 ⟨n, r, h1, h2'⟩
        by_cases h3 : ∃ n r, op = .push (.bigint n) ∧ rest = .opcode "OP_CHECKMULTISIG" :: r
        · rcases h3 with ⟨n, r, rfl, rfl⟩
          have hNot2' : ∀ r', r = .opcode "OP_VERIFY" :: r' → False :=
            fun r' h => hNot2 n r' rfl (by rw [h])
          rw [splitFirstCMS.eq_3 n r hNot2', splitFirstCMSTR.go.eq_3 acc n r hNot2']
          simp
        · have hNot3 : ∀ n r, op = .push (.bigint n) → rest = .opcode "OP_CHECKMULTISIG" :: r → False :=
            fun n r h1 h3' => h3 ⟨n, r, h1, h3'⟩
          rw [splitFirstCMS.eq_4 op rest hNot2 hNot3, splitFirstCMSTR.go.eq_4 acc op rest hNot2 hNot3,
              splitFirstCMSTR_go_eq rest (op :: acc)]
          cases splitFirstCMS rest with
          | none => rfl
          | some p => rcases p with ⟨pre, n, fused, suf⟩; simp [List.reverse_cons, List.append_assoc]

@[csimp] private theorem splitFirstCMS_eq_splitFirstCMSTR :
    splitFirstCMS = splitFirstCMSTR := by
  funext ops
  unfold splitFirstCMSTR
  rw [splitFirstCMSTR_go_eq]
  cases splitFirstCMS ops with
  | none => rfl
  | some p => rcases p with ⟨pre, n, fused, suf⟩; simp

private theorem splitFirstCMS_eq :
    ∀ (ops pre : List StackOp) (n : Int) (fused : Bool) (suf : List StackOp),
      splitFirstCMS ops = some (pre, n, fused, suf) →
      ops = pre ++ (if fused then [.push (.bigint n), .opcode "OP_CHECKMULTISIG", .opcode "OP_VERIFY"]
                    else [.push (.bigint n), .opcode "OP_CHECKMULTISIG"]) ++ suf := by
  intro ops
  induction ops using splitFirstCMS.induct with
  | case1 => intro _ _ _ _ h; cases h
  | case2 n rest =>
      intro pre n' fused suf h
      simp only [splitFirstCMS, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl, rfl⟩ := h; rfl
  | case3 n rest hNot2 =>
      intro pre n' fused suf h
      rw [splitFirstCMS.eq_3 n rest hNot2] at h
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl, rfl⟩ := h; rfl
  | case4 op rest hNot2 hNot3 hNone =>
      intro pre n' fused suf h
      rw [splitFirstCMS.eq_4 op rest hNot2 hNot3, hNone] at h; cases h
  | case5 op rest hNot2 hNot3 p' n0 f0 s0 hSome ih =>
      intro pre n' fused suf h
      rw [splitFirstCMS.eq_4 op rest hNot2 hNot3, hSome] at h
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl, rfl⟩ := h
      have hSub := ih p' n0 f0 s0 hSome
      rw [hSub]; rfl

def checkCMSFlatPassOK (ops : List StackOp) (ts : List ValType) : Bool :=
  match splitFirstCMS ops with
  | none => false
  | some (pre, n, fused, suf) =>
      noIfOpBool pre && noIfOpBool suf && decide (0 ≤ n) &&
      match checkHintOps pre (ts.map (·, none)) with
      | none => false
      | some hsMid =>
          match cmsPostTypes? n.toNat fused hsMid with
          | none => false
          | some tsPost =>
              let midOp := if fused then .opcode "OP_CHECKMULTISIGVERIFY" else .opcode "OP_CHECKMULTISIG"
              let target := peepholePassAllFlat pre ++ [.push (.bigint n), midOp] ++ peepholePassAllFlat suf
              stackOpsEqIf (peepholePassAll ops) target &&
              passAllSegOK pre (ts, []) &&
              passAllSegOK suf (tsPost, [])

theorem peepholePassAll_runOps_eq_of_checkCMSFlatPassOK
    (ops : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts) (hAlt : s.altstack = [])
    (hOK : checkCMSFlatPassOK ops ts = true) :
    runOps (peepholePassAll ops) s = runOps ops s := by
  unfold checkCMSFlatPassOK at hOK
  cases hSp : splitFirstCMS ops with
  | none => rw [hSp] at hOK; cases hOK
  | some q =>
      rcases q with ⟨pre, n, fused, suf⟩
      rw [hSp] at hOK; dsimp only at hOK
      cases hB : (noIfOpBool pre && noIfOpBool suf && decide (0 ≤ n)) with
      | false => rw [hB] at hOK; cases hOK
      | true =>
          rw [hB] at hOK; simp only [Bool.true_and] at hOK
          have hPreNoIf : noIfOp pre := (noIfOpBool_iff pre).mp (Bool.and_eq_true _ _ |>.mp (Bool.and_eq_true _ _ |>.mp hB).1).1
          have hSufNoIf : noIfOp suf := (noIfOpBool_iff suf).mp (Bool.and_eq_true _ _ |>.mp (Bool.and_eq_true _ _ |>.mp hB).1).2
          have hn : 0 ≤ n := decide_eq_true_eq.mp (Bool.and_eq_true _ _ |>.mp hB).2
          cases hH : checkHintOps pre (ts.map (·, none)) with
          | none => rw [hH] at hOK; cases hOK
          | some hsMid =>
              rw [hH] at hOK; dsimp only at hOK
              cases hP : cmsPostTypes? n.toNat fused hsMid with
              | none => rw [hP] at hOK; cases hOK
              | some tsPost =>
                  rw [hP] at hOK; simp only [Bool.and_eq_true] at hOK
                  obtain ⟨⟨hEqTgt, hSegPre⟩, hSegSuf⟩ := hOK
                  have hOpsEq := splitFirstCMS_eq ops pre n fused suf hSp
                  have hPassEq := stackOpsEqIf_sound _ _ hEqTgt
                  rw [hPassEq, hOpsEq]
                  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append,
                      Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                  have hAltM0 : StackAltMatch s (ts, []) := ⟨hMatch, by simp [hAlt, StackMatchesTypes]⟩
                  rw [passAllSegOK_flat_sound pre (ts, []) s hPreNoIf hSegPre hAltM0]
                  cases hRPre : runOps pre s with
                  | error e => rfl
                  | ok sMid =>
                      dsimp only
                      have ⟨hHintsMid, hAltMid⟩ :=
                        checkHintOps_preserves pre (ts.map (·, none)) hsMid s sMid hPreNoIf
                          (stackMatchesHints_of_types hMatch) hH hRPre
                      have hMidEq :
                          runOps [.push (.bigint n), if fused then .opcode "OP_CHECKMULTISIGVERIFY" else .opcode "OP_CHECKMULTISIG"] sMid =
                          runOps (if fused then [.push (.bigint n), .opcode "OP_CHECKMULTISIG", .opcode "OP_VERIFY"]
                                  else [.push (.bigint n), .opcode "OP_CHECKMULTISIG"]) sMid := by
                        cases fused with
                        | false => rfl
                        | true => exact runOps_pushNonNeg_checkMultiSigVerify_eq n hn sMid
                      rw [hMidEq]
                      cases hRMid : runOps (if fused then [.push (.bigint n), .opcode "OP_CHECKMULTISIG", .opcode "OP_VERIFY"]
                                            else [.push (.bigint n), .opcode "OP_CHECKMULTISIG"]) sMid with
                      | error e => rfl
                      | ok sPost =>
                          dsimp only
                          have ⟨hPostM, hAltPost⟩ :=
                            runOps_cms_matchesPostTypes n hn fused hsMid tsPost sMid sPost hHintsMid hP hRMid
                          have hAltMPost : StackAltMatch sPost (tsPost, []) :=
                            ⟨hPostM, by rw [hAltPost, hAltMid, hAlt]; trivial⟩
                          exact passAllSegOK_flat_sound suf (tsPost, []) sPost hSufNoIf hSegSuf hAltMPost

/-! ## Flat Double-Swap + `OP_NUMEQUALVERIFY` Fusion Checker (Bitwise/Mixed-Type Friendly) -/

/-- Every value on the stack is a scalar (`vBigint`, `vBool`) or `vBytes` (hence has `asNum? ≠ none`). -/
private def AllScalar (vs : List Value) : Prop :=
  ∀ v ∈ vs, ∃ t : ValType, valMatchesType v t

private theorem allScalar_of_stackMatchesTypes :
    ∀ {vs : List Value} {ts : List ValType},
      StackMatchesTypes vs ts → AllScalar vs ∧ vs.length = ts.length
  | [], [], _ => ⟨(fun _ h => by cases h), rfl⟩
  | _ :: _, [], h => False.elim h
  | [], _ :: _, h => False.elim h
  | v :: vs, t :: ts, ⟨hV, hRest⟩ =>
      let ⟨hS, hL⟩ := allScalar_of_stackMatchesTypes hRest
      ⟨(fun x hx => by
        rcases List.mem_cons.mp hx with rfl | hx'
        · exact ⟨t, hV⟩
        · exact hS x hx'), by simp [hL]⟩

private theorem allScalar_eraseIdx {vs : List Value} (h : AllScalar vs) (d : Nat) :
    AllScalar (vs.eraseIdx d) := by
  intro x hx
  exact h x (List.mem_of_mem_eraseIdx hx)

private theorem asNum?_some_of_scalar {v : Value} (h : ∃ t : ValType, valMatchesType v t) :
    ∃ i : Int, asNum? v = some i := by
  rcases h with ⟨t, ht⟩
  cases t with
  | tInt =>
      rcases v with i | _ | _ | _ | _ <;> try exact False.elim ht
      exact ⟨i, rfl⟩
  | tBool =>
      rcases v with _ | b | _ | _ | _ <;> try exact False.elim ht
      exact ⟨if b then 1 else 0, rfl⟩
  | tBytes =>
      rcases v with _ | _ | bs | _ | _ <;> try exact False.elim ht
      exact ⟨decodeMinimalLE bs, rfl⟩

/-- Abstract stack-depth transition for scalar/bytes-preserving flat opcodes
(used to validate `applyDoubleSwap` + `applyNumEqualVerifyFuse` across mixed
`tInt`/`tBytes` bitwise arithmetic without needing `ValType`-strict `twoInts`). -/
def stepScalarDepth (op : StackOp) (d : Nat) : Option Nat :=
  match op with
  | .push (.bigint _) | .push (.bool _) | .push (.bytes _) => some (d + 1)
  | .dup => if d ≥ 1 then some (d + 1) else none
  | .drop => if d ≥ 1 then some (d - 1) else none
  | .swap => if d ≥ 2 then some d else none
  | .nip => if d ≥ 2 then some (d - 1) else none
  | .over | .tuck => if d ≥ 2 then some (d + 1) else none
  | .rot => if d ≥ 3 then some d else none
  | .pick k | .pickStruct k => if k < d then some (d + 1) else none
  | .roll k => if k < d then some d else none
  | .opcode code =>
      match code with
      | "OP_NOP" | "OP_CODESEPARATOR" => some d
      | "OP_INVERT" | "OP_NOT" | "OP_NEGATE" | "OP_ABS" | "OP_1ADD" | "OP_1SUB"
      | "OP_BIN2NUM" | "OP_SHA256" | "OP_HASH160" | "OP_HASH256" | "OP_RIPEMD160" | "OP_0NOTEQUAL" =>
          if d ≥ 1 then some d else none
      | "OP_AND" | "OP_OR" | "OP_XOR" | "OP_ADD" | "OP_SUB" | "OP_MUL" | "OP_DIV" | "OP_MOD"
      | "OP_LSHIFT" | "OP_RSHIFT" | "OP_NUMEQUAL" | "OP_NUMNOTEQUAL" | "OP_LESSTHAN"
      | "OP_GREATERTHAN" | "OP_LESSTHANOREQUAL" | "OP_GREATERTHANOREQUAL" | "OP_MIN" | "OP_MAX"
      | "OP_BOOLAND" | "OP_BOOLOR" | "OP_CAT" | "OP_EQUAL" | "OP_NUM2BIN" | "OP_CHECKSIG" =>
          if d ≥ 2 then some (d - 1) else none
      | "OP_VERIFY" =>
          if d ≥ 1 then some (d - 1) else none
      | "OP_NUMEQUALVERIFY" | "OP_EQUALVERIFY" | "OP_CHECKSIGVERIFY" =>
          if d ≥ 2 then some (d - 2) else none
      | _ => none
  | _ => none

def checkScalarDepth : List StackOp → Nat → Bool
  | [], _ => true
  | op :: rest, d =>
      match stepScalarDepth op d with
      | some d' => checkScalarDepth rest d'
      | none => false

private theorem stepScalarDepth_notIf {op : StackOp} {d d' : Nat}
    (h : stepScalarDepth op d = some d') : ∀ t e, op ≠ .ifOp t e := by
  intro t e heq; subst heq; cases h

private theorem allScalar_cons {v : Value} {t : ValType} {vs : List Value}
    (hv : valMatchesType v t) (hvs : AllScalar vs) : AllScalar (v :: vs) := by
  intro x hx
  rcases List.mem_cons.mp hx with rfl | hx'
  · exact ⟨t, hv⟩
  · exact hvs x hx'

private theorem scalar_liftIntUnary {d : Nat} {s s' : StackState} {f : Int → Value} {t : ValType}
    (hLen : s.stack.length = d) (hSc : AllScalar s.stack)
    (hRun : liftIntUnary s f = .ok s') (hf : ∀ i, valMatchesType (f i) t) :
    s'.stack.length = d ∧ AllScalar s'.stack := by
  cases hs : s.stack with
  | nil => simp [liftIntUnary, StackState.pop?, hs] at hRun
  | cons v0 r =>
      simp only [liftIntUnary, StackState.pop?, hs] at hRun
      cases hI : asNum? v0 with
      | none => simp [hI] at hRun
      | some i =>
          simp only [hI, Except.ok.injEq] at hRun; subst hRun
          exact ⟨by simp [StackState.push, hs] at hLen ⊢; exact hLen,
                 allScalar_cons (hf i) (fun x hx => hSc x (by simp [hs, hx]))⟩

private theorem scalar_liftBytesUnary {d : Nat} {s s' : StackState} {f : ByteArray → Value} {t : ValType}
    (hLen : s.stack.length = d) (hSc : AllScalar s.stack)
    (hRun : liftBytesUnary s f = .ok s') (hf : ∀ b, valMatchesType (f b) t) :
    s'.stack.length = d ∧ AllScalar s'.stack := by
  cases hs : s.stack with
  | nil => simp [liftBytesUnary, StackState.pop?, hs] at hRun
  | cons v0 r =>
      simp only [liftBytesUnary, StackState.pop?, hs] at hRun
      cases hB : asBytes? v0 with
      | none => simp [hB] at hRun
      | some b =>
          simp only [hB, Except.ok.injEq] at hRun; subst hRun
          exact ⟨by simp [StackState.push, hs] at hLen ⊢; exact hLen,
                 allScalar_cons (hf b) (fun x hx => hSc x (by simp [hs, hx]))⟩

private theorem scalar_liftBytesNumUnary {d : Nat} {s s' : StackState} {f : ByteArray → Value} {t : ValType}
    (hLen : s.stack.length = d) (hSc : AllScalar s.stack)
    (hRun : liftBytesNumUnary s f = .ok s') (hf : ∀ b, valMatchesType (f b) t) :
    s'.stack.length = d ∧ AllScalar s'.stack := by
  cases hs : s.stack with
  | nil => simp [liftBytesNumUnary, StackState.pop?, hs] at hRun
  | cons v0 r =>
      simp only [liftBytesNumUnary, StackState.pop?, hs] at hRun
      cases hB : asBytesNum? v0 with
      | none => simp [hB] at hRun
      | some b =>
          simp only [hB, Except.ok.injEq] at hRun; subst hRun
          exact ⟨by simp [StackState.push, hs] at hLen ⊢; exact hLen,
                 allScalar_cons (hf b) (fun x hx => hSc x (by simp [hs, hx]))⟩

private theorem scalar_liftIntBin {d : Nat} {s s' : StackState} {f : Int → Int → Value} {t : ValType}
    (hGe : d ≥ 2) (hLen : s.stack.length = d) (hSc : AllScalar s.stack)
    (hRun : liftIntBin s f = .ok s') (hf : ∀ a b, valMatchesType (f a b) t) :
    s'.stack.length = d - 1 ∧ AllScalar s'.stack := by
  cases hs : s.stack with
  | nil => simp [hs] at hLen; omega
  | cons v0 r1 => cases r1 with
    | nil => simp [hs] at hLen; omega
    | cons v1 r2 =>
        simp only [liftIntBin, popN, StackState.pop?, hs] at hRun
        cases h1 : asInt? v1 <;> cases h2 : asInt? v0 <;> simp [h1, h2] at hRun
        subst hRun
        exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
               allScalar_cons (hf _ _) (fun x hx => hSc x (by simp [hs, hx]))⟩

private theorem scalar_liftIntBinNum {d : Nat} {s s' : StackState} {f : Int → Int → Value} {t : ValType}
    (hGe : d ≥ 2) (hLen : s.stack.length = d) (hSc : AllScalar s.stack)
    (hRun : liftIntBinNum s f = .ok s') (hf : ∀ a b, valMatchesType (f a b) t) :
    s'.stack.length = d - 1 ∧ AllScalar s'.stack := by
  cases hs : s.stack with
  | nil => simp [hs] at hLen; omega
  | cons v0 r1 => cases r1 with
    | nil => simp [hs] at hLen; omega
    | cons v1 r2 =>
        simp only [liftIntBinNum, popN, StackState.pop?, hs] at hRun
        cases h1 : asNum? v1 <;> cases h2 : asNum? v0 <;> simp [h1, h2] at hRun
        subst hRun
        exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
               allScalar_cons (hf _ _) (fun x hx => hSc x (by simp [hs, hx]))⟩

private theorem scalar_liftBytesNumBinChecked {d : Nat} {s s' : StackState}
    {f : ByteArray → ByteArray → EvalResult Value} {t : ValType}
    (hGe : d ≥ 2) (hLen : s.stack.length = d) (hSc : AllScalar s.stack)
    (hRun : liftBytesNumBinChecked s f = .ok s')
    (hf : ∀ a b v, f a b = .ok v → valMatchesType v t) :
    s'.stack.length = d - 1 ∧ AllScalar s'.stack := by
  cases hs : s.stack with
  | nil => simp [hs] at hLen; omega
  | cons v0 r1 => cases r1 with
    | nil => simp [hs] at hLen; omega
    | cons v1 r2 =>
        simp only [liftBytesNumBinChecked, popN, StackState.pop?, hs] at hRun
        cases h1 : asBytesNum? v1 <;> cases h2 : asBytesNum? v0 <;> simp [h1, h2] at hRun
        rename_i a b
        cases hfR : f a b with
        | error e => simp [hfR] at hRun
        | ok v =>
            simp only [hfR, Except.ok.injEq] at hRun; subst hRun
            exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
                   allScalar_cons (hf a b v hfR) (fun x hx => hSc x (by simp [hs, hx]))⟩

private theorem stepScalarDepth_preserves (op : StackOp) (d d' : Nat) (s s' : StackState)
    (hStep : stepScalarDepth op d = some d')
    (hLen : s.stack.length = d) (hSc : AllScalar s.stack)
    (hRun : stepNonIf op s = .ok s') :
    s'.stack.length = d' ∧ AllScalar s'.stack := by
  cases op with
  | push pv =>
      cases pv with
      | bigint i =>
          simp only [stepScalarDepth, Option.some.injEq] at hStep; subst hStep
          simp only [stepNonIf, Except.ok.injEq] at hRun; subst hRun
          exact ⟨by simp [StackState.push, hLen], allScalar_cons (t := .tInt) trivial hSc⟩
      | bool b =>
          simp only [stepScalarDepth, Option.some.injEq] at hStep; subst hStep
          simp only [stepNonIf, Except.ok.injEq] at hRun; subst hRun
          exact ⟨by simp [StackState.push, hLen], allScalar_cons (t := .tBool) trivial hSc⟩
      | bytes bs =>
          simp only [stepScalarDepth, Option.some.injEq] at hStep; subst hStep
          simp only [stepNonIf, Except.ok.injEq] at hRun; subst hRun
          exact ⟨by simp [StackState.push, hLen], allScalar_cons (t := .tBytes) trivial hSc⟩
  | dup =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      by_cases hGe : d ≥ 1
      · rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r =>
            simp only [stepNonIf, applyDup, StackState.push, hs, Except.ok.injEq] at hRun; subst hRun
            refine ⟨by simp [hs] at hLen ⊢; omega, fun x hx => ?_⟩
            rcases List.mem_cons.mp hx with rfl | hx'
            · exact hSc x (by simp [hs])
            · exact hSc x (by simp [hs, hx'])
      · rw [if_neg hGe] at hStep; cases hStep
  | drop =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      by_cases hGe : d ≥ 1
      · rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r =>
            simp only [stepNonIf, applyDrop, hs, Except.ok.injEq] at hRun; subst hRun
            exact ⟨by simp [hs] at hLen ⊢; omega, fun x hx => hSc x (by simp [hs, hx])⟩
      · rw [if_neg hGe] at hStep; cases hStep
  | swap =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      by_cases hGe : d ≥ 2
      · rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, applySwap, hs, Except.ok.injEq] at hRun; subst hRun
              refine ⟨by simp [hs] at hLen ⊢; omega, fun x hx => ?_⟩
              rcases List.mem_cons.mp hx with rfl | hx1
              · exact hSc x (by simp [hs])
              · rcases List.mem_cons.mp hx1 with rfl | hx2
                · exact hSc x (by simp [hs])
                · exact hSc x (by simp [hs, hx2])
      · rw [if_neg hGe] at hStep; cases hStep
  | nip =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      by_cases hGe : d ≥ 2
      · rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, applyNip, hs, Except.ok.injEq] at hRun; subst hRun
              refine ⟨by simp [hs] at hLen ⊢; omega, fun x hx => ?_⟩
              rcases List.mem_cons.mp hx with rfl | hx1
              · exact hSc x (by simp [hs])
              · exact hSc x (by simp [hs, hx1])
      · rw [if_neg hGe] at hStep; cases hStep
  | over =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      by_cases hGe : d ≥ 2
      · rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, applyOver, hs, Except.ok.injEq] at hRun; subst hRun
              refine ⟨by simp [hs] at hLen ⊢; omega, fun x hx => ?_⟩
              rcases List.mem_cons.mp hx with rfl | hx1
              · exact hSc x (by simp [hs])
              · exact hSc x (by simp [hs, hx1])
      · rw [if_neg hGe] at hStep; cases hStep
  | tuck =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      by_cases hGe : d ≥ 2
      · rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, applyTuck, hs, Except.ok.injEq] at hRun; subst hRun
              refine ⟨by simp [hs] at hLen ⊢; omega, fun x hx => ?_⟩
              rcases List.mem_cons.mp hx with rfl | hx1
              · exact hSc x (by simp [hs])
              · rcases List.mem_cons.mp hx1 with rfl | hx2
                · exact hSc x (by simp [hs])
                · rcases List.mem_cons.mp hx2 with rfl | hx3
                  · exact hSc x (by simp [hs])
                  · exact hSc x (by simp [hs, hx3])
      · rw [if_neg hGe] at hStep; cases hStep
  | rot =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      by_cases hGe : d ≥ 3
      · rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 => cases r2 with
            | nil => simp [hs] at hLen; omega
            | cons v2 r3 =>
                simp only [stepNonIf, applyRot, hs, Except.ok.injEq] at hRun; subst hRun
                refine ⟨by simp [hs] at hLen ⊢; omega, fun x hx => ?_⟩
                rcases List.mem_cons.mp hx with rfl | hx1
                · exact hSc x (by simp [hs])
                · rcases List.mem_cons.mp hx1 with rfl | hx2
                  · exact hSc x (by simp [hs])
                  · rcases List.mem_cons.mp hx2 with rfl | hx3
                    · exact hSc x (by simp [hs])
                    · exact hSc x (by simp [hs, hx3])
      · rw [if_neg hGe] at hStep; cases hStep
  | pick k | pickStruct k =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      by_cases hk : k < d
      · rw [if_pos hk] at hStep; injection hStep with hD; subst hD
        have hNotGe : ¬(k ≥ s.stack.length) := by omega
        have hkS : k < s.stack.length := by omega
        simp only [stepNonIf, applyPick, applyPickStruct, hNotGe, ↓reduceIte, StackState.push, Except.ok.injEq] at hRun
        subst hRun
        have hMemK : s.stack[k]! ∈ s.stack := by
          rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hkS]; exact List.getElem_mem hkS
        refine ⟨by simp [hLen], fun x hx => ?_⟩
        rcases List.mem_cons.mp hx with rfl | hx'
        · exact hSc _ hMemK
        · exact hSc x hx'
      · rw [if_neg hk] at hStep; cases hStep
  | roll k =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      by_cases hk : k < d
      · rw [if_pos hk] at hStep; injection hStep with hD; subst hD
        have hNotGe : ¬(k ≥ s.stack.length) := by omega
        have hkS : k < s.stack.length := by omega
        simp only [stepNonIf, applyRoll, hNotGe, ↓reduceIte, Except.ok.injEq] at hRun
        subst hRun
        have hMemK : s.stack[k]! ∈ s.stack := by
          rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hkS]; exact List.getElem_mem hkS
        refine ⟨by simp [List.length_eraseIdx_of_lt hkS, hLen]; omega, fun x hx => ?_⟩
        rcases List.mem_cons.mp hx with rfl | hx'
        · exact hSc _ hMemK
        · exact allScalar_eraseIdx hSc k x hx'
      · rw [if_neg hk] at hStep; cases hStep
  | ifOp _ _ | placeholder _ _ | pushCodesepIndex | rawBytes _ => cases hStep
  | opcode code =>
      unfold stepScalarDepth at hStep; dsimp only at hStep
      split at hStep
      · injection hStep with hD; subst hD
        simp only [stepNonIf, runOpcode, Except.ok.injEq] at hRun; subst hRun; exact ⟨hLen, hSc⟩
      · injection hStep with hD; subst hD
        simp only [stepNonIf, runOpcode, Except.ok.injEq] at hRun; subst hRun; exact ⟨hLen, hSc⟩
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftBytesNumUnary (t := .tBytes) hLen hSc hRun (fun _ => trivial)
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r =>
            simp only [stepNonIf, runOpcode, StackState.pop?, hs] at hRun
            cases hb : asBool? v0 with
            | none => simp [hb] at hRun
            | some b =>
                simp only [hb, Except.ok.injEq] at hRun; subst hRun
                exact ⟨by simp [StackState.push, hs] at hLen ⊢; exact hLen,
                       allScalar_cons (t := .tBool) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntUnary (t := .tInt) hLen hSc hRun (fun _ => trivial)
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntUnary (t := .tInt) hLen hSc hRun (fun _ => trivial)
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntUnary (t := .tInt) hLen hSc hRun (fun _ => trivial)
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntUnary (t := .tInt) hLen hSc hRun (fun _ => trivial)
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r =>
            simp only [stepNonIf, runOpcode, StackState.pop?, hs] at hRun
            cases hb : asBytes? v0 with
            | some b =>
                simp only [hb, Except.ok.injEq] at hRun; subst hRun
                exact ⟨by simp [StackState.push, hs] at hLen ⊢; exact hLen,
                       allScalar_cons (t := .tInt) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
            | none =>
                simp only [hb] at hRun
                cases v0 with
                | vBigint i =>
                    simp only [Except.ok.injEq] at hRun; subst hRun
                    exact ⟨by simp [StackState.push, hs] at hLen ⊢; exact hLen,
                           allScalar_cons (t := .tInt) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
                | vBool _ =>
                    simp only [Except.ok.injEq] at hRun; subst hRun
                    exact ⟨by simp [StackState.push, hs] at hLen ⊢; exact hLen,
                           allScalar_cons (t := .tInt) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
                | _ => cases hRun
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftBytesNumUnary (t := .tBytes) hLen hSc hRun (fun _ => trivial)
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftBytesNumUnary (t := .tBytes) hLen hSc hRun (fun _ => trivial)
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftBytesNumUnary (t := .tBytes) hLen hSc hRun (fun _ => trivial)
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftBytesNumUnary (t := .tBytes) hLen hSc hRun (fun _ => trivial)
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r =>
            simp only [stepNonIf, runOpcode, StackState.pop?, hs] at hRun
            cases h1 : asNum? v0 with
            | none => simp [h1] at hRun
            | some i =>
                simp only [h1, Except.ok.injEq] at hRun; subst hRun
                exact ⟨by simp [StackState.push, hs] at hLen ⊢; exact hLen,
                       allScalar_cons (t := .tBool) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftBytesNumBinChecked (t := .tBytes) hGe hLen hSc hRun (fun a b v hv => by
          unfold bitwiseBytes at hv; cases hz : Stack.zipBytesWith? (· &&& ·) a b <;> simp [hz] at hv; subst hv; trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftBytesNumBinChecked (t := .tBytes) hGe hLen hSc hRun (fun a b v hv => by
          unfold bitwiseBytes at hv; cases hz : Stack.zipBytesWith? (· ||| ·) a b <;> simp [hz] at hv; subst hv; trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftBytesNumBinChecked (t := .tBytes) hGe hLen hSc hRun (fun a b v hv => by
          unfold bitwiseBytes at hv; cases hz : Stack.zipBytesWith? (· ^^^ ·) a b <;> simp [hz] at hv; subst hv; trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tInt) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tInt) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tInt) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs] at hRun
              cases h1 : asNum? v1 with
              | none => simp [h1] at hRun
              | some a =>
                  cases h2 : asNum? v0 with
                  | none => simp [h1, h2] at hRun
                  | some b =>
                      simp only [h1, h2] at hRun
                      by_cases hb0 : (b == 0) = true
                      · simp [hb0] at hRun
                      · rw [if_neg hb0] at hRun; injection hRun with hEq; subst hEq
                        exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
                               allScalar_cons (t := .tInt) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs] at hRun
              cases h1 : asNum? v1 with
              | none => simp [h1] at hRun
              | some a =>
                  cases h2 : asNum? v0 with
                  | none => simp [h1, h2] at hRun
                  | some b =>
                      simp only [h1, h2] at hRun
                      by_cases hb0 : (b == 0) = true
                      · simp [hb0] at hRun
                      · rw [if_neg hb0] at hRun; injection hRun with hEq; subst hEq
                        exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
                               allScalar_cons (t := .tInt) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs] at hRun
              cases h1 : asBytesNum? v1 with
              | none => simp [h1] at hRun
              | some ab =>
                  cases h2 : asNum? v0 with
                  | none => simp [h1, h2] at hRun
                  | some bi =>
                      by_cases hNeg : bi < 0
                      · simp only [h1, h2, hNeg, ↓reduceIte] at hRun; cases hRun
                      · simp only [h1, h2, hNeg, ↓reduceIte] at hRun; injection hRun with hEq; subst hEq
                        exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
                               allScalar_cons (t := .tBytes) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs] at hRun
              cases h1 : asBytesNum? v1 with
              | none => simp [h1] at hRun
              | some ab =>
                  cases h2 : asNum? v0 with
                  | none => simp [h1, h2] at hRun
                  | some bi =>
                      by_cases hNeg : bi < 0
                      · simp only [h1, h2, hNeg, ↓reduceIte] at hRun; cases hRun
                      · simp only [h1, h2, hNeg, ↓reduceIte] at hRun; injection hRun with hEq; subst hEq
                        exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
                               allScalar_cons (t := .tBytes) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tBool) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tBool) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tBool) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tBool) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tBool) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tBool) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tInt) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tInt) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tBool) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        exact scalar_liftIntBinNum (t := .tBool) hGe hLen hSc hRun (fun _ _ => trivial)
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, liftBytesBin, popN, StackState.pop?, hs] at hRun
              cases h1 : asBytesNum? v1 <;> cases h2 : asBytesNum? v0 <;> simp [h1, h2] at hRun
              subst hRun
              exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
                     allScalar_cons (t := .tBytes) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs, Except.ok.injEq] at hRun
              subst hRun
              exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
                     allScalar_cons (t := .tBool) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs] at hRun
              cases h1 : asNum? v1 <;> cases h2 : asNum? v0 <;> simp [h1, h2] at hRun
              rename_i n target
              by_cases htNeg : target < 0
              · simp [htNeg] at hRun
              · simp only [htNeg, ↓reduceIte] at hRun
                cases hEnc : num2binEncode? n target.toNat with
                | none => simp [hEnc] at hRun
                | some bs =>
                    simp only [hEnc, Except.ok.injEq] at hRun; subst hRun
                    exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
                           allScalar_cons (t := .tBytes) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs] at hRun
              cases h1 : asBytes? v1 <;> cases h2 : asBytes? v0 <;> simp [h1, h2] at hRun
              subst hRun
              exact ⟨by simp [StackState.push, hs] at hLen ⊢; omega,
                     allScalar_cons (t := .tBool) trivial (fun x hx => hSc x (by simp [hs, hx]))⟩
      · by_cases hGe : d ≥ 1 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r =>
            simp only [stepNonIf, runOpcode, StackState.pop?, hs] at hRun
            cases hb : asBool? v0 with
            | none => simp [hb] at hRun
            | some b =>
                cases b <;> simp [hb] at hRun
                subst hRun
                exact ⟨by simp [hs] at hLen ⊢; omega, fun x hx => hSc x (by simp [hs, hx])⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs] at hRun
              cases h1 : asNum? v1 <;> cases h2 : asNum? v0 <;> simp [h1, h2] at hRun
              rename_i ai bi
              by_cases hEq : ai = bi
              · simp only [hEq, ↓reduceIte, Except.ok.injEq] at hRun; subst hRun
                exact ⟨by simp [hs] at hLen ⊢; omega, fun x hx => hSc x (by simp [hs, hx])⟩
              · simp [hEq] at hRun
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs] at hRun
              have hIte : ∀ {c : Bool} {a b : StackState} {e : EvalError},
                  (if c = true then Except.ok a else Except.error e) = Except.ok b → a = b := by
                intro c a b e h; cases c <;> simp at h; exact h
              have hEq := hIte hRun
              subst hEq
              exact ⟨by simp [hs] at hLen ⊢; omega, fun x hx => hSc x (by simp [hs, hx])⟩
      · by_cases hGe : d ≥ 2 <;> (try rw [if_neg hGe] at hStep; try cases hStep)
        rw [if_pos hGe] at hStep; injection hStep with hD; subst hD
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              simp only [stepNonIf, runOpcode, popN, StackState.pop?, hs] at hRun
              cases h1 : asBytes? v1 <;> cases h2 : asBytes? v0 <;> simp [h1, h2] at hRun
              split at hRun
              · injection hRun with hEq; subst hEq
                exact ⟨by simp [hs] at hLen ⊢; omega, fun x hx => hSc x (by simp [hs, hx])⟩
              · cases hRun
      · cases hStep

private theorem applyDoubleSwap_sound_of_scalarDepth :
    ∀ (ops : List StackOp) (d : Nat) (s : StackState),
      checkScalarDepth ops d = true →
      s.stack.length = d → AllScalar s.stack →
      checkScalarDepth (applyDoubleSwap ops) d = true ∧
      runOps (applyDoubleSwap ops) s = runOps ops s := by
  intro ops
  induction ops using applyDoubleSwap.induct with
  | case1 => intro d s _ _ _; exact ⟨rfl, rfl⟩
  | case2 rest ih =>
      intro d s hChk hLen hSc
      have hStepSw : stepScalarDepth .swap d = if d ≥ 2 then some d else none := rfl
      by_cases hGe : d ≥ 2
      · simp only [checkScalarDepth, hStepSw, if_pos hGe] at hChk
        have ⟨hChkR, hRunR⟩ := ih d s hChk hLen hSc
        refine ⟨hChkR, ?_⟩
        rw [applyDoubleSwap]
        cases hs : s.stack with
        | nil => simp [hs] at hLen; omega
        | cons v0 r1 => cases r1 with
          | nil => simp [hs] at hLen; omega
          | cons v1 r2 =>
              rw [Stack.Eval.runOps_cons_nonIf_eq .swap _ s (by intro _ _ h; cases h)]
              simp only [stepNonIf, applySwap, hs]
              rw [Stack.Eval.runOps_cons_nonIf_eq .swap _ _ (by intro _ _ h; cases h)]
              simp only [stepNonIf, applySwap]
              have hEq : { s with stack := v0 :: v1 :: r2 } = s := by cases s; simp only at hs; subst hs; rfl
              rw [hEq]
              exact hRunR
      · simp only [checkScalarDepth, hStepSw, if_neg hGe] at hChk; cases hChk
  | case3 op rest hNot2 ih =>
      intro d s hChk hLen hSc
      simp only [checkScalarDepth] at hChk
      cases hStep : stepScalarDepth op d with
      | none => rw [hStep] at hChk; cases hChk
      | some d' =>
          rw [hStep] at hChk
          rw [applyDoubleSwap.eq_3 op rest hNot2]
          have hNotIf := stepScalarDepth_notIf hStep
          rw [Stack.Eval.runOps_cons_nonIf_eq op _ s hNotIf,
              Stack.Eval.runOps_cons_nonIf_eq op _ s hNotIf]
          cases hRun : stepNonIf op s with
          | error e =>
              refine ⟨?_, rfl⟩
              have ⟨hChkR, _⟩ := ih d' { s with stack := List.replicate d' (.vBigint 0) } hChk
                (List.length_replicate) (fun x hx => by rw [List.mem_replicate] at hx; rw [hx.2]; exact ⟨.tInt, trivial⟩)
              simp only [checkScalarDepth, hStep, hChkR]
          | ok s' =>
              have ⟨hLen', hSc'⟩ := stepScalarDepth_preserves op d d' s s' hStep hLen hSc hRun
              have ⟨hChkR, hRunR⟩ := ih d' s' hChk hLen' hSc'
              exact ⟨by simp only [checkScalarDepth, hStep, hChkR], hRunR⟩

private theorem runOps_numEqual_verify_eq_scalar (s : StackState)
    (hGe : s.stack.length ≥ 2) (hSc : AllScalar s.stack) :
    runOps [.opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"] s =
    runOps [.opcode "OP_NUMEQUALVERIFY"] s := by
  cases hs : s.stack with
  | nil => simp [hs] at hGe
  | cons b r1 => cases r1 with
    | nil => simp [hs] at hGe
    | cons a r2 =>
        obtain ⟨ai, hA⟩ := asNum?_some_of_scalar (hSc a (by simp [hs]))
        obtain ⟨bi, hB⟩ := asNum?_some_of_scalar (hSc b (by simp [hs]))
        simp only [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, hs,
          hA, hB, StackState.push, asBool?]
        by_cases hEq : ai = bi <;> simp [hEq]

private theorem applyNumEqualVerifyFuse_sound_of_scalarDepth :
    ∀ (ops : List StackOp) (d : Nat) (s : StackState),
      checkScalarDepth ops d = true →
      s.stack.length = d → AllScalar s.stack →
      runOps (applyNumEqualVerifyFuse ops) s = runOps ops s := by
  intro ops
  induction ops using applyNumEqualVerifyFuse.induct with
  | case1 => intro _ _ _ _ _; rfl
  | case2 rest ih =>
      intro d s hChk hLen hSc
      have hStepNE : stepScalarDepth (.opcode "OP_NUMEQUAL") d = if d ≥ 2 then some (d - 1) else none := rfl
      have hStepV : stepScalarDepth (.opcode "OP_VERIFY") (d - 1) = if d - 1 ≥ 1 then some (d - 1 - 1) else none := rfl
      by_cases hGe : d ≥ 2
      · have hGe1 : d - 1 ≥ 1 := by omega
        have hSub : d - 1 - 1 = d - 2 := by omega
        simp only [checkScalarDepth, hStepNE, if_pos hGe, hStepV, if_pos hGe1, hSub] at hChk
        rw [applyNumEqualVerifyFuse]
        have hFused : runOps (.opcode "OP_NUMEQUALVERIFY" :: rest) s =
            runOps (.opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: rest) s := by
          change runOps ([.opcode "OP_NUMEQUALVERIFY"] ++ rest) s =
                 runOps ([.opcode "OP_NUMEQUAL", .opcode "OP_VERIFY"] ++ rest) s
          rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append,
              runOps_numEqual_verify_eq_scalar s (by omega) hSc]
        rw [← hFused]
        rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_NUMEQUALVERIFY") _ s (by intro _ _ h; cases h),
            Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_NUMEQUALVERIFY") _ s (by intro _ _ h; cases h)]
        cases hRun : stepNonIf (.opcode "OP_NUMEQUALVERIFY") s with
        | error e => rfl
        | ok s' =>
            have hStepNV : stepScalarDepth (.opcode "OP_NUMEQUALVERIFY") d = some (d - 2) := by
              change (if d ≥ 2 then some (d - 2) else none) = _; rw [if_pos hGe]
            have ⟨hLen', hSc'⟩ := stepScalarDepth_preserves (.opcode "OP_NUMEQUALVERIFY") d (d - 2) s s' hStepNV hLen hSc hRun
            exact ih (d - 2) s' hChk hLen' hSc'
      · simp only [checkScalarDepth, hStepNE, if_neg hGe] at hChk; cases hChk
  | case3 op rest hNot2 ih =>
      intro d s hChk hLen hSc
      simp only [checkScalarDepth] at hChk
      cases hStep : stepScalarDepth op d with
      | none => rw [hStep] at hChk; cases hChk
      | some d' =>
          rw [hStep] at hChk
          rw [applyNumEqualVerifyFuse.eq_3 op rest hNot2]
          have hNotIf := stepScalarDepth_notIf hStep
          rw [Stack.Eval.runOps_cons_nonIf_eq op _ s hNotIf,
              Stack.Eval.runOps_cons_nonIf_eq op _ s hNotIf]
          cases hRun : stepNonIf op s with
          | error e => rfl
          | ok s' =>
              have ⟨hLen', hSc'⟩ := stepScalarDepth_preserves op d d' s s' hStep hLen hSc hRun
              exact ih d' s' hChk hLen' hSc'

theorem runOps_swapNumEqFuse_eq_of_scalarDepth
    (ops : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hDepth : checkScalarDepth ops ts.length = true) :
    runOps (applyNumEqualVerifyFuse (applyDoubleSwap ops)) s = runOps ops s := by
  have ⟨hSc, hLen⟩ := allScalar_of_stackMatchesTypes hMatch
  have ⟨hDepth1, hRun1⟩ := applyDoubleSwap_sound_of_scalarDepth ops ts.length s hDepth hLen hSc
  rw [applyNumEqualVerifyFuse_sound_of_scalarDepth (applyDoubleSwap ops) ts.length s hDepth1 hLen hSc, hRun1]

def checkSwapNumEqFuseOK (ops : List StackOp) (ts : List ValType) : Bool :=
  noIfOpBool ops &&
  checkScalarDepth ops ts.length &&
  stackOpsEqIf (peepholePassAll ops) (applyNumEqualVerifyFuse (applyDoubleSwap ops))

theorem peepholePassAll_runOps_eq_of_checkSwapNumEqFuseOK
    (ops : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hOK : checkSwapNumEqFuseOK ops ts = true) :
    runOps (peepholePassAll ops) s = runOps ops s := by
  unfold checkSwapNumEqFuseOK at hOK
  simp only [Bool.and_eq_true] at hOK
  obtain ⟨⟨_, hDepth⟩, hEq⟩ := hOK
  rw [stackOpsEqIf_sound _ _ hEq]
  have ⟨hSc, hLen⟩ := allScalar_of_stackMatchesTypes hMatch
  have ⟨hDepth1, hRun1⟩ := applyDoubleSwap_sound_of_scalarDepth ops ts.length s hDepth hLen hSc
  rw [applyNumEqualVerifyFuse_sound_of_scalarDepth (applyDoubleSwap ops) ts.length s hDepth1 hLen hSc, hRun1]

/-! ### Wave 84: Optional-Type Peephole Gate for Mixed-Type Dead `.ifOp` Slots (`checkOptPass2OK`) -/

private def valMatchesOpt : Value → Option ValType → Prop
  | _, none => True
  | v, some t => valMatchesType v t

private def StackMatchesOpt : List Value → List (Option ValType) → Prop
  | [], [] => True
  | v :: vs, t :: ts => valMatchesOpt v t ∧ StackMatchesOpt vs ts
  | _, _ => False

private theorem stackMatchesOpt_of_stackMatchesTypes :
    ∀ (vs : List Value) (ts : List ValType),
      StackMatchesTypes vs ts → StackMatchesOpt vs (ts.map some)
  | [], [], _ => trivial
  | _ :: vs, _ :: ts, ⟨hv, hvs⟩ => ⟨hv, stackMatchesOpt_of_stackMatchesTypes vs ts hvs⟩
  | [], _ :: _, h | _ :: _, [], h => False.elim h

private def joinOptStack : List (Option ValType) → List (Option ValType) → Option (List (Option ValType))
  | [], [] => some []
  | a :: as, b :: bs =>
      (joinOptStack as bs).map fun rest => (if a == b then a else none) :: rest
  | _, _ => none

private theorem stackMatchesOpt_join_left :
    ∀ (vs : List Value) (ts1 ts2 tsJ : List (Option ValType)),
      StackMatchesOpt vs ts1 → joinOptStack ts1 ts2 = some tsJ → StackMatchesOpt vs tsJ
  | [], [], [], _, _, hJ => by simp [joinOptStack] at hJ; subst hJ; trivial
  | _ :: vs, a :: as, b :: bs, tsJ, ⟨hv, hvs⟩, hJ => by
      simp only [joinOptStack] at hJ
      cases hR : joinOptStack as bs with
      | none => simp [hR] at hJ
      | some rest =>
          simp only [hR, Option.map_some, Option.some.injEq] at hJ; subst hJ
          refine ⟨?_, stackMatchesOpt_join_left vs as bs rest hvs hR⟩
          by_cases hEq : (a == b) = true
          · simp [hEq]; exact hv
          · simp [hEq, valMatchesOpt]
  | [], _ :: _, _, _, h, _ | _ :: _, [], _, _, h, _ => False.elim h
  | [], [], _ :: _, _, _, hJ | _ :: _, _ :: _, [], _, _, hJ => by simp [joinOptStack] at hJ

private theorem stackMatchesOpt_join_right :
    ∀ (vs : List Value) (ts1 ts2 tsJ : List (Option ValType)),
      StackMatchesOpt vs ts2 → joinOptStack ts1 ts2 = some tsJ → StackMatchesOpt vs tsJ
  | [], [], [], _, _, hJ => by simp [joinOptStack] at hJ; subst hJ; trivial
  | _ :: vs, a :: as, b :: bs, tsJ, ⟨hv, hvs⟩, hJ => by
      simp only [joinOptStack] at hJ
      cases hR : joinOptStack as bs with
      | none => simp [hR] at hJ
      | some rest =>
          simp only [hR, Option.map_some, Option.some.injEq] at hJ; subst hJ
          refine ⟨?_, stackMatchesOpt_join_right vs as bs rest hvs hR⟩
          by_cases hEq : (a == b) = true
          · have hAB : a = b := beq_iff_eq.mp hEq; subst hAB; simp; exact hv
          · simp [hEq, valMatchesOpt]
  | [], _, _ :: _, _, h, _ | _ :: _, _, [], _, h, _ => False.elim h
  | [], _ :: _, [], _, _, hJ | _ :: _, [], _ :: _, _, _, hJ => by simp [joinOptStack] at hJ

private theorem stackMatchesOpt_length_eq :
    ∀ (vs : List Value) (ts : List (Option ValType)),
      StackMatchesOpt vs ts → vs.length = ts.length
  | [], [], _ => rfl
  | _ :: vs, _ :: ts, ⟨_, hvs⟩ => congrArg Nat.succ (stackMatchesOpt_length_eq vs ts hvs)
  | [], _ :: _, h | _ :: _, [], h => False.elim h

private theorem stackMatchesOpt_getElem?_some :
    ∀ (vs : List Value) (ts : List (Option ValType)) (d : Nat) (t : Option ValType),
      StackMatchesOpt vs ts → ts[d]? = some t →
      ∃ v, vs[d]? = some v ∧ valMatchesOpt v t
  | [], [], _, _, _, h => by simp at h
  | v :: _, _ :: _, 0, _, ⟨hv, _⟩, h => by simp at h; subst h; exact ⟨v, rfl, hv⟩
  | _ :: vs, _ :: ts, d + 1, t', ⟨_, hvs⟩, h => by
      simpa using stackMatchesOpt_getElem?_some vs ts d t' hvs h
  | [], _ :: _, _, _, h, _ | _ :: _, [], _, _, h, _ => False.elim h

private theorem stackMatchesOpt_eraseIdx :
    ∀ (vs : List Value) (ts : List (Option ValType)) (d : Nat),
      StackMatchesOpt vs ts → StackMatchesOpt (vs.eraseIdx d) (ts.eraseIdx d)
  | [], [], _, _ => trivial
  | _ :: _, _ :: _, 0, ⟨_, hvs⟩ => hvs
  | _ :: vs, _ :: ts, d + 1, ⟨hv, hvs⟩ => ⟨hv, stackMatchesOpt_eraseIdx vs ts d hvs⟩
  | [], _ :: _, _, h | _ :: _, [], _, h => False.elim h

private def stepOptOpcode (nm : String) (ts : List (Option ValType)) : Option (List (Option ValType)) :=
  match nm with
  | "OP_ADD" | "OP_SUB" | "OP_MUL" | "OP_MIN" | "OP_MAX" =>
      match ts with | some .tInt :: some .tInt :: r => some (some .tInt :: r) | _ => none
  | "OP_1ADD" | "OP_1SUB" | "OP_NEGATE" | "OP_ABS" =>
      match ts with | some .tInt :: r => some (some .tInt :: r) | _ => none
  | "OP_GREATERTHAN" | "OP_LESSTHAN"
  | "OP_GREATERTHANOREQUAL" | "OP_LESSTHANOREQUAL"
  | "OP_NUMEQUAL" | "OP_NUMNOTEQUAL" =>
      match ts with | some .tInt :: some .tInt :: r => some (some .tBool :: r) | _ => none
  | "OP_EQUAL" =>
      match ts with | _ :: _ :: r => some (some .tBool :: r) | _ => none
  | "OP_VERIFY" =>
      match ts with | _ :: r => some r | _ => none
  | "OP_NUMEQUALVERIFY" =>
      match ts with | _ :: _ :: r => some r | _ => none
  | "OP_NOT" =>
      match ts with | _ :: r => some (some .tBool :: r) | _ => none
  | _ => none

private def stepOptNonIf (op : StackOp) (ts : List (Option ValType)) : Option (List (Option ValType)) :=
  match op with
  | .push (.bigint _) => some (some .tInt :: ts)
  | .push (.bool _) => some (some .tBool :: ts)
  | .push (.bytes _) => some (some .tBytes :: ts)
  | .dup => match ts with | a :: r => some (a :: a :: r) | _ => none
  | .swap => match ts with | a :: b :: r => some (b :: a :: r) | _ => none
  | .drop => match ts with | _ :: r => some r | _ => none
  | .nip => match ts with | a :: _ :: r => some (a :: r) | _ => none
  | .over => match ts with | a :: b :: r => some (b :: a :: b :: r) | _ => none
  | .rot => match ts with | a :: b :: c :: r => some (c :: a :: b :: r) | _ => none
  | .tuck => match ts with | a :: b :: r => some (a :: b :: a :: r) | _ => none
  | .roll d => match ts[d]? with | some t => some (t :: ts.eraseIdx d) | none => none
  | .pick d | .pickStruct d => match ts[d]? with | some t => some (t :: ts) | none => none
  | .opcode nm => stepOptOpcode nm ts
  | _ => none

private theorem stepOptNonIf_notIf {op : StackOp} {ts ts' : List (Option ValType)}
    (h : stepOptNonIf op ts = some ts') : ∀ t e, op ≠ .ifOp t e := by
  intro t e hEq; subst hEq; simp [stepOptNonIf] at h

private theorem liftIntBinNum_opt_ok {s s' : StackState} {f : Int → Int → Value}
    {r : List (Option ValType)} {tRes : ValType}
    (hF : ∀ a b, valMatchesType (f a b) tRes)
    (hM : StackMatchesOpt s.stack (some .tInt :: some .tInt :: r))
    (hRun : liftIntBinNum s f = .ok s') :
    StackMatchesOpt s'.stack (some tRes :: r) := by
  cases hs : s.stack with
  | nil => rw [hs] at hM; exact False.elim hM
  | cons v0 vs1 => cases vs1 with
    | nil => rw [hs] at hM; exact False.elim hM.2
    | cons v1 vs =>
        rw [hs] at hM
        simp only [liftIntBinNum, popN, StackState.pop?, hs] at hRun
        cases hA : asNum? v1 with | none => simp [hA] at hRun | some a =>
        cases hB : asNum? v0 with | none => simp [hA, hB] at hRun | some b =>
        simp only [hA, hB, StackState.push, Except.ok.injEq] at hRun
        rw [← hRun]; exact ⟨hF a b, hM.2.2⟩

private theorem liftIntUnary_opt_ok {s s' : StackState} {f : Int → Value}
    {r : List (Option ValType)} {tRes : ValType}
    (hF : ∀ a, valMatchesType (f a) tRes)
    (hM : StackMatchesOpt s.stack (some .tInt :: r))
    (hRun : liftIntUnary s f = .ok s') :
    StackMatchesOpt s'.stack (some tRes :: r) := by
  cases hs : s.stack with
  | nil => rw [hs] at hM; exact False.elim hM
  | cons v0 vs =>
      rw [hs] at hM
      simp only [liftIntUnary, StackState.pop?, hs] at hRun
      cases v0 with
      | vBigint i =>
          have hAn : asNum? (.vBigint i) = some i := rfl
          rw [hAn] at hRun
          simp only [StackState.push, Except.ok.injEq] at hRun
          rw [← hRun]; exact ⟨hF i, hM.2⟩
      | vBytes _ | vBool _ | vOpaque _ | vThis => exact False.elim hM.1

private theorem stepOptNonIf_preserves (op : StackOp) (ts ts' : List (Option ValType))
    (s s' : StackState)
    (hStep : stepOptNonIf op ts = some ts') (hM : StackMatchesOpt s.stack ts)
    (hRun : stepNonIf op s = .ok s') :
    StackMatchesOpt s'.stack ts' := by
  cases op with
  | push pv =>
      cases pv <;> simp [stepOptNonIf] at hStep <;> subst hStep <;>
        simp [stepNonIf, StackState.push] at hRun <;> rw [← hRun] <;> exact ⟨trivial, hM⟩
  | dup =>
      cases ts with | nil => simp [stepOptNonIf] at hStep | cons a r =>
      simp [stepOptNonIf] at hStep; subst hStep
      cases hs : s.stack with | nil => simp [hs, StackMatchesOpt] at hM | cons v vs =>
      simp [hs, StackMatchesOpt] at hM
      simp [stepNonIf, applyDup, StackState.push, hs] at hRun; rw [← hRun]; exact ⟨hM.1, hM.1, hM.2⟩
  | swap =>
      cases ts with | nil => simp [stepOptNonIf] at hStep | cons a r1 =>
      cases r1 with | nil => simp [stepOptNonIf] at hStep | cons b r =>
      simp [stepOptNonIf] at hStep; subst hStep
      cases hs : s.stack with | nil => simp [hs, StackMatchesOpt] at hM | cons v0 vs1 =>
      cases vs1 with | nil => simp [hs, StackMatchesOpt] at hM | cons v1 vs =>
      simp [hs, StackMatchesOpt] at hM
      simp [stepNonIf, applySwap, hs] at hRun; rw [← hRun]; exact ⟨hM.2.1, hM.1, hM.2.2⟩
  | drop =>
      cases ts with | nil => simp [stepOptNonIf] at hStep | cons a r =>
      simp [stepOptNonIf] at hStep; subst hStep
      cases hs : s.stack with | nil => simp [hs, StackMatchesOpt] at hM | cons v vs =>
      simp [hs, StackMatchesOpt] at hM
      simp [stepNonIf, applyDrop, hs] at hRun; rw [← hRun]; exact hM.2
  | nip =>
      cases ts with | nil => simp [stepOptNonIf] at hStep | cons a r1 =>
      cases r1 with | nil => simp [stepOptNonIf] at hStep | cons b r =>
      simp [stepOptNonIf] at hStep; subst hStep
      cases hs : s.stack with | nil => simp [hs, StackMatchesOpt] at hM | cons v0 vs1 =>
      cases vs1 with | nil => simp [hs, StackMatchesOpt] at hM | cons v1 vs =>
      simp [hs, StackMatchesOpt] at hM
      simp [stepNonIf, applyNip, hs] at hRun; rw [← hRun]; exact ⟨hM.1, hM.2.2⟩
  | over =>
      cases ts with | nil => simp [stepOptNonIf] at hStep | cons a r1 =>
      cases r1 with | nil => simp [stepOptNonIf] at hStep | cons b r =>
      simp [stepOptNonIf] at hStep; subst hStep
      cases hs : s.stack with | nil => simp [hs, StackMatchesOpt] at hM | cons v0 vs1 =>
      cases vs1 with | nil => simp [hs, StackMatchesOpt] at hM | cons v1 vs =>
      simp [hs, StackMatchesOpt] at hM
      simp [stepNonIf, applyOver, hs] at hRun; rw [← hRun]; exact ⟨hM.2.1, hM.1, hM.2.1, hM.2.2⟩
  | rot =>
      cases ts with | nil => simp [stepOptNonIf] at hStep | cons a r1 =>
      cases r1 with | nil => simp [stepOptNonIf] at hStep | cons b r2 =>
      cases r2 with | nil => simp [stepOptNonIf] at hStep | cons c r =>
      simp [stepOptNonIf] at hStep; subst hStep
      cases hs : s.stack with | nil => simp [hs, StackMatchesOpt] at hM | cons v0 vs1 =>
      cases vs1 with | nil => simp [hs, StackMatchesOpt] at hM | cons v1 vs2 =>
      cases vs2 with | nil => simp [hs, StackMatchesOpt] at hM | cons v2 vs =>
      simp [hs, StackMatchesOpt] at hM
      simp [stepNonIf, applyRot, hs] at hRun; rw [← hRun]; exact ⟨hM.2.2.1, hM.1, hM.2.1, hM.2.2.2⟩
  | tuck =>
      cases ts with | nil => simp [stepOptNonIf] at hStep | cons a r1 =>
      cases r1 with | nil => simp [stepOptNonIf] at hStep | cons b r =>
      simp [stepOptNonIf] at hStep; subst hStep
      cases hs : s.stack with | nil => simp [hs, StackMatchesOpt] at hM | cons v0 vs1 =>
      cases vs1 with | nil => simp [hs, StackMatchesOpt] at hM | cons v1 vs =>
      simp [hs, StackMatchesOpt] at hM
      simp [stepNonIf, applyTuck, hs] at hRun; rw [← hRun]; exact ⟨hM.1, hM.2.1, hM.1, hM.2.2⟩
  | roll d =>
      simp only [stepOptNonIf] at hStep
      cases hG : ts[d]? with | none => simp [hG] at hStep | some t =>
      simp only [hG, Option.some.injEq] at hStep; subst hStep
      obtain ⟨v, hV, hMv⟩ := stackMatchesOpt_getElem?_some s.stack ts d t hM hG
      have hLt : d < s.stack.length := by
        rw [stackMatchesOpt_length_eq s.stack ts hM]
        exact (List.getElem?_eq_some_iff.mp hG).1
      have hNotGe : ¬(d ≥ s.stack.length) := by omega
      have hBang : s.stack[d]! = v := by rw [List.getElem!_eq_getElem?_getD, hV]; rfl
      simp only [stepNonIf, applyRoll, if_neg hNotGe, hBang, Except.ok.injEq] at hRun
      rw [← hRun]
      exact ⟨hMv, stackMatchesOpt_eraseIdx s.stack ts d hM⟩
  | pick d =>
      simp only [stepOptNonIf] at hStep
      cases hG : ts[d]? with | none => simp [hG] at hStep | some t =>
      simp only [hG, Option.some.injEq] at hStep; subst hStep
      obtain ⟨v, hV, hMv⟩ := stackMatchesOpt_getElem?_some s.stack ts d t hM hG
      have hLt : d < s.stack.length := by
        rw [stackMatchesOpt_length_eq s.stack ts hM]
        exact (List.getElem?_eq_some_iff.mp hG).1
      have hNotGe : ¬(d ≥ s.stack.length) := by omega
      have hBang : s.stack[d]! = v := by rw [List.getElem!_eq_getElem?_getD, hV]; rfl
      simp only [stepNonIf, applyPick, if_neg hNotGe, hBang, StackState.push, Except.ok.injEq] at hRun
      rw [← hRun]
      exact ⟨hMv, hM⟩
  | pickStruct d =>
      simp only [stepOptNonIf] at hStep
      cases hG : ts[d]? with | none => simp [hG] at hStep | some t =>
      simp only [hG, Option.some.injEq] at hStep; subst hStep
      obtain ⟨v, hV, hMv⟩ := stackMatchesOpt_getElem?_some s.stack ts d t hM hG
      have hLt : d < s.stack.length := by
        rw [stackMatchesOpt_length_eq s.stack ts hM]
        exact (List.getElem?_eq_some_iff.mp hG).1
      have hNotGe : ¬(d ≥ s.stack.length) := by omega
      have hBang : s.stack[d]! = v := by rw [List.getElem!_eq_getElem?_getD, hV]; rfl
      simp only [stepNonIf, applyPickStruct, if_neg hNotGe, hBang, StackState.push, Except.ok.injEq] at hRun
      rw [← hRun]
      exact ⟨hMv, hM⟩
  | opcode nm =>
      change stepOptOpcode nm ts = some ts' at hStep
      unfold stepOptOpcode at hStep
      split at hStep
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBigint (a + b)) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBigint (a - b)) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBigint (a * b)) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBigint (min a b)) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBigint (max a b)) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntUnary_opt_ok (f := fun i => .vBigint (i + 1)) (fun _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntUnary_opt_ok (f := fun i => .vBigint (i - 1)) (fun _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntUnary_opt_ok (f := fun i => .vBigint (-i)) (fun _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntUnary_opt_ok (f := fun i => .vBigint i.natAbs) (fun _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBool (decide (a > b))) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBool (decide (a < b))) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBool (decide (a ≥ b))) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBool (decide (a ≤ b))) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBool (decide (a = b))) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        cases a with | none => cases hStep | some ta => cases ta with | tBool | tBytes => cases hStep | tInt =>
        cases b with | none => cases hStep | some tb => cases tb with | tBool | tBytes => cases hStep | tInt =>
        injection hStep with hTs; subst hTs
        exact liftIntBinNum_opt_ok (f := fun a b => .vBool (decide (a ≠ b))) (fun _ _ => trivial) hM hRun
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        injection hStep with hTs; subst hTs
        cases hs : s.stack with | nil => rw [hs] at hM; exact False.elim hM | cons v0 vs1 =>
        cases vs1 with | nil => rw [hs] at hM; exact False.elim hM.2 | cons v1 vs =>
        rw [hs] at hM
        unfold stepNonIf runOpcode at hRun; dsimp only at hRun
        simp only [popN, StackState.pop?, hs, StackState.push, Except.ok.injEq] at hRun
        rw [← hRun]; exact ⟨trivial, hM.2.2⟩
      · cases ts with | nil => cases hStep | cons a r =>
        injection hStep with hTs; subst hTs
        cases hs : s.stack with | nil => rw [hs] at hM; exact False.elim hM | cons v0 vs =>
        rw [hs] at hM
        unfold stepNonIf runOpcode at hRun; dsimp only at hRun
        simp only [StackState.pop?, hs] at hRun
        cases hB : asBool? v0 with
        | none => simp [hB] at hRun
        | some b => cases b with | false => simp [hB] at hRun | true => simp [hB] at hRun; rw [← hRun]; exact hM.2
      · cases ts with | nil => cases hStep | cons a r1 => cases r1 with | nil => simp at hStep | cons b r =>
        injection hStep with hTs; subst hTs
        cases hs : s.stack with | nil => rw [hs] at hM; exact False.elim hM | cons v0 vs1 =>
        cases vs1 with | nil => rw [hs] at hM; exact False.elim hM.2 | cons v1 vs =>
        rw [hs] at hM
        unfold stepNonIf runOpcode at hRun; dsimp only at hRun
        simp only [popN, StackState.pop?, hs] at hRun
        cases hA : asNum? v1 with | none => simp [hA] at hRun | some a =>
        cases hB : asNum? v0 with | none => simp [hA, hB] at hRun | some b =>
        simp only [hA, hB] at hRun
        by_cases hEq : a = b
        · simp only [hEq, decide_true, ↓reduceIte, Except.ok.injEq] at hRun
          rw [← hRun]; exact hM.2.2
        · simp [hEq] at hRun
      · cases ts with | nil => cases hStep | cons a r =>
        injection hStep with hTs; subst hTs
        cases hs : s.stack with | nil => rw [hs] at hM; exact False.elim hM | cons v0 vs =>
        rw [hs] at hM
        unfold stepNonIf runOpcode at hRun; dsimp only at hRun
        simp only [StackState.pop?, hs] at hRun
        cases hB : asBool? v0 with | none => simp [hB] at hRun | some b =>
        simp only [hB, StackState.push, Except.ok.injEq] at hRun
        rw [← hRun]; exact ⟨trivial, hM.2⟩
      · cases hStep
  | ifOp _ _ | placeholder _ _ | pushCodesepIndex | rawBytes _ => simp [stepOptNonIf] at hStep

/-- Classify a 2-op window for `applyOptPass1` (returns `some replacementOps` when a rule fires). -/
private def optPairRule? : StackOp → StackOp → Option (List StackOp)
  | .swap, .swap => some []
  | .push _, .drop => some []
  | .push (.bigint 1), .opcode "OP_ADD" => some [.opcode "OP_1ADD"]
  | .push (.bigint 1), .opcode "OP_SUB" => some [.opcode "OP_1SUB"]
  | .dup, .drop => some []
  | .swap, .drop => some [.nip]
  | _, _ => none

private def checkOptPairRule (op1 op2 : StackOp) (ts : List (Option ValType)) : Option (List (Option ValType)) :=
  match op1, op2 with
  | .swap, .swap => match ts with | _ :: _ :: _ => some ts | _ => none
  | .push _, .drop => some ts
  | .push (.bigint 1), .opcode "OP_ADD" => match ts with | some .tInt :: _ => some ts | _ => none
  | .push (.bigint 1), .opcode "OP_SUB" => match ts with | some .tInt :: _ => some ts | _ => none
  | .dup, .drop => match ts with | _ :: _ => some ts | _ => none
  | .swap, .drop => match ts with | a :: _ :: r => some (a :: r) | _ => none
  | _, _ => none

private theorem optPairRule_sound (op1 op2 : StackOp) (repl : List StackOp)
    (ts ts' : List (Option ValType)) (s : StackState)
    (hRule : optPairRule? op1 op2 = some repl)
    (hChk : checkOptPairRule op1 op2 ts = some ts')
    (hM : StackMatchesOpt s.stack ts) :
    ∃ s1, (∀ tail, runOps (repl ++ tail) s = runOps tail s1) ∧
          (∀ tail, runOps (op1 :: op2 :: tail) s = runOps tail s1) ∧
          StackMatchesOpt s1.stack ts' := by
  cases op1 <;> cases op2 <;> simp [optPairRule?] at hRule
  case push.drop pv =>
    subst hRule; simp [checkOptPairRule] at hChk; subst hChk
    refine ⟨s, fun _ => rfl, fun tail => ?_, hM⟩
    rw [Stack.Eval.runOps_cons_nonIf_eq (.push pv) _ s (by intro _ _ h; cases h)]
    cases pv <;>
      (simp only [stepNonIf, StackState.push];
       rw [Stack.Eval.runOps_cons_nonIf_eq .drop _ _ (by intro _ _ h; cases h)];
       simp only [stepNonIf, applyDrop])
  case push.opcode pv nm =>
    cases pv with | bool _ | bytes _ => simp at hRule | bigint k =>
    by_cases hk : k = 1
    · subst hk
      by_cases hAdd : nm = "OP_ADD"
      · subst hAdd; simp at hRule; subst hRule
        cases ts with | nil => simp [checkOptPairRule] at hChk | cons a r =>
        cases a with | none => simp [checkOptPairRule] at hChk | some ta =>
        cases ta with | tBool | tBytes => simp [checkOptPairRule] at hChk | tInt =>
        simp [checkOptPairRule] at hChk; subst hChk
        cases hs : s.stack with | nil => rw [hs] at hM; exact False.elim hM | cons v0 vs =>
        rw [hs] at hM
        cases v0 with
        | vBigint i =>
            refine ⟨{ s with stack := .vBigint (i + 1) :: vs }, fun tail => ?_, fun tail => ?_, ⟨trivial, hM.2⟩⟩
            · simp only [List.cons_append, List.nil_append]
              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_1ADD") _ s (by intro _ _ h; cases h)]
              simp only [stepNonIf, runOpcode, liftIntUnary, StackState.pop?, StackState.push, hs]; rfl
            · rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint 1)) _ s (by intro _ _ h; cases h)]
              simp only [stepNonIf, StackState.push, hs]
              rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ADD") _ _ (by intro _ _ h; cases h)]
              simp only [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.push, asNum?]; rfl
        | vBytes _ | vBool _ | vOpaque _ | vThis => exact False.elim hM.1
      · by_cases hSub : nm = "OP_SUB"
        · subst hSub; simp at hRule; subst hRule
          cases ts with | nil => simp [checkOptPairRule] at hChk | cons a r =>
          cases a with | none => simp [checkOptPairRule] at hChk | some ta =>
          cases ta with | tBool | tBytes => simp [checkOptPairRule] at hChk | tInt =>
          simp [checkOptPairRule] at hChk; subst hChk
          cases hs : s.stack with | nil => rw [hs] at hM; exact False.elim hM | cons v0 vs =>
          rw [hs] at hM
          cases v0 with
          | vBigint i =>
              refine ⟨{ s with stack := .vBigint (i - 1) :: vs }, fun tail => ?_, fun tail => ?_, ⟨trivial, hM.2⟩⟩
              · simp only [List.cons_append, List.nil_append]
                rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_1SUB") _ s (by intro _ _ h; cases h)]
                simp only [stepNonIf, runOpcode, liftIntUnary, StackState.pop?, StackState.push, hs]; rfl
              · rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint 1)) _ s (by intro _ _ h; cases h)]
                simp only [stepNonIf, StackState.push, hs]
                rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_SUB") _ _ (by intro _ _ h; cases h)]
                simp only [stepNonIf, runOpcode, liftIntBinNum, popN, StackState.push, asNum?]; rfl
          | vBytes _ | vBool _ | vOpaque _ | vThis => exact False.elim hM.1
        · simp [hAdd, hSub] at hRule
    · simp [hk] at hRule
  case dup.drop =>
    subst hRule
    cases ts with | nil => simp [checkOptPairRule] at hChk | cons a r =>
    simp [checkOptPairRule] at hChk; subst hChk
    cases hs : s.stack with | nil => rw [hs] at hM; exact False.elim hM | cons v0 vs =>
    refine ⟨s, fun _ => rfl, fun tail => ?_, hM⟩
    rw [Stack.Eval.runOps_cons_nonIf_eq .dup _ s (by intro _ _ h; cases h)]
    simp only [stepNonIf, applyDup, StackState.push, hs]
    rw [Stack.Eval.runOps_cons_nonIf_eq .drop _ _ (by intro _ _ h; cases h)]
    simp only [stepNonIf, applyDrop]
    have hS : { s with stack := v0 :: vs } = s := by cases s; simp only at hs; subst hs; rfl
    rw [hS]
  case swap.swap =>
    subst hRule
    cases ts with | nil => simp [checkOptPairRule] at hChk | cons a r1 =>
    cases r1 with | nil => simp [checkOptPairRule] at hChk | cons b r =>
    simp [checkOptPairRule] at hChk; subst hChk
    cases hs : s.stack with | nil => rw [hs] at hM; exact False.elim hM | cons v0 vs1 =>
    cases vs1 with | nil => rw [hs] at hM; exact False.elim hM.2 | cons v1 vs =>
    refine ⟨s, fun _ => rfl, fun tail => ?_, hM⟩
    rw [Stack.Eval.runOps_cons_nonIf_eq .swap _ s (by intro _ _ h; cases h)]
    simp only [stepNonIf, applySwap, hs]
    rw [Stack.Eval.runOps_cons_nonIf_eq .swap _ _ (by intro _ _ h; cases h)]
    simp only [stepNonIf, applySwap]
    have hS : { s with stack := v0 :: v1 :: vs } = s := by cases s; simp only at hs; subst hs; rfl
    rw [hS]
  case swap.drop =>
    subst hRule
    cases ts with | nil => simp [checkOptPairRule] at hChk | cons a r1 =>
    cases r1 with | nil => simp [checkOptPairRule] at hChk | cons b r =>
    simp [checkOptPairRule] at hChk; subst hChk
    cases hs : s.stack with | nil => rw [hs] at hM; exact False.elim hM | cons v0 vs1 =>
    cases vs1 with | nil => rw [hs] at hM; exact False.elim hM.2 | cons v1 vs =>
    rw [hs] at hM
    refine ⟨{ s with stack := v0 :: vs }, fun tail => ?_, fun tail => ?_, ⟨hM.1, hM.2.2⟩⟩
    · simp only [List.cons_append, List.nil_append]
      rw [Stack.Eval.runOps_cons_nonIf_eq .nip _ s (by intro _ _ h; cases h)]
      simp only [stepNonIf, applyNip, hs]
    · rw [Stack.Eval.runOps_cons_nonIf_eq .swap _ s (by intro _ _ h; cases h)]
      simp only [stepNonIf, applySwap, hs]
      rw [Stack.Eval.runOps_cons_nonIf_eq .drop _ _ (by intro _ _ h; cases h)]
      simp only [stepNonIf, applyDrop]

private def applyOptPass1 : List StackOp → List StackOp
  | [] => []
  | op :: rest =>
      match op with
      | .ifOp thn els =>
          let els' := match els with | none => none | some eOps => some (applyOptPass1 eOps)
          .ifOp (applyOptPass1 thn) els' :: applyOptPass1 rest
      | _ =>
          match rest with
          | [] => [op]
          | op2 :: rest2 =>
              match optPairRule? op op2 with
              | some repl => repl ++ applyOptPass1 rest2
              | none => op :: applyOptPass1 (op2 :: rest2)
termination_by ops => sizeOf ops

private def checkOptPass1 : List StackOp → List (Option ValType) → Option (List (Option ValType))
  | [], ts => some ts
  | op :: rest, ts =>
      match op with
      | .ifOp thn els =>
          match ts with
          | _ :: r =>
              match checkOptPass1 thn r with
              | none => none
              | some tThn =>
                  match els with
                  | none =>
                      match joinOptStack tThn r with
                      | some tJ => checkOptPass1 rest tJ
                      | none => none
                  | some eOps =>
                      match checkOptPass1 eOps r with
                      | none => none
                      | some tEls =>
                          match joinOptStack tThn tEls with
                          | some tJ => checkOptPass1 rest tJ
                          | none => none
          | [] => none
      | _ =>
          match rest with
          | [] => stepOptNonIf op ts
          | op2 :: rest2 =>
              match optPairRule? op op2 with
              | some _ =>
                  match checkOptPairRule op op2 ts with
                  | some ts1 => checkOptPass1 rest2 ts1
                  | none => none
              | none =>
                  match stepOptNonIf op ts with
                  | some ts1 => checkOptPass1 (op2 :: rest2) ts1
                  | none => none
termination_by ops _ => sizeOf ops

private theorem applyOptPass1_nonIf_eq {op : StackOp} (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (rest : List StackOp) :
    applyOptPass1 (op :: rest) =
      match rest with
      | [] => [op]
      | op2 :: rest2 =>
          match optPairRule? op op2 with
          | some repl => repl ++ applyOptPass1 rest2
          | none => op :: applyOptPass1 (op2 :: rest2) := by
  cases op with
  | ifOp t e => exact False.elim (hNotIf t e rfl)
  | _ => conv => lhs; unfold applyOptPass1

private theorem checkOptPass1_nonIf_eq {op : StackOp} (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (rest : List StackOp) (ts : List (Option ValType)) :
    checkOptPass1 (op :: rest) ts =
      match rest with
      | [] => stepOptNonIf op ts
      | op2 :: rest2 =>
          match optPairRule? op op2 with
          | some _ =>
              match checkOptPairRule op op2 ts with
              | some ts1 => checkOptPass1 rest2 ts1
              | none => none
          | none =>
              match stepOptNonIf op ts with
              | some ts1 => checkOptPass1 (op2 :: rest2) ts1
              | none => none := by
  cases op with
  | ifOp t e => exact False.elim (hNotIf t e rfl)
  | _ => conv => lhs; unfold checkOptPass1

private theorem applyOptPass1_sound :
    ∀ (ops : List StackOp) (ts ts' : List (Option ValType)) (s : StackState),
      checkOptPass1 ops ts = some ts' →
      StackMatchesOpt s.stack ts →
      runOps (applyOptPass1 ops) s = runOps ops s ∧
      (∀ s', runOps ops s = .ok s' → StackMatchesOpt s'.stack ts')
  | [], ts, ts', s, hChk, hM => by
      simp [checkOptPass1] at hChk; subst hChk
      refine ⟨by simp [applyOptPass1], fun s' hR => ?_⟩
      simp [runOps] at hR; subst hR; exact hM
  | op :: rest, ts, ts', s, hChk, hM => by
      by_cases hIsIf : ∃ thn els, op = .ifOp thn els
      · obtain ⟨thn, els, rfl⟩ := hIsIf
        cases ts with | nil => simp [checkOptPass1] at hChk | cons c r =>
        simp only [checkOptPass1] at hChk
        cases hThn : checkOptPass1 thn r with
        | none => simp [hThn] at hChk
        | some tThn =>
            simp only [hThn] at hChk
            cases els with
            | none =>
                cases hJ : joinOptStack tThn r with
                | none => simp [hJ] at hChk
                | some tJ =>
                    simp only [hJ] at hChk
                    rw [applyOptPass1]
                    cases hs : s.stack with
                    | nil => rw [hs] at hM; exact False.elim hM
                    | cons vCond vs =>
                        rw [hs] at hM
                        unfold runOps; simp only [StackState.pop?, hs]
                        cases asBool? vCond with
                        | none => exact ⟨rfl, fun _ h => by cases h⟩
                        | some b =>
                            cases b with
                            | false =>
                                exact applyOptPass1_sound rest tJ ts' { s with stack := vs } hChk
                                  (stackMatchesOpt_join_right vs tThn r tJ hM.2 hJ)
                            | true =>
                                have ⟨hThnRun, hThnPost⟩ := applyOptPass1_sound thn r tThn { s with stack := vs } hThn hM.2
                                rw [hThnRun]
                                cases hR : runOps thn { s with stack := vs } with
                                | error e => exact ⟨rfl, fun _ h => by cases h⟩
                                | ok sMid =>
                                    exact applyOptPass1_sound rest tJ ts' sMid hChk
                                      (stackMatchesOpt_join_left sMid.stack tThn r tJ (hThnPost sMid hR) hJ)
            | some eOps =>
                cases hEls : checkOptPass1 eOps r with
                | none => simp [hEls] at hChk
                | some tEls =>
                    simp only [hEls] at hChk
                    cases hJ : joinOptStack tThn tEls with
                    | none => simp [hJ] at hChk
                    | some tJ =>
                        simp only [hJ] at hChk
                        rw [applyOptPass1]
                        cases hs : s.stack with
                        | nil => rw [hs] at hM; exact False.elim hM
                        | cons vCond vs =>
                            rw [hs] at hM
                            unfold runOps; simp only [StackState.pop?, hs]
                            cases asBool? vCond with
                            | none => exact ⟨rfl, fun _ h => by cases h⟩
                            | some b =>
                                cases b with
                                | true =>
                                    have ⟨hThnRun, hThnPost⟩ := applyOptPass1_sound thn r tThn { s with stack := vs } hThn hM.2
                                    rw [hThnRun]
                                    cases hR : runOps thn { s with stack := vs } with
                                    | error e => exact ⟨rfl, fun _ h => by cases h⟩
                                    | ok sMid =>
                                        exact applyOptPass1_sound rest tJ ts' sMid hChk
                                          (stackMatchesOpt_join_left sMid.stack tThn tEls tJ (hThnPost sMid hR) hJ)
                                | false =>
                                    have ⟨hElsRun, hElsPost⟩ := applyOptPass1_sound eOps r tEls { s with stack := vs } hEls hM.2
                                    rw [hElsRun]
                                    cases hR : runOps eOps { s with stack := vs } with
                                    | error e => exact ⟨rfl, fun _ h => by cases h⟩
                                    | ok sMid =>
                                        exact applyOptPass1_sound rest tJ ts' sMid hChk
                                          (stackMatchesOpt_join_right sMid.stack tThn tEls tJ (hElsPost sMid hR) hJ)
      · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e hEq => hIsIf ⟨t, e, hEq⟩
        rw [checkOptPass1_nonIf_eq hNotIf] at hChk
        rw [applyOptPass1_nonIf_eq hNotIf]
        cases rest with
        | nil =>
            dsimp only at hChk ⊢
            refine ⟨rfl, fun s' hR => ?_⟩
            rw [Stack.Eval.runOps_cons_nonIf_eq op [] s hNotIf] at hR
            cases hRun : stepNonIf op s with
            | error e => rw [hRun] at hR; cases hR
            | ok sMid =>
                rw [hRun] at hR; simp only [runOps] at hR
                injection hR with hEq; subst hEq
                exact stepOptNonIf_preserves op ts ts' s sMid hChk hM hRun
        | cons op2 rest2 =>
            dsimp only at hChk ⊢
            cases hRule : optPairRule? op op2 with
            | some repl =>
                simp only [hRule] at hChk ⊢
                cases hPair : checkOptPairRule op op2 ts with
                | none => rw [hPair] at hChk; cases hChk
                | some ts1 =>
                    rw [hPair] at hChk
                    obtain ⟨s1, hRepl, hOrig, hM1⟩ := optPairRule_sound op op2 repl ts ts1 s hRule hPair hM
                    have ⟨hIHRun, hIHPost⟩ := applyOptPass1_sound rest2 ts1 ts' s1 hChk hM1
                    exact ⟨by rw [hRepl, hOrig]; exact hIHRun,
                           fun s' hR => hIHPost s' (by rw [← hOrig]; exact hR)⟩
            | none =>
                simp only [hRule] at hChk ⊢
                cases hStep : stepOptNonIf op ts with
                | none => rw [hStep] at hChk; cases hChk
                | some ts1 =>
                    rw [hStep] at hChk
                    rw [Stack.Eval.runOps_cons_nonIf_eq op _ s hNotIf,
                        Stack.Eval.runOps_cons_nonIf_eq op _ s hNotIf]
                    cases hRun : stepNonIf op s with
                    | error e => exact ⟨rfl, fun _ h => by cases h⟩
                    | ok sMid =>
                        exact applyOptPass1_sound (op2 :: rest2) ts1 ts' sMid hChk
                          (stepOptNonIf_preserves op ts ts1 s sMid hStep hM hRun)
termination_by ops => sizeOf ops

def checkOptPass2OK (ops : List StackOp) (ts : List ValType) : Bool :=
  if ops.length > 2000 then false
  else
    let ops1 := applyOptPass1 ops
    let ops2 := applyOptPass1 ops1
    let tsOpt := ts.map some
    stackOpsEqIf (peepholePassAll ops) ops2 &&
    (checkOptPass1 ops tsOpt).isSome &&
    (checkOptPass1 ops1 tsOpt).isSome

theorem peepholePassAll_runOps_eq_of_checkOptPass2OK
    (ops : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hOK : checkOptPass2OK ops ts = true) :
    runOps (peepholePassAll ops) s = runOps ops s := by
  unfold checkOptPass2OK at hOK
  by_cases hBig : ops.length > 2000
  · simp [hBig] at hOK
  · simp only [hBig, ↓reduceIte, Bool.and_eq_true, Option.isSome_iff_exists] at hOK
    obtain ⟨⟨hEq, ⟨t1, hC1⟩⟩, ⟨t2, hC2⟩⟩ := hOK
    have hM := stackMatchesOpt_of_stackMatchesTypes s.stack ts hMatch
    have h1 := (applyOptPass1_sound ops (ts.map some) t1 s hC1 hM).1
    have h2 := (applyOptPass1_sound (applyOptPass1 ops) (ts.map some) t2 s hC2 hM).1
    rw [stackOpsEqIf_sound _ _ hEq, h2, h1]

/-! ## Headline Recursive Peephole Gate & Theorem (`peepholeIfTypesOK`) -/

/-- Decidable static gate certifying the full 4-phase peephole pipeline across
arbitrary nested `.ifOp` trees (including altstack ops, `OP_CHECKMULTISIG; OP_VERIFY`
fusion, mixed-type double-swap + `OP_NUMEQUALVERIFY` fusion, and mixed-type dead `.ifOp`
slots via `checkOptPass2OK`) starting from abstract stack types `(ts, [])`. -/
def peepholeIfTypesOK (ops : List StackOp) (ts : List ValType) : Bool :=
  let stagePass := peepholePassAll ops
  let stagePost := peepholePostFold stagePass
  let stageChain := peepholeChainFold stagePost
  let stageRoll := peepholeRollPickFold stageChain
  let st0 := (ts, [])
  (stackOpsEqIf stagePass ops ||
   (noIfOpBool ops && checkMultiSigFusePreOK ops && stackOpsEqIf stagePass (applyCheckMultiSigVerifyFuse ops)) ||
   checkCMSFlatPassOK ops ts ||
   checkSwapNumEqFuseOK ops ts ||
   checkPassAllIf ops st0 ||
   checkOptPass2OK ops ts) &&
  (stackOpsEqIf stageChain stagePost || checkChainFoldIf stagePost st0) &&
  (stackOpsEqIf stageRoll stageChain || checkRollPickIf stageChain st0)

/-- **Universal recursive peephole soundness theorem (`peepholeMethodOps_runOps_eq_of_ifTypesOK`).**

Whenever `peepholeIfTypesOK ops ts = true`, the full 4-phase peephole pipeline
(`peepholeRollPickFold ∘ peepholeChainFold ∘ peepholePostFold ∘ peepholePassAll`)
preserves `runOps` identically on EVERY symbolic `StackState` `s` matching `ts`
with empty altstack, for arbitrary nested `.ifOp` trees. -/
theorem peepholeMethodOps_runOps_eq_of_ifTypesOK
    (ops : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hAlt : s.altstack = [])
    (hOK : peepholeIfTypesOK ops ts = true) :
    runOps
      (peepholeRollPickFold
        (peepholeChainFold
          (peepholePostFold (peepholePassAll ops))))
      s = runOps ops s := by
  have hAltMatch : StackAltMatch s (ts, []) := ⟨hMatch, by simp [hAlt, StackMatchesTypes]⟩
  unfold peepholeIfTypesOK at hOK
  simp only [Bool.and_eq_true, Bool.or_eq_true] at hOK
  obtain ⟨⟨hPass, hChain⟩, hRoll⟩ := hOK
  have h1 : runOps (peepholePassAll ops) s = runOps ops s := by
    rcases hPass with ((((hEq | ⟨⟨hNoIfB, hCMSPre⟩, hEqCMS⟩) | hCMSFlat) | hSwapNE) | hChk) | hOpt2
    · rw [stackOpsEqIf_sound _ _ hEq]
    · rw [stackOpsEqIf_sound _ _ hEqCMS]
      exact applyCheckMultiSigVerifyFuse_sound_of_preOK ops ((noIfOpBool_iff ops).mp hNoIfB) hCMSPre s
    · exact peepholePassAll_runOps_eq_of_checkCMSFlatPassOK ops ts s hMatch hAlt hCMSFlat
    · exact peepholePassAll_runOps_eq_of_checkSwapNumEqFuseOK ops ts s hMatch hSwapNE
    · exact peepholePassAll_runOps_eq_of_checkPassAllIf ops (ts, []) s hChk hAltMatch
    · exact peepholePassAll_runOps_eq_of_checkOptPass2OK ops ts s hMatch hOpt2
  have h2 : runOps (peepholePostFold (peepholePassAll ops)) s = runOps (peepholePassAll ops) s :=
    peepholePostFold_runOps_eq_any _ s
  have h3 : runOps (peepholeChainFold (peepholePostFold (peepholePassAll ops))) s =
      runOps (peepholePostFold (peepholePassAll ops)) s := by
    rcases hChain with hEq | hChk
    · rw [stackOpsEqIf_sound _ _ hEq]
    · exact peepholeChainFold_runOps_eq_of_checkChainFoldIf _ (ts, []) s hChk hAltMatch
  have h4 : runOps (peepholeRollPickFold (peepholeChainFold (peepholePostFold (peepholePassAll ops)))) s =
      runOps (peepholeChainFold (peepholePostFold (peepholePassAll ops))) s := by
    rcases hRoll with hEq | hChk
    · rw [stackOpsEqIf_sound _ _ hEq]
    · exact peepholeRollPickFold_runOps_eq_of_checkRollPickIf _ (ts, []) s hChk hAltMatch
  exact h4.trans (h3.trans (h2.trans h1))

end CompSim
end RunarVerification.Stack
