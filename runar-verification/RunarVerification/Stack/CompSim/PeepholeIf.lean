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


/-! ## Composed Flat-Pass Barrier-Splitting Theorems -/

theorem passAllInner15_append_ifOp (pre : List StackOp)
    (thn : List StackOp) (els : Option (List StackOp)) (rest : List StackOp) :
    passAllInner15 (pre ++ .ifOp thn els :: rest) =
      passAllInner15 pre ++ .ifOp thn els :: passAllInner15 rest := by
  simp only [passAllInner15_def, passStage4_def, passStage3_def, passStage2_def, passStage1_def]
  rw [applyDropAfterPush_append_ifOp, applyDupDrop_append_ifOp, applyDoubleSwap_append_ifOp,
      applyPushPushAdd_append_ifOp, applyPushPushSub_append_ifOp, applyPushPushMul_append_ifOp,
      applyAddZero_append_ifOp, applySubZero_append_ifOp, applyOneAdd_append_ifOp,
      applyOneSub_append_ifOp, applyDoubleNegate_append_ifOp, applyDoubleNot_append_ifOp,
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

mutual

/-- Recursive abstract stack typechecker supporting arbitrary nested `.ifOp` trees. -/
def checkStackOpTypeIf (op : StackOp) (ts : List ValType) : Option (List ValType) :=
  match op with
  | .ifOp thn els =>
      match ts with
      | _ :: rest =>
          match checkStackTypesIf thn rest with
          | none => none
          | some tsThn =>
              match els with
              | none => if tsThn == rest then some tsThn else none
              | some eOps =>
                  match checkStackTypesIf eOps rest with
                  | some tsEls => if tsThn == tsEls then some tsThn else none
                  | none => none
      | [] => none
  | .opcode "OP_NOT" =>
      -- `OP_NOT` calls `asBool?` which accepts both `.vBool` and `.vBigint`
      -- (e.g. after `applyZeroNumEqual` rewrites `[push 0, OP_NUMEQUAL]` → `OP_NOT`).
      match ts with
      | .tBool :: rest | .tInt :: rest => some (.tBool :: rest)
      | _ => none
  | other => checkStackOpType other ts
termination_by sizeOf op

def checkStackTypesIf : List StackOp → List ValType → Option (List ValType)
  | [], ts => some ts
  | op :: rest, ts =>
      match checkStackOpTypeIf op ts with
      | some ts' => checkStackTypesIf rest ts'
      | none => none
termination_by ops _ => sizeOf ops

end

private theorem checkStackOpTypeIf_nonIf_preserves
    (op : StackOp) (ts ts1 : List ValType) (s sMid : StackState)
    (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (hMatch : StackMatchesTypes s.stack ts)
    (h1 : checkStackOpTypeIf op ts = some ts1)
    (hStep : stepNonIf op s = .ok sMid) :
    StackMatchesTypes sMid.stack ts1 := by
  by_cases hNot : op = .opcode "OP_NOT"
  · subst hNot
    unfold checkStackOpTypeIf at h1
    cases ts with
    | nil => simp at h1
    | cons t0 tr =>
        cases t0 with
        | tBytes => simp at h1
        | tBool =>
            simp only [Option.some.injEq] at h1; subst h1
            cases s with | mk st alt o p pre =>
            cases st with
            | nil => simp [StackMatchesTypes] at hMatch
            | cons v0 sr =>
                cases v0 with
                | vBool b =>
                    simp [stepNonIf, runOpcode, StackState.pop?, asBool?, StackState.push] at hStep
                    subst hStep; exact ⟨trivial, hMatch.2⟩
                | _ => exact False.elim hMatch.1
        | tInt =>
            simp only [Option.some.injEq] at h1; subst h1
            cases s with | mk st alt o p pre =>
            cases st with
            | nil => simp [StackMatchesTypes] at hMatch
            | cons v0 sr =>
                cases v0 with
                | vBigint i =>
                    simp [stepNonIf, runOpcode, StackState.pop?, asBool?, StackState.push] at hStep
                    subst hStep; exact ⟨trivial, hMatch.2⟩
                | _ => exact False.elim hMatch.1
  · have hEq : checkStackOpTypeIf op ts = checkStackOpType op ts := by
      cases op with
      | ifOp t e => exact absurd rfl (hNotIf t e)
      | opcode code =>
          by_cases hc : code = "OP_NOT"
          · subst hc; exact absurd rfl hNot
          · unfold checkStackOpTypeIf; simp
      | _ => unfold checkStackOpTypeIf; rfl
    rw [hEq] at h1
    exact (checkStackOpType_sound op ts ts1 s hMatch h1).2.2.2.2 sMid hStep

theorem checkStackTypesIf_append :
    ∀ (ops1 ops2 : List StackOp) (ts ts2 : List ValType),
      checkStackTypesIf (ops1 ++ ops2) ts = some ts2 ↔
      ∃ ts1, checkStackTypesIf ops1 ts = some ts1 ∧ checkStackTypesIf ops2 ts1 = some ts2
  | [], ops2, ts, ts2 => by
      simp [checkStackTypesIf]
  | op :: r1, ops2, ts, ts2 => by
      simp only [List.cons_append]
      conv => lhs; unfold checkStackTypesIf
      conv => rhs; arg 1; ext ts1; arg 1; unfold checkStackTypesIf
      cases h1 : checkStackOpTypeIf op ts with
      | none => simp
      | some ts' => exact checkStackTypesIf_append r1 ops2 ts' ts2

/-- Soundness of `checkStackTypesIf`: preserves `StackMatchesTypes` across arbitrary nested `.ifOp`. -/
theorem checkStackTypesIf_preserves :
    ∀ (ops : List StackOp) (ts ts' : List ValType) (s s' : StackState),
      StackMatchesTypes s.stack ts →
      checkStackTypesIf ops ts = some ts' →
      runOps ops s = .ok s' →
      StackMatchesTypes s'.stack ts'
  | [], ts, ts', s, s', hMatch, hChk, hRun => by
      simp only [checkStackTypesIf, Option.some.injEq] at hChk
      rw [Stack.Eval.runOps_nil, Except.ok.injEq] at hRun
      subst hChk; subst hRun; exact hMatch
  | op :: rest, ts, ts', s, s', hMatch, hChk, hRun => by
      unfold checkStackTypesIf at hChk
      cases h1 : checkStackOpTypeIf op ts with
      | none => simp [h1] at hChk
      | some ts1 =>
          simp only [h1] at hChk
          by_cases hIf : ∃ thn els, op = .ifOp thn els
          · rcases hIf with ⟨thn, els, rfl⟩
            unfold checkStackOpTypeIf at h1
            cases ts with
            | nil => simp at h1
            | cons t0 tRest =>
                    cases hThn : checkStackTypesIf thn tRest with
                    | none => simp [hThn] at h1
                    | some tsThn =>
                        simp only [hThn] at h1
                        cases hStk : s.stack with
                        | nil => simp [StackMatchesTypes, hStk] at hMatch
                        | cons v0 sRest =>
                            rw [hStk] at hMatch
                            have hRestMatch : StackMatchesTypes sRest tRest := hMatch.2
                            rw [runOps_cons_ifOp_eq] at hRun
                            simp only [StackState.pop?, hStk] at hRun
                            cases hb : asBool? v0 with
                            | none => simp [hb] at hRun
                            | some b =>
                                simp only [hb] at hRun
                                cases b with
                                | true =>
                                    have hTs1Eq : ts1 = tsThn := by
                                      cases els with
                                      | none =>
                                          by_cases hE : (tsThn == tRest) = true
                                          · simp only [hE, ↓reduceIte, Option.some.injEq] at h1; exact h1.symm
                                          · simp [hE] at h1
                                      | some eOps =>
                                          cases hEls : checkStackTypesIf eOps tRest with
                                          | none => simp [hEls] at h1
                                          | some tsEls =>
                                              simp only [hEls] at h1
                                              by_cases hE : (tsThn == tsEls) = true
                                              · simp only [hE, ↓reduceIte, Option.some.injEq] at h1; exact h1.symm
                                              · simp [hE] at h1
                                    cases hT : runOps thn { s with stack := sRest } with
                                    | error e => simp [hT] at hRun
                                    | ok sMid =>
                                        simp only [hT] at hRun
                                        have hMid := checkStackTypesIf_preserves thn tRest tsThn
                                          { s with stack := sRest } sMid hRestMatch hThn hT
                                        rw [hTs1Eq] at hChk
                                        exact checkStackTypesIf_preserves rest tsThn ts' sMid s' hMid hChk hRun
                                | false =>
                                    cases els with
                                    | none =>
                                        by_cases hE : (tsThn == tRest) = true
                                        · simp only [hE, ↓reduceIte, Option.some.injEq] at h1
                                          have hEqR : tsThn = tRest := beq_iff_eq.mp hE
                                          rw [← h1, hEqR] at hChk
                                          exact checkStackTypesIf_preserves rest tRest ts'
                                            { s with stack := sRest } s' hRestMatch hChk hRun
                                        · simp [hE] at h1
                                    | some eOps =>
                                        cases hEls : checkStackTypesIf eOps tRest with
                                        | none => simp [hEls] at h1
                                        | some tsEls =>
                                            simp only [hEls] at h1
                                            by_cases hE : (tsThn == tsEls) = true
                                            · simp only [hE, ↓reduceIte, Option.some.injEq] at h1
                                              have hEqE : tsThn = tsEls := beq_iff_eq.mp hE
                                              cases hErun : runOps eOps { s with stack := sRest } with
                                              | error e => simp [hErun] at hRun
                                              | ok sMid =>
                                                  simp only [hErun] at hRun
                                                  have hMid := checkStackTypesIf_preserves eOps tRest tsEls
                                                    { s with stack := sRest } sMid hRestMatch hEls hErun
                                                  rw [← h1, hEqE] at hChk
                                                  exact checkStackTypesIf_preserves rest tsEls ts' sMid s' hMid hChk hRun
                                            · simp [hE] at h1
          · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
            rw [Stack.Eval.runOps_cons_nonIf_eq op rest s hNotIf] at hRun
            cases hStep : stepNonIf op s with
            | error e => simp [hStep] at hRun
            | ok sMid =>
                simp only [hStep] at hRun
                have hMid := checkStackOpTypeIf_nonIf_preserves op ts ts1 s sMid hNotIf hMatch h1 hStep
                exact checkStackTypesIf_preserves rest ts1 ts' sMid s' hMid hChk hRun
termination_by ops _ _ _ _ _ _ _ => sizeOf ops

/-! ## Split Any `List StackOp` at Its First `.ifOp` Barrier -/

private def splitFirstIf : List StackOp → Option (List StackOp × List StackOp × Option (List StackOp) × List StackOp)
  | [] => none
  | .ifOp thn els :: rest => some ([], thn, els, rest)
  | op :: rest =>
      match splitFirstIf rest with
      | none => none
      | some (pre, thn, els, suf) => some (op :: pre, thn, els, suf)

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
def checkFlatSegsOK (segOK : List StackOp → List ValType → Bool)
    (ops : List StackOp) (ts : List ValType) : Bool :=
  match h : splitFirstIf ops with
  | none => segOK ops ts
  | some (pre, thn, els, suf) =>
      match checkStackTypesIf pre ts with
      | none => false
      | some tsBeforeIf =>
          match checkStackOpTypeIf (.ifOp thn els) tsBeforeIf with
          | none => false
          | some tsAfterIf =>
              segOK pre ts && checkFlatSegsOK segOK suf tsAfterIf
termination_by ops.length
decreasing_by
  have ⟨hEq, _⟩ := splitFirstIf_some ops pre thn els suf h
  rw [hEq, List.length_append, List.length_cons]
  omega

/-- **Universal barrier-lifting theorem:** any flat peephole transformation `f` that
splits across `.ifOp` barriers and preserves `runOps` on every flat `noIfOp` segment
satisfying `segOK` preserves `runOps` on EVERY arbitrary nested `.ifOp` list satisfying
`checkFlatSegsOK segOK ops ts = true`. -/
theorem lift_flat_sound_across_ifOp
    (f : List StackOp → List StackOp)
    (segOK : List StackOp → List ValType → Bool)
    (hSplit : ∀ pre thn els rest, f (pre ++ .ifOp thn els :: rest) = f pre ++ .ifOp thn els :: f rest)
    (hFlatSound : ∀ seg ts s, noIfOp seg → segOK seg ts = true → StackMatchesTypes s.stack ts →
      runOps (f seg) s = runOps seg s) :
    ∀ (ops : List StackOp) (ts : List ValType) (s : StackState),
      checkFlatSegsOK segOK ops ts = true →
      StackMatchesTypes s.stack ts →
      runOps (f ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ n, ∀ ops, ops.length = n → ∀ ts s,
      checkFlatSegsOK segOK ops ts = true → StackMatchesTypes s.stack ts →
      runOps (f ops) s = runOps ops s :=
    nat_strong_ind fun n ih ops hLen ts s hOK hMatch => by
      rw [checkFlatSegsOK] at hOK
      split at hOK
      · rename_i hSp
        exact hFlatSound ops ts s (splitFirstIf_none_noIfOp ops hSp) hOK hMatch
      · rename_i pre thn els suf hSp
        have ⟨hEq, hPreNoIf⟩ := splitFirstIf_some ops pre thn els suf hSp
        cases hPreT : checkStackTypesIf pre ts with
        | none => simp [hPreT] at hOK
        | some tsBeforeIf =>
            simp only [hPreT] at hOK
            cases hIfT : checkStackOpTypeIf (.ifOp thn els) tsBeforeIf with
            | none => simp [hIfT] at hOK
            | some tsAfterIf =>
                simp only [hIfT, Bool.and_eq_true] at hOK
                obtain ⟨hSegOK, hSufOK⟩ := hOK
                have hSufLt : suf.length < n := by
                  rw [← hLen, hEq, List.length_append, List.length_cons]; omega
                rw [hEq, hSplit pre thn els suf]
                rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                rw [hFlatSound pre ts s hPreNoIf hSegOK hMatch]
                cases hRunPre : runOps pre s with
                | error e => rfl
                | ok sBeforeIf =>
                    have hMatchBeforeIf :=
                      checkStackTypesIf_preserves pre ts tsBeforeIf s sBeforeIf hMatch hPreT hRunPre
                    have hIfRun :
                        ∀ sMid, runOps [.ifOp thn els] sBeforeIf = .ok sMid →
                          StackMatchesTypes sMid.stack tsAfterIf := by
                      intro sMid hRunIf
                      have hSingle : checkStackTypesIf [.ifOp thn els] tsBeforeIf = some tsAfterIf := by
                        simp [checkStackTypesIf, hIfT]
                      exact checkStackTypesIf_preserves [.ifOp thn els] tsBeforeIf tsAfterIf
                        sBeforeIf sMid hMatchBeforeIf hSingle hRunIf
                    change runOps ([.ifOp thn els] ++ f suf) sBeforeIf =
                           runOps ([.ifOp thn els] ++ suf) sBeforeIf
                    rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                    cases hRunIf : runOps [.ifOp thn els] sBeforeIf with
                    | error e => rfl
                    | ok sAfterIf =>
                        exact ih suf.length hSufLt suf rfl tsAfterIf sAfterIf hSufOK (hIfRun sAfterIf hRunIf)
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

/-- Segment gate for `peepholePassAllFlat` on a flat `noIfOp` segment. -/
def passAllSegOK (seg : List StackOp) (ts : List ValType) : Bool :=
  let stage16 := applyZeroNumEqual (passAllInner15 seg)
  let stage18 := applyCheckSigVerifyFuse (applyNumEqualVerifyFuse stage16)
  let stage19 := applyEqualVerifyFuse stage18
  (checkStackTypes seg ts).isSome &&
  (stackOpsEqIf stage19 stage16 ||
   ((checkStackTypes stage16 ts).isSome && (checkStackTypes stage18 ts).isSome))

/-- Local copy of the 16-rule inner chain soundness (avoiding edits to upstream `FlatAndShapes.lean`). -/
private theorem inner16_sound_and_preserves (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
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
    have s3 := addZero_pass_sound _ n2 s w2
    have n3 := applyAddZero_preserves_noIfOp _ n2
    have w3 := applyAddZero_preserves_wellTypedRun _ n2 s w2
    have s4 := subZero_pass_sound _ n3 s w3
    have n4 := applySubZero_preserves_noIfOp _ n3
    have w4 := applySubZero_preserves_wellTypedRun _ n3 s w3
    exact ⟨n4, w4, s4.trans (s3.trans (s2.trans s1))⟩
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
    have s3 := doubleNegate_pass_sound _ n2 s w2
    have n3 := applyDoubleNegate_preserves_noIfOp _ n2
    have w3 := applyDoubleNegate_preserves_wellTypedRun _ n2 s w2
    have s4 := doubleNot_pass_sound _ n3 s w3
    have n4 := applyDoubleNot_preserves_noIfOp _ n3
    have w4 := applyDoubleNot_preserves_wellTypedRun _ n3 s w3
    exact ⟨n4, w4, s4.trans (s3.trans (s2.trans s1))⟩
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
  exact h16.trans (stage4.2.2.trans (stage3.2.2.trans (stage2.2.2.trans stage1.2.2)))

private theorem passAllSegOK_flat_sound (seg : List StackOp) (ts : List ValType) (s : StackState)
    (hNoIf : noIfOp seg) (hOK : passAllSegOK seg ts = true) (hMatch : StackMatchesTypes s.stack ts) :
    runOps (peepholePassAllFlat seg) s = runOps seg s := by
  unfold passAllSegOK at hOK
  simp only [Bool.and_eq_true, Bool.or_eq_true, Option.isSome_iff_exists] at hOK
  obtain ⟨⟨t1, h1⟩, hTail⟩ := hOK
  have hs1 := checkStackTypes_sound seg ts t1 s hMatch h1
  rcases hTail with hEq19 | ⟨⟨t2, h2⟩, ⟨t3, h3⟩⟩
  · have hEq : peepholePassAllFlat seg = applyZeroNumEqual (passAllInner15 seg) := by
      rw [peepholePassAllFlat_eq_outer_inner]
      exact stackOpsEqIf_sound _ _ hEq19
    rw [hEq]
    exact inner16_sound_and_preserves seg hNoIf s hs1.1
  · have hs2 := checkStackTypes_sound _ ts t2 s hMatch h2
    have hs3 := checkStackTypes_sound _ ts t3 s hMatch h3
    exact peepholePassAllFlat_sound seg hNoIf s hs1.1 hs2.1 hs3.1 hs3.2.1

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

/-- Recursive soundness gate for `peepholePassAll` across arbitrary nested `.ifOp`. -/
def checkPassAllOp (op : StackOp) (ts : List ValType) : Option (List ValType) :=
  match op with
  | .ifOp thn els =>
      match ts with
      | _ :: rest =>
          if !checkPassAllIf thn rest then none
          else
            match checkStackTypesIf thn rest with
            | none => none
            | some tsThn =>
                match els with
                | none => if tsThn == rest then some tsThn else none
                | some eOps =>
                    if !checkPassAllIf eOps rest then none
                    else
                      match checkStackTypesIf eOps rest with
                      | some tsEls => if tsThn == tsEls then some tsThn else none
                      | none => none
      | [] => none
  | other => checkStackOpType other ts
termination_by (sizeOf op, 0)

def checkPassAllBranches : List StackOp → List ValType → Option (List ValType)
  | [], ts => some ts
  | op :: rest, ts =>
      match checkPassAllOp op ts with
      | some ts' => checkPassAllBranches rest ts'
      | none => none
termination_by ops _ => (sizeOf ops, 0)

def checkPassAllIf (ops : List StackOp) (ts : List ValType) : Bool :=
  (checkPassAllBranches ops ts).isSome &&
  checkFlatSegsOK passAllSegOK (preprocessIfOps ops) ts
termination_by (sizeOf ops, 1)

end

private theorem checkPassAllOp_nonIf (op : StackOp) (ts : List ValType) (h : ∀ t e, op ≠ .ifOp t e) :
    checkPassAllOp op ts = checkStackOpType op ts := by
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

/-- Recursive soundness of `peepholePassAll` on arbitrary nested `.ifOp` trees. -/
theorem peepholePassAll_runOps_eq_of_checkPassAllIf :
    ∀ (ops : List StackOp) (ts : List ValType) (s : StackState),
      checkPassAllIf ops ts = true →
      StackMatchesTypes s.stack ts →
      runOps (peepholePassAll ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops = sz → ∀ ts s,
      checkPassAllIf ops ts = true → StackMatchesTypes s.stack ts →
      runOps (peepholePassAll ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz ts s hOK hMatch => by
      unfold checkPassAllIf at hOK
      simp only [Bool.and_eq_true, Option.isSome_iff_exists] at hOK
      obtain ⟨⟨tsOut, hBr⟩, hFlat⟩ := hOK
      unfold peepholePassAll
      have hFlatEq := lift_flat_sound_across_ifOp peepholePassAllFlat passAllSegOK
        peepholePassAllFlat_append_ifOp passAllSegOK_flat_sound
        (preprocessIfOps ops) ts s hFlat hMatch
      rw [hFlatEq, preprocessIfOps_eq_map]
      -- Now walk `ops` proving `runOps (ops.map preprocessOp) s = runOps ops s`.
      have hWalk : ∀ (l : List StackOp) (hLe : sizeOf l ≤ sizeOf ops) (tl tl' : List ValType) (sl : StackState),
          checkPassAllBranches l tl = some tl' →
          StackMatchesTypes sl.stack tl →
          runOps (l.map preprocessOp) sl = runOps l sl := by
        intro l
        induction l with
        | nil => intros; rfl
        | cons op rest ihr =>
            intro hLe tl tl' sl hB hM
            unfold checkPassAllBranches at hB
            cases hOp : checkPassAllOp op tl with
            | none => simp [hOp] at hB
            | some tl1 =>
                simp only [hOp] at hB
                have hRestLe : sizeOf rest ≤ sizeOf ops := by
                  have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
                  omega
                by_cases hIf : ∃ thn els, op = .ifOp thn els
                · rcases hIf with ⟨thn, els, rfl⟩
                  unfold checkPassAllOp at hOp
                  cases tl with
                  | nil => simp at hOp
                  | cons t0 tRest =>
                          cases hThnOK : checkPassAllIf thn tRest with
                          | false => simp [hThnOK] at hOp
                          | true =>
                              simp only [hThnOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                              cases hThnT : checkStackTypesIf thn tRest with
                              | none => simp [hThnT] at hOp
                              | some tsThn =>
                                  simp only [hThnT] at hOp
                                  have hThnLt : sizeOf thn < sz := by
                                    have : sizeOf thn < sizeOf (StackOp.ifOp thn els :: rest) := by simp_wf; omega
                                    omega
                                  cases hStk : sl.stack with
                                  | nil => simp [StackMatchesTypes, hStk] at hM
                                  | cons v0 sRest =>
                                      rw [hStk] at hM
                                      have hMrest : StackMatchesTypes sRest tRest := hM.2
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
                                                ih (sizeOf thn) hThnLt thn rfl tRest { sl with stack := sRest } hThnOK hMrest
                                              change (match runOps (peepholePassAll thn) { sl with stack := sRest } with
                                                | Except.error e => Except.error e | Except.ok s' => runOps (rest.map preprocessOp) s') = _
                                              rw [hThnEq]
                                              cases hRT : runOps thn { sl with stack := sRest } with
                                              | error e => rfl
                                              | ok s1 =>
                                                  have hTl1Eq : tl1 = tsThn := by
                                                    cases els with
                                                    | none =>
                                                        by_cases hE : (tsThn == tRest) = true
                                                        · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                        · simp [hE] at hOp
                                                    | some eOps =>
                                                        cases hEOK : checkPassAllIf eOps tRest with
                                                        | false => simp [hEOK] at hOp
                                                        | true =>
                                                            simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                            cases hET : checkStackTypesIf eOps tRest with
                                                            | none => simp [hET] at hOp
                                                            | some tsEls =>
                                                                simp only [hET] at hOp
                                                                by_cases hE : (tsThn == tsEls) = true
                                                                · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                                · simp [hE] at hOp
                                                  rw [hTl1Eq] at hB
                                                  have hM1 := checkStackTypesIf_preserves thn tRest tsThn
                                                    { sl with stack := sRest } s1 hMrest hThnT hRT
                                                  exact ihr hRestLe tsThn tl' s1 hB hM1
                                          | false =>
                                              cases els with
                                              | none =>
                                                  by_cases hE : (tsThn == tRest) = true
                                                  · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                    have hEqR : tsThn = tRest := beq_iff_eq.mp hE
                                                    rw [← hOp, hEqR] at hB
                                                    exact ihr hRestLe tRest tl' { sl with stack := sRest } hB hMrest
                                                  · simp [hE] at hOp
                                              | some eOps =>
                                                  cases hEOK : checkPassAllIf eOps tRest with
                                                  | false => simp [hEOK] at hOp
                                                  | true =>
                                                      simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                      cases hET : checkStackTypesIf eOps tRest with
                                                      | none => simp [hET] at hOp
                                                      | some tsEls =>
                                                          simp only [hET] at hOp
                                                          by_cases hE : (tsThn == tsEls) = true
                                                          · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                            have hEqE : tsThn = tsEls := beq_iff_eq.mp hE
                                                            have hElsLt : sizeOf eOps < sz := by
                                                              have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps) :: rest) := by simp_wf; omega
                                                              omega
                                                            have hElsEq : runOps (peepholePassAll eOps) { sl with stack := sRest } =
                                                                runOps eOps { sl with stack := sRest } :=
                                                              ih (sizeOf eOps) hElsLt eOps rfl tRest { sl with stack := sRest } hEOK hMrest
                                                            dsimp only [Option.map]
                                                            rw [hElsEq]
                                                            cases hRE : runOps eOps { sl with stack := sRest } with
                                                            | error e => rfl
                                                            | ok s1 =>
                                                                have hM1 := checkStackTypesIf_preserves eOps tRest tsEls
                                                                  { sl with stack := sRest } s1 hMrest hET hRE
                                                                rw [← hOp, hEqE] at hB
                                                                exact ihr hRestLe tsEls tl' s1 hB hM1
                                                          · simp [hE] at hOp
                · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
                  rw [checkPassAllOp_nonIf op tl hNotIf] at hOp
                  simp only [List.map_cons, preprocessOp_nonIf op hNotIf]
                  rw [Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf]
                  cases hStep : stepNonIf op sl with
                  | error e => rfl
                  | ok s1 =>
                      have hM1 := (checkStackOpType_sound op tl tl1 sl hM hOp).2.2.2.2 s1 hStep
                      exact ihr hRestLe tl1 tl' s1 hB hM1
      exact hWalk ops (Nat.le_refl _) ts tsOut s hBr hMatch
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

/-- One chain-fold step gate on a flat `noIfOp` segment. -/
private def chainStepSegOK (seg : List StackOp) (ts : List ValType) : Bool :=
  (checkStackTypes seg ts).isSome

private theorem chainStepSegOK_flat_sound (seg : List StackOp) (ts : List ValType) (s : StackState)
    (hNoIf : noIfOp seg) (hOK : chainStepSegOK seg ts = true) (hMatch : StackMatchesTypes s.stack ts) :
    runOps (applyPushAddPushSub (applyPushAddPushAdd seg)) s = runOps seg s := by
  unfold chainStepSegOK at hOK
  rw [Option.isSome_iff_exists] at hOK
  obtain ⟨t1, h1⟩ := hOK
  have hWT := (checkStackTypes_sound seg ts t1 s hMatch h1).1
  have h1Eq := applyPushAddPushAdd_runOps_eq seg hNoIf s hWT
  have hNoIf1 := applyPushAddPushAdd_preserves_noIfOp seg hNoIf
  have hWT1 := applyPushAddPushAdd_preserves_wellTypedRun seg hNoIf s hWT
  have h2Eq := applyPushAddPushSub_runOps_eq (applyPushAddPushAdd seg) hNoIf1 s hWT1
  exact h2Eq.trans h1Eq

/-- Recursive gate for `chainFoldFixpointFlat fuel ops` mirroring its exact iteration loop. -/
def checkChainFixpointIf : Nat → List StackOp → List ValType → Bool
  | 0, _, _ => true
  | k + 1, ops, ts =>
      let next := applyPushAddPushSub (applyPushAddPushAdd ops)
      if next.length = ops.length then true
      else checkFlatSegsOK chainStepSegOK ops ts && checkChainFixpointIf k next ts

private theorem chainFoldFixpointFlat_runOps_eq_of_check :
    ∀ (fuel : Nat) (ops : List StackOp) (ts : List ValType) (s : StackState),
      checkChainFixpointIf fuel ops ts = true →
      StackMatchesTypes s.stack ts →
      runOps (chainFoldFixpointFlat fuel ops) s = runOps ops s
  | 0, _, _, _, _, _ => by unfold chainFoldFixpointFlat; rfl
  | k + 1, ops, ts, s, hOK, hMatch => by
      unfold checkChainFixpointIf at hOK
      unfold chainFoldFixpointFlat
      dsimp only at hOK ⊢
      by_cases hLen : (applyPushAddPushSub (applyPushAddPushAdd ops)).length = ops.length
      · simp [hLen]
      · simp only [hLen, ↓reduceIte, Bool.and_eq_true] at hOK ⊢
        have hStep := lift_flat_sound_across_ifOp
          (fun l => applyPushAddPushSub (applyPushAddPushAdd l)) chainStepSegOK
          chainFoldStep_append_ifOp chainStepSegOK_flat_sound ops ts s hOK.1 hMatch
        have hRec := chainFoldFixpointFlat_runOps_eq_of_check k
          (applyPushAddPushSub (applyPushAddPushAdd ops)) ts s hOK.2 hMatch
        exact hRec.trans hStep

mutual

def checkChainFoldOp (op : StackOp) (ts : List ValType) : Option (List ValType) :=
  match op with
  | .ifOp thn els =>
      match ts with
      | _ :: rest =>
          if !checkChainFoldIf thn rest then none
          else
            match checkStackTypesIf thn rest with
            | none => none
            | some tsThn =>
                match els with
                | none => if tsThn == rest then some tsThn else none
                | some eOps =>
                    if !checkChainFoldIf eOps rest then none
                    else
                      match checkStackTypesIf eOps rest with
                      | some tsEls => if tsThn == tsEls then some tsThn else none
                      | none => none
      | [] => none
  | other => checkStackOpType other ts
termination_by (sizeOf op, 0)

def checkChainFoldBranches : List StackOp → List ValType → Option (List ValType)
  | [], ts => some ts
  | op :: rest, ts =>
      match checkChainFoldOp op ts with
      | some ts' => checkChainFoldBranches rest ts'
      | none => none
termination_by ops _ => (sizeOf ops, 0)

def checkChainFoldIf (ops : List StackOp) (ts : List ValType) : Bool :=
  (checkChainFoldBranches ops ts).isSome &&
  checkChainFixpointIf 64 (chainFoldListTRgo ops []) ts
termination_by (sizeOf ops, 1)

end

private theorem checkChainFoldOp_nonIf (op : StackOp) (ts : List ValType) (h : ∀ t e, op ≠ .ifOp t e) :
    checkChainFoldOp op ts = checkStackOpType op ts := by
  cases op with | ifOp t e => exact absurd rfl (h t e) | _ => unfold checkChainFoldOp; rfl

/-- Recursive soundness of `peepholeChainFold` on arbitrary nested `.ifOp` trees. -/
theorem peepholeChainFold_runOps_eq_of_checkChainFoldIf :
    ∀ (ops : List StackOp) (ts : List ValType) (s : StackState),
      checkChainFoldIf ops ts = true →
      StackMatchesTypes s.stack ts →
      runOps (peepholeChainFold ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops = sz → ∀ ts s,
      checkChainFoldIf ops ts = true → StackMatchesTypes s.stack ts →
      runOps (peepholeChainFold ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz ts s hOK hMatch => by
      unfold checkChainFoldIf at hOK
      simp only [Bool.and_eq_true, Option.isSome_iff_exists] at hOK
      obtain ⟨⟨tsOut, hBr⟩, hFix⟩ := hOK
      unfold peepholeChainFold
      rw [chainFoldFixpointFlat_runOps_eq_of_check 64 (chainFoldListTRgo ops []) ts s hFix hMatch]
      rw [chainFoldListTRgo_eq, List.reverse_nil, List.nil_append]
      have hWalk : ∀ (l : List StackOp) (hLe : sizeOf l ≤ sizeOf ops) (tl tl' : List ValType) (sl : StackState),
          checkChainFoldBranches l tl = some tl' →
          StackMatchesTypes sl.stack tl →
          runOps (l.map chainFoldOp) sl = runOps l sl := by
        intro l
        induction l with
        | nil => intros; rfl
        | cons op rest ihr =>
            intro hLe tl tl' sl hB hM
            unfold checkChainFoldBranches at hB
            cases hOp : checkChainFoldOp op tl with
            | none => simp [hOp] at hB
            | some tl1 =>
                simp only [hOp] at hB
                have hRestLe : sizeOf rest ≤ sizeOf ops := by
                  have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
                  omega
                by_cases hIf : ∃ thn els, op = .ifOp thn els
                · rcases hIf with ⟨thn, els, rfl⟩
                  unfold checkChainFoldOp at hOp
                  cases tl with
                  | nil => simp at hOp
                  | cons t0 tRest =>
                          cases hThnOK : checkChainFoldIf thn tRest with
                          | false => simp [hThnOK] at hOp
                          | true =>
                              simp only [hThnOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                              cases hThnT : checkStackTypesIf thn tRest with
                              | none => simp [hThnT] at hOp
                              | some tsThn =>
                                  simp only [hThnT] at hOp
                                  have hThnLt : sizeOf thn < sz := by
                                    have : sizeOf thn < sizeOf (StackOp.ifOp thn els :: rest) := by simp_wf; omega
                                    omega
                                  cases hStk : sl.stack with
                                  | nil => simp [StackMatchesTypes, hStk] at hM
                                  | cons v0 sRest =>
                                      rw [hStk] at hM
                                      have hMrest : StackMatchesTypes sRest tRest := hM.2
                                      simp only [List.map_cons, chainFoldOp_ifOp]
                                      rw [runOps_cons_ifOp_eq, runOps_cons_ifOp_eq]
                                      simp only [StackState.pop?, hStk]
                                      cases asBool? v0 with
                                      | none => rfl
                                      | some b =>
                                          cases b with
                                          | true =>
                                              have hThnEq := ih (sizeOf thn) hThnLt thn rfl tRest { sl with stack := sRest } hThnOK hMrest
                                              change (match runOps (peepholeChainFold thn) { sl with stack := sRest } with
                                                | Except.error e => Except.error e | Except.ok s' => runOps (rest.map chainFoldOp) s') = _
                                              rw [hThnEq]
                                              cases hRT : runOps thn { sl with stack := sRest } with
                                              | error e => rfl
                                              | ok s1 =>
                                                  have hTl1Eq : tl1 = tsThn := by
                                                    cases els with
                                                    | none =>
                                                        by_cases hE : (tsThn == tRest) = true
                                                        · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                        · simp [hE] at hOp
                                                    | some eOps =>
                                                        cases hEOK : checkChainFoldIf eOps tRest with
                                                        | false => simp [hEOK] at hOp
                                                        | true =>
                                                            simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                            cases hET : checkStackTypesIf eOps tRest with
                                                            | none => simp [hET] at hOp
                                                            | some tsEls =>
                                                                simp only [hET] at hOp
                                                                by_cases hE : (tsThn == tsEls) = true
                                                                · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                                · simp [hE] at hOp
                                                  rw [hTl1Eq] at hB
                                                  have hM1 := checkStackTypesIf_preserves thn tRest tsThn
                                                    { sl with stack := sRest } s1 hMrest hThnT hRT
                                                  exact ihr hRestLe tsThn tl' s1 hB hM1
                                          | false =>
                                              cases els with
                                              | none =>
                                                  by_cases hE : (tsThn == tRest) = true
                                                  · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                    have hEqR : tsThn = tRest := beq_iff_eq.mp hE
                                                    rw [← hOp, hEqR] at hB
                                                    exact ihr hRestLe tRest tl' { sl with stack := sRest } hB hMrest
                                                  · simp [hE] at hOp
                                              | some eOps =>
                                                  cases hEOK : checkChainFoldIf eOps tRest with
                                                  | false => simp [hEOK] at hOp
                                                  | true =>
                                                      simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                      cases hET : checkStackTypesIf eOps tRest with
                                                      | none => simp [hET] at hOp
                                                      | some tsEls =>
                                                          simp only [hET] at hOp
                                                          by_cases hE : (tsThn == tsEls) = true
                                                          · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                            have hEqE : tsThn = tsEls := beq_iff_eq.mp hE
                                                            have hElsLt : sizeOf eOps < sz := by
                                                              have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps) :: rest) := by simp_wf; omega
                                                              omega
                                                            have hElsEq := ih (sizeOf eOps) hElsLt eOps rfl tRest { sl with stack := sRest } hEOK hMrest
                                                            dsimp only [Option.map]
                                                            rw [hElsEq]
                                                            cases hRE : runOps eOps { sl with stack := sRest } with
                                                            | error e => rfl
                                                            | ok s1 =>
                                                                have hM1 := checkStackTypesIf_preserves eOps tRest tsEls
                                                                  { sl with stack := sRest } s1 hMrest hET hRE
                                                                rw [← hOp, hEqE] at hB
                                                                exact ihr hRestLe tsEls tl' s1 hB hM1
                                                          · simp [hE] at hOp
                · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
                  rw [checkChainFoldOp_nonIf op tl hNotIf] at hOp
                  simp only [List.map_cons, chainFoldOp_nonIf op hNotIf]
                  rw [Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf]
                  cases hStep : stepNonIf op sl with
                  | error e => rfl
                  | ok s1 =>
                      have hM1 := (checkStackOpType_sound op tl tl1 sl hM hOp).2.2.2.2 s1 hStep
                      exact ihr hRestLe tl1 tl' s1 hB hM1
      exact hWalk ops (Nat.le_refl _) ts tsOut s hBr hMatch
  exact hInd (sizeOf ops) ops rfl

/-- Segment gate for `rollPickFixpointFlat 64` on a flat `noIfOp` segment. -/
private def rollPickSegOK (seg : List StackOp) (ts : List ValType) : Bool :=
  (checkStackTypes seg ts).isSome

private theorem rollPickSegOK_flat_sound (seg : List StackOp) (ts : List ValType) (s : StackState)
    (hNoIf : noIfOp seg) (hOK : rollPickSegOK seg ts = true) (hMatch : StackMatchesTypes s.stack ts) :
    runOps (rollPickFixpointFlat 64 seg) s = runOps seg s := by
  unfold rollPickSegOK at hOK
  rw [Option.isSome_iff_exists] at hOK
  obtain ⟨t1, h1⟩ := hOK
  have hRP := (checkStackTypes_sound seg ts t1 s hMatch h1).2.2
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

def checkRollPickOp (op : StackOp) (ts : List ValType) : Option (List ValType) :=
  match op with
  | .ifOp thn els =>
      match ts with
      | _ :: rest =>
          if !checkRollPickIf thn rest then none
          else
            match checkStackTypesIf thn rest with
            | none => none
            | some tsThn =>
                match els with
                | none => if tsThn == rest then some tsThn else none
                | some eOps =>
                    if !checkRollPickIf eOps rest then none
                    else
                      match checkStackTypesIf eOps rest with
                      | some tsEls => if tsThn == tsEls then some tsThn else none
                      | none => none
      | [] => none
  | other => checkStackOpType other ts
termination_by (sizeOf op, 0)

def checkRollPickBranches : List StackOp → List ValType → Option (List ValType)
  | [], ts => some ts
  | op :: rest, ts =>
      match checkRollPickOp op ts with
      | some ts' => checkRollPickBranches rest ts'
      | none => none
termination_by ops _ => (sizeOf ops, 0)

def checkRollPickIf (ops : List StackOp) (ts : List ValType) : Bool :=
  (checkRollPickBranches ops ts).isSome &&
  checkFlatSegsOK rollPickSegOK (rollPickListTRgo ops []) ts
termination_by (sizeOf ops, 1)

end

private theorem checkRollPickOp_nonIf (op : StackOp) (ts : List ValType) (h : ∀ t e, op ≠ .ifOp t e) :
    checkRollPickOp op ts = checkStackOpType op ts := by
  cases op with | ifOp t e => exact absurd rfl (h t e) | _ => unfold checkRollPickOp; rfl

/-- Recursive soundness of `peepholeRollPickFold` on arbitrary nested `.ifOp` trees. -/
theorem peepholeRollPickFold_runOps_eq_of_checkRollPickIf :
    ∀ (ops : List StackOp) (ts : List ValType) (s : StackState),
      checkRollPickIf ops ts = true →
      StackMatchesTypes s.stack ts →
      runOps (peepholeRollPickFold ops) s = runOps ops s := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops = sz → ∀ ts s,
      checkRollPickIf ops ts = true → StackMatchesTypes s.stack ts →
      runOps (peepholeRollPickFold ops) s = runOps ops s :=
    nat_strong_ind fun sz ih ops hSz ts s hOK hMatch => by
      unfold checkRollPickIf at hOK
      simp only [Bool.and_eq_true, Option.isSome_iff_exists] at hOK
      obtain ⟨⟨tsOut, hBr⟩, hFlat⟩ := hOK
      unfold peepholeRollPickFold
      rw [lift_flat_sound_across_ifOp (rollPickFixpointFlat 64) rollPickSegOK
        (rollPickFixpointFlat_append_ifOp 64) rollPickSegOK_flat_sound
        (rollPickListTRgo ops []) ts s hFlat hMatch]
      rw [rollPickListTRgo_eq, List.reverse_nil, List.nil_append]
      have hWalk : ∀ (l : List StackOp) (hLe : sizeOf l ≤ sizeOf ops) (tl tl' : List ValType) (sl : StackState),
          checkRollPickBranches l tl = some tl' →
          StackMatchesTypes sl.stack tl →
          runOps (l.map rollPickOp) sl = runOps l sl := by
        intro l
        induction l with
        | nil => intros; rfl
        | cons op rest ihr =>
            intro hLe tl tl' sl hB hM
            unfold checkRollPickBranches at hB
            cases hOp : checkRollPickOp op tl with
            | none => simp [hOp] at hB
            | some tl1 =>
                simp only [hOp] at hB
                have hRestLe : sizeOf rest ≤ sizeOf ops := by
                  have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
                  omega
                by_cases hIf : ∃ thn els, op = .ifOp thn els
                · rcases hIf with ⟨thn, els, rfl⟩
                  unfold checkRollPickOp at hOp
                  cases tl with
                  | nil => simp at hOp
                  | cons t0 tRest =>
                          cases hThnOK : checkRollPickIf thn tRest with
                          | false => simp [hThnOK] at hOp
                          | true =>
                              simp only [hThnOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                              cases hThnT : checkStackTypesIf thn tRest with
                              | none => simp [hThnT] at hOp
                              | some tsThn =>
                                  simp only [hThnT] at hOp
                                  have hThnLt : sizeOf thn < sz := by
                                    have : sizeOf thn < sizeOf (StackOp.ifOp thn els :: rest) := by simp_wf; omega
                                    omega
                                  cases hStk : sl.stack with
                                  | nil => simp [StackMatchesTypes, hStk] at hM
                                  | cons v0 sRest =>
                                      rw [hStk] at hM
                                      have hMrest : StackMatchesTypes sRest tRest := hM.2
                                      simp only [List.map_cons, rollPickOp_ifOp]
                                      rw [runOps_cons_ifOp_eq, runOps_cons_ifOp_eq]
                                      simp only [StackState.pop?, hStk]
                                      cases asBool? v0 with
                                      | none => rfl
                                      | some b =>
                                          cases b with
                                          | true =>
                                              have hThnEq := ih (sizeOf thn) hThnLt thn rfl tRest { sl with stack := sRest } hThnOK hMrest
                                              change (match runOps (peepholeRollPickFold thn) { sl with stack := sRest } with
                                                | Except.error e => Except.error e | Except.ok s' => runOps (rest.map rollPickOp) s') = _
                                              rw [hThnEq]
                                              cases hRT : runOps thn { sl with stack := sRest } with
                                              | error e => rfl
                                              | ok s1 =>
                                                  have hTl1Eq : tl1 = tsThn := by
                                                    cases els with
                                                    | none =>
                                                        by_cases hE : (tsThn == tRest) = true
                                                        · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                        · simp [hE] at hOp
                                                    | some eOps =>
                                                        cases hEOK : checkRollPickIf eOps tRest with
                                                        | false => simp [hEOK] at hOp
                                                        | true =>
                                                            simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                            cases hET : checkStackTypesIf eOps tRest with
                                                            | none => simp [hET] at hOp
                                                            | some tsEls =>
                                                                simp only [hET] at hOp
                                                                by_cases hE : (tsThn == tsEls) = true
                                                                · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp; exact hOp.symm
                                                                · simp [hE] at hOp
                                                  rw [hTl1Eq] at hB
                                                  have hM1 := checkStackTypesIf_preserves thn tRest tsThn
                                                    { sl with stack := sRest } s1 hMrest hThnT hRT
                                                  exact ihr hRestLe tsThn tl' s1 hB hM1
                                          | false =>
                                              cases els with
                                              | none =>
                                                  by_cases hE : (tsThn == tRest) = true
                                                  · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                    have hEqR : tsThn = tRest := beq_iff_eq.mp hE
                                                    rw [← hOp, hEqR] at hB
                                                    exact ihr hRestLe tRest tl' { sl with stack := sRest } hB hMrest
                                                  · simp [hE] at hOp
                                              | some eOps =>
                                                  cases hEOK : checkRollPickIf eOps tRest with
                                                  | false => simp [hEOK] at hOp
                                                  | true =>
                                                      simp only [hEOK, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOp
                                                      cases hET : checkStackTypesIf eOps tRest with
                                                      | none => simp [hET] at hOp
                                                      | some tsEls =>
                                                          simp only [hET] at hOp
                                                          by_cases hE : (tsThn == tsEls) = true
                                                          · simp only [hE, ↓reduceIte, Option.some.injEq] at hOp
                                                            have hEqE : tsThn = tsEls := beq_iff_eq.mp hE
                                                            have hElsLt : sizeOf eOps < sz := by
                                                              have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps) :: rest) := by simp_wf; omega
                                                              omega
                                                            have hElsEq := ih (sizeOf eOps) hElsLt eOps rfl tRest { sl with stack := sRest } hEOK hMrest
                                                            dsimp only [Option.map]
                                                            rw [hElsEq]
                                                            cases hRE : runOps eOps { sl with stack := sRest } with
                                                            | error e => rfl
                                                            | ok s1 =>
                                                                have hM1 := checkStackTypesIf_preserves eOps tRest tsEls
                                                                  { sl with stack := sRest } s1 hMrest hET hRE
                                                                rw [← hOp, hEqE] at hB
                                                                exact ihr hRestLe tsEls tl' s1 hB hM1
                                                          · simp [hE] at hOp
                · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
                  rw [checkRollPickOp_nonIf op tl hNotIf] at hOp
                  simp only [List.map_cons, rollPickOp_nonIf op hNotIf]
                  rw [Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf, Stack.Eval.runOps_cons_nonIf_eq op _ sl hNotIf]
                  cases hStep : stepNonIf op sl with
                  | error e => rfl
                  | ok s1 =>
                      have hM1 := (checkStackOpType_sound op tl tl1 sl hM hOp).2.2.2.2 s1 hStep
                      exact ihr hRestLe tl1 tl' s1 hB hM1
      exact hWalk ops (Nat.le_refl _) ts tsOut s hBr hMatch
  exact hInd (sizeOf ops) ops rfl

/-! ## Headline Recursive Peephole Gate & Theorem (`peepholeIfTypesOK`) -/

/-- Decidable static gate certifying the full 4-phase peephole pipeline across
arbitrary nested `.ifOp` trees starting from abstract stack types `ts`. -/
def peepholeIfTypesOK (ops : List StackOp) (ts : List ValType) : Bool :=
  let stagePass := peepholePassAll ops
  let stagePost := peepholePostFold stagePass
  let stageChain := peepholeChainFold stagePost
  let stageRoll := peepholeRollPickFold stageChain
  (stackOpsEqIf stagePass ops || checkPassAllIf ops ts) &&
  (stackOpsEqIf stageChain stagePost || checkChainFoldIf stagePost ts) &&
  (stackOpsEqIf stageRoll stageChain || checkRollPickIf stageChain ts)

/-- **Universal recursive peephole soundness theorem (`peepholeMethodOps_runOps_eq_of_ifTypesOK`).**

Whenever `peepholeIfTypesOK ops ts = true`, the full 4-phase peephole pipeline
(`peepholeRollPickFold ∘ peepholeChainFold ∘ peepholePostFold ∘ peepholePassAll`)
preserves `runOps` identically on EVERY symbolic `StackState` `s` matching `ts`,
for arbitrary nested `.ifOp` trees. -/
theorem peepholeMethodOps_runOps_eq_of_ifTypesOK
    (ops : List StackOp) (ts : List ValType) (s : StackState)
    (hMatch : StackMatchesTypes s.stack ts)
    (hOK : peepholeIfTypesOK ops ts = true) :
    runOps
      (peepholeRollPickFold
        (peepholeChainFold
          (peepholePostFold (peepholePassAll ops))))
      s = runOps ops s := by
  unfold peepholeIfTypesOK at hOK
  simp only [Bool.and_eq_true, Bool.or_eq_true] at hOK
  obtain ⟨⟨hPass, hChain⟩, hRoll⟩ := hOK
  have h1 : runOps (peepholePassAll ops) s = runOps ops s := by
    rcases hPass with hEq | hChk
    · rw [stackOpsEqIf_sound _ _ hEq]
    · exact peepholePassAll_runOps_eq_of_checkPassAllIf ops ts s hChk hMatch
  have h2 : runOps (peepholePostFold (peepholePassAll ops)) s = runOps (peepholePassAll ops) s :=
    peepholePostFold_runOps_eq_any _ s
  have h3 : runOps (peepholeChainFold (peepholePostFold (peepholePassAll ops))) s =
      runOps (peepholePostFold (peepholePassAll ops)) s := by
    rcases hChain with hEq | hChk
    · rw [stackOpsEqIf_sound _ _ hEq]
    · exact peepholeChainFold_runOps_eq_of_checkChainFoldIf _ ts s hChk hMatch
  have h4 : runOps (peepholeRollPickFold (peepholeChainFold (peepholePostFold (peepholePassAll ops)))) s =
      runOps (peepholeChainFold (peepholePostFold (peepholePassAll ops))) s := by
    rcases hRoll with hEq | hChk
    · rw [stackOpsEqIf_sound _ _ hEq]
    · exact peepholeRollPickFold_runOps_eq_of_checkRollPickIf _ ts s hChk hMatch
  exact h4.trans (h3.trans (h2.trans h1))

end CompSim
end RunarVerification.Stack
