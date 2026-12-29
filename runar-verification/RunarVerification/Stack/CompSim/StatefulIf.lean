import RunarVerification.Stack.CompSim.StatefulHelpers
import RunarVerification.Stack.CompSim.ControlFlow

/-!
# Compositional Simulation — Stateful `ifVal` Reconciliation (`StatefulIf`)

Modular Wave 4a extension for stateful `ifVal` control flow over the 5-tag
stateful invariant `SStateInv` (`STag`: `.bind | .param | .prop | .codePart | .dead`),
covering all 5 reconciliation paths of `Lower.lowerValueP (.ifVal ...)`:

1. `shadowRebind` (empty-else single-slot rebind for both `.bind` and `.prop`)
2. `results = []`, `els = _ :: _` (value-producing and statement-only `if/else`)
3. `results = []`, `els = []`, `ifWithoutElseMultiResults` (`ifWithoutElseCopyPad` + `adoptDeclaredResults`)
4. `results = []`, `els = []`, `ifWithoutElseCopy` (single-slot copy + `reconcileRoll` cleanup)
5. `results = []`, `els = []`, `none` (statement-only `if` without `else`)
6. `results = r0 :: rs` (`trimArmToDepth` + `padArm` + `restoreInheritedLayout` + `adoptDeclaredResults`)

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Lower (StackMap)

instance : LawfulBEq STag where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | exact absurd h (by decide)
  rfl {a} := by cases a <;> rfl

/-! ## 1. `structureFlatIfs` & `noFlatIfTokens` Lemmas for `ifVal` Reconciliation Ops -/

theorem structureFlatIfsAux_isEmpty_eq :
    ∀ (fuel : Nat) (ops out : List StackOp),
      structureFlatIfsAux fuel ops false = some (out, []) →
      ops.isEmpty = out.isEmpty
  | 0, _, _, h => by simp [structureFlatIfsAux] at h
  | _ + 1, [], _, h => by
      simp only [structureFlatIfsAux, Option.some.injEq, Prod.mk.injEq] at h
      rw [← h.1]
  | fuel + 1, .opcode code :: rest, out, h => by
      unfold structureFlatIfsAux at h
      split at h
      · simp at h
      · split at h
        · simp at h
        · split at h
          · cases h1 : structureFlatIfsAux fuel rest true with
            | none => simp [h1] at h
            | some p1 =>
                rcases p1 with ⟨thn, r1⟩
                cases r1 with
                | nil => simp [h1] at h
                | cons op1 r1' =>
                    cases op1 with
                    | opcode c1 =>
                        simp only [h1] at h
                        by_cases hEnd : c1 = "OP_ENDIF"
                        · subst hEnd
                          cases h2 : structureFlatIfsAux fuel r1' false with
                          | none => simp [h2] at h
                          | some p2 =>
                              rcases p2 with ⟨more, rem⟩
                              simp only [h2, Option.some.injEq, Prod.mk.injEq] at h
                              rw [← h.1]; rfl
                        · by_cases hEls : c1 = "OP_ELSE"
                          · subst hEls
                            cases h2 : structureFlatIfsAux fuel r1' true with
                            | none => simp [h2] at h
                            | some p2 =>
                                rcases p2 with ⟨els, r2⟩
                                cases r2 with
                                | nil => simp [h2] at h
                                | cons op2 r2' =>
                                    cases op2 with
                                    | opcode c2 =>
                                        by_cases hEnd2 : c2 = "OP_ENDIF"
                                        · subst hEnd2
                                          simp only [h2] at h
                                          split at h
                                          · simp at h
                                          · cases h3 : structureFlatIfsAux fuel r2' false with
                                            | none => simp [h3] at h
                                            | some p3 =>
                                                rcases p3 with ⟨more, rem⟩
                                                simp only [h3, Option.some.injEq, Prod.mk.injEq] at h
                                                rw [← h.1]; rfl
                                        · simp [h2, hEnd2] at h
                                    | _ => simp [h2] at h
                          · simp [hEnd, hEls] at h
                    | _ => simp [h1] at h
          · cases h1 : structureFlatIfsAux fuel rest false with
            | none => simp [h1] at h
            | some p1 =>
                rcases p1 with ⟨more, rem⟩
                simp only [h1, Option.some.injEq, Prod.mk.injEq] at h
                rw [← h.1]; rfl
  | fuel + 1, .ifOp t none :: rest, out, h => by
      unfold structureFlatIfsAux at h
      cases h1 : structureFlatIfsAux fuel t false with
      | none => simp [h1] at h
      | some p1 =>
          rcases p1 with ⟨t', rt⟩
          cases rt with
          | cons _ _ => simp [h1] at h
          | nil =>
              cases h2 : structureFlatIfsAux fuel rest false with
              | none => simp [h1, h2] at h
              | some p2 =>
                  rcases p2 with ⟨more, rem⟩
                  simp only [h1, h2, Option.some.injEq, Prod.mk.injEq] at h
                  rw [← h.1]; rfl
  | fuel + 1, .ifOp t (some e) :: rest, out, h => by
      unfold structureFlatIfsAux at h
      cases h1 : structureFlatIfsAux fuel t false with
      | none => simp [h1] at h
      | some p1 =>
          rcases p1 with ⟨t', rt⟩
          cases rt with
          | cons _ _ => simp [h1] at h
          | nil =>
              cases h2 : structureFlatIfsAux fuel e false with
              | none => simp [h1, h2] at h
              | some p2 =>
                  rcases p2 with ⟨e', re⟩
                  cases re with
                  | cons _ _ => simp [h1, h2] at h
                  | nil =>
                      cases h3 : structureFlatIfsAux fuel rest false with
                      | none => simp [h1, h2, h3] at h
                      | some p3 =>
                          rcases p3 with ⟨more, rem⟩
                          simp only [h1, h2, h3] at h
                          split at h
                          · simp at h
                          · simp only [Option.some.injEq, Prod.mk.injEq] at h
                            rw [← h.1]; rfl
  | fuel + 1, .push _ :: rest, out, h
  | fuel + 1, .dup :: rest, out, h
  | fuel + 1, .swap :: rest, out, h
  | fuel + 1, .roll _ :: rest, out, h
  | fuel + 1, .pick _ :: rest, out, h
  | fuel + 1, .pickStruct _ :: rest, out, h
  | fuel + 1, .drop :: rest, out, h
  | fuel + 1, .nip :: rest, out, h
  | fuel + 1, .over :: rest, out, h
  | fuel + 1, .rot :: rest, out, h
  | fuel + 1, .tuck :: rest, out, h
  | fuel + 1, .placeholder _ _ :: rest, out, h
  | fuel + 1, .pushCodesepIndex :: rest, out, h
  | fuel + 1, .rawBytes _ :: rest, out, h => by
      unfold structureFlatIfsAux at h
      cases h1 : structureFlatIfsAux fuel rest false with
      | none => simp [h1] at h
      | some p1 =>
          rcases p1 with ⟨more, rem⟩
          simp only [h1, Option.some.injEq, Prod.mk.injEq] at h
          rw [← h.1]; rfl

theorem structureFlatIfs_ifOp_some {thn els thnS elsS : List StackOp}
    (hT : structureFlatIfs thn = some thnS)
    (hE : structureFlatIfs els = some elsS) :
    structureFlatIfs [.ifOp thn (some els)] = some [.ifOp thnS (some elsS)] := by
  unfold structureFlatIfs at hT hE ⊢
  cases hTA : structureFlatIfsAux (stackOpsNodeCount thn + 1) thn false with
  | none => simp [hTA] at hT
  | some pT =>
      rcases pT with ⟨t1, rt⟩
      cases rt with
      | cons _ _ => simp [hTA] at hT
      | nil =>
          simp only [hTA, Option.some.injEq] at hT; subst hT
          cases hEA : structureFlatIfsAux (stackOpsNodeCount els + 1) els false with
          | none => simp [hEA] at hE
          | some pE =>
              rcases pE with ⟨e1, re⟩
              cases re with
              | cons _ _ => simp [hEA] at hE
              | nil =>
                  simp only [hEA, Option.some.injEq] at hE; subst hE
                  have hEmptyEq : els.isEmpty = e1.isEmpty :=
                    structureFlatIfsAux_isEmpty_eq _ els e1 hEA
                  have hCnt : stackOpsNodeCount [.ifOp thn (some els)] + 1 =
                      (1 + stackOpsNodeCount thn + stackOpsNodeCount els) + 1 := by
                    simp [stackOpsNodeCount]
                  rw [hCnt]
                  unfold structureFlatIfsAux
                  rw [structureFlatIfsAux_mono _ _ thn false (t1, []) (by omega) hTA]
                  rw [structureFlatIfsAux_mono _ _ els false (e1, []) (by omega) hEA]
                  have hNil : structureFlatIfsAux (1 + stackOpsNodeCount thn + stackOpsNodeCount els) [] false = some ([], []) := by
                    cases hN : 1 + stackOpsNodeCount thn + stackOpsNodeCount els with
                    | zero => omega
                    | succ _ => rfl
                  simp [hNil, hEmptyEq]

theorem structureFlatIfs_ifOp_none {thn thnS : List StackOp}
    (hT : structureFlatIfs thn = some thnS) :
    structureFlatIfs [.ifOp thn none] = some [.ifOp thnS none] := by
  unfold structureFlatIfs at hT ⊢
  cases hTA : structureFlatIfsAux (stackOpsNodeCount thn + 1) thn false with
  | none => simp [hTA] at hT
  | some pT =>
      rcases pT with ⟨t1, rt⟩
      cases rt with
      | cons _ _ => simp [hTA] at hT
      | nil =>
          simp only [hTA, Option.some.injEq] at hT; subst hT
          have hCnt : stackOpsNodeCount [.ifOp thn none] + 1 = (1 + stackOpsNodeCount thn) + 1 := by
            simp [stackOpsNodeCount]
          rw [hCnt]
          unfold structureFlatIfsAux
          rw [structureFlatIfsAux_mono _ _ thn false (t1, []) (by omega) hTA]
          have hNil : structureFlatIfsAux (1 + stackOpsNodeCount thn) [] false = some ([], []) := by
            cases hN : 1 + stackOpsNodeCount thn with
            | zero => omega
            | succ _ => rfl
          simp [hNil]

theorem noFlatIfTokens_dropSlotAtDepth (sm : StackMap) (d : Nat) :
    noFlatIfTokens (Lower.dropSlotAtDepth sm d).1 = true := by
  unfold Lower.dropSlotAtDepth
  dsimp only
  cases d with
  | zero => simp [noFlatIfTokens]
  | succ d1 =>
      cases d1 with
      | zero => simp [noFlatIfTokens]
      | succ d2 =>
          cases d2 with
          | zero => simp [noFlatIfTokens]
          | succ _ => simp [noFlatIfTokens]

theorem noFlatIfTokens_removeConsumedAtDepths_go :
    ∀ (ds : List Nat) (sm : StackMap),
      noFlatIfTokens (Lower.removeConsumedAtDepths.go sm ds).1 = true
  | [], _ => by simp [Lower.removeConsumedAtDepths.go, noFlatIfTokens]
  | d :: ds, sm => by
      have ih := noFlatIfTokens_removeConsumedAtDepths_go ds (sm.removeAtDepth d)
      unfold Lower.removeConsumedAtDepths.go
      dsimp only
      rw [noFlatIfTokens_append, ih]
      cases d with
      | zero => simp [noFlatIfTokens]
      | succ d1 =>
          cases d1 with
          | zero => simp [noFlatIfTokens]
          | succ d2 =>
              cases d2 with
              | zero => simp [noFlatIfTokens]
              | succ _ => simp [noFlatIfTokens]

theorem noFlatIfTokens_removeConsumedAtDepths (sm : StackMap) (names : List String) :
    noFlatIfTokens (Lower.removeConsumedAtDepths sm names).1 = true :=
  noFlatIfTokens_removeConsumedAtDepths_go _ sm

theorem noFlatIfTokens_trimArmToDepth (k target : Nat) :
    ∀ (fuel : Nat) (sm : StackMap),
      noFlatIfTokens (Lower.trimArmToDepth k target fuel sm).1 = true
  | 0, _ => by simp [Lower.trimArmToDepth, noFlatIfTokens]
  | fuel + 1, sm => by
      unfold Lower.trimArmToDepth
      by_cases hGt : sm.length > target
      · simp only [hGt, ↓reduceIte]
        rw [noFlatIfTokens_append, noFlatIfTokens_dropSlotAtDepth,
            noFlatIfTokens_trimArmToDepth k target fuel _]
        rfl
      · simp only [hGt, ↓reduceIte, noFlatIfTokens]

theorem noFlatIfTokens_padArm (padsBelow padsOnTop : Bool) :
    ∀ (n : Nat) (sm : StackMap),
      noFlatIfTokens (Lower.padArm padsBelow padsOnTop n sm).1 = true
  | 0, _ => by simp [Lower.padArm, noFlatIfTokens]
  | n + 1, sm => by
      unfold Lower.padArm
      dsimp only
      simp only [noFlatIfTokens, noFlatIfTokens_append, noFlatIfTokens_padArm padsBelow padsOnTop n _]
      by_cases hTop : (padsOnTop || !padsBelow) = true
      · simp [hTop, noFlatIfTokens]
      · simp only [hTop, Bool.false_eq_true, ↓reduceIte]
        cases sm.pushAnon with
        | nil => simp [noFlatIfTokens]
        | cons a r => cases r <;> simp [noFlatIfTokens]

theorem noFlatIfTokens_restoreRollsGo (target : List Nat) :
    ∀ (is : List Nat) (order : List Nat) (ops : List StackOp) (sm : StackMap),
      noFlatIfTokens ops = true →
      noFlatIfTokens (Lower.restoreRollsGo target is (order, ops, sm)).2.1 = true
  | [], _, _, _, hOps => hOps
  | i :: is, order, ops, sm, hOps => by
      unfold Lower.restoreRollsGo
      dsimp only
      cases hTi : target[i]? with
      | none =>
          simp only []
          exact noFlatIfTokens_restoreRollsGo target is order ops sm hOps
      | some slot =>
          simp only []
          cases hIdx : order.findIdx? (· == slot) with
          | none =>
              simp only []
              exact noFlatIfTokens_restoreRollsGo target is order ops sm hOps
          | some d =>
              cases d with
              | zero =>
                  simp only []
                  exact noFlatIfTokens_restoreRollsGo target is order ops sm hOps
              | succ d' =>
                  simp only []
                  exact noFlatIfTokens_restoreRollsGo target is _ _ _ (by
                    rw [noFlatIfTokens_append, hOps]; simp [noFlatIfTokens])

theorem noFlatIfTokens_restoreInheritedLayout (parentMap : StackMap) (stillHeld : List String)
    (armSm : StackMap) :
    noFlatIfTokens (Lower.restoreInheritedLayout parentMap stillHeld armSm).1 = true := by
  unfold Lower.restoreInheritedLayout
  dsimp only
  split
  · simp [noFlatIfTokens]
  · split
    · simp [noFlatIfTokens]
    · split
      · simp [noFlatIfTokens]
      · split
        · simp [noFlatIfTokens]
        · exact noFlatIfTokens_restoreRollsGo _ _ _ [] armSm (by simp [noFlatIfTokens])

private theorem noFlatIfTokens_sinkResultBlock_fold (w : Nat) :
    ∀ (xs : List Nat) (ops0 : List StackOp) (m0 : StackMap),
      noFlatIfTokens ops0 = true →
      noFlatIfTokens (xs.foldl (init := (ops0, m0)) fun (ops, m) _ =>
        (ops ++ Lower.reconcileRoll (w - 1), m.liftFromDepth (w - 1))).1 = true
  | [], _, _, hOps => hOps
  | _ :: xs, ops0, m0, hOps => by
      simp only [List.foldl_cons]
      exact noFlatIfTokens_sinkResultBlock_fold w xs _ _ (by
        rw [noFlatIfTokens_append, hOps, noFlatIfTokens_reconcileRoll]; rfl)

theorem noFlatIfTokens_sinkResultBlock (n sinkBelow : Nat) (sm : StackMap) :
    noFlatIfTokens (Lower.sinkResultBlock n sinkBelow sm).1 = true := by
  unfold Lower.sinkResultBlock
  dsimp only
  by_cases hZ : (sinkBelow == 0) = true
  · simp [hZ, noFlatIfTokens]
  · simp only [hZ, Bool.false_eq_true, ↓reduceIte]
    exact noFlatIfTokens_sinkResultBlock_fold (n + sinkBelow) _ [] sm (by simp [noFlatIfTokens])

theorem noFlatIfTokens_applyAlignDepths :
    ∀ (ds : List Nat) (sm : StackMap),
      noFlatIfTokens (Lower.applyAlignDepths ds sm).1 = true
  | [], _ => by simp [Lower.applyAlignDepths, noFlatIfTokens]
  | d :: ds, sm => by
      unfold Lower.applyAlignDepths
      dsimp only
      rw [noFlatIfTokens_append, noFlatIfTokens_reconcileRoll,
          noFlatIfTokens_applyAlignDepths ds (sm.liftFromDepth d)]
      rfl

theorem noFlatIfTokens_reconcileAndAlignArm (parent : StackMap) (order : List String)
    (arm : StackMap) (drops : List String) :
    noFlatIfTokens (Lower.reconcileAndAlignArm parent order arm drops).1 = true := by
  unfold Lower.reconcileAndAlignArm Lower.alignInheritedLayout
  dsimp only
  rw [noFlatIfTokens_append, noFlatIfTokens_removeConsumedAtDepths,
      noFlatIfTokens_applyAlignDepths]
  rfl

private theorem noFlatIfTokens_adoptPhase1_fold (n : Nat) :
    ∀ (names : List String) (ops0 : List StackOp) (m0 : StackMap) (sink0 : Nat),
      noFlatIfTokens ops0 = true →
      noFlatIfTokens (names.foldl (init := (ops0, m0, sink0)) fun (ops, m, sink) name =>
        match m.findFrom? n name with
        | some d => (ops ++ Lower.reconcileRoll d ++ [.drop], m.removeAtDepth d, if d - n < sink then sink - 1 else d - n)
        | none   => (ops, m, sink)).1 = true
  | [], _, _, _, hOps => hOps
  | nm :: nms, ops0, m0, sink0, hOps => by
      simp only [List.foldl_cons]
      cases m0.findFrom? n nm with
      | none => exact noFlatIfTokens_adoptPhase1_fold n nms ops0 m0 sink0 hOps
      | some d =>
          exact noFlatIfTokens_adoptPhase1_fold n nms _ _ _ (by
            rw [noFlatIfTokens_append, noFlatIfTokens_append, hOps, noFlatIfTokens_reconcileRoll]
            simp [noFlatIfTokens])

theorem noFlatIfTokens_adoptDeclaredResults (smParent : StackMap) (results : List String) :
    noFlatIfTokens (Lower.adoptDeclaredResults smParent results).1 = true := by
  unfold Lower.adoptDeclaredResults
  dsimp only
  rw [noFlatIfTokens_append]
  have hAnd : ∀ a b : Bool, a = true → b = true → (a && b) = true := by decide
  refine hAnd _ _
    (noFlatIfTokens_adoptPhase1_fold results.length results.reverse []
      (results.foldl StackMap.push smParent) 0 (by simp [noFlatIfTokens])) ?_
  split
  · simp [noFlatIfTokens]
  · exact noFlatIfTokens_sinkResultBlock _ _ _

theorem noFlatIfTokens_ifWithoutElseCopyPad (smThn : StackMap) :
    ∀ (deficit : Nat) (smEls : StackMap),
      noFlatIfTokens (Lower.ifWithoutElseCopyPad smThn deficit smEls).1 = true
  | 0, _ => by simp [Lower.ifWithoutElseCopyPad, noFlatIfTokens]
  | d + 1, smEls => by
      unfold Lower.ifWithoutElseCopyPad
      dsimp only
      rw [noFlatIfTokens_append, noFlatIfTokens_ifWithoutElseCopyPad smThn d _]
      cases hS : smThn[d]? with
      | none => simp [noFlatIfTokens]
      | some s =>
          cases s with
          | none => simp [noFlatIfTokens]
          | some nm =>
              cases hD : smEls.depth? nm with
              | none => simp [hD, noFlatIfTokens]
              | some vd =>
                  cases vd with
                  | zero => simp [hD, noFlatIfTokens]
                  | succ vd1 => cases vd1 <;> simp [hD, noFlatIfTokens]

/-! ## 2. Stateful Slot-Tag Merging & Environment Helpers -/

/-- Merge two arm tag lists into the reconciled output map `smOut`: keeps a
non-`.dead` `STag` whenever both arms agree on both slot name and tag at index `i`. -/
def mergeSlotSTags (smOut smA : StackMap) (tagsA : List STag)
    (smB : StackMap) (tagsB : List STag) : List STag :=
  (List.range smOut.length).map fun i =>
    if smA[i]? == smOut[i]? && smB[i]? == smOut[i]? && tagsA[i]? == tagsB[i]? then
      tagsA[i]?.getD .dead
    else .dead

theorem length_mergeSlotSTags (smOut smA : StackMap) (tagsA : List STag)
    (smB : StackMap) (tagsB : List STag) :
    (mergeSlotSTags smOut smA tagsA smB tagsB).length = smOut.length := by
  simp [mergeSlotSTags]

theorem statefulInv_merge_left {cp : ByteArray} {smOut smA smB : StackMap}
    {tagsA tagsB : List STag} {anfA : ANF.Eval.State} {stkA : StackState}
    (hLenA : smA.length = smOut.length)
    (hInvA : StatefulInv cp smA tagsA anfA stkA) :
    StatefulInv cp smOut (mergeSlotSTags smOut smA tagsA smB tagsB) anfA stkA := by
  refine ⟨by rw [hInvA.lenEq, hLenA], length_mergeSlotSTags smOut smA tagsA smB tagsB, ?_, hInvA.txCtxEq⟩
  intro i nm hSmOut
  have hiLt : i < smOut.length := by
    cases hLt : decide (i < smOut.length) with
    | true => exact of_decide_eq_true hLt
    | false =>
        have hGe : smOut.length ≤ i := by
          simp only [decide_eq_false_iff_not] at hLt; omega
        rw [List.getElem?_eq_none hGe] at hSmOut; cases hSmOut
  have hGetTag : (mergeSlotSTags smOut smA tagsA smB tagsB)[i]? =
      some (if smA[i]? == smOut[i]? && smB[i]? == smOut[i]? && tagsA[i]? == tagsB[i]? then
              tagsA[i]?.getD .dead
            else .dead) := by
    simp [mergeSlotSTags, hiLt]
  rw [hGetTag]
  by_cases hCond : (smA[i]? == smOut[i]? && smB[i]? == smOut[i]? && tagsA[i]? == tagsB[i]?) = true
  · simp only [hCond, ↓reduceIte]
    simp only [Bool.and_eq_true, beq_iff_eq] at hCond
    have hSmA : smA[i]? = some (some nm) := by rw [hCond.1.1, hSmOut]
    have hSlot := hInvA.slotEq i nm hSmA
    cases hTA : tagsA[i]? with
    | none => simp [Option.getD]
    | some t =>
        simp only [hTA] at hSlot
        cases t with
        | dead => trivial
        | _ => simp only [Option.getD]; exact hSlot
  · simp [hCond]

theorem statefulInv_merge_right {cp : ByteArray} {smOut smA smB : StackMap}
    {tagsA tagsB : List STag} {anfB : ANF.Eval.State} {stkB : StackState}
    (hLenB : smB.length = smOut.length)
    (hInvB : StatefulInv cp smB tagsB anfB stkB) :
    StatefulInv cp smOut (mergeSlotSTags smOut smA tagsA smB tagsB) anfB stkB := by
  refine ⟨by rw [hInvB.lenEq, hLenB], length_mergeSlotSTags smOut smA tagsA smB tagsB, ?_, hInvB.txCtxEq⟩
  intro i nm hSmOut
  have hiLt : i < smOut.length := by
    cases hLt : decide (i < smOut.length) with
    | true => exact of_decide_eq_true hLt
    | false =>
        have hGe : smOut.length ≤ i := by
          simp only [decide_eq_false_iff_not] at hLt; omega
        rw [List.getElem?_eq_none hGe] at hSmOut; cases hSmOut
  have hGetTag : (mergeSlotSTags smOut smA tagsA smB tagsB)[i]? =
      some (if smA[i]? == smOut[i]? && smB[i]? == smOut[i]? && tagsA[i]? == tagsB[i]? then
              tagsA[i]?.getD .dead
            else .dead) := by
    simp [mergeSlotSTags, hiLt]
  rw [hGetTag]
  by_cases hCond : (smA[i]? == smOut[i]? && smB[i]? == smOut[i]? && tagsA[i]? == tagsB[i]?) = true
  · simp only [hCond, ↓reduceIte]
    simp only [Bool.and_eq_true, beq_iff_eq] at hCond
    have hSmB : smB[i]? = some (some nm) := by rw [hCond.1.2, hSmOut]
    have hSlot := hInvB.slotEq i nm hSmB
    rw [hCond.2]
    cases hTB : tagsB[i]? with
    | none => simp [Option.getD]
    | some t =>
        simp only [hTB] at hSlot
        cases t with
        | dead => trivial
        | _ => simp only [Option.getD]; exact hSlot
  · simp [hCond]

theorem propsInv_intersect_left {props : List ANFProperty} {uA uB : List String}
    {anfA : ANF.Eval.State} (hA : PropsInv props uA anfA) :
    PropsInv props (uA.filter fun p => uB.contains p) anfA := by
  intro p hMem hCond
  apply hA p hMem
  rcases hCond with hRO | hIn
  · exact Or.inl hRO
  · exact Or.inr (List.mem_filter.mp hIn).1

theorem propsInv_intersect_right {props : List ANFProperty} {uA uB : List String}
    {anfB : ANF.Eval.State} (hB : PropsInv props uB anfB) :
    PropsInv props (uA.filter fun p => uB.contains p) anfB := by
  intro p hMem hCond
  apply hB p hMem
  rcases hCond with hRO | hIn
  · exact Or.inl hRO
  · exact Or.inr (List.contains_iff_mem.mp (List.mem_filter.mp hIn).2)

theorem propsInv_addBinding_s {props : List ANFProperty} {u : List String}
    {anf : ANF.Eval.State} (h : PropsInv props u anf) (bn : String) (v : Value) :
    PropsInv props u (anf.addBinding bn v) := by
  intro p hMem hCond
  simpa [ANF.Eval.State.addBinding, ANF.Eval.State.lookupProp] using h p hMem hCond

theorem typedParam_addBinding_s {γP : List (String × ValType)} {anf : ANF.Eval.State}
    (h : TypedParam γP anf) (bn : String) (v : Value) :
    TypedParam γP (anf.addBinding bn v) := by
  intro nm t hLk
  simpa [ANF.Eval.State.addBinding, ANF.Eval.State.lookupParam] using h nm t hLk

theorem typedProp_addBinding_s {γProp : List (String × ValType)} {anf : ANF.Eval.State}
    (h : TypedProp γProp anf) (bn : String) (v : Value) :
    TypedProp γProp (anf.addBinding bn v) := by
  intro nm t hLk
  simpa [ANF.Eval.State.addBinding, ANF.Eval.State.lookupProp] using h nm t hLk

theorem typedBind_intersect_left {γA γB : List (String × ValType)} {anfA : ANF.Eval.State}
    (hA : TypedBind γA anfA) : TypedBind (intersectTypes γA γB) anfA :=
  fun _ _ h => hA _ _ (lookupType_intersectTypes h).1

theorem typedBind_intersect_right {γA γB : List (String × ValType)} {anfB : ANF.Eval.State}
    (hB : TypedBind γB anfB) : TypedBind (intersectTypes γA γB) anfB :=
  fun _ _ h => hB _ _ (lookupType_intersectTypes h).2

theorem typedProp_intersect_left {γA γB : List (String × ValType)} {anfA : ANF.Eval.State}
    (hA : TypedProp γA anfA) : TypedProp (intersectTypes γA γB) anfA :=
  fun _ _ h => hA _ _ (lookupType_intersectTypes h).1

theorem typedProp_intersect_right {γA γB : List (String × ValType)} {anfB : ANF.Eval.State}
    (hB : TypedProp γB anfB) : TypedProp (intersectTypes γA γB) anfB :=
  fun _ _ h => hB _ _ (lookupType_intersectTypes h).2

private theorem lookupType_filter_neq : ∀ (γ : List (String × ValType)) (bn nm : String) (t : ValType),
    lookupType (γ.filter fun p => p.1 != bn) nm = some t →
    nm ≠ bn ∧ lookupType γ nm = some t
  | [], _, _, _, h => by simp [lookupType] at h
  | (k, v) :: rest, bn, nm, t, h => by
      by_cases hk : k = bn
      · subst hk
        simp only [List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at h
        obtain ⟨hne, hRec⟩ := lookupType_filter_neq rest k nm t h
        have hkn : (k == nm) = false := beq_eq_false_iff_ne.mpr hne.symm
        exact ⟨hne, by unfold lookupType at hRec ⊢; simp only [List.find?_cons, hkn]; exact hRec⟩
      · have hkb : (k != bn) = true := bne_iff_ne.mpr hk
        simp only [List.filter_cons, hkb, ↓reduceIte] at h
        unfold lookupType at h
        by_cases hkn : k = nm
        · subst hkn
          simp only [List.find?_cons, beq_self_eq_true, Option.map_some, Option.some.injEq] at h
          subst h
          exact ⟨hk, by unfold lookupType; simp⟩
        · have hknF : (k == nm) = false := beq_eq_false_iff_ne.mpr hkn
          simp only [List.find?_cons, hknF] at h
          obtain ⟨hne, hRec⟩ := lookupType_filter_neq rest bn nm t h
          exact ⟨hne, by unfold lookupType at hRec ⊢; simp only [List.find?_cons, hknF]; exact hRec⟩

theorem typedBind_addBinding_filter {γ : List (String × ValType)} {anf : ANF.Eval.State}
    (h : TypedBind γ anf) (bn : String) (val : Value) :
    TypedBind (γ.filter fun p => p.1 != bn) (anf.addBinding bn val) := by
  intro nm t hLk
  obtain ⟨hne, hOrig⟩ := lookupType_filter_neq γ bn nm t hLk
  obtain ⟨v, hBind, hSh, hMatch⟩ := h nm t hOrig
  refine ⟨v, ?_, ?_, hMatch⟩
  · have hNe : (bn == nm) = false := beq_eq_false_iff_ne.mpr hne.symm
    unfold ANF.Eval.State.lookupBinding at hBind
    unfold ANF.Eval.State.addBinding ANF.Eval.State.lookupBinding
    simp only [List.find?_cons, hNe]
    exact hBind
  · rw [ANF.Eval.State.shadowedIters_contains_addBinding_ne anf bn nm val hne]
    exact hSh

theorem statefulInv_addBinding_mask {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (bn : String) (v : Value) :
    StatefulInv cp sm (maskBindTags sm tags bn) (anf.addBinding bn v) stk := by
  refine ⟨hInv.lenEq, length_maskBindTags sm tags bn hInv.tagsLenEq, ?_, hInv.txCtxEq⟩
  intro i nm hSm
  rw [getElem?_maskBindTags sm tags bn i hInv.tagsLenEq, hSm]
  have hSlot := hInv.slotEq i nm hSm
  cases hT : tags[i]? with
  | none => trivial
  | some tg =>
      simp only [hT] at hSlot
      cases tg with
      | dead => trivial
      | param => simpa [ANF.Eval.State.addBinding, ANF.Eval.State.lookupParam] using hSlot
      | prop => simpa [ANF.Eval.State.addBinding, ANF.Eval.State.lookupProp] using hSlot
      | codePart => exact hSlot
      | bind =>
          by_cases hEq : nm = bn
          · subst hEq; simp
          · have hNe : (nm == bn) = false := beq_eq_false_iff_ne.mpr hEq
            have hNe' : (bn == nm) = false := beq_eq_false_iff_ne.mpr (Ne.symm hEq)
            simp only [hNe, Bool.false_eq_true, ↓reduceIte]
            simpa [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding, hNe'] using hSlot

theorem statefulInv_renameTop_addBinding {cp : ByteArray} {smTail : StackMap}
    {tagsTail : List STag} {anf : ANF.Eval.State} {stk : StackState}
    {topName : String} {v : Value}
    (hInv : StatefulInv cp (some topName :: smTail) (.bind :: tagsTail) anf stk)
    (hTop : anf.lookupBinding topName = some v) (bn : String) :
    StatefulInv cp (smTail.push bn) (.bind :: maskBindTags smTail tagsTail bn)
      (anf.addBinding bn v) stk := by
  have hTailLen : tagsTail.length = smTail.length := by
    have := hInv.tagsLenEq; simpa using this
  refine ⟨by simpa [StackMap.push] using hInv.lenEq,
          by simp [StackMap.push, length_maskBindTags smTail tagsTail bn hTailLen], ?_, hInv.txCtxEq⟩
  intro i nm hSm
  cases i with
  | zero =>
      simp only [StackMap.push, List.getElem?_cons_zero, Option.some.injEq] at hSm
      subst hSm
      have h0 := hInv.slotEq 0 topName rfl
      simp only [List.getElem?_cons_zero] at h0 ⊢
      rw [h0, hTop]
      simp [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding]
  | succ j =>
      simp only [StackMap.push, List.getElem?_cons_succ] at hSm ⊢
      rw [getElem?_maskBindTags smTail tagsTail bn j hTailLen, hSm]
      have hSlot := hInv.slotEq (j + 1) nm (by simpa using hSm)
      simp only [List.getElem?_cons_succ] at hSlot
      cases hT : tagsTail[j]? with
      | none => trivial
      | some tg =>
          simp only [hT] at hSlot
          cases tg with
          | dead => trivial
          | param => simpa [ANF.Eval.State.addBinding, ANF.Eval.State.lookupParam] using hSlot
          | prop => simpa [ANF.Eval.State.addBinding, ANF.Eval.State.lookupProp] using hSlot
          | codePart => exact hSlot
          | bind =>
              by_cases hEq : nm = bn
              · subst hEq; simp
              · have hNe : (nm == bn) = false := beq_eq_false_iff_ne.mpr hEq
                have hNe' : (bn == nm) = false := beq_eq_false_iff_ne.mpr (Ne.symm hEq)
                simp only [hNe, Bool.false_eq_true, ↓reduceIte]
                simpa [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding, hNe'] using hSlot

theorem evalBindingsPS_getLast?_binding (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (methods : List ANFMethod) :
    ∀ (bs : List ANFBinding) (anf anf' : ANF.Eval.State) (bLast : ANFBinding),
      ANF.Eval.evalBindingsPS props uc cp methods anf bs = .ok anf' →
      bs.getLast? = some bLast →
      ∃ v, anf'.lookupBinding bLast.name = some v
  | [], _, _, _, _, hLast => by simp at hLast
  | [b], anf, anf', bLast, hEval, hLast => by
      simp only [List.getLast?_singleton, Option.some.injEq] at hLast
      subst hLast
      cases b with | mk nm val _ =>
      unfold ANF.Eval.evalBindingsPS at hEval
      cases hV : ANF.Eval.evalValuePS props uc cp methods anf val with
      | error e => simp [hV, Bind.bind, Except.bind] at hEval
      | ok p =>
          rcases p with ⟨v, s1⟩
          simp only [hV, Bind.bind, Except.bind, ANF.Eval.evalBindingsPS, Except.ok.injEq] at hEval
          subst hEval
          exact ⟨v, by dsimp only [ANFBinding.name]; simp [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding]⟩
  | b :: b1 :: rest, anf, anf', bLast, hEval, hLast => by
      simp only [List.getLast?_cons_cons] at hLast
      cases b with | mk nm val _ =>
      unfold ANF.Eval.evalBindingsPS at hEval
      cases hV : ANF.Eval.evalValuePS props uc cp methods anf val with
      | error e => simp [hV, Bind.bind, Except.bind] at hEval
      | ok p =>
          rcases p with ⟨v, s1⟩
          simp only [hV, Bind.bind, Except.bind] at hEval
          exact evalBindingsPS_getLast?_binding props uc cp methods (b1 :: rest)
            (s1.addBinding nm v) anf' bLast hEval hLast

theorem evalValuePS_ifVal (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (s : ANF.Eval.State)
    (cond : String) (thn els : List ANFBinding) (results : List String) :
    ANF.Eval.evalValuePS props uc cp methods s (.ifVal cond thn els results) =
      (do
        let cv ← ANF.Eval.lookupRef s cond
        match cv with
        | .vBool true =>
            let s' ← ANF.Eval.evalBindingsPS props uc cp methods s thn
            match thn.getLast? with
            | some b =>
                match s'.lookupBinding b.name with
                | some v => return (v, s')
                | none   => .ok (.vBool true, s')
            | none => .ok (.vBool true, s')
        | .vBool false =>
            let s' ← ANF.Eval.evalBindingsPS props uc cp methods s els
            match els.getLast? with
            | some b =>
                match s'.lookupBinding b.name with
                | some v => return (v, s')
                | none   => .ok (.vBool false, s')
            | none => .ok (.vBool false, s')
        | _ => .error (.typeError "if condition must be bool")) := by
  unfold ANF.Eval.evalValuePS; rfl

theorem evalValuePSFuel_ifVal (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State)
    (cond : String) (thn els : List ANFBinding) (results : List String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.ifVal cond thn els results) =
      (do
        let cv ← ANF.Eval.lookupRef s cond
        match cv with
        | .vBool true =>
            let s' ← ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s thn
            match thn.getLast? with
            | some b =>
                match s'.lookupBinding b.name with
                | some v => return (v, s')
                | none   => .ok (.vBool true, s')
            | none => .ok (.vBool true, s')
        | .vBool false =>
            let s' ← ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s els
            match els.getLast? with
            | some b =>
                match s'.lookupBinding b.name with
                | some v => return (v, s')
                | none   => .ok (.vBool false, s')
            | none => .ok (.vBool false, s')
        | _ => .error (.typeError "if condition must be bool")) := by
  unfold ANF.Eval.evalValuePSFuel; rfl

/-! ## 3. Stateful Stack-Shuffling Tag/Execution Lemmas (`StatefulInv`) -/

def liftSTagFromDepth (tags : List STag) (d : Nat) : List STag :=
  tags[d]?.getD .dead :: tags.eraseIdx d

theorem statefulInv_removeAtDepth {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (d : Nat) :
    StatefulInv cp (sm.removeAtDepth d) (tags.eraseIdx d) anf
      { stk with stack := stk.stack.eraseIdx d } := by
  rw [removeAtDepth_eq_eraseIdx]
  by_cases hd : d < sm.length
  · have hdS : d < stk.stack.length := by rw [hInv.lenEq]; exact hd
    have hdT : d < tags.length := by rw [hInv.tagsLenEq]; exact hd
    refine ⟨by rw [List.length_eraseIdx_of_lt hdS, List.length_eraseIdx_of_lt hd, hInv.lenEq],
            by rw [List.length_eraseIdx_of_lt hdT, List.length_eraseIdx_of_lt hd, hInv.tagsLenEq], ?_, hInv.txCtxEq⟩
    intro i nm hi
    dsimp only
    by_cases hlt : i < d
    · rw [List.getElem?_eraseIdx_of_lt hlt] at hi
      simp only [List.getElem?_eraseIdx_of_lt hlt]
      exact hInv.slotEq i nm hi
    · have hge : d ≤ i := Nat.le_of_not_lt hlt
      rw [List.getElem?_eraseIdx_of_ge hge] at hi
      simp only [List.getElem?_eraseIdx_of_ge hge]
      exact hInv.slotEq (i + 1) nm hi
  · have hge : sm.length ≤ d := Nat.le_of_not_lt hd
    have hgeS : stk.stack.length ≤ d := by rw [hInv.lenEq]; exact hge
    have hgeT : tags.length ≤ d := by rw [hInv.tagsLenEq]; exact hge
    rw [List.eraseIdx_of_length_le hge, List.eraseIdx_of_length_le hgeS,
        List.eraseIdx_of_length_le hgeT]
    exact hInv

theorem statefulInv_liftFromDepth {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {d : Nat}
    (hInv : StatefulInv cp sm tags anf stk) (hd : d < sm.length) :
    StatefulInv cp (sm.liftFromDepth d) (liftSTagFromDepth tags d) anf
      { stk with stack := stk.stack[d]! :: stk.stack.eraseIdx d } := by
  have hdS : d < stk.stack.length := by rw [hInv.lenEq]; exact hd
  have hdT : d < tags.length := by rw [hInv.tagsLenEq]; exact hd
  have hSmLift : sm.liftFromDepth d = sm[d]! :: sm.eraseIdx d := by
    unfold StackMap.liftFromDepth
    rw [List.getElem?_eq_getElem hd, getElem!_pos sm d hd, removeAtDepth_eq_eraseIdx]
  rw [hSmLift]
  refine ⟨by simp [List.length_eraseIdx_of_lt hdS, List.length_eraseIdx_of_lt hd, hInv.lenEq],
          by simp [liftSTagFromDepth, List.length_eraseIdx_of_lt hdT, List.length_eraseIdx_of_lt hd, hInv.tagsLenEq], ?_, hInv.txCtxEq⟩
  intro i nm hi
  cases i with
  | zero =>
      simp only [List.getElem?_cons_zero] at hi ⊢
      have hSmD : sm[d]? = some (some nm) := by
        rw [List.getElem?_eq_getElem hd]
        rw [getElem!_pos sm d hd] at hi
        exact hi
      have hSlot := hInv.slotEq d nm hSmD
      have hTagD : liftSTagFromDepth tags d = tags[d] :: tags.eraseIdx d := by
        simp [liftSTagFromDepth, List.getElem?_eq_getElem hdT]
      rw [hTagD]; simp only [List.getElem?_cons_zero]
      rw [List.getElem?_eq_getElem hdT] at hSlot
      rw [getElem!_pos stk.stack d hdS]
      rw [List.getElem?_eq_getElem hdS] at hSlot
      exact hSlot
  | succ j =>
      simp only [liftSTagFromDepth, List.getElem?_cons_succ] at hi ⊢
      have hInvEr := statefulInv_removeAtDepth hInv d
      rw [removeAtDepth_eq_eraseIdx] at hInvEr
      exact hInvEr.slotEq j nm hi

theorem statefulInv_pushAnon {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (v : Value) :
    StatefulInv cp sm.pushAnon (.dead :: tags) anf (stk.push v) := by
  refine ⟨by simp [StackMap.pushAnon, StackState.push, hInv.lenEq],
          by simp [StackMap.pushAnon, hInv.tagsLenEq], ?_, hInv.txCtxEq⟩
  intro i nm hi
  cases i with
  | zero => simp [StackMap.pushAnon] at hi
  | succ j =>
      simp only [StackMap.pushAnon, StackState.push, List.getElem?_cons_succ] at hi ⊢
      exact hInv.slotEq j nm hi

private theorem runOps_reconcileRoll_dropS {d : Nat} {stk : StackState}
    (hd : d < stk.stack.length) :
    runOps (Lower.reconcileRoll d ++ [.drop]) stk =
      .ok { stk with stack := stk.stack.eraseIdx d } := by
  rw [Stack.Eval.runOps_append, runOps_reconcileRoll hd]
  dsimp only
  rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  simp [stepNonIf, Stack.Eval.applyDrop, Stack.Eval.runOps_nil]

theorem runOps_dropSlotAtDepthS {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {d : Nat}
    (hInv : StatefulInv cp sm tags anf stk) (hd : d < sm.length) :
    runOps (Lower.dropSlotAtDepth sm d).1 stk =
      .ok { stk with stack := stk.stack.eraseIdx d } ∧
    StatefulInv cp (sm.removeAtDepth d) (tags.eraseIdx d) anf
      { stk with stack := stk.stack.eraseIdx d } := by
  have hdS : d < stk.stack.length := by rw [hInv.lenEq]; exact hd
  refine ⟨?_, statefulInv_removeAtDepth hInv d⟩
  unfold Lower.dropSlotAtDepth
  dsimp only
  cases stk with | mk st alt o p pre =>
  simp only at hdS ⊢
  cases d with
  | zero =>
      cases st with
      | nil => simp at hdS
      | cons v rest => simp [runOps, stepNonIf, Stack.Eval.applyDrop]
  | succ d1 =>
      cases d1 with
      | zero =>
          cases st with
          | nil => simp at hdS
          | cons v0 r0 =>
              cases r0 with
              | nil => simp at hdS
              | cons v1 r1 => simp [runOps, stepNonIf, Stack.Eval.applyNip]
      | succ d2 =>
          cases d2 with
          | zero =>
              cases st with
              | nil => simp at hdS
              | cons v0 r0 =>
                  cases r0 with
                  | nil => simp at hdS
                  | cons v1 r1 =>
                      cases r1 with
                      | nil => simp at hdS
                      | cons v2 r2 =>
                          simp [runOps, stepNonIf, runOpcode, Stack.Eval.applyRot, Stack.Eval.applyDrop]
          | succ d3 =>
              have hNe0 : d3 + 3 ≠ 0 := by omega
              have hNe1 : d3 + 3 ≠ 1 := by omega
              have hNe2 : d3 + 3 ≠ 2 := by omega
              have hNotNeg : ¬(Int.ofNat (d3 + 1 + 1 + 1) < 0) := Int.not_lt.mpr (Int.natCast_nonneg _)
              have hToNat : (Int.ofNat (d3 + 1 + 1 + 1)).toNat = d3 + 1 + 1 + 1 := rfl
              have hNotGe : ¬(d3 + 1 + 1 + 1 ≥ st.length) := by omega
              simp only [hNe0, hNe1, hNe2, ↓reduceIte]
              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
              simp only [stepNonIf, StackState.push]
              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
              simp only [stepNonIf, runOpcode, StackState.pop?, asNonNegativeNat?, asInt?,
                hNotNeg, ↓reduceIte, hToNat, Stack.Eval.applyRoll, hNotGe]
              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
              simp [stepNonIf, Stack.Eval.applyDrop, Stack.Eval.runOps_nil]

/-! ### `removeConsumedAtDepths` for `STag` -/

def removeConsumedSTagsGo (sm : StackMap) (tags : List STag) : List Nat → Option (StackMap × List STag)
  | [] => some (sm, tags)
  | d :: ds =>
      if d < sm.length then removeConsumedSTagsGo (sm.removeAtDepth d) (tags.eraseIdx d) ds
      else none

def removeConsumedSTags (sm : StackMap) (tags : List STag) (names : List String) :
    Option (StackMap × List STag) :=
  removeConsumedSTagsGo sm tags (Lower.dropDepthsFor sm names)

theorem removeConsumedSTagsGo_sm_eq :
    ∀ (ds : List Nat) (sm smF : StackMap) (tags tagsF : List STag),
      removeConsumedSTagsGo sm tags ds = some (smF, tagsF) →
      (Lower.removeConsumedAtDepths.go sm ds).2 = smF
  | [], _, _, _, _, h => by
      simp only [removeConsumedSTagsGo, Option.some.injEq, Prod.mk.injEq] at h
      exact h.1
  | d :: ds, sm, smF, tags, tagsF, h => by
      unfold removeConsumedSTagsGo at h
      by_cases hd : d < sm.length
      · simp only [hd, ↓reduceIte] at h
        unfold Lower.removeConsumedAtDepths.go; dsimp only
        exact removeConsumedSTagsGo_sm_eq ds (sm.removeAtDepth d) smF (tags.eraseIdx d) tagsF h
      · simp [hd] at h

theorem removeConsumedSTags_sm_eq {sm smF : StackMap} {tags tagsF : List STag}
    {names : List String}
    (h : removeConsumedSTags sm tags names = some (smF, tagsF)) :
    (Lower.removeConsumedAtDepths sm names).2 = smF :=
  removeConsumedSTagsGo_sm_eq (Lower.dropDepthsFor sm names) sm smF tags tagsF h

theorem runOps_removeConsumedAtDepthsS_go {cp : ByteArray} :
    ∀ (ds : List Nat) (sm : StackMap) (tags : List STag) (anf : ANF.Eval.State) (stk : StackState)
      (smF : StackMap) (tagsF : List STag),
      StatefulInv cp sm tags anf stk →
      removeConsumedSTagsGo sm tags ds = some (smF, tagsF) →
      let res := Lower.removeConsumedAtDepths.go sm ds
      res.2 = smF ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        StatefulInv cp smF tagsF anf stkF
  | [], sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      simp only [removeConsumedSTagsGo, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
  | d :: ds, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      unfold removeConsumedSTagsGo at hChk
      by_cases hd : d < sm.length
      · simp only [hd, ↓reduceIte] at hChk
        have ⟨hDropRun, hInv1⟩ := runOps_dropSlotAtDepthS hInv hd
        have ⟨hSmRest, stkF, hRunRest, hAltRest, hInvF⟩ :=
          runOps_removeConsumedAtDepthsS_go ds (sm.removeAtDepth d) (tags.eraseIdx d)
            anf { stk with stack := stk.stack.eraseIdx d } smF tagsF hInv1 hChk
        unfold Lower.removeConsumedAtDepths.go; dsimp only
        refine ⟨hSmRest, stkF, ?_, hAltRest, hInvF⟩
        rw [Stack.Eval.runOps_append]
        change (match runOps (Lower.dropSlotAtDepth sm d).1 stk with | Except.error e => Except.error e | Except.ok s' => runOps _ s') = _
        rw [hDropRun]
        exact hRunRest
      · simp [hd] at hChk

theorem runOps_removeConsumedAtDepthsS {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {names : List String} {anf : ANF.Eval.State} {stk : StackState}
    {smF : StackMap} {tagsF : List STag}
    (hInv : StatefulInv cp sm tags anf stk)
    (hChk : removeConsumedSTags sm tags names = some (smF, tagsF)) :
    let res := Lower.removeConsumedAtDepths sm names
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stk = .ok stkF ∧
      stkF.altstack = stk.altstack ∧
      StatefulInv cp smF tagsF anf stkF :=
  runOps_removeConsumedAtDepthsS_go (Lower.dropDepthsFor sm names) sm tags anf stk smF tagsF hInv hChk

/-! ### `trimArmToDepth` for `STag` -/

def trimArmSTags (k target : Nat) : Nat → StackMap → List STag → Option (StackMap × List STag)
  | 0, sm, tags => some (sm, tags)
  | fuel + 1, sm, tags =>
      if sm.length > target then
        if k < sm.length then trimArmSTags k target fuel (sm.removeAtDepth k) (tags.eraseIdx k)
        else none
      else some (sm, tags)

theorem trimArmSTags_sm_eq (k target : Nat) :
    ∀ (fuel : Nat) (sm smF : StackMap) (tags tagsF : List STag),
      trimArmSTags k target fuel sm tags = some (smF, tagsF) →
      (Lower.trimArmToDepth k target fuel sm).2 = smF
  | 0, _, _, _, _, h => by
      simp only [trimArmSTags, Option.some.injEq, Prod.mk.injEq] at h; exact h.1
  | fuel + 1, sm, smF, tags, tagsF, h => by
      unfold trimArmSTags at h
      unfold Lower.trimArmToDepth
      by_cases hGt : sm.length > target
      · simp only [hGt, ↓reduceIte] at h ⊢
        by_cases hk : k < sm.length
        · simp only [hk, ↓reduceIte] at h
          exact trimArmSTags_sm_eq k target fuel (sm.removeAtDepth k) smF (tags.eraseIdx k) tagsF h
        · simp [hk] at h
      · simp only [hGt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at h ⊢; exact h.1

theorem runOps_trimArmToDepthS {cp : ByteArray} (k target : Nat) :
    ∀ (fuel : Nat) (sm : StackMap) (tags : List STag)
      (anf : ANF.Eval.State) (stk : StackState) (smF : StackMap) (tagsF : List STag),
      StatefulInv cp sm tags anf stk →
      trimArmSTags k target fuel sm tags = some (smF, tagsF) →
      let res := Lower.trimArmToDepth k target fuel sm
      res.2 = smF ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        StatefulInv cp smF tagsF anf stkF
  | 0, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      simp only [trimArmSTags, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
  | fuel + 1, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      unfold trimArmSTags at hChk
      unfold Lower.trimArmToDepth
      by_cases hGt : sm.length > target
      · simp only [hGt, ↓reduceIte] at hChk ⊢
        by_cases hk : k < sm.length
        · simp only [hk, ↓reduceIte] at hChk
          have ⟨hStepRun, hInv1⟩ := runOps_dropSlotAtDepthS hInv hk
          have ⟨hSmRest, stkF, hRunRest, hAltRest, hInvF⟩ :=
            runOps_trimArmToDepthS k target fuel (sm.removeAtDepth k) (tags.eraseIdx k)
              anf { stk with stack := stk.stack.eraseIdx k } smF tagsF hInv1 hChk
          refine ⟨hSmRest, stkF, ?_, hAltRest, hInvF⟩
          rw [Stack.Eval.runOps_append, hStepRun]
          exact hRunRest
        · simp [hk] at hChk
      · simp only [hGt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk ⊢
        obtain ⟨rfl, rfl⟩ := hChk
        exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩

/-! ### `padArm` for `STag` -/

def padArmSTags (padsBelow padsOnTop : Bool) : Nat → StackMap → List STag → (StackMap × List STag)
  | 0, sm, tags => (sm, tags)
  | n + 1, sm, tags =>
      let smPad := sm.pushAnon
      let tagsPad := STag.dead :: tags
      let smSwapped :=
        if padsOnTop || !padsBelow then smPad
        else match smPad with | a :: b :: rest => b :: a :: rest | _ => smPad
      let tagsSwapped :=
        if padsOnTop || !padsBelow then tagsPad
        else match tagsPad with | ta :: tb :: trest => tb :: ta :: trest | _ => tagsPad
      padArmSTags padsBelow padsOnTop n smSwapped tagsSwapped

theorem padArmSTags_sm_eq (padsBelow padsOnTop : Bool) :
    ∀ (n : Nat) (sm : StackMap) (tags : List STag),
      (Lower.padArm padsBelow padsOnTop n sm).2 = (padArmSTags padsBelow padsOnTop n sm tags).1
  | 0, _, _ => rfl
  | n + 1, sm, tags => by
      unfold Lower.padArm padArmSTags; dsimp only
      by_cases hTop : (padsOnTop || !padsBelow) = true
      · simp only [hTop, ↓reduceIte]
        exact padArmSTags_sm_eq padsBelow padsOnTop n sm.pushAnon (.dead :: tags)
      · simp only [hTop, Bool.false_eq_true, ↓reduceIte]
        cases sm with
        | nil => cases tags <;> exact padArmSTags_sm_eq padsBelow padsOnTop n [none] _
        | cons b rest =>
            cases tags with
            | nil => exact padArmSTags_sm_eq padsBelow padsOnTop n (b :: none :: rest) [.dead]
            | cons tb trest => exact padArmSTags_sm_eq padsBelow padsOnTop n (b :: none :: rest) (tb :: .dead :: trest)

theorem runOps_padArmS {cp : ByteArray} (padsBelow padsOnTop : Bool) :
    ∀ (n : Nat) (sm : StackMap) (tags : List STag)
      (anf : ANF.Eval.State) (stk : StackState),
      StatefulInv cp sm tags anf stk →
      let res := Lower.padArm padsBelow padsOnTop n sm
      let tr := padArmSTags padsBelow padsOnTop n sm tags
      res.2 = tr.1 ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        StatefulInv cp tr.1 tr.2 anf stkF
  | 0, sm, tags, anf, stk, hInv =>
      ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
  | n + 1, sm, tags, anf, stk, hInv => by
      unfold Lower.padArm padArmSTags
      dsimp only
      have hInvPad := statefulInv_pushAnon hInv (.vBytes ByteArray.empty)
      by_cases hTop : (padsOnTop || !padsBelow) = true
      · simp only [hTop, ↓reduceIte, List.nil_append]
        have ⟨hSmR, stkF, hRunR, hAlt, hInvF⟩ :=
          runOps_padArmS padsBelow padsOnTop n sm.pushAnon (.dead :: tags) anf
            (stk.push (.vBytes ByteArray.empty)) hInvPad
        refine ⟨hSmR, stkF, ?_, hAlt, hInvF⟩
        rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
        simp only [stepNonIf]
        exact hRunR
      · simp only [hTop, Bool.false_eq_true, ↓reduceIte]
        cases hSm : sm with
        | nil =>
            have hTagsNil : tags = [] := by
              have := hInv.tagsLenEq; simpa [hSm] using this
            subst hTagsNil
            have ⟨hSmR, stkF, hRunR, hAlt, hInvF⟩ :=
              runOps_padArmS (cp := cp) padsBelow padsOnTop n [none] [.dead] anf
                (stk.push (.vBytes ByteArray.empty))
                (by simpa [hSm, StackMap.pushAnon] using hInvPad)
            simp only [StackMap.pushAnon, List.nil_append]
            refine ⟨hSmR, stkF, ?_, hAlt, hInvF⟩
            rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
            simp only [stepNonIf]
            exact hRunR
        | cons b smRest =>
            cases hTags : tags with
            | nil => have := hInv.tagsLenEq; simp [hSm, hTags] at this
            | cons tb tagsRest =>
                cases hStk : stk.stack with
                | nil => have := hInv.lenEq; simp [hSm, hStk] at this
                | cons vb stkRest =>
                    have hInvSwap : StatefulInv cp (b :: none :: smRest) (tb :: .dead :: tagsRest) anf
                        { stk with stack := vb :: .vBytes ByteArray.empty :: stkRest } := by
                      constructor
                      · have := hInv.lenEq; simp [hSm, hStk] at this; simp [this]
                      · have := hInv.tagsLenEq; simp [hSm, hTags] at this; simp [this]
                      · intro i nm hi
                        cases i with
                        | zero =>
                            simp only [List.getElem?_cons_zero] at hi ⊢
                            have hSlot := hInv.slotEq 0 nm (by simp [hSm, hi])
                            simp only [hTags, hStk, List.getElem?_cons_zero] at hSlot
                            exact hSlot
                        | succ j =>
                            cases j with
                            | zero => simp at hi
                            | succ k =>
                                simp only [List.getElem?_cons_succ] at hi ⊢
                                have hSlot := hInv.slotEq (k + 1) nm (by simp [hSm, hi])
                                simp only [hTags, hStk, List.getElem?_cons_succ] at hSlot
                                exact hSlot
                      · exact hInv.txCtxEq
                    have ⟨hSmR, stkF, hRunR, hAlt, hInvF⟩ :=
                      runOps_padArmS padsBelow padsOnTop n (b :: none :: smRest) (tb :: .dead :: tagsRest) anf
                        { stk with stack := vb :: .vBytes ByteArray.empty :: stkRest } hInvSwap
                    refine ⟨hSmR, stkF, ?_, hAlt, hInvF⟩
                    simp only [StackMap.pushAnon, List.cons_append, List.nil_append]
                    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
                    simp only [stepNonIf, StackState.push]
                    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
                    simp only [stepNonIf, Stack.Eval.applySwap, hStk]
                    exact hRunR

/-! ### `restoreInheritedLayout` for `STag` (Supports Non-Empty Restore Permutations) -/

private def restoreRollsSTagsGo (target : List Nat) :
    List Nat → List Nat → StackMap → List STag → Option (StackMap × List STag)
  | [], _, sm, tags => some (sm, tags)
  | i :: is, order, sm, tags =>
      match target[i]? with
      | none => restoreRollsSTagsGo target is order sm tags
      | some slot =>
          match order.findIdx? (· == slot) with
          | none => restoreRollsSTagsGo target is order sm tags
          | some 0 => restoreRollsSTagsGo target is order sm tags
          | some (d + 1) =>
              if d + 1 < sm.length then
                restoreRollsSTagsGo target is (slot :: order.eraseIdx (d + 1))
                  (Lower.rollToTop sm (d + 1)) (liftSTagFromDepth tags (d + 1))
              else none

def restoreInheritedLayoutSTags (parentMap : StackMap) (stillHeld : List String)
    (armSm : StackMap) (armTags : List STag) : Option (StackMap × List STag) :=
  let want : StackMap :=
    parentMap.filter fun p =>
      match p with
      | none => true
      | some n => Lower.listContains stillHeld n
  let armDepth := armSm.length
  if armDepth < want.length then some (armSm, armTags)
  else
    let k := armDepth - want.length
    match Lower.regionOf (armSm.drop k) with
    | none => some (armSm, armTags)
    | some region =>
        match Lower.restoreTargetGo k region want [] (List.range k) with
        | none => some (armSm, armTags)
        | some target =>
            match Lower.deepestMismatch target with
            | none => some (armSm, armTags)
            | some m =>
                restoreRollsSTagsGo target ((List.range (m + 1)).reverse)
                  (List.range armDepth) armSm armTags

private theorem rollToTop_eq_liftFromDepth (sm : StackMap) (d : Nat) (hd : d < sm.length) :
    Lower.rollToTop sm d = sm.liftFromDepth d := by
  unfold Lower.rollToTop StackMap.liftFromDepth
  rw [List.getElem?_eq_getElem hd]

private theorem runOps_roll_single {d : Nat} {stk : StackState} (hd : d < stk.stack.length) :
    runOps [.roll d] stk = .ok { stk with stack := stk.stack[d]! :: stk.stack.eraseIdx d } := by
  have hNotGe : ¬(d ≥ stk.stack.length) := by omega
  rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  simp [stepNonIf, Stack.Eval.applyRoll, Stack.Eval.runOps_nil, hNotGe]

private theorem runOps_restoreRollsSTagsGo {cp : ByteArray} (target : List Nat) :
    ∀ (is order : List Nat) (ops0 : List StackOp) (sm : StackMap) (tags : List STag)
      (anf : ANF.Eval.State) (stk : StackState) (smF : StackMap) (tagsF : List STag),
      StatefulInv cp sm tags anf stk →
      restoreRollsSTagsGo target is order sm tags = some (smF, tagsF) →
      let res := Lower.restoreRollsGo target is (order, ops0, sm)
      res.2.2 = smF ∧
      ∃ (tailOps : List StackOp) (stkF : StackState),
        res.2.1 = ops0 ++ tailOps ∧
        runOps tailOps stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        StatefulInv cp smF tagsF anf stkF
  | [], _, ops0, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      simp only [restoreRollsSTagsGo, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, [], stk, by simp [Lower.restoreRollsGo], Stack.Eval.runOps_nil stk, rfl, hInv⟩
  | i :: is, order, ops0, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      unfold restoreRollsSTagsGo at hChk
      unfold Lower.restoreRollsGo
      dsimp only
      cases hTi : target[i]? with
      | none =>
          simp only [hTi] at hChk ⊢
          exact runOps_restoreRollsSTagsGo target is order ops0 sm tags anf stk smF tagsF hInv hChk
      | some slot =>
          simp only [hTi] at hChk ⊢
          cases hIdx : order.findIdx? (· == slot) with
          | none =>
              simp only [hIdx] at hChk ⊢
              exact runOps_restoreRollsSTagsGo target is order ops0 sm tags anf stk smF tagsF hInv hChk
          | some d =>
              cases d with
              | zero =>
                  simp only [hIdx] at hChk ⊢
                  exact runOps_restoreRollsSTagsGo target is order ops0 sm tags anf stk smF tagsF hInv hChk
              | succ d' =>
                  simp only [hIdx] at hChk ⊢
                  by_cases hd : d' + 1 < sm.length
                  · simp only [hd, ↓reduceIte] at hChk
                    have hdS : d' + 1 < stk.stack.length := by rw [hInv.lenEq]; exact hd
                    have hRoll := runOps_roll_single hdS
                    have hInv1 := statefulInv_liftFromDepth hInv hd
                    rw [← rollToTop_eq_liftFromDepth sm (d' + 1) hd] at hInv1
                    have ⟨hSmF, tailOps, stkF, hOpsEq, hRunTail, hAlt, hInvF⟩ :=
                      runOps_restoreRollsSTagsGo target is (slot :: order.eraseIdx (d' + 1))
                        (ops0 ++ [.roll (d' + 1)]) (Lower.rollToTop sm (d' + 1))
                        (liftSTagFromDepth tags (d' + 1)) anf
                        { stk with stack := stk.stack[d' + 1]! :: stk.stack.eraseIdx (d' + 1) }
                        smF tagsF hInv1 hChk
                    refine ⟨hSmF, [.roll (d' + 1)] ++ tailOps, stkF,
                      by rw [hOpsEq, List.append_assoc], ?_, hAlt, hInvF⟩
                    rw [Stack.Eval.runOps_append, hRoll]
                    exact hRunTail
                  · simp [hd] at hChk

theorem runOps_restoreInheritedLayoutS {cp : ByteArray} {parentMap armSm smF : StackMap}
    {stillHeld : List String} {armTags tagsF : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp armSm armTags anf stk)
    (hChk : restoreInheritedLayoutSTags parentMap stillHeld armSm armTags = some (smF, tagsF)) :
    let res := Lower.restoreInheritedLayout parentMap stillHeld armSm
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stk = .ok stkF ∧
      stkF.altstack = stk.altstack ∧
      StatefulInv cp smF tagsF anf stkF := by
  let want : StackMap :=
    parentMap.filter fun p =>
      match p with | none => true | some n => Lower.listContains stillHeld n
  let k := armSm.length - want.length
  unfold restoreInheritedLayoutSTags at hChk
  unfold Lower.restoreInheritedLayout
  dsimp only at hChk ⊢
  change (if armSm.length < want.length then some (armSm, armTags)
    else match Lower.regionOf (armSm.drop k) with
    | none => some (armSm, armTags)
    | some region =>
        match Lower.restoreTargetGo k region want [] (List.range k) with
        | none => some (armSm, armTags)
        | some target =>
            match Lower.deepestMismatch target with
            | none => some (armSm, armTags)
            | some m => restoreRollsSTagsGo target ((List.range (m + 1)).reverse) (List.range armSm.length) armSm armTags) = some (smF, tagsF) at hChk
  change (let res := if armSm.length < want.length then ([], armSm)
    else match Lower.regionOf (armSm.drop k) with
    | none => ([], armSm)
    | some region =>
        match Lower.restoreTargetGo k region want [] (List.range k) with
        | none => ([], armSm)
        | some target =>
            match Lower.deepestMismatch target with
            | none => ([], armSm)
            | some m =>
                let (_, ops, smF') := Lower.restoreRollsGo target ((List.range (m + 1)).reverse) (List.range armSm.length, [], armSm)
                (ops, smF')
    res.2 = smF ∧ ∃ stkF, runOps res.1 stk = .ok stkF ∧ stkF.altstack = stk.altstack ∧ StatefulInv cp smF tagsF anf stkF)
  by_cases hLt : armSm.length < want.length
  · rw [if_pos hLt] at hChk
    simp only [hLt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk ⊢
    obtain ⟨rfl, rfl⟩ := hChk
    exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
  · rw [if_neg hLt] at hChk
    simp only [hLt, ↓reduceIte]
    cases hReg : Lower.regionOf (armSm.drop k) with
    | none =>
        rw [hReg] at hChk
        simp only [Option.some.injEq, Prod.mk.injEq] at hChk
        obtain ⟨rfl, rfl⟩ := hChk
        exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
    | some region =>
        rw [hReg] at hChk
        dsimp only at hChk ⊢
        cases hTgt : Lower.restoreTargetGo k region want [] (List.range k) with
        | none =>
            rw [hTgt] at hChk
            simp only [Option.some.injEq, Prod.mk.injEq] at hChk
            obtain ⟨rfl, rfl⟩ := hChk
            exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
        | some target =>
            rw [hTgt] at hChk
            dsimp only at hChk ⊢
            cases hMis : Lower.deepestMismatch target with
            | none =>
                rw [hMis] at hChk
                simp only [Option.some.injEq, Prod.mk.injEq] at hChk
                obtain ⟨rfl, rfl⟩ := hChk
                exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
            | some m =>
                rw [hMis] at hChk
                dsimp only at hChk ⊢
                have ⟨hSmF, tailOps, stkF, hOpsEq, hRunTail, hAlt, hInvF⟩ :=
                  runOps_restoreRollsSTagsGo target ((List.range (m + 1)).reverse)
                    (List.range armSm.length) [] armSm armTags anf stk smF tagsF hInv hChk
                simp only [List.nil_append] at hOpsEq
                exact ⟨hSmF, stkF, by rw [hOpsEq]; exact hRunTail, hAlt, hInvF⟩

/-! ### `sinkResultBlock` and `adoptDeclaredResults` for `STag` -/

def sinkResultSTags (n sinkBelow : Nat) (sm : StackMap) (tags : List STag) :
    Option (StackMap × List STag) :=
  if sinkBelow == 0 then some (sm, tags)
  else
    let w := n + sinkBelow
    (List.range sinkBelow).foldl
      (init := some (sm, tags))
      fun acc _ =>
        match acc with
        | none => none
        | some (m, ts) =>
            if w - 1 < m.length then some (m.liftFromDepth (w - 1), liftSTagFromDepth ts (w - 1))
            else none

private theorem sinkResultSTags_fold_sm_eq (w : Nat) :
    ∀ (xs : List Nat) (ops0 : List StackOp) (m0 mF : StackMap) (t0 tF : List STag),
      (xs.foldl (init := some (m0, t0)) fun acc _ =>
        match acc with
        | none => none
        | some (m, ts) =>
            if w - 1 < m.length then some (m.liftFromDepth (w - 1), liftSTagFromDepth ts (w - 1))
            else none) = some (mF, tF) →
      (xs.foldl (init := (ops0, m0)) fun (ops, m) _ =>
        (ops ++ Lower.reconcileRoll (w - 1), m.liftFromDepth (w - 1))).2 = mF
  | [], _, _, _, _, _, h => by
      simp only [List.foldl_nil, Option.some.injEq, Prod.mk.injEq] at h; exact h.1
  | _ :: xs, ops0, m0, mF, t0, tF, h => by
      simp only [List.foldl_cons] at h ⊢
      by_cases hw : w - 1 < m0.length
      · simp only [hw, ↓reduceIte] at h
        exact sinkResultSTags_fold_sm_eq w xs _ _ mF _ tF h
      · simp only [hw, ↓reduceIte] at h
        have hNone : ∀ (ys : List Nat), (ys.foldl (init := (none : Option (StackMap × List STag))) fun acc (_ : Nat) =>
            match acc with
            | none => none
            | some (m, ts) =>
                if w - 1 < m.length then some (m.liftFromDepth (w - 1), liftSTagFromDepth ts (w - 1))
                else none) = none := by
          intro ys; induction ys with | nil => rfl | cons _ ys ih => exact ih
        rw [hNone xs] at h; cases h

private theorem runOps_sinkResultBlockS_fold {cp : ByteArray} (w : Nat) :
    ∀ (xs : List Nat) (ops0 : List StackOp) (m0 : StackMap) (t0 : List STag)
      (anf : ANF.Eval.State) (stk0 : StackState) (mF : StackMap) (tF : List STag),
      StatefulInv cp m0 t0 anf stk0 →
      (xs.foldl (init := some (m0, t0)) fun acc _ =>
        match acc with
        | none => none
        | some (m, ts) =>
            if w - 1 < m.length then some (m.liftFromDepth (w - 1), liftSTagFromDepth ts (w - 1))
            else none) = some (mF, tF) →
      let res := xs.foldl (init := (ops0, m0)) fun (ops, m) _ =>
        (ops ++ Lower.reconcileRoll (w - 1), m.liftFromDepth (w - 1))
      res.2 = mF ∧
      ∃ (tailOps : List StackOp) (stkF : StackState),
        res.1 = ops0 ++ tailOps ∧
        runOps tailOps stk0 = .ok stkF ∧
        stkF.altstack = stk0.altstack ∧
        StatefulInv cp mF tF anf stkF
  | [], ops0, m0, t0, anf, stk0, mF, tF, hInv, hChk => by
      simp only [List.foldl_nil, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, [], stk0, by simp, Stack.Eval.runOps_nil stk0, rfl, hInv⟩
  | _ :: xs, ops0, m0, t0, anf, stk0, mF, tF, hInv, hChk => by
      simp only [List.foldl_cons] at hChk ⊢
      by_cases hw : w - 1 < m0.length
      · simp only [hw, ↓reduceIte] at hChk
        have hwS : w - 1 < stk0.stack.length := by rw [hInv.lenEq]; exact hw
        have hRoll := runOps_reconcileRoll hwS
        have hInv1 := statefulInv_liftFromDepth hInv hw
        have ⟨hSmF, tailOps, stkF, hOpsEq, hRunTail, hAlt, hInvF⟩ :=
          runOps_sinkResultBlockS_fold w xs (ops0 ++ Lower.reconcileRoll (w - 1))
            (m0.liftFromDepth (w - 1)) (liftSTagFromDepth t0 (w - 1))
            anf { stk0 with stack := stk0.stack[w - 1]! :: stk0.stack.eraseIdx (w - 1) } mF tF hInv1 hChk
        refine ⟨hSmF, Lower.reconcileRoll (w - 1) ++ tailOps, stkF,
          by rw [hOpsEq, List.append_assoc], ?_, hAlt, hInvF⟩
        rw [Stack.Eval.runOps_append, hRoll]
        exact hRunTail
      · simp only [hw, ↓reduceIte] at hChk
        have hNone : ∀ (ys : List Nat), (ys.foldl (init := (none : Option (StackMap × List STag))) fun acc (_ : Nat) =>
            match acc with
            | none => none
            | some (m, ts) =>
                if w - 1 < m.length then some (m.liftFromDepth (w - 1), liftSTagFromDepth ts (w - 1))
                else none) = none := by
          intro ys; induction ys with | nil => rfl | cons _ ys ih => exact ih
        rw [hNone xs] at hChk; cases hChk

theorem runOps_sinkResultBlockS {cp : ByteArray} {n sinkBelow : Nat} {sm : StackMap}
    {tags : List STag} {anf : ANF.Eval.State} {stk : StackState} {smF : StackMap} {tagsF : List STag}
    (hInv : StatefulInv cp sm tags anf stk)
    (hChk : sinkResultSTags n sinkBelow sm tags = some (smF, tagsF)) :
    let res := Lower.sinkResultBlock n sinkBelow sm
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stk = .ok stkF ∧
      stkF.altstack = stk.altstack ∧
      StatefulInv cp smF tagsF anf stkF := by
  unfold sinkResultSTags at hChk
  unfold Lower.sinkResultBlock
  by_cases hZero : (sinkBelow == 0) = true
  · simp only [hZero, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk ⊢
    obtain ⟨rfl, rfl⟩ := hChk
    exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
  · simp only [hZero, Bool.false_eq_true, ↓reduceIte] at hChk ⊢
    have ⟨hSmF, tailOps, stkF, hOpsEq, hRunTail, hAlt, hInvF⟩ :=
      runOps_sinkResultBlockS_fold (n + sinkBelow) (List.range sinkBelow) [] sm tags anf stk smF tagsF hInv hChk
    simp only [List.nil_append] at hOpsEq
    exact ⟨hSmF, stkF, by rw [hOpsEq]; exact hRunTail, hAlt, hInvF⟩

/-! ### Lockstep `alignInheritedLayout` & `reconcileAndAlignArm` for `STag` (Issue #178) -/

def applyAlignDepthsSTags : List Nat → StackMap → List STag → Option (StackMap × List STag)
  | [], sm, tags => some (sm, tags)
  | d :: ds, sm, tags =>
      if d < sm.length then
        applyAlignDepthsSTags ds (sm.liftFromDepth d) (liftSTagFromDepth tags d)
      else none

def alignInheritedLayoutSTags (parent : StackMap) (order : List String)
    (sm : StackMap) (tags : List STag) : Option (StackMap × List STag) :=
  applyAlignDepthsSTags (Lower.alignDepths parent order sm) sm tags

def reconcileAndAlignArmSTags (parent : StackMap) (order : List String)
    (sm : StackMap) (tags : List STag) (drops : List String) : Option (StackMap × List STag) :=
  match removeConsumedSTags sm tags drops with
  | none => none
  | some (smDrop, tagsDrop) => alignInheritedLayoutSTags parent order smDrop tagsDrop

private theorem applyAlignDepthsSTags_sm_eq :
    ∀ (ds : List Nat) (sm smF : StackMap) (tags tagsF : List STag),
      applyAlignDepthsSTags ds sm tags = some (smF, tagsF) →
      (Lower.applyAlignDepths ds sm).2 = smF
  | [], sm, smF, _, _, h => by
      simp only [applyAlignDepthsSTags, Option.some.injEq, Prod.mk.injEq] at h
      exact h.1
  | d :: ds, sm, smF, tags, tagsF, h => by
      unfold applyAlignDepthsSTags at h
      by_cases hd : d < sm.length
      · simp only [hd, ↓reduceIte] at h
        unfold Lower.applyAlignDepths; dsimp only
        exact applyAlignDepthsSTags_sm_eq ds (sm.liftFromDepth d) smF (liftSTagFromDepth tags d) tagsF h
      · simp [hd] at h

theorem reconcileAndAlignArmSTags_sm_eq {parent : StackMap} {order : List String}
    {sm smF : StackMap} {tags tagsF : List STag} {drops : List String}
    (h : reconcileAndAlignArmSTags parent order sm tags drops = some (smF, tagsF)) :
    (Lower.reconcileAndAlignArm parent order sm drops).2 = smF := by
  unfold reconcileAndAlignArmSTags at h
  cases hRm : removeConsumedSTags sm tags drops with
  | none => simp [hRm] at h
  | some pRm =>
      rcases pRm with ⟨smDrop, tagsDrop⟩
      simp only [hRm] at h
      have hSmDrop := removeConsumedSTags_sm_eq hRm
      unfold Lower.reconcileAndAlignArm Lower.alignInheritedLayout
      dsimp only
      rw [hSmDrop]
      exact applyAlignDepthsSTags_sm_eq _ smDrop smF tagsDrop tagsF h

private theorem runOps_applyAlignDepthsS {cp : ByteArray} :
    ∀ (ds : List Nat) (sm : StackMap) (tags : List STag)
      (anf : ANF.Eval.State) (stk : StackState) (smF : StackMap) (tagsF : List STag),
      StatefulInv cp sm tags anf stk →
      applyAlignDepthsSTags ds sm tags = some (smF, tagsF) →
      let res := Lower.applyAlignDepths ds sm
      res.2 = smF ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        StatefulInv cp smF tagsF anf stkF
  | [], sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      simp only [applyAlignDepthsSTags, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
  | d :: ds, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      unfold applyAlignDepthsSTags at hChk
      by_cases hd : d < sm.length
      · simp only [hd, ↓reduceIte] at hChk
        have hdS : d < stk.stack.length := by rw [hInv.lenEq]; exact hd
        have hRoll := runOps_reconcileRoll hdS
        have hInv1 := statefulInv_liftFromDepth hInv hd
        have ⟨hSmF, stkF, hRunRest, hAlt, hInvF⟩ :=
          runOps_applyAlignDepthsS ds (sm.liftFromDepth d) (liftSTagFromDepth tags d)
            anf { stk with stack := stk.stack[d]! :: stk.stack.eraseIdx d } smF tagsF hInv1 hChk
        unfold Lower.applyAlignDepths; dsimp only
        refine ⟨hSmF, stkF, ?_, hAlt, hInvF⟩
        rw [Stack.Eval.runOps_append, hRoll]
        exact hRunRest
      · simp [hd] at hChk

theorem runOps_reconcileAndAlignArmS {cp : ByteArray} {parent : StackMap} {order : List String}
    {sm : StackMap} {tags : List STag} {drops : List String}
    {anf : ANF.Eval.State} {stk : StackState} {smF : StackMap} {tagsF : List STag}
    (hInv : StatefulInv cp sm tags anf stk)
    (hChk : reconcileAndAlignArmSTags parent order sm tags drops = some (smF, tagsF)) :
    let res := Lower.reconcileAndAlignArm parent order sm drops
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stk = .ok stkF ∧
      stkF.altstack = stk.altstack ∧
      StatefulInv cp smF tagsF anf stkF := by
  unfold reconcileAndAlignArmSTags at hChk
  cases hRm : removeConsumedSTags sm tags drops with
  | none => simp [hRm] at hChk
  | some pRm =>
      rcases pRm with ⟨smDrop, tagsDrop⟩
      simp only [hRm] at hChk
      have ⟨hSmDrop, stk1, hRun1, hAlt1, hInv1⟩ := runOps_removeConsumedAtDepthsS hInv hRm
      have ⟨hSmF, stkF, hRun2, hAlt2, hInvF⟩ :=
        runOps_applyAlignDepthsS (Lower.alignDepths parent order smDrop) smDrop tagsDrop anf stk1 smF tagsF hInv1 hChk
      unfold Lower.reconcileAndAlignArm Lower.alignInheritedLayout
      dsimp only
      rw [hSmDrop]
      refine ⟨hSmF, stkF, ?_, by rw [hAlt2, hAlt1], hInvF⟩
      rw [Stack.Eval.runOps_append, hRun1]
      exact hRun2

def adoptDeclaredSTags (smParent : StackMap) (tagsWith : List STag) (results : List String) :
    Option (StackMap × List STag) :=
  let n := results.length
  let smWith := results.foldl StackMap.push smParent
  let st1 :=
    results.reverse.foldl
      (init := some (smWith, tagsWith, 0))
      fun acc name =>
        match acc with
        | none => none
        | some (m, ts, sink) =>
            match m.findFrom? n name with
            | some d =>
                if d < m.length then
                  some (m.removeAtDepth d, ts.eraseIdx d, if d - n < sink then sink - 1 else d - n)
                else none
            | none => some (m, ts, sink)
  match st1 with
  | none => none
  | some (m1, ts1, sinkBelow) =>
      if Lower.sinkWindowHasResultName n sinkBelow results m1 then none
      else sinkResultSTags n sinkBelow m1 ts1

private theorem adoptPhase1STags_fold_sm_eq (n : Nat) :
    ∀ (names : List String) (ops0 : List StackOp) (m0 m1 : StackMap) (t0 t1 : List STag) (sink0 sink1 : Nat),
      (names.foldl (init := some (m0, t0, sink0)) fun acc name =>
        match acc with
        | none => none
        | some (m, ts, sink) =>
            match m.findFrom? n name with
            | some d =>
                if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - n < sink then sink - 1 else d - n)
                else none
            | none => some (m, ts, sink)) = some (m1, t1, sink1) →
      let res := names.foldl (init := (ops0, m0, sink0)) fun (ops, m, sink) name =>
        match m.findFrom? n name with
        | some d => (ops ++ Lower.reconcileRoll d ++ [.drop], m.removeAtDepth d, if d - n < sink then sink - 1 else d - n)
        | none   => (ops, m, sink)
      res.2.1 = m1 ∧ res.2.2 = sink1
  | [], _, _, _, _, _, _, _, h => by
      simp only [List.foldl_nil, Option.some.injEq, Prod.mk.injEq] at h
      exact ⟨h.1, h.2.2⟩
  | nm :: nms, ops0, m0, m1, t0, t1, sink0, sink1, h => by
      simp only [List.foldl_cons] at h ⊢
      cases hFind : m0.findFrom? n nm with
      | none =>
          simp only [hFind] at h ⊢
          exact adoptPhase1STags_fold_sm_eq n nms ops0 m0 m1 t0 t1 sink0 sink1 h
      | some d =>
          simp only [hFind] at h ⊢
          by_cases hd : d < m0.length
          · simp only [hd, ↓reduceIte] at h
            exact adoptPhase1STags_fold_sm_eq n nms _ _ m1 _ t1 _ sink1 h
          · simp only [hd, ↓reduceIte] at h
            have hNone : ∀ (ys : List String), (ys.foldl (init := (none : Option (StackMap × List STag × Nat))) fun acc name =>
                match acc with
                | none => none
                | some (m, ts, sink) =>
                    match m.findFrom? n name with
                    | some d => if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - n < sink then sink - 1 else d - n) else none
                    | none => some (m, ts, sink)) = none := by
              intro ys; induction ys with | nil => rfl | cons _ ys ih => exact ih
            rw [hNone nms] at h; cases h

theorem adoptDeclaredSTags_sm_eq {smParent smF : StackMap} {tagsWith tagsF : List STag}
    {results : List String}
    (h : adoptDeclaredSTags smParent tagsWith results = some (smF, tagsF)) :
    (Lower.adoptDeclaredResults smParent results).2 = smF := by
  unfold adoptDeclaredSTags at h
  unfold Lower.adoptDeclaredResults
  dsimp only at h ⊢
  cases hP1 : (results.reverse.foldl (init := some (results.foldl StackMap.push smParent, tagsWith, 0)) fun acc name =>
      match acc with
      | none => none
      | some (m, ts, sink) =>
          match m.findFrom? results.length name with
          | some d => if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - results.length < sink then sink - 1 else d - results.length) else none
          | none => some (m, ts, sink)) with
  | none => simp [hP1] at h
  | some p1 =>
      rcases p1 with ⟨m1, ts1, sinkBelow⟩
      simp only [hP1] at h
      cases hWin : Lower.sinkWindowHasResultName results.length sinkBelow results m1 with
      | true => simp [hWin] at h
      | false =>
      simp only [hWin, Bool.false_eq_true, ↓reduceIte] at h
      have ⟨hM1, hS1⟩ := adoptPhase1STags_fold_sm_eq results.length results.reverse []
        (results.foldl StackMap.push smParent) m1 tagsWith ts1 0 sinkBelow hP1
      let stP1 := results.reverse.foldl (init := (([] : List StackOp), results.foldl StackMap.push smParent, 0))
        fun (ops, m, sink) name =>
          match m.findFrom? results.length name with
          | some d => (ops ++ Lower.reconcileRoll d ++ [.drop], m.removeAtDepth d, if d - results.length < sink then sink - 1 else d - results.length)
          | none   => (ops, m, sink)
      change (if Lower.sinkWindowHasResultName results.length stP1.2.2 results stP1.2.1
              then ([StackOp.opcode "OP_RUNAR_F0031_STALE_RESULT_LIFT"], stP1.2.1)
              else Lower.sinkResultBlock results.length stP1.2.2 stP1.2.1).2 = smF
      change stP1.2.1 = m1 at hM1
      change stP1.2.2 = sinkBelow at hS1
      rw [hM1, hS1]
      simp only [hWin, Bool.false_eq_true, ↓reduceIte]
      unfold sinkResultSTags at h
      unfold Lower.sinkResultBlock
      by_cases hZero : (sinkBelow == 0) = true
      · simp only [hZero, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at h ⊢; exact h.1
      · simp only [hZero, Bool.false_eq_true, ↓reduceIte] at h ⊢
        exact sinkResultSTags_fold_sm_eq (results.length + sinkBelow) _ [] m1 smF ts1 tagsF h

private theorem runOps_adoptPhase1S_fold {cp : ByteArray} (n : Nat) :
    ∀ (names : List String) (ops0 : List StackOp) (m0 : StackMap) (t0 : List STag) (sink0 : Nat)
      (anf : ANF.Eval.State) (stk0 : StackState) (m1 : StackMap) (t1 : List STag) (sink1 : Nat),
      StatefulInv cp m0 t0 anf stk0 →
      (names.foldl (init := some (m0, t0, sink0)) fun acc name =>
        match acc with
        | none => none
        | some (m, ts, sink) =>
            match m.findFrom? n name with
            | some d =>
                if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - n < sink then sink - 1 else d - n)
                else none
            | none => some (m, ts, sink)) = some (m1, t1, sink1) →
      let res := names.foldl (init := (ops0, m0, sink0)) fun (ops, m, sink) name =>
        match m.findFrom? n name with
        | some d => (ops ++ Lower.reconcileRoll d ++ [.drop], m.removeAtDepth d, if d - n < sink then sink - 1 else d - n)
        | none   => (ops, m, sink)
      res.2.1 = m1 ∧ res.2.2 = sink1 ∧
      ∃ (tailOps : List StackOp) (stk1 : StackState),
        res.1 = ops0 ++ tailOps ∧
        runOps tailOps stk0 = .ok stk1 ∧
        stk1.altstack = stk0.altstack ∧
        StatefulInv cp m1 t1 anf stk1
  | [], ops0, m0, t0, sink0, anf, stk0, m1, t1, sink1, hInv, hChk => by
      simp only [List.foldl_nil, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl, rfl⟩ := hChk
      exact ⟨rfl, rfl, [], stk0, by simp, Stack.Eval.runOps_nil stk0, rfl, hInv⟩
  | nm :: nms, ops0, m0, t0, sink0, anf, stk0, m1, t1, sink1, hInv, hChk => by
      simp only [List.foldl_cons] at hChk ⊢
      cases hFind : m0.findFrom? n nm with
      | none =>
          simp only [hFind] at hChk ⊢
          exact runOps_adoptPhase1S_fold n nms ops0 m0 t0 sink0 anf stk0 m1 t1 sink1 hInv hChk
      | some d =>
          simp only [hFind] at hChk ⊢
          by_cases hd : d < m0.length
          · simp only [hd, ↓reduceIte] at hChk
            have hdS : d < stk0.stack.length := by rw [hInv.lenEq]; exact hd
            have hDrop := runOps_reconcileRoll_dropS hdS
            have hInvNext := statefulInv_removeAtDepth hInv d
            have ⟨hM1, hS1, tailOps, stk1, hOpsEq, hRunTail, hAlt, hInv1⟩ :=
              runOps_adoptPhase1S_fold n nms (ops0 ++ Lower.reconcileRoll d ++ [.drop])
                (m0.removeAtDepth d) (t0.eraseIdx d) (if d - n < sink0 then sink0 - 1 else d - n)
                anf { stk0 with stack := stk0.stack.eraseIdx d } m1 t1 sink1 hInvNext hChk
            refine ⟨hM1, hS1, (Lower.reconcileRoll d ++ [.drop]) ++ tailOps, stk1,
              by rw [hOpsEq]; simp [List.append_assoc], ?_, hAlt, hInv1⟩
            rw [Stack.Eval.runOps_append, hDrop]
            exact hRunTail
          · simp only [hd, ↓reduceIte] at hChk
            have hNone : ∀ (ys : List String), (ys.foldl (init := (none : Option (StackMap × List STag × Nat))) fun acc name =>
                match acc with
                | none => none
                | some (m, ts, sink) =>
                    match m.findFrom? n name with
                    | some d => if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - n < sink then sink - 1 else d - n) else none
                    | none => some (m, ts, sink)) = none := by
              intro ys; induction ys with | nil => rfl | cons _ ys ih => exact ih
            rw [hNone nms] at hChk; cases hChk

theorem runOps_adoptDeclaredResultsS {cp : ByteArray} {smParent : StackMap}
    {tagsWith : List STag} {results : List String} {anf : ANF.Eval.State}
    {stkWith : StackState} {smF : StackMap} {tagsF : List STag}
    (hInv : StatefulInv cp (results.foldl StackMap.push smParent) tagsWith anf stkWith)
    (hChk : adoptDeclaredSTags smParent tagsWith results = some (smF, tagsF)) :
    let res := Lower.adoptDeclaredResults smParent results
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stkWith = .ok stkF ∧
      stkF.altstack = stkWith.altstack ∧
      StatefulInv cp smF tagsF anf stkF := by
  unfold adoptDeclaredSTags at hChk
  unfold Lower.adoptDeclaredResults
  dsimp only at hChk ⊢
  cases hP1 : (results.reverse.foldl (init := some (results.foldl StackMap.push smParent, tagsWith, 0)) fun acc name =>
      match acc with
      | none => none
      | some (m, ts, sink) =>
          match m.findFrom? results.length name with
          | some d => if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - results.length < sink then sink - 1 else d - results.length) else none
          | none => some (m, ts, sink)) with
  | none => simp [hP1] at hChk
  | some p1 =>
      rcases p1 with ⟨m1, ts1, sinkBelow⟩
      simp only [hP1] at hChk
      cases hWin : Lower.sinkWindowHasResultName results.length sinkBelow results m1 with
      | true => simp [hWin] at hChk
      | false =>
      simp only [hWin, Bool.false_eq_true, ↓reduceIte] at hChk
      have ⟨hM1, hS1, p1Ops, stk1, hP1Ops, hRun1, hAlt1, hInv1⟩ :=
        runOps_adoptPhase1S_fold results.length results.reverse []
          (results.foldl StackMap.push smParent) tagsWith 0 anf stkWith m1 ts1 sinkBelow hInv hP1
      simp only [List.nil_append] at hP1Ops
      let stP1 := results.reverse.foldl (init := (([] : List StackOp), results.foldl StackMap.push smParent, 0))
        fun (ops, m, sink) name =>
          match m.findFrom? results.length name with
          | some d => (ops ++ Lower.reconcileRoll d ++ [.drop], m.removeAtDepth d, if d - results.length < sink then sink - 1 else d - results.length)
          | none   => (ops, m, sink)
      change (if Lower.sinkWindowHasResultName results.length stP1.2.2 results stP1.2.1
              then ([StackOp.opcode "OP_RUNAR_F0031_STALE_RESULT_LIFT"], stP1.2.1)
              else Lower.sinkResultBlock results.length stP1.2.2 stP1.2.1).2 = smF ∧
        ∃ stkF, runOps (stP1.1 ++ (if Lower.sinkWindowHasResultName results.length stP1.2.2 results stP1.2.1
              then ([StackOp.opcode "OP_RUNAR_F0031_STALE_RESULT_LIFT"], stP1.2.1)
              else Lower.sinkResultBlock results.length stP1.2.2 stP1.2.1).1) stkWith = .ok stkF ∧
          stkF.altstack = stkWith.altstack ∧ StatefulInv cp smF tagsF anf stkF
      change stP1.1 = p1Ops at hP1Ops
      change stP1.2.1 = m1 at hM1
      change stP1.2.2 = sinkBelow at hS1
      rw [hP1Ops, hM1, hS1]
      simp only [hWin, Bool.false_eq_true, ↓reduceIte]
      have ⟨hSmF, stkF, hRun2, hAlt2, hInvF⟩ := runOps_sinkResultBlockS hInv1 hChk
      refine ⟨hSmF, stkF, ?_, by rw [hAlt2, hAlt1], hInvF⟩
      rw [Stack.Eval.runOps_append, hRun1]
      exact hRun2

/-! ### `ifWithoutElseCopyPad` and `elseSynth` for `STag` -/

theorem runOps_elseSynthS {cp : ByteArray} {smBranch : StackMap} {tagsBranch : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {d : Nat} {topName : String} {tagD : STag}
    (hInv : StatefulInv cp smBranch tagsBranch anf stk)
    (hDep : smBranch.depth? topName = some d)
    (hTag : tagsBranch[d]? = some tagD) :
    let elseSynth : List StackOp :=
      if d == 0 then [.dup] else if d == 1 then [.over] else [.pickStruct d]
    ∃ stk',
      runOps elseSynth stk = .ok stk' ∧
      stk'.altstack = stk.altstack ∧
      StatefulInv cp (some topName :: smBranch) (tagD :: tagsBranch) anf stk' := by
  have ⟨hDLt, hGetSm⟩ := depth?_some_getElem? hDep
  have hDLtS : d < stk.stack.length := by rw [hInv.lenEq]; exact hDLt
  have hInvPush : StatefulInv cp (some topName :: smBranch) (tagD :: tagsBranch) anf
      (stk.push stk.stack[d]!) := by
    refine ⟨by simp [StackState.push, hInv.lenEq], by simp [hInv.tagsLenEq], ?_, hInv.txCtxEq⟩
    intro i nm hi
    cases i with
    | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at hi ⊢
        subst hi
        have hSlot := hInv.slotEq d topName hGetSm
        simp only [hTag] at hSlot
        rw [StackState.push]; simp only [List.getElem?_cons_zero]
        rw [getElem!_pos stk.stack d hDLtS]
        rw [List.getElem?_eq_getElem hDLtS] at hSlot
        exact hSlot
    | succ j =>
        simp only [StackState.push, List.getElem?_cons_succ] at hi ⊢
        exact hInv.slotEq j nm hi
  refine ⟨stk.push stk.stack[d]!, ?_, rfl, hInvPush⟩
  cases stk with | mk st alt o p pre =>
  simp only at hDLtS ⊢
  cases d with
  | zero =>
      cases st with
      | nil => simp at hDLtS
      | cons v0 rest => simp [runOps, stepNonIf, Stack.Eval.applyDup, StackState.push]
  | succ d1 =>
      cases d1 with
      | zero =>
          cases st with
          | nil => simp at hDLtS
          | cons v0 r0 =>
              cases r0 with
              | nil => simp at hDLtS
              | cons v1 r1 => simp [runOps, stepNonIf, Stack.Eval.applyOver, StackState.push]
      | succ d2 =>
          have hNe0 : (d2 + 2 == 0) = false := beq_eq_false_iff_ne.mpr (by omega)
          have hNe1 : (d2 + 2 == 1) = false := beq_eq_false_iff_ne.mpr (by omega)
          have hNotGe : ¬(d2 + 1 + 1 ≥ st.length) := by omega
          simp only [hNe0, hNe1, Bool.false_eq_true, ↓reduceIte]
          rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
          simp [stepNonIf, Stack.Eval.applyPickStruct, Stack.Eval.runOps_nil, hNotGe]

def ifWithoutElseCopyPadSTags (smThn : StackMap) :
    Nat → StackMap → List STag → (StackMap × List STag)
  | 0, smEls, tagsEls => (smEls, tagsEls)
  | d + 1, smEls, tagsEls =>
      let (smNext, tagsNext) :=
        match smThn[d]? with
        | some (some nm) =>
            match smEls.depth? nm with
            | some vd => (smEls.push nm, tagsEls[vd]?.getD .dead :: tagsEls)
            | none => (smEls.pushAnon, .dead :: tagsEls)
        | _ => (smEls.pushAnon, .dead :: tagsEls)
      ifWithoutElseCopyPadSTags smThn d smNext tagsNext

theorem ifWithoutElseCopyPadSTags_sm_eq (smThn : StackMap) :
    ∀ (deficit : Nat) (smEls : StackMap) (tagsEls : List STag),
      (Lower.ifWithoutElseCopyPad smThn deficit smEls).2 =
      (ifWithoutElseCopyPadSTags smThn deficit smEls tagsEls).1
  | 0, _, _ => rfl
  | d + 1, smEls, tagsEls => by
      unfold Lower.ifWithoutElseCopyPad ifWithoutElseCopyPadSTags
      dsimp only
      cases hS : smThn[d]? with
      | none => simp only []; exact ifWithoutElseCopyPadSTags_sm_eq smThn d _ _
      | some s =>
          cases s with
          | none => simp only []; exact ifWithoutElseCopyPadSTags_sm_eq smThn d _ _
          | some nm =>
              cases hD : smEls.depth? nm with
              | none => simp only [hD]; exact ifWithoutElseCopyPadSTags_sm_eq smThn d _ _
              | some vd =>
                  cases vd with
                  | zero => simp only [hD]; exact ifWithoutElseCopyPadSTags_sm_eq smThn d _ _
                  | succ vd1 =>
                      cases vd1 with
                      | zero => simp only [hD]; exact ifWithoutElseCopyPadSTags_sm_eq smThn d _ _
                      | succ _ => simp only [hD]; exact ifWithoutElseCopyPadSTags_sm_eq smThn d _ _

theorem runOps_ifWithoutElseCopyPadS {cp : ByteArray} (smThn : StackMap) :
    ∀ (deficit : Nat) (smEls : StackMap) (tagsEls : List STag)
      (anf : ANF.Eval.State) (stk : StackState),
      StatefulInv cp smEls tagsEls anf stk →
      let res := Lower.ifWithoutElseCopyPad smThn deficit smEls
      let tr := ifWithoutElseCopyPadSTags smThn deficit smEls tagsEls
      res.2 = tr.1 ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        StatefulInv cp tr.1 tr.2 anf stkF
  | 0, smEls, tagsEls, anf, stk, hInv =>
      ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, hInv⟩
  | d + 1, smEls, tagsEls, anf, stk, hInv => by
      unfold Lower.ifWithoutElseCopyPad ifWithoutElseCopyPadSTags
      dsimp only
      cases hSlot : smThn[d]? with
      | none =>
          simp only []
          have hInv1 := statefulInv_pushAnon hInv (.vBytes ByteArray.empty)
          have ⟨hSmR, stkF, hRunR, hAltR, hInvF⟩ :=
            runOps_ifWithoutElseCopyPadS smThn d smEls.pushAnon (.dead :: tagsEls)
              anf (stk.push (.vBytes ByteArray.empty)) hInv1
          refine ⟨hSmR, stkF, ?_, hAltR, hInvF⟩
          rw [Stack.Eval.runOps_append]
          have hP : runOps [.push (.bytes ByteArray.empty)] stk = .ok (stk.push (.vBytes ByteArray.empty)) := by
            simp [runOps, stepNonIf]
          rw [hP]; exact hRunR
      | some s =>
          cases s with
          | none =>
              simp only []
              have hInv1 := statefulInv_pushAnon hInv (.vBytes ByteArray.empty)
              have ⟨hSmR, stkF, hRunR, hAltR, hInvF⟩ :=
                runOps_ifWithoutElseCopyPadS smThn d smEls.pushAnon (.dead :: tagsEls)
                  anf (stk.push (.vBytes ByteArray.empty)) hInv1
              refine ⟨hSmR, stkF, ?_, hAltR, hInvF⟩
              rw [Stack.Eval.runOps_append]
              have hP : runOps [.push (.bytes ByteArray.empty)] stk = .ok (stk.push (.vBytes ByteArray.empty)) := by
                simp [runOps, stepNonIf]
              rw [hP]; exact hRunR
          | some nm =>
              cases hDep : smEls.depth? nm with
              | none =>
                  simp only [hDep]
                  have hInv1 := statefulInv_pushAnon hInv (.vBytes ByteArray.empty)
                  have ⟨hSmR, stkF, hRunR, hAltR, hInvF⟩ :=
                    runOps_ifWithoutElseCopyPadS smThn d smEls.pushAnon (.dead :: tagsEls)
                      anf (stk.push (.vBytes ByteArray.empty)) hInv1
                  refine ⟨hSmR, stkF, ?_, hAltR, hInvF⟩
                  rw [Stack.Eval.runOps_append]
                  have hP : runOps [.push (.bytes ByteArray.empty)] stk = .ok (stk.push (.vBytes ByteArray.empty)) := by
                    simp [runOps, stepNonIf]
                  rw [hP]; exact hRunR
              | some vd =>
                  simp only [hDep]
                  have ⟨hVdLt, _⟩ := depth?_some_getElem? hDep
                  have hVdT : vd < tagsEls.length := by rw [hInv.tagsLenEq]; exact hVdLt
                  have hTagEq : tagsEls[vd]? = some (tagsEls[vd]?.getD .dead) := by
                    rw [List.getElem?_eq_getElem hVdT]; rfl
                  obtain ⟨stk1, hRun1, hAlt1, hInv1⟩ := runOps_elseSynthS hInv hDep hTagEq
                  have ⟨hSmR, stkF, hRunR, hAltR, hInvF⟩ :=
                    runOps_ifWithoutElseCopyPadS smThn d (smEls.push nm) (tagsEls[vd]?.getD .dead :: tagsEls)
                      anf stk1 hInv1
                  cases vd with
                  | zero =>
                      simp only [beq_self_eq_true, ↓reduceIte] at hRun1
                      refine ⟨hSmR, stkF, ?_, by rw [hAltR, hAlt1], hInvF⟩
                      rw [Stack.Eval.runOps_append, hRun1]; exact hRunR
                  | succ vd1 =>
                      cases vd1 with
                      | zero =>
                          simp only [show (1 == 0) = false by decide, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte] at hRun1
                          refine ⟨hSmR, stkF, ?_, by rw [hAltR, hAlt1], hInvF⟩
                          rw [Stack.Eval.runOps_append, hRun1]; exact hRunR
                      | succ vd2 =>
                          simp only [beq_eq_false_iff_ne.mpr (show vd2 + 2 ≠ 0 by omega),
                            beq_eq_false_iff_ne.mpr (show vd2 + 2 ≠ 1 by omega), Bool.false_eq_true, ↓reduceIte] at hRun1
                          refine ⟨hSmR, stkF, ?_, by rw [hAltR, hAlt1], hInvF⟩
                          change runOps ([StackOp.pickStruct (vd2 + 1 + 1)] ++ (Lower.ifWithoutElseCopyPad smThn d (smEls.push nm)).1) stk = .ok stkF
                          rw [Stack.Eval.runOps_append, hRun1]; exact hRunR

/-! ## 4. Full Stateful `ifVal` Post-Branch Checker, Shape & Simulation Theorems -/

/-- Decidable stateful post-branch reconciliation checker mirroring all 5 paths of
`ControlFlow.lowerIfValPost` over `SCheckState` (`STag`, `untouched`, `γProp`, `γB`). -/
def checkStatefulIfValPost (smBranch : StackMap) (tBranch : List STag)
    (stParent stThn stEls : SCheckState) (bn : String)
    (thn els : List ANFBinding) (results : List String)
    (props : List ANFProperty := []) (innerProtected : List String := []) : Option SCheckState :=
  let uJoin := stThn.untouched.filter fun p => stEls.untouched.contains p
  let γPropJoin := intersectTypes stThn.γProp stEls.γProp
  match ifValShadowRebind smBranch stThn.sm els with
  | some (_, d, topName) =>
      if !els.isEmpty then none
      else
        match smBranch.depth? topName, tBranch[d]? with
        | some d', some tagD =>
            if d' == d && tagD != .dead && stThn.sm.length == smBranch.length + 1 then
              let smCleaned : StackMap := (smBranch.removeAtDepth d).push topName
              let tagsMerged := mergeSlotSTags smCleaned
                (stThn.sm.eraseIdx (d + 1)) (stThn.tags.eraseIdx (d + 1))
                ((some topName :: smBranch).eraseIdx (d + 1)) ((tagD :: tBranch).eraseIdx (d + 1))
              some { stParent with
                sm := smCleaned
                tags := maskBindTags smCleaned tagsMerged bn
                untouched := stThn.untouched.filter fun p => stParent.untouched.contains p
                γProp := intersectTypes stThn.γProp stParent.γProp
                γB := (intersectTypes stThn.γB stParent.γB).filter (fun p => p.1 != bn) }
            else none
        | _, _ => none
  | none =>
      let dropsForEls := Lower.consumedNamesMulti smBranch stEls.sm stThn.sm
      let dropsForThn := Lower.consumedNamesMulti smBranch stThn.sm stEls.sm
      let inhOrder := Lower.parentOrder smBranch (Lower.removeConsumedAtDepths stThn.sm dropsForThn).2
      match reconcileAndAlignArmSTags smBranch inhOrder stEls.sm stEls.tags dropsForEls,
            reconcileAndAlignArmSTags smBranch inhOrder stThn.sm stThn.tags dropsForThn with
      | some (smElsAfter, tagsElsAfter), some (smThnAfter, tagsThnAfter) =>
          match results with
          | [] =>
              match els with
              | [] =>
                  let inhModel := Lower.inheritedModel smBranch smThnAfter
                  let (smElsPad, tagsElsPad) :=
                    padArmSTags false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length)
                      smElsAfter tagsElsAfter
                  let (smThnPad, tagsThnPad) :=
                    padArmSTags false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length)
                      smThnAfter tagsThnAfter
                  let parentConsumed := Lower.lostNamesMulti smBranch smThnPad
                  let smParentRec := Lower.removeNames smBranch parentConsumed
                  match Lower.ifWithoutElseMultiResults smParentRec smThnAfter with
                  | some k =>
                      let (smElsCopy, tagsElsCopy) :=
                        ifWithoutElseCopyPadSTags smThnAfter
                          (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      let armNames := Lower.armResultNames smThnAfter bn k
                      let smWith := armNames.foldl StackMap.push smParentRec
                      if smThnPad.length == smWith.length && smElsCopy.length == smWith.length then
                        let tagsWith := mergeSlotSTags smWith smThnPad tagsThnPad smElsCopy tagsElsCopy
                        match adoptDeclaredSTags smParentRec tagsWith armNames with
                        | none => none
                        | some (smPostIf, tagsPostIf) =>
                            some { stParent with
                              sm := smPostIf
                              tags := maskBindTags smPostIf tagsPostIf bn
                              untouched := uJoin
                              γProp := γPropJoin
                              γB := (intersectTypes stThn.γB stEls.γB).filter (fun p => p.1 != bn) }
                      else none
                  | none =>
                      match Lower.ifWithoutElseCopy bn smParentRec smThnAfter smElsAfter with
                      | some (vd, staleD, nm) =>
                          match smElsAfter.depth? nm, tagsElsAfter[vd]? with
                          | some vd', some tagVd =>
                              let smWith := smParentRec.push nm
                              if vd' == vd && decide (staleD < smWith.length) &&
                                 smThnPad.length == smWith.length &&
                                 smElsAfter.length + 1 == smWith.length then
                                let smPostIf := smWith.removeAtDepth staleD
                                let tagsMerged := mergeSlotSTags smPostIf
                                  (smThnPad.eraseIdx staleD) (tagsThnPad.eraseIdx staleD)
                                  ((some nm :: smElsAfter).eraseIdx staleD) ((tagVd :: tagsElsAfter).eraseIdx staleD)
                                some { stParent with
                                  sm := smPostIf
                                  tags := maskBindTags smPostIf tagsMerged bn
                                  untouched := uJoin
                                  γProp := γPropJoin
                                  γB := (intersectTypes stThn.γB stEls.γB).filter (fun p => p.1 != bn) }
                              else none
                          | _, _ => none
                      | none =>
                          if !(decide (smThnPad.length > smParentRec.length)) &&
                             smThnPad.length == smParentRec.length &&
                             smElsPad.length == smParentRec.length then
                            let tagsMerged := mergeSlotSTags smParentRec smThnPad tagsThnPad smElsPad tagsElsPad
                            some { stParent with
                              sm := smParentRec
                              tags := maskBindTags smParentRec tagsMerged bn
                              untouched := uJoin
                              γProp := γPropJoin
                              γB := (intersectTypes stThn.γB stEls.γB).filter (fun p => p.1 != bn) }
                          else none
              | _ :: _ =>
                  let inhModel := Lower.inheritedModel smBranch smThnAfter
                  let padsBelow := !thn.isEmpty
                  let (smElsPad, tagsElsPad) :=
                    padArmSTags padsBelow (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length)
                      smElsAfter tagsElsAfter
                  let (smThnPad, tagsThnPad) :=
                    padArmSTags padsBelow (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length)
                      smThnAfter tagsThnAfter
                  let parentConsumed := Lower.lostNamesMulti smBranch smThnPad
                  let smParentRec := Lower.removeNames smBranch parentConsumed
                  if smThnPad.length > smParentRec.length then
                    if Lower.hasStaleFallbackAdopt props bn innerProtected smParentRec smThnPad smElsPad then
                      none
                    else
                    match thn.getLast?, els.getLast?, smThnPad, smElsPad, tagsThnPad, tagsElsPad with
                    | some bT, some bE, some nT :: smTailT, some nE :: smTailE, .bind :: tTailT, .bind :: tTailE =>
                        if nT == bT.name && nE == bE.name &&
                           smTailT.length == smParentRec.length &&
                           smTailE.length == smParentRec.length then
                          match lookupType stThn.γB bT.name, lookupType stEls.γB bE.name with
                          | some tResT, some tResE =>
                              if tResT == tResE then
                                let tagsTail := mergeSlotSTags smParentRec smTailT tTailT smTailE tTailE
                                some { stParent with
                                  sm := smParentRec.push bn
                                  tags := .bind :: maskBindTags smParentRec tagsTail bn
                                  untouched := uJoin
                                  γProp := γPropJoin
                                  γB := (bn, tResT) :: intersectTypes stThn.γB stEls.γB }
                              else none
                          | _, _ => none
                        else none
                    | _, _, _, _, _, _ => none
                  else
                    if smThnPad.length == smParentRec.length &&
                       smElsPad.length == smParentRec.length then
                      let tagsMerged := mergeSlotSTags smParentRec smThnPad tagsThnPad smElsPad tagsElsPad
                      some { stParent with
                        sm := smParentRec
                        tags := maskBindTags smParentRec tagsMerged bn
                        untouched := uJoin
                        γProp := γPropJoin
                        γB := (intersectTypes stThn.γB stEls.γB).filter (fun p => p.1 != bn) }
                    else none
          | _ :: _ =>
              let nDeclared := results.length
              let consumedFromParent := Lower.consumedCount smBranch smThnAfter
              let targetDepth := smBranch.length - consumedFromParent + nDeclared
              if Lower.trimArmHasDoomedProtected innerProtected results nDeclared targetDepth smThnAfter.length smThnAfter ||
                  Lower.trimArmHasDoomedProtected innerProtected results nDeclared targetDepth smElsAfter.length smElsAfter then
                none
              else
              match trimArmSTags nDeclared targetDepth smThnAfter.length smThnAfter tagsThnAfter,
                    trimArmSTags nDeclared targetDepth smElsAfter.length smElsAfter tagsElsAfter with
              | some (smThnTrim, tagsThnTrim), some (smElsTrim, tagsElsTrim) =>
                  let (smElsTrimPad, tagsElsTrimPad) :=
                    padArmSTags false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim
                  let (smThnTrimPad, tagsThnTrimPad) :=
                    padArmSTags false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim
                  let parentConsumedTrim := Lower.lostNamesMulti smBranch smThnTrimPad
                  let smParentTrimmed := Lower.removeNames smBranch parentConsumedTrim
                  let stillHeldTrim := smThnTrimPad.names
                  match restoreInheritedLayoutSTags smParentTrimmed stillHeldTrim smThnTrimPad tagsThnTrimPad,
                        restoreInheritedLayoutSTags smParentTrimmed stillHeldTrim smElsTrimPad tagsElsTrimPad with
                  | some (smThnRest, tagsThnRest), some (smElsRest, tagsElsRest) =>
                      let smWith := results.foldl StackMap.push smParentTrimmed
                      -- Note: when `els` is empty and no cleanup/trim/pad ops were emitted,
                      -- `elseResultOpt = none`, so `elsRestoreOps'` is NOT emitted; require
                      -- `elsRestoreOps'.isEmpty` whenever `els` might produce an empty `elsResultOps`!
                      let elsRestOpsEmpty :=
                        (Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim smElsTrimPad).1.isEmpty
                      if elsRestOpsEmpty &&
                         smThnRest.length == smWith.length &&
                         smElsRest.length == smWith.length then
                        let tagsWith := mergeSlotSTags smWith smThnRest tagsThnRest smElsRest tagsElsRest
                        match adoptDeclaredSTags smParentTrimmed tagsWith results with
                        | none => none
                        | some (smPostIf, tagsPostIf) =>
                            some { stParent with
                              sm := smPostIf
                              tags := maskBindTags smPostIf tagsPostIf bn
                              untouched := uJoin
                              γProp := γPropJoin
                              γB := (intersectTypes stThn.γB stEls.γB).filter (fun p => p.1 != bn) }
                      else none
                  | _, _ => none
              | _, _ => none
      | _, _ => none

private theorem structureFlatIfs_ifPost_helper
    {condOps thnOps elsOps thnOpsS elsOpsS postOps : List StackOp}
    (hCond : structureFlatIfs condOps = some condOps)
    (hThn : structureFlatIfs thnOps = some thnOpsS)
    (hEls : structureFlatIfs elsOps = some elsOpsS)
    (hPost : structureFlatIfs postOps = some postOps)
    (elseOpt : Option (List StackOp))
    (hOpt : elseOpt = none ∨ elseOpt = some elsOps) :
    ∃ opsS,
      structureFlatIfs (condOps ++ [.ifOp thnOps elseOpt] ++ postOps) = some opsS ∧
      opsS = condOps ++ [.ifOp thnOpsS (match elseOpt with | none => none | some _ => some elsOpsS)] ++ postOps := by
  rcases hOpt with rfl | rfl
  · refine ⟨_, structureFlatIfs_append (structureFlatIfs_append hCond (structureFlatIfs_ifOp_none hThn)) hPost, rfl⟩
  · refine ⟨_, structureFlatIfs_append (structureFlatIfs_append hCond (structureFlatIfs_ifOp_some hThn hEls)) hPost, rfl⟩

/-- Combined shape & `structureFlatIfs` theorem for `lowerIfValPost` under `checkStatefulIfValPost`. -/
theorem lowerStateful_ifValPost_sm_struct
    (condOps : List StackOp) (smBranch : StackMap) (tBranch : List STag)
    (thnOps : List StackOp) (smThn : StackMap)
    (elsOps : List StackOp) (smEls : StackMap)
    (stParent stThn stEls stOut : SCheckState)
    (bn : String) (thn els : List ANFBinding) (results : List String)
    (props : List ANFProperty := []) (innerProtected : List String := [])
    (hNoCond : noFlatIfTokens condOps = true)
    (hSmThn : smThn = stThn.sm) (hSmEls : smEls = stEls.sm)
    (hThnS : ∃ thnS, structureFlatIfs thnOps = some thnS)
    (hElsS : ∃ elsS, structureFlatIfs elsOps = some elsS)
    (hChk : checkStatefulIfValPost smBranch tBranch stParent stThn stEls bn thn els results props innerProtected = some stOut) :
    let res := lowerIfValPost condOps smBranch thnOps smThn elsOps smEls stParent.localBindings bn thn els results props innerProtected
    res.2.1 = stOut.sm ∧ res.2.2 = stOut.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS := by
  subst hSmThn; subst hSmEls
  obtain ⟨thnS, hThnS⟩ := hThnS
  obtain ⟨elsS, hElsS⟩ := hElsS
  have hCondS : structureFlatIfs condOps = some condOps := structureFlatIfs_of_noFlatIfTokens hNoCond
  unfold checkStatefulIfValPost at hChk
  unfold lowerIfValPost
  dsimp only at hChk ⊢
  cases hSr : ifValShadowRebind smBranch stThn.sm els with
  | some tri =>
      rcases tri with ⟨smB, d, topName⟩
      simp only [hSr] at hChk ⊢
      cases hElsEmpty : els.isEmpty with
      | false => simp [hElsEmpty] at hChk
      | true =>
          simp only [hElsEmpty, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hDep : smBranch.depth? topName with
          | none => simp [hDep] at hChk
          | some d' =>
              cases hTag : tBranch[d]? with
              | none => simp [hDep, hTag] at hChk
              | some tagD =>
                  simp only [hDep, hTag] at hChk
                  by_cases hC : (d' == d && tagD != .dead && stThn.sm.length == smBranch.length + 1) = true
                  · simp only [hC, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                    have hElseNo : noFlatIfTokens (if d == 0 then [.dup] else if d == 1 then [.over] else [.pickStruct d]) = true := by
                      cases d with | zero => simp [noFlatIfTokens] | succ d1 => cases d1 <;> simp [noFlatIfTokens]
                    have hCleanNo : noFlatIfTokens (if d == 0 then [.nip] else Lower.reconcileRoll (d + 1) ++ [.drop]) = true := by
                      cases d with
                      | zero => simp [noFlatIfTokens]
                      | succ _ =>
                          simp only [Nat.succ_ne_zero, beq_iff_eq, ↓reduceIte]
                          rw [noFlatIfTokens_append, noFlatIfTokens_reconcileRoll]; simp [noFlatIfTokens]
                    exact ⟨rfl, rfl, _,
                      structureFlatIfs_append
                        (structureFlatIfs_append hCondS
                          (structureFlatIfs_ifOp_some hThnS (structureFlatIfs_of_noFlatIfTokens hElseNo)))
                        (structureFlatIfs_of_noFlatIfTokens hCleanNo)⟩
                  · simp [hC] at hChk
  | none =>
      simp only [hSr] at hChk ⊢
      let dropsForEls := Lower.consumedNamesMulti smBranch stEls.sm stThn.sm
      let dropsForThn := Lower.consumedNamesMulti smBranch stThn.sm stEls.sm
      let inhOrder := Lower.parentOrder smBranch (Lower.removeConsumedAtDepths stThn.sm dropsForThn).2
      cases hElsRm : reconcileAndAlignArmSTags smBranch inhOrder stEls.sm stEls.tags dropsForEls with
      | none => simp only [dropsForEls, dropsForThn, inhOrder, hElsRm] at hChk; cases hChk
      | some pEls =>
          rcases pEls with ⟨smElsAfter, tagsElsAfter⟩
          cases hThnRm : reconcileAndAlignArmSTags smBranch inhOrder stThn.sm stThn.tags dropsForThn with
          | none => simp only [dropsForEls, dropsForThn, inhOrder, hElsRm, hThnRm] at hChk; cases hChk
          | some pThn =>
              rcases pThn with ⟨smThnAfter, tagsThnAfter⟩
              simp only [dropsForEls, dropsForThn, inhOrder, hElsRm, hThnRm] at hChk
              have hElsRmEq : (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2 = smElsAfter :=
                reconcileAndAlignArmSTags_sm_eq hElsRm
              have hThnRmEq : (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2 = smThnAfter :=
                reconcileAndAlignArmSTags_sm_eq hThnRm
              have hThnCleanS := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn)
              have hElsCleanS := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls)
              cases results with
              | nil =>
                  cases els with
                  | nil =>
                      dsimp only at hChk ⊢
                      have hPadsEq : (([] : List String).isEmpty && !thn.isEmpty && !([] : List ANFBinding).isEmpty) = false := by simp
                      let inhModel := Lower.inheritedModel smBranch smThnAfter
                      let pEP := padArmSTags false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      let pTP := padArmSTags false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      let smThnPad := pTP.1
                      let smParentRec := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnPad)
                      have hThnPadEq := padArmSTags_sm_eq false (smThnAfter == inhModel)
                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      have hThnFinalS := structureFlatIfs_append (structureFlatIfs_append hThnS hThnCleanS)
                        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter))
                      have hElsFinalS := structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter))
                      rw [hPadsEq, hElsRmEq, hThnRmEq, hThnPadEq]
                      cases hMulti : Lower.ifWithoutElseMultiResults smParentRec smThnAfter with
                      | some k =>
                          dsimp only [smParentRec, smThnPad, pTP, inhModel] at hMulti
                          rw [hMulti] at hChk
                          dsimp only at hChk ⊢
                          let pEC := ifWithoutElseCopyPadSTags smThnAfter (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                          let armNames := Lower.armResultNames smThnAfter bn k
                          let smWith := armNames.foldl StackMap.push smParentRec
                          by_cases hLenOk : (smThnPad.length == smWith.length && pEC.1.length == smWith.length) = true
                          · rw [if_pos hLenOk] at hChk
                            cases hAd : adoptDeclaredSTags smParentRec
                                (mergeSlotSTags smWith smThnPad pTP.2 pEC.1 pEC.2) armNames with
                            | none =>
                                dsimp only [smParentRec, smThnPad, pTP, pEC, armNames, smWith, inhModel] at hAd
                                rw [hAd] at hChk; cases hChk
                            | some pAd =>
                                rcases pAd with ⟨smPostIf, tagsPostIf⟩
                                dsimp only [smParentRec, smThnPad, pTP, pEC, armNames, smWith, inhModel] at hAd
                                rw [hAd] at hChk
                                simp only [Option.some.injEq] at hChk; subst hChk
                                have hElsCopyS := structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                                  (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_ifWithoutElseCopyPad smThnAfter (smThnAfter.length - smElsAfter.length) smElsAfter))
                                have hAdoptS := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_adoptDeclaredResults smParentRec armNames)
                                have hAll := structureFlatIfs_append
                                  (structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnFinalS hElsCopyS))
                                  hAdoptS
                                refine ⟨adoptDeclaredSTags_sm_eq hAd, rfl, ?_⟩
                                simp only [List.append_nil]
                                exact ⟨_, hAll⟩
                          · rw [if_neg hLenOk] at hChk; cases hChk
                      | none =>
                          dsimp only [smParentRec, smThnPad, pTP, inhModel] at hMulti
                          rw [hMulti] at hChk
                          dsimp only at hChk ⊢
                          cases hCopy : Lower.ifWithoutElseCopy bn smParentRec smThnAfter smElsAfter with
                          | some tri =>
                              rcases tri with ⟨vd, staleD, nm⟩
                              dsimp only [smParentRec, smThnPad, pTP, inhModel] at hCopy
                              rw [hCopy] at hChk
                              dsimp only at hChk ⊢
                              cases hDep : smElsAfter.depth? nm with
                              | none => simp [hDep] at hChk
                              | some vd' =>
                                  cases hTg : tagsElsAfter[vd]? with
                                  | none => simp [hDep, hTg] at hChk
                                  | some tagVd =>
                                      simp only [hDep, hTg] at hChk
                                      by_cases hC : (vd' == vd && decide (staleD < (smParentRec.push nm).length) &&
                                          smThnPad.length == (smParentRec.push nm).length &&
                                          smElsAfter.length + 1 == (smParentRec.push nm).length) = true
                                      · rw [if_pos hC] at hChk
                                        simp only [Option.some.injEq] at hChk; subst hChk
                                        have hCopyNo : noFlatIfTokens (if vd == 0 then [.dup] else if vd == 1 then [.over] else [.pickStruct vd]) = true := by
                                          cases vd with | zero => simp [noFlatIfTokens] | succ vd1 => cases vd1 <;> simp [noFlatIfTokens]
                                        have hCleanNo : noFlatIfTokens (if staleD == 1 then [.nip] else Lower.reconcileRoll staleD ++ [.drop]) = true := by
                                          by_cases h1 : (staleD == 1) = true
                                          · simp [h1, noFlatIfTokens]
                                          · simp only [h1, Bool.false_eq_true, ↓reduceIte]
                                            rw [noFlatIfTokens_append, noFlatIfTokens_reconcileRoll]; simp [noFlatIfTokens]
                                        have hElsCopyS := structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                                          (structureFlatIfs_of_noFlatIfTokens hCopyNo)
                                        have hAll := structureFlatIfs_append
                                          (structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnFinalS hElsCopyS))
                                          (structureFlatIfs_of_noFlatIfTokens hCleanNo)
                                        refine ⟨rfl, rfl, ?_⟩
                                        simp only [List.append_nil]
                                        exact ⟨_, hAll⟩
                                      · rw [if_neg hC] at hChk; cases hChk
                          | none =>
                              dsimp only [smParentRec, smThnPad, pTP, inhModel] at hCopy
                              rw [hCopy] at hChk
                              dsimp only at hChk ⊢
                              by_cases hC : (!(decide (smThnPad.length > smParentRec.length)) &&
                                  smThnPad.length == smParentRec.length &&
                                  pEP.1.length == smParentRec.length) = true
                              · rw [if_pos hC] at hChk
                                simp only [Option.some.injEq] at hChk; subst hChk
                                have hNotGt : ¬(smThnPad.length > smParentRec.length) := by
                                  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not] at hC
                                  exact hC.1.1
                                dsimp only [smThnPad, pTP, smParentRec] at hNotGt
                                simp only [hNotGt, decide_false, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
                                refine ⟨rfl, trivial, ?_⟩
                                simp only [List.append_nil]
                                by_cases hE : (elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                                    (Lower.padArm false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter).1).isEmpty = true
                                · rw [if_pos hE]
                                  exact ⟨_, structureFlatIfs_append hCondS (structureFlatIfs_ifOp_none hThnFinalS)⟩
                                · rw [if_neg hE]
                                  exact ⟨_, structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnFinalS hElsFinalS)⟩
                              · rw [if_neg hC] at hChk; cases hChk
                  | cons e0 es =>
                      dsimp only at hChk ⊢
                      have hPadsEq : (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty) = !thn.isEmpty := by simp
                      let inhModel := Lower.inheritedModel smBranch smThnAfter
                      let pEP := padArmSTags (!thn.isEmpty) (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      let pTP := padArmSTags (!thn.isEmpty) (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      let smThnPad := pTP.1
                      let smParentRec := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnPad)
                      have hThnPadEq := padArmSTags_sm_eq (!thn.isEmpty) (smThnAfter == inhModel)
                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      have hThnFinalS := structureFlatIfs_append (structureFlatIfs_append hThnS hThnCleanS)
                        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm (!thn.isEmpty) (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter))
                      have hElsFinalS := structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm (!thn.isEmpty) (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter))
                      have hIfS : ∃ opsS, structureFlatIfs (condOps ++ [.ifOp
                          (thnOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                            (Lower.padArm (!thn.isEmpty) (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1 ++ [])
                          (if (elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                            (Lower.padArm (!thn.isEmpty) (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter).1).isEmpty
                           then none
                           else some (elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                            (Lower.padArm (!thn.isEmpty) (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter).1 ++ []))]) = some opsS := by
                        simp only [List.append_nil]
                        split
                        · exact ⟨_, structureFlatIfs_append hCondS (structureFlatIfs_ifOp_none hThnFinalS)⟩
                        · exact ⟨_, structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnFinalS hElsFinalS)⟩
                      have hElsPadEq := padArmSTags_sm_eq (!thn.isEmpty) (smElsAfter == inhModel)
                        (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      rw [hPadsEq, hElsRmEq, hThnRmEq, hThnPadEq, hElsPadEq]
                      by_cases hGt : smThnPad.length > smParentRec.length
                      · rw [if_pos hGt] at hChk
                        cases hStale : Lower.hasStaleFallbackAdopt props bn innerProtected smParentRec smThnPad pEP.1 with
                        | true => simp [smParentRec, smThnPad, pTP, pEP, inhModel, hStale] at hChk
                        | false =>
                        simp only [smParentRec, smThnPad, pTP, pEP, inhModel, hStale, Bool.and_false, Bool.false_eq_true, ↓reduceIte, hGt] at hChk ⊢
                        cases hLT : thn.getLast? with | none => simp [hLT] at hChk | some bT =>
                        cases hLE : (e0 :: es).getLast? with | none => simp [hLT, hLE] at hChk | some bE =>
                        cases hTP : (padArmSTags (!thn.isEmpty) (smThnAfter == Lower.inheritedModel smBranch smThnAfter) (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).1 with
                        | nil => rw [hLT, hLE, hTP] at hChk; cases hChk
                        | cons hT0 tailT =>
                        cases hT0 with | none => rw [hLT, hLE, hTP] at hChk; cases hChk | some nT =>
                        cases hEP : (padArmSTags (!thn.isEmpty) (smElsAfter == Lower.inheritedModel smBranch smThnAfter) (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter).1 with
                        | nil => rw [hLT, hLE, hTP, hEP] at hChk; cases hChk
                        | cons hE0 tailE =>
                        cases hE0 with | none => rw [hLT, hLE, hTP, hEP] at hChk; cases hChk | some nE =>
                        cases hTTg : (padArmSTags (!thn.isEmpty) (smThnAfter == Lower.inheritedModel smBranch smThnAfter) (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).2 with
                        | nil => rw [hLT, hLE, hTP, hEP, hTTg] at hChk; cases hChk
                        | cons tgT tTailT =>
                        cases tgT with | dead | param | prop | codePart => rw [hLT, hLE, hTP, hEP, hTTg] at hChk; cases hChk | bind =>
                        cases hETg : (padArmSTags (!thn.isEmpty) (smElsAfter == Lower.inheritedModel smBranch smThnAfter) (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter).2 with
                        | nil => rw [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk; cases hChk
                        | cons tgE tTailE =>
                        cases tgE with | dead | param | prop | codePart => rw [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk; cases hChk | bind =>
                        rw [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk
                        dsimp only at hChk
                        have hParEq : Lower.removeNames smBranch (Lower.lostNamesMulti smBranch (some nT :: tailT)) = smParentRec := by
                          dsimp only [smParentRec, smThnPad, pTP, inhModel]; rw [hTP]
                        rw [hParEq] at hChk
                        by_cases hC1 : (nT == bT.name && nE == bE.name &&
                            tailT.length == smParentRec.length && tailE.length == smParentRec.length) = true
                        · rw [if_pos hC1] at hChk
                          cases hTyT : lookupType stThn.γB bT.name with | none => simp [hTyT] at hChk | some tT =>
                          cases hTyE : lookupType stEls.γB bE.name with | none => simp [hTyT, hTyE] at hChk | some tE =>
                          simp only [hTyT, hTyE] at hChk
                          by_cases hTEq : (tT == tE) = true
                          · rw [if_pos hTEq] at hChk
                            simp only [Option.some.injEq] at hChk; subst hChk
                            exact ⟨by rw [hParEq], rfl, hIfS⟩
                          · rw [if_neg hTEq] at hChk; cases hChk
                        · rw [if_neg hC1] at hChk; cases hChk
                      · rw [if_neg hGt] at hChk
                        simp only [smParentRec, smThnPad, pTP, inhModel, ↓reduceIte, hGt] at hChk ⊢
                        by_cases hEqL : (smThnPad.length == smParentRec.length && pEP.1.length == smParentRec.length) = true
                        · rw [if_pos hEqL] at hChk
                          simp only [Option.some.injEq] at hChk; subst hChk
                          exact ⟨rfl, rfl, hIfS⟩
                        · rw [if_neg hEqL] at hChk; cases hChk
              | cons r0 rs =>
                  dsimp only at hChk ⊢
                  let nDeclared := (r0 :: rs).length
                  let consumedFromParent := Lower.consumedCount smBranch smThnAfter
                  let targetDepth := smBranch.length - consumedFromParent + nDeclared
                  cases hDoom : (Lower.trimArmHasDoomedProtected innerProtected (r0 :: rs) nDeclared targetDepth smThnAfter.length smThnAfter ||
                      Lower.trimArmHasDoomedProtected innerProtected (r0 :: rs) nDeclared targetDepth smElsAfter.length smElsAfter) with
                  | true => simp only [nDeclared, consumedFromParent, targetDepth, hDoom, ↓reduceIte] at hChk; cases hChk
                  | false =>
                  simp only [nDeclared, consumedFromParent, targetDepth, hDoom, Bool.false_eq_true, ↓reduceIte] at hChk
                  cases hTrimT : trimArmSTags nDeclared targetDepth smThnAfter.length smThnAfter tagsThnAfter with
                  | none => simp only [nDeclared, consumedFromParent, targetDepth, hTrimT] at hChk; cases hChk
                  | some pTT =>
                      rcases pTT with ⟨smThnTrim, tagsThnTrim⟩
                      cases hTrimE : trimArmSTags nDeclared targetDepth smElsAfter.length smElsAfter tagsElsAfter with
                      | none => simp only [nDeclared, consumedFromParent, targetDepth, hTrimT, hTrimE] at hChk; cases hChk
                      | some pET =>
                          rcases pET with ⟨smElsTrim, tagsElsTrim⟩
                          simp only [nDeclared, consumedFromParent, targetDepth, hTrimT, hTrimE] at hChk
                          have hTrimTEq := trimArmSTags_sm_eq nDeclared targetDepth smThnAfter.length smThnAfter smThnTrim tagsThnAfter tagsThnTrim hTrimT
                          have hTrimEEq := trimArmSTags_sm_eq nDeclared targetDepth smElsAfter.length smElsAfter smElsTrim tagsElsAfter tagsElsTrim hTrimE
                          let pEP := padArmSTags false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim
                          let pTP := padArmSTags false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim
                          have hPadTEq := padArmSTags_sm_eq false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim
                          have hPadEEq := padArmSTags_sm_eq false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim
                          let parentConsumedTrim := Lower.lostNamesMulti smBranch pTP.1
                          let smParentTrimmed := Lower.removeNames smBranch parentConsumedTrim
                          let stillHeldTrim := pTP.1.names
                          cases hRestT : restoreInheritedLayoutSTags smParentTrimmed stillHeldTrim pTP.1 pTP.2 with
                          | none => simp only [pTP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRestT] at hChk; cases hChk
                          | some pRT =>
                              rcases pRT with ⟨smThnRest, tagsThnRest⟩
                              cases hRestE : restoreInheritedLayoutSTags smParentTrimmed stillHeldTrim pEP.1 pEP.2 with
                              | none => simp only [pEP, pTP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRestT, hRestE] at hChk; cases hChk
                              | some pRE =>
                                  rcases pRE with ⟨smElsRest, tagsElsRest⟩
                                  simp only [pEP, pTP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRestT, hRestE] at hChk
                                  let smWith := (r0 :: rs).foldl StackMap.push smParentTrimmed
                                  let elsRestOpsEmpty := (Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim pEP.1).1.isEmpty
                                  by_cases hC : (elsRestOpsEmpty &&
                                      smThnRest.length == smWith.length &&
                                      smElsRest.length == smWith.length) = true
                                  · rw [if_pos hC] at hChk
                                    cases hAdopt : adoptDeclaredSTags smParentTrimmed
                                        (mergeSlotSTags smWith smThnRest tagsThnRest smElsRest tagsElsRest) (r0 :: rs) with
                                    | none =>
                                        dsimp only [smWith, smParentTrimmed, parentConsumedTrim, pTP] at hAdopt
                                        rw [hAdopt] at hChk; cases hChk
                                    | some pAd =>
                                        rcases pAd with ⟨smPostIf, tagsPostIf⟩
                                        dsimp only [smWith, smParentTrimmed, parentConsumedTrim, pTP] at hAdopt
                                        rw [hAdopt] at hChk
                                        simp only [Option.some.injEq] at hChk; subst hChk
                                        have hSmPostEq :
                                            (Lower.adoptDeclaredResults
                                              (Lower.removeNames smBranch
                                                (Lower.lostNamesMulti smBranch
                                                  (Lower.padArm false true
                                                    ((Lower.trimArmToDepth nDeclared targetDepth (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2.length (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2).2.length -
                                                     (Lower.trimArmToDepth nDeclared targetDepth (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2.length (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2).2.length)
                                                    (Lower.trimArmToDepth nDeclared targetDepth (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2.length (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2).2).2))
                                              (r0 :: rs)).2 = smPostIf := by
                                          rw [hElsRmEq, hThnRmEq, hTrimTEq, hTrimEEq, hPadTEq]
                                          exact adoptDeclaredSTags_sm_eq hAdopt
                                        rw [hElsRmEq, hThnRmEq]
                                        dsimp only [nDeclared, consumedFromParent, targetDepth] at hDoom hTrimTEq hTrimEEq
                                        simp only [hDoom, Bool.false_eq_true, ↓reduceIte]
                                        rw [hTrimTEq, hTrimEEq, hPadTEq, hPadEEq]
                                        have hThnResS := structureFlatIfs_append
                                          (structureFlatIfs_append (structureFlatIfs_append (structureFlatIfs_append hThnS hThnCleanS)
                                            (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_trimArmToDepth nDeclared targetDepth smThnAfter.length smThnAfter)))
                                            (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm false true (smElsTrim.length - smThnTrim.length) smThnTrim)))
                                          (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_restoreInheritedLayout smParentTrimmed stillHeldTrim pTP.1))
                                        have hElsResS := structureFlatIfs_append
                                          (structureFlatIfs_append (structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                                            (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter)))
                                            (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm false true (smThnTrim.length - smElsTrim.length) smElsTrim)))
                                          (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_restoreInheritedLayout smParentTrimmed stillHeldTrim pEP.1))
                                        have hAdS := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_adoptDeclaredResults smParentTrimmed (r0 :: rs))
                                        refine ⟨adoptDeclaredSTags_sm_eq hAdopt, trivial, ?_⟩
                                        split
                                        · exact ⟨_, structureFlatIfs_append (structureFlatIfs_append hCondS (structureFlatIfs_ifOp_none hThnResS)) hAdS⟩
                                        · exact ⟨_, structureFlatIfs_append (structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnResS hElsResS)) hAdS⟩
                                  · rw [if_neg hC] at hChk; cases hChk

/-- Full compositional simulation theorem for `lowerIfValPost` under `checkStatefulIfValPost`. -/
theorem sim_statefulIfValPost
    (progMethods : List ANFMethod) (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (γP : List (String × ValType)) (fuel : Nat)
    (condOps : List StackOp) (smBranch : StackMap) (tBranch : List STag)
    (thnOps : List StackOp) (smThn : StackMap)
    (elsOps : List StackOp) (smEls : StackMap)
    (stParent stThn stEls stOut : SCheckState)
    (bn cond : String) (thn els : List ANFBinding) (results : List String)
    (anf : ANF.Eval.State) (stk stk1 : StackState)
    (b : Bool) (rest : List Value)
    (hNoCond : noFlatIfTokens condOps = true)
    (hCondBind : anf.lookupBinding cond = some (.vBool b))
    (hCondSh : anf.shadowedIters.contains cond = false)
    (hCondRun : runOps condOps stk = .ok stk1)
    (hStk1 : stk1.stack = .vBool b :: rest)
    (hAlt1 : stk1.altstack = [])
    (hInvBranch : SStateInv props cp γP stParent.γProp smBranch tBranch stParent.untouched stParent.γB
      anf { stk1 with stack := rest })
    (hSmThn : smThn = stThn.sm) (hSmEls : smEls = stEls.sm)
    (hThnSim : ∃ thnS, structureFlatIfs thnOps = some thnS ∧
      SimResultS props cp γP stThn
        (ANF.Eval.evalBindingsPSFuel props uc cp fuel progMethods anf thn)
        (runOps thnS { stk1 with stack := rest }))
    (hElsSim : ∃ elsS, structureFlatIfs elsOps = some elsS ∧
      SimResultS props cp γP stEls
        (ANF.Eval.evalBindingsPSFuel props uc cp fuel progMethods anf els)
        (runOps elsS { stk1 with stack := rest }))
    (innerProtected : List String := [])
    (hChk : checkStatefulIfValPost smBranch tBranch stParent stThn stEls bn thn els results props innerProtected = some stOut) :
    let res := lowerIfValPost condOps smBranch thnOps smThn elsOps smEls stParent.localBindings bn thn els results props innerProtected
    res.2.1 = stOut.sm ∧ res.2.2 = stOut.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
      SimResultS props cp γP stOut
        (do let (val, s') ← ANF.Eval.evalValuePSFuel props uc cp fuel progMethods anf (.ifVal cond thn els results)
            .ok (s'.addBinding bn val))
        (runOps opsS stk) := by
  subst hSmThn; subst hSmEls
  obtain ⟨thnS, hThnS, hOutThn⟩ := hThnSim
  obtain ⟨elsS, hElsS, hOutEls⟩ := hElsSim
  have hCondS : structureFlatIfs condOps = some condOps := structureFlatIfs_of_noFlatIfTokens hNoCond
  have hLkCond : ANF.Eval.lookupRef anf cond = .ok (.vBool b) := lookupRef_of_lookupBinding_h hCondBind hCondSh
  let stkBranch : StackState := { stk1 with stack := rest }
  unfold checkStatefulIfValPost at hChk
  unfold lowerIfValPost
  dsimp only at hChk ⊢
  cases hSr : ifValShadowRebind smBranch stThn.sm els with
  | some tri =>
      rcases tri with ⟨smB, d, topName⟩
      simp only [hSr] at hChk ⊢
      cases hElsEmpty : els.isEmpty with
      | false => simp [hElsEmpty] at hChk
      | true =>
          have hElsNil : els = [] := List.isEmpty_iff.mp hElsEmpty
          subst hElsNil
          simp only [hElsEmpty, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hDep : smBranch.depth? topName with
          | none => simp [hDep] at hChk
          | some d' =>
              cases hTag : tBranch[d]? with
              | none => simp [hDep, hTag] at hChk
              | some tagD =>
                  simp only [hDep, hTag] at hChk
                  by_cases hC : (d' == d && tagD != .dead && stThn.sm.length == smBranch.length + 1) = true
                  · simp only [hC, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                    have hC' := hC
                    rw [Bool.and_eq_true, Bool.and_eq_true, beq_iff_eq, bne_iff_ne, beq_iff_eq] at hC'
                    obtain ⟨⟨rfl, _⟩, hLenThn⟩ := hC'
                    have ⟨hDLt, _⟩ := depth?_some_getElem? hDep
                    let elseSynth : List StackOp :=
                      if d' == 0 then [.dup] else if d' == 1 then [.over] else [.pickStruct d']
                    let cleanup : List StackOp :=
                      if d' == 0 then [.nip] else Lower.reconcileRoll (d' + 1) ++ [.drop]
                    let smCleaned : StackMap := (smBranch.removeAtDepth d').push topName
                    have hElseNo : noFlatIfTokens elseSynth = true := by
                      cases d' with | zero => simp [elseSynth, noFlatIfTokens] | succ d1 => cases d1 <;> simp [elseSynth, noFlatIfTokens]
                    have hCleanNo : noFlatIfTokens cleanup = true := by
                      cases d' with
                      | zero => simp [cleanup, noFlatIfTokens]
                      | succ _ =>
                          simp only [cleanup, Nat.succ_ne_zero, beq_iff_eq, ↓reduceIte]
                          rw [noFlatIfTokens_append, noFlatIfTokens_reconcileRoll]; simp [noFlatIfTokens]
                    have hStruct : structureFlatIfs (condOps ++ [.ifOp thnOps (some elseSynth)] ++ cleanup) =
                        some (condOps ++ [.ifOp thnS (some elseSynth)] ++ cleanup) :=
                      structureFlatIfs_append
                        (structureFlatIfs_append hCondS
                          (structureFlatIfs_ifOp_some hThnS (structureFlatIfs_of_noFlatIfTokens hElseNo)))
                        (structureFlatIfs_of_noFlatIfTokens hCleanNo)
                    refine ⟨rfl, rfl, _, hStruct, ?_⟩
                    have hSmCleanLen : smCleaned.length = smBranch.length := by
                      simp [smCleaned, StackMap.push, removeAtDepth_eq_eraseIdx, List.length_eraseIdx_of_lt hDLt]
                      omega
                    have hRunCondIf :
                        runOps (condOps ++ [.ifOp thnS (some elseSynth)] ++ cleanup) stk =
                        (do let s2 ← if b then runOps thnS stkBranch else runOps elseSynth stkBranch
                            runOps cleanup s2) := by
                      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hCondRun]
                      dsimp only
                      rw [runOps_singleton_ifOp thnS (some elseSynth) b rest stk1 hStk1]
                      cases b <;> dsimp only [stkBranch, Bind.bind, Except.bind]
                      · cases runOps elseSynth { stk1 with stack := rest } <;> rfl
                      · cases runOps thnS { stk1 with stack := rest } <;> rfl
                    rw [hRunCondIf]
                    cases b with
                    | true =>
                        simp only [↓reduceIte]
                        rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT⟩ | ⟨e1, e2, hAE, hSE⟩
                        · have hD1LtStk : d' + 1 < stkT.stack.length := by
                            rw [hInvT.stkInv.lenEq, hLenThn]; omega
                          have hCleanRun := runOps_shadowCleanup (d := d') hD1LtStk
                          have hInvEr := statefulInv_removeAtDepth hInvT.stkInv (d' + 1)
                          rw [removeAtDepth_eq_eraseIdx] at hInvEr
                          have hLenEr : (stThn.sm.eraseIdx (d' + 1)).length = smCleaned.length := by
                            have hD1Lt : d' + 1 < stThn.sm.length := by omega
                            rw [List.length_eraseIdx_of_lt hD1Lt, hLenThn, hSmCleanLen]; omega
                          have hInvMerge := statefulInv_merge_left (smOut := smCleaned)
                            (smB := (some topName :: smBranch).eraseIdx (d' + 1))
                            (tagsB := (tagD :: tBranch).eraseIdx (d' + 1)) hLenEr hInvEr
                          let valT : Value :=
                            match thn.getLast? with
                            | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                            | none => .vBool true
                          left
                          refine ⟨anfT.addBinding bn valT, { stkT with stack := stkT.stack.eraseIdx (d' + 1) },
                            ?_, by rw [hST]; exact hCleanRun, ?_⟩
                          · rw [evalValuePSFuel_ifVal]
                            simp only [hLkCond, hAT, valT, Bind.bind, Except.bind, Pure.pure, Except.pure]
                            cases hL : thn.getLast? with
                            | none => simp
                            | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hB]
                          · exact ⟨statefulInv_addBinding_mask hInvMerge bn valT,
                              hInvT.altEmpty,
                              propsInv_addBinding_s (propsInv_intersect_left hInvT.propsInv) bn valT,
                              typedBind_addBinding_filter (typedBind_intersect_left hInvT.tBind) bn valT,
                              typedParam_addBinding_s hInvT.tParam bn valT,
                              typedProp_addBinding_s (typedProp_intersect_left hInvT.tProp) bn valT⟩
                        · right
                          refine ⟨e1, e2, ?_, by rw [hSE]; rfl⟩
                          rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                    | false =>
                        simp only [Bool.false_eq_true, ↓reduceIte]
                        obtain ⟨stkE, hRunE, hAltE, hInvE⟩ := runOps_elseSynthS hInvBranch.stkInv hDep hTag
                        have hD1LtStk : d' + 1 < stkE.stack.length := by
                          rw [hInvE.lenEq]; simp; omega
                        have hCleanRun := runOps_shadowCleanup (d := d') hD1LtStk
                        have hInvEr := statefulInv_removeAtDepth hInvE (d' + 1)
                        rw [removeAtDepth_eq_eraseIdx] at hInvEr
                        have hLenEr : ((some topName :: smBranch).eraseIdx (d' + 1)).length = smCleaned.length := by
                          have hD1Lt : d' + 1 < (some topName :: smBranch).length := by simp; omega
                          rw [List.length_eraseIdx_of_lt hD1Lt]; simp [hSmCleanLen]
                        have hInvMerge := statefulInv_merge_right (smOut := smCleaned)
                          (smA := stThn.sm.eraseIdx (d' + 1))
                          (tagsA := stThn.tags.eraseIdx (d' + 1)) hLenEr hInvEr
                        left
                        refine ⟨anf.addBinding bn (.vBool false),
                          { stkE with stack := stkE.stack.eraseIdx (d' + 1) },
                          by rw [evalValuePSFuel_ifVal]; simp [hLkCond, ANF.Eval.evalBindingsPSFuel, Bind.bind, Except.bind],
                          by rw [hRunE]; exact hCleanRun,
                          ⟨statefulInv_addBinding_mask hInvMerge bn (.vBool false),
                           by simpa [stkBranch, hAlt1] using hAltE,
                           propsInv_addBinding_s (propsInv_intersect_right hInvBranch.propsInv) bn (.vBool false),
                           typedBind_addBinding_filter (typedBind_intersect_right hInvBranch.tBind) bn (.vBool false),
                           typedParam_addBinding_s hInvBranch.tParam bn (.vBool false),
                           typedProp_addBinding_s (typedProp_intersect_right hInvBranch.tProp) bn (.vBool false)⟩⟩
                  · simp [hC] at hChk
  | none =>
      simp only [hSr] at hChk ⊢
      let dropsForEls := Lower.consumedNamesMulti smBranch stEls.sm stThn.sm
      let dropsForThn := Lower.consumedNamesMulti smBranch stThn.sm stEls.sm
      let inhOrder := Lower.parentOrder smBranch (Lower.removeConsumedAtDepths stThn.sm dropsForThn).2
      cases hElsRm : reconcileAndAlignArmSTags smBranch inhOrder stEls.sm stEls.tags dropsForEls with
      | none => simp only [dropsForEls, dropsForThn, inhOrder, hElsRm] at hChk; cases hChk
      | some pEls =>
          rcases pEls with ⟨smElsAfter, tagsElsAfter⟩
          cases hThnRm : reconcileAndAlignArmSTags smBranch inhOrder stThn.sm stThn.tags dropsForThn with
          | none => simp only [dropsForEls, dropsForThn, inhOrder, hElsRm, hThnRm] at hChk; cases hChk
          | some pThn =>
              rcases pThn with ⟨smThnAfter, tagsThnAfter⟩
              simp only [dropsForEls, dropsForThn, inhOrder, hElsRm, hThnRm] at hChk
              have hElsRmEq : (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2 = smElsAfter :=
                reconcileAndAlignArmSTags_sm_eq hElsRm
              have hThnRmEq : (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2 = smThnAfter :=
                reconcileAndAlignArmSTags_sm_eq hThnRm
              have hThnCleanS := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn)
              have hElsCleanS := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls)
              cases results with
              | nil =>
                  cases els with
                  | nil =>
                      dsimp only at hChk ⊢
                      have hPadsEq : (([] : List String).isEmpty && !thn.isEmpty && !([] : List ANFBinding).isEmpty) = false := by simp
                      let inhModel := Lower.inheritedModel smBranch smThnAfter
                      let pEP := padArmSTags false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      let pTP := padArmSTags false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      let smThnPad := pTP.1
                      let smParentRec := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnPad)
                      have hThnPadEq := padArmSTags_sm_eq false (smThnAfter == inhModel)
                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      have hThnFinalS := structureFlatIfs_append (structureFlatIfs_append hThnS hThnCleanS)
                        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter))
                      have hElsFinalS := structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter))
                      rw [hPadsEq, hElsRmEq, hThnRmEq, hThnPadEq]
                      cases hMulti : Lower.ifWithoutElseMultiResults smParentRec smThnAfter with
                      | some k =>
                          dsimp only [smParentRec, smThnPad, pTP, inhModel] at hMulti
                          rw [hMulti] at hChk
                          dsimp only at hChk ⊢
                          let pEC := ifWithoutElseCopyPadSTags smThnAfter (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                          let armNames := Lower.armResultNames smThnAfter bn k
                          let smWith := armNames.foldl StackMap.push smParentRec
                          by_cases hLenOk : (smThnPad.length == smWith.length && pEC.1.length == smWith.length) = true
                          · rw [if_pos hLenOk] at hChk
                            have hLenOk' := hLenOk
                            rw [Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at hLenOk'
                            cases hAd : adoptDeclaredSTags smParentRec
                                (mergeSlotSTags smWith smThnPad pTP.2 pEC.1 pEC.2) armNames with
                            | none =>
                                dsimp only [smParentRec, smThnPad, pTP, pEC, armNames, smWith, inhModel] at hAd
                                rw [hAd] at hChk; cases hChk
                            | some pAd =>
                                rcases pAd with ⟨smPostIf, tagsPostIf⟩
                                dsimp only [smParentRec, smThnPad, pTP, pEC, armNames, smWith, inhModel] at hAd
                                rw [hAd] at hChk
                                simp only [Option.some.injEq] at hChk; subst hChk
                                have hElsCopyS := structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                                  (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_ifWithoutElseCopyPad smThnAfter (smThnAfter.length - smElsAfter.length) smElsAfter))
                                have hAdoptS := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_adoptDeclaredResults smParentRec armNames)
                                let thnBranchS := thnS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                                  (Lower.padArm false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1
                                let elsBranchS := elsS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                                  (Lower.ifWithoutElseCopyPad smThnAfter (smThnAfter.length - smElsAfter.length) smElsAfter).1
                                let adoptOps := (Lower.adoptDeclaredResults smParentRec armNames).1
                                have hStruct : structureFlatIfs (condOps ++
                                    [.ifOp (thnOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                                      (Lower.padArm false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1 ++ [])
                                      (some (elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                                      (Lower.ifWithoutElseCopyPad smThnAfter (smThnAfter.length - smElsAfter.length) smElsAfter).1 ++ []))] ++
                                    adoptOps) = some (condOps ++ [.ifOp thnBranchS (some elsBranchS)] ++ adoptOps) := by
                                  simp only [List.append_nil]
                                  exact structureFlatIfs_append
                                    (structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnFinalS hElsCopyS))
                                    hAdoptS
                                refine ⟨adoptDeclaredSTags_sm_eq hAd, rfl, _, hStruct, ?_⟩
                                rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hCondRun]
                                dsimp only
                                rw [runOps_singleton_ifOp thnBranchS (some elsBranchS) b rest stk1 hStk1]
                                cases b with
                                | true =>
                                    rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · have ⟨_, stkT1, hRunRmT, hAltRmT, hInvT1⟩ := runOps_reconcileAndAlignArmS hInvT.stkInv hThnRm
                                      have ⟨_, stkT2, hRunPadT, hAltPadT, hInvT2⟩ := runOps_padArmS false (smThnAfter == inhModel)
                                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkT1 hInvT1
                                      have hInvMerge := statefulInv_merge_left (smOut := smWith) (smB := pEC.1) (tagsB := pEC.2) hLenOk'.1 hInvT2
                                      have ⟨_, stkTF, hRunAd, hAltAd, hInvTF⟩ := runOps_adoptDeclaredResultsS hInvMerge hAd
                                      let valT : Value :=
                                        match thn.getLast? with
                                        | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                        | none => .vBool true
                                      left
                                      refine ⟨anfT.addBinding bn valT, stkTF, ?_, ?_,
                                        ⟨statefulInv_addBinding_mask hInvTF bn valT,
                                         by rw [hAltAd, hAltPadT, hAltRmT, hInvT.altEmpty],
                                         propsInv_addBinding_s (propsInv_intersect_left hInvT.propsInv) bn valT,
                                         typedBind_addBinding_filter (typedBind_intersect_left hInvT.tBind) bn valT,
                                         typedParam_addBinding_s hInvT.tParam bn valT,
                                         typedProp_addBinding_s (typedProp_intersect_left hInvT.tProp) bn valT⟩⟩
                                      · rw [evalValuePSFuel_ifVal]
                                        simp only [hLkCond, hAT, valT, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                        cases hL : thn.getLast? with | none => simp | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hB]
                                      · have hBrRun : runOps thnBranchS { stk1 with stack := rest } = .ok stkT2 := by
                                          simp only [thnBranchS, Stack.Eval.runOps_append]
                                          rw [hST]; dsimp only; rw [hRunRmT]; exact hRunPadT
                                        simp only [↓reduceIte, hBrRun]
                                        exact hRunAd
                                    · right
                                      refine ⟨e1, e2, ?_, ?_⟩
                                      · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · simp only [↓reduceIte, thnBranchS, Stack.Eval.runOps_append, hSE]
                                | false =>
                                    rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · have ⟨_, stkE1, hRunRmE, hAltRmE, hInvE1⟩ := runOps_reconcileAndAlignArmS hInvE.stkInv hElsRm
                                      have ⟨_, stkE2, hRunCopyE, hAltCopyE, hInvE2⟩ := runOps_ifWithoutElseCopyPadS smThnAfter
                                        (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter anfE stkE1 hInvE1
                                      have hInvMerge := statefulInv_merge_right (smOut := smWith) (smA := smThnPad) (tagsA := pTP.2) hLenOk'.2 hInvE2
                                      have ⟨_, stkEF, hRunAd, hAltAd, hInvEF⟩ := runOps_adoptDeclaredResultsS hInvMerge hAd
                                      left
                                      refine ⟨anfE.addBinding bn (.vBool false), stkEF, ?_, ?_,
                                        ⟨statefulInv_addBinding_mask hInvEF bn (.vBool false),
                                         by rw [hAltAd, hAltCopyE, hAltRmE, hInvE.altEmpty],
                                         propsInv_addBinding_s (propsInv_intersect_right hInvE.propsInv) bn (.vBool false),
                                         typedBind_addBinding_filter (typedBind_intersect_right hInvE.tBind) bn (.vBool false),
                                         typedParam_addBinding_s hInvE.tParam bn (.vBool false),
                                         typedProp_addBinding_s (typedProp_intersect_right hInvE.tProp) bn (.vBool false)⟩⟩
                                      · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · have hBrRun : runOps elsBranchS { stk1 with stack := rest } = .ok stkE2 := by
                                          simp only [elsBranchS, Stack.Eval.runOps_append]
                                          rw [hSE]; dsimp only; rw [hRunRmE]; exact hRunCopyE
                                        simp only [Bool.false_eq_true, ↓reduceIte, hBrRun]
                                        exact hRunAd
                                    · right
                                      refine ⟨e1, e2, ?_, ?_⟩
                                      · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · simp only [Bool.false_eq_true, ↓reduceIte, elsBranchS, Stack.Eval.runOps_append, hSE]
                          · rw [if_neg hLenOk] at hChk; cases hChk
                      | none =>
                          dsimp only [smParentRec, smThnPad, pTP, inhModel] at hMulti
                          rw [hMulti] at hChk
                          dsimp only at hChk ⊢
                          cases hCopy : Lower.ifWithoutElseCopy bn smParentRec smThnAfter smElsAfter with
                          | some tri =>
                              rcases tri with ⟨vd, staleD, nm⟩
                              dsimp only [smParentRec, smThnPad, pTP, inhModel] at hCopy
                              rw [hCopy] at hChk
                              dsimp only at hChk ⊢
                              cases hDep : smElsAfter.depth? nm with
                              | none => simp [hDep] at hChk
                              | some vd' =>
                                  cases hTg : tagsElsAfter[vd]? with
                                  | none => simp [hDep, hTg] at hChk
                                  | some tagVd =>
                                      simp only [hDep, hTg] at hChk
                                      by_cases hC : (vd' == vd && decide (staleD < (smParentRec.push nm).length) &&
                                          smThnPad.length == (smParentRec.push nm).length &&
                                          smElsAfter.length + 1 == (smParentRec.push nm).length) = true
                                      · rw [if_pos hC] at hChk
                                        simp only [Option.some.injEq] at hChk; subst hChk
                                        have hC' := hC
                                        rw [Bool.and_eq_true, Bool.and_eq_true, Bool.and_eq_true,
                                            beq_iff_eq, decide_eq_true_eq, beq_iff_eq, beq_iff_eq] at hC'
                                        obtain ⟨⟨⟨rfl, hStaleLt⟩, hLenT⟩, hLenE⟩ := hC'
                                        let copyOps : List StackOp := if vd' == 0 then [.dup] else if vd' == 1 then [.over] else [.pickStruct vd']
                                        let cleanupOps : List StackOp := if staleD == 1 then [.nip] else Lower.reconcileRoll staleD ++ [.drop]
                                        have hCopyNo : noFlatIfTokens copyOps = true := by
                                          cases vd' with | zero => simp [copyOps, noFlatIfTokens] | succ d1 => cases d1 <;> simp [copyOps, noFlatIfTokens]
                                        have hCleanNo : noFlatIfTokens cleanupOps = true := by
                                          by_cases h1 : (staleD == 1) = true
                                          · simp [cleanupOps, h1, noFlatIfTokens]
                                          · simp only [cleanupOps, h1, Bool.false_eq_true, ↓reduceIte]
                                            rw [noFlatIfTokens_append, noFlatIfTokens_reconcileRoll]; simp [noFlatIfTokens]
                                        have hElsCopyS := structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                                          (structureFlatIfs_of_noFlatIfTokens hCopyNo)
                                        let thnBranchS := thnS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                                          (Lower.padArm false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1
                                        let elsBranchS := elsS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++ copyOps
                                        have hStruct : structureFlatIfs (condOps ++
                                            [.ifOp (thnOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                                              (Lower.padArm false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1 ++ [])
                                              (some (elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++ copyOps ++ []))] ++
                                            cleanupOps) = some (condOps ++ [.ifOp thnBranchS (some elsBranchS)] ++ cleanupOps) := by
                                          simp only [List.append_nil]
                                          exact structureFlatIfs_append
                                            (structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnFinalS hElsCopyS))
                                            (structureFlatIfs_of_noFlatIfTokens hCleanNo)
                                        refine ⟨rfl, rfl, _, hStruct, ?_⟩
                                        have hRunClean : ∀ (s : StackState), staleD < s.stack.length →
                                            runOps cleanupOps s = .ok { s with stack := s.stack.eraseIdx staleD } := by
                                          intro s hLt
                                          unfold cleanupOps
                                          by_cases h1 : (staleD == 1) = true
                                          · have hEq1 : staleD = 1 := beq_iff_eq.mp h1
                                            subst hEq1; simp only [beq_self_eq_true, ↓reduceIte]
                                            cases hS : s.stack with
                                            | nil => simp [hS] at hLt
                                            | cons a r =>
                                                cases r with
                                                | nil => simp [hS] at hLt
                                                | cons _ r2 => simp [runOps, stepNonIf, Stack.Eval.applyNip, hS]
                                          · simp only [h1, Bool.false_eq_true, ↓reduceIte]
                                            exact runOps_reconcileRoll_dropS hLt
                                        rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hCondRun]
                                        dsimp only
                                        rw [runOps_singleton_ifOp thnBranchS (some elsBranchS) b rest stk1 hStk1]
                                        let smPostIf := (smParentRec.push nm).removeAtDepth staleD
                                        have hPostLen : smPostIf.length = (smParentRec.push nm).length - 1 := by
                                          simp [smPostIf, removeAtDepth_eq_eraseIdx, List.length_eraseIdx_of_lt hStaleLt]
                                        cases b with
                                        | true =>
                                            rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT⟩ | ⟨e1, e2, hAE, hSE⟩
                                            · have ⟨_, stkT1, hRunRmT, hAltRmT, hInvT1⟩ := runOps_reconcileAndAlignArmS hInvT.stkInv hThnRm
                                              have ⟨_, stkT2, hRunPadT, hAltPadT, hInvT2⟩ := runOps_padArmS false (smThnAfter == inhModel)
                                                (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkT1 hInvT1
                                              have hStaleLtT : staleD < stkT2.stack.length := by rw [hInvT2.lenEq, hLenT]; exact hStaleLt
                                              have hInvEr := statefulInv_removeAtDepth hInvT2 staleD
                                              rw [removeAtDepth_eq_eraseIdx] at hInvEr
                                              have hLenEr : (smThnPad.eraseIdx staleD).length = smPostIf.length := by
                                                rw [List.length_eraseIdx_of_lt (by omega), hLenT, hPostLen]
                                              have hInvMerge := statefulInv_merge_left (smOut := smPostIf)
                                                (smB := (some nm :: smElsAfter).eraseIdx staleD)
                                                (tagsB := (tagVd :: tagsElsAfter).eraseIdx staleD) hLenEr hInvEr
                                              let valT : Value :=
                                                match thn.getLast? with
                                                | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                                | none => .vBool true
                                              left
                                              refine ⟨anfT.addBinding bn valT, { stkT2 with stack := stkT2.stack.eraseIdx staleD }, ?_, ?_,
                                                ⟨statefulInv_addBinding_mask hInvMerge bn valT,
                                                 by rw [hAltPadT, hAltRmT, hInvT.altEmpty],
                                                 propsInv_addBinding_s (propsInv_intersect_left hInvT.propsInv) bn valT,
                                                 typedBind_addBinding_filter (typedBind_intersect_left hInvT.tBind) bn valT,
                                                 typedParam_addBinding_s hInvT.tParam bn valT,
                                                 typedProp_addBinding_s (typedProp_intersect_left hInvT.tProp) bn valT⟩⟩
                                              · rw [evalValuePSFuel_ifVal]
                                                simp only [hLkCond, hAT, valT, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                cases hL : thn.getLast? with | none => simp | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hB]
                                              · have hBrRun : runOps thnBranchS { stk1 with stack := rest } = .ok stkT2 := by
                                                  simp only [thnBranchS, Stack.Eval.runOps_append]
                                                  rw [hST]; dsimp only; rw [hRunRmT]; exact hRunPadT
                                                simp only [↓reduceIte, hBrRun]
                                                exact hRunClean stkT2 hStaleLtT
                                            · right
                                              refine ⟨e1, e2, ?_, ?_⟩
                                              · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                              · simp only [↓reduceIte, thnBranchS, Stack.Eval.runOps_append, hSE]
                                        | false =>
                                            rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE⟩ | ⟨e1, e2, hAE, hSE⟩
                                            · have ⟨_, stkE1, hRunRmE, hAltRmE, hInvE1⟩ := runOps_reconcileAndAlignArmS hInvE.stkInv hElsRm
                                              obtain ⟨stkE2, hRunCopyE, hAltCopyE, hInvE2⟩ := runOps_elseSynthS hInvE1 hDep hTg
                                              have hStaleLtE : staleD < stkE2.stack.length := by
                                                rw [hInvE2.lenEq]; simp; omega
                                              have hInvEr := statefulInv_removeAtDepth hInvE2 staleD
                                              rw [removeAtDepth_eq_eraseIdx] at hInvEr
                                              have hLenEr : ((some nm :: smElsAfter).eraseIdx staleD).length = smPostIf.length := by
                                                rw [List.length_eraseIdx_of_lt (by simp; omega)]; simp [hPostLen]; omega
                                              have hInvMerge := statefulInv_merge_right (smOut := smPostIf)
                                                (smA := smThnPad.eraseIdx staleD) (tagsA := pTP.2.eraseIdx staleD) hLenEr hInvEr
                                              left
                                              refine ⟨anfE.addBinding bn (.vBool false), { stkE2 with stack := stkE2.stack.eraseIdx staleD }, ?_, ?_,
                                                ⟨statefulInv_addBinding_mask hInvMerge bn (.vBool false),
                                                 by rw [hAltCopyE, hAltRmE, hInvE.altEmpty],
                                                 propsInv_addBinding_s (propsInv_intersect_right hInvE.propsInv) bn (.vBool false),
                                                 typedBind_addBinding_filter (typedBind_intersect_right hInvE.tBind) bn (.vBool false),
                                                 typedParam_addBinding_s hInvE.tParam bn (.vBool false),
                                                 typedProp_addBinding_s (typedProp_intersect_right hInvE.tProp) bn (.vBool false)⟩⟩
                                              · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                              · have hBrRun : runOps elsBranchS { stk1 with stack := rest } = .ok stkE2 := by
                                                  simp only [elsBranchS, Stack.Eval.runOps_append]
                                                  rw [hSE]; dsimp only; rw [hRunRmE]; exact hRunCopyE
                                                simp only [Bool.false_eq_true, ↓reduceIte, hBrRun]
                                                exact hRunClean stkE2 hStaleLtE
                                            · right
                                              refine ⟨e1, e2, ?_, ?_⟩
                                              · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                              · simp only [Bool.false_eq_true, ↓reduceIte, elsBranchS, Stack.Eval.runOps_append, hSE]
                                      · rw [if_neg hC] at hChk; cases hChk
                          | none =>
                              dsimp only [smParentRec, smThnPad, pTP, inhModel] at hCopy
                              rw [hCopy] at hChk
                              dsimp only at hChk ⊢
                              by_cases hC : (!(decide (smThnPad.length > smParentRec.length)) &&
                                  smThnPad.length == smParentRec.length &&
                                  pEP.1.length == smParentRec.length) = true
                              · rw [if_pos hC] at hChk
                                simp only [Option.some.injEq] at hChk; subst hChk
                                have hC' := hC
                                rw [Bool.and_eq_true, Bool.and_eq_true, Bool.not_eq_true',
                                    decide_eq_false_iff_not, beq_iff_eq, beq_iff_eq] at hC'
                                obtain ⟨⟨hNotGt, hLenT⟩, hLenE⟩ := hC'
                                let thnBranchS := thnS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                                  (Lower.padArm false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1
                                let elsBranchS := elsS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                                  (Lower.padArm false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter).1
                                let elsRaw := elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                                  (Lower.padArm false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter).1
                                let elseOptS : Option (List StackOp) := if elsRaw.isEmpty then none else some elsBranchS
                                have hStruct : structureFlatIfs (condOps ++
                                    [.ifOp (thnOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                                      (Lower.padArm false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1 ++ [])
                                      (if elsRaw.isEmpty then none else some (elsRaw ++ []))]) =
                                    some (condOps ++ [.ifOp thnBranchS elseOptS]) := by
                                  simp only [List.append_nil, elseOptS]
                                  split
                                  · exact structureFlatIfs_append hCondS (structureFlatIfs_ifOp_none hThnFinalS)
                                  · exact structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnFinalS hElsFinalS)
                                dsimp only [smThnPad, pTP, smParentRec] at hNotGt
                                simp only [hNotGt, decide_false, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
                                refine ⟨rfl, trivial, _, hStruct, ?_⟩
                                rw [Stack.Eval.runOps_append, hCondRun]
                                dsimp only
                                rw [runOps_singleton_ifOp thnBranchS elseOptS b rest stk1 hStk1]
                                cases b with
                                | true =>
                                    rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · have ⟨_, stkT1, hRunRmT, hAltRmT, hInvT1⟩ := runOps_reconcileAndAlignArmS hInvT.stkInv hThnRm
                                      have ⟨_, stkT2, hRunPadT, hAltPadT, hInvT2⟩ := runOps_padArmS false (smThnAfter == inhModel)
                                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkT1 hInvT1
                                      have hInvMerge := statefulInv_merge_left (smOut := smParentRec) (smB := pEP.1) (tagsB := pEP.2) hLenT hInvT2
                                      let valT : Value :=
                                        match thn.getLast? with
                                        | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                        | none => .vBool true
                                      left
                                      refine ⟨anfT.addBinding bn valT, stkT2, ?_, ?_,
                                        ⟨statefulInv_addBinding_mask hInvMerge bn valT,
                                         by rw [hAltPadT, hAltRmT, hInvT.altEmpty],
                                         propsInv_addBinding_s (propsInv_intersect_left hInvT.propsInv) bn valT,
                                         typedBind_addBinding_filter (typedBind_intersect_left hInvT.tBind) bn valT,
                                         typedParam_addBinding_s hInvT.tParam bn valT,
                                         typedProp_addBinding_s (typedProp_intersect_left hInvT.tProp) bn valT⟩⟩
                                      · rw [evalValuePSFuel_ifVal]
                                        simp only [hLkCond, hAT, valT, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                        cases hL : thn.getLast? with | none => simp | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hB]
                                      · simp only [↓reduceIte, thnBranchS, Stack.Eval.runOps_append]
                                        rw [hST]; dsimp only; rw [hRunRmT]; exact hRunPadT
                                    · right
                                      refine ⟨e1, e2, ?_, ?_⟩
                                      · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · simp only [↓reduceIte, thnBranchS, Stack.Eval.runOps_append, hSE]
                                | false =>
                                    rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · have ⟨_, stkE1, hRunRmE, hAltRmE, hInvE1⟩ := runOps_reconcileAndAlignArmS hInvE.stkInv hElsRm
                                      have ⟨_, stkE2, hRunPadE, hAltPadE, hInvE2⟩ := runOps_padArmS false (smElsAfter == inhModel)
                                        (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter anfE stkE1 hInvE1
                                      have hInvMerge := statefulInv_merge_right (smOut := smParentRec) (smA := smThnPad) (tagsA := pTP.2) hLenE hInvE2
                                      have hBrRun : (match elseOptS with
                                          | some eOps => runOps eOps { stk1 with stack := rest }
                                          | none => .ok { stk1 with stack := rest }) = .ok stkE2 := by
                                        have hFullRun : runOps elsBranchS { stk1 with stack := rest } = .ok stkE2 := by
                                          simp only [elsBranchS, Stack.Eval.runOps_append]
                                          rw [hSE]; dsimp only; rw [hRunRmE]; exact hRunPadE
                                        by_cases hE : elsRaw.isEmpty = true
                                        · have hRawNil : elsRaw = [] := List.isEmpty_iff.mp hE
                                          have hSBrNil : elsBranchS = [] := by
                                            have h1 : structureFlatIfs elsRaw = some elsBranchS := hElsFinalS
                                            rw [hRawNil] at h1
                                            have h0 : structureFlatIfs [] = some [] := rfl
                                            rw [h0, Option.some.injEq] at h1; exact h1.symm
                                          simp only [elseOptS, hE, ↓reduceIte]
                                          rw [hSBrNil, Stack.Eval.runOps_nil] at hFullRun; exact hFullRun
                                        · simp only [elseOptS, hE, Bool.false_eq_true, ↓reduceIte]
                                          exact hFullRun
                                      left
                                      refine ⟨anfE.addBinding bn (.vBool false), stkE2,
                                        by rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind],
                                        by simp only [Bool.false_eq_true, ↓reduceIte]; exact hBrRun,
                                        ⟨statefulInv_addBinding_mask hInvMerge bn (.vBool false),
                                         by rw [hAltPadE, hAltRmE, hInvE.altEmpty],
                                         propsInv_addBinding_s (propsInv_intersect_right hInvE.propsInv) bn (.vBool false),
                                         typedBind_addBinding_filter (typedBind_intersect_right hInvE.tBind) bn (.vBool false),
                                         typedParam_addBinding_s hInvE.tParam bn (.vBool false),
                                         typedProp_addBinding_s (typedProp_intersect_right hInvE.tProp) bn (.vBool false)⟩⟩
                                    · right
                                      have hNotEmpty : elsRaw.isEmpty = false := by
                                        cases hE : elsRaw.isEmpty with
                                        | false => rfl
                                        | true =>
                                            have hRawNil : elsRaw = [] := List.isEmpty_iff.mp hE
                                            have hElsOpNil : elsOps = [] := by
                                              have := List.append_eq_nil_iff.mp hRawNil
                                              exact (List.append_eq_nil_iff.mp this.1).1
                                            rw [hElsOpNil] at hElsS
                                            have h0 : structureFlatIfs [] = some [] := rfl
                                            rw [h0, Option.some.injEq] at hElsS; subst hElsS
                                            simp [Stack.Eval.runOps_nil] at hSE
                                      refine ⟨e1, e2, ?_, ?_⟩
                                      · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · simp only [Bool.false_eq_true, ↓reduceIte, elseOptS, hNotEmpty, elsBranchS, Stack.Eval.runOps_append, hSE]
                              · rw [if_neg hC] at hChk; cases hChk
                  | cons e0 es =>
                      dsimp only at hChk ⊢
                      have hPadsEq : (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty) = !thn.isEmpty := by simp
                      let inhModel := Lower.inheritedModel smBranch smThnAfter
                      let pEP := padArmSTags (!thn.isEmpty) (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      let pTP := padArmSTags (!thn.isEmpty) (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      let smThnPad := pTP.1
                      let smParentRec := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnPad)
                      have hThnPadEq := padArmSTags_sm_eq (!thn.isEmpty) (smThnAfter == inhModel)
                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      have hThnFinalS := structureFlatIfs_append (structureFlatIfs_append hThnS hThnCleanS)
                        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm (!thn.isEmpty) (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter))
                      have hElsFinalS := structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm (!thn.isEmpty) (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter))
                      let thnBranchS := thnS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                        (Lower.padArm (!thn.isEmpty) (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1
                      let elsBranchS := elsS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                        (Lower.padArm (!thn.isEmpty) (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter).1
                      let elsRaw := elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                        (Lower.padArm (!thn.isEmpty) (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter).1
                      let elseOptS : Option (List StackOp) := if elsRaw.isEmpty then none else some elsBranchS
                      have hStruct : structureFlatIfs (condOps ++
                          [.ifOp (thnOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                            (Lower.padArm (!thn.isEmpty) (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1 ++ [])
                            (if elsRaw.isEmpty then none else some (elsRaw ++ []))]) =
                          some (condOps ++ [.ifOp thnBranchS elseOptS]) := by
                        simp only [List.append_nil, elseOptS]
                        split
                        · exact structureFlatIfs_append hCondS (structureFlatIfs_ifOp_none hThnFinalS)
                        · exact structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnFinalS hElsFinalS)
                      have hElsPadEq := padArmSTags_sm_eq (!thn.isEmpty) (smElsAfter == inhModel)
                        (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      rw [hPadsEq, hElsRmEq, hThnRmEq, hThnPadEq, hElsPadEq]
                      by_cases hGt : smThnPad.length > smParentRec.length
                      · rw [if_pos hGt] at hChk
                        cases hStale : Lower.hasStaleFallbackAdopt props bn innerProtected smParentRec smThnPad pEP.1 with
                        | true => simp [smParentRec, smThnPad, pTP, pEP, inhModel, hStale] at hChk
                        | false =>
                        simp only [smParentRec, smThnPad, pTP, pEP, inhModel, hStale, Bool.and_false, Bool.false_eq_true, ↓reduceIte, hGt] at hChk ⊢
                        cases hLT : thn.getLast? with | none => simp [hLT] at hChk | some bT =>
                        cases hLE : (e0 :: es).getLast? with | none => simp [hLT, hLE] at hChk | some bE =>
                        cases hTP : (padArmSTags (!thn.isEmpty) (smThnAfter == Lower.inheritedModel smBranch smThnAfter) (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).1 with
                        | nil => rw [hLT, hLE, hTP] at hChk; cases hChk
                        | cons hT0 tailT =>
                        cases hT0 with | none => rw [hLT, hLE, hTP] at hChk; cases hChk | some nT =>
                        cases hEP : (padArmSTags (!thn.isEmpty) (smElsAfter == Lower.inheritedModel smBranch smThnAfter) (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter).1 with
                        | nil => rw [hLT, hLE, hTP, hEP] at hChk; cases hChk
                        | cons hE0 tailE =>
                        cases hE0 with | none => rw [hLT, hLE, hTP, hEP] at hChk; cases hChk | some nE =>
                        cases hTTg : (padArmSTags (!thn.isEmpty) (smThnAfter == Lower.inheritedModel smBranch smThnAfter) (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).2 with
                        | nil => rw [hLT, hLE, hTP, hEP, hTTg] at hChk; cases hChk
                        | cons tgT tTailT =>
                        cases tgT with | dead | param | prop | codePart => rw [hLT, hLE, hTP, hEP, hTTg] at hChk; cases hChk | bind =>
                        cases hETg : (padArmSTags (!thn.isEmpty) (smElsAfter == Lower.inheritedModel smBranch smThnAfter) (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter).2 with
                        | nil => rw [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk; cases hChk
                        | cons tgE tTailE =>
                        cases tgE with | dead | param | prop | codePart => rw [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk; cases hChk | bind =>
                        rw [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk
                        dsimp only at hChk
                        have hParEq : Lower.removeNames smBranch (Lower.lostNamesMulti smBranch (some nT :: tailT)) = smParentRec := by
                          dsimp only [smParentRec, smThnPad, pTP, inhModel]; rw [hTP]
                        rw [hParEq] at hChk
                        by_cases hC1 : (nT == bT.name && nE == bE.name &&
                            tailT.length == smParentRec.length && tailE.length == smParentRec.length) = true
                        · rw [if_pos hC1] at hChk
                          cases hTyT : lookupType stThn.γB bT.name with | none => simp [hTyT] at hChk | some tT =>
                          cases hTyE : lookupType stEls.γB bE.name with | none => simp [hTyT, hTyE] at hChk | some tE =>
                          simp only [hTyT, hTyE] at hChk
                          by_cases hTEq : (tT == tE) = true
                          · rw [if_pos hTEq] at hChk
                            simp only [Option.some.injEq] at hChk; subst hChk
                            have hC1' := hC1
                            rw [Bool.and_eq_true, Bool.and_eq_true, Bool.and_eq_true,
                                beq_iff_eq, beq_iff_eq, beq_iff_eq, beq_iff_eq] at hC1'
                            obtain ⟨⟨⟨rfl, rfl⟩, hLenT⟩, hLenE⟩ := hC1'
                            have hTEq' : tT = tE := beq_iff_eq.mp hTEq; subst hTEq'
                            refine ⟨by rw [hParEq], rfl, _, hStruct, ?_⟩
                            rw [Stack.Eval.runOps_append, hCondRun]
                            dsimp only
                            rw [runOps_singleton_ifOp thnBranchS elseOptS b rest stk1 hStk1]
                            cases b with
                            | true =>
                                rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT⟩ | ⟨e1, e2, hAE, hSE⟩
                                · have ⟨_, stkT1, hRunRmT, hAltRmT, hInvT1⟩ := runOps_reconcileAndAlignArmS hInvT.stkInv hThnRm
                                  have ⟨_, stkT2, hRunPadT, hAltPadT, hInvT2⟩ := runOps_padArmS (!thn.isEmpty) (smThnAfter == inhModel)
                                    (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkT1 hInvT1
                                  rw [show pTP.1 = some bT.name :: tailT from hTP, hTTg] at hInvT2
                                  obtain ⟨vT, hBindT, _, hMatchT⟩ := hInvT.tBind bT.name tT hTyT
                                  have hInvTop : StatefulInv cp (some bT.name :: smParentRec)
                                      (.bind :: mergeSlotSTags smParentRec tailT tTailT tailE tTailE) anfT stkT2 := by
                                    refine ⟨by rw [hInvT2.lenEq]; simp [hLenT],
                                            by simp [length_mergeSlotSTags], ?_, hInvT2.txCtxEq⟩
                                    intro i nm hi
                                    cases i with
                                    | zero =>
                                        simp only [List.getElem?_cons_zero, Option.some.injEq] at hi ⊢
                                        subst hi; exact hInvT2.slotEq 0 bT.name rfl
                                    | succ j =>
                                        simp only [List.getElem?_cons_succ] at hi ⊢
                                        have hInvTail : StatefulInv cp tailT tTailT anfT { stkT2 with stack := stkT2.stack.tail } := by
                                          cases hS : stkT2.stack with
                                          | nil => have := hInvT2.lenEq; simp [hS] at this
                                          | cons _ sr =>
                                              refine ⟨by have := hInvT2.lenEq; simp [hS] at this; exact this,
                                                      by have := hInvT2.tagsLenEq; simpa using this, ?_, hInvT2.txCtxEq⟩
                                              intro k nk hk
                                              have hSl := hInvT2.slotEq (k + 1) nk (by simpa using hk)
                                              simpa [hS] using hSl
                                        have hM := statefulInv_merge_left (smOut := smParentRec) (smB := tailE) (tagsB := tTailE) hLenT hInvTail
                                        have hSlM := hM.slotEq j nm hi
                                        cases hS : stkT2.stack with
                                        | nil => have := hInvT2.lenEq; simp [hS] at this
                                        | cons _ sr => simpa [hS] using hSlM
                                  left
                                  refine ⟨anfT.addBinding bn vT, stkT2,
                                    by rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAT, hLT, hBindT, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                    by simp only [↓reduceIte, thnBranchS, Stack.Eval.runOps_append]; rw [hST]; dsimp only; rw [hRunRmT]; exact hRunPadT,
                                    ⟨statefulInv_renameTop_addBinding hInvTop hBindT bn,
                                     by rw [hAltPadT, hAltRmT, hInvT.altEmpty],
                                     propsInv_addBinding_s (propsInv_intersect_left hInvT.propsInv) bn vT,
                                     typedBind_addBinding_cons_h (typedBind_intersect_left hInvT.tBind) bn vT tT hMatchT,
                                     typedParam_addBinding_s hInvT.tParam bn vT,
                                     typedProp_addBinding_s (typedProp_intersect_left hInvT.tProp) bn vT⟩⟩
                                · right
                                  refine ⟨e1, e2, ?_, ?_⟩
                                  · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                  · simp only [↓reduceIte, thnBranchS, Stack.Eval.runOps_append, hSE]
                            | false =>
                                rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE⟩ | ⟨e1, e2, hAE, hSE⟩
                                · have ⟨_, stkE1, hRunRmE, hAltRmE, hInvE1⟩ := runOps_reconcileAndAlignArmS hInvE.stkInv hElsRm
                                  have ⟨_, stkE2, hRunPadE, hAltPadE, hInvE2⟩ := runOps_padArmS (!thn.isEmpty) (smElsAfter == inhModel)
                                    (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter anfE stkE1 hInvE1
                                  rw [show pEP.1 = some bE.name :: tailE from hEP, hETg] at hInvE2
                                  obtain ⟨vE, hBindE, _, hMatchE⟩ := hInvE.tBind bE.name tT hTyE
                                  have hInvTop : StatefulInv cp (some bE.name :: smParentRec)
                                      (.bind :: mergeSlotSTags smParentRec tailT tTailT tailE tTailE) anfE stkE2 := by
                                    refine ⟨by rw [hInvE2.lenEq]; simp [hLenE],
                                            by simp [length_mergeSlotSTags], ?_, hInvE2.txCtxEq⟩
                                    intro i nm hi
                                    cases i with
                                    | zero =>
                                        simp only [List.getElem?_cons_zero, Option.some.injEq] at hi ⊢
                                        subst hi; exact hInvE2.slotEq 0 bE.name rfl
                                    | succ j =>
                                        simp only [List.getElem?_cons_succ] at hi ⊢
                                        have hInvTail : StatefulInv cp tailE tTailE anfE { stkE2 with stack := stkE2.stack.tail } := by
                                          cases hS : stkE2.stack with
                                          | nil => have := hInvE2.lenEq; simp [hS] at this
                                          | cons _ sr =>
                                              refine ⟨by have := hInvE2.lenEq; simp [hS] at this; exact this,
                                                      by have := hInvE2.tagsLenEq; simpa using this, ?_, hInvE2.txCtxEq⟩
                                              intro k nk hk
                                              have hSl := hInvE2.slotEq (k + 1) nk (by simpa using hk)
                                              simpa [hS] using hSl
                                        have hM := statefulInv_merge_right (smOut := smParentRec) (smA := tailT) (tagsA := tTailT) hLenE hInvTail
                                        have hSlM := hM.slotEq j nm hi
                                        cases hS : stkE2.stack with
                                        | nil => have := hInvE2.lenEq; simp [hS] at this
                                        | cons _ sr => simpa [hS] using hSlM
                                  have hBrRun : (match elseOptS with
                                      | some eOps => runOps eOps { stk1 with stack := rest }
                                      | none => .ok { stk1 with stack := rest }) = .ok stkE2 := by
                                    have hFullRun : runOps elsBranchS { stk1 with stack := rest } = .ok stkE2 := by
                                      simp only [elsBranchS, Stack.Eval.runOps_append]
                                      rw [hSE]; dsimp only; rw [hRunRmE]; exact hRunPadE
                                    by_cases hE : elsRaw.isEmpty = true
                                    · have hRawNil : elsRaw = [] := List.isEmpty_iff.mp hE
                                      have hSBrNil : elsBranchS = [] := by
                                        have h1 : structureFlatIfs elsRaw = some elsBranchS := hElsFinalS
                                        rw [hRawNil] at h1
                                        have h0 : structureFlatIfs [] = some [] := rfl
                                        rw [h0, Option.some.injEq] at h1; exact h1.symm
                                      simp only [elseOptS, hE, ↓reduceIte]
                                      rw [hSBrNil, Stack.Eval.runOps_nil] at hFullRun; exact hFullRun
                                    · simp only [elseOptS, hE, Bool.false_eq_true, ↓reduceIte]
                                      exact hFullRun
                                  left
                                  refine ⟨anfE.addBinding bn vE, stkE2,
                                    by rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, hLE, hBindE, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                    by simp only [Bool.false_eq_true, ↓reduceIte]; exact hBrRun,
                                    ⟨statefulInv_renameTop_addBinding hInvTop hBindE bn,
                                     by rw [hAltPadE, hAltRmE, hInvE.altEmpty],
                                     propsInv_addBinding_s (propsInv_intersect_right hInvE.propsInv) bn vE,
                                     typedBind_addBinding_cons_h (typedBind_intersect_right hInvE.tBind) bn vE tT hMatchE,
                                     typedParam_addBinding_s hInvE.tParam bn vE,
                                     typedProp_addBinding_s (typedProp_intersect_right hInvE.tProp) bn vE⟩⟩
                                · right
                                  have hNotEmpty : elsRaw.isEmpty = false := by
                                    cases hE : elsRaw.isEmpty with
                                    | false => rfl
                                    | true =>
                                        have hRawNil : elsRaw = [] := List.isEmpty_iff.mp hE
                                        have hElsOpNil : elsOps = [] := by
                                          have := List.append_eq_nil_iff.mp hRawNil
                                          exact (List.append_eq_nil_iff.mp this.1).1
                                        rw [hElsOpNil] at hElsS
                                        have h0 : structureFlatIfs [] = some [] := rfl
                                        rw [h0, Option.some.injEq] at hElsS; subst hElsS
                                        simp [Stack.Eval.runOps_nil] at hSE
                                  refine ⟨e1, e2, ?_, ?_⟩
                                  · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                  · simp only [Bool.false_eq_true, ↓reduceIte, elseOptS, hNotEmpty, elsBranchS, Stack.Eval.runOps_append, hSE]
                          · rw [if_neg hTEq] at hChk; cases hChk
                        · rw [if_neg hC1] at hChk; cases hChk
                      · rw [if_neg hGt] at hChk
                        simp only [smParentRec, smThnPad, pTP, inhModel, ↓reduceIte, hGt] at hChk ⊢
                        by_cases hEqL : (smThnPad.length == smParentRec.length && pEP.1.length == smParentRec.length) = true
                        · rw [if_pos hEqL] at hChk
                          simp only [Option.some.injEq] at hChk; subst hChk
                          have hEqL' := hEqL
                          rw [Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at hEqL'
                          refine ⟨rfl, rfl, _, hStruct, ?_⟩
                          rw [Stack.Eval.runOps_append, hCondRun]
                          dsimp only
                          rw [runOps_singleton_ifOp thnBranchS elseOptS b rest stk1 hStk1]
                          cases b with
                          | true =>
                              rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT⟩ | ⟨e1, e2, hAE, hSE⟩
                              · have ⟨_, stkT1, hRunRmT, hAltRmT, hInvT1⟩ := runOps_reconcileAndAlignArmS hInvT.stkInv hThnRm
                                have ⟨_, stkT2, hRunPadT, hAltPadT, hInvT2⟩ := runOps_padArmS (!thn.isEmpty) (smThnAfter == inhModel)
                                  (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkT1 hInvT1
                                have hInvMerge := statefulInv_merge_left (smOut := smParentRec) (smB := pEP.1) (tagsB := pEP.2) hEqL'.1 hInvT2
                                let valT : Value :=
                                  match thn.getLast? with
                                  | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                  | none => .vBool true
                                left
                                refine ⟨anfT.addBinding bn valT, stkT2, ?_, ?_,
                                  ⟨statefulInv_addBinding_mask hInvMerge bn valT,
                                   by rw [hAltPadT, hAltRmT, hInvT.altEmpty],
                                   propsInv_addBinding_s (propsInv_intersect_left hInvT.propsInv) bn valT,
                                   typedBind_addBinding_filter (typedBind_intersect_left hInvT.tBind) bn valT,
                                   typedParam_addBinding_s hInvT.tParam bn valT,
                                   typedProp_addBinding_s (typedProp_intersect_left hInvT.tProp) bn valT⟩⟩
                                · rw [evalValuePSFuel_ifVal]
                                  simp only [hLkCond, hAT, valT, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  cases hL : thn.getLast? with | none => simp | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hB]
                                · simp only [↓reduceIte, thnBranchS, Stack.Eval.runOps_append]
                                  rw [hST]; dsimp only; rw [hRunRmT]; exact hRunPadT
                              · right
                                refine ⟨e1, e2, ?_, ?_⟩
                                · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                · simp only [↓reduceIte, thnBranchS, Stack.Eval.runOps_append, hSE]
                          | false =>
                              rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE⟩ | ⟨e1, e2, hAE, hSE⟩
                              · have ⟨_, stkE1, hRunRmE, hAltRmE, hInvE1⟩ := runOps_reconcileAndAlignArmS hInvE.stkInv hElsRm
                                have ⟨_, stkE2, hRunPadE, hAltPadE, hInvE2⟩ := runOps_padArmS (!thn.isEmpty) (smElsAfter == inhModel)
                                  (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter anfE stkE1 hInvE1
                                have hInvMerge := statefulInv_merge_right (smOut := smParentRec) (smA := smThnPad) (tagsA := pTP.2) hEqL'.2 hInvE2
                                have hBrRun : (match elseOptS with
                                    | some eOps => runOps eOps { stk1 with stack := rest }
                                    | none => .ok { stk1 with stack := rest }) = .ok stkE2 := by
                                  have hFullRun : runOps elsBranchS { stk1 with stack := rest } = .ok stkE2 := by
                                    simp only [elsBranchS, Stack.Eval.runOps_append]
                                    rw [hSE]; dsimp only; rw [hRunRmE]; exact hRunPadE
                                  by_cases hE : elsRaw.isEmpty = true
                                  · have hRawNil : elsRaw = [] := List.isEmpty_iff.mp hE
                                    have hSBrNil : elsBranchS = [] := by
                                      have h1 : structureFlatIfs elsRaw = some elsBranchS := hElsFinalS
                                      rw [hRawNil] at h1
                                      have h0 : structureFlatIfs [] = some [] := rfl
                                      rw [h0, Option.some.injEq] at h1; exact h1.symm
                                    simp only [elseOptS, hE, ↓reduceIte]
                                    rw [hSBrNil, Stack.Eval.runOps_nil] at hFullRun; exact hFullRun
                                  · simp only [elseOptS, hE, Bool.false_eq_true, ↓reduceIte]
                                    exact hFullRun
                                let valE : Value :=
                                  match (e0 :: es).getLast? with
                                  | some b0 => match anfE.lookupBinding b0.name with | some v => v | none => .vBool false
                                  | none => .vBool false
                                left
                                refine ⟨anfE.addBinding bn valE, stkE2, ?_,
                                  by simp only [Bool.false_eq_true, ↓reduceIte]; exact hBrRun,
                                  ⟨statefulInv_addBinding_mask hInvMerge bn valE,
                                   by rw [hAltPadE, hAltRmE, hInvE.altEmpty],
                                   propsInv_addBinding_s (propsInv_intersect_right hInvE.propsInv) bn valE,
                                   typedBind_addBinding_filter (typedBind_intersect_right hInvE.tBind) bn valE,
                                   typedParam_addBinding_s hInvE.tParam bn valE,
                                   typedProp_addBinding_s (typedProp_intersect_right hInvE.tProp) bn valE⟩⟩
                                · rw [evalValuePSFuel_ifVal]
                                  simp only [hLkCond, hAE, valE, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  cases hL : (e0 :: es).getLast? with | none => simp | some b0 => cases hB : anfE.lookupBinding b0.name <;> simp [hB]
                              · right
                                have hNotEmpty : elsRaw.isEmpty = false := by
                                  cases hE : elsRaw.isEmpty with
                                  | false => rfl
                                  | true =>
                                      have hRawNil : elsRaw = [] := List.isEmpty_iff.mp hE
                                      have hElsOpNil : elsOps = [] := by
                                        have := List.append_eq_nil_iff.mp hRawNil
                                        exact (List.append_eq_nil_iff.mp this.1).1
                                      rw [hElsOpNil] at hElsS
                                      have h0 : structureFlatIfs [] = some [] := rfl
                                      rw [h0, Option.some.injEq] at hElsS; subst hElsS
                                      simp [Stack.Eval.runOps_nil] at hSE
                                refine ⟨e1, e2, ?_, ?_⟩
                                · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                · simp only [Bool.false_eq_true, ↓reduceIte, elseOptS, hNotEmpty, elsBranchS, Stack.Eval.runOps_append, hSE]
                        · rw [if_neg hEqL] at hChk; cases hChk
              | cons r0 rs =>
                  dsimp only at hChk ⊢
                  let nDeclared := (r0 :: rs).length
                  let consumedFromParent := Lower.consumedCount smBranch smThnAfter
                  let targetDepth := smBranch.length - consumedFromParent + nDeclared
                  cases hDoom : (Lower.trimArmHasDoomedProtected innerProtected (r0 :: rs) nDeclared targetDepth smThnAfter.length smThnAfter ||
                      Lower.trimArmHasDoomedProtected innerProtected (r0 :: rs) nDeclared targetDepth smElsAfter.length smElsAfter) with
                  | true => simp only [nDeclared, consumedFromParent, targetDepth, hDoom, ↓reduceIte] at hChk; cases hChk
                  | false =>
                  simp only [nDeclared, consumedFromParent, targetDepth, hDoom, Bool.false_eq_true, ↓reduceIte] at hChk
                  cases hTrimT : trimArmSTags nDeclared targetDepth smThnAfter.length smThnAfter tagsThnAfter with
                  | none => simp only [nDeclared, consumedFromParent, targetDepth, hTrimT] at hChk; cases hChk
                  | some pTT =>
                      rcases pTT with ⟨smThnTrim, tagsThnTrim⟩
                      cases hTrimE : trimArmSTags nDeclared targetDepth smElsAfter.length smElsAfter tagsElsAfter with
                      | none => simp only [nDeclared, consumedFromParent, targetDepth, hTrimT, hTrimE] at hChk; cases hChk
                      | some pET =>
                          rcases pET with ⟨smElsTrim, tagsElsTrim⟩
                          simp only [nDeclared, consumedFromParent, targetDepth, hTrimT, hTrimE] at hChk
                          have hTrimTEq := trimArmSTags_sm_eq nDeclared targetDepth smThnAfter.length smThnAfter smThnTrim tagsThnAfter tagsThnTrim hTrimT
                          have hTrimEEq := trimArmSTags_sm_eq nDeclared targetDepth smElsAfter.length smElsAfter smElsTrim tagsElsAfter tagsElsTrim hTrimE
                          let pEP := padArmSTags false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim
                          let pTP := padArmSTags false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim
                          have hPadTEq := padArmSTags_sm_eq false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim
                          have hPadEEq := padArmSTags_sm_eq false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim
                          let parentConsumedTrim := Lower.lostNamesMulti smBranch pTP.1
                          let smParentTrimmed := Lower.removeNames smBranch parentConsumedTrim
                          let stillHeldTrim := pTP.1.names
                          cases hRestT : restoreInheritedLayoutSTags smParentTrimmed stillHeldTrim pTP.1 pTP.2 with
                          | none => simp only [pTP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRestT] at hChk; cases hChk
                          | some pRT =>
                              rcases pRT with ⟨smThnRest, tagsThnRest⟩
                              cases hRestE : restoreInheritedLayoutSTags smParentTrimmed stillHeldTrim pEP.1 pEP.2 with
                              | none => simp only [pEP, pTP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRestT, hRestE] at hChk; cases hChk
                              | some pRE =>
                                  rcases pRE with ⟨smElsRest, tagsElsRest⟩
                                  simp only [pEP, pTP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRestT, hRestE] at hChk
                                  let smWith := (r0 :: rs).foldl StackMap.push smParentTrimmed
                                  let elsRestOpsEmpty := (Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim pEP.1).1.isEmpty
                                  by_cases hC : (elsRestOpsEmpty &&
                                      smThnRest.length == smWith.length &&
                                      smElsRest.length == smWith.length) = true
                                  · rw [if_pos hC] at hChk
                                    have hC' := hC
                                    rw [Bool.and_eq_true, Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at hC'
                                    obtain ⟨⟨hElsRestOk, hLenT⟩, hLenE⟩ := hC'
                                    cases hAdopt : adoptDeclaredSTags smParentTrimmed
                                        (mergeSlotSTags smWith smThnRest tagsThnRest smElsRest tagsElsRest) (r0 :: rs) with
                                    | none =>
                                        dsimp only [smWith, smParentTrimmed, parentConsumedTrim, pTP] at hAdopt
                                        rw [hAdopt] at hChk; cases hChk
                                    | some pAd =>
                                        rcases pAd with ⟨smPostIf, tagsPostIf⟩
                                        dsimp only [smWith, smParentTrimmed, parentConsumedTrim, pTP] at hAdopt
                                        rw [hAdopt] at hChk
                                        simp only [Option.some.injEq] at hChk; subst hChk
                                        rw [hElsRmEq, hThnRmEq]
                                        dsimp only [nDeclared, consumedFromParent, targetDepth] at hDoom hTrimTEq hTrimEEq
                                        simp only [hDoom, Bool.false_eq_true, ↓reduceIte]
                                        rw [hTrimTEq, hTrimEEq, hPadTEq, hPadEEq]
                                        let thnRestOps := (Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim pTP.1).1
                                        let elsRestOps := (Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim pEP.1).1
                                        let thnResRaw := thnOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                                          (Lower.trimArmToDepth nDeclared targetDepth smThnAfter.length smThnAfter).1 ++
                                          (Lower.padArm false true (smElsTrim.length - smThnTrim.length) smThnTrim).1
                                        let elsResRaw := elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                                          (Lower.trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter).1 ++
                                          (Lower.padArm false true (smThnTrim.length - smElsTrim.length) smElsTrim).1
                                        let thnBranchS := thnS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                                          (Lower.trimArmToDepth nDeclared targetDepth smThnAfter.length smThnAfter).1 ++
                                          (Lower.padArm false true (smElsTrim.length - smThnTrim.length) smThnTrim).1 ++ thnRestOps
                                        let elsBranchS := elsS ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                                          (Lower.trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter).1 ++
                                          (Lower.padArm false true (smThnTrim.length - smElsTrim.length) smElsTrim).1 ++ elsRestOps
                                        let elseOptS : Option (List StackOp) := if elsResRaw.isEmpty then none else some elsBranchS
                                        let adoptOps := (Lower.adoptDeclaredResults smParentTrimmed (r0 :: rs)).1
                                        have hThnResS : structureFlatIfs (thnResRaw ++ thnRestOps) = some thnBranchS :=
                                          structureFlatIfs_append
                                            (structureFlatIfs_append (structureFlatIfs_append (structureFlatIfs_append hThnS hThnCleanS)
                                              (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_trimArmToDepth _ _ _ _)))
                                              (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm _ _ _ _)))
                                            (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_restoreInheritedLayout _ _ _))
                                        have hElsResS : structureFlatIfs (elsResRaw ++ elsRestOps) = some elsBranchS :=
                                          structureFlatIfs_append
                                            (structureFlatIfs_append (structureFlatIfs_append (structureFlatIfs_append hElsS hElsCleanS)
                                              (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_trimArmToDepth _ _ _ _)))
                                              (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_padArm _ _ _ _)))
                                            (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_restoreInheritedLayout _ _ _))
                                        have hAdS := structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_adoptDeclaredResults smParentTrimmed (r0 :: rs))
                                        have hStruct : structureFlatIfs (condOps ++
                                            [.ifOp (thnResRaw ++ thnRestOps)
                                              (if elsResRaw.isEmpty then none else some (elsResRaw ++ elsRestOps))] ++
                                            adoptOps) = some (condOps ++ [.ifOp thnBranchS elseOptS] ++ adoptOps) := by
                                          dsimp only [elseOptS]
                                          split
                                          · exact structureFlatIfs_append (structureFlatIfs_append hCondS (structureFlatIfs_ifOp_none hThnResS)) hAdS
                                          · exact structureFlatIfs_append (structureFlatIfs_append hCondS (structureFlatIfs_ifOp_some hThnResS hElsResS)) hAdS
                                        refine ⟨adoptDeclaredSTags_sm_eq hAdopt, trivial, _, hStruct, ?_⟩
                                        rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hCondRun]
                                        dsimp only
                                        rw [runOps_singleton_ifOp thnBranchS elseOptS b rest stk1 hStk1]
                                        cases b with
                                        | true =>
                                            rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT⟩ | ⟨e1, e2, hAE, hSE⟩
                                            · have ⟨_, stkT1, hRunRmT, hAltRmT, hInvT1⟩ := runOps_reconcileAndAlignArmS hInvT.stkInv hThnRm
                                              have ⟨_, stkT2, hRunTrimT, hAltTrimT, hInvT2⟩ := runOps_trimArmToDepthS nDeclared targetDepth smThnAfter.length smThnAfter tagsThnAfter anfT stkT1 smThnTrim tagsThnTrim hInvT1 hTrimT
                                              have ⟨_, stkT3, hRunPadT, hAltPadT, hInvT3⟩ := runOps_padArmS false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim anfT stkT2 hInvT2
                                              have ⟨_, stkT4, hRunRestT, hAltRestT, hInvT4⟩ := runOps_restoreInheritedLayoutS hInvT3 hRestT
                                              have hInvMerge := statefulInv_merge_left (smOut := smWith) (smB := smElsRest) (tagsB := tagsElsRest) hLenT hInvT4
                                              have ⟨_, stkTF, hRunAd, hAltAd, hInvTF⟩ := runOps_adoptDeclaredResultsS hInvMerge hAdopt
                                              let valT : Value :=
                                                match thn.getLast? with
                                                | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                                | none => .vBool true
                                              left
                                              refine ⟨anfT.addBinding bn valT, stkTF, ?_, ?_,
                                                ⟨statefulInv_addBinding_mask hInvTF bn valT,
                                                 by rw [hAltAd, hAltRestT, hAltPadT, hAltTrimT, hAltRmT, hInvT.altEmpty],
                                                 propsInv_addBinding_s (propsInv_intersect_left hInvT.propsInv) bn valT,
                                                 typedBind_addBinding_filter (typedBind_intersect_left hInvT.tBind) bn valT,
                                                 typedParam_addBinding_s hInvT.tParam bn valT,
                                                 typedProp_addBinding_s (typedProp_intersect_left hInvT.tProp) bn valT⟩⟩
                                              · rw [evalValuePSFuel_ifVal]
                                                simp only [hLkCond, hAT, valT, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                cases hL : thn.getLast? with | none => simp | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hB]
                                              · have hBrRun : runOps thnBranchS { stk1 with stack := rest } = .ok stkT4 := by
                                                  simp only [thnBranchS, Stack.Eval.runOps_append]
                                                  rw [hST]; dsimp only; rw [hRunRmT]; dsimp only; rw [hRunTrimT]; dsimp only; rw [hRunPadT]; exact hRunRestT
                                                simp only [↓reduceIte, hBrRun]
                                                exact hRunAd
                                            · right
                                              refine ⟨e1, e2, ?_, ?_⟩
                                              · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                              · simp only [↓reduceIte, thnBranchS, Stack.Eval.runOps_append, hSE]
                                        | false =>
                                            rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE⟩ | ⟨e1, e2, hAE, hSE⟩
                                            · have ⟨_, stkE1, hRunRmE, hAltRmE, hInvE1⟩ := runOps_reconcileAndAlignArmS hInvE.stkInv hElsRm
                                              have ⟨_, stkE2, hRunTrimE, hAltTrimE, hInvE2⟩ := runOps_trimArmToDepthS nDeclared targetDepth smElsAfter.length smElsAfter tagsElsAfter anfE stkE1 smElsTrim tagsElsTrim hInvE1 hTrimE
                                              have ⟨_, stkE3, hRunPadE, hAltPadE, hInvE3⟩ := runOps_padArmS false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim anfE stkE2 hInvE2
                                              have ⟨_, stkE4, hRunRestE, hAltRestE, hInvE4⟩ := runOps_restoreInheritedLayoutS hInvE3 hRestE
                                              have hInvMerge := statefulInv_merge_right (smOut := smWith) (smA := smThnRest) (tagsA := tagsThnRest) hLenE hInvE4
                                              have ⟨_, stkEF, hRunAd, hAltAd, hInvEF⟩ := runOps_adoptDeclaredResultsS hInvMerge hAdopt
                                              have hBrRun : (match elseOptS with
                                                  | some eOps => runOps eOps { stk1 with stack := rest }
                                                  | none => .ok { stk1 with stack := rest }) = .ok stkE4 := by
                                                have hFullRun : runOps elsBranchS { stk1 with stack := rest } = .ok stkE4 := by
                                                  simp only [elsBranchS, Stack.Eval.runOps_append]
                                                  rw [hSE]; dsimp only; rw [hRunRmE]; dsimp only; rw [hRunTrimE]; dsimp only; rw [hRunPadE]; exact hRunRestE
                                                by_cases hE : elsResRaw.isEmpty = true
                                                · have hRawNil : elsResRaw = [] := List.isEmpty_iff.mp hE
                                                  have hRestNil : elsRestOps = [] := List.isEmpty_iff.mp hElsRestOk
                                                  have hSBrNil : elsBranchS = [] := by
                                                    have h1 : structureFlatIfs (elsResRaw ++ elsRestOps) = some elsBranchS := hElsResS
                                                    rw [hRawNil, hRestNil, List.append_nil] at h1
                                                    have h0 : structureFlatIfs [] = some [] := rfl
                                                    rw [h0, Option.some.injEq] at h1; exact h1.symm
                                                  simp only [elseOptS, hE, ↓reduceIte]
                                                  rw [hSBrNil, Stack.Eval.runOps_nil] at hFullRun; exact hFullRun
                                                · simp only [elseOptS, hE, Bool.false_eq_true, ↓reduceIte]
                                                  exact hFullRun
                                              let valE : Value :=
                                                match els.getLast? with
                                                | some b0 => match anfE.lookupBinding b0.name with | some v => v | none => .vBool false
                                                | none => .vBool false
                                              left
                                              refine ⟨anfE.addBinding bn valE, stkEF, ?_, ?_,
                                                ⟨statefulInv_addBinding_mask hInvEF bn valE,
                                                 by rw [hAltAd, hAltRestE, hAltPadE, hAltTrimE, hAltRmE, hInvE.altEmpty],
                                                 propsInv_addBinding_s (propsInv_intersect_right hInvE.propsInv) bn valE,
                                                 typedBind_addBinding_filter (typedBind_intersect_right hInvE.tBind) bn valE,
                                                 typedParam_addBinding_s hInvE.tParam bn valE,
                                                 typedProp_addBinding_s (typedProp_intersect_right hInvE.tProp) bn valE⟩⟩
                                              · rw [evalValuePSFuel_ifVal]
                                                simp only [hLkCond, hAE, valE, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                cases hL : els.getLast? with | none => simp | some b0 => cases hB : anfE.lookupBinding b0.name <;> simp [hB]
                                              · simp only [Bool.false_eq_true, ↓reduceIte]
                                                cases hEO : elseOptS with
                                                | none => rw [hEO] at hBrRun; injection hBrRun with hEqS; rw [hEqS]; exact hRunAd
                                                | some eOps => rw [hEO] at hBrRun; dsimp only at hBrRun ⊢; rw [hBrRun]; exact hRunAd
                                            · right
                                              have hNotEmpty : elsResRaw.isEmpty = false := by
                                                cases hE : elsResRaw.isEmpty with
                                                | false => rfl
                                                | true =>
                                                    have hRawNil : elsResRaw = [] := List.isEmpty_iff.mp hE
                                                    have hElsOpNil : elsOps = [] := by
                                                      have h1 := List.append_eq_nil_iff.mp hRawNil
                                                      have h2 := List.append_eq_nil_iff.mp h1.1
                                                      exact (List.append_eq_nil_iff.mp h2.1).1
                                                    rw [hElsOpNil] at hElsS
                                                    have h0 : structureFlatIfs [] = some [] := rfl
                                                    rw [h0, Option.some.injEq] at hElsS; subst hElsS
                                                    simp [Stack.Eval.runOps_nil] at hSE
                                              refine ⟨e1, e2, ?_, ?_⟩
                                              · rw [evalValuePSFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                              · simp only [Bool.false_eq_true, ↓reduceIte, elseOptS, hNotEmpty, elsBranchS, Stack.Eval.runOps_append, hSE]
                                  · rw [if_neg hC] at hChk; cases hChk

end CompSim
end RunarVerification.Stack
