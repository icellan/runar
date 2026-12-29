import RunarVerification.Stack.CompSim.Core

/-!
# Compositional ANF → Stack Simulation — `ifVal` Reconciliation & Branch-Merge Helpers

Self-contained execution and `StackInvLive` preservation lemmas for every stack
reconciliation primitive emitted by `Stack.Lower.lowerValueP`'s `.ifVal` arm:

* `mergeSlotTags` & `intersectTypes` (sound branch-post-state merging);
* `runOps_dropSlotAtDepth` & `runOps_removeConsumedAtDepths`;
* `runOps_trimArmToDepth` & `runOps_padArm`;
* `runOps_reconcileRoll`, `runOps_sinkResultBlock`, `runOps_adoptDeclaredResults`;
* `runOps_elseSynth` & `runOps_shadowCleanup` (`shadowRebind` empty-else path);
* `runOps_ifOp_bool` (direct `.ifOp thn els` stepping on `.vBool`).

Zero `sorry`, zero `native_decide`, zero axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf)
open RunarVerification.Stack.Lower (StackMap)

private instance : LawfulBEq SlotTag where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

private instance : LawfulBEq ValType where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

/-! ## Branch-Merge Combinators (`mergeSlotTags`, `intersectTypes`) -/

/-- Pointwise merge of two branch post-state tag lists onto a target `smOut`:
slot `i` keeps tag `t` iff BOTH `smA[i]? = smOut[i]?`, `smB[i]? = smOut[i]?`,
and `tagsA[i]? = some t ∧ tagsB[i]? = some t`; otherwise `.dead`. -/
def mergeSlotTags (smOut smA : StackMap) (tagsA : List SlotTag)
    (smB : StackMap) (tagsB : List SlotTag) : List SlotTag :=
  (List.range smOut.length).map fun i =>
    if smA[i]? == smOut[i]? && smB[i]? == smOut[i]? then
      match tagsA[i]?, tagsB[i]? with
      | some tA, some tB => if tA == tB then tA else .dead
      | _, _ => .dead
    else .dead

theorem length_mergeSlotTags (smOut smA : StackMap) (tagsA : List SlotTag)
    (smB : StackMap) (tagsB : List SlotTag) :
    (mergeSlotTags smOut smA tagsA smB tagsB).length = smOut.length := by
  simp [mergeSlotTags]

theorem stackInvLive_merge_left {smOut smA smB : StackMap}
    {tagsA tagsB : List SlotTag} {anfA : ANF.Eval.State} {stkA : StackState}
    (hLen : smA.length = smOut.length)
    (hInvA : StackInvLive smA tagsA anfA stkA) :
    StackInvLive smOut (mergeSlotTags smOut smA tagsA smB tagsB) anfA stkA where
  lenEq := by rw [hInvA.lenEq, hLen]
  tagsLenEq := length_mergeSlotTags smOut smA tagsA smB tagsB
  slotEq := by
    intro i nm hi
    have hLt : i < smOut.length := (List.getElem?_eq_some_iff.mp hi).1
    unfold mergeSlotTags
    rw [List.getElem?_map, List.getElem?_range hLt]
    simp only [Option.map_some]
    by_cases hCond : (smA[i]? == smOut[i]? && smB[i]? == smOut[i]?) = true
    · simp only [hCond, ↓reduceIte]
      rw [Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at hCond
      cases hA : tagsA[i]? with
      | none => trivial
      | some tA =>
          cases hB : tagsB[i]? with
          | none => trivial
          | some tB =>
              by_cases hEq : tA = tB
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte]
                have hSlot := hInvA.slotEq i nm (hCond.1.trans hi)
                rw [hA] at hSlot
                exact hSlot
              · have hF : (tA == tB) = false := beq_false_of_ne hEq
                simp [hF]
    · simp [hCond]
  txCtxEq := hInvA.txCtxEq

theorem stackInvLive_merge_right {smOut smA smB : StackMap}
    {tagsA tagsB : List SlotTag} {anfB : ANF.Eval.State} {stkB : StackState}
    (hLen : smB.length = smOut.length)
    (hInvB : StackInvLive smB tagsB anfB stkB) :
    StackInvLive smOut (mergeSlotTags smOut smA tagsA smB tagsB) anfB stkB where
  lenEq := by rw [hInvB.lenEq, hLen]
  tagsLenEq := length_mergeSlotTags smOut smA tagsA smB tagsB
  slotEq := by
    intro i nm hi
    have hLt : i < smOut.length := (List.getElem?_eq_some_iff.mp hi).1
    unfold mergeSlotTags
    rw [List.getElem?_map, List.getElem?_range hLt]
    simp only [Option.map_some]
    by_cases hCond : (smA[i]? == smOut[i]? && smB[i]? == smOut[i]?) = true
    · simp only [hCond, ↓reduceIte]
      rw [Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at hCond
      cases hA : tagsA[i]? with
      | none => trivial
      | some tA =>
          cases hB : tagsB[i]? with
          | none => trivial
          | some tB =>
              by_cases hEq : tA = tB
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte]
                have hSlot := hInvB.slotEq i nm (hCond.2.trans hi)
                rw [hB] at hSlot
                exact hSlot
              · have hF : (tA == tB) = false := beq_false_of_ne hEq
                simp [hF]
    · simp [hCond]
  txCtxEq := hInvB.txCtxEq

/-- Keep every `(nm, t)` in `ΓA` whose current lookup in BOTH `ΓA` and `ΓB` is `some t`. -/
def intersectTypes (ΓA ΓB : List (String × ValType)) : List (String × ValType) :=
  ΓA.filter fun p => lookupType ΓA p.1 == some p.2 && lookupType ΓB p.1 == some p.2

theorem lookupType_intersectTypes {ΓA ΓB : List (String × ValType)} {nm : String} {t : ValType}
    (h : lookupType (intersectTypes ΓA ΓB) nm = some t) :
    lookupType ΓA nm = some t ∧ lookupType ΓB nm = some t := by
  unfold lookupType intersectTypes at h
  cases hFind : (ΓA.filter fun p => lookupType ΓA p.1 == some p.2 && lookupType ΓB p.1 == some p.2).find?
      (fun p => p.1 == nm) with
  | none => simp [hFind] at h
  | some kv =>
      simp only [hFind, Option.map_some, Option.some.injEq] at h
      subst h
      have hMem := List.mem_of_find?_eq_some hFind
      have hNameEq : kv.1 = nm := beq_iff_eq.mp (by simpa using List.find?_some hFind)
      rw [List.mem_filter] at hMem
      have hBoth := hMem.2
      rw [Bool.and_eq_true, beq_iff_eq, beq_iff_eq, hNameEq] at hBoth
      exact hBoth

theorem typedEnv_intersect_left {ΓA ΓB : List (String × ValType)} {anfA : ANF.Eval.State}
    (hA : TypedEnv ΓA anfA) : TypedEnv (intersectTypes ΓA ΓB) anfA :=
  fun nm t ht => hA nm t (lookupType_intersectTypes ht).1

theorem typedEnv_intersect_right {ΓA ΓB : List (String × ValType)} {anfB : ANF.Eval.State}
    (hB : TypedEnv ΓB anfB) : TypedEnv (intersectTypes ΓA ΓB) anfB :=
  fun nm t ht => hB nm t (lookupType_intersectTypes ht).2

/-! ## Opcode Stepping Helpers (`OP_ROT`, `OP_ROLL`, `reconcileRoll`, `dropSlotAtDepth`) -/

private theorem runOpcode_OP_ROT_if (v0 v1 v2 : Value) (r : List Value)
    (alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray) :
    Stack.Eval.runOpcode "OP_ROT"
      { stack := v0 :: v1 :: v2 :: r, altstack := alt, outputs := o, props := p, preimage := pre } =
    .ok { stack := v2 :: v0 :: v1 :: r, altstack := alt, outputs := o, props := p, preimage := pre } := rfl

private theorem runOpcode_OP_ROLL_if (d : Nat) (st : List Value)
    (alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray) :
    Stack.Eval.runOpcode "OP_ROLL"
      { stack := .vBigint (Int.ofNat d) :: st, altstack := alt, outputs := o, props := p, preimage := pre } =
    Stack.Eval.applyRoll { stack := st, altstack := alt, outputs := o, props := p, preimage := pre } d := by
  change (match Stack.Eval.asNonNegativeNatNum? (.vBigint (Int.ofNat d)) with
    | none => Except.error (EvalError.typeError "OP_ROLL expects non-negative int")
    | some k => Stack.Eval.applyRoll { stack := st, altstack := alt, outputs := o, props := p, preimage := pre } k) = _
  simp [Stack.Eval.asNonNegativeNatNum?, Int.not_lt.mpr (Int.natCast_nonneg d)]

/-- Lifting slot `d < stk.stack.length` to top via `Lower.reconcileRoll d`. -/
theorem runOps_reconcileRoll {d : Nat} {stk : StackState}
    (hd : d < stk.stack.length) :
    runOps (Lower.reconcileRoll d) stk =
      .ok { stk with stack := stk.stack[d]! :: stk.stack.eraseIdx d } := by
  cases stk with | mk st alt o p pre =>
  dsimp only at hd
  cases d with
  | zero =>
      cases st with
      | nil => simp at hd
      | cons v0 rest => simp [Lower.reconcileRoll, runOps]
  | succ d1 =>
      cases d1 with
      | zero =>
          cases st with
          | nil => simp at hd
          | cons v0 r1 =>
              cases r1 with
              | nil => simp at hd
              | cons v1 r2 =>
                  simp [Lower.reconcileRoll, runOps, stepNonIf, Stack.Eval.applySwap]
      | succ d2 =>
          cases d2 with
          | zero =>
              cases st with
              | nil => simp at hd
              | cons v0 r1 =>
                  cases r1 with
                  | nil => simp at hd
                  | cons v1 r2 =>
                      cases r2 with
                      | nil => simp at hd
                      | cons v2 r3 =>
                          simp [Lower.reconcileRoll, runOps, stepNonIf, Stack.Eval.applyRot]
          | succ d3 =>
              have hNotGe : ¬(d3 + 3 ≥ st.length) := by omega
              simp only [Lower.reconcileRoll]
              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
              simp only [stepNonIf, StackState.push]
              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
              simp only [stepNonIf, runOpcode_OP_ROLL_if]
              simp only [Stack.Eval.applyRoll, hNotGe, ↓reduceIte, runOps]

/-- `StackInvLive` under `liftFromDepth d` (lifting slot `d` to top). -/
def liftTagFromDepth (tags : List SlotTag) (d : Nat) : List SlotTag :=
  match tags[d]? with
  | some t => t :: tags.eraseIdx d
  | none   => tags

theorem stackInvLive_liftFromDepth {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState} {d : Nat}
    (hInv : StackInvLive sm tags anf stk) (hd : d < sm.length) :
    StackInvLive (sm.liftFromDepth d) (liftTagFromDepth tags d) anf
      { stk with stack := stk.stack[d]! :: stk.stack.eraseIdx d } := by
  have hdT : d < tags.length := by rw [hInv.tagsLenEq]; exact hd
  have hdS : d < stk.stack.length := by rw [hInv.lenEq]; exact hd
  have hSmAt : sm[d]? = some sm[d] := List.getElem?_eq_getElem hd
  have hTagsAt : tags[d]? = some tags[d] := List.getElem?_eq_getElem hdT
  have hStkBang : stk.stack[d]! = stk.stack[d] := by
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hdS]; rfl
  unfold Lower.StackMap.liftFromDepth liftTagFromDepth
  rw [hSmAt, hTagsAt]
  constructor
  · simp only [List.length_cons, removeAtDepth_eq_eraseIdx,
      List.length_eraseIdx_of_lt hd, List.length_eraseIdx_of_lt hdS, hInv.lenEq]
  · simp only [List.length_cons, removeAtDepth_eq_eraseIdx,
      List.length_eraseIdx_of_lt hd, List.length_eraseIdx_of_lt hdT, hInv.tagsLenEq]
  · intro i nm hi
    cases i with
    | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at hi
        simp only [List.getElem?_cons_zero, hStkBang]
        have hSlot := hInv.slotEq d nm (by rw [hSmAt, hi])
        rw [hTagsAt, List.getElem?_eq_getElem hdS] at hSlot
        exact hSlot
    | succ j =>
        simp only [List.getElem?_cons_succ, removeAtDepth_eq_eraseIdx] at hi ⊢
        rw [getElem?_eraseIdx] at hi
        rw [getElem?_eraseIdx, getElem?_eraseIdx]
        by_cases hlt : j < d
        · rw [if_pos hlt] at hi ⊢
          simp only [if_pos hlt]
          exact hInv.slotEq j nm hi
        · rw [if_neg hlt] at hi ⊢
          simp only [if_neg hlt]
          exact hInv.slotEq (j + 1) nm hi
  · exact hInv.txCtxEq

/-- Dropping slot `d < sm.length` via `Lower.dropSlotAtDepth sm d`. -/
theorem runOps_dropSlotAtDepth {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState} {d : Nat}
    (hInv : StackInvLive sm tags anf stk) (hd : d < sm.length) :
    runOps (Lower.dropSlotAtDepth sm d).1 stk =
      .ok { stk with stack := stk.stack.eraseIdx d } ∧
    StackInvLive (Lower.dropSlotAtDepth sm d).2 (tags.eraseIdx d) anf
      { stk with stack := stk.stack.eraseIdx d } := by
  have hdStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hd
  refine ⟨?_, stackInvLive_eraseIdx hInv d⟩
  unfold Lower.dropSlotAtDepth
  dsimp only
  cases stk with | mk st alt o p pre =>
  dsimp only at hdStk
  cases d with
  | zero =>
      cases st with
      | nil => simp at hdStk
      | cons v0 rest => simp [runOps, stepNonIf, Stack.Eval.applyDrop]
  | succ d1 =>
      cases d1 with
      | zero =>
          cases st with
          | nil => simp at hdStk
          | cons v0 r1 =>
              cases r1 with
              | nil => simp at hdStk
              | cons v1 r2 => simp [runOps, stepNonIf, Stack.Eval.applyNip]
      | succ d2 =>
          cases d2 with
          | zero =>
              cases st with
              | nil => simp at hdStk
              | cons v0 r1 =>
                  cases r1 with
                  | nil => simp at hdStk
                  | cons v1 r2 =>
                      cases r2 with
                      | nil => simp at hdStk
                      | cons v2 r3 =>
                          change runOps [.opcode "OP_ROT", .drop] _ = _
                          rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
                          simp only [stepNonIf, runOpcode_OP_ROT_if]
                          rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
                          simp [stepNonIf, Stack.Eval.applyDrop, runOps]
          | succ d3 =>
              have hNotGe : ¬(d3 + 3 ≥ st.length) := by omega
              change runOps [.push (.bigint (Int.ofNat (d3 + 3))), .opcode "OP_ROLL", .drop] _ = _
              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
              simp only [stepNonIf, StackState.push]
              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
              simp only [stepNonIf, runOpcode_OP_ROLL_if]
              simp only [Stack.Eval.applyRoll, hNotGe, ↓reduceIte]
              rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
              simp [stepNonIf, Stack.Eval.applyDrop, runOps]

/-! ## `removeConsumedAtDepths`, `trimArmToDepth`, `padArm` -/

/-- Lockstep tag tracker for `Lower.removeConsumedAtDepths.go`. -/
def removeConsumedTagsGo (sm : StackMap) (tags : List SlotTag) : List Nat → Option (StackMap × List SlotTag)
  | [] => some (sm, tags)
  | d :: ds =>
      if d < sm.length then
        removeConsumedTagsGo (sm.removeAtDepth d) (tags.eraseIdx d) ds
      else none

def removeConsumedTags (sm : StackMap) (tags : List SlotTag) (names : List String) :
    Option (StackMap × List SlotTag) :=
  removeConsumedTagsGo sm tags (Lower.dropDepthsFor sm names)

theorem runOps_removeConsumedAtDepths_go :
    ∀ (ds : List Nat) (sm : StackMap) (tags : List SlotTag)
      (anf : ANF.Eval.State) (stk : StackState) (smF : StackMap) (tagsF : List SlotTag),
      StackInvLive sm tags anf stk →
      removeConsumedTagsGo sm tags ds = some (smF, tagsF) →
      let res := Lower.removeConsumedAtDepths.go sm ds
      res.2 = smF ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        stkF.props = stk.props ∧
        stkF.outputs = stk.outputs ∧
        stkF.preimage = stk.preimage ∧
        StackInvLive smF tagsF anf stkF
  | [], sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      simp only [removeConsumedTagsGo, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
  | d :: ds, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      unfold removeConsumedTagsGo at hChk
      by_cases hd : d < sm.length
      · simp only [hd, ↓reduceIte] at hChk
        have ⟨hStepRun, hStepInv⟩ := runOps_dropSlotAtDepth hInv hd
        have ⟨hSmRest, stkF, hRunRest, hAlt, hPr, hOut, hPre, hInvF⟩ :=
          runOps_removeConsumedAtDepths_go ds (sm.removeAtDepth d) (tags.eraseIdx d)
            anf { stk with stack := stk.stack.eraseIdx d } smF tagsF hStepInv hChk
        unfold Lower.removeConsumedAtDepths.go
        dsimp only
        refine ⟨hSmRest, stkF, ?_, hAlt, hPr, hOut, hPre, hInvF⟩
        rw [Stack.Eval.runOps_append]
        have hStepRun' :
            runOps (if d = 0 then [StackOp.drop]
                    else if d = 1 then [StackOp.nip]
                    else if d = 2 then [StackOp.opcode "OP_ROT", StackOp.drop]
                    else [StackOp.push (PushVal.bigint (Int.ofNat d)), StackOp.opcode "OP_ROLL", StackOp.drop]) stk =
            .ok { stk with stack := stk.stack.eraseIdx d } := hStepRun
        rw [hStepRun']
        exact hRunRest
      · simp [hd] at hChk

theorem runOps_removeConsumedAtDepths {sm : StackMap} {tags : List SlotTag}
    {names : List String} {anf : ANF.Eval.State} {stk : StackState}
    {smF : StackMap} {tagsF : List SlotTag}
    (hInv : StackInvLive sm tags anf stk)
    (hChk : removeConsumedTags sm tags names = some (smF, tagsF)) :
    let res := Lower.removeConsumedAtDepths sm names
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stk = .ok stkF ∧
      stkF.altstack = stk.altstack ∧
      stkF.props = stk.props ∧
      stkF.outputs = stk.outputs ∧
      stkF.preimage = stk.preimage ∧
      StackInvLive smF tagsF anf stkF :=
  runOps_removeConsumedAtDepths_go (Lower.dropDepthsFor sm names) sm tags anf stk smF tagsF hInv hChk

/-- Lockstep tag tracker for `Lower.trimArmToDepth`. -/
def trimArmTags (k target : Nat) : Nat → StackMap → List SlotTag → Option (StackMap × List SlotTag)
  | 0, sm, tags => some (sm, tags)
  | fuel + 1, sm, tags =>
      if sm.length > target then
        if k < sm.length then
          trimArmTags k target fuel (sm.removeAtDepth k) (tags.eraseIdx k)
        else none
      else some (sm, tags)

theorem runOps_trimArmToDepth (k target : Nat) :
    ∀ (fuel : Nat) (sm : StackMap) (tags : List SlotTag)
      (anf : ANF.Eval.State) (stk : StackState) (smF : StackMap) (tagsF : List SlotTag),
      StackInvLive sm tags anf stk →
      trimArmTags k target fuel sm tags = some (smF, tagsF) →
      let res := Lower.trimArmToDepth k target fuel sm
      res.2 = smF ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        stkF.props = stk.props ∧
        stkF.outputs = stk.outputs ∧
        stkF.preimage = stk.preimage ∧
        StackInvLive smF tagsF anf stkF
  | 0, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      simp only [trimArmTags, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
  | fuel + 1, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      unfold trimArmTags at hChk
      unfold Lower.trimArmToDepth
      by_cases hGt : sm.length > target
      · simp only [hGt, ↓reduceIte] at hChk ⊢
        by_cases hk : k < sm.length
        · simp only [hk, ↓reduceIte] at hChk
          have ⟨hStepRun, hStepInv⟩ := runOps_dropSlotAtDepth hInv hk
          have ⟨hSmRest, stkF, hRunRest, hAlt, hPr, hOut, hPre, hInvF⟩ :=
            runOps_trimArmToDepth k target fuel (sm.removeAtDepth k) (tags.eraseIdx k)
              anf { stk with stack := stk.stack.eraseIdx k } smF tagsF hStepInv hChk
          refine ⟨hSmRest, stkF, ?_, hAlt, hPr, hOut, hPre, hInvF⟩
          rw [Stack.Eval.runOps_append, hStepRun]
          exact hRunRest
        · simp [hk] at hChk
      · simp only [hGt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk ⊢
        obtain ⟨rfl, rfl⟩ := hChk
        exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩

/-- Lockstep tag tracker for `Lower.padArm`. -/
def padArmTags (padsBelow padsOnTop : Bool) : Nat → StackMap → List SlotTag → (StackMap × List SlotTag)
  | 0, sm, tags => (sm, tags)
  | n + 1, sm, tags =>
      let smPad := sm.pushAnon
      let tagsPad := SlotTag.dead :: tags
      let smSwapped :=
        if padsOnTop || !padsBelow then smPad
        else match smPad with | a :: b :: rest => b :: a :: rest | _ => smPad
      let tagsSwapped :=
        if padsOnTop || !padsBelow then tagsPad
        else match tagsPad with | ta :: tb :: trest => tb :: ta :: trest | _ => tagsPad
      padArmTags padsBelow padsOnTop n smSwapped tagsSwapped

theorem runOps_padArm (padsBelow padsOnTop : Bool) :
    ∀ (n : Nat) (sm : StackMap) (tags : List SlotTag)
      (anf : ANF.Eval.State) (stk : StackState),
      StackInvLive sm tags anf stk →
      let res := Lower.padArm padsBelow padsOnTop n sm
      let tr := padArmTags padsBelow padsOnTop n sm tags
      res.2 = tr.1 ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        stkF.props = stk.props ∧
        stkF.outputs = stk.outputs ∧
        stkF.preimage = stk.preimage ∧
        StackInvLive tr.1 tr.2 anf stkF
  | 0, sm, tags, anf, stk, hInv =>
      ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
  | n + 1, sm, tags, anf, stk, hInv => by
      unfold Lower.padArm padArmTags
      dsimp only
      have hPushRun : runOps [.push (.bytes ByteArray.empty)] stk = .ok (stk.push (.vBytes ByteArray.empty)) := by
        simp [runOps, stepNonIf]
      have hInvPad := stackInvLive_pushAnon hInv (.vBytes ByteArray.empty)
      by_cases hTop : (padsOnTop || !padsBelow) = true
      · simp only [hTop, ↓reduceIte, List.nil_append]
        have ⟨hSmR, stkF, hRunR, hAlt, hPr, hOut, hPre, hInvF⟩ :=
          runOps_padArm padsBelow padsOnTop n sm.pushAnon (.dead :: tags) anf (stk.push (.vBytes ByteArray.empty)) hInvPad
        refine ⟨hSmR, stkF, ?_, hAlt, hPr, hOut, hPre, hInvF⟩
        rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
        simp only [stepNonIf]
        exact hRunR
      · simp only [hTop, Bool.false_eq_true, ↓reduceIte]
        cases hSm : sm with
        | nil =>
            have hTagsNil : tags = [] := by
              have := hInv.tagsLenEq; simpa [hSm] using this
            subst hTagsNil
            simp only [StackMap.pushAnon, List.nil_append]
            have ⟨hSmR, stkF, hRunR, hAlt, hPr, hOut, hPre, hInvF⟩ :=
              runOps_padArm padsBelow padsOnTop n [none] [.dead] anf (stk.push (.vBytes ByteArray.empty))
                (by simpa [hSm, StackMap.pushAnon] using hInvPad)
            refine ⟨hSmR, stkF, ?_, hAlt, hPr, hOut, hPre, hInvF⟩
            rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
            simp only [stepNonIf]
            exact hRunR
        | cons b smRest =>
            cases hTags : tags with
            | nil =>
                have := hInv.tagsLenEq; simp [hSm, hTags] at this
            | cons tb tagsRest =>
                cases hStk : stk.stack with
                | nil =>
                    have := hInv.lenEq; simp [hSm, hStk] at this
                | cons vb stkRest =>
                    have hInvSwap : StackInvLive (b :: none :: smRest) (tb :: .dead :: tagsRest) anf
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
                    have ⟨hSmR, stkF, hRunR, hAlt, hPr, hOut, hPre, hInvF⟩ :=
                      runOps_padArm padsBelow padsOnTop n (b :: none :: smRest) (tb :: .dead :: tagsRest) anf
                        { stk with stack := vb :: .vBytes ByteArray.empty :: stkRest } hInvSwap
                    refine ⟨hSmR, stkF, ?_, hAlt, hPr, hOut, hPre, hInvF⟩
                    simp only [StackMap.pushAnon, List.cons_append, List.nil_append]
                    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
                    simp only [stepNonIf, StackState.push]
                    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
                    simp only [stepNonIf, Stack.Eval.applySwap, hStk]
                    exact hRunR

/-! ## `sinkResultBlock`, `adoptDeclaredResults`, and `shadowRebind` Helpers -/

/-- Lockstep tag tracker for `Lower.sinkResultBlock`. -/
def sinkResultTags (n sinkBelow : Nat) (sm : StackMap) (tags : List SlotTag) :
    Option (StackMap × List SlotTag) :=
  if sinkBelow == 0 then some (sm, tags)
  else
    let w := n + sinkBelow
    (List.range sinkBelow).foldl
      (init := some (sm, tags))
      fun acc _ =>
        match acc with
        | none => none
        | some (m, ts) =>
            if w - 1 < m.length then some (m.liftFromDepth (w - 1), liftTagFromDepth ts (w - 1))
            else none

private theorem runOps_sinkResultBlock_fold (w : Nat) :
    ∀ (xs : List Nat) (ops0 : List StackOp) (m0 : StackMap) (t0 : List SlotTag)
      (anf : ANF.Eval.State) (stk0 : StackState) (mF : StackMap) (tF : List SlotTag),
      StackInvLive m0 t0 anf stk0 →
      (xs.foldl (init := some (m0, t0)) fun acc _ =>
        match acc with
        | none => none
        | some (m, ts) =>
            if w - 1 < m.length then some (m.liftFromDepth (w - 1), liftTagFromDepth ts (w - 1))
            else none) = some (mF, tF) →
      let res := xs.foldl (init := (ops0, m0)) fun (ops, m) _ =>
        (ops ++ Lower.reconcileRoll (w - 1), m.liftFromDepth (w - 1))
      res.2 = mF ∧
      ∃ (tailOps : List StackOp) (stkF : StackState),
        res.1 = ops0 ++ tailOps ∧
        runOps tailOps stk0 = .ok stkF ∧
        stkF.altstack = stk0.altstack ∧
        stkF.props = stk0.props ∧
        stkF.outputs = stk0.outputs ∧
        stkF.preimage = stk0.preimage ∧
        StackInvLive mF tF anf stkF
  | [], ops0, m0, t0, anf, stk0, mF, tF, hInv, hChk => by
      simp only [List.foldl_nil, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, [], stk0, by simp, Stack.Eval.runOps_nil stk0, rfl, rfl, rfl, rfl, hInv⟩
  | _ :: xs, ops0, m0, t0, anf, stk0, mF, tF, hInv, hChk => by
      simp only [List.foldl_cons] at hChk ⊢
      by_cases hw : w - 1 < m0.length
      · simp only [hw, ↓reduceIte] at hChk
        have hwS : w - 1 < stk0.stack.length := by rw [hInv.lenEq]; exact hw
        have hRoll := runOps_reconcileRoll hwS
        have hInv1 := stackInvLive_liftFromDepth hInv hw
        have ⟨hSmF, tailOps, stkF, hOpsEq, hRunTail, hAlt, hPr, hOut, hPre, hInvF⟩ :=
          runOps_sinkResultBlock_fold w xs (ops0 ++ Lower.reconcileRoll (w - 1))
            (m0.liftFromDepth (w - 1)) (liftTagFromDepth t0 (w - 1))
            anf { stk0 with stack := stk0.stack[w - 1]! :: stk0.stack.eraseIdx (w - 1) } mF tF hInv1 hChk
        refine ⟨hSmF, Lower.reconcileRoll (w - 1) ++ tailOps, stkF,
          by rw [hOpsEq, List.append_assoc], ?_, hAlt, hPr, hOut, hPre, hInvF⟩
        rw [Stack.Eval.runOps_append, hRoll]
        exact hRunTail
      · simp only [hw, ↓reduceIte] at hChk
        have hNone : ∀ (ys : List Nat), (ys.foldl (init := (none : Option (StackMap × List SlotTag))) fun acc (_ : Nat) =>
            match acc with
            | none => none
            | some (m, ts) =>
                if w - 1 < m.length then some (m.liftFromDepth (w - 1), liftTagFromDepth ts (w - 1))
                else none) = none := by
          intro ys; induction ys with | nil => rfl | cons _ ys ih => exact ih
        rw [hNone xs] at hChk; cases hChk

theorem runOps_sinkResultBlock {n sinkBelow : Nat} {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState} {smF : StackMap} {tagsF : List SlotTag}
    (hInv : StackInvLive sm tags anf stk)
    (hChk : sinkResultTags n sinkBelow sm tags = some (smF, tagsF)) :
    let res := Lower.sinkResultBlock n sinkBelow sm
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stk = .ok stkF ∧
      stkF.altstack = stk.altstack ∧
      stkF.props = stk.props ∧
      stkF.outputs = stk.outputs ∧
      stkF.preimage = stk.preimage ∧
      StackInvLive smF tagsF anf stkF := by
  unfold sinkResultTags at hChk
  unfold Lower.sinkResultBlock
  by_cases hZero : (sinkBelow == 0) = true
  · simp only [hZero, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk ⊢
    obtain ⟨rfl, rfl⟩ := hChk
    exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
  · simp only [hZero, Bool.false_eq_true, ↓reduceIte] at hChk ⊢
    have ⟨hSmF, tailOps, stkF, hOpsEq, hRunTail, hAlt, hPr, hOut, hPre, hInvF⟩ :=
      runOps_sinkResultBlock_fold (n + sinkBelow) (List.range sinkBelow) [] sm tags anf stk smF tagsF hInv hChk
    simp only [List.nil_append] at hOpsEq
    refine ⟨hSmF, stkF, by rw [hOpsEq]; exact hRunTail, hAlt, hPr, hOut, hPre, hInvF⟩

/-! ### Lockstep `alignInheritedLayout` & `reconcileAndAlignArm` Helpers (Issue #178) -/

/-- Lockstep tag tracker for `Lower.applyAlignDepths`. -/
def applyAlignDepthsTags : List Nat → StackMap → List SlotTag → Option (StackMap × List SlotTag)
  | [], sm, tags => some (sm, tags)
  | d :: ds, sm, tags =>
      if d < sm.length then
        applyAlignDepthsTags ds (sm.liftFromDepth d) (liftTagFromDepth tags d)
      else none

/-- Lockstep tag tracker for `Lower.alignInheritedLayout`. -/
def alignInheritedLayoutTags (parent : StackMap) (order : List String)
    (sm : StackMap) (tags : List SlotTag) : Option (StackMap × List SlotTag) :=
  applyAlignDepthsTags (Lower.alignDepths parent order sm) sm tags

/-- Lockstep tag tracker for `Lower.reconcileAndAlignArm`. -/
def reconcileAndAlignArmTags (parent : StackMap) (order : List String)
    (sm : StackMap) (tags : List SlotTag) (drops : List String) : Option (StackMap × List SlotTag) :=
  match removeConsumedTags sm tags drops with
  | none => none
  | some (smDrop, tagsDrop) => alignInheritedLayoutTags parent order smDrop tagsDrop

private theorem runOps_applyAlignDepths :
    ∀ (ds : List Nat) (sm : StackMap) (tags : List SlotTag)
      (anf : ANF.Eval.State) (stk : StackState) (smF : StackMap) (tagsF : List SlotTag),
      StackInvLive sm tags anf stk →
      applyAlignDepthsTags ds sm tags = some (smF, tagsF) →
      let res := Lower.applyAlignDepths ds sm
      res.2 = smF ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        stkF.props = stk.props ∧
        stkF.outputs = stk.outputs ∧
        stkF.preimage = stk.preimage ∧
        StackInvLive smF tagsF anf stkF
  | [], sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      simp only [applyAlignDepthsTags, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
  | d :: ds, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      unfold applyAlignDepthsTags at hChk
      by_cases hd : d < sm.length
      · simp only [hd, ↓reduceIte] at hChk
        have hdS : d < stk.stack.length := by rw [hInv.lenEq]; exact hd
        have hRoll := runOps_reconcileRoll hdS
        have hInv1 := stackInvLive_liftFromDepth hInv hd
        have ⟨hSmF, stkF, hRunRest, hAlt, hPr, hOut, hPre, hInvF⟩ :=
          runOps_applyAlignDepths ds (sm.liftFromDepth d) (liftTagFromDepth tags d)
            anf { stk with stack := stk.stack[d]! :: stk.stack.eraseIdx d } smF tagsF hInv1 hChk
        unfold Lower.applyAlignDepths
        dsimp only
        refine ⟨hSmF, stkF, ?_, hAlt, hPr, hOut, hPre, hInvF⟩
        rw [Stack.Eval.runOps_append, hRoll]
        exact hRunRest
      · simp [hd] at hChk

theorem runOps_reconcileAndAlignArm {parent : StackMap} {order : List String}
    {sm : StackMap} {tags : List SlotTag} {drops : List String}
    {anf : ANF.Eval.State} {stk : StackState} {smF : StackMap} {tagsF : List SlotTag}
    (hInv : StackInvLive sm tags anf stk)
    (hChk : reconcileAndAlignArmTags parent order sm tags drops = some (smF, tagsF)) :
    let res := Lower.reconcileAndAlignArm parent order sm drops
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stk = .ok stkF ∧
      stkF.altstack = stk.altstack ∧
      stkF.props = stk.props ∧
      stkF.outputs = stk.outputs ∧
      stkF.preimage = stk.preimage ∧
      StackInvLive smF tagsF anf stkF := by
  unfold reconcileAndAlignArmTags at hChk
  cases hRm : removeConsumedTags sm tags drops with
  | none => simp [hRm] at hChk
  | some pRm =>
      rcases pRm with ⟨smDrop, tagsDrop⟩
      simp only [hRm] at hChk
      have ⟨hSmDrop, stk1, hRun1, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
        runOps_removeConsumedAtDepths hInv hRm
      have ⟨hSmF, stkF, hRun2, hAlt2, hPr2, hOut2, hPre2, hInvF⟩ :=
        runOps_applyAlignDepths (Lower.alignDepths parent order smDrop) smDrop tagsDrop anf stk1 smF tagsF hInv1 hChk
      unfold Lower.reconcileAndAlignArm Lower.alignInheritedLayout
      dsimp only
      rw [hSmDrop]
      refine ⟨hSmF, stkF, ?_, by rw [hAlt2, hAlt1], by rw [hPr2, hPr1], by rw [hOut2, hOut1], by rw [hPre2, hPre1], hInvF⟩
      rw [Stack.Eval.runOps_append, hRun1]
      exact hRun2

/-- Lockstep tag tracker for `Lower.adoptDeclaredResults smParent results`, starting
from the merged post-`OP_ENDIF` stack `(smWith, tagsWith)` where `smWith = results.foldl StackMap.push smParent`. -/
def adoptDeclaredTags (smParent : StackMap) (tagsWith : List SlotTag) (results : List String) :
    Option (StackMap × List SlotTag) :=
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
      else sinkResultTags n sinkBelow m1 ts1

private theorem runOps_adoptPhase1_fold (n : Nat) :
    ∀ (names : List String) (ops0 : List StackOp) (m0 : StackMap) (t0 : List SlotTag) (sink0 : Nat)
      (anf : ANF.Eval.State) (stk0 : StackState) (m1 : StackMap) (t1 : List SlotTag) (sink1 : Nat),
      StackInvLive m0 t0 anf stk0 →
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
        stk1.props = stk0.props ∧
        stk1.outputs = stk0.outputs ∧
        stk1.preimage = stk0.preimage ∧
        StackInvLive m1 t1 anf stk1
  | [], ops0, m0, t0, sink0, anf, stk0, m1, t1, sink1, hInv, hChk => by
      simp only [List.foldl_nil, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl, rfl⟩ := hChk
      exact ⟨rfl, rfl, [], stk0, by simp, Stack.Eval.runOps_nil stk0, rfl, rfl, rfl, rfl, hInv⟩
  | nm :: nms, ops0, m0, t0, sink0, anf, stk0, m1, t1, sink1, hInv, hChk => by
      simp only [List.foldl_cons] at hChk ⊢
      cases hFind : m0.findFrom? n nm with
      | none =>
          simp only [hFind] at hChk ⊢
          exact runOps_adoptPhase1_fold n nms ops0 m0 t0 sink0 anf stk0 m1 t1 sink1 hInv hChk
      | some d =>
          simp only [hFind] at hChk ⊢
          by_cases hd : d < m0.length
          · simp only [hd, ↓reduceIte] at hChk
            have hdS : d < stk0.stack.length := by rw [hInv.lenEq]; exact hd
            have hDrop := runOps_reconcileRoll_drop hdS
            have hInvNext := stackInvLive_eraseIdx hInv d
            have ⟨hM1, hS1, tailOps, stk1, hOpsEq, hRunTail, hAlt, hPr, hOut, hPre, hInv1⟩ :=
              runOps_adoptPhase1_fold n nms (ops0 ++ Lower.reconcileRoll d ++ [.drop])
                (m0.removeAtDepth d) (t0.eraseIdx d) (if d - n < sink0 then sink0 - 1 else d - n)
                anf { stk0 with stack := stk0.stack.eraseIdx d } m1 t1 sink1 hInvNext hChk
            refine ⟨hM1, hS1, (Lower.reconcileRoll d ++ [.drop]) ++ tailOps, stk1,
              by rw [hOpsEq]; simp [List.append_assoc], ?_, hAlt, hPr, hOut, hPre, hInv1⟩
            rw [Stack.Eval.runOps_append, hDrop]
            exact hRunTail
          · simp only [hd, ↓reduceIte] at hChk
            have hNone : ∀ (ys : List String), (ys.foldl (init := (none : Option (StackMap × List SlotTag × Nat))) fun acc name =>
                match acc with
                | none => none
                | some (m, ts, sink) =>
                    match m.findFrom? n name with
                    | some d => if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - n < sink then sink - 1 else d - n) else none
                    | none => some (m, ts, sink)) = none := by
              intro ys; induction ys with | nil => rfl | cons _ ys ih => exact ih
            rw [hNone nms] at hChk; cases hChk

theorem runOps_adoptDeclaredResults {smParent : StackMap} {tagsWith : List SlotTag}
    {results : List String} {anf : ANF.Eval.State} {stkWith : StackState}
    {smF : StackMap} {tagsF : List SlotTag}
    (hInv : StackInvLive (results.foldl StackMap.push smParent) tagsWith anf stkWith)
    (hChk : adoptDeclaredTags smParent tagsWith results = some (smF, tagsF)) :
    let res := Lower.adoptDeclaredResults smParent results
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stkWith = .ok stkF ∧
      stkF.altstack = stkWith.altstack ∧
      stkF.props = stkWith.props ∧
      stkF.outputs = stkWith.outputs ∧
      stkF.preimage = stkWith.preimage ∧
      StackInvLive smF tagsF anf stkF := by
  unfold adoptDeclaredTags at hChk
  dsimp only at hChk
  cases hSt1 : (results.reverse.foldl (init := some (results.foldl StackMap.push smParent, tagsWith, 0))
      fun acc name =>
        match acc with
        | none => none
        | some (m, ts, sink) =>
            match m.findFrom? results.length name with
            | some d => if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - results.length < sink then sink - 1 else d - results.length) else none
            | none => some (m, ts, sink)) with
  | none => simp [hSt1] at hChk
  | some triple =>
      rcases triple with ⟨m1, ts1, sinkBelow⟩
      simp only [hSt1] at hChk
      cases hWin : Lower.sinkWindowHasResultName results.length sinkBelow results m1 with
      | true => simp [hWin] at hChk
      | false =>
      simp only [hWin, Bool.false_eq_true, ↓reduceIte] at hChk
      have ⟨hM1, hS1, tail1, stk1, hOps1, hRun1, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
        runOps_adoptPhase1_fold results.length results.reverse [] (results.foldl StackMap.push smParent)
          tagsWith 0 anf stkWith m1 ts1 sinkBelow hInv hSt1
      simp only [List.nil_append] at hOps1
      have ⟨hSmF, stkF, hRun2, hAlt2, hPr2, hOut2, hPre2, hInvF⟩ :=
        runOps_sinkResultBlock hInv1 hChk
      have hPair :
          (results.reverse.foldl (init := (([] : List StackOp), results.foldl StackMap.push smParent, 0))
            fun (ops, m, sink) name =>
              match m.findFrom? results.length name with
              | some d => (ops ++ Lower.reconcileRoll d ++ [.drop], m.removeAtDepth d, if d - results.length < sink then sink - 1 else d - results.length)
              | none => (ops, m, sink)) = (tail1, m1, sinkBelow) :=
        Prod.ext hOps1 (Prod.ext hM1 hS1)
      have hRes : Lower.adoptDeclaredResults smParent results =
          (tail1 ++ (Lower.sinkResultBlock results.length sinkBelow m1).1,
           (Lower.sinkResultBlock results.length sinkBelow m1).2) := by
        unfold Lower.adoptDeclaredResults
        dsimp only
        have hF : ∀ (f : List StackOp × StackMap × Nat → String → List StackOp × StackMap × Nat),
            (∀ x name, f x name =
              match x.2.1.findFrom? results.length name with
              | some d => (x.1 ++ Lower.reconcileRoll d ++ [.drop], x.2.1.removeAtDepth d, if d - results.length < x.2.2 then x.2.2 - 1 else d - results.length)
              | none => (x.1, x.2.1, x.2.2)) →
            List.foldl f ([], results.foldl StackMap.push smParent, 0) results.reverse = (tail1, m1, sinkBelow) := by
          intro f hf
          have hfeq : f = fun (ops, m, sink) name =>
              match m.findFrom? results.length name with
              | some d => (ops ++ Lower.reconcileRoll d ++ [.drop], m.removeAtDepth d, if d - results.length < sink then sink - 1 else d - results.length)
              | none => (ops, m, sink) := by
            funext ⟨ops, m, sink⟩ name
            exact hf (ops, m, sink) name
          rw [hfeq]
          exact hPair
        rw [hF _ (fun x name => by cases x.2.1.findFrom? results.length name <;> rfl)]
        simp [hWin]
      dsimp only
      rw [hRes]
      dsimp only
      refine ⟨hSmF, stkF, ?_, by rw [hAlt2, hAlt1], by rw [hPr2, hPr1], by rw [hOut2, hOut1], by rw [hPre2, hPre1], hInvF⟩
      rw [Stack.Eval.runOps_append, hRun1]
      exact hRun2

/-- `shadowRebind` else-arm synthesis (`dup` / `over` / `pickStruct d`). -/
theorem runOps_elseSynth {smBranch : StackMap} {tagsBranch : List SlotTag}
    {anf : ANF.Eval.State} {stkBranch : StackState} {d : Nat} {topName : String} {tag : SlotTag} {v : Value}
    (hInv : StackInvLive smBranch tagsBranch anf stkBranch)
    (hd : smBranch.depth? topName = some d)
    (hTag : tagsBranch[d]? = some tag)
    (hLive : tag ≠ .dead)
    (hv : tagMatches anf topName v tag) :
    let elseSynth : List StackOp :=
      if d == 0 then [.dup] else if d == 1 then [.over] else [.pickStruct d]
    runOps elseSynth stkBranch = .ok (stkBranch.push v) ∧
    StackInvLive (smBranch.push topName) (tag :: tagsBranch) anf (stkBranch.push v) := by
  have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hd
  have hGetStk : stkBranch.stack[d]? = some v := by
    have hSlot := hInv.slotEq d topName hGetSm
    rw [hTag] at hSlot
    cases tag with
    | dead  => exact absurd rfl hLive
    | ref   => rw [hSlot]; exact hv
    | param => rw [hSlot]; exact hv
  have hLtS : d < stkBranch.stack.length := by rw [hInv.lenEq]; exact hLt
  refine ⟨?_, stackInvLive_push hInv topName tag v hv⟩
  dsimp only
  cases d with
  | zero =>
      cases hStk : stkBranch.stack with
      | nil => simp [hStk] at hLtS
      | cons v0 r =>
          simp only [hStk, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
          subst hGetStk
          simp [runOps, stepNonIf, Stack.Eval.applyDup, hStk]
  | succ d1 =>
      cases d1 with
      | zero =>
          cases hStk : stkBranch.stack with
          | nil => simp [hStk] at hLtS
          | cons v0 r1 =>
              cases r1 with
              | nil => simp [hStk] at hLtS
              | cons v1 r2 =>
                  simp only [hStk, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
                  subst hGetStk
                  simp [runOps, stepNonIf, Stack.Eval.applyOver, hStk, StackState.push]
      | succ d2 =>
          have hNotGe : ¬(d2 + 2 ≥ stkBranch.stack.length) := by omega
          have hBang : stkBranch.stack[d2 + 2]! = v := by
            rw [List.getElem!_eq_getElem?_getD, hGetStk]; rfl
          simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]

/-- `shadowRebind` post-ENDIF cleanup (`nip` at `d = 0`, `reconcileRoll (d + 1) ++ [.drop]` at `d ≥ 1`). -/
theorem runOps_shadowCleanup {d : Nat} {stk : StackState}
    (hd : d + 1 < stk.stack.length) :
    let cleanup : List StackOp :=
      if d == 0 then [.nip] else Lower.reconcileRoll (d + 1) ++ [.drop]
    runOps cleanup stk = .ok { stk with stack := stk.stack.eraseIdx (d + 1) } := by
  dsimp only
  cases d with
  | zero =>
      cases hStk : stk.stack with
      | nil => simp [hStk] at hd
      | cons v0 r1 =>
          cases r1 with
          | nil => simp [hStk] at hd
          | cons v1 r2 => simp [runOps, stepNonIf, Stack.Eval.applyNip, hStk]
  | succ k =>
      exact runOps_reconcileRoll_drop hd

/-! ## Direct `.ifOp` Execution Lemma -/

/-- Execute `[.ifOp thn els]` on a boolean top-of-stack value. -/
theorem runOps_singleton_ifOp (thn : List StackOp) (els : Option (List StackOp))
    (b : Bool) (rest : List Value) (stk : StackState) (hStk : stk.stack = .vBool b :: rest) :
    runOps [.ifOp thn els] stk =
      if b then runOps thn { stk with stack := rest }
      else match els with
           | some eOps => runOps eOps { stk with stack := rest }
           | none      => .ok { stk with stack := rest } := by
  conv => lhs; unfold runOps
  simp only [StackState.pop?, hStk, Stack.Eval.asBool?]
  cases b with
  | true =>
      simp only [↓reduceIte]
      cases hR : runOps thn { stk with stack := rest } with
      | error e => rfl
      | ok s' => exact Stack.Eval.runOps_nil s'
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases els with
      | none => exact Stack.Eval.runOps_nil _
      | some eOps =>
          dsimp only
          cases hR : runOps eOps { stk with stack := rest } with
          | error e => rfl
          | ok s' => exact Stack.Eval.runOps_nil s'

/-! ## Pure Stack-Map Agreement Lemmas (for error-branch reasoning without `stk`) -/

private theorem removeConsumedAtDepths_go_snd_eq :
    ∀ (ds : List Nat) (sm smF : StackMap) (tags tagsF : List SlotTag),
      removeConsumedTagsGo sm tags ds = some (smF, tagsF) →
      (Lower.removeConsumedAtDepths.go sm ds).2 = smF
  | [], sm, smF, _, _, h => by
      unfold removeConsumedTagsGo at h
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      exact h.1
  | d :: ds, sm, smF, tags, tagsF, h => by
      unfold removeConsumedTagsGo at h
      by_cases hLt : d < sm.length
      · simp only [hLt, ↓reduceIte] at h
        unfold Lower.removeConsumedAtDepths.go
        dsimp only
        exact removeConsumedAtDepths_go_snd_eq ds (sm.removeAtDepth d) smF (tags.eraseIdx d) tagsF h
      · simp only [hLt, ↓reduceIte] at h; cases h

theorem removeConsumedAtDepths_snd_eq {sm smF : StackMap} {tags tagsF : List SlotTag}
    {names : List String}
    (h : removeConsumedTags sm tags names = some (smF, tagsF)) :
    (Lower.removeConsumedAtDepths sm names).2 = smF := by
  unfold removeConsumedTags at h
  unfold Lower.removeConsumedAtDepths
  exact removeConsumedAtDepths_go_snd_eq (Lower.dropDepthsFor sm names) sm smF tags tagsF h

theorem applyAlignDepths_snd_eq :
    ∀ (ds : List Nat) (sm smF : StackMap) (tags tagsF : List SlotTag),
      applyAlignDepthsTags ds sm tags = some (smF, tagsF) →
      (Lower.applyAlignDepths ds sm).2 = smF
  | [], sm, smF, _, _, h => by
      simp only [applyAlignDepthsTags, Option.some.injEq, Prod.mk.injEq] at h
      exact h.1
  | d :: ds, sm, smF, tags, tagsF, h => by
      unfold applyAlignDepthsTags at h
      by_cases hd : d < sm.length
      · simp only [hd, ↓reduceIte] at h
        unfold Lower.applyAlignDepths
        dsimp only
        exact applyAlignDepths_snd_eq ds (sm.liftFromDepth d) smF (liftTagFromDepth tags d) tagsF h
      · simp [hd] at h

theorem reconcileAndAlignArm_snd_eq {parent : StackMap} {order : List String}
    {sm smF : StackMap} {tags tagsF : List SlotTag} {drops : List String}
    (h : reconcileAndAlignArmTags parent order sm tags drops = some (smF, tagsF)) :
    (Lower.reconcileAndAlignArm parent order sm drops).2 = smF := by
  unfold reconcileAndAlignArmTags at h
  cases hRm : removeConsumedTags sm tags drops with
  | none => simp [hRm] at h
  | some pRm =>
      rcases pRm with ⟨smDrop, tagsDrop⟩
      simp only [hRm] at h
      have hSmDrop := removeConsumedAtDepths_snd_eq hRm
      unfold Lower.reconcileAndAlignArm Lower.alignInheritedLayout
      dsimp only
      rw [hSmDrop]
      exact applyAlignDepths_snd_eq _ smDrop smF tagsDrop tagsF h

theorem trimArmToDepth_snd_eq (k target : Nat) :
    ∀ (fuel : Nat) (sm smF : StackMap) (tags tagsF : List SlotTag),
      trimArmTags k target fuel sm tags = some (smF, tagsF) →
      (Lower.trimArmToDepth k target fuel sm).2 = smF
  | 0, sm, smF, _, _, h => by
      unfold trimArmTags at h; simp only [Option.some.injEq, Prod.mk.injEq] at h
      unfold Lower.trimArmToDepth; exact h.1
  | fuel + 1, sm, smF, tags, tagsF, h => by
      unfold trimArmTags at h
      unfold Lower.trimArmToDepth
      by_cases hGt : sm.length > target
      · simp only [hGt, ↓reduceIte] at h ⊢
        by_cases hLt : k < sm.length
        · simp only [hLt, ↓reduceIte] at h
          exact trimArmToDepth_snd_eq k target fuel (sm.removeAtDepth k) smF (tags.eraseIdx k) tagsF h
        · simp only [hLt, ↓reduceIte] at h; cases h
      · simp only [hGt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at h ⊢
        exact h.1

theorem padArm_snd_eq (padsBelow padsOnTop : Bool) :
    ∀ (n : Nat) (sm : StackMap) (tags : List SlotTag),
      (Lower.padArm padsBelow padsOnTop n sm).2 = (padArmTags padsBelow padsOnTop n sm tags).1
  | 0, sm, tags => rfl
  | n + 1, sm, tags => by
      unfold Lower.padArm padArmTags
      dsimp only
      by_cases hTop : (padsOnTop || !padsBelow) = true
      · simp only [hTop, ↓reduceIte]
        exact padArm_snd_eq padsBelow padsOnTop n sm.pushAnon (.dead :: tags)
      · simp only [hTop, Bool.false_eq_true, ↓reduceIte]
        cases sm with
        | nil =>
            simp only [StackMap.pushAnon]
            exact padArm_snd_eq padsBelow padsOnTop n [none] _
        | cons b rest =>
            simp only [StackMap.pushAnon]
            exact padArm_snd_eq padsBelow padsOnTop n (b :: none :: rest) _

private theorem sinkResultBlock_fold_snd_eq (n sinkBelow : Nat) :
    ∀ (ks : List Nat) (acc : List StackOp) (sm smF : StackMap) (tags tagsF : List SlotTag),
      (ks.foldl (init := some (sm, tags)) fun acc _ =>
        match acc with
        | none => none
        | some (m, ts) =>
            if n + sinkBelow - 1 < m.length then
              some (m.liftFromDepth (n + sinkBelow - 1), liftTagFromDepth ts (n + sinkBelow - 1))
            else none) = some (smF, tagsF) →
      (ks.foldl (init := (acc, sm)) fun (ops, m) _ =>
        (ops ++ Lower.reconcileRoll (n + sinkBelow - 1), m.liftFromDepth (n + sinkBelow - 1))).2 = smF
  | [], _, sm, smF, _, _, h => by
      simp only [List.foldl_nil, Option.some.injEq, Prod.mk.injEq] at h ⊢
      exact h.1
  | _ :: ks, acc, sm, smF, tags, tagsF, h => by
      simp only [List.foldl_cons] at h ⊢
      by_cases hLt : n + sinkBelow - 1 < sm.length
      · simp only [hLt, ↓reduceIte] at h
        exact sinkResultBlock_fold_snd_eq n sinkBelow ks _ _ smF _ tagsF h
      · simp only [hLt, ↓reduceIte] at h
        have hNone : ∀ (l : List Nat),
            l.foldl (init := (none : Option (StackMap × List SlotTag))) (fun acc _ =>
              match acc with
              | none => none
              | some (m, ts) =>
                  if n + sinkBelow - 1 < m.length then
                    some (m.liftFromDepth (n + sinkBelow - 1), liftTagFromDepth ts (n + sinkBelow - 1))
                  else none) = none := by
          intro l; induction l with | nil => rfl | cons _ _ ih => exact ih
        rw [hNone] at h; cases h

private theorem sinkResultBlock_snd_eq {n sinkBelow : Nat} {sm smF : StackMap}
    {tags tagsF : List SlotTag}
    (h : sinkResultTags n sinkBelow sm tags = some (smF, tagsF)) :
    (Lower.sinkResultBlock n sinkBelow sm).2 = smF := by
  unfold sinkResultTags at h
  unfold Lower.sinkResultBlock
  by_cases hZero : (sinkBelow == 0) = true
  · simp only [hZero, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at h ⊢
    exact h.1
  · simp only [hZero, Bool.false_eq_true, ↓reduceIte] at h ⊢
    exact sinkResultBlock_fold_snd_eq n sinkBelow (List.range sinkBelow) [] sm smF tags tagsF h

private theorem adoptPhase1_fold_snd_eq (n : Nat) :
    ∀ (names : List String) (acc : List StackOp) (sm m1 : StackMap) (tags ts1 : List SlotTag)
      (sink sinkBelow : Nat),
      (names.foldl (init := some (sm, tags, sink)) fun acc name =>
        match acc with
        | none => none
        | some (m, ts, s) =>
            match m.findFrom? n name with
            | some d => if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - n < s then s - 1 else d - n) else none
            | none => some (m, ts, s)) = some (m1, ts1, sinkBelow) →
      let r := names.foldl (init := (acc, sm, sink)) fun (ops, m, s) name =>
        match m.findFrom? n name with
        | some d => (ops ++ Lower.reconcileRoll d ++ [.drop], m.removeAtDepth d, if d - n < s then s - 1 else d - n)
        | none => (ops, m, s)
      r.2.1 = m1 ∧ r.2.2 = sinkBelow
  | [], _, sm, m1, _, _, sink, sinkBelow, h => by
      simp only [List.foldl_nil, Option.some.injEq, Prod.mk.injEq] at h
      exact ⟨h.1, h.2.2⟩
  | nm :: nms, acc, sm, m1, tags, ts1, sink, sinkBelow, h => by
      simp only [List.foldl_cons] at h ⊢
      cases hFind : sm.findFrom? n nm with
      | none =>
          simp only [hFind] at h ⊢
          exact adoptPhase1_fold_snd_eq n nms acc sm m1 tags ts1 sink sinkBelow h
      | some d =>
          simp only [hFind] at h ⊢
          by_cases hLt : d < sm.length
          · simp only [hLt, ↓reduceIte] at h
            exact adoptPhase1_fold_snd_eq n nms _ (sm.removeAtDepth d) m1 (tags.eraseIdx d) ts1 (if d - n < sink then sink - 1 else d - n) sinkBelow h
          · simp only [hLt, ↓reduceIte] at h
            have hNone : ∀ (l : List String),
                l.foldl (init := (none : Option (StackMap × List SlotTag × Nat))) (fun acc name =>
                  match acc with
                  | none => none
                  | some (m, ts, s) =>
                      match m.findFrom? n name with
                      | some d => if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - n < s then s - 1 else d - n) else none
                      | none => some (m, ts, s)) = none := by
              intro l; induction l with | nil => rfl | cons _ _ ih => exact ih
            rw [hNone] at h; cases h

theorem adoptDeclaredResults_snd_eq {smParent smF : StackMap} {tagsWith tagsF : List SlotTag}
    {results : List String}
    (h : adoptDeclaredTags smParent tagsWith results = some (smF, tagsF)) :
    (Lower.adoptDeclaredResults smParent results).2 = smF := by
  unfold adoptDeclaredTags at h
  dsimp only at h
  cases hSt1 : (results.reverse.foldl (init := some (results.foldl StackMap.push smParent, tagsWith, 0))
      fun acc name =>
        match acc with
        | none => none
        | some (m, ts, sink) =>
            match m.findFrom? results.length name with
            | some d => if d < m.length then some (m.removeAtDepth d, ts.eraseIdx d, if d - results.length < sink then sink - 1 else d - results.length) else none
            | none => some (m, ts, sink)) with
  | none => simp [hSt1] at h
  | some triple =>
      rcases triple with ⟨m1, ts1, sinkBelow⟩
      simp only [hSt1] at h
      cases hWin : Lower.sinkWindowHasResultName results.length sinkBelow results m1 with
      | true => simp [hWin] at h
      | false =>
      simp only [hWin, Bool.false_eq_true, ↓reduceIte] at h
      have ⟨hM1, hS1⟩ := adoptPhase1_fold_snd_eq results.length results.reverse []
        (results.foldl StackMap.push smParent) m1 tagsWith ts1 0 sinkBelow hSt1
      have hSmF := sinkResultBlock_snd_eq h
      unfold Lower.adoptDeclaredResults
      dsimp only
      have hF : ∀ (f : List StackOp × StackMap × Nat → String → List StackOp × StackMap × Nat),
          (∀ x name, f x name =
            match x.2.1.findFrom? results.length name with
            | some d => (x.1 ++ Lower.reconcileRoll d ++ [.drop], x.2.1.removeAtDepth d, if d - results.length < x.2.2 then x.2.2 - 1 else d - results.length)
            | none => (x.1, x.2.1, x.2.2)) →
          (List.foldl f ([], results.foldl StackMap.push smParent, 0) results.reverse).2 = (m1, sinkBelow) := by
        intro f hf
        have hfeq : f = fun (ops, m, s) name =>
            match m.findFrom? results.length name with
            | some d => (ops ++ Lower.reconcileRoll d ++ [.drop], m.removeAtDepth d, if d - results.length < s then s - 1 else d - results.length)
            | none => (ops, m, s) := by
          funext ⟨ops, m, s⟩ name; exact hf (ops, m, s) name
        rw [hfeq]
        exact Prod.ext hM1 hS1
      have hG : ∀ (f : List StackOp × StackMap × Nat → String → List StackOp × StackMap × Nat),
          (∀ x name, f x name =
            match x.2.1.findFrom? results.length name with
            | some d => (x.1 ++ Lower.reconcileRoll d ++ [.drop], x.2.1.removeAtDepth d, if d - results.length < x.2.2 then x.2.2 - 1 else d - results.length)
            | none => (x.1, x.2.1, x.2.2)) →
          (if Lower.sinkWindowHasResultName results.length
              (List.foldl f ([], results.foldl StackMap.push smParent, 0) results.reverse).2.2 results
              (List.foldl f ([], results.foldl StackMap.push smParent, 0) results.reverse).2.1
            then ([StackOp.opcode "OP_RUNAR_F0031_STALE_RESULT_LIFT"],
              (List.foldl f ([], results.foldl StackMap.push smParent, 0) results.reverse).2.1)
            else Lower.sinkResultBlock results.length
              (List.foldl f ([], results.foldl StackMap.push smParent, 0) results.reverse).2.2
              (List.foldl f ([], results.foldl StackMap.push smParent, 0) results.reverse).2.1).2 = smF := by
        intro f hf
        rw [hF f hf]
        simp only [hWin, Bool.false_eq_true, ↓reduceIte]
        exact hSmF
      exact hG _ (fun x name => by cases x.2.1.findFrom? results.length name <;> simp)

/-! ## Empty-Else Multi-Result Copy-Padding (`ifWithoutElseCopyPad`) -/

/-- Lockstep tag tracker for `Lower.ifWithoutElseCopyPad`. -/
def ifWithoutElseCopyPadTags (smThn : StackMap) :
    Nat → StackMap → List SlotTag → (StackMap × List SlotTag)
  | 0, smEls, tagsEls => (smEls, tagsEls)
  | r + 1, smEls, tagsEls =>
      let (smEls', tagsEls') : StackMap × List SlotTag :=
        match smThn[r]? with
        | some (some nm) =>
            match smEls.depth? nm with
            | some vd => (smEls.push nm, tagsEls.getD vd .dead :: tagsEls)
            | none    => (smEls.pushAnon, .dead :: tagsEls)
        | _ => (smEls.pushAnon, .dead :: tagsEls)
      ifWithoutElseCopyPadTags smThn r smEls' tagsEls'

theorem ifWithoutElseCopyPad_snd_eq (smThn : StackMap) :
    ∀ (r : Nat) (smEls : StackMap) (tagsEls : List SlotTag),
      (Lower.ifWithoutElseCopyPad smThn r smEls).2 =
      (ifWithoutElseCopyPadTags smThn r smEls tagsEls).1
  | 0, smEls, _ => rfl
  | r + 1, smEls, tagsEls => by
      unfold Lower.ifWithoutElseCopyPad ifWithoutElseCopyPadTags
      dsimp only
      cases hSlot : smThn[r]? with
      | none =>
          simp only []
          exact ifWithoutElseCopyPad_snd_eq smThn r smEls.pushAnon (.dead :: tagsEls)
      | some optNm =>
          cases optNm with
          | none =>
              simp only []
              exact ifWithoutElseCopyPad_snd_eq smThn r smEls.pushAnon (.dead :: tagsEls)
          | some nm =>
              simp only []
              cases hDep : smEls.depth? nm with
              | none =>
                  simp only []
                  exact ifWithoutElseCopyPad_snd_eq smThn r smEls.pushAnon (.dead :: tagsEls)
              | some vd =>
                  simp only []
                  cases vd with
                  | zero => exact ifWithoutElseCopyPad_snd_eq smThn r (smEls.push nm) _
                  | succ vd1 =>
                      cases vd1 with
                      | zero => exact ifWithoutElseCopyPad_snd_eq smThn r (smEls.push nm) _
                      | succ _ => exact ifWithoutElseCopyPad_snd_eq smThn r (smEls.push nm) _

/-- Single copy-by-depth helper (`dup` / `over` / `pickStruct vd`) preserving `StackInvLive`
even when the source slot's tag is `.dead` (the copied slot simply inherits the same tag). -/
theorem runOps_copySlotAtDepth {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState} {nm : String} {vd : Nat}
    (hInv : StackInvLive sm tags anf stk)
    (hd : sm.depth? nm = some vd) :
    let copyOps : List StackOp :=
      if vd == 0 then [.dup] else if vd == 1 then [.over] else [.pickStruct vd]
    ∃ v,
      runOps copyOps stk = .ok (stk.push v) ∧
      StackInvLive (sm.push nm) (tags.getD vd .dead :: tags) anf (stk.push v) := by
  have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hd
  have hLtS : vd < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  have hLtT : vd < tags.length := by rw [hInv.tagsLenEq]; exact hLt
  let v : Value := stk.stack[vd]
  have hGetStk : stk.stack[vd]? = some v := List.getElem?_eq_getElem hLtS
  have hGetTag : tags[vd]? = some (tags.getD vd .dead) := by
    rw [List.getElem?_eq_getElem hLtT, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hLtT]
    rfl
  have hMatches : tagMatches anf nm v (tags.getD vd .dead) := by
    have hSlot := hInv.slotEq vd nm hGetSm
    rw [hGetTag] at hSlot
    unfold tagMatches
    cases hT : tags.getD vd .dead with
    | dead => trivial
    | ref => rw [hT] at hSlot; rw [← hSlot]; exact hGetStk
    | param => rw [hT] at hSlot; rw [← hSlot]; exact hGetStk
  refine ⟨v, ?_, stackInvLive_push hInv nm (tags.getD vd .dead) v hMatches⟩
  dsimp only
  cases vd with
  | zero =>
      cases hStk : stk.stack with
      | nil => simp [hStk] at hLtS
      | cons v0 r =>
          simp only [hStk, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
          subst hGetStk
          simp [runOps, stepNonIf, Stack.Eval.applyDup, hStk]
  | succ d1 =>
      cases d1 with
      | zero =>
          cases hStk : stk.stack with
          | nil => simp [hStk] at hLtS
          | cons v0 r1 =>
              cases r1 with
              | nil => simp [hStk] at hLtS
              | cons v1 r2 =>
                  simp only [hStk, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
                  subst hGetStk
                  simp [runOps, stepNonIf, Stack.Eval.applyOver, hStk, StackState.push]
      | succ d2 =>
          have hNotGe : ¬(d2 + 2 ≥ stk.stack.length) := by omega
          have hBang : stk.stack[d2 + 2]! = v := by
            rw [List.getElem!_eq_getElem?_getD, hGetStk]; rfl
          simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]

/-- Soundness of `Lower.ifWithoutElseCopyPad`: preserves `StackInvLive` and tracks
exact tags in lockstep with `ifWithoutElseCopyPadTags`. -/
theorem runOps_ifWithoutElseCopyPad (smThn : StackMap) :
    ∀ (r : Nat) (smEls : StackMap) (tagsEls : List SlotTag)
      (anf : ANF.Eval.State) (stk : StackState),
      StackInvLive smEls tagsEls anf stk →
      let res := Lower.ifWithoutElseCopyPad smThn r smEls
      let tr  := ifWithoutElseCopyPadTags smThn r smEls tagsEls
      res.2 = tr.1 ∧
      ∃ stkF,
        runOps res.1 stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        stkF.props = stk.props ∧
        stkF.outputs = stk.outputs ∧
        stkF.preimage = stk.preimage ∧
        StackInvLive tr.1 tr.2 anf stkF
  | 0, smEls, tagsEls, anf, stk, hInv =>
      ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
  | r + 1, smEls, tagsEls, anf, stk, hInv => by
      unfold Lower.ifWithoutElseCopyPad ifWithoutElseCopyPadTags
      dsimp only
      have hPushStep : ∀ (opsStep : List StackOp) (sm1 : StackMap) (tags1 : List SlotTag) (stk1 : StackState),
          runOps opsStep stk = .ok stk1 →
          stk1.altstack = stk.altstack →
          stk1.props = stk.props →
          stk1.outputs = stk.outputs →
          stk1.preimage = stk.preimage →
          StackInvLive sm1 tags1 anf stk1 →
          (Lower.ifWithoutElseCopyPad smThn r sm1).2 = (ifWithoutElseCopyPadTags smThn r sm1 tags1).1 ∧
          ∃ stkF,
            runOps (opsStep ++ (Lower.ifWithoutElseCopyPad smThn r sm1).1) stk = .ok stkF ∧
            stkF.altstack = stk.altstack ∧
            stkF.props = stk.props ∧
            stkF.outputs = stk.outputs ∧
            stkF.preimage = stk.preimage ∧
            StackInvLive (ifWithoutElseCopyPadTags smThn r sm1 tags1).1
              (ifWithoutElseCopyPadTags smThn r sm1 tags1).2 anf stkF := by
        intro opsStep sm1 tags1 stk1 hRun1 hA1 hP1 hO1 hPre1 hInv1
        have ⟨hSmR, stkF, hRunR, hAR, hPR, hOR, hPreR, hInvF⟩ :=
          runOps_ifWithoutElseCopyPad smThn r sm1 tags1 anf stk1 hInv1
        refine ⟨hSmR, stkF, ?_, by rw [hAR, hA1], by rw [hPR, hP1], by rw [hOR, hO1], by rw [hPreR, hPre1], hInvF⟩
        rw [Stack.Eval.runOps_append, hRun1]
        exact hRunR
      have hAnon : runOps [.push (.bytes ByteArray.empty)] stk = .ok (stk.push (.vBytes ByteArray.empty)) := by
        simp [runOps, stepNonIf]
      have hInvAnon := stackInvLive_pushAnon hInv (.vBytes ByteArray.empty)
      cases hSlot : smThn[r]? with
      | none =>
          dsimp only
          exact hPushStep _ _ _ _ hAnon rfl rfl rfl rfl hInvAnon
      | some optNm =>
          cases optNm with
          | none =>
              dsimp only
              exact hPushStep _ _ _ _ hAnon rfl rfl rfl rfl hInvAnon
          | some nm =>
              dsimp only
              cases hDep : smEls.depth? nm with
              | none =>
                  dsimp only
                  exact hPushStep _ _ _ _ hAnon rfl rfl rfl rfl hInvAnon
              | some vd =>
                  obtain ⟨v, hCopyRun, hInvCopy⟩ := runOps_copySlotAtDepth hInv hDep
                  cases vd with
                  | zero =>
                      dsimp only
                      exact hPushStep [.dup] (smEls.push nm) (tagsEls.getD 0 .dead :: tagsEls)
                        (stk.push v) hCopyRun rfl rfl rfl rfl hInvCopy
                  | succ vd1 =>
                      cases vd1 with
                      | zero =>
                          dsimp only
                          exact hPushStep [.over] (smEls.push nm) (tagsEls.getD 1 .dead :: tagsEls)
                            (stk.push v) hCopyRun rfl rfl rfl rfl hInvCopy
                      | succ vd2 =>
                          dsimp only
                          exact hPushStep [.pickStruct (vd2 + 2)] (smEls.push nm)
                            (tagsEls.getD (vd2 + 2) .dead :: tagsEls)
                            (stk.push v) hCopyRun rfl rfl rfl rfl hInvCopy

/-! ## `restoreInheritedLayout` Tag-Tracking & Simulation (Stateless `StackInvLive`) -/

def restoreRollsTagsGo (target : List Nat) :
    List Nat → List Nat → StackMap → List SlotTag → Option (StackMap × List SlotTag)
  | [], _, sm, tags => some (sm, tags)
  | i :: is, order, sm, tags =>
      match target[i]? with
      | none => restoreRollsTagsGo target is order sm tags
      | some slot =>
          match order.findIdx? (· == slot) with
          | none | some 0 => restoreRollsTagsGo target is order sm tags
          | some (d + 1) =>
              if d + 1 < sm.length then
                restoreRollsTagsGo target is (slot :: order.eraseIdx (d + 1))
                  (Lower.rollToTop sm (d + 1)) (liftTagFromDepth tags (d + 1))
              else none

def restoreInheritedLayoutTags (parentMap : StackMap) (stillHeld : List String)
    (armSm : StackMap) (armTags : List SlotTag) : Option (StackMap × List SlotTag) :=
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
                restoreRollsTagsGo target ((List.range (m + 1)).reverse)
                  (List.range armDepth) armSm armTags

private theorem rollToTop_eq_liftFromDepth_cf (sm : StackMap) (d : Nat) (hd : d < sm.length) :
    Lower.rollToTop sm d = sm.liftFromDepth d := by
  unfold Lower.rollToTop Lower.StackMap.liftFromDepth
  rw [List.getElem?_eq_getElem hd]

private theorem runOps_roll_single_cf {d : Nat} {stk : StackState} (hd : d < stk.stack.length) :
    runOps [.roll d] stk = .ok { stk with stack := stk.stack[d]! :: stk.stack.eraseIdx d } := by
  have hNotGe : ¬(d ≥ stk.stack.length) := by omega
  rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  simp [stepNonIf, Stack.Eval.applyRoll, Stack.Eval.runOps_nil, hNotGe]

private theorem runOps_restoreRollsTagsGo (target : List Nat) :
    ∀ (is order : List Nat) (ops0 : List StackOp) (sm : StackMap) (tags : List SlotTag)
      (anf : ANF.Eval.State) (stk : StackState) (smF : StackMap) (tagsF : List SlotTag),
      StackInvLive sm tags anf stk →
      restoreRollsTagsGo target is order sm tags = some (smF, tagsF) →
      let res := Lower.restoreRollsGo target is (order, ops0, sm)
      res.2.2 = smF ∧
      ∃ (tailOps : List StackOp) (stkF : StackState),
        res.2.1 = ops0 ++ tailOps ∧
        runOps tailOps stk = .ok stkF ∧
        stkF.altstack = stk.altstack ∧
        stkF.props = stk.props ∧
        stkF.outputs = stk.outputs ∧
        stkF.preimage = stk.preimage ∧
        StackInvLive smF tagsF anf stkF
  | [], _, ops0, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      simp only [restoreRollsTagsGo, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      exact ⟨rfl, [], stk, by simp [Lower.restoreRollsGo], Stack.Eval.runOps_nil stk,
        rfl, rfl, rfl, rfl, hInv⟩
  | i :: is, order, ops0, sm, tags, anf, stk, smF, tagsF, hInv, hChk => by
      unfold restoreRollsTagsGo at hChk
      unfold Lower.restoreRollsGo
      dsimp only
      cases hTi : target[i]? with
      | none =>
          simp only [hTi] at hChk ⊢
          exact runOps_restoreRollsTagsGo target is order ops0 sm tags anf stk smF tagsF hInv hChk
      | some slot =>
          simp only [hTi] at hChk ⊢
          cases hIdx : order.findIdx? (· == slot) with
          | none =>
              simp only [hIdx] at hChk ⊢
              exact runOps_restoreRollsTagsGo target is order ops0 sm tags anf stk smF tagsF hInv hChk
          | some d =>
              cases d with
              | zero =>
                  simp only [hIdx] at hChk ⊢
                  exact runOps_restoreRollsTagsGo target is order ops0 sm tags anf stk smF tagsF hInv hChk
              | succ d' =>
                  simp only [hIdx] at hChk ⊢
                  by_cases hd : d' + 1 < sm.length
                  · simp only [hd, ↓reduceIte] at hChk
                    have hdS : d' + 1 < stk.stack.length := by rw [hInv.lenEq]; exact hd
                    have hRoll := runOps_roll_single_cf hdS
                    have hInv1 := stackInvLive_liftFromDepth hInv hd
                    rw [← rollToTop_eq_liftFromDepth_cf sm (d' + 1) hd] at hInv1
                    have ⟨hSmF, tailOps, stkF, hOpsEq, hRunTail, hAlt, hProps, hOut, hPre, hInvF⟩ :=
                      runOps_restoreRollsTagsGo target is (slot :: order.eraseIdx (d' + 1))
                        (ops0 ++ [.roll (d' + 1)]) (Lower.rollToTop sm (d' + 1))
                        (liftTagFromDepth tags (d' + 1)) anf
                        { stk with stack := stk.stack[d' + 1]! :: stk.stack.eraseIdx (d' + 1) }
                        smF tagsF hInv1 hChk
                    refine ⟨hSmF, [.roll (d' + 1)] ++ tailOps, stkF,
                      by rw [hOpsEq, List.append_assoc], ?_, hAlt, hProps, hOut, hPre, hInvF⟩
                    rw [Stack.Eval.runOps_append, hRoll]
                    exact hRunTail
                  · simp [hd] at hChk

theorem runOps_restoreInheritedLayout {parentMap armSm smF : StackMap}
    {stillHeld : List String} {armTags tagsF : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StackInvLive armSm armTags anf stk)
    (hChk : restoreInheritedLayoutTags parentMap stillHeld armSm armTags = some (smF, tagsF)) :
    let res := Lower.restoreInheritedLayout parentMap stillHeld armSm
    res.2 = smF ∧
    ∃ stkF,
      runOps res.1 stk = .ok stkF ∧
      stkF.altstack = stk.altstack ∧
      stkF.props = stk.props ∧
      stkF.outputs = stk.outputs ∧
      stkF.preimage = stk.preimage ∧
      StackInvLive smF tagsF anf stkF := by
  let want : StackMap :=
    parentMap.filter fun p =>
      match p with | none => true | some n => Lower.listContains stillHeld n
  let k := armSm.length - want.length
  unfold restoreInheritedLayoutTags at hChk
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
            | some m => restoreRollsTagsGo target ((List.range (m + 1)).reverse) (List.range armSm.length) armSm armTags) = some (smF, tagsF) at hChk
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
    res.2 = smF ∧ ∃ stkF, runOps res.1 stk = .ok stkF ∧
      stkF.altstack = stk.altstack ∧ stkF.props = stk.props ∧
      stkF.outputs = stk.outputs ∧ stkF.preimage = stk.preimage ∧
      StackInvLive smF tagsF anf stkF)
  by_cases hLt : armSm.length < want.length
  · rw [if_pos hLt] at hChk
    simp only [hLt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk ⊢
    obtain ⟨rfl, rfl⟩ := hChk
    exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
  · rw [if_neg hLt] at hChk
    simp only [hLt, ↓reduceIte]
    cases hReg : Lower.regionOf (armSm.drop k) with
    | none =>
        rw [hReg] at hChk
        simp only [Option.some.injEq, Prod.mk.injEq] at hChk
        obtain ⟨rfl, rfl⟩ := hChk
        exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
    | some region =>
        rw [hReg] at hChk
        dsimp only at hChk ⊢
        cases hTgt : Lower.restoreTargetGo k region want [] (List.range k) with
        | none =>
            rw [hTgt] at hChk
            simp only [Option.some.injEq, Prod.mk.injEq] at hChk
            obtain ⟨rfl, rfl⟩ := hChk
            exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
        | some target =>
            rw [hTgt] at hChk
            dsimp only at hChk ⊢
            cases hMis : Lower.deepestMismatch target with
            | none =>
                rw [hMis] at hChk
                simp only [Option.some.injEq, Prod.mk.injEq] at hChk
                obtain ⟨rfl, rfl⟩ := hChk
                exact ⟨rfl, stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
            | some m =>
                rw [hMis] at hChk
                dsimp only at hChk ⊢
                have ⟨hSmF, tailOps, stkF, hOpsEq, hRunTail, hAlt, hProps, hOut, hPre, hInvF⟩ :=
                  runOps_restoreRollsTagsGo target ((List.range (m + 1)).reverse)
                    (List.range armSm.length) [] armSm armTags anf stk smF tagsF hInv hChk
                simp only [List.nil_append] at hOpsEq
                exact ⟨hSmF, stkF, by rw [hOpsEq]; exact hRunTail, hAlt, hProps, hOut, hPre, hInvF⟩

end CompSim
end RunarVerification.Stack
