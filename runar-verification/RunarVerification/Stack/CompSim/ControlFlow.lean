import RunarVerification.Stack.CompSim.Core
import RunarVerification.Stack.CompSim.Step
import RunarVerification.Stack.CompSim.IfHelpers
import RunarVerification.Stack.CompSim.PureBuiltins
import RunarVerification.Stack.CompSim.Frame
import RunarVerification.ANF.Eval
import RunarVerification.ANF.Eval.NestedCall

/-!
# Compositional ANF → Stack Simulation — Control Flow (`loop`, `ifVal`, `methodCall`)

Wave 1b extension of `CompSim`: lifts the straight-line simulation to the
per-slot tagged invariant `StackInvLive` (eliminating freshness restrictions on
shadowed locals) and adds compositional simulation for:

* `.loop count body iterVar start step` (arbitrary `count`, `start`, `step`,
  per-iteration `lowerLoopItersP` re-lowering + `iterVarCleanup` + stranded
  `iterVar` masking);
* `.ifVal cond thn els results` (value-producing `if-else`, empty-else
  `shadowRebind`, and declared-results `results = _ :: _`);
* `.methodCall obj method args` (private helper inlining);
* Remaining pure math/byte builtins and modular crypto-builtin hooks.

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf topTruthy scriptAccepts acceptAgrees)
open RunarVerification.Stack.Lower (StackMap)

instance : LawfulBEq SlotTag where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

instance : LawfulBEq ValType where
  eq_of_beq {a b} h := by cases a <;> cases b <;> first | rfl | cases h
  rfl {a} := by cases a <;> rfl

/-! ## Parameter Typing Invariant & Helpers -/

/-- Every entry in `ΓP` resolves in `anf.params` to a value matching its `ValType`. -/
def TypedParams (ΓP : List (String × ValType)) (anf : ANF.Eval.State) : Prop :=
  ∀ (name : String) (t : ValType),
    lookupType ΓP name = some t →
    ∃ v, anf.lookupParam name = some v ∧ valMatchesType v t

theorem typedParams_of_entry {paramNames : List String} {Γ : List (String × ValType)}
    {anf : ANF.Eval.State}
    (hT : TypedEnv Γ anf) (hParams : ParamsBound paramNames anf)
    (hSub : ∀ kv ∈ Γ, kv.1 ∈ paramNames) :
    TypedParams Γ anf := by
  intro nm t ht
  obtain ⟨v, hRes, hMatch⟩ := hT nm t ht
  unfold lookupType at ht
  cases hFind : Γ.find? (fun p => p.1 == nm) with
  | none => simp [hFind] at ht
  | some kv =>
      have hMem : kv ∈ Γ := List.mem_of_find?_eq_some hFind
      have hEq : kv.1 = nm := beq_iff_eq.mp (by simpa using List.find?_some hFind)
      have hIn : nm ∈ paramNames := hEq ▸ hSub kv hMem
      have hNoBind := (hParams nm hIn).1
      have hParam : anf.lookupParam nm = some v := by
        unfold ANF.Eval.State.resolveRef at hRes
        rw [hNoBind] at hRes
        cases hLp : anf.lookupParam nm with
        | some vp =>
            simp only [hLp] at hRes
            cases anf.shadowedIters.contains nm <;> simpa using hRes
        | none =>
            have hSome := (hParams nm hIn).2
            rw [hLp] at hSome; cases hSome
      exact ⟨v, hParam, hMatch⟩

theorem typedParams_addBinding {ΓP : List (String × ValType)} {anf : ANF.Eval.State}
    (hP : TypedParams ΓP anf) (bn : String) (v : Value) :
    TypedParams ΓP (anf.addBinding bn v) := hP

private theorem lookupType_filter_ne (Γ : List (String × ValType)) (ban nm : String)
    (hNe : nm ≠ ban) :
    lookupType (Γ.filter (fun p => p.1 != ban)) nm = lookupType Γ nm := by
  unfold lookupType
  congr 1
  induction Γ with
  | nil => rfl
  | cons p rest ih =>
      rcases p with ⟨k, t⟩
      by_cases hk : k = ban
      · subst hk
        have hbeq : (k == nm) = false := beq_false_of_ne (Ne.symm hNe)
        simp [hbeq, ih]
      · have hbne : (k != ban) = true := bne_iff_ne.mpr hk
        simp only [List.filter_cons, hbne, ↓reduceIte, List.find?_cons]
        by_cases hkm : k = nm
        · subst hkm; simp
        · have hbeq : (k == nm) = false := beq_false_of_ne hkm
          simp [hbeq, ih]

private theorem lookupType_filter_self (Γ : List (String × ValType)) (ban : String) :
    lookupType (Γ.filter (fun p => p.1 != ban)) ban = none := by
  unfold lookupType
  induction Γ with
  | nil => rfl
  | cons p rest ih =>
      rcases p with ⟨k, t⟩
      by_cases hk : k = ban
      · subst hk; simp
      · have hbne : (k != ban) = true := bne_iff_ne.mpr hk
        have hbeq : (k == ban) = false := beq_false_of_ne hk
        simp [hbne, hbeq]

theorem typedParams_withIter {ΓP : List (String × ValType)} {anf : ANF.Eval.State}
    (hP : TypedParams ΓP anf) (iterVar : String) (iVal : Int) :
    TypedParams ((iterVar, .tInt) :: ΓP) (anf.enterLoopIter iterVar iVal) := by
  intro nm t ht
  unfold lookupType at ht
  by_cases hEq : iterVar = nm
  · subst hEq
    simp only [List.find?_cons, beq_self_eq_true, Option.map_some, Option.some.injEq] at ht
    subst ht
    exact ⟨.vBigint iVal, ANF.Eval.State.lookupParam_enterLoopIter_self anf iterVar iVal, trivial⟩
  · have hbeq : (iterVar == nm) = false := beq_false_of_ne hEq
    simp only [List.find?_cons, hbeq] at ht
    obtain ⟨v, hLp, hM⟩ := hP nm t ht
    refine ⟨v, ?_, hM⟩
    rw [ANF.Eval.State.lookupParam_enterLoopIter_ne anf iterVar nm iVal (Ne.symm hEq)]
    exact hLp

theorem typedEnv_withIter {Γ : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedEnv Γ anf) (iterVar : String) (iVal : Int) :
    TypedEnv (Γ.filter (fun p => p.1 != iterVar)) (anf.enterLoopIter iterVar iVal) := by
  intro nm t ht
  by_cases hEq : nm = iterVar
  · subst hEq; rw [lookupType_filter_self] at ht; cases ht
  · rw [lookupType_filter_ne Γ iterVar nm hEq] at ht
    obtain ⟨v, hRes, hM⟩ := hT nm t ht
    refine ⟨v, ?_, hM⟩
    rw [ANF.Eval.State.resolveRef_enterLoopIter_ne anf iterVar nm iVal hEq]
    exact hRes

private theorem find?_filter_ne_val (ps : List (String × Value)) (ban nm : String)
    (hNe : nm ≠ ban) :
    (ps.filter (·.fst != ban)).find? (·.fst == nm) = ps.find? (·.fst == nm) := by
  induction ps with
  | nil => rfl
  | cons p rest ih =>
      rcases p with ⟨k, v⟩
      by_cases hk : k = ban
      · subst hk
        have hbeq : (k == nm) = false := beq_false_of_ne (Ne.symm hNe)
        simp [hbeq, ih]
      · have hbne : (k != ban) = true := bne_iff_ne.mpr hk
        simp only [List.filter_cons, hbne, ↓reduceIte, List.find?_cons]
        by_cases hkm : k = nm
        · subst hkm; simp
        · have hbeq : (k == nm) = false := beq_false_of_ne hkm
          simp [hbeq, ih]

theorem typedParams_stripIter {ΓP : List (String × ValType)} {anf : ANF.Eval.State}
    (hP : TypedParams ΓP anf) (iterVar : String) :
    TypedParams (ΓP.filter (fun p => p.1 != iterVar)) (anf.exitLoopIter iterVar) := by
  intro nm t ht
  by_cases hEq : nm = iterVar
  · subst hEq; rw [lookupType_filter_self] at ht; cases ht
  · rw [lookupType_filter_ne ΓP iterVar nm hEq] at ht
    obtain ⟨v, hLp, hM⟩ := hP nm t ht
    refine ⟨v, ?_, hM⟩
    rw [ANF.Eval.State.lookupParam_exitLoopIter_ne anf iterVar nm hEq]
    exact hLp

theorem typedEnv_stripIter {Γ : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedEnv Γ anf) (iterVar : String) :
    TypedEnv (Γ.filter (fun p => p.1 != iterVar)) (anf.exitLoopIter iterVar) := by
  intro nm t ht
  by_cases hEq : nm = iterVar
  · subst hEq; rw [lookupType_filter_self] at ht; cases ht
  · rw [lookupType_filter_ne Γ iterVar nm hEq] at ht
    obtain ⟨v, hRes, hM⟩ := hT nm t ht
    refine ⟨v, ?_, hM⟩
    rw [ANF.Eval.State.resolveRef_exitLoopIter_ne anf iterVar nm hEq]
    exact hRes

theorem paramsBound_withIter {paramNames : List String} {anf : ANF.Eval.State}
    (hP : ParamsBound paramNames anf) (iterVar : String) (iVal : Int)
    (hNotParam : !(paramNames.contains iterVar) = true) :
    ParamsBound paramNames (anf.enterLoopIter iterVar iVal) := by
  intro n hn
  have hNe : n ≠ iterVar := by
    intro heq; subst heq
    rw [Bool.not_eq_true'] at hNotParam
    have hMem : paramNames.contains n = true := List.contains_iff_mem.mpr hn
    rw [hMem] at hNotParam; cases hNotParam
  refine ⟨(hP n hn).1, ?_⟩
  rw [ANF.Eval.State.lookupParam_enterLoopIter_ne anf iterVar n iVal hNe]
  exact (hP n hn).2

theorem paramsBound_stripIter {paramNames : List String} {anf : ANF.Eval.State}
    (hP : ParamsBound paramNames anf) (iterVar : String)
    (hNotParam : !(paramNames.contains iterVar) = true) :
    ParamsBound paramNames (anf.exitLoopIter iterVar) := by
  intro n hn
  have hNe : n ≠ iterVar := by
    intro heq; subst heq
    rw [Bool.not_eq_true'] at hNotParam
    have hMem : paramNames.contains n = true := List.contains_iff_mem.mpr hn
    rw [hMem] at hNotParam; cases hNotParam
  refine ⟨(hP n hn).1, ?_⟩
  rw [ANF.Eval.State.lookupParam_exitLoopIter_ne anf iterVar n hNe]
  exact (hP n hn).2

/-! ## Live Tag Operations for `bringToTop` and Operand Loading -/

/-- Update `tags` in lockstep with `Lower.bringToTop sm name consume` when
`sm.depth? name = some d` and `tags[d]? = some tag`. -/
def bringToTopTags (tags : List SlotTag) (d : Nat) (tag : SlotTag) (consume : Bool) : List SlotTag :=
  if consume then tag :: tags.eraseIdx d else tag :: tags

theorem length_bringToTopTags {sm : StackMap} {tags : List SlotTag} {name : String} {d : Nat}
    {tag : SlotTag} (consume : Bool)
    (hLen : tags.length = sm.length) (hd : sm.depth? name = some d) :
    (bringToTopTags tags d tag consume).length = (Lower.bringToTop sm name consume).2.length := by
  have ⟨hLt, _⟩ := depth?_some_getElem? hd
  have hLtT : d < tags.length := by rw [hLen]; exact hLt
  unfold bringToTopTags Lower.bringToTop
  rw [hd]
  cases d with
  | zero =>
      cases consume with
      | true =>
          simp only [↓reduceIte, List.length_cons, List.length_eraseIdx_of_lt hLtT]
          omega
      | false =>
          simp [StackMap.push, hLen]
  | succ d1 =>
      cases d1 with
      | zero =>
          cases consume with
          | true =>
              cases hSm : sm with
              | nil => simp [hSm] at hLt
              | cons a r1 =>
                  cases r1 with
                  | nil => simp [hSm] at hLt
                  | cons b r2 =>
                      simp only [↓reduceIte, List.length_cons, List.length_eraseIdx_of_lt hLtT, hLen, hSm]
                      omega
          | false => simp [StackMap.push, hLen]
      | succ d2 =>
          cases d2 with
          | zero =>
              cases consume with
              | true =>
                  simp only [↓reduceIte, List.length_cons, List.length_eraseIdx_of_lt hLtT,
                    StackMap.push, removeAtDepth_eq_eraseIdx, List.length_eraseIdx_of_lt hLt, hLen]
              | false => simp [StackMap.push, hLen]
          | succ d3 =>
              cases consume with
              | true =>
                  simp only [↓reduceIte, List.length_cons, List.length_eraseIdx_of_lt hLtT,
                    StackMap.push, removeAtDepth_eq_eraseIdx, List.length_eraseIdx_of_lt hLt, hLen]
              | false => simp [StackMap.push, hLen]

/-- `bringToTop` preserves the top-1 element when `consume = false` or `d ≥ 1`. -/
theorem bringToTopLive_preserves_top1 {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState}
    {name : String} {d : Nat} {vTop v : Value} {rest : List Value} (consume : Bool)
    (hInv : StackInvLive sm tags anf stk)
    (hStk : stk.stack = vTop :: rest)
    (hd : sm.depth? name = some d)
    (hTag : tags[d]? = some .ref)
    (hv : anf.resolveRef name = some v)
    (hKeep : consume = false ∨ 1 ≤ d) :
    ∃ stk' tail,
      runOps (Lower.bringToTop sm name consume).1 stk = .ok stk' ∧
      stk'.stack = v :: vTop :: tail ∧
      stk'.altstack = stk.altstack ∧
      stk'.props = stk.props ∧
      stk'.outputs = stk.outputs ∧
      stk'.preimage = stk.preimage ∧
      StackInvLive (Lower.bringToTop sm name consume).2
        (bringToTopTags tags d .ref consume) anf stk' := by
  have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hd
  have hGetStk : stk.stack[d]? = some v := by
    have hSlot := hInv.slotEq d name hGetSm
    rw [hTag] at hSlot
    rw [hSlot, hv]
  have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  unfold Lower.bringToTop bringToTopTags
  rw [hd]
  cases d with
  | zero =>
      rcases hKeep with rfl | hGe
      · simp only [Bool.false_eq_true, ↓reduceIte]
        simp only [hStk, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
        subst hGetStk
        refine ⟨stk.push vTop, rest, ?_, by simp [StackState.push, hStk], rfl, rfl, rfl, rfl,
          stackInvLive_push hInv name .ref vTop hv⟩
        simp [runOps, stepNonIf, Stack.Eval.applyDup, hStk]
      · omega
  | succ d1 =>
      cases d1 with
      | zero =>
          cases rest with
          | nil => simp [hStk] at hLtStk
          | cons v1 r2 =>
              simp only [hStk, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
              subst hGetStk
              cases consume with
              | true =>
                  cases hSm : sm with
                  | nil => simp [hSm] at hLt
                  | cons s0 smr1 =>
                      cases smr1 with
                      | nil => simp [hSm] at hLt
                      | cons s1 smr2 =>
                          simp only [hSm, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetSm
                          subst hGetSm
                          refine ⟨{ stk with stack := v1 :: vTop :: r2 }, r2, ?_, rfl, rfl, rfl, rfl, rfl, ?_⟩
                          · simp [runOps, stepNonIf, Stack.Eval.applySwap, hStk]
                          · have hRoll := stackInvLive_roll_to_top hInv name .ref 1 v1 hLt hv
                            simp only [hSm, hStk, StackMap.removeAtDepth, StackMap.push,
                              List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] at hRoll
                            exact hRoll
              | false =>
                  refine ⟨stk.push v1, v1 :: r2, ?_, by simp [StackState.push, hStk], rfl, rfl, rfl, rfl,
                    stackInvLive_push hInv name .ref v1 hv⟩
                  simp [runOps, stepNonIf, Stack.Eval.applyOver, hStk, StackState.push]
      | succ d2 =>
          cases d2 with
          | zero =>
              cases rest with
              | nil => simp [hStk] at hLtStk
              | cons v1 r2 =>
                  cases r2 with
                  | nil => simp [hStk] at hLtStk
                  | cons v2 r3 =>
                      simp only [hStk, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
                      subst hGetStk
                      cases consume with
                      | true =>
                          refine ⟨{ stk with stack := v2 :: vTop :: v1 :: r3 }, v1 :: r3, ?_, rfl, rfl, rfl, rfl, rfl, ?_⟩
                          · simp [runOps, stepNonIf, Stack.Eval.applyRot, hStk]
                          · have hRoll := stackInvLive_roll_to_top hInv name .ref 2 v2 hLt hv
                            simpa [hStk] using hRoll
                      | false =>
                          refine ⟨stk.push v2, v1 :: v2 :: r3, ?_, by simp [StackState.push, hStk], rfl, rfl, rfl, rfl,
                            stackInvLive_push hInv name .ref v2 hv⟩
                          have hNotGe : ¬(2 ≥ stk.stack.length) := by omega
                          have hBang : stk.stack[2]! = v2 := by simp [hStk]
                          simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]
          | succ d3 =>
              have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
              have hBang : stk.stack[d3 + 3]! = v := by
                have hEq := List.getElem?_eq_getElem hLtStk
                rw [hEq, Option.some.injEq] at hGetStk
                simp [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hLtStk, hGetStk]
              cases consume with
              | true =>
                  refine ⟨{ stk with stack := v :: stk.stack.eraseIdx (d3 + 3) }, rest.eraseIdx (d3 + 2),
                    ?_, ?_, rfl, rfl, rfl, rfl, stackInvLive_roll_to_top hInv name .ref (d3 + 3) v hLt hv⟩
                  · simp [runOps, stepNonIf, Stack.Eval.applyRoll, hNotGe, hBang]
                  · simp [hStk]
              | false =>
                  refine ⟨stk.push v, rest, ?_, by simp [StackState.push, hStk], rfl, rfl, rfl, rfl,
                    stackInvLive_push hInv name .ref v hv⟩
                  simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]

/-- `bringToTop` preserves top-2 elements when `consume = false` or `d ≥ 2`. -/
theorem bringToTopLive_preserves_top2 {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState}
    {name : String} {d : Nat} {v0 v1 v : Value} {rest : List Value} (consume : Bool)
    (hInv : StackInvLive sm tags anf stk)
    (hStk : stk.stack = v0 :: v1 :: rest)
    (hd : sm.depth? name = some d)
    (hTag : tags[d]? = some .ref)
    (hv : anf.resolveRef name = some v)
    (hKeep : consume = false ∨ 2 ≤ d) :
    ∃ stk' tail,
      runOps (Lower.bringToTop sm name consume).1 stk = .ok stk' ∧
      stk'.stack = v :: v0 :: v1 :: tail ∧
      stk'.altstack = stk.altstack ∧
      stk'.props = stk.props ∧
      stk'.outputs = stk.outputs ∧
      stk'.preimage = stk.preimage ∧
      StackInvLive (Lower.bringToTop sm name consume).2
        (bringToTopTags tags d .ref consume) anf stk' := by
  have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hd
  have hGetStk : stk.stack[d]? = some v := by
    have hSlot := hInv.slotEq d name hGetSm
    rw [hTag] at hSlot
    rw [hSlot, hv]
  have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  unfold Lower.bringToTop bringToTopTags
  rw [hd]
  cases d with
  | zero =>
      rcases hKeep with rfl | hGe
      · simp only [Bool.false_eq_true, ↓reduceIte]
        simp only [hStk, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
        subst hGetStk
        refine ⟨stk.push v0, rest, ?_, by simp [StackState.push, hStk], rfl, rfl, rfl, rfl,
          stackInvLive_push hInv name .ref v0 hv⟩
        simp [runOps, stepNonIf, Stack.Eval.applyDup, hStk]
      · omega
  | succ d1 =>
      cases d1 with
      | zero =>
          rcases hKeep with rfl | hGe
          · simp only [Bool.false_eq_true, ↓reduceIte]
            simp only [hStk, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
            subst hGetStk
            refine ⟨stk.push v1, rest, ?_, by simp [StackState.push, hStk], rfl, rfl, rfl, rfl,
              stackInvLive_push hInv name .ref v1 hv⟩
            simp [runOps, stepNonIf, Stack.Eval.applyOver, hStk, StackState.push]
          · omega
      | succ d2 =>
          cases d2 with
          | zero =>
              cases rest with
              | nil => simp [hStk] at hLtStk
              | cons v2 r3 =>
                  simp only [hStk, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
                  subst hGetStk
                  cases consume with
                  | true =>
                      refine ⟨{ stk with stack := v2 :: v0 :: v1 :: r3 }, r3, ?_, rfl, rfl, rfl, rfl, rfl, ?_⟩
                      · simp [runOps, stepNonIf, Stack.Eval.applyRot, hStk]
                      · have hRoll := stackInvLive_roll_to_top hInv name .ref 2 v2 hLt hv
                        simpa [hStk] using hRoll
                  | false =>
                      refine ⟨stk.push v2, v2 :: r3, ?_, by simp [StackState.push, hStk], rfl, rfl, rfl, rfl,
                        stackInvLive_push hInv name .ref v2 hv⟩
                      have hNotGe : ¬(2 ≥ stk.stack.length) := by omega
                      have hBang : stk.stack[2]! = v2 := by simp [hStk]
                      simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]
          | succ d3 =>
              have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
              have hBang : stk.stack[d3 + 3]! = v := by
                have hEq := List.getElem?_eq_getElem hLtStk
                rw [hEq, Option.some.injEq] at hGetStk
                simp [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hLtStk, hGetStk]
              cases consume with
              | true =>
                  refine ⟨{ stk with stack := v :: stk.stack.eraseIdx (d3 + 3) }, rest.eraseIdx (d3 + 1),
                    ?_, ?_, rfl, rfl, rfl, rfl, stackInvLive_roll_to_top hInv name .ref (d3 + 3) v hLt hv⟩
                  · simp [runOps, stepNonIf, Stack.Eval.applyRoll, hNotGe, hBang]
                  · simp [hStk]
              | false =>
                  refine ⟨stk.push v, rest, ?_, by simp [StackState.push, hStk], rfl, rfl, rfl, rfl,
                    stackInvLive_push hInv name .ref v hv⟩
                  simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]

/-- Load two operands `l, r` onto top of stack under `StackInvLive`. -/
theorem load_two_operands_live {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState}
    {l r : String} {allArgs : List String} {idx : Nat}
    {lastUses : List (String × Nat)} {outerProtected : List String}
    {dl dr : Nat} {vl vr : Value}
    (hInv : StackInvLive sm tags anf stk)
    (hdl : sm.depth? l = some dl)
    (hTagL : tags[dl]? = some .ref)
    (hvl : anf.resolveRef l = some vl)
    (hvr : anf.resolveRef r = some vr)
    (hEqAll : l = r → 2 ≤ allArgs.count l)
    (hdr : (Lower.loadRefOperand sm l allArgs idx lastUses outerProtected).2.depth? r = some dr)
    (hTagR : (bringToTopTags tags dl .ref (Lower.operandConsume lastUses outerProtected l allArgs idx))[dr]? = some .ref) :
    let p1 := Lower.loadRefOperand sm l allArgs idx lastUses outerProtected
    let t1 := bringToTopTags tags dl .ref (Lower.operandConsume lastUses outerProtected l allArgs idx)
    let p2 := Lower.loadRefOperand p1.2 r allArgs idx lastUses outerProtected
    let t2 := bringToTopTags t1 dr .ref (Lower.operandConsume lastUses outerProtected r allArgs idx)
    ∃ stk2 tail,
      runOps (p1.1 ++ p2.1) stk = .ok stk2 ∧
      stk2.stack = vr :: vl :: tail ∧
      stk2.altstack = stk.altstack ∧
      stk2.props = stk.props ∧
      stk2.outputs = stk.outputs ∧
      stk2.preimage = stk.preimage ∧
      StackInvLive p2.2 t2 anf stk2 := by
  intro p1 t1 p2 t2
  obtain ⟨stk1, hRun1, hHead1, hSm1Head, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
    runOps_bringToTopLive (Lower.operandConsume lastUses outerProtected l allArgs idx)
      hInv hdl hTagL (by decide) hvl
  cases hStk1 : stk1.stack with
  | nil => simp [hStk1] at hHead1
  | cons vTop1 rest1 =>
      simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
      subst hHead1
      have hKeep : Lower.operandConsume lastUses outerProtected r allArgs idx = false ∨ 1 ≤ dr := by
        cases dr with
        | succ _ => exact Or.inr (Nat.succ_le_succ (Nat.zero_le _))
        | zero =>
            left
            have ⟨_, hGet0⟩ := depth?_some_getElem? hdr
            have hEqLR : l = r := by
              change p1.2.head? = some (some l) at hSm1Head
              change p1.2[0]? = some (some r) at hGet0
              cases hp1 : p1.2 with
              | nil => simp [hp1] at hSm1Head
              | cons a as =>
                  simp only [hp1, List.head?_cons, Option.some.injEq] at hSm1Head
                  simp only [hp1, List.getElem?_cons_zero, Option.some.injEq] at hGet0
                  rw [hSm1Head] at hGet0
                  exact Option.some.inj hGet0
            have hCnt : 2 ≤ allArgs.count r := by rw [← hEqLR]; exact hEqAll hEqLR
            have hNotLe1 : decide ((allArgs.filter (· == r)).length ≤ 1) = false := by
              rw [decide_eq_false_iff_not, ← List.count_eq_length_filter]; omega
            rw [Lower.operandConsume, hNotLe1]; simp
      obtain ⟨stk2, tail, hRun2, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
        bringToTopLive_preserves_top1 (Lower.operandConsume lastUses outerProtected r allArgs idx)
          hInv1 hStk1 hdr hTagR hvr hKeep
      refine ⟨stk2, tail, ?_, hStk2, by rw [hAlt2, hAlt1], by rw [hPr2, hPr1],
        by rw [hOut2, hOut1], by rw [hPre2, hPre1], hInv2⟩
      rw [Stack.Eval.runOps_append]
      show (match runOps (Lower.bringToTop sm l (Lower.operandConsume lastUses outerProtected l allArgs idx)).1 stk with
            | Except.error e => Except.error e
            | Except.ok s => runOps p2.1 s) = _
      rw [hRun1]; exact hRun2

/-- Load three operands `a0, a1, a2` onto top of stack under `StackInvLive`. -/
theorem load_three_operands_live {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState}
    {a0 a1 a2 : String} {allArgs : List String} {idx : Nat}
    {lastUses : List (String × Nat)} {outerProtected : List String}
    {d0 d1 d2 : Nat} {v0 v1 v2 : Value}
    (hInv : StackInvLive sm tags anf stk)
    (hd0 : sm.depth? a0 = some d0)
    (hTag0 : tags[d0]? = some .ref)
    (hv0 : anf.resolveRef a0 = some v0)
    (hv1 : anf.resolveRef a1 = some v1)
    (hv2 : anf.resolveRef a2 = some v2)
    (hAll : allArgs = [a0, a1, a2])
    (hd1 : (Lower.loadRefOperand sm a0 allArgs idx lastUses outerProtected).2.depth? a1 = some d1)
    (hTag1 : (bringToTopTags tags d0 .ref (Lower.operandConsume lastUses outerProtected a0 allArgs idx))[d1]? = some .ref)
    (hd2 : (Lower.loadRefOperand (Lower.loadRefOperand sm a0 allArgs idx lastUses outerProtected).2 a1 allArgs idx lastUses outerProtected).2.depth? a2 = some d2)
    (hTag2 : (bringToTopTags (bringToTopTags tags d0 .ref (Lower.operandConsume lastUses outerProtected a0 allArgs idx)) d1 .ref (Lower.operandConsume lastUses outerProtected a1 allArgs idx))[d2]? = some .ref) :
    let p0 := Lower.loadRefOperand sm a0 allArgs idx lastUses outerProtected
    let t0 := bringToTopTags tags d0 .ref (Lower.operandConsume lastUses outerProtected a0 allArgs idx)
    let p1 := Lower.loadRefOperand p0.2 a1 allArgs idx lastUses outerProtected
    let t1 := bringToTopTags t0 d1 .ref (Lower.operandConsume lastUses outerProtected a1 allArgs idx)
    let p2 := Lower.loadRefOperand p1.2 a2 allArgs idx lastUses outerProtected
    let t2 := bringToTopTags t1 d2 .ref (Lower.operandConsume lastUses outerProtected a2 allArgs idx)
    ∃ stk3 tail,
      runOps (p0.1 ++ (p1.1 ++ p2.1)) stk = .ok stk3 ∧
      stk3.stack = v2 :: v1 :: v0 :: tail ∧
      stk3.altstack = stk.altstack ∧
      stk3.props = stk.props ∧
      stk3.outputs = stk.outputs ∧
      stk3.preimage = stk.preimage ∧
      StackInvLive p2.2 t2 anf stk3 := by
  intro p0 t0 p1 t1 p2 t2
  have hCnt01 : a0 = a1 → 2 ≤ allArgs.count a0 := by
    intro heq; subst heq; subst hAll; simp [List.count]
  obtain ⟨stk2, tail2, hRun01, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
    load_two_operands_live hInv hd0 hTag0 hv0 hv1 hCnt01 hd1 hTag1
  have hKeep2 : Lower.operandConsume lastUses outerProtected a2 allArgs idx = false ∨ 2 ≤ d2 := by
    match d2, hd2 with
    | 0, hd2 =>
        left
        have ⟨_, hGet0⟩ := depth?_some_getElem? hd2
        have hP1Head : p1.2.head? = some (some a1) := by
          obtain ⟨_, _, _, hH, _, _, _, _, _⟩ :=
            runOps_bringToTopLive (Lower.operandConsume lastUses outerProtected a1 allArgs idx)
              (runOps_bringToTopLive (Lower.operandConsume lastUses outerProtected a0 allArgs idx)
                hInv hd0 hTag0 (by decide) hv0).choose_spec.2.2.2.2.2.2.2
              hd1 hTag1 (by decide) hv1
          exact hH
        have hEq12 : a1 = a2 := by
          change p1.2[0]? = some (some a2) at hGet0
          cases hp1 : p1.2 with
          | nil => simp [hp1] at hP1Head
          | cons x xs =>
              simp only [hp1, List.head?_cons, Option.some.injEq] at hP1Head
              simp only [hp1, List.getElem?_cons_zero, Option.some.injEq] at hGet0
              rw [hP1Head] at hGet0; exact Option.some.inj hGet0
        have hCnt : 2 ≤ allArgs.count a2 := by
          subst hEq12; subst hAll; simp [List.count, List.countP_cons]
        have hNotLe1 : decide ((allArgs.filter (· == a2)).length ≤ 1) = false := by
          rw [decide_eq_false_iff_not, ← List.count_eq_length_filter]; omega
        rw [Lower.operandConsume, hNotLe1]; simp
    | 1, hd2 =>
        left
        have ⟨_, hGet1⟩ := depth?_some_getElem? hd2
        have hP0Head : p0.2.head? = some (some a0) := by
          obtain ⟨_, _, _, hH, _, _, _, _, _⟩ :=
            runOps_bringToTopLive (Lower.operandConsume lastUses outerProtected a0 allArgs idx)
              hInv hd0 hTag0 (by decide) hv0
          exact hH
        have hP1At1 : p1.2[1]? = some (some a0) := by
          have hKeep1 : Lower.operandConsume lastUses outerProtected a1 allArgs idx = false ∨ 1 ≤ d1 := by
            cases d1 with
            | succ _ => exact Or.inr (Nat.succ_le_succ (Nat.zero_le _))
            | zero =>
                left
                have ⟨_, hG0⟩ := depth?_some_getElem? hd1
                have hEq01 : a0 = a1 := by
                  change p0.2[0]? = some (some a1) at hG0
                  cases hp0 : p0.2 with
                  | nil => simp [hp0] at hP0Head
                  | cons x xs =>
                      simp only [hp0, List.head?_cons, Option.some.injEq] at hP0Head
                      simp only [hp0, List.getElem?_cons_zero, Option.some.injEq] at hG0
                      rw [hP0Head] at hG0; exact Option.some.inj hG0
                have hNotLe1 : decide ((allArgs.filter (· == a1)).length ≤ 1) = false := by
                  rw [decide_eq_false_iff_not, ← List.count_eq_length_filter]
                  have := hCnt01 hEq01; rw [← hEq01]; omega
                rw [Lower.operandConsume, hNotLe1]; simp
          cases hp0 : p0.2 with
          | nil => simp [hp0] at hP0Head
          | cons x xs =>
              simp only [hp0, List.head?_cons, Option.some.injEq] at hP0Head
              subst hP0Head
              have hP1Def : p1 = Lower.bringToTop (some a0 :: xs) a1
                  (Lower.operandConsume lastUses outerProtected a1 allArgs idx) := by
                simp [p1, Lower.loadRefOperand, hp0]
              rw [hP1Def]
              unfold Lower.bringToTop
              rw [hp0] at hd1
              rw [hd1]
              cases d1 with
              | zero =>
                  rcases hKeep1 with hF | hGe
                  · simp [hF, StackMap.push]
                  · omega
              | succ k =>
                  cases k with
                  | zero =>
                      cases hxs : xs with
                      | nil =>
                          have ⟨hL, _⟩ := depth?_some_getElem? hd1
                          simp [hxs] at hL
                      | cons x1 xs' =>
                          cases (Lower.operandConsume lastUses outerProtected a1 allArgs idx) <;>
                            simp [StackMap.push]
                  | succ k2 =>
                      cases k2 with
                      | zero =>
                          cases (Lower.operandConsume lastUses outerProtected a1 allArgs idx) <;>
                            simp [StackMap.push, StackMap.removeAtDepth]
                      | succ k3 =>
                          cases (Lower.operandConsume lastUses outerProtected a1 allArgs idx) <;>
                            simp [StackMap.push, StackMap.removeAtDepth]
        rw [hP1At1, Option.some.injEq] at hGet1
        have hEq02 : a0 = a2 := Option.some.inj hGet1
        have hCnt : 2 ≤ allArgs.count a2 := by
          subst hEq02; subst hAll; simp [List.count]
        have hNotLe1 : decide ((allArgs.filter (· == a2)).length ≤ 1) = false := by
          rw [decide_eq_false_iff_not, ← List.count_eq_length_filter]; omega
        rw [Lower.operandConsume, hNotLe1]; simp
    | d2 + 2, _ => exact Or.inr (by omega)
  obtain ⟨stk3, tail3, hRun2, hStk3, hAlt3, hPr3, hOut3, hPre3, hInv3⟩ :=
    bringToTopLive_preserves_top2 (Lower.operandConsume lastUses outerProtected a2 allArgs idx)
      hInv2 hStk2 hd2 hTag2 hv2 hKeep2
  refine ⟨stk3, tail3, ?_, hStk3, by rw [hAlt3, hAlt2], by rw [hPr3, hPr2],
    by rw [hOut3, hOut2], by rw [hPre3, hPre2], hInv3⟩
  rw [← List.append_assoc, Stack.Eval.runOps_append, hRun01]
  exact hRun2

/-! ## Wave 82 Helper Lemmas (`renameTopPrefix`, `hideCallerSlots`, `bindCallArgs`, `dropRebindPredecessors`) -/

theorem lowerValueP_nonCF_indep (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (v : ANFValue)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (stateProtected : List String)
    (inInlinedHelper : Bool) (declaredArm : Option Lower.DeclaredArm)
    (hNonCF : match v with | .methodCall _ _ _ | .ifVal _ _ _ _ | .loop _ _ _ _ _ => False | _ => True) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn v rawSlots insideBranch arrayElems stateProtected inInlinedHelper declaredArm =
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn v rawSlots insideBranch arrayElems stateProtected false none := by
  cases v with
  | loadConst c => cases c <;> (unfold Lower.lowerValueP; rfl)
  | methodCall _ _ _ | ifVal _ _ _ _ | loop _ _ _ _ _ => exact False.elim hNonCF
  | _ => unfold Lower.lowerValueP; rfl

theorem renameTopPrefix_append :
    ∀ (ns : List String) (xs ys : StackMap),
      ns.length = xs.length →
      Lower.renameTopPrefix ns (xs ++ ys) = ns.map some ++ ys
  | [], [], ys, _ => rfl
  | [], _ :: _, _, h => by simp at h
  | _ :: _, [], _, h => by simp at h
  | n :: ns, _ :: xs, ys, h => by
      simp only [List.cons_append, Lower.renameTopPrefix, List.map_cons]
      exact congrArg (some n :: ·) (renameTopPrefix_append ns xs ys (Nat.succ.inj h))

private theorem hideCallerSlots_go_length (argCount : Nat)
    (helperNames paramNames exempt : List String) (suffix : String) :
    ∀ (d : Nat) (hidden : List String) (sm : StackMap),
      (Lower.hideCallerSlots.go argCount helperNames paramNames exempt suffix d hidden sm).1.length = sm.length
  | _, _, [] => rfl
  | d, hidden, slot :: rest => by
      unfold Lower.hideCallerSlots.go
      by_cases hLt : d < argCount
      · simp only [hLt, ↓reduceIte, List.length_cons]
        exact congrArg Nat.succ (hideCallerSlots_go_length argCount helperNames paramNames exempt suffix (d + 1) hidden rest)
      · simp only [hLt, ↓reduceIte]
        cases slot with
        | none =>
            simp only [List.length_cons]
            exact congrArg Nat.succ (hideCallerSlots_go_length argCount helperNames paramNames exempt suffix (d + 1) hidden rest)
        | some n =>
            by_cases hc : (Lower.listContains helperNames n && (Lower.listContains paramNames n || !Lower.listContains exempt n)) = true
            · simp only [hc, ↓reduceIte, List.length_cons]
              exact congrArg Nat.succ (hideCallerSlots_go_length argCount helperNames paramNames exempt suffix (d + 1) _ rest)
            · simp only [hc, Bool.false_eq_true, ↓reduceIte, List.length_cons]
              exact congrArg Nat.succ (hideCallerSlots_go_length argCount helperNames paramNames exempt suffix (d + 1) hidden rest)

private theorem hideCallerSlots_go_prefix (helperNames paramNames exempt : List String)
    (suffix : String) :
    ∀ (xs ys : StackMap) (d : Nat) (hidden : List String),
      (Lower.hideCallerSlots.go (d + xs.length) helperNames paramNames exempt suffix d hidden (xs ++ ys)).1 =
      xs ++ (Lower.hideCallerSlots.go (d + xs.length) helperNames paramNames exempt suffix (d + xs.length) hidden ys).1
  | [], ys, d, hidden => by simp
  | x :: xs, ys, d, hidden => by
      simp only [List.cons_append, List.length_cons]
      conv => lhs; unfold Lower.hideCallerSlots.go
      have hLt : d < d + (xs.length + 1) := by omega
      simp only [hLt, ↓reduceIte]
      have hEq : d + (xs.length + 1) = (d + 1) + xs.length := by omega
      rw [hEq, hideCallerSlots_go_prefix helperNames paramNames exempt suffix xs ys (d + 1) hidden]

theorem hideCallerSlots_split (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (pushedSm smOuter : StackMap) :
    let res := Lower.hideCallerSlots progMethods props m pushedSm.length (pushedSm ++ smOuter)
    res.1 = pushedSm ++ res.1.drop pushedSm.length ∧
    (res.1.drop pushedSm.length).length = smOuter.length := by
  unfold Lower.hideCallerSlots
  dsimp only
  have hPref := hideCallerSlots_go_prefix
    (Lower.inlinedHelperNames m) (m.params.map (·.name))
    (Lower.helperOuterReads progMethods props m ++ props.map (·.name))
    s!"#@{Lower.maxHiddenLevel (pushedSm ++ smOuter) + 1}"
    pushedSm smOuter 0 []
  simp only [Nat.zero_add] at hPref
  have hLen := hideCallerSlots_go_length pushedSm.length
    (Lower.inlinedHelperNames m) (m.params.map (·.name))
    (Lower.helperOuterReads progMethods props m ++ props.map (·.name))
    s!"#@{Lower.maxHiddenLevel (pushedSm ++ smOuter) + 1}"
    pushedSm.length [] smOuter
  rw [hPref]
  refine ⟨by rw [List.drop_left], by rw [List.drop_left]; exact hLen⟩

theorem length_renameHelperResidue (methodName : String) (hiddenNames : List String)
    (skipTop : Bool) (sm : StackMap) :
    (Lower.renameHelperResidue methodName hiddenNames skipTop sm).length = sm.length := by
  unfold Lower.renameHelperResidue
  split
  · rfl
  · split
    · cases sm <;> simp
    · simp

theorem length_unhideCallerSlots (suffix : String) (sm : StackMap) :
    (Lower.unhideCallerSlots suffix sm).length = sm.length := by
  unfold Lower.unhideCallerSlots
  simp

theorem bindCallArgs_rename (anf : ANF.Eval.State) :
    ∀ (args pNames qNames : List String) (bps : List (String × Value)),
      args.length = pNames.length →
      pNames.length = qNames.length →
      ANF.Eval.bindCallArgs anf args pNames = .ok bps →
      ∃ bps',
        ANF.Eval.bindCallArgs anf args qNames = .ok bps' ∧
        bps'.map Prod.fst = qNames ∧
        bps'.map Prod.snd = bps.map Prod.snd
  | [], [], [], bps, _, _, h => by
      simp only [ANF.Eval.bindCallArgs, Except.ok.injEq] at h; subst h
      exact ⟨[], rfl, rfl, rfl⟩
  | [], _ :: _, _, _, h1, _, _ => by simp at h1
  | _ :: _, [], _, _, h1, _, _ => by simp at h1
  | _ :: _, _ :: _, [], _, _, h2, _ => by simp at h2
  | a :: ar, p :: pr, q :: qr, bps, h1, h2, h => by
      unfold ANF.Eval.bindCallArgs at h
      cases hLk : ANF.Eval.lookupRef anf a with
      | error e => simp [hLk, Bind.bind, Except.bind] at h
      | ok va =>
          simp only [hLk, Bind.bind, Except.bind] at h
          cases hRest : ANF.Eval.bindCallArgs anf ar pr with
          | error e => simp [hRest] at h
          | ok rest =>
              simp only [hRest, Pure.pure, Except.pure, Except.ok.injEq] at h
              subst h
              obtain ⟨rest', hBind', hFst', hSnd'⟩ := bindCallArgs_rename anf ar pr qr rest (Nat.succ.inj h1) (Nat.succ.inj h2) hRest
              refine ⟨(q, va) :: rest', ?_, by simp [hFst'], by simp [hSnd']⟩
              simp [ANF.Eval.bindCallArgs, hLk, hBind', Bind.bind, Except.bind, Pure.pure, Except.pure]

theorem bindCallArgs_length (anf : ANF.Eval.State) :
    ∀ (xs ys : List String) (bs : List (String × Value)),
      xs.length = ys.length →
      ANF.Eval.bindCallArgs anf xs ys = .ok bs →
      xs.length = bs.length
  | [], [], bs, _, h => by simp only [ANF.Eval.bindCallArgs, Except.ok.injEq] at h; subst h; rfl
  | [], _ :: _, _, hLen, _ => by simp at hLen
  | _ :: _, [], _, hLen, _ => by simp at hLen
  | a :: ar, _ :: yr, bs, hLen, h => by
      unfold ANF.Eval.bindCallArgs at h
      cases hL : ANF.Eval.lookupRef anf a with
      | error _ => simp [hL, Bind.bind, Except.bind] at h
      | ok _ =>
          simp only [hL, Bind.bind, Except.bind] at h
          cases hR : ANF.Eval.bindCallArgs anf ar yr with
          | error _ => simp [hR] at h
          | ok r =>
              simp only [hR, Pure.pure, Except.pure, Except.ok.injEq] at h
              subst h; simp [bindCallArgs_length anf ar yr r (Nat.succ.inj hLen) hR]

/-! ## Fast Unfolding Lemmas for `.loop` -/

theorem lowerValueP_loop (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (count : Nat) (body : List ANFBinding)
    (iterVar : String) (start step : Int)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String))
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hNoGss : Lower.bindingsHaveGetStateScript body = false) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.loop count body iterVar start step) rawSlots insideBranch arrayElems []
      inInlinedHelper declaredArm =
    (let baseOuterRefs := Lower.bodyOuterRefs body iterVar
     let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods props body iterVar
     let outerRefs :=
       match helperOuterRefs with
       | [] => baseOuterRefs
       | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
     let naturalLU := Lower.extendLastUsesForHelpers progMethods props body (Lower.computeLastUses body)
     let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
     let usedAfterLoop := outerRefs.filter fun r =>
       Lower.listContains outerProtected r ||
       match Lower.lastUsesLookup lastUses r with
       | some idx' => decide (idx' > idx)
       | none     => false
     let finalLU :=
       match usedAfterLoop with
       | [] => naturalLU
       | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
     let loopLocal := localBindings ++ body.map (fun b => b.name)
     let (ops, smPostLoop) :=
       Lower.lowerLoopItersP progMethods props budget finalLU nonFinalLU
         loopLocal constInts body iterVar count sm count rawSlots insideBranch
         arrayElems start step [] inInlinedHelper declaredArm
     (ops, smPostLoop, localBindings)) := by
  unfold Lower.lowerValueP
  simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
  rfl

theorem evalValueP_loop (methods : List ANFMethod) (s : ANF.Eval.State)
    (count : Nat) (body : List ANFBinding) (iterVar : String) (start step : Int) :
    ANF.Eval.evalValueP methods s (.loop count body iterVar start step) =
    (do let s' ← ANF.Eval.runLoopP methods count body iterVar s start step
        .ok (.vBool true, s')) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValuePFuel_loop (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State)
    (count : Nat) (body : List ANFBinding) (iterVar : String) (start step : Int) :
    ANF.Eval.evalValuePFuel fuel methods s (.loop count body iterVar start step) =
    (do let s' ← ANF.Eval.runLoopPFuel fuel methods count body iterVar s start step
        .ok (.vBool true, s')) := by
  unfold ANF.Eval.evalValuePFuel; rfl

theorem evalValuePFuel_eq_evalValueP_leaf (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) :
    ∀ v : ANFValue,
      (match v with | .methodCall _ _ _ | .ifVal _ _ _ _ | .loop _ _ _ _ _ => False | _ => True) →
      ANF.Eval.evalValuePFuel fuel methods s v = ANF.Eval.evalValueP methods s v
  | .loadParam _, _ | .loadProp _, _ | .loadConst (.int _), _ | .loadConst (.bool _), _
  | .loadConst (.bytes _), _ | .loadConst (.refAlias _), _ | .loadConst .thisRef, _
  | .binOp _ _ _ _, _ | .unaryOp _ _ _, _ | .call _ _, _ | .assert _, _
  | .updateProp _ _, _ | .getStateScript, _ | .checkPreimage _ _ _, _
  | .deserializeState _, _ | .addOutput _ _ _, _ | .addRawOutput _ _, _
  | .addDataOutput _ _, _ | .arrayLiteral _, _ | .rawScript _ _ _, _ => by
      unfold ANF.Eval.evalValuePFuel ANF.Eval.evalValue ANF.Eval.evalValueP; rfl
  | .methodCall _ _ _, h | .ifVal _ _ _ _, h | .loop _ _ _ _ _, h => False.elim h

/-! ## Static Live-Tag Checker (`checkArgsLiveTags`, `checkValueCF`, `checkLoopItersCF`, `checkBindingsCF`) -/

/-- Simulate `lowerArgsLive` statically on `(sm, tags)` while checking each arg
is a live `.ref` slot with its expected `ValType`. -/
def checkArgsLiveTags (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    List String → List ValType → StackMap → List SlotTag → Option (StackMap × List SlotTag)
  | [], [], sm, tags => some (sm, tags)
  | x :: xs, t :: ts, sm, tags =>
      match sm.depth? x, lookupType Γ x with
      | some d, some tx =>
          if tx == t && tags[d]? == some .ref then
            let consume := Lower.operandConsume lastUses outerProtected x allArgs idx
            let sm1 := (Lower.loadRefOperand sm x allArgs idx lastUses outerProtected).2
            let tags1 := bringToTopTags tags d .ref consume
            checkArgsLiveTags idx lastUses outerProtected allArgs Γ xs ts sm1 tags1
          else none
      | _, _ => none
  | _, _, _, _ => none

theorem checkArgsLiveTags_length (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    ∀ xs ts sm tags sm1 tags1,
      checkArgsLiveTags idx lastUses outerProtected allArgs Γ xs ts sm tags = some (sm1, tags1) →
      xs.length = ts.length
  | [], [], _, _, _, _, _ => rfl
  | _ :: xs, _ :: ts, sm, tags, sm1, tags1, h => by
      unfold checkArgsLiveTags at h
      split at h
      · split at h
        · exact congrArg Nat.succ (checkArgsLiveTags_length idx lastUses outerProtected allArgs Γ xs ts _ _ sm1 tags1 h)
        · cases h
      · cases h
  | [], _ :: _, _, _, _, _, h => by cases h
  | _ :: _, [], _, _, _, _, h => by cases h

/-- Post-step abstract state returned by `checkValueCF` / `checkBindingsCF` / `checkLoopItersCF`. -/
structure CFAbstract where
  sm   : StackMap
  tags : List SlotTag
  Γ    : List (String × ValType)
  ΓP    : List (String × ValType)
  lb   : List String

/-! ## `.ifVal` Unfolding, Post-Branch Checker & Helpers -/

theorem typedParams_intersect_left {ΓA ΓB : List (String × ValType)} {anfA : ANF.Eval.State}
    (hA : TypedParams ΓA anfA) : TypedParams (intersectTypes ΓA ΓB) anfA :=
  fun nm t ht => hA nm t (lookupType_intersectTypes ht).1

theorem typedParams_intersect_right {ΓA ΓB : List (String × ValType)} {anfB : ANF.Eval.State}
    (hB : TypedParams ΓB anfB) : TypedParams (intersectTypes ΓA ΓB) anfB :=
  fun nm t ht => hB nm t (lookupType_intersectTypes ht).2

theorem typedEnv_addBinding_filter {Γ : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedEnv Γ anf) (bn : String) (v : Value) :
    TypedEnv (Γ.filter (fun p => p.1 != bn)) (anf.addBinding bn v) := by
  intro nm t ht
  by_cases hEq : nm = bn
  · subst hEq; rw [lookupType_filter_self] at ht; cases ht
  · rw [lookupType_filter_ne Γ bn nm hEq] at ht
    obtain ⟨v0, hRes, hM⟩ := hT nm t ht
    refine ⟨v0, ?_, hM⟩
    rw [resolveRef_addBinding_ne anf bn nm v hEq]
    exact hRes

theorem evalBindingsP_getLast?_binding (methods : List ANFMethod) :
    ∀ (bs : List ANFBinding) (s s' : ANF.Eval.State) (b : ANFBinding),
      ANF.Eval.evalBindingsP methods s bs = .ok s' →
      bs.getLast? = some b →
      ∃ v, s'.lookupBinding b.name = some v ∧ s'.resolveRef b.name = some v
  | [], _, _, _, _, hLast => by simp at hLast
  | [b0], s, s', b, hEv, hLast => by
      simp only [List.getLast?_singleton, Option.some.injEq] at hLast
      subst hLast
      rcases b0 with ⟨bn0, bv0, bl0⟩
      rw [ANF.Eval.evalBindingsP.eq_2] at hEv
      cases hV : ANF.Eval.evalValueP methods s bv0 with
      | error e => simp [hV, Bind.bind, Except.bind] at hEv
      | ok pv =>
          rcases pv with ⟨val, s1⟩
          simp only [hV, Bind.bind, Except.bind] at hEv
          rw [ANF.Eval.evalBindingsP.eq_1] at hEv
          simp only [Except.ok.injEq] at hEv
          subst hEv
          refine ⟨val, ?_, ?_⟩
          · show (s1.addBinding bn0 val).lookupBinding bn0 = some val
            simp [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding]
          · exact resolveRef_addBinding_self s1 bn0 val
  | b0 :: b1 :: rest, s, s', b, hEv, hLast => by
      rcases b0 with ⟨bn0, bv0, bl0⟩
      rw [ANF.Eval.evalBindingsP.eq_2] at hEv
      cases hV : ANF.Eval.evalValueP methods s bv0 with
      | error e => simp [hV, Bind.bind, Except.bind] at hEv
      | ok pv =>
          rcases pv with ⟨val, s1⟩
          simp only [hV, Bind.bind, Except.bind] at hEv
          have hLast' : (b1 :: rest).getLast? = some b := by
            simpa [List.getLast?_cons_cons] using hLast
          exact evalBindingsP_getLast?_binding methods (b1 :: rest) (s1.addBinding bn0 val) s' b hEv hLast'

theorem stackInvLive_renameTop_addBinding {smTail : StackMap} {tagsTail : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState} {oldName bn : String} {v : Value}
    (hInv : StackInvLive (some oldName :: smTail) (.ref :: tagsTail) anf stk)
    (hv : anf.resolveRef oldName = some v) :
    StackInvLive (smTail.push bn) (.ref :: maskRef smTail tagsTail bn)
      (anf.addBinding bn v) stk := by
  cases hStk : stk.stack with
  | nil =>
      have := hInv.lenEq; simp [hStk] at this
  | cons v0 sTail =>
      have hTop : stk.stack[0]? = anf.resolveRef oldName := hInv.slotEq 0 oldName rfl
      simp only [hStk, List.getElem?_cons_zero, hv, Option.some.injEq] at hTop
      have hInvTail : StackInvLive smTail tagsTail anf { stk with stack := sTail } := by
        simpa [StackMap.popN, hStk] using stackInvLive_popN hInv 1
      have hPush := stackInvLive_addBinding_push hInvTail bn v
      have hStkEq : ({ stk with stack := sTail }.push v) = stk := by
        cases stk; simp only [StackState.push] at hStk ⊢; simp [hStk, hTop]
      rw [hStkEq] at hPush
      exact hPush

/-- Exact `shadowRebind` predicate from `Lower.lowerValueP (.ifVal ...)`. -/
def ifValShadowRebind (smBranch smThn : StackMap) (els : List ANFBinding) :
    Option (StackMap × Nat × String) :=
  let isEmptyBytesRebind (b : ANFBinding) (topName : String) : Bool :=
    b.name = topName &&
    match b.value with
    | .loadConst (.bytes ba) => ba.size = 0
    | _ => false
  let singleResult : Bool := smThn.length == smBranch.length + 1
  match els, smThn with
  | [], some topName :: _ =>
      if !singleResult then none else
      match smBranch.depth? topName with
      | some d =>
          let consumedByThen := Lower.lostNamesMulti smBranch (smThn.tail)
          if consumedByThen.isEmpty then some (smBranch, d, topName)
          else none
      | none => none
  | [b], some topName :: _ =>
      if !singleResult then none else
      if isEmptyBytesRebind b topName then
        match smBranch.depth? topName with
        | some d =>
            let consumedByThen := Lower.lostNamesMulti smBranch (smThn.tail)
            if consumedByThen.isEmpty then some (smBranch, d, topName)
            else none
        | none => none
      else none
  | _, _ => none

/-- Exact post-branch lowering body of `Lower.lowerValueP (.ifVal ...)`. -/
def lowerIfValPost (condOps : List StackOp) (smBranch : StackMap)
    (thnOps : List StackOp) (smThn : StackMap)
    (elsOps : List StackOp) (smEls : StackMap)
    (localBindings : List String) (bn : String)
    (thn els : List ANFBinding) (results : List String)
    (props : List ANFProperty := []) (innerProtected : List String := []) :
    List StackOp × StackMap × List String :=
  match ifValShadowRebind smBranch smThn els with
  | some (_smB, d, topName) =>
      let elseSynth : List StackOp :=
        if d == 0 then [.dup]
        else if d == 1 then [.over]
        else [.pickStruct d]
      let cleanup : List StackOp :=
        if d == 0 then [.nip]
        else Lower.reconcileRoll (d + 1) ++ [.drop]
      let smCleaned : StackMap := (smBranch.removeAtDepth d).push topName
      (condOps ++ [.ifOp thnOps (some elseSynth)] ++ cleanup, smCleaned, localBindings)
  | none =>
      let dropsForEls := Lower.consumedNamesMulti smBranch smEls smThn
      let dropsForThn := Lower.consumedNamesMulti smBranch smThn smEls
      let inhOrder := Lower.parentOrder smBranch (Lower.removeConsumedAtDepths smThn dropsForThn).2
      let (elsCleanupOps, smElsAfter) := Lower.reconcileAndAlignArm smBranch inhOrder smEls dropsForEls
      let (thnCleanupOps, smThnAfter) := Lower.reconcileAndAlignArm smBranch inhOrder smThn dropsForThn
      let thnDepth := smThnAfter.length
      let elsDepth := smElsAfter.length
      let inhModel := Lower.inheritedModel smBranch smThnAfter
      let padsBelow : Bool := results.isEmpty && !thn.isEmpty && !els.isEmpty
      let (extraEls, smElsPad) :=
        Lower.padArm padsBelow (smElsAfter == inhModel) (thnDepth - elsDepth) smElsAfter
      let (extraThn, smThnPad) :=
        Lower.padArm padsBelow (smThnAfter == inhModel) (elsDepth - thnDepth) smThnAfter
      let elsFinalOps := elsOps ++ elsCleanupOps ++ extraEls
      let thnFinalOps := thnOps ++ thnCleanupOps ++ extraThn
      let parentConsumed := Lower.lostNamesMulti smBranch smThnPad
      let smParentReconciled : StackMap := Lower.removeNames smBranch parentConsumed
      let thnRestoreOps : List StackOp := []
      let elsRestoreOps : List StackOp := []
      let elseOpt : Option (List StackOp) :=
        if elsFinalOps.isEmpty then none else some (elsFinalOps ++ elsRestoreOps)
      match results with
      | [] =>
          match els with
          | _ :: _ =>
              if smThnPad.length > smParentReconciled.length &&
                  Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad smElsPad then
                ([.opcode "OP_RUNAR_X0032_STALE_NESTED_REASSIGN"], smParentReconciled.push bn, localBindings)
              else
                let smPostIf : StackMap :=
                  if smThnPad.length > smParentReconciled.length then
                    smParentReconciled.push bn
                  else
                    smParentReconciled
                (condOps ++ [.ifOp (thnFinalOps ++ thnRestoreOps) elseOpt],
                 smPostIf, localBindings)
          | [] =>
              match Lower.ifWithoutElseMultiResults smParentReconciled smThnAfter with
              | some k =>
                  let (padOps, _smElsCopy) :=
                    Lower.ifWithoutElseCopyPad smThnAfter
                      (smThnAfter.length - smElsAfter.length) smElsAfter
                  let elsCopyOps := elsOps ++ elsCleanupOps ++ padOps
                  let elsCopyRestoreOps : List StackOp := []
                  let (adoptOps, smPostIf) :=
                    Lower.adoptDeclaredResults smParentReconciled
                      (Lower.armResultNames smThnAfter bn k)
                  (condOps
                     ++ [.ifOp (thnFinalOps ++ thnRestoreOps)
                           (some (elsCopyOps ++ elsCopyRestoreOps))]
                     ++ adoptOps,
                   smPostIf, localBindings)
              | none =>
                  match Lower.ifWithoutElseCopy bn smParentReconciled smThnAfter smElsAfter with
                  | some (vd, staleD, nm) =>
                      let copyOps : List StackOp :=
                        if vd == 0 then [.dup]
                        else if vd == 1 then [.over]
                        else [.pickStruct vd]
                      let cleanupOps : List StackOp :=
                        if staleD == 1 then [.nip]
                        else Lower.reconcileRoll staleD ++ [.drop]
                      let elsCopyOps := elsOps ++ elsCleanupOps ++ copyOps
                      let elsCopyRestoreOps : List StackOp := []
                      let smPostIf : StackMap :=
                        (smParentReconciled.push nm).removeAtDepth staleD
                      (condOps
                         ++ [.ifOp (thnFinalOps ++ thnRestoreOps)
                               (some (elsCopyOps ++ elsCopyRestoreOps))]
                         ++ cleanupOps,
                       smPostIf, localBindings)
                  | none =>
                      if smThnPad.length > smParentReconciled.length &&
                          Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad smElsPad then
                        ([.opcode "OP_RUNAR_X0032_STALE_NESTED_REASSIGN"], smParentReconciled.push bn, localBindings)
                      else
                        let smPostIf : StackMap :=
                          if smThnPad.length > smParentReconciled.length then
                            smParentReconciled.push bn
                          else
                            smParentReconciled
                        (condOps ++ [.ifOp (thnFinalOps ++ thnRestoreOps) elseOpt],
                         smPostIf, localBindings)
      | _ :: _ =>
          let nDeclared := results.length
          let consumedFromParent := Lower.consumedCount smBranch smThnAfter
          let targetDepth := smBranch.length - consumedFromParent + nDeclared
          if Lower.trimArmHasDoomedProtected innerProtected results nDeclared targetDepth smThnAfter.length smThnAfter ||
              Lower.trimArmHasDoomedProtected innerProtected results nDeclared targetDepth smElsAfter.length smElsAfter then
            ([.opcode "OP_RUNAR_X0032_STALE_NESTED_REASSIGN"], smParentReconciled, localBindings)
          else
          let (thnTrimOps, smThnTrim) :=
            Lower.trimArmToDepth nDeclared targetDepth smThnAfter.length smThnAfter
          let (elsTrimOps, smElsTrim) :=
            Lower.trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter
          let (extraEls', smElsTrimPad) :=
            Lower.padArm false true (smThnTrim.length - smElsTrim.length) smElsTrim
          let (extraThn', smThnTrimPad) :=
            Lower.padArm false true (smElsTrim.length - smThnTrim.length) smThnTrim
          let elsResultOps := elsOps ++ elsCleanupOps ++ elsTrimOps ++ extraEls'
          let thnResultOps := thnOps ++ thnCleanupOps ++ thnTrimOps ++ extraThn'
          let parentConsumedTrim := Lower.lostNamesMulti smBranch smThnTrimPad
          let smParentTrimmed : StackMap := Lower.removeNames smBranch parentConsumedTrim
          let stillHeldTrim := smThnTrimPad.names
          let (thnRestoreOps', _) :=
            Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim smThnTrimPad
          let (elsRestoreOps', _) :=
            Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim smElsTrimPad
          let elseResultOpt : Option (List StackOp) :=
            if elsResultOps.isEmpty then none
            else some (elsResultOps ++ elsRestoreOps')
          let (adoptOps, smPostIf) := Lower.adoptDeclaredResults smParentTrimmed results
          (condOps ++ [.ifOp (thnResultOps ++ thnRestoreOps') elseResultOpt] ++ adoptOps,
           smPostIf, localBindings)

/-- Helper computing `armDeclared` without triggering dependent-match reversion
in tactic proofs (`F-0130`). -/
def mkArmDeclared (inInlinedHelper : Bool) (smBranch : StackMap)
    (results : List String) (declaredArm : Option Lower.DeclaredArm) : Option Lower.DeclaredArm :=
  if inInlinedHelper then none
  else
    let enclosingResults : Option (List String) :=
      match results with
      | _ :: _ => some results
      | []     => declaredArm.map (·.results)
    match enclosingResults with
    | none => none
    | some res => some { parentSm := smBranch, results := res }

set_option maxHeartbeats 400000 in
theorem lowerValueP_ifVal (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn cond : String) (thn els : List ANFBinding) (results : List String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String))
    (stateProtected : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.ifVal cond thn els results) rawSlots insideBranch arrayElems stateProtected
      inInlinedHelper declaredArm =
    (let (condOps₀, sm1) := Lower.loadRefLive sm cond idx lastUses outerProtected
     let condOps := Lower.normalizeRaw (Lower.rawSlotsInScope rawSlots bn) cond condOps₀
     let smBranch := sm1.popN 1
     let innerProtected :=
       match results with
       | [] => Lower.computeBranchProtected smBranch lastUses idx outerProtected
       | _ :: _ =>
           Lower.computeBranchProtected smBranch lastUses idx outerProtected
             ++ results.filter (fun n => (smBranch.depth? n).isSome)
     let thnLastUses := Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn)
     let elsLastUses := Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els)
     let thnLocal := thn.map (fun b => b.name)
     let elsLocal := els.map (fun b => b.name)
     let preIfNames := smBranch.names
     let armDeclared := mkArmDeclared inInlinedHelper smBranch results declaredArm
     let (thnBodyOps, smThnBody) := Lower.lowerBindingsP progMethods props budget 0 thnLastUses innerProtected thnLocal constInts smBranch thn rawSlots true arrayElems stateProtected inInlinedHelper armDeclared false
     let (thnDrainOps, smThn) := Lower.drainBranchPrivateResidue preIfNames smThnBody
     let thnOps := thnBodyOps ++ thnDrainOps
     let (elsBodyOps, smElsBody) := Lower.lowerBindingsP progMethods props budget 0 elsLastUses innerProtected elsLocal constInts smBranch els rawSlots true arrayElems stateProtected inInlinedHelper armDeclared false
     let (elsDrainOps, smEls) := Lower.drainBranchPrivateResidue preIfNames smElsBody
     let elsOps := elsBodyOps ++ elsDrainOps
     lowerIfValPost condOps smBranch thnOps smThn elsOps smEls localBindings bn thn els results props innerProtected) := by
  unfold Lower.lowerValueP lowerIfValPost ifValShadowRebind mkArmDeclared
  rfl

theorem evalValueP_ifVal (methods : List ANFMethod) (s : ANF.Eval.State)
    (cond : String) (thn els : List ANFBinding) (results : List String) :
    ANF.Eval.evalValueP methods s (.ifVal cond thn els results) =
    (do let cv ← ANF.Eval.lookupRef s cond
        match cv with
        | .vBool true =>
            let s' ← ANF.Eval.evalBindingsP methods s thn
            match thn.getLast? with
            | some b =>
                match s'.lookupBinding b.name with
                | some v => return (v, s')
                | none   => .ok (.vBool true, s')
            | none => .ok (.vBool true, s')
        | .vBool false =>
            let s' ← ANF.Eval.evalBindingsP methods s els
            match els.getLast? with
            | some b =>
                match s'.lookupBinding b.name with
                | some v => return (v, s')
                | none   => .ok (.vBool false, s')
            | none => .ok (.vBool false, s')
        | _ => .error (.typeError "if expects boolean condition")) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValuePFuel_ifVal (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State)
    (cond : String) (thn els : List ANFBinding) (results : List String) :
    ANF.Eval.evalValuePFuel fuel methods s (.ifVal cond thn els results) =
    (do let cv ← ANF.Eval.lookupRef s cond
        match cv with
        | .vBool true =>
            let s' ← ANF.Eval.evalBindingsPFuel fuel methods s thn
            match thn.getLast? with
            | some b =>
                match s'.lookupBinding b.name with
                | some v => return (v, s')
                | none   => .ok (.vBool true, s')
            | none => .ok (.vBool true, s')
        | .vBool false =>
            let s' ← ANF.Eval.evalBindingsPFuel fuel methods s els
            match els.getLast? with
            | some b =>
                match s'.lookupBinding b.name with
                | some v => return (v, s')
                | none   => .ok (.vBool false, s')
            | none => .ok (.vBool false, s')
        | _ => .error (.typeError "if expects boolean condition")) := by
  unfold ANF.Eval.evalValuePFuel; rfl

/-- Static post-branch checker mirroring `lowerIfValPost` across all 3 paths:
1. `shadowRebind` (empty-else local mutation, e.g. `if-without-else`);
2. `results = []` with non-empty `els` (value-producing or statement `if-else`,
   e.g. `boolean-logic`, `ternary-expression`, `fixed-array-index`);
3. `results = _ :: _` (declared-results `if`, e.g. `if-else`). -/
def checkIfValPost (smBranch : StackMap) (tagsBranch : List SlotTag)
    (Γ ΓP : List (String × ValType)) (localBindings : List String)
    (bn : String) (thn els : List ANFBinding) (results : List String)
    (stThn stEls : CFAbstract)
    (props : List ANFProperty := []) (innerProtected : List String := []) : Option CFAbstract :=
  match ifValShadowRebind smBranch stThn.sm els with
  | some (_, d, topName) =>
      if !els.isEmpty then none
      else
        match smBranch.depth? topName, tagsBranch[d]? with
        | some d', some tagD =>
            if d' == d && tagD != .dead && stThn.sm.length == smBranch.length + 1 then
              let smCleaned : StackMap := (smBranch.removeAtDepth d).push topName
              let tagsMerged := mergeSlotTags smCleaned
                (stThn.sm.eraseIdx (d + 1)) (stThn.tags.eraseIdx (d + 1))
                ((some topName :: smBranch).eraseIdx (d + 1)) ((tagD :: tagsBranch).eraseIdx (d + 1))
              some ⟨smCleaned, maskRef smCleaned tagsMerged bn,
                    (intersectTypes stThn.Γ Γ).filter (fun p => p.1 != bn),
                    intersectTypes stThn.ΓP ΓP, localBindings⟩
            else none
        | _, _ => none
  | none =>
      let dropsForEls := Lower.consumedNamesMulti smBranch stEls.sm stThn.sm
      let dropsForThn := Lower.consumedNamesMulti smBranch stThn.sm stEls.sm
      let inhOrder := Lower.parentOrder smBranch (Lower.removeConsumedAtDepths stThn.sm dropsForThn).2
      match reconcileAndAlignArmTags smBranch inhOrder stEls.sm stEls.tags dropsForEls,
            reconcileAndAlignArmTags smBranch inhOrder stThn.sm stThn.tags dropsForThn with
      | some (smElsAfter, tagsElsAfter), some (smThnAfter, tagsThnAfter) =>
          match results with
          | [] =>
              match els with
              | [] =>
                  let inhModel := Lower.inheritedModel smBranch smThnAfter
                  let (smElsPad, tagsElsPad) :=
                    padArmTags false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length)
                      smElsAfter tagsElsAfter
                  let (smThnPad, tagsThnPad) :=
                    padArmTags false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length)
                      smThnAfter tagsThnAfter
                  let parentConsumed := Lower.lostNamesMulti smBranch smThnPad
                  let smParentReconciled := Lower.removeNames smBranch parentConsumed
                  match Lower.ifWithoutElseMultiResults smParentReconciled smThnAfter with
                  | some k =>
                      let (smElsCopy, tagsElsCopy) :=
                        ifWithoutElseCopyPadTags smThnAfter
                          (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      let armNames := Lower.armResultNames smThnAfter bn k
                      let smWith := armNames.foldl StackMap.push smParentReconciled
                      if smThnPad.length == smWith.length && smElsCopy.length == smWith.length then
                        let tagsWith := mergeSlotTags smWith smThnPad tagsThnPad smElsCopy tagsElsCopy
                        match adoptDeclaredTags smParentReconciled tagsWith armNames with
                        | none => none
                        | some (smPostIf, tagsPostIf) =>
                            some ⟨smPostIf, maskRef smPostIf tagsPostIf bn,
                                  (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                  intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                      else none
                  | none =>
                      match Lower.ifWithoutElseCopy bn smParentReconciled smThnAfter smElsAfter with
                      | some (vd, staleD, nm) =>
                          match smElsAfter.depth? nm with
                          | some vd' =>
                              let smWith := smParentReconciled.push nm
                              if vd' == vd && staleD < smWith.length &&
                                 smThnPad.length == smWith.length &&
                                 smElsAfter.length + 1 == smWith.length then
                                let tagsElsCopy := tagsElsAfter.getD vd .dead :: tagsElsAfter
                                let tagsWith := mergeSlotTags smWith smThnPad tagsThnPad (smElsAfter.push nm) tagsElsCopy
                                let smPostIf := smWith.removeAtDepth staleD
                                let tagsPostIf := tagsWith.eraseIdx staleD
                                some ⟨smPostIf, maskRef smPostIf tagsPostIf bn,
                                      (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                      intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                              else none
                          | none => none
                      | none =>
                          if !(smThnPad.length > smParentReconciled.length) &&
                             smThnPad.length == smParentReconciled.length &&
                             smElsPad.length == smParentReconciled.length then
                            let tagsMerged := mergeSlotTags smParentReconciled smThnPad tagsThnPad smElsPad tagsElsPad
                            some ⟨smParentReconciled, maskRef smParentReconciled tagsMerged bn,
                                  (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                  intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                          else if smThnPad.length == smParentReconciled.length + 1 &&
                                  smElsPad.length == smParentReconciled.length + 1 &&
                                  !Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad smElsPad then
                            match smThnPad, smElsPad, tagsThnPad, tagsElsPad with
                            | _ :: smTailT, _ :: smTailE, _ :: tTailT, _ :: tTailE =>
                                let tagsTail := mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE
                                some ⟨smParentReconciled.push bn,
                                      .dead :: maskRef smParentReconciled tagsTail bn,
                                      (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                      intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                            | _, _, _, _ => none
                          else none
              | _ :: _ =>
                  let inhModel := Lower.inheritedModel smBranch smThnAfter
                  let padsBelow : Bool := !thn.isEmpty
                  let (smElsPad, tagsElsPad) :=
                    padArmTags padsBelow (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length)
                      smElsAfter tagsElsAfter
                  let (smThnPad, tagsThnPad) :=
                    padArmTags padsBelow (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length)
                      smThnAfter tagsThnAfter
                  let parentConsumed := Lower.lostNamesMulti smBranch smThnPad
                  let smParentReconciled := Lower.removeNames smBranch parentConsumed
                  if smThnPad.length > smParentReconciled.length then
                    if Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad smElsPad then
                      none
                    else
                    match thn.getLast?, els.getLast?, smThnPad, smElsPad, tagsThnPad, tagsElsPad with
                    | some bT, some bE, some nT :: smTailT, some nE :: smTailE, .ref :: tTailT, .ref :: tTailE =>
                        if nT == bT.name && nE == bE.name &&
                           smTailT.length == smParentReconciled.length &&
                           smTailE.length == smParentReconciled.length then
                          match lookupType stThn.Γ bT.name, lookupType stEls.Γ bE.name with
                          | some tResT, some tResE =>
                              if tResT == tResE then
                                let tagsTail := mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE
                                some ⟨smParentReconciled.push bn,
                                      .ref :: maskRef smParentReconciled tagsTail bn,
                                      (bn, tResT) :: intersectTypes stThn.Γ stEls.Γ,
                                      intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                              else none
                          | _, _ => none
                        else none
                    | _, _, _, _, _, _ => none
                  else
                    if smThnPad.length == smParentReconciled.length &&
                       smElsPad.length == smParentReconciled.length then
                      let tagsMerged := mergeSlotTags smParentReconciled smThnPad tagsThnPad smElsPad tagsElsPad
                      some ⟨smParentReconciled, maskRef smParentReconciled tagsMerged bn,
                            (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                            intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                    else none
          | _ :: _ =>
              let nDeclared := results.length
              let consumedFromParent := Lower.consumedCount smBranch smThnAfter
              let targetDepth := smBranch.length - consumedFromParent + nDeclared
              if Lower.trimArmHasDoomedProtected innerProtected results nDeclared targetDepth smThnAfter.length smThnAfter ||
                  Lower.trimArmHasDoomedProtected innerProtected results nDeclared targetDepth smElsAfter.length smElsAfter then
                none
              else
              match trimArmTags nDeclared targetDepth smThnAfter.length smThnAfter tagsThnAfter,
                    trimArmTags nDeclared targetDepth smElsAfter.length smElsAfter tagsElsAfter with
              | some (smThnTrim, tagsThnTrim), some (smElsTrim, tagsElsTrim) =>
                  let (smElsTrimPad, tagsElsTrimPad) :=
                    padArmTags false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim
                  let (smThnTrimPad, tagsThnTrimPad) :=
                    padArmTags false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim
                  let parentConsumedTrim := Lower.lostNamesMulti smBranch smThnTrimPad
                  let smParentTrimmed := Lower.removeNames smBranch parentConsumedTrim
                  let stillHeldTrim := smThnTrimPad.names
                  match restoreInheritedLayoutTags smParentTrimmed stillHeldTrim smThnTrimPad tagsThnTrimPad,
                        restoreInheritedLayoutTags smParentTrimmed stillHeldTrim smElsTrimPad tagsElsTrimPad with
                  | some (smThnRest, tagsThnRest), some (smElsRest, tagsElsRest) =>
                      let smWith := results.foldl StackMap.push smParentTrimmed
                      let elsRestSafe :=
                        (Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim smElsTrimPad).1.isEmpty ||
                        !(Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1.isEmpty ||
                        !(Lower.trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter).1.isEmpty ||
                        !(Lower.padArm false true (smThnTrim.length - smElsTrim.length) smElsTrim).1.isEmpty
                      if elsRestSafe &&
                         smThnRest.length == smWith.length && smElsRest.length == smWith.length then
                        let tagsWith := mergeSlotTags smWith smThnRest tagsThnRest smElsRest tagsElsRest
                        match adoptDeclaredTags smParentTrimmed tagsWith results with
                        | none => none
                        | some (smPostIf, tagsPostIf) =>
                            some ⟨smPostIf, maskRef smPostIf tagsPostIf bn,
                                  (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                  intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                      else none
                  | _, _ => none
              | _, _ => none
      | _, _ => none

/-! ## Pure Multi-Op Builtin & MethodCall Static Helpers -/

/-- Decidable duplicate-free check on a list of names. -/
private def distinctNamesCF : List String → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && distinctNamesCF xs

/-- Static abstract step for the 8 multi-op pure math/byte builtins in `PureBuiltins`. -/
def checkPureBuiltinCF (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (bn func : String) (args : List String) : Option CFAbstract :=
  match func, args with
  | "len", [arg] =>
      match sm.depth? arg, lookupType Γ arg with
      | some d, some .tBytes =>
          if tags[d]? == some .ref then
            let c := Lower.operandConsume lastUses outerProtected arg [arg] idx
            let sm1 := (Lower.loadRefOperand sm arg [arg] idx lastUses outerProtected).2
            let t1 := bringToTopTags tags d .ref c
            let smP := sm1.popN 1
            let tP := t1.drop 1
            some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, .tInt) :: Γ, ΓP, localBindings⟩
          else none
      | _, _ => none
  | "safediv", [a, b] | "safemod", [a, b] | "divmod", [a, b] | "percentOf", [a, b] =>
      match sm.depth? a, lookupType Γ a, lookupType Γ b with
      | some da, some .tInt, some .tInt =>
          if tags[da]? == some .ref then
            let c1 := Lower.operandConsume lastUses outerProtected a [a, b] idx
            let sm1 := (Lower.loadRefOperand sm a [a, b] idx lastUses outerProtected).2
            let t1 := bringToTopTags tags da .ref c1
            match sm1.depth? b with
            | some db =>
                if t1[db]? == some .ref then
                  let c2 := Lower.operandConsume lastUses outerProtected b [a, b] idx
                  let sm2 := (Lower.loadRefOperand sm1 b [a, b] idx lastUses outerProtected).2
                  let t2 := bringToTopTags t1 db .ref c2
                  let smP := sm2.popN 2
                  let tP := t2.drop 2
                  some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, .tInt) :: Γ, ΓP, localBindings⟩
                else none
            | none => none
          else none
      | _, _, _ => none
  | "mulDiv", [a, b, c] =>
      match sm.depth? a, lookupType Γ a, lookupType Γ b, lookupType Γ c with
      | some da, some .tInt, some .tInt, some .tInt =>
          if tags[da]? == some .ref then
            let c1 := Lower.operandConsume lastUses outerProtected a [a, b, c] idx
            let sm1 := (Lower.loadRefOperand sm a [a, b, c] idx lastUses outerProtected).2
            let t1 := bringToTopTags tags da .ref c1
            match sm1.depth? b with
            | some db =>
                if t1[db]? == some .ref then
                  let c2 := Lower.operandConsume lastUses outerProtected b [a, b, c] idx
                  let sm2 := (Lower.loadRefOperand sm1 b [a, b, c] idx lastUses outerProtected).2
                  let t2 := bringToTopTags t1 db .ref c2
                  let smPostMul : StackMap := (sm2.popN 2).push "_mulDiv_intermediate"
                  let tPostMul : List SlotTag := .dead :: t2.drop 2
                  match smPostMul.depth? c with
                  | some dc =>
                      if tPostMul[dc]? == some .ref then
                        let c3 := Lower.operandConsume lastUses outerProtected c [a, b, c] idx
                        let sm3 := (Lower.loadRefOperand smPostMul c [a, b, c] idx lastUses outerProtected).2
                        let t3 := bringToTopTags tPostMul dc .ref c3
                        let smP := sm3.popN 2
                        let tP := t3.drop 2
                        some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, .tInt) :: Γ, ΓP, localBindings⟩
                      else none
                  | none => none
                else none
            | none => none
          else none
      | _, _, _, _ => none
  | "clamp", [val, lo, hi] =>
      match sm.depth? val, lookupType Γ val, lookupType Γ lo, lookupType Γ hi with
      | some dv, some .tInt, some .tInt, some .tInt =>
          if tags[dv]? == some .ref then
            let c1 := Lower.operandConsume lastUses outerProtected val [val, lo, hi] idx
            let sm1 := (Lower.loadRefOperand sm val [val, lo, hi] idx lastUses outerProtected).2
            let t1 := bringToTopTags tags dv .ref c1
            match sm1.depth? lo with
            | some dl =>
                if t1[dl]? == some .ref then
                  let c2 := Lower.operandConsume lastUses outerProtected lo [val, lo, hi] idx
                  let sm2 := (Lower.loadRefOperand sm1 lo [val, lo, hi] idx lastUses outerProtected).2
                  let t2 := bringToTopTags t1 dl .ref c2
                  let smPostMax : StackMap := (sm2.popN 2).push "_clamp_intermediate"
                  let tPostMax : List SlotTag := .dead :: t2.drop 2
                  match smPostMax.depth? hi with
                  | some dh =>
                      if tPostMax[dh]? == some .ref then
                        let c3 := Lower.operandConsume lastUses outerProtected hi [val, lo, hi] idx
                        let sm3 := (Lower.loadRefOperand smPostMax hi [val, lo, hi] idx lastUses outerProtected).2
                        let t3 := bringToTopTags tPostMax dh .ref c3
                        let smP := sm3.popN 2
                        let tP := t3.drop 2
                        some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, .tInt) :: Γ, ΓP, localBindings⟩
                      else none
                  | none => none
                else none
            | none => none
          else none
      | _, _, _, _ => none
  | "sign", [x] =>
      match sm.depth? x, lookupType Γ x with
      | some dx, some .tInt =>
          if tags[dx]? == some .ref then
            let c := !Lower.listContains outerProtected x && Lower.isLastUse lastUses x idx
            let sm1 := (Lower.loadRefLive sm x idx lastUses outerProtected).2
            let t1 := bringToTopTags tags dx .ref c
            let smP := sm1.popN 1
            let tP := t1.drop 1
            some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, .tInt) :: Γ, ΓP, localBindings⟩
          else none
      | _, _ => none
  | "split", [data, idxRef] =>
      match sm.depth? data, lookupType Γ data, lookupType Γ idxRef with
      | some da, some .tBytes, some .tInt =>
          if tags[da]? == some .ref then
            let c1 := Lower.operandConsume lastUses outerProtected data [data, idxRef] idx
            let sm1 := (Lower.loadRefOperand sm data [data, idxRef] idx lastUses outerProtected).2
            let t1 := bringToTopTags tags da .ref c1
            match sm1.depth? idxRef with
            | some db =>
                if t1[db]? == some .ref then
                  let c2 := Lower.operandConsume lastUses outerProtected idxRef [data, idxRef] idx
                  let sm2 := (Lower.loadRefOperand sm1 idxRef [data, idxRef] idx lastUses outerProtected).2
                  let t2 := bringToTopTags t1 db .ref c2
                  let smP := sm2.popN 2
                  let tP := t2.drop 2
                  some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, .tBytes) :: Γ, ΓP, localBindings⟩
                else none
            | none => none
          else none
      | _, _, _ => none
  | "__array_access", [data, idxRef] =>
      match sm.depth? data, lookupType Γ data, lookupType Γ idxRef with
      | some da, some .tBytes, some .tInt =>
          if tags[da]? == some .ref then
            let c1 := Lower.operandConsume lastUses outerProtected data [data, idxRef] idx
            let sm1 := (Lower.loadRefOperand sm data [data, idxRef] idx lastUses outerProtected).2
            let t1 := bringToTopTags tags da .ref c1
            match sm1.depth? idxRef with
            | some db =>
                if t1[db]? == some .ref then
                  let c2 := Lower.operandConsume lastUses outerProtected idxRef [data, idxRef] idx
                  let sm2 := (Lower.loadRefOperand sm1 idxRef [data, idxRef] idx lastUses outerProtected).2
                  let t2 := bringToTopTags t1 db .ref c2
                  let smP := sm2.popN 2
                  let tP := t2.drop 2
                  some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, .tInt) :: Γ, ΓP, localBindings⟩
                else none
            | none => none
          else none
      | _, _, _ => none
  | "substr", [data, startRef, lenRef] =>
      match sm.depth? data, lookupType Γ data, lookupType Γ startRef, lookupType Γ lenRef with
      | some da, some .tBytes, some .tInt, some .tInt =>
          if tags[da]? == some .ref then
            let c1 := Lower.operandConsume lastUses outerProtected data [data, startRef, lenRef] idx
            let sm1 := (Lower.loadRefOperand sm data [data, startRef, lenRef] idx lastUses outerProtected).2
            let t1 := bringToTopTags tags da .ref c1
            match sm1.depth? startRef with
            | some db =>
                if t1[db]? == some .ref then
                  let c2 := Lower.operandConsume lastUses outerProtected startRef [data, startRef, lenRef] idx
                  let sm2 := (Lower.loadRefOperand sm1 startRef [data, startRef, lenRef] idx lastUses outerProtected).2
                  let t2 := bringToTopTags t1 db .ref c2
                  let smAfterFirst : StackMap := (sm2.popN 2).push "_substr_right"
                  let tAfterFirst : List SlotTag := .dead :: t2.drop 2
                  match smAfterFirst.depth? lenRef with
                  | some dc =>
                      if tAfterFirst[dc]? == some .ref then
                        let c3 := Lower.operandConsume lastUses outerProtected lenRef [data, startRef, lenRef] idx
                        let sm3 := (Lower.loadRefOperand smAfterFirst lenRef [data, startRef, lenRef] idx lastUses outerProtected).2
                        let t3 := bringToTopTags tAfterFirst dc .ref c3
                        let smP := sm3.popN 2
                        let tP := t3.drop 2
                        some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, .tBytes) :: Γ, ΓP, localBindings⟩
                      else none
                  | none => none
                else none
            | none => none
          else none
      | _, _, _, _ => none
  | "reverseBytes", [x] =>
      match sm.depth? x, lookupType Γ x with
      | some dx, some .tBytes =>
          if tags[dx]? == some .ref then
            let c := !Lower.listContains outerProtected x && Lower.isLastUse lastUses x idx
            let sm1 := (Lower.loadRefLive sm x idx lastUses outerProtected).2
            let t1 := bringToTopTags tags dx .ref c
            let smP := sm1.popN 1
            let tP := t1.drop 1
            some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, .tBytes) :: Γ, ΓP, localBindings⟩
          else none
      | _, _ => none
  | _, _ => none

/-- Static argument-loading checker for `.methodCall` inlining: keeps newly pushed
callee parameters separated from the caller's outer frame `(smOuter, tagsOuter)`. -/
def checkMethodCallArgs (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    List String → List (String × ValType) →
    StackMap → StackMap → List SlotTag →
    Option (StackMap × StackMap × List SlotTag)
  | [], [], pushedSm, smOuter, tagsOuter => some (pushedSm, smOuter, tagsOuter)
  | a :: ar, (pName, pTy) :: pr, pushedSm, smOuter, tagsOuter =>
      let smCur := pushedSm ++ smOuter
      let tagsCur := List.replicate pushedSm.length .dead ++ tagsOuter
      match smCur.depth? a, lookupType Γ a with
      | some d, some ta =>
          if ta == pTy && tagsCur[d]? == some .ref then
            let c := Lower.operandConsume lastUses outerProtected a allArgs idx
            let smOuter' := if c then smOuter.eraseIdx (d - pushedSm.length) else smOuter
            let tagsOuter' := if c then tagsOuter.eraseIdx (d - pushedSm.length) else tagsOuter
            checkMethodCallArgs idx lastUses outerProtected allArgs Γ ar pr
              (some pName :: pushedSm) smOuter' tagsOuter'
          else none
      | _, _ => none
  | _, _, _, _, _ => none

private theorem checkMethodCallArgs_length (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    ∀ (xs : List String) (ys : List (String × ValType))
      (p s : StackMap) (t : List SlotTag) (p' s' : StackMap) (t' : List SlotTag),
      checkMethodCallArgs idx lastUses outerProtected allArgs Γ xs ys p s t = some (p', s', t') →
      xs.length = ys.length
  | [], [], _, _, _, _, _, _, _ => rfl
  | [], _ :: _, _, _, _, _, _, _, h => by simp [checkMethodCallArgs] at h
  | _ :: _, [], _, _, _, _, _, _, h => by simp [checkMethodCallArgs] at h
  | a :: ar, (pn, pt) :: yr, p, s, t, p', s', t', h => by
      unfold checkMethodCallArgs at h
      cases hd : (p ++ s).depth? a with
      | none => simp [hd] at h
      | some d =>
          cases ht : lookupType Γ a with
          | none => simp [hd, ht] at h
          | some ta =>
              simp only [hd, ht] at h
              split at h
              · simp [checkMethodCallArgs_length idx lastUses outerProtected allArgs Γ ar yr _ _ _ p' s' t' h]
              · cases h

/-- Lockstep tag tracker for `Lower.dropRebindPredecessorsGo` (F-0130). -/
def dropRebindPredecessorsGoTags (name : String) (held : Nat) :
    Nat → StackMap → List SlotTag → List SlotTag
  | 0, _, tags => tags
  | fuel + 1, sm, tags =>
      if sm.countName name ≤ held then tags
      else
        match sm with
        | some top :: rest =>
            if top == name then
              match Lower.StackMap.depth? rest name with
              | some d' =>
                  dropRebindPredecessorsGoTags name held fuel (sm.removeAtDepth (d' + 1)) (tags.eraseIdx (d' + 1))
              | none => tags
            else tags
        | _ => tags

/-- Lockstep tag tracker for `Lower.dropRebindPredecessors` (F-0130). -/
def dropRebindPredecessorsTags (declaredArm : Option Lower.DeclaredArm) (name : String)
    (sm : StackMap) (tags : List SlotTag) : List SlotTag :=
  match declaredArm with
  | none => tags
  | some arm =>
      if Lower.listContains arm.results name then tags
      else
        let held := arm.parentSm.countName name
        if held == 0 then tags
        else
          match sm with
          | some top :: _ =>
              if top == name then dropRebindPredecessorsGoTags name held sm.length sm tags
              else tags
          | _ => tags

mutual

/-- Mutual static checker for control-flow ANF values (Phase A: straight-line + `.loop`). -/
def checkValueCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType)) (bn : String) (v : ANFValue)
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none) : Option CFAbstract :=
  if paramNames.contains bn then none
  else
  match v with
  | .loadParam n =>
      match sm.depth? n with
      | some d =>
          let consume := !Lower.listContains outerProtected n && Lower.isLastUse lastUses n idx
          let sm1 := (Lower.loadRefLiveParam sm n idx lastUses outerProtected).2
          let sm2 := match sm1 with | _ :: rest => some bn :: rest | [] => [some bn]
          match tags[d]? with
          | some .param =>
              match lookupType ΓP n with
              | some t =>
                  let t1 := bringToTopTags tags d .param consume
                  let t2 := match t1, sm1 with
                            | _ :: tRest, _ :: smRest => .ref :: maskRef smRest tRest bn
                            | _, _ => [.ref]
                  some ⟨sm2, t2, (bn, t) :: Γ, ΓP, localBindings⟩
              | none => none
          | some .ref =>
              if paramNames.contains n then
                match lookupType Γ n with
                | some t =>
                    let t1 := bringToTopTags tags d .ref consume
                    let t2 := match t1, sm1 with
                              | _ :: tRest, _ :: smRest => .ref :: maskRef smRest tRest bn
                              | _, _ => [.ref]
                    some ⟨sm2, t2, (bn, t) :: Γ, ΓP, localBindings⟩
                | none => none
              else none
          | _ => none
      | none => none
  | .loadProp n =>
      match sm.depth? n with
      | some _ => none
      | none =>
          match props.find? (·.name = n) with
          | none => none
          | some prop =>
              match prop.initialValue with
              | some iv =>
                  match constVal? iv, constValType? iv with
                  | some _, some t =>
                      some ⟨sm.push bn, .ref :: maskRef sm tags bn, (bn, t) :: Γ, ΓP, localBindings⟩
                  | _, _ => none
              | none =>
                  some ⟨sm.push bn, .ref :: maskRef sm tags bn, (bn, .tInt) :: Γ, ΓP, localBindings⟩
  | .loadConst (.int _) =>
      some ⟨sm.push bn, .ref :: maskRef sm tags bn, (bn, .tInt) :: Γ, ΓP, localBindings⟩
  | .loadConst (.bool _) =>
      some ⟨sm.push bn, .ref :: maskRef sm tags bn, (bn, .tBool) :: Γ, ΓP, localBindings⟩
  | .loadConst (.bytes _) =>
      some ⟨sm.push bn, .ref :: maskRef sm tags bn, (bn, .tBytes) :: Γ, ΓP, localBindings⟩
  | .loadConst .thisRef =>
      if (lookupType Γ bn).isSome then none
      else some ⟨sm.push bn, .dead :: maskRef sm tags bn, Γ, ΓP, localBindings⟩
  | .loadConst (.refAlias n) =>
      match sm.depth? n, lookupType Γ n with
      | some d, some t =>
          if tags[d]? == some .ref then
            let consume := Lower.listContains localBindings n
              && !Lower.listContains outerProtected n
              && Lower.isLastUse lastUses n idx
            let sm1 := (Lower.bringToTop sm n consume).2
            let t1 := bringToTopTags tags d .ref consume
            let sm2 := match sm1 with | _ :: rest => some bn :: rest | [] => [some bn]
            let t2 := match t1, sm1 with
                      | _ :: tRest, _ :: smRest => .ref :: maskRef smRest tRest bn
                      | _, _ => [.ref]
            some ⟨sm2, t2, (bn, t) :: Γ, ΓP, localBindings⟩
          else none
      | _, _ => none
  | .binOp op l r rt =>
      match sm.depth? l, lookupType Γ l, lookupType Γ r with
      | some dl, some tl, some tr =>
          if tags[dl]? == some .ref then
            match binOpResultType? op tl tr rt with
            | none => none
            | some tres =>
                let c1 := Lower.operandConsume lastUses outerProtected l [l, r] idx
                let sm1 := (Lower.loadRefOperand sm l [l, r] idx lastUses outerProtected).2
                let t1 := bringToTopTags tags dl .ref c1
                match sm1.depth? r with
                | some dr =>
                    if t1[dr]? == some .ref then
                      let c2 := Lower.operandConsume lastUses outerProtected r [l, r] idx
                      let sm2 := (Lower.loadRefOperand sm1 r [l, r] idx lastUses outerProtected).2
                      let t2 := bringToTopTags t1 dr .ref c2
                      let smP := sm2.popN 2
                      let tP := t2.drop 2
                      some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, tres) :: Γ, ΓP, localBindings⟩
                    else none
                | none => none
          else none
      | _, _, _ => none
  | .unaryOp op operand _ =>
      match sm.depth? operand, lookupType Γ operand with
      | some d, some to =>
          if tags[d]? == some .ref then
            match unaryOpResultType? op to with
            | none => none
            | some tres =>
                let c := !Lower.listContains outerProtected operand && Lower.isLastUse lastUses operand idx
                let sm1 := (Lower.loadRefLive sm operand idx lastUses outerProtected).2
                let t1 := bringToTopTags tags d .ref c
                let smP := sm1.popN 1
                let tP := t1.drop 1
                some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, tres) :: Γ, ΓP, localBindings⟩
          else none
      | _, _ => none
  | .assert ref =>
      match sm.depth? ref, lookupType Γ ref with
      | some d, some .tBool =>
          if tags[d]? == some .ref then
            let c := !Lower.listContains outerProtected ref && Lower.isLastUse lastUses ref idx
            let sm1 := (Lower.loadRefLive sm ref idx lastUses outerProtected).2
            let t1 := bringToTopTags tags d .ref c
            let smP := sm1.popN 1
            let tP := t1.drop 1
            some ⟨smP, maskRef smP tP bn, (bn, .tBool) :: Γ, ΓP, localBindings⟩
          else none
      | _, _ => none
  | .call func args =>
      match simpleBuiltinSig? func with
      | some (argTys, retTy) =>
          match checkArgsLiveTags idx lastUses outerProtected args Γ args argTys sm tags with
          | none => none
          | some (sm1, t1) =>
              let smP := sm1.popN args.length
              let tP := t1.drop args.length
              some ⟨smP.push bn, .ref :: maskRef smP tP bn, (bn, retTy) :: Γ, ΓP, localBindings⟩
      | none =>
          checkPureBuiltinCF idx lastUses outerProtected localBindings sm tags Γ ΓP bn func args
  | .methodCall obj method args =>
      match budget with
      | 0 => none
      | budget' + 1 =>
          match Lower.lookupMethod progMethods method with
          | none => none
          | some m =>
              if m.isPublic then none
              else if args.length > m.params.length then none
              else if !distinctNamesCF (m.params.map (·.name)) then none
              else
                match initialParamTypes? m.params, m.body.reverse with
                | some ΓCallee, (.mk lastName _ _) :: _ =>
                    let (smPostObj, tagsPostObj) :=
                      match sm.depth? obj with
                      | some dObj => ((Lower.bringToTop sm obj true).2.popN 1, tags.eraseIdx dObj)
                      | none => (sm, tags)
                    let ΓCalleePlaceholder := ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))
                    match checkMethodCallArgs idx lastUses outerProtected args Γ args ΓCalleePlaceholder [] smPostObj tagsPostObj with
                    | none => none
                    | some (_, smOuter, tagsOuter) =>
                        let pushedSm : StackMap := (ΓCallee.map (fun q => some q.1)).reverse
                        let smArgs := pushedSm ++ smOuter
                        let (smHidden, hiddenNames, hideSuffix) :=
                          Lower.hideCallerSlots progMethods props m args.length smArgs
                        let smOuterHidden := smHidden.drop pushedSm.length
                        let tagsArgs := List.replicate pushedSm.length .ref ++ List.replicate smOuterHidden.length .dead
                        let helperReads := Lower.helperOuterReads progMethods props m
                        let helperProt :=
                          helperReads.filter fun n =>
                            match Lower.lastUsesLookup lastUses n with
                            | some lu => lu > idx && (smHidden.depth? n).isSome
                            | none    => false
                        let bodyOuterProtected :=
                          if helperProt.isEmpty then outerProtected
                          else outerProtected ++ helperProt
                        let innerLocalBindings := m.body.map (·.name)
                        let bodyLastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                        let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                        let bodyRawSlots := rawSlots ++ Lower.collectRawSlots m.body
                        let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                        let calleeParamNames := m.params.map (·.name)
                        match checkBindingsCF progMethods props calleeParamNames budget' 0
                                bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts
                                bodyRawSlots insideBranch bodyArrayElems smHidden tagsArgs ΓCallee ΓCallee m.body
                                true none false with
                        | none => none
                        | some stCallee =>
                            let bodyOps := (Lower.lowerBindingsP progMethods props budget' 0
                              bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts smHidden m.body
                              bodyRawSlots insideBranch bodyArrayElems [] true none false).1
                            match opsDepthSafe bodyOps pushedSm.length with
                            | some h' =>
                                if stCallee.sm.drop h' == smOuterHidden then
                                  let ΓOut :=
                                    match lookupType stCallee.Γ lastName with
                                    | some retTy => (bn, retTy) :: Γ
                                    | none => Γ.filter (fun p => p.1 != bn)
                                  let resultOnTop : Bool :=
                                    match stCallee.sm with
                                    | some topName :: _ => topName == lastName
                                    | _ => false
                                  let smRes := Lower.renameHelperResidue m.name hiddenNames resultOnTop stCallee.sm
                                  let smBound : StackMap :=
                                    if resultOnTop then
                                      match smRes with
                                      | _ :: rest => some bn :: rest
                                      | [] => []
                                    else smRes
                                  let smFinal : StackMap := Lower.unhideCallerSlots hideSuffix smBound
                                  if smFinal.drop h' == smOuter then
                                    if resultOnTop then
                                      if h' ≥ 1 && stCallee.tags[0]? == some .ref && !(bn.endsWith hideSuffix) then
                                        some ⟨smFinal,
                                              .ref :: List.replicate (h' - 1) .dead ++ maskRef smOuter tagsOuter bn,
                                              ΓOut, ΓP, innerLocalBindings⟩
                                      else none
                                    else
                                      some ⟨smFinal,
                                            List.replicate h' .dead ++ maskRef smOuter tagsOuter bn,
                                            ΓOut, ΓP, innerLocalBindings⟩
                                  else none
                                else none
                            | none => none
                | _, _ => none
  | .loop count body iterVar start step =>
      if paramNames.contains iterVar then none
      else if Lower.bindingsHaveGetStateScript body then none
      else
        let baseOuterRefs := Lower.bodyOuterRefs body iterVar
        let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods props body iterVar
        let outerRefs :=
          match helperOuterRefs with
          | [] => baseOuterRefs
          | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
        let naturalLU := Lower.extendLastUsesForHelpers progMethods props body (Lower.computeLastUses body)
        let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
        let usedAfterLoop := outerRefs.filter fun r =>
          Lower.listContains outerProtected r ||
          match Lower.lastUsesLookup lastUses r with
          | some idx' => decide (idx' > idx)
          | none     => false
        let finalLU :=
          match usedAfterLoop with
          | [] => naturalLU
          | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
        let loopLocal := localBindings ++ body.map (fun b => b.name)
        match checkLoopItersCF progMethods props paramNames budget finalLU nonFinalLU
                loopLocal constInts rawSlots insideBranch arrayElems
                body iterVar count sm tags Γ ΓP count start step inInlinedHelper declaredArm with
        | none => none
        | some st =>
            some ⟨st.sm, maskRef st.sm st.tags bn, (bn, .tBool) :: st.Γ, st.ΓP, localBindings⟩
  | .ifVal cond thn els results =>
      match sm.depth? cond, lookupType Γ cond with
      | some dCond, some .tBool =>
          if tags[dCond]? == some .ref then
            let consumeCond := !Lower.listContains outerProtected cond && Lower.isLastUse lastUses cond idx
            let sm1 := (Lower.loadRefLive sm cond idx lastUses outerProtected).2
            let tags1 := bringToTopTags tags dCond .ref consumeCond
            let smBranch := sm1.popN 1
            let tagsBranch := tags1.drop 1
            let innerProtected :=
              match results with
              | [] => Lower.computeBranchProtected smBranch lastUses idx outerProtected
              | _ :: _ =>
                  Lower.computeBranchProtected smBranch lastUses idx outerProtected
                    ++ results.filter (fun n => (smBranch.depth? n).isSome)
            let thnLastUses := Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn)
            let elsLastUses := Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els)
            let thnLocal := thn.map (fun b => b.name)
            let elsLocal := els.map (fun b => b.name)
            let preIfNames := smBranch.names
            let armDeclared := mkArmDeclared inInlinedHelper smBranch results declaredArm
            match checkBindingsCF progMethods props paramNames budget 0 thnLastUses innerProtected
                    thnLocal constInts rawSlots true arrayElems smBranch tagsBranch Γ ΓP thn
                    inInlinedHelper armDeclared false,
                  checkBindingsCF progMethods props paramNames budget 0 elsLastUses innerProtected
                    elsLocal constInts rawSlots true arrayElems smBranch tagsBranch Γ ΓP els
                    inInlinedHelper armDeclared false with
            | some stThnBody, some stElsBody =>
                match removeConsumedTagsGo stThnBody.sm stThnBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stThnBody.sm),
                      removeConsumedTagsGo stElsBody.sm stElsBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stElsBody.sm) with
                | some (smThn, tagsThn), some (smEls, tagsEls) =>
                    let stThn : CFAbstract := { stThnBody with sm := smThn, tags := tagsThn }
                    let stEls : CFAbstract := { stElsBody with sm := smEls, tags := tagsEls }
                    checkIfValPost smBranch tagsBranch Γ ΓP localBindings bn thn els results stThn stEls props innerProtected
                | _, _ => none
            | _, _ => none
          else none
      | _, _ => none
  | _ => none
termination_by (budget, sizeOf v, 0)

/-- Mutual static checker for `lowerLoopItersP`. -/
def checkLoopItersCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat)
    (naturalLU nonFinalLU : List (String × Nat))
    (loopLocal : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (body : List ANFBinding) (iterVar : String) (count : Nat)
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (n : Nat) (start step : Int)
    (inInlinedHelper : Bool := false)
    (declaredArm : Option Lower.DeclaredArm := none) : Option CFAbstract :=
  match n with
  | 0 => some ⟨sm, tags, Γ, ΓP, loopLocal⟩
  | remaining + 1 =>
      let lu := if remaining == 0 then naturalLU else nonFinalLU
      let shadowed := sm.countName iterVar
      let smInner := sm.push iterVar
      let tagsInner := .param :: maskParam sm tags iterVar
      let ΓInner := Γ.filter (fun p => p.1 != iterVar)
      let ΓPInner := (iterVar, .tInt) :: ΓP
      match checkBindingsCF progMethods props paramNames budget 0 lu [] loopLocal
              constInts rawSlots insideBranch arrayElems smInner tagsInner ΓInner ΓPInner body
              inInlinedHelper declaredArm true with
      | none => none
      | some stBody =>
          let ownSlotLeft : Bool :=
            if inInlinedHelper then decide (stBody.sm.countName iterVar > shadowed)
            else (stBody.sm.depth? iterVar).isSome
          let (smIter, tagsIter) :=
            if ownSlotLeft then
              match stBody.sm.depth? iterVar with
              | some d => (stBody.sm.removeAtDepth d, stBody.tags.eraseIdx d)
              | none   => (stBody.sm, stBody.tags)
            else (stBody.sm, stBody.tags)
          let tagsStripped := maskParam smIter tagsIter iterVar
          let ΓStripped := stBody.Γ.filter (fun p => p.1 != iterVar)
          let ΓPStripped := stBody.ΓP.filter (fun p => p.1 != iterVar)
          checkLoopItersCF progMethods props paramNames budget naturalLU nonFinalLU
            loopLocal constInts rawSlots insideBranch arrayElems
            body iterVar count smIter tagsStripped ΓStripped ΓPStripped remaining start step
            inInlinedHelper declaredArm
termination_by (budget, sizeOf body, n)

/-- Mutual static checker for `lowerBindingsP`. -/
def checkBindingsCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (bs : List ANFBinding)
    (inInlinedHelper : Bool := false)
    (declaredArm : Option Lower.DeclaredArm := none)
    (dropRebinds : Bool := false) : Option CFAbstract :=
  match bs with
  | [] => some ⟨sm, tags, Γ, ΓP, localBindings⟩
  | (.mk bn v _) :: rest =>
      match checkValueCF progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v
              inInlinedHelper declaredArm with
      | none => none
      | some st1 =>
          if dropRebinds then
            let smPost := (Lower.dropRebindPredecessors declaredArm bn st1.sm).2
            let tagsPost := dropRebindPredecessorsTags declaredArm bn st1.sm st1.tags
            checkBindingsCF progMethods props paramNames budget (idx + 1) lastUses
              outerProtected st1.lb constInts rawSlots insideBranch arrayElems
              smPost tagsPost st1.Γ st1.ΓP rest inInlinedHelper declaredArm true
          else
            checkBindingsCF progMethods props paramNames budget (idx + 1) lastUses
              outerProtected st1.lb constInts rawSlots insideBranch arrayElems
              st1.sm st1.tags st1.Γ st1.ΓP rest inInlinedHelper declaredArm false
termination_by (budget, sizeOf bs, 0)

end

/-! ## Soundness of `checkValueCF` / `checkLoopItersCF` / `checkBindingsCF` -/

/-- Outcome relation for compositional control-flow simulation:
either both ANF and Stack succeed in lockstep preserving all invariants,
or both terminate with `.error`. -/
def SimOutcomeCF (props : List ANFProperty) (paramNames : List String)
    (st : CFAbstract) (stk0 : StackState)
    (anfRes : EvalResult ANF.Eval.State) (stkRes : EvalResult StackState) : Prop :=
  (∃ anf' stk',
    anfRes = .ok anf' ∧
    stkRes = .ok stk' ∧
    StackInvLive st.sm st.tags anf' stk' ∧
    TypedEnv st.Γ anf' ∧
    TypedParams st.ΓP anf' ∧
    PropsMatch props anf' ∧
    ParamsBound paramNames anf' ∧
    stk'.altstack = stk0.altstack ∧
    stk'.props = stk0.props ∧
    stk'.outputs = stk0.outputs ∧
    stk'.preimage = stk0.preimage) ∨
  (∃ e1 e2, anfRes = .error e1 ∧ stkRes = .error e2)

private theorem dropRebindPredecessorsGo_sim (name : String) (held : Nat) :
    ∀ (fuel : Nat) (sm : StackMap) (tags : List SlotTag)
      (anf : ANF.Eval.State) (stk : StackState),
      StackInvLive sm tags anf stk →
      let res := Lower.dropRebindPredecessorsGo name held fuel sm
      ∃ stk',
        runOps res.1 stk = .ok stk' ∧
        stk'.altstack = stk.altstack ∧
        stk'.props = stk.props ∧
        stk'.outputs = stk.outputs ∧
        stk'.preimage = stk.preimage ∧
        StackInvLive res.2 (dropRebindPredecessorsGoTags name held fuel sm tags) anf stk'
  | 0, sm, tags, anf, stk, hInv =>
      ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
  | fuel + 1, sm, tags, anf, stk, hInv => by
      dsimp only
      unfold Lower.dropRebindPredecessorsGo dropRebindPredecessorsGoTags
      by_cases hLe : sm.countName name ≤ held
      · simp only [hLe, ↓reduceIte]
        exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
      · simp only [hLe, ↓reduceIte]
        cases sm with
        | nil => exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
        | cons s0 rest =>
            cases s0 with
            | none => exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
            | some top =>
                by_cases hTop : (top == name) = true
                · simp only [hTop, ↓reduceIte]
                  cases hd : Lower.StackMap.depth? rest name with
                  | none => exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
                  | some d' =>
                      have hLtRest : d' < rest.length := (depth?_some_getElem? hd).1
                      have hLt : d' + 1 < (some top :: rest).length := by simp; omega
                      have ⟨hRun1, hInv1⟩ := runOps_dropSlotAtDepth hInv hLt
                      have ⟨stk2, hRun2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                        dropRebindPredecessorsGo_sim name held fuel
                          (Lower.StackMap.removeAtDepth (some top :: rest) (d' + 1)) (tags.eraseIdx (d' + 1))
                          anf { stk with stack := stk.stack.eraseIdx (d' + 1) } hInv1
                      refine ⟨stk2, ?_, hAlt2, hPr2, hOut2, hPre2, hInv2⟩
                      rw [Stack.Eval.runOps_append]
                      have hR1 : runOps (Lower.dropSlotAtDepth (some top :: rest) (d' + 1)).1 stk =
                          .ok { stk with stack := stk.stack.eraseIdx (d' + 1) } := hRun1
                      rw [hR1]; exact hRun2
                · simp only [hTop, Bool.false_eq_true, ↓reduceIte]
                  exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩

private theorem dropRebindPredecessors_sim (declaredArm : Option Lower.DeclaredArm)
    (name : String) (sm : StackMap) (tags : List SlotTag)
    (anf : ANF.Eval.State) (stk : StackState)
    (hInv : StackInvLive sm tags anf stk) :
    let res := Lower.dropRebindPredecessors declaredArm name sm
    ∃ stk',
      runOps res.1 stk = .ok stk' ∧
      stk'.altstack = stk.altstack ∧
      stk'.props = stk.props ∧
      stk'.outputs = stk.outputs ∧
      stk'.preimage = stk.preimage ∧
      StackInvLive res.2 (dropRebindPredecessorsTags declaredArm name sm tags) anf stk' := by
  unfold Lower.dropRebindPredecessors dropRebindPredecessorsTags
  cases declaredArm with
  | none => exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
  | some arm =>
      dsimp only
      by_cases hRes : Lower.listContains arm.results name = true
      · simp only [hRes, ↓reduceIte]
        exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
      · simp only [hRes, Bool.false_eq_true, ↓reduceIte]
        by_cases hHeld : (arm.parentSm.countName name == 0) = true
        · simp only [hHeld, ↓reduceIte]
          exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
        · simp only [hHeld, Bool.false_eq_true, ↓reduceIte]
          cases sm with
          | nil => exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
          | cons s0 rest =>
              cases s0 with
              | none => exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩
              | some top =>
                  by_cases hTop : (top == name) = true
                  · simp only [hTop, ↓reduceIte]
                    exact dropRebindPredecessorsGo_sim name (arm.parentSm.countName name)
                      (some top :: rest).length (some top :: rest) tags anf stk hInv
                  · simp only [hTop, Bool.false_eq_true, ↓reduceIte]
                    exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, hInv⟩

private theorem iterVarCleanup_sim (smBody : StackMap) (tagsBody : List SlotTag)
    (iterVar : String) (inInlinedHelper : Bool) (shadowed : Nat)
    (anfBody : ANF.Eval.State) (stkBody : StackState)
    (hInv : StackInvLive smBody tagsBody anfBody stkBody) :
    let cl := Lower.iterVarCleanup smBody iterVar inInlinedHelper shadowed
    let ownSlotLeft := if inInlinedHelper then decide (smBody.countName iterVar > shadowed) else (smBody.depth? iterVar).isSome
    let tagsIter := if ownSlotLeft then match smBody.depth? iterVar with | some d => tagsBody.eraseIdx d | none => tagsBody else tagsBody
    ∃ stkIter,
      runOps cl.1 stkBody = .ok stkIter ∧
      stkIter.altstack = stkBody.altstack ∧
      stkIter.props = stkBody.props ∧
      stkIter.outputs = stkBody.outputs ∧
      stkIter.preimage = stkBody.preimage ∧
      StackInvLive cl.2 tagsIter anfBody stkIter := by
  unfold Lower.iterVarCleanup
  dsimp only
  by_cases hOwn : (if inInlinedHelper then decide (smBody.countName iterVar > shadowed) else (smBody.depth? iterVar).isSome) = true
  · simp only [hOwn, ↓reduceIte]
    cases hd : smBody.depth? iterVar with
    | none =>
        exact ⟨stkBody, Stack.Eval.runOps_nil stkBody, rfl, rfl, rfl, rfl, hInv⟩
    | some d =>
        have hLt : d < smBody.length := (depth?_some_getElem? hd).1
        have ⟨hRun, hInv'⟩ := runOps_dropSlotAtDepth hInv hLt
        exact ⟨{ stkBody with stack := stkBody.stack.eraseIdx d }, hRun, rfl, rfl, rfl, rfl, hInv'⟩
  · simp only [hOwn, Bool.false_eq_true, ↓reduceIte]
    exact ⟨stkBody, Stack.Eval.runOps_nil stkBody, rfl, rfl, rfl, rfl, hInv⟩

private theorem stackInvLive_popN_push {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StackInvLive sm tags anf stk) (k : Nat) (bn : String) (v : Value) :
    StackInvLive ((sm.popN k).push bn) (.ref :: maskRef (sm.popN k) (tags.drop k) bn)
      (anf.addBinding bn v) ({ stk with stack := stk.stack.drop k }.push v) :=
  stackInvLive_addBinding_push (stackInvLive_popN hInv k) bn v

theorem lowerIfValPost_sm_eq (condOps : List StackOp) (smBranch : StackMap)
    (tagsBranch : List SlotTag) (Γ ΓP : List (String × ValType))
    (thnOps : List StackOp) (smThn : StackMap)
    (elsOps : List StackOp) (smEls : StackMap)
    (localBindings : List String) (bn : String)
    (thn els : List ANFBinding) (results : List String)
    (stThn stEls stOut : CFAbstract)
    (props : List ANFProperty := []) (innerProtected : List String := [])
    (hSmThn : smThn = stThn.sm) (hSmEls : smEls = stEls.sm)
    (hChk : checkIfValPost smBranch tagsBranch Γ ΓP localBindings bn thn els results stThn stEls props innerProtected = some stOut) :
    let res := lowerIfValPost condOps smBranch thnOps smThn elsOps smEls localBindings bn thn els results props innerProtected
    res.2.1 = stOut.sm ∧ res.2.2 = stOut.lb := by
  subst hSmThn; subst hSmEls
  unfold checkIfValPost at hChk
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
              cases hTag : tagsBranch[d]? with
              | none => simp [hDep, hTag] at hChk
              | some tagD =>
                  simp only [hDep, hTag] at hChk
                  by_cases hC : (d' == d && tagD != .dead && stThn.sm.length == smBranch.length + 1) = true
                  · simp only [hC, ↓reduceIte, Option.some.injEq] at hChk
                    subst hChk; exact ⟨rfl, rfl⟩
                  · simp [hC] at hChk
  | none =>
      simp only [hSr] at hChk ⊢
      let dropsForEls := Lower.consumedNamesMulti smBranch stEls.sm stThn.sm
      let dropsForThn := Lower.consumedNamesMulti smBranch stThn.sm stEls.sm
      let inhOrder := Lower.parentOrder smBranch (Lower.removeConsumedAtDepths stThn.sm dropsForThn).2
      cases hElsRm : reconcileAndAlignArmTags smBranch inhOrder stEls.sm stEls.tags dropsForEls with
      | none => simp only [dropsForEls, dropsForThn, inhOrder, hElsRm] at hChk; cases hChk
      | some pEls =>
          rcases pEls with ⟨smElsAfter, tagsElsAfter⟩
          cases hThnRm : reconcileAndAlignArmTags smBranch inhOrder stThn.sm stThn.tags dropsForThn with
          | none => simp only [dropsForEls, dropsForThn, inhOrder, hElsRm, hThnRm] at hChk; cases hChk
          | some pThn =>
              rcases pThn with ⟨smThnAfter, tagsThnAfter⟩
              simp only [dropsForEls, dropsForThn, inhOrder, hElsRm, hThnRm] at hChk
              have hElsRmEq : (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2 = smElsAfter :=
                reconcileAndAlignArm_snd_eq hElsRm
              have hThnRmEq : (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2 = smThnAfter :=
                reconcileAndAlignArm_snd_eq hThnRm
              cases results with
              | nil =>
                  cases els with
                  | nil =>
                      dsimp only at hChk ⊢
                      have hPadsEq : (([] : List String).isEmpty && !thn.isEmpty && !([] : List ANFBinding).isEmpty) = false := by
                        simp
                      let inhModel := Lower.inheritedModel smBranch smThnAfter
                      let pEP := padArmTags false (smElsAfter == inhModel)
                        (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      let pTP := padArmTags false (smThnAfter == inhModel)
                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      let smThnPad := pTP.1
                      let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnPad)
                      have hThnPadEq :=
                        padArm_snd_eq false (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                          (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      rw [hPadsEq, hElsRmEq, hThnRmEq, hThnPadEq]
                      cases hMulti : Lower.ifWithoutElseMultiResults smParentReconciled smThnAfter with
                      | some k =>
                          dsimp only [smParentReconciled, smThnPad, pTP, inhModel] at hMulti
                          rw [hMulti] at hChk
                          dsimp only at hChk ⊢
                          let pEC := ifWithoutElseCopyPadTags smThnAfter
                            (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                          let armNames := Lower.armResultNames smThnAfter bn k
                          let smWith := armNames.foldl StackMap.push smParentReconciled
                          change (if smThnPad.length == smWith.length && pEC.1.length == smWith.length then
                            match adoptDeclaredTags smParentReconciled
                              (mergeSlotTags smWith smThnPad pTP.2 pEC.1 pEC.2) armNames with
                            | none => none
                            | some (smPostIf, tagsPostIf) =>
                                some ⟨smPostIf, maskRef smPostIf tagsPostIf bn,
                                      (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                      intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                            else none) = some stOut at hChk
                          by_cases hLenOk : (smThnPad.length == smWith.length && pEC.1.length == smWith.length) = true
                          · simp only [hLenOk, ↓reduceIte] at hChk
                            cases hAd : adoptDeclaredTags smParentReconciled
                                (mergeSlotTags smWith smThnPad pTP.2 pEC.1 pEC.2) armNames with
                            | none => simp [hAd] at hChk
                            | some pAd =>
                                rcases pAd with ⟨smPostIf, tagsPostIf⟩
                                simp only [hAd, Option.some.injEq] at hChk
                                subst hChk
                                exact ⟨adoptDeclaredResults_snd_eq hAd, rfl⟩
                          · simp [hLenOk] at hChk
                      | none =>
                          dsimp only [smParentReconciled, smThnPad, pTP, inhModel] at hMulti
                          rw [hMulti] at hChk
                          dsimp only at hChk ⊢
                          cases hCopy : Lower.ifWithoutElseCopy bn smParentReconciled smThnAfter smElsAfter with
                          | some tri =>
                              rcases tri with ⟨vd, staleD, nm⟩
                              dsimp only [smParentReconciled, smThnPad, pTP, inhModel] at hCopy
                              rw [hCopy] at hChk
                              dsimp only at hChk ⊢
                              cases hDep : smElsAfter.depth? nm with
                              | none => rw [hDep] at hChk; cases hChk
                              | some vd' =>
                                  rw [hDep] at hChk; dsimp only at hChk
                                  by_cases hC : (vd' == vd && decide (staleD < (smParentReconciled.push nm).length) &&
                                      smThnPad.length == (smParentReconciled.push nm).length &&
                                      smElsAfter.length + 1 == (smParentReconciled.push nm).length) = true
                                  · change (if (vd' == vd && decide (staleD < (smParentReconciled.push nm).length) &&
                                        smThnPad.length == (smParentReconciled.push nm).length &&
                                        smElsAfter.length + 1 == (smParentReconciled.push nm).length) = true
                                      then some _ else none) = some stOut at hChk
                                    rw [if_pos hC] at hChk
                                    simp only [Option.some.injEq] at hChk
                                    subst hChk
                                    exact ⟨rfl, rfl⟩
                                  · change (if (vd' == vd && decide (staleD < (smParentReconciled.push nm).length) &&
                                        smThnPad.length == (smParentReconciled.push nm).length &&
                                        smElsAfter.length + 1 == (smParentReconciled.push nm).length) = true
                                      then some _ else none) = some stOut at hChk
                                    rw [if_neg hC] at hChk; cases hChk
                          | none =>
                              dsimp only [smParentReconciled, smThnPad, pTP, inhModel] at hCopy
                              rw [hCopy] at hChk
                              dsimp only at hChk ⊢
                              change (if (!(decide (smThnPad.length > smParentReconciled.length)) &&
                                  smThnPad.length == smParentReconciled.length &&
                                  pEP.1.length == smParentReconciled.length) = true
                                then some _
                                else if (smThnPad.length == smParentReconciled.length + 1 &&
                                         pEP.1.length == smParentReconciled.length + 1 &&
                                         !Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad pEP.1) = true then
                                  match smThnPad, pEP.1, pTP.2, pEP.2 with
                                  | _ :: smTailT, _ :: smTailE, _ :: tTailT, _ :: tTailE =>
                                      let tagsTail := mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE
                                      some ⟨smParentReconciled.push bn,
                                            .dead :: maskRef smParentReconciled tagsTail bn,
                                            (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                            intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                                  | _, _, _, _ => none
                                else none) = some stOut at hChk
                              by_cases hC : (!(decide (smThnPad.length > smParentReconciled.length)) &&
                                  smThnPad.length == smParentReconciled.length &&
                                  pEP.1.length == smParentReconciled.length) = true
                              · rw [if_pos hC] at hChk
                                simp only [Option.some.injEq] at hChk
                                subst hChk
                                have hNotGt : ¬(smThnPad.length > smParentReconciled.length) := by
                                  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not] at hC
                                  exact hC.1.1
                                have hNotGt' : ¬((padArmTags false (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                                    (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).1.length >
                                    (Lower.removeNames smBranch (Lower.lostNamesMulti smBranch
                                      (padArmTags false (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).1)).length) := hNotGt
                                rw [if_neg (by intro h; exact hNotGt' (of_decide_eq_true (Bool.and_eq_true _ _ |>.mp h).1))]
                                exact ⟨by rw [if_neg hNotGt'], rfl⟩
                              · rw [if_neg hC] at hChk
                                by_cases hC2 : (smThnPad.length == smParentReconciled.length + 1 &&
                                    pEP.1.length == smParentReconciled.length + 1 &&
                                    !Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad pEP.1) = true
                                · rw [if_pos hC2] at hChk
                                  have hC2' := hC2
                                  simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hC2'
                                  obtain ⟨⟨hLenT1, hLenE1⟩, hStaleF⟩ := hC2'
                                  cases hTP : smThnPad with
                                  | nil => simp [hTP] at hChk
                                  | cons _ smTailT =>
                                    cases hEP : pEP.1 with
                                    | nil => simp [hTP, hEP] at hChk
                                    | cons _ smTailE =>
                                      cases hTTg : pTP.2 with
                                      | nil => simp [hTP, hEP, hTTg] at hChk
                                      | cons _ tTailT =>
                                        cases hETg : pEP.2 with
                                        | nil => simp [hTP, hEP, hTTg, hETg] at hChk
                                        | cons _ tTailE =>
                                          simp only [hTP, hEP, hTTg, hETg, Option.some.injEq] at hChk
                                          subst hChk
                                          have hGt : smThnPad.length > smParentReconciled.length := by omega
                                          dsimp only [smThnPad, pTP, pEP, inhModel, smParentReconciled] at hGt hStaleF
                                          have hElsPadEq' : (Lower.padArm false (smElsAfter == Lower.inheritedModel smBranch smThnAfter)
                                              (smThnAfter.length - smElsAfter.length) smElsAfter).2 =
                                              (padArmTags false (smElsAfter == Lower.inheritedModel smBranch smThnAfter)
                                              (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter).1 :=
                                            padArm_snd_eq _ _ _ _ _
                                          rw [hElsPadEq']
                                          simp only [hStaleF, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                                          exact ⟨by rw [if_pos hGt], trivial⟩
                                · rw [if_neg hC2] at hChk; cases hChk
                  | cons e0 es =>
                      dsimp only at hChk ⊢
                      have hPadsEq : (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty) = !thn.isEmpty := by
                        simp
                      have hThnPadEq :
                          (Lower.padArm (!thn.isEmpty) (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                            (smElsAfter.length - smThnAfter.length) smThnAfter).2 =
                          (padArmTags (!thn.isEmpty) (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                            (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).1 :=
                        padArm_snd_eq _ _ _ _ _
                      have hElsPadEq :
                          (Lower.padArm (!thn.isEmpty) (smElsAfter == Lower.inheritedModel smBranch smThnAfter)
                            (smThnAfter.length - smElsAfter.length) smElsAfter).2 =
                          (padArmTags (!thn.isEmpty) (smElsAfter == Lower.inheritedModel smBranch smThnAfter)
                            (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter).1 :=
                        padArm_snd_eq _ _ _ _ _
                      let pEP := padArmTags (!thn.isEmpty) (smElsAfter == Lower.inheritedModel smBranch smThnAfter)
                        (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                      let pTP := padArmTags (!thn.isEmpty) (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      let smThnPad := pTP.1
                      let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnPad)
                      have hResSnd :
                          (Lower.padArm (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty)
                            ((Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2 ==
                              Lower.inheritedModel smBranch (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2)
                            ((Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2.length -
                              (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2.length)
                            (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2).2 = smThnPad := by
                        rw [hPadsEq, hElsRmEq, hThnRmEq]; exact hThnPadEq
                      have hResElsSnd :
                          (Lower.padArm (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty)
                            ((Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2 ==
                              Lower.inheritedModel smBranch (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2)
                            ((Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2.length -
                              (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2.length)
                            (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2).2 = pEP.1 := by
                        rw [hPadsEq, hElsRmEq, hThnRmEq]; exact hElsPadEq
                      change (if smThnPad.length > smParentReconciled.length then
                        if Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad pEP.1 then
                          none
                        else
                        match thn.getLast?, (e0 :: es).getLast?, smThnPad, pEP.1, pTP.2, pEP.2 with
                        | some bT, some bE, some nT :: smTailT, some nE :: smTailE, .ref :: tTailT, .ref :: tTailE =>
                            if nT == bT.name && nE == bE.name &&
                               smTailT.length == smParentReconciled.length &&
                               smTailE.length == smParentReconciled.length then
                              match lookupType stThn.Γ bT.name, lookupType stEls.Γ bE.name with
                              | some tResT, some tResE =>
                                  if tResT == tResE then
                                    let tagsTail := mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE
                                    some ⟨smParentReconciled.push bn,
                                          .ref :: maskRef smParentReconciled tagsTail bn,
                                          (bn, tResT) :: intersectTypes stThn.Γ stEls.Γ,
                                          intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                                  else none
                              | _, _ => none
                            else none
                        | _, _, _, _, _, _ => none
                      else
                        if smThnPad.length == smParentReconciled.length &&
                           pEP.1.length == smParentReconciled.length then
                          let tagsMerged := mergeSlotTags smParentReconciled smThnPad pTP.2 pEP.1 pEP.2
                          some ⟨smParentReconciled, maskRef smParentReconciled tagsMerged bn,
                                (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                        else none) = some stOut at hChk
                      by_cases hGt : smThnPad.length > smParentReconciled.length
                      · simp only [hGt, ↓reduceIte] at hChk
                        cases hStale : Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad pEP.1 with
                        | true => simp [hStale] at hChk
                        | false =>
                        simp only [hStale, Bool.false_eq_true, ↓reduceIte] at hChk
                        cases hLT : thn.getLast? with
                        | none => simp [hLT] at hChk
                        | some bT =>
                          cases hLE : (e0 :: es).getLast? with
                          | none => simp [hLT, hLE] at hChk
                          | some bE =>
                            cases hTP : smThnPad with
                            | nil => simp [hLT, hLE, hTP] at hChk
                            | cons hT0 tailT =>
                              cases hT0 with
                              | none => simp [hLT, hLE, hTP] at hChk
                              | some nT =>
                                cases hEP : pEP.1 with
                                | nil => simp [hLT, hLE, hTP, hEP] at hChk
                                | cons hE0 tailE =>
                                  cases hE0 with
                                  | none => simp [hLT, hLE, hTP, hEP] at hChk
                                  | some nE =>
                                    cases hTTg : pTP.2 with
                                    | nil => simp [hLT, hLE, hTP, hEP, hTTg] at hChk
                                    | cons tgT tTailT =>
                                      cases tgT with
                                      | dead | param => simp [hLT, hLE, hTP, hEP, hTTg] at hChk
                                      | ref =>
                                        cases hETg : pEP.2 with
                                        | nil => simp [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk
                                        | cons tgE tTailE =>
                                          cases tgE with
                                          | dead | param => simp [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk
                                          | ref =>
                                            simp only [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk
                                            by_cases hC1 : (nT == bT.name && nE == bE.name &&
                                                tailT.length == smParentReconciled.length &&
                                                tailE.length == smParentReconciled.length) = true
                                            · simp only [hC1, ↓reduceIte] at hChk
                                              cases hTyT : lookupType stThn.Γ bT.name with
                                              | none => simp [hTyT] at hChk
                                              | some tT =>
                                                cases hTyE : lookupType stEls.Γ bE.name with
                                                | none => simp [hTyT, hTyE] at hChk
                                                | some tE =>
                                                  simp only [hTyT, hTyE] at hChk
                                                  by_cases hTEq : (tT == tE) = true
                                                  · simp only [hTEq, ↓reduceIte, Option.some.injEq] at hChk
                                                    subst hChk
                                                    rw [hResSnd, hResElsSnd]
                                                    simp [smParentReconciled, hStale, hGt]
                                                  · simp [hTEq] at hChk
                                            · simp [hC1] at hChk
                      · simp only [hGt, ↓reduceIte] at hChk
                        by_cases hEqL : (smThnPad.length == smParentReconciled.length &&
                            pEP.1.length == smParentReconciled.length) = true
                        · simp only [hEqL, ↓reduceIte, Option.some.injEq] at hChk
                          subst hChk
                          rw [hResSnd, hResElsSnd]
                          simp [smParentReconciled, hGt]
                        · simp [hEqL] at hChk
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
                  cases hTrimT : trimArmTags nDeclared targetDepth smThnAfter.length smThnAfter tagsThnAfter with
                  | none => simp only [nDeclared, consumedFromParent, targetDepth, hTrimT] at hChk; cases hChk
                  | some pTT =>
                      rcases pTT with ⟨smThnTrim, tagsThnTrim⟩
                      cases hTrimE : trimArmTags nDeclared targetDepth smElsAfter.length smElsAfter tagsElsAfter with
                      | none => simp only [nDeclared, consumedFromParent, targetDepth, hTrimT, hTrimE] at hChk; cases hChk
                      | some pET =>
                          rcases pET with ⟨smElsTrim, tagsElsTrim⟩
                          simp only [nDeclared, consumedFromParent, targetDepth, hTrimT, hTrimE] at hChk
                          have hTrimTEq : (Lower.trimArmToDepth nDeclared targetDepth smThnAfter.length smThnAfter).2 = smThnTrim :=
                            trimArmToDepth_snd_eq nDeclared targetDepth smThnAfter.length smThnAfter smThnTrim tagsThnAfter tagsThnTrim hTrimT
                          have hTrimEEq : (Lower.trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter).2 = smElsTrim :=
                            trimArmToDepth_snd_eq nDeclared targetDepth smElsAfter.length smElsAfter smElsTrim tagsElsAfter tagsElsTrim hTrimE
                          let pTP := padArmTags false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim
                          let pEP := padArmTags false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim
                          have hPadTEq : (Lower.padArm false true (smElsTrim.length - smThnTrim.length) smThnTrim).2 = pTP.1 :=
                            padArm_snd_eq false true _ _ _
                          let parentConsumedTrim := Lower.lostNamesMulti smBranch pTP.1
                          let smParentTrimmed := Lower.removeNames smBranch parentConsumedTrim
                          let stillHeldTrim := pTP.1.names
                          cases hRT : restoreInheritedLayoutTags smParentTrimmed stillHeldTrim pTP.1 pTP.2 with
                          | none =>
                              simp only [pTP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRT] at hChk
                              cases hChk
                          | some pRT =>
                              rcases pRT with ⟨smThnRest, tagsThnRest⟩
                              cases hRE : restoreInheritedLayoutTags smParentTrimmed stillHeldTrim pEP.1 pEP.2 with
                              | none =>
                                  simp only [pTP, pEP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRT, hRE] at hChk
                                  cases hChk
                              | some pRE =>
                                  rcases pRE with ⟨smElsRest, tagsElsRest⟩
                                  simp only [pTP, pEP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRT, hRE] at hChk
                                  let smWith := (r0 :: rs).foldl StackMap.push smParentTrimmed
                                  let elsRestSafe :=
                                    (Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim pEP.1).1.isEmpty ||
                                    !(Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1.isEmpty ||
                                    !(Lower.trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter).1.isEmpty ||
                                    !(Lower.padArm false true (smThnTrim.length - smElsTrim.length) smElsTrim).1.isEmpty
                                  by_cases hC : (elsRestSafe &&
                                      smThnRest.length == smWith.length && smElsRest.length == smWith.length) = true
                                  · change (if (elsRestSafe &&
                                              smThnRest.length == smWith.length && smElsRest.length == smWith.length) = true
                                            then match adoptDeclaredTags smParentTrimmed
                                                   (mergeSlotTags smWith smThnRest tagsThnRest smElsRest tagsElsRest) (r0 :: rs) with
                                                 | none => none
                                                 | some (smPostIf, tagsPostIf) =>
                                                     some ⟨smPostIf, maskRef smPostIf tagsPostIf bn,
                                                           (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                                           intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                                            else none) = some stOut at hChk
                                    simp only [hC, ↓reduceIte] at hChk
                                    cases hAdopt : adoptDeclaredTags smParentTrimmed
                                        (mergeSlotTags smWith smThnRest tagsThnRest smElsRest tagsElsRest) (r0 :: rs) with
                                    | none => simp [hAdopt] at hChk
                                    | some pAd =>
                                        rcases pAd with ⟨smPostIf, tagsPostIf⟩
                                        simp only [hAdopt, Option.some.injEq] at hChk
                                        subst hChk
                                        have hAdEq := adoptDeclaredResults_snd_eq hAdopt
                                        rw [hElsRmEq, hThnRmEq]
                                        dsimp only [nDeclared, consumedFromParent, targetDepth] at hDoom hTrimTEq hTrimEEq
                                        simp only [hDoom, Bool.false_eq_true, ↓reduceIte]
                                        rw [hTrimTEq, hTrimEEq, hPadTEq]
                                        exact ⟨hAdEq, trivial⟩
                                  · change (if (elsRestSafe &&
                                              smThnRest.length == smWith.length && smElsRest.length == smWith.length) = true
                                            then _ else none) = some stOut at hChk
                                    simp [hC] at hChk

/-! ## Pure Builtin & MethodCall `sm`/`lb` Agreement Helpers -/

private theorem lowerValueP_pureBuiltin_sm_eq (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType)) (bn func : String) (args : List String)
    (stOut : CFAbstract)
    (hChk : checkPureBuiltinCF idx lastUses outerProtected localBindings sm tags Γ ΓP bn func args = some stOut) :
    let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                 localBindings constInts sm bn (.call func args) rawSlots insideBranch arrayElems
    res.2.1 = stOut.sm ∧ res.2.2 = stOut.lb := by
  dsimp only
  unfold checkPureBuiltinCF at hChk
  split at hChk
  · -- len
    rename_i arg
    split at hChk
    · split at hChk
      · simp only [Option.some.injEq] at hChk; subst hChk
        rw [lowerValueP_call_len]; simp [Lower.lowerArgsLive]
      · cases hChk
    · cases hChk
  · -- safediv
    rename_i a b
    split at hChk
    · split at hChk
      · dsimp only at hChk; split at hChk
        · split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_safediv]; exact ⟨rfl, rfl⟩
          · cases hChk
        · cases hChk
      · cases hChk
    · cases hChk
  · -- safemod
    rename_i a b
    split at hChk
    · split at hChk
      · dsimp only at hChk; split at hChk
        · split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_safemod]; exact ⟨rfl, rfl⟩
          · cases hChk
        · cases hChk
      · cases hChk
    · cases hChk
  · -- divmod
    rename_i a b
    split at hChk
    · split at hChk
      · dsimp only at hChk; split at hChk
        · split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_divmod]; exact ⟨rfl, rfl⟩
          · cases hChk
        · cases hChk
      · cases hChk
    · cases hChk
  · -- percentOf
    rename_i amount bps
    split at hChk
    · split at hChk
      · dsimp only at hChk; split at hChk
        · split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_percentOf]; exact ⟨rfl, rfl⟩
          · cases hChk
        · cases hChk
      · cases hChk
    · cases hChk
  · -- mulDiv
    rename_i a b c
    split at hChk
    · split at hChk
      · dsimp only at hChk; split at hChk
        · split at hChk
          · split at hChk
            · split at hChk
              · simp only [Option.some.injEq] at hChk; subst hChk
                rw [lowerValueP_call_mulDiv]; exact ⟨rfl, rfl⟩
              · cases hChk
            · cases hChk
          · cases hChk
        · cases hChk
      · cases hChk
    · cases hChk
  · -- clamp
    rename_i val lo hi
    split at hChk
    · split at hChk
      · dsimp only at hChk; split at hChk
        · split at hChk
          · split at hChk
            · split at hChk
              · simp only [Option.some.injEq] at hChk; subst hChk
                rw [lowerValueP_call_clamp]; exact ⟨rfl, rfl⟩
              · cases hChk
            · cases hChk
          · cases hChk
        · cases hChk
      · cases hChk
    · cases hChk
  · -- sign
    rename_i x
    split at hChk
    · split at hChk
      · simp only [Option.some.injEq] at hChk; subst hChk
        rw [lowerValueP_call_sign]; exact ⟨rfl, rfl⟩
      · cases hChk
    · cases hChk
  · -- split
    rename_i data idxRef
    split at hChk
    · split at hChk
      · dsimp only at hChk; split at hChk
        · split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_split]; simp [Lower.lowerArgsLive]
          · cases hChk
        · cases hChk
      · cases hChk
    · cases hChk
  · -- __array_access (F-0166)
    rename_i data idxRef
    split at hChk
    · split at hChk
      · dsimp only at hChk; split at hChk
        · split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_call_arrayAccess]; simp [Lower.lowerArgsLive]
          · cases hChk
        · cases hChk
      · cases hChk
    · cases hChk
  · -- substr
    rename_i data startRef lenRef
    split at hChk
    · split at hChk
      · dsimp only at hChk; split at hChk
        · split at hChk
          · split at hChk
            · split at hChk
              · simp only [Option.some.injEq] at hChk; subst hChk
                rw [lowerValueP_call_substr]; exact ⟨rfl, rfl⟩
              · cases hChk
            · cases hChk
          · cases hChk
        · cases hChk
      · cases hChk
    · cases hChk
  · -- reverseBytes
    rename_i x
    split at hChk
    · split at hChk
      · simp only [Option.some.injEq] at hChk; subst hChk
        rw [lowerValueP_call_reverseBytes]; exact ⟨rfl, rfl⟩
      · cases hChk
    · cases hChk
  · cases hChk

private theorem bringToTop_snd_eq_cons (sm : StackMap) (name : String) (d : Nat) (consume : Bool)
    (hd : sm.depth? name = some d) :
    (Lower.bringToTop sm name consume).2 =
      some name :: (if consume then sm.eraseIdx d else sm) := by
  have ⟨hLt, hGet⟩ := depth?_some_getElem? hd
  unfold Lower.bringToTop
  rw [hd]
  cases d with
  | zero =>
      cases consume with
      | false => rfl
      | true =>
          cases sm with
          | nil => simp at hLt
          | cons s0 sr =>
              simp only [List.getElem?_cons_zero, Option.some.injEq] at hGet
              subst hGet; simp
  | succ d1 =>
      cases d1 with
      | zero =>
          cases consume with
          | false => rfl
          | true =>
              cases sm with
              | nil => simp at hLt
              | cons s0 sr =>
                  cases sr with
                  | nil => simp at hLt
                  | cons s1 sr2 =>
                      simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGet
                      subst hGet; simp
      | succ d2 =>
          cases d2 with
          | zero =>
              cases consume with
              | false => rfl
              | true => simp [StackMap.push, removeAtDepth_eq_eraseIdx]
          | succ d3 =>
              cases consume with
              | false => rfl
              | true => simp [StackMap.push, removeAtDepth_eq_eraseIdx]

private theorem loadAndBindArgsLive_sm_eq (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    ∀ (args : List String) (ps : List (String × ValType))
      (pushedSm smOuter : StackMap) (tagsOuter : List SlotTag)
      (pushedOut smOuterOut : StackMap) (tagsOuterOut : List SlotTag),
      checkMethodCallArgs idx lastUses outerProtected allArgs Γ args ps pushedSm smOuter tagsOuter =
        some (pushedOut, smOuterOut, tagsOuterOut) →
      (Lower.loadAndBindArgsLive idx lastUses outerProtected allArgs (pushedSm ++ smOuter) args (ps.map Prod.fst)).2 =
        pushedOut ++ smOuterOut ∧
      pushedOut.length = pushedSm.length + ps.length
  | [], [], pushedSm, smOuter, tagsOuter, pushedOut, smOuterOut, tagsOuterOut, hChk => by
      simp only [checkMethodCallArgs, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl, rfl⟩ := hChk
      exact ⟨rfl, by simp⟩
  | [], _ :: _, _, _, _, _, _, _, hChk => by cases hChk
  | _ :: _, [], _, _, _, _, _, _, hChk => by cases hChk
  | a :: ar, (pName, pTy) :: pr, pushedSm, smOuter, tagsOuter, pushedOut, smOuterOut, tagsOuterOut, hChk => by
      unfold checkMethodCallArgs at hChk
      cases hd : (pushedSm ++ smOuter).depth? a with
      | none => simp [hd] at hChk
      | some d =>
          cases ht : lookupType Γ a with
          | none => simp [hd, ht] at hChk
          | some ta =>
              simp only [hd, ht] at hChk
              cases hCond : ((ta == pTy) && ((List.replicate pushedSm.length SlotTag.dead ++ tagsOuter)[d]? == some .ref)) with
              | false => simp [hCond] at hChk
              | true =>
                  simp only [hCond, ↓reduceIte] at hChk
                  have hTagRef : (List.replicate pushedSm.length SlotTag.dead ++ tagsOuter)[d]? = some .ref :=
                    beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hCond).2
                  have hGe : pushedSm.length ≤ d :=
                    Nat.le_of_not_lt fun hLt => by
                      have hLt' : d < (List.replicate pushedSm.length SlotTag.dead).length := by simp; omega
                      rw [List.getElem?_append_left hLt', List.getElem?_replicate] at hTagRef
                      simp [hLt] at hTagRef
                  have hStep := bringToTop_snd_eq_cons (pushedSm ++ smOuter) a d
                    (Lower.operandConsume lastUses outerProtected a allArgs idx) hd
                  have hErase : (pushedSm ++ smOuter).eraseIdx d = pushedSm ++ smOuter.eraseIdx (d - pushedSm.length) := by
                    rw [List.eraseIdx_append_of_length_le hGe]
                  have hSm1Eq :
                      (Lower.loadRefOperand (pushedSm ++ smOuter) a allArgs idx lastUses outerProtected).2 =
                      some a :: (pushedSm ++
                        (if Lower.operandConsume lastUses outerProtected a allArgs idx
                         then smOuter.eraseIdx (d - pushedSm.length) else smOuter)) := by
                    unfold Lower.loadRefOperand
                    rw [hStep]
                    cases Lower.operandConsume lastUses outerProtected a allArgs idx
                    · rfl
                    · rw [hErase]; rfl
                  simp only [List.map_cons, Lower.loadAndBindArgsLive, hSm1Eq]
                  have ⟨hRecSm, hRecLen⟩ := loadAndBindArgsLive_sm_eq idx lastUses outerProtected allArgs Γ
                    ar pr (some pName :: pushedSm) _ _ pushedOut smOuterOut tagsOuterOut hChk
                  exact ⟨hRecSm, by simp [hRecLen]; omega⟩

private theorem initialParamTypes?_map_fst :
    ∀ (ps : List ANFParam) (Γc : List (String × ValType)),
      initialParamTypes? ps = some Γc → Γc.map Prod.fst = ps.map (·.name)
  | [], Γc, h => by simp [initialParamTypes?] at h; subst h; rfl
  | q :: qs, Γc, h => by
      unfold initialParamTypes? at h
      simp only [List.mapM_cons, Bind.bind, Option.bind] at h
      cases hq : anfTypeToValType q.type with
      | none => simp [hq] at h
      | some tq =>
          simp only [hq, Option.map_some] at h
          cases hqr : qs.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) with
          | none => simp [hqr] at h
          | some Γr =>
              simp only [hqr, pure, Option.some.injEq] at h
              subst h
              simp [initialParamTypes?_map_fst qs Γr hqr]

private theorem lowerValueP_methodCall_some (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget' idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn obj method : String) (args : List String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (m : ANFMethod) (hLk : Lower.lookupMethod progMethods method = some m)
    (hPriv : m.isPublic = false)
    (hNoSurplus : decide (args.length > m.params.length) = false)
    (hNoGss : Lower.bindingsHaveGetStateScript m.body = false) :
    Lower.lowerValueP progMethods props (budget' + 1) idx lastUses outerProtected localBindings
      constInts sm bn (.methodCall obj method args) rawSlots insideBranch arrayElems []
      inInlinedHelper declaredArm =
    (let (objDropOps, smPostObj) : (List StackOp × StackMap) :=
       match sm.depth? obj with
       | some _ => let (toTop, sm1) := Lower.bringToTop sm obj true; (toTop ++ [StackOp.drop], sm1.popN 1)
       | none => ([], sm)
     let paramNames := m.params.map (·.name)
     let placeholderNames := paramNames.map (· ++ "#@arg")
     let (argLoads, smArgsPlaceholder) :=
       Lower.loadAndBindArgsLive idx lastUses outerProtected args smPostObj args placeholderNames
     let smArgs := Lower.renameTopPrefix (paramNames.take args.length).reverse smArgsPlaceholder
     let (smHidden, hiddenNames, hideSuffix) :=
       Lower.hideCallerSlots progMethods props m args.length smArgs
     let helperReads := Lower.helperOuterReads progMethods props m
     let helperProt :=
       helperReads.filter fun n =>
         match Lower.lastUsesLookup lastUses n with
         | some lu => lu > idx && (smHidden.depth? n).isSome
         | none    => false
     let bodyOuterProtected :=
       if helperProt.isEmpty then outerProtected
       else outerProtected ++ helperProt
     let innerLocalBindings := m.body.map (fun b => b.name)
     let bodyLastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
     let bodyConstInts := constInts ++ Lower.collectConstInts m.body
     let bodyRawSlots := rawSlots ++ Lower.collectRawSlots m.body
     let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
     let (bodyOps, smAfterBody) :=
       Lower.lowerBindingsP progMethods props budget' 0 bodyLastUses bodyOuterProtected
         innerLocalBindings bodyConstInts smHidden m.body bodyRawSlots insideBranch bodyArrayElems [] true none false
     let resultOnTop : Bool :=
       match m.body.reverse, smAfterBody with
       | (.mk lastName _ _) :: _, some top :: _ => top == lastName
       | _, _ => false
     let smRes := Lower.renameHelperResidue m.name hiddenNames resultOnTop smAfterBody
     let smBound : StackMap :=
       if resultOnTop then
         match smRes with
         | _ :: rest => some bn :: rest
         | [] => []
       else smRes
     let smFinal : StackMap := Lower.unhideCallerSlots hideSuffix smBound
     (objDropOps ++ argLoads ++ bodyOps, smFinal, innerLocalBindings)) := by
  unfold Lower.lowerValueP
  have hNotGt : ¬(args.length > m.params.length) := of_decide_eq_false hNoSurplus
  simp only [hLk, hPriv, hNotGt, hNoGss, Bool.false_eq_true, ↓reduceIte]
  rfl

private def helperResultOnTop (revBody : List ANFBinding) (sm : StackMap) : Bool :=
  match revBody, sm with
  | (.mk lastName _ _) :: _, some top :: _ => top == lastName
  | _, _ => false

private theorem lowerValueP_methodCall_some_eq (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget' idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn obj method : String) (args : List String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (m : ANFMethod) (hLk : Lower.lookupMethod progMethods method = some m)
    (hPriv : m.isPublic = false)
    (hNoSurplus : decide (args.length > m.params.length) = false)
    (hNoGss : Lower.bindingsHaveGetStateScript m.body = false)
    (objDropOps : List StackOp) (smPostObj smArgs smHidden : StackMap)
    (hiddenNames : List String) (hideSuffix : String)
    (bodyOuterProtected : List String) (bodyOps : List StackOp) (smAfterBody : StackMap)
    (rTop : Bool)
    (hObj : (match sm.depth? obj with
       | some _ => let (toTop, sm1) := Lower.bringToTop sm obj true; (toTop ++ [StackOp.drop], sm1.popN 1)
       | none => ([], sm)) = (objDropOps, smPostObj))
    (hSmArgs : Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse
       (Lower.loadAndBindArgsLive idx lastUses outerProtected args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 = smArgs)
    (hHide : Lower.hideCallerSlots progMethods props m args.length smArgs = (smHidden, hiddenNames, hideSuffix))
    (hProt : (let helperProt := (Lower.helperOuterReads progMethods props m).filter fun n =>
         match Lower.lastUsesLookup lastUses n with
         | some lu => lu > idx && (smHidden.depth? n).isSome
         | none    => false
       if helperProt.isEmpty then outerProtected else outerProtected ++ helperProt) = bodyOuterProtected)
    (hBody : Lower.lowerBindingsP progMethods props budget' 0
       (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
       bodyOuterProtected (m.body.map (fun b => b.name)) (constInts ++ Lower.collectConstInts m.body)
       smHidden m.body (rawSlots ++ Lower.collectRawSlots m.body) insideBranch
       (arrayElems ++ Lower.arrayElemsOf m.body) [] true none false = (bodyOps, smAfterBody))
    (hRTop : helperResultOnTop m.body.reverse smAfterBody = rTop) :
    Lower.lowerValueP progMethods props (budget' + 1) idx lastUses outerProtected localBindings
      constInts sm bn (.methodCall obj method args) rawSlots insideBranch arrayElems []
      inInlinedHelper declaredArm =
    (objDropOps ++
       (Lower.loadAndBindArgsLive idx lastUses outerProtected args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).1 ++
       bodyOps,
     Lower.unhideCallerSlots hideSuffix
       (if rTop then
          match Lower.renameHelperResidue m.name hiddenNames rTop smAfterBody with
          | _ :: rest => some bn :: rest
          | [] => []
        else Lower.renameHelperResidue m.name hiddenNames rTop smAfterBody),
     m.body.map (fun b => b.name)) := by
  rw [lowerValueP_methodCall_some progMethods props budget' idx lastUses outerProtected localBindings
    constInts sm bn obj method args rawSlots insideBranch arrayElems inInlinedHelper declaredArm m hLk hPriv hNoSurplus hNoGss]
  rw [hObj]; dsimp only
  rw [hSmArgs, hHide]; dsimp only
  have hProt' := hProt; dsimp only at hProt'
  rw [hProt', hBody]; dsimp only
  unfold helperResultOnTop at hRTop
  rw [hRTop]

mutual
theorem valueHasGetStateScript_eq_false_of_checkCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType))
    (bn : String)
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none) :
    (v : ANFValue) → (stOut : CFAbstract) →
    checkValueCF progMethods props paramNames budget idx lastUses outerProtected
      localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v
      inInlinedHelper declaredArm = some stOut →
    Lower.valueHasGetStateScript v = false
  | .getStateScript, _, hChk => by simp [checkValueCF] at hChk
  | .ifVal cond thn els results, stOut, hChk => by
      unfold checkValueCF at hChk
      cases hNotP : paramNames.contains bn with
      | true => simp only [hNotP, ↓reduceIte] at hChk; cases hChk
      | false =>
          simp only [hNotP, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hD : sm.depth? cond with | none => simp [hD] at hChk | some dC =>
          cases hT : lookupType Γ cond with | none => simp [hD, hT] at hChk | some tC =>
          cases tC with
          | tInt | tBytes => simp [hD, hT] at hChk
          | tBool =>
              simp only [hD, hT] at hChk
              split at hChk
              · split at hChk
                · rename_i stThn stEls hThn hEls
                  have h1 := bindingsHaveGetStateScript_eq_false_of_checkCF progMethods props paramNames budget 0 _ _ _ _ _ _ _ _ _ _ _ _ _ _ thn stThn hThn
                  have h2 := bindingsHaveGetStateScript_eq_false_of_checkCF progMethods props paramNames budget 0 _ _ _ _ _ _ _ _ _ _ _ _ _ _ els stEls hEls
                  simp [Lower.valueHasGetStateScript, h1, h2]
                · cases hChk
              · cases hChk
  | .loadParam _, _, _ => rfl
  | .loadProp _, _, _ => rfl
  | .loadConst _, _, _ => rfl
  | .binOp _ _ _ _, _, _ => rfl
  | .unaryOp _ _ _, _, _ => rfl
  | .call _ _, _, _ => rfl
  | .methodCall _ _ _, _, _ => rfl
  | .loop _ _ _ _ _, _, _ => rfl
  | .assert _, _, _ => rfl
  | .updateProp _ _, _, _ => rfl
  | .checkPreimage _ _ _, _, _ => rfl
  | .deserializeState _, _, _ => rfl
  | .arrayLiteral _, _, _ => rfl
  | .addOutput _ _ _, _, _ => rfl
  | .addRawOutput _ _, _, _ => rfl
  | .addDataOutput _ _, _, _ => rfl
  | .rawScript _ _ _, _, _ => rfl
termination_by v _ _ => sizeOf v

theorem bindingsHaveGetStateScript_eq_false_of_checkCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType))
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (dropRebinds : Bool := false) :
    (bs : List ANFBinding) → (stOut : CFAbstract) →
    checkBindingsCF progMethods props paramNames budget idx lastUses outerProtected
      localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bs
      inInlinedHelper declaredArm dropRebinds = some stOut →
    Lower.bindingsHaveGetStateScript bs = false
  | [], _, _ => rfl
  | (.mk bn v _) :: rest, stOut, hChk => by
      unfold checkBindingsCF at hChk
      cases h1 : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v
          inInlinedHelper declaredArm with
      | none => simp [h1] at hChk
      | some st1 =>
          simp only [h1] at hChk
          have hv := valueHasGetStateScript_eq_false_of_checkCF progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn inInlinedHelper declaredArm v st1 h1
          have hr : Lower.bindingsHaveGetStateScript rest = false := by
            cases dropRebinds with
            | true =>
                simp only [↓reduceIte] at hChk
                exact bindingsHaveGetStateScript_eq_false_of_checkCF progMethods props paramNames budget (idx + 1)
                  lastUses outerProtected st1.lb constInts rawSlots insideBranch arrayElems
                  _ _ st1.Γ st1.ΓP inInlinedHelper declaredArm true rest stOut hChk
            | false =>
                simp only [Bool.false_eq_true, ↓reduceIte] at hChk
                exact bindingsHaveGetStateScript_eq_false_of_checkCF progMethods props paramNames budget (idx + 1)
                  lastUses outerProtected st1.lb constInts rawSlots insideBranch arrayElems
                  st1.sm st1.tags st1.Γ st1.ΓP inInlinedHelper declaredArm false rest stOut hChk
          simp [Lower.bindingsHaveGetStateScript, hv, hr]
termination_by bs _ _ => sizeOf bs
end

mutual
/-- Pure stack-map / localBindings agreement lemmas needed for the error branches. -/
theorem lowerValueP_sm_eq_of_checkCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType)) (bn : String) (v : ANFValue)
    (stOut : CFAbstract)
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hChk : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v
              inInlinedHelper declaredArm = some stOut) :
    let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                 localBindings constInts sm bn v rawSlots insideBranch arrayElems []
                 inInlinedHelper declaredArm
    res.2.1 = stOut.sm ∧ res.2.2 = stOut.lb := by
  dsimp only
  unfold checkValueCF at hChk
  cases hNotP : paramNames.contains bn with
  | true => simp only [hNotP, ↓reduceIte] at hChk; cases hChk
  | false =>
      simp only [hNotP, Bool.false_eq_true, ↓reduceIte] at hChk
      cases v with
      | loadParam n =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          rw [lowerValueP_loadParam]; dsimp only
          cases hd : sm.depth? n with
          | none => simp [hd] at hChk
          | some d =>
              simp only [hd] at hChk
              cases hTag : tags[d]? with
              | none => simp [hTag] at hChk
              | some tag =>
                  cases tag with
                  | dead => simp [hTag] at hChk
                  | param =>
                      simp only [hTag] at hChk
                      cases ht : lookupType ΓP n with
                      | none => simp [ht] at hChk
                      | some t => simp only [ht, Option.some.injEq] at hChk; subst hChk; exact ⟨rfl, rfl⟩
                  | ref =>
                      simp only [hTag] at hChk
                      cases hInP : paramNames.contains n with
                      | false => simp only [hInP, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
                      | true =>
                          simp only [hInP, ↓reduceIte] at hChk
                          cases ht : lookupType Γ n with
                          | none => simp [ht] at hChk
                          | some t => simp only [ht, Option.some.injEq] at hChk; subst hChk; exact ⟨rfl, rfl⟩
      | loadProp n =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          cases hd : sm.depth? n with
          | some _ => simp [hd] at hChk
          | none =>
              simp only [hd] at hChk
              cases hFind : props.find? (·.name = n) with
              | none => simp [hFind] at hChk
              | some prop =>
                  simp only [hFind] at hChk
                  rw [lowerValueP_loadProp_none _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd prop hFind]
                  cases hIV : prop.initialValue with
                  | none => simp only [hIV, Option.some.injEq] at hChk; subst hChk; exact ⟨rfl, rfl⟩
                  | some iv =>
                      simp only [hIV] at hChk
                      cases hCv : constVal? iv with
                      | none => simp [hCv] at hChk
                      | some _ =>
                          cases hCt : constValType? iv with
                          | none => simp [hCv, hCt] at hChk
                          | some _ => simp only [hCv, hCt, Option.some.injEq] at hChk; subst hChk; exact ⟨rfl, rfl⟩
      | loadConst c =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          cases c with
          | int i => simp only [Option.some.injEq] at hChk; subst hChk; rw [lowerValueP_loadConst_int]; exact ⟨rfl, rfl⟩
          | bool b => simp only [Option.some.injEq] at hChk; subst hChk; rw [lowerValueP_loadConst_bool]; exact ⟨rfl, rfl⟩
          | bytes bs => simp only [Option.some.injEq] at hChk; subst hChk; rw [lowerValueP_loadConst_bytes]; exact ⟨rfl, rfl⟩
          | thisRef =>
              cases hLk : lookupType Γ bn with
              | some _ => simp [hLk] at hChk
              | none =>
                  simp only [hLk, Option.isSome_none, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk
                  subst hChk
                  unfold Lower.lowerValueP
                  exact ⟨rfl, rfl⟩
          | refAlias n =>
              cases hd : sm.depth? n with
              | none => simp [hd] at hChk
              | some d =>
                  cases ht : lookupType Γ n with
                  | none => simp [hd, ht] at hChk
                  | some t =>
                      simp only [hd, ht] at hChk
                      cases hTag : (tags[d]? == some .ref) with
                      | false => simp [hTag] at hChk
                      | true =>
                          simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                          rw [lowerValueP_loadConst_refAlias _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd]; exact ⟨rfl, rfl⟩
      | binOp op l r rt =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          cases hdl : sm.depth? l with
          | none => simp [hdl] at hChk
          | some dl =>
              cases htl : lookupType Γ l with
              | none => simp [hdl, htl] at hChk
              | some tl =>
                  cases htr : lookupType Γ r with
                  | none => simp [hdl, htl, htr] at hChk
                  | some tr =>
                      simp only [hdl, htl, htr] at hChk
                      cases hTagL : (tags[dl]? == some .ref) with
                      | false => simp [hTagL] at hChk
                      | true =>
                          simp only [hTagL, ↓reduceIte] at hChk
                          cases hResT : binOpResultType? op tl tr rt with
                          | none => simp [hResT] at hChk
                          | some tres =>
                              simp only [hResT] at hChk
                              cases hdr : (Lower.loadRefOperand sm l [l, r] idx lastUses outerProtected).2.depth? r with
                              | none => simp [hdr] at hChk
                              | some dr =>
                                  simp only [hdr] at hChk
                                  cases hTagR : ((bringToTopTags tags dl .ref (Lower.operandConsume lastUses outerProtected l [l, r] idx))[dr]? == some .ref) with
                                  | false => simp [hTagR] at hChk
                                  | true =>
                                      simp only [hTagR, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                      rw [lowerValueP_binOp]; exact ⟨rfl, rfl⟩
      | unaryOp op operand rt =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          cases hd : sm.depth? operand with
          | none => simp [hd] at hChk
          | some d =>
              cases hto : lookupType Γ operand with
              | none => simp [hd, hto] at hChk
              | some to =>
                  simp only [hd, hto] at hChk
                  cases hTag : (tags[d]? == some .ref) with
                  | false => simp [hTag] at hChk
                  | true =>
                      simp only [hTag, ↓reduceIte] at hChk
                      cases hResT : unaryOpResultType? op to with
                      | none => simp [hResT] at hChk
                      | some tres =>
                          simp only [hResT, Option.some.injEq] at hChk; subst hChk
                          rw [lowerValueP_unaryOp]; exact ⟨rfl, rfl⟩
      | assert ref =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          cases hd : sm.depth? ref with
          | none => simp [hd] at hChk
          | some d =>
              cases ht : lookupType Γ ref with
              | none => simp [hd, ht] at hChk
              | some t =>
                  cases t with
                  | tInt => simp [hd, ht] at hChk
                  | tBytes => simp [hd, ht] at hChk
                  | tBool =>
                      simp only [hd, ht] at hChk
                      cases hTag : (tags[d]? == some .ref) with
                      | false => simp [hTag] at hChk
                      | true =>
                          simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                          rw [lowerValueP_assert]; exact ⟨rfl, rfl⟩
      | call func args =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          cases hSig : simpleBuiltinSig? func with
          | none =>
              simp only [hSig] at hChk
              exact lowerValueP_pureBuiltin_sm_eq progMethods props budget idx lastUses outerProtected
                localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn func args stOut hChk
          | some sig =>
              rcases sig with ⟨argTys, retTy⟩
              simp only [hSig] at hChk
              cases hArgs : checkArgsLiveTags idx lastUses outerProtected args Γ args argTys sm tags with
              | none => simp [hArgs] at hChk
              | some pair =>
                  rcases pair with ⟨sm1, t1⟩
                  simp only [hArgs, Option.some.injEq] at hChk; subst hChk
                  rw [lowerValueP_call_simple _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hSig]
                  have hSmArgs :
                      ∀ xs ts s t s' t',
                        checkArgsLiveTags idx lastUses outerProtected args Γ xs ts s t = some (s', t') →
                        (Lower.lowerArgsLive idx lastUses outerProtected args s xs).2 = s' := by
                    intro xs; induction xs with
                    | nil =>
                        intro ts s t s' t' h
                        cases ts with
                        | nil => simp [checkArgsLiveTags] at h; exact h.1
                        | cons _ _ => simp [checkArgsLiveTags] at h
                    | cons x xrest ih =>
                        intro ts s t s' t' h
                        cases ts with
                        | nil => simp [checkArgsLiveTags] at h
                        | cons ty trest =>
                            unfold checkArgsLiveTags at h
                            split at h
                            · split at h
                              · simp only [Lower.lowerArgsLive]
                                exact ih trest _ _ s' t' h
                              · cases h
                            · cases h
                  exact ⟨by dsimp only; rw [hSmArgs args argTys sm tags sm1 t1 hArgs], rfl⟩
      | loop count body iterVar start step =>
          cases hNotIter : paramNames.contains iterVar with
          | true => simp only [hNotIter, ↓reduceIte] at hChk; cases hChk
          | false =>
              simp only [hNotIter, Bool.false_eq_true, ↓reduceIte] at hChk
              have hNoGss : Lower.bindingsHaveGetStateScript body = false := by
                cases hG : Lower.bindingsHaveGetStateScript body
                · rfl
                · simp [hG] at hChk
              simp only [hNoGss, Bool.false_eq_true, ↓reduceIte] at hChk
              let baseOuterRefs := Lower.bodyOuterRefs body iterVar
              let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods props body iterVar
              let outerRefs :=
                match helperOuterRefs with
                | [] => baseOuterRefs
                | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
              let naturalLU := Lower.extendLastUsesForHelpers progMethods props body (Lower.computeLastUses body)
              let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
              let usedAfterLoop := outerRefs.filter fun r =>
                Lower.listContains outerProtected r ||
                match Lower.lastUsesLookup lastUses r with
                | some idx' => decide (idx' > idx)
                | none     => false
              let finalLU :=
                match usedAfterLoop with
                | [] => naturalLU
                | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
              let loopLocal := localBindings ++ body.map (fun b => b.name)
              cases hLoop : checkLoopItersCF progMethods props paramNames budget finalLU nonFinalLU
                      loopLocal constInts rawSlots insideBranch arrayElems
                      body iterVar count sm tags Γ ΓP count start step inInlinedHelper declaredArm with
              | none => simp [baseOuterRefs, helperOuterRefs, outerRefs, naturalLU, nonFinalLU, usedAfterLoop, finalLU, loopLocal, hLoop] at hChk
              | some st =>
                  simp only [baseOuterRefs, helperOuterRefs, outerRefs, naturalLU, nonFinalLU, usedAfterLoop, finalLU, loopLocal,
                    hLoop, Option.some.injEq] at hChk
                  subst hChk
                  rw [lowerValueP_loop _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ inInlinedHelper declaredArm hNoGss]
                  exact ⟨lowerLoopItersP_sm_eq_of_checkCF progMethods props paramNames budget finalLU
                    nonFinalLU loopLocal constInts rawSlots insideBranch arrayElems
                    body iterVar count sm tags Γ ΓP count start step st inInlinedHelper declaredArm hLoop, rfl⟩
      | ifVal cond thn els results =>
          cases hdC : sm.depth? cond with
          | none => simp [hdC] at hChk
          | some dCond =>
              cases htC : lookupType Γ cond with
              | none => simp [hdC, htC] at hChk
              | some tC =>
                  cases tC with
                  | tInt | tBytes => simp [hdC, htC] at hChk
                  | tBool =>
                      simp only [hdC, htC] at hChk
                      by_cases hTagC : (tags[dCond]? == some .ref) = true
                      · simp only [hTagC, ↓reduceIte] at hChk
                        let consumeCond := !Lower.listContains outerProtected cond && Lower.isLastUse lastUses cond idx
                        let sm1 := (Lower.loadRefLive sm cond idx lastUses outerProtected).2
                        let tags1 := bringToTopTags tags dCond .ref consumeCond
                        let smBranch := sm1.popN 1
                        let tagsBranch := tags1.drop 1
                        let innerProtected :=
                          match results with
                          | [] => Lower.computeBranchProtected smBranch lastUses idx outerProtected
                          | _ :: _ =>
                              Lower.computeBranchProtected smBranch lastUses idx outerProtected
                                ++ results.filter (fun n => (smBranch.depth? n).isSome)
                        let thnLastUses := Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn)
                        let elsLastUses := Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els)
                        let thnLocal := thn.map (fun b => b.name)
                        let elsLocal := els.map (fun b => b.name)
                        let preIfNames := smBranch.names
                        let armDeclared := mkArmDeclared inInlinedHelper smBranch results declaredArm
                        cases hThn : checkBindingsCF progMethods props paramNames budget 0 thnLastUses innerProtected
                                thnLocal constInts rawSlots true arrayElems smBranch tagsBranch Γ ΓP thn
                                inInlinedHelper armDeclared false with
                        | none =>
                            have hThn' := hThn
                            dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                              thnLastUses, thnLocal, preIfNames, armDeclared] at hThn'
                            rw [hThn'] at hChk; cases hChk
                        | some stThnBody =>
                            cases hEls : checkBindingsCF progMethods props paramNames budget 0 elsLastUses innerProtected
                                    elsLocal constInts rawSlots true arrayElems smBranch tagsBranch Γ ΓP els
                                    inInlinedHelper armDeclared false with
                            | none =>
                                have hThn' := hThn; have hEls' := hEls
                                dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                                  thnLastUses, thnLocal, preIfNames, armDeclared] at hThn'
                                dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                                  elsLastUses, elsLocal, preIfNames, armDeclared] at hEls'
                                rw [hThn', hEls'] at hChk; cases hChk
                            | some stElsBody =>
                                have hThn' := hThn; have hEls' := hEls
                                dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                                  thnLastUses, thnLocal, preIfNames, armDeclared] at hThn'
                                dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                                  elsLastUses, elsLocal, preIfNames, armDeclared] at hEls'
                                rw [hThn', hEls'] at hChk; dsimp only at hChk
                                cases hDrThn : removeConsumedTagsGo stThnBody.sm stThnBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stThnBody.sm) with
                                | none =>
                                    dsimp only [preIfNames, smBranch, sm1] at hDrThn
                                    rw [hDrThn] at hChk; cases hChk
                                | some pThn =>
                                    rcases pThn with ⟨smThn, tagsThn⟩
                                    cases hDrEls : removeConsumedTagsGo stElsBody.sm stElsBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stElsBody.sm) with
                                    | none =>
                                        dsimp only [preIfNames, smBranch, sm1] at hDrThn hDrEls
                                        rw [hDrThn, hDrEls] at hChk; cases hChk
                                    | some pEls =>
                                        rcases pEls with ⟨smEls, tagsEls⟩
                                        have hDrThn' := hDrThn; have hDrEls' := hDrEls
                                        dsimp only [preIfNames, smBranch, sm1] at hDrThn' hDrEls'
                                        rw [hDrThn', hDrEls'] at hChk; dsimp only at hChk
                                        have hSmThnBody := lowerBindingsP_sm_eq_of_checkCF progMethods props paramNames budget 0
                                          thnLastUses innerProtected thnLocal constInts rawSlots true arrayElems
                                          smBranch tagsBranch Γ ΓP thn stThnBody inInlinedHelper armDeclared false hThn
                                        have hSmElsBody := lowerBindingsP_sm_eq_of_checkCF progMethods props paramNames budget 0
                                          elsLastUses innerProtected elsLocal constInts rawSlots true arrayElems
                                          smBranch tagsBranch Γ ΓP els stElsBody inInlinedHelper armDeclared false hEls
                                        have hSmEqOfGo : ∀ (ds : List Nat) (s s' : StackMap) (t t' : List SlotTag),
                                            removeConsumedTagsGo s t ds = some (s', t') →
                                            (Lower.removeConsumedAtDepths.go s ds).2 = s' := by
                                          intro ds; induction ds with
                                          | nil => intro s s' t t' h; simp [removeConsumedTagsGo] at h; exact h.1
                                          | cons d dr ih =>
                                              intro s s' t t' h
                                              unfold removeConsumedTagsGo at h
                                              split at h
                                              · unfold Lower.removeConsumedAtDepths.go; exact ih _ s' _ t' h
                                              · cases h
                                        have hSmThn : (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 thnLastUses innerProtected thnLocal constInts smBranch thn rawSlots true arrayElems [] inInlinedHelper armDeclared false).2).2 = smThn := by
                                          rw [hSmThnBody]; unfold Lower.drainBranchPrivateResidue
                                          exact hSmEqOfGo _ _ _ _ _ hDrThn
                                        have hSmEls : (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 elsLastUses innerProtected elsLocal constInts smBranch els rawSlots true arrayElems [] inInlinedHelper armDeclared false).2).2 = smEls := by
                                          rw [hSmElsBody]; unfold Lower.drainBranchPrivateResidue
                                          exact hSmEqOfGo _ _ _ _ _ hDrEls
                                        rw [lowerValueP_ifVal (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
                                        exact lowerIfValPost_sm_eq _ smBranch tagsBranch Γ ΓP _ _ _ _
                                          localBindings bn thn els results
                                          { stThnBody with sm := smThn, tags := tagsThn }
                                          { stElsBody with sm := smEls, tags := tagsEls } stOut props innerProtected hSmThn hSmEls hChk
                      · simp [hTagC] at hChk
      | methodCall obj method args =>
          cases budget with
          | zero => simp at hChk
          | succ budget' =>
              cases hLk : Lower.lookupMethod progMethods method with
              | none => simp [hLk] at hChk
              | some m =>
                  simp only [hLk] at hChk
                  cases hPriv : m.isPublic with
                  | true => simp [hPriv] at hChk
                  | false =>
                  simp only [hPriv, Bool.false_eq_true, ↓reduceIte] at hChk
                  by_cases hSurplus : args.length > m.params.length
                  · simp only [hSurplus, ↓reduceIte] at hChk; cases hChk
                  · simp only [hSurplus, ↓reduceIte] at hChk
                    have hNoSurplus : decide (args.length > m.params.length) = false := decide_eq_false hSurplus
                    cases hDist : distinctNamesCF (m.params.map (·.name)) with
                    | false => simp [hDist] at hChk
                    | true =>
                      simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                      cases hΓC : initialParamTypes? m.params with
                      | none => simp [hΓC] at hChk
                      | some ΓCallee =>
                          cases hRev : m.body.reverse with
                          | nil => simp [hΓC, hRev] at hChk
                          | cons lastB revPref =>
                              rcases lastB with ⟨lastName, lastV, lastLoc⟩
                              simp only [hΓC, hRev] at hChk
                              let pPostObj : StackMap × List SlotTag :=
                                match sm.depth? obj with
                                | some dObj => ((Lower.bringToTop sm obj true).2.popN 1, tags.eraseIdx dObj)
                                | none => (sm, tags)
                              let smPostObj : StackMap := pPostObj.1
                              let tagsPostObj : List SlotTag := pPostObj.2
                              let ΓCalleePlaceholder := ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))
                              cases hArgs : checkMethodCallArgs idx lastUses outerProtected args Γ args ΓCalleePlaceholder [] smPostObj tagsPostObj with
                              | none =>
                                  simp only [smPostObj, tagsPostObj, pPostObj, ΓCalleePlaceholder, hArgs] at hChk; cases hChk
                              | some tri =>
                                  rcases tri with ⟨pushedPlaceholder, smOuter, tagsOuter⟩
                                  simp only [smPostObj, tagsPostObj, pPostObj, ΓCalleePlaceholder, hArgs] at hChk
                                  let pushedSm : StackMap := (ΓCallee.map (fun q => some q.1)).reverse
                                  let smArgs := pushedSm ++ smOuter
                                  let hideRes := Lower.hideCallerSlots progMethods props m args.length smArgs
                                  let smHidden := hideRes.1
                                  let hiddenNames := hideRes.2.1
                                  let hideSuffix := hideRes.2.2
                                  let smOuterHidden := smHidden.drop pushedSm.length
                                  let tagsArgs : List SlotTag := List.replicate pushedSm.length .ref ++ List.replicate smOuterHidden.length .dead
                                  let helperReads := Lower.helperOuterReads progMethods props m
                                  let helperProt :=
                                    helperReads.filter fun n =>
                                      match Lower.lastUsesLookup lastUses n with
                                      | some lu => lu > idx && (smHidden.depth? n).isSome
                                      | none    => false
                                  let bodyOuterProtected :=
                                    if helperProt.isEmpty then outerProtected
                                    else outerProtected ++ helperProt
                                  let innerLocalBindings := m.body.map (·.name)
                                  let bodyLastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                                  let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                                  let bodyRawSlots := rawSlots ++ Lower.collectRawSlots m.body
                                  let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                                  let calleeParamNames := m.params.map (·.name)
                                  cases hBody : checkBindingsCF progMethods props calleeParamNames budget' 0
                                          bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts
                                          bodyRawSlots insideBranch bodyArrayElems smHidden tagsArgs ΓCallee ΓCallee m.body
                                          true none false with
                                  | none =>
                                      simp only [pushedSm, smArgs, hideRes, smHidden, smOuterHidden, tagsArgs,
                                        helperReads, helperProt, bodyOuterProtected, innerLocalBindings, bodyLastUses, bodyConstInts,
                                        bodyRawSlots, bodyArrayElems, calleeParamNames, hBody] at hChk; cases hChk
                                  | some stCallee =>
                                      simp only [pushedSm, smArgs, hideRes, smHidden, smOuterHidden, tagsArgs,
                                        helperReads, helperProt, bodyOuterProtected, innerLocalBindings, bodyLastUses, bodyConstInts,
                                        bodyRawSlots, bodyArrayElems, calleeParamNames, hBody] at hChk
                                      cases hDep : opsDepthSafe (Lower.lowerBindingsP progMethods props budget' 0
                                          bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts smHidden m.body
                                          bodyRawSlots insideBranch bodyArrayElems [] true none false).1 pushedSm.length with
                                      | none =>
                                          simp only [pushedSm, smArgs, hideRes, smHidden,
                                            helperReads, helperProt, bodyOuterProtected, innerLocalBindings, bodyLastUses, bodyConstInts,
                                            bodyRawSlots, bodyArrayElems] at hDep
                                          simp only [hDep] at hChk; cases hChk
                                      | some h' =>
                                          simp only [pushedSm, smArgs, hideRes, smHidden,
                                            helperReads, helperProt, bodyOuterProtected, innerLocalBindings, bodyLastUses, bodyConstInts,
                                            bodyRawSlots, bodyArrayElems] at hDep
                                          simp only [hDep] at hChk
                                          by_cases hDrop : (stCallee.sm.drop h' == smOuterHidden) = true
                                          · have hDrop' := hDrop
                                            simp only [smOuterHidden, smHidden, hideRes, smArgs, pushedSm] at hDrop'
                                            simp only [hDrop', ↓reduceIte] at hChk
                                            have hParamFst : ΓCallee.map Prod.fst = m.params.map (·.name) :=
                                              initialParamTypes?_map_fst m.params ΓCallee hΓC
                                            have hArgsLenEq : args.length = ΓCalleePlaceholder.length :=
                                              checkMethodCallArgs_length idx lastUses outerProtected args Γ args ΓCalleePlaceholder [] smPostObj tagsPostObj pushedPlaceholder smOuter tagsOuter hArgs
                                            have hPushedLen : pushedPlaceholder.length = args.length := by
                                              have hL := (loadAndBindArgsLive_sm_eq idx lastUses outerProtected args Γ args ΓCalleePlaceholder [] smPostObj tagsPostObj pushedPlaceholder smOuter tagsOuter hArgs).2
                                              simp only [List.length_nil, Nat.zero_add] at hL
                                              omega
                                            have hPlaceholderFst : ΓCalleePlaceholder.map Prod.fst = (m.params.map (·.name)).map (· ++ "#@arg") := by
                                              rw [← hParamFst]; simp only [ΓCalleePlaceholder, List.map_map]; rfl
                                            have hSmArgsPhEq :
                                                (Lower.loadAndBindArgsLive idx lastUses outerProtected args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
                                                pushedPlaceholder ++ smOuter := by
                                              rw [← hPlaceholderFst]
                                              exact (loadAndBindArgsLive_sm_eq idx lastUses outerProtected args Γ args ΓCalleePlaceholder [] smPostObj tagsPostObj pushedPlaceholder smOuter tagsOuter hArgs).1
                                            have hTakeAll : (m.params.map (·.name)).take args.length = ΓCallee.map Prod.fst := by
                                              rw [← hParamFst, List.take_of_length_le (by simp [ΓCalleePlaceholder] at hArgsLenEq ⊢; omega)]
                                            have hSmArgsEq :
                                                Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse
                                                  (Lower.loadAndBindArgsLive idx lastUses outerProtected args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
                                                smArgs := by
                                              rw [hSmArgsPhEq, hTakeAll, renameTopPrefix_append _ pushedPlaceholder smOuter (by simp [ΓCalleePlaceholder] at hArgsLenEq ⊢; omega)]
                                              simp [smArgs, pushedSm, List.map_reverse]
                                            have hBodySm := lowerBindingsP_sm_eq_of_checkCF progMethods props calleeParamNames budget' 0
                                              bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts
                                              bodyRawSlots insideBranch bodyArrayElems smHidden tagsArgs ΓCallee ΓCallee m.body stCallee
                                              true none false hBody
                                            have hObjPair :
                                                (match sm.depth? obj with
                                                 | some _ => let (toTop, sm1) := Lower.bringToTop sm obj true; (toTop ++ [StackOp.drop], sm1.popN 1)
                                                 | none => ([], sm)) =
                                                ((match sm.depth? obj with
                                                  | some _ => (Lower.bringToTop sm obj true).1 ++ [StackOp.drop]
                                                  | none => []), smPostObj) := by
                                              cases hObj : sm.depth? obj <;> simp [smPostObj, pPostObj, hObj]
                                            have hNoGssBody := bindingsHaveGetStateScript_eq_false_of_checkCF progMethods props calleeParamNames budget' 0
                                              bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts
                                              bodyRawSlots insideBranch bodyArrayElems smHidden tagsArgs ΓCallee ΓCallee true none false m.body stCallee hBody
                                            let bodyRes := Lower.lowerBindingsP progMethods props budget' 0
                                              bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts
                                              smHidden m.body bodyRawSlots insideBranch bodyArrayElems [] true none false
                                            let rTop := match stCallee.sm with | some topName :: _ => topName == lastName | _ => false
                                            let sRes := Lower.renameHelperResidue m.name hiddenNames rTop stCallee.sm
                                            let sBnd := if rTop = true then match sRes with | _ :: rest => some bn :: rest | [] => [] else sRes
                                            let sFin := Lower.unhideCallerSlots hideSuffix sBnd
                                            have hRTopDef : helperResultOnTop m.body.reverse stCallee.sm = rTop := by
                                              unfold helperResultOnTop
                                              rw [hRev]; dsimp only [rTop]
                                              cases stCallee.sm with | nil => rfl | cons s _ => cases s <;> rfl
                                            have hBodyPair : bodyRes = (bodyRes.1, stCallee.sm) :=
                                              Prod.ext rfl hBodySm
                                            rw [lowerValueP_methodCall_some_eq progMethods props budget' idx lastUses outerProtected localBindings
                                              constInts sm bn obj method args rawSlots insideBranch arrayElems inInlinedHelper declaredArm m
                                              hLk hPriv hNoSurplus hNoGssBody _ smPostObj smArgs smHidden hiddenNames hideSuffix
                                              bodyOuterProtected bodyRes.1 stCallee.sm rTop hObjPair hSmArgsEq rfl rfl hBodyPair hRTopDef]
                                            by_cases hDropFin : (sFin.drop h' == smOuter) = true
                                            · have hDropFin' := hDropFin
                                              dsimp only [sFin, sBnd, sRes, rTop, hideSuffix, hiddenNames, hideRes, smArgs, pushedSm] at hDropFin'
                                              simp only [hDropFin', ↓reduceIte] at hChk
                                              by_cases hRT : rTop = true
                                              · have hRT' := hRT; dsimp only [rTop] at hRT'
                                                simp only [hRT', ↓reduceIte] at hChk
                                                split at hChk
                                                · simp only [Option.some.injEq] at hChk; subst hChk
                                                  exact ⟨by simp [hRT, hideSuffix, hiddenNames, hideRes, smArgs, pushedSm], rfl⟩
                                                · cases hChk
                                              · have hRTF : rTop = false := Bool.eq_false_iff.mpr hRT
                                                have hRT' := hRTF; dsimp only [rTop] at hRT'
                                                simp only [hRT', Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                                exact ⟨by simp [hRTF, hideSuffix, hiddenNames, hideRes, smArgs, pushedSm], rfl⟩
                                            · have hDropFinF : (sFin.drop h' == smOuter) = false := Bool.eq_false_iff.mpr hDropFin
                                              dsimp only [sFin, sBnd, sRes, rTop, hideSuffix, hiddenNames, hideRes, smArgs, pushedSm] at hDropFinF
                                              rw [hDropFinF] at hChk; simp at hChk
                                          · have hDrop' := hDrop
                                            simp only [smOuterHidden, smHidden, hideRes, smArgs, pushedSm] at hDrop'
                                            simp only [hDrop', Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
      | updateProp _ _ | getStateScript
      | checkPreimage _ _ _ | deserializeState _ | addOutput _ _ _ | addRawOutput _ _
      | addDataOutput _ _ | arrayLiteral _ | rawScript _ _ _ =>
          simp at hChk
termination_by (budget, sizeOf v, 0)

theorem lowerLoopItersP_sm_eq_of_checkCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat)
    (naturalLU nonFinalLU : List (String × Nat))
    (loopLocal : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (body : List ANFBinding) (iterVar : String) (count : Nat)
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (n : Nat) (start step : Int) (stOut : CFAbstract)
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hChk : checkLoopItersCF progMethods props paramNames budget naturalLU nonFinalLU
              loopLocal constInts rawSlots insideBranch arrayElems
              body iterVar count sm tags Γ ΓP n start step inInlinedHelper declaredArm = some stOut) :
    (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU
       loopLocal constInts body iterVar count sm n rawSlots insideBranch
       arrayElems start step [] inInlinedHelper declaredArm).2 = stOut.sm := by
  cases n with
  | zero =>
      unfold checkLoopItersCF at hChk; simp only [Option.some.injEq] at hChk; subst hChk
      rw [Lower.lowerLoopItersP.eq_1]
  | succ remaining =>
      unfold checkLoopItersCF at hChk
      let lu := if remaining == 0 then naturalLU else nonFinalLU
      let shadowed := sm.countName iterVar
      let smInner := sm.push iterVar
      let tagsInner := .param :: maskParam sm tags iterVar
      let ΓInner := Γ.filter (fun p => p.1 != iterVar)
      let ΓPInner := (iterVar, .tInt) :: ΓP
      cases hBody : checkBindingsCF progMethods props paramNames budget 0 lu [] loopLocal
              constInts rawSlots insideBranch arrayElems smInner tagsInner ΓInner ΓPInner body
              inInlinedHelper declaredArm true with
      | none => simp only [lu, smInner, tagsInner, ΓInner, ΓPInner, hBody] at hChk; cases hChk
      | some stBody =>
          simp only [lu, smInner, tagsInner, ΓInner, ΓPInner, hBody] at hChk
          have hBodySm := lowerBindingsP_sm_eq_of_checkCF progMethods props paramNames budget 0 lu []
            loopLocal constInts rawSlots insideBranch arrayElems smInner tagsInner ΓInner ΓPInner body stBody
            inInlinedHelper declaredArm true hBody
          let ownSlotLeft : Bool :=
            if inInlinedHelper then decide (stBody.sm.countName iterVar > shadowed)
            else (stBody.sm.depth? iterVar).isSome
          let cl := Lower.iterVarCleanup stBody.sm iterVar inInlinedHelper shadowed
          let tagsIter :=
            if ownSlotLeft then
              match stBody.sm.depth? iterVar with
              | some d => stBody.tags.eraseIdx d
              | none   => stBody.tags
            else stBody.tags
          have hClSm : (if ownSlotLeft then
                          match stBody.sm.depth? iterVar with
                          | some d => (stBody.sm.removeAtDepth d, stBody.tags.eraseIdx d)
                          | none   => (stBody.sm, stBody.tags)
                        else (stBody.sm, stBody.tags)) = (cl.2, tagsIter) := by
            unfold cl tagsIter Lower.iterVarCleanup
            by_cases hOwn : ownSlotLeft = true
            · dsimp only [ownSlotLeft] at hOwn ⊢
              simp only [hOwn, ↓reduceIte]
              cases stBody.sm.depth? iterVar <;> rfl
            · have hOwnF : ownSlotLeft = false := Bool.eq_false_iff.mpr hOwn
              dsimp only [ownSlotLeft] at hOwnF ⊢
              simp only [hOwnF, Bool.false_eq_true, ↓reduceIte]
          rw [hClSm] at hChk; dsimp only at hChk
          rw [Lower.lowerLoopItersP.eq_2]; dsimp only
          have hBodySm' :
              (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 = stBody.sm := hBodySm
          have hClEq :
              (Lower.iterVarCleanup
                (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                  smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).2 = cl.2 := by
            rw [hBodySm']
          change (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
            constInts body iterVar count
            (Lower.iterVarCleanup
              (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).2
            remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).2 = stOut.sm
          rw [hClEq]
          exact lowerLoopItersP_sm_eq_of_checkCF progMethods props paramNames budget naturalLU nonFinalLU
            loopLocal constInts rawSlots insideBranch arrayElems body iterVar count cl.2
            (maskParam cl.2 tagsIter iterVar)
            (stBody.Γ.filter (fun p => p.1 != iterVar))
            (stBody.ΓP.filter (fun p => p.1 != iterVar))
            remaining start step stOut inInlinedHelper declaredArm hChk
termination_by (budget, sizeOf body, n)

theorem lowerBindingsP_sm_eq_of_checkCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (bs : List ANFBinding) (stOut : CFAbstract)
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (dropRebinds : Bool := false)
    (hChk : checkBindingsCF progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bs
              inInlinedHelper declaredArm dropRebinds = some stOut) :
    (Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
       localBindings constInts sm bs rawSlots insideBranch arrayElems []
       inInlinedHelper declaredArm dropRebinds).2 = stOut.sm := by
  match bs, hChk with
  | [], hChk =>
      unfold checkBindingsCF at hChk; simp only [Option.some.injEq] at hChk; subst hChk
      rw [Lower.lowerBindingsP.eq_1]
  | (.mk bn v loc) :: rest, hChk =>
      unfold checkBindingsCF at hChk
      cases h1 : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v
              inInlinedHelper declaredArm with
      | none => simp [h1] at hChk
      | some st1 =>
          simp only [h1] at hChk
          have ⟨hSm1, hLb1⟩ := lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn v st1 inInlinedHelper declaredArm h1
          have hNoGss := valueHasGetStateScript_eq_false_of_checkCF progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn inInlinedHelper declaredArm v st1 h1
          rw [Lower.lowerBindingsP.eq_2]; dsimp only
          simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
          rw [hSm1, hLb1]
          cases dropRebinds with
          | true =>
              simp only [↓reduceIte] at hChk ⊢
              exact lowerBindingsP_sm_eq_of_checkCF progMethods props paramNames budget (idx + 1)
                lastUses outerProtected st1.lb constInts rawSlots insideBranch arrayElems
                (Lower.dropRebindPredecessors declaredArm bn st1.sm).2
                (dropRebindPredecessorsTags declaredArm bn st1.sm st1.tags)
                st1.Γ st1.ΓP rest stOut inInlinedHelper declaredArm true hChk
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte] at hChk ⊢
              exact lowerBindingsP_sm_eq_of_checkCF progMethods props paramNames budget (idx + 1)
                lastUses outerProtected st1.lb constInts rawSlots insideBranch arrayElems
                st1.sm st1.tags st1.Γ st1.ΓP rest stOut inInlinedHelper declaredArm false hChk
termination_by (budget, sizeOf bs, 0)

end

/-! ## Standalone `.ifVal` Post-Branch Simulation Theorem -/

private theorem runOps_optElse_eq (eOps : List StackOp) (stk : StackState) :
    (match (if eOps.isEmpty then none else some (eOps ++ [])) with
     | some ops => runOps ops stk
     | none     => .ok stk) = runOps eOps stk := by
  cases eOps with
  | nil => simp [Stack.Eval.runOps_nil]
  | cons op rest => simp

private theorem sim_ifValPost (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (fuel : Nat)
    (condOps : List StackOp) (smBranch : StackMap) (tagsBranch : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (thnOps : List StackOp) (smThn : StackMap)
    (elsOps : List StackOp) (smEls : StackMap)
    (localBindings : List String) (bn cond : String)
    (thn els : List ANFBinding) (results : List String)
    (stThn stEls stOut : CFAbstract)
    (anf : ANF.Eval.State) (stk stk1 : StackState)
    (b : Bool) (rest : List Value)
    (hNotParam : (!paramNames.contains bn) = true)
    (hCondRef : anf.resolveRef cond = some (.vBool b))
    (hCondRun : runOps condOps stk = .ok stk1)
    (hStk1 : stk1.stack = .vBool b :: rest)
    (hAlt1 : stk1.altstack = stk.altstack)
    (hProps1 : stk1.props = stk.props)
    (hOut1 : stk1.outputs = stk.outputs)
    (hPre1 : stk1.preimage = stk.preimage)
    (hInvBranch : StackInvLive smBranch tagsBranch anf { stk1 with stack := rest })
    (hT : TypedEnv Γ anf) (hP : TypedParams ΓP anf)
    (hProps : PropsMatch props anf) (hParams : ParamsBound paramNames anf)
    (hSmThn : smThn = stThn.sm) (hSmEls : smEls = stEls.sm)
    (hOutThn : SimOutcomeCF props paramNames stThn { stk1 with stack := rest }
                 (ANF.Eval.evalBindingsPFuel fuel progMethods anf thn)
                 (runOps thnOps { stk1 with stack := rest }))
    (hOutEls : SimOutcomeCF props paramNames stEls { stk1 with stack := rest }
                 (ANF.Eval.evalBindingsPFuel fuel progMethods anf els)
                 (runOps elsOps { stk1 with stack := rest }))
    (innerProtected : List String := [])
    (hChk : checkIfValPost smBranch tagsBranch Γ ΓP localBindings bn thn els results stThn stEls props innerProtected = some stOut) :
    SimOutcomeCF props paramNames stOut stk
      (do let (val, s') ← ANF.Eval.evalValuePFuel fuel progMethods anf (.ifVal cond thn els results)
          .ok (s'.addBinding bn val))
      (runOps (lowerIfValPost condOps smBranch thnOps smThn elsOps smEls localBindings bn thn els results props innerProtected).1 stk) := by
  subst hSmThn; subst hSmEls
  have hLkCond : ANF.Eval.lookupRef anf cond = .ok (.vBool b) := by
    unfold ANF.Eval.lookupRef; rw [hCondRef]
  let stkBranch : StackState := { stk1 with stack := rest }
  unfold checkIfValPost at hChk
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
              cases hTag : tagsBranch[d]? with
              | none => simp [hDep, hTag] at hChk
              | some tagD =>
                  simp only [hDep, hTag] at hChk
                  by_cases hC : (d' == d && tagD != .dead && stThn.sm.length == smBranch.length + 1) = true
                  · simp only [hC, ↓reduceIte, Option.some.injEq] at hChk
                    subst hChk
                    have hC' := hC
                    rw [Bool.and_eq_true, Bool.and_eq_true, beq_iff_eq, bne_iff_ne, beq_iff_eq] at hC'
                    obtain ⟨⟨rfl, hTagLive⟩, hLenThn⟩ := hC'
                    have ⟨hDLt, hGetSm⟩ := depth?_some_getElem? hDep
                    let elseSynth : List StackOp :=
                      if d' == 0 then [.dup] else if d' == 1 then [.over] else [.pickStruct d']
                    let cleanup : List StackOp :=
                      if d' == 0 then [.nip] else Lower.reconcileRoll (d' + 1) ++ [.drop]
                    let smCleaned : StackMap := (smBranch.removeAtDepth d').push topName
                    have hSmCleanLen : smCleaned.length = smBranch.length := by
                      simp [smCleaned, StackMap.push, removeAtDepth_eq_eraseIdx, List.length_eraseIdx_of_lt hDLt]
                      omega
                    have hRunCondIf :
                        runOps (condOps ++ [.ifOp thnOps (some elseSynth)] ++ cleanup) stk =
                        (do let s2 ← if b then runOps thnOps stkBranch else runOps elseSynth stkBranch
                            runOps cleanup s2) := by
                      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hCondRun]
                      dsimp only
                      rw [runOps_singleton_ifOp thnOps (some elseSynth) b rest stk1 hStk1]
                      cases b with
                      | true =>
                          simp only [↓reduceIte]
                          dsimp only [stkBranch, Bind.bind, Except.bind]
                          cases runOps thnOps { stk1 with stack := rest } <;> rfl
                      | false =>
                          simp only [Bool.false_eq_true, ↓reduceIte]
                          dsimp only [stkBranch, Bind.bind, Except.bind]
                          cases runOps elseSynth { stk1 with stack := rest } <;> rfl
                    rw [hRunCondIf]
                    cases b with
                    | true =>
                        simp only [↓reduceIte]
                        rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT, hTT, hPT, hPrT, hParT, hAltT, hPropsT, hOutT, hPreT⟩ | ⟨e1, e2, hAE, hSE⟩
                        · have hD1LtStk : d' + 1 < stkT.stack.length := by
                            rw [hInvT.lenEq, hLenThn]; omega
                          have hCleanRun := runOps_shadowCleanup (d := d') hD1LtStk
                          have hInvEr := stackInvLive_eraseIdx hInvT (d' + 1)
                          rw [removeAtDepth_eq_eraseIdx] at hInvEr
                          have hLenEr : (stThn.sm.eraseIdx (d' + 1)).length = smCleaned.length := by
                            have hD1Lt : d' + 1 < stThn.sm.length := by omega
                            rw [List.length_eraseIdx_of_lt hD1Lt, hLenThn, hSmCleanLen]; omega
                          have hInvMerge := stackInvLive_merge_left (smOut := smCleaned)
                            (smB := (some topName :: smBranch).eraseIdx (d' + 1))
                            (tagsB := (tagD :: tagsBranch).eraseIdx (d' + 1)) hLenEr hInvEr
                          let valT : Value :=
                            match thn.getLast? with
                            | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                            | none => .vBool true
                          left
                          refine ⟨anfT.addBinding bn valT, { stkT with stack := stkT.stack.eraseIdx (d' + 1) },
                            ?_, ?_,
                            stackInvLive_addBinding_only hInvMerge bn valT,
                            typedEnv_addBinding_filter (typedEnv_intersect_left hTT) bn valT,
                            typedParams_addBinding (typedParams_intersect_left hPT) bn valT,
                            propsMatch_addBinding hPrT bn valT,
                            paramsBound_addBinding hParT bn valT (by simpa using hNotParam),
                            by rw [hAltT, hAlt1], by rw [hPropsT, hProps1],
                            by rw [hOutT, hOut1], by rw [hPreT, hPre1]⟩
                          · rw [evalValuePFuel_ifVal]; simp only [hLkCond, hAT, Bind.bind, Except.bind]
                            cases hL : thn.getLast? with
                            | none => simp [hL, valT]
                            | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hL, hB, Pure.pure, Except.pure, valT]
                          · rw [hST]; exact hCleanRun
                        · right
                          refine ⟨e1, e2, ?_, ?_⟩
                          · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                          · rw [hSE]; rfl
                    | false =>
                        simp only [Bool.false_eq_true, ↓reduceIte]
                        have hDLtStk : d' < stkBranch.stack.length := by rw [hInvBranch.lenEq]; exact hDLt
                        have hGetStk : ∃ v, stkBranch.stack[d']? = some v := by
                          exact ⟨stkBranch.stack[d'], List.getElem?_eq_getElem hDLtStk⟩
                        obtain ⟨vD, hGetStk⟩ := hGetStk
                        have hMatches : tagMatches anf topName vD tagD := by
                          have hSlot := hInvBranch.slotEq d' topName hGetSm
                          rw [hTag] at hSlot
                          unfold tagMatches
                          cases tagD with
                          | dead  => exact absurd rfl hTagLive
                          | ref   => rw [← hSlot]; exact hGetStk
                          | param => rw [← hSlot]; exact hGetStk
                        have ⟨hSynthRun, hInvSynth⟩ := runOps_elseSynth hInvBranch hDep hTag hTagLive hMatches
                        have hD1LtStk : d' + 1 < (stkBranch.push vD).stack.length := by
                          simp only [StackState.push, List.length_cons]; omega
                        have hCleanRun := runOps_shadowCleanup (d := d') hD1LtStk
                        have hInvEr := stackInvLive_eraseIdx hInvSynth (d' + 1)
                        rw [removeAtDepth_eq_eraseIdx] at hInvEr
                        have hLenEr : ((some topName :: smBranch).eraseIdx (d' + 1)).length = smCleaned.length := by
                          have hD1Lt : d' + 1 < (some topName :: smBranch).length := by simp; omega
                          rw [List.length_eraseIdx_of_lt hD1Lt, List.length_cons, hSmCleanLen]; omega
                        have hInvMerge := stackInvLive_merge_right (smOut := smCleaned)
                          (smA := stThn.sm.eraseIdx (d' + 1))
                          (tagsA := stThn.tags.eraseIdx (d' + 1)) hLenEr hInvEr
                        left
                        refine ⟨anf.addBinding bn (.vBool false),
                          { (stkBranch.push vD) with stack := (stkBranch.push vD).stack.eraseIdx (d' + 1) },
                          ?_, ?_,
                          stackInvLive_addBinding_only hInvMerge bn (.vBool false),
                          typedEnv_addBinding_filter (typedEnv_intersect_right hT) bn (.vBool false),
                          typedParams_addBinding (typedParams_intersect_right hP) bn (.vBool false),
                          propsMatch_addBinding hProps bn (.vBool false),
                          paramsBound_addBinding hParams bn (.vBool false) (by simpa using hNotParam),
                          hAlt1, hProps1, hOut1, hPre1⟩
                        · rw [evalValuePFuel_ifVal]; simp [hLkCond, ANF.Eval.evalBindingsPFuel.eq_1, Bind.bind, Except.bind]
                        · rw [hSynthRun]; exact hCleanRun
                  · simp [hC] at hChk
  | none =>
      simp only [hSr] at hChk ⊢
      let dropsForEls := Lower.consumedNamesMulti smBranch stEls.sm stThn.sm
      let dropsForThn := Lower.consumedNamesMulti smBranch stThn.sm stEls.sm
      let inhOrder := Lower.parentOrder smBranch (Lower.removeConsumedAtDepths stThn.sm dropsForThn).2
      cases hElsRm : reconcileAndAlignArmTags smBranch inhOrder stEls.sm stEls.tags dropsForEls with
      | none => simp only [dropsForEls, dropsForThn, inhOrder, hElsRm] at hChk; cases hChk
      | some pEls =>
          rcases pEls with ⟨smElsAfter, tagsElsAfter⟩
          cases hThnRm : reconcileAndAlignArmTags smBranch inhOrder stThn.sm stThn.tags dropsForThn with
          | none => simp only [dropsForEls, dropsForThn, inhOrder, hElsRm, hThnRm] at hChk; cases hChk
          | some pThn =>
              rcases pThn with ⟨smThnAfter, tagsThnAfter⟩
              simp only [dropsForEls, dropsForThn, inhOrder, hElsRm, hThnRm] at hChk
              have hElsRmEq : (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2 = smElsAfter :=
                reconcileAndAlignArm_snd_eq hElsRm
              have hThnRmEq : (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2 = smThnAfter :=
                reconcileAndAlignArm_snd_eq hThnRm
              cases results with
              | nil =>
                  cases els with
                  | nil =>
                      dsimp only at hChk ⊢
                      have hPadsEq : (([] : List String).isEmpty && !thn.isEmpty && !([] : List ANFBinding).isEmpty) = false := by simp
                      let inhModel := Lower.inheritedModel smBranch smThnAfter
                      let pEP := padArmTags false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length)
                        smElsAfter tagsElsAfter
                      let pTP := padArmTags false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length)
                        smThnAfter tagsThnAfter
                      let smThnPad := pTP.1
                      let tagsThnPad := pTP.2
                      let smElsPad := pEP.1
                      let tagsElsPad := pEP.2
                      let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnPad)
                      let elsCleanupOps := (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1
                      let thnCleanupOps := (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1
                      let extraEls := (Lower.padArm false (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter).1
                      let extraThn := (Lower.padArm false (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1
                      have hThnPadSnd :=
                        padArm_snd_eq false (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                          (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter
                      rw [hPadsEq, hElsRmEq, hThnRmEq, hThnPadSnd]
                      cases hMulti : Lower.ifWithoutElseMultiResults smParentReconciled smThnAfter with
                      | some k =>
                          dsimp only [smParentReconciled, smThnPad, pTP, inhModel] at hMulti
                          rw [hMulti] at hChk
                          dsimp only at hChk ⊢
                          let pEC := ifWithoutElseCopyPadTags smThnAfter
                            (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter
                          let smElsCopy := pEC.1
                          let tagsElsCopy := pEC.2
                          let armNames := Lower.armResultNames smThnAfter bn k
                          let smWith := armNames.foldl StackMap.push smParentReconciled
                          let padOps := (Lower.ifWithoutElseCopyPad smThnAfter (smThnAfter.length - smElsAfter.length) smElsAfter).1
                          let adoptOps := (Lower.adoptDeclaredResults smParentReconciled armNames).1
                          change (if smThnPad.length == smWith.length && smElsCopy.length == smWith.length then
                            match adoptDeclaredTags smParentReconciled
                              (mergeSlotTags smWith smThnPad tagsThnPad smElsCopy tagsElsCopy) armNames with
                            | none => none
                            | some (smPostIf, tagsPostIf) =>
                                some ⟨smPostIf, maskRef smPostIf tagsPostIf bn,
                                      (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                      intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                            else none) = some stOut at hChk
                          by_cases hLenOk : (smThnPad.length == smWith.length && smElsCopy.length == smWith.length) = true
                          · simp only [hLenOk, ↓reduceIte] at hChk
                            cases hAdopt : adoptDeclaredTags smParentReconciled
                                (mergeSlotTags smWith smThnPad tagsThnPad smElsCopy tagsElsCopy) armNames with
                            | none => simp [hAdopt] at hChk
                            | some pAd =>
                                rcases pAd with ⟨smPostIf, tagsPostIf⟩
                                simp only [hAdopt, Option.some.injEq] at hChk
                                subst hChk
                                rw [Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at hLenOk
                                obtain ⟨hLenT, hLenE⟩ := hLenOk
                                have hRunMulti :
                                    runOps (condOps ++
                                      [.ifOp ((thnOps ++ thnCleanupOps ++ extraThn) ++ [])
                                         (some ((elsOps ++ elsCleanupOps ++ padOps) ++ []))] ++ adoptOps) stk =
                                    (do let sMid ← if b then runOps (thnOps ++ thnCleanupOps ++ extraThn) stkBranch
                                                   else runOps (elsOps ++ elsCleanupOps ++ padOps) stkBranch
                                        runOps adoptOps sMid) := by
                                  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hCondRun]
                                  dsimp only
                                  rw [runOps_singleton_ifOp _ _ b rest stk1 hStk1]
                                  cases b <;> (simp only [↓reduceIte, Bool.false_eq_true, List.append_nil, stkBranch, Bind.bind, Except.bind]; cases runOps _ _ <;> rfl)
                                change SimOutcomeCF props paramNames _ stk _
                                  (runOps (condOps ++
                                    [.ifOp ((thnOps ++ thnCleanupOps ++ extraThn) ++ [])
                                       (some ((elsOps ++ elsCleanupOps ++ padOps) ++ []))] ++ adoptOps) stk)
                                rw [hRunMulti]
                                cases b with
                                | true =>
                                    simp only [↓reduceIte]
                                    rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT, hTT, hPT, hPrT, hParT, hAltT, hPropsT, hOutT, hPreT⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                        runOps_reconcileAndAlignArm hInvT hThnRm
                                      have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                        runOps_padArm false (smThnAfter == inhModel)
                                          (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkA hInvA
                                      have hInvWith := stackInvLive_merge_left (smOut := smWith)
                                        (smB := smElsCopy) (tagsB := tagsElsCopy) hLenT hInvP
                                      have ⟨_, stkF, hRunAd, hAltF, hPrF, hOutF, hPreF, hInvF⟩ :=
                                        runOps_adoptDeclaredResults hInvWith hAdopt
                                      let valT : Value :=
                                        match thn.getLast? with
                                        | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                        | none => .vBool true
                                      left
                                      refine ⟨anfT.addBinding bn valT, stkF, ?_, ?_,
                                        stackInvLive_addBinding_only hInvF bn valT,
                                        typedEnv_addBinding_filter (typedEnv_intersect_left hTT) bn valT,
                                        typedParams_addBinding (typedParams_intersect_left hPT) bn valT,
                                        propsMatch_addBinding hPrT bn valT,
                                        paramsBound_addBinding hParT bn valT (by simpa using hNotParam),
                                        by rw [hAltF, hAltP, hAltA, hAltT, hAlt1],
                                        by rw [hPrF, hPrP, hPrA, hPropsT, hProps1],
                                        by rw [hOutF, hOutP, hOutA, hOutT, hOut1],
                                        by rw [hPreF, hPreP, hPreA, hPreT, hPre1]⟩
                                      · rw [evalValuePFuel_ifVal]; simp only [hLkCond, hAT, Bind.bind, Except.bind]
                                        cases hL : thn.getLast? with
                                        | none => simp [hL, valT]
                                        | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hL, hB, Pure.pure, Except.pure, valT]
                                      · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hST]
                                        dsimp only; rw [hRunA]; dsimp only [extraThn]; rw [hRunP]; exact hRunAd
                                    · right
                                      refine ⟨e1, e2, ?_, ?_⟩
                                      · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]; rfl
                                | false =>
                                    simp only [Bool.false_eq_true, ↓reduceIte]
                                    rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE, hTE, hPE, hPrE, hParE, hAltE, hPropsE, hOutE, hPreE⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                        runOps_reconcileAndAlignArm hInvE hElsRm
                                      have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                        runOps_ifWithoutElseCopyPad smThnAfter
                                          (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter anfE stkA hInvA
                                      have hInvWith := stackInvLive_merge_right (smOut := smWith)
                                        (smA := smThnPad) (tagsA := tagsThnPad) hLenE hInvP
                                      have ⟨_, stkF, hRunAd, hAltF, hPrF, hOutF, hPreF, hInvF⟩ :=
                                        runOps_adoptDeclaredResults hInvWith hAdopt
                                      left
                                      refine ⟨anfE.addBinding bn (.vBool false), stkF, ?_, ?_,
                                        stackInvLive_addBinding_only hInvF bn (.vBool false),
                                        typedEnv_addBinding_filter (typedEnv_intersect_right hTE) bn (.vBool false),
                                        typedParams_addBinding (typedParams_intersect_right hPE) bn (.vBool false),
                                        propsMatch_addBinding hPrE bn (.vBool false),
                                        paramsBound_addBinding hParE bn (.vBool false) (by simpa using hNotParam),
                                        by rw [hAltF, hAltP, hAltA, hAltE, hAlt1],
                                        by rw [hPrF, hPrP, hPrA, hPropsE, hProps1],
                                        by rw [hOutF, hOutP, hOutA, hOutE, hOut1],
                                        by rw [hPreF, hPreP, hPreA, hPreE, hPre1]⟩
                                      · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                        dsimp only; rw [hRunA]; dsimp only [padOps]; rw [hRunP]; exact hRunAd
                                    · right
                                      refine ⟨e1, e2, ?_, ?_⟩
                                      · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]; rfl
                          · simp [hLenOk] at hChk
                      | none =>
                          dsimp only [smParentReconciled, smThnPad, pTP, inhModel] at hMulti
                          rw [hMulti] at hChk
                          dsimp only at hChk ⊢
                          cases hCopy : Lower.ifWithoutElseCopy bn smParentReconciled smThnAfter smElsAfter with
                          | some tri =>
                              rcases tri with ⟨vd, staleD, nm⟩
                              dsimp only [smParentReconciled, smThnPad, pTP, inhModel] at hCopy
                              rw [hCopy] at hChk
                              dsimp only at hChk ⊢
                              cases hDep : smElsAfter.depth? nm with
                              | none => rw [hDep] at hChk; cases hChk
                              | some vd' =>
                                  rw [hDep] at hChk; dsimp only at hChk
                                  let smWith := smParentReconciled.push nm
                                  change (if (vd' == vd && decide (staleD < smWith.length) &&
                                      smThnPad.length == smWith.length &&
                                      smElsAfter.length + 1 == smWith.length) = true
                                    then some ⟨smWith.removeAtDepth staleD,
                                      maskRef (smWith.removeAtDepth staleD)
                                        ((mergeSlotTags smWith smThnPad tagsThnPad (smElsAfter.push nm)
                                          (tagsElsAfter.getD vd .dead :: tagsElsAfter)).eraseIdx staleD) bn,
                                      (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                      intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                                    else none) = some stOut at hChk
                                  by_cases hC : (vd' == vd && decide (staleD < smWith.length) &&
                                      smThnPad.length == smWith.length &&
                                      smElsAfter.length + 1 == smWith.length) = true
                                  · rw [if_pos hC] at hChk
                                    simp only [Option.some.injEq] at hChk
                                    subst hChk
                                    have hC' := hC
                                    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hC'
                                    obtain ⟨⟨⟨rfl, hStaleLt⟩, hLenT⟩, hLenE⟩ := hC'
                                    let copyOps : List StackOp :=
                                      if vd' == 0 then [.dup] else if vd' == 1 then [.over] else [.pickStruct vd']
                                    let cleanupOps : List StackOp :=
                                      if staleD == 1 then [.nip] else Lower.reconcileRoll staleD ++ [.drop]
                                    have hRunCopy :
                                        runOps (condOps ++
                                          [.ifOp ((thnOps ++ thnCleanupOps ++ extraThn) ++ [])
                                             (some ((elsOps ++ elsCleanupOps ++ copyOps) ++ []))] ++ cleanupOps) stk =
                                        (do let sMid ← if b then runOps (thnOps ++ thnCleanupOps ++ extraThn) stkBranch
                                                       else runOps (elsOps ++ elsCleanupOps ++ copyOps) stkBranch
                                            runOps cleanupOps sMid) := by
                                      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hCondRun]
                                      dsimp only
                                      rw [runOps_singleton_ifOp _ _ b rest stk1 hStk1]
                                      cases b <;> (simp only [↓reduceIte, Bool.false_eq_true, List.append_nil, stkBranch, Bind.bind, Except.bind]; cases runOps _ _ <;> rfl)
                                    have hRunClean : ∀ (sMid : StackState), staleD < sMid.stack.length →
                                        runOps cleanupOps sMid = .ok { sMid with stack := sMid.stack.eraseIdx staleD } := by
                                      intro sMid hLt
                                      dsimp only [cleanupOps]
                                      by_cases h1 : staleD = 1
                                      · subst h1
                                        simp only [beq_self_eq_true, ↓reduceIte]
                                        cases hS : sMid.stack with
                                        | nil => simp [hS] at hLt
                                        | cons v0 r1 =>
                                            cases r1 with
                                            | nil => simp [hS] at hLt
                                            | cons v1 r2 => simp [runOps, stepNonIf, Stack.Eval.applyNip, hS]
                                      · have hF : (staleD == 1) = false := beq_false_of_ne h1
                                        simp only [hF, Bool.false_eq_true, ↓reduceIte]
                                        exact runOps_reconcileRoll_drop hLt
                                    change SimOutcomeCF props paramNames _ stk _
                                      (runOps (condOps ++
                                        [.ifOp ((thnOps ++ thnCleanupOps ++ extraThn) ++ [])
                                           (some ((elsOps ++ elsCleanupOps ++ copyOps) ++ []))] ++ cleanupOps) stk)
                                    rw [hRunCopy]
                                    cases b with
                                    | true =>
                                        simp only [↓reduceIte]
                                        rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT, hTT, hPT, hPrT, hParT, hAltT, hPropsT, hOutT, hPreT⟩ | ⟨e1, e2, hAE, hSE⟩
                                        · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                            runOps_reconcileAndAlignArm hInvT hThnRm
                                          have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                            runOps_padArm false (smThnAfter == inhModel)
                                              (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkA hInvA
                                          have hInvWith := stackInvLive_merge_left (smOut := smWith)
                                            (smB := smElsAfter.push nm) (tagsB := tagsElsAfter.getD vd' .dead :: tagsElsAfter) hLenT hInvP
                                          have hStaleStk : staleD < stkP.stack.length := by rw [hInvWith.lenEq]; exact hStaleLt
                                          have hInvEr := stackInvLive_eraseIdx hInvWith staleD
                                          let valT : Value :=
                                            match thn.getLast? with
                                            | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                            | none => .vBool true
                                          left
                                          refine ⟨anfT.addBinding bn valT, { stkP with stack := stkP.stack.eraseIdx staleD }, ?_, ?_,
                                            stackInvLive_addBinding_only hInvEr bn valT,
                                            typedEnv_addBinding_filter (typedEnv_intersect_left hTT) bn valT,
                                            typedParams_addBinding (typedParams_intersect_left hPT) bn valT,
                                            propsMatch_addBinding hPrT bn valT,
                                            paramsBound_addBinding hParT bn valT (by simpa using hNotParam),
                                            by rw [hAltP, hAltA, hAltT, hAlt1],
                                            by rw [hPrP, hPrA, hPropsT, hProps1],
                                            by rw [hOutP, hOutA, hOutT, hOut1],
                                            by rw [hPreP, hPreA, hPreT, hPre1]⟩
                                          · rw [evalValuePFuel_ifVal]; simp only [hLkCond, hAT, Bind.bind, Except.bind]
                                            cases hL : thn.getLast? with
                                            | none => simp [hL, valT]
                                            | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hL, hB, Pure.pure, Except.pure, valT]
                                          · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hST]
                                            dsimp only; rw [hRunA]; dsimp only [extraThn]; rw [hRunP]; exact hRunClean stkP hStaleStk
                                        · right
                                          refine ⟨e1, e2, ?_, ?_⟩
                                          · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                          · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]; rfl
                                    | false =>
                                        simp only [Bool.false_eq_true, ↓reduceIte]
                                        rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE, hTE, hPE, hPrE, hParE, hAltE, hPropsE, hOutE, hPreE⟩ | ⟨e1, e2, hAE, hSE⟩
                                        · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                            runOps_reconcileAndAlignArm hInvE hElsRm
                                          obtain ⟨vC, hRunC, hInvC⟩ := runOps_copySlotAtDepth hInvA hDep
                                          have hLenC : (smElsAfter.push nm).length = smWith.length := by
                                            simp [StackMap.push]; exact hLenE
                                          have hInvWith := stackInvLive_merge_right (smOut := smWith)
                                            (smA := smThnPad) (tagsA := tagsThnPad) hLenC hInvC
                                          have hStaleStk : staleD < (stkA.push vC).stack.length := by rw [hInvWith.lenEq]; exact hStaleLt
                                          have hInvEr := stackInvLive_eraseIdx hInvWith staleD
                                          left
                                          refine ⟨anfE.addBinding bn (.vBool false), { stkA.push vC with stack := (stkA.push vC).stack.eraseIdx staleD }, ?_, ?_,
                                            stackInvLive_addBinding_only hInvEr bn (.vBool false),
                                            typedEnv_addBinding_filter (typedEnv_intersect_right hTE) bn (.vBool false),
                                            typedParams_addBinding (typedParams_intersect_right hPE) bn (.vBool false),
                                            propsMatch_addBinding hPrE bn (.vBool false),
                                            paramsBound_addBinding hParE bn (.vBool false) (by simpa using hNotParam),
                                            by simp [StackState.push, hAltA, hAltE, hAlt1],
                                            by simp [StackState.push, hPrA, hPropsE, hProps1],
                                            by simp [StackState.push, hOutA, hOutE, hOut1],
                                            by simp [StackState.push, hPreA, hPreE, hPre1]⟩
                                          · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                          · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                            dsimp only; rw [hRunA]; dsimp only [copyOps]; rw [hRunC]; exact hRunClean (stkA.push vC) hStaleStk
                                        · right
                                          refine ⟨e1, e2, ?_, ?_⟩
                                          · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                          · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]; rfl
                                  · rw [if_neg hC] at hChk; cases hChk
                          | none =>
                              dsimp only [smParentReconciled, smThnPad, pTP, inhModel] at hCopy
                              rw [hCopy] at hChk
                              dsimp only at hChk ⊢
                              change (if (!(decide (smThnPad.length > smParentReconciled.length)) &&
                                  smThnPad.length == smParentReconciled.length &&
                                  smElsPad.length == smParentReconciled.length) = true
                                then some ⟨smParentReconciled,
                                  maskRef smParentReconciled (mergeSlotTags smParentReconciled smThnPad tagsThnPad smElsPad tagsElsPad) bn,
                                  (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                  intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                                else if (smThnPad.length == smParentReconciled.length + 1 &&
                                         smElsPad.length == smParentReconciled.length + 1 &&
                                         !Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad smElsPad) = true then
                                  match smThnPad, smElsPad, tagsThnPad, tagsElsPad with
                                  | _ :: smTailT, _ :: smTailE, _ :: tTailT, _ :: tTailE =>
                                      let tagsTail := mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE
                                      some ⟨smParentReconciled.push bn,
                                            .dead :: maskRef smParentReconciled tagsTail bn,
                                            (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                            intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                                  | _, _, _, _ => none
                                else none) = some stOut at hChk
                              by_cases hC : (!(decide (smThnPad.length > smParentReconciled.length)) &&
                                  smThnPad.length == smParentReconciled.length &&
                                  smElsPad.length == smParentReconciled.length) = true
                              · rw [if_pos hC] at hChk
                                simp only [Option.some.injEq] at hChk
                                subst hChk
                                simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not, beq_iff_eq] at hC
                                obtain ⟨⟨hNotGt, hLenT⟩, hLenE⟩ := hC
                                have hNotGt' : ¬((padArmTags false (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                                    (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).1.length >
                                    (Lower.removeNames smBranch (Lower.lostNamesMulti smBranch
                                      (padArmTags false (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                                        (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).1)).length) := hNotGt
                                rw [if_neg (by intro h; exact hNotGt' (of_decide_eq_true (Bool.and_eq_true _ _ |>.mp h).1))]
                                have hRunStmt :
                                    runOps (condOps ++ [.ifOp ((thnOps ++ thnCleanupOps ++ extraThn) ++ [])
                                      (if (elsOps ++ elsCleanupOps ++ extraEls).isEmpty then none
                                       else some ((elsOps ++ elsCleanupOps ++ extraEls) ++ []))]) stk =
                                    if b then runOps (thnOps ++ thnCleanupOps ++ extraThn) stkBranch
                                    else runOps (elsOps ++ elsCleanupOps ++ extraEls) stkBranch := by
                                  rw [Stack.Eval.runOps_append, hCondRun]
                                  dsimp only
                                  rw [runOps_singleton_ifOp _ _ b rest stk1 hStk1]
                                  cases b with
                                  | true => simp [stkBranch]
                                  | false =>
                                      simp only [Bool.false_eq_true, ↓reduceIte]
                                      exact runOps_optElse_eq _ stkBranch
                                change SimOutcomeCF props paramNames _ stk _
                                  (runOps (condOps ++ [.ifOp ((thnOps ++ thnCleanupOps ++ extraThn) ++ [])
                                    (if (elsOps ++ elsCleanupOps ++ extraEls).isEmpty then none
                                     else some ((elsOps ++ elsCleanupOps ++ extraEls) ++ []))]) stk)
                                rw [hRunStmt]
                                cases b with
                                | true =>
                                    simp only [↓reduceIte]
                                    rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT, hTT, hPT, hPrT, hParT, hAltT, hPropsT, hOutT, hPreT⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                        runOps_reconcileAndAlignArm hInvT hThnRm
                                      have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                        runOps_padArm false (smThnAfter == inhModel)
                                          (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkA hInvA
                                      have hInvMerge := stackInvLive_merge_left (smOut := smParentReconciled)
                                        (smB := smElsPad) (tagsB := tagsElsPad) hLenT hInvP
                                      let valT : Value :=
                                        match thn.getLast? with
                                        | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                        | none => .vBool true
                                      left
                                      refine ⟨anfT.addBinding bn valT, stkP, ?_, ?_,
                                        stackInvLive_addBinding_only hInvMerge bn valT,
                                        typedEnv_addBinding_filter (typedEnv_intersect_left hTT) bn valT,
                                        typedParams_addBinding (typedParams_intersect_left hPT) bn valT,
                                        propsMatch_addBinding hPrT bn valT,
                                        paramsBound_addBinding hParT bn valT (by simpa using hNotParam),
                                        by rw [hAltP, hAltA, hAltT, hAlt1],
                                        by rw [hPrP, hPrA, hPropsT, hProps1],
                                        by rw [hOutP, hOutA, hOutT, hOut1],
                                        by rw [hPreP, hPreA, hPreT, hPre1]⟩
                                      · rw [evalValuePFuel_ifVal]; simp only [hLkCond, hAT, Bind.bind, Except.bind]
                                        cases hL : thn.getLast? with
                                        | none => simp [hL, valT]
                                        | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hL, hB, Pure.pure, Except.pure, valT]
                                      · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hST]
                                        dsimp only; rw [hRunA]; exact hRunP
                                    · right
                                      refine ⟨e1, e2, ?_, ?_⟩
                                      · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                | false =>
                                    simp only [Bool.false_eq_true, ↓reduceIte]
                                    rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE, hTE, hPE, hPrE, hParE, hAltE, hPropsE, hOutE, hPreE⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                        runOps_reconcileAndAlignArm hInvE hElsRm
                                      have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                        runOps_padArm false (smElsAfter == inhModel)
                                          (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter anfE stkA hInvA
                                      have hInvMerge := stackInvLive_merge_right (smOut := smParentReconciled)
                                        (smA := smThnPad) (tagsA := tagsThnPad) hLenE hInvP
                                      left
                                      refine ⟨anfE.addBinding bn (.vBool false), stkP, ?_, ?_,
                                        stackInvLive_addBinding_only hInvMerge bn (.vBool false),
                                        typedEnv_addBinding_filter (typedEnv_intersect_right hTE) bn (.vBool false),
                                        typedParams_addBinding (typedParams_intersect_right hPE) bn (.vBool false),
                                        propsMatch_addBinding hPrE bn (.vBool false),
                                        paramsBound_addBinding hParE bn (.vBool false) (by simpa using hNotParam),
                                        by rw [hAltP, hAltA, hAltE, hAlt1],
                                        by rw [hPrP, hPrA, hPropsE, hProps1],
                                        by rw [hOutP, hOutA, hOutE, hOut1],
                                        by rw [hPreP, hPreA, hPreE, hPre1]⟩
                                      · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                        dsimp only; rw [hRunA]; exact hRunP
                                    · right
                                      refine ⟨e1, e2, ?_, ?_⟩
                                      · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                      · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                              · rw [if_neg hC] at hChk
                                by_cases hC2 : (smThnPad.length == smParentReconciled.length + 1 &&
                                    smElsPad.length == smParentReconciled.length + 1 &&
                                    !Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad smElsPad) = true
                                · rw [if_pos hC2] at hChk
                                  have hC2' := hC2
                                  simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hC2'
                                  obtain ⟨⟨hLenT1, hLenE1⟩, hStaleF⟩ := hC2'
                                  cases hTP : smThnPad with
                                  | nil => simp [hTP] at hChk
                                  | cons hT0 smTailT =>
                                    cases hEP : smElsPad with
                                    | nil => simp [hTP, hEP] at hChk
                                    | cons hE0 smTailE =>
                                      cases hTTg : tagsThnPad with
                                      | nil => simp [hTP, hEP, hTTg] at hChk
                                      | cons tgT tTailT =>
                                        cases hETg : tagsElsPad with
                                        | nil => simp [hTP, hEP, hTTg, hETg] at hChk
                                        | cons tgE tTailE =>
                                          simp only [hTP, hEP, hTTg, hETg, Option.some.injEq] at hChk
                                          subst hChk
                                          have hLenTT : smTailT.length = smParentReconciled.length := by
                                            rw [hTP] at hLenT1; simp only [List.length_cons] at hLenT1; omega
                                          have hLenTE : smTailE.length = smParentReconciled.length := by
                                            rw [hEP] at hLenE1; simp only [List.length_cons] at hLenE1; omega
                                          have hStaleF' : Lower.hasStaleFallbackAdopt props bn innerProtected
                                              (Lower.removeNames smBranch (Lower.lostNamesMulti smBranch
                                                (padArmTags false (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                                                  (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).1))
                                              (padArmTags false (smThnAfter == Lower.inheritedModel smBranch smThnAfter)
                                                (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter).1
                                              (padArmTags false (smElsAfter == Lower.inheritedModel smBranch smThnAfter)
                                                (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter).1 = false := hStaleF
                                          have hElsPadEq' : (Lower.padArm false (smElsAfter == Lower.inheritedModel smBranch smThnAfter)
                                              (smThnAfter.length - smElsAfter.length) smElsAfter).2 =
                                              (padArmTags false (smElsAfter == Lower.inheritedModel smBranch smThnAfter)
                                              (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter).1 :=
                                            padArm_snd_eq _ _ _ _ _
                                          rw [hElsPadEq']
                                          simp only [hStaleF', Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                                          have hRunStmt :
                                              runOps (condOps ++ [.ifOp ((thnOps ++ thnCleanupOps ++ extraThn) ++ [])
                                                (if (elsOps ++ elsCleanupOps ++ extraEls).isEmpty then none
                                                 else some ((elsOps ++ elsCleanupOps ++ extraEls) ++ []))]) stk =
                                              if b then runOps (thnOps ++ thnCleanupOps ++ extraThn) stkBranch
                                              else runOps (elsOps ++ elsCleanupOps ++ extraEls) stkBranch := by
                                            rw [Stack.Eval.runOps_append, hCondRun]
                                            dsimp only
                                            rw [runOps_singleton_ifOp _ _ b rest stk1 hStk1]
                                            cases b with
                                            | true => simp [stkBranch]
                                            | false =>
                                                simp only [Bool.false_eq_true, ↓reduceIte]
                                                exact runOps_optElse_eq _ stkBranch
                                          change SimOutcomeCF props paramNames _ stk _
                                            (runOps (condOps ++ [.ifOp ((thnOps ++ thnCleanupOps ++ extraThn) ++ [])
                                              (if (elsOps ++ elsCleanupOps ++ extraEls).isEmpty then none
                                               else some ((elsOps ++ elsCleanupOps ++ extraEls) ++ []))]) stk)
                                          rw [hRunStmt]
                                          cases b with
                                          | true =>
                                              simp only [↓reduceIte]
                                              rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT, hTT, hPT, hPrT, hParT, hAltT, hPropsT, hOutT, hPreT⟩ | ⟨e1, e2, hAE, hSE⟩
                                              · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                                  runOps_reconcileAndAlignArm hInvT hThnRm
                                                have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                                  runOps_padArm false (smThnAfter == inhModel)
                                                    (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkA hInvA
                                                have hInvP' : StackInvLive (hT0 :: smTailT) (tgT :: tTailT) anfT stkP := by
                                                  simpa only [smThnPad, tagsThnPad, pTP, hTP, hTTg] using hInvP
                                                have hStkCons : ∃ vTop stkRest, stkP.stack = vTop :: stkRest := by
                                                  cases hS : stkP.stack with
                                                  | nil => have hL := hInvP'.lenEq; simp [hS] at hL
                                                  | cons vTop stkRest => exact ⟨vTop, stkRest, rfl⟩
                                                obtain ⟨vTop, stkRest, hStkCons⟩ := hStkCons
                                                have hInvTail : StackInvLive smParentReconciled
                                                    (mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE)
                                                    anfT { stkP with stack := stkRest } :=
                                                  stackInvLive_merge_left hLenTT
                                                    (by simpa [StackMap.popN, hStkCons] using stackInvLive_popN hInvP' 1)
                                                let valT : Value :=
                                                  match thn.getLast? with
                                                  | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                                  | none => .vBool true
                                                have hInvOut : StackInvLive (smParentReconciled.push bn)
                                                    (.dead :: maskRef smParentReconciled (mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE) bn)
                                                    (anfT.addBinding bn valT) stkP := by
                                                  have h1 := stackInvLive_addBinding_only hInvTail bn valT
                                                  have h2 := stackInvLive_push h1 bn .dead vTop trivial
                                                  have hStkEq : ({ stkP with stack := stkRest }).push vTop = stkP := by
                                                    cases stkP; simp only at hStkCons; subst hStkCons; rfl
                                                  rwa [hStkEq] at h2
                                                left
                                                refine ⟨anfT.addBinding bn valT, stkP, ?_, ?_, hInvOut,
                                                  typedEnv_addBinding_filter (typedEnv_intersect_left hTT) bn valT,
                                                  typedParams_addBinding (typedParams_intersect_left hPT) bn valT,
                                                  propsMatch_addBinding hPrT bn valT,
                                                  paramsBound_addBinding hParT bn valT (by simpa using hNotParam),
                                                  by rw [hAltP, hAltA, hAltT, hAlt1],
                                                  by rw [hPrP, hPrA, hPropsT, hProps1],
                                                  by rw [hOutP, hOutA, hOutT, hOut1],
                                                  by rw [hPreP, hPreA, hPreT, hPre1]⟩
                                                · rw [evalValuePFuel_ifVal]; simp only [hLkCond, hAT, Bind.bind, Except.bind]
                                                  cases hL : thn.getLast? with
                                                  | none => simp [hL, valT]
                                                  | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hL, hB, Pure.pure, Except.pure, valT]
                                                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hST]
                                                  dsimp only; rw [hRunA]; exact hRunP
                                              · right
                                                refine ⟨e1, e2, ?_, ?_⟩
                                                · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                          | false =>
                                              simp only [Bool.false_eq_true, ↓reduceIte]
                                              rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE, hTE, hPE, hPrE, hParE, hAltE, hPropsE, hOutE, hPreE⟩ | ⟨e1, e2, hAE, hSE⟩
                                              · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                                  runOps_reconcileAndAlignArm hInvE hElsRm
                                                have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                                  runOps_padArm false (smElsAfter == inhModel)
                                                    (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter anfE stkA hInvA
                                                have hInvP' : StackInvLive (hE0 :: smTailE) (tgE :: tTailE) anfE stkP := by
                                                  simpa only [smElsPad, tagsElsPad, pEP, hEP, hETg] using hInvP
                                                have hStkCons : ∃ vTop stkRest, stkP.stack = vTop :: stkRest := by
                                                  cases hS : stkP.stack with
                                                  | nil => have hL := hInvP'.lenEq; simp [hS] at hL
                                                  | cons vTop stkRest => exact ⟨vTop, stkRest, rfl⟩
                                                obtain ⟨vTop, stkRest, hStkCons⟩ := hStkCons
                                                have hInvTail : StackInvLive smParentReconciled
                                                    (mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE)
                                                    anfE { stkP with stack := stkRest } :=
                                                  stackInvLive_merge_right hLenTE
                                                    (by simpa [StackMap.popN, hStkCons] using stackInvLive_popN hInvP' 1)
                                                have hInvOut : StackInvLive (smParentReconciled.push bn)
                                                    (.dead :: maskRef smParentReconciled (mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE) bn)
                                                    (anfE.addBinding bn (.vBool false)) stkP := by
                                                  have h1 := stackInvLive_addBinding_only hInvTail bn (.vBool false)
                                                  have h2 := stackInvLive_push h1 bn .dead vTop trivial
                                                  have hStkEq : ({ stkP with stack := stkRest }).push vTop = stkP := by
                                                    cases stkP; simp only at hStkCons; subst hStkCons; rfl
                                                  rwa [hStkEq] at h2
                                                left
                                                refine ⟨anfE.addBinding bn (.vBool false), stkP, ?_, ?_, hInvOut,
                                                  typedEnv_addBinding_filter (typedEnv_intersect_right hTE) bn (.vBool false),
                                                  typedParams_addBinding (typedParams_intersect_right hPE) bn (.vBool false),
                                                  propsMatch_addBinding hPrE bn (.vBool false),
                                                  paramsBound_addBinding hParE bn (.vBool false) (by simpa using hNotParam),
                                                  by rw [hAltP, hAltA, hAltE, hAlt1],
                                                  by rw [hPrP, hPrA, hPropsE, hProps1],
                                                  by rw [hOutP, hOutA, hOutE, hOut1],
                                                  by rw [hPreP, hPreA, hPreE, hPre1]⟩
                                                · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                                  dsimp only; rw [hRunA]; exact hRunP
                                              · right
                                                refine ⟨e1, e2, ?_, ?_⟩
                                                · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                · rw [if_neg hC2] at hChk; cases hChk
                  | cons e0 es =>
                      dsimp only at hChk ⊢
                      have hPadsEq : (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty) = !thn.isEmpty := by simp
                      let inhModel := Lower.inheritedModel smBranch smThnAfter
                      let padsBelow : Bool := !thn.isEmpty
                      let pEP := padArmTags padsBelow (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length)
                        smElsAfter tagsElsAfter
                      let pTP := padArmTags padsBelow (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length)
                        smThnAfter tagsThnAfter
                      let smThnPad := pTP.1
                      let tagsThnPad := pTP.2
                      let smElsPad := pEP.1
                      let tagsElsPad := pEP.2
                      let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnPad)
                      let elsCleanupOps := (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1
                      let thnCleanupOps := (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1
                      let extraEls := (Lower.padArm padsBelow (smElsAfter == inhModel) (smThnAfter.length - smElsAfter.length) smElsAfter).1
                      let extraThn := (Lower.padArm padsBelow (smThnAfter == inhModel) (smElsAfter.length - smThnAfter.length) smThnAfter).1
                      have hRunMain :
                          runOps (condOps ++ [.ifOp ((thnOps ++ thnCleanupOps ++ extraThn) ++ [])
                            (if (elsOps ++ elsCleanupOps ++ extraEls).isEmpty then none
                             else some ((elsOps ++ elsCleanupOps ++ extraEls) ++ []))]) stk =
                          if b then runOps (thnOps ++ thnCleanupOps ++ extraThn) stkBranch
                          else runOps (elsOps ++ elsCleanupOps ++ extraEls) stkBranch := by
                        rw [Stack.Eval.runOps_append, hCondRun]
                        dsimp only
                        rw [runOps_singleton_ifOp _ _ b rest stk1 hStk1]
                        cases b with
                        | true => simp [stkBranch]
                        | false =>
                            simp only [Bool.false_eq_true, ↓reduceIte]
                            exact runOps_optElse_eq _ stkBranch
                      have hOpsSimplify :
                          runOps (condOps ++
                            [StackOp.ifOp
                              (thnOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1 ++
                                (Lower.padArm (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty)
                                  ((Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2 ==
                                    Lower.inheritedModel smBranch (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2)
                                  ((Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2.length -
                                    (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2.length)
                                  (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2).1 ++ [])
                              (if (elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                                    (Lower.padArm (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty)
                                      ((Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2 ==
                                        Lower.inheritedModel smBranch (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2)
                                      ((Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2.length -
                                        (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2.length)
                                      (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2).1).isEmpty
                               then none
                               else some (elsOps ++ (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1 ++
                                    (Lower.padArm (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty)
                                      ((Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2 ==
                                        Lower.inheritedModel smBranch (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2)
                                      ((Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2.length -
                                        (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2.length)
                                      (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2).1 ++ []))]) stk =
                          if b then runOps (thnOps ++ thnCleanupOps ++ extraThn) stkBranch
                          else runOps (elsOps ++ elsCleanupOps ++ extraEls) stkBranch := by
                        rw [hPadsEq, hElsRmEq, hThnRmEq]
                        exact hRunMain
                      have hThnPadSnd :
                          (Lower.padArm (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty)
                            ((Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2 ==
                              Lower.inheritedModel smBranch (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2)
                            ((Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2.length -
                              (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2.length)
                            (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2).2 = smThnPad := by
                        rw [hPadsEq, hElsRmEq, hThnRmEq]; exact padArm_snd_eq _ _ _ _ _
                      have hElsPadSnd :
                          (Lower.padArm (([] : List String).isEmpty && !thn.isEmpty && !(e0 :: es).isEmpty)
                            ((Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2 ==
                              Lower.inheritedModel smBranch (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2)
                            ((Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).2.length -
                              (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2.length)
                            (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).2).2 = smElsPad := by
                        rw [hPadsEq, hElsRmEq, hThnRmEq]; exact padArm_snd_eq _ _ _ _ _
                      change (if smThnPad.length > smParentReconciled.length then
                        if Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad smElsPad then
                          none
                        else
                        match thn.getLast?, (e0 :: es).getLast?, smThnPad, smElsPad, tagsThnPad, tagsElsPad with
                        | some bT, some bE, some nT :: smTailT, some nE :: smTailE, .ref :: tTailT, .ref :: tTailE =>
                            if nT == bT.name && nE == bE.name &&
                               smTailT.length == smParentReconciled.length &&
                               smTailE.length == smParentReconciled.length then
                              match lookupType stThn.Γ bT.name, lookupType stEls.Γ bE.name with
                              | some tResT, some tResE =>
                                  if tResT == tResE then
                                    let tagsTail := mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE
                                    some ⟨smParentReconciled.push bn,
                                          .ref :: maskRef smParentReconciled tagsTail bn,
                                          (bn, tResT) :: intersectTypes stThn.Γ stEls.Γ,
                                          intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                                  else none
                              | _, _ => none
                            else none
                        | _, _, _, _, _, _ => none
                      else
                        if smThnPad.length == smParentReconciled.length &&
                           smElsPad.length == smParentReconciled.length then
                          let tagsMerged := mergeSlotTags smParentReconciled smThnPad tagsThnPad smElsPad tagsElsPad
                          some ⟨smParentReconciled, maskRef smParentReconciled tagsMerged bn,
                                (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                        else none) = some stOut at hChk
                      by_cases hGt : smThnPad.length > smParentReconciled.length
                      · simp only [hGt, ↓reduceIte] at hChk
                        cases hStale : Lower.hasStaleFallbackAdopt props bn innerProtected smParentReconciled smThnPad smElsPad with
                        | true => simp [hStale] at hChk
                        | false =>
                        simp only [hStale, Bool.false_eq_true, ↓reduceIte] at hChk
                        rw [hThnPadSnd, hElsPadSnd]
                        simp only [smParentReconciled, hStale, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                        rw [hOpsSimplify]
                        cases hLT : thn.getLast? with
                        | none => simp [hLT] at hChk
                        | some bT =>
                          cases hLE : (e0 :: es).getLast? with
                          | none => simp [hLT, hLE] at hChk
                          | some bE =>
                            cases hTP : smThnPad with
                            | nil => simp [hLT, hLE, hTP] at hChk
                            | cons hT0 smTailT =>
                              cases hT0 with
                              | none => simp [hLT, hLE, hTP] at hChk
                              | some nT =>
                                cases hEP : smElsPad with
                                | nil => simp [hLT, hLE, hTP, hEP] at hChk
                                | cons hE0 smTailE =>
                                  cases hE0 with
                                  | none => simp [hLT, hLE, hTP, hEP] at hChk
                                  | some nE =>
                                    cases hTTg : tagsThnPad with
                                    | nil => simp [hLT, hLE, hTP, hEP, hTTg] at hChk
                                    | cons tgT tTailT =>
                                      cases tgT with
                                      | dead | param => simp [hLT, hLE, hTP, hEP, hTTg] at hChk
                                      | ref =>
                                        cases hETg : tagsElsPad with
                                        | nil => simp [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk
                                        | cons tgE tTailE =>
                                          cases tgE with
                                          | dead | param => simp [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk
                                          | ref =>
                                            simp only [hLT, hLE, hTP, hEP, hTTg, hETg] at hChk
                                            by_cases hC1 : (nT == bT.name && nE == bE.name &&
                                                smTailT.length == smParentReconciled.length &&
                                                smTailE.length == smParentReconciled.length) = true
                                            · simp only [hC1, ↓reduceIte] at hChk
                                              cases hTyT : lookupType stThn.Γ bT.name with
                                              | none => simp [hTyT] at hChk
                                              | some tT =>
                                                cases hTyE : lookupType stEls.Γ bE.name with
                                                | none => simp [hTyT, hTyE] at hChk
                                                | some tE =>
                                                  simp only [hTyT, hTyE] at hChk
                                                  by_cases hTEq : (tT == tE) = true
                                                  · simp only [hTEq, ↓reduceIte, Option.some.injEq] at hChk
                                                    subst hChk
                                                    rw [beq_iff_eq] at hTEq; subst hTEq
                                                    have hC1' := hC1
                                                    rw [Bool.and_eq_true, Bool.and_eq_true, Bool.and_eq_true,
                                                      beq_iff_eq, beq_iff_eq, beq_iff_eq, beq_iff_eq] at hC1'
                                                    obtain ⟨⟨⟨rfl, rfl⟩, hLenTT⟩, hLenTE⟩ := hC1'
                                                    cases b with
                                                    | true =>
                                                        simp only [↓reduceIte]
                                                        rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT, hTT, hPT, hPrT, hParT, hAltT, hPropsT, hOutT, hPreT⟩ | ⟨e1, e2, hAE, hSE⟩
                                                        · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                                            runOps_reconcileAndAlignArm hInvT hThnRm
                                                          have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                                            runOps_padArm padsBelow (smThnAfter == inhModel)
                                                              (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkA hInvA
                                                          have hInvP' : StackInvLive (some bT.name :: smTailT) (.ref :: tTailT) anfT stkP := by
                                                            simpa only [smThnPad, tagsThnPad, pTP, hTP, hTTg] using hInvP
                                                          have ⟨vT, hLkBind, hResT⟩ := ANF.Eval.evalBindingsPFuel_getLast?_binding fuel progMethods thn anf anfT bT hAT hLT
                                                          have ⟨vT', hResT', hMatchT⟩ := hTT bT.name tT hTyT
                                                          rw [hResT] at hResT'; simp only [Option.some.injEq] at hResT'; subst hResT'
                                                          -- Merge tail tags:
                                                          have hInvTail : StackInvLive smParentReconciled
                                                              (mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE)
                                                              anfT { stkP with stack := stkP.stack.drop 1 } :=
                                                            stackInvLive_merge_left hLenTT (by simpa [StackMap.popN] using stackInvLive_popN hInvP' 1)
                                                          have hInvOut : StackInvLive (smParentReconciled.push bn)
                                                              (.ref :: maskRef smParentReconciled (mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE) bn)
                                                              (anfT.addBinding bn vT) stkP := by
                                                            cases hStkP : stkP.stack with
                                                            | nil => have := hInvP'.lenEq; simp [hStkP] at this
                                                            | cons v0 sTail =>
                                                                have hTop0 : stkP.stack[0]? = anfT.resolveRef bT.name := hInvP'.slotEq 0 bT.name rfl
                                                                simp only [hStkP, List.getElem?_cons_zero, hResT, Option.some.injEq] at hTop0
                                                                have hP' := stackInvLive_addBinding_push hInvTail bn vT
                                                                have hStkEq : ({ stkP with stack := stkP.stack.drop 1 }.push vT) = stkP := by
                                                                  cases stkP; simp only [StackState.push] at hStkP ⊢; simp [hStkP, hTop0]
                                                                rw [hStkEq] at hP'; exact hP'
                                                          left
                                                          refine ⟨anfT.addBinding bn vT, stkP, ?_, ?_, hInvOut,
                                                            typedEnv_addBinding (typedEnv_intersect_left hTT) bn vT tT hMatchT,
                                                            typedParams_addBinding (typedParams_intersect_left hPT) bn vT,
                                                            propsMatch_addBinding hPrT bn vT,
                                                            paramsBound_addBinding hParT bn vT (by simpa using hNotParam),
                                                            by rw [hAltP, hAltA, hAltT, hAlt1],
                                                            by rw [hPrP, hPrA, hPropsT, hProps1],
                                                            by rw [hOutP, hOutA, hOutT, hOut1],
                                                            by rw [hPreP, hPreA, hPreT, hPre1]⟩
                                                          · rw [evalValuePFuel_ifVal]
                                                            simp [hLkCond, hAT, hLT, hLkBind, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                          · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hST]
                                                            dsimp only; rw [hRunA]; exact hRunP
                                                        · right
                                                          refine ⟨e1, e2, ?_, ?_⟩
                                                          · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                                          · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                                    | false =>
                                                        simp only [Bool.false_eq_true, ↓reduceIte]
                                                        rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE, hTE, hPE, hPrE, hParE, hAltE, hPropsE, hOutE, hPreE⟩ | ⟨e1, e2, hAE, hSE⟩
                                                        · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                                            runOps_reconcileAndAlignArm hInvE hElsRm
                                                          have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                                            runOps_padArm padsBelow (smElsAfter == inhModel)
                                                              (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter anfE stkA hInvA
                                                          have hInvP' : StackInvLive (some bE.name :: smTailE) (.ref :: tTailE) anfE stkP := by
                                                            simpa only [smElsPad, tagsElsPad, pEP, hEP, hETg] using hInvP
                                                          have ⟨vE, hLkBind, hResE⟩ := ANF.Eval.evalBindingsPFuel_getLast?_binding fuel progMethods (e0 :: es) anf anfE bE hAE hLE
                                                          have ⟨vE', hResE', hMatchE⟩ := hTE bE.name tT hTyE
                                                          rw [hResE] at hResE'; simp only [Option.some.injEq] at hResE'; subst hResE'
                                                          have hInvTail : StackInvLive smParentReconciled
                                                              (mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE)
                                                              anfE { stkP with stack := stkP.stack.drop 1 } :=
                                                            stackInvLive_merge_right hLenTE (by simpa [StackMap.popN] using stackInvLive_popN hInvP' 1)
                                                          have hInvOut : StackInvLive (smParentReconciled.push bn)
                                                              (.ref :: maskRef smParentReconciled (mergeSlotTags smParentReconciled smTailT tTailT smTailE tTailE) bn)
                                                              (anfE.addBinding bn vE) stkP := by
                                                            cases hStkP : stkP.stack with
                                                            | nil => have := hInvP'.lenEq; simp [hStkP] at this
                                                            | cons v0 sTail =>
                                                                have hTop0 : stkP.stack[0]? = anfE.resolveRef bE.name := hInvP'.slotEq 0 bE.name rfl
                                                                simp only [hStkP, List.getElem?_cons_zero, hResE, Option.some.injEq] at hTop0
                                                                have hP' := stackInvLive_addBinding_push hInvTail bn vE
                                                                have hStkEq : ({ stkP with stack := stkP.stack.drop 1 }.push vE) = stkP := by
                                                                  cases stkP; simp only [StackState.push] at hStkP ⊢; simp [hStkP, hTop0]
                                                                rw [hStkEq] at hP'; exact hP'
                                                          left
                                                          refine ⟨anfE.addBinding bn vE, stkP, ?_, ?_, hInvOut,
                                                            typedEnv_addBinding (typedEnv_intersect_right hTE) bn vE tT hMatchE,
                                                            typedParams_addBinding (typedParams_intersect_right hPE) bn vE,
                                                            propsMatch_addBinding hPrE bn vE,
                                                            paramsBound_addBinding hParE bn vE (by simpa using hNotParam),
                                                            by rw [hAltP, hAltA, hAltE, hAlt1],
                                                            by rw [hPrP, hPrA, hPropsE, hProps1],
                                                            by rw [hOutP, hOutA, hOutE, hOut1],
                                                            by rw [hPreP, hPreA, hPreE, hPre1]⟩
                                                          · rw [evalValuePFuel_ifVal]
                                                            simp [hLkCond, hAE, hLE, hLkBind, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                          · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                                            dsimp only; rw [hRunA]; exact hRunP
                                                        · right
                                                          refine ⟨e1, e2, ?_, ?_⟩
                                                          · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                                          · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                                  · simp [hTEq] at hChk
                                            · simp [hC1] at hChk
                      · simp only [hGt, ↓reduceIte] at hChk
                        rw [hThnPadSnd, hElsPadSnd]
                        have hGtF : decide (smThnPad.length > smParentReconciled.length) = false := decide_eq_false hGt
                        simp only [smParentReconciled, hGtF, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
                        rw [hOpsSimplify]
                        by_cases hEqL : (smThnPad.length == smParentReconciled.length &&
                            smElsPad.length == smParentReconciled.length) = true
                        · simp only [hEqL, ↓reduceIte, Option.some.injEq] at hChk
                          subst hChk
                          rw [Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at hEqL
                          obtain ⟨hLenT, hLenE⟩ := hEqL
                          cases b with
                          | true =>
                              simp only [↓reduceIte]
                              rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT, hTT, hPT, hPrT, hParT, hAltT, hPropsT, hOutT, hPreT⟩ | ⟨e1, e2, hAE, hSE⟩
                              · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                  runOps_reconcileAndAlignArm hInvT hThnRm
                                have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                  runOps_padArm padsBelow (smThnAfter == inhModel)
                                    (smElsAfter.length - smThnAfter.length) smThnAfter tagsThnAfter anfT stkA hInvA
                                have hInvMerge := stackInvLive_merge_left (smOut := smParentReconciled)
                                  (smB := smElsPad) (tagsB := tagsElsPad) hLenT hInvP
                                let valT : Value :=
                                  match thn.getLast? with
                                  | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                  | none => .vBool true
                                left
                                refine ⟨anfT.addBinding bn valT, stkP, ?_, ?_,
                                  stackInvLive_addBinding_only hInvMerge bn valT,
                                  typedEnv_addBinding_filter (typedEnv_intersect_left hTT) bn valT,
                                  typedParams_addBinding (typedParams_intersect_left hPT) bn valT,
                                  propsMatch_addBinding hPrT bn valT,
                                  paramsBound_addBinding hParT bn valT (by simpa using hNotParam),
                                  by rw [hAltP, hAltA, hAltT, hAlt1],
                                  by rw [hPrP, hPrA, hPropsT, hProps1],
                                  by rw [hOutP, hOutA, hOutT, hOut1],
                                  by rw [hPreP, hPreA, hPreT, hPre1]⟩
                                · rw [evalValuePFuel_ifVal]; simp only [hLkCond, hAT, Bind.bind, Except.bind]
                                  cases hL : thn.getLast? with
                                  | none => simp [hL, valT]
                                  | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hL, hB, Pure.pure, Except.pure, valT]
                                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hST]
                                  dsimp only; rw [hRunA]; exact hRunP
                              · right
                                refine ⟨e1, e2, ?_, ?_⟩
                                · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                          | false =>
                              simp only [Bool.false_eq_true, ↓reduceIte]
                              rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE, hTE, hPE, hPrE, hParE, hAltE, hPropsE, hOutE, hPreE⟩ | ⟨e1, e2, hAE, hSE⟩
                              · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                  runOps_reconcileAndAlignArm hInvE hElsRm
                                have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                  runOps_padArm padsBelow (smElsAfter == inhModel)
                                    (smThnAfter.length - smElsAfter.length) smElsAfter tagsElsAfter anfE stkA hInvA
                                have hInvMerge := stackInvLive_merge_right (smOut := smParentReconciled)
                                  (smA := smThnPad) (tagsA := tagsThnPad) hLenE hInvP
                                let valE : Value :=
                                  match (e0 :: es).getLast? with
                                  | some b0 => match anfE.lookupBinding b0.name with | some v => v | none => .vBool false
                                  | none => .vBool false
                                left
                                refine ⟨anfE.addBinding bn valE, stkP, ?_, ?_,
                                  stackInvLive_addBinding_only hInvMerge bn valE,
                                  typedEnv_addBinding_filter (typedEnv_intersect_right hTE) bn valE,
                                  typedParams_addBinding (typedParams_intersect_right hPE) bn valE,
                                  propsMatch_addBinding hPrE bn valE,
                                  paramsBound_addBinding hParE bn valE (by simpa using hNotParam),
                                  by rw [hAltP, hAltA, hAltE, hAlt1],
                                  by rw [hPrP, hPrA, hPropsE, hProps1],
                                  by rw [hOutP, hOutA, hOutE, hOut1],
                                  by rw [hPreP, hPreA, hPreE, hPre1]⟩
                                · rw [evalValuePFuel_ifVal]; simp only [hLkCond, hAE, Bind.bind, Except.bind]
                                  cases hL : (e0 :: es).getLast? with
                                  | none => simp [hL, valE]
                                  | some b0 => cases hB : anfE.lookupBinding b0.name <;> simp [hL, hB, Pure.pure, Except.pure, valE]
                                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                  dsimp only; rw [hRunA]; exact hRunP
                              · right
                                refine ⟨e1, e2, ?_, ?_⟩
                                · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                        · simp [hEqL] at hChk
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
                  cases hTrimT : trimArmTags nDeclared targetDepth smThnAfter.length smThnAfter tagsThnAfter with
                  | none => simp only [nDeclared, consumedFromParent, targetDepth, hTrimT] at hChk; cases hChk
                  | some pTT =>
                      rcases pTT with ⟨smThnTrim, tagsThnTrim⟩
                      cases hTrimE : trimArmTags nDeclared targetDepth smElsAfter.length smElsAfter tagsElsAfter with
                      | none => simp only [nDeclared, consumedFromParent, targetDepth, hTrimT, hTrimE] at hChk; cases hChk
                      | some pET =>
                          rcases pET with ⟨smElsTrim, tagsElsTrim⟩
                          simp only [nDeclared, consumedFromParent, targetDepth, hTrimT, hTrimE] at hChk
                          have hTrimTEq : (Lower.trimArmToDepth nDeclared targetDepth smThnAfter.length smThnAfter).2 = smThnTrim :=
                            trimArmToDepth_snd_eq nDeclared targetDepth smThnAfter.length smThnAfter smThnTrim tagsThnAfter tagsThnTrim hTrimT
                          have hTrimEEq : (Lower.trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter).2 = smElsTrim :=
                            trimArmToDepth_snd_eq nDeclared targetDepth smElsAfter.length smElsAfter smElsTrim tagsElsAfter tagsElsTrim hTrimE
                          let pTP := padArmTags false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim
                          let pEP := padArmTags false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim
                          have hPadTEq : (Lower.padArm false true (smElsTrim.length - smThnTrim.length) smThnTrim).2 = pTP.1 :=
                            padArm_snd_eq false true _ _ _
                          have hPadEEq : (Lower.padArm false true (smThnTrim.length - smElsTrim.length) smElsTrim).2 = pEP.1 :=
                            padArm_snd_eq false true _ _ _
                          let parentConsumedTrim := Lower.lostNamesMulti smBranch pTP.1
                          let smParentTrimmed := Lower.removeNames smBranch parentConsumedTrim
                          let stillHeldTrim := pTP.1.names
                          cases hRT : restoreInheritedLayoutTags smParentTrimmed stillHeldTrim pTP.1 pTP.2 with
                          | none =>
                              simp only [pTP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRT] at hChk
                              cases hChk
                          | some pRT =>
                              rcases pRT with ⟨smThnRest, tagsThnRest⟩
                              cases hRE : restoreInheritedLayoutTags smParentTrimmed stillHeldTrim pEP.1 pEP.2 with
                              | none =>
                                  simp only [pTP, pEP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRT, hRE] at hChk
                                  cases hChk
                              | some pRE =>
                                  rcases pRE with ⟨smElsRest, tagsElsRest⟩
                                  simp only [pTP, pEP, parentConsumedTrim, smParentTrimmed, stillHeldTrim, hRT, hRE] at hChk
                                  let smWith := (r0 :: rs).foldl StackMap.push smParentTrimmed
                                  let thnRestoreOps' := (Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim pTP.1).1
                                  let elsRestoreOps' := (Lower.restoreInheritedLayout smParentTrimmed stillHeldTrim pEP.1).1
                                  let elsCleanupOps := (Lower.reconcileAndAlignArm smBranch inhOrder stEls.sm dropsForEls).1
                                  let thnCleanupOps := (Lower.reconcileAndAlignArm smBranch inhOrder stThn.sm dropsForThn).1
                                  let thnTrimOps := (Lower.trimArmToDepth nDeclared targetDepth smThnAfter.length smThnAfter).1
                                  let elsTrimOps := (Lower.trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter).1
                                  let extraThn' := (Lower.padArm false true (smElsTrim.length - smThnTrim.length) smThnTrim).1
                                  let extraEls' := (Lower.padArm false true (smThnTrim.length - smElsTrim.length) smElsTrim).1
                                  let elsRestSafe :=
                                    elsRestoreOps'.isEmpty || !elsCleanupOps.isEmpty ||
                                    !elsTrimOps.isEmpty || !extraEls'.isEmpty
                                  by_cases hC : (elsRestSafe &&
                                      smThnRest.length == smWith.length && smElsRest.length == smWith.length) = true
                                  · change (if (elsRestSafe &&
                                              smThnRest.length == smWith.length && smElsRest.length == smWith.length) = true
                                            then match adoptDeclaredTags smParentTrimmed
                                                   (mergeSlotTags smWith smThnRest tagsThnRest smElsRest tagsElsRest) (r0 :: rs) with
                                                 | none => none
                                                 | some (smPostIf, tagsPostIf) =>
                                                     some ⟨smPostIf, maskRef smPostIf tagsPostIf bn,
                                                           (intersectTypes stThn.Γ stEls.Γ).filter (fun p => p.1 != bn),
                                                           intersectTypes stThn.ΓP stEls.ΓP, localBindings⟩
                                            else none) = some stOut at hChk
                                    simp only [hC, ↓reduceIte] at hChk
                                    cases hAdopt : adoptDeclaredTags smParentTrimmed
                                        (mergeSlotTags smWith smThnRest tagsThnRest smElsRest tagsElsRest) (r0 :: rs) with
                                    | none => simp [hAdopt] at hChk
                                    | some pAd =>
                                        rcases pAd with ⟨smPostIf, tagsPostIf⟩
                                        simp only [hAdopt, Option.some.injEq] at hChk
                                        subst hChk
                                        have hC' := hC
                                        rw [Bool.and_eq_true, Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at hC'
                                        obtain ⟨⟨hElsRestSafe, hLenTP⟩, hLenEP⟩ := hC'
                                        let adoptOps := (Lower.adoptDeclaredResults smParentTrimmed (r0 :: rs)).1
                                        rw [hElsRmEq, hThnRmEq]
                                        dsimp only [nDeclared, consumedFromParent, targetDepth] at hDoom hTrimTEq hTrimEEq
                                        simp only [hDoom, Bool.false_eq_true, ↓reduceIte]
                                        rw [hTrimTEq, hTrimEEq, hPadTEq, hPadEEq]
                                        have hOpsRun :
                                            runOps (condOps ++ [.ifOp ((thnOps ++ thnCleanupOps ++ thnTrimOps ++ extraThn') ++ thnRestoreOps')
                                              (if (elsOps ++ elsCleanupOps ++ elsTrimOps ++ extraEls').isEmpty then none
                                               else some ((elsOps ++ elsCleanupOps ++ elsTrimOps ++ extraEls') ++ elsRestoreOps'))] ++ adoptOps) stk =
                                            (do let s2 ← if b then runOps ((thnOps ++ thnCleanupOps ++ thnTrimOps ++ extraThn') ++ thnRestoreOps') stkBranch
                                                         else runOps ((elsOps ++ elsCleanupOps ++ elsTrimOps ++ extraEls') ++ elsRestoreOps') stkBranch
                                                runOps adoptOps s2) := by
                                          rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hCondRun]
                                          dsimp only
                                          rw [runOps_singleton_ifOp _ _ b rest stk1 hStk1]
                                          cases b with
                                          | true =>
                                              simp only [↓reduceIte]
                                              dsimp only [stkBranch, Bind.bind, Except.bind]
                                              cases runOps ((thnOps ++ thnCleanupOps ++ thnTrimOps ++ extraThn') ++ thnRestoreOps') { stk1 with stack := rest } <;> rfl
                                          | false =>
                                              simp only [Bool.false_eq_true, ↓reduceIte]
                                              cases hEL : elsOps ++ elsCleanupOps ++ elsTrimOps ++ extraEls' with
                                              | nil =>
                                                  have hEC : elsCleanupOps = [] := by
                                                    have h1 := List.append_eq_nil_iff.mp hEL
                                                    have h2 := List.append_eq_nil_iff.mp h1.1
                                                    exact (List.append_eq_nil_iff.mp h2.1).2
                                                  have hET : elsTrimOps = [] := by
                                                    have h1 := List.append_eq_nil_iff.mp hEL
                                                    exact (List.append_eq_nil_iff.mp h1.1).2
                                                  have hEX : extraEls' = [] := (List.append_eq_nil_iff.mp hEL).2
                                                  have hER : elsRestoreOps' = [] := by
                                                    dsimp only [elsRestSafe] at hElsRestSafe
                                                    rw [hEC, hET, hEX] at hElsRestSafe
                                                    simp only [List.isEmpty_nil, Bool.not_true, Bool.or_false] at hElsRestSafe
                                                    exact List.isEmpty_iff.mp hElsRestSafe
                                                  simp [hER, stkBranch, Stack.Eval.runOps_nil, Bind.bind, Except.bind]
                                              | cons op0 opr =>
                                                  simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte]
                                                  dsimp only [stkBranch, Bind.bind, Except.bind]
                                                  cases runOps ((op0 :: opr) ++ elsRestoreOps') { stk1 with stack := rest } <;> rfl
                                        change SimOutcomeCF props paramNames _ stk _
                                          (runOps (condOps ++ [.ifOp ((thnOps ++ thnCleanupOps ++ thnTrimOps ++ extraThn') ++ thnRestoreOps')
                                            (if (elsOps ++ elsCleanupOps ++ elsTrimOps ++ extraEls').isEmpty then none
                                             else some ((elsOps ++ elsCleanupOps ++ elsTrimOps ++ extraEls') ++ elsRestoreOps'))] ++ adoptOps) stk)
                                        rw [hOpsRun]
                                        cases b with
                                        | true =>
                                            simp only [↓reduceIte]
                                            rcases hOutThn with ⟨anfT, stkT, hAT, hST, hInvT, hTT, hPT, hPrT, hParT, hAltT, hPropsT, hOutT, hPreT⟩ | ⟨e1, e2, hAE, hSE⟩
                                            · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                                runOps_reconcileAndAlignArm hInvT hThnRm
                                              have ⟨_, stkTr, hRunTr, hAltTr, hPrTr, hOutTr, hPreTr, hInvTr⟩ :=
                                                runOps_trimArmToDepth nDeclared targetDepth smThnAfter.length smThnAfter tagsThnAfter anfT stkA smThnTrim tagsThnTrim hInvA hTrimT
                                              have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                                runOps_padArm false true (smElsTrim.length - smThnTrim.length) smThnTrim tagsThnTrim anfT stkTr hInvTr
                                              have ⟨_, stkR, hRunR, hAltR, hPrR, hOutR, hPreR, hInvR⟩ :=
                                                runOps_restoreInheritedLayout hInvP hRT
                                              have hInvWith := stackInvLive_merge_left (smOut := smWith)
                                                (smB := smElsRest) (tagsB := tagsElsRest) hLenTP hInvR
                                              have ⟨_, stkF, hRunAd, hAltAd, hPrAd, hOutAd, hPreAd, hInvAd⟩ :=
                                                runOps_adoptDeclaredResults hInvWith hAdopt
                                              let valT : Value :=
                                                match thn.getLast? with
                                                | some b0 => match anfT.lookupBinding b0.name with | some v => v | none => .vBool true
                                                | none => .vBool true
                                              left
                                              refine ⟨anfT.addBinding bn valT, stkF, ?_, ?_,
                                                stackInvLive_addBinding_only hInvAd bn valT,
                                                typedEnv_addBinding_filter (typedEnv_intersect_left hTT) bn valT,
                                                typedParams_addBinding (typedParams_intersect_left hPT) bn valT,
                                                propsMatch_addBinding hPrT bn valT,
                                                paramsBound_addBinding hParT bn valT (by simpa using hNotParam),
                                                by rw [hAltAd, hAltR, hAltP, hAltTr, hAltA, hAltT, hAlt1],
                                                by rw [hPrAd, hPrR, hPrP, hPrTr, hPrA, hPropsT, hProps1],
                                                by rw [hOutAd, hOutR, hOutP, hOutTr, hOutA, hOutT, hOut1],
                                                by rw [hPreAd, hPreR, hPreP, hPreTr, hPreA, hPreT, hPre1]⟩
                                              · rw [evalValuePFuel_ifVal]; simp only [hLkCond, hAT, Bind.bind, Except.bind]
                                                cases hL : thn.getLast? with
                                                | none => simp [hL, valT]
                                                | some b0 => cases hB : anfT.lookupBinding b0.name <;> simp [hL, hB, Pure.pure, Except.pure, valT]
                                              · have hArmRun : runOps ((thnOps ++ thnCleanupOps ++ thnTrimOps ++ extraThn') ++ thnRestoreOps') stkBranch = .ok stkR := by
                                                  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hST]
                                                  dsimp only; rw [hRunA]; dsimp only; rw [hRunTr]; dsimp only; rw [hRunP]; exact hRunR
                                                rw [hArmRun]; exact hRunAd
                                            · right
                                              refine ⟨e1, e2, ?_, ?_⟩
                                              · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                              · have hArmErr : runOps ((thnOps ++ thnCleanupOps ++ thnTrimOps ++ extraThn') ++ thnRestoreOps') stkBranch = .error e2 := by
                                                  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                                rw [hArmErr]; rfl
                                        | false =>
                                            simp only [Bool.false_eq_true, ↓reduceIte]
                                            rcases hOutEls with ⟨anfE, stkE, hAE, hSE, hInvE, hTE, hPE, hPrE, hParE, hAltE, hPropsE, hOutE, hPreE⟩ | ⟨e1, e2, hAE, hSE⟩
                                            · have ⟨_, stkA, hRunA, hAltA, hPrA, hOutA, hPreA, hInvA⟩ :=
                                                runOps_reconcileAndAlignArm hInvE hElsRm
                                              have ⟨_, stkTr, hRunTr, hAltTr, hPrTr, hOutTr, hPreTr, hInvTr⟩ :=
                                                runOps_trimArmToDepth nDeclared targetDepth smElsAfter.length smElsAfter tagsElsAfter anfE stkA smElsTrim tagsElsTrim hInvA hTrimE
                                              have ⟨_, stkP, hRunP, hAltP, hPrP, hOutP, hPreP, hInvP⟩ :=
                                                runOps_padArm false true (smThnTrim.length - smElsTrim.length) smElsTrim tagsElsTrim anfE stkTr hInvTr
                                              have ⟨_, stkR, hRunR, hAltR, hPrR, hOutR, hPreR, hInvR⟩ :=
                                                runOps_restoreInheritedLayout hInvP hRE
                                              have hInvWith := stackInvLive_merge_right (smOut := smWith)
                                                (smA := smThnRest) (tagsA := tagsThnRest) hLenEP hInvR
                                              have ⟨_, stkF, hRunAd, hAltAd, hPrAd, hOutAd, hPreAd, hInvAd⟩ :=
                                                runOps_adoptDeclaredResults hInvWith hAdopt
                                              let valE : Value :=
                                                match els.getLast? with
                                                | some b0 => match anfE.lookupBinding b0.name with | some v => v | none => .vBool false
                                                | none => .vBool false
                                              left
                                              refine ⟨anfE.addBinding bn valE, stkF, ?_, ?_,
                                                stackInvLive_addBinding_only hInvAd bn valE,
                                                typedEnv_addBinding_filter (typedEnv_intersect_right hTE) bn valE,
                                                typedParams_addBinding (typedParams_intersect_right hPE) bn valE,
                                                propsMatch_addBinding hPrE bn valE,
                                                paramsBound_addBinding hParE bn valE (by simpa using hNotParam),
                                                by rw [hAltAd, hAltR, hAltP, hAltTr, hAltA, hAltE, hAlt1],
                                                by rw [hPrAd, hPrR, hPrP, hPrTr, hPrA, hPropsE, hProps1],
                                                by rw [hOutAd, hOutR, hOutP, hOutTr, hOutA, hOutE, hOut1],
                                                by rw [hPreAd, hPreR, hPreP, hPreTr, hPreA, hPreE, hPre1]⟩
                                              · rw [evalValuePFuel_ifVal]; simp only [hLkCond, hAE, Bind.bind, Except.bind]
                                                cases hL : els.getLast? with
                                                | none => simp [hL, valE]
                                                | some b0 => cases hB : anfE.lookupBinding b0.name <;> simp [hL, hB, Pure.pure, Except.pure, valE]
                                              · have hArmRun : runOps ((elsOps ++ elsCleanupOps ++ elsTrimOps ++ extraEls') ++ elsRestoreOps') stkBranch = .ok stkR := by
                                                  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                                  dsimp only; rw [hRunA]; dsimp only; rw [hRunTr]; dsimp only; rw [hRunP]; exact hRunR
                                                rw [hArmRun]; exact hRunAd
                                            · right
                                              refine ⟨e1, e2, ?_, ?_⟩
                                              · rw [evalValuePFuel_ifVal]; simp [hLkCond, hAE, Bind.bind, Except.bind]
                                              · have hArmErr : runOps ((elsOps ++ elsCleanupOps ++ elsTrimOps ++ extraEls') ++ elsRestoreOps') stkBranch = .error e2 := by
                                                  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hSE]
                                                rw [hArmErr]; rfl
                                  · change (if (elsRestSafe &&
                                              smThnRest.length == smWith.length && smElsRest.length == smWith.length) = true
                                            then _ else none) = some stOut at hChk
                                    simp [hC] at hChk

/-! ## Standalone Simulation Helpers for `PureBuiltins` and `.methodCall` -/

private theorem bringToTop_live_preserves_top0 {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState}
    {name : String} {d : Nat} {v top0 : Value} {below : List Value} (consume : Bool)
    (hInv : StackInvLive sm tags anf stk)
    (hStk0 : stk.stack = top0 :: below)
    (hd : sm.depth? name = some d)
    (hTag : tags[d]? = some .ref)
    (hGe1 : 1 ≤ d)
    (hv : anf.resolveRef name = some v) :
    ∃ stk' rest,
      runOps (Lower.bringToTop sm name consume).1 stk = .ok stk' ∧
      stk'.stack = v :: top0 :: rest ∧
      stk'.altstack = stk.altstack ∧
      stk'.props = stk.props ∧
      stk'.outputs = stk.outputs ∧
      stk'.preimage = stk.preimage ∧
      StackInvLive (Lower.bringToTop sm name consume).2 (bringToTopTags tags d .ref consume) anf stk' := by
  have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hd
  have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  have hGetStk : stk.stack[d]? = some v := by
    have hSlot := hInv.slotEq d name hGetSm
    rw [hTag] at hSlot; rw [hSlot, hv]
  unfold Lower.bringToTop
  rw [hd]
  cases d with
  | zero => omega
  | succ d1 =>
      cases d1 with
      | zero =>
          cases below with
          | nil => simp [hStk0] at hLtStk
          | cons v1 r2 =>
              simp only [hStk0, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
              subst hGetStk
              cases consume with
              | true =>
                  cases hSm : sm with
                  | nil => simp [hSm] at hLt
                  | cons a sr => cases sr with
                    | nil => simp [hSm] at hLt
                    | cons b sr2 =>
                        simp only [hSm, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetSm
                        subst hGetSm
                        refine ⟨{ stk with stack := v1 :: top0 :: r2 }, r2, ?_, rfl, rfl, rfl, rfl, rfl, ?_⟩
                        · simp [runOps, stepNonIf, Stack.Eval.applySwap, hStk0]
                        · have hRoll := stackInvLive_roll_to_top hInv name .ref 1 v1 (by simp [hSm]) hv
                          simp only [hSm, hStk0, bringToTopTags, StackMap.removeAtDepth, StackMap.push,
                            List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] at hRoll ⊢
                          exact hRoll
              | false =>
                  refine ⟨stk.push v1, v1 :: r2, ?_, by simp [StackState.push, hStk0], rfl, rfl, rfl, rfl, ?_⟩
                  · simp [runOps, stepNonIf, Stack.Eval.applyOver, hStk0, StackState.push]
                  · simpa [bringToTopTags] using stackInvLive_push hInv name .ref v1 (by simpa [tagMatches] using hv)
      | succ d2 =>
          cases d2 with
          | zero =>
              cases below with
              | nil => simp [hStk0] at hLtStk
              | cons v1 r2 => cases r2 with
                | nil => simp [hStk0] at hLtStk
                | cons v2 r3 =>
                    simp only [hStk0, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
                    subst hGetStk
                    cases consume with
                    | true =>
                        refine ⟨{ stk with stack := v2 :: top0 :: v1 :: r3 }, v1 :: r3, ?_, rfl, rfl, rfl, rfl, rfl, ?_⟩
                        · simp [runOps, stepNonIf, Stack.Eval.applyRot, hStk0]
                        · have hRoll := stackInvLive_roll_to_top hInv name .ref 2 v2 hLt hv
                          simpa [hStk0, bringToTopTags, StackMap.removeAtDepth, StackMap.push,
                            List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] using hRoll
                    | false =>
                        have hNotGe : ¬(2 ≥ stk.stack.length) := by omega
                        have hBang : stk.stack[2]! = v2 := by simp [hStk0]
                        refine ⟨stk.push v2, v1 :: v2 :: r3, ?_, by simp [StackState.push, hStk0], rfl, rfl, rfl, rfl, ?_⟩
                        · simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]
                        · simpa [bringToTopTags] using stackInvLive_push hInv name .ref v2 (by simpa [tagMatches] using hv)
          | succ d3 =>
              have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
              have hBang : stk.stack[d3 + 3]! = v := by
                have hEq := List.getElem?_eq_getElem hLtStk
                rw [hEq, Option.some.injEq] at hGetStk
                simp [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hLtStk, hGetStk]
              cases consume with
              | true =>
                  refine ⟨{ stk with stack := v :: stk.stack.eraseIdx (d3 + 3) }, below.eraseIdx (d3 + 2), ?_, ?_, rfl, rfl, rfl, rfl, ?_⟩
                  · simp [runOps, stepNonIf, Stack.Eval.applyRoll, hNotGe, hBang]
                  · simp [hStk0]
                  · simpa [bringToTopTags] using stackInvLive_roll_to_top hInv name .ref (d3 + 3) v hLt hv
              | false =>
                  refine ⟨stk.push v, below, ?_, by simp [StackState.push, hStk0], rfl, rfl, rfl, rfl, ?_⟩
                  · simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]
                  · simpa [bringToTopTags] using stackInvLive_push hInv name .ref v (by simpa [tagMatches] using hv)

@[local simp] private theorem callBuiltin?_len_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "len" args t = ANF.Eval.callBuiltin? "len" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_safediv_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "safediv" args t = ANF.Eval.callBuiltin? "safediv" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_safemod_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "safemod" args t = ANF.Eval.callBuiltin? "safemod" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_divmod_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "divmod" args t = ANF.Eval.callBuiltin? "divmod" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_percentOf_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "percentOf" args t = ANF.Eval.callBuiltin? "percentOf" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_mulDiv_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "mulDiv" args t = ANF.Eval.callBuiltin? "mulDiv" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_clamp_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "clamp" args t = ANF.Eval.callBuiltin? "clamp" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_sign_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "sign" args t = ANF.Eval.callBuiltin? "sign" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_split_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "split" args t = ANF.Eval.callBuiltin? "split" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_arrayAccess_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "__array_access" args t = ANF.Eval.callBuiltin? "__array_access" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_substr_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "substr" args t = ANF.Eval.callBuiltin? "substr" args ByteArray.empty := rfl
@[local simp] private theorem callBuiltin?_reverseBytes_txCtx (args : List Value) (t : ByteArray) :
    ANF.Eval.callBuiltin? "reverseBytes" args t = ANF.Eval.callBuiltin? "reverseBytes" args ByteArray.empty := rfl

private theorem sim_pureBuiltinCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType)) (bn func : String) (args : List String)
    (stOut : CFAbstract) (anf : ANF.Eval.State) (stk : StackState)
    (hNotParam : !(paramNames.contains bn) = true)
    (hInv : StackInvLive sm tags anf stk)
    (hT : TypedEnv Γ anf) (hP : TypedParams ΓP anf)
    (hProps : PropsMatch props anf) (hParams : ParamsBound paramNames anf)
    (hChk : checkPureBuiltinCF idx lastUses outerProtected localBindings sm tags Γ ΓP bn func args = some stOut) :
    let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                 localBindings constInts sm bn (.call func args) rawSlots insideBranch arrayElems
    res.2.1 = stOut.sm ∧ res.2.2 = stOut.lb ∧
    SimOutcomeCF props paramNames stOut stk
      (do let (val, anf') ← ANF.Eval.evalValueP progMethods anf (.call func args)
          .ok (anf'.addBinding bn val))
      (runOps res.1 stk) := by
  dsimp only
  have ⟨hSm, hLb⟩ := lowerValueP_pureBuiltin_sm_eq progMethods props budget idx lastUses outerProtected
    localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn func args stOut hChk
  refine ⟨hSm, hLb, ?_⟩
  unfold checkPureBuiltinCF at hChk
  split at hChk
  · -- len
    rename_i arg
    cases hd : sm.depth? arg with
    | none => simp [hd] at hChk
    | some d =>
        cases ht : lookupType Γ arg with
        | none => simp [hd, ht] at hChk
        | some t =>
            cases t with
            | tInt | tBool => simp [hd, ht] at hChk
            | tBytes =>
                simp only [hd, ht] at hChk
                cases hTag : (tags[d]? == some .ref) with
                | false => simp [hTag] at hChk
                | true =>
                    simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                    have hTagEq : tags[d]? = some .ref := beq_iff_eq.mp hTag
                    rw [lowerValueP_call_len, evalValueP_call]; dsimp only
                    obtain ⟨v0, hRes0, hMatch0⟩ := hT arg .tBytes ht
                    rcases v0 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch0
                    let c0 := Lower.operandConsume lastUses outerProtected arg [arg] idx
                    obtain ⟨stk1, hRun1, hHead1, _, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                      runOps_bringToTopLive c0 hInv hd hTagEq (by decide) hRes0
                    cases hStk1 : stk1.stack with
                    | nil => simp [hStk1] at hHead1
                    | cons vTop tail =>
                        simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1; subst hHead1
                        have ⟨hAnfB, hStkB⟩ := runOps_len_body bs stk1 tail hStk1
                        left
                        refine ⟨anf.addBinding bn (.vBigint bs.size), { stk1 with stack := .vBigint bs.size :: tail },
                          ?_, ?_, ?_,
                          typedEnv_addBinding hT bn (.vBigint bs.size) .tInt trivial,
                          typedParams_addBinding hP bn (.vBigint bs.size),
                          propsMatch_addBinding hProps bn (.vBigint bs.size),
                          paramsBound_addBinding hParams bn (.vBigint bs.size) hNotParam,
                          hAlt1, hPr1, hOut1, hPre1⟩
                        · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hRes0, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                        · simp only [Lower.lowerArgsLive, List.append_nil, Lower.loadRefOperand]
                          rw [Stack.Eval.runOps_append, hRun1]; exact hStkB
                        · have hPop := stackInvLive_popN_push hInv1 1 bn (.vBigint bs.size)
                          simpa [Lower.loadRefOperand, c0, hStk1, StackState.push] using hPop
  · -- safediv
    rename_i a b
    cases hda : sm.depth? a with
    | none => simp [hda] at hChk
    | some da =>
        cases hta : lookupType Γ a with
        | none => simp [hda, hta] at hChk
        | some ta => cases ta with
          | tBool | tBytes => simp [hda, hta] at hChk
          | tInt =>
              cases htb : lookupType Γ b with
              | none => simp [hda, hta, htb] at hChk
              | some tb => cases tb with
                | tBool | tBytes => simp [hda, hta, htb] at hChk
                | tInt =>
                    simp only [hda, hta, htb] at hChk
                    cases hTagA : (tags[da]? == some .ref) with
                    | false => simp [hTagA] at hChk
                    | true =>
                        simp only [hTagA, ↓reduceIte] at hChk
                        let p1 := Lower.loadRefOperand sm a [a, b] idx lastUses outerProtected
                        let t1 := bringToTopTags tags da .ref (Lower.operandConsume lastUses outerProtected a [a, b] idx)
                        cases hdb : p1.2.depth? b with
                        | none => simp [p1, hdb] at hChk
                        | some db =>
                            simp only [p1, hdb] at hChk
                            cases hTagB : (t1[db]? == some .ref) with
                            | false => simp [t1, hTagB] at hChk
                            | true =>
                                simp only [t1, hTagB, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                rw [lowerValueP_call_safediv, evalValueP_call]; dsimp only
                                obtain ⟨va, hResA, hMatchA⟩ := hT a .tInt hta
                                obtain ⟨vb, hResB, hMatchB⟩ := hT b .tInt htb
                                rcases va with ia | _ | _ | _ | _ <;> try exact False.elim hMatchA
                                rcases vb with ib | _ | _ | _ | _ <;> try exact False.elim hMatchB
                                have hCntEq : a = b → 2 ≤ ([a, b] : List String).count a := by intro h; subst h; simp [List.count]
                                obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                  load_two_operands_live hInv hda (beq_iff_eq.mp hTagA) hResA hResB hCntEq hdb (beq_iff_eq.mp hTagB)
                                rcases runOps_safediv_body ia ib stk2 tail hStk2 with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                · left
                                  refine ⟨anf.addBinding bn vRes, { stk2 with stack := vRes :: tail },
                                    ?_, ?_, ?_,
                                    typedEnv_addBinding hT bn vRes .tInt hMatchRes,
                                    typedParams_addBinding hP bn vRes,
                                    propsMatch_addBinding hProps bn vRes,
                                    paramsBound_addBinding hParams bn vRes hNotParam,
                                    hAlt2, hPr2, hOut2, hPre2⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · rw [Stack.Eval.runOps_append, hRun12]; exact hStkB
                                  · have hPop := stackInvLive_popN_push hInv2 2 bn vRes
                                    simpa [hStk2, StackState.push] using hPop
                                · right
                                  refine ⟨e1, e2, ?_, ?_⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · rw [Stack.Eval.runOps_append, hRun12]; exact hStkErr
  · -- safemod
    rename_i a b
    cases hda : sm.depth? a with
    | none => simp [hda] at hChk
    | some da =>
        cases hta : lookupType Γ a with
        | none => simp [hda, hta] at hChk
        | some ta => cases ta with
          | tBool | tBytes => simp [hda, hta] at hChk
          | tInt =>
              cases htb : lookupType Γ b with
              | none => simp [hda, hta, htb] at hChk
              | some tb => cases tb with
                | tBool | tBytes => simp [hda, hta, htb] at hChk
                | tInt =>
                    simp only [hda, hta, htb] at hChk
                    cases hTagA : (tags[da]? == some .ref) with
                    | false => simp [hTagA] at hChk
                    | true =>
                        simp only [hTagA, ↓reduceIte] at hChk
                        let p1 := Lower.loadRefOperand sm a [a, b] idx lastUses outerProtected
                        let t1 := bringToTopTags tags da .ref (Lower.operandConsume lastUses outerProtected a [a, b] idx)
                        cases hdb : p1.2.depth? b with
                        | none => simp [p1, hdb] at hChk
                        | some db =>
                            simp only [p1, hdb] at hChk
                            cases hTagB : (t1[db]? == some .ref) with
                            | false => simp [t1, hTagB] at hChk
                            | true =>
                                simp only [t1, hTagB, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                rw [lowerValueP_call_safemod, evalValueP_call]; dsimp only
                                obtain ⟨va, hResA, hMatchA⟩ := hT a .tInt hta
                                obtain ⟨vb, hResB, hMatchB⟩ := hT b .tInt htb
                                rcases va with ia | _ | _ | _ | _ <;> try exact False.elim hMatchA
                                rcases vb with ib | _ | _ | _ | _ <;> try exact False.elim hMatchB
                                have hCntEq : a = b → 2 ≤ ([a, b] : List String).count a := by intro h; subst h; simp [List.count]
                                obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                  load_two_operands_live hInv hda (beq_iff_eq.mp hTagA) hResA hResB hCntEq hdb (beq_iff_eq.mp hTagB)
                                rcases runOps_safemod_body ia ib stk2 tail hStk2 with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                · left
                                  refine ⟨anf.addBinding bn vRes, { stk2 with stack := vRes :: tail },
                                    ?_, ?_, ?_,
                                    typedEnv_addBinding hT bn vRes .tInt hMatchRes,
                                    typedParams_addBinding hP bn vRes,
                                    propsMatch_addBinding hProps bn vRes,
                                    paramsBound_addBinding hParams bn vRes hNotParam,
                                    hAlt2, hPr2, hOut2, hPre2⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · rw [Stack.Eval.runOps_append, hRun12]; exact hStkB
                                  · have hPop := stackInvLive_popN_push hInv2 2 bn vRes
                                    simpa [hStk2, StackState.push] using hPop
                                · right
                                  refine ⟨e1, e2, ?_, ?_⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · rw [Stack.Eval.runOps_append, hRun12]; exact hStkErr
  · -- divmod
    rename_i a b
    cases hda : sm.depth? a with
    | none => simp [hda] at hChk
    | some da =>
        cases hta : lookupType Γ a with
        | none => simp [hda, hta] at hChk
        | some ta => cases ta with
          | tBool | tBytes => simp [hda, hta] at hChk
          | tInt =>
              cases htb : lookupType Γ b with
              | none => simp [hda, hta, htb] at hChk
              | some tb => cases tb with
                | tBool | tBytes => simp [hda, hta, htb] at hChk
                | tInt =>
                    simp only [hda, hta, htb] at hChk
                    cases hTagA : (tags[da]? == some .ref) with
                    | false => simp [hTagA] at hChk
                    | true =>
                        simp only [hTagA, ↓reduceIte] at hChk
                        let p1 := Lower.loadRefOperand sm a [a, b] idx lastUses outerProtected
                        let t1 := bringToTopTags tags da .ref (Lower.operandConsume lastUses outerProtected a [a, b] idx)
                        cases hdb : p1.2.depth? b with
                        | none => simp [p1, hdb] at hChk
                        | some db =>
                            simp only [p1, hdb] at hChk
                            cases hTagB : (t1[db]? == some .ref) with
                            | false => simp [t1, hTagB] at hChk
                            | true =>
                                simp only [t1, hTagB, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                rw [lowerValueP_call_divmod, evalValueP_call]; dsimp only
                                obtain ⟨va, hResA, hMatchA⟩ := hT a .tInt hta
                                obtain ⟨vb, hResB, hMatchB⟩ := hT b .tInt htb
                                rcases va with ia | _ | _ | _ | _ <;> try exact False.elim hMatchA
                                rcases vb with ib | _ | _ | _ | _ <;> try exact False.elim hMatchB
                                have hCntEq : a = b → 2 ≤ ([a, b] : List String).count a := by intro h; subst h; simp [List.count]
                                obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                  load_two_operands_live hInv hda (beq_iff_eq.mp hTagA) hResA hResB hCntEq hdb (beq_iff_eq.mp hTagB)
                                rcases runOps_divmod_body ia ib stk2 tail hStk2 with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                · left
                                  refine ⟨anf.addBinding bn vRes, { stk2 with stack := vRes :: tail },
                                    ?_, ?_, ?_,
                                    typedEnv_addBinding hT bn vRes .tInt hMatchRes,
                                    typedParams_addBinding hP bn vRes,
                                    propsMatch_addBinding hProps bn vRes,
                                    paramsBound_addBinding hParams bn vRes hNotParam,
                                    hAlt2, hPr2, hOut2, hPre2⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · rw [Stack.Eval.runOps_append, hRun12]; exact hStkB
                                  · have hPop := stackInvLive_popN_push hInv2 2 bn vRes
                                    simpa [hStk2, StackState.push] using hPop
                                · right
                                  refine ⟨e1, e2, ?_, ?_⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · rw [Stack.Eval.runOps_append, hRun12]; exact hStkErr
  · -- percentOf
    rename_i amount bps
    cases hda : sm.depth? amount with
    | none => simp [hda] at hChk
    | some da =>
        cases hta : lookupType Γ amount with
        | none => simp [hda, hta] at hChk
        | some ta => cases ta with
          | tBool | tBytes => simp [hda, hta] at hChk
          | tInt =>
              cases htb : lookupType Γ bps with
              | none => simp [hda, hta, htb] at hChk
              | some tb => cases tb with
                | tBool | tBytes => simp [hda, hta, htb] at hChk
                | tInt =>
                    simp only [hda, hta, htb] at hChk
                    cases hTagA : (tags[da]? == some .ref) with
                    | false => simp [hTagA] at hChk
                    | true =>
                        simp only [hTagA, ↓reduceIte] at hChk
                        let p1 := Lower.loadRefOperand sm amount [amount, bps] idx lastUses outerProtected
                        let t1 := bringToTopTags tags da .ref (Lower.operandConsume lastUses outerProtected amount [amount, bps] idx)
                        cases hdb : p1.2.depth? bps with
                        | none => simp [p1, hdb] at hChk
                        | some db =>
                            simp only [p1, hdb] at hChk
                            cases hTagB : (t1[db]? == some .ref) with
                            | false => simp [t1, hTagB] at hChk
                            | true =>
                                simp only [t1, hTagB, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                rw [lowerValueP_call_percentOf, evalValueP_call]; dsimp only
                                obtain ⟨va, hResA, hMatchA⟩ := hT amount .tInt hta
                                obtain ⟨vb, hResB, hMatchB⟩ := hT bps .tInt htb
                                rcases va with ia | _ | _ | _ | _ <;> try exact False.elim hMatchA
                                rcases vb with ib | _ | _ | _ | _ <;> try exact False.elim hMatchB
                                have hCntEq : amount = bps → 2 ≤ ([amount, bps] : List String).count amount := by intro h; subst h; simp [List.count]
                                obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                  load_two_operands_live hInv hda (beq_iff_eq.mp hTagA) hResA hResB hCntEq hdb (beq_iff_eq.mp hTagB)
                                have ⟨hAnfB, hStkB⟩ := runOps_percentOf_body ia ib stk2 tail hStk2
                                left
                                refine ⟨anf.addBinding bn (.vBigint (Int.tdiv (ia * ib) 10000)),
                                  { stk2 with stack := .vBigint (Int.tdiv (ia * ib) 10000) :: tail },
                                  ?_, ?_, ?_,
                                  typedEnv_addBinding hT bn (.vBigint (Int.tdiv (ia * ib) 10000)) .tInt trivial,
                                  typedParams_addBinding hP bn (.vBigint (Int.tdiv (ia * ib) 10000)),
                                  propsMatch_addBinding hProps bn (.vBigint (Int.tdiv (ia * ib) 10000)),
                                  paramsBound_addBinding hParams bn (.vBigint (Int.tdiv (ia * ib) 10000)) hNotParam,
                                  hAlt2, hPr2, hOut2, hPre2⟩
                                · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                · rw [Stack.Eval.runOps_append, hRun12]; exact hStkB
                                · have hPop := stackInvLive_popN_push hInv2 2 bn (.vBigint (Int.tdiv (ia * ib) 10000))
                                  simpa [hStk2, StackState.push] using hPop
  · -- mulDiv
    rename_i a b c
    cases hda : sm.depth? a with
    | none => simp [hda] at hChk
    | some da =>
        cases hta : lookupType Γ a with
        | none => simp [hda, hta] at hChk
        | some ta => cases ta with
          | tBool | tBytes => simp [hda, hta] at hChk
          | tInt =>
              cases htb : lookupType Γ b with
              | none => simp [hda, hta, htb] at hChk
              | some tb => cases tb with
                | tBool | tBytes => simp [hda, hta, htb] at hChk
                | tInt =>
                    cases htc : lookupType Γ c with
                    | none => simp [hda, hta, htb, htc] at hChk
                    | some tc => cases tc with
                      | tBool | tBytes => simp [hda, hta, htb, htc] at hChk
                      | tInt =>
                          simp only [hda, hta, htb, htc] at hChk
                          cases hTagA : (tags[da]? == some .ref) with
                          | false => simp [hTagA] at hChk
                          | true =>
                              simp only [hTagA, ↓reduceIte] at hChk
                              let p1 := Lower.loadRefOperand sm a [a, b, c] idx lastUses outerProtected
                              let t1 := bringToTopTags tags da .ref (Lower.operandConsume lastUses outerProtected a [a, b, c] idx)
                              cases hdb : p1.2.depth? b with
                              | none => simp [p1, hdb] at hChk
                              | some db =>
                                  simp only [p1, hdb] at hChk
                                  cases hTagB : (t1[db]? == some .ref) with
                                  | false => simp [t1, hTagB] at hChk
                                  | true =>
                                      simp only [t1, hTagB, ↓reduceIte] at hChk
                                      let p2 := Lower.loadRefOperand p1.2 b [a, b, c] idx lastUses outerProtected
                                      let t2 := bringToTopTags t1 db .ref (Lower.operandConsume lastUses outerProtected b [a, b, c] idx)
                                      let smPostMul : StackMap := (p2.2.popN 2).push "_mulDiv_intermediate"
                                      let tPostMul : List SlotTag := .dead :: t2.drop 2
                                      cases hdc : smPostMul.depth? c with
                                      | none => simp [p1, p2, smPostMul, hdc] at hChk
                                      | some dc =>
                                          simp only [p1, p2, smPostMul, hdc] at hChk
                                          cases hTagC : (tPostMul[dc]? == some .ref) with
                                          | false => simp [t1, t2, tPostMul, hTagC] at hChk
                                          | true =>
                                              simp only [t1, t2, tPostMul, hTagC, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                              rw [lowerValueP_call_mulDiv, evalValueP_call]; dsimp only
                                              obtain ⟨va, hResA, hMatchA⟩ := hT a .tInt hta
                                              obtain ⟨vb, hResB, hMatchB⟩ := hT b .tInt htb
                                              obtain ⟨vc, hResC, hMatchC⟩ := hT c .tInt htc
                                              rcases va with ia | _ | _ | _ | _ <;> try exact False.elim hMatchA
                                              rcases vb with ib | _ | _ | _ | _ <;> try exact False.elim hMatchB
                                              rcases vc with ic | _ | _ | _ | _ <;> try exact False.elim hMatchC
                                              have hCntEq : a = b → 2 ≤ ([a, b, c] : List String).count a := by
                                                intro h; subst h; simp [List.count]
                                              obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                                load_two_operands_live hInv hda (beq_iff_eq.mp hTagA) hResA hResB hCntEq hdb (beq_iff_eq.mp hTagB)
                                              have hMul := runOps_mul_step ia ib stk2 tail hStk2
                                              have hInvMid : StackInvLive smPostMul tPostMul anf { stk2 with stack := .vBigint (ia * ib) :: tail } := by
                                                have hPop := stackInvLive_popN hInv2 2
                                                rw [hStk2] at hPop
                                                exact stackInvLive_push hPop "_mulDiv_intermediate" .dead (.vBigint (ia * ib)) trivial
                                              have hTagCEq : tPostMul[dc]? = some .ref := beq_iff_eq.mp hTagC
                                              have hDcGe1 : 1 ≤ dc := by
                                                cases dc with
                                                | zero => simp [tPostMul] at hTagCEq
                                                | succ _ => omega
                                              obtain ⟨stk3, tail3, hRun3, hStk3, hAlt3, hPr3, hOut3, hPre3, hInv3⟩ :=
                                                bringToTop_live_preserves_top0
                                                  (Lower.operandConsume lastUses outerProtected c [a, b, c] idx)
                                                  hInvMid rfl hdc hTagCEq hDcGe1 hResC
                                              have hPref : runOps (p1.1 ++ p2.1 ++ [.opcode "OP_MUL"] ++
                                                  (Lower.loadRefOperand smPostMul c [a, b, c] idx lastUses outerProtected).1) stk = .ok stk3 := by
                                                rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hRun12]
                                                dsimp only; rw [hMul]; simp only [Lower.loadRefOperand]; exact hRun3
                                              by_cases hic : ic = 0
                                              · subst hic
                                                right
                                                refine ⟨.divByZero, .divByZero, ?_, ?_⟩
                                                · have hAnfErr : ANF.Eval.callBuiltin? "mulDiv" [.vBigint ia, .vBigint ib, .vBigint 0] = .error .divByZero := rfl
                                                  simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hResC, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                · rw [Stack.Eval.runOps_append, hPref]
                                                  exact (runOps_div_step (ia * ib) 0 stk3 tail3 hStk3).2 rfl
                                              · have hbeq : (ic == 0) = false := beq_false_of_ne hic
                                                have hDiv := (runOps_div_step (ia * ib) ic stk3 tail3 hStk3).1 hic
                                                left
                                                refine ⟨anf.addBinding bn (.vBigint (Int.tdiv (ia * ib) ic)),
                                                  { stk3 with stack := .vBigint (Int.tdiv (ia * ib) ic) :: tail3 },
                                                  ?_, ?_, ?_,
                                                  typedEnv_addBinding hT bn (.vBigint (Int.tdiv (ia * ib) ic)) .tInt trivial,
                                                  typedParams_addBinding hP bn (.vBigint (Int.tdiv (ia * ib) ic)),
                                                  propsMatch_addBinding hProps bn (.vBigint (Int.tdiv (ia * ib) ic)),
                                                  paramsBound_addBinding hParams bn (.vBigint (Int.tdiv (ia * ib) ic)) hNotParam,
                                                  by rw [hAlt3, hAlt2], by rw [hPr3, hPr2], by rw [hOut3, hOut2], by rw [hPre3, hPre2]⟩
                                                · have hAnfB : ANF.Eval.callBuiltin? "mulDiv" [.vBigint ia, .vBigint ib, .vBigint ic] =
                                                      .ok (some (.vBigint (Int.tdiv (ia * ib) ic))) := by
                                                    change (if (ic == 0) = true then Except.error EvalError.divByZero else Except.ok (some (Value.vBigint (Int.tdiv (ia * ib) ic)))) = _
                                                    simp [hbeq]
                                                  simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hResC, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                · rw [Stack.Eval.runOps_append, hPref]; exact hDiv
                                                · have hPop := stackInvLive_popN_push hInv3 2 bn (.vBigint (Int.tdiv (ia * ib) ic))
                                                  simpa [hStk3, StackState.push] using hPop
  · -- clamp
    rename_i val lo hi
    cases hdv : sm.depth? val with
    | none => simp [hdv] at hChk
    | some dv =>
        cases htv : lookupType Γ val with
        | none => simp [hdv, htv] at hChk
        | some tv => cases tv with
          | tBool | tBytes => simp [hdv, htv] at hChk
          | tInt =>
              cases htl : lookupType Γ lo with
              | none => simp [hdv, htv, htl] at hChk
              | some tl => cases tl with
                | tBool | tBytes => simp [hdv, htv, htl] at hChk
                | tInt =>
                    cases hth : lookupType Γ hi with
                    | none => simp [hdv, htv, htl, hth] at hChk
                    | some th => cases th with
                      | tBool | tBytes => simp [hdv, htv, htl, hth] at hChk
                      | tInt =>
                          simp only [hdv, htv, htl, hth] at hChk
                          cases hTagV : (tags[dv]? == some .ref) with
                          | false => simp [hTagV] at hChk
                          | true =>
                              simp only [hTagV, ↓reduceIte] at hChk
                              let p1 := Lower.loadRefOperand sm val [val, lo, hi] idx lastUses outerProtected
                              let t1 := bringToTopTags tags dv .ref (Lower.operandConsume lastUses outerProtected val [val, lo, hi] idx)
                              cases hdl : p1.2.depth? lo with
                              | none => simp [p1, hdl] at hChk
                              | some dl =>
                                  simp only [p1, hdl] at hChk
                                  cases hTagL : (t1[dl]? == some .ref) with
                                  | false => simp [t1, hTagL] at hChk
                                  | true =>
                                      simp only [t1, hTagL, ↓reduceIte] at hChk
                                      let p2 := Lower.loadRefOperand p1.2 lo [val, lo, hi] idx lastUses outerProtected
                                      let t2 := bringToTopTags t1 dl .ref (Lower.operandConsume lastUses outerProtected lo [val, lo, hi] idx)
                                      let smPostMax : StackMap := (p2.2.popN 2).push "_clamp_intermediate"
                                      let tPostMax : List SlotTag := .dead :: t2.drop 2
                                      cases hdh : smPostMax.depth? hi with
                                      | none => simp [p1, p2, smPostMax, hdh] at hChk
                                      | some dh =>
                                          simp only [p1, p2, smPostMax, hdh] at hChk
                                          cases hTagH : (tPostMax[dh]? == some .ref) with
                                          | false => simp [t1, t2, tPostMax, hTagH] at hChk
                                          | true =>
                                              simp only [t1, t2, tPostMax, hTagH, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                              rw [lowerValueP_call_clamp, evalValueP_call]; dsimp only
                                              obtain ⟨vv, hResV, hMatchV⟩ := hT val .tInt htv
                                              obtain ⟨vl, hResL, hMatchL⟩ := hT lo .tInt htl
                                              obtain ⟨vh, hResH, hMatchH⟩ := hT hi .tInt hth
                                              rcases vv with iv | _ | _ | _ | _ <;> try exact False.elim hMatchV
                                              rcases vl with il | _ | _ | _ | _ <;> try exact False.elim hMatchL
                                              rcases vh with ih | _ | _ | _ | _ <;> try exact False.elim hMatchH
                                              have hCntEq : val = lo → 2 ≤ ([val, lo, hi] : List String).count val := by
                                                intro h; subst h; simp [List.count]
                                              obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                                load_two_operands_live hInv hdv (beq_iff_eq.mp hTagV) hResV hResL hCntEq hdl (beq_iff_eq.mp hTagL)
                                              have hMax := runOps_max_step iv il stk2 tail hStk2
                                              have hInvMid : StackInvLive smPostMax tPostMax anf { stk2 with stack := .vBigint (max iv il) :: tail } := by
                                                have hPop := stackInvLive_popN hInv2 2
                                                rw [hStk2] at hPop
                                                exact stackInvLive_push hPop "_clamp_intermediate" .dead (.vBigint (max iv il)) trivial
                                              have hTagHEq : tPostMax[dh]? = some .ref := beq_iff_eq.mp hTagH
                                              have hDhGe1 : 1 ≤ dh := by
                                                cases dh with
                                                | zero => simp [tPostMax] at hTagHEq
                                                | succ _ => omega
                                              obtain ⟨stk3, tail3, hRun3, hStk3, hAlt3, hPr3, hOut3, hPre3, hInv3⟩ :=
                                                bringToTop_live_preserves_top0
                                                  (Lower.operandConsume lastUses outerProtected hi [val, lo, hi] idx)
                                                  hInvMid rfl hdh hTagHEq hDhGe1 hResH
                                              have hMin := runOps_min_step (max iv il) ih stk3 tail3 hStk3
                                              left
                                              refine ⟨anf.addBinding bn (.vBigint (min (max iv il) ih)),
                                                { stk3 with stack := .vBigint (min (max iv il) ih) :: tail3 },
                                                ?_, ?_, ?_,
                                                typedEnv_addBinding hT bn (.vBigint (min (max iv il) ih)) .tInt trivial,
                                                typedParams_addBinding hP bn (.vBigint (min (max iv il) ih)),
                                                propsMatch_addBinding hProps bn (.vBigint (min (max iv il) ih)),
                                                paramsBound_addBinding hParams bn (.vBigint (min (max iv il) ih)) hNotParam,
                                                by rw [hAlt3, hAlt2], by rw [hPr3, hPr2], by rw [hOut3, hOut2], by rw [hPre3, hPre2]⟩
                                              · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResV, hResL, hResH, ANF.Eval.callBuiltin?, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                              · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hRun12]
                                                dsimp only; rw [hMax]; dsimp only
                                                have hR3 : runOps (Lower.loadRefOperand smPostMax hi [val, lo, hi] idx lastUses outerProtected).1
                                                    { stk2 with stack := .vBigint (max iv il) :: tail } = .ok stk3 := hRun3
                                                change (match runOps (Lower.loadRefOperand smPostMax hi [val, lo, hi] idx lastUses outerProtected).1
                                                  { stk2 with stack := .vBigint (max iv il) :: tail } with
                                                  | Except.error e => Except.error e
                                                  | Except.ok s' => runOps [.opcode "OP_MIN"] s') = _
                                                rw [hR3]; exact hMin
                                              · have hPop := stackInvLive_popN_push hInv3 2 bn (.vBigint (min (max iv il) ih))
                                                simpa [hStk3, StackState.push] using hPop
  · -- sign
    rename_i x
    cases hdx : sm.depth? x with
    | none => simp [hdx] at hChk
    | some dx =>
        cases htx : lookupType Γ x with
        | none => simp [hdx, htx] at hChk
        | some tx => cases tx with
          | tBool | tBytes => simp [hdx, htx] at hChk
          | tInt =>
              simp only [hdx, htx] at hChk
              cases hTagX : (tags[dx]? == some .ref) with
              | false => simp [hTagX] at hChk
              | true =>
                  simp only [hTagX, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                  rw [lowerValueP_call_sign, evalValueP_call]; dsimp only
                  obtain ⟨vx, hResX, hMatchX⟩ := hT x .tInt htx
                  rcases vx with ix | _ | _ | _ | _ <;> try exact False.elim hMatchX
                  let c := !Lower.listContains outerProtected x && Lower.isLastUse lastUses x idx
                  obtain ⟨stk1, hRun1, hHead1, _, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                    runOps_bringToTopLive c hInv hdx (beq_iff_eq.mp hTagX) (by decide) hResX
                  cases hStk1 : stk1.stack with
                  | nil => simp [hStk1] at hHead1
                  | cons vTop tail =>
                      simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1; subst hHead1
                      have ⟨hAnfB, hStkB⟩ := runOps_sign_body ix stk1 tail hStk1
                      let sgn : Int := if ix = 0 then 0 else if ix > 0 then 1 else -1
                      left
                      refine ⟨anf.addBinding bn (.vBigint sgn), { stk1 with stack := .vBigint sgn :: tail },
                        ?_, ?_, ?_,
                        typedEnv_addBinding hT bn (.vBigint sgn) .tInt trivial,
                        typedParams_addBinding hP bn (.vBigint sgn),
                        propsMatch_addBinding hProps bn (.vBigint sgn),
                        paramsBound_addBinding hParams bn (.vBigint sgn) hNotParam,
                        hAlt1, hPr1, hOut1, hPre1⟩
                      · simp [sgn, List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResX, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                      · rw [Stack.Eval.runOps_append]
                        have hR : runOps (Lower.loadRefLive sm x idx lastUses outerProtected).1 stk = .ok stk1 := by
                          simpa [Lower.loadRefLive, c] using hRun1
                        rw [hR]; exact hStkB
                      · change StackInvLive _ (bringToTopTags tags dx .ref c) anf stk1 at hInv1
                        have hPop := stackInvLive_popN_push hInv1 1 bn (.vBigint sgn)
                        simpa [Lower.loadRefLive, c, hStk1, StackState.push] using hPop
  · -- split
    rename_i data idxRef
    cases hda : sm.depth? data with
    | none => simp [hda] at hChk
    | some da =>
        cases hta : lookupType Γ data with
        | none => simp [hda, hta] at hChk
        | some ta => cases ta with
          | tInt | tBool => simp [hda, hta] at hChk
          | tBytes =>
              cases htb : lookupType Γ idxRef with
              | none => simp [hda, hta, htb] at hChk
              | some tb => cases tb with
                | tBool | tBytes => simp [hda, hta, htb] at hChk
                | tInt =>
                    simp only [hda, hta, htb] at hChk
                    cases hTagA : (tags[da]? == some .ref) with
                    | false => simp [hTagA] at hChk
                    | true =>
                        simp only [hTagA, ↓reduceIte] at hChk
                        let p1 := Lower.loadRefOperand sm data [data, idxRef] idx lastUses outerProtected
                        let t1 := bringToTopTags tags da .ref (Lower.operandConsume lastUses outerProtected data [data, idxRef] idx)
                        cases hdb : p1.2.depth? idxRef with
                        | none => simp [p1, hdb] at hChk
                        | some db =>
                            simp only [p1, hdb] at hChk
                            cases hTagB : (t1[db]? == some .ref) with
                            | false => simp [t1, hTagB] at hChk
                            | true =>
                                simp only [t1, hTagB, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                rw [lowerValueP_call_split, evalValueP_call]; dsimp only
                                obtain ⟨va, hResA, hMatchA⟩ := hT data .tBytes hta
                                obtain ⟨vb, hResB, hMatchB⟩ := hT idxRef .tInt htb
                                rcases va with _ | _ | bs | _ | _ <;> try exact False.elim hMatchA
                                rcases vb with ib | _ | _ | _ | _ <;> try exact False.elim hMatchB
                                have hCntEq : data = idxRef → 2 ≤ ([data, idxRef] : List String).count data := by intro h; subst h; simp [List.count]
                                obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                  load_two_operands_live hInv hda (beq_iff_eq.mp hTagA) hResA hResB hCntEq hdb (beq_iff_eq.mp hTagB)
                                rcases runOps_split_body bs ib stk2 tail hStk2 with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                · left
                                  refine ⟨anf.addBinding bn vRes, { stk2 with stack := vRes :: tail },
                                    ?_, ?_, ?_,
                                    typedEnv_addBinding hT bn vRes .tBytes hMatchRes,
                                    typedParams_addBinding hP bn vRes,
                                    propsMatch_addBinding hProps bn vRes,
                                    paramsBound_addBinding hParams bn vRes hNotParam,
                                    hAlt2, hPr2, hOut2, hPre2⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · simp only [Lower.lowerArgsLive, List.append_nil]
                                    rw [Stack.Eval.runOps_append, hRun12]; exact hStkB
                                  · have hPop := stackInvLive_popN_push hInv2 2 bn vRes
                                    simpa [Lower.lowerArgsLive, hStk2, StackState.push] using hPop
                                · right
                                  refine ⟨e1, e2, ?_, ?_⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · simp only [Lower.lowerArgsLive, List.append_nil]
                                    rw [Stack.Eval.runOps_append, hRun12]; exact hStkErr
  · -- __array_access (F-0166)
    rename_i data idxRef
    cases hda : sm.depth? data with
    | none => simp [hda] at hChk
    | some da =>
        cases hta : lookupType Γ data with
        | none => simp [hda, hta] at hChk
        | some ta => cases ta with
          | tInt | tBool => simp [hda, hta] at hChk
          | tBytes =>
              cases htb : lookupType Γ idxRef with
              | none => simp [hda, hta, htb] at hChk
              | some tb => cases tb with
                | tBool | tBytes => simp [hda, hta, htb] at hChk
                | tInt =>
                    simp only [hda, hta, htb] at hChk
                    cases hTagA : (tags[da]? == some .ref) with
                    | false => simp [hTagA] at hChk
                    | true =>
                        simp only [hTagA, ↓reduceIte] at hChk
                        let p1 := Lower.loadRefOperand sm data [data, idxRef] idx lastUses outerProtected
                        let t1 := bringToTopTags tags da .ref (Lower.operandConsume lastUses outerProtected data [data, idxRef] idx)
                        cases hdb : p1.2.depth? idxRef with
                        | none => simp [p1, hdb] at hChk
                        | some db =>
                            simp only [p1, hdb] at hChk
                            cases hTagB : (t1[db]? == some .ref) with
                            | false => simp [t1, hTagB] at hChk
                            | true =>
                                simp only [t1, hTagB, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                rw [lowerValueP_call_arrayAccess, evalValueP_call]; dsimp only
                                obtain ⟨va, hResA, hMatchA⟩ := hT data .tBytes hta
                                obtain ⟨vb, hResB, hMatchB⟩ := hT idxRef .tInt htb
                                rcases va with _ | _ | bs | _ | _ <;> try exact False.elim hMatchA
                                rcases vb with ib | _ | _ | _ | _ <;> try exact False.elim hMatchB
                                have hCntEq : data = idxRef → 2 ≤ ([data, idxRef] : List String).count data := by intro h; subst h; simp [List.count]
                                obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                  load_two_operands_live hInv hda (beq_iff_eq.mp hTagA) hResA hResB hCntEq hdb (beq_iff_eq.mp hTagB)
                                rcases runOps_arrayAccess_body bs ib stk2 tail hStk2 with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                · left
                                  refine ⟨anf.addBinding bn vRes, { stk2 with stack := vRes :: tail },
                                    ?_, ?_, ?_,
                                    typedEnv_addBinding hT bn vRes .tInt hMatchRes,
                                    typedParams_addBinding hP bn vRes,
                                    propsMatch_addBinding hProps bn vRes,
                                    paramsBound_addBinding hParams bn vRes hNotParam,
                                    hAlt2, hPr2, hOut2, hPre2⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · simp only [Lower.lowerArgsLive, List.append_nil]
                                    rw [Stack.Eval.runOps_append, hRun12]; exact hStkB
                                  · have hPop := stackInvLive_popN_push hInv2 2 bn vRes
                                    simpa [Lower.lowerArgsLive, hStk2, StackState.push] using hPop
                                · right
                                  refine ⟨e1, e2, ?_, ?_⟩
                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · simp only [Lower.lowerArgsLive, List.append_nil]
                                    rw [Stack.Eval.runOps_append, hRun12]; exact hStkErr
  · -- substr
    rename_i data startRef lenRef
    cases hda : sm.depth? data with
    | none => simp [hda] at hChk
    | some da =>
        cases hta : lookupType Γ data with
        | none => simp [hda, hta] at hChk
        | some ta => cases ta with
          | tInt | tBool => simp [hda, hta] at hChk
          | tBytes =>
              cases htb : lookupType Γ startRef with
              | none => simp [hda, hta, htb] at hChk
              | some tb => cases tb with
                | tBool | tBytes => simp [hda, hta, htb] at hChk
                | tInt =>
                    cases htc : lookupType Γ lenRef with
                    | none => simp [hda, hta, htb, htc] at hChk
                    | some tc => cases tc with
                      | tBool | tBytes => simp [hda, hta, htb, htc] at hChk
                      | tInt =>
                          simp only [hda, hta, htb, htc] at hChk
                          cases hTagA : (tags[da]? == some .ref) with
                          | false => simp [hTagA] at hChk
                          | true =>
                              simp only [hTagA, ↓reduceIte] at hChk
                              let p1 := Lower.loadRefOperand sm data [data, startRef, lenRef] idx lastUses outerProtected
                              let t1 := bringToTopTags tags da .ref (Lower.operandConsume lastUses outerProtected data [data, startRef, lenRef] idx)
                              cases hdb : p1.2.depth? startRef with
                              | none => simp [p1, hdb] at hChk
                              | some db =>
                                  simp only [p1, hdb] at hChk
                                  cases hTagB : (t1[db]? == some .ref) with
                                  | false => simp [t1, hTagB] at hChk
                                  | true =>
                                      simp only [t1, hTagB, ↓reduceIte] at hChk
                                      let p2 := Lower.loadRefOperand p1.2 startRef [data, startRef, lenRef] idx lastUses outerProtected
                                      let t2 := bringToTopTags t1 db .ref (Lower.operandConsume lastUses outerProtected startRef [data, startRef, lenRef] idx)
                                      let smAfterFirst : StackMap := (p2.2.popN 2).push "_substr_right"
                                      let tAfterFirst : List SlotTag := .dead :: t2.drop 2
                                      cases hdc : smAfterFirst.depth? lenRef with
                                      | none => simp [p1, p2, smAfterFirst, hdc] at hChk
                                      | some dc =>
                                          simp only [p1, p2, smAfterFirst, hdc] at hChk
                                          cases hTagC : (tAfterFirst[dc]? == some .ref) with
                                          | false => simp [t1, t2, tAfterFirst, hTagC] at hChk
                                          | true =>
                                              simp only [t1, t2, tAfterFirst, hTagC, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                              rw [lowerValueP_call_substr, evalValueP_call]; dsimp only
                                              obtain ⟨va, hResA, hMatchA⟩ := hT data .tBytes hta
                                              obtain ⟨vb, hResB, hMatchB⟩ := hT startRef .tInt htb
                                              obtain ⟨vc, hResC, hMatchC⟩ := hT lenRef .tInt htc
                                              rcases va with _ | _ | bs | _ | _ <;> try exact False.elim hMatchA
                                              rcases vb with iStart | _ | _ | _ | _ <;> try exact False.elim hMatchB
                                              rcases vc with iLen | _ | _ | _ | _ <;> try exact False.elim hMatchC
                                              have hCntEq : data = startRef → 2 ≤ ([data, startRef, lenRef] : List String).count data := by
                                                intro h; subst h; simp [List.count]
                                              obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                                load_two_operands_live hInv hda (beq_iff_eq.mp hTagA) hResA hResB hCntEq hdb (beq_iff_eq.mp hTagB)
                                              have hAnfSubstr := callBuiltin_substr_eq bs iStart iLen
                                              by_cases hOk1 : 0 ≤ iStart ∧ iStart.toNat ≤ bs.size
                                              · have hSplit1 := (runOps_split_nip_step bs iStart stk2 tail hStk2).1 hOk1
                                                let bsRight := bs.extract iStart.toNat bs.size
                                                have hInvMid : StackInvLive smAfterFirst tAfterFirst anf { stk2 with stack := .vBytes bsRight :: tail } := by
                                                  have hPop := stackInvLive_popN hInv2 2
                                                  rw [hStk2] at hPop
                                                  exact stackInvLive_push hPop "_substr_right" .dead (.vBytes bsRight) trivial
                                                have hTagCEq : tAfterFirst[dc]? = some .ref := beq_iff_eq.mp hTagC
                                                have hDcGe1 : 1 ≤ dc := by
                                                  cases dc with
                                                  | zero => simp [tAfterFirst] at hTagCEq
                                                  | succ _ => omega
                                                obtain ⟨stk3, tail3, hRun3, hStk3, hAlt3, hPr3, hOut3, hPre3, hInv3⟩ :=
                                                  bringToTop_live_preserves_top0
                                                    (Lower.operandConsume lastUses outerProtected lenRef [data, startRef, lenRef] idx)
                                                    hInvMid rfl hdc hTagCEq hDcGe1 hResC
                                                have hRightSz : bsRight.size = bs.size - iStart.toNat := by
                                                  simp only [bsRight, ByteArray.size_extract]; omega
                                                by_cases hOk2 : 0 ≤ iLen ∧ iLen.toNat ≤ bsRight.size
                                                · have hSplit2 := (runOps_split_drop_step bsRight iLen stk3 tail3 hStk3).1 hOk2
                                                  have hExtEq : bsRight.extract 0 iLen.toNat = bs.extract iStart.toNat (iStart.toNat + iLen.toNat) :=
                                                    byteArray_extract_extract_zero bs iStart.toNat iLen.toNat (by omega)
                                                  have hAnfOk : ANF.Eval.callBuiltin? "substr" [.vBytes bs, .vBigint iStart, .vBigint iLen] =
                                                      .ok (some (.vBytes (bs.extract iStart.toNat (iStart.toNat + iLen.toNat)))) := by
                                                    rw [hAnfSubstr]
                                                    have hns : ¬(iStart < 0) := by omega
                                                    have hnl : ¬(iLen < 0) := by omega
                                                    have hnb : ¬(iStart.toNat + iLen.toNat > bs.size) := by omega
                                                    simp only [hns, hnl, hnb, ↓reduceIte]
                                                  left
                                                  refine ⟨anf.addBinding bn (.vBytes (bs.extract iStart.toNat (iStart.toNat + iLen.toNat))),
                                                    { stk3 with stack := .vBytes (bs.extract iStart.toNat (iStart.toNat + iLen.toNat)) :: tail3 },
                                                    ?_, ?_, ?_,
                                                    typedEnv_addBinding hT bn (.vBytes (bs.extract iStart.toNat (iStart.toNat + iLen.toNat))) .tBytes trivial,
                                                    typedParams_addBinding hP bn (.vBytes (bs.extract iStart.toNat (iStart.toNat + iLen.toNat))),
                                                    propsMatch_addBinding hProps bn (.vBytes (bs.extract iStart.toNat (iStart.toNat + iLen.toNat))),
                                                    paramsBound_addBinding hParams bn (.vBytes (bs.extract iStart.toNat (iStart.toNat + iLen.toNat))) hNotParam,
                                                    by rw [hAlt3, hAlt2], by rw [hPr3, hPr2], by rw [hOut3, hOut2], by rw [hPre3, hPre2]⟩
                                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hResC, hAnfOk, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                  · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hRun12]
                                                    dsimp only; rw [hSplit1]; dsimp only
                                                    have hR3 : runOps (Lower.loadRefOperand smAfterFirst lenRef [data, startRef, lenRef] idx lastUses outerProtected).1
                                                        { stk2 with stack := .vBytes bsRight :: tail } = .ok stk3 := hRun3
                                                    change (match runOps (Lower.loadRefOperand smAfterFirst lenRef [data, startRef, lenRef] idx lastUses outerProtected).1
                                                      { stk2 with stack := .vBytes bsRight :: tail } with
                                                      | Except.error e => Except.error e
                                                      | Except.ok s' => runOps [.opcode "OP_SPLIT", .drop] s') = _
                                                    rw [hR3]; dsimp only; rw [hSplit2, hExtEq]
                                                  · have hPop := stackInvLive_popN_push hInv3 2 bn (.vBytes (bs.extract iStart.toNat (iStart.toNat + iLen.toNat)))
                                                    simpa [hStk3, StackState.push] using hPop
                                                · obtain ⟨e2, hE2⟩ := (runOps_split_drop_step bsRight iLen stk3 tail3 hStk3).2 hOk2
                                                  have hAnfErr : ∃ e1, ANF.Eval.callBuiltin? "substr" [.vBytes bs, .vBigint iStart, .vBigint iLen] = .error e1 := by
                                                    have hns : ¬(iStart < 0) := by omega
                                                    by_cases hl : iLen < 0
                                                    · exact ⟨.typeError "substr expects non-negative length", by rw [hAnfSubstr]; simp only [hns, hl, ↓reduceIte]⟩
                                                    · have hb : iStart.toNat + iLen.toNat > bs.size := by omega
                                                      exact ⟨.typeError "substr out of bounds", by rw [hAnfSubstr]; simp only [hns, hl, hb, ↓reduceIte]⟩
                                                  obtain ⟨e1, hE1⟩ := hAnfErr
                                                  right
                                                  refine ⟨e1, e2, ?_, ?_⟩
                                                  · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hResC, hE1, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                  · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hRun12]
                                                    dsimp only; rw [hSplit1]; dsimp only
                                                    have hR3 : runOps (Lower.loadRefOperand smAfterFirst lenRef [data, startRef, lenRef] idx lastUses outerProtected).1
                                                        { stk2 with stack := .vBytes bsRight :: tail } = .ok stk3 := hRun3
                                                    change (match runOps (Lower.loadRefOperand smAfterFirst lenRef [data, startRef, lenRef] idx lastUses outerProtected).1
                                                      { stk2 with stack := .vBytes bsRight :: tail } with
                                                      | Except.error e => Except.error e
                                                      | Except.ok s' => runOps [.opcode "OP_SPLIT", .drop] s') = _
                                                    rw [hR3]; exact hE2
                                              · obtain ⟨e2, hE2⟩ := (runOps_split_nip_step bs iStart stk2 tail hStk2).2 hOk1
                                                have hAnfErr : ∃ e1, ANF.Eval.callBuiltin? "substr" [.vBytes bs, .vBigint iStart, .vBigint iLen] = .error e1 := by
                                                  by_cases hs : iStart < 0
                                                  · exact ⟨.typeError "substr expects non-negative start", by rw [hAnfSubstr]; simp only [hs, ↓reduceIte]⟩
                                                  · by_cases hl : iLen < 0
                                                    · exact ⟨.typeError "substr expects non-negative length", by rw [hAnfSubstr]; simp only [hs, hl, ↓reduceIte]⟩
                                                    · have hb : iStart.toNat + iLen.toNat > bs.size := by omega
                                                      exact ⟨.typeError "substr out of bounds", by rw [hAnfSubstr]; simp only [hs, hl, hb, ↓reduceIte]⟩
                                                obtain ⟨e1, hE1⟩ := hAnfErr
                                                right
                                                refine ⟨e1, e2, ?_, ?_⟩
                                                · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResA, hResB, hResC, hE1, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hRun12]
                                                  dsimp only; rw [hE2]
  · -- reverseBytes
    rename_i x
    cases hdx : sm.depth? x with
    | none => simp [hdx] at hChk
    | some dx =>
        cases htx : lookupType Γ x with
        | none => simp [hdx, htx] at hChk
        | some tx => cases tx with
          | tInt | tBool => simp [hdx, htx] at hChk
          | tBytes =>
              simp only [hdx, htx] at hChk
              cases hTagX : (tags[dx]? == some .ref) with
              | false => simp [hTagX] at hChk
              | true =>
                  simp only [hTagX, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                  rw [lowerValueP_call_reverseBytes, evalValueP_call]; dsimp only
                  obtain ⟨vx, hResX, hMatchX⟩ := hT x .tBytes htx
                  rcases vx with _ | _ | bs | _ | _ <;> try exact False.elim hMatchX
                  let c := !Lower.listContains outerProtected x && Lower.isLastUse lastUses x idx
                  obtain ⟨stk1, hRun1, hHead1, _, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                    runOps_bringToTopLive c hInv hdx (beq_iff_eq.mp hTagX) (by decide) hResX
                  cases hStk1 : stk1.stack with
                  | nil => simp [hStk1] at hHead1
                  | cons vTop tail =>
                      simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1; subst hHead1
                      rcases runOps_reverseBytes_body bs stk1 tail hStk1 with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                      · left
                        refine ⟨anf.addBinding bn vRes, { stk1 with stack := vRes :: tail },
                          ?_, ?_, ?_,
                          typedEnv_addBinding hT bn vRes .tBytes hMatchRes,
                          typedParams_addBinding hP bn vRes,
                          propsMatch_addBinding hProps bn vRes,
                          paramsBound_addBinding hParams bn vRes hNotParam,
                          hAlt1, hPr1, hOut1, hPre1⟩
                        · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResX, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                        · rw [Stack.Eval.runOps_append]
                          have hR : runOps (Lower.loadRefLive sm x idx lastUses outerProtected).1 stk = .ok stk1 := by
                            simpa [Lower.loadRefLive, c] using hRun1
                          rw [hR]; exact hStkB
                        · change StackInvLive _ (bringToTopTags tags dx .ref c) anf stk1 at hInv1
                          have hPop := stackInvLive_popN_push hInv1 1 bn vRes
                          simpa [Lower.loadRefLive, c, hStk1, StackState.push] using hPop
                      · right
                        refine ⟨e1, e2, ?_, ?_⟩
                        · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResX, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                        · rw [Stack.Eval.runOps_append]
                          have hR : runOps (Lower.loadRefLive sm x idx lastUses outerProtected).1 stk = .ok stk1 := by
                            simpa [Lower.loadRefLive, c] using hRun1
                          rw [hR]; exact hStkErr
  · cases hChk

private theorem runOps_dropAtDepth {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState} {obj : String} {d : Nat}
    (hInv : StackInvLive sm tags anf stk) (hd : sm.depth? obj = some d) :
    runOps ((Lower.bringToTop sm obj true).1 ++ [.drop]) stk = .ok { stk with stack := stk.stack.eraseIdx d } ∧
    StackInvLive ((Lower.bringToTop sm obj true).2.popN 1) (tags.eraseIdx d) anf { stk with stack := stk.stack.eraseIdx d } := by
  have ⟨hLt, _⟩ := depth?_some_getElem? hd
  have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  have hSmEq : (Lower.bringToTop sm obj true).2.popN 1 = sm.eraseIdx d := by
    rw [bringToTop_snd_eq_cons sm obj d true hd]; simp [StackMap.popN]
  refine ⟨?_, ?_⟩
  · unfold Lower.bringToTop; rw [hd]
    cases d with
    | zero =>
        cases hS : stk.stack with
        | nil => simp [hS] at hLtStk
        | cons v0 r => simp [runOps, stepNonIf, Stack.Eval.applyDrop, hS]
    | succ d1 => cases d1 with
      | zero =>
          cases hSm : sm with
          | nil => simp [hSm] at hLt
          | cons a sr => cases sr with
            | nil => simp [hSm] at hLt
            | cons b sr2 =>
                cases hS : stk.stack with
                | nil => simp [hS] at hLtStk
                | cons v0 r1 => cases r1 with
                  | nil => simp [hS] at hLtStk
                  | cons v1 r2 =>
                      rw [Stack.Eval.runOps_append]
                      simp [runOps, stepNonIf, Stack.Eval.applySwap, Stack.Eval.applyDrop, hS]
      | succ d2 => cases d2 with
        | zero =>
            cases hS : stk.stack with
            | nil => simp [hS] at hLtStk
            | cons v0 r1 => cases r1 with
              | nil => simp [hS] at hLtStk
              | cons v1 r2 => cases r2 with
                | nil => simp [hS] at hLtStk
                | cons v2 r3 =>
                    rw [Stack.Eval.runOps_append]
                    simp [runOps, stepNonIf, Stack.Eval.applyRot, Stack.Eval.applyDrop, hS]
        | succ d3 =>
            have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
            rw [Stack.Eval.runOps_append]
            simp [runOps, stepNonIf, Stack.Eval.applyRoll, Stack.Eval.applyDrop, hNotGe]
  · rw [hSmEq]
    simpa [removeAtDepth_eq_eraseIdx] using stackInvLive_eraseIdx hInv d

private theorem sim_methodCallArgs (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType))
    (anf : ANF.Eval.State) (hT : TypedEnv Γ anf) :
    ∀ (args : List String) (ps : List (String × ValType))
      (pushedSm smOuter : StackMap) (tagsOuter : List SlotTag)
      (pushedVals outerVals : List Value) (stk : StackState)
      (pushedOut smOuterOut : StackMap) (tagsOuterOut : List SlotTag),
      pushedVals.length = pushedSm.length →
      stk.stack = pushedVals ++ outerVals →
      StackInvLive smOuter tagsOuter anf { stk with stack := outerVals } →
      checkMethodCallArgs idx lastUses outerProtected allArgs Γ args ps pushedSm smOuter tagsOuter =
        some (pushedOut, smOuterOut, tagsOuterOut) →
      ∃ (boundParams : List (String × Value)) (outerValsOut : List Value),
        ANF.Eval.bindCallArgs anf args (ps.map Prod.fst) = .ok boundParams ∧
        boundParams.map Prod.fst = ps.map Prod.fst ∧
        StackMatchesTypes (boundParams.map Prod.snd) (ps.map Prod.snd) ∧
        pushedOut = (ps.map (fun q => some q.1)).reverse ++ pushedSm ∧
        runOps (Lower.loadAndBindArgsLive idx lastUses outerProtected allArgs (pushedSm ++ smOuter) args (ps.map Prod.fst)).1 stk =
          .ok { stk with stack := (boundParams.map Prod.snd).reverse ++ pushedVals ++ outerValsOut } ∧
        StackInvLive smOuterOut tagsOuterOut anf { stk with stack := outerValsOut }
  | [], [], pushedSm, smOuter, tagsOuter, pushedVals, outerVals, stk, pushedOut, smOuterOut, tagsOuterOut,
      _, hStk, hInvOuter, hChk => by
      simp only [checkMethodCallArgs, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl, rfl⟩ := hChk
      refine ⟨[], outerVals, rfl, rfl, trivial, rfl, ?_, hInvOuter⟩
      cases stk; simp only at hStk; subst hStk
      exact Stack.Eval.runOps_nil _
  | [], _ :: _, _, _, _, _, _, _, _, _, _, _, _, _, hChk => by cases hChk
  | _ :: _, [], _, _, _, _, _, _, _, _, _, _, _, _, hChk => by cases hChk
  | a :: ar, (pName, pTy) :: pr, pushedSm, smOuter, tagsOuter, pushedVals, outerVals, stk,
      pushedOut, smOuterOut, tagsOuterOut, hPLen, hStk, hInvOuter, hChk => by
      unfold checkMethodCallArgs at hChk
      cases hd : (pushedSm ++ smOuter).depth? a with
      | none => simp [hd] at hChk
      | some d =>
          cases ht : lookupType Γ a with
          | none => simp [hd, ht] at hChk
          | some ta =>
              simp only [hd, ht] at hChk
              cases hCond : ((ta == pTy) && ((List.replicate pushedSm.length SlotTag.dead ++ tagsOuter)[d]? == some .ref)) with
              | false => simp [hCond] at hChk
              | true =>
                  simp only [hCond, ↓reduceIte] at hChk
                  have hTyEq : ta = pTy := beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hCond).1
                  subst hTyEq
                  have hTagRef : (List.replicate pushedSm.length SlotTag.dead ++ tagsOuter)[d]? = some .ref :=
                    beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hCond).2
                  have hGe : pushedSm.length ≤ d :=
                    Nat.le_of_not_lt fun hLt => by
                      have hLt' : d < (List.replicate pushedSm.length SlotTag.dead).length := by simp; omega
                      rw [List.getElem?_append_left hLt', List.getElem?_replicate] at hTagRef
                      simp [hLt] at hTagRef
                  obtain ⟨va, hResA, hMatchA⟩ := hT a ta ht
                  have hInvCur : StackInvLive (pushedSm ++ smOuter)
                      (List.replicate pushedSm.length .dead ++ tagsOuter) anf stk := by
                    refine ⟨by rw [hStk, List.length_append, List.length_append, hPLen, hInvOuter.lenEq],
                            by simp [hInvOuter.tagsLenEq], ?_, hInvOuter.txCtxEq⟩
                    intro i nm hi
                    by_cases hLt : i < pushedSm.length
                    · have hLtR : i < (List.replicate pushedSm.length SlotTag.dead).length := by simp; omega
                      rw [List.getElem?_append_left hLtR, List.getElem?_replicate]; simp [hLt]
                    · have hGeI : pushedSm.length ≤ i := by omega
                      have hGeR : (List.replicate pushedSm.length SlotTag.dead).length ≤ i := by simp; omega
                      rw [List.getElem?_append_right hGeI] at hi
                      rw [List.getElem?_append_right hGeR, List.length_replicate,
                          hStk, List.getElem?_append_right (by omega), hPLen]
                      exact hInvOuter.slotEq (i - pushedSm.length) nm hi
                  let c := Lower.operandConsume lastUses outerProtected a allArgs idx
                  obtain ⟨stk1, hRun1, hHead1, _, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                    runOps_bringToTopLive c hInvCur hd hTagRef (by decide) hResA
                  have hOuterEq :
                      stk1 = { stk with stack := (va :: pushedVals) ++
                        (if c then outerVals.eraseIdx (d - pushedSm.length) else outerVals) } := by
                    have hRunEq : stk1.stack = va :: (if c then stk.stack.eraseIdx d else stk.stack) := by
                      -- Extract directly from `bringToTop` definition.
                      have ⟨hDLt, hGetSm⟩ := depth?_some_getElem? hd
                      have hDLtStk : d < stk.stack.length := by rw [hInvCur.lenEq]; exact hDLt
                      have hGetStk : stk.stack[d]? = some va := by
                        have hSlot := hInvCur.slotEq d a hGetSm; rw [hTagRef] at hSlot; rw [hSlot, hResA]
                      have hBang : stk.stack[d]! = va := by
                        rw [List.getElem!_eq_getElem?_getD, hGetStk]; rfl
                      unfold Lower.bringToTop at hRun1; rw [hd] at hRun1
                      cases d with
                      | zero =>
                          cases hS : stk.stack with
                          | nil => simp [hS] at hDLtStk
                          | cons x xs =>
                              simp only [hS, List.getElem?_cons_zero, Option.some.injEq] at hGetStk; subst hGetStk
                              cases hc : c <;> (simp [hc, runOps, stepNonIf, Stack.Eval.applyDup, StackState.push, hS] at hRun1; cases hRun1; simp [hS])
                      | succ d1 => cases d1 with
                        | zero =>
                            cases hSm : pushedSm ++ smOuter with
                            | nil => simp [hSm] at hDLt
                            | cons s0 sr => cases sr with
                              | nil => simp [hSm] at hDLt
                              | cons s1 sr2 =>
                                  rw [hSm] at hRun1
                                  cases hS : stk.stack with
                                  | nil => simp [hS] at hDLtStk
                                  | cons x0 r1 => cases r1 with
                                    | nil => simp [hS] at hDLtStk
                                    | cons x1 r2 =>
                                        simp only [hS, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk; subst hGetStk
                                        cases hc : c <;> (simp [hc, runOps, stepNonIf, Stack.Eval.applySwap, Stack.Eval.applyOver, hS] at hRun1; cases hRun1; simp)
                        | succ d2 => cases d2 with
                          | zero =>
                              cases hS : stk.stack with
                              | nil => simp [hS] at hDLtStk
                              | cons x0 r1 => cases r1 with
                                | nil => simp [hS] at hDLtStk
                                | cons x1 r2 => cases r2 with
                                  | nil => simp [hS] at hDLtStk
                                  | cons x2 r3 =>
                                      simp only [hS, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk; subst hGetStk
                                      have hNotGe : ¬(2 ≥ stk.stack.length) := by omega
                                      cases hc : c <;> (simp [hc, runOps, stepNonIf, Stack.Eval.applyRot, Stack.Eval.applyPickStruct, StackState.push, hS] at hRun1; cases hRun1; simp)
                          | succ d3 =>
                              have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
                              cases hc : c <;> (simp [hc, runOps, stepNonIf, Stack.Eval.applyRoll, Stack.Eval.applyPickStruct, StackState.push, hNotGe, hBang] at hRun1; cases hRun1; simp)
                    cases stk; cases stk1
                    simp only at hAlt1 hPr1 hOut1 hPre1 hRunEq hStk ⊢
                    subst hAlt1; subst hPr1; subst hOut1; subst hPre1
                    congr 1
                    rw [hRunEq, hStk]
                    cases c with
                    | false => simp
                    | true =>
                        simp only [↓reduceIte, List.cons_append]
                        congr 1
                        rw [List.eraseIdx_append_of_length_le (by omega), hPLen]
                  have hInvOuter' : StackInvLive
                      (if c then smOuter.eraseIdx (d - pushedSm.length) else smOuter)
                      (if c then tagsOuter.eraseIdx (d - pushedSm.length) else tagsOuter)
                      anf { stk with stack := if c then outerVals.eraseIdx (d - pushedSm.length) else outerVals } := by
                    cases c with
                    | false => exact hInvOuter
                    | true => simpa [removeAtDepth_eq_eraseIdx] using stackInvLive_eraseIdx hInvOuter (d - pushedSm.length)
                  have hSm1Eq :
                      (Lower.loadRefOperand (pushedSm ++ smOuter) a allArgs idx lastUses outerProtected).2 =
                      some a :: (pushedSm ++
                        (if c then smOuter.eraseIdx (d - pushedSm.length) else smOuter)) := by
                    unfold Lower.loadRefOperand
                    rw [bringToTop_snd_eq_cons (pushedSm ++ smOuter) a d c hd]
                    cases c with
                    | false => rfl
                    | true => rw [List.eraseIdx_append_of_length_le hGe]; rfl
                  obtain ⟨boundRest, outerValsOut, hBindRest, hFstRest, hMatchRest, hPushEq, hRunRest, hInvOut⟩ :=
                    sim_methodCallArgs idx lastUses outerProtected allArgs Γ anf hT
                      ar pr (some pName :: pushedSm)
                      (if c then smOuter.eraseIdx (d - pushedSm.length) else smOuter)
                      (if c then tagsOuter.eraseIdx (d - pushedSm.length) else tagsOuter)
                      (va :: pushedVals)
                      (if c then outerVals.eraseIdx (d - pushedSm.length) else outerVals)
                      stk1 pushedOut smOuterOut tagsOuterOut
                      (by simp [hPLen])
                      (by rw [hOuterEq])
                      (by rw [hOuterEq]; exact hInvOuter')
                      hChk
                  refine ⟨(pName, va) :: boundRest, outerValsOut, ?_, by simp [hFstRest], ⟨hMatchA, hMatchRest⟩,
                    by rw [hPushEq]; simp [List.append_assoc], ?_, ?_⟩
                  · simp [ANF.Eval.bindCallArgs, ANF.Eval.lookupRef, hResA, hBindRest, Bind.bind, Except.bind, Pure.pure, Except.pure]
                  · simp only [List.map_cons, Lower.loadAndBindArgsLive, hSm1Eq]
                    rw [← List.cons_append, Stack.Eval.runOps_append]
                    have hR1 : runOps (Lower.loadRefOperand (pushedSm ++ smOuter) a allArgs idx lastUses outerProtected).1 stk = .ok stk1 := hRun1
                    rw [hR1]; dsimp only
                    rw [hRunRest, hOuterEq]
                    simp [List.append_assoc]
                  · rw [hOuterEq] at hInvOut; exact hInvOut

private theorem callee_entry_invs (props : List ANFProperty) (anf : ANF.Eval.State)
    (params : List ANFParam) (ΓCallee : List (String × ValType))
    (boundParams : List (String × Value))
    (smOuter : StackMap) (outerVals : List Value) (stk : StackState)
    (hΓC : initialParamTypes? params = some ΓCallee)
    (hDist : distinctNamesCF (params.map (·.name)) = true)
    (hFst : boundParams.map Prod.fst = params.map (·.name))
    (hMatch : StackMatchesTypes (boundParams.map Prod.snd) (ΓCallee.map Prod.snd))
    (hOuterLen : outerVals.length = smOuter.length)
    (hStk : stk.stack = (boundParams.map Prod.snd).reverse ++ outerVals)
    (hProps : PropsMatch props anf)
    (hTxCtx : anf.txCtx = stk.preimage) :
    let calleeState : ANF.Eval.State := { params := boundParams, props := anf.props, txCtx := anf.txCtx }
    let pushedSm : StackMap := (ΓCallee.map (fun q => some q.1)).reverse
    StackInvLive (pushedSm ++ smOuter) (List.replicate pushedSm.length .ref ++ List.replicate smOuter.length .dead) calleeState stk ∧
    TypedEnv ΓCallee calleeState ∧
    TypedParams ΓCallee calleeState ∧
    PropsMatch props calleeState ∧
    ParamsBound (params.map (·.name)) calleeState := by
  intro calleeState pushedSm
  have hΓFstAux : ∀ (ps : List ANFParam) (Γc : List (String × ValType)),
      initialParamTypes? ps = some Γc → Γc.map Prod.fst = ps.map (·.name) := by
    intro ps
    induction ps with
    | nil => intro Γc h; simp [initialParamTypes?] at h; subst h; rfl
    | cons q qs ih =>
        intro Γc h
        unfold initialParamTypes? at h
        simp only [List.mapM_cons, Bind.bind, Option.bind] at h
        cases hq : anfTypeToValType q.type with
        | none => simp [hq] at h
        | some tq =>
            simp only [hq, Option.map_some] at h
            cases hqr : qs.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) with
            | none => simp [hqr] at h
            | some Γr => simp only [hqr, pure, Option.some.injEq] at h; subst h; simp [ih Γr hqr]
  have hΓFst : ΓCallee.map Prod.fst = params.map (·.name) := hΓFstAux params ΓCallee hΓC
  have hLenEq : boundParams.length = ΓCallee.length := by
    have := congrArg List.length hFst
    have h2 := congrArg List.length hΓFst
    simp at this h2; omega
  have hLookupBP : ∀ (i : Nat) (k : String) (v : Value),
      i < boundParams.length → boundParams[i]? = some (k, v) →
      calleeState.lookupParam k = some v ∧ calleeState.resolveRef k = some v := by
    have hDistBP : distinctNamesCF (boundParams.map Prod.fst) = true := by rw [hFst]; exact hDist
    have hAux : ∀ (bp : List (String × Value)), distinctNamesCF (bp.map Prod.fst) = true →
        ∀ (i : Nat) (k : String) (v : Value), bp[i]? = some (k, v) →
          bp.find? (fun p => p.1 == k) = some (k, v) := by
      intro bp; induction bp with
      | nil => intro _ _ _ _ h; cases h
      | cons p0 pr ih =>
          intro hD i k v hi
          simp only [List.map_cons, distinctNamesCF, Bool.and_eq_true, Bool.not_eq_true'] at hD
          cases i with
          | zero =>
              simp only [List.getElem?_cons_zero, Option.some.injEq] at hi; subst hi
              simp
          | succ j =>
              simp only [List.getElem?_cons_succ] at hi
              have hMem : k ∈ pr.map Prod.fst := List.mem_map.mpr ⟨(k, v), List.mem_of_getElem? hi, rfl⟩
              have hNe : p0.1 ≠ k := by
                intro heq; rw [← heq] at hMem
                have hC := List.contains_iff_mem.mpr hMem
                rw [hC] at hD; cases hD.1
              have hbeq : (p0.1 == k) = false := beq_false_of_ne hNe
              simp only [List.find?_cons, hbeq]
              exact ih hD.2 j k v hi
    intro i k v _ hi
    have hf := hAux boundParams hDistBP i k v hi
    exact ⟨by simp [calleeState, ANF.Eval.State.lookupParam, hf],
           by simp [calleeState, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding, ANF.Eval.State.lookupParam, hf]⟩
  have hTP : TypedParams ΓCallee calleeState := by
    intro nm t ht
    unfold lookupType at ht
    cases hF : ΓCallee.find? (fun p => p.1 == nm) with
    | none => simp [hF] at ht
    | some kv =>
        simp only [hF, Option.map_some, Option.some.injEq] at ht; subst ht
        have hEqNm : kv.1 = nm := beq_iff_eq.mp (by simpa using List.find?_some hF)
        have hMem : kv ∈ ΓCallee := List.mem_of_find?_eq_some hF
        obtain ⟨i, hiLt, hiEq⟩ := List.getElem_of_mem hMem
        have hiBP : i < boundParams.length := by omega
        have hFstI : boundParams[i].1 = nm := by
          have h1 : (boundParams.map Prod.fst)[i]? = (ΓCallee.map Prod.fst)[i]? := by rw [hFst, hΓFst]
          simp only [List.getElem?_map, List.getElem?_eq_getElem hiBP, List.getElem?_eq_getElem hiLt,
            Option.map_some, Option.some.injEq, hiEq] at h1
          exact h1.trans hEqNm
        have hMatchI : valMatchesType boundParams[i].2 kv.2 := by
          have hTget : (ΓCallee.map Prod.snd)[i]? = some kv.2 := by
            simp [List.getElem?_map, List.getElem?_eq_getElem hiLt, hiEq]
          obtain ⟨v0, hv0, hm0⟩ := stackMatchesTypes_getElem? hMatch i kv.2 hTget
          simp only [List.getElem?_map, List.getElem?_eq_getElem hiBP, Option.map_some, Option.some.injEq] at hv0
          subst hv0; exact hm0
        have hBPget : boundParams[i]? = some (nm, boundParams[i].2) := by
          rw [List.getElem?_eq_getElem hiBP, ← hFstI]
        exact ⟨boundParams[i].2, (hLookupBP i nm boundParams[i].2 hiBP hBPget).1, hMatchI⟩
  refine ⟨?_, ?_, hTP, hProps, ?_⟩
  · refine ⟨by rw [hStk, List.length_append, List.length_append, hOuterLen]; simp [pushedSm, hLenEq],
            by simp, ?_, hTxCtx⟩
    intro i nm hi
    by_cases hLt : i < pushedSm.length
    · have hLtR : i < (List.replicate pushedSm.length SlotTag.ref).length := by simp; omega
      rw [List.getElem?_append_left hLtR, List.getElem?_replicate]
      simp only [hLt, ↓reduceIte]
      rw [List.getElem?_append_left hLt] at hi
      have hLenP : pushedSm.length = boundParams.length := by simp [pushedSm, hLenEq]
      have hIdxLt : boundParams.length - 1 - i < boundParams.length := by omega
      have hIdxLtG : ΓCallee.length - 1 - i < ΓCallee.length := by omega
      have hRevSm : pushedSm[i]? = some (some ΓCallee[ΓCallee.length - 1 - i].1) := by
        simp only [pushedSm]
        rw [List.getElem?_reverse (by simp; omega)]
        simp [List.getElem?_map, List.getElem?_eq_getElem hIdxLtG]
      rw [hRevSm, Option.some.injEq, Option.some.injEq] at hi
      have hFstJ : boundParams[boundParams.length - 1 - i].1 = nm := by
        have h1 : (boundParams.map Prod.fst)[boundParams.length - 1 - i]? = (ΓCallee.map Prod.fst)[ΓCallee.length - 1 - i]? := by
          rw [hFst, hΓFst, hLenEq]
        simp only [List.getElem?_map, List.getElem?_eq_getElem hIdxLt, List.getElem?_eq_getElem hIdxLtG,
          Option.map_some, Option.some.injEq] at h1
        exact h1.trans hi
      have hBPget : boundParams[boundParams.length - 1 - i]? = some (nm, boundParams[boundParams.length - 1 - i].2) := by
        rw [List.getElem?_eq_getElem hIdxLt, ← hFstJ]
      have hRes := (hLookupBP (boundParams.length - 1 - i) nm boundParams[boundParams.length - 1 - i].2 hIdxLt hBPget).2
      rw [hRes, hStk, List.getElem?_append_left (by simp; omega),
          List.getElem?_reverse (by simp; omega)]
      simp [List.getElem?_map, List.getElem?_eq_getElem hIdxLt]
    · have hGeR : (List.replicate pushedSm.length SlotTag.ref).length ≤ i := by simp; omega
      rw [List.getElem?_append_right hGeR, List.length_replicate, List.getElem?_replicate]
      by_cases hIn : i - pushedSm.length < smOuter.length <;> simp [hIn]
  · intro nm t ht
    obtain ⟨v, hLp, hM⟩ := hTP nm t ht
    exact ⟨v, by simp [calleeState, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding, hLp], hM⟩
  · intro nm hMem
    refine ⟨rfl, ?_⟩
    rw [← hFst] at hMem
    obtain ⟨⟨k, v⟩, hIn, hEq⟩ := List.mem_map.mp hMem
    dsimp only at hEq; subst hEq
    obtain ⟨i, hiLt, hiEq⟩ := List.getElem_of_mem hIn
    have hLp := (hLookupBP i k v hiLt (by rw [List.getElem?_eq_getElem hiLt, hiEq])).1
    simp [hLp]

set_option maxHeartbeats 400000 in
mutual

/-- **Unified mutual simulation theorem for `lowerValueP` / `lowerLoopItersP` / `lowerBindingsP`.**
Proves exact stack-map/localBindings agreement AND lockstep `SimOutcomeCF` in a single
well-founded induction over `(budget, sizeOf _, n)`. -/
theorem sim_valueCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType)) (bn : String) (v : ANFValue)
    (stOut : CFAbstract) (anf : ANF.Eval.State) (stk : StackState)
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hInv : StackInvLive sm tags anf stk)
    (hT : TypedEnv Γ anf)
    (hP : TypedParams ΓP anf)
    (hProps : PropsMatch props anf)
    (hParams : ParamsBound paramNames anf)
    (hChk : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v
              inInlinedHelper declaredArm = some stOut) :
    let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                 localBindings constInts sm bn v rawSlots insideBranch arrayElems []
                 inInlinedHelper declaredArm
    res.2.1 = stOut.sm ∧ res.2.2 = stOut.lb ∧
    SimOutcomeCF props paramNames stOut stk
      (do let (val, anf') ← ANF.Eval.evalValuePFuel budget progMethods anf v
          .ok (anf'.addBinding bn val))
      (runOps res.1 stk) := by
  dsimp only
  unfold checkValueCF at hChk
  cases hNotP : paramNames.contains bn with
  | true => simp only [hNotP, ↓reduceIte] at hChk; cases hChk
  | false =>
      have hNotParam : !(paramNames.contains bn) = true := by rw [hNotP]; rfl
      simp only [hNotP, Bool.false_eq_true, ↓reduceIte] at hChk
      cases v with
      | loadParam n =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial]
          rw [lowerValueP_loadParam, evalValueP_loadParam]
          dsimp only
          cases hd : sm.depth? n with
          | none => simp [hd] at hChk
          | some d =>
              simp only [hd] at hChk
              let consume := !Lower.listContains outerProtected n && Lower.isLastUse lastUses n idx
              cases hTag : tags[d]? with
              | none => simp [hTag] at hChk
              | some tag =>
                  cases tag with
                  | dead => simp [hTag] at hChk
                  | param =>
                      simp only [hTag] at hChk
                      cases ht : lookupType ΓP n with
                      | none => simp [ht] at hChk
                      | some t =>
                          simp only [ht, Option.some.injEq] at hChk
                          subst hChk
                          refine ⟨rfl, rfl, Or.inl ?_⟩
                          obtain ⟨val, hLp, hMatch⟩ := hP n t ht
                          obtain ⟨stk1, hRun1, hHead1, hSm1Head, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                            runOps_bringToTopLive consume hInv hd hTag (by decide) hLp
                          cases hStk1 : stk1.stack with
                          | nil => simp [hStk1] at hHead1
                          | cons vTop rest =>
                              simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                              subst hHead1
                              cases hSm1 : (Lower.loadRefLiveParam sm n idx lastUses outerProtected).2 with
                              | nil =>
                                  have : (Lower.bringToTop sm n consume).2.head? = none := by
                                    simpa [Lower.loadRefLiveParam, consume] using congrArg List.head? hSm1
                                  rw [this] at hSm1Head; cases hSm1Head
                              | cons sTop sRest =>
                                  have hTagsLen := hInv1.tagsLenEq
                                  change (bringToTopTags tags d .param consume).length =
                                    (Lower.loadRefLiveParam sm n idx lastUses outerProtected).2.length at hTagsLen
                                  rw [hSm1] at hTagsLen
                                  cases hT1 : bringToTopTags tags d .param consume with
                                  | nil => simp [hT1] at hTagsLen
                                  | cons tTop tRest =>
                                      have hInv1' : StackInvLive (sTop :: sRest) (tTop :: tRest) anf stk1 := by
                                        have hSmEq : (Lower.bringToTop sm n consume).2 = sTop :: sRest := by
                                          simpa [Lower.loadRefLiveParam, consume] using hSm1
                                        change StackInvLive (Lower.bringToTop sm n consume).2
                                          (bringToTopTags tags d .param consume) anf stk1 at hInv1
                                        rw [hSmEq, hT1] at hInv1
                                        exact hInv1
                                      have hInv2 := stackInvLive_renameTop hInv1' hStk1 bn
                                      refine ⟨anf.addBinding bn vTop, stk1, ?_, ?_, ?_,
                                        typedEnv_addBinding hT bn vTop t hMatch,
                                        typedParams_addBinding hP bn vTop,
                                        propsMatch_addBinding hProps bn vTop,
                                        paramsBound_addBinding hParams bn vTop hNotParam,
                                        hAlt1, hPr1, hOut1, hPre1⟩
                                      · simp [hLp, Bind.bind, Except.bind]
                                      · simpa [Lower.loadRefLiveParam, consume] using hRun1
                                      · simpa [hSm1, hT1, consume] using hInv2
                  | ref =>
                      simp only [hTag] at hChk
                      cases hInP : paramNames.contains n with
                      | false => simp only [hInP, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
                      | true =>
                          simp only [hInP, ↓reduceIte] at hChk
                          cases ht : lookupType Γ n with
                          | none => simp [ht] at hChk
                          | some t =>
                              simp only [ht, Option.some.injEq] at hChk
                              subst hChk
                              refine ⟨rfl, rfl, Or.inl ?_⟩
                              obtain ⟨val, hRes, hMatch⟩ := hT n t ht
                              have hMem : n ∈ paramNames := List.contains_iff_mem.mp hInP
                              have ⟨hNoBind, hSomeP⟩ := hParams n hMem
                              have hLp : anf.lookupParam n = some val := by
                                unfold ANF.Eval.State.resolveRef at hRes
                                rw [hNoBind] at hRes
                                cases hL : anf.lookupParam n with
                                | none => rw [hL] at hSomeP; cases hSomeP
                                | some vp =>
                                    simp only [hL] at hRes
                                    cases anf.shadowedIters.contains n <;> simpa using hRes
                              obtain ⟨stk1, hRun1, hHead1, hSm1Head, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                                runOps_bringToTopLive consume hInv hd hTag (by decide) hRes
                              cases hStk1 : stk1.stack with
                              | nil => simp [hStk1] at hHead1
                              | cons vTop rest =>
                                  simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                                  subst hHead1
                                  cases hSm1 : (Lower.loadRefLiveParam sm n idx lastUses outerProtected).2 with
                                  | nil =>
                                      have : (Lower.bringToTop sm n consume).2.head? = none := by
                                        simpa [Lower.loadRefLiveParam, consume] using congrArg List.head? hSm1
                                      rw [this] at hSm1Head; cases hSm1Head
                                  | cons sTop sRest =>
                                      have hTagsLen := hInv1.tagsLenEq
                                      change (bringToTopTags tags d .ref consume).length =
                                        (Lower.loadRefLiveParam sm n idx lastUses outerProtected).2.length at hTagsLen
                                      rw [hSm1] at hTagsLen
                                      cases hT1 : bringToTopTags tags d .ref consume with
                                      | nil => simp [hT1] at hTagsLen
                                      | cons tTop tRest =>
                                          have hInv1' : StackInvLive (sTop :: sRest) (tTop :: tRest) anf stk1 := by
                                            have hSmEq : (Lower.bringToTop sm n consume).2 = sTop :: sRest := by
                                              simpa [Lower.loadRefLiveParam, consume] using hSm1
                                            change StackInvLive (Lower.bringToTop sm n consume).2
                                              (bringToTopTags tags d .ref consume) anf stk1 at hInv1
                                            rw [hSmEq, hT1] at hInv1
                                            exact hInv1
                                          have hInv2 := stackInvLive_renameTop hInv1' hStk1 bn
                                          refine ⟨anf.addBinding bn vTop, stk1, ?_, ?_, ?_,
                                            typedEnv_addBinding hT bn vTop t hMatch,
                                            typedParams_addBinding hP bn vTop,
                                            propsMatch_addBinding hProps bn vTop,
                                            paramsBound_addBinding hParams bn vTop hNotParam,
                                            hAlt1, hPr1, hOut1, hPre1⟩
                                          · simp [hLp, Bind.bind, Except.bind]
                                          · simpa [Lower.loadRefLiveParam, consume] using hRun1
                                          · simpa [hSm1, hT1, consume] using hInv2
      | loadProp n =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial]
          cases hd : sm.depth? n with
          | some _ => simp [hd] at hChk
          | none =>
              simp only [hd] at hChk
              cases hFind : props.find? (·.name = n) with
              | none => simp [hFind] at hChk
              | some prop =>
                  simp only [hFind] at hChk
                  rw [lowerValueP_loadProp_none _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd prop hFind, evalValueP_loadProp]
                  have hPropM := hProps n prop hFind
                  cases hIV : prop.initialValue with
                  | none =>
                      simp only [hIV, Option.some.injEq] at hChk
                      subst hChk
                      rw [hIV] at hPropM
                      refine ⟨rfl, rfl, Or.inl ?_⟩
                      refine ⟨anf.addBinding bn (.vBigint 0), stk.push (.vBigint 0), ?_, ?_,
                        stackInvLive_addBinding_push hInv bn (.vBigint 0),
                        typedEnv_addBinding hT bn (.vBigint 0) .tInt trivial,
                        typedParams_addBinding hP bn (.vBigint 0),
                        propsMatch_addBinding hProps bn (.vBigint 0),
                        paramsBound_addBinding hParams bn (.vBigint 0) hNotParam,
                        rfl, rfl, rfl, rfl⟩
                      · simp [hPropM, Bind.bind, Except.bind]
                      · simp [runOps, stepNonIf, StackState.push]
                  | some iv =>
                      simp only [hIV] at hChk
                      rw [hIV] at hPropM
                      obtain ⟨val, hCv, hLp⟩ := hPropM
                      cases hCt : constValType? iv with
                      | none => simp [hCv, hCt] at hChk
                      | some t =>
                          simp only [hCv, hCt, Option.some.injEq] at hChk
                          subst hChk
                          refine ⟨by simp, by simp, Or.inl ?_⟩
                          have hMatch := constVal?_matches_type hCv hCt
                          have hRunConst : runOps (Lower.emitConst iv) stk = .ok (stk.push val) := by
                            cases iv with
                            | int i => simp [constVal?] at hCv; subst hCv; simp [Lower.emitConst, runOps, stepNonIf]
                            | bool b => simp [constVal?] at hCv; subst hCv; simp [Lower.emitConst, runOps, stepNonIf]
                            | bytes bs => simp [constVal?] at hCv; subst hCv; simp [Lower.emitConst, runOps, stepNonIf]
                            | thisRef => simp [constValType?] at hCt
                            | refAlias _ => simp [constVal?] at hCv
                          refine ⟨anf.addBinding bn val, stk.push val, ?_, ?_,
                            stackInvLive_addBinding_push hInv bn val,
                            typedEnv_addBinding hT bn val t hMatch,
                            typedParams_addBinding hP bn val,
                            propsMatch_addBinding hProps bn val,
                            paramsBound_addBinding hParams bn val hNotParam,
                            rfl, rfl, rfl, rfl⟩
                          · simp [hLp, Bind.bind, Except.bind]
                          · simpa [hIV] using hRunConst
      | loadConst c =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial]
          cases c with
          | int i =>
              simp only [Option.some.injEq] at hChk; subst hChk
              rw [lowerValueP_loadConst_int, evalValueP_loadConst_int]
              refine ⟨rfl, rfl, Or.inl ?_⟩
              exact ⟨anf.addBinding bn (.vBigint i), stk.push (.vBigint i), rfl,
                by simp [runOps, stepNonIf],
                stackInvLive_addBinding_push hInv bn (.vBigint i),
                typedEnv_addBinding hT bn (.vBigint i) .tInt trivial,
                typedParams_addBinding hP bn (.vBigint i),
                propsMatch_addBinding hProps bn (.vBigint i),
                paramsBound_addBinding hParams bn (.vBigint i) hNotParam,
                rfl, rfl, rfl, rfl⟩
          | bool b =>
              simp only [Option.some.injEq] at hChk; subst hChk
              rw [lowerValueP_loadConst_bool, evalValueP_loadConst_bool]
              refine ⟨rfl, rfl, Or.inl ?_⟩
              exact ⟨anf.addBinding bn (.vBool b), stk.push (.vBool b), rfl,
                by simp [runOps, stepNonIf],
                stackInvLive_addBinding_push hInv bn (.vBool b),
                typedEnv_addBinding hT bn (.vBool b) .tBool trivial,
                typedParams_addBinding hP bn (.vBool b),
                propsMatch_addBinding hProps bn (.vBool b),
                paramsBound_addBinding hParams bn (.vBool b) hNotParam,
                rfl, rfl, rfl, rfl⟩
          | bytes bs =>
              simp only [Option.some.injEq] at hChk; subst hChk
              rw [lowerValueP_loadConst_bytes, evalValueP_loadConst_bytes]
              refine ⟨rfl, rfl, Or.inl ?_⟩
              exact ⟨anf.addBinding bn (.vBytes bs), stk.push (.vBytes bs), rfl,
                by simp [runOps, stepNonIf],
                stackInvLive_addBinding_push hInv bn (.vBytes bs),
                typedEnv_addBinding hT bn (.vBytes bs) .tBytes trivial,
                typedParams_addBinding hP bn (.vBytes bs),
                propsMatch_addBinding hProps bn (.vBytes bs),
                paramsBound_addBinding hParams bn (.vBytes bs) hNotParam,
                rfl, rfl, rfl, rfl⟩
          | thisRef =>
              cases hLk : lookupType Γ bn with
              | some _ => simp [hLk] at hChk
              | none =>
                  simp only [hLk, Option.isSome_none, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk
                  subst hChk
                  have hLow : Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                      localBindings constInts sm bn (.loadConst .thisRef) rawSlots insideBranch arrayElems =
                      ([.push (.bigint 0)], sm.push bn, localBindings) := by
                    unfold Lower.lowerValueP; rfl
                  have hEv : ANF.Eval.evalValueP progMethods anf (.loadConst .thisRef) = .ok (.vThis, anf) := by
                    unfold ANF.Eval.evalValueP; rfl
                  rw [hLow, hEv]
                  refine ⟨rfl, rfl, Or.inl ?_⟩
                  refine ⟨anf.addBinding bn .vThis, stk.push (.vBigint 0), rfl,
                    by simp [runOps, stepNonIf],
                    stackInvLive_push (stackInvLive_addBinding_only hInv bn .vThis) bn .dead (.vBigint 0) trivial,
                    ?_, typedParams_addBinding hP bn .vThis,
                    propsMatch_addBinding hProps bn .vThis,
                    paramsBound_addBinding hParams bn .vThis hNotParam,
                    rfl, rfl, rfl, rfl⟩
                  intro x t hx
                  have hNe : x ≠ bn := fun heq => by subst heq; rw [hLk] at hx; cases hx
                  obtain ⟨v, hv, hm⟩ := hT x t hx
                  exact ⟨v, by rw [resolveRef_addBinding_ne anf bn x .vThis hNe]; exact hv, hm⟩
          | refAlias n =>
              cases hd : sm.depth? n with
              | none => simp [hd] at hChk
              | some d =>
                  cases ht : lookupType Γ n with
                  | none => simp [hd, ht] at hChk
                  | some t =>
                      simp only [hd, ht] at hChk
                      cases hTag : (tags[d]? == some .ref) with
                      | false => simp [hTag] at hChk
                      | true =>
                          simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk
                          subst hChk
                          have hTagEq : tags[d]? = some .ref := beq_iff_eq.mp hTag
                          rw [lowerValueP_loadConst_refAlias _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd,
                              evalValueP_loadConst_refAlias]
                          dsimp only
                          refine ⟨rfl, rfl, Or.inl ?_⟩
                          let consume := Lower.listContains localBindings n
                            && !Lower.listContains outerProtected n
                            && Lower.isLastUse lastUses n idx
                          obtain ⟨val, hRes, hMatch⟩ := hT n t ht
                          obtain ⟨stk1, hRun1, hHead1, hSm1Head, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                            runOps_bringToTopLive consume hInv hd hTagEq (by decide) hRes
                          cases hStk1 : stk1.stack with
                          | nil => simp [hStk1] at hHead1
                          | cons vTop rest =>
                              simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                              subst hHead1
                              cases hSm1 : (Lower.bringToTop sm n consume).2 with
                              | nil => rw [hSm1] at hSm1Head; cases hSm1Head
                              | cons sTop sRest =>
                                  have hTagsLen := hInv1.tagsLenEq
                                  change (bringToTopTags tags d .ref consume).length =
                                    (Lower.bringToTop sm n consume).2.length at hTagsLen
                                  rw [hSm1] at hTagsLen
                                  cases hT1 : bringToTopTags tags d .ref consume with
                                  | nil => simp [hT1] at hTagsLen
                                  | cons tTop tRest =>
                                      have hInv1' : StackInvLive (sTop :: sRest) (tTop :: tRest) anf stk1 := by
                                        change StackInvLive (Lower.bringToTop sm n consume).2
                                          (bringToTopTags tags d .ref consume) anf stk1 at hInv1
                                        rw [hSm1, hT1] at hInv1
                                        exact hInv1
                                      have hInv2 := stackInvLive_renameTop hInv1' hStk1 bn
                                      refine ⟨anf.addBinding bn vTop, stk1, ?_, hRun1, ?_,
                                        typedEnv_addBinding hT bn vTop t hMatch,
                                        typedParams_addBinding hP bn vTop,
                                        propsMatch_addBinding hProps bn vTop,
                                        paramsBound_addBinding hParams bn vTop hNotParam,
                                        hAlt1, hPr1, hOut1, hPre1⟩
                                      · simp [ANF.Eval.lookupRef, hRes, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                      · simpa [hSm1, hT1, consume] using hInv2
      | binOp op l r rt =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial]
          cases hdl : sm.depth? l with
          | none => simp [hdl] at hChk
          | some dl =>
              cases htl : lookupType Γ l with
              | none => simp [hdl, htl] at hChk
              | some tl =>
                  cases htr : lookupType Γ r with
                  | none => simp [hdl, htl, htr] at hChk
                  | some tr =>
                      simp only [hdl, htl, htr] at hChk
                      cases hTagL : (tags[dl]? == some .ref) with
                      | false => simp [hTagL] at hChk
                      | true =>
                          simp only [hTagL, ↓reduceIte] at hChk
                          cases hResT : binOpResultType? op tl tr rt with
                          | none => simp [hResT] at hChk
                          | some tres =>
                              simp only [hResT] at hChk
                              let p1 := Lower.loadRefOperand sm l [l, r] idx lastUses outerProtected
                              let t1 := bringToTopTags tags dl .ref (Lower.operandConsume lastUses outerProtected l [l, r] idx)
                              cases hdr : p1.2.depth? r with
                              | none => simp [p1, hdr] at hChk
                              | some dr =>
                                  simp only [p1, hdr] at hChk
                                  cases hTagR : (t1[dr]? == some .ref) with
                                  | false => simp [t1, hTagR] at hChk
                                  | true =>
                                      simp only [t1, hTagR, ↓reduceIte, Option.some.injEq] at hChk
                                      subst hChk
                                      have hTagLEq : tags[dl]? = some .ref := beq_iff_eq.mp hTagL
                                      have hTagREq : t1[dr]? = some .ref := beq_iff_eq.mp hTagR
                                      rw [lowerValueP_binOp, evalValueP_binOp]
                                      dsimp only
                                      refine ⟨rfl, rfl, ?_⟩
                                      obtain ⟨vl, hResL, hMatchL⟩ := hT l tl htl
                                      obtain ⟨vr, hResR, hMatchR⟩ := hT r tr htr
                                      have hCntEq : l = r → 2 ≤ ([l, r] : List String).count l := by
                                        intro heq; subst heq; simp [List.count]
                                      obtain ⟨stk2, tail, hRun12, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                        load_two_operands_live hInv hdl hTagLEq hResL hResR hCntEq hdr hTagREq
                                      have hExec := step_binOp_exec op rt vl vr tl tr tres hMatchL hMatchR hResT
                                        stk2 tail hStk2
                                      rcases hExec with ⟨vRes, hAnfOp, hStkOp, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                      · left
                                        let p2 := Lower.loadRefOperand p1.2 r [l, r] idx lastUses outerProtected
                                        let t2 := bringToTopTags t1 dr .ref (Lower.operandConsume lastUses outerProtected r [l, r] idx)
                                        refine ⟨anf.addBinding bn vRes,
                                          { stk2 with stack := vRes :: tail },
                                          ?_, ?_, ?_,
                                          typedEnv_addBinding hT bn vRes tres hMatchRes,
                                          typedParams_addBinding hP bn vRes,
                                          propsMatch_addBinding hProps bn vRes,
                                          paramsBound_addBinding hParams bn vRes hNotParam,
                                          hAlt2, hPr2, hOut2, hPre2⟩
                                        · simp [ANF.Eval.lookupRef, hResL, hResR, hAnfOp,
                                            Bind.bind, Except.bind, Pure.pure, Except.pure]
                                        · rw [Stack.Eval.runOps_append, hRun12]
                                          exact hStkOp
                                        · have hPop := stackInvLive_popN_push hInv2 2 bn vRes
                                          simpa [hStk2, StackState.push] using hPop
                                      · right
                                        refine ⟨e1, e2, ?_, ?_⟩
                                        · simp [ANF.Eval.lookupRef, hResL, hResR, hAnfErr, Bind.bind, Except.bind]
                                        · rw [Stack.Eval.runOps_append, hRun12]
                                          exact hStkErr
      | unaryOp op operand rt =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial]
          cases hd : sm.depth? operand with
          | none => simp [hd] at hChk
          | some d =>
              cases hto : lookupType Γ operand with
              | none => simp [hd, hto] at hChk
              | some to =>
                  simp only [hd, hto] at hChk
                  cases hTag : (tags[d]? == some .ref) with
                  | false => simp [hTag] at hChk
                  | true =>
                      simp only [hTag, ↓reduceIte] at hChk
                      cases hResT : unaryOpResultType? op to with
                      | none => simp [hResT] at hChk
                      | some tres =>
                          simp only [hResT, Option.some.injEq] at hChk
                          subst hChk
                          have hTagEq : tags[d]? = some .ref := beq_iff_eq.mp hTag
                          rw [lowerValueP_unaryOp, evalValueP_unaryOp]
                          dsimp only
                          refine ⟨rfl, rfl, Or.inl ?_⟩
                          obtain ⟨vo, hResO, hMatchO⟩ := hT operand to hto
                          let consume := !Lower.listContains outerProtected operand && Lower.isLastUse lastUses operand idx
                          obtain ⟨stk1, hRun1, hHead1, _, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                            runOps_bringToTopLive consume hInv hd hTagEq (by decide) hResO
                          cases hStk1 : stk1.stack with
                          | nil => simp [hStk1] at hHead1
                          | cons vTop tail =>
                              simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                              subst hHead1
                              obtain ⟨vRes, hAnfOp, hStkOp, hMatchRes⟩ :=
                                step_unaryOp_exec op rt vTop to tres hMatchO hResT stk1 tail hStk1
                              refine ⟨anf.addBinding bn vRes,
                                { stk1 with stack := vRes :: tail },
                                ?_, ?_, ?_,
                                typedEnv_addBinding hT bn vRes tres hMatchRes,
                                typedParams_addBinding hP bn vRes,
                                propsMatch_addBinding hProps bn vRes,
                                paramsBound_addBinding hParams bn vRes hNotParam,
                                hAlt1, hPr1, hOut1, hPre1⟩
                              · simp [ANF.Eval.lookupRef, hResO, hAnfOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                              · rw [Stack.Eval.runOps_append]
                                have hR : runOps (Lower.loadRefLive sm operand idx lastUses outerProtected).1 stk = .ok stk1 :=
                                  by simpa [Lower.loadRefLive, consume] using hRun1
                                rw [hR]
                                exact hStkOp
                              · change StackInvLive _ (bringToTopTags tags d .ref consume) anf stk1 at hInv1
                                have hPop := stackInvLive_popN_push hInv1 1 bn vRes
                                simpa [Lower.loadRefLive, consume, hStk1, StackState.push] using hPop
      | assert ref =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial]
          cases hd : sm.depth? ref with
          | none => simp [hd] at hChk
          | some d =>
              cases ht : lookupType Γ ref with
              | none => simp [hd, ht] at hChk
              | some t =>
                  cases t with
                  | tInt => simp [hd, ht] at hChk
                  | tBytes => simp [hd, ht] at hChk
                  | tBool =>
                      simp only [hd, ht] at hChk
                      cases hTag : (tags[d]? == some .ref) with
                      | false => simp [hTag] at hChk
                      | true =>
                          simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk
                          subst hChk
                          have hTagEq : tags[d]? = some .ref := beq_iff_eq.mp hTag
                          rw [lowerValueP_assert, evalValueP_assert]
                          dsimp only
                          refine ⟨rfl, rfl, ?_⟩
                          obtain ⟨vr, hResR, hMatchR⟩ := hT ref .tBool ht
                          let consume := !Lower.listContains outerProtected ref && Lower.isLastUse lastUses ref idx
                          obtain ⟨stk1, hRun1, hHead1, _, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                            runOps_bringToTopLive consume hInv hd hTagEq (by decide) hResR
                          cases hStk1 : stk1.stack with
                          | nil => simp [hStk1] at hHead1
                          | cons vTop tail =>
                              simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                              subst hHead1
                              rcases vTop with _ | bv | _ | _ | _ <;> try exact False.elim hMatchR
                              have hR : runOps (Lower.loadRefLive sm ref idx lastUses outerProtected).1 stk = .ok stk1 := by
                                simpa [Lower.loadRefLive, consume] using hRun1
                              cases bv with
                              | true =>
                                  left
                                  refine ⟨anf.addBinding bn (.vBool true), { stk1 with stack := tail },
                                    ?_, ?_, ?_,
                                    typedEnv_addBinding hT bn (.vBool true) .tBool trivial,
                                    typedParams_addBinding hP bn (.vBool true),
                                    propsMatch_addBinding hProps bn (.vBool true),
                                    paramsBound_addBinding hParams bn (.vBool true) hNotParam,
                                    hAlt1, hPr1, hOut1, hPre1⟩
                                  · simp [ANF.Eval.lookupRef, hResR, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · rw [Stack.Eval.runOps_append, hR]
                                    simp [runOps, stepNonIf, Stack.Eval.runOpcode, StackState.pop?, Stack.Eval.asBool?, hStk1]
                                  · change StackInvLive _ (bringToTopTags tags d .ref consume) anf stk1 at hInv1
                                    have hPop := stackInvLive_addBinding_only (stackInvLive_popN hInv1 1) bn (.vBool true)
                                    simpa [Lower.loadRefLive, consume, hStk1] using hPop
                              | false =>
                                  right
                                  refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
                                  · simp [ANF.Eval.lookupRef, hResR, Bind.bind, Except.bind]
                                  · rw [Stack.Eval.runOps_append, hR]
                                    simp [runOps, stepNonIf, Stack.Eval.runOpcode, StackState.pop?, Stack.Eval.asBool?, hStk1]
      | call func args =>
          rw [lowerValueP_nonCF_indep (hNonCF := trivial)]
          rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial]
          cases hSig : simpleBuiltinSig? func with
          | none =>
              simp only [hSig] at hChk
              exact sim_pureBuiltinCF progMethods props paramNames budget idx lastUses outerProtected
                localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn func args
                stOut anf stk hNotParam hInv hT hP hProps hParams hChk
          | some sig =>
              rcases sig with ⟨argTys, retTy⟩
              simp only [hSig] at hChk
              cases hArgs : checkArgsLiveTags idx lastUses outerProtected args Γ args argTys sm tags with
              | none => simp [hArgs] at hChk
              | some pair =>
                  rcases pair with ⟨sm1, t1⟩
                  simp only [hArgs, Option.some.injEq] at hChk
                  subst hChk
                  have hLenEq := checkArgsLiveTags_length idx lastUses outerProtected args Γ args argTys sm tags sm1 t1 hArgs
                  have hArity := simpleBuiltinSig?_arity hSig
                  rw [lowerValueP_call_simple _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hSig, evalValueP_call]
                  dsimp only
                  rcases hArity with h1 | h2 | h3
                  · -- 1-arg builtin
                    cases args with
                    | nil => simp [h1] at hLenEq
                    | cons a0 ar =>
                        cases ar with
                        | cons _ _ => simp [h1] at hLenEq
                        | nil =>
                            cases argTys with
                            | nil => simp at h1
                            | cons ty0 tyr =>
                                cases tyr with
                                | cons _ _ => simp at h1
                                | nil =>
                                    unfold checkArgsLiveTags at hArgs
                                    cases hd0 : sm.depth? a0 with
                                    | none => simp [hd0] at hArgs
                                    | some d0 =>
                                        cases ht0 : lookupType Γ a0 with
                                        | none => simp [hd0, ht0] at hArgs
                                        | some ta0 =>
                                            simp only [hd0, ht0] at hArgs
                                            cases hCond : ((ta0 == ty0) && (tags[d0]? == some .ref)) with
                                            | false => simp [hCond] at hArgs
                                            | true =>
                                                simp only [hCond, ↓reduceIte, checkArgsLiveTags, Option.some.injEq, Prod.mk.injEq] at hArgs
                                                obtain ⟨hSm1Eq, hT1Eq⟩ := hArgs
                                                subst hSm1Eq; subst hT1Eq
                                                rw [Bool.and_eq_true] at hCond
                                                have hTyEq : ta0 = ty0 := beq_iff_eq.mp hCond.1
                                                have hTag0 : tags[d0]? = some .ref := beq_iff_eq.mp hCond.2
                                                subst hTyEq
                                                refine ⟨by simp [Lower.lowerArgsLive], rfl, ?_⟩
                                                obtain ⟨v0, hRes0, hMatch0⟩ := hT a0 ta0 ht0
                                                let c0 := Lower.operandConsume lastUses outerProtected a0 [a0] idx
                                                obtain ⟨stk1, hRun1, hHead1, _, hAlt1, hPr1, hOut1, hPre1, hInv1⟩ :=
                                                  runOps_bringToTopLive c0 hInv hd0 hTag0 (by decide) hRes0
                                                cases hStk1 : stk1.stack with
                                                | nil => simp [hStk1] at hHead1
                                                | cons vTop tail =>
                                                    simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                                                    subst hHead1
                                                    have hExec := step_call_simple_exec func [ta0] retTy hSig [vTop]
                                                      ⟨hMatch0, trivial⟩ stk1 tail (by simpa using hStk1)
                                                    rcases hExec with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                                    · left
                                                      refine ⟨anf.addBinding bn vRes,
                                                        { stk1 with stack := vRes :: tail },
                                                        ?_, ?_, ?_,
                                                        typedEnv_addBinding hT bn vRes retTy hMatchRes,
                                                        typedParams_addBinding hP bn vRes,
                                                        propsMatch_addBinding hProps bn vRes,
                                                        paramsBound_addBinding hParams bn vRes hNotParam,
                                                        hAlt1, hPr1, hOut1, hPre1⟩
                                                      · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hRes0, hInv1.txCtxEq, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                      · simp only [Lower.lowerArgsLive, List.append_nil]
                                                        rw [Stack.Eval.runOps_append]
                                                        have hR : runOps (Lower.loadRefOperand sm a0 [a0] idx lastUses outerProtected).1 stk = .ok stk1 := hRun1
                                                        rw [hR]; exact hStkB
                                                      · change StackInvLive _ (bringToTopTags tags d0 .ref c0) anf stk1 at hInv1
                                                        have hPop := stackInvLive_popN_push hInv1 1 bn vRes
                                                        simpa [Lower.loadRefOperand, c0, hStk1, StackState.push] using hPop
                                                    · right
                                                      refine ⟨e1, e2, ?_, ?_⟩
                                                      · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hRes0, hInv1.txCtxEq, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                      · simp only [Lower.lowerArgsLive, List.append_nil]
                                                        rw [Stack.Eval.runOps_append]
                                                        have hR : runOps (Lower.loadRefOperand sm a0 [a0] idx lastUses outerProtected).1 stk = .ok stk1 := hRun1
                                                        rw [hR]; exact hStkErr
                  · -- 2-arg builtin
                    cases args with
                    | nil => simp [h2] at hLenEq
                    | cons a0 ar1 =>
                        cases ar1 with
                        | nil => simp [h2] at hLenEq
                        | cons a1 ar2 =>
                            cases ar2 with
                            | cons _ _ => simp [h2] at hLenEq
                            | nil =>
                                cases argTys with
                                | nil => simp at h2
                                | cons ty0 tyr1 =>
                                    cases tyr1 with
                                    | nil => simp at h2
                                    | cons ty1 tyr2 =>
                                        cases tyr2 with
                                        | cons _ _ => simp at h2
                                        | nil =>
                                            unfold checkArgsLiveTags at hArgs
                                            cases hd0 : sm.depth? a0 with
                                            | none => simp [hd0] at hArgs
                                            | some d0 =>
                                                cases ht0 : lookupType Γ a0 with
                                                | none => simp [hd0, ht0] at hArgs
                                                | some ta0 =>
                                                    simp only [hd0, ht0] at hArgs
                                                    cases hC0 : ((ta0 == ty0) && (tags[d0]? == some .ref)) with
                                                    | false => simp [hC0] at hArgs
                                                    | true =>
                                                        simp only [hC0, ↓reduceIte] at hArgs
                                                        rw [Bool.and_eq_true] at hC0
                                                        have hTy0 : ta0 = ty0 := beq_iff_eq.mp hC0.1
                                                        have hTag0 : tags[d0]? = some .ref := beq_iff_eq.mp hC0.2
                                                        subst hTy0
                                                        let p0 := Lower.loadRefOperand sm a0 [a0, a1] idx lastUses outerProtected
                                                        let t0 := bringToTopTags tags d0 .ref (Lower.operandConsume lastUses outerProtected a0 [a0, a1] idx)
                                                        unfold checkArgsLiveTags at hArgs
                                                        cases hd1 : p0.2.depth? a1 with
                                                        | none => simp [p0, hd1] at hArgs
                                                        | some d1 =>
                                                            cases ht1 : lookupType Γ a1 with
                                                            | none => simp [p0, hd1, ht1] at hArgs
                                                            | some ta1 =>
                                                                simp only [p0, hd1, ht1] at hArgs
                                                                cases hC1 : ((ta1 == ty1) && (t0[d1]? == some .ref)) with
                                                                | false => simp [t0, hC1] at hArgs
                                                                | true =>
                                                                    simp only [t0, hC1, ↓reduceIte, checkArgsLiveTags, Option.some.injEq, Prod.mk.injEq] at hArgs
                                                                    obtain ⟨hSm1Eq, hT1Eq⟩ := hArgs
                                                                    subst hSm1Eq; subst hT1Eq
                                                                    rw [Bool.and_eq_true] at hC1
                                                                    have hTy1 : ta1 = ty1 := beq_iff_eq.mp hC1.1
                                                                    have hTag1 : t0[d1]? = some .ref := beq_iff_eq.mp hC1.2
                                                                    subst hTy1
                                                                    refine ⟨by simp [Lower.lowerArgsLive], rfl, ?_⟩
                                                                    obtain ⟨v0, hRes0, hMatch0⟩ := hT a0 ta0 ht0
                                                                    obtain ⟨v1, hRes1, hMatch1⟩ := hT a1 ta1 ht1
                                                                    have hCntEq : a0 = a1 → 2 ≤ ([a0, a1] : List String).count a0 := by
                                                                      intro heq; subst heq; simp [List.count]
                                                                    obtain ⟨stk2, tail, hRun01, hStk2, hAlt2, hPr2, hOut2, hPre2, hInv2⟩ :=
                                                                      load_two_operands_live hInv hd0 hTag0 hRes0 hRes1 hCntEq hd1 hTag1
                                                                    have hExec := step_call_simple_exec func [ta0, ta1] retTy hSig [v0, v1]
                                                                      ⟨hMatch0, hMatch1, trivial⟩ stk2 tail (by simpa using hStk2)
                                                                    rcases hExec with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                                                    · left
                                                                      refine ⟨anf.addBinding bn vRes,
                                                                        { stk2 with stack := vRes :: tail },
                                                                        ?_, ?_, ?_,
                                                                        typedEnv_addBinding hT bn vRes retTy hMatchRes,
                                                                        typedParams_addBinding hP bn vRes,
                                                                        propsMatch_addBinding hProps bn vRes,
                                                                        paramsBound_addBinding hParams bn vRes hNotParam,
                                                                        hAlt2, hPr2, hOut2, hPre2⟩
                                                                      · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hRes0, hRes1, hInv2.txCtxEq, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                      · simp only [Lower.lowerArgsLive, List.append_nil]
                                                                        rw [Stack.Eval.runOps_append, hRun01]; exact hStkB
                                                                      · have hPop := stackInvLive_popN_push hInv2 2 bn vRes
                                                                        simpa [p0, t0, hStk2, StackState.push] using hPop
                                                                    · right
                                                                      refine ⟨e1, e2, ?_, ?_⟩
                                                                      · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hRes0, hRes1, hInv2.txCtxEq, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                      · simp only [Lower.lowerArgsLive, List.append_nil]
                                                                        rw [Stack.Eval.runOps_append, hRun01]; exact hStkErr
                  · -- 3-arg builtin
                    cases args with
                    | nil => simp [h3] at hLenEq
                    | cons a0 ar1 =>
                        cases ar1 with
                        | nil => simp [h3] at hLenEq
                        | cons a1 ar2 =>
                            cases ar2 with
                            | nil => simp [h3] at hLenEq
                            | cons a2 ar3 =>
                                cases ar3 with
                                | cons _ _ => simp [h3] at hLenEq
                                | nil =>
                                    cases argTys with
                                    | nil => simp at h3
                                    | cons ty0 tyr1 =>
                                        cases tyr1 with
                                        | nil => simp at h3
                                        | cons ty1 tyr2 =>
                                            cases tyr2 with
                                            | nil => simp at h3
                                            | cons ty2 tyr3 =>
                                                cases tyr3 with
                                                | cons _ _ => simp at h3
                                                | nil =>
                                                    unfold checkArgsLiveTags at hArgs
                                                    cases hd0 : sm.depth? a0 with
                                                    | none => simp [hd0] at hArgs
                                                    | some d0 =>
                                                        cases ht0 : lookupType Γ a0 with
                                                        | none => simp [hd0, ht0] at hArgs
                                                        | some ta0 =>
                                                            simp only [hd0, ht0] at hArgs
                                                            cases hC0 : ((ta0 == ty0) && (tags[d0]? == some .ref)) with
                                                            | false => simp [hC0] at hArgs
                                                            | true =>
                                                                simp only [hC0, ↓reduceIte] at hArgs
                                                                rw [Bool.and_eq_true] at hC0
                                                                have hTy0 : ta0 = ty0 := beq_iff_eq.mp hC0.1
                                                                have hTag0 : tags[d0]? = some .ref := beq_iff_eq.mp hC0.2
                                                                subst hTy0
                                                                let p0 := Lower.loadRefOperand sm a0 [a0, a1, a2] idx lastUses outerProtected
                                                                let t0 := bringToTopTags tags d0 .ref (Lower.operandConsume lastUses outerProtected a0 [a0, a1, a2] idx)
                                                                unfold checkArgsLiveTags at hArgs
                                                                cases hd1 : p0.2.depth? a1 with
                                                                | none => simp [p0, hd1] at hArgs
                                                                | some d1 =>
                                                                    cases ht1 : lookupType Γ a1 with
                                                                    | none => simp [p0, hd1, ht1] at hArgs
                                                                    | some ta1 =>
                                                                        simp only [p0, hd1, ht1] at hArgs
                                                                        cases hC1 : ((ta1 == ty1) && (t0[d1]? == some .ref)) with
                                                                        | false => simp [t0, hC1] at hArgs
                                                                        | true =>
                                                                            simp only [t0, hC1, ↓reduceIte] at hArgs
                                                                            rw [Bool.and_eq_true] at hC1
                                                                            have hTy1 : ta1 = ty1 := beq_iff_eq.mp hC1.1
                                                                            have hTag1 : t0[d1]? = some .ref := beq_iff_eq.mp hC1.2
                                                                            subst hTy1
                                                                            let p1 := Lower.loadRefOperand p0.2 a1 [a0, a1, a2] idx lastUses outerProtected
                                                                            let t1' := bringToTopTags t0 d1 .ref (Lower.operandConsume lastUses outerProtected a1 [a0, a1, a2] idx)
                                                                            unfold checkArgsLiveTags at hArgs
                                                                            cases hd2 : p1.2.depth? a2 with
                                                                            | none => simp [p0, p1, hd2] at hArgs
                                                                            | some d2 =>
                                                                                cases ht2 : lookupType Γ a2 with
                                                                                | none => simp [p0, p1, hd2, ht2] at hArgs
                                                                                | some ta2 =>
                                                                                    simp only [p0, p1, hd2, ht2] at hArgs
                                                                                    cases hC2 : ((ta2 == ty2) && (t1'[d2]? == some .ref)) with
                                                                                    | false => simp [t0, t1', hC2] at hArgs
                                                                                    | true =>
                                                                                        simp only [t0, t1', hC2, ↓reduceIte, checkArgsLiveTags, Option.some.injEq, Prod.mk.injEq] at hArgs
                                                                                        obtain ⟨hSm1Eq, hT1Eq⟩ := hArgs
                                                                                        subst hSm1Eq; subst hT1Eq
                                                                                        rw [Bool.and_eq_true] at hC2
                                                                                        have hTy2 : ta2 = ty2 := beq_iff_eq.mp hC2.1
                                                                                        have hTag2 : t1'[d2]? = some .ref := beq_iff_eq.mp hC2.2
                                                                                        subst hTy2
                                                                                        refine ⟨by simp [Lower.lowerArgsLive], rfl, ?_⟩
                                                                                        obtain ⟨v0, hRes0, hMatch0⟩ := hT a0 ta0 ht0
                                                                                        obtain ⟨v1, hRes1, hMatch1⟩ := hT a1 ta1 ht1
                                                                                        obtain ⟨v2, hRes2, hMatch2⟩ := hT a2 ta2 ht2
                                                                                        obtain ⟨stk3, tail, hRun012, hStk3, hAlt3, hPr3, hOut3, hPre3, hInv3⟩ :=
                                                                                          load_three_operands_live hInv hd0 hTag0 hRes0 hRes1 hRes2 rfl hd1 hTag1 hd2 hTag2
                                                                                        have hExec := step_call_simple_exec func [ta0, ta1, ta2] retTy hSig [v0, v1, v2]
                                                                                          ⟨hMatch0, hMatch1, hMatch2, trivial⟩ stk3 tail (by simpa using hStk3)
                                                                                        rcases hExec with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                                                                        · left
                                                                                          refine ⟨anf.addBinding bn vRes,
                                                                                            { stk3 with stack := vRes :: tail },
                                                                                            ?_, ?_, ?_,
                                                                                            typedEnv_addBinding hT bn vRes retTy hMatchRes,
                                                                                            typedParams_addBinding hP bn vRes,
                                                                                            propsMatch_addBinding hProps bn vRes,
                                                                                            paramsBound_addBinding hParams bn vRes hNotParam,
                                                                                            hAlt3, hPr3, hOut3, hPre3⟩
                                                                                          · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hRes0, hRes1, hRes2, hInv3.txCtxEq, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                          · simp only [Lower.lowerArgsLive, List.append_nil]
                                                                                            rw [Stack.Eval.runOps_append, hRun012]; exact hStkB
                                                                                          · have hPop := stackInvLive_popN_push hInv3 3 bn vRes
                                                                                            simpa [p0, p1, t0, t1', hStk3, StackState.push] using hPop
                                                                                        · right
                                                                                          refine ⟨e1, e2, ?_, ?_⟩
                                                                                          · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hRes0, hRes1, hRes2, hInv3.txCtxEq, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                          · simp only [Lower.lowerArgsLive, List.append_nil]
                                                                                            rw [Stack.Eval.runOps_append, hRun012]; exact hStkErr
      | loop count body iterVar start step =>
          cases hNotIter : paramNames.contains iterVar with
          | true => simp only [hNotIter, ↓reduceIte] at hChk; cases hChk
          | false =>
              have hNotIterP : !(paramNames.contains iterVar) = true := by rw [hNotIter]; rfl
              simp only [hNotIter, Bool.false_eq_true, ↓reduceIte] at hChk
              have hNoGss : Lower.bindingsHaveGetStateScript body = false := by
                cases hG : Lower.bindingsHaveGetStateScript body
                · rfl
                · simp [hG] at hChk
              simp only [hNoGss, Bool.false_eq_true, ↓reduceIte] at hChk
              let baseOuterRefs := Lower.bodyOuterRefs body iterVar
              let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods props body iterVar
              let outerRefs :=
                match helperOuterRefs with
                | [] => baseOuterRefs
                | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
              let naturalLU := Lower.extendLastUsesForHelpers progMethods props body (Lower.computeLastUses body)
              let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
              let usedAfterLoop := outerRefs.filter fun r =>
                Lower.listContains outerProtected r ||
                match Lower.lastUsesLookup lastUses r with
                | some idx' => decide (idx' > idx)
                | none     => false
              let finalLU :=
                match usedAfterLoop with
                | [] => naturalLU
                | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
              let loopLocal := localBindings ++ body.map (fun b => b.name)
              cases hLoop : checkLoopItersCF progMethods props paramNames budget finalLU nonFinalLU
                      loopLocal constInts rawSlots insideBranch arrayElems
                      body iterVar count sm tags Γ ΓP count start step inInlinedHelper declaredArm with
              | none => simp [baseOuterRefs, helperOuterRefs, outerRefs, naturalLU, nonFinalLU, usedAfterLoop, finalLU, loopLocal, hLoop] at hChk
              | some st =>
                  simp only [baseOuterRefs, helperOuterRefs, outerRefs, naturalLU, nonFinalLU, usedAfterLoop, finalLU, loopLocal,
                    hLoop, Option.some.injEq] at hChk
                  subst hChk
                  rw [lowerValueP_loop _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ inInlinedHelper declaredArm hNoGss, evalValuePFuel_loop]
                  dsimp only
                  have hSimLoop := sim_loopItersCF progMethods props paramNames budget finalLU nonFinalLU
                    loopLocal constInts rawSlots insideBranch arrayElems
                    body iterVar count sm tags Γ ΓP count start step start st anf stk
                    inInlinedHelper declaredArm
                    hNotIterP (Nat.le_refl count) (by simp) hInv hT hP hProps hParams hLoop
                  obtain ⟨hSmEq, hOutLoop⟩ := hSimLoop
                  refine ⟨hSmEq, rfl, ?_⟩
                  rcases hOutLoop with ⟨anfL, stkL, hAnfL, hStkL, hInvL, hTL, hPL, hPrL, hParL, hAltL, hPropsL, hOutL, hPreL⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                  · left
                    refine ⟨anfL.addBinding bn (.vBool true), stkL, ?_, hStkL,
                      stackInvLive_addBinding_only hInvL bn (.vBool true),
                      typedEnv_addBinding hTL bn (.vBool true) .tBool trivial,
                      typedParams_addBinding hPL bn (.vBool true),
                      propsMatch_addBinding hPrL bn (.vBool true),
                      paramsBound_addBinding hParL bn (.vBool true) hNotParam,
                      hAltL, hPropsL, hOutL, hPreL⟩
                    simp [hAnfL, Bind.bind, Except.bind]
                  · right
                    refine ⟨e1, e2, ?_, hStkErr⟩
                    simp [hAnfErr, Bind.bind, Except.bind]
      | ifVal cond thn els results =>
          cases hdC : sm.depth? cond with
          | none => simp [hdC] at hChk
          | some dCond =>
              cases htC : lookupType Γ cond with
              | none => simp [hdC, htC] at hChk
              | some tC =>
                  cases tC with
                  | tInt | tBytes => simp [hdC, htC] at hChk
                  | tBool =>
                      simp only [hdC, htC] at hChk
                      by_cases hTagC : (tags[dCond]? == some .ref) = true
                      · simp only [hTagC, ↓reduceIte] at hChk
                        rw [beq_iff_eq] at hTagC
                        let consumeCond := !Lower.listContains outerProtected cond && Lower.isLastUse lastUses cond idx
                        let sm1 := (Lower.loadRefLive sm cond idx lastUses outerProtected).2
                        let tags1 := bringToTopTags tags dCond .ref consumeCond
                        let smBranch := sm1.popN 1
                        let tagsBranch := tags1.drop 1
                        let innerProtected :=
                          match results with
                          | [] => Lower.computeBranchProtected smBranch lastUses idx outerProtected
                          | _ :: _ =>
                              Lower.computeBranchProtected smBranch lastUses idx outerProtected
                                ++ results.filter (fun n => (smBranch.depth? n).isSome)
                        let thnLastUses := Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn)
                        let elsLastUses := Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els)
                        let thnLocal := thn.map (fun b => b.name)
                        let elsLocal := els.map (fun b => b.name)
                        let preIfNames := smBranch.names
                        let armDeclared := mkArmDeclared inInlinedHelper smBranch results declaredArm
                        cases hThn : checkBindingsCF progMethods props paramNames budget 0 thnLastUses innerProtected
                                thnLocal constInts rawSlots true arrayElems smBranch tagsBranch Γ ΓP thn
                                inInlinedHelper armDeclared false with
                        | none =>
                            have hThn' := hThn
                            dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                              thnLastUses, thnLocal, preIfNames, armDeclared] at hThn'
                            rw [hThn'] at hChk; cases hChk
                        | some stThnBody =>
                            cases hEls : checkBindingsCF progMethods props paramNames budget 0 elsLastUses innerProtected
                                    elsLocal constInts rawSlots true arrayElems smBranch tagsBranch Γ ΓP els
                                    inInlinedHelper armDeclared false with
                            | none =>
                                have hThn' := hThn; have hEls' := hEls
                                dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                                  thnLastUses, thnLocal, preIfNames, armDeclared] at hThn'
                                dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                                  elsLastUses, elsLocal, preIfNames, armDeclared] at hEls'
                                rw [hThn', hEls'] at hChk; cases hChk
                            | some stElsBody =>
                                have hThn' := hThn; have hEls' := hEls
                                dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                                  thnLastUses, thnLocal, preIfNames, armDeclared] at hThn'
                                dsimp only [consumeCond, sm1, tags1, smBranch, tagsBranch, innerProtected,
                                  elsLastUses, elsLocal, preIfNames, armDeclared] at hEls'
                                rw [hThn', hEls'] at hChk; dsimp only at hChk
                                cases hDrThn : removeConsumedTagsGo stThnBody.sm stThnBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stThnBody.sm) with
                                | none =>
                                    dsimp only [preIfNames, smBranch, sm1] at hDrThn
                                    rw [hDrThn] at hChk; cases hChk
                                | some pThn =>
                                    rcases pThn with ⟨smThn, tagsThn⟩
                                    cases hDrEls : removeConsumedTagsGo stElsBody.sm stElsBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stElsBody.sm) with
                                    | none =>
                                        dsimp only [preIfNames, smBranch, sm1] at hDrThn hDrEls
                                        rw [hDrThn, hDrEls] at hChk; cases hChk
                                    | some pEls =>
                                        rcases pEls with ⟨smEls, tagsEls⟩
                                        have hDrThn' := hDrThn; have hDrEls' := hDrEls
                                        dsimp only [preIfNames, smBranch, sm1] at hDrThn' hDrEls'
                                        rw [hDrThn', hDrEls'] at hChk; dsimp only at hChk
                                        obtain ⟨vCond, hCondRef, hCondMatch⟩ := hT cond .tBool htC
                                        cases vCond with
                                        | vBigint _ | vBytes _ | vOpaque _ | vThis => cases hCondMatch
                                        | vBool b =>
                                            have ⟨stk1, hCondRun, hHead1, _, hAlt1, hProps1, hOut1, hPre1, hInv1⟩ :=
                                              runOps_bringToTopLive consumeCond hInv hdC hTagC (by decide) hCondRef
                                            cases hStk1 : stk1.stack with
                                            | nil => simp [hStk1] at hHead1
                                            | cons v0 rest =>
                                                simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                                                subst hHead1
                                                have hInvBranch : StackInvLive smBranch tagsBranch anf { stk1 with stack := rest } := by
                                                  have hPop := stackInvLive_popN hInv1 1
                                                  rw [hStk1] at hPop
                                                  exact hPop
                                                have ⟨hSmThnBody, hOutThnBody⟩ := sim_bindingsCF progMethods props paramNames budget 0
                                                  thnLastUses innerProtected thnLocal constInts rawSlots true arrayElems
                                                  smBranch tagsBranch Γ ΓP thn stThnBody anf { stk1 with stack := rest }
                                                  inInlinedHelper armDeclared false
                                                  hInvBranch hT hP hProps hParams hThn
                                                have ⟨hSmElsBody, hOutElsBody⟩ := sim_bindingsCF progMethods props paramNames budget 0
                                                  elsLastUses innerProtected elsLocal constInts rawSlots true arrayElems
                                                  smBranch tagsBranch Γ ΓP els stElsBody anf { stk1 with stack := rest }
                                                  inInlinedHelper armDeclared false
                                                  hInvBranch hT hP hProps hParams hEls
                                                have hSmEqOfGo : ∀ (ds : List Nat) (s s' : StackMap) (t t' : List SlotTag),
                                                    removeConsumedTagsGo s t ds = some (s', t') →
                                                    (Lower.removeConsumedAtDepths.go s ds).2 = s' := by
                                                  intro ds; induction ds with
                                                  | nil => intro s s' t t' h; simp [removeConsumedTagsGo] at h; exact h.1
                                                  | cons d dr ih =>
                                                      intro s s' t t' h
                                                      unfold removeConsumedTagsGo at h
                                                      split at h
                                                      · unfold Lower.removeConsumedAtDepths.go; exact ih _ s' _ t' h
                                                      · cases h
                                                have hSmThn : (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 thnLastUses innerProtected thnLocal constInts smBranch thn rawSlots true arrayElems [] inInlinedHelper armDeclared false).2).2 = smThn := by
                                                  rw [hSmThnBody]; unfold Lower.drainBranchPrivateResidue
                                                  exact hSmEqOfGo _ _ _ _ _ hDrThn
                                                have hSmEls : (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 elsLastUses innerProtected elsLocal constInts smBranch els rawSlots true arrayElems [] inInlinedHelper armDeclared false).2).2 = smEls := by
                                                  rw [hSmElsBody]; unfold Lower.drainBranchPrivateResidue
                                                  exact hSmEqOfGo _ _ _ _ _ hDrEls
                                                let stThn : CFAbstract := { stThnBody with sm := smThn, tags := tagsThn }
                                                let stEls : CFAbstract := { stElsBody with sm := smEls, tags := tagsEls }
                                                have hOutThn : SimOutcomeCF props paramNames stThn { stk1 with stack := rest }
                                                    (ANF.Eval.evalBindingsPFuel budget progMethods anf thn)
                                                    (runOps ((Lower.lowerBindingsP progMethods props budget 0 thnLastUses innerProtected thnLocal constInts smBranch thn rawSlots true arrayElems [] inInlinedHelper armDeclared false).1 ++
                                                      (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 thnLastUses innerProtected thnLocal constInts smBranch thn rawSlots true arrayElems [] inInlinedHelper armDeclared false).2).1) { stk1 with stack := rest }) := by
                                                  rw [Stack.Eval.runOps_append, hSmThnBody]
                                                  rcases hOutThnBody with ⟨anfT, stkT, hAT, hST, hInvT, hTT, hPT, hPrT, hParT, hAltT, hPropsT, hOutT, hPreT⟩ | ⟨e1, e2, hAE, hSE⟩
                                                  · rw [hST]
                                                    have ⟨_, stkTF, hRunDr, hAltDr, hPrDr, hOutDr, hPreDr, hInvTF⟩ :=
                                                      runOps_removeConsumedAtDepths_go _ stThnBody.sm stThnBody.tags anfT stkT smThn tagsThn hInvT hDrThn
                                                    exact Or.inl ⟨anfT, stkTF, hAT, hRunDr, hInvTF, hTT, hPT, hPrT, hParT,
                                                      by rw [hAltDr, hAltT], by rw [hPrDr, hPropsT], by rw [hOutDr, hOutT], by rw [hPreDr, hPreT]⟩
                                                  · rw [hSE]; exact Or.inr ⟨e1, e2, hAE, rfl⟩
                                                have hOutEls : SimOutcomeCF props paramNames stEls { stk1 with stack := rest }
                                                    (ANF.Eval.evalBindingsPFuel budget progMethods anf els)
                                                    (runOps ((Lower.lowerBindingsP progMethods props budget 0 elsLastUses innerProtected elsLocal constInts smBranch els rawSlots true arrayElems [] inInlinedHelper armDeclared false).1 ++
                                                      (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 elsLastUses innerProtected elsLocal constInts smBranch els rawSlots true arrayElems [] inInlinedHelper armDeclared false).2).1) { stk1 with stack := rest }) := by
                                                  rw [Stack.Eval.runOps_append, hSmElsBody]
                                                  rcases hOutElsBody with ⟨anfE, stkE, hAE, hSE, hInvE, hTE, hPE, hPrE, hParE, hAltE, hPropsE, hOutE, hPreE⟩ | ⟨e1, e2, hAE, hSE⟩
                                                  · rw [hSE]
                                                    have ⟨_, stkEF, hRunDr, hAltDr, hPrDr, hOutDr, hPreDr, hInvEF⟩ :=
                                                      runOps_removeConsumedAtDepths_go _ stElsBody.sm stElsBody.tags anfE stkE smEls tagsEls hInvE hDrEls
                                                    exact Or.inl ⟨anfE, stkEF, hAE, hRunDr, hInvEF, hTE, hPE, hPrE, hParE,
                                                      by rw [hAltDr, hAltE], by rw [hPrDr, hPropsE], by rw [hOutDr, hOutE], by rw [hPreDr, hPreE]⟩
                                                  · rw [hSE]; exact Or.inr ⟨e1, e2, hAE, rfl⟩
                                                rw [lowerValueP_ifVal (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
                                                refine ⟨(lowerIfValPost_sm_eq _ smBranch tagsBranch Γ ΓP _ _ _ _
                                                  localBindings bn thn els results stThn stEls stOut props innerProtected hSmThn hSmEls hChk).1,
                                                  (lowerIfValPost_sm_eq _ smBranch tagsBranch Γ ΓP _ _ _ _
                                                  localBindings bn thn els results stThn stEls stOut props innerProtected hSmThn hSmEls hChk).2,
                                                  sim_ifValPost progMethods props paramNames budget _ smBranch tagsBranch Γ ΓP
                                                    _ _ _ _ localBindings bn cond thn els results stThn stEls stOut
                                                    anf stk stk1 b rest (by rw [hNotP]; rfl) hCondRef hCondRun hStk1
                                                    hAlt1 hProps1 hOut1 hPre1 hInvBranch hT hP hProps hParams
                                                    hSmThn hSmEls hOutThn hOutEls innerProtected hChk⟩
                      · simp [hTagC] at hChk
      | methodCall obj method args =>
          cases budget with
          | zero => simp at hChk
          | succ budget' =>
              cases hLk : Lower.lookupMethod progMethods method with
              | none => simp [hLk] at hChk
              | some m =>
                  simp only [hLk] at hChk
                  cases hPriv : m.isPublic with
                  | true => simp [hPriv] at hChk
                  | false =>
                  simp only [hPriv, Bool.false_eq_true, ↓reduceIte] at hChk
                  by_cases hSurplus : args.length > m.params.length
                  · simp only [hSurplus, ↓reduceIte] at hChk; cases hChk
                  · simp only [hSurplus, ↓reduceIte] at hChk
                    have hNoSurplus : decide (args.length > m.params.length) = false := decide_eq_false hSurplus
                    cases hDist : distinctNamesCF (m.params.map (·.name)) with
                    | false => simp [hDist] at hChk
                    | true =>
                      simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                      cases hΓC : initialParamTypes? m.params with
                      | none => simp [hΓC] at hChk
                      | some ΓCallee =>
                          cases hRev : m.body.reverse with
                          | nil => simp [hΓC, hRev] at hChk
                          | cons lastB revPref =>
                              rcases lastB with ⟨lastName, lastV, lastLoc⟩
                              simp only [hΓC, hRev] at hChk
                              let pPostObj : StackMap × List SlotTag :=
                                match sm.depth? obj with
                                | some dObj => ((Lower.bringToTop sm obj true).2.popN 1, tags.eraseIdx dObj)
                                | none => (sm, tags)
                              let smPostObj : StackMap := pPostObj.1
                              let tagsPostObj : List SlotTag := pPostObj.2
                              let ΓCalleePlaceholder := ΓCallee.map (fun q => (q.1 ++ "#@arg", q.2))
                              cases hArgs : checkMethodCallArgs idx lastUses outerProtected args Γ args ΓCalleePlaceholder [] smPostObj tagsPostObj with
                              | none =>
                                  simp only [smPostObj, tagsPostObj, pPostObj, ΓCalleePlaceholder, hArgs] at hChk; cases hChk
                              | some tri =>
                                  rcases tri with ⟨pushedPlaceholder, smOuter, tagsOuter⟩
                                  simp only [smPostObj, tagsPostObj, pPostObj, ΓCalleePlaceholder, hArgs] at hChk
                                  let pushedSm : StackMap := (ΓCallee.map (fun q => some q.1)).reverse
                                  let smArgs := pushedSm ++ smOuter
                                  let hideRes := Lower.hideCallerSlots progMethods props m args.length smArgs
                                  let smHidden := hideRes.1
                                  let hiddenNames := hideRes.2.1
                                  let hideSuffix := hideRes.2.2
                                  let smOuterHidden := smHidden.drop pushedSm.length
                                  let tagsArgs : List SlotTag := List.replicate pushedSm.length .ref ++ List.replicate smOuterHidden.length .dead
                                  let helperReads := Lower.helperOuterReads progMethods props m
                                  let helperProt :=
                                    helperReads.filter fun n =>
                                      match Lower.lastUsesLookup lastUses n with
                                      | some lu => lu > idx && (smHidden.depth? n).isSome
                                      | none    => false
                                  let bodyOuterProtected :=
                                    if helperProt.isEmpty then outerProtected
                                    else outerProtected ++ helperProt
                                  let innerLocalBindings := m.body.map (·.name)
                                  let bodyLastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                                  let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                                  let bodyRawSlots := rawSlots ++ Lower.collectRawSlots m.body
                                  let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                                  let calleeParamNames := m.params.map (·.name)
                                  cases hBody : checkBindingsCF progMethods props calleeParamNames budget' 0
                                          bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts
                                          bodyRawSlots insideBranch bodyArrayElems smHidden tagsArgs ΓCallee ΓCallee m.body
                                          true none false with
                                  | none =>
                                      simp only [pushedSm, smArgs, hideRes, smHidden, smOuterHidden, tagsArgs,
                                        helperReads, helperProt, bodyOuterProtected, innerLocalBindings, bodyLastUses, bodyConstInts,
                                        bodyRawSlots, bodyArrayElems, calleeParamNames, hBody] at hChk; cases hChk
                                  | some stCallee =>
                                      simp only [pushedSm, smArgs, hideRes, smHidden, smOuterHidden, tagsArgs,
                                        helperReads, helperProt, bodyOuterProtected, innerLocalBindings, bodyLastUses, bodyConstInts,
                                        bodyRawSlots, bodyArrayElems, calleeParamNames, hBody] at hChk
                                      cases hDep : opsDepthSafe (Lower.lowerBindingsP progMethods props budget' 0
                                          bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts smHidden m.body
                                          bodyRawSlots insideBranch bodyArrayElems [] true none false).1 pushedSm.length with
                                      | none =>
                                          simp only [pushedSm, smArgs, hideRes, smHidden,
                                            helperReads, helperProt, bodyOuterProtected, innerLocalBindings, bodyLastUses, bodyConstInts,
                                            bodyRawSlots, bodyArrayElems] at hDep
                                          simp only [hDep] at hChk; cases hChk
                                      | some h' =>
                                          simp only [pushedSm, smArgs, hideRes, smHidden,
                                            helperReads, helperProt, bodyOuterProtected, innerLocalBindings, bodyLastUses, bodyConstInts,
                                            bodyRawSlots, bodyArrayElems] at hDep
                                          simp only [hDep] at hChk
                                          by_cases hDrop : (stCallee.sm.drop h' == smOuterHidden) = true
                                          · have hDrop' := hDrop
                                            simp only [smOuterHidden, smHidden, hideRes, smArgs, pushedSm] at hDrop'
                                            simp only [hDrop', ↓reduceIte] at hChk
                                            have hDropOuterHidden : stCallee.sm.drop h' = smOuterHidden := beq_iff_eq.mp hDrop
                                            have hParamFst : ΓCallee.map Prod.fst = m.params.map (·.name) :=
                                              initialParamTypes?_map_fst m.params ΓCallee hΓC
                                            have hPlaceholderFst : ΓCalleePlaceholder.map Prod.fst = (m.params.map (·.name)).map (· ++ "#@arg") := by
                                              rw [← hParamFst]; simp only [ΓCalleePlaceholder, List.map_map]; rfl
                                            have hPlaceholderSnd : ΓCalleePlaceholder.map Prod.snd = ΓCallee.map Prod.snd := by
                                              simp [ΓCalleePlaceholder]
                                            -- 1. Execute optional object-ref drop
                                            have ⟨stkPostObj, hRunObj, hAltObj, hPrObj, hOutObj, hPreObj, hInvPostObj⟩ :
                                                ∃ stkP,
                                                  runOps (match sm.depth? obj with
                                                    | some _ => (Lower.bringToTop sm obj true).1 ++ [.drop]
                                                    | none => []) stk = .ok stkP ∧
                                                  stkP.altstack = stk.altstack ∧ stkP.props = stk.props ∧
                                                  stkP.outputs = stk.outputs ∧ stkP.preimage = stk.preimage ∧
                                                  StackInvLive smPostObj tagsPostObj anf stkP := by
                                              cases hObj : sm.depth? obj with
                                              | none =>
                                                  exact ⟨stk, Stack.Eval.runOps_nil stk, rfl, rfl, rfl, rfl, by simpa [smPostObj, tagsPostObj, pPostObj, hObj] using hInv⟩
                                              | some dObj =>
                                                  have ⟨hR, hI⟩ := runOps_dropAtDepth hInv hObj
                                                  exact ⟨{ stk with stack := stk.stack.eraseIdx dObj }, hR, rfl, rfl, rfl, rfl, by simpa [smPostObj, tagsPostObj, pPostObj, hObj] using hI⟩
                                            -- 2. Execute argument loading (under placeholder param names)
                                            obtain ⟨boundParamsPh, outerValsOut, hBindArgsPh, hBPFstPh, hBPMatchPh, hPushPhEq, hRunArgsPh, hInvOuter⟩ :=
                                              sim_methodCallArgs idx lastUses outerProtected args Γ anf hT
                                                args ΓCalleePlaceholder [] smPostObj tagsPostObj [] stkPostObj.stack stkPostObj
                                                pushedPlaceholder smOuter tagsOuter rfl rfl (by cases stkPostObj; exact hInvPostObj) hArgs
                                            rw [hPlaceholderFst] at hBindArgsPh hBPFstPh hRunArgsPh
                                            rw [hPlaceholderSnd] at hBPMatchPh
                                            have hArgsLenPh : args.length = ((m.params.map (·.name)).map (· ++ "#@arg")).length := by
                                              have h1 := checkMethodCallArgs_length idx lastUses outerProtected args Γ args ΓCalleePlaceholder [] smPostObj tagsPostObj pushedPlaceholder smOuter tagsOuter hArgs
                                              have h2 := congrArg List.length hParamFst
                                              simp [ΓCalleePlaceholder] at h1 h2 ⊢; omega
                                            obtain ⟨boundParams, hBindArgs, hBPFst, hBPSnd⟩ :=
                                              bindCallArgs_rename anf args ((m.params.map (·.name)).map (· ++ "#@arg")) (m.params.map (·.name)) boundParamsPh hArgsLenPh (by simp) hBindArgsPh
                                            have hBPMatch : StackMatchesTypes (boundParams.map Prod.snd) (ΓCallee.map Prod.snd) := by
                                              rw [hBPSnd]; exact hBPMatchPh
                                            have hArgsLenEq : args.length = pushedSm.length := by
                                              have h1 := congrArg List.length hBPFst
                                              have h2 := congrArg List.length hParamFst
                                              have h3 := bindCallArgs_length anf args (m.params.map (·.name)) boundParams (by simp at hArgsLenPh ⊢; exact hArgsLenPh) hBindArgs
                                              simp [pushedSm] at h1 h2 ⊢; omega
                                            have hPushedPhLen : pushedPlaceholder.length = pushedSm.length := by
                                              have h1 : pushedPlaceholder = (ΓCalleePlaceholder.map (fun q => some q.1)).reverse := by simpa using hPushPhEq
                                              rw [h1]; simp [pushedSm, ΓCalleePlaceholder]
                                            have hSmArgsPhEq :
                                                (Lower.loadAndBindArgsLive idx lastUses outerProtected args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
                                                pushedPlaceholder ++ smOuter := by
                                              rw [← hPlaceholderFst]
                                              exact (loadAndBindArgsLive_sm_eq idx lastUses outerProtected args Γ args ΓCalleePlaceholder [] smPostObj tagsPostObj pushedPlaceholder smOuter tagsOuter hArgs).1
                                            have hTakeAll : (m.params.map (·.name)).take args.length = ΓCallee.map Prod.fst := by
                                              rw [← hParamFst, List.take_of_length_le (by simp [pushedSm] at hArgsLenEq ⊢; omega)]
                                            have hSmArgsEq :
                                                Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse
                                                  (Lower.loadAndBindArgsLive idx lastUses outerProtected args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
                                                smArgs := by
                                              rw [hSmArgsPhEq, hTakeAll, renameTopPrefix_append _ pushedPlaceholder smOuter (by simp [pushedSm] at hPushedPhLen ⊢; omega)]
                                              simp [smArgs, pushedSm, List.map_reverse]
                                            have ⟨hHideEq, hOuterHiddenLen⟩ : smHidden = pushedSm ++ smOuterHidden ∧ smOuterHidden.length = smOuter.length := by
                                              have hSp := hideCallerSlots_split progMethods props m pushedSm smOuter
                                              simpa [hideRes, smHidden, smOuterHidden, smArgs, hArgsLenEq] using hSp
                                            let stkArgs : StackState := { stkPostObj with stack := (boundParams.map Prod.snd).reverse ++ outerValsOut }
                                            let calleeState : ANF.Eval.State := { params := boundParams, props := anf.props, txCtx := anf.txCtx }
                                            have ⟨hInvCallee0, hTCallee0, hPCallee0, hPropsCallee0, hParamsCallee0⟩ :=
                                              callee_entry_invs props anf m.params ΓCallee boundParams smOuterHidden outerValsOut stkArgs
                                                hΓC hDist hBPFst hBPMatch (by rw [hOuterHiddenLen]; exact hInvOuter.lenEq) rfl hProps hInvOuter.txCtxEq
                                            have hInvCallee0' : StackInvLive smHidden tagsArgs calleeState stkArgs := by
                                              simpa [hHideEq, pushedSm, tagsArgs] using hInvCallee0
                                            -- 3. Run recursive simulation on callee body with `budget' < budget' + 1`
                                            have ⟨hBodySm, hOutCallee⟩ :=
                                              sim_bindingsCF progMethods props calleeParamNames budget' 0
                                                bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts
                                                bodyRawSlots insideBranch bodyArrayElems smHidden tagsArgs ΓCallee ΓCallee
                                                m.body stCallee calleeState stkArgs true none false
                                                hInvCallee0' hTCallee0 hPCallee0 hPropsCallee0 hParamsCallee0 hBody
                                            have hNoGssBody := bindingsHaveGetStateScript_eq_false_of_checkCF progMethods props calleeParamNames budget' 0
                                              bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts
                                              bodyRawSlots insideBranch bodyArrayElems smHidden tagsArgs ΓCallee ΓCallee true none false m.body stCallee hBody
                                            let objDropOps := match sm.depth? obj with
                                              | some _ => (Lower.bringToTop sm obj true).1 ++ [StackOp.drop]
                                              | none => []
                                            have hObjPair :
                                                (match sm.depth? obj with
                                                 | some _ => let (toTop, sm1) := Lower.bringToTop sm obj true; (toTop ++ [StackOp.drop], sm1.popN 1)
                                                 | none => ([], sm)) = (objDropOps, smPostObj) := by
                                              cases hObj : sm.depth? obj <;> simp [objDropOps, smPostObj, pPostObj, hObj]
                                            let bodyRes := Lower.lowerBindingsP progMethods props budget' 0
                                              bodyLastUses bodyOuterProtected innerLocalBindings bodyConstInts
                                              smHidden m.body bodyRawSlots insideBranch bodyArrayElems [] true none false
                                            have hBodyPair : bodyRes = (bodyRes.1, stCallee.sm) := Prod.ext rfl hBodySm
                                            let resultOnTop : Bool :=
                                              match stCallee.sm with
                                              | some topName :: _ => topName == lastName
                                              | _ => false
                                            have hRTopDef : helperResultOnTop m.body.reverse stCallee.sm = resultOnTop := by
                                              unfold helperResultOnTop
                                              rw [hRev]; dsimp only [resultOnTop]
                                              cases stCallee.sm with | nil => rfl | cons s _ => cases s <;> rfl
                                            rw [lowerValueP_methodCall_some_eq progMethods props budget' idx lastUses outerProtected localBindings
                                              constInts sm bn obj method args rawSlots insideBranch arrayElems inInlinedHelper declaredArm m
                                              hLk hPriv hNoSurplus hNoGssBody objDropOps smPostObj smArgs smHidden hiddenNames hideSuffix
                                              bodyOuterProtected bodyRes.1 stCallee.sm resultOnTop hObjPair hSmArgsEq rfl rfl hBodyPair hRTopDef]
                                            have hEvalMC :
                                                ANF.Eval.evalValuePFuel (budget' + 1) progMethods anf (.methodCall obj method args) =
                                                (match ANF.Eval.evalBindingsPFuel budget' progMethods calleeState m.body with
                                                 | .error e => .error e
                                                 | .ok calleeOut =>
                                                     match m.body.getLast? with
                                                     | some b =>
                                                         match calleeOut.lookupBinding b.name with
                                                         | some v => .ok (v, anf)
                                                         | none => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
                                                     | none => .error (.unsupported s!"method_call: empty callee body {method}")) := by
                                              unfold ANF.Eval.evalValuePFuel
                                              have hLkA : ANF.Eval.lookupMethod progMethods method = some m := hLk
                                              rw [hLkA]; dsimp only
                                              rw [hBindArgs]; dsimp only [Bind.bind, Except.bind]
                                              cases ANF.Eval.evalBindingsPFuel budget' progMethods calleeState m.body with
                                              | error _ => rfl
                                              | ok out =>
                                                  cases m.body.getLast? with
                                                  | none => rfl
                                                  | some b => cases out.lookupBinding b.name <;> rfl
                                            have hRunPref :
                                                runOps (objDropOps ++
                                                  (Lower.loadAndBindArgsLive idx lastUses outerProtected args
                                                    smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).1) stk = .ok stkArgs := by
                                              rw [Stack.Eval.runOps_append, hRunObj]; dsimp only
                                              simp only [List.nil_append] at hRunArgsPh
                                              rw [hRunArgsPh]; congr 2; simp [hBPSnd]
                                            have hGetLast : m.body.getLast? = some ⟨lastName, lastV, lastLoc⟩ := by
                                              have h1 : m.body.reverse.head? = some ⟨lastName, lastV, lastLoc⟩ := by rw [hRev]; rfl
                                              rw [← List.head?_reverse]; exact h1
                                            let ΓOut :=
                                              match lookupType stCallee.Γ lastName with
                                              | some retTy => (bn, retTy) :: Γ
                                              | none => Γ.filter (fun p => p.1 != bn)
                                            have hTypedOut : ∀ calleeOut resVal,
                                                TypedEnv stCallee.Γ calleeOut →
                                                calleeOut.resolveRef lastName = some resVal →
                                                TypedEnv ΓOut (anf.addBinding bn resVal) := by
                                              intro calleeOut resVal hTC hResL
                                              dsimp only [ΓOut]
                                              cases hRet : lookupType stCallee.Γ lastName with
                                              | none => exact typedEnv_addBinding_filter hT bn resVal
                                              | some retTy =>
                                                  obtain ⟨resVal', hResL', hMatchRet⟩ := hTC lastName retTy hRet
                                                  rw [hResL] at hResL'; simp only [Option.some.injEq] at hResL'; subst hResL'
                                                  exact typedEnv_addBinding hT bn resVal retTy hMatchRet
                                            let smRes := Lower.renameHelperResidue m.name hiddenNames resultOnTop stCallee.sm
                                            let smBound : StackMap :=
                                              if resultOnTop then
                                                match smRes with
                                                | _ :: rest => some bn :: rest
                                                | [] => []
                                              else smRes
                                            let smFinal : StackMap := Lower.unhideCallerSlots hideSuffix smBound
                                            have hSmBoundLen : smBound.length = stCallee.sm.length := by
                                              dsimp only [smBound, smRes]
                                              have hLenR := length_renameHelperResidue m.name hiddenNames resultOnTop stCallee.sm
                                              split
                                              · cases hR : Lower.renameHelperResidue m.name hiddenNames resultOnTop stCallee.sm with
                                                | nil => rw [hR] at hLenR; simpa using hLenR
                                                | cons _ _ => rw [hR] at hLenR; simpa using hLenR
                                              · exact hLenR
                                            have hSmFinalLen : smFinal.length = stCallee.sm.length := by
                                              rw [length_unhideCallerSlots, hSmBoundLen]
                                            by_cases hDropFin : (smFinal.drop h' == smOuter) = true
                                            · have hDropFinalOuter : smFinal.drop h' = smOuter := beq_iff_eq.mp hDropFin
                                              have hDropFin' := hDropFin
                                              simp only [smFinal, smBound, smRes, resultOnTop, hideSuffix, hiddenNames, hideRes, smArgs, pushedSm] at hDropFin'
                                              simp only [hDropFin', ↓reduceIte] at hChk
                                              have hBodyRunRewrite :
                                                  runOps (objDropOps ++
                                                    (Lower.loadAndBindArgsLive idx lastUses outerProtected args
                                                      smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).1 ++
                                                    bodyRes.1) stk =
                                                  runOps bodyRes.1 stkArgs := by
                                                rw [Stack.Eval.runOps_append, hRunPref]
                                              have hBPTopLen : (boundParams.map Prod.snd).reverse.length = pushedSm.length := by
                                                have h1 := congrArg List.length hBPFst
                                                have h2 := congrArg List.length hParamFst
                                                simp [pushedSm] at h1 h2 ⊢; omega
                                              by_cases hRTop : resultOnTop = true
                                              · have hRTop' := hRTop; dsimp only [resultOnTop] at hRTop'
                                                simp only [hRTop', ↓reduceIte] at hChk
                                                by_cases hG : (decide (h' ≥ 1) && (stCallee.tags[0]? == some .ref) && !(bn.endsWith hideSuffix)) = true
                                                · have hG' := hG; dsimp only [hideSuffix, hideRes, smArgs, pushedSm] at hG'
                                                  simp only [hG', ↓reduceIte, Option.some.injEq] at hChk
                                                  have hSmFinalEqSt : Lower.unhideCallerSlots hideSuffix
                                                      (match Lower.renameHelperResidue m.name hiddenNames true stCallee.sm with
                                                       | _ :: rest => some bn :: rest | [] => []) = smFinal := by
                                                    simp [smFinal, smBound, smRes, hRTop]
                                                  have hSmFinalEqSt' := hSmFinalEqSt
                                                  dsimp only [hideSuffix, hiddenNames, hideRes, smArgs, pushedSm] at hSmFinalEqSt'
                                                  rw [hSmFinalEqSt'] at hChk
                                                  subst hChk
                                                  have hG1 : decide (h' ≥ 1) = true ∧ (stCallee.tags[0]? == some .ref) = true := by
                                                    have hA := (Bool.and_eq_true _ _).mp hG
                                                    exact (Bool.and_eq_true _ _).mp hA.1
                                                  have hHGe1 : h' ≥ 1 := of_decide_eq_true hG1.1
                                                  have hTag0 : stCallee.tags[0]? = some .ref := beq_iff_eq.mp hG1.2
                                                  have hNotEnd : bn.endsWith hideSuffix = false := by
                                                    have hA := (Bool.and_eq_true _ _).mp hG
                                                    simpa using hA.2
                                                  cases hSmC : stCallee.sm with
                                                  | nil => simp [resultOnTop, hSmC] at hRTop
                                                  | cons topOpt smAfterRest =>
                                                      cases topOpt with
                                                      | none => simp [resultOnTop, hSmC] at hRTop
                                                      | some topName =>
                                                          have hTopEq : topName = lastName := by
                                                            simp [resultOnTop, hSmC] at hRTop; exact hRTop
                                                          have hSmFinal0 : smFinal[0]? = some (some bn) := by
                                                            have hLenRes : smRes.length = stCallee.sm.length :=
                                                              length_renameHelperResidue m.name hiddenNames resultOnTop stCallee.sm
                                                            cases hSR : smRes with
                                                            | nil => rw [hSR, hSmC] at hLenRes; simp at hLenRes
                                                            | cons _ sRest =>
                                                                simp [smFinal, smBound, hRTop, hSR, Lower.unhideCallerSlots, hNotEnd]
                                                          refine ⟨by dsimp only [smFinal, smBound, smRes]; rw [hSmC], rfl, ?_⟩
                                                          rcases hOutCallee with ⟨calleeOut, stkAfter, hAnfC, hStkC, hInvC, hTC, _, _, _, hAltC, hPrC, hOutC, hPreC⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                                          · obtain ⟨resVal, hLkBind, hResLast⟩ :=
                                                              ANF.Eval.evalBindingsPFuel_getLast?_binding budget' progMethods m.body calleeState calleeOut ⟨lastName, lastV, lastLoc⟩ hAnfC hGetLast
                                                            change calleeOut.resolveRef lastName = some resVal at hResLast
                                                            obtain ⟨top', hTopLen, hStkAfterEq⟩ :=
                                                              runOps_frame_of_opsDepthSafe _ pushedSm.length h'
                                                                (boundParams.map Prod.snd).reverse outerValsOut stkArgs stkAfter
                                                                hDep hBPTopLen rfl hStkC
                                                            cases hTop' : top' with
                                                            | nil => simp [hTop'] at hTopLen; omega
                                                            | cons v0 topRest =>
                                                                have hV0Eq : v0 = resVal := by
                                                                  have hSlot0 := hInvC.slotEq 0 topName (by rw [hSmC]; rfl)
                                                                  rw [hTag0] at hSlot0
                                                                  dsimp only at hSlot0
                                                                  rw [hStkAfterEq, hTop', List.cons_append, List.getElem?_cons_zero, hTopEq, hResLast, Option.some.injEq] at hSlot0
                                                                  exact hSlot0
                                                                subst v0
                                                                left
                                                                refine ⟨anf.addBinding bn resVal, stkAfter, ?_, ?_, ?_,
                                                                  hTypedOut calleeOut resVal hTC hResLast,
                                                                  typedParams_addBinding hP bn resVal,
                                                                  propsMatch_addBinding hProps bn resVal,
                                                                  paramsBound_addBinding hParams bn resVal hNotParam,
                                                                  by rw [hAltC, hAltObj], by rw [hPrC, hPrObj],
                                                                  by rw [hOutC, hOutObj], by rw [hPreC, hPreObj]⟩
                                                                · rw [hEvalMC, hAnfC, hGetLast]; dsimp only; rw [hLkBind]; rfl
                                                                · rw [hBodyRunRewrite]; exact hStkC
                                                                · have hSmAfterLen : smFinal.length = h' + smOuter.length := by
                                                                    have hL1 := hInvC.lenEq
                                                                    rw [hStkAfterEq, List.length_append, hTopLen, hInvOuter.lenEq] at hL1
                                                                    rw [hSmFinalLen]; exact hL1.symm
                                                                  have hMaskLen : (maskRef smOuter tagsOuter bn).length = smOuter.length :=
                                                                    (stackInvLive_addBinding_only hInvOuter bn resVal).tagsLenEq
                                                                  refine ⟨by rw [hStkAfterEq, List.length_append, hTopLen, hInvOuter.lenEq, hSmAfterLen],
                                                                          by rw [hSmAfterLen]; simp [hMaskLen]; omega, ?_, by rw [hPreC]; exact hInvOuter.txCtxEq⟩
                                                                  intro i nm hi
                                                                  cases i with
                                                                  | zero =>
                                                                      rw [hSmFinal0, Option.some.injEq, Option.some.injEq] at hi; subst hi
                                                                      rw [hStkAfterEq, hTop', List.cons_append]
                                                                      simp [ANF.Eval.State.addBinding, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding]
                                                                  | succ j =>
                                                                      simp only [List.cons_append, List.getElem?_cons_succ]
                                                                      by_cases hLt : j < h' - 1
                                                                      · have hLtR : j < (List.replicate (h' - 1) SlotTag.dead).length := by simp; omega
                                                                        rw [List.getElem?_append_left hLtR, List.getElem?_replicate]
                                                                        simp [hLt]
                                                                      · have hGeR : (List.replicate (h' - 1) SlotTag.dead).length ≤ j := by simp; omega
                                                                        rw [List.getElem?_append_right hGeR, List.length_replicate]
                                                                        have hIdxSm : smOuter[j - (h' - 1)]? = some (some nm) := by
                                                                          rw [← hDropFinalOuter, List.getElem?_drop]
                                                                          have hEqIdx : h' + (j - (h' - 1)) = j + 1 := by omega
                                                                          rw [hEqIdx]; exact hi
                                                                        have hStkJ : stkAfter.stack[j + 1]? = outerValsOut[j - (h' - 1)]? := by
                                                                          rw [hStkAfterEq, List.getElem?_append_right (by omega), hTopLen]
                                                                          have hEqIdx : j + 1 - h' = j - (h' - 1) := by omega
                                                                          rw [hEqIdx]
                                                                        rw [hStkJ]
                                                                        have hInvM := stackInvLive_addBinding_only hInvOuter bn resVal
                                                                        exact hInvM.slotEq (j - (h' - 1)) nm hIdxSm
                                                          · right
                                                            refine ⟨e1, e2, ?_, ?_⟩
                                                            · rw [hEvalMC, hAnfErr]; rfl
                                                            · rw [hBodyRunRewrite]; exact hStkErr
                                                · have hGF : (decide (h' ≥ 1) && (stCallee.tags[0]? == some .ref) && !(bn.endsWith hideSuffix)) = false := Bool.eq_false_iff.mpr hG
                                                  dsimp only [hideSuffix, hideRes, smArgs, pushedSm] at hGF
                                                  simp only [hGF, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
                                              · have hRTopF0 : resultOnTop = false := Bool.eq_false_iff.mpr hRTop
                                                have hRTopF := hRTopF0
                                                dsimp only [resultOnTop] at hRTopF
                                                simp only [hRTopF, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk
                                                have hSmFinalEqSt : Lower.unhideCallerSlots hideSuffix
                                                    (Lower.renameHelperResidue m.name hiddenNames false stCallee.sm) = smFinal := by
                                                  simp [smFinal, smBound, smRes, hRTopF0]
                                                have hSmFinalEqSt' := hSmFinalEqSt
                                                dsimp only [hideSuffix, hiddenNames, hideRes, smArgs, pushedSm] at hSmFinalEqSt'
                                                rw [hSmFinalEqSt'] at hChk
                                                subst hChk
                                                refine ⟨rfl, rfl, ?_⟩
                                                rcases hOutCallee with ⟨calleeOut, stkAfter, hAnfC, hStkC, hInvC, hTC, _, _, _, hAltC, hPrC, hOutC, hPreC⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                                · obtain ⟨resVal, hLkBind, hResLast⟩ :=
                                                    ANF.Eval.evalBindingsPFuel_getLast?_binding budget' progMethods m.body calleeState calleeOut ⟨lastName, lastV, lastLoc⟩ hAnfC hGetLast
                                                  obtain ⟨top', hTopLen, hStkAfterEq⟩ :=
                                                    runOps_frame_of_opsDepthSafe _ pushedSm.length h'
                                                      (boundParams.map Prod.snd).reverse outerValsOut stkArgs stkAfter
                                                      hDep hBPTopLen rfl hStkC
                                                  left
                                                  refine ⟨anf.addBinding bn resVal, stkAfter, ?_, ?_, ?_,
                                                    hTypedOut calleeOut resVal hTC hResLast,
                                                    typedParams_addBinding hP bn resVal,
                                                    propsMatch_addBinding hProps bn resVal,
                                                    paramsBound_addBinding hParams bn resVal hNotParam,
                                                    by rw [hAltC, hAltObj], by rw [hPrC, hPrObj],
                                                    by rw [hOutC, hOutObj], by rw [hPreC, hPreObj]⟩
                                                  · rw [hEvalMC, hAnfC, hGetLast]; dsimp only; rw [hLkBind]; rfl
                                                  · rw [hBodyRunRewrite]; exact hStkC
                                                  · have hSmAfterLen : smFinal.length = h' + smOuter.length := by
                                                      have hL1 := hInvC.lenEq
                                                      rw [hStkAfterEq, List.length_append, hTopLen, hInvOuter.lenEq] at hL1
                                                      rw [hSmFinalLen]; exact hL1.symm
                                                    have hMaskLen : (maskRef smOuter tagsOuter bn).length = smOuter.length :=
                                                      (stackInvLive_addBinding_only hInvOuter bn resVal).tagsLenEq
                                                    refine ⟨by rw [hStkAfterEq, List.length_append, hTopLen, hInvOuter.lenEq, hSmAfterLen],
                                                            by rw [hSmAfterLen]; simp [hMaskLen], ?_, by rw [hPreC]; exact hInvOuter.txCtxEq⟩
                                                    intro i nm hi
                                                    by_cases hLt : i < h'
                                                    · have hLtR : i < (List.replicate h' SlotTag.dead).length := by simp; omega
                                                      rw [List.getElem?_append_left hLtR, List.getElem?_replicate]
                                                      simp [hLt]
                                                    · have hGeR : (List.replicate h' SlotTag.dead).length ≤ i := by simp; omega
                                                      rw [List.getElem?_append_right hGeR, List.length_replicate]
                                                      have hIdxSm : smOuter[i - h']? = some (some nm) := by
                                                        rw [← hDropFinalOuter, List.getElem?_drop]
                                                        have hEqIdx : h' + (i - h') = i := by omega
                                                        rw [hEqIdx]; exact hi
                                                      have hStkI : stkAfter.stack[i]? = outerValsOut[i - h']? := by
                                                        rw [hStkAfterEq, List.getElem?_append_right (by omega), hTopLen]
                                                      rw [hStkI]
                                                      have hInvM := stackInvLive_addBinding_only hInvOuter bn resVal
                                                      exact hInvM.slotEq (i - h') nm hIdxSm
                                                · right
                                                  refine ⟨e1, e2, ?_, ?_⟩
                                                  · rw [hEvalMC, hAnfErr]; rfl
                                                  · rw [hBodyRunRewrite]; exact hStkErr
                                            · have hDropFin' := hDropFin
                                              simp only [smFinal, smBound, smRes, resultOnTop, hideSuffix, hiddenNames, hideRes, smArgs, pushedSm] at hDropFin'
                                              simp only [hDropFin', Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
                                          · have hDrop' := hDrop
                                            simp only [smOuterHidden, smHidden, hideRes, smArgs, pushedSm] at hDrop'
                                            simp only [hDrop', Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
      | updateProp _ _ | getStateScript
      | checkPreimage _ _ _ | deserializeState _ | addOutput _ _ _ | addRawOutput _ _
      | addDataOutput _ _ | arrayLiteral _ | rawScript _ _ _ =>
          simp at hChk
termination_by (budget, sizeOf v, 0)

theorem sim_loopItersCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat)
    (naturalLU nonFinalLU : List (String × Nat))
    (loopLocal : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (body : List ANFBinding) (iterVar : String) (count : Nat)
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (n : Nat) (start step cur : Int)
    (stOut : CFAbstract) (anf : ANF.Eval.State) (stk : StackState)
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hNotIter : !(paramNames.contains iterVar) = true)
    (hn : n ≤ count)
    (hCur : cur = start + Int.ofNat (count - n) * step)
    (hInv : StackInvLive sm tags anf stk)
    (hT : TypedEnv Γ anf)
    (hP : TypedParams ΓP anf)
    (hProps : PropsMatch props anf)
    (hParams : ParamsBound paramNames anf)
    (hChk : checkLoopItersCF progMethods props paramNames budget naturalLU nonFinalLU
              loopLocal constInts rawSlots insideBranch arrayElems
              body iterVar count sm tags Γ ΓP n start step inInlinedHelper declaredArm = some stOut) :
    let res := Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU
                 loopLocal constInts body iterVar count sm n rawSlots insideBranch
                 arrayElems start step [] inInlinedHelper declaredArm
    res.2 = stOut.sm ∧
    SimOutcomeCF props paramNames stOut stk
      (ANF.Eval.runLoopPFuel budget progMethods n body iterVar anf cur step)
      (runOps res.1 stk) := by
  cases n with
  | zero =>
      unfold checkLoopItersCF at hChk
      simp only [Option.some.injEq] at hChk; subst hChk
      rw [Lower.lowerLoopItersP.eq_1, ANF.Eval.runLoopPFuel.eq_1]
      exact ⟨rfl, Or.inl ⟨anf, stk, rfl, Stack.Eval.runOps_nil stk, hInv, hT, hP, hProps, hParams,
        rfl, rfl, rfl, rfl⟩⟩
  | succ remaining =>
      unfold checkLoopItersCF at hChk
      let lu := if remaining == 0 then naturalLU else nonFinalLU
      let shadowed := sm.countName iterVar
      let smInner := sm.push iterVar
      let tagsInner := .param :: maskParam sm tags iterVar
      let ΓInner := Γ.filter (fun p => p.1 != iterVar)
      let ΓPInner := (iterVar, .tInt) :: ΓP
      cases hBody : checkBindingsCF progMethods props paramNames budget 0 lu [] loopLocal
              constInts rawSlots insideBranch arrayElems smInner tagsInner ΓInner ΓPInner body
              inInlinedHelper declaredArm true with
      | none => simp only [lu, smInner, tagsInner, ΓInner, ΓPInner, hBody] at hChk; cases hChk
      | some stBody =>
          simp only [lu, smInner, tagsInner, ΓInner, ΓPInner, hBody] at hChk
          let ownSlotLeft : Bool :=
            if inInlinedHelper then decide (stBody.sm.countName iterVar > shadowed)
            else (stBody.sm.depth? iterVar).isSome
          let cl := Lower.iterVarCleanup stBody.sm iterVar inInlinedHelper shadowed
          let tagsIter :=
            if ownSlotLeft then
              match stBody.sm.depth? iterVar with
              | some d => stBody.tags.eraseIdx d
              | none   => stBody.tags
            else stBody.tags
          have hClSm : (if ownSlotLeft then
                          match stBody.sm.depth? iterVar with
                          | some d => (stBody.sm.removeAtDepth d, stBody.tags.eraseIdx d)
                          | none   => (stBody.sm, stBody.tags)
                        else (stBody.sm, stBody.tags)) = (cl.2, tagsIter) := by
            unfold cl tagsIter Lower.iterVarCleanup
            by_cases hOwn : ownSlotLeft = true
            · dsimp only [ownSlotLeft] at hOwn ⊢
              simp only [hOwn, ↓reduceIte]
              cases stBody.sm.depth? iterVar <;> rfl
            · have hOwnF : ownSlotLeft = false := Bool.eq_false_iff.mpr hOwn
              dsimp only [ownSlotLeft] at hOwnF ⊢
              simp only [hOwnF, Bool.false_eq_true, ↓reduceIte]
          rw [hClSm] at hChk
          dsimp only at hChk
          let iVal : Int :=
            if start == 0 && step == 1 then Int.ofNat (count - (remaining + 1))
            else start + Int.ofNat (count - (remaining + 1)) * step
          have hIValEq : iVal = cur := by
            dsimp only [iVal]
            rw [hCur]
            by_cases hDef : (start == 0 && step == 1) = true
            · simp only [hDef, ↓reduceIte]
              rw [Bool.and_eq_true, beq_iff_eq, beq_iff_eq] at hDef
              obtain ⟨rfl, rfl⟩ := hDef
              omega
            · simp [hDef]
          let withIter : ANF.Eval.State := anf.enterLoopIter iterVar cur
          have hInvInner : StackInvLive smInner tagsInner withIter (stk.push (.vBigint iVal)) := by
            rw [hIValEq]
            exact stackInvLive_withIter hInv iterVar cur
          have hTInner : TypedEnv ΓInner withIter := typedEnv_withIter hT iterVar cur
          have hPInner : TypedParams ΓPInner withIter := typedParams_withIter hP iterVar cur
          have hPropsInner : PropsMatch props withIter := hProps
          have hParamsInner : ParamsBound paramNames withIter := paramsBound_withIter hParams iterVar cur hNotIter
          have hSimBody := sim_bindingsCF progMethods props paramNames budget 0 lu [] loopLocal
            constInts rawSlots insideBranch arrayElems smInner tagsInner ΓInner ΓPInner body
            stBody withIter (stk.push (.vBigint iVal)) inInlinedHelper declaredArm true
            hInvInner hTInner hPInner hPropsInner hParamsInner hBody
          obtain ⟨hSmBodyEq, hOutBody⟩ := hSimBody
          rw [Lower.lowerLoopItersP.eq_2, ANF.Eval.runLoopPFuel.eq_2]
          dsimp only [Bind.bind, Except.bind]
          have hBodyLowerEq :
              (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 = stBody.sm := hSmBodyEq
          have hClEq :
              Lower.iterVarCleanup
                (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                  smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed = cl := by
            rw [hBodyLowerEq]
          have hPushRun : runOps [StackOp.push (.bigint iVal)] stk = .ok (stk.push (.vBigint iVal)) := by
            simp [runOps, stepNonIf]
          have hNextCur : cur + step = start + Int.ofNat (count - remaining) * step := by
            rw [hCur]
            have hNat : count - remaining = (count - (remaining + 1)) + 1 := by omega
            rw [hNat]
            have hCast : Int.ofNat ((count - (remaining + 1)) + 1) =
                Int.ofNat (count - (remaining + 1)) + 1 := rfl
            rw [hCast, Int.add_mul, Int.one_mul]
            omega
          rcases hOutBody with ⟨anfB, stkB, hAnfB, hStkB, hInvB, hTB, hPB, hPrB, hParB, hAltB, hPropsB, hOutB, hPreB⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
          · obtain ⟨stkIter, hRunCl, hAltCl, hPropsCl, hOutCl, hPreCl, hInvCl⟩ :=
              iterVarCleanup_sim stBody.sm stBody.tags iterVar inInlinedHelper shadowed anfB stkB hInvB
            let stripped : ANF.Eval.State := anfB.exitLoopIter iterVar
            have hSimRest := sim_loopItersCF progMethods props paramNames budget naturalLU nonFinalLU
              loopLocal constInts rawSlots insideBranch arrayElems
              body iterVar count cl.2 (maskParam cl.2 tagsIter iterVar)
              (stBody.Γ.filter (fun p => p.1 != iterVar))
              (stBody.ΓP.filter (fun p => p.1 != iterVar))
              remaining start step (cur + step) stOut stripped stkIter
              inInlinedHelper declaredArm
              hNotIter (by omega) hNextCur
              (stackInvLive_stripIter hInvCl iterVar)
              (typedEnv_stripIter hTB iterVar)
              (typedParams_stripIter hPB iterVar)
              hPrB (paramsBound_stripIter hParB iterVar hNotIter) hChk
            obtain ⟨hSmRestEq, hOutRest⟩ := hSimRest
            have hClSmEq :
                (Lower.iterVarCleanup
                  (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                    smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).2 = cl.2 := by
              rw [hClEq]
            refine ⟨by change (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
                        constInts body iterVar count
                        (Lower.iterVarCleanup
                          (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                            smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).2
                        remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).2 = stOut.sm
                       rw [hClSmEq]; exact hSmRestEq, ?_⟩
            have hRunPref :
                runOps ([StackOp.push (.bigint iVal)] ++
                  (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                    smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).1 ++ cl.1) stk = .ok stkIter := by
              rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hPushRun]
              dsimp only
              rw [hStkB]
              exact hRunCl
            have hRunAll :
                runOps ([StackOp.push (.bigint iVal)] ++
                  (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                    smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).1 ++ cl.1 ++
                  (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
                    constInts body iterVar count cl.2 remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).1) stk =
                runOps (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
                  constInts body iterVar count cl.2 remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).1 stkIter := by
              rw [Stack.Eval.runOps_append, hRunPref]
            have hOpsEq :
                ([StackOp.push (.bigint iVal)] ++
                  (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                    smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).1 ++
                  (Lower.iterVarCleanup
                    (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                      smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).1 ++
                  (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
                    constInts body iterVar count
                    (Lower.iterVarCleanup
                      (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                        smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).2
                    remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).1) =
                ([StackOp.push (.bigint iVal)] ++
                  (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                    smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).1 ++ cl.1 ++
                  (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
                    constInts body iterVar count cl.2 remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).1) := by
              rw [hClEq]
            have hAnfStep :
                (match ANF.Eval.evalBindingsPFuel budget progMethods withIter body with
                 | .error e => .error e
                 | .ok s' => ANF.Eval.runLoopPFuel budget progMethods remaining body iterVar
                     (s'.exitLoopIter iterVar) (cur + step) step) =
                ANF.Eval.runLoopPFuel budget progMethods remaining body iterVar stripped (cur + step) step := by
              rw [hAnfB]
            have hRunEq :
                runOps ([StackOp.push (.bigint iVal)] ++
                  (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                    smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).1 ++
                  (Lower.iterVarCleanup
                    (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                      smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).1 ++
                  (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
                    constInts body iterVar count
                    (Lower.iterVarCleanup
                      (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                        smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).2
                    remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).1) stk =
                runOps (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
                  constInts body iterVar count cl.2 remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).1 stkIter := by
              rw [hOpsEq, hRunAll]
            rcases hOutRest with ⟨anfF, stkF, hAF, hSF, hInvF, hTF, hPF, hPrF, hParF, hAltF, hPropsF, hOutF, hPreF⟩ | ⟨e1, e2, hAE, hSE⟩
            · left
              exact ⟨anfF, stkF, by dsimp only [withIter] at hAnfB; rw [hAnfB]; exact hAF, by exact hRunEq.trans hSF,
                hInvF, hTF, hPF, hPrF, hParF,
                by rw [hAltF, hAltCl, hAltB]; rfl,
                by rw [hPropsF, hPropsCl, hPropsB]; rfl,
                by rw [hOutF, hOutCl, hOutB]; rfl,
                by rw [hPreF, hPreCl, hPreB]; rfl⟩
            · exact Or.inr ⟨e1, e2, by dsimp only [withIter] at hAnfB; rw [hAnfB]; exact hAE, by exact hRunEq.trans hSE⟩
          · -- Body errored on both ANF and Stack; still need `res.2 = stOut.sm`!
            have hSmRestEq :
                (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
                  constInts body iterVar count cl.2 remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).2 =
                stOut.sm := by
              exact lowerLoopItersP_sm_eq_of_checkCF progMethods props paramNames budget naturalLU nonFinalLU
                loopLocal constInts rawSlots insideBranch arrayElems body iterVar count cl.2
                (maskParam cl.2 tagsIter iterVar)
                (stBody.Γ.filter (fun p => p.1 != iterVar))
                (stBody.ΓP.filter (fun p => p.1 != iterVar))
                remaining start step stOut inInlinedHelper declaredArm hChk
            have hClSmEq :
                (Lower.iterVarCleanup
                  (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                    smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).2 = cl.2 := by
              rw [hClEq]
            refine ⟨by change (Lower.lowerLoopItersP progMethods props budget naturalLU nonFinalLU loopLocal
                        constInts body iterVar count
                        (Lower.iterVarCleanup
                          (Lower.lowerBindingsP progMethods props budget 0 lu [] loopLocal constInts
                            smInner body rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 iterVar inInlinedHelper shadowed).2
                        remaining rawSlots insideBranch arrayElems start step [] inInlinedHelper declaredArm).2 = stOut.sm
                       rw [hClSmEq]; exact hSmRestEq, Or.inr ⟨e1, e2, ?_, ?_⟩⟩
            · dsimp only [withIter] at hAnfErr
              rw [hAnfErr]
            · simp only [List.append_assoc]
              rw [Stack.Eval.runOps_append, hPushRun]
              dsimp only
              rw [Stack.Eval.runOps_append, hStkErr]
termination_by (budget, sizeOf body, n)

theorem sim_bindingsCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (bs : List ANFBinding) (stOut : CFAbstract) (anf : ANF.Eval.State) (stk : StackState)
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (dropRebinds : Bool := false)
    (hInv : StackInvLive sm tags anf stk)
    (hT : TypedEnv Γ anf)
    (hP : TypedParams ΓP anf)
    (hProps : PropsMatch props anf)
    (hParams : ParamsBound paramNames anf)
    (hChk : checkBindingsCF progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bs
              inInlinedHelper declaredArm dropRebinds = some stOut) :
    let res := Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
                 localBindings constInts sm bs rawSlots insideBranch arrayElems []
                 inInlinedHelper declaredArm dropRebinds
    res.2 = stOut.sm ∧
    SimOutcomeCF props paramNames stOut stk
      (ANF.Eval.evalBindingsPFuel budget progMethods anf bs)
      (runOps res.1 stk) := by
  match bs, hChk with
  | [], hChk =>
      unfold checkBindingsCF at hChk
      simp only [Option.some.injEq] at hChk; subst hChk
      rw [Lower.lowerBindingsP.eq_1, ANF.Eval.evalBindingsPFuel.eq_1]
      exact ⟨rfl, Or.inl ⟨anf, stk, rfl, Stack.Eval.runOps_nil stk, hInv, hT, hP, hProps, hParams,
        rfl, rfl, rfl, rfl⟩⟩
  | (.mk bn v loc) :: rest, hChk =>
      unfold checkBindingsCF at hChk
      cases h1 : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v
              inInlinedHelper declaredArm with
      | none => simp [h1] at hChk
      | some st1 =>
          simp only [h1] at hChk
          have hSim1 := sim_valueCF progMethods props paramNames budget idx lastUses outerProtected
            localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v st1 anf stk
            inInlinedHelper declaredArm hInv hT hP hProps hParams h1
          obtain ⟨hSm1, hLb1, hOut1⟩ := hSim1
          have hNoGss := valueHasGetStateScript_eq_false_of_checkCF progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn inInlinedHelper declaredArm v st1 h1
          rw [Lower.lowerBindingsP.eq_2, ANF.Eval.evalBindingsPFuel.eq_2]
          dsimp only
          simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
          cases dropRebinds with
          | true =>
              simp only [↓reduceIte] at hChk ⊢
              let rb := Lower.dropRebindPredecessors declaredArm bn st1.sm
              let tagsPost := dropRebindPredecessorsTags declaredArm bn st1.sm st1.tags
              have hRestSm :
                  (Lower.lowerBindingsP progMethods props budget (idx + 1) lastUses outerProtected
                    (Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
                      constInts sm bn v rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm).2.2 constInts
                    (Lower.dropRebindPredecessors declaredArm bn
                      (Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
                        constInts sm bn v rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm).2.1).2
                    rest rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm true).2 =
                  stOut.sm := by
                rw [hSm1, hLb1]
                exact lowerBindingsP_sm_eq_of_checkCF progMethods props paramNames budget (idx + 1)
                  lastUses outerProtected st1.lb constInts rawSlots insideBranch arrayElems
                  rb.2 tagsPost st1.Γ st1.ΓP rest stOut inInlinedHelper declaredArm true hChk
              refine ⟨hRestSm, ?_⟩
              rcases hOut1 with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, hP1, hPr1, hPar1, hAlt1, hProps1, hOut1', hPre1⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
              · obtain ⟨stkPost, hRunRb, hAltRb, hPrRb, hOutRb, hPreRb, hInvPost⟩ :=
                  dropRebindPredecessors_sim declaredArm bn st1.sm st1.tags anf1 stk1 hInv1
                have hSim2 := sim_bindingsCF progMethods props paramNames budget (idx + 1) lastUses
                  outerProtected st1.lb constInts rawSlots insideBranch arrayElems
                  rb.2 tagsPost st1.Γ st1.ΓP rest stOut anf1 stkPost
                  inInlinedHelper declaredArm true
                  hInvPost hT1 hP1 hPr1 hPar1 hChk
                obtain ⟨_, hOut2⟩ := hSim2
                have hAnfEq :
                    (do let (val, s') ← ANF.Eval.evalValuePFuel budget progMethods anf v
                        ANF.Eval.evalBindingsPFuel budget progMethods (s'.addBinding bn val) rest) =
                    ANF.Eval.evalBindingsPFuel budget progMethods anf1 rest := by
                  cases hEv : ANF.Eval.evalValuePFuel budget progMethods anf v with
                  | error e => simp [hEv, Bind.bind, Except.bind] at hAnf1
                  | ok pv =>
                      rcases pv with ⟨val, s'⟩
                      simp only [hEv, Bind.bind, Except.bind, Except.ok.injEq] at hAnf1
                      subst hAnf1
                      simp [Bind.bind, Except.bind]
                rw [hAnfEq, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStk1, hSm1, hLb1]
                dsimp only
                rw [hRunRb]
                rcases hOut2 with ⟨anf2, stk2, hA2, hS2, hInv2, hT2, hP2, hPr2, hPar2, hAlt2, hProps2, hOut2', hPre2⟩ | hErr2
                · left
                  exact ⟨anf2, stk2, hA2, hS2, hInv2, hT2, hP2, hPr2, hPar2,
                    by rw [hAlt2, hAltRb, hAlt1], by rw [hProps2, hPrRb, hProps1],
                    by rw [hOut2', hOutRb, hOut1'], by rw [hPre2, hPreRb, hPre1]⟩
                · exact Or.inr hErr2
              · right
                refine ⟨e1, e2, ?_, ?_⟩
                · cases hEv : ANF.Eval.evalValuePFuel budget progMethods anf v with
                  | error e =>
                      simp only [hEv, Bind.bind, Except.bind, Except.error.injEq] at hAnfErr
                      subst hAnfErr; simp [Bind.bind, Except.bind]
                  | ok pv =>
                      rcases pv with ⟨val, s'⟩
                      simp [hEv, Bind.bind, Except.bind] at hAnfErr
                · rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStkErr]
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte] at hChk ⊢
              have hRestSm :
                  (Lower.lowerBindingsP progMethods props budget (idx + 1) lastUses outerProtected
                    (Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
                      constInts sm bn v rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm).2.2 constInts
                    (Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
                      constInts sm bn v rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm).2.1 rest rawSlots insideBranch arrayElems [] inInlinedHelper declaredArm false).2 =
                  stOut.sm := by
                rw [hSm1, hLb1]
                exact lowerBindingsP_sm_eq_of_checkCF progMethods props paramNames budget (idx + 1)
                  lastUses outerProtected st1.lb constInts rawSlots insideBranch arrayElems
                  st1.sm st1.tags st1.Γ st1.ΓP rest stOut inInlinedHelper declaredArm false hChk
              refine ⟨hRestSm, ?_⟩
              rcases hOut1 with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, hP1, hPr1, hPar1, hAlt1, hProps1, hOut1', hPre1⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
              · have hSim2 := sim_bindingsCF progMethods props paramNames budget (idx + 1) lastUses
                  outerProtected st1.lb constInts rawSlots insideBranch arrayElems
                  st1.sm st1.tags st1.Γ st1.ΓP rest stOut anf1 stk1
                  inInlinedHelper declaredArm false
                  hInv1 hT1 hP1 hPr1 hPar1 hChk
                obtain ⟨_, hOut2⟩ := hSim2
                have hAnfEq :
                    (do let (val, s') ← ANF.Eval.evalValuePFuel budget progMethods anf v
                        ANF.Eval.evalBindingsPFuel budget progMethods (s'.addBinding bn val) rest) =
                    ANF.Eval.evalBindingsPFuel budget progMethods anf1 rest := by
                  cases hEv : ANF.Eval.evalValuePFuel budget progMethods anf v with
                  | error e => simp [hEv, Bind.bind, Except.bind] at hAnf1
                  | ok pv =>
                      rcases pv with ⟨val, s'⟩
                      simp only [hEv, Bind.bind, Except.bind, Except.ok.injEq] at hAnf1
                      subst hAnf1
                      simp [Bind.bind, Except.bind]
                rw [hAnfEq, Stack.Eval.runOps_append, hStk1, hSm1, hLb1]
                rcases hOut2 with ⟨anf2, stk2, hA2, hS2, hInv2, hT2, hP2, hPr2, hPar2, hAlt2, hProps2, hOut2', hPre2⟩ | hErr2
                · left
                  exact ⟨anf2, stk2, hA2, hS2, hInv2, hT2, hP2, hPr2, hPar2,
                    by rw [hAlt2, hAlt1], by rw [hProps2, hProps1],
                    by rw [hOut2', hOut1'], by rw [hPre2, hPre1]⟩
                · exact Or.inr hErr2
              · right
                refine ⟨e1, e2, ?_, ?_⟩
                · cases hEv : ANF.Eval.evalValuePFuel budget progMethods anf v with
                  | error e =>
                      simp only [hEv, Bind.bind, Except.bind, Except.error.injEq] at hAnfErr
                      subst hAnfErr; simp [Bind.bind, Except.bind]
                  | ok pv =>
                      rcases pv with ⟨val, s'⟩
                      simp [hEv, Bind.bind, Except.bind] at hAnfErr
                · rw [Stack.Eval.runOps_append, hStkErr]
termination_by (budget, sizeOf bs, 0)

end

/-! ## Method-Level Control-Flow Gate & Theorem (`checkCFMethod`, `sim_lowerMethod_cf`) -/

/-- Splitting `lowerBindingsP` across `prefixBs ++ [lastB]` under `checkBindingsCF`. -/
theorem lowerBindingsP_append_singleton_cf (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (prefixBs : List ANFBinding) (lastB : ANFBinding) :
    ∀ (idx : Nat) (localBindings : List String) (sm : StackMap) (tags : List SlotTag)
      (Γ ΓP : List (String × ValType)) (stMid : CFAbstract),
      checkBindingsCF progMethods props paramNames budget idx lastUses outerProtected
        localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP prefixBs = some stMid →
      let r1 := Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
                  localBindings constInts sm prefixBs rawSlots insideBranch arrayElems
      let r2 := Lower.lowerValueP progMethods props budget (idx + prefixBs.length) lastUses
                  outerProtected stMid.lb constInts stMid.sm lastB.name lastB.value
                  rawSlots insideBranch arrayElems
      Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
        localBindings constInts sm (prefixBs ++ [lastB]) rawSlots insideBranch arrayElems =
      (r1.1 ++ r2.1, r2.2.1) := by
  induction prefixBs with
  | nil =>
      intro idx localBindings sm tags Γ ΓP stMid hChk
      unfold checkBindingsCF at hChk
      simp only [Option.some.injEq] at hChk; subst hChk
      rcases lastB with ⟨bn, bv, bloc⟩
      simp only [List.nil_append, List.length_nil, Nat.add_zero]
      rw [Lower.lowerBindingsP.eq_1, Lower.lowerBindingsP.eq_2]
      dsimp only
      simp only [Bool.false_eq_true, ↓reduceIte]
      have hSpNil :
          (if Lower.valueHasGetStateScript bv then
            Lower.stateReadsInBindings progMethods props progMethods.length [] ++ []
           else []) = [] := by
        simp [Lower.stateReadsInBindings]
      rw [hSpNil, Lower.lowerBindingsP.eq_1]
      simp; exact ⟨rfl, rfl⟩
  | cons b rest ih =>
      intro idx localBindings sm tags Γ ΓP stMid hChk
      rcases b with ⟨bn, bv, bloc⟩
      unfold checkBindingsCF at hChk
      cases h1 : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn bv with
      | none => simp [h1] at hChk
      | some st1 =>
          simp only [h1] at hChk
          have ⟨hSm1, hLb1⟩ := lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn bv st1 false none h1
          have hNoGss := valueHasGetStateScript_eq_false_of_checkCF progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn false none bv st1 h1
          have hIH := ih (idx + 1) st1.lb st1.sm st1.tags st1.Γ st1.ΓP stMid hChk
          simp only [List.cons_append, List.length_cons]
          rw [Lower.lowerBindingsP.eq_2, Lower.lowerBindingsP.eq_2]
          dsimp only at hSm1 hLb1 hIH ⊢
          simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
          rw [hSm1, hLb1]
          have hIdxEq : idx + (rest.length + 1) = idx + 1 + rest.length := by omega
          rw [hIdxEq, hIH]
          simp [List.append_assoc]

/-- Decidable check certifying a single public method `m` is handled by `CompSim.ControlFlow`. -/
def checkCFMethod (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod) : Bool :=
  if !m.isPublic then false
  else if m.params.any (fun q => Lower.shadowsMutableProp props q.name) then false
  else if Lower.bindingsUseCheckPreimage m.body then false
  else if Lower.bindingsUseCodePart m.body then false
  else if Lower.bodyEndsInIf m.body then false
  else if !(Lower.collectRawSlots m.body).isEmpty then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let paramNames := m.params.map (·.name)
        let sm0 : StackMap := (m.params.map (fun p => some p.name)).reverse
        let tags0 : List SlotTag := List.replicate sm0.length .ref
        let lastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
        let localBindings := m.body.map (·.name)
        let constInts := Lower.collectConstInts m.body
        let rawSlots := Lower.collectRawSlots m.body
        let arrayElems := Lower.arrayElemsOf m.body
        match m.body.reverse with
        | (.mk bn (.assert ref) _) :: revPref =>
            let prefixBs := revPref.reverse
            match checkBindingsCF progMethods props paramNames Lower.defaultInlineBudget 0
                    lastUses [] localBindings constInts rawSlots false arrayElems
                    sm0 tags0 Γ0 Γ0 prefixBs with
            | none => false
            | some stMid =>
                match stMid.sm.depth? ref, lookupType stMid.Γ ref with
                | some d, some .tBool =>
                    !(paramNames.contains bn) && (stMid.tags[d]? == some .ref)
                | _, _ => false
        | _ => false

private theorem initialParamTypes?_mem {params : List ANFParam} {Γ : List (String × ValType)}
    (h : initialParamTypes? params = some Γ) :
    ∀ kv ∈ Γ, kv.1 ∈ params.map (·.name) := by
  induction params generalizing Γ with
  | nil =>
      simp [initialParamTypes?] at h; subst h; intro kv hMem; cases hMem
  | cons p ps ih =>
      unfold initialParamTypes? at h
      simp only [List.mapM_cons, Bind.bind, Option.bind] at h
      cases ht : anfTypeToValType p.type with
      | none => simp [ht] at h
      | some t =>
          simp only [ht, Option.map_some] at h
          cases hRest : List.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) ps with
          | none => simp [hRest] at h
          | some Γr =>
              simp only [hRest, Pure.pure, Option.some.injEq] at h
              subst h
              intro kv hMem
              simp only [List.mem_cons, List.map_cons] at hMem ⊢
              rcases hMem with rfl | hIn
              · exact Or.inl rfl
              · exact Or.inr (ih hRest kv hIn)

/-- **Method-level compositional simulation theorem for `checkCFMethod` (arbitrary call depth ≤ `defaultInlineBudget`).** -/
theorem sim_lowerMethod_cf (p : ANFProgram) (m : ANFMethod)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (Γ0 : List (String × ValType))
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hChk : checkCFMethod p.methods p.properties m = true)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (runOps (Lower.lowerMethod p.methods p.properties m).ops initialStack) := by
  unfold checkCFMethod at hChk
  cases hPub : m.isPublic with
  | false => simp [hPub] at hChk
  | true =>
    simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
    cases hShad : m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name) with
    | true => simp [hShad] at hChk
    | false =>
      simp only [hShad, Bool.false_eq_true, ↓reduceIte] at hChk
      cases hPre : Lower.bindingsUseCheckPreimage m.body with
      | true => simp [hPre] at hChk
      | false =>
        simp only [hPre, Bool.false_eq_true, ↓reduceIte] at hChk
        cases hCP : Lower.bindingsUseCodePart m.body with
        | true => simp [hCP] at hChk
        | false =>
          simp only [hCP, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hEndIf : Lower.bodyEndsInIf m.body with
          | true => simp [hEndIf] at hChk
          | false =>
            simp only [hEndIf, Bool.false_eq_true, ↓reduceIte] at hChk
            cases hRaw : (Lower.collectRawSlots m.body).isEmpty with
            | false => simp only [hRaw, Bool.not_false, ↓reduceIte] at hChk; cases hChk
            | true =>
              simp only [hRaw, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hChk
              cases hRev : m.body.reverse with
              | nil => simp [hRev] at hChk
              | cons lastB revPref =>
                rcases lastB with ⟨bn, lv, loc⟩
                cases lv with
                | assert ref =>
                  simp only [hRev] at hChk
                  let prefixBs := revPref.reverse
                  have hBodyEq : m.body = prefixBs ++ [⟨bn, .assert ref, loc⟩] := by
                    have h1 := congrArg List.reverse hRev
                    simp only [List.reverse_reverse, List.reverse_cons] at h1
                    exact h1
                  let paramNames := m.params.map (·.name)
                  let sm0 : StackMap := (m.params.map (fun q => some q.name)).reverse
                  let tags0 : List SlotTag := List.replicate sm0.length .ref
                  let lastUses := Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)
                  let localBindings := m.body.map (·.name)
                  let constInts := Lower.collectConstInts m.body
                  let rawSlots := Lower.collectRawSlots m.body
                  let arrayElems := Lower.arrayElemsOf m.body
                  cases hPrefChk : checkBindingsCF p.methods p.properties paramNames
                          Lower.defaultInlineBudget 0 lastUses [] localBindings
                          constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 prefixBs with
                  | none =>
                      have hPrefChk' := hPrefChk
                      simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
                        constInts, rawSlots, arrayElems] at hPrefChk'
                      rw [hPrefChk'] at hChk; cases hChk
                  | some stMid =>
                      have hPrefChk' := hPrefChk
                      simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
                        constInts, rawSlots, arrayElems] at hPrefChk'
                      rw [hPrefChk'] at hChk
                      cases hdRef : stMid.sm.depth? ref with
                      | none => simp [hdRef] at hChk
                      | some dRef =>
                          cases htRef : lookupType stMid.Γ ref with
                          | none => simp [hdRef, htRef] at hChk
                          | some tRef =>
                              cases tRef with
                              | tInt => simp [hdRef, htRef] at hChk
                              | tBytes => simp [hdRef, htRef] at hChk
                              | tBool =>
                                  simp only [hdRef, htRef, Bool.and_eq_true] at hChk
                                  obtain ⟨_, hTagRefB⟩ := hChk
                                  have hTagRef : stMid.tags[dRef]? = some .ref := beq_iff_eq.mp hTagRefB
                                  have hRawEmpty : rawSlots = [] := List.isEmpty_iff.mp hRaw
                                  have hP0 : TypedParams Γ0 initialAnf :=
                                    typedParams_of_entry hT hParams (initialParamTypes?_mem hΓ0)
                                  have hSimPref := sim_bindingsCF p.methods p.properties paramNames
                                    Lower.defaultInlineBudget 0 lastUses [] localBindings
                                    constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 prefixBs
                                    stMid initialAnf initialStack false none false
                                    (stackInv_to_live hInv) hT hP0 hProps hParams hPrefChk
                                  obtain ⟨_, hSimRes⟩ := hSimPref
                                  have hSplitLower := lowerBindingsP_append_singleton_cf p.methods p.properties
                                    paramNames Lower.defaultInlineBudget lastUses [] constInts
                                    rawSlots false arrayElems prefixBs ⟨bn, .assert ref, loc⟩
                                    0 localBindings sm0 tags0 Γ0 Γ0 stMid hPrefChk
                                  have hLastLow :
                                      Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget
                                        prefixBs.length lastUses [] stMid.lb
                                        constInts stMid.sm bn (.assert ref)
                                        rawSlots false arrayElems =
                                      let pRef := Lower.loadRefLive stMid.sm ref prefixBs.length lastUses []
                                      (pRef.1 ++ [.opcode "OP_VERIFY"], pRef.2.popN 1, stMid.lb) := by
                                    rw [lowerValueP_assert]
                                  let rPref := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                    0 lastUses [] localBindings constInts sm0 prefixBs
                                    rawSlots false arrayElems
                                  let pRef := Lower.loadRefLive stMid.sm ref prefixBs.length lastUses []
                                  have hRawEq :
                                      Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                        0 lastUses [] localBindings constInts sm0 m.body
                                        rawSlots false arrayElems =
                                      ((rPref.1 ++ pRef.1) ++ [.opcode "OP_VERIFY"], pRef.2.popN 1) := by
                                    have hBodyArg := congrArg
                                      (fun bs => Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                        0 lastUses [] localBindings constInts sm0 bs
                                        rawSlots false arrayElems)
                                      hBodyEq
                                    dsimp only at hBodyArg
                                    rw [hBodyArg, hSplitLower]
                                    dsimp only [ANFBinding.name, ANFBinding.value]
                                    rw [Nat.zero_add, hLastLow]
                                    simp [rPref, pRef, List.append_assoc]
                                  rw [Lower.lowerMethod_of_noShadow p.methods p.properties m hShad]
                                  unfold Lower.lowerMethodCore
                                  have hEndsAssert : Lower.bodyEndsInAssert m.body = true := by
                                    rw [hBodyEq]
                                    induction prefixBs with
                                    | nil => rfl
                                    | cons x xs ih =>
                                        cases xs with
                                        | nil => rcases x with ⟨_, xv, _⟩; cases xv <;> simp [Lower.bodyEndsInAssert]
                                        | cons y ys => simpa [Lower.bodyEndsInAssert] using ih
                                  simp only [hPub, hPre, hEndIf, hEndsAssert, Bool.and_true, Bool.true_and,
                                    Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                                  have hRawEq' :
                                      Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                        0 (Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)) [] (m.body.map (·.name))
                                        (Lower.collectConstInts m.body) (m.params.map (fun x => some x.name)).reverse
                                        m.body (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body) =
                                      ((rPref.1 ++ pRef.1) ++ [.opcode "OP_VERIFY"], pRef.2.popN 1) := hRawEq
                                  rw [hRawEq']
                                  have hLastOp : ((rPref.1 ++ pRef.1) ++ [StackOp.opcode "OP_VERIFY"]).getLast? =
                                      some (.opcode "OP_VERIFY") := by simp
                                  have hDropLast : ((rPref.1 ++ pRef.1) ++ [StackOp.opcode "OP_VERIFY"]).dropLast =
                                      rPref.1 ++ pRef.1 := by simp
                                  have hNipCount :
                                      (if decide ((pRef.2.popN 1).length + 1 > 1) = true then (pRef.2.popN 1).length + 1 - 1 else 0) =
                                      (pRef.2.popN 1).length := by
                                    by_cases h0 : (pRef.2.popN 1).length = 0
                                    · simp [h0]
                                    · have hGt : (pRef.2.popN 1).length + 1 > 1 := by omega
                                      simp [hGt]
                                  dsimp only
                                  rw [hLastOp, hDropLast]
                                  simp only [↓reduceIte, hNipCount]
                                  have hBodyEval :
                                      ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body =
                                      (do let s1 ← ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf prefixBs
                                          ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods s1 [⟨bn, .assert ref, loc⟩]) := by
                                    conv => lhs; rw [hBodyEq]
                                    exact ANF.Eval.evalBindingsPFuel_append Lower.defaultInlineBudget p.methods prefixBs [⟨bn, .assert ref, loc⟩] initialAnf
                                  rw [hBodyEval]
                                  rcases hSimRes with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, _, _, _, _, _, _, _⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                  · rw [hAnf1]
                                    obtain ⟨rv, hResR, hMatchR⟩ := hT1 ref .tBool htRef
                                    obtain ⟨stk2, hRunRef, hHead2, _, _, _, _, _, hInv2⟩ :=
                                      runOps_bringToTopLive (!Lower.listContains [] ref && Lower.isLastUse lastUses ref prefixBs.length)
                                        hInv1 hdRef hTagRef (by decide) hResR
                                    cases hStk2 : stk2.stack with
                                    | nil => simp [hStk2] at hHead2
                                    | cons vTop below =>
                                        simp only [hStk2, List.head?_cons, Option.some.injEq] at hHead2
                                        subst hHead2
                                        rcases vTop with _ | bv | _ | _ | _ <;> try exact False.elim hMatchR
                                        have hLenBelow : (pRef.2.popN 1).length ≤ below.length := by
                                          have hL := hInv2.lenEq
                                          rw [hStk2, List.length_cons] at hL
                                          rw [stackMap_popN_eq_drop, List.length_drop]
                                          change pRef.2.length - 1 ≤ below.length
                                          have : pRef.2.length = below.length + 1 := by
                                            simpa [pRef, Lower.loadRefLive] using hL.symm
                                          omega
                                        have hRunPrefRef : runOps (rPref.1 ++ pRef.1) initialStack = .ok stk2 := by
                                          rw [Stack.Eval.runOps_append, hStk1]
                                          exact hRunRef
                                        have hAcc := scriptAccepts_terminal_assert_nip (rPref.1 ++ pRef.1)
                                          (pRef.2.popN 1).length initialStack stk2 bv below hRunPrefRef hStk2 hLenBelow
                                        unfold acceptAgrees
                                        rw [hAcc]
                                        have hAnfLast :
                                            (do let s1 ← Except.ok anf1
                                                ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods s1 [⟨bn, .assert ref, loc⟩]) =
                                            (if bv then .ok (anf1.addBinding bn (.vBool true)) else .error .assertFailed) := by
                                          simp only [Bind.bind, Except.bind]
                                          rw [ANF.Eval.evalBindingsPFuel.eq_2, evalValuePFuel_eq_evalValueP_leaf _ _ _ _ trivial, evalValueP_assert]
                                          simp only [ANF.Eval.lookupRef, hResR,
                                            Bind.bind, Except.bind, Pure.pure, Except.pure]
                                          cases bv with
                                          | true =>
                                              simp only [↓reduceIte]
                                              rw [ANF.Eval.evalBindingsPFuel.eq_1]
                                          | false => simp
                                        rw [hAnfLast]
                                        cases bv <;> simp [Except.toOption]
                                  · unfold acceptAgrees
                                    rw [hAnfErr]
                                    have hRunErr : runOps ((rPref.1 ++ pRef.1) ++ List.replicate (pRef.2.popN 1).length StackOp.nip) initialStack = .error e2 := by
                                      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStkErr]
                                    rw [hRunErr]
                                    simp [Bind.bind, Except.bind, Except.toOption]
                | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _
                | call _ _ | methodCall _ _ _ | ifVal _ _ _ _ | loop _ _ _ _ _
                | updateProp _ _ | getStateScript | checkPreimage _ _ _ | deserializeState _
                | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _
                | rawScript _ _ _ => simp [hRev] at hChk

end CompSim
end RunarVerification.Stack
