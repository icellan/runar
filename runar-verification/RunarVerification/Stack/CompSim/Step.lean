import RunarVerification.Stack.CompSim.Core

/-!
# Compositional ANF → Stack Simulation — Single-Step, Binding-List & Method Theorems

Proves general, arbitrary-depth single-step simulation for every straight-line
ANF constructor (`loadParam`, `loadProp`, `loadConst`, `binOp`, `unaryOp`,
`assert`, and 1-op/0-op builtin `call`s including `sha256`, `ripemd160`,
`hash160`, `hash256`, `checkSig`, `cat`, `abs`, `min`, `max`, `within`,
`bool`, `bin2num`, `num2bin`, `int2str`, `toByteString`, `pack`, `unpack`),
composes them by
induction over arbitrary binding lists `lowerBindingsP`, and lifts to
`lowerMethod` including terminal-assert `OP_VERIFY` elision and excess-stack
`OP_NIP` cleanup.

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf topTruthy scriptAccepts acceptAgrees)
open RunarVerification.Stack.Lower (StackMap)

/-! ## Static Typing & Well-Formedness Checkers for Straight-Line ANF -/

/-- Every declared parameter name is present in `anf.params` and has not been
shadowed in `anf.bindings`. -/
def ParamsBound (paramNames : List String) (anf : ANF.Eval.State) : Prop :=
  ∀ n, n ∈ paramNames → anf.lookupBinding n = none ∧ (anf.lookupParam n).isSome = true

theorem paramsBound_addBinding {paramNames : List String} {anf : ANF.Eval.State}
    (h : ParamsBound paramNames anf) (bn : String) (v : Value)
    (hNotParam : !(paramNames.contains bn) = true) :
    ParamsBound paramNames (anf.addBinding bn v) := by
  intro n hn
  have hNe : bn ≠ n := by
    intro heq; subst heq
    rw [Bool.not_eq_true'] at hNotParam
    have hMem : paramNames.contains bn = true := List.contains_iff_mem.mpr hn
    rw [hMem] at hNotParam; cases hNotParam
  have hbeq : (bn == n) = false := beq_false_of_ne hNe
  refine ⟨?_, (h n hn).2⟩
  simp only [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding, List.find?_cons, hbeq]
  exact (h n hn).1

/-- Result type of a supported binary operator on typed operands. -/
def binOpResultType? (op : String) (tl tr : ValType) (rt : Option String) : Option ValType :=
  match op with
  | "+" | "-" | "*" | "/" | "%" =>
      if tl = .tInt ∧ tr = .tInt then some .tInt else none
  | "<<" | ">>" =>
      if (tl = .tBytes ∨ tl = .tInt) ∧ tr = .tInt then some .tBytes else none
  | "<" | "<=" | ">" | ">=" =>
      if tl = .tInt ∧ tr = .tInt then some .tBool else none
  | "&&" | "||" =>
      if tl = .tBool ∧ tr = .tBool then some .tBool else none
  | "===" | "!==" =>
      match rt with
      | some "bytes" =>
          if tl = .tBytes ∧ tr = .tBytes then some .tBool else none
      | _ =>
          if ((tl = .tInt ∨ tl = .tBytes) ∧ (tr = .tInt ∨ tr = .tBytes)) ∨
             (tl = .tBool ∧ tr = .tBool) then some .tBool else none
  | "&" | "|" | "^" =>
      if (tl = .tBytes ∨ tl = .tInt) ∧ (tr = .tBytes ∨ tr = .tInt) then some .tBytes else none
  | _ => none

/-- Result type of a supported unary operator on a typed operand. -/
def unaryOpResultType? (op : String) (to : ValType) : Option ValType :=
  match op, to with
  | "!", .tBool  => some .tBool
  | "-", .tInt   => some .tInt
  | "~", .tBytes => some .tBytes
  | "~", .tInt   => some .tBytes
  | _,   _       => none

/-- Supported 1-op / 0-op builtin signatures (`argsTypes, returnType`). -/
def simpleBuiltinSig? : String → Option (List ValType × ValType)
  | "sha256"       => some ([.tBytes], .tBytes)
  | "ripemd160"    => some ([.tBytes], .tBytes)
  | "hash160"      => some ([.tBytes], .tBytes)
  | "hash256"      => some ([.tBytes], .tBytes)
  | "checkSig"     => some ([.tBytes, .tBytes], .tBool)
  | "cat"          => some ([.tBytes, .tBytes], .tBytes)
  | "abs"          => some ([.tInt], .tInt)
  | "min"          => some ([.tInt, .tInt], .tInt)
  | "max"          => some ([.tInt, .tInt], .tInt)
  | "within"       => some ([.tInt, .tInt, .tInt], .tBool)
  | "bool"         => some ([.tInt], .tBool)
  | "bin2num"      => some ([.tBytes], .tInt)
  | "num2bin"      => some ([.tInt, .tInt], .tBytes)
  | "int2str"      => some ([.tInt, .tInt], .tBytes)
  | "toByteString" => some ([.tBytes], .tBytes)
  | "pack"         => some ([.tInt], .tBytes)
  | "unpack"       => some ([.tBytes], .tInt)
  | _              => none

/-- Helper: simulate `lowerArgsLive` statically on a `StackMap` while checking
that every argument is present on the stack and matches its expected `ValType`. -/
def checkArgsLive (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (allArgs : List String)
    (Γ : List (String × ValType)) :
    List String → List ValType → StackMap → Option StackMap
  | [], [], sm => some sm
  | a :: as, t :: ts, sm =>
      match sm.depth? a, lookupType Γ a with
      | some _, some ta =>
          if ta = t then
            let (_, sm1) := Lower.loadRefOperand sm a allArgs idx lastUses outerProtected
            checkArgsLive idx lastUses outerProtected allArgs Γ as ts sm1
          else none
      | _, _ => none
  | _, _, _ => none

/-- Decidable single-binding check for the Wave 1a straight-line fragment. -/
def checkStraightLineBinding (props : List ANFProperty) (paramNames : List String)
    (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (sm : StackMap) (Γ : List (String × ValType))
    (b : ANFBinding) : Option (StackMap × List (String × ValType)) :=
  let bn := b.name
  if paramNames.contains bn then none else
  match b.value with
  | .loadParam n =>
      if !(paramNames.contains n) then none else
      match sm.depth? n, lookupType Γ n with
      | some _, some t =>
          let (_, sm1) := Lower.loadRefLiveParam sm n idx lastUses outerProtected
          match sm1 with
          | _ :: rest =>
              if freshForStackMap rest bn then
                some (some bn :: rest, (bn, t) :: Γ)
              else none
          | [] => none
      | _, _ => none
  | .loadProp n =>
      match sm.depth? n with
      | some _ => none
      | none =>
          match props.find? (·.name = n) with
          | some prop =>
              if !freshForStackMap sm bn then none else
              match prop.initialValue with
              | some iv =>
                  match constValType? iv with
                  | some t => some (sm.push bn, (bn, t) :: Γ)
                  | none => none
              | none =>
                  some (sm.push bn, (bn, .tInt) :: Γ)
          | none => none
  | .loadConst (.refAlias n) =>
      match sm.depth? n, lookupType Γ n with
      | some _, some t =>
          let consume :=
            Lower.listContains localBindings n
            && !Lower.listContains outerProtected n
            && Lower.isLastUse lastUses n idx
          let (_, sm1) := Lower.bringToTop sm n consume
          match sm1 with
          | _ :: rest =>
              if freshForStackMap rest bn then
                some (some bn :: rest, (bn, t) :: Γ)
              else none
          | [] => none
      | _, _ => none
  | .loadConst (.int _) =>
      if freshForStackMap sm bn then some (sm.push bn, (bn, .tInt) :: Γ) else none
  | .loadConst (.bool _) =>
      if freshForStackMap sm bn then some (sm.push bn, (bn, .tBool) :: Γ) else none
  | .loadConst (.bytes _) =>
      if freshForStackMap sm bn then some (sm.push bn, (bn, .tBytes) :: Γ) else none
  | .loadConst .thisRef => none
  | .binOp op l r rt =>
      match sm.depth? l, lookupType Γ l, lookupType Γ r with
      | some _, some tl, some tr =>
          let (_, sm1) := Lower.loadRefOperand sm l [l, r] idx lastUses outerProtected
          match sm1.depth? r, binOpResultType? op tl tr rt with
          | some _, some resT =>
              let (_, sm2) := Lower.loadRefOperand sm1 r [l, r] idx lastUses outerProtected
              let smPop := sm2.popN 2
              if freshForStackMap smPop bn then
                some (smPop.push bn, (bn, resT) :: Γ)
              else none
          | _, _ => none
      | _, _, _ => none
  | .unaryOp op operand _ =>
      match sm.depth? operand, lookupType Γ operand with
      | some _, some to =>
          match unaryOpResultType? op to with
          | some resT =>
              let (_, sm1) := Lower.loadRefLive sm operand idx lastUses outerProtected
              let smPop := sm1.popN 1
              if freshForStackMap smPop bn then
                some (smPop.push bn, (bn, resT) :: Γ)
              else none
          | none => none
      | _, _ => none
  | .assert ref =>
      match sm.depth? ref, lookupType Γ ref with
      | some _, some .tBool =>
          let (_, sm1) := Lower.loadRefLive sm ref idx lastUses outerProtected
          let smPop := sm1.popN 1
          if freshForStackMap smPop bn then
            some (smPop, (bn, .tBool) :: Γ)
          else none
      | _, _ => none
  | .call func args =>
      match simpleBuiltinSig? func with
      | some (argTys, retTy) =>
          match checkArgsLive idx lastUses outerProtected args Γ args argTys sm with
          | some sm1 =>
              let smPop := sm1.popN args.length
              if freshForStackMap smPop bn then
                some (smPop.push bn, (bn, retTy) :: Γ)
              else none
          | none => none
      | none => none
  | _ => none

/-- Decidable check over a full binding list `bs`. -/
def checkStraightLineBindings (props : List ANFProperty) (paramNames : List String)
    (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (sm : StackMap) (Γ : List (String × ValType)) :
    List ANFBinding → Option (StackMap × List (String × ValType))
  | [] => some (sm, Γ)
  | b :: rest =>
      match checkStraightLineBinding props paramNames idx lastUses outerProtected localBindings sm Γ b with
      | some (sm', Γ') =>
          checkStraightLineBindings props paramNames (idx + 1) lastUses outerProtected localBindings sm' Γ' rest
      | none => none

/-! ## Simulation Relation & Prefix-Preserving `bringToTop` -/

/-- Exact step/list simulation outcome: either BOTH ANF and Stack succeed with
aligned post-states preserving all invariants, OR BOTH error. -/
def SimResult (props : List ANFProperty) (paramNames : List String)
    (sm' : StackMap) (Γ' : List (String × ValType))
    (anfRes : EvalResult ANF.Eval.State) (stkRes : EvalResult StackState) : Prop :=
  (∃ anf' stk',
      anfRes = .ok anf' ∧ stkRes = .ok stk' ∧
      StackInv sm' anf' stk' ∧ TypedEnv Γ' anf' ∧
      PropsMatch props anf' ∧ ParamsBound paramNames anf') ∨
  (∃ e1 e2, anfRes = .error e1 ∧ stkRes = .error e2)

/-- Helper: `bringToTop` preserves the top element of `stk.stack` at index 1
whenever either `consume = false` (copy) or `d ≥ 1`. -/
theorem bringToTop_preserves_top1 {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    {name : String} {d : Nat} {v top0 : Value} {below0 : List Value} (consume : Bool)
    (hInv : StackInv sm anf stk)
    (hStk0 : stk.stack = top0 :: below0)
    (hd : sm.depth? name = some d)
    (hv : anf.resolveRef name = some v)
    (hSafe : consume = false ∨ 1 ≤ d) :
    ∃ stk' rest,
      runOps (Lower.bringToTop sm name consume).1 stk = .ok stk' ∧
      stk'.stack = v :: top0 :: rest ∧
      StackInv (Lower.bringToTop sm name consume).2 anf stk' := by
  have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hd
  have hGetStk : stk.stack[d]? = some v := by rw [hInv.slotEq d name hGetSm, hv]
  have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  unfold Lower.bringToTop
  rw [hd]
  cases d with
  | zero =>
      rcases hSafe with rfl | hGe
      · simp only [Bool.false_eq_true, ↓reduceIte]
        simp only [hStk0, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
        subst hGetStk
        refine ⟨stk.push top0, below0, ?_, by simp [StackState.push, hStk0], stackInv_push hInv name top0 hv⟩
        simp [runOps, stepNonIf, Stack.Eval.applyDup, hStk0]
      · omega
  | succ d1 =>
      cases d1 with
      | zero =>
          cases below0 with
          | nil => simp [hStk0] at hLtStk
          | cons v1 r2 =>
              simp only [hStk0, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
              subst hGetStk
              cases hSm : sm with
              | nil => simp [hSm] at hLt
              | cons s0 smRest1 =>
                  cases smRest1 with
                  | nil => simp [hSm] at hLt
                  | cons s1 smRest2 =>
                      simp only [hSm, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetSm
                      subst hGetSm
                      cases consume with
                      | true =>
                          refine ⟨{ stk with stack := v1 :: top0 :: r2 }, r2, ?_, rfl, ?_⟩
                          · simp [runOps, stepNonIf, Stack.Eval.applySwap, hStk0]
                          · have hRoll := stackInv_roll_to_top hInv name 1 v1 hLt hv
                            simp only [hSm, hStk0, StackMap.removeAtDepth, StackMap.push,
                              List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] at hRoll
                            exact hRoll
                      | false =>
                          refine ⟨stk.push v1, v1 :: r2, ?_, by simp [StackState.push, hStk0], ?_⟩
                          · simp [runOps, stepNonIf, Stack.Eval.applyOver, hStk0, StackState.push]
                          · have hP := stackInv_push hInv name v1 hv
                            simpa [hSm] using hP
      | succ d2 =>
          cases d2 with
          | zero =>
              cases below0 with
              | nil => simp [hStk0] at hLtStk
              | cons v1 r2 =>
                  cases r2 with
                  | nil => simp [hStk0] at hLtStk
                  | cons v2 r3 =>
                      simp only [hStk0, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
                      subst hGetStk
                      cases consume with
                      | true =>
                          refine ⟨{ stk with stack := v2 :: top0 :: v1 :: r3 }, v1 :: r3, ?_, rfl, ?_⟩
                          · simp [runOps, stepNonIf, Stack.Eval.applyRot, hStk0]
                          · have hRoll := stackInv_roll_to_top hInv name 2 v2 hLt hv
                            simp only [hStk0, List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] at hRoll
                            exact hRoll
                      | false =>
                          have hNotGe : ¬(2 ≥ stk.stack.length) := by omega
                          have hBang : stk.stack[2]! = v2 := by simp [hStk0]
                          refine ⟨stk.push v2, v1 :: v2 :: r3, ?_, by simp [StackState.push, hStk0], stackInv_push hInv name v2 hv⟩
                          simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]
          | succ d3 =>
              have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
              have hBang : stk.stack[d3 + 3]! = v := by
                have hEq := List.getElem?_eq_getElem hLtStk
                rw [hEq, Option.some.injEq] at hGetStk
                simp [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hLtStk, hGetStk]
              cases consume with
              | true =>
                  refine ⟨{ stk with stack := v :: stk.stack.eraseIdx (d3 + 3) }, below0.eraseIdx (d3 + 2), ?_, ?_, ?_⟩
                  · simp [runOps, stepNonIf, Stack.Eval.applyRoll, hNotGe, hBang]
                  · simp [hStk0]
                  · exact stackInv_roll_to_top hInv name (d3 + 3) v hLt hv
              | false =>
                  refine ⟨stk.push v, below0, ?_, by simp [StackState.push, hStk0], stackInv_push hInv name v hv⟩
                  simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]

/-- Helper: `bringToTop` preserves the top TWO elements of `stk.stack` at indices
1 and 2 whenever either `consume = false` or `2 ≤ d`. -/
theorem bringToTop_preserves_top2 {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    {name : String} {d : Nat} {v top0 top1 : Value} {below : List Value} (consume : Bool)
    (hInv : StackInv sm anf stk)
    (hStk0 : stk.stack = top0 :: top1 :: below)
    (hd : sm.depth? name = some d)
    (hv : anf.resolveRef name = some v)
    (hSafe : consume = false ∨ 2 ≤ d) :
    ∃ stk' rest,
      runOps (Lower.bringToTop sm name consume).1 stk = .ok stk' ∧
      stk'.stack = v :: top0 :: top1 :: rest ∧
      StackInv (Lower.bringToTop sm name consume).2 anf stk' := by
  have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hd
  have hGetStk : stk.stack[d]? = some v := by rw [hInv.slotEq d name hGetSm, hv]
  have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  unfold Lower.bringToTop
  rw [hd]
  cases d with
  | zero =>
      rcases hSafe with rfl | hGe
      · simp only [Bool.false_eq_true, ↓reduceIte]
        simp only [hStk0, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
        subst hGetStk
        refine ⟨stk.push top0, below, ?_, by simp [StackState.push, hStk0], stackInv_push hInv name top0 hv⟩
        simp [runOps, stepNonIf, Stack.Eval.applyDup, hStk0]
      · omega
  | succ d1 =>
      cases d1 with
      | zero =>
          rcases hSafe with rfl | hGe
          · simp only [Bool.false_eq_true, ↓reduceIte]
            simp only [hStk0, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
            subst hGetStk
            refine ⟨stk.push top1, below, ?_, by simp [StackState.push, hStk0], stackInv_push hInv name top1 hv⟩
            simp [runOps, stepNonIf, Stack.Eval.applyOver, hStk0, StackState.push]
          · omega
      | succ d2 =>
          cases d2 with
          | zero =>
              cases below with
              | nil => simp [hStk0] at hLtStk
              | cons v2 r3 =>
                  simp only [hStk0, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
                  subst hGetStk
                  cases consume with
                  | true =>
                      refine ⟨{ stk with stack := v2 :: top0 :: top1 :: r3 }, r3, ?_, rfl, ?_⟩
                      · simp [runOps, stepNonIf, Stack.Eval.applyRot, hStk0]
                      · have hRoll := stackInv_roll_to_top hInv name 2 v2 hLt hv
                        simp only [hStk0, List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] at hRoll
                        exact hRoll
                  | false =>
                      have hNotGe : ¬(2 ≥ stk.stack.length) := by omega
                      have hBang : stk.stack[2]! = v2 := by simp [hStk0]
                      refine ⟨stk.push v2, v2 :: r3, ?_, by simp [StackState.push, hStk0], stackInv_push hInv name v2 hv⟩
                      simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]
          | succ d3 =>
              have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
              have hBang : stk.stack[d3 + 3]! = v := by
                have hEq := List.getElem?_eq_getElem hLtStk
                rw [hEq, Option.some.injEq] at hGetStk
                simp [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hLtStk, hGetStk]
              cases consume with
              | true =>
                  refine ⟨{ stk with stack := v :: stk.stack.eraseIdx (d3 + 3) }, below.eraseIdx (d3 + 1), ?_, ?_, ?_⟩
                  · simp [runOps, stepNonIf, Stack.Eval.applyRoll, hNotGe, hBang]
                  · simp [hStk0]
                  · exact stackInv_roll_to_top hInv name (d3 + 3) v hLt hv
              | false =>
                  refine ⟨stk.push v, below, ?_, by simp [StackState.push, hStk0], stackInv_push hInv name v hv⟩
                  simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]

/-- Helper: loading 2 operands `[l, r]` via `loadRefOperand` lands `rv :: lv :: rest`
on top of the stack (even when `l = r`, because `operandConsume` forces copy). -/
theorem load_two_operands {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    {l r : String} {dl dr : Nat} {lv rv : Value}
    (idx : Nat) (lastUses : List (String × Nat)) (outerProtected : List String)
    (hInv : StackInv sm anf stk)
    (hdl : sm.depth? l = some dl)
    (hlv : anf.resolveRef l = some lv)
    (hdr : (Lower.loadRefOperand sm l [l, r] idx lastUses outerProtected).2.depth? r = some dr)
    (hrv : anf.resolveRef r = some rv) :
    let p1 := Lower.loadRefOperand sm l [l, r] idx lastUses outerProtected
    let p2 := Lower.loadRefOperand p1.2 r [l, r] idx lastUses outerProtected
    ∃ stk2 rest,
      runOps (p1.1 ++ p2.1) stk = .ok stk2 ∧
      stk2.stack = rv :: lv :: rest ∧
      StackInv p2.2 anf stk2 := by
  intro p1 p2
  obtain ⟨stk1, hRun1, hHead1, hSmHead1, _, _, _, _, hInv1⟩ :=
    runOps_bringToTop (Lower.operandConsume lastUses outerProtected l [l, r] idx) hInv hdl hlv
  cases hStk1 : stk1.stack with
  | nil => simp [hStk1] at hHead1
  | cons v0 below0 =>
      simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
      subst hHead1
      have hSafe : Lower.operandConsume lastUses outerProtected r [l, r] idx = false ∨ 1 ≤ dr := by
        by_cases hEq : l = r
        · subst hEq; left
          simp [Lower.operandConsume]
        · right
          dsimp only [p1, Lower.loadRefOperand] at hdr ⊢
          cases hSm1 : (Lower.bringToTop sm l (Lower.operandConsume lastUses outerProtected l [l, r] idx)).2 with
          | nil => rw [hSm1] at hSmHead1; cases hSmHead1
          | cons s0 smRest =>
              rw [hSm1] at hSmHead1
              simp only [List.head?_cons, Option.some.injEq] at hSmHead1
              subst hSmHead1
              cases dr with
              | zero =>
                  have ⟨_, hAt0⟩ := depth?_some_getElem? hdr
                  rw [hSm1, List.getElem?_cons_zero, Option.some.injEq, Option.some.injEq] at hAt0
                  exact absurd hAt0 hEq
              | succ _ => omega
      obtain ⟨stk2, rest, hRun2, hStk2, hInv2⟩ :=
        bringToTop_preserves_top1 (Lower.operandConsume lastUses outerProtected r [l, r] idx)
          hInv1 hStk1 hdr hrv hSafe
      refine ⟨stk2, rest, ?_, hStk2, hInv2⟩
      dsimp only [p1, p2, Lower.loadRefOperand]
      rw [Stack.Eval.runOps_append, hRun1]
      exact hRun2

/-- Helper: loading 3 operands `[a, b, c]` via `loadRefOperand` lands
`vc :: vb :: va :: rest` on top of the stack (even with repeated args). -/
theorem load_three_operands {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    {a b c : String} {da db dc : Nat} {va vb vc : Value}
    (idx : Nat) (lastUses : List (String × Nat)) (outerProtected : List String)
    (hInv : StackInv sm anf stk)
    (hda : sm.depth? a = some da) (hva : anf.resolveRef a = some va)
    (hdb : (Lower.loadRefOperand sm a [a, b, c] idx lastUses outerProtected).2.depth? b = some db)
    (hvb : anf.resolveRef b = some vb)
    (hdc : (Lower.loadRefOperand
              (Lower.loadRefOperand sm a [a, b, c] idx lastUses outerProtected).2
              b [a, b, c] idx lastUses outerProtected).2.depth? c = some dc)
    (hvc : anf.resolveRef c = some vc) :
    let p1 := Lower.loadRefOperand sm a [a, b, c] idx lastUses outerProtected
    let p2 := Lower.loadRefOperand p1.2 b [a, b, c] idx lastUses outerProtected
    let p3 := Lower.loadRefOperand p2.2 c [a, b, c] idx lastUses outerProtected
    ∃ stk3 rest,
      runOps (p1.1 ++ p2.1 ++ p3.1) stk = .ok stk3 ∧
      stk3.stack = vc :: vb :: va :: rest ∧
      StackInv p3.2 anf stk3 := by
  intro p1 p2 p3
  obtain ⟨stk1, hRun1, hHead1, hSmHead1, _, _, _, _, hInv1⟩ :=
    runOps_bringToTop (Lower.operandConsume lastUses outerProtected a [a, b, c] idx) hInv hda hva
  cases hStk1 : stk1.stack with
  | nil => simp [hStk1] at hHead1
  | cons v0 below0 =>
      simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
      subst hHead1
      have hSafe1 : Lower.operandConsume lastUses outerProtected b [a, b, c] idx = false ∨ 1 ≤ db := by
        by_cases hEq : a = b
        · subst hEq; left
          unfold Lower.operandConsume
          have hLen : ([a, a, c].filter (· == a)).length ≥ 2 := by
            simp only [List.filter_cons, beq_self_eq_true, ↓reduceIte, List.length_cons]
            omega
          have hF : decide (([a, a, c].filter (· == a)).length ≤ 1) = false :=
            decide_eq_false (by omega)
          simp only [hF, Bool.and_false]
        · right
          dsimp only [p1, Lower.loadRefOperand] at hdb ⊢
          cases hSm1 : (Lower.bringToTop sm a (Lower.operandConsume lastUses outerProtected a [a, b, c] idx)).2 with
          | nil => rw [hSm1] at hSmHead1; cases hSmHead1
          | cons s0 smRest =>
              rw [hSm1] at hSmHead1
              simp only [List.head?_cons, Option.some.injEq] at hSmHead1
              subst hSmHead1
              cases db with
              | zero =>
                  have ⟨_, hAt0⟩ := depth?_some_getElem? hdb
                  rw [hSm1, List.getElem?_cons_zero, Option.some.injEq, Option.some.injEq] at hAt0
                  exact absurd hAt0 hEq
              | succ _ => omega
      obtain ⟨stk2, rest2, hRun2, hStk2, hInv2⟩ :=
        bringToTop_preserves_top1 (Lower.operandConsume lastUses outerProtected b [a, b, c] idx)
          hInv1 hStk1 hdb hvb hSafe1
      have hP2Top0 : p2.2[0]? = some (some b) := by
        have h := (runOps_bringToTop (Lower.operandConsume lastUses outerProtected b [a, b, c] idx)
          hInv1 hdb hvb).choose_spec.2.2.1
        dsimp only [p2, p1, Lower.loadRefOperand] at h ⊢
        cases hp2 : (Lower.bringToTop (Lower.bringToTop sm a (Lower.operandConsume lastUses outerProtected a [a, b, c] idx)).2 b
            (Lower.operandConsume lastUses outerProtected b [a, b, c] idx)).2 with
        | nil => rw [hp2] at h; cases h
        | cons x xs => rw [hp2] at h; simpa using h
      have hP2Top1 : p2.2[1]? = some (some a) := by
        have hSm1_0 : p1.2[0]? = some (some a) := by
          dsimp only [p1, Lower.loadRefOperand]
          cases hp1 : (Lower.bringToTop sm a (Lower.operandConsume lastUses outerProtected a [a, b, c] idx)).2 with
          | nil => rw [hp1] at hSmHead1; cases hSmHead1
          | cons x xs => rw [hp1] at hSmHead1; simpa using hSmHead1
        dsimp only [p2, Lower.loadRefOperand]
        unfold Lower.bringToTop
        rw [hdb]
        cases db with
        | zero =>
            rcases hSafe1 with hFalse | hGe
            · simp [hFalse, StackMap.push, hSm1_0]
            · omega
        | succ db1 =>
            cases db1 with
            | zero =>
                cases hp1 : p1.2 with
                | nil => rw [hp1] at hSm1_0; cases hSm1_0
                | cons x xs =>
                    rw [hp1] at hSm1_0
                    simp only [List.getElem?_cons_zero, Option.some.injEq] at hSm1_0
                    subst hSm1_0
                    cases xs with
                    | nil =>
                        have hLt := (depth?_some_getElem? hdb).1
                        rw [hp1] at hLt; simp at hLt
                    | cons y ys =>
                        cases Lower.operandConsume lastUses outerProtected b [a, b, c] idx <;>
                          simp [StackMap.push]
            | succ db2 =>
                cases db2 with
                | zero =>
                    cases Lower.operandConsume lastUses outerProtected b [a, b, c] idx <;>
                      simp [StackMap.push, removeAtDepth_eq_eraseIdx, getElem?_eraseIdx, hSm1_0]
                | succ db3 =>
                    cases Lower.operandConsume lastUses outerProtected b [a, b, c] idx <;>
                      simp [StackMap.push, removeAtDepth_eq_eraseIdx, getElem?_eraseIdx, hSm1_0]
      have hSafe2 : Lower.operandConsume lastUses outerProtected c [a, b, c] idx = false ∨ 2 ≤ dc := by
        by_cases hca : a = c
        · subst hca; left
          unfold Lower.operandConsume
          have hLen : ([a, b, a].filter (· == a)).length ≥ 2 := by
            simp only [List.filter_cons, beq_self_eq_true, ↓reduceIte, List.length_cons]
            cases (b == a) <;> simp <;> omega
          have hF : decide (([a, b, a].filter (· == a)).length ≤ 1) = false :=
            decide_eq_false (by omega)
          simp only [hF, Bool.and_false]
        · by_cases hcb : b = c
          · subst hcb; left
            unfold Lower.operandConsume
            have hLen : ([a, b, b].filter (· == b)).length ≥ 2 := by
              simp only [List.filter_cons, beq_self_eq_true, ↓reduceIte]
              cases (a == b) <;> simp <;> omega
            have hF : decide (([a, b, b].filter (· == b)).length ≤ 1) = false :=
              decide_eq_false (by omega)
            simp only [hF, Bool.and_false]
          · right
            have ⟨_, hAtC⟩ := depth?_some_getElem? hdc
            cases dc with
            | zero =>
                rw [hP2Top0, Option.some.injEq, Option.some.injEq] at hAtC
                exact absurd hAtC hcb
            | succ dc1 =>
                cases dc1 with
                | zero =>
                    rw [hP2Top1, Option.some.injEq, Option.some.injEq] at hAtC
                    exact absurd hAtC hca
                | succ _ => omega
      obtain ⟨stk3, rest3, hRun3, hStk3, hInv3⟩ :=
        bringToTop_preserves_top2 (Lower.operandConsume lastUses outerProtected c [a, b, c] idx)
          hInv2 hStk2 hdc hvc hSafe2
      refine ⟨stk3, rest3, ?_, hStk3, hInv3⟩
      dsimp only [p1, p2, p3, Lower.loadRefOperand]
      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hRun1]
      dsimp only
      rw [hRun2]
      exact hRun3

/-! ## Per-Operator Execution Lemmas (`binOp`, `unaryOp`, `call`) -/

/-- Helper: `simpleBuiltinSig?` guarantees `func` reaches the default
`lowerArgsLive` + `builtinOpcode` arm of `lowerValueP`. -/
theorem lowerValueP_call_simple (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn func : String) (args : List String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    {sig : List ValType × ValType} (hSig : simpleBuiltinSig? func = some sig) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call func args) rawSlots insideBranch arrayElems =
    (let (argOps, sm1) := Lower.lowerArgsLive idx lastUses outerProtected args sm args
     let opcodeOps := (Lower.builtinOpcode func).map (.opcode)
     let sm2 := (sm1.popN args.length).push bn
     (argOps ++ opcodeOps, sm2, localBindings)) := by
  have hFunc :
      func = "sha256" ∨ func = "ripemd160" ∨ func = "hash160" ∨ func = "hash256" ∨
      func = "checkSig" ∨ func = "cat" ∨ func = "abs" ∨ func = "min" ∨
      func = "max" ∨ func = "within" ∨ func = "bool" ∨ func = "bin2num" ∨
      func = "num2bin" ∨ func = "int2str" ∨ func = "toByteString" ∨
      func = "pack" ∨ func = "unpack" := by
    unfold simpleBuiltinSig? at hSig
    split at hSig <;> simp_all
  rcases hFunc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    unfold Lower.lowerValueP Lower.isExtractor
    simp only [
      show "sha256".startsWith "extract" = false by decide +kernel,
      show "ripemd160".startsWith "extract" = false by decide +kernel,
      show "hash160".startsWith "extract" = false by decide +kernel,
      show "hash256".startsWith "extract" = false by decide +kernel,
      show "checkSig".startsWith "extract" = false by decide +kernel,
      show "cat".startsWith "extract" = false by decide +kernel,
      show "abs".startsWith "extract" = false by decide +kernel,
      show "min".startsWith "extract" = false by decide +kernel,
      show "max".startsWith "extract" = false by decide +kernel,
      show "within".startsWith "extract" = false by decide +kernel,
      show "bool".startsWith "extract" = false by decide +kernel,
      show "bin2num".startsWith "extract" = false by decide +kernel,
      show "num2bin".startsWith "extract" = false by decide +kernel,
      show "int2str".startsWith "extract" = false by decide +kernel,
      show "toByteString".startsWith "extract" = false by decide +kernel,
      show "pack".startsWith "extract" = false by decide +kernel,
      show "unpack".startsWith "extract" = false by decide +kernel,
      String.reduceEq, decide_false, Bool.false_or, Bool.false_eq_true, ↓reduceIte]

private theorem runOps_singleton_opcode (code : String) (s : StackState) :
    runOps [.opcode code] s = Stack.Eval.runOpcode code s := by
  rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode code) [] s (by intro _ _ h; cases h)]
  simp only [stepNonIf]
  cases Stack.Eval.runOpcode code s with
  | error e => rfl
  | ok s' => exact Stack.Eval.runOps_nil s'

private theorem runOps_pair_opcode (c1 c2 : String) (s : StackState) :
    runOps [.opcode c1, .opcode c2] s =
      (do let s1 ← Stack.Eval.runOpcode c1 s; Stack.Eval.runOpcode c2 s1) := by
  rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode c1) [.opcode c2] s (by intro _ _ h; cases h)]
  simp only [stepNonIf]
  cases Stack.Eval.runOpcode c1 s with
  | error e => rfl
  | ok s1 => exact runOps_singleton_opcode c2 s1

private theorem runOpcode_OP_AND (va vb : Value) (ba bb : ByteArray) (rest alt : List Value)
    (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (hA : Stack.Eval.asBytesNum? va = some ba) (hB : Stack.Eval.asBytesNum? vb = some bb) :
    Stack.Eval.runOpcode "OP_AND"
      { stack := vb :: va :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
    (match Stack.Eval.bitwiseBytes "OP_AND" (· &&& ·) ba bb with
     | .ok v => .ok { stack := v :: rest, altstack := alt, outputs := o, props := p, preimage := pre }
     | .error e => .error e) := by
  simp [Stack.Eval.runOpcode, Stack.Eval.liftBytesNumBinChecked, Stack.Eval.popN, StackState.pop?, hA, hB, StackState.push]; rfl

private theorem runOpcode_OP_OR (va vb : Value) (ba bb : ByteArray) (rest alt : List Value)
    (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (hA : Stack.Eval.asBytesNum? va = some ba) (hB : Stack.Eval.asBytesNum? vb = some bb) :
    Stack.Eval.runOpcode "OP_OR"
      { stack := vb :: va :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
    (match Stack.Eval.bitwiseBytes "OP_OR" (· ||| ·) ba bb with
     | .ok v => .ok { stack := v :: rest, altstack := alt, outputs := o, props := p, preimage := pre }
     | .error e => .error e) := by
  simp [Stack.Eval.runOpcode, Stack.Eval.liftBytesNumBinChecked, Stack.Eval.popN, StackState.pop?, hA, hB, StackState.push]; rfl

private theorem runOpcode_OP_XOR (va vb : Value) (ba bb : ByteArray) (rest alt : List Value)
    (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (hA : Stack.Eval.asBytesNum? va = some ba) (hB : Stack.Eval.asBytesNum? vb = some bb) :
    Stack.Eval.runOpcode "OP_XOR"
      { stack := vb :: va :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
    (match Stack.Eval.bitwiseBytes "OP_XOR" (· ^^^ ·) ba bb with
     | .ok v => .ok { stack := v :: rest, altstack := alt, outputs := o, props := p, preimage := pre }
     | .error e => .error e) := by
  simp [Stack.Eval.runOpcode, Stack.Eval.liftBytesNumBinChecked, Stack.Eval.popN, StackState.pop?, hA, hB, StackState.push]; rfl

private theorem runOpcode_OP_INVERT (v : Value) (b : ByteArray) (rest alt : List Value)
    (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (hV : Stack.Eval.asBytesNum? v = some b) :
    Stack.Eval.runOpcode "OP_INVERT"
      { stack := v :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
    .ok { stack := .vBytes (Stack.Eval.invertBytes b) :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
  simp [Stack.Eval.runOpcode, Stack.Eval.liftBytesNumUnary, StackState.pop?, hV, StackState.push]

private theorem binopOpcode_eq_ne_bytes (op : String) (hOp : op = "===" ∨ op = "!==")
    (rt : Option String) (hrt : rt ≠ some "bytes") :
    Lower.binopOpcode op rt = "OP_NUMEQUAL" := by
  rcases hOp with rfl | rfl <;> (
    cases rt with
    | none => rfl
    | some s => simp [Lower.binopOpcode]
  )

private theorem binOpResultType?_eq_ne_bytes (op : String) (hOp : op = "===" ∨ op = "!==")
    (tl tr : ValType) (rt : Option String) (hrt : rt ≠ some "bytes") :
    binOpResultType? op tl tr rt =
    if ((tl = .tInt ∨ tl = .tBytes) ∧ (tr = .tInt ∨ tr = .tBytes)) ∨
       (tl = .tBool ∧ tr = .tBool) then some .tBool else none := by
  rcases hOp with rfl | rfl <;> (
    cases rt with
    | none => rfl
    | some s => simp [binOpResultType?]
  )

private theorem evalBinOp_eq_ne_num (lv rv : Value) (tl tr : ValType)
    (hL : valMatchesType lv tl) (hR : valMatchesType rv tr)
    (hTL : tl = .tInt ∨ tl = .tBytes) (hTR : tr = .tInt ∨ tr = .tBytes)
    (rt : Option String) (hrt : rt ≠ some "bytes") :
    ∃ ai bi : Int,
      Stack.Eval.asNum? lv = some ai ∧ Stack.Eval.asNum? rv = some bi ∧
      ANF.Eval.evalBinOp "===" lv rv rt = .ok (.vBool (decide (ai = bi))) ∧
      ANF.Eval.evalBinOp "!==" lv rv rt = .ok (.vBool (!(decide (ai = bi)))) := by
  rcases hTL with rfl | rfl <;> rcases hTR with rfl | rfl
  · rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    refine ⟨a, b, rfl, rfl, ?_, ?_⟩
    · cases rt with
      | none => rfl
      | some s => have hne : s ≠ "bytes" := fun h => hrt (congrArg some h); simp [ANF.Eval.evalBinOp]; rfl
    · cases rt with
      | none => rfl
      | some s => have hne : s ≠ "bytes" := fun h => hrt (congrArg some h); simp [ANF.Eval.evalBinOp]; rfl
  · rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with _ | _ | b | _ | _ <;> try exact False.elim hR
    refine ⟨a, Stack.decodeMinimalLE b, rfl, rfl, ?_, ?_⟩
    · cases rt with
      | none => rfl
      | some s => have hne : s ≠ "bytes" := fun h => hrt (congrArg some h); simp [ANF.Eval.evalBinOp]; rfl
    · cases rt with
      | none => rfl
      | some s => have hne : s ≠ "bytes" := fun h => hrt (congrArg some h); simp [ANF.Eval.evalBinOp]; rfl
  · rcases lv with _ | _ | a | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    refine ⟨Stack.decodeMinimalLE a, b, rfl, rfl, ?_, ?_⟩
    · cases rt with
      | none => rfl
      | some s => have hne : s ≠ "bytes" := fun h => hrt (congrArg some h); simp [ANF.Eval.evalBinOp]; rfl
    · cases rt with
      | none => rfl
      | some s => have hne : s ≠ "bytes" := fun h => hrt (congrArg some h); simp [ANF.Eval.evalBinOp]; rfl
  · rcases lv with _ | _ | a | _ | _ <;> try exact False.elim hL
    rcases rv with _ | _ | b | _ | _ <;> try exact False.elim hR
    refine ⟨Stack.decodeMinimalLE a, Stack.decodeMinimalLE b, rfl, rfl, ?_, ?_⟩
    · cases rt with
      | none => rfl
      | some s => have hne : s ≠ "bytes" := fun h => hrt (congrArg some h); simp [ANF.Eval.evalBinOp]; rfl
    · cases rt with
      | none => rfl
      | some s => have hne : s ≠ "bytes" := fun h => hrt (congrArg some h); simp [ANF.Eval.evalBinOp]; rfl

private theorem evalBinOp_eq_ne_bytes_bool (a b : Bool) (rt : Option String) (hrt : rt ≠ some "bytes") :
    ANF.Eval.evalBinOp "===" (.vBool a) (.vBool b) rt = .ok (.vBool (decide (a = b))) ∧
    ANF.Eval.evalBinOp "!==" (.vBool a) (.vBool b) rt = .ok (.vBool (!(decide (a = b)))) := by
  cases rt with
  | none => exact ⟨rfl, rfl⟩
  | some s =>
      have hne : s ≠ "bytes" := fun h => hrt (congrArg some h)
      exact ⟨by simp [ANF.Eval.evalBinOp]; rfl, by simp [ANF.Eval.evalBinOp]; rfl⟩

private theorem val_bytes_or_int (v : Value) (t : ValType) (hM : valMatchesType v t)
    (hT : t = .tBytes ∨ t = .tInt) :
    ∃ b : ByteArray,
      Stack.Eval.asBytesNum? v = some b ∧
      (v = .vBytes b ∨ ∃ i, v = .vBigint i ∧ b = Stack.encodeMinimalLE i) := by
  rcases hT with rfl | rfl
  · rcases v with _ | _ | bs | _ | _ <;> try exact False.elim hM
    exact ⟨bs, rfl, Or.inl rfl⟩
  · rcases v with i | _ | _ | _ | _ <;> try exact False.elim hM
    exact ⟨Stack.encodeMinimalLE i, Stack.Eval.asBytesNum?_vBigint i, Or.inr ⟨i, rfl, rfl⟩⟩

private theorem evalBinOp_bitwise_eq (op : String) (f : UInt8 → UInt8 → UInt8)
    (hOp : (op = "&" ∧ f = (· &&& ·)) ∨ (op = "|" ∧ f = (· ||| ·)) ∨ (op = "^" ∧ f = (· ^^^ ·)))
    (lv rv : Value) (ba bb : ByteArray) (rt : Option String)
    (hL : lv = .vBytes ba ∨ ∃ i, lv = .vBigint i ∧ ba = Stack.encodeMinimalLE i)
    (hR : rv = .vBytes bb ∨ ∃ j, rv = .vBigint j ∧ bb = Stack.encodeMinimalLE j) :
    ANF.Eval.evalBinOp op lv rv rt =
      match Stack.zipBytesWith? f ba bb with
      | some out => .ok (.vBytes out)
      | none => .error (.typeError s!"bin_op {op} expects equal-length byte values") := by
  rcases hOp with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
  · rcases hL with rfl | ⟨i, rfl, rfl⟩ <;> rcases hR with rfl | ⟨j, rfl, rfl⟩ <;>
      rfl

private theorem evalUnaryOp_invert_eq (ov : Value) (b : ByteArray) (rt : Option String)
    (hO : ov = .vBytes b ∨ ∃ i, ov = .vBigint i ∧ b = Stack.encodeMinimalLE i) :
    ANF.Eval.evalUnaryOp "~" ov rt = .ok (.vBytes (Stack.Eval.invertBytes b)) := by
  rcases hO with rfl | ⟨i, rfl, rfl⟩ <;> rfl

/-- Helper: `binOp` step on the top two stack elements matches `ANF.Eval.evalBinOp`. -/
theorem step_binOp_exec (op : String) (rt : Option String)
    (lv rv : Value) (tl tr resT : ValType)
    (hL : valMatchesType lv tl) (hR : valMatchesType rv tr)
    (hTy : binOpResultType? op tl tr rt = some resT)
    (stk : StackState) (rest : List Value) (hStk : stk.stack = rv :: lv :: rest) :
    let base : List StackOp := [.opcode (Lower.binopOpcode op rt)]
    let ops : List StackOp := if op == "!==" then base ++ [.opcode "OP_NOT"] else base
    (∃ v, ANF.Eval.evalBinOp op lv rv rt = .ok v ∧
          runOps ops stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v resT) ∨
    (∃ e1 e2, ANF.Eval.evalBinOp op lv rv rt = .error e1 ∧
              runOps ops stk = .error e2) := by
  intro base ops
  cases stk with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  have hOp :
      op = "+" ∨ op = "-" ∨ op = "*" ∨ op = "/" ∨ op = "%" ∨
      op = "<<" ∨ op = ">>" ∨ op = "<" ∨ op = "<=" ∨ op = ">" ∨ op = ">=" ∨
      op = "&&" ∨ op = "||" ∨ op = "===" ∨ op = "!==" ∨
      op = "&" ∨ op = "|" ∨ op = "^" := by
    unfold binOpResultType? at hTy
    split at hTy
    · exact Or.inl rfl
    · exact Or.inr (Or.inl rfl)
    · exact Or.inr (Or.inr (Or.inl rfl))
    · exact Or.inr (Or.inr (Or.inr (Or.inl rfl)))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))))))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))))))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl))))))))))))))))
    · cases hTy
  rcases hOp with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · -- "+"
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    left; refine ⟨.vBigint (a + b), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_ADD"] _ = _; rw [runOps_singleton_opcode]; rfl
  · -- "-"
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    left; refine ⟨.vBigint (a - b), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_SUB"] _ = _; rw [runOps_singleton_opcode]; rfl
  · -- "*"
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    left; refine ⟨.vBigint (a * b), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_MUL"] _ = _; rw [runOps_singleton_opcode]; rfl
  · -- "/"
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    by_cases hb : b = 0
    · subst hb; right; refine ⟨.divByZero, .divByZero, rfl, ?_⟩
      change runOps [.opcode "OP_DIV"] _ = _; rw [runOps_singleton_opcode]; rfl
    · have hbeq : (b == 0) = false := beq_false_of_ne hb
      left; refine ⟨.vBigint (Int.tdiv a b), by show (if (b == 0) then _ else _) = _; simp [hbeq]; rfl, ?_, trivial⟩
      change runOps [.opcode "OP_DIV"] _ = _; rw [runOps_singleton_opcode]
      change (if (b == 0) then _ else _) = _; simp [hbeq]; rfl
  · -- "%"
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    by_cases hb : b = 0
    · subst hb; right; refine ⟨.divByZero, .divByZero, rfl, ?_⟩
      change runOps [.opcode "OP_MOD"] _ = _; rw [runOps_singleton_opcode]; rfl
    · have hbeq : (b == 0) = false := beq_false_of_ne hb
      left; refine ⟨.vBigint (Int.tmod a b), by show (if (b == 0) then _ else _) = _; simp [hbeq]; rfl, ?_, trivial⟩
      change runOps [.opcode "OP_MOD"] _ = _; rw [runOps_singleton_opcode]
      change (if (b == 0) then _ else _) = _; simp [hbeq]; rfl
  · -- "<<"
    simp [binOpResultType?] at hTy; obtain ⟨⟨hTL, rfl⟩, rfl⟩ := hTy
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    rcases hTL with rfl | rfl
    · rcases lv with _ | _ | ba | _ | _ <;> try exact False.elim hL
      by_cases hb : b < 0
      · right; refine ⟨.typeError "bin_op << negative shift", .typeError "OP_LSHIFT negative shift", ?_, ?_⟩
        · change (if b < 0 then _ else _) = _; simp [hb]; rfl
        · change runOps [.opcode "OP_LSHIFT"] _ = _; rw [runOps_singleton_opcode]
          simp [Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNum?, Stack.Eval.asInt?, hb]
      · left; refine ⟨.vBytes (Stack.lshiftBytes ba b.toNat), by change (if b < 0 then _ else _) = _; simp [hb]; rfl, ?_, trivial⟩
        change runOps [.opcode "OP_LSHIFT"] _ = _; rw [runOps_singleton_opcode]
        simp [Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
          Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNum?, Stack.Eval.asInt?, StackState.push, hb]
    · rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
      by_cases hb : b < 0
      · right; refine ⟨.typeError "bin_op << negative shift", .typeError "OP_LSHIFT negative shift", ?_, ?_⟩
        · change (if b < 0 then _ else _) = _; simp [hb]; rfl
        · change runOps [.opcode "OP_LSHIFT"] _ = _; rw [runOps_singleton_opcode]
          simp [Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?_vBigint, Stack.Eval.asNum?, Stack.Eval.asInt?, hb]
      · left; refine ⟨.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat), by change (if b < 0 then _ else _) = _; simp [hb]; rfl, ?_, trivial⟩
        change runOps [.opcode "OP_LSHIFT"] _ = _; rw [runOps_singleton_opcode]
        simp [Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
          Stack.Eval.asBytesNum?_vBigint, Stack.Eval.asNum?, Stack.Eval.asInt?, StackState.push, hb]
  · -- ">>"
    simp [binOpResultType?] at hTy; obtain ⟨⟨hTL, rfl⟩, rfl⟩ := hTy
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    rcases hTL with rfl | rfl
    · rcases lv with _ | _ | ba | _ | _ <;> try exact False.elim hL
      by_cases hb : b < 0
      · right; refine ⟨.typeError "bin_op >> negative shift", .typeError "OP_RSHIFT negative shift", ?_, ?_⟩
        · change (if b < 0 then _ else _) = _; simp [hb]; rfl
        · change runOps [.opcode "OP_RSHIFT"] _ = _; rw [runOps_singleton_opcode]
          simp [Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNum?, Stack.Eval.asInt?, hb]
      · left; refine ⟨.vBytes (Stack.rshiftBytes ba b.toNat), by change (if b < 0 then _ else _) = _; simp [hb]; rfl, ?_, trivial⟩
        change runOps [.opcode "OP_RSHIFT"] _ = _; rw [runOps_singleton_opcode]
        simp [Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
          Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, Stack.Eval.asNum?, Stack.Eval.asInt?, StackState.push, hb]
    · rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
      by_cases hb : b < 0
      · right; refine ⟨.typeError "bin_op >> negative shift", .typeError "OP_RSHIFT negative shift", ?_, ?_⟩
        · change (if b < 0 then _ else _) = _; simp [hb]; rfl
        · change runOps [.opcode "OP_RSHIFT"] _ = _; rw [runOps_singleton_opcode]
          simp [Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
            Stack.Eval.asBytesNum?_vBigint, Stack.Eval.asNum?, Stack.Eval.asInt?, hb]
      · left; refine ⟨.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat), by change (if b < 0 then _ else _) = _; simp [hb]; rfl, ?_, trivial⟩
        change runOps [.opcode "OP_RSHIFT"] _ = _; rw [runOps_singleton_opcode]
        simp [Stack.Eval.runOpcode, Stack.Eval.popN, StackState.pop?,
          Stack.Eval.asBytesNum?_vBigint, Stack.Eval.asNum?, Stack.Eval.asInt?, StackState.push, hb]
  · -- "<"
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    left; refine ⟨.vBool (decide (a < b)), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_LESSTHAN"] _ = _; rw [runOps_singleton_opcode]; rfl
  · -- "<="
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    left; refine ⟨.vBool (decide (a ≤ b)), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_LESSTHANOREQUAL"] _ = _; rw [runOps_singleton_opcode]; rfl
  · -- ">"
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    left; refine ⟨.vBool (decide (a > b)), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_GREATERTHAN"] _ = _; rw [runOps_singleton_opcode]; rfl
  · -- ">="
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with a | _ | _ | _ | _ <;> try exact False.elim hL
    rcases rv with b | _ | _ | _ | _ <;> try exact False.elim hR
    left; refine ⟨.vBool (decide (a ≥ b)), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_GREATERTHANOREQUAL"] _ = _; rw [runOps_singleton_opcode]; rfl
  · -- "&&"
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with _ | a | _ | _ | _ <;> try exact False.elim hL
    rcases rv with _ | b | _ | _ | _ <;> try exact False.elim hR
    left; refine ⟨.vBool (a && b), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_BOOLAND"] _ = _; rw [runOps_singleton_opcode]
    cases a <;> cases b <;> rfl
  · -- "||"
    simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
    rcases lv with _ | a | _ | _ | _ <;> try exact False.elim hL
    rcases rv with _ | b | _ | _ | _ <;> try exact False.elim hR
    left; refine ⟨.vBool (a || b), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_BOOLOR"] _ = _; rw [runOps_singleton_opcode]
    cases a <;> cases b <;> rfl
  · -- "==="
    by_cases hrt : rt = some "bytes"
    · subst hrt
      simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
      rcases lv with _ | _ | a | _ | _ <;> try exact False.elim hL
      rcases rv with _ | _ | b | _ | _ <;> try exact False.elim hR
      left; refine ⟨.vBool (decide (a.toList = b.toList)), rfl, ?_, trivial⟩
      change runOps [.opcode "OP_EQUAL"] _ = _; rw [runOps_singleton_opcode]; rfl
    · have hBinOp := binopOpcode_eq_ne_bytes "===" (Or.inl rfl) rt hrt
      rw [binOpResultType?_eq_ne_bytes "===" (Or.inl rfl) tl tr rt hrt] at hTy
      by_cases hPair : ((tl = .tInt ∨ tl = .tBytes) ∧ (tr = .tInt ∨ tr = .tBytes)) ∨ (tl = .tBool ∧ tr = .tBool)
      · simp only [hPair, ↓reduceIte, Option.some.injEq] at hTy
        subst hTy
        have hOpsEq : ops = [.opcode "OP_NUMEQUAL"] := by simp [ops, base, hBinOp]
        rcases hPair with ⟨hTL, hTR⟩ | ⟨rfl, rfl⟩
        · obtain ⟨ai, bi, hNumL, hNumR, hEvalEq, _⟩ := evalBinOp_eq_ne_num lv rv tl tr hL hR hTL hTR rt hrt
          left; refine ⟨.vBool (decide (ai = bi)), hEvalEq, ?_, trivial⟩
          rw [hOpsEq, runOps_singleton_opcode]
          simp [Stack.Eval.runOpcode, Stack.Eval.liftIntBinNum, Stack.Eval.popN, StackState.pop?,
            hNumL, hNumR, StackState.push]
        · rcases lv with _ | a | _ | _ | _ <;> try exact False.elim hL
          rcases rv with _ | b | _ | _ | _ <;> try exact False.elim hR
          left; refine ⟨.vBool (decide (a = b)), (evalBinOp_eq_ne_bytes_bool a b rt hrt).1, ?_, trivial⟩
          rw [hOpsEq, runOps_singleton_opcode]; cases a <;> cases b <;> rfl
      · simp only [hPair, ↓reduceIte] at hTy; cases hTy
  · -- "!=="
    by_cases hrt : rt = some "bytes"
    · subst hrt
      simp [binOpResultType?] at hTy; obtain ⟨⟨rfl, rfl⟩, rfl⟩ := hTy
      rcases lv with _ | _ | a | _ | _ <;> try exact False.elim hL
      rcases rv with _ | _ | b | _ | _ <;> try exact False.elim hR
      left; refine ⟨.vBool (!(decide (a.toList = b.toList))), rfl, ?_, trivial⟩
      change runOps [.opcode "OP_EQUAL", .opcode "OP_NOT"] _ = _; rw [runOps_pair_opcode]; rfl
    · have hBinOp := binopOpcode_eq_ne_bytes "!==" (Or.inr rfl) rt hrt
      rw [binOpResultType?_eq_ne_bytes "!==" (Or.inr rfl) tl tr rt hrt] at hTy
      by_cases hPair : ((tl = .tInt ∨ tl = .tBytes) ∧ (tr = .tInt ∨ tr = .tBytes)) ∨ (tl = .tBool ∧ tr = .tBool)
      · simp only [hPair, ↓reduceIte, Option.some.injEq] at hTy
        subst hTy
        have hOpsEq : ops = [.opcode "OP_NUMEQUAL", .opcode "OP_NOT"] := by simp [ops, base, hBinOp]
        rcases hPair with ⟨hTL, hTR⟩ | ⟨rfl, rfl⟩
        · obtain ⟨ai, bi, hNumL, hNumR, _, hEvalNe⟩ := evalBinOp_eq_ne_num lv rv tl tr hL hR hTL hTR rt hrt
          left; refine ⟨.vBool (!(decide (ai = bi))), hEvalNe, ?_, trivial⟩
          rw [hOpsEq, runOps_pair_opcode]
          simp [Stack.Eval.runOpcode, Stack.Eval.liftIntBinNum, Stack.Eval.popN, StackState.pop?,
            hNumL, hNumR, StackState.push, Stack.Eval.asBool?, Bind.bind, Except.bind]
        · rcases lv with _ | a | _ | _ | _ <;> try exact False.elim hL
          rcases rv with _ | b | _ | _ | _ <;> try exact False.elim hR
          left; refine ⟨.vBool (!(decide (a = b))), (evalBinOp_eq_ne_bytes_bool a b rt hrt).2, ?_, trivial⟩
          rw [hOpsEq, runOps_pair_opcode]; cases a <;> cases b <;> rfl
      · simp only [hPair, ↓reduceIte] at hTy; cases hTy
  · -- "&"
    simp [binOpResultType?] at hTy; obtain ⟨⟨hTL, hTR⟩, rfl⟩ := hTy
    obtain ⟨ba, hA, hAL⟩ := val_bytes_or_int lv tl hL hTL
    obtain ⟨bb, hB, hBR⟩ := val_bytes_or_int rv tr hR hTR
    have hAnf := evalBinOp_bitwise_eq "&" (· &&& ·) (Or.inl ⟨rfl, rfl⟩) lv rv ba bb rt hAL hBR
    cases hz : Stack.zipBytesWith? (· &&& ·) ba bb with
    | none =>
      right
      refine ⟨.typeError "bin_op & expects equal-length byte values",
              .typeError "OP_AND expects equal-length byte values", ?_, ?_⟩
      · rw [hAnf, hz]; rfl
      · change runOps [.opcode "OP_AND"] _ = _; rw [runOps_singleton_opcode, runOpcode_OP_AND _ _ _ _ _ _ _ _ _ hA hB]
        unfold Stack.Eval.bitwiseBytes; rw [hz]; rfl
    | some out =>
      left; refine ⟨.vBytes out, ?_, ?_, trivial⟩
      · rw [hAnf, hz]
      · change runOps [.opcode "OP_AND"] _ = _; rw [runOps_singleton_opcode, runOpcode_OP_AND _ _ _ _ _ _ _ _ _ hA hB]
        unfold Stack.Eval.bitwiseBytes; rw [hz]
  · -- "|"
    simp [binOpResultType?] at hTy; obtain ⟨⟨hTL, hTR⟩, rfl⟩ := hTy
    obtain ⟨ba, hA, hAL⟩ := val_bytes_or_int lv tl hL hTL
    obtain ⟨bb, hB, hBR⟩ := val_bytes_or_int rv tr hR hTR
    have hAnf := evalBinOp_bitwise_eq "|" (· ||| ·) (Or.inr (Or.inl ⟨rfl, rfl⟩)) lv rv ba bb rt hAL hBR
    cases hz : Stack.zipBytesWith? (· ||| ·) ba bb with
    | none =>
      right
      refine ⟨.typeError "bin_op | expects equal-length byte values",
              .typeError "OP_OR expects equal-length byte values", ?_, ?_⟩
      · rw [hAnf, hz]; rfl
      · change runOps [.opcode "OP_OR"] _ = _; rw [runOps_singleton_opcode, runOpcode_OP_OR _ _ _ _ _ _ _ _ _ hA hB]
        unfold Stack.Eval.bitwiseBytes; rw [hz]; rfl
    | some out =>
      left; refine ⟨.vBytes out, ?_, ?_, trivial⟩
      · rw [hAnf, hz]
      · change runOps [.opcode "OP_OR"] _ = _; rw [runOps_singleton_opcode, runOpcode_OP_OR _ _ _ _ _ _ _ _ _ hA hB]
        unfold Stack.Eval.bitwiseBytes; rw [hz]
  · -- "^"
    simp [binOpResultType?] at hTy; obtain ⟨⟨hTL, hTR⟩, rfl⟩ := hTy
    obtain ⟨ba, hA, hAL⟩ := val_bytes_or_int lv tl hL hTL
    obtain ⟨bb, hB, hBR⟩ := val_bytes_or_int rv tr hR hTR
    have hAnf := evalBinOp_bitwise_eq "^" (· ^^^ ·) (Or.inr (Or.inr ⟨rfl, rfl⟩)) lv rv ba bb rt hAL hBR
    cases hz : Stack.zipBytesWith? (· ^^^ ·) ba bb with
    | none =>
      right
      refine ⟨.typeError "bin_op ^ expects equal-length byte values",
              .typeError "OP_XOR expects equal-length byte values", ?_, ?_⟩
      · rw [hAnf, hz]; rfl
      · change runOps [.opcode "OP_XOR"] _ = _; rw [runOps_singleton_opcode, runOpcode_OP_XOR _ _ _ _ _ _ _ _ _ hA hB]
        unfold Stack.Eval.bitwiseBytes; rw [hz]; rfl
    | some out =>
      left; refine ⟨.vBytes out, ?_, ?_, trivial⟩
      · rw [hAnf, hz]
      · change runOps [.opcode "OP_XOR"] _ = _; rw [runOps_singleton_opcode, runOpcode_OP_XOR _ _ _ _ _ _ _ _ _ hA hB]
        unfold Stack.Eval.bitwiseBytes; rw [hz]

/-- Helper: `unaryOp` step on top of stack matches `ANF.Eval.evalUnaryOp`. -/
theorem step_unaryOp_exec (op : String) (rt : Option String)
    (ov : Value) (to resT : ValType)
    (hO : valMatchesType ov to)
    (hTy : unaryOpResultType? op to = some resT)
    (stk : StackState) (rest : List Value) (hStk : stk.stack = ov :: rest) :
    ∃ v, ANF.Eval.evalUnaryOp op ov rt = .ok v ∧
         runOps [.opcode (Lower.unaryOpcode op)] stk = .ok { stk with stack := v :: rest } ∧
         valMatchesType v resT := by
  cases stk with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  unfold unaryOpResultType? at hTy
  split at hTy
  · simp at hTy; subst hTy
    rcases ov with _ | b | _ | _ | _ <;> try exact False.elim hO
    refine ⟨.vBool (!b), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_NOT"] _ = _; rw [runOps_singleton_opcode]; rfl
  · simp at hTy; subst hTy
    rcases ov with i | _ | _ | _ | _ <;> try exact False.elim hO
    refine ⟨.vBigint (-i), rfl, ?_, trivial⟩
    change runOps [.opcode "OP_NEGATE"] _ = _; rw [runOps_singleton_opcode]; rfl
  · simp at hTy; subst hTy
    obtain ⟨bs, hB, hBO⟩ := val_bytes_or_int ov .tBytes hO (Or.inl rfl)
    refine ⟨.vBytes (Stack.Eval.invertBytes bs), evalUnaryOp_invert_eq ov bs rt hBO, ?_, trivial⟩
    change runOps [.opcode "OP_INVERT"] _ = _; rw [runOps_singleton_opcode, runOpcode_OP_INVERT _ _ _ _ _ _ _ hB]
  · simp at hTy; subst hTy
    obtain ⟨bs, hB, hBO⟩ := val_bytes_or_int ov .tInt hO (Or.inr rfl)
    refine ⟨.vBytes (Stack.Eval.invertBytes bs), evalUnaryOp_invert_eq ov bs rt hBO, ?_, trivial⟩
    change runOps [.opcode "OP_INVERT"] _ = _; rw [runOps_singleton_opcode, runOpcode_OP_INVERT _ _ _ _ _ _ _ hB]
  · cases hTy

section Pack
open Stack.Eval

/-- `OP_BIN2NUM` on any stack element that reads as the number `n`: a byte
string with that value (minimal or padded), or a numeric element. -/
theorem runOpcode_BIN2NUM_of_number (v : Value) (n : Int) (st alt : List Value) (o p pre)
    (h : (∃ b, asBytes? v = some b ∧ decodeMinimalLE b = n) ∨ v = .vBigint n) :
    runOpcode "OP_BIN2NUM"
      { stack := v :: st, altstack := alt, outputs := o, props := p, preimage := pre } =
    .ok { stack := .vBigint n :: st, altstack := alt, outputs := o, props := p, preimage := pre } := by
  rcases h with ⟨b, hb, rfl⟩ | rfl
  · simp [runOpcode, StackState.pop?, StackState.push, hb]
  · by_cases h0 : n = 0
    · subst h0
      simp [runOpcode, StackState.pop?, StackState.push, asBytes?, decodeMinimalLE_empty]
    · have hB : asBytes? (.vBigint n) = none := by
        unfold asBytes?; split <;> simp_all
      simp [runOpcode, StackState.pop?, StackState.push, hB]

/-- The opcodes of `pack(n)` leave the minimal encoding of `n`, whatever bytes
the number arrived as. The first case covers an unlocking argument with
padding, such as `0500` for 5 (#320). -/
theorem runOps_pack (v : Value) (n : Int) (st alt : List Value) (o p pre)
    (h : (∃ b, asBytes? v = some b ∧ decodeMinimalLE b = n) ∨ v = .vBigint n) :
    runOps [.opcode "OP_BIN2NUM", .opcode "OP_SIZE", .opcode "OP_NUM2BIN"]
      { stack := v :: st, altstack := alt, outputs := o, props := p, preimage := pre } =
    .ok { stack := .vBytes (encodeMinimalLE n) :: st, altstack := alt, outputs := o,
          props := p, preimage := pre } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  simp only [stepNonIf, runOpcode_BIN2NUM_of_number v n st alt o p pre h]
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have hS : ∀ (s : StackState), s.stack = .vBigint n :: st →
      runOpcode "OP_SIZE" s = .ok (s.push (.vBigint (encodeMinimalLE n).size)) := by
    intro s hs; simp [runOpcode, hs, asBytesNum?_vBigint]
  simp only [stepNonIf]; rw [hS _ rfl]
  dsimp only
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have hNN : ¬ (((encodeMinimalLE n).size : Int) < 0) := by omega
  simp [stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, hNN,
    num2binEncode?_minimal_size, runOps_nil]

end Pack

/-- Helper: 1-op / 0-op builtin execution on loaded stack arguments matches
`ANF.Eval.callBuiltin?`. -/
theorem step_call_simple_exec (func : String) (argTys : List ValType) (retTy : ValType)
    (hSig : simpleBuiltinSig? func = some (argTys, retTy))
    (argVs : List Value) (hMatch : StackMatchesTypes argVs argTys)
    (stk : StackState) (rest : List Value)
    (hStk : stk.stack = argVs.reverse ++ rest) :
    let ops : List StackOp := (Lower.builtinOpcode func).map (.opcode)
    (∃ v, ANF.Eval.callBuiltin? func argVs stk.preimage = .ok (some v) ∧
          runOps ops stk = .ok { stk with stack := v :: rest } ∧
          valMatchesType v retTy) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func argVs stk.preimage = .error e1 ∧
              runOps ops stk = .error e2) := by
  intro ops
  cases stk with | mk st alt =>
  simp only at hStk; subst hStk
  have hFunc :
      func = "sha256" ∨ func = "ripemd160" ∨ func = "hash160" ∨ func = "hash256" ∨
      func = "checkSig" ∨ func = "cat" ∨ func = "abs" ∨ func = "min" ∨
      func = "max" ∨ func = "within" ∨ func = "bool" ∨ func = "bin2num" ∨
      func = "num2bin" ∨ func = "int2str" ∨ func = "toByteString" ∨
      func = "pack" ∨ func = "unpack" := by
    unfold simpleBuiltinSig? at hSig
    split at hSig <;> simp_all
  rcases hFunc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    simp [simpleBuiltinSig?] at hSig
    obtain ⟨rfl, rfl⟩ := hSig
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_SHA256"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_RIPEMD160"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_HASH160"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with _ | _ | b | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_HASH256"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | ⟨v1, _ | _⟩⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with _ | _ | s | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | p | _ | _ <;> try exact False.elim hMatch.2
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_CHECKSIG"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | ⟨v1, _ | _⟩⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with _ | _ | a | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with _ | _ | b | _ | _ <;> try exact False.elim hMatch.2
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_CAT"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with i | _ | _ | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_ABS"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | ⟨v1, _ | _⟩⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.2
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_MIN"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | ⟨v1, _ | _⟩⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with a | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with b | _ | _ | _ | _ <;> try exact False.elim hMatch.2
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_MAX"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, _ | _⟩⟩⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with x | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with lo | _ | _ | _ | _ <;> try exact False.elim hMatch.2.1
    rcases v2 with hi | _ | _ | _ | _ <;> try exact False.elim hMatch.2.2
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_WITHIN"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with i | _ | _ | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_0NOTEQUAL"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_BIN2NUM"] _ = _; rw [runOps_singleton_opcode]; rfl
  · rcases argVs with _ | ⟨v0, _ | ⟨v1, _ | _⟩⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with n | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with target | _ | _ | _ | _ <;> try exact False.elim hMatch.2
    by_cases hNeg : target < 0
    · right
      refine ⟨.typeError "num2bin expects non-negative byte length",
              .typeError "OP_NUM2BIN expects non-negative size", ?_, ?_⟩
      · show (Except.bind (if target < 0 then Except.error (EvalError.typeError "num2bin expects non-negative byte length") else Except.ok target.toNat) _) = _
        simp only [hNeg, ↓reduceIte]; rfl
      · change runOps [.opcode "OP_NUM2BIN"] _ = _; rw [runOps_singleton_opcode]
        change (if target < 0 then _ else _) = _; simp only [hNeg, ↓reduceIte]
    · cases hEnc : Stack.num2binEncode? n target.toNat with
      | none =>
        right
        refine ⟨.typeError "num2bin value does not fit byte length",
                .unsupported "OP_NUM2BIN: value does not fit target size", ?_, ?_⟩
        · show (Except.bind (if target < 0 then Except.error (EvalError.typeError "num2bin expects non-negative byte length") else Except.ok target.toNat)
                  (fun size => match Stack.num2binEncode? n size with
                   | some out => Except.ok (some (Value.vBytes out))
                   | none => Except.error (EvalError.typeError "num2bin value does not fit byte length"))) = _
          simp only [hNeg, ↓reduceIte, Except.bind, hEnc]
        · change runOps [.opcode "OP_NUM2BIN"] _ = _; rw [runOps_singleton_opcode]
          change (if target < 0 then _ else match Stack.num2binEncode? n target.toNat with | some _ => _ | none => _) = _
          simp only [hNeg, ↓reduceIte, hEnc]
      | some out =>
        left; refine ⟨.vBytes out, ?_, ?_, trivial⟩
        · show (Except.bind (if target < 0 then Except.error (EvalError.typeError "num2bin expects non-negative byte length") else Except.ok target.toNat)
                  (fun size => match Stack.num2binEncode? n size with
                   | some out => Except.ok (some (Value.vBytes out))
                   | none => Except.error (EvalError.typeError "num2bin value does not fit byte length"))) = _
          simp only [hNeg, ↓reduceIte, Except.bind, hEnc]
        · change runOps [.opcode "OP_NUM2BIN"] _ = _; rw [runOps_singleton_opcode]
          change (if target < 0 then _ else match Stack.num2binEncode? n target.toNat with | some _ => _ | none => _) = _
          simp only [hNeg, ↓reduceIte, hEnc]; rfl
  · rcases argVs with _ | ⟨v0, _ | ⟨v1, _ | _⟩⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with n | _ | _ | _ | _ <;> try exact False.elim hMatch.1
    rcases v1 with target | _ | _ | _ | _ <;> try exact False.elim hMatch.2
    by_cases hNeg : target < 0
    · right
      refine ⟨.typeError "int2str expects non-negative byte length",
              .typeError "OP_NUM2BIN expects non-negative size", ?_, ?_⟩
      · show (Except.bind (if target < 0 then Except.error (EvalError.typeError "int2str expects non-negative byte length") else Except.ok target.toNat) _) = _
        simp only [hNeg, ↓reduceIte]; rfl
      · change runOps [.opcode "OP_NUM2BIN"] _ = _; rw [runOps_singleton_opcode]
        change (if target < 0 then _ else _) = _; simp only [hNeg, ↓reduceIte]
    · cases hEnc : Stack.num2binEncode? n target.toNat with
      | none =>
        right
        refine ⟨.typeError "int2str value does not fit byte length",
                .unsupported "OP_NUM2BIN: value does not fit target size", ?_, ?_⟩
        · show (Except.bind (if target < 0 then Except.error (EvalError.typeError "int2str expects non-negative byte length") else Except.ok target.toNat)
                  (fun size => match Stack.num2binEncode? n size with
                   | some out => Except.ok (some (Value.vBytes out))
                   | none => Except.error (EvalError.typeError "int2str value does not fit byte length"))) = _
          simp only [hNeg, ↓reduceIte, Except.bind, hEnc]
        · change runOps [.opcode "OP_NUM2BIN"] _ = _; rw [runOps_singleton_opcode]
          change (if target < 0 then _ else match Stack.num2binEncode? n target.toNat with | some _ => _ | none => _) = _
          simp only [hNeg, ↓reduceIte, hEnc]
      | some out =>
        left; refine ⟨.vBytes out, ?_, ?_, trivial⟩
        · show (Except.bind (if target < 0 then Except.error (EvalError.typeError "int2str expects non-negative byte length") else Except.ok target.toNat)
                  (fun size => match Stack.num2binEncode? n size with
                   | some out => Except.ok (some (Value.vBytes out))
                   | none => Except.error (EvalError.typeError "int2str value does not fit byte length"))) = _
          simp only [hNeg, ↓reduceIte, Except.bind, hEnc]
        · change runOps [.opcode "OP_NUM2BIN"] _ = _; rw [runOps_singleton_opcode]
          change (if target < 0 then _ else match Stack.num2binEncode? n target.toNat with | some _ => _ | none => _) = _
          simp only [hNeg, ↓reduceIte, hEnc]; rfl
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [] _ = _; exact Stack.Eval.runOps_nil _
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with i | _ | _ | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨.vBytes (Stack.encodeMinimalLE i), rfl, ?_, trivial⟩
    exact runOps_pack _ i rest alt _ _ _ (Or.inr rfl)
  · rcases argVs with _ | ⟨v0, _ | _⟩ <;> simp [StackMatchesTypes] at hMatch
    rcases v0 with _ | _ | bs | _ | _ <;> try exact False.elim hMatch
    left; refine ⟨_, rfl, ?_, trivial⟩
    change runOps [.opcode "OP_BIN2NUM"] _ = _; rw [runOps_singleton_opcode]; rfl

/-! ## Fast Per-Constructor Unfolding Lemmas (`lowerValueP` & `evalValueP`) -/

theorem lowerValueP_loadParam (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn n : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.loadParam n) rawSlots insideBranch arrayElems =
    (let (load, sm1) := Lower.loadRefLiveParam sm n idx lastUses outerProtected
     let sm2 := match sm1 with | _ :: rest => some bn :: rest | [] => [some bn]
     (load, sm2, localBindings)) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_loadProp_none (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn n : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (hd : sm.depth? n = none) (prop : ANFProperty)
    (hFind : props.find? (·.name = n) = some prop) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.loadProp n) rawSlots insideBranch arrayElems =
    (match prop.initialValue with
     | some iv => (Lower.emitConst iv, sm.push bn, localBindings)
     | none =>
         let ctorProps := props.filter (·.initialValue.isNone)
         let paramIndex := (ctorProps.findIdx? (·.name = n)).getD 0
         ([.placeholder paramIndex n], sm.push bn, localBindings)) := by
  unfold Lower.lowerValueP
  simp only [hd, hFind]
  rfl

theorem lowerValueP_loadConst_int (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (i : Int) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.loadConst (.int i)) rawSlots insideBranch arrayElems =
    ([.push (.bigint i)], sm.push bn, localBindings) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_loadConst_bool (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (bv : Bool) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.loadConst (.bool bv)) rawSlots insideBranch arrayElems =
    ([.push (.bool bv)], sm.push bn, localBindings) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_loadConst_bytes (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (bs : ByteArray) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.loadConst (.bytes bs)) rawSlots insideBranch arrayElems =
    ([.push (.bytes bs)], sm.push bn, localBindings) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_loadConst_refAlias (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn n : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) {d : Nat} (hd : sm.depth? n = some d) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.loadConst (.refAlias n)) rawSlots insideBranch arrayElems =
    (let consume :=
       Lower.listContains localBindings n
       && !Lower.listContains outerProtected n
       && Lower.isLastUse lastUses n idx
     let (load, sm1) := Lower.bringToTop sm n consume
     let sm2 := match sm1 with | _ :: rest => some bn :: rest | [] => [some bn]
     (load, sm2, localBindings)) := by
  unfold Lower.lowerValueP
  simp only [hd, ↓reduceIte]
  rfl

theorem lowerValueP_binOp (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn op l r : String) (rt : Option String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.binOp op l r rt) rawSlots insideBranch arrayElems =
    (let p1 := Lower.loadRefOperand sm l [l, r] idx lastUses outerProtected
     let p2 := Lower.loadRefOperand p1.2 r [l, r] idx lastUses outerProtected
     let base : List StackOp := [.opcode (Lower.binopOpcode op rt)]
     let opOps : List StackOp := if op == "!==" then base ++ [.opcode "OP_NOT"] else base
     ((p1.1 ++ p2.1) ++ opOps, (p2.2.popN 2).push bn, localBindings)) := by
  unfold Lower.lowerValueP
  simp only [Lower.normalizeRaw, ite_self, List.append_assoc]
  by_cases hN : op == "!==" <;> simp only [hN, Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_unaryOp (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn op operand : String) (rt : Option String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.unaryOp op operand rt) rawSlots insideBranch arrayElems =
    (let p1 := Lower.loadRefLive sm operand idx lastUses outerProtected
     (p1.1 ++ [.opcode (Lower.unaryOpcode op)], (p1.2.popN 1).push bn, localBindings)) := by
  unfold Lower.lowerValueP
  simp only [Lower.normalizeRaw, ite_self]

theorem lowerValueP_assert (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn ref : String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.assert ref) rawSlots insideBranch arrayElems =
    (let p1 := Lower.loadRefLive sm ref idx lastUses outerProtected
     (p1.1 ++ [.opcode "OP_VERIFY"], p1.2.popN 1, localBindings)) := by
  unfold Lower.lowerValueP
  simp only [Lower.normalizeRaw]

theorem evalValueP_loadParam (methods : List ANFMethod) (s : ANF.Eval.State) (n : String) :
    ANF.Eval.evalValueP methods s (.loadParam n) =
    (match s.lookupParam n with | some v => .ok (v, s) | none => .error (.unboundName n)) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValueP_loadProp (methods : List ANFMethod) (s : ANF.Eval.State) (n : String) :
    ANF.Eval.evalValueP methods s (.loadProp n) =
    (match s.lookupProp n with | some v => .ok (v, s) | none => .error (.unboundProperty n)) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValueP_loadConst_int (methods : List ANFMethod) (s : ANF.Eval.State) (i : Int) :
    ANF.Eval.evalValueP methods s (.loadConst (.int i)) = .ok (.vBigint i, s) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValueP_loadConst_bool (methods : List ANFMethod) (s : ANF.Eval.State) (b : Bool) :
    ANF.Eval.evalValueP methods s (.loadConst (.bool b)) = .ok (.vBool b, s) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValueP_loadConst_bytes (methods : List ANFMethod) (s : ANF.Eval.State) (bs : ByteArray) :
    ANF.Eval.evalValueP methods s (.loadConst (.bytes bs)) = .ok (.vBytes bs, s) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValueP_loadConst_refAlias (methods : List ANFMethod) (s : ANF.Eval.State) (n : String) :
    ANF.Eval.evalValueP methods s (.loadConst (.refAlias n)) =
    (do let v ← ANF.Eval.lookupRef s n; return (v, s)) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValueP_binOp (methods : List ANFMethod) (s : ANF.Eval.State)
    (op l r : String) (rt : Option String) :
    ANF.Eval.evalValueP methods s (.binOp op l r rt) =
    (do let lv ← ANF.Eval.lookupRef s l
        let rv ← ANF.Eval.lookupRef s r
        let res ← ANF.Eval.evalBinOp op lv rv rt
        return (res, s)) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValueP_unaryOp (methods : List ANFMethod) (s : ANF.Eval.State)
    (op operand : String) (rt : Option String) :
    ANF.Eval.evalValueP methods s (.unaryOp op operand rt) =
    (do let v ← ANF.Eval.lookupRef s operand
        let res ← ANF.Eval.evalUnaryOp op v rt
        return (res, s)) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValueP_assert (methods : List ANFMethod) (s : ANF.Eval.State) (ref : String) :
    ANF.Eval.evalValueP methods s (.assert ref) =
    (do let v ← ANF.Eval.lookupRef s ref
        match v with
        | .vBool true  => return (.vBool true, s)
        | .vBool false => .error .assertFailed
        | _            => .error (.typeError "assert expects boolean")) := by
  unfold ANF.Eval.evalValueP; rfl

theorem evalValueP_call (methods : List ANFMethod) (s : ANF.Eval.State)
    (func : String) (args : List String) :
    ANF.Eval.evalValueP methods s (.call func args) =
    (do let argVals ← args.mapM (ANF.Eval.lookupRef s)
        match ← ANF.Eval.callBuiltin? func argVals s.txCtx with
        | some v => return (v, s)
        | none => .error (.unsupported s!"builtin {func} (axiomatized — see Crypto)")) := by
  unfold ANF.Eval.evalValueP; rfl

theorem checkArgsLive_length (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    ∀ xs ts sm sm1, checkArgsLive idx lastUses outerProtected allArgs Γ xs ts sm = some sm1 → xs.length = ts.length
  | [], [], _, _, _ => rfl
  | _ :: xs, _ :: ts, sm, sm1, h => by
      unfold checkArgsLive at h
      split at h
      · split at h
        · exact congrArg Nat.succ (checkArgsLive_length idx lastUses outerProtected allArgs Γ xs ts _ sm1 h)
        · cases h
      · cases h
  | [], _ :: _, _, _, h => by cases h
  | _ :: _, [], _, _, h => by cases h

theorem simpleBuiltinSig?_arity {func : String} {argTys : List ValType} {retTy : ValType}
    (hSig : simpleBuiltinSig? func = some (argTys, retTy)) :
    argTys.length = 1 ∨ argTys.length = 2 ∨ argTys.length = 3 := by
  unfold simpleBuiltinSig? at hSig
  split at hSig
  all_goals
    try (cases hSig; first | exact Or.inl rfl | exact Or.inr (Or.inl rfl) | exact Or.inr (Or.inr rfl))
    try cases hSig

/-! ## Single-Binding Compositional Simulation (`sim_step`) -/

/-- Helper: `StackInv` after popping `k` values off `stk.stack` and pushing a
fresh binding `bn ↦ v`. -/
private theorem stackInv_popN_push_fresh {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StackInv sm anf stk) (k : Nat) (bn : String) (v : Value) (rest : List Value)
    (hDrop : stk.stack.drop k = rest)
    (hFresh : freshForStackMap (sm.popN k) bn = true) :
    StackInv ((sm.popN k).push bn) (anf.addBinding bn v) { stk with stack := v :: rest } := by
  have hPop := stackInv_popN hInv k
  have hPush := stackInv_addBinding_push hPop bn v hFresh
  simpa [StackState.push, hDrop] using hPush

/-- **General single-binding simulation theorem.**

Whenever `checkStraightLineBinding` accepts `b` producing `(sm', Γ')`, running
`ANF.Eval.evalValueP` + `addBinding` and running `Lower.lowerValueP`'s emitted
ops agree via `SimResult`, AND `localBindings` is returned unchanged. -/
theorem sim_step (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm sm' : StackMap) (Γ Γ' : List (String × ValType))
    (anf : ANF.Eval.State) (stk : StackState) (b : ANFBinding)
    (hInv : StackInv sm anf stk)
    (hT : TypedEnv Γ anf)
    (hProps : PropsMatch props anf)
    (hParams : ParamsBound paramNames anf)
    (hChk : checkStraightLineBinding props paramNames idx lastUses outerProtected localBindings sm Γ b = some (sm', Γ')) :
    let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm b.name b.value rawSlots insideBranch arrayElems
    res.2.1 = sm' ∧
    res.2.2 = localBindings ∧
    SimResult props paramNames sm' Γ'
      (do let (v, s') ← ANF.Eval.evalValueP progMethods anf b.value; return s'.addBinding b.name v)
      (runOps res.1 stk) := by
  intro res
  rcases b with ⟨bn, val, loc⟩
  unfold checkStraightLineBinding at hChk
  dsimp only [ANFBinding.name, ANFBinding.value] at hChk
  cases hBnParam : paramNames.contains bn with
  | true => simp only [hBnParam, ↓reduceIte] at hChk; cases hChk
  | false =>
    have hBnNotParam : !(paramNames.contains bn) = true := by rw [hBnParam]; rfl
    simp only [hBnParam, Bool.false_eq_true, ↓reduceIte] at hChk
    cases val with
    | loadParam n =>
        cases hnParam : paramNames.contains n with
        | false => simp only [hnParam, Bool.not_false, ↓reduceIte] at hChk; cases hChk
        | true =>
          simp only [hnParam, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hd : sm.depth? n with
          | none => simp only [hd] at hChk; cases hChk
          | some d =>
              cases ht : lookupType Γ n with
              | none => simp only [hd, ht] at hChk; cases hChk
              | some t =>
                  simp only [hd, ht] at hChk
                  obtain ⟨v, hRes, hMatch⟩ := hT n t ht
                  have ⟨hNoBind, hHasParam⟩ := hParams n (List.contains_iff_mem.mp hnParam)
                  have hParam : anf.lookupParam n = some v := by
                    unfold ANF.Eval.State.resolveRef at hRes
                    rw [hNoBind] at hRes
                    cases hp : anf.lookupParam n with
                    | some vp => simp [hp] at hRes; subst hRes; rfl
                    | none => simp [hp] at hHasParam
                  obtain ⟨stk1, hRun1, hHead1, _, _, _, _, _, hInv1⟩ :=
                    runOps_bringToTop (!Lower.listContains outerProtected n && Lower.isLastUse lastUses n idx)
                      hInv hd hRes
                  cases hSm1 : (Lower.loadRefLiveParam sm n idx lastUses outerProtected).2 with
                  | nil => simp only [hSm1] at hChk; cases hChk
                  | cons s0 smRest =>
                      simp only [hSm1] at hChk
                      by_cases hFr : freshForStackMap smRest bn = true
                      · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                        obtain ⟨rfl, rfl⟩ := hChk
                        have hLow : res = ((Lower.loadRefLiveParam sm n idx lastUses outerProtected).1,
                            some bn :: smRest, localBindings) := by
                          dsimp only [res, ANFBinding.name, ANFBinding.value]
                          rw [lowerValueP_loadParam]
                          simp only [hSm1]
                        rw [hLow]
                        refine ⟨rfl, rfl, Or.inl ?_⟩
                        cases hStk1 : stk1.stack with
                        | nil => simp [hStk1] at hHead1
                        | cons v0 stkRest =>
                            simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                            subst hHead1
                            have hInv1' : StackInv (s0 :: smRest) anf stk1 := by
                              unfold Lower.loadRefLiveParam at hSm1
                              rw [← hSm1]; exact hInv1
                            refine ⟨anf.addBinding bn v0, stk1, ?_, hRun1,
                              stackInv_renameTop hInv1' hStk1 bn hFr,
                              typedEnv_addBinding hT bn v0 t hMatch,
                              propsMatch_addBinding hProps bn v0,
                              paramsBound_addBinding hParams bn v0 hBnNotParam⟩
                            dsimp only [ANFBinding.name, ANFBinding.value]
                            rw [evalValueP_loadParam]
                            simp [hParam, Bind.bind, Except.bind, Pure.pure, Except.pure]
                      · simp only [hFr] at hChk; cases hChk
    | loadProp n =>
        cases hd : sm.depth? n with
        | some _ => simp only [hd] at hChk; cases hChk
        | none =>
            simp only [hd] at hChk
            cases hFind : props.find? (·.name = n) with
            | none => simp only [hFind] at hChk; cases hChk
            | some prop =>
                simp only [hFind] at hChk
                by_cases hFr : freshForStackMap sm bn = true
                · simp only [hFr, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                  have hPM := hProps n prop hFind
                  cases hIV : prop.initialValue with
                  | some iv =>
                      simp only [hIV] at hChk hPM
                      obtain ⟨v, hvConst, hvProp⟩ := hPM
                      cases hTy : constValType? iv with
                      | none => simp only [hTy] at hChk; cases hChk
                      | some t =>
                          simp only [hTy, Option.some.injEq, Prod.mk.injEq] at hChk
                          obtain ⟨rfl, rfl⟩ := hChk
                          have hLow : res = (Lower.emitConst iv, sm.push bn, localBindings) := by
                            dsimp only [res, ANFBinding.name, ANFBinding.value]
                            rw [lowerValueP_loadProp_none _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd prop hFind, hIV]
                          rw [hLow]
                          refine ⟨rfl, rfl, Or.inl ?_⟩
                          have hMatch := constVal?_matches_type hvConst hTy
                          have hRunConst : runOps (Lower.emitConst iv) stk = .ok (stk.push v) := by
                            cases iv <;> simp [constVal?, constValType?] at hvConst hTy
                            all_goals
                              subst hvConst
                              simp [Lower.emitConst, runOps, stepNonIf, StackState.push]
                          refine ⟨anf.addBinding bn v, stk.push v, ?_, hRunConst,
                            stackInv_addBinding_push hInv bn v hFr,
                            typedEnv_addBinding hT bn v t hMatch,
                            propsMatch_addBinding hProps bn v,
                            paramsBound_addBinding hParams bn v hBnNotParam⟩
                          dsimp only [ANFBinding.name, ANFBinding.value]
                          rw [evalValueP_loadProp]
                          simp [hvProp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                  | none =>
                      simp only [hIV, Option.some.injEq, Prod.mk.injEq] at hChk hPM
                      obtain ⟨rfl, rfl⟩ := hChk
                      let ctorProps := props.filter (·.initialValue.isNone)
                      let paramIndex := (ctorProps.findIdx? (·.name = n)).getD 0
                      have hLow : res = ([.placeholder paramIndex n], sm.push bn, localBindings) := by
                        dsimp only [res, ANFBinding.name, ANFBinding.value]
                        rw [lowerValueP_loadProp_none _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd prop hFind, hIV]
                      rw [hLow]
                      refine ⟨rfl, rfl, Or.inl ?_⟩
                      have hRunPh : runOps [.placeholder paramIndex n] stk = .ok (stk.push (.vBigint 0)) := by
                        simp [runOps, stepNonIf]
                      refine ⟨anf.addBinding bn (.vBigint 0), stk.push (.vBigint 0), ?_, hRunPh,
                        stackInv_addBinding_push hInv bn (.vBigint 0) hFr,
                        typedEnv_addBinding hT bn (.vBigint 0) .tInt trivial,
                        propsMatch_addBinding hProps bn (.vBigint 0),
                        paramsBound_addBinding hParams bn (.vBigint 0) hBnNotParam⟩
                      dsimp only [ANFBinding.name, ANFBinding.value]
                      rw [evalValueP_loadProp]
                      simp [hPM, Bind.bind, Except.bind, Pure.pure, Except.pure]
                · simp only [hFr, Bool.not_false, ↓reduceIte] at hChk; cases hChk
    | loadConst c =>
        cases c with
        | int i =>
            by_cases hFr : freshForStackMap sm bn = true
            · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨rfl, rfl⟩ := hChk
              have hLow : res = ([.push (.bigint i)], sm.push bn, localBindings) :=
                lowerValueP_loadConst_int ..
              rw [hLow]
              refine ⟨rfl, rfl, Or.inl ?_⟩
              refine ⟨anf.addBinding bn (.vBigint i), stk.push (.vBigint i),
                by dsimp only [ANFBinding.name, ANFBinding.value]; rw [evalValueP_loadConst_int]; rfl,
                by simp [runOps, stepNonIf],
                stackInv_addBinding_push hInv bn (.vBigint i) hFr,
                typedEnv_addBinding hT bn (.vBigint i) .tInt trivial,
                propsMatch_addBinding hProps bn (.vBigint i),
                paramsBound_addBinding hParams bn (.vBigint i) hBnNotParam⟩
            · simp only [hFr] at hChk; cases hChk
        | bool bv =>
            by_cases hFr : freshForStackMap sm bn = true
            · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨rfl, rfl⟩ := hChk
              have hLow : res = ([.push (.bool bv)], sm.push bn, localBindings) :=
                lowerValueP_loadConst_bool ..
              rw [hLow]
              refine ⟨rfl, rfl, Or.inl ?_⟩
              refine ⟨anf.addBinding bn (.vBool bv), stk.push (.vBool bv),
                by dsimp only [ANFBinding.name, ANFBinding.value]; rw [evalValueP_loadConst_bool]; rfl,
                by simp [runOps, stepNonIf],
                stackInv_addBinding_push hInv bn (.vBool bv) hFr,
                typedEnv_addBinding hT bn (.vBool bv) .tBool trivial,
                propsMatch_addBinding hProps bn (.vBool bv),
                paramsBound_addBinding hParams bn (.vBool bv) hBnNotParam⟩
            · simp only [hFr] at hChk; cases hChk
        | bytes bs =>
            by_cases hFr : freshForStackMap sm bn = true
            · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨rfl, rfl⟩ := hChk
              have hLow : res = ([.push (.bytes bs)], sm.push bn, localBindings) :=
                lowerValueP_loadConst_bytes ..
              rw [hLow]
              refine ⟨rfl, rfl, Or.inl ?_⟩
              refine ⟨anf.addBinding bn (.vBytes bs), stk.push (.vBytes bs),
                by dsimp only [ANFBinding.name, ANFBinding.value]; rw [evalValueP_loadConst_bytes]; rfl,
                by simp [runOps, stepNonIf],
                stackInv_addBinding_push hInv bn (.vBytes bs) hFr,
                typedEnv_addBinding hT bn (.vBytes bs) .tBytes trivial,
                propsMatch_addBinding hProps bn (.vBytes bs),
                paramsBound_addBinding hParams bn (.vBytes bs) hBnNotParam⟩
            · simp only [hFr] at hChk; cases hChk
        | thisRef => cases hChk
        | refAlias n =>
            cases hd : sm.depth? n with
            | none => simp only [hd] at hChk; cases hChk
            | some d =>
                cases ht : lookupType Γ n with
                | none => simp only [hd, ht] at hChk; cases hChk
                | some t =>
                    simp only [hd, ht] at hChk
                    let consume :=
                      Lower.listContains localBindings n
                      && !Lower.listContains outerProtected n
                      && Lower.isLastUse lastUses n idx
                    obtain ⟨v, hRes, hMatch⟩ := hT n t ht
                    obtain ⟨stk1, hRun1, hHead1, _, _, _, _, _, hInv1⟩ :=
                      runOps_bringToTop consume hInv hd hRes
                    cases hSm1 : (Lower.bringToTop sm n consume).2 with
                    | nil => simp only [consume, hSm1] at hChk; cases hChk
                    | cons s0 smRest =>
                        simp only [consume, hSm1] at hChk
                        by_cases hFr : freshForStackMap smRest bn = true
                        · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                          obtain ⟨rfl, rfl⟩ := hChk
                          have hLow : res = ((Lower.bringToTop sm n consume).1,
                              some bn :: smRest, localBindings) := by
                            dsimp only [res, ANFBinding.name, ANFBinding.value]
                            rw [lowerValueP_loadConst_refAlias _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd]
                            simp only [consume, hSm1]
                          rw [hLow]
                          refine ⟨rfl, rfl, Or.inl ?_⟩
                          cases hStk1 : stk1.stack with
                          | nil => simp [hStk1] at hHead1
                          | cons v0 stkRest =>
                              simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                              subst hHead1
                              have hInv1' : StackInv (s0 :: smRest) anf stk1 := by
                                rw [← hSm1]; exact hInv1
                              refine ⟨anf.addBinding bn v0, stk1, ?_, hRun1,
                                stackInv_renameTop hInv1' hStk1 bn hFr,
                                typedEnv_addBinding hT bn v0 t hMatch,
                                propsMatch_addBinding hProps bn v0,
                                paramsBound_addBinding hParams bn v0 hBnNotParam⟩
                              dsimp only [ANFBinding.name, ANFBinding.value]
                              rw [evalValueP_loadConst_refAlias]
                              simp [ANF.Eval.lookupRef, hRes,
                                Bind.bind, Except.bind, Pure.pure, Except.pure]
                        · simp only [hFr] at hChk; cases hChk
    | binOp op l r rt =>
        cases hdl : sm.depth? l with
        | none => simp only [hdl] at hChk; cases hChk
        | some dl =>
            cases htl : lookupType Γ l with
            | none => simp only [hdl, htl] at hChk; cases hChk
            | some tl =>
                cases htr : lookupType Γ r with
                | none => simp only [hdl, htl, htr] at hChk; cases hChk
                | some tr =>
                    simp only [hdl, htl, htr] at hChk
                    let p1 := Lower.loadRefOperand sm l [l, r] idx lastUses outerProtected
                    cases hdr : p1.2.depth? r with
                    | none => simp only [p1, hdr] at hChk; cases hChk
                    | some dr =>
                        cases hResT : binOpResultType? op tl tr rt with
                        | none => simp only [p1, hdr, hResT] at hChk; cases hChk
                        | some resT =>
                            simp only [p1, hdr, hResT] at hChk
                            let p2 := Lower.loadRefOperand p1.2 r [l, r] idx lastUses outerProtected
                            by_cases hFr : freshForStackMap (p2.2.popN 2) bn = true
                            · simp only [p2, p1, hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                              obtain ⟨rfl, rfl⟩ := hChk
                              let opBase : List StackOp := [.opcode (Lower.binopOpcode op rt)]
                              let opOps : List StackOp := if op == "!==" then opBase ++ [.opcode "OP_NOT"] else opBase
                              have hLow : res = ((p1.1 ++ p2.1) ++ opOps, (p2.2.popN 2).push bn, localBindings) :=
                                lowerValueP_binOp ..
                              rw [hLow]
                              refine ⟨rfl, rfl, ?_⟩
                              obtain ⟨lv, hResL, hMatchL⟩ := hT l tl htl
                              obtain ⟨rv, hResR, hMatchR⟩ := hT r tr htr
                              obtain ⟨stk2, rest, hRun12, hStk2, hInv2⟩ :=
                                load_two_operands idx lastUses outerProtected hInv hdl hResL hdr hResR
                              have hExec := step_binOp_exec op rt lv rv tl tr resT hMatchL hMatchR hResT stk2 rest hStk2
                              rw [Stack.Eval.runOps_append, hRun12]
                              change SimResult _ _ _ _ _ (runOps opOps stk2)
                              rcases hExec with ⟨v, hAnfOp, hStkOp, hMatchV⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                              · left
                                refine ⟨anf.addBinding bn v, { stk2 with stack := v :: rest }, ?_, hStkOp, ?_,
                                  typedEnv_addBinding hT bn v resT hMatchV,
                                  propsMatch_addBinding hProps bn v,
                                  paramsBound_addBinding hParams bn v hBnNotParam⟩
                                · dsimp only [ANFBinding.name, ANFBinding.value]
                                  rw [evalValueP_binOp]
                                  simp [ANF.Eval.lookupRef, hResL, hResR, hAnfOp,
                                    Bind.bind, Except.bind, Pure.pure, Except.pure]
                                · exact stackInv_popN_push_fresh hInv2 2 bn v rest (by simp [hStk2]) hFr
                              · right
                                refine ⟨e1, e2, ?_, hStkErr⟩
                                dsimp only [ANFBinding.name, ANFBinding.value]
                                rw [evalValueP_binOp]
                                simp [ANF.Eval.lookupRef, hResL, hResR, hAnfErr,
                                  Bind.bind, Except.bind]
                            · simp only [p2, p1] at hFr
                              simp only [hFr] at hChk; cases hChk
    | unaryOp op operand rt =>
        cases hdo : sm.depth? operand with
        | none => simp only [hdo] at hChk; cases hChk
        | some d =>
            cases hto : lookupType Γ operand with
            | none => simp only [hdo, hto] at hChk; cases hChk
            | some to =>
                cases hResT : unaryOpResultType? op to with
                | none => simp only [hdo, hto, hResT] at hChk; cases hChk
                | some resT =>
                    simp only [hdo, hto, hResT] at hChk
                    let p1 := Lower.loadRefLive sm operand idx lastUses outerProtected
                    by_cases hFr : freshForStackMap (p1.2.popN 1) bn = true
                    · simp only [p1, hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                      obtain ⟨rfl, rfl⟩ := hChk
                      have hLow : res = (p1.1 ++ [.opcode (Lower.unaryOpcode op)], (p1.2.popN 1).push bn, localBindings) :=
                        lowerValueP_unaryOp ..
                      rw [hLow]
                      refine ⟨rfl, rfl, Or.inl ?_⟩
                      obtain ⟨ov, hResO, hMatchO⟩ := hT operand to hto
                      obtain ⟨stk1, hRun1, hHead1, _, _, _, _, _, hInv1⟩ :=
                        runOps_bringToTop (!Lower.listContains outerProtected operand && Lower.isLastUse lastUses operand idx)
                          hInv hdo hResO
                      cases hStk1 : stk1.stack with
                      | nil => simp [hStk1] at hHead1
                      | cons v0 rest =>
                          simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                          subst hHead1
                          obtain ⟨v, hAnfOp, hStkOp, hMatchV⟩ :=
                            step_unaryOp_exec op rt v0 to resT hMatchO hResT stk1 rest hStk1
                          rw [Stack.Eval.runOps_append]
                          dsimp only [p1, Lower.loadRefLive]
                          rw [hRun1]
                          refine ⟨anf.addBinding bn v, { stk1 with stack := v :: rest }, ?_, hStkOp, ?_,
                            typedEnv_addBinding hT bn v resT hMatchV,
                            propsMatch_addBinding hProps bn v,
                            paramsBound_addBinding hParams bn v hBnNotParam⟩
                          · dsimp only [ANFBinding.name, ANFBinding.value]
                            rw [evalValueP_unaryOp]
                            simp [ANF.Eval.lookupRef, hResO, hAnfOp,
                              Bind.bind, Except.bind, Pure.pure, Except.pure]
                          · exact stackInv_popN_push_fresh hInv1 1 bn v rest (by simp [hStk1]) hFr
                    · simp only [p1] at hFr
                      simp only [hFr, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
    | assert ref =>
        cases hdr : sm.depth? ref with
        | none => simp only [hdr] at hChk; cases hChk
        | some d =>
            cases htr : lookupType Γ ref with
            | none => simp only [hdr, htr] at hChk; cases hChk
            | some tr =>
                cases tr with
                | tInt => simp only [hdr, htr] at hChk; cases hChk
                | tBytes => simp only [hdr, htr] at hChk; cases hChk
                | tBool =>
                    simp only [hdr, htr] at hChk
                    let p1 := Lower.loadRefLive sm ref idx lastUses outerProtected
                    by_cases hFr : freshForStackMap (p1.2.popN 1) bn = true
                    · simp only [p1, hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                      obtain ⟨rfl, rfl⟩ := hChk
                      have hLow : res = (p1.1 ++ [.opcode "OP_VERIFY"], p1.2.popN 1, localBindings) :=
                        lowerValueP_assert ..
                      rw [hLow]
                      refine ⟨rfl, rfl, ?_⟩
                      obtain ⟨rv, hResR, hMatchR⟩ := hT ref .tBool htr
                      obtain ⟨stk1, hRun1, hHead1, _, _, _, _, _, hInv1⟩ :=
                        runOps_bringToTop (!Lower.listContains outerProtected ref && Lower.isLastUse lastUses ref idx)
                          hInv hdr hResR
                      cases hStk1 : stk1.stack with
                      | nil => simp [hStk1] at hHead1
                      | cons v0 rest =>
                          simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                          subst hHead1
                          cases v0 with
                          | vBool bv =>
                              rw [Stack.Eval.runOps_append]
                              dsimp only [p1, Lower.loadRefLive]
                              rw [hRun1]
                              cases bv with
                              | true =>
                                  left
                                  refine ⟨anf.addBinding bn (.vBool true), { stk1 with stack := rest }, ?_, ?_, ?_,
                                    typedEnv_addBinding hT bn (.vBool true) .tBool trivial,
                                    propsMatch_addBinding hProps bn (.vBool true),
                                    paramsBound_addBinding hParams bn (.vBool true) hBnNotParam⟩
                                  · dsimp only [ANFBinding.name, ANFBinding.value]
                                    rw [evalValueP_assert]
                                    simp [ANF.Eval.lookupRef, hResR,
                                      Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · dsimp only; rw [runOps_singleton_opcode]
                                    cases stk1 with | mk st alt => simp only at hStk1; subst hStk1; rfl
                                  · have hPop := stackInv_popN hInv1 1
                                    refine ⟨by simpa [hStk1] using hPop.lenEq, ?_, hInv1.txCtxEq⟩
                                    intro i nm hi
                                    have hNe : nm ≠ bn := by
                                      intro heq; subst heq
                                      exact (freshForStackMap_iff.mp hFr i) hi
                                    rw [resolveRef_addBinding_ne anf bn nm (.vBool true) hNe]
                                    have hSlot := hPop.slotEq i nm hi
                                    simpa [hStk1] using hSlot
                              | false =>
                                  right
                                  refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
                                  · dsimp only [ANFBinding.name, ANFBinding.value]
                                    rw [evalValueP_assert]
                                    simp [ANF.Eval.lookupRef, hResR,
                                      Bind.bind, Except.bind]
                                  · dsimp only; rw [runOps_singleton_opcode]
                                    cases stk1 with | mk st alt => simp only at hStk1; subst hStk1; rfl
                          | vBigint _ | vBytes _ | vOpaque _ | vThis => exact False.elim hMatchR
                    · simp only [p1] at hFr
                      simp only [hFr, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
    | call func args =>
        cases hSig : simpleBuiltinSig? func with
        | none => simp [hSig] at hChk
        | some sig =>
            rcases sig with ⟨argTys, retTy⟩
            simp only [hSig] at hChk
            cases hArgs : checkArgsLive idx lastUses outerProtected args Γ args argTys sm with
            | none => simp [hArgs] at hChk
            | some sm1 =>
                simp only [hArgs] at hChk
                by_cases hFr : freshForStackMap (sm1.popN args.length) bn = true
                · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                  obtain ⟨rfl, rfl⟩ := hChk
                  have hLowCall := lowerValueP_call_simple progMethods props budget idx lastUses
                    outerProtected localBindings constInts sm bn func args rawSlots insideBranch
                    arrayElems hSig
                  -- Dispatch on arity (1, 2, or 3) from `simpleBuiltinSig?`
                  have hArity := simpleBuiltinSig?_arity hSig
                  have hArgsLen := checkArgsLive_length idx lastUses outerProtected args Γ args argTys sm sm1 hArgs
                  rcases hArity with hLen1 | hLen2 | hLen3
                  · -- Arity 1
                    rcases argTys with _ | ⟨t0, _ | _⟩ <;> try (simp at hLen1)
                    rcases args with _ | ⟨a0, _ | _⟩ <;> try (simp at hArgsLen)
                    unfold checkArgsLive at hArgs
                    cases hd0 : sm.depth? a0 with
                    | none => simp only [hd0] at hArgs; cases hArgs
                    | some d0 =>
                        cases ht0 : lookupType Γ a0 with
                        | none => simp only [hd0, ht0] at hArgs; cases hArgs
                        | some t0' =>
                            simp only [hd0, ht0] at hArgs
                            by_cases hEq0 : t0' = t0
                            · subst hEq0
                              simp only [↓reduceIte, checkArgsLive, Option.some.injEq] at hArgs
                              subst hArgs
                              let p1 := Lower.loadRefOperand sm a0 [a0] idx lastUses outerProtected
                              have hLow : res = (p1.1 ++ (Lower.builtinOpcode func).map (.opcode),
                                  (p1.2.popN 1).push bn, localBindings) := by
                                dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [hLowCall]
                                simp only [Lower.lowerArgsLive, List.append_nil, List.length_singleton, p1]
                              rw [hLow]
                              refine ⟨rfl, rfl, ?_⟩
                              obtain ⟨v0, hRes0, hMatch0⟩ := hT a0 t0' ht0
                              obtain ⟨stk1, hRun1, hHead1, _, _, _, _, _, hInv1⟩ :=
                                runOps_bringToTop (Lower.operandConsume lastUses outerProtected a0 [a0] idx)
                                  hInv hd0 hRes0
                              cases hStk1 : stk1.stack with
                              | nil => simp [hStk1] at hHead1
                              | cons x0 rest =>
                                  simp only [hStk1, List.head?_cons, Option.some.injEq] at hHead1
                                  subst hHead1
                                  have hExec := step_call_simple_exec func [t0'] retTy hSig [x0]
                                    ⟨hMatch0, trivial⟩ stk1 rest (by simpa using hStk1)
                                  rw [Stack.Eval.runOps_append]
                                  dsimp only [p1, Lower.loadRefOperand]
                                  rw [hRun1]
                                  rcases hExec with ⟨v, hAnfC, hStkC, hMatchV⟩ | ⟨e1, e2, hAnfE, hStkE⟩
                                  · left
                                    refine ⟨anf.addBinding bn v, { stk1 with stack := v :: rest }, ?_, hStkC, ?_,
                                      typedEnv_addBinding hT bn v retTy hMatchV,
                                      propsMatch_addBinding hProps bn v,
                                      paramsBound_addBinding hParams bn v hBnNotParam⟩
                                    · dsimp only [ANFBinding.name, ANFBinding.value]; rw [evalValueP_call]
                                      simp [ANF.Eval.lookupRef, hRes0, hInv1.txCtxEq, hAnfC,
                                        Bind.bind, Except.bind, Pure.pure, Except.pure]
                                    · exact stackInv_popN_push_fresh hInv1 1 bn v rest (by simp [hStk1]) hFr
                                  · right
                                    refine ⟨e1, e2, ?_, hStkE⟩
                                    dsimp only [ANFBinding.name, ANFBinding.value]; rw [evalValueP_call]
                                    simp [ANF.Eval.lookupRef, hRes0, hInv1.txCtxEq, hAnfE,
                                      Bind.bind, Except.bind, Pure.pure, Except.pure]
                            · simp only [hEq0, ↓reduceIte] at hArgs; cases hArgs
                  · -- Arity 2
                    rcases argTys with _ | ⟨t0, _ | ⟨t1, _ | _⟩⟩ <;> try (simp at hLen2)
                    rcases args with _ | ⟨a0, _ | ⟨a1, _ | _⟩⟩ <;> try (simp at hArgsLen)
                    unfold checkArgsLive at hArgs
                    cases hd0 : sm.depth? a0 with
                    | none => simp only [hd0] at hArgs; cases hArgs
                    | some d0 =>
                        cases ht0 : lookupType Γ a0 with
                        | none => simp only [hd0, ht0] at hArgs; cases hArgs
                        | some t0' =>
                            simp only [hd0, ht0] at hArgs
                            by_cases hEq0 : t0' = t0
                            · subst hEq0
                              simp only [↓reduceIte] at hArgs
                              let p1 := Lower.loadRefOperand sm a0 [a0, a1] idx lastUses outerProtected
                              unfold checkArgsLive at hArgs
                              cases hd1 : p1.2.depth? a1 with
                              | none => simp only [p1, hd1] at hArgs; cases hArgs
                              | some d1 =>
                                  cases ht1 : lookupType Γ a1 with
                                  | none => simp only [p1, hd1, ht1] at hArgs; cases hArgs
                                  | some t1' =>
                                      simp only [p1, hd1, ht1] at hArgs
                                      by_cases hEq1 : t1' = t1
                                      · subst hEq1
                                        simp only [↓reduceIte, checkArgsLive, Option.some.injEq] at hArgs
                                        subst hArgs
                                        let p2 := Lower.loadRefOperand p1.2 a1 [a0, a1] idx lastUses outerProtected
                                        have hLow : res = ((p1.1 ++ p2.1) ++ (Lower.builtinOpcode func).map (.opcode),
                                            (p2.2.popN 2).push bn, localBindings) := by
                                          dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [hLowCall]
                                          simp only [Lower.lowerArgsLive, List.append_nil, List.length_cons, List.length_nil, p1, p2]
                                        rw [hLow]
                                        refine ⟨rfl, rfl, ?_⟩
                                        obtain ⟨v0, hRes0, hMatch0⟩ := hT a0 t0' ht0
                                        obtain ⟨v1, hRes1, hMatch1⟩ := hT a1 t1' ht1
                                        obtain ⟨stk2, rest, hRun12, hStk2, hInv2⟩ :=
                                          load_two_operands idx lastUses outerProtected hInv hd0 hRes0 hd1 hRes1
                                        have hExec := step_call_simple_exec func [t0', t1'] retTy hSig [v0, v1]
                                          ⟨hMatch0, hMatch1, trivial⟩ stk2 rest (by simpa using hStk2)
                                        rw [Stack.Eval.runOps_append, hRun12]
                                        rcases hExec with ⟨v, hAnfC, hStkC, hMatchV⟩ | ⟨e1, e2, hAnfE, hStkE⟩
                                        · left
                                          refine ⟨anf.addBinding bn v, { stk2 with stack := v :: rest }, ?_, hStkC, ?_,
                                            typedEnv_addBinding hT bn v retTy hMatchV,
                                            propsMatch_addBinding hProps bn v,
                                            paramsBound_addBinding hParams bn v hBnNotParam⟩
                                          · dsimp only [ANFBinding.name, ANFBinding.value]; rw [evalValueP_call]
                                            simp [ANF.Eval.lookupRef, hRes0, hRes1, hInv2.txCtxEq, hAnfC,
                                              Bind.bind, Except.bind, Pure.pure, Except.pure]
                                          · exact stackInv_popN_push_fresh hInv2 2 bn v rest (by simp [hStk2]) hFr
                                        · right
                                          refine ⟨e1, e2, ?_, hStkE⟩
                                          dsimp only [ANFBinding.name, ANFBinding.value]; rw [evalValueP_call]
                                          simp [ANF.Eval.lookupRef, hRes0, hRes1, hInv2.txCtxEq, hAnfE,
                                            Bind.bind, Except.bind, Pure.pure, Except.pure]
                                      · simp only [hEq1, ↓reduceIte] at hArgs; cases hArgs
                            · simp only [hEq0, ↓reduceIte] at hArgs; cases hArgs
                  · -- Arity 3
                    rcases argTys with _ | ⟨t0, _ | ⟨t1, _ | ⟨t2, _ | _⟩⟩⟩ <;> try (simp at hLen3)
                    rcases args with _ | ⟨a0, _ | ⟨a1, _ | ⟨a2, _ | _⟩⟩⟩ <;> try (simp at hArgsLen)
                    unfold checkArgsLive at hArgs
                    cases hd0 : sm.depth? a0 with
                    | none => simp only [hd0] at hArgs; cases hArgs
                    | some d0 =>
                        cases ht0 : lookupType Γ a0 with
                        | none => simp only [hd0, ht0] at hArgs; cases hArgs
                        | some t0' =>
                            simp only [hd0, ht0] at hArgs
                            by_cases hEq0 : t0' = t0
                            · subst hEq0
                              simp only [↓reduceIte] at hArgs
                              let p1 := Lower.loadRefOperand sm a0 [a0, a1, a2] idx lastUses outerProtected
                              unfold checkArgsLive at hArgs
                              cases hd1 : p1.2.depth? a1 with
                              | none => simp only [p1, hd1] at hArgs; cases hArgs
                              | some d1 =>
                                  cases ht1 : lookupType Γ a1 with
                                  | none => simp only [p1, hd1, ht1] at hArgs; cases hArgs
                                  | some t1' =>
                                      simp only [p1, hd1, ht1] at hArgs
                                      by_cases hEq1 : t1' = t1
                                      · subst hEq1
                                        simp only [↓reduceIte] at hArgs
                                        let p2 := Lower.loadRefOperand p1.2 a1 [a0, a1, a2] idx lastUses outerProtected
                                        unfold checkArgsLive at hArgs
                                        cases hd2 : p2.2.depth? a2 with
                                        | none => simp only [p2, p1, hd2] at hArgs; cases hArgs
                                        | some d2 =>
                                            cases ht2 : lookupType Γ a2 with
                                            | none => simp only [p2, p1, hd2, ht2] at hArgs; cases hArgs
                                            | some t2' =>
                                                simp only [p2, p1, hd2, ht2] at hArgs
                                                by_cases hEq2 : t2' = t2
                                                · subst hEq2
                                                  simp only [↓reduceIte, checkArgsLive, Option.some.injEq] at hArgs
                                                  subst hArgs
                                                  let p3 := Lower.loadRefOperand p2.2 a2 [a0, a1, a2] idx lastUses outerProtected
                                                  have hLow : res = ((p1.1 ++ p2.1 ++ p3.1) ++ (Lower.builtinOpcode func).map (.opcode),
                                                      (p3.2.popN 3).push bn, localBindings) := by
                                                    dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [hLowCall]
                                                    simp only [Lower.lowerArgsLive, List.append_nil, List.append_assoc,
                                                      List.length_cons, List.length_nil, p1, p2, p3]
                                                  rw [hLow]
                                                  refine ⟨rfl, rfl, ?_⟩
                                                  obtain ⟨v0, hRes0, hMatch0⟩ := hT a0 t0' ht0
                                                  obtain ⟨v1, hRes1, hMatch1⟩ := hT a1 t1' ht1
                                                  obtain ⟨v2, hRes2, hMatch2⟩ := hT a2 t2' ht2
                                                  obtain ⟨stk3, rest, hRun123, hStk3, hInv3⟩ :=
                                                    load_three_operands idx lastUses outerProtected hInv hd0 hRes0 hd1 hRes1 hd2 hRes2
                                                  have hExec := step_call_simple_exec func [t0', t1', t2'] retTy hSig [v0, v1, v2]
                                                    ⟨hMatch0, hMatch1, hMatch2, trivial⟩ stk3 rest (by simpa using hStk3)
                                                  rw [Stack.Eval.runOps_append, hRun123]
                                                  rcases hExec with ⟨v, hAnfC, hStkC, hMatchV⟩ | ⟨e1, e2, hAnfE, hStkE⟩
                                                  · left
                                                    refine ⟨anf.addBinding bn v, { stk3 with stack := v :: rest }, ?_, hStkC, ?_,
                                                      typedEnv_addBinding hT bn v retTy hMatchV,
                                                      propsMatch_addBinding hProps bn v,
                                                      paramsBound_addBinding hParams bn v hBnNotParam⟩
                                                    · dsimp only [ANFBinding.name, ANFBinding.value]; rw [evalValueP_call]
                                                      simp [ANF.Eval.lookupRef, hRes0, hRes1, hRes2, hInv3.txCtxEq, hAnfC,
                                                        Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                    · exact stackInv_popN_push_fresh hInv3 3 bn v rest (by simp [hStk3]) hFr
                                                  · right
                                                    refine ⟨e1, e2, ?_, hStkE⟩
                                                    dsimp only [ANFBinding.name, ANFBinding.value]; rw [evalValueP_call]
                                                    simp [ANF.Eval.lookupRef, hRes0, hRes1, hRes2, hInv3.txCtxEq, hAnfE,
                                                      Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                · simp only [hEq2, ↓reduceIte] at hArgs; cases hArgs
                                      · simp only [hEq1, ↓reduceIte] at hArgs; cases hArgs
                            · simp only [hEq0, ↓reduceIte] at hArgs; cases hArgs
                · simp only [hFr] at hChk; cases hChk
    | methodCall _ _ _ => simp at hChk
    | ifVal _ _ _ _ => simp at hChk
    | loop _ _ _ _ _ => simp at hChk
    | updateProp _ _ => simp at hChk
    | checkPreimage _ _ _ => simp at hChk
    | deserializeState _ => simp at hChk
    | arrayLiteral _ => simp at hChk
    | addRawOutput _ _ => simp at hChk
    | addDataOutput _ _ => simp at hChk
    | addOutput _ _ _ => simp at hChk
    | getStateScript => simp at hChk
    | rawScript _ _ _ => simp at hChk

/-! ## Pure Static Stack-Map Tracking (no runtime state needed) -/

/-- Pure static lemma: whenever `checkStraightLineBinding` succeeds with `(sm', Γ')`,
`lowerValueP` returns exact stack map `sm'` and leaves `localBindings` unchanged. -/
theorem lowerValueP_sm_eq_of_check (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm sm' : StackMap) (Γ Γ' : List (String × ValType)) (b : ANFBinding)
    (hChk : checkStraightLineBinding props paramNames idx lastUses outerProtected localBindings sm Γ b = some (sm', Γ')) :
    let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm b.name b.value rawSlots insideBranch arrayElems
    res.2.1 = sm' ∧ res.2.2 = localBindings := by
  intro res
  rcases b with ⟨bn, val, loc⟩
  unfold checkStraightLineBinding at hChk
  dsimp only [ANFBinding.name, ANFBinding.value] at hChk
  cases hBnParam : paramNames.contains bn with
  | true => simp only [hBnParam, ↓reduceIte] at hChk; cases hChk
  | false =>
    simp only [hBnParam, Bool.false_eq_true, ↓reduceIte] at hChk
    cases val with
    | loadParam n =>
        cases hnParam : paramNames.contains n with
        | false => simp only [hnParam, Bool.not_false, ↓reduceIte] at hChk; cases hChk
        | true =>
          simp only [hnParam, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hd : sm.depth? n with
          | none => simp only [hd] at hChk; cases hChk
          | some _ =>
          cases ht : lookupType Γ n with
          | none => simp only [hd, ht] at hChk; cases hChk
          | some _ =>
          simp only [hd, ht] at hChk
          cases hSm1 : (Lower.loadRefLiveParam sm n idx lastUses outerProtected).2 with
          | nil => simp only [hSm1] at hChk; cases hChk
          | cons s0 sr =>
              simp only [hSm1] at hChk
              by_cases hFr : freshForStackMap sr bn = true
              · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                obtain ⟨rfl, _⟩ := hChk
                dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [lowerValueP_loadParam]; simp only [hSm1, and_self]
              · simp only [hFr] at hChk; cases hChk
    | loadProp n =>
        cases hd : sm.depth? n with
        | some _ => simp only [hd] at hChk; cases hChk
        | none =>
            simp only [hd] at hChk
            cases hFind : props.find? (·.name = n) with
            | none => simp only [hFind] at hChk; cases hChk
            | some prop =>
                simp only [hFind] at hChk
                by_cases hFr : freshForStackMap sm bn = true
                · simp only [hFr, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                  cases hIV : prop.initialValue with
                  | none =>
                      simp only [hIV, Option.some.injEq, Prod.mk.injEq] at hChk
                      obtain ⟨rfl, _⟩ := hChk
                      dsimp only [res, ANFBinding.name, ANFBinding.value]
                      rw [lowerValueP_loadProp_none _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd prop hFind, hIV]; exact ⟨rfl, rfl⟩
                  | some iv =>
                      simp only [hIV] at hChk
                      cases hTy : constValType? iv with
                      | none => simp only [hTy] at hChk; cases hChk
                      | some t =>
                          simp only [hTy, Option.some.injEq, Prod.mk.injEq] at hChk
                          obtain ⟨rfl, _⟩ := hChk
                          dsimp only [res, ANFBinding.name, ANFBinding.value]
                          rw [lowerValueP_loadProp_none _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd prop hFind, hIV]; exact ⟨rfl, rfl⟩
                · simp only [hFr, Bool.not_false, ↓reduceIte] at hChk; cases hChk
    | loadConst c =>
        cases c with
        | int _ =>
            by_cases hFr : freshForStackMap sm bn = true
            · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨rfl, _⟩ := hChk
              dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [lowerValueP_loadConst_int]; exact ⟨rfl, rfl⟩
            · simp only [hFr] at hChk; cases hChk
        | bool _ =>
            by_cases hFr : freshForStackMap sm bn = true
            · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨rfl, _⟩ := hChk
              dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [lowerValueP_loadConst_bool]; exact ⟨rfl, rfl⟩
            · simp only [hFr] at hChk; cases hChk
        | bytes _ =>
            by_cases hFr : freshForStackMap sm bn = true
            · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨rfl, _⟩ := hChk
              dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [lowerValueP_loadConst_bytes]; exact ⟨rfl, rfl⟩
            · simp only [hFr] at hChk; cases hChk
        | thisRef => cases hChk
        | refAlias n =>
            cases hd : sm.depth? n with
            | none => simp only [hd] at hChk; cases hChk
            | some d =>
            cases ht : lookupType Γ n with
            | none => simp only [hd, ht] at hChk; cases hChk
            | some _ =>
            simp only [hd, ht] at hChk
            let consume := Lower.listContains localBindings n && !Lower.listContains outerProtected n && Lower.isLastUse lastUses n idx
            cases hSm1 : (Lower.bringToTop sm n consume).2 with
            | nil => simp only [consume, hSm1] at hChk; cases hChk
            | cons s0 sr =>
                simp only [consume, hSm1] at hChk
                by_cases hFr : freshForStackMap sr bn = true
                · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                  obtain ⟨rfl, _⟩ := hChk
                  dsimp only [res, ANFBinding.name, ANFBinding.value]
                  rw [lowerValueP_loadConst_refAlias _ _ _ _ _ _ _ _ _ _ _ _ _ _ hd]; simp only [consume, hSm1, and_self]
                · simp only [hFr] at hChk; cases hChk
    | binOp op l r rt =>
        cases hdl : sm.depth? l with
        | none => simp only [hdl] at hChk; cases hChk
        | some _ =>
        cases htl : lookupType Γ l with
        | none => simp only [hdl, htl] at hChk; cases hChk
        | some tl =>
        cases htr : lookupType Γ r with
        | none => simp only [hdl, htl, htr] at hChk; cases hChk
        | some tr =>
        simp only [hdl, htl, htr] at hChk
        let p1 := Lower.loadRefOperand sm l [l, r] idx lastUses outerProtected
        cases hdr : p1.2.depth? r with
        | none => simp only [p1, hdr] at hChk; cases hChk
        | some _ =>
        cases hrt : binOpResultType? op tl tr rt with
        | none => simp only [p1, hdr, hrt] at hChk; cases hChk
        | some _ =>
        simp only [p1, hdr, hrt] at hChk
        let p2 := Lower.loadRefOperand p1.2 r [l, r] idx lastUses outerProtected
        by_cases hFr : freshForStackMap (p2.2.popN 2) bn = true
        · simp only [p2, p1, hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, _⟩ := hChk
          dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [lowerValueP_binOp]; exact ⟨rfl, rfl⟩
        · simp only [p2, p1] at hFr; simp only [hFr] at hChk; cases hChk
    | unaryOp op operand rt =>
        cases hdo : sm.depth? operand with
        | none => simp only [hdo] at hChk; cases hChk
        | some _ =>
        cases hto : lookupType Γ operand with
        | none => simp only [hdo, hto] at hChk; cases hChk
        | some to =>
        cases hrt : unaryOpResultType? op to with
        | none => simp only [hdo, hto, hrt] at hChk; cases hChk
        | some _ =>
        simp only [hdo, hto, hrt] at hChk
        let p1 := Lower.loadRefLive sm operand idx lastUses outerProtected
        by_cases hFr : freshForStackMap (p1.2.popN 1) bn = true
        · simp only [p1, hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, _⟩ := hChk
          dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [lowerValueP_unaryOp]; exact ⟨rfl, rfl⟩
        · simp only [p1] at hFr; simp only [hFr] at hChk; cases hChk
    | assert ref =>
        cases hdr : sm.depth? ref with
        | none => simp only [hdr] at hChk; cases hChk
        | some _ =>
        cases htr : lookupType Γ ref with
        | none => simp only [hdr, htr] at hChk; cases hChk
        | some tr =>
            cases tr with
            | tInt | tBytes => simp only [hdr, htr] at hChk; cases hChk
            | tBool =>
              simp only [hdr, htr] at hChk
              let p1 := Lower.loadRefLive sm ref idx lastUses outerProtected
              by_cases hFr : freshForStackMap (p1.2.popN 1) bn = true
              · simp only [p1, hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                obtain ⟨rfl, _⟩ := hChk
                dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [lowerValueP_assert]; exact ⟨rfl, rfl⟩
              · simp only [p1] at hFr; simp only [hFr] at hChk; cases hChk
    | call func args =>
        cases hSig : simpleBuiltinSig? func with
        | none => simp only [hSig] at hChk; cases hChk
        | some sig =>
            rcases sig with ⟨argTys, retTy⟩
            simp only [hSig] at hChk
            cases hArgs : checkArgsLive idx lastUses outerProtected args Γ args argTys sm with
            | none => simp only [hArgs] at hChk; cases hChk
            | some sm1 =>
                simp only [hArgs] at hChk
                by_cases hFr : freshForStackMap (sm1.popN args.length) bn = true
                · simp only [hFr, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                  obtain ⟨rfl, _⟩ := hChk
                  have hLowCall := lowerValueP_call_simple progMethods props budget idx lastUses
                    outerProtected localBindings constInts sm bn func args rawSlots insideBranch
                    arrayElems hSig
                  have hSmArgs : (Lower.lowerArgsLive idx lastUses outerProtected args sm args).2 = sm1 := by
                    clear hFr hLowCall hSig
                    suffices ∀ xs ts s0,
                        checkArgsLive idx lastUses outerProtected args Γ xs ts s0 = some sm1 →
                        (Lower.lowerArgsLive idx lastUses outerProtected args s0 xs).2 = sm1 from
                      this args argTys sm hArgs
                    intro xs
                    induction xs with
                    | nil =>
                        intro ts s0 h
                        cases ts with
                        | nil => simp [checkArgsLive] at h; subst h; rfl
                        | cons _ _ => simp [checkArgsLive] at h
                    | cons a rest ih =>
                        intro ts s0 h
                        cases ts with
                        | nil => simp [checkArgsLive] at h
                        | cons t ts' =>
                            unfold checkArgsLive at h
                            cases hd : s0.depth? a <;> simp [hd] at h
                            cases ht : lookupType Γ a <;> simp [ht] at h
                            unfold Lower.lowerArgsLive
                            exact ih ts' _ h.2
                  dsimp only [res, ANFBinding.name, ANFBinding.value]; rw [hLowCall]
                  simp [hSmArgs]
                · simp only [hFr] at hChk; cases hChk
    | methodCall _ _ _ | ifVal _ _ _ _ | loop _ _ _ _ _ | updateProp _ _
    | checkPreimage _ _ _ | deserializeState _ | arrayLiteral _
    | addRawOutput _ _ | addDataOutput _ _ | addOutput _ _ _
    | getStateScript | rawScript _ _ _ => cases hChk

private theorem valueHasGetStateScript_eq_false_of_checkSL
    {props : List ANFProperty} {paramNames : List String} {idx : Nat}
    {lastUses : List (String × Nat)} {outerProtected localBindings : List String}
    {sm sm1 : StackMap} {Γ Γ1 : List (String × ValType)} {b : ANFBinding}
    (h : checkStraightLineBinding props paramNames idx lastUses outerProtected localBindings sm Γ b = some (sm1, Γ1)) :
    Lower.valueHasGetStateScript b.value = false := by
  rcases b with ⟨bn, bv, bloc⟩
  cases bv <;> first | rfl | (unfold checkStraightLineBinding at h; dsimp only [ANFBinding.value] at h; simp at h)

/-- Pure static list-level stack-map equality. -/
theorem lowerBindingsP_sm_eq_of_check (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    ∀ (bs : List ANFBinding) (idx : Nat) (sm sm' : StackMap) (Γ Γ' : List (String × ValType)),
      checkStraightLineBindings props paramNames idx lastUses outerProtected localBindings sm Γ bs = some (sm', Γ') →
      (Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
        localBindings constInts sm bs rawSlots insideBranch arrayElems).2 = sm' := by
  intro bs
  induction bs with
  | nil =>
      intro idx sm sm' Γ Γ' hChk
      simp [checkStraightLineBindings] at hChk
      obtain ⟨rfl, _⟩ := hChk
      unfold Lower.lowerBindingsP; rfl
  | cons b rest ih =>
      intro idx sm sm' Γ Γ' hChk
      unfold checkStraightLineBindings at hChk
      cases h1 : checkStraightLineBinding props paramNames idx lastUses outerProtected localBindings sm Γ b with
      | none => simp [h1] at hChk
      | some p1 =>
          rcases p1 with ⟨sm1, Γ1⟩
          simp only [h1] at hChk
          have ⟨hSm1, hLB1⟩ := lowerValueP_sm_eq_of_check progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm sm1 Γ Γ1 b h1
          have hNoGss := valueHasGetStateScript_eq_false_of_checkSL h1
          cases b with
          | mk bn bv bloc =>
              dsimp only [ANFBinding.name, ANFBinding.value] at hSm1 hLB1 hNoGss
              rw [Lower.lowerBindingsP.eq_2]
              dsimp only
              simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
              rw [hSm1, hLB1]
              exact ih (idx + 1) sm1 sm' Γ1 Γ' hChk

/-! ## Inductive Binding-List Simulation (`sim_lowerBindingsP`) -/

/-- **General inductive simulation theorem over arbitrary straight-line binding lists.** -/
theorem sim_lowerBindingsP (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    ∀ (bs : List ANFBinding) (idx : Nat)
      (sm sm' : StackMap) (Γ Γ' : List (String × ValType))
      (anf : ANF.Eval.State) (stk : StackState),
      StackInv sm anf stk →
      TypedEnv Γ anf →
      PropsMatch props anf →
      ParamsBound paramNames anf →
      checkStraightLineBindings props paramNames idx lastUses outerProtected localBindings sm Γ bs = some (sm', Γ') →
      let res := Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
        localBindings constInts sm bs rawSlots insideBranch arrayElems
      res.2 = sm' ∧
      SimResult props paramNames sm' Γ'
        (ANF.Eval.evalBindingsP progMethods anf bs)
        (runOps res.1 stk) := by
  intro bs
  induction bs with
  | nil =>
      intro idx sm sm' Γ Γ' anf stk hInv hT hProps hParams hChk
      simp [checkStraightLineBindings] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      refine ⟨by unfold Lower.lowerBindingsP; rfl, Or.inl ?_⟩
      exact ⟨anf, stk, by unfold ANF.Eval.evalBindingsP; rfl,
        by unfold Lower.lowerBindingsP; exact Stack.Eval.runOps_nil stk,
        hInv, hT, hProps, hParams⟩
  | cons b rest ih =>
      intro idx sm sm' Γ Γ' anf stk hInv hT hProps hParams hChk
      unfold checkStraightLineBindings at hChk
      cases hStepChk : checkStraightLineBinding props paramNames idx lastUses outerProtected localBindings sm Γ b with
      | none => simp [hStepChk] at hChk
      | some pMid =>
          rcases pMid with ⟨sm1, Γ1⟩
          simp only [hStepChk] at hChk
          have hStep := sim_step progMethods props paramNames budget idx lastUses outerProtected
            localBindings constInts rawSlots insideBranch arrayElems sm sm1 Γ Γ1 anf stk b
            hInv hT hProps hParams hStepChk
          obtain ⟨hSm1, hLB1, hSim1⟩ := hStep
          have hLowerCons :
              Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
                localBindings constInts sm (b :: rest) rawSlots insideBranch arrayElems =
              let r0 := Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                localBindings constInts sm b.name b.value rawSlots insideBranch arrayElems
              let r1 := Lower.lowerBindingsP progMethods props budget (idx + 1) lastUses outerProtected
                localBindings constInts sm1 rest rawSlots insideBranch arrayElems
              (r0.1 ++ r1.1, r1.2) := by
            cases b with
            | mk bn bv bloc =>
                have hNoGss := valueHasGetStateScript_eq_false_of_checkSL hStepChk
                dsimp only [ANFBinding.name, ANFBinding.value] at hSm1 hLB1 hNoGss ⊢
                rw [Lower.lowerBindingsP.eq_2]
                dsimp only
                simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
                rw [hSm1, hLB1]
          rw [hLowerCons]
          dsimp only
          have hAnfCons :
              ANF.Eval.evalBindingsP progMethods anf (b :: rest) =
              (do let (v, s') ← ANF.Eval.evalValueP progMethods anf b.value
                  ANF.Eval.evalBindingsP progMethods (s'.addBinding b.name v) rest) := by
            cases b with
            | mk bn bv bloc =>
                rw [ANF.Eval.evalBindingsP.eq_2]
                rfl
          rw [hAnfCons, Stack.Eval.runOps_append]
          rcases hSim1 with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, hProps1, hParams1⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
          · have hIH := ih (idx + 1) sm1 sm' Γ1 Γ' anf1 stk1 hInv1 hT1 hProps1 hParams1 hChk
            obtain ⟨hSmFinal, hSimRest⟩ := hIH
            refine ⟨hSmFinal, ?_⟩
            have hAnfStep :
                (do let (v, s') ← ANF.Eval.evalValueP progMethods anf b.value
                    ANF.Eval.evalBindingsP progMethods (s'.addBinding b.name v) rest) =
                ANF.Eval.evalBindingsP progMethods anf1 rest := by
              cases hv : ANF.Eval.evalValueP progMethods anf b.value with
              | error e => simp [hv, Bind.bind, Except.bind] at hAnf1
              | ok vs =>
                  simp [hv, Bind.bind, Except.bind, Pure.pure, Except.pure] at hAnf1
                  subst hAnf1; rfl
            rw [hAnfStep, hStk1]
            exact hSimRest
          · have hSmFinal := lowerBindingsP_sm_eq_of_check progMethods props paramNames budget
              lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
              rest (idx + 1) sm1 sm' Γ1 Γ' hChk
            refine ⟨hSmFinal, Or.inr ⟨e1, e2, ?_, ?_⟩⟩
            · cases hv : ANF.Eval.evalValueP progMethods anf b.value with
              | error e =>
                  simp [hv, Bind.bind, Except.bind] at hAnfErr ⊢
                  exact hAnfErr
              | ok vs =>
                  simp [hv, Bind.bind, Except.bind, Pure.pure, Except.pure] at hAnfErr
            · rw [hStkErr]

/-! ## Method-Level Theorem with Terminal-Assert Elision & NIP Cleanup -/

/-- `evalBindingsP` distributes over `bs1 ++ bs2`. -/
theorem evalBindingsP_append (methods : List ANFMethod) :
    ∀ (bs1 bs2 : List ANFBinding) (s : ANF.Eval.State),
      ANF.Eval.evalBindingsP methods s (bs1 ++ bs2) =
      (do let s1 ← ANF.Eval.evalBindingsP methods s bs1
          ANF.Eval.evalBindingsP methods s1 bs2)
  | [], bs2, s => by
      simp only [List.nil_append]
      rw [ANF.Eval.evalBindingsP.eq_1]
      rfl
  | (.mk bn bv bloc) :: rest, bs2, s => by
      simp only [List.cons_append]
      rw [ANF.Eval.evalBindingsP.eq_2, ANF.Eval.evalBindingsP.eq_2]
      cases h : ANF.Eval.evalValueP methods s bv with
      | error e => rfl
      | ok vs =>
          simp only [Bind.bind, Except.bind]
          exact evalBindingsP_append methods rest bs2 (vs.2.addBinding bn vs.1)

/-- `lowerBindingsP` distributes over `prefixBs ++ [lastB]` when `prefixBs`
passes `checkStraightLineBindings`. -/
theorem lowerBindingsP_append_singleton (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    ∀ (prefixBs : List ANFBinding) (lastB : ANFBinding) (idx : Nat)
      (sm smMid : StackMap) (Γ ΓMid : List (String × ValType)),
      checkStraightLineBindings props paramNames idx lastUses outerProtected localBindings sm Γ prefixBs = some (smMid, ΓMid) →
      let rPref := Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
        localBindings constInts sm prefixBs rawSlots insideBranch arrayElems
      let rLast := Lower.lowerValueP progMethods props budget (idx + prefixBs.length) lastUses
        outerProtected localBindings constInts smMid lastB.name lastB.value rawSlots insideBranch arrayElems
      Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
        localBindings constInts sm (prefixBs ++ [lastB]) rawSlots insideBranch arrayElems =
      (rPref.1 ++ rLast.1, rLast.2.1) := by
  intro prefixBs
  induction prefixBs with
  | nil =>
      intro lastB idx sm smMid Γ ΓMid hChk
      simp [checkStraightLineBindings] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      rcases lastB with ⟨bn, bv, bloc⟩
      dsimp only [List.nil_append, List.length_nil, Nat.add_zero]
      rw [Lower.lowerBindingsP.eq_2, Lower.lowerBindingsP.eq_1]
      dsimp only
      simp only [Bool.false_eq_true, ↓reduceIte]
      have hSpNil :
          (if Lower.valueHasGetStateScript bv then
            Lower.stateReadsInBindings progMethods props progMethods.length [] ++ []
           else []) = [] := by
        simp [Lower.stateReadsInBindings]
      rw [hSpNil]
      generalize hV : Lower.lowerValueP progMethods props budget idx lastUses outerProtected
        localBindings constInts sm bn bv rawSlots insideBranch arrayElems = resV
      rcases resV with ⟨opsV, smV, lbV⟩
      rw [Lower.lowerBindingsP.eq_1]
      dsimp only [ANFBinding.name, ANFBinding.value]
      simp [hV]
  | cons b rest ih =>
      intro lastB idx sm smMid Γ ΓMid hChk
      unfold checkStraightLineBindings at hChk
      cases h1 : checkStraightLineBinding props paramNames idx lastUses outerProtected localBindings sm Γ b with
      | none => simp [h1] at hChk
      | some p1 =>
          rcases p1 with ⟨sm1, Γ1⟩
          simp only [h1] at hChk
          have ⟨hSm1, hLB1⟩ := lowerValueP_sm_eq_of_check progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm sm1 Γ Γ1 b h1
          have hNoGss := valueHasGetStateScript_eq_false_of_checkSL h1
          have hIH := ih lastB (idx + 1) sm1 smMid Γ1 ΓMid hChk
          rcases b with ⟨bn, bv, bloc⟩
          dsimp only [ANFBinding.name, ANFBinding.value] at hSm1 hLB1 hNoGss
          simp only [List.cons_append, List.length_cons]
          rw [Lower.lowerBindingsP.eq_2, Lower.lowerBindingsP.eq_2]
          dsimp only at hSm1 hLB1 hIH ⊢
          simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
          rw [hSm1, hLB1]
          have hIdxEq : idx + (rest.length + 1) = idx + 1 + rest.length := by omega
          rw [hIdxEq, hIH]
          simp [List.append_assoc]

/-- Build the initial coarse type environment `Γ` from a method's declared params. -/
def initialParamTypes? (params : List ANFParam) : Option (List (String × ValType)) :=
  params.mapM fun p => (anfTypeToValType p.type).map (p.name, ·)

private theorem extendLastUsesForHelpers_go_nil (progMethods : List ANFMethod)
    (props : List ANFProperty) :
    ∀ (bs : List ANFBinding) (idx : Nat) (lu : List (String × Nat)),
      (∀ b ∈ bs, Lower.collectHelperReadsInVal progMethods props b.value = []) →
      Lower.extendLastUsesForHelpers.go progMethods props idx lu bs = lu
  | [], _, lu, _ => rfl
  | ⟨bn, bv, bl⟩ :: rest, idx, lu, hAll => by
      have h0 : Lower.collectHelperReadsInVal progMethods props bv = [] :=
        hAll ⟨bn, bv, bl⟩ (by simp)
      unfold Lower.extendLastUsesForHelpers.go
      simp only [h0, List.foldl_nil]
      exact extendLastUsesForHelpers_go_nil progMethods props rest (idx + 1) lu
        (fun b hb => hAll b (by simp [hb]))

private theorem collectHelperReadsInVal_nil_of_checkSL (progMethods : List ANFMethod)
    (props : List ANFProperty) (paramNames : List String) (idx : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm sm' : StackMap) (Γ Γ' : List (String × ValType)) (b : ANFBinding)
    (hChk : checkStraightLineBinding props paramNames idx lastUses outerProtected localBindings sm Γ b = some (sm', Γ')) :
    Lower.collectHelperReadsInVal progMethods props b.value = [] := by
  rcases b with ⟨bn, bv, bl⟩
  cases bv with
  | methodCall _ _ _ =>
      unfold checkStraightLineBinding at hChk
      dsimp only [ANFBinding.name, ANFBinding.value] at hChk
      cases paramNames.contains bn <;> simp at hChk
  | ifVal _ _ _ _ =>
      unfold checkStraightLineBinding at hChk
      dsimp only [ANFBinding.name, ANFBinding.value] at hChk
      cases paramNames.contains bn <;> simp at hChk
  | loop _ _ _ _ _ =>
      unfold checkStraightLineBinding at hChk
      dsimp only [ANFBinding.name, ANFBinding.value] at hChk
      cases paramNames.contains bn <;> simp at hChk
  | _ => rfl

private theorem collectHelperReadsInBindings_nil_of_checkSL (progMethods : List ANFMethod)
    (props : List ANFProperty) (paramNames : List String)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String) :
    ∀ (bs : List ANFBinding) (idx : Nat) (sm sm' : StackMap) (Γ Γ' : List (String × ValType)),
      checkStraightLineBindings props paramNames idx lastUses outerProtected localBindings sm Γ bs = some (sm', Γ') →
      ∀ b ∈ bs, Lower.collectHelperReadsInVal progMethods props b.value = []
  | [], _, _, _, _, _, _, _, hb => by cases hb
  | b0 :: rest, idx, sm, sm', Γ, Γ', hChk, b, hb => by
      unfold checkStraightLineBindings at hChk
      cases h0 : checkStraightLineBinding props paramNames idx lastUses outerProtected localBindings sm Γ b0 with
      | none => simp [h0] at hChk
      | some pMid =>
          rcases pMid with ⟨sm1, Γ1⟩
          simp only [h0] at hChk
          simp only [List.mem_cons] at hb
          rcases hb with rfl | hMem
          · exact collectHelperReadsInVal_nil_of_checkSL progMethods props paramNames idx lastUses outerProtected localBindings sm sm1 Γ Γ1 b h0
          · exact collectHelperReadsInBindings_nil_of_checkSL progMethods props paramNames lastUses outerProtected localBindings rest (idx + 1) sm1 sm' Γ1 Γ' hChk b hMem

/-- Straight-line method check: returns `true` iff `m` is a public
straight-line method covered by Wave 1a's compositional lowering theorem. -/
def checkStraightLineMethod (props : List ANFProperty) (m : ANFMethod) : Bool :=
  if !m.isPublic then false
  else if m.params.any (fun q => Lower.shadowsMutableProp props q.name) then false
  else if Lower.bindingsUseCheckPreimage m.body then false
  else if Lower.bindingsUseCodePart m.body then false
  else if Lower.bodyEndsInIf m.body then false
  else
    match m.body.reverse with
    | (.mk bn (.assert ref) loc) :: revPrefix =>
        let prefixBs := revPrefix.reverse
        match initialParamTypes? m.params with
        | none => false
        | some Γ0 =>
            let paramNames := m.params.map (·.name)
            let sm0 : StackMap := m.params.map (·.name) |>.reverse
            let lastUses := Lower.computeLastUses m.body
            let localBindings := m.body.map (·.name)
            match checkStraightLineBindings props paramNames 0 lastUses [] localBindings sm0 Γ0 prefixBs with
            | none => false
            | some (smMid, ΓMid) =>
                (checkStraightLineBinding props paramNames prefixBs.length lastUses [] localBindings smMid ΓMid (.mk bn (.assert ref) loc)).isSome
    | _ => false

/-- **Headline Wave 1a Lowering Theorem (`sim_lowerMethod_straightLine`).**

For ANY public method `m` passing the decidable static gate
`checkStraightLineMethod p.properties m = true`, and ANY entry states
`(initialAnf, initialStack)` satisfying `StackInv`, `TypedEnv`, `PropsMatch`,
and `ParamsBound`, the production lowered method `Lower.lowerMethod` (including
terminal `OP_VERIFY` elision and excess-stack `OP_NIP` cleanup) satisfies
consensus-faithful `acceptAgrees` against `ANF.Eval.evalBindingsP`. -/
theorem sim_lowerMethod_straightLine (p : ANFProgram) (m : ANFMethod)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (Γ0 : List (String × ValType))
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hChk : checkStraightLineMethod p.properties m = true)
    (hInv : StackInv (m.params.map (·.name) |>.reverse) initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (runOps (Lower.lowerMethod p.methods p.properties m).ops initialStack) := by
  unfold checkStraightLineMethod at hChk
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
        cases hCode : Lower.bindingsUseCodePart m.body with
        | true => simp [hCode] at hChk
        | false =>
          simp only [hCode, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hIf : Lower.bodyEndsInIf m.body with
          | true => simp [hIf] at hChk
          | false =>
            simp only [hIf, Bool.false_eq_true, ↓reduceIte] at hChk
            cases hRev : m.body.reverse with
            | nil => simp [hRev] at hChk
            | cons lastB revPref =>
                rcases lastB with ⟨bn, val, loc⟩
                cases val with
                | assert ref =>
                    simp only [hRev, hΓ0] at hChk
                    let prefixBs := revPref.reverse
                    have hBodyEq : m.body = prefixBs ++ [⟨bn, .assert ref, loc⟩] := by
                      have := congrArg List.reverse hRev
                      simpa [prefixBs] using this
                    let paramNames := m.params.map (·.name)
                    let sm0 : StackMap := m.params.map (·.name) |>.reverse
                    let lastUses := Lower.computeLastUses m.body
                    let localBindings := m.body.map (·.name)
                    cases hPrefChk : checkStraightLineBindings p.properties paramNames 0 lastUses [] localBindings sm0 Γ0 prefixBs with
                    | none =>
                        simp only [paramNames, sm0, lastUses, localBindings, prefixBs] at hPrefChk
                        simp only [hPrefChk] at hChk; cases hChk
                    | some pMid =>
                        rcases pMid with ⟨smMid, ΓMid⟩
                        have hPrefChk' := hPrefChk
                        simp only [paramNames, sm0, lastUses, localBindings, prefixBs] at hPrefChk'
                        simp only [hPrefChk', Option.isSome_iff_exists] at hChk
                        obtain ⟨⟨smFinal, ΓFinal⟩, hLastChk⟩ := hChk
                        -- Unfold `lowerMethod` using `hShad`, `hPre`, `hIf`, `hBodyEq`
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
                        simp only [hPub, hPre, hIf, hEndsAssert, Bool.and_true, Bool.true_and,
                          Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                        have hSplitLower := lowerBindingsP_append_singleton p.methods p.properties
                          paramNames Lower.defaultInlineBudget lastUses [] localBindings
                          (Lower.collectConstInts m.body) (Lower.collectRawSlots m.body) false
                          (Lower.arrayElemsOf m.body) prefixBs ⟨bn, .assert ref, loc⟩ 0 sm0 smMid Γ0 ΓMid hPrefChk
                        dsimp only [Nat.zero_add] at hSplitLower
                        -- Inspect `hLastChk` to get the exact `.assert` lowering shape
                        have hLastUnfold : checkStraightLineBinding p.properties paramNames prefixBs.length
                            lastUses [] localBindings smMid ΓMid ⟨bn, .assert ref, loc⟩ = some (smFinal, ΓFinal) := by
                          simpa [paramNames, lastUses, localBindings, prefixBs] using hLastChk
                        unfold checkStraightLineBinding at hLastUnfold
                        dsimp only [ANFBinding.name, ANFBinding.value] at hLastUnfold
                        cases hBnP : paramNames.contains bn with
                        | true => simp only [hBnP, ↓reduceIte] at hLastUnfold; cases hLastUnfold
                        | false =>
                          simp only [hBnP, Bool.false_eq_true, ↓reduceIte] at hLastUnfold
                          cases hdRef : smMid.depth? ref with
                          | none => simp only [hdRef] at hLastUnfold; cases hLastUnfold
                          | some dRef =>
                              cases htRef : lookupType ΓMid ref with
                              | none => simp only [hdRef, htRef] at hLastUnfold; cases hLastUnfold
                              | some tRef =>
                                  cases tRef with
                                  | tInt => simp only [hdRef, htRef] at hLastUnfold; cases hLastUnfold
                                  | tBytes => simp only [hdRef, htRef] at hLastUnfold; cases hLastUnfold
                                  | tBool =>
                                      simp only [hdRef, htRef] at hLastUnfold
                                      let pRef := Lower.loadRefLive smMid ref prefixBs.length lastUses []
                                      by_cases hFrLast : freshForStackMap (pRef.2.popN 1) bn = true
                                      · simp only [pRef, hFrLast, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hLastUnfold
                                        obtain ⟨rfl, rfl⟩ := hLastUnfold
                                        have hLastLow :
                                            Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget
                                              prefixBs.length lastUses [] localBindings
                                              (Lower.collectConstInts m.body) smMid bn (.assert ref)
                                              (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body) =
                                            (pRef.1 ++ [.opcode "OP_VERIFY"], pRef.2.popN 1, localBindings) :=
                                          lowerValueP_assert ..
                                        let rPref := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                          0 lastUses [] localBindings (Lower.collectConstInts m.body) sm0 prefixBs
                                          (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body)
                                        have hRawEq :
                                            Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                              0 lastUses [] localBindings (Lower.collectConstInts m.body) sm0 m.body
                                              (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body) =
                                            ((rPref.1 ++ pRef.1) ++ [.opcode "OP_VERIFY"], pRef.2.popN 1) := by
                                          have hBodyArg := congrArg
                                            (fun bs => Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                              0 lastUses [] localBindings (Lower.collectConstInts m.body) sm0 bs
                                              (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body))
                                            hBodyEq
                                          dsimp only at hBodyArg
                                          rw [hBodyArg, hSplitLower]
                                          dsimp only [ANFBinding.name, ANFBinding.value]
                                          rw [Nat.zero_add, hLastLow]
                                          simp [rPref, List.append_assoc]
                                        have hExtLU :
                                            Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body) =
                                            Lower.computeLastUses m.body := by
                                          unfold Lower.extendLastUsesForHelpers
                                          refine extendLastUsesForHelpers_go_nil p.methods p.properties m.body 0 _ ?_
                                          intro b hb
                                          rw [hBodyEq, List.mem_append] at hb
                                          rcases hb with hP | hL
                                          · exact collectHelperReadsInBindings_nil_of_checkSL p.methods p.properties paramNames lastUses [] localBindings prefixBs 0 sm0 smMid Γ0 ΓMid hPrefChk b hP
                                          · simp only [List.mem_singleton] at hL; subst hL; rfl
                                        -- Simplify `lowerMethodCore`'s post-processing (dropLast + replicate nip)!
                                        have hRawEq' :
                                            Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                              0 (Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)) [] (m.body.map (·.name))
                                              (Lower.collectConstInts m.body) (m.params.map (fun x => some x.name)).reverse
                                              m.body (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body) =
                                            ((rPref.1 ++ pRef.1) ++ [.opcode "OP_VERIFY"], pRef.2.popN 1) := by
                                          rw [hExtLU]; exact hRawEq
                                        have hSimPref := sim_lowerBindingsP p.methods p.properties paramNames
                                          Lower.defaultInlineBudget lastUses [] localBindings
                                          (Lower.collectConstInts m.body) (Lower.collectRawSlots m.body) false
                                          (Lower.arrayElemsOf m.body) prefixBs 0 sm0 smMid Γ0 ΓMid
                                          initialAnf initialStack hInv hT hProps hParams hPrefChk
                                        obtain ⟨_, hSimRes⟩ := hSimPref
                                        have hBodyEval :
                                            ANF.Eval.evalBindingsP p.methods initialAnf m.body =
                                            (do let s1 ← ANF.Eval.evalBindingsP p.methods initialAnf prefixBs
                                                ANF.Eval.evalBindingsP p.methods s1 [⟨bn, .assert ref, loc⟩]) := by
                                          conv => lhs; rw [hBodyEq]
                                          exact evalBindingsP_append p.methods prefixBs [⟨bn, .assert ref, loc⟩] initialAnf
                                        rw [hBodyEval]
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
                                        rcases hSimRes with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, _, _⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                        · rw [hAnf1]
                                          obtain ⟨rv, hResR, hMatchR⟩ := hT1 ref .tBool htRef
                                          obtain ⟨stk2, hRunRef, hHead2, _, _, _, _, _, hInv2⟩ :=
                                            runOps_bringToTop (!Lower.listContains [] ref && Lower.isLastUse lastUses ref prefixBs.length)
                                              hInv1 hdRef hResR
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
                                                      ANF.Eval.evalBindingsP p.methods s1 [⟨bn, .assert ref, loc⟩]) =
                                                  (if bv then .ok (anf1.addBinding bn (.vBool true)) else .error .assertFailed) := by
                                                simp only [Bind.bind, Except.bind]
                                                rw [ANF.Eval.evalBindingsP.eq_2, evalValueP_assert]
                                                simp only [ANF.Eval.lookupRef, hResR,
                                                  Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                cases bv with
                                                | true =>
                                                    simp only [↓reduceIte]
                                                    rw [ANF.Eval.evalBindingsP.eq_1]
                                                | false => simp
                                              rw [hAnfLast]
                                              cases bv <;> simp [Except.toOption]
                                        · unfold acceptAgrees
                                          rw [hAnfErr]
                                          have hRunErr : runOps ((rPref.1 ++ pRef.1) ++ List.replicate (pRef.2.popN 1).length StackOp.nip) initialStack = .error e2 := by
                                            rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStkErr]
                                          rw [hRunErr]
                                          simp [Bind.bind, Except.bind, Except.toOption]
                                      · simp only [pRef] at hFrLast
                                        simp only [hFrLast] at hLastUnfold; cases hLastUnfold
                | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _
                | call _ _ | methodCall _ _ _ | ifVal _ _ _ _ | loop _ _ _ _ _
                | updateProp _ _ | getStateScript | checkPreimage _ _ _ | deserializeState _
                | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _
                | rawScript _ _ _ => simp [hRev] at hChk

end CompSim
end RunarVerification.Stack

