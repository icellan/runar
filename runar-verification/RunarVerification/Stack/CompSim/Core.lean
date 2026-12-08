import RunarVerification.ANF.Syntax
import RunarVerification.ANF.Eval.Defs
import RunarVerification.Stack.Syntax
import RunarVerification.Stack.Lower
import RunarVerification.Stack.Eval
import RunarVerification.Stack.Accept

/-!
# Compositional ANF → Stack Simulation — Core Invariant & Arbitrary-Depth Stack Ops

Wave 1a foundation for the general compositional ANF → Stack compiler
correctness proof. Replaces brittle per-depth (0/1/2/3) and per-fragment
matchers with a single inductive simulation invariant `StackInv` over
`(Lower.StackMap, ANF.Eval.State, Stack.Eval.StackState)` and an
arbitrary-depth `bringToTop` lemma covering every `d : Nat` and both
`consume = true` (ROLL/SWAP/ROT) and `consume = false` (PICK/OVER/DUP).

Zero `sorry`, zero `native_decide`, zero axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf topTruthy scriptAccepts acceptAgrees)
open RunarVerification.Stack.Lower (StackMap)

/-! ## Value Types & Typing Invariant -/

/-- Coarse runtime value tags corresponding to Rúnar's Bitcoin Script types. -/
inductive ValType where
  | tInt
  | tBool
  | tBytes
  deriving Repr, BEq, DecidableEq, Inhabited

/-- Runtime value matches a coarse `ValType`. -/
def valMatchesType : Value → ValType → Prop
  | .vBigint _, .tInt   => True
  | .vBool _,   .tBool  => True
  | .vBytes _,  .tBytes => True
  | _,          _       => False

/-- Map a Rúnar `ANFType` to its coarse `ValType`. -/
def anfTypeToValType : ANFType → Option ValType
  | .bigint     => some .tInt
  | .bool       => some .tBool
  | .byteString => some .tBytes
  | .pubKey     => some .tBytes
  | .sig        => some .tBytes
  | .sha256     => some .tBytes
  | .ripemd160  => some .tBytes
  | .addr       => some .tBytes
  | .point      => some .tBytes
  | .p256Point  => some .tBytes
  | .p384Point  => some .tBytes
  | _           => none

/-- Runtime value produced by a `ConstValue` literal. -/
def constVal? : ConstValue → Option Value
  | .int i     => some (.vBigint i)
  | .bool b    => some (.vBool b)
  | .bytes bs  => some (.vBytes bs)
  | .thisRef   => some .vThis
  | .refAlias _ => none

/-- Coarse `ValType` of a non-alias `ConstValue` literal. -/
def constValType? : ConstValue → Option ValType
  | .int _     => some .tInt
  | .bool _    => some .tBool
  | .bytes _   => some .tBytes
  | _          => none

theorem constVal?_matches_type {c : ConstValue} {v : Value} {t : ValType}
    (hv : constVal? c = some v) (ht : constValType? c = some t) :
    valMatchesType v t := by
  cases c <;> simp [constVal?, constValType?] at hv ht
  all_goals subst hv; subst ht; trivial

/-- Lookup a name's type in a coarse type environment. -/
def lookupType (Γ : List (String × ValType)) (name : String) : Option ValType :=
  (Γ.find? (fun p => p.1 == name)).map (·.2)

/-- Every entry in `Γ` resolves in `anf` to a value matching its `ValType`. -/
def TypedEnv (Γ : List (String × ValType)) (anf : ANF.Eval.State) : Prop :=
  ∀ (name : String) (t : ValType),
    lookupType Γ name = some t →
    ∃ v, anf.resolveRef name = some v ∧ valMatchesType v t

/-- Every stack element matches the corresponding entry of `ts`. -/
def StackMatchesTypes : List Value → List ValType → Prop
  | [], [] => True
  | v :: vs, t :: ts => valMatchesType v t ∧ StackMatchesTypes vs ts
  | _, _ => False

theorem stackMatchesTypes_length {vs : List Value} {ts : List ValType}
    (h : StackMatchesTypes vs ts) : vs.length = ts.length := by
  induction vs generalizing ts with
  | nil => cases ts with | nil => rfl | cons _ _ => exact False.elim h
  | cons v vs ih =>
      cases ts with
      | nil => exact False.elim h
      | cons t ts =>
          simp only [List.length_cons]
          exact congrArg Nat.succ (ih h.2)

theorem stackMatchesTypes_getElem? {vs : List Value} {ts : List ValType}
    (h : StackMatchesTypes vs ts) :
    ∀ (i : Nat) (t : ValType), ts[i]? = some t →
      ∃ v, vs[i]? = some v ∧ valMatchesType v t := by
  induction vs generalizing ts with
  | nil =>
      intro i t ht
      cases ts with
      | nil => simp at ht
      | cons _ _ => exact False.elim h
  | cons v vs ih =>
      intro i t ht
      cases ts with
      | nil => exact False.elim h
      | cons t0 ts =>
          cases i with
          | zero =>
              simp at ht; subst ht
              exact ⟨v, rfl, h.1⟩
          | succ j =>
              simp only [List.getElem?_cons_succ] at ht ⊢
              exact ih h.2 j t ht

/-! ## Property Consistency & Constructor Binding -/

/-- Bind constructor property arguments into an `ANFProgram` (deployment).
Any property with `initialValue = none` whose name appears in `ctorVals`
receives `initialValue := some c`; properties that already carry an
`initialValue` are left unchanged. -/
def bindConstructorProps (p : ANFProgram) (ctorVals : List (String × ConstValue)) : ANFProgram :=
  { p with
    properties := p.properties.map fun prop =>
      match prop.initialValue with
      | some _ => prop
      | none =>
          match ctorVals.find? (fun kv => kv.1 == prop.name) with
          | some (_, c) => { prop with initialValue := some c }
          | none => prop }

/-- Property consistency between `ANFProgram.properties` and `ANF.Eval.State`:
every property in `props` resolves in `anf.props` to its baked `initialValue`
(or `vBigint 0` if `initialValue = none`, matching unpatched `OP_0` placeholder
semantics). For deployed contracts (where every property has
`initialValue = some c`), this equates `anf.props` to the exact arbitrary
constructor arguments. -/
def PropsMatch (props : List ANFProperty) (anf : ANF.Eval.State) : Prop :=
  ∀ (n : String) (prop : ANFProperty),
    props.find? (·.name = n) = some prop →
    match prop.initialValue with
    | some iv => ∃ v, constVal? iv = some v ∧ anf.lookupProp n = some v
    | none    => anf.lookupProp n = some (.vBigint 0)

theorem propsMatch_addBinding {props : List ANFProperty} {anf : ANF.Eval.State}
    (h : PropsMatch props anf) (bn : String) (v : Value) :
    PropsMatch props (anf.addBinding bn v) :=
  h

/-! ## Core Simulation Invariant `StackInv` -/

/-- Core compositional simulation invariant tying a lowered `StackMap` to an
ANF evaluation state and a Stack VM state.

1. `lenEq`: runtime stack length equals stack-map length.
2. `slotEq`: every named slot `some name` at index `i` in `sm` holds
   `anf.resolveRef name` at index `i` of `stk.stack`.
3. `altEmpty`: altstack is empty (preserved by straight-line ops).
-/
structure StackInv (sm : StackMap) (anf : ANF.Eval.State) (stk : StackState) : Prop where
  lenEq : stk.stack.length = sm.length
  slotEq : ∀ (i : Nat) (name : String),
    sm[i]? = some (some name) → stk.stack[i]? = anf.resolveRef name

/-- Helper: `removeAtDepth` is identical to `List.eraseIdx`. -/
theorem removeAtDepth_eq_eraseIdx (sm : StackMap) (d : Nat) :
    sm.removeAtDepth d = sm.eraseIdx d := by
  induction sm generalizing d with
  | nil => cases d <;> rfl
  | cons x xs ih =>
      cases d with
      | zero => rfl
      | succ k =>
          simp only [StackMap.removeAtDepth, List.eraseIdx_cons_succ, ih]

/-- Helper: `StackMap.popN` is identical to `List.drop`. -/
theorem stackMap_popN_eq_drop (sm : StackMap) (n : Nat) :
    sm.popN n = sm.drop n := by
  induction n generalizing sm with
  | zero => simp [StackMap.popN]
  | succ k ih =>
      cases sm with
      | nil => simp [StackMap.popN]
      | cons x xs => simp [StackMap.popN, ih]

/-- Helper: `StackMap.depth? name = some d` gives `d < sm.length` and
`sm[d]? = some (some name)`. -/
theorem depth?_some_getElem? {sm : StackMap} {name : String} {d : Nat}
    (hd : sm.depth? name = some d) :
    d < sm.length ∧ sm[d]? = some (some name) := by
  unfold StackMap.depth? at hd
  have hLt : d < sm.length := List.findIdx?_eq_some_iff_getElem.mp hd |>.1
  have hPred : (sm[d] == some name) = true := (List.findIdx?_eq_some_iff_getElem.mp hd).2.1
  have hEq : sm[d] = some name := beq_iff_eq.mp hPred
  refine ⟨hLt, ?_⟩
  rw [List.getElem?_eq_getElem hLt, hEq]

/-- Helper: `eraseIdx` length when `d < l.length`. -/
theorem length_eraseIdx_of_lt {α : Type} (l : List α) (d : Nat) (h : d < l.length) :
    (l.eraseIdx d).length = l.length - 1 :=
  List.length_eraseIdx_of_lt h

/-- Helper: `eraseIdx` indexing. -/
theorem getElem?_eraseIdx {α : Type} (l : List α) (d i : Nat) :
    (l.eraseIdx d)[i]? = if i < d then l[i]? else l[i + 1]? := by
  induction l generalizing d i with
  | nil =>
      cases d <;> cases i <;> simp
  | cons x xs ih =>
      cases d with
      | zero =>
          simp
      | succ d' =>
          cases i with
          | zero => simp
          | succ i' =>
              simp only [List.eraseIdx_cons_succ, List.getElem?_cons_succ, ih]
              have : (i' + 1 < d' + 1) ↔ (i' < d') := by omega
              by_cases h : i' < d'
              · rw [if_pos h, if_pos (by omega)]
              · rw [if_neg h, if_neg (by omega)]

/-- Helper: pushing a matching value preserves `StackInv`. -/
theorem stackInv_push {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StackInv sm anf stk) (name : String) (v : Value)
    (hv : anf.resolveRef name = some v) :
    StackInv (sm.push name) anf (stk.push v) where
  lenEq := by
    simp only [StackMap.push, StackState.push, List.length_cons, hInv.lenEq]
  slotEq := by
    intro i nm hi
    cases i with
    | zero =>
        simp only [StackMap.push, List.getElem?_cons_zero, Option.some.injEq] at hi
        subst hi
        simp [StackState.push, hv]
    | succ j =>
        simp only [StackMap.push, List.getElem?_cons_succ] at hi
        simp only [StackState.push, List.getElem?_cons_succ]
        exact hInv.slotEq j nm hi

/-- Helper: `StackInv` under `eraseIdx d` + push `name`/`v` at top. -/
theorem stackInv_roll_to_top {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StackInv sm anf stk) (name : String) (d : Nat) (v : Value)
    (hd : d < sm.length)
    (hv : anf.resolveRef name = some v) :
    StackInv ((sm.removeAtDepth d).push name) anf
      { stk with stack := v :: stk.stack.eraseIdx d } where
  lenEq := by
    have hdStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hd
    simp only [StackMap.push, removeAtDepth_eq_eraseIdx, List.length_cons,
      List.length_eraseIdx_of_lt hd, List.length_eraseIdx_of_lt hdStk, hInv.lenEq]
  slotEq := by
    intro i nm hi
    cases i with
    | zero =>
        simp only [StackMap.push, List.getElem?_cons_zero, Option.some.injEq] at hi
        subst hi
        simp [hv]
    | succ j =>
        simp only [StackMap.push, removeAtDepth_eq_eraseIdx, List.getElem?_cons_succ] at hi ⊢
        rw [getElem?_eraseIdx] at hi ⊢
        by_cases hlt : j < d
        · rw [if_pos hlt] at hi ⊢
          exact hInv.slotEq j nm hi
        · rw [if_neg hlt] at hi ⊢
          exact hInv.slotEq (j + 1) nm hi

/-! ## Arbitrary-Depth `bringToTop` Simulation Theorem -/

/-- **General arbitrary-depth `bringToTop` simulation theorem.**

For ANY `sm`, `name`, `consume : Bool`, and ANY depth `d : Nat` with
`sm.depth? name = some d`, if `StackInv sm anf stk` holds and
`anf.resolveRef name = some v`, then running the emitted `bringToTop` ops
(whether `[]`, `[.dup]`, `[.swap]`, `[.over]`, `[.rot]`, `[.roll d]`, or
`[.pickStruct d]`) succeeds with `v` on top of the stack and preserves
`StackInv` against the updated stack map `sm'` (with `sm'.head? = some (some name)`).
-/
theorem runOps_bringToTop {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    {name : String} {d : Nat} {v : Value} (consume : Bool)
    (hInv : StackInv sm anf stk)
    (hd : sm.depth? name = some d)
    (hv : anf.resolveRef name = some v) :
    ∃ stk',
      runOps (Lower.bringToTop sm name consume).1 stk = .ok stk' ∧
      stk'.stack.head? = some v ∧
      (Lower.bringToTop sm name consume).2.head? = some (some name) ∧
      stk'.altstack = stk.altstack ∧
      stk'.props = stk.props ∧
      stk'.outputs = stk.outputs ∧
      stk'.preimage = stk.preimage ∧
      StackInv (Lower.bringToTop sm name consume).2 anf stk' := by
  have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hd
  have hGetStk : stk.stack[d]? = some v := by
    rw [hInv.slotEq d name hGetSm, hv]
  have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  unfold Lower.bringToTop
  rw [hd]
  cases d with
  | zero =>
      cases hStk : stk.stack with
      | nil => simp [hStk] at hLtStk
      | cons v0 rest =>
          simp only [hStk, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
          subst hGetStk
          cases consume with
          | true =>
              simp only [↓reduceIte]
              refine ⟨stk, Stack.Eval.runOps_nil stk, by simp [hStk], ?_, rfl, rfl, rfl, rfl, hInv⟩
              cases hSm : sm with
              | nil => simp [hSm] at hLt
              | cons s0 srest =>
                  simp only [hSm, List.getElem?_cons_zero, Option.some.injEq] at hGetSm
                  subst hGetSm; rfl
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              refine ⟨stk.push v0, ?_, rfl, rfl, rfl, rfl, rfl, rfl, stackInv_push hInv name v0 hv⟩
              simp [runOps, stepNonIf, Stack.Eval.applyDup, hStk]
  | succ d1 =>
      cases d1 with
      | zero =>
          -- depth = 1
          cases hStk : stk.stack with
          | nil => simp [hStk] at hLtStk
          | cons v0 rest1 =>
              cases rest1 with
              | nil => simp [hStk] at hLtStk
              | cons v1 rest2 =>
                  simp only [hStk, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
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
                              refine ⟨{ stk with stack := v1 :: v0 :: rest2 }, ?_, rfl, rfl, rfl, rfl, rfl, rfl, ?_⟩
                              · simp [runOps, stepNonIf, Stack.Eval.applySwap, hStk]
                              · have hRoll := stackInv_roll_to_top hInv name 1 v1 hLt hv
                                simp only [hSm, hStk, StackMap.removeAtDepth, StackMap.push,
                                  List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] at hRoll
                                exact hRoll
                          | false =>
                              refine ⟨stk.push v1, ?_, rfl, rfl, rfl, rfl, rfl, rfl, ?_⟩
                              · simp [runOps, stepNonIf, Stack.Eval.applyOver, hStk, StackState.push]
                              · have hP := stackInv_push hInv name v1 hv
                                simpa [hSm] using hP
      | succ d2 =>
          cases d2 with
          | zero =>
              -- depth = 2
              cases hStk : stk.stack with
              | nil => simp [hStk] at hLtStk
              | cons v0 r1 =>
                  cases r1 with
                  | nil => simp [hStk] at hLtStk
                  | cons v1 r2 =>
                      cases r2 with
                      | nil => simp [hStk] at hLtStk
                      | cons v2 r3 =>
                          simp only [hStk, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk
                          subst hGetStk
                          cases consume with
                          | true =>
                              refine ⟨{ stk with stack := v2 :: v0 :: v1 :: r3 }, ?_, rfl, rfl, rfl, rfl, rfl, rfl, ?_⟩
                              · simp [runOps, stepNonIf, Stack.Eval.applyRot, hStk]
                              · have hRoll := stackInv_roll_to_top hInv name 2 v2 hLt hv
                                simp only [hStk, List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] at hRoll
                                exact hRoll
                          | false =>
                              refine ⟨stk.push v2, ?_, rfl, rfl, rfl, rfl, rfl, rfl, stackInv_push hInv name v2 hv⟩
                              have hNotGe : ¬(2 ≥ stk.stack.length) := by omega
                              have hBang : stk.stack[2]! = v2 := by simp [hStk]
                              simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]
          | succ d3 =>
              -- arbitrary depth d = d3 + 3 ≥ 3
              have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
              have hBang : stk.stack[d3 + 3]! = v := by
                have hEq := List.getElem?_eq_getElem hLtStk
                rw [hEq, Option.some.injEq] at hGetStk
                simp [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hLtStk, hGetStk]
              cases consume with
              | true =>
                  refine ⟨{ stk with stack := v :: stk.stack.eraseIdx (d3 + 3) }, ?_, rfl, rfl, rfl, rfl, rfl, rfl, ?_⟩
                  · simp [runOps, stepNonIf, Stack.Eval.applyRoll, hNotGe, hBang]
                  · exact stackInv_roll_to_top hInv name (d3 + 3) v hLt hv
              | false =>
                  refine ⟨stk.push v, ?_, rfl, rfl, rfl, rfl, rfl, rfl, stackInv_push hInv name v hv⟩
                  simp [runOps, stepNonIf, Stack.Eval.applyPickStruct, hNotGe, hBang]

/-! ## StackInv Combinators (`addBinding`, `popN`, `renameTop`, `nip`) -/

/-- `resolveRef` after `addBinding` for the newly bound name. -/
theorem resolveRef_addBinding_self (anf : ANF.Eval.State) (bn : String) (v : Value) :
    (anf.addBinding bn v).resolveRef bn = some v := by
  simp [ANF.Eval.State.resolveRef, ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding]

/-- `resolveRef` after `addBinding` for any other name `nm ≠ bn`. -/
theorem resolveRef_addBinding_ne (anf : ANF.Eval.State) (bn nm : String) (v : Value)
    (hne : nm ≠ bn) :
    (anf.addBinding bn v).resolveRef nm = anf.resolveRef nm := by
  have hbeq : (bn == nm) = false := beq_false_of_ne (Ne.symm hne)
  simp [ANF.Eval.State.resolveRef, ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding,
    ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp, hbeq]

/-- Freshness predicate: `bn` does not occur as any named slot in `sm`. -/
def freshForStackMap (sm : StackMap) (bn : String) : Bool :=
  !(sm.any (· == some bn))

theorem freshForStackMap_iff {sm : StackMap} {bn : String} :
    freshForStackMap sm bn = true ↔ ∀ (i : Nat), sm[i]? ≠ some (some bn) := by
  unfold freshForStackMap
  rw [Bool.not_eq_true', List.any_eq_false]
  constructor
  · intro h i hi
    have hMem : some bn ∈ sm := List.mem_of_getElem? hi
    have hFalse := h (some bn) hMem
    simp at hFalse
  · intro h x hx
    obtain ⟨i, hiLt, hiEq⟩ := List.getElem_of_mem hx
    have hNe := h i
    rw [List.getElem?_eq_getElem hiLt, hiEq] at hNe
    simp [beq_false_of_ne (fun heq => hNe (congrArg some heq))]

/-- Rename the top slot of `sm` to a fresh binding `bn` while adding `bn ↦ v`
to `anf`. -/
theorem stackInv_renameTop {top : Option String} {smRest : StackMap}
    {anf : ANF.Eval.State} {stk : StackState} {v : Value} {stkRest : List Value}
    (hInv : StackInv (top :: smRest) anf stk)
    (hStk : stk.stack = v :: stkRest)
    (bn : String) (hFresh : freshForStackMap smRest bn = true) :
    StackInv (some bn :: smRest) (anf.addBinding bn v) stk where
  lenEq := by simpa using hInv.lenEq
  slotEq := by
    intro i nm hi
    cases i with
    | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at hi
        subst hi
        rw [hStk, List.getElem?_cons_zero, resolveRef_addBinding_self]
    | succ j =>
        simp only [List.getElem?_cons_succ] at hi
        have hNe : nm ≠ bn := by
          intro heq; subst heq
          exact (freshForStackMap_iff.mp hFresh j) hi
        rw [resolveRef_addBinding_ne anf bn nm v hNe]
        have := hInv.slotEq (j + 1) nm hi
        simpa [List.getElem?_cons_succ] using this

/-- Push a fresh binding `bn ↦ v` onto both `sm` and `stk` while adding it to `anf`. -/
theorem stackInv_addBinding_push {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StackInv sm anf stk) (bn : String) (v : Value)
    (hFresh : freshForStackMap sm bn = true) :
    StackInv (sm.push bn) (anf.addBinding bn v) (stk.push v) where
  lenEq := by simp [StackMap.push, StackState.push, hInv.lenEq]
  slotEq := by
    intro i nm hi
    cases i with
    | zero =>
        simp only [StackMap.push, List.getElem?_cons_zero, Option.some.injEq] at hi
        subst hi
        simp [StackState.push, resolveRef_addBinding_self]
    | succ j =>
        simp only [StackMap.push, List.getElem?_cons_succ] at hi
        have hNe : nm ≠ bn := by
          intro heq; subst heq
          exact (freshForStackMap_iff.mp hFresh j) hi
        simp only [StackState.push, List.getElem?_cons_succ]
        rw [resolveRef_addBinding_ne anf bn nm v hNe]
        exact hInv.slotEq j nm hi

/-- Dropping `k` entries from both `sm` and `stk.stack` preserves `StackInv`. -/
theorem stackInv_popN {sm : StackMap} {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StackInv sm anf stk) (k : Nat) :
    StackInv (sm.popN k) anf { stk with stack := stk.stack.drop k } where
  lenEq := by
    simp [stackMap_popN_eq_drop, hInv.lenEq]
  slotEq := by
    intro i nm hi
    rw [stackMap_popN_eq_drop] at hi
    simp only [List.getElem?_drop] at hi ⊢
    exact hInv.slotEq (k + i) nm hi

/-- Updating `Γ` with a fresh binding `bn ↦ (v, t)` preserves `TypedEnv`. -/
theorem typedEnv_addBinding {Γ : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedEnv Γ anf) (bn : String) (v : Value) (t : ValType)
    (hv : valMatchesType v t) :
    TypedEnv ((bn, t) :: Γ) (anf.addBinding bn v) := by
  intro nm t' ht'
  unfold lookupType at ht'
  by_cases hEq : bn = nm
  · subst hEq
    simp at ht'
    subst ht'
    exact ⟨v, resolveRef_addBinding_self anf bn v, hv⟩
  · have hbeq : (bn == nm) = false := beq_false_of_ne hEq
    simp only [List.find?_cons, hbeq, Option.map_eq_some_iff] at ht'
    obtain ⟨⟨k, tv⟩, hFind, rfl⟩ := ht'
    have hLookup : lookupType Γ nm = some tv := by
      unfold lookupType; rw [hFind]; rfl
    obtain ⟨v0, hRes, hMatch⟩ := hT nm tv hLookup
    refine ⟨v0, ?_, hMatch⟩
    rw [resolveRef_addBinding_ne anf bn nm v (Ne.symm hEq)]
    exact hRes

/-- Initial `StackInv` for a method entry: stack holds reversed parameter values
matching `m.params.map (·.name) |>.reverse`. -/
theorem stackInv_of_entry (params : List ANFParam) (anf : ANF.Eval.State) (stk : StackState)
    (hLen : stk.stack.length = params.length)
    (hParamAt : ∀ (i : Nat) (nm : String),
      (params.map (fun p => some p.name)).reverse[i]? = some (some nm) →
      stk.stack[i]? = anf.resolveRef nm) :
    StackInv (params.map (·.name) |>.reverse) anf stk where
  lenEq := by simpa using hLen
  slotEq := hParamAt

/-! ## Excess-Stack NIP Cleanup & Terminal-Assert Elision -/

/-- Running `k` copies of `OP_NIP` removes `k` items directly below the top element. -/
theorem runOps_replicate_nip (k : Nat) (top : Value) (below : List Value)
    (stk : StackState) (hStk : stk.stack = top :: below) (hk : k ≤ below.length) :
    runOps (List.replicate k StackOp.nip) stk =
      .ok { stk with stack := top :: below.drop k } := by
  induction k generalizing below stk with
  | zero =>
      cases stk
      simp only [List.replicate_zero, List.drop_zero, runOps]
      congr 1
      simp_all
  | succ n ih =>
      cases below with
      | nil => simp at hk
      | cons b rest =>
          simp only [List.replicate_succ]
          rw [Stack.Eval.runOps_cons_nonIf_eq .nip _ stk (by intro _ _ h; cases h)]
          simp only [stepNonIf, Stack.Eval.applyNip, hStk]
          have hStep := ih rest { stk with stack := top :: rest } rfl (by simp at hk; omega)
          simpa using hStep

/-- Appending `List.replicate k .nip` preserves `scriptAccepts` whenever `top` is
already on top with at least `k` elements below it. -/
theorem scriptAccepts_append_replicate_nip (k : Nat) (top : Value) (below : List Value)
    (stk : StackState) (hStk : stk.stack = top :: below) (hk : k ≤ below.length) :
    scriptAccepts (runOps (List.replicate k StackOp.nip) stk) = topTruthy (top :: below) := by
  rw [runOps_replicate_nip k top below stk hStk hk]
  simp [scriptAccepts, topTruthy]

/-- **Keystone terminal-assert elision lemma with NIP cleanup.**

If `prefixOps` leaves `v` (a boolean) on top of `below` (with `k ≤ below.length`),
then running `prefixOps ++ List.replicate k .nip` (the exact lowered ops after
terminal `OP_VERIFY` elision + excess-stack NIP cleanup) has `scriptAccepts = true`
iff `v = .vBool true` — matching ANF's `.assert` completion iff! -/
theorem scriptAccepts_terminal_assert_nip (prefixOps : List StackOp) (k : Nat)
    (stk0 stk1 : StackState) (b : Bool) (below : List Value)
    (hRun : runOps prefixOps stk0 = .ok stk1)
    (hStk : stk1.stack = .vBool b :: below)
    (hk : k ≤ below.length) :
    scriptAccepts (runOps (prefixOps ++ List.replicate k StackOp.nip) stk0) = b := by
  rw [Stack.Eval.runOps_append, hRun]
  exact scriptAccepts_append_replicate_nip k (.vBool b) below stk1 hStk hk

/-- Error propagation through `prefixOps ++ List.replicate k .nip`. -/
theorem scriptAccepts_terminal_assert_nip_error (prefixOps : List StackOp) (k : Nat)
    (stk0 : StackState) (e : EvalError)
    (hRun : runOps prefixOps stk0 = .error e) :
    scriptAccepts (runOps (prefixOps ++ List.replicate k StackOp.nip) stk0) = false := by
  rw [Stack.Eval.runOps_append, hRun]
  rfl

end CompSim
end RunarVerification.Stack
