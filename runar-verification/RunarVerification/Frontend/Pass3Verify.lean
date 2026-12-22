/-
  RunarVerification/Frontend/Pass3Verify.lean

  Wave 31: Formal Pass-3 Core Typechecker Soundness & Fixed-Array Expansion
  Equivalence (`03-typecheck.ts` + `03b-expand-fixed-arrays.ts`).

  Part A — Core Typechecker Soundness (`typecheckExpr`, `typecheckStmtsStrict`):
    * Collapses Rúnar's `ANFType` vocabulary onto the three runtime scalar
      value sorts (`BaseType.bigint`, `BaseType.bool`, `BaseType.bytes`).
    * Checks core expressions (`intLit`, `boolLit`, `bytesLit`, `var`, `prop`,
      `binOp`, `unaryOp`, `ternary`) and statements (`varDecl`, `assign`,
      `assert`, `ifStmt`, `forLoop`, `exprStmt`, `returnStmt`, `rawScript`).
    * Proves `typecheckExpr_sound`: any well-typed expression that evaluates
      under `Frontend.evalExprFuel` produces a value matching its inferred
      `BaseType`.
    * Proves `typecheckStmtsStrict_sound`: any well-typed statement sequence
      preserves the typing invariant across all locals and produces a return
      value matching the declared return type (when returning).
    * Proves `wellTyped_assert_no_typeError`: a well-typed `assert` statement
      never fails with a runtime `.typeError`.

  Part B — Pass-3b `expandFixedArrays` Semantic Equivalence:
    * Models the scalar-slot lowering of `FixedArray<T, N>` into `base__0`,
      ..., `base__(N-1)`:
        - `expandFixedArrayRead`: nested ternary chain `idx === k ? base__k : ...`
        - `expandFixedArrayWrite`: conditional per-slot updates
          `if (idx === k) { base__k = val; }`
    * Proves `expandFixedArrayRead_correct`: for every `0 ≤ i < n`, evaluating
      the expanded read expression yields `arr[i]` exactly.
    * Proves `expandFixedArrayWrite_correct`: for every `0 ≤ i < n`, executing
      the expanded write statements updates slot `base__i` to `val` and leaves
      every other local (including every slot `base__j` for `j ≠ i`) untouched.

  Zero axioms, zero `native_decide`, zero `sorry`.
-/

import RunarVerification.Frontend.Eval
import RunarVerification.Frontend.LowerProof
import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Frontend.Pass3Verify

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Frontend

/-! ## Part A: Pass-3 Core Typechecker & Type-Soundness Proofs -/

/-- The three runtime scalar value sorts inhabited by Rúnar expressions. -/
inductive BaseType where
  | bigint
  | bool
  | bytes
  deriving DecidableEq, Repr, Inhabited

/-- Collapse an `ANFType` to its runtime `BaseType`. Every cryptographic /
address / point / preimage type is a `ByteString` at runtime. -/
def anfTypeToBaseType : ANFType → BaseType
  | .bigint => .bigint
  | .bool   => .bool
  | _       => .bytes

/-- Runtime value typing relation: `ValueHasType v τ` holds iff `v` inhabits `τ`. -/
def ValueHasType : Value → BaseType → Prop
  | .vBigint _, .bigint => True
  | .vBool _,   .bool   => True
  | .vBytes _,  .bytes  => True
  | _,          _       => False

/-- Typing context mapping variable/property names to `BaseType` (most-recent wins). -/
abbrev TyCtx := List (String × BaseType)

def lookupTy (ctx : TyCtx) (nm : String) : Option BaseType :=
  (ctx.find? (·.fst == nm)).map Prod.snd

/-- Runtime environment typing invariant: every name typed in `ctx` resolves in
`env` to a value of that `BaseType`. -/
def EnvTyped (ctx : TyCtx) (env : List (String × Value)) : Prop :=
  ∀ nm τ, lookupTy ctx nm = some τ →
    ∃ v, ((env.find? (·.fst == nm)).map Prod.snd) = some v ∧ ValueHasType v τ

/-- Full `ASTState` typing invariant over `(Γparams, Γprops, Γlocals)`.
`localsClosed` ensures no untyped local can silently shadow a typed parameter. -/
structure TypedState (Γp Γprop Γl : TyCtx) (s : ASTState) : Prop where
  paramsOk     : EnvTyped Γp s.params
  propsOk      : EnvTyped Γprop s.props
  localsOk     : EnvTyped Γl s.locals
  localsClosed : ∀ nm, lookupTy Γl nm = none → s.lookupLocal nm = none

theorem lookupTy_cons_self (ctx : TyCtx) (nm : String) (τ : BaseType) :
    lookupTy ((nm, τ) :: ctx) nm = some τ := by
  simp [lookupTy]

theorem lookupTy_cons_ne (ctx : TyCtx) (nm nm' : String) (τ : BaseType)
    (hne : nm ≠ nm') :
    lookupTy ((nm, τ) :: ctx) nm' = lookupTy ctx nm' := by
  unfold lookupTy
  rw [List.find?_cons]
  have hbeq : (nm == nm') = false := beq_false_of_ne hne
  simp [hbeq]

theorem envTyped_cons {ctx : TyCtx} {env : List (String × Value)}
    {nm : String} {v : Value} {τ : BaseType}
    (hEnv : EnvTyped ctx env) (hv : ValueHasType v τ) :
    EnvTyped ((nm, τ) :: ctx) ((nm, v) :: env) := by
  intro x τ' hx
  by_cases hEq : nm = x
  · subst hEq
    rw [lookupTy_cons_self] at hx
    injection hx with hτ
    subst hτ
    refine ⟨v, ?_, hv⟩
    simp
  · rw [lookupTy_cons_ne ctx nm x τ hEq] at hx
    obtain ⟨v', hv', hvt⟩ := hEnv x τ' hx
    refine ⟨v', ?_, hvt⟩
    rw [List.find?_cons]
    have hbeq : (nm == x) = false := beq_false_of_ne hEq
    simp [hbeq, hv']

theorem envTyped_update_same {ctx : TyCtx} {env : List (String × Value)}
    {nm : String} {v : Value} {τ : BaseType}
    (hEnv : EnvTyped ctx env) (hHas : lookupTy ctx nm = some τ) (hv : ValueHasType v τ) :
    EnvTyped ctx ((nm, v) :: env) := by
  intro x τ' hx
  by_cases hEq : nm = x
  · subst hEq
    rw [hHas] at hx
    injection hx with hτ
    subst hτ
    refine ⟨v, ?_, hv⟩
    simp
  · obtain ⟨v', hv', hvt⟩ := hEnv x τ' hx
    refine ⟨v', ?_, hvt⟩
    rw [List.find?_cons]
    have hbeq : (nm == x) = false := beq_false_of_ne hEq
    simp [hbeq, hv']

private theorem find?_filter_of_pred {α : Type} (p q : α → Bool) :
    ∀ (xs : List α) (a : α),
      xs.find? q = some a → p a = true →
      (xs.filter p).find? q = some a
  | [], _, h, _ => by simp at h
  | x :: xs, a, h, hpa => by
      rw [List.find?_cons] at h
      cases hqx : q x
      · rw [hqx] at h
        rw [List.filter_cons]
        cases hpx : p x
        · simp only [Bool.false_eq_true, ↓reduceIte]
          exact find?_filter_of_pred p q xs a h hpa
        · simp only [↓reduceIte, List.find?_cons, hqx]
          exact find?_filter_of_pred p q xs a h hpa
      · rw [hqx] at h
        injection h with hxa
        subst hxa
        rw [List.filter_cons, hpa]
        simp only [↓reduceIte, List.find?_cons, hqx]

private theorem find?_filter_none_of_pred_false {α : Type} (p q : α → Bool) :
    ∀ (xs : List α),
      (∀ a, q a = true → p a = false) →
      (xs.filter p).find? q = none
  | [], _ => rfl
  | x :: xs, h => by
      rw [List.filter_cons]
      cases hpx : p x
      · simp only [Bool.false_eq_true, ↓reduceIte]
        exact find?_filter_none_of_pred_false p q xs h
      · simp only [↓reduceIte, List.find?_cons]
        cases hqx : q x
        · exact find?_filter_none_of_pred_false p q xs h
        · have hf := h x hqx
          rw [hpx] at hf
          cases hf

private theorem find?_fst_eq {α : Type} {xs : List (String × α)} {nm : String} {kv : String × α}
    (h : xs.find? (·.fst == nm) = some kv) : kv.fst = nm := by
  have hp : (kv.fst == nm) = true := by simpa using List.find?_some h
  exact eq_of_beq hp

theorem envTyped_restoreScope {Γl : TyCtx} {after before : ASTState}
    (hBefore : EnvTyped Γl before.locals)
    (hAfter : EnvTyped Γl after.locals) :
    EnvTyped Γl (after.restoreScope before).locals := by
  intro nm τ hnm
  obtain ⟨vb, hvb, _⟩ := hBefore nm τ hnm
  obtain ⟨va, hva, hvat⟩ := hAfter nm τ hnm
  refine ⟨va, ?_, hvat⟩
  simp only [ASTState.restoreScope]
  cases hfind : after.locals.find? (·.fst == nm) with
  | none => simp [hfind] at hva
  | some kv =>
      simp [hfind] at hva
      subst hva
      have hkey : kv.fst = nm := find?_fst_eq hfind
      have hpred : (before.lookupLocal kv.1).isSome = true := by
        rw [hkey]
        simp [ASTState.lookupLocal, hvb]
      have hfilt := find?_filter_of_pred
        (fun kv : String × Value => (before.lookupLocal kv.1).isSome)
        (fun kv : String × Value => kv.fst == nm)
        after.locals kv hfind hpred
      simp [hfilt]

theorem localsClosed_restoreScope {Γl : TyCtx} {after before : ASTState}
    (hBeforeClosed : ∀ nm, lookupTy Γl nm = none → before.lookupLocal nm = none) :
    ∀ nm, lookupTy Γl nm = none → (after.restoreScope before).lookupLocal nm = none := by
  intro nm hNone
  have hB : before.lookupLocal nm = none := hBeforeClosed nm hNone
  have hfilt :
      (after.locals.filter (fun kv => (before.lookupLocal kv.1).isSome)).find? (·.fst == nm) = none := by
    apply find?_filter_none_of_pred_false
    intro kv hq
    have hkey : kv.fst = nm := eq_of_beq (by simpa using hq)
    rw [hkey, hB]
    rfl
  show Option.map Prod.snd ((after.locals.filter (fun kv => (before.lookupLocal kv.1).isSome)).find? (·.fst == nm)) = none
  rw [hfilt]; rfl

theorem envTyped_filter_ne {ctx : TyCtx} {env : List (String × Value)} {iv : String}
    (hEnv : EnvTyped ctx env) (hNotIn : lookupTy ctx iv = none) :
    EnvTyped ctx (env.filter (·.fst != iv)) := by
  intro nm τ hnm
  obtain ⟨v, hv, hvt⟩ := hEnv nm τ hnm
  refine ⟨v, ?_, hvt⟩
  cases hfind : env.find? (·.fst == nm) with
  | none => simp [hfind] at hv
  | some kv =>
      simp [hfind] at hv
      subst hv
      have hkey : kv.fst = nm := find?_fst_eq hfind
      have hne : nm ≠ iv := by
        intro heq; subst heq; rw [hNotIn] at hnm; cases hnm
      have hpred : (kv.fst != iv) = true := by
        rw [hkey]
        exact bne_iff_ne.mpr hne
      have hfilt := find?_filter_of_pred
        (fun kv : String × Value => kv.fst != iv)
        (fun kv : String × Value => kv.fst == nm)
        env kv hfind hpred
      simp [hfilt]

/-- Pass-3 binary operator type rule matching `03-typecheck.ts` and `ANF.Eval.evalBinOp`. -/
def typecheckBinOp (op : String) (tl tr : BaseType) (rt : Option String) : Option BaseType :=
  match op, tl, tr with
  | "+",  .bigint, .bigint => some .bigint
  | "-",  .bigint, .bigint => some .bigint
  | "*",  .bigint, .bigint => some .bigint
  | "/",  .bigint, .bigint => some .bigint
  | "%",  .bigint, .bigint => some .bigint
  | "<",  .bigint, .bigint => some .bool
  | "<=", .bigint, .bigint => some .bool
  | ">",  .bigint, .bigint => some .bool
  | ">=", .bigint, .bigint => some .bool
  | "&&", .bool,   .bool   => some .bool
  | "||", .bool,   .bool   => some .bool
  | "===", .bytes, .bytes  => some .bool
  | "===", .bigint, .bigint => if rt == some "bytes" then none else some .bool
  | "===", .bytes,  .bigint => if rt == some "bytes" then none else some .bool
  | "===", .bigint, .bytes  => if rt == some "bytes" then none else some .bool
  | "===", .bool,   .bool   => if rt == some "bytes" then none else some .bool
  | "!==", .bytes, .bytes  => some .bool
  | "!==", .bigint, .bigint => if rt == some "bytes" then none else some .bool
  | "!==", .bytes,  .bigint => if rt == some "bytes" then none else some .bool
  | "!==", .bigint, .bytes  => if rt == some "bytes" then none else some .bool
  | "!==", .bool,   .bool   => if rt == some "bytes" then none else some .bool
  | "&",  .bytes,  .bytes  => some .bytes
  | "&",  .bigint, .bigint => some .bytes
  | "&",  .bytes,  .bigint => some .bytes
  | "&",  .bigint, .bytes  => some .bytes
  | "|",  .bytes,  .bytes  => some .bytes
  | "|",  .bigint, .bigint => some .bytes
  | "|",  .bytes,  .bigint => some .bytes
  | "|",  .bigint, .bytes  => some .bytes
  | "^",  .bytes,  .bytes  => some .bytes
  | "^",  .bigint, .bigint => some .bytes
  | "^",  .bytes,  .bigint => some .bytes
  | "^",  .bigint, .bytes  => some .bytes
  | "<<", .bytes,  .bigint => some .bytes
  | "<<", .bigint, .bigint => some .bytes
  | ">>", .bytes,  .bigint => some .bytes
  | ">>", .bigint, .bigint => some .bytes
  | _,    _,       _       => none

/-- Pass-3 unary operator type rule matching `03-typecheck.ts` and `ANF.Eval.evalUnaryOp`. -/
def typecheckUnaryOp (op : String) (to : BaseType) : Option BaseType :=
  match op, to with
  | "!", .bool   => some .bool
  | "-", .bigint => some .bigint
  | "~", .bytes  => some .bytes
  | "~", .bigint => some .bytes
  | _,   _       => none

private theorem evalBinOp_eq_bool_of_eq (a b : Value) (rt : Option String) (out : Value)
    (h : evalBinOp "===" a b rt = .ok out) : ValueHasType out .bool := by
  unfold evalBinOp at h
  simp only [Pure.pure, Except.pure] at h
  split at h
  · cases h1 : a.asBytes? <;> cases h2 : b.asBytes? <;>
      simp only [h1, h2, Except.ok.injEq, reduceCtorEq] at h
    subst h; trivial
  · cases a <;> cases b <;>
      simp only [Except.ok.injEq, reduceCtorEq] at h <;>
      (subst h; trivial)

private theorem evalBinOp_neq_bool_of_neq (a b : Value) (rt : Option String) (out : Value)
    (h : evalBinOp "!==" a b rt = .ok out) : ValueHasType out .bool := by
  unfold evalBinOp at h
  simp only [Pure.pure, Except.pure] at h
  split at h
  · cases h1 : a.asBytes? <;> cases h2 : b.asBytes? <;>
      simp only [h1, h2, Except.ok.injEq, reduceCtorEq] at h
    subst h; trivial
  · cases a <;> cases b <;>
      simp only [Except.ok.injEq, reduceCtorEq] at h <;>
      (subst h; trivial)

/-- Soundness of `typecheckBinOp` against `ANF.Eval.evalBinOp`. -/
theorem typecheckBinOp_sound {op : String} {tl tr tout : BaseType} {rt : Option String}
    {lv rv out : Value}
    (hTy : typecheckBinOp op tl tr rt = some tout)
    (hl : ValueHasType lv tl) (hr : ValueHasType rv tr)
    (hEval : evalBinOp op lv rv rt = .ok out) :
    ValueHasType out tout := by
  unfold typecheckBinOp at hTy
  split at hTy
  · -- "+"
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp [evalBinOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · -- "-"
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp [evalBinOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · -- "*"
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp [evalBinOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · -- "/"
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp only [evalBinOp, Pure.pure, Except.pure] at hEval
    split at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "%"
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp only [evalBinOp, Pure.pure, Except.pure] at hEval
    split at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "<"
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp [evalBinOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · -- "<="
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp [evalBinOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · -- ">"
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp [evalBinOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · -- ">="
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp [evalBinOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · -- "&&"
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp [evalBinOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · -- "||"
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    simp [evalBinOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · -- "===" bytes
    injection hTy with hO; subst hO
    exact evalBinOp_eq_bool_of_eq lv rv rt out hEval
  · -- "===" bigint
    split at hTy
    · cases hTy
    · injection hTy with hO; subst hO; exact evalBinOp_eq_bool_of_eq lv rv rt out hEval
  · -- "===" bytes/bigint
    split at hTy
    · cases hTy
    · injection hTy with hO; subst hO; exact evalBinOp_eq_bool_of_eq lv rv rt out hEval
  · -- "===" bigint/bytes
    split at hTy
    · cases hTy
    · injection hTy with hO; subst hO; exact evalBinOp_eq_bool_of_eq lv rv rt out hEval
  · -- "===" bool
    split at hTy
    · cases hTy
    · injection hTy with hO; subst hO; exact evalBinOp_eq_bool_of_eq lv rv rt out hEval
  · -- "!==" bytes
    injection hTy with hO; subst hO
    exact evalBinOp_neq_bool_of_neq lv rv rt out hEval
  · -- "!==" bigint
    split at hTy
    · cases hTy
    · injection hTy with hO; subst hO; exact evalBinOp_neq_bool_of_neq lv rv rt out hEval
  · -- "!==" bytes/bigint
    split at hTy
    · cases hTy
    · injection hTy with hO; subst hO; exact evalBinOp_neq_bool_of_neq lv rv rt out hEval
  · -- "!==" bigint/bytes
    split at hTy
    · cases hTy
    · injection hTy with hO; subst hO; exact evalBinOp_neq_bool_of_neq lv rv rt out hEval
  · -- "!==" bool
    split at hTy
    · cases hTy
    · injection hTy with hO; subst hO; exact evalBinOp_neq_bool_of_neq lv rv rt out hEval
  · -- "&" bytes/bytes
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ba bb
    change (match RunarVerification.Stack.zipBytesWith? (· &&& ·) ba bb with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op & expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· &&& ·) ba bb <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "&" bigint/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ia ib
    change (match RunarVerification.Stack.zipBytesWith? (· &&& ·) (RunarVerification.Stack.encodeMinimalLE ia) (RunarVerification.Stack.encodeMinimalLE ib) with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op & expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· &&& ·) (RunarVerification.Stack.encodeMinimalLE ia) (RunarVerification.Stack.encodeMinimalLE ib) <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "&" bytes/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ba ib
    change (match RunarVerification.Stack.zipBytesWith? (· &&& ·) ba (RunarVerification.Stack.encodeMinimalLE ib) with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op & expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· &&& ·) ba (RunarVerification.Stack.encodeMinimalLE ib) <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "&" bigint/bytes
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ia bb
    change (match RunarVerification.Stack.zipBytesWith? (· &&& ·) (RunarVerification.Stack.encodeMinimalLE ia) bb with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op & expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· &&& ·) (RunarVerification.Stack.encodeMinimalLE ia) bb <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "|" bytes/bytes
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ba bb
    change (match RunarVerification.Stack.zipBytesWith? (· ||| ·) ba bb with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op | expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· ||| ·) ba bb <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "|" bigint/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ia ib
    change (match RunarVerification.Stack.zipBytesWith? (· ||| ·) (RunarVerification.Stack.encodeMinimalLE ia) (RunarVerification.Stack.encodeMinimalLE ib) with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op | expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· ||| ·) (RunarVerification.Stack.encodeMinimalLE ia) (RunarVerification.Stack.encodeMinimalLE ib) <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "|" bytes/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ba ib
    change (match RunarVerification.Stack.zipBytesWith? (· ||| ·) ba (RunarVerification.Stack.encodeMinimalLE ib) with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op | expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· ||| ·) ba (RunarVerification.Stack.encodeMinimalLE ib) <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "|" bigint/bytes
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ia bb
    change (match RunarVerification.Stack.zipBytesWith? (· ||| ·) (RunarVerification.Stack.encodeMinimalLE ia) bb with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op | expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· ||| ·) (RunarVerification.Stack.encodeMinimalLE ia) bb <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "^" bytes/bytes
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ba bb
    change (match RunarVerification.Stack.zipBytesWith? (· ^^^ ·) ba bb with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op ^ expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· ^^^ ·) ba bb <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "^" bigint/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ia ib
    change (match RunarVerification.Stack.zipBytesWith? (· ^^^ ·) (RunarVerification.Stack.encodeMinimalLE ia) (RunarVerification.Stack.encodeMinimalLE ib) with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op ^ expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· ^^^ ·) (RunarVerification.Stack.encodeMinimalLE ia) (RunarVerification.Stack.encodeMinimalLE ib) <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "^" bytes/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ba ib
    change (match RunarVerification.Stack.zipBytesWith? (· ^^^ ·) ba (RunarVerification.Stack.encodeMinimalLE ib) with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op ^ expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· ^^^ ·) ba (RunarVerification.Stack.encodeMinimalLE ib) <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "^" bigint/bytes
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ia bb
    change (match RunarVerification.Stack.zipBytesWith? (· ^^^ ·) (RunarVerification.Stack.encodeMinimalLE ia) bb with
            | some o => Except.ok (Value.vBytes o)
            | none => Except.error (EvalError.typeError "bin_op ^ expects equal-length byte values")) = .ok out at hEval
    cases hz : RunarVerification.Stack.zipBytesWith? (· ^^^ ·) (RunarVerification.Stack.encodeMinimalLE ia) bb <;> rw [hz] at hEval
    · cases hEval
    · injection hEval with hV; subst hV; trivial
  · -- "<<" bytes/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ba bi
    change (if bi < 0 then Except.error (EvalError.typeError "bin_op << negative shift")
            else Except.ok (Value.vBytes (RunarVerification.Stack.lshiftBytes ba bi.toNat))) = .ok out at hEval
    by_cases hneg : bi < 0
    · rw [if_pos hneg] at hEval; cases hEval
    · rw [if_neg hneg] at hEval; injection hEval with hV; subst hV; trivial
  · -- "<<" bigint/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ia bi
    change (if bi < 0 then Except.error (EvalError.typeError "bin_op << negative shift")
            else Except.ok (Value.vBytes (RunarVerification.Stack.lshiftBytes (RunarVerification.Stack.encodeMinimalLE ia) bi.toNat))) = .ok out at hEval
    by_cases hneg : bi < 0
    · rw [if_pos hneg] at hEval; cases hEval
    · rw [if_neg hneg] at hEval; injection hEval with hV; subst hV; trivial
  · -- ">>" bytes/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ba bi
    change (if bi < 0 then Except.error (EvalError.typeError "bin_op >> negative shift")
            else Except.ok (Value.vBytes (RunarVerification.Stack.rshiftBytes ba bi.toNat))) = .ok out at hEval
    by_cases hneg : bi < 0
    · rw [if_pos hneg] at hEval; cases hEval
    · rw [if_neg hneg] at hEval; injection hEval with hV; subst hV; trivial
  · -- ">>" bigint/bigint
    injection hTy with hO; subst hO
    cases lv <;> cases rv <;> simp only [ValueHasType] at hl hr <;> try exact False.elim hl <;> try exact False.elim hr
    rename_i ia bi
    change (if bi < 0 then Except.error (EvalError.typeError "bin_op >> negative shift")
            else Except.ok (Value.vBytes (RunarVerification.Stack.rshiftBytes (RunarVerification.Stack.encodeMinimalLE ia) bi.toNat))) = .ok out at hEval
    by_cases hneg : bi < 0
    · rw [if_pos hneg] at hEval; cases hEval
    · rw [if_neg hneg] at hEval; injection hEval with hV; subst hV; trivial
  · -- catch-all
    cases hTy

/-- Soundness of `typecheckUnaryOp` against `ANF.Eval.evalUnaryOp`. -/
theorem typecheckUnaryOp_sound {op : String} {to tout : BaseType} {rt : Option String}
    {ov out : Value}
    (hTy : typecheckUnaryOp op to = some tout)
    (ho : ValueHasType ov to)
    (hEval : evalUnaryOp op ov rt = .ok out) :
    ValueHasType out tout := by
  unfold typecheckUnaryOp at hTy
  split at hTy
  · injection hTy with hO; subst hO
    cases ov <;> simp only [ValueHasType] at ho <;> try exact False.elim ho
    simp [evalUnaryOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · injection hTy with hO; subst hO
    cases ov <;> simp only [ValueHasType] at ho <;> try exact False.elim ho
    simp [evalUnaryOp, Pure.pure, Except.pure] at hEval; subst hEval; trivial
  · injection hTy with hO; subst hO
    cases ov <;> simp only [ValueHasType] at ho <;> try exact False.elim ho
    rename_i bs
    change Except.ok (.vBytes (ByteArray.mk ((bs.toList.map (fun b => ~~~ b)).toArray))) = .ok out at hEval
    injection hEval with hV; subst hV; trivial
  · injection hTy with hO; subst hO
    cases ov <;> simp only [ValueHasType] at ho <;> try exact False.elim ho
    rename_i i
    change Except.ok (.vBytes (ByteArray.mk (((RunarVerification.Stack.encodeMinimalLE i).toList.map (fun b => ~~~ b)).toArray))) = .ok out at hEval
    injection hEval with hV; subst hV; trivial
  · cases hTy

private def typecheckHashSigBuiltin (fn : String) (argTys : List BaseType) : Option BaseType :=
  match fn, argTys with
  | "sha256", [.bytes] => some .bytes
  | "hash160", [.bytes] => some .bytes
  | "ripemd160", [.bytes] => some .bytes
  | "hash256", [.bytes] => some .bytes
  | "checkSig", [.bytes, .bytes] => some .bool
  | "verifyECDSA_P256", [.bytes, .bytes, .bytes] => some .bool
  | "verifyECDSA_P384", [.bytes, .bytes, .bytes] => some .bool
  | "verifyRabinSig", [.bytes, .bytes, .bytes, .bytes] => some .bool
  | "merkleRootSha256", [.bytes, .bytes, .bigint, .bigint] => some .bytes
  | "merkleRootHash256", [.bytes, .bytes, .bigint, .bigint] => some .bytes
  | "blake3Compress", [.bytes, .bytes] => some .bytes
  | "blake3Hash", [.bytes] => some .bytes
  | _, _ => none

private def typecheckMathBuiltin (fn : String) (argTys : List BaseType) : Option BaseType :=
  match fn, argTys with
  | "abs", [.bigint] => some .bigint
  | "sign", [.bigint] => some .bigint
  | "sqrt", [.bigint] => some .bigint
  | "log2", [.bigint] => some .bigint
  | "min", [.bigint, .bigint] => some .bigint
  | "max", [.bigint, .bigint] => some .bigint
  | "safediv", [.bigint, .bigint] => some .bigint
  | "safemod", [.bigint, .bigint] => some .bigint
  | "divmod", [.bigint, .bigint] => some .bigint
  | "percentOf", [.bigint, .bigint] => some .bigint
  | "pow", [.bigint, .bigint] => some .bigint
  | "gcd", [.bigint, .bigint] => some .bigint
  | "clamp", [.bigint, .bigint, .bigint] => some .bigint
  | "mulDiv", [.bigint, .bigint, .bigint] => some .bigint
  | "within", [.bigint, .bigint, .bigint] => some .bool
  | "bool", [.bigint] => some .bool
  | "bool", [.bool] => some .bool
  | _, _ => none

private def typecheckEcBuiltin (fn : String) (argTys : List BaseType) : Option BaseType :=
  match fn, argTys with
  | "ecAdd", [.bytes, .bytes] => some .bytes
  | "ecMul", [.bytes, .bigint] => some .bytes
  | "ecMulGen", [.bigint] => some .bytes
  | "ecNegate", [.bytes] => some .bytes
  | "ecOnCurve", [.bytes] => some .bool
  | "ecModReduce", [.bigint, .bigint] => some .bigint
  | "ecEncodeCompressed", [.bytes] => some .bytes
  | "ecMakePoint", [.bigint, .bigint] => some .bytes
  | "ecPointX", [.bytes] => some .bigint
  | "ecPointY", [.bytes] => some .bigint
  | "p256Add", [.bytes, .bytes] => some .bytes
  | "p256Mul", [.bytes, .bigint] => some .bytes
  | "p256MulGen", [.bigint] => some .bytes
  | "p256Negate", [.bytes] => some .bytes
  | "p256OnCurve", [.bytes] => some .bool
  | "p256EncodeCompressed", [.bytes] => some .bytes
  | "p384Add", [.bytes, .bytes] => some .bytes
  | "p384Mul", [.bytes, .bigint] => some .bytes
  | "p384MulGen", [.bigint] => some .bytes
  | "p384Negate", [.bytes] => some .bytes
  | "p384OnCurve", [.bytes] => some .bool
  | "p384EncodeCompressed", [.bytes] => some .bytes
  | _, _ => none

private def typecheckCryptoExtBuiltin (fn : String) (argTys : List BaseType) : Option BaseType :=
  match fn, argTys with
  | "verifyWOTS", [.bytes, .bytes, .bytes] => some .bool
  | "verifyWOTSPlus", [.bytes, .bytes, .bytes] => some .bool
  | "verifySLHDSA_SHA2_128s", [.bytes, .bytes, .bytes] => some .bool
  | "verifySLHDSA_SHA2_128f", [.bytes, .bytes, .bytes] => some .bool
  | "verifySLHDSA_SHA2_192s", [.bytes, .bytes, .bytes] => some .bool
  | "verifySLHDSA_SHA2_192f", [.bytes, .bytes, .bytes] => some .bool
  | "verifySLHDSA_SHA2_256s", [.bytes, .bytes, .bytes] => some .bool
  | "verifySLHDSA_SHA2_256f", [.bytes, .bytes, .bytes] => some .bool
  | "sha256Compress", [.bytes, .bytes] => some .bytes
  | "sha256Finalize", [.bytes, .bytes, .bigint] => some .bytes
  | "bbFieldAdd", [.bigint, .bigint] => some .bigint
  | "bbFieldSub", [.bigint, .bigint] => some .bigint
  | "bbFieldMul", [.bigint, .bigint] => some .bigint
  | "bbFieldInv", [.bigint] => some .bigint
  | "bbExt4Mul0", [.bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint] => some .bigint
  | "bbExt4Mul1", [.bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint] => some .bigint
  | "bbExt4Mul2", [.bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint] => some .bigint
  | "bbExt4Mul3", [.bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint] => some .bigint
  | "bbExt4Inv0", [.bigint, .bigint, .bigint, .bigint] => some .bigint
  | "bbExt4Inv1", [.bigint, .bigint, .bigint, .bigint] => some .bigint
  | "bbExt4Inv2", [.bigint, .bigint, .bigint, .bigint] => some .bigint
  | "bbExt4Inv3", [.bigint, .bigint, .bigint, .bigint] => some .bigint
  | _, _ => none

/-- Pass-3 builtin call signature table covering Rúnar's 67 core hash, signature,
math, Merkle, BLAKE3, secp256k1, NIST P-256/P-384, WOTS/WOTS+, SLH-DSA,
SHA-256 compression/finalization, and Baby Bear / Ext4 field builtins. -/
def typecheckBuiltinCall (fn : String) (argTys : List BaseType) : Option BaseType :=
  typecheckHashSigBuiltin fn argTys <|>
  typecheckMathBuiltin fn argTys <|>
  typecheckEcBuiltin fn argTys <|>
  typecheckCryptoExtBuiltin fn argTys

/-- Pass-3 byte-manipulation builtin signature table (13 builtins). -/
def typecheckCoreBytesBuiltin (fn : String) (argTys : List BaseType) : Option BaseType :=
  match fn, argTys with
  | "cat",          [.bytes, .bytes] => some .bytes
  | "len",          [.bytes] => some .bigint
  | "substr",       [.bytes, .bigint, .bigint] => some .bytes
  | "num2bin",      [.bigint, .bigint] => some .bytes
  | "int2str",      [.bigint, .bigint] => some .bytes
  | "bin2num",      [.bytes] => some .bigint
  | "unpack",       [.bytes] => some .bigint
  | "pack",         [.bigint] => some .bytes
  | "split",        [.bytes, .bigint] => some .bytes
  | "reverseBytes", [.bytes] => some .bytes
  | "left",         [.bytes, .bigint] => some .bytes
  | "right",        [.bytes, .bigint] => some .bytes
  | "toByteString", [.bytes] => some .bytes
  | _, _ => none

private theorem callBuiltin_merkle_bytes {vs : List Value} {out : Value} {txCtx : ByteArray}
    (h : callBuiltin? "merkleRootSha256" vs txCtx = .ok (some out) ∨
         callBuiltin? "merkleRootHash256" vs txCtx = .ok (some out)) :
    ValueHasType out .bytes := by
  rcases h with h | h <;> (
    cases vs with
    | cons a r1 => cases r1 with
      | cons b r2 => cases r2 with
        | cons c r3 => cases r3 with
          | cons d r4 => cases r4 with
            | nil =>
                conv at h => lhs; whnf
                cases ha : a.asBytes? <;> cases hb : b.asBytes? <;> cases hc : c.asInt? <;> cases hd : d.asInt? <;>
                  simp only [ha, hb, hc, hd, pure, Except.pure, Except.ok.injEq, reduceCtorEq] at h
                repeat (any_goals split at h)
                all_goals (simp only [Except.ok.injEq, Option.some.injEq, reduceCtorEq] at h; try (subst h; trivial))
            | cons _ _ => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h
          | nil => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h
        | nil => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h
      | nil => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h
    | nil => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h)

private theorem callBuiltin_rabin_bool {vs : List Value} {out : Value} {txCtx : ByteArray}
    (h : callBuiltin? "verifyRabinSig" vs txCtx = .ok (some out)) :
    ValueHasType out .bool := by
  cases vs with
  | cons a r1 => cases r1 with
    | cons b r2 => cases r2 with
      | cons c r3 => cases r3 with
        | cons d r4 => cases r4 with
          | nil =>
              conv at h => lhs; whnf
              cases ha : a.asBytes? <;> cases hb : b.asBytes? <;> cases hc : c.asBytes? <;> cases hd : d.asBytes? <;>
                simp only [ha, hb, hc, hd, pure, Except.pure, Except.ok.injEq, reduceCtorEq] at h
              repeat (any_goals split at h)
              all_goals (simp only [Except.ok.injEq, Option.some.injEq, reduceCtorEq] at h; try (subst h; trivial))
          | cons _ _ => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h
        | nil => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h
      | nil => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h
    | nil => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h
  | nil => (conv at h => lhs; whnf); simp only [Except.ok.injEq, reduceCtorEq] at h

private theorem callBuiltin_ok_of_lit {fn : String} {vs : List Value} {out : Value} {τ : BaseType} {txCtx : ByteArray}
    (h : callBuiltin? fn vs txCtx = .ok (some out)) :
    (fn = "sha256" ∨ fn = "hash160" ∨ fn = "ripemd160" ∨ fn = "hash256" ∨
     fn = "blake3Compress" ∨ fn = "blake3Hash" ∨
     fn = "ecAdd" ∨ fn = "ecMul" ∨ fn = "ecMulGen" ∨ fn = "ecNegate" ∨
     fn = "ecEncodeCompressed" ∨ fn = "ecMakePoint" ∨
     fn = "p256Add" ∨ fn = "p256Mul" ∨ fn = "p256MulGen" ∨ fn = "p256Negate" ∨ fn = "p256EncodeCompressed" ∨
     fn = "p384Add" ∨ fn = "p384Mul" ∨ fn = "p384MulGen" ∨ fn = "p384Negate" ∨ fn = "p384EncodeCompressed") →
    τ = .bytes → ValueHasType out τ := by
  intro hFn hτ; subst hτ
  rcases hFn with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    conv at h => lhs; whnf
    repeat (any_goals (try dsimp only [pure, Except.pure] at h); split at h)
    all_goals (simp only [Except.ok.injEq, Option.some.injEq, reduceCtorEq] at h; try (subst h; trivial))

private theorem callBuiltin_ok_bool {fn : String} {vs : List Value} {out : Value} {txCtx : ByteArray}
    (h : callBuiltin? fn vs txCtx = .ok (some out)) :
    (fn = "checkSig" ∨ fn = "verifyECDSA_P256" ∨ fn = "verifyECDSA_P384" ∨
     fn = "within" ∨ fn = "bool" ∨ fn = "ecOnCurve" ∨ fn = "p256OnCurve" ∨ fn = "p384OnCurve") →
    ValueHasType out .bool := by
  intro hFn
  rcases hFn with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    conv at h => lhs; whnf
    repeat (any_goals (try dsimp only [pure, Except.pure] at h); split at h)
    all_goals (simp only [Except.ok.injEq, Option.some.injEq, reduceCtorEq] at h; try (subst h; trivial))

private theorem callBuiltin_ok_bigint {fn : String} {vs : List Value} {out : Value} {txCtx : ByteArray}
    (h : callBuiltin? fn vs txCtx = .ok (some out)) :
    (fn = "abs" ∨ fn = "sign" ∨ fn = "sqrt" ∨ fn = "log2" ∨
     fn = "min" ∨ fn = "max" ∨ fn = "safediv" ∨ fn = "safemod" ∨ fn = "divmod" ∨
     fn = "percentOf" ∨ fn = "pow" ∨ fn = "gcd" ∨ fn = "clamp" ∨ fn = "mulDiv" ∨
     fn = "ecModReduce" ∨ fn = "ecPointX" ∨ fn = "ecPointY") →
    ValueHasType out .bigint := by
  intro hFn
  rcases hFn with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl
  all_goals
    conv at h => lhs; whnf
    repeat (any_goals (try dsimp only [pure, Except.pure] at h); split at h)
    all_goals try (dsimp only [pure, Except.pure] at h)
    all_goals first
      | (injection h with h1; injection h1 with h2; subst h2; trivial)
      | (cases h)

private theorem typecheckHashSigBuiltin_sound {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value} {txCtx : ByteArray}
    (hTy : typecheckHashSigBuiltin fn argTys = some tout)
    (hEval : callBuiltin? fn vs txCtx = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckHashSigBuiltin at hTy
  split at hTy <;> try cases hTy
  · exact callBuiltin_ok_of_lit hEval (by simp) rfl
  · exact callBuiltin_ok_of_lit hEval (by simp) rfl
  · exact callBuiltin_ok_of_lit hEval (by simp) rfl
  · exact callBuiltin_ok_of_lit hEval (by simp) rfl
  · exact callBuiltin_ok_bool hEval (by simp)
  · exact callBuiltin_ok_bool hEval (by simp)
  · exact callBuiltin_ok_bool hEval (by simp)
  · exact callBuiltin_rabin_bool hEval
  · exact callBuiltin_merkle_bytes (Or.inl hEval)
  · exact callBuiltin_merkle_bytes (Or.inr hEval)
  · exact callBuiltin_ok_of_lit hEval (by simp) rfl
  · exact callBuiltin_ok_of_lit hEval (by simp) rfl

private theorem typecheckMathBuiltin_sound {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value} {txCtx : ByteArray}
    (hTy : typecheckMathBuiltin fn argTys = some tout)
    (hEval : callBuiltin? fn vs txCtx = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckMathBuiltin at hTy
  split at hTy <;> try cases hTy
  all_goals first
    | exact callBuiltin_ok_bigint hEval (by simp)
    | exact callBuiltin_ok_bool hEval (by simp)

private theorem typecheckEcBuiltin_sound {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value} {txCtx : ByteArray}
    (hTy : typecheckEcBuiltin fn argTys = some tout)
    (hEval : callBuiltin? fn vs txCtx = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckEcBuiltin at hTy
  split at hTy <;> try cases hTy
  all_goals first
    | exact callBuiltin_ok_of_lit hEval (by simp) rfl
    | exact callBuiltin_ok_bool hEval (by simp)
    | exact callBuiltin_ok_bigint hEval (by simp)

private theorem callBuiltin_ok_cryptoExt_bool {fn : String} {vs : List Value} {out : Value} {txCtx : ByteArray}
    (h : callBuiltin? fn vs txCtx = .ok (some out)) :
    (fn = "verifyWOTS" ∨ fn = "verifyWOTSPlus" ∨
     fn = "verifySLHDSA_SHA2_128s" ∨ fn = "verifySLHDSA_SHA2_128f" ∨
     fn = "verifySLHDSA_SHA2_192s" ∨ fn = "verifySLHDSA_SHA2_192f" ∨
     fn = "verifySLHDSA_SHA2_256s" ∨ fn = "verifySLHDSA_SHA2_256f") →
    ValueHasType out .bool := by
  intro hFn
  rcases hFn with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    conv at h => lhs; whnf
    repeat (any_goals (try dsimp only [pure, Except.pure] at h); split at h)
    all_goals (simp only [Except.ok.injEq, Option.some.injEq, reduceCtorEq] at h; try (subst h; trivial))

private theorem callBuiltin_ok_cryptoExt_bytes {fn : String} {vs : List Value} {out : Value} {txCtx : ByteArray}
    (h : callBuiltin? fn vs txCtx = .ok (some out)) :
    (fn = "sha256Compress" ∨ fn = "sha256Finalize") →
    ValueHasType out .bytes := by
  intro hFn
  rcases hFn with rfl | rfl
  all_goals
    conv at h => lhs; whnf
    repeat (any_goals (try dsimp only [pure, Except.pure] at h); split at h)
    all_goals (simp only [Except.ok.injEq, Option.some.injEq, reduceCtorEq] at h; try (subst h; trivial))

private theorem callBuiltin_ok_cryptoExt_bigint {fn : String} {vs : List Value} {out : Value} {txCtx : ByteArray}
    (h : callBuiltin? fn vs txCtx = .ok (some out)) :
    (fn = "bbFieldAdd" ∨ fn = "bbFieldSub" ∨ fn = "bbFieldMul" ∨ fn = "bbFieldInv" ∨
     fn = "bbExt4Mul0" ∨ fn = "bbExt4Mul1" ∨ fn = "bbExt4Mul2" ∨ fn = "bbExt4Mul3" ∨
     fn = "bbExt4Inv0" ∨ fn = "bbExt4Inv1" ∨ fn = "bbExt4Inv2" ∨ fn = "bbExt4Inv3") →
    ValueHasType out .bigint := by
  intro hFn
  rcases hFn with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    conv at h => lhs; whnf
    repeat (any_goals (try dsimp only [pure, Except.pure] at h); split at h)
    all_goals (simp only [Except.ok.injEq, Option.some.injEq, reduceCtorEq] at h; try (subst h; trivial))

private theorem typecheckCryptoExtBuiltin_sound {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value} {txCtx : ByteArray}
    (hTy : typecheckCryptoExtBuiltin fn argTys = some tout)
    (hEval : callBuiltin? fn vs txCtx = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckCryptoExtBuiltin at hTy
  split at hTy <;> try cases hTy
  all_goals first
    | exact callBuiltin_ok_cryptoExt_bool hEval (by simp)
    | exact callBuiltin_ok_cryptoExt_bytes hEval (by simp)
    | exact callBuiltin_ok_cryptoExt_bigint hEval (by simp)

/-- Soundness of `typecheckBuiltinCall` against `ANF.Eval.callBuiltin?`. -/
theorem typecheckBuiltinCall_sound {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value} {txCtx : ByteArray}
    (hTy : typecheckBuiltinCall fn argTys = some tout)
    (hEval : callBuiltin? fn vs txCtx = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckBuiltinCall at hTy
  simp only [HOrElse.hOrElse, OrElse.orElse] at hTy
  cases h1 : typecheckHashSigBuiltin fn argTys with
  | some τ =>
      rw [h1] at hTy; injection hTy with hEq; subst hEq
      exact typecheckHashSigBuiltin_sound h1 hEval
  | none =>
      rw [h1] at hTy
      cases h2 : typecheckMathBuiltin fn argTys with
      | some τ =>
          rw [h2] at hTy; injection hTy with hEq; subst hEq
          exact typecheckMathBuiltin_sound h2 hEval
      | none =>
          rw [h2] at hTy
          cases h3 : typecheckEcBuiltin fn argTys with
          | some τ =>
              rw [h3] at hTy; injection hTy with hEq; subst hEq
              exact typecheckEcBuiltin_sound h3 hEval
          | none =>
              rw [h3] at hTy
              exact typecheckCryptoExtBuiltin_sound hTy hEval

/-- Pairwise typing relation between evaluated argument values and inferred types. -/
inductive AllPairwiseP {α β : Type} (R : α → β → Prop) : List α → List β → Prop
  | nil : AllPairwiseP R [] []
  | cons {a : α} {b : β} {as : List α} {bs : List β} : R a b → AllPairwiseP R as bs → AllPairwiseP R (a :: as) (b :: bs)

/-- Soundness of `typecheckCoreBytesBuiltin` against `ANF.Eval.callBuiltin?`. -/
theorem typecheckCoreBytesBuiltin_sound {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value} {txCtx : ByteArray}
    (hTy : typecheckCoreBytesBuiltin fn argTys = some tout)
    (hArgsTy : AllPairwiseP ValueHasType vs argTys)
    (hEval : callBuiltin? fn vs txCtx = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckCoreBytesBuiltin at hTy
  split at hTy <;> try cases hTy
  · -- cat : [.bytes, .bytes] → .bytes
    match vs, hArgsTy with
    | [a, b], .cons ha (.cons hb .nil) =>
        cases a <;> cases b <;> simp only [ValueHasType] at ha hb <;> try exact False.elim ha <;> try exact False.elim hb
        rename_i ba bb
        change Except.ok (some (.vBytes (ba ++ bb))) = .ok (some out) at hEval
        injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- len : [.bytes] → .bigint
    match vs, hArgsTy with
    | [a], .cons ha .nil =>
        cases a <;> simp only [ValueHasType] at ha <;> try exact False.elim ha
        rename_i bs
        change Except.ok (some (.vBigint bs.size)) = .ok (some out) at hEval
        injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- substr : [.bytes, .bigint, .bigint] → .bytes
    match vs, hArgsTy with
    | [a, b, c], .cons ha (.cons hb (.cons hc .nil)) =>
        cases a <;> cases b <;> cases c <;> simp only [ValueHasType] at ha hb hc <;>
          try exact False.elim ha <;> try exact False.elim hb <;> try exact False.elim hc
        rename_i bs st ln
        have hSub : callBuiltin? "substr" [.vBytes bs, .vBigint st, .vBigint ln] txCtx =
            callBuiltin? "substr" [.vBytes bs, .vBigint st, .vBigint ln] ByteArray.empty := rfl
        rw [hSub, Stack.CompSim.callBuiltin_substr_eq] at hEval
        repeat (any_goals split at hEval)
        all_goals first | (injection hEval with h1; injection h1 with h2; subst h2; trivial) | cases hEval
  · -- num2bin : [.bigint, .bigint] → .bytes
    match vs, hArgsTy with
    | [a, b], .cons ha (.cons hb .nil) =>
        cases a <;> cases b <;> simp only [ValueHasType] at ha hb <;> try exact False.elim ha <;> try exact False.elim hb
        rename_i n sz
        have hEq : callBuiltin? "num2bin" [.vBigint n, .vBigint sz] txCtx =
            ((if sz < 0 then .error (.typeError "num2bin expects non-negative byte length") else .ok sz.toNat) >>=
              fun size => match Stack.num2binEncode? n size with
                | some o => .ok (some (.vBytes o))
                | none => .error (.typeError "num2bin value does not fit byte length")) := rfl
        rw [hEq] at hEval
        by_cases hNeg : sz < 0
        · simp [hNeg, Bind.bind, Except.bind] at hEval
        · simp only [hNeg, ↓reduceIte, Bind.bind, Except.bind] at hEval
          cases hEnc : Stack.num2binEncode? n sz.toNat with
          | none => rw [hEnc] at hEval; cases hEval
          | some o => rw [hEnc] at hEval; injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- int2str : [.bigint, .bigint] → .bytes
    match vs, hArgsTy with
    | [a, b], .cons ha (.cons hb .nil) =>
        cases a <;> cases b <;> simp only [ValueHasType] at ha hb <;> try exact False.elim ha <;> try exact False.elim hb
        rename_i n sz
        have hEq : callBuiltin? "int2str" [.vBigint n, .vBigint sz] txCtx =
            ((if sz < 0 then .error (.typeError "int2str expects non-negative byte length") else .ok sz.toNat) >>=
              fun size => match Stack.num2binEncode? n size with
                | some o => .ok (some (.vBytes o))
                | none => .error (.typeError "int2str value does not fit byte length")) := rfl
        rw [hEq] at hEval
        by_cases hNeg : sz < 0
        · simp [hNeg, Bind.bind, Except.bind] at hEval
        · simp only [hNeg, ↓reduceIte, Bind.bind, Except.bind] at hEval
          cases hEnc : Stack.num2binEncode? n sz.toNat with
          | none => rw [hEnc] at hEval; cases hEval
          | some o => rw [hEnc] at hEval; injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- bin2num : [.bytes] → .bigint
    match vs, hArgsTy with
    | [a], .cons ha .nil =>
        cases a <;> simp only [ValueHasType] at ha <;> try exact False.elim ha
        rename_i bs
        change Except.ok (some (.vBigint (Stack.decodeMinimalLE bs))) = .ok (some out) at hEval
        injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- unpack : [.bytes] → .bigint
    match vs, hArgsTy with
    | [a], .cons ha .nil =>
        cases a <;> simp only [ValueHasType] at ha <;> try exact False.elim ha
        rename_i bs
        change Except.ok (some (.vBigint (Stack.decodeMinimalLE bs))) = .ok (some out) at hEval
        injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- pack : [.bigint] → .bytes
    match vs, hArgsTy with
    | [a], .cons ha .nil =>
        cases a <;> simp only [ValueHasType] at ha <;> try exact False.elim ha
        rename_i n
        change Except.ok (some (.vBytes (Stack.encodeMinimalLE n))) = .ok (some out) at hEval
        injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- split : [.bytes, .bigint] → .bytes
    match vs, hArgsTy with
    | [a, b], .cons ha (.cons hb .nil) =>
        cases a <;> cases b <;> simp only [ValueHasType] at ha hb <;> try exact False.elim ha <;> try exact False.elim hb
        rename_i bs idx
        have hSpl : callBuiltin? "split" [.vBytes bs, .vBigint idx] txCtx =
            callBuiltin? "split" [.vBytes bs, .vBigint idx] ByteArray.empty := rfl
        rw [hSpl, Stack.CompSim.callBuiltin_split_eq] at hEval
        repeat (any_goals split at hEval)
        all_goals first | (injection hEval with h1; injection h1 with h2; subst h2; trivial) | cases hEval
  · -- reverseBytes : [.bytes] → .bytes
    match vs, hArgsTy with
    | [a], .cons ha .nil =>
        cases a <;> simp only [ValueHasType] at ha <;> try exact False.elim ha
        rename_i bs
        have hEq : callBuiltin? "reverseBytes" [.vBytes bs] txCtx =
            (if bs.size > 520 then .error (.typeError "reverseBytes input exceeds the 520-byte limit")
             else .ok (some (.vBytes (ByteArray.mk (bs.toList.reverse.toArray))))) := rfl
        rw [hEq] at hEval
        split at hEval
        · cases hEval
        · injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- left : [.bytes, .bigint] → .bytes
    match vs, hArgsTy with
    | [a, b], .cons ha (.cons hb .nil) =>
        cases a <;> cases b <;> simp only [ValueHasType] at ha hb <;> try exact False.elim ha <;> try exact False.elim hb
        rename_i bs ln
        have hEq : callBuiltin? "left" [.vBytes bs, .vBigint ln] txCtx =
            ((if ln < 0 then .error (.typeError "left expects non-negative length") else .ok ln.toNat) >>=
              fun len' => .ok (some (.vBytes (bs.extract 0 (0 + len'))))) := rfl
        rw [hEq] at hEval
        by_cases hNeg : ln < 0
        · simp [hNeg, Bind.bind, Except.bind] at hEval
        · simp only [hNeg, ↓reduceIte, Bind.bind, Except.bind] at hEval
          injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- right : [.bytes, .bigint] → .bytes
    match vs, hArgsTy with
    | [a, b], .cons ha (.cons hb .nil) =>
        cases a <;> cases b <;> simp only [ValueHasType] at ha hb <;> try exact False.elim ha <;> try exact False.elim hb
        rename_i bs ln
        have hEq : callBuiltin? "right" [.vBytes bs, .vBigint ln] txCtx =
            ((if ln < 0 then .error (.typeError "right expects non-negative length") else .ok ln.toNat) >>=
              fun len' => .ok (some (.vBytes (bs.extract (bs.size - len') bs.size)))) := rfl
        rw [hEq] at hEval
        by_cases hNeg : ln < 0
        · simp [hNeg, Bind.bind, Except.bind] at hEval
        · simp only [hNeg, ↓reduceIte, Bind.bind, Except.bind] at hEval
          injection hEval with h1; injection h1 with h2; subst h2; trivial
  · -- toByteString : [.bytes] → .bytes
    match vs, hArgsTy with
    | [a], .cons ha .nil =>
        cases a <;> simp only [ValueHasType] at ha <;> try exact False.elim ha
        rename_i bs
        change Except.ok (some (.vBytes bs)) = .ok (some out) at hEval
        injection hEval with h1; injection h1 with h2; subst h2; trivial

theorem callBuiltin_checkMultiSig_bool {vs : List Value} {out : Value} {txCtx : ByteArray}
    (h : callBuiltin? "checkMultiSig" vs txCtx = .ok (some out)) :
    ValueHasType out .bool := by
  conv at h => lhs; whnf
  repeat (any_goals (try dsimp only [pure, Except.pure] at h); split at h)
  all_goals (simp only [Except.ok.injEq, Option.some.injEq, reduceCtorEq] at h; try (subst h; trivial))

mutual
/-- Pass-3 core expression typechecker (pure core + 80 verified Rúnar builtins + `checkMultiSig`). -/
def typecheckExpr (Γp Γprop Γl : TyCtx) : Expr → Option BaseType
  | .intLit _   => some .bigint
  | .boolLit _  => some .bool
  | .bytesLit _ => some .bytes
  | .var nm =>
      match lookupTy Γl nm with
      | some τ => some τ
      | none   => lookupTy Γp nm
  | .prop nm => lookupTy Γprop nm
  | .binOp op l r rt =>
      match typecheckExpr Γp Γprop Γl l, typecheckExpr Γp Γprop Γl r with
      | some tl, some tr => typecheckBinOp op tl tr rt
      | _, _ => none
  | .unaryOp op o _ =>
      match typecheckExpr Γp Γprop Γl o with
      | some to => typecheckUnaryOp op to
      | none => none
  | .ternary c t e =>
      match typecheckExpr Γp Γprop Γl c, typecheckExpr Γp Γprop Γl t, typecheckExpr Γp Γprop Γl e with
      | some .bool, some tt, some te => if tt == te then some tt else none
      | _, _, _ => none
  | .call fn args =>
      match fn, args with
      | "checkMultiSig", [.arrayLit sigs, .arrayLit pks] =>
          match typecheckExprs Γp Γprop Γl sigs, typecheckExprs Γp Γprop Γl pks with
          | some sigTys, some pkTys =>
              if sigTys.all (· == .bytes) && pkTys.all (· == .bytes) then some .bool else none
          | _, _ => none
      | fn', args' =>
          match typecheckExprs Γp Γprop Γl args' with
          | some argTys => typecheckBuiltinCall fn' argTys <|> typecheckCoreBytesBuiltin fn' argTys
          | none => none
  | .methodCall _ _ => none
  | .arrayLit _     => none
termination_by e => sizeOf e

def typecheckExprs (Γp Γprop Γl : TyCtx) : List Expr → Option (List BaseType)
  | [] => some []
  | e :: es =>
      match typecheckExpr Γp Γprop Γl e, typecheckExprs Γp Γprop Γl es with
      | some τ, some τs => some (τ :: τs)
      | _, _ => none
termination_by es => sizeOf es
end

mutual
/-- Soundness of `typecheckExpr`: if `typecheckExpr Γp Γprop Γl e = some τ`
under a well-typed `ASTState`, and `evalExprFuel methods fuel s e = .ok v`,
then `ValueHasType v τ`. -/
theorem typecheckExpr_sound (methods : List MethodAST) (fuel : Nat)
    {Γp Γprop Γl : TyCtx} {s : ASTState}
    (hState : TypedState Γp Γprop Γl s) :
    ∀ (e : Expr) (τ : BaseType) (v : Value),
      typecheckExpr Γp Γprop Γl e = some τ →
      evalExprFuel methods fuel s e = .ok v →
      ValueHasType v τ
  | .intLit i, τ, v, hTy, hEval => by
      simp [typecheckExpr] at hTy; subst hTy
      simp [evalExprFuel] at hEval; subst hEval; trivial
  | .boolLit b, τ, v, hTy, hEval => by
      simp [typecheckExpr] at hTy; subst hTy
      simp [evalExprFuel] at hEval; subst hEval; trivial
  | .bytesLit bs, τ, v, hTy, hEval => by
      simp [typecheckExpr] at hTy; subst hTy
      simp [evalExprFuel] at hEval; subst hEval; trivial
  | .var nm, τ, v, hTy, hEval => by
      simp only [typecheckExpr] at hTy
      simp only [evalExprFuel] at hEval
      cases hl : lookupTy Γl nm with
      | some τl =>
          rw [hl] at hTy
          injection hTy with hτ; subst hτ
          obtain ⟨vl, hvl, hvlt⟩ := hState.localsOk nm τl hl
          have hloc : s.lookupLocal nm = some vl := hvl
          rw [hloc] at hEval
          injection hEval with hv; subst hv
          exact hvlt
      | none =>
          rw [hl] at hTy
          obtain ⟨vp, hvp, hvpt⟩ := hState.paramsOk nm τ hTy
          have hloc : s.lookupLocal nm = none := hState.localsClosed nm hl
          rw [hloc] at hEval
          have hpar : s.lookupParam nm = some vp := hvp
          rw [hpar] at hEval
          injection hEval with hv; subst hv
          exact hvpt
  | .prop nm, τ, v, hTy, hEval => by
      simp only [typecheckExpr] at hTy
      simp only [evalExprFuel] at hEval
      obtain ⟨vp, hvp, hvpt⟩ := hState.propsOk nm τ hTy
      have hpr : s.lookupProp nm = some vp := hvp
      rw [hpr] at hEval
      injection hEval with hv; subst hv
      exact hvpt
  | .binOp op l r rt, τ, v, hTy, hEval => by
      simp only [typecheckExpr] at hTy
      cases htl : typecheckExpr Γp Γprop Γl l with
      | none => simp [htl] at hTy
      | some tl =>
          cases htr : typecheckExpr Γp Γprop Γl r with
          | none => simp [htl, htr] at hTy
          | some tr =>
              simp only [htl, htr] at hTy
              rw [evalExprFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hel : evalExprFuel methods fuel s l with
              | error e => rw [hel] at hEval; cases hEval
              | ok lv =>
                  rw [hel] at hEval
                  cases her : evalExprFuel methods fuel s r with
                  | error e => rw [her] at hEval; cases hEval
                  | ok rv =>
                      rw [her] at hEval
                      have hlv := typecheckExpr_sound methods fuel hState l tl lv htl hel
                      have hrv := typecheckExpr_sound methods fuel hState r tr rv htr her
                      exact typecheckBinOp_sound hTy hlv hrv hEval
  | .unaryOp op o rt, τ, v, hTy, hEval => by
      simp only [typecheckExpr] at hTy
      cases hto : typecheckExpr Γp Γprop Γl o with
      | none => simp [hto] at hTy
      | some to =>
          simp only [hto] at hTy
          rw [evalExprFuel] at hEval
          simp only [bind, Except.bind] at hEval
          cases heo : evalExprFuel methods fuel s o with
          | error e => rw [heo] at hEval; cases hEval
          | ok ov =>
              rw [heo] at hEval
              have hov := typecheckExpr_sound methods fuel hState o to ov hto heo
              exact typecheckUnaryOp_sound hTy hov hEval
  | .ternary c t e, τ, v, hTy, hEval => by
      simp only [typecheckExpr] at hTy
      cases htc : typecheckExpr Γp Γprop Γl c with
      | none => simp [htc] at hTy
      | some tc =>
          cases tc with
          | bigint => simp [htc] at hTy
          | bytes => simp [htc] at hTy
          | bool =>
              cases htt : typecheckExpr Γp Γprop Γl t with
              | none => simp [htc, htt] at hTy
              | some tt =>
                  cases hte : typecheckExpr Γp Γprop Γl e with
                  | none => simp [htc, htt, hte] at hTy
                  | some te =>
                      simp only [htc, htt, hte] at hTy
                      by_cases hEq : tt = te
                      · subst hEq
                        simp only [beq_self_eq_true, ↓reduceIte] at hTy
                        injection hTy with hτ; subst hτ
                        rw [evalExprFuel] at hEval
                        simp only [bind, Except.bind] at hEval
                        cases hec : evalExprFuel methods fuel s c with
                        | error err => rw [hec] at hEval; cases hEval
                        | ok cv =>
                            rw [hec] at hEval
                            have hcv := typecheckExpr_sound methods fuel hState c .bool cv htc hec
                            cases cv with
                            | vBool b =>
                                cases b with
                                | true => exact typecheckExpr_sound methods fuel hState t tt v htt hEval
                                | false => exact typecheckExpr_sound methods fuel hState e tt v hte hEval
                            | vBigint _ | vBytes _ | vThis | vOpaque _ =>
                                simp [ValueHasType] at hcv
                      · have hbeq : (tt == te) = false := beq_false_of_ne hEq
                        simp [hbeq] at hTy
  | .call fn args, τ, v, hTy, hEval => by
      rw [typecheckExpr.eq_def] at hTy; dsimp only at hTy
      rw [evalExprFuel] at hEval
      simp only [bind, Except.bind] at hEval
      cases hEvs : evalExprsFuel methods fuel s args with
      | error _ => rw [hEvs] at hEval; cases hEval
      | ok vs =>
          rw [hEvs] at hEval; dsimp only at hEval
          cases hCall : callBuiltin? fn vs s.txCtx with
          | error _ => rw [hCall] at hEval; cases hEval
          | ok optV =>
              rw [hCall] at hEval; dsimp only at hEval
              cases optV with
              | none => cases hEval
              | some w =>
                  injection hEval with hw; subst hw
                  split at hTy
                  · -- checkMultiSig [.arrayLit sigs, .arrayLit pks]
                    split at hTy
                    · split at hTy
                      · injection hTy with hEq; subst hEq
                        exact callBuiltin_checkMultiSig_bool hCall
                      · cases hTy
                    · cases hTy
                  · -- general builtin call
                    cases hArgs : typecheckExprs Γp Γprop Γl args with
                    | none => rw [hArgs] at hTy; cases hTy
                    | some argTys =>
                        rw [hArgs] at hTy
                        simp only [HOrElse.hOrElse, OrElse.orElse] at hTy
                        cases h1 : typecheckBuiltinCall fn argTys with
                        | some τ1 =>
                            rw [h1] at hTy; injection hTy with hEq; subst hEq
                            exact typecheckBuiltinCall_sound h1 hCall
                        | none =>
                            rw [h1] at hTy
                            have hArgsTy := typecheckExprs_sound methods fuel hState args argTys vs hArgs hEvs
                            exact typecheckCoreBytesBuiltin_sound hTy hArgsTy hCall
  | .methodCall _ _, _, _, hTy, _ => by simp [typecheckExpr] at hTy
  | .arrayLit _, _, _, hTy, _ => by simp [typecheckExpr] at hTy
termination_by e _ _ => sizeOf e

theorem typecheckExprs_sound (methods : List MethodAST) (fuel : Nat)
    {Γp Γprop Γl : TyCtx} {s : ASTState}
    (hState : TypedState Γp Γprop Γl s) :
    ∀ (es : List Expr) (argTys : List BaseType) (vs : List Value),
      typecheckExprs Γp Γprop Γl es = some argTys →
      evalExprsFuel methods fuel s es = .ok vs →
      AllPairwiseP ValueHasType vs argTys
  | [], argTys, vs, hTy, hEval => by
      simp [typecheckExprs] at hTy; subst hTy
      simp [evalExprsFuel] at hEval; subst hEval; exact .nil
  | e :: es, argTys, vs, hTy, hEval => by
      simp only [typecheckExprs] at hTy
      cases hTe : typecheckExpr Γp Γprop Γl e with
      | none => simp [hTe] at hTy
      | some τ =>
          cases hTr : typecheckExprs Γp Γprop Γl es with
          | none => simp [hTe, hTr] at hTy
          | some τs =>
              simp only [hTe, hTr, Option.some.injEq] at hTy; subst hTy
              rw [evalExprsFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hEv : evalExprFuel methods fuel s e with
              | error _ => rw [hEv] at hEval; cases hEval
              | ok v =>
                  rw [hEv] at hEval
                  cases hEvr : evalExprsFuel methods fuel s es with
                  | error _ => rw [hEvr] at hEval; cases hEval
                  | ok vs' =>
                      rw [hEvr] at hEval; injection hEval with hV; subst hV
                      exact .cons
                        (typecheckExpr_sound methods fuel hState e τ v hTe hEv)
                        (typecheckExprs_sound methods fuel hState es τs vs' hTr hEvr)
termination_by es _ _ => sizeOf es
end

/-- Extension preservation: every local typed in `Γl` retains its exact
`BaseType` in `Γl'`. Holds unconditionally because `typecheckStmtStrict`
forbids inner `varDecl` shadowing of existing locals (matching `03-typecheck.ts`
and `AST.checkStmtsWF`). -/
def PreservesOuter (Γl Γl' : TyCtx) : Prop :=
  ∀ nm τ, lookupTy Γl nm = some τ → lookupTy Γl' nm = some τ

mutual
/-- No-shadowing Pass-3 statement typechecker matching `03-typecheck.ts` &
`AST.checkStmtsWF`: `varDecl` forbids shadowing an existing local. -/
def typecheckStmtStrict (Γp Γprop Γl : TyCtx) (retTy : Option BaseType) : Stmt → Option TyCtx
  | .varDecl nm init =>
      if (lookupTy Γl nm).isNone then
        match typecheckExpr Γp Γprop Γl init with
        | some τ => some ((nm, τ) :: Γl)
        | none => none
      else none
  | .assign nm val =>
      match typecheckExpr Γp Γprop Γl val, lookupTy Γl nm with
      | some τv, some τl => if τv == τl then some Γl else none
      | _, _ => none
  | .assert cond =>
      match typecheckExpr Γp Γprop Γl cond with
      | some .bool => some Γl
      | _ => none
  | .ifStmt cond thn els =>
      match typecheckExpr Γp Γprop Γl cond,
            typecheckStmtsStrict Γp Γprop Γl none thn,
            typecheckStmtsStrict Γp Γprop Γl none els with
      | some .bool, some _, some _ => some Γl
      | _, _, _ => none
  | .forLoop iv _ _ _ body =>
      if (lookupTy Γp iv).isNone && (lookupTy Γl iv).isNone then
        match typecheckStmtsStrict ((iv, .bigint) :: Γp) Γprop Γl none body with
        | some _ => some Γl
        | none => none
      else none
  | .exprStmt e =>
      match typecheckExpr Γp Γprop Γl e with
      | some _ => some Γl
      | none => none
  | .returnStmt e =>
      match retTy, typecheckExpr Γp Γprop Γl e with
      | some τr, some τe => if τe == τr then some Γl else none
      | _, _ => none
  | .rawScript _ _ _ => some Γl

/-- Pass-3 statement-sequence typechecker. -/
def typecheckStmtsStrict (Γp Γprop Γl : TyCtx) (retTy : Option BaseType) : List Stmt → Option TyCtx
  | [] => some Γl
  | [st] => typecheckStmtStrict Γp Γprop Γl retTy st
  | st :: st2 :: rest =>
      match typecheckStmtStrict Γp Γprop Γl none st with
      | some Γl' => typecheckStmtsStrict Γp Γprop Γl' retTy (st2 :: rest)
      | none => none
end

private theorem typecheckStmtStrict_preservesOuter :
    ∀ (Γp Γprop Γl : TyCtx) (retTy : Option BaseType) (st : Stmt) (Γl' : TyCtx),
      typecheckStmtStrict Γp Γprop Γl retTy st = some Γl' →
      PreservesOuter Γl Γl'
  | Γp, Γprop, Γl, retTy, .varDecl nm init, Γl', h => by
      simp only [typecheckStmtStrict] at h
      cases hNone : lookupTy Γl nm with
      | some _ => simp [hNone] at h
      | none =>
          simp only [hNone, Option.isNone_none, ↓reduceIte] at h
          cases hE : typecheckExpr Γp Γprop Γl init with
          | none => simp [hE] at h
          | some τ =>
              simp only [hE, Option.some.injEq] at h; subst h
              intro x τx hx
              have hne : nm ≠ x := by
                intro heq; subst heq; rw [hNone] at hx; cases hx
              rw [lookupTy_cons_ne Γl nm x τ hne]
              exact hx
  | Γp, Γprop, Γl, retTy, .assign nm val, Γl', h => by
      simp only [typecheckStmtStrict] at h
      cases h1 : typecheckExpr Γp Γprop Γl val <;> simp [h1] at h
      cases h2 : lookupTy Γl nm <;> simp [h2] at h
      obtain ⟨_, rfl⟩ := h
      intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .assert cond, Γl', h => by
      simp only [typecheckStmtStrict] at h
      cases h1 : typecheckExpr Γp Γprop Γl cond with
      | none => simp [h1] at h
      | some τ => cases τ <;> simp [h1] at h; subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .ifStmt cond thn els, Γl', h => by
      simp only [typecheckStmtStrict] at h
      cases h1 : typecheckExpr Γp Γprop Γl cond with
      | none => simp [h1] at h
      | some τ =>
          cases τ <;> simp [h1] at h
          cases h2 : typecheckStmtsStrict Γp Γprop Γl none thn <;> simp [h2] at h
          cases h3 : typecheckStmtsStrict Γp Γprop Γl none els <;> simp [h3] at h
          subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .forLoop iv _ _ _ body, Γl', h => by
      simp only [typecheckStmtStrict] at h
      split at h <;> try cases h
      cases h1 : typecheckStmtsStrict ((iv, .bigint) :: Γp) Γprop Γl none body <;> simp [h1] at h
      subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .exprStmt e, Γl', h => by
      simp only [typecheckStmtStrict] at h
      cases h1 : typecheckExpr Γp Γprop Γl e <;> simp [h1] at h
      subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, .returnStmt e, Γl', h => by
      simp only [typecheckStmtStrict] at h
      cases retTy <;> simp at h
      cases h1 : typecheckExpr Γp Γprop Γl e <;> simp [h1] at h
      obtain ⟨_, rfl⟩ := h
      intro x τx hx; exact hx
  | _, _, Γl, _, .rawScript _ _ _, Γl', h => by
      simp [typecheckStmtStrict] at h; subst h
      intro x τx hx; exact hx

private theorem typecheckStmtsStrict_preservesOuter :
    ∀ (Γp Γprop Γl : TyCtx) (retTy : Option BaseType) (ss : List Stmt) (Γl' : TyCtx),
      typecheckStmtsStrict Γp Γprop Γl retTy ss = some Γl' →
      PreservesOuter Γl Γl'
  | _, _, Γl, _, [], Γl', h => by
      simp [typecheckStmtsStrict] at h; subst h
      intro x τx hx; exact hx
  | Γp, Γprop, Γl, retTy, [st], Γl', h =>
      typecheckStmtStrict_preservesOuter Γp Γprop Γl retTy st Γl' h
  | Γp, Γprop, Γl, retTy, st :: st2 :: rest, Γl', h => by
      simp only [typecheckStmtsStrict] at h
      cases h1 : typecheckStmtStrict Γp Γprop Γl none st with
      | none => simp [h1] at h
      | some Γmid =>
          simp only [h1] at h
          have hP1 := typecheckStmtStrict_preservesOuter Γp Γprop Γl none st Γmid h1
          have hP2 := typecheckStmtsStrict_preservesOuter Γp Γprop Γmid retTy (st2 :: rest) Γl' h
          intro x τx hx
          exact hP2 x τx (hP1 x τx hx)

private theorem envTyped_of_preservesOuter {Γl Γl' : TyCtx} {env : List (String × Value)}
    (hPres : PreservesOuter Γl Γl') (hEnv : EnvTyped Γl' env) :
    EnvTyped Γl env := by
  intro nm τ hnm
  exact hEnv nm τ (hPres nm τ hnm)

/-- Return-value typing predicate for statement evaluation. -/
def RetTyped (retTy : Option BaseType) (retVal : Option Value) : Prop :=
  match retVal with
  | none => True
  | some v => ∃ τ, retTy = some τ ∧ ValueHasType v τ

mutual
/-- Soundness of `typecheckStmtStrict`: evaluating a well-typed statement under
a well-typed `ASTState` preserves `TypedState` (under the output local context
`Γl'`) and produces a return value matching `retTy` (if returning). -/
theorem typecheckStmtStrict_sound (methods : List MethodAST) (fuel : Nat) :
    ∀ (st : Stmt) (Γp Γprop Γl Γl' : TyCtx) (retTy : Option BaseType)
      (s s' : ASTState) (retVal : Option Value),
      TypedState Γp Γprop Γl s →
      typecheckStmtStrict Γp Γprop Γl retTy st = some Γl' →
      evalStmtFuel methods fuel s st = .ok (retVal, s') →
      TypedState Γp Γprop Γl' s' ∧ RetTyped retTy retVal
  | .varDecl nm init, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrict] at hTy
      cases hNone : lookupTy Γl nm with
      | some _ => simp [hNone] at hTy
      | none =>
          simp only [hNone, Option.isNone_none, ↓reduceIte] at hTy
          cases hE : typecheckExpr Γp Γprop Γl init with
          | none => simp [hE] at hTy
          | some τ =>
              simp only [hE, Option.some.injEq] at hTy; subst hTy
              rw [evalStmtFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hev : evalExprFuel methods fuel s init with
              | error _ => rw [hev] at hEval; cases hEval
              | ok v =>
                  rw [hev] at hEval
                  injection hEval with hPair
                  injection hPair with hRet hS'
                  subst hRet; subst hS'
                  have hv := typecheckExpr_sound methods fuel hState init τ v hE hev
                  refine ⟨⟨hState.paramsOk, hState.propsOk,
                    envTyped_cons hState.localsOk hv, ?_⟩, trivial⟩
                  intro x hx
                  by_cases hEq : nm = x
                  · subst hEq; rw [lookupTy_cons_self] at hx; cases hx
                  · rw [lookupTy_cons_ne Γl nm x τ hEq] at hx
                    simp only [ASTState.setLocal, ASTState.lookupLocal]
                    rw [List.find?_cons]
                    have hbeq : (nm == x) = false := beq_false_of_ne hEq
                    simp only [hbeq]
                    exact hState.localsClosed x hx
  | .assign nm val, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrict] at hTy
      cases hE : typecheckExpr Γp Γprop Γl val with
      | none => simp [hE] at hTy
      | some τv =>
          cases hL : lookupTy Γl nm with
          | none => simp [hE, hL] at hTy
          | some τl =>
              simp only [hE, hL] at hTy
              by_cases hEq : τv = τl
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                rw [evalStmtFuel] at hEval
                simp only [bind, Except.bind] at hEval
                cases hev : evalExprFuel methods fuel s val with
                | error _ => rw [hev] at hEval; cases hEval
                | ok v =>
                    rw [hev] at hEval
                    injection hEval with hPair
                    injection hPair with hRet hS'
                    subst hRet; subst hS'
                    have hv := typecheckExpr_sound methods fuel hState val τv v hE hev
                    refine ⟨⟨hState.paramsOk, hState.propsOk,
                      envTyped_update_same hState.localsOk hL hv, ?_⟩, trivial⟩
                    intro x hx
                    have hne : nm ≠ x := by
                      intro he; subst he; rw [hL] at hx; cases hx
                    simp only [ASTState.setLocal, ASTState.lookupLocal]
                    rw [List.find?_cons]
                    have hbeq : (nm == x) = false := beq_false_of_ne hne
                    simp only [hbeq]
                    exact hState.localsClosed x hx
              · have hbeq : (τv == τl) = false := beq_false_of_ne hEq
                simp [hbeq] at hTy
  | .assert cond, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrict] at hTy
      cases hC : typecheckExpr Γp Γprop Γl cond with
      | none => simp [hC] at hTy
      | some τc =>
          cases τc with
          | bigint => simp [hC] at hTy
          | bytes => simp [hC] at hTy
          | bool =>
              simp only [hC, Option.some.injEq] at hTy; subst hTy
              rw [evalStmtFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hev : evalExprFuel methods fuel s cond with
              | error _ => rw [hev] at hEval; cases hEval
              | ok cv =>
                  rw [hev] at hEval
                  cases cv with
                  | vBool b =>
                      cases b with
                      | false => cases hEval
                      | true =>
                          injection hEval with hPair
                          injection hPair with hRet hS'
                          subst hRet; subst hS'
                          exact ⟨hState, trivial⟩
                  | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
  | .ifStmt cond thn els, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrict] at hTy
      cases hC : typecheckExpr Γp Γprop Γl cond with
      | none => simp [hC] at hTy
      | some τc =>
          cases τc with
          | bigint => simp [hC] at hTy
          | bytes => simp [hC] at hTy
          | bool =>
              cases hThn : typecheckStmtsStrict Γp Γprop Γl none thn with
              | none => simp [hC, hThn] at hTy
              | some Γt =>
                  cases hEls : typecheckStmtsStrict Γp Γprop Γl none els with
                  | none => simp [hC, hThn, hEls] at hTy
                  | some Γe =>
                      simp only [hC, hThn, hEls, Option.some.injEq] at hTy; subst hTy
                      rw [evalStmtFuel] at hEval
                      simp only [bind, Except.bind] at hEval
                      cases hev : evalExprFuel methods fuel s cond with
                      | error _ => rw [hev] at hEval; cases hEval
                      | ok cv =>
                          rw [hev] at hEval
                          cases cv with
                          | vBool b =>
                              cases b with
                              | true =>
                                  cases hB : evalStmtsFuel methods fuel s thn with
                                  | error _ => rw [hB] at hEval; cases hEval
                                  | ok p =>
                                      obtain ⟨r1, s1⟩ := p
                                      rw [hB] at hEval
                                      injection hEval with hPair
                                      injection hPair with hRet hS'
                                      subst hRet; subst hS'
                                      have ⟨hS1, _⟩ := typecheckStmtsStrict_sound methods fuel thn Γp Γprop Γl Γt none s s1 r1 hState hThn hB
                                      have hPres := typecheckStmtsStrict_preservesOuter Γp Γprop Γl none thn Γt hThn
                                      have hLoc1 := envTyped_of_preservesOuter hPres hS1.localsOk
                                      refine ⟨⟨hS1.paramsOk, hS1.propsOk,
                                        envTyped_restoreScope hState.localsOk hLoc1,
                                        localsClosed_restoreScope hState.localsClosed⟩, trivial⟩
                              | false =>
                                  cases hB : evalStmtsFuel methods fuel s els with
                                  | error _ => rw [hB] at hEval; cases hEval
                                  | ok p =>
                                      obtain ⟨r1, s1⟩ := p
                                      rw [hB] at hEval
                                      injection hEval with hPair
                                      injection hPair with hRet hS'
                                      subst hRet; subst hS'
                                      have ⟨hS1, _⟩ := typecheckStmtsStrict_sound methods fuel els Γp Γprop Γl Γe none s s1 r1 hState hEls hB
                                      have hPres := typecheckStmtsStrict_preservesOuter Γp Γprop Γl none els Γe hEls
                                      have hLoc1 := envTyped_of_preservesOuter hPres hS1.localsOk
                                      refine ⟨⟨hS1.paramsOk, hS1.propsOk,
                                        envTyped_restoreScope hState.localsOk hLoc1,
                                        localsClosed_restoreScope hState.localsClosed⟩, trivial⟩
                          | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
  | .forLoop iv start count step body, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrict] at hTy
      cases hG : ((lookupTy Γp iv).isNone && (lookupTy Γl iv).isNone) with
      | false => simp [hG] at hTy
      | true =>
          simp only [hG, ↓reduceIte] at hTy
          cases hBody : typecheckStmtsStrict ((iv, .bigint) :: Γp) Γprop Γl none body with
          | none => simp [hBody] at hTy
          | some Γb =>
              simp only [hBody, Option.some.injEq] at hTy; subst hTy
              rw [evalStmtFuel] at hEval
              simp only [bind, Except.bind] at hEval
              cases hLoop : runForLoopFuel methods fuel iv body count s start step with
              | error _ => rw [hLoop] at hEval; cases hEval
              | ok sOut =>
                  rw [hLoop] at hEval
                  injection hEval with hPair
                  injection hPair with hRet hS'
                  subst hRet; subst hS'
                  simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hG
                  have hOut := typecheckForLoop_sound methods fuel iv body Γp Γprop Γl Γb
                    count start step s sOut hG.1 hState hBody hLoop
                  exact ⟨hOut, trivial⟩
  | .exprStmt e, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrict] at hTy
      cases hE : typecheckExpr Γp Γprop Γl e with
      | none => simp [hE] at hTy
      | some _ =>
          simp only [hE, Option.some.injEq] at hTy; subst hTy
          rw [evalStmtFuel] at hEval
          simp only [bind, Except.bind] at hEval
          cases hev : evalExprFuel methods fuel s e with
          | error _ => rw [hev] at hEval; cases hEval
          | ok _ =>
              rw [hev] at hEval
              injection hEval with hPair
              injection hPair with hRet hS'
              subst hRet; subst hS'
              exact ⟨hState, trivial⟩
  | .returnStmt e, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtStrict] at hTy
      cases retTy with
      | none => simp at hTy
      | some τr =>
          cases hE : typecheckExpr Γp Γprop Γl e with
          | none => simp [hE] at hTy
          | some τe =>
              simp only [hE] at hTy
              by_cases hEq : τe = τr
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                rw [evalStmtFuel] at hEval
                simp only [bind, Except.bind] at hEval
                cases hev : evalExprFuel methods fuel s e with
                | error _ => rw [hev] at hEval; cases hEval
                | ok v =>
                    rw [hev] at hEval
                    injection hEval with hPair
                    injection hPair with hRet hS'
                    subst hRet; subst hS'
                    have hv := typecheckExpr_sound methods fuel hState e τe v hE hev
                    exact ⟨hState, ⟨τe, rfl, hv⟩⟩
              · have hbeq : (τe == τr) = false := beq_false_of_ne hEq
                simp [hbeq] at hTy
  | .rawScript _ _ _, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp [typecheckStmtStrict] at hTy; subst hTy
      simp [evalStmtFuel] at hEval
      obtain ⟨rfl, rfl⟩ := hEval
      exact ⟨hState, trivial⟩
termination_by st _ _ _ _ _ _ _ _ => (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

theorem typecheckStmtsStrict_sound (methods : List MethodAST) (fuel : Nat) :
    ∀ (ss : List Stmt) (Γp Γprop Γl Γl' : TyCtx) (retTy : Option BaseType)
      (s s' : ASTState) (retVal : Option Value),
      TypedState Γp Γprop Γl s →
      typecheckStmtsStrict Γp Γprop Γl retTy ss = some Γl' →
      evalStmtsFuel methods fuel s ss = .ok (retVal, s') →
      TypedState Γp Γprop Γl' s' ∧ RetTyped retTy retVal
  | [], Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp [typecheckStmtsStrict] at hTy; subst hTy
      simp [evalStmtsFuel] at hEval
      obtain ⟨rfl, rfl⟩ := hEval
      exact ⟨hState, trivial⟩
  | [st], Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      rw [evalStmtsFuel] at hEval
      exact typecheckStmtStrict_sound methods fuel st Γp Γprop Γl Γl' retTy s s' retVal hState hTy hEval
  | st :: st2 :: rest, Γp, Γprop, Γl, Γl', retTy, s, s', retVal, hState, hTy, hEval => by
      simp only [typecheckStmtsStrict] at hTy
      cases h1 : typecheckStmtStrict Γp Γprop Γl none st with
      | none => simp [h1] at hTy
      | some Γmid =>
          simp only [h1] at hTy
          rw [evalStmtsFuel] at hEval
          simp only [bind, Except.bind] at hEval
          cases he1 : evalStmtFuel methods fuel s st with
          | error _ => rw [he1] at hEval; cases hEval
          | ok p =>
              obtain ⟨r1, s1⟩ := p
              rw [he1] at hEval
              have ⟨hS1, _⟩ := typecheckStmtStrict_sound methods fuel st Γp Γprop Γl Γmid none s s1 r1 hState h1 he1
              exact typecheckStmtsStrict_sound methods fuel (st2 :: rest) Γp Γprop Γmid Γl' retTy s1 s' retVal hS1 hTy hEval
termination_by ss _ _ _ _ _ _ _ _ => (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

theorem typecheckForLoop_sound (methods : List MethodAST) (fuel : Nat)
    (iv : String) (body : List Stmt) (Γp Γprop Γl Γb : TyCtx) :
    ∀ (rem : Nat) (cur step : Int) (s s' : ASTState),
      lookupTy Γp iv = none →
      TypedState Γp Γprop Γl s →
      typecheckStmtsStrict ((iv, .bigint) :: Γp) Γprop Γl none body = some Γb →
      runForLoopFuel methods fuel iv body rem s cur step = .ok s' →
      TypedState Γp Γprop Γl s'
  | 0, cur, step, s, s', _, hState, _, hEval => by
      simp [runForLoopFuel] at hEval; subst hEval; exact hState
  | rem + 1, cur, step, s, s', hNotIn, hState, hBody, hEval => by
      rw [runForLoopFuel] at hEval
      simp only [bind, Except.bind] at hEval
      cases hB : evalStmtsFuel methods fuel { s with params := (iv, .vBigint cur) :: s.params } body with
      | error _ => rw [hB] at hEval; cases hEval
      | ok p =>
          obtain ⟨r1, s1⟩ := p
          rw [hB] at hEval
          have hStepState : TypedState ((iv, .bigint) :: Γp) Γprop Γl
              { s with params := (iv, .vBigint cur) :: s.params } :=
            ⟨envTyped_cons hState.paramsOk trivial, hState.propsOk, hState.localsOk, hState.localsClosed⟩
          have ⟨hS1, _⟩ := typecheckStmtsStrict_sound methods fuel body
            ((iv, .bigint) :: Γp) Γprop Γl Γb none _ s1 r1 hStepState hBody hB
          have hPres := typecheckStmtsStrict_preservesOuter
            ((iv, .bigint) :: Γp) Γprop Γl none body Γb hBody
          have hLoc1 := envTyped_of_preservesOuter hPres hS1.localsOk
          have hParamsOuter : EnvTyped Γp s1.params := by
            intro nm τ hnm
            have hne : iv ≠ nm := by
              intro heq; subst heq; rw [hNotIn] at hnm; cases hnm
            have hnm' : lookupTy ((iv, .bigint) :: Γp) nm = some τ := by
              rw [lookupTy_cons_ne Γp iv nm .bigint hne]; exact hnm
            exact hS1.paramsOk nm τ hnm'
          have hScoped : TypedState Γp Γprop Γl
              { s1.restoreScope s with params := (s1.restoreScope s).params.filter (·.fst != iv) } :=
            ⟨envTyped_filter_ne hParamsOuter hNotIn,
             hS1.propsOk,
             envTyped_restoreScope hState.localsOk hLoc1,
             localsClosed_restoreScope hState.localsClosed⟩
          exact typecheckForLoop_sound methods fuel iv body Γp Γprop Γl Γb
            rem (cur + step) step _ s' hNotIn hScoped hBody hEval
termination_by rem _ _ _ _ => (sizeOf body, rem + 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))
end

/-- A well-typed `assert(cond)` never fails with a runtime `.typeError` when
`cond` evaluates cleanly: it either succeeds or raises `.assertFailed`. -/
theorem wellTyped_assert_no_typeError (methods : List MethodAST) (fuel : Nat)
    {Γp Γprop Γl Γl' : TyCtx} {s : ASTState} {cond : Expr} {cv : Value}
    (hState : TypedState Γp Γprop Γl s)
    (hTy : typecheckStmtStrict Γp Γprop Γl none (.assert cond) = some Γl')
    (hCond : evalExprFuel methods fuel s cond = .ok cv) :
    evalStmtFuel methods fuel s (.assert cond) = .ok (none, s) ∨
    evalStmtFuel methods fuel s (.assert cond) = .error .assertFailed := by
  simp only [typecheckStmtStrict] at hTy
  cases hC : typecheckExpr Γp Γprop Γl cond with
  | none => simp [hC] at hTy
  | some τc =>
      cases τc with
      | bigint => simp [hC] at hTy
      | bytes => simp [hC] at hTy
      | bool =>
          have hcv := typecheckExpr_sound methods fuel hState cond .bool cv hC hCond
          cases cv with
          | vBool b =>
              rw [evalStmtFuel]
              simp only [bind, Except.bind, hCond]
              cases b
              · exact Or.inr rfl
              · exact Or.inl rfl
          | vBigint _ | vBytes _ | vThis | vOpaque _ =>
              simp [ValueHasType] at hcv

/-! ## Part B: Pass-3b `expandFixedArrays` Semantic Equivalence -/

/-- Scalar slot name produced by Pass-3b `03b-expand-fixed-arrays.ts`:
element `idx` of fixed array `base` is lowered to `base__<idx>`. -/
def slotName (base : String) (idx : Nat) : String :=
  base ++ "__" ++ toString idx

/-- Expanded ternary chain for a dynamic fixed-array read `base[idxExpr]`
over indices `[offset, offset + rem]`. -/
def expandFixedArrayReadAux (base : String) (idxExpr : Expr) (offset : Nat) : Nat → Expr
  | 0 => .var (slotName base offset)
  | rem + 1 =>
      .ternary
        (.binOp "===" idxExpr (.intLit (Int.ofNat offset)) none)
        (.var (slotName base offset))
        (expandFixedArrayReadAux base idxExpr (offset + 1) rem)

/-- Pass-3b expanded read expression for a `FixedArray<T, n>` (`n ≥ 1`). -/
def expandFixedArrayRead (base : String) (n : Nat) (idxExpr : Expr) : Expr :=
  match n with
  | 0     => .intLit 0
  | m + 1 => expandFixedArrayReadAux base idxExpr 0 m

private theorem expandFixedArrayReadAux_correct (methods : List MethodAST) (fuel : Nat)
    (base : String) (idxExpr : Expr) (s : ASTState) (i : Nat) (arr : Nat → Value)
    (hIdx : evalExprFuel methods fuel s idxExpr = .ok (.vBigint (Int.ofNat i))) :
    ∀ (rem offset : Nat),
      offset ≤ i → i ≤ offset + rem →
      (∀ k, offset ≤ k → k ≤ offset + rem →
        evalExprFuel methods fuel s (.var (slotName base k)) = .ok (arr k)) →
      evalExprFuel methods fuel s (expandFixedArrayReadAux base idxExpr offset rem) = .ok (arr i)
  | 0, offset, hLo, hHi, hSlots => by
      have hEq : i = offset := by omega
      subst hEq
      exact hSlots i (Nat.le_refl _) (Nat.le_refl _)
  | rem + 1, offset, hLo, hHi, hSlots => by
      simp only [expandFixedArrayReadAux]
      rw [evalExprFuel]
      simp only [bind, Except.bind]
      have hCond :
          evalExprFuel methods fuel s (.binOp "===" idxExpr (.intLit (Int.ofNat offset)) none) =
          .ok (.vBool (decide ((Int.ofNat i) = (Int.ofNat offset)))) := by
        rw [evalExprFuel]
        simp only [bind, Except.bind, hIdx]
        rw [evalExprFuel]
        simp [evalBinOp, Pure.pure, Except.pure]
      rw [hCond]
      by_cases hEq : i = offset
      · subst hEq
        simp only [decide_true]
        exact hSlots i (Nat.le_refl _) (by omega)
      · have hIntNe : Int.ofNat i ≠ Int.ofNat offset := fun h => hEq (Int.ofNat.inj h)
        simp only [decide_eq_false hIntNe]
        exact expandFixedArrayReadAux_correct methods fuel base idxExpr s i arr hIdx
          rem (offset + 1) (by omega) (by omega)
          (fun k hk1 hk2 => hSlots k (by omega) (by omega))

/-- **Theorem (`expandFixedArrayRead_correct`):**
For every `n ≥ 1` and every in-bounds index `0 ≤ i < n`, evaluating Pass-3b's
expanded ternary chain `expandFixedArrayRead base n idxExpr` under `Frontend.evalExprFuel`
returns `.ok (arr i)` — exact semantic equivalence with dynamic array indexing. -/
theorem expandFixedArrayRead_correct (methods : List MethodAST) (fuel : Nat)
    (base : String) (n : Nat) (idxExpr : Expr) (s : ASTState) (i : Nat) (arr : Nat → Value)
    (hLt : i < n)
    (hIdx : evalExprFuel methods fuel s idxExpr = .ok (.vBigint (Int.ofNat i)))
    (hSlots : ∀ k, k < n → evalExprFuel methods fuel s (.var (slotName base k)) = .ok (arr k)) :
    evalExprFuel methods fuel s (expandFixedArrayRead base n idxExpr) = .ok (arr i) := by
  cases n with
  | zero => omega
  | succ m =>
      exact expandFixedArrayReadAux_correct methods fuel base idxExpr s i arr hIdx
        m 0 (Nat.zero_le _) (by omega) (fun k _ hk2 => hSlots k (by omega))

/-- Expanded conditional write sequence for `base[idxVar] = valVar` over
indices `[offset, offset + rem)`. -/
def expandFixedArrayWriteAux (base idxVar valVar : String) (offset : Nat) : Nat → List Stmt
  | 0 => []
  | rem + 1 =>
      .ifStmt
        (.binOp "===" (.var idxVar) (.intLit (Int.ofNat offset)) none)
        [.assign (slotName base offset) (.var valVar)]
        []
      :: expandFixedArrayWriteAux base idxVar valVar (offset + 1) rem

/-- Pass-3b expanded write statement list for `base[idxVar] = valVar` on a
`FixedArray<T, n>`. -/
def expandFixedArrayWrite (base idxVar valVar : String) (n : Nat) : List Stmt :=
  expandFixedArrayWriteAux base idxVar valVar 0 n

private theorem lookupLocal_restoreScope_of_self (s : ASTState) (nm : String) :
    (s.restoreScope s).lookupLocal nm = s.lookupLocal nm := by
  cases hfind : s.locals.find? (·.fst == nm) with
  | none =>
      have hfilt :
          (s.locals.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.fst == nm) = none := by
        apply find?_filter_none_of_pred_false
        intro kv hq
        have hkey : kv.fst = nm := eq_of_beq (by simpa using hq)
        rw [hkey]
        simp [ASTState.lookupLocal, hfind]
      show Option.map Prod.snd ((s.locals.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.fst == nm)) =
           Option.map Prod.snd (s.locals.find? (·.fst == nm))
      rw [hfilt, hfind]
  | some kv =>
      have hkey : kv.fst = nm := find?_fst_eq hfind
      have hpred : (s.lookupLocal kv.1).isSome = true := by
        rw [hkey]
        simp [ASTState.lookupLocal, hfind]
      have hfilt := find?_filter_of_pred
        (fun kv : String × Value => (s.lookupLocal kv.1).isSome)
        (fun kv : String × Value => kv.fst == nm)
        s.locals kv hfind hpred
      show Option.map Prod.snd ((s.locals.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.fst == nm)) =
           Option.map Prod.snd (s.locals.find? (·.fst == nm))
      rw [hfilt, hfind]

private theorem lookupLocal_restoreScope_setLocal (s : ASTState) (slot : String) (v : Value)
    (hEx : (s.lookupLocal slot).isSome = true) (nm : String) :
    ((s.setLocal slot v).restoreScope s).lookupLocal nm =
      if nm = slot then some v else s.lookupLocal nm := by
  have hFiltCons :
      ((s.setLocal slot v).restoreScope s).locals =
      (slot, v) :: (s.restoreScope s).locals := by
    simp only [ASTState.restoreScope, ASTState.setLocal]
    rw [List.filter_cons, hEx]
    simp only [↓reduceIte]
  unfold ASTState.lookupLocal
  rw [hFiltCons, List.find?_cons]
  by_cases hEq : nm = slot
  · subst hEq
    simp
  · have hne : slot ≠ nm := fun h => hEq h.symm
    have hbeq : (slot == nm) = false := beq_false_of_ne hne
    simp only [hbeq, hEq, ↓reduceIte]
    exact lookupLocal_restoreScope_of_self s nm

private theorem evalVar_eq_of_lookup_eq (methods : List MethodAST) (fuel : Nat)
    {s1 s2 : ASTState} {nm : String}
    (hLoc : s1.lookupLocal nm = s2.lookupLocal nm)
    (hPar : s1.params = s2.params) :
    evalExprFuel methods fuel s1 (.var nm) = evalExprFuel methods fuel s2 (.var nm) := by
  simp only [evalExprFuel, hLoc, ASTState.lookupParam, hPar]

private theorem evalStmtsFuel_cons_nonempty (methods : List MethodAST) (fuel : Nat)
    (st : Stmt) (st2 : Stmt) (rest : List Stmt) (s : ASTState) :
    evalStmtsFuel methods fuel s (st :: st2 :: rest) =
      (do
        let (_, s1) ← evalStmtFuel methods fuel s st
        evalStmtsFuel methods fuel s1 (st2 :: rest)) := by
  rw [evalStmtsFuel]

private theorem expandFixedArrayWriteAux_correct (methods : List MethodAST) (fuel : Nat)
    (base idxVar valVar : String) (i : Nat) (val : Value) :
    ∀ (rem offset : Nat) (s : ASTState),
      (∀ k, offset ≤ k → k < offset + rem → (s.lookupLocal (slotName base k)).isSome = true) →
      (∀ k, offset ≤ k → k < offset + rem → slotName base k ≠ idxVar ∧ slotName base k ≠ valVar) →
      evalExprFuel methods fuel s (.var idxVar) = .ok (.vBigint (Int.ofNat i)) →
      evalExprFuel methods fuel s (.var valVar) = .ok val →
      ∃ s',
        evalStmtsFuel methods fuel s (expandFixedArrayWriteAux base idxVar valVar offset rem) = .ok (none, s') ∧
        (∀ nm, s'.lookupLocal nm =
          if offset ≤ i ∧ i < offset + rem ∧ nm = slotName base i
          then some val
          else s.lookupLocal nm) ∧
        s'.params = s.params ∧ s'.props = s.props
  | 0, offset, s, _, _, _, _ => by
      refine ⟨s, by simp [expandFixedArrayWriteAux, evalStmtsFuel], ?_, rfl, rfl⟩
      intro nm
      have hFalse : ¬ (offset ≤ i ∧ i < offset + 0 ∧ nm = slotName base i) := by omega
      simp only [hFalse, ↓reduceIte]
  | rem + 1, offset, s, hEx, hNe, hIdx, hVal => by
      simp only [expandFixedArrayWriteAux]
      have hCond :
          evalExprFuel methods fuel s (.binOp "===" (.var idxVar) (.intLit (Int.ofNat offset)) none) =
          .ok (.vBool (decide ((Int.ofNat i) = (Int.ofNat offset)))) := by
        rw [evalExprFuel]
        simp only [bind, Except.bind, hIdx]
        rw [evalExprFuel]
        simp [evalBinOp, Pure.pure, Except.pure]
      have hEx0 : (s.lookupLocal (slotName base offset)).isSome = true :=
        hEx offset (Nat.le_refl _) (by omega)
      have hNe0 := hNe offset (Nat.le_refl _) (by omega)
      let s1 : ASTState :=
        if i = offset then (s.setLocal (slotName base offset) val).restoreScope s
        else s.restoreScope s
      have hHead :
          evalStmtFuel methods fuel s
            (.ifStmt (.binOp "===" (.var idxVar) (.intLit (Int.ofNat offset)) none)
              [.assign (slotName base offset) (.var valVar)] []) = .ok (none, s1) := by
        rw [evalStmtFuel]
        simp only [bind, Except.bind, hCond]
        by_cases hEq : i = offset
        · subst hEq
          simp only [decide_true, s1, ↓reduceIte]
          rw [evalStmtsFuel, evalStmtFuel]
          simp only [bind, Except.bind, hVal]
        · have hIntNe : Int.ofNat i ≠ Int.ofNat offset := fun h => hEq (Int.ofNat.inj h)
          simp only [decide_eq_false hIntNe, s1, hEq, ↓reduceIte]
          rw [evalStmtsFuel]
      have hS1Loc : ∀ nm, s1.lookupLocal nm =
          if i = offset ∧ nm = slotName base offset then some val else s.lookupLocal nm := by
        intro nm
        by_cases hEq : i = offset
        · simp only [s1, hEq, ↓reduceIte, true_and]
          exact lookupLocal_restoreScope_setLocal s (slotName base offset) val hEx0 nm
        · simp only [s1, hEq, ↓reduceIte, false_and]
          exact lookupLocal_restoreScope_of_self s nm
      have hS1Params : s1.params = s.params := by
        by_cases hEq : i = offset <;> simp [s1, hEq, ASTState.restoreScope, ASTState.setLocal]
      have hS1Props : s1.props = s.props := by
        by_cases hEq : i = offset <;> simp [s1, hEq, ASTState.restoreScope, ASTState.setLocal]
      cases rem with
      | zero =>
          simp only [expandFixedArrayWriteAux]
          rw [evalStmtsFuel]
          refine ⟨s1, hHead, ?_, hS1Params, hS1Props⟩
          intro nm
          rw [hS1Loc nm]
          have hIff : (offset ≤ i ∧ i < offset + (0 + 1) ∧ nm = slotName base i) ↔
                      (i = offset ∧ nm = slotName base offset) := by
            constructor
            · intro ⟨h1, h2, h3⟩
              have heq : i = offset := by omega
              subst heq; exact ⟨rfl, h3⟩
            · intro ⟨h1, h2⟩
              subst h1; exact ⟨Nat.le_refl _, by omega, h2⟩
          by_cases hC : i = offset ∧ nm = slotName base offset
          · simp [hIff.mpr hC, hC]
          · have hC' : ¬ (offset ≤ i ∧ i < offset + (0 + 1) ∧ nm = slotName base i) :=
              fun h => hC (hIff.mp h)
            simp [hC, hC']
      | succ rem' =>
          have hTailIdx : evalExprFuel methods fuel s1 (.var idxVar) = .ok (.vBigint (Int.ofNat i)) := by
            have hLocEq : s1.lookupLocal idxVar = s.lookupLocal idxVar := by
              rw [hS1Loc idxVar]
              have hne : idxVar ≠ slotName base offset := fun h => hNe0.1 h.symm
              simp [hne]
            rw [evalVar_eq_of_lookup_eq methods fuel hLocEq hS1Params]
            exact hIdx
          have hTailVal : evalExprFuel methods fuel s1 (.var valVar) = .ok val := by
            have hLocEq : s1.lookupLocal valVar = s.lookupLocal valVar := by
              rw [hS1Loc valVar]
              have hne : valVar ≠ slotName base offset := fun h => hNe0.2 h.symm
              simp [hne]
            rw [evalVar_eq_of_lookup_eq methods fuel hLocEq hS1Params]
            exact hVal
          have hTailEx : ∀ k, offset + 1 ≤ k → k < offset + 1 + (rem' + 1) →
              (s1.lookupLocal (slotName base k)).isSome = true := by
            intro k hk1 hk2
            rw [hS1Loc (slotName base k)]
            split
            · rfl
            · exact hEx k (by omega) (by omega)
          have hTailNe : ∀ k, offset + 1 ≤ k → k < offset + 1 + (rem' + 1) →
              slotName base k ≠ idxVar ∧ slotName base k ≠ valVar :=
            fun k hk1 hk2 => hNe k (by omega) (by omega)
          obtain ⟨s2, hTailEval, hS2Loc, hS2Params, hS2Props⟩ :=
            expandFixedArrayWriteAux_correct methods fuel base idxVar valVar i val
              (rem' + 1) (offset + 1) s1 hTailEx hTailNe hTailIdx hTailVal
          have hStepEval :
              evalStmtsFuel methods fuel s
                (.ifStmt (.binOp "===" (.var idxVar) (.intLit (Int.ofNat offset)) none)
                   [.assign (slotName base offset) (.var valVar)] [] ::
                 expandFixedArrayWriteAux base idxVar valVar (offset + 1) (rem' + 1)) =
              .ok (none, s2) := by
            simp only [expandFixedArrayWriteAux] at hTailEval ⊢
            rw [evalStmtsFuel_cons_nonempty]
            simp only [bind, Except.bind, hHead]
            exact hTailEval
          refine ⟨s2, hStepEval, ?_, by rw [hS2Params, hS1Params], by rw [hS2Props, hS1Props]⟩
          intro nm
          rw [hS2Loc nm, hS1Loc nm]
          by_cases hEq : i = offset
          · subst hEq
            have hNoTail : ¬ (i + 1 ≤ i ∧ i < i + 1 + (rem' + 1) ∧ nm = slotName base i) := by omega
            simp only [hNoTail, ↓reduceIte, true_and]
            by_cases hNm : nm = slotName base i
            · subst hNm
              have hIn : i ≤ i ∧ i < i + (rem' + 1 + 1) ∧ slotName base i = slotName base i :=
                ⟨Nat.le_refl _, by omega, rfl⟩
              simp [hIn]
            · simp [hNm]
          · have hNotHead : ¬ (i = offset ∧ nm = slotName base offset) := fun h => hEq h.1
            simp only [hNotHead, ↓reduceIte]
            have hIff :
                (offset + 1 ≤ i ∧ i < offset + 1 + (rem' + 1) ∧ nm = slotName base i) ↔
                (offset ≤ i ∧ i < offset + (rem' + 1 + 1) ∧ nm = slotName base i) := by
              constructor
              · intro ⟨h1, h2, h3⟩; exact ⟨by omega, by omega, h3⟩
              · intro ⟨h1, h2, h3⟩; exact ⟨by omega, by omega, h3⟩
            by_cases hTailC : offset + 1 ≤ i ∧ i < offset + 1 + (rem' + 1) ∧ nm = slotName base i
            · simp [hTailC, hIff.mp hTailC]
            · have hWholeC : ¬ (offset ≤ i ∧ i < offset + (rem' + 1 + 1) ∧ nm = slotName base i) :=
                fun h => hTailC (hIff.mpr h)
              simp [hTailC, hWholeC]

/-- **Theorem (`expandFixedArrayWrite_correct`):**
For every `n` and every in-bounds index `0 ≤ i < n`, executing Pass-3b's
expanded conditional write sequence `expandFixedArrayWrite base idxVar valVar n`
under `Frontend.evalStmtsFuel`:
  1. updates `slotName base i` to `val`, and
  2. leaves every other local `nm ≠ slotName base i` (including every other
     array slot `slotName base j` for `j ≠ i`) completely unchanged. -/
theorem expandFixedArrayWrite_correct (methods : List MethodAST) (fuel : Nat)
    (base idxVar valVar : String) (n i : Nat) (val : Value) (s : ASTState)
    (hLt : i < n)
    (hEx : ∀ k, k < n → (s.lookupLocal (slotName base k)).isSome = true)
    (hNe : ∀ k, k < n → slotName base k ≠ idxVar ∧ slotName base k ≠ valVar)
    (hIdx : evalExprFuel methods fuel s (.var idxVar) = .ok (.vBigint (Int.ofNat i)))
    (hVal : evalExprFuel methods fuel s (.var valVar) = .ok val) :
    ∃ s',
      evalStmtsFuel methods fuel s (expandFixedArrayWrite base idxVar valVar n) = .ok (none, s') ∧
      s'.lookupLocal (slotName base i) = some val ∧
      (∀ nm, nm ≠ slotName base i → s'.lookupLocal nm = s.lookupLocal nm) := by
  obtain ⟨s', hEval, hLoc, _, _⟩ :=
    expandFixedArrayWriteAux_correct methods fuel base idxVar valVar i val n 0 s
      (fun k _ hk2 => hEx k (by omega))
      (fun k _ hk2 => hNe k (by omega))
      hIdx hVal
  refine ⟨s', hEval, ?_, ?_⟩
  · have h := hLoc (slotName base i)
    have hIn : 0 ≤ i ∧ i < 0 + n ∧ slotName base i = slotName base i := ⟨Nat.zero_le _, by omega, rfl⟩
    simp only [hIn] at h
    exact h
  · intro nm hne
    have h := hLoc nm
    simp only [hne, and_false, ↓reduceIte] at h
    exact h

/-! ## Part C: Pass-3 Contract Typechecker & End-to-End Pass-3 → Pass-6 Composition (Wave 35) -/

/-- Build the parameter `TyCtx` from an AST method's parameter list. -/
def paramsToTyCtx (ps : List ANFParam) : TyCtx :=
  ps.map (fun p => (p.name, anfTypeToBaseType p.type))

/-- Build the property `TyCtx` from a contract's property list. -/
def propsToTyCtx (ps : List ANFProperty) : TyCtx :=
  ps.map (fun p => (p.name, anfTypeToBaseType p.type))

/-- Strict Pass-3 typecheck for a single public AST method (no return value). -/
def typecheckMethodStrict (props : List ANFProperty) (m : MethodAST) : Option TyCtx :=
  typecheckStmtsStrict (paramsToTyCtx m.params) (propsToTyCtx props) [] none m.body

/-- Strict Pass-3 typecheck for every public method in a `ContractAST`. -/
def typecheckContractStrict (c : ContractAST) : Bool :=
  (c.methods.filter (·.isPublic)).all (fun m => (typecheckMethodStrict c.properties m).isSome)

/-- Soundness of `typecheckMethodStrict` over `evalMethodAST`: if a public method
passes `typecheckMethodStrict` with output local context `Γl'` and evaluates cleanly
under well-typed parameters and properties, then its final state satisfies
`TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) Γl' s'` and it
produces no spurious return value (`ret = none`). -/
theorem typecheckMethodStrict_sound
    (c : ContractAST) (m : MethodAST) (fuel : Nat) (Γl' : TyCtx)
    (params props : List (String × Value)) (ret : Option Value) (s' : ASTState)
    {initTxCtx : ByteArray}
    (hTy : typecheckMethodStrict c.properties m = some Γl')
    (hParams : EnvTyped (paramsToTyCtx m.params) params)
    (hProps : EnvTyped (propsToTyCtx c.properties) props)
    (hEval : evalMethodAST fuel c m params props initTxCtx = .ok (ret, s')) :
    TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) Γl' s' ∧ ret = none := by
  have hInit : TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) []
      { params := params, props := props, locals := [], txCtx := initTxCtx } :=
    ⟨hParams, hProps, fun _ _ h => by simp [lookupTy] at h, fun _ _ => rfl⟩
  have ⟨hSt, hRet⟩ := typecheckStmtsStrict_sound c.methods fuel m.body
    (paramsToTyCtx m.params) (propsToTyCtx c.properties) [] Γl' none
    { params := params, props := props, locals := [], txCtx := initTxCtx } s' ret hInit hTy hEval
  refine ⟨hSt, ?_⟩
  cases ret with
  | none => rfl
  | some v =>
      rcases hRet with ⟨τ, hNone, _⟩
      cases hNone

/-- **Wave 35 Headline Theorem 1 (End-to-End Pass-3 → Pass-6, Fold-OFF, Single Public Method):**
Composes Pass-3 typecheck soundness (`typecheckContractStrict c = true`) with
Pass-4/5/5.5/6 compiler soundness (`ast_to_script_cf_acceptAgrees`). Any well-typed
single-method contract enjoys BOTH:
  1. **Pass-3 type preservation:** every successful AST run produces a well-typed
     final state `s'` under the inferred local context `Γl'` with no unexpected return value, AND
  2. **Pass-4 → Pass-6 script equivalence:** compiled Bitcoin Script acceptance matches
     `evalMethodAST` identically! -/
theorem pass3_to_script_cf_acceptAgrees
    (c : ContractAST) (m : MethodAST) (Γ0 : List (String × Stack.CompSim.ValType)) (bytes : ByteArray)
    (initialAnf : State) (initialStack : Stack.Eval.StackState)
    (hPass3 : typecheckContractStrict c = true)
    (hWF : checkContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : Stack.CompSim.compSimCFFuelVerifiedB (lowerContract c) = true)
    (hΓ0 : Stack.CompSim.initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (lowerContract c) = .ok bytes)
    (hInv : Stack.CompSim.StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : Stack.CompSim.TypedEnv Γ0 initialAnf)
    (hProps : Stack.CompSim.PropsMatch c.properties initialAnf)
    (hParams : Stack.CompSim.ParamsBound (m.params.map (·.name)) initialAnf)
    (hTyParams : EnvTyped (paramsToTyCtx m.params) initialAnf.params)
    (hTyProps : EnvTyped (propsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckMethodStrict c.properties m = some Γl' ∧
      ∀ ret s', evalMethodAST Stack.Lower.defaultInlineBudget c m initialAnf.params initialAnf.props = .ok (ret, s') →
        TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) Γl' s' ∧ ret = none) ∧
    Stack.Eval.acceptAgrees
      (evalMethodAST Stack.Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  have hM : (typecheckMethodStrict c.properties m).isSome = true := by
    unfold typecheckContractStrict at hPass3
    rw [hPub] at hPass3
    simpa using hPass3
  cases hTC : typecheckMethodStrict c.properties m with
  | none => simp [hTC] at hM
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckMethodStrict_sound c m Stack.Lower.defaultInlineBudget Γl'
          initialAnf.params initialAnf.props ret s' hTC hTyParams hTyProps hEv⟩, ?_⟩
      exact ast_to_script_cf_acceptAgrees c m Γ0 bytes initialAnf initialStack
        hWF hPub hVer hΓ0 hComp hInv hAlt0 hT hProps hParams

/-- **Wave 35 Headline Theorem 2 (End-to-End Pass-3 → Pass-6, Fold-ON, Single Public Method):**
Composes Pass-3 typecheck soundness with Pass-4 lowering + Pass-4.25 constant folding &
DCE + Pass-5/5.5/6 stack lowering, peephole optimization, and Bitcoin Script emission. -/
theorem pass3_to_script_foldOn_cf_acceptAgrees
    (c : ContractAST) (m : MethodAST) (Γ0 : List (String × Stack.CompSim.ValType)) (bytes : ByteArray)
    (initialAnf : State) (initialStack : Stack.Eval.StackState)
    (hPass3 : typecheckContractStrict c = true)
    (hWF : checkContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hPrune : ANF.ConstantFold.checkFoldPruneSafeB (lowerContract c) = true)
    (hVer : Stack.CompSim.compSimCFFuelVerifiedB (ANF.ConstantFold.foldConstantsAndPrune (lowerContract c)) = true)
    (hΓ0 : Stack.CompSim.initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (ANF.ConstantFold.foldConstantsAndPrune (lowerContract c)) = .ok bytes)
    (hInv : Stack.CompSim.StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : Stack.CompSim.TypedEnv Γ0 initialAnf)
    (hProps : Stack.CompSim.PropsMatch c.properties initialAnf)
    (hParams : Stack.CompSim.ParamsBound (m.params.map (·.name)) initialAnf)
    (hTyParams : EnvTyped (paramsToTyCtx m.params) initialAnf.params)
    (hTyProps : EnvTyped (propsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckMethodStrict c.properties m = some Γl' ∧
      ∀ ret s', evalMethodAST Stack.Lower.defaultInlineBudget c m initialAnf.params initialAnf.props = .ok (ret, s') →
        TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) Γl' s' ∧ ret = none) ∧
    Stack.Eval.acceptAgrees
      (evalMethodAST Stack.Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  have hM : (typecheckMethodStrict c.properties m).isSome = true := by
    unfold typecheckContractStrict at hPass3
    rw [hPub] at hPass3
    simpa using hPass3
  cases hTC : typecheckMethodStrict c.properties m with
  | none => simp [hTC] at hM
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckMethodStrict_sound c m Stack.Lower.defaultInlineBudget Γl'
          initialAnf.params initialAnf.props ret s' hTC hTyParams hTyProps hEv⟩, ?_⟩
      exact ast_to_script_foldOn_cf_acceptAgrees c m Γ0 bytes initialAnf initialStack
        hWF hPub hPrune hVer hΓ0 hComp hInv hAlt0 hT hProps hParams

/-- **Wave 35 Headline Theorem 3 (End-to-End Pass-3 → Pass-6 with BIP-62 `CLEANSTACK` + `MINIMALDATA`):**
Composes Pass-3 typecheck soundness with `ast_to_script_cf_cleanStack_acceptAgrees` and
`compileSafe_minimalData`. -/
theorem pass3_to_script_cf_cleanStack_acceptAgrees
    (c : ContractAST) (m : MethodAST) (Γ0 : List (String × Stack.CompSim.ValType)) (bytes : ByteArray)
    (initialAnf : State) (initialStack : Stack.Eval.StackState)
    (hPass3 : typecheckContractStrict c = true)
    (hWF : checkContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : Stack.CompSim.compSimCFFuelVerifiedB (lowerContract c) = true)
    (hClean : Stack.CompSim.ConsensusHardening.checkCleanStackOps
      (Stack.CompSim.foldPushRollPick (Pipeline.peepholeMethodOps
        (Stack.Lower.lowerMethod (lowerContract c).methods (lowerContract c).properties (lowerMethod m)).ops))
      m.params.length = true)
    (hMin : Stack.CompSim.ConsensusHardening.programMinimalSafe
      (Pipeline.peepholeProgram (Stack.Lower.lower (lowerContract c))) = true)
    (hΓ0 : Stack.CompSim.initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (lowerContract c) = .ok bytes)
    (hInv : Stack.CompSim.StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : Stack.CompSim.TypedEnv Γ0 initialAnf)
    (hProps : Stack.CompSim.PropsMatch c.properties initialAnf)
    (hParams : Stack.CompSim.ParamsBound (m.params.map (·.name)) initialAnf)
    (hTyParams : EnvTyped (paramsToTyCtx m.params) initialAnf.params)
    (hTyProps : EnvTyped (propsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckMethodStrict c.properties m = some Γl' ∧
      ∀ ret s', evalMethodAST Stack.Lower.defaultInlineBudget c m initialAnf.params initialAnf.props = .ok (ret, s') →
        TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) Γl' s' ∧ ret = none) ∧
    Stack.CompSim.ConsensusHardening.acceptAgreesClean
      (evalMethodAST Stack.Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
    Stack.CompSim.ConsensusHardening.checkMinimalDataBytes bytes.toList = true := by
  have hM : (typecheckMethodStrict c.properties m).isSome = true := by
    unfold typecheckContractStrict at hPass3
    rw [hPub] at hPass3
    simpa using hPass3
  cases hTC : typecheckMethodStrict c.properties m with
  | none => simp [hTC] at hM
  | some Γl' =>
      have hCleanRes := Stack.CompSim.ConsensusHardening.ast_to_script_cf_cleanStack_acceptAgrees
        c m Γ0 bytes initialAnf initialStack hWF hPub hVer hClean hΓ0 hComp hInv hAlt0 hT hProps hParams
      exact ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckMethodStrict_sound c m Stack.Lower.defaultInlineBudget Γl'
          initialAnf.params initialAnf.props ret s' hTC hTyParams hTyProps hEv⟩,
        hCleanRes.1, hCleanRes.2,
        Stack.CompSim.ConsensusHardening.compileSafe_minimalData (lowerContract c) bytes hComp hMin⟩

/-- **Wave 35 Headline Theorem 4 (End-to-End Pass-3 → Pass-6, Multi-Method Dispatch):**
Composes Pass-3 contract typecheck soundness with `ast_to_script_dispatch_acceptAgrees`
for every public method index `sel`. -/
theorem pass3_to_script_dispatch_acceptAgrees
    (c : ContractAST) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × Stack.CompSim.ValType))
    (initialAnf : State) (initialStack : Stack.Eval.StackState)
    (hPass3 : typecheckContractStrict c = true)
    (hWF : checkContractASTWF c = true)
    (hVer : Stack.CompSim.compSimDispatchFuelVerifiedB (lowerContract c) = true)
    (hComp : Pipeline.compileSafe (lowerContract c) = .ok bytes)
    (hΓ0 : Stack.CompSim.initialParamTypes? ((c.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : Stack.CompSim.StackInv
      (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
      initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : Stack.CompSim.TypedEnv Γ0 initialAnf)
    (hProps : Stack.CompSim.PropsMatch c.properties initialAnf)
    (hParams : Stack.CompSim.ParamsBound
      (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hTyParams : EnvTyped (paramsToTyCtx ((c.methods.filter (·.isPublic))[sel]'hSel).params) initialAnf.params)
    (hTyProps : EnvTyped (propsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckMethodStrict c.properties ((c.methods.filter (·.isPublic))[sel]'hSel) = some Γl' ∧
      ∀ ret s', evalMethodAST Stack.Lower.defaultInlineBudget c
          ((c.methods.filter (·.isPublic))[sel]'hSel) initialAnf.params initialAnf.props = .ok (ret, s') →
        TypedState (paramsToTyCtx ((c.methods.filter (·.isPublic))[sel]'hSel).params)
          (propsToTyCtx c.properties) Γl' s' ∧ ret = none) ∧
    Stack.Eval.acceptAgrees
      (evalMethodAST Stack.Lower.defaultInlineBudget c ((c.methods.filter (·.isPublic))[sel]'hSel)
        initialAnf.params initialAnf.props initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let m := (c.methods.filter (·.isPublic))[sel]'hSel
  have hMem : m ∈ c.methods.filter (·.isPublic) := List.getElem_mem hSel
  have hM : (typecheckMethodStrict c.properties m).isSome = true :=
    (List.all_eq_true.mp hPass3) m hMem
  cases hTC : typecheckMethodStrict c.properties m with
  | none => simp [hTC] at hM
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckMethodStrict_sound c m Stack.Lower.defaultInlineBudget Γl'
          initialAnf.params initialAnf.props ret s' hTC hTyParams hTyProps hEv⟩, ?_⟩
      exact ast_to_script_dispatch_acceptAgrees c bytes sel hSel Γ0 initialAnf initialStack
        hWF hVer hComp hΓ0 hInv hAlt0 hT hProps hParams

/-! ## Compile-Time Witnesses & Zero-Axiom Audits -/

-- Witness 1: Core typechecker accepts well-typed arithmetic + assert + forLoop
private def samplePass3Body : List Stmt :=
  [ .varDecl "acc" (.intLit 0)
  , .forLoop "i" 0 3 1
      [ .assign "acc" (.binOp "+" (.var "acc") (.var "i") none) ]
  , .assert (.binOp "===" (.var "acc") (.intLit 3) none)
  ]

#guard (typecheckStmtsStrict [] [] [] none samplePass3Body).isSome

-- Witness 2: Core typechecker rejects ill-typed `bigint + bool`
#guard (typecheckExpr [] [] [] (.binOp "+" (.intLit 1) (.boolLit true) none)).isNone

-- Witness 3: Contract-level Pass-3 typechecker accepts a real P2PKH contract
private def samplePass3P2PKH : ContractAST :=
  { contractName := "Pass3P2PKH"
    properties := [{ name := "pubKeyHash", type := .ripemd160, readonly := true, initialValue := some (.bytes ByteArray.empty) }]
    methods :=
      [ { name := "unlock"
          params := [{ name := "sig", type := .sig }, { name := "pubKey", type := .pubKey }]
          body :=
            [ .assert (.binOp "===" (.call "hash160" [.var "pubKey"]) (.prop "pubKeyHash") (some "bytes"))
            , .assert (.call "checkSig" [.var "sig", .var "pubKey"]) ]
          isPublic := true } ] }

#guard typecheckContractStrict samplePass3P2PKH == true

-- Witness 4: Fixed-array read expansion selects slot 2 of a 4-element array
private def sampleArrState : ASTState :=
  { params := [("idx", .vBigint 2), ("v", .vBigint 99)]
  , props  := []
  , locals := [("a__0", .vBigint 10), ("a__1", .vBigint 20), ("a__2", .vBigint 30), ("a__3", .vBigint 40)]
  }

#guard match evalExprFuel [] 0 sampleArrState (expandFixedArrayRead "a" 4 (.var "idx")) with
  | .ok (.vBigint 30) => true
  | _ => false

-- Witness 5: Fixed-array write expansion updates slot 2 to 99 and preserves slots 0, 1, 3
#guard match evalStmtsFuel [] 0 sampleArrState (expandFixedArrayWrite "a" "idx" "v" 4) with
  | .ok (none, s') =>
      match s'.lookupLocal "a__0", s'.lookupLocal "a__1", s'.lookupLocal "a__2", s'.lookupLocal "a__3" with
      | some (.vBigint 10), some (.vBigint 20), some (.vBigint 99), some (.vBigint 40) => true
      | _, _, _, _ => false
  | _ => false

#audit_axioms typecheckBuiltinCall_sound
#audit_axioms typecheckExpr_sound
#audit_axioms typecheckStmtsStrict_sound
#audit_axioms wellTyped_assert_no_typeError
#audit_axioms typecheckMethodStrict_sound
#audit_axioms pass3_to_script_cf_acceptAgrees
#audit_axioms pass3_to_script_foldOn_cf_acceptAgrees
#audit_axioms pass3_to_script_cf_cleanStack_acceptAgrees
#audit_axioms pass3_to_script_dispatch_acceptAgrees
#audit_axioms expandFixedArrayRead_correct
#audit_axioms expandFixedArrayWrite_correct

end RunarVerification.Frontend.Pass3Verify
