/-
  RunarVerification/Frontend/StatefulPass3Verify.lean

  Wave 38: Formal Stateful Pass-3 Typechecker Soundness (`SContractAST`) &
  End-to-End `Pass 3 → Pass 4 → Pass 4.25 → Pass 5/5.5/6` (`OP_PUSH_TX` Low-S)
  Composition Capstones.

  Extends `Pass3Verify` to `StatefulSmartContract` (`Frontend.SContractAST`):
    1. **Stateful Property & Environment Typing (`STypedState`):**
       Maps mutable properties via `statefulPropBaseType` (matching
       `ANF.Eval.statePropIsNumeric` so `deserializeStateChecked` preserves
       `EnvTyped` unconditionally across BOTH fixed-width and variable-length
       state fields) and readonly properties via `anfTypeToBaseType`.
    2. **Complete Stateful Builtin Typing (`typecheckStatefulBuiltinCall`):**
       Covers all 13 BIP-143 preimage extractors (`extract*`), all 7 stateful
       overrides (`computeStateOutput`, `buildChangeOutput`, `len`, `pow`,
       `sqrt`, `gcd`, `log2`), all 12 byte-manipulation builtins (`cat`,
       `substr`, `num2bin`, `int2str`, `bin2num`, `unpack`, `pack`, `split`,
       `reverseBytes`, `left`, `right`, `toByteString`), AND all 45 core
       builtins from `Pass3Verify.typecheckBuiltinCall`.
    3. **Single-Level Private Helpers + Full Stateful AST Typing:**
       * `typecheckSExprNoCall` / `typecheckSStmtsNoCall` /
         `typecheckSStmtsReturnNoCall` + soundness against `evalSExprNoCall` /
         `evalSStmtsNoCall`.
       * `typecheckSExpr` / `typecheckSStmtsStrict` / `typecheckSMethodStrict` /
         `typecheckSContractStrict` + soundness against `evalSExpr` /
         `evalSStmts` / `evalStatefulMethodAST` (including read-only
         `.methodCall` and state-mutating `.callMethod` private helpers with
         automatic `"txPreimage"` forwarding, `ifOutput`, `deserializeState`,
         `addOutput`, `addRawOutput`, `addDataOutput`, `updateProp`,
         `currentBlockHeight`, `checkPreimage`, `getStateScript`, and bounded
         `forLoop`).
    4. **5 End-to-End Stateful Pass-3 → Pass-6 (`OP_PUSH_TX` Low-S) Capstones:**
       * `pass3_to_script_stateful_acceptAgrees_lowS`
       * `pass3_to_script_foldOn_stateful_acceptAgrees_lowS`
       * `pass3_to_script_stateful_cleanStack_lowS` (+ BIP-62 `CLEANSTACK` & `MINIMALDATA`)
       * `pass3_to_script_statefulDispatch_acceptAgrees_lowS`
       * `pass3_to_script_foldOn_statefulDispatch_acceptAgrees_lowS`

  Zero axioms, zero `native_decide`, zero `sorry`, zero `partial def`.
-/

import RunarVerification.Frontend.Pass3Verify
import RunarVerification.Frontend.StatefulProof
import RunarVerification.Stack.CompSim.StatefulConsensusHardening
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Frontend.StatefulPass3Verify

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Frontend
open RunarVerification.Frontend.Pass3Verify
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening

/-! ## 1. Stateful Property Typing & `STypedState` Invariant -/

/-- Runtime `BaseType` of a contract property in a `StatefulSmartContract`:
mutable properties follow `ANF.Eval.statePropIsNumeric` (matching
`deserializeStateChecked`), while readonly properties follow `anfTypeToBaseType`. -/
def statefulPropBaseType (p : ANFProperty) : BaseType :=
  if !p.readonly then
    if ANF.Eval.statePropIsNumeric p.type then .bigint else .bytes
  else
    anfTypeToBaseType p.type

/-- Build a property typing context for a `StatefulSmartContract`. -/
def statefulPropsToTyCtx (props : List ANFProperty) : TyCtx :=
  props.map (fun p => (p.name, statefulPropBaseType p))

/-- Property typing context seen inside a private helper (which receives
`"txPreimage"` as a synthetic `.bytes` property when `"txPreimage"` is not
already a contract property and is a `.bytes` parameter of the caller). -/
def helperPropTyCtx (props : List ANFProperty) (Γp : TyCtx) : TyCtx :=
  if !(props.any (·.name == "txPreimage")) && lookupTy Γp "txPreimage" == some .bytes then
    ("txPreimage", .bytes) :: statefulPropsToTyCtx props
  else
    statefulPropsToTyCtx props

/-- Full `SASTState` typing invariant over `(Γparams, Γprops, Γlocals)`. -/
structure STypedState (Γp Γprop Γl : TyCtx) (s : SASTState) : Prop where
  paramsOk     : EnvTyped Γp s.params
  propsOk      : EnvTyped Γprop s.props
  localsOk     : EnvTyped Γl s.locals
  localsClosed : ∀ nm, lookupTy Γl nm = none → s.lookupLocal nm = none

private theorem find?_filter_of_pred_s {α : Type} (p q : α → Bool) :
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
          exact find?_filter_of_pred_s p q xs a h hpa
        · simp only [↓reduceIte, List.find?_cons, hqx]
          exact find?_filter_of_pred_s p q xs a h hpa
      · rw [hqx] at h
        injection h with hxa
        subst hxa
        rw [List.filter_cons, hpa]
        simp only [↓reduceIte, List.find?_cons, hqx]

private theorem find?_filter_none_of_pred_false_s {α : Type} (p q : α → Bool) :
    ∀ (xs : List α),
      (∀ a, q a = true → p a = false) →
      (xs.filter p).find? q = none
  | [], _ => rfl
  | x :: xs, h => by
      rw [List.filter_cons]
      cases hpx : p x
      · simp only [Bool.false_eq_true, ↓reduceIte]
        exact find?_filter_none_of_pred_false_s p q xs h
      · simp only [↓reduceIte, List.find?_cons]
        cases hqx : q x
        · exact find?_filter_none_of_pred_false_s p q xs h
        · have hf := h x hqx
          rw [hpx] at hf
          cases hf

private theorem find?_fst_eq_s {α : Type} {xs : List (String × α)} {nm : String} {kv : String × α}
    (h : xs.find? (·.fst == nm) = some kv) : kv.fst = nm :=
  eq_of_beq (by simpa using List.find?_some h)

private theorem envTyped_setProp {Γprop : TyCtx} {env : List (String × Value)}
    {nm : String} {v : Value} {τ : BaseType}
    (hEnv : EnvTyped Γprop env) (hHas : lookupTy Γprop nm = some τ) (hv : ValueHasType v τ) :
    EnvTyped Γprop ((nm, v) :: env.filter (·.fst != nm)) := by
  intro x τ' hx
  by_cases hEq : nm = x
  · subst hEq
    rw [hHas] at hx
    injection hx with hτ
    subst hτ
    exact ⟨v, by simp, hv⟩
  · obtain ⟨v', hv', hvt⟩ := hEnv x τ' hx
    refine ⟨v', ?_, hvt⟩
    rw [List.find?_cons]
    have hbeq : (nm == x) = false := beq_false_of_ne hEq
    simp only [hbeq]
    cases hfind : env.find? (·.fst == x) with
    | none => simp [hfind] at hv'
    | some kv =>
        simp [hfind] at hv'
        subst hv'
        have hkey : kv.fst = x := find?_fst_eq_s hfind
        have hpred : (kv.fst != nm) = true := by
          rw [hkey]
          exact bne_iff_ne.mpr (Ne.symm hEq)
        have hfilt := find?_filter_of_pred_s
          (fun kv : String × Value => kv.fst != nm)
          (fun kv : String × Value => kv.fst == x)
          env kv hfind hpred
        simp [hfilt]

private theorem envTyped_drop_cons {ctx : TyCtx} {env : List (String × Value)}
    {nm : String} {τ : BaseType}
    (hEnv : EnvTyped ((nm, τ) :: ctx) env) (hNotIn : lookupTy ctx nm = none) :
    EnvTyped ctx env := by
  intro x τ' hx
  have hne : nm ≠ x := by intro heq; subst heq; rw [hNotIn] at hx; cases hx
  exact hEnv x τ' (by rw [lookupTy_cons_ne ctx nm x τ hne]; exact hx)

private theorem envTyped_restoreScope_s {Γl : TyCtx} {after before : SASTState}
    (hBefore : EnvTyped Γl before.locals)
    (hAfter : EnvTyped Γl after.locals) :
    EnvTyped Γl (SASTState.restoreScope after before).locals := by
  intro nm τ hnm
  obtain ⟨vb, hvb, _⟩ := hBefore nm τ hnm
  obtain ⟨va, hva, hvat⟩ := hAfter nm τ hnm
  refine ⟨va, ?_, hvat⟩
  simp only [SASTState.restoreScope]
  cases hfind : after.locals.find? (·.fst == nm) with
  | none => simp [hfind] at hva
  | some kv =>
      simp [hfind] at hva
      subst hva
      have hkey : kv.fst = nm := find?_fst_eq_s hfind
      have hpred : (before.lookupLocal kv.1).isSome = true := by
        rw [hkey]; simp [SASTState.lookupLocal, hvb]
      have hfilt := find?_filter_of_pred_s
        (fun kv : String × Value => (before.lookupLocal kv.1).isSome)
        (fun kv : String × Value => kv.fst == nm)
        after.locals kv hfind hpred
      simp [hfilt]

private theorem localsClosed_restoreScope_s {Γl : TyCtx} {after before : SASTState}
    (hBeforeClosed : ∀ nm, lookupTy Γl nm = none → before.lookupLocal nm = none) :
    ∀ nm, lookupTy Γl nm = none → (SASTState.restoreScope after before).lookupLocal nm = none := by
  intro nm hNone
  have hB : before.lookupLocal nm = none := hBeforeClosed nm hNone
  have hfilt :
      (after.locals.filter (fun kv => (before.lookupLocal kv.1).isSome)).find? (·.fst == nm) = none := by
    apply find?_filter_none_of_pred_false_s
    intro kv hq
    have hkey : kv.fst = nm := eq_of_beq (by simpa using hq)
    rw [hkey, hB]
    rfl
  show Option.map Prod.snd ((after.locals.filter (fun kv => (before.lookupLocal kv.1).isSome)).find? (·.fst == nm)) = none
  rw [hfilt]; rfl

private theorem sTypedState_setLocal_new {Γp Γprop Γl : TyCtx} {s : SASTState}
    {nm : String} {v : Value} {τ : BaseType}
    (hSt : STypedState Γp Γprop Γl s) (hv : ValueHasType v τ) :
    STypedState Γp Γprop ((nm, τ) :: Γl) (s.setLocal nm v) where
  paramsOk := hSt.paramsOk
  propsOk := hSt.propsOk
  localsOk := envTyped_cons hSt.localsOk hv
  localsClosed := by
    intro x hNone
    by_cases hEq : nm = x
    · subst hEq; rw [lookupTy_cons_self] at hNone; cases hNone
    · rw [lookupTy_cons_ne Γl nm x τ hEq] at hNone
      have hOld := hSt.localsClosed x hNone
      show Option.map Prod.snd (((nm, v) :: s.locals).find? (·.fst == x)) = none
      rw [List.find?_cons]
      have hbeq : (nm == x) = false := beq_false_of_ne hEq
      simp only [hbeq]
      exact hOld

private theorem sTypedState_setLocal_same {Γp Γprop Γl : TyCtx} {s : SASTState}
    {nm : String} {v : Value} {τ : BaseType}
    (hSt : STypedState Γp Γprop Γl s) (hHas : lookupTy Γl nm = some τ) (hv : ValueHasType v τ) :
    STypedState Γp Γprop Γl (s.setLocal nm v) where
  paramsOk := hSt.paramsOk
  propsOk := hSt.propsOk
  localsOk := envTyped_update_same hSt.localsOk hHas hv
  localsClosed := by
    intro x hNone
    have hne : nm ≠ x := by intro heq; subst heq; rw [hHas] at hNone; cases hNone
    have hOld := hSt.localsClosed x hNone
    show Option.map Prod.snd (((nm, v) :: s.locals).find? (·.fst == x)) = none
    rw [List.find?_cons]
    have hbeq : (nm == x) = false := beq_false_of_ne hne
    simp only [hbeq]
    exact hOld

private theorem sTypedState_setProp_same {Γp Γprop Γl : TyCtx} {s : SASTState}
    {nm : String} {v : Value} {τ : BaseType}
    (hSt : STypedState Γp Γprop Γl s) (hHas : lookupTy Γprop nm = some τ) (hv : ValueHasType v τ) :
    STypedState Γp Γprop Γl (s.setProp nm v) where
  paramsOk := hSt.paramsOk
  propsOk := envTyped_setProp hSt.propsOk hHas hv
  localsOk := hSt.localsOk
  localsClosed := hSt.localsClosed

private theorem sTypedState_addOutput {Γp Γprop Γl : TyCtx} {s : SASTState} {out : Output}
    (hSt : STypedState Γp Γprop Γl s) :
    STypedState Γp Γprop Γl { s with outputs := s.outputs ++ [out] } where
  paramsOk := hSt.paramsOk
  propsOk := hSt.propsOk
  localsOk := hSt.localsOk
  localsClosed := hSt.localsClosed

private theorem sTypedState_weaken_locals {Γp Γprop Γl Γl' : TyCtx} {s : SASTState}
    (hSt : STypedState Γp Γprop Γl' s) (hPres : PreservesOuter Γl Γl') :
    EnvTyped Γl s.locals := by
  intro nm τ hnm
  exact hSt.localsOk nm τ (hPres nm τ hnm)

inductive AllPairwise {α β : Type} (R : α → β → Prop) : List α → List β → Prop
  | nil : AllPairwise R [] []
  | cons {a : α} {b : β} {as : List α} {bs : List β} : R a b → AllPairwise R as bs → AllPairwise R (a :: as) (b :: bs)

private theorem envTyped_zip_params :
    ∀ (ps : List ANFParam) (vs : List Value),
      AllPairwise (fun v p => ValueHasType v (anfTypeToBaseType p.type)) vs ps →
      EnvTyped (paramsToTyCtx ps) ((ps.map (·.name)).zip vs)
  | [], [], _ => by
      intro nm τ h; simp [paramsToTyCtx, lookupTy] at h
  | p :: ps, v :: vs, .cons hv hRest => by
      simp only [paramsToTyCtx, List.map_cons, List.zip_cons_cons]
      exact envTyped_cons (envTyped_zip_params ps vs hRest) hv

private theorem lookupTy_statefulProps_none_of_not_any (props : List ANFProperty) (nm : String)
    (hNotAny : props.any (·.name == nm) = false) :
    lookupTy (statefulPropsToTyCtx props) nm = none := by
  induction props with
  | nil => rfl
  | cons p ps ih =>
      simp only [List.any_cons, Bool.or_eq_false_iff] at hNotAny
      unfold statefulPropsToTyCtx lookupTy
      simp only [List.map_cons, List.find?_cons, hNotAny.1]
      exact ih hNotAny.2

/-! ## 2. `deserializeStateChecked` Type Preservation -/

/-- Static well-formedness of property lookup against `Γprop`: every mutable
property `p ∈ props` maps to `statefulPropBaseType p` in `Γprop`. -/
def propsTyConsistent (props : List ANFProperty) (Γprop : TyCtx) : Bool :=
  props.all (fun p => p.readonly || lookupTy Γprop p.name == some (statefulPropBaseType p))

private theorem propsTyConsistent_helperPropTyCtx
    (props : List ANFProperty) (Γp : TyCtx)
    (hCons : propsTyConsistent props (statefulPropsToTyCtx props) = true) :
    propsTyConsistent props (helperPropTyCtx props Γp) = true := by
  unfold helperPropTyCtx
  split
  · rename_i hCond
    simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hCond
    rw [propsTyConsistent, List.all_eq_true]
    intro p hp
    have hBase := (List.all_eq_true.mp hCons) p hp
    simp only [Bool.or_eq_true, beq_iff_eq] at hBase ⊢
    rcases hBase with hRO | hLk
    · exact Or.inl hRO
    · right
      have hNe : "txPreimage" ≠ p.name := by
        intro hEq
        have hAny : props.any (·.name == "txPreimage") = true :=
          List.any_eq_true.mpr ⟨p, hp, by simp [hEq]⟩
        rw [hCond.1] at hAny; cases hAny
      rw [lookupTy_cons_ne _ "txPreimage" p.name .bytes hNe]
      exact hLk
  · exact hCons

private theorem splitFixedStateFields_typed
    (Γprop : TyCtx) :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (decoded : List (String × Value)),
      (∀ p ∈ ps, p.readonly = false ∧ lookupTy Γprop p.name = some (statefulPropBaseType p)) →
      splitFixedStateFields ps bs = .ok decoded →
      ∀ kv ∈ decoded, ∃ τ, lookupTy Γprop kv.1 = some τ ∧ ValueHasType kv.2 τ
  | [], _, decoded, _, hEq => by
      simp [splitFixedStateFields] at hEq; subst hEq; intro _ hMem; cases hMem
  | [p], bs, decoded, hP, hEq => by
      simp only [splitFixedStateFields, Except.ok.injEq] at hEq
      subst hEq
      intro kv hMem
      simp only [List.mem_singleton] at hMem
      subst hMem
      have ⟨hMut, hLk⟩ := hP p (by simp)
      refine ⟨statefulPropBaseType p, hLk, ?_⟩
      unfold statefulPropBaseType
      simp only [hMut, Bool.not_false, ↓reduceIte]
      cases hNum : ANF.Eval.statePropIsNumeric p.type <;> simp [ValueHasType]
  | p :: p2 :: ps, bs, decoded, hP, hEq => by
      unfold splitFixedStateFields at hEq
      dsimp only at hEq
      split at hEq
      · cases hEq
      · cases hRec : splitFixedStateFields (p2 :: ps) (bs.extract (statePropFixedSize p.type) bs.size) with
        | error _ => rw [hRec] at hEq; cases hEq
        | ok more =>
            rw [hRec] at hEq
            injection hEq with hDec; subst hDec
            intro kv hMem
            rcases List.mem_cons.mp hMem with rfl | hMemMore
            · have ⟨hMut, hLk⟩ := hP p (by simp)
              refine ⟨statefulPropBaseType p, hLk, ?_⟩
              unfold statefulPropBaseType
              simp only [hMut, Bool.not_false, ↓reduceIte]
              cases hNum : ANF.Eval.statePropIsNumeric p.type <;> simp [ValueHasType]
            · exact splitFixedStateFields_typed Γprop (p2 :: ps) _ more
                (fun q hq => hP q (List.mem_cons_of_mem p hq)) hRec kv hMemMore

private theorem splitVarStateFields_typed
    (Γprop : TyCtx) :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (decoded : List (String × Value)),
      (∀ p ∈ ps, p.readonly = false ∧ lookupTy Γprop p.name = some (statefulPropBaseType p)) →
      splitVarStateFields ps bs = .ok decoded →
      ∀ kv ∈ decoded, ∃ τ, lookupTy Γprop kv.1 = some τ ∧ ValueHasType kv.2 τ
  | [], _, decoded, _, hEq => by
      simp [splitVarStateFields] at hEq; subst hEq; intro _ hMem; cases hMem
  | [p], bs, decoded, hP, hEq => by
      unfold splitVarStateFields at hEq
      by_cases hBS : p.type = .byteString
      · simp only [hBS, ↓reduceIte] at hEq
        cases hDecP : decodePushDataChecked bs with
        | error _ => rw [hDecP] at hEq; cases hEq
        | ok pair =>
            rcases pair with ⟨data, rem⟩
            rw [hDecP] at hEq; dsimp only at hEq
            split at hEq
            · cases hEq
            · injection hEq with hD; subst hD
              intro kv hMem
              simp only [List.mem_singleton] at hMem; subst hMem
              have ⟨hMut, hLk⟩ := hP p (by simp)
              refine ⟨statefulPropBaseType p, hLk, ?_⟩
              unfold statefulPropBaseType
              simp [hMut, hBS, ANF.Eval.statePropIsNumeric, ValueHasType]
      · simp only [hBS, ↓reduceIte] at hEq
        split at hEq
        · cases hEq
        · split at hEq
          · cases hEq
          · injection hEq with hD; subst hD
            intro kv hMem
            simp only [List.mem_singleton] at hMem; subst hMem
            have ⟨hMut, hLk⟩ := hP p (by simp)
            refine ⟨statefulPropBaseType p, hLk, ?_⟩
            unfold statefulPropBaseType
            simp only [hMut, Bool.not_false, ↓reduceIte]
            cases hNum : ANF.Eval.statePropIsNumeric p.type <;> simp [ValueHasType]
  | p :: p2 :: ps, bs, decoded, hP, hEq => by
      unfold splitVarStateFields at hEq
      by_cases hBS : p.type = .byteString
      · simp only [hBS, ↓reduceIte] at hEq
        cases hDecP : decodePushDataChecked bs with
        | error _ => rw [hDecP] at hEq; cases hEq
        | ok pair =>
            rcases pair with ⟨data, rem⟩
            rw [hDecP] at hEq; dsimp only at hEq
            cases hRec : splitVarStateFields (p2 :: ps) rem with
            | error _ => rw [hRec] at hEq; cases hEq
            | ok more =>
                rw [hRec] at hEq
                injection hEq with hD; subst hD
                intro kv hMem
                rcases List.mem_cons.mp hMem with rfl | hMemMore
                · have ⟨hMut, hLk⟩ := hP p (by simp)
                  refine ⟨statefulPropBaseType p, hLk, ?_⟩
                  unfold statefulPropBaseType
                  simp [hMut, hBS, ANF.Eval.statePropIsNumeric, ValueHasType]
                · exact splitVarStateFields_typed Γprop (p2 :: ps) rem more
                    (fun q hq => hP q (List.mem_cons_of_mem p hq)) hRec kv hMemMore
      · simp only [hBS, ↓reduceIte] at hEq
        split at hEq
        · cases hEq
        · cases hRec : splitVarStateFields (p2 :: ps) (bs.extract (statePropFixedSize p.type) bs.size) with
          | error _ => rw [hRec] at hEq; cases hEq
          | ok more =>
              rw [hRec] at hEq
              injection hEq with hD; subst hD
              intro kv hMem
              rcases List.mem_cons.mp hMem with rfl | hMemMore
              · have ⟨hMut, hLk⟩ := hP p (by simp)
                refine ⟨statefulPropBaseType p, hLk, ?_⟩
                unfold statefulPropBaseType
                simp only [hMut, Bool.not_false, ↓reduceIte]
                cases hNum : ANF.Eval.statePropIsNumeric p.type <;> simp [ValueHasType]
              · exact splitVarStateFields_typed Γprop (p2 :: ps) _ more
                  (fun q hq => hP q (List.mem_cons_of_mem p hq)) hRec kv hMemMore

/-- Every `(name, value)` pair decoded by `deserializeStateChecked` has the exact
`BaseType` recorded in `Γprop` whenever `propsTyConsistent props Γprop = true`. -/
theorem deserializeStateChecked_typed
    (props : List ANFProperty) (Γprop : TyCtx) (uc : Bool) (cp pre : ByteArray)
    (decoded : List (String × Value))
    (hCons : propsTyConsistent props Γprop = true)
    (hDec : deserializeStateChecked props uc cp pre = .ok decoded) :
    ∀ kv ∈ decoded, ∃ τ, lookupTy Γprop kv.1 = some τ ∧ ValueHasType kv.2 τ := by
  have hStateP : ∀ p ∈ props.filter (fun p => !p.readonly),
      p.readonly = false ∧ lookupTy Γprop p.name = some (statefulPropBaseType p) := by
    intro p hp
    have ⟨hMem, hMut⟩ := List.mem_filter.mp hp
    have hROf : p.readonly = false := by cases hr : p.readonly <;> simp [hr] at hMut ⊢
    have hAll := (List.all_eq_true.mp hCons) p hMem
    simp only [hROf, Bool.false_or, beq_iff_eq] at hAll
    exact ⟨hROf, hAll⟩
  unfold deserializeStateChecked at hDec
  dsimp only at hDec
  split at hDec
  · unfold deserializeFixedStateChecked at hDec
    dsimp only at hDec
    cases hSP : props.filter (fun p => !p.readonly) with
    | nil => rw [hSP] at hDec; simp at hDec; subst hDec; intro _ hM; cases hM
    | cons p ps =>
        rw [hSP] at hDec; dsimp only at hDec
        split at hDec
        · cases hDec
        · split at hDec
          · cases hDec
          · exact splitFixedStateFields_typed Γprop (p :: ps) _ decoded
              (fun q hq => hStateP q (by rw [hSP]; exact hq)) hDec
  · unfold deserializeVarStateChecked at hDec
    dsimp only at hDec
    cases hSP : props.filter (fun p => !p.readonly) with
    | nil => rw [hSP] at hDec; simp at hDec; subst hDec; intro _ hM; cases hM
    | cons p ps =>
        rw [hSP] at hDec; dsimp only at hDec
        split at hDec
        · cases hDec
        · split at hDec
          · simp at hDec; subst hDec; intro _ hM; cases hM
          · cases hStr : stripVarIntChecked (pre.extract 104 (pre.size - 52)) with
            | error _ => rw [hStr] at hDec; cases hDec
            | ok sc =>
                rw [hStr] at hDec; dsimp only at hDec
                split at hDec
                · cases hDec
                · exact splitVarStateFields_typed Γprop (p :: ps) _ decoded
                    (fun q hq => hStateP q (by rw [hSP]; exact hq)) hDec

private theorem foldl_setProp_preserves_sTypedState
    {Γp Γprop Γl : TyCtx} :
    ∀ (decoded : List (String × Value)) (s : SASTState),
      STypedState Γp Γprop Γl s →
      (∀ kv ∈ decoded, ∃ τ, lookupTy Γprop kv.1 = some τ ∧ ValueHasType kv.2 τ) →
      STypedState Γp Γprop Γl (decoded.foldl (fun st (nm, val) => st.setProp nm val) s)
  | [], s, hSt, _ => hSt
  | (nm, val) :: rest, s, hSt, hDec => by
      simp only [List.foldl_cons]
      obtain ⟨τ, hLk, hVal⟩ := hDec (nm, val) (by simp)
      exact foldl_setProp_preserves_sTypedState rest (s.setProp nm val)
        (sTypedState_setProp_same hSt hLk hVal)
        (fun kv hkv => hDec kv (List.mem_cons_of_mem _ hkv))

/-! ## 3. Complete Stateful Builtin Typechecker & Soundness -/

private def typecheckExtractorBuiltin (fn : String) (argTys : List BaseType) : Option BaseType :=
  match fn, argTys with
  | "extractVersion",      [.bytes] => some .bigint
  | "extractLocktime",     [.bytes] => some .bigint
  | "extractNLocktime",    [.bytes] => some .bigint
  | "extractSigHashType",  [.bytes] => some .bigint
  | "extractSequence",     [.bytes] => some .bigint
  | "extractAmount",       [.bytes] => some .bigint
  | "extractHashPrevouts", [.bytes] => some .bytes
  | "extractHashSequence", [.bytes] => some .bytes
  | "extractOutpoint",     [.bytes] => some .bytes
  | "extractOutputHash",   [.bytes] => some .bytes
  | "extractHashOutputs",  [.bytes] => some .bytes
  | "extractOutputs",      [.bytes] => some .bytes
  | "extractScriptCode",   [.bytes] => some .bytes
  | _, _ => none

private def typecheckStatefulOverrideBuiltin (fn : String) (argTys : List BaseType) : Option BaseType :=
  match fn, argTys with
  | "computeStateOutput", [.bytes, .bytes, .bigint] => some .bytes
  | "buildChangeOutput",  [.bytes, .bigint] => some .bytes
  | "len",                [.bytes] => some .bigint
  | "len",                [.bigint] => some .bigint
  | "pow",                [.bigint, .bigint] => some .bigint
  | "sqrt",               [.bigint] => some .bigint
  | "gcd",                [.bigint, .bigint] => some .bigint
  | "log2",               [.bigint] => some .bigint
  | _, _ => none

private def typecheckBytesBuiltin (fn : String) (argTys : List BaseType) : Option BaseType :=
  match fn, argTys with
  | "cat",          [.bytes, .bytes] => some .bytes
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

/-- Pass-3 stateful builtin typechecker covering:
- All 13 BIP-143 preimage extractors (`extract*`)
- All 7 stateful overrides (`computeStateOutput`, `buildChangeOutput`, `len`,
  `pow`, `sqrt`, `gcd`, `log2`)
- All 12 byte-manipulation builtins (`cat`, `substr`, `num2bin`, `int2str`,
  `bin2num`, `unpack`, `pack`, `split`, `reverseBytes`, `left`, `right`,
  `toByteString`)
- All 45 core builtins from `Pass3Verify.typecheckBuiltinCall`. -/
def typecheckStatefulBuiltinCall (fn : String) (argTys : List BaseType) : Option BaseType :=
  if fn.startsWith "extract" then
    typecheckExtractorBuiltin fn argTys
  else if isStatefulBuiltinOverride fn then
    typecheckStatefulOverrideBuiltin fn argTys
  else
    typecheckBytesBuiltin fn argTys <|> typecheckBuiltinCall fn argTys

private theorem evalExtractor_sound {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value}
    (hTy : typecheckExtractorBuiltin fn argTys = some tout)
    (hEval : evalExtractor? fn vs = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckExtractorBuiltin at hTy
  split at hTy
  all_goals first
    | (injection hTy with hEq; subst hEq
       unfold evalExtractor? at hEval
       cases vs with
       | nil => simp at hEval
       | cons v rest =>
           cases rest with
           | cons _ _ => simp at hEval
           | nil =>
               cases hv : valueAsBytesNum? v with
               | none => simp [hv] at hEval
               | some pre =>
                   simp only [hv] at hEval
                   split at hEval
                   · cases hEval
                   · injection hEval with h1; injection h1 with h2; subst h2; trivial)
    | cases hTy

private theorem typecheckStatefulOverrideBuiltin_sound {cp : ByteArray}
    {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value} {txCtx : ByteArray} {hasState : Bool}
    (hTy : typecheckStatefulOverrideBuiltin fn argTys = some tout)
    (hEval : callBuiltinStateful? cp fn vs txCtx hasState = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckStatefulOverrideBuiltin at hTy
  split at hTy <;> try cases hTy
  · have hNS : ("computeStateOutput".startsWith "extract") = false := by decide +kernel
    unfold callBuiltinStateful? at hEval
    rw [hNS] at hEval; simp only [Bool.false_eq_true, ↓reduceIte] at hEval
    cases vs with
    | nil => simp at hEval
    | cons a r1 => cases r1 with
      | nil => simp at hEval
      | cons b r2 => cases r2 with
        | nil => simp at hEval
        | cons c r3 => cases r3 with
          | cons _ _ => simp at hEval
          | nil =>
              cases h1 : valueAsBytesNum? b <;> cases h2 : valueAsNum? c <;>
                simp only [h1, h2, Bind.bind, Except.bind, Except.ok.injEq, reduceCtorEq] at hEval
              cases hC : computeStateOutputChecked cp _ _ hasState with
              | error _ => rw [hC] at hEval; cases hEval
              | ok bs => rw [hC] at hEval; injection hEval with h1; injection h1 with h2; subst h2; trivial
  · have hNS : ("buildChangeOutput".startsWith "extract") = false := by decide +kernel
    unfold callBuiltinStateful? at hEval
    rw [hNS] at hEval; simp only [Bool.false_eq_true, ↓reduceIte] at hEval
    cases vs with
    | nil => simp at hEval
    | cons a r1 => cases r1 with
      | nil => simp at hEval
      | cons b r2 => cases r2 with
        | cons _ _ => simp at hEval
        | nil =>
            cases h1 : valueAsBytesNum? a <;> cases h2 : valueAsNum? b <;>
              simp only [h1, h2, Bind.bind, Except.bind, Except.ok.injEq, reduceCtorEq] at hEval
            cases hC : buildChangeOutputChecked _ _ with
            | error _ => rw [hC] at hEval; cases hEval
            | ok bs => rw [hC] at hEval; injection hEval with h1; injection h1 with h2; subst h2; trivial
  · have hNS : ("len".startsWith "extract") = false := by decide +kernel
    unfold callBuiltinStateful? at hEval
    rw [hNS] at hEval; simp only [Bool.false_eq_true, ↓reduceIte] at hEval
    cases vs with
    | nil => simp at hEval
    | cons a r1 => cases r1 with
      | cons _ _ => simp at hEval
      | nil =>
          cases h1 : valueAsBytesNum? a <;> simp only [h1, Except.ok.injEq, reduceCtorEq] at hEval
          injection hEval with h2; subst h2; trivial
  · have hNS : ("len".startsWith "extract") = false := by decide +kernel
    unfold callBuiltinStateful? at hEval
    rw [hNS] at hEval; simp only [Bool.false_eq_true, ↓reduceIte] at hEval
    cases vs with
    | nil => simp at hEval
    | cons a r1 => cases r1 with
      | cons _ _ => simp at hEval
      | nil =>
          cases h1 : valueAsBytesNum? a <;> simp only [h1, Except.ok.injEq, reduceCtorEq] at hEval
          injection hEval with h2; subst h2; trivial
  · have hNS : ("pow".startsWith "extract") = false := by decide +kernel
    unfold callBuiltinStateful? at hEval
    rw [hNS] at hEval; simp only [Bool.false_eq_true, ↓reduceIte] at hEval
    cases vs with
    | nil => simp at hEval
    | cons a r1 => cases r1 with
      | nil => simp at hEval
      | cons b r2 => cases r2 with
        | cons _ _ => simp at hEval
        | nil =>
            cases a <;> cases b <;> try (simp at hEval)
            unfold powStateful at hEval
            split at hEval
            · cases hEval
            · injection hEval with h1; injection h1 with h2; subst h2; trivial
  · have hNS : ("sqrt".startsWith "extract") = false := by decide +kernel
    unfold callBuiltinStateful? at hEval
    rw [hNS] at hEval; simp only [Bool.false_eq_true, ↓reduceIte] at hEval
    cases vs with
    | nil => simp at hEval
    | cons a r1 => cases r1 with
      | cons _ _ => simp at hEval
      | nil =>
          cases a <;> try (simp at hEval)
          unfold sqrtStateful at hEval
          split at hEval
          · cases hEval
          · split at hEval <;> (injection hEval with h1; injection h1 with h2; subst h2; trivial)
  · have hNS : ("gcd".startsWith "extract") = false := by decide +kernel
    unfold callBuiltinStateful? at hEval
    rw [hNS] at hEval; simp only [Bool.false_eq_true, ↓reduceIte] at hEval
    cases vs with
    | nil => simp at hEval
    | cons a r1 => cases r1 with
      | nil => simp at hEval
      | cons b r2 => cases r2 with
        | cons _ _ => simp at hEval
        | nil =>
            cases a <;> cases b <;> try (simp at hEval)
            unfold gcdStateful at hEval; dsimp only at hEval
            split at hEval
            · injection hEval with h1; injection h1 with h2; subst h2; trivial
            · cases hEval
  · have hNS : ("log2".startsWith "extract") = false := by decide +kernel
    unfold callBuiltinStateful? at hEval
    rw [hNS] at hEval; simp only [Bool.false_eq_true, ↓reduceIte] at hEval
    cases vs with
    | nil => simp at hEval
    | cons a r1 => cases r1 with
      | cons _ _ => simp at hEval
      | nil =>
          cases a <;> try (simp at hEval)
          unfold log2Stateful at hEval
          split at hEval
          · cases hEval
          · injection hEval with h1; injection h1 with h2; subst h2; trivial

private theorem typecheckBytesBuiltin_sound_core
    {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value} {txCtx : ByteArray}
    (hTy : typecheckBytesBuiltin fn argTys = some tout)
    (hArgsTy : AllPairwise ValueHasType vs argTys)
    (hEval : callBuiltin? fn vs txCtx = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckBytesBuiltin at hTy
  split at hTy <;> try cases hTy
  · -- cat : [.bytes, .bytes] → .bytes
    match vs, hArgsTy with
    | [a, b], .cons ha (.cons hb .nil) =>
        cases a <;> cases b <;> simp only [ValueHasType] at ha hb <;> try exact False.elim ha <;> try exact False.elim hb
        rename_i ba bb
        change Except.ok (some (.vBytes (ba ++ bb))) = .ok (some out) at hEval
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

/-- Soundness of `typecheckStatefulBuiltinCall` against `ANF.Eval.callBuiltinStateful?`. -/
theorem typecheckStatefulBuiltinCall_sound {cp : ByteArray}
    {fn : String} {argTys : List BaseType} {tout : BaseType}
    {vs : List Value} {out : Value} {txCtx : ByteArray} {hasState : Bool}
    (hTy : typecheckStatefulBuiltinCall fn argTys = some tout)
    (hArgsTy : AllPairwise ValueHasType vs argTys)
    (hEval : callBuiltinStateful? cp fn vs txCtx hasState = .ok (some out)) :
    ValueHasType out tout := by
  unfold typecheckStatefulBuiltinCall at hTy
  cases hExt : fn.startsWith "extract" with
  | true =>
      simp only [hExt, ↓reduceIte] at hTy
      unfold callBuiltinStateful? at hEval
      simp only [hExt, ↓reduceIte] at hEval
      exact evalExtractor_sound hTy hEval
  | false =>
      simp only [hExt, Bool.false_eq_true, ↓reduceIte] at hTy
      cases hOv : isStatefulBuiltinOverride fn with
      | true =>
          simp only [hOv, ↓reduceIte] at hTy
          exact typecheckStatefulOverrideBuiltin_sound hTy hEval
      | false =>
          simp only [hOv, Bool.false_eq_true, ↓reduceIte, HOrElse.hOrElse, OrElse.orElse] at hTy
          rw [callBuiltinStateful?_of_not_override hOv] at hEval
          cases hB : typecheckBytesBuiltin fn argTys with
          | some τ =>
              rw [hB] at hTy; injection hTy with hEq; subst hEq
              exact typecheckBytesBuiltin_sound_core hB hArgsTy hEval
          | none =>
              rw [hB] at hTy
              exact typecheckBuiltinCall_sound hTy hEval

/-! ## 4. Single-Level Private Helper Typechecker & Soundness -/

/-- Pass-3 expression typechecker for single-level helper bodies (no nested `methodCall`). -/
def typecheckSExprNoCall (Γp Γprop Γl : TyCtx) : SExpr → Option BaseType
  | .intLit _   => some .bigint
  | .boolLit _  => some .bool
  | .bytesLit _ => some .bytes
  | .var nm =>
      match lookupTy Γl nm with
      | some τ => some τ
      | none   => lookupTy Γp nm
  | .prop nm => lookupTy Γprop nm
  | .binOp op l r rt =>
      match typecheckSExprNoCall Γp Γprop Γl l, typecheckSExprNoCall Γp Γprop Γl r with
      | some tl, some tr => typecheckBinOp op tl tr rt
      | _, _ => none
  | .unaryOp op o _ =>
      match typecheckSExprNoCall Γp Γprop Γl o with
      | some to => typecheckUnaryOp op to
      | none => none
  | .call fn args =>
      match args.mapM (typecheckSExprNoCall Γp Γprop Γl) with
      | some argTys => typecheckStatefulBuiltinCall fn argTys
      | none => none
  | .methodCall _ _ => none
  | .ternary c t e =>
      match typecheckSExprNoCall Γp Γprop Γl c,
            typecheckSExprNoCall Γp Γprop Γl t,
            typecheckSExprNoCall Γp Γprop Γl e with
      | some .bool, some tt, some te => if tt == te then some tt else none
      | _, _, _ => none
  | .arrayLit _ => none
  | .checkPreimage pre _ =>
      match typecheckSExprNoCall Γp Γprop Γl pre with
      | some .bytes => some .bool
      | _ => none
  | .getStateScript => some .bytes
  | .currentBlockHeight useProp =>
      if useProp then
        match lookupTy Γprop "txPreimage" with
        | some .bytes => some .bigint
        | _ => none
      else
        match lookupTy Γl "txPreimage" <|> lookupTy Γp "txPreimage" with
        | some .bytes => some .bigint
        | _ => none

private theorem sizeOf_lt_of_mem_sexpr {e : SExpr} : ∀ {es : List SExpr}, e ∈ es → sizeOf e < sizeOf es
  | _ :: _, .head _ => by simp_wf; omega
  | _ :: _, .tail _ h => by have := sizeOf_lt_of_mem_sexpr h; simp_wf; omega

private theorem evalSExprsNoCall_forall2_types
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    {Γp Γprop Γl : TyCtx} {s : SASTState} :
    ∀ (es : List SExpr) (argTys : List BaseType) (vs : List Value),
      (∀ e ∈ es, ∀ (τ : BaseType) (v : Value),
        typecheckSExprNoCall Γp Γprop Γl e = some τ →
        evalSExprNoCall props uc cp s e = .ok v →
        ValueHasType v τ) →
      es.mapM (typecheckSExprNoCall Γp Γprop Γl) = some argTys →
      evalSExprsNoCall props uc cp s es = .ok vs →
      AllPairwise ValueHasType vs argTys
  | [], argTys, vs, _, hTy, hEv => by
      simp only [List.mapM_nil, Pure.pure, Option.some.injEq] at hTy; subst hTy
      simp [evalSExprsNoCall] at hEv; subst hEv; exact .nil
  | e :: es, argTys, vs, hElem, hTy, hEv => by
      simp only [List.mapM_cons, Bind.bind] at hTy
      cases h1 : typecheckSExprNoCall Γp Γprop Γl e with
      | none => rw [h1] at hTy; cases hTy
      | some τ =>
          rw [h1] at hTy
          cases h2 : es.mapM (typecheckSExprNoCall Γp Γprop Γl) with
          | none => rw [h2] at hTy; simp at hTy
          | some τs =>
              rw [h2] at hTy; simp only [Option.bind_some, Pure.pure, Option.some.injEq] at hTy; subst hTy
              simp only [evalSExprsNoCall, Bind.bind, Except.bind] at hEv
              cases he1 : evalSExprNoCall props uc cp s e with
              | error _ => rw [he1] at hEv; cases hEv
              | ok v =>
                  rw [he1] at hEv
                  cases he2 : evalSExprsNoCall props uc cp s es with
                  | error _ => rw [he2] at hEv; cases hEv
                  | ok vs' =>
                      rw [he2] at hEv; simp only [Except.ok.injEq] at hEv; subst hEv
                      exact .cons (hElem e (.head _) τ v h1 he1)
                        (evalSExprsNoCall_forall2_types props uc cp es τs vs'
                          (fun e' he' => hElem e' (.tail _ he')) h2 he2)

theorem typecheckUnaryOp_sound_stateful {op : String} {to tout : BaseType} {rt : Option String}
    {ov out : Value}
    (hTy : typecheckUnaryOp op to = some tout)
    (ho : ValueHasType ov to)
    (hEval : evalUnaryOpStateful op ov rt = .ok out) :
    ValueHasType out tout := by
  unfold evalUnaryOpStateful at hEval
  split at hEval
  · unfold typecheckUnaryOp at hTy; split at hTy <;> simp_all [ValueHasType]
  · exact typecheckUnaryOp_sound hTy ho hEval

theorem typecheckSExprNoCall_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    {Γp Γprop Γl : TyCtx} {s : SASTState}
    (hState : STypedState Γp Γprop Γl s) :
    ∀ (e : SExpr) (τ : BaseType) (v : Value),
      typecheckSExprNoCall Γp Γprop Γl e = some τ →
      evalSExprNoCall props uc cp s e = .ok v →
      ValueHasType v τ
  | .intLit _, τ, v, hTy, hEval => by
      simp [typecheckSExprNoCall] at hTy; subst hTy
      simp [evalSExprNoCall] at hEval; subst hEval; trivial
  | .boolLit _, τ, v, hTy, hEval => by
      simp [typecheckSExprNoCall] at hTy; subst hTy
      simp [evalSExprNoCall] at hEval; subst hEval; trivial
  | .bytesLit _, τ, v, hTy, hEval => by
      simp [typecheckSExprNoCall] at hTy; subst hTy
      simp [evalSExprNoCall] at hEval; subst hEval; trivial
  | .var nm, τ, v, hTy, hEval => by
      simp only [typecheckSExprNoCall] at hTy
      simp only [evalSExprNoCall] at hEval
      cases hl : lookupTy Γl nm with
      | some τl =>
          rw [hl] at hTy; injection hTy with hτ; subst hτ
          obtain ⟨vl, hvl, hvlt⟩ := hState.localsOk nm τl hl
          have hloc : s.lookupLocal nm = some vl := hvl
          rw [hloc] at hEval; injection hEval with hv; subst hv; exact hvlt
      | none =>
          rw [hl] at hTy
          obtain ⟨vp, hvp, hvpt⟩ := hState.paramsOk nm τ hTy
          have hloc : s.lookupLocal nm = none := hState.localsClosed nm hl
          rw [hloc] at hEval
          have hpar : s.lookupParam nm = some vp := hvp
          rw [hpar] at hEval; injection hEval with hv; subst hv; exact hvpt
  | .prop nm, τ, v, hTy, hEval => by
      simp only [typecheckSExprNoCall] at hTy
      simp only [evalSExprNoCall] at hEval
      obtain ⟨vp, hvp, hvpt⟩ := hState.propsOk nm τ hTy
      have hpr : s.lookupProp nm = some vp := hvp
      rw [hpr] at hEval; injection hEval with hv; subst hv; exact hvpt
  | .binOp op l r rt, τ, v, hTy, hEval => by
      simp only [typecheckSExprNoCall] at hTy
      cases htl : typecheckSExprNoCall Γp Γprop Γl l with
      | none => simp [htl] at hTy
      | some tl =>
          cases htr : typecheckSExprNoCall Γp Γprop Γl r with
          | none => simp [htl, htr] at hTy
          | some tr =>
              simp only [htl, htr] at hTy
              rw [evalSExprNoCall] at hEval; simp only [Bind.bind, Except.bind] at hEval
              cases hel : evalSExprNoCall props uc cp s l with
              | error _ => rw [hel] at hEval; cases hEval
              | ok lv =>
                  rw [hel] at hEval
                  cases her : evalSExprNoCall props uc cp s r with
                  | error _ => rw [her] at hEval; cases hEval
                  | ok rv =>
                      rw [her] at hEval
                      exact typecheckBinOp_sound hTy
                        (typecheckSExprNoCall_sound props uc cp hState l tl lv htl hel)
                        (typecheckSExprNoCall_sound props uc cp hState r tr rv htr her)
                        hEval
  | .unaryOp op o rt, τ, v, hTy, hEval => by
      simp only [typecheckSExprNoCall] at hTy
      cases hto : typecheckSExprNoCall Γp Γprop Γl o with
      | none => simp [hto] at hTy
      | some to =>
          simp only [hto] at hTy
          rw [evalSExprNoCall] at hEval; simp only [Bind.bind, Except.bind] at hEval
          cases heo : evalSExprNoCall props uc cp s o with
          | error _ => rw [heo] at hEval; cases hEval
          | ok ov =>
              rw [heo] at hEval
              exact typecheckUnaryOp_sound_stateful hTy
                (typecheckSExprNoCall_sound props uc cp hState o to ov hto heo) hEval
  | .call fn args, τ, v, hTy, hEval => by
      simp only [typecheckSExprNoCall] at hTy
      cases hArgs : args.mapM (typecheckSExprNoCall Γp Γprop Γl) with
      | none => simp [hArgs] at hTy
      | some argTys =>
          simp only [hArgs] at hTy
          rw [evalSExprNoCall] at hEval; simp only [Bind.bind, Except.bind] at hEval
          cases hEvs : evalSExprsNoCall props uc cp s args with
          | error _ => rw [hEvs] at hEval; cases hEval
          | ok vs =>
              rw [hEvs] at hEval; dsimp only at hEval
              have hForall := evalSExprsNoCall_forall2_types props uc cp args argTys vs
                (fun e' he' τ' v' ht he =>
                  have _ : sizeOf e' < sizeOf (SExpr.call fn args) := by
                    have h1 := sizeOf_lt_of_mem_sexpr he'; simp_wf; omega
                  typecheckSExprNoCall_sound props uc cp hState e' τ' v' ht he)
                hArgs hEvs
              cases hCall : callBuiltinStateful? cp fn vs s.txCtx (props.any (fun p => !p.readonly)) with
              | error _ => rw [hCall] at hEval; cases hEval
              | ok optV =>
                  rw [hCall] at hEval; dsimp only at hEval
                  cases optV with
                  | none => cases hEval
                  | some w =>
                      injection hEval with hw; subst hw
                      exact typecheckStatefulBuiltinCall_sound hTy hForall hCall
  | .methodCall _ _, _, _, hTy, _ => by simp [typecheckSExprNoCall] at hTy
  | .ternary c t e, τ, v, hTy, hEval => by
      simp only [typecheckSExprNoCall] at hTy
      cases htc : typecheckSExprNoCall Γp Γprop Γl c with
      | none => simp [htc] at hTy
      | some tc =>
          cases tc with
          | bigint => simp [htc] at hTy
          | bytes => simp [htc] at hTy
          | bool =>
              cases htt : typecheckSExprNoCall Γp Γprop Γl t with
              | none => simp [htc, htt] at hTy
              | some tt =>
                  cases hte : typecheckSExprNoCall Γp Γprop Γl e with
                  | none => simp [htc, htt, hte] at hTy
                  | some te =>
                      simp only [htc, htt, hte] at hTy
                      by_cases hEq : tt = te
                      · subst hEq
                        simp only [beq_self_eq_true, ↓reduceIte] at hTy
                        injection hTy with hτ; subst hτ
                        rw [evalSExprNoCall] at hEval; simp only [Bind.bind, Except.bind] at hEval
                        cases hec : evalSExprNoCall props uc cp s c with
                        | error _ => rw [hec] at hEval; cases hEval
                        | ok cv =>
                            rw [hec] at hEval
                            have hcv := typecheckSExprNoCall_sound props uc cp hState c .bool cv htc hec
                            cases cv with
                            | vBool b =>
                                cases b with
                                | true => exact typecheckSExprNoCall_sound props uc cp hState t tt v htt hEval
                                | false => exact typecheckSExprNoCall_sound props uc cp hState e tt v hte hEval
                            | vBigint _ | vBytes _ | vThis | vOpaque _ => simp [ValueHasType] at hcv
                      · have hbeq : (tt == te) = false := beq_false_of_ne hEq
                        simp [hbeq] at hTy
  | .arrayLit _, _, _, hTy, _ => by simp [typecheckSExprNoCall] at hTy
  | .checkPreimage pre _, τ, v, hTy, hEval => by
      simp only [typecheckSExprNoCall] at hTy
      cases htp : typecheckSExprNoCall Γp Γprop Γl pre with
      | none => simp [htp] at hTy
      | some tp =>
          cases tp <;> simp [htp] at hTy
          subst hTy
          rw [evalSExprNoCall] at hEval; simp only [Bind.bind, Except.bind] at hEval
          cases hep : evalSExprNoCall props uc cp s pre with
          | error _ => rw [hep] at hEval; cases hEval
          | ok pv =>
              rw [hep] at hEval; dsimp only at hEval
              cases hpb : pv.asBytes? with
              | none => rw [hpb] at hEval; cases hEval
              | some bs =>
                  rw [hpb] at hEval; dsimp only at hEval
                  split at hEval
                  · injection hEval with hv; subst hv; trivial
                  · split at hEval
                    · cases hAuth : authCodePartChecked props bs cp with
                      | error _ => rw [hAuth] at hEval; cases hEval
                      | ok _ => rw [hAuth] at hEval; injection hEval with hv; subst hv; trivial
                    · injection hEval with hv; subst hv; trivial
  | .getStateScript, τ, v, hTy, hEval => by
      simp [typecheckSExprNoCall] at hTy; subst hTy
      rw [evalSExprNoCall] at hEval; simp only [Bind.bind, Except.bind] at hEval
      cases hSer : serializeStatePropsChecked props s.toPropsOnlyAnf with
      | error _ => rw [hSer] at hEval; cases hEval
      | ok bs => rw [hSer] at hEval; injection hEval with hv; subst hv; trivial
  | .currentBlockHeight useProp, τ, v, hTy, hEval => by
      unfold typecheckSExprNoCall at hTy
      have hτ : τ = .bigint := by
        split at hTy <;> split at hTy <;> try cases hTy
        · rfl
        · rfl
      subst hτ
      have hStep : ∀ (preV : Value),
          ((do
            let lt ← match ← callBuiltinStateful? cp "extractLocktime" [preV] with
              | some v => Except.ok v
              | none => Except.error (EvalError.unsupported "call extractLocktime")
            let okV ← evalBinOp "<" lt (.vBigint 500000000) none
            match okV with
            | .vBool true => Except.ok lt
            | .vBool false => Except.error EvalError.assertFailed
            | _ => Except.error (EvalError.typeError "assert expects boolean")) = Except.ok v) →
          ValueHasType v .bigint := by
        intro preV hSub
        simp only [Bind.bind, Except.bind] at hSub
        cases hExt : callBuiltinStateful? cp "extractLocktime" [preV] with
        | error _ => rw [hExt] at hSub; cases hSub
        | ok optLt =>
            rw [hExt] at hSub; dsimp only at hSub
            cases optLt with
            | none => cases hSub
            | some lt =>
                dsimp only at hSub
                have hExt' : evalExtractor? "extractLocktime" [preV] = .ok (some lt) := by
                  have hSw : ("extractLocktime".startsWith "extract") = true := by decide +kernel
                  unfold callBuiltinStateful? at hExt
                  simpa [hSw] using hExt
                have hLtTy : ValueHasType lt .bigint :=
                  evalExtractor_sound (fn := "extractLocktime") (argTys := [.bytes]) (tout := .bigint) rfl hExt'
                cases hCmp : evalBinOp "<" lt (.vBigint 500000000) none with
                | error _ => rw [hCmp] at hSub; cases hSub
                | ok okV =>
                    rw [hCmp] at hSub; dsimp only at hSub
                    cases okV with
                    | vBool b =>
                        cases b with
                        | false => cases hSub
                        | true => injection hSub with hv; subst hv; exact hLtTy
                    | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hSub
      rw [evalSExprNoCall] at hEval
      cases useProp with
      | true =>
          simp only [↓reduceIte, Bind.bind, Except.bind] at hEval
          cases hP : s.lookupProp "txPreimage" with
          | none => rw [hP] at hEval; cases hEval
          | some preV => rw [hP] at hEval; exact hStep preV hEval
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Bind.bind, Except.bind] at hEval
          cases hL : s.lookupLocal "txPreimage" with
          | some preV => rw [hL] at hEval; exact hStep preV hEval
          | none =>
              rw [hL] at hEval
              cases hP : s.lookupParam "txPreimage" with
              | none => rw [hP] at hEval; cases hEval
              | some preV => rw [hP] at hEval; exact hStep preV hEval
termination_by e _ _ _ _ => sizeOf e

private theorem evalSStmtsNoCall_ifOutput_bytes
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) :
    ∀ (arm : List SStmt) (s : SASTState) (v? : Option Value) (s2 : SASTState),
      isValidIfOutputArm arm = true →
      hasAnyOutputSStmts arm = true →
      evalSStmtsNoCall props uc cp s arm = .ok (v?, s2) →
      ∃ bs, v? = some (.vBytes bs)
  | [], _, _, _, _, hOut, _ => by simp [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts] at hOut
  | [st], s, v?, s2, hVal, hOut, hEv => by
      cases st with
      | addOutput sats svs bn =>
          cases bn with
          | some _ => simp [isValidIfOutputArm, hasStateOutputSStmt] at hVal
          | none =>
              simp only [evalSStmtsNoCall, evalSStmtNoCall, Bind.bind, Except.bind] at hEv
              cases h1 : evalSExprNoCall props uc cp s sats with
              | error _ => rw [h1] at hEv; cases hEv
              | ok satV =>
                  rw [h1] at hEv; dsimp only at hEv
                  cases h2 : evalSExprsNoCall props uc cp s svs with
                  | error _ => rw [h2] at hEv; cases hEv
                  | ok svVals =>
                      rw [h2] at hEv; dsimp only at hEv
                      cases h3 : valueAsNum? satV with
                      | none => rw [h3] at hEv; cases hEv
                      | some satI =>
                          rw [h3] at hEv; dsimp only at hEv
                          cases h4 : serializeAddOutputValsChecked svVals _ ByteArray.empty with
                          | error _ => rw [h4] at hEv; cases hEv
                          | ok stB =>
                              rw [h4] at hEv; dsimp only at hEv
                              cases h5 : computeStateOutputChecked cp stB satI (props.any (fun p => !p.readonly)) with
                              | error _ => rw [h5] at hEv; cases hEv
                              | ok outB =>
                                  rw [h5] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
                                  exact ⟨outB, hEv.1.symm⟩
      | addRawOutput sats sb bn =>
          cases bn with
          | some _ => simp [isValidIfOutputArm, hasStateOutputSStmt] at hVal
          | none =>
              simp only [evalSStmtsNoCall, evalSStmtNoCall, Bind.bind, Except.bind] at hEv
              cases h1 : evalSExprNoCall props uc cp s sats with
              | error _ => rw [h1] at hEv; cases hEv
              | ok satV =>
                  rw [h1] at hEv; dsimp only at hEv
                  cases h2 : evalSExprNoCall props uc cp s sb with
                  | error _ => rw [h2] at hEv; cases hEv
                  | ok scrV =>
                      rw [h2] at hEv; dsimp only at hEv
                      cases h3 : valueAsNum? satV <;> cases h4 : valueAsBytesNum? scrV <;>
                        simp only [h3, h4, reduceCtorEq] at hEv
                      cases h5 : buildRawOutputChecked _ _ with
                      | error _ => rw [h5] at hEv; cases hEv
                      | ok outB =>
                          rw [h5] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
                          exact ⟨outB, hEv.1.symm⟩
      | addDataOutput sats sb bn =>
          cases bn with
          | some _ => simp [isValidIfOutputArm, hasDataOutputSStmt] at hVal
          | none =>
              simp only [evalSStmtsNoCall, evalSStmtNoCall, Bind.bind, Except.bind] at hEv
              cases h1 : evalSExprNoCall props uc cp s sats with
              | error _ => rw [h1] at hEv; cases hEv
              | ok satV =>
                  rw [h1] at hEv; dsimp only at hEv
                  cases h2 : evalSExprNoCall props uc cp s sb with
                  | error _ => rw [h2] at hEv; cases hEv
                  | ok scrV =>
                      rw [h2] at hEv; dsimp only at hEv
                      cases h3 : valueAsNum? satV <;> cases h4 : valueAsBytesNum? scrV <;>
                        simp only [h3, h4, reduceCtorEq] at hEv
                      cases h5 : buildRawOutputChecked _ _ with
                      | error _ => rw [h5] at hEv; cases hEv
                      | ok outB =>
                          rw [h5] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
                          exact ⟨outB, hEv.1.symm⟩
      | varDecl _ _ | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | ifOutput _ _ _ _
      | forLoop _ _ _ _ _ | deserializeState _ | callMethod _ _ | exprStmt _ | returnStmt _ =>
          simp only [isValidIfOutputArm, Bool.and_eq_true, Bool.not_eq_true'] at hVal
          simp [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts, hVal.1.1, hVal.1.2] at hOut
  | st :: st2 :: rest, s, v?, s2, hVal, hOut, hEv => by
      simp only [isValidIfOutputArm, Bool.and_eq_true, Bool.not_eq_true'] at hVal
      have hOutRest : hasAnyOutputSStmts (st2 :: rest) = true := by
        simp only [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts, hVal.1.1, hVal.1.2,
          Bool.false_or] at hOut ⊢
        exact hOut
      simp only [evalSStmtsNoCall, Bind.bind, Except.bind] at hEv
      cases h1 : evalSStmtNoCall props uc cp s st with
      | error _ => rw [h1] at hEv; cases hEv
      | ok p1 =>
          rcases p1 with ⟨_, s1⟩
          rw [h1] at hEv
          exact evalSStmtsNoCall_ifOutput_bytes props uc cp (st2 :: rest) s1 v? s2 hVal.2 hOutRest hEv

mutual
/-- Pass-3 statement typechecker for single-level helper bodies (non-returning statements). -/
def typecheckSStmtNoCall (Γp Γprop Γl : TyCtx) : SStmt → Option TyCtx
  | .varDecl nm init =>
      if (lookupTy Γl nm).isNone then
        match typecheckSExprNoCall Γp Γprop Γl init with
        | some τ => some ((nm, τ) :: Γl)
        | none => none
      else none
  | .assign nm val =>
      match typecheckSExprNoCall Γp Γprop Γl val, lookupTy Γl nm with
      | some τv, some τl => if τv == τl then some Γl else none
      | _, _ => none
  | .updateProp nm val =>
      match typecheckSExprNoCall Γp Γprop Γl val, lookupTy Γprop nm with
      | some τv, some τp => if τv == τp then some Γl else none
      | _, _ => none
  | .assert cond =>
      match typecheckSExprNoCall Γp Γprop Γl cond with
      | some .bool => some Γl
      | _ => none
  | .ifStmt cond thn els =>
      match typecheckSExprNoCall Γp Γprop Γl cond,
            typecheckSStmtsNoCall Γp Γprop Γl thn,
            typecheckSStmtsNoCall Γp Γprop Γl els with
      | some .bool, some _, some _ => some Γl
      | _, _, _ => none
  | .ifOutput cond thn els bn =>
      if (lookupTy Γl bn).isNone && isValidIfOutputArm thn && isValidIfOutputArm els then
        match typecheckSExprNoCall Γp Γprop Γl cond,
              typecheckSStmtsNoCall Γp Γprop Γl thn,
              typecheckSStmtsNoCall Γp Γprop Γl els with
        | some .bool, some _, some _ => some ((bn, .bytes) :: Γl)
        | _, _, _ => none
      else none
  | .forLoop iv _ _ _ body =>
      if (lookupTy Γp iv).isNone && (lookupTy Γl iv).isNone then
        match typecheckSStmtsNoCall ((iv, .bigint) :: Γp) Γprop Γl body with
        | some _ => some Γl
        | none => none
      else none
  | .deserializeState pre =>
      match typecheckSExprNoCall Γp Γprop Γl pre with
      | some .bytes => some Γl
      | _ => none
  | .addOutput sats svs bindName =>
      match typecheckSExprNoCall Γp Γprop Γl sats, svs.mapM (typecheckSExprNoCall Γp Γprop Γl) with
      | some .bigint, some _ =>
          match bindName with
          | none => some Γl
          | some nm => if (lookupTy Γl nm).isNone then some ((nm, .bytes) :: Γl) else none
      | _, _ => none
  | .addRawOutput sats sb bindName =>
      match typecheckSExprNoCall Γp Γprop Γl sats, typecheckSExprNoCall Γp Γprop Γl sb with
      | some .bigint, some .bytes =>
          match bindName with
          | none => some Γl
          | some nm => if (lookupTy Γl nm).isNone then some ((nm, .bytes) :: Γl) else none
      | _, _ => none
  | .addDataOutput sats sb bindName =>
      match typecheckSExprNoCall Γp Γprop Γl sats, typecheckSExprNoCall Γp Γprop Γl sb with
      | some .bigint, some .bytes =>
          match bindName with
          | none => some Γl
          | some nm => if (lookupTy Γl nm).isNone then some ((nm, .bytes) :: Γl) else none
      | _, _ => none
  | .callMethod _ _ => none
  | .exprStmt e =>
      match typecheckSExprNoCall Γp Γprop Γl e with
      | some _ => some Γl
      | none => none
  | .returnStmt _ => none

/-- Pass-3 statement-sequence typechecker for single-level void helper bodies. -/
def typecheckSStmtsNoCall (Γp Γprop Γl : TyCtx) : List SStmt → Option TyCtx
  | [] => some Γl
  | [st] => typecheckSStmtNoCall Γp Γprop Γl st
  | st :: st2 :: rest =>
      match typecheckSStmtNoCall Γp Γprop Γl st with
      | some Γl' => typecheckSStmtsNoCall Γp Γprop Γl' (st2 :: rest)
      | none => none
end

/-- Pass-3 statement-sequence typechecker for single-level value-returning private helpers;
infers the helper's exact `BaseType` return type from its terminal `.returnStmt`. -/
def typecheckSStmtsReturnNoCall (Γp Γprop Γl : TyCtx) : List SStmt → Option BaseType
  | [] => none
  | [.returnStmt e] => typecheckSExprNoCall Γp Γprop Γl e
  | [_] => none
  | st :: st2 :: rest =>
      match typecheckSStmtNoCall Γp Γprop Γl st with
      | some Γl' => typecheckSStmtsReturnNoCall Γp Γprop Γl' (st2 :: rest)
      | none => none

private theorem typecheckSStmtNoCall_preservesOuter :
    ∀ (Γp Γprop Γl : TyCtx) (st : SStmt) (Γl' : TyCtx),
      typecheckSStmtNoCall Γp Γprop Γl st = some Γl' →
      PreservesOuter Γl Γl'
  | Γp, Γprop, Γl, .varDecl nm init, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases hNone : lookupTy Γl nm with
      | some _ => simp [hNone] at h
      | none =>
          simp only [hNone, Option.isNone_none, ↓reduceIte] at h
          cases hE : typecheckSExprNoCall Γp Γprop Γl init with
          | none => simp [hE] at h
          | some τ =>
              simp only [hE, Option.some.injEq] at h; subst h
              intro x τx hx
              have hne : nm ≠ x := by intro heq; subst heq; rw [hNone] at hx; cases hx
              rw [lookupTy_cons_ne Γl nm x τ hne]; exact hx
  | Γp, Γprop, Γl, .assign nm val, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases h1 : typecheckSExprNoCall Γp Γprop Γl val <;> simp [h1] at h
      cases h2 : lookupTy Γl nm <;> simp [h2] at h
      obtain ⟨_, rfl⟩ := h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .updateProp nm val, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases h1 : typecheckSExprNoCall Γp Γprop Γl val <;> simp [h1] at h
      cases h2 : lookupTy Γprop nm <;> simp [h2] at h
      obtain ⟨_, rfl⟩ := h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .assert cond, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases h1 : typecheckSExprNoCall Γp Γprop Γl cond with
      | none => simp [h1] at h
      | some τ => cases τ <;> simp [h1] at h; subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .ifStmt cond thn els, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases h1 : typecheckSExprNoCall Γp Γprop Γl cond with
      | none => simp [h1] at h
      | some τ =>
          cases τ <;> simp [h1] at h
          cases h2 : typecheckSStmtsNoCall Γp Γprop Γl thn <;> simp [h2] at h
          cases h3 : typecheckSStmtsNoCall Γp Γprop Γl els <;> simp [h3] at h
          subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .ifOutput cond thn els bn, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      split at h
      · rename_i hCond
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hCond
        cases h1 : typecheckSExprNoCall Γp Γprop Γl cond with
        | none => simp [h1] at h
        | some τ =>
            cases τ <;> simp [h1] at h
            cases h2 : typecheckSStmtsNoCall Γp Γprop Γl thn <;> simp [h2] at h
            cases h3 : typecheckSStmtsNoCall Γp Γprop Γl els <;> simp [h3] at h
            subst h
            intro x τx hx
            have hne : bn ≠ x := by intro heq; subst heq; rw [hCond.1.1] at hx; cases hx
            rw [lookupTy_cons_ne Γl bn x .bytes hne]; exact hx
      · cases h
  | Γp, Γprop, Γl, .forLoop iv _ _ _ body, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      split at h
      · cases h1 : typecheckSStmtsNoCall ((iv, .bigint) :: Γp) Γprop Γl body <;> simp [h1] at h
        subst h; intro x τx hx; exact hx
      · cases h
  | Γp, Γprop, Γl, .deserializeState pre, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases h1 : typecheckSExprNoCall Γp Γprop Γl pre with
      | none => simp [h1] at h
      | some τ => cases τ <;> simp [h1] at h; subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .addOutput sats svs bn, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases h1 : typecheckSExprNoCall Γp Γprop Γl sats with
      | none => simp [h1] at h
      | some τ =>
          cases τ <;> simp [h1] at h
          cases h2 : svs.mapM (typecheckSExprNoCall Γp Γprop Γl) <;> simp [h2] at h
          cases bn with
          | none => simp at h; subst h; intro x τx hx; exact hx
          | some nm =>
              cases hNone : lookupTy Γl nm with
              | some _ => simp [hNone] at h
              | none =>
                  simp [hNone] at h; subst h
                  intro x τx hx
                  have hne : nm ≠ x := by intro heq; subst heq; rw [hNone] at hx; cases hx
                  rw [lookupTy_cons_ne Γl nm x .bytes hne]; exact hx
  | Γp, Γprop, Γl, .addRawOutput sats sb bn, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases h1 : typecheckSExprNoCall Γp Γprop Γl sats with
      | none => simp [h1] at h
      | some τ1 =>
          cases τ1 <;> simp [h1] at h
          cases h2 : typecheckSExprNoCall Γp Γprop Γl sb with
          | none => simp [h2] at h
          | some τ2 =>
              cases τ2 <;> simp [h2] at h
              cases bn with
              | none => simp at h; subst h; intro x τx hx; exact hx
              | some nm =>
                  cases hNone : lookupTy Γl nm with
                  | some _ => simp [hNone] at h
                  | none =>
                      simp [hNone] at h; subst h
                      intro x τx hx
                      have hne : nm ≠ x := by intro heq; subst heq; rw [hNone] at hx; cases hx
                      rw [lookupTy_cons_ne Γl nm x .bytes hne]; exact hx
  | Γp, Γprop, Γl, .addDataOutput sats sb bn, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases h1 : typecheckSExprNoCall Γp Γprop Γl sats with
      | none => simp [h1] at h
      | some τ1 =>
          cases τ1 <;> simp [h1] at h
          cases h2 : typecheckSExprNoCall Γp Γprop Γl sb with
          | none => simp [h2] at h
          | some τ2 =>
              cases τ2 <;> simp [h2] at h
              cases bn with
              | none => simp at h; subst h; intro x τx hx; exact hx
              | some nm =>
                  cases hNone : lookupTy Γl nm with
                  | some _ => simp [hNone] at h
                  | none =>
                      simp [hNone] at h; subst h
                      intro x τx hx
                      have hne : nm ≠ x := by intro heq; subst heq; rw [hNone] at hx; cases hx
                      rw [lookupTy_cons_ne Γl nm x .bytes hne]; exact hx
  | _, _, _, .callMethod _ _, _, h => by simp [typecheckSStmtNoCall] at h
  | Γp, Γprop, Γl, .exprStmt e, Γl', h => by
      simp only [typecheckSStmtNoCall] at h
      cases h1 : typecheckSExprNoCall Γp Γprop Γl e <;> simp [h1] at h
      subst h; intro x τx hx; exact hx
  | _, _, _, .returnStmt _, _, h => by simp [typecheckSStmtNoCall] at h

private theorem typecheckSStmtsNoCall_preservesOuter :
    ∀ (Γp Γprop Γl : TyCtx) (ss : List SStmt) (Γl' : TyCtx),
      typecheckSStmtsNoCall Γp Γprop Γl ss = some Γl' →
      PreservesOuter Γl Γl'
  | _, _, Γl, [], Γl', h => by simp [typecheckSStmtsNoCall] at h; subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, [st], Γl', h => typecheckSStmtNoCall_preservesOuter Γp Γprop Γl st Γl' h
  | Γp, Γprop, Γl, st :: st2 :: rest, Γl', h => by
      simp only [typecheckSStmtsNoCall] at h
      cases h1 : typecheckSStmtNoCall Γp Γprop Γl st with
      | none => simp [h1] at h
      | some Γmid =>
          rw [h1] at h
          have hp1 := typecheckSStmtNoCall_preservesOuter Γp Γprop Γl st Γmid h1
          have hp2 := typecheckSStmtsNoCall_preservesOuter Γp Γprop Γmid (st2 :: rest) Γl' h
          intro x τx hx; exact hp2 x τx (hp1 x τx hx)

mutual
/-- Soundness of `typecheckSStmtNoCall` against `evalSStmtNoCall`. -/
theorem typecheckSStmtNoCall_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (Γp Γprop Γl Γl' : TyCtx)
    (hCons : propsTyConsistent props Γprop = true)
    (s : SASTState) (st : SStmt) (ret : Option Value) (s' : SASTState)
    (hSt : STypedState Γp Γprop Γl s)
    (hTy : typecheckSStmtNoCall Γp Γprop Γl st = some Γl')
    (hEval : evalSStmtNoCall props uc cp s st = .ok (ret, s')) :
    STypedState Γp Γprop Γl' s' := by
  match st with
  | .varDecl nm init =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hNone : lookupTy Γl nm with
      | some _ => simp [hNone] at hTy
      | none =>
          simp only [hNone, Option.isNone_none, ↓reduceIte] at hTy
          cases hE : typecheckSExprNoCall Γp Γprop Γl init with
          | none => simp [hE] at hTy
          | some τ =>
              simp only [hE, Option.some.injEq] at hTy; subst hTy
              simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
              cases hEv : evalSExprNoCall props uc cp s init with
              | error _ => rw [hEv] at hEval; cases hEval
              | ok v =>
                  rw [hEv] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                  obtain ⟨_, rfl⟩ := hEval
                  exact sTypedState_setLocal_new hSt (typecheckSExprNoCall_sound props uc cp hSt init τ v hE hEv)
  | .assign nm val =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hE : typecheckSExprNoCall Γp Γprop Γl val with
      | none => simp [hE] at hTy
      | some τv =>
          cases hL : lookupTy Γl nm with
          | none => simp [hE, hL] at hTy
          | some τl =>
              simp only [hE, hL] at hTy
              by_cases hEq : τv = τl
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
                cases hEv : evalSExprNoCall props uc cp s val with
                | error _ => rw [hEv] at hEval; cases hEval
                | ok v =>
                    rw [hEv] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                    obtain ⟨_, rfl⟩ := hEval
                    exact sTypedState_setLocal_same hSt hL (typecheckSExprNoCall_sound props uc cp hSt val τv v hE hEv)
              · have hbeq : (τv == τl) = false := beq_false_of_ne hEq; simp [hbeq] at hTy
  | .updateProp nm val =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hE : typecheckSExprNoCall Γp Γprop Γl val with
      | none => simp [hE] at hTy
      | some τv =>
          cases hP : lookupTy Γprop nm with
          | none => simp [hE, hP] at hTy
          | some τp =>
              simp only [hE, hP] at hTy
              by_cases hEq : τv = τp
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
                cases hEv : evalSExprNoCall props uc cp s val with
                | error _ => rw [hEv] at hEval; cases hEval
                | ok v =>
                    rw [hEv] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                    obtain ⟨_, rfl⟩ := hEval
                    exact sTypedState_setProp_same hSt hP (typecheckSExprNoCall_sound props uc cp hSt val τv v hE hEv)
              · have hbeq : (τv == τp) = false := beq_false_of_ne hEq; simp [hbeq] at hTy
  | .assert cond =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hE : typecheckSExprNoCall Γp Γprop Γl cond with
      | none => simp [hE] at hTy
      | some τ =>
          cases τ <;> simp [hE] at hTy; subst hTy
          simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
          cases hEv : evalSExprNoCall props uc cp s cond with
          | error _ => rw [hEv] at hEval; cases hEval
          | ok cv =>
              rw [hEv] at hEval
              cases cv with
              | vBool b =>
                  cases b with
                  | false => cases hEval
                  | true => simp only [Except.ok.injEq, Prod.mk.injEq] at hEval; obtain ⟨_, rfl⟩ := hEval; exact hSt
              | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
  | .ifStmt cond thn els =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hC : typecheckSExprNoCall Γp Γprop Γl cond with
      | none => simp [hC] at hTy
      | some τ =>
          cases τ <;> simp [hC] at hTy
          cases hT : typecheckSStmtsNoCall Γp Γprop Γl thn with
          | none => simp [hT] at hTy
          | some Γt =>
              cases hEl : typecheckSStmtsNoCall Γp Γprop Γl els with
              | none => simp [hT, hEl] at hTy
              | some Γe =>
                  simp only [hT, hEl, Option.some.injEq] at hTy; subst hTy
                  simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
                  cases hEvC : evalSExprNoCall props uc cp s cond with
                  | error _ => rw [hEvC] at hEval; cases hEval
                  | ok cv =>
                      rw [hEvC] at hEval
                      cases cv with
                      | vBool b =>
                          cases b with
                          | true =>
                              cases hEvB : evalSStmtsNoCall props uc cp s thn with
                              | error _ => rw [hEvB] at hEval; cases hEval
                              | ok pB =>
                                  rcases pB with ⟨rB, s2⟩
                                  rw [hEvB] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                                  obtain ⟨_, rfl⟩ := hEval
                                  have hSt2 := typecheckSStmtsNoCall_sound props uc cp Γp Γprop Γl Γt hCons s thn rB s2 hSt hT hEvB
                                  have hPres := typecheckSStmtsNoCall_preservesOuter Γp Γprop Γl thn Γt hT
                                  exact ⟨hSt2.paramsOk, hSt2.propsOk,
                                    envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hSt2 hPres),
                                    localsClosed_restoreScope_s hSt.localsClosed⟩
                          | false =>
                              cases hEvB : evalSStmtsNoCall props uc cp s els with
                              | error _ => rw [hEvB] at hEval; cases hEval
                              | ok pB =>
                                  rcases pB with ⟨rB, s2⟩
                                  rw [hEvB] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                                  obtain ⟨_, rfl⟩ := hEval
                                  have hSt2 := typecheckSStmtsNoCall_sound props uc cp Γp Γprop Γl Γe hCons s els rB s2 hSt hEl hEvB
                                  have hPres := typecheckSStmtsNoCall_preservesOuter Γp Γprop Γl els Γe hEl
                                  exact ⟨hSt2.paramsOk, hSt2.propsOk,
                                    envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hSt2 hPres),
                                    localsClosed_restoreScope_s hSt.localsClosed⟩
                      | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
  | .ifOutput cond thn els bn =>
      simp only [typecheckSStmtNoCall] at hTy
      split at hTy
      · rename_i hGuard
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hGuard
        obtain ⟨⟨_, hValT⟩, hValE⟩ := hGuard
        cases hC : typecheckSExprNoCall Γp Γprop Γl cond with
        | none => simp [hC] at hTy
        | some τ =>
            cases τ <;> simp [hC] at hTy
            cases hT : typecheckSStmtsNoCall Γp Γprop Γl thn with
            | none => simp [hT] at hTy
            | some Γt =>
                cases hEl : typecheckSStmtsNoCall Γp Γprop Γl els with
                | none => simp [hT, hEl] at hTy
                | some Γe =>
                    simp only [hT, hEl, Option.some.injEq] at hTy; subst hTy
                    simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
                    cases hEvC : evalSExprNoCall props uc cp s cond with
                    | error _ => rw [hEvC] at hEval; cases hEval
                    | ok cv =>
                        rw [hEvC] at hEval
                        cases cv with
                        | vBool b =>
                            cases b with
                            | true =>
                                cases hEvB : evalSStmtsNoCall props uc cp s thn with
                                | error _ => rw [hEvB] at hEval; cases hEval
                                | ok pB =>
                                    rcases pB with ⟨rB, s2⟩
                                    rw [hEvB] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                                    obtain ⟨_, rfl⟩ := hEval
                                    have hSt2 := typecheckSStmtsNoCall_sound props uc cp Γp Γprop Γl Γt hCons s thn rB s2 hSt hT hEvB
                                    have hPres := typecheckSStmtsNoCall_preservesOuter Γp Γprop Γl thn Γt hT
                                    have hRest : STypedState Γp Γprop Γl (SASTState.restoreScope s2 s) :=
                                      ⟨hSt2.paramsOk, hSt2.propsOk,
                                       envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hSt2 hPres),
                                       localsClosed_restoreScope_s hSt.localsClosed⟩
                                    have hOutTy : ValueHasType
                                        (if hasAnyOutputSStmts thn then rB.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty)
                                        .bytes := by
                                      cases hHas : hasAnyOutputSStmts thn with
                                      | false => simp [ValueHasType]
                                      | true =>
                                          obtain ⟨bs, rfl⟩ := evalSStmtsNoCall_ifOutput_bytes props uc cp thn s rB s2 hValT hHas hEvB
                                          simp [ValueHasType]
                                    exact sTypedState_setLocal_new hRest hOutTy
                            | false =>
                                cases hEvB : evalSStmtsNoCall props uc cp s els with
                                | error _ => rw [hEvB] at hEval; cases hEval
                                | ok pB =>
                                    rcases pB with ⟨rB, s2⟩
                                    rw [hEvB] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                                    obtain ⟨_, rfl⟩ := hEval
                                    have hSt2 := typecheckSStmtsNoCall_sound props uc cp Γp Γprop Γl Γe hCons s els rB s2 hSt hEl hEvB
                                    have hPres := typecheckSStmtsNoCall_preservesOuter Γp Γprop Γl els Γe hEl
                                    have hRest : STypedState Γp Γprop Γl (SASTState.restoreScope s2 s) :=
                                      ⟨hSt2.paramsOk, hSt2.propsOk,
                                       envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hSt2 hPres),
                                       localsClosed_restoreScope_s hSt.localsClosed⟩
                                    have hOutTy : ValueHasType
                                        (if hasAnyOutputSStmts els then rB.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty)
                                        .bytes := by
                                      cases hHas : hasAnyOutputSStmts els with
                                      | false => simp [ValueHasType]
                                      | true =>
                                          obtain ⟨bs, rfl⟩ := evalSStmtsNoCall_ifOutput_bytes props uc cp els s rB s2 hValE hHas hEvB
                                          simp [ValueHasType]
                                    exact sTypedState_setLocal_new hRest hOutTy
                        | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
      · cases hTy
  | .forLoop iv start count step body =>
      simp only [typecheckSStmtNoCall] at hTy
      split at hTy
      · rename_i hFresh
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hFresh
        cases hB : typecheckSStmtsNoCall ((iv, .bigint) :: Γp) Γprop Γl body with
        | none => simp [hB] at hTy
        | some Γb =>
            simp only [hB, Option.some.injEq] at hTy; subst hTy
            simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
            cases hLoop : runSForLoopNoCall props uc cp iv body count s start step with
            | error _ => rw [hLoop] at hEval; cases hEval
            | ok s1 =>
                rw [hLoop] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                obtain ⟨_, rfl⟩ := hEval
                exact runSForLoopNoCall_sound props uc cp Γp Γprop Γl Γb hCons iv body hFresh.1 hB count s start step s1 hSt hLoop
      · cases hTy
  | .deserializeState pre =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hE : typecheckSExprNoCall Γp Γprop Γl pre with
      | none => simp [hE] at hTy
      | some τ =>
          cases τ <;> simp [hE] at hTy; subst hTy
          simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
          cases hEv : evalSExprNoCall props uc cp s pre with
          | error _ => rw [hEv] at hEval; cases hEval
          | ok pv =>
              rw [hEv] at hEval; dsimp only at hEval
              cases hpb : pv.asBytes? with
              | none => rw [hpb] at hEval; cases hEval
              | some bs =>
                  rw [hpb] at hEval; dsimp only at hEval
                  cases hDec : deserializeStateChecked props uc cp bs with
                  | error _ => rw [hDec] at hEval; cases hEval
                  | ok decoded =>
                      rw [hDec] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                      obtain ⟨_, rfl⟩ := hEval
                      exact foldl_setProp_preserves_sTypedState decoded s hSt
                        (deserializeStateChecked_typed props Γprop uc cp bs decoded hCons hDec)
  | .addOutput sats svs bindName =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hS : typecheckSExprNoCall Γp Γprop Γl sats with
      | none => simp [hS] at hTy
      | some τ =>
          cases τ <;> simp [hS] at hTy
          cases hV : svs.mapM (typecheckSExprNoCall Γp Γprop Γl) <;> simp [hV] at hTy
          simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
          cases h1 : evalSExprNoCall props uc cp s sats with
          | error _ => rw [h1] at hEval; cases hEval
          | ok satV =>
              rw [h1] at hEval; dsimp only at hEval
              cases h2 : evalSExprsNoCall props uc cp s svs with
              | error _ => rw [h2] at hEval; cases hEval
              | ok svVals =>
                  rw [h2] at hEval; dsimp only at hEval
                  cases h3 : valueAsNum? satV with
                  | none => rw [h3] at hEval; cases hEval
                  | some satI =>
                      rw [h3] at hEval; dsimp only at hEval
                      cases h4 : serializeAddOutputValsChecked svVals _ ByteArray.empty with
                      | error _ => rw [h4] at hEval; cases hEval
                      | ok stB =>
                          rw [h4] at hEval; dsimp only at hEval
                          cases h5 : computeStateOutputChecked cp stB satI (props.any (fun p => !p.readonly)) with
                          | error _ => rw [h5] at hEval; cases hEval
                          | ok outB =>
                              rw [h5] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                              obtain ⟨_, rfl⟩ := hEval
                              cases bindName with
                              | none => simp at hTy; subst hTy; exact sTypedState_addOutput hSt
                              | some nm =>
                                  cases hNone : lookupTy Γl nm with
                                  | some _ => simp [hNone] at hTy
                                  | none =>
                                      simp [hNone] at hTy; subst hTy
                                      exact sTypedState_setLocal_new (sTypedState_addOutput hSt) (by trivial)
  | .addRawOutput sats sb bindName =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hS : typecheckSExprNoCall Γp Γprop Γl sats with
      | none => simp [hS] at hTy
      | some τ1 =>
          cases τ1 <;> simp [hS] at hTy
          cases hB : typecheckSExprNoCall Γp Γprop Γl sb with
          | none => simp [hB] at hTy
          | some τ2 =>
              cases τ2 <;> simp [hB] at hTy
              simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
              cases h1 : evalSExprNoCall props uc cp s sats with
              | error _ => rw [h1] at hEval; cases hEval
              | ok satV =>
                  rw [h1] at hEval; dsimp only at hEval
                  cases h2 : evalSExprNoCall props uc cp s sb with
                  | error _ => rw [h2] at hEval; cases hEval
                  | ok scrV =>
                      rw [h2] at hEval; dsimp only at hEval
                      cases h3 : valueAsNum? satV <;> cases h4 : valueAsBytesNum? scrV <;>
                        simp only [h3, h4, reduceCtorEq] at hEval
                      cases h5 : buildRawOutputChecked _ _ with
                      | error _ => rw [h5] at hEval; cases hEval
                      | ok outB =>
                          rw [h5] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                          obtain ⟨_, rfl⟩ := hEval
                          cases bindName with
                          | none => simp at hTy; subst hTy; exact sTypedState_addOutput hSt
                          | some nm =>
                              cases hNone : lookupTy Γl nm with
                              | some _ => simp [hNone] at hTy
                              | none =>
                                  simp [hNone] at hTy; subst hTy
                                  exact sTypedState_setLocal_new (sTypedState_addOutput hSt) (by trivial)
  | .addDataOutput sats sb bindName =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hS : typecheckSExprNoCall Γp Γprop Γl sats with
      | none => simp [hS] at hTy
      | some τ1 =>
          cases τ1 <;> simp [hS] at hTy
          cases hB : typecheckSExprNoCall Γp Γprop Γl sb with
          | none => simp [hB] at hTy
          | some τ2 =>
              cases τ2 <;> simp [hB] at hTy
              simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
              cases h1 : evalSExprNoCall props uc cp s sats with
              | error _ => rw [h1] at hEval; cases hEval
              | ok satV =>
                  rw [h1] at hEval; dsimp only at hEval
                  cases h2 : evalSExprNoCall props uc cp s sb with
                  | error _ => rw [h2] at hEval; cases hEval
                  | ok scrV =>
                      rw [h2] at hEval; dsimp only at hEval
                      cases h3 : valueAsNum? satV <;> cases h4 : valueAsBytesNum? scrV <;>
                        simp only [h3, h4, reduceCtorEq] at hEval
                      cases h5 : buildRawOutputChecked _ _ with
                      | error _ => rw [h5] at hEval; cases hEval
                      | ok outB =>
                          rw [h5] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                          obtain ⟨_, rfl⟩ := hEval
                          cases bindName with
                          | none => simp at hTy; subst hTy; exact sTypedState_addOutput hSt
                          | some nm =>
                              cases hNone : lookupTy Γl nm with
                              | some _ => simp [hNone] at hTy
                              | none =>
                                  simp [hNone] at hTy; subst hTy
                                  exact sTypedState_setLocal_new (sTypedState_addOutput hSt) (by trivial)
  | .callMethod _ _ => simp [typecheckSStmtNoCall] at hTy
  | .exprStmt e =>
      simp only [typecheckSStmtNoCall] at hTy
      cases hE : typecheckSExprNoCall Γp Γprop Γl e <;> simp [hE] at hTy; subst hTy
      simp only [evalSStmtNoCall, Bind.bind, Except.bind] at hEval
      cases hEv : evalSExprNoCall props uc cp s e with
      | error _ => rw [hEv] at hEval; cases hEval
      | ok _ => rw [hEv] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval; obtain ⟨_, rfl⟩ := hEval; exact hSt
  | .returnStmt _ => simp [typecheckSStmtNoCall] at hTy
termination_by (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

theorem typecheckSStmtsNoCall_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (Γp Γprop Γl Γl' : TyCtx)
    (hCons : propsTyConsistent props Γprop = true)
    (s : SASTState) (ss : List SStmt) (ret : Option Value) (s' : SASTState)
    (hSt : STypedState Γp Γprop Γl s)
    (hTy : typecheckSStmtsNoCall Γp Γprop Γl ss = some Γl')
    (hEval : evalSStmtsNoCall props uc cp s ss = .ok (ret, s')) :
    STypedState Γp Γprop Γl' s' := by
  match ss with
  | [] =>
      simp [typecheckSStmtsNoCall] at hTy; subst hTy
      simp [evalSStmtsNoCall] at hEval; obtain ⟨_, rfl⟩ := hEval; exact hSt
  | [st] =>
      simp only [typecheckSStmtsNoCall] at hTy
      simp only [evalSStmtsNoCall] at hEval
      exact typecheckSStmtNoCall_sound props uc cp Γp Γprop Γl Γl' hCons s st ret s' hSt hTy hEval
  | st :: st2 :: rest =>
      simp only [typecheckSStmtsNoCall] at hTy
      cases h1 : typecheckSStmtNoCall Γp Γprop Γl st with
      | none => simp [h1] at hTy
      | some Γmid =>
          rw [h1] at hTy
          simp only [evalSStmtsNoCall, Bind.bind, Except.bind] at hEval
          cases hEv1 : evalSStmtNoCall props uc cp s st with
          | error _ => rw [hEv1] at hEval; cases hEval
          | ok p1 =>
              rcases p1 with ⟨r1, s1⟩
              rw [hEv1] at hEval
              have hSt1 := typecheckSStmtNoCall_sound props uc cp Γp Γprop Γl Γmid hCons s st r1 s1 hSt h1 hEv1
              exact typecheckSStmtsNoCall_sound props uc cp Γp Γprop Γmid Γl' hCons s1 (st2 :: rest) ret s' hSt1 hTy hEval
termination_by (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

theorem runSForLoopNoCall_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (Γp Γprop Γl Γb : TyCtx)
    (hCons : propsTyConsistent props Γprop = true)
    (iv : String) (body : List SStmt)
    (hIvFresh : lookupTy Γp iv = none)
    (hBody : typecheckSStmtsNoCall ((iv, .bigint) :: Γp) Γprop Γl body = some Γb)
    (k : Nat) (s : SASTState) (cur step : Int) (sOut : SASTState)
    (hSt : STypedState Γp Γprop Γl s)
    (hLoop : runSForLoopNoCall props uc cp iv body k s cur step = .ok sOut) :
    STypedState Γp Γprop Γl sOut := by
  cases k with
  | zero =>
      simp [runSForLoopNoCall] at hLoop; subst hLoop; exact hSt
  | succ k' =>
      simp only [runSForLoopNoCall, Bind.bind, Except.bind] at hLoop
      let withIter : SASTState := { s with params := (iv, .vBigint cur) :: s.params }
      have hStIter : STypedState ((iv, .bigint) :: Γp) Γprop Γl withIter :=
        ⟨envTyped_cons hSt.paramsOk (by trivial), hSt.propsOk, hSt.localsOk, hSt.localsClosed⟩
      cases hEvB : evalSStmtsNoCall props uc cp withIter body with
      | error _ => rw [hEvB] at hLoop; cases hLoop
      | ok pB =>
          rcases pB with ⟨rB, sNext⟩
          rw [hEvB] at hLoop
          have hStNext := typecheckSStmtsNoCall_sound props uc cp ((iv, .bigint) :: Γp) Γprop Γl Γb hCons
            withIter body rB sNext hStIter hBody hEvB
          have hPres := typecheckSStmtsNoCall_preservesOuter ((iv, .bigint) :: Γp) Γprop Γl body Γb hBody
          let sRestored := SASTState.restoreScope sNext withIter
          let stripped : SASTState := { sRestored with params := sRestored.params.filter (·.fst != iv) }
          have hStStripped : STypedState Γp Γprop Γl stripped :=
            ⟨envTyped_filter_ne (envTyped_drop_cons hStNext.paramsOk hIvFresh) hIvFresh,
             hStNext.propsOk,
             envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hStNext hPres),
             localsClosed_restoreScope_s hSt.localsClosed⟩
          exact runSForLoopNoCall_sound props uc cp Γp Γprop Γl Γb hCons iv body hIvFresh hBody
            k' stripped (cur + step) step sOut hStStripped hLoop
termination_by (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))
end

/-- Soundness of `typecheckSStmtsReturnNoCall` against `evalSStmtsNoCall`. -/
theorem typecheckSStmtsReturnNoCall_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (Γp Γprop : TyCtx)
    (hCons : propsTyConsistent props Γprop = true) :
    ∀ (Γl : TyCtx) (ss : List SStmt) (τr : BaseType) (s : SASTState) (ret : Option Value) (s' : SASTState),
      STypedState Γp Γprop Γl s →
      typecheckSStmtsReturnNoCall Γp Γprop Γl ss = some τr →
      evalSStmtsNoCall props uc cp s ss = .ok (ret, s') →
      EnvTyped Γprop s'.props ∧ (∃ v, ret = some v ∧ ValueHasType v τr)
  | _, [], _, _, _, _, _, hTy, _ => by simp [typecheckSStmtsReturnNoCall] at hTy
  | Γl, [st], τr, s, ret, s', hSt, hTy, hEv => by
      cases st with
      | returnStmt e =>
          simp only [typecheckSStmtsReturnNoCall] at hTy
          simp only [evalSStmtsNoCall, evalSStmtNoCall, Bind.bind, Except.bind] at hEv
          cases h1 : evalSExprNoCall props uc cp s e with
          | error _ => rw [h1] at hEv; cases hEv
          | ok v =>
              rw [h1] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
              obtain ⟨rfl, rfl⟩ := hEv
              exact ⟨hSt.propsOk, v, rfl, typecheckSExprNoCall_sound props uc cp hSt e τr v hTy h1⟩
      | varDecl _ _ | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | ifOutput _ _ _ _
      | forLoop _ _ _ _ _ | deserializeState _ | addOutput _ _ _ | addRawOutput _ _ _
      | addDataOutput _ _ _ | callMethod _ _ | exprStmt _ =>
          simp [typecheckSStmtsReturnNoCall] at hTy
  | Γl, st :: st2 :: rest, τr, s, ret, s', hSt, hTy, hEv => by
      simp only [typecheckSStmtsReturnNoCall] at hTy
      cases h1 : typecheckSStmtNoCall Γp Γprop Γl st with
      | none => simp [h1] at hTy
      | some Γmid =>
          rw [h1] at hTy
          simp only [evalSStmtsNoCall, Bind.bind, Except.bind] at hEv
          cases hEv1 : evalSStmtNoCall props uc cp s st with
          | error _ => rw [hEv1] at hEv; cases hEv
          | ok p1 =>
              rcases p1 with ⟨r1, s1⟩
              rw [hEv1] at hEv
              have hSt1 := typecheckSStmtNoCall_sound props uc cp Γp Γprop Γl Γmid hCons s st r1 s1 hSt h1 hEv1
              exact typecheckSStmtsReturnNoCall_sound props uc cp Γp Γprop hCons Γmid (st2 :: rest) τr s1 ret s' hSt1 hTy hEv

/-! ## 5. Full Stateful AST Typechecker (with 1-Level Private Helpers) & Soundness -/

/-- Check that a private helper call's evaluated argument types match the callee's declared parameters. -/
def checkArgTypesMatch (argTys : List BaseType) (params : List ANFParam) : Bool :=
  argTys == params.map (fun p => anfTypeToBaseType p.type)

/-- Pass-3 stateful expression typechecker (covering all `SExpr` constructs including
read-only 1-level private `.methodCall` helpers). -/
def typecheckSExpr (props : List ANFProperty) (methods : List SMethodAST)
    (Γp Γprop Γl : TyCtx) : SExpr → Option BaseType
  | .intLit _   => some .bigint
  | .boolLit _  => some .bool
  | .bytesLit _ => some .bytes
  | .var nm =>
      match lookupTy Γl nm with
      | some τ => some τ
      | none   => lookupTy Γp nm
  | .prop nm => lookupTy Γprop nm
  | .binOp op l r rt =>
      match typecheckSExpr props methods Γp Γprop Γl l,
            typecheckSExpr props methods Γp Γprop Γl r with
      | some tl, some tr => typecheckBinOp op tl tr rt
      | _, _ => none
  | .unaryOp op o _ =>
      match typecheckSExpr props methods Γp Γprop Γl o with
      | some to => typecheckUnaryOp op to
      | none => none
  | .call fn args =>
      match args.mapM (typecheckSExpr props methods Γp Γprop Γl) with
      | some argTys => typecheckStatefulBuiltinCall fn argTys
      | none => none
  | .methodCall method args =>
      match args.mapM (typecheckSExpr props methods Γp Γprop Γl), lookupSMethod methods method with
      | some argTys, some m =>
          if !m.isPublic && checkArgTypesMatch argTys m.params then
            typecheckSStmtsReturnNoCall (paramsToTyCtx m.params) (helperPropTyCtx props Γp) [] m.body
          else none
      | _, _ => none
  | .ternary c t e =>
      match typecheckSExpr props methods Γp Γprop Γl c,
            typecheckSExpr props methods Γp Γprop Γl t,
            typecheckSExpr props methods Γp Γprop Γl e with
      | some .bool, some tt, some te => if tt == te then some tt else none
      | _, _, _ => none
  | .arrayLit _ => none
  | .checkPreimage pre _ =>
      match typecheckSExpr props methods Γp Γprop Γl pre with
      | some .bytes => some .bool
      | _ => none
  | .getStateScript => some .bytes
  | .currentBlockHeight useProp =>
      if useProp then
        match lookupTy Γprop "txPreimage" with
        | some .bytes => some .bigint
        | _ => none
      else
        match lookupTy Γl "txPreimage" <|> lookupTy Γp "txPreimage" with
        | some .bytes => some .bigint
        | _ => none

private theorem evalMethodCallSAST_prep_calleeProps
    (props : List ANFProperty) {Γp : TyCtx} {s : SASTState}
    (hParamsOk : EnvTyped Γp s.params)
    (hPropsOk : EnvTyped (statefulPropsToTyCtx props) s.props) :
    EnvTyped (helperPropTyCtx props Γp)
      (if !(props.any (·.name == "txPreimage")) then
        match s.lookupParam "txPreimage" with
        | some preV => ("txPreimage", preV) :: s.props
        | none => s.props
      else s.props) := by
  unfold helperPropTyCtx
  cases hAny : props.any (·.name == "txPreimage") with
  | true =>
      simp only [Bool.not_true, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
      exact hPropsOk
  | false =>
      simp only [Bool.not_false, Bool.true_and, ↓reduceIte]
      cases hLkPre : lookupTy Γp "txPreimage" with
      | none =>
          simp only [reduceCtorEq, beq_iff_eq, ↓reduceIte]
          cases hP : s.lookupParam "txPreimage" with
          | none => exact hPropsOk
          | some preV =>
              intro x τx hx
              have hNone : lookupTy (statefulPropsToTyCtx props) "txPreimage" = none :=
                lookupTy_statefulProps_none_of_not_any props "txPreimage" hAny
              have hNe : "txPreimage" ≠ x := by intro hEq; subst hEq; rw [hNone] at hx; cases hx
              obtain ⟨v', hv', hvt⟩ := hPropsOk x τx hx
              refine ⟨v', ?_, hvt⟩
              rw [List.find?_cons]
              have hbeq : ("txPreimage" == x) = false := beq_false_of_ne hNe
              simp [hbeq, hv']
      | some τpre =>
          cases τpre with
          | bigint | bool =>
              simp only [Option.some.injEq, reduceCtorEq, beq_iff_eq, ↓reduceIte]
              cases hP : s.lookupParam "txPreimage" with
              | none => exact hPropsOk
              | some preV =>
                  intro x τx hx
                  have hNone : lookupTy (statefulPropsToTyCtx props) "txPreimage" = none :=
                    lookupTy_statefulProps_none_of_not_any props "txPreimage" hAny
                  have hNe : "txPreimage" ≠ x := by intro hEq; subst hEq; rw [hNone] at hx; cases hx
                  obtain ⟨v', hv', hvt⟩ := hPropsOk x τx hx
                  refine ⟨v', ?_, hvt⟩
                  rw [List.find?_cons]
                  have hbeq : ("txPreimage" == x) = false := beq_false_of_ne hNe
                  simp [hbeq, hv']
          | bytes =>
              simp only [beq_self_eq_true, ↓reduceIte]
              obtain ⟨preV, hPreV, hPreTy⟩ := hParamsOk "txPreimage" .bytes hLkPre
              have hP : s.lookupParam "txPreimage" = some preV := hPreV
              rw [hP]
              exact envTyped_cons hPropsOk hPreTy

private theorem evalMethodCallSAST_restore_props
    (props : List ANFProperty) {Γp : TyCtx} {s : SASTState} {outProps : List (String × Value)}
    (hOutOk : EnvTyped (helperPropTyCtx props Γp) outProps) :
    EnvTyped (statefulPropsToTyCtx props)
      (if (!(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome) then
        outProps.filter (·.fst != "txPreimage")
      else outProps) := by
  have hBase : EnvTyped (statefulPropsToTyCtx props) outProps := by
    unfold helperPropTyCtx at hOutOk
    split at hOutOk
    · rename_i hCond
      simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hCond
      exact envTyped_drop_cons hOutOk (lookupTy_statefulProps_none_of_not_any props "txPreimage" hCond.1)
    · exact hOutOk
  split
  · rename_i hAdded
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hAdded
    exact envTyped_filter_ne hBase (lookupTy_statefulProps_none_of_not_any props "txPreimage" hAdded.1)
  · exact hBase

private theorem evalSExprs_forall2_types
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST)
    {Γp Γl : TyCtx} {s : SASTState} :
    ∀ (es : List SExpr) (argTys : List BaseType) (vs : List Value),
      (∀ e ∈ es, ∀ (τ : BaseType) (v : Value),
        typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl e = some τ →
        evalSExpr props uc cp methods s e = .ok v →
        ValueHasType v τ) →
      es.mapM (typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl) = some argTys →
      evalSExprs props uc cp methods s es = .ok vs →
      AllPairwise ValueHasType vs argTys
  | [], argTys, vs, _, hTy, hEv => by
      simp only [List.mapM_nil, Pure.pure, Option.some.injEq] at hTy; subst hTy
      simp [evalSExprs] at hEv; subst hEv; exact .nil
  | e :: es, argTys, vs, hElem, hTy, hEv => by
      simp only [List.mapM_cons, Bind.bind] at hTy
      cases h1 : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl e with
      | none => rw [h1] at hTy; cases hTy
      | some τ =>
          rw [h1] at hTy
          cases h2 : es.mapM (typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl) with
          | none => rw [h2] at hTy; simp at hTy
          | some τs =>
              rw [h2] at hTy; simp only [Option.bind_some, Pure.pure, Option.some.injEq] at hTy; subst hTy
              simp only [evalSExprs, Bind.bind, Except.bind] at hEv
              cases he1 : evalSExpr props uc cp methods s e with
              | error _ => rw [he1] at hEv; cases hEv
              | ok v =>
                  rw [he1] at hEv
                  cases he2 : evalSExprs props uc cp methods s es with
                  | error _ => rw [he2] at hEv; cases hEv
                  | ok vs' =>
                      rw [he2] at hEv; simp only [Except.ok.injEq] at hEv; subst hEv
                      exact .cons (hElem e (.head _) τ v h1 he1)
                        (evalSExprs_forall2_types props uc cp methods es τs vs'
                          (fun e' he' => hElem e' (.tail _ he')) h2 he2)

private theorem forall2_valueHasType_params :
    ∀ {vs : List Value} {ps : List ANFParam},
      AllPairwise ValueHasType vs (ps.map (fun p => anfTypeToBaseType p.type)) →
      AllPairwise (fun v p => ValueHasType v (anfTypeToBaseType p.type)) vs ps
  | [], [], _ => .nil
  | _ :: _, _ :: _, .cons h1 h2 => .cons h1 (forall2_valueHasType_params h2)

/-- Soundness of `typecheckSExpr` against `evalSExpr` (including 1-level private `.methodCall`). -/
theorem typecheckSExpr_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST)
    {Γp Γl : TyCtx} {s : SASTState}
    (hCons : propsTyConsistent props (statefulPropsToTyCtx props) = true)
    (hState : STypedState Γp (statefulPropsToTyCtx props) Γl s) :
    ∀ (e : SExpr) (τ : BaseType) (v : Value),
      typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl e = some τ →
      evalSExpr props uc cp methods s e = .ok v →
      ValueHasType v τ
  | .intLit _, τ, v, hTy, hEval => by
      simp [typecheckSExpr] at hTy; subst hTy
      simp [evalSExpr] at hEval; subst hEval; trivial
  | .boolLit _, τ, v, hTy, hEval => by
      simp [typecheckSExpr] at hTy; subst hTy
      simp [evalSExpr] at hEval; subst hEval; trivial
  | .bytesLit _, τ, v, hTy, hEval => by
      simp [typecheckSExpr] at hTy; subst hTy
      simp [evalSExpr] at hEval; subst hEval; trivial
  | .var nm, τ, v, hTy, hEval => by
      simp only [typecheckSExpr] at hTy
      simp only [evalSExpr] at hEval
      cases hl : lookupTy Γl nm with
      | some τl =>
          rw [hl] at hTy; injection hTy with hτ; subst hτ
          obtain ⟨vl, hvl, hvlt⟩ := hState.localsOk nm τl hl
          have hloc : s.lookupLocal nm = some vl := hvl
          rw [hloc] at hEval; injection hEval with hv; subst hv; exact hvlt
      | none =>
          rw [hl] at hTy
          obtain ⟨vp, hvp, hvpt⟩ := hState.paramsOk nm τ hTy
          have hloc : s.lookupLocal nm = none := hState.localsClosed nm hl
          rw [hloc] at hEval
          have hpar : s.lookupParam nm = some vp := hvp
          rw [hpar] at hEval; injection hEval with hv; subst hv; exact hvpt
  | .prop nm, τ, v, hTy, hEval => by
      simp only [typecheckSExpr] at hTy
      simp only [evalSExpr] at hEval
      obtain ⟨vp, hvp, hvpt⟩ := hState.propsOk nm τ hTy
      have hpr : s.lookupProp nm = some vp := hvp
      rw [hpr] at hEval; injection hEval with hv; subst hv; exact hvpt
  | .binOp op l r rt, τ, v, hTy, hEval => by
      simp only [typecheckSExpr] at hTy
      cases htl : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl l with
      | none => simp [htl] at hTy
      | some tl =>
          cases htr : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl r with
          | none => simp [htl, htr] at hTy
          | some tr =>
              simp only [htl, htr] at hTy
              rw [evalSExpr] at hEval; simp only [Bind.bind, Except.bind] at hEval
              cases hel : evalSExpr props uc cp methods s l with
              | error _ => rw [hel] at hEval; cases hEval
              | ok lv =>
                  rw [hel] at hEval
                  cases her : evalSExpr props uc cp methods s r with
                  | error _ => rw [her] at hEval; cases hEval
                  | ok rv =>
                      rw [her] at hEval
                      exact typecheckBinOp_sound hTy
                        (typecheckSExpr_sound props uc cp methods hCons hState l tl lv htl hel)
                        (typecheckSExpr_sound props uc cp methods hCons hState r tr rv htr her)
                        hEval
  | .unaryOp op o rt, τ, v, hTy, hEval => by
      simp only [typecheckSExpr] at hTy
      cases hto : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl o with
      | none => simp [hto] at hTy
      | some to =>
          simp only [hto] at hTy
          rw [evalSExpr] at hEval; simp only [Bind.bind, Except.bind] at hEval
          cases heo : evalSExpr props uc cp methods s o with
          | error _ => rw [heo] at hEval; cases hEval
          | ok ov =>
              rw [heo] at hEval
              exact typecheckUnaryOp_sound_stateful hTy
                (typecheckSExpr_sound props uc cp methods hCons hState o to ov hto heo) hEval
  | .call fn args, τ, v, hTy, hEval => by
      simp only [typecheckSExpr] at hTy
      cases hArgs : args.mapM (typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl) with
      | none => simp [hArgs] at hTy
      | some argTys =>
          simp only [hArgs] at hTy
          rw [evalSExpr] at hEval; simp only [Bind.bind, Except.bind] at hEval
          cases hEvs : evalSExprs props uc cp methods s args with
          | error _ => rw [hEvs] at hEval; cases hEval
          | ok vs =>
              rw [hEvs] at hEval; dsimp only at hEval
              have hForall := evalSExprs_forall2_types props uc cp methods args argTys vs
                (fun e' he' τ' v' ht he =>
                  have _ : sizeOf e' < sizeOf (SExpr.call fn args) := by
                    have h1 := sizeOf_lt_of_mem_sexpr he'; simp_wf; omega
                  typecheckSExpr_sound props uc cp methods hCons hState e' τ' v' ht he)
                hArgs hEvs
              cases hCall : callBuiltinStateful? cp fn vs s.txCtx (props.any (fun p => !p.readonly)) with
              | error _ => rw [hCall] at hEval; cases hEval
              | ok optV =>
                  rw [hCall] at hEval; dsimp only at hEval
                  cases optV with
                  | none => cases hEval
                  | some w =>
                      injection hEval with hw; subst hw
                      exact typecheckStatefulBuiltinCall_sound hTy hForall hCall
  | .methodCall method args, τ, v, hTy, hEval => by
      simp only [typecheckSExpr] at hTy
      cases hArgs : args.mapM (typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl) with
      | none => simp [hArgs] at hTy
      | some argTys =>
          cases hLkM : lookupSMethod methods method with
          | none => simp [hArgs, hLkM] at hTy
          | some m =>
              simp only [hArgs, hLkM] at hTy
              split at hTy
              · rename_i hGuard
                simp only [Bool.and_eq_true, checkArgTypesMatch, beq_iff_eq] at hGuard
                rw [evalSExpr] at hEval; simp only [Bind.bind, Except.bind] at hEval
                cases hEvs : evalSExprs props uc cp methods s args with
                | error _ => rw [hEvs] at hEval; cases hEval
                | ok vs =>
                    rw [hEvs] at hEval; dsimp only at hEval
                    cases hMC : evalMethodCallSAST props uc cp methods s method vs with
                    | error _ => rw [hMC] at hEval; cases hEval
                    | ok mv =>
                        rcases mv with ⟨vRet, sRet⟩
                        rw [hMC] at hEval
                        simp only [Except.ok.injEq] at hEval; subst hEval
                        have hForall := evalSExprs_forall2_types props uc cp methods args argTys vs
                          (fun e' he' τ' v' ht he =>
                            have _ : sizeOf e' < sizeOf (SExpr.methodCall method args) := by
                              have h1 := sizeOf_lt_of_mem_sexpr he'; simp_wf; omega
                            typecheckSExpr_sound props uc cp methods hCons hState e' τ' v' ht he)
                          hArgs hEvs
                        rw [hGuard.2] at hForall
                        have hCalleeParams : EnvTyped (paramsToTyCtx m.params) ((m.params.map (·.name)).zip vs) :=
                          envTyped_zip_params m.params vs (forall2_valueHasType_params hForall)
                        have hCalleeProps := evalMethodCallSAST_prep_calleeProps props hState.paramsOk hState.propsOk
                        unfold evalMethodCallSAST at hMC
                        simp only [hLkM] at hMC
                        split at hMC
                        · cases hMC
                        · dsimp only [Bind.bind, Except.bind] at hMC
                          split at hMC
                          · cases hMC
                          · rename_i pOut hBodyEv
                            rcases pOut with ⟨v?, calleeOut⟩
                            have hCalleeSt : STypedState (paramsToTyCtx m.params) (helperPropTyCtx props Γp) []
                                { params := (m.params.map (·.name)).zip vs
                                  props := if !(props.any (·.name == "txPreimage")) then
                                      match s.lookupParam "txPreimage" with
                                      | some preV => ("txPreimage", preV) :: s.props
                                      | none => s.props
                                    else s.props
                                  locals := [], outputs := s.outputs, txCtx := s.txCtx } :=
                              ⟨hCalleeParams, hCalleeProps, fun _ _ h => by simp [lookupTy] at h, fun _ _ => rfl⟩
                            have ⟨_, ⟨w, hwEq, hwTy⟩⟩ := typecheckSStmtsReturnNoCall_sound props uc cp
                              (paramsToTyCtx m.params) (helperPropTyCtx props Γp)
                              (propsTyConsistent_helperPropTyCtx props Γp hCons)
                              [] m.body τ _ v? calleeOut hCalleeSt hTy hBodyEv
                            subst hwEq
                            simp only [Except.ok.injEq, Prod.mk.injEq] at hMC
                            obtain ⟨rfl, _⟩ := hMC
                            exact hwTy
              · cases hTy
  | .ternary c t e, τ, v, hTy, hEval => by
      simp only [typecheckSExpr] at hTy
      cases htc : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl c with
      | none => simp [htc] at hTy
      | some tc =>
          cases tc with
          | bigint => simp [htc] at hTy
          | bytes => simp [htc] at hTy
          | bool =>
              cases htt : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl t with
              | none => simp [htc, htt] at hTy
              | some tt =>
                  cases hte : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl e with
                  | none => simp [htc, htt, hte] at hTy
                  | some te =>
                      simp only [htc, htt, hte] at hTy
                      by_cases hEq : tt = te
                      · subst hEq
                        simp only [beq_self_eq_true, ↓reduceIte] at hTy
                        injection hTy with hτ; subst hτ
                        rw [evalSExpr] at hEval; simp only [Bind.bind, Except.bind] at hEval
                        cases hec : evalSExpr props uc cp methods s c with
                        | error _ => rw [hec] at hEval; cases hEval
                        | ok cv =>
                            rw [hec] at hEval
                            have hcv := typecheckSExpr_sound props uc cp methods hCons hState c .bool cv htc hec
                            cases cv with
                            | vBool b =>
                                cases b with
                                | true => exact typecheckSExpr_sound props uc cp methods hCons hState t tt v htt hEval
                                | false => exact typecheckSExpr_sound props uc cp methods hCons hState e tt v hte hEval
                            | vBigint _ | vBytes _ | vThis | vOpaque _ => simp [ValueHasType] at hcv
                      · have hbeq : (tt == te) = false := beq_false_of_ne hEq
                        simp [hbeq] at hTy
  | .arrayLit _, _, _, hTy, _ => by simp [typecheckSExpr] at hTy
  | .checkPreimage pre _, τ, v, hTy, hEval => by
      simp only [typecheckSExpr] at hTy
      cases htp : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl pre with
      | none => simp [htp] at hTy
      | some tp =>
          cases tp <;> simp [htp] at hTy
          subst hTy
          rw [evalSExpr] at hEval; simp only [Bind.bind, Except.bind] at hEval
          cases hep : evalSExpr props uc cp methods s pre with
          | error _ => rw [hep] at hEval; cases hEval
          | ok pv =>
              rw [hep] at hEval; dsimp only at hEval
              cases hpb : pv.asBytes? with
              | none => rw [hpb] at hEval; cases hEval
              | some bs =>
                  rw [hpb] at hEval; dsimp only at hEval
                  split at hEval
                  · injection hEval with hv; subst hv; trivial
                  · split at hEval
                    · cases hAuth : authCodePartChecked props bs cp with
                      | error _ => rw [hAuth] at hEval; cases hEval
                      | ok _ => rw [hAuth] at hEval; injection hEval with hv; subst hv; trivial
                    · injection hEval with hv; subst hv; trivial
  | .getStateScript, τ, v, hTy, hEval => by
      simp [typecheckSExpr] at hTy; subst hTy
      rw [evalSExpr] at hEval; simp only [Bind.bind, Except.bind] at hEval
      cases hSer : serializeStatePropsChecked props s.toPropsOnlyAnf with
      | error _ => rw [hSer] at hEval; cases hEval
      | ok bs => rw [hSer] at hEval; injection hEval with hv; subst hv; trivial
  | .currentBlockHeight useProp, τ, v, hTy, hEval => by
      unfold typecheckSExpr at hTy
      have hτ : τ = .bigint := by
        split at hTy <;> split at hTy <;> try cases hTy
        · rfl
        · rfl
      subst hτ
      have hStep : ∀ (preV : Value),
          ((do
            let lt ← match ← callBuiltinStateful? cp "extractLocktime" [preV] with
              | some v => Except.ok v
              | none => Except.error (EvalError.unsupported "call extractLocktime")
            let okV ← evalBinOp "<" lt (.vBigint 500000000) none
            match okV with
            | .vBool true => Except.ok lt
            | .vBool false => Except.error EvalError.assertFailed
            | _ => Except.error (EvalError.typeError "assert expects boolean")) = Except.ok v) →
          ValueHasType v .bigint := by
        intro preV hSub
        simp only [Bind.bind, Except.bind] at hSub
        cases hExt : callBuiltinStateful? cp "extractLocktime" [preV] with
        | error _ => rw [hExt] at hSub; cases hSub
        | ok optLt =>
            rw [hExt] at hSub; dsimp only at hSub
            cases optLt with
            | none => cases hSub
            | some lt =>
                dsimp only at hSub
                have hExt' : evalExtractor? "extractLocktime" [preV] = .ok (some lt) := by
                  have hSw : ("extractLocktime".startsWith "extract") = true := by decide +kernel
                  unfold callBuiltinStateful? at hExt
                  simpa [hSw] using hExt
                have hLtTy : ValueHasType lt .bigint :=
                  evalExtractor_sound (fn := "extractLocktime") (argTys := [.bytes]) (tout := .bigint) rfl hExt'
                cases hCmp : evalBinOp "<" lt (.vBigint 500000000) none with
                | error _ => rw [hCmp] at hSub; cases hSub
                | ok okV =>
                    rw [hCmp] at hSub; dsimp only at hSub
                    cases okV with
                    | vBool b =>
                        cases b with
                        | false => cases hSub
                        | true => injection hSub with hv; subst hv; exact hLtTy
                    | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hSub
      rw [evalSExpr] at hEval
      cases useProp with
      | true =>
          simp only [↓reduceIte, Bind.bind, Except.bind] at hEval
          cases hP : s.lookupProp "txPreimage" with
          | none => rw [hP] at hEval; cases hEval
          | some preV => rw [hP] at hEval; exact hStep preV hEval
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Bind.bind, Except.bind] at hEval
          cases hL : s.lookupLocal "txPreimage" with
          | some preV => rw [hL] at hEval; exact hStep preV hEval
          | none =>
              rw [hL] at hEval
              cases hP : s.lookupParam "txPreimage" with
              | none => rw [hP] at hEval; cases hEval
              | some preV => rw [hP] at hEval; exact hStep preV hEval
termination_by e _ _ _ _ => sizeOf e

private theorem evalSStmts_ifOutput_bytes
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST) :
    ∀ (arm : List SStmt) (s : SASTState) (v? : Option Value) (s2 : SASTState),
      isValidIfOutputArm arm = true →
      hasAnyOutputSStmts arm = true →
      evalSStmts props uc cp methods s arm = .ok (v?, s2) →
      ∃ bs, v? = some (.vBytes bs)
  | [], _, _, _, _, hOut, _ => by simp [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts] at hOut
  | [st], s, v?, s2, hVal, hOut, hEv => by
      cases st with
      | addOutput sats svs bn =>
          cases bn with
          | some _ => simp [isValidIfOutputArm, hasStateOutputSStmt] at hVal
          | none =>
              simp only [evalSStmts, evalSStmt, Bind.bind, Except.bind] at hEv
              cases h1 : evalSExpr props uc cp methods s sats with
              | error _ => rw [h1] at hEv; cases hEv
              | ok satV =>
                  rw [h1] at hEv; dsimp only at hEv
                  cases h2 : evalSExprs props uc cp methods s svs with
                  | error _ => rw [h2] at hEv; cases hEv
                  | ok svVals =>
                      rw [h2] at hEv; dsimp only at hEv
                      cases h3 : valueAsNum? satV with
                      | none => rw [h3] at hEv; cases hEv
                      | some satI =>
                          rw [h3] at hEv; dsimp only at hEv
                          cases h4 : serializeAddOutputValsChecked svVals _ ByteArray.empty with
                          | error _ => rw [h4] at hEv; cases hEv
                          | ok stB =>
                              rw [h4] at hEv; dsimp only at hEv
                              cases h5 : computeStateOutputChecked cp stB satI (props.any (fun p => !p.readonly)) with
                              | error _ => rw [h5] at hEv; cases hEv
                              | ok outB =>
                                  rw [h5] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
                                  exact ⟨outB, hEv.1.symm⟩
      | addRawOutput sats sb bn =>
          cases bn with
          | some _ => simp [isValidIfOutputArm, hasStateOutputSStmt] at hVal
          | none =>
              simp only [evalSStmts, evalSStmt, Bind.bind, Except.bind] at hEv
              cases h1 : evalSExpr props uc cp methods s sats with
              | error _ => rw [h1] at hEv; cases hEv
              | ok satV =>
                  rw [h1] at hEv; dsimp only at hEv
                  cases h2 : evalSExpr props uc cp methods s sb with
                  | error _ => rw [h2] at hEv; cases hEv
                  | ok scrV =>
                      rw [h2] at hEv; dsimp only at hEv
                      cases h3 : valueAsNum? satV <;> cases h4 : valueAsBytesNum? scrV <;>
                        simp only [h3, h4, reduceCtorEq] at hEv
                      cases h5 : buildRawOutputChecked _ _ with
                      | error _ => rw [h5] at hEv; cases hEv
                      | ok outB =>
                          rw [h5] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
                          exact ⟨outB, hEv.1.symm⟩
      | addDataOutput sats sb bn =>
          cases bn with
          | some _ => simp [isValidIfOutputArm, hasDataOutputSStmt] at hVal
          | none =>
              simp only [evalSStmts, evalSStmt, Bind.bind, Except.bind] at hEv
              cases h1 : evalSExpr props uc cp methods s sats with
              | error _ => rw [h1] at hEv; cases hEv
              | ok satV =>
                  rw [h1] at hEv; dsimp only at hEv
                  cases h2 : evalSExpr props uc cp methods s sb with
                  | error _ => rw [h2] at hEv; cases hEv
                  | ok scrV =>
                      rw [h2] at hEv; dsimp only at hEv
                      cases h3 : valueAsNum? satV <;> cases h4 : valueAsBytesNum? scrV <;>
                        simp only [h3, h4, reduceCtorEq] at hEv
                      cases h5 : buildRawOutputChecked _ _ with
                      | error _ => rw [h5] at hEv; cases hEv
                      | ok outB =>
                          rw [h5] at hEv; simp only [Except.ok.injEq, Prod.mk.injEq] at hEv
                          exact ⟨outB, hEv.1.symm⟩
      | varDecl _ _ | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | ifOutput _ _ _ _
      | forLoop _ _ _ _ _ | deserializeState _ | callMethod _ _ | exprStmt _ | returnStmt _ =>
          simp only [isValidIfOutputArm, Bool.and_eq_true, Bool.not_eq_true'] at hVal
          simp [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts, hVal.1.1, hVal.1.2] at hOut
  | st :: st2 :: rest, s, v?, s2, hVal, hOut, hEv => by
      simp only [isValidIfOutputArm, Bool.and_eq_true, Bool.not_eq_true'] at hVal
      have hOutRest : hasAnyOutputSStmts (st2 :: rest) = true := by
        simp only [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts, hVal.1.1, hVal.1.2,
          Bool.false_or] at hOut ⊢
        exact hOut
      simp only [evalSStmts, Bind.bind, Except.bind] at hEv
      cases h1 : evalSStmt props uc cp methods s st with
      | error _ => rw [h1] at hEv; cases hEv
      | ok p1 =>
          rcases p1 with ⟨_, s1⟩
          rw [h1] at hEv
          exact evalSStmts_ifOutput_bytes props uc cp methods (st2 :: rest) s1 v? s2 hVal.2 hOutRest hEv

mutual
/-- Pass-3 stateful statement typechecker for public methods (supporting 1-level private `.callMethod`). -/
def typecheckSStmtStrict (props : List ANFProperty) (methods : List SMethodAST)
    (Γp Γprop Γl : TyCtx) : SStmt → Option TyCtx
  | .varDecl nm init =>
      if (lookupTy Γl nm).isNone then
        match typecheckSExpr props methods Γp Γprop Γl init with
        | some τ => some ((nm, τ) :: Γl)
        | none => none
      else none
  | .assign nm val =>
      match typecheckSExpr props methods Γp Γprop Γl val, lookupTy Γl nm with
      | some τv, some τl => if τv == τl then some Γl else none
      | _, _ => none
  | .updateProp nm val =>
      match typecheckSExpr props methods Γp Γprop Γl val, lookupTy Γprop nm with
      | some τv, some τp => if τv == τp then some Γl else none
      | _, _ => none
  | .assert cond =>
      match typecheckSExpr props methods Γp Γprop Γl cond with
      | some .bool => some Γl
      | _ => none
  | .ifStmt cond thn els =>
      match typecheckSExpr props methods Γp Γprop Γl cond,
            typecheckSStmtsStrict props methods Γp Γprop Γl thn,
            typecheckSStmtsStrict props methods Γp Γprop Γl els with
      | some .bool, some _, some _ => some Γl
      | _, _, _ => none
  | .ifOutput cond thn els bn =>
      if (lookupTy Γl bn).isNone && isValidIfOutputArm thn && isValidIfOutputArm els then
        match typecheckSExpr props methods Γp Γprop Γl cond,
              typecheckSStmtsStrict props methods Γp Γprop Γl thn,
              typecheckSStmtsStrict props methods Γp Γprop Γl els with
        | some .bool, some _, some _ => some ((bn, .bytes) :: Γl)
        | _, _, _ => none
      else none
  | .forLoop iv _ _ _ body =>
      if (lookupTy Γp iv).isNone && (lookupTy Γl iv).isNone then
        match typecheckSStmtsStrict props methods ((iv, .bigint) :: Γp) Γprop Γl body with
        | some _ => some Γl
        | none => none
      else none
  | .deserializeState pre =>
      match typecheckSExpr props methods Γp Γprop Γl pre with
      | some .bytes => some Γl
      | _ => none
  | .addOutput sats svs bindName =>
      match typecheckSExpr props methods Γp Γprop Γl sats,
            svs.mapM (typecheckSExpr props methods Γp Γprop Γl) with
      | some .bigint, some _ =>
          match bindName with
          | none => some Γl
          | some nm => if (lookupTy Γl nm).isNone then some ((nm, .bytes) :: Γl) else none
      | _, _ => none
  | .addRawOutput sats sb bindName =>
      match typecheckSExpr props methods Γp Γprop Γl sats,
            typecheckSExpr props methods Γp Γprop Γl sb with
      | some .bigint, some .bytes =>
          match bindName with
          | none => some Γl
          | some nm => if (lookupTy Γl nm).isNone then some ((nm, .bytes) :: Γl) else none
      | _, _ => none
  | .addDataOutput sats sb bindName =>
      match typecheckSExpr props methods Γp Γprop Γl sats,
            typecheckSExpr props methods Γp Γprop Γl sb with
      | some .bigint, some .bytes =>
          match bindName with
          | none => some Γl
          | some nm => if (lookupTy Γl nm).isNone then some ((nm, .bytes) :: Γl) else none
      | _, _ => none
  | .callMethod method args =>
      match args.mapM (typecheckSExpr props methods Γp Γprop Γl), lookupSMethod methods method with
      | some argTys, some m =>
          if !m.isPublic && checkArgTypesMatch argTys m.params then
            match typecheckSStmtsNoCall (paramsToTyCtx m.params) (helperPropTyCtx props Γp) [] m.body with
            | some _ => some Γl
            | none => none
          else none
      | _, _ => none
  | .exprStmt e =>
      match typecheckSExpr props methods Γp Γprop Γl e with
      | some _ => some Γl
      | none => none
  | .returnStmt _ => none

/-- Pass-3 stateful statement-sequence typechecker. -/
def typecheckSStmtsStrict (props : List ANFProperty) (methods : List SMethodAST)
    (Γp Γprop Γl : TyCtx) : List SStmt → Option TyCtx
  | [] => some Γl
  | [st] => typecheckSStmtStrict props methods Γp Γprop Γl st
  | st :: st2 :: rest =>
      match typecheckSStmtStrict props methods Γp Γprop Γl st with
      | some Γl' => typecheckSStmtsStrict props methods Γp Γprop Γl' (st2 :: rest)
      | none => none
end

private theorem typecheckSStmtStrict_preservesOuter (props : List ANFProperty) (methods : List SMethodAST) :
    ∀ (Γp Γprop Γl : TyCtx) (st : SStmt) (Γl' : TyCtx),
      typecheckSStmtStrict props methods Γp Γprop Γl st = some Γl' →
      PreservesOuter Γl Γl'
  | Γp, Γprop, Γl, .varDecl nm init, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases hNone : lookupTy Γl nm with
      | some _ => simp [hNone] at h
      | none =>
          simp only [hNone, Option.isNone_none, ↓reduceIte] at h
          cases hE : typecheckSExpr props methods Γp Γprop Γl init with
          | none => simp [hE] at h
          | some τ =>
              simp only [hE, Option.some.injEq] at h; subst h
              intro x τx hx
              have hne : nm ≠ x := by intro heq; subst heq; rw [hNone] at hx; cases hx
              rw [lookupTy_cons_ne Γl nm x τ hne]; exact hx
  | Γp, Γprop, Γl, .assign nm val, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : typecheckSExpr props methods Γp Γprop Γl val <;> simp [h1] at h
      cases h2 : lookupTy Γl nm <;> simp [h2] at h
      obtain ⟨_, rfl⟩ := h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .updateProp nm val, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : typecheckSExpr props methods Γp Γprop Γl val <;> simp [h1] at h
      cases h2 : lookupTy Γprop nm <;> simp [h2] at h
      obtain ⟨_, rfl⟩ := h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .assert cond, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : typecheckSExpr props methods Γp Γprop Γl cond with
      | none => simp [h1] at h
      | some τ => cases τ <;> simp [h1] at h; subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .ifStmt cond thn els, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : typecheckSExpr props methods Γp Γprop Γl cond with
      | none => simp [h1] at h
      | some τ =>
          cases τ <;> simp [h1] at h
          cases h2 : typecheckSStmtsStrict props methods Γp Γprop Γl thn <;> simp [h2] at h
          cases h3 : typecheckSStmtsStrict props methods Γp Γprop Γl els <;> simp [h3] at h
          subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .ifOutput cond thn els bn, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      split at h
      · rename_i hCond
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hCond
        cases h1 : typecheckSExpr props methods Γp Γprop Γl cond with
        | none => simp [h1] at h
        | some τ =>
            cases τ <;> simp [h1] at h
            cases h2 : typecheckSStmtsStrict props methods Γp Γprop Γl thn <;> simp [h2] at h
            cases h3 : typecheckSStmtsStrict props methods Γp Γprop Γl els <;> simp [h3] at h
            subst h
            intro x τx hx
            have hne : bn ≠ x := by intro heq; subst heq; rw [hCond.1.1] at hx; cases hx
            rw [lookupTy_cons_ne Γl bn x .bytes hne]; exact hx
      · cases h
  | Γp, Γprop, Γl, .forLoop iv _ _ _ body, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      split at h
      · cases h1 : typecheckSStmtsStrict props methods ((iv, .bigint) :: Γp) Γprop Γl body <;> simp [h1] at h
        subst h; intro x τx hx; exact hx
      · cases h
  | Γp, Γprop, Γl, .deserializeState pre, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : typecheckSExpr props methods Γp Γprop Γl pre with
      | none => simp [h1] at h
      | some τ => cases τ <;> simp [h1] at h; subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, .addOutput sats svs bn, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : typecheckSExpr props methods Γp Γprop Γl sats with
      | none => simp [h1] at h
      | some τ =>
          cases τ <;> simp [h1] at h
          cases h2 : svs.mapM (typecheckSExpr props methods Γp Γprop Γl) <;> simp [h2] at h
          cases bn with
          | none => simp at h; subst h; intro x τx hx; exact hx
          | some nm =>
              cases hNone : lookupTy Γl nm with
              | some _ => simp [hNone] at h
              | none =>
                  simp [hNone] at h; subst h
                  intro x τx hx
                  have hne : nm ≠ x := by intro heq; subst heq; rw [hNone] at hx; cases hx
                  rw [lookupTy_cons_ne Γl nm x .bytes hne]; exact hx
  | Γp, Γprop, Γl, .addRawOutput sats sb bn, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : typecheckSExpr props methods Γp Γprop Γl sats with
      | none => simp [h1] at h
      | some τ1 =>
          cases τ1 <;> simp [h1] at h
          cases h2 : typecheckSExpr props methods Γp Γprop Γl sb with
          | none => simp [h2] at h
          | some τ2 =>
              cases τ2 <;> simp [h2] at h
              cases bn with
              | none => simp at h; subst h; intro x τx hx; exact hx
              | some nm =>
                  cases hNone : lookupTy Γl nm with
                  | some _ => simp [hNone] at h
                  | none =>
                      simp [hNone] at h; subst h
                      intro x τx hx
                      have hne : nm ≠ x := by intro heq; subst heq; rw [hNone] at hx; cases hx
                      rw [lookupTy_cons_ne Γl nm x .bytes hne]; exact hx
  | Γp, Γprop, Γl, .addDataOutput sats sb bn, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : typecheckSExpr props methods Γp Γprop Γl sats with
      | none => simp [h1] at h
      | some τ1 =>
          cases τ1 <;> simp [h1] at h
          cases h2 : typecheckSExpr props methods Γp Γprop Γl sb with
          | none => simp [h2] at h
          | some τ2 =>
              cases τ2 <;> simp [h2] at h
              cases bn with
              | none => simp at h; subst h; intro x τx hx; exact hx
              | some nm =>
                  cases hNone : lookupTy Γl nm with
                  | some _ => simp [hNone] at h
                  | none =>
                      simp [hNone] at h; subst h
                      intro x τx hx
                      have hne : nm ≠ x := by intro heq; subst heq; rw [hNone] at hx; cases hx
                      rw [lookupTy_cons_ne Γl nm x .bytes hne]; exact hx
  | Γp, Γprop, Γl, .callMethod method args, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : args.mapM (typecheckSExpr props methods Γp Γprop Γl) with
      | none => simp [h1] at h
      | some argTys =>
          cases h2 : lookupSMethod methods method with
          | none => simp [h1, h2] at h
          | some m =>
              simp only [h1, h2] at h
              split at h
              · cases h3 : typecheckSStmtsNoCall (paramsToTyCtx m.params) (helperPropTyCtx props Γp) [] m.body with
                | none => simp [h3] at h
                | some _ => simp [h3] at h; subst h; intro x τx hx; exact hx
              · cases h
  | Γp, Γprop, Γl, .exprStmt e, Γl', h => by
      simp only [typecheckSStmtStrict] at h
      cases h1 : typecheckSExpr props methods Γp Γprop Γl e <;> simp [h1] at h
      subst h; intro x τx hx; exact hx
  | _, _, _, .returnStmt _, _, h => by simp [typecheckSStmtStrict] at h

private theorem typecheckSStmtsStrict_preservesOuter (props : List ANFProperty) (methods : List SMethodAST) :
    ∀ (Γp Γprop Γl : TyCtx) (ss : List SStmt) (Γl' : TyCtx),
      typecheckSStmtsStrict props methods Γp Γprop Γl ss = some Γl' →
      PreservesOuter Γl Γl'
  | _, _, Γl, [], Γl', h => by simp [typecheckSStmtsStrict] at h; subst h; intro x τx hx; exact hx
  | Γp, Γprop, Γl, [st], Γl', h => typecheckSStmtStrict_preservesOuter props methods Γp Γprop Γl st Γl' h
  | Γp, Γprop, Γl, st :: st2 :: rest, Γl', h => by
      simp only [typecheckSStmtsStrict] at h
      cases h1 : typecheckSStmtStrict props methods Γp Γprop Γl st with
      | none => simp [h1] at h
      | some Γmid =>
          rw [h1] at h
          have hp1 := typecheckSStmtStrict_preservesOuter props methods Γp Γprop Γl st Γmid h1
          have hp2 := typecheckSStmtsStrict_preservesOuter props methods Γp Γprop Γmid (st2 :: rest) Γl' h
          intro x τx hx; exact hp2 x τx (hp1 x τx hx)

mutual
/-- Soundness of `typecheckSStmtStrict` against `evalSStmt`. -/
theorem typecheckSStmtStrict_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    (Γp Γl Γl' : TyCtx)
    (hCons : propsTyConsistent props (statefulPropsToTyCtx props) = true)
    (s : SASTState) (st : SStmt) (ret : Option Value) (s' : SASTState)
    (hSt : STypedState Γp (statefulPropsToTyCtx props) Γl s)
    (hTy : typecheckSStmtStrict props methods Γp (statefulPropsToTyCtx props) Γl st = some Γl')
    (hEval : evalSStmt props uc cp methods s st = .ok (ret, s')) :
    STypedState Γp (statefulPropsToTyCtx props) Γl' s' := by
  match st with
  | .varDecl nm init =>
      simp only [typecheckSStmtStrict] at hTy
      cases hNone : lookupTy Γl nm with
      | some _ => simp [hNone] at hTy
      | none =>
          simp only [hNone, Option.isNone_none, ↓reduceIte] at hTy
          cases hE : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl init with
          | none => simp [hE] at hTy
          | some τ =>
              simp only [hE, Option.some.injEq] at hTy; subst hTy
              simp only [evalSStmt, Bind.bind, Except.bind] at hEval
              cases hEv : evalSExpr props uc cp methods s init with
              | error _ => rw [hEv] at hEval; cases hEval
              | ok v =>
                  rw [hEv] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                  obtain ⟨_, rfl⟩ := hEval
                  exact sTypedState_setLocal_new hSt
                    (typecheckSExpr_sound props uc cp methods hCons hSt init τ v hE hEv)
  | .assign nm val =>
      simp only [typecheckSStmtStrict] at hTy
      cases hE : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl val with
      | none => simp [hE] at hTy
      | some τv =>
          cases hL : lookupTy Γl nm with
          | none => simp [hE, hL] at hTy
          | some τl =>
              simp only [hE, hL] at hTy
              by_cases hEq : τv = τl
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                simp only [evalSStmt, Bind.bind, Except.bind] at hEval
                cases hEv : evalSExpr props uc cp methods s val with
                | error _ => rw [hEv] at hEval; cases hEval
                | ok v =>
                    rw [hEv] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                    obtain ⟨_, rfl⟩ := hEval
                    exact sTypedState_setLocal_same hSt hL
                      (typecheckSExpr_sound props uc cp methods hCons hSt val τv v hE hEv)
              · have hbeq : (τv == τl) = false := beq_false_of_ne hEq; simp [hbeq] at hTy
  | .updateProp nm val =>
      simp only [typecheckSStmtStrict] at hTy
      cases hE : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl val with
      | none => simp [hE] at hTy
      | some τv =>
          cases hP : lookupTy (statefulPropsToTyCtx props) nm with
          | none => simp [hE, hP] at hTy
          | some τp =>
              simp only [hE, hP] at hTy
              by_cases hEq : τv = τp
              · subst hEq
                simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hTy; subst hTy
                simp only [evalSStmt, Bind.bind, Except.bind] at hEval
                cases hEv : evalSExpr props uc cp methods s val with
                | error _ => rw [hEv] at hEval; cases hEval
                | ok v =>
                    rw [hEv] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                    obtain ⟨_, rfl⟩ := hEval
                    exact sTypedState_setProp_same hSt hP
                      (typecheckSExpr_sound props uc cp methods hCons hSt val τv v hE hEv)
              · have hbeq : (τv == τp) = false := beq_false_of_ne hEq; simp [hbeq] at hTy
  | .assert cond =>
      simp only [typecheckSStmtStrict] at hTy
      cases hE : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl cond with
      | none => simp [hE] at hTy
      | some τ =>
          cases τ <;> simp [hE] at hTy; subst hTy
          simp only [evalSStmt, Bind.bind, Except.bind] at hEval
          cases hEv : evalSExpr props uc cp methods s cond with
          | error _ => rw [hEv] at hEval; cases hEval
          | ok cv =>
              rw [hEv] at hEval
              cases cv with
              | vBool b =>
                  cases b with
                  | false => cases hEval
                  | true => simp only [Except.ok.injEq, Prod.mk.injEq] at hEval; obtain ⟨_, rfl⟩ := hEval; exact hSt
              | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
  | .ifStmt cond thn els =>
      simp only [typecheckSStmtStrict] at hTy
      cases hC : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl cond with
      | none => simp [hC] at hTy
      | some τ =>
          cases τ <;> simp [hC] at hTy
          cases hT : typecheckSStmtsStrict props methods Γp (statefulPropsToTyCtx props) Γl thn with
          | none => simp [hT] at hTy
          | some Γt =>
              cases hEl : typecheckSStmtsStrict props methods Γp (statefulPropsToTyCtx props) Γl els with
              | none => simp [hT, hEl] at hTy
              | some Γe =>
                  simp only [hT, hEl, Option.some.injEq] at hTy; subst hTy
                  simp only [evalSStmt, Bind.bind, Except.bind] at hEval
                  cases hEvC : evalSExpr props uc cp methods s cond with
                  | error _ => rw [hEvC] at hEval; cases hEval
                  | ok cv =>
                      rw [hEvC] at hEval
                      cases cv with
                      | vBool b =>
                          cases b with
                          | true =>
                              cases hEvB : evalSStmts props uc cp methods s thn with
                              | error _ => rw [hEvB] at hEval; cases hEval
                              | ok pB =>
                                  rcases pB with ⟨rB, s2⟩
                                  rw [hEvB] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                                  obtain ⟨_, rfl⟩ := hEval
                                  have hSt2 := typecheckSStmtsStrict_sound props uc cp methods Γp Γl Γt hCons s thn rB s2 hSt hT hEvB
                                  have hPres := typecheckSStmtsStrict_preservesOuter props methods Γp (statefulPropsToTyCtx props) Γl thn Γt hT
                                  exact ⟨hSt2.paramsOk, hSt2.propsOk,
                                    envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hSt2 hPres),
                                    localsClosed_restoreScope_s hSt.localsClosed⟩
                          | false =>
                              cases hEvB : evalSStmts props uc cp methods s els with
                              | error _ => rw [hEvB] at hEval; cases hEval
                              | ok pB =>
                                  rcases pB with ⟨rB, s2⟩
                                  rw [hEvB] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                                  obtain ⟨_, rfl⟩ := hEval
                                  have hSt2 := typecheckSStmtsStrict_sound props uc cp methods Γp Γl Γe hCons s els rB s2 hSt hEl hEvB
                                  have hPres := typecheckSStmtsStrict_preservesOuter props methods Γp (statefulPropsToTyCtx props) Γl els Γe hEl
                                  exact ⟨hSt2.paramsOk, hSt2.propsOk,
                                    envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hSt2 hPres),
                                    localsClosed_restoreScope_s hSt.localsClosed⟩
                      | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
  | .ifOutput cond thn els bn =>
      simp only [typecheckSStmtStrict] at hTy
      split at hTy
      · rename_i hGuard
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hGuard
        obtain ⟨⟨_, hValT⟩, hValE⟩ := hGuard
        cases hC : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl cond with
        | none => simp [hC] at hTy
        | some τ =>
            cases τ <;> simp [hC] at hTy
            cases hT : typecheckSStmtsStrict props methods Γp (statefulPropsToTyCtx props) Γl thn with
            | none => simp [hT] at hTy
            | some Γt =>
                cases hEl : typecheckSStmtsStrict props methods Γp (statefulPropsToTyCtx props) Γl els with
                | none => simp [hT, hEl] at hTy
                | some Γe =>
                    simp only [hT, hEl, Option.some.injEq] at hTy; subst hTy
                    simp only [evalSStmt, Bind.bind, Except.bind] at hEval
                    cases hEvC : evalSExpr props uc cp methods s cond with
                    | error _ => rw [hEvC] at hEval; cases hEval
                    | ok cv =>
                        rw [hEvC] at hEval
                        cases cv with
                        | vBool b =>
                            cases b with
                            | true =>
                                cases hEvB : evalSStmts props uc cp methods s thn with
                                | error _ => rw [hEvB] at hEval; cases hEval
                                | ok pB =>
                                    rcases pB with ⟨rB, s2⟩
                                    rw [hEvB] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                                    obtain ⟨_, rfl⟩ := hEval
                                    have hSt2 := typecheckSStmtsStrict_sound props uc cp methods Γp Γl Γt hCons s thn rB s2 hSt hT hEvB
                                    have hPres := typecheckSStmtsStrict_preservesOuter props methods Γp (statefulPropsToTyCtx props) Γl thn Γt hT
                                    have hRest : STypedState Γp (statefulPropsToTyCtx props) Γl (SASTState.restoreScope s2 s) :=
                                      ⟨hSt2.paramsOk, hSt2.propsOk,
                                       envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hSt2 hPres),
                                       localsClosed_restoreScope_s hSt.localsClosed⟩
                                    have hOutTy : ValueHasType
                                        (if hasAnyOutputSStmts thn then rB.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty)
                                        .bytes := by
                                      cases hHas : hasAnyOutputSStmts thn with
                                      | false => simp [ValueHasType]
                                      | true =>
                                          obtain ⟨bs, rfl⟩ := evalSStmts_ifOutput_bytes props uc cp methods thn s rB s2 hValT hHas hEvB
                                          simp [ValueHasType]
                                    exact sTypedState_setLocal_new hRest hOutTy
                            | false =>
                                cases hEvB : evalSStmts props uc cp methods s els with
                                | error _ => rw [hEvB] at hEval; cases hEval
                                | ok pB =>
                                    rcases pB with ⟨rB, s2⟩
                                    rw [hEvB] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                                    obtain ⟨_, rfl⟩ := hEval
                                    have hSt2 := typecheckSStmtsStrict_sound props uc cp methods Γp Γl Γe hCons s els rB s2 hSt hEl hEvB
                                    have hPres := typecheckSStmtsStrict_preservesOuter props methods Γp (statefulPropsToTyCtx props) Γl els Γe hEl
                                    have hRest : STypedState Γp (statefulPropsToTyCtx props) Γl (SASTState.restoreScope s2 s) :=
                                      ⟨hSt2.paramsOk, hSt2.propsOk,
                                       envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hSt2 hPres),
                                       localsClosed_restoreScope_s hSt.localsClosed⟩
                                    have hOutTy : ValueHasType
                                        (if hasAnyOutputSStmts els then rB.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty)
                                        .bytes := by
                                      cases hHas : hasAnyOutputSStmts els with
                                      | false => simp [ValueHasType]
                                      | true =>
                                          obtain ⟨bs, rfl⟩ := evalSStmts_ifOutput_bytes props uc cp methods els s rB s2 hValE hHas hEvB
                                          simp [ValueHasType]
                                    exact sTypedState_setLocal_new hRest hOutTy
                        | vBigint _ | vBytes _ | vThis | vOpaque _ => cases hEval
      · cases hTy
  | .forLoop iv start count step body =>
      simp only [typecheckSStmtStrict] at hTy
      split at hTy
      · rename_i hFresh
        simp only [Bool.and_eq_true, Option.isNone_iff_eq_none] at hFresh
        cases hB : typecheckSStmtsStrict props methods ((iv, .bigint) :: Γp) (statefulPropsToTyCtx props) Γl body with
        | none => simp [hB] at hTy
        | some Γb =>
            simp only [hB, Option.some.injEq] at hTy; subst hTy
            simp only [evalSStmt, Bind.bind, Except.bind] at hEval
            cases hLoop : runSForLoop props uc cp methods iv body count s start step with
            | error _ => rw [hLoop] at hEval; cases hEval
            | ok s1 =>
                rw [hLoop] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                obtain ⟨_, rfl⟩ := hEval
                exact runSForLoop_sound props uc cp methods Γp Γl Γb hCons iv body hFresh.1 hB count s start step s1 hSt hLoop
      · cases hTy
  | .deserializeState pre =>
      simp only [typecheckSStmtStrict] at hTy
      cases hE : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl pre with
      | none => simp [hE] at hTy
      | some τ =>
          cases τ <;> simp [hE] at hTy; subst hTy
          simp only [evalSStmt, Bind.bind, Except.bind] at hEval
          cases hEv : evalSExpr props uc cp methods s pre with
          | error _ => rw [hEv] at hEval; cases hEval
          | ok pv =>
              rw [hEv] at hEval; dsimp only at hEval
              cases hpb : pv.asBytes? with
              | none => rw [hpb] at hEval; cases hEval
              | some bs =>
                  rw [hpb] at hEval; dsimp only at hEval
                  cases hDec : deserializeStateChecked props uc cp bs with
                  | error _ => rw [hDec] at hEval; cases hEval
                  | ok decoded =>
                      rw [hDec] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                      obtain ⟨_, rfl⟩ := hEval
                      exact foldl_setProp_preserves_sTypedState decoded s hSt
                        (deserializeStateChecked_typed props (statefulPropsToTyCtx props) uc cp bs decoded hCons hDec)
  | .addOutput sats svs bindName =>
      simp only [typecheckSStmtStrict] at hTy
      cases hS : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl sats with
      | none => simp [hS] at hTy
      | some τ =>
          cases τ <;> simp [hS] at hTy
          cases hV : svs.mapM (typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl) <;> simp [hV] at hTy
          simp only [evalSStmt, Bind.bind, Except.bind] at hEval
          cases h1 : evalSExpr props uc cp methods s sats with
          | error _ => rw [h1] at hEval; cases hEval
          | ok satV =>
              rw [h1] at hEval; dsimp only at hEval
              cases h2 : evalSExprs props uc cp methods s svs with
              | error _ => rw [h2] at hEval; cases hEval
              | ok svVals =>
                  rw [h2] at hEval; dsimp only at hEval
                  cases h3 : valueAsNum? satV with
                  | none => rw [h3] at hEval; cases hEval
                  | some satI =>
                      rw [h3] at hEval; dsimp only at hEval
                      cases h4 : serializeAddOutputValsChecked svVals _ ByteArray.empty with
                      | error _ => rw [h4] at hEval; cases hEval
                      | ok stB =>
                          rw [h4] at hEval; dsimp only at hEval
                          cases h5 : computeStateOutputChecked cp stB satI (props.any (fun p => !p.readonly)) with
                          | error _ => rw [h5] at hEval; cases hEval
                          | ok outB =>
                              rw [h5] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                              obtain ⟨_, rfl⟩ := hEval
                              cases bindName with
                              | none => simp at hTy; subst hTy; exact sTypedState_addOutput hSt
                              | some nm =>
                                  cases hNone : lookupTy Γl nm with
                                  | some _ => simp [hNone] at hTy
                                  | none =>
                                      simp [hNone] at hTy; subst hTy
                                      exact sTypedState_setLocal_new (sTypedState_addOutput hSt) (by trivial)
  | .addRawOutput sats sb bindName =>
      simp only [typecheckSStmtStrict] at hTy
      cases hS : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl sats with
      | none => simp [hS] at hTy
      | some τ1 =>
          cases τ1 <;> simp [hS] at hTy
          cases hB : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl sb with
          | none => simp [hB] at hTy
          | some τ2 =>
              cases τ2 <;> simp [hB] at hTy
              simp only [evalSStmt, Bind.bind, Except.bind] at hEval
              cases h1 : evalSExpr props uc cp methods s sats with
              | error _ => rw [h1] at hEval; cases hEval
              | ok satV =>
                  rw [h1] at hEval; dsimp only at hEval
                  cases h2 : evalSExpr props uc cp methods s sb with
                  | error _ => rw [h2] at hEval; cases hEval
                  | ok scrV =>
                      rw [h2] at hEval; dsimp only at hEval
                      cases h3 : valueAsNum? satV <;> cases h4 : valueAsBytesNum? scrV <;>
                        simp only [h3, h4, reduceCtorEq] at hEval
                      cases h5 : buildRawOutputChecked _ _ with
                      | error _ => rw [h5] at hEval; cases hEval
                      | ok outB =>
                          rw [h5] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                          obtain ⟨_, rfl⟩ := hEval
                          cases bindName with
                          | none => simp at hTy; subst hTy; exact sTypedState_addOutput hSt
                          | some nm =>
                              cases hNone : lookupTy Γl nm with
                              | some _ => simp [hNone] at hTy
                              | none =>
                                  simp [hNone] at hTy; subst hTy
                                  exact sTypedState_setLocal_new (sTypedState_addOutput hSt) (by trivial)
  | .addDataOutput sats sb bindName =>
      simp only [typecheckSStmtStrict] at hTy
      cases hS : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl sats with
      | none => simp [hS] at hTy
      | some τ1 =>
          cases τ1 <;> simp [hS] at hTy
          cases hB : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl sb with
          | none => simp [hB] at hTy
          | some τ2 =>
              cases τ2 <;> simp [hB] at hTy
              simp only [evalSStmt, Bind.bind, Except.bind] at hEval
              cases h1 : evalSExpr props uc cp methods s sats with
              | error _ => rw [h1] at hEval; cases hEval
              | ok satV =>
                  rw [h1] at hEval; dsimp only at hEval
                  cases h2 : evalSExpr props uc cp methods s sb with
                  | error _ => rw [h2] at hEval; cases hEval
                  | ok scrV =>
                      rw [h2] at hEval; dsimp only at hEval
                      cases h3 : valueAsNum? satV <;> cases h4 : valueAsBytesNum? scrV <;>
                        simp only [h3, h4, reduceCtorEq] at hEval
                      cases h5 : buildRawOutputChecked _ _ with
                      | error _ => rw [h5] at hEval; cases hEval
                      | ok outB =>
                          rw [h5] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                          obtain ⟨_, rfl⟩ := hEval
                          cases bindName with
                          | none => simp at hTy; subst hTy; exact sTypedState_addOutput hSt
                          | some nm =>
                              cases hNone : lookupTy Γl nm with
                              | some _ => simp [hNone] at hTy
                              | none =>
                                  simp [hNone] at hTy; subst hTy
                                  exact sTypedState_setLocal_new (sTypedState_addOutput hSt) (by trivial)
  | .callMethod method args =>
      simp only [typecheckSStmtStrict] at hTy
      cases hArgs : args.mapM (typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl) with
      | none => simp [hArgs] at hTy
      | some argTys =>
          cases hLkM : lookupSMethod methods method with
          | none => simp [hArgs, hLkM] at hTy
          | some m =>
              simp only [hArgs, hLkM] at hTy
              split at hTy
              · rename_i hGuard
                simp only [Bool.and_eq_true, checkArgTypesMatch, beq_iff_eq] at hGuard
                cases hBodyTy : typecheckSStmtsNoCall (paramsToTyCtx m.params) (helperPropTyCtx props Γp) [] m.body with
                | none => rw [hBodyTy] at hTy; cases hTy
                | some Γm =>
                    rw [hBodyTy] at hTy; injection hTy with hΓ; subst hΓ
                    simp only [evalSStmt, Bind.bind, Except.bind] at hEval
                    cases hEvs : evalSExprs props uc cp methods s args with
                    | error _ => rw [hEvs] at hEval; cases hEval
                    | ok vs =>
                        rw [hEvs] at hEval; dsimp only at hEval
                        cases hMC : evalMethodCallSAST props uc cp methods s method vs with
                        | error _ => rw [hMC] at hEval; cases hEval
                        | ok mv =>
                            rcases mv with ⟨vRet, sRet⟩
                            rw [hMC] at hEval
                            simp only [Except.ok.injEq, Prod.mk.injEq] at hEval
                            obtain ⟨_, rfl⟩ := hEval
                            have hForall := evalSExprs_forall2_types props uc cp methods args argTys vs
                              (fun e' _ τ' v' ht he => typecheckSExpr_sound props uc cp methods hCons hSt e' τ' v' ht he)
                              hArgs hEvs
                            rw [hGuard.2] at hForall
                            have hCalleeParams : EnvTyped (paramsToTyCtx m.params) ((m.params.map (·.name)).zip vs) :=
                              envTyped_zip_params m.params vs (forall2_valueHasType_params hForall)
                            have hCalleeProps := evalMethodCallSAST_prep_calleeProps props hSt.paramsOk hSt.propsOk
                            unfold evalMethodCallSAST at hMC
                            simp only [hLkM] at hMC
                            split at hMC
                            · cases hMC
                            · dsimp only [Bind.bind, Except.bind] at hMC
                              split at hMC
                              · cases hMC
                              · rename_i pOut hBodyEv
                                rcases pOut with ⟨v?, calleeOut⟩
                                have hCalleeSt : STypedState (paramsToTyCtx m.params) (helperPropTyCtx props Γp) []
                                    { params := (m.params.map (·.name)).zip vs
                                      props := if !(props.any (·.name == "txPreimage")) then
                                          match s.lookupParam "txPreimage" with
                                          | some preV => ("txPreimage", preV) :: s.props
                                          | none => s.props
                                        else s.props
                                      locals := [], outputs := s.outputs, txCtx := s.txCtx } :=
                                  ⟨hCalleeParams, hCalleeProps, fun _ _ h => by simp [lookupTy] at h, fun _ _ => rfl⟩
                                have hCalleeOutSt := typecheckSStmtsNoCall_sound props uc cp
                                  (paramsToTyCtx m.params) (helperPropTyCtx props Γp) [] Γm
                                  (propsTyConsistent_helperPropTyCtx props Γp hCons)
                                  _ m.body v? calleeOut hCalleeSt hBodyTy hBodyEv
                                cases v? with
                                | none => cases hMC
                                | some _ =>
                                    simp only [Except.ok.injEq, Prod.mk.injEq] at hMC
                                    obtain ⟨_, rfl⟩ := hMC
                                    exact ⟨hSt.paramsOk,
                                      evalMethodCallSAST_restore_props props hCalleeOutSt.propsOk,
                                      hSt.localsOk, hSt.localsClosed⟩
              · cases hTy
  | .exprStmt e =>
      simp only [typecheckSStmtStrict] at hTy
      cases hE : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl e <;> simp [hE] at hTy; subst hTy
      simp only [evalSStmt, Bind.bind, Except.bind] at hEval
      cases hEv : evalSExpr props uc cp methods s e with
      | error _ => rw [hEv] at hEval; cases hEval
      | ok _ => rw [hEv] at hEval; simp only [Except.ok.injEq, Prod.mk.injEq] at hEval; obtain ⟨_, rfl⟩ := hEval; exact hSt
  | .returnStmt _ => simp [typecheckSStmtStrict] at hTy
termination_by (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

theorem typecheckSStmtsStrict_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    (Γp Γl Γl' : TyCtx)
    (hCons : propsTyConsistent props (statefulPropsToTyCtx props) = true)
    (s : SASTState) (ss : List SStmt) (ret : Option Value) (s' : SASTState)
    (hSt : STypedState Γp (statefulPropsToTyCtx props) Γl s)
    (hTy : typecheckSStmtsStrict props methods Γp (statefulPropsToTyCtx props) Γl ss = some Γl')
    (hEval : evalSStmts props uc cp methods s ss = .ok (ret, s')) :
    STypedState Γp (statefulPropsToTyCtx props) Γl' s' := by
  match ss with
  | [] =>
      simp [typecheckSStmtsStrict] at hTy; subst hTy
      simp [evalSStmts] at hEval; obtain ⟨_, rfl⟩ := hEval; exact hSt
  | [st] =>
      simp only [typecheckSStmtsStrict] at hTy
      simp only [evalSStmts] at hEval
      exact typecheckSStmtStrict_sound props uc cp methods Γp Γl Γl' hCons s st ret s' hSt hTy hEval
  | st :: st2 :: rest =>
      simp only [typecheckSStmtsStrict] at hTy
      cases h1 : typecheckSStmtStrict props methods Γp (statefulPropsToTyCtx props) Γl st with
      | none => simp [h1] at hTy
      | some Γmid =>
          rw [h1] at hTy
          simp only [evalSStmts, Bind.bind, Except.bind] at hEval
          cases hEv1 : evalSStmt props uc cp methods s st with
          | error _ => rw [hEv1] at hEval; cases hEval
          | ok p1 =>
              rcases p1 with ⟨r1, s1⟩
              rw [hEv1] at hEval
              have hSt1 := typecheckSStmtStrict_sound props uc cp methods Γp Γl Γmid hCons s st r1 s1 hSt h1 hEv1
              exact typecheckSStmtsStrict_sound props uc cp methods Γp Γmid Γl' hCons s1 (st2 :: rest) ret s' hSt1 hTy hEval
termination_by (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))

theorem runSForLoop_sound
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    (Γp Γl Γb : TyCtx)
    (hCons : propsTyConsistent props (statefulPropsToTyCtx props) = true)
    (iv : String) (body : List SStmt)
    (hIvFresh : lookupTy Γp iv = none)
    (hBody : typecheckSStmtsStrict props methods ((iv, .bigint) :: Γp) (statefulPropsToTyCtx props) Γl body = some Γb)
    (k : Nat) (s : SASTState) (cur step : Int) (sOut : SASTState)
    (hSt : STypedState Γp (statefulPropsToTyCtx props) Γl s)
    (hLoop : runSForLoop props uc cp methods iv body k s cur step = .ok sOut) :
    STypedState Γp (statefulPropsToTyCtx props) Γl sOut := by
  cases k with
  | zero =>
      simp [runSForLoop] at hLoop; subst hLoop; exact hSt
  | succ k' =>
      simp only [runSForLoop, Bind.bind, Except.bind] at hLoop
      let withIter : SASTState := { s with params := (iv, .vBigint cur) :: s.params }
      have hStIter : STypedState ((iv, .bigint) :: Γp) (statefulPropsToTyCtx props) Γl withIter :=
        ⟨envTyped_cons hSt.paramsOk (by trivial), hSt.propsOk, hSt.localsOk, hSt.localsClosed⟩
      cases hEvB : evalSStmts props uc cp methods withIter body with
      | error _ => rw [hEvB] at hLoop; cases hLoop
      | ok pB =>
          rcases pB with ⟨rB, sNext⟩
          rw [hEvB] at hLoop
          have hStNext := typecheckSStmtsStrict_sound props uc cp methods ((iv, .bigint) :: Γp) Γl Γb hCons
            withIter body rB sNext hStIter hBody hEvB
          have hPres := typecheckSStmtsStrict_preservesOuter props methods ((iv, .bigint) :: Γp) (statefulPropsToTyCtx props) Γl body Γb hBody
          let sRestored := SASTState.restoreScope sNext withIter
          let stripped : SASTState := { sRestored with params := sRestored.params.filter (·.fst != iv) }
          have hStStripped : STypedState Γp (statefulPropsToTyCtx props) Γl stripped :=
            ⟨envTyped_filter_ne (envTyped_drop_cons hStNext.paramsOk hIvFresh) hIvFresh,
             hStNext.propsOk,
             envTyped_restoreScope_s hSt.localsOk (sTypedState_weaken_locals hStNext hPres),
             localsClosed_restoreScope_s hSt.localsClosed⟩
          exact runSForLoop_sound props uc cp methods Γp Γl Γb hCons iv body hIvFresh hBody
            k' stripped (cur + step) step sOut hStStripped hLoop
termination_by (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))
end

/-- Well-typed stateful `assert` statements never fail with a runtime `.typeError`. -/
theorem wellTyped_stateful_assert_no_typeError
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    {Γp Γl : TyCtx} {s : SASTState} {cond : SExpr}
    (hCons : propsTyConsistent props (statefulPropsToTyCtx props) = true)
    (hSt : STypedState Γp (statefulPropsToTyCtx props) Γl s)
    (hTy : typecheckSExpr props methods Γp (statefulPropsToTyCtx props) Γl cond = some .bool)
    {v : Value} (hEval : evalSExpr props uc cp methods s cond = .ok v) :
    ∀ msg, evalSStmt props uc cp methods s (.assert cond) ≠ .error (.typeError msg) := by
  intro msg hErr
  have hv := typecheckSExpr_sound props uc cp methods hCons hSt cond .bool v hTy hEval
  simp only [evalSStmt, Bind.bind, Except.bind, hEval] at hErr
  cases v with
  | vBool b => cases b <;> simp at hErr
  | vBigint _ | vBytes _ | vThis | vOpaque _ => simp [ValueHasType] at hv

/-- Method-level Pass-3 typechecker for a public stateful AST method `m` in `c`. -/
def typecheckSMethodStrict (c : SContractAST) (m : SMethodAST) : Option TyCtx :=
  let Γprop := statefulPropsToTyCtx c.properties
  if propsTyConsistent c.properties Γprop then
    typecheckSStmtsStrict c.properties c.methods
      (paramsToTyCtx (effectiveStatefulParams m)) Γprop [] (expandStatefulBodyWith c.methods m)
  else none

/-- Contract-level Pass-3 typechecker for a `StatefulSmartContract`:
every public method passes `typecheckSMethodStrict`. -/
def typecheckSContractStrict (c : SContractAST) : Bool :=
  (c.methods.filter (·.isPublic)).all (fun m => (typecheckSMethodStrict c m).isSome)

/-- **Stateful Method-Level Pass-3 Soundness:**
If `typecheckSMethodStrict c m = some Γl'` and initial params/props match their declared
types, every successful `evalStatefulMethodAST` run ends in a well-typed `SASTState`. -/
theorem typecheckSMethodStrict_sound
    (c : SContractAST) (m : SMethodAST) (uc : Bool) (cp : ByteArray) (Γl' : TyCtx)
    (params props : List (String × Value)) (outputs : List Output)
    (ret : Option Value) (s' : SASTState) {initTxCtx : ByteArray}
    (hTC : typecheckSMethodStrict c m = some Γl')
    (hParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) params)
    (hProps : EnvTyped (statefulPropsToTyCtx c.properties) props)
    (hEv : evalStatefulMethodAST c uc cp m params props outputs initTxCtx = .ok (ret, s')) :
    STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) Γl' s' := by
  unfold typecheckSMethodStrict at hTC
  cases hCons : propsTyConsistent c.properties (statefulPropsToTyCtx c.properties) with
  | false => simp [hCons] at hTC
  | true =>
      simp only [hCons, ↓reduceIte] at hTC
      have hInit : STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) []
          { params, props, locals := [], outputs, txCtx := initTxCtx } :=
        ⟨hParams, hProps, fun _ _ h => by simp [lookupTy] at h, fun _ _ => rfl⟩
      exact typecheckSStmtsStrict_sound c.properties uc cp c.methods
        (paramsToTyCtx (effectiveStatefulParams m)) [] Γl' hCons
        { params, props, locals := [], outputs, txCtx := initTxCtx } (expandStatefulBodyWith c.methods m) ret s'
        hInit hTC hEv

/-! ## 6. Five End-to-End Stateful Pass-3 → Pass-6 (`OP_PUSH_TX` Low-S) Capstones -/

/-- **Wave 38 Headline Theorem 1 (End-to-End Stateful Pass-3 → Pass-6, Fold-OFF, Single Public Method):** -/
theorem pass3_to_script_stateful_acceptAgrees_lowS
    (c : SContractAST) (m : SMethodAST) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hPass3 : typecheckSContractStrict c = true)
    (hWF : checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : compSimStatefulLowSVerifiedB (lowerStatefulContract c) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf c m).body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams m) = some Γ0)
    (hComp : Pipeline.compileSafe (lowerStatefulContract c) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract c) (lowerStatefulMethodOf c m)
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
      codePart Γ0 initialAnf initialStack)
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrict c m = some Γl' ∧
      ∀ ret s', evalStatefulMethodAST c
          (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
          codePart m initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) Γl' s') ∧
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
        codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  have hM : (typecheckSMethodStrict c m).isSome = true := by
    unfold typecheckSContractStrict at hPass3; rw [hPub] at hPass3; simpa using hPass3
  cases hTC : typecheckSMethodStrict c m with
  | none => simp [hTC] at hM
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckSMethodStrict_sound c m _ codePart Γl' initialAnf.params initialAnf.props
          initialAnf.outputs ret s' hTC hTyParams hTyProps hEv⟩, ?_⟩
      exact ast_to_script_stateful_acceptAgrees_lowS c m Γ0 codePart bytes sp initialAnf initialStack
        hWF hPub hVer hSplit hΓ0 hComp hOracle hEntry

/-- **Wave 38 Headline Theorem 2 (End-to-End Stateful Pass-3 → Pass-6, Fold-ON, Single Public Method):** -/
theorem pass3_to_script_foldOn_stateful_acceptAgrees_lowS
    (c : SContractAST) (m : SMethodAST) (mFold : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hPass3 : typecheckSContractStrict c = true)
    (hWF : checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hPrune : ConstantFold.checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hVer : compSimStatefulLowSVerifiedB (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hPubF : (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic) = [mFold])
    (hSplit : splitStatefulBody mFold.body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams m) = some Γ0)
    (hComp : Pipeline.compileSafe (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)) mFold
      (methodUsesCodePart (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties mFold)
      codePart Γ0 initialAnf initialStack)
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrict c m = some Γl' ∧
      ∀ ret s', evalStatefulMethodAST c
          (methodUsesCodePart (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties mFold)
          codePart m initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) Γl' s') ∧
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties mFold)
        codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  have hM : (typecheckSMethodStrict c m).isSome = true := by
    unfold typecheckSContractStrict at hPass3; rw [hPub] at hPass3; simpa using hPass3
  cases hTC : typecheckSMethodStrict c m with
  | none => simp [hTC] at hM
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckSMethodStrict_sound c m _ codePart Γl' initialAnf.params initialAnf.props
          initialAnf.outputs ret s' hTC hTyParams hTyProps hEv⟩, ?_⟩
      exact ast_to_script_foldOn_stateful_acceptAgrees_lowS c m mFold Γ0 codePart bytes sp
        initialAnf initialStack hWF hPub hPrune hVer hPubF hSplit hΓ0 hComp hOracle hEntry

/-- **Wave 38 Headline Theorem 3 (End-to-End Stateful Pass-3 → Pass-6 + BIP-62 `CLEANSTACK` + `MINIMALDATA`):** -/
theorem pass3_to_script_stateful_cleanStack_lowS
    (c : SContractAST) (m : SMethodAST) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hPass3 : typecheckSContractStrict c = true)
    (hWF : checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : compSimStatefulLowSVerifiedB (lowerStatefulContract c) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf c m).body = some sp)
    (hClean : checkStatefulCleanStackMethod (lowerStatefulContract c)
      (lowerStatefulMethodOf c m) sp.flag = true)
    (hMin : programMinimalSafe (Pipeline.peepholeProgram (Lower.lower (lowerStatefulContract c))) = true)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams m) = some Γ0)
    (hComp : Pipeline.compileSafe (lowerStatefulContract c) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract c) (lowerStatefulMethodOf c m)
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
      codePart Γ0 initialAnf initialStack)
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrict c m = some Γl' ∧
      ∀ ret s', evalStatefulMethodAST c
          (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
          codePart m initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) Γl' s') ∧
    acceptAgreesClean
      (evalStatefulMethodAST c
        (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
        codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
    checkMinimalDataBytes bytes.toList = true := by
  have hM : (typecheckSMethodStrict c m).isSome = true := by
    unfold typecheckSContractStrict at hPass3; rw [hPub] at hPass3; simpa using hPass3
  cases hTC : typecheckSMethodStrict c m with
  | none => simp [hTC] at hM
  | some Γl' =>
      have hCleanRes := ast_to_script_stateful_cleanStack_lowS c m Γ0 codePart bytes sp
        initialAnf initialStack hWF hPub hVer hSplit hClean hΓ0 hComp hOracle hEntry
      exact ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckSMethodStrict_sound c m _ codePart Γl' initialAnf.params initialAnf.props
          initialAnf.outputs ret s' hTC hTyParams hTyProps hEv⟩,
        hCleanRes.1, hCleanRes.2,
        compileSafe_minimalData (lowerStatefulContract c) bytes hComp hMin⟩

/-- **Wave 38 Headline Theorem 4 (End-to-End Stateful Pass-3 → Pass-6, Multi-Method Dispatch, Fold-OFF):** -/
theorem pass3_to_script_statefulDispatch_acceptAgrees_lowS
    (c : SContractAST) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hPass3 : typecheckSContractStrict c = true)
    (hWF : checkSContractASTWF c = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract c) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract c) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)).body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)) = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract c)
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel))
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties
        (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)))
      codePart Γ0 initialAnf initialStack)
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel))) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrict c ((c.methods.filter (·.isPublic))[sel]'hSel) = some Γl' ∧
      ∀ ret s', evalStatefulMethodAST c
          (methodUsesCodePart (lowerStatefulContract c).methods c.properties
            (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)))
          codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)))
          (statefulPropsToTyCtx c.properties) Γl' s') ∧
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (lowerStatefulContract c).methods c.properties
          (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)))
        codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
        initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let m := (c.methods.filter (·.isPublic))[sel]'hSel
  have hMem : m ∈ c.methods.filter (·.isPublic) := List.getElem_mem hSel
  have hM : (typecheckSMethodStrict c m).isSome = true :=
    (List.all_eq_true.mp hPass3) m hMem
  cases hTC : typecheckSMethodStrict c m with
  | none => simp [hTC] at hM
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckSMethodStrict_sound c m _ codePart Γl' initialAnf.params initialAnf.props
          initialAnf.outputs ret s' hTC hTyParams hTyProps hEv⟩, ?_⟩
      exact ast_to_script_statefulDispatch_acceptAgrees_lowS c bytes sel hSel Γ0 codePart sp
        initialAnf initialStack hWF hVer hComp hSplit hΓ0 hOracle hEntry

private theorem lowerStatefulContract_public_filter_s (c : SContractAST) :
    (lowerStatefulContract c).methods.filter (·.isPublic) =
    (c.methods.filter (·.isPublic)).map (lowerStatefulMethodOf c) := by
  unfold lowerStatefulContract
  have hGo : ∀ (ms : List SMethodAST),
      (ms.map (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods)).filter (·.isPublic) =
      (ms.filter (·.isPublic)).map (lowerStatefulMethodOf c) := by
    intro ms
    induction ms with
    | nil => rfl
    | cons m rest ih =>
        simp only [List.map_cons, List.filter_cons]
        have hPub : (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods m).isPublic = m.isPublic := rfl
        rw [hPub]
        cases m.isPublic <;> simp [ih, lowerStatefulMethodOf]
  exact hGo c.methods

/-- **Wave 38 Headline Theorem 5 (End-to-End Stateful Pass-3 → Pass-6, Multi-Method Dispatch, Fold-ON):** -/
theorem pass3_to_script_foldOn_statefulDispatch_acceptAgrees_lowS
    (c : SContractAST) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hPass3 : typecheckSContractStrict c = true)
    (hWF : checkSContractASTWF c = true)
    (hPrune : ConstantFold.checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hVer : compSimStatefulDispatchVerifiedB (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hComp : Pipeline.compileSafe (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)) = .ok bytes)
    (hSplit : splitStatefulBody
      (((ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic))[sel]'(by
        rw [ConstantFold.foldConstantsAndPrune_public_length _ hPrune, lowerStatefulContract_public_filter_s, List.length_map]
        exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)) = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c))
      (((ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic))[sel]'(by
        rw [ConstantFold.foldConstantsAndPrune_public_length _ hPrune, lowerStatefulContract_public_filter_s, List.length_map]
        exact hSel))
      (methodUsesCodePart (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties
        (((ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic))[sel]'(by
          rw [ConstantFold.foldConstantsAndPrune_public_length _ hPrune, lowerStatefulContract_public_filter_s, List.length_map]
          exact hSel)))
      codePart Γ0 initialAnf initialStack)
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel))) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrict c ((c.methods.filter (·.isPublic))[sel]'hSel) = some Γl' ∧
      ∀ ret s', evalStatefulMethodAST c
          (methodUsesCodePart (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties
            (((ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic))[sel]'(by
              rw [ConstantFold.foldConstantsAndPrune_public_length _ hPrune, lowerStatefulContract_public_filter_s, List.length_map]
              exact hSel)))
          codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)))
          (statefulPropsToTyCtx c.properties) Γl' s') ∧
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties
          (((ConstantFold.foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic))[sel]'(by
            rw [ConstantFold.foldConstantsAndPrune_public_length _ hPrune, lowerStatefulContract_public_filter_s, List.length_map]
            exact hSel)))
        codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
        initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let m := (c.methods.filter (·.isPublic))[sel]'hSel
  have hMem : m ∈ c.methods.filter (·.isPublic) := List.getElem_mem hSel
  have hM : (typecheckSMethodStrict c m).isSome = true :=
    (List.all_eq_true.mp hPass3) m hMem
  cases hTC : typecheckSMethodStrict c m with
  | none => simp [hTC] at hM
  | some Γl' =>
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckSMethodStrict_sound c m _ codePart Γl' initialAnf.params initialAnf.props
          initialAnf.outputs ret s' hTC hTyParams hTyProps hEv⟩, ?_⟩
      exact ast_to_script_foldOn_statefulDispatch_acceptAgrees_lowS c bytes sel hSel Γ0 codePart sp
        initialAnf initialStack hWF hPrune hVer hComp hSplit hΓ0 hOracle hEntry

/-! ## 7. Kernel Anti-Vacuity `#guard` Witnesses (All 6 Flagship Stateful Contracts + Negative Guard) -/

#guard typecheckSContractStrict astStatefulCounterSingle == true
#guard typecheckSContractStrict astStatefulCounterWithChange == true
#guard typecheckSContractStrict astStatefulCounterIf == true
#guard typecheckSContractStrict astStatefulCounterDispatch2 == true
#guard typecheckSContractStrict astStatefulC20ArraySet == true
#guard typecheckSContractStrict astStatefulPrivateHelperHeight == true

-- Negative guard: updating a `bigint` property with a `bool` literal is cleanly rejected
private def badStatefulPropAssign : SContractAST :=
  { contractName := "BadStatefulPropAssign"
    properties := [{ name := "count", type := .bigint, readonly := false, initialValue := some (.int 0) }]
    methods :=
      [ { name := "bad"
          params := []
          body := [.updateProp "count" (.boolLit true)]
          isPublic := true
          continuation := .autoSingleForkId } ] }

#guard typecheckSContractStrict badStatefulPropAssign == false

/-! ## 8. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms deserializeStateChecked_typed
#audit_axioms typecheckStatefulBuiltinCall_sound
#audit_axioms typecheckSExprNoCall_sound
#audit_axioms typecheckSStmtsNoCall_sound
#audit_axioms typecheckSStmtsReturnNoCall_sound
#audit_axioms typecheckSExpr_sound
#audit_axioms typecheckSStmtsStrict_sound
#audit_axioms wellTyped_stateful_assert_no_typeError
#audit_axioms typecheckSMethodStrict_sound
#audit_axioms pass3_to_script_stateful_acceptAgrees_lowS
#audit_axioms pass3_to_script_foldOn_stateful_acceptAgrees_lowS
#audit_axioms pass3_to_script_stateful_cleanStack_lowS
#audit_axioms pass3_to_script_statefulDispatch_acceptAgrees_lowS
#audit_axioms pass3_to_script_foldOn_statefulDispatch_acceptAgrees_lowS

end RunarVerification.Frontend.StatefulPass3Verify
