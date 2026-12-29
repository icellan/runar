import RunarVerification.ANF.ConstantFold
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.AxiomAuditCmd

/-!
# Semantic Preservation & End-to-End Fold-ON Compiler Soundness (`ConstantFoldProof`)

Zero-axiom, zero-`sorry`, zero-`native_decide` verification of the Rúnar
compiler's constant-folding and orphan-pruning pass (`Pass 4.25`):

1. **Exact preservation of `foldConstants`** (unconditional — requires no WF or
   type hypotheses!):
   * `evalBindings_foldConstants_eq` (`ANF.Eval.evalBindings`)
   * `evalBindingsP_foldConstants_eq` (`ANF.Eval.evalBindingsP`)
   * `evalBindingsPS_foldConstants_eq` (`ANF.Eval.evalBindingsPS` — stateful)
2. **Soundness of orphan pruning (`checkPruneProgB` / `checkFoldPruneSafeB`)**:
   * `evalBindingsP_foldConstantsAndPrune_isSome_eq`
   * `evalBindingsPS_foldConstantsAndPrune_isSome_eq`
3. **End-to-End Fold-ON Compiler Soundness** (composing with `Stack.CompSim.EndToEnd`):
   * `compileSafe_foldOn_compSim_straightLine_acceptAgrees`
   * `compileSafe_foldOn_compSim_cf_acceptAgrees`
   * `compileSafe_foldOn_compSim_dispatch_acceptAgrees`
   * `compileSafe_foldOn_compSim_stateful_acceptAgrees_lowS`
   * `compileSafe_foldOn_compSim_statefulDispatch_acceptAgrees_lowS`
   * `compileSafe_foldOn_compSim_wotsTail_acceptAgrees`
   * `compileSafe_foldOn_compSim_rawScript_acceptAgrees`

Every headline theorem is `#audit_axioms`-gated (`native_decide in TCB: false`,
0 compiler axioms).
-/

namespace RunarVerification.ANF
namespace ConstantFold

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState scriptAccepts acceptAgrees)
open RunarVerification.Stack.CompSim

/-! ## Part 1: Basic Conversion & `ConstEnv` Lemmas -/

theorem constValEq_sound : ∀ {a b : ConstValue}, constValEq a b = true → a = b
  | .int a, .int b, h => by simp [constValEq] at h; subst h; rfl
  | .bool a, .bool b, h => by simp [constValEq] at h; subst h; rfl
  | .bytes ⟨a⟩, .bytes ⟨b⟩, h => by simp [constValEq] at h; subst h; rfl
  | .refAlias a, .refAlias b, h => by simp [constValEq] at h; subst h; rfl
  | .thisRef, .thisRef, _ => rfl

theorem constValToValue_valueToConstVal {v : Value} {c : ConstValue}
    (h : valueToConstVal v = some c) :
    constValToValue c = some v := by
  cases v <;> simp [valueToConstVal] at h <;> subst h <;> rfl

theorem asIntArgs?_mapM_constValToValue :
    ∀ {args : List ConstValue} {intArgs : List Int},
      asIntArgs? args = some intArgs →
      args.mapM constValToValue = some (intArgs.map Value.vBigint)
  | [], intArgs, h => by
      simp [asIntArgs?] at h; subst h; rfl
  | .int i :: rest, intArgs, h => by
      simp only [asIntArgs?, Option.map_eq_some_iff] at h
      obtain ⟨rInts, hRest, rfl⟩ := h
      have ih := asIntArgs?_mapM_constValToValue hRest
      simp only [List.mapM_cons, constValToValue, Bind.bind, Option.bind, ih,
        Pure.pure, List.map_cons]
  | .bool _ :: _, _, h => by simp [asIntArgs?] at h
  | .bytes _ :: _, _, h => by simp [asIntArgs?] at h
  | .refAlias _ :: _, _, h => by simp [asIntArgs?] at h
  | .thisRef :: _, _, h => by simp [asIntArgs?] at h

theorem callBuiltin?_indep_of_foldBuiltinAllowed
    (txCtx : ByteArray) (func : String) (intArgs : List Int)
    (hAllow : foldBuiltinAllowed func intArgs = true) :
    callBuiltin? func (intArgs.map Value.vBigint) txCtx =
    callBuiltin? func (intArgs.map Value.vBigint) ByteArray.empty := by
  unfold foldBuiltinAllowed at hAllow
  split at hAllow <;> try cases hAllow
  all_goals rfl

theorem callBuiltinStateful?_indep_of_foldBuiltinAllowed
    (codePart : ByteArray) (func : String) (intArgs : List Int)
    (txCtx : ByteArray := ByteArray.empty) (hasState : Bool := true)
    (hAllow : foldBuiltinAllowed func intArgs = true) :
    callBuiltinStateful? codePart func (intArgs.map Value.vBigint) txCtx hasState =
    callBuiltinStateful? ByteArray.empty func (intArgs.map Value.vBigint) ByteArray.empty := by
  unfold foldBuiltinAllowed at hAllow
  split at hAllow <;> try cases hAllow
  all_goals
    unfold callBuiltinStateful?
    simp [String.startsWith]
    try rfl

theorem evalBinOp_foldBinOp (op : String) (l r out : ConstValue) (rt : Option String)
    (lv rv : Value)
    (hl : constValToValue l = some lv)
    (hr : constValToValue r = some rv)
    (hFold : foldBinOp op l r rt = some out) :
    ∃ v, constValToValue out = some v ∧ evalBinOp op lv rv rt = .ok v := by
  unfold foldBinOp at hFold
  cases hAllow : foldBinOpAllowed op l r rt with
  | false => simp [hAllow] at hFold
  | true =>
      simp only [hAllow, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hl, hr] at hFold
      cases hEv : evalBinOp op lv rv rt with
      | error _ => simp [hEv] at hFold
      | ok v =>
          simp only [hEv] at hFold
          exact ⟨v, constValToValue_valueToConstVal hFold, rfl⟩

theorem evalUnaryOp_foldUnaryOp (op : String) (x out : ConstValue) (rt : Option String)
    (xv : Value)
    (hx : constValToValue x = some xv)
    (hFold : foldUnaryOp op x rt = some out) :
    ∃ v, constValToValue out = some v ∧ evalUnaryOp op xv rt = .ok v := by
  unfold foldUnaryOp at hFold
  cases hAllow : foldUnaryOpAllowed op x with
  | false => simp [hAllow] at hFold
  | true =>
      simp only [hAllow, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hx] at hFold
      cases hEv : evalUnaryOp op xv rt with
      | error _ => simp [hEv] at hFold
      | ok v =>
          simp only [hEv] at hFold
          exact ⟨v, constValToValue_valueToConstVal hFold, rfl⟩

theorem callBuiltin_foldBuiltinCall (func : String) (args : List ConstValue)
    (out : ConstValue) (argVs : List Value)
    (hArgs : args.mapM constValToValue = some argVs)
    (hFold : foldBuiltinCall func args = some out)
    (txCtx : ByteArray := ByteArray.empty) :
    ∃ v, constValToValue out = some v ∧ callBuiltin? func argVs txCtx = .ok (some v) := by
  unfold foldBuiltinCall at hFold
  cases hInts : asIntArgs? args with
  | none => simp [hInts] at hFold
  | some intArgs =>
      simp only [hInts] at hFold
      cases hAllow : foldBuiltinAllowed func intArgs with
      | false => simp [hAllow] at hFold
      | true =>
          simp only [hAllow, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hFold
          have hMap := asIntArgs?_mapM_constValToValue hInts
          rw [hMap, Option.some.injEq] at hArgs
          subst hArgs
          rw [callBuiltin?_indep_of_foldBuiltinAllowed txCtx func intArgs hAllow]
          cases hEv1 : callBuiltin? func (intArgs.map Value.vBigint) with
          | error _ => simp [hEv1] at hFold
          | ok ov1 =>
              cases ov1 with
              | none => simp [hEv1] at hFold
              | some v1 =>
                  cases hEv2 : callBuiltinStateful? ByteArray.empty func (intArgs.map Value.vBigint) with
                  | error _ => simp [hEv1, hEv2] at hFold
                  | ok ov2 =>
                      cases ov2 with
                      | none => simp [hEv1, hEv2] at hFold
                      | some v2 =>
                          simp only [hEv1, hEv2] at hFold
                          cases hC1 : valueToConstVal v1 with
                          | none => simp [hC1] at hFold
                          | some c1 =>
                              cases hC2 : valueToConstVal v2 with
                              | none => simp [hC1, hC2] at hFold
                              | some c2 =>
                                  simp only [hC1, hC2] at hFold
                                  cases hEq : constValEq c1 c2 with
                                  | false => simp [hEq] at hFold
                                  | true =>
                                      simp only [hEq, ↓reduceIte, Option.some.injEq] at hFold
                                      subst hFold
                                      exact ⟨v1, constValToValue_valueToConstVal hC1, rfl⟩

theorem callBuiltinStateful_foldBuiltinCall (codePart : ByteArray)
    (func : String) (args : List ConstValue) (out : ConstValue) (argVs : List Value)
    (hArgs : args.mapM constValToValue = some argVs)
    (hFold : foldBuiltinCall func args = some out)
    (txCtx : ByteArray := ByteArray.empty) (hasState : Bool := true) :
    ∃ v, constValToValue out = some v ∧ callBuiltinStateful? codePart func argVs txCtx hasState = .ok (some v) := by
  unfold foldBuiltinCall at hFold
  cases hInts : asIntArgs? args with
  | none => simp [hInts] at hFold
  | some intArgs =>
      simp only [hInts] at hFold
      cases hAllow : foldBuiltinAllowed func intArgs with
      | false => simp [hAllow] at hFold
      | true =>
          simp only [hAllow, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hFold
          have hMap := asIntArgs?_mapM_constValToValue hInts
          rw [hMap, Option.some.injEq] at hArgs
          subst hArgs
          rw [callBuiltinStateful?_indep_of_foldBuiltinAllowed codePart func intArgs txCtx hasState hAllow]
          cases hEv1 : callBuiltin? func (intArgs.map Value.vBigint) with
          | error _ => simp [hEv1] at hFold
          | ok ov1 =>
              cases ov1 with
              | none => simp [hEv1] at hFold
              | some v1 =>
                  cases hEv2 : callBuiltinStateful? ByteArray.empty func (intArgs.map Value.vBigint) with
                  | error _ => simp [hEv1, hEv2] at hFold
                  | ok ov2 =>
                      cases ov2 with
                      | none => simp [hEv1, hEv2] at hFold
                      | some v2 =>
                          simp only [hEv1, hEv2] at hFold
                          cases hC1 : valueToConstVal v1 with
                          | none => simp [hC1] at hFold
                          | some c1 =>
                              cases hC2 : valueToConstVal v2 with
                              | none => simp [hC1, hC2] at hFold
                              | some c2 =>
                                  simp only [hC1, hC2] at hFold
                                  cases hEq : constValEq c1 c2 with
                                  | false => simp [hEq] at hFold
                                  | true =>
                                      simp only [hEq, ↓reduceIte, Option.some.injEq] at hFold
                                      have hCeq := constValEq_sound hEq
                                      subst hFold; subst hCeq
                                      exact ⟨v2, constValToValue_valueToConstVal hC2, rfl⟩

/-! ### `ConstEnv` lookup algebraic lemmas -/

private theorem find?_filter_ne :
    ∀ (xs : List (String × ConstValue)) (k x : String),
      ((xs.filter (·.fst != k)).find? (·.fst == x)) =
      if (k == x) then none else xs.find? (·.fst == x)
  | [], _, _ => by split <;> rfl
  | (a, c) :: rest, k, x => by
      by_cases hak : a = k
      · subst hak
        simp only [List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
          List.find?_cons]
        by_cases hax : a = x
        · subst hax
          simp only [beq_self_eq_true, ↓reduceIte]
          rw [find?_filter_ne rest a a]
          simp
        · have hne : (a == x) = false := beq_false_of_ne hax
          simp only [hne, Bool.false_eq_true, ↓reduceIte]
          simpa [hne] using find?_filter_ne rest a x
      · have hba : (a != k) = true := by simp [bne_iff_ne, hak]
        simp only [List.filter_cons, hba, ↓reduceIte, List.find?_cons]
        by_cases hax : a = x
        · subst hax
          have hka : (k == a) = false := beq_false_of_ne (Ne.symm hak)
          simp [hka]
        · have hne : (a == x) = false := beq_false_of_ne hax
          simp only [hne]
          exact find?_filter_ne rest k x

theorem ConstEnv.lookup_delete (env : ConstEnv) (k x : String) :
    (env.delete k).lookup x = if (k == x) then none else env.lookup x := by
  unfold ConstEnv.lookup ConstEnv.delete
  rw [find?_filter_ne]
  split <;> rfl

theorem ConstEnv.lookup_set (env : ConstEnv) (k : String) (c : ConstValue) (x : String) :
    (env.set k c).lookup x = if (k == x) then some c else env.lookup x := by
  unfold ConstEnv.lookup ConstEnv.set
  simp only [List.find?_cons]
  by_cases hkx : k = x
  · subst hkx; simp
  · have hne : (k == x) = false := beq_false_of_ne hkx
    simp only [hne, Bool.false_eq_true, ↓reduceIte]
    rw [find?_filter_ne]
    simp [hne]

private theorem find?_filter_not_contains :
    ∀ (xs : List (String × ConstValue)) (ns : List String) (x : String),
      ((xs.filter (fun p => !(ns.contains p.fst))).find? (·.fst == x)) =
      if ns.contains x then none else xs.find? (·.fst == x)
  | [], _, _ => by split <;> rfl
  | (a, c) :: rest, ns, x => by
      by_cases ha : ns.contains a = true
      · simp only [List.filter_cons, ha, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          List.find?_cons]
        by_cases hax : a = x
        · subst hax
          have hRec := find?_filter_not_contains rest ns a
          simp only [ha, ↓reduceIte] at hRec ⊢
          exact hRec
        · have hne : (a == x) = false := beq_false_of_ne hax
          simp only [hne]
          exact find?_filter_not_contains rest ns x
      · have hfa : ns.contains a = false := Bool.eq_false_iff.mpr ha
        simp only [List.filter_cons, hfa, Bool.not_false, ↓reduceIte, List.find?_cons]
        by_cases hax : a = x
        · subst hax
          simp only [beq_self_eq_true, hfa, Bool.false_eq_true, ↓reduceIte]
        · have hne : (a == x) = false := beq_false_of_ne hax
          simp only [hne]
          exact find?_filter_not_contains rest ns x

theorem ConstEnv.lookup_deleteMany (env : ConstEnv) (ns : List String) (x : String) :
    (env.deleteMany ns).lookup x = if ns.contains x then none else env.lookup x := by
  unfold ConstEnv.lookup ConstEnv.deleteMany
  rw [find?_filter_not_contains]
  split <;> rfl

/-! ## Part 2: Exact Semantic Preservation of `foldConstants` -/

/-- Agreement invariant between `ConstEnv` and runtime `Eval.State`:
every constant recorded in `env` is present in `s.bindings` with the exact same
value and is not shadowed by an active loop iterator (`F-0092`). -/
def ConstEnvAgrees (env : ConstEnv) (s : State) : Prop :=
  ∀ name c, env.lookup name = some c →
    ∃ v, constValToValue c = some v ∧ s.lookupBinding name = some v ∧ s.shadowedIters.contains name = false

theorem ConstEnvAgrees.empty (s : State) : ConstEnvAgrees ConstEnv.empty s := by
  intro name c h; simp [ConstEnv.empty, ConstEnv.lookup] at h

theorem ConstEnvAgrees.of_bindings_shadow_eq {env : ConstEnv} {s s' : State}
    (h : ConstEnvAgrees env s) (hb : s'.bindings = s.bindings)
    (hs : s'.shadowedIters = s.shadowedIters) :
    ConstEnvAgrees env s' := by
  intro name c hl
  obtain ⟨v, hv, hlook, hsh⟩ := h name c hl
  exact ⟨v, hv, by unfold State.lookupBinding; rw [hb]; exact hlook, by rw [hs]; exact hsh⟩

theorem ConstEnvAgrees.of_bindings_shadow_pair {env : ConstEnv} {s s' : State}
    (h : ConstEnvAgrees env s) (hbs : s'.bindings = s.bindings ∧ s'.shadowedIters = s.shadowedIters) :
    ConstEnvAgrees env s' :=
  h.of_bindings_shadow_eq hbs.1 hbs.2

theorem ConstEnvAgrees.enterLoopIter {env : ConstEnv} {s : State}
    (h : ConstEnvAgrees env s) (iv : String) (cur : Int)
    (hNoIv : env.lookup iv = none) :
    ConstEnvAgrees env (s.enterLoopIter iv cur) := by
  intro name c hl
  have hne : name ≠ iv := by
    intro heq; subst heq; rw [hNoIv] at hl; cases hl
  obtain ⟨v, hv, hlook, hsh⟩ := h name c hl
  exact ⟨v, hv, hlook, by rw [State.shadowedIters_contains_enterLoopIter_ne s iv name cur hne]; exact hsh⟩

theorem ConstEnvAgrees.lookupRef_eq {env : ConstEnv} {s : State}
    (h : ConstEnvAgrees env s) {name : String} {c : ConstValue}
    (hl : env.lookup name = some c) :
    ∃ v, constValToValue c = some v ∧ lookupRef s name = .ok v := by
  obtain ⟨v, hv, hb, hsh⟩ := h name c hl
  refine ⟨v, hv, ?_⟩
  unfold lookupRef State.resolveRef
  rw [hsh]
  simp [hb, Option.orElse]

theorem ConstEnvAgrees.lookupAllConsts_mapM {env : ConstEnv} {s : State}
    (h : ConstEnvAgrees env s) :
    ∀ {refs : List TempRef} {cs : List ConstValue},
      lookupAllConsts env refs = some cs →
      ∃ vs, cs.mapM constValToValue = some vs ∧ refs.mapM (lookupRef s) = .ok vs
  | [], cs, hL => by
      simp [lookupAllConsts] at hL; subst hL
      exact ⟨[], rfl, rfl⟩
  | r :: rs, cs, hL => by
      simp only [lookupAllConsts] at hL
      cases hr : env.lookup r with
      | none => simp [hr] at hL
      | some c =>
          cases hrs : lookupAllConsts env rs with
          | none => simp [hr, hrs] at hL
          | some cs' =>
              simp only [hr, hrs, Option.some.injEq] at hL
              subst hL
              obtain ⟨v, hv, hRef⟩ := h.lookupRef_eq hr
              obtain ⟨vs, hMap, hRefs⟩ := h.lookupAllConsts_mapM hrs
              refine ⟨v :: vs, ?_, ?_⟩
              · simp [List.mapM_cons, hv, hMap, Bind.bind, Option.bind, Pure.pure]
              · simp [List.mapM_cons, hRef, hRefs, Bind.bind, Except.bind, Pure.pure, Except.pure]

theorem ConstEnvAgrees.of_deleteMany {env : ConstEnv} {s : State} (h : ConstEnvAgrees env s)
    (ns : List String) : ConstEnvAgrees (env.deleteMany ns) s := by
  intro name c hl
  rw [ConstEnv.lookup_deleteMany] at hl
  split at hl
  · cases hl
  · exact h name c hl

theorem ConstEnvAgrees.of_delete {env : ConstEnv} {s : State} (h : ConstEnvAgrees env s)
    (k : String) : ConstEnvAgrees (env.delete k) s := by
  intro name c hl
  rw [ConstEnv.lookup_delete] at hl
  split at hl
  · cases hl
  · exact h name c hl

theorem lookupBinding_addBinding (s : State) (nm : String) (val : Value) (x : String) :
    (s.addBinding nm val).lookupBinding x =
    if (nm == x) then some val else s.lookupBinding x := by
  unfold State.lookupBinding State.addBinding
  simp only [List.find?_cons]
  cases h : (nm == x) <;> simp

theorem ConstEnvAgrees.addBinding_delete {env : ConstEnv} {s : State}
    (h : ConstEnvAgrees env s) (nm : String) (val : Value) :
    ConstEnvAgrees (env.delete nm) (s.addBinding nm val) := by
  intro x c hl
  rw [ConstEnv.lookup_delete] at hl
  split at hl
  · cases hl
  · rename_i hne
    rw [lookupBinding_addBinding]
    have hne' : (nm == x) = false := Bool.eq_false_iff.mpr hne
    have hneS : x ≠ nm := fun heq => hne (by simp [heq])
    simp only [hne', Bool.false_eq_true, ↓reduceIte,
      State.shadowedIters_contains_addBinding_ne s nm x val hneS]
    exact h x c hl

theorem ConstEnvAgrees.addBinding_set {env : ConstEnv} {s : State}
    (h : ConstEnvAgrees env s) (nm : String) (c : ConstValue) (val : Value)
    (hcv : constValToValue c = some val) :
    ConstEnvAgrees (env.set nm c) (s.addBinding nm val) := by
  intro x cx hl
  rw [ConstEnv.lookup_set] at hl
  rw [lookupBinding_addBinding]
  split at hl
  · rename_i heq
    have hEqS : nm = x := beq_iff_eq.mp heq
    subst hEqS
    simp only [heq, ↓reduceIte]
    injection hl with hl; subst hl
    exact ⟨val, hcv, rfl, State.shadowedIters_contains_addBinding_self s nm val⟩
  · rename_i hne
    have hne' : (nm == x) = false := Bool.eq_false_iff.mpr hne
    have hneS : x ≠ nm := fun heq => hne (by simp [heq])
    simp only [hne', Bool.false_eq_true, ↓reduceIte,
      State.shadowedIters_contains_addBinding_ne s nm x val hneS]
    exact h x cx hl

theorem eval_loadConst_of_constValToValue (s : State) {c : ConstValue} {val : Value}
    (hcv : constValToValue c = some val) :
    evalValue s (.loadConst c) = .ok (val, s) ∧
    (∀ ms, evalValueP ms s (.loadConst c) = .ok (val, s)) ∧
    (∀ props uc cp, evalValuePSNoCall props uc cp s (.loadConst c) = .ok (val, s)) ∧
    (∀ props uc cp ms, evalValuePS props uc cp ms s (.loadConst c) = .ok (val, s)) := by
  cases c with
  | int i =>
      simp only [constValToValue, Option.some.injEq] at hcv; subst hcv
      exact ⟨by unfold evalValue; rfl, fun _ => by unfold evalValueP; rfl,
        fun _ _ _ => by unfold evalValuePSNoCall; rfl,
        fun _ _ _ _ => by unfold evalValuePS; rfl⟩
  | bool b =>
      simp only [constValToValue, Option.some.injEq] at hcv; subst hcv
      exact ⟨by unfold evalValue; rfl, fun _ => by unfold evalValueP; rfl,
        fun _ _ _ => by unfold evalValuePSNoCall; rfl,
        fun _ _ _ _ => by unfold evalValuePS; rfl⟩
  | bytes bs =>
      simp only [constValToValue, Option.some.injEq] at hcv; subst hcv
      exact ⟨by unfold evalValue; rfl, fun _ => by unfold evalValueP; rfl,
        fun _ _ _ => by unfold evalValuePSNoCall; rfl,
        fun _ _ _ _ => by unfold evalValuePS; rfl⟩
  | refAlias _ => simp [constValToValue] at hcv
  | thisRef => simp [constValToValue] at hcv

/-! ### Non-nesting `bindings` invariance (fast explicit case-split, zero `repeat split`) -/

private theorem except_bind_ok {α β : Type} {e : EvalResult α} {f : α → EvalResult β} {b : β}
    (h : (Bind.bind e f) = .ok b) : ∃ a, e = .ok a ∧ f a = .ok b := by
  cases e with
  | error _ => cases h
  | ok a => exact ⟨a, rfl, h⟩

private theorem foldl_setProp_bindings_shadow (s : State) :
    ∀ (xs : List (String × Value)),
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s).bindings = s.bindings ∧
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s).shadowedIters = s.shadowedIters
  | [] => ⟨rfl, rfl⟩
  | (nm, val) :: rest => by
      simp only [List.foldl_cons]
      exact foldl_setProp_bindings_shadow (s.setProp nm val) rest

theorem evalValue_bindings_shadow_eq_nonNest (v : ANFValue) (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (h : evalValue s v = .ok (val, s')) :
    s'.bindings = s.bindings ∧ s'.shadowedIters = s.shadowedIters := by
  cases v with
  | ifVal c t e r => exact absurd rfl (hNoIf c t e r)
  | loop n b iv st sp => exact absurd rfl (hNoLoop n b iv st sp)
  | loadParam n =>
      unfold evalValue at h
      cases h1 : s.lookupParam n <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadProp n =>
      unfold evalValue at h
      cases h1 : s.lookupProp n <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadConst c =>
      cases c with
      | int _ | bool _ | bytes _ | thisRef => unfold evalValue at h; cases h; exact ⟨rfl, rfl⟩
      | refAlias _ =>
          unfold evalValue at h
          obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | binOp _ _ _ _ =>
      unfold evalValue at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | unaryOp _ _ _ =>
      unfold evalValue at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | call _ _ =>
      unfold evalValue at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨ov, _, h⟩ := except_bind_ok h
      cases ov <;> cases h; exact ⟨rfl, rfl⟩
  | methodCall _ _ _ => unfold evalValue at h; cases h
  | assert _ =>
      unfold evalValue at h
      obtain ⟨v0, _, h⟩ := except_bind_ok h
      cases v0 with
      | vBool b => cases b <;> cases h; exact ⟨rfl, rfl⟩
      | _ => cases h
  | updateProp _ _ =>
      unfold evalValue at h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | getStateScript | deserializeState _ | rawScript _ _ _ =>
      unfold evalValue at h; cases h; exact ⟨rfl, rfl⟩
  | checkPreimage _ _ _ =>
      unfold evalValue at h
      obtain ⟨pv, _, h⟩ := except_bind_ok h
      cases h1 : pv.asBytes? <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ =>
      unfold evalValue at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | arrayLiteral _ =>
      unfold evalValue at h
      obtain ⟨vs, _, h⟩ := except_bind_ok h
      split at h <;> cases h <;> exact ⟨rfl, rfl⟩

theorem evalValue_bindings_eq_nonNest (v : ANFValue) (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (h : evalValue s v = .ok (val, s')) :
    s'.bindings = s.bindings :=
  (evalValue_bindings_shadow_eq_nonNest v s s' val hNoIf hNoLoop h).1

theorem evalValueP_bindings_shadow_eq_nonNest (ms : List ANFMethod) (v : ANFValue) (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (h : evalValueP ms s v = .ok (val, s')) :
    s'.bindings = s.bindings ∧ s'.shadowedIters = s.shadowedIters := by
  cases v with
  | ifVal c t e r => exact absurd rfl (hNoIf c t e r)
  | loop n b iv st sp => exact absurd rfl (hNoLoop n b iv st sp)
  | methodCall obj m args =>
      unfold evalValueP evalMethodCall at h
      cases hM : lookupMethod ms m with
      | none => simp [hM] at h
      | some cm =>
          simp only [hM] at h
          obtain ⟨_, _, h⟩ := except_bind_ok h
          obtain ⟨co, _, h⟩ := except_bind_ok h
          cases hL : cm.body.getLast? with
          | none => simp [hL] at h
          | some b =>
              simp only [hL] at h
              cases hB : co.lookupBinding b.name <;> simp [hB, Pure.pure, Except.pure] at h
              obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadParam n =>
      unfold evalValueP at h; cases h1 : s.lookupParam n <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadProp n =>
      unfold evalValueP at h; cases h1 : s.lookupProp n <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadConst c =>
      cases c with
      | int _ | bool _ | bytes _ | thisRef => unfold evalValueP at h; cases h; exact ⟨rfl, rfl⟩
      | refAlias _ => unfold evalValueP at h; obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | binOp _ _ _ _ =>
      unfold evalValueP at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | unaryOp _ _ _ =>
      unfold evalValueP at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | call _ _ =>
      unfold evalValueP at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨ov, _, h⟩ := except_bind_ok h
      cases ov <;> cases h; exact ⟨rfl, rfl⟩
  | assert _ =>
      unfold evalValueP at h
      obtain ⟨v0, _, h⟩ := except_bind_ok h
      cases v0 with
      | vBool b => cases b <;> cases h; exact ⟨rfl, rfl⟩
      | _ => cases h
  | updateProp _ _ =>
      unfold evalValueP at h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | getStateScript | deserializeState _ | rawScript _ _ _ =>
      unfold evalValueP at h; cases h; exact ⟨rfl, rfl⟩
  | checkPreimage _ _ _ =>
      unfold evalValueP at h
      obtain ⟨pv, _, h⟩ := except_bind_ok h
      cases h1 : pv.asBytes? <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ =>
      unfold evalValueP at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | arrayLiteral _ =>
      unfold evalValueP at h
      obtain ⟨vs, _, h⟩ := except_bind_ok h
      split at h <;> cases h <;> exact ⟨rfl, rfl⟩

theorem evalValueP_bindings_eq_nonNest (ms : List ANFMethod) (v : ANFValue) (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (h : evalValueP ms s v = .ok (val, s')) :
    s'.bindings = s.bindings :=
  (evalValueP_bindings_shadow_eq_nonNest ms v s s' val hNoIf hNoLoop h).1

theorem evalValuePSNoCall_bindings_shadow_eq_nonNest (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (v : ANFValue) (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (h : evalValuePSNoCall props uc cp s v = .ok (val, s')) :
    s'.bindings = s.bindings ∧ s'.shadowedIters = s.shadowedIters := by
  cases v with
  | ifVal c t e r => exact absurd rfl (hNoIf c t e r)
  | loop n b iv st sp => exact absurd rfl (hNoLoop n b iv st sp)
  | arrayLiteral elems =>
      unfold evalValuePSNoCall at h
      exact evalValueP_bindings_shadow_eq_nonNest [] (.arrayLiteral elems) s s' val
        (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) h
  | loadParam n =>
      unfold evalValuePSNoCall at h; cases h1 : s.lookupParam n <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadProp n =>
      unfold evalValuePSNoCall at h; cases h1 : s.lookupProp n <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadConst c =>
      cases c with
      | int _ | bool _ | bytes _ | thisRef => unfold evalValuePSNoCall at h; cases h; exact ⟨rfl, rfl⟩
      | refAlias _ => unfold evalValuePSNoCall at h; obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | binOp _ _ _ _ =>
      unfold evalValuePSNoCall at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | unaryOp _ _ _ =>
      unfold evalValuePSNoCall at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | call _ _ =>
      unfold evalValuePSNoCall at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨ov, _, h⟩ := except_bind_ok h
      cases ov <;> cases h; exact ⟨rfl, rfl⟩
  | methodCall _ _ _ => unfold evalValuePSNoCall at h; cases h
  | assert _ =>
      unfold evalValuePSNoCall at h
      obtain ⟨v0, _, h⟩ := except_bind_ok h
      cases v0 with
      | vBool b => cases b <;> cases h; exact ⟨rfl, rfl⟩
      | _ => cases h
  | updateProp _ _ =>
      unfold evalValuePSNoCall at h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | getStateScript =>
      unfold evalValuePSNoCall at h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | checkPreimage _ _ _ =>
      unfold evalValuePSNoCall at h
      obtain ⟨pv, _, h⟩ := except_bind_ok h
      cases h1 : pv.asBytes? with
      | none => simp [h1] at h
      | some bs =>
          simp only [h1] at h
          split at h
          · cases h; exact ⟨rfl, rfl⟩
          · split at h
            · obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
            · cases h; exact ⟨rfl, rfl⟩
  | deserializeState _ =>
      unfold evalValuePSNoCall at h
      obtain ⟨pv, _, h⟩ := except_bind_ok h
      cases h1 : pv.asBytes? with
      | none => simp [h1] at h
      | some bs =>
          simp only [h1] at h
          obtain ⟨decoded, _, h⟩ := except_bind_ok h
          cases h; exact foldl_setProp_bindings_shadow s decoded
  | addOutput _ _ _ =>
      unfold evalValuePSNoCall at h
      obtain ⟨satV, _, h⟩ := except_bind_ok h
      obtain ⟨svs, _, h⟩ := except_bind_ok h
      cases h1 : valueAsNum? satV with
      | none => simp [h1] at h
      | some _ =>
          simp only [h1] at h
          obtain ⟨_, _, h⟩ := except_bind_ok h
          obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | addRawOutput _ _ | addDataOutput _ _ =>
      unfold evalValuePSNoCall at h
      obtain ⟨satV, _, h⟩ := except_bind_ok h
      obtain ⟨scrV, _, h⟩ := except_bind_ok h
      cases h1 : valueAsNum? satV with
      | none => simp [h1] at h
      | some _ =>
          cases h2 : valueAsBytesNum? scrV with
          | none => simp [h1, h2] at h
          | some _ =>
              simp only [h1, h2] at h
              obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | rawScript _ _ _ => unfold evalValuePSNoCall at h; cases h; exact ⟨rfl, rfl⟩

theorem evalValuePSNoCall_bindings_eq_nonNest (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (v : ANFValue) (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (h : evalValuePSNoCall props uc cp s v = .ok (val, s')) :
    s'.bindings = s.bindings :=
  (evalValuePSNoCall_bindings_shadow_eq_nonNest props uc cp v s s' val hNoIf hNoLoop h).1

theorem evalValuePS_bindings_shadow_eq_nonNest (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (ms : List ANFMethod) (v : ANFValue) (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (h : evalValuePS props uc cp ms s v = .ok (val, s')) :
    s'.bindings = s.bindings ∧ s'.shadowedIters = s.shadowedIters := by
  cases v with
  | ifVal c t e r => exact absurd rfl (hNoIf c t e r)
  | loop n b iv st sp => exact absurd rfl (hNoLoop n b iv st sp)
  | arrayLiteral elems =>
      unfold evalValuePS at h
      exact evalValueP_bindings_shadow_eq_nonNest ms (.arrayLiteral elems) s s' val
        (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) h
  | methodCall obj m args =>
      unfold evalValuePS evalMethodCallPS at h
      cases hM : lookupMethod ms m with
      | none => simp [hM] at h
      | some cm =>
          simp only [hM] at h
          obtain ⟨_, _, h⟩ := except_bind_ok h
          obtain ⟨co, _, h⟩ := except_bind_ok h
          cases hL : cm.body.getLast? with
          | none => simp [hL] at h
          | some b =>
              simp only [hL] at h
              cases hB : co.lookupBinding b.name <;> simp [hB, Pure.pure, Except.pure] at h
              obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadParam n =>
      unfold evalValuePS at h; cases h1 : s.lookupParam n <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadProp n =>
      unfold evalValuePS at h; cases h1 : s.lookupProp n <;> simp [h1] at h; obtain ⟨_, rfl⟩ := h; exact ⟨rfl, rfl⟩
  | loadConst c =>
      cases c with
      | int _ | bool _ | bytes _ | thisRef => unfold evalValuePS at h; cases h; exact ⟨rfl, rfl⟩
      | refAlias _ => unfold evalValuePS at h; obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | binOp _ _ _ _ =>
      unfold evalValuePS at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | unaryOp _ _ _ =>
      unfold evalValuePS at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | call _ _ =>
      unfold evalValuePS at h
      obtain ⟨_, _, h⟩ := except_bind_ok h
      obtain ⟨ov, _, h⟩ := except_bind_ok h
      cases ov <;> cases h; exact ⟨rfl, rfl⟩
  | assert _ =>
      unfold evalValuePS at h
      obtain ⟨v0, _, h⟩ := except_bind_ok h
      cases v0 with
      | vBool b => cases b <;> cases h; exact ⟨rfl, rfl⟩
      | _ => cases h
  | updateProp _ _ =>
      unfold evalValuePS at h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | getStateScript =>
      unfold evalValuePS at h
      obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | checkPreimage _ _ _ =>
      unfold evalValuePS at h
      obtain ⟨pv, _, h⟩ := except_bind_ok h
      cases h1 : pv.asBytes? with
      | none => simp [h1] at h
      | some bs =>
          simp only [h1] at h
          split at h
          · cases h; exact ⟨rfl, rfl⟩
          · split at h
            · obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
            · cases h; exact ⟨rfl, rfl⟩
  | deserializeState _ =>
      unfold evalValuePS at h
      obtain ⟨pv, _, h⟩ := except_bind_ok h
      cases h1 : pv.asBytes? with
      | none => simp [h1] at h
      | some bs =>
          simp only [h1] at h
          obtain ⟨decoded, _, h⟩ := except_bind_ok h
          cases h; exact foldl_setProp_bindings_shadow s decoded
  | addOutput _ _ _ =>
      unfold evalValuePS at h
      obtain ⟨satV, _, h⟩ := except_bind_ok h
      obtain ⟨svs, _, h⟩ := except_bind_ok h
      cases h1 : valueAsNum? satV with
      | none => simp [h1] at h
      | some _ =>
          simp only [h1] at h
          obtain ⟨_, _, h⟩ := except_bind_ok h
          obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | addRawOutput _ _ | addDataOutput _ _ =>
      unfold evalValuePS at h
      obtain ⟨satV, _, h⟩ := except_bind_ok h
      obtain ⟨scrV, _, h⟩ := except_bind_ok h
      cases h1 : valueAsNum? satV with
      | none => simp [h1] at h
      | some _ =>
          cases h2 : valueAsBytesNum? scrV with
          | none => simp [h1, h2] at h
          | some _ =>
              simp only [h1, h2] at h
              obtain ⟨_, _, h⟩ := except_bind_ok h; cases h; exact ⟨rfl, rfl⟩
  | rawScript _ _ _ => unfold evalValuePS at h; cases h; exact ⟨rfl, rfl⟩

theorem evalValuePS_bindings_eq_nonNest (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (ms : List ANFMethod) (v : ANFValue) (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (h : evalValuePS props uc cp ms s v = .ok (val, s')) :
    s'.bindings = s.bindings :=
  (evalValuePS_bindings_shadow_eq_nonNest props uc cp ms v s s' val hNoIf hNoLoop h).1

/-! ### Frame lemmas: bindings NOT in `boundNames` are untouched by evaluation -/

private theorem runLoop_preserves_not_boundNames_aux (body : List ANFBinding) (iv : String)
    (hBody : ∀ s s', evalBindings s body = .ok s' → ∀ x, x ∉ boundNames body →
      s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters) :
    ∀ (cnt : Nat) (s s' : State) (cur step : Int),
      runLoop cnt body iv s cur step = .ok s' →
      ∀ x, x ∉ boundNames body →
        s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | 0, s, s', _, _, h, _, _ => by unfold runLoop at h; injection h with h; subst h; exact ⟨rfl, .refl _⟩
  | n + 1, s, s', cur, step, h, x, hx => by
      unfold runLoop at h
      cases hB : evalBindings (s.enterLoopIter iv cur) body with
      | error _ => simp [hB] at h
      | ok s1 =>
          simp only [hB] at h
          have hRec := runLoop_preserves_not_boundNames_aux body iv hBody n
            (s1.exitLoopIter iv) s' (cur + step) step h x hx
          have hStep := hBody (s.enterLoopIter iv cur) s1 hB x hx
          exact ⟨hRec.1.trans hStep.1, hRec.2.trans (State.sublist_erase_of_sublist_cons hStep.2)⟩

mutual

theorem evalValue_preserves_not_boundNames :
    ∀ (v : ANFValue) (s s' : State) (val : Value),
      evalValue s v = .ok (val, s') →
      ∀ x, x ∉ boundNamesVal v →
        s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | .ifVal cond t e res, s, s', val, h, x, hx => by
      simp only [boundNamesVal, List.mem_append, not_or] at hx
      unfold evalValue at h; simp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h
      cases h1 : lookupRef s cond with
      | error _ => simp [h1] at h
      | ok cv =>
          simp only [h1] at h
          cases cv with
          | vBool b =>
              cases b
              · cases hE : evalBindings s e with
                | error _ => simp [hE] at h
                | ok se =>
                    simp only [hE] at h
                    have hEq : s' = se := by
                      cases hGL : e.getLast? with
                      | none => simp [hGL] at h; exact h.2.symm
                      | some b =>
                          simp only [hGL] at h
                          cases hLB : se.lookupBinding b.name <;> simp [hLB] at h <;> exact h.2.symm
                    subst hEq
                    exact evalBindings_preserves_not_boundNames e s s' hE x hx.2
              · cases hT : evalBindings s t with
                | error _ => simp [hT] at h
                | ok st =>
                    simp only [hT] at h
                    have hEq : s' = st := by
                      cases hGL : t.getLast? with
                      | none => simp [hGL] at h; exact h.2.symm
                      | some b =>
                          simp only [hGL] at h
                          cases hLB : st.lookupBinding b.name <;> simp [hLB] at h <;> exact h.2.symm
                    subst hEq
                    exact evalBindings_preserves_not_boundNames t s s' hT x hx.1
          | _ => simp at h
  | .loop cnt body iv st sp, s, s', val, h, x, hx => by
      simp only [boundNamesVal] at hx
      unfold evalValue at h; simp only [Bind.bind, Except.bind] at h
      cases hL : runLoop cnt body iv s st sp with
      | error _ => simp [hL] at h
      | ok sl =>
          simp only [hL, Except.ok.injEq, Prod.mk.injEq] at h
          obtain ⟨_, rfl⟩ := h
          exact runLoop_preserves_not_boundNames_aux body iv
            (evalBindings_preserves_not_boundNames body) cnt s sl st sp hL x hx
  | .loadParam _, s, s', val, h, x, _ | .loadProp _, s, s', val, h, x, _
  | .loadConst _, s, s', val, h, x, _ | .binOp _ _ _ _, s, s', val, h, x, _
  | .unaryOp _ _ _, s, s', val, h, x, _ | .call _ _, s, s', val, h, x, _
  | .methodCall _ _ _, s, s', val, h, x, _ | .assert _, s, s', val, h, x, _
  | .updateProp _ _, s, s', val, h, x, _ | .getStateScript, s, s', val, h, x, _
  | .checkPreimage _ _ _, s, s', val, h, x, _ | .deserializeState _, s, s', val, h, x, _
  | .addOutput _ _ _, s, s', val, h, x, _ | .addRawOutput _ _, s, s', val, h, x, _
  | .addDataOutput _ _, s, s', val, h, x, _ | .arrayLiteral _, s, s', val, h, x, _
  | .rawScript _ _ _, s, s', val, h, x, _ => by
      have ⟨hb, hs⟩ := evalValue_bindings_shadow_eq_nonNest _ s s' val
        (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) h
      exact ⟨by unfold State.lookupBinding; rw [hb], by rw [hs]; exact .refl _⟩

theorem evalBindings_preserves_not_boundNames :
    ∀ (bs : List ANFBinding) (s s' : State),
      evalBindings s bs = .ok s' →
      ∀ x, x ∉ boundNames bs →
        s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | [], s, s', h, _, _ => by unfold evalBindings at h; injection h with h; subst h; exact ⟨rfl, .refl _⟩
  | .mk nm v _ :: rest, s, s', h, x, hx => by
      have hne : x ≠ nm := by intro heq; exact hx (by simp [boundNames, heq])
      have hnv : x ∉ boundNamesVal v := by intro hm; exact hx (by simp [boundNames, hm])
      have hnr : x ∉ boundNames rest := by intro hm; exact hx (by simp [boundNames, hm])
      rw [evalBindings.eq_2] at h; simp only [Bind.bind, Except.bind] at h
      cases hV : evalValue s v with
      | error _ => simp [hV] at h
      | ok p =>
          rcases p with ⟨val, s1⟩
          simp only [hV] at h
          have hRest := evalBindings_preserves_not_boundNames rest (s1.addBinding nm val) s' h x hnr
          have hVal := evalValue_preserves_not_boundNames v s s1 val hV x hnv
          have hNeB : (nm == x) = false := beq_false_of_ne (Ne.symm hne)
          refine ⟨?_, hRest.2.trans (List.filter_sublist.trans hVal.2)⟩
          rw [hRest.1, lookupBinding_addBinding, hNeB]
          simp only [Bool.false_eq_true, ↓reduceIte]
          exact hVal.1

end

/-! ### Binding-name preservation under `foldBindings` -/

theorem foldBindings_names_eq :
    ∀ (env : ConstEnv) (bs : List ANFBinding),
      (foldBindings env bs).1.map ANFBinding.name = bs.map ANFBinding.name
  | _, [] => rfl
  | env, .mk nm v src :: rest => by
      simp only [foldBindings, foldBinding, List.map_cons, ANFBinding.name]
      congr 1
      exact foldBindings_names_eq _ rest

theorem foldBindings_lastBindingName_eq (env : ConstEnv) (bs : List ANFBinding) :
    (foldBindings env bs).1.getLast?.map ANFBinding.name = bs.getLast?.map ANFBinding.name := by
  have hNames := foldBindings_names_eq env bs
  have hLast := congrArg List.getLast? hNames
  simpa [List.getLast?_map] using hLast

/-! ### `updateConstEnv` agreement helper -/

private theorem constEnvAgrees_after_foldStep
    {env1 : ConstEnv} {s s1 : State} {nm : String} {fv : ANFValue} {val : Value}
    (hEnv1 : ConstEnvAgrees env1 s1)
    (hEv : evalValue s fv = .ok (val, s1)) :
    ConstEnvAgrees (updateConstEnv env1 nm fv) (s1.addBinding nm val) := by
  unfold updateConstEnv
  cases fv with
  | loadConst c =>
      cases c with
      | int i =>
          simp [evalValue] at hEv; obtain ⟨rfl, _⟩ := hEv
          exact hEnv1.addBinding_set nm (.int i) (.vBigint i) rfl
      | bool b =>
          simp [evalValue] at hEv; obtain ⟨rfl, _⟩ := hEv
          exact hEnv1.addBinding_set nm (.bool b) (.vBool b) rfl
      | bytes bs =>
          simp [evalValue] at hEv; obtain ⟨rfl, _⟩ := hEv
          exact hEnv1.addBinding_set nm (.bytes bs) (.vBytes bs) rfl
      | refAlias t =>
          cases hT : env1.lookup t with
          | none => simp only [hT]; exact hEnv1.addBinding_delete nm val
          | some ct =>
              simp only [hT]
              have hS : s1 = s := by
                unfold evalValue at hEv
                obtain ⟨_, _, hEv⟩ := except_bind_ok hEv; cases hEv; rfl
              subst hS
              obtain ⟨vt, hvt, hRef⟩ := hEnv1.lookupRef_eq hT
              unfold evalValue at hEv
              simp only [hRef, Bind.bind, Except.bind, Pure.pure, Except.pure,
                Except.ok.injEq, Prod.mk.injEq] at hEv
              obtain ⟨rfl, _⟩ := hEv
              exact hEnv1.addBinding_set nm ct vt hvt
      | thisRef => exact hEnv1.addBinding_delete nm val
  | _ => exact hEnv1.addBinding_delete nm val

/-! ### Core `evalBindings` exact preservation under `foldBindings` -/

private theorem runLoop_foldBindings_aux (body : List ANFBinding) (iv : String)
    (bodyEnv : ConstEnv)
    (hNoIv : bodyEnv.lookup iv = none)
    (hDisj : ∀ x c, bodyEnv.lookup x = some c → x ∉ boundNames body)
    (hBody : ∀ s, ConstEnvAgrees bodyEnv s →
      evalBindings s (foldBindings bodyEnv body).1 = evalBindings s body) :
    ∀ (cnt : Nat) (s : State) (cur step : Int),
      ConstEnvAgrees bodyEnv s →
      runLoop cnt (foldBindings bodyEnv body).1 iv s cur step = runLoop cnt body iv s cur step ∧
      (∀ s', runLoop cnt body iv s cur step = .ok s' → ConstEnvAgrees bodyEnv s')
  | 0, s, _, _, h =>
      ⟨by unfold runLoop; rfl, fun s' hEv => by unfold runLoop at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | n + 1, s, cur, step, h => by
      have hWith : ConstEnvAgrees bodyEnv (s.enterLoopIter iv cur) :=
        h.enterLoopIter iv cur hNoIv
      have hStep := hBody _ hWith
      refine ⟨?_, ?_⟩
      · unfold runLoop
        dsimp only
        rw [hStep]
        cases hB : evalBindings (s.enterLoopIter iv cur) body with
        | error _ => rfl
        | ok s1 =>
            have hS1 : ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
              intro x c hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := evalBindings_preserves_not_boundNames body _ s1 hB x (hDisj x c hl)
              exact ⟨v, hv, hKeep.1.trans hb,
                State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
            exact (runLoop_foldBindings_aux body iv bodyEnv hNoIv hDisj hBody n _ (cur + step) step hS1).1
      · intro s' hEv
        unfold runLoop at hEv
        dsimp only at hEv
        cases hB : evalBindings (s.enterLoopIter iv cur) body with
        | error _ => simp [hB] at hEv
        | ok s1 =>
            simp only [hB] at hEv
            have hS1 : ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
              intro x c hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := evalBindings_preserves_not_boundNames body _ s1 hB x (hDisj x c hl)
              exact ⟨v, hv, hKeep.1.trans hb,
                State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
            exact (runLoop_foldBindings_aux body iv bodyEnv hNoIv hDisj hBody n _ (cur + step) step hS1).2 s' hEv

mutual

theorem evalValue_foldValue_eq :
    ∀ (v : ANFValue) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalValue s (foldValue env v).1 = evalValue s v ∧
      (∀ val s', evalValue s v = .ok (val, s') → ConstEnvAgrees (foldValue env v).2 s')
  | .binOp op l r rt, env, s, h => by
      have hPost : ∀ val s', evalValue s (.binOp op l r rt) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValue_bindings_shadow_eq_nonNest _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases hl : env.lookup l with
      | none => exact ⟨rfl, hPost⟩
      | some lc =>
          cases hr : env.lookup r with
          | none => exact ⟨rfl, hPost⟩
          | some rc =>
              cases hf : foldBinOp op lc rc rt with
              | none => simp only [hf]; exact ⟨trivial, hPost⟩
              | some res =>
                  simp only [hf]
                  obtain ⟨lv, hlv, hRefL⟩ := h.lookupRef_eq hl
                  obtain ⟨rv, hrv, hRefR⟩ := h.lookupRef_eq hr
                  obtain ⟨v, hv, hBin⟩ := evalBinOp_foldBinOp op lc rc res rt lv rv hlv hrv hf
                  refine ⟨?_, hPost⟩
                  rw [(eval_loadConst_of_constValToValue s hv).1]
                  simp [evalValue, hRefL, hRefR, hBin, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .unaryOp op o rt, env, s, h => by
      have hPost : ∀ val s', evalValue s (.unaryOp op o rt) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValue_bindings_shadow_eq_nonNest _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases ho : env.lookup o with
      | none => exact ⟨rfl, hPost⟩
      | some oc =>
          cases hf : foldUnaryOp op oc rt with
          | none => simp only [hf]; exact ⟨trivial, hPost⟩
          | some res =>
              simp only [hf]
              obtain ⟨ov, hov, hRefO⟩ := h.lookupRef_eq ho
              obtain ⟨v, hv, hUn⟩ := evalUnaryOp_foldUnaryOp op oc res rt ov hov hf
              refine ⟨?_, hPost⟩
              rw [(eval_loadConst_of_constValToValue s hv).1]
              simp [evalValue, hRefO, hUn, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .call func args, env, s, h => by
      have hPost : ∀ val s', evalValue s (.call func args) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValue_bindings_shadow_eq_nonNest _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases ha : lookupAllConsts env args with
      | none => exact ⟨rfl, hPost⟩
      | some cs =>
          cases hf : foldBuiltinCall func cs with
          | none => simp only [hf]; exact ⟨trivial, hPost⟩
          | some res =>
              simp only [hf]
              obtain ⟨vs, hMap, hRefs⟩ := h.lookupAllConsts_mapM ha
              obtain ⟨v, hv, hCall⟩ := callBuiltin_foldBuiltinCall func cs res vs hMap hf s.txCtx
              refine ⟨?_, hPost⟩
              rw [(eval_loadConst_of_constValToValue s hv).1]
              simp [evalValue, hRefs, hCall, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .ifVal cond t e res, env, s, h => by
      simp only [foldValue]
      have hLastT := foldBindings_lastBindingName_eq env t
      have hLastE := foldBindings_lastBindingName_eq env e
      have hEq : evalValue s (.ifVal cond (foldBindings env t).1 (foldBindings env e).1 res) =
                 evalValue s (.ifVal cond t e res) := by
        unfold evalValue
        cases lookupRef s cond with
        | error _ => rfl
        | ok cv =>
            cases cv with
            | vBool b =>
                cases b
                · simp only [Bind.bind, Except.bind]
                  rw [(evalBindings_foldBindings_eq e env s h).1]
                  cases evalBindings s e with
                  | error _ => rfl
                  | ok se =>
                      cases hLE1 : (foldBindings env e).1.getLast? <;> cases hLE2 : e.getLast?
                      · rfl
                      · simp [hLE1, hLE2] at hLastE
                      · simp [hLE1, hLE2] at hLastE
                      · simp [hLE1, hLE2] at hLastE; simp [hLastE]
                · simp only [Bind.bind, Except.bind]
                  rw [(evalBindings_foldBindings_eq t env s h).1]
                  cases evalBindings s t with
                  | error _ => rfl
                  | ok st =>
                      cases hLT1 : (foldBindings env t).1.getLast? <;> cases hLT2 : t.getLast?
                      · rfl
                      · simp [hLT1, hLT2] at hLastT
                      · simp [hLT1, hLT2] at hLastT
                      · simp [hLT1, hLT2] at hLastT; simp [hLastT]
            | _ => rfl
      refine ⟨hEq, fun val s' hEv => ?_⟩
      intro x c hl
      rw [ConstEnv.lookup_deleteMany, ConstEnv.lookup_deleteMany] at hl
      cases hCe : (boundNames e).contains x with
      | true => simp only [hCe, ↓reduceIte] at hl; cases hl
      | false =>
          cases hCt : (boundNames t).contains x with
          | true => simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl; cases hl
          | false =>
              simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hNotT : x ∉ boundNames t := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCt; cases hCt
              have hNotE : x ∉ boundNames e := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCe; cases hCe
              have hKeep := evalValue_preserves_not_boundNames (.ifVal cond t e res) s s' val hEv x
                (by simp [boundNamesVal, hNotT, hNotE])
              exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | .loop cnt body iv st sp, env, s, h => by
      simp only [foldValue]
      have hBodyEnv : ConstEnvAgrees ((env.deleteMany (boundNames body)).delete iv) s :=
        (h.of_deleteMany (boundNames body)).of_delete iv
      have hNoIv : ((env.deleteMany (boundNames body)).delete iv).lookup iv = none := by
        rw [ConstEnv.lookup_delete]; simp
      have hDisj : ∀ x c, ((env.deleteMany (boundNames body)).delete iv).lookup x = some c → x ∉ boundNames body := by
        intro x c hl hm
        rw [ConstEnv.lookup_delete] at hl
        split at hl
        · cases hl
        · rw [ConstEnv.lookup_deleteMany, List.contains_iff_mem.mpr hm] at hl
          simp at hl
      have hRun := runLoop_foldBindings_aux body iv ((env.deleteMany (boundNames body)).delete iv) hNoIv hDisj
        (fun s0 h0 => (evalBindings_foldBindings_eq body _ s0 h0).1) cnt s st sp hBodyEnv
      have hEq : evalValue s (.loop cnt (foldBindings ((env.deleteMany (boundNames body)).delete iv) body).1 iv st sp) =
                 evalValue s (.loop cnt body iv st sp) := by
        unfold evalValue
        simp only [Bind.bind, Except.bind]
        rw [hRun.1]
      refine ⟨hEq, fun val s' hEv => ?_⟩
      unfold evalValue at hEv; simp only [Bind.bind, Except.bind] at hEv
      cases hL : runLoop cnt body iv s st sp with
      | error _ => simp [hL] at hEv
      | ok sl =>
          simp only [hL, Except.ok.injEq, Prod.mk.injEq] at hEv
          obtain ⟨_, rfl⟩ := hEv
          intro x c hl
          rw [ConstEnv.lookup_deleteMany] at hl
          cases hCb : (boundNames body).contains x with
          | true => simp only [hCb, ↓reduceIte] at hl; cases hl
          | false =>
              simp only [hCb, Bool.false_eq_true, ↓reduceIte] at hl
              have hNotB : x ∉ boundNames body := by
                intro hm; rw [List.contains_iff_mem.mpr hm] at hCb; cases hCb
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := runLoop_preserves_not_boundNames_aux body iv
                (evalBindings_preserves_not_boundNames body) cnt s sl st sp hL x hNotB
              exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | .loadParam _, env, s, h | .loadProp _, env, s, h | .loadConst _, env, s, h
  | .methodCall _ _ _, env, s, h | .assert _, env, s, h | .updateProp _ _, env, s, h
  | .getStateScript, env, s, h | .checkPreimage _ _ _, env, s, h
  | .deserializeState _, env, s, h | .addOutput _ _ _, env, s, h
  | .addRawOutput _ _, env, s, h | .addDataOutput _ _, env, s, h
  | .arrayLiteral _, env, s, h | .rawScript _ _ _, env, s, h =>
      ⟨rfl, fun val s' hEv => h.of_bindings_shadow_pair (evalValue_bindings_shadow_eq_nonNest _ s s' val
        (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩

theorem evalBindings_foldBindings_eq :
    ∀ (bs : List ANFBinding) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalBindings s (foldBindings env bs).1 = evalBindings s bs ∧
      (∀ s', evalBindings s bs = .ok s' → ConstEnvAgrees (foldBindings env bs).2 s')
  | [], env, s, h =>
      ⟨rfl, fun s' hEv => by unfold evalBindings at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | .mk nm v src :: rest, env, s, h => by
      simp only [foldBindings, foldBinding]
      have hV := evalValue_foldValue_eq v env s h
      have hEq : evalBindings s (.mk nm (foldValue env v).1 src :: (foldBindings (updateConstEnv (foldValue env v).2 nm (foldValue env v).1) rest).1) =
                 evalBindings s (.mk nm v src :: rest) := by
        rw [evalBindings.eq_2, evalBindings.eq_2]
        simp only [Bind.bind, Except.bind, hV.1]
        cases hEvV : evalValue s v with
        | error _ => rfl
        | ok p =>
            rcases p with ⟨val, s1⟩
            have hEnv1 := hV.2 val s1 hEvV
            have hEnv2 := constEnvAgrees_after_foldStep (nm := nm) hEnv1 (hV.1.trans hEvV)
            exact (evalBindings_foldBindings_eq rest _ (s1.addBinding nm val) hEnv2).1
      refine ⟨hEq, fun s' hEv => ?_⟩
      rw [evalBindings.eq_2] at hEv; simp only [Bind.bind, Except.bind] at hEv
      cases hEvV : evalValue s v with
      | error _ => simp [hEvV] at hEv
      | ok p =>
          rcases p with ⟨val, s1⟩
          simp only [hEvV] at hEv
          have hEnv1 := hV.2 val s1 hEvV
          have hEnv2 := constEnvAgrees_after_foldStep (nm := nm) hEnv1 (hV.1.trans hEvV)
          exact (evalBindings_foldBindings_eq rest _ (s1.addBinding nm val) hEnv2).2 s' hEv

end

/-- **Unconditional exact preservation of `ANF.Eval.evalBindings` under `foldMethod`.** -/
theorem evalBindings_foldMethod_eq (m : ANFMethod) (s : State) :
    evalBindings s (foldMethod m).body = evalBindings s m.body :=
  (evalBindings_foldBindings_eq m.body ConstEnv.empty s (ConstEnvAgrees.empty s)).1

/-! ### `lookupMethod` & `evalMethodCall` preservation under `foldConstants` -/

theorem lookupMethod_foldConstants :
    ∀ (ms : List ANFMethod) (name : String),
      lookupMethod (ms.map foldMethod) name = (lookupMethod ms name).map foldMethod
  | [], _ => rfl
  | m :: rest, name => by
      unfold lookupMethod
      simp only [List.map_cons, List.find?_cons]
      have hNm : (foldMethod m).name = m.name := rfl
      rw [hNm]
      cases (m.name == name) with
      | true => rfl
      | false => exact lookupMethod_foldConstants rest name

theorem evalMethodCall_foldConstants_eq (p : ANFProgram) (s : State)
    (obj method : String) (args : List String) :
    evalMethodCall (foldConstants p).methods s obj method args =
    evalMethodCall p.methods s obj method args := by
  unfold evalMethodCall foldConstants
  dsimp only
  rw [lookupMethod_foldConstants]
  cases lookupMethod p.methods method with
  | none => rfl
  | some m =>
      simp only [Option.map_some, foldMethod, Bind.bind, Except.bind]
      cases bindCallArgs s args (m.params.map (·.name)) with
      | error _ => rfl
      | ok boundParams =>
          dsimp only
          rw [(evalBindings_foldBindings_eq m.body ConstEnv.empty _ (ConstEnvAgrees.empty _)).1]
          cases evalBindings { params := boundParams, props := s.props, txCtx := s.txCtx } m.body with
          | error _ => rfl
          | ok calleeOut =>
              have hLast := foldBindings_lastBindingName_eq ConstEnv.empty m.body
              cases hL1 : (foldBindings ConstEnv.empty m.body).1.getLast? <;>
              cases hL2 : m.body.getLast?
              · rfl
              · simp [hL1, hL2] at hLast
              · simp [hL1, hL2] at hLast
              · simp [hL1, hL2] at hLast; simp [hLast]

/-! ### Part 2b: Program-Aware (`evalBindingsP`) & Stateful (`evalBindingsPS`) Exact Preservation -/

private theorem runLoopP_preserves_not_boundNames_aux (ms : List ANFMethod)
    (body : List ANFBinding) (iv : String)
    (hBody : ∀ s s', evalBindingsP ms s body = .ok s' →
      ∀ x, x ∉ boundNames body → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters) :
    ∀ (cnt : Nat) (s s' : State) (cur step : Int),
      runLoopP ms cnt body iv s cur step = .ok s' →
      ∀ x, x ∉ boundNames body → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | 0, s, s', _, _, h, _, _ => by unfold runLoopP at h; injection h with h; subst h; exact ⟨rfl, .refl _⟩
  | n + 1, s, s', cur, step, h, x, hx => by
      unfold runLoopP at h
      cases hB : evalBindingsP ms (s.enterLoopIter iv cur) body with
      | error _ => simp [hB] at h
      | ok s1 =>
          simp only [hB] at h
          have hRec := runLoopP_preserves_not_boundNames_aux ms body iv hBody n
            (s1.exitLoopIter iv) s' (cur + step) step h x hx
          have hStep := hBody (s.enterLoopIter iv cur) s1 hB x hx
          exact ⟨hRec.1.trans hStep.1, hRec.2.trans (State.sublist_erase_of_sublist_cons hStep.2)⟩

mutual

theorem evalValueP_preserves_not_boundNames (ms : List ANFMethod) :
    ∀ (v : ANFValue) (s s' : State) (val : Value),
      evalValueP ms s v = .ok (val, s') →
      ∀ x, x ∉ boundNamesVal v → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | .ifVal cond t e res, s, s', val, h, x, hx => by
      simp only [boundNamesVal, List.mem_append, not_or] at hx
      unfold evalValueP at h; simp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h
      cases h1 : lookupRef s cond with
      | error _ => simp [h1] at h
      | ok cv =>
          simp only [h1] at h
          cases cv with
          | vBool b =>
              cases b
              · cases hE : evalBindingsP ms s e with
                | error _ => simp [hE] at h
                | ok se =>
                    simp only [hE] at h
                    have hEq : s' = se := by
                      cases hGL : e.getLast? with
                      | none => simp [hGL] at h; exact h.2.symm
                      | some b =>
                          simp only [hGL] at h
                          cases hLB : se.lookupBinding b.name <;> simp [hLB] at h <;> exact h.2.symm
                    subst hEq
                    exact evalBindingsP_preserves_not_boundNames ms e s s' hE x hx.2
              · cases hT : evalBindingsP ms s t with
                | error _ => simp [hT] at h
                | ok st =>
                    simp only [hT] at h
                    have hEq : s' = st := by
                      cases hGL : t.getLast? with
                      | none => simp [hGL] at h; exact h.2.symm
                      | some b =>
                          simp only [hGL] at h
                          cases hLB : st.lookupBinding b.name <;> simp [hLB] at h <;> exact h.2.symm
                    subst hEq
                    exact evalBindingsP_preserves_not_boundNames ms t s s' hT x hx.1
          | _ => simp at h
  | .loop cnt body iv st sp, s, s', val, h, x, hx => by
      simp only [boundNamesVal] at hx
      unfold evalValueP at h; simp only [Bind.bind, Except.bind] at h
      cases hL : runLoopP ms cnt body iv s st sp with
      | error _ => simp [hL] at h
      | ok sl =>
          simp only [hL, Except.ok.injEq, Prod.mk.injEq] at h
          obtain ⟨_, rfl⟩ := h
          exact runLoopP_preserves_not_boundNames_aux ms body iv
            (evalBindingsP_preserves_not_boundNames ms body) cnt s sl st sp hL x hx
  | .loadParam _, s, s', val, h, x, _ | .loadProp _, s, s', val, h, x, _
  | .loadConst _, s, s', val, h, x, _ | .binOp _ _ _ _, s, s', val, h, x, _
  | .unaryOp _ _ _, s, s', val, h, x, _ | .call _ _, s, s', val, h, x, _
  | .methodCall _ _ _, s, s', val, h, x, _ | .assert _, s, s', val, h, x, _
  | .updateProp _ _, s, s', val, h, x, _ | .getStateScript, s, s', val, h, x, _
  | .checkPreimage _ _ _, s, s', val, h, x, _ | .deserializeState _, s, s', val, h, x, _
  | .addOutput _ _ _, s, s', val, h, x, _ | .addRawOutput _ _, s, s', val, h, x, _
  | .addDataOutput _ _, s, s', val, h, x, _ | .arrayLiteral _, s, s', val, h, x, _
  | .rawScript _ _ _, s, s', val, h, x, _ => by
      have ⟨hb, hs⟩ := evalValueP_bindings_shadow_eq_nonNest ms _ s s' val
        (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) h
      exact ⟨by unfold State.lookupBinding; rw [hb], by rw [hs]; exact .refl _⟩

theorem evalBindingsP_preserves_not_boundNames (ms : List ANFMethod) :
    ∀ (bs : List ANFBinding) (s s' : State),
      evalBindingsP ms s bs = .ok s' →
      ∀ x, x ∉ boundNames bs → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | [], s, s', h, _, _ => by unfold evalBindingsP at h; injection h with h; subst h; exact ⟨rfl, .refl _⟩
  | .mk nm v _ :: rest, s, s', h, x, hx => by
      have hne : x ≠ nm := by intro heq; exact hx (by simp [boundNames, heq])
      have hnv : x ∉ boundNamesVal v := by intro hm; exact hx (by simp [boundNames, hm])
      have hnr : x ∉ boundNames rest := by intro hm; exact hx (by simp [boundNames, hm])
      rw [evalBindingsP.eq_2] at h; simp only [Bind.bind, Except.bind] at h
      cases hV : evalValueP ms s v with
      | error _ => simp [hV] at h
      | ok p =>
          rcases p with ⟨val, s1⟩
          simp only [hV] at h
          have hRest := evalBindingsP_preserves_not_boundNames ms rest (s1.addBinding nm val) s' h x hnr
          have hVal := evalValueP_preserves_not_boundNames ms v s s1 val hV x hnv
          have hNeB : (nm == x) = false := beq_false_of_ne (Ne.symm hne)
          refine ⟨?_, hRest.2.trans (List.filter_sublist.trans hVal.2)⟩
          rw [hRest.1, lookupBinding_addBinding, hNeB]
          simp only [Bool.false_eq_true, ↓reduceIte]
          exact hVal.1

end

private theorem constEnvAgrees_after_foldStepP
    {ms : List ANFMethod} {env1 : ConstEnv} {s s1 : State} {nm : String} {fv : ANFValue} {val : Value}
    (hEnv1 : ConstEnvAgrees env1 s1)
    (hEv : evalValueP ms s fv = .ok (val, s1)) :
    ConstEnvAgrees (updateConstEnv env1 nm fv) (s1.addBinding nm val) := by
  unfold updateConstEnv
  cases fv with
  | loadConst c =>
      cases c with
      | int i =>
          unfold evalValueP at hEv; cases hEv
          exact hEnv1.addBinding_set nm (.int i) (.vBigint i) rfl
      | bool b =>
          unfold evalValueP at hEv; cases hEv
          exact hEnv1.addBinding_set nm (.bool b) (.vBool b) rfl
      | bytes bs =>
          unfold evalValueP at hEv; cases hEv
          exact hEnv1.addBinding_set nm (.bytes bs) (.vBytes bs) rfl
      | refAlias t =>
          cases hT : env1.lookup t with
          | none => simp only [hT]; exact hEnv1.addBinding_delete nm val
          | some ct =>
              simp only [hT]
              have hS : s1 = s := by
                unfold evalValueP at hEv
                obtain ⟨_, _, hEv⟩ := except_bind_ok hEv; cases hEv; rfl
              subst hS
              obtain ⟨vt, hvt, hRef⟩ := hEnv1.lookupRef_eq hT
              unfold evalValueP at hEv
              simp only [hRef, Bind.bind, Except.bind, Pure.pure, Except.pure,
                Except.ok.injEq, Prod.mk.injEq] at hEv
              obtain ⟨rfl, _⟩ := hEv
              exact hEnv1.addBinding_set nm ct vt hvt
      | thisRef => exact hEnv1.addBinding_delete nm val
  | _ => exact hEnv1.addBinding_delete nm val

private theorem runLoopP_foldBindings_aux (p : ANFProgram)
    (body : List ANFBinding) (iv : String) (bodyEnv : ConstEnv)
    (hNoIv : bodyEnv.lookup iv = none)
    (hDisj : ∀ x c, bodyEnv.lookup x = some c → x ∉ boundNames body)
    (hBody : ∀ s, ConstEnvAgrees bodyEnv s →
      evalBindingsP (foldConstants p).methods s (foldBindings bodyEnv body).1 =
      evalBindingsP p.methods s body) :
    ∀ (cnt : Nat) (s : State) (cur step : Int),
      ConstEnvAgrees bodyEnv s →
      runLoopP (foldConstants p).methods cnt (foldBindings bodyEnv body).1 iv s cur step =
      runLoopP p.methods cnt body iv s cur step ∧
      (∀ s', runLoopP p.methods cnt body iv s cur step = .ok s' → ConstEnvAgrees bodyEnv s')
  | 0, s, _, _, h =>
      ⟨by unfold runLoopP; rfl, fun s' hEv => by unfold runLoopP at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | n + 1, s, cur, step, h => by
      have hWith : ConstEnvAgrees bodyEnv (s.enterLoopIter iv cur) :=
        h.enterLoopIter iv cur hNoIv
      have hStep := hBody _ hWith
      refine ⟨?_, ?_⟩
      · unfold runLoopP
        dsimp only
        rw [hStep]
        cases hB : evalBindingsP p.methods (s.enterLoopIter iv cur) body with
        | error _ => rfl
        | ok s1 =>
            have hS1 : ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
              intro x c hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := evalBindingsP_preserves_not_boundNames p.methods body _ s1 hB x (hDisj x c hl)
              exact ⟨v, hv, hKeep.1.trans hb,
                State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
            exact (runLoopP_foldBindings_aux p body iv bodyEnv hNoIv hDisj hBody n _ (cur + step) step hS1).1
      · intro s' hEv
        unfold runLoopP at hEv
        dsimp only at hEv
        cases hB : evalBindingsP p.methods (s.enterLoopIter iv cur) body with
        | error _ => simp [hB] at hEv
        | ok s1 =>
            simp only [hB] at hEv
            have hS1 : ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
              intro x c hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := evalBindingsP_preserves_not_boundNames p.methods body _ s1 hB x (hDisj x c hl)
              exact ⟨v, hv, hKeep.1.trans hb,
                State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
            exact (runLoopP_foldBindings_aux p body iv bodyEnv hNoIv hDisj hBody n _ (cur + step) step hS1).2 s' hEv

mutual

theorem evalValueP_foldValue_eq (p : ANFProgram) :
    ∀ (v : ANFValue) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalValueP (foldConstants p).methods s (foldValue env v).1 = evalValueP p.methods s v ∧
      (∀ val s', evalValueP p.methods s v = .ok (val, s') → ConstEnvAgrees (foldValue env v).2 s')
  | .binOp op l r rt, env, s, h => by
      have hPost : ∀ val s', evalValueP p.methods s (.binOp op l r rt) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValueP_bindings_shadow_eq_nonNest _ _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases hl : env.lookup l with
      | none => exact ⟨by unfold evalValueP; rfl, hPost⟩
      | some lc =>
          cases hr : env.lookup r with
          | none => exact ⟨by unfold evalValueP; rfl, hPost⟩
          | some rc =>
              cases hf : foldBinOp op lc rc rt with
              | none => simp only [hf]; exact ⟨by unfold evalValueP; rfl, hPost⟩
              | some res =>
                  simp only [hf]
                  obtain ⟨lv, hlv, hRefL⟩ := h.lookupRef_eq hl
                  obtain ⟨rv, hrv, hRefR⟩ := h.lookupRef_eq hr
                  obtain ⟨v, hv, hBin⟩ := evalBinOp_foldBinOp op lc rc res rt lv rv hlv hrv hf
                  refine ⟨?_, hPost⟩
                  rw [(eval_loadConst_of_constValToValue s hv).2.1]
                  simp [evalValueP, hRefL, hRefR, hBin, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .unaryOp op o rt, env, s, h => by
      have hPost : ∀ val s', evalValueP p.methods s (.unaryOp op o rt) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValueP_bindings_shadow_eq_nonNest _ _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases ho : env.lookup o with
      | none => exact ⟨by unfold evalValueP; rfl, hPost⟩
      | some oc =>
          cases hf : foldUnaryOp op oc rt with
          | none => simp only [hf]; exact ⟨by unfold evalValueP; rfl, hPost⟩
          | some res =>
              simp only [hf]
              obtain ⟨ov, hov, hRefO⟩ := h.lookupRef_eq ho
              obtain ⟨v, hv, hUn⟩ := evalUnaryOp_foldUnaryOp op oc res rt ov hov hf
              refine ⟨?_, hPost⟩
              rw [(eval_loadConst_of_constValToValue s hv).2.1]
              simp [evalValueP, hRefO, hUn, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .call func args, env, s, h => by
      have hPost : ∀ val s', evalValueP p.methods s (.call func args) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValueP_bindings_shadow_eq_nonNest _ _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases ha : lookupAllConsts env args with
      | none => exact ⟨by unfold evalValueP; rfl, hPost⟩
      | some cs =>
          cases hf : foldBuiltinCall func cs with
          | none => simp only [hf]; exact ⟨by unfold evalValueP; rfl, hPost⟩
          | some res =>
              simp only [hf]
              obtain ⟨vs, hMap, hRefs⟩ := h.lookupAllConsts_mapM ha
              obtain ⟨v, hv, hCall⟩ := callBuiltin_foldBuiltinCall func cs res vs hMap hf s.txCtx
              refine ⟨?_, hPost⟩
              rw [(eval_loadConst_of_constValToValue s hv).2.1]
              simp [evalValueP, hRefs, hCall, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .methodCall obj method args, env, s, h =>
      ⟨by unfold foldValue evalValueP; exact evalMethodCall_foldConstants_eq p s obj method args,
       fun val s' hEv => h.of_bindings_shadow_pair (evalValueP_bindings_shadow_eq_nonNest _ _ s s' val
         (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩
  | .ifVal cond t e res, env, s, h => by
      simp only [foldValue]
      have hLastT := foldBindings_lastBindingName_eq env t
      have hLastE := foldBindings_lastBindingName_eq env e
      have hEq : evalValueP (foldConstants p).methods s (.ifVal cond (foldBindings env t).1 (foldBindings env e).1 res) =
                 evalValueP p.methods s (.ifVal cond t e res) := by
        unfold evalValueP
        cases lookupRef s cond with
        | error _ => rfl
        | ok cv =>
            cases cv with
            | vBool b =>
                cases b
                · simp only [Bind.bind, Except.bind]
                  rw [(evalBindingsP_foldBindings_eq p e env s h).1]
                  cases evalBindingsP p.methods s e with
                  | error _ => rfl
                  | ok se =>
                      cases hLE1 : (foldBindings env e).1.getLast? <;> cases hLE2 : e.getLast?
                      · rfl
                      · simp [hLE1, hLE2] at hLastE
                      · simp [hLE1, hLE2] at hLastE
                      · simp [hLE1, hLE2] at hLastE; simp [hLastE]
                · simp only [Bind.bind, Except.bind]
                  rw [(evalBindingsP_foldBindings_eq p t env s h).1]
                  cases evalBindingsP p.methods s t with
                  | error _ => rfl
                  | ok st =>
                      cases hLT1 : (foldBindings env t).1.getLast? <;> cases hLT2 : t.getLast?
                      · rfl
                      · simp [hLT1, hLT2] at hLastT
                      · simp [hLT1, hLT2] at hLastT
                      · simp [hLT1, hLT2] at hLastT; simp [hLastT]
            | _ => rfl
      refine ⟨hEq, fun val s' hEv => ?_⟩
      intro x c hl
      rw [ConstEnv.lookup_deleteMany, ConstEnv.lookup_deleteMany] at hl
      cases hCe : (boundNames e).contains x with
      | true => simp only [hCe, ↓reduceIte] at hl; cases hl
      | false =>
          cases hCt : (boundNames t).contains x with
          | true => simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl; cases hl
          | false =>
              simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hNotT : x ∉ boundNames t := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCt; cases hCt
              have hNotE : x ∉ boundNames e := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCe; cases hCe
              have hKeep := evalValueP_preserves_not_boundNames p.methods (.ifVal cond t e res) s s' val hEv x
                (by simp [boundNamesVal, hNotT, hNotE])
              exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | .loop cnt body iv st sp, env, s, h => by
      simp only [foldValue]
      have hBodyEnv : ConstEnvAgrees ((env.deleteMany (boundNames body)).delete iv) s :=
        (h.of_deleteMany (boundNames body)).of_delete iv
      have hNoIv : ((env.deleteMany (boundNames body)).delete iv).lookup iv = none := by
        rw [ConstEnv.lookup_delete]; simp
      have hDisj : ∀ x c, ((env.deleteMany (boundNames body)).delete iv).lookup x = some c → x ∉ boundNames body := by
        intro x c hl hm
        rw [ConstEnv.lookup_delete] at hl
        split at hl
        · cases hl
        · rw [ConstEnv.lookup_deleteMany, List.contains_iff_mem.mpr hm] at hl
          simp at hl
      have hRun := runLoopP_foldBindings_aux p body iv ((env.deleteMany (boundNames body)).delete iv) hNoIv hDisj
        (fun s0 h0 => (evalBindingsP_foldBindings_eq p body _ s0 h0).1) cnt s st sp hBodyEnv
      have hEq : evalValueP (foldConstants p).methods s (.loop cnt (foldBindings ((env.deleteMany (boundNames body)).delete iv) body).1 iv st sp) =
                 evalValueP p.methods s (.loop cnt body iv st sp) := by
        unfold evalValueP
        simp only [Bind.bind, Except.bind]
        rw [hRun.1]
      refine ⟨hEq, fun val s' hEv => ?_⟩
      unfold evalValueP at hEv; simp only [Bind.bind, Except.bind] at hEv
      cases hL : runLoopP p.methods cnt body iv s st sp with
      | error _ => simp [hL] at hEv
      | ok sl =>
          simp only [hL, Except.ok.injEq, Prod.mk.injEq] at hEv
          obtain ⟨_, rfl⟩ := hEv
          intro x c hl
          rw [ConstEnv.lookup_deleteMany] at hl
          cases hCb : (boundNames body).contains x with
          | true => simp only [hCb, ↓reduceIte] at hl; cases hl
          | false =>
              simp only [hCb, Bool.false_eq_true, ↓reduceIte] at hl
              have hNotB : x ∉ boundNames body := by
                intro hm; rw [List.contains_iff_mem.mpr hm] at hCb; cases hCb
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := runLoopP_preserves_not_boundNames_aux p.methods body iv
                (evalBindingsP_preserves_not_boundNames p.methods body) cnt s sl st sp hL x hNotB
              exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | .loadParam _, env, s, h | .loadProp _, env, s, h
  | .loadConst (.int _), env, s, h | .loadConst (.bool _), env, s, h
  | .loadConst (.bytes _), env, s, h | .loadConst (.refAlias _), env, s, h
  | .loadConst .thisRef, env, s, h
  | .assert _, env, s, h | .updateProp _ _, env, s, h | .getStateScript, env, s, h
  | .checkPreimage _ _ _, env, s, h | .deserializeState _, env, s, h
  | .addOutput _ _ _, env, s, h | .addRawOutput _ _, env, s, h
  | .addDataOutput _ _, env, s, h | .arrayLiteral _, env, s, h
  | .rawScript _ _ _, env, s, h =>
      ⟨by unfold foldValue evalValueP; rfl,
       fun val s' hEv => h.of_bindings_shadow_pair (evalValueP_bindings_shadow_eq_nonNest _ _ s s' val
         (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩

theorem evalBindingsP_foldBindings_eq (p : ANFProgram) :
    ∀ (bs : List ANFBinding) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalBindingsP (foldConstants p).methods s (foldBindings env bs).1 = evalBindingsP p.methods s bs ∧
      (∀ s', evalBindingsP p.methods s bs = .ok s' → ConstEnvAgrees (foldBindings env bs).2 s')
  | [], env, s, h =>
      ⟨by unfold evalBindingsP; rfl, fun s' hEv => by unfold evalBindingsP at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | .mk nm v src :: rest, env, s, h => by
      simp only [foldBindings, foldBinding]
      have hV := evalValueP_foldValue_eq p v env s h
      have hEq : evalBindingsP (foldConstants p).methods s (.mk nm (foldValue env v).1 src :: (foldBindings (updateConstEnv (foldValue env v).2 nm (foldValue env v).1) rest).1) =
                 evalBindingsP p.methods s (.mk nm v src :: rest) := by
        rw [evalBindingsP.eq_2, evalBindingsP.eq_2]
        simp only [Bind.bind, Except.bind, hV.1]
        cases hEvV : evalValueP p.methods s v with
        | error _ => rfl
        | ok q =>
            rcases q with ⟨val, s1⟩
            have hEnv1 := hV.2 val s1 hEvV
            have hEnv2 := constEnvAgrees_after_foldStepP (nm := nm) hEnv1 (hV.1.trans hEvV)
            exact (evalBindingsP_foldBindings_eq p rest _ (s1.addBinding nm val) hEnv2).1
      refine ⟨hEq, fun s' hEv => ?_⟩
      rw [evalBindingsP.eq_2] at hEv; simp only [Bind.bind, Except.bind] at hEv
      cases hEvV : evalValueP p.methods s v with
      | error _ => simp [hEvV] at hEv
      | ok q =>
          rcases q with ⟨val, s1⟩
          simp only [hEvV] at hEv
          have hEnv1 := hV.2 val s1 hEvV
          have hEnv2 := constEnvAgrees_after_foldStepP (nm := nm) hEnv1 (hV.1.trans hEvV)
          exact (evalBindingsP_foldBindings_eq p rest _ (s1.addBinding nm val) hEnv2).2 s' hEv

end

/-- **Unconditional exact preservation of `ANF.Eval.evalBindingsP` under `foldConstants`.** -/
theorem evalBindingsP_foldConstants_eq (p : ANFProgram) (m : ANFMethod) (s : State) :
    evalBindingsP (foldConstants p).methods s (foldMethod m).body =
    evalBindingsP p.methods s m.body :=
  (evalBindingsP_foldBindings_eq p m.body ConstEnv.empty s (ConstEnvAgrees.empty s)).1

/-! ### Part 2c: Stateful (`evalBindingsPS`) Exact Preservation

The stateful evaluator dispatches `.methodCall` to `evalMethodCallPS`, which
evaluates the callee with the single-level `evalBindingsPSNoCall`; so the
no-call family is proved first and feeds the `.methodCall` arm. -/

section Stateful

variable (props : List ANFProperty) (uc : Bool) (cp : ByteArray)

private theorem runLoopPSNoCall_preserves_not_boundNames_aux
    (body : List ANFBinding) (iv : String)
    (hBody : ∀ s s', evalBindingsPSNoCall props uc cp s body = .ok s' →
      ∀ x, x ∉ boundNames body → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters) :
    ∀ (cnt : Nat) (s s' : State) (cur step : Int),
      runLoopPSNoCall props uc cp iv body cnt s cur step = .ok s' →
      ∀ x, x ∉ boundNames body → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | 0, s, s', _, _, h, _, _ => by unfold runLoopPSNoCall at h; injection h with h; subst h; exact ⟨rfl, .refl _⟩
  | n + 1, s, s', cur, step, h, x, hx => by
      unfold runLoopPSNoCall at h
      obtain ⟨s1, hB, h⟩ := except_bind_ok h
      have hRec := runLoopPSNoCall_preserves_not_boundNames_aux body iv hBody n
        (s1.exitLoopIter iv) s' (cur + step) step h x hx
      have hStep := hBody (s.enterLoopIter iv cur) s1 hB x hx
      exact ⟨hRec.1.trans hStep.1, hRec.2.trans (State.sublist_erase_of_sublist_cons hStep.2)⟩

mutual

theorem evalValuePSNoCall_preserves_not_boundNames :
    ∀ (v : ANFValue) (s s' : State) (val : Value),
      evalValuePSNoCall props uc cp s v = .ok (val, s') →
      ∀ x, x ∉ boundNamesVal v → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | .ifVal cond t e res, s, s', val, h, x, hx => by
      simp only [boundNamesVal, List.mem_append, not_or] at hx
      unfold evalValuePSNoCall at h
      obtain ⟨cv, _, h⟩ := except_bind_ok h
      cases cv with
      | vBool b =>
          cases b
          · obtain ⟨se, hE, h⟩ := except_bind_ok h
            have hEq : s' = se := by
              cases hGL : e.getLast? with
              | none => simp [hGL] at h; exact h.2.symm
              | some b =>
                  simp only [hGL] at h
                  cases hLB : se.lookupBinding b.name <;> simp [hLB, Pure.pure, Except.pure] at h <;> exact h.2.symm
            subst hEq
            exact evalBindingsPSNoCall_preserves_not_boundNames e s s' hE x hx.2
          · obtain ⟨st, hT, h⟩ := except_bind_ok h
            have hEq : s' = st := by
              cases hGL : t.getLast? with
              | none => simp [hGL] at h; exact h.2.symm
              | some b =>
                  simp only [hGL] at h
                  cases hLB : st.lookupBinding b.name <;> simp [hLB, Pure.pure, Except.pure] at h <;> exact h.2.symm
            subst hEq
            exact evalBindingsPSNoCall_preserves_not_boundNames t s s' hT x hx.1
      | _ => cases h
  | .loop cnt body iv st sp, s, s', val, h, x, hx => by
      simp only [boundNamesVal] at hx
      unfold evalValuePSNoCall at h
      obtain ⟨sl, hL, h⟩ := except_bind_ok h
      have hs : sl = s' := by injection h with h; exact (Prod.mk.inj h).2
      exact runLoopPSNoCall_preserves_not_boundNames_aux props uc cp body iv
        (evalBindingsPSNoCall_preserves_not_boundNames body) cnt s s' st sp (hs ▸ hL) x hx
  | .loadParam _, s, s', val, h, x, _ | .loadProp _, s, s', val, h, x, _
  | .loadConst _, s, s', val, h, x, _ | .binOp _ _ _ _, s, s', val, h, x, _
  | .unaryOp _ _ _, s, s', val, h, x, _ | .call _ _, s, s', val, h, x, _
  | .methodCall _ _ _, s, s', val, h, x, _ | .assert _, s, s', val, h, x, _
  | .updateProp _ _, s, s', val, h, x, _ | .getStateScript, s, s', val, h, x, _
  | .checkPreimage _ _ _, s, s', val, h, x, _ | .deserializeState _, s, s', val, h, x, _
  | .addOutput _ _ _, s, s', val, h, x, _ | .addRawOutput _ _, s, s', val, h, x, _
  | .addDataOutput _ _, s, s', val, h, x, _ | .arrayLiteral _, s, s', val, h, x, _
  | .rawScript _ _ _, s, s', val, h, x, _ => by
      have ⟨hb, hs⟩ := evalValuePSNoCall_bindings_shadow_eq_nonNest props uc cp _ s s' val
        (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) h
      exact ⟨by unfold State.lookupBinding; rw [hb], by rw [hs]; exact .refl _⟩

theorem evalBindingsPSNoCall_preserves_not_boundNames :
    ∀ (bs : List ANFBinding) (s s' : State),
      evalBindingsPSNoCall props uc cp s bs = .ok s' →
      ∀ x, x ∉ boundNames bs → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | [], s, s', h, _, _ => by unfold evalBindingsPSNoCall at h; injection h with h; subst h; exact ⟨rfl, .refl _⟩
  | .mk nm v _ :: rest, s, s', h, x, hx => by
      have hne : x ≠ nm := by intro heq; exact hx (by simp [boundNames, heq])
      have hnv : x ∉ boundNamesVal v := by intro hm; exact hx (by simp [boundNames, hm])
      have hnr : x ∉ boundNames rest := by intro hm; exact hx (by simp [boundNames, hm])
      rw [evalBindingsPSNoCall.eq_2] at h
      obtain ⟨⟨val, s1⟩, hV, h⟩ := except_bind_ok h
      have hRest := evalBindingsPSNoCall_preserves_not_boundNames rest (s1.addBinding nm val) s' h x hnr
      have hVal := evalValuePSNoCall_preserves_not_boundNames v s s1 val hV x hnv
      have hNeB : (nm == x) = false := beq_false_of_ne (Ne.symm hne)
      refine ⟨?_, hRest.2.trans (List.filter_sublist.trans hVal.2)⟩
      rw [hRest.1, lookupBinding_addBinding, hNeB]
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact hVal.1

end

private theorem constEnvAgrees_after_foldStepPSNoCall
    {env1 : ConstEnv} {s s1 : State} {nm : String} {fv : ANFValue} {val : Value}
    (hEnv1 : ConstEnvAgrees env1 s1)
    (hEv : evalValuePSNoCall props uc cp s fv = .ok (val, s1)) :
    ConstEnvAgrees (updateConstEnv env1 nm fv) (s1.addBinding nm val) := by
  unfold updateConstEnv
  cases fv with
  | loadConst c =>
      cases c with
      | int i =>
          unfold evalValuePSNoCall at hEv; cases hEv
          exact hEnv1.addBinding_set nm (.int i) (.vBigint i) rfl
      | bool b =>
          unfold evalValuePSNoCall at hEv; cases hEv
          exact hEnv1.addBinding_set nm (.bool b) (.vBool b) rfl
      | bytes bs =>
          unfold evalValuePSNoCall at hEv; cases hEv
          exact hEnv1.addBinding_set nm (.bytes bs) (.vBytes bs) rfl
      | refAlias t =>
          cases hT : env1.lookup t with
          | none => simp only [hT]; exact hEnv1.addBinding_delete nm val
          | some ct =>
              simp only [hT]
              have hS : s1 = s := by
                unfold evalValuePSNoCall at hEv
                obtain ⟨_, _, hEv⟩ := except_bind_ok hEv; cases hEv; rfl
              subst hS
              obtain ⟨vt, hvt, hRef⟩ := hEnv1.lookupRef_eq hT
              unfold evalValuePSNoCall at hEv
              simp only [hRef, Bind.bind, Except.bind, Pure.pure, Except.pure,
                Except.ok.injEq, Prod.mk.injEq] at hEv
              obtain ⟨rfl, _⟩ := hEv
              exact hEnv1.addBinding_set nm ct vt hvt
      | thisRef => exact hEnv1.addBinding_delete nm val
  | _ => exact hEnv1.addBinding_delete nm val

private theorem runLoopPSNoCall_foldBindings_aux
    (body : List ANFBinding) (iv : String) (bodyEnv : ConstEnv)
    (hNoIv : bodyEnv.lookup iv = none)
    (hDisj : ∀ x c, bodyEnv.lookup x = some c → x ∉ boundNames body)
    (hBody : ∀ s, ConstEnvAgrees bodyEnv s →
      evalBindingsPSNoCall props uc cp s (foldBindings bodyEnv body).1 =
      evalBindingsPSNoCall props uc cp s body) :
    ∀ (cnt : Nat) (s : State) (cur step : Int),
      ConstEnvAgrees bodyEnv s →
      runLoopPSNoCall props uc cp iv (foldBindings bodyEnv body).1 cnt s cur step =
      runLoopPSNoCall props uc cp iv body cnt s cur step ∧
      (∀ s', runLoopPSNoCall props uc cp iv body cnt s cur step = .ok s' → ConstEnvAgrees bodyEnv s')
  | 0, s, _, _, h =>
      ⟨by unfold runLoopPSNoCall; rfl,
       fun s' hEv => by unfold runLoopPSNoCall at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | n + 1, s, cur, step, h => by
      have hWith : ConstEnvAgrees bodyEnv (s.enterLoopIter iv cur) :=
        h.enterLoopIter iv cur hNoIv
      have hStep := hBody _ hWith
      have hS1 : ∀ s1, evalBindingsPSNoCall props uc cp (s.enterLoopIter iv cur) body = .ok s1 →
          ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
        intro s1 hB x c hl
        obtain ⟨v, hv, hb, hsh⟩ := h x c hl
        have hKeep := evalBindingsPSNoCall_preserves_not_boundNames props uc cp body _ s1 hB x (hDisj x c hl)
        exact ⟨v, hv, hKeep.1.trans hb,
          State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
      refine ⟨?_, ?_⟩
      · unfold runLoopPSNoCall
        simp only [Bind.bind, Except.bind]
        rw [hStep]
        cases hB : evalBindingsPSNoCall props uc cp (s.enterLoopIter iv cur) body with
        | error _ => rfl
        | ok s1 =>
            exact (runLoopPSNoCall_foldBindings_aux body iv bodyEnv hNoIv hDisj hBody n _ (cur + step) step (hS1 s1 hB)).1
      · intro s' hEv
        unfold runLoopPSNoCall at hEv
        obtain ⟨s1, hB, hEv⟩ := except_bind_ok hEv
        exact (runLoopPSNoCall_foldBindings_aux body iv bodyEnv hNoIv hDisj hBody n _ (cur + step) step (hS1 s1 hB)).2 s' hEv

mutual

theorem evalValuePSNoCall_foldValue_eq :
    ∀ (v : ANFValue) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalValuePSNoCall props uc cp s (foldValue env v).1 = evalValuePSNoCall props uc cp s v ∧
      (∀ val s', evalValuePSNoCall props uc cp s v = .ok (val, s') → ConstEnvAgrees (foldValue env v).2 s')
  | .binOp op l r rt, env, s, h => by
      have hPost : ∀ val s', evalValuePSNoCall props uc cp s (.binOp op l r rt) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValuePSNoCall_bindings_shadow_eq_nonNest props uc cp _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases hl : env.lookup l with
      | none => exact ⟨by first | trivial | rfl | (unfold evalValuePSNoCall; rfl), hPost⟩
      | some lc =>
          cases hr : env.lookup r with
          | none => exact ⟨by first | trivial | rfl | (unfold evalValuePSNoCall; rfl), hPost⟩
          | some rc =>
              cases hf : foldBinOp op lc rc rt with
              | none => simp only [hf]; exact ⟨by first | trivial | rfl | (unfold evalValuePSNoCall; rfl), hPost⟩
              | some res =>
                  simp only [hf]
                  obtain ⟨lv, hlv, hRefL⟩ := h.lookupRef_eq hl
                  obtain ⟨rv, hrv, hRefR⟩ := h.lookupRef_eq hr
                  obtain ⟨v, hv, hBin⟩ := evalBinOp_foldBinOp op lc rc res rt lv rv hlv hrv hf
                  refine ⟨?_, hPost⟩
                  rw [(eval_loadConst_of_constValToValue s hv).2.2.1]
                  simp [evalValuePSNoCall, hRefL, hRefR, hBin, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .unaryOp op o rt, env, s, h => by
      have hPost : ∀ val s', evalValuePSNoCall props uc cp s (.unaryOp op o rt) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValuePSNoCall_bindings_shadow_eq_nonNest props uc cp _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases ho : env.lookup o with
      | none => exact ⟨by first | trivial | rfl | (unfold evalValuePSNoCall; rfl), hPost⟩
      | some oc =>
          cases hf : foldUnaryOp op oc rt with
          | none => simp only [hf]; exact ⟨by first | trivial | rfl | (unfold evalValuePSNoCall; rfl), hPost⟩
          | some res =>
              simp only [hf]
              obtain ⟨ov, hov, hRefO⟩ := h.lookupRef_eq ho
              obtain ⟨v, hv, hUn⟩ := evalUnaryOp_foldUnaryOp op oc res rt ov hov hf
              refine ⟨?_, hPost⟩
              rw [(eval_loadConst_of_constValToValue s hv).2.2.1]
              simp [evalValuePSNoCall, hRefO, evalUnaryOpStateful_of_evalUnaryOp hUn, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .call func args, env, s, h => by
      have hPost : ∀ val s', evalValuePSNoCall props uc cp s (.call func args) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValuePSNoCall_bindings_shadow_eq_nonNest props uc cp _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases ha : lookupAllConsts env args with
      | none => exact ⟨by first | trivial | rfl | (unfold evalValuePSNoCall; rfl), hPost⟩
      | some cs =>
          cases hf : foldBuiltinCall func cs with
          | none => simp only [hf]; exact ⟨by first | trivial | rfl | (unfold evalValuePSNoCall; rfl), hPost⟩
          | some res =>
              simp only [hf]
              obtain ⟨vs, hMap, hRefs⟩ := h.lookupAllConsts_mapM ha
              obtain ⟨v, hv, hCall⟩ := callBuiltinStateful_foldBuiltinCall cp func cs res vs hMap hf s.txCtx (props.any (fun p => !p.readonly))
              refine ⟨?_, hPost⟩
              rw [(eval_loadConst_of_constValToValue s hv).2.2.1]
              simp [evalValuePSNoCall, hRefs, hCall, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .ifVal cond t e res, env, s, h => by
      simp only [foldValue]
      have hLastT := foldBindings_lastBindingName_eq env t
      have hLastE := foldBindings_lastBindingName_eq env e
      have hEq : evalValuePSNoCall props uc cp s (.ifVal cond (foldBindings env t).1 (foldBindings env e).1 res) =
                 evalValuePSNoCall props uc cp s (.ifVal cond t e res) := by
        unfold evalValuePSNoCall
        cases lookupRef s cond with
        | error _ => rfl
        | ok cv =>
            cases cv with
            | vBool b =>
                cases b
                · simp only [Bind.bind, Except.bind]
                  rw [(evalBindingsPSNoCall_foldBindings_eq e env s h).1]
                  cases evalBindingsPSNoCall props uc cp s e with
                  | error _ => rfl
                  | ok se =>
                      cases hLE1 : (foldBindings env e).1.getLast? <;> cases hLE2 : e.getLast?
                      · rfl
                      · simp [hLE1, hLE2] at hLastE
                      · simp [hLE1, hLE2] at hLastE
                      · simp [hLE1, hLE2] at hLastE; simp [hLastE]
                · simp only [Bind.bind, Except.bind]
                  rw [(evalBindingsPSNoCall_foldBindings_eq t env s h).1]
                  cases evalBindingsPSNoCall props uc cp s t with
                  | error _ => rfl
                  | ok st =>
                      cases hLT1 : (foldBindings env t).1.getLast? <;> cases hLT2 : t.getLast?
                      · rfl
                      · simp [hLT1, hLT2] at hLastT
                      · simp [hLT1, hLT2] at hLastT
                      · simp [hLT1, hLT2] at hLastT; simp [hLastT]
            | _ => rfl
      refine ⟨hEq, fun val s' hEv => ?_⟩
      intro x c hl
      rw [ConstEnv.lookup_deleteMany, ConstEnv.lookup_deleteMany] at hl
      cases hCe : (boundNames e).contains x with
      | true => simp only [hCe, ↓reduceIte] at hl; cases hl
      | false =>
          cases hCt : (boundNames t).contains x with
          | true => simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl; cases hl
          | false =>
              simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hNotT : x ∉ boundNames t := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCt; cases hCt
              have hNotE : x ∉ boundNames e := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCe; cases hCe
              have hKeep := evalValuePSNoCall_preserves_not_boundNames props uc cp (.ifVal cond t e res) s s' val hEv x
                (by simp [boundNamesVal, hNotT, hNotE])
              exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | .loop cnt body iv st sp, env, s, h => by
      simp only [foldValue]
      have hBodyEnv : ConstEnvAgrees ((env.deleteMany (boundNames body)).delete iv) s :=
        (h.of_deleteMany (boundNames body)).of_delete iv
      have hNoIv : ((env.deleteMany (boundNames body)).delete iv).lookup iv = none := by
        rw [ConstEnv.lookup_delete]; simp
      have hDisj : ∀ x c, ((env.deleteMany (boundNames body)).delete iv).lookup x = some c → x ∉ boundNames body := by
        intro x c hl hm
        rw [ConstEnv.lookup_delete] at hl
        split at hl
        · cases hl
        · rw [ConstEnv.lookup_deleteMany, List.contains_iff_mem.mpr hm] at hl
          simp at hl
      have hRun := runLoopPSNoCall_foldBindings_aux props uc cp body iv ((env.deleteMany (boundNames body)).delete iv) hNoIv hDisj
        (fun s0 h0 => (evalBindingsPSNoCall_foldBindings_eq body _ s0 h0).1) cnt s st sp hBodyEnv
      have hEq : evalValuePSNoCall props uc cp s (.loop cnt (foldBindings ((env.deleteMany (boundNames body)).delete iv) body).1 iv st sp) =
                 evalValuePSNoCall props uc cp s (.loop cnt body iv st sp) := by
        unfold evalValuePSNoCall
        simp only [Bind.bind, Except.bind]
        rw [hRun.1]
      refine ⟨hEq, fun val s' hEv => ?_⟩
      unfold evalValuePSNoCall at hEv
      obtain ⟨sl, hL, hEv⟩ := except_bind_ok hEv
      have hs : sl = s' := by injection hEv with h; exact (Prod.mk.inj h).2
      subst hs
      intro x c hl
      rw [ConstEnv.lookup_deleteMany] at hl
      cases hCb : (boundNames body).contains x with
      | true => simp only [hCb, ↓reduceIte] at hl; cases hl
      | false =>
          simp only [hCb, Bool.false_eq_true, ↓reduceIte] at hl
          have hNotB : x ∉ boundNames body := by
            intro hm; rw [List.contains_iff_mem.mpr hm] at hCb; cases hCb
          obtain ⟨v, hv, hb, hsh⟩ := h x c hl
          have hKeep := runLoopPSNoCall_preserves_not_boundNames_aux props uc cp body iv
            (evalBindingsPSNoCall_preserves_not_boundNames props uc cp body) cnt s sl st sp hL x hNotB
          exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | .loadParam _, env, s, h | .loadProp _, env, s, h
  | .loadConst (.int _), env, s, h | .loadConst (.bool _), env, s, h
  | .loadConst (.bytes _), env, s, h | .loadConst (.refAlias _), env, s, h
  | .loadConst .thisRef, env, s, h | .methodCall _ _ _, env, s, h
  | .assert _, env, s, h | .updateProp _ _, env, s, h | .getStateScript, env, s, h
  | .checkPreimage _ _ _, env, s, h | .deserializeState _, env, s, h
  | .addOutput _ _ _, env, s, h | .addRawOutput _ _, env, s, h
  | .addDataOutput _ _, env, s, h | .arrayLiteral _, env, s, h
  | .rawScript _ _ _, env, s, h =>
      ⟨by unfold foldValue; rfl,
       fun val s' hEv => h.of_bindings_shadow_pair (evalValuePSNoCall_bindings_shadow_eq_nonNest props uc cp _ s s' val
         (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩

theorem evalBindingsPSNoCall_foldBindings_eq :
    ∀ (bs : List ANFBinding) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalBindingsPSNoCall props uc cp s (foldBindings env bs).1 = evalBindingsPSNoCall props uc cp s bs ∧
      (∀ s', evalBindingsPSNoCall props uc cp s bs = .ok s' → ConstEnvAgrees (foldBindings env bs).2 s')
  | [], env, s, h =>
      ⟨by unfold evalBindingsPSNoCall; rfl,
       fun s' hEv => by unfold evalBindingsPSNoCall at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | .mk nm v src :: rest, env, s, h => by
      simp only [foldBindings, foldBinding]
      have hV := evalValuePSNoCall_foldValue_eq v env s h
      have hEq : evalBindingsPSNoCall props uc cp s (.mk nm (foldValue env v).1 src :: (foldBindings (updateConstEnv (foldValue env v).2 nm (foldValue env v).1) rest).1) =
                 evalBindingsPSNoCall props uc cp s (.mk nm v src :: rest) := by
        rw [evalBindingsPSNoCall.eq_2, evalBindingsPSNoCall.eq_2]
        simp only [Bind.bind, Except.bind, hV.1]
        cases hEvV : evalValuePSNoCall props uc cp s v with
        | error _ => rfl
        | ok q =>
            rcases q with ⟨val, s1⟩
            have hEnv1 := hV.2 val s1 hEvV
            have hEnv2 := constEnvAgrees_after_foldStepPSNoCall props uc cp (nm := nm) hEnv1 (hV.1.trans hEvV)
            exact (evalBindingsPSNoCall_foldBindings_eq rest _ (s1.addBinding nm val) hEnv2).1
      refine ⟨hEq, fun s' hEv => ?_⟩
      rw [evalBindingsPSNoCall.eq_2] at hEv
      obtain ⟨⟨val, s1⟩, hEvV, hEv⟩ := except_bind_ok hEv
      have hEnv1 := hV.2 val s1 hEvV
      have hEnv2 := constEnvAgrees_after_foldStepPSNoCall props uc cp (nm := nm) hEnv1 (hV.1.trans hEvV)
      exact (evalBindingsPSNoCall_foldBindings_eq rest _ (s1.addBinding nm val) hEnv2).2 s' hEv

end

theorem evalMethodCallPS_foldConstants_eq (p : ANFProgram) (s : State)
    (obj method : String) (args : List String) :
    evalMethodCallPS props uc cp (foldConstants p).methods s obj method args =
    evalMethodCallPS props uc cp p.methods s obj method args := by
  unfold evalMethodCallPS foldConstants
  dsimp only
  rw [lookupMethod_foldConstants]
  cases lookupMethod p.methods method with
  | none => rfl
  | some m =>
      simp only [Option.map_some, foldMethod, Bind.bind, Except.bind]
      cases bindCallArgs s args (m.params.map (·.name)) with
      | error _ => rfl
      | ok boundParams =>
          dsimp only
          rw [(evalBindingsPSNoCall_foldBindings_eq props uc cp m.body ConstEnv.empty _ (ConstEnvAgrees.empty _)).1]
          split
          · rename_i calleeOut _
            rfl
          · rename_i calleeOut _
            have hLast := foldBindings_lastBindingName_eq ConstEnv.empty m.body
            cases hL1 : (foldBindings ConstEnv.empty m.body).1.getLast? <;>
            cases hL2 : m.body.getLast?
            · rfl
            · simp [hL1, hL2] at hLast
            · simp [hL1, hL2] at hLast
            · simp [hL1, hL2] at hLast; simp [hLast]

private theorem runLoopPS_preserves_not_boundNames_aux (ms : List ANFMethod)
    (body : List ANFBinding) (iv : String)
    (hBody : ∀ s s', evalBindingsPS props uc cp ms s body = .ok s' →
      ∀ x, x ∉ boundNames body → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters) :
    ∀ (cnt : Nat) (s s' : State) (cur step : Int),
      runLoopPS props uc cp ms iv body cnt s cur step = .ok s' →
      ∀ x, x ∉ boundNames body → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | 0, s, s', _, _, h, _, _ => by unfold runLoopPS at h; injection h with h; subst h; exact ⟨rfl, .refl _⟩
  | n + 1, s, s', cur, step, h, x, hx => by
      unfold runLoopPS at h
      obtain ⟨s1, hB, h⟩ := except_bind_ok h
      have hRec := runLoopPS_preserves_not_boundNames_aux ms body iv hBody n
        (s1.exitLoopIter iv) s' (cur + step) step h x hx
      have hStep := hBody (s.enterLoopIter iv cur) s1 hB x hx
      exact ⟨hRec.1.trans hStep.1, hRec.2.trans (State.sublist_erase_of_sublist_cons hStep.2)⟩

mutual

theorem evalValuePS_preserves_not_boundNames (ms : List ANFMethod) :
    ∀ (v : ANFValue) (s s' : State) (val : Value),
      evalValuePS props uc cp ms s v = .ok (val, s') →
      ∀ x, x ∉ boundNamesVal v → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | .ifVal cond t e res, s, s', val, h, x, hx => by
      simp only [boundNamesVal, List.mem_append, not_or] at hx
      unfold evalValuePS at h
      obtain ⟨cv, _, h⟩ := except_bind_ok h
      cases cv with
      | vBool b =>
          cases b
          · obtain ⟨se, hE, h⟩ := except_bind_ok h
            have hEq : s' = se := by
              cases hGL : e.getLast? with
              | none => simp [hGL] at h; exact h.2.symm
              | some b =>
                  simp only [hGL] at h
                  cases hLB : se.lookupBinding b.name <;> simp [hLB, Pure.pure, Except.pure] at h <;> exact h.2.symm
            subst hEq
            exact evalBindingsPS_preserves_not_boundNames ms e s s' hE x hx.2
          · obtain ⟨st, hT, h⟩ := except_bind_ok h
            have hEq : s' = st := by
              cases hGL : t.getLast? with
              | none => simp [hGL] at h; exact h.2.symm
              | some b =>
                  simp only [hGL] at h
                  cases hLB : st.lookupBinding b.name <;> simp [hLB, Pure.pure, Except.pure] at h <;> exact h.2.symm
            subst hEq
            exact evalBindingsPS_preserves_not_boundNames ms t s s' hT x hx.1
      | _ => cases h
  | .loop cnt body iv st sp, s, s', val, h, x, hx => by
      simp only [boundNamesVal] at hx
      unfold evalValuePS at h
      obtain ⟨sl, hL, h⟩ := except_bind_ok h
      have hs : sl = s' := by injection h with h; exact (Prod.mk.inj h).2
      exact runLoopPS_preserves_not_boundNames_aux props uc cp ms body iv
        (evalBindingsPS_preserves_not_boundNames ms body) cnt s s' st sp (hs ▸ hL) x hx
  | .loadParam _, s, s', val, h, x, _ | .loadProp _, s, s', val, h, x, _
  | .loadConst _, s, s', val, h, x, _ | .binOp _ _ _ _, s, s', val, h, x, _
  | .unaryOp _ _ _, s, s', val, h, x, _ | .call _ _, s, s', val, h, x, _
  | .methodCall _ _ _, s, s', val, h, x, _ | .assert _, s, s', val, h, x, _
  | .updateProp _ _, s, s', val, h, x, _ | .getStateScript, s, s', val, h, x, _
  | .checkPreimage _ _ _, s, s', val, h, x, _ | .deserializeState _, s, s', val, h, x, _
  | .addOutput _ _ _, s, s', val, h, x, _ | .addRawOutput _ _, s, s', val, h, x, _
  | .addDataOutput _ _, s, s', val, h, x, _ | .arrayLiteral _, s, s', val, h, x, _
  | .rawScript _ _ _, s, s', val, h, x, _ => by
      have ⟨hb, hs⟩ := evalValuePS_bindings_shadow_eq_nonNest props uc cp ms _ s s' val
        (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) h
      exact ⟨by unfold State.lookupBinding; rw [hb], by rw [hs]; exact .refl _⟩

theorem evalBindingsPS_preserves_not_boundNames (ms : List ANFMethod) :
    ∀ (bs : List ANFBinding) (s s' : State),
      evalBindingsPS props uc cp ms s bs = .ok s' →
      ∀ x, x ∉ boundNames bs → s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | [], s, s', h, _, _ => by unfold evalBindingsPS at h; injection h with h; subst h; exact ⟨rfl, .refl _⟩
  | .mk nm v _ :: rest, s, s', h, x, hx => by
      have hne : x ≠ nm := by intro heq; exact hx (by simp [boundNames, heq])
      have hnv : x ∉ boundNamesVal v := by intro hm; exact hx (by simp [boundNames, hm])
      have hnr : x ∉ boundNames rest := by intro hm; exact hx (by simp [boundNames, hm])
      rw [evalBindingsPS.eq_2] at h
      obtain ⟨⟨val, s1⟩, hV, h⟩ := except_bind_ok h
      have hRest := evalBindingsPS_preserves_not_boundNames ms rest (s1.addBinding nm val) s' h x hnr
      have hVal := evalValuePS_preserves_not_boundNames ms v s s1 val hV x hnv
      have hNeB : (nm == x) = false := beq_false_of_ne (Ne.symm hne)
      refine ⟨?_, hRest.2.trans (List.filter_sublist.trans hVal.2)⟩
      rw [hRest.1, lookupBinding_addBinding, hNeB]
      simp only [Bool.false_eq_true, ↓reduceIte]
      exact hVal.1

end

private theorem constEnvAgrees_after_foldStepPS {ms : List ANFMethod}
    {env1 : ConstEnv} {s s1 : State} {nm : String} {fv : ANFValue} {val : Value}
    (hEnv1 : ConstEnvAgrees env1 s1)
    (hEv : evalValuePS props uc cp ms s fv = .ok (val, s1)) :
    ConstEnvAgrees (updateConstEnv env1 nm fv) (s1.addBinding nm val) := by
  unfold updateConstEnv
  cases fv with
  | loadConst c =>
      cases c with
      | int i =>
          unfold evalValuePS at hEv; cases hEv
          exact hEnv1.addBinding_set nm (.int i) (.vBigint i) rfl
      | bool b =>
          unfold evalValuePS at hEv; cases hEv
          exact hEnv1.addBinding_set nm (.bool b) (.vBool b) rfl
      | bytes bs =>
          unfold evalValuePS at hEv; cases hEv
          exact hEnv1.addBinding_set nm (.bytes bs) (.vBytes bs) rfl
      | refAlias t =>
          cases hT : env1.lookup t with
          | none => simp only [hT]; exact hEnv1.addBinding_delete nm val
          | some ct =>
              simp only [hT]
              have hS : s1 = s := by
                unfold evalValuePS at hEv
                obtain ⟨_, _, hEv⟩ := except_bind_ok hEv; cases hEv; rfl
              subst hS
              obtain ⟨vt, hvt, hRef⟩ := hEnv1.lookupRef_eq hT
              unfold evalValuePS at hEv
              simp only [hRef, Bind.bind, Except.bind, Pure.pure, Except.pure,
                Except.ok.injEq, Prod.mk.injEq] at hEv
              obtain ⟨rfl, _⟩ := hEv
              exact hEnv1.addBinding_set nm ct vt hvt
      | thisRef => exact hEnv1.addBinding_delete nm val
  | _ => exact hEnv1.addBinding_delete nm val

private theorem runLoopPS_foldBindings_aux (p : ANFProgram)
    (body : List ANFBinding) (iv : String) (bodyEnv : ConstEnv)
    (hNoIv : bodyEnv.lookup iv = none)
    (hDisj : ∀ x c, bodyEnv.lookup x = some c → x ∉ boundNames body)
    (hBody : ∀ s, ConstEnvAgrees bodyEnv s →
      evalBindingsPS props uc cp (foldConstants p).methods s (foldBindings bodyEnv body).1 =
      evalBindingsPS props uc cp p.methods s body) :
    ∀ (cnt : Nat) (s : State) (cur step : Int),
      ConstEnvAgrees bodyEnv s →
      runLoopPS props uc cp (foldConstants p).methods iv (foldBindings bodyEnv body).1 cnt s cur step =
      runLoopPS props uc cp p.methods iv body cnt s cur step ∧
      (∀ s', runLoopPS props uc cp p.methods iv body cnt s cur step = .ok s' → ConstEnvAgrees bodyEnv s')
  | 0, s, _, _, h =>
      ⟨by unfold runLoopPS; rfl,
       fun s' hEv => by unfold runLoopPS at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | n + 1, s, cur, step, h => by
      have hWith : ConstEnvAgrees bodyEnv (s.enterLoopIter iv cur) :=
        h.enterLoopIter iv cur hNoIv
      have hStep := hBody _ hWith
      have hS1 : ∀ s1, evalBindingsPS props uc cp p.methods (s.enterLoopIter iv cur) body = .ok s1 →
          ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
        intro s1 hB x c hl
        obtain ⟨v, hv, hb, hsh⟩ := h x c hl
        have hKeep := evalBindingsPS_preserves_not_boundNames props uc cp p.methods body _ s1 hB x (hDisj x c hl)
        exact ⟨v, hv, hKeep.1.trans hb,
          State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
      refine ⟨?_, ?_⟩
      · unfold runLoopPS
        simp only [Bind.bind, Except.bind]
        rw [hStep]
        cases hB : evalBindingsPS props uc cp p.methods (s.enterLoopIter iv cur) body with
        | error _ => rfl
        | ok s1 =>
            exact (runLoopPS_foldBindings_aux p body iv bodyEnv hNoIv hDisj hBody n _ (cur + step) step (hS1 s1 hB)).1
      · intro s' hEv
        unfold runLoopPS at hEv
        obtain ⟨s1, hB, hEv⟩ := except_bind_ok hEv
        exact (runLoopPS_foldBindings_aux p body iv bodyEnv hNoIv hDisj hBody n _ (cur + step) step (hS1 s1 hB)).2 s' hEv

mutual

theorem evalValuePS_foldValue_eq (p : ANFProgram) :
    ∀ (v : ANFValue) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalValuePS props uc cp (foldConstants p).methods s (foldValue env v).1 =
        evalValuePS props uc cp p.methods s v ∧
      (∀ val s', evalValuePS props uc cp p.methods s v = .ok (val, s') → ConstEnvAgrees (foldValue env v).2 s')
  | .binOp op l r rt, env, s, h => by
      have hPost : ∀ val s', evalValuePS props uc cp p.methods s (.binOp op l r rt) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValuePS_bindings_shadow_eq_nonNest props uc cp _ _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases hl : env.lookup l with
      | none => exact ⟨by first | trivial | rfl | (unfold evalValuePS; rfl), hPost⟩
      | some lc =>
          cases hr : env.lookup r with
          | none => exact ⟨by first | trivial | rfl | (unfold evalValuePS; rfl), hPost⟩
          | some rc =>
              cases hf : foldBinOp op lc rc rt with
              | none => simp only [hf]; exact ⟨by first | trivial | rfl | (unfold evalValuePS; rfl), hPost⟩
              | some res =>
                  simp only [hf]
                  obtain ⟨lv, hlv, hRefL⟩ := h.lookupRef_eq hl
                  obtain ⟨rv, hrv, hRefR⟩ := h.lookupRef_eq hr
                  obtain ⟨v, hv, hBin⟩ := evalBinOp_foldBinOp op lc rc res rt lv rv hlv hrv hf
                  refine ⟨?_, hPost⟩
                  rw [(eval_loadConst_of_constValToValue s hv).2.2.2]
                  simp [evalValuePS, hRefL, hRefR, hBin, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .unaryOp op o rt, env, s, h => by
      have hPost : ∀ val s', evalValuePS props uc cp p.methods s (.unaryOp op o rt) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValuePS_bindings_shadow_eq_nonNest props uc cp _ _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases ho : env.lookup o with
      | none => exact ⟨by first | trivial | rfl | (unfold evalValuePS; rfl), hPost⟩
      | some oc =>
          cases hf : foldUnaryOp op oc rt with
          | none => simp only [hf]; exact ⟨by first | trivial | rfl | (unfold evalValuePS; rfl), hPost⟩
          | some res =>
              simp only [hf]
              obtain ⟨ov, hov, hRefO⟩ := h.lookupRef_eq ho
              obtain ⟨v, hv, hUn⟩ := evalUnaryOp_foldUnaryOp op oc res rt ov hov hf
              refine ⟨?_, hPost⟩
              rw [(eval_loadConst_of_constValToValue s hv).2.2.2]
              simp [evalValuePS, hRefO, evalUnaryOpStateful_of_evalUnaryOp hUn, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .call func args, env, s, h => by
      have hPost : ∀ val s', evalValuePS props uc cp p.methods s (.call func args) = .ok (val, s') → ConstEnvAgrees env s' :=
        fun val s' hEv => h.of_bindings_shadow_pair (evalValuePS_bindings_shadow_eq_nonNest props uc cp _ _ s s' val
          (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)
      unfold foldValue
      cases ha : lookupAllConsts env args with
      | none => exact ⟨by first | trivial | rfl | (unfold evalValuePS; rfl), hPost⟩
      | some cs =>
          cases hf : foldBuiltinCall func cs with
          | none => simp only [hf]; exact ⟨by first | trivial | rfl | (unfold evalValuePS; rfl), hPost⟩
          | some res =>
              simp only [hf]
              obtain ⟨vs, hMap, hRefs⟩ := h.lookupAllConsts_mapM ha
              obtain ⟨v, hv, hCall⟩ := callBuiltinStateful_foldBuiltinCall cp func cs res vs hMap hf s.txCtx (props.any (fun p => !p.readonly))
              refine ⟨?_, hPost⟩
              rw [(eval_loadConst_of_constValToValue s hv).2.2.2]
              simp [evalValuePS, hRefs, hCall, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | .methodCall obj method args, env, s, h =>
      ⟨by unfold foldValue evalValuePS; exact evalMethodCallPS_foldConstants_eq props uc cp p s obj method args,
       fun val s' hEv => h.of_bindings_shadow_pair (evalValuePS_bindings_shadow_eq_nonNest props uc cp _ _ s s' val
         (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩
  | .ifVal cond t e res, env, s, h => by
      simp only [foldValue]
      have hLastT := foldBindings_lastBindingName_eq env t
      have hLastE := foldBindings_lastBindingName_eq env e
      have hEq : evalValuePS props uc cp (foldConstants p).methods s (.ifVal cond (foldBindings env t).1 (foldBindings env e).1 res) =
                 evalValuePS props uc cp p.methods s (.ifVal cond t e res) := by
        unfold evalValuePS
        cases lookupRef s cond with
        | error _ => rfl
        | ok cv =>
            cases cv with
            | vBool b =>
                cases b
                · simp only [Bind.bind, Except.bind]
                  rw [(evalBindingsPS_foldBindings_eq p e env s h).1]
                  cases evalBindingsPS props uc cp p.methods s e with
                  | error _ => rfl
                  | ok se =>
                      cases hLE1 : (foldBindings env e).1.getLast? <;> cases hLE2 : e.getLast?
                      · rfl
                      · simp [hLE1, hLE2] at hLastE
                      · simp [hLE1, hLE2] at hLastE
                      · simp [hLE1, hLE2] at hLastE; simp [hLastE]
                · simp only [Bind.bind, Except.bind]
                  rw [(evalBindingsPS_foldBindings_eq p t env s h).1]
                  cases evalBindingsPS props uc cp p.methods s t with
                  | error _ => rfl
                  | ok st =>
                      cases hLT1 : (foldBindings env t).1.getLast? <;> cases hLT2 : t.getLast?
                      · rfl
                      · simp [hLT1, hLT2] at hLastT
                      · simp [hLT1, hLT2] at hLastT
                      · simp [hLT1, hLT2] at hLastT; simp [hLastT]
            | _ => rfl
      refine ⟨hEq, fun val s' hEv => ?_⟩
      intro x c hl
      rw [ConstEnv.lookup_deleteMany, ConstEnv.lookup_deleteMany] at hl
      cases hCe : (boundNames e).contains x with
      | true => simp only [hCe, ↓reduceIte] at hl; cases hl
      | false =>
          cases hCt : (boundNames t).contains x with
          | true => simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl; cases hl
          | false =>
              simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hNotT : x ∉ boundNames t := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCt; cases hCt
              have hNotE : x ∉ boundNames e := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCe; cases hCe
              have hKeep := evalValuePS_preserves_not_boundNames props uc cp p.methods (.ifVal cond t e res) s s' val hEv x
                (by simp [boundNamesVal, hNotT, hNotE])
              exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | .loop cnt body iv st sp, env, s, h => by
      simp only [foldValue]
      have hBodyEnv : ConstEnvAgrees ((env.deleteMany (boundNames body)).delete iv) s :=
        (h.of_deleteMany (boundNames body)).of_delete iv
      have hNoIv : ((env.deleteMany (boundNames body)).delete iv).lookup iv = none := by
        rw [ConstEnv.lookup_delete]; simp
      have hDisj : ∀ x c, ((env.deleteMany (boundNames body)).delete iv).lookup x = some c → x ∉ boundNames body := by
        intro x c hl hm
        rw [ConstEnv.lookup_delete] at hl
        split at hl
        · cases hl
        · rw [ConstEnv.lookup_deleteMany, List.contains_iff_mem.mpr hm] at hl
          simp at hl
      have hRun := runLoopPS_foldBindings_aux props uc cp p body iv ((env.deleteMany (boundNames body)).delete iv) hNoIv hDisj
        (fun s0 h0 => (evalBindingsPS_foldBindings_eq p body _ s0 h0).1) cnt s st sp hBodyEnv
      have hEq : evalValuePS props uc cp (foldConstants p).methods s (.loop cnt (foldBindings ((env.deleteMany (boundNames body)).delete iv) body).1 iv st sp) =
                 evalValuePS props uc cp p.methods s (.loop cnt body iv st sp) := by
        unfold evalValuePS
        simp only [Bind.bind, Except.bind]
        rw [hRun.1]
      refine ⟨hEq, fun val s' hEv => ?_⟩
      unfold evalValuePS at hEv
      obtain ⟨sl, hL, hEv⟩ := except_bind_ok hEv
      have hs : sl = s' := by injection hEv with h; exact (Prod.mk.inj h).2
      subst hs
      intro x c hl
      rw [ConstEnv.lookup_deleteMany] at hl
      cases hCb : (boundNames body).contains x with
      | true => simp only [hCb, ↓reduceIte] at hl; cases hl
      | false =>
          simp only [hCb, Bool.false_eq_true, ↓reduceIte] at hl
          have hNotB : x ∉ boundNames body := by
            intro hm; rw [List.contains_iff_mem.mpr hm] at hCb; cases hCb
          obtain ⟨v, hv, hb, hsh⟩ := h x c hl
          have hKeep := runLoopPS_preserves_not_boundNames_aux props uc cp p.methods body iv
            (evalBindingsPS_preserves_not_boundNames props uc cp p.methods body) cnt s sl st sp hL x hNotB
          exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | .loadParam _, env, s, h | .loadProp _, env, s, h
  | .loadConst (.int _), env, s, h | .loadConst (.bool _), env, s, h
  | .loadConst (.bytes _), env, s, h | .loadConst (.refAlias _), env, s, h
  | .loadConst .thisRef, env, s, h
  | .assert _, env, s, h | .updateProp _ _, env, s, h | .getStateScript, env, s, h
  | .checkPreimage _ _ _, env, s, h | .deserializeState _, env, s, h
  | .arrayLiteral _, env, s, h =>
      ⟨by first | (unfold foldValue evalValuePS evalValueP; rfl) | (unfold foldValue evalValuePS; rfl),
       fun val s' hEv => h.of_bindings_shadow_pair (evalValuePS_bindings_shadow_eq_nonNest props uc cp _ _ s s' val
         (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩
  | .addOutput _ _ _, env, s, h | .addRawOutput _ _, env, s, h
  | .addDataOutput _ _, env, s, h
  | .rawScript _ _ _, env, s, h =>
      ⟨by unfold foldValue evalValuePS; rfl,
       fun val s' hEv => h.of_bindings_shadow_pair (evalValuePS_bindings_shadow_eq_nonNest props uc cp _ _ s s' val
         (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩

theorem evalBindingsPS_foldBindings_eq (p : ANFProgram) :
    ∀ (bs : List ANFBinding) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalBindingsPS props uc cp (foldConstants p).methods s (foldBindings env bs).1 =
        evalBindingsPS props uc cp p.methods s bs ∧
      (∀ s', evalBindingsPS props uc cp p.methods s bs = .ok s' → ConstEnvAgrees (foldBindings env bs).2 s')
  | [], env, s, h =>
      ⟨by unfold evalBindingsPS; rfl,
       fun s' hEv => by unfold evalBindingsPS at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | .mk nm v src :: rest, env, s, h => by
      simp only [foldBindings, foldBinding]
      have hV := evalValuePS_foldValue_eq p v env s h
      have hEq : evalBindingsPS props uc cp (foldConstants p).methods s (.mk nm (foldValue env v).1 src :: (foldBindings (updateConstEnv (foldValue env v).2 nm (foldValue env v).1) rest).1) =
                 evalBindingsPS props uc cp p.methods s (.mk nm v src :: rest) := by
        rw [evalBindingsPS.eq_2, evalBindingsPS.eq_2]
        simp only [Bind.bind, Except.bind, hV.1]
        cases hEvV : evalValuePS props uc cp p.methods s v with
        | error _ => rfl
        | ok q =>
            rcases q with ⟨val, s1⟩
            have hEnv1 := hV.2 val s1 hEvV
            have hEnv2 := constEnvAgrees_after_foldStepPS props uc cp (nm := nm) hEnv1 (hV.1.trans hEvV)
            exact (evalBindingsPS_foldBindings_eq p rest _ (s1.addBinding nm val) hEnv2).1
      refine ⟨hEq, fun s' hEv => ?_⟩
      rw [evalBindingsPS.eq_2] at hEv
      obtain ⟨⟨val, s1⟩, hEvV, hEv⟩ := except_bind_ok hEv
      have hEnv1 := hV.2 val s1 hEvV
      have hEnv2 := constEnvAgrees_after_foldStepPS props uc cp (nm := nm) hEnv1 (hV.1.trans hEvV)
      exact (evalBindingsPS_foldBindings_eq p rest _ (s1.addBinding nm val) hEnv2).2 s' hEv

end

/-- **Unconditional exact preservation of the stateful evaluator `evalBindingsPS`
under `foldConstants`** (every `props` / `usesCodePart` / `codePart`). -/
theorem evalBindingsPS_foldConstants_eq (p : ANFProgram) (m : ANFMethod) (s : State) :
    evalBindingsPS props uc cp (foldConstants p).methods s (foldMethod m).body =
    evalBindingsPS props uc cp p.methods s m.body :=
  (evalBindingsPS_foldBindings_eq props uc cp p m.body ConstEnv.empty s (ConstEnvAgrees.empty s)).1

end Stateful

end ConstantFold
end RunarVerification.ANF
