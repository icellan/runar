import RunarVerification.Stack.CompSim.ParametricCtor
import RunarVerification.Stack.CompSim.StatefulDispatch

/-!
# Compositional Simulation — Universal Parametric Constructor-Template Certification (Stateful & Stateful Dispatch)

Wave 88b: extends `CompSim.ParametricCtor` to **stateful** (`StatefulSmartContract`)
and **multi-method stateful dispatch** contracts with unbound readonly constructor
properties.

For any stateful contract `p` accepted by `parametricCtorStatefulLowSFuelVerifiedB`
(or multi-method dispatch contract accepted by
`parametricCtorStatefulDispatchLowSFuelVerifiedB`), and **EVERY** valid constructor
argument assignment `ctorArgs : Nat → PushVal` satisfying `ReadonlyCtorArgsValid`,
splicing `ctorArgs` directly into the compiled template's `.placeholder` slots via
`spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs` produces
wire bytes that:
1. Satisfy consensus `SCRIPT_VERIFY_MINIMALDATA` (`checkMinimalDataBytes = true`),
2. Agree with `ANF.Eval.evalBindingsPSFuel` / `evalBindingsPS` (on stateful arms)
   and `ANF.Eval.evalBindingsPFuel` / `evalBindingsP` (on stateless arms) under
   consensus-faithful `acceptAgrees` on **every** symbolic well-typed entry state,
   parameterized ONLY on `PushTxOracleConsistentFor` for the selected stateful arm, and
3. Unconditionally reject every out-of-range dispatch selector (`scriptAccepts = false`).

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ParametricCtorStateful

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Lower (StackMap)
open RunarVerification.Stack.Eval (StackState runOps stepNonIf runOpcode scriptAccepts acceptAgrees)
open RunarVerification.Stack.Sim (runOps_append)
open RunarVerification.Script
open RunarVerification.Script.Parse
open RunarVerification.Stack.CompSim.ParametricPeephole
open RunarVerification.Stack.CompSim.ParametricCtor
open RunarVerification.Stack.CompSim.DeploymentSplicing
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone

/-! ## 1. `bindReadonlyCtorProps` Invariance Helpers for Stateful Checkers -/

theorem bindReadonlyCtorProps_any_readonly_name (props : List ANFProperty)
    (ctorArgs : Nat → PushVal) (nm : String) :
    (bindReadonlyCtorProps props ctorArgs).any (fun q => q.readonly && q.name == nm) =
    props.any (fun q => q.readonly && q.name == nm) := by
  unfold bindReadonlyCtorProps
  induction props with
  | nil => rfl
  | cons pr rest ih =>
      simp only [List.map_cons, List.any_cons]
      have hH : (let p' := if pr.readonly && pr.initialValue.isNone then
                   { pr with initialValue := some (pushValToConst (ctorArgs (ctorParamIndexOf (pr :: rest) pr.name))) }
                 else pr
                 p'.readonly && p'.name == nm) = (pr.readonly && pr.name == nm) := by
        split <;> rfl
      have hTail : ∀ (xs : List ANFProperty) (f : ANFProperty → ANFProperty),
          (∀ x, (f x).readonly = x.readonly ∧ (f x).name = x.name) →
          (xs.map f).any (fun q => q.readonly && q.name == nm) =
          xs.any (fun q => q.readonly && q.name == nm) := by
        intro xs f hf
        induction xs with
        | nil => rfl
        | cons x xr ihX =>
            simp only [List.map_cons, List.any_cons, (hf x).1, (hf x).2, ihX]
      rw [hH]
      congr 1
      exact hTail rest _ (fun x => by split <;> exact ⟨rfl, rfl⟩)

theorem bindReadonlyCtorProps_methodUsesCodePart (progMethods : List ANFMethod)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) (m : ANFMethod) :
    methodUsesCodePart progMethods (bindReadonlyCtorProps props ctorArgs) m =
    methodUsesCodePart progMethods props m := by
  unfold methodUsesCodePart
  rw [bindReadonlyCtorProps_varLenPropNames]

theorem bindReadonlyCtorProps_emitCodePartAuthStruct (sm : StackMap)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) :
    emitCodePartAuthenticationStruct sm (bindReadonlyCtorProps props ctorArgs) =
    emitCodePartAuthenticationStruct sm props := by
  unfold emitCodePartAuthenticationStruct
  rw [bindReadonlyCtorProps_hasStateSection, bindReadonlyCtorProps_fixedStateSectionLength]

theorem bindReadonlyCtorProps_checkGetStateScript (props : List ANFProperty)
    (ctorArgs : Nat → PushVal) (γProp : List (String × ValType))
    (outerProt : List String) (sm : StackMap) (tags : List STag)
    (untouched : List String) (bn : String) :
    checkGetStateScript (bindReadonlyCtorProps props ctorArgs) γProp outerProt sm tags untouched bn =
    checkGetStateScript props γProp outerProt sm tags untouched bn := by
  unfold checkGetStateScript
  rw [bindReadonlyCtorProps_filter_mutable]

theorem bindReadonlyCtorProps_checkAddOutput (props : List ANFProperty)
    (ctorArgs : Nat → PushVal) (ci : Nat) (lu : List (String × Nat))
    (outerProt : List String) (γB : List (String × ValType))
    (sm : StackMap) (tags : List STag) (sat : String) (vs : List String) (bn : String) :
    checkAddOutput (bindReadonlyCtorProps props ctorArgs) ci lu outerProt γB sm tags sat vs bn =
    checkAddOutput props ci lu outerProt γB sm tags sat vs bn := by
  unfold checkAddOutput
  rw [bindReadonlyCtorProps_filter_mutable]

theorem bindReadonlyCtorProps_checkStatefulIfValPost (smBranch : StackMap) (tBranch : List STag)
    (stParent stThn stEls : SCheckState) (bn : String)
    (thn els : List ANFBinding) (results : List String)
    (props : List ANFProperty) (ctorArgs : Nat → PushVal) (innerProt : List String) :
    checkStatefulIfValPost smBranch tBranch stParent stThn stEls bn thn els results
      (bindReadonlyCtorProps props ctorArgs) innerProt =
    checkStatefulIfValPost smBranch tBranch stParent stThn stEls bn thn els results
      props innerProt := by
  unfold checkStatefulIfValPost
  simp only [bindReadonlyCtorProps_hasStaleFallbackAdopt]

private theorem checkSConstVal_pushValToConst (pv : PushVal) (t : ValType)
    (hTy : pushValHasValType pv t) :
    checkSConstVal (pushValToConst pv) = some t := by
  cases pv <;> cases t <;> simp [pushValHasValType, pushValToConst, checkSConstVal] at hTy ⊢

private theorem loadProp_bindReadonlyCtor_eq (props : List ANFProperty)
    (ctorArgs : Nat → PushVal)
    (hSup : allUnboundReadonlySupported props = true)
    (hDistinct : (props.map (·.name)).Nodup)
    (hValid : ReadonlyCtorArgsValid props ctorArgs)
    (st : SCheckState) (bn n : String) :
    (match (bindReadonlyCtorProps props ctorArgs).find? (·.name = n) with
     | some prop =>
         if prop.readonly || st.untouched.contains prop.name then
           match prop.initialValue with
           | some iv =>
               match checkSConstVal iv with
               | some t =>
                   some { st with
                     sm := st.sm.push bn
                     tags := .bind :: maskBindTags st.sm st.tags bn
                     γB := (bn, t) :: st.γB }
               | none => none
           | none =>
               some { st with
                 sm := st.sm.push bn
                 tags := .bind :: maskBindTags st.sm st.tags bn
                 γB := (bn, .tInt) :: st.γB }
         else none
     | none => none) =
    (match (bindReadonlyCtorProps props (canonicalCtorArgs props)).find? (·.name = n) with
     | some prop =>
         if prop.readonly || st.untouched.contains prop.name then
           match prop.initialValue with
           | some iv =>
               match checkSConstVal iv with
               | some t =>
                   some { st with
                     sm := st.sm.push bn
                     tags := .bind :: maskBindTags st.sm st.tags bn
                     γB := (bn, t) :: st.γB }
               | none => none
           | none =>
               some { st with
                 sm := st.sm.push bn
                 tags := .bind :: maskBindTags st.sm st.tags bn
                 γB := (bn, .tInt) :: st.γB }
         else none
     | none => none) := by
  have hF1 : (bindReadonlyCtorProps props ctorArgs).find? (·.name = n) =
      (props.find? (·.name == n)).map (fun pr =>
        if pr.readonly && pr.initialValue.isNone then
          { pr with initialValue := some (pushValToConst (ctorArgs (ctorParamIndexOf props pr.name))) }
        else pr) := by
    have hEq := bindReadonlyCtorProps_find? props ctorArgs n
    simpa [beq_iff_eq] using hEq
  have hF2 : (bindReadonlyCtorProps props (canonicalCtorArgs props)).find? (·.name = n) =
      (props.find? (·.name == n)).map (fun pr =>
        if pr.readonly && pr.initialValue.isNone then
          { pr with initialValue := some (pushValToConst (canonicalCtorArgs props (ctorParamIndexOf props pr.name))) }
        else pr) := by
    have hEq := bindReadonlyCtorProps_find? props (canonicalCtorArgs props) n
    simpa [beq_iff_eq] using hEq
  rw [hF1, hF2]
  cases hOrig : props.find? (·.name == n) with
  | none => rfl
  | some pr =>
      simp only [Option.map_some]
      cases hRo : pr.readonly with
      | false => simp [hRo]
      | true =>
          cases hIv : pr.initialValue with
          | some iv => simp [hRo, hIv]
          | none =>
              simp only [Option.isNone_none, Bool.and_self, ↓reduceIte, Bool.true_or]
              have hMem : pr ∈ props := List.mem_of_find?_eq_some hOrig
              have hIdx := unboundCtorProps_get_of_mem_nodup props hDistinct pr hMem hIv
              have hTy1 : pushValHasValType (ctorArgs (ctorParamIndexOf props pr.name)) (ctorValTypeAt props (ctorParamIndexOf props pr.name)) := by
                have hN := normalizeReadonlyCtorArgs_hasType props ctorArgs hValid (ctorParamIndexOf props pr.name)
                have hEqN := normalizeReadonlyCtorArgs_eq_on_readonly props ctorArgs (ctorParamIndexOf props pr.name) pr hIdx hRo
                rwa [hEqN] at hN
              have hCanValid := canonicalCtorArgs_valid props hSup
              have hTy2 : pushValHasValType (canonicalCtorArgs props (ctorParamIndexOf props pr.name)) (ctorValTypeAt props (ctorParamIndexOf props pr.name)) := by
                have hN := normalizeReadonlyCtorArgs_hasType props (canonicalCtorArgs props) hCanValid (ctorParamIndexOf props pr.name)
                have hEqN := normalizeReadonlyCtorArgs_eq_on_readonly props (canonicalCtorArgs props) (ctorParamIndexOf props pr.name) pr hIdx hRo
                rwa [hEqN] at hN
              rw [checkSConstVal_pushValToConst _ _ hTy1, checkSConstVal_pushValToConst _ _ hTy2]

/-! ## 2. `structureFlatIfs_subst` and `splitAtRawBytes_subst` -/

theorem stackOpsNodeCount_subst (args : Nat → PushVal) :
    ∀ (ops : List StackOp), stackOpsNodeCount (substitutePlaceholdersTree args ops) = stackOpsNodeCount ops
  | [] => rfl
  | op :: rest => by
      simp only [substitutePlaceholdersTree]
      cases op with
      | ifOp thn els =>
          cases els with
          | none =>
              simp only [substitutePlaceholdersTreeOp, stackOpsNodeCount]
              rw [stackOpsNodeCount_subst args thn, stackOpsNodeCount_subst args rest]
          | some e =>
              simp only [substitutePlaceholdersTreeOp, stackOpsNodeCount]
              rw [stackOpsNodeCount_subst args thn, stackOpsNodeCount_subst args e, stackOpsNodeCount_subst args rest]
      | placeholder _ _ | push _ | dup | swap | roll _ | pick _ | pickStruct _
        | drop | nip | over | rot | tuck | opcode _ | pushCodesepIndex | rawBytes _ =>
          simp only [substitutePlaceholdersTreeOp, stackOpsNodeCount]
          rw [stackOpsNodeCount_subst args rest]
termination_by ops => sizeOf ops
decreasing_by
  all_goals (simp_wf; try omega)

private theorem structureFlatIfsAux_subst (args : Nat → PushVal) :
    ∀ (fuel : Nat) (ops : List StackOp) (stop : Bool),
      structureFlatIfsAux fuel (substitutePlaceholdersTree args ops) stop =
      (structureFlatIfsAux fuel ops stop).map (fun (out, rem) =>
        (substitutePlaceholdersTree args out, substitutePlaceholdersTree args rem))
  | 0, _, _ => rfl
  | fuel + 1, [], stop => by cases stop <;> rfl
  | fuel + 1, op :: rest, stop => by
      simp only [substitutePlaceholdersTree]
      cases op with
      | opcode code =>
          simp only [substitutePlaceholdersTreeOp]
          unfold structureFlatIfsAux
          by_cases hE : code = "OP_ELSE"
          · subst hE; cases stop <;> simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
          · have hEB : (code == "OP_ELSE") = false := beq_false_of_ne hE
            simp only [hEB, Bool.false_eq_true, ↓reduceIte]
            by_cases hN : code = "OP_ENDIF"
            · subst hN; cases stop <;> simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
            · have hNB : (code == "OP_ENDIF") = false := beq_false_of_ne hN
              simp only [hNB, Bool.false_eq_true, ↓reduceIte]
              by_cases hIf : code = "OP_IF"
              · subst hIf
                simp only [beq_self_eq_true, ↓reduceIte]
                rw [structureFlatIfsAux_subst args fuel rest true]
                cases hT : structureFlatIfsAux fuel rest true with
                | none => rfl
                | some pT =>
                    rcases pT with ⟨thn, afterThn⟩
                    simp only [Option.map_some]
                    cases afterThn with
                    | nil => simp [substitutePlaceholdersTree]
                    | cons sep afterSep =>
                        simp only [substitutePlaceholdersTree]
                        cases sep with
                        | opcode sepCode =>
                            simp only [substitutePlaceholdersTreeOp]
                            by_cases hEnd : sepCode = "OP_ENDIF"
                            · subst hEnd
                              change (match structureFlatIfsAux fuel (substitutePlaceholdersTree args afterSep) stop with
                                | some (more, rem) => some (.ifOp (substitutePlaceholdersTree args thn) none :: more, rem)
                                | none => none) =
                                Option.map (fun p => (substitutePlaceholdersTree args p.1, substitutePlaceholdersTree args p.2))
                                  (match structureFlatIfsAux fuel afterSep stop with
                                   | some (more, rem) => some (.ifOp thn none :: more, rem)
                                   | none => none)
                              rw [structureFlatIfsAux_subst args fuel afterSep stop]
                              cases hM : structureFlatIfsAux fuel afterSep stop with
                              | none => rfl
                              | some pM =>
                                  rcases pM with ⟨more, rem⟩
                                  simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
                            · by_cases hEls : sepCode = "OP_ELSE"
                              · subst hEls
                                change (match structureFlatIfsAux fuel (substitutePlaceholdersTree args afterSep) true with
                                  | some (els, .opcode "OP_ENDIF" :: afterEnd) =>
                                      if els.isEmpty then none
                                      else match structureFlatIfsAux fuel afterEnd stop with
                                        | some (more, rem) => some (.ifOp (substitutePlaceholdersTree args thn) (some els) :: more, rem)
                                        | none => none
                                  | _ => none) =
                                  Option.map (fun p => (substitutePlaceholdersTree args p.1, substitutePlaceholdersTree args p.2))
                                    (match structureFlatIfsAux fuel afterSep true with
                                     | some (els, .opcode "OP_ENDIF" :: afterEnd) =>
                                         if els.isEmpty then none
                                         else match structureFlatIfsAux fuel afterEnd stop with
                                           | some (more, rem) => some (.ifOp thn (some els) :: more, rem)
                                           | none => none
                                     | _ => none)
                                rw [structureFlatIfsAux_subst args fuel afterSep true]
                                cases hE2 : structureFlatIfsAux fuel afterSep true with
                                | none => rfl
                                | some pE =>
                                    rcases pE with ⟨els, afterEls⟩
                                    simp only [Option.map_some]
                                    cases afterEls with
                                    | nil => simp [substitutePlaceholdersTree]
                                    | cons sep2 afterEnd =>
                                        simp only [substitutePlaceholdersTree]
                                        cases sep2 with
                                        | opcode sep2Code =>
                                            simp only [substitutePlaceholdersTreeOp]
                                            by_cases hEnd2 : sep2Code = "OP_ENDIF"
                                            · subst hEnd2
                                              change (if (substitutePlaceholdersTree args els).isEmpty then none
                                                else match structureFlatIfsAux fuel (substitutePlaceholdersTree args afterEnd) stop with
                                                  | some (more, rem) => some (.ifOp (substitutePlaceholdersTree args thn) (some (substitutePlaceholdersTree args els)) :: more, rem)
                                                  | none => none) =
                                                Option.map (fun p => (substitutePlaceholdersTree args p.1, substitutePlaceholdersTree args p.2))
                                                  (if els.isEmpty then none
                                                   else match structureFlatIfsAux fuel afterEnd stop with
                                                     | some (more, rem) => some (.ifOp thn (some els) :: more, rem)
                                                     | none => none)
                                              have hEmp : (substitutePlaceholdersTree args els).isEmpty = els.isEmpty := by
                                                cases els <;> rfl
                                              rw [hEmp]
                                              cases els.isEmpty with
                                              | true => rfl
                                              | false =>
                                                  simp only [Bool.false_eq_true, ↓reduceIte]
                                                  rw [structureFlatIfsAux_subst args fuel afterEnd stop]
                                                  cases hM : structureFlatIfsAux fuel afterEnd stop with
                                                  | none => rfl
                                                  | some pM =>
                                                      rcases pM with ⟨more, rem⟩
                                                      simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
                                            · simp [hEnd2]
                                        | placeholder _ _ | push _ | dup | swap | roll _ | pick _ | pickStruct _
                                          | drop | nip | over | rot | tuck | ifOp _ _ | pushCodesepIndex | rawBytes _ =>
                                            simp [substitutePlaceholdersTreeOp]
                              · simp [hEnd, hEls]
                        | placeholder _ _ | push _ | dup | swap | roll _ | pick _ | pickStruct _
                          | drop | nip | over | rot | tuck | ifOp _ _ | pushCodesepIndex | rawBytes _ =>
                            simp [substitutePlaceholdersTreeOp]
              · have hIfB : (code == "OP_IF") = false := beq_false_of_ne hIf
                simp only [hIfB, Bool.false_eq_true, ↓reduceIte]
                rw [structureFlatIfsAux_subst args fuel rest stop]
                cases hM : structureFlatIfsAux fuel rest stop with
                | none => rfl
                | some pM =>
                    rcases pM with ⟨more, rem⟩
                    simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
      | ifOp t e =>
          cases e with
          | none =>
              simp only [substitutePlaceholdersTreeOp]
              unfold structureFlatIfsAux
              rw [structureFlatIfsAux_subst args fuel t false]
              cases hT : structureFlatIfsAux fuel t false with
              | none => rfl
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  cases rT with
                  | cons _ _ => simp [substitutePlaceholdersTree]
                  | nil =>
                      simp only [Option.map_some, substitutePlaceholdersTree]
                      rw [structureFlatIfsAux_subst args fuel rest stop]
                      cases hM : structureFlatIfsAux fuel rest stop with
                      | none => rfl
                      | some pM =>
                          rcases pM with ⟨more, rem⟩
                          simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
          | some e =>
              simp only [substitutePlaceholdersTreeOp]
              unfold structureFlatIfsAux
              rw [structureFlatIfsAux_subst args fuel t false, structureFlatIfsAux_subst args fuel e false]
              cases hT : structureFlatIfsAux fuel t false with
              | none => rfl
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  cases rT with
                  | cons _ _ => simp [substitutePlaceholdersTree]
                  | nil =>
                      cases hE : structureFlatIfsAux fuel e false with
                      | none => simp [substitutePlaceholdersTree]
                      | some pE =>
                          rcases pE with ⟨e', rE⟩
                          cases rE with
                          | cons _ _ => simp [substitutePlaceholdersTree]
                          | nil =>
                              simp only [Option.map_some, substitutePlaceholdersTree]
                              rw [structureFlatIfsAux_subst args fuel rest stop]
                              cases hM : structureFlatIfsAux fuel rest stop with
                              | none => rfl
                              | some pM =>
                                  rcases pM with ⟨more, rem⟩
                                  simp only [Option.map_some]
                                  have hEmp1 : (substitutePlaceholdersTree args e).isEmpty = e.isEmpty := by
                                    cases e <;> rfl
                                  have hEmp2 : (substitutePlaceholdersTree args e').isEmpty = e'.isEmpty := by
                                    cases e' <;> rfl
                                  rw [hEmp1, hEmp2]
                                  cases (e.isEmpty != e'.isEmpty) with
                                  | true => rfl
                                  | false =>
                                      simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]
      | placeholder _ _ | push _ | dup | swap | roll _ | pick _ | pickStruct _
        | drop | nip | over | rot | tuck | pushCodesepIndex | rawBytes _ =>
          simp only [substitutePlaceholdersTreeOp]
          unfold structureFlatIfsAux
          rw [structureFlatIfsAux_subst args fuel rest stop]
          cases hM : structureFlatIfsAux fuel rest stop with
          | none => rfl
          | some pM =>
              rcases pM with ⟨more, rem⟩
              simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]

theorem structureFlatIfs_subst (args : Nat → PushVal) (ops : List StackOp) :
    structureFlatIfs (substitutePlaceholdersTree args ops) =
    (structureFlatIfs ops).map (substitutePlaceholdersTree args) := by
  unfold structureFlatIfs
  rw [stackOpsNodeCount_subst, structureFlatIfsAux_subst]
  cases h : structureFlatIfsAux (stackOpsNodeCount ops + 1) ops false with
  | none => rfl
  | some p =>
      rcases p with ⟨out, rem⟩
      cases rem with
      | nil => simp [substitutePlaceholdersTree]
      | cons _ _ => simp [substitutePlaceholdersTree]

theorem splitAtRawBytes_subst (args : Nat → PushVal) :
    ∀ (ops : List StackOp),
      splitAtRawBytes (substitutePlaceholdersTree args ops) =
      (splitAtRawBytes ops).map (fun (pre, blob, post) =>
        (substitutePlaceholdersTree args pre, blob, substitutePlaceholdersTree args post))
  | [] => rfl
  | op :: rest => by
      simp only [substitutePlaceholdersTree]
      cases op with
      | rawBytes blob =>
          simp [substitutePlaceholdersTreeOp, splitAtRawBytes, substitutePlaceholdersTree]
      | ifOp thn els =>
          cases els with
          | none =>
              simp only [substitutePlaceholdersTreeOp]
              unfold splitAtRawBytes
              rw [splitAtRawBytes_subst args rest]
              cases splitAtRawBytes rest with
              | none => rfl
              | some tri => rcases tri with ⟨pre, blob, post⟩; rfl
          | some e =>
              simp only [substitutePlaceholdersTreeOp]
              unfold splitAtRawBytes
              rw [splitAtRawBytes_subst args rest]
              cases splitAtRawBytes rest with
              | none => rfl
              | some tri => rcases tri with ⟨pre, blob, post⟩; rfl
      | placeholder _ _ | push _ | dup | swap | roll _ | pick _ | pickStruct _
        | drop | nip | over | rot | tuck | opcode _ | pushCodesepIndex =>
          simp only [substitutePlaceholdersTreeOp]
          unfold splitAtRawBytes
          rw [splitAtRawBytes_subst args rest]
          cases splitAtRawBytes rest with
          | none => rfl
          | some tri =>
              rcases tri with ⟨pre, blob, post⟩
              simp [substitutePlaceholdersTree, substitutePlaceholdersTreeOp]

/-! ## 3. Congruence of `checkStatefulBindings` Under `bindReadonlyCtorProps` -/

private theorem checkStatefulBinding_nonRec_congr
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal)
    (hSup : allUnboundReadonlySupported props = true)
    (hDistinct : (props.map (·.name)).Nodup)
    (hValid : ReadonlyCtorArgsValid props ctorArgs)
    (uc : Bool) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (constInts : List (String × Int)) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (st : SCheckState) (bn : String) (v : ANFValue) (loc : Option SourceLoc)
    (stateProt : List String) (inInlinedHelper : Bool)
    (declaredArm : Option Lower.DeclaredArm)
    (hNR : match v with
      | .ifVal _ _ _ _ | .loop _ _ _ _ _ | .methodCall _ _ _ => False
      | _ => True) :
    checkStatefulBinding progMethods (bindReadonlyCtorProps props ctorArgs) uc γP budget idx lu
      outerProt constInts insideBranch arrayElems st ⟨bn, v, loc⟩ stateProt inInlinedHelper declaredArm =
    checkStatefulBinding progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) uc γP budget idx lu
      outerProt constInts insideBranch arrayElems st ⟨bn, v, loc⟩ stateProt inInlinedHelper declaredArm := by
  cases v with
  | ifVal _ _ _ _ | loop _ _ _ _ _ | methodCall _ _ _ => exact False.elim hNR
  | loadProp n =>
      unfold checkStatefulBinding; simp only []
      cases st.sm.depth? n with
      | some _ => rfl
      | none => exact loadProp_bindReadonlyCtor_eq props ctorArgs hSup hDistinct hValid st bn n
  | deserializeState pre =>
      unfold checkStatefulBinding; simp only [bindReadonlyCtorProps_filter_mutable]
  | updateProp propName ref =>
      unfold checkStatefulBinding; simp only [bindReadonlyCtorProps_any_readonly_name]
  | getStateScript =>
      unfold checkStatefulBinding; simp only [bindReadonlyCtorProps_checkGetStateScript]
  | addOutput sat vs _ =>
      unfold checkStatefulBinding; simp only [bindReadonlyCtorProps_checkAddOutput]
  | loadConst c =>
      cases c <;> (unfold checkStatefulBinding; rfl)
  | loadParam _ | binOp _ _ _ _ | unaryOp _ _ _ | assert _
    | addRawOutput _ _ | addDataOutput _ _ | call _ _
    | checkPreimage _ _ _ | arrayLiteral _ | rawScript _ _ _ =>
      unfold checkStatefulBinding; rfl

-- Pure abstract congruence lemmas for the 3 recursive arms of `checkStatefulBinding`
-- (NEVER mentioning `checkNoForeignPHVal`, ensuring O(ms) Lean 4.29 kernel checking).

private theorem checkStatefulBinding_ifVal_congr_abstract
    (progMethods : List ANFMethod) (p1 p2 p0 : List ANFProperty)
    (uc : Bool) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (constInts : List (String × Int)) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (st : SCheckState) (bn cond : String) (thn els : List ANFBinding) (results : List String)
    (loc : Option SourceLoc) (stateProt : List String) (inInlinedHelper : Bool)
    (declaredArm : Option Lower.DeclaredArm)
    (hLUThn1 : Lower.extendLastUsesForHelpers progMethods p1 thn (Lower.computeLastUses thn) =
               Lower.extendLastUsesForHelpers progMethods p0 thn (Lower.computeLastUses thn))
    (hLUThn2 : Lower.extendLastUsesForHelpers progMethods p2 thn (Lower.computeLastUses thn) =
               Lower.extendLastUsesForHelpers progMethods p0 thn (Lower.computeLastUses thn))
    (hLUEls1 : Lower.extendLastUsesForHelpers progMethods p1 els (Lower.computeLastUses els) =
               Lower.extendLastUsesForHelpers progMethods p0 els (Lower.computeLastUses els))
    (hLUEls2 : Lower.extendLastUsesForHelpers progMethods p2 els (Lower.computeLastUses els) =
               Lower.extendLastUsesForHelpers progMethods p0 els (Lower.computeLastUses els))
    (hPost : ∀ smB tB stT stE innerP,
        checkStatefulIfValPost smB tB st stT stE bn thn els results p1 innerP =
        checkStatefulIfValPost smB tB st stT stE bn thn els results p2 innerP)
    (hThnEq : ∀ dC,
        st.sm.depth? cond = some dC →
        lookupType st.γB cond = some .tBool →
        st.tags[dC]? = some .bind →
        let cC := !Lower.listContains outerProt cond && Lower.isLastUse lu cond idx
        let smBranch := (Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1
        let tBranch := (bringToTopSTags st.tags dC cC).drop 1
        let innerProt :=
          if results.isEmpty then Lower.computeBranchProtected smBranch lu idx outerProt
          else Lower.computeBranchProtected smBranch lu idx outerProt
                ++ results.filter (fun n => (smBranch.depth? n).isSome)
        let stThnIn : SCheckState := { st with sm := smBranch, tags := tBranch, localBindings := thn.map (·.name) }
        let thnLU := Lower.extendLastUsesForHelpers progMethods p0 thn (Lower.computeLastUses thn)
        let armDeclared := mkArmDeclared inInlinedHelper smBranch results els declaredArm
        checkStatefulBindings progMethods p1 uc γP budget 0 thnLU innerProt constInts true arrayElems stThnIn thn stateProt inInlinedHelper armDeclared =
        checkStatefulBindings progMethods p2 uc γP budget 0 thnLU innerProt constInts true arrayElems stThnIn thn stateProt inInlinedHelper armDeclared)
    (hElsEq : ∀ dC,
        st.sm.depth? cond = some dC →
        lookupType st.γB cond = some .tBool →
        st.tags[dC]? = some .bind →
        let cC := !Lower.listContains outerProt cond && Lower.isLastUse lu cond idx
        let smBranch := (Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1
        let tBranch := (bringToTopSTags st.tags dC cC).drop 1
        let innerProt :=
          if results.isEmpty then Lower.computeBranchProtected smBranch lu idx outerProt
          else Lower.computeBranchProtected smBranch lu idx outerProt
                ++ results.filter (fun n => (smBranch.depth? n).isSome)
        let stElsIn : SCheckState := { st with sm := smBranch, tags := tBranch, localBindings := els.map (·.name) }
        let elsLU := Lower.extendLastUsesForHelpers progMethods p0 els (Lower.computeLastUses els)
        let armDeclared := mkArmDeclared inInlinedHelper smBranch results els declaredArm
        checkStatefulBindings progMethods p1 uc γP budget 0 elsLU innerProt constInts true arrayElems stElsIn els stateProt inInlinedHelper armDeclared =
        checkStatefulBindings progMethods p2 uc γP budget 0 elsLU innerProt constInts true arrayElems stElsIn els stateProt inInlinedHelper armDeclared) :
    checkStatefulBinding progMethods p1 uc γP budget idx lu outerProt constInts insideBranch arrayElems st ⟨bn, .ifVal cond thn els results, loc⟩ stateProt inInlinedHelper declaredArm =
    checkStatefulBinding progMethods p2 uc γP budget idx lu outerProt constInts insideBranch arrayElems st ⟨bn, .ifVal cond thn els results, loc⟩ stateProt inInlinedHelper declaredArm := by
  conv => lhs; unfold checkStatefulBinding
  conv => rhs; unfold checkStatefulBinding
  dsimp only
  cases hD : st.sm.depth? cond with
  | none => rfl
  | some dC =>
      cases hTy : lookupType st.γB cond with
      | none => rfl
      | some ty =>
          cases ty with
          | tInt | tBytes => rfl
          | tBool =>
              dsimp only
              cases hTag : (st.tags[dC]? == some .bind) with
              | false => rfl
              | true =>
                  have hTagEq : st.tags[dC]? = some .bind := beq_iff_eq.mp hTag
                  simp only [↓reduceIte, hLUThn1, hLUThn2, hLUEls1, hLUEls2]
                  rw [hThnEq dC hD hTy hTagEq, hElsEq dC hD hTy hTagEq]
                  cases checkStatefulBindings progMethods p2 uc γP budget 0 _ _ constInts true arrayElems _ thn stateProt inInlinedHelper _ with
                  | none => rfl
                  | some stThnBody =>
                      cases checkStatefulBindings progMethods p2 uc γP budget 0 _ _ constInts true arrayElems _ els stateProt inInlinedHelper _ with
                      | none => rfl
                      | some stElsBody =>
                          dsimp only
                          cases removeConsumedSTagsGo stThnBody.sm stThnBody.tags _ with
                          | none => rfl
                          | some pT =>
                              cases removeConsumedSTagsGo stElsBody.sm stElsBody.tags _ with
                              | none => rfl
                              | some pE =>
                                  dsimp only
                                  exact hPost _ _ _ _ _

private theorem checkStatefulBinding_loop_congr_abstract
    (progMethods : List ANFMethod) (p1 p2 p0 : List ANFProperty)
    (uc : Bool) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (constInts : List (String × Int)) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (st : SCheckState) (bn : String) (count : Nat) (body : List ANFBinding) (iterVar : String)
    (start step : Int) (loc : Option SourceLoc) (stateProt : List String) (inInlinedHelper : Bool)
    (declaredArm : Option Lower.DeclaredArm)
    (hHOR1 : Lower.bodyHelperOuterRefs progMethods p1 body iterVar = Lower.bodyHelperOuterRefs progMethods p0 body iterVar)
    (hHOR2 : Lower.bodyHelperOuterRefs progMethods p2 body iterVar = Lower.bodyHelperOuterRefs progMethods p0 body iterVar)
    (hLU1 : Lower.extendLastUsesForHelpers progMethods p1 body (Lower.computeLastUses body) =
            Lower.extendLastUsesForHelpers progMethods p0 body (Lower.computeLastUses body))
    (hLU2 : Lower.extendLastUsesForHelpers progMethods p2 body (Lower.computeLastUses body) =
            Lower.extendLastUsesForHelpers progMethods p0 body (Lower.computeLastUses body))
    (hMut1 : Lower.mutablePropNames p1 = Lower.mutablePropNames p0)
    (hMut2 : Lower.mutablePropNames p2 = Lower.mutablePropNames p0)
    (hIters :
        declaredArm.isSome = false →
        γP.any (·.1 == iterVar) = false →
        let baseOuterRefs := Lower.bodyOuterRefs body iterVar
        let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods p0 body iterVar
        let outerRefs :=
          match helperOuterRefs with
          | [] => baseOuterRefs
          | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
        let naturalLU := Lower.extendLastUsesForHelpers progMethods p0 body (Lower.computeLastUses body)
        let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
        let usedAfterLoop := outerRefs.filter fun r =>
          Lower.listContains outerProt r ||
          (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))
        let finalLU :=
          match usedAfterLoop with
          | [] => naturalLU
          | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
        let loopLocal := st.localBindings ++ body.map (·.name)
        let loopStateProt :=
          if Lower.bindingsHaveGetStateScript body then Lower.mutablePropNames p0 else []
        checkStatefulLoopIters progMethods p1 uc γP budget finalLU nonFinalLU
          loopLocal constInts body iterVar insideBranch arrayElems st count loopStateProt inInlinedHelper =
        checkStatefulLoopIters progMethods p2 uc γP budget finalLU nonFinalLU
          loopLocal constInts body iterVar insideBranch arrayElems st count loopStateProt inInlinedHelper) :
    checkStatefulBinding progMethods p1 uc γP budget idx lu outerProt constInts insideBranch arrayElems st ⟨bn, .loop count body iterVar start step, loc⟩ stateProt inInlinedHelper declaredArm =
    checkStatefulBinding progMethods p2 uc γP budget idx lu outerProt constInts insideBranch arrayElems st ⟨bn, .loop count body iterVar start step, loc⟩ stateProt inInlinedHelper declaredArm := by
  conv => lhs; unfold checkStatefulBinding
  conv => rhs; unfold checkStatefulBinding
  dsimp only
  cases hDA : declaredArm.isSome with
  | true => simp
  | false =>
      cases hAny : γP.any (·.1 == iterVar) with
      | true => simp
      | false =>
          simp only [Bool.or_self, Bool.false_eq_true, ↓reduceIte,
            hHOR1, hHOR2, hLU1, hLU2, hMut1, hMut2]
          have hI := hIters hDA hAny
          dsimp only at hI
          cases hH : Lower.bodyHelperOuterRefs progMethods p0 body iterVar with
          | nil =>
              simp only [hH] at hI ⊢
              rw [list_filter_ext_pc (Lower.bodyOuterRefs body iterVar) _
                (fun r => Lower.listContains outerProt r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx)))
                (fun x => by cases hL : Lower.lastUsesLookup lu x <;> simp [hL])]
              cases hU : (Lower.bodyOuterRefs body iterVar).filter (fun r => Lower.listContains outerProt r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))) with
              | nil => simp only [hU] at hI ⊢; rw [hI]
              | cons _ _ => simp only [hU] at hI ⊢; rw [hI]
          | cons hd tl =>
              simp only [hH] at hI ⊢
              rw [list_filter_ext_pc (Lower.bodyOuterRefs body iterVar ++ (hd :: tl).filter (fun r => !Lower.listContains (Lower.bodyOuterRefs body iterVar) r)) _
                (fun r => Lower.listContains outerProt r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx)))
                (fun x => by cases hL : Lower.lastUsesLookup lu x <;> simp [hL])]
              cases hU : (Lower.bodyOuterRefs body iterVar ++ (hd :: tl).filter (fun r => !Lower.listContains (Lower.bodyOuterRefs body iterVar) r)).filter (fun r => Lower.listContains outerProt r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))) with
              | nil => simp only [hU] at hI ⊢; rw [hI]
              | cons _ _ => simp only [hU] at hI ⊢; rw [hI]

private theorem checkStatefulBinding_methodCall_congr_abstract
    (progMethods : List ANFMethod) (p1 p2 p0 : List ANFProperty)
    (uc : Bool) (γP : List (String × ValType))
    (budget' idx : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (constInts : List (String × Int)) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (st : SCheckState) (bn obj method : String) (args : List String)
    (loc : Option SourceLoc) (stateProt : List String) (inInlinedHelper : Bool)
    (declaredArm : Option Lower.DeclaredArm)
    (hHide1 : ∀ m smA, Lower.hideCallerSlots progMethods p1 m args.length smA = Lower.hideCallerSlots progMethods p0 m args.length smA)
    (hHide2 : ∀ m smA, Lower.hideCallerSlots progMethods p2 m args.length smA = Lower.hideCallerSlots progMethods p0 m args.length smA)
    (hAnyPre1 : p1.any (·.name == "txPreimage") = p0.any (·.name == "txPreimage"))
    (hAnyPre2 : p2.any (·.name == "txPreimage") = p0.any (·.name == "txPreimage"))
    (hHR1 : ∀ m, Lower.helperOuterReads progMethods p1 m = Lower.helperOuterReads progMethods p0 m)
    (hHR2 : ∀ m, Lower.helperOuterReads progMethods p2 m = Lower.helperOuterReads progMethods p0 m)
    (hLU1 : ∀ (m : ANFMethod), Lower.extendLastUsesForHelpers progMethods p1 m.body (Lower.computeLastUses m.body) =
                 Lower.extendLastUsesForHelpers progMethods p0 m.body (Lower.computeLastUses m.body))
    (hLU2 : ∀ (m : ANFMethod), Lower.extendLastUsesForHelpers progMethods p2 m.body (Lower.computeLastUses m.body) =
                 Lower.extendLastUsesForHelpers progMethods p0 m.body (Lower.computeLastUses m.body))
    (hMut1 : Lower.mutablePropNames p1 = Lower.mutablePropNames p0)
    (hMut2 : Lower.mutablePropNames p2 = Lower.mutablePropNames p0)
    (hBody : ∀ m ΓC smPostObj tagsPostObj _pushedPh smOuter tagsOuter,
        Lower.lookupMethod progMethods method = some m →
        m.isPublic = false →
        distinctNamesH (m.params.map (·.name)) = true →
        (Lower.collectRawSlots m.body).isEmpty = true →
        args.length ≤ m.params.length →
        initialParamTypes? m.params = some ΓC →
        (match st.sm.depth? obj with
         | none => some (st.sm, st.tags)
         | some dObj => if st.tags[dObj]? == some .dead then some (st.sm.eraseIdx dObj, st.tags.eraseIdx dObj) else none) = some (smPostObj, tagsPostObj) →
        checkSMethodCallArgs idx lu outerProt args st.γB args (ΓC.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj =
          some (_pushedPh, smOuter, tagsOuter) →
        let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
        let ((smMut, tagsMut), (smTail, tagsTail)) := splitMutPrefix smOuter tagsOuter
        let smArgs := (pushedSm ++ smMut) ++ smTail
        let smHidden := (Lower.hideCallerSlots progMethods p0 m args.length smArgs).1
        let exposePre : Bool := !(p0.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)
        let helperProt := (Lower.helperOuterReads progMethods p0 m).filter fun n =>
          (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && (smHidden.depth? n).isSome)
        let bodyOuterProt := if helperProt.isEmpty then outerProt else outerProt ++ helperProt
        let innerLocal := m.body.map (·.name)
        let bodyLU := Lower.extendLastUsesForHelpers progMethods p0 m.body (Lower.computeLastUses m.body)
        let bodyConstInts := constInts ++ Lower.collectConstInts m.body
        let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
        let γPropCallee := if exposePre then ("txPreimage", .tBytes) :: st.γProp else st.γProp
        let tagsArgs := (List.replicate pushedSm.length .param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail
        let stCalleeIn : SCheckState :=
          { sm := smHidden, tags := tagsArgs, untouched := st.untouched,
            γB := [], γProp := γPropCallee, localBindings := innerLocal }
        let bodyStateProt := if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames p0 else []
        checkStatefulBindings progMethods p1 uc ΓC budget' 0 bodyLU bodyOuterProt bodyConstInts insideBranch bodyArrayElems stCalleeIn m.body bodyStateProt true none =
        checkStatefulBindings progMethods p2 uc ΓC budget' 0 bodyLU bodyOuterProt bodyConstInts insideBranch bodyArrayElems stCalleeIn m.body bodyStateProt true none)
    (hDepth : ∀ m ΓC smPostObj tagsPostObj _pushedPh smOuter tagsOuter,
        Lower.lookupMethod progMethods method = some m →
        m.isPublic = false →
        distinctNamesH (m.params.map (·.name)) = true →
        (Lower.collectRawSlots m.body).isEmpty = true →
        args.length ≤ m.params.length →
        initialParamTypes? m.params = some ΓC →
        (match st.sm.depth? obj with
         | none => some (st.sm, st.tags)
         | some dObj => if st.tags[dObj]? == some .dead then some (st.sm.eraseIdx dObj, st.tags.eraseIdx dObj) else none) = some (smPostObj, tagsPostObj) →
        checkSMethodCallArgs idx lu outerProt args st.γB args (ΓC.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj =
          some (_pushedPh, smOuter, tagsOuter) →
        let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
        let ((smMut, _), (smTail, _)) := splitMutPrefix smOuter tagsOuter
        let smArgs := (pushedSm ++ smMut) ++ smTail
        let smHidden := (Lower.hideCallerSlots progMethods p0 m args.length smArgs).1
        let helperProt := (Lower.helperOuterReads progMethods p0 m).filter fun n =>
          (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && (smHidden.depth? n).isSome)
        let bodyOuterProt := if helperProt.isEmpty then outerProt else outerProt ++ helperProt
        let innerLocal := m.body.map (·.name)
        let bodyLU := Lower.extendLastUsesForHelpers progMethods p0 m.body (Lower.computeLastUses m.body)
        let bodyConstInts := constInts ++ Lower.collectConstInts m.body
        let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
        let bodyStateProt := if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames p0 else []
        (structureFlatIfs (Lower.lowerBindingsP progMethods p1 budget' 0 bodyLU bodyOuterProt
          innerLocal bodyConstInts smHidden m.body [] insideBranch bodyArrayElems bodyStateProt true none false).1).bind
          (fun s => opsDepthSafe s (pushedSm.length + smMut.length)) =
        (structureFlatIfs (Lower.lowerBindingsP progMethods p2 budget' 0 bodyLU bodyOuterProt
          innerLocal bodyConstInts smHidden m.body [] insideBranch bodyArrayElems bodyStateProt true none false).1).bind
          (fun s => opsDepthSafe s (pushedSm.length + smMut.length))) :
    checkStatefulBinding progMethods p1 uc γP (budget' + 1) idx lu outerProt constInts insideBranch arrayElems st ⟨bn, .methodCall obj method args, loc⟩ stateProt inInlinedHelper declaredArm =
    checkStatefulBinding progMethods p2 uc γP (budget' + 1) idx lu outerProt constInts insideBranch arrayElems st ⟨bn, .methodCall obj method args, loc⟩ stateProt inInlinedHelper declaredArm := by
  conv => lhs; unfold checkStatefulBinding
  conv => rhs; unfold checkStatefulBinding
  simp only []
  cases hLk : Lower.lookupMethod progMethods method with
  | none => rfl
  | some m =>
      dsimp only
      cases hPub : m.isPublic with
      | true => rfl
      | false =>
          cases hDist : distinctNamesH (m.params.map (·.name)) with
          | false => rfl
          | true =>
              cases hRaw : (Lower.collectRawSlots m.body).isEmpty with
              | false => rfl
              | true =>
                  by_cases hLen : args.length > m.params.length
                  · simp [hLen]
                  · have hLe : args.length ≤ m.params.length := Nat.le_of_not_lt hLen
                    simp only [Bool.false_eq_true, Bool.not_true, hLen, ↓reduceIte]
                    cases hΓ : initialParamTypes? m.params with
                    | none => rfl
                    | some ΓC =>
                        cases hRev : m.body.reverse with
                        | nil => rfl
                        | cons lastB restRev =>
                            dsimp only
                            let bodyOf (pr : List ANFProperty) (smPostObj : StackMap) (tagsPostObj : List STag) : Option SCheckState :=
                              let ΓCPlaceholder := ΓC.map (fun q => (q.1 ++ "#@arg", q.2))
                              match checkSMethodCallArgs idx lu outerProt args st.γB args ΓCPlaceholder [] smPostObj tagsPostObj with
                              | none => none
                              | some (_pushedPh, smOuter, tagsOuter) =>
                                  let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
                                  let ((smMut, tagsMut), (smTail, tagsTail)) := splitMutPrefix smOuter tagsOuter
                                  let smArgs := (pushedSm ++ smMut) ++ smTail
                                  let hideRes := Lower.hideCallerSlots progMethods pr m args.length smArgs
                                  let smHidden := hideRes.1
                                  let hiddenNames := hideRes.2.1
                                  let hideSuffix := hideRes.2.2
                                  let smOuterHidden := smHidden.drop pushedSm.length
                                  let smMutHidden := smOuterHidden.take smMut.length
                                  let smTailHidden := smOuterHidden.drop smMut.length
                                  let exposePre : Bool :=
                                    !(pr.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some ValType.tBytes)
                                  let hideOk : Bool :=
                                    (smMutHidden == smMut) &&
                                    ((List.zip (List.zip smTail smTailHidden) tagsTail).all fun p =>
                                      p.1.1 == p.1.2 || p.2 == STag.bind || p.2 == STag.dead ||
                                      (p.2 == STag.param && !(exposePre && (p.1.1 == some "txPreimage"))))
                                  let exposeOk : Bool :=
                                    (!(m.params.any (·.name == "txPreimage"))) &&
                                    ((lookupType γP "txPreimage").isNone || (lookupType γP "txPreimage" == some ValType.tBytes)) &&
                                    (!exposePre ||
                                     (List.zip smOuter tagsOuter).all (fun p => p.1 != some "txPreimage" || p.2 != STag.prop))
                                  if !(exposeOk && hideOk) then none
                                  else
                                    let helperReads := Lower.helperOuterReads progMethods pr m
                                    let helperProt :=
                                      helperReads.filter fun n =>
                                        match Lower.lastUsesLookup lu n with
                                        | some luIdx => luIdx > idx && (smHidden.depth? n).isSome
                                        | none       => false
                                    let bodyOuterProt :=
                                      if helperProt.isEmpty then outerProt
                                      else outerProt ++ helperProt
                                    let innerLocal := m.body.map (·.name)
                                    let bodyLU := Lower.extendLastUsesForHelpers progMethods pr m.body (Lower.computeLastUses m.body)
                                    let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                                    let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                                    let γPropCallee := if exposePre then ("txPreimage", ValType.tBytes) :: st.γProp else st.γProp
                                    let tagsArgs := (List.replicate pushedSm.length STag.param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail
                                    let stCalleeIn : SCheckState :=
                                      { sm := smHidden
                                        tags := tagsArgs
                                        untouched := st.untouched
                                        γB := []
                                        γProp := γPropCallee
                                        localBindings := innerLocal }
                                    let bodyStateProt :=
                                      if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames pr else []
                                    match checkStatefulBindings progMethods pr uc ΓC budget' 0 bodyLU bodyOuterProt
                                            bodyConstInts insideBranch bodyArrayElems stCalleeIn m.body bodyStateProt true none with
                                    | none => none
                                    | some stCalleeOut =>
                                        let bodyOps := (Lower.lowerBindingsP progMethods pr budget' 0 bodyLU bodyOuterProt
                                          innerLocal bodyConstInts smHidden m.body [] insideBranch bodyArrayElems bodyStateProt true none false).1
                                        match structureFlatIfs bodyOps with
                                        | none => none
                                        | some bodyOpsS =>
                                            match opsDepthSafe bodyOpsS (pushedSm.length + smMut.length),
                                                  lookupType stCalleeOut.γB lastB.name with
                                            | some h', some retTy =>
                                                checkStatefulMethodCallPost progMethods budget' st bn m lastB.name
                                                  smTail smTailHidden tagsTail exposePre hiddenNames hideSuffix
                                                  stCalleeOut h' retTy
                                            | _, _ => none
                            have hFinishObj : ∀ (smPostObj : StackMap) (tagsPostObj : List STag),
                                (match st.sm.depth? obj with
                                 | none => some (st.sm, st.tags)
                                 | some dObj => if st.tags[dObj]? == some STag.dead then some (st.sm.eraseIdx dObj, st.tags.eraseIdx dObj) else none) = some (smPostObj, tagsPostObj) →
                                bodyOf p1 smPostObj tagsPostObj = bodyOf p2 smPostObj tagsPostObj := by
                              intro smPostObj tagsPostObj hObj
                              dsimp only [bodyOf]
                              cases hArgs : checkSMethodCallArgs idx lu outerProt args st.γB args (ΓC.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj with
                              | none => rfl
                              | some triA =>
                                  rcases triA with ⟨_pushedPh, smOuter, tagsOuter⟩
                                  dsimp only
                                  simp only [hHide1, hHide2, hAnyPre1, hAnyPre2, hHR1, hHR2, hLU1, hLU2, hMut1, hMut2]
                                  cases hHideExp : _ && _ with
                                  | false => rfl
                                  | true =>
                                      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                                      have hFilt :
                                          (Lower.helperOuterReads progMethods p0 m).filter (fun n =>
                                            match Lower.lastUsesLookup lu n with
                                            | some luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods p0 m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome
                                            | none => false) =
                                          (Lower.helperOuterReads progMethods p0 m).filter (fun n =>
                                            (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods p0 m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome)) :=
                                        list_filter_ext_pc _ _ _ (fun x => by cases Lower.lastUsesLookup lu x <;> simp)
                                      rw [hFilt]
                                      have hBEq := hBody m ΓC smPostObj tagsPostObj _pushedPh smOuter tagsOuter hLk hPub hDist hRaw hLe hΓ hObj hArgs
                                      have hDEq := hDepth m ΓC smPostObj tagsPostObj _pushedPh smOuter tagsOuter hLk hPub hDist hRaw hLe hΓ hObj hArgs
                                      dsimp only at hBEq hDEq
                                      rw [hBEq]
                                      cases hCal : checkStatefulBindings progMethods p2 uc ΓC budget' 0 _ _ _ insideBranch _ _ m.body _ true none with
                                      | none => rfl
                                      | some stCalleeOut =>
                                          dsimp only
                                          cases hS1 : structureFlatIfs (Lower.lowerBindingsP progMethods p1 budget' 0 _ _ _ _ _ m.body [] insideBranch _ _ true none false).1 with
                                          | none =>
                                              dsimp only
                                              rw [hS1] at hDEq
                                              cases hS2 : structureFlatIfs (Lower.lowerBindingsP progMethods p2 budget' 0 _ _ _ _ _ m.body [] insideBranch _ _ true none false).1 with
                                              | none => rfl
                                              | some s2 =>
                                                  dsimp only
                                                  rw [hS2] at hDEq; simp only [Option.bind_none, Option.bind_some] at hDEq
                                                  rw [← hDEq]
                                          | some s1 =>
                                              dsimp only
                                              rw [hS1] at hDEq
                                              cases hS2 : structureFlatIfs (Lower.lowerBindingsP progMethods p2 budget' 0 _ _ _ _ _ m.body [] insideBranch _ _ true none false).1 with
                                              | none =>
                                                  dsimp only
                                                  rw [hS2] at hDEq; simp only [Option.bind_some, Option.bind_none] at hDEq
                                                  rw [hDEq]
                                              | some s2 =>
                                                  dsimp only
                                                  rw [hS2] at hDEq; simp only [Option.bind_some] at hDEq
                                                  rw [hDEq]
                            cases hDObj : st.sm.depth? obj with
                            | none =>
                                exact hFinishObj st.sm st.tags (by rw [hDObj])
                            | some dObj =>
                                dsimp only
                                cases hTObj : (st.tags[dObj]? == some STag.dead) with
                                | false => simp
                                | true =>
                                    simp only [↓reduceIte]
                                    exact hFinishObj (st.sm.eraseIdx dObj) (st.tags.eraseIdx dObj) (by rw [hDObj]; simp [hTObj])

private theorem checkNoForeignPHBindings_dropRebinds_none
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (constInts : List (String × Int)) (rawSlots : List String)
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (stateProt : List String) (inInlinedHelper : Bool) :
    ∀ (bs : List ANFBinding) (idx : Nat) (lb : List String) (sm : StackMap),
      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx lu outerProt lb constInts sm bs rawSlots insideBranch arrayElems stateProt inInlinedHelper none true =
      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx lu outerProt lb constInts sm bs rawSlots insideBranch arrayElems stateProt inInlinedHelper none false
  | [], _, _, _ => by unfold checkNoForeignPHVal.checkNoForeignPHBindings; rfl
  | ⟨bn, bv, loc⟩ :: rest, idx, lb, sm => by
      unfold checkNoForeignPHVal.checkNoForeignPHBindings
      simp only [Lower.dropRebindPredecessors, ↓reduceIte, Bool.false_eq_true]
      congr 1
      exact checkNoForeignPHBindings_dropRebinds_none progMethods props budget lu outerProt constInts rawSlots insideBranch arrayElems stateProt inInlinedHelper rest (idx + 1) _ _

private theorem removeAtDepth_eq_eraseIdx : ∀ (sm : StackMap) (n : Nat),
    Lower.StackMap.removeAtDepth sm n = sm.eraseIdx n
  | [], _ => rfl
  | _ :: _, 0 => rfl
  | x :: xs, n + 1 => congrArg (x :: ·) (removeAtDepth_eq_eraseIdx xs n)

private theorem checkSMethodCallArgs_smArgs_eq
    (idx : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (args : List String) (γB : List (String × ValType))
    (m : ANFMethod) (ΓC : List (String × ValType))
    (smPostObj : StackMap) (tagsPostObj : List STag)
    (pushedPh smOuter : StackMap) (tagsOuter : List STag)
    (hΓ : initialParamTypes? m.params = some ΓC)
    (hArgs : checkSMethodCallArgs idx lu outerProt args γB args (ΓC.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj =
      some (pushedPh, smOuter, tagsOuter)) :
    let paramNames := m.params.map (·.name)
    let placeholderNames := paramNames.map (· ++ "#@arg")
    let (_, smArgsPlaceholder) :=
      Lower.loadAndBindArgsLive idx lu outerProt args smPostObj args placeholderNames
    Lower.renameTopPrefix (paramNames.take args.length).reverse smArgsPlaceholder =
      (ΓC.map (fun q => some q.1)).reverse ++ smOuter := by
  have hNamesEq : ∀ (ps : List ANFParam) (Γ : List (String × ValType)),
      initialParamTypes? ps = some Γ → Γ.map Prod.fst = ps.map (·.name) := by
    intro ps; induction ps with
    | nil => intro Γ h; simp [initialParamTypes?] at h; subst h; rfl
    | cons q qs ih =>
        intro Γ h; unfold initialParamTypes? at h; simp only [List.mapM_cons] at h
        cases h1 : anfTypeToValType q.type with | none => simp [h1] at h | some qt =>
        simp only [h1, Option.map_some, Bind.bind, Option.bind] at h
        cases h2 : qs.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) with
        | none => simp [h2] at h
        | some Γr =>
            simp only [h2, Pure.pure, Option.some.injEq] at h; subst h
            simp [ih Γr h2]
  have hEqP := hNamesEq m.params ΓC hΓ
  have hPhFst : (ΓC.map (fun q => (q.1 ++ "#@arg", q.2))).map Prod.fst = (m.params.map (·.name)).map (· ++ "#@arg") := by
    rw [List.map_map]; simpa [Function.comp, List.map_map] using congrArg (List.map (· ++ "#@arg")) hEqP
  have hAux : ∀ (as : List String) (pts : List (String × ValType))
      (pSm sOut : StackMap) (tOut : List STag) (pSm' sOut' : StackMap) (tOut' : List STag),
      checkSMethodCallArgs idx lu outerProt args γB as pts pSm sOut tOut = some (pSm', sOut', tOut') →
      (Lower.loadAndBindArgsLive idx lu outerProt args (pSm ++ sOut) as (pts.map Prod.fst)).2 = pSm' ++ sOut' ∧
      pSm'.length = pts.length + pSm.length ∧ as.length = pts.length := by
    intro as; induction as with
    | nil =>
        intro pts pSm sOut tOut pSm' sOut' tOut' h
        cases pts with
        | nil => simp only [checkSMethodCallArgs, Option.some.injEq, Prod.mk.injEq] at h; rcases h with ⟨rfl, rfl, rfl⟩; simp [Lower.loadAndBindArgsLive]
        | cons _ _ => simp [checkSMethodCallArgs] at h
    | cons a as ih =>
        intro pts pSm sOut tOut pSm' sOut' tOut' h
        cases pts with
        | nil => simp [checkSMethodCallArgs] at h
        | cons q pts =>
            rcases q with ⟨pn, pt⟩
            unfold checkSMethodCallArgs at h; dsimp only at h
            cases hDa : (pSm ++ sOut).depth? a with | none => simp [hDa] at h | some da =>
            cases hTa : lookupType γB a with | none => simp [hDa, hTa] at h | some ta =>
            simp only [hDa, hTa] at h
            split at h
            · rename_i hCond1
              simp only [Bool.and_eq_true, decide_eq_true_eq] at hCond1
              split at h
              · unfold Lower.loadAndBindArgsLive; simp only [List.map_cons]
                have hErAux : ∀ (ps : StackMap) (k : Nat), ps.length ≤ k →
                    (ps ++ sOut).eraseIdx k = ps ++ sOut.eraseIdx (k - ps.length) := by
                  intro ps; induction ps with
                  | nil => intro k _; simp
                  | cons x xs ihx =>
                      intro k hk
                      cases k with
                      | zero => simp at hk
                      | succ k' =>
                          simp only [List.cons_append, List.eraseIdx_cons_succ, List.length_cons] at hk ⊢
                          rw [ihx k' (by omega), Nat.succ_sub_succ_eq_sub]
                have hBringVal :
                    ∃ top, (Lower.loadRefOperand (pSm ++ sOut) a args idx lu outerProt).2 =
                      top :: (pSm ++ (if Lower.operandConsume lu outerProt a args idx then sOut.eraseIdx (da - pSm.length) else sOut)) := by
                  have hEr := hErAux pSm da hCond1.1
                  have hLtAll : da < (pSm ++ sOut).length := (depth?_some_getElem? hDa).1
                  unfold Lower.loadRefOperand Lower.bringToTop; rw [hDa]
                  cases hC : Lower.operandConsume lu outerProt a args idx with
                  | true =>
                      simp only [↓reduceIte]
                      cases da with
                      | zero =>
                          cases hL : pSm ++ sOut with
                          | nil => rw [hL] at hLtAll; simp at hLtAll
                          | cons x r =>
                              have hEr0 : r = pSm ++ sOut.eraseIdx (0 - pSm.length) := by
                                have := hEr; rw [hL] at this; exact this
                              exact ⟨x, by simp [hEr0]⟩
                      | succ d1 =>
                          cases d1 with
                          | zero =>
                              cases hL : pSm ++ sOut with
                              | nil => rw [hL] at hLtAll; simp at hLtAll
                              | cons x r =>
                                  cases r with
                                  | nil => rw [hL] at hLtAll; simp at hLtAll
                                  | cons y r2 =>
                                      have hEr1 : x :: r2 = pSm ++ sOut.eraseIdx (1 - pSm.length) := by
                                        have := hEr; rw [hL] at this; exact this
                                      exact ⟨y, by simp [hEr1]⟩
                          | succ d2 =>
                              cases d2 with
                              | zero =>
                                  cases hL : pSm ++ sOut with
                                  | nil => rw [hL] at hLtAll; simp at hLtAll
                                  | cons x r =>
                                      cases r with
                                      | nil => rw [hL] at hLtAll; simp at hLtAll
                                      | cons y r2 =>
                                          cases r2 with
                                          | nil => rw [hL] at hLtAll; simp at hLtAll
                                          | cons z r3 =>
                                              have hEr2 : x :: y :: r3 = pSm ++ sOut.eraseIdx (0 + 1 + 1 - pSm.length) := by
                                                have := hEr; rw [hL] at this; exact this
                                              exact ⟨some a, by dsimp only [Lower.StackMap.removeAtDepth, Lower.StackMap.push]; rw [hEr2]⟩
                              | succ d3 =>
                                  exact ⟨some a, by simp only [Lower.StackMap.push, removeAtDepth_eq_eraseIdx, hEr]⟩
                  | false =>
                      simp only [Bool.false_eq_true, ↓reduceIte]
                      cases da with
                      | zero => exact ⟨some a, rfl⟩
                      | succ d1 =>
                          cases d1 with
                          | zero => exact ⟨some a, rfl⟩
                          | succ d2 => cases d2 <;> exact ⟨some a, rfl⟩
                rcases hBringVal with ⟨top, hBV⟩
                rw [hBV]
                dsimp only
                have hConsApp : some pn :: (pSm ++ (if Lower.operandConsume lu outerProt a args idx then sOut.eraseIdx (da - pSm.length) else sOut)) =
                    (some pn :: pSm) ++ (if Lower.operandConsume lu outerProt a args idx then sOut.eraseIdx (da - pSm.length) else sOut) := rfl
                rw [hConsApp]
                have ⟨hRec1, hRec2, hRec3⟩ := ih pts (some pn :: pSm)
                  (if Lower.operandConsume lu outerProt a args idx then sOut.eraseIdx (da - pSm.length) else sOut) _ pSm' sOut' tOut' h
                refine ⟨hRec1, by simp [hRec2]; omega, by simp [hRec3]⟩
              · cases h
            · cases h
  have ⟨hLoadEq, hLenPh, hLenA⟩ := hAux args (ΓC.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj pushedPh smOuter tagsOuter hArgs
  simp only [List.nil_append, List.length_map, List.length_nil, Nat.add_zero] at hLoadEq hLenPh hLenA
  dsimp only
  rw [← hPhFst, hLoadEq]
  have hTake : (m.params.map (·.name)).take args.length = ΓC.map Prod.fst := by
    rw [← hEqP, hLenA, List.take_of_length_le (by simp)]
  rw [hTake]
  have hRen : ∀ (ns : List String) (ps tail : StackMap),
      ns.length = ps.length →
      Lower.renameTopPrefix ns (ps ++ tail) = ns.map some ++ tail := by
    intro ns; induction ns with
    | nil => intro ps tail hL; cases ps with | nil => rfl | cons _ _ => simp at hL
    | cons n nr ih =>
        intro ps tail hL
        cases ps with
        | nil => simp at hL
        | cons _ pr =>
            simp only [List.cons_append, Lower.renameTopPrefix, List.map_cons]
            exact congrArg (some n :: ·) (ih pr tail (Nat.succ.inj hL))
  rw [hRen _ pushedPh smOuter (by simp [hLenPh]), List.map_reverse, List.map_map]
  rfl

private theorem bringToTop_true_popN1_eq_eraseIdx (sm : StackMap) (nm : String) (d : Nat)
    (hD : sm.depth? nm = some d) :
    (Lower.bringToTop sm nm true).2.popN 1 = sm.eraseIdx d := by
  have hLt : d < sm.length := (depth?_some_getElem? hD).1
  unfold Lower.bringToTop
  rw [hD]; simp only [↓reduceIte]
  cases d with
  | zero =>
      cases sm with
      | nil => simp at hLt
      | cons _ _ => simp [Lower.StackMap.popN]
  | succ d1 =>
      cases d1 with
      | zero =>
          cases sm with
          | nil => simp at hLt
          | cons a r =>
              cases r with
              | nil => simp at hLt
              | cons _ _ => simp [Lower.StackMap.popN]
      | succ d2 =>
          cases d2 with
          | zero =>
              cases sm with
              | nil => simp at hLt
              | cons a r =>
                  cases r with
                  | nil => simp at hLt
                  | cons b r2 =>
                      cases r2 with
                      | nil => simp at hLt
                      | cons _ _ => simp [Lower.StackMap.popN, Lower.StackMap.removeAtDepth, Lower.StackMap.push]
          | succ d3 => simp [Lower.StackMap.popN, Lower.StackMap.push, removeAtDepth_eq_eraseIdx]

theorem checkStatefulBindings_congr_bindReadonlyCtor
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (ctorArgs : Nat → PushVal)
    (hSup : allUnboundReadonlySupported props = true)
    (hDistinct : (props.map (·.name)).Nodup)
    (hValid : ReadonlyCtorArgsValid props ctorArgs) :
    ∀ (budget : Nat),
      (∀ uc γP idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm,
        (Lower.valueHasGetStateScript b.value = false → stateProt = []) →
        checkNoForeignPHVal progMethods props budget idx lu outerProt st.localBindings constInts st.sm b.name b.value [] insideBranch arrayElems stateProt inInlinedHelper declaredArm = true →
        checkStatefulBinding progMethods (bindReadonlyCtorProps props ctorArgs) uc γP budget idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm =
        checkStatefulBinding progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) uc γP budget idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm) ∧
      (∀ uc γP idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm,
        checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx lu outerProt st.localBindings constInts st.sm bs [] insideBranch arrayElems stateProt inInlinedHelper declaredArm false = true →
        checkStatefulBindings progMethods (bindReadonlyCtorProps props ctorArgs) uc γP budget idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm =
        checkStatefulBindings progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) uc γP budget idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm) := by
  let p1 := bindReadonlyCtorProps props ctorArgs
  let p2 := bindReadonlyCtorProps props (canonicalCtorArgs props)
  have hStep : ∀ budget,
      (∀ b', b' < budget →
        ∀ uc γP idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm,
          checkNoForeignPHVal.checkNoForeignPHBindings progMethods props b' idx lu outerProt st.localBindings constInts st.sm bs [] insideBranch arrayElems stateProt inInlinedHelper declaredArm false = true →
          checkStatefulBindings progMethods p1 uc γP b' idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm =
          checkStatefulBindings progMethods p2 uc γP b' idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm) →
      (∀ uc γP idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm,
        (Lower.valueHasGetStateScript b.value = false → stateProt = []) →
        checkNoForeignPHVal progMethods props budget idx lu outerProt st.localBindings constInts st.sm b.name b.value [] insideBranch arrayElems stateProt inInlinedHelper declaredArm = true →
        checkStatefulBinding progMethods p1 uc γP budget idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm =
        checkStatefulBinding progMethods p2 uc γP budget idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm) ∧
      (∀ uc γP idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm,
        checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx lu outerProt st.localBindings constInts st.sm bs [] insideBranch arrayElems stateProt inInlinedHelper declaredArm false = true →
        checkStatefulBindings progMethods p1 uc γP budget idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm =
        checkStatefulBindings progMethods p2 uc γP budget idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm) := by
    intro budget ihBudget
    -- Mutual strong induction on `sizeOf` of bindings/values at fixed `budget`.
    have hVal : ∀ sz, ∀ v : ANFValue, sizeOf v ≤ sz →
        ∀ uc γP idx lu outerProt constInts insideBranch arrayElems st bn loc stateProt inInlinedHelper declaredArm,
          (Lower.valueHasGetStateScript v = false → stateProt = []) →
          checkNoForeignPHVal progMethods props budget idx lu outerProt st.localBindings constInts st.sm bn v [] insideBranch arrayElems stateProt inInlinedHelper declaredArm = true →
          checkStatefulBinding progMethods p1 uc γP budget idx lu outerProt constInts insideBranch arrayElems st ⟨bn, v, loc⟩ stateProt inInlinedHelper declaredArm =
          checkStatefulBinding progMethods p2 uc γP budget idx lu outerProt constInts insideBranch arrayElems st ⟨bn, v, loc⟩ stateProt inInlinedHelper declaredArm := by
      refine nat_strong_ind fun sz ihV v hSz uc γP idx lu outerProt constInts insideBranch arrayElems st bn loc stateProt inInlinedHelper declaredArm hSp hC => ?_
      -- Helper: `checkStatefulBindings` congruence for any `bs` with `sizeOf bs < sz`.
      have hBs : ∀ bsSz, bsSz < sz → ∀ bs : List ANFBinding, sizeOf bs ≤ bsSz →
          ∀ uc' γP' idx' lu' prot' ci' inB' ae' st' sp' inH' dA',
            checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx' lu' prot' st'.localBindings ci' st'.sm bs [] inB' ae' sp' inH' dA' false = true →
            checkStatefulBindings progMethods p1 uc' γP' budget idx' lu' prot' ci' inB' ae' st' bs sp' inH' dA' =
            checkStatefulBindings progMethods p2 uc' γP' budget idx' lu' prot' ci' inB' ae' st' bs sp' inH' dA' := by
        refine nat_strong_ind fun bsSz ihBs hBsLt bs hSzBs uc' γP' idx' lu' prot' ci' inB' ae' st' sp' inH' dA' hBC => ?_
        cases bs with
        | nil => rw [checkStatefulBindings.eq_1, checkStatefulBindings.eq_1]
        | cons b rest =>
            rcases b with ⟨bn', bv', loc'⟩
            unfold checkNoForeignPHVal.checkNoForeignPHBindings at hBC
            simp only [Bool.and_eq_true] at hBC
            rw [checkStatefulBindings.eq_2, checkStatefulBindings.eq_2]
            dsimp only [p1, p2, ANFBinding.value]
            simp only [bindReadonlyCtorProps_stateReads]
            have hSzBv : sizeOf bv' < sz := by simp at hSzBs; omega
            have hBEq := ihV (sizeOf bv') hSzBv bv' (Nat.le_refl _) uc' γP' idx' lu' prot' ci' inB' ae' st' bn' loc'
              (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else [])
              inH' dA' (fun h => by simp [h]) hBC.1
            dsimp only [p1, p2] at hBEq
            rw [hBEq]
            cases hCan : checkStatefulBinding progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) uc' γP' budget idx' lu' prot' ci' inB' ae' st' ⟨bn', bv', loc'⟩
                (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else [])
                inH' dA' with
            | none => rfl
            | some st1 =>
                dsimp only
                have hSmCan := lowerStateful_sm_struct_binding progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) uc' γP' budget idx' lu' prot' ci' inB' ae' st' st1
                  ⟨bn', bv', loc'⟩ (stateProt := if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else [])
                  inH' dA' (fun h => by dsimp only [ANFBinding.value] at h; simp [h]) hCan
                have hLowEq := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props (canonicalCtorArgs props) budget).1
                  idx' lu' prot' st'.localBindings ci' st'.sm bn' bv' [] inB' ae'
                  (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else [])
                  inH' dA' hBC.1
                dsimp only at hSmCan hLowEq
                have hSm0 : (Lower.lowerValueP progMethods props budget idx' lu' prot' st'.localBindings ci' st'.sm bn' bv' [] inB' ae'
                    (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else [])
                    inH' dA').2.1 = st1.sm := by
                  rw [← congrArg Prod.fst hLowEq.2]; exact hSmCan.1
                have hLb0 : (Lower.lowerValueP progMethods props budget idx' lu' prot' st'.localBindings ci' st'.sm bn' bv' [] inB' ae'
                    (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ sp' else [])
                    inH' dA').2.2 = st1.localBindings := by
                  rw [← congrArg Prod.snd hLowEq.2]; exact hSmCan.2.1
                rw [hSm0, hLb0] at hBC
                cases rest with
                | nil => rw [checkStatefulBindings.eq_1, checkStatefulBindings.eq_1]
                | cons b2 rest' =>
                    have hRestSz : sizeOf (b2 :: rest') < bsSz := by
                      have h1 : sizeOf (ANFBinding.mk bn' bv' loc' :: b2 :: rest') = 1 + sizeOf (ANFBinding.mk bn' bv' loc') + sizeOf (b2 :: rest') := List.cons.sizeOf_spec _ _
                      omega
                    have hFallback :
                        checkStatefulBindings progMethods (bindReadonlyCtorProps props ctorArgs) uc' γP' budget (idx' + 1) lu' prot' ci' inB' ae' st1 (b2 :: rest') sp' inH' dA' =
                        checkStatefulBindings progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) uc' γP' budget (idx' + 1) lu' prot' ci' inB' ae' st1 (b2 :: rest') sp' inH' dA' :=
                      ihBs (sizeOf (b2 :: rest')) hRestSz (by omega) (b2 :: rest') (Nat.le_refl _) uc' γP' (idx' + 1) lu' prot' ci' inB' ae' st1 sp' inH' dA' hBC.2
                    cases bv' with
                    | loadConst c =>
                        cases c with
                        | int di =>
                            rcases b2 with ⟨mBn, mBv, mBl⟩
                            cases mBv with
                            | call mFunc mArgs =>
                                dsimp only [ANFBinding.name]
                                cases hMk : checkStatefulMerkle (idx' + 1) lu' prot' ci' st1 mBn mFunc mArgs bn' di with
                                | none => exact hFallback
                                | some st2 =>
                                    have hBC2 := hBC.2
                                    unfold checkNoForeignPHVal.checkNoForeignPHBindings at hBC2
                                    simp only [Bool.and_eq_true, Lower.valueHasGetStateScript, Bool.false_eq_true, ↓reduceIte] at hBC2
                                    have hSmMk := lowerStateful_sm_struct_merkle progMethods props budget (idx' + 1) lu' prot' ci' inB' ae' hMk
                                    have hIndep := lowerValueP_nonCF_indep_stateful progMethods props budget (idx' + 1) lu' prot'
                                      st1.localBindings ci' st1.sm mBn (.call mFunc mArgs) [] inB' ae' [] inH' dA' trivial
                                    dsimp only at hSmMk
                                    rw [hIndep, hSmMk.1, hSmMk.2.1] at hBC2
                                    have hRest'Sz : sizeOf rest' < bsSz := by
                                      simp only [List.cons.sizeOf_spec] at hSzBs; omega
                                    exact ihBs (sizeOf rest') hRest'Sz (by omega) rest' (Nat.le_refl _) uc' γP' (idx' + 2) lu' prot' ci' inB' ae' st2 sp' inH' dA' hBC2.2
                            | _ => exact hFallback
                        | _ => exact hFallback
                    | _ => exact hFallback
      cases v with
      | ifVal cond thn els results =>
          have hC' := hC
          unfold checkNoForeignPHVal at hC'
          apply checkStatefulBinding_ifVal_congr_abstract progMethods p1 p2 props uc γP budget idx lu outerProt constInts insideBranch arrayElems st bn cond thn els results loc stateProt inInlinedHelper declaredArm
            (bindReadonlyCtorProps_extendLastUses progMethods props ctorArgs thn _)
            (bindReadonlyCtorProps_extendLastUses progMethods props (canonicalCtorArgs props) thn _)
            (bindReadonlyCtorProps_extendLastUses progMethods props ctorArgs els _)
            (bindReadonlyCtorProps_extendLastUses progMethods props (canonicalCtorArgs props) els _)
            (fun smB tB stT stE innerP => by
              rw [bindReadonlyCtorProps_checkStatefulIfValPost, bindReadonlyCtorProps_checkStatefulIfValPost])
          · intro dC hD hTy hTag
            simp only [Bool.and_eq_true] at hC'
            have hThnSz : sizeOf thn < sz := by simp [ANFValue.ifVal.sizeOf_spec] at hSz; omega
            have hB := hBs (sizeOf thn) hThnSz thn (Nat.le_refl _) uc γP 0
              (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
              (if results.isEmpty then Lower.computeBranchProtected ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) lu idx outerProt
               else Lower.computeBranchProtected ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) lu idx outerProt
                    ++ results.filter (fun n => (((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1).depth? n).isSome))
              constInts true arrayElems
              { st with sm := (Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1,
                        tags := (bringToTopSTags st.tags dC (!Lower.listContains outerProt cond && Lower.isLastUse lu cond idx)).drop 1,
                        localBindings := thn.map (·.name) }
              stateProt inInlinedHelper (mkArmDeclared inInlinedHelper ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) results els declaredArm)
            have hNoGss : Lower.valueHasGetStateScript (.ifVal cond thn els results) = false ∨ Lower.valueHasGetStateScript (.ifVal cond thn els results) = true := by
              cases Lower.valueHasGetStateScript (.ifVal cond thn els results) <;> simp
            have hCThn : checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget 0
                (Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn))
                (if results.isEmpty then Lower.computeBranchProtected ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) lu idx outerProt
                 else Lower.computeBranchProtected ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) lu idx outerProt
                      ++ results.filter (fun n => (((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1).depth? n).isSome))
                (thn.map (·.name)) constInts ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) thn [] true arrayElems stateProt inInlinedHelper
                (mkArmDeclared inInlinedHelper ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) results els declaredArm) false = true := by
              dsimp only [mkArmDeclared]
              cases results with
              | nil =>
                  simp only [List.isEmpty_nil, ↓reduceIte] at hC' ⊢
                  cases hInH : inInlinedHelper with
                  | false => simpa [hInH] using hC'.1
                  | true =>
                      cases declaredArm with
                      | none => simpa [hInH] using hC'.1
                      | some _ => simpa [hInH] using hC'.1
              | cons r0 rs =>
                  cases hInH : inInlinedHelper with
                  | false =>
                      simp only [hInH, Bool.false_eq_true, ↓reduceIte] at hC' ⊢
                      exact hC'.1
                  | true =>
                      cases declaredArm with
                      | none =>
                          simp only [hInH, ↓reduceIte] at hC' ⊢
                          exact hC'.1
                      | some da =>
                          simp only [hInH, ↓reduceIte] at hC' ⊢
                          exact hC'.1
            exact hB hCThn
          · intro dC hD hTy hTag
            simp only [Bool.and_eq_true] at hC'
            have hElsSz : sizeOf els < sz := by simp [ANFValue.ifVal.sizeOf_spec] at hSz; omega
            have hB := hBs (sizeOf els) hElsSz els (Nat.le_refl _) uc γP 0
              (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
              (if results.isEmpty then Lower.computeBranchProtected ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) lu idx outerProt
               else Lower.computeBranchProtected ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) lu idx outerProt
                    ++ results.filter (fun n => (((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1).depth? n).isSome))
              constInts true arrayElems
              { st with sm := (Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1,
                        tags := (bringToTopSTags st.tags dC (!Lower.listContains outerProt cond && Lower.isLastUse lu cond idx)).drop 1,
                        localBindings := els.map (·.name) }
              stateProt inInlinedHelper (mkArmDeclared inInlinedHelper ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) results els declaredArm)
            have hCEls : checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget 0
                (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
                (if results.isEmpty then Lower.computeBranchProtected ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) lu idx outerProt
                 else Lower.computeBranchProtected ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) lu idx outerProt
                      ++ results.filter (fun n => (((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1).depth? n).isSome))
                (els.map (·.name)) constInts ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) els [] true arrayElems stateProt inInlinedHelper
                (mkArmDeclared inInlinedHelper ((Lower.loadRefLive st.sm cond idx lu outerProt).2.popN 1) results els declaredArm) false = true := by
              dsimp only [mkArmDeclared]
              cases results with
              | nil =>
                  simp only [List.isEmpty_nil, ↓reduceIte] at hC' ⊢
                  cases hInH : inInlinedHelper with
                  | false => simpa [hInH] using hC'.2
                  | true =>
                      cases declaredArm with
                      | none => simpa [hInH] using hC'.2
                      | some _ => simpa [hInH] using hC'.2
              | cons r0 rs =>
                  cases hInH : inInlinedHelper with
                  | false =>
                      simp only [hInH, Bool.false_eq_true, ↓reduceIte] at hC' ⊢
                      exact hC'.2
                  | true =>
                      cases declaredArm with
                      | none =>
                          simp only [hInH, ↓reduceIte] at hC' ⊢
                          exact hC'.2
                      | some da =>
                          simp only [hInH, ↓reduceIte] at hC' ⊢
                          exact hC'.2
            exact hB hCEls
      | loop count body iterVar start step =>
          have hC' := hC
          unfold checkNoForeignPHVal at hC'
          apply checkStatefulBinding_loop_congr_abstract progMethods p1 p2 props uc γP budget idx lu outerProt constInts insideBranch arrayElems st bn count body iterVar start step loc stateProt inInlinedHelper declaredArm
            (bindReadonlyCtorProps_bodyHelperOuterRefs progMethods props ctorArgs body iterVar)
            (bindReadonlyCtorProps_bodyHelperOuterRefs progMethods props (canonicalCtorArgs props) body iterVar)
            (bindReadonlyCtorProps_extendLastUses progMethods props ctorArgs body _)
            (bindReadonlyCtorProps_extendLastUses progMethods props (canonicalCtorArgs props) body _)
            (bindReadonlyCtorProps_mutablePropNames props ctorArgs)
            (bindReadonlyCtorProps_mutablePropNames props (canonicalCtorArgs props))
          intro hDA hAny
          have hBodySz : sizeOf body < sz := by simp [ANFValue.loop.sizeOf_spec] at hSz; omega
          -- Bridge `checkNoForeignPHVal.checkNoForeignPHLoop` → `checkStatefulLoopIters` by induction on `rem`.
          have hLoop : ∀ (rem : Nat) (stCur : SCheckState) (finalLU nonFinalLU : List (String × Nat))
              (loopLocal loopStateProt : List String),
              checkNoForeignPHVal.checkNoForeignPHLoop progMethods props budget finalLU nonFinalLU
                loopLocal constInts body iterVar count stCur.sm rem [] insideBranch arrayElems start step loopStateProt inInlinedHelper none = true →
              checkStatefulLoopIters progMethods p1 uc γP budget finalLU nonFinalLU
                loopLocal constInts body iterVar insideBranch arrayElems stCur rem loopStateProt inInlinedHelper =
              checkStatefulLoopIters progMethods p2 uc γP budget finalLU nonFinalLU
                loopLocal constInts body iterVar insideBranch arrayElems stCur rem loopStateProt inInlinedHelper := by
            intro rem
            induction rem with
            | zero => intro _ _ _ _ _ _; rw [checkStatefulLoopIters.eq_1, checkStatefulLoopIters.eq_1]
            | succ rem' ihRem =>
                intro stCur finalLU nonFinalLU loopLocal loopStateProt hCL
                unfold checkNoForeignPHVal.checkNoForeignPHLoop at hCL
                simp only [Bool.and_eq_true] at hCL
                rw [checkStatefulLoopIters.eq_2, checkStatefulLoopIters.eq_2]
                let luIter := if rem' == 0 then finalLU else nonFinalLU
                let stIter : SCheckState :=
                  { stCur with
                    sm := stCur.sm.push iterVar
                    tags := .param :: maskParamTags stCur.sm stCur.tags iterVar
                    γB := stCur.γB.filter (fun p => p.1 != iterVar)
                    localBindings := loopLocal }
                have hCL1 : checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget 0 luIter [] loopLocal constInts (stCur.sm.push iterVar) body [] insideBranch arrayElems loopStateProt inInlinedHelper none false = true := by
                  rw [← checkNoForeignPHBindings_dropRebinds_none]; exact hCL.1
                have hBodyEq := hBs (sizeOf body) hBodySz body (Nat.le_refl _) uc ((iterVar, .tInt) :: γP)
                  0 luIter [] constInts insideBranch arrayElems stIter loopStateProt inInlinedHelper none hCL1
                rw [hBodyEq]
                cases hAfter : checkStatefulBindings progMethods p2 uc ((iterVar, .tInt) :: γP) budget 0 luIter [] constInts
                    insideBranch arrayElems stIter body loopStateProt inInlinedHelper none with
                | none => rfl
                | some stAfter =>
                    have hSmAfter := lowerStateful_sm_struct_bindings progMethods p2 uc ((iterVar, .tInt) :: γP) budget
                      0 luIter [] constInts insideBranch arrayElems stIter stAfter body loopStateProt inInlinedHelper none hAfter
                    have hLowAfter := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props (canonicalCtorArgs props) budget).2
                      0 luIter [] loopLocal constInts (stCur.sm.push iterVar) body [] insideBranch arrayElems loopStateProt inInlinedHelper none false hCL1
                    have hDropNone : ∀ (xs : List ANFBinding) (i : Nat) (lb : List String) (s : StackMap),
                        (Lower.lowerBindingsP progMethods props budget i luIter [] lb constInts s xs [] insideBranch arrayElems loopStateProt inInlinedHelper none true).2 =
                        (Lower.lowerBindingsP progMethods props budget i luIter [] lb constInts s xs [] insideBranch arrayElems loopStateProt inInlinedHelper none false).2 := by
                      intro xs; induction xs with
                      | nil => intro _ _ _; unfold Lower.lowerBindingsP; rfl
                      | cons x xr ihX =>
                          intro i lb s; rcases x with ⟨xn, xv, xl⟩
                          unfold Lower.lowerBindingsP
                          simp only [Lower.dropRebindPredecessors, ↓reduceIte, Bool.false_eq_true]
                          exact ihX (i + 1) _ _
                    dsimp only at hSmAfter hLowAfter
                    have hSm0 : (Lower.lowerBindingsP progMethods props budget 0 luIter [] loopLocal constInts (stCur.sm.push iterVar) body [] insideBranch arrayElems loopStateProt inInlinedHelper none true).2 = stAfter.sm := by
                      rw [hDropNone, ← hLowAfter.2]; exact hSmAfter.1
                    rw [hSm0] at hCL
                    dsimp only
                    apply ihRem
                    have hCL2 := hCL.2
                    unfold Lower.iterVarCleanup at hCL2
                    cases hOwn : (if inInlinedHelper then decide (stAfter.sm.countName iterVar > stCur.sm.countName iterVar) else (stAfter.sm.depth? iterVar).isSome) with
                    | false => simp only [hOwn, Bool.false_eq_true, ↓reduceIte] at hCL2 ⊢; exact hCL2
                    | true =>
                        simp only [hOwn, ↓reduceIte] at hCL2 ⊢
                        cases hDI : stAfter.sm.depth? iterVar with
                        | none => simp only [hDI] at hCL2 ⊢; exact hCL2
                        | some dI => simp only [hDI] at hCL2 ⊢; exact hCL2
          have hDAEq : declaredArm = none := by cases declaredArm <;> simp at hDA ⊢
          subst hDAEq
          have hC'' := hC'
          cases hH : Lower.bodyHelperOuterRefs progMethods props body iterVar with
          | nil =>
              simp only [hH] at hC'' ⊢
              rw [list_filter_ext_pc (Lower.bodyOuterRefs body iterVar) _
                (fun r => Lower.listContains outerProt r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx)))
                (fun x => by cases hL : Lower.lastUsesLookup lu x <;> simp [hL])] at hC''
              cases hU : (Lower.bodyOuterRefs body iterVar).filter (fun r => Lower.listContains outerProt r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))) with
              | nil => simp only [hU] at hC'' ⊢; exact hLoop count st _ _ _ _ hC''
              | cons _ _ => simp only [hU] at hC'' ⊢; exact hLoop count st _ _ _ _ hC''
          | cons hd tl =>
              simp only [hH] at hC'' ⊢
              rw [list_filter_ext_pc (Lower.bodyOuterRefs body iterVar ++ (hd :: tl).filter (fun r => !Lower.listContains (Lower.bodyOuterRefs body iterVar) r)) _
                (fun r => Lower.listContains outerProt r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx)))
                (fun x => by cases hL : Lower.lastUsesLookup lu x <;> simp [hL])] at hC''
              cases hU : (Lower.bodyOuterRefs body iterVar ++ (hd :: tl).filter (fun r => !Lower.listContains (Lower.bodyOuterRefs body iterVar) r)).filter (fun r => Lower.listContains outerProt r || (Lower.lastUsesLookup lu r).any (fun idx' => decide (idx' > idx))) with
              | nil => simp only [hU] at hC'' ⊢; exact hLoop count st _ _ _ _ hC''
              | cons _ _ => simp only [hU] at hC'' ⊢; exact hLoop count st _ _ _ _ hC''
      | methodCall obj method args =>
          cases budget with
          | zero =>
              simp [checkStatefulBinding]
          | succ budget' =>
              have hC' := hC
              unfold checkNoForeignPHVal at hC'
              apply checkStatefulBinding_methodCall_congr_abstract progMethods p1 p2 props uc γP budget' idx lu outerProt constInts insideBranch arrayElems st bn obj method args loc stateProt inInlinedHelper declaredArm
                (fun m smA => bindReadonlyCtorProps_hideCallerSlots progMethods props ctorArgs m args.length smA)
                (fun m smA => bindReadonlyCtorProps_hideCallerSlots progMethods props (canonicalCtorArgs props) m args.length smA)
                (bindReadonlyCtorProps_any_name props ctorArgs "txPreimage")
                (bindReadonlyCtorProps_any_name props (canonicalCtorArgs props) "txPreimage")
                (fun m => bindReadonlyCtorProps_helperOuterReads progMethods props ctorArgs m)
                (fun m => bindReadonlyCtorProps_helperOuterReads progMethods props (canonicalCtorArgs props) m)
                (fun m => bindReadonlyCtorProps_extendLastUses progMethods props ctorArgs m.body _)
                (fun m => bindReadonlyCtorProps_extendLastUses progMethods props (canonicalCtorArgs props) m.body _)
                (bindReadonlyCtorProps_mutablePropNames props ctorArgs)
                (bindReadonlyCtorProps_mutablePropNames props (canonicalCtorArgs props))
              · intro m ΓC smPostObj tagsPostObj _pushedPh smOuter tagsOuter hLk hPub hDist hRaw hLe hΓ hObj hArgs
                have hBodyC :
                    let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
                    let ((smMut, _), (smTail, _)) := splitMutPrefix smOuter tagsOuter
                    let smArgs := (pushedSm ++ smMut) ++ smTail
                    let smHidden := (Lower.hideCallerSlots progMethods props m args.length smArgs).1
                    let helperProt := (Lower.helperOuterReads progMethods props m).filter fun n =>
                      (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && (smHidden.depth? n).isSome)
                    let bodyOuterProt := if helperProt.isEmpty then outerProt else outerProt ++ helperProt
                    let innerLocal := m.body.map (·.name)
                    let bodyLU := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                    let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                    let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                    let bodyStateProt := if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []
                    checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget' 0 bodyLU bodyOuterProt
                      innerLocal bodyConstInts smHidden m.body [] insideBranch bodyArrayElems bodyStateProt true none false = true := by
                  have hNotGt : decide (args.length > m.params.length) = false := by
                    simp [Nat.not_lt.mpr hLe]
                  have hRawNil : Lower.collectRawSlots m.body = [] := List.isEmpty_iff.mp hRaw
                  simp only [hLk, hPub, hNotGt, Bool.or_self, Bool.false_eq_true, ↓reduceIte, hRawNil, List.append_nil] at hC'
                  have hObjStep :
                      (match st.sm.depth? obj with
                       | some _ => (Lower.bringToTop st.sm obj true).2.popN 1
                       | none => st.sm) = smPostObj := by
                    cases hDO : st.sm.depth? obj with
                    | none =>
                        rw [hDO] at hObj; simp only [Option.some.injEq, Prod.mk.injEq] at hObj; exact hObj.1
                    | some dObj =>
                        rw [hDO] at hObj
                        cases hTd : (st.tags[dObj]? == some .dead) with
                        | false => simp [hTd] at hObj
                        | true =>
                            simp only [hTd, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hObj
                            rw [bringToTop_true_popN1_eq_eraseIdx st.sm obj dObj hDO]
                            exact hObj.1
                  have hSmArgsEq' :
                      Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse
                        (Lower.loadAndBindArgsLive idx lu outerProt args smPostObj
                          args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
                      ((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1 := by
                    rw [List.append_assoc, (splitMutPrefix_append smOuter tagsOuter).1]
                    exact checkSMethodCallArgs_smArgs_eq idx lu outerProt args st.γB m ΓC smPostObj tagsPostObj _pushedPh smOuter tagsOuter hΓ hArgs
                  have hFiltM :
                      (Lower.helperOuterReads progMethods props m).filter (fun n =>
                        match Lower.lastUsesLookup lu n with
                        | some luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome
                        | none => false) =
                      (Lower.helperOuterReads progMethods props m).filter (fun n =>
                        (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome)) :=
                    list_filter_ext_pc _ _ _ (fun x => by cases Lower.lastUsesLookup lu x <;> simp)
                  have hBridgeC :
                      ∀ smO, smO = smPostObj →
                      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget' 0
                        (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
                        (if ((Lower.helperOuterReads progMethods props m).filter fun n =>
                              match Lower.lastUsesLookup lu n with
                              | some luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse (Lower.loadAndBindArgsLive idx lu outerProt args smO args ((m.params.map (·.name)).map (· ++ "#@arg"))).2)).1.depth? n).isSome
                              | none => false).isEmpty then outerProt
                         else outerProt ++ ((Lower.helperOuterReads progMethods props m).filter fun n =>
                              match Lower.lastUsesLookup lu n with
                              | some luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse (Lower.loadAndBindArgsLive idx lu outerProt args smO args ((m.params.map (·.name)).map (· ++ "#@arg"))).2)).1.depth? n).isSome
                              | none => false))
                        (m.body.map (·.name)) (constInts ++ Lower.collectConstInts m.body)
                        (Lower.hideCallerSlots progMethods props m args.length (Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse (Lower.loadAndBindArgsLive idx lu outerProt args smO args ((m.params.map (·.name)).map (· ++ "#@arg"))).2)).1
                        m.body [] insideBranch (arrayElems ++ Lower.arrayElemsOf m.body)
                        (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []) true none false = true →
                      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget' 0
                        (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
                        (if ((Lower.helperOuterReads progMethods props m).filter fun n =>
                              (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome)).isEmpty then outerProt
                         else outerProt ++ ((Lower.helperOuterReads progMethods props m).filter fun n =>
                              (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome)))
                        (m.body.map (·.name)) (constInts ++ Lower.collectConstInts m.body)
                        (Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1
                        m.body [] insideBranch (arrayElems ++ Lower.arrayElemsOf m.body)
                        (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []) true none false = true := by
                    intro smO hEq hIn
                    subst hEq; rw [hSmArgsEq', hFiltM] at hIn; exact hIn
                  exact hBridgeC _ hObjStep hC'
                exact ihBudget budget' (Nat.lt_succ_self budget') uc ΓC 0 _ _ _ insideBranch _ _ m.body _ true none hBodyC
              · intro m ΓC smPostObj tagsPostObj _pushedPh smOuter tagsOuter hLk hPub hDist hRaw hLe hΓ hObj hArgs
                have hBodyC :
                    let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
                    let ((smMut, _), (smTail, _)) := splitMutPrefix smOuter tagsOuter
                    let smArgs := (pushedSm ++ smMut) ++ smTail
                    let smHidden := (Lower.hideCallerSlots progMethods props m args.length smArgs).1
                    let helperProt := (Lower.helperOuterReads progMethods props m).filter fun n =>
                      (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && (smHidden.depth? n).isSome)
                    let bodyOuterProt := if helperProt.isEmpty then outerProt else outerProt ++ helperProt
                    let innerLocal := m.body.map (·.name)
                    let bodyLU := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                    let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                    let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                    let bodyStateProt := if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []
                    checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget' 0 bodyLU bodyOuterProt
                      innerLocal bodyConstInts smHidden m.body [] insideBranch bodyArrayElems bodyStateProt true none false = true := by
                  have hNotGt : decide (args.length > m.params.length) = false := by
                    simp [Nat.not_lt.mpr hLe]
                  have hRawNil : Lower.collectRawSlots m.body = [] := List.isEmpty_iff.mp hRaw
                  simp only [hLk, hPub, hNotGt, Bool.or_self, Bool.false_eq_true, ↓reduceIte, hRawNil, List.append_nil] at hC'
                  have hObjStep :
                      (match st.sm.depth? obj with
                       | some _ => (Lower.bringToTop st.sm obj true).2.popN 1
                       | none => st.sm) = smPostObj := by
                    cases hDO : st.sm.depth? obj with
                    | none =>
                        rw [hDO] at hObj; simp only [Option.some.injEq, Prod.mk.injEq] at hObj; exact hObj.1
                    | some dObj =>
                        rw [hDO] at hObj
                        cases hTd : (st.tags[dObj]? == some .dead) with
                        | false => simp [hTd] at hObj
                        | true =>
                            simp only [hTd, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hObj
                            rw [bringToTop_true_popN1_eq_eraseIdx st.sm obj dObj hDO]
                            exact hObj.1
                  have hSmArgsEq' :
                      Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse
                        (Lower.loadAndBindArgsLive idx lu outerProt args smPostObj
                          args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
                      ((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1 := by
                    rw [List.append_assoc, (splitMutPrefix_append smOuter tagsOuter).1]
                    exact checkSMethodCallArgs_smArgs_eq idx lu outerProt args st.γB m ΓC smPostObj tagsPostObj _pushedPh smOuter tagsOuter hΓ hArgs
                  have hFiltM :
                      (Lower.helperOuterReads progMethods props m).filter (fun n =>
                        match Lower.lastUsesLookup lu n with
                        | some luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome
                        | none => false) =
                      (Lower.helperOuterReads progMethods props m).filter (fun n =>
                        (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome)) :=
                    list_filter_ext_pc _ _ _ (fun x => by cases Lower.lastUsesLookup lu x <;> simp)
                  have hBridgeC :
                      ∀ smO, smO = smPostObj →
                      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget' 0
                        (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
                        (if ((Lower.helperOuterReads progMethods props m).filter fun n =>
                              match Lower.lastUsesLookup lu n with
                              | some luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse (Lower.loadAndBindArgsLive idx lu outerProt args smO args ((m.params.map (·.name)).map (· ++ "#@arg"))).2)).1.depth? n).isSome
                              | none => false).isEmpty then outerProt
                         else outerProt ++ ((Lower.helperOuterReads progMethods props m).filter fun n =>
                              match Lower.lastUsesLookup lu n with
                              | some luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse (Lower.loadAndBindArgsLive idx lu outerProt args smO args ((m.params.map (·.name)).map (· ++ "#@arg"))).2)).1.depth? n).isSome
                              | none => false))
                        (m.body.map (·.name)) (constInts ++ Lower.collectConstInts m.body)
                        (Lower.hideCallerSlots progMethods props m args.length (Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse (Lower.loadAndBindArgsLive idx lu outerProt args smO args ((m.params.map (·.name)).map (· ++ "#@arg"))).2)).1
                        m.body [] insideBranch (arrayElems ++ Lower.arrayElemsOf m.body)
                        (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []) true none false = true →
                      checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget' 0
                        (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
                        (if ((Lower.helperOuterReads progMethods props m).filter fun n =>
                              (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome)).isEmpty then outerProt
                         else outerProt ++ ((Lower.helperOuterReads progMethods props m).filter fun n =>
                              (Lower.lastUsesLookup lu n).any (fun luIdx => decide (luIdx > idx) && ((Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1.depth? n).isSome)))
                        (m.body.map (·.name)) (constInts ++ Lower.collectConstInts m.body)
                        (Lower.hideCallerSlots progMethods props m args.length (((ΓC.map (fun q => some q.1)).reverse ++ (splitMutPrefix smOuter tagsOuter).1.1) ++ (splitMutPrefix smOuter tagsOuter).2.1)).1
                        m.body [] insideBranch (arrayElems ++ Lower.arrayElemsOf m.body)
                        (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []) true none false = true := by
                    intro smO hEq hIn
                    subst hEq; rw [hSmArgsEq', hFiltM] at hIn; exact hIn
                  exact hBridgeC _ hObjStep hC'
                have hLow1 := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props ctorArgs budget').2
                  0 _ _ _ _ _ m.body [] insideBranch _ _ true none false hBodyC
                have hLow2 := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props (canonicalCtorArgs props) budget').2
                  0 _ _ _ _ _ m.body [] insideBranch _ _ true none false hBodyC
                dsimp only at hLow1 hLow2 ⊢
                rw [hLow1.1, hLow2.1, structureFlatIfs_subst, structureFlatIfs_subst]
                cases structureFlatIfs (Lower.lowerBindingsP progMethods props budget' 0 _ _ _ _ _ m.body [] insideBranch _ _ true none false).1 with
                | none => rfl
                | some s0 =>
                    simp only [Option.map_some, Option.bind_some]
                    rw [opsDepthSafe_subst, opsDepthSafe_subst]
      | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _ | assert _
        | deserializeState _ | updateProp _ _ | getStateScript | addOutput _ _ _
        | addRawOutput _ _ | addDataOutput _ _ | call _ _
        | checkPreimage _ _ _ | arrayLiteral _ | rawScript _ _ _ =>
          exact checkStatefulBinding_nonRec_congr progMethods props ctorArgs hSup hDistinct hValid
            uc γP budget idx lu outerProt constInts insideBranch arrayElems st bn _ loc stateProt inInlinedHelper declaredArm trivial
    -- Top-level `bs` induction for fixed `budget` (identical to `hBs`, unbounded `sizeOf bs`).
    have hBsTop : ∀ bsSz, ∀ bs : List ANFBinding, sizeOf bs ≤ bsSz →
        ∀ uc γP idx lu outerProt constInts insideBranch arrayElems st stateProt inInlinedHelper declaredArm,
          checkNoForeignPHVal.checkNoForeignPHBindings progMethods props budget idx lu outerProt st.localBindings constInts st.sm bs [] insideBranch arrayElems stateProt inInlinedHelper declaredArm false = true →
          checkStatefulBindings progMethods p1 uc γP budget idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm =
          checkStatefulBindings progMethods p2 uc γP budget idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm := by
      refine nat_strong_ind fun bsSz ihBs bs hSzBs uc γP idx lu outerProt constInts insideBranch arrayElems st stateProt inInlinedHelper declaredArm hBC => ?_
      cases bs with
      | nil => rw [checkStatefulBindings.eq_1, checkStatefulBindings.eq_1]
      | cons b rest =>
          rcases b with ⟨bn', bv', loc'⟩
          unfold checkNoForeignPHVal.checkNoForeignPHBindings at hBC
          simp only [Bool.and_eq_true] at hBC
          rw [checkStatefulBindings.eq_2, checkStatefulBindings.eq_2]
          dsimp only [p1, p2, ANFBinding.value]
          simp only [bindReadonlyCtorProps_stateReads]
          have hBEq := hVal (sizeOf bv') bv' (Nat.le_refl _) uc γP idx lu outerProt constInts insideBranch arrayElems st bn' loc'
            (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt else [])
            inInlinedHelper declaredArm (fun h => by simp [h]) hBC.1
          dsimp only [p1, p2] at hBEq
          rw [hBEq]
          cases hCan : checkStatefulBinding progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) uc γP budget idx lu outerProt constInts insideBranch arrayElems st ⟨bn', bv', loc'⟩
              (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt else [])
              inInlinedHelper declaredArm with
          | none => rfl
          | some st1 =>
              dsimp only
              have hSmCan := lowerStateful_sm_struct_binding progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) uc γP budget idx lu outerProt constInts insideBranch arrayElems st st1
                ⟨bn', bv', loc'⟩ (stateProt := if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt else [])
                inInlinedHelper declaredArm (fun h => by dsimp only [ANFBinding.value] at h; simp [h]) hCan
              have hLowEq := (lowerBindingsP_bindReadonlyCtor_eq_subst progMethods props (canonicalCtorArgs props) budget).1
                idx lu outerProt st.localBindings constInts st.sm bn' bv' [] insideBranch arrayElems
                (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt else [])
                inInlinedHelper declaredArm hBC.1
              dsimp only at hSmCan hLowEq
              have hSm0 : (Lower.lowerValueP progMethods props budget idx lu outerProt st.localBindings constInts st.sm bn' bv' [] insideBranch arrayElems
                  (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt else [])
                  inInlinedHelper declaredArm).2.1 = st1.sm := by
                rw [← congrArg Prod.fst hLowEq.2]; exact hSmCan.1
              have hLb0 : (Lower.lowerValueP progMethods props budget idx lu outerProt st.localBindings constInts st.sm bn' bv' [] insideBranch arrayElems
                  (if Lower.valueHasGetStateScript bv' then Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt else [])
                  inInlinedHelper declaredArm).2.2 = st1.localBindings := by
                rw [← congrArg Prod.snd hLowEq.2]; exact hSmCan.2.1
              rw [hSm0, hLb0] at hBC
              cases rest with
              | nil => rw [checkStatefulBindings.eq_1, checkStatefulBindings.eq_1]
              | cons b2 rest' =>
                  have hRestSz : sizeOf (b2 :: rest') < bsSz := by
                    have h1 : sizeOf (ANFBinding.mk bn' bv' loc' :: b2 :: rest') = 1 + sizeOf (ANFBinding.mk bn' bv' loc') + sizeOf (b2 :: rest') := List.cons.sizeOf_spec _ _
                    omega
                  have hFallback :
                      checkStatefulBindings progMethods (bindReadonlyCtorProps props ctorArgs) uc γP budget (idx + 1) lu outerProt constInts insideBranch arrayElems st1 (b2 :: rest') stateProt inInlinedHelper declaredArm =
                      checkStatefulBindings progMethods (bindReadonlyCtorProps props (canonicalCtorArgs props)) uc γP budget (idx + 1) lu outerProt constInts insideBranch arrayElems st1 (b2 :: rest') stateProt inInlinedHelper declaredArm :=
                    ihBs (sizeOf (b2 :: rest')) hRestSz (b2 :: rest') (Nat.le_refl _) uc γP (idx + 1) lu outerProt constInts insideBranch arrayElems st1 stateProt inInlinedHelper declaredArm hBC.2
                  cases bv' with
                  | loadConst c =>
                      cases c with
                      | int di =>
                          rcases b2 with ⟨mBn, mBv, mBl⟩
                          cases mBv with
                          | call mFunc mArgs =>
                              dsimp only [ANFBinding.name]
                              cases hMk : checkStatefulMerkle (idx + 1) lu outerProt constInts st1 mBn mFunc mArgs bn' di with
                              | none => exact hFallback
                              | some st2 =>
                                  have hBC2 := hBC.2
                                  unfold checkNoForeignPHVal.checkNoForeignPHBindings at hBC2
                                  simp only [Bool.and_eq_true, Lower.valueHasGetStateScript, Bool.false_eq_true, ↓reduceIte] at hBC2
                                  have hSmMk := lowerStateful_sm_struct_merkle progMethods props budget (idx + 1) lu outerProt constInts insideBranch arrayElems hMk
                                  have hIndep := lowerValueP_nonCF_indep_stateful progMethods props budget (idx + 1) lu outerProt
                                    st1.localBindings constInts st1.sm mBn (.call mFunc mArgs) [] insideBranch arrayElems [] inInlinedHelper declaredArm trivial
                                  dsimp only at hSmMk
                                  rw [hIndep, hSmMk.1, hSmMk.2.1] at hBC2
                                  have hRest'Sz : sizeOf rest' < bsSz := by
                                    simp only [List.cons.sizeOf_spec] at hSzBs; omega
                                  exact ihBs (sizeOf rest') hRest'Sz rest' (Nat.le_refl _) uc γP (idx + 2) lu outerProt constInts insideBranch arrayElems st2 stateProt inInlinedHelper declaredArm hBC2.2
                          | _ => exact hFallback
                      | _ => exact hFallback
                  | _ => exact hFallback
    exact ⟨fun uc γP idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm hSp hC => by
            rcases b with ⟨bn, bv, bl⟩
            exact hVal (sizeOf bv) bv (Nat.le_refl _) uc γP idx lu outerProt constInts insideBranch arrayElems st bn bl stateProt inInlinedHelper declaredArm hSp hC,
           fun uc γP idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm hBC =>
            hBsTop (sizeOf bs) bs (Nat.le_refl _) uc γP idx lu outerProt constInts insideBranch arrayElems st stateProt inInlinedHelper declaredArm hBC⟩
  intro budget
  exact nat_strong_ind
    (P := fun b =>
      (∀ uc γP idx lu outerProt constInts insideBranch arrayElems st b' stateProt inInlinedHelper declaredArm,
        (Lower.valueHasGetStateScript b'.value = false → stateProt = []) →
        checkNoForeignPHVal progMethods props b idx lu outerProt st.localBindings constInts st.sm b'.name b'.value [] insideBranch arrayElems stateProt inInlinedHelper declaredArm = true →
        checkStatefulBinding progMethods p1 uc γP b idx lu outerProt constInts insideBranch arrayElems st b' stateProt inInlinedHelper declaredArm =
        checkStatefulBinding progMethods p2 uc γP b idx lu outerProt constInts insideBranch arrayElems st b' stateProt inInlinedHelper declaredArm) ∧
      (∀ uc γP idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm,
        checkNoForeignPHVal.checkNoForeignPHBindings progMethods props b idx lu outerProt st.localBindings constInts st.sm bs [] insideBranch arrayElems stateProt inInlinedHelper declaredArm false = true →
        checkStatefulBindings progMethods p1 uc γP b idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm =
        checkStatefulBindings progMethods p2 uc γP b idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm))
    (fun b ih => hStep b (fun b' hb' => (ih b' hb').2)) budget

/-! ## 4. Parametric Pre-PushTx Canonicalization Check (`checkCanonPreAllTags`) -/

/-- Parametric version of `checkCanonPre`: checks that `checkCanonOpsParam` finishes with
empty altstack and every remaining main-stack slot tagged `.exact`. -/
def checkCanonPreParam (ctorTag : Nat → CanonTag) (ops : List StackOp) (dPre : Nat) : Bool :=
  match checkCanonOpsParam ctorTag ops (List.replicate dPre .exact) [] with
  | some (outTags, []) => outTags.all (· == .exact)
  | _ => false

/-- Check `checkCanonPre` across all possible `CanonTag` assignments for unbound readonly
constructor properties (fast path when `ops` has zero `.placeholder`s). -/
def checkCanonPreAllTags (props : List ANFProperty) (foldedOps : List StackOp) (dPre : Nat)
    (maxCombos : Nat := 128) : Bool :=
  if !hasPlaceholderOps foldedOps then checkCanonPre foldedOps dPre
  else
    match cartesianTagsGo (unboundCtorProps props) 0 maxCombos [fun _ => .exact] with
    | none => false
    | some fns => fns.all fun fn => checkCanonPreParam fn foldedOps dPre

theorem checkCanonPreAllTags_sound (props : List ANFProperty) (foldedOps : List StackOp)
    (dPre maxCombos : Nat) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid props ctorArgs)
    (hChk : checkCanonPreAllTags props foldedOps dPre maxCombos = true) :
    checkCanonPre (substitutePlaceholdersTree (normalizeReadonlyCtorArgs props ctorArgs) foldedOps) dPre = true := by
  unfold checkCanonPreAllTags at hChk
  cases hPH : hasPlaceholderOps foldedOps with
  | false =>
      simp only [hPH, Bool.not_false, ↓reduceIte] at hChk
      rw [substitutePlaceholdersTree_eq_self _ foldedOps hPH]
      exact hChk
  | true =>
      simp only [hPH, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
      cases hCart : cartesianTagsGo (unboundCtorProps props) 0 maxCombos [fun _ => .exact] with
      | none => simp [hCart] at hChk
      | some fns =>
          simp only [hCart, List.all_eq_true] at hChk
          let normArgs := normalizeReadonlyCtorArgs props ctorArgs
          let target : Nat → CanonTag := fun i =>
            (pushValCanonTag? (normArgs i)).getD .exact
          have hTargetEq : ∀ i, pushValCanonTag? (normArgs i) = some (target i) := by
            intro i
            obtain ⟨t, htEq, _⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid i
            simp [target, normArgs, htEq]
          have hBase : ∃ f ∈ ([fun _ => .exact] : List (Nat → CanonTag)),
              ∀ i, (i < 0 ∨ i ≥ 0 + (unboundCtorProps props).length) → f i = target i := by
            refine ⟨fun _ => .exact, List.mem_cons_self, fun i hi => ?_⟩
            have hGe : (unboundCtorProps props).length ≤ i := by omega
            have hNone : (unboundCtorProps props)[i]? = none := List.getElem?_eq_none hGe
            obtain ⟨t, htEq, htEx⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid i
            rw [hNone] at htEx; subst htEx
            have hT := hTargetEq i; dsimp only [normArgs] at hT; rw [htEq] at hT; injection hT
          have hTgtIn : ∀ k (hk : k < (unboundCtorProps props).length),
              target (0 + k) ∈ slotAllowedTags ((unboundCtorProps props)[k]'hk) := by
            intro k hk
            obtain ⟨t, htEq, htIn⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid k
            rw [List.getElem?_eq_getElem hk] at htIn
            have hT := hTargetEq k; dsimp only [normArgs] at hT; rw [htEq] at hT; injection hT with hT'
            simpa [Nat.zero_add, ← hT'] using htIn
          obtain ⟨g, hgMem, hgEq⟩ := cartesianTagsGo_mem_exists target (unboundCtorProps props) 0 maxCombos
            [fun _ => .exact] fns hCart hBase hTgtIn
          have hgFn : g = target := funext hgEq
          subst hgFn
          have hFnPre := hChk target hgMem
          unfold checkCanonPre
          rw [Bool.or_eq_true]; right
          rw [checkCanonOps_subst_eq_param target normArgs hTargetEq]
          exact hFnPre

/-! ## 5. Decidable Parametric Stateful Verification Gates -/

/-- Decidable parametric stateful method body checker:
checks the stateful body on `canonicalCtorArgs` AND verifies `checkNoForeignPHBindings`
on `sp.preBs` & `sp.postBs`, then returns the template-level structured ops
`(sp, rawPreS0, sAuthS0, rawTailS0, initTypes)` with `.placeholder` slots intact. -/
def checkParametricStatefulMethodBody (p : ANFProgram) (m : ANFMethod) (sp : StatefulBodySplit) :
    Option (List StackOp × List StackOp × List StackOp × List ValType) := do
  if m.name == "constructor" then none
  if !(distinctNamesS (m.params.map (·.name))) then none
  if !(distinctNamesS (p.properties.map (·.name))) then none
  let Γ0 ← initialParamTypes? m.params
  let usesCode := methodUsesCodePart p.methods p.properties m
  let lu := Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)
  let topLocal := m.body.map (·.name)
  let bodyConstInts := Lower.collectConstInts m.body
  let bodyArrayElems := Lower.arrayElemsOf m.body
  let canonProps := bindReadonlyCtorProps p.properties (canonicalCtorArgs p.properties)
  let st0 : SCheckState :=
    { sm := statefulInitialMap m usesCode
      tags := statefulInitialTags m usesCode
      untouched := p.properties.map (·.name)
      γB := []
      γProp := []
      localBindings := topLocal }
  -- 1. Check `preBs` on `canonProps` + foreign-placeholder check on `p.properties`.
  let st1 ← checkStatefulBindings p.methods canonProps usesCode Γ0 Lower.defaultInlineBudget
    0 lu [] bodyConstInts false bodyArrayElems st0 sp.preBs
  if !(checkNoForeignPHVal.checkNoForeignPHBindings p.methods p.properties Lower.defaultInlineBudget
      0 lu [] st0.localBindings bodyConstInts st0.sm sp.preBs [] false bodyArrayElems [] false none false) then none
  -- 2. Check the `[check_preimage, assert]` pair.
  let idxCP := sp.preBs.length
  let dPre ← st1.sm.depth? sp.preRef
  match lookupType st1.γB sp.preRef with
  | some .tBytes =>
      if st1.tags[dPre]? != some .bind then none
      if (st1.sm.depth? "_codePart").isSome != usesCode then none
      if !(Lower.isLastUse lu sp.bnCP (idxCP + 1)) then none
      let cPre := !Lower.listContains [] sp.preRef && Lower.isLastUse lu sp.preRef idxCP
      let (s1, sm1) := Lower.loadRefLive st1.sm sp.preRef idxCP lu []
      let t1 := bringToTopSTags st1.tags dPre cPre
      let codeOK : Bool :=
        if usesCode then
          match sm1.depth? "_codePart" with
          | some dCp => t1[dCp]? == some .codePart
          | none => false
        else
          (sm1.depth? "_codePart").isNone
      if !codeOK then none
      let sm2 := sm1.popN 1
      let t2 := maskBindTags sm2 (maskBindTags sm2 (t1.drop 1) sp.bnCP) sp.bnAsCP
      let st2 : SCheckState :=
        { st1 with
          sm := sm2
          tags := t2
          γB := (sp.bnAsCP, .tBool) :: (sp.bnCP, .tBool) :: st1.γB }
      -- 3. Check `postBs` on `canonProps` + foreign-placeholder check on `p.properties`.
      let idxPost := idxCP + 2
      let st3 ← checkStatefulBindings p.methods canonProps usesCode Γ0 Lower.defaultInlineBudget
        idxPost lu [] bodyConstInts false bodyArrayElems st2 sp.postBs
      if !(checkNoForeignPHVal.checkNoForeignPHBindings p.methods p.properties Lower.defaultInlineBudget
          idxPost lu [] st2.localBindings bodyConstInts st2.sm sp.postBs [] false bodyArrayElems [] false none false) then none
      -- 4. Check terminal `assert sp.termRef`.
      let idxTerm := idxPost + sp.postBs.length
      let dTerm ← st3.sm.depth? sp.termRef
      match lookupType st3.γB sp.termRef with
      | some .tBool =>
          if st3.tags[dTerm]? != some .bind then none
          -- 5. Compute template-level structured ops (with `.placeholder` slots intact).
          let (preBsOps0, _) := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
            0 lu [] st0.localBindings bodyConstInts st0.sm sp.preBs [] false bodyArrayElems
          let preBsS0 ← structureFlatIfs preBsOps0
          let s0 : List StackOp := if usesCode then [] else [.opcode "OP_CODESEPARATOR"]
          let rawPreS0 := preBsS0 ++ s0 ++ s1
          let (postBsOps0, _) := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
            idxPost lu [] st2.localBindings bodyConstInts st2.sm sp.postBs [] false bodyArrayElems
          let postBsS0 ← structureFlatIfs postBsOps0
          let sAuthS0 : List StackOp :=
            if usesCode then emitCodePartAuthenticationStruct sm1 p.properties else []
          let (loadTermOps, smTerm1) := Lower.loadRefLive st3.sm sp.termRef idxTerm lu []
          let nipOps := List.replicate (smTerm1.popN 1).length StackOp.nip
          let rawTailS0 := postBsS0 ++ loadTermOps ++ nipOps
          let initTypes := statefulInitialTypes Γ0 usesCode
          some (rawPreS0, sAuthS0, rawTailS0, initTypes)
      | _ => none
  | _ => none

/-- Decidable parametric peephole, emit, minimal-data, and canonicalization check on
the compiled template's `finalOps` for a stateful method. -/
def checkParametricStatefulMethodFullOps (props : List ANFProperty) (finalOps : List StackOp)
    (sp : StatefulBodySplit) (rawPreS0 sAuthS0 rawTailS0 : List StackOp)
    (initTypes : List ValType) : Bool :=
  if !(allPlaceholdersInReadonlySlots props finalOps) then false
  else if !(opsMinimalSafe finalOps) then false
  else
    let blob := Lower.checkPreimageBindingBytesFor sp.flag sp.bv
    match splitAtRawBytes finalOps with
    | none => false
    | some (peepPre, blob', peepPost) =>
        if !(blob'.data == blob.data) then false
        else
          match structureFlatIfs peepPre, structureFlatIfs peepPost,
                checkStackTypesIfIfParam (ctorValTypeAt props) rawPreS0 initTypes with
          | some peepPreS, some peepPostS, some (.tBytes :: midTail) =>
              let midTypes := .tBytes :: midTail
              let authNoPH := !hasPlaceholderOps sAuthS0
              let authPreservesMid : Bool :=
                match checkStackTypesIf sAuthS0 (midTypes, []) with
                | some (midTypes', []) => midTypes' == midTypes
                | _ => false
              let prePeepOK :=
                stackOpsEqP peepPreS rawPreS0 ||
                (stackOpsEqP peepPreS (Pipeline.peepholeMethodOps rawPreS0) &&
                 checkParametricPeephole (ctorValTypeAt props) rawPreS0 initTypes)
              let optAuth := Pipeline.peepholeMethodOps sAuthS0
              let optTail := Pipeline.peepholeMethodOps rawTailS0
              let authOK := !hasPlaceholderOps optAuth && peepholeIfTypesOK sAuthS0 midTypes
              let tailOK := checkParametricPeephole (ctorValTypeAt props) rawTailS0 midTail
              let postPeepOK :=
                stackOpsEqP peepPostS (sAuthS0 ++ [.opcode "OP_VERIFY"] ++ rawTailS0) ||
                (stackOpsEqP peepPostS (sAuthS0 ++ [.opcode "OP_VERIFY"] ++ optTail) && tailOK) ||
                (stackOpsEqP peepPostS (optAuth ++ [.opcode "OP_VERIFY"] ++ rawTailS0) && authOK) ||
                (stackOpsEqP peepPostS (optAuth ++ [.opcode "OP_VERIFY"] ++ optTail) && authOK && tailOK)
              let preFold := foldPushRollPick peepPreS
              let postFold := foldPushRollPick peepPostS
              authNoPH && authPreservesMid && prePeepOK && postPeepOK &&
              noPlaceholderBeforeRollPick peepPreS &&
              noPlaceholderBeforeRollPick peepPostS &&
              compEmittableOpsExt preFold &&
              compEmittableOpsExt postFold &&
              checkCanonPreAllTags props preFold initTypes.length &&
              checkCanonOpsAllTags props postFold midTypes.length
          | _, _, _ => false

/-- Decidable parametric low-S stateful method verification gate (arbitrary-depth private helpers). -/
def checkParametricStatefulMethodLowSFuel (p : ANFProgram) (m : ANFMethod) : Bool :=
  match splitStatefulBody m.body with
  | none => false
  | some sp =>
      (sp.bv == .lowS) &&
      validPushTxFlagByteB (pushTxFlagByte sp.flag) &&
      match checkParametricStatefulMethodBody p m sp with
      | none => false
      | some (rawPreS0, sAuthS0, rawTailS0, initTypes) =>
          let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
          checkParametricStatefulMethodFullOps p.properties finalOps sp rawPreS0 sAuthS0 rawTailS0 initTypes

/-- Depth-1 `evalBindingsPS` compatibility wrapper for `checkParametricStatefulMethodLowSFuel`. -/
def checkParametricStatefulMethodLowS (p : ANFProgram) (m : ANFMethod) : Bool :=
  ANF.Eval.callDepth1Bindings p.methods m.body &&
  checkParametricStatefulMethodLowSFuel p m

/-- Decidable parametric single-method stateful gate (arbitrary-depth private helpers). -/
def parametricCtorStatefulLowSFuelVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  if !(distinctNamesPC (p.properties.map (·.name))) then false else
  if !(allUnboundReadonlySupported p.properties) then false else
  match p.methods.filter (·.isPublic) with
  | [m] => checkParametricStatefulMethodLowSFuel p m
  | _ => false

/-- Decidable parametric single-method stateful gate (depth-1 `evalBindingsPS`). -/
def parametricCtorStatefulLowSVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  if !(distinctNamesPC (p.properties.map (·.name))) then false else
  if !(allUnboundReadonlySupported p.properties) then false else
  match p.methods.filter (·.isPublic) with
  | [m] => checkParametricStatefulMethodLowS p m
  | _ => false

/-- Decidable parametric check for one public arm in a multi-method stateful dispatch contract. -/
def checkParametricStatefulDispatchArmFuel (p : ANFProgram) (m : ANFMethod) : Bool :=
  match splitStatefulBody m.body with
  | some _ => checkParametricStatefulMethodLowSFuel p m
  | none => checkParametricPublicMethodFuel p m

/-- Depth-1 wrapper for `checkParametricStatefulDispatchArmFuel`. -/
def checkParametricStatefulDispatchArm (p : ANFProgram) (m : ANFMethod) : Bool :=
  match splitStatefulBody m.body with
  | some _ => checkParametricStatefulMethodLowS p m
  | none => checkParametricPublicMethod p m

/-- Decidable parametric multi-method stateful dispatch gate (arbitrary-depth private helpers). -/
def parametricCtorStatefulDispatchLowSFuelVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  if !(distinctNamesPC (p.properties.map (·.name))) then false else
  if !(allUnboundReadonlySupported p.properties) then false else
  let pubMethods := p.methods.filter (·.isPublic)
  if pubMethods.length < 2 || pubMethods.length > 17 then false
  else
    pubMethods.any (checkParametricStatefulMethodLowSFuel p) &&
    pubMethods.all (checkParametricStatefulDispatchArmFuel p)

/-- Decidable parametric multi-method stateful dispatch gate (depth-1). -/
def parametricCtorStatefulDispatchLowSVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  if !(distinctNamesPC (p.properties.map (·.name))) then false else
  if !(allUnboundReadonlySupported p.properties) then false else
  let pubMethods := p.methods.filter (·.isPublic)
  if pubMethods.length < 2 || pubMethods.length > 17 then false
  else
    pubMethods.any (checkParametricStatefulMethodLowS p) &&
    pubMethods.all (checkParametricStatefulDispatchArm p)

/-! ## 6. Per-Method Parametric Stateful Soundness Theorem -/

private theorem runOps_postSplit_eq_pcs
    (sAuthS rawTailS aOps tOps : List StackOp) (midTail : List ValType)
    (hAuthMid : checkStackTypesIf sAuthS (.tBytes :: midTail, []) = some (.tBytes :: midTail, []))
    (hAuthEq : ∀ s, StackMatchesTypes s.stack (.tBytes :: midTail) → s.altstack = [] →
      runOps aOps s = runOps sAuthS s)
    (hTailEq : ∀ s, StackMatchesTypes s.stack midTail → s.altstack = [] →
      runOps tOps s = runOps rawTailS s)
    (s2 : StackState)
    (hM2 : StackMatchesTypes s2.stack (.tBytes :: midTail))
    (hA2 : s2.altstack = []) :
    runOps (aOps ++ [.opcode "OP_VERIFY"] ++ tOps) s2 =
    runOps (sAuthS ++ [.opcode "OP_VERIFY"] ++ rawTailS) s2 := by
  rw [runOps_append, runOps_append, runOps_append, runOps_append, hAuthEq s2 hM2 hA2]
  cases hR : runOps sAuthS s2 with
  | error e => rfl
  | ok s3 =>
      dsimp only
      have hAlt2 : StackAltMatch s2 (.tBytes :: midTail, []) :=
        ⟨hM2, by simp [hA2, StackMatchesTypes]⟩
      have hMid3 := checkStackTypesIf_preserves sAuthS (.tBytes :: midTail, [])
        (.tBytes :: midTail, []) s2 s3 hAlt2 hAuthMid hR
      have hA3 : s3.altstack = [] := by
        cases hA : s3.altstack with
        | nil => rfl
        | cons _ _ => simp [StackAltMatch, StackMatchesTypes, hA] at hMid3
      cases hStk3 : s3.stack with
      | nil => simp [StackAltMatch, StackMatchesTypes, hStk3] at hMid3
      | cons vTop rest3 =>
          have hM3 : StackMatchesTypes rest3 midTail := by
            simp [StackAltMatch, StackMatchesTypes, hStk3] at hMid3
            exact hMid3.1.2
          simp only [runOps, stepNonIf, runOpcode, StackState.pop?, hStk3]
          cases Stack.Eval.asBool? vTop with
          | none => rfl
          | some b =>
              cases b with
              | false => rfl
              | true => exact hTailEq { s3 with stack := rest3 } hM3 hA3

private theorem length_of_stackMatchesTypes_pcs :
    ∀ {vs : List Value} {ts : List ValType},
      StackMatchesTypes vs ts → vs.length = ts.length
  | [], [], _ => rfl
  | [], _ :: _, h => False.elim h
  | _ :: _, [], h => False.elim h
  | _ :: _, _ :: _, ⟨_, h⟩ => congrArg Nat.succ (length_of_stackMatchesTypes_pcs h)

private theorem noPH_loadRefLive (sm : StackMap) (ref : String) (idx : Nat)
    (lu : List (String × Nat)) (outerProt : List String) :
    hasPlaceholderOps (Lower.loadRefLive sm ref idx lu outerProt).1 = false := by
  have hBring : ∀ (m : StackMap) (nm : String) (c : Bool),
      hasPlaceholderOps (Lower.bringToTop m nm c).1 = false := by
    intro m nm c
    unfold Lower.bringToTop
    cases m.depth? nm with
    | none => rfl
    | some d =>
        cases c with
        | true =>
            cases d with
            | zero => rfl
            | succ d1 =>
                cases d1 with
                | zero =>
                    cases m with
                    | nil => rfl
                    | cons _ r => cases r <;> rfl
                | succ d2 =>
                    cases d2 with
                    | zero =>
                        cases m with
                        | nil => rfl
                        | cons _ r =>
                            cases r with
                            | nil => rfl
                            | cons _ r2 => cases r2 <;> rfl
                    | succ _ => rfl
        | false =>
            cases d with
            | zero => rfl
            | succ d1 =>
                cases d1 with
                | zero => rfl
                | succ d2 => cases d2 <;> rfl
  exact hBring sm ref _

private theorem noPH_replicate_nip : ∀ n, hasPlaceholderOps (List.replicate n StackOp.nip) = false
  | 0 => rfl
  | n + 1 => by simp [List.replicate, hasPlaceholderOps, hasPlaceholderOp, noPH_replicate_nip n]

private theorem bindingVariant_eq_lowS_pcs {bv : BindingVariant}
    (h : (bv == .lowS) = true) : bv = .lowS := by
  cases bv with
  | lowS => rfl
  | all => cases h

/-- Core per-method parametric stateful soundness theorem:
for EVERY valid constructor-argument assignment `ctorArgs`, executing the spliced
deployed bytes of `finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops`
agrees with `ANF.Eval.evalBindingsPSFuel` on `bindReadonlyCtorProps p.properties ctorArgs`
under `acceptAgrees`, and satisfies `checkMinimalDataBytes = true`. -/
theorem checkParametricStatefulMethodLowSFuel_sound
    (p : ANFProgram) (m : ANFMethod) (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hDistinct : (p.properties.map (·.name)).Nodup)
    (hSup : allUnboundReadonlySupported p.properties = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hChk : checkParametricStatefulMethodLowSFuel p m = true)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs) m
      (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties m)
        codePart Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  dsimp only
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  let pBound := bindReadonlyCtorProps p.properties ctorArgs
  let pBoundNorm := bindReadonlyCtorProps p.properties normArgs
  have hBoundEq : pBound = pBoundNorm :=
    (bindReadonlyCtorProps_congr_normalize p.properties ctorArgs hDistinct).symm
  -- Unpack `checkParametricStatefulMethodLowSFuel`.
  unfold checkParametricStatefulMethodLowSFuel at hChk
  rw [hSplit] at hChk
  simp only [Bool.and_eq_true] at hChk
  obtain ⟨⟨hBvB, hFlagB⟩, hBodyAndOps⟩ := hChk
  have hBv : sp.bv = .lowS := bindingVariant_eq_lowS_pcs hBvB
  have hFlag := validPushTxFlagByte_of_B hFlagB
  let decoded := pushTxLowSOps (pushTxFlagByte sp.flag)
  have hPushTx : PushTxBindingSoundFor initialStack.preimage
      (Lower.checkPreimageBindingBytesFor sp.flag sp.bv) decoded := by
    rw [hBv]
    exact pushTxBindingSoundFor_lowS initialStack.preimage sp.flag hFlag hOracle
  cases hBodyM : checkParametricStatefulMethodBody p m sp with
  | none => simp [hBodyM] at hBodyAndOps
  | some quad =>
      rcases quad with ⟨rawPreS0, sAuthS0, rawTailS0, initTypes⟩
      simp only [hBodyM] at hBodyAndOps
      -- Unpack `checkParametricStatefulMethodFullOps`.
      unfold checkParametricStatefulMethodFullOps at hBodyAndOps
      cases hSlots : allPlaceholdersInReadonlySlots p.properties finalOps with
      | false => simp [finalOps, hSlots] at hBodyAndOps
      | true =>
          cases hMinSafe : opsMinimalSafe finalOps with
          | false => simp [finalOps, hSlots, hMinSafe] at hBodyAndOps
          | true =>
              simp only [finalOps, hSlots, hMinSafe, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hBodyAndOps
              cases hSplitRaw : splitAtRawBytes finalOps with
              | none =>
                  have hS' := hSplitRaw; dsimp only [finalOps] at hS'
                  simp [hS'] at hBodyAndOps
              | some tri =>
                  rcases tri with ⟨peepPre, blob', peepPost⟩
                  have hS' := hSplitRaw; dsimp only [finalOps] at hS'
                  simp only [hS'] at hBodyAndOps
                  let blob := Lower.checkPreimageBindingBytesFor sp.flag sp.bv
                  cases hBlobB : (blob'.data == blob.data) with
                  | false =>
                      have hB' := hBlobB; dsimp only [blob] at hB'
                      simp [hB'] at hBodyAndOps
                  | true =>
                      have hBlobEq : blob' = blob := by
                        cases blob' with | mk d' =>
                        cases hB : blob with | mk d =>
                        simp only [hB, beq_iff_eq] at hBlobB
                        subst hBlobB; rfl
                      subst hBlobEq
                      dsimp only [blob] at hBodyAndOps
                      simp only [beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hBodyAndOps
                      cases hSPeepPre : structureFlatIfs peepPre with
                      | none => simp [hSPeepPre] at hBodyAndOps
                      | some peepPreS =>
                          cases hSPeepPost : structureFlatIfs peepPost with
                          | none => simp [hSPeepPre, hSPeepPost] at hBodyAndOps
                          | some peepPostS =>
                              cases hMid : checkStackTypesIfIfParam (ctorValTypeAt p.properties) rawPreS0 initTypes with
                              | none => simp [hSPeepPre, hSPeepPost, hMid] at hBodyAndOps
                              | some midStk =>
                                  cases midStk with
                                  | nil => simp [hSPeepPre, hSPeepPost, hMid] at hBodyAndOps
                                  | cons topTy midTail =>
                                      cases topTy with
                                      | tInt | tBool => simp [hSPeepPre, hSPeepPost, hMid] at hBodyAndOps
                                      | tBytes =>
                                          simp only [hSPeepPre, hSPeepPost, hMid, Bool.and_eq_true, Bool.or_eq_true] at hBodyAndOps
                                          obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨hAuthNoPHB, hAuthMidB⟩, hPrePeep⟩, hPostPeep⟩, hNoRPPre⟩, hNoRPPost⟩, hEmitPre⟩, hEmitPost⟩, hCanonPre⟩, hCanonPost⟩ := hBodyAndOps
                                          -- Normalize `spliceConstructorSlots` to `normArgs`.
                                          have hSpliceEq :
                                              spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs =
                                              spliceConstructorSlots (opsToTemplatePartsTree finalOps) normArgs :=
                                            spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs finalOps
                                              (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
                                              hSlots
                                          have hMinData : checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
                                            rw [hSpliceEq]
                                            exact spliceConstructorSlots_tree_minimalData finalOps normArgs hMinSafe
                                              (normalizeReadonlyCtorArgs_minimalSafe p.properties ctorArgs hValid)
                                          refine ⟨?_, hMinData⟩
                                          -- Unpack `checkParametricStatefulMethodBody p m sp`.
                                          unfold checkParametricStatefulMethodBody at hBodyM
                                          simp only [Bind.bind, Option.bind] at hBodyM
                                          cases hCtor : (m.name == "constructor") with
                                          | true => simp [hCtor] at hBodyM
                                          | false =>
                                              simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hBodyM
                                              cases hDistP : distinctNamesS (m.params.map (·.name)) with
                                              | false => simp [hDistP] at hBodyM
                                              | true =>
                                                  simp only [hDistP, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hBodyM
                                                  cases hDistProps : distinctNamesS (p.properties.map (·.name)) with
                                                  | false => simp [hDistProps] at hBodyM
                                                  | true =>
                                                      simp only [hDistProps, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hBodyM
                                                      let usesCode := methodUsesCodePart p.methods p.properties m
                                                      let lu := Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)
                                                      let topLocal := m.body.map (·.name)
                                                      let bodyConstInts := Lower.collectConstInts m.body
                                                      let bodyArrayElems := Lower.arrayElemsOf m.body
                                                      let canonProps := bindReadonlyCtorProps p.properties (canonicalCtorArgs p.properties)
                                                      let st0 : SCheckState :=
                                                        { sm := statefulInitialMap m usesCode
                                                          tags := statefulInitialTags m usesCode
                                                          untouched := p.properties.map (·.name)
                                                          γB := [], γProp := [], localBindings := topLocal }
                                                      cases hPreCan : checkStatefulBindings p.methods canonProps usesCode Γ0 Lower.defaultInlineBudget
                                                          0 lu [] bodyConstInts false bodyArrayElems st0 sp.preBs with
                                                      | none =>
                                                          have h' := hPreCan; dsimp only [canonProps, usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, st0] at h'
                                                          simp [h'] at hBodyM
                                                      | some st1 =>
                                                          have h' := hPreCan; dsimp only [canonProps, usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, st0] at h'
                                                          simp only [h'] at hBodyM
                                                          cases hPreNoPH : checkNoForeignPHVal.checkNoForeignPHBindings p.methods p.properties Lower.defaultInlineBudget
                                                              0 lu [] st0.localBindings bodyConstInts st0.sm sp.preBs [] false bodyArrayElems [] false none false with
                                                          | false =>
                                                              have hN' := hPreNoPH; dsimp only [usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, st0] at hN'
                                                              simp [hN'] at hBodyM
                                                          | true =>
                                                              have hN' := hPreNoPH; dsimp only [usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, st0] at hN'
                                                              simp only [hN', Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hBodyM
                                                              let idxCP := sp.preBs.length
                                                              cases hDPre : st1.sm.depth? sp.preRef with
                                                              | none => simp [hDPre] at hBodyM
                                                              | some dPre =>
                                                                  simp only [hDPre] at hBodyM
                                                                  cases hTyPre : lookupType st1.γB sp.preRef with
                                                                  | none => simp [hTyPre] at hBodyM
                                                                  | some tyPre =>
                                                                      cases tyPre with
                                                                      | tInt | tBool => simp [hTyPre] at hBodyM
                                                                      | tBytes =>
                                                                          simp only [hTyPre] at hBodyM
                                                                          cases hTagPreB : (st1.tags[dPre]? != some .bind) with
                                                                          | true => simp [hTagPreB] at hBodyM
                                                                          | false =>
                                                                              have hTagPre : st1.tags[dPre]? = some .bind := by simp [bne] at hTagPreB; exact hTagPreB
                                                                              simp only [hTagPreB, Bool.false_eq_true, ↓reduceIte] at hBodyM
                                                                              cases hCpPreB : ((st1.sm.depth? "_codePart").isSome != usesCode) with
                                                                              | true =>
                                                                                  have hC' := hCpPreB; dsimp only [usesCode] at hC'
                                                                                  simp [hC'] at hBodyM
                                                                              | false =>
                                                                                  have hC' := hCpPreB; dsimp only [usesCode] at hC'
                                                                                  simp only [hC', Bool.false_eq_true, ↓reduceIte] at hBodyM
                                                                                  cases hConsCP : Lower.isLastUse lu sp.bnCP (idxCP + 1) with
                                                                                  | false =>
                                                                                      have hL' := hConsCP; dsimp only [lu, idxCP] at hL'
                                                                                      simp [hL'] at hBodyM
                                                                                  | true =>
                                                                                      have hL' := hConsCP; dsimp only [lu, idxCP] at hL'
                                                                                      simp only [hL', Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hBodyM
                                                                                      let cPre := !Lower.listContains [] sp.preRef && Lower.isLastUse lu sp.preRef idxCP
                                                                                      let s1 := (Lower.loadRefLive st1.sm sp.preRef idxCP lu []).1
                                                                                      let sm1 := (Lower.loadRefLive st1.sm sp.preRef idxCP lu []).2
                                                                                      let t1 := bringToTopSTags st1.tags dPre cPre
                                                                                      let codeOK : Bool :=
                                                                                        if usesCode then
                                                                                          match sm1.depth? "_codePart" with
                                                                                          | some dCp => t1[dCp]? == some .codePart
                                                                                          | none => false
                                                                                        else (sm1.depth? "_codePart").isNone
                                                                                      cases hCodeOK : codeOK with
                                                                                      | false =>
                                                                                          have hK' := hCodeOK; dsimp only [codeOK, usesCode, sm1, t1, cPre, lu, idxCP] at hK'
                                                                                          simp [hK'] at hBodyM
                                                                                      | true =>
                                                                                          have hK' := hCodeOK; dsimp only [codeOK, usesCode, sm1, t1, cPre, lu, idxCP] at hK'
                                                                                          simp only [hK', Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hBodyM
                                                                                          let sm2 := sm1.popN 1
                                                                                          let t2 := maskBindTags sm2 (maskBindTags sm2 (t1.drop 1) sp.bnCP) sp.bnAsCP
                                                                                          let st2 : SCheckState :=
                                                                                            { st1 with sm := sm2, tags := t2, γB := (sp.bnAsCP, .tBool) :: (sp.bnCP, .tBool) :: st1.γB }
                                                                                          let idxPost := idxCP + 2
                                                                                          cases hPostCan : checkStatefulBindings p.methods canonProps usesCode Γ0 Lower.defaultInlineBudget
                                                                                              idxPost lu [] bodyConstInts false bodyArrayElems st2 sp.postBs with
                                                                                          | none =>
                                                                                              have hP' := hPostCan; dsimp only [canonProps, usesCode, idxPost, idxCP, lu, bodyConstInts, bodyArrayElems, st2, sm2, t2, sm1, t1, cPre] at hP'
                                                                                              rw [hP'] at hBodyM; cases hBodyM
                                                                                          | some st3 =>
                                                                                              have hP' := hPostCan; dsimp only [canonProps, usesCode, idxPost, idxCP, lu, bodyConstInts, bodyArrayElems, st2, sm2, t2, sm1, t1, cPre] at hP'
                                                                                              rw [hP'] at hBodyM; dsimp only at hBodyM
                                                                                              cases hPostNoPH : checkNoForeignPHVal.checkNoForeignPHBindings p.methods p.properties Lower.defaultInlineBudget
                                                                                                  idxPost lu [] st2.localBindings bodyConstInts st2.sm sp.postBs [] false bodyArrayElems [] false none false with
                                                                                              | false =>
                                                                                                  have hPN' := hPostNoPH; dsimp only [idxPost, idxCP, lu, bodyConstInts, bodyArrayElems, st2, sm2, sm1] at hPN'
                                                                                                  simp [hPN'] at hBodyM
                                                                                              | true =>
                                                                                                  have hPN' := hPostNoPH; dsimp only [idxPost, idxCP, lu, bodyConstInts, bodyArrayElems, st2, sm2, sm1] at hPN'
                                                                                                  simp only [hPN', Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hBodyM
                                                                                                  let idxTerm := idxPost + sp.postBs.length
                                                                                                  cases hDTerm : st3.sm.depth? sp.termRef with
                                                                                                  | none => simp [hDTerm] at hBodyM
                                                                                                  | some dTerm =>
                                                                                                      simp only [hDTerm] at hBodyM
                                                                                                      cases hTyTerm : lookupType st3.γB sp.termRef with
                                                                                                      | none => simp [hTyTerm] at hBodyM
                                                                                                      | some tyTerm =>
                                                                                                          cases tyTerm with
                                                                                                          | tInt | tBytes => simp [hTyTerm] at hBodyM
                                                                                                          | tBool =>
                                                                                                              simp only [hTyTerm] at hBodyM
                                                                                                              cases hTagTermB : (st3.tags[dTerm]? != some .bind) with
                                                                                                              | true => simp [hTagTermB] at hBodyM
                                                                                                              | false =>
                                                                                                                  have hTagTerm : st3.tags[dTerm]? = some .bind := by simp [bne] at hTagTermB; exact hTagTermB
                                                                                                                  simp only [hTagTermB, Bool.false_eq_true, ↓reduceIte] at hBodyM
                                                                                                                  cases hPreS0 : structureFlatIfs (Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                                                                                      0 lu [] st0.localBindings bodyConstInts st0.sm sp.preBs [] false bodyArrayElems).1 with
                                                                                                                  | none =>
                                                                                                                      have hS' := hPreS0; dsimp only [usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, st0] at hS'
                                                                                                                      simp [hS'] at hBodyM
                                                                                                                  | some preBsS0 =>
                                                                                                                      have hS' := hPreS0; dsimp only [usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, st0] at hS'
                                                                                                                      simp only [hS'] at hBodyM
                                                                                                                      cases hPostS0 : structureFlatIfs (Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                                                                                          idxPost lu [] st2.localBindings bodyConstInts st2.sm sp.postBs [] false bodyArrayElems).1 with
                                                                                                                      | none =>
                                                                                                                          have hS2' := hPostS0; dsimp only [idxPost, idxCP, lu, bodyConstInts, bodyArrayElems, st2, sm2, sm1] at hS2'
                                                                                                                          simp [hS2'] at hBodyM
                                                                                                                      | some postBsS0 =>
                                                                                                                          have hS2' := hPostS0; dsimp only [idxPost, idxCP, lu, bodyConstInts, bodyArrayElems, st2, sm2, sm1] at hS2'
                                                                                                                          simp only [hS2', Option.some.injEq, Prod.mk.injEq] at hBodyM
                                                                                                                          obtain ⟨hRawPreEq, hAuthEq, hRawTailEq, hInitTyEq⟩ := hBodyM
                                                                                                                          subst hRawPreEq; subst hAuthEq; subst hRawTailEq; subst hInitTyEq
                                                                                                                          -- Now transfer `checkStatefulBindings` & lowering from `canonProps` / `p.properties` to `pBound`!
                                                                                                                          have hPreChk : checkStatefulBindings p.methods pBound usesCode Γ0 Lower.defaultInlineBudget
                                                                                                                              0 lu [] bodyConstInts false bodyArrayElems st0 sp.preBs = some st1 := by
                                                                                                                            rw [(checkStatefulBindings_congr_bindReadonlyCtor p.methods p.properties ctorArgs hSup hDistinct hValid Lower.defaultInlineBudget).2
                                                                                                                                usesCode Γ0 0 lu [] bodyConstInts false bodyArrayElems st0 sp.preBs [] false none hPreNoPH]
                                                                                                                            exact hPreCan
                                                                                                                          have hPostChk : checkStatefulBindings p.methods pBound usesCode Γ0 Lower.defaultInlineBudget
                                                                                                                              idxPost lu [] bodyConstInts false bodyArrayElems st2 sp.postBs = some st3 := by
                                                                                                                            rw [(checkStatefulBindings_congr_bindReadonlyCtor p.methods p.properties ctorArgs hSup hDistinct hValid Lower.defaultInlineBudget).2
                                                                                                                                usesCode Γ0 idxPost lu [] bodyConstInts false bodyArrayElems st2 sp.postBs [] false none hPostNoPH]
                                                                                                                            exact hPostCan
                                                                                                                          -- Establish lowered ops on `pBound` = `substitutePlaceholdersTree normArgs` of template ops!
                                                                                                                          have hLowPre := (lowerBindingsP_bindReadonlyCtor_eq_subst p.methods p.properties normArgs Lower.defaultInlineBudget).2
                                                                                                                            0 lu [] st0.localBindings bodyConstInts st0.sm sp.preBs [] false bodyArrayElems [] false none false hPreNoPH
                                                                                                                          have hLowPost := (lowerBindingsP_bindReadonlyCtor_eq_subst p.methods p.properties normArgs Lower.defaultInlineBudget).2
                                                                                                                            idxPost lu [] st2.localBindings bodyConstInts st2.sm sp.postBs [] false bodyArrayElems [] false none false hPostNoPH
                                                                                                                          have hPreSBound : structureFlatIfs (Lower.lowerBindingsP p.methods pBound Lower.defaultInlineBudget
                                                                                                                              0 lu [] st0.localBindings bodyConstInts st0.sm sp.preBs [] false bodyArrayElems).1 =
                                                                                                                              some (substitutePlaceholdersTree normArgs preBsS0) := by
                                                                                                                            rw [hBoundEq, hLowPre.1, structureFlatIfs_subst, hPreS0]; rfl
                                                                                                                          have hPostSBound : structureFlatIfs (Lower.lowerBindingsP p.methods pBound Lower.defaultInlineBudget
                                                                                                                              idxPost lu [] st2.localBindings bodyConstInts st2.sm sp.postBs [] false bodyArrayElems).1 =
                                                                                                                              some (substitutePlaceholdersTree normArgs postBsS0) := by
                                                                                                                            rw [hBoundEq, hLowPost.1, structureFlatIfs_subst, hPostS0]; rfl
                                                                                                                          -- Build `StatefulEntryInv` & `StackMatchesTypes`.
                                                                                                                          have hMatch0 := stackMatchesTypes_of_statefulEntry hΓ0 hDistP hEntry
                                                                                                                          have hArgsTy := normalizeReadonlyCtorArgs_hasType p.properties ctorArgs hValid
                                                                                                                          let s0 : List StackOp := if usesCode then [] else [.opcode "OP_CODESEPARATOR"]
                                                                                                                          let loadTermOps := (Lower.loadRefLive st3.sm sp.termRef idxTerm lu []).1
                                                                                                                          let smTerm1 := (Lower.loadRefLive st3.sm sp.termRef idxTerm lu []).2
                                                                                                                          let nipOps := List.replicate (smTerm1.popN 1).length StackOp.nip
                                                                                                                          let rawPreS0' := preBsS0 ++ s0 ++ s1
                                                                                                                          let sAuthS0' := if usesCode then emitCodePartAuthenticationStruct sm1 p.properties else []
                                                                                                                          let rawTailS0' := postBsS0 ++ loadTermOps ++ nipOps
                                                                                                                          let rawPreSBound := substitutePlaceholdersTree normArgs rawPreS0'
                                                                                                                          let rawTailSBound := substitutePlaceholdersTree normArgs rawTailS0'
                                                                                                                          let rawPostSBound := sAuthS0' ++ [.opcode "OP_VERIFY"] ++ rawTailSBound
                                                                                                                          let peepPreSub := substitutePlaceholdersTree normArgs peepPreS
                                                                                                                          let peepPostSub := substitutePlaceholdersTree normArgs peepPostS
                                                                                                                          have hAuthNoPH : hasPlaceholderOps sAuthS0' = false := by
                                                                                                                            simpa [sAuthS0', Bool.not_eq_true'] using hAuthNoPHB
                                                                                                                          have hAuthMid : checkStackTypesIf sAuthS0' (.tBytes :: midTail, []) = some (.tBytes :: midTail, []) := by
                                                                                                                            cases hAM : checkStackTypesIf sAuthS0' (.tBytes :: midTail, []) with
                                                                                                                            | none =>
                                                                                                                                have hAM' := hAM; dsimp only [sAuthS0', usesCode, sm1, lu, idxCP] at hAM'
                                                                                                                                simp [hAM'] at hAuthMidB
                                                                                                                            | some pA =>
                                                                                                                                rcases pA with ⟨stkA, altA⟩
                                                                                                                                have hAM' := hAM; dsimp only [sAuthS0', usesCode, sm1, lu, idxCP] at hAM'
                                                                                                                                cases altA with
                                                                                                                                | cons _ _ => simp [hAM'] at hAuthMidB
                                                                                                                                | nil =>
                                                                                                                                    simp only [hAM', beq_iff_eq] at hAuthMidB
                                                                                                                                    subst hAuthMidB; rfl
                                                                                                                          -- Peephole agreement on spliced `peepPreSub` and `peepPostSub`.
                                                                                                                          have hPeepPreEq : runOps peepPreSub initialStack = runOps rawPreSBound initialStack := by
                                                                                                                            rcases hPrePeep with hEq | ⟨hEqP, hParamOK⟩
                                                                                                                            · have hS := stackOpsEqP_sound _ _ hEq
                                                                                                                              rw [show peepPreSub = rawPreSBound from congrArg (substitutePlaceholdersTree normArgs) hS]
                                                                                                                            · have hS := stackOpsEqP_sound _ _ hEqP
                                                                                                                              change runOps (substitutePlaceholdersTree normArgs peepPreS) initialStack = _
                                                                                                                              rw [hS]
                                                                                                                              exact peepholeMethodOps_subst_runOps_eq_of_paramOK
                                                                                                                                (ctorValTypeAt p.properties) normArgs rawPreS0'
                                                                                                                                (statefulInitialTypes Γ0 usesCode) initialStack hArgsTy hParamOK hMatch0 hEntry.altEmpty
                                                                                                                          have hPeepPostEq : ∀ (s2 : StackState),
                                                                                                                              StackMatchesTypes s2.stack (.tBytes :: midTail) → s2.altstack = [] →
                                                                                                                              runOps peepPostSub s2 = runOps rawPostSBound s2 := by
                                                                                                                            intro s2 hM2 hA2
                                                                                                                            have hSubAuth : substitutePlaceholdersTree normArgs sAuthS0' = sAuthS0' :=
                                                                                                                              substitutePlaceholdersTree_eq_self normArgs sAuthS0' hAuthNoPH
                                                                                                                            have hSubVer : substitutePlaceholdersTree normArgs [.opcode "OP_VERIFY"] = [.opcode "OP_VERIFY"] := rfl
                                                                                                                            rcases hPostPeep with ((hEq | ⟨hEq, hTailOK⟩) | ⟨hEq, ⟨hOptAuthNoPH, hAuthOK⟩⟩) | ⟨⟨hEq, ⟨hOptAuthNoPH, hAuthOK⟩⟩, hTailOK⟩
                                                                                                                            · have hS := stackOpsEqP_sound _ _ hEq
                                                                                                                              have hSub : peepPostSub = rawPostSBound := by
                                                                                                                                dsimp only [peepPostSub, rawPostSBound, rawTailSBound]
                                                                                                                                rw [hS, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append, hSubAuth, hSubVer]
                                                                                                                              rw [hSub]
                                                                                                                            · have hS := stackOpsEqP_sound _ _ hEq
                                                                                                                              have hSub : peepPostSub = sAuthS0' ++ [.opcode "OP_VERIFY"] ++ substitutePlaceholdersTree normArgs (Pipeline.peepholeMethodOps rawTailS0') := by
                                                                                                                                dsimp only [peepPostSub]
                                                                                                                                rw [hS, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append, hSubAuth, hSubVer]
                                                                                                                              rw [hSub]
                                                                                                                              exact runOps_postSplit_eq_pcs sAuthS0' rawTailSBound sAuthS0' (substitutePlaceholdersTree normArgs (Pipeline.peepholeMethodOps rawTailS0')) midTail
                                                                                                                                hAuthMid (fun _ _ _ => rfl)
                                                                                                                                (fun s hM hA => peepholeMethodOps_subst_runOps_eq_of_paramOK
                                                                                                                                  (ctorValTypeAt p.properties) normArgs rawTailS0' midTail s hArgsTy hTailOK hM hA)
                                                                                                                                s2 hM2 hA2
                                                                                                                            · have hS := stackOpsEqP_sound _ _ hEq
                                                                                                                              have hSubOptAuth : substitutePlaceholdersTree normArgs (Pipeline.peepholeMethodOps sAuthS0') = Pipeline.peepholeMethodOps sAuthS0' :=
                                                                                                                                substitutePlaceholdersTree_eq_self normArgs _ (by simpa [sAuthS0', Bool.not_eq_true'] using hOptAuthNoPH)
                                                                                                                              have hSub : peepPostSub = Pipeline.peepholeMethodOps sAuthS0' ++ [.opcode "OP_VERIFY"] ++ rawTailSBound := by
                                                                                                                                dsimp only [peepPostSub, rawTailSBound]
                                                                                                                                rw [hS, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append, hSubOptAuth, hSubVer]
                                                                                                                              rw [hSub]
                                                                                                                              exact runOps_postSplit_eq_pcs sAuthS0' rawTailSBound (Pipeline.peepholeMethodOps sAuthS0') rawTailSBound midTail
                                                                                                                                hAuthMid
                                                                                                                                (fun s hM hA => peepholeMethodOps_runOps_eq_of_ifTypesOK sAuthS0' (.tBytes :: midTail) s hM hA hAuthOK)
                                                                                                                                (fun _ _ _ => rfl)
                                                                                                                                s2 hM2 hA2
                                                                                                                            · have hS := stackOpsEqP_sound _ _ hEq
                                                                                                                              have hSubOptAuth : substitutePlaceholdersTree normArgs (Pipeline.peepholeMethodOps sAuthS0') = Pipeline.peepholeMethodOps sAuthS0' :=
                                                                                                                                substitutePlaceholdersTree_eq_self normArgs _ (by simpa [sAuthS0', Bool.not_eq_true'] using hOptAuthNoPH)
                                                                                                                              have hSub : peepPostSub = Pipeline.peepholeMethodOps sAuthS0' ++ [.opcode "OP_VERIFY"] ++ substitutePlaceholdersTree normArgs (Pipeline.peepholeMethodOps rawTailS0') := by
                                                                                                                                dsimp only [peepPostSub]
                                                                                                                                rw [hS, substitutePlaceholdersTree_append, substitutePlaceholdersTree_append, hSubOptAuth, hSubVer]
                                                                                                                              rw [hSub]
                                                                                                                              exact runOps_postSplit_eq_pcs sAuthS0' rawTailSBound (Pipeline.peepholeMethodOps sAuthS0') (substitutePlaceholdersTree normArgs (Pipeline.peepholeMethodOps rawTailS0')) midTail
                                                                                                                                hAuthMid
                                                                                                                                (fun s hM hA => peepholeMethodOps_runOps_eq_of_ifTypesOK sAuthS0' (.tBytes :: midTail) s hM hA hAuthOK)
                                                                                                                                (fun s hM hA => peepholeMethodOps_subst_runOps_eq_of_paramOK
                                                                                                                                  (ctorValTypeAt p.properties) normArgs rawTailS0' midTail s hArgsTy hTailOK hM hA)
                                                                                                                                s2 hM2 hA2
                                                                                                                          -- Mid-state invariant after `peepPreSub ++ decoded`.
                                                                                                                          have hAfterDec : ∀ s1' s2',
                                                                                                                              runOps peepPreSub initialStack = .ok s1' →
                                                                                                                              runOps decoded s1' = .ok s2' →
                                                                                                                              s2'.stack.length = (.tBytes :: midTail).length ∧ s2'.altstack = [] := by
                                                                                                                            intro s1' s2' hR1 hR2
                                                                                                                            rw [hPeepPreEq] at hR1
                                                                                                                            have ⟨hMidM, hA1⟩ := checkStackTypesIfIfParam_preserves
                                                                                                                              (ctorValTypeAt p.properties) normArgs hArgsTy rawPreS0'
                                                                                                                              (statefulInitialTypes Γ0 usesCode) (.tBytes :: midTail)
                                                                                                                              initialStack s1' hMatch0 hEntry.altEmpty hMid hR1
                                                                                                                            cases hStk1 : s1'.stack with
                                                                                                                            | nil => simp [hStk1, StackMatchesTypes] at hMidM
                                                                                                                            | cons vTop rest1 =>
                                                                                                                                cases vTop with
                                                                                                                                | vBytes preBs =>
                                                                                                                                    have hPre1 := runOps_preserves_preimage rawPreSBound initialStack s1' hR1
                                                                                                                                    rw [hPushTx.runSpec preBs rest1 s1' hPre1 hStk1] at hR2
                                                                                                                                    cases hCP : ANF.Eval.Crypto.checkPreimageTx initialStack.preimage preBs with
                                                                                                                                    | false => simp [hCP] at hR2
                                                                                                                                    | true =>
                                                                                                                                        simp only [hCP, ↓reduceIte, Except.ok.injEq] at hR2
                                                                                                                                        subst hR2
                                                                                                                                        exact ⟨length_of_stackMatchesTypes_pcs hMidM, hA1⟩
                                                                                                                                | vBigint _ | vBool _ | vOpaque _ | vThis =>
                                                                                                                                    simp [hStk1, StackMatchesTypes, valMatchesType] at hMidM
                                                                                                                          -- Emit / Parse / Eval bridge for spliced `deployedBytes`.
                                                                                                                          have hBytesEq :
                                                                                                                              ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray =
                                                                                                                              Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps) := by
                                                                                                                            rw [hSpliceEq, spliceConstructorSlots_tree_eq_directEmitFast]
                                                                                                                            apply ByteArray.ext
                                                                                                                            simp [Parse.ByteArray.toList_eq_data_toList]
                                                                                                                          have hSplitSub : splitAtRawBytes (substitutePlaceholdersTree normArgs finalOps) =
                                                                                                                              some (substitutePlaceholdersTree normArgs peepPre, blob, substitutePlaceholdersTree normArgs peepPost) := by
                                                                                                                            rw [splitAtRawBytes_subst, hSplitRaw]; rfl
                                                                                                                          have hStructPreSub : structureFlatIfs (substitutePlaceholdersTree normArgs peepPre) = some peepPreSub := by
                                                                                                                            rw [structureFlatIfs_subst, hSPeepPre]; rfl
                                                                                                                          have hStructPostSub : structureFlatIfs (substitutePlaceholdersTree normArgs peepPost) = some peepPostSub := by
                                                                                                                            rw [structureFlatIfs_subst, hSPeepPost]; rfl
                                                                                                                          have hEmitPreSub : compEmittableOpsExt (foldPushRollPick peepPreSub) = true := by
                                                                                                                            rw [foldPushRollPick_subst_comm normArgs peepPreS hNoRPPre]
                                                                                                                            exact compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid) _ hEmitPre
                                                                                                                          have hEmitPostSub : compEmittableOpsExt (foldPushRollPick peepPostSub) = true := by
                                                                                                                            rw [foldPushRollPick_subst_comm normArgs peepPostS hNoRPPost]
                                                                                                                            exact compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid) _ hEmitPost
                                                                                                                          have hFixPreSub : checkCanonPre (foldPushRollPick peepPreSub) (statefulInitialTypes Γ0 usesCode).length = true := by
                                                                                                                            rw [foldPushRollPick_subst_comm normArgs peepPreS hNoRPPre]
                                                                                                                            exact checkCanonPreAllTags_sound p.properties (foldPushRollPick peepPreS) _ _ ctorArgs hValid hCanonPre
                                                                                                                          have hCanonPostSub : checkCanonMethod (foldPushRollPick peepPostSub) (.tBytes :: midTail).length = true := by
                                                                                                                            rw [foldPushRollPick_subst_comm normArgs peepPostS hNoRPPost]
                                                                                                                            obtain ⟨fn, hTagFn, hPar⟩ := checkCanonOpsAllTags_sound p.properties (foldPushRollPick peepPostS) (.tBytes :: midTail).length _ ctorArgs hValid hCanonPost
                                                                                                                            unfold checkCanonMethod
                                                                                                                            rw [checkCanonOps_subst_eq_param fn normArgs hTagFn, Bool.or_eq_true]
                                                                                                                            exact Or.inl hPar
                                                                                                                          have hParseAcc :
                                                                                                                              scriptAccepts (Pipeline.Soundness.runParsedBytes (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray) initialStack) =
                                                                                                                              scriptAccepts (runOps (peepPreSub ++ decoded ++ peepPostSub) initialStack) := by
                                                                                                                            rw [hBytesEq]
                                                                                                                            have hLen0 : initialStack.stack.length = (statefulInitialTypes Γ0 usesCode).length :=
                                                                                                                              length_of_stackMatchesTypes_pcs hMatch0
                                                                                                                            have hE := scriptAccepts_parseScript_emitOpsFast_splitRawPushTx
                                                                                                                              (substitutePlaceholdersTree normArgs finalOps)
                                                                                                                              (substitutePlaceholdersTree normArgs peepPre)
                                                                                                                              (substitutePlaceholdersTree normArgs peepPost)
                                                                                                                              peepPreSub peepPostSub decoded blob
                                                                                                                              (statefulInitialTypes Γ0 usesCode).length (.tBytes :: midTail).length
                                                                                                                              hSplitSub hStructPreSub hStructPostSub
                                                                                                                              hPushTx hEmitPreSub hEmitPostSub hFixPreSub hCanonPostSub
                                                                                                                              initialStack hLen0 hEntry.altEmpty hAfterDec
                                                                                                                            rw [← hE]
                                                                                                                            unfold Pipeline.Soundness.runParsedBytes
                                                                                                                            cases Parse.parseScript (Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps)) <;> rfl
                                                                                                                          -- Bridge `peepPreSub ++ decoded ++ peepPostSub` ↔ `rawPreSBound ++ decoded ++ rawPostSBound`.
                                                                                                                          have hRunBridge :
                                                                                                                              runOps (peepPreSub ++ decoded ++ peepPostSub) initialStack =
                                                                                                                              runOps (rawPreSBound ++ decoded ++ rawPostSBound) initialStack := by
                                                                                                                            rw [runOps_append, runOps_append, runOps_append, runOps_append, hPeepPreEq]
                                                                                                                            cases hR1 : runOps rawPreSBound initialStack with
                                                                                                                            | error e => rfl
                                                                                                                            | ok s1' =>
                                                                                                                                dsimp only
                                                                                                                                have ⟨hMidM, hA1⟩ := checkStackTypesIfIfParam_preserves
                                                                                                                                  (ctorValTypeAt p.properties) normArgs hArgsTy rawPreS0'
                                                                                                                                  (statefulInitialTypes Γ0 usesCode) (.tBytes :: midTail)
                                                                                                                                  initialStack s1' hMatch0 hEntry.altEmpty hMid hR1
                                                                                                                                cases hStk1 : s1'.stack with
                                                                                                                                | nil => simp [hStk1, StackMatchesTypes] at hMidM
                                                                                                                                | cons vTop rest1 =>
                                                                                                                                    cases vTop with
                                                                                                                                    | vBytes preBs =>
                                                                                                                                        have hPre1 := runOps_preserves_preimage rawPreSBound initialStack s1' hR1
                                                                                                                                        rw [hPushTx.runSpec preBs rest1 s1' hPre1 hStk1]
                                                                                                                                        cases hCP : ANF.Eval.Crypto.checkPreimageTx initialStack.preimage preBs with
                                                                                                                                        | false => rfl
                                                                                                                                        | true => exact hPeepPostEq s1' hMidM hA1
                                                                                                                                    | vBigint _ | vBool _ | vOpaque _ | vThis =>
                                                                                                                                        simp [hStk1, StackMatchesTypes, valMatchesType] at hMidM
                                                                                                                          -- Compositional 4-phase ANF ↔ Stack simulation on `pBound`.
                                                                                                                          have hNodupBound : (pBound.map (·.name)).Nodup := by
                                                                                                                            rw [bindReadonlyCtorProps_map_name]; exact hDistinct
                                                                                                                          have hInv0 : SStateInv pBound codePart Γ0 []
                                                                                                                              (statefulInitialMap m usesCode) (statefulInitialTags m usesCode)
                                                                                                                              (p.properties.map (·.name)) [] initialAnf initialStack := by
                                                                                                                            have hE := sStateInv_of_entry hEntry
                                                                                                                            simpa [bindReadonlyCtorProgram, bindReadonlyCtorProps_map_name] using hE
                                                                                                                          have hPreNone0 : ((!pBound.any (·.name == "txPreimage")) = true) → lookupType Γ0 "txPreimage" = none → initialAnf.lookupParam "txPreimage" = none :=
                                                                                                                            hEntry.preNone
                                                                                                                          have ⟨_, preBsS', hPreS', hSimPre⟩ :=
                                                                                                                            sim_statefulBindings p.methods pBound usesCode codePart Γ0
                                                                                                                              hNodupBound Lower.defaultInlineBudget 0 lu [] bodyConstInts
                                                                                                                              false bodyArrayElems st0 st1 initialAnf initialStack sp.preBs [] false none hInv0 hPreNone0 hPreChk
                                                                                                                          have hPreSEq : preBsS' = substitutePlaceholdersTree normArgs preBsS0 :=
                                                                                                                            Option.some.inj (hPreS'.symm.trans hPreSBound)
                                                                                                                          rw [hPreSEq] at hSimPre
                                                                                                                          have hS0NoPH : hasPlaceholderOps s0 = false := by dsimp only [s0]; cases usesCode <;> rfl
                                                                                                                          have hS1NoPH : hasPlaceholderOps s1 = false := noPH_loadRefLive _ _ _ _ _
                                                                                                                          have hLoadNoPH : hasPlaceholderOps loadTermOps = false := noPH_loadRefLive _ _ _ _ _
                                                                                                                          have hNipNoPH : hasPlaceholderOps nipOps = false := noPH_replicate_nip _
                                                                                                                          have hRawPreExpand : rawPreSBound = substitutePlaceholdersTree normArgs preBsS0 ++ s0 ++ s1 := by
                                                                                                                            dsimp only [rawPreSBound, rawPreS0']
                                                                                                                            rw [substitutePlaceholdersTree_append, substitutePlaceholdersTree_append,
                                                                                                                                substitutePlaceholdersTree_eq_self normArgs s0 hS0NoPH,
                                                                                                                                substitutePlaceholdersTree_eq_self normArgs s1 hS1NoPH]
                                                                                                                          have hRawTailExpand : rawTailSBound = substitutePlaceholdersTree normArgs postBsS0 ++ loadTermOps ++ nipOps := by
                                                                                                                            dsimp only [rawTailSBound, rawTailS0']
                                                                                                                            rw [substitutePlaceholdersTree_append, substitutePlaceholdersTree_append,
                                                                                                                                substitutePlaceholdersTree_eq_self normArgs loadTermOps hLoadNoPH,
                                                                                                                                substitutePlaceholdersTree_eq_self normArgs nipOps hNipNoPH]
                                                                                                                          have hAuthBound : sAuthS0' = (if usesCode then emitCodePartAuthenticationStruct sm1 pBound else []) := by
                                                                                                                            dsimp only [sAuthS0', pBound]
                                                                                                                            rw [bindReadonlyCtorProps_emitCodePartAuthStruct]
                                                                                                                          have hOpsSplit :
                                                                                                                              rawPreSBound ++ decoded ++ rawPostSBound =
                                                                                                                              substitutePlaceholdersTree normArgs preBsS0 ++
                                                                                                                              (s0 ++ s1 ++ decoded ++ (if usesCode then emitCodePartAuthenticationStruct sm1 pBound else []) ++ [.opcode "OP_VERIFY"]) ++
                                                                                                                              substitutePlaceholdersTree normArgs postBsS0 ++
                                                                                                                              (loadTermOps ++ nipOps) := by
                                                                                                                            dsimp only [rawPostSBound]
                                                                                                                            rw [hRawPreExpand, hRawTailExpand, hAuthBound]
                                                                                                                            simp [List.append_assoc]
                                                                                                                          unfold acceptAgrees
                                                                                                                          rw [hParseAcc, hRunBridge, hOpsSplit,
                                                                                                                            splitStatefulBody_eq hSplit,
                                                                                                                            ANF.Eval.evalBindingsPSFuel_append, ANF.Eval.evalBindingsPSFuel_append, ANF.Eval.evalBindingsPSFuel_append]
                                                                                                                          rw [runOps_append, runOps_append, runOps_append]
                                                                                                                          rcases hSimPre with ⟨anf1, stk1, hAnf1, hStk1, hInv1⟩ | ⟨e1, e2, hErrA1, hErrS1⟩
                                                                                                                          · rw [hAnf1, hStk1]; simp only [Bind.bind, Except.bind]
                                                                                                                            have hCodeMatch :
                                                                                                                                if usesCode then
                                                                                                                                  ∃ dCp, sm1.depth? "_codePart" = some dCp ∧ t1[dCp]? = some .codePart
                                                                                                                                else sm1.depth? "_codePart" = none := by
                                                                                                                              cases hUC : usesCode with
                                                                                                                              | false =>
                                                                                                                                  simp only [Bool.false_eq_true, ↓reduceIte] at hCodeOK ⊢
                                                                                                                                  cases hD : sm1.depth? "_codePart" with
                                                                                                                                  | none => rfl
                                                                                                                                  | some _ => simp [codeOK, hUC, hD] at hCodeOK
                                                                                                                              | true =>
                                                                                                                                  simp only [↓reduceIte] at hCodeOK ⊢
                                                                                                                                  cases hD : sm1.depth? "_codePart" with
                                                                                                                                  | none => simp [codeOK, hUC, hD] at hCodeOK
                                                                                                                                  | some dCp =>
                                                                                                                                      simp only [codeOK, hUC, ↓reduceIte, hD, beq_iff_eq] at hCodeOK
                                                                                                                                      exact ⟨dCp, rfl, hCodeOK⟩
                                                                                                                            have hScriptLvl : (st1.sm.depth? "_codePart").isSome = usesCode := by
                                                                                                                              simp [bne] at hCpPreB; exact hCpPreB
                                                                                                                            have hPre1 : stk1.preimage = initialStack.preimage :=
                                                                                                                              runOps_preserves_preimage (substitutePlaceholdersTree normArgs preBsS0) initialStack stk1 hStk1
                                                                                                                            have hSimCP := sim_checkPreimage_assert (fuel := Lower.defaultInlineBudget) (progMethods := p.methods)
                                                                                                                              (bnCP := sp.bnCP) (bnAsCP := sp.bnAsCP)
                                                                                                                              (locCP := sp.locCP) (locAsCP := sp.locAsCP)
                                                                                                                              hInv1 hDPre hTyPre hTagPre (hPre1 ▸ hPushTx) hScriptLvl hCodeMatch hConsCP
                                                                                                                            rcases hSimCP with ⟨anf2, stk2, hAnf2, hStk2, hInv2⟩ | ⟨e1, e2, hErrA2, hErrS2⟩
                                                                                                                            · dsimp only [s0, s1, sm1]
                                                                                                                              rw [hAnf2, hStk2]; simp only []
                                                                                                                              have hPreNone2 : ((!pBound.any (·.name == "txPreimage")) = true) → lookupType Γ0 "txPreimage" = none → anf2.lookupParam "txPreimage" = none := by
                                                                                                                                intro hEx hN
                                                                                                                                have hN1 := evalBindingsPSFuel_lookupParam_none pBound usesCode codePart p.methods "txPreimage"
                                                                                                                                  Lower.defaultInlineBudget initialAnf anf1 sp.preBs (hPreNone0 hEx hN) hAnf1
                                                                                                                                exact evalBindingsPSFuel_lookupParam_none pBound usesCode codePart p.methods "txPreimage"
                                                                                                                                  Lower.defaultInlineBudget anf1 anf2 [⟨sp.bnCP, .checkPreimage sp.preRef sp.flag sp.bv, sp.locCP⟩, ⟨sp.bnAsCP, .assert sp.bnCP, sp.locAsCP⟩] hN1 hAnf2
                                                                                                                              have ⟨_, postBsS', hPostS', hSimPost⟩ :=
                                                                                                                                sim_statefulBindings p.methods pBound usesCode codePart Γ0
                                                                                                                                  hNodupBound Lower.defaultInlineBudget idxPost lu [] bodyConstInts
                                                                                                                                  false bodyArrayElems st2 st3 anf2 stk2 sp.postBs [] false none hInv2 hPreNone2 hPostChk
                                                                                                                              have hPostSEq : postBsS' = substitutePlaceholdersTree normArgs postBsS0 :=
                                                                                                                                Option.some.inj (hPostS'.symm.trans hPostSBound)
                                                                                                                              rw [hPostSEq] at hSimPost
                                                                                                                              rcases hSimPost with ⟨anf3, stk3, hAnf3, hStk3, hInv3⟩ | ⟨e1, e2, hErrA3, hErrS3⟩
                                                                                                                              · rw [hAnf3, hStk3]; simp only []
                                                                                                                                obtain ⟨vTerm, hLookTerm, hShTerm, hMatchTerm⟩ := hInv3.tBind sp.termRef .tBool hTyTerm
                                                                                                                                cases vTerm with
                                                                                                                                | vBigint _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMatchTerm
                                                                                                                                | vBool bvTerm =>
                                                                                                                                    let cTerm := !Lower.listContains [] sp.termRef && Lower.isLastUse lu sp.termRef idxTerm
                                                                                                                                    have hLoadTerm := runOps_loadBind cTerm hInv3.stkInv hDTerm hTagTerm hLookTerm
                                                                                                                                    let restTerm := if cTerm then stk3.stack.eraseIdx dTerm else stk3.stack
                                                                                                                                    have hLoadRun : runOps loadTermOps stk3 = .ok { stk3 with stack := .vBool bvTerm :: restTerm } := by
                                                                                                                                      simpa [loadTermOps, Lower.loadRefLive, cTerm, restTerm] using hLoadTerm.1
                                                                                                                                    have hLenRest : restTerm.length = (smTerm1.popN 1).length := by
                                                                                                                                      have hL := (statefulInv_popN hLoadTerm.2.2 1).lenEq
                                                                                                                                      simpa [smTerm1, Lower.loadRefLive, cTerm, restTerm] using hL
                                                                                                                                    have hNipRun := runOps_replicate_nip (smTerm1.popN 1).length (.vBool bvTerm) restTerm
                                                                                                                                      { stk3 with stack := .vBool bvTerm :: restTerm } rfl (by omega)
                                                                                                                                    have hDropNil : restTerm.drop (smTerm1.popN 1).length = [] :=
                                                                                                                                      List.drop_of_length_le (by omega)
                                                                                                                                    rw [hDropNil] at hNipRun
                                                                                                                                    rw [runOps_append, hLoadRun]; dsimp only
                                                                                                                                    rw [hNipRun]
                                                                                                                                    rw [ANF.Eval.evalBindingsPSFuel.eq_2]
                                                                                                                                    have hLookRef : ANF.Eval.lookupRef anf3 sp.termRef = .ok (.vBool bvTerm) := by
                                                                                                                                      unfold ANF.Eval.lookupRef ANF.Eval.State.resolveRef; rw [hShTerm, hLookTerm]; rfl
                                                                                                                                    have hEvA : ANF.Eval.evalValuePSFuel pBound usesCode codePart Lower.defaultInlineBudget p.methods anf3 (.assert sp.termRef) =
                                                                                                                                        if bvTerm then .ok (.vBool true, anf3) else .error .assertFailed := by
                                                                                                                                      unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
                                                                                                                                      rw [hLookRef]; cases bvTerm <;> rfl
                                                                                                                                    rw [hEvA]
                                                                                                                                    cases bvTerm with
                                                                                                                                    | true =>
                                                                                                                                        simp [ANF.Eval.evalBindingsPSFuel, Bind.bind, Except.bind, scriptAccepts, Stack.Eval.topTruthy, Stack.Eval.asBool?, Except.toOption]
                                                                                                                                    | false =>
                                                                                                                                        simp [Bind.bind, Except.bind, scriptAccepts, Stack.Eval.topTruthy, Stack.Eval.asBool?, Except.toOption]
                                                                                                                              · rw [hErrA3, hErrS3]; simp [scriptAccepts, Except.toOption]
                                                                                                                            · dsimp only [s0, s1, sm1]
                                                                                                                              rw [hErrA2, hErrS2]; simp [scriptAccepts, Except.toOption]
                                                                                                                          · rw [hErrA1, hErrS1]; simp [Bind.bind, Except.bind, scriptAccepts, Except.toOption]

/-! ## 7. Headline Parametric Stateful & Stateful-Dispatch Capstone Theorems -/

/-- **Wave 88b Capstone 1 (Single-Method Stateful Nested-Call Parametric Constructor-Template Soundness).** -/
theorem parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS
    (p : ANFProgram) (m : ANFMethod) (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorStatefulLowSFuelVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs) m
      (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    let templateOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties m)
        codePart Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  unfold parametricCtorStatefulLowSFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p <;> simp [hWF] at hVer
  cases hDist : distinctNamesPC (p.properties.map (·.name)) <;> simp [hDist] at hVer
  cases hSup : allUnboundReadonlySupported p.properties <;> simp [hSup] at hVer
  rw [hPub] at hVer
  exact checkParametricStatefulMethodLowSFuel_sound p m ctorArgs Γ0 codePart sp initialAnf initialStack
    (distinctNamesPC_nodup _ hDist) hSup hValid hVer hSplit hΓ0 hOracle hEntry

/-- **Wave 88b Capstone 2 (Single-Method Stateful Depth-1 Parametric Constructor-Template Soundness).** -/
theorem parametricCtor_stateful_splice_acceptAgrees_lowS
    (p : ANFProgram) (m : ANFMethod) (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorStatefulLowSVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs) m
      (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    let templateOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  unfold parametricCtorStatefulLowSVerifiedB at hVer
  cases hWF : WF.programIsWF p <;> simp [hWF] at hVer
  cases hDist : distinctNamesPC (p.properties.map (·.name)) <;> simp [hDist] at hVer
  cases hSup : allUnboundReadonlySupported p.properties <;> simp [hSup] at hVer
  rw [hPub] at hVer
  unfold checkParametricStatefulMethodLowS at hVer
  simp only [Bool.and_eq_true] at hVer
  have hFuel : parametricCtorStatefulLowSFuelVerifiedB p = true := by
    unfold parametricCtorStatefulLowSFuelVerifiedB
    simp [hWF, hDist, hSup, hPub, hVer.2]
  have hRes := parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS p m ctorArgs Γ0 codePart sp
    initialAnf initialStack hFuel hPub hSplit hValid hΓ0 hOracle hEntry
  dsimp only at hRes ⊢
  rw [← ANF.Eval.evalBindingsPSFuel_eq_evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
    (methodUsesCodePart p.methods p.properties m) codePart (Lower.defaultInlineBudget - 1) p.methods initialAnf m.body hVer.1]
  exact hRes

/-! ### Multi-Method Stateful Dispatch Expansion & Parsing Bridge -/

private theorem emitOps_append_pcs : ∀ (xs ys : List StackOp),
    Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys
  | [], ys => by simp [Emit.emitOps, ByteArray.empty_append]
  | x :: xs, ys => by
      simp only [List.cons_append, Emit.emitOps, emitOps_append_pcs xs ys, ByteArray.append_assoc]

private theorem compEmittableOpsExt_append_pcs : ∀ (xs ys : List StackOp),
    compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys)
  | [], ys => by simp [compEmittableOpsExt]
  | x :: xs, ys => by
      simp only [List.cons_append, compEmittableOpsExt, compEmittableOpsExt_append_pcs xs ys,
        Bool.and_assoc]

private theorem emitOps_dispatchOps_congr_pcs :
    ∀ (ms1 ms2 : List StackMethod) (i : Nat),
      ms1.length = ms2.length →
      (∀ (k : Nat) (h1 : k < ms1.length) (h2 : k < ms2.length),
        Emit.emitOps ms1[k].ops = Emit.emitOps ms2[k].ops) →
      Emit.emitOps (dispatchOps i ms1) = Emit.emitOps (dispatchOps i ms2)
  | [], [], _, _, _ => rfl
  | [m1], [m2], i, _, hEq => by
      simp only [dispatchOps, emitOps_append_pcs]
      have h0 := hEq 0 (by simp) (by simp)
      simp only [List.getElem_cons_zero] at h0
      rw [h0]
  | m1 :: m1' :: r1, m2 :: m2' :: r2, i, hLen, hEq => by
      have ih := emitOps_dispatchOps_congr_pcs (m1' :: r1) (m2' :: r2) (i + 1)
        (by simp only [List.length_cons] at hLen ⊢; omega)
        (fun k h1 h2 => hEq (k + 1) (by simp at h1 ⊢; omega) (by simp at h2 ⊢; omega))
      have h0 := hEq 0 (by simp) (by simp)
      simp only [List.getElem_cons_zero] at h0
      have hNe1 : ∃ op ops', dispatchOps (i + 1) (m1' :: r1) = op :: ops' := by
        cases r1 with
        | nil => exact ⟨.push (.bigint (Int.ofNat (i + 1))), .opcode "OP_NUMEQUALVERIFY" :: m1'.ops, rfl⟩
        | cons m1'' rs1 =>
            exact ⟨.dup, [.push (.bigint (Int.ofNat (i + 1))), .opcode "OP_NUMEQUAL",
              .ifOp (.drop :: m1'.ops) (some (dispatchOps (i + 2) (m1'' :: rs1)))], rfl⟩
      have hNe2 : ∃ op ops', dispatchOps (i + 1) (m2' :: r2) = op :: ops' := by
        cases r2 with
        | nil => exact ⟨.push (.bigint (Int.ofNat (i + 1))), .opcode "OP_NUMEQUALVERIFY" :: m2'.ops, rfl⟩
        | cons m2'' rs2 =>
            exact ⟨.dup, [.push (.bigint (Int.ofNat (i + 1))), .opcode "OP_NUMEQUAL",
              .ifOp (.drop :: m2'.ops) (some (dispatchOps (i + 2) (m2'' :: rs2)))], rfl⟩
      obtain ⟨op1, ops1, h1⟩ := hNe1
      obtain ⟨op2, ops2, h2⟩ := hNe2
      simp only [dispatchOps, Emit.emitOps, ByteArray.append_empty]
      have hIf1 :
          Emit.emitStackOp (.ifOp (.drop :: m1.ops) (some (dispatchOps (i + 1) (m1' :: r1)))) =
          ByteArray.mk #[0x63] ++ (Emit.emitStackOp .drop ++ Emit.emitOps m1.ops) ++
            (ByteArray.mk #[0x67] ++ Emit.emitOps (dispatchOps (i + 1) (m1' :: r1))) ++
            ByteArray.mk #[0x68] := by
        rw [h1]; simp only [Emit.emitStackOp, Emit.emitOps]
      have hIf2 :
          Emit.emitStackOp (.ifOp (.drop :: m2.ops) (some (dispatchOps (i + 1) (m2' :: r2)))) =
          ByteArray.mk #[0x63] ++ (Emit.emitStackOp .drop ++ Emit.emitOps m2.ops) ++
            (ByteArray.mk #[0x67] ++ Emit.emitOps (dispatchOps (i + 1) (m2' :: r2))) ++
            ByteArray.mk #[0x68] := by
        rw [h2]; simp only [Emit.emitStackOp, Emit.emitOps]
      rw [hIf1, hIf2, h0, ih]
  | [], _ :: _, _, hLen, _ => by simp at hLen
  | _ :: _, [], _, hLen, _ => by simp at hLen
  | [_], _ :: _ :: _, _, hLen, _ => by simp at hLen
  | _ :: _ :: _, [_], _, hLen, _ => by simp at hLen

/-- Expanded arm ops after substituting `normArgs` into the template's peepholed ops. -/
def expandParametricDispatchArmOps (p : ANFProgram) (normArgs : Nat → PushVal) (m : ANFMethod) : List StackOp :=
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  match splitStatefulBody m.body with
  | some sp =>
      match splitAtRawBytes finalOps with
      | some (peepPre, _, peepPost) =>
          match structureFlatIfs peepPre, structureFlatIfs peepPost with
          | some peepPreS, some peepPostS =>
              foldPushRollPick (substitutePlaceholdersTree normArgs peepPreS) ++
              pushTxLowSOps (pushTxFlagByte sp.flag) ++
              foldPushRollPick (substitutePlaceholdersTree normArgs peepPostS)
          | _, _ => foldPushRollPick (substitutePlaceholdersTree normArgs finalOps)
      | none => foldPushRollPick (substitutePlaceholdersTree normArgs finalOps)
  | none => foldPushRollPick (substitutePlaceholdersTree normArgs finalOps)

private theorem checkParametricStatefulMethodLowSFuel_expand_emit
    (p : ANFProgram) (m : ANFMethod) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hLowS : checkParametricStatefulMethodLowSFuel p m = true) :
    let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    allPlaceholdersInReadonlySlots p.properties finalOps = true ∧
    opsMinimalSafe finalOps = true ∧
    Emit.emitOps (expandParametricDispatchArmOps p normArgs m) =
      Emit.emitOps (substitutePlaceholdersTree normArgs finalOps) ∧
    compEmittableOpsExt (expandParametricDispatchArmOps p normArgs m) = true ∧
    Parse.parseScript (Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps)) =
      .ok (canonOpsExt (expandParametricDispatchArmOps p normArgs m)) := by
  dsimp only
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  unfold checkParametricStatefulMethodLowSFuel at hLowS
  cases hSplit : splitStatefulBody m.body with
  | none => simp [hSplit] at hLowS
  | some sp =>
      simp only [hSplit, Bool.and_eq_true] at hLowS
      obtain ⟨⟨hBvB, hFlagB⟩, hBodyAndOps⟩ := hLowS
      have hBv : sp.bv = .lowS := bindingVariant_eq_lowS_pcs hBvB
      have hFlag := validPushTxFlagByte_of_B hFlagB
      cases hBodyM : checkParametricStatefulMethodBody p m sp with
      | none => simp [hBodyM] at hBodyAndOps
      | some quad =>
          rcases quad with ⟨rawPreS0, sAuthS0, rawTailS0, initTypes⟩
          simp only [hBodyM] at hBodyAndOps
          unfold checkParametricStatefulMethodFullOps at hBodyAndOps
          cases hSlots : allPlaceholdersInReadonlySlots p.properties finalOps with
          | false => simp [finalOps, hSlots] at hBodyAndOps
          | true =>
              cases hMinSafe : opsMinimalSafe finalOps with
              | false => simp [finalOps, hSlots, hMinSafe] at hBodyAndOps
              | true =>
                  simp only [finalOps, hSlots, hMinSafe, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hBodyAndOps
                  cases hSplitRaw : splitAtRawBytes finalOps with
                  | none =>
                      have hS' := hSplitRaw; dsimp only [finalOps] at hS'
                      simp [hS'] at hBodyAndOps
                  | some tri =>
                      rcases tri with ⟨peepPre, blob', peepPost⟩
                      have hS' := hSplitRaw; dsimp only [finalOps] at hS'
                      simp only [hS'] at hBodyAndOps
                      let blob := Lower.checkPreimageBindingBytesFor sp.flag sp.bv
                      cases hBlobB : (blob'.data == blob.data) with
                      | false =>
                          have hB' := hBlobB; dsimp only [blob] at hB'
                          simp [hB'] at hBodyAndOps
                      | true =>
                          have hBlobEq : blob' = blob := by
                            cases blob' with | mk d' =>
                            cases hB : blob with | mk d =>
                            simp only [hB, beq_iff_eq] at hBlobB
                            subst hBlobB; rfl
                          subst hBlobEq
                          dsimp only [blob] at hBodyAndOps
                          simp only [beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hBodyAndOps
                          cases hSPeepPre : structureFlatIfs peepPre with
                          | none => simp [hSPeepPre] at hBodyAndOps
                          | some peepPreS =>
                              cases hSPeepPost : structureFlatIfs peepPost with
                              | none => simp [hSPeepPre, hSPeepPost] at hBodyAndOps
                              | some peepPostS =>
                                  cases hMid : checkStackTypesIfIfParam (ctorValTypeAt p.properties) rawPreS0 initTypes with
                                  | none => simp [hSPeepPre, hSPeepPost, hMid] at hBodyAndOps
                                  | some midStk =>
                                      cases midStk with
                                      | nil => simp [hSPeepPre, hSPeepPost, hMid] at hBodyAndOps
                                      | cons topTy midTail =>
                                          cases topTy with
                                          | tInt | tBool => simp [hSPeepPre, hSPeepPost, hMid] at hBodyAndOps
                                          | tBytes =>
                                              simp only [hSPeepPre, hSPeepPost, hMid, Bool.and_eq_true] at hBodyAndOps
                                              obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨_, _⟩, _⟩, _⟩, hNoRPPre⟩, hNoRPPost⟩, hEmitPre⟩, hEmitPost⟩, _⟩, _⟩ := hBodyAndOps
                                              have hExpEq : expandParametricDispatchArmOps p normArgs m =
                                                  foldPushRollPick (substitutePlaceholdersTree normArgs peepPreS) ++
                                                  pushTxLowSOps (pushTxFlagByte sp.flag) ++
                                                  foldPushRollPick (substitutePlaceholdersTree normArgs peepPostS) := by
                                                unfold expandParametricDispatchArmOps
                                                simp [finalOps, hSplit, hSplitRaw, hSPeepPre, hSPeepPost]
                                              rw [hExpEq]
                                              have hEmitBlob : Emit.emitOps (pushTxLowSOps (pushTxFlagByte sp.flag)) =
                                                  Lower.checkPreimageBindingBytesFor sp.flag sp.bv := by
                                                rw [hBv]; exact emitOps_pushTxLowSOps_for sp.flag hFlag
                                              have hSplitSub : splitAtRawBytes (substitutePlaceholdersTree normArgs finalOps) =
                                                  some (substitutePlaceholdersTree normArgs peepPre, Lower.checkPreimageBindingBytesFor sp.flag sp.bv, substitutePlaceholdersTree normArgs peepPost) := by
                                                rw [splitAtRawBytes_subst, hSplitRaw]; rfl
                                              have hStructPreSub : structureFlatIfs (substitutePlaceholdersTree normArgs peepPre) = some (substitutePlaceholdersTree normArgs peepPreS) := by
                                                rw [structureFlatIfs_subst, hSPeepPre]; rfl
                                              have hStructPostSub : structureFlatIfs (substitutePlaceholdersTree normArgs peepPost) = some (substitutePlaceholdersTree normArgs peepPostS) := by
                                                rw [structureFlatIfs_subst, hSPeepPost]; rfl
                                              have hEmitEq : Emit.emitOps (foldPushRollPick (substitutePlaceholdersTree normArgs peepPreS) ++
                                                  pushTxLowSOps (pushTxFlagByte sp.flag) ++
                                                  foldPushRollPick (substitutePlaceholdersTree normArgs peepPostS)) =
                                                  Emit.emitOps (substitutePlaceholdersTree normArgs finalOps) := by
                                                rw [splitAtRawBytes_eq hSplitSub]
                                                simp only [emitOps_append_pcs]
                                                have hRaw : Emit.emitOps [.rawBytes (Lower.checkPreimageBindingBytesFor sp.flag sp.bv)] =
                                                    Lower.checkPreimageBindingBytesFor sp.flag sp.bv := by
                                                  simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                                rw [hRaw, ← emitOps_structureFlatIfs hStructPreSub,
                                                  ← emitOps_structureFlatIfs hStructPostSub,
                                                  emitOps_foldPushRollPick _, emitOps_foldPushRollPick _, hEmitBlob]
                                              have hEmitPreSub : compEmittableOpsExt (foldPushRollPick (substitutePlaceholdersTree normArgs peepPreS)) = true := by
                                                rw [foldPushRollPick_subst_comm normArgs peepPreS hNoRPPre]
                                                exact compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid) _ hEmitPre
                                              have hEmitPostSub : compEmittableOpsExt (foldPushRollPick (substitutePlaceholdersTree normArgs peepPostS)) = true := by
                                                rw [foldPushRollPick_subst_comm normArgs peepPostS hNoRPPost]
                                                exact compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid) _ hEmitPost
                                              have hAllEmit : compEmittableOpsExt (foldPushRollPick (substitutePlaceholdersTree normArgs peepPreS) ++
                                                  pushTxLowSOps (pushTxFlagByte sp.flag) ++
                                                  foldPushRollPick (substitutePlaceholdersTree normArgs peepPostS)) = true := by
                                                simp only [compEmittableOpsExt_append_pcs, hEmitPreSub,
                                                  compEmittableOpsExt_pushTxLowSOps _ hFlag, hEmitPostSub]; rfl
                                              refine ⟨rfl, rfl, hEmitEq, hAllEmit, ?_⟩
                                              have hFastEq : Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps) =
                                                  Emit.emitOpsFast (foldPushRollPick (substitutePlaceholdersTree normArgs peepPreS) ++
                                                    pushTxLowSOps (pushTxFlagByte sp.flag) ++
                                                    foldPushRollPick (substitutePlaceholdersTree normArgs peepPostS)) := by
                                                rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, hEmitEq]
                                              rw [hFastEq]
                                              exact parseScript_emitOpsFast_of_compEmittableExt _ hAllEmit

private theorem checkParametricPublicMethodFuel_expand_emit
    (p : ANFProgram) (m : ANFMethod) (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hStateless : checkParametricPublicMethodFuel p m = true)
    (hNoSplit : splitStatefulBody m.body = none) :
    let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    allPlaceholdersInReadonlySlots p.properties finalOps = true ∧
    opsMinimalSafe finalOps = true ∧
    Emit.emitOps (expandParametricDispatchArmOps p normArgs m) =
      Emit.emitOps (substitutePlaceholdersTree normArgs finalOps) ∧
    compEmittableOpsExt (expandParametricDispatchArmOps p normArgs m) = true := by
  dsimp only
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  have hExpEq : expandParametricDispatchArmOps p normArgs m =
      foldPushRollPick (substitutePlaceholdersTree normArgs finalOps) := by
    unfold expandParametricDispatchArmOps; simp [finalOps, hNoSplit]
  rw [hExpEq]
  unfold checkParametricPublicMethodFuel at hStateless
  repeat (split at hStateless; · cases hStateless)
  simp only [Bool.and_eq_true] at hStateless
  have hSlots : allPlaceholdersInReadonlySlots p.properties finalOps = true := hStateless.1.1.1.1.2
  have hNoRP : noPlaceholderBeforeRollPick finalOps = true := hStateless.1.1.1.2
  have hEmit : compEmittableOpsExt (foldPushRollPick finalOps) = true := hStateless.1.1.2
  have hMin : opsMinimalSafe finalOps = true := hStateless.1.2
  refine ⟨hSlots, hMin, emitOps_foldPushRollPick _, ?_⟩
  rw [foldPushRollPick_subst_comm normArgs finalOps hNoRP]
  exact compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid) _ hEmit

private theorem parseScript_parametricStatefulDispatch
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (hVer : parametricCtorStatefulDispatchLowSFuelVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs) :
    let pubAnf := p.methods.filter (·.isPublic)
    let pubStack := pubAnf.map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
    let expandedMs := pubAnf.map (fun x =>
      { Lower.lowerMethod p.methods p.properties x with ops := expandParametricDispatchArmOps p normArgs x })
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 ∧
    (p.properties.map (·.name)).Nodup ∧
    allUnboundReadonlySupported p.properties = true ∧
    (∀ x ∈ pubAnf, checkParametricStatefulDispatchArmFuel p x = true) ∧
    parseScript deployedBytes =
      .ok (dispatchOps 0 (expandedMs.map (fun m => { m with ops := canonOpsExt m.ops }))) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  dsimp only
  let pubAnf := p.methods.filter (·.isPublic)
  let pubStack := pubAnf.map (fun x =>
    let sm := Lower.lowerMethod p.methods p.properties x
    { sm with ops := Pipeline.peepholeMethodOps sm.ops })
  let templateOps := dispatchOps 0 pubStack
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  let expandedMs := pubAnf.map (fun x =>
    { Lower.lowerMethod p.methods p.properties x with ops := expandParametricDispatchArmOps p normArgs x })
  unfold parametricCtorStatefulDispatchLowSFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
      cases hDistP : distinctNamesPC (p.properties.map (·.name)) with
      | false => simp [hDistP] at hVer
      | true =>
          simp only [hDistP, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hSup : allUnboundReadonlySupported p.properties with
          | false => simp [hSup] at hVer
          | true =>
              simp only [hSup, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
              cases hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) with
              | true =>
                  change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
                  rw [hRng] at hVer; cases hVer
              | false =>
                  change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
                  rw [hRng] at hVer
                  simp only [Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true, List.all_eq_true] at hVer
                  obtain ⟨_, hAllArm⟩ := hVer
                  have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
                    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng; omega
                  have hPerArm : ∀ x ∈ pubAnf,
                      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties x).ops
                      allPlaceholdersInReadonlySlots p.properties finalOps = true ∧
                      opsMinimalSafe finalOps = true ∧
                      Emit.emitOps (expandParametricDispatchArmOps p normArgs x) =
                        Emit.emitOps (substitutePlaceholdersTree normArgs finalOps) ∧
                      compEmittableOpsExt (expandParametricDispatchArmOps p normArgs x) = true := by
                    intro x hx
                    have hArm := hAllArm x hx
                    unfold checkParametricStatefulDispatchArmFuel at hArm
                    cases hSp : splitStatefulBody x.body with
                    | some sp =>
                        simp only [hSp] at hArm
                        have ⟨h1, h2, h3, h4, _⟩ := checkParametricStatefulMethodLowSFuel_expand_emit p x ctorArgs hValid hArm
                        exact ⟨h1, h2, h3, h4⟩
                    | none =>
                        simp only [hSp] at hArm
                        exact checkParametricPublicMethodFuel_expand_emit p x ctorArgs hValid hArm hSp
                  have hAllSlots : allPlaceholdersInReadonlySlots p.properties templateOps = true :=
                    allPlaceholdersInReadonlySlots_dispatchOps p.properties pubStack 0 fun sm hsm => by
                      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm; exact (hPerArm x hx).1
                  have hAllMin : opsMinimalSafe templateOps = true :=
                    opsMinimalSafe_dispatchOps pubStack 0 (by simp [pubStack]; omega) fun sm hsm => by
                      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm; exact (hPerArm x hx).2.1
                  have hSpliceEq :
                      spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs =
                      spliceConstructorSlots (opsToTemplatePartsTree templateOps) normArgs :=
                    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs templateOps
                      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
                      hAllSlots
                  let substStack := pubStack.map (fun sm => { sm with ops := substitutePlaceholdersTree normArgs sm.ops })
                  have hBytesEq :
                      ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray =
                      Emit.emitOpsFast (dispatchOps 0 expandedMs) := by
                    rw [hSpliceEq, spliceConstructorSlots_tree_eq_directEmitFast]
                    have hBA : ByteArray.mk (Emit.emitOpsFast (substitutePlaceholdersTree normArgs templateOps)).toList.toArray =
                        Emit.emitOpsFast (substitutePlaceholdersTree normArgs templateOps) := by
                      apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
                    rw [hBA, substitutePlaceholdersTree_dispatchOps normArgs pubStack 0]
                    rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
                    symm
                    apply emitOps_dispatchOps_congr_pcs expandedMs substStack 0 (by simp [expandedMs, substStack, pubStack])
                    intro k hk1 hk2
                    have hk : k < pubAnf.length := by simp [expandedMs] at hk1; exact hk1
                    simpa [expandedMs, substStack, pubStack] using (hPerArm pubAnf[k] (List.getElem_mem hk)).2.2.1
                  have hAllEmit : ∀ sm ∈ expandedMs, compEmittableOpsExt sm.ops = true := by
                    intro sm hsm
                    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm
                    exact (hPerArm x hx).2.2.2
                  have hCompDisp := compEmittableOpsExt_dispatchOps expandedMs 0 (by simp [expandedMs]; omega) hAllEmit
                  refine ⟨hBounds.1, hBounds.2, distinctNamesPC_nodup _ hDistP, rfl, hAllArm, ?_, ?_⟩
                  · rw [hBytesEq, parseScript_emitOpsFast_of_compEmittableExt _ hCompDisp,
                        canonOpsExt_dispatchOps expandedMs 0 (by simp [expandedMs]; omega)]
                  · rw [hSpliceEq]
                    exact spliceConstructorSlots_tree_minimalData templateOps normArgs hAllMin
                      (normalizeReadonlyCtorArgs_minimalSafe p.properties ctorArgs hValid)

/-- **Wave 88b Capstone 3 (Multi-Method Stateful Dispatch Nested-Call Parametric Soundness — Stateful Arm).** -/
theorem parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorStatefulDispatchLowSFuelVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs)
      ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart Lower.defaultInlineBudget p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  obtain ⟨_, _, hDist, hSup, hAllArm, hParse, hMinData⟩ :=
    parseScript_parametricStatefulDispatch p ctorArgs hVer hValid
  have hLowS : checkParametricStatefulMethodLowSFuel p m = true := by
    have hArm := hAllArm m (List.getElem_mem hSel)
    unfold checkParametricStatefulDispatchArmFuel at hArm
    have hSp : splitStatefulBody m.body = some sp := hSplit
    rw [hSp] at hArm; exact hArm
  have ⟨hSlotsM, _, _, _, hParseArm⟩ := checkParametricStatefulMethodLowSFuel_expand_emit p m ctorArgs hValid hLowS
  let expandedMs := pubAnf.map (fun x =>
    { Lower.lowerMethod p.methods p.properties x with ops := expandParametricDispatchArmOps p normArgs x })
  let canonMs := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
  have hSelCanon : sel < canonMs.length := by simp [canonMs, expandedMs]; exact hSel
  let finalOpsM := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  have hBytesM :
      ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOpsM) ctorArgs).toArray =
      Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOpsM) := by
    have hSpM := spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs finalOpsM
      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
      hSlotsM
    rw [hSpM, spliceConstructorSlots_tree_eq_directEmitFast]
    apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
  have hRoute :
      Pipeline.Soundness.runParsedBytes
        (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (dispatchOps 0 (pubAnf.map (fun x => let sm := Lower.lowerMethod p.methods p.properties x; { sm with ops := Pipeline.peepholeMethodOps sm.ops })))) ctorArgs).toArray)
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
      Pipeline.Soundness.runParsedBytes
        (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOpsM) ctorArgs).toArray)
        initialStack := by
    unfold Pipeline.Soundness.runParsedBytes
    rw [hParse, hBytesM, hParseArm]; dsimp only
    change runOps (dispatchOps 0 canonMs)
      { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = _
    have hR := runOps_dispatchOps_valid canonMs 0 sel hSelCanon initialStack.stack initialStack
    simp only [Nat.zero_add] at hR
    rw [hR]
    have hOpsAt : canonMs[sel].ops = canonOpsExt (expandParametricDispatchArmOps p normArgs m) := by
      simp [canonMs, expandedMs, m]
    rw [hOpsAt]
  refine ⟨?_, hMinData⟩
  rw [hRoute]
  exact (checkParametricStatefulMethodLowSFuel_sound p m ctorArgs Γ0 codePart sp initialAnf initialStack
    hDist hSup hValid hLowS hSplit hΓ0 hOracle hEntry).1

/-- **Wave 88b Capstone 4 (Multi-Method Stateful Dispatch Depth-1 Parametric Soundness — Stateful Arm).** -/
theorem parametricCtor_statefulDispatch_splice_acceptAgrees_lowS
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorStatefulDispatchLowSVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs)
      ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  have hToFuel : parametricCtorStatefulDispatchLowSFuelVerifiedB p = true ∧
      ANF.Eval.callDepth1Bindings p.methods ((p.methods.filter (·.isPublic))[sel]'hSel).body = true := by
    unfold parametricCtorStatefulDispatchLowSVerifiedB at hVer
    unfold parametricCtorStatefulDispatchLowSFuelVerifiedB
    cases hWF : WF.programIsWF p <;> simp [hWF] at hVer ⊢
    cases hDist : distinctNamesPC (p.properties.map (·.name)) <;> simp [hDist] at hVer ⊢
    cases hSup : allUnboundReadonlySupported p.properties <;> simp [hSup] at hVer ⊢
    rcases hVer with ⟨⟨hLo, hHi⟩, ⟨⟨w, hwMem, hwPub, hwOk⟩, hAll⟩⟩
    refine ⟨⟨⟨hLo, hHi⟩, ⟨⟨w, hwMem, hwPub, ?_⟩, ?_⟩⟩, ?_⟩
    · unfold checkParametricStatefulMethodLowS at hwOk; exact (Bool.and_eq_true _ _ |>.mp hwOk).2
    · intro x hx
      rcases hAll x hx with hFalse | hX
      · exact Or.inl hFalse
      · right
        unfold checkParametricStatefulDispatchArm at hX
        unfold checkParametricStatefulDispatchArmFuel
        cases hS : splitStatefulBody x.body with
        | some _ => simp only [hS, checkParametricStatefulMethodLowS, Bool.and_eq_true] at hX ⊢; exact hX.2
        | none => simp only [hS, checkParametricPublicMethod, Bool.and_eq_true] at hX ⊢; exact hX.2
    · have ⟨hMemM, hPubM⟩ := List.mem_filter.mp (List.getElem_mem hSel)
      rcases hAll _ hMemM with hFalse | hM
      · rw [hPubM] at hFalse; cases hFalse
      · unfold checkParametricStatefulDispatchArm at hM
        rw [hSplit] at hM
        unfold checkParametricStatefulMethodLowS at hM
        exact (Bool.and_eq_true _ _ |>.mp hM).1
  have hRes := parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS p ctorArgs sel hSel
    Γ0 codePart sp initialAnf initialStack hToFuel.1 hValid hSplit hΓ0 hOracle hEntry
  dsimp only at hRes ⊢
  rw [← ANF.Eval.evalBindingsPSFuel_eq_evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
    (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
    codePart (Lower.defaultInlineBudget - 1) p.methods initialAnf _ hToFuel.2]
  exact hRes

/-- **Wave 88b Capstone 5 (Multi-Method Stateful Dispatch Parametric Soundness — Stateless Arm, Zero Oracles).** -/
theorem parametricCtor_statefulDispatch_splice_statelessArm_acceptAgrees
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorStatefulDispatchLowSFuelVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hNoSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = none)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf
        ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  obtain ⟨_, _, hDist, hSup, hAllArm, hParse, hMinData⟩ :=
    parseScript_parametricStatefulDispatch p ctorArgs hVer hValid
  have hStateless : checkParametricPublicMethodFuel p m = true := by
    have hArm := hAllArm m (List.getElem_mem hSel)
    unfold checkParametricStatefulDispatchArmFuel at hArm
    have hSp : splitStatefulBody m.body = none := hNoSplit
    rw [hSp] at hArm; exact hArm
  let expandedMs := pubAnf.map (fun x =>
    { Lower.lowerMethod p.methods p.properties x with ops := expandParametricDispatchArmOps p normArgs x })
  let canonMs := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
  have hSelCanon : sel < canonMs.length := by simp [canonMs, expandedMs]; exact hSel
  have ⟨hAccM, _, _, _⟩ :=
    checkParametricPublicMethodFuel_sound p m ctorArgs Γ0 initialAnf initialStack
      hDist hSup hValid hStateless hΓ0 hInv hAlt0 hT hProps hParams
  refine ⟨?_, hMinData⟩
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse]; dsimp only
  change acceptAgrees _ (runOps (dispatchOps 0 canonMs)
    { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack })
  have hR := runOps_dispatchOps_valid canonMs 0 sel hSelCanon initialStack.stack initialStack
  simp only [Nat.zero_add] at hR
  rw [hR]
  have hOpsAt : canonMs[sel].ops =
      canonOpsExt (foldPushRollPick (substitutePlaceholdersTree normArgs
        (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))) := by
    have hExp : expandParametricDispatchArmOps p normArgs m =
        foldPushRollPick (substitutePlaceholdersTree normArgs
          (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)) := by
      have hNoSpM : splitStatefulBody m.body = none := hNoSplit
      unfold expandParametricDispatchArmOps; rw [hNoSpM]
    simp [canonMs, expandedMs, m, hExp]
  rw [hOpsAt]
  exact hAccM

/-- **Wave 88b Capstone 6 (Universal Out-of-Range Selector Rejection for Parametric Stateful Dispatch Templates).** -/
theorem parametricCtor_statefulDispatch_splice_invalid_selector_rejects
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hVer : parametricCtorStatefulDispatchLowSFuelVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    scriptAccepts
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  let pubAnf := p.methods.filter (·.isPublic)
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  obtain ⟨hLo, _, _, _, _, hParse, _⟩ :=
    parseScript_parametricStatefulDispatch p ctorArgs hVer hValid
  let expandedMs := pubAnf.map (fun x =>
    { Lower.lowerMethod p.methods p.properties x with ops := expandParametricDispatchArmOps p normArgs x })
  let canonMs := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
  have hCanonNe : canonMs ≠ [] := by
    intro h; have hL := congrArg List.length h
    simp only [canonMs, expandedMs, pubAnf, List.length_map, List.length_nil] at hL; omega
  have hOutCanon : sel < Int.ofNat 0 ∨ sel ≥ Int.ofNat (0 + canonMs.length) := by
    simp only [canonMs, expandedMs, List.length_map, Nat.zero_add, Int.ofNat_eq_natCast]
    simpa [Int.ofNat_eq_natCast] using hOut
  dsimp only
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse]; dsimp only
  change scriptAccepts (runOps (dispatchOps 0 canonMs)
    { initialStack with stack := .vBigint sel :: initialStack.stack }) = false
  rw [runOps_dispatchOps_invalid canonMs 0 hCanonNe sel hOutCanon initialStack.stack initialStack]
  rfl

/-! ## 8. Anti-Vacuity `#guard` Witness & Axiom Audits -/

private def sampleUnboundStatefulCounter : ANFProgram :=
  { contractName := "OwnerCounter"
    properties := [
      { name := "owner", type := .pubKey, readonly := true, initialValue := none },
      { name := "count", type := .bigint, readonly := false, initialValue := some (.int 0) }
    ]
    methods := [
      { name := "increment"
        params := [
          { name := "sig", type := .sig },
          { name := "txPreimage", type := .sigHashPreimage }
        ]
        body := [
          ⟨"t0", .loadParam "txPreimage", none⟩,
          ⟨"t1", .checkPreimage "t0" (some 0x41) .lowS, none⟩,
          ⟨"t2", .assert "t1", none⟩,
          ⟨"t3", .deserializeState "t0", none⟩,
          ⟨"t4", .loadParam "sig", none⟩,
          ⟨"t5", .loadProp "owner", none⟩,
          ⟨"t6", .call "checkSig" ["t4", "t5"], none⟩,
          ⟨"t7", .assert "t6", none⟩,
          ⟨"t8", .loadProp "count", none⟩,
          ⟨"t9", .loadConst (.int 1), none⟩,
          ⟨"t10", .binOp "+" "t8" "t9" (some "bigint"), none⟩,
          ⟨"t11", .updateProp "count" "t10", none⟩,
          ⟨"t12", .getStateScript, none⟩,
          ⟨"t13", .call "extractAmount" ["t0"], none⟩,
          ⟨"t14", .call "computeStateOutput" ["t0", "t12", "t13"], none⟩,
          ⟨"t15", .call "hash256" ["t14"], none⟩,
          ⟨"t16", .call "extractHashOutputs" ["t0"], none⟩,
          ⟨"t17", .binOp "===" "t15" "t16" (some "bytes"), none⟩,
          ⟨"t18", .assert "t17", none⟩
        ]
        isPublic := true }
    ] }

#guard parametricCtorStatefulLowSVerifiedB sampleUnboundStatefulCounter == true
#guard parametricCtorStatefulLowSFuelVerifiedB sampleUnboundStatefulCounter == true

#audit_axioms parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS
#audit_axioms parametricCtor_stateful_splice_acceptAgrees_lowS
#audit_axioms parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
#audit_axioms parametricCtor_statefulDispatch_splice_acceptAgrees_lowS
#audit_axioms parametricCtor_statefulDispatch_splice_statelessArm_acceptAgrees
#audit_axioms parametricCtor_statefulDispatch_splice_invalid_selector_rejects

end ParametricCtorStateful
end CompSim
end RunarVerification.Stack
