/-
  RunarVerification/Frontend/StatefulProof.lean

  Wave 14: Zero-Axiom Soundness Proof for Stateful AST → ANF Lowering
  (`StatefulSmartContract`) & Full-Stack
  `Stateful AST → ANF → [ConstantFold] → Stack → Peephole → Emit → Parse → Execute`
  Composition!

  Proves (with 0 new axioms, 0 `native_decide`, 0 `sorry`):
    1. `evalSExpr_lowerSExpr_eq` / `evalSStmts_lowerSStmts_eq` / `runSForLoop_lowerSLoop_eq`:
       For any well-formed `SContractAST` (`checkSContractASTWF c = true`), direct
       big-step stateful AST evaluation (`Frontend.evalStatefulMethodAST`) agrees
       with stateful ANF evaluation (`ANF.Eval.evalBindingsPS`) of
       `lowerStatefulContract c` on accept, reject, return values, params, props,
       locals, and outputs.
    2. `ast_to_script_stateful_acceptAgrees_lowS` (Fold-OFF, single-method stateful)
    3. `ast_to_script_foldOn_stateful_acceptAgrees_lowS` (Fold-ON, single-method stateful)
    4. `ast_to_script_statefulDispatch_acceptAgrees_lowS` (Fold-OFF, multi-method stateful dispatch)
    5. `ast_to_script_foldOn_statefulDispatch_acceptAgrees_lowS` (Fold-ON, multi-method stateful dispatch)
       All 4 end-to-end full-stack theorems are `#audit_axioms`-gated with
       `native_decide in TCB: false`.
    6. Anti-vacuity `#guard` suite verifying realistic stateful Rúnar AST contracts
       (single-method `StatefulCounter` with `autoSingleForkId`, `StatefulCounter`
       with `autoWithChange`, stateful branching `if`/`else` with `updateProp`,
       and 2-method stateful dispatch `increment`/`decrement`) lower cleanly via
       `lowerStatefulContract` and pass BOTH `compSimStateful*VerifiedB` and
       `checkFoldPruneSafeB` in fold-OFF and fold-ON!
-/

import RunarVerification.Frontend.Stateful
import RunarVerification.Frontend.LowerProof
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.ANF.ConstantFoldEndToEnd
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Frontend

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.ConstantFold
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Pipeline

/-! ## 1. Basic `evalBindingsPS` & State Helpers -/

private theorem tempName_ne_of_lt_s {i j : Nat} (h : j < i) : tempName i ≠ tempName j :=
  fun heq => by have := tempName_inj heq; omega

private theorem mergeTempName_ne_of_lt_s {i j : Nat} (h : j < i) : mergeTempName i ≠ mergeTempName j :=
  fun heq => by have := mergeTempName_inj heq; omega

private theorem lookupBinding_addBinding_self_s (s : State) (k : String) (v : Value) :
    (s.addBinding k v).lookupBinding k = some v := by
  simp [State.addBinding, State.lookupBinding]

private theorem lookupBinding_addBinding_ne_s (s : State) {a b : String} (v : Value) (h : a ≠ b) :
    (s.addBinding a v).lookupBinding b = s.lookupBinding b := by
  have hNe : (a == b) = false := beq_false_of_ne h
  simp [State.addBinding, State.lookupBinding, hNe]

private theorem lookupRef_of_lookupBinding_s {s : State} {r : String} {v : Value}
    (h : s.lookupBinding r = some v) : lookupRef s r = .ok v := by
  unfold lookupRef State.resolveRef; simp [h]

private theorem not_mem_of_contains_false_s {xs : List String} {x : String}
    (h : xs.contains x = false) : x ∉ xs := by
  intro hm
  have := List.contains_iff_mem.mpr hm
  rw [h] at this; cases this

private theorem lookupLocal_setLocal_self_s (s : SASTState) (k : String) (v : Value) :
    (s.setLocal k v).lookupLocal k = some v := by
  simp [SASTState.setLocal, SASTState.lookupLocal]

private theorem lookupLocal_setLocal_ne_s (s : SASTState) {a b : String} (v : Value) (h : a ≠ b) :
    (s.setLocal a v).lookupLocal b = s.lookupLocal b := by
  have hNe : (a == b) = false := beq_false_of_ne h
  simp [SASTState.setLocal, SASTState.lookupLocal, hNe]

private theorem find?_filter_key_s {α : Type} (p : String → Bool) (x : String) :
    ∀ (xs : List (String × α)),
      (xs.filter (fun kv => p kv.1)).find? (fun kv => kv.1 == x) =
        if p x then xs.find? (fun kv => kv.1 == x) else none
  | [] => by split <;> rfl
  | (k, v) :: rest => by
      simp only [List.filter_cons]
      by_cases hkx : k = x
      · subst hkx
        cases hpk : p k <;> simp [hpk, find?_filter_key_s p k rest]
      · have hNe : (k == x) = false := beq_false_of_ne hkx
        cases p k <;> simp [hNe, find?_filter_key_s p x rest]

private theorem SASTState.lookupLocal_restoreScope (after before : SASTState) (x : String) :
    (after.restoreScope before).lookupLocal x =
      if (before.lookupLocal x).isSome then after.lookupLocal x else none := by
  unfold SASTState.restoreScope SASTState.lookupLocal
  have h := find?_filter_key_s (fun k => (before.lookupLocal k).isSome) x after.locals
  change Option.map Prod.snd ((after.locals.filter (fun kv => (before.lookupLocal kv.1).isSome)).find? (fun kv => kv.1 == x)) =
    if (before.lookupLocal x).isSome then Option.map Prod.snd (after.locals.find? (fun kv => kv.1 == x)) else none
  rw [h]
  cases (before.lookupLocal x).isSome <;> rfl

private theorem evalBindingsPS_append (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (s : State) (bs1 bs2 : List ANFBinding) :
    evalBindingsPS props uc cp ms s (bs1 ++ bs2) =
      (do let s1 ← evalBindingsPS props uc cp ms s bs1
          evalBindingsPS props uc cp ms s1 bs2) := by
  induction bs1 generalizing s with
  | nil => simp [evalBindingsPS, Bind.bind, Except.bind]
  | cons b rest ih =>
      rcases b with ⟨nm, v, loc⟩
      simp only [List.cons_append, evalBindingsPS, Bind.bind, Except.bind]
      cases evalValuePS props uc cp ms s v with
      | error e => rfl
      | ok p => exact ih (p.2.addBinding nm p.1)

private theorem evalBindingsPS_ifVal_true_err (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (anf : State) (nm cRef : String)
    (thn els : List ANFBinding) (res : List String) (err : EvalError)
    (hC : lookupRef anf cRef = .ok (.vBool true))
    (hErr : evalBindingsPS props uc cp ms anf thn = .error err) :
    evalBindingsPS props uc cp ms anf [⟨nm, .ifVal cRef thn els res, none⟩] = .error err := by
  rw [evalBindingsPS]; unfold evalValuePS
  simp [hC, hErr, Bind.bind, Except.bind]

private theorem evalBindingsPS_ifVal_false_err (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (anf : State) (nm cRef : String)
    (thn els : List ANFBinding) (res : List String) (err : EvalError)
    (hC : lookupRef anf cRef = .ok (.vBool false))
    (hErr : evalBindingsPS props uc cp ms anf els = .error err) :
    evalBindingsPS props uc cp ms anf [⟨nm, .ifVal cRef thn els res, none⟩] = .error err := by
  rw [evalBindingsPS]; unfold evalValuePS
  simp [hC, hErr, Bind.bind, Except.bind]

private theorem evalBindingsPS_ifVal_true_ok (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (anf anfT : State) (nm cRef : String)
    (thn els : List ANFBinding) (res : List String)
    (hC : lookupRef anf cRef = .ok (.vBool true))
    (hOk : evalBindingsPS props uc cp ms anf thn = .ok anfT) :
    evalBindingsPS props uc cp ms anf [⟨nm, .ifVal cRef thn els res, none⟩] =
      .ok (anfT.addBinding nm (match thn.getLast? with | some b => (anfT.lookupBinding b.name).getD (.vBool true) | none => .vBool true)) := by
  rw [evalBindingsPS]; unfold evalValuePS
  simp only [hC, hOk, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS]
  cases thn.getLast? with
  | none => rfl
  | some b => cases hLk : anfT.lookupBinding b.name <;> simp [hLk]

private theorem evalBindingsPS_ifVal_false_ok (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (anf anfE : State) (nm cRef : String)
    (thn els : List ANFBinding) (res : List String)
    (hC : lookupRef anf cRef = .ok (.vBool false))
    (hOk : evalBindingsPS props uc cp ms anf els = .ok anfE) :
    evalBindingsPS props uc cp ms anf [⟨nm, .ifVal cRef thn els res, none⟩] =
      .ok (anfE.addBinding nm (match els.getLast? with | some b => (anfE.lookupBinding b.name).getD (.vBool false) | none => .vBool false)) := by
  rw [evalBindingsPS]; unfold evalValuePS
  simp only [hC, hOk, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS]
  cases els.getLast? with
  | none => rfl
  | some b => cases hLk : anfE.lookupBinding b.name <;> simp [hLk]

private theorem evalBindingsPS_loop_err (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (anf : State) (nm iv : String) (cnt : Nat)
    (body : List ANFBinding) (start step : Int) (err : EvalError)
    (hErr : runLoopPS props uc cp ms iv body cnt anf start step = .error err) :
    evalBindingsPS props uc cp ms anf [⟨nm, .loop cnt body iv start step, none⟩] = .error err := by
  rw [evalBindingsPS]; unfold evalValuePS
  simp [hErr, Bind.bind, Except.bind]

private theorem evalBindingsPS_loop_ok (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (anf anfL : State) (nm iv : String) (cnt : Nat)
    (body : List ANFBinding) (start step : Int)
    (hOk : runLoopPS props uc cp ms iv body cnt anf start step = .ok anfL) :
    evalBindingsPS props uc cp ms anf [⟨nm, .loop cnt body iv start step, none⟩] =
      .ok (anfL.addBinding nm (.vBool true)) := by
  rw [evalBindingsPS]; unfold evalValuePS
  simp [hOk, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS]

private theorem serializeStatePropsChecked_props_eq (props : List ANFProperty)
    {s1 s2 : State} (h : s1.props = s2.props) :
    serializeStatePropsChecked props s1 = serializeStatePropsChecked props s2 := by
  have hLk : ∀ nm, s1.lookupProp nm = s2.lookupProp nm := fun nm => by
    unfold State.lookupProp; rw [h]
  unfold serializeStatePropsChecked
  suffices ∀ (ps : List ANFProperty) (acc : ByteArray),
      serializeStatePropsChecked.go s1 acc ps = serializeStatePropsChecked.go s2 acc ps by
    exact this _ _
  intro ps
  induction ps with
  | nil => intro acc; rfl
  | cons p ps ih =>
      intro acc
      unfold serializeStatePropsChecked.go
      rw [hLk p.name]
      dsimp only
      simp only [Bind.bind, Except.bind]
      cases serializeStateFieldChecked p _ with
      | error e => rfl
      | ok enc => exact ih (acc ++ enc)

private theorem foldl_setProp_sync (decoded : List (String × Value))
    (ast : SASTState) (anf : State) (hProps : anf.props = ast.props) :
    let ast' := decoded.foldl (fun st (nm, val) => st.setProp nm val) ast
    let anf' := decoded.foldl (fun st (nm, val) => st.setProp nm val) anf
    anf'.params = anf.params ∧
    anf'.outputs = anf.outputs ∧
    anf'.bindings = anf.bindings ∧
    ast'.params = ast.params ∧
    ast'.outputs = ast.outputs ∧
    ast'.locals = ast.locals ∧
    anf'.props = ast'.props := by
  induction decoded generalizing ast anf with
  | nil => exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, hProps⟩
  | cons kv rest ih =>
      rcases kv with ⟨nm, val⟩
      simp only [List.foldl_cons]
      have hProps' : (anf.setProp nm val).props = (ast.setProp nm val).props := by
        simp [State.setProp, SASTState.setProp, hProps]
      have hRec := ih (ast.setProp nm val) (anf.setProp nm val) hProps'
      simpa [State.setProp, SASTState.setProp] using hRec

private def mkArrayBindingsFromS (off : Nat) : List Value → List (String × Value)
  | [] => []
  | v :: vs => (tempName off, v) :: mkArrayBindingsFromS (off + 1) vs

private def mkArrayRefsFromS (off : Nat) : List Value → List String
  | [] => []
  | _ :: vs => tempName off :: mkArrayRefsFromS (off + 1) vs

private theorem mapIdx_go_arrBs_s (vs : List Value) (acc : Array (String × Value)) :
    List.mapIdx.go (fun i v => (tempName i, v)) vs acc = acc.toList ++ mkArrayBindingsFromS acc.size vs := by
  induction vs generalizing acc with
  | nil => simp [List.mapIdx.go, mkArrayBindingsFromS]
  | cons v vs ih => simp only [List.mapIdx.go, mkArrayBindingsFromS]; rw [ih]; simp [List.append_assoc]

private theorem mapIdx_go_arrRs_s (vs : List Value) (acc : Array String) :
    List.mapIdx.go (fun i (_ : Value) => tempName i) vs acc = acc.toList ++ mkArrayRefsFromS acc.size vs := by
  induction vs generalizing acc with
  | nil => simp [List.mapIdx.go, mkArrayRefsFromS]
  | cons v vs ih => simp only [List.mapIdx.go, mkArrayRefsFromS]; rw [ih]; simp [List.append_assoc]

private theorem lookupRef_mkArrayFrom_s :
    ∀ (off : Nat) (vs : List Value) (pre : List (String × Value)),
      (∀ k, off ≤ k → pre.find? (fun kv => kv.1 == tempName k) = none) →
      (mkArrayRefsFromS off vs).mapM (lookupRef { bindings := pre ++ mkArrayBindingsFromS off vs }) = .ok vs
  | _, [], _, _ => rfl
  | off, v :: vs, pre, hPre => by
      have hFind0 : (pre ++ (tempName off, v) :: mkArrayBindingsFromS (off + 1) vs).find?
          (fun kv => kv.1 == tempName off) = some (tempName off, v) := by
        rw [List.find?_append, hPre off (Nat.le_refl off)]
        simp
      have hL0 : lookupRef { bindings := pre ++ mkArrayBindingsFromS off (v :: vs) } (tempName off) = .ok v := by
        apply lookupRef_of_lookupBinding_s
        unfold State.lookupBinding
        simpa [mkArrayBindingsFromS] using congrArg (Option.map Prod.snd) hFind0
      have hPre1 : ∀ k, off + 1 ≤ k →
          (pre ++ [(tempName off, v)]).find? (fun kv => kv.1 == tempName k) = none := by
        intro k hk
        rw [List.find?_append, hPre k (by omega)]
        have hNe : (tempName off == tempName k) = false :=
          beq_false_of_ne (fun h => by have := tempName_inj h; omega)
        simp [hNe]
      have hTail := lookupRef_mkArrayFrom_s (off + 1) vs (pre ++ [(tempName off, v)]) hPre1
      have hEqBs : pre ++ mkArrayBindingsFromS off (v :: vs) =
          (pre ++ [(tempName off, v)]) ++ mkArrayBindingsFromS (off + 1) vs := by
        simp [mkArrayBindingsFromS, List.append_assoc]
      rw [hEqBs] at hL0 ⊢
      simp only [mkArrayRefsFromS, List.mapM_cons, hL0, Bind.bind, Except.bind]
      rw [hTail]; rfl

private theorem astArrayVal_eq_evalValuePS (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (s : State) (refs : List String) (vs : List Value)
    (hM : refs.mapM (lookupRef s) = .ok vs) :
    evalValuePS props uc cp ms s (.arrayLiteral refs) = .ok (astArrayVal vs, s) := by
  have hMap0 : (vs.mapIdx (fun i _ => tempName i)).mapM
      (lookupRef { bindings := vs.mapIdx (fun i v => (tempName i, v)) }) = .ok vs := by
    unfold List.mapIdx
    rw [mapIdx_go_arrBs_s, mapIdx_go_arrRs_s]
    simpa using lookupRef_mkArrayFrom_s 0 vs [] (fun _ _ => rfl)
  unfold evalValuePS evalValueP astArrayVal evalValue
  simp only [hM, hMap0, Bind.bind, Except.bind]
  split <;> rfl

/-! ## 2. Merge-Tail Evaluation under `evalBindingsPS` -/

private def mergeSnapsFromS (off : Nat) : List String → List ANFBinding
  | [] => []
  | r :: rs => ⟨mergeTempName off, .loadConst (.refAlias r), none⟩ :: mergeSnapsFromS (off + 1) rs

private def mergeRebindsFromS (off : Nat) : List String → List ANFBinding
  | [] => []
  | r :: rs => ⟨r, .loadConst (.refAlias (mergeTempName off)), none⟩ :: mergeRebindsFromS (off + 1) rs

private theorem mapIdx_go_snaps_s (rs : List String) (acc : Array ANFBinding) :
    List.mapIdx.go (fun idx r => ⟨mergeTempName idx, .loadConst (.refAlias r), none⟩) rs acc =
      acc.toList ++ mergeSnapsFromS acc.size rs := by
  induction rs generalizing acc with
  | nil => simp [List.mapIdx.go, mergeSnapsFromS]
  | cons r rs ih => simp only [List.mapIdx.go, mergeSnapsFromS]; rw [ih]; simp [List.append_assoc]

private theorem mapIdx_go_rebinds_s (rs : List String) (acc : Array ANFBinding) :
    List.mapIdx.go (fun idx r => ⟨r, .loadConst (.refAlias (mergeTempName idx)), none⟩) rs acc =
      acc.toList ++ mergeRebindsFromS acc.size rs := by
  induction rs generalizing acc with
  | nil => simp [List.mapIdx.go, mergeRebindsFromS]
  | cons r rs ih => simp only [List.mapIdx.go, mergeRebindsFromS]; rw [ih]; simp [List.append_assoc]

private theorem emitMergeTail_eq_s (rs : List String) :
    emitMergeTail rs = mergeSnapsFromS 0 rs ++ mergeRebindsFromS 0 rs := by
  unfold emitMergeTail List.mapIdx
  rw [mapIdx_go_snaps_s, mapIdx_go_rebinds_s]
  simp

private theorem evalBindingsPS_mergeSnaps (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) :
    ∀ (off : Nat) (rs : List String) (s : State),
      (∀ r ∈ rs, isSafeUserName r = true) →
      (∀ r ∈ rs, (s.lookupBinding r).isSome = true) →
      ∃ s',
        evalBindingsPS props uc cp ms s (mergeSnapsFromS off rs) = .ok s' ∧
        s'.params = s.params ∧
        s'.props = s.props ∧
        s'.outputs = s.outputs ∧
        (∀ x, isSafeUserName x = true → s'.lookupBinding x = s.lookupBinding x) ∧
        (∀ k, s'.lookupBinding (tempName k) = s.lookupBinding (tempName k)) ∧
        (∀ j, j < off → s'.lookupBinding (mergeTempName j) = s.lookupBinding (mergeTempName j)) ∧
        (∀ (i : Nat) (r : String), rs[i]? = some r →
          s'.lookupBinding (mergeTempName (off + i)) = s.lookupBinding r)
  | _, [], s, _, _ =>
      ⟨s, by rw [mergeSnapsFromS, evalBindingsPS], rfl, rfl, rfl,
       fun _ _ => rfl, fun _ => rfl, fun _ _ => rfl, fun _ _ h => by simp at h⟩
  | off, r :: rs, s, hSafe, hBound => by
      have hRSafe : isSafeUserName r = true := hSafe r (by simp)
      obtain ⟨vr, hVr⟩ := Option.isSome_iff_exists.mp (hBound r (by simp))
      have hLookR : lookupRef s r = .ok vr := lookupRef_of_lookupBinding_s hVr
      let s1 := s.addBinding (mergeTempName off) vr
      have hEv1 : evalValuePS props uc cp ms s (.loadConst (.refAlias r)) = .ok (vr, s) := by
        unfold evalValuePS; simp [hLookR, Bind.bind, Except.bind, Pure.pure, Except.pure]
      have hSafe1 : ∀ x, isSafeUserName x = true → s1.lookupBinding x = s.lookupBinding x :=
        fun x hx => lookupBinding_addBinding_ne_s s vr (mergeTempName_ne_of_safe hx)
      have hBound1 : ∀ x ∈ rs, (s1.lookupBinding x).isSome = true := by
        intro x hx
        rw [hSafe1 x (hSafe x (by simp [hx]))]
        exact hBound x (by simp [hx])
      obtain ⟨s', hEvR, hP, hPr, hOut, hSfR, hTmpR, hMltR, hMiR⟩ :=
        evalBindingsPS_mergeSnaps props uc cp ms (off + 1) rs s1
          (fun x hx => hSafe x (by simp [hx])) hBound1
      refine ⟨s', ?_, hP, hPr, hOut, ?_, ?_, ?_, ?_⟩
      · unfold mergeSnapsFromS
        rw [evalBindingsPS, hEv1]
        simpa [Bind.bind, Except.bind, s1] using hEvR
      · intro x hx
        exact (hSfR x hx).trans (hSafe1 x hx)
      · intro k
        exact (hTmpR k).trans (lookupBinding_addBinding_ne_s s vr (Ne.symm (tempName_ne_mergeTempName k off)))
      · intro j hj
        exact (hMltR j (by omega)).trans (lookupBinding_addBinding_ne_s s vr (mergeTempName_ne_of_lt_s hj))
      · intro i x hi
        cases i with
        | zero =>
            simp only [List.getElem?_cons_zero, Option.some.injEq] at hi; subst hi
            have hAt := hMltR off (by omega)
            simp only [Nat.add_zero]
            rw [hAt, lookupBinding_addBinding_self_s, hVr]
        | succ i' =>
            simp only [List.getElem?_cons_succ] at hi
            have hAt := hMiR i' x hi
            have hIdx : off + (i' + 1) = off + 1 + i' := by omega
            rw [hIdx, hAt, hSafe1 x (hSafe x (by simp [List.mem_of_getElem? hi]))]

private theorem evalBindingsPS_mergeRebinds (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) :
    ∀ (off : Nat) (rs : List String) (s s0 : State),
      (∀ r ∈ rs, isSafeUserName r = true) →
      (∀ x, isSafeUserName x = true → s.lookupBinding x = s0.lookupBinding x) →
      (∀ (i : Nat) (r : String), rs[i]? = some r →
        s.lookupBinding (mergeTempName (off + i)) = s0.lookupBinding r ∧ (s0.lookupBinding r).isSome = true) →
      ∃ s',
        evalBindingsPS props uc cp ms s (mergeRebindsFromS off rs) = .ok s' ∧
        s'.params = s.params ∧
        s'.props = s.props ∧
        s'.outputs = s.outputs ∧
        (∀ x, isSafeUserName x = true → s'.lookupBinding x = s0.lookupBinding x) ∧
        (∀ k, s'.lookupBinding (tempName k) = s.lookupBinding (tempName k))
  | _, [], s, _, _, hSf, _ =>
      ⟨s, by rw [mergeRebindsFromS, evalBindingsPS], rfl, rfl, rfl, hSf, fun _ => rfl⟩
  | off, r :: rs, s, s0, hSafe, hSf, hSnap => by
      have hRSafe : isSafeUserName r = true := hSafe r (by simp)
      have hSnap0 := hSnap 0 r (by simp)
      simp only [Nat.add_zero] at hSnap0
      obtain ⟨vr, hVr0⟩ := Option.isSome_iff_exists.mp hSnap0.2
      have hM0 : s.lookupBinding (mergeTempName off) = some vr := hSnap0.1.trans hVr0
      have hLookM : lookupRef s (mergeTempName off) = .ok vr := lookupRef_of_lookupBinding_s hM0
      let s1 := s.addBinding r vr
      have hEv1 : evalValuePS props uc cp ms s (.loadConst (.refAlias (mergeTempName off))) = .ok (vr, s) := by
        unfold evalValuePS; simp [hLookM, Bind.bind, Except.bind, Pure.pure, Except.pure]
      have hSf1 : ∀ x, isSafeUserName x = true → s1.lookupBinding x = s0.lookupBinding x := by
        intro x hx
        by_cases hEq : r = x
        · subst hEq; rw [lookupBinding_addBinding_self_s, hVr0]
        · exact (lookupBinding_addBinding_ne_s s vr hEq).trans (hSf x hx)
      have hSnap1 : ∀ (i : Nat) (x : String), rs[i]? = some x →
          s1.lookupBinding (mergeTempName (off + 1 + i)) = s0.lookupBinding x ∧ (s0.lookupBinding x).isSome = true := by
        intro i x hi
        have hIdx : off + 1 + i = off + (i + 1) := by omega
        have h0 := hSnap (i + 1) x (by simpa using hi)
        rw [hIdx]
        exact ⟨(lookupBinding_addBinding_ne_s s vr (Ne.symm (mergeTempName_ne_of_safe hRSafe))).trans h0.1, h0.2⟩
      obtain ⟨s', hEvR, hP, hPr, hOut, hSfR, hTmpR⟩ :=
        evalBindingsPS_mergeRebinds props uc cp ms (off + 1) rs s1 s0
          (fun x hx => hSafe x (by simp [hx])) hSf1 hSnap1
      refine ⟨s', ?_, hP, hPr, hOut, hSfR, ?_⟩
      · unfold mergeRebindsFromS
        rw [evalBindingsPS, hEv1]
        simpa [Bind.bind, Except.bind, s1] using hEvR
      · intro k
        exact (hTmpR k).trans (lookupBinding_addBinding_ne_s s vr (Ne.symm (tempName_ne_of_safe hRSafe)))

theorem evalBindingsPS_emitMergeTail (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (rs : List String) (s : State)
    (hSafe : ∀ r ∈ rs, isSafeUserName r = true)
    (hBound : ∀ r ∈ rs, (s.lookupBinding r).isSome = true) :
    ∃ s',
      evalBindingsPS props uc cp ms s (emitMergeTail rs) = .ok s' ∧
      s'.params = s.params ∧
      s'.props = s.props ∧
      s'.outputs = s.outputs ∧
      (∀ x, isSafeUserName x = true → s'.lookupBinding x = s.lookupBinding x) ∧
      (∀ k, s'.lookupBinding (tempName k) = s.lookupBinding (tempName k)) := by
  rw [emitMergeTail_eq_s, evalBindingsPS_append]
  obtain ⟨s1, hEv1, hP1, hPr1, hOut1, hSf1, hTmp1, _, hSnap1⟩ :=
    evalBindingsPS_mergeSnaps props uc cp ms 0 rs s hSafe hBound
  obtain ⟨s2, hEv2, hP2, hPr2, hOut2, hSf2, hTmp2⟩ :=
    evalBindingsPS_mergeRebinds props uc cp ms 0 rs s1 s hSafe hSf1 (fun i r hi =>
      ⟨hSnap1 i r hi, hBound r (List.mem_of_getElem? hi)⟩)
  exact ⟨s2, by rw [hEv1]; exact hEv2, hP2.trans hP1, hPr2.trans hPr1, hOut2.trans hOut1, hSf2,
    fun k => (hTmp2 k).trans (hTmp1 k)⟩

/-! ## 3. Structural Properties of Stateful Lowering -/

mutual
theorem lowerSExpr_append (ctx : LowerCtx) (pre : List ANFBinding) :
    ∀ (e : SExpr),
      let r1 := lowerSExpr { ctx with bindings := pre ++ ctx.bindings } e
      let r2 := lowerSExpr ctx e
      r1.1 = r2.1 ∧
      r1.2.nextTemp = r2.2.nextTemp ∧
      r1.2.params = r2.2.params ∧
      r1.2.locals = r2.2.locals ∧
      r1.2.bindings = pre ++ r2.2.bindings
  | .intLit _ | .boolLit _ | .bytesLit _ | .prop _ | .getStateScript => by
      simp [lowerSExpr, LowerCtx.emitFresh, List.append_assoc]
  | .var nm => by
      unfold lowerSExpr
      cases ctx.locals.contains nm <;> simp [LowerCtx.emitFresh, List.append_assoc]
  | .binOp op l r rt => by
      unfold lowerSExpr
      have h1 := lowerSExpr_append ctx pre l
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      have hEq1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } l).2 =
          { (lowerSExpr ctx l).2 with bindings := pre ++ (lowerSExpr ctx l).2.bindings } := by
        cases hC1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } l).2
        cases hC2 : (lowerSExpr ctx l).2
        simp_all
      rw [hEq1]
      have h2 := lowerSExpr_append (lowerSExpr ctx l).2 pre r
      dsimp only at h2 ⊢
      obtain ⟨hR2, hT2, hP2, hL2, hB2⟩ := h2
      simp [LowerCtx.emitFresh, hR1, hR2, hT2, hP2, hL2, hB2, List.append_assoc]
  | .unaryOp op o rt => by
      unfold lowerSExpr
      have h1 := lowerSExpr_append ctx pre o
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp [LowerCtx.emitFresh, hR1, hT1, hP1, hL1, hB1, List.append_assoc]
  | .call func args => by
      unfold lowerSExpr
      have h1 := lowerSExprs_append ctx pre args
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp [LowerCtx.emitFresh, hR1, hT1, hP1, hL1, hB1, List.append_assoc]
  | .ternary c t e => by
      unfold lowerSExpr
      have h1 := lowerSExpr_append ctx pre c
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp only [hR1, hT1, hP1, hL1, LowerCtx.emitFresh, hB1, List.append_assoc, and_self]
  | .arrayLit elems => by
      unfold lowerSExpr
      have h1 := lowerSExprs_append ctx pre elems
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp [LowerCtx.emitFresh, hR1, hT1, hP1, hL1, hB1, List.append_assoc]
  | .checkPreimage p flag => by
      unfold lowerSExpr
      have h1 := lowerSExpr_append ctx pre p
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      simp [LowerCtx.emitFresh, hR1, hT1, hP1, hL1, hB1, List.append_assoc]

theorem lowerSExprs_append (ctx : LowerCtx) (pre : List ANFBinding) :
    ∀ (es : List SExpr),
      let r1 := lowerSExprs { ctx with bindings := pre ++ ctx.bindings } es
      let r2 := lowerSExprs ctx es
      r1.1 = r2.1 ∧
      r1.2.nextTemp = r2.2.nextTemp ∧
      r1.2.params = r2.2.params ∧
      r1.2.locals = r2.2.locals ∧
      r1.2.bindings = pre ++ r2.2.bindings
  | [] => ⟨rfl, rfl, rfl, rfl, rfl⟩
  | e :: es => by
      unfold lowerSExprs
      have h1 := lowerSExpr_append ctx pre e
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      have hEq1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } e).2 =
          { (lowerSExpr ctx e).2 with bindings := pre ++ (lowerSExpr ctx e).2.bindings } := by
        cases hC1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } e).2
        cases hC2 : (lowerSExpr ctx e).2
        simp_all
      rw [hEq1]
      have h2 := lowerSExprs_append (lowerSExpr ctx e).2 pre es
      dsimp only at h2 ⊢
      obtain ⟨hR2, hT2, hP2, hL2, hB2⟩ := h2
      exact ⟨by rw [hR1, hR2], hT2, hP2, hL2, hB2⟩
end

mutual
theorem lowerSStmt_append (ctx : LowerCtx) (pre : List ANFBinding) :
    ∀ (st : SStmt),
      let r1 := lowerSStmt { ctx with bindings := pre ++ ctx.bindings } st
      let r2 := lowerSStmt ctx st
      r1.nextTemp = r2.nextTemp ∧
      r1.params = r2.params ∧
      r1.locals = r2.locals ∧
      r1.bindings = pre ++ r2.bindings
  | .varDecl nm init => by
      unfold lowerSStmt
      have h := lowerSExpr_append ctx pre init
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp [LowerCtx.emitNamed, hR, hT, hP, hL, hB, List.append_assoc]
  | .assign nm val => by
      unfold lowerSStmt
      have h := lowerSExpr_append ctx pre val
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp [LowerCtx.emitNamed, hR, hT, hP, hL, hB, List.append_assoc]
  | .updateProp nm val => by
      unfold lowerSStmt
      have h := lowerSExpr_append ctx pre val
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp [LowerCtx.emitFresh, hR, hT, hP, hL, hB, List.append_assoc]
  | .assert cond => by
      unfold lowerSStmt
      have h := lowerSExpr_append ctx pre cond
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp [LowerCtx.emitFresh, hR, hT, hP, hL, hB, List.append_assoc]
  | .ifStmt cond thn els => by
      unfold lowerSStmt
      have h := lowerSExpr_append ctx pre cond
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp only [hR, hT, hP, hL, LowerCtx.emitFresh, hB, List.append_assoc, and_self]
  | .forLoop iv start count step body => by
      simp [lowerSStmt, LowerCtx.emitFresh, List.append_assoc]
  | .deserializeState preE => by
      unfold lowerSStmt
      have h := lowerSExpr_append ctx pre preE
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      simp [LowerCtx.emitFresh, hR, hT, hP, hL, hB, List.append_assoc]
  | .addOutput sats svs bindName => by
      unfold lowerSStmt
      have h1 := lowerSExpr_append ctx pre sats
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      have hEq1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } sats).2 =
          { (lowerSExpr ctx sats).2 with bindings := pre ++ (lowerSExpr ctx sats).2.bindings } := by
        cases hC1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } sats).2
        cases hC2 : (lowerSExpr ctx sats).2
        simp_all
      rw [hEq1]
      have h2 := lowerSExprs_append (lowerSExpr ctx sats).2 pre svs
      dsimp only at h2 ⊢
      obtain ⟨hR2, hT2, hP2, hL2, hB2⟩ := h2
      cases bindName with
      | none => simp [LowerCtx.emitFresh, hR1, hR2, hT2, hP2, hL2, hB2, List.append_assoc]
      | some nm => simp [LowerCtx.emitNamed, hR1, hR2, hT2, hP2, hL2, hB2, List.append_assoc]
  | .addRawOutput sats sb bindName => by
      unfold lowerSStmt
      have h1 := lowerSExpr_append ctx pre sats
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      have hEq1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } sats).2 =
          { (lowerSExpr ctx sats).2 with bindings := pre ++ (lowerSExpr ctx sats).2.bindings } := by
        cases hC1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } sats).2
        cases hC2 : (lowerSExpr ctx sats).2
        simp_all
      rw [hEq1]
      have h2 := lowerSExpr_append (lowerSExpr ctx sats).2 pre sb
      dsimp only at h2 ⊢
      obtain ⟨hR2, hT2, hP2, hL2, hB2⟩ := h2
      cases bindName with
      | none => simp [LowerCtx.emitFresh, hR1, hR2, hT2, hP2, hL2, hB2, List.append_assoc]
      | some nm => simp [LowerCtx.emitNamed, hR1, hR2, hT2, hP2, hL2, hB2, List.append_assoc]
  | .addDataOutput sats sb bindName => by
      unfold lowerSStmt
      have h1 := lowerSExpr_append ctx pre sats
      dsimp only at h1 ⊢
      obtain ⟨hR1, hT1, hP1, hL1, hB1⟩ := h1
      have hEq1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } sats).2 =
          { (lowerSExpr ctx sats).2 with bindings := pre ++ (lowerSExpr ctx sats).2.bindings } := by
        cases hC1 : (lowerSExpr { ctx with bindings := pre ++ ctx.bindings } sats).2
        cases hC2 : (lowerSExpr ctx sats).2
        simp_all
      rw [hEq1]
      have h2 := lowerSExpr_append (lowerSExpr ctx sats).2 pre sb
      dsimp only at h2 ⊢
      obtain ⟨hR2, hT2, hP2, hL2, hB2⟩ := h2
      cases bindName with
      | none => simp [LowerCtx.emitFresh, hR1, hR2, hT2, hP2, hL2, hB2, List.append_assoc]
      | some nm => simp [LowerCtx.emitNamed, hR1, hR2, hT2, hP2, hL2, hB2, List.append_assoc]
  | .exprStmt e => by
      unfold lowerSStmt
      have h := lowerSExpr_append ctx pre e
      exact ⟨h.2.1, h.2.2.1, h.2.2.2.1, h.2.2.2.2⟩
  | .returnStmt e => by
      unfold lowerSStmt
      have h := lowerSExpr_append ctx pre e
      dsimp only at h ⊢
      obtain ⟨hR, hT, hP, hL, hB⟩ := h
      by_cases hGt : (lowerSExpr ctx e).2.nextTemp > ctx.nextTemp
      · simp [hT, hGt, hP, hL, hB]
      · simp [LowerCtx.emitFresh, hR, hT, hGt, hP, hL, hB, List.append_assoc]

theorem lowerSStmts_append (ctx : LowerCtx) (pre : List ANFBinding) :
    ∀ (ss : List SStmt),
      let r1 := lowerSStmts { ctx with bindings := pre ++ ctx.bindings } ss
      let r2 := lowerSStmts ctx ss
      r1.nextTemp = r2.nextTemp ∧
      r1.params = r2.params ∧
      r1.locals = r2.locals ∧
      r1.bindings = pre ++ r2.bindings
  | [] => ⟨rfl, rfl, rfl, rfl⟩
  | st :: rest => by
      unfold lowerSStmts
      have h1 := lowerSStmt_append ctx pre st
      dsimp only at h1 ⊢
      obtain ⟨hT1, hP1, hL1, hB1⟩ := h1
      have hEq1 : lowerSStmt { ctx with bindings := pre ++ ctx.bindings } st =
          { lowerSStmt ctx st with bindings := pre ++ (lowerSStmt ctx st).bindings } := by
        cases hC1 : lowerSStmt { ctx with bindings := pre ++ ctx.bindings } st
        cases hC2 : lowerSStmt ctx st
        simp_all
      rw [hEq1]
      exact lowerSStmts_append (lowerSStmt ctx st) pre rest
end

private theorem lowerSExpr_from_nil (ctx : LowerCtx) (e : SExpr) :
    let r := lowerSExpr { ctx with bindings := [] } e
    (lowerSExpr ctx e).1 = r.1 ∧
    (lowerSExpr ctx e).2.nextTemp = r.2.nextTemp ∧
    (lowerSExpr ctx e).2.params = r.2.params ∧
    (lowerSExpr ctx e).2.locals = r.2.locals ∧
    (lowerSExpr ctx e).2.bindings = ctx.bindings ++ r.2.bindings := by
  have h := lowerSExpr_append { ctx with bindings := [] } ctx.bindings e
  have hEq : { ({ ctx with bindings := [] } : LowerCtx) with bindings := ctx.bindings ++ [] } = ctx := by
    cases ctx; simp
  rw [hEq] at h
  exact h

private theorem lowerSExprs_from_nil (ctx : LowerCtx) (es : List SExpr) :
    let r := lowerSExprs { ctx with bindings := [] } es
    (lowerSExprs ctx es).1 = r.1 ∧
    (lowerSExprs ctx es).2.nextTemp = r.2.nextTemp ∧
    (lowerSExprs ctx es).2.params = r.2.params ∧
    (lowerSExprs ctx es).2.locals = r.2.locals ∧
    (lowerSExprs ctx es).2.bindings = ctx.bindings ++ r.2.bindings := by
  have h := lowerSExprs_append { ctx with bindings := [] } ctx.bindings es
  have hEq : { ({ ctx with bindings := [] } : LowerCtx) with bindings := ctx.bindings ++ [] } = ctx := by
    cases ctx; simp
  rw [hEq] at h
  exact h

private theorem lowerSStmt_from_nil (ctx : LowerCtx) (st : SStmt) :
    let r := lowerSStmt { ctx with bindings := [] } st
    (lowerSStmt ctx st).nextTemp = r.nextTemp ∧
    (lowerSStmt ctx st).params = r.params ∧
    (lowerSStmt ctx st).locals = r.locals ∧
    (lowerSStmt ctx st).bindings = ctx.bindings ++ r.bindings := by
  have h := lowerSStmt_append { ctx with bindings := [] } ctx.bindings st
  have hEq : { ({ ctx with bindings := [] } : LowerCtx) with bindings := ctx.bindings ++ [] } = ctx := by
    cases ctx; simp
  rw [hEq] at h
  exact h

private theorem lowerSStmts_from_nil (ctx : LowerCtx) (ss : List SStmt) :
    let r := lowerSStmts { ctx with bindings := [] } ss
    (lowerSStmts ctx ss).nextTemp = r.nextTemp ∧
    (lowerSStmts ctx ss).params = r.params ∧
    (lowerSStmts ctx ss).locals = r.locals ∧
    (lowerSStmts ctx ss).bindings = ctx.bindings ++ r.bindings := by
  have h := lowerSStmts_append { ctx with bindings := [] } ctx.bindings ss
  have hEq : { ({ ctx with bindings := [] } : LowerCtx) with bindings := ctx.bindings ++ [] } = ctx := by
    cases ctx; simp
  rw [hEq] at h
  exact h

mutual
theorem lowerSExpr_shape (ctx : LowerCtx) :
    ∀ (e : SExpr),
      let res := lowerSExpr ctx e
      ctx.nextTemp ≤ res.2.nextTemp ∧
      res.2.params = ctx.params ∧
      res.2.locals = ctx.locals ∧
      ((∃ x ∈ ctx.locals, res.1 = x ∧ res.2.nextTemp = ctx.nextTemp ∧ res.2.bindings = ctx.bindings) ∨
       (∃ k, ctx.nextTemp ≤ k ∧ k < res.2.nextTemp ∧ res.1 = tempName k ∧
         ∃ lb, res.2.bindings.getLast? = some lb ∧ lb.name = tempName k))
  | .intLit _ | .boolLit _ | .bytesLit _ | .prop _ | .getStateScript => by
      refine ⟨by simp [lowerSExpr, LowerCtx.emitFresh], rfl, rfl,
        Or.inr ⟨ctx.nextTemp, Nat.le_refl _, by simp [lowerSExpr, LowerCtx.emitFresh], rfl, ?_⟩⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .var nm => by
      unfold lowerSExpr
      cases hC : ctx.locals.contains nm with
      | true =>
          exact ⟨Nat.le_refl _, rfl, rfl, Or.inl ⟨nm, List.contains_iff_mem.mp hC, rfl, rfl, rfl⟩⟩
      | false =>
          refine ⟨by simp [LowerCtx.emitFresh], rfl, rfl,
            Or.inr ⟨ctx.nextTemp, Nat.le_refl _, by simp [LowerCtx.emitFresh], rfl, ?_⟩⟩
          exact ⟨_, List.getLast?_concat, rfl⟩
  | .binOp op l r rt => by
      have h1 := lowerSExpr_shape ctx l
      have h2 := lowerSExpr_shape (lowerSExpr ctx l).2 r
      dsimp only at h1 h2 ⊢
      refine ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h2.2.1, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h2.2.2.1, h1.2.2.1],
        Or.inr ⟨(lowerSExpr (lowerSExpr ctx l).2 r).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl, ?_⟩⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .unaryOp op o rt => by
      have h1 := lowerSExpr_shape ctx o
      dsimp only at h1 ⊢
      refine ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2.1],
        Or.inr ⟨(lowerSExpr ctx o).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl, ?_⟩⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .call func args => by
      have h1 := lowerSExprs_shape ctx args
      dsimp only at h1 ⊢
      refine ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2],
        Or.inr ⟨(lowerSExprs ctx args).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl, ?_⟩⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .ternary c t e => by
      have h1 := lowerSExpr_shape ctx c
      dsimp only at h1 ⊢
      let ctx1 := (lowerSExpr ctx c).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hT := lowerSExpr_shape tInit t
      dsimp only at hT
      have hTle : ctx1.nextTemp ≤ (lowerSExpr tInit t).2.nextTemp := hT.1
      let tCtx := (lowerSExpr tInit t).2
      let tCtx' := if tCtx.nextTemp > tInit.nextTemp then tCtx else (tCtx.emitFresh (.loadConst (.refAlias (lowerSExpr tInit t).1))).2
      have hTT : ctx1.nextTemp ≤ tCtx'.nextTemp := by
        dsimp only [tCtx', LowerCtx.emitFresh]
        split
        · exact hTle
        · simp only; have : ctx1.nextTemp ≤ tCtx.nextTemp := hTle; omega
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hE := lowerSExpr_shape eInit e
      dsimp only at hE
      have hEle : tCtx'.nextTemp ≤ (lowerSExpr eInit e).2.nextTemp := hE.1
      let eCtx := (lowerSExpr eInit e).2
      let eCtx' := if eCtx.nextTemp > eInit.nextTemp then eCtx else (eCtx.emitFresh (.loadConst (.refAlias (lowerSExpr eInit e).1))).2
      have hEE : tCtx'.nextTemp ≤ eCtx'.nextTemp := by
        dsimp only [eCtx', LowerCtx.emitFresh]
        split
        · exact hEle
        · simp only; have : tCtx'.nextTemp ≤ eCtx.nextTemp := hEle; omega
      have hAll : ctx.nextTemp ≤ eCtx'.nextTemp := Nat.le_trans h1.1 (Nat.le_trans hTT hEE)
      refine ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; change ctx.nextTemp ≤ eCtx'.nextTemp + 1; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2.1],
        Or.inr ⟨eCtx'.nextTemp, hAll, by simp only [lowerSExpr, LowerCtx.emitFresh]; change eCtx'.nextTemp < eCtx'.nextTemp + 1; omega, rfl, ?_⟩⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .arrayLit elems => by
      have h1 := lowerSExprs_shape ctx elems
      dsimp only at h1 ⊢
      refine ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2],
        Or.inr ⟨(lowerSExprs ctx elems).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl, ?_⟩⟩
      exact ⟨_, List.getLast?_concat, rfl⟩
  | .checkPreimage p flag => by
      have h1 := lowerSExpr_shape ctx p
      dsimp only at h1 ⊢
      refine ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2.1],
        Or.inr ⟨(lowerSExpr ctx p).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl, ?_⟩⟩
      exact ⟨_, List.getLast?_concat, rfl⟩

theorem lowerSExprs_shape (ctx : LowerCtx) :
    ∀ (es : List SExpr),
      let res := lowerSExprs ctx es
      ctx.nextTemp ≤ res.2.nextTemp ∧
      res.2.params = ctx.params ∧
      res.2.locals = ctx.locals
  | [] => ⟨Nat.le_refl _, rfl, rfl⟩
  | e :: es => by
      have h1 := lowerSExpr_shape ctx e
      have h2 := lowerSExprs_shape (lowerSExpr ctx e).2 es
      dsimp only at h1 h2 ⊢
      exact ⟨Nat.le_trans h1.1 h2.1, h2.2.1.trans h1.2.1, h2.2.2.trans h1.2.2.1⟩
end

/-! ## 4. Stateful State-Refinement Invariant & Soundness Theorems -/

/-- State-refinement invariant between direct stateful AST evaluation (`SASTState`)
and stateful ANF evaluation (`ANF.Eval.State`). -/
structure SStateRefines (params locals : List String)
    (ast : SASTState) (anf : State) : Prop where
  paramsEq     : anf.params = ast.params
  propsEq      : anf.props = ast.props
  outputsEq    : anf.outputs = ast.outputs
  localsEq     : ∀ x, x ∈ locals → anf.lookupBinding x = ast.lookupLocal x
  noExtraLocal : ∀ x, x ∉ locals → ast.lookupLocal x = none
  localsBound  : ∀ x, x ∈ locals → (ast.lookupLocal x).isSome = true

private theorem sStateRefines_pres {params locals : List String} {ast : SASTState}
    {anf anf' : State}
    (hRef : SStateRefines params locals ast anf)
    (hSafeLoc : ∀ x ∈ locals, isSafeUserName x = true)
    (hP : anf'.params = anf.params)
    (hPr : anf'.props = anf.props)
    (hOut : anf'.outputs = anf.outputs)
    (hSf : ∀ x, isSafeUserName x = true → anf'.lookupBinding x = anf.lookupBinding x) :
    SStateRefines params locals ast anf' where
  paramsEq     := hP.trans hRef.paramsEq
  propsEq      := hPr.trans hRef.propsEq
  outputsEq    := hOut.trans hRef.outputsEq
  localsEq     := fun x hx => (hSf x (hSafeLoc x hx)).trans (hRef.localsEq x hx)
  noExtraLocal := hRef.noExtraLocal
  localsBound  := hRef.localsBound

private theorem lookupRef_of_shape_pres {ctx : LowerCtx} {e : SExpr} {anf1 anf2 : State} {v : Value}
    (hSafeLoc : ∀ x ∈ ctx.locals, isSafeUserName x = true)
    (hLk : lookupRef anf1 (lowerSExpr ctx e).1 = .ok v)
    (hP : anf2.params = anf1.params)
    (hPr : anf2.props = anf1.props)
    (hSf : ∀ x, isSafeUserName x = true → anf2.lookupBinding x = anf1.lookupBinding x)
    (hTmp : ∀ k, k < (lowerSExpr ctx e).2.nextTemp → anf2.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) :
    lookupRef anf2 (lowerSExpr ctx e).1 = .ok v := by
  have hSh := lowerSExpr_shape ctx e
  dsimp only at hSh
  rcases hSh.2.2.2 with ⟨x, hx, hEq, _, _⟩ | ⟨k, _, hKlt, hEq, _⟩
  · rw [hEq] at hLk ⊢
    unfold lookupRef State.resolveRef State.lookupParam State.lookupProp at hLk ⊢
    rw [hSf x (hSafeLoc x hx), hP, hPr]; exact hLk
  · rw [hEq] at hLk ⊢
    unfold lookupRef State.resolveRef State.lookupParam State.lookupProp at hLk ⊢
    rw [hTmp k hKlt, hP, hPr]; exact hLk

mutual
/-- **Stateful Expression Lowering Soundness:**
Lowering any well-formed `SExpr` produces ANF bindings whose evaluation under
`evalBindingsPS` agrees with direct `evalSExpr` on errors and values, while
preserving `params`, `props`, `outputs`, all user-named bindings, and all
previously allocated `tempName k` (`k < ctx.nextTemp`). -/
theorem evalSExpr_lowerSExpr_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (ms : List ANFMethod)
    (ctx : LowerCtx) (ast : SASTState) (anf : State)
    (hRef : SStateRefines ctx.params ctx.locals ast anf)
    (hSafeLoc : ∀ x ∈ ctx.locals, isSafeUserName x = true)
    (hNil : ctx.bindings = []) :
    ∀ (e : SExpr),
      checkSExprWF ctx.params ctx.locals e = true →
      let (ref, ctx') := lowerSExpr ctx e
      match evalSExpr props uc cp ast e with
      | .error err => evalBindingsPS props uc cp ms anf ctx'.bindings = .error err
      | .ok v =>
          ∃ anf',
            evalBindingsPS props uc cp ms anf ctx'.bindings = .ok anf' ∧
            lookupRef anf' ref = .ok v ∧
            anf'.params = anf.params ∧
            anf'.props = anf.props ∧
            anf'.outputs = anf.outputs ∧
            (∀ x, isSafeUserName x = true → anf'.lookupBinding x = anf.lookupBinding x) ∧
            (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) ∧
            (∀ b, ctx'.bindings.getLast? = some b → anf'.lookupBinding b.name = some v)
  | .intLit i, _ => by
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBigint i), ?_, ?_, rfl, rfl, rfl, ?_, ?_, ?_⟩
      · simp [evalBindingsPS, evalValuePS, Bind.bind, Except.bind]
      · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf _ _)
      · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
      · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
      · intro b hb; simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf _ _
  | .boolLit b, _ => by
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBool b), ?_, ?_, rfl, rfl, rfl, ?_, ?_, ?_⟩
      · simp [evalBindingsPS, evalValuePS, Bind.bind, Except.bind]
      · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf _ _)
      · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
      · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
      · intro bb hbb; simp at hbb; subst hbb; exact lookupBinding_addBinding_self_s anf _ _
  | .bytesLit bs, _ => by
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBytes bs), ?_, ?_, rfl, rfl, rfl, ?_, ?_, ?_⟩
      · simp [evalBindingsPS, evalValuePS, Bind.bind, Except.bind]
      · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf _ _)
      · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
      · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
      · intro b hb; simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf _ _
  | .var nm, hWF => by
      unfold lowerSExpr evalSExpr
      cases hC : ctx.locals.contains nm with
      | true =>
          have hMem : nm ∈ ctx.locals := List.contains_iff_mem.mp hC
          obtain ⟨v, hV⟩ := Option.isSome_iff_exists.mp (hRef.localsBound nm hMem)
          have hAnfV : anf.lookupBinding nm = some v := (hRef.localsEq nm hMem).trans hV
          simp only [↓reduceIte, hV, hNil, evalBindingsPS]
          exact ⟨anf, rfl, lookupRef_of_lookupBinding_s hAnfV, rfl, rfl, rfl,
            fun _ _ => rfl, fun _ _ => rfl, fun _ hb => by cases hb⟩
      | false =>
          have hNotMem : nm ∉ ctx.locals := not_mem_of_contains_false_s hC
          have hLocNone : ast.lookupLocal nm = none := hRef.noExtraLocal nm hNotMem
          have hParamEq : anf.lookupParam nm = ast.lookupParam nm := by
            unfold State.lookupParam SASTState.lookupParam; rw [hRef.paramsEq]
          simp only [Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh, hNil, List.nil_append, hLocNone]
          cases hP : ast.lookupParam nm with
          | none =>
              simp [evalBindingsPS, evalValuePS, hParamEq, hP, Bind.bind, Except.bind]
          | some v =>
              refine ⟨anf.addBinding (tempName ctx.nextTemp) v, ?_, ?_, rfl, rfl, rfl, ?_, ?_, ?_⟩
              · simp [evalBindingsPS, evalValuePS, hParamEq, hP, Bind.bind, Except.bind]
              · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf _ _)
              · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
              · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
              · intro b hb; simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf _ _
  | .prop nm, _ => by
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      have hPropEq : anf.lookupProp nm = ast.lookupProp nm := by
        unfold State.lookupProp SASTState.lookupProp; rw [hRef.propsEq]
      cases hPr : ast.lookupProp nm with
      | none =>
          simp [evalBindingsPS, evalValuePS, hPropEq, hPr, Bind.bind, Except.bind]
      | some v =>
          refine ⟨anf.addBinding (tempName ctx.nextTemp) v, ?_, ?_, rfl, rfl, rfl, ?_, ?_, ?_⟩
          · simp [evalBindingsPS, evalValuePS, hPropEq, hPr, Bind.bind, Except.bind]
          · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf _ _)
          · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
          · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
          · intro b hb; simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf _ _
  | .binOp op l r rt, hWF => by
      simp only [checkSExprWF, Bool.and_eq_true] at hWF
      obtain ⟨hWFL, hWFR⟩ := hWF
      unfold lowerSExpr evalSExpr
      dsimp only
      have hShL := lowerSExpr_shape ctx l
      dsimp only at hShL
      have hIH1 := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil l hWFL
      dsimp only at hIH1
      have hRNil := lowerSExpr_from_nil (lowerSExpr ctx l).2 r
      dsimp only at hRNil
      let ctx1Nil : LowerCtx := { (lowerSExpr ctx l).2 with bindings := [] }
      have hShR := lowerSExpr_shape ctx1Nil r
      dsimp only at hShR
      simp only [LowerCtx.emitFresh, hRNil.2.2.2.2, List.append_assoc]
      cases hEvL : evalSExpr props uc cp ast l with
      | error err =>
          simp only [hEvL] at hIH1
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH1]
      | ok lv =>
          simp only [hEvL] at hIH1
          obtain ⟨anf1, hEvB1, hLkL, hP1, hPr1, hOut1, hSf1, hTmp1, _⟩ := hIH1
          have hRef1 : SStateRefines ctx1Nil.params ctx1Nil.locals ast anf1 := by
            have hPEq : ctx1Nil.params = ctx.params := hShL.2.1
            have hLEq : ctx1Nil.locals = ctx.locals := hShL.2.2.1
            rw [hPEq, hLEq]
            exact sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
          have hSafe1 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
            have hLEq : ctx1Nil.locals = ctx.locals := hShL.2.2.1
            rw [hLEq]; exact hSafeLoc
          have hWFR1 : checkSExprWF ctx1Nil.params ctx1Nil.locals r = true := by
            have hPEq : ctx1Nil.params = ctx.params := hShL.2.1
            have hLEq : ctx1Nil.locals = ctx.locals := hShL.2.2.1
            rw [hPEq, hLEq]; exact hWFR
          have hIH2 := evalSExpr_lowerSExpr_eq props uc cp ms ctx1Nil ast anf1 hRef1 hSafe1 rfl r hWFR1
          dsimp only [ctx1Nil] at hIH2
          simp only [Bind.bind, Except.bind]
          cases hEvR : evalSExpr props uc cp ast r with
          | error err =>
              simp only [hEvR] at hIH2
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, hIH2]
          | ok rv =>
              simp only [hEvR] at hIH2
              obtain ⟨anf2, hEvB2, hLkR, hP2, hPr2, hOut2, hSf2, hTmp2, _⟩ := hIH2
              have hLkL2 : lookupRef anf2 (lowerSExpr ctx l).1 = .ok lv :=
                lookupRef_of_shape_pres hSafeLoc hLkL hP2 hPr2 hSf2 hTmp2
              have hLkR' : lookupRef anf2 (lowerSExpr (lowerSExpr ctx l).2 r).1 = .ok rv := by
                rw [hRNil.1]; exact hLkR
              simp only [Bind.bind, Except.bind]
              cases hBin : evalBinOp op lv rv rt with
              | error err =>
                  simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, hEvB2,
                    evalBindingsPS, evalValuePS, hLkL2, hLkR', hBin]
              | ok v =>
                  have hNTge : ctx.nextTemp ≤ (lowerSExpr (lowerSExpr ctx l).2 r).2.nextTemp := by
                    have h1 : (lowerSExpr (lowerSExpr ctx l).2 r).2.nextTemp = (lowerSExpr ctx1Nil r).2.nextTemp := hRNil.2.1
                    have h2 : ctx1Nil.nextTemp = (lowerSExpr ctx l).2.nextTemp := rfl
                    omega
                  refine ⟨anf2.addBinding (tempName (lowerSExpr (lowerSExpr ctx l).2 r).2.nextTemp) v, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
                  · rw [evalBindingsPS_append, hEvB1]
                    simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvB2]
                    simp [evalBindingsPS, evalValuePS, hLkL2, hLkR', hBin, Bind.bind, Except.bind, Pure.pure, Except.pure]
                  · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf2 _ _)
                  · exact hP2.trans hP1
                  · exact hPr2.trans hPr1
                  · exact hOut2.trans hOut1
                  · intro x hx
                    exact ((lookupBinding_addBinding_ne_s anf2 v (tempName_ne_of_safe hx)).trans
                      (hSf2 x hx)).trans (hSf1 x hx)
                  · intro k hk
                    have hkLt1 : k < (lowerSExpr ctx l).2.nextTemp := Nat.lt_of_lt_of_le hk hShL.1
                    exact ((lookupBinding_addBinding_ne_s anf2 v (tempName_ne_of_lt_s (by omega))).trans
                      (hTmp2 k hkLt1)).trans (hTmp1 k hk)
                  · intro b hb
                    rw [← List.append_assoc, List.getLast?_concat] at hb
                    simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf2 _ _
  | .unaryOp op o rt, hWF => by
      simp only [checkSExprWF] at hWF
      unfold lowerSExpr evalSExpr
      dsimp only
      have hSh := lowerSExpr_shape ctx o
      dsimp only at hSh
      have hIH := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil o hWF
      dsimp only at hIH
      simp only [LowerCtx.emitFresh]
      cases hEvO : evalSExpr props uc cp ast o with
      | error err =>
          simp only [hEvO] at hIH
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH]
      | ok ov =>
          simp only [hEvO] at hIH
          obtain ⟨anf1, hEvB1, hLkO, hP1, hPr1, hOut1, hSf1, hTmp1, _⟩ := hIH
          simp only [Bind.bind, Except.bind]
          cases hUn : evalUnaryOp op ov rt with
          | error err =>
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                evalBindingsPS, evalValuePS, hLkO, hUn]
          | ok v =>
              refine ⟨anf1.addBinding (tempName (lowerSExpr ctx o).2.nextTemp) v, ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
              · simp [Bind.bind, Except.bind, Pure.pure, Except.pure,
                  evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkO, hUn]
              · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf1 _ _)
              · intro x hx
                exact (lookupBinding_addBinding_ne_s anf1 v (tempName_ne_of_safe hx)).trans (hSf1 x hx)
              · intro k hk
                exact (lookupBinding_addBinding_ne_s anf1 v (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
              · intro b hb
                rw [List.getLast?_concat] at hb
                simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf1 _ _
  | .call func args, hWF => by
      simp only [checkSExprWF] at hWF
      unfold lowerSExpr evalSExpr
      dsimp only
      have hSh := lowerSExprs_shape ctx args
      dsimp only at hSh
      have hIH := evalSExprs_lowerSExprs_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil args hWF
      dsimp only at hIH
      simp only [LowerCtx.emitFresh]
      cases hEvA : evalSExprs props uc cp ast args with
      | error err =>
          simp only [hEvA] at hIH
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH]
      | ok vs =>
          simp only [hEvA] at hIH
          obtain ⟨anf1, hEvB1, hMapA, hP1, hPr1, hOut1, hSf1, hTmp1⟩ := hIH
          simp only [Bind.bind, Except.bind]
          cases hCall : callBuiltinStateful? cp func vs with
          | error err =>
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                evalBindingsPS, evalValuePS, hMapA, hCall]
          | ok ov =>
              cases ov with
              | none =>
                  simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                    evalBindingsPS, evalValuePS, hMapA, hCall]
              | some v =>
                  refine ⟨anf1.addBinding (tempName (lowerSExprs ctx args).2.nextTemp) v, ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
                  · simp [Bind.bind, Except.bind, Pure.pure, Except.pure,
                      evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hMapA, hCall]
                  · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf1 _ _)
                  · intro x hx
                    exact (lookupBinding_addBinding_ne_s anf1 v (tempName_ne_of_safe hx)).trans (hSf1 x hx)
                  · intro k hk
                    exact (lookupBinding_addBinding_ne_s anf1 v (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
                  · intro b hb
                    rw [List.getLast?_concat] at hb
                    simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf1 _ _
  | .ternary c t e, hWF => by
      simp only [checkSExprWF, Bool.and_eq_true] at hWF
      obtain ⟨⟨hWFC, hWFT⟩, hWFE⟩ := hWF
      unfold lowerSExpr evalSExpr
      dsimp only
      have hShC := lowerSExpr_shape ctx c
      dsimp only at hShC
      have hIHC := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil c hWFC
      dsimp only at hIHC
      let cRef := (lowerSExpr ctx c).1
      let ctx1 := (lowerSExpr ctx c).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hShT := lowerSExpr_shape tInit t
      dsimp only at hShT
      let tRef := (lowerSExpr tInit t).1
      let tCtx := (lowerSExpr tInit t).2
      have hTle : ctx1.nextTemp ≤ tCtx.nextTemp := hShT.1
      let tCtx' := if tCtx.nextTemp > tInit.nextTemp then tCtx else (tCtx.emitFresh (.loadConst (.refAlias tRef))).2
      have hTT : ctx1.nextTemp ≤ tCtx'.nextTemp := by
        dsimp only [tCtx', LowerCtx.emitFresh]; split
        · exact hTle
        · simp only; omega
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hShE := lowerSExpr_shape eInit e
      dsimp only at hShE
      let eRef := (lowerSExpr eInit e).1
      let eCtx := (lowerSExpr eInit e).2
      have hEle : tCtx'.nextTemp ≤ eCtx.nextTemp := hShE.1
      let eCtx' := if eCtx.nextTemp > eInit.nextTemp then eCtx else (eCtx.emitFresh (.loadConst (.refAlias eRef))).2
      have hEE : tCtx'.nextTemp ≤ eCtx'.nextTemp := by
        dsimp only [eCtx', LowerCtx.emitFresh]; split
        · exact hEle
        · simp only; omega
      have hCle : ctx.nextTemp ≤ ctx1.nextTemp := hShC.1
      have hAllLe : ctx.nextTemp ≤ eCtx'.nextTemp := Nat.le_trans hCle (Nat.le_trans hTT hEE)
      simp only [LowerCtx.emitFresh]
      cases hEvC : evalSExpr props uc cp ast c with
      | error err =>
          simp only [hEvC] at hIHC
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHC]
      | ok cv =>
          simp only [hEvC] at hIHC
          obtain ⟨anf1, hEvB1, hLkC, hP1, hPr1, hOut1, hSf1, hTmp1, _⟩ := hIHC
          have hRef1 : SStateRefines ctx1.params ctx1.locals ast anf1 := by
            rw [hShC.2.1, hShC.2.2.1]
            exact sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
          have hSafe1 : ∀ x ∈ ctx1.locals, isSafeUserName x = true := by
            rw [hShC.2.2.1]; exact hSafeLoc
          simp only [Bind.bind, Except.bind]
          cases cv with
          | vBigint _ | vBytes _ | vOpaque _ | vThis =>
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkC]
          | vBool b =>
              cases b with
              | true =>
                  have hWFT' : checkSExprWF tInit.params tInit.locals t = true := by
                    change checkSExprWF ctx1.params ctx1.locals t = true
                    rw [hShC.2.1, hShC.2.2.1]; exact hWFT
                  have hIHT := evalSExpr_lowerSExpr_eq props uc cp ms tInit ast anf1 hRef1 hSafe1 rfl t hWFT'
                  dsimp only at hIHT
                  cases hEvT : evalSExpr props uc cp ast t with
                  | error err =>
                      simp only [hEvT] at hIHT
                      have hTErr : evalBindingsPS props uc cp ms anf1 tCtx'.bindings = .error err := by
                        by_cases hGt : tCtx.nextTemp > tInit.nextTemp
                        · simp only [tCtx', hGt, ↓reduceIte]; exact hIHT
                        · simp only [tCtx', hGt, ↓reduceIte, LowerCtx.emitFresh, evalBindingsPS_append]
                          change (do let s1 ← evalBindingsPS props uc cp ms anf1 (lowerSExpr tInit t).2.bindings; _) = _
                          rw [hIHT]; rfl
                      have hIfErr := evalBindingsPS_ifVal_true_err props uc cp ms anf1
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] err hLkC hTErr
                      rw [evalBindingsPS_append, hEvB1]
                      simp only [Bind.bind, Except.bind]
                      exact hIfErr
                  | ok v =>
                      simp only [hEvT] at hIHT
                      obtain ⟨anfT, hEvBT, hLkT, hPT, hPrT, hOutT, hSfT, hTmpT, hLastT⟩ := hIHT
                      have hTBranch : ∃ anfT',
                          evalBindingsPS props uc cp ms anf1 tCtx'.bindings = .ok anfT' ∧
                          (match tCtx'.bindings.getLast? with
                           | some lb => (anfT'.lookupBinding lb.name).getD (.vBool true)
                           | none => .vBool true) = v ∧
                          anfT'.params = anf1.params ∧
                          anfT'.props = anf1.props ∧
                          anfT'.outputs = anf1.outputs ∧
                          (∀ x, isSafeUserName x = true → anfT'.lookupBinding x = anf1.lookupBinding x) ∧
                          (∀ k, k < ctx1.nextTemp → anfT'.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) := by
                        by_cases hGt : tCtx.nextTemp > tInit.nextTemp
                        · simp only [tCtx', hGt, ↓reduceIte]
                          rcases hShT.2.2.2 with ⟨_, _, _, hEqN, _⟩ | ⟨_, _, _, _, lb, hGL, _⟩
                          · change tCtx.nextTemp = tInit.nextTemp at hEqN; omega
                          · refine ⟨anfT, hEvBT, ?_, hPT, hPrT, hOutT, hSfT, hTmpT⟩
                            change (match (lowerSExpr tInit t).2.bindings.getLast? with | some lb => (anfT.lookupBinding lb.name).getD (.vBool true) | none => .vBool true) = v
                            rw [hGL]; dsimp only; rw [hLastT lb hGL]; rfl
                        · simp only [tCtx', hGt, ↓reduceIte, LowerCtx.emitFresh]
                          refine ⟨anfT.addBinding (tempName tCtx.nextTemp) v, ?_, ?_, hPT, hPrT, hOutT, ?_, ?_⟩
                          · rw [evalBindingsPS_append]
                            change (do let s1 ← evalBindingsPS props uc cp ms anf1 (lowerSExpr tInit t).2.bindings; _) = _
                            rw [hEvBT]
                            simp [evalBindingsPS, evalValuePS, hLkT, Bind.bind, Except.bind, Pure.pure, Except.pure, tRef]
                          · rw [List.getLast?_concat]
                            change ((anfT.addBinding (tempName tCtx.nextTemp) v).lookupBinding (tempName tCtx.nextTemp)).getD (.vBool true) = v
                            rw [lookupBinding_addBinding_self_s]; rfl
                          · intro x hx
                            exact (lookupBinding_addBinding_ne_s anfT v (tempName_ne_of_safe hx)).trans (hSfT x hx)
                          · intro k hk
                            exact (lookupBinding_addBinding_ne_s anfT v (tempName_ne_of_lt_s (by omega))).trans (hTmpT k hk)
                      obtain ⟨anfT', hEvBT', hLastV, hPT', hPrT', hOutT', hSfT', hTmpT'⟩ := hTBranch
                      have hIfOk := evalBindingsPS_ifVal_true_ok props uc cp ms anf1 anfT'
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] hLkC hEvBT'
                      rw [hLastV] at hIfOk
                      refine ⟨anfT'.addBinding (tempName eCtx'.nextTemp) v, ?_, ?_,
                        hPT'.trans hP1, hPrT'.trans hPr1, hOutT'.trans hOut1, ?_, ?_, ?_⟩
                      · simp only [evalBindingsPS_append, hEvB1, Bind.bind, Except.bind]
                        exact hIfOk
                      · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anfT' _ _)
                      · intro x hx
                        exact ((lookupBinding_addBinding_ne_s anfT' v (tempName_ne_of_safe hx)).trans
                          (hSfT' x hx)).trans (hSf1 x hx)
                      · intro k hk
                        exact ((lookupBinding_addBinding_ne_s anfT' v (tempName_ne_of_lt_s (by omega))).trans
                          (hTmpT' k (by omega))).trans (hTmp1 k hk)
                      · intro lb hlb
                        rw [List.getLast?_concat] at hlb
                        simp at hlb; subst hlb; exact lookupBinding_addBinding_self_s anfT' _ _
              | false =>
                  have hWFE' : checkSExprWF eInit.params eInit.locals e = true := by
                    change checkSExprWF ctx1.params ctx1.locals e = true
                    rw [hShC.2.1, hShC.2.2.1]; exact hWFE
                  have hIHE := evalSExpr_lowerSExpr_eq props uc cp ms eInit ast anf1 hRef1 hSafe1 rfl e hWFE'
                  dsimp only at hIHE
                  cases hEvE : evalSExpr props uc cp ast e with
                  | error err =>
                      simp only [hEvE] at hIHE
                      have hEErr : evalBindingsPS props uc cp ms anf1 eCtx'.bindings = .error err := by
                        by_cases hGt : eCtx.nextTemp > eInit.nextTemp
                        · simp only [eCtx', hGt, ↓reduceIte]; exact hIHE
                        · simp only [eCtx', hGt, ↓reduceIte, LowerCtx.emitFresh, evalBindingsPS_append]
                          change (do let s1 ← evalBindingsPS props uc cp ms anf1 (lowerSExpr eInit e).2.bindings; _) = _
                          rw [hIHE]; rfl
                      have hIfErr := evalBindingsPS_ifVal_false_err props uc cp ms anf1
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] err hLkC hEErr
                      rw [evalBindingsPS_append, hEvB1]
                      simp only [Bind.bind, Except.bind]
                      exact hIfErr
                  | ok v =>
                      simp only [hEvE] at hIHE
                      obtain ⟨anfE, hEvBE, hLkE, hPE, hPrE, hOutE, hSfE, hTmpE, hLastE⟩ := hIHE
                      have hEBranch : ∃ anfE',
                          evalBindingsPS props uc cp ms anf1 eCtx'.bindings = .ok anfE' ∧
                          (match eCtx'.bindings.getLast? with
                           | some lb => (anfE'.lookupBinding lb.name).getD (.vBool false)
                           | none => .vBool false) = v ∧
                          anfE'.params = anf1.params ∧
                          anfE'.props = anf1.props ∧
                          anfE'.outputs = anf1.outputs ∧
                          (∀ x, isSafeUserName x = true → anfE'.lookupBinding x = anf1.lookupBinding x) ∧
                          (∀ k, k < ctx1.nextTemp → anfE'.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) := by
                        by_cases hGt : eCtx.nextTemp > eInit.nextTemp
                        · simp only [eCtx', hGt, ↓reduceIte]
                          rcases hShE.2.2.2 with ⟨_, _, _, hEqN, _⟩ | ⟨_, _, _, _, lb, hGL, _⟩
                          · change eCtx.nextTemp = eInit.nextTemp at hEqN; omega
                          · refine ⟨anfE, hEvBE, ?_, hPE, hPrE, hOutE, hSfE, fun k hk => hTmpE k (Nat.lt_of_lt_of_le hk hTT)⟩
                            change (match (lowerSExpr eInit e).2.bindings.getLast? with | some lb => (anfE.lookupBinding lb.name).getD (.vBool false) | none => .vBool false) = v
                            rw [hGL]; dsimp only; rw [hLastE lb hGL]; rfl
                        · simp only [eCtx', hGt, ↓reduceIte, LowerCtx.emitFresh]
                          refine ⟨anfE.addBinding (tempName eCtx.nextTemp) v, ?_, ?_, hPE, hPrE, hOutE, ?_, ?_⟩
                          · rw [evalBindingsPS_append]
                            change (do let s1 ← evalBindingsPS props uc cp ms anf1 (lowerSExpr eInit e).2.bindings; _) = _
                            rw [hEvBE]
                            simp [evalBindingsPS, evalValuePS, hLkE, Bind.bind, Except.bind, Pure.pure, Except.pure, eRef]
                          · rw [List.getLast?_concat]
                            change ((anfE.addBinding (tempName eCtx.nextTemp) v).lookupBinding (tempName eCtx.nextTemp)).getD (.vBool false) = v
                            rw [lookupBinding_addBinding_self_s]; rfl
                          · intro x hx
                            exact (lookupBinding_addBinding_ne_s anfE v (tempName_ne_of_safe hx)).trans (hSfE x hx)
                          · intro k hk
                            have hkLtE : k < eCtx.nextTemp := Nat.lt_of_lt_of_le hk (Nat.le_trans hTT hEle)
                            exact (lookupBinding_addBinding_ne_s anfE v (tempName_ne_of_lt_s hkLtE)).trans (hTmpE k (Nat.lt_of_lt_of_le hk hTT))
                      obtain ⟨anfE', hEvBE', hLastV, hPE', hPrE', hOutE', hSfE', hTmpE'⟩ := hEBranch
                      have hIfOk := evalBindingsPS_ifVal_false_ok props uc cp ms anf1 anfE'
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] hLkC hEvBE'
                      rw [hLastV] at hIfOk
                      refine ⟨anfE'.addBinding (tempName eCtx'.nextTemp) v, ?_, ?_,
                        hPE'.trans hP1, hPrE'.trans hPr1, hOutE'.trans hOut1, ?_, ?_, ?_⟩
                      · simp only [evalBindingsPS_append, hEvB1, Bind.bind, Except.bind]
                        exact hIfOk
                      · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anfE' _ _)
                      · intro x hx
                        exact ((lookupBinding_addBinding_ne_s anfE' v (tempName_ne_of_safe hx)).trans
                          (hSfE' x hx)).trans (hSf1 x hx)
                      · intro k hk
                        exact ((lookupBinding_addBinding_ne_s anfE' v (tempName_ne_of_lt_s (by omega))).trans
                          (hTmpE' k (by omega))).trans (hTmp1 k hk)
                      · intro lb hlb
                        rw [List.getLast?_concat] at hlb
                        simp at hlb; subst hlb; exact lookupBinding_addBinding_self_s anfE' _ _
  | .arrayLit elems, hWF => by
      simp only [checkSExprWF] at hWF
      unfold lowerSExpr evalSExpr
      dsimp only
      have hSh := lowerSExprs_shape ctx elems
      dsimp only at hSh
      have hIH := evalSExprs_lowerSExprs_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil elems hWF
      dsimp only at hIH
      simp only [LowerCtx.emitFresh]
      cases hEvA : evalSExprs props uc cp ast elems with
      | error err =>
          simp only [hEvA] at hIH
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH]
      | ok vs =>
          simp only [hEvA] at hIH
          obtain ⟨anf1, hEvB1, hMapA, hP1, hPr1, hOut1, hSf1, hTmp1⟩ := hIH
          simp only [Bind.bind, Except.bind]
          have hArr := astArrayVal_eq_evalValuePS props uc cp ms anf1 (lowerSExprs ctx elems).1 vs hMapA
          refine ⟨anf1.addBinding (tempName (lowerSExprs ctx elems).2.nextTemp) (astArrayVal vs), ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
          · simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, hArr]
          · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf1 _ _)
          · intro x hx
            exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_safe hx)).trans (hSf1 x hx)
          · intro k hk
            exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
          · intro b hb
            rw [List.getLast?_concat] at hb
            simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf1 _ _
  | .checkPreimage p flag, hWF => by
      simp only [checkSExprWF] at hWF
      unfold lowerSExpr evalSExpr
      dsimp only
      have hSh := lowerSExpr_shape ctx p
      dsimp only at hSh
      have hIH := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil p hWF
      dsimp only at hIH
      simp only [LowerCtx.emitFresh]
      cases hEvP : evalSExpr props uc cp ast p with
      | error err =>
          simp only [hEvP] at hIH
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH]
      | ok pv =>
          simp only [hEvP] at hIH
          obtain ⟨anf1, hEvB1, hLkP, hP1, hPr1, hOut1, hSf1, hTmp1, _⟩ := hIH
          simp only [Bind.bind, Except.bind]
          cases hAs : pv.asBytes? with
          | none =>
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                evalBindingsPS, evalValuePS, hLkP, hAs]
          | some bytes =>
              by_cases hCP : Crypto.checkPreimage bytes = false
              · simp only [hCP, Bool.not_false, ↓reduceIte]
                refine ⟨anf1.addBinding (tempName (lowerSExpr ctx p).2.nextTemp) (.vBool false), ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
                · simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                    evalBindingsPS, evalValuePS, hLkP, hAs, hCP]
                · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf1 _ _)
                · intro x hx
                  exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_safe hx)).trans (hSf1 x hx)
                · intro k hk
                  exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
                · intro b hb
                  rw [List.getLast?_concat] at hb
                  simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf1 _ _
              · have hCPt : Crypto.checkPreimage bytes = true := by cases h : Crypto.checkPreimage bytes <;> simp_all
                simp only [hCPt, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                cases uc with
                | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte]
                    refine ⟨anf1.addBinding (tempName (lowerSExpr ctx p).2.nextTemp) (.vBool (Stack.Eval.castToBoolBytes bytes)), ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
                    · simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                        evalBindingsPS, evalValuePS, hLkP, hAs, hCPt]
                    · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf1 _ _)
                    · intro x hx
                      exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_safe hx)).trans (hSf1 x hx)
                    · intro k hk
                      exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
                    · intro b hb
                      rw [List.getLast?_concat] at hb
                      simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf1 _ _
                | true =>
                    simp only [↓reduceIte]
                    cases hAuth : authCodePartChecked props bytes cp with
                    | error err =>
                        simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                          evalBindingsPS, evalValuePS, hLkP, hAs, hCPt, hAuth]
                    | ok u =>
                        simp only [Bind.bind, Except.bind]
                        refine ⟨anf1.addBinding (tempName (lowerSExpr ctx p).2.nextTemp) (.vBool (Stack.Eval.castToBoolBytes bytes)), ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
                        · simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                            evalBindingsPS, evalValuePS, hLkP, hAs, hCPt, hAuth]
                        · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf1 _ _)
                        · intro x hx
                          exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_safe hx)).trans (hSf1 x hx)
                        · intro k hk
                          exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
                        · intro b hb
                          rw [List.getLast?_concat] at hb
                          simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf1 _ _
  | .getStateScript, _ => by
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      have hSerEq : serializeStatePropsChecked props anf = serializeStatePropsChecked props ast.toPropsOnlyAnf :=
        serializeStatePropsChecked_props_eq props hRef.propsEq
      cases hSer : serializeStatePropsChecked props ast.toPropsOnlyAnf with
      | error err =>
          simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hSerEq, hSer]
      | ok bs =>
          simp only [Bind.bind, Except.bind]
          refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBytes bs), ?_, ?_, rfl, rfl, rfl, ?_, ?_, ?_⟩
          · simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hSerEq, hSer]
          · exact lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf _ _)
          · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
          · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
          · intro b hb; simp at hb; subst hb; exact lookupBinding_addBinding_self_s anf _ _

theorem evalSExprs_lowerSExprs_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (ms : List ANFMethod)
    (ctx : LowerCtx) (ast : SASTState) (anf : State)
    (hRef : SStateRefines ctx.params ctx.locals ast anf)
    (hSafeLoc : ∀ x ∈ ctx.locals, isSafeUserName x = true)
    (hNil : ctx.bindings = []) :
    ∀ (es : List SExpr),
      checkSExprsWF ctx.params ctx.locals es = true →
      let (refs, ctx') := lowerSExprs ctx es
      match evalSExprs props uc cp ast es with
      | .error err => evalBindingsPS props uc cp ms anf ctx'.bindings = .error err
      | .ok vs =>
          ∃ anf',
            evalBindingsPS props uc cp ms anf ctx'.bindings = .ok anf' ∧
            refs.mapM (lookupRef anf') = .ok vs ∧
            anf'.params = anf.params ∧
            anf'.props = anf.props ∧
            anf'.outputs = anf.outputs ∧
            (∀ x, isSafeUserName x = true → anf'.lookupBinding x = anf.lookupBinding x) ∧
            (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k))
  | [], _ => by
      simp only [lowerSExprs, hNil, evalSExprs]
      exact ⟨anf, by rw [evalBindingsPS], rfl, rfl, rfl, rfl, fun _ _ => rfl, fun _ _ => rfl⟩
  | e :: es, hWF => by
      simp only [checkSExprsWF, Bool.and_eq_true] at hWF
      obtain ⟨hWFE, hWFEs⟩ := hWF
      unfold lowerSExprs evalSExprs
      dsimp only
      have hShE := lowerSExpr_shape ctx e
      dsimp only at hShE
      have hIH1 := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil e hWFE
      dsimp only at hIH1
      have hEsNil := lowerSExprs_from_nil (lowerSExpr ctx e).2 es
      dsimp only at hEsNil
      let ctx1Nil : LowerCtx := { (lowerSExpr ctx e).2 with bindings := [] }
      rw [hEsNil.2.2.2.2, hEsNil.1]
      cases hEvE : evalSExpr props uc cp ast e with
      | error err =>
          simp only [hEvE] at hIH1
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH1]
      | ok v =>
          simp only [hEvE] at hIH1
          obtain ⟨anf1, hEvB1, hLkE, hP1, hPr1, hOut1, hSf1, hTmp1, _⟩ := hIH1
          have hRef1 : SStateRefines ctx1Nil.params ctx1Nil.locals ast anf1 := by
            have hPEq : ctx1Nil.params = ctx.params := hShE.2.1
            have hLEq : ctx1Nil.locals = ctx.locals := hShE.2.2.1
            rw [hPEq, hLEq]
            exact sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
          have hSafe1 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
            have hLEq : ctx1Nil.locals = ctx.locals := hShE.2.2.1
            rw [hLEq]; exact hSafeLoc
          have hWFEs1 : checkSExprsWF ctx1Nil.params ctx1Nil.locals es = true := by
            have hPEq : ctx1Nil.params = ctx.params := hShE.2.1
            have hLEq : ctx1Nil.locals = ctx.locals := hShE.2.2.1
            rw [hPEq, hLEq]; exact hWFEs
          have hIH2 := evalSExprs_lowerSExprs_eq props uc cp ms ctx1Nil ast anf1 hRef1 hSafe1 rfl es hWFEs1
          dsimp only [ctx1Nil] at hIH2
          simp only [Bind.bind, Except.bind]
          cases hEvEs : evalSExprs props uc cp ast es with
          | error err =>
              simp only [hEvEs] at hIH2
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, hIH2]
          | ok vs =>
              simp only [hEvEs] at hIH2
              obtain ⟨anf2, hEvB2, hMapEs, hP2, hPr2, hOut2, hSf2, hTmp2⟩ := hIH2
              have hLkE2 : lookupRef anf2 (lowerSExpr ctx e).1 = .ok v :=
                lookupRef_of_shape_pres hSafeLoc hLkE hP2 hPr2 hSf2 hTmp2
              simp only [Bind.bind, Except.bind]
              refine ⟨anf2, ?_, ?_, hP2.trans hP1, hPr2.trans hPr1, hOut2.trans hOut1, ?_, ?_⟩
              · rw [evalBindingsPS_append, hEvB1]
                simp only [Bind.bind, Except.bind]
                exact hEvB2
              · simp [List.mapM_cons, hLkE2, hMapEs, Bind.bind, Except.bind, Pure.pure, Except.pure]
              · intro x hx; exact (hSf2 x hx).trans (hSf1 x hx)
              · intro k hk; exact (hTmp2 k (Nat.lt_of_lt_of_le hk hShE.1)).trans (hTmp1 k hk)
end

/-! ## 5. Stateful Statement & Loop Lowering Soundness -/

mutual
theorem lowerSStmt_shape (ctx : LowerCtx) :
    ∀ (st : SStmt),
      let ctx' := lowerSStmt ctx st
      ctx.nextTemp ≤ ctx'.nextTemp ∧
      ctx'.params = ctx.params ∧
      (∀ x ∈ ctx.locals, x ∈ ctx'.locals)
  | .varDecl nm init => by
      have h := lowerSExpr_shape ctx init
      dsimp only at h
      exact ⟨h.1, h.2.1, fun x hx => by simp [lowerSStmt, LowerCtx.emitNamed, h.2.2.1, hx]⟩
  | .assign nm val => by
      have h := lowerSExpr_shape ctx val
      dsimp only at h
      exact ⟨h.1, h.2.1, fun x hx => by simpa [lowerSStmt, LowerCtx.emitNamed, h.2.2.1] using hx⟩
  | .updateProp nm val => by
      have h := lowerSExpr_shape ctx val
      dsimp only at h
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega, h.2.1,
        fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h.2.2.1] using hx⟩
  | .assert cond => by
      have h := lowerSExpr_shape ctx cond
      dsimp only at h
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega, h.2.1,
        fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h.2.2.1] using hx⟩
  | .ifStmt cond thn els => by
      have hC := lowerSExpr_shape ctx cond
      dsimp only at hC
      let ctx1 := (lowerSExpr ctx cond).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hT := lowerSStmts_shape tInit thn
      dsimp only at hT
      let tCtx := lowerSStmts tInit thn
      have hTle : ctx1.nextTemp ≤ tCtx.nextTemp := hT.1
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hE := lowerSStmts_shape eInit els
      dsimp only at hE
      have hEle : tCtx.nextTemp ≤ (lowerSStmts eInit els).nextTemp := hE.1
      have hAll : ctx.nextTemp ≤ (lowerSStmts eInit els).nextTemp := Nat.le_trans hC.1 (Nat.le_trans hTle hEle)
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; change ctx.nextTemp ≤ (lowerSStmts eInit els).nextTemp + 1; omega,
        by simp [lowerSStmt, LowerCtx.emitFresh, hC.2.1],
        fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, hC.2.2.1] using hx⟩
  | .forLoop iv start count step body => by
      let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
      have hB := lowerSStmts_shape bInit body
      dsimp only at hB
      have hBle : ctx.nextTemp ≤ (lowerSStmts bInit body).nextTemp := hB.1
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; change ctx.nextTemp ≤ (lowerSStmts bInit body).nextTemp + 1; omega,
        rfl, fun x hx => hx⟩
  | .deserializeState pre => by
      have h := lowerSExpr_shape ctx pre
      dsimp only at h
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega, h.2.1,
        fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h.2.2.1] using hx⟩
  | .addOutput sats svs bindName => by
      have h1 := lowerSExpr_shape ctx sats
      have h2 := lowerSExprs_shape (lowerSExpr ctx sats).2 svs
      dsimp only at h1 h2
      cases bindName with
      | none =>
          exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
            by simp [lowerSStmt, LowerCtx.emitFresh, h2.2.1, h1.2.1],
            fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h2.2.2, h1.2.2.1] using hx⟩
      | some nm =>
          exact ⟨by simp only [lowerSStmt, LowerCtx.emitNamed]; omega,
            by simp [lowerSStmt, LowerCtx.emitNamed, h2.2.1, h1.2.1],
            fun x hx => by simp [lowerSStmt, LowerCtx.emitNamed, h2.2.2, h1.2.2.1, hx]⟩
  | .addRawOutput sats sb bindName => by
      have h1 := lowerSExpr_shape ctx sats
      have h2 := lowerSExpr_shape (lowerSExpr ctx sats).2 sb
      dsimp only at h1 h2
      cases bindName with
      | none =>
          exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
            by simp [lowerSStmt, LowerCtx.emitFresh, h2.2.1, h1.2.1],
            fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h2.2.2.1, h1.2.2.1] using hx⟩
      | some nm =>
          exact ⟨by simp only [lowerSStmt, LowerCtx.emitNamed]; omega,
            by simp [lowerSStmt, LowerCtx.emitNamed, h2.2.1, h1.2.1],
            fun x hx => by simp [lowerSStmt, LowerCtx.emitNamed, h2.2.2.1, h1.2.2.1, hx]⟩
  | .addDataOutput sats sb bindName => by
      have h1 := lowerSExpr_shape ctx sats
      have h2 := lowerSExpr_shape (lowerSExpr ctx sats).2 sb
      dsimp only at h1 h2
      cases bindName with
      | none =>
          exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
            by simp [lowerSStmt, LowerCtx.emitFresh, h2.2.1, h1.2.1],
            fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h2.2.2.1, h1.2.2.1] using hx⟩
      | some nm =>
          exact ⟨by simp only [lowerSStmt, LowerCtx.emitNamed]; omega,
            by simp [lowerSStmt, LowerCtx.emitNamed, h2.2.1, h1.2.1],
            fun x hx => by simp [lowerSStmt, LowerCtx.emitNamed, h2.2.2.1, h1.2.2.1, hx]⟩
  | .exprStmt e => by
      have h := lowerSExpr_shape ctx e
      dsimp only at h
      exact ⟨h.1, h.2.1, fun x hx => by simpa [lowerSStmt, h.2.2.1] using hx⟩
  | .returnStmt e => by
      have h := lowerSExpr_shape ctx e
      dsimp only at h
      unfold lowerSStmt; dsimp only; split
      · exact ⟨h.1, h.2.1, fun x hx => by simpa [h.2.2.1] using hx⟩
      · exact ⟨by simp only [LowerCtx.emitFresh]; omega, by simp [LowerCtx.emitFresh, h.2.1],
          fun x hx => by simpa [LowerCtx.emitFresh, h.2.2.1] using hx⟩

theorem lowerSStmts_shape (ctx : LowerCtx) :
    ∀ (ss : List SStmt),
      let ctx' := lowerSStmts ctx ss
      ctx.nextTemp ≤ ctx'.nextTemp ∧
      ctx'.params = ctx.params ∧
      (∀ x ∈ ctx.locals, x ∈ ctx'.locals)
  | [] => ⟨Nat.le_refl _, rfl, fun _ hx => hx⟩
  | st :: rest => by
      have h1 := lowerSStmt_shape ctx st
      have h2 := lowerSStmts_shape (lowerSStmt ctx st) rest
      dsimp only at h1 h2 ⊢
      exact ⟨Nat.le_trans h1.1 h2.1, h2.2.1.trans h1.2.1, fun x hx => h2.2.2 x (h1.2.2 x hx)⟩
end

private theorem sStateRefines_restoreScope {params outer inner : List String}
    {astBefore astAfter : SASTState} {anfBefore anfAfter : State}
    (hSub : ∀ x ∈ outer, x ∈ inner)
    (hBefore : SStateRefines params outer astBefore anfBefore)
    (hAfter : SStateRefines params inner astAfter anfAfter) :
    SStateRefines params outer (astAfter.restoreScope astBefore) anfAfter where
  paramsEq := hAfter.paramsEq
  propsEq := hAfter.propsEq
  outputsEq := hAfter.outputsEq
  localsEq := fun x hx => by
    rw [SASTState.lookupLocal_restoreScope, hBefore.localsBound x hx]
    simp only [↓reduceIte]
    exact hAfter.localsEq x (hSub x hx)
  noExtraLocal := fun x hx => by
    rw [SASTState.lookupLocal_restoreScope, hBefore.noExtraLocal x hx]; rfl
  localsBound := fun x hx => by
    rw [SASTState.lookupLocal_restoreScope, hBefore.localsBound x hx]
    simp only [↓reduceIte]
    exact hAfter.localsBound x (hSub x hx)

private theorem sStateRefines_addTemp {params locals : List String}
    {ast : SASTState} {anf : State} (n : Nat) (v : Value)
    (hRef : SStateRefines params locals ast anf)
    (hSafeLoc : ∀ x ∈ locals, isSafeUserName x = true) :
    SStateRefines params locals ast (anf.addBinding (tempName n) v) where
  paramsEq := hRef.paramsEq
  propsEq := hRef.propsEq
  outputsEq := hRef.outputsEq
  localsEq := fun x hx =>
    (lookupBinding_addBinding_ne_s anf v (tempName_ne_of_safe (hSafeLoc x hx))).trans (hRef.localsEq x hx)
  noExtraLocal := hRef.noExtraLocal
  localsBound := hRef.localsBound

private theorem sStateRefines_addOutput_aux {params locals : List String}
    {ast : SASTState} {anf : State} (out : Output)
    (hRef : SStateRefines params locals ast anf) :
    SStateRefines params locals
      { ast with outputs := ast.outputs ++ [out] }
      { anf with outputs := anf.outputs ++ [out] } where
  paramsEq := hRef.paramsEq
  propsEq := hRef.propsEq
  outputsEq := by simp [hRef.outputsEq]
  localsEq := hRef.localsEq
  noExtraLocal := hRef.noExtraLocal
  localsBound := hRef.localsBound

private theorem sStateRefines_addNamedLocal {params locals : List String}
    {ast : SASTState} {anf : State} (nm : String) (v : Value)
    (hNotLoc : locals.contains nm = false)
    (hRef : SStateRefines params locals ast anf) :
    SStateRefines params (nm :: locals) (ast.setLocal nm v) (anf.addBinding nm v) where
  paramsEq := hRef.paramsEq
  propsEq := hRef.propsEq
  outputsEq := hRef.outputsEq
  localsEq := fun x hx => by
    simp only [List.mem_cons] at hx
    rcases hx with rfl | hx'
    · rw [lookupBinding_addBinding_self_s, lookupLocal_setLocal_self_s]
    · have hNe : nm ≠ x := fun h => by
        subst h; exact not_mem_of_contains_false_s hNotLoc hx'
      rw [lookupBinding_addBinding_ne_s anf v hNe, lookupLocal_setLocal_ne_s ast v hNe]
      exact hRef.localsEq x hx'
  noExtraLocal := fun x hx => by
    simp only [List.mem_cons, not_or] at hx
    rw [lookupLocal_setLocal_ne_s ast v (Ne.symm hx.1)]
    exact hRef.noExtraLocal x hx.2
  localsBound := fun x hx => by
    simp only [List.mem_cons] at hx
    rcases hx with rfl | hx'
    · simp [lookupLocal_setLocal_self_s]
    · have hNe : nm ≠ x := fun h => by
        subst h; exact not_mem_of_contains_false_s hNotLoc hx'
      rw [lookupLocal_setLocal_ne_s ast v hNe]
      exact hRef.localsBound x hx'

private theorem checkSStmtsWF_head_if {allowReturn : Bool} {params locals : List String}
    {cond : SExpr} {thn els rest : List SStmt}
    (h : checkSStmtsWF allowReturn params locals (.ifStmt cond thn els :: rest) = true) :
    checkSExprWF params locals cond = true ∧
    checkSStmtsWF false params locals thn = true ∧
    checkSStmtsWF false params locals els = true ∧
    checkSStmtsWF allowReturn params locals rest = true := by
  simp only [checkSStmtsWF, Bool.and_eq_true] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2⟩

private theorem checkSStmtsWF_head_for {allowReturn : Bool} {params locals : List String}
    {iv : String} {start : Int} {count : Nat} {step : Int} {body rest : List SStmt}
    (h : checkSStmtsWF allowReturn params locals (.forLoop iv start count step body :: rest) = true) :
    isSafeUserName iv = true ∧
    locals.contains iv = false ∧
    params.contains iv = false ∧
    checkSStmtsWF false (iv :: params) locals body = true ∧
    checkSStmtsWF allowReturn params locals rest = true := by
  simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at h
  exact ⟨h.1.1.1.1, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

private theorem evalSStmts_cons_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (s : SASTState) (st : SStmt) (rest : List SStmt) :
    evalSStmts props uc cp s (st :: rest) =
      match rest with
      | [] => evalSStmt props uc cp s st
      | st2 :: rest' =>
          (do let (_, s1) ← evalSStmt props uc cp s st
              evalSStmts props uc cp s1 (st2 :: rest')) := by
  cases hRest : rest with
  | nil => rw [evalSStmts]
  | cons st2 rest' => rw [evalSStmts]

mutual
/-- **Stateful Statement Sequence Lowering Soundness:**
Lowering any well-formed `List SStmt` produces ANF bindings whose evaluation
under `evalBindingsPS` agrees with direct `evalSStmts` on errors and preserves
`SStateRefines` on success. -/
theorem evalSStmts_lowerSStmts_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (ms : List ANFMethod) :
    ∀ (ss : List SStmt) (allowReturn : Bool) (ctx : LowerCtx) (ast : SASTState) (anf : State),
      SStateRefines ctx.params ctx.locals ast anf →
      (∀ x ∈ ctx.locals, isSafeUserName x = true) →
      ctx.bindings = [] →
      checkSStmtsWF allowReturn ctx.params ctx.locals ss = true →
      let ctx' := lowerSStmts ctx ss
      match evalSStmts props uc cp ast ss with
      | .error err => evalBindingsPS props uc cp ms anf ctx'.bindings = .error err
      | .ok (_, ast') =>
          ∃ anf',
            evalBindingsPS props uc cp ms anf ctx'.bindings = .ok anf' ∧
            SStateRefines ctx'.params ctx'.locals ast' anf'
  | [], _, ctx, ast, anf, hRef, _, hNil, _ => by
      simp only [lowerSStmts, hNil, evalSStmts, evalBindingsPS]
      exact ⟨anf, rfl, hRef⟩
  | st :: rest, allowReturn, ctx, ast, anf, hRef, hSafeLoc, hNil, hWF => by
      -- Split single-statement step `st` and continuation `rest`
      have hRestNil := lowerSStmts_from_nil (lowerSStmt ctx st) rest
      dsimp only at hRestNil
      let ctx1 := lowerSStmt ctx st
      let ctx1Nil : LowerCtx := { ctx1 with bindings := [] }
      have hTailEq : (lowerSStmts ctx (st :: rest)).bindings = ctx1.bindings ++ (lowerSStmts ctx1Nil rest).bindings :=
        hRestNil.2.2.2
      have hParamsEq : (lowerSStmts ctx (st :: rest)).params = (lowerSStmts ctx1Nil rest).params :=
        hRestNil.2.1
      have hLocalsEq : (lowerSStmts ctx (st :: rest)).locals = (lowerSStmts ctx1Nil rest).locals :=
        hRestNil.2.2.1
      dsimp only
      -- First handle `st` directly by case analysis (matches `checkSStmtsWF`!)
      cases hSt : st with
      | varDecl nm init =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF
          obtain ⟨⟨⟨⟨hSafeNm, hNotLoc⟩, hNotPar⟩, hWFInit⟩, hWFRest⟩ := hWF
          have hShI := lowerSExpr_shape ctx init
          dsimp only at hShI
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil init hWFInit
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, lowerSStmt, LowerCtx.emitNamed, hShI.2.1]
          have hCtx1L : ctx1.locals = nm :: ctx.locals := by simp [ctx1, lowerSStmt, LowerCtx.emitNamed, hShI.2.2.1]
          have hCtx1B : ctx1.bindings = (lowerSExpr ctx init).2.bindings ++ [⟨nm, .loadConst (.refAlias (lowerSExpr ctx init).1), none⟩] := by
            simp [ctx1, lowerSStmt, LowerCtx.emitNamed]
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvI : evalSExpr props uc cp ast init with
          | error err =>
              rw [hEvI] at hIHE
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, hIHE]
          | ok v =>
              rw [hEvI] at hIHE
              obtain ⟨anf1, hEvB1, hLkI, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
              let anf2 := anf1.addBinding nm v
              have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf2 := by
                rw [hCtx1B, evalBindingsPS_append, hEvB1]
                simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hLkI, Pure.pure, Except.pure, anf2]
              have hRef2 : SStateRefines ctx1Nil.params ctx1Nil.locals (ast.setLocal nm v) anf2 := by
                have hR1 := sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                change SStateRefines ctx1.params ctx1.locals (ast.setLocal nm v) anf2
                rw [hCtx1P, hCtx1L]
                exact
                  { paramsEq := hR1.paramsEq
                    propsEq := hR1.propsEq
                    outputsEq := hR1.outputsEq
                    localsEq := fun x hx => by
                      simp only [List.mem_cons] at hx
                      rcases hx with rfl | hx'
                      · rw [lookupBinding_addBinding_self_s, lookupLocal_setLocal_self_s]
                      · have hNe : nm ≠ x := fun h => by
                          subst h; exact not_mem_of_contains_false_s hNotLoc hx'
                        rw [lookupBinding_addBinding_ne_s anf1 v hNe, lookupLocal_setLocal_ne_s ast v hNe]
                        exact hR1.localsEq x hx'
                    noExtraLocal := fun x hx => by
                      simp only [List.mem_cons, not_or] at hx
                      rw [lookupLocal_setLocal_ne_s ast v (Ne.symm hx.1)]
                      exact hR1.noExtraLocal x hx.2
                    localsBound := fun x hx => by
                      simp only [List.mem_cons] at hx
                      rcases hx with rfl | hx'
                      · simp [lookupLocal_setLocal_self_s]
                      · have hNe : nm ≠ x := fun h => by
                          subst h; exact not_mem_of_contains_false_s hNotLoc hx'
                        rw [lookupLocal_setLocal_ne_s ast v hNe]
                        exact hR1.localsBound x hx' }
              have hSafe2 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
                intro x hx
                change x ∈ ctx1.locals at hx
                rw [hCtx1L, List.mem_cons] at hx
                rcases hx with rfl | hx'
                · exact hSafeNm
                · exact hSafeLoc x hx'
              cases hRest : rest with
              | nil =>
                  simp only [lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                  exact ⟨anf2, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS], hRef2⟩
              | cons st2 rest' =>
                  have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                    change checkSStmtsWF allowReturn ctx1.params ctx1.locals (st2 :: rest') = true
                    rw [hCtx1P, hCtx1L, ← hRest]; exact hWFRest
                  have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                    (ast.setLocal nm v) anf2 hRef2 hSafe2 rfl hWFRest'
                  dsimp only at hIH
                  simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                  exact hIH
      | assign nm val =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨⟨⟨hSafeNm, hInLoc⟩, hWFVal⟩, hWFRest⟩ := hWF
          have hShV := lowerSExpr_shape ctx val
          dsimp only at hShV
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil val hWFVal
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, lowerSStmt, LowerCtx.emitNamed, hShV.2.1]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, lowerSStmt, LowerCtx.emitNamed, hShV.2.2.1]
          have hCtx1B : ctx1.bindings = (lowerSExpr ctx val).2.bindings ++ [⟨nm, .loadConst (.refAlias (lowerSExpr ctx val).1), none⟩] := by
            simp [ctx1, lowerSStmt, LowerCtx.emitNamed]
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvV : evalSExpr props uc cp ast val with
          | error err =>
              rw [hEvV] at hIHE
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, hIHE]
          | ok v =>
              rw [hEvV] at hIHE
              obtain ⟨anf1, hEvB1, hLkV, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
              let anf2 := anf1.addBinding nm v
              have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf2 := by
                rw [hCtx1B, evalBindingsPS_append, hEvB1]
                simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hLkV, Pure.pure, Except.pure, anf2]
              have hNmMem : nm ∈ ctx.locals := List.contains_iff_mem.mp hInLoc
              have hRef2 : SStateRefines ctx1Nil.params ctx1Nil.locals (ast.setLocal nm v) anf2 := by
                have hR1 := sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                change SStateRefines ctx1.params ctx1.locals (ast.setLocal nm v) anf2
                rw [hCtx1P, hCtx1L]
                exact
                  { paramsEq := hR1.paramsEq
                    propsEq := hR1.propsEq
                    outputsEq := hR1.outputsEq
                    localsEq := fun x hx => by
                      by_cases hEq : nm = x
                      · subst hEq; rw [lookupBinding_addBinding_self_s, lookupLocal_setLocal_self_s]
                      · rw [lookupBinding_addBinding_ne_s anf1 v hEq, lookupLocal_setLocal_ne_s ast v hEq]
                        exact hR1.localsEq x hx
                    noExtraLocal := fun x hx => by
                      have hNe : nm ≠ x := fun h => by subst h; exact hx hNmMem
                      rw [lookupLocal_setLocal_ne_s ast v hNe]
                      exact hR1.noExtraLocal x hx
                    localsBound := fun x hx => by
                      by_cases hEq : nm = x
                      · subst hEq; simp [lookupLocal_setLocal_self_s]
                      · rw [lookupLocal_setLocal_ne_s ast v hEq]
                        exact hR1.localsBound x hx }
              have hSafe2 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
                change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                rw [hCtx1L]; exact hSafeLoc
              cases hRest : rest with
              | nil =>
                  simp only [lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                  exact ⟨anf2, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS], hRef2⟩
              | cons st2 rest' =>
                  have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                    change checkSStmtsWF allowReturn ctx1.params ctx1.locals (st2 :: rest') = true
                    rw [hCtx1P, hCtx1L, ← hRest]; exact hWFRest
                  have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                    (ast.setLocal nm v) anf2 hRef2 hSafe2 rfl hWFRest'
                  dsimp only at hIH
                  simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                  exact hIH
      | updateProp nm val =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨⟨_, hWFVal⟩, hWFRest⟩ := hWF
          have hShV := lowerSExpr_shape ctx val
          dsimp only at hShV
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil val hWFVal
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hShV.2.1]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hShV.2.2.1]
          have hCtx1B : ctx1.bindings = (lowerSExpr ctx val).2.bindings ++
              [⟨tempName (lowerSExpr ctx val).2.nextTemp, .updateProp nm (lowerSExpr ctx val).1, none⟩] := by
            simp [ctx1, lowerSStmt, LowerCtx.emitFresh]
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvV : evalSExpr props uc cp ast val with
          | error err =>
              rw [hEvV] at hIHE
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, hIHE]
          | ok v =>
              rw [hEvV] at hIHE
              obtain ⟨anf1, hEvB1, hLkV, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
              let anf2 := (anf1.setProp nm v).addBinding (tempName (lowerSExpr ctx val).2.nextTemp) v
              have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf2 := by
                rw [hCtx1B, evalBindingsPS_append, hEvB1]
                simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hLkV, Pure.pure, Except.pure, anf2]
              have hRef2 : SStateRefines ctx1Nil.params ctx1Nil.locals (ast.setProp nm v) anf2 := by
                have hR1 := sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                change SStateRefines ctx1.params ctx1.locals (ast.setProp nm v) anf2
                rw [hCtx1P, hCtx1L]
                refine sStateRefines_addTemp _ v ?_ hSafeLoc
                exact
                  { paramsEq := hR1.paramsEq
                    propsEq := by simp [State.setProp, SASTState.setProp, hR1.propsEq]
                    outputsEq := hR1.outputsEq
                    localsEq := hR1.localsEq
                    noExtraLocal := hR1.noExtraLocal
                    localsBound := hR1.localsBound }
              have hSafe2 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
                change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                rw [hCtx1L]; exact hSafeLoc
              cases hRest : rest with
              | nil =>
                  simp only [lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                  exact ⟨anf2, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS], hRef2⟩
              | cons st2 rest' =>
                  have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                    change checkSStmtsWF allowReturn ctx1.params ctx1.locals (st2 :: rest') = true
                    rw [hCtx1P, hCtx1L, ← hRest]; exact hWFRest
                  have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                    (ast.setProp nm v) anf2 hRef2 hSafe2 rfl hWFRest'
                  dsimp only at hIH
                  simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                  exact hIH
      | assert cond =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨hWFC, hWFRest⟩ := hWF
          have hShC := lowerSExpr_shape ctx cond
          dsimp only at hShC
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil cond hWFC
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hShC.2.1]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hShC.2.2.1]
          have hCtx1B : ctx1.bindings = (lowerSExpr ctx cond).2.bindings ++
              [⟨tempName (lowerSExpr ctx cond).2.nextTemp, .assert (lowerSExpr ctx cond).1, none⟩] := by
            simp [ctx1, lowerSStmt, LowerCtx.emitFresh]
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvC : evalSExpr props uc cp ast cond with
          | error err =>
              rw [hEvC] at hIHE
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, hIHE]
          | ok cv =>
              rw [hEvC] at hIHE
              obtain ⟨anf1, hEvB1, hLkC, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
              cases cv with
              | vBool b =>
                  cases b with
                  | false =>
                      cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, hEvB1, evalBindingsPS, evalValuePS, hLkC]
                  | true =>
                      let anf2 := anf1.addBinding (tempName (lowerSExpr ctx cond).2.nextTemp) (.vBool true)
                      have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf2 := by
                        rw [hCtx1B, evalBindingsPS_append, hEvB1]
                        simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hLkC, Pure.pure, Except.pure, anf2]
                      have hRef2 : SStateRefines ctx1Nil.params ctx1Nil.locals ast anf2 := by
                        have hR1 := sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                        change SStateRefines ctx1.params ctx1.locals ast anf2
                        rw [hCtx1P, hCtx1L]
                        exact sStateRefines_addTemp _ (.vBool true) hR1 hSafeLoc
                      have hSafe2 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
                        change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                        rw [hCtx1L]; exact hSafeLoc
                      cases hRest : rest with
                      | nil =>
                          simp only [lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                          exact ⟨anf2, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS], hRef2⟩
                      | cons st2 rest' =>
                          have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                            change checkSStmtsWF allowReturn ctx1.params ctx1.locals (st2 :: rest') = true
                            rw [hCtx1P, hCtx1L, ← hRest]; exact hWFRest
                          have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                            ast anf2 hRef2 hSafe2 rfl hWFRest'
                          dsimp only at hIH
                          simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                          exact hIH
              | vBigint _ | vBytes _ | vOpaque _ | vThis =>
                  cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, hEvB1, evalBindingsPS, evalValuePS, hLkC]
      | ifStmt cond thn els =>
          rw [hSt] at hWF
          obtain ⟨hWFC, hWFT, hWFE, hWFRest⟩ := checkSStmtsWF_head_if hWF
          have hShC := lowerSExpr_shape ctx cond
          dsimp only at hShC
          have hIHC := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil cond hWFC
          dsimp only at hIHC
          let cRef := (lowerSExpr ctx cond).1
          let ctxC := (lowerSExpr ctx cond).2
          let reassigned := (dedupStringsOrder [] (directAssignedNamesSStmts thn ++ directAssignedNamesSStmts els)).filter (ctxC.locals.contains ·)
          let tInit : LowerCtx := { nextTemp := ctxC.nextTemp, params := ctxC.params, locals := ctxC.locals, bindings := [] }
          let tCtx := lowerSStmts tInit thn
          let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctxC.params, locals := ctxC.locals, bindings := [] }
          let eCtx := lowerSStmts eInit els
          let thnBs := if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then tCtx.bindings ++ emitMergeTail reassigned else tCtx.bindings
          let elsBs := if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then eCtx.bindings ++ emitMergeTail reassigned else eCtx.bindings
          let results := if reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty) then reassigned else []
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, hSt, lowerSStmt, LowerCtx.emitFresh, hShC.2.1]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, hSt, lowerSStmt, LowerCtx.emitFresh, hShC.2.2.1]
          have hCtx1B : ctx1.bindings = ctxC.bindings ++ [⟨tempName eCtx.nextTemp, .ifVal cRef thnBs elsBs results, none⟩] := by
            dsimp only [ctx1]; rw [hSt]
            unfold lowerSStmt; dsimp only [cRef, ctxC, reassigned, tInit, tCtx, eInit, eCtx, thnBs, elsBs, results]
            split <;> rfl
          have hReasIn : ∀ r ∈ reassigned, r ∈ ctx.locals := by
            intro r hr
            have hF := (List.mem_filter.mp hr).2
            rw [hShC.2.2.1] at hF
            exact List.contains_iff_mem.mp hF
          have hReasSafe : ∀ r ∈ reassigned, isSafeUserName r = true :=
            fun r hr => hSafeLoc r (hReasIn r hr)
          rw [hSt] at hTailEq hParamsEq hLocalsEq
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvC : evalSExpr props uc cp ast cond with
          | error err =>
              simp only [hEvC] at hIHC
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, ctxC, hIHC]
          | ok cv =>
              simp only [hEvC] at hIHC
              obtain ⟨anf1, hEvB1, hLkC, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHC
              have hRef1 : SStateRefines ctxC.params ctxC.locals ast anf1 := by
                rw [hShC.2.1, hShC.2.2.1]
                exact sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
              have hSafe1 : ∀ x ∈ ctxC.locals, isSafeUserName x = true := by
                rw [hShC.2.2.1]; exact hSafeLoc
              cases cv with
              | vBigint _ | vBytes _ | vOpaque _ | vThis =>
                  cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, ctxC, cRef, hEvB1, evalBindingsPS, evalValuePS, hLkC]
              | vBool b =>
                  cases b with
                  | true =>
                      have hWFT' : checkSStmtsWF false tInit.params tInit.locals thn = true := by
                        change checkSStmtsWF false ctxC.params ctxC.locals thn = true
                        rw [hShC.2.1, hShC.2.2.1]; exact hWFT
                      have hIHT := evalSStmts_lowerSStmts_eq props uc cp ms thn false tInit ast anf1 hRef1 hSafe1 rfl hWFT'
                      dsimp only at hIHT
                      cases hEvT : evalSStmts props uc cp ast thn with
                      | error err =>
                          simp only [hEvT] at hIHT
                          have hThnErr : evalBindingsPS props uc cp ms anf1 thnBs = .error err := by
                            by_cases hLen : reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty)
                            · simp only [thnBs, hLen, ↓reduceIte, evalBindingsPS_append]
                              change (do let s1 ← evalBindingsPS props uc cp ms anf1 (lowerSStmts tInit thn).bindings; _) = _
                              rw [hIHT]; rfl
                            · simp only [thnBs, hLen, ↓reduceIte]; exact hIHT
                          have hIfErr := evalBindingsPS_ifVal_true_err props uc cp ms anf1
                            (tempName eCtx.nextTemp) cRef thnBs elsBs results err hLkC hThnErr
                          have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by
                            rw [hCtx1B, evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfErr
                          cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                      | ok pT =>
                          rcases pT with ⟨_, astT⟩
                          simp only [hEvT] at hIHT
                          obtain ⟨anfT, hEvBT, hRefT⟩ := hIHT
                          have hSubT : ∀ x ∈ ctx.locals, x ∈ tCtx.locals := by
                            intro x hx
                            exact (lowerSStmts_shape tInit thn).2.2 x (by change x ∈ ctxC.locals; rw [hShC.2.2.1]; exact hx)
                          have hRefRestT : SStateRefines ctx.params ctx.locals (astT.restoreScope ast) anfT := by
                            have hRefT' : SStateRefines ctx.params tCtx.locals astT anfT := by
                              have hPt : tCtx.params = ctx.params := (lowerSStmts_shape tInit thn).2.1.trans hShC.2.1
                              rw [← hPt]; exact hRefT
                            exact sStateRefines_restoreScope hSubT hRef hRefT'
                          have hMergeT : ∃ anfTM,
                              evalBindingsPS props uc cp ms anf1 thnBs = .ok anfTM ∧
                              SStateRefines ctx.params ctx.locals (astT.restoreScope ast) anfTM := by
                            by_cases hLen : reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty)
                            · simp only [thnBs, hLen, ↓reduceIte]
                              have hBound : ∀ r ∈ reassigned, (anfT.lookupBinding r).isSome = true := by
                                intro r hr
                                rw [hRefRestT.localsEq r (hReasIn r hr)]
                                exact hRefRestT.localsBound r (hReasIn r hr)
                              obtain ⟨anfTM, hEvM, hPM, hPrM, hOutM, hSfM, _⟩ :=
                                evalBindingsPS_emitMergeTail props uc cp ms reassigned anfT hReasSafe hBound
                              refine ⟨anfTM, ?_, sStateRefines_pres hRefRestT hSafeLoc hPM hPrM hOutM hSfM⟩
                              rw [evalBindingsPS_append]
                              change (do let s1 ← evalBindingsPS props uc cp ms anf1 (lowerSStmts tInit thn).bindings; _) = _
                              rw [hEvBT]; simp only [Bind.bind, Except.bind]; exact hEvM
                            · simp only [thnBs, hLen, ↓reduceIte]; exact ⟨anfT, hEvBT, hRefRestT⟩
                          obtain ⟨anfTM, hEvBTM, hRefTM⟩ := hMergeT
                          have hIfOk := evalBindingsPS_ifVal_true_ok props uc cp ms anf1 anfTM
                            (tempName eCtx.nextTemp) cRef thnBs elsBs results hLkC hEvBTM
                          let resVal := match thnBs.getLast? with | some lb => (anfTM.lookupBinding lb.name).getD (.vBool true) | none => .vBool true
                          let anf2 := anfTM.addBinding (tempName eCtx.nextTemp) resVal
                          have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf2 := by
                            rw [hCtx1B, evalBindingsPS_append, hEvB1]
                            simp only [Bind.bind, Except.bind]
                            exact hIfOk
                          have hRef2 : SStateRefines ctx1Nil.params ctx1Nil.locals (astT.restoreScope ast) anf2 := by
                            change SStateRefines ctx1.params ctx1.locals (astT.restoreScope ast) anf2
                            rw [hCtx1P, hCtx1L]
                            exact sStateRefines_addTemp _ resVal hRefTM hSafeLoc
                          have hSafe2 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
                            change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                            rw [hCtx1L]; exact hSafeLoc
                          cases hRest : rest with
                          | nil =>
                              simp only [lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                              exact ⟨anf2, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS], hRef2⟩
                          | cons st2 rest' =>
                              have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                                change checkSStmtsWF allowReturn ctx1.params ctx1.locals (st2 :: rest') = true
                                rw [hCtx1P, hCtx1L, ← hRest]; exact hWFRest
                              have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                                (astT.restoreScope ast) anf2 hRef2 hSafe2 rfl hWFRest'
                              dsimp only at hIH
                              simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                              exact hIH
                  | false =>
                      have hWFE' : checkSStmtsWF false eInit.params eInit.locals els = true := by
                        change checkSStmtsWF false ctxC.params ctxC.locals els = true
                        rw [hShC.2.1, hShC.2.2.1]; exact hWFE
                      have hIHE := evalSStmts_lowerSStmts_eq props uc cp ms els false eInit ast anf1 hRef1 hSafe1 rfl hWFE'
                      dsimp only at hIHE
                      cases hEvE : evalSStmts props uc cp ast els with
                      | error err =>
                          simp only [hEvE] at hIHE
                          have hElsErr : evalBindingsPS props uc cp ms anf1 elsBs = .error err := by
                            by_cases hLen : reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty)
                            · simp only [elsBs, hLen, ↓reduceIte, evalBindingsPS_append]
                              change (do let s1 ← evalBindingsPS props uc cp ms anf1 (lowerSStmts eInit els).bindings; _) = _
                              rw [hIHE]; rfl
                            · simp only [elsBs, hLen, ↓reduceIte]; exact hIHE
                          have hIfErr := evalBindingsPS_ifVal_false_err props uc cp ms anf1
                            (tempName eCtx.nextTemp) cRef thnBs elsBs results err hLkC hElsErr
                          have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by
                            rw [hCtx1B, evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfErr
                          cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                      | ok pE =>
                          rcases pE with ⟨_, astE⟩
                          simp only [hEvE] at hIHE
                          obtain ⟨anfE, hEvBE, hRefE⟩ := hIHE
                          have hSubE : ∀ x ∈ ctx.locals, x ∈ eCtx.locals := by
                            intro x hx
                            exact (lowerSStmts_shape eInit els).2.2 x (by change x ∈ ctxC.locals; rw [hShC.2.2.1]; exact hx)
                          have hRefRestE : SStateRefines ctx.params ctx.locals (astE.restoreScope ast) anfE := by
                            have hRefE' : SStateRefines ctx.params eCtx.locals astE anfE := by
                              have hPe : eCtx.params = ctx.params := (lowerSStmts_shape eInit els).2.1.trans hShC.2.1
                              rw [← hPe]; exact hRefE
                            exact sStateRefines_restoreScope hSubE hRef hRefE'
                          have hMergeE : ∃ anfEM,
                              evalBindingsPS props uc cp ms anf1 elsBs = .ok anfEM ∧
                              SStateRefines ctx.params ctx.locals (astE.restoreScope ast) anfEM := by
                            by_cases hLen : reassigned.length ≥ 2 || (reassigned.length ≥ 1 && !eCtx.bindings.isEmpty)
                            · simp only [elsBs, hLen, ↓reduceIte]
                              have hBound : ∀ r ∈ reassigned, (anfE.lookupBinding r).isSome = true := by
                                intro r hr
                                rw [hRefRestE.localsEq r (hReasIn r hr)]
                                exact hRefRestE.localsBound r (hReasIn r hr)
                              obtain ⟨anfEM, hEvM, hPM, hPrM, hOutM, hSfM, _⟩ :=
                                evalBindingsPS_emitMergeTail props uc cp ms reassigned anfE hReasSafe hBound
                              refine ⟨anfEM, ?_, sStateRefines_pres hRefRestE hSafeLoc hPM hPrM hOutM hSfM⟩
                              rw [evalBindingsPS_append]
                              change (do let s1 ← evalBindingsPS props uc cp ms anf1 (lowerSStmts eInit els).bindings; _) = _
                              rw [hEvBE]; simp only [Bind.bind, Except.bind]; exact hEvM
                            · simp only [elsBs, hLen, ↓reduceIte]; exact ⟨anfE, hEvBE, hRefRestE⟩
                          obtain ⟨anfEM, hEvBEM, hRefEM⟩ := hMergeE
                          have hIfOk := evalBindingsPS_ifVal_false_ok props uc cp ms anf1 anfEM
                            (tempName eCtx.nextTemp) cRef thnBs elsBs results hLkC hEvBEM
                          let resVal := match elsBs.getLast? with | some lb => (anfEM.lookupBinding lb.name).getD (.vBool false) | none => .vBool false
                          let anf2 := anfEM.addBinding (tempName eCtx.nextTemp) resVal
                          have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf2 := by
                            rw [hCtx1B, evalBindingsPS_append, hEvB1]
                            simp only [Bind.bind, Except.bind]
                            exact hIfOk
                          have hRef2 : SStateRefines ctx1Nil.params ctx1Nil.locals (astE.restoreScope ast) anf2 := by
                            change SStateRefines ctx1.params ctx1.locals (astE.restoreScope ast) anf2
                            rw [hCtx1P, hCtx1L]
                            exact sStateRefines_addTemp _ resVal hRefEM hSafeLoc
                          have hSafe2 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
                            change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                            rw [hCtx1L]; exact hSafeLoc
                          cases hRest : rest with
                          | nil =>
                              simp only [lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                              exact ⟨anf2, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS], hRef2⟩
                          | cons st2 rest' =>
                              have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                                change checkSStmtsWF allowReturn ctx1.params ctx1.locals (st2 :: rest') = true
                                rw [hCtx1P, hCtx1L, ← hRest]; exact hWFRest
                              have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                                (astE.restoreScope ast) anf2 hRef2 hSafe2 rfl hWFRest'
                              dsimp only at hIH
                              simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                              exact hIH
      | forLoop iv start count step body =>
          rw [hSt] at hWF
          obtain ⟨_, _, _, hWFBody, hWFRest⟩ := checkSStmtsWF_head_for hWF
          let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
          let bCtx := lowerSStmts bInit body
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, hSt, lowerSStmt, LowerCtx.emitFresh]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, hSt, lowerSStmt, LowerCtx.emitFresh]
          have hCtx1B : ctx1.bindings = [⟨tempName bCtx.nextTemp, .loop count bCtx.bindings iv start step, none⟩] := by
            simp [ctx1, hSt, lowerSStmt, LowerCtx.emitFresh, hNil, bInit, bCtx]
          have hLoop := runSForLoop_lowerSLoop_eq props uc cp ms body count iv step bInit.nextTemp
            ctx.params ctx.locals start ast anf hRef hSafeLoc hWFBody
          dsimp only at hLoop
          rw [hSt] at hTailEq hParamsEq hLocalsEq
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvL : runSForLoop props uc cp iv body count ast start step with
          | error err =>
              simp only [hEvL] at hLoop
              have hLErr := evalBindingsPS_loop_err props uc cp ms anf (tempName bCtx.nextTemp) iv count bCtx.bindings start step err hLoop
              have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by rw [hCtx1B]; exact hLErr
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
          | ok astL =>
              simp only [hEvL] at hLoop
              obtain ⟨anfL, hEvBL, hRefL⟩ := hLoop
              have hLOk := evalBindingsPS_loop_ok props uc cp ms anf anfL (tempName bCtx.nextTemp) iv count bCtx.bindings start step hEvBL
              let anf2 := anfL.addBinding (tempName bCtx.nextTemp) (.vBool true)
              have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf2 := by
                rw [hCtx1B]; exact hLOk
              have hRef2 : SStateRefines ctx1Nil.params ctx1Nil.locals astL anf2 := by
                change SStateRefines ctx1.params ctx1.locals astL anf2
                rw [hCtx1P, hCtx1L]
                exact sStateRefines_addTemp _ (.vBool true) hRefL hSafeLoc
              have hSafe2 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
                change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                rw [hCtx1L]; exact hSafeLoc
              cases hRest : rest with
              | nil =>
                  simp only [lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                  exact ⟨anf2, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS], hRef2⟩
              | cons st2 rest' =>
                  have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                    change checkSStmtsWF allowReturn ctx1.params ctx1.locals (st2 :: rest') = true
                    rw [hCtx1P, hCtx1L, ← hRest]; exact hWFRest
                  have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                    astL anf2 hRef2 hSafe2 rfl hWFRest'
                  dsimp only at hIH
                  simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                  exact hIH
      | deserializeState pre =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨hWFPre, hWFRest⟩ := hWF
          have hShP := lowerSExpr_shape ctx pre
          dsimp only at hShP
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil pre hWFPre
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hShP.2.1]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hShP.2.2.1]
          have hCtx1B : ctx1.bindings = (lowerSExpr ctx pre).2.bindings ++
              [⟨tempName (lowerSExpr ctx pre).2.nextTemp, .deserializeState (lowerSExpr ctx pre).1, none⟩] := by
            simp [ctx1, lowerSStmt, LowerCtx.emitFresh]
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvP : evalSExpr props uc cp ast pre with
          | error err =>
              simp only [hEvP] at hIHE
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, hIHE]
          | ok pv =>
              simp only [hEvP] at hIHE
              obtain ⟨anf1, hEvB1, hLkP, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
              simp only [Bind.bind, Except.bind]
              cases hAs : pv.asBytes? with
              | none =>
                  cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, hEvB1, evalBindingsPS, evalValuePS, hLkP, hAs]
              | some bytes =>
                  cases hDec : deserializeStateChecked props uc cp bytes with
                  | error err =>
                      cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, hEvB1, evalBindingsPS, evalValuePS, hLkP, hAs, hDec]
                  | ok decoded =>
                      simp only [Bind.bind, Except.bind]
                      let ast2 := decoded.foldl (fun st (nm, val) => st.setProp nm val) ast
                      let anf1d := decoded.foldl (fun st (nm, val) => st.setProp nm val) anf1
                      let anf2 := anf1d.addBinding (tempName (lowerSExpr ctx pre).2.nextTemp) (.vOpaque ByteArray.empty)
                      have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf2 := by
                        rw [hCtx1B, evalBindingsPS_append, hEvB1]
                        simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hLkP, hAs, hDec, anf1d, anf2]
                      have hR1 := sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                      have hSync := foldl_setProp_sync decoded ast anf1 hR1.propsEq
                      dsimp only at hSync
                      have hRef1d : SStateRefines ctx.params ctx.locals ast2 anf1d :=
                        { paramsEq := hSync.1.trans (hR1.paramsEq.trans hSync.2.2.2.1.symm)
                          propsEq := hSync.2.2.2.2.2.2
                          outputsEq := hSync.2.1.trans (hR1.outputsEq.trans hSync.2.2.2.2.1.symm)
                          localsEq := fun x hx => by
                            change Option.map Prod.snd (anf1d.bindings.find? _) = Option.map Prod.snd (ast2.locals.find? _)
                            rw [hSync.2.2.1, hSync.2.2.2.2.2.1]
                            exact hR1.localsEq x hx
                          noExtraLocal := fun x hx => by
                            change Option.map Prod.snd (ast2.locals.find? _) = none
                            rw [hSync.2.2.2.2.2.1]; exact hR1.noExtraLocal x hx
                          localsBound := fun x hx => by
                            change (Option.map Prod.snd (ast2.locals.find? _)).isSome = true
                            rw [hSync.2.2.2.2.2.1]; exact hR1.localsBound x hx }
                      have hRef2 : SStateRefines ctx1Nil.params ctx1Nil.locals ast2 anf2 := by
                        change SStateRefines ctx1.params ctx1.locals ast2 anf2
                        rw [hCtx1P, hCtx1L]
                        exact sStateRefines_addTemp _ (.vOpaque ByteArray.empty) hRef1d hSafeLoc
                      have hSafe2 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
                        change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                        rw [hCtx1L]; exact hSafeLoc
                      cases hRest : rest with
                      | nil =>
                          simp only [hDec, lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                          exact ⟨anf2, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS], hRef2⟩
                      | cons st2 rest' =>
                          have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                            change checkSStmtsWF allowReturn ctx1.params ctx1.locals (st2 :: rest') = true
                            rw [hCtx1P, hCtx1L, ← hRest]; exact hWFRest
                          have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                            ast2 anf2 hRef2 hSafe2 rfl hWFRest'
                          dsimp only at hIH
                          simp only [hDec, Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                          exact hIH
      | addOutput sats svs bindName =>
          subst hSt
          unfold checkSStmtsWF at hWF
          simp only [Bool.and_eq_true] at hWF
          obtain ⟨⟨hWFSat, hWFSvs⟩, hWFBind⟩ := hWF
          have hSh1 := lowerSExpr_shape ctx sats
          dsimp only at hSh1
          have hIH1 := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil sats hWFSat
          dsimp only at hIH1
          let satRef := (lowerSExpr ctx sats).1
          let ctxS := (lowerSExpr ctx sats).2
          have hSvsNil := lowerSExprs_from_nil ctxS svs
          dsimp only at hSvsNil
          let ctxSNil : LowerCtx := { ctxS with bindings := [] }
          have hSh2 := lowerSExprs_shape ctxSNil svs
          dsimp only at hSh2
          let outName : String :=
            match bindName with
            | none => tempName (lowerSExprs ctxS svs).2.nextTemp
            | some nm => nm
          have hCtx1P : ctx1.params = ctx.params := by
            cases bindName with
            | none =>
                change (lowerSExprs ctxS svs).2.params = ctx.params
                exact hSvsNil.2.2.1.trans (hSh2.2.1.trans hSh1.2.1)
            | some nm =>
                change (lowerSExprs ctxS svs).2.params = ctx.params
                exact hSvsNil.2.2.1.trans (hSh2.2.1.trans hSh1.2.1)
          have hCtx1L : ctx1.locals = match bindName with | none => ctx.locals | some nm => nm :: ctx.locals := by
            cases bindName with
            | none =>
                change (lowerSExprs ctxS svs).2.locals = ctx.locals
                exact hSvsNil.2.2.2.1.trans (hSh2.2.2.trans hSh1.2.2.1)
            | some nm =>
                change nm :: (lowerSExprs ctxS svs).2.locals = nm :: ctx.locals
                rw [hSvsNil.2.2.2.1.trans (hSh2.2.2.trans hSh1.2.2.1)]
          have hCtx1B : ctx1.bindings = ctxS.bindings ++ (lowerSExprs ctxSNil svs).2.bindings ++
              [⟨outName, .addOutput satRef (lowerSExprs ctxSNil svs).1 "", none⟩] := by
            cases bindName with
            | none =>
                simp [ctx1, lowerSStmt, LowerCtx.emitFresh, outName, satRef, ctxS, ctxSNil, hSvsNil.2.2.2.2, hSvsNil.1]
            | some nm =>
                simp [ctx1, lowerSStmt, LowerCtx.emitNamed, outName, satRef, ctxS, ctxSNil, hSvsNil.2.2.2.2, hSvsNil.1]
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvSat : evalSExpr props uc cp ast sats with
          | error err =>
              simp only [hEvSat] at hIH1
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, ctxS, hIH1]
          | ok satV =>
              simp only [hEvSat] at hIH1
              obtain ⟨anf1, hEvB1, hLkSat, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIH1
              have hRef1 : SStateRefines ctxSNil.params ctxSNil.locals ast anf1 := by
                have hP' : ctxSNil.params = ctx.params := hSh1.2.1
                have hL' : ctxSNil.locals = ctx.locals := hSh1.2.2.1
                rw [hP', hL']; exact sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
              have hSafe1 : ∀ x ∈ ctxSNil.locals, isSafeUserName x = true := by
                have hL' : ctxSNil.locals = ctx.locals := hSh1.2.2.1
                rw [hL']; exact hSafeLoc
              have hWFSvs1 : checkSExprsWF ctxSNil.params ctxSNil.locals svs = true := by
                have hP' : ctxSNil.params = ctx.params := hSh1.2.1
                have hL' : ctxSNil.locals = ctx.locals := hSh1.2.2.1
                rw [hP', hL']; exact hWFSvs
              have hIH2 := evalSExprs_lowerSExprs_eq props uc cp ms ctxSNil ast anf1 hRef1 hSafe1 rfl svs hWFSvs1
              dsimp only at hIH2
              simp only [Bind.bind, Except.bind]
              cases hEvSvs : evalSExprs props uc cp ast svs with
              | error err =>
                  simp only [hEvSvs] at hIH2
                  have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by
                    rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                    simp only [Bind.bind, Except.bind, hIH2]
                  cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
              | ok svVals =>
                  simp only [hEvSvs] at hIH2
                  obtain ⟨anf2, hEvB2, hMapSvs, hP2, hPr2, hOut2, hSf2, hTmp2⟩ := hIH2
                  have hLkSat2 : lookupRef anf2 satRef = .ok satV :=
                    lookupRef_of_shape_pres hSafeLoc hLkSat hP2 hPr2 hSf2 hTmp2
                  simp only [Bind.bind, Except.bind]
                  cases hNum : valueAsNum? satV with
                  | none =>
                      have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error (.typeError "addOutput satoshis expects int") := by
                        rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                        simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hMapSvs, hNum]
                      cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                  | some satI =>
                      cases hSer : serializeAddOutputValsChecked svVals (props.filter (fun p => !p.readonly)) ByteArray.empty with
                      | error err =>
                          have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by
                            rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                            simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hMapSvs, hNum, hSer]
                          cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                      | ok stateBytes =>
                          simp only [Bind.bind, Except.bind]
                          cases hOut : computeStateOutputChecked cp stateBytes satI with
                          | error err =>
                              have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by
                                rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                                simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hMapSvs, hNum, hSer, hOut]
                              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                          | ok outBytes =>
                              simp only [Bind.bind, Except.bind]
                              let ast3Base : SASTState := { ast with outputs := ast.outputs ++ [.state satI svVals] }
                              let ast3 : SASTState := match bindName with | some nm => ast3Base.setLocal nm (.vBytes outBytes) | none => ast3Base
                              let anf3 := ({ anf2 with outputs := anf2.outputs ++ [.state satI svVals] } : State).addBinding outName (.vBytes outBytes)
                              have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf3 := by
                                rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                                simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hMapSvs, hNum, hSer, hOut, anf3]
                              have hR2 : SStateRefines ctx.params ctx.locals ast anf2 :=
                                sStateRefines_pres hRef hSafeLoc (hP2.trans hP1) (hPr2.trans hPr1) (hOut2.trans hOut1)
                                  (fun x hx => (hSf2 x hx).trans (hSf1 x hx))
                              have hAfter :
                                  SStateRefines ctx1Nil.params ctx1Nil.locals ast3 anf3 ∧
                                  (∀ x ∈ ctx1Nil.locals, isSafeUserName x = true) ∧
                                  checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals rest = true := by
                                cases bindName with
                                | none =>
                                    dsimp only [outName, ast3, ast3Base] at hCtx1L ⊢
                                    refine ⟨?_, ?_, ?_⟩
                                    · change SStateRefines ctx1.params ctx1.locals ast3Base anf3
                                      rw [hCtx1P, hCtx1L]
                                      exact sStateRefines_addTemp _ (.vBytes outBytes) (sStateRefines_addOutput_aux _ hR2) hSafeLoc
                                    · change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                                      rw [hCtx1L]; exact hSafeLoc
                                    · change checkSStmtsWF allowReturn ctx1.params ctx1.locals rest = true
                                      rw [hCtx1P, hCtx1L]; exact hWFBind
                                | some nm =>
                                    dsimp only [outName, ast3, ast3Base] at hCtx1L hWFBind ⊢
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    obtain ⟨⟨⟨hSafeNm, hNotLoc⟩, _⟩, hWFRest⟩ := hWFBind
                                    refine ⟨?_, ?_, ?_⟩
                                    · change SStateRefines ctx1.params ctx1.locals (ast3Base.setLocal nm (.vBytes outBytes)) anf3
                                      rw [hCtx1P, hCtx1L]
                                      exact sStateRefines_addNamedLocal nm (.vBytes outBytes) hNotLoc (sStateRefines_addOutput_aux _ hR2)
                                    · intro x hx
                                      change x ∈ ctx1.locals at hx
                                      rw [hCtx1L, List.mem_cons] at hx
                                      rcases hx with rfl | hx'
                                      · exact hSafeNm
                                      · exact hSafeLoc x hx'
                                    · change checkSStmtsWF allowReturn ctx1.params ctx1.locals rest = true
                                      rw [hCtx1P, hCtx1L]; exact hWFRest
                              obtain ⟨hRef3, hSafe3, hWFRest3⟩ := hAfter
                              cases hRest : rest with
                              | nil =>
                                  simp only [lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                                  exact ⟨anf3, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS],
                                    by cases bindName <;> exact hRef3⟩
                              | cons st2 rest' =>
                                  have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                                    rw [← hRest]; exact hWFRest3
                                  have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                                    ast3 anf3 hRef3 hSafe3 rfl hWFRest'
                                  dsimp only at hIH
                                  simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                                  cases bindName <;> exact hIH
      | addRawOutput sats sb bindName =>
          subst hSt
          unfold checkSStmtsWF at hWF
          simp only [Bool.and_eq_true] at hWF
          obtain ⟨⟨hWFSat, hWFSb⟩, hWFBind⟩ := hWF
          have hSh1 := lowerSExpr_shape ctx sats
          dsimp only at hSh1
          have hIH1 := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil sats hWFSat
          dsimp only at hIH1
          let satRef := (lowerSExpr ctx sats).1
          let ctxS := (lowerSExpr ctx sats).2
          have hSbNil := lowerSExpr_from_nil ctxS sb
          dsimp only at hSbNil
          let ctxSNil : LowerCtx := { ctxS with bindings := [] }
          have hSh2 := lowerSExpr_shape ctxSNil sb
          dsimp only at hSh2
          let outName : String :=
            match bindName with
            | none => tempName (lowerSExpr ctxS sb).2.nextTemp
            | some nm => nm
          have hCtx1P : ctx1.params = ctx.params := by
            cases bindName with
            | none =>
                change (lowerSExpr ctxS sb).2.params = ctx.params
                exact hSbNil.2.2.1.trans (hSh2.2.1.trans hSh1.2.1)
            | some nm =>
                change (lowerSExpr ctxS sb).2.params = ctx.params
                exact hSbNil.2.2.1.trans (hSh2.2.1.trans hSh1.2.1)
          have hCtx1L : ctx1.locals = match bindName with | none => ctx.locals | some nm => nm :: ctx.locals := by
            cases bindName with
            | none =>
                change (lowerSExpr ctxS sb).2.locals = ctx.locals
                exact hSbNil.2.2.2.1.trans (hSh2.2.2.1.trans hSh1.2.2.1)
            | some nm =>
                change nm :: (lowerSExpr ctxS sb).2.locals = nm :: ctx.locals
                rw [hSbNil.2.2.2.1.trans (hSh2.2.2.1.trans hSh1.2.2.1)]
          have hCtx1B : ctx1.bindings = ctxS.bindings ++ (lowerSExpr ctxSNil sb).2.bindings ++
              [⟨outName, .addRawOutput satRef (lowerSExpr ctxSNil sb).1, none⟩] := by
            cases bindName with
            | none =>
                simp [ctx1, lowerSStmt, LowerCtx.emitFresh, outName, satRef, ctxS, ctxSNil, hSbNil.2.2.2.2, hSbNil.1]
            | some nm =>
                simp [ctx1, lowerSStmt, LowerCtx.emitNamed, outName, satRef, ctxS, ctxSNil, hSbNil.2.2.2.2, hSbNil.1]
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvSat : evalSExpr props uc cp ast sats with
          | error err =>
              simp only [hEvSat] at hIH1
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, ctxS, hIH1]
          | ok satV =>
              simp only [hEvSat] at hIH1
              obtain ⟨anf1, hEvB1, hLkSat, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIH1
              have hRef1 : SStateRefines ctxSNil.params ctxSNil.locals ast anf1 := by
                have hP' : ctxSNil.params = ctx.params := hSh1.2.1
                have hL' : ctxSNil.locals = ctx.locals := hSh1.2.2.1
                rw [hP', hL']; exact sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
              have hSafe1 : ∀ x ∈ ctxSNil.locals, isSafeUserName x = true := by
                have hL' : ctxSNil.locals = ctx.locals := hSh1.2.2.1
                rw [hL']; exact hSafeLoc
              have hWFSb1 : checkSExprWF ctxSNil.params ctxSNil.locals sb = true := by
                have hP' : ctxSNil.params = ctx.params := hSh1.2.1
                have hL' : ctxSNil.locals = ctx.locals := hSh1.2.2.1
                rw [hP', hL']; exact hWFSb
              have hIH2 := evalSExpr_lowerSExpr_eq props uc cp ms ctxSNil ast anf1 hRef1 hSafe1 rfl sb hWFSb1
              dsimp only at hIH2
              simp only [Bind.bind, Except.bind]
              cases hEvSb : evalSExpr props uc cp ast sb with
              | error err =>
                  simp only [hEvSb] at hIH2
                  have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by
                    rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                    simp only [Bind.bind, Except.bind, hIH2]
                  cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
              | ok scrV =>
                  simp only [hEvSb] at hIH2
                  obtain ⟨anf2, hEvB2, hLkSb, hP2, hPr2, hOut2, hSf2, hTmp2, _⟩ := hIH2
                  have hLkSat2 : lookupRef anf2 satRef = .ok satV :=
                    lookupRef_of_shape_pres hSafeLoc hLkSat hP2 hPr2 hSf2 hTmp2
                  simp only [Bind.bind, Except.bind]
                  cases hNum : valueAsNum? satV with
                  | none =>
                      have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error (.typeError "addRawOutput expects int and bytes") := by
                        rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                        simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSb, hNum]
                      cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                  | some satI =>
                      cases hScr : valueAsBytesNum? scrV with
                      | none =>
                          have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error (.typeError "addRawOutput expects int and bytes") := by
                            rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                            simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSb, hNum, hScr]
                          cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                      | some scrBytes =>
                          cases hOut : buildRawOutputChecked satI scrBytes with
                          | error err =>
                              have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by
                                rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                                simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSb, hNum, hScr, hOut]
                              cases rest <;> simp [hOut, Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                          | ok outBytes =>
                              simp only [Bind.bind, Except.bind]
                              let ast3Base : SASTState := { ast with outputs := ast.outputs ++ [.rawScript satI scrBytes] }
                              let ast3 : SASTState := match bindName with | some nm => ast3Base.setLocal nm (.vBytes outBytes) | none => ast3Base
                              let anf3 := ({ anf2 with outputs := anf2.outputs ++ [.rawScript satI scrBytes] } : State).addBinding outName (.vBytes outBytes)
                              have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf3 := by
                                rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                                simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSb, hNum, hScr, hOut, anf3]
                              have hR2 : SStateRefines ctx.params ctx.locals ast anf2 :=
                                sStateRefines_pres hRef hSafeLoc (hP2.trans hP1) (hPr2.trans hPr1) (hOut2.trans hOut1)
                                  (fun x hx => (hSf2 x hx).trans (hSf1 x hx))
                              have hAfter :
                                  SStateRefines ctx1Nil.params ctx1Nil.locals ast3 anf3 ∧
                                  (∀ x ∈ ctx1Nil.locals, isSafeUserName x = true) ∧
                                  checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals rest = true := by
                                cases bindName with
                                | none =>
                                    dsimp only [outName, ast3, ast3Base] at hCtx1L ⊢
                                    refine ⟨?_, ?_, ?_⟩
                                    · change SStateRefines ctx1.params ctx1.locals ast3Base anf3
                                      rw [hCtx1P, hCtx1L]
                                      exact sStateRefines_addTemp _ (.vBytes outBytes) (sStateRefines_addOutput_aux _ hR2) hSafeLoc
                                    · change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                                      rw [hCtx1L]; exact hSafeLoc
                                    · change checkSStmtsWF allowReturn ctx1.params ctx1.locals rest = true
                                      rw [hCtx1P, hCtx1L]; exact hWFBind
                                | some nm =>
                                    dsimp only [outName, ast3, ast3Base] at hCtx1L hWFBind ⊢
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    obtain ⟨⟨⟨hSafeNm, hNotLoc⟩, _⟩, hWFRest⟩ := hWFBind
                                    refine ⟨?_, ?_, ?_⟩
                                    · change SStateRefines ctx1.params ctx1.locals (ast3Base.setLocal nm (.vBytes outBytes)) anf3
                                      rw [hCtx1P, hCtx1L]
                                      exact sStateRefines_addNamedLocal nm (.vBytes outBytes) hNotLoc (sStateRefines_addOutput_aux _ hR2)
                                    · intro x hx
                                      change x ∈ ctx1.locals at hx
                                      rw [hCtx1L, List.mem_cons] at hx
                                      rcases hx with rfl | hx'
                                      · exact hSafeNm
                                      · exact hSafeLoc x hx'
                                    · change checkSStmtsWF allowReturn ctx1.params ctx1.locals rest = true
                                      rw [hCtx1P, hCtx1L]; exact hWFRest
                              obtain ⟨hRef3, hSafe3, hWFRest3⟩ := hAfter
                              cases hRest : rest with
                              | nil =>
                                  simp only [hOut, lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                                  exact ⟨anf3, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS],
                                    by cases bindName <;> exact hRef3⟩
                              | cons st2 rest' =>
                                  have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                                    rw [← hRest]; exact hWFRest3
                                  have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                                    ast3 anf3 hRef3 hSafe3 rfl hWFRest'
                                  dsimp only at hIH
                                  simp only [hOut, Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                                  cases bindName <;> exact hIH
      | addDataOutput sats sb bindName =>
          subst hSt
          unfold checkSStmtsWF at hWF
          simp only [Bool.and_eq_true] at hWF
          obtain ⟨⟨hWFSat, hWFSb⟩, hWFBind⟩ := hWF
          have hSh1 := lowerSExpr_shape ctx sats
          dsimp only at hSh1
          have hIH1 := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil sats hWFSat
          dsimp only at hIH1
          let satRef := (lowerSExpr ctx sats).1
          let ctxS := (lowerSExpr ctx sats).2
          have hSbNil := lowerSExpr_from_nil ctxS sb
          dsimp only at hSbNil
          let ctxSNil : LowerCtx := { ctxS with bindings := [] }
          have hSh2 := lowerSExpr_shape ctxSNil sb
          dsimp only at hSh2
          let outName : String :=
            match bindName with
            | none => tempName (lowerSExpr ctxS sb).2.nextTemp
            | some nm => nm
          have hCtx1P : ctx1.params = ctx.params := by
            cases bindName with
            | none =>
                change (lowerSExpr ctxS sb).2.params = ctx.params
                exact hSbNil.2.2.1.trans (hSh2.2.1.trans hSh1.2.1)
            | some nm =>
                change (lowerSExpr ctxS sb).2.params = ctx.params
                exact hSbNil.2.2.1.trans (hSh2.2.1.trans hSh1.2.1)
          have hCtx1L : ctx1.locals = match bindName with | none => ctx.locals | some nm => nm :: ctx.locals := by
            cases bindName with
            | none =>
                change (lowerSExpr ctxS sb).2.locals = ctx.locals
                exact hSbNil.2.2.2.1.trans (hSh2.2.2.1.trans hSh1.2.2.1)
            | some nm =>
                change nm :: (lowerSExpr ctxS sb).2.locals = nm :: ctx.locals
                rw [hSbNil.2.2.2.1.trans (hSh2.2.2.1.trans hSh1.2.2.1)]
          have hCtx1B : ctx1.bindings = ctxS.bindings ++ (lowerSExpr ctxSNil sb).2.bindings ++
              [⟨outName, .addDataOutput satRef (lowerSExpr ctxSNil sb).1, none⟩] := by
            cases bindName with
            | none =>
                simp [ctx1, lowerSStmt, LowerCtx.emitFresh, outName, satRef, ctxS, ctxSNil, hSbNil.2.2.2.2, hSbNil.1]
            | some nm =>
                simp [ctx1, lowerSStmt, LowerCtx.emitNamed, outName, satRef, ctxS, ctxSNil, hSbNil.2.2.2.2, hSbNil.1]
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvSat : evalSExpr props uc cp ast sats with
          | error err =>
              simp only [hEvSat] at hIH1
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hCtx1B, ctxS, hIH1]
          | ok satV =>
              simp only [hEvSat] at hIH1
              obtain ⟨anf1, hEvB1, hLkSat, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIH1
              have hRef1 : SStateRefines ctxSNil.params ctxSNil.locals ast anf1 := by
                have hP' : ctxSNil.params = ctx.params := hSh1.2.1
                have hL' : ctxSNil.locals = ctx.locals := hSh1.2.2.1
                rw [hP', hL']; exact sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
              have hSafe1 : ∀ x ∈ ctxSNil.locals, isSafeUserName x = true := by
                have hL' : ctxSNil.locals = ctx.locals := hSh1.2.2.1
                rw [hL']; exact hSafeLoc
              have hWFSb1 : checkSExprWF ctxSNil.params ctxSNil.locals sb = true := by
                have hP' : ctxSNil.params = ctx.params := hSh1.2.1
                have hL' : ctxSNil.locals = ctx.locals := hSh1.2.2.1
                rw [hP', hL']; exact hWFSb
              have hIH2 := evalSExpr_lowerSExpr_eq props uc cp ms ctxSNil ast anf1 hRef1 hSafe1 rfl sb hWFSb1
              dsimp only at hIH2
              simp only [Bind.bind, Except.bind]
              cases hEvSb : evalSExpr props uc cp ast sb with
              | error err =>
                  simp only [hEvSb] at hIH2
                  have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by
                    rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                    simp only [Bind.bind, Except.bind, hIH2]
                  cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
              | ok scrV =>
                  simp only [hEvSb] at hIH2
                  obtain ⟨anf2, hEvB2, hLkSb, hP2, hPr2, hOut2, hSf2, hTmp2, _⟩ := hIH2
                  have hLkSat2 : lookupRef anf2 satRef = .ok satV :=
                    lookupRef_of_shape_pres hSafeLoc hLkSat hP2 hPr2 hSf2 hTmp2
                  simp only [Bind.bind, Except.bind]
                  cases hNum : valueAsNum? satV with
                  | none =>
                      have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error (.typeError "addDataOutput expects int and bytes") := by
                        rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                        simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSb, hNum]
                      cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                  | some satI =>
                      cases hScr : valueAsBytesNum? scrV with
                      | none =>
                          have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error (.typeError "addDataOutput expects int and bytes") := by
                            rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                            simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSb, hNum, hScr]
                          cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                      | some scrBytes =>
                          cases hOut : buildRawOutputChecked satI scrBytes with
                          | error err =>
                              have hEvErr : evalBindingsPS props uc cp ms anf ctx1.bindings = .error err := by
                                rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                                simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSb, hNum, hScr, hOut]
                              cases rest <;> simp [hOut, Bind.bind, Except.bind, evalBindingsPS_append, hEvErr]
                          | ok outBytes =>
                              simp only [Bind.bind, Except.bind]
                              let ast3Base : SASTState := { ast with outputs := ast.outputs ++ [.dataOnly satI scrBytes] }
                              let ast3 : SASTState := match bindName with | some nm => ast3Base.setLocal nm (.vBytes outBytes) | none => ast3Base
                              let anf3 := ({ anf2 with outputs := anf2.outputs ++ [.dataOnly satI scrBytes] } : State).addBinding outName (.vBytes outBytes)
                              have hEvSt : evalBindingsPS props uc cp ms anf ctx1.bindings = .ok anf3 := by
                                rw [hCtx1B, evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                                simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSb, hNum, hScr, hOut, anf3]
                              have hR2 : SStateRefines ctx.params ctx.locals ast anf2 :=
                                sStateRefines_pres hRef hSafeLoc (hP2.trans hP1) (hPr2.trans hPr1) (hOut2.trans hOut1)
                                  (fun x hx => (hSf2 x hx).trans (hSf1 x hx))
                              have hAfter :
                                  SStateRefines ctx1Nil.params ctx1Nil.locals ast3 anf3 ∧
                                  (∀ x ∈ ctx1Nil.locals, isSafeUserName x = true) ∧
                                  checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals rest = true := by
                                cases bindName with
                                | none =>
                                    dsimp only [outName, ast3, ast3Base] at hCtx1L ⊢
                                    refine ⟨?_, ?_, ?_⟩
                                    · change SStateRefines ctx1.params ctx1.locals ast3Base anf3
                                      rw [hCtx1P, hCtx1L]
                                      exact sStateRefines_addTemp _ (.vBytes outBytes) (sStateRefines_addOutput_aux _ hR2) hSafeLoc
                                    · change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                                      rw [hCtx1L]; exact hSafeLoc
                                    · change checkSStmtsWF allowReturn ctx1.params ctx1.locals rest = true
                                      rw [hCtx1P, hCtx1L]; exact hWFBind
                                | some nm =>
                                    dsimp only [outName, ast3, ast3Base] at hCtx1L hWFBind ⊢
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    obtain ⟨⟨⟨hSafeNm, hNotLoc⟩, _⟩, hWFRest⟩ := hWFBind
                                    refine ⟨?_, ?_, ?_⟩
                                    · change SStateRefines ctx1.params ctx1.locals (ast3Base.setLocal nm (.vBytes outBytes)) anf3
                                      rw [hCtx1P, hCtx1L]
                                      exact sStateRefines_addNamedLocal nm (.vBytes outBytes) hNotLoc (sStateRefines_addOutput_aux _ hR2)
                                    · intro x hx
                                      change x ∈ ctx1.locals at hx
                                      rw [hCtx1L, List.mem_cons] at hx
                                      rcases hx with rfl | hx'
                                      · exact hSafeNm
                                      · exact hSafeLoc x hx'
                                    · change checkSStmtsWF allowReturn ctx1.params ctx1.locals rest = true
                                      rw [hCtx1P, hCtx1L]; exact hWFRest
                              obtain ⟨hRef3, hSafe3, hWFRest3⟩ := hAfter
                              cases hRest : rest with
                              | nil =>
                                  simp only [hOut, lowerSStmts, evalBindingsPS_append, hEvSt, Bind.bind, Except.bind]
                                  exact ⟨anf3, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS],
                                    by cases bindName <;> exact hRef3⟩
                              | cons st2 rest' =>
                                  have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                                    rw [← hRest]; exact hWFRest3
                                  have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                                    ast3 anf3 hRef3 hSafe3 rfl hWFRest'
                                  dsimp only at hIH
                                  simp only [hOut, Bind.bind, Except.bind, evalBindingsPS_append, hEvSt]
                                  cases bindName <;> exact hIH
      | exprStmt e =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨hWFE, hWFRest⟩ := hWF
          have hSh := lowerSExpr_shape ctx e
          dsimp only at hSh
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil e hWFE
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := hSh.2.1
          have hCtx1L : ctx1.locals = ctx.locals := hSh.2.2.1
          rw [evalSStmts_cons_eq, hTailEq, hParamsEq, hLocalsEq]
          unfold evalSStmt; dsimp only
          cases hEvE : evalSExpr props uc cp ast e with
          | error err =>
              rw [hEvE] at hIHE
              cases rest <;> simp [Bind.bind, Except.bind, evalBindingsPS_append, ctx1, lowerSStmt, hIHE]
          | ok v =>
              rw [hEvE] at hIHE
              obtain ⟨anf1, hEvB1, _, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
              have hRef1 : SStateRefines ctx1Nil.params ctx1Nil.locals ast anf1 := by
                change SStateRefines ctx1.params ctx1.locals ast anf1
                rw [hCtx1P, hCtx1L]; exact sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
              have hSafe1 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
                change ∀ x ∈ ctx1.locals, isSafeUserName x = true
                rw [hCtx1L]; exact hSafeLoc
              cases hRest : rest with
              | nil =>
                  simp only [lowerSStmts, evalBindingsPS_append, ctx1, lowerSStmt, hEvB1, Bind.bind, Except.bind]
                  exact ⟨anf1, by rw [show ctx1Nil.bindings = [] from rfl, evalBindingsPS], hRef1⟩
              | cons st2 rest' =>
                  have hWFRest' : checkSStmtsWF allowReturn ctx1Nil.params ctx1Nil.locals (st2 :: rest') = true := by
                    change checkSStmtsWF allowReturn ctx1.params ctx1.locals (st2 :: rest') = true
                    rw [hCtx1P, hCtx1L, ← hRest]; exact hWFRest
                  have hIH := evalSStmts_lowerSStmts_eq props uc cp ms (st2 :: rest') allowReturn ctx1Nil
                    ast anf1 hRef1 hSafe1 rfl hWFRest'
                  dsimp only at hIH
                  simp only [Bind.bind, Except.bind, evalBindingsPS_append, ctx1, lowerSStmt, hEvB1]
                  exact hIH
      | returnStmt e =>
          subst hSt
          cases hRest : rest with
          | cons _ _ => rw [hRest] at hWF; simp [checkSStmtsWF] at hWF
          | nil =>
              rw [hRest] at hWF
              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
              obtain ⟨_, hWFE⟩ := hWF
              have hSh := lowerSExpr_shape ctx e
              dsimp only at hSh
              have hIHE := evalSExpr_lowerSExpr_eq props uc cp ms ctx ast anf hRef hSafeLoc hNil e hWFE
              dsimp only at hIHE
              simp only [lowerSStmts, evalSStmts, evalSStmt]
              cases hEvE : evalSExpr props uc cp ast e with
              | error err =>
                  simp only [hEvE] at hIHE
                  simp only [Bind.bind, Except.bind]
                  unfold lowerSStmt; dsimp only; split
                  · exact hIHE
                  · simp [LowerCtx.emitFresh, evalBindingsPS_append, hIHE, Bind.bind, Except.bind]
              | ok v =>
                  simp only [hEvE] at hIHE
                  obtain ⟨anf1, hEvB1, hLkE, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
                  have hR1 := sStateRefines_pres hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                  simp only [Bind.bind, Except.bind]
                  unfold lowerSStmt; dsimp only; split
                  · rw [hSh.2.1, hSh.2.2.1]; exact ⟨anf1, hEvB1, hR1⟩
                  · simp only [LowerCtx.emitFresh, hSh.2.1, hSh.2.2.1]
                    refine ⟨anf1.addBinding (tempName (lowerSExpr ctx e).2.nextTemp) v, ?_,
                      sStateRefines_addTemp _ v hR1 hSafeLoc⟩
                    simp [evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkE, Bind.bind, Except.bind, Pure.pure, Except.pure]
termination_by ss => (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.left; rw [hRest]; simp only [List.cons.sizeOf_spec]; omega)
    | (apply Prod.Lex.left; rw [hSt]; simp only [SStmt.ifStmt.sizeOf_spec, SStmt.forLoop.sizeOf_spec]; omega)
    | (apply Prod.Lex.right; omega))

theorem runSForLoop_lowerSLoop_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (ms : List ANFMethod)
    (body : List SStmt) :
    ∀ (k : Nat) (iv : String) (step : Int) (nextT : Nat) (params locals : List String)
      (cur : Int) (ast : SASTState) (anf : State),
      SStateRefines params locals ast anf →
      (∀ x ∈ locals, isSafeUserName x = true) →
      checkSStmtsWF false (iv :: params) locals body = true →
      let bCtx := lowerSStmts { nextTemp := nextT, params := iv :: params, locals, bindings := [] } body
      match runSForLoop props uc cp iv body k ast cur step with
      | .error err => runLoopPS props uc cp ms iv bCtx.bindings k anf cur step = .error err
      | .ok ast' =>
          ∃ anf',
            runLoopPS props uc cp ms iv bCtx.bindings k anf cur step = .ok anf' ∧
            SStateRefines params locals ast' anf'
  | 0, _, _, _, _, _, _, ast, anf, hRef, _, _ => by
      simp only [runSForLoop, runLoopPS]
      exact ⟨anf, rfl, hRef⟩
  | k + 1, iv, step, nextT, params, locals, cur, ast, anf, hRef, hSafeLoc, hWFBody => by
      let bInit : LowerCtx := { nextTemp := nextT, params := iv :: params, locals, bindings := [] }
      let bCtx := lowerSStmts bInit body
      let astW : SASTState := { ast with params := (iv, .vBigint cur) :: ast.params }
      let anfW : State := { anf with params := (iv, .vBigint cur) :: anf.params }
      have hRefW : SStateRefines (iv :: params) locals astW anfW :=
        { paramsEq := by simp [astW, anfW, hRef.paramsEq]
          propsEq := hRef.propsEq
          outputsEq := hRef.outputsEq
          localsEq := hRef.localsEq
          noExtraLocal := hRef.noExtraLocal
          localsBound := hRef.localsBound }
      have hBody := evalSStmts_lowerSStmts_eq props uc cp ms body false bInit astW anfW hRefW hSafeLoc rfl hWFBody
      dsimp only at hBody
      unfold runSForLoop runLoopPS
      dsimp only
      cases hEvB : evalSStmts props uc cp astW body with
      | error err =>
          rw [hEvB] at hBody
          simp [Bind.bind, Except.bind, astW, anfW, bInit, bCtx, hBody]
      | ok pB =>
          rcases pB with ⟨_, astNext⟩
          rw [hEvB] at hBody
          obtain ⟨anfNext, hEvBN, hRefN⟩ := hBody
          have hSubB : ∀ x ∈ locals, x ∈ bCtx.locals := (lowerSStmts_shape bInit body).2.2
          have hRefN' : SStateRefines (iv :: params) bCtx.locals astNext anfNext := by
            have hPb : bCtx.params = iv :: params := (lowerSStmts_shape bInit body).2.1
            rw [← hPb]; exact hRefN
          have hRefRest := sStateRefines_restoreScope hSubB hRefW hRefN'
          let astStrip : SASTState := { astNext.restoreScope astW with params := (astNext.restoreScope astW).params.filter (·.fst != iv) }
          let anfStrip : State := { anfNext with params := anfNext.params.filter (·.fst != iv) }
          have hRefStrip : SStateRefines params locals astStrip anfStrip :=
            { paramsEq := by simp [astStrip, anfStrip, hRefRest.paramsEq]
              propsEq := hRefRest.propsEq
              outputsEq := hRefRest.outputsEq
              localsEq := hRefRest.localsEq
              noExtraLocal := hRefRest.noExtraLocal
              localsBound := hRefRest.localsBound }
          have hRec := runSForLoop_lowerSLoop_eq props uc cp ms body k iv step nextT params locals
            (cur + step) astStrip anfStrip hRefStrip hSafeLoc hWFBody
          dsimp only at hRec
          simp only [Bind.bind, Except.bind, astW, anfW, bInit, bCtx, hEvBN, astStrip, anfStrip] at hRec ⊢
          exact hRec
termination_by k => (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.right; omega))
end

/-- Top-level stateful AST → ANF semantic agreement: for any well-formed
`SContractAST` and any method `m ∈ c.methods`, direct stateful AST evaluation
(`evalStatefulMethodAST`) accepts iff `ANF.Eval.evalBindingsPS` of
`(lowerStatefulMethod m).body` accepts! -/
theorem evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq
    (c : SContractAST) (hWF : checkSContractASTWF c = true)
    (m : SMethodAST) (hMem : m ∈ c.methods)
    (uc : Bool) (cp : ByteArray) (initialAnf : State) :
    (evalStatefulMethodAST c uc cp m initialAnf.params initialAnf.props initialAnf.outputs).toOption.isSome =
      (evalBindingsPS c.properties uc cp (lowerStatefulContract c).methods
        initialAnf (lowerStatefulMethod m).body).toOption.isSome := by
  simp only [checkSContractASTWF, Bool.and_eq_true, List.all_eq_true] at hWF
  have hM := hWF.2 m hMem
  simp only [checkSMethodASTWF, Bool.and_eq_true] at hM
  let effParams := effectiveStatefulParams m
  let initCtx : LowerCtx := { nextTemp := 0, params := effParams.map (·.name), locals := [], bindings := [] }
  let ast0 : SASTState := { params := initialAnf.params, props := initialAnf.props, locals := [], outputs := initialAnf.outputs }
  have hRef0 : SStateRefines initCtx.params initCtx.locals ast0 initialAnf :=
    { paramsEq := rfl
      propsEq := rfl
      outputsEq := rfl
      localsEq := fun _ h => nomatch h
      noExtraLocal := fun _ _ => rfl
      localsBound := fun _ h => nomatch h }
  have hMain := evalSStmts_lowerSStmts_eq c.properties uc cp (lowerStatefulContract c).methods
    (expandStatefulBody m) (!m.isPublic) initCtx ast0 initialAnf hRef0 (fun _ h => nomatch h) rfl hM.2
  dsimp only at hMain
  unfold evalStatefulMethodAST lowerStatefulMethod
  dsimp only
  cases hAst : evalSStmts c.properties uc cp ast0 (expandStatefulBody m) with
  | error err =>
      simp only [hAst] at hMain
      dsimp only [initCtx, effParams] at hMain
      simp only [hMain, Except.toOption, Option.isSome_none]
  | ok res =>
      rcases res with ⟨_, ast'⟩
      simp only [hAst] at hMain
      obtain ⟨anf', hAnf, _⟩ := hMain
      dsimp only [initCtx, effParams] at hAnf
      simp only [hAnf, Except.toOption, Option.isSome_some]

/-! ## 6. Full-Stack `Stateful AST → Bitcoin Script` End-to-End Theorems (Zero Axioms) -/

private theorem lowerStatefulContract_public_filter (c : SContractAST) :
    (lowerStatefulContract c).methods.filter (·.isPublic) =
      (c.methods.filter (·.isPublic)).map lowerStatefulMethod := by
  unfold lowerStatefulContract
  induction c.methods with
  | nil => rfl
  | cons m rest ih =>
      simp only [List.map_cons, List.filter_cons]
      have hPub : (lowerStatefulMethod m).isPublic = m.isPublic := rfl
      rw [hPub]
      cases m.isPublic <;> simp [ih]

private theorem lowerStatefulContract_public_single (c : SContractAST) (m : SMethodAST)
    (hPub : c.methods.filter (·.isPublic) = [m]) :
    (lowerStatefulContract c).methods.filter (·.isPublic) = [lowerStatefulMethod m] ∧
    m ∈ c.methods := by
  refine ⟨by rw [lowerStatefulContract_public_filter, hPub]; rfl, ?_⟩
  have : m ∈ c.methods.filter (·.isPublic) := by rw [hPub]; simp
  exact (List.mem_filter.mp this).1

private theorem acceptAgrees_of_isSome_eq_sfe {α β : Type}
    {r1 : EvalResult α} {r2 : EvalResult β} {stk : EvalResult StackState}
    (hEq : r1.toOption.isSome = r2.toOption.isSome)
    (hBase : acceptAgrees r2 stk) :
    acceptAgrees r1 stk := by
  unfold acceptAgrees at hBase ⊢
  rw [hEq]; exact hBase

/-- **Wave 14 Headline Theorem 1 (Fold-OFF, Single-Method Stateful Low-S):**
Full-stack `Stateful AST → ANF → Stack → Peephole → Emit → Parse → Execute` soundness.
Parameterized ONLY on `PushTxOracleConsistent`. Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem ast_to_script_stateful_acceptAgrees_lowS
    (c : SContractAST) (m : SMethodAST) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hWF : checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : compSimStatefulLowSVerifiedB (lowerStatefulContract c) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethod m).body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams m) = some Γ0)
    (hComp : Pipeline.compileSafe (lowerStatefulContract c) = .ok bytes)
    (hOracle : PushTxOracleConsistent (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract c) (lowerStatefulMethod m)
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethod m))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethod m))
        codePart m initialAnf.params initialAnf.props initialAnf.outputs)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨hPubL, hMem⟩ := lowerStatefulContract_public_single c m hPub
  have hBase := compileSafe_compSim_stateful_acceptAgrees_lowS
    (lowerStatefulContract c) (lowerStatefulMethod m) Γ0 codePart bytes sp initialAnf initialStack
    hVer hPubL hSplit hΓ0 hComp hOracle hEntry
  exact acceptAgrees_of_isSome_eq_sfe
    (evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF m hMem
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethod m))
      codePart initialAnf)
    hBase

/-- **Wave 14 Headline Theorem 2 (Fold-ON, Single-Method Stateful Low-S):**
Full-stack `Stateful AST → ANF → ConstantFold → Stack → Peephole → Emit → Parse → Execute` soundness.
Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem ast_to_script_foldOn_stateful_acceptAgrees_lowS
    (c : SContractAST) (m : SMethodAST) (mFold : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hWF : checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hPrune : checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hVer : compSimStatefulLowSVerifiedB (foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hPubF : (foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic) = [mFold])
    (hSplit : splitStatefulBody mFold.body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams m) = some Γ0)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune (lowerStatefulContract c)) = .ok bytes)
    (hOracle : PushTxOracleConsistent (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (foldConstantsAndPrune (lowerStatefulContract c)) mFold
      (methodUsesCodePart (foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties mFold)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties mFold)
        codePart m initialAnf.params initialAnf.props initialAnf.outputs)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨hPubL, hMem⟩ := lowerStatefulContract_public_single c m hPub
  have hBase := compileSafe_foldOn_compSim_stateful_acceptAgrees_lowS
    (lowerStatefulContract c) (lowerStatefulMethod m) mFold Γ0 codePart bytes sp initialAnf initialStack
    hPrune hVer hPubL hPubF hSplit hΓ0 hComp hOracle hEntry
  exact acceptAgrees_of_isSome_eq_sfe
    (evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF m hMem
      (methodUsesCodePart (foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties mFold)
      codePart initialAnf)
    hBase

/-- **Wave 14 Headline Theorem 3 (Fold-OFF, Multi-Method Stateful Dispatch Low-S):**
Full-stack `Stateful AST → ANF → Stack → Peephole → Emit → Parse → Execute` soundness.
Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem ast_to_script_statefulDispatch_acceptAgrees_lowS
    (c : SContractAST) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hWF : checkSContractASTWF c = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract c) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract c) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethod ((c.methods.filter (·.isPublic))[sel]'hSel)).body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)) = some Γ0)
    (hOracle : PushTxOracleConsistent (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract c)
      (lowerStatefulMethod ((c.methods.filter (·.isPublic))[sel]'hSel))
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties
        (lowerStatefulMethod ((c.methods.filter (·.isPublic))[sel]'hSel)))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (lowerStatefulContract c).methods c.properties
          (lowerStatefulMethod ((c.methods.filter (·.isPublic))[sel]'hSel)))
        codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
        initialAnf.params initialAnf.props initialAnf.outputs)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelL : sel < ((lowerStatefulContract c).methods.filter (·.isPublic)).length := by
    rw [lowerStatefulContract_public_filter, List.length_map]; exact hSel
  have hGetL : ((lowerStatefulContract c).methods.filter (·.isPublic))[sel]'hSelL =
      lowerStatefulMethod ((c.methods.filter (·.isPublic))[sel]'hSel) := by
    simp only [lowerStatefulContract_public_filter, List.getElem_map]
  have hMem : ((c.methods.filter (·.isPublic))[sel]'hSel) ∈ c.methods :=
    (List.mem_filter.mp (List.getElem_mem hSel)).1
  have hBase := compileSafe_compSim_statefulDispatch_acceptAgrees_lowS
    (lowerStatefulContract c) bytes sel hSelL Γ0 codePart sp initialAnf initialStack
    hVer hComp (by rw [hGetL]; exact hSplit) (by rw [hGetL]; exact hΓ0) hOracle
    (by rw [hGetL]; exact hEntry)
  rw [hGetL] at hBase
  exact acceptAgrees_of_isSome_eq_sfe
    (evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF _ hMem
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties
        (lowerStatefulMethod ((c.methods.filter (·.isPublic))[sel]'hSel)))
      codePart initialAnf)
    hBase

/-- **Wave 14 Headline Theorem 4 (Fold-ON, Multi-Method Stateful Dispatch Low-S):**
Full-stack `Stateful AST → ANF → ConstantFold → Stack → Peephole → Emit → Parse → Execute` soundness.
Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem ast_to_script_foldOn_statefulDispatch_acceptAgrees_lowS
    (c : SContractAST) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hWF : checkSContractASTWF c = true)
    (hPrune : checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hVer : compSimStatefulDispatchVerifiedB (foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune (lowerStatefulContract c)) = .ok bytes)
    (hSplit : splitStatefulBody
      (((foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length _ hPrune, lowerStatefulContract_public_filter, List.length_map]
        exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)) = some Γ0)
    (hOracle : PushTxOracleConsistent (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (foldConstantsAndPrune (lowerStatefulContract c))
      (((foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length _ hPrune, lowerStatefulContract_public_filter, List.length_map]
        exact hSel))
      (methodUsesCodePart (foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties
        (((foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic))[sel]'(by
          rw [foldConstantsAndPrune_public_length _ hPrune, lowerStatefulContract_public_filter, List.length_map]
          exact hSel)))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties
          (((foldConstantsAndPrune (lowerStatefulContract c)).methods.filter (·.isPublic))[sel]'(by
            rw [foldConstantsAndPrune_public_length _ hPrune, lowerStatefulContract_public_filter, List.length_map]
            exact hSel)))
        codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
        initialAnf.params initialAnf.props initialAnf.outputs)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelL : sel < ((lowerStatefulContract c).methods.filter (·.isPublic)).length := by
    rw [lowerStatefulContract_public_filter, List.length_map]; exact hSel
  have hGetL : ((lowerStatefulContract c).methods.filter (·.isPublic))[sel]'hSelL =
      lowerStatefulMethod ((c.methods.filter (·.isPublic))[sel]'hSel) := by
    simp only [lowerStatefulContract_public_filter, List.getElem_map]
  have hMem : ((c.methods.filter (·.isPublic))[sel]'hSel) ∈ c.methods :=
    (List.mem_filter.mp (List.getElem_mem hSel)).1
  have hBase := compileSafe_foldOn_compSim_statefulDispatch_acceptAgrees_lowS
    (lowerStatefulContract c) bytes sel hSelL Γ0 codePart sp initialAnf initialStack
    hPrune hVer hComp hSplit (by rw [hGetL]; exact hΓ0) hOracle hEntry
  rw [hGetL] at hBase
  exact acceptAgrees_of_isSome_eq_sfe
    (evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF _ hMem _ codePart initialAnf)
    hBase

/-! ## Machine-Checked Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms ast_to_script_stateful_acceptAgrees_lowS
#audit_axioms ast_to_script_foldOn_stateful_acceptAgrees_lowS
#audit_axioms ast_to_script_statefulDispatch_acceptAgrees_lowS
#audit_axioms ast_to_script_foldOn_statefulDispatch_acceptAgrees_lowS

/-! ## 7. Anti-Vacuity Kernel `#guard` Suite (4 Realistic Stateful Rúnar AST Contracts) -/

/-- 1. Single-method `StatefulCounter` (`SINGLE|FORKID` continuation, `0x43`). -/
def astStatefulCounterSingle : SContractAST :=
  { contractName := "AST_StatefulCounterSingle"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := some (.int 0) } ]
    methods :=
      [ { name := "increment"
          params := []
          body :=
            [ .updateProp "count" (.binOp "+" (.prop "count") (.intLit 1) (some "bigint")) ]
          isPublic := true
          continuation := .autoSingleForkId } ] }

/-- 2. Single-method `StatefulCounter` with conditional change output (`ALL|FORKID`, `0x41`). -/
def astStatefulCounterWithChange : SContractAST :=
  { contractName := "AST_StatefulCounterWithChange"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := some (.int 0) } ]
    methods :=
      [ { name := "incrementBy"
          params := [{ name := "delta", type := .bigint }]
          body :=
            [ .assert (.binOp ">" (.var "delta") (.intLit 0) (some "bigint"))
            , .updateProp "count" (.binOp "+" (.prop "count") (.var "delta") (some "bigint")) ]
          isPublic := true
          continuation := .autoWithChange } ] }

/-- 3. Stateful contract with conditional `if`/`else` updating a mutable property. -/
def astStatefulCounterIf : SContractAST :=
  { contractName := "AST_StatefulCounterIf"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := some (.int 0) } ]
    methods :=
      [ { name := "step"
          params := [{ name := "bump", type := .bool }]
          body :=
            [ .varDecl "next" (.ternary (.var "bump")
                (.binOp "+" (.prop "count") (.intLit 2) (some "bigint"))
                (.binOp "+" (.prop "count") (.intLit 1) (some "bigint")))
            , .updateProp "count" (.var "next") ]
          isPublic := true
          continuation := .autoSingleForkId } ] }

/-- 4. 2-method stateful dispatch contract (`increment` + `decrement`). -/
def astStatefulCounterDispatch2 : SContractAST :=
  { contractName := "AST_StatefulCounterDispatch2"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := some (.int 0) } ]
    methods :=
      [ { name := "increment"
          params := []
          body :=
            [ .updateProp "count" (.binOp "+" (.prop "count") (.intLit 1) (some "bigint")) ]
          isPublic := true
          continuation := .autoSingleForkId }
      , { name := "decrement"
          params := []
          body :=
            [ .assert (.binOp ">" (.prop "count") (.intLit 0) (some "bigint"))
            , .updateProp "count" (.binOp "-" (.prop "count") (.intLit 1) (some "bigint")) ]
          isPublic := true
          continuation := .autoSingleForkId } ] }

#guard checkSContractASTWF astStatefulCounterSingle == true
#guard compSimStatefulLowSVerifiedB (lowerStatefulContract astStatefulCounterSingle) == true
#guard checkFoldPruneSafeB (lowerStatefulContract astStatefulCounterSingle) == true
#guard compSimStatefulLowSVerifiedB (foldConstantsAndPrune (lowerStatefulContract astStatefulCounterSingle)) == true
#guard (Pipeline.compileSafe (lowerStatefulContract astStatefulCounterSingle)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerStatefulContract astStatefulCounterSingle))).isOk == true

#guard checkSContractASTWF astStatefulCounterWithChange == true
#guard compSimStatefulLowSVerifiedB (lowerStatefulContract astStatefulCounterWithChange) == true
#guard checkFoldPruneSafeB (lowerStatefulContract astStatefulCounterWithChange) == true
#guard compSimStatefulLowSVerifiedB (foldConstantsAndPrune (lowerStatefulContract astStatefulCounterWithChange)) == true
#guard (Pipeline.compileSafe (lowerStatefulContract astStatefulCounterWithChange)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerStatefulContract astStatefulCounterWithChange))).isOk == true

#guard checkSContractASTWF astStatefulCounterIf == true
#guard compSimStatefulLowSVerifiedB (lowerStatefulContract astStatefulCounterIf) == true
#guard checkFoldPruneSafeB (lowerStatefulContract astStatefulCounterIf) == true
#guard compSimStatefulLowSVerifiedB (foldConstantsAndPrune (lowerStatefulContract astStatefulCounterIf)) == true
#guard (Pipeline.compileSafe (lowerStatefulContract astStatefulCounterIf)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerStatefulContract astStatefulCounterIf))).isOk == true

#guard checkSContractASTWF astStatefulCounterDispatch2 == true
#guard compSimStatefulDispatchVerifiedB (lowerStatefulContract astStatefulCounterDispatch2) == true
#guard checkFoldPruneSafeB (lowerStatefulContract astStatefulCounterDispatch2) == true
#guard compSimStatefulDispatchVerifiedB (foldConstantsAndPrune (lowerStatefulContract astStatefulCounterDispatch2)) == true
#guard (Pipeline.compileSafe (lowerStatefulContract astStatefulCounterDispatch2)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerStatefulContract astStatefulCounterDispatch2))).isOk == true

end RunarVerification.Frontend

