/-
  RunarVerification/Frontend/StatefulProof.lean

  Waves 14 & 32: Zero-Axiom Soundness Proof for Stateful AST → ANF Lowering
  (`StatefulSmartContract`) & Full-Stack
  `Stateful AST → ANF → [ConstantFold] → Stack → Peephole → Emit → Parse → Execute`
  Composition!

  Proves (with 0 new axioms, 0 `native_decide`, 0 `sorry`):
    1. `evalSExpr_lowerSExpr_eq` / `evalSStmts_lowerSStmts_eq` / `runSForLoop_lowerSLoop_eq`:
       For any well-formed `SContractAST` (`checkSContractASTWF c = true`), direct
       big-step stateful AST evaluation (`Frontend.evalStatefulMethodAST`) agrees
       with stateful ANF evaluation (`ANF.Eval.evalBindingsPS`) of
       `lowerStatefulContract c` on accept, reject, return values, params, props,
       locals, and outputs — covering all 102/102 in-scope conformance fixtures
       including C20 `liftBranchUpdateProps`, private helper calls (`methodCall` /
       `callMethod`), `currentBlockHeight`, conditional `ifOutput` arms,
       branch property merge tails (`emitStatefulMergeTail`), and epilogue/inline
       last-binding renaming (`renameLastBinding?`).
    2. `ast_to_script_stateful_acceptAgrees_lowS` (Fold-OFF, single-method stateful)
    3. `ast_to_script_foldOn_stateful_acceptAgrees_lowS` (Fold-ON, single-method stateful)
    4. `ast_to_script_statefulDispatch_acceptAgrees_lowS` (Fold-OFF, multi-method stateful dispatch)
    5. `ast_to_script_foldOn_statefulDispatch_acceptAgrees_lowS` (Fold-ON, multi-method stateful dispatch)
       All 4 end-to-end full-stack theorems are `#audit_axioms`-gated with
       `native_decide in TCB: false`.
    6. Anti-vacuity `#guard` suite covering realistic stateful Rúnar AST contracts
       including Wave 32 private helpers, `currentBlockHeight`, `ifOutput`, and
       C20 `updateProp` dispatch chains.
-/

import RunarVerification.Frontend.Stateful
import RunarVerification.Frontend.StatefulLiftProof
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
    (h : s.lookupBinding r = some v) (hSh : s.shadowedIters.contains r = false) :
    lookupRef s r = .ok v := by
  unfold lookupRef State.resolveRef; rw [hSh]; simp [h]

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

private theorem State.lookupProp_setProp_self (s : State) (k : String) (v : Value) :
    (s.setProp k v).lookupProp k = some v := by
  simp [State.setProp, State.lookupProp]

private theorem State.lookupProp_setProp_ne (s : State) {a b : String} (v : Value) (h : a ≠ b) :
    (s.setProp a v).lookupProp b = s.lookupProp b := by
  unfold State.setProp State.lookupProp
  have hNe : (a == b) = false := beq_false_of_ne h
  have hNe' : (b != a) = true := by simp [bne, beq_false_of_ne (Ne.symm h)]
  simp only [List.find?_cons, hNe]
  rw [find?_filter_key_s (fun k => k != a) b s.props, hNe']
  simp

private theorem State.lookupProp_setProp_idem (s : State) {r : String} {v : Value}
    (h : s.lookupProp r = some v) (k : String) :
    (s.setProp r v).lookupProp k = s.lookupProp k := by
  by_cases hEq : r = k
  · subst hEq; rw [State.lookupProp_setProp_self, h]
  · exact State.lookupProp_setProp_ne s v hEq

private theorem SASTState.lookupProp_setProp_self (s : SASTState) (k : String) (v : Value) :
    (s.setProp k v).lookupProp k = some v := by
  simp [SASTState.setProp, SASTState.lookupProp]

private theorem SASTState.lookupProp_setProp_ne (s : SASTState) {a b : String} (v : Value) (h : a ≠ b) :
    (s.setProp a v).lookupProp b = s.lookupProp b := by
  unfold SASTState.setProp SASTState.lookupProp
  have hNe : (a == b) = false := beq_false_of_ne h
  have hNe' : (b != a) = true := by simp [bne, beq_false_of_ne (Ne.symm h)]
  simp only [List.find?_cons, hNe]
  rw [find?_filter_key_s (fun k => k != a) b s.props, hNe']
  simp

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
    {s1 s2 : State} (hLk : ∀ p ∈ props, s1.lookupProp p.name = s2.lookupProp p.name) :
    serializeStatePropsChecked props s1 = serializeStatePropsChecked props s2 := by
  unfold serializeStatePropsChecked
  suffices ∀ (ps : List ANFProperty) (acc : ByteArray),
      (∀ p ∈ ps, s1.lookupProp p.name = s2.lookupProp p.name) →
      serializeStatePropsChecked.go s1 acc ps = serializeStatePropsChecked.go s2 acc ps by
    exact this _ _ (fun p hp => hLk p (List.mem_filter.mp hp).1)
  intro ps
  induction ps with
  | nil => intro acc _; rfl
  | cons p ps ih =>
      intro acc hPs
      unfold serializeStatePropsChecked.go
      rw [hPs p (.head _)]
      dsimp only
      simp only [Bind.bind, Except.bind]
      cases serializeStateFieldChecked p _ with
      | error e => rfl
      | ok enc => exact ih (acc ++ enc) (fun q hq => hPs q (.tail _ hq))

private theorem foldl_setProp_sync (P : String → Prop) (props : List ANFProperty)
    (decoded : List (String × Value)) (ast : SASTState) (anf : State)
    (hProps : ∀ k, P k → anf.lookupProp k = ast.lookupProp k)
    (hPropsB : ∀ p ∈ props, (ast.lookupProp p.name).isSome = true) :
    let ast' := decoded.foldl (fun st (nm, val) => st.setProp nm val) ast
    let anf' := decoded.foldl (fun st (nm, val) => st.setProp nm val) anf
    anf'.params = anf.params ∧
    anf'.outputs = anf.outputs ∧
    anf'.bindings = anf.bindings ∧
    ast'.params = ast.params ∧
    ast'.outputs = ast.outputs ∧
    ast'.locals = ast.locals ∧
    (∀ k, P k → anf'.lookupProp k = ast'.lookupProp k) ∧
    (∀ p ∈ props, (ast'.lookupProp p.name).isSome = true) := by
  induction decoded generalizing ast anf with
  | nil => exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, hProps, hPropsB⟩
  | cons kv rest ih =>
      rcases kv with ⟨nm, val⟩
      simp only [List.foldl_cons]
      have hProps' : ∀ k, P k → (anf.setProp nm val).lookupProp k = (ast.setProp nm val).lookupProp k := by
        intro k hk
        by_cases hEq : nm = k
        · subst hEq; rw [State.lookupProp_setProp_self, SASTState.lookupProp_setProp_self]
        · rw [State.lookupProp_setProp_ne anf val hEq, SASTState.lookupProp_setProp_ne ast val hEq]
          exact hProps k hk
      have hPropsB' : ∀ p ∈ props, ((ast.setProp nm val).lookupProp p.name).isSome = true := by
        intro p hp
        by_cases hEq : nm = p.name
        · subst hEq; simp [SASTState.lookupProp_setProp_self]
        · rw [SASTState.lookupProp_setProp_ne ast val hEq]; exact hPropsB p hp
      have hRec := ih (ast.setProp nm val) (anf.setProp nm val) hProps' hPropsB'
      simpa [State.setProp, SASTState.setProp] using hRec

private theorem evalBindingsPS_renameLastBinding?
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (ms : List ANFMethod)
    (anf : State) (bs bs' : List ANFBinding) (ref nm : String)
    (hRen : renameLastBinding? bs ref nm = some bs') :
    (∀ err, evalBindingsPS props uc cp ms anf bs = .error err →
      evalBindingsPS props uc cp ms anf bs' = .error err) ∧
    (∀ anf1, evalBindingsPS props uc cp ms anf bs = .ok anf1 →
      ∃ (sLast : State) (v : Value),
        anf1 = sLast.addBinding ref v ∧
        evalBindingsPS props uc cp ms anf bs' = .ok (sLast.addBinding nm v)) := by
  unfold renameLastBinding? at hRen
  cases hRev : bs.reverse with
  | nil => simp [hRev] at hRen
  | cons lastB revRest =>
      rcases lastB with ⟨bName, bVal, bLoc⟩
      simp only [hRev] at hRen
      split at hRen
      · rename_i hBeq
        have hEqNm : bName = ref := eq_of_beq hBeq
        subst hEqNm
        injection hRen with hRenEq
        have hBs : bs = revRest.reverse ++ [⟨bName, bVal, bLoc⟩] := by
          have := congrArg List.reverse hRev
          simpa [List.reverse_reverse, List.reverse_cons] using this
        have hBs' : bs' = revRest.reverse ++ [⟨nm, bVal, bLoc⟩] := by
          rw [← hRenEq]; simp [List.reverse_cons]
        rw [hBs, hBs', evalBindingsPS_append, evalBindingsPS_append]
        constructor
        · intro err hErr
          cases hPre : evalBindingsPS props uc cp ms anf revRest.reverse with
          | error e =>
              rw [hPre] at hErr; simp [Bind.bind, Except.bind] at hErr ⊢; exact hErr
          | ok sPre =>
              rw [hPre] at hErr
              simp only [Bind.bind, Except.bind, evalBindingsPS] at hErr ⊢
              cases hV : evalValuePS props uc cp ms sPre bVal with
              | error e => rw [hV] at hErr; simp at hErr ⊢; exact hErr
              | ok pv => rw [hV] at hErr; simp at hErr
        · intro anf1 hOk
          cases hPre : evalBindingsPS props uc cp ms anf revRest.reverse with
          | error e => rw [hPre] at hOk; simp [Bind.bind, Except.bind] at hOk
          | ok sPre =>
              rw [hPre] at hOk
              simp only [Bind.bind, Except.bind, evalBindingsPS] at hOk ⊢
              cases hV : evalValuePS props uc cp ms sPre bVal with
              | error e => rw [hV] at hOk; simp at hOk
              | ok pv =>
                  rw [hV] at hOk
                  simp only [Except.ok.injEq] at hOk ⊢
                  exact ⟨pv.2, pv.1, hOk.symm, rfl⟩
      · simp at hRen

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
        · unfold State.lookupBinding
          simpa [mkArrayBindingsFromS] using congrArg (Option.map Prod.snd) hFind0
        · rfl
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

/-! ## 2. Stateful Merge-Tail Evaluation under `evalBindingsPS` -/

private def sMergeSnapsFrom (armProps : List String) (off : Nat) : List String → List ANFBinding
  | [] => []
  | r :: rs =>
      (if armProps.contains r then
        ⟨mergeTempName off, .loadProp r, none⟩
       else
        ⟨mergeTempName off, .loadConst (.refAlias r), none⟩) ::
      sMergeSnapsFrom armProps (off + 1) rs

private def sMergeRebindsFrom (armProps : List String) (off nextT : Nat) : List String → List ANFBinding
  | [] => []
  | r :: rs =>
      if armProps.contains r then
        ⟨tempName nextT, .updateProp r (mergeTempName off), none⟩ ::
          sMergeRebindsFrom armProps (off + 1) (nextT + 1) rs
      else
        ⟨r, .loadConst (.refAlias (mergeTempName off)), none⟩ ::
          sMergeRebindsFrom armProps (off + 1) nextT rs

private theorem mapIdx_go_sSnaps (armProps : List String) (rs : List String) (acc : Array ANFBinding) :
    List.mapIdx.go (fun idx r =>
      if armProps.contains r then ⟨mergeTempName idx, .loadProp r, none⟩
      else ⟨mergeTempName idx, .loadConst (.refAlias r), none⟩) rs acc =
      acc.toList ++ sMergeSnapsFrom armProps acc.size rs := by
  induction rs generalizing acc with
  | nil => simp [List.mapIdx.go, sMergeSnapsFrom]
  | cons r rs ih =>
      simp only [List.mapIdx.go, sMergeSnapsFrom]
      rw [ih]; simp [List.append_assoc]

private theorem mkRebinds_eq_sMergeRebindsFrom (armProps : List String) :
    ∀ (idx nextT : Nat) (rs : List String),
      (emitStatefulMergeTail.mkRebinds armProps idx nextT rs).1 =
        sMergeRebindsFrom armProps idx nextT rs
  | _, _, [] => rfl
  | idx, nextT, r :: rs => by
      unfold emitStatefulMergeTail.mkRebinds sMergeRebindsFrom
      cases armProps.contains r <;>
        simp [mkRebinds_eq_sMergeRebindsFrom armProps]

private theorem emitStatefulMergeTail_eq (results armProps : List String) (startTemp : Nat) :
    (emitStatefulMergeTail results armProps startTemp).1 =
      sMergeSnapsFrom armProps 0 results ++ sMergeRebindsFrom armProps 0 startTemp results := by
  unfold emitStatefulMergeTail List.mapIdx
  rw [mapIdx_go_sSnaps]
  have hMk := mkRebinds_eq_sMergeRebindsFrom armProps 0 startTemp results
  cases hR : emitStatefulMergeTail.mkRebinds armProps 0 startTemp results with
  | mk rebinds finalT =>
      rw [hR] at hMk
      simpa using congrArg (sMergeSnapsFrom armProps 0 results ++ ·) hMk

private theorem evalBindingsPS_sMergeSnaps (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (armProps : List String) :
    ∀ (off : Nat) (rs : List String) (s : State),
      (∀ r ∈ rs, isSafeUserName r = true) →
      (∀ r ∈ rs, armProps.contains r = true → (s.lookupProp r).isSome = true) →
      (∀ r ∈ rs, armProps.contains r = false → (s.lookupBinding r).isSome = true) →
      (∀ r ∈ rs, armProps.contains r = false → s.shadowedIters.contains r = false) →
      ∃ s',
        evalBindingsPS props uc cp ms s (sMergeSnapsFrom armProps off rs) = .ok s' ∧
        s'.params = s.params ∧
        s'.props = s.props ∧
        s'.outputs = s.outputs ∧
        s'.shadowedIters.Sublist s.shadowedIters ∧
        (∀ x, isSafeUserName x = true → s'.lookupBinding x = s.lookupBinding x) ∧
        (∀ k, s'.lookupBinding (tempName k) = s.lookupBinding (tempName k)) ∧
        (∀ j, j < off → s'.lookupBinding (mergeTempName j) = s.lookupBinding (mergeTempName j)) ∧
        (∀ (i : Nat) (r : String), rs[i]? = some r →
          s'.lookupBinding (mergeTempName (off + i)) =
            (if armProps.contains r then s.lookupProp r else s.lookupBinding r) ∧
          s'.shadowedIters.contains (mergeTempName (off + i)) = false)
  | _, [], s, _, _, _, _ =>
      ⟨s, by rw [sMergeSnapsFrom, evalBindingsPS], rfl, rfl, rfl, List.Sublist.refl _,
       fun _ _ => rfl, fun _ => rfl, fun _ _ => rfl, fun _ _ h => by simp at h⟩
  | off, r :: rs, s, hSafe, hPrB, hLocB, hNoSh => by
      have hRSafe : isSafeUserName r = true := hSafe r (.head _)
      cases hArm : armProps.contains r with
      | true =>
          obtain ⟨vr, hVr⟩ := Option.isSome_iff_exists.mp (hPrB r (.head _) hArm)
          let s1 := s.addBinding (mergeTempName off) vr
          have hSub1 : s1.shadowedIters.Sublist s.shadowedIters := List.filter_sublist
          have hEv1 : evalValuePS props uc cp ms s (.loadProp r) = .ok (vr, s) := by
            unfold evalValuePS; simp [hVr]
          have hSafe1 : ∀ x, isSafeUserName x = true → s1.lookupBinding x = s.lookupBinding x :=
            fun x hx => lookupBinding_addBinding_ne_s s vr (mergeTempName_ne_of_safe hx)
          obtain ⟨s', hEvR, hP, hPr, hOut, hSubR, hSfR, hTmpR, hMltR, hMiR⟩ :=
            evalBindingsPS_sMergeSnaps props uc cp ms armProps (off + 1) rs s1
              (fun x hx => hSafe x (.tail _ hx))
              (fun x hx ha => by change (s.lookupProp x).isSome = true; exact hPrB x (.tail _ hx) ha)
              (fun x hx ha => by rw [hSafe1 x (hSafe x (.tail _ hx))]; exact hLocB x (.tail _ hx) ha)
              (fun x hx ha => State.contains_eq_false_of_sublist hSub1 (hNoSh x (.tail _ hx) ha))
          refine ⟨s', ?_, hP, hPr, hOut, hSubR.trans hSub1, ?_, ?_, ?_, ?_⟩
          · unfold sMergeSnapsFrom; simp only [hArm, ↓reduceIte]
            rw [evalBindingsPS, hEv1]; simpa [Bind.bind, Except.bind, s1] using hEvR
          · intro x hx; exact (hSfR x hx).trans (hSafe1 x hx)
          · intro k; exact (hTmpR k).trans (lookupBinding_addBinding_ne_s s vr (Ne.symm (tempName_ne_mergeTempName k off)))
          · intro j hj; exact (hMltR j (by omega)).trans (lookupBinding_addBinding_ne_s s vr (mergeTempName_ne_of_lt_s hj))
          · intro i x hi
            cases i with
            | zero =>
                simp only [List.getElem?_cons_zero, Option.some.injEq] at hi; subst hi
                have hAt := hMltR off (by omega)
                simp only [Nat.add_zero, hArm, ↓reduceIte]
                exact ⟨by rw [hAt, lookupBinding_addBinding_self_s, hVr],
                  State.contains_eq_false_of_sublist hSubR (State.shadowedIters_contains_addBinding_self s _ vr)⟩
            | succ i' =>
                simp only [List.getElem?_cons_succ] at hi
                have hAt := hMiR i' x hi
                have hIdx : off + (i' + 1) = off + 1 + i' := by omega
                rw [hIdx]
                refine ⟨?_, hAt.2⟩
                rw [hAt.1]
                cases armProps.contains x with
                | true => rfl
                | false => exact hSafe1 x (hSafe x (.tail _ (List.mem_of_getElem? hi)))
      | false =>
          obtain ⟨vr, hVr⟩ := Option.isSome_iff_exists.mp (hLocB r (.head _) hArm)
          have hLookR : lookupRef s r = .ok vr := lookupRef_of_lookupBinding_s hVr (hNoSh r (.head _) hArm)
          let s1 := s.addBinding (mergeTempName off) vr
          have hSub1 : s1.shadowedIters.Sublist s.shadowedIters := List.filter_sublist
          have hEv1 : evalValuePS props uc cp ms s (.loadConst (.refAlias r)) = .ok (vr, s) := by
            unfold evalValuePS; simp [hLookR, Bind.bind, Except.bind, Pure.pure, Except.pure]
          have hSafe1 : ∀ x, isSafeUserName x = true → s1.lookupBinding x = s.lookupBinding x :=
            fun x hx => lookupBinding_addBinding_ne_s s vr (mergeTempName_ne_of_safe hx)
          obtain ⟨s', hEvR, hP, hPr, hOut, hSubR, hSfR, hTmpR, hMltR, hMiR⟩ :=
            evalBindingsPS_sMergeSnaps props uc cp ms armProps (off + 1) rs s1
              (fun x hx => hSafe x (.tail _ hx))
              (fun x hx ha => by change (s.lookupProp x).isSome = true; exact hPrB x (.tail _ hx) ha)
              (fun x hx ha => by rw [hSafe1 x (hSafe x (.tail _ hx))]; exact hLocB x (.tail _ hx) ha)
              (fun x hx ha => State.contains_eq_false_of_sublist hSub1 (hNoSh x (.tail _ hx) ha))
          refine ⟨s', ?_, hP, hPr, hOut, hSubR.trans hSub1, ?_, ?_, ?_, ?_⟩
          · unfold sMergeSnapsFrom; simp only [hArm, Bool.false_eq_true, ↓reduceIte]
            rw [evalBindingsPS, hEv1]; simpa [Bind.bind, Except.bind, s1] using hEvR
          · intro x hx; exact (hSfR x hx).trans (hSafe1 x hx)
          · intro k; exact (hTmpR k).trans (lookupBinding_addBinding_ne_s s vr (Ne.symm (tempName_ne_mergeTempName k off)))
          · intro j hj; exact (hMltR j (by omega)).trans (lookupBinding_addBinding_ne_s s vr (mergeTempName_ne_of_lt_s hj))
          · intro i x hi
            cases i with
            | zero =>
                simp only [List.getElem?_cons_zero, Option.some.injEq] at hi; subst hi
                have hAt := hMltR off (by omega)
                simp only [Nat.add_zero, hArm, Bool.false_eq_true, ↓reduceIte]
                exact ⟨by rw [hAt, lookupBinding_addBinding_self_s, hVr],
                  State.contains_eq_false_of_sublist hSubR (State.shadowedIters_contains_addBinding_self s _ vr)⟩
            | succ i' =>
                simp only [List.getElem?_cons_succ] at hi
                have hAt := hMiR i' x hi
                have hIdx : off + (i' + 1) = off + 1 + i' := by omega
                rw [hIdx]
                refine ⟨?_, hAt.2⟩
                rw [hAt.1]
                cases armProps.contains x with
                | true => rfl
                | false => exact hSafe1 x (hSafe x (.tail _ (List.mem_of_getElem? hi)))

private theorem evalBindingsPS_sMergeRebinds (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (armProps : List String) :
    ∀ (off nextT : Nat) (rs : List String) (s s0 : State),
      (∀ r ∈ rs, isSafeUserName r = true) →
      (∀ x, isSafeUserName x = true → s.lookupBinding x = s0.lookupBinding x) →
      (∀ k, s.lookupProp k = s0.lookupProp k) →
      (∀ (i : Nat) (r : String), rs[i]? = some r →
        s.lookupBinding (mergeTempName (off + i)) =
          (if armProps.contains r then s0.lookupProp r else s0.lookupBinding r) ∧
        (if armProps.contains r then (s0.lookupProp r).isSome else (s0.lookupBinding r).isSome) = true ∧
        s.shadowedIters.contains (mergeTempName (off + i)) = false) →
      ∃ s',
        evalBindingsPS props uc cp ms s (sMergeRebindsFrom armProps off nextT rs) = .ok s' ∧
        s'.params = s.params ∧
        (∀ k, s'.lookupProp k = s0.lookupProp k) ∧
        s'.outputs = s.outputs ∧
        s'.shadowedIters.Sublist s.shadowedIters ∧
        (∀ x, isSafeUserName x = true → s'.lookupBinding x = s0.lookupBinding x)
  | _, _, [], s, _, _, hSf, hPr, _ =>
      ⟨s, by rw [sMergeRebindsFrom, evalBindingsPS], rfl, hPr, rfl, List.Sublist.refl _, hSf⟩
  | off, nextT, r :: rs, s, s0, hSafe, hSf, hPr, hSnap => by
      have hRSafe : isSafeUserName r = true := hSafe r (.head _)
      have hSnap0 := hSnap 0 r (by simp)
      simp only [Nat.add_zero] at hSnap0
      cases hArm : armProps.contains r with
      | true =>
          simp only [hArm, ↓reduceIte] at hSnap0
          obtain ⟨vr, hVr0⟩ := Option.isSome_iff_exists.mp hSnap0.2.1
          have hM0 : s.lookupBinding (mergeTempName off) = some vr := hSnap0.1.trans hVr0
          have hLookM : lookupRef s (mergeTempName off) = .ok vr := lookupRef_of_lookupBinding_s hM0 hSnap0.2.2
          let s1 := (s.setProp r vr).addBinding (tempName nextT) vr
          have hSub1 : s1.shadowedIters.Sublist s.shadowedIters := List.filter_sublist
          have hEv1 : evalValuePS props uc cp ms s (.updateProp r (mergeTempName off)) = .ok (vr, s.setProp r vr) := by
            unfold evalValuePS; simp [hLookM, Bind.bind, Except.bind, Pure.pure, Except.pure]
          have hSf1 : ∀ x, isSafeUserName x = true → s1.lookupBinding x = s0.lookupBinding x := by
            intro x hx
            exact (lookupBinding_addBinding_ne_s (s.setProp r vr) vr (tempName_ne_of_safe hx)).trans (hSf x hx)
          have hPr1 : ∀ k, s1.lookupProp k = s0.lookupProp k := by
            intro k
            have hS : s.lookupProp r = some vr := (hPr r).trans hVr0
            exact (State.lookupProp_setProp_idem s hS k).trans (hPr k)
          have hSnap1 : ∀ (i : Nat) (x : String), rs[i]? = some x →
              s1.lookupBinding (mergeTempName (off + 1 + i)) =
                (if armProps.contains x then s0.lookupProp x else s0.lookupBinding x) ∧
              (if armProps.contains x then (s0.lookupProp x).isSome else (s0.lookupBinding x).isSome) = true ∧
              s1.shadowedIters.contains (mergeTempName (off + 1 + i)) = false := by
            intro i x hi
            have hIdx : off + 1 + i = off + (i + 1) := by omega
            have h0 := hSnap (i + 1) x (by simpa using hi)
            rw [hIdx]
            exact ⟨(lookupBinding_addBinding_ne_s (s.setProp r vr) vr (tempName_ne_mergeTempName nextT _)).trans h0.1,
              h0.2.1, State.contains_eq_false_of_sublist hSub1 h0.2.2⟩
          obtain ⟨s', hEvR, hP, hPrR, hOut, hSubR, hSfR⟩ :=
            evalBindingsPS_sMergeRebinds props uc cp ms armProps (off + 1) (nextT + 1) rs s1 s0
              (fun x hx => hSafe x (.tail _ hx)) hSf1 hPr1 hSnap1
          refine ⟨s', ?_, hP, hPrR, hOut, hSubR.trans hSub1, hSfR⟩
          unfold sMergeRebindsFrom; simp only [hArm, ↓reduceIte]
          rw [evalBindingsPS, hEv1]; simpa [Bind.bind, Except.bind, s1] using hEvR
      | false =>
          simp only [hArm, Bool.false_eq_true, ↓reduceIte] at hSnap0
          obtain ⟨vr, hVr0⟩ := Option.isSome_iff_exists.mp hSnap0.2.1
          have hM0 : s.lookupBinding (mergeTempName off) = some vr := hSnap0.1.trans hVr0
          have hLookM : lookupRef s (mergeTempName off) = .ok vr := lookupRef_of_lookupBinding_s hM0 hSnap0.2.2
          let s1 := s.addBinding r vr
          have hSub1 : s1.shadowedIters.Sublist s.shadowedIters := List.filter_sublist
          have hEv1 : evalValuePS props uc cp ms s (.loadConst (.refAlias (mergeTempName off))) = .ok (vr, s) := by
            unfold evalValuePS; simp [hLookM, Bind.bind, Except.bind, Pure.pure, Except.pure]
          have hSf1 : ∀ x, isSafeUserName x = true → s1.lookupBinding x = s0.lookupBinding x := by
            intro x hx
            by_cases hEq : r = x
            · subst hEq; rw [lookupBinding_addBinding_self_s, hVr0]
            · exact (lookupBinding_addBinding_ne_s s vr hEq).trans (hSf x hx)
          have hSnap1 : ∀ (i : Nat) (x : String), rs[i]? = some x →
              s1.lookupBinding (mergeTempName (off + 1 + i)) =
                (if armProps.contains x then s0.lookupProp x else s0.lookupBinding x) ∧
              (if armProps.contains x then (s0.lookupProp x).isSome else (s0.lookupBinding x).isSome) = true ∧
              s1.shadowedIters.contains (mergeTempName (off + 1 + i)) = false := by
            intro i x hi
            have hIdx : off + 1 + i = off + (i + 1) := by omega
            have h0 := hSnap (i + 1) x (by simpa using hi)
            rw [hIdx]
            exact ⟨(lookupBinding_addBinding_ne_s s vr (Ne.symm (mergeTempName_ne_of_safe hRSafe))).trans h0.1,
              h0.2.1, State.contains_eq_false_of_sublist hSub1 h0.2.2⟩
          obtain ⟨s', hEvR, hP, hPrR, hOut, hSubR, hSfR⟩ :=
            evalBindingsPS_sMergeRebinds props uc cp ms armProps (off + 1) nextT rs s1 s0
              (fun x hx => hSafe x (.tail _ hx)) hSf1 hPr hSnap1
          refine ⟨s', ?_, hP, hPrR, hOut, hSubR.trans hSub1, hSfR⟩
          unfold sMergeRebindsFrom; simp only [hArm, Bool.false_eq_true, ↓reduceIte]
          rw [evalBindingsPS, hEv1]; simpa [Bind.bind, Except.bind, s1] using hEvR

theorem evalBindingsPS_emitStatefulMergeTail (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ms : List ANFMethod) (results armProps : List String) (startTemp : Nat) (s : State)
    (hSafe : ∀ r ∈ results, isSafeUserName r = true)
    (hPrB : ∀ r ∈ results, armProps.contains r = true → (s.lookupProp r).isSome = true)
    (hLocB : ∀ r ∈ results, armProps.contains r = false → (s.lookupBinding r).isSome = true)
    (hNoSh : ∀ r ∈ results, armProps.contains r = false → s.shadowedIters.contains r = false) :
    ∃ s',
      evalBindingsPS props uc cp ms s (emitStatefulMergeTail results armProps startTemp).1 = .ok s' ∧
      s'.params = s.params ∧
      (∀ k, s'.lookupProp k = s.lookupProp k) ∧
      s'.outputs = s.outputs ∧
      s'.shadowedIters.Sublist s.shadowedIters ∧
      (∀ x, isSafeUserName x = true → s'.lookupBinding x = s.lookupBinding x) := by
  rw [emitStatefulMergeTail_eq, evalBindingsPS_append]
  obtain ⟨s1, hEv1, hP1, hPr1, hOut1, hSub1, hSf1, _, _, hSnap1⟩ :=
    evalBindingsPS_sMergeSnaps props uc cp ms armProps 0 results s hSafe hPrB hLocB hNoSh
  have hPr1' : ∀ k, s1.lookupProp k = s.lookupProp k := fun k => by
    unfold State.lookupProp; rw [hPr1]
  obtain ⟨s2, hEv2, hP2, hPr2, hOut2, hSub2, hSf2⟩ :=
    evalBindingsPS_sMergeRebinds props uc cp ms armProps 0 startTemp results s1 s hSafe hSf1 hPr1'
      (fun i r hi => by
        refine ⟨(hSnap1 i r hi).1, ?_, (hSnap1 i r hi).2⟩
        cases hA : armProps.contains r with
        | true => simp [hPrB r (List.mem_of_getElem? hi) hA]
        | false => simp [hLocB r (List.mem_of_getElem? hi) hA])
  exact ⟨s2, by rw [hEv1]; exact hEv2, hP2.trans hP1, hPr2, hOut2.trans hOut1, hSub2.trans hSub1, hSf2⟩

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
  | .methodCall method args => by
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
  | .currentBlockHeight useProp => by
      unfold lowerSExpr
      cases useProp
      · cases ctx.locals.contains "txPreimage" <;> simp [LowerCtx.emitFresh, List.append_assoc]
      · simp [LowerCtx.emitFresh, List.append_assoc]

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

mutual
theorem lowerSExpr_shape (ctx : LowerCtx) :
    ∀ (e : SExpr),
      let res := lowerSExpr ctx e
      ctx.nextTemp ≤ res.2.nextTemp ∧
      res.2.params = ctx.params ∧
      res.2.locals = ctx.locals ∧
      ((∃ x ∈ ctx.locals, res.1 = x ∧ res.2.nextTemp = ctx.nextTemp ∧ res.2.bindings = ctx.bindings) ∨
       (∃ k, ctx.nextTemp ≤ k ∧ k < res.2.nextTemp ∧ res.1 = tempName k))
  | .intLit _ | .boolLit _ | .bytesLit _ | .prop _ | .getStateScript =>
      ⟨by simp [lowerSExpr, LowerCtx.emitFresh], rfl, rfl,
        Or.inr ⟨ctx.nextTemp, Nat.le_refl _, by simp [lowerSExpr, LowerCtx.emitFresh], rfl⟩⟩
  | .var nm => by
      unfold lowerSExpr
      cases hC : ctx.locals.contains nm with
      | true =>
          exact ⟨Nat.le_refl _, rfl, rfl, Or.inl ⟨nm, List.contains_iff_mem.mp hC, rfl, rfl, rfl⟩⟩
      | false =>
          exact ⟨by simp [LowerCtx.emitFresh], rfl, rfl,
            Or.inr ⟨ctx.nextTemp, Nat.le_refl _, by simp [LowerCtx.emitFresh], rfl⟩⟩
  | .binOp op l r rt => by
      have h1 := lowerSExpr_shape ctx l
      have h2 := lowerSExpr_shape (lowerSExpr ctx l).2 r
      dsimp only at h1 h2 ⊢
      exact ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h2.2.1, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h2.2.2.1, h1.2.2.1],
        Or.inr ⟨(lowerSExpr (lowerSExpr ctx l).2 r).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl⟩⟩
  | .unaryOp op o rt => by
      have h1 := lowerSExpr_shape ctx o
      dsimp only at h1 ⊢
      exact ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2.1],
        Or.inr ⟨(lowerSExpr ctx o).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl⟩⟩
  | .call func args => by
      have h1 := lowerSExprs_shape ctx args
      dsimp only at h1 ⊢
      exact ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2],
        Or.inr ⟨(lowerSExprs ctx args).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl⟩⟩
  | .methodCall method args => by
      have h1 := lowerSExprs_shape ctx args
      dsimp only at h1 ⊢
      exact ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2],
        Or.inr ⟨(lowerSExprs ctx args).2.nextTemp + 1, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl⟩⟩
  | .ternary c t e => by
      have h1 := lowerSExpr_shape ctx c
      dsimp only at h1 ⊢
      let ctx1 := (lowerSExpr ctx c).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hT := lowerSExpr_shape tInit t
      dsimp only at hT
      let tCtx := (lowerSExpr tInit t).2
      let tCtx' := if !needsRefMaterialize tCtx.bindings (lowerSExpr tInit t).1 then tCtx
        else (tCtx.emitFresh (.loadConst (.refAlias (lowerSExpr tInit t).1))).2
      have hTT : ctx1.nextTemp ≤ tCtx'.nextTemp := by
        have hTle : ctx1.nextTemp ≤ tCtx.nextTemp := hT.1
        dsimp only [tCtx', LowerCtx.emitFresh]
        split
        · exact hTle
        · simp only; omega
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hE := lowerSExpr_shape eInit e
      dsimp only at hE
      let eCtx := (lowerSExpr eInit e).2
      let eCtx' := if !needsRefMaterialize eCtx.bindings (lowerSExpr eInit e).1 then eCtx
        else (eCtx.emitFresh (.loadConst (.refAlias (lowerSExpr eInit e).1))).2
      have hEE : tCtx'.nextTemp ≤ eCtx'.nextTemp := by
        have hEle : tCtx'.nextTemp ≤ eCtx.nextTemp := hE.1
        dsimp only [eCtx', LowerCtx.emitFresh]
        split
        · exact hEle
        · simp only; omega
      have hAll : ctx.nextTemp ≤ eCtx'.nextTemp := Nat.le_trans h1.1 (Nat.le_trans hTT hEE)
      exact ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; change ctx.nextTemp ≤ eCtx'.nextTemp + 1; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2.1],
        Or.inr ⟨eCtx'.nextTemp, hAll, by simp only [lowerSExpr, LowerCtx.emitFresh]; change eCtx'.nextTemp < eCtx'.nextTemp + 1; omega, rfl⟩⟩
  | .arrayLit elems => by
      have h1 := lowerSExprs_shape ctx elems
      dsimp only at h1 ⊢
      exact ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2],
        Or.inr ⟨(lowerSExprs ctx elems).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl⟩⟩
  | .checkPreimage p flag => by
      have h1 := lowerSExpr_shape ctx p
      dsimp only at h1 ⊢
      exact ⟨by simp only [lowerSExpr, LowerCtx.emitFresh]; omega,
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.1],
        by simp [lowerSExpr, LowerCtx.emitFresh, h1.2.2.1],
        Or.inr ⟨(lowerSExpr ctx p).2.nextTemp, by omega,
          by simp [lowerSExpr, LowerCtx.emitFresh], rfl⟩⟩
  | .currentBlockHeight useProp => by
      unfold lowerSExpr
      cases useProp with
      | true =>
          simp only [↓reduceIte, LowerCtx.emitFresh]
          exact ⟨by omega, trivial, trivial, Or.inr ⟨ctx.nextTemp + 1, by omega, by omega, rfl⟩⟩
      | false =>
          cases ctx.locals.contains "txPreimage" with
          | true =>
              simp only [Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh]
              exact ⟨by omega, trivial, trivial, Or.inr ⟨ctx.nextTemp, by omega, by omega, rfl⟩⟩
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh]
              exact ⟨by omega, trivial, trivial, Or.inr ⟨ctx.nextTemp + 1, by omega, by omega, rfl⟩⟩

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

private theorem mkRebinds_nextTemp_ge (armProps : List String) :
    ∀ (idx nextT : Nat) (rs : List String),
      nextT ≤ (emitStatefulMergeTail.mkRebinds armProps idx nextT rs).2
  | _, _, [] => Nat.le_refl _
  | idx, nextT, r :: rs => by
      unfold emitStatefulMergeTail.mkRebinds
      cases armProps.contains r with
      | true =>
          simp only [↓reduceIte]
          have h := mkRebinds_nextTemp_ge armProps (idx + 1) (nextT + 1) rs
          cases hR : emitStatefulMergeTail.mkRebinds armProps (idx + 1) (nextT + 1) rs with
          | mk _ fT => rw [hR] at h; dsimp only at h ⊢; omega
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          have h := mkRebinds_nextTemp_ge armProps (idx + 1) nextT rs
          cases hR : emitStatefulMergeTail.mkRebinds armProps (idx + 1) nextT rs with
          | mk _ fT => rw [hR] at h; exact h

private theorem emitStatefulMergeTail_nextTemp_ge (results armProps : List String) (startTemp : Nat) :
    startTemp ≤ (emitStatefulMergeTail results armProps startTemp).2 :=
  mkRebinds_nextTemp_ge armProps 0 startTemp results

mutual
theorem lowerSStmt_shape (propNames : List String) (ctx : LowerCtx) (ra : List String) :
    ∀ (st : SStmt),
      let ctx' := lowerSStmt propNames ctx st ra
      ctx.nextTemp ≤ ctx'.nextTemp ∧
      ctx'.params = ctx.params ∧
      (∀ x ∈ ctx.locals, x ∈ ctx'.locals)
  | .varDecl nm init => by
      have h := lowerSExpr_shape { ctx with bindings := [] } init
      dsimp only at h
      unfold lowerSStmt; dsimp only
      split
      · split
        · exact ⟨h.1, h.2.1, fun x hx => .tail _ (by rw [h.2.2.1]; exact hx)⟩
        · exact ⟨h.1, h.2.1, fun x hx => .tail _ (by rw [h.2.2.1]; exact hx)⟩
      · exact ⟨h.1, h.2.1, fun x hx => .tail _ (by rw [h.2.2.1]; exact hx)⟩
  | .assign nm val => by
      have h := lowerSExpr_shape ctx val
      dsimp only at h
      exact ⟨h.1, by simp [lowerSStmt, LowerCtx.emitNamed, h.2.1],
        fun x hx => by simpa [lowerSStmt, LowerCtx.emitNamed, h.2.2.1] using hx⟩
  | .updateProp nm val => by
      have h := lowerSExpr_shape ctx val
      dsimp only at h
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
        by simp [lowerSStmt, LowerCtx.emitFresh, h.2.1],
        fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h.2.2.1] using hx⟩
  | .assert cond => by
      have h := lowerSExpr_shape ctx cond
      dsimp only at h
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
        by simp [lowerSStmt, LowerCtx.emitFresh, h.2.1],
        fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h.2.2.1] using hx⟩
  | .ifStmt cond thn els => by
      have hC := lowerSExpr_shape ctx cond
      dsimp only at hC
      let ctx1 := (lowerSExpr ctx cond).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hT := lowerSStmts_shape propNames tInit ra thn
      dsimp only at hT
      let tCtx := lowerSStmts propNames tInit thn ra
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hE := lowerSStmts_shape propNames eInit ra els
      dsimp only at hE
      let eCtx := lowerSStmts propNames eInit els ra
      have hLeE : ctx.nextTemp ≤ eCtx.nextTemp := Nat.le_trans hC.1 (Nat.le_trans hT.1 hE.1)
      unfold lowerSStmt; dsimp only [LowerCtx.emitFresh]
      split
      · let dl := (dedupStringsOrder [] (directAssignedNamesSStmts thn ++ directAssignedNamesSStmts els)).filter (ctx1.locals.contains ·)
        let nl := (dedupStringsOrder dl (nestedAssignedNamesSStmts false thn ++ nestedAssignedNamesSStmts false els)).filter
            (fun nm => ctx1.locals.contains nm && ra.contains nm)
        let rn := (dl ++ nl) ++
            propNames.filter ((updatedPropsSStmts thn ++ updatedPropsSStmts els).contains ·)
        let ap := updatedPropsSStmts thn ++ updatedPropsSStmts els
        let tN := (emitStatefulMergeTail rn ap tCtx.nextTemp).2
        have hGe := emitStatefulMergeTail_nextTemp_ge rn ap (Nat.max eCtx.nextTemp tN)
        have hMax : eCtx.nextTemp ≤ Nat.max eCtx.nextTemp tN := Nat.le_max_left _ _
        refine ⟨?_, hC.2.1, fun x hx => by rw [hC.2.2.1]; exact hx⟩
        change ctx.nextTemp ≤ (emitStatefulMergeTail rn ap (Nat.max eCtx.nextTemp tN)).2 + 1
        omega
      · refine ⟨?_, hC.2.1, fun x hx => by rw [hC.2.2.1]; exact hx⟩
        change ctx.nextTemp ≤ eCtx.nextTemp + 1; omega
  | .ifOutput cond thn els bn => by
      have hC := lowerSExpr_shape ctx cond
      dsimp only at hC
      let ctx1 := (lowerSExpr ctx cond).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hT := lowerSStmts_shape propNames tInit ra thn
      dsimp only at hT
      let tCtx0 := lowerSStmts propNames tInit thn ra
      let tCtx := if hasAnyOutputSStmts thn then tCtx0 else (tCtx0.emitFresh (.loadConst (.bytes ByteArray.empty))).2
      have hTT : ctx1.nextTemp ≤ tCtx.nextTemp := by
        have hTle : ctx1.nextTemp ≤ tCtx0.nextTemp := hT.1
        dsimp only [tCtx, LowerCtx.emitFresh]; split
        · exact hTle
        · simp only; omega
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hE := lowerSStmts_shape propNames eInit ra els
      dsimp only at hE
      let eCtx0 := lowerSStmts propNames eInit els ra
      let eCtx := if hasAnyOutputSStmts els then eCtx0 else (eCtx0.emitFresh (.loadConst (.bytes ByteArray.empty))).2
      have hEE : tCtx.nextTemp ≤ eCtx.nextTemp := by
        have hEle : tCtx.nextTemp ≤ eCtx0.nextTemp := hE.1
        dsimp only [eCtx, LowerCtx.emitFresh]; split
        · exact hEle
        · simp only; omega
      exact ⟨Nat.le_trans hC.1 (Nat.le_trans hTT hEE),
        by simp [lowerSStmt, LowerCtx.emitNamed, hC.2.1],
        fun x hx => .tail _ (by rw [hC.2.2.1]; exact hx)⟩
  | .forLoop iv start count step body => by
      let bReads := sstmtsReads body ++ ra
      let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
      have hB := lowerSStmts_shape propNames bInit bReads body
      dsimp only at hB
      have hBle : ctx.nextTemp ≤ (lowerSStmts propNames bInit body bReads).nextTemp := hB.1
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; change ctx.nextTemp ≤ (lowerSStmts propNames bInit body bReads).nextTemp + 1; omega,
        rfl, fun _ hx => hx⟩
  | .deserializeState pre => by
      have h := lowerSExpr_shape ctx pre
      dsimp only at h
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
        by simp [lowerSStmt, LowerCtx.emitFresh, h.2.1],
        fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h.2.2.1] using hx⟩
  | .addOutput sats svs bn => by
      have h1 := lowerSExpr_shape ctx sats
      have h2 := lowerSExprs_shape (lowerSExpr ctx sats).2 svs
      dsimp only at h1 h2
      cases bn with
      | none =>
          exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
            by simp [lowerSStmt, LowerCtx.emitFresh, h2.2.1, h1.2.1],
            fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h2.2.2, h1.2.2.1] using hx⟩
      | some nm =>
          exact ⟨Nat.le_trans h1.1 h2.1,
            by simp [lowerSStmt, LowerCtx.emitNamed, h2.2.1, h1.2.1],
            fun x hx => by simp only [lowerSStmt, LowerCtx.emitNamed]; exact .tail _ (by rw [h2.2.2, h1.2.2.1]; exact hx)⟩
  | .addRawOutput sats sb bn => by
      have h1 := lowerSExpr_shape ctx sats
      have h2 := lowerSExpr_shape (lowerSExpr ctx sats).2 sb
      dsimp only at h1 h2
      cases bn with
      | none =>
          exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
            by simp [lowerSStmt, LowerCtx.emitFresh, h2.2.1, h1.2.1],
            fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h2.2.2.1, h1.2.2.1] using hx⟩
      | some nm =>
          exact ⟨Nat.le_trans h1.1 h2.1,
            by simp [lowerSStmt, LowerCtx.emitNamed, h2.2.1, h1.2.1],
            fun x hx => by simp only [lowerSStmt, LowerCtx.emitNamed]; exact .tail _ (by rw [h2.2.2.1, h1.2.2.1]; exact hx)⟩
  | .addDataOutput sats sb bn => by
      have h1 := lowerSExpr_shape ctx sats
      have h2 := lowerSExpr_shape (lowerSExpr ctx sats).2 sb
      dsimp only at h1 h2
      cases bn with
      | none =>
          exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
            by simp [lowerSStmt, LowerCtx.emitFresh, h2.2.1, h1.2.1],
            fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h2.2.2.1, h1.2.2.1] using hx⟩
      | some nm =>
          exact ⟨Nat.le_trans h1.1 h2.1,
            by simp [lowerSStmt, LowerCtx.emitNamed, h2.2.1, h1.2.1],
            fun x hx => by simp only [lowerSStmt, LowerCtx.emitNamed]; exact .tail _ (by rw [h2.2.2.1, h1.2.2.1]; exact hx)⟩
  | .callMethod method args => by
      have h1 := lowerSExprs_shape ctx args
      dsimp only at h1
      exact ⟨by simp only [lowerSStmt, LowerCtx.emitFresh]; omega,
        by simp [lowerSStmt, LowerCtx.emitFresh, h1.2.1],
        fun x hx => by simpa [lowerSStmt, LowerCtx.emitFresh, h1.2.2] using hx⟩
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

theorem lowerSStmts_shape (propNames : List String) (ctx : LowerCtx) (ra : List String) :
    ∀ (ss : List SStmt),
      let ctx' := lowerSStmts propNames ctx ss ra
      ctx.nextTemp ≤ ctx'.nextTemp ∧
      ctx'.params = ctx.params ∧
      (∀ x ∈ ctx.locals, x ∈ ctx'.locals)
  | [] => ⟨Nat.le_refl _, rfl, fun _ hx => hx⟩
  | st :: rest => by
      have h1 := lowerSStmt_shape propNames ctx (sstmtsReads rest ++ ra) st
      have h2 := lowerSStmts_shape propNames (lowerSStmt propNames ctx st (sstmtsReads rest ++ ra)) ra rest
      dsimp only at h1 h2 ⊢
      exact ⟨Nat.le_trans h1.1 h2.1, h2.2.1.trans h1.2.1, fun x hx => h2.2.2 x (h1.2.2 x hx)⟩
end

/-! ## 4. Private-Helper Bridge Lemmas (`NoCall` ↔ `Full`, Purity, `noMethodCallBindings`) -/

mutual
private theorem isPureSStmt_implies :
    ∀ (st : SStmt), isPureSStmt st = true →
      hasStateOutputSStmt st = false ∧ hasDataOutputSStmt st = false ∧ noMethodCallSStmt st = true
  | .varDecl _ e, h | .assign _ e, h | .assert e, h | .exprStmt e, h | .returnStmt e, h =>
      ⟨rfl, rfl, h⟩
  | .ifStmt c thn els, h => by
      simp only [isPureSStmt, Bool.and_eq_true] at h
      have hT := isPureSStmts_implies thn h.1.2
      have hE := isPureSStmts_implies els h.2
      simp [hasStateOutputSStmt, hasDataOutputSStmt, noMethodCallSStmt, h.1.1, hT, hE]
  | .forLoop _ _ _ _ body, h => by
      have hB := isPureSStmts_implies body h
      simp [hasStateOutputSStmt, hasDataOutputSStmt, noMethodCallSStmt, hB]
  | .updateProp _ _, h | .deserializeState _, h | .addOutput _ _ _, h
  | .addRawOutput _ _ _, h | .addDataOutput _ _ _, h | .callMethod _ _, h
  | .ifOutput _ _ _ _, h => by simp [isPureSStmt] at h

private theorem isPureSStmts_implies :
    ∀ (ss : List SStmt), isPureSStmts ss = true →
      hasStateOutputSStmts ss = false ∧ hasDataOutputSStmts ss = false ∧ noMethodCallSStmts ss = true
  | [], _ => ⟨rfl, rfl, rfl⟩
  | st :: rest, h => by
      simp only [isPureSStmts, Bool.and_eq_true] at h
      have h1 := isPureSStmt_implies st h.1
      have h2 := isPureSStmts_implies rest h.2
      simp [hasStateOutputSStmts, hasDataOutputSStmts, noMethodCallSStmts, h1, h2]
end

private theorem isPureSStmts_noOutput_noCall {ss : List SStmt} (h : isPureSStmts ss = true) :
    hasAnyOutputSStmts ss = false ∧ noMethodCallSStmts ss = true := by
  have hI := isPureSStmts_implies ss h
  exact ⟨by simp [hasAnyOutputSStmts, hI.1, hI.2.1], hI.2.2⟩

mutual
private theorem evalSExprNoCall_eq_evalSExpr (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (s : SASTState) :
    ∀ (e : SExpr), noMethodCallSExpr e = true →
      evalSExprNoCall props uc cp s e = evalSExpr props uc cp methods s e
  | .intLit _, _ | .boolLit _, _ | .bytesLit _, _ | .var _, _ | .prop _, _
  | .getStateScript, _ | .currentBlockHeight _, _ => rfl
  | .binOp op l r rt, h => by
      simp only [noMethodCallSExpr, Bool.and_eq_true] at h
      unfold evalSExprNoCall evalSExpr
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s l h.1,
          evalSExprNoCall_eq_evalSExpr props uc cp methods s r h.2]
  | .unaryOp op o rt, h => by
      unfold evalSExprNoCall evalSExpr
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s o h]
  | .call func args, h => by
      unfold evalSExprNoCall evalSExpr
      rw [evalSExprsNoCall_eq_evalSExprs props uc cp methods s args h]
  | .methodCall _ _, h => by simp [noMethodCallSExpr] at h
  | .ternary c t e, h => by
      simp only [noMethodCallSExpr, Bool.and_eq_true] at h
      unfold evalSExprNoCall evalSExpr
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s c h.1.1]
      cases evalSExpr props uc cp methods s c with
      | error _ => rfl
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b
              · exact evalSExprNoCall_eq_evalSExpr props uc cp methods s e h.2
              · exact evalSExprNoCall_eq_evalSExpr props uc cp methods s t h.1.2
          | _ => rfl
  | .arrayLit elems, h => by
      unfold evalSExprNoCall evalSExpr
      rw [evalSExprsNoCall_eq_evalSExprs props uc cp methods s elems h]
  | .checkPreimage pre _, h => by
      unfold evalSExprNoCall evalSExpr
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s pre h]

private theorem evalSExprsNoCall_eq_evalSExprs (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (s : SASTState) :
    ∀ (es : List SExpr), noMethodCallSExprs es = true →
      evalSExprsNoCall props uc cp s es = evalSExprs props uc cp methods s es
  | [], _ => rfl
  | e :: es, h => by
      simp only [noMethodCallSExprs, Bool.and_eq_true] at h
      unfold evalSExprsNoCall evalSExprs
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s e h.1,
          evalSExprsNoCall_eq_evalSExprs props uc cp methods s es h.2]
end

mutual
private theorem evalSStmtNoCall_state_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (s : SASTState) :
    ∀ (st : SStmt),
      noMethodCallSStmt st = true →
      hasStateOutputSStmt st = false →
      hasDataOutputSStmt st = false →
      match evalSStmtNoCall props uc cp s st, evalSStmt props uc cp methods s st with
      | .error e1, .error e2 => e1 = e2
      | .ok (v1, s1), .ok (v2, s2) =>
          s1 = s2 ∧
          (endsWithReturnSStmts [st] = true → v1 = v2 ∧ v1.isSome = true) ∧
          (endsWithBindingSStmts [st] = true → v1.isSome = true)
      | _, _ => False
  | .varDecl nm init, h, _, _ => by
      unfold evalSStmtNoCall evalSStmt
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s init h]
      cases evalSExpr props uc cp methods s init <;> simp [Bind.bind, Except.bind, endsWithReturnSStmts]
  | .assign nm val, h, _, _ => by
      unfold evalSStmtNoCall evalSStmt
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s val h]
      cases evalSExpr props uc cp methods s val <;> simp [Bind.bind, Except.bind, endsWithReturnSStmts]
  | .updateProp nm val, h, _, _ => by
      unfold evalSStmtNoCall evalSStmt
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s val h]
      cases evalSExpr props uc cp methods s val <;> simp [Bind.bind, Except.bind, endsWithReturnSStmts]
  | .assert cond, h, _, _ => by
      unfold evalSStmtNoCall evalSStmt
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s cond h]
      cases evalSExpr props uc cp methods s cond with
      | error _ => simp [Bind.bind, Except.bind]
      | ok cv => cases cv with
          | vBool b => cases b <;> simp [Bind.bind, Except.bind, endsWithReturnSStmts]
          | _ => simp [Bind.bind, Except.bind]
  | .ifStmt cond thn els, h, hSOut, hDOut => by
      simp only [noMethodCallSStmt, Bool.and_eq_true] at h
      simp only [hasStateOutputSStmt, hasDataOutputSStmt, Bool.or_eq_false_iff] at hSOut hDOut
      unfold evalSStmtNoCall evalSStmt
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s cond h.1.1]
      cases evalSExpr props uc cp methods s cond with
      | error _ => simp [Bind.bind, Except.bind]
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  have hT := evalSStmtsNoCall_state_eq props uc cp methods s thn h.1.2 hSOut.1 hDOut.1
                  cases h1 : evalSStmtsNoCall props uc cp s thn <;>
                    cases h2 : evalSStmts props uc cp methods s thn <;>
                    rw [h1, h2] at hT
                  · simp [Bind.bind, Except.bind, hT]
                  · exact False.elim hT
                  · exact False.elim hT
                  · simp [Bind.bind, Except.bind, hT.1, endsWithReturnSStmts, endsWithBindingSStmts]
              | false =>
                  have hE := evalSStmtsNoCall_state_eq props uc cp methods s els h.2 hSOut.2 hDOut.2
                  cases h1 : evalSStmtsNoCall props uc cp s els <;>
                    cases h2 : evalSStmts props uc cp methods s els <;>
                    rw [h1, h2] at hE
                  · simp [Bind.bind, Except.bind, hE]
                  · exact False.elim hE
                  · exact False.elim hE
                  · simp [Bind.bind, Except.bind, hE.1, endsWithReturnSStmts, endsWithBindingSStmts]
          | _ => simp [Bind.bind, Except.bind]
  | .ifOutput cond thn els bn, h, hSOut, hDOut => by
      simp only [noMethodCallSStmt, Bool.and_eq_true] at h
      simp only [hasStateOutputSStmt, hasDataOutputSStmt, Bool.or_eq_false_iff] at hSOut hDOut
      have hNoT : hasAnyOutputSStmts thn = false := by simp [hasAnyOutputSStmts, hSOut.1, hDOut.1]
      have hNoE : hasAnyOutputSStmts els = false := by simp [hasAnyOutputSStmts, hSOut.2, hDOut.2]
      unfold evalSStmtNoCall evalSStmt
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s cond h.1.1]
      cases evalSExpr props uc cp methods s cond with
      | error _ => simp [Bind.bind, Except.bind]
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  have hT := evalSStmtsNoCall_state_eq props uc cp methods s thn h.1.2 hSOut.1 hDOut.1
                  cases h1 : evalSStmtsNoCall props uc cp s thn <;>
                    cases h2 : evalSStmts props uc cp methods s thn <;>
                    rw [h1, h2] at hT
                  · simp [Bind.bind, Except.bind, hT]
                  · exact False.elim hT
                  · exact False.elim hT
                  · simp [Bind.bind, Except.bind, hNoT, hT.1, endsWithReturnSStmts, endsWithBindingSStmts]
              | false =>
                  have hE := evalSStmtsNoCall_state_eq props uc cp methods s els h.2 hSOut.2 hDOut.2
                  cases h1 : evalSStmtsNoCall props uc cp s els <;>
                    cases h2 : evalSStmts props uc cp methods s els <;>
                    rw [h1, h2] at hE
                  · simp [Bind.bind, Except.bind, hE]
                  · exact False.elim hE
                  · exact False.elim hE
                  · simp [Bind.bind, Except.bind, hNoE, hE.1, endsWithReturnSStmts, endsWithBindingSStmts]
          | _ => simp [Bind.bind, Except.bind]
  | .forLoop iv start count step body, h, hSOut, hDOut => by
      unfold evalSStmtNoCall evalSStmt
      rw [runSForLoopNoCall_eq_runSForLoop props uc cp methods iv body h hSOut hDOut count s start step]
      cases runSForLoop props uc cp methods iv body count s start step <;>
        simp [Bind.bind, Except.bind, endsWithReturnSStmts]
  | .deserializeState pre, h, _, _ => by
      unfold evalSStmtNoCall evalSStmt
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s pre h]
      cases evalSExpr props uc cp methods s pre with
      | error _ => simp [Bind.bind, Except.bind]
      | ok pv =>
          simp only [Bind.bind, Except.bind]
          cases pv.asBytes? with
          | none => rfl
          | some bs =>
              dsimp only
              cases deserializeStateChecked props uc cp bs <;>
                simp [endsWithReturnSStmts, endsWithBindingSStmts]
  | .addOutput _ _ _, _, hSOut, _ => by simp [hasStateOutputSStmt] at hSOut
  | .addRawOutput _ _ _, _, hSOut, _ => by simp [hasStateOutputSStmt] at hSOut
  | .addDataOutput _ _ _, _, _, hDOut => by simp [hasDataOutputSStmt] at hDOut
  | .callMethod _ _, h, _, _ => by simp [noMethodCallSStmt] at h
  | .exprStmt e, h, _, _ => by
      unfold evalSStmtNoCall evalSStmt
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s e h]
      cases evalSExpr props uc cp methods s e <;>
        simp [Bind.bind, Except.bind, endsWithReturnSStmts, endsWithBindingSStmts]
  | .returnStmt e, h, _, _ => by
      unfold evalSStmtNoCall evalSStmt
      rw [evalSExprNoCall_eq_evalSExpr props uc cp methods s e h]
      cases evalSExpr props uc cp methods s e <;>
        simp [Bind.bind, Except.bind, endsWithReturnSStmts]
termination_by st => (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem evalSStmtsNoCall_state_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (s : SASTState) :
    ∀ (ss : List SStmt),
      noMethodCallSStmts ss = true →
      hasStateOutputSStmts ss = false →
      hasDataOutputSStmts ss = false →
      match evalSStmtsNoCall props uc cp s ss, evalSStmts props uc cp methods s ss with
      | .error e1, .error e2 => e1 = e2
      | .ok (v1, s1), .ok (v2, s2) =>
          s1 = s2 ∧
          (endsWithReturnSStmts ss = true → v1 = v2 ∧ v1.isSome = true) ∧
          (endsWithBindingSStmts ss = true → v1.isSome = true)
      | _, _ => False
  | [], _, _, _ => by simp [evalSStmtsNoCall, evalSStmts, endsWithReturnSStmts, endsWithBindingSStmts]
  | [st], h, hSOut, hDOut => by
      simp only [noMethodCallSStmts, Bool.and_true] at h
      simp only [hasStateOutputSStmts, hasDataOutputSStmts, Bool.or_false] at hSOut hDOut
      have h1 := evalSStmtNoCall_state_eq props uc cp methods s st h hSOut hDOut
      simp only [evalSStmtsNoCall, evalSStmts]
      cases hN : evalSStmtNoCall props uc cp s st <;>
        cases hF : evalSStmt props uc cp methods s st <;>
        rw [hN, hF] at h1 <;> exact h1
  | st :: st2 :: rest, h, hSOut, hDOut => by
      simp only [noMethodCallSStmts, Bool.and_eq_true] at h
      simp only [hasStateOutputSStmts, hasDataOutputSStmts, Bool.or_eq_false_iff] at hSOut hDOut
      have h1 := evalSStmtNoCall_state_eq props uc cp methods s st h.1 hSOut.1 hDOut.1
      simp only [evalSStmtsNoCall, evalSStmts]
      cases hN1 : evalSStmtNoCall props uc cp s st with
      | error eN =>
          cases hF1 : evalSStmt props uc cp methods s st with
          | error eF => rw [hN1, hF1] at h1; simp [Bind.bind, Except.bind, h1]
          | ok _ => rw [hN1, hF1] at h1; exact False.elim h1
      | ok pN =>
          cases hF1 : evalSStmt props uc cp methods s st with
          | error _ => rw [hN1, hF1] at h1; exact False.elim h1
          | ok pF =>
              rw [hN1, hF1] at h1
              rcases pN with ⟨_, sN⟩; rcases pF with ⟨_, sF⟩
              rcases h1 with ⟨rfl, _, _⟩
              simp only [Bind.bind, Except.bind]
              have h2 := evalSStmtsNoCall_state_eq props uc cp methods sN (st2 :: rest)
                (by simp [noMethodCallSStmts, h.2]) (by simp [hasStateOutputSStmts, hSOut.2]) (by simp [hasDataOutputSStmts, hDOut.2])
              cases hN2 : evalSStmtsNoCall props uc cp sN (st2 :: rest) with
              | error eN2 =>
                  cases hF2 : evalSStmts props uc cp methods sN (st2 :: rest) with
                  | error eF2 => rw [hN2, hF2] at h2; exact h2
                  | ok _ => rw [hN2, hF2] at h2; exact False.elim h2
              | ok pN2 =>
                  cases hF2 : evalSStmts props uc cp methods sN (st2 :: rest) with
                  | error _ => rw [hN2, hF2] at h2; exact False.elim h2
                  | ok pF2 =>
                      rw [hN2, hF2] at h2
                      refine ⟨h2.1, ?_, ?_⟩
                      · intro hR; apply h2.2.1; simpa [endsWithReturnSStmts] using hR
                      · intro hB; apply h2.2.2; simpa [endsWithBindingSStmts] using hB
termination_by ss => (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem runSForLoopNoCall_eq_runSForLoop (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (iv : String) (body : List SStmt)
    (hNo : noMethodCallSStmts body = true)
    (hSOut : hasStateOutputSStmts body = false)
    (hDOut : hasDataOutputSStmts body = false) :
    ∀ (k : Nat) (s : SASTState) (cur step : Int),
      runSForLoopNoCall props uc cp iv body k s cur step =
        runSForLoop props uc cp methods iv body k s cur step
  | 0, _, _, _ => by unfold runSForLoopNoCall runSForLoop; rfl
  | k + 1, s, cur, step => by
      unfold runSForLoopNoCall runSForLoop
      let withIter : SASTState := { s with params := (iv, .vBigint cur) :: s.params }
      have hB := evalSStmtsNoCall_state_eq props uc cp methods withIter body hNo hSOut hDOut
      cases hN : evalSStmtsNoCall props uc cp withIter body with
      | error eN =>
          cases hF : evalSStmts props uc cp methods withIter body with
          | error eF =>
              rw [hN, hF] at hB; subst hB
              change (do let (_, sNext) ← evalSStmtsNoCall props uc cp withIter body; _) =
                     (do let (_, sNext) ← evalSStmts props uc cp methods withIter body; _)
              rw [hN, hF]; rfl
          | ok _ => rw [hN, hF] at hB; exact False.elim hB
      | ok pN =>
          cases hF : evalSStmts props uc cp methods withIter body with
          | error _ => rw [hN, hF] at hB; exact False.elim hB
          | ok pF =>
              rw [hN, hF] at hB
              change (do let (_, sNext) ← evalSStmtsNoCall props uc cp withIter body; _) =
                     (do let (_, sNext) ← evalSStmts props uc cp methods withIter body; _)
              rw [hN, hF]; simp only [Bind.bind, Except.bind, hB.1]
              exact runSForLoopNoCall_eq_runSForLoop props uc cp methods iv body hNo hSOut hDOut k _ (cur + step) step
termination_by k _ _ _ => (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))
end

mutual
private theorem evalSStmtNoCall_pure_pres (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (s : SASTState) :
    ∀ (st : SStmt), isPureSStmt st = true →
      ∀ v? s', evalSStmtNoCall props uc cp s st = .ok (v?, s') →
        s'.props = s.props ∧ s'.outputs = s.outputs
  | .varDecl _ init, _, _, _, h => by
      unfold evalSStmtNoCall at h
      cases hE : evalSExprNoCall props uc cp s init with
      | error _ => rw [hE] at h; simp [Bind.bind, Except.bind] at h
      | ok _ =>
          rw [hE] at h; simp only [Bind.bind, Except.bind, Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | .assign _ val, _, _, _, h => by
      unfold evalSStmtNoCall at h
      cases hE : evalSExprNoCall props uc cp s val with
      | error _ => rw [hE] at h; simp [Bind.bind, Except.bind] at h
      | ok _ =>
          rw [hE] at h; simp only [Bind.bind, Except.bind, Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | .assert cond, _, _, _, h => by
      unfold evalSStmtNoCall at h
      cases hE : evalSExprNoCall props uc cp s cond with
      | error _ => rw [hE] at h; simp [Bind.bind, Except.bind] at h
      | ok cv =>
          rw [hE] at h; simp only [Bind.bind, Except.bind] at h
          cases cv with
          | vBool b => cases b
                       · cases h
                       · simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
          | _ => cases h
  | .exprStmt e, _, _, _, h => by
      unfold evalSStmtNoCall at h
      cases hE : evalSExprNoCall props uc cp s e with
      | error _ => rw [hE] at h; simp [Bind.bind, Except.bind] at h
      | ok _ =>
          rw [hE] at h; simp only [Bind.bind, Except.bind, Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | .returnStmt e, _, _, _, h => by
      unfold evalSStmtNoCall at h
      cases hE : evalSExprNoCall props uc cp s e with
      | error _ => rw [hE] at h; simp [Bind.bind, Except.bind] at h
      | ok _ =>
          rw [hE] at h; simp only [Bind.bind, Except.bind, Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | .ifStmt cond thn els, hP, _, _, h => by
      simp only [isPureSStmt, Bool.and_eq_true] at hP
      unfold evalSStmtNoCall at h
      cases hE : evalSExprNoCall props uc cp s cond with
      | error _ => rw [hE] at h; simp [Bind.bind, Except.bind] at h
      | ok cv =>
          rw [hE] at h; simp only [Bind.bind, Except.bind] at h
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  cases hT : evalSStmtsNoCall props uc cp s thn with
                  | error _ => rw [hT] at h; cases h
                  | ok p =>
                      rw [hT] at h
                      simp only [Except.ok.injEq, Prod.mk.injEq] at h
                      rcases h with ⟨_, rfl⟩
                      exact evalSStmtsNoCall_pure_pres props uc cp s thn hP.1.2 p.1 p.2 hT
              | false =>
                  cases hF : evalSStmtsNoCall props uc cp s els with
                  | error _ => rw [hF] at h; cases h
                  | ok p =>
                      rw [hF] at h
                      simp only [Except.ok.injEq, Prod.mk.injEq] at h
                      rcases h with ⟨_, rfl⟩
                      exact evalSStmtsNoCall_pure_pres props uc cp s els hP.2 p.1 p.2 hF
          | _ => cases h
  | .forLoop iv start count step body, hP, _, _, h => by
      unfold evalSStmtNoCall at h
      cases hL : runSForLoopNoCall props uc cp iv body count s start step with
      | error _ => rw [hL] at h; simp [Bind.bind, Except.bind] at h
      | ok s1 =>
          rw [hL] at h
          simp only [Bind.bind, Except.bind, Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl⟩
          exact runSForLoopNoCall_pure_pres props uc cp iv body hP count s start step s1 hL
  | .updateProp _ _, hP, _, _, _ | .deserializeState _, hP, _, _, _
  | .addOutput _ _ _, hP, _, _, _ | .addRawOutput _ _ _, hP, _, _, _
  | .addDataOutput _ _ _, hP, _, _, _ | .callMethod _ _, hP, _, _, _
  | .ifOutput _ _ _ _, hP, _, _, _ => by simp [isPureSStmt] at hP
termination_by st => (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem evalSStmtsNoCall_pure_pres (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (s : SASTState) :
    ∀ (ss : List SStmt), isPureSStmts ss = true →
      ∀ v? s', evalSStmtsNoCall props uc cp s ss = .ok (v?, s') →
        s'.props = s.props ∧ s'.outputs = s.outputs
  | [], _, _, _, h => by
      simp only [evalSStmtsNoCall, Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | [st], hP, v?, s', h => by
      simp only [isPureSStmts, Bool.and_true] at hP
      exact evalSStmtNoCall_pure_pres props uc cp s st hP v? s' (by simpa [evalSStmtsNoCall] using h)
  | st :: st2 :: rest, hP, v?, s', h => by
      simp only [isPureSStmts, Bool.and_eq_true] at hP
      unfold evalSStmtsNoCall at h
      cases h1 : evalSStmtNoCall props uc cp s st with
      | error _ => rw [h1] at h; simp [Bind.bind, Except.bind] at h
      | ok p =>
          rw [h1] at h; simp only [Bind.bind, Except.bind] at h
          have hPres1 := evalSStmtNoCall_pure_pres props uc cp s st hP.1 p.1 p.2 h1
          have hPres2 := evalSStmtsNoCall_pure_pres props uc cp p.2 (st2 :: rest) (by simp [isPureSStmts, hP.2]) v? s' h
          exact ⟨hPres2.1.trans hPres1.1, hPres2.2.trans hPres1.2⟩
termination_by ss => (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem runSForLoopNoCall_pure_pres (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (iv : String) (body : List SStmt) (hP : isPureSStmts body = true) :
    ∀ (k : Nat) (s : SASTState) (cur step : Int) (s' : SASTState),
      runSForLoopNoCall props uc cp iv body k s cur step = .ok s' →
      s'.props = s.props ∧ s'.outputs = s.outputs
  | 0, s, _, _, s', h => by
      simp only [runSForLoopNoCall, Except.ok.injEq] at h; subst h; exact ⟨rfl, rfl⟩
  | k + 1, s, cur, step, s', h => by
      unfold runSForLoopNoCall at h; dsimp only at h
      let withIter : SASTState := { s with params := (iv, .vBigint cur) :: s.params }
      cases hB : evalSStmtsNoCall props uc cp withIter body with
      | error _ =>
          dsimp only [withIter] at hB; rw [hB] at h; simp [Bind.bind, Except.bind] at h
      | ok p =>
          have h1 := evalSStmtsNoCall_pure_pres props uc cp withIter body hP p.1 p.2 hB
          dsimp only [withIter] at hB; rw [hB] at h; simp only [Bind.bind, Except.bind] at h
          have h2 := runSForLoopNoCall_pure_pres props uc cp iv body hP k _ (cur + step) step s' h
          exact ⟨h2.1.trans h1.1, h2.2.trans h1.2⟩
termination_by k _ _ _ _ => (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))
end

private theorem noMethodCallBindings_append (bs1 bs2 : List ANFBinding) :
    noMethodCallBindings (bs1 ++ bs2) = (noMethodCallBindings bs1 && noMethodCallBindings bs2) := by
  induction bs1 with
  | nil => simp [noMethodCallBindings]
  | cons b rest ih =>
      rcases b with ⟨bn, bv, bl⟩
      simp only [List.cons_append, noMethodCallBindings, ih, Bool.and_assoc]

private theorem noMethodCallBindings_sMergeSnaps (armProps : List String) :
    ∀ (off : Nat) (rs : List String), noMethodCallBindings (sMergeSnapsFrom armProps off rs) = true
  | _, [] => rfl
  | off, r :: rs => by
      unfold sMergeSnapsFrom
      cases armProps.contains r <;>
        simp [noMethodCallBindings, noMethodCallValue, noMethodCallBindings_sMergeSnaps armProps (off + 1) rs]

private theorem noMethodCallBindings_sMergeRebinds (armProps : List String) :
    ∀ (off nextT : Nat) (rs : List String), noMethodCallBindings (sMergeRebindsFrom armProps off nextT rs) = true
  | _, _, [] => rfl
  | off, nextT, r :: rs => by
      unfold sMergeRebindsFrom
      cases armProps.contains r <;>
        simp [noMethodCallBindings, noMethodCallValue, noMethodCallBindings_sMergeRebinds armProps]

private theorem noMethodCallBindings_emitStatefulMergeTail (results armProps : List String) (startTemp : Nat) :
    noMethodCallBindings (emitStatefulMergeTail results armProps startTemp).1 = true := by
  rw [emitStatefulMergeTail_eq, noMethodCallBindings_append,
      noMethodCallBindings_sMergeSnaps, noMethodCallBindings_sMergeRebinds]
  rfl

private theorem noMethodCallBindings_renameLastBinding? {bs bs' : List ANFBinding} {ref nm : String}
    (hNo : noMethodCallBindings bs = true)
    (hRen : renameLastBinding? bs ref nm = some bs') :
    noMethodCallBindings bs' = true := by
  unfold renameLastBinding? at hRen
  cases hRev : bs.reverse with
  | nil => simp [hRev] at hRen
  | cons lastB revRest =>
      rcases lastB with ⟨bName, bVal, bLoc⟩
      simp only [hRev] at hRen
      split at hRen
      · injection hRen with hRenEq
        have hBs : bs = revRest.reverse ++ [⟨bName, bVal, bLoc⟩] := by
          have := congrArg List.reverse hRev
          simpa [List.reverse_reverse, List.reverse_cons] using this
        have hBs' : bs' = revRest.reverse ++ [⟨nm, bVal, bLoc⟩] := by
          rw [← hRenEq]; simp [List.reverse_cons]
        rw [hBs, noMethodCallBindings_append] at hNo
        rw [hBs', noMethodCallBindings_append]
        simpa [noMethodCallBindings] using hNo
      · simp at hRen

mutual
private theorem lowerSExpr_noMethodCall (ctx : LowerCtx) (hCtx : noMethodCallBindings ctx.bindings = true) :
    ∀ (e : SExpr), noMethodCallSExpr e = true →
      noMethodCallBindings (lowerSExpr ctx e).2.bindings = true
  | .intLit _, _ | .boolLit _, _ | .bytesLit _, _ | .prop _, _ | .getStateScript, _ => by
      simp [lowerSExpr, LowerCtx.emitFresh, noMethodCallBindings_append, hCtx, noMethodCallBindings, noMethodCallValue]
  | .var nm, _ => by
      unfold lowerSExpr
      cases ctx.locals.contains nm <;>
        simp [LowerCtx.emitFresh, noMethodCallBindings_append, hCtx, noMethodCallBindings, noMethodCallValue]
  | .binOp op l r rt, h => by
      simp only [noMethodCallSExpr, Bool.and_eq_true] at h
      have h1 := lowerSExpr_noMethodCall ctx hCtx l h.1
      have h2 := lowerSExpr_noMethodCall (lowerSExpr ctx l).2 h1 r h.2
      simp [lowerSExpr, LowerCtx.emitFresh, noMethodCallBindings_append, h2, noMethodCallBindings, noMethodCallValue]
  | .unaryOp op o rt, h => by
      have h1 := lowerSExpr_noMethodCall ctx hCtx o h
      simp [lowerSExpr, LowerCtx.emitFresh, noMethodCallBindings_append, h1, noMethodCallBindings, noMethodCallValue]
  | .call func args, h => by
      have h1 := lowerSExprs_noMethodCall ctx hCtx args h
      simp [lowerSExpr, LowerCtx.emitFresh, noMethodCallBindings_append, h1, noMethodCallBindings, noMethodCallValue]
  | .methodCall _ _, h => by simp [noMethodCallSExpr] at h
  | .ternary c t e, h => by
      simp only [noMethodCallSExpr, Bool.and_eq_true] at h
      have hC := lowerSExpr_noMethodCall ctx hCtx c h.1.1
      let ctx1 := (lowerSExpr ctx c).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hT := lowerSExpr_noMethodCall tInit rfl t h.1.2
      let tCtx := (lowerSExpr tInit t).2
      let tCtx' := if !needsRefMaterialize tCtx.bindings (lowerSExpr tInit t).1 then tCtx
        else (tCtx.emitFresh (.loadConst (.refAlias (lowerSExpr tInit t).1))).2
      have hT' : noMethodCallBindings tCtx'.bindings = true := by
        dsimp only [tCtx']
        cases hN : needsRefMaterialize tCtx.bindings (lowerSExpr tInit t).1 with
        | false => simp only [Bool.not_false, ↓reduceIte]; exact hT
        | true =>
            simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh]
            rw [noMethodCallBindings_append, hT]; rfl
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hE := lowerSExpr_noMethodCall eInit rfl e h.2
      let eCtx := (lowerSExpr eInit e).2
      let eCtx' := if !needsRefMaterialize eCtx.bindings (lowerSExpr eInit e).1 then eCtx
        else (eCtx.emitFresh (.loadConst (.refAlias (lowerSExpr eInit e).1))).2
      have hE' : noMethodCallBindings eCtx'.bindings = true := by
        dsimp only [eCtx']
        cases hN : needsRefMaterialize eCtx.bindings (lowerSExpr eInit e).1 with
        | false => simp only [Bool.not_false, ↓reduceIte]; exact hE
        | true =>
            simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh]
            rw [noMethodCallBindings_append, hE]; rfl
      unfold lowerSExpr; dsimp only [LowerCtx.emitFresh]
      rw [noMethodCallBindings_append]
      change (noMethodCallBindings ctx1.bindings &&
        noMethodCallBindings [⟨tempName eCtx'.nextTemp, .ifVal (lowerSExpr ctx c).1 tCtx'.bindings eCtx'.bindings [], none⟩]) = true
      rw [hC]; simp [noMethodCallBindings, noMethodCallValue, hT', hE']
  | .arrayLit elems, h => by
      have h1 := lowerSExprs_noMethodCall ctx hCtx elems h
      simp [lowerSExpr, LowerCtx.emitFresh, noMethodCallBindings_append, h1, noMethodCallBindings, noMethodCallValue]
  | .checkPreimage p _, h => by
      have h1 := lowerSExpr_noMethodCall ctx hCtx p h
      simp [lowerSExpr, LowerCtx.emitFresh, noMethodCallBindings_append, h1, noMethodCallBindings, noMethodCallValue]
  | .currentBlockHeight useProp, _ => by
      unfold lowerSExpr
      cases useProp
      · cases ctx.locals.contains "txPreimage" <;>
          simp [LowerCtx.emitFresh, noMethodCallBindings_append, hCtx, noMethodCallBindings, noMethodCallValue]
      · simp [LowerCtx.emitFresh, noMethodCallBindings_append, hCtx, noMethodCallBindings, noMethodCallValue]

private theorem lowerSExprs_noMethodCall (ctx : LowerCtx) (hCtx : noMethodCallBindings ctx.bindings = true) :
    ∀ (es : List SExpr), noMethodCallSExprs es = true →
      noMethodCallBindings (lowerSExprs ctx es).2.bindings = true
  | [], _ => hCtx
  | e :: es, h => by
      simp only [noMethodCallSExprs, Bool.and_eq_true] at h
      exact lowerSExprs_noMethodCall (lowerSExpr ctx e).2 (lowerSExpr_noMethodCall ctx hCtx e h.1) es h.2
end

mutual
private theorem lowerSStmt_noMethodCall (propNames : List String) (ctx : LowerCtx)
    (ra : List String) (hCtx : noMethodCallBindings ctx.bindings = true) :
    ∀ (st : SStmt), noMethodCallSStmt st = true →
      noMethodCallBindings (lowerSStmt propNames ctx st ra).bindings = true
  | .varDecl nm init, h => by
      have hI := lowerSExpr_noMethodCall { ctx with bindings := [] } rfl init h
      unfold lowerSStmt; dsimp only
      split
      · cases hR : renameLastBinding? (lowerSExpr { ctx with bindings := [] } init).2.bindings
            (lowerSExpr { ctx with bindings := [] } init).1 nm with
        | some bs' =>
            simp only [noMethodCallBindings_append, hCtx, noMethodCallBindings_renameLastBinding? hI hR, Bool.and_self]
        | none =>
            simp [LowerCtx.emitNamed, noMethodCallBindings_append, hCtx, hI, noMethodCallBindings, noMethodCallValue]
      · simp [LowerCtx.emitNamed, noMethodCallBindings_append, hCtx, hI, noMethodCallBindings, noMethodCallValue]
  | .assign nm val, h => by
      have h1 := lowerSExpr_noMethodCall ctx hCtx val h
      simp [lowerSStmt, LowerCtx.emitNamed, noMethodCallBindings_append, h1, noMethodCallBindings, noMethodCallValue]
  | .updateProp nm val, h => by
      have h1 := lowerSExpr_noMethodCall ctx hCtx val h
      simp [lowerSStmt, LowerCtx.emitFresh, noMethodCallBindings_append, h1, noMethodCallBindings, noMethodCallValue]
  | .assert cond, h => by
      have h1 := lowerSExpr_noMethodCall ctx hCtx cond h
      simp [lowerSStmt, LowerCtx.emitFresh, noMethodCallBindings_append, h1, noMethodCallBindings, noMethodCallValue]
  | .ifStmt cond thn els, h => by
      simp only [noMethodCallSStmt, Bool.and_eq_true] at h
      have hC := lowerSExpr_noMethodCall ctx hCtx cond h.1.1
      let ctx1 := (lowerSExpr ctx cond).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hT := lowerSStmts_noMethodCall propNames tInit ra rfl thn h.1.2
      let tCtx := lowerSStmts propNames tInit thn ra
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hE := lowerSStmts_noMethodCall propNames eInit ra rfl els h.2
      let eCtx := lowerSStmts propNames eInit els ra
      unfold lowerSStmt; dsimp only [LowerCtx.emitFresh]
      split
      · rw [noMethodCallBindings_append]
        change (noMethodCallBindings ctx1.bindings &&
          noMethodCallBindings [⟨_, .ifVal _ (tCtx.bindings ++ (emitStatefulMergeTail _ _ _).1)
            (eCtx.bindings ++ (emitStatefulMergeTail _ _ _).1) _, none⟩]) = true
        rw [hC]; simp [noMethodCallBindings, noMethodCallValue, noMethodCallBindings_append,
          noMethodCallBindings_emitStatefulMergeTail]
        exact ⟨hT, hE⟩
      · rw [noMethodCallBindings_append]
        change (noMethodCallBindings ctx1.bindings &&
          noMethodCallBindings [⟨_, .ifVal _ tCtx.bindings eCtx.bindings [], none⟩]) = true
        rw [hC]; simp [noMethodCallBindings, noMethodCallValue]
        exact ⟨hT, hE⟩
  | .ifOutput cond thn els bn, h => by
      simp only [noMethodCallSStmt, Bool.and_eq_true] at h
      have hC := lowerSExpr_noMethodCall ctx hCtx cond h.1.1
      let ctx1 := (lowerSExpr ctx cond).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hT0 := lowerSStmts_noMethodCall propNames tInit ra rfl thn h.1.2
      let tCtx0 := lowerSStmts propNames tInit thn ra
      let tCtx := if hasAnyOutputSStmts thn then tCtx0 else (tCtx0.emitFresh (.loadConst (.bytes ByteArray.empty))).2
      have hT : noMethodCallBindings tCtx.bindings = true := by
        dsimp only [tCtx]
        cases hH : hasAnyOutputSStmts thn with
        | true => simp only [↓reduceIte]; exact hT0
        | false =>
            simp only [Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh]
            rw [noMethodCallBindings_append, hT0]; rfl
      let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hE0 := lowerSStmts_noMethodCall propNames eInit ra rfl els h.2
      let eCtx0 := lowerSStmts propNames eInit els ra
      let eCtx := if hasAnyOutputSStmts els then eCtx0 else (eCtx0.emitFresh (.loadConst (.bytes ByteArray.empty))).2
      have hE : noMethodCallBindings eCtx.bindings = true := by
        dsimp only [eCtx]
        cases hH : hasAnyOutputSStmts els with
        | true => simp only [↓reduceIte]; exact hE0
        | false =>
            simp only [Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh]
            rw [noMethodCallBindings_append, hE0]; rfl
      unfold lowerSStmt; dsimp only [LowerCtx.emitNamed]
      rw [noMethodCallBindings_append]
      change (noMethodCallBindings ctx1.bindings &&
        noMethodCallBindings [⟨bn, .ifVal (lowerSExpr ctx cond).1 tCtx.bindings eCtx.bindings [], none⟩]) = true
      rw [hC]; simp [noMethodCallBindings, noMethodCallValue, hT, hE]
  | .forLoop iv start count step body, h => by
      let bReads := sstmtsReads body ++ ra
      let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
      have hB := lowerSStmts_noMethodCall propNames bInit bReads rfl body h
      unfold lowerSStmt; dsimp only [LowerCtx.emitFresh]
      rw [noMethodCallBindings_append, hCtx]
      change (true && noMethodCallBindings [⟨_, .loop count (lowerSStmts propNames bInit body bReads).bindings iv start step, none⟩]) = true
      simp [noMethodCallBindings, noMethodCallValue, hB]
  | .deserializeState pre, h => by
      have h1 := lowerSExpr_noMethodCall ctx hCtx pre h
      simp [lowerSStmt, LowerCtx.emitFresh, noMethodCallBindings_append, h1, noMethodCallBindings, noMethodCallValue]
  | .addOutput sats svs bn, h => by
      simp only [noMethodCallSStmt, Bool.and_eq_true] at h
      have h1 := lowerSExpr_noMethodCall ctx hCtx sats h.1
      have h2 := lowerSExprs_noMethodCall (lowerSExpr ctx sats).2 h1 svs h.2
      cases bn <;>
        simp [lowerSStmt, LowerCtx.emitFresh, LowerCtx.emitNamed, noMethodCallBindings_append, h2, noMethodCallBindings, noMethodCallValue]
  | .addRawOutput sats sb bn, h => by
      simp only [noMethodCallSStmt, Bool.and_eq_true] at h
      have h1 := lowerSExpr_noMethodCall ctx hCtx sats h.1
      have h2 := lowerSExpr_noMethodCall (lowerSExpr ctx sats).2 h1 sb h.2
      cases bn <;>
        simp [lowerSStmt, LowerCtx.emitFresh, LowerCtx.emitNamed, noMethodCallBindings_append, h2, noMethodCallBindings, noMethodCallValue]
  | .addDataOutput sats sb bn, h => by
      simp only [noMethodCallSStmt, Bool.and_eq_true] at h
      have h1 := lowerSExpr_noMethodCall ctx hCtx sats h.1
      have h2 := lowerSExpr_noMethodCall (lowerSExpr ctx sats).2 h1 sb h.2
      cases bn <;>
        simp [lowerSStmt, LowerCtx.emitFresh, LowerCtx.emitNamed, noMethodCallBindings_append, h2, noMethodCallBindings, noMethodCallValue]
  | .callMethod _ _, h => by simp [noMethodCallSStmt] at h
  | .exprStmt e, h => lowerSExpr_noMethodCall ctx hCtx e h
  | .returnStmt e, h => by
      have h1 := lowerSExpr_noMethodCall ctx hCtx e h
      unfold lowerSStmt; dsimp only; split
      · exact h1
      · simp [LowerCtx.emitFresh, noMethodCallBindings_append, h1, noMethodCallBindings, noMethodCallValue]

private theorem lowerSStmts_noMethodCall (propNames : List String) (ctx : LowerCtx)
    (ra : List String) (hCtx : noMethodCallBindings ctx.bindings = true) :
    ∀ (ss : List SStmt), noMethodCallSStmts ss = true →
      noMethodCallBindings (lowerSStmts propNames ctx ss ra).bindings = true
  | [], _ => hCtx
  | st :: rest, h => by
      simp only [noMethodCallSStmts, Bool.and_eq_true] at h
      exact lowerSStmts_noMethodCall propNames (lowerSStmt propNames ctx st (sstmtsReads rest ++ ra)) ra
        (lowerSStmt_noMethodCall propNames ctx (sstmtsReads rest ++ ra) hCtx st h.1) rest h.2
end

private theorem lookupMethod_map_lower (propNames : List String) (allMs : List SMethodAST) (nm : String) :
    ∀ (ms : List SMethodAST) (m : SMethodAST),
      lookupSMethod ms nm = some m →
      lookupMethod (ms.map (lowerStatefulMethodIn propNames allMs)) nm =
        some (lowerStatefulMethodIn propNames allMs m)
  | [], _, h => by simp [lookupSMethod] at h
  | m0 :: rest, m, h => by
      unfold lookupSMethod at h
      unfold lookupMethod
      simp only [List.map_cons, List.find?_cons] at h ⊢
      have hNm : (lowerStatefulMethodIn propNames allMs m0).name = m0.name := rfl
      rw [hNm]
      cases hEq : (m0.name == nm) with
      | true =>
          simp only [hEq, Option.some.injEq] at h ⊢
          subst h; rfl
      | false =>
          simp only [hEq] at h ⊢
          exact lookupMethod_map_lower propNames allMs nm rest m h

private theorem mem_of_lookupSMethod {ms : List SMethodAST} {nm : String} {m : SMethodAST}
    (h : lookupSMethod ms nm = some m) : m ∈ ms :=
  List.mem_of_find?_eq_some h

private theorem bindCallArgs_of_mapM (s : State) :
    ∀ (args paramNames : List String) (vs : List Value),
      args.mapM (lookupRef s) = .ok vs →
      args.length = paramNames.length →
      bindCallArgs s args paramNames = .ok (paramNames.zip vs)
  | [], [], [], _, _ => rfl
  | [], _ :: _, _, _, hLen => by simp at hLen
  | _ :: _, [], _, _, hLen => by simp at hLen
  | a :: as, p :: ps, vs, hMap, hLen => by
      simp only [List.mapM_cons] at hMap
      cases hA : lookupRef s a with
      | error e => rw [hA] at hMap; simp [Bind.bind, Except.bind] at hMap
      | ok v =>
          rw [hA] at hMap
          simp only [Bind.bind, Except.bind] at hMap
          cases hAs : as.mapM (lookupRef s) with
          | error e => rw [hAs] at hMap; cases hMap
          | ok vs' =>
              rw [hAs] at hMap
              simp only [Pure.pure, Except.pure, Except.ok.injEq] at hMap
              subst hMap
              unfold bindCallArgs
              rw [hA]
              simp only [Bind.bind, Except.bind, bindCallArgs_of_mapM s as ps vs' hAs (by simpa using hLen)]
              rfl

/-! ## 5. Stateful State-Refinement Invariant & Parameterized Soundness Theorems -/

private theorem foldl_setProp_txCtx_s :
    ∀ (xs : List (String × Value)) (s : State),
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s).txCtx = s.txCtx
  | [], _ => rfl
  | _ :: rest, _ => foldl_setProp_txCtx_s rest _

private theorem foldl_setProp_shadowedIters_s :
    ∀ (xs : List (String × Value)) (s : State),
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s).shadowedIters = s.shadowedIters
  | [], _ => rfl
  | _ :: rest, _ => foldl_setProp_shadowedIters_s rest _

private theorem foldl_setProp_txCtx_sast :
    ∀ (xs : List (String × Value)) (s : SASTState),
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s).txCtx = s.txCtx
  | [], _ => rfl
  | _ :: rest, _ => foldl_setProp_txCtx_sast rest _

private theorem evalValuePSNoCall_txCtx_eq_s (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (s s' : State) (v : ANFValue) (val : Value)
    (hNN : (match v with | .ifVal _ _ _ _ | .loop _ _ _ _ _ | .methodCall _ _ _ => false | _ => true) = true)
    (h : evalValuePSNoCall props uc cp s v = .ok (val, s')) :
    s'.txCtx = s.txCtx ∧ s'.shadowedIters = s.shadowedIters := by
  cases v with
  | ifVal _ _ _ _ | loop _ _ _ _ _ | methodCall _ _ _ => simp at hNN
  | loadParam nm =>
      unfold evalValuePSNoCall at h
      cases hL : s.lookupParam nm with
      | none => rw [hL] at h; cases h
      | some w => rw [hL] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | loadProp nm =>
      unfold evalValuePSNoCall at h
      cases hL : s.lookupProp nm with
      | none => rw [hL] at h; cases h
      | some w => rw [hL] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | loadConst c =>
      cases c with
      | int _ | bool _ | bytes _ | thisRef =>
          unfold evalValuePSNoCall at h
          injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
      | refAlias r =>
          unfold evalValuePSNoCall at h
          cases hL : lookupRef s r with
          | error _ => rw [hL] at h; cases h
          | ok w => rw [hL] at h; simp only [Bind.bind, Except.bind, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | binOp op l r rt =>
      unfold evalValuePSNoCall at h
      cases h1 : lookupRef s l with | error _ => rw [h1] at h; cases h | ok lv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : lookupRef s r with | error _ => rw [h2] at h; cases h | ok rv =>
      rw [h2] at h; dsimp only at h
      cases h3 : evalBinOp op lv rv rt with | error _ => rw [h3] at h; cases h | ok res =>
      rw [h3] at h; simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | unaryOp op o rt =>
      unfold evalValuePSNoCall at h
      cases h1 : lookupRef s o with | error _ => rw [h1] at h; cases h | ok ov =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : evalUnaryOpStateful op ov rt with | error _ => rw [h2] at h; cases h | ok res =>
      rw [h2] at h; simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | call fn args =>
      unfold evalValuePSNoCall at h
      cases h1 : args.mapM (lookupRef s) with | error _ => rw [h1] at h; cases h | ok vs =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : callBuiltinStateful? cp fn vs s.txCtx (props.any (fun p => !p.readonly)) with | error _ => rw [h2] at h; cases h | ok opt =>
      rw [h2] at h; dsimp only at h
      cases opt with | none => cases h | some res => injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
  | assert ref =>
      unfold evalValuePSNoCall at h
      cases h1 : lookupRef s ref with | error _ => rw [h1] at h; cases h | ok cv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases cv with
      | vBool b => cases b with | false => cases h | true => injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
      | _ => cases h
  | updateProp nm ref =>
      unfold evalValuePSNoCall at h
      cases h1 : lookupRef s ref with | error _ => rw [h1] at h; cases h | ok w =>
      rw [h1] at h; simp only [Bind.bind, Except.bind, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | getStateScript =>
      unfold evalValuePSNoCall at h
      cases h1 : serializeStatePropsChecked props s with | error _ => rw [h1] at h; cases h | ok sb =>
      rw [h1] at h; simp only [Bind.bind, Except.bind, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | checkPreimage pre _ _ =>
      unfold evalValuePSNoCall at h
      cases h1 : lookupRef s pre with | error _ => rw [h1] at h; cases h | ok pv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : pv.asBytes? with | none => rw [h2] at h; cases h | some bs =>
      rw [h2] at h; dsimp only at h
      by_cases hCP : (!Crypto.checkPreimageTx s.txCtx bs) = true
      · rw [if_pos hCP] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
      · rw [if_neg hCP] at h
        cases uc with
        | false => simp only [Bool.false_eq_true, ↓reduceIte] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩
        | true =>
            simp only [↓reduceIte] at h
            cases h3 : authCodePartChecked props bs cp with
            | error _ => rw [h3] at h; cases h
            | ok _ => rw [h3] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | deserializeState pre =>
      unfold evalValuePSNoCall at h
      cases h1 : lookupRef s pre with | error _ => rw [h1] at h; cases h | ok pv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : pv.asBytes? with | none => rw [h2] at h; cases h | some bs =>
      rw [h2] at h; dsimp only at h
      cases h3 : deserializeStateChecked props uc cp bs with | error _ => rw [h3] at h; cases h | ok dec =>
      rw [h3] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩
      exact ⟨foldl_setProp_txCtx_s _ _, foldl_setProp_shadowedIters_s _ _⟩
  | addOutput sats sv _ =>
      unfold evalValuePSNoCall at h
      cases h1 : lookupRef s sats with | error _ => rw [h1] at h; cases h | ok satV =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : sv.mapM (lookupRef s) with | error _ => rw [h2] at h; cases h | ok svs =>
      rw [h2] at h; dsimp only at h
      cases h3 : valueAsNum? satV with | none => rw [h3] at h; cases h | some satI =>
      rw [h3] at h; dsimp only at h
      cases h4 : serializeAddOutputValsChecked svs (props.filter (!·.readonly)) ByteArray.empty with | error _ => rw [h4] at h; cases h | ok sb =>
      rw [h4] at h; dsimp only at h
      cases h5 : computeStateOutputChecked cp sb satI (props.any (fun p => !p.readonly)) with | error _ => rw [h5] at h; cases h | ok ob =>
      rw [h5] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | addRawOutput sats sb =>
      unfold evalValuePSNoCall at h
      cases h1 : lookupRef s sats with | error _ => rw [h1] at h; cases h | ok satV =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : lookupRef s sb with | error _ => rw [h2] at h; cases h | ok scrV =>
      rw [h2] at h; dsimp only at h
      cases h3 : valueAsNum? satV with | none => rw [h3] at h; cases h | some satI =>
      cases h4 : valueAsBytesNum? scrV with | none => rw [h3, h4] at h; cases h | some scrB =>
      rw [h3, h4] at h; dsimp only at h
      cases h5 : buildRawOutputChecked satI scrB with | error _ => rw [h5] at h; cases h | ok ob =>
      rw [h5] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | addDataOutput sats sb =>
      unfold evalValuePSNoCall at h
      cases h1 : lookupRef s sats with | error _ => rw [h1] at h; cases h | ok satV =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : lookupRef s sb with | error _ => rw [h2] at h; cases h | ok scrV =>
      rw [h2] at h; dsimp only at h
      cases h3 : valueAsNum? satV with | none => rw [h3] at h; cases h | some satI =>
      cases h4 : valueAsBytesNum? scrV with | none => rw [h3, h4] at h; cases h | some scrB =>
      rw [h3, h4] at h; dsimp only at h
      cases h5 : buildRawOutputChecked satI scrB with | error _ => rw [h5] at h; cases h | ok ob =>
      rw [h5] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; exact ⟨rfl, rfl⟩
  | arrayLiteral elems =>
      unfold evalValuePSNoCall evalValueP at h
      cases h1 : elems.mapM (lookupRef s) with | error _ => rw [h1] at h; cases h | ok vs =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      split at h <;> (injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩)
  | rawScript _ _ _ =>
      unfold evalValuePSNoCall at h
      injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, rfl⟩

mutual
private theorem evalValuePS_txCtx_sublist_s (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) :
    ∀ (s s' : State) (v : ANFValue) (val : Value),
      evalValuePS props uc cp methods s v = .ok (val, s') →
      s'.txCtx = s.txCtx ∧ s'.shadowedIters.Sublist s.shadowedIters
  | s, s', .ifVal cond thn els _, val, h => by
      unfold evalValuePS at h; simp only [Bind.bind, Except.bind] at h
      cases hC : lookupRef s cond with
      | error _ => rw [hC] at h; cases h
      | ok cv =>
          rw [hC] at h
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  cases hT : evalBindingsPS props uc cp methods s thn with
                  | error _ => rw [hT] at h; cases h
                  | ok st =>
                      rw [hT] at h
                      have hTx := evalBindingsPS_txCtx_sublist_s props uc cp methods s st thn hT
                      cases hGL : thn.getLast? with
                      | none => simp [hGL] at h; rcases h with ⟨_, rfl⟩; exact hTx
                      | some lb =>
                          simp only [hGL] at h
                          cases hLk : st.lookupBinding lb.name <;> simp [hLk, pure, Except.pure] at h <;>
                            (rcases h with ⟨_, rfl⟩; exact hTx)
              | false =>
                  cases hE : evalBindingsPS props uc cp methods s els with
                  | error _ => rw [hE] at h; cases h
                  | ok se =>
                      rw [hE] at h
                      have hTx := evalBindingsPS_txCtx_sublist_s props uc cp methods s se els hE
                      cases hGL : els.getLast? with
                      | none => simp [hGL] at h; rcases h with ⟨_, rfl⟩; exact hTx
                      | some lb =>
                          simp only [hGL] at h
                          cases hLk : se.lookupBinding lb.name <;> simp [hLk, pure, Except.pure] at h <;>
                            (rcases h with ⟨_, rfl⟩; exact hTx)
          | _ => cases h
  | s, s', .loop cnt body iv start step, val, h => by
      unfold evalValuePS at h; simp only [Bind.bind, Except.bind] at h
      cases hL : runLoopPS props uc cp methods iv body cnt s start step with
      | error _ => rw [hL] at h; cases h
      | ok sl =>
          rw [hL] at h; simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl⟩
          exact runLoopPS_txCtx_sublist_s props uc cp methods iv body cnt s sl start step hL
  | s, s', .methodCall _ method args, val, h => by
      unfold evalValuePS evalMethodCallPS at h; simp only [Bind.bind, Except.bind] at h
      cases hM : lookupMethod methods method with
      | none => rw [hM] at h; cases h
      | some m =>
          rw [hM] at h; dsimp only at h
          cases hA : bindCallArgs s args (m.params.map (·.name)) with
          | error _ => rw [hA] at h; cases h
          | ok bp =>
              rw [hA] at h; dsimp only at h
              cases hB : evalBindingsPSNoCall props uc cp _ m.body with
              | error _ => rw [hB] at h; cases h
              | ok calleeOut =>
                  rw [hB] at h; dsimp only at h
                  cases hGL : m.body.getLast? with
                  | none => simp [hGL] at h
                  | some b =>
                      simp only [hGL] at h
                      cases hLk : calleeOut.lookupBinding b.name with
                      | none => simp [hLk] at h
                      | some rv =>
                          simp only [hLk, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
                          rcases h with ⟨_, rfl⟩; exact ⟨rfl, List.Sublist.refl _⟩
  | s, s', .loadParam nm, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.loadParam nm) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .loadProp nm, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.loadProp nm) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .loadConst c, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.loadConst c) val rfl (by cases c <;> (unfold evalValuePS at h; unfold evalValuePSNoCall; exact h)); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .binOp op l r rt, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.binOp op l r rt) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .unaryOp op o rt, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.unaryOp op o rt) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .call fn args, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.call fn args) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .assert ref, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.assert ref) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .updateProp nm ref, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.updateProp nm ref) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .getStateScript, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' .getStateScript val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .checkPreimage pre fl sig, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.checkPreimage pre fl sig) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .deserializeState pre, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.deserializeState pre) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .addOutput sats sv pre, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.addOutput sats sv pre) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .addRawOutput sats sb, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.addRawOutput sats sb) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .addDataOutput sats sb, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.addDataOutput sats sb) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
  | s, s', .arrayLiteral elems, val, h => by
      unfold evalValuePS evalValueP at h
      cases h1 : elems.mapM (lookupRef s) with | error _ => rw [h1] at h; cases h | ok _ =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      split at h <;> (injection h with hEq; have := congrArg Prod.snd hEq; subst this; exact ⟨rfl, List.Sublist.refl _⟩)
  | s, s', .rawScript bs i o, val, h => let res := evalValuePSNoCall_txCtx_eq_s props uc cp s s' (.rawScript bs i o) val rfl (by unfold evalValuePS at h; unfold evalValuePSNoCall; exact h); ⟨res.1, res.2 ▸ List.Sublist.refl _⟩
termination_by _ _ v _ _ => (sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem evalBindingsPS_txCtx_sublist_s (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) :
    ∀ (s s' : State) (bs : List ANFBinding),
      evalBindingsPS props uc cp methods s bs = .ok s' →
      s'.txCtx = s.txCtx ∧ s'.shadowedIters.Sublist s.shadowedIters
  | s, s', [], h => by rw [evalBindingsPS.eq_1] at h; injection h with hEq; subst hEq; exact ⟨rfl, List.Sublist.refl _⟩
  | s, s', ⟨nm, val, loc⟩ :: rest, h => by
      rw [evalBindingsPS.eq_2] at h; simp only [Bind.bind, Except.bind] at h
      cases hV : evalValuePS props uc cp methods s val with
      | error _ => rw [hV] at h; cases h
      | ok p =>
          rw [hV] at h
          have h1 := evalValuePS_txCtx_sublist_s props uc cp methods s p.2 val p.1 hV
          have h2 := evalBindingsPS_txCtx_sublist_s props uc cp methods (p.2.addBinding nm p.1) s' rest h
          exact ⟨h2.1.trans h1.1, h2.2.trans (List.filter_sublist.trans h1.2)⟩
termination_by _ _ bs _ => (sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem runLoopPS_txCtx_sublist_s (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) :
    ∀ (iv : String) (body : List ANFBinding) (rem : Nat) (s s' : State) (cur step : Int),
      runLoopPS props uc cp methods iv body rem s cur step = .ok s' →
      s'.txCtx = s.txCtx ∧ s'.shadowedIters.Sublist s.shadowedIters
  | _, _, 0, s, s', _, _, h => by rw [runLoopPS.eq_1] at h; injection h with hEq; subst hEq; exact ⟨rfl, List.Sublist.refl _⟩
  | iv, body, rem' + 1, s, s', cur, step, h => by
      rw [runLoopPS.eq_2] at h; simp only [Bind.bind, Except.bind] at h
      cases hB : evalBindingsPS props uc cp methods (s.enterLoopIter iv cur) body with
      | error _ => rw [hB] at h; cases h
      | ok sNext =>
          rw [hB] at h
          have h1 := evalBindingsPS_txCtx_sublist_s props uc cp methods (s.enterLoopIter iv cur) sNext body hB
          have h2 := runLoopPS_txCtx_sublist_s props uc cp methods iv body rem' (sNext.exitLoopIter iv) s' (cur + step) step h
          exact ⟨h2.1.trans h1.1, h2.2.trans (State.sublist_erase_of_sublist_cons h1.2)⟩
termination_by _ body rem _ _ _ _ _ => (sizeOf body, rem + 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))
end

private theorem evalValuePS_txCtx_eq_s (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (s s' : State) (v : ANFValue) (val : Value)
    (h : evalValuePS props uc cp methods s v = .ok (val, s')) : s'.txCtx = s.txCtx :=
  (evalValuePS_txCtx_sublist_s props uc cp methods s s' v val h).1

private theorem evalValuePS_shadowedIters_sublist_s (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (s s' : State) (v : ANFValue) (val : Value)
    (h : evalValuePS props uc cp methods s v = .ok (val, s')) : s'.shadowedIters.Sublist s.shadowedIters :=
  (evalValuePS_txCtx_sublist_s props uc cp methods s s' v val h).2

private theorem evalBindingsPS_txCtx_eq_s (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (s s' : State) (bs : List ANFBinding)
    (h : evalBindingsPS props uc cp methods s bs = .ok s') : s'.txCtx = s.txCtx :=
  (evalBindingsPS_txCtx_sublist_s props uc cp methods s s' bs h).1

private theorem evalBindingsPS_shadowedIters_sublist_s (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (s s' : State) (bs : List ANFBinding)
    (h : evalBindingsPS props uc cp methods s bs = .ok s') : s'.shadowedIters.Sublist s.shadowedIters :=
  (evalBindingsPS_txCtx_sublist_s props uc cp methods s s' bs h).2

/-- State-refinement invariant between direct stateful AST evaluation (`SASTState`)
and stateful ANF evaluation (`ANF.Eval.State`). -/
structure SStateRefines (props : List ANFProperty) (allowCall : Bool)
    (params locals : List String) (ast : SASTState) (anf : State) : Prop where
  paramsEq         : anf.params = ast.params
  propsEq          : ∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
                       anf.lookupProp k = ast.lookupProp k
  propsBound       : ∀ p ∈ props, (ast.lookupProp p.name).isSome = true
  outputsEq        : anf.outputs = ast.outputs
  localsEq         : ∀ x, x ∈ locals → anf.lookupBinding x = ast.lookupLocal x
  noExtraLocal     : ∀ x, x ∉ locals → ast.lookupLocal x = none
  localsBound      : ∀ x, x ∈ locals → (ast.lookupLocal x).isSome = true
  txCtxEq          : anf.txCtx = ast.txCtx
  shadowedNotLocal : ∀ x, x ∈ locals → anf.shadowedIters.contains x = false

/-- Soundness contract for private helper methods called via `.methodCall` / `.callMethod`. -/
def CalleeSound (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (sMethods : List SMethodAST) (aMethods : List ANFMethod) : Prop :=
  ∀ (nm : String) (m : SMethodAST),
    lookupSMethod sMethods nm = some m →
    m.isPublic = false →
    hasAnyOutputSStmts m.body = false →
    noMethodCallSStmts m.body = true →
    ∃ am,
      lookupMethod aMethods nm = some am ∧
      am.params = m.params ∧
      (∀ (sAst : SASTState) (sAnf : State),
        sAnf.params = sAst.params →
        (∀ k, sAnf.lookupProp k = sAst.lookupProp k) →
        (∀ p ∈ props, (sAst.lookupProp p.name).isSome = true) →
        sAnf.outputs = sAst.outputs →
        sAst.locals = [] →
        sAnf.txCtx = sAst.txCtx →
        (endsWithReturnSStmts m.body = true →
          match evalSStmtsNoCall props uc cp sAst m.body with
          | .error err => evalBindingsPSNoCall props uc cp sAnf am.body = .error err
          | .ok (v?, astOut) =>
              ∃ v anfOut lb,
                v? = some v ∧
                evalBindingsPSNoCall props uc cp sAnf am.body = .ok anfOut ∧
                am.body.getLast? = some lb ∧
                anfOut.lookupBinding lb.name = some v ∧
                (∀ k, anfOut.lookupProp k = astOut.lookupProp k) ∧
                (∀ p ∈ props, (astOut.lookupProp p.name).isSome = true) ∧
                anfOut.outputs = astOut.outputs) ∧
        (endsWithBindingSStmts m.body = true →
          match evalSStmtsNoCall props uc cp sAst m.body with
          | .error err => evalBindingsPSNoCall props uc cp sAnf am.body = .error err
          | .ok (v?, astOut) =>
              ∃ v anfOut lb rv,
                v? = some v ∧
                evalBindingsPSNoCall props uc cp sAnf am.body = .ok anfOut ∧
                am.body.getLast? = some lb ∧
                anfOut.lookupBinding lb.name = some rv ∧
                (∀ k, anfOut.lookupProp k = astOut.lookupProp k) ∧
                (∀ p ∈ props, (astOut.lookupProp p.name).isSome = true) ∧
                anfOut.outputs = astOut.outputs))

private theorem sStateRefines_pres {props : List ANFProperty} {allowCall : Bool}
    {params locals : List String} {ast : SASTState} {anf anf' : State}
    (hRef : SStateRefines props allowCall params locals ast anf)
    (hSafeLoc : ∀ x ∈ locals, isSafeUserName x = true)
    (hP : anf'.params = anf.params)
    (hPr : ∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
      anf'.lookupProp k = anf.lookupProp k)
    (hOut : anf'.outputs = anf.outputs)
    (hSf : ∀ x, isSafeUserName x = true → anf'.lookupBinding x = anf.lookupBinding x)
    (hTx : anf'.txCtx = anf.txCtx)
    (hNoSh : ∀ x ∈ locals, anf'.shadowedIters.contains x = false) :
    SStateRefines props allowCall params locals ast anf' where
  paramsEq         := hP.trans hRef.paramsEq
  propsEq          := fun k hk => (hPr k hk).trans (hRef.propsEq k hk)
  propsBound       := hRef.propsBound
  outputsEq        := hOut.trans hRef.outputsEq
  localsEq         := fun x hx => (hSf x (hSafeLoc x hx)).trans (hRef.localsEq x hx)
  noExtraLocal     := hRef.noExtraLocal
  localsBound      := hRef.localsBound
  txCtxEq          := hTx.trans hRef.txCtxEq
  shadowedNotLocal := hNoSh

private theorem sStateRefines_pres_sub {props : List ANFProperty} {allowCall : Bool}
    {params locals : List String} {ast : SASTState} {anf anf' : State}
    (hRef : SStateRefines props allowCall params locals ast anf)
    (hSafeLoc : ∀ x ∈ locals, isSafeUserName x = true)
    (hP : anf'.params = anf.params)
    (hPr : ∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
      anf'.lookupProp k = anf.lookupProp k)
    (hOut : anf'.outputs = anf.outputs)
    (hSf : ∀ x, isSafeUserName x = true → anf'.lookupBinding x = anf.lookupBinding x)
    (hTx : anf'.txCtx = anf.txCtx)
    (hSub : anf'.shadowedIters.Sublist anf.shadowedIters) :
    SStateRefines props allowCall params locals ast anf' :=
  sStateRefines_pres hRef hSafeLoc hP hPr hOut hSf hTx
    (fun x hx => State.contains_eq_false_of_sublist hSub (hRef.shadowedNotLocal x hx))

private theorem lookupBinding_of_shape_pres {ctx : LowerCtx} {e : SExpr} {anf1 anf2 : State} {v : Value}
    (hSafeLoc : ∀ x ∈ ctx.locals, isSafeUserName x = true)
    (hLk : anf1.lookupBinding (lowerSExpr ctx e).1 = some v)
    (hSf : ∀ x, isSafeUserName x = true → anf2.lookupBinding x = anf1.lookupBinding x)
    (hTmp : ∀ k, k < (lowerSExpr ctx e).2.nextTemp → anf2.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) :
    anf2.lookupBinding (lowerSExpr ctx e).1 = some v := by
  have hSh := lowerSExpr_shape ctx e
  dsimp only at hSh
  rcases hSh.2.2.2 with ⟨x, hx, hEq, _, _⟩ | ⟨k, _, hKlt, hEq⟩
  · rw [hEq] at hLk ⊢; rw [hSf x (hSafeLoc x hx)]; exact hLk
  · rw [hEq] at hLk ⊢; rw [hTmp k hKlt]; exact hLk

private theorem lookupRef_mapM_pres {anf1 anf2 : State} {refs : List String} {vs : List Value}
    (hM : refs.mapM (lookupRef anf1) = .ok vs)
    (hEq : ∀ r ∈ refs, lookupRef anf2 r = lookupRef anf1 r) :
    refs.mapM (lookupRef anf2) = .ok vs := by
  induction refs generalizing vs with
  | nil => exact hM
  | cons r rs ih =>
      simp only [List.mapM_cons] at hM ⊢
      rw [hEq r (.head _)]
      cases hR : lookupRef anf1 r with
      | error e => rw [hR] at hM; simp [Bind.bind, Except.bind] at hM
      | ok v =>
          rw [hR] at hM; simp only [Bind.bind, Except.bind] at hM ⊢
          cases hRs : rs.mapM (lookupRef anf1) with
          | error e => rw [hRs] at hM; cases hM
          | ok vs' =>
              rw [hRs] at hM
              rw [ih hRs (fun x hx => hEq x (.tail _ hx))]
              exact hM

private theorem lookupRef_addBinding_ne_s {s : State} {a b : String} (v : Value) (h : a ≠ b) :
    lookupRef (s.addBinding a v) b = lookupRef s b := by
  unfold lookupRef State.resolveRef
  rw [State.shadowedIters_contains_addBinding_ne s a b v (Ne.symm h), lookupBinding_addBinding_ne_s s v h]
  rfl

private theorem lookupRef_mapM_addTemp {s : State} {n : Nat} (v : Value)
    {refs : List String} {vs : List Value}
    (hM : refs.mapM (lookupRef s) = .ok vs)
    (hNe : ∀ r ∈ refs, tempName n ≠ r) :
    refs.mapM (lookupRef (s.addBinding (tempName n) v)) = .ok vs :=
  lookupRef_mapM_pres hM (fun r hr => lookupRef_addBinding_ne_s v (hNe r hr))

private theorem lowerSExprs_refs_shape (ctx : LowerCtx) :
    ∀ (es : List SExpr) (r : String),
      r ∈ (lowerSExprs ctx es).1 →
      (r ∈ ctx.locals) ∨ (∃ k, ctx.nextTemp ≤ k ∧ k < (lowerSExprs ctx es).2.nextTemp ∧ r = tempName k)
  | [], _, h => by simp [lowerSExprs] at h
  | e :: es, r, h => by
      simp only [lowerSExprs, List.mem_cons] at h
      have hSh1 := lowerSExpr_shape ctx e
      have hSh2 := lowerSExprs_shape (lowerSExpr ctx e).2 es
      dsimp only at hSh1 hSh2
      rcases h with rfl | hTail
      · rcases hSh1.2.2.2 with ⟨x, hx, hEq, _, _⟩ | ⟨k, hk1, hk2, hEq⟩
        · exact Or.inl (by rw [hEq]; exact hx)
        · exact Or.inr ⟨k, hk1, Nat.lt_of_lt_of_le hk2 hSh2.1, hEq⟩
      · rcases lowerSExprs_refs_shape (lowerSExpr ctx e).2 es r hTail with hL | ⟨k, hk1, hk2, hEq⟩
        · rw [hSh1.2.2.1] at hL; exact Or.inl hL
        · exact Or.inr ⟨k, Nat.le_trans hSh1.1 hk1, hk2, hEq⟩

private theorem evalMethodCall_bridge
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (sMethods : List SMethodAST) (aMethods : List ANFMethod)
    (hPropNePre : ∀ p ∈ props, p.name ≠ "txPreimage")
    (hCallee : CalleeSound props uc cp sMethods aMethods)
    (ast : SASTState) (anf : State) (nm : String) (m : SMethodAST)
    (argRefs : List String) (vs : List Value) (thisRef : String)
    (hLkM : lookupSMethod sMethods nm = some m)
    (hPriv : m.isPublic = false)
    (hNoOut : hasAnyOutputSStmts m.body = false)
    (hNoCall : noMethodCallSStmts m.body = true)
    (hArity : m.params.length = vs.length)
    (hMapA : argRefs.mapM (lookupRef anf) = .ok vs)
    (hLenA : argRefs.length = vs.length)
    (hParEq : anf.params = ast.params)
    (hPrEq : ∀ k, (k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) → anf.lookupProp k = ast.lookupProp k)
    (hPrB : ∀ p ∈ props, (ast.lookupProp p.name).isSome = true)
    (hOutEq : anf.outputs = ast.outputs)
    (hTxEq : anf.txCtx = ast.txCtx) :
    (endsWithReturnSStmts m.body = true →
      match evalMethodCallSAST props uc cp sMethods ast nm vs with
      | .error err => evalMethodCallPS props uc cp aMethods anf thisRef nm argRefs = .error err
      | .ok (v, astRet) =>
          ∃ anfRet,
            evalMethodCallPS props uc cp aMethods anf thisRef nm argRefs = .ok (v, anfRet) ∧
            anfRet.params = anf.params ∧
            anfRet.bindings = anf.bindings ∧
            (∀ k, (k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
              anfRet.lookupProp k = astRet.lookupProp k) ∧
            (∀ p ∈ props, (astRet.lookupProp p.name).isSome = true) ∧
            anfRet.outputs = astRet.outputs) ∧
    (endsWithBindingSStmts m.body = true →
      match evalMethodCallSAST props uc cp sMethods ast nm vs with
      | .error err => evalMethodCallPS props uc cp aMethods anf thisRef nm argRefs = .error err
      | .ok (_, astRet) =>
          ∃ rv anfRet,
            evalMethodCallPS props uc cp aMethods anf thisRef nm argRefs = .ok (rv, anfRet) ∧
            anfRet.params = anf.params ∧
            anfRet.bindings = anf.bindings ∧
            (∀ k, (k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
              anfRet.lookupProp k = astRet.lookupProp k) ∧
            (∀ p ∈ props, (astRet.lookupProp p.name).isSome = true) ∧
            anfRet.outputs = astRet.outputs) := by
  obtain ⟨am, hLkAM, hAmPar, hBodySound⟩ := hCallee nm m hLkM hPriv hNoOut hNoCall
  have hBind : bindCallArgs anf argRefs (am.params.map (·.name)) = .ok ((m.params.map (·.name)).zip vs) := by
    rw [hAmPar]
    exact bindCallArgs_of_mapM anf argRefs (m.params.map (·.name)) vs hMapA (by simp [hLenA, hArity])
  have hParPre : anf.lookupParam "txPreimage" = ast.lookupParam "txPreimage" := by
    unfold State.lookupParam SASTState.lookupParam; rw [hParEq]
  have hNoPreDecl : props.any (·.name == "txPreimage") = false := by
    cases hAny : props.any (·.name == "txPreimage") with
    | false => rfl
    | true =>
        rw [List.any_eq_true] at hAny
        rcases hAny with ⟨p, hp, hEq⟩
        exact absurd (eq_of_beq hEq) (hPropNePre p hp)
  let addedPre : Bool := !(props.any (·.name == "txPreimage")) && (ast.lookupParam "txPreimage").isSome
  let calleeAstProps : List (String × Value) :=
    if !(props.any (·.name == "txPreimage")) then
      match ast.lookupParam "txPreimage" with
      | some preV => ("txPreimage", preV) :: ast.props
      | none => ast.props
    else ast.props
  let calleeAnfProps : List (String × Value) :=
    if !(props.any (·.name == "txPreimage")) then
      match anf.lookupParam "txPreimage" with
      | some preV => ("txPreimage", preV) :: anf.props
      | none => anf.props
    else anf.props
  let calleeAst : SASTState := { params := (m.params.map (·.name)).zip vs, props := calleeAstProps, locals := [], outputs := ast.outputs, txCtx := ast.txCtx }
  let calleeAnf : State := { params := (m.params.map (·.name)).zip vs, props := calleeAnfProps, outputs := anf.outputs, txCtx := anf.txCtx }
  have hCalleePrEq : ∀ k, calleeAnf.lookupProp k = calleeAst.lookupProp k := by
    intro k
    dsimp only [calleeAnf, calleeAst, calleeAnfProps, calleeAstProps]
    rw [hNoPreDecl, hParPre]; simp only [Bool.not_false, ↓reduceIte]
    cases hP : ast.lookupParam "txPreimage" with
    | none => exact hPrEq k (Or.inr (by simp [hP]))
    | some preV =>
        by_cases hEq : k = "txPreimage"
        · subst hEq; simp [State.lookupProp, SASTState.lookupProp]
        · have hNe : ("txPreimage" == k) = false := beq_false_of_ne (Ne.symm hEq)
          have h1 := hPrEq k (Or.inl hEq)
          simpa [State.lookupProp, SASTState.lookupProp, hNe] using h1
  have hCalleePrB : ∀ p ∈ props, (calleeAst.lookupProp p.name).isSome = true := by
    intro p hp
    dsimp only [calleeAst, calleeAstProps]
    rw [hNoPreDecl]; simp only [Bool.not_false, ↓reduceIte]
    cases ast.lookupParam "txPreimage" with
    | none => exact hPrB p hp
    | some preV =>
        have hNe : ("txPreimage" == p.name) = false := beq_false_of_ne (Ne.symm (hPropNePre p hp))
        simpa [SASTState.lookupProp, hNe] using hPrB p hp
  have hSound := hBodySound calleeAst calleeAnf rfl hCalleePrEq hCalleePrB hOutEq rfl hTxEq
  have hLenNe : (vs.length != (m.params.map (·.name)).length) = false := by
    simp [hArity]
  have hRetHelper : ∀ (astOut : SASTState) (anfOut : State),
      (∀ k, anfOut.lookupProp k = astOut.lookupProp k) →
      (∀ p ∈ props, (astOut.lookupProp p.name).isSome = true) →
      let outAstProps := if addedPre then astOut.props.filter (·.fst != "txPreimage") else astOut.props
      let outAnfProps := if addedPre then anfOut.props.filter (·.fst != "txPreimage") else anfOut.props
      (∀ k, (k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
        State.lookupProp { anf with props := outAnfProps, outputs := anfOut.outputs } k =
        SASTState.lookupProp { ast with props := outAstProps, outputs := astOut.outputs } k) ∧
      (∀ p ∈ props, (SASTState.lookupProp { ast with props := outAstProps, outputs := astOut.outputs } p.name).isSome = true) := by
    intro astOut anfOut hOutPrEq hOutPrB
    constructor
    · intro k hk
      cases hAdd : addedPre with
      | false => exact hOutPrEq k
      | true =>
          have hNe : (k != "txPreimage") = true := by
            rcases hk with hK | hNone
            · simp [bne, beq_false_of_ne hK]
            · simp [addedPre, hNoPreDecl] at hAdd
              cases hP : ast.lookupParam "txPreimage" <;> simp [hP] at hAdd hNone
          unfold State.lookupProp SASTState.lookupProp
          simp only [↓reduceIte]
          rw [find?_filter_key_s (fun x => x != "txPreimage") k anfOut.props,
              find?_filter_key_s (fun x => x != "txPreimage") k astOut.props, hNe]
          exact hOutPrEq k
    · intro p hp
      cases hAdd : addedPre with
      | false => exact hOutPrB p hp
      | true =>
          have hNe : (p.name != "txPreimage") = true := by
            simp [bne, beq_false_of_ne (hPropNePre p hp)]
          unfold SASTState.lookupProp
          simp only [↓reduceIte]
          rw [find?_filter_key_s (fun x => x != "txPreimage") p.name astOut.props, hNe]
          exact hOutPrB p hp
  constructor
  · intro hEndRet
    have hR := hSound.1 hEndRet
    unfold evalMethodCallSAST evalMethodCallPS
    simp only [hLkM, hLkAM, hLenNe, Bool.false_eq_true, ↓reduceIte, hBind, hParPre, hNoPreDecl,
      Bool.not_false, Bool.true_and, Bind.bind, Except.bind]
    cases hP : ast.lookupParam "txPreimage" with
    | none =>
        have hEv0 : evalSStmtsNoCall props uc cp calleeAst m.body =
            evalSStmtsNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ast.props, locals := [], outputs := ast.outputs, txCtx := ast.txCtx } m.body := by
          simp [calleeAst, calleeAstProps, hNoPreDecl, hP]
        have hAnf0 : evalBindingsPSNoCall props uc cp
            { params := (m.params.map (·.name)).zip vs, props := calleeAnfProps, outputs := anf.outputs, txCtx := anf.txCtx } am.body =
            evalBindingsPSNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := anf.props, outputs := anf.outputs, txCtx := anf.txCtx } am.body := by
          simp [calleeAnfProps, hNoPreDecl, hParPre, hP]
        rw [hEv0] at hR
        cases hEv : evalSStmtsNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ast.props, locals := [], outputs := ast.outputs, txCtx := ast.txCtx } m.body with
        | error err =>
            rw [hEv] at hR; rw [hAnf0] at hR
            simp only [hR]
        | ok pOut =>
            rcases pOut with ⟨v?, astOut⟩
            rw [hEv] at hR
            obtain ⟨v, anfOut, lb, rfl, hEvAnf, hLast, hLkLast, hOutPrEq, hOutPrB, hOutOut⟩ := hR
            rw [hAnf0] at hEvAnf
            have hRetP := hRetHelper astOut anfOut hOutPrEq hOutPrB
            simp only [addedPre, hNoPreDecl, hP, Bool.not_false, Bool.true_and, Option.isSome_none, Bool.false_eq_true, ↓reduceIte] at hRetP
            simp only [hEvAnf, hLast, hLkLast, Pure.pure, Except.pure, Option.isSome_none, Bool.false_eq_true, ↓reduceIte]
            exact ⟨_, rfl, rfl, rfl, hRetP.1, hRetP.2, hOutOut⟩
    | some preV =>
        have hEv0 : evalSStmtsNoCall props uc cp calleeAst m.body =
            evalSStmtsNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ("txPreimage", preV) :: ast.props, locals := [], outputs := ast.outputs, txCtx := ast.txCtx } m.body := by
          simp [calleeAst, calleeAstProps, hNoPreDecl, hP]
        have hAnf0 : evalBindingsPSNoCall props uc cp
            { params := (m.params.map (·.name)).zip vs, props := calleeAnfProps, outputs := anf.outputs, txCtx := anf.txCtx } am.body =
            evalBindingsPSNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ("txPreimage", preV) :: anf.props, outputs := anf.outputs, txCtx := anf.txCtx } am.body := by
          simp [calleeAnfProps, hNoPreDecl, hParPre, hP]
        rw [hEv0] at hR
        cases hEv : evalSStmtsNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ("txPreimage", preV) :: ast.props, locals := [], outputs := ast.outputs, txCtx := ast.txCtx } m.body with
        | error err =>
            rw [hEv] at hR; rw [hAnf0] at hR
            simp only [hR]
        | ok pOut =>
            rcases pOut with ⟨v?, astOut⟩
            rw [hEv] at hR
            obtain ⟨v, anfOut, lb, rfl, hEvAnf, hLast, hLkLast, hOutPrEq, hOutPrB, hOutOut⟩ := hR
            rw [hAnf0] at hEvAnf
            have hRetP := hRetHelper astOut anfOut hOutPrEq hOutPrB
            simp only [addedPre, hNoPreDecl, hP, Bool.not_false, Bool.true_and, Option.isSome_some, ↓reduceIte] at hRetP
            simp only [hEvAnf, hLast, hLkLast, Pure.pure, Except.pure, Option.isSome_some, ↓reduceIte]
            exact ⟨_, rfl, rfl, rfl, hRetP.1, hRetP.2, hOutOut⟩
  · intro hEndBind
    have hB := hSound.2 hEndBind
    unfold evalMethodCallSAST evalMethodCallPS
    simp only [hLkM, hLkAM, hLenNe, Bool.false_eq_true, ↓reduceIte, hBind, hParPre, hNoPreDecl,
      Bool.not_false, Bool.true_and, Bind.bind, Except.bind]
    cases hP : ast.lookupParam "txPreimage" with
    | none =>
        have hEv0 : evalSStmtsNoCall props uc cp calleeAst m.body =
            evalSStmtsNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ast.props, locals := [], outputs := ast.outputs, txCtx := ast.txCtx } m.body := by
          simp [calleeAst, calleeAstProps, hNoPreDecl, hP]
        have hAnf0 : evalBindingsPSNoCall props uc cp
            { params := (m.params.map (·.name)).zip vs, props := calleeAnfProps, outputs := anf.outputs, txCtx := anf.txCtx } am.body =
            evalBindingsPSNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := anf.props, outputs := anf.outputs, txCtx := anf.txCtx } am.body := by
          simp [calleeAnfProps, hNoPreDecl, hParPre, hP]
        rw [hEv0] at hB
        cases hEv : evalSStmtsNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ast.props, locals := [], outputs := ast.outputs, txCtx := ast.txCtx } m.body with
        | error err =>
            rw [hEv] at hB; rw [hAnf0] at hB
            simp only [hB]
        | ok pOut =>
            rcases pOut with ⟨v?, astOut⟩
            rw [hEv] at hB
            obtain ⟨v, anfOut, lb, rv, rfl, hEvAnf, hLast, hLkLast, hOutPrEq, hOutPrB, hOutOut⟩ := hB
            rw [hAnf0] at hEvAnf
            have hRetP := hRetHelper astOut anfOut hOutPrEq hOutPrB
            simp only [addedPre, hNoPreDecl, hP, Bool.not_false, Bool.true_and, Option.isSome_none, Bool.false_eq_true, ↓reduceIte] at hRetP
            simp only [hEvAnf, hLast, hLkLast, Pure.pure, Except.pure, Option.isSome_none, Bool.false_eq_true, ↓reduceIte]
            exact ⟨rv, _, rfl, rfl, rfl, hRetP.1, hRetP.2, hOutOut⟩
    | some preV =>
        have hEv0 : evalSStmtsNoCall props uc cp calleeAst m.body =
            evalSStmtsNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ("txPreimage", preV) :: ast.props, locals := [], outputs := ast.outputs, txCtx := ast.txCtx } m.body := by
          simp [calleeAst, calleeAstProps, hNoPreDecl, hP]
        have hAnf0 : evalBindingsPSNoCall props uc cp
            { params := (m.params.map (·.name)).zip vs, props := calleeAnfProps, outputs := anf.outputs, txCtx := anf.txCtx } am.body =
            evalBindingsPSNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ("txPreimage", preV) :: anf.props, outputs := anf.outputs, txCtx := anf.txCtx } am.body := by
          simp [calleeAnfProps, hNoPreDecl, hParPre, hP]
        rw [hEv0] at hB
        cases hEv : evalSStmtsNoCall props uc cp { params := (m.params.map (·.name)).zip vs, props := ("txPreimage", preV) :: ast.props, locals := [], outputs := ast.outputs, txCtx := ast.txCtx } m.body with
        | error err =>
            rw [hEv] at hB; rw [hAnf0] at hB
            simp only [hB]
        | ok pOut =>
            rcases pOut with ⟨v?, astOut⟩
            rw [hEv] at hB
            obtain ⟨v, anfOut, lb, rv, rfl, hEvAnf, hLast, hLkLast, hOutPrEq, hOutPrB, hOutOut⟩ := hB
            rw [hAnf0] at hEvAnf
            have hRetP := hRetHelper astOut anfOut hOutPrEq hOutPrB
            simp only [addedPre, hNoPreDecl, hP, Bool.not_false, Bool.true_and, Option.isSome_some, ↓reduceIte] at hRetP
            simp only [hEvAnf, hLast, hLkLast, Pure.pure, Except.pure, Option.isSome_some, ↓reduceIte]
            exact ⟨rv, _, rfl, rfl, rfl, hRetP.1, hRetP.2, hOutOut⟩

private theorem lowerSExprs_length (ctx : LowerCtx) :
    ∀ (es : List SExpr), (lowerSExprs ctx es).1.length = es.length
  | [] => rfl
  | e :: es => by simp [lowerSExprs, lowerSExprs_length (lowerSExpr ctx e).2 es]

private theorem evalSExprs_length (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (sMethods : List SMethodAST) (ast : SASTState) :
    ∀ (es : List SExpr) (vs : List Value),
      evalSExprs props uc cp sMethods ast es = .ok vs → vs.length = es.length
  | [], _, h => by simp [evalSExprs] at h; subst h; rfl
  | e :: es, _, h => by
      unfold evalSExprs at h
      cases h1 : evalSExpr props uc cp sMethods ast e with
      | error _ => rw [h1] at h; simp [Bind.bind, Except.bind] at h
      | ok _ =>
          rw [h1] at h; simp only [Bind.bind, Except.bind] at h
          cases h2 : evalSExprs props uc cp sMethods ast es with
          | error _ => rw [h2] at h; cases h
          | ok vs' =>
              rw [h2] at h; simp only [Except.ok.injEq] at h
              subst h; simp [evalSExprs_length props uc cp sMethods ast es vs' h2]

mutual
theorem evalSExpr_lowerSExpr_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (sMethods : List SMethodAST) (aMethods : List ANFMethod) (allowCall : Bool)
    (hPropNePre : ∀ p ∈ props, p.name ≠ "txPreimage")
    (hCallee : allowCall = true → CalleeSound props uc cp sMethods aMethods)
    (ctx : LowerCtx) (ast : SASTState) (anf : State)
    (hRef : SStateRefines props allowCall ctx.params ctx.locals ast anf)
    (hSafeLoc : ∀ x ∈ ctx.locals, isSafeUserName x = true)
    (hNil : ctx.bindings = []) :
    ∀ (e : SExpr),
      checkSExprWF sMethods allowCall ctx.params ctx.locals e = true →
      let (ref, ctx') := lowerSExpr ctx e
      match evalSExpr props uc cp sMethods ast e with
      | .error err => evalBindingsPS props uc cp aMethods anf ctx'.bindings = .error err
      | .ok v =>
          ∃ anf',
            evalBindingsPS props uc cp aMethods anf ctx'.bindings = .ok anf' ∧
            anf'.lookupBinding ref = some v ∧
            anf'.params = anf.params ∧
            (∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
              anf'.lookupProp k = anf.lookupProp k) ∧
            anf'.outputs = anf.outputs ∧
            (∀ x, isSafeUserName x = true → anf'.lookupBinding x = anf.lookupBinding x) ∧
            (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) ∧
            anf'.shadowedIters.contains ref = false
  | .intLit i, _ => by
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBigint i), ?_, ?_, rfl, fun _ _ => rfl, rfl, ?_, ?_, ?_⟩
      · simp [evalBindingsPS, evalValuePS, Bind.bind, Except.bind]
      · exact lookupBinding_addBinding_self_s anf _ _
      · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
      · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
      · exact State.shadowedIters_contains_addBinding_self anf _ _
  | .boolLit b, _ => by
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBool b), ?_, ?_, rfl, fun _ _ => rfl, rfl, ?_, ?_, ?_⟩
      · simp [evalBindingsPS, evalValuePS, Bind.bind, Except.bind]
      · exact lookupBinding_addBinding_self_s anf _ _
      · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
      · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
      · exact State.shadowedIters_contains_addBinding_self anf _ _
  | .bytesLit bs, _ => by
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBytes bs), ?_, ?_, rfl, fun _ _ => rfl, rfl, ?_, ?_, ?_⟩
      · simp [evalBindingsPS, evalValuePS, Bind.bind, Except.bind]
      · exact lookupBinding_addBinding_self_s anf _ _
      · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
      · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
      · exact State.shadowedIters_contains_addBinding_self anf _ _
  | .var nm, _ => by
      unfold lowerSExpr evalSExpr
      cases hC : ctx.locals.contains nm with
      | true =>
          have hMem : nm ∈ ctx.locals := List.contains_iff_mem.mp hC
          obtain ⟨v, hV⟩ := Option.isSome_iff_exists.mp (hRef.localsBound nm hMem)
          have hAnfV : anf.lookupBinding nm = some v := (hRef.localsEq nm hMem).trans hV
          simp only [↓reduceIte, hV, hNil, evalBindingsPS]
          exact ⟨anf, rfl, hAnfV, rfl, fun _ _ => rfl, rfl, fun _ _ => rfl, fun _ _ => rfl, hRef.shadowedNotLocal nm hMem⟩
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
              refine ⟨anf.addBinding (tempName ctx.nextTemp) v, ?_, ?_, rfl, fun _ _ => rfl, rfl, ?_, ?_, ?_⟩
              · simp [evalBindingsPS, evalValuePS, hParamEq, hP, Bind.bind, Except.bind]
              · exact lookupBinding_addBinding_self_s anf _ _
              · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
              · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
              · exact State.shadowedIters_contains_addBinding_self anf _ _
  | .prop nm, hWF => by
      simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', bne_iff_ne] at hWF
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      have hPropEq : anf.lookupProp nm = ast.lookupProp nm :=
        hRef.propsEq nm (by rcases hWF.2 with hF | hNe; exact Or.inl hF; exact Or.inr (Or.inl hNe))
      cases hPr : ast.lookupProp nm with
      | none =>
          simp [evalBindingsPS, evalValuePS, hPropEq, hPr, Bind.bind, Except.bind]
      | some v =>
          refine ⟨anf.addBinding (tempName ctx.nextTemp) v, ?_, ?_, rfl, fun _ _ => rfl, rfl, ?_, ?_, ?_⟩
          · simp [evalBindingsPS, evalValuePS, hPropEq, hPr, Bind.bind, Except.bind]
          · exact lookupBinding_addBinding_self_s anf _ _
          · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
          · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
          · exact State.shadowedIters_contains_addBinding_self anf _ _
  | .binOp op l r rt, hWF => by
      simp only [checkSExprWF, Bool.and_eq_true] at hWF
      obtain ⟨hWFL, hWFR⟩ := hWF
      unfold lowerSExpr evalSExpr; dsimp only
      have hShL := lowerSExpr_shape ctx l; dsimp only at hShL
      have hIH1 := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
        ctx ast anf hRef hSafeLoc hNil l hWFL
      dsimp only at hIH1
      have hRNil := lowerSExpr_from_nil (lowerSExpr ctx l).2 r; dsimp only at hRNil
      let ctx1Nil : LowerCtx := { (lowerSExpr ctx l).2 with bindings := [] }
      have hShR := lowerSExpr_shape ctx1Nil r; dsimp only at hShR
      simp only [LowerCtx.emitFresh, hRNil.2.2.2.2, List.append_assoc]
      cases hEvL : evalSExpr props uc cp sMethods ast l with
      | error err =>
          simp only [hEvL] at hIH1
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH1]
      | ok lv =>
          simp only [hEvL] at hIH1
          obtain ⟨anf1, hEvB1, hLkL, hP1, hPr1, hOut1, hSf1, hTmp1, hShL1⟩ := hIH1
          have hRef1 : SStateRefines props allowCall ctx1Nil.params ctx1Nil.locals ast anf1 := by
            have hPEq : ctx1Nil.params = ctx.params := hShL.2.1
            have hLEq : ctx1Nil.locals = ctx.locals := hShL.2.2.1
            rw [hPEq, hLEq]
            exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
              (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
              (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
          have hSafe1 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
            have hLEq : ctx1Nil.locals = ctx.locals := hShL.2.2.1; rw [hLEq]; exact hSafeLoc
          have hWFR1 : checkSExprWF sMethods allowCall ctx1Nil.params ctx1Nil.locals r = true := by
            have hPEq : ctx1Nil.params = ctx.params := hShL.2.1
            have hLEq : ctx1Nil.locals = ctx.locals := hShL.2.2.1
            rw [hPEq, hLEq]; exact hWFR
          have hIH2 := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx1Nil ast anf1 hRef1 hSafe1 rfl r hWFR1
          dsimp only [ctx1Nil] at hIH2
          simp only [Bind.bind, Except.bind]
          cases hEvR : evalSExpr props uc cp sMethods ast r with
          | error err =>
              simp only [hEvR] at hIH2
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, hIH2]
          | ok rv =>
              simp only [hEvR] at hIH2
              obtain ⟨anf2, hEvB2, hLkR, hP2, hPr2, hOut2, hSf2, hTmp2, hShR2⟩ := hIH2
              have hLkL2 : lookupRef anf2 (lowerSExpr ctx l).1 = .ok lv :=
                lookupRef_of_lookupBinding_s (lookupBinding_of_shape_pres hSafeLoc hLkL hSf2 hTmp2)
                  (State.contains_eq_false_of_sublist (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf1 anf2 _ hEvB2) hShL1)
              have hLkR' : lookupRef anf2 (lowerSExpr (lowerSExpr ctx l).2 r).1 = .ok rv := by
                rw [hRNil.1]; exact lookupRef_of_lookupBinding_s hLkR hShR2
              simp only []
              cases hBin : evalBinOp op lv rv rt with
              | error err =>
                  simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, hEvB2,
                    evalBindingsPS, evalValuePS, hLkL2, hLkR', hBin]
              | ok v =>
                  have hNTge : ctx.nextTemp ≤ (lowerSExpr (lowerSExpr ctx l).2 r).2.nextTemp := by
                    have h1 : (lowerSExpr (lowerSExpr ctx l).2 r).2.nextTemp = (lowerSExpr ctx1Nil r).2.nextTemp := hRNil.2.1
                    have h2 : ctx1Nil.nextTemp = (lowerSExpr ctx l).2.nextTemp := rfl
                    omega
                  refine ⟨anf2.addBinding (tempName (lowerSExpr (lowerSExpr ctx l).2 r).2.nextTemp) v, ?_, ?_,
                    hP2.trans hP1, fun k hk => (hPr2 k hk).trans (hPr1 k hk), hOut2.trans hOut1, ?_, ?_, ?_⟩
                  · rw [evalBindingsPS_append, hEvB1]
                    simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEvB2]
                    simp [evalBindingsPS, evalValuePS, hLkL2, hLkR', hBin, Bind.bind, Except.bind, Pure.pure, Except.pure]
                  · exact lookupBinding_addBinding_self_s anf2 _ _
                  · intro x hx
                    exact ((lookupBinding_addBinding_ne_s anf2 v (tempName_ne_of_safe hx)).trans (hSf2 x hx)).trans (hSf1 x hx)
                  · intro k hk
                    have hkLt1 : k < (lowerSExpr ctx l).2.nextTemp := Nat.lt_of_lt_of_le hk hShL.1
                    exact ((lookupBinding_addBinding_ne_s anf2 v (tempName_ne_of_lt_s (by omega))).trans
                      (hTmp2 k hkLt1)).trans (hTmp1 k hk)
                  · exact State.shadowedIters_contains_addBinding_self anf2 _ _
  | .unaryOp op o rt, hWF => by
      simp only [checkSExprWF] at hWF
      unfold lowerSExpr evalSExpr; dsimp only
      have hSh := lowerSExpr_shape ctx o; dsimp only at hSh
      have hIH := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
        ctx ast anf hRef hSafeLoc hNil o hWF
      dsimp only at hIH
      simp only [LowerCtx.emitFresh]
      cases hEvO : evalSExpr props uc cp sMethods ast o with
      | error err =>
          simp only [hEvO] at hIH
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH]
      | ok ov =>
          simp only [hEvO] at hIH
          obtain ⟨anf1, hEvB1, hLkO, hP1, hPr1, hOut1, hSf1, hTmp1, hShO1⟩ := hIH
          have hLkORef : lookupRef anf1 (lowerSExpr ctx o).1 = .ok ov := lookupRef_of_lookupBinding_s hLkO hShO1
          simp only [Bind.bind, Except.bind]
          cases hUn : evalUnaryOpStateful op ov rt with
          | error err =>
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                evalBindingsPS, evalValuePS, hLkORef, hUn]
          | ok v =>
              refine ⟨anf1.addBinding (tempName (lowerSExpr ctx o).2.nextTemp) v, ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
              · simp [Bind.bind, Except.bind, Pure.pure, Except.pure,
                  evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkORef, hUn]
              · exact lookupBinding_addBinding_self_s anf1 _ _
              · intro x hx; exact (lookupBinding_addBinding_ne_s anf1 v (tempName_ne_of_safe hx)).trans (hSf1 x hx)
              · intro k hk; exact (lookupBinding_addBinding_ne_s anf1 v (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
              · exact State.shadowedIters_contains_addBinding_self anf1 _ _
  | .call func args, hWF => by
      simp only [checkSExprWF] at hWF
      unfold lowerSExpr evalSExpr; dsimp only
      have hSh := lowerSExprs_shape ctx args; dsimp only at hSh
      have hIH := evalSExprs_lowerSExprs_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
        ctx ast anf hRef hSafeLoc hNil args hWF
      dsimp only at hIH
      simp only [LowerCtx.emitFresh]
      cases hEvA : evalSExprs props uc cp sMethods ast args with
      | error err =>
          simp only [hEvA] at hIH
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH]
      | ok vs =>
          simp only [hEvA] at hIH
          obtain ⟨anf1, hEvB1, hMapA, hP1, hPr1, hOut1, hSf1, hTmp1⟩ := hIH
          have hTx1 : anf1.txCtx = ast.txCtx :=
            (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1).trans hRef.txCtxEq
          simp only [Bind.bind, Except.bind]
          cases hCall : callBuiltinStateful? cp func vs ast.txCtx (props.any (fun p => !p.readonly)) with
          | error err =>
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                evalBindingsPS, evalValuePS, hMapA, hTx1, hCall]
          | ok ov =>
              cases ov with
              | none =>
                  simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1,
                    evalBindingsPS, evalValuePS, hMapA, hTx1, hCall]
              | some v =>
                  refine ⟨anf1.addBinding (tempName (lowerSExprs ctx args).2.nextTemp) v, ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
                  · simp [Bind.bind, Except.bind, Pure.pure, Except.pure,
                      evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hMapA, hTx1, hCall]
                  · exact lookupBinding_addBinding_self_s anf1 _ _
                  · intro x hx; exact (lookupBinding_addBinding_ne_s anf1 v (tempName_ne_of_safe hx)).trans (hSf1 x hx)
                  · intro k hk; exact (lookupBinding_addBinding_ne_s anf1 v (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
                  · exact State.shadowedIters_contains_addBinding_self anf1 _ _
  | .methodCall method args, hWF => by
      simp only [checkSExprWF, Bool.and_eq_true] at hWF
      obtain ⟨⟨hAllowT, hWFArgs⟩, hCalleeWF⟩ := hWF
      subst hAllowT
      cases hLkM : lookupSMethod sMethods method with
      | none => rw [hLkM] at hCalleeWF; simp at hCalleeWF
      | some m =>
          rw [hLkM] at hCalleeWF
          simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hCalleeWF
          obtain ⟨⟨⟨hPriv, hArity⟩, hPure⟩, hEndRet⟩ := hCalleeWF
          have ⟨hNoOut, hNoCall⟩ := isPureSStmts_noOutput_noCall hPure
          unfold lowerSExpr evalSExpr; dsimp only
          have hSh := lowerSExprs_shape ctx args; dsimp only at hSh
          have hIH := evalSExprs_lowerSExprs_eq props uc cp sMethods aMethods true hPropNePre hCallee
            ctx ast anf hRef hSafeLoc hNil args hWFArgs
          dsimp only at hIH
          let argRefs := (lowerSExprs ctx args).1
          let ctx1 := (lowerSExprs ctx args).2
          let thisRef := tempName ctx1.nextTemp
          let resRef := tempName (ctx1.nextTemp + 1)
          simp only [LowerCtx.emitFresh]
          cases hEvA : evalSExprs props uc cp sMethods ast args with
          | error err =>
              simp only [hEvA] at hIH
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH]
          | ok vs =>
              simp only [hEvA] at hIH
              obtain ⟨anf1, hEvB1, hMapA, hP1, hPr1, hOut1, hSf1, hTmp1⟩ := hIH
              have hL1 : argRefs.length = args.length := lowerSExprs_length ctx args
              have hL2 : vs.length = args.length := evalSExprs_length props uc cp sMethods ast args vs hEvA
              have hLenA : argRefs.length = vs.length := by omega
              let anf1T := anf1.addBinding thisRef .vThis
              have hMapAT : argRefs.mapM (lookupRef anf1T) = .ok vs := by
                apply lookupRef_mapM_addTemp .vThis hMapA
                intro r hr hEq
                rcases lowerSExprs_refs_shape ctx args r hr with hInL | ⟨k, _, hKlt, hRk⟩
                · exact tempName_ne_of_safe (hSafeLoc r hInL) hEq
                · rw [hRk] at hEq
                  have hKEq : (lowerSExprs ctx args).2.nextTemp = k := tempName_inj hEq
                  omega
              have hEvThis : evalBindingsPS props uc cp aMethods anf (ctx1.bindings ++ [⟨thisRef, .loadConst .thisRef, none⟩]) = .ok anf1T := by
                rw [evalBindingsPS_append, hEvB1]
                simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, anf1T]
              have hBridge := (evalMethodCall_bridge props uc cp sMethods aMethods hPropNePre (hCallee rfl)
                ast anf1T method m argRefs vs thisRef hLkM hPriv hNoOut hNoCall (by omega) hMapAT hLenA
                (hP1.trans hRef.paramsEq)
                (fun k hk => (hPr1 k (Or.inr hk)).trans (hRef.propsEq k (Or.inr hk)))
                hRef.propsBound (hOut1.trans hRef.outputsEq)
                ((evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1).trans hRef.txCtxEq)).1 hEndRet
              simp only [Bind.bind, Except.bind]
              cases hMC : evalMethodCallSAST props uc cp sMethods ast method vs with
              | error err =>
                  rw [hMC] at hBridge
                  dsimp only [thisRef, argRefs, ctx1] at hBridge
                  rw [evalBindingsPS_append]
                  change (do let s1 ← evalBindingsPS props uc cp aMethods anf (ctx1.bindings ++ [(⟨thisRef, .loadConst .thisRef, none⟩ : ANFBinding)]); _) = _
                  rw [hEvThis]
                  simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hBridge]
              | ok pv =>
                  rcases pv with ⟨v, astRet⟩
                  rw [hMC] at hBridge
                  obtain ⟨anfRet, hEvMC, hPRet, hBRet, hPrRet, _, hOutRet⟩ := hBridge
                  have hEvMC' : evalMethodCallPS props uc cp aMethods anf1T (tempName (lowerSExprs ctx args).2.nextTemp) method (lowerSExprs ctx args).1 = .ok (v, anfRet) := hEvMC
                  have hPureRet : astRet.outputs = ast.outputs ∧
                      ∀ k, (k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
                        astRet.lookupProp k = ast.lookupProp k := by
                    unfold evalMethodCallSAST at hMC
                    have hArity' : (vs.length != (m.params.map (·.name)).length) = false := by
                      simp [hL2, hArity]
                    simp only [hLkM, hArity', Bool.false_eq_true, ↓reduceIte] at hMC
                    cases hBodyEv : evalSStmtsNoCall props uc cp _ m.body with
                    | error _ => rw [hBodyEv] at hMC; simp [Bind.bind, Except.bind] at hMC
                    | ok pO =>
                        have hPureP := evalSStmtsNoCall_pure_pres props uc cp _ m.body hPure pO.1 pO.2 hBodyEv
                        rw [hBodyEv] at hMC; simp only [Bind.bind, Except.bind] at hMC
                        cases hpv : pO.1 with
                        | none => rw [hpv] at hMC; cases hMC
                        | some v0 =>
                            rw [hpv] at hMC; simp only [Except.ok.injEq, Prod.mk.injEq] at hMC
                            rcases hMC with ⟨_, rfl⟩
                            refine ⟨hPureP.2, fun k hk => ?_⟩
                            have hNoPreDecl : props.any (·.name == "txPreimage") = false := by
                              cases hAny : props.any (·.name == "txPreimage") with
                              | false => rfl
                              | true =>
                                  rw [List.any_eq_true] at hAny
                                  rcases hAny with ⟨p, hp, hEq⟩
                                  exact absurd (eq_of_beq hEq) (hPropNePre p hp)
                            dsimp only [SASTState.lookupProp]
                            rw [hPureP.1]
                            cases hP : ast.lookupParam "txPreimage" with
                            | none => simp [hNoPreDecl]
                            | some preV =>
                                rcases hk with hNe | hNone
                                · have hNe1 : ("txPreimage" == k) = false := beq_false_of_ne (Ne.symm hNe)
                                  have hNe2 : (k != "txPreimage") = true := by simp [bne, beq_false_of_ne hNe]
                                  simp only [hNoPreDecl, Bool.not_false, Option.isSome_some, Bool.and_self, ↓reduceIte]
                                  rw [find?_filter_key_s (fun x => x != "txPreimage") k (("txPreimage", preV) :: ast.props), hNe2]
                                  simp [hNe1]
                                · simp [hP] at hNone
                  have hCtxLe : ctx.nextTemp ≤ ctx1.nextTemp := hSh.1
                  refine ⟨anfRet.addBinding resRef v, ?_, ?_, hPRet.trans hP1, ?_,
                    (hOutRet.trans hPureRet.1).trans hRef.outputsEq.symm, ?_, ?_, ?_⟩
                  · rw [evalBindingsPS_append]
                    change (do let s1 ← evalBindingsPS props uc cp aMethods anf (ctx1.bindings ++ [(⟨thisRef, .loadConst .thisRef, none⟩ : ANFBinding)]); _) = _
                    rw [hEvThis]
                    simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hEvMC', resRef, ctx1]
                  · exact lookupBinding_addBinding_self_s anfRet _ _
                  · intro k hk
                    rcases hk with hF | hk'
                    · cases hF
                    · exact ((hPrRet k hk').trans (hPureRet.2 k hk')).trans (hRef.propsEq k (Or.inr hk')).symm
                  · intro x hx
                    have h1 : (anfRet.addBinding resRef v).lookupBinding x = anfRet.lookupBinding x :=
                      lookupBinding_addBinding_ne_s anfRet v (tempName_ne_of_safe hx)
                    have h2 : anfRet.lookupBinding x = anf1T.lookupBinding x := by
                      unfold State.lookupBinding; rw [hBRet]
                    have h3 : anf1T.lookupBinding x = anf1.lookupBinding x :=
                      lookupBinding_addBinding_ne_s anf1 .vThis (tempName_ne_of_safe hx)
                    exact (h1.trans (h2.trans h3)).trans (hSf1 x hx)
                  · intro k hk
                    have h1 : (anfRet.addBinding resRef v).lookupBinding (tempName k) = anfRet.lookupBinding (tempName k) :=
                      lookupBinding_addBinding_ne_s anfRet v (tempName_ne_of_lt_s (by omega))
                    have h2 : anfRet.lookupBinding (tempName k) = anf1T.lookupBinding (tempName k) := by
                      unfold State.lookupBinding; rw [hBRet]
                    have h3 : anf1T.lookupBinding (tempName k) = anf1.lookupBinding (tempName k) :=
                      lookupBinding_addBinding_ne_s anf1 .vThis (tempName_ne_of_lt_s (by omega))
                    exact (h1.trans (h2.trans h3)).trans (hTmp1 k hk)
                  · exact State.shadowedIters_contains_addBinding_self anfRet _ _
  | .ternary c t e, hWF => by
      simp only [checkSExprWF, Bool.and_eq_true] at hWF
      obtain ⟨⟨hWFC, hWFT⟩, hWFE⟩ := hWF
      unfold lowerSExpr evalSExpr; dsimp only
      have hShC := lowerSExpr_shape ctx c; dsimp only at hShC
      have hIHC := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
        ctx ast anf hRef hSafeLoc hNil c hWFC
      dsimp only at hIHC
      let cRef := (lowerSExpr ctx c).1
      let ctx1 := (lowerSExpr ctx c).2
      let tInit : LowerCtx := { nextTemp := ctx1.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hShT := lowerSExpr_shape tInit t; dsimp only at hShT
      let tRef := (lowerSExpr tInit t).1
      let tCtx := (lowerSExpr tInit t).2
      let tCtx' := if !needsRefMaterialize tCtx.bindings tRef then tCtx else (tCtx.emitFresh (.loadConst (.refAlias tRef))).2
      have hTT : ctx1.nextTemp ≤ tCtx'.nextTemp := by
        have hTle : ctx1.nextTemp ≤ tCtx.nextTemp := hShT.1
        dsimp only [tCtx', LowerCtx.emitFresh]; split
        · exact hTle
        · simp only; omega
      let eInit : LowerCtx := { nextTemp := tCtx'.nextTemp, params := ctx1.params, locals := ctx1.locals, bindings := [] }
      have hShE := lowerSExpr_shape eInit e; dsimp only at hShE
      let eRef := (lowerSExpr eInit e).1
      let eCtx := (lowerSExpr eInit e).2
      let eCtx' := if !needsRefMaterialize eCtx.bindings eRef then eCtx else (eCtx.emitFresh (.loadConst (.refAlias eRef))).2
      have hEE : tCtx'.nextTemp ≤ eCtx'.nextTemp := by
        have hEle : tCtx'.nextTemp ≤ eCtx.nextTemp := hShE.1
        dsimp only [eCtx', LowerCtx.emitFresh]; split
        · exact hEle
        · simp only; omega
      have hCle : ctx.nextTemp ≤ ctx1.nextTemp := hShC.1
      have hAllLe : ctx.nextTemp ≤ eCtx'.nextTemp := Nat.le_trans hCle (Nat.le_trans hTT hEE)
      simp only [LowerCtx.emitFresh]
      cases hEvC : evalSExpr props uc cp sMethods ast c with
      | error err =>
          simp only [hEvC] at hIHC
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHC]
      | ok cv =>
          simp only [hEvC] at hIHC
          obtain ⟨anf1, hEvB1, hLkC, hP1, hPr1, hOut1, hSf1, hTmp1, hShC1⟩ := hIHC
          have hLkCRef : lookupRef anf1 cRef = .ok cv := lookupRef_of_lookupBinding_s hLkC hShC1
          have hRef1 : SStateRefines props allowCall ctx1.params ctx1.locals ast anf1 := by
            rw [hShC.2.1, hShC.2.2.1]
            exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
              (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
              (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
          have hSafe1 : ∀ x ∈ ctx1.locals, isSafeUserName x = true := by
            rw [hShC.2.2.1]; exact hSafeLoc
          simp only [Bind.bind, Except.bind]
          cases cv with
          | vBigint _ | vBytes _ | vOpaque _ | vThis =>
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkCRef, cRef]
          | vBool b =>
              cases b with
              | true =>
                  have hWFT' : checkSExprWF sMethods allowCall tInit.params tInit.locals t = true := by
                    change checkSExprWF sMethods allowCall ctx1.params ctx1.locals t = true
                    rw [hShC.2.1, hShC.2.2.1]; exact hWFT
                  have hIHT := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
                    tInit ast anf1 hRef1 hSafe1 rfl t hWFT'
                  dsimp only at hIHT
                  cases hEvT : evalSExpr props uc cp sMethods ast t with
                  | error err =>
                      simp only [hEvT] at hIHT
                      have hTErr : evalBindingsPS props uc cp aMethods anf1 tCtx'.bindings = .error err := by
                        cases hN : needsRefMaterialize tCtx.bindings tRef with
                        | false => simp only [tCtx', hN, Bool.not_false, ↓reduceIte]; exact hIHT
                        | true =>
                            simp only [tCtx', hN, Bool.not_true, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh, evalBindingsPS_append]
                            change (do let s1 ← evalBindingsPS props uc cp aMethods anf1 (lowerSExpr tInit t).2.bindings; _) = _
                            rw [hIHT]; rfl
                      have hIfErr := evalBindingsPS_ifVal_true_err props uc cp aMethods anf1
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] err hLkCRef hTErr
                      rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfErr
                  | ok v =>
                      simp only [hEvT] at hIHT
                      obtain ⟨anfT, hEvBT, hLkT, hPT, hPrT, hOutT, hSfT, hTmpT, hShT1⟩ := hIHT
                      have hTBranch : ∃ anfT',
                          evalBindingsPS props uc cp aMethods anf1 tCtx'.bindings = .ok anfT' ∧
                          (match tCtx'.bindings.getLast? with
                           | some lb => (anfT'.lookupBinding lb.name).getD (.vBool true)
                           | none => .vBool true) = v ∧
                          anfT'.params = anf1.params ∧
                          (∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
                            anfT'.lookupProp k = anf1.lookupProp k) ∧
                          anfT'.outputs = anf1.outputs ∧
                          (∀ x, isSafeUserName x = true → anfT'.lookupBinding x = anf1.lookupBinding x) ∧
                          (∀ k, k < ctx1.nextTemp → anfT'.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) := by
                        cases hN : needsRefMaterialize tCtx.bindings tRef with
                        | false =>
                            simp only [tCtx', hN, Bool.not_false, ↓reduceIte]
                            unfold needsRefMaterialize at hN
                            cases hGL : tCtx.bindings.getLast? with
                            | none => simp [hGL] at hN
                            | some lb =>
                                rw [hGL] at hN; simp only [bne_eq_false_iff_eq] at hN
                                refine ⟨anfT, hEvBT, ?_, hPT, hPrT, hOutT, hSfT, hTmpT⟩
                                dsimp only; rw [hN, hLkT]; rfl
                        | true =>
                            simp only [tCtx', hN, Bool.not_true, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh]
                            have hLkTRef : lookupRef anfT tRef = .ok v := lookupRef_of_lookupBinding_s hLkT hShT1
                            refine ⟨anfT.addBinding (tempName tCtx.nextTemp) v, ?_, ?_, hPT, hPrT, hOutT, ?_, ?_⟩
                            · rw [evalBindingsPS_append]
                              change (do let s1 ← evalBindingsPS props uc cp aMethods anf1 (lowerSExpr tInit t).2.bindings; _) = _
                              rw [hEvBT]
                              simp [evalBindingsPS, evalValuePS, hLkTRef, Bind.bind, Except.bind, Pure.pure, Except.pure, tRef]
                            · dsimp only [tCtx]; rw [List.getLast?_concat]
                              change ((anfT.addBinding (tempName tCtx.nextTemp) v).lookupBinding (tempName tCtx.nextTemp)).getD (.vBool true) = v
                              rw [lookupBinding_addBinding_self_s]; rfl
                            · intro x hx; exact (lookupBinding_addBinding_ne_s anfT v (tempName_ne_of_safe hx)).trans (hSfT x hx)
                            · intro k hk
                              have : k < tCtx.nextTemp := Nat.lt_of_lt_of_le hk hShT.1
                              exact (lookupBinding_addBinding_ne_s anfT v (tempName_ne_of_lt_s this)).trans (hTmpT k hk)
                      obtain ⟨anfT', hEvBT', hLastV, hPT', hPrT', hOutT', hSfT', hTmpT'⟩ := hTBranch
                      have hIfOk := evalBindingsPS_ifVal_true_ok props uc cp aMethods anf1 anfT'
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] hLkCRef hEvBT'
                      rw [hLastV] at hIfOk
                      refine ⟨anfT'.addBinding (tempName eCtx'.nextTemp) v, ?_, ?_,
                        hPT'.trans hP1, fun k hk => (hPrT' k hk).trans (hPr1 k hk), hOutT'.trans hOut1, ?_, ?_, ?_⟩
                      · simp only [evalBindingsPS_append, hEvB1, Bind.bind, Except.bind]; exact hIfOk
                      · exact lookupBinding_addBinding_self_s anfT' _ _
                      · intro x hx
                        exact ((lookupBinding_addBinding_ne_s anfT' v (tempName_ne_of_safe hx)).trans (hSfT' x hx)).trans (hSf1 x hx)
                      · intro k hk
                        exact ((lookupBinding_addBinding_ne_s anfT' v (tempName_ne_of_lt_s (by omega))).trans
                          (hTmpT' k (by omega))).trans (hTmp1 k hk)
                      · exact State.shadowedIters_contains_addBinding_self anfT' _ _
              | false =>
                  have hWFE' : checkSExprWF sMethods allowCall eInit.params eInit.locals e = true := by
                    change checkSExprWF sMethods allowCall ctx1.params ctx1.locals e = true
                    rw [hShC.2.1, hShC.2.2.1]; exact hWFE
                  have hIHE := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
                    eInit ast anf1 hRef1 hSafe1 rfl e hWFE'
                  dsimp only at hIHE
                  cases hEvE : evalSExpr props uc cp sMethods ast e with
                  | error err =>
                      simp only [hEvE] at hIHE
                      have hEErr : evalBindingsPS props uc cp aMethods anf1 eCtx'.bindings = .error err := by
                        cases hN : needsRefMaterialize eCtx.bindings eRef with
                        | false => simp only [eCtx', hN, Bool.not_false, ↓reduceIte]; exact hIHE
                        | true =>
                            simp only [eCtx', hN, Bool.not_true, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh, evalBindingsPS_append]
                            change (do let s1 ← evalBindingsPS props uc cp aMethods anf1 (lowerSExpr eInit e).2.bindings; _) = _
                            rw [hIHE]; rfl
                      have hIfErr := evalBindingsPS_ifVal_false_err props uc cp aMethods anf1
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] err hLkCRef hEErr
                      rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfErr
                  | ok v =>
                      simp only [hEvE] at hIHE
                      obtain ⟨anfE, hEvBE, hLkE, hPE, hPrE, hOutE, hSfE, hTmpE, hShE1⟩ := hIHE
                      have hEBranch : ∃ anfE',
                          evalBindingsPS props uc cp aMethods anf1 eCtx'.bindings = .ok anfE' ∧
                          (match eCtx'.bindings.getLast? with
                           | some lb => (anfE'.lookupBinding lb.name).getD (.vBool false)
                           | none => .vBool false) = v ∧
                          anfE'.params = anf1.params ∧
                          (∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
                            anfE'.lookupProp k = anf1.lookupProp k) ∧
                          anfE'.outputs = anf1.outputs ∧
                          (∀ x, isSafeUserName x = true → anfE'.lookupBinding x = anf1.lookupBinding x) ∧
                          (∀ k, k < ctx1.nextTemp → anfE'.lookupBinding (tempName k) = anf1.lookupBinding (tempName k)) := by
                        cases hN : needsRefMaterialize eCtx.bindings eRef with
                        | false =>
                            simp only [eCtx', hN, Bool.not_false, ↓reduceIte]
                            unfold needsRefMaterialize at hN
                            cases hGL : eCtx.bindings.getLast? with
                            | none => simp [hGL] at hN
                            | some lb =>
                                rw [hGL] at hN; simp only [bne_eq_false_iff_eq] at hN
                                refine ⟨anfE, hEvBE, ?_, hPE, hPrE, hOutE, hSfE, fun k hk => hTmpE k (Nat.lt_of_lt_of_le hk hTT)⟩
                                dsimp only; rw [hN, hLkE]; rfl
                        | true =>
                            simp only [eCtx', hN, Bool.not_true, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh]
                            have hLkERef : lookupRef anfE eRef = .ok v := lookupRef_of_lookupBinding_s hLkE hShE1
                            refine ⟨anfE.addBinding (tempName eCtx.nextTemp) v, ?_, ?_, hPE, hPrE, hOutE, ?_, ?_⟩
                            · rw [evalBindingsPS_append]
                              change (do let s1 ← evalBindingsPS props uc cp aMethods anf1 (lowerSExpr eInit e).2.bindings; _) = _
                              rw [hEvBE]
                              simp [evalBindingsPS, evalValuePS, hLkERef, Bind.bind, Except.bind, Pure.pure, Except.pure, eRef]
                            · dsimp only [eCtx]; rw [List.getLast?_concat]
                              change ((anfE.addBinding (tempName eCtx.nextTemp) v).lookupBinding (tempName eCtx.nextTemp)).getD (.vBool false) = v
                              rw [lookupBinding_addBinding_self_s]; rfl
                            · intro x hx; exact (lookupBinding_addBinding_ne_s anfE v (tempName_ne_of_safe hx)).trans (hSfE x hx)
                            · intro k hk
                              have hkLtE : k < eCtx.nextTemp := Nat.lt_of_lt_of_le hk (Nat.le_trans hTT hShE.1)
                              exact (lookupBinding_addBinding_ne_s anfE v (tempName_ne_of_lt_s hkLtE)).trans (hTmpE k (Nat.lt_of_lt_of_le hk hTT))
                      obtain ⟨anfE', hEvBE', hLastV, hPE', hPrE', hOutE', hSfE', hTmpE'⟩ := hEBranch
                      have hIfOk := evalBindingsPS_ifVal_false_ok props uc cp aMethods anf1 anfE'
                        (tempName eCtx'.nextTemp) cRef tCtx'.bindings eCtx'.bindings [] hLkCRef hEvBE'
                      rw [hLastV] at hIfOk
                      refine ⟨anfE'.addBinding (tempName eCtx'.nextTemp) v, ?_, ?_,
                        hPE'.trans hP1, fun k hk => (hPrE' k hk).trans (hPr1 k hk), hOutE'.trans hOut1, ?_, ?_, ?_⟩
                      · simp only [evalBindingsPS_append, hEvB1, Bind.bind, Except.bind]; exact hIfOk
                      · exact lookupBinding_addBinding_self_s anfE' _ _
                      · intro x hx
                        exact ((lookupBinding_addBinding_ne_s anfE' v (tempName_ne_of_safe hx)).trans (hSfE' x hx)).trans (hSf1 x hx)
                      · intro k hk
                        exact ((lookupBinding_addBinding_ne_s anfE' v (tempName_ne_of_lt_s (by omega))).trans
                          (hTmpE' k (by omega))).trans (hTmp1 k hk)
                      · exact State.shadowedIters_contains_addBinding_self anfE' _ _
  | .arrayLit elems, hWF => by
      simp only [checkSExprWF] at hWF
      unfold lowerSExpr evalSExpr; dsimp only
      have hSh := lowerSExprs_shape ctx elems; dsimp only at hSh
      have hIH := evalSExprs_lowerSExprs_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
        ctx ast anf hRef hSafeLoc hNil elems hWF
      dsimp only at hIH
      simp only [LowerCtx.emitFresh]
      cases hEvA : evalSExprs props uc cp sMethods ast elems with
      | error err =>
          simp only [hEvA] at hIH
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH]
      | ok vs =>
          simp only [hEvA] at hIH
          obtain ⟨anf1, hEvB1, hMapA, hP1, hPr1, hOut1, hSf1, hTmp1⟩ := hIH
          simp only [Bind.bind, Except.bind]
          have hArr := astArrayVal_eq_evalValuePS props uc cp aMethods anf1 (lowerSExprs ctx elems).1 vs hMapA
          refine ⟨anf1.addBinding (tempName (lowerSExprs ctx elems).2.nextTemp) (astArrayVal vs), ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
          · simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, hArr]
          · exact lookupBinding_addBinding_self_s anf1 _ _
          · intro x hx; exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_safe hx)).trans (hSf1 x hx)
          · intro k hk; exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
          · exact State.shadowedIters_contains_addBinding_self anf1 _ _
  | .checkPreimage p flag, hWF => by
      simp only [checkSExprWF] at hWF
      unfold lowerSExpr evalSExpr; dsimp only
      have hSh := lowerSExpr_shape ctx p; dsimp only at hSh
      have hIH := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
        ctx ast anf hRef hSafeLoc hNil p hWF
      dsimp only at hIH
      simp only [LowerCtx.emitFresh]
      cases hEvP : evalSExpr props uc cp sMethods ast p with
      | error err =>
          simp only [hEvP] at hIH
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH]
      | ok pv =>
          simp only [hEvP] at hIH
          obtain ⟨anf1, hEvB1, hLkP, hP1, hPr1, hOut1, hSf1, hTmp1, hShP1⟩ := hIH
          have hLkPRef : lookupRef anf1 (lowerSExpr ctx p).1 = .ok pv := lookupRef_of_lookupBinding_s hLkP hShP1
          simp only [Bind.bind, Except.bind]
          cases hAs : pv.asBytes? with
          | none =>
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkPRef, hAs]
          | some bytes =>
              have hTx1 : anf1.txCtx = ast.txCtx :=
                (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1).trans hRef.txCtxEq
              by_cases hCP : Crypto.checkPreimageTx ast.txCtx bytes = false
              · simp only [hCP, Bool.not_false, ↓reduceIte]
                refine ⟨anf1.addBinding (tempName (lowerSExpr ctx p).2.nextTemp) (.vBool false), ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
                · simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkPRef, hAs, hTx1, hCP]
                · exact lookupBinding_addBinding_self_s anf1 _ _
                · intro x hx; exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_safe hx)).trans (hSf1 x hx)
                · intro k hk; exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
                · exact State.shadowedIters_contains_addBinding_self anf1 _ _
              · have hCPt : Crypto.checkPreimageTx ast.txCtx bytes = true := by cases h : Crypto.checkPreimageTx ast.txCtx bytes <;> simp_all
                simp only [hCPt, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                cases uc with
                | false =>
                    simp only [Bool.false_eq_true, ↓reduceIte]
                    refine ⟨anf1.addBinding (tempName (lowerSExpr ctx p).2.nextTemp) (.vBool (Stack.Eval.castToBoolBytes bytes)), ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
                    · simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkPRef, hAs, hTx1, hCPt]
                    · exact lookupBinding_addBinding_self_s anf1 _ _
                    · intro x hx; exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_safe hx)).trans (hSf1 x hx)
                    · intro k hk; exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
                    · exact State.shadowedIters_contains_addBinding_self anf1 _ _
                | true =>
                    simp only [↓reduceIte]
                    cases hAuth : authCodePartChecked props bytes cp with
                    | error err =>
                        simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkPRef, hAs, hTx1, hCPt, hAuth]
                    | ok u =>
                        simp only []
                        refine ⟨anf1.addBinding (tempName (lowerSExpr ctx p).2.nextTemp) (.vBool (Stack.Eval.castToBoolBytes bytes)), ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
                        · simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkPRef, hAs, hTx1, hCPt, hAuth]
                        · exact lookupBinding_addBinding_self_s anf1 _ _
                        · intro x hx; exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_safe hx)).trans (hSf1 x hx)
                        · intro k hk; exact (lookupBinding_addBinding_ne_s anf1 _ (tempName_ne_of_lt_s (by omega))).trans (hTmp1 k hk)
                        · exact State.shadowedIters_contains_addBinding_self anf1 _ _
  | .getStateScript, _ => by
      simp only [lowerSExpr, LowerCtx.emitFresh, hNil, List.nil_append, evalSExpr]
      have hSerEq : serializeStatePropsChecked props anf = serializeStatePropsChecked props ast.toPropsOnlyAnf :=
        serializeStatePropsChecked_props_eq props (fun p hp => hRef.propsEq p.name (Or.inr (Or.inl (hPropNePre p hp))))
      cases hSer : serializeStatePropsChecked props ast.toPropsOnlyAnf with
      | error err =>
          simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hSerEq, hSer]
      | ok bs =>
          simp only [Bind.bind, Except.bind]
          refine ⟨anf.addBinding (tempName ctx.nextTemp) (.vBytes bs), ?_, ?_, rfl, fun _ _ => rfl, rfl, ?_, ?_, ?_⟩
          · simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hSerEq, hSer]
          · exact lookupBinding_addBinding_self_s anf _ _
          · intro x hx; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx)
          · intro k hk; exact lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk)
          · exact State.shadowedIters_contains_addBinding_self anf _ _
  | .currentBlockHeight useProp, hWF => by
      unfold lowerSExpr evalSExpr
      -- Shared continuation after resolving `preV` and `preRef`
      have hCont : ∀ (preRef : String) (ctx1 : LowerCtx) (anf1 : State) (preV : Value),
          ctx.nextTemp ≤ ctx1.nextTemp →
          evalBindingsPS props uc cp aMethods anf ctx1.bindings = .ok anf1 →
          lookupRef anf1 preRef = .ok preV →
          anf1.params = anf.params →
          (∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
            anf1.lookupProp k = anf.lookupProp k) →
          anf1.outputs = anf.outputs →
          (∀ x, isSafeUserName x = true → anf1.lookupBinding x = anf.lookupBinding x) →
          (∀ k, k < ctx.nextTemp → anf1.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) →
          let (ltRef, ctx2) := ctx1.emitFresh (.call "extractLocktime" [preRef])
          let (limRef, ctx3) := ctx2.emitFresh (.loadConst (.int 500000000))
          let (okRef, ctx4) := ctx3.emitFresh (.binOp "<" ltRef limRef none)
          let (_, ctx5) := ctx4.emitFresh (.assert okRef)
          match (do
            let lt ← match ← callBuiltinStateful? cp "extractLocktime" [preV] with
              | some v => .ok v
              | none => .error (.unsupported "call extractLocktime")
            let okV ← evalBinOp "<" lt (.vBigint 500000000) none
            match okV with
            | .vBool true => .ok lt
            | .vBool false => .error .assertFailed
            | _ => .error (.typeError "assert expects boolean")) with
          | .error err => evalBindingsPS props uc cp aMethods anf ctx5.bindings = .error err
          | .ok v =>
              ∃ anf',
                evalBindingsPS props uc cp aMethods anf ctx5.bindings = .ok anf' ∧
                anf'.lookupBinding ltRef = some v ∧
                anf'.params = anf.params ∧
                (∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
                  anf'.lookupProp k = anf.lookupProp k) ∧
                anf'.outputs = anf.outputs ∧
                (∀ x, isSafeUserName x = true → anf'.lookupBinding x = anf.lookupBinding x) ∧
                (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k)) ∧
                anf'.shadowedIters.contains ltRef = false := by
        intro preRef ctx1 anf1 preV hGe hEv1 hLkPre hP1 hPr1 hOut1 hSf1 hTmp1
        dsimp only [LowerCtx.emitFresh]
        have hExtEq : callBuiltinStateful? cp "extractLocktime" [preV] anf1.txCtx (props.any (fun p => !p.readonly)) =
            callBuiltinStateful? cp "extractLocktime" [preV] := rfl
        cases hExt : callBuiltinStateful? cp "extractLocktime" [preV] with
        | error err =>
            simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS_append, hEv1, evalBindingsPS, evalValuePS, hLkPre, hExtEq, hExt]
        | ok ov =>
            cases ov with
            | none =>
                simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS_append, hEv1, evalBindingsPS, evalValuePS, hLkPre, hExtEq, hExt]
                rfl
            | some lt =>
                let n := ctx1.nextTemp
                let anf2 := anf1.addBinding (tempName n) lt
                let anf3 := anf2.addBinding (tempName (n + 1)) (.vBigint 500000000)
                have hEv23 : evalBindingsPS props uc cp aMethods anf
                    (ctx1.bindings ++ [⟨tempName n, .call "extractLocktime" [preRef], none⟩] ++
                     [⟨tempName (n + 1), .loadConst (.int 500000000), none⟩]) = .ok anf3 := by
                  rw [evalBindingsPS_append, evalBindingsPS_append, hEv1]
                  simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS, evalValuePS, hLkPre, hExtEq, hExt, anf2, anf3]
                have hLkLt3 : lookupRef anf3 (tempName n) = .ok lt := by
                  apply lookupRef_of_lookupBinding_s
                  · rw [lookupBinding_addBinding_ne_s anf2 _ (tempName_ne_of_lt_s (by omega)), lookupBinding_addBinding_self_s]
                  · exact State.contains_eq_false_of_sublist List.filter_sublist (State.shadowedIters_contains_addBinding_self anf1 _ _)
                have hLkLim3 : lookupRef anf3 (tempName (n + 1)) = .ok (.vBigint 500000000) :=
                  lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf2 _ _) (State.shadowedIters_contains_addBinding_self anf2 _ _)
                simp only [Bind.bind, Except.bind]
                cases hCmp : evalBinOp "<" lt (.vBigint 500000000) none with
                | error err =>
                    rw [evalBindingsPS_append, evalBindingsPS_append, hEv23]
                    simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hLkLt3, hLkLim3, hCmp, n]
                | ok okV =>
                    let anf4 := anf3.addBinding (tempName (n + 1 + 1)) okV
                    have hEv4 : evalBindingsPS props uc cp aMethods anf
                        (ctx1.bindings ++ [⟨tempName n, .call "extractLocktime" [preRef], none⟩] ++
                         [⟨tempName (n + 1), .loadConst (.int 500000000), none⟩] ++
                         [⟨tempName (n + 1 + 1), .binOp "<" (tempName n) (tempName (n + 1)) none, none⟩]) = .ok anf4 := by
                      rw [evalBindingsPS_append, hEv23]
                      simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS, evalValuePS, hLkLt3, hLkLim3, hCmp, anf4, n]
                    have hLkOk4 : lookupRef anf4 (tempName (n + 1 + 1)) = .ok okV :=
                      lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf3 _ _) (State.shadowedIters_contains_addBinding_self anf3 _ _)
                    cases okV with
                    | vBool b =>
                        cases b with
                        | false =>
                            rw [evalBindingsPS_append, hEv4]
                            simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hLkOk4, n]
                        | true =>
                            let anf5 := anf4.addBinding (tempName (n + 1 + 1 + 1)) (.vBool true)
                            refine ⟨anf5, ?_, ?_, hP1, hPr1, hOut1, ?_, ?_, ?_⟩
                            · rw [evalBindingsPS_append, hEv4]
                              simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS, evalValuePS, hLkOk4, anf5, n]
                            · simp only [anf5, anf4, anf3, anf2, n]
                              rw [lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_lt_s (by omega)),
                                  lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_lt_s (by omega)),
                                  lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_lt_s (by omega)),
                                  lookupBinding_addBinding_self_s]
                            · intro x hx
                              simp only [anf5, anf4, anf3, anf2]
                              rw [lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_safe hx),
                                  lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_safe hx),
                                  lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_safe hx),
                                  lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_safe hx)]
                              exact hSf1 x hx
                            · intro k hk
                              simp only [anf5, anf4, anf3, anf2]
                              rw [lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_lt_s (by omega)),
                                  lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_lt_s (by omega)),
                                  lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_lt_s (by omega)),
                                  lookupBinding_addBinding_ne_s _ _ (tempName_ne_of_lt_s (by omega))]
                              exact hTmp1 k hk
                            · exact State.contains_eq_false_of_sublist
                                (List.filter_sublist.trans (List.filter_sublist.trans List.filter_sublist))
                                (State.shadowedIters_contains_addBinding_self anf1 _ _)
                    | vBigint _ | vBytes _ | vOpaque _ | vThis =>
                        rw [evalBindingsPS_append, hEv4]
                        simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hLkOk4, n]
      cases useProp with
      | true =>
          simp only [checkSExprWF, ↓reduceIte, Bool.not_eq_true'] at hWF
          have hPropEq : anf.lookupProp "txPreimage" = ast.lookupProp "txPreimage" :=
            hRef.propsEq "txPreimage" (Or.inl hWF)
          simp only [↓reduceIte]
          cases hPr : ast.lookupProp "txPreimage" with
          | none =>
              simp [LowerCtx.emitFresh, hNil, evalBindingsPS, evalValuePS, hPropEq, hPr, Bind.bind, Except.bind]
          | some preV =>
              have hEv1 : evalBindingsPS props uc cp aMethods anf (ctx.emitFresh (.loadProp "txPreimage")).2.bindings =
                  .ok (anf.addBinding (tempName ctx.nextTemp) preV) := by
                simp [LowerCtx.emitFresh, hNil, evalBindingsPS, evalValuePS, hPropEq, hPr, Bind.bind, Except.bind]
              exact hCont (tempName ctx.nextTemp) (ctx.emitFresh (.loadProp "txPreimage")).2
                (anf.addBinding (tempName ctx.nextTemp) preV) preV
                (by simp [LowerCtx.emitFresh]) hEv1
                (lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf _ _) (State.shadowedIters_contains_addBinding_self anf _ _))
                rfl (fun _ _ => rfl) rfl
                (fun x hx => lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx))
                (fun k hk => lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk))
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases hC : ctx.locals.contains "txPreimage" with
          | true =>
              have hMem : "txPreimage" ∈ ctx.locals := List.contains_iff_mem.mp hC
              obtain ⟨preV, hV⟩ := Option.isSome_iff_exists.mp (hRef.localsBound "txPreimage" hMem)
              have hAnfV : anf.lookupBinding "txPreimage" = some preV := (hRef.localsEq "txPreimage" hMem).trans hV
              simp only [↓reduceIte, hV]
              exact hCont "txPreimage" ctx anf preV (Nat.le_refl _) (by rw [hNil, evalBindingsPS])
                (lookupRef_of_lookupBinding_s hAnfV (hRef.shadowedNotLocal "txPreimage" hMem)) rfl (fun _ _ => rfl) rfl (fun _ _ => rfl) (fun _ _ => rfl)
          | false =>
              have hLocNone : ast.lookupLocal "txPreimage" = none :=
                hRef.noExtraLocal "txPreimage" (not_mem_of_contains_false_s hC)
              have hParEq : anf.lookupParam "txPreimage" = ast.lookupParam "txPreimage" := by
                unfold State.lookupParam SASTState.lookupParam; rw [hRef.paramsEq]
              simp only [Bool.false_eq_true, ↓reduceIte, hLocNone]
              cases hP : ast.lookupParam "txPreimage" with
              | none =>
                  simp [LowerCtx.emitFresh, hNil, evalBindingsPS, evalValuePS, hParEq, hP, Bind.bind, Except.bind]
              | some preV =>
                  have hEv1 : evalBindingsPS props uc cp aMethods anf (ctx.emitFresh (.loadParam "txPreimage")).2.bindings =
                      .ok (anf.addBinding (tempName ctx.nextTemp) preV) := by
                    simp [LowerCtx.emitFresh, hNil, evalBindingsPS, evalValuePS, hParEq, hP, Bind.bind, Except.bind]
                  have hC1 := hCont (ctx.emitFresh (.loadParam "txPreimage")).1 (ctx.emitFresh (.loadParam "txPreimage")).2
                      (anf.addBinding (tempName ctx.nextTemp) preV) preV
                      (by simp [LowerCtx.emitFresh]) hEv1
                      (lookupRef_of_lookupBinding_s (lookupBinding_addBinding_self_s anf _ _) (State.shadowedIters_contains_addBinding_self anf _ _))
                      rfl (fun _ _ => rfl) rfl
                      (fun x hx => lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_safe hx))
                      (fun k hk => lookupBinding_addBinding_ne_s anf _ (tempName_ne_of_lt_s hk))
                  simpa [Bind.bind, Except.bind, hP] using hC1

theorem evalSExprs_lowerSExprs_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (sMethods : List SMethodAST) (aMethods : List ANFMethod) (allowCall : Bool)
    (hPropNePre : ∀ p ∈ props, p.name ≠ "txPreimage")
    (hCallee : allowCall = true → CalleeSound props uc cp sMethods aMethods)
    (ctx : LowerCtx) (ast : SASTState) (anf : State)
    (hRef : SStateRefines props allowCall ctx.params ctx.locals ast anf)
    (hSafeLoc : ∀ x ∈ ctx.locals, isSafeUserName x = true)
    (hNil : ctx.bindings = []) :
    ∀ (es : List SExpr),
      checkSExprsWF sMethods allowCall ctx.params ctx.locals es = true →
      let (refs, ctx') := lowerSExprs ctx es
      match evalSExprs props uc cp sMethods ast es with
      | .error err => evalBindingsPS props uc cp aMethods anf ctx'.bindings = .error err
      | .ok vs =>
          ∃ anf',
            evalBindingsPS props uc cp aMethods anf ctx'.bindings = .ok anf' ∧
            refs.mapM (lookupRef anf') = .ok vs ∧
            anf'.params = anf.params ∧
            (∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
              anf'.lookupProp k = anf.lookupProp k) ∧
            anf'.outputs = anf.outputs ∧
            (∀ x, isSafeUserName x = true → anf'.lookupBinding x = anf.lookupBinding x) ∧
            (∀ k, k < ctx.nextTemp → anf'.lookupBinding (tempName k) = anf.lookupBinding (tempName k))
  | [], _ => by
      simp only [lowerSExprs, hNil, evalSExprs]
      exact ⟨anf, by rw [evalBindingsPS], rfl, rfl, fun _ _ => rfl, rfl, fun _ _ => rfl, fun _ _ => rfl⟩
  | e :: es, hWF => by
      simp only [checkSExprsWF, Bool.and_eq_true] at hWF
      obtain ⟨hWFE, hWFEs⟩ := hWF
      unfold lowerSExprs evalSExprs; dsimp only
      have hShE := lowerSExpr_shape ctx e; dsimp only at hShE
      have hIH1 := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
        ctx ast anf hRef hSafeLoc hNil e hWFE
      dsimp only at hIH1
      have hEsNil := lowerSExprs_from_nil (lowerSExpr ctx e).2 es; dsimp only at hEsNil
      let ctx1Nil : LowerCtx := { (lowerSExpr ctx e).2 with bindings := [] }
      rw [hEsNil.2.2.2.2, hEsNil.1]
      cases hEvE : evalSExpr props uc cp sMethods ast e with
      | error err =>
          simp only [hEvE] at hIH1
          simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH1]
      | ok v =>
          simp only [hEvE] at hIH1
          obtain ⟨anf1, hEvB1, hLkE, hP1, hPr1, hOut1, hSf1, hTmp1, hShE1⟩ := hIH1
          have hRef1 : SStateRefines props allowCall ctx1Nil.params ctx1Nil.locals ast anf1 := by
            have hPEq : ctx1Nil.params = ctx.params := hShE.2.1
            have hLEq : ctx1Nil.locals = ctx.locals := hShE.2.2.1
            rw [hPEq, hLEq]; exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
              (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
              (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
          have hSafe1 : ∀ x ∈ ctx1Nil.locals, isSafeUserName x = true := by
            have hLEq : ctx1Nil.locals = ctx.locals := hShE.2.2.1; rw [hLEq]; exact hSafeLoc
          have hWFEs1 : checkSExprsWF sMethods allowCall ctx1Nil.params ctx1Nil.locals es = true := by
            have hPEq : ctx1Nil.params = ctx.params := hShE.2.1
            have hLEq : ctx1Nil.locals = ctx.locals := hShE.2.2.1
            rw [hPEq, hLEq]; exact hWFEs
          have hIH2 := evalSExprs_lowerSExprs_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx1Nil ast anf1 hRef1 hSafe1 rfl es hWFEs1
          dsimp only [ctx1Nil] at hIH2
          simp only [Bind.bind, Except.bind]
          cases hEvEs : evalSExprs props uc cp sMethods ast es with
          | error err =>
              simp only [hEvEs] at hIH2
              simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, hIH2]
          | ok vs =>
              simp only [hEvEs] at hIH2
              obtain ⟨anf2, hEvB2, hMapEs, hP2, hPr2, hOut2, hSf2, hTmp2⟩ := hIH2
              have hLkE2 : lookupRef anf2 (lowerSExpr ctx e).1 = .ok v :=
                lookupRef_of_lookupBinding_s (lookupBinding_of_shape_pres hSafeLoc hLkE hSf2 hTmp2)
                  (State.contains_eq_false_of_sublist (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf1 anf2 _ hEvB2) hShE1)
              refine ⟨anf2, ?_, ?_, hP2.trans hP1, fun k hk => (hPr2 k hk).trans (hPr1 k hk), hOut2.trans hOut1, ?_, ?_⟩
              · rw [evalBindingsPS_append, hEvB1]; exact hEvB2
              · simp [List.mapM_cons, hLkE2, hMapEs, Bind.bind, Except.bind, Pure.pure, Except.pure]
              · intro x hx; exact (hSf2 x hx).trans (hSf1 x hx)
              · intro k hk
                exact (hTmp2 k (Nat.lt_of_lt_of_le hk hShE.1)).trans (hTmp1 k hk)
end

private theorem sStateRefines_restoreScope {props : List ANFProperty} {allowCall : Bool}
    {params outer inner : List String}
    {astBefore astAfter : SASTState} {anfBefore anfAfter : State}
    (hSub : ∀ x ∈ outer, x ∈ inner)
    (hBefore : SStateRefines props allowCall params outer astBefore anfBefore)
    (hAfter : SStateRefines props allowCall params inner astAfter anfAfter) :
    SStateRefines props allowCall params outer (astAfter.restoreScope astBefore) anfAfter where
  paramsEq := hAfter.paramsEq
  propsEq := hAfter.propsEq
  propsBound := hAfter.propsBound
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
  txCtxEq := hAfter.txCtxEq
  shadowedNotLocal := fun x hx => hAfter.shadowedNotLocal x (hSub x hx)

private theorem sStateRefines_addTemp {props : List ANFProperty} {allowCall : Bool}
    {params locals : List String} {ast : SASTState} {anf : State} (n : Nat) (v : Value)
    (hRef : SStateRefines props allowCall params locals ast anf)
    (hSafeLoc : ∀ x ∈ locals, isSafeUserName x = true) :
    SStateRefines props allowCall params locals ast (anf.addBinding (tempName n) v) where
  paramsEq := hRef.paramsEq
  propsEq := hRef.propsEq
  propsBound := hRef.propsBound
  outputsEq := hRef.outputsEq
  localsEq := fun x hx =>
    (lookupBinding_addBinding_ne_s anf v (tempName_ne_of_safe (hSafeLoc x hx))).trans (hRef.localsEq x hx)
  noExtraLocal := hRef.noExtraLocal
  localsBound := hRef.localsBound
  txCtxEq := hRef.txCtxEq
  shadowedNotLocal := fun x hx =>
    State.contains_eq_false_of_sublist List.filter_sublist (hRef.shadowedNotLocal x hx)

private theorem sStateRefines_addOutput_aux {props : List ANFProperty} {allowCall : Bool}
    {params locals : List String} {ast : SASTState} {anf : State} (out : Output)
    (hRef : SStateRefines props allowCall params locals ast anf) :
    SStateRefines props allowCall params locals
      { ast with outputs := ast.outputs ++ [out] }
      { anf with outputs := anf.outputs ++ [out] } where
  paramsEq := hRef.paramsEq
  propsEq := hRef.propsEq
  propsBound := hRef.propsBound
  outputsEq := by simp [hRef.outputsEq]
  localsEq := hRef.localsEq
  noExtraLocal := hRef.noExtraLocal
  localsBound := hRef.localsBound
  txCtxEq := hRef.txCtxEq
  shadowedNotLocal := hRef.shadowedNotLocal

private theorem sStateRefines_addNamedLocal {props : List ANFProperty} {allowCall : Bool}
    {params locals : List String} {ast : SASTState} {anf : State} (nm : String) (v : Value)
    (hNotLoc : locals.contains nm = false)
    (hRef : SStateRefines props allowCall params locals ast anf) :
    SStateRefines props allowCall params (nm :: locals) (ast.setLocal nm v) (anf.addBinding nm v) where
  paramsEq := hRef.paramsEq
  propsEq := hRef.propsEq
  propsBound := hRef.propsBound
  outputsEq := hRef.outputsEq
  localsEq := fun x hx => by
    simp only [List.mem_cons] at hx
    rcases hx with rfl | hx'
    · rw [lookupBinding_addBinding_self_s, lookupLocal_setLocal_self_s]
    · have hNe : nm ≠ x := fun h => by subst h; exact not_mem_of_contains_false_s hNotLoc hx'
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
    · have hNe : nm ≠ x := fun h => by subst h; exact not_mem_of_contains_false_s hNotLoc hx'
      rw [lookupLocal_setLocal_ne_s ast v hNe]
      exact hRef.localsBound x hx'
  txCtxEq := hRef.txCtxEq
  shadowedNotLocal := fun x hx => by
    simp only [List.mem_cons] at hx
    rcases hx with rfl | hx'
    · exact State.shadowedIters_contains_addBinding_self anf x v
    · exact State.contains_eq_false_of_sublist List.filter_sublist (hRef.shadowedNotLocal x hx')

private theorem evalSStmts_cons_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (s : SASTState) (st : SStmt) (rest : List SStmt) :
    evalSStmts props uc cp methods s (st :: rest) =
      match rest with
      | [] => evalSStmt props uc cp methods s st
      | st2 :: rest' =>
          (do let (_, s1) ← evalSStmt props uc cp methods s st
              evalSStmts props uc cp methods s1 (st2 :: rest')) := by
  cases rest <;> rw [evalSStmts]

private theorem isValidIfOutputArm_tail {st : SStmt} {st2 : SStmt} {rest' : List SStmt}
    (hValid : isValidIfOutputArm (st :: st2 :: rest') = true)
    (hHas : hasAnyOutputSStmts (st :: st2 :: rest') = true) :
    isValidIfOutputArm (st2 :: rest') = true ∧ hasAnyOutputSStmts (st2 :: rest') = true := by
  unfold isValidIfOutputArm at hValid
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hValid
  refine ⟨hValid.2, ?_⟩
  simp only [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts, hValid.1.1, hValid.1.2,
    Bool.false_or] at hHas ⊢
  exact hHas

private theorem isValidIfOutputArm_single_contradiction {st : SStmt}
    (hValid : isValidIfOutputArm [st] = true)
    (hHas : hasAnyOutputSStmts [st] = true)
    (hNotAdd : (∀ a bs, st ≠ .addOutput a bs none) ∧ (∀ a b, st ≠ .addRawOutput a b none) ∧ (∀ a b, st ≠ .addDataOutput a b none)) :
    False := by
  cases st with
  | addOutput a b bn =>
      cases bn with
      | none => exact hNotAdd.1 a b rfl
      | some _ => simp [isValidIfOutputArm, hasStateOutputSStmt] at hValid
  | addRawOutput a b bn =>
      cases bn with
      | none => exact hNotAdd.2.1 a b rfl
      | some _ => simp [isValidIfOutputArm, hasStateOutputSStmt] at hValid
  | addDataOutput a b bn =>
      cases bn with
      | none => exact hNotAdd.2.2 a b rfl
      | some _ => simp [isValidIfOutputArm, hasDataOutputSStmt] at hValid
  | varDecl _ _ | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | ifOutput _ _ _ _
  | forLoop _ _ _ _ _ | deserializeState _ | callMethod _ _ | exprStmt _ | returnStmt _ =>
      simp only [isValidIfOutputArm, Bool.and_true, Bool.and_eq_true, Bool.not_eq_true'] at hValid
      simp [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts, hValid.1, hValid.2] at hHas

private theorem mem_dedupStringsOrder_subset :
    ∀ (seen xs : List String) (x : String), x ∈ dedupStringsOrder seen xs → x ∈ xs
  | _, [], _, h => by simp [dedupStringsOrder] at h
  | seen, y :: ys, x, h => by
      unfold dedupStringsOrder at h
      split at h
      · exact List.mem_cons_of_mem _ (mem_dedupStringsOrder_subset seen ys x h)
      · rcases List.mem_cons.mp h with rfl | h'
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (mem_dedupStringsOrder_subset (y :: seen) ys x h')

private theorem mem_dedupStringsOrder_of_mem :
    ∀ (seen xs : List String) (x : String), x ∈ xs → x ∉ seen → x ∈ dedupStringsOrder seen xs
  | _, [], _, h, _ => by cases h
  | seen, y :: ys, x, h, hns => by
      unfold dedupStringsOrder
      by_cases hC : seen.contains y = true
      · simp only [hC, ↓reduceIte]
        rcases List.mem_cons.mp h with rfl | h'
        · exact absurd (List.contains_iff_mem.mp hC) hns
        · exact mem_dedupStringsOrder_of_mem seen ys x h' hns
      · simp only [hC, Bool.false_eq_true, ↓reduceIte]
        rcases List.mem_cons.mp h with rfl | h'
        · exact List.mem_cons_self
        · by_cases hxy : x = y
          · subst hxy; exact List.mem_cons_self
          · exact List.mem_cons_of_mem _ (mem_dedupStringsOrder_of_mem (y :: seen) ys x h' (by simp [hxy, hns]))

private theorem mem_assignedNamesSStmts_of_direct :
    ∀ (ss : List SStmt) (x : String), x ∈ directAssignedNamesSStmts ss → x ∈ assignedNamesSStmts ss
  | [], _, h => by cases h
  | .assign nm _ :: rest, x, h => by
      rcases List.mem_cons.mp h with rfl | h'
      · simp [assignedNamesSStmts, assignedNamesSStmt]
      · simp [assignedNamesSStmts, mem_assignedNamesSStmts_of_direct rest x h']
  | .varDecl _ _ :: rest, x, h | .updateProp _ _ :: rest, x, h | .assert _ :: rest, x, h
  | .ifStmt _ _ _ :: rest, x, h | .ifOutput _ _ _ _ :: rest, x, h | .forLoop _ _ _ _ _ :: rest, x, h
  | .deserializeState _ :: rest, x, h | .addOutput _ _ _ :: rest, x, h
  | .addRawOutput _ _ _ :: rest, x, h | .addDataOutput _ _ _ :: rest, x, h
  | .callMethod _ _ :: rest, x, h | .exprStmt _ :: rest, x, h | .returnStmt _ :: rest, x, h => by
      simp [assignedNamesSStmts, mem_assignedNamesSStmts_of_direct rest x h]

private theorem mem_assignedNamesSStmts_of_nested :
    ∀ (inN : Bool) (ss : List SStmt) (x : String),
      x ∈ nestedAssignedNamesSStmts inN ss → x ∈ assignedNamesSStmts ss
  | _, [], _, h => by simp [nestedAssignedNamesSStmts] at h
  | inN, .ifStmt _ thn els :: rest, x, h => by
      simp only [nestedAssignedNamesSStmts, List.mem_append] at h
      simp only [assignedNamesSStmts, assignedNamesSStmt, List.mem_append]
      rcases h with (hT | hE) | hR
      · exact Or.inl (Or.inl (mem_assignedNamesSStmts_of_nested true thn x hT))
      · exact Or.inl (Or.inr (mem_assignedNamesSStmts_of_nested true els x hE))
      · exact Or.inr (mem_assignedNamesSStmts_of_nested inN rest x hR)
  | inN, .ifOutput _ thn els _ :: rest, x, h => by
      simp only [nestedAssignedNamesSStmts, List.mem_append] at h
      simp only [assignedNamesSStmts, assignedNamesSStmt, List.mem_append]
      rcases h with (hT | hE) | hR
      · exact Or.inl (Or.inl (mem_assignedNamesSStmts_of_nested true thn x hT))
      · exact Or.inl (Or.inr (mem_assignedNamesSStmts_of_nested true els x hE))
      · exact Or.inr (mem_assignedNamesSStmts_of_nested inN rest x hR)
  | inN, .forLoop _ _ _ _ body :: rest, x, h => by
      simp only [nestedAssignedNamesSStmts, List.mem_append] at h
      simp only [assignedNamesSStmts, assignedNamesSStmt, List.mem_append]
      rcases h with hB | hR
      · exact Or.inl (mem_assignedNamesSStmts_of_nested false body x hB)
      · exact Or.inr (mem_assignedNamesSStmts_of_nested inN rest x hR)
  | inN, .assign nm _ :: rest, x, h => by
      simp only [nestedAssignedNamesSStmts, List.mem_append] at h
      simp only [assignedNamesSStmts, assignedNamesSStmt, List.mem_append]
      rcases h with hA | hR
      · cases inN <;> simp at hA; subst hA; exact Or.inl List.mem_cons_self
      · exact Or.inr (mem_assignedNamesSStmts_of_nested inN rest x hR)
  | inN, .varDecl _ _ :: rest, x, h | inN, .updateProp _ _ :: rest, x, h
  | inN, .assert _ :: rest, x, h | inN, .deserializeState _ :: rest, x, h
  | inN, .addOutput _ _ _ :: rest, x, h | inN, .addRawOutput _ _ _ :: rest, x, h
  | inN, .addDataOutput _ _ _ :: rest, x, h | inN, .callMethod _ _ :: rest, x, h
  | inN, .exprStmt _ :: rest, x, h | inN, .returnStmt _ :: rest, x, h => by
      simp only [nestedAssignedNamesSStmts] at h
      simp [assignedNamesSStmts, mem_assignedNamesSStmts_of_nested inN rest x h]

private theorem lowerSStmt_exists_suffix (propNames : List String) (ctx : LowerCtx) (ra : List String) :
    ∀ (st : SStmt), ∃ suff, (lowerSStmt propNames ctx st ra).bindings = ctx.bindings ++ suff
  | .varDecl nm init => by
      unfold lowerSStmt; dsimp only
      split
      · cases renameLastBinding? (lowerSExpr { ctx with bindings := [] } init).2.bindings
            (lowerSExpr { ctx with bindings := [] } init).1 nm with
        | some bs' => exact ⟨bs', rfl⟩
        | none => simp only [LowerCtx.emitNamed, List.append_assoc]; exact ⟨_, rfl⟩
      · simp only [LowerCtx.emitNamed, List.append_assoc]; exact ⟨_, rfl⟩
  | .assign nm val => by
      have h := lowerSExpr_from_nil ctx val; dsimp only at h
      simp only [lowerSStmt, LowerCtx.emitNamed, h.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩
  | .updateProp nm val => by
      have h := lowerSExpr_from_nil ctx val; dsimp only at h
      simp only [lowerSStmt, LowerCtx.emitFresh, h.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩
  | .assert cond => by
      have h := lowerSExpr_from_nil ctx cond; dsimp only at h
      simp only [lowerSStmt, LowerCtx.emitFresh, h.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩
  | .ifStmt cond thn els => by
      have h := lowerSExpr_from_nil ctx cond; dsimp only at h
      unfold lowerSStmt; dsimp only [LowerCtx.emitFresh]
      split <;> (simp only [h.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩)
  | .ifOutput cond thn els bn => by
      have h := lowerSExpr_from_nil ctx cond; dsimp only at h
      simp only [lowerSStmt, LowerCtx.emitNamed, h.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩
  | .forLoop iv start count step body => by
      simp only [lowerSStmt, LowerCtx.emitFresh]; exact ⟨_, rfl⟩
  | .deserializeState pre => by
      have h := lowerSExpr_from_nil ctx pre; dsimp only at h
      simp only [lowerSStmt, LowerCtx.emitFresh, h.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩
  | .addOutput sats svs bn => by
      have h1 := lowerSExpr_from_nil ctx sats; dsimp only at h1
      have h2 := lowerSExprs_from_nil (lowerSExpr ctx sats).2 svs; dsimp only at h2
      cases bn <;> (simp only [lowerSStmt, LowerCtx.emitFresh, LowerCtx.emitNamed, h2.2.2.2.2, h1.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩)
  | .addRawOutput sats sb bn => by
      have h1 := lowerSExpr_from_nil ctx sats; dsimp only at h1
      have h2 := lowerSExpr_from_nil (lowerSExpr ctx sats).2 sb; dsimp only at h2
      cases bn <;> (simp only [lowerSStmt, LowerCtx.emitFresh, LowerCtx.emitNamed, h2.2.2.2.2, h1.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩)
  | .addDataOutput sats sb bn => by
      have h1 := lowerSExpr_from_nil ctx sats; dsimp only at h1
      have h2 := lowerSExpr_from_nil (lowerSExpr ctx sats).2 sb; dsimp only at h2
      cases bn <;> (simp only [lowerSStmt, LowerCtx.emitFresh, LowerCtx.emitNamed, h2.2.2.2.2, h1.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩)
  | .callMethod method args => by
      have h := lowerSExprs_from_nil ctx args; dsimp only at h
      simp only [lowerSStmt, LowerCtx.emitFresh, h.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩
  | .exprStmt e => by
      have h := lowerSExpr_from_nil ctx e; dsimp only at h
      exact ⟨_, h.2.2.2.2⟩
  | .returnStmt e => by
      have h := lowerSExpr_from_nil ctx e; dsimp only at h
      unfold lowerSStmt; dsimp only; split
      · exact ⟨_, h.2.2.2.2⟩
      · simp only [LowerCtx.emitFresh, h.2.2.2.2, List.append_assoc]; exact ⟨_, rfl⟩

private theorem lowerSStmts_exists_suffix (propNames : List String) (ra : List String) :
    ∀ (ss : List SStmt) (ctx : LowerCtx), ∃ suff, (lowerSStmts propNames ctx ss ra).bindings = ctx.bindings ++ suff
  | [], ctx => ⟨[], by simp [lowerSStmts]⟩
  | st :: rest, ctx => by
      obtain ⟨s1, h1⟩ := lowerSStmt_exists_suffix propNames ctx (sstmtsReads rest ++ ra) st
      obtain ⟨s2, h2⟩ := lowerSStmts_exists_suffix propNames ra rest (lowerSStmt propNames ctx st (sstmtsReads rest ++ ra))
      exact ⟨s1 ++ s2, by simp only [lowerSStmts, h2, h1, List.append_assoc]⟩

mutual
/-- **Stateful Statement Sequence Lowering Soundness (Parameterized by `allowCall`):**
For any well-formed `List SStmt` and ANY accumulated `LowerCtx`, `lowerSStmts` appends
a binding suffix `newBs` whose evaluation under `evalBindingsPS` agrees with direct
`evalSStmts` on errors, preserves `SStateRefines`, and delivers the expected last-binding
value for return-ending, binding-ending, and `ifOutput`-arm statement lists. -/
theorem evalSStmts_lowerSStmts_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (sMethods : List SMethodAST) (aMethods : List ANFMethod) (allowCall : Bool)
    (hPropSafe : ∀ p ∈ props, isSafeUserName p.name = true)
    (hPropNePre : ∀ p ∈ props, p.name ≠ "txPreimage")
    (hCallee : allowCall = true → CalleeSound props uc cp sMethods aMethods) :
    ∀ (ss : List SStmt) (allowReturn : Bool) (ctx : LowerCtx) (ra : List String)
      (ast : SASTState) (anf : State),
      SStateRefines props allowCall ctx.params ctx.locals ast anf →
      (∀ x ∈ ctx.locals, isSafeUserName x = true) →
      checkSStmtsWF (props.map (·.name)) sMethods allowReturn allowCall ctx.params ctx.locals ss = true →
      let ctx' := lowerSStmts (props.map (·.name)) ctx ss ra
      ∃ newBs,
        ctx'.bindings = ctx.bindings ++ newBs ∧
        match evalSStmts props uc cp sMethods ast ss with
        | .error err => evalBindingsPS props uc cp aMethods anf newBs = .error err
        | .ok (v?, ast') =>
            ∃ anf',
              evalBindingsPS props uc cp aMethods anf newBs = .ok anf' ∧
              SStateRefines props allowCall ctx'.params ctx'.locals ast' anf' ∧
              (endsWithReturnSStmts ss = true →
                ∃ v lb, v? = some v ∧ ctx'.bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some v) ∧
              (endsWithBindingSStmts ss = true →
                ∃ lb rv, ctx'.bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some rv) ∧
              (isValidIfOutputArm ss = true → hasAnyOutputSStmts ss = true →
                ∃ v lb, v? = some v ∧ ctx'.bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some v)
  | [], _, ctx, ra, ast, anf, hRef, _, _ => by
      refine ⟨[], by simp [lowerSStmts], ?_⟩
      simp only [evalSStmts, evalBindingsPS]
      exact ⟨anf, rfl, hRef,
        fun h => by simp [endsWithReturnSStmts] at h,
        fun h => by simp [endsWithBindingSStmts] at h,
        fun _ h => by simp [hasAnyOutputSStmts, hasStateOutputSStmts, hasDataOutputSStmts] at h⟩
  | st :: rest, allowReturn, ctx, ra, ast, anf, hRef, hSafeLoc, hWF => by
      let propNames := props.map (·.name)
      let raSt := sstmtsReads rest ++ ra
      let ctx1 := lowerSStmt propNames ctx st raSt
      have hStepLift :
          ∀ (newBs1 : List ANFBinding) (hB1 : ctx1.bindings = ctx.bindings ++ newBs1)
            (hStep :
              match evalSStmt props uc cp sMethods ast st with
              | .error err => evalBindingsPS props uc cp aMethods anf newBs1 = .error err
              | .ok (v1?, ast1) =>
                  ∃ anf1,
                    evalBindingsPS props uc cp aMethods anf newBs1 = .ok anf1 ∧
                    SStateRefines props allowCall ctx1.params ctx1.locals ast1 anf1 ∧
                    (∀ x ∈ ctx1.locals, isSafeUserName x = true) ∧
                    (rest ≠ [] → checkSStmtsWF propNames sMethods allowReturn allowCall ctx1.params ctx1.locals rest = true) ∧
                    (rest = [] → endsWithReturnSStmts [st] = true →
                      ∃ v lb, v1? = some v ∧ ctx1.bindings.getLast? = some lb ∧ anf1.lookupBinding lb.name = some v) ∧
                    (rest = [] → endsWithBindingSStmts [st] = true →
                      ∃ lb rv, ctx1.bindings.getLast? = some lb ∧ anf1.lookupBinding lb.name = some rv) ∧
                    (rest = [] → isValidIfOutputArm [st] = true → hasAnyOutputSStmts [st] = true →
                      ∃ v lb, v1? = some v ∧ ctx1.bindings.getLast? = some lb ∧ anf1.lookupBinding lb.name = some v)),
          ∃ newBs,
            (lowerSStmts propNames ctx (st :: rest) ra).bindings = ctx.bindings ++ newBs ∧
            match evalSStmts props uc cp sMethods ast (st :: rest) with
            | .error err => evalBindingsPS props uc cp aMethods anf newBs = .error err
            | .ok (v?, ast') =>
                ∃ anf',
                  evalBindingsPS props uc cp aMethods anf newBs = .ok anf' ∧
                  SStateRefines props allowCall (lowerSStmts propNames ctx (st :: rest) ra).params
                    (lowerSStmts propNames ctx (st :: rest) ra).locals ast' anf' ∧
                  (endsWithReturnSStmts (st :: rest) = true →
                    ∃ v lb, v? = some v ∧ (lowerSStmts propNames ctx (st :: rest) ra).bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some v) ∧
                  (endsWithBindingSStmts (st :: rest) = true →
                    ∃ lb rv, (lowerSStmts propNames ctx (st :: rest) ra).bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some rv) ∧
                  (isValidIfOutputArm (st :: rest) = true → hasAnyOutputSStmts (st :: rest) = true →
                    ∃ v lb, v? = some v ∧ (lowerSStmts propNames ctx (st :: rest) ra).bindings.getLast? = some lb ∧ anf'.lookupBinding lb.name = some v) := by
        intro newBs1 hB1 hStep
        cases hRest : rest with
        | nil =>
            have hEqSingle : lowerSStmts propNames ctx [st] ra = ctx1 := by
              simp [lowerSStmts, ctx1, raSt, hRest, sstmtsReads]
            rw [hEqSingle]
            refine ⟨newBs1, hB1, ?_⟩
            rw [evalSStmts_cons_eq]
            cases hEv : evalSStmt props uc cp sMethods ast st with
            | error err => rw [hEv] at hStep; exact hStep
            | ok p =>
                rcases p with ⟨v1?, ast1⟩; rw [hEv] at hStep
                obtain ⟨anf1, hEv1, hRef1, _, _, hRet, hBind, hOut⟩ := hStep
                exact ⟨anf1, hEv1, hRef1, hRet hRest, hBind hRest, hOut hRest⟩
        | cons st2 rest' =>
            rw [evalSStmts_cons_eq]
            cases hEv : evalSStmt props uc cp sMethods ast st with
            | error err =>
                rw [hEv] at hStep
                obtain ⟨s2, hS2⟩ := lowerSStmts_exists_suffix propNames ra (st2 :: rest') ctx1
                refine ⟨newBs1 ++ s2, ?_, ?_⟩
                · rw [lowerSStmts]; change (lowerSStmts propNames (lowerSStmt propNames ctx st (sstmtsReads (st2 :: rest') ++ ra)) (st2 :: rest') ra).bindings = _
                  have hCtx1Eq : lowerSStmt propNames ctx st (sstmtsReads (st2 :: rest') ++ ra) = ctx1 := by
                    simp [ctx1, raSt, hRest]
                  rw [hCtx1Eq, hS2, hB1, List.append_assoc]
                · simp [Bind.bind, Except.bind, evalBindingsPS_append, hStep]
            | ok p =>
                rcases p with ⟨_, ast1⟩; rw [hEv] at hStep
                obtain ⟨anf1, hEv1, hRef1, hSafe1, hWF1, _, _, _⟩ := hStep
                have hWFRest : checkSStmtsWF propNames sMethods allowReturn allowCall ctx1.params ctx1.locals (st2 :: rest') = true := by
                  have h := hWF1 (by rw [hRest]; exact List.cons_ne_nil _ _)
                  rw [hRest] at h; exact h
                have hIH := evalSStmts_lowerSStmts_eq props uc cp sMethods aMethods allowCall hPropSafe hPropNePre hCallee
                  (st2 :: rest') allowReturn ctx1 ra ast1 anf1 hRef1 hSafe1 hWFRest
                dsimp only at hIH
                obtain ⟨newBs2, hB2, hEv2⟩ := hIH
                have hCtx1Eq : lowerSStmt propNames ctx st (sstmtsReads (st2 :: rest') ++ ra) = ctx1 := by
                  simp [ctx1, raSt, hRest]
                refine ⟨newBs1 ++ newBs2, ?_, ?_⟩
                · rw [lowerSStmts]; change (lowerSStmts propNames (lowerSStmt propNames ctx st (sstmtsReads (st2 :: rest') ++ ra)) (st2 :: rest') ra).bindings = _
                  rw [hCtx1Eq, hB2, hB1, List.append_assoc]
                simp only [Bind.bind, Except.bind, evalBindingsPS_append, hEv1]
                cases hEvTail : evalSStmts props uc cp sMethods ast1 (st2 :: rest') with
                | error err => rw [hEvTail] at hEv2; exact hEv2
                | ok p2 =>
                    rcases p2 with ⟨v2?, ast2⟩; rw [hEvTail] at hEv2
                    obtain ⟨anf2, hAnf2, hRef2, hRet2, hBind2, hOut2⟩ := hEv2
                    refine ⟨anf2, hAnf2, by simpa [lowerSStmts, hCtx1Eq] using hRef2, ?_, ?_, ?_⟩
                    · intro hR; simpa [lowerSStmts, hCtx1Eq] using hRet2 (by simpa [endsWithReturnSStmts] using hR)
                    · intro hB; simpa [lowerSStmts, hCtx1Eq] using hBind2 (by simpa [endsWithBindingSStmts] using hB)
                    · intro hV hH
                      have ⟨hV2, hH2⟩ := isValidIfOutputArm_tail hV hH
                      simpa [lowerSStmts, hCtx1Eq] using hOut2 hV2 hH2
      cases hSt : st with
      | varDecl nm init =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF
          obtain ⟨⟨⟨⟨hSafeNm, hNotLoc⟩, _⟩, hWFInit⟩, hWFRest⟩ := hWF
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hShI := lowerSExpr_shape ctx0 init; dsimp only at hShI
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl init hWFInit
          dsimp only at hIHE
          let valRef := (lowerSExpr ctx0 init).1
          let initCtx := (lowerSExpr ctx0 init).2
          have hCtx1P : ctx1.params = ctx.params := by
            unfold ctx1 lowerSStmt; dsimp only [valRef, initCtx, ctx0]; split
            · cases renameLastBinding? (lowerSExpr { ctx with bindings := [] } init).2.bindings (lowerSExpr { ctx with bindings := [] } init).1 nm <;>
                simp [LowerCtx.emitNamed, hShI.2.1, ctx0]
            · simp [LowerCtx.emitNamed, hShI.2.1, ctx0]
          have hCtx1L : ctx1.locals = nm :: ctx.locals := by
            unfold ctx1 lowerSStmt; dsimp only [valRef, initCtx, ctx0]; split
            · cases renameLastBinding? (lowerSExpr { ctx with bindings := [] } init).2.bindings (lowerSExpr { ctx with bindings := [] } init).1 nm <;>
                simp [LowerCtx.emitNamed, hShI.2.2.1, ctx0]
            · simp [LowerCtx.emitNamed, hShI.2.2.1, ctx0]
          have hSafe2 : ∀ x ∈ ctx1.locals, isSafeUserName x = true := by
            intro x hx; rw [hCtx1L, List.mem_cons] at hx
            rcases hx with rfl | hx'; exact hSafeNm; exact hSafeLoc x hx'
          have hWF2 : rest ≠ [] → checkSStmtsWF propNames sMethods allowReturn allowCall ctx1.params ctx1.locals rest = true :=
            fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest
          -- Handle both renameLastBinding? = some bs' and emitNamed fallback
          by_cases hPref : nm.startsWith "___ep_" || nm.startsWith "___inl_"
          · cases hRen : renameLastBinding? initCtx.bindings valRef nm with
            | some bs' =>
                have hB1 : ctx1.bindings = ctx.bindings ++ bs' := by
                  unfold ctx1 lowerSStmt; simp [hPref, hRen, initCtx, valRef, ctx0]
                have hBsNe : initCtx.bindings ≠ [] := by
                  intro hNil; rw [hNil] at hRen; simp [renameLastBinding?] at hRen
                have hRefTemp : ∃ k, valRef = tempName k := by
                  rcases hShI.2.2.2 with ⟨_, _, _, _, hEqB⟩ | ⟨k, _, _, hEqR⟩
                  · exact absurd hEqB hBsNe
                  · exact ⟨k, hEqR⟩
                obtain ⟨kVal, hkVal⟩ := hRefTemp
                have hLastBs' : ∃ lb, bs'.getLast? = some lb ∧ lb.name = nm := by
                  unfold renameLastBinding? at hRen
                  cases hRev : initCtx.bindings.reverse with
                  | nil => simp [hRev] at hRen
                  | cons b0 revR =>
                      rcases b0 with ⟨bN, bV, bL⟩
                      simp only [hRev] at hRen; split at hRen
                      · simp only [Option.some.injEq] at hRen
                        exact ⟨⟨nm, bV, bL⟩, by rw [← hRen]; simp [List.reverse_cons], rfl⟩
                      · simp at hRen
                have hRenEv := evalBindingsPS_renameLastBinding? props uc cp aMethods anf initCtx.bindings bs' valRef nm hRen
                apply hStepLift bs' hB1
                unfold evalSStmt
                cases hEvI : evalSExpr props uc cp sMethods ast init with
                | error err =>
                    rw [hEvI] at hIHE; exact hRenEv.1 err hIHE
                | ok v =>
                    rw [hEvI] at hIHE
                    obtain ⟨anf1, hEvB1, hLkI, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
                    obtain ⟨sLast, vLast, hAnf1Eq, hEvBs'⟩ := hRenEv.2 anf1 hEvB1
                    have hVeq : vLast = v := by
                      rw [hAnf1Eq, lookupBinding_addBinding_self_s] at hLkI
                      exact Option.some.inj hLkI
                    subst hVeq
                    have hSfLast : ∀ x, isSafeUserName x = true → sLast.lookupBinding x = anf.lookupBinding x := by
                      intro x hx
                      have h1 := hSf1 x hx
                      rw [hAnf1Eq, hkVal, lookupBinding_addBinding_ne_s sLast vLast (tempName_ne_of_safe hx)] at h1
                      exact h1
                    have hPLast : sLast.params = anf.params := by rw [hAnf1Eq] at hP1; exact hP1
                    have hPrLast : ∀ k, (allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone) →
                        sLast.lookupProp k = anf.lookupProp k := fun k hk => by rw [hAnf1Eq] at hPr1; exact hPr1 k hk
                    have hOutLast : sLast.outputs = anf.outputs := by rw [hAnf1Eq] at hOut1; exact hOut1
                    have hTxLast : sLast.txCtx = anf.txCtx := by
                      have hTx1 := evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1
                      rw [hAnf1Eq] at hTx1; exact hTx1
                    have hNoShLast : ∀ x ∈ ctx.locals, sLast.shadowedIters.contains x = false := by
                      intro x hx
                      have h1 := State.contains_eq_false_of_sublist (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1) (hRef.shadowedNotLocal x hx)
                      rw [hAnf1Eq, hkVal, State.shadowedIters_contains_addBinding_ne sLast _ x vLast (Ne.symm (tempName_ne_of_safe (hSafeLoc x hx)))] at h1
                      exact h1
                    have hR1 := sStateRefines_pres hRef hSafeLoc hPLast hPrLast hOutLast hSfLast hTxLast hNoShLast
                    refine ⟨sLast.addBinding nm vLast, hEvBs', ?_, hSafe2, hWF2,
                      fun _ h => by simp [endsWithReturnSStmts] at h,
                      fun _ _ => by
                        obtain ⟨lb, hGL, hLbNm⟩ := hLastBs'
                        refine ⟨lb, vLast, ?_, ?_⟩
                        · rw [hB1, List.getLast?_append]; simp [hGL]
                        · rw [hLbNm, lookupBinding_addBinding_self_s],
                      fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                    rw [hCtx1P, hCtx1L]
                    exact sStateRefines_addNamedLocal nm vLast hNotLoc hR1
            | none =>
                have hB1 : ctx1.bindings = ctx.bindings ++ (initCtx.bindings ++ [⟨nm, .loadConst (.refAlias valRef), none⟩]) := by
                  unfold ctx1 lowerSStmt; simp [hPref, hRen, LowerCtx.emitNamed, initCtx, valRef, ctx0, List.append_assoc]
                apply hStepLift (initCtx.bindings ++ [⟨nm, .loadConst (.refAlias valRef), none⟩]) hB1
                unfold evalSStmt
                cases hEvI : evalSExpr props uc cp sMethods ast init with
                | error err =>
                    rw [hEvI] at hIHE; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHE, initCtx]
                | ok v =>
                    rw [hEvI] at hIHE
                    obtain ⟨anf1, hEvB1, hLkI, hP1, hPr1, hOut1, hSf1, _, hShI1⟩ := hIHE
                    have hLkRef : lookupRef anf1 valRef = .ok v := lookupRef_of_lookupBinding_s hLkI hShI1
                    refine ⟨anf1.addBinding nm v, ?_, ?_, hSafe2, hWF2,
                      fun _ h => by simp [endsWithReturnSStmts] at h,
                      fun _ _ => ⟨⟨nm, .loadConst (.refAlias valRef), none⟩, v,
                        by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s anf1 nm v⟩,
                      fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                    · rw [evalBindingsPS_append, hEvB1]
                      simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS, evalValuePS, hLkRef]
                    · rw [hCtx1P, hCtx1L]
                      exact sStateRefines_addNamedLocal nm v hNotLoc (sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                        (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                        (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1))
          · have hB1 : ctx1.bindings = ctx.bindings ++ (initCtx.bindings ++ [⟨nm, .loadConst (.refAlias valRef), none⟩]) := by
              unfold ctx1 lowerSStmt; simp [hPref, LowerCtx.emitNamed, initCtx, valRef, ctx0, List.append_assoc]
            apply hStepLift (initCtx.bindings ++ [⟨nm, .loadConst (.refAlias valRef), none⟩]) hB1
            unfold evalSStmt
            cases hEvI : evalSExpr props uc cp sMethods ast init with
            | error err =>
                rw [hEvI] at hIHE; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHE, initCtx]
            | ok v =>
                rw [hEvI] at hIHE
                obtain ⟨anf1, hEvB1, hLkI, hP1, hPr1, hOut1, hSf1, _, hShI1⟩ := hIHE
                have hLkRef : lookupRef anf1 valRef = .ok v := lookupRef_of_lookupBinding_s hLkI hShI1
                refine ⟨anf1.addBinding nm v, ?_, ?_, hSafe2, hWF2,
                  fun _ h => by simp [endsWithReturnSStmts] at h,
                  fun _ _ => ⟨⟨nm, .loadConst (.refAlias valRef), none⟩, v,
                    by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s anf1 nm v⟩,
                  fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                · rw [evalBindingsPS_append, hEvB1]
                  simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS, evalValuePS, hLkRef]
                · rw [hCtx1P, hCtx1L]
                  exact sStateRefines_addNamedLocal nm v hNotLoc (sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                    (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                    (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1))
      | assign nm val =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨⟨⟨hSafeNm, hInLoc⟩, hWFVal⟩, hWFRest⟩ := hWF
          have hNilV := lowerSExpr_from_nil ctx val; dsimp only at hNilV
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hShV := lowerSExpr_shape ctx0 val; dsimp only at hShV
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl val hWFVal
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, lowerSStmt, LowerCtx.emitNamed, hNilV.2.2.1, hShV.2.1, ctx0]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, lowerSStmt, LowerCtx.emitNamed, hNilV.2.2.2.1, hShV.2.2.1, ctx0]
          have hB1 : ctx1.bindings = ctx.bindings ++ ((lowerSExpr ctx0 val).2.bindings ++ [⟨nm, .loadConst (.refAlias (lowerSExpr ctx0 val).1), none⟩]) := by
            simp [ctx1, lowerSStmt, LowerCtx.emitNamed, hNilV.2.2.2.2, hNilV.1, ctx0, List.append_assoc]
          apply hStepLift _ hB1
          unfold evalSStmt
          cases hEvV : evalSExpr props uc cp sMethods ast val with
          | error err => rw [hEvV] at hIHE; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHE]
          | ok v =>
              rw [hEvV] at hIHE
              obtain ⟨anf1, hEvB1, hLkV, hP1, hPr1, hOut1, hSf1, _, hShV1⟩ := hIHE
              have hLkRef : lookupRef anf1 (lowerSExpr ctx0 val).1 = .ok v := lookupRef_of_lookupBinding_s hLkV hShV1
              have hNmMem : nm ∈ ctx.locals := List.contains_iff_mem.mp hInLoc
              have hR1 := sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
              refine ⟨anf1.addBinding nm v, ?_, ?_, by rw [hCtx1L]; exact hSafeLoc,
                fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                fun _ h => by simp [endsWithReturnSStmts] at h,
                fun _ _ => ⟨⟨nm, .loadConst (.refAlias (lowerSExpr ctx0 val).1), none⟩, v,
                  by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s anf1 nm v⟩,
                fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
              · rw [evalBindingsPS_append, hEvB1]
                simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS, evalValuePS, hLkRef]
              · rw [hCtx1P, hCtx1L]
                exact
                  { paramsEq := hR1.paramsEq
                    propsEq := hR1.propsEq
                    propsBound := hR1.propsBound
                    outputsEq := hR1.outputsEq
                    localsEq := fun x hx => by
                      by_cases hEq : nm = x
                      · subst hEq; rw [lookupBinding_addBinding_self_s, lookupLocal_setLocal_self_s]
                      · rw [lookupBinding_addBinding_ne_s anf1 v hEq, lookupLocal_setLocal_ne_s ast v hEq]
                        exact hR1.localsEq x hx
                    noExtraLocal := fun x hx => by
                      have hNe : nm ≠ x := fun h => by subst h; exact hx hNmMem
                      rw [lookupLocal_setLocal_ne_s ast v hNe]; exact hR1.noExtraLocal x hx
                    localsBound := fun x hx => by
                      by_cases hEq : nm = x
                      · subst hEq; simp [lookupLocal_setLocal_self_s]
                      · rw [lookupLocal_setLocal_ne_s ast v hEq]; exact hR1.localsBound x hx
                    txCtxEq := hR1.txCtxEq
                    shadowedNotLocal := fun x hx => State.contains_eq_false_of_sublist List.filter_sublist (hR1.shadowedNotLocal x hx) }
      | updateProp nm val =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨⟨_, hWFVal⟩, hWFRest⟩ := hWF
          have hNilV := lowerSExpr_from_nil ctx val; dsimp only at hNilV
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hShV := lowerSExpr_shape ctx0 val; dsimp only at hShV
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl val hWFVal
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilV.2.2.1, hShV.2.1, ctx0]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilV.2.2.2.1, hShV.2.2.1, ctx0]
          have hB1 : ctx1.bindings = ctx.bindings ++ ((lowerSExpr ctx0 val).2.bindings ++
              [⟨tempName (lowerSExpr ctx0 val).2.nextTemp, .updateProp nm (lowerSExpr ctx0 val).1, none⟩]) := by
            simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilV.2.2.2.2, hNilV.1, hNilV.2.1, ctx0, List.append_assoc]
          apply hStepLift _ hB1
          unfold evalSStmt
          cases hEvV : evalSExpr props uc cp sMethods ast val with
          | error err => rw [hEvV] at hIHE; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHE]
          | ok v =>
              rw [hEvV] at hIHE
              obtain ⟨anf1, hEvB1, hLkV, hP1, hPr1, hOut1, hSf1, _, hShV1⟩ := hIHE
              have hLkRef : lookupRef anf1 (lowerSExpr ctx0 val).1 = .ok v := lookupRef_of_lookupBinding_s hLkV hShV1
              have hR1 := sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
              refine ⟨(anf1.setProp nm v).addBinding (tempName (lowerSExpr ctx0 val).2.nextTemp) v, ?_, ?_,
                by rw [hCtx1L]; exact hSafeLoc,
                fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                fun _ h => by simp [endsWithReturnSStmts] at h,
                fun _ _ => ⟨⟨tempName (lowerSExpr ctx0 val).2.nextTemp, .updateProp nm (lowerSExpr ctx0 val).1, none⟩, v,
                  by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s _ _ _⟩,
                fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
              · rw [evalBindingsPS_append, hEvB1]
                simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS, evalValuePS, hLkRef]
              · rw [hCtx1P, hCtx1L]
                refine sStateRefines_addTemp _ v ?_ hSafeLoc
                exact
                  { paramsEq := hR1.paramsEq
                    propsEq := fun k hk => by
                      by_cases hEq : nm = k
                      · subst hEq; rw [State.lookupProp_setProp_self, SASTState.lookupProp_setProp_self]
                      · rw [State.lookupProp_setProp_ne anf1 v hEq, SASTState.lookupProp_setProp_ne ast v hEq]
                        exact hR1.propsEq k hk
                    propsBound := fun p hp => by
                      by_cases hEq : nm = p.name
                      · subst hEq; simp [SASTState.lookupProp_setProp_self]
                      · rw [SASTState.lookupProp_setProp_ne ast v hEq]; exact hR1.propsBound p hp
                    outputsEq := hR1.outputsEq
                    localsEq := hR1.localsEq
                    noExtraLocal := hR1.noExtraLocal
                    localsBound := hR1.localsBound
                    txCtxEq := hR1.txCtxEq
                    shadowedNotLocal := hR1.shadowedNotLocal }
      | assert cond =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨hWFC, hWFRest⟩ := hWF
          have hNilC := lowerSExpr_from_nil ctx cond; dsimp only at hNilC
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hShC := lowerSExpr_shape ctx0 cond; dsimp only at hShC
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl cond hWFC
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilC.2.2.1, hShC.2.1, ctx0]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilC.2.2.2.1, hShC.2.2.1, ctx0]
          have hB1 : ctx1.bindings = ctx.bindings ++ ((lowerSExpr ctx0 cond).2.bindings ++
              [⟨tempName (lowerSExpr ctx0 cond).2.nextTemp, .assert (lowerSExpr ctx0 cond).1, none⟩]) := by
            simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilC.2.2.2.2, hNilC.1, hNilC.2.1, ctx0, List.append_assoc]
          apply hStepLift _ hB1
          unfold evalSStmt
          cases hEvC : evalSExpr props uc cp sMethods ast cond with
          | error err => rw [hEvC] at hIHE; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHE]
          | ok cv =>
              rw [hEvC] at hIHE
              obtain ⟨anf1, hEvB1, hLkC, hP1, hPr1, hOut1, hSf1, _, hShC1⟩ := hIHE
              have hLkRef : lookupRef anf1 (lowerSExpr ctx0 cond).1 = .ok cv := lookupRef_of_lookupBinding_s hLkC hShC1
              cases cv with
              | vBool b =>
                  cases b with
                  | false =>
                      simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkRef]
                  | true =>
                      have hR1 := sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                        (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                        (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
                      refine ⟨anf1.addBinding (tempName (lowerSExpr ctx0 cond).2.nextTemp) (.vBool true), ?_, ?_,
                        by rw [hCtx1L]; exact hSafeLoc,
                        fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                        fun _ h => by simp [endsWithReturnSStmts] at h,
                        fun _ _ => ⟨⟨tempName (lowerSExpr ctx0 cond).2.nextTemp, .assert (lowerSExpr ctx0 cond).1, none⟩, .vBool true,
                          by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s _ _ _⟩,
                        fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                      · rw [evalBindingsPS_append, hEvB1]
                        simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS, evalValuePS, hLkRef]
                      · rw [hCtx1P, hCtx1L]; exact sStateRefines_addTemp _ (.vBool true) hR1 hSafeLoc
              | vBigint _ | vBytes _ | vOpaque _ | vThis =>
                  simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkRef]
      | ifStmt cond thn els =>
          rw [hSt] at hWF
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨⟨⟨⟨hDisj, hWFC⟩, hWFT⟩, hWFE⟩, hWFRest⟩ := hWF
          have hNilC := lowerSExpr_from_nil ctx cond; dsimp only at hNilC
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hShC := lowerSExpr_shape ctx0 cond; dsimp only at hShC
          have hIHC := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl cond hWFC
          dsimp only at hIHC
          let cRef := (lowerSExpr ctx0 cond).1
          let ctxC := (lowerSExpr ctx cond).2
          have hCtxCP : ctxC.params = ctx.params := hNilC.2.2.1.trans hShC.2.1
          have hCtxCL : ctxC.locals = ctx.locals := hNilC.2.2.2.1.trans hShC.2.2.1
          let directLocals := (dedupStringsOrder [] (directAssignedNamesSStmts thn ++ directAssignedNamesSStmts els)).filter (ctxC.locals.contains ·)
          let nestedLocals := (dedupStringsOrder directLocals (nestedAssignedNamesSStmts false thn ++ nestedAssignedNamesSStmts false els)).filter (fun nm => ctxC.locals.contains nm && raSt.contains nm)
          let reassigned := directLocals ++ nestedLocals
          let armProps := updatedPropsSStmts thn ++ updatedPropsSStmts els
          let propResults := propNames.filter (armProps.contains ·)
          let resultNames := reassigned ++ propResults
          let tInit : LowerCtx := { nextTemp := ctxC.nextTemp, params := ctxC.params, locals := ctxC.locals, bindings := [] }
          let tCtx := lowerSStmts propNames tInit thn raSt
          let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctxC.params, locals := ctxC.locals, bindings := [] }
          let eCtx := lowerSStmts propNames eInit els raSt
          let declares := reassigned.length ≥ 2 || (resultNames.length ≥ 1 && !eCtx.bindings.isEmpty)
          let thnBs := if declares then tCtx.bindings ++ (emitStatefulMergeTail resultNames armProps tCtx.nextTemp).1 else tCtx.bindings
          let elsBs := if declares then eCtx.bindings ++ (emitStatefulMergeTail resultNames armProps (Nat.max eCtx.nextTemp (emitStatefulMergeTail resultNames armProps tCtx.nextTemp).2)).1 else eCtx.bindings
          let results := if declares then resultNames else []
          let finalTemp := if declares then (emitStatefulMergeTail resultNames armProps (Nat.max eCtx.nextTemp (emitStatefulMergeTail resultNames armProps tCtx.nextTemp).2)).2 else eCtx.nextTemp
          have hCtx1P : ctx1.params = ctx.params := by
            unfold ctx1; rw [hSt]; unfold lowerSStmt; dsimp only [LowerCtx.emitFresh]; exact hCtxCP
          have hCtx1L : ctx1.locals = ctx.locals := by
            unfold ctx1; rw [hSt]; unfold lowerSStmt; dsimp only [LowerCtx.emitFresh]; exact hCtxCL
          have hB1 : ctx1.bindings = ctx.bindings ++ ((lowerSExpr ctx0 cond).2.bindings ++
              [⟨tempName finalTemp, .ifVal cRef thnBs elsBs results, none⟩]) := by
            unfold ctx1; rw [hSt]; unfold lowerSStmt
            dsimp only [LowerCtx.emitFresh, cRef, ctxC, ctx0, directLocals, nestedLocals, reassigned, armProps, propResults, resultNames,
              tInit, tCtx, eInit, eCtx, declares, thnBs, elsBs, results, finalTemp]
            rw [hNilC.1, hNilC.2.2.2.2]
            split <;> simp [List.append_assoc]
          have hReasIn : ∀ r ∈ reassigned, r ∈ ctx.locals := fun r hr => by
            simp only [reassigned, directLocals, nestedLocals, List.mem_append, List.mem_filter,
              Bool.and_eq_true, List.contains_iff_mem] at hr
            rw [← hCtxCL]
            rcases hr with ⟨_, hL⟩ | ⟨_, hL, _⟩ <;> exact hL
          have hDisj' : ∀ r ∈ reassigned, armProps.contains r = false := by
            intro r hr
            rw [List.all_eq_true] at hDisj
            have hInAss : r ∈ assignedNamesSStmts thn ++ assignedNamesSStmts els := by
              simp only [reassigned, directLocals, nestedLocals, List.mem_append, List.mem_filter] at hr
              rcases hr with ⟨hD, _⟩ | ⟨hN, _⟩
              · have hD' := mem_dedupStringsOrder_subset _ _ _ hD
                rcases List.mem_append.mp hD' with hT | hE
                · exact List.mem_append_left _ (mem_assignedNamesSStmts_of_direct thn r hT)
                · exact List.mem_append_right _ (mem_assignedNamesSStmts_of_direct els r hE)
              · have hN' := mem_dedupStringsOrder_subset _ _ _ hN
                rcases List.mem_append.mp hN' with hT | hE
                · exact List.mem_append_left _ (mem_assignedNamesSStmts_of_nested false thn r hT)
                · exact List.mem_append_right _ (mem_assignedNamesSStmts_of_nested false els r hE)
            have hr' : r ∈ (dedupStringsOrder [] (assignedNamesSStmts thn ++ assignedNamesSStmts els)).filter (ctx.locals.contains ·) :=
              List.mem_filter.mpr ⟨mem_dedupStringsOrder_of_mem [] _ r hInAss (by simp),
                List.contains_iff_mem.mpr (hReasIn r hr)⟩
            have := hDisj r hr'
            simpa [armProps, Bool.not_eq_true'] using this
          have hResSafe : ∀ r ∈ resultNames, isSafeUserName r = true := by
            intro r hr
            simp only [resultNames, List.mem_append] at hr
            rcases hr with hrL | hrP
            · exact hSafeLoc r (hReasIn r hrL)
            · have hInP := (List.mem_filter.mp hrP).1
              rw [List.mem_map] at hInP
              rcases hInP with ⟨p, hp, rfl⟩
              exact hPropSafe p hp
          have hMergeBounds : ∀ (astA : SASTState) (anfA : State),
              SStateRefines props allowCall ctx.params ctx.locals astA anfA →
              (∀ r ∈ resultNames, armProps.contains r = true → (anfA.lookupProp r).isSome = true) ∧
              (∀ r ∈ resultNames, armProps.contains r = false → (anfA.lookupBinding r).isSome = true) ∧
              (∀ r ∈ resultNames, armProps.contains r = false → anfA.shadowedIters.contains r = false) := by
            intro astA anfA hRefA
            refine ⟨?_, ?_, ?_⟩
            · intro r hr hArm
              simp only [resultNames, List.mem_append] at hr
              rcases hr with hrL | hrP
              · rw [hDisj' r hrL] at hArm; cases hArm
              · have hInP := (List.mem_filter.mp hrP).1
                rw [List.mem_map] at hInP
                rcases hInP with ⟨p, hp, rfl⟩
                rw [hRefA.propsEq p.name (Or.inr (Or.inl (hPropNePre p hp)))]
                exact hRefA.propsBound p hp
            · intro r hr hArm
              simp only [resultNames, List.mem_append] at hr
              rcases hr with hrL | hrP
              · rw [hRefA.localsEq r (hReasIn r hrL)]
                exact hRefA.localsBound r (hReasIn r hrL)
              · have hF := (List.mem_filter.mp hrP).2
                rw [hArm] at hF; cases hF
            · intro r hr hArm
              simp only [resultNames, List.mem_append] at hr
              rcases hr with hrL | hrP
              · exact hRefA.shadowedNotLocal r (hReasIn r hrL)
              · have hF := (List.mem_filter.mp hrP).2
                rw [hArm] at hF; cases hF
          rw [← hSt]
          apply hStepLift _ hB1
          rw [hSt]; unfold evalSStmt
          cases hEvC : evalSExpr props uc cp sMethods ast cond with
          | error err => rw [hEvC] at hIHC; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHC]
          | ok cv =>
              rw [hEvC] at hIHC
              obtain ⟨anf1, hEvB1, hLkC, hP1, hPr1, hOut1, hSf1, _, hShC1⟩ := hIHC
              have hLkRef : lookupRef anf1 cRef = .ok cv := lookupRef_of_lookupBinding_s hLkC hShC1
              have hRef1 : SStateRefines props allowCall ctxC.params ctxC.locals ast anf1 := by
                rw [hCtxCP, hCtxCL]; exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                  (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                  (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
              have hSafe1 : ∀ x ∈ ctxC.locals, isSafeUserName x = true := by rw [hCtxCL]; exact hSafeLoc
              cases cv with
              | vBigint _ | vBytes _ | vOpaque _ | vThis =>
                  simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkRef]
              | vBool b =>
                  cases b with
                  | true =>
                      have hWFT' : checkSStmtsWF propNames sMethods false allowCall tInit.params tInit.locals thn = true := by
                        change checkSStmtsWF propNames sMethods false allowCall ctxC.params ctxC.locals thn = true
                        rw [hCtxCP, hCtxCL]; exact hWFT
                      have hIHT := evalSStmts_lowerSStmts_eq props uc cp sMethods aMethods allowCall hPropSafe hPropNePre hCallee
                        thn false tInit raSt ast anf1 hRef1 hSafe1 hWFT'
                      dsimp only at hIHT
                      obtain ⟨tNew, hTB, hEvT⟩ := hIHT
                      have hTCtxBs : tCtx.bindings = tNew := by simpa [tCtx, tInit] using hTB
                      cases hAstT : evalSStmts props uc cp sMethods ast thn with
                      | error err =>
                          rw [hAstT] at hEvT
                          have hThnErr : evalBindingsPS props uc cp aMethods anf1 thnBs = .error err := by
                            dsimp only [thnBs]; rw [hTCtxBs]
                            split
                            · rw [evalBindingsPS_append, hEvT]; rfl
                            · exact hEvT
                          have hIfErr := evalBindingsPS_ifVal_true_err props uc cp aMethods anf1
                            (tempName finalTemp) cRef thnBs elsBs results err hLkRef hThnErr
                          rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfErr
                      | ok pT =>
                          rcases pT with ⟨_, astT⟩; rw [hAstT] at hEvT
                          obtain ⟨anfT, hAnfT, hRefT, _, _, _⟩ := hEvT
                          have hSubT : ∀ x ∈ ctx.locals, x ∈ tCtx.locals := fun x hx =>
                            (lowerSStmts_shape propNames tInit raSt thn).2.2 x (by change x ∈ ctxC.locals; rw [hCtxCL]; exact hx)
                          have hRefRestT : SStateRefines props allowCall ctx.params ctx.locals (astT.restoreScope ast) anfT := by
                            have hPt : tCtx.params = ctx.params := (lowerSStmts_shape propNames tInit raSt thn).2.1.trans hCtxCP
                            exact sStateRefines_restoreScope hSubT hRef (by rw [← hPt]; exact hRefT)
                          have hMergeT : ∃ anfTM,
                              evalBindingsPS props uc cp aMethods anf1 thnBs = .ok anfTM ∧
                              SStateRefines props allowCall ctx.params ctx.locals (astT.restoreScope ast) anfTM := by
                            dsimp only [thnBs]; rw [hTCtxBs]
                            split
                            · have ⟨hPrB, hLocB, hNoShB⟩ := hMergeBounds (astT.restoreScope ast) anfT hRefRestT
                              obtain ⟨anfTM, hEvM, hPM, hPrM, hOutM, hSubM, hSfM⟩ :=
                                evalBindingsPS_emitStatefulMergeTail props uc cp aMethods resultNames armProps tCtx.nextTemp anfT hResSafe hPrB hLocB hNoShB
                              refine ⟨anfTM, by rw [evalBindingsPS_append, hAnfT]; exact hEvM,
                                sStateRefines_pres_sub hRefRestT hSafeLoc hPM (fun k _ => hPrM k) hOutM hSfM
                                  (evalBindingsPS_txCtx_eq_s props uc cp aMethods anfT anfTM _ hEvM) hSubM⟩
                            · exact ⟨anfT, hAnfT, hRefRestT⟩
                          obtain ⟨anfTM, hEvBTM, hRefTM⟩ := hMergeT
                          have hIfOk := evalBindingsPS_ifVal_true_ok props uc cp aMethods anf1 anfTM
                            (tempName finalTemp) cRef thnBs elsBs results hLkRef hEvBTM
                          let resVal := match thnBs.getLast? with | some lb => (anfTM.lookupBinding lb.name).getD (.vBool true) | none => .vBool true
                          refine ⟨anfTM.addBinding (tempName finalTemp) resVal, ?_, ?_,
                            by rw [hCtx1L]; exact hSafeLoc,
                            fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                            fun _ h => by simp [endsWithReturnSStmts] at h,
                            fun _ h => by simp [endsWithBindingSStmts] at h,
                            fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                          · rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfOk
                          · rw [hCtx1P, hCtx1L]; exact sStateRefines_addTemp _ resVal hRefTM hSafeLoc
                  | false =>
                      have hWFE' : checkSStmtsWF propNames sMethods false allowCall eInit.params eInit.locals els = true := by
                        change checkSStmtsWF propNames sMethods false allowCall ctxC.params ctxC.locals els = true
                        rw [hCtxCP, hCtxCL]; exact hWFE
                      have hIHE := evalSStmts_lowerSStmts_eq props uc cp sMethods aMethods allowCall hPropSafe hPropNePre hCallee
                        els false eInit raSt ast anf1 hRef1 hSafe1 hWFE'
                      dsimp only at hIHE
                      obtain ⟨eNew, hEB, hEvE⟩ := hIHE
                      have hECtxBs : eCtx.bindings = eNew := by simpa [eCtx, eInit] using hEB
                      cases hAstE : evalSStmts props uc cp sMethods ast els with
                      | error err =>
                          rw [hAstE] at hEvE
                          have hElsErr : evalBindingsPS props uc cp aMethods anf1 elsBs = .error err := by
                            dsimp only [elsBs]; rw [hECtxBs]
                            split
                            · rw [evalBindingsPS_append, hEvE]; rfl
                            · exact hEvE
                          have hIfErr := evalBindingsPS_ifVal_false_err props uc cp aMethods anf1
                            (tempName finalTemp) cRef thnBs elsBs results err hLkRef hElsErr
                          rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfErr
                      | ok pE =>
                          rcases pE with ⟨_, astE⟩; rw [hAstE] at hEvE
                          obtain ⟨anfE, hAnfE, hRefE, _, _, _⟩ := hEvE
                          have hSubE : ∀ x ∈ ctx.locals, x ∈ eCtx.locals := fun x hx =>
                            (lowerSStmts_shape propNames eInit raSt els).2.2 x (by change x ∈ ctxC.locals; rw [hCtxCL]; exact hx)
                          have hRefRestE : SStateRefines props allowCall ctx.params ctx.locals (astE.restoreScope ast) anfE := by
                            have hPe : eCtx.params = ctx.params := (lowerSStmts_shape propNames eInit raSt els).2.1.trans hCtxCP
                            exact sStateRefines_restoreScope hSubE hRef (by rw [← hPe]; exact hRefE)
                          have hMergeE : ∃ anfEM,
                              evalBindingsPS props uc cp aMethods anf1 elsBs = .ok anfEM ∧
                              SStateRefines props allowCall ctx.params ctx.locals (astE.restoreScope ast) anfEM := by
                            dsimp only [elsBs]; rw [hECtxBs]
                            split
                            · have ⟨hPrB, hLocB, hNoShB⟩ := hMergeBounds (astE.restoreScope ast) anfE hRefRestE
                              obtain ⟨anfEM, hEvM, hPM, hPrM, hOutM, hSubM, hSfM⟩ :=
                                evalBindingsPS_emitStatefulMergeTail props uc cp aMethods resultNames armProps _ anfE hResSafe hPrB hLocB hNoShB
                              refine ⟨anfEM, by rw [evalBindingsPS_append, hAnfE]; exact hEvM,
                                sStateRefines_pres_sub hRefRestE hSafeLoc hPM (fun k _ => hPrM k) hOutM hSfM
                                  (evalBindingsPS_txCtx_eq_s props uc cp aMethods anfE anfEM _ hEvM) hSubM⟩
                            · exact ⟨anfE, hAnfE, hRefRestE⟩
                          obtain ⟨anfEM, hEvBEM, hRefEM⟩ := hMergeE
                          have hIfOk := evalBindingsPS_ifVal_false_ok props uc cp aMethods anf1 anfEM
                            (tempName finalTemp) cRef thnBs elsBs results hLkRef hEvBEM
                          let resVal := match elsBs.getLast? with | some lb => (anfEM.lookupBinding lb.name).getD (.vBool false) | none => .vBool false
                          refine ⟨anfEM.addBinding (tempName finalTemp) resVal, ?_, ?_,
                            by rw [hCtx1L]; exact hSafeLoc,
                            fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                            fun _ h => by simp [endsWithReturnSStmts] at h,
                            fun _ h => by simp [endsWithBindingSStmts] at h,
                            fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                          · rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfOk
                          · rw [hCtx1P, hCtx1L]; exact sStateRefines_addTemp _ resVal hRefEM hSafeLoc
      | ifOutput cond thn els bn =>
          rw [hSt] at hWF
          simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF
          obtain ⟨⟨⟨⟨⟨⟨⟨⟨hSafeBn, hNotLoc⟩, _⟩, hValT⟩, hValE⟩, hWFC⟩, hWFT⟩, hWFE⟩, hWFRest⟩ := hWF
          have hNilC := lowerSExpr_from_nil ctx cond; dsimp only at hNilC
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hShC := lowerSExpr_shape ctx0 cond; dsimp only at hShC
          have hIHC := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl cond hWFC
          dsimp only at hIHC
          let cRef := (lowerSExpr ctx0 cond).1
          let ctxC := (lowerSExpr ctx cond).2
          have hCtxCP : ctxC.params = ctx.params := hNilC.2.2.1.trans hShC.2.1
          have hCtxCL : ctxC.locals = ctx.locals := hNilC.2.2.2.1.trans hShC.2.2.1
          let tInit : LowerCtx := { nextTemp := ctxC.nextTemp, params := ctxC.params, locals := ctxC.locals, bindings := [] }
          let tCtx0 := lowerSStmts propNames tInit thn raSt
          let tCtx := if hasAnyOutputSStmts thn then tCtx0 else (tCtx0.emitFresh (.loadConst (.bytes ByteArray.empty))).2
          let eInit : LowerCtx := { nextTemp := tCtx.nextTemp, params := ctxC.params, locals := ctxC.locals, bindings := [] }
          let eCtx0 := lowerSStmts propNames eInit els raSt
          let eCtx := if hasAnyOutputSStmts els then eCtx0 else (eCtx0.emitFresh (.loadConst (.bytes ByteArray.empty))).2
          have hCtx1P : ctx1.params = ctx.params := by
            unfold ctx1; rw [hSt]; simp [lowerSStmt, LowerCtx.emitNamed, hCtxCP, ctxC]
          have hCtx1L : ctx1.locals = bn :: ctx.locals := by
            unfold ctx1; rw [hSt]; simp [lowerSStmt, LowerCtx.emitNamed, hCtxCL, ctxC]
          have hB1 : ctx1.bindings = ctx.bindings ++ ((lowerSExpr ctx0 cond).2.bindings ++
              [⟨bn, .ifVal cRef tCtx.bindings eCtx.bindings [], none⟩]) := by
            unfold ctx1; rw [hSt]; unfold lowerSStmt
            simp [LowerCtx.emitNamed, cRef, ctxC, ctx0, tInit, tCtx0, tCtx, eInit, eCtx0, eCtx,
              hNilC.1, hNilC.2.2.2.2, List.append_assoc]
          have hSafe2 : ∀ x ∈ ctx1.locals, isSafeUserName x = true := by
            intro x hx; rw [hCtx1L, List.mem_cons] at hx
            rcases hx with rfl | hx'; exact hSafeBn; exact hSafeLoc x hx'
          rw [← hSt]
          apply hStepLift _ hB1
          rw [hSt]; unfold evalSStmt
          cases hEvC : evalSExpr props uc cp sMethods ast cond with
          | error err => rw [hEvC] at hIHC; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHC]
          | ok cv =>
              rw [hEvC] at hIHC
              obtain ⟨anf1, hEvB1, hLkC, hP1, hPr1, hOut1, hSf1, _, hShC1⟩ := hIHC
              have hLkRef : lookupRef anf1 cRef = .ok cv := lookupRef_of_lookupBinding_s hLkC hShC1
              have hRef1 : SStateRefines props allowCall ctxC.params ctxC.locals ast anf1 := by
                rw [hCtxCP, hCtxCL]; exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                  (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                  (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
              have hSafe1 : ∀ x ∈ ctxC.locals, isSafeUserName x = true := by rw [hCtxCL]; exact hSafeLoc
              cases cv with
              | vBigint _ | vBytes _ | vOpaque _ | vThis =>
                  simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkRef]
              | vBool b =>
                  cases b with
                  | true =>
                      have hWFT' : checkSStmtsWF propNames sMethods false allowCall tInit.params tInit.locals thn = true := by
                        change checkSStmtsWF propNames sMethods false allowCall ctxC.params ctxC.locals thn = true
                        rw [hCtxCP, hCtxCL]; exact hWFT
                      have hIHT := evalSStmts_lowerSStmts_eq props uc cp sMethods aMethods allowCall hPropSafe hPropNePre hCallee
                        thn false tInit raSt ast anf1 hRef1 hSafe1 hWFT'
                      dsimp only at hIHT
                      obtain ⟨tNew, hTB, hEvT⟩ := hIHT
                      have hTCtxBs : tCtx0.bindings = tNew := by simpa [tCtx0, tInit] using hTB
                      cases hAstT : evalSStmts props uc cp sMethods ast thn with
                      | error err =>
                          rw [hAstT] at hEvT
                          have hThnErr : evalBindingsPS props uc cp aMethods anf1 tCtx.bindings = .error err := by
                            dsimp only [tCtx, LowerCtx.emitFresh]
                            split
                            · rw [hTCtxBs]; exact hEvT
                            · rw [hTCtxBs, evalBindingsPS_append, hEvT]; rfl
                          have hIfErr := evalBindingsPS_ifVal_true_err props uc cp aMethods anf1
                            bn cRef tCtx.bindings eCtx.bindings [] err hLkRef hThnErr
                          rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfErr
                      | ok pT =>
                          rcases pT with ⟨vT?, astT⟩; rw [hAstT] at hEvT
                          obtain ⟨anfT, hAnfT, hRefT, _, _, hOutT⟩ := hEvT
                          have hSubT : ∀ x ∈ ctx.locals, x ∈ tCtx0.locals := fun x hx =>
                            (lowerSStmts_shape propNames tInit raSt thn).2.2 x (by change x ∈ ctxC.locals; rw [hCtxCL]; exact hx)
                          have hRefRestT : SStateRefines props allowCall ctx.params ctx.locals (astT.restoreScope ast) anfT := by
                            have hPt : tCtx0.params = ctx.params := (lowerSStmts_shape propNames tInit raSt thn).2.1.trans hCtxCP
                            exact sStateRefines_restoreScope hSubT hRef (by rw [← hPt]; exact hRefT)
                          let outV := if hasAnyOutputSStmts thn then vT?.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
                          have hArm : ∃ anfT',
                              evalBindingsPS props uc cp aMethods anf1 tCtx.bindings = .ok anfT' ∧
                              (match tCtx.bindings.getLast? with | some lb => (anfT'.lookupBinding lb.name).getD (.vBool true) | none => .vBool true) = outV ∧
                              SStateRefines props allowCall ctx.params ctx.locals (astT.restoreScope ast) anfT' := by
                            cases hHas : hasAnyOutputSStmts thn with
                            | true =>
                                obtain ⟨v, lb, rfl, hGL, hLkLb⟩ := hOutT hValT hHas
                                refine ⟨anfT, by simp [tCtx, hHas, hTCtxBs, hAnfT], ?_, hRefRestT⟩
                                simp [tCtx, tCtx0, propNames, hHas, outV, hGL, hLkLb]
                            | false =>
                                refine ⟨anfT.addBinding (tempName tCtx0.nextTemp) (.vBytes ByteArray.empty), ?_, ?_,
                                  sStateRefines_addTemp _ _ hRefRestT hSafeLoc⟩
                                · simp only [tCtx, hHas, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh, hTCtxBs,
                                    evalBindingsPS_append, hAnfT]
                                  simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS]
                                · simp only [tCtx, hHas, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh, outV, List.getLast?_concat]
                                  exact congrArg (·.getD (.vBool true)) (lookupBinding_addBinding_self_s anfT _ _)
                          obtain ⟨anfT', hEvT', hLastT', hRefT'⟩ := hArm
                          have hIfOk := evalBindingsPS_ifVal_true_ok props uc cp aMethods anf1 anfT'
                            bn cRef tCtx.bindings eCtx.bindings [] hLkRef hEvT'
                          rw [hLastT'] at hIfOk
                          refine ⟨anfT'.addBinding bn outV, ?_, ?_, hSafe2,
                            fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                            fun _ h => by simp [endsWithReturnSStmts] at h,
                            fun _ h => by simp [endsWithBindingSStmts] at h,
                            fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                          · rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfOk
                          · rw [hCtx1P, hCtx1L]; exact sStateRefines_addNamedLocal bn outV hNotLoc hRefT'
                  | false =>
                      have hWFE' : checkSStmtsWF propNames sMethods false allowCall eInit.params eInit.locals els = true := by
                        change checkSStmtsWF propNames sMethods false allowCall ctxC.params ctxC.locals els = true
                        rw [hCtxCP, hCtxCL]; exact hWFE
                      have hIHE := evalSStmts_lowerSStmts_eq props uc cp sMethods aMethods allowCall hPropSafe hPropNePre hCallee
                        els false eInit raSt ast anf1 hRef1 hSafe1 hWFE'
                      dsimp only at hIHE
                      obtain ⟨eNew, hEB, hEvE⟩ := hIHE
                      have hECtxBs : eCtx0.bindings = eNew := by simpa [eCtx0, eInit] using hEB
                      cases hAstE : evalSStmts props uc cp sMethods ast els with
                      | error err =>
                          rw [hAstE] at hEvE
                          have hElsErr : evalBindingsPS props uc cp aMethods anf1 eCtx.bindings = .error err := by
                            dsimp only [eCtx, LowerCtx.emitFresh]
                            split
                            · rw [hECtxBs]; exact hEvE
                            · rw [hECtxBs, evalBindingsPS_append, hEvE]; rfl
                          have hIfErr := evalBindingsPS_ifVal_false_err props uc cp aMethods anf1
                            bn cRef tCtx.bindings eCtx.bindings [] err hLkRef hElsErr
                          rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfErr
                      | ok pE =>
                          rcases pE with ⟨vE?, astE⟩; rw [hAstE] at hEvE
                          obtain ⟨anfE, hAnfE, hRefE, _, _, hOutE⟩ := hEvE
                          have hSubE : ∀ x ∈ ctx.locals, x ∈ eCtx0.locals := fun x hx =>
                            (lowerSStmts_shape propNames eInit raSt els).2.2 x (by change x ∈ ctxC.locals; rw [hCtxCL]; exact hx)
                          have hRefRestE : SStateRefines props allowCall ctx.params ctx.locals (astE.restoreScope ast) anfE := by
                            have hPe : eCtx0.params = ctx.params := (lowerSStmts_shape propNames eInit raSt els).2.1.trans hCtxCP
                            exact sStateRefines_restoreScope hSubE hRef (by rw [← hPe]; exact hRefE)
                          let outV := if hasAnyOutputSStmts els then vE?.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
                          have hArm : ∃ anfE',
                              evalBindingsPS props uc cp aMethods anf1 eCtx.bindings = .ok anfE' ∧
                              (match eCtx.bindings.getLast? with | some lb => (anfE'.lookupBinding lb.name).getD (.vBool false) | none => .vBool false) = outV ∧
                              SStateRefines props allowCall ctx.params ctx.locals (astE.restoreScope ast) anfE' := by
                            cases hHas : hasAnyOutputSStmts els with
                            | true =>
                                obtain ⟨v, lb, rfl, hGL, hLkLb⟩ := hOutE hValE hHas
                                refine ⟨anfE, by simp [eCtx, hHas, hECtxBs, hAnfE], ?_, hRefRestE⟩
                                simp [eCtx, eCtx0, propNames, hHas, outV, hGL, hLkLb]
                            | false =>
                                refine ⟨anfE.addBinding (tempName eCtx0.nextTemp) (.vBytes ByteArray.empty), ?_, ?_,
                                  sStateRefines_addTemp _ _ hRefRestE hSafeLoc⟩
                                · simp only [eCtx, hHas, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh, hECtxBs,
                                    evalBindingsPS_append, hAnfE]
                                  simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS]
                                · simp only [eCtx, hHas, Bool.false_eq_true, ↓reduceIte, LowerCtx.emitFresh, outV, List.getLast?_concat]
                                  exact congrArg (·.getD (.vBool false)) (lookupBinding_addBinding_self_s anfE _ _)
                          obtain ⟨anfE', hEvE', hLastE', hRefE'⟩ := hArm
                          have hIfOk := evalBindingsPS_ifVal_false_ok props uc cp aMethods anf1 anfE'
                            bn cRef tCtx.bindings eCtx.bindings [] hLkRef hEvE'
                          rw [hLastE'] at hIfOk
                          refine ⟨anfE'.addBinding bn outV, ?_, ?_, hSafe2,
                            fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                            fun _ h => by simp [endsWithReturnSStmts] at h,
                            fun _ h => by simp [endsWithBindingSStmts] at h,
                            fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                          · rw [evalBindingsPS_append, hEvB1]; simp only [Bind.bind, Except.bind]; exact hIfOk
                          · rw [hCtx1P, hCtx1L]; exact sStateRefines_addNamedLocal bn outV hNotLoc hRefE'
      | forLoop iv start count step body =>
          rw [hSt] at hWF
          simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true', bne_iff_ne] at hWF
          obtain ⟨⟨⟨⟨⟨_, hIvNe⟩, hIvNotLoc⟩, _⟩, hWFBody⟩, hWFRest⟩ := hWF
          let bReads := sstmtsReads body ++ raSt
          let bInit : LowerCtx := { nextTemp := ctx.nextTemp, params := iv :: ctx.params, locals := ctx.locals, bindings := [] }
          let bCtx := lowerSStmts propNames bInit body bReads
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, hSt, lowerSStmt, LowerCtx.emitFresh]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, hSt, lowerSStmt, LowerCtx.emitFresh]
          have hB1 : ctx1.bindings = ctx.bindings ++ [⟨tempName bCtx.nextTemp, .loop count bCtx.bindings iv start step, none⟩] := by
            simp [ctx1, hSt, lowerSStmt, LowerCtx.emitFresh, bInit, bCtx, bReads]
          have hLoop := runSForLoop_lowerSLoop_eq props uc cp sMethods aMethods allowCall hPropSafe hPropNePre hCallee
            body count iv step bInit.nextTemp ctx.params ctx.locals bReads start ast anf hIvNe hIvNotLoc hRef hSafeLoc hWFBody
          dsimp only at hLoop
          rw [← hSt]
          apply hStepLift _ hB1
          rw [hSt]; unfold evalSStmt
          cases hEvL : runSForLoop props uc cp sMethods iv body count ast start step with
          | error err =>
              rw [hEvL] at hLoop
              exact evalBindingsPS_loop_err props uc cp aMethods anf (tempName bCtx.nextTemp) iv count bCtx.bindings start step err hLoop
          | ok astL =>
              rw [hEvL] at hLoop
              obtain ⟨anfL, hEvBL, hRefL⟩ := hLoop
              have hLOk := evalBindingsPS_loop_ok props uc cp aMethods anf anfL (tempName bCtx.nextTemp) iv count bCtx.bindings start step hEvBL
              refine ⟨anfL.addBinding (tempName bCtx.nextTemp) (.vBool true), hLOk, ?_,
                by rw [hCtx1L]; exact hSafeLoc,
                fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                fun _ h => by simp [endsWithReturnSStmts] at h,
                fun _ _ => ⟨⟨tempName bCtx.nextTemp, .loop count bCtx.bindings iv start step, none⟩, .vBool true,
                  by rw [hB1, List.getLast?_concat], lookupBinding_addBinding_self_s _ _ _⟩,
                fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
              rw [hCtx1P, hCtx1L]; exact sStateRefines_addTemp _ (.vBool true) hRefL hSafeLoc
      | deserializeState pre =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨hWFPre, hWFRest⟩ := hWF
          have hNilP := lowerSExpr_from_nil ctx pre; dsimp only at hNilP
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hShP := lowerSExpr_shape ctx0 pre; dsimp only at hShP
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl pre hWFPre
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilP.2.2.1, hShP.2.1, ctx0]
          have hCtx1L : ctx1.locals = ctx.locals := by simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilP.2.2.2.1, hShP.2.2.1, ctx0]
          have hB1 : ctx1.bindings = ctx.bindings ++ ((lowerSExpr ctx0 pre).2.bindings ++
              [⟨tempName (lowerSExpr ctx0 pre).2.nextTemp, .deserializeState (lowerSExpr ctx0 pre).1, none⟩]) := by
            simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilP.2.2.2.2, hNilP.1, hNilP.2.1, ctx0, List.append_assoc]
          apply hStepLift _ hB1
          unfold evalSStmt
          cases hEvP : evalSExpr props uc cp sMethods ast pre with
          | error err => rw [hEvP] at hIHE; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHE]
          | ok pv =>
              rw [hEvP] at hIHE
              obtain ⟨anf1, hEvB1, hLkP, hP1, hPr1, hOut1, hSf1, _, hShP1⟩ := hIHE
              have hLkRef : lookupRef anf1 (lowerSExpr ctx0 pre).1 = .ok pv := lookupRef_of_lookupBinding_s hLkP hShP1
              cases hAs : pv.asBytes? with
              | none =>
                  simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkRef, hAs]
              | some bytes =>
                  dsimp only
                  cases hDec : deserializeStateChecked props uc cp bytes with
                  | error err =>
                      simp [Bind.bind, Except.bind, evalBindingsPS_append, hEvB1, evalBindingsPS, evalValuePS, hLkRef, hAs, hDec]
                  | ok decoded =>
                      have hR1 := sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                        (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                        (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
                      have hSync := foldl_setProp_sync
                        (fun k => allowCall = false ∨ k ≠ "txPreimage" ∨ (ast.lookupParam "txPreimage").isNone)
                        props decoded ast anf1 hR1.propsEq hR1.propsBound
                      dsimp only at hSync
                      let astD := decoded.foldl (fun st (nm, val) => st.setProp nm val) ast
                      let anfD := decoded.foldl (fun st (nm, val) => st.setProp nm val) anf1
                      simp only [Bind.bind, Except.bind, hAs, hDec]
                      refine ⟨anfD.addBinding (tempName (lowerSExpr ctx0 pre).2.nextTemp) (.vOpaque ByteArray.empty), ?_, ?_,
                        by rw [hCtx1L]; exact hSafeLoc,
                        fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                        fun _ h => by simp [endsWithReturnSStmts] at h,
                        fun _ h => by simp [endsWithBindingSStmts] at h,
                        fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                      · rw [evalBindingsPS_append, hEvB1]
                        simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hLkRef, hAs, hDec, anfD]
                      · rw [hCtx1P, hCtx1L]
                        refine sStateRefines_addTemp _ (.vOpaque ByteArray.empty) ?_ hSafeLoc
                        exact
                          { paramsEq := hSync.1.trans (hR1.paramsEq.trans hSync.2.2.2.1.symm)
                            propsEq := fun k hk => by
                              have hParSame : astD.lookupParam "txPreimage" = ast.lookupParam "txPreimage" := by
                                unfold SASTState.lookupParam; rw [hSync.2.2.2.1]
                              rw [hParSame] at hk
                              exact hSync.2.2.2.2.2.2.1 k hk
                            propsBound := hSync.2.2.2.2.2.2.2
                            outputsEq := hSync.2.1.trans (hR1.outputsEq.trans hSync.2.2.2.2.1.symm)
                            localsEq := fun x hx => by
                              unfold State.lookupBinding SASTState.lookupLocal
                              rw [hSync.2.2.1, hSync.2.2.2.2.2.1]; exact hR1.localsEq x hx
                            noExtraLocal := fun x hx => by
                              unfold SASTState.lookupLocal; rw [hSync.2.2.2.2.2.1]; exact hR1.noExtraLocal x hx
                            localsBound := fun x hx => by
                              unfold SASTState.lookupLocal; rw [hSync.2.2.2.2.2.1]; exact hR1.localsBound x hx
                            txCtxEq := (foldl_setProp_txCtx_s decoded anf1).trans
                              (hR1.txCtxEq.trans (foldl_setProp_txCtx_sast decoded ast).symm)
                            shadowedNotLocal := fun x hx => by
                              dsimp only [anfD]; rw [foldl_setProp_shadowedIters_s]; exact hR1.shadowedNotLocal x hx }
      | addOutput sats svs bindName =>
          subst hSt
          unfold checkSStmtsWF at hWF
          simp only [Bool.and_eq_true] at hWF
          obtain ⟨⟨hWFSat, hWFSvs⟩, hWFBind⟩ := hWF
          have hNil1 := lowerSExpr_from_nil ctx sats; dsimp only at hNil1
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hSh1 := lowerSExpr_shape ctx0 sats; dsimp only at hSh1
          have hIH1 := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl sats hWFSat
          dsimp only at hIH1
          let satRef := (lowerSExpr ctx0 sats).1
          let ctxS := (lowerSExpr ctx sats).2
          have hSvsNil := lowerSExprs_from_nil ctxS svs; dsimp only at hSvsNil
          let ctxSNil : LowerCtx := { ctxS with bindings := [] }
          have hSh2 := lowerSExprs_shape ctxSNil svs; dsimp only at hSh2
          have hCtxSP : ctxS.params = ctx.params := hNil1.2.2.1.trans hSh1.2.1
          have hCtxSL : ctxS.locals = ctx.locals := hNil1.2.2.2.1.trans hSh1.2.2.1
          let outName : String := match bindName with | none => tempName (lowerSExprs ctxS svs).2.nextTemp | some nm => nm
          have hCtx1P : ctx1.params = ctx.params := by
            cases bindName <;>
              exact (hSvsNil.2.2.1.trans (hSh2.2.1.trans hCtxSP))
          have hCtx1L : ctx1.locals = match bindName with | none => ctx.locals | some nm => nm :: ctx.locals := by
            cases bindName with
            | none => exact hSvsNil.2.2.2.1.trans (hSh2.2.2.trans hCtxSL)
            | some nm => change nm :: (lowerSExprs ctxS svs).2.locals = nm :: ctx.locals; rw [hSvsNil.2.2.2.1.trans (hSh2.2.2.trans hCtxSL)]
          have hB1 : ctx1.bindings = ctx.bindings ++
              ((lowerSExpr ctx0 sats).2.bindings ++ (lowerSExprs ctxSNil svs).2.bindings ++
                [⟨outName, .addOutput satRef (lowerSExprs ctxSNil svs).1 "", none⟩]) := by
            cases bindName <;>
              simp [ctx1, lowerSStmt, LowerCtx.emitFresh, LowerCtx.emitNamed, outName, satRef, ctxS, ctxSNil, ctx0,
                hNil1.1, hNil1.2.2.2.2, hSvsNil.1, hSvsNil.2.2.2.2, List.append_assoc]
          apply hStepLift _ hB1
          unfold evalSStmt
          cases hEvSat : evalSExpr props uc cp sMethods ast sats with
          | error err => rw [hEvSat] at hIH1; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH1]
          | ok satV =>
              rw [hEvSat] at hIH1
              obtain ⟨anf1, hEvB1, hLkSat, hP1, hPr1, hOut1, hSf1, _, hShSat1⟩ := hIH1
              have hRef1 : SStateRefines props allowCall ctxSNil.params ctxSNil.locals ast anf1 := by
                change SStateRefines props allowCall ctxS.params ctxS.locals ast anf1
                rw [hCtxSP, hCtxSL]; exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                  (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                  (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
              have hSafe1 : ∀ x ∈ ctxSNil.locals, isSafeUserName x = true := by
                change ∀ x ∈ ctxS.locals, isSafeUserName x = true; rw [hCtxSL]; exact hSafeLoc
              have hWFSvs1 : checkSExprsWF sMethods allowCall ctxSNil.params ctxSNil.locals svs = true := by
                change checkSExprsWF sMethods allowCall ctxS.params ctxS.locals svs = true
                rw [hCtxSP, hCtxSL]; exact hWFSvs
              have hIH2 := evalSExprs_lowerSExprs_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
                ctxSNil ast anf1 hRef1 hSafe1 rfl svs hWFSvs1
              dsimp only at hIH2
              simp only [Bind.bind, Except.bind]
              cases hEvSvs : evalSExprs props uc cp sMethods ast svs with
              | error err =>
                  rw [hEvSvs] at hIH2
                  rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]; simp [Bind.bind, Except.bind, hIH2]
              | ok svVals =>
                  rw [hEvSvs] at hIH2
                  obtain ⟨anf2, hEvB2, hMapSvs, hP2, hPr2, hOut2, hSf2, hTmp2⟩ := hIH2
                  have hTmp2' : ∀ k, k < (lowerSExpr ctx0 sats).2.nextTemp → anf2.lookupBinding (tempName k) = anf1.lookupBinding (tempName k) :=
                    fun k hk => hTmp2 k (by change k < ctxS.nextTemp; rw [hNil1.2.1]; exact hk)
                  have hLkSat2 : lookupRef anf2 satRef = .ok satV :=
                    lookupRef_of_lookupBinding_s (lookupBinding_of_shape_pres hSafeLoc hLkSat hSf2 hTmp2')
                      (State.contains_eq_false_of_sublist (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf1 anf2 _ hEvB2) hShSat1)
                  cases hNum : valueAsNum? satV with
                  | none =>
                      rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                      simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hMapSvs, hNum]
                  | some satI =>
                      cases hSer : serializeAddOutputValsChecked svVals (props.filter (fun p => !p.readonly)) ByteArray.empty with
                      | error err =>
                          rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                          simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hMapSvs, hNum, hSer]
                      | ok stateBytes =>
                          cases hOut : computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly)) with
                          | error err =>
                              rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                              simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hMapSvs, hNum, hSer, hOut]
                          | ok outBytes =>
                              let ast3Base : SASTState := { ast with outputs := ast.outputs ++ [.state satI svVals] }
                              let anf3 := ({ anf2 with outputs := anf2.outputs ++ [.state satI svVals] } : State).addBinding outName (.vBytes outBytes)
                              have hEvSt : evalBindingsPS props uc cp aMethods anf
                                  ((lowerSExpr ctx0 sats).2.bindings ++ (lowerSExprs ctxSNil svs).2.bindings ++
                                    [⟨outName, .addOutput satRef (lowerSExprs ctxSNil svs).1 "", none⟩]) = .ok anf3 := by
                                rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                                simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hMapSvs, hNum, hSer, hOut, anf3]
                              have hR2 : SStateRefines props allowCall ctx.params ctx.locals ast anf2 :=
                                sStateRefines_pres_sub hRef hSafeLoc (hP2.trans hP1)
                                  (fun k hk => (hPr2 k hk).trans (hPr1 k hk)) (hOut2.trans hOut1)
                                  (fun x hx => (hSf2 x hx).trans (hSf1 x hx))
                                  ((evalBindingsPS_txCtx_eq_s props uc cp aMethods anf1 anf2 _ hEvB2).trans (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1))
                                  ((evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf1 anf2 _ hEvB2).trans (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1))
                              simp only [hSer, hOut]
                              refine ⟨anf3, hEvSt, ?_, ?_, ?_,
                                fun _ h => by simp [endsWithReturnSStmts] at h,
                                fun _ _ => ⟨⟨outName, .addOutput satRef (lowerSExprs ctxSNil svs).1 "", none⟩, .vBytes outBytes,
                                  by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s _ _ _⟩,
                                fun _ _ _ => ⟨.vBytes outBytes, ⟨outName, .addOutput satRef (lowerSExprs ctxSNil svs).1 "", none⟩,
                                  rfl, by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s _ _ _⟩⟩
                              · cases bindName with
                                | none =>
                                    rw [hCtx1P, hCtx1L]
                                    exact sStateRefines_addTemp _ (.vBytes outBytes) (sStateRefines_addOutput_aux _ hR2) hSafeLoc
                                | some nm =>
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    rw [hCtx1P, hCtx1L]
                                    exact sStateRefines_addNamedLocal nm (.vBytes outBytes) hWFBind.1.1.2 (sStateRefines_addOutput_aux _ hR2)
                              · cases bindName with
                                | none => rw [hCtx1L]; exact hSafeLoc
                                | some nm =>
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    intro x hx; rw [hCtx1L, List.mem_cons] at hx
                                    rcases hx with rfl | hx'; exact hWFBind.1.1.1; exact hSafeLoc x hx'
                              · intro _
                                cases bindName with
                                | none => rw [hCtx1P, hCtx1L]; exact hWFBind
                                | some nm =>
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    rw [hCtx1P, hCtx1L]; exact hWFBind.2
      | addRawOutput sats sb bindName =>
          subst hSt
          unfold checkSStmtsWF at hWF
          simp only [Bool.and_eq_true] at hWF
          obtain ⟨⟨hWFSat, hWFSb⟩, hWFBind⟩ := hWF
          have hNil1 := lowerSExpr_from_nil ctx sats; dsimp only at hNil1
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hSh1 := lowerSExpr_shape ctx0 sats; dsimp only at hSh1
          have hIH1 := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl sats hWFSat
          dsimp only at hIH1
          let satRef := (lowerSExpr ctx0 sats).1
          let ctxS := (lowerSExpr ctx sats).2
          have hSbNil := lowerSExpr_from_nil ctxS sb; dsimp only at hSbNil
          let ctxSNil : LowerCtx := { ctxS with bindings := [] }
          have hSh2 := lowerSExpr_shape ctxSNil sb; dsimp only at hSh2
          have hCtxSP : ctxS.params = ctx.params := hNil1.2.2.1.trans hSh1.2.1
          have hCtxSL : ctxS.locals = ctx.locals := hNil1.2.2.2.1.trans hSh1.2.2.1
          let outName : String := match bindName with | none => tempName (lowerSExpr ctxS sb).2.nextTemp | some nm => nm
          have hCtx1P : ctx1.params = ctx.params := by
            cases bindName <;> exact (hSbNil.2.2.1.trans (hSh2.2.1.trans hCtxSP))
          have hCtx1L : ctx1.locals = match bindName with | none => ctx.locals | some nm => nm :: ctx.locals := by
            cases bindName with
            | none => exact hSbNil.2.2.2.1.trans (hSh2.2.2.1.trans hCtxSL)
            | some nm => change nm :: (lowerSExpr ctxS sb).2.locals = nm :: ctx.locals; rw [hSbNil.2.2.2.1.trans (hSh2.2.2.1.trans hCtxSL)]
          have hB1 : ctx1.bindings = ctx.bindings ++
              ((lowerSExpr ctx0 sats).2.bindings ++ (lowerSExpr ctxSNil sb).2.bindings ++
                [⟨outName, .addRawOutput satRef (lowerSExpr ctxSNil sb).1, none⟩]) := by
            cases bindName <;>
              simp [ctx1, lowerSStmt, LowerCtx.emitFresh, LowerCtx.emitNamed, outName, satRef, ctxS, ctxSNil, ctx0,
                hNil1.1, hNil1.2.2.2.2, hSbNil.1, hSbNil.2.2.2.2, List.append_assoc]
          apply hStepLift _ hB1
          unfold evalSStmt
          cases hEvSat : evalSExpr props uc cp sMethods ast sats with
          | error err => rw [hEvSat] at hIH1; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH1]
          | ok satV =>
              rw [hEvSat] at hIH1
              obtain ⟨anf1, hEvB1, hLkSat, hP1, hPr1, hOut1, hSf1, _, hShSat1⟩ := hIH1
              have hRef1 : SStateRefines props allowCall ctxSNil.params ctxSNil.locals ast anf1 := by
                change SStateRefines props allowCall ctxS.params ctxS.locals ast anf1
                rw [hCtxSP, hCtxSL]; exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                  (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                  (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
              have hSafe1 : ∀ x ∈ ctxSNil.locals, isSafeUserName x = true := by
                change ∀ x ∈ ctxS.locals, isSafeUserName x = true; rw [hCtxSL]; exact hSafeLoc
              have hWFSb1 : checkSExprWF sMethods allowCall ctxSNil.params ctxSNil.locals sb = true := by
                change checkSExprWF sMethods allowCall ctxS.params ctxS.locals sb = true
                rw [hCtxSP, hCtxSL]; exact hWFSb
              have hIH2 := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
                ctxSNil ast anf1 hRef1 hSafe1 rfl sb hWFSb1
              dsimp only at hIH2
              simp only [Bind.bind, Except.bind]
              cases hEvSb : evalSExpr props uc cp sMethods ast sb with
              | error err =>
                  rw [hEvSb] at hIH2
                  rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]; simp [Bind.bind, Except.bind, hIH2]
              | ok scrV =>
                  rw [hEvSb] at hIH2
                  obtain ⟨anf2, hEvB2, hLkSb, hP2, hPr2, hOut2, hSf2, hTmp2, hShSb2⟩ := hIH2
                  have hTmp2' : ∀ k, k < (lowerSExpr ctx0 sats).2.nextTemp → anf2.lookupBinding (tempName k) = anf1.lookupBinding (tempName k) :=
                    fun k hk => hTmp2 k (by change k < ctxS.nextTemp; rw [hNil1.2.1]; exact hk)
                  have hLkSat2 : lookupRef anf2 satRef = .ok satV :=
                    lookupRef_of_lookupBinding_s (lookupBinding_of_shape_pres hSafeLoc hLkSat hSf2 hTmp2')
                      (State.contains_eq_false_of_sublist (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf1 anf2 _ hEvB2) hShSat1)
                  have hLkSbRef : lookupRef anf2 (lowerSExpr ctxSNil sb).1 = .ok scrV := lookupRef_of_lookupBinding_s hLkSb hShSb2
                  cases hNum : valueAsNum? satV with
                  | none =>
                      rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                      simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSbRef, hNum]
                  | some satI =>
                      cases hScr : valueAsBytesNum? scrV with
                      | none =>
                          rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                          simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSbRef, hNum, hScr]
                      | some scrBytes =>
                          cases hOut : buildRawOutputChecked satI scrBytes with
                          | error err =>
                              rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                              simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSbRef, hNum, hScr, hOut]
                          | ok outBytes =>
                              let anf3 := ({ anf2 with outputs := anf2.outputs ++ [.rawScript satI scrBytes] } : State).addBinding outName (.vBytes outBytes)
                              have hEvSt : evalBindingsPS props uc cp aMethods anf
                                  ((lowerSExpr ctx0 sats).2.bindings ++ (lowerSExpr ctxSNil sb).2.bindings ++
                                    [⟨outName, .addRawOutput satRef (lowerSExpr ctxSNil sb).1, none⟩]) = .ok anf3 := by
                                rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                                simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSbRef, hNum, hScr, hOut, anf3]
                              have hR2 : SStateRefines props allowCall ctx.params ctx.locals ast anf2 :=
                                sStateRefines_pres_sub hRef hSafeLoc (hP2.trans hP1)
                                  (fun k hk => (hPr2 k hk).trans (hPr1 k hk)) (hOut2.trans hOut1)
                                  (fun x hx => (hSf2 x hx).trans (hSf1 x hx))
                                  ((evalBindingsPS_txCtx_eq_s props uc cp aMethods anf1 anf2 _ hEvB2).trans (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1))
                                  ((evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf1 anf2 _ hEvB2).trans (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1))
                              simp only [hScr, hOut]
                              refine ⟨anf3, hEvSt, ?_, ?_, ?_,
                                fun _ h => by simp [endsWithReturnSStmts] at h,
                                fun _ _ => ⟨⟨outName, .addRawOutput satRef (lowerSExpr ctxSNil sb).1, none⟩, .vBytes outBytes,
                                  by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s _ _ _⟩,
                                fun _ _ _ => ⟨.vBytes outBytes, ⟨outName, .addRawOutput satRef (lowerSExpr ctxSNil sb).1, none⟩,
                                  rfl, by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s _ _ _⟩⟩
                              · cases bindName with
                                | none =>
                                    rw [hCtx1P, hCtx1L]
                                    exact sStateRefines_addTemp _ (.vBytes outBytes) (sStateRefines_addOutput_aux _ hR2) hSafeLoc
                                | some nm =>
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    rw [hCtx1P, hCtx1L]
                                    exact sStateRefines_addNamedLocal nm (.vBytes outBytes) hWFBind.1.1.2 (sStateRefines_addOutput_aux _ hR2)
                              · cases bindName with
                                | none => rw [hCtx1L]; exact hSafeLoc
                                | some nm =>
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    intro x hx; rw [hCtx1L, List.mem_cons] at hx
                                    rcases hx with rfl | hx'; exact hWFBind.1.1.1; exact hSafeLoc x hx'
                              · intro _
                                cases bindName with
                                | none => rw [hCtx1P, hCtx1L]; exact hWFBind
                                | some nm =>
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    rw [hCtx1P, hCtx1L]; exact hWFBind.2
      | addDataOutput sats sb bindName =>
          subst hSt
          unfold checkSStmtsWF at hWF
          simp only [Bool.and_eq_true] at hWF
          obtain ⟨⟨hWFSat, hWFSb⟩, hWFBind⟩ := hWF
          have hNil1 := lowerSExpr_from_nil ctx sats; dsimp only at hNil1
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hSh1 := lowerSExpr_shape ctx0 sats; dsimp only at hSh1
          have hIH1 := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl sats hWFSat
          dsimp only at hIH1
          let satRef := (lowerSExpr ctx0 sats).1
          let ctxS := (lowerSExpr ctx sats).2
          have hSbNil := lowerSExpr_from_nil ctxS sb; dsimp only at hSbNil
          let ctxSNil : LowerCtx := { ctxS with bindings := [] }
          have hSh2 := lowerSExpr_shape ctxSNil sb; dsimp only at hSh2
          have hCtxSP : ctxS.params = ctx.params := hNil1.2.2.1.trans hSh1.2.1
          have hCtxSL : ctxS.locals = ctx.locals := hNil1.2.2.2.1.trans hSh1.2.2.1
          let outName : String := match bindName with | none => tempName (lowerSExpr ctxS sb).2.nextTemp | some nm => nm
          have hCtx1P : ctx1.params = ctx.params := by
            cases bindName <;> exact (hSbNil.2.2.1.trans (hSh2.2.1.trans hCtxSP))
          have hCtx1L : ctx1.locals = match bindName with | none => ctx.locals | some nm => nm :: ctx.locals := by
            cases bindName with
            | none => exact hSbNil.2.2.2.1.trans (hSh2.2.2.1.trans hCtxSL)
            | some nm => change nm :: (lowerSExpr ctxS sb).2.locals = nm :: ctx.locals; rw [hSbNil.2.2.2.1.trans (hSh2.2.2.1.trans hCtxSL)]
          have hB1 : ctx1.bindings = ctx.bindings ++
              ((lowerSExpr ctx0 sats).2.bindings ++ (lowerSExpr ctxSNil sb).2.bindings ++
                [⟨outName, .addDataOutput satRef (lowerSExpr ctxSNil sb).1, none⟩]) := by
            cases bindName <;>
              simp [ctx1, lowerSStmt, LowerCtx.emitFresh, LowerCtx.emitNamed, outName, satRef, ctxS, ctxSNil, ctx0,
                hNil1.1, hNil1.2.2.2.2, hSbNil.1, hSbNil.2.2.2.2, List.append_assoc]
          apply hStepLift _ hB1
          unfold evalSStmt
          cases hEvSat : evalSExpr props uc cp sMethods ast sats with
          | error err => rw [hEvSat] at hIH1; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIH1]
          | ok satV =>
              rw [hEvSat] at hIH1
              obtain ⟨anf1, hEvB1, hLkSat, hP1, hPr1, hOut1, hSf1, _, hShSat1⟩ := hIH1
              have hRef1 : SStateRefines props allowCall ctxSNil.params ctxSNil.locals ast anf1 := by
                change SStateRefines props allowCall ctxS.params ctxS.locals ast anf1
                rw [hCtxSP, hCtxSL]; exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                  (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                  (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
              have hSafe1 : ∀ x ∈ ctxSNil.locals, isSafeUserName x = true := by
                change ∀ x ∈ ctxS.locals, isSafeUserName x = true; rw [hCtxSL]; exact hSafeLoc
              have hWFSb1 : checkSExprWF sMethods allowCall ctxSNil.params ctxSNil.locals sb = true := by
                change checkSExprWF sMethods allowCall ctxS.params ctxS.locals sb = true
                rw [hCtxSP, hCtxSL]; exact hWFSb
              have hIH2 := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
                ctxSNil ast anf1 hRef1 hSafe1 rfl sb hWFSb1
              dsimp only at hIH2
              simp only [Bind.bind, Except.bind]
              cases hEvSb : evalSExpr props uc cp sMethods ast sb with
              | error err =>
                  rw [hEvSb] at hIH2
                  rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]; simp [Bind.bind, Except.bind, hIH2]
              | ok scrV =>
                  rw [hEvSb] at hIH2
                  obtain ⟨anf2, hEvB2, hLkSb, hP2, hPr2, hOut2, hSf2, hTmp2, hShSb2⟩ := hIH2
                  have hTmp2' : ∀ k, k < (lowerSExpr ctx0 sats).2.nextTemp → anf2.lookupBinding (tempName k) = anf1.lookupBinding (tempName k) :=
                    fun k hk => hTmp2 k (by change k < ctxS.nextTemp; rw [hNil1.2.1]; exact hk)
                  have hLkSat2 : lookupRef anf2 satRef = .ok satV :=
                    lookupRef_of_lookupBinding_s (lookupBinding_of_shape_pres hSafeLoc hLkSat hSf2 hTmp2')
                      (State.contains_eq_false_of_sublist (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf1 anf2 _ hEvB2) hShSat1)
                  have hLkSbRef : lookupRef anf2 (lowerSExpr ctxSNil sb).1 = .ok scrV := lookupRef_of_lookupBinding_s hLkSb hShSb2
                  cases hNum : valueAsNum? satV with
                  | none =>
                      rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                      simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSbRef, hNum]
                  | some satI =>
                      cases hScr : valueAsBytesNum? scrV with
                      | none =>
                          rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                          simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSbRef, hNum, hScr]
                      | some scrBytes =>
                          cases hOut : buildRawOutputChecked satI scrBytes with
                          | error err =>
                              rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                              simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSbRef, hNum, hScr, hOut]
                          | ok outBytes =>
                              let anf3 := ({ anf2 with outputs := anf2.outputs ++ [.dataOnly satI scrBytes] } : State).addBinding outName (.vBytes outBytes)
                              have hEvSt : evalBindingsPS props uc cp aMethods anf
                                  ((lowerSExpr ctx0 sats).2.bindings ++ (lowerSExpr ctxSNil sb).2.bindings ++
                                    [⟨outName, .addDataOutput satRef (lowerSExpr ctxSNil sb).1, none⟩]) = .ok anf3 := by
                                rw [evalBindingsPS_append, evalBindingsPS_append, hEvB1]
                                simp [Bind.bind, Except.bind, hEvB2, evalBindingsPS, evalValuePS, hLkSat2, hLkSbRef, hNum, hScr, hOut, anf3]
                              have hR2 : SStateRefines props allowCall ctx.params ctx.locals ast anf2 :=
                                sStateRefines_pres_sub hRef hSafeLoc (hP2.trans hP1)
                                  (fun k hk => (hPr2 k hk).trans (hPr1 k hk)) (hOut2.trans hOut1)
                                  (fun x hx => (hSf2 x hx).trans (hSf1 x hx))
                                  ((evalBindingsPS_txCtx_eq_s props uc cp aMethods anf1 anf2 _ hEvB2).trans (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1))
                                  ((evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf1 anf2 _ hEvB2).trans (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1))
                              simp only [hScr, hOut]
                              refine ⟨anf3, hEvSt, ?_, ?_, ?_,
                                fun _ h => by simp [endsWithReturnSStmts] at h,
                                fun _ _ => ⟨⟨outName, .addDataOutput satRef (lowerSExpr ctxSNil sb).1, none⟩, .vBytes outBytes,
                                  by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s _ _ _⟩,
                                fun _ _ _ => ⟨.vBytes outBytes, ⟨outName, .addDataOutput satRef (lowerSExpr ctxSNil sb).1, none⟩,
                                  rfl, by rw [hB1, ← List.append_assoc, List.getLast?_concat], lookupBinding_addBinding_self_s _ _ _⟩⟩
                              · cases bindName with
                                | none =>
                                    rw [hCtx1P, hCtx1L]
                                    exact sStateRefines_addTemp _ (.vBytes outBytes) (sStateRefines_addOutput_aux _ hR2) hSafeLoc
                                | some nm =>
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    rw [hCtx1P, hCtx1L]
                                    exact sStateRefines_addNamedLocal nm (.vBytes outBytes) hWFBind.1.1.2 (sStateRefines_addOutput_aux _ hR2)
                              · cases bindName with
                                | none => rw [hCtx1L]; exact hSafeLoc
                                | some nm =>
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    intro x hx; rw [hCtx1L, List.mem_cons] at hx
                                    rcases hx with rfl | hx'; exact hWFBind.1.1.1; exact hSafeLoc x hx'
                              · intro _
                                cases bindName with
                                | none => rw [hCtx1P, hCtx1L]; exact hWFBind
                                | some nm =>
                                    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hWFBind
                                    rw [hCtx1P, hCtx1L]; exact hWFBind.2
      | callMethod method args =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨⟨⟨hAllowT, hWFArgs⟩, hCalleeWF⟩, hWFRest⟩ := hWF
          subst hAllowT
          cases hLkM : lookupSMethod sMethods method with
          | none => rw [hLkM] at hCalleeWF; simp at hCalleeWF
          | some m =>
              rw [hLkM] at hCalleeWF
              simp only [Bool.and_eq_true, Bool.not_eq_true', beq_iff_eq] at hCalleeWF
              obtain ⟨⟨⟨⟨hPriv, hNoOut⟩, hArity⟩, hNoCall⟩, hEndBind⟩ := hCalleeWF
              have hNilA := lowerSExprs_from_nil ctx args; dsimp only at hNilA
              let ctx0 : LowerCtx := { ctx with bindings := [] }
              have hShA := lowerSExprs_shape ctx0 args; dsimp only at hShA
              have hIHA := evalSExprs_lowerSExprs_eq props uc cp sMethods aMethods true hPropNePre hCallee
                ctx0 ast anf hRef hSafeLoc rfl args hWFArgs
              dsimp only at hIHA
              let argRefs := (lowerSExprs ctx0 args).1
              let ctxA := (lowerSExprs ctx0 args).2
              let thisRef := tempName ctxA.nextTemp
              let resRef := tempName (ctxA.nextTemp + 1)
              have hCtx1P : ctx1.params = ctx.params := by
                simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilA.2.2.1, hShA.2.1, ctx0]
              have hCtx1L : ctx1.locals = ctx.locals := by
                simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilA.2.2.2.1, hShA.2.2, ctx0]
              have hB1 : ctx1.bindings = ctx.bindings ++
                  (ctxA.bindings ++ [⟨thisRef, .loadConst .thisRef, none⟩] ++ [⟨resRef, .methodCall thisRef method argRefs, none⟩]) := by
                simp [ctx1, lowerSStmt, LowerCtx.emitFresh, hNilA.1, hNilA.2.1, hNilA.2.2.2.2,
                  argRefs, ctxA, thisRef, resRef, ctx0, List.append_assoc]
              apply hStepLift _ hB1
              unfold evalSStmt
              cases hEvA : evalSExprs props uc cp sMethods ast args with
              | error err => rw [hEvA] at hIHA; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHA, ctxA]
              | ok vs =>
                  rw [hEvA] at hIHA
                  obtain ⟨anf1, hEvB1, hMapA, hP1, hPr1, hOut1, hSf1, _⟩ := hIHA
                  have hL1 : argRefs.length = args.length := lowerSExprs_length ctx0 args
                  have hL2 : vs.length = args.length := evalSExprs_length props uc cp sMethods ast args vs hEvA
                  have hLenA : argRefs.length = vs.length := by omega
                  let anf1T := anf1.addBinding thisRef .vThis
                  have hMapAT : argRefs.mapM (lookupRef anf1T) = .ok vs := by
                    apply lookupRef_mapM_addTemp .vThis hMapA
                    intro r hr hEq
                    rcases lowerSExprs_refs_shape ctx0 args r hr with hInL | ⟨k, _, hKlt, hRk⟩
                    · exact tempName_ne_of_safe (hSafeLoc r hInL) hEq
                    · rw [hRk] at hEq
                      have hKEq : (lowerSExprs ctx0 args).2.nextTemp = k := tempName_inj hEq
                      omega
                  have hEvThis : evalBindingsPS props uc cp aMethods anf (ctxA.bindings ++ [⟨thisRef, .loadConst .thisRef, none⟩]) = .ok anf1T := by
                    rw [evalBindingsPS_append, hEvB1]
                    simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, anf1T]
                  have hBridge := (evalMethodCall_bridge props uc cp sMethods aMethods hPropNePre (hCallee rfl)
                    ast anf1T method m argRefs vs thisRef hLkM hPriv hNoOut hNoCall (by omega) hMapAT hLenA
                    (hP1.trans hRef.paramsEq)
                    (fun k hk => (hPr1 k (Or.inr hk)).trans (hRef.propsEq k (Or.inr hk)))
                    hRef.propsBound (hOut1.trans hRef.outputsEq)
                    ((evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1).trans hRef.txCtxEq)).2 hEndBind
                  simp only [Bind.bind, Except.bind]
                  cases hMC : evalMethodCallSAST props uc cp sMethods ast method vs with
                  | error err =>
                      rw [hMC] at hBridge
                      rw [evalBindingsPS_append, hEvThis]
                      simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hBridge, thisRef, resRef, argRefs]
                  | ok pv =>
                      rcases pv with ⟨_, astRet⟩; rw [hMC] at hBridge
                      obtain ⟨rv, anfRet, hEvMC, hPRet, hBRet, hPrRet, hPrBRet, hOutRet⟩ := hBridge
                      have hAstRetPar : astRet.params = ast.params ∧ astRet.locals = ast.locals ∧ astRet.txCtx = ast.txCtx := by
                        unfold evalMethodCallSAST at hMC
                        have hArity' : (vs.length != (m.params.map (·.name)).length) = false := by
                          simp [hL2, hArity]
                        simp only [hLkM, hArity', Bool.false_eq_true, ↓reduceIte] at hMC
                        cases hBody : evalSStmtsNoCall props uc cp _ m.body with
                        | error _ => rw [hBody] at hMC; simp [Bind.bind, Except.bind] at hMC
                        | ok pO =>
                            rw [hBody] at hMC; simp only [Bind.bind, Except.bind] at hMC
                            cases hp : pO.1 with
                            | none => rw [hp] at hMC; cases hMC
                            | some _ =>
                                rw [hp] at hMC; simp only [Except.ok.injEq, Prod.mk.injEq] at hMC
                                rcases hMC with ⟨_, rfl⟩; exact ⟨rfl, rfl, rfl⟩
                      refine ⟨anfRet.addBinding resRef rv, ?_, ?_,
                        by rw [hCtx1L]; exact hSafeLoc,
                        fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                        fun _ h => by simp [endsWithReturnSStmts] at h,
                        fun _ h => by simp [endsWithBindingSStmts] at h,
                        fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                      · rw [evalBindingsPS_append, hEvThis]
                        simp [Bind.bind, Except.bind, evalBindingsPS, evalValuePS, hEvMC, thisRef, resRef, argRefs]
                      · rw [hCtx1P, hCtx1L]
                        refine sStateRefines_addTemp _ rv ?_ hSafeLoc
                        exact
                          { paramsEq := hPRet.trans (hP1.trans (hRef.paramsEq.trans hAstRetPar.1.symm))
                            propsEq := fun k hk => by
                              rcases hk with hF | hk'
                              · cases hF
                              · have hParEq' : astRet.lookupParam "txPreimage" = ast.lookupParam "txPreimage" := by
                                  unfold SASTState.lookupParam; rw [hAstRetPar.1]
                                rw [hParEq'] at hk'
                                exact hPrRet k hk'
                            propsBound := hPrBRet
                            outputsEq := hOutRet
                            localsEq := fun x hx => by
                              have h1 : anfRet.lookupBinding x = anf1T.lookupBinding x := by
                                unfold State.lookupBinding; rw [hBRet]
                              have h2 : anf1T.lookupBinding x = anf1.lookupBinding x :=
                                lookupBinding_addBinding_ne_s anf1 .vThis (tempName_ne_of_safe (hSafeLoc x hx))
                              have h3 : astRet.lookupLocal x = ast.lookupLocal x := by
                                unfold SASTState.lookupLocal; rw [hAstRetPar.2.1]
                              rw [h1, h2, h3]; exact (hSf1 x (hSafeLoc x hx)).trans (hRef.localsEq x hx)
                            noExtraLocal := fun x hx => by
                              unfold SASTState.lookupLocal; rw [hAstRetPar.2.1]; exact hRef.noExtraLocal x hx
                            localsBound := fun x hx => by
                              unfold SASTState.lookupLocal; rw [hAstRetPar.2.1]; exact hRef.localsBound x hx
                            txCtxEq := by
                              have hAnfTx : anfRet.txCtx = anf1T.txCtx :=
                                evalValuePS_txCtx_eq_s props uc cp aMethods anf1T anfRet (.methodCall thisRef method argRefs) rv (by unfold evalValuePS; exact hEvMC)
                              rw [hAnfTx, hAstRetPar.2.2]
                              exact (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1).trans hRef.txCtxEq
                            shadowedNotLocal := fun x hx =>
                              State.contains_eq_false_of_sublist
                                ((evalValuePS_shadowedIters_sublist_s props uc cp aMethods anf1T anfRet (.methodCall thisRef method argRefs) rv (by unfold evalValuePS; exact hEvMC)).trans
                                  (List.filter_sublist.trans (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)))
                                (hRef.shadowedNotLocal x hx) }
      | exprStmt e =>
          subst hSt
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          obtain ⟨hWFE, hWFRest⟩ := hWF
          have hNilE := lowerSExpr_from_nil ctx e; dsimp only at hNilE
          let ctx0 : LowerCtx := { ctx with bindings := [] }
          have hSh := lowerSExpr_shape ctx0 e; dsimp only at hSh
          have hIHE := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
            ctx0 ast anf hRef hSafeLoc rfl e hWFE
          dsimp only at hIHE
          have hCtx1P : ctx1.params = ctx.params := hNilE.2.2.1.trans hSh.2.1
          have hCtx1L : ctx1.locals = ctx.locals := hNilE.2.2.2.1.trans hSh.2.2.1
          have hB1 : ctx1.bindings = ctx.bindings ++ (lowerSExpr ctx0 e).2.bindings := hNilE.2.2.2.2
          apply hStepLift _ hB1
          unfold evalSStmt
          cases hEvE : evalSExpr props uc cp sMethods ast e with
          | error err => rw [hEvE] at hIHE; exact hIHE
          | ok _ =>
              rw [hEvE] at hIHE
              obtain ⟨anf1, hEvB1, _, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
              refine ⟨anf1, hEvB1, ?_, by rw [hCtx1L]; exact hSafeLoc,
                fun _ => by rw [hCtx1P, hCtx1L]; exact hWFRest,
                fun _ h => by simp [endsWithReturnSStmts] at h,
                fun _ h => by simp [endsWithBindingSStmts] at h,
                fun _ hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
              rw [hCtx1P, hCtx1L]; exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
      | returnStmt e =>
          subst hSt
          cases hRest : rest with
          | cons _ _ => rw [hRest] at hWF; simp [checkSStmtsWF] at hWF
          | nil =>
              rw [hRest] at hWF
              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
              obtain ⟨_, hWFE⟩ := hWF
              have hNilE := lowerSExpr_from_nil ctx e; dsimp only at hNilE
              let ctx0 : LowerCtx := { ctx with bindings := [] }
              have hSh := lowerSExpr_shape ctx0 e; dsimp only at hSh
              have hIHE := evalSExpr_lowerSExpr_eq props uc cp sMethods aMethods allowCall hPropNePre hCallee
                ctx0 ast anf hRef hSafeLoc rfl e hWFE
              dsimp only at hIHE
              let rRef := (lowerSExpr ctx0 e).1
              let eCtx := (lowerSExpr ctx e).2
              by_cases hNeed : !needsRefMaterialize eCtx.bindings rRef
              · have hNeedF : needsRefMaterialize eCtx.bindings rRef = false := by simp_all
                have hCtx1Eq : ctx1 = eCtx := by
                  unfold ctx1 lowerSStmt; dsimp only; rw [hNilE.1]
                  change (if !needsRefMaterialize eCtx.bindings rRef then eCtx else _) = eCtx
                  simp [hNeedF]
                have hB1 : ctx1.bindings = ctx.bindings ++ (lowerSExpr ctx0 e).2.bindings := by
                  rw [hCtx1Eq]; exact hNilE.2.2.2.2
                have hCtx1P : ctx1.params = ctx.params := by
                  rw [hCtx1Eq]; exact hNilE.2.2.1.trans hSh.2.1
                have hCtx1L : ctx1.locals = ctx.locals := by
                  rw [hCtx1Eq]; exact hNilE.2.2.2.1.trans hSh.2.2.1
                unfold needsRefMaterialize at hNeedF
                cases hGL : eCtx.bindings.getLast? with
                | none => simp [hGL] at hNeedF
                | some lb =>
                    rw [hGL] at hNeedF; simp only [bne_eq_false_iff_eq] at hNeedF
                    have hCtx1GL : ctx1.bindings.getLast? = some lb := by
                      rw [hCtx1Eq]; exact hGL
                    refine ⟨(lowerSExpr ctx0 e).2.bindings, by simpa [lowerSStmts, ctx1] using hB1, ?_⟩
                    simp only [evalSStmts, evalSStmt]
                    cases hEvE : evalSExpr props uc cp sMethods ast e with
                    | error err => rw [hEvE] at hIHE; exact hIHE
                    | ok v =>
                        rw [hEvE] at hIHE
                        obtain ⟨anf1, hEvB1, hLkE, hP1, hPr1, hOut1, hSf1, _, _⟩ := hIHE
                        have hLkLb : anf1.lookupBinding lb.name = some v := by rw [hNeedF]; exact hLkE
                        refine ⟨anf1, hEvB1, ?_,
                          fun _ => ⟨v, lb, rfl, by simpa [lowerSStmts, ctx1] using hCtx1GL, hLkLb⟩,
                          fun _ => ⟨lb, v, by simpa [lowerSStmts, ctx1] using hCtx1GL, hLkLb⟩,
                          fun hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                        change SStateRefines props allowCall ctx1.params ctx1.locals ast anf1
                        rw [hCtx1P, hCtx1L]
                        exact sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                          (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                          (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
              · have hNeedT : needsRefMaterialize eCtx.bindings rRef = true := by simp_all
                have hCtx1Eq : ctx1 = (eCtx.emitFresh (.loadConst (.refAlias rRef))).2 := by
                  unfold ctx1 lowerSStmt; dsimp only; rw [hNilE.1]
                  change (if !needsRefMaterialize eCtx.bindings rRef then eCtx else (eCtx.emitFresh (.loadConst (.refAlias rRef))).2) = _
                  simp [hNeedT]
                have hB1 : ctx1.bindings = ctx.bindings ++ ((lowerSExpr ctx0 e).2.bindings ++
                    [⟨tempName eCtx.nextTemp, .loadConst (.refAlias rRef), none⟩]) := by
                  rw [hCtx1Eq]; simp [LowerCtx.emitFresh, eCtx, hNilE.2.2.2.2, ctx0, List.append_assoc]
                have hCtx1P : ctx1.params = ctx.params := by
                  rw [hCtx1Eq]; exact hNilE.2.2.1.trans hSh.2.1
                have hCtx1L : ctx1.locals = ctx.locals := by
                  rw [hCtx1Eq]; exact hNilE.2.2.2.1.trans hSh.2.2.1
                refine ⟨(lowerSExpr ctx0 e).2.bindings ++ [⟨tempName eCtx.nextTemp, .loadConst (.refAlias rRef), none⟩],
                  by simpa [lowerSStmts, ctx1] using hB1, ?_⟩
                simp only [evalSStmts, evalSStmt]
                cases hEvE : evalSExpr props uc cp sMethods ast e with
                | error err => rw [hEvE] at hIHE; simp [Bind.bind, Except.bind, evalBindingsPS_append, hIHE]
                | ok v =>
                    rw [hEvE] at hIHE
                    obtain ⟨anf1, hEvB1, hLkE, hP1, hPr1, hOut1, hSf1, _, hShE1⟩ := hIHE
                    have hLkRef : lookupRef anf1 rRef = .ok v := lookupRef_of_lookupBinding_s hLkE hShE1
                    have hR1 := sStateRefines_pres_sub hRef hSafeLoc hP1 hPr1 hOut1 hSf1
                      (evalBindingsPS_txCtx_eq_s props uc cp aMethods anf anf1 _ hEvB1)
                      (evalBindingsPS_shadowedIters_sublist_s props uc cp aMethods anf anf1 _ hEvB1)
                    refine ⟨anf1.addBinding (tempName eCtx.nextTemp) v, ?_, ?_,
                      fun _ => ⟨v, ⟨tempName eCtx.nextTemp, .loadConst (.refAlias rRef), none⟩, rfl,
                        by simpa [lowerSStmts, ctx1] using (by rw [hB1, ← List.append_assoc, List.getLast?_concat] : ctx1.bindings.getLast? = _),
                        lookupBinding_addBinding_self_s _ _ _⟩,
                      fun _ => ⟨⟨tempName eCtx.nextTemp, .loadConst (.refAlias rRef), none⟩, v,
                        by simpa [lowerSStmts, ctx1] using (by rw [hB1, ← List.append_assoc, List.getLast?_concat] : ctx1.bindings.getLast? = _),
                        lookupBinding_addBinding_self_s _ _ _⟩,
                      fun hV hH => False.elim (isValidIfOutputArm_single_contradiction hV hH ⟨fun _ _ => by simp, fun _ _ => by simp, fun _ _ => by simp⟩)⟩
                    · rw [evalBindingsPS_append, hEvB1]
                      simp [Bind.bind, Except.bind, Pure.pure, Except.pure, evalBindingsPS, evalValuePS, hLkRef]
                    · change SStateRefines props allowCall ctx1.params ctx1.locals ast _
                      rw [hCtx1P, hCtx1L]
                      exact sStateRefines_addTemp _ v hR1 hSafeLoc
termination_by ss => (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first
    | (apply Prod.Lex.left; omega)
    | (apply Prod.Lex.left; rw [hRest]; simp only [List.cons.sizeOf_spec]; omega)
    | (apply Prod.Lex.left; rw [hSt]; simp only [SStmt.ifStmt.sizeOf_spec, SStmt.ifOutput.sizeOf_spec, SStmt.forLoop.sizeOf_spec]; omega)
    | (apply Prod.Lex.right; omega))

theorem runSForLoop_lowerSLoop_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (sMethods : List SMethodAST) (aMethods : List ANFMethod) (allowCall : Bool)
    (hPropSafe : ∀ p ∈ props, isSafeUserName p.name = true)
    (hPropNePre : ∀ p ∈ props, p.name ≠ "txPreimage")
    (hCallee : allowCall = true → CalleeSound props uc cp sMethods aMethods)
    (body : List SStmt) :
    ∀ (k : Nat) (iv : String) (step : Int) (nextT : Nat) (params locals bodyReads : List String)
      (cur : Int) (ast : SASTState) (anf : State),
      iv ≠ "txPreimage" →
      locals.contains iv = false →
      SStateRefines props allowCall params locals ast anf →
      (∀ x ∈ locals, isSafeUserName x = true) →
      checkSStmtsWF (props.map (·.name)) sMethods false allowCall (iv :: params) locals body = true →
      let bCtx := lowerSStmts (props.map (·.name)) { nextTemp := nextT, params := iv :: params, locals, bindings := [] } body bodyReads
      match runSForLoop props uc cp sMethods iv body k ast cur step with
      | .error err => runLoopPS props uc cp aMethods iv bCtx.bindings k anf cur step = .error err
      | .ok ast' =>
          ∃ anf',
            runLoopPS props uc cp aMethods iv bCtx.bindings k anf cur step = .ok anf' ∧
            SStateRefines props allowCall params locals ast' anf'
  | 0, _, _, _, _, _, _, _, ast, anf, _, _, hRef, _, _ => by
      simp only [runSForLoop, runLoopPS]
      exact ⟨anf, rfl, hRef⟩
  | k + 1, iv, step, nextT, params, locals, bodyReads, cur, ast, anf, hIvNe, hIvNotLoc, hRef, hSafeLoc, hWFBody => by
      let bInit : LowerCtx := { nextTemp := nextT, params := iv :: params, locals, bindings := [] }
      let bCtx := lowerSStmts (props.map (·.name)) bInit body bodyReads
      let astW : SASTState := { ast with params := (iv, .vBigint cur) :: ast.params }
      let anfW : State := anf.enterLoopIter iv cur
      have hPreW : astW.lookupParam "txPreimage" = ast.lookupParam "txPreimage" := by
        unfold SASTState.lookupParam; simp [astW, beq_false_of_ne hIvNe]
      have hRefW : SStateRefines props allowCall (iv :: params) locals astW anfW :=
        { paramsEq := by simp [astW, anfW, State.enterLoopIter, hRef.paramsEq]
          propsEq := fun x hx => by rw [hPreW] at hx; exact hRef.propsEq x hx
          propsBound := hRef.propsBound
          outputsEq := hRef.outputsEq
          localsEq := hRef.localsEq
          noExtraLocal := hRef.noExtraLocal
          localsBound := hRef.localsBound
          txCtxEq := hRef.txCtxEq
          shadowedNotLocal := fun x hx => by
            have hne : x ≠ iv := fun h => not_mem_of_contains_false_s hIvNotLoc (h ▸ hx)
            rw [State.shadowedIters_contains_enterLoopIter_ne anf iv x cur hne]
            exact hRef.shadowedNotLocal x hx }
      have hBody := evalSStmts_lowerSStmts_eq props uc cp sMethods aMethods allowCall hPropSafe hPropNePre hCallee
        body false bInit bodyReads astW anfW hRefW hSafeLoc hWFBody
      dsimp only at hBody
      obtain ⟨newBs, hBsEq, hEvBody⟩ := hBody
      have hBctxBs : bCtx.bindings = newBs := by simpa [bInit, bCtx] using hBsEq
      unfold runSForLoop runLoopPS; dsimp only
      rw [hBctxBs]
      cases hEvB : evalSStmts props uc cp sMethods astW body with
      | error err =>
          rw [hEvB] at hEvBody
          simp [Bind.bind, Except.bind, anfW, hEvBody]
      | ok pB =>
          rcases pB with ⟨_, astNext⟩
          rw [hEvB] at hEvBody
          obtain ⟨anfNext, hEvBN, hRefN, _, _, _⟩ := hEvBody
          have hSubB : ∀ x ∈ locals, x ∈ bCtx.locals := (lowerSStmts_shape (props.map (·.name)) bInit bodyReads body).2.2
          have hRefN' : SStateRefines props allowCall (iv :: params) bCtx.locals astNext anfNext := by
            have hPb : bCtx.params = iv :: params := (lowerSStmts_shape (props.map (·.name)) bInit bodyReads body).2.1
            rw [← hPb]; exact hRefN
          have hRefRest := sStateRefines_restoreScope hSubB hRefW hRefN'
          let astStrip : SASTState := { astNext.restoreScope astW with params := (astNext.restoreScope astW).params.filter (·.fst != iv) }
          let anfStrip : State := anfNext.exitLoopIter iv
          have hPreStrip : astStrip.lookupParam "txPreimage" = (astNext.restoreScope astW).lookupParam "txPreimage" := by
            unfold SASTState.lookupParam
            dsimp only [astStrip]
            rw [find?_filter_key_s (fun x => x != iv) "txPreimage" _]
            have hNe : ("txPreimage" != iv) = true := by simp [bne, beq_false_of_ne (Ne.symm hIvNe)]
            simp [hNe]
          have hRefStrip : SStateRefines props allowCall params locals astStrip anfStrip :=
            { paramsEq := by simp [astStrip, anfStrip, State.exitLoopIter, hRefRest.paramsEq]
              propsEq := fun x hx => by rw [hPreStrip] at hx; exact hRefRest.propsEq x hx
              propsBound := hRefRest.propsBound
              outputsEq := hRefRest.outputsEq
              localsEq := hRefRest.localsEq
              noExtraLocal := hRefRest.noExtraLocal
              localsBound := hRefRest.localsBound
              txCtxEq := hRefRest.txCtxEq
              shadowedNotLocal := fun x hx => by
                have hne : x ≠ iv := fun h => not_mem_of_contains_false_s hIvNotLoc (h ▸ hx)
                rw [State.shadowedIters_contains_exitLoopIter_ne anfNext iv x hne]
                exact hRefRest.shadowedNotLocal x hx }
          have hRec := runSForLoop_lowerSLoop_eq props uc cp sMethods aMethods allowCall hPropSafe hPropNePre hCallee
            body k iv step nextT params locals bodyReads (cur + step) astStrip anfStrip hIvNe hIvNotLoc hRefStrip hSafeLoc hWFBody
          dsimp only at hRec
          simp only [Bind.bind, Except.bind, anfW, hEvBN]
          rw [← hBctxBs]
          simpa [bInit, bCtx, astW, astStrip, anfStrip] using hRec
termination_by k => (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))
end

/-! ## 6. Private-Helper Instantiation, C20 Lifting Composition & Full-Stack Theorems -/

private theorem calleeSound_lowerStatefulContract
    (c : SContractAST) (hWF : checkSContractASTWF c = true) (uc : Bool) (cp : ByteArray) :
    CalleeSound c.properties uc cp c.methods (lowerStatefulContract c).methods := by
  simp only [checkSContractASTWF, Bool.and_eq_true, List.all_eq_true] at hWF
  have hPropSafe : ∀ p ∈ c.properties, isSafeUserName p.name = true := fun p hp => by
    have := hWF.1.1 p hp; simp only [] at this; exact this.1.1
  have hPropNePre : ∀ p ∈ c.properties, p.name ≠ "txPreimage" := fun p hp => by
    have := hWF.1.1 p hp; simp only [bne_iff_ne] at this; exact this.2
  intro nm m hLkM hPriv hNoOut hNoCall
  have hMem : m ∈ c.methods := mem_of_lookupSMethod hLkM
  have hM := hWF.2 m hMem
  simp only [checkSMethodASTWF, Bool.and_eq_true] at hM
  have hMWF : checkSStmtsWF (c.properties.map (·.name)) c.methods true false
      (m.params.map (·.name)) [] m.body = true := by
    have h4 := hM.2
    simp only [hPriv, Bool.not_false, hNoOut, Bool.false_eq_true, ↓reduceIte,
      effectiveStatefulParams, expandStatefulBodyWith] at h4
    exact h4
  have hLkAM : lookupMethod (lowerStatefulContract c).methods nm = some (lowerStatefulMethodOf c m) := by
    unfold lowerStatefulContract lowerStatefulMethodOf
    exact lookupMethod_map_lower (c.properties.map (·.name)) c.methods nm c.methods m hLkM
  refine ⟨lowerStatefulMethodOf c m, hLkAM, by simp [lowerStatefulMethodOf, lowerStatefulMethodIn, effectiveStatefulParams, hPriv], ?_⟩
  intro sAst sAnf hParEq hPrEq hPrB hOutEq hLocNil hTxEq
  let initCtx : LowerCtx := { nextTemp := 0, params := m.params.map (·.name), locals := [], bindings := [] }
  have hBodyEq : (lowerStatefulMethodOf c m).body = (lowerSStmts (c.properties.map (·.name)) initCtx m.body).bindings := by
    simp [lowerStatefulMethodOf, lowerStatefulMethodIn, effectiveStatefulParams, expandStatefulBodyWith, hPriv, initCtx]
  have hNoCallAnf : noMethodCallBindings (lowerStatefulMethodOf c m).body = true := by
    rw [hBodyEq]; exact lowerSStmts_noMethodCall (c.properties.map (·.name)) initCtx [] rfl m.body hNoCall
  have hAnfEq : evalBindingsPSNoCall c.properties uc cp sAnf (lowerStatefulMethodOf c m).body =
      evalBindingsPS c.properties uc cp (lowerStatefulContract c).methods sAnf (lowerStatefulMethodOf c m).body :=
    evalBindingsPSNoCall_eq_evalBindingsPS c.properties uc cp (lowerStatefulContract c).methods sAnf _ hNoCallAnf
  have hRef0 : SStateRefines c.properties false initCtx.params initCtx.locals sAst sAnf :=
    { paramsEq := hParEq
      propsEq := fun k _ => hPrEq k
      propsBound := hPrB
      outputsEq := hOutEq
      localsEq := fun _ h => nomatch h
      noExtraLocal := fun x _ => by simp [SASTState.lookupLocal, hLocNil]
      localsBound := fun _ h => nomatch h
      txCtxEq := hTxEq
      shadowedNotLocal := fun _ h => nomatch h }
  have hSim := evalSStmts_lowerSStmts_eq c.properties uc cp c.methods (lowerStatefulContract c).methods false
    hPropSafe hPropNePre (fun h => by cases h) m.body true initCtx [] sAst sAnf hRef0 (fun _ h => nomatch h) hMWF
  dsimp only at hSim
  obtain ⟨newBs, hBsEq, hEvSim⟩ := hSim
  have hBodyBs : (lowerStatefulMethodOf c m).body = newBs := by
    rw [hBodyEq, hBsEq]; rfl
  have hSOut : hasStateOutputSStmts m.body = false := by
    simp only [hasAnyOutputSStmts, Bool.or_eq_false_iff] at hNoOut; exact hNoOut.1
  have hDOut : hasDataOutputSStmts m.body = false := by
    simp only [hasAnyOutputSStmts, Bool.or_eq_false_iff] at hNoOut; exact hNoOut.2
  have hNC := evalSStmtsNoCall_state_eq c.properties uc cp c.methods sAst m.body hNoCall hSOut hDOut
  rw [hAnfEq, hBodyBs]
  constructor
  · intro hEndRet
    cases hAstN : evalSStmtsNoCall c.properties uc cp sAst m.body with
    | error err =>
        cases hAstF : evalSStmts c.properties uc cp c.methods sAst m.body with
        | error errF =>
            rw [hAstN, hAstF] at hNC; subst hNC
            rw [hAstF] at hEvSim; exact hEvSim
        | ok _ => rw [hAstN, hAstF] at hNC; exact False.elim hNC
    | ok pN =>
        rcases pN with ⟨vN?, astN⟩
        cases hAstF : evalSStmts c.properties uc cp c.methods sAst m.body with
        | error _ => rw [hAstN, hAstF] at hNC; exact False.elim hNC
        | ok pF =>
            rcases pF with ⟨vF?, astF⟩
            rw [hAstN, hAstF] at hNC
            rcases hNC with ⟨rfl, hRetEq, _⟩
            rw [hAstF] at hEvSim
            obtain ⟨anfOut, hAnfOut, hRefOut, hRetOut, _, _⟩ := hEvSim
            obtain ⟨v, lb, hVF, hGL, hLkLb⟩ := hRetOut hEndRet
            have hVN : vN? = some v := (hRetEq hEndRet).1.trans hVF
            refine ⟨v, anfOut, lb, hVN, hAnfOut, by simpa [initCtx, hBsEq] using hGL, hLkLb,
              fun k => hRefOut.propsEq k (Or.inl rfl), hRefOut.propsBound, hRefOut.outputsEq⟩
  · intro hEndBind
    cases hAstN : evalSStmtsNoCall c.properties uc cp sAst m.body with
    | error err =>
        cases hAstF : evalSStmts c.properties uc cp c.methods sAst m.body with
        | error errF =>
            rw [hAstN, hAstF] at hNC; subst hNC
            rw [hAstF] at hEvSim; exact hEvSim
        | ok _ => rw [hAstN, hAstF] at hNC; exact False.elim hNC
    | ok pN =>
        rcases pN with ⟨vN?, astN⟩
        cases hAstF : evalSStmts c.properties uc cp c.methods sAst m.body with
        | error _ => rw [hAstN, hAstF] at hNC; exact False.elim hNC
        | ok pF =>
            rcases pF with ⟨vF?, astF⟩
            rw [hAstN, hAstF] at hNC
            rcases hNC with ⟨rfl, _, hBindSome⟩
            rw [hAstF] at hEvSim
            obtain ⟨anfOut, hAnfOut, hRefOut, _, hBindOut, _⟩ := hEvSim
            obtain ⟨lb, rv, hGL, hLkLb⟩ := hBindOut hEndBind
            obtain ⟨v, hVN⟩ := Option.isSome_iff_exists.mp (hBindSome hEndBind)
            refine ⟨v, anfOut, lb, rv, hVN, hAnfOut, by simpa [initCtx, hBsEq] using hGL, hLkLb,
              fun k => hRefOut.propsEq k (Or.inl rfl), hRefOut.propsBound, hRefOut.outputsEq⟩

private theorem propsBound_of_propsInv {props : List ANFProperty} {s : State}
    (h : PropsInv props (props.map (·.name)) s) :
    ∀ p ∈ props, (s.lookupProp p.name).isSome = true := by
  intro p hp
  rw [h p hp (Or.inr (List.mem_map.mpr ⟨p, hp, rfl⟩))]; rfl

/-- Top-level stateful AST → ANF semantic agreement: for any well-formed
`SContractAST`, any public method `m ∈ c.methods`, and any `initialAnf` with all
contract properties bound, direct stateful AST evaluation (`evalStatefulMethodAST`)
accepts iff `ANF.Eval.evalBindingsPS` of `(lowerStatefulMethodOf c m).body` accepts! -/
theorem evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq
    (c : SContractAST) (hWF : checkSContractASTWF c = true)
    (m : SMethodAST) (hMem : m ∈ c.methods) (hPub : m.isPublic = true)
    (uc : Bool) (cp : ByteArray) (initialAnf : State)
    (hPropsB : ∀ p ∈ c.properties, (initialAnf.lookupProp p.name).isSome = true) :
    (evalStatefulMethodAST c uc cp m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx).toOption.isSome =
      (evalBindingsPS c.properties uc cp (lowerStatefulContract c).methods
        initialAnf (lowerStatefulMethodOf c m).body).toOption.isSome := by
  have hCallee := calleeSound_lowerStatefulContract c hWF uc cp
  simp only [checkSContractASTWF, Bool.and_eq_true, List.all_eq_true] at hWF
  have hPropSafe : ∀ p ∈ c.properties, isSafeUserName p.name = true := fun p hp => by
    have := hWF.1.1 p hp; simp only [] at this; exact this.1.1
  have hPropNoLu : ∀ p ∈ c.properties.map (·.name), isLuName p = false := fun p hp => by
    rw [List.mem_map] at hp; rcases hp with ⟨q, hq, rfl⟩
    have := hWF.1.1 q hq; simp only [Bool.not_eq_true'] at this; exact this.1.2
  have hPropNePre : ∀ p ∈ c.properties, p.name ≠ "txPreimage" := fun p hp => by
    have := hWF.1.1 p hp; simp only [bne_iff_ne] at this; exact this.2
  have hPropNePreMap : ∀ p ∈ c.properties.map (·.name), p ≠ "txPreimage" := fun p hp => by
    rw [List.mem_map] at hp; rcases hp with ⟨q, hq, rfl⟩; exact hPropNePre q hq
  have hM := hWF.2 m hMem
  simp only [checkSMethodASTWF, Bool.and_eq_true, hPub, Bool.not_true, Bool.false_and,
    Bool.false_eq_true, ↓reduceIte] at hM
  obtain ⟨⟨⟨hParAll, _⟩, hNoLuBody⟩, hBodyWF⟩ := hM
  have hParNoLu : ∀ p ∈ (effectiveStatefulParams m).map (·.name), isLuName p = false := fun p hp => by
    rw [List.all_eq_true] at hParAll
    have := hParAll p hp; simp only [Bool.and_eq_true, Bool.not_eq_true'] at this; exact this.2
  let propNames := c.properties.map (·.name)
  let effParams := effectiveStatefulParams m
  let body := expandStatefulBodyWith c.methods m
  let lifted := liftUpdateChainsGo propNames 0 body
  have hLiftedWF : checkSStmtsWF propNames c.methods false true (effParams.map (·.name)) [] lifted = true :=
    checkSStmtsWF_liftUpdateChainsGo propNames c.methods (effParams.map (·.name)) body
      hParNoLu hPropNoLu hPropNePreMap hNoLuBody hBodyWF
  let initCtx : LowerCtx := { nextTemp := 0, params := effParams.map (·.name), locals := [], bindings := [] }
  let ast0 : SASTState := { params := initialAnf.params, props := initialAnf.props, locals := [], outputs := initialAnf.outputs, txCtx := initialAnf.txCtx }
  have hAst0PropsB : ∀ p ∈ c.properties, (ast0.lookupProp p.name).isSome = true := hPropsB
  have hLiftEq := evalSStmts_liftUpdateChainsGo_eq c.properties uc cp c.methods
    (effParams.map (·.name)) hParNoLu body 0 [] ast0 ast0
    (SASTEqNonLu.refl ast0) hAst0PropsB (fun _ h => nomatch h) hNoLuBody hBodyWF
  have hRef0 : SStateRefines c.properties true initCtx.params initCtx.locals ast0 initialAnf :=
    { paramsEq := rfl
      propsEq := fun _ _ => rfl
      propsBound := hAst0PropsB
      outputsEq := rfl
      localsEq := fun _ h => nomatch h
      noExtraLocal := fun _ _ => rfl
      localsBound := fun _ h => nomatch h
      txCtxEq := rfl
      shadowedNotLocal := fun _ h => nomatch h }
  have hSim := evalSStmts_lowerSStmts_eq c.properties uc cp c.methods (lowerStatefulContract c).methods true
    hPropSafe hPropNePre (fun _ => hCallee) lifted false initCtx [] ast0 initialAnf hRef0 (fun _ h => nomatch h) hLiftedWF
  dsimp only at hSim
  obtain ⟨newBs, hBsEq, hEvSim⟩ := hSim
  have hMethodBody : (lowerStatefulMethodOf c m).body = newBs := by
    simp only [lowerStatefulMethodOf, lowerStatefulMethodIn, hPub, ↓reduceIte]
    change (lowerSStmts propNames initCtx lifted).bindings = newBs
    rw [hBsEq]; rfl
  unfold evalStatefulMethodAST
  rw [hMethodBody]
  change (evalSStmts c.properties uc cp c.methods ast0 body).toOption.isSome = _
  cases hAst : evalSStmts c.properties uc cp c.methods ast0 body with
  | error err =>
      rw [hAst] at hLiftEq
      change evalSStmts c.properties uc cp c.methods ast0 lifted = .error err at hLiftEq
      rw [hLiftEq] at hEvSim
      simp [hEvSim, Except.toOption]
  | ok res =>
      rcases res with ⟨_, ast'⟩
      rw [hAst] at hLiftEq
      obtain ⟨vL, astL, hEvL, _⟩ := hLiftEq
      change evalSStmts c.properties uc cp c.methods ast0 lifted = .ok (vL, astL) at hEvL
      rw [hEvL] at hEvSim
      obtain ⟨anf', hAnf, _⟩ := hEvSim
      simp [hAnf, Except.toOption]

private theorem lowerStatefulContract_public_filter (c : SContractAST) :
    (lowerStatefulContract c).methods.filter (·.isPublic) =
      (c.methods.filter (·.isPublic)).map (lowerStatefulMethodOf c) := by
  unfold lowerStatefulContract lowerStatefulMethodOf
  suffices ∀ (ms : List SMethodAST),
      (ms.map (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods)).filter (·.isPublic) =
        (ms.filter (·.isPublic)).map (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods) from
    this c.methods
  intro ms
  induction ms with
  | nil => rfl
  | cons m rest ih =>
      simp only [List.map_cons, List.filter_cons]
      have hPub : (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods m).isPublic = m.isPublic := rfl
      rw [hPub]
      cases m.isPublic <;> simp [ih]

private theorem lowerStatefulContract_public_single (c : SContractAST) (m : SMethodAST)
    (hPub : c.methods.filter (·.isPublic) = [m]) :
    (lowerStatefulContract c).methods.filter (·.isPublic) = [lowerStatefulMethodOf c m] ∧
    m ∈ c.methods ∧ m.isPublic = true := by
  have hMemF : m ∈ c.methods.filter (·.isPublic) := by rw [hPub]; simp
  have ⟨hMem, hIsPub⟩ := List.mem_filter.mp hMemF
  exact ⟨by rw [lowerStatefulContract_public_filter, hPub]; rfl, hMem, hIsPub⟩

private theorem acceptAgrees_of_isSome_eq_sfe {α β : Type}
    {r1 : EvalResult α} {r2 : EvalResult β} {stk : EvalResult StackState}
    (hEq : r1.toOption.isSome = r2.toOption.isSome)
    (hBase : acceptAgrees r2 stk) :
    acceptAgrees r1 stk := by
  unfold acceptAgrees at hBase ⊢
  rw [hEq]; exact hBase

/-- **Wave 14/32 Headline Theorem 1 (Fold-OFF, Single-Method Stateful Low-S):**
Full-stack `Stateful AST → ANF → Stack → Peephole → Emit → Parse → Execute` soundness.
Parameterized ONLY on `PushTxOracleConsistent`. Zero `sorry`, zero `native_decide`, zero codegen axioms. -/
theorem ast_to_script_stateful_acceptAgrees_lowS
    (c : SContractAST) (m : SMethodAST) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : State) (initialStack : StackState)
    (hWF : checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : compSimStatefulLowSVerifiedB (lowerStatefulContract c) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf c m).body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams m) = some Γ0)
    (hComp : Pipeline.compileSafe (lowerStatefulContract c) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract c) (lowerStatefulMethodOf c m)
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
        codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨hPubL, hMem, hIsPub⟩ := lowerStatefulContract_public_single c m hPub
  have hBase := compileSafe_compSim_stateful_acceptAgrees_lowS
    (lowerStatefulContract c) (lowerStatefulMethodOf c m) Γ0 codePart bytes sp initialAnf initialStack
    hVer hPubL hSplit hΓ0 hComp hOracle hEntry
  exact acceptAgrees_of_isSome_eq_sfe
    (evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF m hMem hIsPub
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
      codePart initialAnf (propsBound_of_propsInv hEntry.propsInv))
    hBase

/-- **Wave 14/32 Headline Theorem 2 (Fold-ON, Single-Method Stateful Low-S):**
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
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (foldConstantsAndPrune (lowerStatefulContract c)) mFold
      (methodUsesCodePart (foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties mFold)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties mFold)
        codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨hPubL, hMem, hIsPub⟩ := lowerStatefulContract_public_single c m hPub
  have hBase := compileSafe_foldOn_compSim_stateful_acceptAgrees_lowS
    (lowerStatefulContract c) (lowerStatefulMethodOf c m) mFold Γ0 codePart bytes sp initialAnf initialStack
    hPrune hVer hPubL hPubF hSplit hΓ0 hComp hOracle hEntry
  exact acceptAgrees_of_isSome_eq_sfe
    (evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF m hMem hIsPub
      (methodUsesCodePart (foldConstantsAndPrune (lowerStatefulContract c)).methods c.properties mFold)
      codePart initialAnf (propsBound_of_propsInv hEntry.propsInv))
    hBase

/-- **Wave 14/32 Headline Theorem 3 (Fold-OFF, Multi-Method Stateful Dispatch Low-S):**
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
    (hSplit : splitStatefulBody (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)).body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)) = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract c)
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel))
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties
        (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (evalStatefulMethodAST c
        (methodUsesCodePart (lowerStatefulContract c).methods c.properties
          (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)))
        codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
        initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelL : sel < ((lowerStatefulContract c).methods.filter (·.isPublic)).length := by
    rw [lowerStatefulContract_public_filter, List.length_map]; exact hSel
  have hGetL : ((lowerStatefulContract c).methods.filter (·.isPublic))[sel]'hSelL =
      lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel) := by
    simp only [lowerStatefulContract_public_filter, List.getElem_map]
  have ⟨hMem, hIsPub⟩ := List.mem_filter.mp (List.getElem_mem hSel)
  have hBase := compileSafe_compSim_statefulDispatch_acceptAgrees_lowS
    (lowerStatefulContract c) bytes sel hSelL Γ0 codePart sp initialAnf initialStack
    hVer hComp (by rw [hGetL]; exact hSplit) (by rw [hGetL]; exact hΓ0) hOracle
    (by rw [hGetL]; exact hEntry)
  rw [hGetL] at hBase
  exact acceptAgrees_of_isSome_eq_sfe
    (evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF _ hMem hIsPub
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties
        (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)))
      codePart initialAnf (propsBound_of_propsInv hEntry.propsInv))
    hBase

/-- **Wave 14/32 Headline Theorem 4 (Fold-ON, Multi-Method Stateful Dispatch Low-S):**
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
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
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
        initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelL : sel < ((lowerStatefulContract c).methods.filter (·.isPublic)).length := by
    rw [lowerStatefulContract_public_filter, List.length_map]; exact hSel
  have hGetL : ((lowerStatefulContract c).methods.filter (·.isPublic))[sel]'hSelL =
      lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel) := by
    simp only [lowerStatefulContract_public_filter, List.getElem_map]
  have ⟨hMem, hIsPub⟩ := List.mem_filter.mp (List.getElem_mem hSel)
  have hBase := compileSafe_foldOn_compSim_statefulDispatch_acceptAgrees_lowS
    (lowerStatefulContract c) bytes sel hSelL Γ0 codePart sp initialAnf initialStack
    hPrune hVer hComp hSplit (by rw [hGetL]; exact hΓ0) hOracle hEntry
  rw [hGetL] at hBase
  exact acceptAgrees_of_isSome_eq_sfe
    (evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF _ hMem hIsPub _ codePart initialAnf
      (propsBound_of_propsInv hEntry.propsInv))
    hBase

/-! ## Machine-Checked Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms ast_to_script_stateful_acceptAgrees_lowS
#audit_axioms ast_to_script_foldOn_stateful_acceptAgrees_lowS
#audit_axioms ast_to_script_statefulDispatch_acceptAgrees_lowS
#audit_axioms ast_to_script_foldOn_statefulDispatch_acceptAgrees_lowS

/-! ## 7. Anti-Vacuity Kernel `#guard` Suite (Waves 14 & 32 Stateful Rúnar AST Contracts) -/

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

/-- 5. Wave 32 anti-vacuity: C20 `liftBranchUpdateProps` 2-slot state-array setter
(`if (idx === 0) { this.s0 = v } else if (idx === 1) { this.s1 = v } else { assert(false) }`). -/
def astStatefulC20ArraySet : SContractAST :=
  { contractName := "AST_StatefulC20ArraySet"
    properties :=
      [ { name := "s0", type := .bigint, readonly := false, initialValue := some (.int 0) }
      , { name := "s1", type := .bigint, readonly := false, initialValue := some (.int 0) } ]
    methods :=
      [ { name := "setAt"
          params := [{ name := "idx", type := .bigint }, { name := "val", type := .bigint }]
          body :=
            [ .ifStmt (.binOp "===" (.var "idx") (.intLit 0) (some "bigint"))
                [.updateProp "s0" (.var "val")]
                [ .ifStmt (.binOp "===" (.var "idx") (.intLit 1) (some "bigint"))
                    [.updateProp "s1" (.var "val")]
                    [.assert (.boolLit false)] ] ]
          isPublic := true
          continuation := .autoSingleForkId } ] }

/-- 6. Wave 32 anti-vacuity: stateful contract with a pure private value helper
calling `currentBlockHeight` (`useProp = true`) and a mutating private void helper. -/
def astStatefulPrivateHelperHeight : SContractAST :=
  { contractName := "AST_StatefulPrivateHelperHeight"
    properties :=
      [ { name := "count", type := .bigint, readonly := false, initialValue := some (.int 0) } ]
    methods :=
      [ { name := "height"
          params := []
          body := [.returnStmt (.currentBlockHeight true)]
          isPublic := false
          continuation := .manual }
      , { name := "bump"
          params := [{ name := "delta", type := .bigint }]
          body := [.updateProp "count" (.binOp "+" (.prop "count") (.var "delta") (some "bigint"))]
          isPublic := false
          continuation := .manual }
      , { name := "advance"
          params := [{ name := "minHeight", type := .bigint }]
          body :=
            [ .assert (.binOp ">=" (.methodCall "height" []) (.var "minHeight") (some "bigint"))
            , .callMethod "bump" [.intLit 1] ]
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

#guard checkSContractASTWF astStatefulC20ArraySet == true
#guard checkFoldPruneSafeB (lowerStatefulContract astStatefulC20ArraySet) == true
#guard (Pipeline.compileSafe (lowerStatefulContract astStatefulC20ArraySet)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerStatefulContract astStatefulC20ArraySet))).isOk == true

#guard checkSContractASTWF astStatefulPrivateHelperHeight == true
#guard checkFoldPruneSafeB (lowerStatefulContract astStatefulPrivateHelperHeight) == true
#guard (Pipeline.compileSafe (lowerStatefulContract astStatefulPrivateHelperHeight)).isOk == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune (lowerStatefulContract astStatefulPrivateHelperHeight))).isOk == true

end RunarVerification.Frontend
