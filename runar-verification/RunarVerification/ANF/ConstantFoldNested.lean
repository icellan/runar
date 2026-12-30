import RunarVerification.ANF.ConstantFoldProof
import RunarVerification.ANF.ConstantFoldPruneInst
import RunarVerification.ANF.Eval.NestedCall

/-!
# Constant Folding & Orphan Pruning Soundness for Arbitrary-Depth Nested Calls (`ConstantFoldNested`)

Wave 8 extension lifting both halves of Pass 4.25 (`foldConstants` and
`eliminateDeadBindingsAmong`) from depth-1 (`evalBindingsP` / `evalBindingsPS`)
to the arbitrary-depth fuel-indexed evaluators (`evalBindingsPFuel` /
`evalBindingsPSFuel`) introduced in `ANF.Eval.NestedCall`.

Key theorems (zero axioms, zero `sorry`, zero `native_decide`):
1. `evalBindingsPFuel_foldConstants_eq`
2. `evalBindingsPSFuel_foldConstants_eq`
3. `evalBindingsPFuel_prune_isSome`
4. `evalBindingsPSFuel_prune_isSome`
5. `evalBindingsPFuel_foldConstantsAndPrune_isSome_eq`
6. `evalBindingsPSFuel_foldConstantsAndPrune_isSome_eq`
-/

namespace RunarVerification.ANF
namespace ConstantFold

open RunarVerification.ANF
open RunarVerification.ANF.Eval

/-! ## Part 1: Stateless Fuel-Indexed Evaluator (`evalBindingsPFuel`) -/

theorem evalValuePFuel_eq_core (fuel : Nat) (ms : List ANFMethod) (s : State) (v : ANFValue)
    (hNN : isNonNest v = true) (hNM : ∀ o m a, v ≠ .methodCall o m a) :
    evalValuePFuel fuel ms s v = evalValue s v := by
  cases v <;> first
    | (simp [isNonNest] at hNN; done)
    | exact absurd rfl (hNM _ _ _)
    | (unfold evalValuePFuel; rfl)

theorem evalValuePFuel_bindings_shadow_eq_nonNest (fuel : Nat) (ms : List ANFMethod) (v : ANFValue)
    (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (hEv : evalValuePFuel fuel ms s v = .ok (val, s')) :
    s'.bindings = s.bindings ∧ s'.shadowedIters = s.shadowedIters := by
  cases v with
  | ifVal c t e r => exact absurd rfl (hNoIf c t e r)
  | loop n b iv st sp => exact absurd rfl (hNoLoop n b iv st sp)
  | methodCall obj method args =>
      cases fuel with
      | zero => simp [evalValuePFuel] at hEv
      | succ fuel' =>
          unfold evalValuePFuel at hEv
          cases hM : lookupMethod ms method with
          | none => simp [hM] at hEv
          | some m =>
              simp only [hM] at hEv
              cases hA : bindCallArgs s args (m.params.map (·.name)) with
              | error _ => simp [hA, Bind.bind, Except.bind] at hEv
              | ok bp =>
                  simp only [hA, Bind.bind, Except.bind] at hEv
                  cases hB : evalBindingsPFuel fuel' ms { params := bp, props := s.props, txCtx := s.txCtx } m.body with
                  | error _ => simp [hB] at hEv
                  | ok cOut =>
                      simp only [hB] at hEv
                      cases hL : m.body.getLast? with
                      | none => simp [hL] at hEv
                      | some lb =>
                          simp only [hL] at hEv
                          cases hR : cOut.lookupBinding lb.name with
                          | none => simp [hR] at hEv
                          | some rv =>
                              simp only [hR, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv
                              rw [← hEv.2]; exact ⟨rfl, rfl⟩
  | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _
  | call _ _ | assert _ | updateProp _ _ | getStateScript | checkPreimage _ _ _
  | deserializeState _ | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _
  | arrayLiteral _ | rawScript _ _ _ =>
      unfold evalValuePFuel at hEv
      exact evalValue_bindings_shadow_eq_nonNest _ s s' val hNoIf hNoLoop hEv

theorem evalValuePFuel_bindings_eq_nonNest (fuel : Nat) (ms : List ANFMethod) (v : ANFValue)
    (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (hEv : evalValuePFuel fuel ms s v = .ok (val, s')) :
    s'.bindings = s.bindings :=
  (evalValuePFuel_bindings_shadow_eq_nonNest fuel ms v s s' val hNoIf hNoLoop hEv).1

/-! ### Part 1a: `evalBindingsPFuel` Constant Folding Preservation -/

mutual

theorem evalValuePFuel_preserves_not_boundNames (fuel : Nat) (ms : List ANFMethod) :
    ∀ (v : ANFValue) (s s' : State) (val : Value),
      evalValuePFuel fuel ms s v = .ok (val, s') →
      ∀ x, x ∉ boundNamesVal v →
        s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | .ifVal cond thn els _, s, s', val, hEv, x, hx => by
      unfold evalValuePFuel at hEv
      cases hC : lookupRef s cond with
      | error _ => simp [hC, Bind.bind, Except.bind] at hEv
      | ok cv =>
          cases cv with
          | vBigint _ | vBytes _ | vOpaque _ | vThis => simp [hC, Bind.bind, Except.bind] at hEv
          | vBool b =>
              simp only [boundNamesVal, List.mem_append, not_or] at hx
              cases b with
              | true =>
                  simp only [hC, Bind.bind, Except.bind] at hEv
                  cases hT : evalBindingsPFuel fuel ms s thn with
                  | error _ => simp [hT] at hEv
                  | ok s1 =>
                      simp only [hT] at hEv
                      have hEq : s1 = s' := by
                        cases hGL : thn.getLast? with
                        | none => simp only [hGL, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2
                        | some lb =>
                            cases hLk : s1.lookupBinding lb.name <;>
                              (simp only [hGL, hLk, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2)
                      subst hEq
                      exact evalBindingsPFuel_preserves_not_boundNames fuel ms thn s s1 hT x hx.1
              | false =>
                  simp only [hC, Bind.bind, Except.bind] at hEv
                  cases hE : evalBindingsPFuel fuel ms s els with
                  | error _ => simp [hE] at hEv
                  | ok s1 =>
                      simp only [hE] at hEv
                      have hEq : s1 = s' := by
                        cases hGL : els.getLast? with
                        | none => simp only [hGL, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2
                        | some lb =>
                            cases hLk : s1.lookupBinding lb.name <;>
                              (simp only [hGL, hLk, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2)
                      subst hEq
                      exact evalBindingsPFuel_preserves_not_boundNames fuel ms els s s1 hE x hx.2
  | .loop count body iv start step, s, s', val, hEv, x, hx => by
      simp only [boundNamesVal] at hx
      unfold evalValuePFuel at hEv
      cases hL : runLoopPFuel fuel ms count body iv s start step with
      | error _ => simp [hL, Bind.bind, Except.bind] at hEv
      | ok s1 =>
          simp only [hL, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv
          rcases hEv with ⟨_, rfl⟩
          exact runLoopPFuel_preserves_not_boundNames fuel ms count body iv s s1 start step hL x hx
  | .methodCall obj method args, s, s', val, hEv, x, _ => by
      have ⟨hB, hS⟩ := evalValuePFuel_bindings_shadow_eq_nonNest fuel ms (.methodCall obj method args) s s' val
        (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h) hEv
      exact ⟨by unfold State.lookupBinding; rw [hB], by rw [hS]; exact .refl _⟩
  | .loadParam _, s, s', val, hEv, x, _
  | .loadProp _, s, s', val, hEv, x, _
  | .loadConst _, s, s', val, hEv, x, _
  | .binOp _ _ _ _, s, s', val, hEv, x, _
  | .unaryOp _ _ _, s, s', val, hEv, x, _
  | .call _ _, s, s', val, hEv, x, _
  | .assert _, s, s', val, hEv, x, _
  | .updateProp _ _, s, s', val, hEv, x, _
  | .getStateScript, s, s', val, hEv, x, _
  | .checkPreimage _ _ _, s, s', val, hEv, x, _
  | .deserializeState _, s, s', val, hEv, x, _
  | .addOutput _ _ _, s, s', val, hEv, x, _
  | .addRawOutput _ _, s, s', val, hEv, x, _
  | .addDataOutput _ _, s, s', val, hEv, x, _
  | .arrayLiteral _, s, s', val, hEv, x, _
  | .rawScript _ _ _, s, s', val, hEv, x, _ => by
      have ⟨hB, hS⟩ := evalValuePFuel_bindings_shadow_eq_nonNest fuel ms _ s s' val
        (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h) hEv
      exact ⟨by unfold State.lookupBinding; rw [hB], by rw [hS]; exact .refl _⟩
termination_by v _ _ _ _ _ _ => (sizeOf v, 0)
decreasing_by all_goals (simp_wf; try omega)

theorem evalBindingsPFuel_preserves_not_boundNames (fuel : Nat) (ms : List ANFMethod) :
    ∀ (bs : List ANFBinding) (s s' : State),
      evalBindingsPFuel fuel ms s bs = .ok s' →
      ∀ x, x ∉ boundNames bs →
        s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | [], s, s', hEv, _, _ => by
      rw [evalBindingsPFuel.eq_1, Except.ok.injEq] at hEv; subst hEv; exact ⟨rfl, .refl _⟩
  | .mk nm bv _ :: rest, s, s', hEv, x, hx => by
      have hne : x ≠ nm := by intro heq; exact hx (by simp [boundNames, heq])
      have hnv : x ∉ boundNamesVal bv := by intro hm; exact hx (by simp [boundNames, hm])
      have hnr : x ∉ boundNames rest := by intro hm; exact hx (by simp [boundNames, hm])
      rw [evalBindingsPFuel.eq_2] at hEv
      cases hV : evalValuePFuel fuel ms s bv with
      | error _ => rw [hV] at hEv; cases hEv
      | ok p =>
          rcases p with ⟨val, s1⟩
          rw [hV] at hEv; simp only [Bind.bind, Except.bind] at hEv
          have h1 := evalValuePFuel_preserves_not_boundNames fuel ms bv s s1 val hV x hnv
          have h2 := evalBindingsPFuel_preserves_not_boundNames fuel ms rest (s1.addBinding nm val) s' hEv x hnr
          have hNe : (nm == x) = false := beq_false_of_ne (Ne.symm hne)
          have hAdd : (s1.addBinding nm val).lookupBinding x = s1.lookupBinding x := by
            simp [State.addBinding, State.lookupBinding, hNe]
          exact ⟨h2.1.trans (hAdd.trans h1.1), h2.2.trans (List.filter_sublist.trans h1.2)⟩
termination_by bs _ _ _ _ _ => (sizeOf bs, 0)
decreasing_by all_goals (simp_wf; try omega)

theorem runLoopPFuel_preserves_not_boundNames (fuel : Nat) (ms : List ANFMethod) :
    ∀ (rem : Nat) (body : List ANFBinding) (iv : String) (s s' : State) (cur step : Int),
      runLoopPFuel fuel ms rem body iv s cur step = .ok s' →
      ∀ x, x ∉ boundNames body →
        s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | 0, _, _, s, s', _, _, hEv, _, _ => by
      unfold runLoopPFuel at hEv; injection hEv with h; subst h; exact ⟨rfl, .refl _⟩
  | rem + 1, body, iv, s, s', cur, step, hEv, x, hx => by
      unfold runLoopPFuel at hEv
      cases hB : evalBindingsPFuel fuel ms (s.enterLoopIter iv cur) body with
      | error _ => simp [hB, Bind.bind, Except.bind] at hEv
      | ok s1 =>
          simp only [hB, Bind.bind, Except.bind] at hEv
          have h1 := evalBindingsPFuel_preserves_not_boundNames fuel ms body
            (s.enterLoopIter iv cur) s1 hB x hx
          have h2 := runLoopPFuel_preserves_not_boundNames fuel ms rem body iv
            (s1.exitLoopIter iv) s' (cur + step) step hEv x hx
          exact ⟨h2.1.trans h1.1, h2.2.trans (State.sublist_erase_of_sublist_cons h1.2)⟩
termination_by rem body _ _ _ _ _ _ _ => (sizeOf body, rem + 1)
decreasing_by all_goals (simp_wf; try omega)

end

private theorem constEnvAgrees_after_foldStepPFuel {fuel : Nat} {ms : List ANFMethod}
    {env : ConstEnv} {nm : String} {v' : ANFValue} {s s1 : State} {val : Value}
    (h1 : ConstEnvAgrees env s1)
    (hEv : evalValuePFuel fuel ms s v' = .ok (val, s1)) :
    ConstEnvAgrees (updateConstEnv env nm v') (s1.addBinding nm val) := by
  unfold updateConstEnv
  cases v' with
  | loadConst cv =>
      cases cv with
      | int n =>
          have hEq : val = .vBigint n := by
            unfold evalValuePFuel evalValue at hEv; simp at hEv; exact hEv.1.symm
          subst hEq
          exact h1.addBinding_set nm (.int n) (.vBigint n) rfl
      | bool b =>
          have hEq : val = .vBool b := by
            unfold evalValuePFuel evalValue at hEv; simp at hEv; exact hEv.1.symm
          subst hEq
          exact h1.addBinding_set nm (.bool b) (.vBool b) rfl
      | bytes bs =>
          have hEq : val = .vBytes bs := by
            unfold evalValuePFuel evalValue at hEv; simp at hEv; exact hEv.1.symm
          subst hEq
          exact h1.addBinding_set nm (.bytes bs) (.vBytes bs) rfl
      | refAlias target =>
          cases hLk : env.lookup target with
          | none =>
              dsimp only; rw [hLk]
              exact h1.addBinding_delete nm val
          | some tc =>
              have ⟨hS1B, hS1S⟩ :=
                evalValuePFuel_bindings_shadow_eq_nonNest fuel ms (.loadConst (.refAlias target)) s s1 val
                  (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h) hEv
              have h1S : ConstEnvAgrees env s := h1.of_bindings_shadow_eq hS1B.symm hS1S.symm
              obtain ⟨tv, htv, hRef⟩ := h1S.lookupRef_eq hLk
              unfold evalValuePFuel evalValue at hEv
              simp only [hRef, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv
              rcases hEv with ⟨rfl, _⟩
              dsimp only; rw [hLk]
              exact h1.addBinding_set nm tc tv htv
      | thisRef => exact h1.addBinding_delete nm val
  | _ => exact h1.addBinding_delete nm val

mutual

theorem evalValuePFuel_foldValue_eq (p : ANFProgram) :
    ∀ (fuel : Nat) (v : ANFValue) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalValuePFuel fuel (foldConstants p).methods s (foldValue env v).1 = evalValuePFuel fuel p.methods s v ∧
      (∀ val s', evalValuePFuel fuel p.methods s v = .ok (val, s') → ConstEnvAgrees (foldValue env v).2 s')
  | fuel, .ifVal cond thn els res, env, s, h => by
      simp only [foldValue]
      have hT := evalBindingsPFuel_foldBindings_eq p fuel thn env s h
      have hE := evalBindingsPFuel_foldBindings_eq p fuel els env s h
      have hLastT := foldBindings_lastBindingName_eq env thn
      have hLastE := foldBindings_lastBindingName_eq env els
      have hEq : evalValuePFuel fuel (foldConstants p).methods s (.ifVal cond (foldBindings env thn).1 (foldBindings env els).1 res) =
                 evalValuePFuel fuel p.methods s (.ifVal cond thn els res) := by
        unfold evalValuePFuel
        cases lookupRef s cond with
        | error _ => rfl
        | ok cv =>
            cases cv with
            | vBool b =>
                cases b with
                | false =>
                    simp only [Bind.bind, Except.bind, hE.1]
                    cases evalBindingsPFuel fuel p.methods s els with
                    | error _ => rfl
                    | ok se =>
                        cases hLE1 : (foldBindings env els).1.getLast? <;> cases hLE2 : els.getLast?
                        · rfl
                        · simp [hLE1, hLE2] at hLastE
                        · simp [hLE1, hLE2] at hLastE
                        · simp [hLE1, hLE2] at hLastE; simp [hLastE]
                | true =>
                    simp only [Bind.bind, Except.bind, hT.1]
                    cases evalBindingsPFuel fuel p.methods s thn with
                    | error _ => rfl
                    | ok st =>
                        cases hLT1 : (foldBindings env thn).1.getLast? <;> cases hLT2 : thn.getLast?
                        · rfl
                        · simp [hLT1, hLT2] at hLastT
                        · simp [hLT1, hLT2] at hLastT
                        · simp [hLT1, hLT2] at hLastT; simp [hLastT]
            | _ => rfl
      refine ⟨hEq, fun val s' hEv => ?_⟩
      intro x c hl
      rw [ConstEnv.lookup_deleteMany, ConstEnv.lookup_deleteMany] at hl
      cases hCe : (boundNames els).contains x with
      | true => simp only [hCe, ↓reduceIte] at hl; cases hl
      | false =>
          cases hCt : (boundNames thn).contains x with
          | true => simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl; cases hl
          | false =>
              simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hNotT : x ∉ boundNames thn := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCt; cases hCt
              have hNotE : x ∉ boundNames els := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCe; cases hCe
              have hKeep := evalValuePFuel_preserves_not_boundNames fuel p.methods (.ifVal cond thn els res) s s' val hEv x
                (by simp [boundNamesVal, hNotT, hNotE])
              exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | fuel, .loop count body iv start step, env, s, h => by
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
      have hLoop := runLoopPFuel_foldBindings_eq p fuel count body iv ((env.deleteMany (boundNames body)).delete iv) hNoIv hDisj s start step hBodyEnv
      refine ⟨?_, ?_⟩
      · unfold evalValuePFuel; simp only [Bind.bind, Except.bind, hLoop.1]
      · intro val s' hEv
        intro x c hl
        rw [ConstEnv.lookup_deleteMany] at hl
        cases hCb : (boundNames body).contains x with
        | true => simp only [hCb, ↓reduceIte] at hl; cases hl
        | false =>
            simp only [hCb, Bool.false_eq_true, ↓reduceIte] at hl
            have hNotB : x ∉ boundNames body := by
              intro hm; rw [List.contains_iff_mem.mpr hm] at hCb; cases hCb
            obtain ⟨v, hv, hb, hsh⟩ := h x c hl
            have hKeep := evalValuePFuel_preserves_not_boundNames fuel p.methods (.loop count body iv start step) s s' val hEv x
              (by simpa [boundNamesVal] using hNotB)
            exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | 0, .methodCall obj method args, env, s, h =>
      ⟨by unfold foldValue evalValuePFuel; rfl,
       fun val s' hEv => by simp [evalValuePFuel] at hEv⟩
  | fuel + 1, .methodCall obj method args, env, s, h => by
      refine ⟨?_, fun val s' hEv => h.of_bindings_shadow_pair (evalValuePFuel_bindings_shadow_eq_nonNest (fuel + 1) p.methods _ s s' val
        (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩
      unfold foldValue evalValuePFuel
      rw [show (foldConstants p).methods = p.methods.map foldMethod from rfl, lookupMethod_foldConstants]
      cases hM : lookupMethod p.methods method with
      | none => rfl
      | some m =>
          simp only [Option.map_some]
          have hParams : (foldMethod m).params = m.params := rfl
          rw [hParams]
          cases hA : bindCallArgs s args (m.params.map (·.name)) with
          | error _ => rfl
          | ok bp =>
              simp only [Bind.bind, Except.bind]
              have hBody := (evalBindingsPFuel_foldBindings_eq p fuel m.body ConstEnv.empty
                { params := bp, props := s.props, txCtx := s.txCtx } (ConstEnvAgrees.empty _)).1
              have hLastM := foldBindings_lastBindingName_eq ConstEnv.empty m.body
              change (do let calleeOut ← evalBindingsPFuel fuel (foldConstants p).methods { params := bp, props := s.props, txCtx := s.txCtx } (foldBindings ConstEnv.empty m.body).1
                         match (foldBindings ConstEnv.empty m.body).1.getLast? with
                         | some b => match calleeOut.lookupBinding b.name with | some val => return (val, s) | none => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
                         | none => .error (.unsupported s!"method_call: empty callee body {method}")) = _
              rw [hBody]
              cases evalBindingsPFuel fuel p.methods { params := bp, props := s.props, txCtx := s.txCtx } m.body with
              | error _ => rfl
              | ok cOut =>
                  cases hLM1 : (foldBindings ConstEnv.empty m.body).1.getLast? <;> cases hLM2 : m.body.getLast?
                  · rfl
                  · simp [hLM1, hLM2] at hLastM
                  · simp [hLM1, hLM2] at hLastM
                  · simp [hLM1, hLM2] at hLastM; simp [hLastM, Bind.bind, Except.bind]; rfl
  | fuel, .binOp op l r rt, env, s, h => by
      have hCore := evalValue_foldValue_eq (.binOp op l r rt) env s h
      have hEq1 : evalValuePFuel fuel (foldConstants p).methods s (foldValue env (.binOp op l r rt)).1 =
          evalValue s (foldValue env (.binOp op l r rt)).1 := by
        unfold foldValue
        cases env.lookup l with
        | none => unfold evalValuePFuel; rfl
        | some lc =>
          cases env.lookup r with
          | none => unfold evalValuePFuel; rfl
          | some rc => dsimp only; cases foldBinOp op lc rc rt <;> (unfold evalValuePFuel; rfl)
      have hEq2 : evalValuePFuel fuel p.methods s (.binOp op l r rt) = evalValue s (.binOp op l r rt) := by
        unfold evalValuePFuel; rfl
      exact ⟨by rw [hEq1, hEq2]; exact hCore.1, fun val s' hEv => hCore.2 val s' (by rw [← hEq2]; exact hEv)⟩
  | fuel, .unaryOp op o rt, env, s, h => by
      have hCore := evalValue_foldValue_eq (.unaryOp op o rt) env s h
      have hEq1 : evalValuePFuel fuel (foldConstants p).methods s (foldValue env (.unaryOp op o rt)).1 =
          evalValue s (foldValue env (.unaryOp op o rt)).1 := by
        unfold foldValue
        cases env.lookup o with
        | none => unfold evalValuePFuel; rfl
        | some oc => dsimp only; cases foldUnaryOp op oc rt <;> (unfold evalValuePFuel; rfl)
      have hEq2 : evalValuePFuel fuel p.methods s (.unaryOp op o rt) = evalValue s (.unaryOp op o rt) := by
        unfold evalValuePFuel; rfl
      exact ⟨by rw [hEq1, hEq2]; exact hCore.1, fun val s' hEv => hCore.2 val s' (by rw [← hEq2]; exact hEv)⟩
  | fuel, .call func args, env, s, h => by
      have hCore := evalValue_foldValue_eq (.call func args) env s h
      have hEq1 : evalValuePFuel fuel (foldConstants p).methods s (foldValue env (.call func args)).1 =
          evalValue s (foldValue env (.call func args)).1 := by
        unfold foldValue
        cases lookupAllConsts env args with
        | none => unfold evalValuePFuel; rfl
        | some cs => dsimp only; cases foldBuiltinCall func cs <;> (unfold evalValuePFuel; rfl)
      have hEq2 : evalValuePFuel fuel p.methods s (.call func args) = evalValue s (.call func args) := by
        unfold evalValuePFuel; rfl
      exact ⟨by rw [hEq1, hEq2]; exact hCore.1, fun val s' hEv => hCore.2 val s' (by rw [← hEq2]; exact hEv)⟩
  | fuel, .loadParam _, env, s, h | fuel, .loadProp _, env, s, h
  | fuel, .loadConst _, env, s, h | fuel, .assert _, env, s, h
  | fuel, .updateProp _ _, env, s, h | fuel, .getStateScript, env, s, h
  | fuel, .checkPreimage _ _ _, env, s, h | fuel, .deserializeState _, env, s, h
  | fuel, .addOutput _ _ _, env, s, h | fuel, .addRawOutput _ _, env, s, h
  | fuel, .addDataOutput _ _, env, s, h | fuel, .arrayLiteral _, env, s, h
  | fuel, .rawScript _ _ _, env, s, h =>
      ⟨by unfold foldValue evalValuePFuel; rfl,
       fun val s' hEv => h.of_bindings_shadow_pair (evalValuePFuel_bindings_shadow_eq_nonNest fuel p.methods _ s s' val
         (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩
termination_by fuel v _ _ _ => (fuel, sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem evalBindingsPFuel_foldBindings_eq (p : ANFProgram) :
    ∀ (fuel : Nat) (bs : List ANFBinding) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalBindingsPFuel fuel (foldConstants p).methods s (foldBindings env bs).1 = evalBindingsPFuel fuel p.methods s bs ∧
      (∀ s', evalBindingsPFuel fuel p.methods s bs = .ok s' → ConstEnvAgrees (foldBindings env bs).2 s')
  | _, [], env, s, h =>
      ⟨by rw [foldBindings, evalBindingsPFuel.eq_1, evalBindingsPFuel.eq_1],
       fun s' hEv => by rw [evalBindingsPFuel.eq_1, Except.ok.injEq] at hEv; subst hEv; exact h⟩
  | fuel, .mk nm v src :: rest, env, s, h => by
      simp only [foldBindings, foldBinding]
      have hV := evalValuePFuel_foldValue_eq p fuel v env s h
      have hEq : evalBindingsPFuel fuel (foldConstants p).methods s
          (.mk nm (foldValue env v).1 src :: (foldBindings (updateConstEnv (foldValue env v).2 nm (foldValue env v).1) rest).1) =
          evalBindingsPFuel fuel p.methods s (.mk nm v src :: rest) := by
        rw [evalBindingsPFuel.eq_2, evalBindingsPFuel.eq_2]
        simp only [Bind.bind, Except.bind, hV.1]
        cases hEvV : evalValuePFuel fuel p.methods s v with
        | error _ => rfl
        | ok q =>
            rcases q with ⟨val, s1⟩
            have hEnv1 := hV.2 val s1 hEvV
            have hEnv2 := constEnvAgrees_after_foldStepPFuel (nm := nm) hEnv1 (hV.1.trans hEvV)
            exact (evalBindingsPFuel_foldBindings_eq p fuel rest _ (s1.addBinding nm val) hEnv2).1
      refine ⟨hEq, fun s' hEv => ?_⟩
      rw [evalBindingsPFuel.eq_2] at hEv; simp only [Bind.bind, Except.bind] at hEv
      cases hEvV : evalValuePFuel fuel p.methods s v with
      | error _ => simp [hEvV] at hEv
      | ok q =>
          rcases q with ⟨val, s1⟩
          simp only [hEvV] at hEv
          have hEnv1 := hV.2 val s1 hEvV
          have hEnv2 := constEnvAgrees_after_foldStepPFuel (nm := nm) hEnv1 (hV.1.trans hEvV)
          exact (evalBindingsPFuel_foldBindings_eq p fuel rest _ (s1.addBinding nm val) hEnv2).2 s' hEv
termination_by fuel bs _ _ _ => (fuel, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem runLoopPFuel_foldBindings_eq (p : ANFProgram) :
    ∀ (fuel : Nat) (rem : Nat) (body : List ANFBinding) (iv : String) (bodyEnv : ConstEnv),
      bodyEnv.lookup iv = none →
      (∀ x c, bodyEnv.lookup x = some c → x ∉ boundNames body) →
      ∀ (s : State) (cur step : Int),
        ConstEnvAgrees bodyEnv s →
        runLoopPFuel fuel (foldConstants p).methods rem (foldBindings bodyEnv body).1 iv s cur step =
          runLoopPFuel fuel p.methods rem body iv s cur step ∧
        (∀ s', runLoopPFuel fuel p.methods rem body iv s cur step = .ok s' → ConstEnvAgrees bodyEnv s')
  | _, 0, _, _, _, _, _, s, _, _, h =>
      ⟨by unfold runLoopPFuel; rfl, fun s' hEv => by unfold runLoopPFuel at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | fuel, n + 1, body, iv, bodyEnv, hNoIv, hDisj, s, cur, step, h => by
      have hBody := evalBindingsPFuel_foldBindings_eq p fuel body bodyEnv
        (s.enterLoopIter iv cur) (h.enterLoopIter iv cur hNoIv)
      refine ⟨?_, ?_⟩
      · unfold runLoopPFuel
        simp only [Bind.bind, Except.bind, hBody.1]
        cases hB : evalBindingsPFuel fuel p.methods (s.enterLoopIter iv cur) body with
        | error _ => rfl
        | ok s1 =>
            have hS1 : ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
              intro x c hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := evalBindingsPFuel_preserves_not_boundNames fuel p.methods body _ s1 hB x (hDisj x c hl)
              exact ⟨v, hv, hKeep.1.trans hb,
                State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
            exact (runLoopPFuel_foldBindings_eq p fuel n body iv bodyEnv hNoIv hDisj _ (cur + step) step hS1).1
      · intro s' hEv
        unfold runLoopPFuel at hEv
        cases hB : evalBindingsPFuel fuel p.methods (s.enterLoopIter iv cur) body with
        | error _ => simp [hB, Bind.bind, Except.bind] at hEv
        | ok s1 =>
            simp only [hB, Bind.bind, Except.bind] at hEv
            have hS1 : ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
              intro x c hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := evalBindingsPFuel_preserves_not_boundNames fuel p.methods body _ s1 hB x (hDisj x c hl)
              exact ⟨v, hv, hKeep.1.trans hb,
                State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
            exact (runLoopPFuel_foldBindings_eq p fuel n body iv bodyEnv hNoIv hDisj _ (cur + step) step hS1).2 s' hEv
termination_by fuel rem body _ _ _ _ _ _ _ _ => (fuel, sizeOf body, rem + 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

end

/-- **Unconditional exact preservation of `evalBindingsPFuel` under `foldConstants`.** -/
theorem evalBindingsPFuel_foldConstants_eq (fuel : Nat) (p : ANFProgram) (m : ANFMethod) (s : State) :
    evalBindingsPFuel fuel (foldConstants p).methods s (foldMethod m).body =
    evalBindingsPFuel fuel p.methods s m.body :=
  (evalBindingsPFuel_foldBindings_eq p fuel m.body ConstEnv.empty s (ConstEnvAgrees.empty s)).1

/-! ### Part 1b: `evalBindingsPFuel` Orphan Pruning Preservation -/

def pFuelFam (fuel : Nat) (ms : List ANFMethod) : EvalFam :=
  ⟨evalValuePFuel fuel ms, evalBindingsPFuel fuel ms,
   fun b iv n s cur step => runLoopPFuel fuel ms n b iv s cur step⟩

theorem pFuelLaws (fuel : Nat) (ms : List ANFMethod) : (pFuelFam fuel ms).Laws where
  bNil s := by show evalBindingsPFuel fuel ms s [] = _; rw [evalBindingsPFuel.eq_1]
  bCons s nm v src rest := by show evalBindingsPFuel fuel ms s _ = _; rw [evalBindingsPFuel.eq_2]; rfl
  ifT s c t e r h := by show evalValuePFuel fuel ms s _ = _; unfold evalValuePFuel; rw [h]; rfl
  ifF s c t e r h := by show evalValuePFuel fuel ms s _ = _; unfold evalValuePFuel; rw [h]; rfl
  ifBad s c t e r h := by
    show ∃ err, evalValuePFuel fuel ms s _ = _
    unfold evalValuePFuel
    cases hc : lookupRef s c with
    | error err => exact ⟨err, rfl⟩
    | ok cv =>
        cases cv with
        | vBool b => exact absurd hc (h b)
        | _ => exact ⟨_, rfl⟩
  loopEq s n b iv st sp := by show evalValuePFuel fuel ms s _ = _; unfold evalValuePFuel; rfl
  run0 b iv s cur step := by show runLoopPFuel fuel ms 0 b iv s cur step = _; unfold runLoopPFuel; rfl
  runS b iv n s cur step := by
    show runLoopPFuel fuel ms (n + 1) b iv s cur step =
      Except.bind (evalBindingsPFuel fuel ms _ b) (fun s' => runLoopPFuel fuel ms n b iv _ (cur + step) step)
    rw [runLoopPFuel.eq_2]; rfl
  leafBind s v val s' hNN h :=
    evalValuePFuel_bindings_shadow_eq_nonNest fuel ms v s s' val (isNonNest_noIf hNN) (isNonNest_noLoop hNN) h
  safe B s v hS hB := by
    have hNM : ∀ o m a, v ≠ .methodCall o m a := by
      intro o m a heq; subst heq; simp [isSafeToDrop] at hS
    have hNN : isNonNest v = true := by
      cases v <;> simp_all [isSafeToDrop, isNonNest]
    show ∃ val, evalValuePFuel fuel ms s v = _
    rw [evalValuePFuel_eq_core fuel ms s v hNN hNM]
    exact safe_core B s v hS hB

theorem pFuelPair : ∀ (fuel : Nat) (ms1 ms2 : List ANFMethod),
    checkPruneMethodsB ms1 ms2 = true →
    PairOK (pFuelFam fuel ms1) (pFuelFam fuel ms2)
  | 0, ms1, ms2, _ =>
      { L1 := pFuelLaws 0 ms1
        L2 := pFuelLaws 0 ms2
        leaf := leaf_of_leafRel (pFuelLaws 0 ms1) (pFuelLaws 0 ms2) (fun v s1 s2 hNN hP => by
          show LeafRel (evalValuePFuel 0 ms1 s1 v) (evalValuePFuel 0 ms2 s2 v)
          by_cases hMC : ∃ o m a, v = .methodCall o m a
          · obtain ⟨o, m, a, rfl⟩ := hMC
            unfold evalValuePFuel; exact trivial
          · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
            rw [evalValuePFuel_eq_core 0 ms1 s1 v hNN hNM, evalValuePFuel_eq_core 0 ms2 s2 v hNN hNM]
            exact leafRel_core v s1 s2 hNN hP) }
  | fuel + 1, ms1, ms2, hms =>
      let ih := pFuelPair fuel ms1 ms2 hms
      { L1 := pFuelLaws (fuel + 1) ms1
        L2 := pFuelLaws (fuel + 1) ms2
        leaf := leaf_of_leafRel (pFuelLaws (fuel + 1) ms1) (pFuelLaws (fuel + 1) ms2) (fun v s1 s2 hNN hP => by
          show LeafRel (evalValuePFuel (fuel + 1) ms1 s1 v) (evalValuePFuel (fuel + 1) ms2 s2 v)
          by_cases hMC : ∃ o m a, v = .methodCall o m a
          · obtain ⟨o, m, a, rfl⟩ := hMC
            unfold evalValuePFuel
            rcases lookupMethod_pair ms1 ms2 m hms with ⟨h1, h2⟩ | ⟨m1, m2, h1, h2, hc⟩
            · rw [h1, h2]; exact trivial
            · rw [h1, h2]
              obtain ⟨_, hpar, _, hbody⟩ := checkPruneMethodB_spec hc
              dsimp only
              have hP' : PRel (o :: a) s1 s2 := by simpa [collectRefsFromValue] using hP
              rw [← hpar, ← bindCallArgs_congr a _ (fun x hx => hP'.lookupRef_eq (by simp [hx])), ← hP'.2.1, ← hP'.2.2.2.1]
              refine LeafRel.bind fun bp => ?_
              refine calleeLift (simB ih m1.body m2.body [] [] true
                { params := bp, props := s1.props, txCtx := s1.txCtx } { params := bp, props := s1.props, txCtx := s1.txCtx }
                hbody (PRel.refl _ _) (BoundIn.nil _)) _ _ ?_
              intro c1 c2 _ hLast hAg
              unfold lastBindingName? at hLast hAg
              cases g1 : m1.body.getLast? <;> cases g2 : m2.body.getLast? <;>
                simp only [g1, g2, Option.map_some, Option.map_none, Option.some.injEq,
                  reduceCtorEq] at hLast hAg ⊢
              · exact trivial
              · rename_i b1 b2
                have hg := hAg b2.name rfl
                rw [hLast, hg]
                cases c2.lookupBinding b2.name
                · exact trivial
                · exact ⟨rfl, hP'.1, hP'.2.1, hP'.2.2.1, hP'.2.2.2.1⟩
          · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
            rw [evalValuePFuel_eq_core (fuel + 1) ms1 s1 v hNN hNM,
                evalValuePFuel_eq_core (fuel + 1) ms2 s2 v hNN hNM]
            exact leafRel_core v s1 s2 hNN hP) }

/-- **Prune soundness for the arbitrary-depth stateless evaluator `evalBindingsPFuel`.** -/
theorem evalBindingsPFuel_prune_isSome (fuel : Nat) (ms1 ms2 : List ANFMethod)
    (hms : checkPruneMethodsB ms1 ms2 = true) (bs1 bs2 : List ANFBinding)
    (hb : checkPruneBindingsB [] [] true bs1 bs2 = true) (s : State) :
    (evalBindingsPFuel fuel ms1 s bs1).toOption.isSome =
    (evalBindingsPFuel fuel ms2 s bs2).toOption.isSome :=
  prune_body_isSome (pFuelPair fuel ms1 ms2 hms) bs1 bs2 s hb

/-- **Combined Fold+Prune Preservation (Stateless `evalBindingsPFuel`).** -/
theorem evalBindingsPFuel_foldConstantsAndPrune_isSome_eq (fuel : Nat)
    (p : ANFProgram) (m mFold : ANFMethod) (s : State)
    (hPrune : checkFoldPruneSafeB p = true)
    (hM : checkPruneMethodB (foldMethod m) mFold = true) :
    (evalBindingsPFuel fuel p.methods s m.body).toOption.isSome =
    (evalBindingsPFuel fuel (foldConstantsAndPrune p).methods s mFold.body).toOption.isSome := by
  unfold checkFoldPruneSafeB checkPruneProgB at hPrune
  simp only [Bool.and_eq_true] at hPrune
  have hBody := (checkPruneMethodB_spec hM).2.2.2
  rw [← evalBindingsPFuel_foldConstants_eq fuel p m s]
  exact evalBindingsPFuel_prune_isSome fuel (foldConstants p).methods (foldConstantsAndPrune p).methods
    hPrune.2 (foldMethod m).body mFold.body hBody s

/-! ## Part 2: Stateful Fuel-Indexed Evaluator (`evalBindingsPSFuel`) -/

section StatefulNested

variable (props : List ANFProperty) (uc : Bool) (cp : ByteArray)

theorem evalValuePSFuel_eq_noCall (fuel : Nat) (ms : List ANFMethod) (s : State) (v : ANFValue)
    (hNN : isNonNest v = true) (hNM : ∀ o m a, v ≠ .methodCall o m a) :
    evalValuePSFuel props uc cp fuel ms s v = evalValuePSNoCall props uc cp s v := by
  cases v <;> first
    | (simp [isNonNest] at hNN; done)
    | exact absurd rfl (hNM _ _ _)
    | (unfold evalValuePSFuel; rfl)

theorem evalValuePSFuel_bindings_shadow_eq_nonNest (fuel : Nat) (ms : List ANFMethod) (v : ANFValue)
    (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (hEv : evalValuePSFuel props uc cp fuel ms s v = .ok (val, s')) :
    s'.bindings = s.bindings ∧ s'.shadowedIters = s.shadowedIters := by
  cases v with
  | ifVal c t e r => exact absurd rfl (hNoIf c t e r)
  | loop n b iv st sp => exact absurd rfl (hNoLoop n b iv st sp)
  | methodCall obj method args =>
      cases fuel with
      | zero => simp [evalValuePSFuel] at hEv
      | succ fuel' =>
          unfold evalValuePSFuel at hEv
          cases hM : lookupMethod ms method with
          | none => simp [hM] at hEv
          | some m =>
              simp only [hM] at hEv
              cases hA : bindCallArgs s args (m.params.map (·.name)) with
              | error _ => simp [hA, Bind.bind, Except.bind] at hEv
              | ok bp =>
                  simp only [hA, Bind.bind, Except.bind] at hEv
                  split at hEv
                  · cases hEv
                  · rename_i cOut _
                    cases hL : m.body.getLast? with
                    | none => simp [hL] at hEv
                    | some lb =>
                        simp only [hL] at hEv
                        cases hR : cOut.lookupBinding lb.name with
                        | none => simp [hR] at hEv
                        | some rv =>
                            simp only [hR, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv
                            rw [← hEv.2]; exact ⟨rfl, rfl⟩
  | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _
  | call _ _ | assert _ | updateProp _ _ | getStateScript | checkPreimage _ _ _
  | deserializeState _ | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _
  | arrayLiteral _ | rawScript _ _ _ =>
      unfold evalValuePSFuel at hEv
      exact evalValuePSNoCall_bindings_shadow_eq_nonNest props uc cp _ s s' val hNoIf hNoLoop hEv

theorem evalValuePSFuel_bindings_eq_nonNest (fuel : Nat) (ms : List ANFMethod) (v : ANFValue)
    (s s' : State) (val : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (hEv : evalValuePSFuel props uc cp fuel ms s v = .ok (val, s')) :
    s'.bindings = s.bindings :=
  (evalValuePSFuel_bindings_shadow_eq_nonNest props uc cp fuel ms v s s' val hNoIf hNoLoop hEv).1

mutual

theorem evalValuePSFuel_preserves_not_boundNames (fuel : Nat) (ms : List ANFMethod) :
    ∀ (v : ANFValue) (s s' : State) (val : Value),
      evalValuePSFuel props uc cp fuel ms s v = .ok (val, s') →
      ∀ x, x ∉ boundNamesVal v →
        s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | .ifVal cond thn els _, s, s', val, hEv, x, hx => by
      unfold evalValuePSFuel at hEv
      cases hC : lookupRef s cond with
      | error _ => simp [hC, Bind.bind, Except.bind] at hEv
      | ok cv =>
          cases cv with
          | vBigint _ | vBytes _ | vOpaque _ | vThis => simp [hC, Bind.bind, Except.bind] at hEv
          | vBool b =>
              simp only [boundNamesVal, List.mem_append, not_or] at hx
              cases b with
              | true =>
                  simp only [hC, Bind.bind, Except.bind] at hEv
                  cases hT : evalBindingsPSFuel props uc cp fuel ms s thn with
                  | error _ => simp [hT] at hEv
                  | ok s1 =>
                      simp only [hT] at hEv
                      have hEq : s1 = s' := by
                        cases hGL : thn.getLast? with
                        | none => simp only [hGL, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2
                        | some lb =>
                            cases hLk : s1.lookupBinding lb.name <;>
                              (simp only [hGL, hLk, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2)
                      subst hEq
                      exact evalBindingsPSFuel_preserves_not_boundNames fuel ms thn s s1 hT x hx.1
              | false =>
                  simp only [hC, Bind.bind, Except.bind] at hEv
                  cases hE : evalBindingsPSFuel props uc cp fuel ms s els with
                  | error _ => simp [hE] at hEv
                  | ok s1 =>
                      simp only [hE] at hEv
                      have hEq : s1 = s' := by
                        cases hGL : els.getLast? with
                        | none => simp only [hGL, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2
                        | some lb =>
                            cases hLk : s1.lookupBinding lb.name <;>
                              (simp only [hGL, hLk, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2)
                      subst hEq
                      exact evalBindingsPSFuel_preserves_not_boundNames fuel ms els s s1 hE x hx.2
  | .loop count body iv start step, s, s', val, hEv, x, hx => by
      simp only [boundNamesVal] at hx
      unfold evalValuePSFuel at hEv
      cases hL : runLoopPSFuel props uc cp fuel ms iv body count s start step with
      | error _ => simp [hL, Bind.bind, Except.bind] at hEv
      | ok s1 =>
          simp only [hL, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv
          rcases hEv with ⟨_, rfl⟩
          exact runLoopPSFuel_preserves_not_boundNames fuel ms iv body count s s1 start step hL x hx
  | .methodCall obj method args, s, s', val, hEv, x, _ => by
      have ⟨hB, hS⟩ := evalValuePSFuel_bindings_shadow_eq_nonNest props uc cp fuel ms (.methodCall obj method args) s s' val
        (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h) hEv
      exact ⟨by unfold State.lookupBinding; rw [hB], by rw [hS]; exact .refl _⟩
  | .loadParam _, s, s', val, hEv, x, _
  | .loadProp _, s, s', val, hEv, x, _
  | .loadConst _, s, s', val, hEv, x, _
  | .binOp _ _ _ _, s, s', val, hEv, x, _
  | .unaryOp _ _ _, s, s', val, hEv, x, _
  | .call _ _, s, s', val, hEv, x, _
  | .assert _, s, s', val, hEv, x, _
  | .updateProp _ _, s, s', val, hEv, x, _
  | .getStateScript, s, s', val, hEv, x, _
  | .checkPreimage _ _ _, s, s', val, hEv, x, _
  | .deserializeState _, s, s', val, hEv, x, _
  | .addOutput _ _ _, s, s', val, hEv, x, _
  | .addRawOutput _ _, s, s', val, hEv, x, _
  | .addDataOutput _ _, s, s', val, hEv, x, _
  | .arrayLiteral _, s, s', val, hEv, x, _
  | .rawScript _ _ _, s, s', val, hEv, x, _ => by
      have ⟨hB, hS⟩ := evalValuePSFuel_bindings_shadow_eq_nonNest props uc cp fuel ms _ s s' val
        (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h) hEv
      exact ⟨by unfold State.lookupBinding; rw [hB], by rw [hS]; exact .refl _⟩
termination_by v _ _ _ _ _ _ => (sizeOf v, 0)
decreasing_by all_goals (simp_wf; try omega)

theorem evalBindingsPSFuel_preserves_not_boundNames (fuel : Nat) (ms : List ANFMethod) :
    ∀ (bs : List ANFBinding) (s s' : State),
      evalBindingsPSFuel props uc cp fuel ms s bs = .ok s' →
      ∀ x, x ∉ boundNames bs →
        s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | [], s, s', hEv, _, _ => by
      rw [evalBindingsPSFuel.eq_1, Except.ok.injEq] at hEv; subst hEv; exact ⟨rfl, .refl _⟩
  | .mk nm bv _ :: rest, s, s', hEv, x, hx => by
      have hne : x ≠ nm := by intro heq; exact hx (by simp [boundNames, heq])
      have hnv : x ∉ boundNamesVal bv := by intro hm; exact hx (by simp [boundNames, hm])
      have hnr : x ∉ boundNames rest := by intro hm; exact hx (by simp [boundNames, hm])
      rw [evalBindingsPSFuel.eq_2] at hEv
      cases hV : evalValuePSFuel props uc cp fuel ms s bv with
      | error _ => rw [hV] at hEv; cases hEv
      | ok p =>
          rcases p with ⟨val, s1⟩
          rw [hV] at hEv; simp only [Bind.bind, Except.bind] at hEv
          have h1 := evalValuePSFuel_preserves_not_boundNames fuel ms bv s s1 val hV x hnv
          have h2 := evalBindingsPSFuel_preserves_not_boundNames fuel ms rest (s1.addBinding nm val) s' hEv x hnr
          have hNe : (nm == x) = false := beq_false_of_ne (Ne.symm hne)
          have hAdd : (s1.addBinding nm val).lookupBinding x = s1.lookupBinding x := by
            simp [State.addBinding, State.lookupBinding, hNe]
          exact ⟨h2.1.trans (hAdd.trans h1.1), h2.2.trans (List.filter_sublist.trans h1.2)⟩
termination_by bs _ _ _ _ _ => (sizeOf bs, 0)
decreasing_by all_goals (simp_wf; try omega)

theorem runLoopPSFuel_preserves_not_boundNames (fuel : Nat) (ms : List ANFMethod) :
    ∀ (iv : String) (body : List ANFBinding) (rem : Nat) (s s' : State) (cur step : Int),
      runLoopPSFuel props uc cp fuel ms iv body rem s cur step = .ok s' →
      ∀ x, x ∉ boundNames body →
        s'.lookupBinding x = s.lookupBinding x ∧ s'.shadowedIters.Sublist s.shadowedIters
  | _, _, 0, s, s', _, _, hEv, _, _ => by
      unfold runLoopPSFuel at hEv; injection hEv with h; subst h; exact ⟨rfl, .refl _⟩
  | iv, body, rem + 1, s, s', cur, step, hEv, x, hx => by
      unfold runLoopPSFuel at hEv
      cases hB : evalBindingsPSFuel props uc cp fuel ms (s.enterLoopIter iv cur) body with
      | error _ => simp [hB, Bind.bind, Except.bind] at hEv
      | ok s1 =>
          simp only [hB, Bind.bind, Except.bind] at hEv
          have h1 := evalBindingsPSFuel_preserves_not_boundNames fuel ms body
            (s.enterLoopIter iv cur) s1 hB x hx
          have h2 := runLoopPSFuel_preserves_not_boundNames fuel ms iv body rem
            (s1.exitLoopIter iv) s' (cur + step) step hEv x hx
          exact ⟨h2.1.trans h1.1, h2.2.trans (State.sublist_erase_of_sublist_cons h1.2)⟩
termination_by _ body rem _ _ _ _ _ _ _ => (sizeOf body, rem + 1)
decreasing_by all_goals (simp_wf; try omega)

end

private theorem constEnvAgrees_after_foldStepPSFuel {fuel : Nat} {ms : List ANFMethod}
    {env : ConstEnv} {nm : String} {v' : ANFValue} {s s1 : State} {val : Value}
    (h1 : ConstEnvAgrees env s1)
    (hEv : evalValuePSFuel props uc cp fuel ms s v' = .ok (val, s1)) :
    ConstEnvAgrees (updateConstEnv env nm v') (s1.addBinding nm val) := by
  unfold updateConstEnv
  cases v' with
  | loadConst cv =>
      cases cv with
      | int n =>
          have hEq : val = .vBigint n := by
            unfold evalValuePSFuel evalValuePSNoCall at hEv; simp at hEv; exact hEv.1.symm
          subst hEq
          exact h1.addBinding_set nm (.int n) (.vBigint n) rfl
      | bool b =>
          have hEq : val = .vBool b := by
            unfold evalValuePSFuel evalValuePSNoCall at hEv; simp at hEv; exact hEv.1.symm
          subst hEq
          exact h1.addBinding_set nm (.bool b) (.vBool b) rfl
      | bytes bs =>
          have hEq : val = .vBytes bs := by
            unfold evalValuePSFuel evalValuePSNoCall at hEv; simp at hEv; exact hEv.1.symm
          subst hEq
          exact h1.addBinding_set nm (.bytes bs) (.vBytes bs) rfl
      | refAlias target =>
          cases hLk : env.lookup target with
          | none =>
              dsimp only; rw [hLk]
              exact h1.addBinding_delete nm val
          | some tc =>
              have ⟨hS1B, hS1S⟩ :=
                evalValuePSFuel_bindings_shadow_eq_nonNest props uc cp fuel ms (.loadConst (.refAlias target)) s s1 val
                  (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h) hEv
              have h1S : ConstEnvAgrees env s := h1.of_bindings_shadow_eq hS1B.symm hS1S.symm
              obtain ⟨tv, htv, hRef⟩ := h1S.lookupRef_eq hLk
              unfold evalValuePSFuel evalValuePSNoCall at hEv
              simp only [hRef, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv
              rcases hEv with ⟨rfl, _⟩
              dsimp only; rw [hLk]
              exact h1.addBinding_set nm tc tv htv
      | thisRef => exact h1.addBinding_delete nm val
  | _ => exact h1.addBinding_delete nm val

/-! ### Part 2a: `evalBindingsPSFuel` Constant Folding Preservation -/

mutual

theorem evalValuePSFuel_foldValue_eq (p : ANFProgram) :
    ∀ (fuel : Nat) (v : ANFValue) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalValuePSFuel props uc cp fuel (foldConstants p).methods s (foldValue env v).1 =
        evalValuePSFuel props uc cp fuel p.methods s v ∧
      (∀ val s', evalValuePSFuel props uc cp fuel p.methods s v = .ok (val, s') →
        ConstEnvAgrees (foldValue env v).2 s')
  | fuel, .ifVal cond thn els res, env, s, h => by
      simp only [foldValue]
      have hT := evalBindingsPSFuel_foldBindings_eq p fuel thn env s h
      have hE := evalBindingsPSFuel_foldBindings_eq p fuel els env s h
      have hLastT := foldBindings_lastBindingName_eq env thn
      have hLastE := foldBindings_lastBindingName_eq env els
      have hEq : evalValuePSFuel props uc cp fuel (foldConstants p).methods s
                   (.ifVal cond (foldBindings env thn).1 (foldBindings env els).1 res) =
                 evalValuePSFuel props uc cp fuel p.methods s (.ifVal cond thn els res) := by
        unfold evalValuePSFuel
        cases lookupRef s cond with
        | error _ => rfl
        | ok cv =>
            cases cv with
            | vBool b =>
                cases b with
                | false =>
                    simp only [Bind.bind, Except.bind, hE.1]
                    cases evalBindingsPSFuel props uc cp fuel p.methods s els with
                    | error _ => rfl
                    | ok se =>
                        cases hLE1 : (foldBindings env els).1.getLast? <;> cases hLE2 : els.getLast?
                        · rfl
                        · simp [hLE1, hLE2] at hLastE
                        · simp [hLE1, hLE2] at hLastE
                        · simp [hLE1, hLE2] at hLastE; simp [hLastE]
                | true =>
                    simp only [Bind.bind, Except.bind, hT.1]
                    cases evalBindingsPSFuel props uc cp fuel p.methods s thn with
                    | error _ => rfl
                    | ok st =>
                        cases hLT1 : (foldBindings env thn).1.getLast? <;> cases hLT2 : thn.getLast?
                        · rfl
                        · simp [hLT1, hLT2] at hLastT
                        · simp [hLT1, hLT2] at hLastT
                        · simp [hLT1, hLT2] at hLastT; simp [hLastT]
            | _ => rfl
      refine ⟨hEq, fun val s' hEv => ?_⟩
      intro x c hl
      rw [ConstEnv.lookup_deleteMany, ConstEnv.lookup_deleteMany] at hl
      cases hCe : (boundNames els).contains x with
      | true => simp only [hCe, ↓reduceIte] at hl; cases hl
      | false =>
          cases hCt : (boundNames thn).contains x with
          | true => simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl; cases hl
          | false =>
              simp only [hCe, hCt, Bool.false_eq_true, ↓reduceIte] at hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hNotT : x ∉ boundNames thn := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCt; cases hCt
              have hNotE : x ∉ boundNames els := by intro hm; rw [List.contains_iff_mem.mpr hm] at hCe; cases hCe
              have hKeep := evalValuePSFuel_preserves_not_boundNames props uc cp fuel p.methods (.ifVal cond thn els res) s s' val hEv x
                (by simp [boundNamesVal, hNotT, hNotE])
              exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | fuel, .loop count body iv start step, env, s, h => by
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
      have hLoop := runLoopPSFuel_foldBindings_eq p fuel iv body count ((env.deleteMany (boundNames body)).delete iv) hNoIv hDisj s start step hBodyEnv
      refine ⟨?_, ?_⟩
      · unfold evalValuePSFuel; simp only [Bind.bind, Except.bind, hLoop.1]
      · intro val s' hEv
        intro x c hl
        rw [ConstEnv.lookup_deleteMany] at hl
        cases hCb : (boundNames body).contains x with
        | true => simp only [hCb, ↓reduceIte] at hl; cases hl
        | false =>
            simp only [hCb, Bool.false_eq_true, ↓reduceIte] at hl
            have hNotB : x ∉ boundNames body := by
              intro hm; rw [List.contains_iff_mem.mpr hm] at hCb; cases hCb
            obtain ⟨v, hv, hb, hsh⟩ := h x c hl
            have hKeep := evalValuePSFuel_preserves_not_boundNames props uc cp fuel p.methods (.loop count body iv start step) s s' val hEv x
              (by simpa [boundNamesVal] using hNotB)
            exact ⟨v, hv, hKeep.1.trans hb, State.contains_eq_false_of_sublist hKeep.2 hsh⟩
  | 0, .methodCall obj method args, env, s, h =>
      ⟨by unfold foldValue evalValuePSFuel; rfl,
       fun val s' hEv => by simp [evalValuePSFuel] at hEv⟩
  | fuel + 1, .methodCall obj method args, env, s, h => by
      refine ⟨?_, fun val s' hEv => h.of_bindings_shadow_pair (evalValuePSFuel_bindings_shadow_eq_nonNest props uc cp (fuel + 1) p.methods _ s s' val
        (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩
      unfold foldValue evalValuePSFuel
      rw [show (foldConstants p).methods = p.methods.map foldMethod from rfl, lookupMethod_foldConstants]
      cases hM : lookupMethod p.methods method with
      | none => rfl
      | some m =>
          simp only [Option.map_some]
          have hParams : (foldMethod m).params = m.params := rfl
          rw [hParams]
          cases hA : bindCallArgs s args (m.params.map (·.name)) with
          | error _ => rfl
          | ok bp =>
              simp only [Bind.bind, Except.bind]
              let calleeProps : List (String × Value) :=
                if !(props.any (·.name == "txPreimage")) then
                  match s.lookupParam "txPreimage" with
                  | some preV => ("txPreimage", preV) :: s.props
                  | none => s.props
                else s.props
              have hBody := (evalBindingsPSFuel_foldBindings_eq p fuel m.body ConstEnv.empty
                { params := bp, props := calleeProps, outputs := s.outputs, txCtx := s.txCtx } (ConstEnvAgrees.empty _)).1
              have hLastM := foldBindings_lastBindingName_eq ConstEnv.empty m.body
              dsimp only [calleeProps] at hBody
              change (do let calleeOut ← evalBindingsPSFuel props uc cp fuel (foldConstants p).methods
                           { params := bp, props := calleeProps, outputs := s.outputs, txCtx := s.txCtx }
                           (foldBindings ConstEnv.empty m.body).1
                         let outProps : List (String × Value) :=
                           if !(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome then
                             calleeOut.props.filter (·.fst != "txPreimage")
                           else calleeOut.props
                         let sRet : State := { s with props := outProps, outputs := calleeOut.outputs }
                         match (foldBindings ConstEnv.empty m.body).1.getLast? with
                         | some b => match calleeOut.lookupBinding b.name with | some val => return (val, sRet) | none => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
                         | none => .error (.unsupported s!"method_call: empty callee body {method}")) =
                     (do let calleeOut ← evalBindingsPSFuel props uc cp fuel p.methods
                           { params := bp, props := calleeProps, outputs := s.outputs, txCtx := s.txCtx }
                           m.body
                         let outProps : List (String × Value) :=
                           if !(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome then
                             calleeOut.props.filter (·.fst != "txPreimage")
                           else calleeOut.props
                         let sRet : State := { s with props := outProps, outputs := calleeOut.outputs }
                         match m.body.getLast? with
                         | some b => match calleeOut.lookupBinding b.name with | some val => return (val, sRet) | none => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
                         | none => .error (.unsupported s!"method_call: empty callee body {method}"))
              dsimp only [calleeProps]
              rw [hBody]
              cases evalBindingsPSFuel props uc cp fuel p.methods
                { params := bp,
                  props := if !(props.any (·.name == "txPreimage")) then
                             match s.lookupParam "txPreimage" with
                             | some preV => ("txPreimage", preV) :: s.props
                             | none => s.props
                           else s.props,
                  outputs := s.outputs, txCtx := s.txCtx } m.body with
              | error _ => rfl
              | ok cOut =>
                  simp only [Bind.bind, Except.bind]
                  cases hLM1 : (foldBindings ConstEnv.empty m.body).1.getLast? <;> cases hLM2 : m.body.getLast?
                  · rfl
                  · simp [hLM1, hLM2] at hLastM
                  · simp [hLM1, hLM2] at hLastM
                  · simp [hLM1, hLM2] at hLastM; simp only [hLastM]
  | fuel, .binOp op l r rt, env, s, h => by
      have hNC := evalValuePSNoCall_foldValue_eq props uc cp (.binOp op l r rt) env s h
      have hEq1 : evalValuePSFuel props uc cp fuel (foldConstants p).methods s (foldValue env (.binOp op l r rt)).1 =
          evalValuePSNoCall props uc cp s (foldValue env (.binOp op l r rt)).1 := by
        unfold foldValue
        cases env.lookup l with
        | none => unfold evalValuePSFuel; rfl
        | some lc =>
          cases env.lookup r with
          | none => unfold evalValuePSFuel; rfl
          | some rc => dsimp only; cases foldBinOp op lc rc rt <;> (unfold evalValuePSFuel; rfl)
      have hEq2 : evalValuePSFuel props uc cp fuel p.methods s (.binOp op l r rt) =
          evalValuePSNoCall props uc cp s (.binOp op l r rt) := by
        unfold evalValuePSFuel; rfl
      exact ⟨by rw [hEq1, hEq2]; exact hNC.1, fun val s' hEv => hNC.2 val s' (by rw [← hEq2]; exact hEv)⟩
  | fuel, .unaryOp op o rt, env, s, h => by
      have hNC := evalValuePSNoCall_foldValue_eq props uc cp (.unaryOp op o rt) env s h
      have hEq1 : evalValuePSFuel props uc cp fuel (foldConstants p).methods s (foldValue env (.unaryOp op o rt)).1 =
          evalValuePSNoCall props uc cp s (foldValue env (.unaryOp op o rt)).1 := by
        unfold foldValue
        cases env.lookup o with
        | none => unfold evalValuePSFuel; rfl
        | some oc => dsimp only; cases foldUnaryOp op oc rt <;> (unfold evalValuePSFuel; rfl)
      have hEq2 : evalValuePSFuel props uc cp fuel p.methods s (.unaryOp op o rt) =
          evalValuePSNoCall props uc cp s (.unaryOp op o rt) := by
        unfold evalValuePSFuel; rfl
      exact ⟨by rw [hEq1, hEq2]; exact hNC.1, fun val s' hEv => hNC.2 val s' (by rw [← hEq2]; exact hEv)⟩
  | fuel, .call func args, env, s, h => by
      have hNC := evalValuePSNoCall_foldValue_eq props uc cp (.call func args) env s h
      have hEq1 : evalValuePSFuel props uc cp fuel (foldConstants p).methods s (foldValue env (.call func args)).1 =
          evalValuePSNoCall props uc cp s (foldValue env (.call func args)).1 := by
        unfold foldValue
        cases lookupAllConsts env args with
        | none => unfold evalValuePSFuel; rfl
        | some cs => dsimp only; cases foldBuiltinCall func cs <;> (unfold evalValuePSFuel; rfl)
      have hEq2 : evalValuePSFuel props uc cp fuel p.methods s (.call func args) =
          evalValuePSNoCall props uc cp s (.call func args) := by
        unfold evalValuePSFuel; rfl
      exact ⟨by rw [hEq1, hEq2]; exact hNC.1, fun val s' hEv => hNC.2 val s' (by rw [← hEq2]; exact hEv)⟩
  | fuel, .loadParam _, env, s, h | fuel, .loadProp _, env, s, h
  | fuel, .loadConst _, env, s, h | fuel, .assert _, env, s, h
  | fuel, .updateProp _ _, env, s, h | fuel, .getStateScript, env, s, h
  | fuel, .checkPreimage _ _ _, env, s, h | fuel, .deserializeState _, env, s, h
  | fuel, .addOutput _ _ _, env, s, h | fuel, .addRawOutput _ _, env, s, h
  | fuel, .addDataOutput _ _, env, s, h | fuel, .arrayLiteral _, env, s, h
  | fuel, .rawScript _ _ _, env, s, h =>
      ⟨by unfold foldValue evalValuePSFuel; rfl,
       fun val s' hEv => h.of_bindings_shadow_pair (evalValuePSFuel_bindings_shadow_eq_nonNest props uc cp fuel p.methods _ s s' val
         (by intro _ _ _ _ heq; cases heq) (by intro _ _ _ _ _ heq; cases heq) hEv)⟩
termination_by fuel v _ _ _ => (fuel, sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem evalBindingsPSFuel_foldBindings_eq (p : ANFProgram) :
    ∀ (fuel : Nat) (bs : List ANFBinding) (env : ConstEnv) (s : State),
      ConstEnvAgrees env s →
      evalBindingsPSFuel props uc cp fuel (foldConstants p).methods s (foldBindings env bs).1 =
        evalBindingsPSFuel props uc cp fuel p.methods s bs ∧
      (∀ s', evalBindingsPSFuel props uc cp fuel p.methods s bs = .ok s' →
        ConstEnvAgrees (foldBindings env bs).2 s')
  | _, [], env, s, h =>
      ⟨by rw [foldBindings, evalBindingsPSFuel.eq_1, evalBindingsPSFuel.eq_1],
       fun s' hEv => by rw [evalBindingsPSFuel.eq_1, Except.ok.injEq] at hEv; subst hEv; exact h⟩
  | fuel, .mk nm v src :: rest, env, s, h => by
      simp only [foldBindings, foldBinding]
      have hV := evalValuePSFuel_foldValue_eq p fuel v env s h
      have hEq : evalBindingsPSFuel props uc cp fuel (foldConstants p).methods s
          (.mk nm (foldValue env v).1 src :: (foldBindings (updateConstEnv (foldValue env v).2 nm (foldValue env v).1) rest).1) =
          evalBindingsPSFuel props uc cp fuel p.methods s (.mk nm v src :: rest) := by
        rw [evalBindingsPSFuel.eq_2, evalBindingsPSFuel.eq_2]
        simp only [Bind.bind, Except.bind, hV.1]
        cases hEvV : evalValuePSFuel props uc cp fuel p.methods s v with
        | error _ => rfl
        | ok q =>
            rcases q with ⟨val, s1⟩
            have hEnv1 := hV.2 val s1 hEvV
            have hEnv2 := constEnvAgrees_after_foldStepPSFuel props uc cp (nm := nm) hEnv1 (hV.1.trans hEvV)
            exact (evalBindingsPSFuel_foldBindings_eq p fuel rest _ (s1.addBinding nm val) hEnv2).1
      refine ⟨hEq, fun s' hEv => ?_⟩
      rw [evalBindingsPSFuel.eq_2] at hEv; simp only [Bind.bind, Except.bind] at hEv
      cases hEvV : evalValuePSFuel props uc cp fuel p.methods s v with
      | error _ => simp [hEvV] at hEv
      | ok q =>
          rcases q with ⟨val, s1⟩
          simp only [hEvV] at hEv
          have hEnv1 := hV.2 val s1 hEvV
          have hEnv2 := constEnvAgrees_after_foldStepPSFuel props uc cp (nm := nm) hEnv1 (hV.1.trans hEvV)
          exact (evalBindingsPSFuel_foldBindings_eq p fuel rest _ (s1.addBinding nm val) hEnv2).2 s' hEv
termination_by fuel bs _ _ _ => (fuel, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem runLoopPSFuel_foldBindings_eq (p : ANFProgram) :
    ∀ (fuel : Nat) (iv : String) (body : List ANFBinding) (rem : Nat) (bodyEnv : ConstEnv),
      bodyEnv.lookup iv = none →
      (∀ x c, bodyEnv.lookup x = some c → x ∉ boundNames body) →
      ∀ (s : State) (cur step : Int),
        ConstEnvAgrees bodyEnv s →
        runLoopPSFuel props uc cp fuel (foldConstants p).methods iv (foldBindings bodyEnv body).1 rem s cur step =
          runLoopPSFuel props uc cp fuel p.methods iv body rem s cur step ∧
        (∀ s', runLoopPSFuel props uc cp fuel p.methods iv body rem s cur step = .ok s' →
          ConstEnvAgrees bodyEnv s')
  | _, _, _, 0, _, _, _, s, _, _, h =>
      ⟨by unfold runLoopPSFuel; rfl, fun s' hEv => by unfold runLoopPSFuel at hEv; injection hEv with hEv; subst hEv; exact h⟩
  | fuel, iv, body, n + 1, bodyEnv, hNoIv, hDisj, s, cur, step, h => by
      have hBody := evalBindingsPSFuel_foldBindings_eq p fuel body bodyEnv
        (s.enterLoopIter iv cur) (h.enterLoopIter iv cur hNoIv)
      refine ⟨?_, ?_⟩
      · unfold runLoopPSFuel
        simp only [Bind.bind, Except.bind, hBody.1]
        cases hB : evalBindingsPSFuel props uc cp fuel p.methods (s.enterLoopIter iv cur) body with
        | error _ => rfl
        | ok s1 =>
            have hS1 : ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
              intro x c hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := evalBindingsPSFuel_preserves_not_boundNames props uc cp fuel p.methods body _ s1 hB x (hDisj x c hl)
              exact ⟨v, hv, hKeep.1.trans hb,
                State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
            exact (runLoopPSFuel_foldBindings_eq p fuel iv body n bodyEnv hNoIv hDisj _ (cur + step) step hS1).1
      · intro s' hEv
        unfold runLoopPSFuel at hEv
        cases hB : evalBindingsPSFuel props uc cp fuel p.methods (s.enterLoopIter iv cur) body with
        | error _ => simp [hB, Bind.bind, Except.bind] at hEv
        | ok s1 =>
            simp only [hB, Bind.bind, Except.bind] at hEv
            have hS1 : ConstEnvAgrees bodyEnv (s1.exitLoopIter iv) := by
              intro x c hl
              obtain ⟨v, hv, hb, hsh⟩ := h x c hl
              have hKeep := evalBindingsPSFuel_preserves_not_boundNames props uc cp fuel p.methods body _ s1 hB x (hDisj x c hl)
              exact ⟨v, hv, hKeep.1.trans hb,
                State.contains_eq_false_of_sublist (State.sublist_erase_of_sublist_cons hKeep.2) hsh⟩
            exact (runLoopPSFuel_foldBindings_eq p fuel iv body n bodyEnv hNoIv hDisj _ (cur + step) step hS1).2 s' hEv
termination_by fuel _ body rem _ _ _ _ _ _ _ => (fuel, sizeOf body, rem + 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

end

/-- **Unconditional exact preservation of `evalBindingsPSFuel` under `foldConstants`.** -/
theorem evalBindingsPSFuel_foldConstants_eq (fuel : Nat) (p : ANFProgram) (m : ANFMethod) (s : State) :
    evalBindingsPSFuel props uc cp fuel (foldConstants p).methods s (foldMethod m).body =
    evalBindingsPSFuel props uc cp fuel p.methods s m.body :=
  (evalBindingsPSFuel_foldBindings_eq props uc cp p fuel m.body ConstEnv.empty s (ConstEnvAgrees.empty s)).1

/-! ### Part 2b: `evalBindingsPSFuel` Orphan Pruning Preservation -/

def psFuelFam (fuel : Nat) (ms : List ANFMethod) : EvalFam :=
  ⟨evalValuePSFuel props uc cp fuel ms, evalBindingsPSFuel props uc cp fuel ms,
   fun b iv n s cur step => runLoopPSFuel props uc cp fuel ms iv b n s cur step⟩

theorem psFuelLaws (fuel : Nat) (ms : List ANFMethod) : (psFuelFam props uc cp fuel ms).Laws where
  bNil s := by show evalBindingsPSFuel props uc cp fuel ms s [] = _; rw [evalBindingsPSFuel.eq_1]
  bCons s nm v src rest := by
    show evalBindingsPSFuel props uc cp fuel ms s _ = _; rw [evalBindingsPSFuel.eq_2]; rfl
  ifT s c t e r h := by show evalValuePSFuel props uc cp fuel ms s _ = _; unfold evalValuePSFuel; rw [h]; rfl
  ifF s c t e r h := by show evalValuePSFuel props uc cp fuel ms s _ = _; unfold evalValuePSFuel; rw [h]; rfl
  ifBad s c t e r h := by
    show ∃ err, evalValuePSFuel props uc cp fuel ms s _ = _
    unfold evalValuePSFuel
    cases hc : lookupRef s c with
    | error err => exact ⟨err, rfl⟩
    | ok cv =>
        cases cv with
        | vBool b => exact absurd hc (h b)
        | _ => exact ⟨_, rfl⟩
  loopEq s n b iv st sp := by show evalValuePSFuel props uc cp fuel ms s _ = _; unfold evalValuePSFuel; rfl
  run0 b iv s cur step := by
    show runLoopPSFuel props uc cp fuel ms iv b 0 s cur step = _; unfold runLoopPSFuel; rfl
  runS b iv n s cur step := by
    show runLoopPSFuel props uc cp fuel ms iv b (n + 1) s cur step = _; rw [runLoopPSFuel.eq_2]; rfl
  leafBind s v val s' hNN h :=
    evalValuePSFuel_bindings_shadow_eq_nonNest props uc cp fuel ms v s s' val
      (isNonNest_noIf hNN) (isNonNest_noLoop hNN) h
  safe B s v hS hB := by
    have hNM : ∀ o m a, v ≠ .methodCall o m a := by
      intro o m a heq; subst heq; simp [isSafeToDrop] at hS
    have hNN : isNonNest v = true := by
      cases v <;> simp_all [isSafeToDrop, isNonNest]
    show ∃ val, evalValuePSFuel props uc cp fuel ms s v = _
    rw [evalValuePSFuel_eq_noCall props uc cp fuel ms s v hNN hNM]
    exact (ncLaws props uc cp).safe B s v hS hB

theorem psFuelPair : ∀ (fuel : Nat) (ms1 ms2 : List ANFMethod),
    checkPruneMethodsB ms1 ms2 = true →
    PairOK (psFuelFam props uc cp fuel ms1) (psFuelFam props uc cp fuel ms2)
  | 0, ms1, ms2, _ =>
      { L1 := psFuelLaws props uc cp 0 ms1
        L2 := psFuelLaws props uc cp 0 ms2
        leaf := leaf_of_leafRel (psFuelLaws props uc cp 0 ms1) (psFuelLaws props uc cp 0 ms2) (fun v s1 s2 hNN hP => by
          show LeafRel (evalValuePSFuel props uc cp 0 ms1 s1 v) (evalValuePSFuel props uc cp 0 ms2 s2 v)
          by_cases hMC : ∃ o m a, v = .methodCall o m a
          · obtain ⟨o, m, a, rfl⟩ := hMC
            unfold evalValuePSFuel; exact trivial
          · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
            rw [evalValuePSFuel_eq_noCall props uc cp 0 ms1 s1 v hNN hNM,
                evalValuePSFuel_eq_noCall props uc cp 0 ms2 s2 v hNN hNM]
            exact leafRel_noCall props uc cp v s1 s2 hNN hP) }
  | fuel + 1, ms1, ms2, hms =>
      let ih := psFuelPair fuel ms1 ms2 hms
      { L1 := psFuelLaws props uc cp (fuel + 1) ms1
        L2 := psFuelLaws props uc cp (fuel + 1) ms2
        leaf := leaf_of_leafRel (psFuelLaws props uc cp (fuel + 1) ms1) (psFuelLaws props uc cp (fuel + 1) ms2) (fun v s1 s2 hNN hP => by
          show LeafRel (evalValuePSFuel props uc cp (fuel + 1) ms1 s1 v) (evalValuePSFuel props uc cp (fuel + 1) ms2 s2 v)
          by_cases hMC : ∃ o m a, v = .methodCall o m a
          · obtain ⟨o, m, a, rfl⟩ := hMC
            unfold evalValuePSFuel
            rcases lookupMethod_pair ms1 ms2 m hms with ⟨h1, h2⟩ | ⟨m1, m2, h1, h2, hc⟩
            · rw [h1, h2]; exact trivial
            · rw [h1, h2]
              obtain ⟨_, hpar, _, hbody⟩ := checkPruneMethodB_spec hc
              dsimp only
              have hP' : PRel (o :: a) s1 s2 := by simpa [collectRefsFromValue] using hP
              rw [← hpar, ← bindCallArgs_congr a _ (fun x hx => hP'.lookupRef_eq (by simp [hx])),
                lookupParam_congr hP' "txPreimage", ← hP'.2.1, ← hP'.2.2.1, ← hP'.2.2.2.1]
              refine LeafRel.bind fun bp => ?_
              refine calleeLift (simB ih m1.body m2.body [] [] true _ _ hbody
                (PRel.refl _ _) (BoundIn.nil _)) _ _ ?_
              intro c1 c2 hPc hLast hAg
              unfold lastBindingName? at hLast hAg
              cases g1 : m1.body.getLast? <;> cases g2 : m2.body.getLast? <;>
                simp only [g1, g2, Option.map_some, Option.map_none, Option.some.injEq,
                  reduceCtorEq] at hLast hAg ⊢
              · exact trivial
              · rename_i b1 b2
                have hg := hAg b2.name rfl
                rw [hLast, hg]
                cases c2.lookupBinding b2.name
                · exact trivial
                · refine ⟨rfl, hP'.1, ?_, hPc.2.2.1, rfl⟩
                  simp only [hPc.2.1]
          · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
            rw [evalValuePSFuel_eq_noCall props uc cp (fuel + 1) ms1 s1 v hNN hNM,
                evalValuePSFuel_eq_noCall props uc cp (fuel + 1) ms2 s2 v hNN hNM]
            exact leafRel_noCall props uc cp v s1 s2 hNN hP) }

/-- **Prune soundness for the arbitrary-depth stateful evaluator `evalBindingsPSFuel`.** -/
theorem evalBindingsPSFuel_prune_isSome (fuel : Nat) (ms1 ms2 : List ANFMethod)
    (hms : checkPruneMethodsB ms1 ms2 = true) (bs1 bs2 : List ANFBinding)
    (hb : checkPruneBindingsB [] [] true bs1 bs2 = true) (s : State) :
    (evalBindingsPSFuel props uc cp fuel ms1 s bs1).toOption.isSome =
    (evalBindingsPSFuel props uc cp fuel ms2 s bs2).toOption.isSome :=
  prune_body_isSome (psFuelPair props uc cp fuel ms1 ms2 hms) bs1 bs2 s hb

/-- **Combined Fold+Prune Preservation (Stateful `evalBindingsPSFuel`).** -/
theorem evalBindingsPSFuel_foldConstantsAndPrune_isSome_eq (fuel : Nat)
    (p : ANFProgram) (m mFold : ANFMethod) (s : State)
    (hPrune : checkFoldPruneSafeB p = true)
    (hM : checkPruneMethodB (foldMethod m) mFold = true) :
    (evalBindingsPSFuel props uc cp fuel p.methods s m.body).toOption.isSome =
    (evalBindingsPSFuel props uc cp fuel (foldConstantsAndPrune p).methods s mFold.body).toOption.isSome := by
  unfold checkFoldPruneSafeB checkPruneProgB at hPrune
  simp only [Bool.and_eq_true] at hPrune
  have hBody := (checkPruneMethodB_spec hM).2.2.2
  rw [← evalBindingsPSFuel_foldConstants_eq props uc cp fuel p m s]
  exact evalBindingsPSFuel_prune_isSome props uc cp fuel (foldConstants p).methods (foldConstantsAndPrune p).methods
    hPrune.2 (foldMethod m).body mFold.body hBody s

end StatefulNested

end ConstantFold
end RunarVerification.ANF
