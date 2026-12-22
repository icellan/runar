import RunarVerification.ANF.Eval.Stateful

/-!
# Arbitrary-Depth Private Helper Call Evaluators (`ANF.Eval.NestedCall`)

Fuel-indexed generalizations of `ANF.Eval.evalBindingsP` (stateless) and
`ANF.Eval.evalBindingsPS` (stateful) that evaluate multi-level private helper
function chains (`A → B → C → ...`) up to an explicit inlining/call `fuel : Nat`
(matching `Stack.Lower.defaultInlineBudget`).

Kept in its own additive module so `ANF/Eval/Defs.lean` (`mfExecutableModelFiles`)
and all existing 1-level proof modules remain untouched. Whenever a contract's
helper calls have depth ≤ 1 (`callDepth1Bindings methods bs = true`), the
equivalence bridges `evalBindingsPFuel_eq_evalBindingsP` and
`evalBindingsPSFuel_eq_evalBindingsPS` reduce the fuel-indexed evaluators
directly back to `evalBindingsP` and `evalBindingsPS`.

Zero axioms, zero `sorry`, zero `partial def`, zero `native_decide`.
-/

namespace RunarVerification.ANF.Eval

open RunarVerification.ANF

/-! ## 1. Depth-1 Call Predicate -/

mutual

def callDepth1Value (methods : List ANFMethod) : ANFValue → Bool
  | .methodCall _ method _ =>
      match lookupMethod methods method with
      | some m => noMethodCallBindings m.body
      | none => true
  | .ifVal _ thn els _ =>
      callDepth1Bindings methods thn && callDepth1Bindings methods els
  | .loop _ body _ _ _ =>
      callDepth1Bindings methods body
  | _ => true

def callDepth1Bindings (methods : List ANFMethod) : List ANFBinding → Bool
  | [] => true
  | .mk _ v _ :: rest => callDepth1Value methods v && callDepth1Bindings methods rest

end

mutual

theorem callDepth1Value_of_noMethodCall (methods : List ANFMethod) :
    ∀ (v : ANFValue), noMethodCallValue v = true → callDepth1Value methods v = true
  | .loadParam _, _ | .loadProp _, _ | .loadConst _, _
  | .binOp _ _ _ _, _ | .unaryOp _ _ _, _ | .call _ _, _ | .assert _, _
  | .updateProp _ _, _ | .getStateScript, _ | .checkPreimage _ _ _, _
  | .deserializeState _, _ | .addOutput _ _ _, _ | .addRawOutput _ _, _
  | .addDataOutput _ _, _ | .arrayLiteral _, _ | .rawScript _ _ _, _ => rfl
  | .methodCall _ _ _, h => by simp [noMethodCallValue] at h
  | .ifVal _ thn els _, h => by
      simp only [noMethodCallValue, Bool.and_eq_true] at h
      simp only [callDepth1Value, Bool.and_eq_true]
      exact ⟨callDepth1Bindings_of_noMethodCall methods thn h.1,
             callDepth1Bindings_of_noMethodCall methods els h.2⟩
  | .loop _ body _ _ _, h => by
      simp only [noMethodCallValue] at h
      exact callDepth1Bindings_of_noMethodCall methods body h

theorem callDepth1Bindings_of_noMethodCall (methods : List ANFMethod) :
    ∀ (bs : List ANFBinding), noMethodCallBindings bs = true → callDepth1Bindings methods bs = true
  | [], _ => rfl
  | .mk _ v _ :: rest, h => by
      simp only [noMethodCallBindings, Bool.and_eq_true] at h
      simp only [callDepth1Bindings, Bool.and_eq_true]
      exact ⟨callDepth1Value_of_noMethodCall methods v h.1,
             callDepth1Bindings_of_noMethodCall methods rest h.2⟩

end

/-! ## 2. Stateless Fuel-Indexed Evaluator (`evalBindingsPFuel`) -/

mutual

def evalValuePFuel (fuel : Nat) (methods : List ANFMethod) (s : State)
    (v : ANFValue) : EvalResult (Value × State) :=
  match v with
  | .methodCall _obj method args =>
      match fuel with
      | 0 => .error (.unsupported s!"method_call: budget exhausted for {method}")
      | fuel' + 1 =>
          match lookupMethod methods method with
          | none => .error (.unsupported s!"method_call: unresolved method {method}")
          | some m => do
              let boundParams ← bindCallArgs s args (m.params.map (·.name))
              let calleeState : State := { params := boundParams, props := s.props, txCtx := s.txCtx }
              let calleeOut ← evalBindingsPFuel fuel' methods calleeState m.body
              match m.body.getLast? with
              | some b =>
                  match calleeOut.lookupBinding b.name with
                  | some val => return (val, s)
                  | none => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
              | none => .error (.unsupported s!"method_call: empty callee body {method}")
  | .ifVal cond thenBs elseBs _ => do
      let cv ← lookupRef s cond
      match cv with
      | .vBool true =>
          let s' ← evalBindingsPFuel fuel methods s thenBs
          match thenBs.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some val => return (val, s')
              | none     => .ok (.vBool true, s')
          | none => .ok (.vBool true, s')
      | .vBool false =>
          let s' ← evalBindingsPFuel fuel methods s elseBs
          match elseBs.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some val => return (val, s')
              | none     => .ok (.vBool false, s')
          | none => .ok (.vBool false, s')
      | _ => .error (.typeError "if expects boolean condition")
  | .loop count body iterVar start step => do
      let s' ← runLoopPFuel fuel methods count body iterVar s start step
      return (.vBool true, s')
  | other => evalValue s other
termination_by (fuel, sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def evalBindingsPFuel (fuel : Nat) (methods : List ANFMethod) (s : State) :
    List ANFBinding → EvalResult State
  | [] => .ok s
  | .mk name v _ :: rest => do
      let (val, s') ← evalValuePFuel fuel methods s v
      evalBindingsPFuel fuel methods (s'.addBinding name val) rest
termination_by bs => (fuel, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def runLoopPFuel (fuel : Nat) (methods : List ANFMethod) :
    Nat → List ANFBinding → String → State → Int → Int → EvalResult State
  | 0, _, _, s, _, _ => .ok s
  | remaining + 1, body, iterVar, s, cur, step => do
      let withIter : State := { s with params := (iterVar, .vBigint cur) :: s.params }
      let sNext ← evalBindingsPFuel fuel methods withIter body
      let stripped : State := { sNext with params := sNext.params.filter (·.fst != iterVar) }
      runLoopPFuel fuel methods remaining body iterVar stripped (cur + step) step
termination_by rem body => (fuel, sizeOf body, rem)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

end

/-! ### Stateless Equivalence Bridges & Structural Lemmas -/

theorem evalBindingsPFuel_append (fuel : Nat) (methods : List ANFMethod) :
    ∀ (xs ys : List ANFBinding) (s : State),
      evalBindingsPFuel fuel methods s (xs ++ ys) =
      (do let s1 ← evalBindingsPFuel fuel methods s xs
          evalBindingsPFuel fuel methods s1 ys)
  | [], ys, s => by
      simp only [List.nil_append]
      rw [evalBindingsPFuel.eq_1]; rfl
  | ⟨bn, bv, bl⟩ :: rest, ys, s => by
      simp only [List.cons_append]
      rw [evalBindingsPFuel.eq_2, evalBindingsPFuel.eq_2]
      cases evalValuePFuel fuel methods s bv with
      | error e => rfl
      | ok p =>
          rcases p with ⟨val, s1⟩
          simp only [Bind.bind, Except.bind]
          exact evalBindingsPFuel_append fuel methods rest ys (s1.addBinding bn val)

theorem evalBindingsPFuel_getLast?_binding (fuel : Nat) (methods : List ANFMethod) :
    ∀ (bs : List ANFBinding) (s sOut : State) (lastB : ANFBinding),
      evalBindingsPFuel fuel methods s bs = .ok sOut →
      bs.getLast? = some lastB →
      ∃ v, sOut.lookupBinding lastB.name = some v ∧ sOut.resolveRef lastB.name = some v
  | [], _, _, _, _, hLast => by simp at hLast
  | [⟨bn, bv, bl⟩], s, sOut, lastB, hEval, hLast => by
      simp only [List.getLast?_singleton, Option.some.injEq] at hLast
      subst hLast
      rw [evalBindingsPFuel.eq_2] at hEval
      cases hV : evalValuePFuel fuel methods s bv with
      | error e => rw [hV] at hEval; simp [Bind.bind, Except.bind] at hEval
      | ok p =>
          rcases p with ⟨val, s1⟩
          rw [hV] at hEval
          simp only [Bind.bind, Except.bind] at hEval
          rw [evalBindingsPFuel.eq_1, Except.ok.injEq] at hEval
          subst hEval
          exact ⟨val, by simp [ANFBinding.name, State.addBinding, State.lookupBinding],
            by simp [ANFBinding.name, State.resolveRef, State.addBinding, State.lookupBinding]⟩
  | ⟨bn, bv, bl⟩ :: b2 :: rest, s, sOut, lastB, hEval, hLast => by
      rw [evalBindingsPFuel.eq_2] at hEval
      cases hV : evalValuePFuel fuel methods s bv with
      | error e => rw [hV] at hEval; simp [Bind.bind, Except.bind] at hEval
      | ok p =>
          rcases p with ⟨val, s1⟩
          rw [hV] at hEval
          simp only [Bind.bind, Except.bind] at hEval
          have hLast' : (b2 :: rest).getLast? = some lastB := by
            simpa [List.getLast?_cons_cons] using hLast
          exact evalBindingsPFuel_getLast?_binding fuel methods (b2 :: rest)
            (s1.addBinding bn val) sOut lastB hEval hLast'

mutual

theorem evalValuePFuel_eq_evalValue (fuel : Nat) (methods : List ANFMethod) (s : State) :
    ∀ (v : ANFValue),
      noMethodCallValue v = true →
      evalValuePFuel fuel methods s v = evalValue s v
  | .loadParam _, _ | .loadProp _, _ | .loadConst _, _
  | .binOp _ _ _ _, _ | .unaryOp _ _ _, _ | .call _ _, _ | .assert _, _
  | .updateProp _ _, _ | .getStateScript, _ | .checkPreimage _ _ _, _
  | .deserializeState _, _ | .addOutput _ _ _, _ | .addRawOutput _ _, _
  | .addDataOutput _ _, _ | .arrayLiteral _, _ | .rawScript _ _ _, _ => by
      unfold evalValuePFuel; rfl
  | .methodCall _ _ _, h => by simp [noMethodCallValue] at h
  | .ifVal cond thn els _, h => by
      simp only [noMethodCallValue, Bool.and_eq_true] at h
      unfold evalValuePFuel evalValue
      cases lookupRef s cond with
      | error e => rfl
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPFuel_eq_evalBindings fuel methods s els h.2]; rfl
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPFuel_eq_evalBindings fuel methods s thn h.1]; rfl
          | _ => rfl
  | .loop count body iterVar start step, h => by
      simp only [noMethodCallValue] at h
      unfold evalValuePFuel evalValue
      dsimp only [Bind.bind, Except.bind]
      rw [runLoopPFuel_eq_runLoop fuel methods count body iterVar h s start step]; rfl

theorem evalBindingsPFuel_eq_evalBindings (fuel : Nat) (methods : List ANFMethod) (s : State) :
    ∀ (bs : List ANFBinding),
      noMethodCallBindings bs = true →
      evalBindingsPFuel fuel methods s bs = evalBindings s bs
  | [], _ => by rw [evalBindingsPFuel.eq_1, evalBindings.eq_1]
  | ⟨bn, bv, bl⟩ :: rest, h => by
      simp only [noMethodCallBindings, Bool.and_eq_true] at h
      rw [evalBindingsPFuel.eq_2, evalBindings.eq_2]
      dsimp only [Bind.bind, Except.bind]
      rw [evalValuePFuel_eq_evalValue fuel methods s bv h.1]
      cases evalValue s bv with
      | error e => rfl
      | ok p => exact evalBindingsPFuel_eq_evalBindings fuel methods (p.2.addBinding bn p.1) rest h.2

theorem runLoopPFuel_eq_runLoop (fuel : Nat) (methods : List ANFMethod) :
    ∀ (rem : Nat) (body : List ANFBinding) (iterVar : String),
      noMethodCallBindings body = true →
      ∀ (s : State) (cur step : Int),
        runLoopPFuel fuel methods rem body iterVar s cur step =
        runLoop rem body iterVar s cur step
  | 0, _, _, _, _, _, _ => by unfold runLoopPFuel runLoop; rfl
  | n + 1, body, iterVar, hNo, s, cur, step => by
      unfold runLoopPFuel runLoop
      dsimp only [Bind.bind, Except.bind]
      rw [evalBindingsPFuel_eq_evalBindings fuel methods { s with params := (iterVar, .vBigint cur) :: s.params } body hNo]
      cases evalBindings { s with params := (iterVar, .vBigint cur) :: s.params } body with
      | error e => rfl
      | ok sNext =>
          exact runLoopPFuel_eq_runLoop fuel methods n body iterVar hNo
            { sNext with params := sNext.params.filter (·.fst != iterVar) } (cur + step) step

end

mutual

theorem evalValuePFuel_eq_evalValueP (fuel : Nat) (methods : List ANFMethod) (s : State) :
    ∀ (v : ANFValue),
      callDepth1Value methods v = true →
      evalValuePFuel (fuel + 1) methods s v = evalValueP methods s v
  | .loadParam _, _ | .loadProp _, _ | .loadConst (.int _), _ | .loadConst (.bool _), _
  | .loadConst (.bytes _), _ | .loadConst (.refAlias _), _ | .loadConst .thisRef, _
  | .binOp _ _ _ _, _ | .unaryOp _ _ _, _ | .call _ _, _ | .assert _, _
  | .updateProp _ _, _ | .getStateScript, _ | .checkPreimage _ _ _, _
  | .deserializeState _, _ | .addOutput _ _ _, _ | .addRawOutput _ _, _
  | .addDataOutput _ _, _ | .arrayLiteral _, _ | .rawScript _ _ _, _ => by
      unfold evalValuePFuel evalValue evalValueP; rfl
  | .methodCall obj method args, h => by
      unfold evalValuePFuel evalValueP evalMethodCall
      simp only [callDepth1Value] at h
      cases hLk : lookupMethod methods method with
      | none => rfl
      | some m =>
          rw [hLk] at h
          dsimp only
          cases bindCallArgs s args (m.params.map (·.name)) with
          | error e => rfl
          | ok boundParams =>
              dsimp only [Bind.bind, Except.bind]
              rw [evalBindingsPFuel_eq_evalBindings fuel methods { params := boundParams, props := s.props, txCtx := s.txCtx } m.body h]; rfl
  | .ifVal cond thn els _, h => by
      simp only [callDepth1Value, Bool.and_eq_true] at h
      unfold evalValuePFuel evalValueP
      cases lookupRef s cond with
      | error e => rfl
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPFuel_eq_evalBindingsP fuel methods s els h.2]; rfl
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPFuel_eq_evalBindingsP fuel methods s thn h.1]; rfl
          | _ => rfl
  | .loop count body iterVar start step, h => by
      simp only [callDepth1Value] at h
      unfold evalValuePFuel evalValueP
      dsimp only [Bind.bind, Except.bind]
      rw [runLoopPFuel_eq_runLoopP fuel methods count body iterVar h s start step]; rfl

theorem evalBindingsPFuel_eq_evalBindingsP (fuel : Nat) (methods : List ANFMethod) (s : State) :
    ∀ (bs : List ANFBinding),
      callDepth1Bindings methods bs = true →
      evalBindingsPFuel (fuel + 1) methods s bs = evalBindingsP methods s bs
  | [], _ => by rw [evalBindingsPFuel.eq_1, evalBindingsP.eq_1]
  | ⟨bn, bv, bl⟩ :: rest, h => by
      simp only [callDepth1Bindings, Bool.and_eq_true] at h
      rw [evalBindingsPFuel.eq_2, evalBindingsP.eq_2]
      dsimp only [Bind.bind, Except.bind]
      rw [evalValuePFuel_eq_evalValueP fuel methods s bv h.1]
      cases evalValueP methods s bv with
      | error e => rfl
      | ok p => exact evalBindingsPFuel_eq_evalBindingsP fuel methods (p.2.addBinding bn p.1) rest h.2

theorem runLoopPFuel_eq_runLoopP (fuel : Nat) (methods : List ANFMethod) :
    ∀ (rem : Nat) (body : List ANFBinding) (iterVar : String),
      callDepth1Bindings methods body = true →
      ∀ (s : State) (cur step : Int),
        runLoopPFuel (fuel + 1) methods rem body iterVar s cur step =
        runLoopP methods rem body iterVar s cur step
  | 0, _, _, _, _, _, _ => by unfold runLoopPFuel runLoopP; rfl
  | n + 1, body, iterVar, hD1, s, cur, step => by
      unfold runLoopPFuel runLoopP
      dsimp only [Bind.bind, Except.bind]
      rw [evalBindingsPFuel_eq_evalBindingsP fuel methods { s with params := (iterVar, .vBigint cur) :: s.params } body hD1]
      cases evalBindingsP methods { s with params := (iterVar, .vBigint cur) :: s.params } body with
      | error e => rfl
      | ok sNext =>
          exact runLoopPFuel_eq_runLoopP fuel methods n body iterVar hD1
            { sNext with params := sNext.params.filter (·.fst != iterVar) } (cur + step) step

end

/-! ## 3. Stateful Fuel-Indexed Evaluator (`evalBindingsPSFuel`) -/

mutual

def evalValuePSFuel (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : State) (v : ANFValue) :
    EvalResult (Value × State) :=
  match v with
  | .methodCall _obj method args =>
      match fuel with
      | 0 => .error (.unsupported s!"method_call: budget exhausted for {method}")
      | fuel' + 1 =>
          match lookupMethod methods method with
          | none => .error (.unsupported s!"method_call: unresolved method {method}")
          | some m => do
              let paramNames := m.params.map (·.name)
              let boundParams ← bindCallArgs s args paramNames
              let addedPreProp : Bool :=
                !(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome
              let calleeProps : List (String × Value) :=
                if !(props.any (·.name == "txPreimage")) then
                  match s.lookupParam "txPreimage" with
                  | some preV => ("txPreimage", preV) :: s.props
                  | none => s.props
                else s.props
              let calleeState : State :=
                { params := boundParams, props := calleeProps, outputs := s.outputs, txCtx := s.txCtx }
              let calleeOut ← evalBindingsPSFuel props usesCodePart codePart fuel' methods calleeState m.body
              let outProps : List (String × Value) :=
                if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
              let sRet : State := { s with props := outProps, outputs := calleeOut.outputs }
              match m.body.getLast? with
              | some b =>
                  match calleeOut.lookupBinding b.name with
                  | some val => return (val, sRet)
                  | none => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
              | none => .error (.unsupported s!"method_call: empty callee body {method}")
  | .ifVal cond thn els _ => do
      let cv ← lookupRef s cond
      match cv with
      | .vBool true =>
          let s' ← evalBindingsPSFuel props usesCodePart codePart fuel methods s thn
          match thn.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some val => return (val, s')
              | none     => .ok (.vBool true, s')
          | none => .ok (.vBool true, s')
      | .vBool false =>
          let s' ← evalBindingsPSFuel props usesCodePart codePart fuel methods s els
          match els.getLast? with
          | some b =>
              match s'.lookupBinding b.name with
              | some val => return (val, s')
              | none     => .ok (.vBool false, s')
          | none => .ok (.vBool false, s')
      | _ => .error (.typeError "if condition must be bool")
  | .loop count body iterVar start step => do
      let s' ← runLoopPSFuel props usesCodePart codePart fuel methods iterVar body count s start step
      return (.vBool true, s')
  | other => evalValuePSNoCall props usesCodePart codePart s other
termination_by (fuel, sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def evalBindingsPSFuel (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : State) : List ANFBinding → EvalResult State
  | [] => .ok s
  | .mk name v _ :: rest => do
      let (val, s') ← evalValuePSFuel props usesCodePart codePart fuel methods s v
      evalBindingsPSFuel props usesCodePart codePart fuel methods (s'.addBinding name val) rest
termination_by bs => (fuel, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def runLoopPSFuel (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (iterVar : String) (body : List ANFBinding) :
    Nat → State → Int → Int → EvalResult State
  | 0, s, _, _ => .ok s
  | remaining + 1, s, cur, step => do
      let withIter : State := { s with params := (iterVar, .vBigint cur) :: s.params }
      let sNext ← evalBindingsPSFuel props usesCodePart codePart fuel methods withIter body
      let stripped : State := { sNext with params := sNext.params.filter (·.fst != iterVar) }
      runLoopPSFuel props usesCodePart codePart fuel methods iterVar body remaining stripped (cur + step) step
termination_by rem => (fuel, sizeOf body, rem)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

end

/-! ### Stateful Equivalence Bridges & Structural Lemmas -/

theorem evalBindingsPSFuel_append (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) :
    ∀ (xs ys : List ANFBinding) (s : State),
      evalBindingsPSFuel props uc cp fuel methods s (xs ++ ys) =
      (do let s1 ← evalBindingsPSFuel props uc cp fuel methods s xs
          evalBindingsPSFuel props uc cp fuel methods s1 ys)
  | [], ys, s => by
      simp only [List.nil_append]
      rw [evalBindingsPSFuel.eq_1]; rfl
  | ⟨bn, bv, bl⟩ :: rest, ys, s => by
      simp only [List.cons_append]
      rw [evalBindingsPSFuel.eq_2, evalBindingsPSFuel.eq_2]
      cases evalValuePSFuel props uc cp fuel methods s bv with
      | error e => rfl
      | ok p =>
          rcases p with ⟨val, s1⟩
          simp only [Bind.bind, Except.bind]
          exact evalBindingsPSFuel_append props uc cp fuel methods rest ys (s1.addBinding bn val)

theorem evalBindingsPSFuel_getLast?_binding (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) :
    ∀ (bs : List ANFBinding) (s sOut : State) (lastB : ANFBinding),
      evalBindingsPSFuel props uc cp fuel methods s bs = .ok sOut →
      bs.getLast? = some lastB →
      ∃ v, sOut.lookupBinding lastB.name = some v ∧ sOut.resolveRef lastB.name = some v
  | [], _, _, _, _, hLast => by simp at hLast
  | [⟨bn, bv, bl⟩], s, sOut, lastB, hEval, hLast => by
      simp only [List.getLast?_singleton, Option.some.injEq] at hLast
      subst hLast
      rw [evalBindingsPSFuel.eq_2] at hEval
      cases hV : evalValuePSFuel props uc cp fuel methods s bv with
      | error e => rw [hV] at hEval; simp [Bind.bind, Except.bind] at hEval
      | ok p =>
          rcases p with ⟨val, s1⟩
          rw [hV] at hEval
          simp only [Bind.bind, Except.bind] at hEval
          rw [evalBindingsPSFuel.eq_1, Except.ok.injEq] at hEval
          subst hEval
          exact ⟨val, by simp [ANFBinding.name, State.addBinding, State.lookupBinding],
            by simp [ANFBinding.name, State.resolveRef, State.addBinding, State.lookupBinding]⟩
  | ⟨bn, bv, bl⟩ :: b2 :: rest, s, sOut, lastB, hEval, hLast => by
      rw [evalBindingsPSFuel.eq_2] at hEval
      cases hV : evalValuePSFuel props uc cp fuel methods s bv with
      | error e => rw [hV] at hEval; simp [Bind.bind, Except.bind] at hEval
      | ok p =>
          rcases p with ⟨val, s1⟩
          rw [hV] at hEval
          simp only [Bind.bind, Except.bind] at hEval
          have hLast' : (b2 :: rest).getLast? = some lastB := by
            simpa [List.getLast?_cons_cons] using hLast
          exact evalBindingsPSFuel_getLast?_binding props uc cp fuel methods (b2 :: rest)
            (s1.addBinding bn val) sOut lastB hEval hLast'

mutual

theorem evalValuePSFuel_eq_evalValuePSNoCall (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (fuel : Nat) (methods : List ANFMethod) (s : State) :
    ∀ (v : ANFValue),
      noMethodCallValue v = true →
      evalValuePSFuel props uc cp fuel methods s v = evalValuePSNoCall props uc cp s v
  | .loadParam _, _ | .loadProp _, _ | .loadConst _, _
  | .binOp _ _ _ _, _ | .unaryOp _ _ _, _ | .call _ _, _ | .assert _, _
  | .updateProp _ _, _ | .getStateScript, _ | .checkPreimage _ _ _, _
  | .deserializeState _, _ | .addOutput _ _ _, _ | .addRawOutput _ _, _
  | .addDataOutput _ _, _ | .arrayLiteral _, _ | .rawScript _ _ _, _ => by
      unfold evalValuePSFuel; rfl
  | .methodCall _ _ _, h => by simp [noMethodCallValue] at h
  | .ifVal cond thn els _, h => by
      simp only [noMethodCallValue, Bool.and_eq_true] at h
      unfold evalValuePSFuel evalValuePSNoCall
      cases lookupRef s cond with
      | error e => rfl
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPSFuel_eq_evalBindingsPSNoCall props uc cp fuel methods s els h.2]; rfl
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPSFuel_eq_evalBindingsPSNoCall props uc cp fuel methods s thn h.1]; rfl
          | _ => rfl
  | .loop count body iterVar start step, h => by
      simp only [noMethodCallValue] at h
      unfold evalValuePSFuel evalValuePSNoCall
      dsimp only [Bind.bind, Except.bind]
      rw [runLoopPSFuel_eq_runLoopPSNoCall props uc cp fuel methods iterVar body h count s start step]

theorem evalBindingsPSFuel_eq_evalBindingsPSNoCall (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (fuel : Nat) (methods : List ANFMethod) (s : State) :
    ∀ (bs : List ANFBinding),
      noMethodCallBindings bs = true →
      evalBindingsPSFuel props uc cp fuel methods s bs = evalBindingsPSNoCall props uc cp s bs
  | [], _ => by rw [evalBindingsPSFuel.eq_1, evalBindingsPSNoCall.eq_1]
  | ⟨bn, bv, bl⟩ :: rest, h => by
      simp only [noMethodCallBindings, Bool.and_eq_true] at h
      rw [evalBindingsPSFuel.eq_2, evalBindingsPSNoCall.eq_2]
      dsimp only [Bind.bind, Except.bind]
      rw [evalValuePSFuel_eq_evalValuePSNoCall props uc cp fuel methods s bv h.1]
      cases evalValuePSNoCall props uc cp s bv with
      | error e => rfl
      | ok p => exact evalBindingsPSFuel_eq_evalBindingsPSNoCall props uc cp fuel methods (p.2.addBinding bn p.1) rest h.2

theorem runLoopPSFuel_eq_runLoopPSNoCall (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (fuel : Nat) (methods : List ANFMethod) (iterVar : String)
    (body : List ANFBinding) (hNo : noMethodCallBindings body = true) :
    ∀ (rem : Nat) (s : State) (cur step : Int),
      runLoopPSFuel props uc cp fuel methods iterVar body rem s cur step =
      runLoopPSNoCall props uc cp iterVar body rem s cur step
  | 0, _, _, _ => by unfold runLoopPSFuel runLoopPSNoCall; rfl
  | n + 1, s, cur, step => by
      unfold runLoopPSFuel runLoopPSNoCall
      dsimp only [Bind.bind, Except.bind]
      rw [evalBindingsPSFuel_eq_evalBindingsPSNoCall props uc cp fuel methods
            { s with params := (iterVar, .vBigint cur) :: s.params } body hNo]
      cases evalBindingsPSNoCall props uc cp { s with params := (iterVar, .vBigint cur) :: s.params } body with
      | error e => rfl
      | ok sNext =>
          exact runLoopPSFuel_eq_runLoopPSNoCall props uc cp fuel methods iterVar body hNo n
            { sNext with params := sNext.params.filter (·.fst != iterVar) } (cur + step) step

end

mutual

theorem evalValuePSFuel_eq_evalValuePS (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (fuel : Nat) (methods : List ANFMethod) (s : State) :
    ∀ (v : ANFValue),
      callDepth1Value methods v = true →
      evalValuePSFuel props uc cp (fuel + 1) methods s v = evalValuePS props uc cp methods s v
  | .loadParam _, _ | .loadProp _, _ | .loadConst (.int _), _ | .loadConst (.bool _), _
  | .loadConst (.bytes _), _ | .loadConst (.refAlias _), _ | .loadConst .thisRef, _
  | .binOp _ _ _ _, _ | .unaryOp _ _ _, _ | .call _ _, _ | .assert _, _
  | .updateProp _ _, _ | .getStateScript, _ | .checkPreimage _ _ _, _
  | .deserializeState _, _ | .addOutput _ _ _, _ | .addRawOutput _ _, _
  | .addDataOutput _ _, _ | .rawScript _ _ _, _ => by
      unfold evalValuePSFuel evalValuePSNoCall evalValuePS; rfl
  | .arrayLiteral _, _ => by
      unfold evalValuePSFuel evalValuePSNoCall evalValuePS evalValueP; rfl
  | .methodCall obj method args, h => by
      unfold evalValuePSFuel evalValuePS evalMethodCallPS
      simp only [callDepth1Value] at h
      cases hLk : lookupMethod methods method with
      | none => rfl
      | some m =>
          rw [hLk] at h
          dsimp only
          cases bindCallArgs s args (m.params.map (·.name)) with
          | error e => rfl
          | ok boundParams =>
              dsimp only [Bind.bind, Except.bind]
              rw [evalBindingsPSFuel_eq_evalBindingsPSNoCall props uc cp fuel methods _ m.body h]; rfl
  | .ifVal cond thn els _, h => by
      simp only [callDepth1Value, Bool.and_eq_true] at h
      unfold evalValuePSFuel evalValuePS
      cases lookupRef s cond with
      | error e => rfl
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPSFuel_eq_evalBindingsPS props uc cp fuel methods s els h.2]; rfl
              · dsimp only [Bind.bind, Except.bind]
                rw [evalBindingsPSFuel_eq_evalBindingsPS props uc cp fuel methods s thn h.1]; rfl
          | _ => rfl
  | .loop count body iterVar start step, h => by
      simp only [callDepth1Value] at h
      unfold evalValuePSFuel evalValuePS
      dsimp only [Bind.bind, Except.bind]
      rw [runLoopPSFuel_eq_runLoopPS props uc cp fuel methods iterVar body h count s start step]

theorem evalBindingsPSFuel_eq_evalBindingsPS (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (fuel : Nat) (methods : List ANFMethod) (s : State) :
    ∀ (bs : List ANFBinding),
      callDepth1Bindings methods bs = true →
      evalBindingsPSFuel props uc cp (fuel + 1) methods s bs = evalBindingsPS props uc cp methods s bs
  | [], _ => by rw [evalBindingsPSFuel.eq_1, evalBindingsPS.eq_1]
  | ⟨bn, bv, bl⟩ :: rest, h => by
      simp only [callDepth1Bindings, Bool.and_eq_true] at h
      rw [evalBindingsPSFuel.eq_2, evalBindingsPS.eq_2]
      dsimp only [Bind.bind, Except.bind]
      rw [evalValuePSFuel_eq_evalValuePS props uc cp fuel methods s bv h.1]
      cases evalValuePS props uc cp methods s bv with
      | error e => rfl
      | ok p => exact evalBindingsPSFuel_eq_evalBindingsPS props uc cp fuel methods (p.2.addBinding bn p.1) rest h.2

theorem runLoopPSFuel_eq_runLoopPS (props : List ANFProperty) (uc : Bool)
    (cp : ByteArray) (fuel : Nat) (methods : List ANFMethod) (iterVar : String)
    (body : List ANFBinding) (hD1 : callDepth1Bindings methods body = true) :
    ∀ (rem : Nat) (s : State) (cur step : Int),
      runLoopPSFuel props uc cp (fuel + 1) methods iterVar body rem s cur step =
      runLoopPS props uc cp methods iterVar body rem s cur step
  | 0, _, _, _ => by unfold runLoopPSFuel runLoopPS; rfl
  | n + 1, s, cur, step => by
      unfold runLoopPSFuel runLoopPS
      dsimp only [Bind.bind, Except.bind]
      rw [evalBindingsPSFuel_eq_evalBindingsPS props uc cp fuel methods
            { s with params := (iterVar, .vBigint cur) :: s.params } body hD1]
      cases evalBindingsPS props uc cp methods { s with params := (iterVar, .vBigint cur) :: s.params } body with
      | error e => rfl
      | ok sNext =>
          exact runLoopPSFuel_eq_runLoopPS props uc cp fuel methods iterVar body hD1 n
            { sNext with params := sNext.params.filter (·.fst != iterVar) } (cur + step) step

end

end RunarVerification.ANF.Eval
