import RunarVerification.ANF.ConstantFoldPrune

/-!
# Prune Soundness — Evaluator Instances (`ConstantFoldPruneInst`)

Instantiates the generic prune simulation of `ConstantFoldPrune` for the four
ANF evaluators:

* `evalBindings`        (core; evaluates private-method callee bodies)
* `evalBindingsP`       (program-aware; the stateless end-to-end semantics)
* `evalBindingsPSNoCall` (stateful single-level; evaluates stateful callee bodies)
* `evalBindingsPS`      (stateful program-aware; the stateful end-to-end semantics)

For each: the skeleton `EvalFam.Laws`, and leaf congruence (a non-nesting value
evaluated in two states that agree on its operands gives the same value and the
same `params` / `props` / `outputs`). `method_call` leaves are discharged by the
callee-level instance (core / no-call) applied to the pruned callee body.

Zero axioms, zero `sorry`, zero `native_decide`.
-/

namespace RunarVerification.ANF
namespace ConstantFold

open RunarVerification.ANF
open RunarVerification.ANF.Eval


/-! ## Shared helpers -/

theorem isNonNest_noIf {v : ANFValue} (h : isNonNest v = true) :
    ∀ c t e r, v ≠ .ifVal c t e r := by
  intro c t e r heq; subst heq; simp [isNonNest] at h

theorem isNonNest_noLoop {v : ANFValue} (h : isNonNest v = true) :
    ∀ n b iv st sp, v ≠ .loop n b iv st sp := by
  intro n b iv st sp heq; subst heq; simp [isNonNest] at h

/-- Leaf congruence relation: both fail, or both succeed with the same value and
the same non-binding state components. -/
def LeafRel : EvalResult (Value × State) → EvalResult (Value × State) → Prop
  | .ok (v1, t1), .ok (v2, t2) =>
      v1 = v2 ∧ t1.params = t2.params ∧ t1.props = t2.props ∧ t1.outputs = t2.outputs ∧ t1.txCtx = t2.txCtx
  | .error _, .error _ => True
  | _, _ => False

theorem LeafRel.bind {α : Type} {X : EvalResult α} {k1 k2 : α → EvalResult (Value × State)}
    (h : ∀ a, LeafRel (k1 a) (k2 a)) : LeafRel (X >>= k1) (X >>= k2) := by
  cases X with
  | error _ => exact trivial
  | ok a => exact h a

theorem LeafRel.okSame {v : Value} {t1 t2 : State} {N : List String} (h : PRel N t1 t2) :
    LeafRel (.ok (v, t1)) (.ok (v, t2)) :=
  ⟨rfl, h.1, h.2.1, h.2.2.1, h.2.2.2.1⟩

/-- Leaf congruence + bindings-untouched ⇒ the `PairOK.leaf` obligation. -/
theorem leaf_of_leafRel {F1 F2 : EvalFam} (L1 : F1.Laws) (L2 : F2.Laws)
    (h : ∀ v s1 s2, isNonNest v = true → PRel (collectRefsFromValue v) s1 s2 →
      LeafRel (F1.evV s1 v) (F2.evV s2 v)) :
    ∀ v N s1 s2, isNonNest v = true → PRel (collectRefsFromValue v ++ N) s1 s2 →
      ResV true N (F1.evV s1 v) (F2.evV s2 v) := by
  intro v N s1 s2 hNN hP
  have hl := h v s1 s2 hNN (hP.mono (by intro x hx; simp [hx]))
  cases e1 : F1.evV s1 v with
  | error _ =>
      cases e2 : F2.evV s2 v with
      | error _ => exact trivial
      | ok _ => rw [e1, e2] at hl; exact absurd hl id
  | ok q1 =>
      cases e2 : F2.evV s2 v with
      | error _ => rw [e1, e2] at hl; exact absurd hl id
      | ok q2 =>
          obtain ⟨val1, t1⟩ := q1
          obtain ⟨val2, t2⟩ := q2
          rw [e1, e2] at hl
          obtain ⟨hv, hpa, hpr, ho, htx⟩ := hl
          have ⟨hb1, hs1⟩ := L1.leafBind s1 v val1 t1 hNN e1
          have ⟨hb2, hs2⟩ := L2.leafBind s2 v val2 t2 hNN e2
          refine ⟨fun _ => hv, hpa, hpr, ho, htx, fun x hx => ?_⟩
          have ⟨hxb, hxs⟩ := hP.2.2.2.2 x (by simp [hx])
          refine ⟨?_, ?_⟩
          · unfold State.lookupBinding at hxb ⊢
            rw [hb1, hb2]; exact hxb
          · rw [hs1, hs2]; exact hxs

theorem lookupParam_congr {N : List String} {s1 s2 : State} (h : PRel N s1 s2) (n : String) :
    s2.lookupParam n = s1.lookupParam n := by
  unfold State.lookupParam; rw [h.1]

theorem lookupProp_congr {N : List String} {s1 s2 : State} (h : PRel N s1 s2) (n : String) :
    s2.lookupProp n = s1.lookupProp n := by
  unfold State.lookupProp; rw [h.2.1]

/-- Public copy of the (file-private) `Eval.lookupInt`; definitionally equal. -/
def lookupIntP (s : State) (ref : String) : EvalResult Int := do
  let v ← lookupRef s ref
  match v.asInt? with
  | some i => return i
  | none   => .error (.typeError s!"expected bigint at {ref}")

/-- Public copy of the (file-private) `Eval.lookupBytes`; definitionally equal. -/
def lookupBytesP (s : State) (ref : String) : EvalResult ByteArray := do
  let v ← lookupRef s ref
  match v.asBytes? with
  | some b => return b
  | none   => .error (.typeError s!"expected bytes at {ref}")

theorem lookupInt_congr {s1 s2 : State} {x : String} (h : lookupRef s1 x = lookupRef s2 x) :
    lookupIntP s1 x = lookupIntP s2 x := by
  unfold lookupIntP; rw [h]

theorem lookupBytes_congr {s1 s2 : State} {x : String} (h : lookupRef s1 x = lookupRef s2 x) :
    lookupBytesP s1 x = lookupBytesP s2 x := by
  unfold lookupBytesP; rw [h]

theorem evalValue_addOutput_eq (s : State) (sats : String) (sv : List String) (pre : String) :
    evalValue s (.addOutput sats sv pre) =
      (do let sv' ← lookupIntP s sats
          let svs ← sv.mapM (lookupRef s)
          .ok (.vOpaque ByteArray.empty, { s with outputs := s.outputs ++ [.state sv' svs] })) := by
  unfold evalValue; rfl

theorem evalValue_addRawOutput_eq (s : State) (sats sb : String) :
    evalValue s (.addRawOutput sats sb) =
      (do let sv' ← lookupIntP s sats
          let bytes ← lookupBytesP s sb
          .ok (.vOpaque ByteArray.empty, { s with outputs := s.outputs ++ [.rawScript sv' bytes] })) := by
  unfold evalValue; rfl

theorem evalValue_addDataOutput_eq (s : State) (sats sb : String) :
    evalValue s (.addDataOutput sats sb) =
      (do let sv' ← lookupIntP s sats
          let bytes ← lookupBytesP s sb
          .ok (.vOpaque ByteArray.empty, { s with outputs := s.outputs ++ [.dataOnly sv' bytes] })) := by
  unfold evalValue; rfl

theorem lookupRef_of_bound {s : State} {x : String} (h : (s.lookupBinding x).isSome = true) :
    ∃ w, lookupRef s x = .ok w := by
  obtain ⟨w, hw⟩ := Option.isSome_iff_exists.mp h
  unfold lookupRef State.resolveRef
  by_cases hsh : s.shadowedIters.contains x = true
  · rw [hsh]; cases s.lookupParam x with
    | some v => exact ⟨v, by simp [Option.orElse]⟩
    | none => exact ⟨w, by simp [hw, Option.orElse]⟩
  · have hshF : s.shadowedIters.contains x = false := Bool.eq_false_iff.mpr hsh
    rw [hshF]; exact ⟨w, by simp [hw, Option.orElse]⟩

theorem mapM_lookupRef_ok {s : State} :
    ∀ (xs : List String), (∀ x ∈ xs, (s.lookupBinding x).isSome = true) →
      ∃ vs, xs.mapM (lookupRef s) = .ok vs
  | [], _ => ⟨[], rfl⟩
  | x :: xs, h => by
      obtain ⟨w, hx⟩ := lookupRef_of_bound (h x (by simp))
      obtain ⟨vs, hvs⟩ := mapM_lookupRef_ok xs (fun y hy => h y (by simp [hy]))
      exact ⟨w :: vs, by simp [List.mapM_cons, hx, hvs, Bind.bind, Except.bind, Pure.pure, Except.pure]⟩

/-! ## Core evaluator (`evalValue` / `evalBindings` / `runLoop`) -/

/-- Leaf congruence for the core evaluator. -/
theorem leafRel_core (v : ANFValue) (s1 s2 : State) (hNN : isNonNest v = true)
    (hP : PRel (collectRefsFromValue v) s1 s2) : LeafRel (evalValue s1 v) (evalValue s2 v) := by
  have okS : ∀ (w : Value), LeafRel (.ok (w, s1)) (.ok (w, s2)) := fun _ => LeafRel.okSame hP
  cases v with
  | ifVal _ _ _ _ => simp [isNonNest] at hNN
  | loop _ _ _ _ _ => simp [isNonNest] at hNN
  | loadParam n =>
      unfold evalValue; rw [lookupParam_congr hP n]
      cases s1.lookupParam n
      · exact trivial
      · exact okS _
  | loadProp n =>
      unfold evalValue; rw [lookupProp_congr hP n]
      cases s1.lookupProp n
      · exact trivial
      · exact okS _
  | loadConst c =>
      cases c with
      | int _ | bool _ | bytes _ | thisRef => unfold evalValue; exact okS _
      | refAlias t =>
          have h1 := hP.lookupRef_eq (x := t) (by simp [collectRefsFromValue])
          unfold evalValue; rw [← h1]
          exact LeafRel.bind fun _ => okS _
  | binOp op l r rt =>
      have h1 := hP.lookupRef_eq (x := l) (by simp [collectRefsFromValue])
      have h2 := hP.lookupRef_eq (x := r) (by simp [collectRefsFromValue])
      unfold evalValue; simp only [← h1, ← h2]
      exact LeafRel.bind fun _ => LeafRel.bind fun _ => LeafRel.bind fun _ => okS _
  | unaryOp op o rt =>
      have h1 := hP.lookupRef_eq (x := o) (by simp [collectRefsFromValue])
      unfold evalValue; simp only [← h1]
      exact LeafRel.bind fun _ => LeafRel.bind fun _ => okS _
  | call func args =>
      have h1 := hP.mapM_lookupRef_eq args (by intro x hx; simpa [collectRefsFromValue] using hx)
      unfold evalValue; rw [← h1, hP.2.2.2.1]
      refine LeafRel.bind fun _ => LeafRel.bind fun r => ?_
      cases r
      · exact trivial
      · exact okS _
  | methodCall _ _ _ => unfold evalValue; exact trivial
  | assert ref =>
      have h1 := hP.lookupRef_eq (x := ref) (by simp [collectRefsFromValue])
      unfold evalValue; simp only [← h1]
      refine LeafRel.bind fun w => ?_
      split
      · exact okS _
      · exact trivial
      · exact trivial
  | updateProp nm ref =>
      have h1 := hP.lookupRef_eq (x := ref) (by simp [collectRefsFromValue])
      unfold evalValue; simp only [← h1]
      refine LeafRel.bind fun w => ?_
      exact ⟨rfl, hP.1, by simp [State.setProp, hP.2.1], hP.2.2.1, hP.2.2.2.1⟩
  | getStateScript => unfold evalValue; exact okS _
  | checkPreimage pre _ _ =>
      have h1 := hP.lookupRef_eq (x := pre) (by simp [collectRefsFromValue])
      unfold evalValue; simp only [← h1, hP.2.2.2.1]
      refine LeafRel.bind fun w => ?_
      cases w.asBytes?
      · exact trivial
      · exact okS _
  | deserializeState _ => unfold evalValue; exact okS _
  | addOutput sats sv pre =>
      have h1 := lookupInt_congr (hP.lookupRef_eq (x := sats) (by simp [collectRefsFromValue]))
      have h2 := hP.mapM_lookupRef_eq sv (by intro x hx; simp [collectRefsFromValue, hx])
      rw [evalValue_addOutput_eq, evalValue_addOutput_eq]; simp only [← h1, ← h2]
      exact LeafRel.bind fun _ => LeafRel.bind fun _ =>
        ⟨rfl, hP.1, hP.2.1, by simp [hP.2.2.1], hP.2.2.2.1⟩
  | addRawOutput sats sb =>
      have h1 := lookupInt_congr (hP.lookupRef_eq (x := sats) (by simp [collectRefsFromValue]))
      have h2 := lookupBytes_congr (hP.lookupRef_eq (x := sb) (by simp [collectRefsFromValue]))
      rw [evalValue_addRawOutput_eq, evalValue_addRawOutput_eq]; simp only [← h1, ← h2]
      exact LeafRel.bind fun _ => LeafRel.bind fun _ =>
        ⟨rfl, hP.1, hP.2.1, by simp [hP.2.2.1], hP.2.2.2.1⟩
  | addDataOutput sats sb =>
      have h1 := lookupInt_congr (hP.lookupRef_eq (x := sats) (by simp [collectRefsFromValue]))
      have h2 := lookupBytes_congr (hP.lookupRef_eq (x := sb) (by simp [collectRefsFromValue]))
      rw [evalValue_addDataOutput_eq, evalValue_addDataOutput_eq]; simp only [← h1, ← h2]
      exact LeafRel.bind fun _ => LeafRel.bind fun _ =>
        ⟨rfl, hP.1, hP.2.1, by simp [hP.2.2.1], hP.2.2.2.1⟩
  | arrayLiteral elems =>
      have h1 := hP.mapM_lookupRef_eq elems (by intro x hx; simpa [collectRefsFromValue] using hx)
      unfold evalValue; rw [← h1]
      refine LeafRel.bind fun vs => ?_
      split <;> exact okS _
  | rawScript _ _ _ => unfold evalValue; exact okS _

/-- Safe-to-drop leaves succeed without touching the state (core). -/
theorem safe_core (B : List String) (s : State) (v : ANFValue)
    (hS : isSafeToDrop B v = true) (hB : BoundIn B s) : ∃ val, evalValue s v = .ok (val, s) := by
  cases v with
  | loadConst c =>
      cases c with
      | int _ => exact ⟨_, by unfold evalValue; rfl⟩
      | bool _ => exact ⟨_, by unfold evalValue; rfl⟩
      | bytes _ => exact ⟨_, by unfold evalValue; rfl⟩
      | thisRef => exact ⟨_, by unfold evalValue; rfl⟩
      | refAlias t =>
          simp only [isSafeToDrop, List.contains_iff_mem] at hS
          obtain ⟨w, hw⟩ := lookupRef_of_bound (hB t hS)
          exact ⟨w, by unfold evalValue; rw [hw]; rfl⟩
  | arrayLiteral elems =>
      simp only [isSafeToDrop, List.all_eq_true, List.contains_iff_mem] at hS
      obtain ⟨vs, hvs⟩ := mapM_lookupRef_ok elems (fun x hx => hB x (hS x hx))
      unfold evalValue; rw [hvs]
      simp only [Bind.bind, Except.bind]
      split <;> exact ⟨_, rfl⟩
  | _ => simp [isSafeToDrop] at hS

def coreFam : EvalFam :=
  ⟨evalValue, evalBindings, fun b iv n s cur step => runLoop n b iv s cur step⟩

theorem coreLaws : coreFam.Laws where
  bNil s := by show evalBindings s [] = _; rw [evalBindings.eq_1]
  bCons s nm v src rest := by show evalBindings s _ = _; rw [evalBindings.eq_2]; rfl
  ifT s c t e r h := by show evalValue s _ = _; unfold evalValue; rw [h]; rfl
  ifF s c t e r h := by show evalValue s _ = _; unfold evalValue; rw [h]; rfl
  ifBad s c t e r h := by
    show ∃ err, evalValue s _ = _
    unfold evalValue
    cases hc : lookupRef s c with
    | error err => exact ⟨err, rfl⟩
    | ok cv =>
        cases cv with
        | vBool b => exact absurd hc (h b)
        | _ => exact ⟨_, rfl⟩
  loopEq s n b iv st sp := by show evalValue s _ = _; unfold evalValue; rfl
  run0 b iv s cur step := by show runLoop 0 b iv s cur step = _; unfold runLoop; rfl
  runS b iv n s cur step := by
    show runLoop (n + 1) b iv s cur step = Except.bind (evalBindings _ b) (fun s' => runLoop n b iv _ (cur + step) step)
    rw [runLoop.eq_2]
    dsimp only
    cases evalBindings (s.enterLoopIter iv cur) b <;> rfl
  leafBind s v val s' hNN h :=
    evalValue_bindings_shadow_eq_nonNest v s s' val (isNonNest_noIf hNN) (isNonNest_noLoop hNN) h
  safe B s v hS hB := safe_core B s v hS hB

theorem corePair : PairOK coreFam coreFam where
  L1 := coreLaws
  L2 := coreLaws
  leaf := leaf_of_leafRel coreLaws coreLaws (fun v s1 s2 hNN hP => leafRel_core v s1 s2 hNN hP)

/-! ## Method pairing -/

theorem checkPruneMethodB_spec {m1 m2 : ANFMethod} (h : checkPruneMethodB m1 m2 = true) :
    m1.name = m2.name ∧ m1.params.map (·.name) = m2.params.map (·.name) ∧
    m1.isPublic = m2.isPublic ∧ checkPruneBindingsB [] [] true m1.body m2.body = true := by
  simp only [checkPruneMethodB, Bool.and_eq_true, beq_iff_eq] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2⟩

theorem lookupMethod_pair : ∀ (ms1 ms2 : List ANFMethod) (n : String),
    checkPruneMethodsB ms1 ms2 = true →
    (lookupMethod ms1 n = none ∧ lookupMethod ms2 n = none) ∨
    ∃ m1 m2, lookupMethod ms1 n = some m1 ∧ lookupMethod ms2 n = some m2 ∧
      checkPruneMethodB m1 m2 = true
  | [], [], _, _ => Or.inl ⟨rfl, rfl⟩
  | [], _ :: _, _, h => by simp [checkPruneMethodsB] at h
  | _ :: _, [], _, h => by simp [checkPruneMethodsB] at h
  | m1 :: ms1, m2 :: ms2, n, h => by
      simp only [checkPruneMethodsB, Bool.and_eq_true] at h
      obtain ⟨hm, hrest⟩ := h
      have hname := (checkPruneMethodB_spec hm).1
      unfold lookupMethod
      simp only [List.find?_cons, hname]
      cases (m2.name == n)
      · exact lookupMethod_pair ms1 ms2 n hrest
      · exact Or.inr ⟨m1, m2, rfl, rfl, hm⟩

theorem bindCallArgs_congr {s1 s2 : State} :
    ∀ (args names : List String), (∀ x ∈ args, lookupRef s1 x = lookupRef s2 x) →
      bindCallArgs s1 args names = bindCallArgs s2 args names
  | [], _, _ => by simp [bindCallArgs]
  | _ :: _, [], _ => by simp [bindCallArgs]
  | a :: rargs, p :: rparams, h => by
      unfold bindCallArgs
      rw [h a (by simp), bindCallArgs_congr rargs rparams (fun x hx => h x (by simp [hx]))]

/-! ## Program-aware evaluator (`evalValueP` / `evalBindingsP` / `runLoopP`) -/

theorem evalValueP_eq_core (ms : List ANFMethod) (s : State) (v : ANFValue)
    (hNN : isNonNest v = true) (hNM : ∀ o m a, v ≠ .methodCall o m a) :
    evalValueP ms s v = evalValue s v := by
  cases v <;> first
    | (simp [isNonNest] at hNN; done)
    | exact absurd rfl (hNM _ _ _)
    | (unfold evalValueP evalValue; rfl)
    | (rename_i c; cases c <;> (unfold evalValueP evalValue; rfl))

theorem leafRel_methodCall_P (ms1 ms2 : List ANFMethod) (hms : checkPruneMethodsB ms1 ms2 = true)
    (s1 s2 : State) (o m : String) (a : List String) (hP : PRel (o :: a) s1 s2) :
    LeafRel (evalMethodCall ms1 s1 o m a) (evalMethodCall ms2 s2 o m a) := by
  unfold evalMethodCall
  rcases lookupMethod_pair ms1 ms2 m hms with ⟨h1, h2⟩ | ⟨m1, m2, h1, h2, hc⟩
  · rw [h1, h2]; exact trivial
  · rw [h1, h2]
    obtain ⟨_, hpar, _, hbody⟩ := checkPruneMethodB_spec hc
    dsimp only
    rw [← hpar, ← bindCallArgs_congr a _ (fun x hx => hP.lookupRef_eq (by simp [hx])), ← hP.2.1, ← hP.2.2.2.1]
    refine LeafRel.bind fun bp => ?_
    have hSim := simB corePair m1.body m2.body [] [] true
      { params := bp, props := s1.props, txCtx := s1.txCtx } { params := bp, props := s1.props, txCtx := s1.txCtx }
      hbody (PRel.refl _ _) (BoundIn.nil _)
    cases hE1 : evalBindings { params := bp, props := s1.props, txCtx := s1.txCtx } m1.body with
    | error _ =>
        cases hE2 : evalBindings { params := bp, props := s1.props, txCtx := s1.txCtx } m2.body with
        | error _ => exact trivial
        | ok _ => simp only [coreFam] at hSim; rw [hE1, hE2] at hSim; exact absurd hSim id
    | ok c1 =>
        cases hE2 : evalBindings { params := bp, props := s1.props, txCtx := s1.txCtx } m2.body with
        | error _ => simp only [coreFam] at hSim; rw [hE1, hE2] at hSim; exact absurd hSim id
        | ok c2 =>
            simp only [coreFam] at hSim
            rw [hE1, hE2] at hSim
            obtain ⟨_, hL⟩ := hSim
            obtain ⟨hLast, hAg⟩ := hL rfl
            simp only [Bind.bind, Except.bind]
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
              · exact ⟨rfl, hP.1, hP.2.1, hP.2.2.1, hP.2.2.2.1⟩

def pFam (ms : List ANFMethod) : EvalFam :=
  ⟨evalValueP ms, evalBindingsP ms, fun b iv n s cur step => runLoopP ms n b iv s cur step⟩

theorem pLaws (ms : List ANFMethod) : (pFam ms).Laws where
  bNil s := by show evalBindingsP ms s [] = _; rw [evalBindingsP.eq_1]
  bCons s nm v src rest := by show evalBindingsP ms s _ = _; rw [evalBindingsP.eq_2]; rfl
  ifT s c t e r h := by show evalValueP ms s _ = _; unfold evalValueP; rw [h]; rfl
  ifF s c t e r h := by show evalValueP ms s _ = _; unfold evalValueP; rw [h]; rfl
  ifBad s c t e r h := by
    show ∃ err, evalValueP ms s _ = _
    unfold evalValueP
    cases hc : lookupRef s c with
    | error err => exact ⟨err, rfl⟩
    | ok cv =>
        cases cv with
        | vBool b => exact absurd hc (h b)
        | _ => exact ⟨_, rfl⟩
  loopEq s n b iv st sp := by show evalValueP ms s _ = _; unfold evalValueP; rfl
  run0 b iv s cur step := by show runLoopP ms 0 b iv s cur step = _; unfold runLoopP; rfl
  runS b iv n s cur step := by
    show runLoopP ms (n + 1) b iv s cur step =
      Except.bind (evalBindingsP ms _ b) (fun s' => runLoopP ms n b iv _ (cur + step) step)
    rw [runLoopP.eq_2]
    dsimp only
    cases evalBindingsP ms (s.enterLoopIter iv cur) b <;> rfl
  leafBind s v val s' hNN h :=
    evalValueP_bindings_shadow_eq_nonNest ms v s s' val (isNonNest_noIf hNN) (isNonNest_noLoop hNN) h
  safe B s v hS hB := by
    have hNM : ∀ o m a, v ≠ .methodCall o m a := by
      intro o m a heq; subst heq; simp [isSafeToDrop] at hS
    have hNN : isNonNest v = true := by
      cases v <;> simp_all [isSafeToDrop, isNonNest]
    show ∃ val, evalValueP ms s v = _
    rw [evalValueP_eq_core ms s v hNN hNM]
    exact safe_core B s v hS hB

theorem pPair (ms1 ms2 : List ANFMethod) (hms : checkPruneMethodsB ms1 ms2 = true) :
    PairOK (pFam ms1) (pFam ms2) where
  L1 := pLaws ms1
  L2 := pLaws ms2
  leaf := leaf_of_leafRel (pLaws ms1) (pLaws ms2) (fun v s1 s2 hNN hP => by
    show LeafRel (evalValueP ms1 s1 v) (evalValueP ms2 s2 v)
    by_cases hMC : ∃ o m a, v = .methodCall o m a
    · obtain ⟨o, m, a, rfl⟩ := hMC
      unfold evalValueP
      exact leafRel_methodCall_P ms1 ms2 hms s1 s2 o m a (by simpa [collectRefsFromValue] using hP)
    · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
      rw [evalValueP_eq_core ms1 s1 v hNN hNM, evalValueP_eq_core ms2 s2 v hNN hNM]
      exact leafRel_core v s1 s2 hNN hP)

/-- **Prune soundness for the program-aware evaluator.** -/
theorem evalBindingsP_prune_isSome (ms1 ms2 : List ANFMethod)
    (hms : checkPruneMethodsB ms1 ms2 = true) (bs1 bs2 : List ANFBinding)
    (hb : checkPruneBindingsB [] [] true bs1 bs2 = true) (s : State) :
    (evalBindingsP ms1 s bs1).toOption.isSome = (evalBindingsP ms2 s bs2).toOption.isSome :=
  prune_body_isSome (pPair ms1 ms2 hms) bs1 bs2 s hb

/-! ## Stateful evaluators (`evalValuePSNoCall` / `evalValuePS`) -/

/-- Callee lift: callee-body agreement (`ResB true … []`) plus a continuation that
respects agreeing callee results gives leaf agreement. -/
theorem calleeLift {bs1 bs2 : List ANFBinding} {r1 r2 : EvalResult State}
    (h : ResB true bs1 bs2 [] r1 r2) (k1 k2 : State → EvalResult (Value × State))
    (hk : ∀ c1 c2, PRel [] c1 c2 → lastBindingName? bs1 = lastBindingName? bs2 →
      (∀ ln, lastBindingName? bs2 = some ln → c1.lookupBinding ln = c2.lookupBinding ln) →
      LeafRel (k1 c1) (k2 c2)) :
    LeafRel (r1 >>= k1) (r2 >>= k2) := by
  cases r1 with
  | error _ =>
      cases r2 with
      | error _ => exact trivial
      | ok _ => exact absurd h id
  | ok c1 =>
      cases r2 with
      | error _ => exact absurd h id
      | ok c2 =>
          obtain ⟨hP, hL⟩ := h
          obtain ⟨hLast, hAg⟩ := hL rfl
          exact hk c1 c2 hP hLast hAg

theorem serializeGo_congr {s1 s2 : State} (h : s1.props = s2.props) :
    ∀ (acc : ByteArray) (ps : List ANFProperty),
      serializeStatePropsChecked.go s1 acc ps = serializeStatePropsChecked.go s2 acc ps
  | _, [] => by simp [serializeStatePropsChecked.go]
  | acc, p :: ps => by
      have hl : s1.lookupProp p.name = s2.lookupProp p.name := by
        unfold State.lookupProp; rw [h]
      simp only [serializeStatePropsChecked.go, hl]
      congr 1
      funext enc
      exact serializeGo_congr h _ ps

theorem serializeStatePropsChecked_congr (props : List ANFProperty) {s1 s2 : State}
    (h : s1.props = s2.props) :
    serializeStatePropsChecked props s1 = serializeStatePropsChecked props s2 := by
  unfold serializeStatePropsChecked
  exact serializeGo_congr h _ _

theorem foldl_setProp_rel :
    ∀ (xs : List (String × Value)) (s1 s2 : State),
      s1.params = s2.params → s1.props = s2.props → s1.outputs = s2.outputs → s1.txCtx = s2.txCtx →
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s1).params =
        (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s2).params ∧
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s1).props =
        (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s2).props ∧
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s1).outputs =
        (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s2).outputs ∧
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s1).txCtx =
        (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s2).txCtx
  | [], _, _, h1, h2, h3, h4 => ⟨h1, h2, h3, h4⟩
  | (nm, val) :: rest, s1, s2, h1, h2, h3, h4 => by
      simp only [List.foldl_cons]
      exact foldl_setProp_rel rest _ _ h1 (by simp [State.setProp, h2]) h3 h4

section Stateful

variable (props : List ANFProperty) (uc : Bool) (cp : ByteArray)

/-- Leaves on which the stateful no-call evaluator coincides with the core one. -/
def isCoreLeafNC : ANFValue → Bool
  | .loadParam _ | .loadProp _ | .loadConst _ | .binOp _ _ _ _
  | .assert _ | .updateProp _ _ | .rawScript _ _ _ | .arrayLiteral _ => true
  | _ => false

theorem evalValuePSNoCall_eq_core (s : State) (v : ANFValue) (h : isCoreLeafNC v = true) :
    evalValuePSNoCall props uc cp s v = evalValue s v := by
  cases v <;> simp only [isCoreLeafNC, Bool.false_eq_true] at h <;> first
    | (unfold evalValuePSNoCall evalValue; rfl)
    | (unfold evalValuePSNoCall evalValueP evalValue; rfl)
    | (rename_i c; cases c <;> (unfold evalValuePSNoCall evalValue; rfl))

theorem leafRel_noCall (v : ANFValue) (s1 s2 : State) (hNN : isNonNest v = true)
    (hP : PRel (collectRefsFromValue v) s1 s2) :
    LeafRel (evalValuePSNoCall props uc cp s1 v) (evalValuePSNoCall props uc cp s2 v) := by
  by_cases hC : isCoreLeafNC v = true
  · rw [evalValuePSNoCall_eq_core props uc cp s1 v hC, evalValuePSNoCall_eq_core props uc cp s2 v hC]
    exact leafRel_core v s1 s2 hNN hP
  have okS : ∀ (w : Value), LeafRel (.ok (w, s1)) (.ok (w, s2)) := fun _ => LeafRel.okSame hP
  cases v with
  | ifVal _ _ _ _ => simp [isNonNest] at hNN
  | loop _ _ _ _ _ => simp [isNonNest] at hNN
  | loadParam _ => simp [isCoreLeafNC] at hC
  | loadProp _ => simp [isCoreLeafNC] at hC
  | loadConst _ => simp [isCoreLeafNC] at hC
  | binOp _ _ _ _ => simp [isCoreLeafNC] at hC
  | unaryOp op operand rt =>
      have h1 := hP.lookupRef_eq (x := operand) (by simp [collectRefsFromValue])
      unfold evalValuePSNoCall; rw [← h1]
      exact LeafRel.bind fun _ => LeafRel.bind fun v => okS v
  | assert _ => simp [isCoreLeafNC] at hC
  | updateProp _ _ => simp [isCoreLeafNC] at hC
  | rawScript _ _ _ => simp [isCoreLeafNC] at hC
  | arrayLiteral _ => simp [isCoreLeafNC] at hC
  | call func args =>
      have h1 := hP.mapM_lookupRef_eq args (by intro x hx; simpa [collectRefsFromValue] using hx)
      unfold evalValuePSNoCall; rw [← h1, hP.2.2.2.1]
      refine LeafRel.bind fun _ => LeafRel.bind fun r => ?_
      cases r
      · exact trivial
      · exact okS _
  | methodCall _ _ _ => unfold evalValuePSNoCall; exact trivial
  | getStateScript =>
      unfold evalValuePSNoCall
      rw [serializeStatePropsChecked_congr props hP.2.1]
      exact LeafRel.bind fun _ => okS _
  | checkPreimage pre _ _ =>
      have h1 := hP.lookupRef_eq (x := pre) (by simp [collectRefsFromValue])
      unfold evalValuePSNoCall; simp only [← h1, hP.2.2.2.1]
      refine LeafRel.bind fun w => ?_
      cases w.asBytes? with
      | none => exact trivial
      | some bytes =>
          dsimp only
          by_cases hc : (!Crypto.checkPreimageTx s2.txCtx bytes) = true
          · simp only [hc, ↓reduceIte]; exact okS _
          · simp only [hc, Bool.false_eq_true, ↓reduceIte]
            cases uc
            · simp only [Bool.false_eq_true, ↓reduceIte]; exact okS _
            · simp only [↓reduceIte]; exact LeafRel.bind fun _ => okS _
  | deserializeState pre =>
      have h1 := hP.lookupRef_eq (x := pre) (by simp [collectRefsFromValue])
      unfold evalValuePSNoCall; simp only [← h1]
      refine LeafRel.bind fun w => ?_
      cases w.asBytes? with
      | none => exact trivial
      | some bytes =>
          dsimp only
          refine LeafRel.bind fun decoded => ?_
          have hf := foldl_setProp_rel decoded s1 s2 hP.1 hP.2.1 hP.2.2.1 hP.2.2.2.1
          exact ⟨rfl, hf.1, hf.2.1, hf.2.2.1, hf.2.2.2⟩
  | addOutput sats sv pre =>
      have h1 := hP.lookupRef_eq (x := sats) (by simp [collectRefsFromValue])
      have h2 := hP.mapM_lookupRef_eq sv (by intro x hx; simp [collectRefsFromValue, hx])
      unfold evalValuePSNoCall; simp only [← h1, ← h2]
      refine LeafRel.bind fun satV => LeafRel.bind fun svs => ?_
      cases valueAsNum? satV with
      | none => exact trivial
      | some _ =>
          dsimp only
          exact LeafRel.bind fun _ => LeafRel.bind fun _ =>
            ⟨rfl, hP.1, hP.2.1, by simp [hP.2.2.1], hP.2.2.2.1⟩
  | addRawOutput sats sb =>
      have h1 := hP.lookupRef_eq (x := sats) (by simp [collectRefsFromValue])
      have h2 := hP.lookupRef_eq (x := sb) (by simp [collectRefsFromValue])
      unfold evalValuePSNoCall; simp only [← h1, ← h2]
      refine LeafRel.bind fun satV => LeafRel.bind fun scrV => ?_
      cases valueAsNum? satV <;> cases valueAsBytesNum? scrV
      all_goals first
        | exact trivial
        | (dsimp only
           exact LeafRel.bind fun _ => ⟨rfl, hP.1, hP.2.1, by simp [hP.2.2.1], hP.2.2.2.1⟩)
  | addDataOutput sats sb =>
      have h1 := hP.lookupRef_eq (x := sats) (by simp [collectRefsFromValue])
      have h2 := hP.lookupRef_eq (x := sb) (by simp [collectRefsFromValue])
      unfold evalValuePSNoCall; simp only [← h1, ← h2]
      refine LeafRel.bind fun satV => LeafRel.bind fun scrV => ?_
      cases valueAsNum? satV <;> cases valueAsBytesNum? scrV
      all_goals first
        | exact trivial
        | (dsimp only
           exact LeafRel.bind fun _ => ⟨rfl, hP.1, hP.2.1, by simp [hP.2.2.1], hP.2.2.2.1⟩)

def ncFam : EvalFam :=
  ⟨evalValuePSNoCall props uc cp, evalBindingsPSNoCall props uc cp,
   fun b iv n s cur step => runLoopPSNoCall props uc cp iv b n s cur step⟩

theorem ncLaws : (ncFam props uc cp).Laws where
  bNil s := by show evalBindingsPSNoCall props uc cp s [] = _; rw [evalBindingsPSNoCall.eq_1]
  bCons s nm v src rest := by
    show evalBindingsPSNoCall props uc cp s _ = _; rw [evalBindingsPSNoCall.eq_2]; rfl
  ifT s c t e r h := by show evalValuePSNoCall props uc cp s _ = _; unfold evalValuePSNoCall; rw [h]; rfl
  ifF s c t e r h := by show evalValuePSNoCall props uc cp s _ = _; unfold evalValuePSNoCall; rw [h]; rfl
  ifBad s c t e r h := by
    show ∃ err, evalValuePSNoCall props uc cp s _ = _
    unfold evalValuePSNoCall
    cases hc : lookupRef s c with
    | error err => exact ⟨err, rfl⟩
    | ok cv =>
        cases cv with
        | vBool b => exact absurd hc (h b)
        | _ => exact ⟨_, rfl⟩
  loopEq s n b iv st sp := by show evalValuePSNoCall props uc cp s _ = _; unfold evalValuePSNoCall; rfl
  run0 b iv s cur step := by
    show runLoopPSNoCall props uc cp iv b 0 s cur step = _; rw [runLoopPSNoCall.eq_1]
  runS b iv n s cur step := by
    show runLoopPSNoCall props uc cp iv b (n + 1) s cur step = _; rw [runLoopPSNoCall.eq_2]; rfl
  leafBind s v val s' hNN h :=
    evalValuePSNoCall_bindings_shadow_eq_nonNest props uc cp v s s' val
      (isNonNest_noIf hNN) (isNonNest_noLoop hNN) h
  safe B s v hS hB := by
    have hC : isCoreLeafNC v = true := by
      cases v <;> simp_all [isSafeToDrop, isCoreLeafNC]
    show ∃ val, evalValuePSNoCall props uc cp s v = _
    rw [evalValuePSNoCall_eq_core props uc cp s v hC]
    exact safe_core B s v hS hB

theorem ncPair : PairOK (ncFam props uc cp) (ncFam props uc cp) where
  L1 := ncLaws props uc cp
  L2 := ncLaws props uc cp
  leaf := leaf_of_leafRel (ncLaws props uc cp) (ncLaws props uc cp)
    (fun v s1 s2 hNN hP => leafRel_noCall props uc cp v s1 s2 hNN hP)

theorem evalValuePS_eq_noCall (ms : List ANFMethod) (s : State) (v : ANFValue)
    (hNN : isNonNest v = true) (hNM : ∀ o m a, v ≠ .methodCall o m a) :
    evalValuePS props uc cp ms s v = evalValuePSNoCall props uc cp s v := by
  cases v <;> first
    | (simp [isNonNest] at hNN; done)
    | exact absurd rfl (hNM _ _ _)
    | (unfold evalValuePS evalValuePSNoCall; rfl)
    | (unfold evalValuePS evalValuePSNoCall evalValueP; rfl)
    | (rename_i c; cases c <;> (unfold evalValuePS evalValuePSNoCall; rfl))

theorem leafRel_methodCall_PS (ms1 ms2 : List ANFMethod) (hms : checkPruneMethodsB ms1 ms2 = true)
    (s1 s2 : State) (o m : String) (a : List String) (hP : PRel (o :: a) s1 s2) :
    LeafRel (evalMethodCallPS props uc cp ms1 s1 o m a) (evalMethodCallPS props uc cp ms2 s2 o m a) := by
  unfold evalMethodCallPS
  rcases lookupMethod_pair ms1 ms2 m hms with ⟨h1, h2⟩ | ⟨m1, m2, h1, h2, hc⟩
  · rw [h1, h2]; exact trivial
  · rw [h1, h2]
    obtain ⟨_, hpar, _, hbody⟩ := checkPruneMethodB_spec hc
    dsimp only
    rw [← hpar, ← bindCallArgs_congr a _ (fun x hx => hP.lookupRef_eq (by simp [hx])),
      lookupParam_congr hP "txPreimage", ← hP.2.1, ← hP.2.2.1, ← hP.2.2.2.1]
    refine LeafRel.bind fun bp => ?_
    refine calleeLift (simB (ncPair props uc cp) m1.body m2.body [] [] true _ _ hbody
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
      · refine ⟨rfl, hP.1, ?_, hPc.2.2.1, rfl⟩
        simp only [hPc.2.1]

def psFam (ms : List ANFMethod) : EvalFam :=
  ⟨evalValuePS props uc cp ms, evalBindingsPS props uc cp ms,
   fun b iv n s cur step => runLoopPS props uc cp ms iv b n s cur step⟩

theorem psLaws (ms : List ANFMethod) : (psFam props uc cp ms).Laws where
  bNil s := by show evalBindingsPS props uc cp ms s [] = _; rw [evalBindingsPS.eq_1]
  bCons s nm v src rest := by
    show evalBindingsPS props uc cp ms s _ = _; rw [evalBindingsPS.eq_2]; rfl
  ifT s c t e r h := by show evalValuePS props uc cp ms s _ = _; unfold evalValuePS; rw [h]; rfl
  ifF s c t e r h := by show evalValuePS props uc cp ms s _ = _; unfold evalValuePS; rw [h]; rfl
  ifBad s c t e r h := by
    show ∃ err, evalValuePS props uc cp ms s _ = _
    unfold evalValuePS
    cases hc : lookupRef s c with
    | error err => exact ⟨err, rfl⟩
    | ok cv =>
        cases cv with
        | vBool b => exact absurd hc (h b)
        | _ => exact ⟨_, rfl⟩
  loopEq s n b iv st sp := by show evalValuePS props uc cp ms s _ = _; unfold evalValuePS; rfl
  run0 b iv s cur step := by
    show runLoopPS props uc cp ms iv b 0 s cur step = _; rw [runLoopPS.eq_1]
  runS b iv n s cur step := by
    show runLoopPS props uc cp ms iv b (n + 1) s cur step = _; rw [runLoopPS.eq_2]; rfl
  leafBind s v val s' hNN h :=
    evalValuePS_bindings_shadow_eq_nonNest props uc cp ms v s s' val
      (isNonNest_noIf hNN) (isNonNest_noLoop hNN) h
  safe B s v hS hB := by
    have hNM : ∀ o m a, v ≠ .methodCall o m a := by
      intro o m a heq; subst heq; simp [isSafeToDrop] at hS
    have hNN : isNonNest v = true := by
      cases v <;> simp_all [isSafeToDrop, isNonNest]
    show ∃ val, evalValuePS props uc cp ms s v = _
    rw [evalValuePS_eq_noCall props uc cp ms s v hNN hNM]
    exact (ncLaws props uc cp).safe B s v hS hB

theorem psPair (ms1 ms2 : List ANFMethod) (hms : checkPruneMethodsB ms1 ms2 = true) :
    PairOK (psFam props uc cp ms1) (psFam props uc cp ms2) where
  L1 := psLaws props uc cp ms1
  L2 := psLaws props uc cp ms2
  leaf := leaf_of_leafRel (psLaws props uc cp ms1) (psLaws props uc cp ms2) (fun v s1 s2 hNN hP => by
    show LeafRel (evalValuePS props uc cp ms1 s1 v) (evalValuePS props uc cp ms2 s2 v)
    by_cases hMC : ∃ o m a, v = .methodCall o m a
    · obtain ⟨o, m, a, rfl⟩ := hMC
      unfold evalValuePS
      exact leafRel_methodCall_PS props uc cp ms1 ms2 hms s1 s2 o m a
        (by simpa [collectRefsFromValue] using hP)
    · have hNM : ∀ o m a, v ≠ .methodCall o m a := fun o m a heq => hMC ⟨o, m, a, heq⟩
      rw [evalValuePS_eq_noCall props uc cp ms1 s1 v hNN hNM,
        evalValuePS_eq_noCall props uc cp ms2 s2 v hNN hNM]
      exact leafRel_noCall props uc cp v s1 s2 hNN hP)

/-- **Prune soundness for the stateful program-aware evaluator.** -/
theorem evalBindingsPS_prune_isSome (ms1 ms2 : List ANFMethod)
    (hms : checkPruneMethodsB ms1 ms2 = true) (bs1 bs2 : List ANFBinding)
    (hb : checkPruneBindingsB [] [] true bs1 bs2 = true) (s : State) :
    (evalBindingsPS props uc cp ms1 s bs1).toOption.isSome =
      (evalBindingsPS props uc cp ms2 s bs2).toOption.isSome :=
  prune_body_isSome (psPair props uc cp ms1 ms2 hms) bs1 bs2 s hb

end Stateful

end ConstantFold
end RunarVerification.ANF
