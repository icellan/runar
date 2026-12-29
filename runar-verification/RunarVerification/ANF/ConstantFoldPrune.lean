import RunarVerification.ANF.ConstantFoldProof

/-!
# Soundness of Fold-Orphan Pruning (`ConstantFoldPrune`)

`foldConstantsAndPrune` deletes bindings that folding orphaned (`dce.ts`
`eliminateDeadBindingsAmong` + `pruneNestedOrphans`). The decidable checker
`checkPruneProgB` certifies, structurally, that the pruned program differs from
the folded one only by deleting bindings that are

* pure **and total** in the current scope (`isSafeToDrop`: literal loads, `@this`,
  `@ref:` aliases / `array_literal`s whose operands are already bound), and
* never read afterwards (and never the observed last binding of an `if` arm or
  method body).

This module proves that whenever the checker accepts, evaluation of the original
and the pruned bodies **both fail or both succeed**, with identical values for
every observed result (the `if` value, a private method's return value) and
identical `params` / `props` / `outputs`. Since `acceptAgrees` only observes
success, that is exactly what the end-to-end fold-ON theorems need.

## Structure

The four ANF evaluators (`evalBindings`, `evalBindingsP`, `evalBindingsPSNoCall`,
`evalBindingsPS`) share the same sequencing / `if` / `loop` skeleton and differ
only in their leaf arms. The simulation is therefore proved ONCE, for an abstract
`EvalFam` satisfying `EvalFam.Laws` (the skeleton equations), parameterised by a
leaf-congruence hypothesis; each evaluator then only discharges its laws and its
leaves.

Zero axioms, zero `sorry`, zero `native_decide`.
-/

namespace RunarVerification.ANF
namespace ConstantFold

open RunarVerification.ANF
open RunarVerification.ANF.Eval

/-! ## Part A: Agreement relations -/

private theorem contains_eq_of_count_eq {xs ys : List String} {x : String}
    (h : xs.count x = ys.count x) : xs.contains x = ys.contains x := by
  have h1 : (xs.contains x = true) ↔ 0 < xs.count x := by
    rw [List.contains_iff_mem, List.count_pos_iff]
  have h2 : (ys.contains x = true) ↔ 0 < ys.count x := by
    rw [List.contains_iff_mem, List.count_pos_iff]
  cases hx : xs.contains x <;> cases hy : ys.contains x
  · rfl
  · exfalso
    have hPos : 0 < ys.count x := h2.mp hy
    rw [← h] at hPos
    have hT := h1.mpr hPos
    rw [hx] at hT; cases hT
  · exfalso
    have hPos : 0 < xs.count x := h1.mp hx
    rw [h] at hPos
    have hT := h2.mpr hPos
    rw [hy] at hT; cases hT
  · rfl

private theorem count_filter_ne_self (xs : List String) (nm : String) :
    (xs.filter (· != nm)).count nm = 0 := by
  rw [List.count_eq_zero]
  simp

private theorem count_filter_ne_other (xs : List String) (nm x : String) (hne : x ≠ nm) :
    (xs.filter (· != nm)).count x = xs.count x := by
  induction xs with
  | nil => rfl
  | cons a as ih =>
      by_cases ha : a = nm
      · subst ha
        have hne2 : (a == x) = false := beq_false_of_ne (Ne.symm hne)
        simp [List.count_cons, hne2, ih]
      · have hne1 : (a != nm) = true := bne_iff_ne.mpr ha
        simp [hne1, List.count_cons, ih]

/-- `s1` and `s2` agree on everything except possibly bindings, and agree on the
bindings and active loop-iterator shadowing multiplicity of names in `N`. -/
def PRel (N : List String) (s1 s2 : State) : Prop :=
  s1.params = s2.params ∧ s1.props = s2.props ∧ s1.outputs = s2.outputs ∧
  s1.txCtx = s2.txCtx ∧
  ∀ x ∈ N, s1.lookupBinding x = s2.lookupBinding x ∧
    s1.shadowedIters.count x = s2.shadowedIters.count x

theorem PRel.refl (N : List String) (s : State) : PRel N s s :=
  ⟨rfl, rfl, rfl, rfl, fun _ _ => ⟨rfl, rfl⟩⟩

theorem PRel.mono {N M : List String} {s1 s2 : State} (h : PRel N s1 s2)
    (hsub : ∀ x ∈ M, x ∈ N) : PRel M s1 s2 :=
  ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, fun x hx => h.2.2.2.2 x (hsub x hx)⟩

theorem PRel.lookupRef_eq {N : List String} {s1 s2 : State} (h : PRel N s1 s2)
    {x : String} (hx : x ∈ N) : lookupRef s1 x = lookupRef s2 x := by
  have ⟨hb, hc⟩ := h.2.2.2.2 x hx
  have hs := contains_eq_of_count_eq hc
  unfold lookupRef State.resolveRef State.lookupParam State.lookupProp
  rw [hb, hs, h.1, h.2.1]

theorem PRel.mapM_lookupRef_eq {N : List String} {s1 s2 : State} (h : PRel N s1 s2) :
    ∀ (xs : List String), (∀ x ∈ xs, x ∈ N) →
      xs.mapM (lookupRef s1) = xs.mapM (lookupRef s2)
  | [], _ => rfl
  | x :: xs, hx => by
      simp only [List.mapM_cons]
      rw [h.lookupRef_eq (hx x (by simp)),
        h.mapM_lookupRef_eq xs (fun y hy => hx y (by simp [hy]))]

theorem PRel.addBoth {N : List String} {s1 s2 : State} (h : PRel N s1 s2)
    (nm : String) (v1 v2 : Value) (hv : nm ∈ N → v1 = v2) :
    PRel N (s1.addBinding nm v1) (s2.addBinding nm v2) := by
  refine ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, fun x hx => ?_⟩
  rw [lookupBinding_addBinding, lookupBinding_addBinding]
  by_cases hnx : nm = x
  · subst hnx
    exact ⟨by simp [hv hx], by
      show (s1.shadowedIters.filter (· != nm)).count nm = (s2.shadowedIters.filter (· != nm)).count nm
      rw [count_filter_ne_self, count_filter_ne_self]⟩
  · have hb : (nm == x) = false := beq_false_of_ne hnx
    have hne : x ≠ nm := Ne.symm hnx
    simp only [hb, Bool.false_eq_true, ↓reduceIte]
    refine ⟨(h.2.2.2.2 x hx).1, ?_⟩
    show (s1.shadowedIters.filter (· != nm)).count x = (s2.shadowedIters.filter (· != nm)).count x
    rw [count_filter_ne_other _ nm x hne, count_filter_ne_other _ nm x hne]
    exact (h.2.2.2.2 x hx).2

theorem PRel.addLeft {N : List String} {s1 s2 : State} (h : PRel N s1 s2)
    (nm : String) (v : Value) (hn : nm ∉ N) : PRel N (s1.addBinding nm v) s2 := by
  refine ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, fun x hx => ?_⟩
  rw [lookupBinding_addBinding]
  have hne : nm ≠ x := fun heq => hn (heq ▸ hx)
  have hb : (nm == x) = false := beq_false_of_ne hne
  simp only [hb, Bool.false_eq_true, ↓reduceIte]
  refine ⟨(h.2.2.2.2 x hx).1, ?_⟩
  show (s1.shadowedIters.filter (· != nm)).count x = s2.shadowedIters.count x
  rw [count_filter_ne_other _ nm x (Ne.symm hne)]
  exact (h.2.2.2.2 x hx).2

theorem PRel.enterLoopIter {N : List String} {s1 s2 : State} (h : PRel N s1 s2)
    (iv : String) (cur : Int) :
    PRel N (s1.enterLoopIter iv cur) (s2.enterLoopIter iv cur) := by
  refine ⟨by show (iv, .vBigint cur) :: s1.params = (iv, .vBigint cur) :: s2.params; rw [h.1],
    h.2.1, h.2.2.1, h.2.2.2.1, fun x hx => ?_⟩
  refine ⟨(h.2.2.2.2 x hx).1, ?_⟩
  show (iv :: s1.shadowedIters).count x = (iv :: s2.shadowedIters).count x
  simp only [List.count_cons, (h.2.2.2.2 x hx).2]

theorem PRel.exitLoopIter {N : List String} {s1 s2 : State} (h : PRel N s1 s2)
    (iv : String) :
    PRel N (s1.exitLoopIter iv) (s2.exitLoopIter iv) := by
  refine ⟨by show s1.params.filter (·.fst != iv) = s2.params.filter (·.fst != iv); rw [h.1],
    h.2.1, h.2.2.1, h.2.2.2.1, fun x hx => ?_⟩
  refine ⟨(h.2.2.2.2 x hx).1, ?_⟩
  show (s1.shadowedIters.erase iv).count x = (s2.shadowedIters.erase iv).count x
  rw [List.count_erase, List.count_erase, (h.2.2.2.2 x hx).2]

/-- Every name in `B` is bound in `s.bindings`. -/
def BoundIn (B : List String) (s : State) : Prop :=
  ∀ x ∈ B, (s.lookupBinding x).isSome = true

theorem BoundIn.nil (s : State) : BoundIn [] s := fun _ h => by cases h

theorem BoundIn.of_prefix {B : List String} {s s' : State} (h : BoundIn B s)
    (pre : List (String × Value)) (hp : s'.bindings = pre ++ s.bindings) :
    BoundIn B s' := by
  intro x hx
  have hs := h x hx
  unfold State.lookupBinding at hs ⊢
  rw [hp, List.find?_append]
  cases hf : List.find? (fun p => p.fst == x) s.bindings with
  | none => simp [hf] at hs
  | some q => cases List.find? (fun p => p.fst == x) pre <;> simp

theorem BoundIn.cons {B : List String} {s : State} (h : BoundIn B s)
    (nm : String) (v : Value) : BoundIn (nm :: B) (s.addBinding nm v) := by
  intro x hx
  rw [lookupBinding_addBinding]
  by_cases hnx : nm = x
  · subst hnx; simp
  · have hb : (nm == x) = false := beq_false_of_ne hnx
    simp only [hb, Bool.false_eq_true, ↓reduceIte]
    rcases List.mem_cons.mp hx with h' | h'
    · exact absurd h'.symm hnx
    · exact h x h'

theorem BoundIn.of_bindings_eq {B : List String} {s s' : State} (h : BoundIn B s)
    (hb : s'.bindings = s.bindings) : BoundIn B s' :=
  h.of_prefix [] (by simpa using hb)

/-! ## Part B: Abstract evaluator families -/

theorem bindOk {α β : Type} {e : EvalResult α} {f : α → EvalResult β} {b : β}
    (h : Except.bind e f = .ok b) : ∃ a, e = .ok a ∧ f a = .ok b := by
  cases e with
  | error _ => cases h
  | ok a => exact ⟨a, rfl, h⟩

/-- Value of an `if` arm: the arm's last binding (or the condition literal). -/
def ifValOf (bs : List ANFBinding) (dflt : Bool) (s' : State) : Value :=
  match bs.getLast? with
  | some b => (s'.lookupBinding b.name).getD (.vBool dflt)
  | none => .vBool dflt

/-- The `if`-arm continuation shared by all evaluators. -/
def ifRes (bs : List ANFBinding) (dflt : Bool) (s' : State) : EvalResult (Value × State) :=
  match bs.getLast? with
  | some b =>
      match s'.lookupBinding b.name with
      | some v => .ok (v, s')
      | none => .ok (.vBool dflt, s')
  | none => .ok (.vBool dflt, s')

theorem ifRes_eq (bs : List ANFBinding) (d : Bool) (s' : State) :
    ifRes bs d s' = .ok (ifValOf bs d s', s') := by
  unfold ifRes ifValOf
  cases bs.getLast? with
  | none => rfl
  | some b =>
      simp only []
      cases h2 : s'.lookupBinding b.name <;> simp

theorem ifValOf_agree {t1 t2 : List ANFBinding} {d : Bool} {s1 s2 : State}
    (hLast : lastBindingName? t1 = lastBindingName? t2)
    (hAg : ∀ ln, lastBindingName? t2 = some ln → s1.lookupBinding ln = s2.lookupBinding ln) :
    ifValOf t1 d s1 = ifValOf t2 d s2 := by
  unfold ifValOf
  unfold lastBindingName? at hLast hAg
  cases h1 : t1.getLast? <;> cases h2 : t2.getLast? <;> simp [h1, h2] at hLast hAg ⊢
  rw [hLast, hAg]

/-- An evaluator family: a value evaluator, a binding-list evaluator, and a loop
runner (`runL body iterVar count state cur step`). -/
structure EvalFam where
  evV : State → ANFValue → EvalResult (Value × State)
  evB : State → List ANFBinding → EvalResult State
  runL : List ANFBinding → String → Nat → State → Int → Int → EvalResult State

/-- The skeleton equations every ANF evaluator satisfies, plus the two leaf facts
the simulation needs (leaves leave `bindings` alone; safe-to-drop leaves succeed
without touching the state). -/
structure EvalFam.Laws (F : EvalFam) : Prop where
  bNil : ∀ s, F.evB s [] = .ok s
  bCons : ∀ s nm v src rest, F.evB s (.mk nm v src :: rest) =
    Except.bind (F.evV s v) (fun p => F.evB (p.2.addBinding nm p.1) rest)
  ifT : ∀ s c t e r, lookupRef s c = .ok (.vBool true) →
    F.evV s (.ifVal c t e r) = Except.bind (F.evB s t) (ifRes t true)
  ifF : ∀ s c t e r, lookupRef s c = .ok (.vBool false) →
    F.evV s (.ifVal c t e r) = Except.bind (F.evB s e) (ifRes e false)
  ifBad : ∀ s c t e r, (∀ b, lookupRef s c ≠ .ok (.vBool b)) →
    ∃ err, F.evV s (.ifVal c t e r) = .error err
  loopEq : ∀ s n b iv st sp, F.evV s (.loop n b iv st sp) =
    Except.bind (F.runL b iv n s st sp) (fun s' => .ok (.vBool true, s'))
  run0 : ∀ b iv s cur step, F.runL b iv 0 s cur step = .ok s
  runS : ∀ b iv n s cur step, F.runL b iv (n + 1) s cur step =
    Except.bind (F.evB (s.enterLoopIter iv cur) b)
      (fun s' => F.runL b iv n (s'.exitLoopIter iv) (cur + step) step)
  leafBind : ∀ s v val s', isNonNest v = true → F.evV s v = .ok (val, s') →
    s'.bindings = s.bindings ∧ s'.shadowedIters = s.shadowedIters
  safe : ∀ B s v, isSafeToDrop B v = true → BoundIn B s → ∃ val, F.evV s v = .ok (val, s)

section Prefix

variable {F : EvalFam} (L : F.Laws)
include L

/-- Loop runs only prepend bindings. -/
theorem runL_prefix (b : List ANFBinding) (iv : String)
    (hB : ∀ s s', F.evB s b = .ok s' → ∃ pre, s'.bindings = pre ++ s.bindings) :
    ∀ (n : Nat) (s s' : State) (cur step : Int),
      F.runL b iv n s cur step = .ok s' → ∃ pre, s'.bindings = pre ++ s.bindings
  | 0, s, s', _, _, h => by
      rw [L.run0] at h; injection h with h; subst h; exact ⟨[], rfl⟩
  | n + 1, s, s', cur, step, h => by
      rw [L.runS] at h
      obtain ⟨s1, h1, h2⟩ := bindOk h
      obtain ⟨p1, hp1⟩ := hB _ _ h1
      obtain ⟨p2, hp2⟩ := runL_prefix b iv hB n _ s' _ _ h2
      refine ⟨p2 ++ p1, ?_⟩
      rw [hp2]
      show p2 ++ s1.bindings = p2 ++ p1 ++ s.bindings
      rw [hp1]; simp [State.enterLoopIter]

mutual

/-- Value evaluation only prepends bindings. -/
theorem evV_prefix : ∀ (v : ANFValue) (s s' : State) (val : Value),
    F.evV s v = .ok (val, s') → ∃ pre, s'.bindings = pre ++ s.bindings
  | .ifVal c t e r, s, s', val, h => by
      by_cases hT : lookupRef s c = .ok (.vBool true)
      · rw [L.ifT s c t e r hT] at h
        obtain ⟨st, h1, h2⟩ := bindOk h
        rw [ifRes_eq] at h2
        injection h2 with h2
        rw [← (Prod.mk.inj h2).2]
        exact evB_prefix t s st h1
      · by_cases hF : lookupRef s c = .ok (.vBool false)
        · rw [L.ifF s c t e r hF] at h
          obtain ⟨se, h1, h2⟩ := bindOk h
          rw [ifRes_eq] at h2
          injection h2 with h2
          rw [← (Prod.mk.inj h2).2]
          exact evB_prefix e s se h1
        · have hBad : ∀ b, lookupRef s c ≠ .ok (.vBool b) := by
            intro b; cases b <;> assumption
          obtain ⟨err, he⟩ := L.ifBad s c t e r hBad
          rw [he] at h; cases h
  | .loop n b iv st sp, s, s', val, h => by
      rw [L.loopEq] at h
      obtain ⟨sl, h1, h2⟩ := bindOk h
      have hs : sl = s' := by injection h2 with h2; exact (Prod.mk.inj h2).2
      subst hs
      exact runL_prefix L b iv (fun s0 s0' h0 => evB_prefix b s0 s0' h0) n s sl st sp h1
  | .loadParam _, s, s', val, h | .loadProp _, s, s', val, h | .loadConst _, s, s', val, h
  | .binOp _ _ _ _, s, s', val, h | .unaryOp _ _ _, s, s', val, h | .call _ _, s, s', val, h
  | .methodCall _ _ _, s, s', val, h | .assert _, s, s', val, h
  | .updateProp _ _, s, s', val, h | .getStateScript, s, s', val, h
  | .checkPreimage _ _ _, s, s', val, h | .deserializeState _, s, s', val, h
  | .addOutput _ _ _, s, s', val, h | .addRawOutput _ _, s, s', val, h
  | .addDataOutput _ _, s, s', val, h | .arrayLiteral _, s, s', val, h
  | .rawScript _ _ _, s, s', val, h =>
      ⟨[], by rw [(L.leafBind s _ val s' rfl h).1]; rfl⟩

/-- Binding-list evaluation only prepends bindings. -/
theorem evB_prefix : ∀ (bs : List ANFBinding) (s s' : State),
    F.evB s bs = .ok s' → ∃ pre, s'.bindings = pre ++ s.bindings
  | [], s, s', h => by
      rw [L.bNil] at h; injection h with h; subst h; exact ⟨[], rfl⟩
  | .mk nm v src :: rest, s, s', h => by
      rw [L.bCons] at h
      obtain ⟨⟨val, s1⟩, h1, h2⟩ := bindOk h
      obtain ⟨p1, hp1⟩ := evV_prefix v s s1 val h1
      obtain ⟨p2, hp2⟩ := evB_prefix rest _ s' h2
      refine ⟨p2 ++ (nm, val) :: p1, ?_⟩
      rw [hp2]
      show p2 ++ ((nm, val) :: s1.bindings) = _
      rw [hp1]; simp

end

end Prefix

/-! ## Part C: The generic simulation -/

/-- Result relation for a value evaluation: both fail, or both succeed with
agreeing states and (when observed) equal values. -/
def ResV (needV : Bool) (N : List String) :
    EvalResult (Value × State) → EvalResult (Value × State) → Prop
  | .ok (v1, s1), .ok (v2, s2) => (needV = true → v1 = v2) ∧ PRel N s1 s2
  | .error _, .error _ => True
  | _, _ => False

/-- Result relation for a binding-list evaluation. With `needLast`, the two
lists have the same last binding name and the final states agree on it. -/
def ResB (needLast : Bool) (bs1 bs2 : List ANFBinding) (N : List String) :
    EvalResult State → EvalResult State → Prop
  | .ok s1, .ok s2 =>
      PRel N s1 s2 ∧
      (needLast = true → lastBindingName? bs1 = lastBindingName? bs2 ∧
        ∀ ln, lastBindingName? bs2 = some ln → s1.lookupBinding ln = s2.lookupBinding ln)
  | .error _, .error _ => True
  | _, _ => False

theorem ResB.isSome_eq {nl : Bool} {bs1 bs2 : List ANFBinding} {N : List String}
    {r1 r2 : EvalResult State} (h : ResB nl bs1 bs2 N r1 r2) :
    r1.toOption.isSome = r2.toOption.isSome := by
  cases r1 <;> cases r2 <;> simp_all [ResB, Except.toOption]

theorem ResV.weaken {N : List String} {r1 r2 : EvalResult (Value × State)}
    (h : ResV true N r1 r2) (nV : Bool) : ResV nV N r1 r2 := by
  cases r1 with
  | error _ => cases r2 <;> simp_all [ResV]
  | ok q1 =>
      cases r2 with
      | error _ => simp_all [ResV]
      | ok q2 =>
          obtain ⟨_, _⟩ := q1; obtain ⟨_, _⟩ := q2
          simp only [ResV] at h ⊢
          exact ⟨fun _ => by simpa using h.1, h.2⟩

/-- A pair of evaluator families (original program, pruned program) whose leaf
arms agree on agreeing states. -/
structure PairOK (F1 F2 : EvalFam) : Prop where
  L1 : F1.Laws
  L2 : F2.Laws
  leaf : ∀ v N s1 s2, isNonNest v = true → PRel (collectRefsFromValue v ++ N) s1 s2 →
    ResV true N (F1.evV s1 v) (F2.evV s2 v)

/-! ### Checker inversion lemmas -/

theorem checkPruneBindingsB_cons_nil (B R : List String) (nl : Bool) (nm : String)
    (v : ANFValue) (src : Option SourceLoc) (rest : List ANFBinding) :
    checkPruneBindingsB B R nl (.mk nm v src :: rest) [] =
      (isSafeToDrop B v && !((collectRefsFromBindings [] ++ R).contains nm)
        && !(nl && rest.isEmpty) && checkPruneBindingsB (nm :: B) R nl rest []) := by
  first | rfl | (rw [checkPruneBindingsB]; rfl) | simp [checkPruneBindingsB]

@[simp] theorem BindingVariant.beq_true_iff (a b : BindingVariant) : (a == b) = true ↔ a = b := by
  cases a <;> cases b <;> simp <;> decide

theorem checkPruneBindingsB_true_nil :
    ∀ (bs : List ANFBinding) (B R : List String),
      checkPruneBindingsB B R true bs [] = true → bs = []
  | [], _, _, _ => rfl
  | .mk nm v src :: rest, B, R, h => by
      rw [checkPruneBindingsB_cons_nil] at h
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨_, _⟩, hNE⟩, hRec⟩ := h
      have := checkPruneBindingsB_true_nil rest _ _ hRec
      subst this
      simp at hNE

theorem nonNestValEq_isNonNest {v1 v2 : ANFValue} (h : nonNestValEq v1 v2 = true) :
    isNonNest v1 = true := by
  cases v1 <;> simp only [isNonNest] <;> cases v2 <;> simp [nonNestValEq] at h

theorem nonNestValEq_sound {v1 v2 : ANFValue} (h : nonNestValEq v1 v2 = true) : v1 = v2 := by
  unfold nonNestValEq at h
  split at h
  all_goals first
    | (cases h; done)
    | (try simp only [Bool.and_eq_true, beq_iff_eq, BindingVariant.beq_true_iff] at h
       first
        | (subst_vars; rfl)
        | (obtain ⟨h1, h2⟩ := h; subst_vars; rfl)
        | (obtain ⟨⟨h1, h2⟩, h3⟩ := h; subst_vars; rfl)
        | (obtain ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ := h; subst_vars; rfl)
        | (rename_i a b; exact congrArg ANFValue.loadConst (constValEq_sound h))
        | (rename_i b1 i1 o1 b2 i2 o2
           obtain ⟨⟨h1, h2⟩, h3⟩ := h
           subst h2 h3
           cases b1; cases b2
           simp only at h1; subst h1; rfl))

theorem checkPruneValB_nonNest {B RA : List String} {nV : Bool} {v1 v2 : ANFValue}
    (hNN : isNonNest v1 = true) (h : checkPruneValB B nV RA v1 v2 = true) :
    nonNestValEq v1 v2 = true := by
  unfold checkPruneValB at h
  split at h
  · simp [isNonNest] at hNN
  · simp [isNonNest] at hNN
  · exact h

/-- The `if`-arm lift: arm agreement ⇒ `if`-value agreement. -/
theorem resV_of_arm {nV : Bool} {t1 t2 : List ANFBinding} {RA : List String} {d : Bool}
    {r1 r2 : EvalResult State} (h : ResB nV t1 t2 RA r1 r2) :
    ResV nV RA (Except.bind r1 (ifRes t1 d)) (Except.bind r2 (ifRes t2 d)) := by
  cases r1 with
  | error _ => cases r2 <;> simp_all [ResB, ResV, Except.bind]
  | ok st1 =>
      cases r2 with
      | error _ => simp_all [ResB]
      | ok st2 =>
          simp only [ResB] at h
          simp only [Except.bind, ifRes_eq, ResV]
          refine ⟨fun hn => ?_, h.1⟩
          obtain ⟨hL, hA⟩ := h.2 hn
          exact ifValOf_agree hL hA

theorem ResB.lift_keep {B' R : List String} {nl : Bool} {nm : String}
    {v1 v2 : ANFValue} {src1 src2 : Option SourceLoc}
    {rest1 rest2 : List ANFBinding} {s1' s2' : State} {val1 val2 : Value}
    {r1 r2 : EvalResult State}
    (hCheck : checkPruneBindingsB B' R nl rest1 rest2 = true)
    (hR : ResB nl rest1 rest2 R r1 r2)
    (hr1 : rest1 = [] → r1 = .ok (s1'.addBinding nm val1))
    (hr2 : rest2 = [] → r2 = .ok (s2'.addBinding nm val2))
    (hVal : (nl && rest2.isEmpty) = true → val1 = val2) :
    ResB nl (.mk nm v1 src1 :: rest1) (.mk nm v2 src2 :: rest2) R r1 r2 := by
  cases r1 with
  | error _ => cases r2 <;> simp_all [ResB]
  | ok t1 =>
      cases r2 with
      | error _ => simp_all [ResB]
      | ok t2 =>
          simp only [ResB] at hR ⊢
          refine ⟨hR.1, fun hnl => ?_⟩
          subst hnl
          cases rest1 with
          | nil =>
              cases rest2 with
              | nil =>
                  have e1 := hr1 rfl; have e2 := hr2 rfl
                  injection e1 with e1; injection e2 with e2
                  subst e1 e2
                  have hv := hVal (by simp)
                  subst hv
                  refine ⟨rfl, fun ln hln => ?_⟩
                  simp only [lastBindingName?, List.getLast?_singleton, Option.map_some,
                    Option.some.injEq, ANFBinding.name] at hln
                  subst hln
                  simp [lookupBinding_addBinding]
              | cons b2 rest2' => simp [checkPruneBindingsB] at hCheck
          | cons b1 rest1' =>
              cases rest2 with
              | nil =>
                  have := checkPruneBindingsB_true_nil _ _ _ hCheck
                  cases this
              | cons b2 rest2' =>
                  obtain ⟨hL, hA⟩ := hR.2 rfl
                  have k1 : lastBindingName? (ANFBinding.mk nm v1 src1 :: b1 :: rest1') =
                      lastBindingName? (b1 :: rest1') := by
                    simp [lastBindingName?, List.getLast?_cons_cons]
                  have k2 : lastBindingName? (ANFBinding.mk nm v2 src2 :: b2 :: rest2') =
                      lastBindingName? (b2 :: rest2') := by
                    simp [lastBindingName?, List.getLast?_cons_cons]
                  rw [k1, k2]
                  exact ⟨hL, hA⟩

theorem ResB.lift_drop {R : List String} {nl : Bool} {b1 : ANFBinding}
    {rest1 bs2 : List ANFBinding} {r1 r2 : EvalResult State}
    (hR : ResB nl rest1 bs2 R r1 r2) (hNE : (nl && rest1.isEmpty) = false) :
    ResB nl (b1 :: rest1) bs2 R r1 r2 := by
  cases r1 with
  | error _ => cases r2 <;> simp_all [ResB]
  | ok t1 =>
      cases r2 with
      | error _ => simp_all [ResB]
      | ok t2 =>
          simp only [ResB] at hR ⊢
          refine ⟨hR.1, fun hnl => ?_⟩
          subst hnl
          cases rest1 with
          | nil => simp at hNE
          | cons b rest1' =>
              have k1 : lastBindingName? (b1 :: b :: rest1') = lastBindingName? (b :: rest1') := by
                simp [lastBindingName?, List.getLast?_cons_cons]
              rw [k1]
              exact hR.2 rfl

section Sim

variable {F1 F2 : EvalFam} (P : PairOK F1 F2)
include P

theorem simV_leaf (v1 v2 : ANFValue) (B : List String) (nV : Bool) (RA : List String)
    (s1 s2 : State) (hNN : isNonNest v1 = true) (h : checkPruneValB B nV RA v1 v2 = true)
    (hP : PRel (collectRefsFromValue v2 ++ RA) s1 s2) :
    ResV nV RA (F1.evV s1 v1) (F2.evV s2 v2) := by
  have hEq := nonNestValEq_sound (checkPruneValB_nonNest hNN h)
  subst hEq
  exact (P.leaf v1 RA s1 s2 hNN hP).weaken nV

/-- Loop simulation, by induction on the iteration count. -/
theorem simLoop (b1 b2 : List ANFBinding) (iv : String) (sp : Int) (B N : List String)
    (hN : ∀ x ∈ collectRefsFromBindings b2, x ∈ N)
    (hBody : ∀ s1 s2, PRel (collectRefsFromBindings b2 ++ N) s1 s2 → BoundIn B s1 →
      ResB false b1 b2 N (F1.evB s1 b1) (F2.evB s2 b2)) :
    ∀ (n : Nat) (s1 s2 : State) (cur : Int), PRel N s1 s2 → BoundIn B s1 →
      ResB false [] [] N (F1.runL b1 iv n s1 cur sp) (F2.runL b2 iv n s2 cur sp)
  | 0, s1, s2, _, hP, _ => by
      rw [P.L1.run0, P.L2.run0]
      exact ⟨hP, fun h => by cases h⟩
  | n + 1, s1, s2, cur, hP, hB => by
      rw [P.L1.runS, P.L2.runS]
      have hPw := hP.enterLoopIter iv cur
      have hBw : BoundIn B (s1.enterLoopIter iv cur) :=
        hB.of_bindings_eq rfl
      have hR := hBody _ _ (hPw.mono (by
        intro x hx
        rcases List.mem_append.mp hx with h | h
        · exact hN x h
        · exact h)) hBw
      cases hE1 : F1.evB (s1.enterLoopIter iv cur) b1 with
      | error _ =>
          cases hE2 : F2.evB (s2.enterLoopIter iv cur) b2 with
          | error _ => simp [Except.bind, ResB]
          | ok _ => rw [hE1, hE2] at hR; simp [ResB] at hR
      | ok st1 =>
          cases hE2 : F2.evB (s2.enterLoopIter iv cur) b2 with
          | error _ => rw [hE1, hE2] at hR; simp [ResB] at hR
          | ok st2 =>
              rw [hE1, hE2] at hR
              simp only [Except.bind]
              have hP' := hR.1.exitLoopIter iv
              obtain ⟨pre, hpre⟩ := evB_prefix P.L1 b1 _ st1 hE1
              have hB' : BoundIn B (st1.exitLoopIter iv) :=
                (hBw.of_prefix pre hpre).of_bindings_eq rfl
              exact simLoop b1 b2 iv sp B N hN hBody n _ _ (cur + sp) hP' hB'

mutual

/-- **Generic prune simulation (binding lists).** -/
theorem simB : ∀ (bs1 bs2 : List ANFBinding) (B R : List String) (nl : Bool) (s1 s2 : State),
    checkPruneBindingsB B R nl bs1 bs2 = true →
    PRel (collectRefsFromBindings bs2 ++ R) s1 s2 → BoundIn B s1 →
    ResB nl bs1 bs2 R (F1.evB s1 bs1) (F2.evB s2 bs2)
  | [], [], B, R, nl, s1, s2, _, hP, _ => by
      rw [P.L1.bNil, P.L2.bNil]
      refine ⟨by simpa [collectRefsFromBindings] using hP, fun _ => ⟨rfl, fun ln h => ?_⟩⟩
      simp [lastBindingName?] at h
  | [], _ :: _, _, _, _, _, _, h, _, _ => by simp [checkPruneBindingsB] at h
  | .mk nm1 v1 src1 :: rest1, bs2, B, R, nl, s1, s2, h, hP, hB => by
      unfold checkPruneBindingsB at h
      rw [Bool.or_eq_true] at h
      rcases h with hK | hD
      · -- kept binding
        match bs2, hK, hP with
        | [], hK, _ => simp at hK
        | .mk nm2 v2 src2 :: rest2, hK, hP =>
          simp only [Bool.and_eq_true, beq_iff_eq] at hK
          obtain ⟨⟨hnm, hV⟩, hRec⟩ := hK
          subst hnm
          have hPV : PRel (collectRefsFromValue v2 ++ (collectRefsFromBindings rest2 ++ R)) s1 s2 :=
            hP.mono (by intro x hx; simpa [collectRefsFromBindings, List.append_assoc] using hx)
          have hSV := simV v1 v2 B _ _ s1 s2 hV hPV hB
          rw [P.L1.bCons, P.L2.bCons]
          cases hE1 : F1.evV s1 v1 with
          | error _ =>
              cases hE2 : F2.evV s2 v2 with
              | error _ => simp [Except.bind, ResB]
              | ok _ => rw [hE1, hE2] at hSV; simp [ResV] at hSV
          | ok q1 =>
              cases hE2 : F2.evV s2 v2 with
              | error _ => rw [hE1, hE2] at hSV; simp [ResV] at hSV
              | ok q2 =>
                  obtain ⟨val1, s1'⟩ := q1
                  obtain ⟨val2, s2'⟩ := q2
                  rw [hE1, hE2] at hSV
                  simp only [ResV] at hSV
                  obtain ⟨hVal, hP'⟩ := hSV
                  simp only [Except.bind]
                  have hP'' : PRel (collectRefsFromBindings rest2 ++ R)
                      (s1'.addBinding nm1 val1) (s2'.addBinding nm1 val2) :=
                    hP'.addBoth nm1 val1 val2 (fun hm => hVal (by
                      simp only [Bool.or_eq_true]
                      exact Or.inr (List.contains_iff_mem.mpr hm)))
                  obtain ⟨pre, hpre⟩ := evV_prefix P.L1 v1 s1 s1' val1 hE1
                  have hB' : BoundIn (nm1 :: B) (s1'.addBinding nm1 val1) :=
                    (hB.of_prefix pre hpre).cons nm1 val1
                  have hR := simB rest1 rest2 (nm1 :: B) R nl _ _ hRec hP'' hB'
                  refine ResB.lift_keep (s1' := s1') (s2' := s2') (val1 := val1) (val2 := val2) hRec hR ?_ ?_ ?_
                  · intro h0; subst h0; rw [P.L1.bNil]
                  · intro h0; subst h0; rw [P.L2.bNil]
                  · intro hn; exact hVal (by simp only [Bool.or_eq_true]; exact Or.inl hn)
      · -- dropped binding
        simp only [Bool.and_eq_true, Bool.not_eq_true'] at hD
        obtain ⟨⟨⟨hSafe, hNotRef⟩, hNE⟩, hRec⟩ := hD
        obtain ⟨val, hEv⟩ := P.L1.safe B s1 v1 hSafe hB
        rw [P.L1.bCons, hEv]
        simp only [Except.bind]
        have hP' : PRel (collectRefsFromBindings bs2 ++ R) (s1.addBinding nm1 val) s2 :=
          hP.addLeft nm1 val (by
            intro hm
            have := List.contains_iff_mem.mpr hm
            rw [this] at hNotRef; cases hNotRef)
        have hB' : BoundIn (nm1 :: B) (s1.addBinding nm1 val) := hB.cons nm1 val
        exact ResB.lift_drop (simB rest1 bs2 (nm1 :: B) R nl _ _ hRec hP' hB') hNE

/-- **Generic prune simulation (values).** -/
theorem simV : ∀ (v1 v2 : ANFValue) (B : List String) (nV : Bool) (RA : List String)
    (s1 s2 : State),
    checkPruneValB B nV RA v1 v2 = true →
    PRel (collectRefsFromValue v2 ++ RA) s1 s2 → BoundIn B s1 →
    ResV nV RA (F1.evV s1 v1) (F2.evV s2 v2)
  | .ifVal c1 t1 e1 res1, v2, B, nV, RA, s1, s2, h, hP, hB => by
      cases v2 with
      | ifVal c2 t2 e2 res2 =>
          simp only [checkPruneValB, Bool.and_eq_true, beq_iff_eq] at h
          obtain ⟨⟨⟨hc, _⟩, hT⟩, hE⟩ := h
          subst hc
          have hcEq : lookupRef s1 c1 = lookupRef s2 c1 :=
            hP.lookupRef_eq (by simp [collectRefsFromValue])
          have hPT : PRel (collectRefsFromBindings t2 ++ RA) s1 s2 :=
            hP.mono (by
              intro x hx
              simp only [collectRefsFromValue, List.mem_append, List.mem_cons] at hx ⊢
              rcases hx with h | h <;> simp [h])
          have hPE : PRel (collectRefsFromBindings e2 ++ RA) s1 s2 :=
            hP.mono (by
              intro x hx
              simp only [collectRefsFromValue, List.mem_append, List.mem_cons] at hx ⊢
              rcases hx with h | h <;> simp [h])
          by_cases hTr : lookupRef s1 c1 = .ok (.vBool true)
          · rw [P.L1.ifT _ _ _ _ _ hTr, P.L2.ifT _ _ _ _ _ (hcEq ▸ hTr)]
            exact resV_of_arm (simB t1 t2 B RA nV s1 s2 hT hPT hB)
          · by_cases hFa : lookupRef s1 c1 = .ok (.vBool false)
            · rw [P.L1.ifF _ _ _ _ _ hFa, P.L2.ifF _ _ _ _ _ (hcEq ▸ hFa)]
              exact resV_of_arm (simB e1 e2 B RA nV s1 s2 hE hPE hB)
            · have hBad1 : ∀ b, lookupRef s1 c1 ≠ .ok (.vBool b) := by
                intro b; cases b <;> assumption
              have hBad2 : ∀ b, lookupRef s2 c1 ≠ .ok (.vBool b) := by
                intro b; rw [← hcEq]; exact hBad1 b
              obtain ⟨_, he1⟩ := P.L1.ifBad s1 c1 t1 e1 res1 hBad1
              obtain ⟨_, he2⟩ := P.L2.ifBad s2 c1 t2 e2 res2 hBad2
              rw [he1, he2]; trivial
      | _ => simp [checkPruneValB, nonNestValEq] at h
  | .loop n1 b1 iv1 st1 sp1, v2, B, nV, RA, s1, s2, h, hP, hB => by
      cases v2 with
      | loop n2 b2 iv2 st2 sp2 =>
          simp only [checkPruneValB, Bool.and_eq_true, beq_iff_eq] at h
          obtain ⟨⟨⟨⟨hn, hiv⟩, hst⟩, hsp⟩, hBody⟩ := h
          subst hn hiv hst hsp
          rw [P.L1.loopEq, P.L2.loopEq]
          have hRun := simLoop P b1 b2 iv1 sp1 B (collectRefsFromBindings b2 ++ RA)
            (by intro x hx; simp [hx])
            (fun s1 s2 hP hB => simB b1 b2 B (collectRefsFromBindings b2 ++ RA) false s1 s2 hBody hP hB)
            n1 s1 s2 st1 (by simpa [collectRefsFromValue] using hP) hB
          cases hR1 : F1.runL b1 iv1 n1 s1 st1 sp1 with
          | error _ =>
              cases hR2 : F2.runL b2 iv1 n1 s2 st1 sp1 with
              | error _ => simp [Except.bind, ResV]
              | ok _ => rw [hR1, hR2] at hRun; simp [ResB] at hRun
          | ok t1 =>
              cases hR2 : F2.runL b2 iv1 n1 s2 st1 sp1 with
              | error _ => rw [hR1, hR2] at hRun; simp [ResB] at hRun
              | ok t2 =>
                  rw [hR1, hR2] at hRun
                  simp only [ResB] at hRun
                  simp only [Except.bind, ResV]
                  exact ⟨by simp, hRun.1.mono (by intro x hx; simp [hx])⟩
      | _ => simp [checkPruneValB, nonNestValEq] at h
  | .loadParam _, v2, B, nV, RA, s1, s2, h, hP, _ | .loadProp _, v2, B, nV, RA, s1, s2, h, hP, _
  | .loadConst _, v2, B, nV, RA, s1, s2, h, hP, _ | .binOp _ _ _ _, v2, B, nV, RA, s1, s2, h, hP, _
  | .unaryOp _ _ _, v2, B, nV, RA, s1, s2, h, hP, _ | .call _ _, v2, B, nV, RA, s1, s2, h, hP, _
  | .methodCall _ _ _, v2, B, nV, RA, s1, s2, h, hP, _ | .assert _, v2, B, nV, RA, s1, s2, h, hP, _
  | .updateProp _ _, v2, B, nV, RA, s1, s2, h, hP, _
  | .getStateScript, v2, B, nV, RA, s1, s2, h, hP, _
  | .checkPreimage _ _ _, v2, B, nV, RA, s1, s2, h, hP, _
  | .deserializeState _, v2, B, nV, RA, s1, s2, h, hP, _
  | .addOutput _ _ _, v2, B, nV, RA, s1, s2, h, hP, _
  | .addRawOutput _ _, v2, B, nV, RA, s1, s2, h, hP, _
  | .addDataOutput _ _, v2, B, nV, RA, s1, s2, h, hP, _
  | .arrayLiteral _, v2, B, nV, RA, s1, s2, h, hP, _
  | .rawScript _ _ _, v2, B, nV, RA, s1, s2, h, hP, _ =>
      simV_leaf P _ v2 B nV RA s1 s2 rfl h hP

end

/-- **Generic prune soundness for a whole method body.** If the checker accepts
`bs1 ↦ bs2` with an observed last binding, then from any common entry state both
bodies fail or both succeed (and agree on the last binding). -/
theorem prune_body_isSome (bs1 bs2 : List ANFBinding) (s : State)
    (h : checkPruneBindingsB [] [] true bs1 bs2 = true) :
    (F1.evB s bs1).toOption.isSome = (F2.evB s bs2).toOption.isSome :=
  (simB P bs1 bs2 [] [] true s s h (PRel.refl _ s) (BoundIn.nil s)).isSome_eq

end Sim

end ConstantFold
end RunarVerification.ANF
