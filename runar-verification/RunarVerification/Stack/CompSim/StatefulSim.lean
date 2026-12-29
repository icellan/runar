import RunarVerification.Stack.CompSim.StatefulOutputs
import RunarVerification.Stack.CompSim.Step
import RunarVerification.Stack.CompSim.PureBuiltins

/-!
# Compositional Simulation — Stateful ANF → Structured Stack (`StatefulSim`)

Wave 3a compositional simulation layer for single-method `StatefulSmartContract`
methods. Relates `ANF.Eval.evalBindingsPS` to structured `Stack.Eval.runOps`
(via `structureFlatIfs`) using a clean 5-tag slot invariant (`STag`: `.bind`,
`.param`, `.prop`, `.codePart`, `.dead`).

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Lower (StackMap)

/-! ## 1. Five-Tag Stateful Invariant (`STag`, `StatefulInv`, `PropsInv`) -/

inductive STag where
  | bind
  | param
  | prop
  | codePart
  | dead
  deriving DecidableEq, Repr

def propDefaultVal (p : ANFProperty) : Value :=
  match p.initialValue with
  | some (.int i)   => .vBigint i
  | some (.bool b)  => .vBool b
  | some (.bytes b) => .vBytes b
  | _               => .vBigint 0

/-- Per-slot runtime correspondence between `(sm, tags)` and `(anf, stk)`
(independent of `stk.altstack`, so `bringToTop` works even while `OP_TOALTSTACK`
holds transient values inside `computeStateOutput`). -/
structure StatefulInv (codePart : ByteArray) (sm : StackMap) (tags : List STag)
    (anf : ANF.Eval.State) (stk : StackState) : Prop where
  lenEq : stk.stack.length = sm.length
  tagsLenEq : tags.length = sm.length
  slotEq : ∀ (i : Nat) (nm : String),
    sm[i]? = some (some nm) →
    match tags[i]? with
    | some .bind     => stk.stack[i]? = anf.lookupBinding nm
    | some .param    => stk.stack[i]? = anf.lookupParam nm
    | some .prop     => stk.stack[i]? = anf.lookupProp nm
    | some .codePart => nm = "_codePart" ∧ stk.stack[i]? = some (.vBytes codePart)
    | _              => True
  txCtxEq : anf.txCtx = stk.preimage := by rfl

/-- Property table consistency: every readonly property and every mutable
property still in `untouched` holds `propDefaultVal` in `anf.props`. -/
def PropsInv (props : List ANFProperty) (untouched : List String)
    (anf : ANF.Eval.State) : Prop :=
  ∀ p ∈ props,
    (p.readonly = true ∨ p.name ∈ untouched) →
    anf.lookupProp p.name = some (propDefaultVal p)

def TypedBind (γB : List (String × ValType)) (anf : ANF.Eval.State) : Prop :=
  ∀ (nm : String) (t : ValType),
    lookupType γB nm = some t →
    ∃ v, anf.lookupBinding nm = some v ∧ anf.shadowedIters.contains nm = false ∧ valMatchesType v t

def TypedParam (γP : List (String × ValType)) (anf : ANF.Eval.State) : Prop :=
  ∀ (nm : String) (t : ValType),
    lookupType γP nm = some t →
    ∃ v, anf.lookupParam nm = some v ∧ valMatchesType v t

def TypedProp (γProp : List (String × ValType)) (anf : ANF.Eval.State) : Prop :=
  ∀ (nm : String) (t : ValType),
    lookupType γProp nm = some t →
    ∃ v, anf.lookupProp nm = some v ∧ valMatchesType v t

structure SStateInv (props : List ANFProperty) (codePart : ByteArray)
    (γP γProp : List (String × ValType))
    (sm : StackMap) (tags : List STag) (untouched : List String)
    (γB : List (String × ValType))
    (anf : ANF.Eval.State) (stk : StackState) : Prop where
  stkInv : StatefulInv codePart sm tags anf stk
  altEmpty : stk.altstack = []
  propsInv : PropsInv props untouched anf
  tBind : TypedBind γB anf
  tParam : TypedParam γP anf
  tProp : TypedProp γProp anf

/-! ## 2. Tag Masking, Environment & StackMap Operations -/

def maskBindTags : StackMap → List STag → String → List STag
  | [], [], _ => []
  | some s :: sm, .bind :: ts, bn =>
      (if s == bn then .dead else .bind) :: maskBindTags sm ts bn
  | _ :: sm, t :: ts, bn => t :: maskBindTags sm ts bn
  | _, ts, _ => ts

def maskPropTags : StackMap → List STag → String → List STag
  | [], [], _ => []
  | some s :: sm, .prop :: ts, pn =>
      (if s == pn then .dead else .prop) :: maskPropTags sm ts pn
  | _ :: sm, t :: ts, pn => t :: maskPropTags sm ts pn
  | _, ts, _ => ts

def maskPropsTags : StackMap → List STag → List String → List STag
  | _, ts, [] => ts
  | sm, ts, pn :: pns => maskPropsTags sm (maskPropTags sm ts pn) pns

def bringToTopSTags (tags : List STag) (d : Nat) (consume : Bool) : List STag :=
  match tags[d]? with
  | some t => t :: (if consume then tags.eraseIdx d else tags)
  | none   => .dead :: tags

def removePropTagAux (propName : String) : StackMap → List STag → List STag
  | [], ts => ts
  | _, [] => []
  | x :: xs, t :: ts =>
      if x = some propName then ts
      else t :: removePropTagAux propName xs ts

theorem length_maskBindTags : ∀ (sm : StackMap) (ts : List STag) (bn : String),
    ts.length = sm.length → (maskBindTags sm ts bn).length = sm.length
  | [], [], _, _ => rfl
  | [], _ :: _, _, h => by simp at h
  | _ :: _, [], _, h => by simp at h
  | x :: sm, t :: ts, bn, h => by
      have h' : ts.length = sm.length := by simp at h; exact h
      cases x <;> cases t <;> simp [maskBindTags, length_maskBindTags sm ts bn h']

theorem getElem?_maskBindTags : ∀ (sm : StackMap) (ts : List STag) (bn : String) (i : Nat),
    ts.length = sm.length →
    (maskBindTags sm ts bn)[i]? =
      match sm[i]?, ts[i]? with
      | some (some s), some .bind => some (if s == bn then .dead else .bind)
      | _, some t => some t
      | _, none => none
  | [], [], _, i, _ => by simp [maskBindTags]
  | [], _ :: _, _, _, h => by simp at h
  | _ :: _, [], _, _, h => by simp at h
  | x :: sm, t :: ts, bn, 0, _ => by
      cases x <;> cases t <;> simp [maskBindTags]
  | x :: sm, t :: ts, bn, i + 1, h => by
      have h' : ts.length = sm.length := by simp at h; exact h
      cases x <;> cases t <;>
        simp [maskBindTags, getElem?_maskBindTags sm ts bn i h']

theorem length_maskPropTags : ∀ (sm : StackMap) (ts : List STag) (pn : String),
    ts.length = sm.length → (maskPropTags sm ts pn).length = sm.length
  | [], [], _, _ => rfl
  | [], _ :: _, _, h => by simp at h
  | _ :: _, [], _, h => by simp at h
  | x :: sm, t :: ts, pn, h => by
      have h' : ts.length = sm.length := by simp at h; exact h
      cases x <;> cases t <;> simp [maskPropTags, length_maskPropTags sm ts pn h']

theorem getElem?_maskPropTags : ∀ (sm : StackMap) (ts : List STag) (pn : String) (i : Nat),
    ts.length = sm.length →
    (maskPropTags sm ts pn)[i]? =
      match sm[i]?, ts[i]? with
      | some (some s), some .prop => some (if s == pn then .dead else .prop)
      | _, some t => some t
      | _, none => none
  | [], [], _, i, _ => by simp [maskPropTags]
  | [], _ :: _, _, _, h => by simp at h
  | _ :: _, [], _, _, h => by simp at h
  | x :: sm, t :: ts, pn, 0, _ => by
      cases x <;> cases t <;> simp [maskPropTags]
  | x :: sm, t :: ts, pn, i + 1, h => by
      have h' : ts.length = sm.length := by simp at h; exact h
      cases x <;> cases t <;>
        simp [maskPropTags, getElem?_maskPropTags sm ts pn i h']

theorem lookupBinding_addBinding_self (anf : ANF.Eval.State) (bn : String) (v : Value) :
    (anf.addBinding bn v).lookupBinding bn = some v := by
  simp [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding]

theorem lookupBinding_addBinding_ne (anf : ANF.Eval.State) (bn nm : String) (v : Value)
    (hNe : nm ≠ bn) :
    (anf.addBinding bn v).lookupBinding nm = anf.lookupBinding nm := by
  have hb : (bn == nm) = false := beq_false_of_ne (Ne.symm hNe)
  simp [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding, hb]

theorem lookupProp_setProp_self (anf : ANF.Eval.State) (pn : String) (v : Value) :
    (anf.setProp pn v).lookupProp pn = some v := by
  simp [ANF.Eval.State.setProp, ANF.Eval.State.lookupProp]

theorem lookupProp_setProp_ne (anf : ANF.Eval.State) (pn nm : String) (v : Value)
    (hNe : nm ≠ pn) :
    (anf.setProp pn v).lookupProp nm = anf.lookupProp nm := by
  have hb : (pn == nm) = false := beq_false_of_ne (Ne.symm hNe)
  simp only [ANF.Eval.State.setProp, ANF.Eval.State.lookupProp, List.find?_cons, hb]
  congr 1
  induction anf.props with
  | nil => rfl
  | cons p rest ih =>
      rcases p with ⟨k, val⟩
      by_cases hk : k = pn
      · subst hk
        have hkm : (k == nm) = false := beq_false_of_ne (Ne.symm hNe)
        simp [hkm, ih]
      · have hne : (k != pn) = true := bne_iff_ne.mpr hk
        simp only [List.filter_cons, hne, ↓reduceIte, List.find?_cons]
        by_cases hkm : k = nm
        · subst hkm; simp
        · have hbf : (k == nm) = false := beq_false_of_ne hkm
          simp [hbf, ih]

theorem lookupRef_of_lookupBinding {anf : ANF.Eval.State} {nm : String} {v : Value}
    (h : anf.lookupBinding nm = some v) (hSh : anf.shadowedIters.contains nm = false) :
    ANF.Eval.lookupRef anf nm = .ok v := by
  unfold ANF.Eval.lookupRef ANF.Eval.State.resolveRef
  rw [hSh]; simp [h]

theorem typedBind_addBinding {γB : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedBind γB anf) (bn : String) (v : Value) (t : ValType) (hM : valMatchesType v t) :
    TypedBind ((bn, t) :: γB) (anf.addBinding bn v) := by
  intro nm tn hLk
  unfold lookupType at hLk
  simp only [List.find?_cons] at hLk
  by_cases hEq : bn = nm
  · subst hEq
    simp only [beq_self_eq_true, Option.map_some, Option.some.injEq] at hLk
    subst hLk
    exact ⟨v, lookupBinding_addBinding_self anf bn v,
      ANF.Eval.State.shadowedIters_contains_addBinding_self anf bn v, hM⟩
  · have hb : (bn == nm) = false := beq_false_of_ne hEq
    simp only [hb] at hLk
    obtain ⟨v0, hv0, hsh0, hm0⟩ := hT nm tn hLk
    exact ⟨v0, by rw [lookupBinding_addBinding_ne anf bn nm v (Ne.symm hEq)]; exact hv0,
      by rw [ANF.Eval.State.shadowedIters_contains_addBinding_ne anf bn nm v (Ne.symm hEq)]; exact hsh0, hm0⟩

theorem typedBind_addBinding_untyped {γB : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedBind γB anf) (bn : String) (v : Value) :
    TypedBind (γB.filter (fun p => p.1 != bn)) (anf.addBinding bn v) := by
  intro nm tn hLk
  have hNe : nm ≠ bn := by
    intro hEq; subst hEq
    unfold lookupType at hLk
    cases hF : (γB.filter (fun p => p.1 != nm)).find? (fun p => p.1 == nm) with
    | none => simp [hF] at hLk
    | some kv =>
        have hMem := List.mem_of_find?_eq_some hF
        have hEqK : kv.1 = nm := beq_iff_eq.mp (by simpa using List.find?_some hF)
        simp only [List.mem_filter, bne_iff_ne] at hMem
        exact hMem.2 hEqK
  have hOrig : lookupType γB nm = some tn := by
    clear hT
    unfold lookupType at hLk ⊢
    induction γB with
    | nil => simp at hLk
    | cons p rest ih =>
        rcases p with ⟨k, tk⟩
        by_cases hk : k = bn
        · subst hk
          have hb : (k == nm) = false := beq_false_of_ne (Ne.symm hNe)
          simp only [List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hLk
          simp only [List.find?_cons, hb]
          exact ih hLk
        · have hbn : (k != bn) = true := bne_iff_ne.mpr hk
          simp only [List.filter_cons, hbn, ↓reduceIte, List.find?_cons] at hLk ⊢
          by_cases hkm : k = nm
          · subst hkm; simp at hLk ⊢; exact hLk
          · have hb : (k == nm) = false := beq_false_of_ne hkm
            simp only [hb] at hLk ⊢
            exact ih hLk
  obtain ⟨v0, hv0, hsh0, hm0⟩ := hT nm tn hOrig
  exact ⟨v0, by rw [lookupBinding_addBinding_ne anf bn nm v hNe]; exact hv0,
    by rw [ANF.Eval.State.shadowedIters_contains_addBinding_ne anf bn nm v hNe]; exact hsh0, hm0⟩

theorem typedBind_enterLoopIter {γB : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedBind γB anf) (iterVar : String) (cur : Int) :
    TypedBind (γB.filter (fun p => p.1 != iterVar)) (anf.enterLoopIter iterVar cur) := by
  intro nm tn hLk
  have hNe : nm ≠ iterVar := by
    intro hEq; subst hEq
    unfold lookupType at hLk
    cases hF : (γB.filter (fun p => p.1 != nm)).find? (fun p => p.1 == nm) with
    | none => simp [hF] at hLk
    | some kv =>
        have hMem := List.mem_of_find?_eq_some hF
        have hEqK : kv.1 = nm := beq_iff_eq.mp (by simpa using List.find?_some hF)
        simp only [List.mem_filter, bne_iff_ne] at hMem
        exact hMem.2 hEqK
  have hOrig : lookupType γB nm = some tn := by
    clear hT; unfold lookupType at hLk ⊢
    induction γB with
    | nil => simp at hLk
    | cons p rest ih =>
        rcases p with ⟨k, tk⟩
        by_cases hk : k = iterVar
        · subst hk
          have hb : (k == nm) = false := beq_false_of_ne (Ne.symm hNe)
          simp only [List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hLk
          simp only [List.find?_cons, hb]; exact ih hLk
        · have hbn : (k != iterVar) = true := bne_iff_ne.mpr hk
          simp only [List.filter_cons, hbn, ↓reduceIte, List.find?_cons] at hLk ⊢
          by_cases hkm : k = nm
          · subst hkm; simp at hLk ⊢; exact hLk
          · have hb : (k == nm) = false := beq_false_of_ne hkm
            simp only [hb] at hLk ⊢; exact ih hLk
  obtain ⟨v0, hv0, hsh0, hm0⟩ := hT nm tn hOrig
  exact ⟨v0, hv0, by rw [ANF.Eval.State.shadowedIters_contains_enterLoopIter_ne anf iterVar nm cur hNe]; exact hsh0, hm0⟩

theorem typedBind_exitLoopIter {γB : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedBind γB anf) (iterVar : String) :
    TypedBind (γB.filter (fun p => p.1 != iterVar)) (anf.exitLoopIter iterVar) := by
  intro nm tn hLk
  have hNe : nm ≠ iterVar := by
    intro hEq; subst hEq
    unfold lookupType at hLk
    cases hF : (γB.filter (fun p => p.1 != nm)).find? (fun p => p.1 == nm) with
    | none => simp [hF] at hLk
    | some kv =>
        have hMem := List.mem_of_find?_eq_some hF
        have hEqK : kv.1 = nm := beq_iff_eq.mp (by simpa using List.find?_some hF)
        simp only [List.mem_filter, bne_iff_ne] at hMem
        exact hMem.2 hEqK
  have hOrig : lookupType γB nm = some tn := by
    clear hT; unfold lookupType at hLk ⊢
    induction γB with
    | nil => simp at hLk
    | cons p rest ih =>
        rcases p with ⟨k, tk⟩
        by_cases hk : k = iterVar
        · subst hk
          have hb : (k == nm) = false := beq_false_of_ne (Ne.symm hNe)
          simp only [List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at hLk
          simp only [List.find?_cons, hb]; exact ih hLk
        · have hbn : (k != iterVar) = true := bne_iff_ne.mpr hk
          simp only [List.filter_cons, hbn, ↓reduceIte, List.find?_cons] at hLk ⊢
          by_cases hkm : k = nm
          · subst hkm; simp at hLk ⊢; exact hLk
          · have hb : (k == nm) = false := beq_false_of_ne hkm
            simp only [hb] at hLk ⊢; exact ih hLk
  obtain ⟨v0, hv0, hsh0, hm0⟩ := hT nm tn hOrig
  exact ⟨v0, hv0, by rw [ANF.Eval.State.shadowedIters_contains_exitLoopIter_ne anf iterVar nm hNe]; exact hsh0, hm0⟩

theorem typedProp_setProp {γProp : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedProp γProp anf) (pn : String) (v : Value) (t : ValType)
    (hPt : lookupType γProp pn = some t) (hM : valMatchesType v t) :
    TypedProp γProp (anf.setProp pn v) := by
  intro nm tn hLk
  by_cases hEq : nm = pn
  · subst hEq
    rw [hPt] at hLk; injection hLk with ht; subst ht
    exact ⟨v, lookupProp_setProp_self anf nm v, hM⟩
  · obtain ⟨v0, hv0, hm0⟩ := hT nm tn hLk
    exact ⟨v0, by rw [lookupProp_setProp_ne anf pn nm v hEq]; exact hv0, hm0⟩

theorem propsInv_setProp {props : List ANFProperty} {untouched : List String}
    {anf : ANF.Eval.State} (hP : PropsInv props untouched anf)
    (pn : String) (v : Value)
    (hNotRo : ∀ p ∈ props, p.readonly = true → p.name ≠ pn) :
    PropsInv props (untouched.filter (· != pn)) (anf.setProp pn v) := by
  intro p hp hCond
  have hNe : p.name ≠ pn := by
    rcases hCond with hRo | hU
    · exact hNotRo p hp hRo
    · simp only [List.mem_filter, bne_iff_ne] at hU; exact hU.2
  rw [lookupProp_setProp_ne anf pn p.name v hNe]
  apply hP p hp
  rcases hCond with hRo | hU
  · exact Or.inl hRo
  · simp only [List.mem_filter] at hU; exact Or.inr hU.1

theorem statefulInv_addBinding_only {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (bn : String) (v : Value) :
    StatefulInv cp sm (maskBindTags sm tags bn) (anf.addBinding bn v) stk where
  lenEq := hInv.lenEq
  tagsLenEq := length_maskBindTags sm tags bn hInv.tagsLenEq
  slotEq := by
    intro i nm hGet
    rw [getElem?_maskBindTags sm tags bn i hInv.tagsLenEq, hGet]
    cases hT : tags[i]? with
    | none => trivial
    | some t =>
        cases t with
        | dead => trivial
        | param => have hs := hInv.slotEq i nm hGet; rw [hT] at hs; exact hs
        | prop => have hs := hInv.slotEq i nm hGet; rw [hT] at hs; exact hs
        | codePart => have hs := hInv.slotEq i nm hGet; rw [hT] at hs; exact hs
        | bind =>
            by_cases hEq : nm = bn
            · subst hEq; simp
            · have hb : (nm == bn) = false := beq_false_of_ne hEq
              simp only [hb, Bool.false_eq_true, ↓reduceIte]
              have hs := hInv.slotEq i nm hGet; rw [hT] at hs
              rw [lookupBinding_addBinding_ne anf bn nm v hEq]
              exact hs
  txCtxEq := hInv.txCtxEq

theorem statefulInv_setProp_only {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (pn : String) (v : Value) :
    StatefulInv cp sm (maskPropTags sm tags pn) (anf.setProp pn v) stk where
  lenEq := hInv.lenEq
  tagsLenEq := length_maskPropTags sm tags pn hInv.tagsLenEq
  slotEq := by
    intro i nm hGet
    rw [getElem?_maskPropTags sm tags pn i hInv.tagsLenEq, hGet]
    cases hT : tags[i]? with
    | none => trivial
    | some t =>
        cases t with
        | dead => trivial
        | bind => have hs := hInv.slotEq i nm hGet; rw [hT] at hs; exact hs
        | param => have hs := hInv.slotEq i nm hGet; rw [hT] at hs; exact hs
        | codePart => have hs := hInv.slotEq i nm hGet; rw [hT] at hs; exact hs
        | prop =>
            by_cases hEq : nm = pn
            · subst hEq; simp
            · have hb : (nm == pn) = false := beq_false_of_ne hEq
              simp only [hb, Bool.false_eq_true, ↓reduceIte]
              have hs := hInv.slotEq i nm hGet; rw [hT] at hs
              rw [lookupProp_setProp_ne anf pn nm v hEq]
              exact hs
  txCtxEq := hInv.txCtxEq

theorem statefulInv_push {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (nm : String) (tg : STag) (v : Value)
    (hTop : match tg with
      | .bind => some v = anf.lookupBinding nm
      | .param => some v = anf.lookupParam nm
      | .prop => some v = anf.lookupProp nm
      | .codePart => nm = "_codePart" ∧ some v = some (.vBytes cp)
      | .dead => True) :
    StatefulInv cp (sm.push nm) (tg :: tags) anf (stk.push v) where
  lenEq := by simp [StackMap.push, StackState.push, hInv.lenEq]
  tagsLenEq := by simp [StackMap.push, hInv.tagsLenEq]
  slotEq := by
    intro i n hi
    cases i with
    | zero =>
        simp only [StackMap.push, List.getElem?_cons_zero, Option.some.injEq] at hi
        subst hi
        cases tg with
        | dead => trivial
        | _ => simp only [StackState.push, List.getElem?_cons_zero]; exact hTop
    | succ j =>
        exact hInv.slotEq j n hi
  txCtxEq := hInv.txCtxEq

theorem statefulInv_push_bind {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (bn : String) (v : Value) :
    StatefulInv cp (sm.push bn) (.bind :: maskBindTags sm tags bn)
      (anf.addBinding bn v) (stk.push v) :=
  statefulInv_push (statefulInv_addBinding_only hInv bn v) bn .bind v
    (lookupBinding_addBinding_self anf bn v).symm

theorem statefulInv_push_dead {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (nm : String) (v : Value) :
    StatefulInv cp (sm.push nm) (.dead :: tags) anf (stk.push v) :=
  statefulInv_push hInv nm .dead v trivial

theorem statefulInv_popN {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (k : Nat) :
    StatefulInv cp (sm.popN k) (tags.drop k) anf { stk with stack := stk.stack.drop k } where
  lenEq := by simp [stackMap_popN_eq_drop, hInv.lenEq]
  tagsLenEq := by simp [stackMap_popN_eq_drop, hInv.tagsLenEq]
  slotEq := by
    intro i nm hi
    rw [stackMap_popN_eq_drop] at hi
    simp only [List.getElem?_drop] at hi ⊢
    exact hInv.slotEq (k + i) nm hi
  txCtxEq := hInv.txCtxEq

theorem statefulInv_withAlt {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (alt' : List Value) :
    StatefulInv cp sm tags anf { stk with altstack := alt' } where
  lenEq := hInv.lenEq
  tagsLenEq := hInv.tagsLenEq
  slotEq := hInv.slotEq
  txCtxEq := hInv.txCtxEq

theorem statefulInv_withOutputs {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (outs' : List Output) :
    StatefulInv cp sm tags { anf with outputs := outs' } stk where
  lenEq := hInv.lenEq
  tagsLenEq := hInv.tagsLenEq
  slotEq := hInv.slotEq
  txCtxEq := hInv.txCtxEq

/-! ## 3. Universal Arbitrary-Depth `bringToTop` for `StatefulInv` -/

private def tagMatchesVal (cp : ByteArray) (anf : ANF.Eval.State) (nm : String) (v : Value) : STag → Prop
  | .bind => some v = anf.lookupBinding nm
  | .param => some v = anf.lookupParam nm
  | .prop => some v = anf.lookupProp nm
  | .codePart => nm = "_codePart" ∧ some v = some (.vBytes cp)
  | .dead => True

theorem runOps_bringToTop_stateful {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {name : String} {d : Nat} {v : Value} {tg : STag} (consume : Bool)
    (hInv : StatefulInv cp sm tags anf stk)
    (hd : sm.depth? name = some d)
    (hVal : stk.stack[d]? = some v)
    (hTag : tags[d]? = some tg) :
    let stk' : StackState :=
      { stk with stack := v :: (if consume then stk.stack.eraseIdx d else stk.stack) }
    runOps (Lower.bringToTop sm name consume).1 stk = .ok stk' ∧
    (Lower.bringToTop sm name consume).2 =
      some name :: (if consume then sm.eraseIdx d else sm) ∧
    StatefulInv cp (Lower.bringToTop sm name consume).2 (bringToTopSTags tags d consume) anf stk' := by
  have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hd
  have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  have hLtTags : d < tags.length := by rw [hInv.tagsLenEq]; exact hLt
  have hTopMatch : tagMatchesVal cp anf name v tg := by
    have hSlot := hInv.slotEq d name hGetSm
    rw [hTag] at hSlot
    cases tg with
    | bind => unfold tagMatchesVal; rw [← hVal]; exact hSlot
    | param => unfold tagMatchesVal; rw [← hVal]; exact hSlot
    | prop => unfold tagMatchesVal; rw [← hVal]; exact hSlot
    | codePart => unfold tagMatchesVal; rw [← hVal]; exact hSlot
    | dead => trivial
  have hRestInv :
      StatefulInv cp (if consume then sm.eraseIdx d else sm)
        (if consume then tags.eraseIdx d else tags) anf
        { stk with stack := if consume then stk.stack.eraseIdx d else stk.stack } := by
    cases consume with
    | false => exact hInv
    | true =>
        simp only [↓reduceIte]
        refine ⟨?_, ?_, ?_, hInv.txCtxEq⟩
        · simp only [List.length_eraseIdx_of_lt hLtStk, List.length_eraseIdx_of_lt hLt, hInv.lenEq]
        · simp only [List.length_eraseIdx_of_lt hLtTags, List.length_eraseIdx_of_lt hLt, hInv.tagsLenEq]
        · intro i nm hi
          rw [getElem?_eraseIdx] at hi ⊢
          rw [getElem?_eraseIdx]
          by_cases hlt : i < d
          · rw [if_pos hlt] at hi ⊢; simp only [if_pos hlt]; exact hInv.slotEq i nm hi
          · rw [if_neg hlt] at hi ⊢; simp only [if_neg hlt]; exact hInv.slotEq (i + 1) nm hi
  have hSmEq : (Lower.bringToTop sm name consume).2 =
      some name :: (if consume then sm.eraseIdx d else sm) := by
    unfold Lower.bringToTop; rw [hd]
    cases d with
    | zero =>
        cases consume with
        | true =>
            cases sm with
            | nil => simp at hLt
            | cons s0 sr =>
                simp only [List.getElem?_cons_zero, Option.some.injEq] at hGetSm
                subst hGetSm; rfl
        | false => rfl
    | succ d1 =>
        cases d1 with
        | zero =>
            rcases sm with _ | ⟨s0, _ | ⟨s1, sr⟩⟩ <;> try (simp at hLt)
            simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetSm
            subst hGetSm
            cases consume <;> rfl
        | succ d2 =>
            cases d2 with
            | zero =>
                rcases sm with _ | ⟨s0, _ | ⟨s1, _ | ⟨s2, sr⟩⟩⟩ <;> try (simp at hLt)
                simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetSm
                subst hGetSm
                cases consume <;> rfl
            | succ d3 => cases consume <;> simp [StackMap.push, removeAtDepth_eq_eraseIdx]
  have hInvOut :
      StatefulInv cp (Lower.bringToTop sm name consume).2 (bringToTopSTags tags d consume) anf
        { stk with stack := v :: (if consume then stk.stack.eraseIdx d else stk.stack) } := by
    rw [hSmEq]
    unfold bringToTopSTags
    rw [hTag]
    exact statefulInv_push hRestInv name tg v hTopMatch
  refine ⟨?_, hSmEq, hInvOut⟩
  cases stk with | mk st alt out pr pre =>
  simp only at hLtStk hVal ⊢
  unfold Lower.bringToTop; rw [hd]
  cases d with
  | zero =>
      cases st with
      | nil => simp at hLtStk
      | cons v0 r0 =>
          simp only [List.getElem?_cons_zero, Option.some.injEq] at hVal
          subst hVal
          cases consume with
          | true => simp [runOps]
          | false => simp [runOps, stepNonIf, applyDup, StackState.push]
  | succ d1 =>
      cases d1 with
      | zero =>
          rcases st with _ | ⟨v0, _ | ⟨v1, r1⟩⟩ <;> try (simp at hLtStk)
          simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hVal
          subst hVal
          cases consume with
          | true =>
              rcases sm with _ | ⟨s0, _ | ⟨s1, sr⟩⟩ <;> try (simp at hLt)
              simp [runOps, stepNonIf, applySwap, List.eraseIdx]
          | false => simp [runOps, stepNonIf, applyOver]
      | succ d2 =>
          cases d2 with
          | zero =>
              rcases st with _ | ⟨v0, _ | ⟨v1, _ | ⟨v2, r2⟩⟩⟩ <;> try (simp at hLtStk)
              simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hVal
              subst hVal
              cases consume with
              | true =>
                  rcases sm with _ | ⟨s0, _ | ⟨s1, _ | ⟨s2, sr⟩⟩⟩ <;> try (simp at hLt)
                  simp [runOps, stepNonIf, applyRot, List.eraseIdx]
              | false =>
                  have hNotGe : ¬(2 ≥ (v0 :: v1 :: v2 :: r2).length) := by simp
                  simp [runOps, stepNonIf, applyPickStruct, StackState.push]
          | succ d3 =>
              have hNotGe : ¬(d3 + 3 ≥ st.length) := by omega
              have hGetD : st[d3 + 3]?.getD default = v := by rw [hVal]; rfl
              have hEq3 : d3 + 1 + 1 + 1 = d3 + 3 := by omega
              cases consume with
              | true =>
                  simp only [↓reduceIte, hEq3]
                  simp [runOps, stepNonIf, applyRoll, hNotGe, hGetD]
              | false => simp [runOps, stepNonIf, applyPickStruct, StackState.push, hNotGe, hGetD]

theorem runOps_loadBind {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {nm : String} {d : Nat} {v : Value} (consume : Bool)
    (hInv : StatefulInv cp sm tags anf stk)
    (hd : sm.depth? nm = some d)
    (hTag : tags[d]? = some .bind)
    (hLook : anf.lookupBinding nm = some v) :
    let stk' : StackState :=
      { stk with stack := v :: (if consume then stk.stack.eraseIdx d else stk.stack) }
    runOps (Lower.bringToTop sm nm consume).1 stk = .ok stk' ∧
    (Lower.bringToTop sm nm consume).2 =
      some nm :: (if consume then sm.eraseIdx d else sm) ∧
    StatefulInv cp (Lower.bringToTop sm nm consume).2 (bringToTopSTags tags d consume) anf stk' := by
  have ⟨_, hGetSm⟩ := depth?_some_getElem? hd
  have hSlot := hInv.slotEq d nm hGetSm
  rw [hTag, hLook] at hSlot
  exact runOps_bringToTop_stateful consume hInv hd hSlot hTag

theorem runOps_loadParam {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {nm : String} {d : Nat} {v : Value} (consume : Bool)
    (hInv : StatefulInv cp sm tags anf stk)
    (hd : sm.depth? nm = some d)
    (hTag : tags[d]? = some .param)
    (hLook : anf.lookupParam nm = some v) :
    let stk' : StackState :=
      { stk with stack := v :: (if consume then stk.stack.eraseIdx d else stk.stack) }
    runOps (Lower.bringToTop sm nm consume).1 stk = .ok stk' ∧
    (Lower.bringToTop sm nm consume).2 =
      some nm :: (if consume then sm.eraseIdx d else sm) ∧
    StatefulInv cp (Lower.bringToTop sm nm consume).2 (bringToTopSTags tags d consume) anf stk' := by
  have ⟨_, hGetSm⟩ := depth?_some_getElem? hd
  have hSlot := hInv.slotEq d nm hGetSm
  rw [hTag, hLook] at hSlot
  exact runOps_bringToTop_stateful consume hInv hd hSlot hTag

theorem runOps_loadPropSlot {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {nm : String} {d : Nat} {v : Value} (consume : Bool)
    (hInv : StatefulInv cp sm tags anf stk)
    (hd : sm.depth? nm = some d)
    (hTag : tags[d]? = some .prop)
    (hLook : anf.lookupProp nm = some v) :
    let stk' : StackState :=
      { stk with stack := v :: (if consume then stk.stack.eraseIdx d else stk.stack) }
    runOps (Lower.bringToTop sm nm consume).1 stk = .ok stk' ∧
    (Lower.bringToTop sm nm consume).2 =
      some nm :: (if consume then sm.eraseIdx d else sm) ∧
    StatefulInv cp (Lower.bringToTop sm nm consume).2 (bringToTopSTags tags d consume) anf stk' := by
  have ⟨_, hGetSm⟩ := depth?_some_getElem? hd
  have hSlot := hInv.slotEq d nm hGetSm
  rw [hTag, hLook] at hSlot
  exact runOps_bringToTop_stateful consume hInv hd hSlot hTag

theorem runOps_loadCodePart {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {d : Nat}
    (hInv : StatefulInv cp sm tags anf stk)
    (hd : sm.depth? "_codePart" = some d)
    (hTag : tags[d]? = some .codePart) :
    runOps (Lower.bringToTop sm "_codePart" false).1 stk = .ok (stk.push (.vBytes cp)) ∧
    (Lower.bringToTop sm "_codePart" false).2 = sm.push "_codePart" ∧
    StatefulInv cp (Lower.bringToTop sm "_codePart" false).2 (bringToTopSTags tags d false) anf (stk.push (.vBytes cp)) := by
  have ⟨_, hGetSm⟩ := depth?_some_getElem? hd
  have hSlot := hInv.slotEq d "_codePart" hGetSm
  rw [hTag] at hSlot
  simpa [StackMap.push, StackState.push] using runOps_bringToTop_stateful false hInv hd hSlot.2 hTag

/-! ## 4. Stateful Intrinsic Execution Lemmas -/

/-- Exact stack execution of `Lower.lowerBuildChangeOutputOps`. -/
theorem runOps_buildChangeOutput_stateful {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {bn pkh amount : String} {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    {pkhBs : ByteArray} {amtI : Int} {dpkh damt : Nat}
    (hInv : StatefulInv cp sm tags anf stk)
    (hPkhV : anf.lookupBinding pkh = some (.vBytes pkhBs))
    (hAmtV : anf.lookupBinding amount = some (.vBigint amtI))
    (hDpkh : (sm.push "_prefix").depth? pkh = some dpkh)
    (hTpkh : (.dead :: tags)[dpkh]? = some .bind)
    (hDamt : let sm2 := (Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).2
             ((sm2.popN 2).push "_acc").depth? amount = some damt)
    (hTamt : let c1 := Lower.operandConsume lu outerProt pkh [pkh, amount] ci
             let t2 := bringToTopSTags (.dead :: tags) dpkh c1
             (.dead :: t2.drop 2)[damt]? = some .bind) :
    let (ops, smF) := Lower.lowerBuildChangeOutputOps sm bn pkh amount ci lu outerProt
    let c1 := Lower.operandConsume lu outerProt pkh [pkh, amount] ci
    let c2 := Lower.operandConsume lu outerProt amount [pkh, amount] ci
    let t2 := bringToTopSTags (.dead :: tags) dpkh c1
    let tSuf := .dead :: t2.drop 2
    let t4 := bringToTopSTags tSuf damt c2
    let sm2 := (Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).2
    let smTail := (Lower.loadRefOperand ((sm2.popN 2).push "_acc") amount [pkh, amount] ci lu outerProt).2.popN 2
    match buildChangeOutputChecked pkhBs amtI with
    | .ok outBs =>
        ∃ stk',
          runOps ops stk = .ok stk' ∧
          stk'.altstack = stk.altstack ∧
          StatefulInv cp smF (.bind :: maskBindTags smTail (t4.drop 2) bn) (anf.addBinding bn (.vBytes outBs)) stk'
    | .error _ =>
        ∃ e, runOps ops stk = .error e := by
  unfold Lower.lowerBuildChangeOutputOps
  dsimp only
  let pfx := ByteArray.mk #[0x19, 0x76, 0xa9, 0x14]
  let sfx := ByteArray.mk #[0x88, 0xac]
  have hS1 : runOps [.push (.bytes pfx)] stk = .ok (stk.push (.vBytes pfx)) := by
    simp [runOps, stepNonIf]
  have hInv1 := statefulInv_push_dead hInv "_prefix" (.vBytes pfx)
  let c1 := Lower.operandConsume lu outerProt pkh [pkh, amount] ci
  have hLoad1 := runOps_loadBind c1 hInv1 hDpkh hTpkh hPkhV
  have hDpkhPos : dpkh ≠ 0 := by intro h0; subst h0; simp at hTpkh
  let rest1 := if c1 then stk.stack.eraseIdx (dpkh - 1) else stk.stack
  have hStk1 : (if c1 then (stk.push (.vBytes pfx)).stack.eraseIdx dpkh else (stk.push (.vBytes pfx)).stack) =
      .vBytes pfx :: rest1 := by
    cases dpkh with
    | zero => exact absurd rfl hDpkhPos
    | succ d' => dsimp only [rest1]; cases c1 <;> simp [StackState.push]
  let stk2 : StackState := { stk with stack := .vBytes pkhBs :: .vBytes pfx :: rest1 }
  have hLoad1Run : runOps (Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).1
      (stk.push (.vBytes pfx)) = .ok stk2 := by
    unfold Lower.loadRefOperand
    rw [show Lower.operandConsume lu outerProt pkh [pkh, amount] ci = c1 from rfl, hLoad1.1]
    simp only [StackState.push] at hStk1 ⊢
    rw [hStk1]
  have hCat1 : runOps [.opcode "OP_CAT"] stk2 = .ok { stk with stack := .vBytes (pfx ++ pkhBs) :: rest1 } := by
    simp [stk2, runOps, stepNonIf, runOpcode, liftBytesBin, popN, StackState.push, StackState.pop?, asBytesNum?, asBytes?]
  have hS3 : runOps [.push (.bytes sfx), .opcode "OP_CAT"] { stk with stack := .vBytes (pfx ++ pkhBs) :: rest1 } =
      .ok { stk with stack := .vBytes (pfx ++ pkhBs ++ sfx) :: rest1 } := by
    simp [runOps, stepNonIf, runOpcode, liftBytesBin, popN, StackState.push, StackState.pop?, asBytesNum?, asBytes?]
  have hInv2 : StatefulInv cp (Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).2
      (bringToTopSTags (.dead :: tags) dpkh c1) anf stk2 := by
    change StatefulInv cp (Lower.bringToTop (sm.push "_prefix") pkh c1).2 _ _ _
    have h := hLoad1.2.2; rw [hStk1] at h; exact h
  have hInvSuf : StatefulInv cp
      (((Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).2.popN 2).push "_acc")
      (.dead :: (bringToTopSTags (.dead :: tags) dpkh c1).drop 2) anf
      { stk with stack := .vBytes (pfx ++ pkhBs ++ sfx) :: rest1 } := by
    simpa [stk2, StackState.push] using statefulInv_push_dead (statefulInv_popN hInv2 2) "_acc" (.vBytes (pfx ++ pkhBs ++ sfx))
  let smSuf := ((Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).2.popN 2).push "_acc"
  let tSuf := .dead :: (bringToTopSTags (.dead :: tags) dpkh c1).drop 2
  let c2 := Lower.operandConsume lu outerProt amount [pkh, amount] ci
  have hLoad2 := runOps_loadBind c2 hInvSuf hDamt hTamt hAmtV
  have hDamtPos : damt ≠ 0 := by intro h0; subst h0; simp at hTamt
  let rest2 := if c2 then rest1.eraseIdx (damt - 1) else rest1
  have hStk2 : (if c2 then (.vBytes (pfx ++ pkhBs ++ sfx) :: rest1).eraseIdx damt
                else .vBytes (pfx ++ pkhBs ++ sfx) :: rest1) =
      .vBytes (pfx ++ pkhBs ++ sfx) :: rest2 := by
    cases damt with
    | zero => exact absurd rfl hDamtPos
    | succ d' => dsimp only [rest2]; cases c2 <;> simp
  let stk4 : StackState := { stk with stack := .vBigint amtI :: .vBytes (pfx ++ pkhBs ++ sfx) :: rest2 }
  have hLoad2Run : runOps (Lower.loadRefOperand smSuf amount [pkh, amount] ci lu outerProt).1
      { stk with stack := .vBytes (pfx ++ pkhBs ++ sfx) :: rest1 } = .ok stk4 := by
    change runOps (Lower.bringToTop smSuf amount c2).1 _ = _
    simpa [stk4, rest2, hStk2] using hLoad2.1
  have hInv4 : StatefulInv cp (Lower.loadRefOperand smSuf amount [pkh, amount] ci lu outerProt).2
      (bringToTopSTags tSuf damt c2) anf stk4 := by
    change StatefulInv cp (Lower.bringToTop smSuf amount c2).2 _ _ _
    simpa [stk4, rest2, hStk2] using hLoad2.2.2
  have hPrefixRun :
      runOps ([.push (.bytes pfx)] ++
              ((Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).1 ++ [.opcode "OP_CAT"]) ++
              [.push (.bytes sfx), .opcode "OP_CAT"] ++
              (Lower.loadRefOperand smSuf amount [pkh, amount] ci lu outerProt).1) stk = .ok stk4 := by
    rw [runOps_append, runOps_append, runOps_append, hS1]; dsimp only
    rw [runOps_append, hLoad1Run]; dsimp only
    rw [hCat1]; dsimp only
    rw [hS3]; dsimp only
    exact hLoad2Run
  have hTail := runOps_prependAmount8LE (.vBigint amtI) amtI (pfx ++ pkhBs ++ sfx) rest2 stk4 rfl rfl
  have hSmSufEq : ((smSuf.push "_suffix").popN 2).push "_acc" = smSuf := by
    simp [smSuf, StackMap.push, StackMap.popN]
  unfold buildChangeOutputChecked
  rw [hSmSufEq]
  have hReass :
      ([.push (.bytes pfx)] ++
       ((Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).1 ++ [.opcode "OP_CAT"]) ++
       [.push (.bytes sfx), .opcode "OP_CAT"] ++
       ((Lower.loadRefOperand smSuf amount [pkh, amount] ci lu outerProt).1 ++
        [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"])) =
      ([.push (.bytes pfx)] ++
       ((Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).1 ++ [.opcode "OP_CAT"]) ++
       [.push (.bytes sfx), .opcode "OP_CAT"] ++
       (Lower.loadRefOperand smSuf amount [pkh, amount] ci lu outerProt).1) ++
      [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"] := by
    simp [List.append_assoc]
  rw [hReass, runOps_append, hPrefixRun]; dsimp only
  cases hEnc : num2binEncode? amtI 8 with
  | none => simp only [hEnc] at hTail; exact hTail
  | some amt8 =>
      simp only [hEnc] at hTail
      refine ⟨{ stk with stack := .vBytes (amt8 ++ (pfx ++ pkhBs ++ sfx)) :: rest2 }, ?_, rfl, ?_⟩
      · simpa [stk4] using hTail
      · have hPush4 := statefulInv_push_bind (statefulInv_popN hInv4 2) bn (.vBytes (amt8 ++ pfx ++ pkhBs ++ sfx))
        simpa [stk4, StackState.push, pfx, sfx, ByteArray.append_assoc] using hPush4

/-- Exact stack execution of `lowerAddRawOutputOpsLiveStruct`. -/
theorem runOps_addRawOutput_stateful {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {bn sat scr : String} {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    {satI : Int} {scrBs : ByteArray} {dscr dsat : Nat}
    (hInv : StatefulInv cp sm tags anf stk)
    (hScrV : anf.lookupBinding scr = some (.vBytes scrBs))
    (hSatV : anf.lookupBinding sat = some (.vBigint satI))
    (hDscr : sm.depth? scr = some dscr)
    (hTscr : tags[dscr]? = some .bind)
    (hDsat : let sm1 := (Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).2
             ((sm1.push "_varint").popN 1).depth? sat = some dsat)
    (hTsat : let c1 := Lower.operandConsume lu outerProt scr [sat, scr] ci
             let t1 := bringToTopSTags tags dscr c1
             (.dead :: t1.drop 1)[dsat]? = some .bind) :
    let (ops, smF) := lowerAddRawOutputOpsLiveStruct sm bn sat scr ci lu outerProt
    let c1 := Lower.operandConsume lu outerProt scr [sat, scr] ci
    let c2 := Lower.operandConsume lu outerProt sat [sat, scr] ci
    let t1 := bringToTopSTags tags dscr c1
    let tS3 := .dead :: t1.drop 1
    let t4 := bringToTopSTags tS3 dsat c2
    let sm1 := (Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).2
    let smTail := (Lower.loadRefOperand ((sm1.push "_varint").popN 1) sat [sat, scr] ci lu outerProt).2.popN 2
    match buildRawOutputChecked satI scrBs with
    | .ok outBs =>
        ∃ stk',
          runOps ops stk = .ok stk' ∧
          stk'.altstack = stk.altstack ∧
          StatefulInv cp smF (.bind :: maskBindTags smTail (t4.drop 2) bn) (anf.addBinding bn (.vBytes outBs)) stk'
    | .error _ =>
        ∃ e, runOps ops stk = .error e := by
  unfold lowerAddRawOutputOpsLiveStruct
  dsimp only
  let c1 := Lower.operandConsume lu outerProt scr [sat, scr] ci
  let c2 := Lower.operandConsume lu outerProt sat [sat, scr] ci
  have hLoad1 := runOps_loadBind c1 hInv hDscr hTscr hScrV
  let rest1 := if c1 then stk.stack.eraseIdx dscr else stk.stack
  let stk1 : StackState := { stk with stack := .vBytes scrBs :: rest1 }
  have hLoad1Run : runOps (Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).1 stk = .ok stk1 := hLoad1.1
  have hInv1 : StatefulInv cp (Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).2
      (bringToTopSTags tags dscr c1) anf stk1 := hLoad1.2.2
  have hVi := runOps_varintPrefixScript (.vBytes scrBs) scrBs rest1 stk1 rfl rfl
  let smS3 := ((Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).2.push "_varint").popN 1
  have hSmS3Eq : smS3 = (Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).2 := by
    simp [smS3, StackMap.push, StackMap.popN]
  have hReass :
      (Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).1 ++
      ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct) ++
      [.swap, .opcode "OP_CAT"] ++
      ((Lower.loadRefOperand smS3 sat [sat, scr] ci lu outerProt).1 ++
       [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"]) =
      (Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).1 ++
      ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct ++ [.swap, .opcode "OP_CAT"]) ++
      (Lower.loadRefOperand smS3 sat [sat, scr] ci lu outerProt).1 ++
      [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"] := by
    simp [List.append_assoc]
  rw [hReass]
  unfold buildRawOutputChecked
  simp only [Bind.bind, Except.bind]
  cases hViE : encodeVarIntChecked scrBs.size with
  | error e =>
      simp only [hViE] at hVi
      obtain ⟨e', he'⟩ := hVi
      refine ⟨e', ?_⟩
      rw [runOps_append, runOps_append, runOps_append, hLoad1Run]; dsimp only; rw [he']
  | ok vi =>
      simp only [hViE] at hVi
      let stk2 : StackState := { stk with stack := .vBytes (vi ++ scrBs) :: rest1 }
      have hInv2 : StatefulInv cp smS3 (.dead :: (bringToTopSTags tags dscr c1).drop 1) anf stk2 := by
        have hPop1 := statefulInv_popN hInv1 1
        have hSm1Eq : (Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).2 =
            some scr :: (if c1 then sm.eraseIdx dscr else sm) := hLoad1.2.1
        rw [hSmS3Eq, hSm1Eq]
        have hP := statefulInv_push_dead hPop1 scr (.vBytes (vi ++ scrBs))
        simpa [stk1, stk2, hSm1Eq, StackMap.popN, StackMap.push, StackState.push] using hP
      have hLoad2 := runOps_loadBind c2 hInv2 hDsat hTsat hSatV
      have hDsatPos : dsat ≠ 0 := by intro h0; subst h0; simp at hTsat
      let rest2 := if c2 then rest1.eraseIdx (dsat - 1) else rest1
      have hStk2 : (if c2 then (.vBytes (vi ++ scrBs) :: rest1).eraseIdx dsat
                    else .vBytes (vi ++ scrBs) :: rest1) =
          .vBytes (vi ++ scrBs) :: rest2 := by
        cases dsat with
        | zero => exact absurd rfl hDsatPos
        | succ d' => dsimp only [rest2]; cases c2 <;> simp
      let stk4 : StackState := { stk with stack := .vBigint satI :: .vBytes (vi ++ scrBs) :: rest2 }
      have hLoad2Run : runOps (Lower.loadRefOperand smS3 sat [sat, scr] ci lu outerProt).1 stk2 = .ok stk4 := by
        change runOps (Lower.bringToTop smS3 sat c2).1 _ = _
        rw [hLoad2.1]; simp [stk2, stk4, hStk2]
      have hInv4 : StatefulInv cp (Lower.loadRefOperand smS3 sat [sat, scr] ci lu outerProt).2
          (bringToTopSTags (.dead :: (bringToTopSTags tags dscr c1).drop 1) dsat c2) anf stk4 := by
        change StatefulInv cp (Lower.bringToTop smS3 sat c2).2 _ _ _
        have h := hLoad2.2.2; simp only [stk2, hStk2] at h; exact h
      have hTail := runOps_prependAmount8LE (.vBigint satI) satI (vi ++ scrBs) rest2 stk4 rfl rfl
      rw [runOps_append, runOps_append, runOps_append, hLoad1Run]; dsimp only
      rw [hVi]; dsimp only
      rw [hLoad2Run]; dsimp only
      cases hEnc : num2binEncode? satI 8 with
      | none => simp only [hEnc] at hTail; exact hTail
      | some amt8 =>
          simp only [hEnc] at hTail
          refine ⟨{ stk with stack := .vBytes (amt8 ++ (vi ++ scrBs)) :: rest2 }, ?_, rfl, ?_⟩
          · simpa [stk4] using hTail
          · have hPush4 := statefulInv_push_bind (statefulInv_popN hInv4 2) bn (.vBytes (amt8 ++ vi ++ scrBs))
            simpa [stk4, StackState.push, ByteArray.append_assoc] using hPush4

/-- Exact stack execution of `lowerComputeStateOutputOpsStruct`. -/
theorem runOps_computeStateOutput_stateful {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {bn preRef stateRef amtRef : String} {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    {preV : Value} {stateBs : ByteArray} {amtI : Int}
    {dPre dAmt dState dCp : Nat} (hasState : Bool := true)
    (hInv : StatefulInv cp sm tags anf stk)
    (hPreV : anf.lookupBinding preRef = some preV)
    (hStateV : anf.lookupBinding stateRef = some (.vBytes stateBs))
    (hAmtV : anf.lookupBinding amtRef = some (.vBigint amtI))
    (hDPre : sm.depth? preRef = some dPre)
    (hTPre : tags[dPre]? = some .bind)
    (hDAmt : let ops := [preRef, stateRef, amtRef]
             let smA' := (Lower.loadRefOperand sm preRef ops ci lu outerProt).2.popN 1
             smA'.depth? amtRef = some dAmt)
    (hTAmt : let ops := [preRef, stateRef, amtRef]
             let cA := Lower.operandConsume lu outerProt preRef ops ci
             ((bringToTopSTags tags dPre cA).drop 1)[dAmt]? = some .bind)
    (hDState : let ops := [preRef, stateRef, amtRef]
               let smA' := (Lower.loadRefOperand sm preRef ops ci lu outerProt).2.popN 1
               let smB' := (Lower.loadRefOperand smA' amtRef ops ci lu outerProt).2.popN 1
               smB'.depth? stateRef = some dState)
    (hTState : let ops := [preRef, stateRef, amtRef]
               let cA := Lower.operandConsume lu outerProt preRef ops ci
               let cB := Lower.operandConsume lu outerProt amtRef ops ci
               let tA' := (bringToTopSTags tags dPre cA).drop 1
               ((bringToTopSTags tA' dAmt cB).drop 1)[dState]? = some .bind)
    (hDCp : let ops := [preRef, stateRef, amtRef]
            let smA' := (Lower.loadRefOperand sm preRef ops ci lu outerProt).2.popN 1
            let smB' := (Lower.loadRefOperand smA' amtRef ops ci lu outerProt).2.popN 1
            let smC := (Lower.loadRefOperand smB' stateRef ops ci lu outerProt).2
            smC.depth? "_codePart" = some dCp)
    (hTCp : let ops := [preRef, stateRef, amtRef]
            let cA := Lower.operandConsume lu outerProt preRef ops ci
            let cB := Lower.operandConsume lu outerProt amtRef ops ci
            let cC := Lower.operandConsume lu outerProt stateRef ops ci
            let tA' := (bringToTopSTags tags dPre cA).drop 1
            let tB' := (bringToTopSTags tA' dAmt cB).drop 1
            (bringToTopSTags tB' dState cC)[dCp]? = some .codePart) :
    let (ops, smF) := lowerComputeStateOutputOpsStruct sm bn preRef stateRef amtRef ci lu outerProt hasState
    let allOps := [preRef, stateRef, amtRef]
    let cA := Lower.operandConsume lu outerProt preRef allOps ci
    let cB := Lower.operandConsume lu outerProt amtRef allOps ci
    let cC := Lower.operandConsume lu outerProt stateRef allOps ci
    let tA' := (bringToTopSTags tags dPre cA).drop 1
    let tB' := (bringToTopSTags tA' dAmt cB).drop 1
    let tC := bringToTopSTags tB' dState cC
    let smA' := (Lower.loadRefOperand sm preRef allOps ci lu outerProt).2.popN 1
    let smB' := (Lower.loadRefOperand smA' amtRef allOps ci lu outerProt).2.popN 1
    let smTail := (Lower.loadRefOperand smB' stateRef allOps ci lu outerProt).2.popN 1
    match computeStateOutputChecked cp stateBs amtI hasState with
    | .ok outBs =>
        ∃ stk',
          runOps ops stk = .ok stk' ∧
          stk'.altstack = stk.altstack ∧
          StatefulInv cp smF (.bind :: maskBindTags smTail (tC.drop 1) bn) (anf.addBinding bn (.vBytes outBs)) stk'
    | .error _ =>
        ∃ e, runOps ops stk = .error e := by
  unfold lowerComputeStateOutputOpsStruct
  dsimp only
  let allOps := [preRef, stateRef, amtRef]
  let cA := Lower.operandConsume lu outerProt preRef allOps ci
  let cB := Lower.operandConsume lu outerProt amtRef allOps ci
  let cC := Lower.operandConsume lu outerProt stateRef allOps ci
  have hLA := runOps_loadBind cA hInv hDPre hTPre hPreV
  let restA := if cA then stk.stack.eraseIdx dPre else stk.stack
  let stkA' : StackState := { stk with stack := restA }
  have hRunA : runOps ((Lower.loadRefOperand sm preRef allOps ci lu outerProt).1 ++ [.drop]) stk = .ok stkA' := by
    rw [runOps_append]
    unfold Lower.loadRefOperand
    rw [show Lower.operandConsume lu outerProt preRef allOps ci = cA from rfl, hLA.1]
    simp [stkA', restA, runOps, stepNonIf, applyDrop]
  have hInvA' : StatefulInv cp ((Lower.loadRefOperand sm preRef allOps ci lu outerProt).2.popN 1)
      ((bringToTopSTags tags dPre cA).drop 1) anf stkA' := by
    simpa [stkA'] using statefulInv_popN hLA.2.2 1
  let smA' := (Lower.loadRefOperand sm preRef allOps ci lu outerProt).2.popN 1
  let tA' := (bringToTopSTags tags dPre cA).drop 1
  have hLB := runOps_loadBind cB hInvA' hDAmt hTAmt hAmtV
  let restB := if cB then restA.eraseIdx dAmt else restA
  let smB' := (Lower.loadRefOperand smA' amtRef allOps ci lu outerProt).2.popN 1
  let tB' := (bringToTopSTags tA' dAmt cB).drop 1
  let smC := (Lower.loadRefOperand smB' stateRef allOps ci lu outerProt).2
  let sE : List StackOp := if hasState then [.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT"] else []
  have hReass :
      ((Lower.loadRefOperand sm preRef allOps ci lu outerProt).1 ++ [.drop]) ++
      ((Lower.loadRefOperand smA' amtRef allOps ci lu outerProt).1 ++ [.push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_TOALTSTACK"]) ++
      (Lower.loadRefOperand smB' stateRef allOps ci lu outerProt).1 ++
      (Lower.bringToTop smC "_codePart" false).1 ++
      sE ++
      [.swap, .opcode "OP_CAT"] ++
      ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct) ++
      [.swap, .opcode "OP_CAT"] ++
      [.opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"] =
      ((Lower.loadRefOperand sm preRef allOps ci lu outerProt).1 ++ [.drop]) ++
      ((Lower.loadRefOperand smA' amtRef allOps ci lu outerProt).1 ++
       [.push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_TOALTSTACK"]) ++
      (Lower.loadRefOperand smB' stateRef allOps ci lu outerProt).1 ++
      (Lower.bringToTop smC "_codePart" false).1 ++
      (sE ++ [.swap, .opcode "OP_CAT", .opcode "OP_SIZE"] ++
       varintEncodingOpsStruct ++
       [.swap, .opcode "OP_CAT", .opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"]) := by
    simp [List.append_assoc]
  rw [hReass]
  unfold computeStateOutputChecked
  simp only [Bind.bind, Except.bind]
  cases hEnc : num2binEncode? amtI 8 with
  | none =>
      refine ⟨EvalError.unsupported "OP_NUM2BIN: value does not fit target size", ?_⟩
      rw [runOps_append, runOps_append, runOps_append, runOps_append, hRunA]; dsimp only
      rw [runOps_append]
      have hB1 : runOps (Lower.loadRefOperand smA' amtRef allOps ci lu outerProt).1 stkA' =
          .ok { stkA' with stack := .vBigint amtI :: restB } := hLB.1
      rw [hB1]; dsimp only
      have hFail : runOps [.push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_TOALTSTACK"]
          { stkA' with stack := .vBigint amtI :: restB } =
          .error (.unsupported "OP_NUM2BIN: value does not fit target size") := by
        simp [runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?, asNum?, asInt?, hEnc]
      rw [hFail]
  | some amt8 =>
      let stkB' : StackState := { stk with stack := restB, altstack := .vBytes amt8 :: stk.altstack }
      have hRunB : runOps ((Lower.loadRefOperand smA' amtRef allOps ci lu outerProt).1 ++
            [.push (.bigint 8), .opcode "OP_NUM2BIN", .opcode "OP_TOALTSTACK"]) stkA' = .ok stkB' := by
        rw [runOps_append]
        have hB1 : runOps (Lower.loadRefOperand smA' amtRef allOps ci lu outerProt).1 stkA' =
            .ok { stkA' with stack := .vBigint amtI :: restB } := hLB.1
        rw [hB1]; dsimp only
        simp [stkA', stkB', runOps, stepNonIf, runOpcode, popN, StackState.push, StackState.pop?, asNum?, asInt?, hEnc]
      have hInvB' : StatefulInv cp smB' tB' anf stkB' := by
        have hP := statefulInv_withAlt (statefulInv_popN hLB.2.2 1) (.vBytes amt8 :: stk.altstack)
        dsimp only [smB', tB', tA', smA']
        unfold Lower.loadRefOperand
        simpa [stkA', stkB', restB, cB, cA, allOps] using hP
      have hLC := runOps_loadBind cC hInvB' hDState hTState hStateV
      let restC := if cC then restB.eraseIdx dState else restB
      let stkC : StackState := { stkB' with stack := .vBytes stateBs :: restC }
      have hRunC : runOps (Lower.loadRefOperand smB' stateRef allOps ci lu outerProt).1 stkB' = .ok stkC := hLC.1
      have hInvC : StatefulInv cp smC (bringToTopSTags tB' dState cC) anf stkC := hLC.2.2
      have hLD := runOps_loadCodePart hInvC hDCp hTCp
      rw [runOps_append, runOps_append, runOps_append, runOps_append, hRunA]; dsimp only
      rw [hRunB]; dsimp only
      rw [hRunC]; dsimp only
      rw [hLD.1]; dsimp only
      have hSmTailEq :
          ((((((Lower.bringToTop smC "_codePart" false).2.popN 1).push "_codeRet").popN 1).push "_varint").popN 1).popN 1 =
          smC.popN 1 := by
        rw [hLD.2.1]; simp [StackMap.push, StackMap.popN]
      cases hasState with
      | true =>
          simp only [sE, ↓reduceIte, List.cons_append, List.nil_append]
          have hTail := runOps_computeStateOutputTail cp (.vBytes stateBs) stateBs amt8 restC stk.altstack
            (stkC.push (.vBytes cp)) rfl rfl rfl
          cases hVi : encodeVarIntChecked (cp ++ ByteArray.mk #[0x6a] ++ stateBs).size with
          | error e => simp only [hVi] at hTail ⊢; exact hTail
          | ok vi =>
              simp only [hVi] at hTail ⊢
              rw [hSmTailEq]
              refine ⟨{ stk with stack := .vBytes (amt8 ++ vi ++ (cp ++ ByteArray.mk #[0x6a] ++ stateBs)) :: restC }, ?_, rfl, ?_⟩
              · simpa [stkC, stkB', StackState.push] using hTail
              · have hPopC := statefulInv_withAlt (statefulInv_popN hInvC 1) stk.altstack
                have hPushC := statefulInv_push_bind hPopC bn (.vBytes (amt8 ++ vi ++ (cp ++ ByteArray.mk #[0x6a] ++ stateBs)))
                simpa [stkC, stkB', smC, smB', smA', tB', tA', cA, cB, cC, allOps, StackState.push] using hPushC
      | false =>
          simp only [sE, Bool.false_eq_true, ↓reduceIte, List.nil_append]
          have hTail := runOps_computeStateOutputTail_noState cp (.vBytes stateBs) stateBs amt8 restC stk.altstack
            (stkC.push (.vBytes cp)) rfl rfl rfl
          cases hVi : encodeVarIntChecked (cp ++ stateBs).size with
          | error e => simp only [hVi] at hTail ⊢; exact hTail
          | ok vi =>
              simp only [hVi] at hTail ⊢
              rw [hSmTailEq]
              refine ⟨{ stk with stack := .vBytes (amt8 ++ vi ++ (cp ++ stateBs)) :: restC }, ?_, rfl, ?_⟩
              · simpa [stkC, stkB', StackState.push] using hTail
              · have hPopC := statefulInv_withAlt (statefulInv_popN hInvC 1) stk.altstack
                have hPushC := statefulInv_push_bind hPopC bn (.vBytes (amt8 ++ vi ++ (cp ++ stateBs)))
                simpa [stkC, stkB', smC, smB', smA', tB', tA', cA, cB, cC, allOps, StackState.push] using hPushC

private theorem runOps_tailSlice_csoh (fromEnd len : Nat) (hFL : len ≤ fromEnd)
    (v : Value) (pre : ByteArray) (rest : List Value) (s : StackState)
    (hV : asBytesNum? v = some pre) (hStk : s.stack = v :: rest) :
    (fromEnd ≤ pre.size →
      runOps [.opcode "OP_SIZE", .push (.bigint (fromEnd : Int)), .opcode "OP_SUB",
              .opcode "OP_SPLIT", .nip,
              .push (.bigint (len : Int)), .opcode "OP_SPLIT", .drop] s =
        .ok { s with stack := .vBytes (pre.extract (pre.size - fromEnd) (pre.size - (fromEnd - len))) :: rest }) ∧
    (pre.size < fromEnd →
      ∃ e, runOps [.opcode "OP_SIZE", .push (.bigint (fromEnd : Int)), .opcode "OP_SUB",
                   .opcode "OP_SPLIT", .nip,
                   .push (.bigint (len : Int)), .opcode "OP_SPLIT", .drop] s = .error e) := by
  cases s with | mk st alt out pr preImg =>
  simp only at hStk; subst hStk
  have hNN2 : ¬((len : Int) < 0) := by omega
  have hTN2 : (len : Int).toNat = len := rfl
  constructor
  · intro hLe
    have hDiffNN : ¬(((pre.size : Int) - (fromEnd : Int)) < 0) := by omega
    have hDiffTN : ((pre.size : Int) - (fromEnd : Int)).toNat = pre.size - fromEnd := by omega
    have hNG1 : ¬(pre.size < pre.size - fromEnd) := by omega
    have hNG2 : ¬(pre.size - (pre.size - fromEnd) < len) := by omega
    have hEx : (pre.extract (pre.size - fromEnd) pre.size).extract 0 len =
        pre.extract (pre.size - fromEnd) (pre.size - (fromEnd - len)) := by
      have h1 := byteArray_extract_extract_zero pre (pre.size - fromEnd) len (by omega)
      have hArith : pre.size - fromEnd + len = pre.size - (fromEnd - len) := by omega
      rw [hArith] at h1; exact h1
    simp [runOps, stepNonIf, runOpcode, popN, liftIntBinNum, applyNip, applyDrop,
      StackState.push, StackState.pop?, asNonNegativeNatNum?,
      asNum?, asInt?, hV, hDiffNN, hDiffTN, hNG1, hNN2, hTN2, hNG2, hEx]
  · intro hLt
    have hNeg : ((pre.size : Int) - (fromEnd : Int)) < 0 := by omega
    exact ⟨EvalError.typeError "OP_SPLIT expects bytes and non-negative index", by
      simp [runOps, stepNonIf, runOpcode, popN, liftIntBinNum,
        StackState.push, StackState.pop?, asNonNegativeNatNum?,
        asNum?, asInt?, hV, hNeg]⟩

/-- Exact stack execution of `lowerComputeStateOutputHashOpsStruct` (Wave 84 / F-0052). -/
theorem runOps_computeStateOutputHash_stateful {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {bn preRef stateRef : String} {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    {preBs stateBs : ByteArray}
    {dState dPre dCp : Nat} (hasState : Bool := true)
    (hInv : StatefulInv cp sm tags anf stk)
    (hStateV : anf.lookupBinding stateRef = some (.vBytes stateBs))
    (hPreV : anf.lookupBinding preRef = some (.vBytes preBs))
    (hDState : sm.depth? stateRef = some dState)
    (hTState : tags[dState]? = some .bind)
    (hDPre : let ops := [preRef, stateRef]
             let smA := (Lower.loadRefOperand sm stateRef ops ci lu outerProt).2
             smA.depth? preRef = some dPre)
    (hTPre : let ops := [preRef, stateRef]
             let cA := Lower.operandConsume lu outerProt stateRef ops ci
             (bringToTopSTags tags dState cA)[dPre]? = some .bind)
    (hDCp : let ops := [preRef, stateRef]
            let smA := (Lower.loadRefOperand sm stateRef ops ci lu outerProt).2
            let smB' := (Lower.loadRefOperand smA preRef ops ci lu outerProt).2.popN 1
            smB'.depth? "_codePart" = some dCp)
    (hTCp : let ops := [preRef, stateRef]
            let cA := Lower.operandConsume lu outerProt stateRef ops ci
            let cB := Lower.operandConsume lu outerProt preRef ops ci
            let tA := bringToTopSTags tags dState cA
            ((bringToTopSTags tA dPre cB).drop 1)[dCp]? = some .codePart) :
    let (ops, smF) := lowerComputeStateOutputHashOpsStruct sm bn preRef stateRef ci lu outerProt hasState
    let allOps := [preRef, stateRef]
    let cA := Lower.operandConsume lu outerProt stateRef allOps ci
    let cB := Lower.operandConsume lu outerProt preRef allOps ci
    let tA := bringToTopSTags tags dState cA
    let tB' := (bringToTopSTags tA dPre cB).drop 1
    let smA := (Lower.loadRefOperand sm stateRef allOps ci lu outerProt).2
    let smB' := (Lower.loadRefOperand smA preRef allOps ci lu outerProt).2.popN 1
    let smTail := smB'.popN 1
    match computeStateOutputHashChecked cp preBs stateBs hasState with
    | .ok hashBs =>
        ∃ stk',
          runOps ops stk = .ok stk' ∧
          stk'.altstack = stk.altstack ∧
          StatefulInv cp smF (.bind :: maskBindTags smTail (tB'.drop 1) bn) (anf.addBinding bn (.vBytes hashBs)) stk'
    | .error _ =>
        ∃ e, runOps ops stk = .error e := by
  unfold lowerComputeStateOutputHashOpsStruct
  dsimp only
  let allOps := [preRef, stateRef]
  let cA := Lower.operandConsume lu outerProt stateRef allOps ci
  let cB := Lower.operandConsume lu outerProt preRef allOps ci
  have hLA := runOps_loadBind cA hInv hDState hTState hStateV
  let restA := if cA then stk.stack.eraseIdx dState else stk.stack
  let stkA : StackState := { stk with stack := .vBytes stateBs :: restA }
  have hRunA : runOps (Lower.loadRefOperand sm stateRef allOps ci lu outerProt).1 stk = .ok stkA := hLA.1
  have hInvA : StatefulInv cp (Lower.loadRefOperand sm stateRef allOps ci lu outerProt).2
      (bringToTopSTags tags dState cA) anf stkA := hLA.2.2
  let smA := (Lower.loadRefOperand sm stateRef allOps ci lu outerProt).2
  let tA := bringToTopSTags tags dState cA
  have hLB := runOps_loadBind cB hInvA hDPre hTPre hPreV
  let restB := if cB then stkA.stack.eraseIdx dPre else stkA.stack
  let stkB : StackState := { stkA with stack := .vBytes preBs :: restB }
  have hRunB : runOps (Lower.loadRefOperand smA preRef allOps ci lu outerProt).1 stkA = .ok stkB := hLB.1
  let smB' := (Lower.loadRefOperand smA preRef allOps ci lu outerProt).2.popN 1
  let tB' := (bringToTopSTags tA dPre cB).drop 1
  have hSmDEq : (((Lower.loadRefOperand smA preRef allOps ci lu outerProt).2.popN 1).push "_amount").popN 1 = smB' := by
    simp [smB', StackMap.push, StackMap.popN]
  let sF : List StackOp := if hasState then [.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT"] else []
  have hReass :
      (Lower.loadRefOperand sm stateRef allOps ci lu outerProt).1 ++
      (Lower.loadRefOperand smA preRef allOps ci lu outerProt).1 ++
      [.opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .nip,
       .push (.bigint 8), .opcode "OP_SPLIT", .drop] ++
      [.opcode "OP_TOALTSTACK"] ++
      (Lower.bringToTop ((((Lower.loadRefOperand smA preRef allOps ci lu outerProt).2.popN 1).push "_amount").popN 1) "_codePart" false).1 ++
      sF ++ [.swap, .opcode "OP_CAT"] ++
      ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct) ++
      [.swap, .opcode "OP_CAT"] ++
      [.opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"] ++
      [.opcode "OP_HASH256"] =
      (Lower.loadRefOperand sm stateRef allOps ci lu outerProt).1 ++
      (Lower.loadRefOperand smA preRef allOps ci lu outerProt).1 ++
      [.opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .nip,
       .push (.bigint 8), .opcode "OP_SPLIT", .drop] ++
      [.opcode "OP_TOALTSTACK"] ++
      (Lower.bringToTop smB' "_codePart" false).1 ++
      (sF ++ [.swap, .opcode "OP_CAT", .opcode "OP_SIZE"] ++
       varintEncodingOpsStruct ++
       [.swap, .opcode "OP_CAT", .opcode "OP_FROMALTSTACK", .swap, .opcode "OP_CAT"]) ++
      [.opcode "OP_HASH256"] := by
    rw [hSmDEq]; simp [List.append_assoc]
  rw [hReass]
  unfold computeStateOutputHashChecked
  have hT := runOps_tailSlice_csoh 52 8 (by omega) (.vBytes preBs) preBs restB stkB rfl rfl
  simp only [show ((52 : Nat) : Int) = 52 from rfl, show ((8 : Nat) : Int) = 8 from rfl] at hT
  by_cases hLt52 : preBs.size < 52
  · simp only [hLt52, ↓reduceIte]
    obtain ⟨e, he⟩ := hT.2 hLt52
    refine ⟨e, ?_⟩
    rw [runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, hRunA]; dsimp only
    rw [hRunB]; dsimp only
    rw [he]
  · simp only [hLt52, ↓reduceIte, Bind.bind, Except.bind]
    have hGe52 : 52 ≤ preBs.size := Nat.le_of_not_lt hLt52
    let amt8 := preBs.extract (preBs.size - 52) (preBs.size - 44)
    have hRunSlice :
        runOps [.opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .nip,
                .push (.bigint 8), .opcode "OP_SPLIT", .drop] stkB =
          .ok { stkB with stack := .vBytes amt8 :: restB } := by
      have hSub : preBs.size - 52 + 8 = preBs.size - 44 := by omega
      simpa [amt8, hSub] using hT.1 hGe52
    let stkB' : StackState := { stk with stack := restB, altstack := .vBytes amt8 :: stk.altstack }
    have hRunAlt : runOps [.opcode "OP_TOALTSTACK"] { stkB with stack := .vBytes amt8 :: restB } = .ok stkB' := by
      simp [stkB, stkA, stkB', runOps, stepNonIf, runOpcode, StackState.pop?]
    have hInvB' : StatefulInv cp smB' tB' anf stkB' := by
      have hP := statefulInv_withAlt (statefulInv_popN hLB.2.2 1) (.vBytes amt8 :: stk.altstack)
      simpa [stkB', stkA, smB', tB', tA, smA, restB, cA, cB, allOps] using hP
    have hTopB' : ∃ restC, restB = .vBytes stateBs :: restC := by
      by_cases hEqRef : preRef = stateRef
      · subst hEqRef
        have hCBFalse : cB = false := by
          unfold cB Lower.operandConsume
          simp [allOps]
        exact ⟨restA, by simp [restB, stkA, hCBFalse]⟩
      · have hDPreNe0 : dPre ≠ 0 := by
          intro h0; subst h0
          have hSmA : smA = some stateRef :: (if cA then sm.eraseIdx dState else sm) := hLA.2.1
          have hHd : smA.depth? preRef = some 0 := hDPre
          have ⟨_, hGet⟩ := depth?_some_getElem? hHd
          rw [hSmA] at hGet; simp at hGet
          exact hEqRef hGet.symm
        cases dPre with
        | zero => exact absurd rfl hDPreNe0
        | succ d' =>
            refine ⟨if cB then restA.eraseIdx d' else restA, ?_⟩
            cases hcB : cB <;> simp [restB, stkA, hcB]
    obtain ⟨restC, hRestB⟩ := hTopB'
    have hLD := runOps_loadCodePart hInvB' hDCp hTCp
    have hSmTailEq :
        ((((((Lower.bringToTop ((((Lower.loadRefOperand smA preRef allOps ci lu outerProt).2.popN 1).push "_amount").popN 1)
          "_codePart" false).2.popN 1).push "_codeRet").popN 1).push "_varint").popN 1).popN 1 =
        smB'.popN 1 := by
      rw [hSmDEq, hLD.2.1]; simp [StackMap.push, StackMap.popN]
    rw [runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, hRunA]; dsimp only
    rw [hRunB]; dsimp only
    rw [hRunSlice]; dsimp only
    rw [hRunAlt]; dsimp only
    rw [hLD.1]; dsimp only
    cases hasState with
    | true =>
        simp only [sF, ↓reduceIte]
        have hListEq : ([StackOp.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT"] ++
            [.swap, .opcode "OP_CAT", .opcode "OP_SIZE"]) =
            [.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT", .swap, .opcode "OP_CAT", .opcode "OP_SIZE"] := rfl
        rw [hListEq]
        have hTail := runOps_computeStateOutputTail cp (.vBytes stateBs) stateBs amt8 restC stk.altstack
          (stkB'.push (.vBytes cp)) rfl (by simp [stkB', StackState.push, hRestB]) rfl
        cases hVi : encodeVarIntChecked (cp ++ ByteArray.mk #[0x6a] ++ stateBs).size with
        | error e =>
            simp only [hVi] at hTail ⊢
            obtain ⟨e', he'⟩ := hTail
            exact ⟨e', by rw [he']⟩
        | ok vi =>
            simp only [hVi] at hTail ⊢
            rw [hSmTailEq]
            refine ⟨{ stk with stack := .vBytes (Crypto.hash256 (amt8 ++ vi ++ (cp ++ ByteArray.mk #[0x6a] ++ stateBs))) :: restC }, ?_, rfl, ?_⟩
            · rw [hTail]; simp [stkB', runOps, stepNonIf, runOpcode, liftBytesNumUnary, StackState.push, StackState.pop?, asBytesNum?, asBytes?]
            · have hPopB := statefulInv_withAlt (statefulInv_popN hInvB' 1) stk.altstack
              have hPushB := statefulInv_push_bind hPopB bn (.vBytes (Crypto.hash256 (amt8 ++ vi ++ (cp ++ ByteArray.mk #[0x6a] ++ stateBs))))
              simpa [stkB', hRestB, smB', smA, tB', tA, cA, cB, allOps, StackState.push] using hPushB
    | false =>
        simp only [sF, Bool.false_eq_true, ↓reduceIte, List.nil_append]
        have hTail := runOps_computeStateOutputTail_noState cp (.vBytes stateBs) stateBs amt8 restC stk.altstack
          (stkB'.push (.vBytes cp)) rfl (by simp [stkB', StackState.push, hRestB]) rfl
        cases hVi : encodeVarIntChecked (cp ++ stateBs).size with
        | error e =>
            simp only [hVi] at hTail ⊢
            obtain ⟨e', he'⟩ := hTail
            exact ⟨e', by rw [he']⟩
        | ok vi =>
            simp only [hVi] at hTail ⊢
            rw [hSmTailEq]
            refine ⟨{ stk with stack := .vBytes (Crypto.hash256 (amt8 ++ vi ++ (cp ++ stateBs))) :: restC }, ?_, rfl, ?_⟩
            · rw [hTail]; simp [stkB', runOps, stepNonIf, runOpcode, liftBytesNumUnary, StackState.push, StackState.pop?, asBytesNum?, asBytes?]
            · have hPopB := statefulInv_withAlt (statefulInv_popN hInvB' 1) stk.altstack
              have hPushB := statefulInv_push_bind hPopB bn (.vBytes (Crypto.hash256 (amt8 ++ vi ++ (cp ++ stateBs))))
              simpa [stkB', hRestB, smB', smA, tB', tA, cA, cB, allOps, StackState.push] using hPushB

/-- Single-property step of `getStateScriptPropLiveStruct`. -/
def checkGetStateProp (outerProt : List String) (sm : StackMap) (tags : List STag)
    (untouched : List String) (prop : ANFProperty) :
    Option (StackMap × List STag) :=
  if !isValidStatePropType prop.type then none
  else
    let res := getStateScriptPropLiveStruct outerProt sm prop
    match sm.depth? prop.name with
    | some d =>
        if tags[d]? == some .prop then
          let consume := !Lower.listContains outerProt prop.name
          let t1 := bringToTopSTags tags d consume
          some (res.2, .dead :: t1.drop 1)
        else none
    | none =>
        if prop.readonly || untouched.contains prop.name then
          some (res.2, .dead :: tags)
        else none

theorem runOps_getStateScriptProp_stateful {props : List ANFProperty} {cp : ByteArray}
    {outerProt : List String} {sm sm' : StackMap} {tags tags' : List STag}
    {untouched : List String} {anf : ANF.Eval.State} {stk : StackState}
    {prop : ANFProperty}
    (hMem : prop ∈ props)
    (hInv : StatefulInv cp sm tags anf stk)
    (hProps : PropsInv props untouched anf)
    (hChk : checkGetStateProp outerProt sm tags untouched prop = some (sm', tags')) :
    let v : Value := match anf.lookupProp prop.name with | some pv => pv | none => propDefaultVal prop
    sm' = (getStateScriptPropLiveStruct outerProt sm prop).2 ∧
    match serializeStateFieldChecked prop v with
    | .ok bs =>
        ∃ v' rest,
          asBytesNum? v' = some bs ∧
          (statePropNeedsWidthCheck prop.type = false ∨ (∃ b, v = .vBytes b) → v' = .vBytes bs) ∧
          (∀ v0 r0, tags[0]? = some .dead → stk.stack = v0 :: r0 → ∃ r1, rest = v0 :: r1) ∧
          runOps (getStateScriptPropLiveStruct outerProt sm prop).1 stk =
            .ok { stk with stack := v' :: rest } ∧
          StatefulInv cp sm' tags' anf { stk with stack := v' :: rest }
    | .error _ =>
        ∃ e, runOps (getStateScriptPropLiveStruct outerProt sm prop).1 stk = .error e := by
  unfold checkGetStateProp at hChk
  cases hVal : isValidStatePropType prop.type with
  | false => simp [hVal] at hChk
  | true =>
      simp only [hVal, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
      unfold getStateScriptPropLiveStruct at hChk ⊢
      cases hD : sm.depth? prop.name with
      | some d =>
          simp only [hD] at hChk ⊢
          cases hT : tags[d]? == some .prop with
          | false => simp [hT] at hChk
          | true =>
              simp only [hT, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨hSmEq, hTagEq⟩ := hChk
              subst hSmEq; subst hTagEq
              have hTagP : tags[d]? = some .prop := by simpa using hT
              have ⟨hLt, hGetSm⟩ := depth?_some_getElem? hD
              have hSlot := hInv.slotEq d prop.name hGetSm
              rw [hTagP] at hSlot
              have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
              cases hVStk : stk.stack[d]? with
              | none => exact absurd (List.getElem?_eq_none_iff.mp hVStk) (Nat.not_le.mpr hLtStk)
              | some v =>
                  have hLook : anf.lookupProp prop.name = some v := by rw [← hSlot, hVStk]
                  let consume := !Lower.listContains outerProt prop.name
                  have hLoad := runOps_loadPropSlot consume hInv hD hTagP hLook
                  let rest1 := if consume then stk.stack.eraseIdx d else stk.stack
                  let stk1 : StackState := { stk with stack := v :: rest1 }
                  have hSmPost :
                      (if Lower.propTypeIsNumeric prop.type then ((Lower.bringToTop sm prop.name consume).2.popN 1).push "_conv"
                       else match (Lower.bringToTop sm prop.name consume).2 with
                            | _ :: r => some "_conv" :: r
                            | [] => [some "_conv"]) =
                      ((Lower.bringToTop sm prop.name consume).2.popN 1).push "_conv" := by
                    rw [hLoad.2.1]; cases Lower.propTypeIsNumeric prop.type <;> simp [StackMap.popN, StackMap.push]
                  refine ⟨rfl, ?_⟩
                  dsimp only
                  rw [hLook, List.append_assoc, runOps_append, hLoad.1]; dsimp only
                  have hCC := runOps_stateFieldCheckConv prop v rest1 stk1 hVal rfl
                  cases hSer : serializeStateFieldChecked prop v with
                  | error e => simp only [hSer] at hCC; exact hCC
                  | ok bs =>
                      simp only [hSer] at hCC
                      obtain ⟨v', hAsB, hBytes, hRunCC⟩ := hCC
                      have hPres0 : ∀ v0 r0, tags[0]? = some .dead → stk.stack = v0 :: r0 → ∃ r1, rest1 = v0 :: r1 := by
                        intro v0 r0 hDead0 hStk0
                        cases d with
                        | zero => rw [hDead0] at hT; simp at hT
                        | succ d' =>
                            refine ⟨if consume then r0.eraseIdx d' else r0, ?_⟩
                            dsimp only [rest1]; rw [hStk0]; cases consume <;> simp
                      refine ⟨v', rest1, hAsB, hBytes, hPres0, hRunCC, ?_⟩
                      have hPop := statefulInv_popN hLoad.2.2 1
                      have hP := statefulInv_push_dead hPop "_conv" v'
                      cases hNum : Lower.propTypeIsNumeric prop.type
                      · simp only [Bool.false_eq_true, ↓reduceIte]
                        have hSm1 := hLoad.2.1
                        dsimp only [consume] at hSm1
                        rw [hSm1]
                        simpa [stk1, rest1, hSm1, consume, StackMap.popN, StackMap.push, StackState.push] using hP
                      · simp only [↓reduceIte]
                        simpa [stk1, rest1, consume, StackState.push] using hP
      | none =>
          simp only [hD] at hChk ⊢
          cases hAllow : (prop.readonly || untouched.contains prop.name) with
          | false => rw [hAllow] at hChk; simp at hChk
          | true =>
              simp only [hAllow, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨hSmEq, hTagEq⟩ := hChk
              subst hSmEq; subst hTagEq
              have hCond : prop.readonly = true ∨ prop.name ∈ untouched := by
                simp only [Bool.or_eq_true, List.contains_iff_mem] at hAllow; exact hAllow
              have hLook := hProps prop hMem hCond
              refine ⟨rfl, ?_⟩
              dsimp only
              rw [hLook, List.append_assoc, runOps_append]
              dsimp only
              have hPushRun :
                  runOps (match prop.initialValue with | some iv => [Lower.pushInitialValue iv] | none => [.push (.bigint 0)]) stk =
                  .ok (stk.push (propDefaultVal prop)) := by
                cases hIv : prop.initialValue with
                | none => simp [propDefaultVal, hIv, runOps, stepNonIf]
                | some iv => cases iv <;> simp [propDefaultVal, Lower.pushInitialValue, hIv, runOps, stepNonIf]
              have hCC := runOps_stateFieldCheckConv prop (propDefaultVal prop) stk.stack (stk.push (propDefaultVal prop)) hVal rfl
              cases hIv : prop.initialValue with
              | none =>
                  simp only [hIv] at hPushRun ⊢
                  rw [hPushRun]; dsimp only
                  cases hSer : serializeStateFieldChecked prop (propDefaultVal prop) with
                  | error e => simp only [hSer] at hCC; exact hCC
                  | ok bs =>
                      simp only [hSer] at hCC
                      obtain ⟨v', hAsB, hBytes, hRunCC⟩ := hCC
                      refine ⟨v', stk.stack, hAsB, hBytes, fun _ r0 _ hS => ⟨r0, hS⟩, hRunCC, ?_⟩
                      have hP := statefulInv_push_dead hInv "_conv" v'
                      cases hNum : Lower.propTypeIsNumeric prop.type <;>
                        simpa [hNum, StackMap.popN, StackMap.push, StackState.push] using hP
              | some iv =>
                  simp only [hIv] at hPushRun ⊢
                  rw [hPushRun]; dsimp only
                  cases hSer : serializeStateFieldChecked prop (propDefaultVal prop) with
                  | error e => simp only [hSer] at hCC; exact hCC
                  | ok bs =>
                      simp only [hSer] at hCC
                      obtain ⟨v', hAsB, hBytes, hRunCC⟩ := hCC
                      refine ⟨v', stk.stack, hAsB, hBytes, fun _ r0 _ hS => ⟨r0, hS⟩, hRunCC, ?_⟩
                      have hP := statefulInv_push_dead hInv "_conv" v'
                      cases hNum : Lower.propTypeIsNumeric prop.type <;>
                        simpa [hNum, StackMap.popN, StackMap.push, StackState.push] using hP

/-- Static check for `get_state_script` over the mutable property list. -/
def checkGetStatePropsRest (outerProt : List String) (untouched : List String) :
    List ANFProperty → StackMap → List STag → Option (StackMap × List STag)
  | [], sm, tags => some (sm, tags)
  | p :: ps, sm, tags =>
      match checkGetStateProp outerProt sm tags untouched p with
      | none => none
      | some (smP, tP) =>
          checkGetStatePropsRest outerProt untouched ps ((smP.popN 2).push "_acc") (.dead :: tP.drop 2)

/-- Static check for `add_output` state value serialization. -/
def checkAddOutputVals (ci : Nat) (lu : List (String × Nat)) (outerProt allOps : List String)
    (γB : List (String × ValType)) :
    StackMap → List STag → List String → List ANFProperty → Option (StackMap × List STag)
  | sm, tags, [], [] => some (sm, tags)
  | sm, tags, v :: vs, p :: ps =>
      if !isValidStatePropType p.type then none
      else
        match sm.depth? v, lookupType γB v with
        | some d, some _ =>
            if tags[d]? == some .bind then
              let c := Lower.operandConsume lu outerProt v allOps ci
              let sm1 := (Lower.loadRefOperand sm v allOps ci lu outerProt).2
              let t1 := bringToTopSTags tags d c
              let smConv := if Lower.propTypeIsNumeric p.type then (sm1.popN 1).push "_conv" else sm1
              let tConv := .dead :: t1.drop 1
              checkAddOutputVals ci lu outerProt allOps γB
                ((smConv.popN 2).push "_acc") (.dead :: tConv.drop 2) vs ps
            else none
        | _, _ => none
  | _, _, _, _ => none

theorem runOps_addOutputVals_stateful {cp : ByteArray}
    {ci : Nat} {lu : List (String × Nat)} {outerProt allOps : List String}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} :
    ∀ (vs : List String) (ps : List ANFProperty)
      (sm sm' : StackMap) (tags tags' : List STag)
      (accBs : ByteArray) (rest : List Value) (stk : StackState),
      stk.stack = .vBytes accBs :: rest →
      tags[0]? = some .dead →
      StatefulInv cp sm tags anf stk →
      TypedBind γB anf →
      checkAddOutputVals ci lu outerProt allOps γB sm tags vs ps = some (sm', tags') →
      ∃ argVs,
        vs.mapM (ANF.Eval.lookupRef anf) = .ok argVs ∧
        sm' = (addOutputStateValuesLiveStruct ci lu outerProt allOps sm vs ps).2 ∧
        match serializeAddOutputValsChecked argVs ps accBs with
        | .ok outBs =>
            ∃ rest',
              runOps (addOutputStateValuesLiveStruct ci lu outerProt allOps sm vs ps).1 stk =
                .ok { stk with stack := .vBytes outBs :: rest' } ∧
              StatefulInv cp sm' tags' anf { stk with stack := .vBytes outBs :: rest' }
        | .error _ =>
            ∃ e, runOps (addOutputStateValuesLiveStruct ci lu outerProt allOps sm vs ps).1 stk = .error e
  | [], [], sm, sm', tags, tags', accBs, rest, stk, hStk, _, hInv, _, hChk => by
      simp only [checkAddOutputVals, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      refine ⟨[], rfl, rfl, ?_⟩
      simp only [serializeAddOutputValsChecked, addOutputStateValuesLiveStruct]
      refine ⟨rest, ?_, ?_⟩
      · cases stk; simp only at hStk; subst hStk; simp [runOps]
      · cases stk; simp only at hStk; subst hStk; exact hInv
  | [], _ :: _, _, _, _, _, _, _, _, _, _, _, _, hChk => by simp [checkAddOutputVals] at hChk
  | _ :: _, [], _, _, _, _, _, _, _, _, _, _, _, hChk => by simp [checkAddOutputVals] at hChk
  | v :: vs, p :: ps, sm, sm', tags, tags', accBs, rest, stk, hStk, hTopDead, hInv, hTB, hChk => by
      unfold checkAddOutputVals at hChk
      cases hVal : isValidStatePropType p.type with
      | false => simp [hVal] at hChk
      | true =>
          simp only [hVal, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hD : sm.depth? v with
          | none => simp [hD] at hChk
          | some d =>
              cases hTy : lookupType γB v with
              | none => simp [hD, hTy] at hChk
              | some vt =>
                  simp only [hD, hTy] at hChk
                  cases hTb : tags[d]? == some .bind with
                  | false => simp [hTb] at hChk
                  | true =>
                      simp only [hTb, ↓reduceIte] at hChk
                      have hTagB : tags[d]? = some .bind := by simpa using hTb
                      have hDPos : d ≠ 0 := by intro h0; subst h0; rw [hTopDead] at hTagB; cases hTagB
                      obtain ⟨val, hLookV, hShV, _⟩ := hTB v vt hTy
                      let c := Lower.operandConsume lu outerProt v allOps ci
                      have hLoad := runOps_loadBind c hInv hD hTagB hLookV
                      let rest1 := if c then rest.eraseIdx (d - 1) else rest
                      have hStk1 : (if c then stk.stack.eraseIdx d else stk.stack) = .vBytes accBs :: rest1 := by
                        rw [hStk]
                        cases d with
                        | zero => exact absurd rfl hDPos
                        | succ d' => dsimp only [rest1]; cases c <;> simp
                      let stk1 : StackState := { stk with stack := val :: .vBytes accBs :: rest1 }
                      have hLoadRun : runOps (Lower.loadRefOperand sm v allOps ci lu outerProt).1 stk = .ok stk1 := by
                        change runOps (Lower.bringToTop sm v c).1 stk = _
                        simpa [stk1, hStk1] using hLoad.1
                      have hInv1 : StatefulInv cp (Lower.loadRefOperand sm v allOps ci lu outerProt).2
                          (bringToTopSTags tags d c) anf stk1 := by
                        change StatefulInv cp (Lower.bringToTop sm v c).2 _ _ _
                        simpa [stk1, hStk1] using hLoad.2.2
                      have hCC := runOps_stateFieldCheckConv p val (.vBytes accBs :: rest1) stk1 hVal rfl
                      let sm1 := (Lower.loadRefOperand sm v allOps ci lu outerProt).2
                      let t1 := bringToTopSTags tags d c
                      let smConv := if Lower.propTypeIsNumeric p.type then (sm1.popN 1).push "_conv" else sm1
                      let smCat := (smConv.popN 2).push "_acc"
                      have hSmConvPop : smConv.popN 2 = sm1.popN 2 := by
                        dsimp only [smConv]; cases Lower.propTypeIsNumeric p.type
                        · rfl
                        · have hSm1Eq : sm1 = some v :: (if c then sm.eraseIdx d else sm) := hLoad.2.1
                          rw [hSm1Eq]; simp [StackMap.popN, StackMap.push]
                      -- Recurse unconditionally on any value to get `argVs` from `vs.mapM`
                      have hStepReass :
                          (Lower.loadRefOperand sm v allOps ci lu outerProt).1 ++
                          stateFieldCheckOps p.type ++ stateFieldConvOpsStruct p.type ++
                          [.opcode "OP_CAT"] ++
                          (addOutputStateValuesLiveStruct ci lu outerProt allOps smCat vs ps).1 =
                          (Lower.loadRefOperand sm v allOps ci lu outerProt).1 ++
                          (stateFieldCheckOps p.type ++ stateFieldConvOpsStruct p.type) ++
                          [.opcode "OP_CAT"] ++
                          (addOutputStateValuesLiveStruct ci lu outerProt allOps smCat vs ps).1 := by
                        simp [List.append_assoc]
                      have hRefV : ANF.Eval.lookupRef anf v = .ok val := lookupRef_of_lookupBinding hLookV hShV
                      -- Build dummy next state to extract `vs.mapM` even if `serializeStateFieldChecked` errors
                      cases hSer : serializeStateFieldChecked p val with
                      | error e =>
                          simp only [hSer] at hCC
                          obtain ⟨eStk, hErrCC⟩ := hCC
                          -- Still need `vs.mapM` to exist so `∃ argVs` is satisfied!
                          have hDummyInv : StatefulInv cp smCat (.dead :: (.dead :: t1.drop 1).drop 2) anf
                              { stk with stack := .vBytes accBs :: rest1 } := by
                            dsimp only [smCat]; rw [hSmConvPop]
                            have hPop2 := statefulInv_popN hInv1 2
                            simpa [stk1, StackState.push] using statefulInv_push_dead hPop2 "_acc" (.vBytes accBs)
                          have ih := runOps_addOutputVals_stateful vs ps smCat sm'
                            (.dead :: (.dead :: t1.drop 1).drop 2) tags' accBs rest1
                            { stk with stack := .vBytes accBs :: rest1 } rfl rfl hDummyInv hTB hChk
                          obtain ⟨moreVs, hMoreMap, hSmRest, _⟩ := ih
                          refine ⟨val :: moreVs, by simp [List.mapM_cons, hRefV, hMoreMap, Bind.bind, Except.bind, pure, Except.pure], ?_, ?_⟩
                          · unfold addOutputStateValuesLiveStruct; exact hSmRest
                          · unfold serializeAddOutputValsChecked; simp only [hSer, Bind.bind, Except.bind]
                            unfold addOutputStateValuesLiveStruct; dsimp only
                            rw [hStepReass, runOps_append, runOps_append, runOps_append, hLoadRun]; dsimp only
                            rw [hErrCC]; exact ⟨eStk, rfl⟩
                      | ok encBs =>
                          simp only [hSer] at hCC
                          obtain ⟨v', hAsB, _, hRunCC⟩ := hCC
                          let stkCat : StackState := { stk with stack := .vBytes (accBs ++ encBs) :: rest1 }
                          have hCatRun : runOps [.opcode "OP_CAT"] { stk1 with stack := v' :: .vBytes accBs :: rest1 } =
                              .ok stkCat := by
                            simp [stk1, stkCat, runOps, stepNonIf, runOpcode, liftBytesBin, popN,
                              StackState.push, StackState.pop?, hAsB]
                          have hInvCat : StatefulInv cp smCat (.dead :: (.dead :: t1.drop 1).drop 2) anf stkCat := by
                            dsimp only [smCat]; rw [hSmConvPop]
                            have hPop2 := statefulInv_popN hInv1 2
                            simpa [stk1, stkCat, StackState.push] using statefulInv_push_dead hPop2 "_acc" (.vBytes (accBs ++ encBs))
                          have ih := runOps_addOutputVals_stateful vs ps smCat sm'
                            (.dead :: (.dead :: t1.drop 1).drop 2) tags' (accBs ++ encBs) rest1 stkCat
                            rfl rfl hInvCat hTB hChk
                          obtain ⟨moreVs, hMoreMap, hSmRest, hRec⟩ := ih
                          refine ⟨val :: moreVs, by simp [List.mapM_cons, hRefV, hMoreMap, Bind.bind, Except.bind, pure, Except.pure], ?_, ?_⟩
                          · unfold addOutputStateValuesLiveStruct; exact hSmRest
                          · unfold serializeAddOutputValsChecked; simp only [hSer, Bind.bind, Except.bind]
                            unfold addOutputStateValuesLiveStruct; dsimp only
                            rw [hStepReass, runOps_append, runOps_append, runOps_append, hLoadRun]; dsimp only
                            rw [hRunCC]; dsimp only
                            rw [hCatRun]; dsimp only
                            exact hRec

/-- Exact stack execution of `lowerAddOutputOpsLiveStruct`. -/
theorem runOps_addOutput_stateful {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    {bn sat : String} {vs : List String} {props : List ANFProperty}
    {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    {γB : List (String × ValType)}
    {satI : Int} {dCp dSat : Nat} {sm3 : StackMap} {t3 : List STag}
    (hInv : StatefulInv cp sm tags anf stk)
    (hTB : TypedBind γB anf)
    (hSatV : anf.lookupBinding sat = some (.vBigint satI))
    (hDCp : sm.depth? "_codePart" = some dCp)
    (hTCp : tags[dCp]? = some .codePart)
    (hVals : let smAcc := ((Lower.bringToTop sm "_codePart" false).2.popN 1).push "_acc"
             let tAcc := .dead :: (bringToTopSTags tags dCp false).drop 1
             checkAddOutputVals ci lu outerProt (sat :: vs) γB smAcc tAcc vs (props.filter (fun p => !p.readonly)) =
               some (sm3, t3))
    (hDSat : ((sm3.push "_varint").popN 1).depth? sat = some dSat)
    (hTSat : (.dead :: t3.drop 1)[dSat]? = some .bind) :
    let (ops, smF) := lowerAddOutputOpsLiveStruct sm bn sat vs props ci lu outerProt
    let allOps := sat :: vs
    let cSat := Lower.operandConsume lu outerProt sat allOps ci
    let tS5 := .dead :: t3.drop 1
    let t6 := bringToTopSTags tS5 dSat cSat
    let smTail := (Lower.loadRefOperand ((sm3.push "_varint").popN 1) sat allOps ci lu outerProt).2.popN 2
    ∃ argVs,
      vs.mapM (ANF.Eval.lookupRef anf) = .ok argVs ∧
      match serializeAddOutputValsChecked argVs (props.filter (fun p => !p.readonly)) ByteArray.empty with
      | .error _ => ∃ e, runOps ops stk = .error e
      | .ok stateBs =>
          match computeStateOutputChecked cp stateBs satI (Lower.hasStateSection props) with
          | .error _ => ∃ e, runOps ops stk = .error e
          | .ok outBs =>
              ∃ stk',
                runOps ops stk = .ok stk' ∧
                stk'.altstack = stk.altstack ∧
                StatefulInv cp smF (.bind :: maskBindTags smTail (t6.drop 2) bn) (anf.addBinding bn (.vBytes outBs)) stk' := by
  unfold lowerAddOutputOpsLiveStruct
  dsimp only
  let stateProps := props.filter (fun p => !p.readonly)
  let allOps := sat :: vs
  let hasSt := Lower.hasStateSection props
  let s2 : List StackOp := if hasSt then [.push (.bytes (ByteArray.mk #[0x6a])), .opcode "OP_CAT"] else []
  let pfx : ByteArray := if hasSt then cp ++ ByteArray.mk #[0x6a] else cp
  have hLCp := runOps_loadCodePart hInv hDCp hTCp
  have hS2Run : runOps s2 (stk.push (.vBytes cp)) =
      .ok { stk with stack := .vBytes pfx :: stk.stack } := by
    cases hHas : hasSt
    · simp [s2, pfx, hHas, runOps, StackState.push]
    · simp [s2, pfx, hHas, runOps, stepNonIf, runOpcode, liftBytesBin, popN, StackState.push, StackState.pop?, asBytesNum?, asBytes?]
  let smAcc := ((Lower.bringToTop sm "_codePart" false).2.popN 1).push "_acc"
  let tAcc := .dead :: (bringToTopSTags tags dCp false).drop 1
  have hInvAcc : StatefulInv cp smAcc tAcc anf
      { stk with stack := .vBytes pfx :: stk.stack } := by
    have hPop := statefulInv_popN hLCp.2.2 1
    simpa [smAcc, tAcc, StackState.push] using statefulInv_push_dead hPop "_acc" (.vBytes pfx)
  have hValsRun := runOps_addOutputVals_stateful vs stateProps smAcc sm3 tAcc t3
    pfx stk.stack
    { stk with stack := .vBytes pfx :: stk.stack }
    rfl rfl hInvAcc hTB hVals
  obtain ⟨argVs, hArgMap, hSm3Eq, hSerRun⟩ := hValsRun
  -- Relate `serializeAddOutputValsChecked argVs stateProps pfx` to `ByteArray.empty`
  have hSerShift : ∀ (av : List Value) (sp : List ANFProperty) (p0 : ByteArray),
      serializeAddOutputValsChecked av sp p0 =
        (serializeAddOutputValsChecked av sp ByteArray.empty).map (p0 ++ ·) := by
    intro av
    induction av with
    | nil => intro sp p0; cases sp <;> simp [serializeAddOutputValsChecked, Except.map, ByteArray.append_empty]
    | cons a av ih =>
        intro sp p0
        cases sp with
        | nil => simp [serializeAddOutputValsChecked, Except.map, ByteArray.append_empty]
        | cons q qs =>
            simp only [serializeAddOutputValsChecked, Bind.bind, Except.bind]
            cases serializeStateFieldChecked q a with
            | error e => rfl
            | ok b =>
                dsimp only
                rw [ih qs (p0 ++ b), ih qs (ByteArray.empty ++ b)]
                simp only [ByteArray.empty_append]
                cases serializeAddOutputValsChecked av qs ByteArray.empty with
                | error e => rfl
                | ok restB => simp [Except.map, ByteArray.append_assoc]
  rw [hSerShift] at hSerRun
  refine ⟨argVs, hArgMap, ?_⟩
  have hReass :
      (Lower.bringToTop sm "_codePart" false).1 ++
      s2 ++
      (addOutputStateValuesLiveStruct ci lu outerProt allOps smAcc vs stateProps).1 ++
      ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct) ++
      [.swap, .opcode "OP_CAT"] ++
      (Lower.loadRefOperand ((addOutputStateValuesLiveStruct ci lu outerProt allOps smAcc vs stateProps).2.push "_varint" |>.popN 1) sat allOps ci lu outerProt).1 ++
      [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"] =
      (Lower.bringToTop sm "_codePart" false).1 ++
      s2 ++
      (addOutputStateValuesLiveStruct ci lu outerProt allOps smAcc vs stateProps).1 ++
      ([.opcode "OP_SIZE"] ++ varintEncodingOpsStruct ++ [.swap, .opcode "OP_CAT"]) ++
      (Lower.loadRefOperand ((sm3.push "_varint").popN 1) sat allOps ci lu outerProt).1 ++
      [.push (.bigint 8), .opcode "OP_NUM2BIN", .swap, .opcode "OP_CAT"] := by
    rw [← hSm3Eq]; simp [List.append_assoc]
  rw [hReass]
  cases hSer0 : serializeAddOutputValsChecked argVs stateProps ByteArray.empty with
  | error e =>
      simp only [hSer0, Except.map] at hSerRun
      obtain ⟨eStk, hErr⟩ := hSerRun
      refine ⟨eStk, ?_⟩
      rw [runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, hLCp.1]; dsimp only
      rw [hS2Run]; dsimp only; rw [hErr]
  | ok stateBs =>
      simp only [hSer0, Except.map] at hSerRun
      obtain ⟨rest3, hRun3, hInv3⟩ := hSerRun
      let scriptBs := pfx ++ stateBs
      have hScriptEq : (if hasSt then cp ++ ByteArray.mk #[0x6a] ++ stateBs else cp ++ stateBs) = scriptBs := by
        cases hHas : hasSt <;> simp [scriptBs, pfx, hHas]
      have hVi := runOps_varintPrefixScript (.vBytes scriptBs) scriptBs rest3
        { stk with stack := .vBytes scriptBs :: rest3 } rfl rfl
      unfold computeStateOutputChecked
      simp only [Bind.bind, Except.bind, show Lower.hasStateSection props = hasSt from rfl, hScriptEq]
      cases hEnc : num2binEncode? satI 8 with
      | none =>
          -- Note: `addOutput` runs varint BEFORE num2bin(sat, 8). Either varint fails or num2bin fails!
          cases hViE : encodeVarIntChecked scriptBs.size with
          | error e =>
              simp only [hViE] at hVi
              obtain ⟨eStk, hErr⟩ := hVi
              refine ⟨eStk, ?_⟩
              rw [runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, hLCp.1]; dsimp only
              rw [hS2Run]; dsimp only; rw [hRun3]; dsimp only; rw [hErr]
          | ok vi =>
              simp only [hViE] at hVi
              let smS5 := (sm3.push "_varint").popN 1
              have hSmS5Eq : smS5 = sm3 := by simp [smS5, StackMap.push, StackMap.popN]
              let stkS5 : StackState := { stk with stack := .vBytes (vi ++ scriptBs) :: rest3 }
              have hInvS5 : StatefulInv cp smS5 (.dead :: t3.drop 1) anf stkS5 := by
                have hSm3Cons : ∃ h tl, sm3 = h :: tl := by
                  have hLen := hInv3.lenEq
                  cases sm3 with
                  | nil => simp at hLen
                  | cons h tl => exact ⟨h, tl, rfl⟩
                obtain ⟨h0, tl0, hSm3C⟩ := hSm3Cons
                rw [hSmS5Eq, hSm3C]
                refine ⟨by simp [stkS5]; have := hInv3.lenEq; simp [hSm3C] at this; exact this,
                        by have := hInv3.tagsLenEq; simp [hSm3C] at this; simp [this],
                        ?_, hInv3.txCtxEq⟩
                intro i nm hi
                cases i with
                | zero => simp
                | succ j =>
                    have hSlot := hInv3.slotEq (j + 1) nm (by simpa [hSm3C] using hi)
                    simpa [stkS5] using hSlot
              let cSat := Lower.operandConsume lu outerProt sat allOps ci
              have hLSat := runOps_loadBind cSat hInvS5 hDSat hTSat hSatV
              have hDSatPos : dSat ≠ 0 := by intro h0; subst h0; simp at hTSat
              let rest6 := if cSat then rest3.eraseIdx (dSat - 1) else rest3
              have hStk6 : (if cSat then stkS5.stack.eraseIdx dSat else stkS5.stack) = .vBytes (vi ++ scriptBs) :: rest6 := by
                cases dSat with
                | zero => exact absurd rfl hDSatPos
                | succ d' => dsimp only [stkS5, rest6]; cases cSat <;> simp
              have hLSatRun : runOps (Lower.loadRefOperand smS5 sat allOps ci lu outerProt).1 stkS5 =
                  .ok { stk with stack := .vBigint satI :: .vBytes (vi ++ scriptBs) :: rest6 } := by
                change runOps (Lower.bringToTop smS5 sat cSat).1 stkS5 = _
                simpa [stkS5, hStk6] using hLSat.1
              have hTail := runOps_prependAmount8LE (.vBigint satI) satI (vi ++ scriptBs) rest6
                { stk with stack := .vBigint satI :: .vBytes (vi ++ scriptBs) :: rest6 } rfl rfl
              simp only [hEnc] at hTail
              obtain ⟨eStk, hErr⟩ := hTail
              refine ⟨eStk, ?_⟩
              rw [runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, hLCp.1]; dsimp only
              rw [hS2Run]; dsimp only; rw [hRun3]; dsimp only
              rw [hVi]; dsimp only; rw [hLSatRun]; dsimp only; exact hErr
      | some amt8 =>
          cases hViE : encodeVarIntChecked scriptBs.size with
          | error e =>
              simp only [hViE] at hVi
              obtain ⟨eStk, hErr⟩ := hVi
              refine ⟨eStk, ?_⟩
              rw [runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, hLCp.1]; dsimp only
              rw [hS2Run]; dsimp only; rw [hRun3]; dsimp only; rw [hErr]
          | ok vi =>
              simp only [hViE] at hVi
              let smS5 := (sm3.push "_varint").popN 1
              have hSmS5Eq : smS5 = sm3 := by simp [smS5, StackMap.push, StackMap.popN]
              let stkS5 : StackState := { stk with stack := .vBytes (vi ++ scriptBs) :: rest3 }
              have hInvS5 : StatefulInv cp smS5 (.dead :: t3.drop 1) anf stkS5 := by
                have hSm3Cons : ∃ h tl, sm3 = h :: tl := by
                  have hLen := hInv3.lenEq
                  cases sm3 with
                  | nil => simp at hLen
                  | cons h tl => exact ⟨h, tl, rfl⟩
                obtain ⟨h0, tl0, hSm3C⟩ := hSm3Cons
                rw [hSmS5Eq, hSm3C]
                refine ⟨by simp [stkS5]; have := hInv3.lenEq; simp [hSm3C] at this; exact this,
                        by have := hInv3.tagsLenEq; simp [hSm3C] at this; simp [this],
                        ?_, hInv3.txCtxEq⟩
                intro i nm hi
                cases i with
                | zero => simp
                | succ j =>
                    have hSlot := hInv3.slotEq (j + 1) nm (by simpa [hSm3C] using hi)
                    simpa [stkS5] using hSlot
              let cSat := Lower.operandConsume lu outerProt sat allOps ci
              have hLSat := runOps_loadBind cSat hInvS5 hDSat hTSat hSatV
              have hDSatPos : dSat ≠ 0 := by intro h0; subst h0; simp at hTSat
              let rest6 := if cSat then rest3.eraseIdx (dSat - 1) else rest3
              have hStk6 : (if cSat then stkS5.stack.eraseIdx dSat else stkS5.stack) = .vBytes (vi ++ scriptBs) :: rest6 := by
                cases dSat with
                | zero => exact absurd rfl hDSatPos
                | succ d' => dsimp only [stkS5, rest6]; cases cSat <;> simp
              let stk6 : StackState := { stk with stack := .vBigint satI :: .vBytes (vi ++ scriptBs) :: rest6 }
              have hLSatRun : runOps (Lower.loadRefOperand smS5 sat allOps ci lu outerProt).1 stkS5 = .ok stk6 := by
                change runOps (Lower.bringToTop smS5 sat cSat).1 stkS5 = _
                simpa [stkS5, stk6, hStk6] using hLSat.1
              have hInv6 : StatefulInv cp (Lower.loadRefOperand smS5 sat allOps ci lu outerProt).2
                  (bringToTopSTags (.dead :: t3.drop 1) dSat cSat) anf stk6 := by
                change StatefulInv cp (Lower.bringToTop smS5 sat cSat).2 _ _ _
                simpa [stkS5, stk6, hStk6] using hLSat.2.2
              have hTail := runOps_prependAmount8LE (.vBigint satI) satI (vi ++ scriptBs) rest6 stk6 rfl rfl
              simp only [hEnc] at hTail
              refine ⟨{ stk with stack := .vBytes (amt8 ++ (vi ++ scriptBs)) :: rest6 }, ?_, rfl, ?_⟩
              · rw [runOps_append, runOps_append, runOps_append, runOps_append, runOps_append, hLCp.1]; dsimp only
                rw [hS2Run]; dsimp only; rw [hRun3]; dsimp only
                rw [hVi]; dsimp only; rw [hLSatRun]; dsimp only
                simpa [stk6] using hTail
              · rw [← hSm3Eq]
                have hPush6 := statefulInv_push_bind (statefulInv_popN hInv6 2) bn (.vBytes (amt8 ++ vi ++ scriptBs))
                simpa [stk6, scriptBs, smS5, allOps, cSat, StackState.push, ByteArray.append_assoc] using hPush6

/-! ## 8. `get_state_script` Full Simulation -/

def getStateScriptRestStruct (outerProt : List String) :
    List ANFProperty → StackMap → (List StackOp × StackMap)
  | [], sm => ([], sm)
  | p :: ps, sm =>
      let (pOps, smP) := getStateScriptPropLiveStruct outerProt sm p
      let smCat := (smP.popN 2).push "_acc"
      let (moreOps, smEnd) := getStateScriptRestStruct outerProt ps smCat
      (pOps ++ [.opcode "OP_CAT"] ++ moreOps, smEnd)

theorem foldl_getStateScriptRest (outerProt : List String) :
    ∀ (ps : List ANFProperty) (accOps : List StackOp) (accSm : StackMap),
      ps.foldl (init := (accOps, accSm))
        (fun acc p =>
          let (pOps, smP) := getStateScriptPropLiveStruct outerProt acc.2 p
          (acc.1 ++ pOps ++ [.opcode "OP_CAT"], (smP.popN 2).push "_acc")) =
      (accOps ++ (getStateScriptRestStruct outerProt ps accSm).1,
       (getStateScriptRestStruct outerProt ps accSm).2)
  | [], accOps, accSm => by simp [getStateScriptRestStruct]
  | p :: ps, accOps, accSm => by
      simp only [List.foldl_cons, getStateScriptRestStruct]
      rw [foldl_getStateScriptRest outerProt ps]
      simp [List.append_assoc]

private theorem serializeStatePropsChecked_go_cons (anf : ANF.Eval.State) (acc : ByteArray)
    (p : ANFProperty) (ps : List ANFProperty) :
    serializeStatePropsChecked.go anf acc (p :: ps) =
      match serializeStateFieldChecked p
          (match anf.lookupProp p.name with | some pv => pv | none => propDefaultVal p) with
      | .error e => .error e
      | .ok enc => serializeStatePropsChecked.go anf (acc ++ enc) ps := by
  rw [serializeStatePropsChecked.go.eq_2]
  dsimp only [Bind.bind, Except.bind]
  cases anf.lookupProp p.name with
  | some pv =>
      cases serializeStateFieldChecked p pv <;> rfl
  | none =>
      cases hIv : p.initialValue with
      | none =>
          simp only [propDefaultVal, hIv]
          cases serializeStateFieldChecked p (.vBigint 0) <;> rfl
      | some iv =>
          cases iv <;> simp only [propDefaultVal, hIv] <;>
            (cases serializeStateFieldChecked p _ <;> rfl)

theorem runOps_getStateScriptPropsRest_stateful {props : List ANFProperty} {cp : ByteArray}
    {outerProt : List String} {untouched : List String} {anf : ANF.Eval.State} :
    ∀ (ps : List ANFProperty) (sm sm' : StackMap) (tags tags' : List STag)
      (vAcc : Value) (accBs : ByteArray) (rest : List Value) (stk : StackState),
      (∀ p ∈ ps, p ∈ props) →
      stk.stack = vAcc :: rest →
      asBytesNum? vAcc = some accBs →
      (ps = [] → vAcc = .vBytes accBs) →
      tags[0]? = some .dead →
      StatefulInv cp sm tags anf stk →
      PropsInv props untouched anf →
      checkGetStatePropsRest outerProt untouched ps sm tags = some (sm', tags') →
      sm' = (getStateScriptRestStruct outerProt ps sm).2 ∧
      match serializeStatePropsChecked.go anf accBs ps with
      | .ok outBs =>
          ∃ rest',
            runOps (getStateScriptRestStruct outerProt ps sm).1 stk =
              .ok { stk with stack := .vBytes outBs :: rest' } ∧
            StatefulInv cp sm' tags' anf { stk with stack := .vBytes outBs :: rest' }
      | .error _ =>
          ∃ e, runOps (getStateScriptRestStruct outerProt ps sm).1 stk = .error e
  | [], sm, sm', tags, tags', vAcc, accBs, rest, stk, _, hStk, _, hVBytes, _, hInv, _, hChk => by
      simp only [checkGetStatePropsRest, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      have hVB := hVBytes rfl
      subst hVB
      refine ⟨rfl, ?_⟩
      simp only [serializeStatePropsChecked.go, getStateScriptRestStruct]
      refine ⟨rest, ?_, ?_⟩
      · cases stk; simp only at hStk; subst hStk; simp [runOps]
      · cases stk; simp only at hStk; subst hStk; exact hInv
  | p :: ps, sm, sm', tags, tags', vAcc, accBs, rest, stk, hSub, hStk, hAsB, _, hDead0, hInv, hProps, hChk => by
      unfold checkGetStatePropsRest at hChk
      cases hP : checkGetStateProp outerProt sm tags untouched p with
      | none => simp [hP] at hChk
      | some resP =>
          rcases resP with ⟨smP, tP⟩
          simp only [hP] at hChk
          have hPMem : p ∈ props := hSub p (List.mem_cons_self ..)
          have hSub' : ∀ q ∈ ps, q ∈ props := fun q hq => hSub q (List.mem_cons_of_mem p hq)
          have hPropRun := runOps_getStateScriptProp_stateful hPMem hInv hProps hP
          obtain ⟨hSmP, hBody⟩ := hPropRun
          dsimp only [getStateScriptRestStruct]
          rw [serializeStatePropsChecked_go_cons]
          cases hSer : serializeStateFieldChecked p
              (match anf.lookupProp p.name with | some pv => pv | none => propDefaultVal p) with
          | error e =>
              simp only [hSer] at hBody ⊢
              obtain ⟨eStk, hErr⟩ := hBody
              refine ⟨?_, eStk, ?_⟩
              · clear hErr hSer
                have hSmCat : (smP.popN 2).push "_acc" =
                    ((getStateScriptPropLiveStruct outerProt sm p).2.popN 2).push "_acc" := by rw [hSmP]
                have hLenSm : ∀ (qs : List ANFProperty) (s1 s2 : StackMap) (t1 t2 : List STag),
                    checkGetStatePropsRest outerProt untouched qs s1 t1 = some (s2, t2) →
                    s2 = (getStateScriptRestStruct outerProt qs s1).2 := by
                  intro qs
                  induction qs with
                  | nil =>
                      intro s1 s2 t1 t2 h
                      simp only [checkGetStatePropsRest, Option.some.injEq, Prod.mk.injEq] at h
                      exact h.1.symm
                  | cons q qs ih =>
                      intro s1 s2 t1 t2 h
                      unfold checkGetStatePropsRest at h
                      cases hq : checkGetStateProp outerProt s1 t1 untouched q with
                      | none => simp [hq] at h
                      | some rq =>
                          rcases rq with ⟨sq, tq⟩
                          simp only [hq] at h
                          have hSq : sq = (getStateScriptPropLiveStruct outerProt s1 q).2 := by
                            unfold checkGetStateProp at hq
                            cases hV : isValidStatePropType q.type with
                            | false => simp [hV] at hq
                            | true =>
                                simp only [hV, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hq
                                cases hDq : s1.depth? q.name with
                                | none =>
                                    simp only [hDq] at hq
                                    split at hq <;> simp at hq
                                    exact hq.1.symm
                                | some dq =>
                                    simp only [hDq] at hq
                                    split at hq <;> simp at hq
                                    exact hq.1.symm
                          have hRec := ih ((sq.popN 2).push "_acc") s2 (.dead :: tq.drop 2) t2 h
                          rw [hRec, hSq]; rfl
                rw [hLenSm ps _ sm' _ tags' hChk, hSmCat]
              · rw [List.append_assoc, runOps_append, hErr]
          | ok encBs =>
              simp only [hSer] at hBody ⊢
              obtain ⟨v', restP, hAsBv', _, hPres0, hRunP, hInvP⟩ := hBody
              obtain ⟨r1, hRestP⟩ := hPres0 vAcc rest hDead0 hStk
              subst hRestP
              let stkCat : StackState := { stk with stack := .vBytes (accBs ++ encBs) :: r1 }
              have hCatRun : runOps [.opcode "OP_CAT"] { stk with stack := v' :: vAcc :: r1 } = .ok stkCat := by
                simp [stkCat, runOps, stepNonIf, runOpcode, liftBytesBin, popN,
                  StackState.push, StackState.pop?, hAsB, hAsBv']
              have hInvCat : StatefulInv cp ((smP.popN 2).push "_acc") (.dead :: tP.drop 2) anf stkCat := by
                have hPop := statefulInv_popN hInvP 2
                have hPush := statefulInv_push_dead hPop "_acc" (.vBytes (accBs ++ encBs))
                simpa [stkCat, StackState.push] using hPush
              have hIH := runOps_getStateScriptPropsRest_stateful ps
                ((smP.popN 2).push "_acc") sm' (.dead :: tP.drop 2) tags'
                (.vBytes (accBs ++ encBs)) (accBs ++ encBs) r1 stkCat
                hSub' rfl rfl (fun _ => rfl) rfl hInvCat hProps hChk
              obtain ⟨hSmEnd, hRestRun⟩ := hIH
              refine ⟨by rw [hSmEnd, hSmP], ?_⟩
              cases hRec : serializeStatePropsChecked.go anf (accBs ++ encBs) ps with
              | error e =>
                  simp only [hRec] at hRestRun ⊢
                  obtain ⟨eStk, hErr⟩ := hRestRun
                  refine ⟨eStk, ?_⟩
                  rw [runOps_append, runOps_append, hRunP]; dsimp only
                  rw [hCatRun]; dsimp only; rw [← hSmP]; exact hErr
              | ok outBs =>
                  simp only [hRec] at hRestRun ⊢
                  obtain ⟨rest', hRunMore, hInvEnd⟩ := hRestRun
                  refine ⟨rest', ?_, hInvEnd⟩
                  rw [runOps_append, runOps_append, hRunP]; dsimp only
                  rw [hCatRun]; dsimp only; rw [← hSmP]; exact hRunMore

/-- Static check for `get_state_script`. -/
def checkGetStateScript (props : List ANFProperty) (γProp : List (String × ValType))
    (outerProt : List String) (sm : StackMap) (tags : List STag)
    (untouched : List String) (bn : String) : Option (StackMap × List STag) :=
  let stateProps := props.filter (fun p => !p.readonly)
  match stateProps with
  | [] => some (sm.push bn, .bind :: maskBindTags sm tags bn)
  | first :: rest =>
      let firstOk :=
        if rest.isEmpty && statePropNeedsWidthCheck first.type then
          lookupType γProp first.name == some .tBytes
        else true
      if !firstOk then none
      else
        match checkGetStateProp outerProt sm tags untouched first with
        | none => none
        | some (sm1, t1) =>
            match checkGetStatePropsRest outerProt untouched rest sm1 t1 with
            | none => none
            | some (smRest, tRest) =>
                let smFinal := match smRest with | _ :: tl => some bn :: tl | [] => [some bn]
                let tMasked := maskBindTags smRest tRest bn
                let tFinal := match tMasked with | _ :: tl => .bind :: tl | [] => [.bind]
                some (smFinal, tFinal)

theorem runOps_getStateScript_stateful {props : List ANFProperty} {cp : ByteArray}
    {γProp : List (String × ValType)}
    {outerProt : List String} {sm sm' : StackMap} {tags tags' : List STag}
    {untouched : List String} {anf : ANF.Eval.State} {stk : StackState} {bn : String}
    (hInv : StatefulInv cp sm tags anf stk)
    (hProps : PropsInv props untouched anf)
    (hTProp : TypedProp γProp anf)
    (hChk : checkGetStateScript props γProp outerProt sm tags untouched bn = some (sm', tags')) :
    sm' = (lowerGetStateScriptOpsLiveStruct sm bn props outerProt).2 ∧
    match serializeStatePropsChecked props anf with
    | .ok stateBs =>
        ∃ stk',
          runOps (lowerGetStateScriptOpsLiveStruct sm bn props outerProt).1 stk = .ok stk' ∧
          stk'.altstack = stk.altstack ∧
          StatefulInv cp sm' tags' (anf.addBinding bn (.vBytes stateBs)) stk'
    | .error _ =>
        ∃ e, runOps (lowerGetStateScriptOpsLiveStruct sm bn props outerProt).1 stk = .error e := by
  unfold checkGetStateScript at hChk
  unfold lowerGetStateScriptOpsLiveStruct serializeStatePropsChecked
  dsimp only
  have hSubAll : ∀ p ∈ props.filter (fun p => !p.readonly), p ∈ props :=
    fun p hp => (List.mem_filter.mp hp).1
  cases hSP : props.filter (fun p => !p.readonly) with
  | nil =>
      simp only [hSP, Option.some.injEq, Prod.mk.injEq] at hChk ⊢
      obtain ⟨rfl, rfl⟩ := hChk
      refine ⟨rfl, ?_⟩
      simp only [serializeStatePropsChecked.go]
      refine ⟨stk.push (.vBytes ByteArray.empty), ?_, rfl, ?_⟩
      · simp [runOps, stepNonIf]; rfl
      · exact statefulInv_push_bind hInv bn (.vBytes ByteArray.empty)
  | cons first rest =>
      simp only [hSP] at hChk hSubAll ⊢
      have hFirstMem : first ∈ props := hSubAll first (List.mem_cons_self ..)
      have hRestSub : ∀ q ∈ rest, q ∈ props := fun q hq => hSubAll q (List.mem_cons_of_mem first hq)
      cases hFirstOk : (if rest.isEmpty && statePropNeedsWidthCheck first.type then
          lookupType γProp first.name == some .tBytes
        else true) with
      | false =>
          simp only [hFirstOk, Bool.not_false, ↓reduceIte] at hChk
          cases hChk
      | true =>
        simp only [hFirstOk, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
        cases hP1 : checkGetStateProp outerProt sm tags untouched first with
        | none => simp [hP1] at hChk
        | some res1 =>
            rcases res1 with ⟨sm1, t1⟩
            simp only [hP1] at hChk
            cases hRest : checkGetStatePropsRest outerProt untouched rest sm1 t1 with
            | none => simp [hRest] at hChk
            | some resR =>
                rcases resR with ⟨smRest, tRest⟩
                simp only [hRest, Option.some.injEq, Prod.mk.injEq] at hChk
                obtain ⟨hSmF, hTF⟩ := hChk
                subst hSmF; subst hTF
                rw [foldl_getStateScriptRest]
                have hProp1 := runOps_getStateScriptProp_stateful hFirstMem hInv hProps hP1
                obtain ⟨hSm1, hBody1⟩ := hProp1
                have hSmRestEq : smRest = (getStateScriptRestStruct outerProt rest sm1).2 := by
                  have hLenSm : ∀ (qs : List ANFProperty) (s1 s2 : StackMap) (t1 t2 : List STag),
                      checkGetStatePropsRest outerProt untouched qs s1 t1 = some (s2, t2) →
                      s2 = (getStateScriptRestStruct outerProt qs s1).2 := by
                    intro qs
                    induction qs with
                    | nil =>
                        intro s1 s2 t1 t2 h
                        simp only [checkGetStatePropsRest, Option.some.injEq, Prod.mk.injEq] at h
                        exact h.1.symm
                    | cons q qs ih =>
                        intro s1 s2 t1 t2 h
                        unfold checkGetStatePropsRest at h
                        cases hq : checkGetStateProp outerProt s1 t1 untouched q with
                        | none => simp [hq] at h
                        | some rq =>
                            rcases rq with ⟨sq, tq⟩
                            simp only [hq] at h
                            have hSq : sq = (getStateScriptPropLiveStruct outerProt s1 q).2 := by
                              unfold checkGetStateProp at hq
                              cases hV : isValidStatePropType q.type with
                              | false => simp [hV] at hq
                              | true =>
                                  simp only [hV, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hq
                                  cases hDq : s1.depth? q.name with
                                  | none =>
                                      simp only [hDq] at hq
                                      split at hq <;> simp at hq
                                      exact hq.1.symm
                                  | some dq =>
                                      simp only [hDq] at hq
                                      split at hq <;> simp at hq
                                      exact hq.1.symm
                            have hRec := ih ((sq.popN 2).push "_acc") s2 (.dead :: tq.drop 2) t2 h
                            rw [hRec, hSq]; rfl
                  exact hLenSm rest sm1 smRest t1 tRest hRest
                refine ⟨by rw [hSmRestEq, hSm1]; rfl, ?_⟩
                rw [serializeStatePropsChecked_go_cons]
                cases hSer1 : serializeStateFieldChecked first
                    (match anf.lookupProp first.name with | some pv => pv | none => propDefaultVal first) with
                | error e =>
                    simp only [hSer1] at hBody1 ⊢
                    obtain ⟨eStk, hErr⟩ := hBody1
                    exact ⟨eStk, by rw [runOps_append, hErr]⟩
                | ok bs1 =>
                    simp only [hSer1] at hBody1 ⊢
                    obtain ⟨v1', rest1, hAsB1, hBytes1, _, hRun1, hInv1⟩ := hBody1
                    have hT1Dead : t1[0]? = some .dead := by
                      unfold checkGetStateProp at hP1
                      cases hV : isValidStatePropType first.type with
                      | false => simp [hV] at hP1
                      | true =>
                          simp only [hV, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hP1
                          cases hD : sm.depth? first.name with
                          | none =>
                              simp only [hD] at hP1
                              split at hP1 <;> simp at hP1
                              rw [← hP1.2]; rfl
                          | some d =>
                              simp only [hD] at hP1
                              split at hP1 <;> simp at hP1
                              rw [← hP1.2]; rfl
                    have hV1Bytes : rest = [] → v1' = .vBytes bs1 := by
                      intro hEmpty
                      apply hBytes1
                      cases hWC : statePropNeedsWidthCheck first.type with
                      | false => exact Or.inl rfl
                      | true =>
                          right
                          have hLookTy : lookupType γProp first.name = some .tBytes := by
                            subst hEmpty
                            simp [hWC] at hFirstOk
                            exact hFirstOk
                          obtain ⟨pv, hLp, hVm⟩ := hTProp first.name .tBytes hLookTy
                          cases pv with
                          | vBytes b => exact ⟨b, by rw [hLp]⟩
                          | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hVm
                    rw [ByteArray.empty_append]
                    have hRestRun := runOps_getStateScriptPropsRest_stateful rest sm1 smRest t1 tRest
                      v1' bs1 rest1 { stk with stack := v1' :: rest1 }
                      hRestSub rfl hAsB1 hV1Bytes hT1Dead hInv1 hProps hRest
                    obtain ⟨_, hRestBody⟩ := hRestRun
                    cases hSerR : serializeStatePropsChecked.go anf bs1 rest with
                    | error e =>
                        simp only [hSerR] at hRestBody ⊢
                        obtain ⟨eStk, hErr⟩ := hRestBody
                        exact ⟨eStk, by rw [runOps_append, hRun1]; dsimp only; rw [← hSm1]; exact hErr⟩
                    | ok outBs =>
                        simp only [hSerR] at hRestBody ⊢
                        obtain ⟨rest', hRunR, hInvR⟩ := hRestBody
                        refine ⟨{ stk with stack := .vBytes outBs :: rest' }, ?_, rfl, ?_⟩
                        · rw [runOps_append, hRun1]; dsimp only; rw [← hSm1]; exact hRunR
                        · have hPop := statefulInv_popN hInvR 1
                          have hPush := statefulInv_push_bind hPop bn (.vBytes outBs)
                          have hSmRCons : ∃ h tl, smRest = h :: tl := by
                            have hL := hInvR.lenEq
                            cases smRest with
                            | nil => simp at hL
                            | cons h tl => exact ⟨h, tl, rfl⟩
                          obtain ⟨h0, tl0, hSmRC⟩ := hSmRCons
                          have hTRCons : ∃ th ttl, tRest = th :: ttl := by
                            have hTL := hInvR.tagsLenEq
                            rw [hSmRC] at hTL
                            cases tRest with
                            | nil => simp at hTL
                            | cons th ttl => exact ⟨th, ttl, rfl⟩
                          obtain ⟨th0, ttl0, hTRC⟩ := hTRCons
                          have hMaskHead :
                              (match maskBindTags smRest tRest bn with
                               | _ :: tl => .bind :: tl
                               | [] => [.bind]) = .bind :: maskBindTags tl0 ttl0 bn := by
                            rw [hSmRC, hTRC]
                            cases h0 <;> cases th0 <;> simp [maskBindTags]
                          rw [hMaskHead, hSmRC]
                          simpa [hSmRC, hTRC, StackMap.popN, StackMap.push, StackState.push] using hPush

end CompSim
end RunarVerification.Stack
