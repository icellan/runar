/-
  RunarVerification/Frontend/StatefulLiftProof.lean

  Wave 32: Zero-Axiom Soundness Proof for C20 `liftBranchUpdateProps`
  (`liftUpdateChainsGo` / `liftUpdateChainToSStmts`).

  Proves (with 0 axioms, 0 `native_decide`, 0 `sorry`):
    1. `checkSStmtsWF_liftUpdateChainsGo`:
       Well-formedness (`checkSStmtsWF`) is preserved by `liftUpdateChainsGo`.
    2. `evalSStmts_liftUpdateChainsGo_eq`:
       Direct big-step stateful AST evaluation (`evalSStmts`) of
       `liftUpdateChainsGo propNames idx ss` agrees identically (on errors,
       accept/reject, params, outputs, `lookupProp`, and all non-`___lu_` locals)
       with direct evaluation of the original unlifted `if / else if / ... / else { assert(false) }`
       statement list `ss`.
-/

import RunarVerification.Frontend.Stateful
import RunarVerification.Frontend.LowerProof

namespace RunarVerification.Frontend

open RunarVerification.ANF
open RunarVerification.ANF.Eval

/-! ## 1. `SASTState` Equivalence Modulo Internal `___lu_*` Locals -/

/-- Two stateful AST states agree on everything visible to user code:
`params`, `outputs`, `lookupProp` for every property, and `lookupLocal` for
every non-`___lu_` variable. -/
structure SASTEqNonLu (s1 s2 : SASTState) : Prop where
  paramsEq  : s1.params = s2.params
  outputsEq : s1.outputs = s2.outputs
  propsEq   : ∀ k, s1.lookupProp k = s2.lookupProp k
  localsEq  : ∀ x, isLuName x = false → s1.lookupLocal x = s2.lookupLocal x
  txCtxEq   : s1.txCtx = s2.txCtx

theorem SASTEqNonLu.refl (s : SASTState) : SASTEqNonLu s s where
  paramsEq := rfl
  outputsEq := rfl
  propsEq := fun _ => rfl
  localsEq := fun _ _ => rfl
  txCtxEq := rfl

theorem SASTEqNonLu.symm {s1 s2 : SASTState} (h : SASTEqNonLu s1 s2) : SASTEqNonLu s2 s1 where
  paramsEq := h.paramsEq.symm
  outputsEq := h.outputsEq.symm
  propsEq := fun k => (h.propsEq k).symm
  localsEq := fun x hx => (h.localsEq x hx).symm
  txCtxEq := h.txCtxEq.symm

theorem SASTEqNonLu.trans {s1 s2 s3 : SASTState}
    (h1 : SASTEqNonLu s1 s2) (h2 : SASTEqNonLu s2 s3) : SASTEqNonLu s1 s3 where
  paramsEq := h1.paramsEq.trans h2.paramsEq
  outputsEq := h1.outputsEq.trans h2.outputsEq
  propsEq := fun k => (h1.propsEq k).trans (h2.propsEq k)
  localsEq := fun x hx => (h1.localsEq x hx).trans (h2.localsEq x hx)
  txCtxEq := h1.txCtxEq.trans h2.txCtxEq

theorem lookupProp_setProp_self_sast (s : SASTState) (nm : String) (v : Value) :
    (s.setProp nm v).lookupProp nm = some v := by
  simp [SASTState.setProp, SASTState.lookupProp]

theorem lookupProp_setProp_ne_sast (s : SASTState) {a b : String} (v : Value) (h : a ≠ b) :
    (s.setProp a v).lookupProp b = s.lookupProp b := by
  have hNe : (a == b) = false := beq_false_of_ne h
  unfold SASTState.setProp SASTState.lookupProp
  simp only [List.find?_cons, hNe]
  have hFilt : ∀ (xs : List (String × Value)),
      (xs.filter (fun kv => kv.1 != a)).find? (fun kv => kv.1 == b) =
        xs.find? (fun kv => kv.1 == b) := by
    intro xs
    induction xs with
    | nil => rfl
    | cons kv rest ih =>
        rcases kv with ⟨k, val⟩
        by_cases hka : k = a
        · subst hka; simp [hNe, ih]
        · have hBne : (k != a) = true := by simp [bne, hka]
          simp only [List.filter_cons, hBne, List.find?_cons]
          by_cases hkb : k = b
          · subst hkb; simp
          · have hKbF : (k == b) = false := beq_false_of_ne hkb
            simp [hKbF, ih]
  rw [hFilt]

theorem lookupProp_setProp_same_sast (s : SASTState) (nm : String) (v : Value)
    (h : s.lookupProp nm = some v) (k : String) :
    (s.setProp nm v).lookupProp k = s.lookupProp k := by
  by_cases hEq : nm = k
  · subst hEq; rw [lookupProp_setProp_self_sast, h]
  · exact lookupProp_setProp_ne_sast s v hEq

theorem lookupLocal_setLocal_self_lift (s : SASTState) (k : String) (v : Value) :
    (s.setLocal k v).lookupLocal k = some v := by
  simp [SASTState.setLocal, SASTState.lookupLocal]

theorem lookupLocal_setLocal_ne_lift (s : SASTState) {a b : String} (v : Value) (h : a ≠ b) :
    (s.setLocal a v).lookupLocal b = s.lookupLocal b := by
  have hNe : (a == b) = false := beq_false_of_ne h
  simp [SASTState.setLocal, SASTState.lookupLocal, hNe]

theorem SASTEqNonLu.setProp {s1 s2 : SASTState} (h : SASTEqNonLu s1 s2) (nm : String) (v : Value) :
    SASTEqNonLu (s1.setProp nm v) (s2.setProp nm v) where
  paramsEq := h.paramsEq
  outputsEq := h.outputsEq
  propsEq := fun k => by
    by_cases hEq : nm = k
    · subst hEq; rw [lookupProp_setProp_self_sast, lookupProp_setProp_self_sast]
    · rw [lookupProp_setProp_ne_sast _ _ hEq, lookupProp_setProp_ne_sast _ _ hEq, h.propsEq k]
  localsEq := h.localsEq
  txCtxEq := h.txCtxEq

theorem SASTEqNonLu.setProp_same {s1 s2 : SASTState} (h : SASTEqNonLu s1 s2)
    (nm : String) (v : Value) (hLk : s1.lookupProp nm = some v) :
    SASTEqNonLu (s1.setProp nm v) s2 where
  paramsEq := h.paramsEq
  outputsEq := h.outputsEq
  propsEq := fun k => (lookupProp_setProp_same_sast s1 nm v hLk k).trans (h.propsEq k)
  localsEq := h.localsEq
  txCtxEq := h.txCtxEq

theorem SASTEqNonLu.setLocal_lu {s1 s2 : SASTState} (h : SASTEqNonLu s1 s2)
    (nm : String) (v : Value) (hLu : isLuName nm = true) :
    SASTEqNonLu (s1.setLocal nm v) s2 where
  paramsEq := h.paramsEq
  outputsEq := h.outputsEq
  propsEq := h.propsEq
  localsEq := fun x hx => by
    have hNe : nm ≠ x := fun hEq => by subst hEq; rw [hLu] at hx; cases hx
    rw [lookupLocal_setLocal_ne_lift s1 v hNe]
    exact h.localsEq x hx
  txCtxEq := h.txCtxEq

theorem SASTEqNonLu.setLocal_both {s1 s2 : SASTState} (h : SASTEqNonLu s1 s2)
    (nm : String) (v : Value) :
    SASTEqNonLu (s1.setLocal nm v) (s2.setLocal nm v) where
  paramsEq := h.paramsEq
  outputsEq := h.outputsEq
  propsEq := h.propsEq
  localsEq := fun x hx => by
    by_cases hEq : nm = x
    · subst hEq; rw [lookupLocal_setLocal_self_lift, lookupLocal_setLocal_self_lift]
    · rw [lookupLocal_setLocal_ne_lift _ _ hEq, lookupLocal_setLocal_ne_lift _ _ hEq]
      exact h.localsEq x hx
  txCtxEq := h.txCtxEq

private theorem find?_filter_key_lift {α : Type} (p : String → Bool) (x : String) :
    ∀ (xs : List (String × α)),
      (xs.filter (fun kv => p kv.1)).find? (fun kv => kv.1 == x) =
        if p x then xs.find? (fun kv => kv.1 == x) else none
  | [] => by split <;> rfl
  | (k, v) :: rest => by
      simp only [List.filter_cons]
      by_cases hkx : k = x
      · subst hkx
        cases hpk : p k <;> simp [hpk, find?_filter_key_lift p k rest]
      · have hNe : (k == x) = false := beq_false_of_ne hkx
        cases p k <;> simp [hNe, find?_filter_key_lift p x rest]

theorem SASTState.lookupLocal_restoreScope_lift (after before : SASTState) (x : String) :
    (after.restoreScope before).lookupLocal x =
      if (before.lookupLocal x).isSome then after.lookupLocal x else none := by
  unfold SASTState.restoreScope SASTState.lookupLocal
  have h := find?_filter_key_lift (fun k => (before.lookupLocal k).isSome) x after.locals
  change Option.map Prod.snd ((after.locals.filter (fun kv => (before.lookupLocal kv.1).isSome)).find? (fun kv => kv.1 == x)) =
    if (before.lookupLocal x).isSome then Option.map Prod.snd (after.locals.find? (fun kv => kv.1 == x)) else none
  rw [h]
  cases (before.lookupLocal x).isSome <;> rfl

theorem SASTEqNonLu.restoreScope {a1 a2 b1 b2 : SASTState}
    (hA : SASTEqNonLu a1 a2) (hB : SASTEqNonLu b1 b2) :
    SASTEqNonLu (a1.restoreScope b1) (a2.restoreScope b2) where
  paramsEq := hA.paramsEq
  outputsEq := hA.outputsEq
  propsEq := hA.propsEq
  localsEq := fun x hx => by
    rw [SASTState.lookupLocal_restoreScope_lift, SASTState.lookupLocal_restoreScope_lift,
      hB.localsEq x hx, hA.localsEq x hx]
  txCtxEq := hA.txCtxEq

theorem serializeStatePropsChecked_lookupProp_congr (props : List ANFProperty)
    {s1 s2 : State} (hLk : ∀ nm, s1.lookupProp nm = s2.lookupProp nm) :
    serializeStatePropsChecked props s1 = serializeStatePropsChecked props s2 := by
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

/-! ## 2. `luName` Hygiene & Injectivity -/

theorem luName_startsWith (n : Nat) : isLuName (luName n) = true := by
  unfold isLuName luName
  simp [String.toList_append]

theorem luName_isSafe (n : Nat) : isSafeUserName (luName n) = true := by
  have hList : (luName n).toList = '_' :: '_' :: '_' :: 'l' :: 'u' :: '_' :: (toString n).toList := by
    unfold luName; simp [String.toList_append]
  unfold isSafeUserName isReservedTempName
  have hNe : (luName n).isEmpty = false := by
    cases hE : (luName n).isEmpty with
    | false => rfl
    | true =>
        have hNil : (luName n).toList = [] := by
          have : (luName n) = "" := String.isEmpty_iff.mp hE
          simp [this]
        rw [hList] at hNil; cases hNil
  rw [hNe, hList]
  rfl

theorem luName_inj {i j : Nat} (h : luName i = luName j) : i = j := by
  have h1 := congrArg (fun s => s.toList.drop 6) h
  simp [luName, String.toList_append] at h1
  exact nat_toString_inj (String.ext (by simpa [toString, Nat.repr] using h1))

theorem luName_ne_of_ne {i j : Nat} (h : i ≠ j) : luName i ≠ luName j :=
  fun heq => h (luName_inj heq)

private theorem txPreimage_not_lu : isLuName "txPreimage" = false := rfl

/-! ## 3. Well-Formedness Monotonicity & Preservation Under `liftUpdateChainsGo` -/

mutual
private theorem checkSExprWF_mono {methods : List SMethodAST} {allowCall : Bool}
    {params locs1 locs2 : List String} (hSub : ∀ x, x ∈ locs1 → x ∈ locs2) :
    ∀ e, checkSExprWF methods allowCall params locs1 e = true →
      checkSExprWF methods allowCall params locs2 e = true
  | .intLit _, h | .boolLit _, h | .bytesLit _, h | .prop _, h | .getStateScript, h => h
  | .var nm, h => by
      simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true] at h ⊢
      refine ⟨h.1, ?_⟩
      rcases h.2 with hL | hP
      · exact Or.inl (List.contains_iff_mem.mpr (hSub nm (List.contains_iff_mem.mp hL)))
      · exact Or.inr hP
  | .binOp _ l r _, h => by
      simp only [checkSExprWF, Bool.and_eq_true] at h ⊢
      exact ⟨checkSExprWF_mono hSub l h.1, checkSExprWF_mono hSub r h.2⟩
  | .unaryOp _ o _, h => checkSExprWF_mono hSub o h
  | .call _ args, h => checkSExprsWF_mono hSub args h
  | .methodCall _ args, h => by
      simp only [checkSExprWF, Bool.and_eq_true] at h ⊢
      exact ⟨⟨h.1.1, checkSExprsWF_mono hSub args h.1.2⟩, h.2⟩
  | .ternary c t e, h => by
      simp only [checkSExprWF, Bool.and_eq_true] at h ⊢
      exact ⟨⟨checkSExprWF_mono hSub c h.1.1, checkSExprWF_mono hSub t h.1.2⟩,
        checkSExprWF_mono hSub e h.2⟩
  | .arrayLit elems, h => checkSExprsWF_mono hSub elems h
  | .checkPreimage p _, h => checkSExprWF_mono hSub p h
  | .currentBlockHeight true, h => h
  | .currentBlockHeight false, h => by
      simp only [checkSExprWF, Bool.false_eq_true, ↓reduceIte, Bool.or_eq_true] at h ⊢
      rcases h with hL | hP
      · exact Or.inl (List.contains_iff_mem.mpr (hSub "txPreimage" (List.contains_iff_mem.mp hL)))
      · exact Or.inr hP

private theorem checkSExprsWF_mono {methods : List SMethodAST} {allowCall : Bool}
    {params locs1 locs2 : List String} (hSub : ∀ x, x ∈ locs1 → x ∈ locs2) :
    ∀ es, checkSExprsWF methods allowCall params locs1 es = true →
      checkSExprsWF methods allowCall params locs2 es = true
  | [], _ => rfl
  | e :: es, h => by
      simp only [checkSExprsWF, Bool.and_eq_true] at h ⊢
      exact ⟨checkSExprWF_mono hSub e h.1, checkSExprsWF_mono hSub es h.2⟩
end

private theorem not_mem_of_not_lu {locs1 locs2 : List String} {nm : String}
    (hExtra : ∀ x, x ∈ locs2 → x ∉ locs1 → isLuName x = true)
    (hNot1 : locs1.contains nm = false)
    (hNoLu : isLuName nm = false) :
    locs2.contains nm = false := by
  cases hC : locs2.contains nm with
  | false => rfl
  | true =>
      have hM2 : nm ∈ locs2 := List.contains_iff_mem.mp hC
      have hNotM1 : nm ∉ locs1 := fun hm => by
        have := List.contains_iff_mem.mpr hm; rw [hNot1] at this; cases this
      have hLu := hExtra nm hM2 hNotM1
      rw [hNoLu] at hLu; cases hLu

private theorem updatedProps_noLu {propNames : List String} {methods : List SMethodAST}
    {allowReturn allowCall : Bool}
    (hPropNoLu : ∀ p ∈ propNames, isLuName p = false) :
    ∀ (ss : List SStmt) (params locals : List String),
      checkSStmtsWF propNames methods allowReturn allowCall params locals ss = true →
      ∀ r ∈ updatedPropsSStmts ss, isLuName r = false
  | [], _, _, _, _, hr => by cases hr
  | [.returnStmt _], _, _, _, _, hr => by simp [updatedPropsSStmts, updatedPropsSStmt] at hr
  | .returnStmt _ :: _ :: _, _, _, hWF, _, _ => by simp [checkSStmtsWF] at hWF
  | .varDecl nm _ :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.nil_append] at hr
      exact updatedProps_noLu hPropNoLu rest params (nm :: locals) hWF.2 r hr
  | .assign _ _ :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.nil_append] at hr
      exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hr
  | .updateProp nm _ :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.cons_append, List.nil_append, List.mem_cons] at hr
      rcases hr with rfl | hr'
      · exact hPropNoLu r (List.contains_iff_mem.mp hWF.1.1.2)
      · exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hr'
  | .assert _ :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.nil_append] at hr
      exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hr
  | .ifStmt _ thn els :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.mem_append] at hr
      rcases hr with (hT | hE) | hR
      · exact updatedProps_noLu hPropNoLu thn params locals hWF.1.1.2 r hT
      · exact updatedProps_noLu hPropNoLu els params locals hWF.1.2 r hE
      · exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hR
  | .ifOutput _ thn els bn :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.mem_append] at hr
      rcases hr with (hT | hE) | hR
      · exact updatedProps_noLu hPropNoLu thn params locals hWF.1.1.2 r hT
      · exact updatedProps_noLu hPropNoLu els params locals hWF.1.2 r hE
      · exact updatedProps_noLu hPropNoLu rest params (bn :: locals) hWF.2 r hR
  | .forLoop iv _ _ _ body :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.mem_append] at hr
      rcases hr with hB | hR
      · exact updatedProps_noLu hPropNoLu body (iv :: params) locals hWF.1.2 r hB
      · exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hR
  | .deserializeState _ :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.nil_append] at hr
      exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hr
  | .addOutput _ _ bn :: rest, params, locals, hWF, r, hr => by
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.nil_append] at hr
      cases bn with
      | none =>
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hr
      | some nm =>
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          exact updatedProps_noLu hPropNoLu rest params (nm :: locals) hWF.2.2 r hr
  | .addRawOutput _ _ bn :: rest, params, locals, hWF, r, hr => by
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.nil_append] at hr
      cases bn with
      | none =>
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hr
      | some nm =>
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          exact updatedProps_noLu hPropNoLu rest params (nm :: locals) hWF.2.2 r hr
  | .addDataOutput _ _ bn :: rest, params, locals, hWF, r, hr => by
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.nil_append] at hr
      cases bn with
      | none =>
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hr
      | some nm =>
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          exact updatedProps_noLu hPropNoLu rest params (nm :: locals) hWF.2.2 r hr
  | .callMethod _ _ :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.nil_append] at hr
      exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hr
  | .exprStmt _ :: rest, params, locals, hWF, r, hr => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      simp only [updatedPropsSStmts, updatedPropsSStmt, List.nil_append] at hr
      exact updatedProps_noLu hPropNoLu rest params locals hWF.2 r hr

/-- `checkSStmtsWF` is preserved when extra `___lu_*` names (absent from `ss`'s declarations
and from `propNames`) are added to `locals`. -/
private theorem checkSStmtsWF_add_lu {propNames : List String} {methods : List SMethodAST}
    {allowReturn allowCall : Bool}
    (hPropNoLu : ∀ p ∈ propNames, isLuName p = false) :
    ∀ (ss : List SStmt) (params locs1 locs2 : List String),
      (∀ x, x ∈ locs1 → x ∈ locs2) →
      (∀ x, x ∈ locs2 → x ∉ locs1 → isLuName x = true) →
      noLuPrefixSStmts ss = true →
      checkSStmtsWF propNames methods allowReturn allowCall params locs1 ss = true →
      checkSStmtsWF propNames methods allowReturn allowCall params locs2 ss = true
  | [], _, _, _, _, _, _, _ => by simp [checkSStmtsWF]
  | [.returnStmt e], _, _, _, hSub, _, _, hWF => by
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
      exact ⟨hWF.1, checkSExprWF_mono hSub e hWF.2⟩
  | .returnStmt _ :: _ :: _, _, _, _, _, _, _, hWF => by simp [checkSStmtsWF] at hWF
  | .varDecl nm init :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
      have hNotLoc2 := not_mem_of_not_lu hExtra hWF.1.1.1.2 hNoLu.1
      refine ⟨⟨⟨⟨hWF.1.1.1.1, hNotLoc2⟩, hWF.1.1.2⟩, checkSExprWF_mono hSub init hWF.1.2⟩, ?_⟩
      exact checkSStmtsWF_add_lu hPropNoLu rest params (nm :: locs1) (nm :: locs2)
        (fun x hx => by
          simp only [List.mem_cons] at hx ⊢
          rcases hx with rfl | hx'; exact Or.inl rfl; exact Or.inr (hSub x hx'))
        (fun x hx hnx => by
          simp only [List.mem_cons, not_or] at hx hnx
          rcases hx with rfl | hx'; exact absurd rfl hnx.1; exact hExtra x hx' hnx.2)
        hNoLu.2 hWF.2
  | .assign nm val :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
      exact ⟨⟨⟨hWF.1.1.1, List.contains_iff_mem.mpr (hSub nm (List.contains_iff_mem.mp hWF.1.1.2))⟩,
        checkSExprWF_mono hSub val hWF.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
  | .updateProp nm val :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
      exact ⟨⟨⟨hWF.1.1.1, hWF.1.1.2⟩, checkSExprWF_mono hSub val hWF.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
  | .assert cond :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
      exact ⟨checkSExprWF_mono hSub cond hWF.1,
        checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
  | .ifStmt cond thn els :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
      have hDisj :
          ((dedupStringsOrder [] (directAssignedNamesSStmts thn ++ directAssignedNamesSStmts els)).filter
              (locs2.contains ·)).all
            (fun r => !(updatedPropsSStmts thn ++ updatedPropsSStmts els).contains r) = true := by
        rw [List.all_eq_true]
        intro r hr
        rw [List.mem_filter] at hr
        by_cases hIn1 : r ∈ locs1
        · have hInF1 : r ∈ (dedupStringsOrder [] (directAssignedNamesSStmts thn ++ directAssignedNamesSStmts els)).filter
              (locs1.contains ·) :=
            List.mem_filter.mpr ⟨hr.1, List.contains_iff_mem.mpr hIn1⟩
          exact List.all_eq_true.mp hWF.1.1.1.1 r hInF1
        · have hLu : isLuName r = true := hExtra r (List.contains_iff_mem.mp hr.2) hIn1
          simp only [Bool.not_eq_true']
          cases hC : (updatedPropsSStmts thn ++ updatedPropsSStmts els).contains r with
          | false => rfl
          | true =>
              have hMemP := List.contains_iff_mem.mp hC
              rw [List.mem_append] at hMemP
              have hNo : isLuName r = false := by
                rcases hMemP with hT | hE
                · exact updatedProps_noLu hPropNoLu thn params locs1 hWF.1.1.2 r hT
                · exact updatedProps_noLu hPropNoLu els params locs1 hWF.1.2 r hE
              rw [hLu] at hNo; cases hNo
      exact ⟨⟨⟨⟨hDisj, checkSExprWF_mono hSub cond hWF.1.1.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu thn params locs1 locs2 hSub hExtra hNoLu.1.1 hWF.1.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu els params locs1 locs2 hSub hExtra hNoLu.1.2 hWF.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
  | .ifOutput cond thn els bn :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
      have hNotLoc2 := not_mem_of_not_lu hExtra hWF.1.1.1.1.1.1.1.2 hNoLu.1.1.1
      refine ⟨⟨⟨⟨⟨⟨⟨⟨hWF.1.1.1.1.1.1.1.1, hNotLoc2⟩, hWF.1.1.1.1.1.1.2⟩,
        hWF.1.1.1.1.1.2⟩, hWF.1.1.1.1.2⟩, checkSExprWF_mono hSub cond hWF.1.1.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu thn params locs1 locs2 hSub hExtra hNoLu.1.1.2 hWF.1.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu els params locs1 locs2 hSub hExtra hNoLu.1.2 hWF.1.2⟩, ?_⟩
      exact checkSStmtsWF_add_lu hPropNoLu rest params (bn :: locs1) (bn :: locs2)
        (fun x hx => by
          simp only [List.mem_cons] at hx ⊢
          rcases hx with rfl | hx'; exact Or.inl rfl; exact Or.inr (hSub x hx'))
        (fun x hx hnx => by
          simp only [List.mem_cons, not_or] at hx hnx
          rcases hx with rfl | hx'; exact absurd rfl hnx.1; exact hExtra x hx' hnx.2)
        hNoLu.2 hWF.2
  | .forLoop iv st cnt step body :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
      have hNotLoc2 := not_mem_of_not_lu hExtra hWF.1.1.1.2 hNoLu.1.1
      exact ⟨⟨⟨⟨hWF.1.1.1.1, hNotLoc2⟩, hWF.1.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu body (iv :: params) locs1 locs2 hSub hExtra hNoLu.1.2 hWF.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
  | .deserializeState pre :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
      exact ⟨checkSExprWF_mono hSub pre hWF.1,
        checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
  | .addOutput sats svs bn :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      cases bn with
      | none =>
          simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
          exact ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprsWF_mono hSub svs hWF.1.2⟩,
            checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
      | some nm =>
          simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
          simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
          have hNotLoc2 := not_mem_of_not_lu hExtra hWF.2.1.1.2 hNoLu.1
          refine ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprsWF_mono hSub svs hWF.1.2⟩,
            ⟨⟨hWF.2.1.1.1, hNotLoc2⟩, hWF.2.1.2⟩, ?_⟩
          exact checkSStmtsWF_add_lu hPropNoLu rest params (nm :: locs1) (nm :: locs2)
            (fun x hx => by
              simp only [List.mem_cons] at hx ⊢
              rcases hx with rfl | hx'; exact Or.inl rfl; exact Or.inr (hSub x hx'))
            (fun x hx hnx => by
              simp only [List.mem_cons, not_or] at hx hnx
              rcases hx with rfl | hx'; exact absurd rfl hnx.1; exact hExtra x hx' hnx.2)
            hNoLu.2 hWF.2.2
  | .addRawOutput sats sb bn :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      cases bn with
      | none =>
          simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
          exact ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprWF_mono hSub sb hWF.1.2⟩,
            checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
      | some nm =>
          simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
          simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
          have hNotLoc2 := not_mem_of_not_lu hExtra hWF.2.1.1.2 hNoLu.1
          refine ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprWF_mono hSub sb hWF.1.2⟩,
            ⟨⟨hWF.2.1.1.1, hNotLoc2⟩, hWF.2.1.2⟩, ?_⟩
          exact checkSStmtsWF_add_lu hPropNoLu rest params (nm :: locs1) (nm :: locs2)
            (fun x hx => by
              simp only [List.mem_cons] at hx ⊢
              rcases hx with rfl | hx'; exact Or.inl rfl; exact Or.inr (hSub x hx'))
            (fun x hx hnx => by
              simp only [List.mem_cons, not_or] at hx hnx
              rcases hx with rfl | hx'; exact absurd rfl hnx.1; exact hExtra x hx' hnx.2)
            hNoLu.2 hWF.2.2
  | .addDataOutput sats sb bn :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      cases bn with
      | none =>
          simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
          exact ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprWF_mono hSub sb hWF.1.2⟩,
            checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
      | some nm =>
          simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
          simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
          have hNotLoc2 := not_mem_of_not_lu hExtra hWF.2.1.1.2 hNoLu.1
          refine ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprWF_mono hSub sb hWF.1.2⟩,
            ⟨⟨hWF.2.1.1.1, hNotLoc2⟩, hWF.2.1.2⟩, ?_⟩
          exact checkSStmtsWF_add_lu hPropNoLu rest params (nm :: locs1) (nm :: locs2)
            (fun x hx => by
              simp only [List.mem_cons] at hx ⊢
              rcases hx with rfl | hx'; exact Or.inl rfl; exact Or.inr (hSub x hx'))
            (fun x hx hnx => by
              simp only [List.mem_cons, not_or] at hx hnx
              rcases hx with rfl | hx'; exact absurd rfl hnx.1; exact hExtra x hx' hnx.2)
            hNoLu.2 hWF.2.2
  | .callMethod nm args :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
      exact ⟨⟨⟨hWF.1.1.1, checkSExprsWF_mono hSub args hWF.1.1.2⟩, hWF.1.2⟩,
        checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩
  | .exprStmt e :: rest, params, locs1, locs2, hSub, hExtra, hNoLu, hWF => by
      simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
      exact ⟨checkSExprWF_mono hSub e hWF.1,
        checkSStmtsWF_add_lu hPropNoLu rest params locs1 locs2 hSub hExtra hNoLu.2 hWF.2⟩

private theorem checkSExprWF_andVarChain {methods : List SMethodAST} {allowCall : Bool}
    {params locals : List String} :
    ∀ ns, (∀ nm ∈ ns, isSafeUserName nm = true ∧ nm ∈ locals) →
      checkSExprWF methods allowCall params locals (andVarChain ns) = true := by
  intro ns hAll
  cases ns with
  | nil => rfl
  | cons n0 rest =>
      have h0 := hAll n0 (.head _)
      cases rest with
      | nil =>
          simp only [andVarChain, checkSExprWF, Bool.and_eq_true, Bool.or_eq_true]
          exact ⟨h0.1, Or.inl (List.contains_iff_mem.mpr h0.2)⟩
      | cons n1 rest' =>
          have hFold : ∀ (xs : List String) (acc : SExpr),
              checkSExprWF methods allowCall params locals acc = true →
              (∀ nm ∈ xs, isSafeUserName nm = true ∧ nm ∈ locals) →
              checkSExprWF methods allowCall params locals
                (xs.foldl (fun a r => .binOp "&&" a (.var r) (some "bool")) acc) = true := by
            intro xs
            induction xs with
            | nil => intro acc hA _; exact hA
            | cons x xs' ih =>
                intro acc hA hXs
                have hx := hXs x (.head _)
                simp only [List.foldl_cons]
                apply ih
                · simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true]
                  exact ⟨hA, hx.1, Or.inl (List.contains_iff_mem.mpr hx.2)⟩
                · intro y hy; exact hXs y (.tail _ hy)
          exact hFold (n1 :: rest') (.var n0)
            (by
              simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true]
              exact ⟨h0.1, Or.inl (List.contains_iff_mem.mpr h0.2)⟩)
            (fun y hy => hAll y (.tail _ hy))

private theorem checkSExprWF_orVarChain {methods : List SMethodAST} {allowCall : Bool}
    {params locals : List String} :
    ∀ ns, (∀ nm ∈ ns, isSafeUserName nm = true ∧ nm ∈ locals) →
      checkSExprWF methods allowCall params locals (orVarChain ns) = true := by
  intro ns hAll
  cases ns with
  | nil => rfl
  | cons n0 rest =>
      have h0 := hAll n0 (.head _)
      cases rest with
      | nil =>
          simp only [orVarChain, checkSExprWF, Bool.and_eq_true, Bool.or_eq_true]
          exact ⟨h0.1, Or.inl (List.contains_iff_mem.mpr h0.2)⟩
      | cons n1 rest' =>
          have hFold : ∀ (xs : List String) (acc : SExpr),
              checkSExprWF methods allowCall params locals acc = true →
              (∀ nm ∈ xs, isSafeUserName nm = true ∧ nm ∈ locals) →
              checkSExprWF methods allowCall params locals
                (xs.foldl (fun a r => .binOp "||" a (.var r) (some "bool")) acc) = true := by
            intro xs
            induction xs with
            | nil => intro acc hA _; exact hA
            | cons x xs' ih =>
                intro acc hA hXs
                have hx := hXs x (.head _)
                simp only [List.foldl_cons]
                apply ih
                · simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true]
                  exact ⟨hA, hx.1, Or.inl (List.contains_iff_mem.mpr hx.2)⟩
                · intro y hy; exact hXs y (.tail _ hy)
          exact hFold (n1 :: rest') (.var n0)
            (by
              simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true]
              exact ⟨h0.1, Or.inl (List.contains_iff_mem.mpr h0.2)⟩)
            (fun y hy => hAll y (.tail _ hy))

private theorem peelUpdateChain_spec {propNames : List String} {methods : List SMethodAST}
    {params locals : List String} {x : String} :
    ∀ (els : List SStmt) (bs : List (Int × String × SExpr)),
      peelUpdateChain propNames x els = some bs →
      checkSStmtsWF propNames methods false true params locals els = true →
      ∀ b ∈ bs, b.2.1 ∈ propNames ∧ isSafeUserName b.2.1 = true ∧
        checkSExprWF methods true params locals b.2.2 = true := by
  intro els
  refine Nat.strongRecOn (motive := fun n => ∀ (els : List SStmt), sizeOf els = n →
      ∀ (bs : List (Int × String × SExpr)),
      peelUpdateChain propNames x els = some bs →
      checkSStmtsWF propNames methods false true params locals els = true →
      ∀ b ∈ bs, b.2.1 ∈ propNames ∧ isSafeUserName b.2.1 = true ∧
        checkSExprWF methods true params locals b.2.2 = true) (sizeOf els) ?_ els rfl
  intro n ih els hSz bs hPeel hWF
  cases els with
  | nil => simp [peelUpdateChain] at hPeel
  | cons st rest =>
      cases rest with
      | cons _ _ => simp [peelUpdateChain] at hPeel
      | nil =>
          cases st with
          | assert c =>
              cases c with
              | boolLit b =>
                  cases b with
                  | true => simp [peelUpdateChain] at hPeel
                  | false =>
                      simp [peelUpdateChain] at hPeel
                      subst hPeel; intro _ hm; cases hm
              | _ => simp [peelUpdateChain] at hPeel
          | ifStmt cond thn els' =>
              cases thn with
              | cons u tRest =>
                  cases tRest with
                  | cons _ _ => simp [peelUpdateChain] at hPeel
                  | nil =>
                      cases u with
                      | updateProp p e =>
                          unfold peelUpdateChain at hPeel
                          cases hM : matchVarIntEq? cond with
                          | none => rw [hM] at hPeel; cases hPeel
                          | some xk =>
                              rcases xk with ⟨x', k⟩
                              rw [hM] at hPeel; dsimp only at hPeel
                              split at hPeel
                              · cases hRec : peelUpdateChain propNames x els' with
                                | none => rw [hRec] at hPeel; cases hPeel
                                | some restBs =>
                                    rw [hRec] at hPeel; dsimp only at hPeel
                                    injection hPeel with hBsEq
                                    subst hBsEq
                                    simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                                    intro b hb
                                    simp only [List.mem_cons] at hb
                                    rcases hb with rfl | hb'
                                    · exact ⟨List.contains_iff_mem.mp hWF.1.1.2.1.1.2,
                                        hWF.1.1.2.1.1.1, hWF.1.1.2.1.2⟩
                                    · exact ih (sizeOf els') (by subst hSz; simp; omega) els' rfl restBs hRec hWF.1.2 b hb'
                              · cases hPeel
                      | _ => simp [peelUpdateChain] at hPeel
              | nil => simp [peelUpdateChain] at hPeel
          | _ => simp [peelUpdateChain] at hPeel

private theorem extractUpdateChain_spec {propNames : List String} {methods : List SMethodAST}
    {params locals : List String} {st : SStmt} {x : String}
    {branches : List (Int × String × SExpr)}
    (hExt : extractUpdateChain propNames st = some (x, branches))
    (hWF : checkSStmtsWF propNames methods false true params locals [st] = true) :
    isSafeUserName x = true ∧
    (locals.contains x = true ∨ params.contains x = true) ∧
    branches.length ≥ 2 ∧
    (dedupStringsOrder [] (branches.map (fun b => b.2.1))).length = branches.length ∧
    ∀ b ∈ branches, b.2.1 ∈ propNames ∧ isSafeUserName b.2.1 = true ∧
      checkSExprWF methods true params locals b.2.2 = true := by
  cases st with
  | ifStmt cond thn els =>
      cases thn with
      | cons u tRest =>
          cases tRest with
          | nil =>
              cases u with
              | updateProp p e =>
                  unfold extractUpdateChain at hExt
                  dsimp only at hExt
                  cases hM : matchVarIntEq? cond with
                  | none => rw [hM] at hExt; cases hExt
                  | some xk =>
                      rcases xk with ⟨x', k⟩
                      rw [hM] at hExt; dsimp only at hExt
                      split at hExt
                      · cases hP : peelUpdateChain propNames x' els with
                        | none => rw [hP] at hExt; cases hExt
                        | some restBs =>
                            rw [hP] at hExt; dsimp only at hExt
                            split at hExt
                            · rename_i hLenDup
                              injection hExt with hPair
                              cases hPair
                              simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hLenDup
                              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                              have hVarWF : checkSExprWF methods true params locals (.var x) = true := by
                                cases cond with
                                | binOp op l r rt =>
                                    cases l with
                                    | var xv =>
                                        cases r with
                                        | intLit kv =>
                                            unfold matchVarIntEq? at hM
                                            dsimp only at hM
                                            split at hM
                                            · injection hM with hM'; cases hM'
                                              simp only [checkSExprWF, Bool.and_eq_true] at hWF ⊢
                                              exact hWF.1.1.1.2.1
                                            · cases hM
                                        | _ => simp [matchVarIntEq?] at hM
                                    | _ => simp [matchVarIntEq?] at hM
                                | _ => simp [matchVarIntEq?] at hM
                              simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true] at hVarWF
                              refine ⟨hVarWF.1, hVarWF.2, hLenDup.1, ?_, ?_⟩
                              · simpa using hLenDup.2
                              · intro b hb
                                simp only [List.mem_cons] at hb
                                rcases hb with rfl | hb'
                                · exact ⟨List.contains_iff_mem.mp hWF.1.1.2.1.1.2,
                                    hWF.1.1.2.1.1.1, hWF.1.1.2.1.2⟩
                                · exact peelUpdateChain_spec els restBs hP hWF.1.2 b hb'
                            · cases hExt
                      · cases hExt
              | _ => simp [extractUpdateChain] at hExt
          | cons _ _ => simp [extractUpdateChain] at hExt
      | nil => simp [extractUpdateChain] at hExt
  | _ => simp [extractUpdateChain] at hExt

private theorem not_contains_luName_of_ge {params locals : List String} {nextId k : Nat}
    (hPar : ∀ p ∈ params, isLuName p = false)
    (hLoc : ∀ l ∈ locals, isLuName l = false ∨ ∃ j < nextId, l = luName j)
    (hk : nextId ≤ k) :
    params.contains (luName k) = false ∧ locals.contains (luName k) = false := by
  constructor
  · cases hC : params.contains (luName k) with
    | false => rfl
    | true =>
        have h1 := hPar (luName k) (List.contains_iff_mem.mp hC)
        rw [luName_startsWith] at h1; cases h1
  · cases hC : locals.contains (luName k) with
    | false => rfl
    | true =>
        rcases hLoc (luName k) (List.contains_iff_mem.mp hC) with h1 | ⟨j, hj, hEq⟩
        · rw [luName_startsWith] at h1; cases h1
        · have := luName_inj hEq; omega

private theorem checkSStmtsWF_condDecls {propNames : List String} {methods : List SMethodAST}
    {params : List String} {x : String}
    (hPar : ∀ p ∈ params, isLuName p = false)
    (hXSafe : isSafeUserName x = true) :
    ∀ (bs : List (Int × String × SExpr)) (baseId off : Nat) (locals : List String) (tail : List SStmt),
      (locals.contains x = true ∨ params.contains x = true) →
      (∀ l ∈ locals, isLuName l = false ∨ ∃ j < baseId + off, l = luName j) →
      (∀ locals',
        (∀ y, y ∈ locals → y ∈ locals') →
        (∀ y, y ∈ locals' → y ∉ locals → isLuName y = true) →
        (∀ i, i < bs.length → luName (baseId + off + i) ∈ locals') →
        (∀ l ∈ locals', isLuName l = false ∨ ∃ j < baseId + off + bs.length, l = luName j) →
        checkSStmtsWF propNames methods false true params locals' tail = true) →
      checkSStmtsWF propNames methods false true params locals
        ((bs.zipIdx off).map (fun ((k, _, _), i) =>
          SStmt.varDecl (luName (baseId + i)) (.binOp "===" (.var x) (.intLit k) (some "bigint"))) ++ tail) = true
  | [], _, _, locals, tail, _, hLoc, hTail => by
      simp only [List.zipIdx_nil, List.map_nil, List.nil_append]
      exact hTail locals (fun _ h => h) (fun _ h hn => absurd h hn) (fun _ hi => by cases hi) (by simpa using hLoc)
  | (k, p, e) :: rest, baseId, off, locals, tail, hXIn, hLoc, hTail => by
      simp only [List.zipIdx_cons, List.map_cons, List.cons_append, checkSStmtsWF,
        Bool.and_eq_true, Bool.not_eq_true']
      have ⟨hNotP, hNotL⟩ := not_contains_luName_of_ge hPar hLoc (Nat.le_refl (baseId + off))
      refine ⟨⟨⟨⟨luName_isSafe _, hNotL⟩, hNotP⟩, ?_⟩, ?_⟩
      · simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true, hXSafe, hXIn, true_and]
      · have hXIn' : (luName (baseId + off) :: locals).contains x = true ∨ params.contains x = true := by
          rcases hXIn with hL | hP
          · exact Or.inl (List.contains_iff_mem.mpr (.tail _ (List.contains_iff_mem.mp hL)))
          · exact Or.inr hP
        have hLoc' : ∀ l ∈ luName (baseId + off) :: locals,
            isLuName l = false ∨ ∃ j < baseId + (off + 1), l = luName j := by
          intro l hl; simp only [List.mem_cons] at hl
          rcases hl with rfl | hl'
          · exact Or.inr ⟨baseId + off, by omega, rfl⟩
          · rcases hLoc l hl' with h1 | ⟨j, hj, hEq⟩
            · exact Or.inl h1
            · exact Or.inr ⟨j, by omega, hEq⟩
        exact checkSStmtsWF_condDecls hPar hXSafe rest baseId (off + 1) (luName (baseId + off) :: locals) tail
          hXIn' hLoc' (fun locals' hSub hExt hConds hLocB => by
            apply hTail locals'
            · intro y hy; exact hSub y (.tail _ hy)
            · intro y hy hny
              by_cases hEq : y = luName (baseId + off)
              · subst hEq; exact luName_startsWith _
              · exact hExt y hy (by simp [List.mem_cons, hEq, hny])
            · intro i hi
              cases i with
              | zero => simpa using hSub (luName (baseId + off)) (.head _)
              | succ i' =>
                  have hi' : i' < rest.length := by simp at hi; omega
                  simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using hConds i' hi'
            · intro l hl
              rcases hLocB l hl with h1 | ⟨j, hj, hEq⟩
              · exact Or.inl h1
              · exact Or.inr ⟨j, by simp at hj ⊢; omega, hEq⟩)

private theorem buildLiftEffs_spec {propNames : List String} {methods : List SMethodAST}
    {params : List String}
    (hPar : ∀ p ∈ params, isLuName p = false) :
    ∀ (bs : List (Int × String × SExpr)) (condBase nextId i : Nat) (negNames locals : List String)
      (tail : List SStmt),
      (∀ k, k < i + bs.length → luName (condBase + k) ∈ locals) →
      (∀ nm ∈ negNames, isSafeUserName nm = true ∧ nm ∈ locals) →
      (∀ l ∈ locals, isLuName l = false ∨ ∃ j < nextId, l = luName j) →
      (let (effDecls, effNames, finalId) := buildLiftEffs condBase nextId i negNames bs
       effNames.length = bs.length ∧
       nextId ≤ finalId ∧
       ((∀ locals',
          (∀ y, y ∈ locals → y ∈ locals') →
          (∀ y, y ∈ locals' → y ∉ locals → isLuName y = true) →
          (∀ nm ∈ effNames, isSafeUserName nm = true ∧ nm ∈ locals') →
          (∀ l ∈ locals', isLuName l = false ∨ ∃ j < finalId, l = luName j) →
          checkSStmtsWF propNames methods false true params locals' tail = true) →
        checkSStmtsWF propNames methods false true params locals (effDecls ++ tail) = true))
  | [], _, nextId, _, _, locals, tail, _, _, hLoc => by
      simp only [buildLiftEffs, List.nil_append]
      exact ⟨rfl, Nat.le_refl _, fun hT => hT locals (fun _ h => h) (fun _ h hn => absurd h hn) (fun _ h => by cases h) hLoc⟩
  | b0 :: rest, condBase, nextId, i, negNames, locals, tail, hConds, hNegs, hLoc => by
      cases i with
      | zero =>
          simp only [buildLiftEffs, beq_self_eq_true, ↓reduceIte]
          have hRec := buildLiftEffs_spec (propNames := propNames) (methods := methods) hPar rest condBase nextId 1 [] locals tail
            (fun k hk => hConds k (by simp at hk ⊢; omega))
            (fun _ h => by cases h) hLoc
          rcases hRec with ⟨hLen, hLe, hWFRec⟩
          refine ⟨by simp [hLen], hLe, fun hTail => hWFRec (fun locals' hSub hExt hEffs hLoc' => ?_)⟩
          apply hTail locals' hSub hExt
          · intro nm hnm
            simp only [List.mem_cons] at hnm
            rcases hnm with rfl | hnm'
            · exact ⟨luName_isSafe _, hSub _ (by simpa using hConds 0 (by simp))⟩
            · exact hEffs nm hnm'
          · exact hLoc'
      | succ i' =>
          simp only [buildLiftEffs, Nat.succ_ne_zero, beq_iff_eq, ↓reduceIte]
          have ⟨hNotP0, hNotL0⟩ := not_contains_luName_of_ge hPar hLoc (Nat.le_refl nextId)
          have hLoc1 : ∀ l ∈ luName nextId :: locals,
              isLuName l = false ∨ ∃ j < nextId + 1, l = luName j := by
            intro l hl; simp only [List.mem_cons] at hl
            rcases hl with rfl | hl'
            · exact Or.inr ⟨nextId, by omega, rfl⟩
            · rcases hLoc l hl' with h1 | ⟨j, hj, hEq⟩
              · exact Or.inl h1
              · exact Or.inr ⟨j, by omega, hEq⟩
          have ⟨hNotP1, hNotL1⟩ := not_contains_luName_of_ge hPar hLoc1 (Nat.le_refl (nextId + 1))
          have hLoc2 : ∀ l ∈ luName (nextId + 1) :: luName nextId :: locals,
              isLuName l = false ∨ ∃ j < nextId + 2, l = luName j := by
            intro l hl; rw [List.mem_cons] at hl
            rcases hl with rfl | hl'
            · exact Or.inr ⟨nextId + 1, by omega, rfl⟩
            · rcases hLoc1 l hl' with h1 | ⟨j, hj, hEq⟩
              · exact Or.inl h1
              · exact Or.inr ⟨j, by omega, hEq⟩
          have hNegs1 : ∀ nm ∈ negNames ++ [luName nextId],
              isSafeUserName nm = true ∧ nm ∈ luName nextId :: locals := by
            intro nm hnm; rw [List.mem_append] at hnm
            rcases hnm with h1 | h2
            · exact ⟨(hNegs nm h1).1, .tail _ (hNegs nm h1).2⟩
            · simp at h2; subst h2; exact ⟨luName_isSafe _, .head _⟩
          have hNegs2 : ∀ nm ∈ negNames ++ [luName nextId],
              isSafeUserName nm = true ∧ nm ∈ luName (nextId + 1) :: luName nextId :: locals :=
            fun nm hnm => ⟨(hNegs1 nm hnm).1, .tail _ (hNegs1 nm hnm).2⟩
          have hRec := buildLiftEffs_spec (propNames := propNames) (methods := methods) hPar rest condBase (nextId + 2) (i' + 2)
            (negNames ++ [luName nextId]) (luName (nextId + 1) :: luName nextId :: locals) tail
            (fun k hk => .tail _ (.tail _ (hConds k (by simp at hk ⊢; omega))))
            hNegs2 hLoc2
          rcases hRec with ⟨hLen, hLe, hWFRec⟩
          refine ⟨by simp [hLen], Nat.le_trans (by omega) hLe, fun hTail => ?_⟩
          simp only [List.cons_append, checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true']
          have hPrevMem : luName (condBase + (i' + 1) - 1) ∈ locals := by
            have := hConds i' (by simp; omega)
            simpa [Nat.add_assoc, Nat.add_sub_cancel] using this
          have hCurMem : luName (condBase + (i' + 1)) ∈ luName nextId :: locals :=
            .tail _ (hConds (i' + 1) (by simp))
          refine ⟨⟨⟨⟨luName_isSafe _, hNotL0⟩, hNotP0⟩, ?_⟩,
            ⟨⟨⟨luName_isSafe _, hNotL1⟩, hNotP1⟩, ?_⟩, ?_⟩
          · simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true]
            exact ⟨luName_isSafe _, Or.inl (List.contains_iff_mem.mpr hPrevMem)⟩
          · simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true]
            exact ⟨checkSExprWF_andVarChain _ hNegs1,
              luName_isSafe _, Or.inl (List.contains_iff_mem.mpr hCurMem)⟩
          · exact hWFRec (fun locals' hSub hExt hEffs hLoc' => by
              apply hTail locals' (fun y hy => hSub y (.tail _ (.tail _ hy)))
              · intro y hy hny
                by_cases h1 : y = luName (nextId + 1)
                · subst h1; exact luName_startsWith _
                · by_cases h2 : y = luName nextId
                  · subst h2; exact luName_startsWith _
                  · exact hExt y hy (by simp [List.mem_cons, h1, h2, hny])
              · intro nm hnm; simp only [List.mem_cons] at hnm
                rcases hnm with rfl | hnm'
                · exact ⟨luName_isSafe _, hSub _ (.head _)⟩
                · exact hEffs nm hnm'
              · exact hLoc')

private theorem checkSStmtsWF_liftUpdates {propNames : List String} {methods : List SMethodAST}
    {params : List String}
    (hPar : ∀ p ∈ params, isLuName p = false)
    (hPropNePre : ∀ p ∈ propNames, p ≠ "txPreimage") :
    ∀ (pairs : List ((Int × String × SExpr) × String)) (afterEffId off : Nat)
      (locals : List String) (tail : List SStmt),
      (∀ pe ∈ pairs,
        pe.1.2.1 ∈ propNames ∧ isSafeUserName pe.1.2.1 = true ∧
        checkSExprWF methods true params locals pe.1.2.2 = true ∧
        isSafeUserName pe.2 = true ∧ pe.2 ∈ locals) →
      (∀ l ∈ locals, isLuName l = false ∨ ∃ j < afterEffId + off, l = luName j) →
      (∀ locals',
        (∀ y, y ∈ locals → y ∈ locals') →
        (∀ y, y ∈ locals' → y ∉ locals → isLuName y = true) →
        (∀ l ∈ locals', isLuName l = false ∨ ∃ j < afterEffId + off + pairs.length, l = luName j) →
        checkSStmtsWF propNames methods false true params locals' tail = true) →
      checkSStmtsWF propNames methods false true params locals
        ((pairs.zipIdx off).flatMap (fun (((_, p, e), effNm), i) =>
          let oldNm := luName (afterEffId + i)
          [ SStmt.varDecl oldNm (.prop p)
          , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ]) ++ tail) = true
  | [], _, _, locals, tail, _, hLoc, hTail => by
      simp only [List.zipIdx_nil, List.flatMap_nil, List.nil_append]
      exact hTail locals (fun _ h => h) (fun _ h hn => absurd h hn) (by simpa using hLoc)
  | ((k, p, e), effNm) :: rest, afterEffId, off, locals, tail, hPairs, hLoc, hTail => by
      have h0 := hPairs ((k, p, e), effNm) (.head _)
      have ⟨hNotP, hNotL⟩ := not_contains_luName_of_ge hPar hLoc (Nat.le_refl (afterEffId + off))
      simp only [List.zipIdx_cons, List.flatMap_cons, List.cons_append,
        List.nil_append, checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true']
      have hSub1 : ∀ y, y ∈ locals → y ∈ luName (afterEffId + off) :: locals :=
        fun _ hy => .tail _ hy
      refine ⟨⟨⟨⟨luName_isSafe _, hNotL⟩, hNotP⟩, ?_⟩, ⟨⟨h0.2.1, List.contains_iff_mem.mpr h0.1⟩, ?_⟩, ?_⟩
      · simp [checkSExprWF, h0.2.1, hPropNePre p h0.1]
      · simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true]
        exact ⟨⟨⟨h0.2.2.2.1, Or.inl (List.contains_iff_mem.mpr (.tail _ h0.2.2.2.2))⟩,
          checkSExprWF_mono hSub1 e h0.2.2.1⟩,
          ⟨luName_isSafe _, Or.inl (List.contains_iff_mem.mpr (.head _))⟩⟩
      · exact checkSStmtsWF_liftUpdates hPar hPropNePre rest afterEffId (off + 1)
          (luName (afterEffId + off) :: locals) tail
          (fun pe hpe => by
            have h := hPairs pe (.tail _ hpe)
            exact ⟨h.1, h.2.1, checkSExprWF_mono hSub1 _ h.2.2.1, h.2.2.2.1, .tail _ h.2.2.2.2⟩)
          (fun l hl => by
            simp only [List.mem_cons] at hl
            rcases hl with rfl | hl'
            · exact Or.inr ⟨afterEffId + off, by omega, rfl⟩
            · rcases hLoc l hl' with h1 | ⟨j, hj, hEq⟩
              · exact Or.inl h1
              · exact Or.inr ⟨j, by omega, hEq⟩)
          (fun locals' hSub hExt hLocB =>
            hTail locals' (fun y hy => hSub y (.tail _ hy))
              (fun y hy hny => by
                by_cases hEq : y = luName (afterEffId + off)
                · subst hEq; exact luName_startsWith _
                · exact hExt y hy (by simp [List.mem_cons, hEq, hny]))
              (fun l hl => by
                rcases hLocB l hl with h1 | ⟨j, hj, hEq⟩
                · exact Or.inl h1
                · exact Or.inr ⟨j, by simp at hj ⊢; omega, hEq⟩))

private theorem extractSafeUpdateChain_implies_extract
    {propNames written : List String} {st : SStmt} {xb : String × List (Int × String × SExpr)}
    (h : extractSafeUpdateChain propNames written st = some xb) :
    extractUpdateChain propNames st = some xb := by
  unfold extractSafeUpdateChain at h
  cases hE : extractUpdateChain propNames st with
  | none => rw [hE] at h; cases h
  | some xb' =>
      rw [hE] at h; dsimp only at h
      split at h
      · exact h
      · cases h

private theorem checkSStmtsWF_liftUpdateChainsWithWritten_aux
    {propNames : List String} {methods : List SMethodAST} {params : List String}
    (hNoLuPar : ∀ p ∈ params, isLuName p = false)
    (hNoLuProps : ∀ p ∈ propNames, isLuName p = false)
    (hPropNePre : ∀ p ∈ propNames, p ≠ "txPreimage") :
    ∀ (ss : List SStmt) (written : List String) (nextId : Nat) (locsOrig locsLifted : List String),
      (∀ x, x ∈ locsOrig → x ∈ locsLifted) →
      (∀ x, x ∈ locsOrig → isLuName x = false) →
      (∀ x, x ∈ locsLifted → isLuName x = false ∨ ∃ k < nextId, x = luName k) →
      (∀ x, x ∈ locsLifted → x ∉ locsOrig → isLuName x = true) →
      noLuPrefixSStmts ss = true →
      checkSStmtsWF propNames methods false true params locsOrig ss = true →
      checkSStmtsWF propNames methods false true params locsLifted (liftUpdateChainsWithWritten propNames written nextId ss) = true
  | [], _, _, _, _, _, _, _, _, _, _ => by simp [liftUpdateChainsWithWritten, checkSStmtsWF]
  | st :: rest, written, nextId, locsOrig, locsLifted, hSub, hOrigNoLu, hLifB, hExtra, hNoLu, hWF => by
      simp only [liftUpdateChainsWithWritten]
      cases hSafe : extractSafeUpdateChain propNames written st with
      | some xb =>
          have hExt := extractSafeUpdateChain_implies_extract hSafe
          rcases xb with ⟨x, branches⟩
          have hStIf : ∃ c t e, st = .ifStmt c t e := by
            cases st with
            | ifStmt c t e => exact ⟨c, t, e, rfl⟩
            | _ => simp [extractUpdateChain] at hExt
          rcases hStIf with ⟨c, t, e, rfl⟩
          simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
          have hStWF : checkSStmtsWF propNames methods false true params locsOrig [.ifStmt c t e] = true := by
            simp only [checkSStmtsWF, Bool.and_eq_true, and_true]; exact hWF.1
          have ⟨hXSafe, hXInOrig, _, _, hBrWF⟩ := extractUpdateChain_spec hExt hStWF
          have hXInLif : locsLifted.contains x = true ∨ params.contains x = true := by
            rcases hXInOrig with hL | hP
            · exact Or.inl (List.contains_iff_mem.mpr (hSub x (List.contains_iff_mem.mp hL)))
            · exact Or.inr hP
          unfold liftUpdateChainToSStmts
          dsimp only
          simp only [List.append_assoc]
          apply checkSStmtsWF_condDecls (propNames := propNames) (methods := methods)
            hNoLuPar hXSafe branches nextId 0 locsLifted _ hXInLif (by simpa using hLifB)
          intro locals1 hSub1 hExt1 hCondsMem hLoc1B
          have hEffSpec := buildLiftEffs_spec (propNames := propNames) (methods := methods)
            hNoLuPar branches nextId (nextId + branches.length) 0 [] locals1
            (SStmt.assert (orVarChain ((List.range branches.length).map (fun i => luName (nextId + i)))) ::
              (((branches.zip (buildLiftEffs nextId (nextId + branches.length) 0 [] branches).2.1).zipIdx).flatMap
                (fun (((_, p, e), effNm), i) =>
                  let oldNm := luName ((buildLiftEffs nextId (nextId + branches.length) 0 [] branches).2.2 + i)
                  [ SStmt.varDecl oldNm (.prop p)
                  , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ]) ++
              liftUpdateChainsWithWritten propNames written
                ((buildLiftEffs nextId (nextId + branches.length) 0 [] branches).2.2 + branches.length) rest))
            (fun k hk => by simpa using hCondsMem k (by simpa using hk))
            (fun _ h => by cases h) (by simpa using hLoc1B)
          rcases hEffSpec with ⟨hEffLen, _, hWFEff⟩
          apply hWFEff
          intro locals2 hSub2 hExt2 hEffsMem hLoc2B
          simp only [checkSStmtsWF, Bool.and_eq_true]
          constructor
          · apply checkSExprWF_orVarChain
            intro nm hnm
            rw [List.mem_map] at hnm
            rcases hnm with ⟨i, hi, rfl⟩
            rw [List.mem_range] at hi
            exact ⟨luName_isSafe _, hSub2 _ (by simpa using hCondsMem i hi)⟩
          · apply checkSStmtsWF_liftUpdates hNoLuPar hPropNePre
              (branches.zip (buildLiftEffs nextId (nextId + branches.length) 0 [] branches).2.1)
              (buildLiftEffs nextId (nextId + branches.length) 0 [] branches).2.2 0 locals2 _
            · intro pe hpe
              have hMem1 : pe.1 ∈ branches := (List.of_mem_zip hpe).1
              have hMem2 : pe.2 ∈ (buildLiftEffs nextId (nextId + branches.length) 0 [] branches).2.1 :=
                (List.of_mem_zip hpe).2
              have hB := hBrWF pe.1 hMem1
              have hE := hEffsMem pe.2 hMem2
              exact ⟨hB.1, hB.2.1,
                checkSExprWF_mono (fun y hy => hSub2 y (hSub1 y (hSub y hy))) _ hB.2.2,
                hE.1, hE.2⟩
            · simpa using hLoc2B
            · intro locals3 hSub3 hExt3 hLoc3B
              have hZipLen :
                  (branches.zip (buildLiftEffs nextId (nextId + branches.length) 0 [] branches).2.1).length =
                    branches.length := by
                rw [List.length_zip, hEffLen, Nat.min_self]
              rw [hZipLen] at hLoc3B
              have hExtra3 : ∀ y, y ∈ locals3 → y ∉ locsOrig → isLuName y = true := by
                intro y hy hny
                by_cases h2 : y ∈ locals2
                · by_cases h1 : y ∈ locals1
                  · by_cases h0 : y ∈ locsLifted
                    · exact hExtra y h0 hny
                    · exact hExt1 y h1 h0
                  · exact hExt2 y h2 h1
                · exact hExt3 y hy h2
              exact checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest written
                ((buildLiftEffs nextId (nextId + branches.length) 0 [] branches).2.2 + branches.length)
                locsOrig locals3
                (fun y hy => hSub3 y (hSub2 y (hSub1 y (hSub y hy))))
                hOrigNoLu (by simpa using hLoc3B) hExtra3 hNoLu.2 hWF.2
      | none =>
          have hExtend : ∀ (nm : String) (hNmNoLu : isLuName nm = false),
              (∀ x, x ∈ nm :: locsOrig → x ∈ nm :: locsLifted) ∧
              (∀ x, x ∈ nm :: locsOrig → isLuName x = false) ∧
              (∀ x, x ∈ nm :: locsLifted → isLuName x = false ∨ ∃ k < nextId, x = luName k) ∧
              (∀ x, x ∈ nm :: locsLifted → x ∉ nm :: locsOrig → isLuName x = true) :=
            fun nm hNmNoLu =>
              ⟨fun x hx => by simp only [List.mem_cons] at hx ⊢; rcases hx with rfl | h; exact Or.inl rfl; exact Or.inr (hSub x h),
               fun x hx => by simp only [List.mem_cons] at hx; rcases hx with rfl | h; exact hNmNoLu; exact hOrigNoLu x h,
               fun x hx => by simp only [List.mem_cons] at hx; rcases hx with rfl | h; exact Or.inl hNmNoLu; exact hLifB x h,
               fun x hx hnx => by
                 simp only [List.mem_cons, not_or] at hx hnx
                 rcases hx with rfl | h; exact absurd rfl hnx.1; exact hExtra x h hnx.2⟩
          cases st with
          | returnStmt _ =>
              cases rest <;> simp [checkSStmtsWF] at hWF
          | varDecl nm init =>
              simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
              have hNotLoc2 := not_mem_of_not_lu hExtra hWF.1.1.1.2 hNoLu.1
              have ⟨hS, hO, hL, hE⟩ := hExtend nm hNoLu.1
              exact ⟨⟨⟨⟨hWF.1.1.1.1, hNotLoc2⟩, hWF.1.1.2⟩, checkSExprWF_mono hSub init hWF.1.2⟩,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId (nm :: locsOrig) (nm :: locsLifted)
                  hS hO hL hE hNoLu.2 hWF.2⟩
          | assign nm val =>
              simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
              exact ⟨⟨⟨hWF.1.1.1, List.contains_iff_mem.mpr (hSub nm (List.contains_iff_mem.mp hWF.1.1.2))⟩,
                checkSExprWF_mono hSub val hWF.1.2⟩,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                  hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
          | updateProp nm val =>
              simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
              exact ⟨⟨⟨hWF.1.1.1, hWF.1.1.2⟩, checkSExprWF_mono hSub val hWF.1.2⟩,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                  hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
          | assert cond =>
              simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
              exact ⟨checkSExprWF_mono hSub cond hWF.1,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                  hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
          | ifStmt cond thn els =>
              simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
              have hHeadWF := checkSStmtsWF_add_lu (propNames := propNames) (methods := methods)
                (allowReturn := false) (allowCall := true) hNoLuProps
                [.ifStmt cond thn els] params locsOrig locsLifted hSub hExtra
                (by simp [noLuPrefixSStmts, noLuPrefixSStmt, hNoLu.1])
                (by simp only [checkSStmtsWF, Bool.and_eq_true, and_true]; exact hWF.1)
              simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hHeadWF
              exact ⟨hHeadWF,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                  hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
          | ifOutput cond thn els bn =>
              simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
              have hNotLoc2 := not_mem_of_not_lu hExtra hWF.1.1.1.1.1.1.1.2 hNoLu.1.1.1
              have ⟨hS, hO, hL, hE⟩ := hExtend bn hNoLu.1.1.1
              exact ⟨⟨⟨⟨⟨⟨⟨⟨hWF.1.1.1.1.1.1.1.1, hNotLoc2⟩, hWF.1.1.1.1.1.1.2⟩,
                hWF.1.1.1.1.1.2⟩, hWF.1.1.1.1.2⟩, checkSExprWF_mono hSub cond hWF.1.1.1.2⟩,
                checkSStmtsWF_add_lu hNoLuProps thn params locsOrig locsLifted hSub hExtra hNoLu.1.1.2 hWF.1.1.2⟩,
                checkSStmtsWF_add_lu hNoLuProps els params locsOrig locsLifted hSub hExtra hNoLu.1.2 hWF.1.2⟩,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId (bn :: locsOrig) (bn :: locsLifted)
                  hS hO hL hE hNoLu.2 hWF.2⟩
          | forLoop iv st cnt step body =>
              simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
              have hNotLoc2 := not_mem_of_not_lu hExtra hWF.1.1.1.2 hNoLu.1.1
              exact ⟨⟨⟨⟨hWF.1.1.1.1, hNotLoc2⟩, hWF.1.1.2⟩,
                checkSStmtsWF_add_lu hNoLuProps body (iv :: params) locsOrig locsLifted hSub hExtra hNoLu.1.2 hWF.1.2⟩,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                  hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
          | deserializeState pre =>
              simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
              exact ⟨checkSExprWF_mono hSub pre hWF.1,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                  hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
          | addOutput sats svs bn =>
              cases bn with
              | none =>
                  simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
                  simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
                  exact ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprsWF_mono hSub svs hWF.1.2⟩,
                    checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                      hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
              | some nm =>
                  simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
                  simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
                  have hNotLoc2 := not_mem_of_not_lu hExtra hWF.2.1.1.2 hNoLu.1
                  have ⟨hS, hO, hL, hE⟩ := hExtend nm hNoLu.1
                  exact ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprsWF_mono hSub svs hWF.1.2⟩,
                    ⟨⟨hWF.2.1.1.1, hNotLoc2⟩, hWF.2.1.2⟩,
                    checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId (nm :: locsOrig) (nm :: locsLifted)
                      hS hO hL hE hNoLu.2 hWF.2.2⟩
          | addRawOutput sats sb bn =>
              cases bn with
              | none =>
                  simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
                  simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
                  exact ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprWF_mono hSub sb hWF.1.2⟩,
                    checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                      hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
              | some nm =>
                  simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
                  simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
                  have hNotLoc2 := not_mem_of_not_lu hExtra hWF.2.1.1.2 hNoLu.1
                  have ⟨hS, hO, hL, hE⟩ := hExtend nm hNoLu.1
                  exact ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprWF_mono hSub sb hWF.1.2⟩,
                    ⟨⟨hWF.2.1.1.1, hNotLoc2⟩, hWF.2.1.2⟩,
                    checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId (nm :: locsOrig) (nm :: locsLifted)
                      hS hO hL hE hNoLu.2 hWF.2.2⟩
          | addDataOutput sats sb bn =>
              cases bn with
              | none =>
                  simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
                  simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
                  exact ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprWF_mono hSub sb hWF.1.2⟩,
                    checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                      hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
              | some nm =>
                  simp only [noLuPrefixSStmts, noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
                  simp only [checkSStmtsWF, Bool.and_eq_true, Bool.not_eq_true'] at hWF ⊢
                  have hNotLoc2 := not_mem_of_not_lu hExtra hWF.2.1.1.2 hNoLu.1
                  have ⟨hS, hO, hL, hE⟩ := hExtend nm hNoLu.1
                  exact ⟨⟨checkSExprWF_mono hSub sats hWF.1.1, checkSExprWF_mono hSub sb hWF.1.2⟩,
                    ⟨⟨hWF.2.1.1.1, hNotLoc2⟩, hWF.2.1.2⟩,
                    checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId (nm :: locsOrig) (nm :: locsLifted)
                      hS hO hL hE hNoLu.2 hWF.2.2⟩
          | callMethod nm args =>
              simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
              exact ⟨⟨⟨hWF.1.1.1, checkSExprsWF_mono hSub args hWF.1.1.2⟩, hWF.1.2⟩,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                  hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩
          | exprStmt e =>
              simp only [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
              exact ⟨checkSExprWF_mono hSub e hWF.1,
                checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre rest _ nextId locsOrig locsLifted
                  hSub hOrigNoLu hLifB hExtra hNoLu.2 hWF.2⟩

/-- **Headline Lemma 1:** `liftUpdateChainsGo` preserves `checkSStmtsWF`. -/
theorem checkSStmtsWF_liftUpdateChainsGo
    (propNames : List String) (methods : List SMethodAST)
    (params : List String) (ss : List SStmt)
    (hNoLuPar : ∀ p ∈ params, isLuName p = false)
    (hNoLuProps : ∀ p ∈ propNames, isLuName p = false)
    (hPropNePre : ∀ p ∈ propNames, p ≠ "txPreimage")
    (hNoLuSs : noLuPrefixSStmts ss = true)
    (hWF : checkSStmtsWF propNames methods false true params [] ss = true) :
    checkSStmtsWF propNames methods false true params [] (liftUpdateChainsGo propNames 0 ss) = true :=
  checkSStmtsWF_liftUpdateChainsWithWritten_aux hNoLuPar hNoLuProps hPropNePre ss [] 0 [] []
    (fun _ h => h) (fun _ h => by cases h) (fun _ h => by cases h) (fun _ h => by cases h)
    hNoLuSs hWF

/-! ## 4. Congruence of `evalSExprNoCall`, `evalSStmtsNoCall`, `evalMethodCallSAST`, and `evalSStmts` -/

private structure SASTPropsEq (s1 s2 : SASTState) : Prop where
  paramsEq  : s1.params = s2.params
  localsEq  : s1.locals = s2.locals
  outputsEq : s1.outputs = s2.outputs
  propsEq   : ∀ k, s1.lookupProp k = s2.lookupProp k
  txCtxEq   : s1.txCtx = s2.txCtx

private theorem evalSExprNoCall_congr_props (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    {s1 s2 : SASTState} (hEq : SASTPropsEq s1 s2) :
    ∀ e, evalSExprNoCall props uc cp s1 e = evalSExprNoCall props uc cp s2 e := by
  have recGo :
      ∀ (n : Nat),
        (∀ e, sizeOf e ≤ n → evalSExprNoCall props uc cp s1 e = evalSExprNoCall props uc cp s2 e) ∧
        (∀ es, sizeOf es ≤ n → evalSExprsNoCall props uc cp s1 es = evalSExprsNoCall props uc cp s2 es) := by
    intro n
    induction n with
    | zero =>
        exact ⟨fun e h => by cases e <;> simp at h, fun es h => by cases es <;> simp at h⟩
    | succ n ih =>
        refine ⟨?_, ?_⟩
        · intro e hSz
          cases e with
          | intLit _ | boolLit _ | bytesLit _ | methodCall _ _ => rfl
          | var nm =>
              unfold evalSExprNoCall SASTState.lookupLocal SASTState.lookupParam
              rw [hEq.localsEq, hEq.paramsEq]
          | prop nm => unfold evalSExprNoCall; rw [hEq.propsEq nm]
          | binOp op l r rt =>
              unfold evalSExprNoCall
              rw [ih.1 l (by simp at hSz; omega), ih.1 r (by simp at hSz; omega)]
          | unaryOp op o rt =>
              unfold evalSExprNoCall; rw [ih.1 o (by simp at hSz; omega)]
          | call f args =>
              unfold evalSExprNoCall; rw [ih.2 args (by simp at hSz; omega), hEq.txCtxEq]
          | ternary c t e =>
              unfold evalSExprNoCall
              rw [ih.1 c (by simp at hSz; omega), ih.1 t (by simp at hSz; omega), ih.1 e (by simp at hSz; omega)]
          | arrayLit elems =>
              unfold evalSExprNoCall; rw [ih.2 elems (by simp at hSz; omega)]
          | checkPreimage p fl =>
              unfold evalSExprNoCall; rw [ih.1 p (by simp at hSz; omega), hEq.txCtxEq]
          | getStateScript =>
              unfold evalSExprNoCall
              rw [serializeStatePropsChecked_lookupProp_congr props (s1 := s1.toPropsOnlyAnf) (s2 := s2.toPropsOnlyAnf)
                (fun nm => by simpa [State.lookupProp, SASTState.toPropsOnlyAnf, SASTState.lookupProp] using hEq.propsEq nm)]
          | currentBlockHeight useProp =>
              unfold evalSExprNoCall
              cases useProp with
              | true => simp only [↓reduceIte, hEq.propsEq "txPreimage"]
              | false =>
                  unfold SASTState.lookupLocal SASTState.lookupParam
                  simp only [Bool.false_eq_true, ↓reduceIte, hEq.localsEq, hEq.paramsEq]
        · intro es hSz
          cases es with
          | nil => rfl
          | cons e es' =>
              unfold evalSExprsNoCall
              rw [ih.1 e (by simp at hSz; omega), ih.2 es' (by simp at hSz; omega)]
  exact fun e => (recGo (sizeOf e)).1 e (Nat.le_refl _)

private theorem evalSExprsNoCall_congr_props (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    {s1 s2 : SASTState} (hEq : SASTPropsEq s1 s2) :
    ∀ es, evalSExprsNoCall props uc cp s1 es = evalSExprsNoCall props uc cp s2 es
  | [] => rfl
  | e :: es => by
      unfold evalSExprsNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq e, evalSExprsNoCall_congr_props props uc cp hEq es]

private theorem foldl_setProp_propsEq (decoded : List (String × Value))
    {s1 s2 : SASTState} (h : ∀ k, s1.lookupProp k = s2.lookupProp k) :
    ∀ k, (decoded.foldl (fun st (nm, val) => st.setProp nm val) s1).lookupProp k =
         (decoded.foldl (fun st (nm, val) => st.setProp nm val) s2).lookupProp k := by
  induction decoded generalizing s1 s2 with
  | nil => exact h
  | cons kv rest ih =>
      rcases kv with ⟨nm, val⟩
      simp only [List.foldl_cons]
      apply ih
      intro k
      by_cases hEq : nm = k
      · subst hEq; rw [lookupProp_setProp_self_sast, lookupProp_setProp_self_sast]
      · rw [lookupProp_setProp_ne_sast _ _ hEq, lookupProp_setProp_ne_sast _ _ hEq, h k]

private theorem foldl_setProp_fields (decoded : List (String × Value)) (s : SASTState) :
    let s' := decoded.foldl (fun st (nm, val) => st.setProp nm val) s
    s'.params = s.params ∧ s'.locals = s.locals ∧ s'.outputs = s.outputs := by
  induction decoded generalizing s with
  | nil => exact ⟨rfl, rfl, rfl⟩
  | cons kv rest ih =>
      rcases kv with ⟨nm, val⟩
      simp only [List.foldl_cons]
      simpa [SASTState.setProp] using ih (s.setProp nm val)

mutual
private theorem evalSStmtNoCall_congr_props (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (st : SStmt) (s1 s2 : SASTState) (hEq : SASTPropsEq s1 s2) :
    match evalSStmtNoCall props uc cp s2 st with
    | .error err => evalSStmtNoCall props uc cp s1 st = .error err
    | .ok (v, s2') =>
        ∃ s1', evalSStmtNoCall props uc cp s1 st = .ok (v, s1') ∧ SASTPropsEq s1' s2' := by
  cases st with
  | varDecl nm init =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq init]
      cases evalSExprNoCall props uc cp s2 init with
      | error e => rfl
      | ok v =>
          exact ⟨s1.setLocal nm v, rfl,
            ⟨hEq.paramsEq, by simp [SASTState.setLocal, hEq.localsEq], hEq.outputsEq, hEq.propsEq, hEq.txCtxEq⟩⟩
  | assign nm val =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq val]
      cases evalSExprNoCall props uc cp s2 val with
      | error e => rfl
      | ok v =>
          exact ⟨s1.setLocal nm v, rfl,
            ⟨hEq.paramsEq, by simp [SASTState.setLocal, hEq.localsEq], hEq.outputsEq, hEq.propsEq, hEq.txCtxEq⟩⟩
  | updateProp nm val =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq val]
      cases evalSExprNoCall props uc cp s2 val with
      | error e => rfl
      | ok v =>
          refine ⟨s1.setProp nm v, rfl, ⟨hEq.paramsEq, hEq.localsEq, hEq.outputsEq, fun k => ?_, hEq.txCtxEq⟩⟩
          by_cases hE : nm = k
          · subst hE; rw [lookupProp_setProp_self_sast, lookupProp_setProp_self_sast]
          · rw [lookupProp_setProp_ne_sast _ _ hE, lookupProp_setProp_ne_sast _ _ hE, hEq.propsEq k]
  | assert cond =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq cond]
      cases evalSExprNoCall props uc cp s2 cond with
      | error e => rfl
      | ok v =>
          cases v with
          | vBool b => cases b <;> simp [Bind.bind, Except.bind, hEq]
          | _ => rfl
  | ifStmt cond thn els =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq cond]
      cases evalSExprNoCall props uc cp s2 cond with
      | error e => rfl
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  have hIH := evalSStmtsNoCall_congr_props props uc cp thn s1 s2 hEq
                  cases hT : evalSStmtsNoCall props uc cp s2 thn with
                  | error err => rw [hT] at hIH; simp [Bind.bind, Except.bind, hIH]
                  | ok p =>
                      rcases p with ⟨v, s2'⟩; rw [hT] at hIH
                      obtain ⟨s1', h1', hEq'⟩ := hIH
                      refine ⟨s1'.restoreScope s1, by simp [Bind.bind, Except.bind, h1'],
                        ⟨hEq'.paramsEq, by simp [SASTState.restoreScope, SASTState.lookupLocal, hEq.localsEq, hEq'.localsEq],
                         hEq'.outputsEq, hEq'.propsEq, hEq'.txCtxEq⟩⟩
              | false =>
                  have hIH := evalSStmtsNoCall_congr_props props uc cp els s1 s2 hEq
                  cases hE : evalSStmtsNoCall props uc cp s2 els with
                  | error err => rw [hE] at hIH; simp [Bind.bind, Except.bind, hIH]
                  | ok p =>
                      rcases p with ⟨v, s2'⟩; rw [hE] at hIH
                      obtain ⟨s1', h1', hEq'⟩ := hIH
                      refine ⟨s1'.restoreScope s1, by simp [Bind.bind, Except.bind, h1'],
                        ⟨hEq'.paramsEq, by simp [SASTState.restoreScope, SASTState.lookupLocal, hEq.localsEq, hEq'.localsEq],
                         hEq'.outputsEq, hEq'.propsEq, hEq'.txCtxEq⟩⟩
          | _ => rfl
  | ifOutput cond thn els bn =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq cond]
      cases evalSExprNoCall props uc cp s2 cond with
      | error e => rfl
      | ok cv =>
          simp only [Bind.bind, Except.bind]
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  have hIH := evalSStmtsNoCall_congr_props props uc cp thn s1 s2 hEq
                  cases hT : evalSStmtsNoCall props uc cp s2 thn with
                  | error err => rw [hT] at hIH; simp [hIH]
                  | ok p =>
                      rcases p with ⟨v, s2'⟩; rw [hT] at hIH
                      obtain ⟨s1', h1', hEq'⟩ := hIH
                      let outV := if hasAnyOutputSStmts thn then v.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
                      refine ⟨(s1'.restoreScope s1).setLocal bn outV, ?_,
                        ⟨hEq'.paramsEq, ?_, hEq'.outputsEq, hEq'.propsEq, hEq'.txCtxEq⟩⟩
                      · simp only [h1']; rfl
                      · unfold SASTState.setLocal SASTState.restoreScope SASTState.lookupLocal
                        simp [hEq.localsEq, hEq'.localsEq, outV]
              | false =>
                  have hIH := evalSStmtsNoCall_congr_props props uc cp els s1 s2 hEq
                  cases hE : evalSStmtsNoCall props uc cp s2 els with
                  | error err => rw [hE] at hIH; simp [hIH]
                  | ok p =>
                      rcases p with ⟨v, s2'⟩; rw [hE] at hIH
                      obtain ⟨s1', h1', hEq'⟩ := hIH
                      let outV := if hasAnyOutputSStmts els then v.getD (.vBytes ByteArray.empty) else .vBytes ByteArray.empty
                      refine ⟨(s1'.restoreScope s1).setLocal bn outV, ?_,
                        ⟨hEq'.paramsEq, ?_, hEq'.outputsEq, hEq'.propsEq, hEq'.txCtxEq⟩⟩
                      · simp only [h1']; rfl
                      · unfold SASTState.setLocal SASTState.restoreScope SASTState.lookupLocal
                        simp [hEq.localsEq, hEq'.localsEq, outV]
          | _ => rfl
  | forLoop iv start count step body =>
      unfold evalSStmtNoCall
      have hIH := runSForLoopNoCall_congr_props props uc cp iv body count s1 s2 start step hEq
      cases hL : runSForLoopNoCall props uc cp iv body count s2 start step with
      | error err => rw [hL] at hIH; simp [Bind.bind, Except.bind, hIH]
      | ok s2' =>
          rw [hL] at hIH
          obtain ⟨s1', h1', hEq'⟩ := hIH
          exact ⟨s1', by simp [Bind.bind, Except.bind, h1'], hEq'⟩
  | deserializeState pre =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq pre]
      cases evalSExprNoCall props uc cp s2 pre with
      | error e => rfl
      | ok pv =>
          simp only [Bind.bind, Except.bind]
          cases pv.asBytes? with
          | none => rfl
          | some bytes =>
              dsimp only
              cases deserializeStateChecked props uc cp bytes with
              | error e => rfl
              | ok decoded =>
                  simp only []
                  have hF1 := foldl_setProp_fields decoded s1
                  have hF2 := foldl_setProp_fields decoded s2
                  have hTxFold : ∀ (xs : List (String × Value)) (s : SASTState),
                      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s).txCtx = s.txCtx := by
                    intro xs; induction xs with
                    | nil => intro _; rfl
                    | cons _ rest ih => intro s; exact ih _
                  exact ⟨_, rfl, ⟨hF1.1.trans (hEq.paramsEq.trans hF2.1.symm),
                    hF1.2.1.trans (hEq.localsEq.trans hF2.2.1.symm),
                    hF1.2.2.trans (hEq.outputsEq.trans hF2.2.2.symm),
                    foldl_setProp_propsEq decoded hEq.propsEq,
                    (hTxFold decoded s1).trans (hEq.txCtxEq.trans (hTxFold decoded s2).symm)⟩⟩
  | addOutput sats svs bn =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq sats,
          evalSExprsNoCall_congr_props props uc cp hEq svs]
      cases evalSExprNoCall props uc cp s2 sats with
      | error e => rfl
      | ok satV =>
          simp only [Bind.bind, Except.bind]
          cases evalSExprsNoCall props uc cp s2 svs with
          | error e => rfl
          | ok svVals =>
              simp only []
              cases valueAsNum? satV with
              | none => rfl
              | some satI =>
                  dsimp only
                  cases serializeAddOutputValsChecked svVals (props.filter (fun p => !p.readonly)) ByteArray.empty with
                  | error e => rfl
                  | ok stateBytes =>
                      simp only []
                      cases computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly)) with
                      | error e => rfl
                      | ok outBytes =>
                          simp only []
                          cases bn with
                          | none =>
                              exact ⟨_, rfl, ⟨hEq.paramsEq, hEq.localsEq, by simp [hEq.outputsEq], hEq.propsEq, hEq.txCtxEq⟩⟩
                          | some nm =>
                              exact ⟨_, rfl, ⟨hEq.paramsEq, by unfold SASTState.setLocal; simp [hEq.localsEq], by unfold SASTState.setLocal; simp [hEq.outputsEq], hEq.propsEq, hEq.txCtxEq⟩⟩
  | addRawOutput sats sb bn =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq sats,
          evalSExprNoCall_congr_props props uc cp hEq sb]
      cases evalSExprNoCall props uc cp s2 sats with
      | error e => rfl
      | ok satV =>
          simp only [Bind.bind, Except.bind]
          cases evalSExprNoCall props uc cp s2 sb with
          | error e => rfl
          | ok scrV =>
              simp only []
              cases valueAsNum? satV with
              | none => rfl
              | some satI =>
                  cases valueAsBytesNum? scrV with
                  | none => rfl
                  | some scrBytes =>
                      dsimp only
                      cases buildRawOutputChecked satI scrBytes with
                      | error e => rfl
                      | ok outBytes =>
                          simp only []
                          cases bn with
                          | none =>
                              exact ⟨_, rfl, ⟨hEq.paramsEq, hEq.localsEq, by simp [hEq.outputsEq], hEq.propsEq, hEq.txCtxEq⟩⟩
                          | some nm =>
                              exact ⟨_, rfl, ⟨hEq.paramsEq, by unfold SASTState.setLocal; simp [hEq.localsEq], by unfold SASTState.setLocal; simp [hEq.outputsEq], hEq.propsEq, hEq.txCtxEq⟩⟩
  | addDataOutput sats sb bn =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq sats,
          evalSExprNoCall_congr_props props uc cp hEq sb]
      cases evalSExprNoCall props uc cp s2 sats with
      | error e => rfl
      | ok satV =>
          simp only [Bind.bind, Except.bind]
          cases evalSExprNoCall props uc cp s2 sb with
          | error e => rfl
          | ok scrV =>
              simp only []
              cases valueAsNum? satV with
              | none => rfl
              | some satI =>
                  cases valueAsBytesNum? scrV with
                  | none => rfl
                  | some scrBytes =>
                      dsimp only
                      cases buildRawOutputChecked satI scrBytes with
                      | error e => rfl
                      | ok outBytes =>
                          simp only []
                          cases bn with
                          | none =>
                              exact ⟨_, rfl, ⟨hEq.paramsEq, hEq.localsEq, by simp [hEq.outputsEq], hEq.propsEq, hEq.txCtxEq⟩⟩
                          | some nm =>
                              exact ⟨_, rfl, ⟨hEq.paramsEq, by unfold SASTState.setLocal; simp [hEq.localsEq], by unfold SASTState.setLocal; simp [hEq.outputsEq], hEq.propsEq, hEq.txCtxEq⟩⟩
  | callMethod _ _ => unfold evalSStmtNoCall; rfl
  | exprStmt e =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq e]
      cases evalSExprNoCall props uc cp s2 e with
      | error err => rfl
      | ok v => exact ⟨s1, rfl, hEq⟩
  | returnStmt e =>
      unfold evalSStmtNoCall
      rw [evalSExprNoCall_congr_props props uc cp hEq e]
      cases evalSExprNoCall props uc cp s2 e with
      | error err => rfl
      | ok v => exact ⟨s1, rfl, hEq⟩
termination_by (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem evalSStmtsNoCall_congr_props (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (ss : List SStmt) (s1 s2 : SASTState) (hEq : SASTPropsEq s1 s2) :
    match evalSStmtsNoCall props uc cp s2 ss with
    | .error err => evalSStmtsNoCall props uc cp s1 ss = .error err
    | .ok (v, s2') =>
        ∃ s1', evalSStmtsNoCall props uc cp s1 ss = .ok (v, s1') ∧ SASTPropsEq s1' s2' := by
  cases ss with
  | nil => rw [evalSStmtsNoCall, evalSStmtsNoCall]; exact ⟨s1, rfl, hEq⟩
  | cons st rest =>
      cases rest with
      | nil =>
          rw [evalSStmtsNoCall, evalSStmtsNoCall]
          exact evalSStmtNoCall_congr_props props uc cp st s1 s2 hEq
      | cons st2 rest' =>
          rw [evalSStmtsNoCall, evalSStmtsNoCall]
          have h1 := evalSStmtNoCall_congr_props props uc cp st s1 s2 hEq
          cases hEv1 : evalSStmtNoCall props uc cp s2 st with
          | error err => rw [hEv1] at h1; simp [Bind.bind, Except.bind, h1]
          | ok p =>
              rcases p with ⟨_, s2a⟩; rw [hEv1] at h1
              obtain ⟨s1a, h1a, hEqa⟩ := h1
              simp only [Bind.bind, Except.bind, h1a]
              exact evalSStmtsNoCall_congr_props props uc cp (st2 :: rest') s1a s2a hEqa
termination_by (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem runSForLoopNoCall_congr_props (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (iv : String) (body : List SStmt) (k : Nat) (s1 s2 : SASTState) (cur step : Int)
    (hEq : SASTPropsEq s1 s2) :
    match runSForLoopNoCall props uc cp iv body k s2 cur step with
    | .error err => runSForLoopNoCall props uc cp iv body k s1 cur step = .error err
    | .ok s2' =>
        ∃ s1', runSForLoopNoCall props uc cp iv body k s1 cur step = .ok s1' ∧ SASTPropsEq s1' s2' := by
  cases k with
  | zero => rw [runSForLoopNoCall, runSForLoopNoCall]; exact ⟨s1, rfl, hEq⟩
  | succ k' =>
      rw [runSForLoopNoCall, runSForLoopNoCall]
      have hW : SASTPropsEq { s1 with params := (iv, .vBigint cur) :: s1.params }
          { s2 with params := (iv, .vBigint cur) :: s2.params } :=
        ⟨by simp [hEq.paramsEq], hEq.localsEq, hEq.outputsEq, hEq.propsEq, hEq.txCtxEq⟩
      have hB := evalSStmtsNoCall_congr_props props uc cp body _ _ hW
      cases hEvB : evalSStmtsNoCall props uc cp { s2 with params := (iv, .vBigint cur) :: s2.params } body with
      | error err => rw [hEvB] at hB; simp [Bind.bind, Except.bind, hB]
      | ok p =>
          rcases p with ⟨_, s2n⟩; rw [hEvB] at hB
          obtain ⟨s1n, h1n, hEqn⟩ := hB
          simp only [Bind.bind, Except.bind, h1n]
          have hStripped : SASTPropsEq
              { (s1n.restoreScope { s1 with params := (iv, .vBigint cur) :: s1.params }) with
                params := (s1n.restoreScope { s1 with params := (iv, .vBigint cur) :: s1.params }).params.filter (·.fst != iv) }
              { (s2n.restoreScope { s2 with params := (iv, .vBigint cur) :: s2.params }) with
                params := (s2n.restoreScope { s2 with params := (iv, .vBigint cur) :: s2.params }).params.filter (·.fst != iv) } :=
            ⟨by simp [SASTState.restoreScope, hEqn.paramsEq],
             by simp [SASTState.restoreScope, SASTState.lookupLocal, hEq.localsEq, hEqn.localsEq],
             hEqn.outputsEq, hEqn.propsEq, hEqn.txCtxEq⟩
          exact runSForLoopNoCall_congr_props props uc cp iv body k' _ _ (cur + step) step hStripped
termination_by (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))
end

private theorem evalMethodCallSAST_congr_nonLu (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) {s1 s2 : SASTState} (hEq : SASTEqNonLu s1 s2)
    (method : String) (argVals : List Value) :
    match evalMethodCallSAST props uc cp methods s2 method argVals with
    | .error err => evalMethodCallSAST props uc cp methods s1 method argVals = .error err
    | .ok (v, s2') =>
        ∃ s1', evalMethodCallSAST props uc cp methods s1 method argVals = .ok (v, s1') ∧
          SASTEqNonLu s1' s2' := by
  unfold evalMethodCallSAST
  cases lookupSMethod methods method with
  | none => rfl
  | some m =>
      by_cases hAr : (argVals.length != (m.params.map (·.name)).length) = true
      · simp only [hAr, ↓reduceIte]
      · simp only [Bool.not_eq_true] at hAr
        simp only [hAr, Bool.false_eq_true, ↓reduceIte]
        have hPreEq : s1.lookupParam "txPreimage" = s2.lookupParam "txPreimage" := by
          unfold SASTState.lookupParam; rw [hEq.paramsEq]
        let cal1 : SASTState :=
          { params := (m.params.map (·.name)).zip argVals
            props := if !(props.any (·.name == "txPreimage")) then
              match s1.lookupParam "txPreimage" with | some preV => ("txPreimage", preV) :: s1.props | none => s1.props
              else s1.props
            locals := [], outputs := s1.outputs, txCtx := s1.txCtx }
        let cal2 : SASTState :=
          { params := (m.params.map (·.name)).zip argVals
            props := if !(props.any (·.name == "txPreimage")) then
              match s2.lookupParam "txPreimage" with | some preV => ("txPreimage", preV) :: s2.props | none => s2.props
              else s2.props
            locals := [], outputs := s2.outputs, txCtx := s2.txCtx }
        have hCalEq : SASTPropsEq cal1 cal2 := by
          refine ⟨rfl, rfl, hEq.outputsEq, fun k => ?_, hEq.txCtxEq⟩
          dsimp only [cal1, cal2]
          rw [hPreEq]
          split
          · cases s2.lookupParam "txPreimage" with
            | none => exact hEq.propsEq k
            | some preV =>
                unfold SASTState.lookupProp
                simp only [List.find?_cons]
                by_cases hk : ("txPreimage" == k) = true
                · simp [hk]
                · simp only [Bool.not_eq_true] at hk
                  simp only [hk]
                  exact hEq.propsEq k
          · exact hEq.propsEq k
        have hBody := evalSStmtsNoCall_congr_props props uc cp m.body cal1 cal2 hCalEq
        let mkRet (s : SASTState) (r : EvalResult (Option Value × SASTState)) : EvalResult (Value × SASTState) := do
          let (v?, calleeOut) ← r
          let addedPreProp : Bool := !(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome
          let outProps : List (String × Value) :=
            if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
          let sRet : SASTState := { s with props := outProps, outputs := calleeOut.outputs }
          match v? with
          | some v => .ok (v, sRet)
          | none => .error (.unsupported s!"method_call: empty callee body {method}")
        suffices hGen : ∀ (r1 r2 : EvalResult (Option Value × SASTState)),
            (match r2 with
             | .error err => r1 = .error err
             | .ok (v, s2') => ∃ s1', r1 = .ok (v, s1') ∧ SASTPropsEq s1' s2') →
            match mkRet s2 r2 with
            | .error err => mkRet s1 r1 = .error err
            | .ok (v, s2') => ∃ s1', mkRet s1 r1 = .ok (v, s1') ∧ SASTEqNonLu s1' s2' by
          exact hGen _ _ hBody
        intro r1 r2 hR
        cases r2 with
        | error err => rw [hR]; rfl
        | ok p =>
            rcases p with ⟨v?, s2o⟩
            obtain ⟨s1o, rfl, hEqo⟩ := hR
            dsimp only [mkRet, Bind.bind, Except.bind]
            cases v? with
            | none => rfl
            | some v =>
                refine ⟨_, rfl, ⟨hEq.paramsEq, hEqo.outputsEq, fun k => ?_, hEq.localsEq, hEq.txCtxEq⟩⟩
                rw [hPreEq]
                split
                · unfold SASTState.lookupProp
                  have hF1 := find?_filter_key_lift (fun x => x != "txPreimage") k s1o.props
                  have hF2 := find?_filter_key_lift (fun x => x != "txPreimage") k s2o.props
                  change Option.map Prod.snd ((s1o.props.filter (fun kv => kv.1 != "txPreimage")).find? (fun kv => kv.1 == k)) =
                    Option.map Prod.snd ((s2o.props.filter (fun kv => kv.1 != "txPreimage")).find? (fun kv => kv.1 == k))
                  rw [hF1, hF2]
                  split
                  · exact hEqo.propsEq k
                  · rfl
                · exact hEqo.propsEq k

private theorem evalSExpr_congr_nonLu (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) {allowCall : Bool} {params locals : List String}
    (hPar : ∀ p ∈ params, isLuName p = false)
    (hLoc : ∀ l ∈ locals, isLuName l = false)
    {s1 s2 : SASTState} (hEq : SASTEqNonLu s1 s2) :
    ∀ e, checkSExprWF methods allowCall params locals e = true →
      evalSExpr props uc cp methods s1 e = evalSExpr props uc cp methods s2 e := by
  have recGo :
      ∀ (n : Nat),
        (∀ e, sizeOf e ≤ n → checkSExprWF methods allowCall params locals e = true →
          evalSExpr props uc cp methods s1 e = evalSExpr props uc cp methods s2 e) ∧
        (∀ es, sizeOf es ≤ n → checkSExprsWF methods allowCall params locals es = true →
          evalSExprs props uc cp methods s1 es = evalSExprs props uc cp methods s2 es) := by
    intro n
    induction n with
    | zero =>
        exact ⟨fun e h => by cases e <;> simp at h, fun es h => by cases es <;> simp at h⟩
    | succ n ih =>
        refine ⟨?_, ?_⟩
        · intro e hSz hWF
          cases e with
          | intLit _ | boolLit _ | bytesLit _ => rfl
          | var nm =>
              simp only [checkSExprWF, Bool.and_eq_true, Bool.or_eq_true] at hWF
              have hNoLu : isLuName nm = false := by
                rcases hWF.2 with hL | hP
                · exact hLoc nm (List.contains_iff_mem.mp hL)
                · exact hPar nm (List.contains_iff_mem.mp hP)
              unfold evalSExpr
              rw [hEq.localsEq nm hNoLu]
              have hPeq : s1.lookupParam nm = s2.lookupParam nm := by
                unfold SASTState.lookupParam; rw [hEq.paramsEq]
              rw [hPeq]
          | prop nm => unfold evalSExpr; rw [hEq.propsEq nm]
          | binOp op l r rt =>
              simp only [checkSExprWF, Bool.and_eq_true] at hWF
              unfold evalSExpr
              rw [ih.1 l (by simp at hSz; omega) hWF.1, ih.1 r (by simp at hSz; omega) hWF.2]
          | unaryOp op o rt =>
              unfold evalSExpr; rw [ih.1 o (by simp at hSz; omega) hWF]
          | call func args =>
              unfold evalSExpr; rw [ih.2 args (by simp at hSz; omega) hWF, hEq.txCtxEq]
          | methodCall method args =>
              simp only [checkSExprWF, Bool.and_eq_true] at hWF
              unfold evalSExpr
              rw [ih.2 args (by simp at hSz; omega) hWF.1.2]
              cases evalSExprs props uc cp methods s2 args with
              | error err => rfl
              | ok vs =>
                  simp only [Bind.bind, Except.bind]
                  have hMC := evalMethodCallSAST_congr_nonLu props uc cp methods hEq method vs
                  cases hEv : evalMethodCallSAST props uc cp methods s2 method vs with
                  | error err => rw [hEv] at hMC; simp [hMC]
                  | ok p =>
                      rcases p with ⟨v, s2'⟩; rw [hEv] at hMC
                      obtain ⟨s1', h1', _⟩ := hMC
                      simp [h1']
          | ternary c t e =>
              simp only [checkSExprWF, Bool.and_eq_true] at hWF
              unfold evalSExpr
              rw [ih.1 c (by simp at hSz; omega) hWF.1.1,
                  ih.1 t (by simp at hSz; omega) hWF.1.2,
                  ih.1 e (by simp at hSz; omega) hWF.2]
          | arrayLit elems =>
              unfold evalSExpr; rw [ih.2 elems (by simp at hSz; omega) hWF]
          | checkPreimage p fl =>
              unfold evalSExpr; rw [ih.1 p (by simp at hSz; omega) hWF, hEq.txCtxEq]
          | getStateScript =>
              unfold evalSExpr
              rw [serializeStatePropsChecked_lookupProp_congr props (s1 := s1.toPropsOnlyAnf) (s2 := s2.toPropsOnlyAnf)
                (fun nm => by simpa [State.lookupProp, SASTState.toPropsOnlyAnf, SASTState.lookupProp] using hEq.propsEq nm)]
          | currentBlockHeight useProp =>
              unfold evalSExpr
              cases useProp with
              | true => simp only [↓reduceIte, hEq.propsEq "txPreimage"]
              | false =>
                  have hPeq : s1.lookupParam "txPreimage" = s2.lookupParam "txPreimage" := by
                    unfold SASTState.lookupParam; rw [hEq.paramsEq]
                  simp only [Bool.false_eq_true, ↓reduceIte, hEq.localsEq "txPreimage" txPreimage_not_lu, hPeq]
        · intro es hSz hWF
          cases es with
          | nil => rfl
          | cons e es' =>
              simp only [checkSExprsWF, Bool.and_eq_true] at hWF
              unfold evalSExprs
              rw [ih.1 e (by simp at hSz; omega) hWF.1, ih.2 es' (by simp at hSz; omega) hWF.2]
  exact fun e => (recGo (sizeOf e)).1 e (Nat.le_refl _)

private theorem evalSExprs_congr_nonLu (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) {allowCall : Bool} {params locals : List String}
    (hPar : ∀ p ∈ params, isLuName p = false)
    (hLoc : ∀ l ∈ locals, isLuName l = false)
    {s1 s2 : SASTState} (hEq : SASTEqNonLu s1 s2) :
    ∀ es, checkSExprsWF methods allowCall params locals es = true →
      evalSExprs props uc cp methods s1 es = evalSExprs props uc cp methods s2 es
  | [], _ => rfl
  | e :: es, hWF => by
      simp only [checkSExprsWF, Bool.and_eq_true] at hWF
      unfold evalSExprs
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq e hWF.1,
          evalSExprs_congr_nonLu props uc cp methods hPar hLoc hEq es hWF.2]

private theorem evalSStmt_propsBound_pres (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (st : SStmt) (s : SASTState) :
    (∀ p ∈ props, (s.lookupProp p.name).isSome = true) →
    ∀ v s', evalSStmt props uc cp methods s st = .ok (v, s') →
      ∀ p ∈ props, (s'.lookupProp p.name).isSome = true := by
  -- Note: `setProp` and `deserializeState` only add/overwrite props, never delete them;
  -- for `callMethod`, `evalMethodCallSAST` only filters `"txPreimage"` when `!(props.any (·.name == "txPreimage"))`,
  -- so every `p ∈ props` remains bound!
  intro hB v s' hEv
  have hSetP : ∀ (st0 : SASTState) (nm : String) (val : Value),
      (∀ p ∈ props, (st0.lookupProp p.name).isSome = true) →
      ∀ p ∈ props, ((st0.setProp nm val).lookupProp p.name).isSome = true := by
    intro st0 nm val h0 p hp
    by_cases hE : nm = p.name
    · subst hE; simp [lookupProp_setProp_self_sast]
    · rw [lookupProp_setProp_ne_sast _ _ hE]; exact h0 p hp
  have hFoldP : ∀ (dec : List (String × Value)) (st0 : SASTState),
      (∀ p ∈ props, (st0.lookupProp p.name).isSome = true) →
      ∀ p ∈ props, ((dec.foldl (fun a (nm, val) => a.setProp nm val) st0).lookupProp p.name).isSome = true := by
    intro dec
    induction dec with
    | nil => intro st0 h0; exact h0
    | cons kv rest ih =>
        intro st0 h0; rcases kv with ⟨nm, val⟩
        simp only [List.foldl_cons]; exact ih _ (hSetP st0 nm val h0)
  have hNoCallP : ∀ (ss : List SStmt) (st0 : SASTState),
      (∀ p ∈ props, (st0.lookupProp p.name).isSome = true) →
      ∀ v0 st1, evalSStmtsNoCall props uc cp st0 ss = .ok (v0, st1) →
        ∀ p ∈ props, (st1.lookupProp p.name).isSome = true := by
    intro ss
    have hMut :
        (∀ (n : Nat),
          (∀ st0 (x : SStmt), sizeOf x ≤ n →
            (∀ p ∈ props, (st0.lookupProp p.name).isSome = true) →
            ∀ v0 st1, evalSStmtNoCall props uc cp st0 x = .ok (v0, st1) →
              ∀ p ∈ props, (st1.lookupProp p.name).isSome = true) ∧
          (∀ st0 (xs : List SStmt), sizeOf xs ≤ n →
            (∀ p ∈ props, (st0.lookupProp p.name).isSome = true) →
            ∀ v0 st1, evalSStmtsNoCall props uc cp st0 xs = .ok (v0, st1) →
              ∀ p ∈ props, (st1.lookupProp p.name).isSome = true)) := by
      intro n
      induction n with
      | zero =>
          exact ⟨fun _ x h => by cases x <;> simp at h, fun _ xs h => by cases xs <;> simp at h⟩
      | succ n ih =>
          refine ⟨?_, ?_⟩
          · intro st0 x hSz h0 v0 st1 hE
            cases x with
            | varDecl _ e | assign _ e | exprStmt e | returnStmt e =>
                unfold evalSStmtNoCall at hE
                cases h1 : evalSExprNoCall props uc cp st0 e <;> simp [h1, Bind.bind, Except.bind] at hE
                rcases hE with ⟨_, rfl⟩; exact h0
            | updateProp nm e =>
                unfold evalSStmtNoCall at hE
                cases h1 : evalSExprNoCall props uc cp st0 e <;> simp [h1, Bind.bind, Except.bind] at hE
                rcases hE with ⟨_, rfl⟩; exact hSetP st0 nm _ h0
            | assert e =>
                unfold evalSStmtNoCall at hE
                cases h1 : evalSExprNoCall props uc cp st0 e <;> simp [h1, Bind.bind, Except.bind] at hE
                rename_i cv
                cases cv with
                | vBool b => cases b <;> simp at hE; rcases hE with ⟨_, rfl⟩; exact h0
                | _ => cases hE
            | ifStmt c thn els =>
                unfold evalSStmtNoCall at hE
                cases h1 : evalSExprNoCall props uc cp st0 c <;> simp [h1, Bind.bind, Except.bind] at hE
                rename_i cv
                cases cv with
                | vBool b =>
                    cases b with
                    | true =>
                        cases h2 : evalSStmtsNoCall props uc cp st0 thn with
                        | error _ => simp [h2] at hE
                        | ok p2 =>
                            rcases p2 with ⟨v2, s2⟩; simp [h2] at hE
                            rcases hE with ⟨_, rfl⟩
                            exact ih.2 st0 thn (by simp at hSz; omega) h0 v2 s2 h2
                    | false =>
                        cases h2 : evalSStmtsNoCall props uc cp st0 els with
                        | error _ => simp [h2] at hE
                        | ok p2 =>
                            rcases p2 with ⟨v2, s2⟩; simp [h2] at hE
                            rcases hE with ⟨_, rfl⟩
                            exact ih.2 st0 els (by simp at hSz; omega) h0 v2 s2 h2
                | _ => cases hE
            | ifOutput c thn els bn =>
                unfold evalSStmtNoCall at hE
                cases h1 : evalSExprNoCall props uc cp st0 c <;> simp [h1, Bind.bind, Except.bind] at hE
                rename_i cv
                cases cv with
                | vBool b =>
                    cases b with
                    | true =>
                        cases h2 : evalSStmtsNoCall props uc cp st0 thn with
                        | error _ => simp [h2] at hE
                        | ok p2 =>
                            rcases p2 with ⟨v2, s2⟩; simp [h2] at hE
                            rcases hE with ⟨_, rfl⟩
                            exact ih.2 st0 thn (by simp at hSz; omega) h0 v2 s2 h2
                    | false =>
                        cases h2 : evalSStmtsNoCall props uc cp st0 els with
                        | error _ => simp [h2] at hE
                        | ok p2 =>
                            rcases p2 with ⟨v2, s2⟩; simp [h2] at hE
                            rcases hE with ⟨_, rfl⟩
                            exact ih.2 st0 els (by simp at hSz; omega) h0 v2 s2 h2
                | _ => cases hE
            | forLoop iv start cnt step body =>
                unfold evalSStmtNoCall at hE
                cases hL : runSForLoopNoCall props uc cp iv body cnt st0 start step <;>
                  simp [hL, Bind.bind, Except.bind] at hE
                rcases hE with ⟨_, rfl⟩
                have hLoop : ∀ (k : Nat) (stA : SASTState) (cur : Int),
                    (∀ p ∈ props, (stA.lookupProp p.name).isSome = true) →
                    ∀ stB, runSForLoopNoCall props uc cp iv body k stA cur step = .ok stB →
                      ∀ p ∈ props, (stB.lookupProp p.name).isSome = true := by
                  intro k; induction k with
                  | zero => intro stA _ hA stB hR; simp [runSForLoopNoCall] at hR; subst hR; exact hA
                  | succ k' ihk =>
                      intro stA cur hA stB hR
                      rw [runSForLoopNoCall] at hR; simp only [Bind.bind, Except.bind] at hR
                      cases hB1 : evalSStmtsNoCall props uc cp { stA with params := (iv, .vBigint cur) :: stA.params } body with
                      | error _ => rw [hB1] at hR; cases hR
                      | ok p =>
                          rcases p with ⟨vB, sB⟩
                          simp only [hB1] at hR
                          have hBodyB := ih.2 { stA with params := (iv, .vBigint cur) :: stA.params } body (by simp at hSz; omega) hA vB sB hB1
                          exact ihk _ _ (by simpa [SASTState.restoreScope] using hBodyB) stB hR
                exact hLoop cnt st0 start h0 _ hL
            | deserializeState pre =>
                unfold evalSStmtNoCall at hE
                cases h1 : evalSExprNoCall props uc cp st0 pre <;> simp [h1, Bind.bind, Except.bind] at hE
                rename_i pv
                cases h2 : pv.asBytes? with
                | none => simp [h2] at hE
                | some bytes =>
                    simp [h2] at hE
                    cases h3 : deserializeStateChecked props uc cp bytes with
                    | error _ => simp [h3] at hE
                    | ok dec => simp [h3] at hE; rcases hE with ⟨_, rfl⟩; exact hFoldP dec st0 h0
            | addOutput sats svs bn =>
                unfold evalSStmtNoCall at hE
                cases h1 : evalSExprNoCall props uc cp st0 sats <;> simp [h1, Bind.bind, Except.bind] at hE
                rename_i satV
                cases h2 : evalSExprsNoCall props uc cp st0 svs <;> simp [h2] at hE
                rename_i svVals
                cases h3 : valueAsNum? satV with
                | none => simp [h3] at hE
                | some satI =>
                    simp [h3] at hE
                    cases h4 : serializeAddOutputValsChecked svVals (props.filter (fun p => !p.readonly)) ByteArray.empty with
                    | error _ => simp [h4] at hE
                    | ok stateBytes =>
                        simp [h4] at hE
                        cases h5 : computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly)) with
                        | error _ => simp [h5] at hE
                        | ok outBytes =>
                            simp [h5] at hE; rcases hE with ⟨_, rfl⟩
                            cases bn <;> exact h0
            | addRawOutput sats sb bn | addDataOutput sats sb bn =>
                unfold evalSStmtNoCall at hE
                cases h1 : evalSExprNoCall props uc cp st0 sats <;> simp [h1, Bind.bind, Except.bind] at hE
                rename_i satV
                cases h2 : evalSExprNoCall props uc cp st0 sb <;> simp [h2] at hE
                rename_i scrV
                cases h3 : valueAsNum? satV with
                | none => simp [h3] at hE
                | some satI =>
                    cases h4 : valueAsBytesNum? scrV with
                    | none => simp [h3, h4] at hE
                    | some scrBytes =>
                        simp [h3, h4] at hE
                        cases h5 : buildRawOutputChecked satI scrBytes with
                        | error _ => simp [h5] at hE
                        | ok outBytes =>
                            simp [h5] at hE; rcases hE with ⟨_, rfl⟩
                            cases bn <;> exact h0
            | callMethod _ _ => simp [evalSStmtNoCall] at hE
          · intro st0 xs hSz h0 v0 st1 hE
            cases xs with
            | nil => simp [evalSStmtsNoCall] at hE; rcases hE with ⟨_, rfl⟩; exact h0
            | cons s0 rs =>
                cases rs with
                | nil =>
                    rw [evalSStmtsNoCall] at hE
                    exact ih.1 st0 s0 (by simp at hSz; omega) h0 v0 st1 hE
                | cons s1 rs' =>
                    rw [evalSStmtsNoCall] at hE; simp only [Bind.bind, Except.bind] at hE
                    cases h1 : evalSStmtNoCall props uc cp st0 s0 with
                    | error _ => rw [h1] at hE; cases hE
                    | ok p =>
                        rw [h1] at hE
                        exact ih.2 p.2 (s1 :: rs') (by simp only [List.cons.sizeOf_spec] at hSz ⊢; omega)
                          (ih.1 st0 s0 (by simp at hSz; omega) h0 p.1 p.2 h1) v0 st1 hE
    exact fun st0 h0 v0 st1 hE => (hMut (sizeOf ss)).2 st0 ss (Nat.le_refl _) h0 v0 st1 hE
  -- Now same induction for `evalSStmt`
  have hMutFull :
      ∀ (n : Nat),
        (∀ st0 (x : SStmt), sizeOf x ≤ n →
          (∀ p ∈ props, (st0.lookupProp p.name).isSome = true) →
          ∀ v0 st1, evalSStmt props uc cp methods st0 x = .ok (v0, st1) →
            ∀ p ∈ props, (st1.lookupProp p.name).isSome = true) ∧
        (∀ st0 (xs : List SStmt), sizeOf xs ≤ n →
          (∀ p ∈ props, (st0.lookupProp p.name).isSome = true) →
          ∀ v0 st1, evalSStmts props uc cp methods st0 xs = .ok (v0, st1) →
            ∀ p ∈ props, (st1.lookupProp p.name).isSome = true) := by
    intro n
    induction n with
    | zero =>
        exact ⟨fun _ x h => by cases x <;> simp at h, fun _ xs h => by cases xs <;> simp at h⟩
    | succ n ih =>
        refine ⟨?_, ?_⟩
        · intro st0 x hSz h0 v0 st1 hE
          cases x with
          | varDecl _ e | assign _ e | exprStmt e | returnStmt e =>
              unfold evalSStmt at hE
              cases h1 : evalSExpr props uc cp methods st0 e <;> simp [h1, Bind.bind, Except.bind] at hE
              rcases hE with ⟨_, rfl⟩; exact h0
          | updateProp nm e =>
              unfold evalSStmt at hE
              cases h1 : evalSExpr props uc cp methods st0 e <;> simp [h1, Bind.bind, Except.bind] at hE
              rcases hE with ⟨_, rfl⟩; exact hSetP st0 nm _ h0
          | assert e =>
              unfold evalSStmt at hE
              cases h1 : evalSExpr props uc cp methods st0 e <;> simp [h1, Bind.bind, Except.bind] at hE
              rename_i cv
              cases cv with
              | vBool b => cases b <;> simp at hE; rcases hE with ⟨_, rfl⟩; exact h0
              | _ => cases hE
          | ifStmt c thn els =>
              unfold evalSStmt at hE
              cases h1 : evalSExpr props uc cp methods st0 c <;> simp [h1, Bind.bind, Except.bind] at hE
              rename_i cv
              cases cv with
              | vBool b =>
                  cases b with
                  | true =>
                      cases h2 : evalSStmts props uc cp methods st0 thn with
                      | error _ => simp [h2] at hE
                      | ok p2 =>
                          rcases p2 with ⟨v2, s2⟩; simp [h2] at hE
                          rcases hE with ⟨_, rfl⟩
                          exact ih.2 st0 thn (by simp at hSz; omega) h0 v2 s2 h2
                  | false =>
                      cases h2 : evalSStmts props uc cp methods st0 els with
                      | error _ => simp [h2] at hE
                      | ok p2 =>
                          rcases p2 with ⟨v2, s2⟩; simp [h2] at hE
                          rcases hE with ⟨_, rfl⟩
                          exact ih.2 st0 els (by simp at hSz; omega) h0 v2 s2 h2
              | _ => cases hE
          | ifOutput c thn els bn =>
              unfold evalSStmt at hE
              cases h1 : evalSExpr props uc cp methods st0 c <;> simp [h1, Bind.bind, Except.bind] at hE
              rename_i cv
              cases cv with
              | vBool b =>
                  cases b with
                  | true =>
                      cases h2 : evalSStmts props uc cp methods st0 thn with
                      | error _ => simp [h2] at hE
                      | ok p2 =>
                          rcases p2 with ⟨v2, s2⟩; simp [h2] at hE
                          rcases hE with ⟨_, rfl⟩
                          exact ih.2 st0 thn (by simp at hSz; omega) h0 v2 s2 h2
                  | false =>
                      cases h2 : evalSStmts props uc cp methods st0 els with
                      | error _ => simp [h2] at hE
                      | ok p2 =>
                          rcases p2 with ⟨v2, s2⟩; simp [h2] at hE
                          rcases hE with ⟨_, rfl⟩
                          exact ih.2 st0 els (by simp at hSz; omega) h0 v2 s2 h2
              | _ => cases hE
          | forLoop iv start cnt step body =>
              unfold evalSStmt at hE
              cases hL : runSForLoop props uc cp methods iv body cnt st0 start step <;>
                simp [hL, Bind.bind, Except.bind] at hE
              rcases hE with ⟨_, rfl⟩
              have hLoop : ∀ (k : Nat) (stA : SASTState) (cur : Int),
                  (∀ p ∈ props, (stA.lookupProp p.name).isSome = true) →
                  ∀ stB, runSForLoop props uc cp methods iv body k stA cur step = .ok stB →
                    ∀ p ∈ props, (stB.lookupProp p.name).isSome = true := by
                intro k; induction k with
                | zero => intro stA _ hA stB hR; simp [runSForLoop] at hR; subst hR; exact hA
                | succ k' ihk =>
                    intro stA cur hA stB hR
                    rw [runSForLoop] at hR; simp only [Bind.bind, Except.bind] at hR
                    cases hB1 : evalSStmts props uc cp methods { stA with params := (iv, .vBigint cur) :: stA.params } body with
                    | error _ => rw [hB1] at hR; cases hR
                    | ok p =>
                        rcases p with ⟨vB, sB⟩
                        simp only [hB1] at hR
                        have hBodyB := ih.2 { stA with params := (iv, .vBigint cur) :: stA.params } body (by simp at hSz; omega) hA vB sB hB1
                        exact ihk _ _ (by simpa [SASTState.restoreScope] using hBodyB) stB hR
              exact hLoop cnt st0 start h0 _ hL
          | deserializeState pre =>
              unfold evalSStmt at hE
              cases h1 : evalSExpr props uc cp methods st0 pre <;> simp [h1, Bind.bind, Except.bind] at hE
              rename_i pv
              cases h2 : pv.asBytes? with
              | none => simp [h2] at hE
              | some bytes =>
                  simp [h2] at hE
                  cases h3 : deserializeStateChecked props uc cp bytes with
                  | error _ => simp [h3] at hE
                  | ok dec => simp [h3] at hE; rcases hE with ⟨_, rfl⟩; exact hFoldP dec st0 h0
          | addOutput sats svs bn =>
              unfold evalSStmt at hE
              cases h1 : evalSExpr props uc cp methods st0 sats <;> simp [h1, Bind.bind, Except.bind] at hE
              rename_i satV
              cases h2 : evalSExprs props uc cp methods st0 svs <;> simp [h2] at hE
              rename_i svVals
              cases h3 : valueAsNum? satV with
              | none => simp [h3] at hE
              | some satI =>
                  simp [h3] at hE
                  cases h4 : serializeAddOutputValsChecked svVals (props.filter (fun p => !p.readonly)) ByteArray.empty with
                  | error _ => simp [h4] at hE
                  | ok stateBytes =>
                      simp [h4] at hE
                      cases h5 : computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly)) with
                      | error _ => simp [h5] at hE
                      | ok outBytes =>
                          simp [h5] at hE; rcases hE with ⟨_, rfl⟩
                          cases bn <;> exact h0
          | addRawOutput sats sb bn | addDataOutput sats sb bn =>
              unfold evalSStmt at hE
              cases h1 : evalSExpr props uc cp methods st0 sats <;> simp [h1, Bind.bind, Except.bind] at hE
              rename_i satV
              cases h2 : evalSExpr props uc cp methods st0 sb <;> simp [h2] at hE
              rename_i scrV
              cases h3 : valueAsNum? satV with
              | none => simp [h3] at hE
              | some satI =>
                  cases h4 : valueAsBytesNum? scrV with
                  | none => simp [h3, h4] at hE
                  | some scrBytes =>
                      simp [h3, h4] at hE
                      cases h5 : buildRawOutputChecked satI scrBytes with
                      | error _ => simp [h5] at hE
                      | ok outBytes =>
                          simp [h5] at hE; rcases hE with ⟨_, rfl⟩
                          cases bn <;> exact h0
          | callMethod nm args =>
              unfold evalSStmt at hE
              cases h1 : evalSExprs props uc cp methods st0 args with
              | error _ => rw [h1] at hE; cases hE
              | ok vs =>
                  rw [h1] at hE; simp only [Bind.bind, Except.bind] at hE
                  cases hMC : evalMethodCallSAST props uc cp methods st0 nm vs with
                  | error _ => rw [hMC] at hE; cases hE
                  | ok res =>
                      rcases res with ⟨vRet, sRet⟩
                      rw [hMC] at hE; simp only [Except.ok.injEq, Prod.mk.injEq] at hE
                      rcases hE with ⟨_, rfl⟩
                      unfold evalMethodCallSAST at hMC; dsimp only at hMC
                      cases hM : lookupSMethod methods nm with
                      | none => rw [hM] at hMC; cases hMC
                      | some m =>
                          rw [hM] at hMC; dsimp only at hMC
                          split at hMC
                          · cases hMC
                          · let calSt : SASTState :=
                              { params := (m.params.map (·.name)).zip vs,
                                props := if !(props.any (·.name == "txPreimage")) then
                                    match st0.lookupParam "txPreimage" with
                                    | some preV => ("txPreimage", preV) :: st0.props
                                    | none => st0.props
                                  else st0.props,
                                locals := [],
                                outputs := st0.outputs,
                                txCtx := st0.txCtx }
                            have hCalB : ∀ p ∈ props, (calSt.lookupProp p.name).isSome = true := by
                              intro p hp
                              dsimp only [calSt]
                              have hp0 : (st0.props.find? (·.fst == p.name)).isSome = true := by
                                simpa [SASTState.lookupProp, Option.isSome_map] using h0 p hp
                              unfold SASTState.lookupProp
                              simp only [Option.isSome_map]
                              split
                              · cases st0.lookupParam "txPreimage" with
                                | none => exact hp0
                                | some preV =>
                                    simp only [List.find?_cons]
                                    cases ("txPreimage" == p.name) <;> simp [hp0]
                              · exact hp0
                            have hStep : ∀ (r : EvalResult (Option Value × SASTState)),
                                (∀ v? sOut, r = .ok (v?, sOut) → ∀ p ∈ props, (sOut.lookupProp p.name).isSome = true) →
                                (do
                                  let (v?, calleeOut) ← r
                                  let addedPreProp : Bool := !(props.any (·.name == "txPreimage")) && (st0.lookupParam "txPreimage").isSome
                                  let outProps : List (String × Value) :=
                                    if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
                                  let sRet' : SASTState := { st0 with props := outProps, outputs := calleeOut.outputs }
                                  match v? with
                                  | some v => .ok (v, sRet')
                                  | none => .error (.unsupported s!"method_call: empty callee body {nm}")) = .ok (vRet, sRet) →
                                ∀ p ∈ props, (sRet.lookupProp p.name).isSome = true := by
                              intro r hRB hEqMC
                              cases r with
                              | error _ => cases hEqMC
                              | ok po =>
                                  rcases po with ⟨v?, sOut⟩
                                  dsimp only [Bind.bind, Except.bind] at hEqMC
                                  cases v? with
                                  | none => cases hEqMC
                                  | some _ =>
                                      injection hEqMC with hPair
                                      have hRetEq := (Prod.mk.inj hPair).2
                                      subst hRetEq
                                      have hOutB := hRB _ sOut rfl
                                      intro p hp
                                      by_cases hAdd : (!(props.any (·.name == "txPreimage")) && (st0.lookupParam "txPreimage").isSome) = true
                                      · simp only [hAdd, ↓reduceIte]
                                        simp only [Bool.and_eq_true, Bool.not_eq_true'] at hAdd
                                        have hNePre : (p.name != "txPreimage") = true := by
                                          cases hC : (p.name == "txPreimage") with
                                          | false => simp [bne, hC]
                                          | true =>
                                              have hAny : props.any (·.name == "txPreimage") = true :=
                                                List.any_eq_true.mpr ⟨p, hp, hC⟩
                                              rw [hAdd.1] at hAny; cases hAny
                                        unfold SASTState.lookupProp
                                        change (Option.map Prod.snd ((sOut.props.filter (fun kv => kv.1 != "txPreimage")).find? (fun kv => kv.1 == p.name))).isSome = true
                                        rw [find?_filter_key_lift (fun x => x != "txPreimage") p.name sOut.props, hNePre]
                                        exact hOutB p hp
                                      · simp only [Bool.not_eq_true] at hAdd
                                        simp only [hAdd, Bool.false_eq_true, ↓reduceIte]
                                        exact hOutB p hp
                            exact hStep (evalSStmtsNoCall props uc cp calSt m.body) (hNoCallP m.body calSt hCalB) hMC
        · intro st0 xs hSz h0 v0 st1 hE
          cases xs with
          | nil => simp [evalSStmts] at hE; rcases hE with ⟨_, rfl⟩; exact h0
          | cons s0 rs =>
              cases rs with
              | nil =>
                  rw [evalSStmts] at hE
                  exact ih.1 st0 s0 (by simp at hSz; omega) h0 v0 st1 hE
              | cons s1 rs' =>
                  rw [evalSStmts] at hE; simp only [Bind.bind, Except.bind] at hE
                  cases h1 : evalSStmt props uc cp methods st0 s0 with
                  | error _ => rw [h1] at hE; cases hE
                  | ok p =>
                      rw [h1] at hE
                      exact ih.2 p.2 (s1 :: rs') (by simp only [List.cons.sizeOf_spec] at hSz ⊢; omega)
                        (ih.1 st0 s0 (by simp at hSz; omega) h0 p.1 p.2 h1) v0 st1 hE
  exact (hMutFull (sizeOf st)).1 s st (Nat.le_refl _) hB v s' hEv

mutual
private theorem evalSStmt_congr_nonLu (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (allowReturn allowCall : Bool)
    (params locals : List String)
    (hPar : ∀ p ∈ params, isLuName p = false)
    (hLoc : ∀ l ∈ locals, isLuName l = false)
    (st : SStmt) (s1 s2 : SASTState) (hEq : SASTEqNonLu s1 s2)
    (hNoLu : noLuPrefixSStmt st = true)
    (hWF : checkSStmtsWF (props.map (·.name)) methods allowReturn allowCall params locals [st] = true) :
    match evalSStmt props uc cp methods s2 st with
    | .error err => evalSStmt props uc cp methods s1 st = .error err
    | .ok (v, s2') =>
        ∃ s1', evalSStmt props uc cp methods s1 st = .ok (v, s1') ∧ SASTEqNonLu s1' s2' := by
  cases st with
  | varDecl nm init =>
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq init hWF.2]
      cases evalSExpr props uc cp methods s2 init with
      | error err => rfl
      | ok v => exact ⟨s1.setLocal nm v, rfl, hEq.setLocal_both nm v⟩
  | assign nm val =>
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq val hWF.2]
      cases evalSExpr props uc cp methods s2 val with
      | error err => rfl
      | ok v => exact ⟨s1.setLocal nm v, rfl, hEq.setLocal_both nm v⟩
  | updateProp nm val =>
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq val hWF.2]
      cases evalSExpr props uc cp methods s2 val with
      | error err => rfl
      | ok v => exact ⟨s1.setProp nm v, rfl, hEq.setProp nm v⟩
  | assert cond =>
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq cond hWF]
      cases evalSExpr props uc cp methods s2 cond with
      | error err => rfl
      | ok v =>
          cases v with
          | vBool b => cases b <;> simp [Bind.bind, Except.bind, hEq]
          | _ => rfl
  | ifStmt cond thn els =>
      simp only [noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq cond hWF.1.1.2]
      cases evalSExpr props uc cp methods s2 cond with
      | error err => rfl
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  have hIH := evalSStmts_congr_nonLu props uc cp methods false allowCall params locals
                    hPar hLoc thn s1 s2 hEq hNoLu.1 hWF.1.2
                  cases hT : evalSStmts props uc cp methods s2 thn with
                  | error err => rw [hT] at hIH; simp [Bind.bind, Except.bind, hIH]
                  | ok p =>
                      rcases p with ⟨_, s2'⟩; rw [hT] at hIH
                      obtain ⟨s1', h1', hEq'⟩ := hIH
                      exact ⟨s1'.restoreScope s1, by simp [Bind.bind, Except.bind, h1'], hEq'.restoreScope hEq⟩
              | false =>
                  have hIH := evalSStmts_congr_nonLu props uc cp methods false allowCall params locals
                    hPar hLoc els s1 s2 hEq hNoLu.2 hWF.2
                  cases hE : evalSStmts props uc cp methods s2 els with
                  | error err => rw [hE] at hIH; simp [Bind.bind, Except.bind, hIH]
                  | ok p =>
                      rcases p with ⟨_, s2'⟩; rw [hE] at hIH
                      obtain ⟨s1', h1', hEq'⟩ := hIH
                      exact ⟨s1'.restoreScope s1, by simp [Bind.bind, Except.bind, h1'], hEq'.restoreScope hEq⟩
          | _ => rfl
  | ifOutput cond thn els bn =>
      simp only [noLuPrefixSStmt, Bool.and_eq_true] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq cond hWF.1.1.2]
      cases evalSExpr props uc cp methods s2 cond with
      | error err => rfl
      | ok cv =>
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  have hIH := evalSStmts_congr_nonLu props uc cp methods false allowCall params locals
                    hPar hLoc thn s1 s2 hEq hNoLu.1.2 hWF.1.2
                  cases hT : evalSStmts props uc cp methods s2 thn with
                  | error err => rw [hT] at hIH; simp [Bind.bind, Except.bind, hIH]
                  | ok p =>
                      rcases p with ⟨v?, s2'⟩; rw [hT] at hIH
                      obtain ⟨s1', h1', hEq'⟩ := hIH
                      exact ⟨(s1'.restoreScope s1).setLocal bn _, by simp [Bind.bind, Except.bind, h1'],
                        (hEq'.restoreScope hEq).setLocal_both bn _⟩
              | false =>
                  have hIH := evalSStmts_congr_nonLu props uc cp methods false allowCall params locals
                    hPar hLoc els s1 s2 hEq hNoLu.2 hWF.2
                  cases hE : evalSStmts props uc cp methods s2 els with
                  | error err => rw [hE] at hIH; simp [Bind.bind, Except.bind, hIH]
                  | ok p =>
                      rcases p with ⟨v?, s2'⟩; rw [hE] at hIH
                      obtain ⟨s1', h1', hEq'⟩ := hIH
                      exact ⟨(s1'.restoreScope s1).setLocal bn _, by simp [Bind.bind, Except.bind, h1'],
                        (hEq'.restoreScope hEq).setLocal_both bn _⟩
          | _ => rfl
  | forLoop iv start count step body =>
      simp only [noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      have hPar' : ∀ p ∈ iv :: params, isLuName p = false := by
        intro p hp; simp only [List.mem_cons] at hp
        rcases hp with rfl | hp'; exact hNoLu.1; exact hPar p hp'
      have hIH := runSForLoop_congr_nonLu props uc cp methods allowCall (iv :: params) locals
        hPar' hLoc iv body count s1 s2 start step hEq hNoLu.2 hWF.2
      cases hL : runSForLoop props uc cp methods iv body count s2 start step with
      | error err => rw [hL] at hIH; simp [Bind.bind, Except.bind, hIH]
      | ok s2' =>
          rw [hL] at hIH
          obtain ⟨s1', h1', hEq'⟩ := hIH
          exact ⟨s1', by simp [Bind.bind, Except.bind, h1'], hEq'⟩
  | deserializeState pre =>
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq pre hWF]
      cases evalSExpr props uc cp methods s2 pre with
      | error err => rfl
      | ok pv =>
          simp only [Bind.bind, Except.bind]
          cases pv.asBytes? with
          | none => rfl
          | some bytes =>
              dsimp only
              cases deserializeStateChecked props uc cp bytes with
              | error err => rfl
              | ok decoded =>
                  simp only []
                  have hF1 := foldl_setProp_fields decoded s1
                  have hF2 := foldl_setProp_fields decoded s2
                  have hTxFold : ∀ (xs : List (String × Value)) (s : SASTState),
                      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s).txCtx = s.txCtx := by
                    intro xs; induction xs with
                    | nil => intro _; rfl
                    | cons _ rest ih => intro _; exact ih _
                  refine ⟨_, rfl, ⟨hF1.1.trans (hEq.paramsEq.trans hF2.1.symm),
                    hF1.2.2.trans (hEq.outputsEq.trans hF2.2.2.symm),
                    foldl_setProp_propsEq decoded hEq.propsEq, fun x hx => ?_,
                    (hTxFold decoded s1).trans (hEq.txCtxEq.trans (hTxFold decoded s2).symm)⟩⟩
                  unfold SASTState.lookupLocal
                  rw [hF1.2.1, hF2.2.1]
                  exact hEq.localsEq x hx
  | addOutput sats svs bn =>
      have hSatsWF : checkSExprWF methods allowCall params locals sats = true := by
        cases bn <;> simp only [checkSStmtsWF, Bool.and_eq_true] at hWF <;> exact hWF.1.1
      have hSvsWF : checkSExprsWF methods allowCall params locals svs = true := by
        cases bn <;> simp only [checkSStmtsWF, Bool.and_eq_true] at hWF <;> exact hWF.1.2
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq sats hSatsWF,
          evalSExprs_congr_nonLu props uc cp methods hPar hLoc hEq svs hSvsWF]
      cases evalSExpr props uc cp methods s2 sats with
      | error err => rfl
      | ok satV =>
          simp only [Bind.bind, Except.bind]
          cases evalSExprs props uc cp methods s2 svs with
          | error err => rfl
          | ok svVals =>
              simp only []
              cases valueAsNum? satV with
              | none => rfl
              | some satI =>
                  dsimp only
                  cases serializeAddOutputValsChecked svVals (props.filter (fun p => !p.readonly)) ByteArray.empty with
                  | error err => rfl
                  | ok stateBytes =>
                      simp only []
                      cases computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly)) with
                      | error err => rfl
                      | ok outBytes =>
                          simp only []
                          have h1 : SASTEqNonLu { s1 with outputs := s1.outputs ++ [.state satI svVals] }
                              { s2 with outputs := s2.outputs ++ [.state satI svVals] } :=
                            ⟨hEq.paramsEq, by simp [hEq.outputsEq], hEq.propsEq, hEq.localsEq, hEq.txCtxEq⟩
                          cases bn with
                          | none => exact ⟨_, rfl, h1⟩
                          | some nm => exact ⟨_, rfl, h1.setLocal_both nm (.vBytes outBytes)⟩
  | addRawOutput sats sb bn =>
      have hSatsWF : checkSExprWF methods allowCall params locals sats = true := by
        cases bn <;> simp only [checkSStmtsWF, Bool.and_eq_true] at hWF <;> exact hWF.1.1
      have hSbWF : checkSExprWF methods allowCall params locals sb = true := by
        cases bn <;> simp only [checkSStmtsWF, Bool.and_eq_true] at hWF <;> exact hWF.1.2
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq sats hSatsWF,
          evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq sb hSbWF]
      cases evalSExpr props uc cp methods s2 sats with
      | error err => rfl
      | ok satV =>
          simp only [Bind.bind, Except.bind]
          cases evalSExpr props uc cp methods s2 sb with
          | error err => rfl
          | ok scrV =>
              simp only []
              cases valueAsNum? satV with
              | none => rfl
              | some satI =>
                  cases valueAsBytesNum? scrV with
                  | none => rfl
                  | some scrBytes =>
                      dsimp only
                      cases buildRawOutputChecked satI scrBytes with
                      | error err => rfl
                      | ok outBytes =>
                          simp only []
                          have h1 : SASTEqNonLu { s1 with outputs := s1.outputs ++ [.rawScript satI scrBytes] }
                              { s2 with outputs := s2.outputs ++ [.rawScript satI scrBytes] } :=
                            ⟨hEq.paramsEq, by simp [hEq.outputsEq], hEq.propsEq, hEq.localsEq, hEq.txCtxEq⟩
                          cases bn with
                          | none => exact ⟨_, rfl, h1⟩
                          | some nm => exact ⟨_, rfl, h1.setLocal_both nm (.vBytes outBytes)⟩
  | addDataOutput sats sb bn =>
      have hSatsWF : checkSExprWF methods allowCall params locals sats = true := by
        cases bn <;> simp only [checkSStmtsWF, Bool.and_eq_true] at hWF <;> exact hWF.1.1
      have hSbWF : checkSExprWF methods allowCall params locals sb = true := by
        cases bn <;> simp only [checkSStmtsWF, Bool.and_eq_true] at hWF <;> exact hWF.1.2
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq sats hSatsWF,
          evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq sb hSbWF]
      cases evalSExpr props uc cp methods s2 sats with
      | error err => rfl
      | ok satV =>
          simp only [Bind.bind, Except.bind]
          cases evalSExpr props uc cp methods s2 sb with
          | error err => rfl
          | ok scrV =>
              simp only []
              cases valueAsNum? satV with
              | none => rfl
              | some satI =>
                  cases valueAsBytesNum? scrV with
                  | none => rfl
                  | some scrBytes =>
                      dsimp only
                      cases buildRawOutputChecked satI scrBytes with
                      | error err => rfl
                      | ok outBytes =>
                          simp only []
                          have h1 : SASTEqNonLu { s1 with outputs := s1.outputs ++ [.dataOnly satI scrBytes] }
                              { s2 with outputs := s2.outputs ++ [.dataOnly satI scrBytes] } :=
                            ⟨hEq.paramsEq, by simp [hEq.outputsEq], hEq.propsEq, hEq.localsEq, hEq.txCtxEq⟩
                          cases bn with
                          | none => exact ⟨_, rfl, h1⟩
                          | some nm => exact ⟨_, rfl, h1.setLocal_both nm (.vBytes outBytes)⟩
  | callMethod method args =>
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      rw [evalSExprs_congr_nonLu props uc cp methods hPar hLoc hEq args hWF.1.2]
      cases evalSExprs props uc cp methods s2 args with
      | error err => rfl
      | ok vs =>
          simp only [Bind.bind, Except.bind]
          have hMC := evalMethodCallSAST_congr_nonLu props uc cp methods hEq method vs
          cases hEv : evalMethodCallSAST props uc cp methods s2 method vs with
          | error err => rw [hEv] at hMC; simp [hMC]
          | ok p =>
              rcases p with ⟨_, s2'⟩; rw [hEv] at hMC
              obtain ⟨s1', h1', hEq'⟩ := hMC
              exact ⟨s1', by simp [h1'], hEq'⟩
  | exprStmt e =>
      simp only [checkSStmtsWF, Bool.and_eq_true, and_true] at hWF
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq e hWF]
      cases evalSExpr props uc cp methods s2 e with
      | error err => rfl
      | ok _ => exact ⟨s1, rfl, hEq⟩
  | returnStmt e =>
      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
      unfold evalSStmt
      rw [evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq e hWF.2]
      cases evalSExpr props uc cp methods s2 e with
      | error err => rfl
      | ok _ => exact ⟨s1, rfl, hEq⟩
termination_by (sizeOf st, 0)
decreasing_by
  all_goals (simp_wf; subst_vars; simp only [SStmt.ifStmt.sizeOf_spec, SStmt.ifOutput.sizeOf_spec, SStmt.forLoop.sizeOf_spec]; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem evalSStmts_congr_nonLu (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (allowReturn allowCall : Bool)
    (params locals : List String)
    (hPar : ∀ p ∈ params, isLuName p = false)
    (hLoc : ∀ l ∈ locals, isLuName l = false)
    (ss : List SStmt) (s1 s2 : SASTState) (hEq : SASTEqNonLu s1 s2)
    (hNoLu : noLuPrefixSStmts ss = true)
    (hWF : checkSStmtsWF (props.map (·.name)) methods allowReturn allowCall params locals ss = true) :
    match evalSStmts props uc cp methods s2 ss with
    | .error err => evalSStmts props uc cp methods s1 ss = .error err
    | .ok (v, s2') =>
        ∃ s1', evalSStmts props uc cp methods s1 ss = .ok (v, s1') ∧ SASTEqNonLu s1' s2' := by
  cases ss with
  | nil => rw [evalSStmts, evalSStmts]; exact ⟨s1, rfl, hEq⟩
  | cons st rest =>
      cases rest with
      | nil =>
          rw [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
          rw [evalSStmts, evalSStmts]
          exact evalSStmt_congr_nonLu props uc cp methods allowReturn allowCall params locals
            hPar hLoc st s1 s2 hEq hNoLu.1 hWF
      | cons st2 rest' =>
          rw [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
          rw [evalSStmts, evalSStmts]
          have hHeadWF : checkSStmtsWF (props.map (·.name)) methods false allowCall params locals [st] = true := by
            cases st with
            | returnStmt _ => simp [checkSStmtsWF] at hWF
            | varDecl _ _ | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | ifOutput _ _ _ _
            | forLoop _ _ _ _ _ | deserializeState _ | callMethod _ _ | exprStmt _ =>
                simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢; exact ⟨hWF.1, trivial⟩
            | addOutput _ _ bn | addRawOutput _ _ bn | addDataOutput _ _ bn =>
                cases bn <;> simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
                · exact ⟨hWF.1, trivial⟩
                · exact ⟨hWF.1, hWF.2.1, trivial⟩
          have h1 := evalSStmt_congr_nonLu props uc cp methods false allowCall params locals
            hPar hLoc st s1 s2 hEq hNoLu.1 hHeadWF
          cases hEv1 : evalSStmt props uc cp methods s2 st with
          | error err => rw [hEv1] at h1; simp [Bind.bind, Except.bind, h1]
          | ok p =>
              rcases p with ⟨_, s2a⟩; rw [hEv1] at h1
              obtain ⟨s1a, h1a, hEqa⟩ := h1
              simp only [Bind.bind, Except.bind, h1a]
              cases st with
              | returnStmt _ => simp [checkSStmtsWF] at hWF
              | varDecl nm _ =>
                  simp only [noLuPrefixSStmt, Bool.not_eq_true'] at hNoLu
                  simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                  have hLoc' : ∀ l ∈ nm :: locals, isLuName l = false := by
                    intro l hl; simp only [List.mem_cons] at hl
                    rcases hl with rfl | hl'; exact hNoLu.1; exact hLoc l hl'
                  exact evalSStmts_congr_nonLu props uc cp methods allowReturn allowCall params (nm :: locals)
                    hPar hLoc' (st2 :: rest') s1a s2a hEqa hNoLu.2 hWF.2
              | ifOutput _ _ _ bn =>
                  simp only [noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
                  simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                  have hLoc' : ∀ l ∈ bn :: locals, isLuName l = false := by
                    intro l hl; simp only [List.mem_cons] at hl
                    rcases hl with rfl | hl'; exact hNoLu.1.1.1; exact hLoc l hl'
                  exact evalSStmts_congr_nonLu props uc cp methods allowReturn allowCall params (bn :: locals)
                    hPar hLoc' (st2 :: rest') s1a s2a hEqa hNoLu.2 hWF.2
              | addOutput _ _ bn | addRawOutput _ _ bn | addDataOutput _ _ bn =>
                  cases bn with
                  | none =>
                      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                      exact evalSStmts_congr_nonLu props uc cp methods allowReturn allowCall params locals
                        hPar hLoc (st2 :: rest') s1a s2a hEqa hNoLu.2 hWF.2
                  | some nm =>
                      simp only [noLuPrefixSStmt, Bool.not_eq_true'] at hNoLu
                      simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                      have hLoc' : ∀ l ∈ nm :: locals, isLuName l = false := by
                        intro l hl; simp only [List.mem_cons] at hl
                        rcases hl with rfl | hl'; exact hNoLu.1; exact hLoc l hl'
                      exact evalSStmts_congr_nonLu props uc cp methods allowReturn allowCall params (nm :: locals)
                        hPar hLoc' (st2 :: rest') s1a s2a hEqa hNoLu.2 hWF.2.2
              | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | forLoop _ _ _ _ _
              | deserializeState _ | callMethod _ _ | exprStmt _ =>
                  simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                  exact evalSStmts_congr_nonLu props uc cp methods allowReturn allowCall params locals
                    hPar hLoc (st2 :: rest') s1a s2a hEqa hNoLu.2 hWF.2
termination_by (sizeOf ss, 0)
decreasing_by
  all_goals (simp_wf; subst_vars; simp only [List.cons.sizeOf_spec, SStmt.ifStmt.sizeOf_spec, SStmt.ifOutput.sizeOf_spec, SStmt.forLoop.sizeOf_spec]; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))

private theorem runSForLoop_congr_nonLu (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (allowCall : Bool) (params locals : List String)
    (hPar : ∀ p ∈ params, isLuName p = false)
    (hLoc : ∀ l ∈ locals, isLuName l = false)
    (iv : String) (body : List SStmt) (k : Nat) (s1 s2 : SASTState) (cur step : Int)
    (hEq : SASTEqNonLu s1 s2)
    (hNoLu : noLuPrefixSStmts body = true)
    (hWF : checkSStmtsWF (props.map (·.name)) methods false allowCall params locals body = true) :
    match runSForLoop props uc cp methods iv body k s2 cur step with
    | .error err => runSForLoop props uc cp methods iv body k s1 cur step = .error err
    | .ok s2' =>
        ∃ s1', runSForLoop props uc cp methods iv body k s1 cur step = .ok s1' ∧ SASTEqNonLu s1' s2' := by
  cases k with
  | zero => rw [runSForLoop, runSForLoop]; exact ⟨s1, rfl, hEq⟩
  | succ k' =>
      rw [runSForLoop, runSForLoop]
      have hW : SASTEqNonLu { s1 with params := (iv, .vBigint cur) :: s1.params }
          { s2 with params := (iv, .vBigint cur) :: s2.params } :=
        ⟨by simp [hEq.paramsEq], hEq.outputsEq, hEq.propsEq, hEq.localsEq, hEq.txCtxEq⟩
      have hB := evalSStmts_congr_nonLu props uc cp methods false allowCall params locals
        hPar hLoc body _ _ hW hNoLu hWF
      cases hEvB : evalSStmts props uc cp methods { s2 with params := (iv, .vBigint cur) :: s2.params } body with
      | error err => rw [hEvB] at hB; simp [Bind.bind, Except.bind, hB]
      | ok p =>
          rcases p with ⟨_, s2n⟩; rw [hEvB] at hB
          obtain ⟨s1n, h1n, hEqn⟩ := hB
          simp only [Bind.bind, Except.bind, h1n]
          have hR := hEqn.restoreScope hW
          have hStripped : SASTEqNonLu
              { (s1n.restoreScope { s1 with params := (iv, .vBigint cur) :: s1.params }) with
                params := (s1n.restoreScope { s1 with params := (iv, .vBigint cur) :: s1.params }).params.filter (·.fst != iv) }
              { (s2n.restoreScope { s2 with params := (iv, .vBigint cur) :: s2.params }) with
                params := (s2n.restoreScope { s2 with params := (iv, .vBigint cur) :: s2.params }).params.filter (·.fst != iv) } :=
            ⟨by simp [hR.paramsEq], hR.outputsEq, hR.propsEq, hR.localsEq, hR.txCtxEq⟩
          exact runSForLoop_congr_nonLu props uc cp methods allowCall params locals
            hPar hLoc iv body k' _ _ (cur + step) step hStripped hNoLu hWF
termination_by (sizeOf body, k + 1)
decreasing_by
  all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; omega))
end

/-! ## 5. Single-Chain Lifting Equivalence (`liftUpdateChainToSStmts`) -/

private theorem evalBinOp_eq_bigint_cases (vx : Value) (k : Int) (rt : Option String)
    (hNotBytes : rt ≠ some "bytes") :
    evalBinOp "===" vx (.vBigint k) rt = evalBinOp "===" vx (.vBigint k) (some "bigint") := by
  unfold evalBinOp
  cases rt with
  | none => rfl
  | some s =>
      have hNe : s ≠ "bytes" := fun heq => hNotBytes (by subst heq; rfl)
      cases hEq : (s == "bytes") with
      | false =>
          have : s ≠ "bytes" := hNe
          simp
      | true =>
          have : s = "bytes" := beq_iff_eq.mp hEq
          exact absurd this hNe

/-- If `evalBinOp "===" vx (.vBigint k0) (some "bigint")` succeeds, then `vx` has a canonical
integer interpretation `n` such that for EVERY `k : Int`,
`evalBinOp "===" vx (.vBigint k) (some "bigint") = .ok (.vBool (decide (n = k)))`. -/
private theorem evalBinOp_eq_bigint_total (vx : Value) (k0 : Int) (v0 : Value)
    (hOk : evalBinOp "===" vx (.vBigint k0) (some "bigint") = .ok v0) :
    ∃ n : Int, ∀ k : Int, evalBinOp "===" vx (.vBigint k) (some "bigint") = .ok (.vBool (decide (n = k))) := by
  cases vx with
  | vBigint n => exact ⟨n, fun _ => rfl⟩
  | vBytes bs => exact ⟨RunarVerification.Stack.decodeMinimalLE bs, fun _ => rfl⟩
  | vBool _ | vOpaque _ | vThis => simp [evalBinOp] at hOk

private theorem evalSExpr_andVarChain (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (s : SASTState) :
    ∀ (ns : List String) (bs : List Bool) (hLen : ns.length = bs.length),
      (∀ i (h : i < ns.length), s.lookupLocal (ns[i]'h) = some (.vBool (bs[i]'(by omega)))) →
      evalSExpr props uc cp methods s (andVarChain ns) = .ok (.vBool (bs.all id)) := by
  intro ns bs hLen hLk
  cases ns with
  | nil =>
      cases bs with
      | nil => rfl
      | cons _ _ => simp at hLen
  | cons n0 rest =>
      cases bs with
      | nil => simp at hLen
      | cons b0 brest =>
          have h0 : s.lookupLocal n0 = some (.vBool b0) := hLk 0 (by simp)
          cases rest with
          | nil =>
              cases brest with
              | nil => simp [andVarChain, evalSExpr, h0]
              | cons _ _ => simp at hLen
          | cons n1 rest' =>
              have hFold : ∀ (xs : List String) (ys : List Bool) (accE : SExpr) (accB : Bool)
                  (hL : xs.length = ys.length),
                  evalSExpr props uc cp methods s accE = .ok (.vBool accB) →
                  (∀ i (h : i < xs.length), s.lookupLocal (xs[i]'h) = some (.vBool (ys[i]'(by omega)))) →
                  evalSExpr props uc cp methods s
                    (xs.foldl (fun a r => .binOp "&&" a (.var r) (some "bool")) accE) =
                    .ok (.vBool (ys.foldl (fun a b => a && b) accB)) := by
                intro xs
                induction xs with
                | nil =>
                    intro ys accE accB hL hA _
                    cases ys with
                    | nil => exact hA
                    | cons _ _ => simp at hL
                | cons x xs' ih =>
                    intro ys accE accB hL hA hX
                    cases ys with
                    | nil => simp at hL
                    | cons y ys' =>
                        have hx0 : s.lookupLocal x = some (.vBool y) := hX 0 (by simp)
                        simp only [List.foldl_cons]
                        apply ih ys' (.binOp "&&" accE (.var x) (some "bool")) (accB && y) (by simp at hL; omega)
                        · simp [evalSExpr, hA, hx0, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBinOp]
                        · intro i hi; exact hX (i + 1) (by simp; omega)
              have hRes := hFold (n1 :: rest') brest (.var n0) b0 (by simp only [List.length_cons] at hLen ⊢; omega)
                (by simp [evalSExpr, h0])
                (fun i hi => hLk (i + 1) (by simp only [List.length_cons] at hi ⊢; omega))
              have hAllFold : ∀ (ys : List Bool) (a : Bool),
                  ys.foldl (fun x y => x && y) a = (a && ys.all id) := by
                intro ys; induction ys with
                | nil => intro a; simp
                | cons y ys' ih => intro a; simp [ih, Bool.and_assoc]
              simpa [andVarChain, hAllFold] using hRes

private theorem evalSExpr_orVarChain (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (s : SASTState) :
    ∀ (ns : List String) (bs : List Bool) (hLen : ns.length = bs.length),
      (∀ i (h : i < ns.length), s.lookupLocal (ns[i]'h) = some (.vBool (bs[i]'(by omega)))) →
      evalSExpr props uc cp methods s (orVarChain ns) = .ok (.vBool (bs.any id)) := by
  intro ns bs hLen hLk
  cases ns with
  | nil =>
      cases bs with
      | nil => rfl
      | cons _ _ => simp at hLen
  | cons n0 rest =>
      cases bs with
      | nil => simp at hLen
      | cons b0 brest =>
          have h0 : s.lookupLocal n0 = some (.vBool b0) := hLk 0 (by simp)
          cases rest with
          | nil =>
              cases brest with
              | nil => simp [orVarChain, evalSExpr, h0]
              | cons _ _ => simp at hLen
          | cons n1 rest' =>
              have hFold : ∀ (xs : List String) (ys : List Bool) (accE : SExpr) (accB : Bool)
                  (hL : xs.length = ys.length),
                  evalSExpr props uc cp methods s accE = .ok (.vBool accB) →
                  (∀ i (h : i < xs.length), s.lookupLocal (xs[i]'h) = some (.vBool (ys[i]'(by omega)))) →
                  evalSExpr props uc cp methods s
                    (xs.foldl (fun a r => .binOp "||" a (.var r) (some "bool")) accE) =
                    .ok (.vBool (ys.foldl (fun a b => a || b) accB)) := by
                intro xs
                induction xs with
                | nil =>
                    intro ys accE accB hL hA _
                    cases ys with
                    | nil => exact hA
                    | cons _ _ => simp at hL
                | cons x xs' ih =>
                    intro ys accE accB hL hA hX
                    cases ys with
                    | nil => simp at hL
                    | cons y ys' =>
                        have hx0 : s.lookupLocal x = some (.vBool y) := hX 0 (by simp)
                        simp only [List.foldl_cons]
                        apply ih ys' (.binOp "||" accE (.var x) (some "bool")) (accB || y) (by simp at hL; omega)
                        · simp [evalSExpr, hA, hx0, Bind.bind, Except.bind, Pure.pure, Except.pure, evalBinOp]
                        · intro i hi; exact hX (i + 1) (by simp; omega)
              have hRes := hFold (n1 :: rest') brest (.var n0) b0 (by simp only [List.length_cons] at hLen ⊢; omega)
                (by simp [evalSExpr, h0])
                (fun i hi => hLk (i + 1) (by simp only [List.length_cons] at hi ⊢; omega))
              have hAnyFold : ∀ (ys : List Bool) (a : Bool),
                  ys.foldl (fun x y => x || y) a = (a || ys.any id) := by
                intro ys; induction ys with
                | nil => intro a; simp
                | cons y ys' ih => intro a; simp [ih, Bool.or_assoc]
              simpa [orVarChain, hAnyFold] using hRes

private theorem eval_condDecls_ok (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (x : String) (vx : Value) (nVal : Int)
    (hXNoLu : isLuName x = false)
    (hTotal : ∀ k : Int, evalBinOp "===" vx (.vBigint k) (some "bigint") = .ok (.vBool (decide (nVal = k)))) :
    ∀ (bs : List (Int × String × SExpr)) (baseId off : Nat) (s sOrig : SASTState),
      SASTEqNonLu s sOrig →
      evalSExpr props uc cp methods sOrig (.var x) = .ok vx →
      ∃ s',
        evalSStmts props uc cp methods s
          ((bs.zipIdx off).map (fun ((k, _, _), i) =>
            SStmt.varDecl (luName (baseId + i)) (.binOp "===" (.var x) (.intLit k) (some "bigint")))) = .ok (none, s') ∧
        SASTEqNonLu s' sOrig ∧
        (∀ j, j < baseId + off → s'.lookupLocal (luName j) = s.lookupLocal (luName j)) ∧
        (∀ i (hi : i < bs.length),
          s'.lookupLocal (luName (baseId + off + i)) = some (.vBool (decide (nVal = (bs[i]'hi).1))))
  | [], _, _, s, sOrig, hEq, _ =>
      ⟨s, by simp [evalSStmts], hEq, fun _ _ => rfl, fun _ hi => by cases hi⟩
  | (k, p, e) :: rest, baseId, off, s, sOrig, hEq, hEvX => by
      have hXEq : evalSExpr props uc cp methods s (.var x) = .ok vx := by
        unfold evalSExpr at hEvX ⊢
        have hP : s.lookupParam x = sOrig.lookupParam x := by unfold SASTState.lookupParam; rw [hEq.paramsEq]
        rw [hEq.localsEq x hXNoLu, hP]; exact hEvX
      have hStep : evalSStmt props uc cp methods s
          (.varDecl (luName (baseId + off)) (.binOp "===" (.var x) (.intLit k) (some "bigint"))) =
          .ok (none, s.setLocal (luName (baseId + off)) (.vBool (decide (nVal = k)))) := by
        have hBinE : evalSExpr props uc cp methods s (.binOp "===" (.var x) (.intLit k) (some "bigint")) =
            .ok (.vBool (decide (nVal = k))) := by
          unfold evalSExpr; rw [hXEq]
          simp only [Bind.bind, Except.bind, evalSExpr, hTotal k]
        unfold evalSStmt; rw [hBinE]; rfl
      have hEq1 : SASTEqNonLu (s.setLocal (luName (baseId + off)) (.vBool (decide (nVal = k)))) sOrig :=
        hEq.setLocal_lu _ _ (luName_startsWith _)
      cases rest with
      | nil =>
          refine ⟨_, by simpa [evalSStmts] using hStep, hEq1, ?_, ?_⟩
          · intro j hj; exact lookupLocal_setLocal_ne_lift s _ (luName_ne_of_ne (by omega))
          · intro i hi
            have hi0 : i = 0 := by simp at hi; omega
            subst hi0; simpa using lookupLocal_setLocal_self_lift s (luName (baseId + off)) _
      | cons b1 rest' =>
          obtain ⟨s', hEvRest, hEq', hPres', hSet'⟩ :=
            eval_condDecls_ok props uc cp methods x vx nVal hXNoLu hTotal (b1 :: rest') baseId (off + 1)
              (s.setLocal (luName (baseId + off)) (.vBool (decide (nVal = k)))) sOrig hEq1 hEvX
          refine ⟨s', ?_, hEq', ?_, ?_⟩
          · simp only [List.zipIdx_cons, List.map_cons]
            rw [evalSStmts]; simp only [Bind.bind, Except.bind, hStep]; exact hEvRest
          · intro j hj
            rw [hPres' j (by omega)]
            exact lookupLocal_setLocal_ne_lift s _ (luName_ne_of_ne (by omega))
          · intro i hi
            cases i with
            | zero =>
                have hP := hPres' (baseId + off) (by omega)
                rw [Nat.add_zero, hP, lookupLocal_setLocal_self_lift]; rfl
            | succ i' =>
                have hi' : i' < (b1 :: rest').length := by simp only [List.length_cons] at hi ⊢; omega
                have hS := hSet' i' hi'
                simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using hS

/-- Predicate: `nVal` matches branch `i` and matches no earlier branch `< i`. -/
private def isFirstMatch (nVal : Int) (allBs : List (Int × String × SExpr)) (i : Nat) : Bool :=
  match allBs[i]? with
  | some b =>
      decide (nVal = b.1) && ((allBs.take i).all (fun prev => !decide (nVal = prev.1)))
  | none => false

private theorem eval_buildLiftEffs_ok (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (nVal : Int) (allBs : List (Int × String × SExpr)) :
    ∀ (rest : List (Int × String × SExpr)) (condBase nextId i : Nat)
      (negNames : List String) (s sOrig : SASTState)
      (hiLe : i ≤ allBs.length)
      (hDrop : allBs.drop i = rest)
      (_hBaseLe : condBase + allBs.length ≤ nextId)
      (hNegLen : negNames.length = (if i == 0 then 0 else i - 1)),
      (∀ j (hj : j < negNames.length),
        ∃ id < nextId, negNames[j]'hj = luName id ∧
        s.lookupLocal (negNames[j]'hj) = some (.vBool (!decide (nVal = (allBs[j]'(by
          cases i with
          | zero => simp only [beq_self_eq_true, ↓reduceIte] at hNegLen; omega
          | succ i' =>
              have hNe0 : (i' + 1 == 0) = false := beq_false_of_ne (Nat.succ_ne_zero i')
              rw [hNe0] at hNegLen; simp only [Bool.false_eq_true, ↓reduceIte] at hNegLen; omega)).1)))) →
      (∀ k (hk : k < allBs.length),
        s.lookupLocal (luName (condBase + k)) = some (.vBool (decide (nVal = (allBs[k]'hk).1)))) →
      SASTEqNonLu s sOrig →
      let (effDecls, effNames, finalId) := buildLiftEffs condBase nextId i negNames rest
      ∃ s',
        (effDecls = [] ∧ s' = s ∨ evalSStmts props uc cp methods s effDecls = .ok (none, s')) ∧
        SASTEqNonLu s' sOrig ∧
        (∀ j, j < nextId → s'.lookupLocal (luName j) = s.lookupLocal (luName j)) ∧
        effNames.length = rest.length ∧
        (∀ m (hm : m < effNames.length),
          ∃ id < finalId, effNames[m]'hm = luName id ∧
          s'.lookupLocal (effNames[m]'hm) = some (.vBool (isFirstMatch nVal allBs (i + m)))) := by
  intro rest
  induction rest with
  | nil =>
      intro condBase nextId i negNames s sOrig _ _ _ _ _ _ hEq
      exact ⟨s, Or.inl ⟨rfl, rfl⟩, hEq, fun _ _ => rfl, rfl, fun _ hm => by cases hm⟩
  | cons b0 rest' ih =>
      intro condBase nextId i negNames s sOrig hiLe hDrop hBaseLe hNegLen hNegs hConds hEq
      have hiLt : i < allBs.length := by
        have hL := congrArg List.length hDrop
        simp only [List.length_drop, List.length_cons] at hL; omega
      have hGetI : allBs[i]'hiLt = b0 := by
        have := congrArg (·[0]?) hDrop
        simp [List.getElem?_drop, hiLt] at this
        exact this
      have hDropSucc : allBs.drop (i + 1) = rest' := by
        have h1 : allBs.drop i = (allBs[i]'hiLt) :: allBs.drop (i + 1) := List.drop_eq_getElem_cons hiLt
        rw [hDrop, hGetI] at h1
        exact (List.cons.inj h1).2.symm
      cases i with
      | zero =>
          simp only [buildLiftEffs, beq_self_eq_true, ↓reduceIte]
          have hRec := ih condBase nextId 1 [] s sOrig (by omega) hDropSucc hBaseLe rfl
            (fun _ hj => by cases hj) hConds hEq
          rcases hRec with ⟨s', hEv, hEq', hPres, hLen, hEffs⟩
          refine ⟨s', hEv, hEq', hPres, by simp [hLen], fun m hm => ?_⟩
          cases m with
          | zero =>
              have hAllPos : 0 < allBs.length := hiLt
              have hLe : nextId ≤ (buildLiftEffs condBase nextId 1 [] rest').2.2 := by
                have hAux : ∀ rs cb nid idx ns, nid ≤ (buildLiftEffs cb nid idx ns rs).2.2 := by
                  intro rs; induction rs with
                  | nil => intro _ _ _ _; exact Nat.le_refl _
                  | cons _ rs' ihr =>
                      intro cb nid idx ns; unfold buildLiftEffs
                      split
                      · exact ihr _ _ _ _
                      · exact Nat.le_trans (by omega) (ihr _ _ _ _)
                exact hAux rest' condBase nextId 1 []
              refine ⟨condBase, by change condBase < (buildLiftEffs condBase nextId 1 [] rest').2.2; omega, rfl, ?_⟩
              simp only [List.getElem_cons_zero]
              rw [hPres condBase (by omega)]
              have hC0 := hConds 0 hiLt
              simp only [Nat.add_zero] at hC0 ⊢
              rw [hC0]
              simp [isFirstMatch, hiLt]
          | succ m' =>
              have hm' : m' < (buildLiftEffs condBase nextId 1 [] rest').2.1.length := by
                simp at hm; omega
              simpa [Nat.add_comm, Nat.add_left_comm, Nat.add_assoc] using hEffs m' hm'
      | succ i' =>
          simp only [buildLiftEffs, Nat.succ_ne_zero, beq_iff_eq, ↓reduceIte]
          have hi'Lt : i' < allBs.length := by omega
          have hPrevC : s.lookupLocal (luName (condBase + i')) = some (.vBool (decide (nVal = (allBs[i']'hi'Lt).1))) :=
            hConds i' hi'Lt
          let negVal := !decide (nVal = (allBs[i']'hi'Lt).1)
          let s1 := s.setLocal (luName nextId) (.vBool negVal)
          have hStep1 : evalSStmt props uc cp methods s
              (.varDecl (luName nextId) (.unaryOp "!" (.var (luName (condBase + (i' + 1) - 1))) (some "bool"))) =
              .ok (none, s1) := by
            have hSub : condBase + (i' + 1) - 1 = condBase + i' := by omega
            rw [hSub]
            simp [evalSStmt, evalSExpr, hPrevC, evalUnaryOpStateful, evalUnaryOp, Bind.bind, Except.bind, Pure.pure, Except.pure, s1, negVal]
          have hNegs1Len : (negNames ++ [luName nextId]).length = i' + 1 := by
            simp at hNegLen ⊢; omega
          let negBools := (allBs.take (i' + 1)).map (fun b => !decide (nVal = b.1))
          have hNegBoolsLen : negBools.length = i' + 1 := by simp [negBools]; omega
          have hAndEval : evalSExpr props uc cp methods s1 (andVarChain (negNames ++ [luName nextId])) =
              .ok (.vBool ((allBs.take (i' + 1)).all (fun b => !decide (nVal = b.1)))) := by
            have hEv := evalSExpr_andVarChain props uc cp methods s1 (negNames ++ [luName nextId]) negBools
              (by omega) (fun j hj => by
                by_cases hjLt : j < negNames.length
                · have ⟨id, hIdLt, hEqId, hLkJ⟩ := hNegs j hjLt
                  rw [List.getElem_append_left hjLt]
                  rw [hEqId] at hLkJ ⊢
                  rw [lookupLocal_setLocal_ne_lift s _ (luName_ne_of_ne (by omega)), hLkJ]
                  simp [negBools, List.getElem_take]
                · have hjEq : j = i' := by simp at hNegLen hj; omega
                  have hNegLenEq : negNames.length = i' := by simp at hNegLen; omega
                  rw [List.getElem_append_right (by omega)]
                  simp only [hjEq, hNegLenEq, Nat.sub_self, List.getElem_cons_zero]
                  rw [lookupLocal_setLocal_self_lift]
                  simp [negBools, negVal, List.getElem_take])
            have hAllMap : negBools.all id = (allBs.take (i' + 1)).all (fun b => !decide (nVal = b.1)) := by
              change ((allBs.take (i' + 1)).map (fun b => !decide (nVal = b.1))).all id = _
              induction (allBs.take (i' + 1)) with
              | nil => rfl
              | cons _ _ ihT => simp [ihT]
            simpa [hAllMap] using hEv
          have hCurC : s1.lookupLocal (luName (condBase + (i' + 1))) =
              some (.vBool (decide (nVal = (allBs[i' + 1]'hiLt).1))) := by
            rw [lookupLocal_setLocal_ne_lift s _ (luName_ne_of_ne (by omega))]
            exact hConds (i' + 1) hiLt
          let effVal := ((allBs.take (i' + 1)).all (fun b => !decide (nVal = b.1))) &&
            decide (nVal = (allBs[i' + 1]'hiLt).1)
          let s2 := s1.setLocal (luName (nextId + 1)) (.vBool effVal)
          have hStep2 : evalSStmt props uc cp methods s1
              (.varDecl (luName (nextId + 1))
                (.binOp "&&" (andVarChain (negNames ++ [luName nextId])) (.var (luName (condBase + (i' + 1)))) (some "bool"))) =
              .ok (none, s2) := by
            simp [evalSStmt, evalSExpr, hAndEval, hCurC, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure, s2, effVal]
          have hEq2 : SASTEqNonLu s2 sOrig :=
            (hEq.setLocal_lu _ _ (luName_startsWith _)).setLocal_lu _ _ (luName_startsWith _)
          have hNegs2 : ∀ j (hj : j < (negNames ++ [luName nextId]).length),
              ∃ id < nextId + 2, (negNames ++ [luName nextId])[j]'hj = luName id ∧
              s2.lookupLocal ((negNames ++ [luName nextId])[j]'hj) =
                some (.vBool (!decide (nVal = (allBs[j]'(by omega)).1))) := by
            intro j hj
            by_cases hjLt : j < negNames.length
            · have ⟨id, hIdLt, hEqId, hLkJ⟩ := hNegs j hjLt
              refine ⟨id, by omega, by rw [List.getElem_append_left hjLt]; exact hEqId, ?_⟩
              rw [List.getElem_append_left hjLt, hEqId]
              rw [lookupLocal_setLocal_ne_lift s1 _ (luName_ne_of_ne (by omega)),
                  lookupLocal_setLocal_ne_lift s _ (luName_ne_of_ne (by omega))]
              simpa [hEqId] using hLkJ
            · have hjEq : j = i' := by simp at hNegLen hj; omega
              have hNegLenEq : negNames.length = i' := by simp at hNegLen; omega
              refine ⟨nextId, by omega, by rw [List.getElem_append_right (by omega)]; simp [hjEq, hNegLenEq], ?_⟩
              rw [List.getElem_append_right (by omega)]
              simp only [hjEq, hNegLenEq, Nat.sub_self, List.getElem_cons_zero]
              rw [lookupLocal_setLocal_ne_lift s1 _ (luName_ne_of_ne (by omega)),
                  lookupLocal_setLocal_self_lift]
          have hConds2 : ∀ k (hk : k < allBs.length),
              s2.lookupLocal (luName (condBase + k)) = some (.vBool (decide (nVal = (allBs[k]'hk).1))) := by
            intro k hk
            rw [lookupLocal_setLocal_ne_lift s1 _ (luName_ne_of_ne (by omega)),
                lookupLocal_setLocal_ne_lift s _ (luName_ne_of_ne (by omega))]
            exact hConds k hk
          have hRec := ih condBase (nextId + 2) (i' + 2) (negNames ++ [luName nextId]) s2 sOrig
            (by omega) hDropSucc (by omega) (by simp [hNegs1Len]) hNegs2 hConds2 hEq2
          rcases hRec with ⟨s', hEvRec, hEq', hPres', hLen', hEffs'⟩
          have hEvFull : evalSStmts props uc cp methods s
              (SStmt.varDecl (luName nextId) (.unaryOp "!" (.var (luName (condBase + (i' + 1) - 1))) (some "bool")) ::
               SStmt.varDecl (luName (nextId + 1)) (.binOp "&&" (andVarChain (negNames ++ [luName nextId])) (.var (luName (condBase + (i' + 1)))) (some "bool")) ::
               (buildLiftEffs condBase (nextId + 2) (i' + 2) (negNames ++ [luName nextId]) rest').1) =
              .ok (none, s') := by
            rcases hEvRec with ⟨hNil, rfl⟩ | hNonNil
            · rw [hNil]
              simp only [evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
            · cases hL : (buildLiftEffs condBase (nextId + 2) (i' + 2) (negNames ++ [luName nextId]) rest').1 with
              | nil =>
                  rw [hL] at hNonNil; simp [evalSStmts] at hNonNil; subst hNonNil
                  simp only [evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
              | cons d0 ds =>
                  rw [hL] at hNonNil
                  simp only [evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
                  exact hNonNil
          refine ⟨s', Or.inr hEvFull, hEq', ?_, by simp [hLen'], ?_⟩
          · intro j hj
            rw [hPres' j (by omega),
                lookupLocal_setLocal_ne_lift s1 _ (luName_ne_of_ne (by omega)),
                lookupLocal_setLocal_ne_lift s _ (luName_ne_of_ne (by omega))]
          · intro m hm
            cases m with
            | zero =>
                have hLe : nextId + 2 ≤ (buildLiftEffs condBase (nextId + 2) (i' + 2) (negNames ++ [luName nextId]) rest').2.2 := by
                  have hAux : ∀ rs cb nid idx ns, nid ≤ (buildLiftEffs cb nid idx ns rs).2.2 := by
                    intro rs; induction rs with
                    | nil => intro _ _ _ _; exact Nat.le_refl _
                    | cons _ rs' ihr =>
                        intro cb nid idx ns; unfold buildLiftEffs
                        split
                        · exact ihr _ _ _ _
                        · exact Nat.le_trans (by omega) (ihr _ _ _ _)
                  exact hAux rest' condBase (nextId + 2) (i' + 2) (negNames ++ [luName nextId])
                refine ⟨nextId + 1, by change nextId + 1 < (buildLiftEffs condBase (nextId + 2) (i' + 2) (negNames ++ [luName nextId]) rest').2.2; omega, rfl, ?_⟩
                simp only [List.getElem_cons_zero]
                rw [hPres' (nextId + 1) (by omega), lookupLocal_setLocal_self_lift]
                simp only [Nat.add_zero, isFirstMatch, List.getElem?_eq_getElem hiLt, effVal, Bool.and_comm]
            | succ m' =>
                have hm' : m' < (buildLiftEffs condBase (nextId + 2) (i' + 2) (negNames ++ [luName nextId]) rest').2.1.length := by
                  simp at hm; omega
                simpa [Nat.add_comm, Nat.add_left_comm, Nat.add_assoc] using hEffs' m' hm'

private theorem evalSStmts_append_nonempty (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (s : SASTState) (xs ys : List SStmt) (hNe : ys ≠ []) :
    evalSStmts props uc cp methods s (xs ++ ys) =
      (do let (_, s1) ← evalSStmts props uc cp methods s xs
          evalSStmts props uc cp methods s1 ys) := by
  induction xs generalizing s with
  | nil => simp [evalSStmts, Bind.bind, Except.bind]
  | cons a as ih =>
      cases as with
      | nil =>
          cases ys with
          | nil => exact absurd rfl hNe
          | cons y ys' => simp [evalSStmts, Bind.bind, Except.bind]
      | cons a2 as' =>
          simp only [List.cons_append]
          rw [evalSStmts, evalSStmts]
          simp only [Bind.bind, Except.bind]
          cases evalSStmt props uc cp methods s a with
          | error e => rfl
          | ok p => exact ih p.2

private theorem eval_liftUpdates_noMatch (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) :
    ∀ (pairs : List ((Int × String × SExpr) × String)) (afterEffId off : Nat) (s sTarget : SASTState),
      SASTEqNonLu s sTarget →
      (∀ pe ∈ pairs, (sTarget.lookupProp pe.1.2.1).isSome = true ∧
        ∃ id < afterEffId + off, pe.2 = luName id ∧ s.lookupLocal pe.2 = some (.vBool false)) →
      ∃ s',
        evalSStmts props uc cp methods s
          ((pairs.zipIdx off).flatMap (fun (((_, p, e), effNm), i) =>
            let oldNm := luName (afterEffId + i)
            [ SStmt.varDecl oldNm (.prop p)
            , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ])) = .ok (none, s') ∧
        SASTEqNonLu s' sTarget
  | [], _, _, s, _, hEq, _ => ⟨s, by simp [evalSStmts], hEq⟩
  | ((k, p, e), effNm) :: rest, afterEffId, off, s, sTarget, hEq, hPairs => by
      have ⟨hBoundP, id, hIdLt, hEffId, hEffF⟩ := hPairs ((k, p, e), effNm) (.head _)
      dsimp only at hBoundP hEffId hEffF
      obtain ⟨vOld, hOldT⟩ := Option.isSome_iff_exists.mp hBoundP
      have hOldS : s.lookupProp p = some vOld := (hEq.propsEq p).trans hOldT
      let oldNm := luName (afterEffId + off)
      let s1 := s.setLocal oldNm vOld
      have hStep1 : evalSStmt props uc cp methods s (.varDecl (luName (afterEffId + off)) (.prop p)) = .ok (none, s1) := by
        simp [evalSStmt, evalSExpr, hOldS, Bind.bind, Except.bind, s1, oldNm]
      have hEffF1 : s1.lookupLocal effNm = some (.vBool false) := by
        rw [hEffId, lookupLocal_setLocal_ne_lift s vOld (luName_ne_of_ne (by omega))]
        simpa [hEffId] using hEffF
      let s2 := s1.setProp p vOld
      have hStep2 : evalSStmt props uc cp methods s1
          (.updateProp p (.ternary (.var effNm) e (.var (luName (afterEffId + off))))) = .ok (none, s2) := by
        simp [evalSStmt, evalSExpr, hEffF1, lookupLocal_setLocal_self_lift, Bind.bind, Except.bind, s2, s1, oldNm]
      have hEq1 : SASTEqNonLu s1 sTarget := hEq.setLocal_lu _ _ (luName_startsWith _)
      have hEq2 : SASTEqNonLu s2 sTarget := hEq1.setProp_same p vOld hOldS
      cases rest with
      | nil =>
          refine ⟨s2, ?_, hEq2⟩
          simp only [List.zipIdx_cons, List.zipIdx_nil, List.flatMap_cons, List.flatMap_nil, List.append_nil,
            evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
      | cons pe1 rest' =>
          have hPairsRest : ∀ pe ∈ pe1 :: rest',
              (sTarget.lookupProp pe.1.2.1).isSome = true ∧
              ∃ id' < afterEffId + (off + 1), pe.2 = luName id' ∧ s2.lookupLocal pe.2 = some (.vBool false) := by
            intro pe hpe
            have ⟨hBP, id', hIdLt', hEId', hEF'⟩ := hPairs pe (.tail _ hpe)
            refine ⟨hBP, id', by omega, hEId', ?_⟩
            change s1.lookupLocal pe.2 = some (.vBool false)
            rw [hEId', lookupLocal_setLocal_ne_lift s vOld (luName_ne_of_ne (by omega))]
            simpa [hEId'] using hEF'
          obtain ⟨s', hEvR, hEq'⟩ :=
            eval_liftUpdates_noMatch props uc cp methods (pe1 :: rest') afterEffId (off + 1) s2 sTarget hEq2 hPairsRest
          have hTailNe : (((pe1 :: rest').zipIdx (off + 1)).flatMap (fun (((_, p, e), effNm), i) =>
              let oldNm := luName (afterEffId + i)
              [ SStmt.varDecl oldNm (.prop p)
              , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ])) ≠ [] := by
            simp
          refine ⟨s', ?_, hEq'⟩
          rw [List.zipIdx_cons, List.flatMap_cons]
          rw [evalSStmts_append_nonempty props uc cp methods s _ _ hTailNe]
          simp only [evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
          exact hEvR

private theorem eval_liftUpdates_uniqueMatch (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) {params locals : List String}
    (hPar : ∀ p ∈ params, isLuName p = false)
    (hLoc : ∀ l ∈ locals, isLuName l = false) :
    ∀ (pairs : List ((Int × String × SExpr) × String)) (afterEffId off m : Nat) (hm : m < pairs.length)
      (s sOrig : SASTState),
      SASTEqNonLu s sOrig →
      (∀ pe ∈ pairs, (sOrig.lookupProp pe.1.2.1).isSome = true ∧
        checkSExprWF methods true params locals pe.1.2.2 = true) →
      (∀ j (hj : j < pairs.length),
        ∃ id < afterEffId + off, (pairs[j]'hj).2 = luName id ∧
        s.lookupLocal (pairs[j]'hj).2 = some (.vBool (decide (j = m)))) →
      let (_, pm, em) := (pairs[m]'hm).1
      match evalSExpr props uc cp methods sOrig em with
      | .error err =>
          evalSStmts props uc cp methods s
            ((pairs.zipIdx off).flatMap (fun (((_, p, e), effNm), i) =>
              let oldNm := luName (afterEffId + i)
              [ SStmt.varDecl oldNm (.prop p)
              , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ])) = .error err
      | .ok vm =>
          ∃ s',
            evalSStmts props uc cp methods s
              ((pairs.zipIdx off).flatMap (fun (((_, p, e), effNm), i) =>
                let oldNm := luName (afterEffId + i)
                [ SStmt.varDecl oldNm (.prop p)
                , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ])) = .ok (none, s') ∧
            SASTEqNonLu s' (sOrig.setProp pm vm)
  | [], _, _, _, hm, _, _, _, _, _ => by cases hm
  | ((k, p, e), effNm) :: rest, afterEffId, off, m, hm, s, sOrig, hEq, hPairs, hEffs => by
      have ⟨hBoundP, hWFe⟩ := hPairs ((k, p, e), effNm) (.head _)
      obtain ⟨vOld, hOldO⟩ := Option.isSome_iff_exists.mp hBoundP
      have hOldS : s.lookupProp p = some vOld := (hEq.propsEq p).trans hOldO
      let oldNm := luName (afterEffId + off)
      let s1 := s.setLocal oldNm vOld
      have hStep1 : evalSStmt props uc cp methods s (.varDecl (luName (afterEffId + off)) (.prop p)) = .ok (none, s1) := by
        simp [evalSStmt, evalSExpr, hOldS, Bind.bind, Except.bind, s1, oldNm]
      have hEq1 : SASTEqNonLu s1 sOrig := hEq.setLocal_lu _ _ (luName_startsWith _)
      have ⟨id0, hId0Lt, hEff0Id, hEff0Lk⟩ := hEffs 0 (by simp)
      dsimp only [List.getElem_cons_zero] at hEff0Id hEff0Lk
      have hEff0Lk1 : s1.lookupLocal effNm = some (.vBool (decide (0 = m))) := by
        rw [hEff0Id, lookupLocal_setLocal_ne_lift s vOld (luName_ne_of_ne (by omega))]
        simpa [hEff0Id] using hEff0Lk
      cases m with
      | zero =>
          simp only [List.getElem_cons_zero]
          have hEvE : evalSExpr props uc cp methods s1 e = evalSExpr props uc cp methods sOrig e :=
            evalSExpr_congr_nonLu props uc cp methods hPar hLoc hEq1 e hWFe
          cases hEvO : evalSExpr props uc cp methods sOrig e with
          | error err =>
              have hStep2 : evalSStmt props uc cp methods s1
                  (.updateProp p (.ternary (.var effNm) e (.var (luName (afterEffId + off))))) = .error err := by
                simp [evalSStmt, evalSExpr, hEff0Lk1, hEvE, hEvO, Bind.bind, Except.bind]
              cases rest with
              | nil =>
                  simp only [List.zipIdx_cons, List.zipIdx_nil, List.flatMap_cons, List.flatMap_nil, List.append_nil,
                    evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
              | cons pe1 rest' =>
                  have hTailNe : (((pe1 :: rest').zipIdx (off + 1)).flatMap (fun (((_, p, e), effNm), i) =>
                      let oldNm := luName (afterEffId + i)
                      [ SStmt.varDecl oldNm (.prop p)
                      , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ])) ≠ [] := by
                    simp
                  rw [List.zipIdx_cons, List.flatMap_cons]
                  rw [evalSStmts_append_nonempty props uc cp methods s _ _ hTailNe]
                  simp only [evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
          | ok vm =>
              let s2 := s1.setProp p vm
              have hStep2 : evalSStmt props uc cp methods s1
                  (.updateProp p (.ternary (.var effNm) e (.var (luName (afterEffId + off))))) = .ok (none, s2) := by
                simp [evalSStmt, evalSExpr, hEff0Lk1, hEvE, hEvO, Bind.bind, Except.bind, s2]
              have hEq2 : SASTEqNonLu s2 (sOrig.setProp p vm) := hEq1.setProp p vm
              cases rest with
              | nil =>
                  refine ⟨s2, ?_, hEq2⟩
                  simp only [List.zipIdx_cons, List.zipIdx_nil, List.flatMap_cons, List.flatMap_nil, List.append_nil,
                    evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
              | cons pe1 rest' =>
                  have hRestNoMatch : ∀ pe ∈ pe1 :: rest',
                      ((sOrig.setProp p vm).lookupProp pe.1.2.1).isSome = true ∧
                      ∃ id' < afterEffId + (off + 1), pe.2 = luName id' ∧ s2.lookupLocal pe.2 = some (.vBool false) := by
                    intro pe hpe
                    obtain ⟨idx, hIdxLt, hIdxEq⟩ := List.getElem_of_mem hpe
                    have hBP := (hPairs pe (.tail _ hpe)).1
                    have hBP' : ((sOrig.setProp p vm).lookupProp pe.1.2.1).isSome = true := by
                      by_cases hE : p = pe.1.2.1
                      · subst hE; simp [lookupProp_setProp_self_sast]
                      · rw [lookupProp_setProp_ne_sast _ _ hE]; exact hBP
                    have ⟨id', hIdLt', hEId', hELk'⟩ := hEffs (idx + 1) (by simp only [List.length_cons] at hIdxLt ⊢; omega)
                    dsimp only [List.getElem_cons_succ] at hEId' hELk'
                    refine ⟨hBP', id', by omega, ?_, ?_⟩
                    · rw [← hIdxEq]; exact hEId'
                    · change s1.lookupLocal pe.2 = some (.vBool false)
                      rw [← hIdxEq, hEId', lookupLocal_setLocal_ne_lift s vOld (luName_ne_of_ne (by omega))]
                      rw [← hEId']; simpa using hELk'
                  obtain ⟨s', hEvR, hEq'⟩ :=
                    eval_liftUpdates_noMatch props uc cp methods (pe1 :: rest') afterEffId (off + 1) s2 (sOrig.setProp p vm)
                      hEq2 hRestNoMatch
                  have hTailNe : (((pe1 :: rest').zipIdx (off + 1)).flatMap (fun (((_, p, e), effNm), i) =>
                      let oldNm := luName (afterEffId + i)
                      [ SStmt.varDecl oldNm (.prop p)
                      , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ])) ≠ [] := by
                    simp
                  refine ⟨s', ?_, hEq'⟩
                  rw [List.zipIdx_cons, List.flatMap_cons]
                  rw [evalSStmts_append_nonempty props uc cp methods s _ _ hTailNe]
                  simp only [evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
                  exact hEvR
      | succ m' =>
          have hm' : m' < rest.length := by simp at hm; omega
          cases rest with
          | nil => cases hm'
          | cons pe1 rest' =>
              simp only [List.getElem_cons_succ]
              let s2 := s1.setProp p vOld
              have hStep2 : evalSStmt props uc cp methods s1
                  (.updateProp p (.ternary (.var effNm) e (.var (luName (afterEffId + off))))) = .ok (none, s2) := by
                simp [evalSStmt, evalSExpr, hEff0Lk1, lookupLocal_setLocal_self_lift, Bind.bind, Except.bind, s2, s1, oldNm]
              have hEq2 : SASTEqNonLu s2 sOrig := hEq1.setProp_same p vOld hOldS
              have hEffs' : ∀ j (hj : j < (pe1 :: rest').length),
                  ∃ id' < afterEffId + (off + 1), ((pe1 :: rest')[j]'hj).2 = luName id' ∧
                  s2.lookupLocal ((pe1 :: rest')[j]'hj).2 = some (.vBool (decide (j = m'))) := by
                intro j hj
                have ⟨id', hIdLt', hEId', hELk'⟩ := hEffs (j + 1) (by simp only [List.length_cons] at hj ⊢; omega)
                dsimp only [List.getElem_cons_succ] at hEId' hELk'
                refine ⟨id', by omega, hEId', ?_⟩
                change s1.lookupLocal ((pe1 :: rest')[j]'hj).2 = _
                rw [hEId', lookupLocal_setLocal_ne_lift s vOld (luName_ne_of_ne (by omega))]
                have hDec : decide (j + 1 = m' + 1) = decide (j = m') := by simp
                rw [← hDec, ← hEId']; exact hELk'
              have hRec := eval_liftUpdates_uniqueMatch props uc cp methods hPar hLoc
                (pe1 :: rest') afterEffId (off + 1) m' hm' s2 sOrig hEq2
                (fun pe hpe => hPairs pe (.tail _ hpe)) hEffs'
              have hTailNe : (((pe1 :: rest').zipIdx (off + 1)).flatMap (fun (((_, p, e), effNm), i) =>
                  let oldNm := luName (afterEffId + i)
                  [ SStmt.varDecl oldNm (.prop p)
                  , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ])) ≠ [] := by
                simp
              rw [List.zipIdx_cons, List.flatMap_cons]
              rw [evalSStmts_append_nonempty props uc cp methods s _ _ hTailNe]
              simp only [evalSStmts, Bind.bind, Except.bind, hStep1, hStep2]
              exact hRec

private theorem findFirstMatch_spec (nVal : Int) :
    ∀ (bs : List (Int × String × SExpr)),
      ((bs.map (fun b => decide (nVal = b.1))).any id = false ∧
        ∀ i (hi : i < bs.length), decide (nVal = (bs[i]'hi).1) = false) ∨
      (∃ (m : Nat) (_hm : m < bs.length),
        (bs.map (fun b => decide (nVal = b.1))).any id = true ∧
        ∀ j (_hj : j < bs.length), isFirstMatch nVal bs j = decide (j = m))
  | [] => Or.inl ⟨rfl, fun _ hi => by cases hi⟩
  | (k, p, e) :: rest => by
      by_cases hEq : nVal = k
      · refine Or.inr ⟨0, by simp, by simp [hEq], fun j hj => ?_⟩
        cases j with
        | zero => simp [isFirstMatch, hEq]
        | succ j' => simp [isFirstMatch, List.getElem?_eq_getElem hj, hEq]
      · rcases findFirstMatch_spec nVal rest with ⟨hAnyF, hAllF⟩ | ⟨m, hm, hAnyT, hFirst⟩
        · refine Or.inl ⟨by simp [hEq, hAnyF], fun i hi => ?_⟩
          cases i with
          | zero => simp [hEq]
          | succ i' => exact hAllF i' (by simp at hi; omega)
        · refine Or.inr ⟨m + 1, by simp; omega, by simp [hEq, hAnyT], fun j hj => ?_⟩
          cases j with
          | zero => simp [isFirstMatch, hEq]
          | succ j' =>
              have hj' : j' < rest.length := by simp at hj; omega
              have hF := hFirst j' hj'
              simp only [isFirstMatch, List.getElem?_eq_getElem hj, List.getElem?_eq_getElem hj',
                List.getElem_cons_succ, List.take_succ_cons, List.all_cons,
                decide_eq_false hEq, Bool.not_false, Bool.true_and] at hF ⊢
              rw [hF]; simp

private theorem eval_peelUpdateChain_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List SMethodAST) (propNames : List String) (x : String) (vx : Value) (nVal : Int)
    (s : SASTState)
    (hEvX : evalSExpr props uc cp methods s (.var x) = .ok vx)
    (hTotal : ∀ k : Int, evalBinOp "===" vx (.vBigint k) (some "bigint") = .ok (.vBool (decide (nVal = k)))) :
    ∀ (els : List SStmt) (bs : List (Int × String × SExpr)),
      peelUpdateChain propNames x els = some bs →
      match (bs.map (fun b => decide (nVal = b.1))).any id with
      | false => evalSStmts props uc cp methods s els = .error .assertFailed
      | true =>
          ∀ m (hm : m < bs.length),
            (∀ j (_hj : j < bs.length), isFirstMatch nVal bs j = decide (j = m)) →
            match evalSExpr props uc cp methods s (bs[m]'hm).2.2 with
            | .error err => evalSStmts props uc cp methods s els = .error err
            | .ok vm => evalSStmts props uc cp methods s els = .ok (none, s.setProp (bs[m]'hm).2.1 vm) := by
  intro els
  refine Nat.strongRecOn (motive := fun n => ∀ (els : List SStmt), sizeOf els = n →
      ∀ (bs : List (Int × String × SExpr)),
      peelUpdateChain propNames x els = some bs →
      match (bs.map (fun b => decide (nVal = b.1))).any id with
      | false => evalSStmts props uc cp methods s els = .error .assertFailed
      | true =>
          ∀ m (hm : m < bs.length),
            (∀ j (_hj : j < bs.length), isFirstMatch nVal bs j = decide (j = m)) →
            match evalSExpr props uc cp methods s (bs[m]'hm).2.2 with
            | .error err => evalSStmts props uc cp methods s els = .error err
            | .ok vm => evalSStmts props uc cp methods s els = .ok (none, s.setProp (bs[m]'hm).2.1 vm))
    (sizeOf els) ?_ els rfl
  intro n ih els hSz bs hPeel
  cases els with
  | nil => simp [peelUpdateChain] at hPeel
  | cons st rest =>
      cases rest with
      | cons _ _ => simp [peelUpdateChain] at hPeel
      | nil =>
          cases st with
          | assert c =>
              cases c with
              | boolLit b =>
                  cases b with
                  | true => simp [peelUpdateChain] at hPeel
                  | false =>
                      simp [peelUpdateChain] at hPeel; subst hPeel
                      simp [evalSStmts, evalSStmt, evalSExpr, Bind.bind, Except.bind]
              | _ => simp [peelUpdateChain] at hPeel
          | ifStmt cond thn els' =>
              cases thn with
              | nil => simp [peelUpdateChain] at hPeel
              | cons u tRest =>
                  cases tRest with
                  | cons _ _ => simp [peelUpdateChain] at hPeel
                  | nil =>
                      cases u with
                      | updateProp p e =>
                          unfold peelUpdateChain at hPeel
                          cases hM : matchVarIntEq? cond with
                          | none => rw [hM] at hPeel; cases hPeel
                          | some xk =>
                              rcases xk with ⟨x', k⟩
                              rw [hM] at hPeel; dsimp only at hPeel
                              split at hPeel
                              · rename_i hCond
                                simp only [Bool.and_eq_true, beq_iff_eq] at hCond
                                cases hRec : peelUpdateChain propNames x els' with
                                | none => rw [hRec] at hPeel; cases hPeel
                                | some restBs =>
                                    rw [hRec] at hPeel; dsimp only at hPeel
                                    injection hPeel with hBsEq
                                    subst hBsEq
                                    have hEvCond : evalSExpr props uc cp methods s cond = .ok (.vBool (decide (nVal = k))) := by
                                      cases cond with
                                      | binOp op l r rt =>
                                          cases l with
                                          | var xv =>
                                              cases r with
                                              | intLit kv =>
                                                  unfold matchVarIntEq? at hM; dsimp only at hM
                                                  split at hM
                                                  · rename_i hOpRt
                                                    injection hM with hM'; cases hM'
                                                    simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne] at hOpRt
                                                    rcases hOpRt with ⟨rfl, hRt⟩
                                                    rw [hCond.1.1]
                                                    unfold evalSExpr; rw [hEvX]
                                                    simp only [Bind.bind, Except.bind, evalSExpr]
                                                    rw [evalBinOp_eq_bigint_cases vx k rt hRt, hTotal k]
                                                  · cases hM
                                              | _ => simp [matchVarIntEq?] at hM
                                          | _ => simp [matchVarIntEq?] at hM
                                      | _ => simp [matchVarIntEq?] at hM
                                    by_cases hK : nVal = k
                                    · simp only [List.map_cons, hK, decide_true, List.any_cons]
                                      intro m hm hFirst
                                      have hM0 : m = 0 := by
                                        have h0 := hFirst 0 (by simp)
                                        simp [isFirstMatch] at h0; omega
                                      subst hM0
                                      simp only [List.getElem_cons_zero]
                                      have hRestScope : ∀ v, (s.setProp p v).restoreScope s = s.setProp p v := by
                                        intro v; cases s with | mk ps prs ls os =>
                                        simp [SASTState.setProp, SASTState.restoreScope, SASTState.lookupLocal]
                                        exact fun a b h => ⟨b, h⟩
                                      cases hEvE : evalSExpr props uc cp methods s e with
                                      | error err =>
                                          simp [evalSStmts, evalSStmt, hEvCond, hK, hEvE, Bind.bind, Except.bind]
                                      | ok vm =>
                                          simp [evalSStmts, evalSStmt, hEvCond, hK, hEvE, Bind.bind, Except.bind, hRestScope vm]
                                    · have hIH := ih (sizeOf els') (by subst hSz; simp; omega) els' rfl restBs hRec
                                      cases hAny : (restBs.map (fun b => decide (nVal = b.1))).any id with
                                      | false =>
                                          rw [hAny] at hIH
                                          simp only [List.map_cons, hK, decide_false,
                                            List.any_cons, hAny]
                                          simp [evalSStmts, evalSStmt, hEvCond, hK, hIH, Bind.bind, Except.bind]
                                      | true =>
                                          rw [hAny] at hIH
                                          simp only [List.map_cons, hK, decide_false,
                                            List.any_cons, hAny]
                                          intro m hm hFirst
                                          cases m with
                                          | zero =>
                                              have h0 := hFirst 0 (by simp)
                                              simp [isFirstMatch, hK] at h0
                                          | succ m' =>
                                              have hm' : m' < restBs.length := by simp at hm; omega
                                              have hFirst' : ∀ j (hj : j < restBs.length), isFirstMatch nVal restBs j = decide (j = m') := by
                                                intro j hj
                                                have hF := hFirst (j + 1) (by simp; omega)
                                                simp only [isFirstMatch, List.getElem?_eq_getElem (show j + 1 < ((k, p, e) :: restBs).length by simp; omega),
                                                  List.getElem?_eq_getElem hj, List.getElem_cons_succ, List.take_succ_cons,
                                                  List.all_cons, hK, decide_false, Bool.not_false, Bool.true_and] at hF ⊢
                                                rw [hF]; simp
                                              have hR := hIH m' hm' hFirst'
                                              simp only [List.getElem_cons_succ]
                                              have hRestScope : ∀ p' v', (s.setProp p' v').restoreScope s = s.setProp p' v' := by
                                                intro p' v'; cases s with | mk ps prs ls os =>
                                                simp [SASTState.setProp, SASTState.restoreScope, SASTState.lookupLocal]
                                                exact fun a b h => ⟨b, h⟩
                                              cases hEvE : evalSExpr props uc cp methods s (restBs[m']'hm').2.2 with
                                              | error err =>
                                                  rw [hEvE] at hR
                                                  simp [evalSStmts, evalSStmt, hEvCond, hK, hR, Bind.bind, Except.bind]
                                              | ok vm =>
                                                  rw [hEvE] at hR
                                                  simp [evalSStmts, evalSStmt, hEvCond, hK, hR, Bind.bind, Except.bind, hRestScope]
                              · cases hPeel
                      | _ => simp [peelUpdateChain] at hPeel
          | _ => simp [peelUpdateChain] at hPeel

/-- Helper for **Headline Lemma 2** parameterized over `written` (`F-0169`). -/
theorem evalSStmts_liftUpdateChainsWithWritten_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    (params : List String)
    (hNoLuPar : ∀ p ∈ params, isLuName p = false) :
    ∀ (ss : List SStmt) (written : List String) (nextId : Nat) (locals : List String) (sLifted sOrig : SASTState),
      SASTEqNonLu sLifted sOrig →
      (∀ p ∈ props, (sOrig.lookupProp p.name).isSome = true) →
      (∀ l ∈ locals, isLuName l = false) →
      noLuPrefixSStmts ss = true →
      checkSStmtsWF (props.map (·.name)) methods false true params locals ss = true →
      match evalSStmts props uc cp methods sOrig ss with
      | .error err =>
          evalSStmts props uc cp methods sLifted (liftUpdateChainsWithWritten (props.map (·.name)) written nextId ss) = .error err
      | .ok (_, sOrig') =>
          ∃ v' sLifted',
            evalSStmts props uc cp methods sLifted (liftUpdateChainsWithWritten (props.map (·.name)) written nextId ss) = .ok (v', sLifted') ∧
            SASTEqNonLu sLifted' sOrig'
  | [], _, _, _, sLifted, sOrig, hEq, _, _, _, _ => by
      rw [evalSStmts]
      exact ⟨none, sLifted, by rw [liftUpdateChainsWithWritten, evalSStmts], hEq⟩
  | st :: rest, written, nextId, locals, sLifted, sOrig, hEq, hPropsB, hNoLuLoc, hNoLu, hWF => by
      simp only [liftUpdateChainsWithWritten]
      cases hSafe : extractSafeUpdateChain (props.map (·.name)) written st with
      | some xb =>
          have hExt := extractSafeUpdateChain_implies_extract hSafe
          rcases xb with ⟨x, branches⟩
          have hStIf : ∃ c p0 e0 els0, st = .ifStmt c [.updateProp p0 e0] els0 := by
            cases st with
            | ifStmt c thn els0 =>
                cases thn with
                | cons u tr =>
                    cases tr with
                    | nil =>
                        cases u with
                        | updateProp p0 e0 => exact ⟨c, p0, e0, els0, rfl⟩
                        | _ => simp [extractUpdateChain] at hExt
                    | cons _ _ => simp [extractUpdateChain] at hExt
                | nil => simp [extractUpdateChain] at hExt
            | _ => simp [extractUpdateChain] at hExt
          rcases hStIf with ⟨c, p0, e0, els0, rfl⟩
          rw [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
          rw [checkSStmtsWF, Bool.and_eq_true] at hWF
          have hStWF : checkSStmtsWF (props.map (·.name)) methods false true params locals [.ifStmt c [.updateProp p0 e0] els0] = true := by
            rw [checkSStmtsWF, Bool.and_eq_true]; exact ⟨hWF.1, by simp [checkSStmtsWF]⟩
          have ⟨_, hXIn, hLen2, _, hBrWF⟩ := extractUpdateChain_spec hExt hStWF
          have hXNoLu : isLuName x = false := by
            rcases hXIn with hL | hP
            · exact hNoLuLoc x (List.contains_iff_mem.mp hL)
            · exact hNoLuPar x (List.contains_iff_mem.mp hP)
          -- Extract `k0`, `restBs`, `peelUpdateChain`, and `cond` matching `(x, k0)`
          have hExtractParts : ∃ k0 restBs rt0,
              c = .binOp "===" (.var x) (.intLit k0) rt0 ∧
              rt0 ≠ some "bytes" ∧
              branches = (k0, p0, e0) :: restBs ∧
              peelUpdateChain (props.map (·.name)) x els0 = some restBs := by
            unfold extractUpdateChain at hExt; dsimp only at hExt
            cases hM : matchVarIntEq? c with
            | none => rw [hM] at hExt; cases hExt
            | some xk =>
                rcases xk with ⟨xv, kv⟩
                rw [hM] at hExt; dsimp only at hExt
                split at hExt
                · cases hP : peelUpdateChain (props.map (·.name)) xv els0 with
                  | none => rw [hP] at hExt; cases hExt
                  | some rbs =>
                      rw [hP] at hExt; dsimp only at hExt
                      split at hExt
                      · injection hExt with hPair; cases hPair
                        cases c with
                        | binOp op l r rt0 =>
                            cases l with
                            | var xv' =>
                                cases r with
                                | intLit kv' =>
                                    unfold matchVarIntEq? at hM; dsimp only at hM
                                    split at hM
                                    · rename_i hOpRt
                                      injection hM with hM'; cases hM'
                                      simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne] at hOpRt
                                      exact ⟨kv, rbs, rt0, by rw [hOpRt.1], hOpRt.2, rfl, hP⟩
                                    · cases hM
                                | _ => simp [matchVarIntEq?] at hM
                            | _ => simp [matchVarIntEq?] at hM
                        | _ => simp [matchVarIntEq?] at hM
                      · cases hExt
                · cases hExt
          rcases hExtractParts with ⟨k0, restBs, rt0, rfl, hRt0, hBrEq, hPeel⟩
          -- Prove single-statement equivalence of `liftUpdateChainToSStmts nextId x branches` vs `[.ifStmt ...]`
          have hLiftOne :
              match evalSStmt props uc cp methods sOrig (.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0) with
              | .error err =>
                  evalSStmts props uc cp methods sLifted (liftUpdateChainToSStmts nextId x branches).1 = .error err
              | .ok (_, sOrig1) =>
                  ∃ sLifted1,
                    evalSStmts props uc cp methods sLifted (liftUpdateChainToSStmts nextId x branches).1 = .ok (none, sLifted1) ∧
                    SASTEqNonLu sLifted1 sOrig1 := by
            have hXEq : evalSExpr props uc cp methods sLifted (.var x) = evalSExpr props uc cp methods sOrig (.var x) := by
              unfold evalSExpr
              have hP : sLifted.lookupParam x = sOrig.lookupParam x := by unfold SASTState.lookupParam; rw [hEq.paramsEq]
              rw [hEq.localsEq x hXNoLu, hP]
            cases hEvX : evalSExpr props uc cp methods sOrig (.var x) with
            | error err =>
                have hCond0Err : evalSStmt props uc cp methods sLifted
                    (.varDecl (luName nextId) (.binOp "===" (.var x) (.intLit k0) (some "bigint"))) = .error err := by
                  unfold evalSStmt evalSExpr; rw [hXEq, hEvX]; rfl
                have hOrigErr : evalSStmt props uc cp methods sOrig
                    (.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0) = .error err := by
                  unfold evalSStmt evalSExpr; rw [hEvX]; rfl
                rw [hOrigErr]
                unfold liftUpdateChainToSStmts
                dsimp only
                rw [hBrEq]; simp only [List.zipIdx_cons, List.map_cons, List.cons_append, Nat.add_zero]
                cases ((restBs.zipIdx 1).map _ ++ (buildLiftEffs nextId (nextId + ((k0, p0, e0) :: restBs).length) 0 [] ((k0, p0, e0) :: restBs)).1 ++ _ ++ _) with
                | nil => rw [evalSStmts]; exact hCond0Err
                | cons _ _ => rw [evalSStmts]; simp only [Bind.bind, Except.bind, hCond0Err]
            | ok vx =>
                cases hBin0 : evalBinOp "===" vx (.vBigint k0) (some "bigint") with
                | error err =>
                    have hCond0Err : evalSStmt props uc cp methods sLifted
                        (.varDecl (luName nextId) (.binOp "===" (.var x) (.intLit k0) (some "bigint"))) = .error err := by
                      unfold evalSStmt evalSExpr; rw [hXEq, hEvX]
                      simp [Bind.bind, Except.bind, evalSExpr, hBin0]
                    have hOrigErr : evalSStmt props uc cp methods sOrig
                        (.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0) = .error err := by
                      unfold evalSStmt evalSExpr; rw [hEvX]
                      simp only [Bind.bind, Except.bind, evalSExpr]
                      rw [evalBinOp_eq_bigint_cases vx k0 rt0 hRt0, hBin0]
                    rw [hOrigErr]
                    unfold liftUpdateChainToSStmts
                    dsimp only
                    rw [hBrEq]; simp only [List.zipIdx_cons, List.map_cons, List.cons_append, Nat.add_zero]
                    cases ((restBs.zipIdx 1).map _ ++ (buildLiftEffs nextId (nextId + ((k0, p0, e0) :: restBs).length) 0 [] ((k0, p0, e0) :: restBs)).1 ++ _ ++ _) with
                    | nil => rw [evalSStmts]; exact hCond0Err
                    | cons _ _ => rw [evalSStmts]; simp only [Bind.bind, Except.bind, hCond0Err]
                | ok v0 =>
                    obtain ⟨nVal, hTotal⟩ := evalBinOp_eq_bigint_total vx k0 v0 hBin0
                    obtain ⟨sC, hEvConds, hEqC, _, hCondLk⟩ :=
                      eval_condDecls_ok props uc cp methods x vx nVal hXNoLu hTotal branches nextId 0 sLifted sOrig hEq hEvX
                    have hEffSpec :=
                      eval_buildLiftEffs_ok props uc cp methods nVal branches branches nextId
                        (nextId + branches.length) 0 [] sC sOrig (Nat.zero_le _) (by simp) (Nat.le_refl _) rfl
                        (fun _ hj => by cases hj) (fun k hk => by simpa using hCondLk k hk) hEqC
                    rcases hEffSpec with ⟨sE, hEvEff, hEqE, hPresE, hEffLen, hEffLk⟩
                    -- Evaluate `condDecls ++ effDecls ++ [guard] ++ updates`
                    let condDecls := (branches.zipIdx).map (fun ((k, _, _), i) =>
                      SStmt.varDecl (luName (nextId + i)) (.binOp "===" (.var x) (.intLit k) (some "bigint")))
                    let effRes := buildLiftEffs nextId (nextId + branches.length) 0 [] branches
                    let guardStmt := SStmt.assert (orVarChain ((List.range branches.length).map (fun i => luName (nextId + i))))
                    let updates := ((branches.zip effRes.2.1).zipIdx).flatMap (fun (((_, p, e), effNm), i) =>
                      let oldNm := luName (effRes.2.2 + i)
                      [ SStmt.varDecl oldNm (.prop p)
                      , SStmt.updateProp p (.ternary (.var effNm) e (.var oldNm)) ])
                    have hUpdNe : updates ≠ [] := by
                      intro hNil
                      have hZipLen : (branches.zip effRes.2.1).length = branches.length := by
                        rw [List.length_zip, hEffLen, Nat.min_self]
                      cases hZ : branches.zip effRes.2.1 with
                      | nil => rw [hZ] at hZipLen; simp at hZipLen; omega
                      | cons _ _ => simp [updates, hZ] at hNil
                    have hEvConds' : evalSStmts props uc cp methods sLifted condDecls = .ok (none, sC) := hEvConds
                    have hEvalPrefix : ∀ (tail : List SStmt), tail ≠ [] →
                        evalSStmts props uc cp methods sLifted (condDecls ++ effRes.1 ++ tail) =
                        evalSStmts props uc cp methods sE tail := by
                      intro tail hTne
                      rw [List.append_assoc, evalSStmts_append_nonempty props uc cp methods sLifted condDecls _ (by simp [hTne])]
                      rw [hEvConds']; dsimp only [Bind.bind, Except.bind]
                      rcases hEvEff with ⟨hENil, rfl⟩ | hEEv
                      · change evalSStmts props uc cp methods sE (effRes.1 ++ tail) = _
                        rw [hENil, List.nil_append]
                      · rw [evalSStmts_append_nonempty props uc cp methods sC effRes.1 tail hTne]
                        rw [hEEv]; rfl
                    have hOrEval : evalSExpr props uc cp methods sE
                        (orVarChain ((List.range branches.length).map (fun i => luName (nextId + i)))) =
                        .ok (.vBool ((branches.map (fun b => decide (nVal = b.1))).any id)) := by
                      exact evalSExpr_orVarChain props uc cp methods sE _ _ (by simp) (fun i hi => by
                        have hi' : i < branches.length := by simpa using hi
                        simp only [List.getElem_map, List.getElem_range]
                        rw [hPresE (nextId + i) (by omega)]
                        simpa using hCondLk i hi')
                    have hPeelFull : peelUpdateChain (props.map (·.name)) x
                        [.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0] =
                        some branches := by
                      have hRtNe : (rt0 != some "bytes") = true := bne_iff_ne.mpr hRt0
                      have hP0In : (props.map (·.name)).contains p0 = true :=
                        List.contains_iff_mem.mpr (hBrWF (k0, p0, e0) (by rw [hBrEq]; exact .head _)).1
                      have hNoMC0 : noMethodCallSExpr e0 = true := by
                        unfold extractUpdateChain at hExt; dsimp only at hExt
                        unfold matchVarIntEq? at hExt; dsimp only at hExt
                        simp only [beq_self_eq_true, hRtNe, Bool.and_true, ↓reduceIte] at hExt
                        split at hExt
                        · rename_i hC; simp only [Bool.and_eq_true] at hC; exact hC.2
                        · cases hExt
                      unfold peelUpdateChain matchVarIntEq?
                      simp only [beq_self_eq_true, hRtNe, Bool.and_true, ↓reduceIte, hP0In, hNoMC0, hPeel, hBrEq]
                    have hOrigEval := eval_peelUpdateChain_eq props uc cp methods (props.map (·.name)) x vx nVal sOrig hEvX hTotal
                      [.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0] branches hPeelFull
                    have hLiftDef : (liftUpdateChainToSStmts nextId x branches).1 =
                        condDecls ++ effRes.1 ++ (guardStmt :: updates) := by
                      unfold liftUpdateChainToSStmts
                      simp only [condDecls, effRes, guardStmt, updates, List.append_assoc, List.cons_append, List.nil_append]
                    rcases findFirstMatch_spec nVal branches with ⟨hAnyF, _⟩ | ⟨m, hm, hAnyT, hFirst⟩
                    · rw [hAnyF] at hOrigEval
                      have hOrigS : evalSStmt props uc cp methods sOrig
                          (.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0) = .error .assertFailed := by
                        simpa [evalSStmts] using hOrigEval
                      rw [hOrigS, hLiftDef, hEvalPrefix (guardStmt :: updates) (List.cons_ne_nil _ _)]
                      change evalSStmts props uc cp methods sE ([guardStmt] ++ updates) = _
                      rw [evalSStmts_append_nonempty props uc cp methods sE [guardStmt] updates hUpdNe]
                      simp [evalSStmts, evalSStmt, guardStmt, hOrEval, hAnyF, Bind.bind, Except.bind]
                    · rw [hAnyT] at hOrigEval
                      have hOrigM := hOrigEval m hm hFirst
                      have hEffLen' : effRes.2.1.length = branches.length := hEffLen
                      have hZipLen : (branches.zip effRes.2.1).length = branches.length := by
                        rw [List.length_zip, hEffLen', Nat.min_self]
                      have hUpdRes := eval_liftUpdates_uniqueMatch props uc cp methods hNoLuPar hNoLuLoc
                        (branches.zip effRes.2.1) effRes.2.2 0 m (by omega) sE sOrig hEqE
                        (fun pe hpe => by
                          have hB := hBrWF pe.1 (List.of_mem_zip hpe).1
                          obtain ⟨pr, hPrMem, hPrEq⟩ := List.mem_map.mp hB.1
                          exact ⟨by rw [← hPrEq]; exact hPropsB pr hPrMem, hB.2.2⟩)
                        (fun j hj => by
                          have hj' : j < effRes.2.1.length := by omega
                          have ⟨id, hIdLt, hEId, hELk⟩ := hEffLk j hj'
                          refine ⟨id, by omega, by simpa using hEId, ?_⟩
                          simp only [List.getElem_zip]
                          rw [hELk]
                          have hF1 := hFirst j (by omega)
                          simp only [Nat.zero_add]
                          rw [hF1])
                      have hPairM : ((branches.zip effRes.2.1)[m]'(by omega)).1 = branches[m]'hm := by
                        simp [List.getElem_zip]
                      rw [hPairM] at hUpdRes
                      have hGuardOk : evalSStmt props uc cp methods sE guardStmt = .ok (none, sE) := by
                        simp [evalSStmt, guardStmt, hOrEval, hAnyT, Bind.bind, Except.bind]
                      have hLiftedEq : evalSStmts props uc cp methods sLifted (liftUpdateChainToSStmts nextId x branches).1 =
                          evalSStmts props uc cp methods sE updates := by
                        rw [hLiftDef, hEvalPrefix (guardStmt :: updates) (List.cons_ne_nil _ _)]
                        change evalSStmts props uc cp methods sE ([guardStmt] ++ updates) = _
                        rw [evalSStmts_append_nonempty props uc cp methods sE [guardStmt] updates hUpdNe]
                        simp [evalSStmts, hGuardOk, Bind.bind, Except.bind]
                      rw [hLiftedEq]
                      cases hBm : branches[m]'hm with
                      | mk km pme =>
                          rcases pme with ⟨pm, em⟩
                          rw [hBm] at hOrigM hUpdRes
                          dsimp only at hOrigM hUpdRes
                          cases hEvM : evalSExpr props uc cp methods sOrig em with
                          | error err =>
                              rw [hEvM] at hOrigM hUpdRes
                              have hOrigS : evalSStmt props uc cp methods sOrig
                                  (.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0) = .error err := by
                                simpa [evalSStmts] using hOrigM
                              rw [hOrigS]; exact hUpdRes
                          | ok vm =>
                              rw [hEvM] at hOrigM hUpdRes
                              have hOrigS : evalSStmt props uc cp methods sOrig
                                  (.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0) =
                                  .ok (none, sOrig.setProp pm vm) := by
                                simpa [evalSStmts] using hOrigM
                              rw [hOrigS]; exact hUpdRes
          -- Now compose `hLiftOne` with `rest`!
          cases hRest : rest with
          | nil =>
              simp only [liftUpdateChainsWithWritten, List.append_nil, evalSStmts]
              cases hEv1 : evalSStmt props uc cp methods sOrig
                  (.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0) with
              | error err => rw [hEv1] at hLiftOne; exact hLiftOne
              | ok p =>
                  rcases p with ⟨_, sOrig1⟩; rw [hEv1] at hLiftOne
                  obtain ⟨sLifted1, hL1, hEq1⟩ := hLiftOne
                  exact ⟨none, sLifted1, hL1, hEq1⟩
          | cons st2 rest' =>
              have hTailNe : liftUpdateChainsWithWritten (props.map (·.name)) written (liftUpdateChainToSStmts nextId x branches).2 (st2 :: rest') ≠ [] := by
                simp only [liftUpdateChainsWithWritten]
                cases hE2 : extractSafeUpdateChain (props.map (·.name)) written st2 with
                | none => exact List.cons_ne_nil _ _
                | some xb2 =>
                    intro hNil
                    have h1 : (liftUpdateChainToSStmts _ xb2.1 xb2.2).1 = [] := (List.append_eq_nil_iff.mp hNil).1
                    simp [liftUpdateChainToSStmts] at h1
              rw [evalSStmts_append_nonempty props uc cp methods sLifted _ _ hTailNe]
              rw [evalSStmts]
              cases hEv1 : evalSStmt props uc cp methods sOrig
                  (.ifStmt (.binOp "===" (.var x) (.intLit k0) rt0) [.updateProp p0 e0] els0) with
              | error err => rw [hEv1] at hLiftOne; simp [Bind.bind, Except.bind, hLiftOne]
              | ok p =>
                  rcases p with ⟨_, sOrig1⟩; rw [hEv1] at hLiftOne
                  obtain ⟨sLifted1, hL1, hEq1⟩ := hLiftOne
                  simp only [Bind.bind, Except.bind, hL1]
                  have hPropsB1 := evalSStmt_propsBound_pres props uc cp methods _ sOrig hPropsB _ _ hEv1
                  exact evalSStmts_liftUpdateChainsWithWritten_eq props uc cp methods params hNoLuPar
                    (st2 :: rest') written (liftUpdateChainToSStmts nextId x branches).2 locals sLifted1 sOrig1
                    hEq1 hPropsB1 hNoLuLoc (by rw [← hRest]; exact hNoLu.2) (by rw [← hRest]; exact hWF.2)
      | none =>
          rw [noLuPrefixSStmts, Bool.and_eq_true] at hNoLu
          have hHeadWF : checkSStmtsWF (props.map (·.name)) methods false true params locals [st] = true := by
            cases st with
            | returnStmt _ => cases rest <;> simp [checkSStmtsWF] at hWF
            | varDecl _ _ | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | ifOutput _ _ _ _
            | forLoop _ _ _ _ _ | deserializeState _ | callMethod _ _ | exprStmt _ =>
                simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢; exact ⟨hWF.1, trivial⟩
            | addOutput _ _ bn | addRawOutput _ _ bn | addDataOutput _ _ bn =>
                cases bn <;> simp only [checkSStmtsWF, Bool.and_eq_true] at hWF ⊢
                · exact ⟨hWF.1, trivial⟩
                · exact ⟨hWF.1, hWF.2.1, trivial⟩
          have hStCongr := evalSStmt_congr_nonLu props uc cp methods false true params locals
            hNoLuPar hNoLuLoc st sLifted sOrig hEq hNoLu.1 hHeadWF
          cases rest with
          | nil =>
              simp only [liftUpdateChainsWithWritten, evalSStmts]
              cases hEv1 : evalSStmt props uc cp methods sOrig st with
              | error err => rw [hEv1] at hStCongr; exact hStCongr
              | ok p =>
                  rcases p with ⟨v1, sOrig1⟩; rw [hEv1] at hStCongr
                  obtain ⟨sLifted1, hL1, hEq1⟩ := hStCongr
                  exact ⟨v1, sLifted1, hL1, hEq1⟩
          | cons st2 rest' =>
              have hTailNe : liftUpdateChainsWithWritten (props.map (·.name)) (sStmtWrittenNames st ++ written) nextId (st2 :: rest') ≠ [] := by
                simp only [liftUpdateChainsWithWritten]
                cases hE2 : extractSafeUpdateChain (props.map (·.name)) (sStmtWrittenNames st ++ written) st2 with
                | none => exact List.cons_ne_nil _ _
                | some xb2 =>
                    intro hNil
                    have h1 : (liftUpdateChainToSStmts _ xb2.1 xb2.2).1 = [] := (List.append_eq_nil_iff.mp hNil).1
                    simp [liftUpdateChainToSStmts] at h1
              cases hLt : liftUpdateChainsWithWritten (props.map (·.name)) (sStmtWrittenNames st ++ written) nextId (st2 :: rest') with
              | nil => exact absurd hLt hTailNe
              | cons l0 ls =>
                  rw [evalSStmts, evalSStmts]
                  cases hEv1 : evalSStmt props uc cp methods sOrig st with
                  | error err => rw [hEv1] at hStCongr; simp [Bind.bind, Except.bind, hStCongr]
                  | ok p =>
                      rcases p with ⟨_, sOrig1⟩; rw [hEv1] at hStCongr
                      obtain ⟨sLifted1, hL1, hEq1⟩ := hStCongr
                      simp only [Bind.bind, Except.bind, hL1, ← hLt]
                      have hPropsB1 := evalSStmt_propsBound_pres props uc cp methods st sOrig hPropsB _ _ hEv1
                      cases st with
                      | returnStmt _ => simp [checkSStmtsWF] at hWF
                      | varDecl nm _ =>
                          simp only [noLuPrefixSStmt, Bool.not_eq_true'] at hNoLu
                          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                          have hLoc' : ∀ l ∈ nm :: locals, isLuName l = false := by
                            intro l hl; simp only [List.mem_cons] at hl
                            rcases hl with rfl | hl'; exact hNoLu.1; exact hNoLuLoc l hl'
                          exact evalSStmts_liftUpdateChainsWithWritten_eq props uc cp methods params hNoLuPar
                            (st2 :: rest') _ nextId (nm :: locals) sLifted1 sOrig1 hEq1 hPropsB1 hLoc' hNoLu.2 hWF.2
                      | ifOutput _ _ _ bn =>
                          simp only [noLuPrefixSStmt, Bool.and_eq_true, Bool.not_eq_true'] at hNoLu
                          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                          have hLoc' : ∀ l ∈ bn :: locals, isLuName l = false := by
                            intro l hl; simp only [List.mem_cons] at hl
                            rcases hl with rfl | hl'; exact hNoLu.1.1.1; exact hNoLuLoc l hl'
                          exact evalSStmts_liftUpdateChainsWithWritten_eq props uc cp methods params hNoLuPar
                            (st2 :: rest') _ nextId (bn :: locals) sLifted1 sOrig1 hEq1 hPropsB1 hLoc' hNoLu.2 hWF.2
                      | addOutput _ _ bn | addRawOutput _ _ bn | addDataOutput _ _ bn =>
                          cases bn with
                          | none =>
                              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                              exact evalSStmts_liftUpdateChainsWithWritten_eq props uc cp methods params hNoLuPar
                                (st2 :: rest') _ nextId locals sLifted1 sOrig1 hEq1 hPropsB1 hNoLuLoc hNoLu.2 hWF.2
                          | some nm =>
                              simp only [noLuPrefixSStmt, Bool.not_eq_true'] at hNoLu
                              simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                              have hLoc' : ∀ l ∈ nm :: locals, isLuName l = false := by
                                intro l hl; simp only [List.mem_cons] at hl
                                rcases hl with rfl | hl'; exact hNoLu.1; exact hNoLuLoc l hl'
                              exact evalSStmts_liftUpdateChainsWithWritten_eq props uc cp methods params hNoLuPar
                                (st2 :: rest') _ nextId (nm :: locals) sLifted1 sOrig1 hEq1 hPropsB1 hLoc' hNoLu.2 hWF.2.2
                      | assign _ _ | updateProp _ _ | assert _ | ifStmt _ _ _ | forLoop _ _ _ _ _
                      | deserializeState _ | callMethod _ _ | exprStmt _ =>
                          simp only [checkSStmtsWF, Bool.and_eq_true] at hWF
                          exact evalSStmts_liftUpdateChainsWithWritten_eq props uc cp methods params hNoLuPar
                            (st2 :: rest') _ nextId locals sLifted1 sOrig1 hEq1 hPropsB1 hNoLuLoc hNoLu.2 hWF.2

/-- **Headline Lemma 2:** `liftUpdateChainsGo` preserves exact `evalSStmts` semantics
(errors, accept/reject, params, outputs, `lookupProp`, and all non-`___lu_` locals). -/
theorem evalSStmts_liftUpdateChainsGo_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray) (methods : List SMethodAST)
    (params : List String)
    (hNoLuPar : ∀ p ∈ params, isLuName p = false)
    (ss : List SStmt) (nextId : Nat) (locals : List String) (sLifted sOrig : SASTState)
    (hEq : SASTEqNonLu sLifted sOrig)
    (hPropsB : ∀ p ∈ props, (sOrig.lookupProp p.name).isSome = true)
    (hNoLuLoc : ∀ l ∈ locals, isLuName l = false)
    (hNoLu : noLuPrefixSStmts ss = true)
    (hWF : checkSStmtsWF (props.map (·.name)) methods false true params locals ss = true) :
    match evalSStmts props uc cp methods sOrig ss with
    | .error err =>
        evalSStmts props uc cp methods sLifted (liftUpdateChainsGo (props.map (·.name)) nextId ss) = .error err
    | .ok (_, sOrig') =>
        ∃ v' sLifted',
          evalSStmts props uc cp methods sLifted (liftUpdateChainsGo (props.map (·.name)) nextId ss) = .ok (v', sLifted') ∧
          SASTEqNonLu sLifted' sOrig' :=
  evalSStmts_liftUpdateChainsWithWritten_eq props uc cp methods params hNoLuPar
    ss [] nextId locals sLifted sOrig hEq hPropsB hNoLuLoc hNoLu hWF

end RunarVerification.Frontend
