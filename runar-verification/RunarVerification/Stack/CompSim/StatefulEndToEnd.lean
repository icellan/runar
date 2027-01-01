import RunarVerification.Stack.CompSim.StatefulBody
import RunarVerification.Stack.CompSim.PeepholeIf
import RunarVerification.Stack.CompSim.StatefulEmit
import RunarVerification.Pipeline.Defs
import RunarVerification.Pipeline.Soundness
import RunarVerification.ANF.WF

/-!
# Compositional End-to-End Stateful Compiler Soundness (`CompSim.StatefulEndToEnd`)

Wave 3a capstone: composes `ANF.Eval.Stateful`, `CompSim.StatefulCore`,
`CompSim.StatefulOutputs`, `CompSim.StatefulSim`, `CompSim.StatefulBody`,
`CompSim.PeepholeIf`, and `CompSim.StatefulEmit` into a single **zero-axiom**,
**zero-`sorry`**, **zero-`native_decide`** end-to-end soundness theorem
`compileSafe_compSim_stateful_acceptAgrees` for single-method
`StatefulSmartContract` programs — cleanly parameterized over
`PushTxBindingSound blob decoded`.

Any single-public-method stateful contract accepted by the decidable static gate
`compSimStatefulVerifiedB` enjoys universal `acceptAgrees` between
`ANF.Eval.evalBindingsPS` and `Pipeline.Soundness.runParsedBytes` on **every**
symbolic well-typed entry state `(initialAnf, initialStack)`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Lower (StackMap)
open RunarVerification.Stack.Eval (StackState runOps stepNonIf runOpcode scriptAccepts acceptAgrees)
open RunarVerification.Stack.Sim (runOps_append)
open RunarVerification.Script

/-! ## 1. Distinct Names & Entry Invariant (`StatefulEntryInv`) -/

/-- Decidable duplicate-free check on a list of names. -/
def distinctNamesS : List String → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && distinctNamesS xs

theorem nodup_of_distinctNamesS : ∀ (xs : List String),
    distinctNamesS xs = true → xs.Nodup
  | [], _ => List.nodup_nil
  | x :: xs, h => by
      simp only [distinctNamesS, Bool.and_eq_true, Bool.not_eq_true'] at h
      refine List.nodup_cons.mpr ⟨?_, nodup_of_distinctNamesS xs h.2⟩
      intro hMem
      have hC : xs.contains x = true := List.contains_iff_mem.mpr hMem
      rw [hC] at h; cases h.1

/-- Whether a method carries the implicit `_codePart` bottom-of-stack witness
(exact mirror of `Lower.lowerMethodCore`). -/
def methodUsesCodePart (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) : Bool :=
  Lower.bindingsUseCodePart m.body ||
  Lower.bindingsReadVarLenState progMethods (Lower.varLenPropNames props)
    progMethods.length m.body

/-- Initial `StackMap` for a stateful method using `check_preimage`. -/
def statefulInitialMap (m : ANFMethod) (usesCode : Bool) : StackMap :=
  let userMap : StackMap := (m.params.map (fun q => some q.name)).reverse
  if usesCode then userMap ++ [some "_codePart"] else userMap

/-- Initial `STag` vector for a stateful method using `check_preimage`. -/
def statefulInitialTags (m : ANFMethod) (usesCode : Bool) : List STag :=
  let userTags : List STag := List.replicate m.params.length .param
  if usesCode then userTags ++ [.codePart] else userTags

/-- Initial abstract `ValType` stack for a stateful method. -/
def statefulInitialTypes (Γ0 : List (String × ValType)) (usesCode : Bool) : List ValType :=
  let userTypes := (Γ0.map Prod.snd).reverse
  if usesCode then userTypes ++ [.tBytes] else userTypes

/-- User-facing entry invariant for a single-method stateful contract execution:
- Stack slots match `m.params` (top-first reversed) plus optional bottom `_codePart`
  holding `codePart`.
- Initial altstack is empty.
- All properties in `p.properties` start at their `propDefaultVal`.
- All parameters in `m.params` have well-typed values in `initialAnf.params`. -/
structure StatefulEntryInv (p : ANFProgram) (m : ANFMethod) (usesCode : Bool)
    (codePart : ByteArray) (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState) : Prop where
  stkInv   : StatefulInv codePart (statefulInitialMap m usesCode)
               (statefulInitialTags m usesCode) initialAnf initialStack
  altEmpty : initialStack.altstack = []
  propsInv : PropsInv p.properties (p.properties.map (·.name)) initialAnf
  tParam   : TypedParam Γ0 initialAnf
  preNone  : ((!p.properties.any (·.name == "txPreimage")) = true) →
               lookupType Γ0 "txPreimage" = none → initialAnf.lookupParam "txPreimage" = none

/-- Lift `StatefulEntryInv` directly into the initial `SStateInv` of the body simulation. -/
theorem sStateInv_of_entry {p : ANFProgram} {m : ANFMethod} {usesCode : Bool}
    {codePart : ByteArray} {Γ0 : List (String × ValType)}
    {initialAnf : ANF.Eval.State} {initialStack : StackState}
    (hEntry : StatefulEntryInv p m usesCode codePart Γ0 initialAnf initialStack) :
    SStateInv p.properties codePart Γ0 []
      (statefulInitialMap m usesCode) (statefulInitialTags m usesCode)
      (p.properties.map (·.name)) [] initialAnf initialStack where
  stkInv   := hEntry.stkInv
  altEmpty := hEntry.altEmpty
  propsInv := hEntry.propsInv
  tBind    := fun _ _ h => by simp [lookupType] at h
  tParam   := hEntry.tParam
  tProp    := fun _ _ h => by simp [lookupType] at h

private theorem stackMatchesTypes_of_forall_getElem?_s :
    ∀ (vs : List Value) (ts : List ValType),
      vs.length = ts.length →
      (∀ (i : Nat) (t : ValType), ts[i]? = some t → ∃ v, vs[i]? = some v ∧ valMatchesType v t) →
      StackMatchesTypes vs ts
  | [], [], _, _ => trivial
  | [], _ :: _, hLen, _ => by simp at hLen
  | _ :: _, [], hLen, _ => by simp at hLen
  | v :: vs, t :: ts, hLen, hAll => by
      have ⟨v0, hv0, hm0⟩ := hAll 0 t rfl
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hv0
      subst hv0
      refine ⟨hm0, stackMatchesTypes_of_forall_getElem?_s vs ts (Nat.succ.inj hLen) ?_⟩
      intro i ti hti
      exact hAll (i + 1) ti hti

private theorem initialParamTypes?_spec_s :
    ∀ (params : List ANFParam) (Γ : List (String × ValType)),
      initialParamTypes? params = some Γ →
      distinctNamesS (params.map (·.name)) = true →
      Γ.length = params.length ∧
      (∀ (i : Nat) (q : ANFParam) (t : ValType),
        params[i]? = some q → (Γ.map Prod.snd)[i]? = some t → lookupType Γ q.name = some t)
  | [], Γ, hΓ, _ => by
      simp [initialParamTypes?] at hΓ; subst hΓ
      exact ⟨rfl, fun _ _ _ hq _ => by cases hq⟩
  | p :: ps, Γ, hΓ, hDist => by
      unfold initialParamTypes? at hΓ
      simp only [List.mapM_cons, Bind.bind, Option.bind] at hΓ
      cases hTy : anfTypeToValType p.type with
      | none => simp [hTy] at hΓ
      | some t0 =>
          simp only [hTy, Option.map_some] at hΓ
          cases hRest : ps.mapM (fun q => (anfTypeToValType q.type).map (q.name, ·)) with
          | none => simp [hRest] at hΓ
          | some Γr =>
              simp only [hRest, pure, Option.some.injEq] at hΓ; subst hΓ
              simp only [List.map_cons, distinctNamesS, Bool.and_eq_true, Bool.not_eq_true'] at hDist
              obtain ⟨hNotMem, hDistRest⟩ := hDist
              have ⟨hLenR, hAllR⟩ := initialParamTypes?_spec_s ps Γr hRest hDistRest
              refine ⟨by simp [hLenR], fun i q t hq ht => ?_⟩
              cases i with
              | zero =>
                  simp only [List.map_cons, List.getElem?_cons_zero, Option.some.injEq] at hq ht
                  subst hq; subst ht; simp [lookupType]
              | succ j =>
                  simp only [List.map_cons, List.getElem?_cons_succ] at hq ht
                  have hMemQ : q.name ∈ ps.map (·.name) :=
                    List.mem_map.mpr ⟨q, List.mem_of_getElem? hq, rfl⟩
                  have hNe : p.name ≠ q.name := by
                    intro heq; rw [← heq] at hMemQ
                    have hC : (ps.map (·.name)).contains p.name = true := List.contains_iff_mem.mpr hMemQ
                    rw [hC] at hNotMem; cases hNotMem
                  have hbeq : (p.name == q.name) = false := beq_false_of_ne hNe
                  have hRec := hAllR j q t hq ht
                  unfold lookupType; simp only [List.find?_cons, hbeq]; exact hRec

/-- Entry-state type alignment for `StatefulEntryInv`: establishes
`StackMatchesTypes initialStack.stack (statefulInitialTypes Γ0 usesCode)`. -/
theorem stackMatchesTypes_of_statefulEntry
    {p : ANFProgram} {m : ANFMethod} {usesCode : Bool}
    {codePart : ByteArray} {Γ0 : List (String × ValType)}
    {initialAnf : ANF.Eval.State} {initialStack : StackState}
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hDist : distinctNamesS (m.params.map (·.name)) = true)
    (hEntry : StatefulEntryInv p m usesCode codePart Γ0 initialAnf initialStack) :
    StackMatchesTypes initialStack.stack (statefulInitialTypes Γ0 usesCode) := by
  obtain ⟨hLenΓ, hLookup⟩ := initialParamTypes?_spec_s m.params Γ0 hΓ0 hDist
  have hLenStk : initialStack.stack.length = (statefulInitialTypes Γ0 usesCode).length := by
    rw [hEntry.stkInv.lenEq]
    cases usesCode <;> simp [statefulInitialMap, statefulInitialTypes, hLenΓ]
  apply stackMatchesTypes_of_forall_getElem?_s initialStack.stack (statefulInitialTypes Γ0 usesCode) hLenStk
  intro i t ht
  by_cases hi : i < m.params.length
  · have hRevT : (statefulInitialTypes Γ0 usesCode)[i]? = (Γ0.map Prod.snd)[m.params.length - 1 - i]? := by
      have hLtRev : i < (Γ0.map Prod.snd).length := by simp [hLenΓ]; omega
      have hLtRevR : i < (Γ0.map Prod.snd).reverse.length := by simp [hLenΓ]; omega
      cases usesCode with
      | false =>
          dsimp only [statefulInitialTypes]
          simp only [Bool.false_eq_true, ↓reduceIte]
          rw [List.getElem?_reverse hLtRev]; simp [hLenΓ]
      | true =>
          dsimp only [statefulInitialTypes]
          simp only [↓reduceIte, List.getElem?_append_left hLtRevR]
          rw [List.getElem?_reverse hLtRev]; simp [hLenΓ]
    rw [hRevT] at ht
    have hIdxLt : m.params.length - 1 - i < m.params.length := by omega
    let q := m.params[m.params.length - 1 - i]
    have hq : m.params[m.params.length - 1 - i]? = some q := List.getElem?_eq_getElem hIdxLt
    have hLook : lookupType Γ0 q.name = some t := hLookup (m.params.length - 1 - i) q t hq ht
    obtain ⟨v, hRes, hMatchV⟩ := hEntry.tParam q.name t hLook
    have hSmSlot : (statefulInitialMap m usesCode)[i]? = some (some q.name) := by
      have hLtM : i < (m.params.map (fun x => some x.name)).length := by simp; omega
      have hLtMR : i < (m.params.map (fun x => some x.name)).reverse.length := by simp; omega
      cases usesCode with
      | false =>
          dsimp only [statefulInitialMap]
          simp only [Bool.false_eq_true, ↓reduceIte]
          rw [List.getElem?_reverse hLtM]
          simp only [List.length_map, List.getElem?_map, hq, Option.map_some]
      | true =>
          dsimp only [statefulInitialMap]
          simp only [↓reduceIte, List.getElem?_append_left hLtMR]
          rw [List.getElem?_reverse hLtM]
          simp only [List.length_map, List.getElem?_map, hq, Option.map_some]
    have hTagSlot : (statefulInitialTags m usesCode)[i]? = some .param := by
      have hLtR : i < (List.replicate m.params.length STag.param).length := by simp; omega
      cases usesCode with
      | false =>
          dsimp only [statefulInitialTags]
          simp only [Bool.false_eq_true, ↓reduceIte, List.getElem?_replicate,
            hi, ↓reduceIte]
      | true =>
          dsimp only [statefulInitialTags]
          simp only [↓reduceIte, List.getElem?_append_left hLtR,
            List.getElem?_replicate, hi, ↓reduceIte]
    have hSlot := hEntry.stkInv.slotEq i q.name hSmSlot
    rw [hTagSlot, hRes] at hSlot
    exact ⟨v, hSlot, hMatchV⟩
  · cases usesCode with
    | false =>
        have hLt : i < (statefulInitialTypes Γ0 false).length :=
          (List.getElem?_eq_some_iff.mp ht).1
        simp [statefulInitialTypes, hLenΓ] at hLt; omega
    | true =>
        have hLt : i < (statefulInitialTypes Γ0 true).length :=
          (List.getElem?_eq_some_iff.mp ht).1
        simp [statefulInitialTypes, hLenΓ] at hLt
        have hiEq : i = m.params.length := by omega
        subst hiEq
        have htB : t = .tBytes := by
          have hL : (Γ0.map Prod.snd).reverse.length = m.params.length := by simp [hLenΓ]
          dsimp only [statefulInitialTypes] at ht
          simp only [↓reduceIte,
            List.getElem?_append_right (by omega : (Γ0.map Prod.snd).reverse.length ≤ m.params.length),
            hL, Nat.sub_self, List.getElem?_cons_zero, Option.some.injEq] at ht
          exact ht.symm
        subst htB
        have hSmSlot : (statefulInitialMap m true)[m.params.length]? = some (some "_codePart") := by
          have hL : (m.params.map (fun x => some x.name)).reverse.length = m.params.length := by simp
          dsimp only [statefulInitialMap]
          simp only [↓reduceIte,
            List.getElem?_append_right (by omega : (m.params.map (fun x => some x.name)).reverse.length ≤ m.params.length),
            hL, Nat.sub_self, List.getElem?_cons_zero]
        have hTagSlot : (statefulInitialTags m true)[m.params.length]? = some .codePart := by
          have hL : (List.replicate m.params.length STag.param).length = m.params.length := by simp
          dsimp only [statefulInitialTags]
          simp only [↓reduceIte,
            List.getElem?_append_right (by omega : (List.replicate m.params.length STag.param).length ≤ m.params.length),
            hL, Nat.sub_self, List.getElem?_cons_zero]
        have hSlot := hEntry.stkInv.slotEq m.params.length "_codePart" hSmSlot
        rw [hTagSlot] at hSlot
        exact ⟨.vBytes codePart, hSlot.2, trivial⟩

/-! ## 2. Stateful Method Body Splitting (`splitStatefulBody`) -/

/-- Decomposed single-`check_preimage` stateful public method body:
`preBs ++ [bCP, bAsCP] ++ postBs ++ [bTerm]`. -/
structure StatefulBodySplit where
  preBs   : List ANFBinding
  bnCP    : String
  preRef  : String
  flag    : Option Nat
  bv      : BindingVariant
  locCP   : Option SourceLoc
  bnAsCP  : String
  locAsCP : Option SourceLoc
  postBs  : List ANFBinding
  bnTerm  : String
  termRef : String
  locTerm : Option SourceLoc

def splitInitLast? {α : Type} : List α → Option (List α × α)
  | [] => none
  | [x] => some ([], x)
  | x :: y :: rest =>
      match splitInitLast? (y :: rest) with
      | some (init, last) => some (x :: init, last)
      | none => none

theorem splitInitLast?_eq {α : Type} : ∀ {xs init : List α} {last : α},
    splitInitLast? xs = some (init, last) →
    xs = init ++ [last]
  | [], _, _, h => by simp [splitInitLast?] at h
  | [x], init, last, h => by
      simp only [splitInitLast?, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h; rfl
  | x :: y :: rest, init, last, h => by
      unfold splitInitLast? at h
      cases hRec : splitInitLast? (y :: rest) with
      | none => simp [hRec] at h
      | some p =>
          rcases p with ⟨i', l'⟩
          simp only [hRec, Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          simp [splitInitLast?_eq hRec]

def findCheckPreimagePair :
    List ANFBinding →
      Option (List ANFBinding × String × String × Option Nat × BindingVariant ×
        Option SourceLoc × String × Option SourceLoc × List ANFBinding)
  | [] => none
  | [_] => none
  | b1 :: b2 :: rest =>
      match b1.value, b2.value with
      | .checkPreimage preRef flag bv, .assert refAs =>
          if refAs == b1.name then
            some ([], b1.name, preRef, flag, bv, b1.sourceLoc, b2.name, b2.sourceLoc, rest)
          else none
      | _, _ =>
          match findCheckPreimagePair (b2 :: rest) with
          | some (pre, bnCP, preRef, flag, bv, locCP, bnAsCP, locAsCP, post) =>
              some (b1 :: pre, bnCP, preRef, flag, bv, locCP, bnAsCP, locAsCP, post)
          | none => none

theorem findCheckPreimagePair_eq :
    ∀ {bs pre post : List ANFBinding} {bnCP preRef bnAsCP : String}
      {flag : Option Nat} {bv : BindingVariant} {locCP locAsCP : Option SourceLoc},
      findCheckPreimagePair bs = some (pre, bnCP, preRef, flag, bv, locCP, bnAsCP, locAsCP, post) →
      bs = pre ++ [⟨bnCP, .checkPreimage preRef flag bv, locCP⟩, ⟨bnAsCP, .assert bnCP, locAsCP⟩] ++ post
  | [], _, _, _, _, _, _, _, _, _, h => by simp [findCheckPreimagePair] at h
  | [_], _, _, _, _, _, _, _, _, _, h => by simp [findCheckPreimagePair] at h
  | b1 :: b2 :: rest, pre, post, bnCP, preRef, bnAsCP, flag, bv, locCP, locAsCP, h => by
      rcases b1 with ⟨bn1, v1, l1⟩
      rcases b2 with ⟨bn2, v2, l2⟩
      unfold findCheckPreimagePair at h
      dsimp only [ANFBinding.name, ANFBinding.value, ANFBinding.sourceLoc] at h
      cases hRec : findCheckPreimagePair (⟨bn2, v2, l2⟩ :: rest) with
      | none =>
          split at h
          · split at h
            · rename_i hEq
              simp only [Option.some.injEq, Prod.mk.injEq] at h
              obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ := h
              rw [beq_iff_eq.mp hEq]; rfl
            · simp at h
          · simp [hRec] at h
      | some res =>
          split at h
          · split at h
            · rename_i hEq
              simp only [Option.some.injEq, Prod.mk.injEq] at h
              obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ := h
              rw [beq_iff_eq.mp hEq]; rfl
            · simp at h
          · rcases res with ⟨p', bnCP', pr', fl', bv', lCP', bnAs', lAs', po'⟩
            simp only [hRec, Option.some.injEq, Prod.mk.injEq] at h
            obtain ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ := h
            have ih := findCheckPreimagePair_eq hRec
            simp [ih]

/-- Split a single-`check_preimage` stateful public method body into:
- `preBs` (bindings before `check_preimage`),
- the `check_preimage` + immediate `assert` pair,
- `postBs` (stateful body after `check_preimage` and before the terminal `assert`),
- the terminal `assert` binding. -/
def splitStatefulBody (bs : List ANFBinding) : Option StatefulBodySplit :=
  match splitInitLast? bs with
  | some (initBs, ⟨bnTerm, .assert termRef, locTerm⟩) =>
      match findCheckPreimagePair initBs with
      | some (preBs, bnCP, preRef, flag, bv, locCP, bnAsCP, locAsCP, postBs) =>
          some { preBs, bnCP, preRef, flag, bv, locCP, bnAsCP, locAsCP,
                 postBs, bnTerm, termRef, locTerm }
      | none => none
  | _ => none

theorem splitStatefulBody_eq {bs : List ANFBinding} {sp : StatefulBodySplit}
    (h : splitStatefulBody bs = some sp) :
    bs = sp.preBs ++
      [⟨sp.bnCP, .checkPreimage sp.preRef sp.flag sp.bv, sp.locCP⟩,
       ⟨sp.bnAsCP, .assert sp.bnCP, sp.locAsCP⟩] ++
      sp.postBs ++
      [⟨sp.bnTerm, .assert sp.termRef, sp.locTerm⟩] := by
  unfold splitStatefulBody at h
  cases hIL : splitInitLast? bs with
  | none => simp [hIL] at h
  | some p =>
      rcases p with ⟨initBs, lastB⟩
      rcases lastB with ⟨bnT, vT, lT⟩
      cases vT with
      | assert termRef =>
          simp only [hIL] at h
          cases hF : findCheckPreimagePair initBs with
          | none => simp [hF] at h
          | some r =>
              rcases r with ⟨preBs, bnCP, preRef, flag, bv, locCP, bnAsCP, locAsCP, postBs⟩
              simp only [hF, Option.some.injEq] at h; subst h
              rw [splitInitLast?_eq hIL, findCheckPreimagePair_eq hF]
      | _ => simp [hIL] at h

private theorem bindingsUseCheckPreimage_append :
    ∀ (xs ys : List ANFBinding),
      Lower.bindingsUseCheckPreimage (xs ++ ys) =
        (Lower.bindingsUseCheckPreimage xs || Lower.bindingsUseCheckPreimage ys)
  | [], ys => by simp [Lower.bindingsUseCheckPreimage]
  | ⟨bn, bv, bl⟩ :: xs, ys => by
      cases bv <;> simp [Lower.bindingsUseCheckPreimage, bindingsUseCheckPreimage_append xs ys, Bool.or_assoc]

theorem bindingsUseCheckPreimage_of_split {bs : List ANFBinding} {sp : StatefulBodySplit}
    (h : splitStatefulBody bs = some sp) :
    Lower.bindingsUseCheckPreimage bs = true := by
  rw [splitStatefulBody_eq h]
  simp [bindingsUseCheckPreimage_append, Lower.bindingsUseCheckPreimage]

private theorem bodyEndsInAssert_append_assert :
    ∀ (xs : List ANFBinding) (bn ref : String) (loc : Option SourceLoc),
      Lower.bodyEndsInAssert (xs ++ [⟨bn, .assert ref, loc⟩]) = true
  | [], _, _, _ => rfl
  | [_], _, _, _ => by simp [Lower.bodyEndsInAssert]
  | _ :: b :: xs, bn, ref, loc => by
      simp only [List.cons_append, Lower.bodyEndsInAssert]
      exact bodyEndsInAssert_append_assert (b :: xs) bn ref loc

private theorem bodyEndsInIf_append_assert :
    ∀ (xs : List ANFBinding) (bn ref : String) (loc : Option SourceLoc),
      Lower.bodyEndsInIf (xs ++ [⟨bn, .assert ref, loc⟩]) = false
  | [], _, _, _ => rfl
  | [_], _, _, _ => by simp [Lower.bodyEndsInIf]
  | _ :: b :: xs, bn, ref, loc => by
      simp only [List.cons_append, Lower.bodyEndsInIf]
      exact bodyEndsInIf_append_assert (b :: xs) bn ref loc

theorem bodyEndsInAssert_of_split {bs : List ANFBinding} {sp : StatefulBodySplit}
    (h : splitStatefulBody bs = some sp) :
    Lower.bodyEndsInAssert bs = true := by
  rw [splitStatefulBody_eq h]
  exact bodyEndsInAssert_append_assert _ _ _ _

theorem bodyEndsInIf_false_of_split {bs : List ANFBinding} {sp : StatefulBodySplit}
    (h : splitStatefulBody bs = some sp) :
    Lower.bodyEndsInIf bs = false := by
  rw [splitStatefulBody_eq h]
  exact bodyEndsInIf_append_assert _ _ _ _

/-! ## 3. `lowerBindingsP` Append Decomposition & `evalBindingsPS` Append -/

theorem evalBindingsPS_append (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) :
    ∀ (xs ys : List ANFBinding) (s : ANF.Eval.State),
      ANF.Eval.evalBindingsPS props uc cp methods s (xs ++ ys) =
        (do let s1 ← ANF.Eval.evalBindingsPS props uc cp methods s xs
            ANF.Eval.evalBindingsPS props uc cp methods s1 ys)
  | [], ys, s => by
      rw [List.nil_append, ANF.Eval.evalBindingsPS.eq_1]; rfl
  | ⟨bn, bv, bl⟩ :: xs, ys, s => by
      rw [List.cons_append, ANF.Eval.evalBindingsPS.eq_2, ANF.Eval.evalBindingsPS.eq_2]
      cases hV : ANF.Eval.evalValuePS props uc cp methods s bv with
      | error e => rfl
      | ok p =>
          rcases p with ⟨v, s1⟩
          exact evalBindingsPS_append props uc cp methods xs ys (s1.addBinding bn v)

theorem lowerBindingsP_append_of_constLB (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (lu : List (String × Nat)) (outerProt localBindings : List String)
    (constInts : List (String × Int)) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (stateProt : List String := []) :
    ∀ (xs ys : List ANFBinding) (idx : Nat) (sm : StackMap),
      (∀ (i : Nat) (b : ANFBinding) (m : StackMap) (sp : List String), b ∈ xs →
        (Lower.lowerValueP progMethods props budget i lu outerProt localBindings
          constInts m b.name b.value [] insideBranch arrayElems sp).2.2 = localBindings) →
      let stateProt1 := Lower.stateReadsInBindings progMethods props progMethods.length ys ++ stateProt
      let r1 := Lower.lowerBindingsP progMethods props budget idx lu outerProt localBindings
        constInts sm xs [] insideBranch arrayElems stateProt1
      let r2 := Lower.lowerBindingsP progMethods props budget (idx + xs.length) lu outerProt localBindings
        constInts r1.2 ys [] insideBranch arrayElems stateProt
      Lower.lowerBindingsP progMethods props budget idx lu outerProt localBindings
        constInts sm (xs ++ ys) [] insideBranch arrayElems stateProt = (r1.1 ++ r2.1, r2.2)
  | [], ys, idx, sm, _ => by
      dsimp only
      simp [Lower.lowerBindingsP]
  | ⟨bn, bv, bl⟩ :: xs, ys, idx, sm, hLB => by
      dsimp only
      have hSpEq :
          (if Lower.valueHasGetStateScript bv then
            Lower.stateReadsInBindings progMethods props progMethods.length (xs ++ ys) ++ stateProt
           else []) =
          (if Lower.valueHasGetStateScript bv then
            Lower.stateReadsInBindings progMethods props progMethods.length xs ++
              (Lower.stateReadsInBindings progMethods props progMethods.length ys ++ stateProt)
           else []) := by
        rw [Lower.stateReadsInBindings_append, List.append_assoc]
      have hLB0 : (Lower.lowerValueP progMethods props budget idx lu outerProt localBindings
          constInts sm bn bv [] insideBranch arrayElems
          (if Lower.valueHasGetStateScript bv then
            Lower.stateReadsInBindings progMethods props progMethods.length xs ++
              (Lower.stateReadsInBindings progMethods props progMethods.length ys ++ stateProt)
           else [])).2.2 = localBindings :=
        hLB idx ⟨bn, bv, bl⟩ sm _ (List.mem_cons_self ..)
      have hLBRest : ∀ (i : Nat) (b : ANFBinding) (m : StackMap) (sp : List String), b ∈ xs →
          (Lower.lowerValueP progMethods props budget i lu outerProt localBindings
            constInts m b.name b.value [] insideBranch arrayElems sp).2.2 = localBindings :=
        fun i b m sp hb => hLB i b m sp (List.mem_cons_of_mem _ hb)
      rw [List.cons_append, Lower.lowerBindingsP.eq_2, Lower.lowerBindingsP.eq_2]
      dsimp only
      rw [hSpEq]
      simp only [hLB0, Bool.false_eq_true, ↓reduceIte]
      have ih := lowerBindingsP_append_of_constLB progMethods props budget lu outerProt localBindings
        constInts insideBranch arrayElems stateProt xs ys (idx + 1)
        (Lower.lowerValueP progMethods props budget idx lu outerProt localBindings
          constInts sm bn bv [] insideBranch arrayElems
          (if Lower.valueHasGetStateScript bv then
            Lower.stateReadsInBindings progMethods props progMethods.length xs ++
              (Lower.stateReadsInBindings progMethods props progMethods.length ys ++ stateProt)
           else [])).2.1 hLBRest
      dsimp only at ih
      have hIdx : idx + 1 + xs.length = idx + (ANFBinding.mk bn bv bl :: xs).length := by simp; omega
      rw [ih, hIdx, List.append_assoc]

/-! ## 4. Bridge Lemma for `.checkPreimage` + `.assert` Pair -/

theorem lowerValueP_checkPreimage (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn pre : String) (flag : Option Nat) (bv : BindingVariant)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lu outerProt localBindings
      constInts sm bn (.checkPreimage pre flag bv) rawSlots insideBranch arrayElems =
    (let scriptLevel := (sm.depth? "_codePart").isSome
     let (ops, sm') := Lower.lowerCheckPreimageOpsLive sm bn pre idx lu outerProt
       scriptLevel props flag bv
     (ops, sm', localBindings)) := by
  unfold Lower.lowerValueP; rfl

private theorem evalValuePS_assert_s (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (ref : String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.assert ref) =
    (do
      let v ← ANF.Eval.lookupRef s ref
      match v with
      | .vBool true  => .ok (.vBool true, s)
      | .vBool false => .error .assertFailed
      | _            => .error (.typeError "assert expects boolean")) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem lookupBinding_addBinding_self_s (s : ANF.Eval.State) (nm : String) (v : Value) :
    (s.addBinding nm v).lookupBinding nm = some v := by
  simp [ANF.Eval.State.lookupBinding, ANF.Eval.State.addBinding]

theorem evalValuePS_checkPreimage (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State)
    (pre : String) (flag : Option Nat) (bv : BindingVariant) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.checkPreimage pre flag bv) =
    (do
      let pv ← ANF.Eval.lookupRef s pre
      match pv.asBytes? with
      | some bytes =>
          if !(ANF.Eval.Crypto.checkPreimageTx s.txCtx bytes) then
            .ok (.vBool false, s)
          else if uc then do
            ANF.Eval.authCodePartChecked props bytes cp
            .ok (.vBool (Stack.Eval.castToBoolBytes bytes), s)
          else
            .ok (.vBool (Stack.Eval.castToBoolBytes bytes), s)
      | none => .error (.typeError "checkPreimage expects bytes")) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

/-- Exact simulation of the `[check_preimage, assert]` binding pair under
`PushTxBindingSound blob decoded`. -/
theorem sim_checkPreimage_assert
    {fuel : Nat} {progMethods : List ANFMethod}
    {props : List ANFProperty} {usesCode : Bool} {cp : ByteArray}
    {γP : List (String × ValType)} {idxCP : Nat} {lu : List (String × Nat)}
    {st1 : SCheckState} {anf1 : ANF.Eval.State} {stk1 : StackState}
    {bnCP preRef bnAsCP : String} {flag : Option Nat} {bv : BindingVariant}
    {locCP locAsCP : Option SourceLoc} {decoded : List StackOp}
    {dPre : Nat}
    (hInv1 : SStateInv props cp γP st1.γProp st1.sm st1.tags st1.untouched st1.γB anf1 stk1)
    (hDPre : st1.sm.depth? preRef = some dPre)
    (hTyPre : lookupType st1.γB preRef = some .tBytes)
    (hTagPre : st1.tags[dPre]? = some .bind)
    (hPushTx : PushTxBindingSoundFor stk1.preimage (Lower.checkPreimageBindingBytesFor flag bv) decoded)
    (hScriptLvl : (st1.sm.depth? "_codePart").isSome = usesCode)
    (hCodeMatch :
      let sm1 := (Lower.loadRefLive st1.sm preRef idxCP lu []).2
      let cPre := !Lower.listContains [] preRef && Lower.isLastUse lu preRef idxCP
      let t1 := bringToTopSTags st1.tags dPre cPre
      if usesCode then
        ∃ dCp, sm1.depth? "_codePart" = some dCp ∧ t1[dCp]? = some .codePart
      else
        sm1.depth? "_codePart" = none)
    (_hConsumeCP : Lower.isLastUse lu bnCP (idxCP + 1) = true) :
    let cPre := !Lower.listContains [] preRef && Lower.isLastUse lu preRef idxCP
    let s1 := (Lower.loadRefLive st1.sm preRef idxCP lu []).1
    let sm1 := (Lower.loadRefLive st1.sm preRef idxCP lu []).2
    let t1 := bringToTopSTags st1.tags dPre cPre
    let s0 : List StackOp := if usesCode then [] else [.opcode "OP_CODESEPARATOR"]
    let sAuthS : List StackOp :=
      if usesCode then emitCodePartAuthenticationStruct sm1 props else []
    let sm2 := sm1.popN 1
    let t2 := maskBindTags sm2 (maskBindTags sm2 (t1.drop 1) bnCP) bnAsCP
    let st2 : SCheckState :=
      { st1 with
        sm := sm2
        tags := t2
        γB := (bnAsCP, .tBool) :: (bnCP, .tBool) :: st1.γB }
    SimResultS props cp γP st2
      (ANF.Eval.evalBindingsPSFuel props usesCode cp fuel progMethods anf1
        [⟨bnCP, .checkPreimage preRef flag bv, locCP⟩, ⟨bnAsCP, .assert bnCP, locAsCP⟩])
      (runOps (s0 ++ s1 ++ decoded ++ sAuthS ++ [.opcode "OP_VERIFY"]) stk1) := by
  dsimp only
  let cPre := !Lower.listContains [] preRef && Lower.isLastUse lu preRef idxCP
  let s1 := (Lower.loadRefLive st1.sm preRef idxCP lu []).1
  let sm1 := (Lower.loadRefLive st1.sm preRef idxCP lu []).2
  let t1 := bringToTopSTags st1.tags dPre cPre
  let s0 : List StackOp := if usesCode then [] else [.opcode "OP_CODESEPARATOR"]
  let sAuthS : List StackOp :=
    if usesCode then emitCodePartAuthenticationStruct sm1 props else []
  let sm2 := sm1.popN 1
  let t2 := maskBindTags sm2 (maskBindTags sm2 (t1.drop 1) bnCP) bnAsCP
  let st2 : SCheckState :=
    { st1 with
      sm := sm2
      tags := t2
      γB := (bnAsCP, .tBool) :: (bnCP, .tBool) :: st1.γB }
  obtain ⟨vPre, hLookPre, hShPre, hMatchPre⟩ := hInv1.tBind preRef .tBytes hTyPre
  cases vPre with
  | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMatchPre
  | vBytes preBs =>
      have hLoad := runOps_loadBind cPre hInv1.stkInv hDPre hTagPre hLookPre
      let rest1 := if cPre then stk1.stack.eraseIdx dPre else stk1.stack
      let stk2 : StackState := { stk1 with stack := .vBytes preBs :: rest1 }
      have hS0Run : runOps s0 stk1 = .ok stk1 := by
        cases usesCode with
        | true => simp [s0, runOps]
        | false => simp [s0, runOps, stepNonIf, runOpcode]
      have hS1Run : runOps s1 stk1 = .ok stk2 := by
        simpa [s1, Lower.loadRefLive, cPre, stk2, rest1] using hLoad.1
      rw [runOps_append, runOps_append, runOps_append, runOps_append, hS0Run]
      dsimp only
      rw [hS1Run]; dsimp only
      rw [hPushTx.runSpec preBs rest1 stk2 rfl rfl]
      rw [ANF.Eval.evalBindingsPSFuel.eq_2, evalValuePS_checkPreimage, hInv1.stkInv.txCtxEq]
      simp only [lookupRef_of_lookupBinding hLookPre hShPre, ANF.Eval.Value.asBytes?,
        Bind.bind, Except.bind]
      cases hCP : ANF.Eval.Crypto.checkPreimageTx stk1.preimage preBs with
      | false =>
          simp only [Bool.not_false, ↓reduceIte, ANF.Eval.evalBindingsPSFuel.eq_2, evalValuePS_assert_s,
            lookupRef_of_lookupBinding (lookupBinding_addBinding_self_s anf1 bnCP (.vBool false))
              (ANF.Eval.State.shadowedIters_contains_addBinding_self anf1 bnCP (.vBool false)),
            Bind.bind, Except.bind]
          right
          exact ⟨.assertFailed, .assertFailed, rfl, rfl⟩
      | true =>
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hFinish :
              SimResultS props cp γP st2
                (ANF.Eval.evalBindingsPSFuel props usesCode cp fuel progMethods
                  (anf1.addBinding bnCP (.vBool (Stack.Eval.castToBoolBytes preBs)))
                  [⟨bnAsCP, .assert bnCP, locAsCP⟩])
                (runOps [.opcode "OP_VERIFY"] stk2) := by
            rw [ANF.Eval.evalBindingsPSFuel.eq_2, evalValuePS_assert_s]
            have hLCP := lookupBinding_addBinding_self_s anf1 bnCP (.vBool (Stack.Eval.castToBoolBytes preBs))
            have hShCP := ANF.Eval.State.shadowedIters_contains_addBinding_self anf1 bnCP (.vBool (Stack.Eval.castToBoolBytes preBs))
            simp only [lookupRef_of_lookupBinding hLCP hShCP, Bind.bind, Except.bind]
            cases hPos : Stack.Eval.castToBoolBytes preBs with
            | false =>
                right
                refine ⟨.assertFailed, .assertFailed, rfl, ?_⟩
                simp [stk2, runOps, stepNonIf, runOpcode, StackState.pop?, Stack.Eval.asBool?, hPos]
            | true =>
                left
                have hPop := statefulInv_popN hLoad.2.2 1
                have hS2A : SStateInv props cp γP st1.γProp sm2 (t1.drop 1)
                    st1.untouched st1.γB anf1 { stk1 with stack := rest1 } :=
                  ⟨by simpa [sm2, sm1, t1, Lower.loadRefLive, cPre, rest1] using hPop,
                   hInv1.altEmpty, hInv1.propsInv, hInv1.tBind, hInv1.tParam, hInv1.tProp⟩
                have hS2B := sStateInv_addBinding_noPush hS2A bnCP (.vBool true) .tBool trivial
                have hS2C := sStateInv_addBinding_noPush hS2B bnAsCP (.vBool true) .tBool trivial
                refine ⟨(anf1.addBinding bnCP (.vBool true)).addBinding bnAsCP (.vBool true),
                  { stk1 with stack := rest1 },
                  by dsimp only; rw [ANF.Eval.evalBindingsPSFuel.eq_1],
                  by simp [stk2, runOps, stepNonIf, runOpcode, StackState.pop?, Stack.Eval.asBool?, hPos],
                  hS2C⟩
          cases usesCode with
          | false =>
              simp only [Bool.false_eq_true, ↓reduceIte]
              simpa [st2, t2, sm2, sm1, t1, cPre, runOps] using hFinish
          | true =>
              simp only [↓reduceIte]
              dsimp only at hCodeMatch
              obtain ⟨dCp, hDCp, hTCp⟩ := hCodeMatch
              have hPickCode : ∀ (sc : ByteArray),
                  runOps (Lower.bringToTop sm1.pushAnon "_codePart" false).1
                    { stk2 with stack := .vBytes sc :: .vBytes preBs :: rest1 } =
                    .ok { stk2 with stack := .vBytes cp :: .vBytes sc :: .vBytes preBs :: rest1 } := by
                intro sc
                have hInvAnon : StatefulInv cp sm1.pushAnon (.dead :: t1) anf1
                    { stk2 with stack := .vBytes sc :: .vBytes preBs :: rest1 } := by
                  have hInv2 : StatefulInv cp sm1 t1 anf1 stk2 := by
                    simpa [sm1, t1, Lower.loadRefLive, cPre, stk2, rest1] using hLoad.2.2
                  refine ⟨by simp [StackMap.pushAnon, stk2, hInv2.lenEq],
                    by simp [StackMap.pushAnon, hInv2.tagsLenEq], fun i nm hi => ?_, hInv2.txCtxEq⟩
                  cases i with
                  | zero => simp [StackMap.pushAnon] at hi
                  | succ j =>
                      simp only [StackMap.pushAnon, List.getElem?_cons_succ] at hi ⊢
                      exact hInv2.slotEq j nm hi
                have hDCpAnon : sm1.pushAnon.depth? "_codePart" = some (dCp + 1) := by
                  have hTop : (none == some "_codePart") = false := rfl
                  simp [StackMap.pushAnon, StackMap.depth?, List.findIdx?_cons, hTop]
                  have hD' : sm1.findIdx? (· == some "_codePart") = some dCp := hDCp
                  simp [hD']
                have hTCpAnon : (.dead :: t1)[dCp + 1]? = some .codePart := hTCp
                have hLC := runOps_loadCodePart hInvAnon hDCpAnon hTCpAnon
                simpa [StackState.push] using hLC.1
              have hAuthRun := runOps_emitCodePartAuthenticationStruct sm1 props preBs cp rest1 stk2 rfl hPickCode
              cases hAuth : ANF.Eval.authCodePartChecked props preBs cp with
              | error e =>
                  simp only [hAuth] at hAuthRun
                  obtain ⟨eStk, hE⟩ := hAuthRun
                  rw [hE]
                  right
                  exact ⟨e, eStk, rfl, rfl⟩
              | ok u =>
                  cases u
                  simp only [hAuth] at hAuthRun
                  rw [hAuthRun]; dsimp only
                  exact hFinish

/-! ## 5. Decidable Structural `StackOp` Equality (`stackOpsEqS`) -/

private def pushValEqS : PushVal → PushVal → Bool
  | .bytes a, .bytes b => a.data == b.data
  | .bigint a, .bigint b => a == b
  | .bool a, .bool b => a == b
  | _, _ => false

private theorem pushValEqS_sound : ∀ {a b : PushVal}, pushValEqS a b = true → a = b
  | .bytes ⟨x⟩, .bytes ⟨y⟩, h => by simp [pushValEqS] at h; subst h; rfl
  | .bigint x, .bigint y, h => by simp [pushValEqS] at h; subst h; rfl
  | .bool x, .bool y, h => by simp [pushValEqS] at h; subst h; rfl
  | .bytes _, .bigint _, h | .bytes _, .bool _, h
  | .bigint _, .bytes _, h | .bigint _, .bool _, h
  | .bool _, .bytes _, h | .bool _, .bigint _, h => by simp [pushValEqS] at h

mutual
private def stackOpEqS : StackOp → StackOp → Bool
  | .push a, .push b => pushValEqS a b
  | .dup, .dup => true
  | .swap, .swap => true
  | .roll a, .roll b => a == b
  | .pick a, .pick b => a == b
  | .pickStruct a, .pickStruct b => a == b
  | .drop, .drop => true
  | .nip, .nip => true
  | .over, .over => true
  | .rot, .rot => true
  | .tuck, .tuck => true
  | .opcode a, .opcode b => a == b
  | .ifOp t1 none, .ifOp t2 none => stackOpsEqS t1 t2
  | .ifOp t1 (some e1), .ifOp t2 (some e2) => stackOpsEqS t1 t2 && stackOpsEqS e1 e2
  | .placeholder i1 n1, .placeholder i2 n2 => (i1 == i2) && (n1 == n2)
  | .pushCodesepIndex, .pushCodesepIndex => true
  | .rawBytes a, .rawBytes b => a.data == b.data
  | _, _ => false

private def stackOpsEqS : List StackOp → List StackOp → Bool
  | [], [] => true
  | a :: as, b :: bs => stackOpEqS a b && stackOpsEqS as bs
  | _, _ => false
end

mutual
private theorem stackOpEqS_sound :
    ∀ (a b : StackOp), stackOpEqS a b = true → a = b
  | .push x, .push y, h => congrArg StackOp.push (pushValEqS_sound h)
  | .dup, .dup, _ => rfl
  | .swap, .swap, _ => rfl
  | .roll x, .roll y, h => by simp [stackOpEqS] at h; subst h; rfl
  | .pick x, .pick y, h => by simp [stackOpEqS] at h; subst h; rfl
  | .pickStruct x, .pickStruct y, h => by simp [stackOpEqS] at h; subst h; rfl
  | .drop, .drop, _ => rfl
  | .nip, .nip, _ => rfl
  | .over, .over, _ => rfl
  | .rot, .rot, _ => rfl
  | .tuck, .tuck, _ => rfl
  | .opcode x, .opcode y, h => by simp [stackOpEqS] at h; subst h; rfl
  | .ifOp t1 none, .ifOp t2 none, h =>
      congrArg (StackOp.ifOp · none) (stackOpsEqS_sound t1 t2 h)
  | .ifOp t1 (some e1), .ifOp t2 (some e2), h => by
      simp only [stackOpEqS, Bool.and_eq_true] at h
      rw [stackOpsEqS_sound t1 t2 h.1, stackOpsEqS_sound e1 e2 h.2]
  | .placeholder i1 n1, .placeholder i2 n2, h => by
      simp [stackOpEqS] at h; obtain ⟨rfl, rfl⟩ := h; rfl
  | .pushCodesepIndex, .pushCodesepIndex, _ => rfl
  | .rawBytes ⟨x⟩, .rawBytes ⟨y⟩, h => by simp [stackOpEqS] at h; subst h; rfl
termination_by a _ => sizeOf a
decreasing_by all_goals (simp_wf; try omega)

private theorem stackOpsEqS_sound :
    ∀ (xs ys : List StackOp), stackOpsEqS xs ys = true → xs = ys
  | [], [], _ => rfl
  | a :: as, b :: bs, h => by
      simp only [stackOpsEqS, Bool.and_eq_true] at h
      rw [stackOpEqS_sound a b h.1, stackOpsEqS_sound as bs h.2]
termination_by xs _ => sizeOf xs
decreasing_by all_goals (simp_wf; try omega)
end

/-! ## 5b. Parameter Shadow Alpha-Renaming Equivalence (Wave 4a) -/

/-- True when `n` equals the renamed `__param_<pn>` slot of some shadowed parameter `pn`. -/
def isShadowSlot (props : List ANFProperty) (pNames : List String) (n : String) : Bool :=
  pNames.any (fun pn => Lower.shadowsMutableProp props pn && Lower.shadowParamSlot props pn == n)

private theorem shadowParamSlot_ne_txPreimage (props : List ANFProperty) (pn : String)
    (hS : Lower.shadowsMutableProp props pn = true) :
    Lower.shadowParamSlot props pn ≠ "txPreimage" := by
  unfold Lower.shadowParamSlot
  simp only [hS, ↓reduceIte]
  intro hEq
  have h1 := congrArg String.toList hEq
  simp [String.toList_append] at h1

private theorem isShadowSlot_txPreimage_false (props : List ANFProperty) (pNames : List String) :
    isShadowSlot props pNames "txPreimage" = false := by
  unfold isShadowSlot
  cases h : pNames.any (fun pn => Lower.shadowsMutableProp props pn && Lower.shadowParamSlot props pn == "txPreimage") with
  | false => rfl
  | true =>
      obtain ⟨pn, _, hP⟩ := List.any_eq_true.mp h
      simp only [Bool.and_eq_true, beq_iff_eq] at hP
      exact absurd hP.2 (shadowParamSlot_ne_txPreimage props pn hP.1)

mutual

/-- Syntactic check that no identifier in `v` collides with a synthetic `__param_<pn>`
shadow slot (trivially true for every Runar contract). -/
def noShadowSlotRefValue (props : List ANFProperty) (pNames : List String) : ANFValue → Bool
  | .loadParam n => !isShadowSlot props pNames n
  | .loadProp _ => true
  | .loadConst (.refAlias r) => !isShadowSlot props pNames r
  | .loadConst _ => true
  | .binOp _ l r _ => !isShadowSlot props pNames l && !isShadowSlot props pNames r
  | .unaryOp _ x _ => !isShadowSlot props pNames x
  | .call _ args => args.all (fun a => !isShadowSlot props pNames a)
  | .methodCall obj _ args => !isShadowSlot props pNames obj && args.all (fun a => !isShadowSlot props pNames a)
  | .ifVal cond thn els _ =>
      !isShadowSlot props pNames cond &&
      noShadowSlotRefBindings props pNames thn &&
      noShadowSlotRefBindings props pNames els
  | .loop _ body iterVar _ _ =>
      !pNames.contains iterVar && !isShadowSlot props pNames iterVar &&
      noShadowSlotRefBindings props pNames body
  | .assert r => !isShadowSlot props pNames r
  | .updateProp _ r => !isShadowSlot props pNames r
  | .getStateScript => true
  | .checkPreimage pre _ _ => !isShadowSlot props pNames pre
  | .deserializeState pre => !isShadowSlot props pNames pre
  | .addOutput sat vals pre =>
      !isShadowSlot props pNames sat &&
      vals.all (fun a => !isShadowSlot props pNames a) &&
      !isShadowSlot props pNames pre
  | .addRawOutput sat scr => !isShadowSlot props pNames sat && !isShadowSlot props pNames scr
  | .addDataOutput sat scr => !isShadowSlot props pNames sat && !isShadowSlot props pNames scr
  | .arrayLiteral es => es.all (fun a => !isShadowSlot props pNames a)
  | .rawScript _ _ _ => true
termination_by v => sizeOf v

def noShadowSlotRefBindings (props : List ANFProperty) (pNames : List String) :
    List ANFBinding → Bool
  | [] => true
  | ⟨_, v, _⟩ :: rest => noShadowSlotRefValue props pNames v && noShadowSlotRefBindings props pNames rest
termination_by bs => sizeOf bs

end

/-- Parameter-environment alpha-renaming relation between original `m` (`s`) and
shadow-renamed `m'` (`s'`). -/
private def ParamsAlphaRel (props : List ANFProperty) (pNames : List String)
    (s s' : ANF.Eval.State) : Prop :=
  s'.props = s.props ∧
  s'.bindings = s.bindings ∧
  s'.outputs = s.outputs ∧
  (∀ pn, pNames.contains pn = true → s'.lookupParam (Lower.shadowParamSlot props pn) = s.lookupParam pn) ∧
  (∀ n, isShadowSlot props pNames n = false → s'.lookupParam n = s.lookupParam n) ∧
  s'.txCtx = s.txCtx ∧
  s'.shadowedIters = s.shadowedIters

private theorem paramsAlphaRel_lookupRef {props : List ANFProperty} {pNames : List String}
    {s s' : ANF.Eval.State} (hRel : ParamsAlphaRel props pNames s s')
    {r : String} (hNo : isShadowSlot props pNames r = false) :
    ANF.Eval.lookupRef s' r = ANF.Eval.lookupRef s r := by
  simp only [ANF.Eval.lookupRef, ANF.Eval.State.resolveRef,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.lookupProp,
    hRel.1, hRel.2.1, hRel.2.2.2.2.1 r hNo, hRel.2.2.2.2.2.2]

private theorem paramsAlphaRel_lookupRefs {props : List ANFProperty} {pNames : List String}
    {s s' : ANF.Eval.State} (hRel : ParamsAlphaRel props pNames s s')
    {rs : List String} (hAll : rs.all (fun a => !isShadowSlot props pNames a) = true) :
    rs.mapM (ANF.Eval.lookupRef s') = rs.mapM (ANF.Eval.lookupRef s) := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
      simp only [List.all_cons, Bool.and_eq_true, Bool.not_eq_true'] at hAll
      simp only [List.mapM_cons, paramsAlphaRel_lookupRef hRel hAll.1, ih hAll.2]

private theorem paramsAlphaRel_addBinding {props : List ANFProperty} {pNames : List String}
    {s s' : ANF.Eval.State} (hRel : ParamsAlphaRel props pNames s s') (bn : String) (v : Value) :
    ParamsAlphaRel props pNames (s.addBinding bn v) (s'.addBinding bn v) := by
  refine ⟨hRel.1, ?_, hRel.2.2.1, hRel.2.2.2.1, hRel.2.2.2.2.1, hRel.2.2.2.2.2.1, ?_⟩
  · simp [ANF.Eval.State.addBinding, hRel.2.1]
  · simp [ANF.Eval.State.addBinding, hRel.2.2.2.2.2.2]

private theorem paramsAlphaRel_pushIter {props : List ANFProperty} {pNames : List String}
    {s s' : ANF.Eval.State} (hRel : ParamsAlphaRel props pNames s s')
    {iterVar : String} (hNotP : pNames.contains iterVar = false)
    (hNotS : isShadowSlot props pNames iterVar = false) (cur : Int) :
    ParamsAlphaRel props pNames (s.enterLoopIter iterVar cur) (s'.enterLoopIter iterVar cur) := by
  refine ⟨hRel.1, hRel.2.1, hRel.2.2.1, ?_, ?_, hRel.2.2.2.2.2.1, ?_⟩
  · intro pn hMem
    have hNe1 : (iterVar == pn) = false := by
      cases hEq : (iterVar == pn) with
      | false => rfl
      | true =>
          have := beq_iff_eq.mp hEq; subst this
          rw [hMem] at hNotP; cases hNotP
    have hNe2 : (iterVar == Lower.shadowParamSlot props pn) = false := by
      cases hEq : (iterVar == Lower.shadowParamSlot props pn) with
      | false => rfl
      | true =>
          have hE := beq_iff_eq.mp hEq
          cases hSh : Lower.shadowsMutableProp props pn with
          | false =>
              simp only [Lower.shadowParamSlot, hSh, Bool.false_eq_true, ↓reduceIte] at hE
              subst hE; rw [hMem] at hNotP; cases hNotP
          | true =>
              have hAny : isShadowSlot props pNames iterVar = true :=
                List.any_eq_true.mpr ⟨pn, List.contains_iff_mem.mp hMem, by simp [hSh, hE]⟩
              rw [hAny] at hNotS; cases hNotS
    simp only [ANF.Eval.State.enterLoopIter, ANF.Eval.State.lookupParam, List.find?_cons, hNe1, hNe2]
    exact hRel.2.2.2.1 pn hMem
  · intro n hNo
    simp only [ANF.Eval.State.enterLoopIter, ANF.Eval.State.lookupParam, List.find?_cons]
    cases (iterVar == n) with
    | true => rfl
    | false => exact hRel.2.2.2.2.1 n hNo
  · simp [ANF.Eval.State.enterLoopIter, hRel.2.2.2.2.2.2]

private theorem find?_filter_ne_sd {α : Type} (p q : α → Bool) :
    ∀ (xs : List α), (∀ x ∈ xs, p x = true → q x = true) →
      (xs.filter q).find? p = xs.find? p
  | [], _ => rfl
  | x :: xs, h => by
      simp only [List.filter_cons, List.find?_cons]
      cases hp : p x with
      | true =>
          have hq : q x = true := h x (List.mem_cons_self ..) hp
          simp [hq, hp]
      | false =>
          cases q x with
          | true => simp [hp, find?_filter_ne_sd p q xs (fun y hy => h y (List.mem_cons_of_mem _ hy))]
          | false => exact find?_filter_ne_sd p q xs (fun y hy => h y (List.mem_cons_of_mem _ hy))

private theorem paramsAlphaRel_stripIter {props : List ANFProperty} {pNames : List String}
    {s s' : ANF.Eval.State} (hRel : ParamsAlphaRel props pNames s s')
    {iterVar : String} (hNotP : pNames.contains iterVar = false)
    (hNotS : isShadowSlot props pNames iterVar = false) :
    ParamsAlphaRel props pNames (s.exitLoopIter iterVar) (s'.exitLoopIter iterVar) := by
  refine ⟨hRel.1, hRel.2.1, hRel.2.2.1, ?_, ?_, hRel.2.2.2.2.2.1, by simp [ANF.Eval.State.exitLoopIter, hRel.2.2.2.2.2.2]⟩
  · intro pn hMem
    have hNe1 : pn ≠ iterVar := by
      intro h; subst h; rw [hMem] at hNotP; cases hNotP
    have hNe2 : Lower.shadowParamSlot props pn ≠ iterVar := by
      intro hE
      cases hSh : Lower.shadowsMutableProp props pn with
      | false =>
          simp only [Lower.shadowParamSlot, hSh, Bool.false_eq_true, ↓reduceIte] at hE
          subst hE; rw [hMem] at hNotP; cases hNotP
      | true =>
          have hAny : isShadowSlot props pNames iterVar = true :=
            List.any_eq_true.mpr ⟨pn, List.contains_iff_mem.mp hMem, by simp [hSh, hE]⟩
          rw [hAny] at hNotS; cases hNotS
    unfold ANF.Eval.State.lookupParam ANF.Eval.State.exitLoopIter
    rw [find?_filter_ne_sd _ _ s'.params (fun kv _ hk => by
          have := beq_iff_eq.mp hk; simp [this, hNe2]),
        find?_filter_ne_sd _ _ s.params (fun kv _ hk => by
          have := beq_iff_eq.mp hk; simp [this, hNe1])]
    exact hRel.2.2.2.1 pn hMem
  · intro n hNo
    unfold ANF.Eval.State.lookupParam ANF.Eval.State.exitLoopIter
    by_cases hEq : n = iterVar
    · subst hEq
      have hNone : ∀ (ps : List (String × Value)),
          (ps.filter (·.fst != n)).find? (·.fst == n) = none := by
        intro ps; induction ps with
        | nil => rfl
        | cons kv rest ih =>
            simp only [List.filter_cons]
            cases hNe : (kv.fst != n) with
            | false => exact ih
            | true =>
                have hBeq : (kv.fst == n) = false := by
                  simp [bne] at hNe; exact beq_false_of_ne hNe
                simp [hBeq, ih]
      rw [hNone, hNone]
    · rw [find?_filter_ne_sd (fun kv : String × Value => kv.fst == n) (fun kv => kv.fst != iterVar) s'.params (fun kv _ hk => by
            have := beq_iff_eq.mp hk; simp [this, hEq]),
          find?_filter_ne_sd (fun kv : String × Value => kv.fst == n) (fun kv => kv.fst != iterVar) s.params (fun kv _ hk => by
            have := beq_iff_eq.mp hk; simp [this, hEq])]
      exact hRel.2.2.2.2.1 n hNo

private theorem evalValuePS_renameShadow_bindCallArgs {props : List ANFProperty} {pNames : List String}
    {s s' : ANF.Eval.State} (hRel : ParamsAlphaRel props pNames s s')
    (args params : List String)
    (hAll : args.all (fun a => !isShadowSlot props pNames a) = true) :
    ANF.Eval.bindCallArgs s' args params = ANF.Eval.bindCallArgs s args params := by
  induction args generalizing params with
  | nil => cases params <;> rfl
  | cons a rest ih =>
      cases params with
      | nil => rfl
      | cons p ps =>
          simp only [List.all_cons, Bool.and_eq_true, Bool.not_eq_true'] at hAll
          unfold ANF.Eval.bindCallArgs
          rw [paramsAlphaRel_lookupRef hRel hAll.1]
          cases ANF.Eval.lookupRef s a with
          | error _ => rfl
          | ok v => simp only [Bind.bind, Except.bind, ih ps hAll.2]

private theorem renameShadowParamsBindings_getLast? (props : List ANFProperty) (pNames : List String) :
    ∀ (bs : List ANFBinding),
      (Lower.renameShadowParamsBindings props pNames bs).getLast?.map (·.name) =
      bs.getLast?.map (·.name)
  | [] => rfl
  | [⟨_, _, _⟩] => rfl
  | ⟨n1, v1, l1⟩ :: ⟨n2, v2, l2⟩ :: rest => by
      have hStep : Lower.renameShadowParamsBindings props pNames (⟨n2, v2, l2⟩ :: rest) =
          ⟨n2, Lower.renameShadowParamsValue props pNames v2, l2⟩ :: Lower.renameShadowParamsBindings props pNames rest := rfl
      have hCons : Lower.renameShadowParamsBindings props pNames (⟨n1, v1, l1⟩ :: ⟨n2, v2, l2⟩ :: rest) =
          ⟨n1, Lower.renameShadowParamsValue props pNames v1, l1⟩ ::
            Lower.renameShadowParamsBindings props pNames (⟨n2, v2, l2⟩ :: rest) := rfl
      rw [hCons, hStep, List.getLast?_cons_cons, List.getLast?_cons_cons, ← hStep]
      exact renameShadowParamsBindings_getLast? props pNames (⟨n2, v2, l2⟩ :: rest)

private theorem serializeStatePropsChecked_eq_of_props_eq {props : List ANFProperty}
    {s s' : ANF.Eval.State} (hP : s'.props = s.props) :
    ANF.Eval.serializeStatePropsChecked props s' = ANF.Eval.serializeStatePropsChecked props s := by
  unfold ANF.Eval.serializeStatePropsChecked
  have hAux : ∀ (ps : List ANFProperty) (acc : ByteArray),
      ANF.Eval.serializeStatePropsChecked.go s' acc ps =
      ANF.Eval.serializeStatePropsChecked.go s acc ps := by
    intro ps; induction ps with
    | nil => intro _; rfl
    | cons p rest ih =>
        intro acc
        unfold ANF.Eval.serializeStatePropsChecked.go
        simp only [ANF.Eval.State.lookupProp, hP]
        cases ANF.Eval.serializeStateFieldChecked p _ with
        | error _ => rfl
        | ok enc => exact ih (acc ++ enc)
  exact hAux (props.filter (fun p => !p.readonly)) ByteArray.empty

private theorem paramsAlphaRel_setProp_fold {props : List ANFProperty} {pNames : List String} :
    ∀ (kvs : List (String × Value)) (s s' : ANF.Eval.State),
      ParamsAlphaRel props pNames s s' →
      ParamsAlphaRel props pNames
        (kvs.foldl (fun st (nm, val) => st.setProp nm val) s)
        (kvs.foldl (fun st (nm, val) => st.setProp nm val) s')
  | [], _, _, hRel => hRel
  | (nm, val) :: rest, s, s', hRel =>
      paramsAlphaRel_setProp_fold rest (s.setProp nm val) (s'.setProp nm val)
        ⟨by simp [ANF.Eval.State.setProp, hRel.1], hRel.2.1, hRel.2.2.1, hRel.2.2.2.1, hRel.2.2.2.2.1, hRel.2.2.2.2.2⟩

mutual

private theorem evalValuePS_renameShadow (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (pNames : List String)
    (s s' : ANF.Eval.State) (v : ANFValue)
    (hRel : ParamsAlphaRel props pNames s s')
    (hNo : noShadowSlotRefValue props pNames v = true) :
    match ANF.Eval.evalValuePSFuel props uc cp fuel methods s v,
          ANF.Eval.evalValuePSFuel props uc cp fuel methods s' (Lower.renameShadowParamsValue props pNames v) with
    | .ok (v1, s1), .ok (v2, s2) => v1 = v2 ∧ ParamsAlphaRel props pNames s1 s2
    | .error _, .error _ => True
    | _, _ => False := by
  cases v with
  | loadParam n =>
      simp only [noShadowSlotRefValue, Bool.not_eq_true'] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      cases hC : pNames.contains n with
      | true =>
          simp only [↓reduceIte, hRel.2.2.2.1 n hC]
          cases s.lookupParam n <;> simp [hRel]
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, hRel.2.2.2.2.1 n hNo]
          cases s.lookupParam n <;> simp [hRel]
  | loadProp n =>
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      simp only [ANF.Eval.State.lookupProp, hRel.1]
      cases s.props.find? (·.fst == n) <;> simp [hRel]
  | loadConst c =>
      cases c with
      | int i => unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; exact ⟨rfl, hRel⟩
      | bool b => unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; exact ⟨rfl, hRel⟩
      | bytes bs => unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; exact ⟨rfl, hRel⟩
      | thisRef => unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; exact ⟨rfl, hRel⟩
      | refAlias r =>
          simp only [noShadowSlotRefValue, Bool.not_eq_true'] at hNo
          unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
          rw [paramsAlphaRel_lookupRef hRel hNo]
          cases ANF.Eval.lookupRef s r with
          | error _ => trivial
          | ok vr => exact ⟨rfl, hRel⟩
  | binOp op l r rt =>
      simp only [noShadowSlotRefValue, Bool.and_eq_true, Bool.not_eq_true'] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRef hRel hNo.1, paramsAlphaRel_lookupRef hRel hNo.2]
      cases ANF.Eval.lookupRef s l with
      | error _ => trivial
      | ok vl =>
          cases ANF.Eval.lookupRef s r with
          | error _ => trivial
          | ok vr =>
              simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]
              cases ANF.Eval.evalBinOp op vl vr rt <;> simp [hRel]
  | unaryOp op x rt =>
      simp only [noShadowSlotRefValue, Bool.not_eq_true'] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRef hRel hNo]
      cases ANF.Eval.lookupRef s x with
      | error _ => trivial
      | ok vx =>
          simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]
          cases ANF.Eval.evalUnaryOpStateful op vx rt <;> simp [hRel]
  | call fn args =>
      simp only [noShadowSlotRefValue] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRefs hRel hNo]
      cases args.mapM (ANF.Eval.lookupRef s) with
      | error _ => trivial
      | ok vals =>
          simp only [Bind.bind, Except.bind, hRel.2.2.2.2.2.1]
          cases ANF.Eval.callBuiltinStateful? cp fn vals s.txCtx (props.any (fun p => !p.readonly)) with
          | error _ => trivial
          | ok opt => cases opt <;> simp [Pure.pure, Except.pure, hRel]
  | methodCall obj mName args =>
      simp only [noShadowSlotRefValue, Bool.and_eq_true, Bool.not_eq_true'] at hNo
      cases fuel with
      | zero => unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel; trivial
      | succ fuel' =>
          unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel
          cases hM : ANF.Eval.lookupMethod methods mName with
          | none => trivial
          | some cm =>
              simp only [evalValuePS_renameShadow_bindCallArgs hRel args _ hNo.2]
              cases hBA : ANF.Eval.bindCallArgs s args (cm.params.map (·.name)) with
              | error _ => trivial
              | ok argPairs =>
                  have hPre : s'.lookupParam "txPreimage" = s.lookupParam "txPreimage" :=
                    hRel.2.2.2.2.1 "txPreimage" (isShadowSlot_txPreimage_false props pNames)
                  simp only [Bind.bind, Except.bind, hRel.1, hRel.2.2.1, hRel.2.2.2.2.2.1, hPre]
                  cases hEv : ANF.Eval.evalBindingsPSFuel props uc cp fuel' methods _ cm.body with
                  | error _ => trivial
                  | ok cOut =>
                      dsimp only [Bind.bind, Except.bind]
                      cases hGL : cm.body.getLast? with
                      | none => trivial
                      | some lastB =>
                          cases hLB : cOut.lookupBinding lastB.name with
                          | none => simp only [hLB]
                          | some vRes =>
                              simp only [hLB]
                              dsimp only [Pure.pure, Except.pure]
                              exact ⟨rfl, rfl, hRel.2.1, rfl, hRel.2.2.2.1, hRel.2.2.2.2.1, rfl, hRel.2.2.2.2.2.2⟩
  | ifVal cond thn els results =>
      simp only [noShadowSlotRefValue, Bool.and_eq_true, Bool.not_eq_true'] at hNo
      obtain ⟨⟨hNoC, hNoT⟩, hNoE⟩ := hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel
      rw [paramsAlphaRel_lookupRef hRel hNoC]
      cases ANF.Eval.lookupRef s cond with
      | error _ => trivial
      | ok vc =>
          simp only [Bind.bind, Except.bind]
          cases vc with
          | vBigint _ | vBytes _ | vOpaque _ | vThis => trivial
          | vBool b =>
              cases b with
              | true =>
                  have hIH := evalBindingsPS_renameShadow props uc cp fuel methods pNames s s' thn hRel hNoT
                  cases h1 : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s thn with
                  | error _ =>
                      cases h2 : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s' (Lower.renameShadowParamsBindings props pNames thn) with
                      | error _ => simp
                      | ok _ => simp [h1, h2] at hIH
                  | ok s1 =>
                      cases h2 : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s' (Lower.renameShadowParamsBindings props pNames thn) with
                      | error _ => simp [h1, h2] at hIH
                      | ok s2 =>
                          simp only [h1, h2] at hIH
                          simp only [Pure.pure, Except.pure]
                          have hGL := renameShadowParamsBindings_getLast? props pNames thn
                          cases hGT : thn.getLast? <;> cases hGT' : (Lower.renameShadowParamsBindings props pNames thn).getLast? <;>
                            simp only [hGT, hGT', Option.map_none, Option.map_some, reduceCtorEq, Option.some.injEq] at hGL
                          · exact ⟨rfl, hIH⟩
                          · simp only [ANF.Eval.State.lookupBinding, hIH.2.1, hGL]
                            cases s1.bindings.find? _ <;> exact ⟨rfl, hIH⟩
              | false =>
                  have hIH := evalBindingsPS_renameShadow props uc cp fuel methods pNames s s' els hRel hNoE
                  cases h1 : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s els with
                  | error _ =>
                      cases h2 : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s' (Lower.renameShadowParamsBindings props pNames els) with
                      | error _ => simp
                      | ok _ => simp [h1, h2] at hIH
                  | ok s1 =>
                      cases h2 : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s' (Lower.renameShadowParamsBindings props pNames els) with
                      | error _ => simp [h1, h2] at hIH
                      | ok s2 =>
                          simp only [h1, h2] at hIH
                          simp only [Pure.pure, Except.pure]
                          have hGL := renameShadowParamsBindings_getLast? props pNames els
                          cases hGE : els.getLast? <;> cases hGE' : (Lower.renameShadowParamsBindings props pNames els).getLast? <;>
                            simp only [hGE, hGE', Option.map_none, Option.map_some, reduceCtorEq, Option.some.injEq] at hGL
                          · exact ⟨rfl, hIH⟩
                          · simp only [ANF.Eval.State.lookupBinding, hIH.2.1, hGL]
                            cases s1.bindings.find? _ <;> exact ⟨rfl, hIH⟩
  | loop count body iterVar start step =>
      simp only [noShadowSlotRefValue, Bool.and_eq_true, Bool.not_eq_true'] at hNo
      obtain ⟨⟨hNotP, hNotS⟩, hNoB⟩ := hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel
      have hIH := runLoopPS_renameShadow props uc cp fuel methods pNames iterVar body hNotP hNotS hNoB count s s' start step hRel
      cases h1 : ANF.Eval.runLoopPSFuel props uc cp fuel methods iterVar body count s start step <;>
      cases h2 : ANF.Eval.runLoopPSFuel props uc cp fuel methods iterVar (Lower.renameShadowParamsBindings props pNames body) count s' start step <;>
      simp only [h1, h2, Bind.bind, Except.bind, Pure.pure, Except.pure] at hIH ⊢
      all_goals first | trivial | exact False.elim hIH | exact ⟨rfl, hIH⟩
  | assert r =>
      simp only [noShadowSlotRefValue, Bool.not_eq_true'] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRef hRel hNo]
      cases ANF.Eval.lookupRef s r with
      | error _ => trivial
      | ok vr =>
          simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]
          cases vr with | vBool b => cases b <;> simp [hRel] | _ => trivial
  | updateProp pn r =>
      simp only [noShadowSlotRefValue, Bool.not_eq_true'] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRef hRel hNo]
      cases ANF.Eval.lookupRef s r with
      | error _ => trivial
      | ok vr =>
          dsimp only [Bind.bind, Except.bind, Pure.pure, Except.pure]
          exact ⟨rfl, by simp [ANF.Eval.State.setProp, hRel.1], hRel.2.1, hRel.2.2.1, hRel.2.2.2.1, hRel.2.2.2.2.1, hRel.2.2.2.2.2⟩
  | getStateScript =>
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [serializeStatePropsChecked_eq_of_props_eq hRel.1]
      cases ANF.Eval.serializeStatePropsChecked props s <;> simp [Bind.bind, Except.bind, hRel]
  | checkPreimage pre flag bv =>
      simp only [noShadowSlotRefValue, Bool.not_eq_true'] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRef hRel hNo]
      cases ANF.Eval.lookupRef s pre with
      | error _ => trivial
      | ok vp =>
          dsimp only [Bind.bind, Except.bind]
          cases vp.asBytes? with
          | none => trivial
          | some bs =>
              rw [hRel.2.2.2.2.2.1]
              cases hCP : ANF.Eval.Crypto.checkPreimageTx s.txCtx bs with
              | false => simp [hCP, hRel]
              | true =>
                  simp only [hCP, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                  cases uc with
                  | false => simp [hRel]
                  | true =>
                      simp only [↓reduceIte]
                      cases hAuth : ANF.Eval.authCodePartChecked props bs cp with
                      | error _ => simp
                      | ok _ => simp [hRel]
  | deserializeState pre =>
      simp only [noShadowSlotRefValue, Bool.not_eq_true'] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRef hRel hNo]
      cases ANF.Eval.lookupRef s pre with
      | error _ => trivial
      | ok vp =>
          dsimp only [Bind.bind, Except.bind]
          cases vp.asBytes? with
          | none => trivial
          | some bs =>
              dsimp only
              cases hDec : ANF.Eval.deserializeStateChecked props uc cp bs with
              | error _ => trivial
              | ok decoded =>
                  dsimp only [Bind.bind, Except.bind]
                  exact ⟨rfl, paramsAlphaRel_setProp_fold decoded s s' hRel⟩
  | addOutput sat vals pre =>
      simp only [noShadowSlotRefValue, Bool.and_eq_true, Bool.not_eq_true'] at hNo
      obtain ⟨⟨hNoSat, hNoVals⟩, hNoPre⟩ := hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRef hRel hNoSat, paramsAlphaRel_lookupRefs hRel hNoVals]
      cases ANF.Eval.lookupRef s sat with
      | error _ => trivial
      | ok vs =>
          dsimp only [Bind.bind, Except.bind]
          cases vals.mapM (ANF.Eval.lookupRef s) with
          | error _ => trivial
          | ok valList =>
              dsimp only [Bind.bind, Except.bind]
              cases ANF.Eval.valueAsNum? vs with
              | none => trivial
              | some satI =>
                  dsimp only
                  cases hSer : ANF.Eval.serializeAddOutputValsChecked valList (props.filter (fun p => !p.readonly)) ByteArray.empty with
                  | error _ => trivial
                  | ok stateBytes =>
                      dsimp only [Bind.bind, Except.bind]
                      cases hOut : ANF.Eval.computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly)) with
                      | error _ => trivial
                      | ok outBytes =>
                          dsimp only [Bind.bind, Except.bind]
                          exact ⟨rfl, hRel.1, hRel.2.1, by simp [hRel.2.2.1], hRel.2.2.2.1, hRel.2.2.2.2.1, hRel.2.2.2.2.2⟩
  | addRawOutput sat scr =>
      simp only [noShadowSlotRefValue, Bool.and_eq_true, Bool.not_eq_true'] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRef hRel hNo.1, paramsAlphaRel_lookupRef hRel hNo.2]
      cases ANF.Eval.lookupRef s sat with
      | error _ => trivial
      | ok vSat =>
          dsimp only [Bind.bind, Except.bind]
          cases ANF.Eval.lookupRef s scr with
          | error _ => trivial
          | ok vScr =>
              dsimp only [Bind.bind, Except.bind]
              cases ANF.Eval.valueAsNum? vSat with
              | none => trivial
              | some satI =>
                  cases ANF.Eval.valueAsBytesNum? vScr with
                  | none => trivial
                  | some scrBytes =>
                      dsimp only
                      cases hOut : ANF.Eval.buildRawOutputChecked satI scrBytes with
                      | error _ => trivial
                      | ok outBytes =>
                          dsimp only [Bind.bind, Except.bind]
                          exact ⟨rfl, hRel.1, hRel.2.1, by simp [hRel.2.2.1], hRel.2.2.2.1, hRel.2.2.2.2.1, hRel.2.2.2.2.2⟩
  | addDataOutput sat scr =>
      simp only [noShadowSlotRefValue, Bool.and_eq_true, Bool.not_eq_true'] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      rw [paramsAlphaRel_lookupRef hRel hNo.1, paramsAlphaRel_lookupRef hRel hNo.2]
      cases ANF.Eval.lookupRef s sat with
      | error _ => trivial
      | ok vSat =>
          dsimp only [Bind.bind, Except.bind]
          cases ANF.Eval.lookupRef s scr with
          | error _ => trivial
          | ok vScr =>
              dsimp only [Bind.bind, Except.bind]
              cases ANF.Eval.valueAsNum? vSat with
              | none => trivial
              | some satI =>
                  cases ANF.Eval.valueAsBytesNum? vScr with
                  | none => trivial
                  | some scrBytes =>
                      dsimp only
                      cases hOut : ANF.Eval.buildRawOutputChecked satI scrBytes with
                      | error _ => trivial
                      | ok outBytes =>
                          dsimp only [Bind.bind, Except.bind]
                          exact ⟨rfl, hRel.1, hRel.2.1, by simp [hRel.2.2.1], hRel.2.2.2.1, hRel.2.2.2.2.1, hRel.2.2.2.2.2⟩
  | arrayLiteral es =>
      simp only [noShadowSlotRefValue] at hNo
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall ANF.Eval.evalValueP
      rw [paramsAlphaRel_lookupRefs hRel hNo]
      cases es.mapM (ANF.Eval.lookupRef s) with
      | error _ => trivial
      | ok vals =>
          dsimp only [Bind.bind, Except.bind]
          have hAux : ∀ o : Option (List ByteArray),
              match ((match o with
                     | some bs => Except.ok (Value.vOpaque (ANF.Eval.encodeByteList bs), s)
                     | none => Except.ok (Value.vOpaque ByteArray.empty, s)) : EvalResult (Value × ANF.Eval.State)),
                    ((match o with
                     | some bs => Except.ok (Value.vOpaque (ANF.Eval.encodeByteList bs), s')
                     | none => Except.ok (Value.vOpaque ByteArray.empty, s')) : EvalResult (Value × ANF.Eval.State)) with
              | .ok (v1, s1), .ok (v2, s2) => v1 = v2 ∧ ParamsAlphaRel props pNames s1 s2
              | .error _, .error _ => True
              | _, _ => False := fun o => (by cases o <;> exact ⟨rfl, hRel⟩)
          exact hAux _
  | rawScript bytes _ _ =>
      unfold Lower.renameShadowParamsValue ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall
      exact ⟨rfl, hRel⟩
termination_by (sizeOf v, 0)

private theorem evalBindingsPS_renameShadow (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (pNames : List String)
    (s s' : ANF.Eval.State) (bs : List ANFBinding)
    (hRel : ParamsAlphaRel props pNames s s')
    (hNo : noShadowSlotRefBindings props pNames bs = true) :
    match ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s bs,
          ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s' (Lower.renameShadowParamsBindings props pNames bs) with
    | .ok s1, .ok s2 => ParamsAlphaRel props pNames s1 s2
    | .error _, .error _ => True
    | _, _ => False := by
  match bs with
  | [] =>
      unfold Lower.renameShadowParamsBindings
      rw [ANF.Eval.evalBindingsPSFuel.eq_1, ANF.Eval.evalBindingsPSFuel.eq_1]
      exact hRel
  | ⟨bn, bv, bl⟩ :: rest =>
      simp only [noShadowSlotRefBindings, Bool.and_eq_true] at hNo
      unfold Lower.renameShadowParamsBindings
      rw [ANF.Eval.evalBindingsPSFuel.eq_2, ANF.Eval.evalBindingsPSFuel.eq_2]
      have hV := evalValuePS_renameShadow props uc cp fuel methods pNames s s' bv hRel hNo.1
      cases h1 : ANF.Eval.evalValuePSFuel props uc cp fuel methods s bv with
      | error _ =>
          cases h2 : ANF.Eval.evalValuePSFuel props uc cp fuel methods s' (Lower.renameShadowParamsValue props pNames bv) with
          | error _ => simp [Bind.bind, Except.bind]
          | ok _ => simp [h1, h2] at hV
      | ok p1 =>
          cases h2 : ANF.Eval.evalValuePSFuel props uc cp fuel methods s' (Lower.renameShadowParamsValue props pNames bv) with
          | error _ => simp [h1, h2] at hV
          | ok p2 =>
              simp only [h1, h2] at hV
              rcases p1 with ⟨v1, s1⟩; rcases p2 with ⟨v2, s2⟩
              obtain ⟨rfl, hRel1⟩ := hV
              dsimp only [Bind.bind, Except.bind]
              exact evalBindingsPS_renameShadow props uc cp fuel methods pNames
                (s1.addBinding bn v1) (s2.addBinding bn v1) rest
                (paramsAlphaRel_addBinding hRel1 bn v1) hNo.2
termination_by (sizeOf bs, 0)

private theorem runLoopPS_renameShadow (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (pNames : List String) (iterVar : String) (body : List ANFBinding)
    (hNotP : pNames.contains iterVar = false)
    (hNotS : isShadowSlot props pNames iterVar = false)
    (hNoB : noShadowSlotRefBindings props pNames body = true)
    (rem : Nat) (s s' : ANF.Eval.State) (cur step : Int)
    (hRel : ParamsAlphaRel props pNames s s') :
    match ANF.Eval.runLoopPSFuel props uc cp fuel methods iterVar body rem s cur step,
          ANF.Eval.runLoopPSFuel props uc cp fuel methods iterVar (Lower.renameShadowParamsBindings props pNames body) rem s' cur step with
    | .ok s1, .ok s2 => ParamsAlphaRel props pNames s1 s2
    | .error _, .error _ => True
    | _, _ => False := by
  cases rem with
  | zero =>
      unfold ANF.Eval.runLoopPSFuel
      exact hRel
  | succ rem' =>
      unfold ANF.Eval.runLoopPSFuel
      have hRelIn := paramsAlphaRel_pushIter hRel hNotP hNotS cur
      have hB := evalBindingsPS_renameShadow props uc cp fuel methods pNames _ _ body hRelIn hNoB
      cases h1 : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods (s.enterLoopIter iterVar cur) body <;>
      cases h2 : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods (s'.enterLoopIter iterVar cur) (Lower.renameShadowParamsBindings props pNames body) <;>
      simp only [h1, h2, Bind.bind, Except.bind] at hB ⊢
      all_goals first | trivial | exact False.elim hB |
        exact runLoopPS_renameShadow props uc cp fuel methods pNames iterVar body hNotP hNotS hNoB rem' _ _ (cur + step) step
          (paramsAlphaRel_stripIter hB hNotP hNotS)
termination_by (sizeOf body, rem + 1)

end

private def prependShadowParams (props : List ANFProperty) (pNames : List String)
    (s : ANF.Eval.State) : ANF.Eval.State :=
  { s with params :=
      pNames.filterMap (fun pn =>
        if Lower.shadowsMutableProp props pn then
          (s.lookupParam pn).map (Lower.shadowParamSlot props pn, ·)
        else none) ++ s.params }

private theorem find?_append_filterMap_shadow (props : List ANFProperty)
    (ps : List String) (s : ANF.Eval.State) (hDist : ps.Nodup)
    (hBound : ∀ pn ∈ ps, (s.lookupParam pn).isSome = true) :
    (∀ pn ∈ ps, Lower.shadowsMutableProp props pn = true →
      (prependShadowParams props ps s).lookupParam (Lower.shadowParamSlot props pn) = s.lookupParam pn) ∧
    (∀ n, isShadowSlot props ps n = false →
      (prependShadowParams props ps s).lookupParam n = s.lookupParam n) := by
  have hAux : ∀ (xs : List String), xs.Nodup → (∀ pn ∈ xs, (s.lookupParam pn).isSome = true) →
      let pref := xs.filterMap (fun pn =>
        if Lower.shadowsMutableProp props pn then
          (s.lookupParam pn).map (Lower.shadowParamSlot props pn, ·)
        else none)
      (∀ pn ∈ xs, Lower.shadowsMutableProp props pn = true →
        (pref ++ s.params).find? (·.fst == Lower.shadowParamSlot props pn) =
          (s.lookupParam pn).map (Lower.shadowParamSlot props pn, ·)) ∧
      (∀ n, xs.any (fun pn => Lower.shadowsMutableProp props pn && Lower.shadowParamSlot props pn == n) = false →
        (pref ++ s.params).find? (·.fst == n) = s.params.find? (·.fst == n)) := by
    intro xs; induction xs with
    | nil =>
        intro _ _
        constructor
        · intro _ h; cases h
        · intro _ _; rfl
    | cons x rest ih =>
        intro hNd hB
        rw [List.nodup_cons] at hNd
        obtain ⟨hIH1, hIH2⟩ := ih hNd.2 (fun pn hp => hB pn (List.mem_cons_of_mem x hp))
        have hBx := hB x (List.mem_cons_self ..)
        constructor
        · intro pn hp hSh
          rcases List.mem_cons.mp hp with rfl | hpR
          · cases hLx : s.lookupParam pn with
            | none => simp [hLx] at hBx
            | some vx => simp [hSh, hLx]
          · have hNe : x ≠ pn := fun hEq => hNd.1 (hEq ▸ hpR)
            cases hShX : Lower.shadowsMutableProp props x with
            | false =>
                simp only [List.filterMap_cons, hShX, Bool.false_eq_true, ↓reduceIte]
                exact hIH1 pn hpR hSh
            | true =>
                cases hLx : s.lookupParam x with
                | none => simp [hLx] at hBx
                | some vx =>
                    have hSlotNe : Lower.shadowParamSlot props x ≠ Lower.shadowParamSlot props pn := by
                      simp only [Lower.shadowParamSlot, hShX, hSh, ↓reduceIte]
                      intro hE
                      have hS : x = pn := by
                        have hL := congrArg String.toList hE
                        simp [String.toList_append] at hL
                        exact String.ext hL
                      exact hNe hS
                    simp only [List.filterMap_cons, hShX, ↓reduceIte, hLx, Option.map_some, List.cons_append,
                      List.find?_cons, beq_false_of_ne hSlotNe]
                    exact hIH1 pn hpR hSh
        · intro n hAny
          simp only [List.any_cons, Bool.or_eq_false_iff] at hAny
          cases hShX : Lower.shadowsMutableProp props x with
          | false =>
              simp only [List.filterMap_cons, hShX, Bool.false_eq_true, ↓reduceIte]
              exact hIH2 n hAny.2
          | true =>
              have hBeqF : (Lower.shadowParamSlot props x == n) = false := by
                simpa [hShX] using hAny.1
              cases hLx : s.lookupParam x with
              | none => simp [hLx] at hBx
              | some vx =>
                  simp only [List.filterMap_cons, hShX, ↓reduceIte, hLx, Option.map_some, List.cons_append,
                    List.find?_cons, hBeqF]
                  exact hIH2 n hAny.2
  obtain ⟨h1, h2⟩ := hAux ps hDist hBound
  refine ⟨?_, ?_⟩
  · intro pn hp hSh
    have h1' := congrArg (Option.map Prod.snd) (h1 pn hp hSh)
    simpa [prependShadowParams, ANF.Eval.State.lookupParam] using h1'
  · intro n hNo
    have h2' := congrArg (Option.map Prod.snd) (h2 n hNo)
    simpa [prependShadowParams, ANF.Eval.State.lookupParam] using h2'

/-! ## 6. Decidable Stateful Method Checker & End-to-End Gate (`compSimStatefulVerifiedB`) -/

/-- Body-checking core of `checkStatefulMethod`, parameterized on the already-parsed
`StatefulBodySplit`. -/
def checkStatefulMethodBody (p : ANFProgram) (m : ANFMethod) (sp : StatefulBodySplit) :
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
  let st0 : SCheckState :=
    { sm := statefulInitialMap m usesCode
      tags := statefulInitialTags m usesCode
      untouched := p.properties.map (·.name)
      γB := []
      γProp := []
      localBindings := topLocal }
  -- 1. Check `preBs` (bindings before `check_preimage`).
  let st1 ← checkStatefulBindings p.methods p.properties usesCode Γ0 Lower.defaultInlineBudget
    0 lu [] bodyConstInts false bodyArrayElems st0 sp.preBs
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
      -- 3. Check `postBs` (body between `assert(check_preimage)` and terminal `assert`).
      let idxPost := idxCP + 2
      let st3 ← checkStatefulBindings p.methods p.properties usesCode Γ0 Lower.defaultInlineBudget
        idxPost lu [] bodyConstInts false bodyArrayElems st2 sp.postBs
      -- 4. Check terminal `assert sp.termRef`.
      let idxTerm := idxPost + sp.postBs.length
      let dTerm ← st3.sm.depth? sp.termRef
      match lookupType st3.γB sp.termRef with
      | some .tBool =>
          if st3.tags[dTerm]? != some .bind then none
          -- 5. Compute structured pre-blob and post-blob ops.
          let (preBsOps, _) := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
            0 lu [] st0.localBindings bodyConstInts st0.sm sp.preBs [] false bodyArrayElems
          let preBsS ← structureFlatIfs preBsOps
          let s0 : List StackOp := if usesCode then [] else [.opcode "OP_CODESEPARATOR"]
          let rawPreS := preBsS ++ s0 ++ s1
          let (postBsOps, _) := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
            idxPost lu [] st2.localBindings bodyConstInts st2.sm sp.postBs [] false bodyArrayElems
          let postBsS ← structureFlatIfs postBsOps
          let sAuthS : List StackOp :=
            if usesCode then emitCodePartAuthenticationStruct sm1 p.properties else []
          let (loadTermOps, smTerm1) := Lower.loadRefLive st3.sm sp.termRef idxTerm lu []
          let nipOps := List.replicate (smTerm1.popN 1).length StackOp.nip
          let rawTailS := postBsS ++ loadTermOps ++ nipOps
          let initTypes := statefulInitialTypes Γ0 usesCode
          some (rawPreS, sAuthS, rawTailS, initTypes)
      | _ => none
  | _ => none

/-- Decidable check of the body structure & typing for a single-`check_preimage`
stateful public method `m`. Supports both direct lowering and N-007 parameter-shadow
alpha-renaming (`Lower.shadowRenameMethod`). -/
def checkStatefulMethod (p : ANFProgram) (m : ANFMethod) :
    Option (StatefulBodySplit × List StackOp × List StackOp × List StackOp × List ValType) :=
  match splitStatefulBody m.body with
  | none => none
  | some sp =>
      let isShad := Lower.bindingsUseDeserializeState m.body &&
        m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name)
      if !isShad then
        match checkStatefulMethodBody p m sp with
        | none => none
        | some (rawPreS, sAuthS, rawTailS, initTypes) =>
            some (sp, rawPreS, sAuthS, rawTailS, initTypes)
      else
        let pNames := m.params.map (·.name)
        let m' := Lower.shadowRenameMethod p.properties m
        if !(distinctNamesS pNames) then none
        else if !(noShadowSlotRefBindings p.properties pNames m.body) then none
        else if methodUsesCodePart p.methods p.properties m' != methodUsesCodePart p.methods p.properties m then none
        else
          match splitStatefulBody m'.body with
          | none => none
          | some sp' =>
              if sp'.flag != sp.flag || sp'.bv != sp.bv then none
              else
                match checkStatefulMethodBody p m' sp' with
                | none => none
                | some (rawPreS, sAuthS, rawTailS, initTypes) =>
                    some (sp, rawPreS, sAuthS, rawTailS, initTypes)

/-- Factored peephole, emit, and canonicalization check on already-peepholed `finalOps`. -/
def checkStatefulMethodFullOps (finalOps : List StackOp) (sp : StatefulBodySplit)
    (rawPreS sAuthS rawTailS : List StackOp) (initTypes : List ValType) : Bool :=
  let blob := Lower.checkPreimageBindingBytesFor sp.flag sp.bv
  match splitAtRawBytes finalOps with
  | none => false
  | some (peepPre, blob', peepPost) =>
      if !(blob'.data == blob.data) then false
      else
        match structureFlatIfs peepPre, structureFlatIfs peepPost,
              checkStackTypesIf rawPreS (initTypes, []) with
        | some peepPreS, some peepPostS, some (.tBytes :: midTail, []) =>
            let midTypes := .tBytes :: midTail
            let authPreservesMid : Bool :=
              match checkStackTypesIf sAuthS (midTypes, []) with
              | some (midTypes', []) => midTypes' == midTypes
              | _ => false
            let prePeepOK :=
              stackOpsEqS peepPreS rawPreS ||
              (stackOpsEqS peepPreS (Pipeline.peepholeMethodOps rawPreS) &&
               peepholeIfTypesOK rawPreS initTypes)
            let optAuth := Pipeline.peepholeMethodOps sAuthS
            let optTail := Pipeline.peepholeMethodOps rawTailS
            let authOK := peepholeIfTypesOK sAuthS midTypes
            let tailOK := peepholeIfTypesOK rawTailS midTail
            let postPeepOK :=
              stackOpsEqS peepPostS (sAuthS ++ [.opcode "OP_VERIFY"] ++ rawTailS) ||
              (stackOpsEqS peepPostS (sAuthS ++ [.opcode "OP_VERIFY"] ++ optTail) && tailOK) ||
              (stackOpsEqS peepPostS (optAuth ++ [.opcode "OP_VERIFY"] ++ rawTailS) && authOK) ||
              (stackOpsEqS peepPostS (optAuth ++ [.opcode "OP_VERIFY"] ++ optTail) && authOK && tailOK)
            let preFold := foldPushRollPick peepPreS
            let postFold := foldPushRollPick peepPostS
            authPreservesMid && prePeepOK && postPeepOK &&
            compEmittableOpsExt preFold &&
            compEmittableOpsExt postFold &&
            checkCanonPre preFold initTypes.length &&
            checkCanonMethod postFold midTypes.length
        | _, _, _ => false

/-- Decidable full verification check for a single public stateful method `m`
within `p` with arbitrary-depth (`≤ defaultInlineBudget`) chained private helpers. -/
def checkStatefulMethodFullFuel (p : ANFProgram) (m : ANFMethod) : Bool :=
  match checkStatefulMethod p m with
  | none => false
  | some (sp, rawPreS, sAuthS, rawTailS, initTypes) =>
      let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
      let finalOps := Pipeline.peepholeMethodOps loweredOps
      checkStatefulMethodFullOps finalOps sp rawPreS sAuthS rawTailS initTypes

/-- Decidable full verification check for a single public stateful method `m`
within `p` (depth-1 `evalBindingsPS` compatibility wrapper). -/
def checkStatefulMethodFull (p : ANFProgram) (m : ANFMethod) : Bool :=
  ANF.Eval.callDepth1Bindings p.methods m.body &&
  checkStatefulMethodFullFuel p m

/-- **Decidable Wave 3a static verification gate for single-method stateful contracts.**

Returns `true` when `p` is a well-formed single-public-method stateful contract
passing `checkStatefulMethodFull`. -/
def compSimStatefulVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] => checkStatefulMethodFull p m
  | _ => false

/-- **Decidable Wave 8 static verification gate for single-method stateful contracts
with arbitrary-depth chained private helpers (`evalBindingsPSFuel`).** -/
def compSimStatefulFuelVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] => checkStatefulMethodFullFuel p m
  | _ => false

/-! ## 7. Headline Wave 3a Theorem (`compileSafe_compSim_stateful_acceptAgrees`) -/

private theorem runOps_postSplit_eq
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

private theorem length_of_stackMatchesTypes :
    ∀ {vs : List Value} {ts : List ValType},
      StackMatchesTypes vs ts → vs.length = ts.length
  | [], [], _ => rfl
  | [], _ :: _, h => False.elim h
  | _ :: _, [], h => False.elim h
  | _ :: _, _ :: _, ⟨_, h⟩ => congrArg Nat.succ (length_of_stackMatchesTypes h)

private theorem dropLast_append_singleton {α : Type} : ∀ (xs : List α) (x : α),
    (xs ++ [x]).dropLast = xs
  | [], _ => rfl
  | [_], _ => rfl
  | a :: b :: xs, x => by
      simp only [List.cons_append, List.dropLast]
      exact congrArg (a :: ·) (dropLast_append_singleton (b :: xs) x)

/-- Every method passing `checkStatefulMethodFullFuel` is non-constructor. -/
theorem checkStatefulMethodFullFuel_name_ne_constructor {p : ANFProgram} {m : ANFMethod}
    (h : checkStatefulMethodFullFuel p m = true) : m.name ≠ "constructor" := by
  intro heq
  unfold checkStatefulMethodFullFuel at h
  cases hM : checkStatefulMethod p m with
  | none => simp [hM] at h
  | some _ =>
      unfold checkStatefulMethod at hM
      cases hSp : splitStatefulBody m.body with
      | none => simp [hSp] at hM
      | some sp =>
          simp only [hSp] at hM
          split at hM
          · unfold checkStatefulMethodBody at hM; simp [heq] at hM
          · split at hM
            · simp at hM
            · split at hM
              · simp at hM
              · split at hM
                · simp at hM
                · cases hSp' : splitStatefulBody (Lower.shadowRenameMethod p.properties m).body with
                  | none => simp [hSp'] at hM
                  | some sp' =>
                      simp only [hSp'] at hM
                      split at hM
                      · simp at hM
                      · unfold checkStatefulMethodBody at hM
                        rw [Lower.shadowRenameMethod_name] at hM
                        simp [heq] at hM

/-- Every method passing `checkStatefulMethodFull` is non-constructor. -/
theorem checkStatefulMethodFull_name_ne_constructor {p : ANFProgram} {m : ANFMethod}
    (h : checkStatefulMethodFull p m = true) : m.name ≠ "constructor" := by
  unfold checkStatefulMethodFull at h
  simp only [Bool.and_eq_true] at h
  exact checkStatefulMethodFullFuel_name_ne_constructor h.2

/-- The `StatefulBodySplit` returned by `checkStatefulMethod` always equals the
split from `splitStatefulBody`. -/
theorem checkStatefulMethod_split_eq {p : ANFProgram} {m : ANFMethod}
    {sp sp' : StatefulBodySplit} {rawPreS sAuthS rawTailS : List StackOp} {initTypes : List ValType}
    (hChk : checkStatefulMethod p m = some (sp', rawPreS, sAuthS, rawTailS, initTypes))
    (hSplit : splitStatefulBody m.body = some sp) :
    sp' = sp := by
  unfold checkStatefulMethod at hChk
  rw [hSplit] at hChk
  dsimp only at hChk
  split at hChk
  · cases hB : checkStatefulMethodBody p m sp with
    | none => simp [hB] at hChk
    | some q =>
        rcases q with ⟨a, b, c, d⟩
        simp only [hB, Option.some.injEq, Prod.mk.injEq] at hChk
        exact hChk.1.symm
  · split at hChk
    · simp at hChk
    · split at hChk
      · simp at hChk
      · split at hChk
        · simp at hChk
        · cases hSp' : splitStatefulBody (Lower.shadowRenameMethod p.properties m).body with
          | none => simp [hSp'] at hChk
          | some sp2 =>
              simp only [hSp'] at hChk
              split at hChk
              · simp at hChk
              · cases hB : checkStatefulMethodBody p (Lower.shadowRenameMethod p.properties m) sp2 with
                | none => simp [hB] at hChk
                | some q =>
                    rcases q with ⟨a, b, c, d⟩
                    simp only [hB, Option.some.injEq, Prod.mk.injEq] at hChk
                    exact hChk.1.symm

/-- Body-level stateful simulation theorem parameterized on already-peepholed `finalOps`,
reused for both direct methods and N-007 shadow-renamed methods. -/
private theorem statefulMethod_body_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray)
    (sp : StatefulBodySplit) (decoded : List StackOp)
    (finalOps rawPreS sAuthS0 rawTailS0 : List StackOp) (initTypes : List ValType)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hChkM : checkStatefulMethodBody p m sp = some (rawPreS, sAuthS0, rawTailS0, initTypes))
    (hVer : checkStatefulMethodFullOps finalOps sp rawPreS sAuthS0 rawTailS0 initTypes = true)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hPushTx : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag sp.bv) decoded)
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel p.properties (methodUsesCodePart p.methods p.properties m)
        codePart Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) := by
  -- 1. Unpack `checkStatefulMethodBody p m sp = some (rawPreS, sAuthS0, rawTailS0, initTypes)`.
  unfold checkStatefulMethodFullOps at hVer
  unfold checkStatefulMethodBody at hChkM
  simp only [Bind.bind, Option.bind] at hChkM
  cases hCtor : (m.name == "constructor") with
  | true => simp [hCtor] at hChkM
  | false =>
      simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hChkM
      cases hDistP : distinctNamesS (m.params.map (·.name)) with
      | false => simp [hDistP] at hChkM
      | true =>
          simp only [hDistP, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChkM
          cases hDistProps : distinctNamesS (p.properties.map (·.name)) with
          | false => simp [hDistProps] at hChkM
          | true =>
              simp only [hDistProps, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hChkM
              let usesCode := methodUsesCodePart p.methods p.properties m
              let lu := Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)
              let topLocal := m.body.map (·.name)
              let bodyConstInts := Lower.collectConstInts m.body
              let bodyArrayElems := Lower.arrayElemsOf m.body
              let st0 : SCheckState :=
                { sm := statefulInitialMap m usesCode
                  tags := statefulInitialTags m usesCode
                  untouched := p.properties.map (·.name)
                  γB := []
                  γProp := []
                  localBindings := topLocal }
              cases hPreChk : checkStatefulBindings p.methods p.properties usesCode Γ0 Lower.defaultInlineBudget 0 lu [] bodyConstInts false bodyArrayElems st0 sp.preBs with
                              | none => simp [usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, st0, hPreChk] at hChkM
                              | some st1 =>
                                  simp only [usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, st0, hPreChk] at hChkM
                                  let idxCP := sp.preBs.length
                                  cases hDPre : st1.sm.depth? sp.preRef with
                                  | none => simp [hDPre] at hChkM
                                  | some dPre =>
                                      simp only [hDPre] at hChkM
                                      cases hTyPre : lookupType st1.γB sp.preRef with
                                      | none => simp [hTyPre] at hChkM
                                      | some tyPre =>
                                          cases tyPre with
                                          | tInt | tBool => simp [hTyPre] at hChkM
                                          | tBytes =>
                                              simp only [hTyPre] at hChkM
                                              cases hTagPreB : (st1.tags[dPre]? != some .bind) with
                                              | true => simp [hTagPreB] at hChkM
                                              | false =>
                                                  have hTagPre : st1.tags[dPre]? = some .bind := by
                                                    simp [bne] at hTagPreB; exact hTagPreB
                                                  simp only [hTagPreB, Bool.false_eq_true, ↓reduceIte] at hChkM
                                                  cases hSLB : ((st1.sm.depth? "_codePart").isSome != usesCode) with
                                                  | true =>
                                                      have hSLB' := hSLB; dsimp only [usesCode] at hSLB'
                                                      simp [hSLB'] at hChkM
                                                  | false =>
                                                      have hScriptLvl : (st1.sm.depth? "_codePart").isSome = usesCode := by
                                                        simp [bne] at hSLB; exact hSLB
                                                      have hSLB' := hSLB; dsimp only [usesCode] at hSLB'
                                                      simp only [hSLB', Bool.false_eq_true, ↓reduceIte] at hChkM
                                                      cases hConsCP : Lower.isLastUse lu sp.bnCP (idxCP + 1) with
                                                      | false =>
                                                          have hConsCP' := hConsCP; dsimp only [lu, idxCP] at hConsCP'
                                                          simp [hConsCP'] at hChkM
                                                      | true =>
                                                          have hConsCP' := hConsCP; dsimp only [lu, idxCP] at hConsCP'
                                                          simp only [hConsCP', Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChkM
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
                                                              have hCodeOK' := hCodeOK; dsimp only [usesCode, lu, idxCP, cPre, sm1, t1, codeOK] at hCodeOK'
                                                              simp [hCodeOK'] at hChkM
                                                          | true =>
                                                              have hCodeOK' := hCodeOK; dsimp only [usesCode, lu, idxCP, cPre, sm1, t1, codeOK] at hCodeOK'
                                                              simp only [hCodeOK', Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChkM
                                                              let sm2 := sm1.popN 1
                                                              let t2 := maskBindTags sm2 (maskBindTags sm2 (t1.drop 1) sp.bnCP) sp.bnAsCP
                                                              let st2 : SCheckState :=
                                                                { st1 with
                                                                  sm := sm2
                                                                  tags := t2
                                                                  γB := (sp.bnAsCP, .tBool) :: (sp.bnCP, .tBool) :: st1.γB }
                                                              let idxPost := idxCP + 2
                                                              cases hPostChk : checkStatefulBindings p.methods p.properties usesCode Γ0 Lower.defaultInlineBudget idxPost lu [] bodyConstInts false bodyArrayElems st2 sp.postBs with
                                                              | none =>
                                                                  have hPostChk' := hPostChk
                                                                  dsimp only [usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, idxCP, cPre, sm1, t1, sm2, t2, st2, idxPost] at hPostChk'
                                                                  simp only [List.drop_one] at hPostChk'
                                                                  simp [hPostChk'] at hChkM
                                                              | some st3 =>
                                                                  have hPostChk' := hPostChk
                                                                  dsimp only [usesCode, lu, topLocal, bodyConstInts, bodyArrayElems, idxCP, cPre, sm1, t1, sm2, t2, st2, idxPost] at hPostChk'
                                                                  simp only [List.drop_one] at hPostChk' hChkM
                                                                  simp only [hPostChk'] at hChkM
                                                                  let idxTerm := idxPost + sp.postBs.length
                                                                  cases hDTerm : st3.sm.depth? sp.termRef with
                                                                  | none => simp [hDTerm] at hChkM
                                                                  | some dTerm =>
                                                                      simp only [hDTerm] at hChkM
                                                                      cases hTyTerm : lookupType st3.γB sp.termRef with
                                                                      | none => simp [hTyTerm] at hChkM
                                                                      | some tyTerm =>
                                                                          cases tyTerm with
                                                                          | tInt | tBytes => simp [hTyTerm] at hChkM
                                                                          | tBool =>
                                                                              simp only [hTyTerm] at hChkM
                                                                              cases hTagTermB : (st3.tags[dTerm]? != some .bind) with
                                                                              | true => simp [hTagTermB] at hChkM
                                                                              | false =>
                                                                                  have hTagTerm : st3.tags[dTerm]? = some .bind := by
                                                                                    simp [bne] at hTagTermB; exact hTagTermB
                                                                                  simp only [hTagTermB, Bool.false_eq_true, ↓reduceIte] at hChkM
                                                                                  let preBsOps := (Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                                                    0 lu [] st0.localBindings bodyConstInts st0.sm sp.preBs [] false bodyArrayElems).1
                                                                                  let postBsOps := (Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                                                    idxPost lu [] st2.localBindings bodyConstInts st2.sm sp.postBs [] false bodyArrayElems).1
                                                                                  cases hPreS : structureFlatIfs preBsOps with
                                                                                  | none =>
                                                                                      have hPreS' := hPreS; dsimp only [usesCode, lu, topLocal, st0, bodyConstInts, bodyArrayElems, preBsOps] at hPreS'
                                                                                      simp [hPreS'] at hChkM
                                                                                  | some preBsS =>
                                                                                      have hPreS' := hPreS; dsimp only [usesCode, lu, topLocal, st0, bodyConstInts, bodyArrayElems, preBsOps] at hPreS'
                                                                                      simp only [hPreS'] at hChkM
                                                                                      cases hPostS : structureFlatIfs postBsOps with
                                                                                      | none =>
                                                                                          have hPostS' := hPostS; dsimp only [usesCode, lu, topLocal, idxCP, cPre, sm1, sm2, st2, idxPost, bodyConstInts, bodyArrayElems, postBsOps] at hPostS'
                                                                                          simp [hPostS'] at hChkM
                                                                                      | some postBsS =>
                                                                                          have hPostS' := hPostS; dsimp only [usesCode, lu, topLocal, idxCP, cPre, sm1, sm2, st2, idxPost, bodyConstInts, bodyArrayElems, postBsOps] at hPostS'
                                                                                          simp only [hPostS', Option.some.injEq, Prod.mk.injEq] at hChkM
                                                                                          obtain ⟨hRawPreEq, hSAuthEq, hRawTailEq, hInitTyEq⟩ := hChkM
                                                                                          subst hRawPreEq; subst hSAuthEq; subst hRawTailEq; subst hInitTyEq
                                                                                          -- Unpack emit/peephole checks from `hVer`.
                                                                                          let blob := Lower.checkPreimageBindingBytesFor sp.flag sp.bv
                                                                                          cases hSplitRaw : splitAtRawBytes finalOps with
                                                                                          | none => simp [hSplitRaw] at hVer
                                                                                          | some tri =>
                                                                                              rcases tri with ⟨peepPre, blob', peepPost⟩
                                                                                              simp only [hSplitRaw] at hVer
                                                                                              cases hBlobEqB : (blob'.data == blob.data) with
                                                                                              | false =>
                                                                                                  have hBlobEqB' := hBlobEqB; dsimp only [blob] at hBlobEqB'
                                                                                                  simp [hBlobEqB'] at hVer
                                                                                              | true =>
                                                                                                  have hBlobEq : blob' = blob := by
                                                                                                    cases blob' with | mk d' =>
                                                                                                    cases hB : blob with | mk d =>
                                                                                                    simp only [hB, beq_iff_eq] at hBlobEqB
                                                                                                    subst hBlobEqB; rfl
                                                                                                  subst hBlobEq
                                                                                                  dsimp only [blob] at hVer
                                                                                                  simp only [beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
                                                                                                  cases hSPeepPre : structureFlatIfs peepPre with
                                                                                                  | none => simp [hSPeepPre] at hVer
                                                                                                  | some peepPreS =>
                                                                                                      cases hSPeepPost : structureFlatIfs peepPost with
                                                                                                      | none => simp [hSPeepPre, hSPeepPost] at hVer
                                                                                                      | some peepPostS =>
                                                                                                          cases hMidChk : checkStackTypesIf (preBsS ++ ((if usesCode then [] else [.opcode "OP_CODESEPARATOR"]) ++ s1)) (statefulInitialTypes Γ0 usesCode, []) with
                                                                                                          | none =>
                                                                                                              have hMidChk' := hMidChk; dsimp only [usesCode, s1, lu, idxCP] at hMidChk'
                                                                                                              simp [hSPeepPre, hSPeepPost, hMidChk'] at hVer
                                                                                                          | some midSt =>
                                                                                                              rcases midSt with ⟨midStk, midAlt⟩
                                                                                                              have hMidChk' := hMidChk; dsimp only [usesCode, s1, lu, idxCP] at hMidChk'
                                                                                                              cases midStk with
                                                                                                              | nil => simp [hSPeepPre, hSPeepPost, hMidChk'] at hVer
                                                                                                              | cons topTy midTail =>
                                                                                                                  cases topTy with
                                                                                                                  | tInt | tBool => simp [hSPeepPre, hSPeepPost, hMidChk'] at hVer
                                                                                                                  | tBytes =>
                                                                                                                      cases midAlt with
                                                                                                                      | cons _ _ => simp [hSPeepPre, hSPeepPost, hMidChk'] at hVer
                                                                                                                      | nil =>
                                                                                                                          have hMidChk'' := hMidChk
                                                                                                                          dsimp only [usesCode, s1, lu, idxCP] at hMidChk''
                                                                                                                          simp only [List.append_assoc, List.singleton_append, hSPeepPre, hSPeepPost, hMidChk'',
                                                                                                                            Bool.and_eq_true, Bool.or_eq_true] at hVer
                                                                                                                          obtain ⟨⟨⟨⟨⟨⟨hAuthMidB, hPrePeep⟩, hPostPeep⟩, hEmitPre⟩, hEmitPost⟩, hFixPre⟩, hCanonPost⟩ := hVer
                                                                                                                          -- 2. Establish `StackMatchesTypes` at entry and `SStateInv` at entry.
                                                                                                                          have hMatch0 := stackMatchesTypes_of_statefulEntry hΓ0 hDistP hEntry
                                                                                                                          have hAltMatch0 : StackAltMatch initialStack (statefulInitialTypes Γ0 usesCode, []) :=
                                                                                                                            ⟨hMatch0, by simp [hEntry.altEmpty, StackMatchesTypes]⟩
                                                                                                                          let s0 : List StackOp := if usesCode then [] else [.opcode "OP_CODESEPARATOR"]
                                                                                                                          let sAuthS : List StackOp :=
                                                                                                                            if usesCode then emitCodePartAuthenticationStruct sm1 p.properties else []
                                                                                                                          let loadTermOps := (Lower.loadRefLive st3.sm sp.termRef idxTerm lu []).1
                                                                                                                          let smTerm1 := (Lower.loadRefLive st3.sm sp.termRef idxTerm lu []).2
                                                                                                                          let nipOps := List.replicate (smTerm1.popN 1).length StackOp.nip
                                                                                                                          let rawPreS' := preBsS ++ (s0 ++ s1)
                                                                                                                          let rawTailS' := postBsS ++ (loadTermOps ++ nipOps)
                                                                                                                          let rawPostS' := sAuthS ++ [.opcode "OP_VERIFY"] ++ rawTailS'
                                                                                                                          have hAuthMid : checkStackTypesIf sAuthS (.tBytes :: midTail, []) = some (.tBytes :: midTail, []) := by
                                                                                                                            cases hAM : checkStackTypesIf sAuthS (.tBytes :: midTail, []) with
                                                                                                                            | none =>
                                                                                                                                have hAM' := hAM; dsimp only [sAuthS, usesCode, sm1, lu, idxCP] at hAM'
                                                                                                                                simp [hAM'] at hAuthMidB
                                                                                                                            | some pA =>
                                                                                                                                rcases pA with ⟨stkA, altA⟩
                                                                                                                                have hAM' := hAM; dsimp only [sAuthS, usesCode, sm1, lu, idxCP] at hAM'
                                                                                                                                cases altA with
                                                                                                                                | cons _ _ => simp [hAM'] at hAuthMidB
                                                                                                                                | nil =>
                                                                                                                                    simp only [hAM', beq_iff_eq] at hAuthMidB
                                                                                                                                    subst hAuthMidB; rfl
                                                                                                                          -- 4. Peephole agreement on `pre` and `post` (split around the preimage `OP_VERIFY`).
                                                                                                                          have hPeepPreEq : runOps peepPreS initialStack = runOps rawPreS' initialStack := by
                                                                                                                            rcases hPrePeep with hEq | ⟨hEqP, hTyOK⟩
                                                                                                                            · rw [stackOpsEqS_sound _ _ hEq]
                                                                                                                            · rw [stackOpsEqS_sound _ _ hEqP]
                                                                                                                              exact peepholeMethodOps_runOps_eq_of_ifTypesOK rawPreS'
                                                                                                                                (statefulInitialTypes Γ0 usesCode) initialStack hMatch0 hEntry.altEmpty hTyOK
                                                                                                                          have hPeepPostEq : ∀ (s2 : StackState),
                                                                                                                              StackMatchesTypes s2.stack (.tBytes :: midTail) → s2.altstack = [] →
                                                                                                                              runOps peepPostS s2 = runOps rawPostS' s2 := by
                                                                                                                            intro s2 hM2 hA2
                                                                                                                            rcases hPostPeep with ((hEq | ⟨hEq, hTailOK⟩) | ⟨hEq, hAuthOK⟩) | ⟨⟨hEq, hAuthOK⟩, hTailOK⟩
                                                                                                                            · have hS := stackOpsEqS_sound _ _ hEq
                                                                                                                              have hS' : peepPostS = rawPostS' := by
                                                                                                                                simpa [rawPostS', rawTailS', List.append_assoc, List.singleton_append] using hS
                                                                                                                              rw [hS']
                                                                                                                            · have hS := stackOpsEqS_sound _ _ hEq
                                                                                                                              have hS' : peepPostS = sAuthS ++ [.opcode "OP_VERIFY"] ++ Pipeline.peepholeMethodOps rawTailS' := by
                                                                                                                                simpa [rawTailS', List.append_assoc, List.singleton_append] using hS
                                                                                                                              rw [hS']
                                                                                                                              exact runOps_postSplit_eq sAuthS rawTailS' sAuthS (Pipeline.peepholeMethodOps rawTailS') midTail
                                                                                                                                hAuthMid (fun _ _ _ => rfl)
                                                                                                                                (fun s hM hA => peepholeMethodOps_runOps_eq_of_ifTypesOK rawTailS' midTail s hM hA hTailOK)
                                                                                                                                s2 hM2 hA2
                                                                                                                            · have hS := stackOpsEqS_sound _ _ hEq
                                                                                                                              have hS' : peepPostS = Pipeline.peepholeMethodOps sAuthS ++ [.opcode "OP_VERIFY"] ++ rawTailS' := by
                                                                                                                                simpa [rawTailS', List.append_assoc, List.singleton_append] using hS
                                                                                                                              rw [hS']
                                                                                                                              exact runOps_postSplit_eq sAuthS rawTailS' (Pipeline.peepholeMethodOps sAuthS) rawTailS' midTail
                                                                                                                                hAuthMid
                                                                                                                                (fun s hM hA => peepholeMethodOps_runOps_eq_of_ifTypesOK sAuthS (.tBytes :: midTail) s hM hA hAuthOK)
                                                                                                                                (fun _ _ _ => rfl)
                                                                                                                                s2 hM2 hA2
                                                                                                                            · have hS := stackOpsEqS_sound _ _ hEq
                                                                                                                              have hS' : peepPostS = Pipeline.peepholeMethodOps sAuthS ++ [.opcode "OP_VERIFY"] ++ Pipeline.peepholeMethodOps rawTailS' := by
                                                                                                                                simpa [rawTailS', List.append_assoc, List.singleton_append] using hS
                                                                                                                              rw [hS']
                                                                                                                              exact runOps_postSplit_eq sAuthS rawTailS' (Pipeline.peepholeMethodOps sAuthS) (Pipeline.peepholeMethodOps rawTailS') midTail
                                                                                                                                hAuthMid
                                                                                                                                (fun s hM hA => peepholeMethodOps_runOps_eq_of_ifTypesOK sAuthS (.tBytes :: midTail) s hM hA hAuthOK)
                                                                                                                                (fun s hM hA => peepholeMethodOps_runOps_eq_of_ifTypesOK rawTailS' midTail s hM hA hTailOK)
                                                                                                                                s2 hM2 hA2
                                                                                                                          -- 5. Mid-state invariant after `peepPreS ++ decoded`.
                                                                                                                          have hAfterDec : ∀ s1' s2',
                                                                                                                              runOps peepPreS initialStack = .ok s1' →
                                                                                                                              runOps decoded s1' = .ok s2' →
                                                                                                                              s2'.stack.length = (.tBytes :: midTail).length ∧ s2'.altstack = [] := by
                                                                                                                            intro s1' s2' hR1 hR2
                                                                                                                            rw [hPeepPreEq] at hR1
                                                                                                                            have hMid := checkStackTypesIf_preserves rawPreS'
                                                                                                                              (statefulInitialTypes Γ0 usesCode, []) (.tBytes :: midTail, [])
                                                                                                                              initialStack s1' hAltMatch0 hMidChk hR1
                                                                                                                            have hA1 : s1'.altstack = [] := by
                                                                                                                              cases hA : s1'.altstack with
                                                                                                                              | nil => rfl
                                                                                                                              | cons _ _ => simp [StackAltMatch, StackMatchesTypes, hA] at hMid
                                                                                                                            cases hStk1 : s1'.stack with
                                                                                                                            | nil => simp [StackAltMatch, StackMatchesTypes, hStk1] at hMid
                                                                                                                            | cons vTop rest1 =>
                                                                                                                                cases vTop with
                                                                                                                                | vBytes preBs =>
                                                                                                                                    have hPre1 := runOps_preserves_preimage rawPreS' initialStack s1' hR1
                                                                                                                                    rw [hPushTx.runSpec preBs rest1 s1' hPre1 hStk1] at hR2
                                                                                                                                    cases hCP : ANF.Eval.Crypto.checkPreimageTx initialStack.preimage preBs with
                                                                                                                                    | false => simp [hCP] at hR2
                                                                                                                                    | true =>
                                                                                                                                        simp only [hCP, ↓reduceIte, Except.ok.injEq] at hR2
                                                                                                                                        subst hR2
                                                                                                                                        have hLen1 : s1'.stack.length = (.tBytes :: midTail).length :=
                                                                                                                                          length_of_stackMatchesTypes hMid.1
                                                                                                                                        exact ⟨hLen1, hA1⟩
                                                                                                                                | vBigint _ | vBool _ | vOpaque _ | vThis =>
                                                                                                                                    simp [StackAltMatch, StackMatchesTypes, hStk1, valMatchesType] at hMid
                                                                                                                          -- 6. Emit / Parse / Eval bridge across `.rawBytes blob`.
                                                                                                                          have hParseAcc :
                                                                                                                              scriptAccepts (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) =
                                                                                                                              scriptAccepts (runOps (peepPreS ++ decoded ++ peepPostS) initialStack) := by
                                                                                                                            have hLen0 : initialStack.stack.length = (statefulInitialTypes Γ0 usesCode).length :=
                                                                                                                              length_of_stackMatchesTypes hAltMatch0.1
                                                                                                                            have hAlt0 : initialStack.altstack = [] := by
                                                                                                                              cases hA : initialStack.altstack with
                                                                                                                              | nil => rfl
                                                                                                                              | cons _ _ => simp [StackAltMatch, StackMatchesTypes, hA] at hAltMatch0
                                                                                                                            have hE := scriptAccepts_parseScript_emitOpsFast_splitRawPushTx
                                                                                                                              finalOps peepPre peepPost peepPreS peepPostS decoded blob
                                                                                                                              (statefulInitialTypes Γ0 usesCode).length (.tBytes :: midTail).length
                                                                                                                              hSplitRaw hSPeepPre hSPeepPost
                                                                                                                              hPushTx hEmitPre hEmitPost hFixPre hCanonPost
                                                                                                                              initialStack hLen0 hAlt0 hAfterDec
                                                                                                                            rw [← hE]
                                                                                                                            unfold Pipeline.Soundness.runParsedBytes
                                                                                                                            cases Parse.parseScript (Emit.emitOpsFast finalOps) <;> rfl
                                                                                                                          -- 7. Bridge `peepPreS ++ decoded ++ peepPostS` ↔ `rawPreS' ++ decoded ++ rawPostS'`.
                                                                                                                          have hRunBridge :
                                                                                                                              runOps (peepPreS ++ decoded ++ peepPostS) initialStack =
                                                                                                                              runOps (rawPreS' ++ decoded ++ rawPostS') initialStack := by
                                                                                                                            rw [runOps_append, runOps_append, runOps_append, runOps_append, hPeepPreEq]
                                                                                                                            cases hR1 : runOps rawPreS' initialStack with
                                                                                                                            | error e => rfl
                                                                                                                            | ok s1' =>
                                                                                                                                dsimp only
                                                                                                                                have hMid := checkStackTypesIf_preserves rawPreS'
                                                                                                                                  (statefulInitialTypes Γ0 usesCode, []) (.tBytes :: midTail, [])
                                                                                                                                  initialStack s1' hAltMatch0 hMidChk hR1
                                                                                                                                have hA1 : s1'.altstack = [] := by
                                                                                                                                  cases hA : s1'.altstack with
                                                                                                                                  | nil => rfl
                                                                                                                                  | cons _ _ => simp [StackAltMatch, StackMatchesTypes, hA] at hMid
                                                                                                                                cases hStk1 : s1'.stack with
                                                                                                                                | nil => simp [StackAltMatch, StackMatchesTypes, hStk1] at hMid
                                                                                                                                | cons vTop rest1 =>
                                                                                                                                    cases vTop with
                                                                                                                                    | vBytes preBs =>
                                                                                                                                        have hPre1 := runOps_preserves_preimage rawPreS' initialStack s1' hR1
                                                                                                                                        rw [hPushTx.runSpec preBs rest1 s1' hPre1 hStk1]
                                                                                                                                        cases hCP : ANF.Eval.Crypto.checkPreimageTx initialStack.preimage preBs with
                                                                                                                                        | false => rfl
                                                                                                                                        | true =>
                                                                                                                                            exact hPeepPostEq s1' hMid.1 hA1
                                                                                                                                    | vBigint _ | vBool _ | vOpaque _ | vThis =>
                                                                                                                                        simp [StackAltMatch, StackMatchesTypes, hStk1, valMatchesType] at hMid
                                                                                                                          -- 8. Compositional ANF ↔ Stack simulation across all 4 phases of `m.body`.
                                                                                                                          have hNodupProps : (p.properties.map (·.name)).Nodup :=
                                                                                                                            nodup_of_distinctNamesS _ hDistProps
                                                                                                                          have hInv0 := sStateInv_of_entry hEntry
                                                                                                                          -- Phase A: `preBs`.
                                                                                                                          have ⟨_, preBsS', hPreS', hSimPre⟩ :=
                                                                                                                            sim_statefulBindings p.methods p.properties usesCode codePart Γ0
                                                                                                                              hNodupProps Lower.defaultInlineBudget 0 lu [] bodyConstInts
                                                                                                                              false bodyArrayElems st0 st1 initialAnf initialStack sp.preBs [] false none false hInv0 hEntry.preNone hPreChk
                                                                                                                          have hPreSEq : preBsS' = preBsS := by
                                                                                                                            have hEq : some preBsS' = some preBsS := hPreS'.symm.trans hPreS
                                                                                                                            exact Option.some.inj hEq
                                                                                                                          rw [hPreSEq] at hSimPre
                                                                                                                          -- Group `rawPreS' ++ decoded ++ rawPostS'` into the 4 simulation phases.
                                                                                                                          have hOpsSplit :
                                                                                                                              rawPreS' ++ decoded ++ rawPostS' =
                                                                                                                              preBsS ++
                                                                                                                              (s0 ++ s1 ++ decoded ++ sAuthS ++ [.opcode "OP_VERIFY"]) ++
                                                                                                                              postBsS ++
                                                                                                                              (loadTermOps ++ nipOps) := by
                                                                                                                            simp [rawPreS', rawPostS', rawTailS', List.append_assoc]
                                                                                                                          unfold acceptAgrees
                                                                                                                          rw [hParseAcc, hRunBridge, hOpsSplit,
                                                                                                                            splitStatefulBody_eq hSplit,
                                                                                                                            ANF.Eval.evalBindingsPSFuel_append, ANF.Eval.evalBindingsPSFuel_append, ANF.Eval.evalBindingsPSFuel_append]
                                                                                                                          rw [runOps_append, runOps_append, runOps_append]
                                                                                                                          rcases hSimPre with ⟨anf1, stk1, hAnf1, hStk1, hInv1⟩ | ⟨e1, e2, hErrA1, hErrS1⟩
                                                                                                                          · rw [hAnf1, hStk1]; simp only [Bind.bind, Except.bind]
                                                                                                                            -- Phase B: `[check_preimage, assert]`.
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
                                                                                                                            have hPre1 : stk1.preimage = initialStack.preimage :=
                                                                                                                              runOps_preserves_preimage preBsS initialStack stk1 hStk1
                                                                                                                            have hSimCP := sim_checkPreimage_assert (fuel := Lower.defaultInlineBudget) (progMethods := p.methods)
                                                                                                                              (bnCP := sp.bnCP) (bnAsCP := sp.bnAsCP)
                                                                                                                              (locCP := sp.locCP) (locAsCP := sp.locAsCP)
                                                                                                                              hInv1 hDPre hTyPre hTagPre (hPre1 ▸ hPushTx) hScriptLvl hCodeMatch hConsCP
                                                                                                                            rcases hSimCP with ⟨anf2, stk2, hAnf2, hStk2, hInv2⟩ | ⟨e1, e2, hErrA2, hErrS2⟩
                                                                                                                            · dsimp only [s0, s1, sAuthS, sm1]
                                                                                                                              rw [hAnf2, hStk2]; simp only []
                                                                                                                              -- Phase C: `postBs`.
                                                                                                                              have hPreNone2 : ((!p.properties.any (·.name == "txPreimage")) = true) → lookupType Γ0 "txPreimage" = none → anf2.lookupParam "txPreimage" = none := by
                                                                                                                                intro hEx hN
                                                                                                                                have hN1 := evalBindingsPSFuel_lookupParam_none p.properties usesCode codePart p.methods "txPreimage"
                                                                                                                                  Lower.defaultInlineBudget initialAnf anf1 sp.preBs (hEntry.preNone hEx hN) hAnf1
                                                                                                                                exact evalBindingsPSFuel_lookupParam_none p.properties usesCode codePart p.methods "txPreimage"
                                                                                                                                  Lower.defaultInlineBudget anf1 anf2 [⟨sp.bnCP, .checkPreimage sp.preRef sp.flag sp.bv, sp.locCP⟩, ⟨sp.bnAsCP, .assert sp.bnCP, sp.locAsCP⟩] hN1 hAnf2
                                                                                                                              have ⟨_, postBsS', hPostS', hSimPost⟩ :=
                                                                                                                                sim_statefulBindings p.methods p.properties usesCode codePart Γ0
                                                                                                                                  hNodupProps Lower.defaultInlineBudget idxPost lu [] bodyConstInts
                                                                                                                                  false bodyArrayElems st2 st3 anf2 stk2 sp.postBs [] false none false hInv2 hPreNone2 hPostChk
                                                                                                                              have hPostSEq : postBsS' = postBsS := by
                                                                                                                                have hEq : some postBsS' = some postBsS := hPostS'.symm.trans hPostS
                                                                                                                                exact Option.some.inj hEq
                                                                                                                              rw [hPostSEq] at hSimPost
                                                                                                                              rcases hSimPost with ⟨anf3, stk3, hAnf3, hStk3, hInv3⟩ | ⟨e1, e2, hErrA3, hErrS3⟩
                                                                                                                              · rw [hAnf3, hStk3]; simp only []
                                                                                                                                -- Phase D: terminal `assert sp.termRef` (elided `OP_VERIFY` + `OP_NIP` cleanup).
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
                                                                                                                                    rw [ANF.Eval.evalBindingsPSFuel.eq_2, evalValuePS_assert_s]
                                                                                                                                    simp only [lookupRef_of_lookupBinding hLookTerm hShTerm, Bind.bind, Except.bind]
                                                                                                                                    cases bvTerm with
                                                                                                                                    | true =>
                                                                                                                                        dsimp only
                                                                                                                                        rw [ANF.Eval.evalBindingsPSFuel.eq_1]
                                                                                                                                        simp [scriptAccepts, Stack.Eval.topTruthy, Stack.Eval.asBool?, Except.toOption]
                                                                                                                                    | false =>
                                                                                                                                        simp [scriptAccepts, Stack.Eval.topTruthy, Stack.Eval.asBool?, Except.toOption]
                                                                                                                              · rw [hErrA3, hErrS3]; simp [scriptAccepts, Except.toOption]
                                                                                                                            · dsimp only [s0, s1, sAuthS, sm1]
                                                                                                                              rw [hErrA2, hErrS2]; simp [scriptAccepts, Except.toOption]
                                                                                                                          · rw [hErrA1, hErrS1]; simp [scriptAccepts, Bind.bind, Except.bind, Except.toOption]

private theorem initialParamTypes?_map_shadow (props : List ANFProperty) :
    ∀ (ps : List ANFParam) (Γ : List (String × ValType)),
      initialParamTypes? ps = some Γ →
      initialParamTypes? (ps.map (fun q => { q with name := Lower.shadowParamSlot props q.name })) =
        some (Γ.map (fun kv => (Lower.shadowParamSlot props kv.1, kv.2)))
  | [], Γ, h => by simp [initialParamTypes?] at h; subst h; rfl
  | q :: qs, Γ, h => by
      unfold initialParamTypes? at h ⊢
      simp only [List.map_cons, List.mapM_cons] at h ⊢
      cases hT : anfTypeToValType q.type with
      | none => simp [hT] at h
      | some t =>
          simp only [hT, Option.map_some, Bind.bind, Option.bind] at h ⊢
          cases hR : qs.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) with
          | none => simp [hR] at h
          | some Γr =>
              simp only [hR, Pure.pure, Option.some.injEq] at h
              subst h
              have ih := initialParamTypes?_map_shadow props qs Γr hR
              unfold initialParamTypes? at ih
              rw [ih]; rfl

/-- Per-method stateful simulation theorem for arbitrary-depth chained private helpers
(`evalBindingsPSFuel Lower.defaultInlineBudget`). -/
theorem statefulMethod_core_acceptAgrees_fuel
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray)
    (sp : StatefulBodySplit) (decoded : List StackOp)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : checkStatefulMethodFullFuel p m = true)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hPushTx : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag sp.bv) decoded)
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel p.properties (methodUsesCodePart p.methods p.properties m)
        codePart Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) := by
  dsimp only
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  unfold checkStatefulMethodFullFuel at hVer
  cases hChkM0 : checkStatefulMethod p m with
  | none => simp [hChkM0] at hVer
  | some quint =>
      rcases quint with ⟨sp', rawPreS, sAuthS0, rawTailS0, initTypes⟩
      have hSpEq : sp' = sp := checkStatefulMethod_split_eq hChkM0 hSplit
      subst sp'
      simp only [hChkM0] at hVer
      unfold checkStatefulMethod at hChkM0
      rw [hSplit] at hChkM0
      let isShad := Lower.bindingsUseDeserializeState m.body &&
        m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name)
      cases hSh : isShad with
      | false =>
          have hSh' : (Lower.bindingsUseDeserializeState m.body &&
              m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name)) = false := hSh
          simp only [hSh', Bool.not_false, ↓reduceIte] at hChkM0
          cases hB : checkStatefulMethodBody p m sp with
          | none => simp [hB] at hChkM0
          | some q =>
              rcases q with ⟨a, b, c, d⟩
              simp only [hB, Option.some.injEq, Prod.mk.injEq] at hChkM0
              obtain ⟨_, rfl, rfl, rfl, rfl⟩ := hChkM0
              exact statefulMethod_body_acceptAgrees p m Γ0 codePart sp decoded
                finalOps a b c d initialAnf initialStack hB hVer hSplit hΓ0 hPushTx hEntry
      | true =>
          have hSh' : (Lower.bindingsUseDeserializeState m.body &&
              m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name)) = true := hSh
          simp only [hSh', Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChkM0
          let pNames := m.params.map (·.name)
          let m' := Lower.shadowRenameMethod p.properties m
          have hm'Def : m' =
              { m with
                params := m.params.map (fun q => { q with name := Lower.shadowParamSlot p.properties q.name })
                body := Lower.renameShadowParamsBindings p.properties pNames m.body } := by
            unfold m' Lower.shadowRenameMethod
            simp only [hSh', ↓reduceIte, pNames]
          cases hDistOrig : distinctNamesS pNames with
          | false => simp [pNames, hDistOrig] at hChkM0
          | true =>
              simp only [pNames, hDistOrig, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChkM0
              cases hNoSh : noShadowSlotRefBindings p.properties pNames m.body with
              | false => simp [pNames, hNoSh] at hChkM0
              | true =>
                  simp only [pNames, hNoSh, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChkM0
                  cases hUcB : (methodUsesCodePart p.methods p.properties m' != methodUsesCodePart p.methods p.properties m) with
                  | true =>
                      have hUcB' := hUcB; dsimp only [m'] at hUcB'
                      simp [hUcB'] at hChkM0
                  | false =>
                      have hUcEq : methodUsesCodePart p.methods p.properties m' = methodUsesCodePart p.methods p.properties m := by
                        simp [bne] at hUcB; exact hUcB
                      have hUcB' := hUcB; dsimp only [m'] at hUcB'
                      simp only [hUcB', Bool.false_eq_true, ↓reduceIte] at hChkM0
                      cases hSp' : splitStatefulBody m'.body with
                      | none =>
                          have hSp'' := hSp'; dsimp only [m'] at hSp''
                          simp [hSp''] at hChkM0
                      | some sp2 =>
                          have hSp'' := hSp'; dsimp only [m'] at hSp''
                          simp only [hSp''] at hChkM0
                          cases hFlagB : (sp2.flag != sp.flag || sp2.bv != sp.bv) with
                          | true => simp [hFlagB] at hChkM0
                          | false =>
                              simp only [hFlagB, Bool.false_eq_true, ↓reduceIte] at hChkM0
                              simp only [Bool.or_eq_false_iff, bne_eq_false_iff_eq] at hFlagB
                              obtain ⟨hFlagEq, hBvEq⟩ := hFlagB
                              cases hB : checkStatefulMethodBody p m' sp2 with
                              | none =>
                                  have hB' := hB; dsimp only [m'] at hB'
                                  simp [hB'] at hChkM0
                              | some q =>
                                  rcases q with ⟨a, b, c, d⟩
                                  have hB' := hB; dsimp only [m'] at hB'
                                  simp only [hB', Option.some.injEq, Prod.mk.injEq] at hChkM0
                                  obtain ⟨_, rfl, rfl, rfl, rfl⟩ := hChkM0
                                  let Γ0' := Γ0.map (fun kv => (Lower.shadowParamSlot p.properties kv.1, kv.2))
                                  have hΓ0' : initialParamTypes? m'.params = some Γ0' := by
                                    rw [hm'Def]; exact initialParamTypes?_map_shadow p.properties m.params Γ0 hΓ0
                                  let anf' := prependShadowParams p.properties pNames initialAnf
                                  have hNdP : pNames.Nodup := nodup_of_distinctNamesS pNames hDistOrig
                                  have hBoundP : ∀ pn ∈ pNames, (initialAnf.lookupParam pn).isSome = true := by
                                    intro pn hMem
                                    have hInΓ : ∃ t, lookupType Γ0 pn = some t := by
                                      have hAux : ∀ (ps : List ANFParam) (Γ : List (String × ValType)),
                                          initialParamTypes? ps = some Γ →
                                          ∀ x ∈ ps.map (·.name), ∃ t, lookupType Γ x = some t := by
                                        intro ps; induction ps with
                                        | nil => intro Γ _ x hx; cases hx
                                        | cons q qs ih =>
                                            intro Γ hG x hx
                                            unfold initialParamTypes? at hG
                                            simp only [List.mapM_cons] at hG
                                            cases hT : anfTypeToValType q.type with | none => simp [hT] at hG | some qt =>
                                            simp only [hT, Option.map_some, Bind.bind, Option.bind] at hG
                                            cases hR : qs.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) with
                                            | none => simp [hR] at hG
                                            | some Γr =>
                                                simp only [hR, Pure.pure, Option.some.injEq] at hG; subst hG
                                                rcases List.mem_cons.mp hx with rfl | hxR
                                                · exact ⟨qt, by simp [lookupType]⟩
                                                · by_cases hEq : q.name = x
                                                  · subst hEq; exact ⟨qt, by simp [lookupType]⟩
                                                  · obtain ⟨t, ht⟩ := ih Γr hR x hxR
                                                    exact ⟨t, by simp only [lookupType, List.find?_cons, beq_false_of_ne hEq]; exact ht⟩
                                      exact hAux m.params Γ0 hΓ0 pn hMem
                                    obtain ⟨t, ht⟩ := hInΓ
                                    obtain ⟨v, hLv, _⟩ := hEntry.tParam pn t ht
                                    simp [hLv]
                                  obtain ⟨hLookSh, hLookNon⟩ := find?_append_filterMap_shadow p.properties pNames initialAnf hNdP hBoundP
                                  have hLookParamEq : ∀ pn, pNames.contains pn = true →
                                      anf'.lookupParam (Lower.shadowParamSlot p.properties pn) = initialAnf.lookupParam pn := by
                                    intro pn hC
                                    cases hShPn : Lower.shadowsMutableProp p.properties pn with
                                    | true => exact hLookSh pn (List.contains_iff_mem.mp hC) hShPn
                                    | false =>
                                        have hSl : Lower.shadowParamSlot p.properties pn = pn := by
                                          simp [Lower.shadowParamSlot, hShPn]
                                        rw [hSl]
                                        cases hIs : isShadowSlot p.properties pNames pn with
                                        | false => exact hLookNon pn hIs
                                        | true =>
                                            obtain ⟨pn2, hMem2, hP2⟩ := List.any_eq_true.mp hIs
                                            simp only [Bool.and_eq_true, beq_iff_eq] at hP2
                                            have hDistM' : distinctNamesS (m'.params.map (·.name)) = true := by
                                              unfold checkStatefulMethodBody at hB
                                              simp only [Bind.bind, Option.bind] at hB
                                              cases hC1 : (m'.name == "constructor") with
                                              | true => simp [hC1] at hB
                                              | false =>
                                                  simp only [hC1, Bool.false_eq_true, ↓reduceIte] at hB
                                                  cases hD : distinctNamesS (m'.params.map (·.name)) with
                                                  | true => rfl
                                                  | false => simp [hD] at hB
                                            have hNdM' : (pNames.map (Lower.shadowParamSlot p.properties)).Nodup := by
                                              have h := nodup_of_distinctNamesS _ hDistM'
                                              rw [hm'Def] at h
                                              have hMapEq : List.map (fun x => x.name) (List.map (fun q => { q with name := Lower.shadowParamSlot p.properties q.name }) m.params) =
                                                  pNames.map (Lower.shadowParamSlot p.properties) := by
                                                dsimp only [pNames]; rw [List.map_map, List.map_map]; rfl
                                              rwa [hMapEq] at h
                                            have hNe : pn2 ≠ pn := fun hEq => by subst hEq; rw [hShPn] at hP2; cases hP2.1
                                            have hMem1 := List.contains_iff_mem.mp hC
                                            have hInj : ∀ (xs : List String),
                                                (xs.map (Lower.shadowParamSlot p.properties)).Nodup →
                                                ∀ x ∈ xs, ∀ y ∈ xs, Lower.shadowParamSlot p.properties x = Lower.shadowParamSlot p.properties y → x = y := by
                                              intro xs; induction xs with
                                              | nil => intro _ x hx; cases hx
                                              | cons u us ih =>
                                                  intro hN x hx y hy hEq
                                                  simp only [List.map_cons, List.nodup_cons] at hN
                                                  rcases List.mem_cons.mp hx with rfl | hx' <;>
                                                  rcases List.mem_cons.mp hy with rfl | hy'
                                                  · rfl
                                                  · exact absurd (hEq ▸ List.mem_map.mpr ⟨y, hy', rfl⟩) hN.1
                                                  · exact absurd (hEq.symm ▸ List.mem_map.mpr ⟨x, hx', rfl⟩) hN.1
                                                  · exact ih hN.2 x hx' y hy' hEq
                                            exact absurd (hInj pNames hNdM' pn2 hMem2 pn hMem1 (hP2.2.trans hSl.symm)) hNe
                                  have hRel0 : ParamsAlphaRel p.properties pNames initialAnf anf' :=
                                    ⟨rfl, rfl, rfl, hLookParamEq, hLookNon, rfl, rfl⟩
                                  have hEntry' : StatefulEntryInv p m' (methodUsesCodePart p.methods p.properties m')
                                      codePart Γ0' anf' initialStack := by
                                    rw [hUcEq]
                                    refine ⟨?_, hEntry.altEmpty, hEntry.propsInv, ?_, ?_⟩
                                    · have hMapLen : (statefulInitialMap m' (methodUsesCodePart p.methods p.properties m)).length =
                                          (statefulInitialMap m (methodUsesCodePart p.methods p.properties m)).length := by
                                        unfold statefulInitialMap; rw [hm'Def]; cases methodUsesCodePart p.methods p.properties m <;> simp
                                      have hTagsEq : statefulInitialTags m' (methodUsesCodePart p.methods p.properties m) =
                                          statefulInitialTags m (methodUsesCodePart p.methods p.properties m) := by
                                        unfold statefulInitialTags; rw [hm'Def]; cases methodUsesCodePart p.methods p.properties m <;> simp
                                      refine ⟨hEntry.stkInv.lenEq.trans hMapLen.symm, by rw [hTagsEq, hMapLen]; exact hEntry.stkInv.tagsLenEq, ?_, hEntry.stkInv.txCtxEq⟩
                                      intro i nm hi
                                      rw [hTagsEq]
                                      unfold statefulInitialMap at hi
                                      rw [hm'Def] at hi
                                      have hRevMap : ((m.params.map (fun q => { q with name := Lower.shadowParamSlot p.properties q.name })).map (fun q => some q.name)).reverse =
                                          (m.params.map (fun q => some q.name)).reverse.map (Option.map (Lower.shadowParamSlot p.properties)) := by
                                        rw [List.map_reverse, List.map_map, List.map_map]; rfl
                                      cases hU : methodUsesCodePart p.methods p.properties m with
                                      | false =>
                                          simp only [hU, Bool.false_eq_true, ↓reduceIte] at hi
                                          rw [hRevMap, List.getElem?_map] at hi
                                          cases hOrig : ((m.params.map (fun q => some q.name)).reverse)[i]? with
                                          | none => simp [hOrig] at hi
                                          | some optO =>
                                              cases optO with
                                              | none => simp [hOrig] at hi
                                              | some origNm =>
                                                  simp only [hOrig, Option.map_some, Option.some.injEq] at hi
                                                  subst hi
                                                  have hMemO : pNames.contains origNm = true := by
                                                    have hLt : i < (m.params.map (fun q => some q.name)).reverse.length := (List.getElem?_eq_some_iff.mp hOrig).1
                                                    have hM := List.getElem_mem hLt
                                                    have hE : ((m.params.map (fun q => some q.name)).reverse)[i]'hLt = some origNm :=
                                                      Option.some.inj (by rw [← List.getElem?_eq_getElem hLt, hOrig])
                                                    rw [hE, List.mem_reverse, List.mem_map] at hM
                                                    obtain ⟨q, hqM, hqN⟩ := hM
                                                    exact List.contains_iff_mem.mpr (List.mem_map.mpr ⟨q, hqM, Option.some.inj hqN⟩)
                                                  have hSlot := hEntry.stkInv.slotEq i origNm (by simpa [statefulInitialMap, hU] using hOrig)
                                                  rw [hU] at hSlot
                                                  have hTagP : (statefulInitialTags m false)[i]? = some .param := by
                                                    have hLt : i < m.params.length := by
                                                      have := (List.getElem?_eq_some_iff.mp hOrig).1; simpa using this
                                                    simp [statefulInitialTags, hLt]
                                                  rw [hTagP] at hSlot ⊢
                                                  rw [hLookParamEq origNm hMemO]; exact hSlot
                                      | true =>
                                          simp only [hU, ↓reduceIte] at hi
                                          by_cases hiLt : i < m.params.length
                                          · have hiLen : i < ((m.params.map (fun q => { q with name := Lower.shadowParamSlot p.properties q.name })).map (fun q => some q.name)).reverse.length := by
                                              simpa using hiLt
                                            rw [List.getElem?_append_left hiLen, hRevMap, List.getElem?_map] at hi
                                            cases hOrig : ((m.params.map (fun q => some q.name)).reverse)[i]? with
                                            | none => simp [hOrig] at hi
                                            | some optO =>
                                                cases optO with
                                                | none => simp [hOrig] at hi
                                                | some origNm =>
                                                    simp only [hOrig, Option.map_some, Option.some.injEq] at hi
                                                    subst hi
                                                    have hMemO : pNames.contains origNm = true := by
                                                      have hLt : i < (m.params.map (fun q => some q.name)).reverse.length := (List.getElem?_eq_some_iff.mp hOrig).1
                                                      have hM := List.getElem_mem hLt
                                                      have hE : ((m.params.map (fun q => some q.name)).reverse)[i]'hLt = some origNm :=
                                                        Option.some.inj (by rw [← List.getElem?_eq_getElem hLt, hOrig])
                                                      rw [hE, List.mem_reverse, List.mem_map] at hM
                                                      obtain ⟨q, hqM, hqN⟩ := hM
                                                      exact List.contains_iff_mem.mpr (List.mem_map.mpr ⟨q, hqM, Option.some.inj hqN⟩)
                                                    have hOrigLen : i < (m.params.map (fun q => some q.name)).reverse.length := by simpa using hiLt
                                                    have hSlot := hEntry.stkInv.slotEq i origNm (by
                                                      unfold statefulInitialMap; simp only [hU, ↓reduceIte]
                                                      rw [List.getElem?_append_left hOrigLen]; exact hOrig)
                                                    rw [hU] at hSlot
                                                    have hTagP : (statefulInitialTags m true)[i]? = some .param := by
                                                      unfold statefulInitialTags; simp only [↓reduceIte]
                                                      rw [List.getElem?_append_left (by simp [hiLt])]
                                                      simp [hiLt]
                                                    rw [hTagP] at hSlot ⊢
                                                    rw [hLookParamEq origNm hMemO]; exact hSlot
                                          · have hiGe : ((m.params.map (fun q => { q with name := Lower.shadowParamSlot p.properties q.name })).map (fun q => some q.name)).reverse.length ≤ i := by
                                              simp; omega
                                            rw [List.getElem?_append_right hiGe] at hi
                                            have hSubEq : i - ((m.params.map (fun q => { q with name := Lower.shadowParamSlot p.properties q.name })).map (fun q => some q.name)).reverse.length = i - m.params.length := by
                                              simp
                                            rw [hSubEq] at hi
                                            cases hIdx : i - m.params.length with
                                            | succ k => rw [hIdx] at hi; simp at hi
                                            | zero =>
                                                rw [hIdx] at hi
                                                simp only [List.getElem?_cons_zero, Option.some.injEq] at hi
                                                subst hi
                                                have hiEq : i = m.params.length := by omega
                                                subst hiEq
                                                have hSlotCP := hEntry.stkInv.slotEq m.params.length "_codePart" (by
                                                  unfold statefulInitialMap; simp only [hU, ↓reduceIte]
                                                  rw [List.getElem?_append_right (by simp)]
                                                  simp)
                                                rw [hU] at hSlotCP
                                                have hTagCP : (statefulInitialTags m true)[m.params.length]? = some .codePart := by
                                                  unfold statefulInitialTags; simp only [↓reduceIte]
                                                  rw [List.getElem?_append_right (by simp)]; simp
                                                rw [hTagCP] at hSlotCP ⊢; exact hSlotCP
                                    · intro nm t hTy
                                      unfold lookupType at hTy
                                      cases hF : Γ0'.find? (fun kv => kv.1 == nm) with
                                      | none => simp [hF] at hTy
                                      | some kv =>
                                          rcases kv with ⟨kNm, kTy⟩
                                          simp only [hF, Option.map_some, Option.some.injEq] at hTy; subst hTy
                                          have hMemG' := List.mem_of_find?_eq_some hF
                                          have hPred := beq_iff_eq.mp (List.find?_some (p := fun kv : String × ValType => kv.1 == nm) hF)
                                          obtain ⟨orig, hOrigMem, hOrigEq⟩ := List.mem_map.mp hMemG'
                                          rcases orig with ⟨oNm, oTy⟩
                                          simp only [Prod.mk.injEq] at hOrigEq
                                          obtain ⟨hNmEq, hTyEq⟩ := hOrigEq
                                          have hNamesEq : Γ0.map Prod.fst = pNames := by
                                            have hAux : ∀ (ps : List ANFParam) (Γ : List (String × ValType)),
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
                                            exact hAux m.params Γ0 hΓ0
                                          have hMemP : pNames.contains oNm = true :=
                                            List.contains_iff_mem.mpr (hNamesEq ▸ List.mem_map.mpr ⟨(oNm, oTy), hOrigMem, rfl⟩)
                                          have hNdΓ0 : (Γ0.map Prod.fst).Nodup := hNamesEq ▸ hNdP
                                          have hLookΓ0 : lookupType Γ0 oNm = some oTy := by
                                            have hAuxF : ∀ (xs : List (String × ValType)), (xs.map Prod.fst).Nodup →
                                                (oNm, oTy) ∈ xs → lookupType xs oNm = some oTy := by
                                              intro xs; induction xs with
                                              | nil => intro _ h; cases h
                                              | cons p0 ps ih =>
                                                  intro hN hM
                                                  simp only [List.map_cons, List.nodup_cons] at hN
                                                  rcases List.mem_cons.mp hM with rfl | hMR
                                                  · simp [lookupType]
                                                  · have hNe : p0.1 ≠ oNm := fun hE => hN.1 (hE ▸ List.mem_map.mpr ⟨(oNm, oTy), hMR, rfl⟩)
                                                    simp only [lookupType, List.find?_cons, beq_false_of_ne hNe]; exact ih hN.2 hMR
                                            exact hAuxF Γ0 hNdΓ0 hOrigMem
                                          obtain ⟨v, hLv, hMv⟩ := hEntry.tParam oNm oTy hLookΓ0
                                          refine ⟨v, ?_, hTyEq ▸ hMv⟩
                                          rw [← hPred, ← hNmEq, hLookParamEq oNm hMemP]; exact hLv
                                    · intro hNoPreProp hNoneG'
                                      have hShPre : Lower.shadowParamSlot p.properties "txPreimage" = "txPreimage" := by
                                        unfold Lower.shadowParamSlot Lower.shadowsMutableProp
                                        have hAnyF : p.properties.any (fun q => !q.readonly && q.name == "txPreimage") = false := by
                                          cases hA : p.properties.any (fun q => !q.readonly && q.name == "txPreimage") with
                                          | false => rfl
                                          | true =>
                                              obtain ⟨q, hqM, hqP⟩ := List.any_eq_true.mp hA
                                              simp only [Bool.and_eq_true] at hqP
                                              have hAny2 : p.properties.any (·.name == "txPreimage") = true :=
                                                List.any_eq_true.mpr ⟨q, hqM, hqP.2⟩
                                              simp [hAny2] at hNoPreProp
                                        simp [hAnyF]
                                      have hNoneG : lookupType Γ0 "txPreimage" = none := by
                                        cases hL : lookupType Γ0 "txPreimage" with
                                        | none => rfl
                                        | some t =>
                                            unfold lookupType at hL
                                            cases hF : Γ0.find? (fun kv => kv.1 == "txPreimage") with
                                            | none => simp [hF] at hL
                                            | some kv =>
                                                have hMem := List.mem_of_find?_eq_some hF
                                                have hEq := beq_iff_eq.mp (List.find?_some (p := fun kv : String × ValType => kv.1 == "txPreimage") hF)
                                                have hMemG' : ("txPreimage", kv.2) ∈ Γ0' := by
                                                  exact List.mem_map.mpr ⟨kv, hMem, by simp [hEq, hShPre]⟩
                                                unfold lookupType at hNoneG'
                                                cases hF' : Γ0'.find? (fun kv => kv.1 == "txPreimage") with
                                                | some _ => simp [hF'] at hNoneG'
                                                | none =>
                                                    have hBad := List.find?_eq_none.mp hF' ("txPreimage", kv.2) hMemG'
                                                    simp at hBad
                                      have hNotSh : isShadowSlot p.properties pNames "txPreimage" = false := by
                                        unfold isShadowSlot
                                        cases hA : pNames.any (fun pn => Lower.shadowsMutableProp p.properties pn && (Lower.shadowParamSlot p.properties pn == "txPreimage")) with
                                        | false => rfl
                                        | true =>
                                            obtain ⟨pn, hPnM, hPnP⟩ := List.any_eq_true.mp hA
                                            simp only [Bool.and_eq_true, beq_iff_eq] at hPnP
                                            have hInG0 : ∃ t, lookupType Γ0 pn = some t := by
                                              have hAux : ∀ (ps : List ANFParam) (Γ : List (String × ValType)),
                                                  initialParamTypes? ps = some Γ →
                                                  ∀ x ∈ ps.map (·.name), ∃ t, lookupType Γ x = some t := by
                                                intro ps; induction ps with
                                                | nil => intro Γ _ x hx; cases hx
                                                | cons q qs ih =>
                                                    intro Γ hG x hx; unfold initialParamTypes? at hG; simp only [List.mapM_cons] at hG
                                                    cases h1 : anfTypeToValType q.type with | none => simp [h1] at hG | some qt =>
                                                    simp only [h1, Option.map_some, Bind.bind, Option.bind] at hG
                                                    cases h2 : qs.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) with
                                                    | none => simp [h2] at hG
                                                    | some Γr =>
                                                        simp only [h2, Pure.pure, Option.some.injEq] at hG; subst hG
                                                        rcases List.mem_cons.mp hx with rfl | hxR
                                                        · exact ⟨qt, by simp [lookupType]⟩
                                                        · by_cases hEq : q.name = x
                                                          · subst hEq; exact ⟨qt, by simp [lookupType]⟩
                                                          · obtain ⟨t, ht⟩ := ih Γr h2 x hxR
                                                            exact ⟨t, by simp only [lookupType, List.find?_cons, beq_false_of_ne hEq]; exact ht⟩
                                              exact hAux m.params Γ0 hΓ0 pn hPnM
                                            obtain ⟨t, ht⟩ := hInG0
                                            unfold lookupType at ht
                                            cases hF : Γ0.find? (fun kv => kv.1 == pn) with
                                            | none => simp [hF] at ht
                                            | some kv =>
                                                have hMem := List.mem_of_find?_eq_some hF
                                                have hEq := beq_iff_eq.mp (List.find?_some (p := fun kv : String × ValType => kv.1 == pn) hF)
                                                have hMemG' : ("txPreimage", kv.2) ∈ Γ0' :=
                                                  List.mem_map.mpr ⟨kv, hMem, by simp [hEq, hPnP.2]⟩
                                                unfold lookupType at hNoneG'
                                                cases hF' : Γ0'.find? (fun kv => kv.1 == "txPreimage") with
                                                | some _ => simp [hF'] at hNoneG'
                                                | none =>
                                                    have hBad := List.find?_eq_none.mp hF' ("txPreimage", kv.2) hMemG'
                                                    simp at hBad
                                      rw [hLookNon "txPreimage" hNotSh]
                                      exact hEntry.preNone hNoPreProp hNoneG
                                  have hBvEq' : sp2.bv = sp.bv := by
                                    cases h1 : sp2.bv <;> cases h2 : sp.bv <;> simp only [h1, h2] at hBvEq ⊢
                                    · exact absurd hBvEq (by decide)
                                    · exact absurd hBvEq (by decide)
                                  have hVer' : checkStatefulMethodFullOps finalOps sp2 a b c d = true := by
                                    unfold checkStatefulMethodFullOps at hVer ⊢
                                    rw [hFlagEq, hBvEq']; exact hVer
                                  have hPushTx' : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp2.flag sp2.bv) decoded := by
                                    rw [hFlagEq, hBvEq']; exact hPushTx
                                  have hBodyAcc := statefulMethod_body_acceptAgrees p m' Γ0' codePart sp2 decoded
                                    finalOps a b c d anf' initialStack hB hVer' hSp' hΓ0' hPushTx' hEntry'
                                  have hEvalRel := evalBindingsPS_renameShadow p.properties (methodUsesCodePart p.methods p.properties m)
                                    codePart Lower.defaultInlineBudget p.methods pNames initialAnf anf' m.body hRel0 hNoSh
                                  have hm'Body : m'.body = Lower.renameShadowParamsBindings p.properties pNames m.body := by
                                    rw [hm'Def]
                                  rw [hUcEq, hm'Body] at hBodyAcc
                                  unfold acceptAgrees at hBodyAcc ⊢
                                  cases hE1 : ANF.Eval.evalBindingsPSFuel p.properties (methodUsesCodePart p.methods p.properties m)
                                      codePart Lower.defaultInlineBudget p.methods initialAnf m.body <;>
                                  cases hE2 : ANF.Eval.evalBindingsPSFuel p.properties (methodUsesCodePart p.methods p.properties m)
                                      codePart Lower.defaultInlineBudget p.methods anf' (Lower.renameShadowParamsBindings p.properties pNames m.body) <;>
                                  simp only [hE1, hE2] at hEvalRel hBodyAcc ⊢
                                  all_goals first | exact hBodyAcc | exact False.elim hEvalRel

/-- Per-method stateful simulation theorem (depth-1 `evalBindingsPS` compatibility wrapper). -/
theorem statefulMethod_core_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray)
    (sp : StatefulBodySplit) (decoded : List StackOp)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : checkStatefulMethodFull p m = true)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hPushTx : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag sp.bv) decoded)
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) := by
  unfold checkStatefulMethodFull at hVer
  simp only [Bool.and_eq_true] at hVer
  have hFuel := statefulMethod_core_acceptAgrees_fuel p m Γ0 codePart sp decoded initialAnf initialStack
    hVer.2 hSplit hΓ0 hPushTx hEntry
  have hEq : ANF.Eval.evalBindingsPSFuel p.properties (methodUsesCodePart p.methods p.properties m)
      codePart Lower.defaultInlineBudget p.methods initialAnf m.body =
      ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
      codePart p.methods initialAnf m.body :=
    ANF.Eval.evalBindingsPSFuel_eq_evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
      codePart (Lower.defaultInlineBudget - 1) p.methods initialAnf m.body hVer.1
  rwa [hEq] at hFuel

/-- **Headline Wave 8 End-to-End Stateful Compiler Soundness Theorem (Arbitrary-Depth Private Helpers).** -/
theorem compileSafe_compSim_stateful_nestedCall_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray)
    (sp : StatefulBodySplit) (decoded : List StackOp)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulFuelVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hPushTx : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag sp.bv) decoded)
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel p.properties (methodUsesCodePart p.methods p.properties m)
        codePart Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  unfold compSimStatefulFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      have hNameNe := checkStatefulMethodFullFuel_name_ne_constructor hVer
      have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
        unfold Pipeline.compileSafe at hComp
        cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
        | error e => simp [hVal, Bind.bind, Except.bind] at hComp
        | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
      have ⟨hPubShape, _⟩ :=
        Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
      have hEmitSingle :
          bytes = Emit.emitOpsFast (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops) := by
        rw [hBytesEq]; unfold Emit.emitFast; rw [hPubShape]; rfl
      rw [hEmitSingle]
      exact statefulMethod_core_acceptAgrees_fuel p m Γ0 codePart sp decoded initialAnf initialStack
        hVer hSplit hΓ0 hPushTx hEntry

/-- **Headline Wave 3a End-to-End Stateful Compiler Soundness Theorem.**

For ANY single-public-method stateful contract `p` accepted by the decidable
static gate `compSimStatefulVerifiedB p = true`, given any `PushTxBindingSound`
witness for its `OP_PUSH_TX` binding blob (`decoded`), whenever
`Pipeline.compileSafe p = .ok bytes`, executing the parsed wire bytes via
`Pipeline.Soundness.runParsedBytes` agrees with `ANF.Eval.evalBindingsPS` under
consensus-faithful `acceptAgrees` on **every** symbolic well-typed entry state
`(initialAnf, initialStack)` satisfying `StatefulEntryInv`.

Zero `sorry`, zero `native_decide`, zero new axioms. -/
theorem compileSafe_compSim_stateful_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray)
    (sp : StatefulBodySplit) (decoded : List StackOp)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hPushTx : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag sp.bv) decoded)
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  unfold compSimStatefulVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      have hNameNe := checkStatefulMethodFull_name_ne_constructor hVer
      have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
        unfold Pipeline.compileSafe at hComp
        cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
        | error e => simp [hVal, Bind.bind, Except.bind] at hComp
        | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
      have ⟨hPubShape, _⟩ :=
        Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
      have hEmitSingle :
          bytes = Emit.emitOpsFast (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops) := by
        rw [hBytesEq]; unfold Emit.emitFast; rw [hPubShape]; rfl
      rw [hEmitSingle]
      exact statefulMethod_core_acceptAgrees p m Γ0 codePart sp decoded initialAnf initialStack
        hVer hSplit hΓ0 hPushTx hEntry

end CompSim
end RunarVerification.Stack
