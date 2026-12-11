import RunarVerification.Stack.CompSim.StatefulBody
import RunarVerification.Stack.CompSim.PeepholeIf
import RunarVerification.Stack.CompSim.StatefulEmit
import RunarVerification.Pipeline.Defs
import RunarVerification.Pipeline.Foundation
import RunarVerification.Pipeline.ConsumeArithUpdate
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
    (arrayElems : List (String × List String)) :
    ∀ (xs ys : List ANFBinding) (idx : Nat) (sm : StackMap),
      (∀ (i : Nat) (b : ANFBinding) (m : StackMap), b ∈ xs →
        (Lower.lowerValueP progMethods props budget i lu outerProt localBindings
          constInts m b.name b.value [] insideBranch arrayElems).2.2 = localBindings) →
      let r1 := Lower.lowerBindingsP progMethods props budget idx lu outerProt localBindings
        constInts sm xs [] insideBranch arrayElems
      let r2 := Lower.lowerBindingsP progMethods props budget (idx + xs.length) lu outerProt localBindings
        constInts r1.2 ys [] insideBranch arrayElems
      Lower.lowerBindingsP progMethods props budget idx lu outerProt localBindings
        constInts sm (xs ++ ys) [] insideBranch arrayElems = (r1.1 ++ r2.1, r2.2)
  | [], ys, idx, sm, _ => by
      dsimp only
      simp [Lower.lowerBindingsP]
  | ⟨bn, bv, bl⟩ :: xs, ys, idx, sm, hLB => by
      dsimp only
      have hLB0 : (Lower.lowerValueP progMethods props budget idx lu outerProt localBindings
          constInts sm bn bv [] insideBranch arrayElems).2.2 = localBindings :=
        hLB idx ⟨bn, bv, bl⟩ sm (List.mem_cons_self ..)
      have hLBRest : ∀ (i : Nat) (b : ANFBinding) (m : StackMap), b ∈ xs →
          (Lower.lowerValueP progMethods props budget i lu outerProt localBindings
            constInts m b.name b.value [] insideBranch arrayElems).2.2 = localBindings :=
        fun i b m hb => hLB i b m (List.mem_cons_of_mem _ hb)
      rw [List.cons_append, Lower.lowerBindingsP.eq_2, Lower.lowerBindingsP.eq_2]
      dsimp only
      simp only [hLB0]
      have ih := lowerBindingsP_append_of_constLB progMethods props budget lu outerProt localBindings
        constInts insideBranch arrayElems xs ys (idx + 1)
        (Lower.lowerValueP progMethods props budget idx lu outerProt localBindings
          constInts sm bn bv [] insideBranch arrayElems).2.1 hLBRest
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
    (methods : List ANFMethod) (s : ANF.Eval.State) (ref : String) :
    ANF.Eval.evalValuePS props uc cp methods s (.assert ref) =
    (do
      let v ← ANF.Eval.lookupRef s ref
      match v with
      | .vBool true  => .ok (.vBool true, s)
      | .vBool false => .error .assertFailed
      | _            => .error (.typeError "assert expects boolean")) := by
  unfold ANF.Eval.evalValuePS; rfl

private theorem lookupBinding_addBinding_self_s (s : ANF.Eval.State) (nm : String) (v : Value) :
    (s.addBinding nm v).lookupBinding nm = some v := by
  simp [ANF.Eval.State.lookupBinding, ANF.Eval.State.addBinding]

theorem evalValuePS_checkPreimage (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (s : ANF.Eval.State)
    (pre : String) (flag : Option Nat) (bv : BindingVariant) :
    ANF.Eval.evalValuePS props uc cp methods s (.checkPreimage pre flag bv) =
    (do
      let pv ← ANF.Eval.lookupRef s pre
      match pv.asBytes? with
      | some bytes =>
          if !(ANF.Eval.Crypto.checkPreimage bytes) then
            .ok (.vBool false, s)
          else if uc then do
            ANF.Eval.authCodePartChecked props bytes cp
            .ok (.vBool (decide (bytes.size > 0)), s)
          else
            .ok (.vBool (decide (bytes.size > 0)), s)
      | none => .error (.typeError "checkPreimage expects bytes")) := by
  unfold ANF.Eval.evalValuePS; rfl

/-- Exact simulation of the `[check_preimage, assert]` binding pair under
`PushTxBindingSound blob decoded`. -/
theorem sim_checkPreimage_assert
    {progMethods : List ANFMethod}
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
    (hPushTx : PushTxBindingSound (Lower.checkPreimageBindingBytesFor flag bv) decoded)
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
      (ANF.Eval.evalBindingsPS props usesCode cp progMethods anf1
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
  obtain ⟨vPre, hLookPre, hMatchPre⟩ := hInv1.tBind preRef .tBytes hTyPre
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
      rw [hPushTx.runSpec preBs rest1 stk2 rfl]
      rw [ANF.Eval.evalBindingsPS.eq_2, evalValuePS_checkPreimage]
      simp only [lookupRef_of_lookupBinding hLookPre, ANF.Eval.Value.asBytes?,
        Bind.bind, Except.bind]
      cases hCP : ANF.Eval.Crypto.checkPreimage preBs with
      | false =>
          simp only [Bool.not_false, ↓reduceIte, ANF.Eval.evalBindingsPS.eq_2, evalValuePS_assert_s,
            lookupRef_of_lookupBinding (lookupBinding_addBinding_self_s anf1 bnCP (.vBool false)),
            Bind.bind, Except.bind]
          right
          exact ⟨.assertFailed, .assertFailed, rfl, rfl⟩
      | true =>
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hFinish :
              SimResultS props cp γP st2
                (ANF.Eval.evalBindingsPS props usesCode cp progMethods
                  (anf1.addBinding bnCP (.vBool (decide (preBs.size > 0))))
                  [⟨bnAsCP, .assert bnCP, locAsCP⟩])
                (runOps [.opcode "OP_VERIFY"] stk2) := by
            rw [ANF.Eval.evalBindingsPS.eq_2, evalValuePS_assert_s]
            have hLCP := lookupBinding_addBinding_self_s anf1 bnCP (.vBool (decide (preBs.size > 0)))
            simp only [lookupRef_of_lookupBinding hLCP, Bind.bind, Except.bind]
            cases hPos : decide (preBs.size > 0) with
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
                  by dsimp only; rw [ANF.Eval.evalBindingsPS.eq_1],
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
                    by simp [StackMap.pushAnon, hInv2.tagsLenEq], fun i nm hi => ?_⟩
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

/-! ## 6. Decidable Stateful Method Checker & End-to-End Gate (`compSimStatefulVerifiedB`) -/

/-- Body-checking core of `checkStatefulMethod`, parameterized on the already-parsed
`StatefulBodySplit`. -/
def checkStatefulMethodBody (p : ANFProgram) (m : ANFMethod) (sp : StatefulBodySplit) :
    Option (List StackOp × List StackOp × List StackOp × List ValType) := do
  if m.name == "constructor" then none
  if !(distinctNamesS (m.params.map (·.name))) then none
  if !(distinctNamesS (p.properties.map (·.name))) then none
  if m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name) then none
  if !(Lower.collectRawSlots m.body).isEmpty then none
  let Γ0 ← initialParamTypes? m.params
  let usesCode := methodUsesCodePart p.methods p.properties m
  let lu := Lower.computeLastUses m.body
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
stateful public method `m`. Returns the checked split, pre-blob ops, structured
post-blob ops, and pre-blob abstract stack types on success. -/
def checkStatefulMethod (p : ANFProgram) (m : ANFMethod) :
    Option (StatefulBodySplit × List StackOp × List StackOp × List StackOp × List ValType) :=
  match splitStatefulBody m.body with
  | none => none
  | some sp =>
      match checkStatefulMethodBody p m sp with
      | none => none
      | some (rawPreS, sAuthS, rawTailS, initTypes) =>
          some (sp, rawPreS, sAuthS, rawTailS, initTypes)

/-- Decidable full verification check for a single public stateful method `m`
within `p`: body simulation (`checkStatefulMethod`), top-level `.rawBytes`
`OP_PUSH_TX` split, abstract type preservation around `sAuthS`, 4-phase
recursive peephole soundness (`peepholeIfTypesOK` or exact match), and
byte-exact emit/parse/canonicalization preconditions. -/
def checkStatefulMethodFull (p : ANFProgram) (m : ANFMethod) : Bool :=
  match checkStatefulMethod p m with
  | none => false
  | some (sp, rawPreS, sAuthS, rawTailS, initTypes) =>
      let blob := Lower.checkPreimageBindingBytesFor sp.flag sp.bv
      let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
      let finalOps := Pipeline.peepholeMethodOps loweredOps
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
                canonOpsExtRunEq preFold &&
                checkCanonMethod postFold midTypes.length
            | _, _, _ => false

/-- **Decidable Wave 3a static verification gate for single-method stateful contracts.**

Returns `true` when `p` is a well-formed single-public-method stateful contract
passing `checkStatefulMethodFull`. -/
def compSimStatefulVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] => checkStatefulMethodFull p m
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

/-- Every method passing `checkStatefulMethodFull` is non-constructor. -/
theorem checkStatefulMethodFull_name_ne_constructor {p : ANFProgram} {m : ANFMethod}
    (h : checkStatefulMethodFull p m = true) : m.name ≠ "constructor" := by
  intro heq
  unfold checkStatefulMethodFull at h
  cases hM : checkStatefulMethod p m with
  | none => simp [hM] at h
  | some _ =>
      unfold checkStatefulMethod at hM
      cases hSp : splitStatefulBody m.body with
      | none => simp [hSp] at hM
      | some sp =>
          simp only [hSp] at hM
          unfold checkStatefulMethodBody at hM
          simp [heq] at hM

/-- The `StatefulBodySplit` returned by `checkStatefulMethod` always equals the
split from `splitStatefulBody`. -/
theorem checkStatefulMethod_split_eq {p : ANFProgram} {m : ANFMethod}
    {sp sp' : StatefulBodySplit} {rawPreS sAuthS rawTailS : List StackOp} {initTypes : List ValType}
    (hChk : checkStatefulMethod p m = some (sp', rawPreS, sAuthS, rawTailS, initTypes))
    (hSplit : splitStatefulBody m.body = some sp) :
    sp' = sp := by
  unfold checkStatefulMethod at hChk
  rw [hSplit] at hChk
  cases hB : checkStatefulMethodBody p m sp with
  | none => simp [hB] at hChk
  | some q =>
      rcases q with ⟨a, b, c, d⟩
      simp only [hB, Option.some.injEq, Prod.mk.injEq] at hChk
      exact hChk.1.symm

/-- Per-method stateful simulation theorem (factored for reuse by both single-method
`compileSafe_compSim_stateful_acceptAgrees` and multi-method `StatefulDispatch`). -/
theorem statefulMethod_core_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray)
    (sp : StatefulBodySplit) (decoded : List StackOp)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : checkStatefulMethodFull p m = true)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hPushTx : PushTxBindingSound (Lower.checkPreimageBindingBytesFor sp.flag sp.bv) decoded)
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) := by
  -- 1. Unpack the decidable per-method gate `hVer`.
  dsimp only
  unfold checkStatefulMethodFull at hVer
  cases hChkM0 : checkStatefulMethod p m with
  | none => simp [hChkM0] at hVer
  | some quint =>
      rcases quint with ⟨sp', rawPreS, sAuthS0, rawTailS0, initTypes⟩
      have hSpEq : sp' = sp := checkStatefulMethod_split_eq hChkM0 hSplit
      subst sp'
      simp only [hChkM0] at hVer
      have hChkM : checkStatefulMethodBody p m sp = some (rawPreS, sAuthS0, rawTailS0, initTypes) := by
        unfold checkStatefulMethod at hChkM0
        rw [hSplit] at hChkM0
        cases hB : checkStatefulMethodBody p m sp with
        | none => simp [hB] at hChkM0
        | some q =>
            rcases q with ⟨a, b, c, d⟩
            simp only [hB, Option.some.injEq, Prod.mk.injEq] at hChkM0
            obtain ⟨_, rfl, rfl, rfl, rfl⟩ := hChkM0
            rfl
      -- Unpack `checkStatefulMethodBody p m sp = some (rawPreS, sAuthS0, rawTailS0, initTypes)`.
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
                      simp only [hDistProps, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChkM
                      cases hShad : m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name) with
                      | true => simp [hShad] at hChkM
                      | false =>
                          simp only [hShad, Bool.false_eq_true, ↓reduceIte] at hChkM
                          cases hRawEmpty : (Lower.collectRawSlots m.body).isEmpty with
                          | false =>
                              simp only [hRawEmpty, Bool.not_false, ↓reduceIte] at hChkM
                              cases hChkM
                          | true =>
                              simp only [hRawEmpty, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hChkM
                              let usesCode := methodUsesCodePart p.methods p.properties m
                              let lu := Lower.computeLastUses m.body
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
                                                                                          let loweredOps := (Lower.lowerMethod p.methods p.properties m).ops
                                                                                          let finalOps := Pipeline.peepholeMethodOps loweredOps
                                                                                          cases hSplitRaw : splitAtRawBytes finalOps with
                                                                                          | none => simp [loweredOps, finalOps, hSplitRaw] at hVer
                                                                                          | some tri =>
                                                                                              rcases tri with ⟨peepPre, blob', peepPost⟩
                                                                                              simp only [loweredOps, finalOps, hSplitRaw] at hVer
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
                                                                                                                                    rw [hPushTx.runSpec preBs rest1 s1' hStk1] at hR2
                                                                                                                                    cases hCP : ANF.Eval.Crypto.checkPreimage preBs with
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
                                                                                                                            have hE := scriptAccepts_parseScript_emitOpsFast_splitRawPushTx
                                                                                                                              finalOps peepPre peepPost peepPreS peepPostS decoded blob
                                                                                                                              (.tBytes :: midTail).length hSplitRaw hSPeepPre hSPeepPost
                                                                                                                              hPushTx hEmitPre hEmitPost hFixPre hCanonPost initialStack hAfterDec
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
                                                                                                                                        rw [hPushTx.runSpec preBs rest1 s1' hStk1]
                                                                                                                                        cases hCP : ANF.Eval.Crypto.checkPreimage preBs with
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
                                                                                                                              false bodyArrayElems st0 st1 initialAnf initialStack sp.preBs hInv0 hPreChk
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
                                                                                                                            evalBindingsPS_append, evalBindingsPS_append, evalBindingsPS_append]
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
                                                                                                                            have hSimCP := sim_checkPreimage_assert (progMethods := p.methods)
                                                                                                                              (bnCP := sp.bnCP) (bnAsCP := sp.bnAsCP)
                                                                                                                              (locCP := sp.locCP) (locAsCP := sp.locAsCP)
                                                                                                                              hInv1 hDPre hTyPre hTagPre hPushTx hScriptLvl hCodeMatch hConsCP
                                                                                                                            rcases hSimCP with ⟨anf2, stk2, hAnf2, hStk2, hInv2⟩ | ⟨e1, e2, hErrA2, hErrS2⟩
                                                                                                                            · dsimp only [s0, s1, sAuthS, sm1]
                                                                                                                              rw [hAnf2, hStk2]; simp only [Bind.bind, Except.bind]
                                                                                                                              -- Phase C: `postBs`.
                                                                                                                              have ⟨_, postBsS', hPostS', hSimPost⟩ :=
                                                                                                                                sim_statefulBindings p.methods p.properties usesCode codePart Γ0
                                                                                                                                  hNodupProps Lower.defaultInlineBudget idxPost lu [] bodyConstInts
                                                                                                                                  false bodyArrayElems st2 st3 anf2 stk2 sp.postBs hInv2 hPostChk
                                                                                                                              have hPostSEq : postBsS' = postBsS := by
                                                                                                                                have hEq : some postBsS' = some postBsS := hPostS'.symm.trans hPostS
                                                                                                                                exact Option.some.inj hEq
                                                                                                                              rw [hPostSEq] at hSimPost
                                                                                                                              rcases hSimPost with ⟨anf3, stk3, hAnf3, hStk3, hInv3⟩ | ⟨e1, e2, hErrA3, hErrS3⟩
                                                                                                                              · rw [hAnf3, hStk3]; simp only [Bind.bind, Except.bind]
                                                                                                                                -- Phase D: terminal `assert sp.termRef` (elided `OP_VERIFY` + `OP_NIP` cleanup).
                                                                                                                                obtain ⟨vTerm, hLookTerm, hMatchTerm⟩ := hInv3.tBind sp.termRef .tBool hTyTerm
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
                                                                                                                                    rw [ANF.Eval.evalBindingsPS.eq_2, evalValuePS_assert_s]
                                                                                                                                    simp only [lookupRef_of_lookupBinding hLookTerm, Bind.bind, Except.bind]
                                                                                                                                    cases bvTerm with
                                                                                                                                    | true =>
                                                                                                                                        dsimp only
                                                                                                                                        rw [ANF.Eval.evalBindingsPS.eq_1]
                                                                                                                                        simp [scriptAccepts, Stack.Eval.topTruthy, Stack.Eval.asBool?, Except.toOption]
                                                                                                                                    | false =>
                                                                                                                                        simp [scriptAccepts, Stack.Eval.topTruthy, Stack.Eval.asBool?, Except.toOption]
                                                                                                                              · rw [hErrA3, hErrS3]; simp [scriptAccepts, Bind.bind, Except.bind, Except.toOption]
                                                                                                                            · dsimp only [s0, s1, sAuthS, sm1]
                                                                                                                              rw [hErrA2, hErrS2]; simp [scriptAccepts, Bind.bind, Except.bind, Except.toOption]
                                                                                                                          · rw [hErrA1, hErrS1]; simp [scriptAccepts, Bind.bind, Except.bind, Except.toOption]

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
    (hPushTx : PushTxBindingSound (Lower.checkPreimageBindingBytesFor sp.flag sp.bv) decoded)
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
