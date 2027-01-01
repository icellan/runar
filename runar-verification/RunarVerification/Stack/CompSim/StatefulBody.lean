import RunarVerification.Stack.CompSim.StatefulHelpers
import RunarVerification.Stack.CompSim.StatefulMath
import RunarVerification.Stack.CompSim.StatefulCrypto
import RunarVerification.Stack.CompSim.StatefulIf

/-!
# Compositional Simulation — Stateful Body Binding & `if`-Branch Simulation (`StatefulBody`)

Proves arbitrary-depth compositional simulation between `ANF.Eval.evalBindingsPS`
and `Lower.lowerBindingsP` (paired with `structureFlatIfs`) over the 5-tag
stateful invariant `SStateInv`, covering:

* `loadParam`, `loadProp` (both on-stack mutable and off-stack readonly/default),
  `loadConst` (`int`, `bool`, `bytes`, `refAlias`, `thisRef`)
* `binOp`, `unaryOp`, `assert`
* `call`: all 17 `simpleBuiltinSig?` builtins, `len`, `substr`, all 13 BIP-143
  `isPreimageExtractor` extractors, `buildChangeOutput`, `computeStateOutput`
* `deserializeState` (fixed-width state fields)
* `updateProp` (top-level mutable state update with stale-slot cleanup)
* `getStateScript`, `addOutput`, `addRawOutput`, `addDataOutput`
* `ifVal` (value-producing `if-else` with `results = []`, non-empty arms,
  and asymmetric parent-slot cleanup via `removeConsumedAtDepths`)

Zero axioms, zero `sorry`, zero `native_decide`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Lower (StackMap)

/-! ## 1. `noFlatIfTokens` & `structureFlatIfs` Combinators -/

theorem noFlatIfTokens_loadRefLiveParam (sm : StackMap) (nm : String)
    (ci : Nat) (lu : List (String × Nat)) (outerProt : List String) :
    noFlatIfTokens (Lower.loadRefLiveParam sm nm ci lu outerProt).1 = true :=
  noFlatIfTokens_bringToTop sm nm _

theorem noFlatIfTokens_loadRefLiveCopy (sm : StackMap) (nm : String) :
    noFlatIfTokens (Lower.loadRefLiveCopy sm nm).1 = true :=
  noFlatIfTokens_bringToTop sm nm false

theorem noFlatIfTokens_lowerArgsLive (ci : Nat) (lu : List (String × Nat))
    (outerProt allOps : List String) (args : List String) (sm : StackMap) :
    noFlatIfTokens (Lower.lowerArgsLive ci lu outerProt allOps sm args).1 = true := by
  induction args generalizing sm with
  | nil => simp [Lower.lowerArgsLive, noFlatIfTokens]
  | cons a rest ih =>
      unfold Lower.lowerArgsLive
      dsimp only
      rw [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand, ih]; rfl

/-! ## 2. Stateful Checker Helpers (`mergeTags`) -/

def mergeTags : List STag → List STag → List STag
  | [], [] => []
  | t1 :: ts1, t2 :: ts2 => (if t1 == t2 then t1 else .dead) :: mergeTags ts1 ts2
  | _, _ => []

theorem length_mergeTags : ∀ (t1 t2 : List STag),
    t1.length = t2.length → (mergeTags t1 t2).length = t1.length
  | [], [], _ => rfl
  | _ :: ts1, _ :: ts2, h => by
      simp only [mergeTags, List.length_cons] at h ⊢
      exact congrArg Nat.succ (length_mergeTags ts1 ts2 (Nat.succ.inj h))
  | [], _ :: _, h => by simp at h
  | _ :: _, [], h => by simp at h

theorem statefulInv_mergeTags_left {cp : ByteArray} {sm : StackMap} {t1 t2 : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm t1 anf stk) (hLen : t1.length = t2.length) :
    StatefulInv cp sm (mergeTags t1 t2) anf stk := by
  refine ⟨hInv.lenEq, by rw [length_mergeTags t1 t2 hLen, hInv.tagsLenEq], ?_, hInv.txCtxEq⟩
  intro i nm hi
  have hSlot := hInv.slotEq i nm hi
  have hGet : ∀ (a b : List STag) (k : Nat), a.length = b.length →
      (mergeTags a b)[k]? =
        match a[k]?, b[k]? with
        | some x, some y => some (if x == y then x else .dead)
        | _, _ => none := by
    intro a
    induction a with
    | nil => intro b k hl; cases b with | nil => simp [mergeTags] | cons _ _ => simp at hl
    | cons x xs ih =>
        intro b k hl
        cases b with
        | nil => simp at hl
        | cons y ys =>
            cases k with
            | zero => rfl
            | succ k' => exact ih ys k' (Nat.succ.inj hl)
  rw [hGet t1 t2 i hLen]
  cases ha : t1[i]? with
  | none => simp
  | some x =>
      cases hb : t2[i]? with
      | none => simp
      | some y =>
          by_cases hxy : x = y
          · subst hxy
            have hbeq : (x == x) = true := beq_self_eq_true x
            simp only [hbeq, ↓reduceIte]
            rw [ha] at hSlot; exact hSlot
          · have hbeq : (x == y) = false := beq_false_of_ne hxy
            simp [hbeq]

theorem statefulInv_mergeTags_right {cp : ByteArray} {sm : StackMap} {t1 t2 : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm t2 anf stk) (hLen : t1.length = t2.length) :
    StatefulInv cp sm (mergeTags t1 t2) anf stk := by
  have hComm : ∀ (a b : List STag), a.length = b.length → mergeTags a b = mergeTags b a := by
    intro a
    induction a with
    | nil => intro b h; cases b with | nil => rfl | cons _ _ => simp at h
    | cons x xs ih =>
        intro b h
        cases b with
        | nil => simp at h
        | cons y ys =>
            simp only [mergeTags, ih ys (Nat.succ.inj h)]
            by_cases hxy : x = y
            · subst hxy; simp
            · have h1 : (x == y) = false := beq_false_of_ne hxy
              have h2 : (y == x) = false := beq_false_of_ne (Ne.symm hxy)
              simp [h1, h2]
  rw [hComm t1 t2 hLen]
  exact statefulInv_mergeTags_left hInv hLen.symm

/-! ## 3. Helper Lemmas for `removeConsumedAtDepths`, `deserializeState`, & Multi-Arg Loads -/

def applyDropDepthsTags : List STag → List Nat → List STag
  | tags, [] => tags
  | tags, d :: ds => applyDropDepthsTags (tags.eraseIdx d) ds

def checkDropDepthsPos : Nat → List Nat → Bool
  | _, [] => true
  | len, d :: ds => decide (1 ≤ d ∧ d < len) && checkDropDepthsPos (len - 1) ds

private theorem runOps_removeConsumedAtDepths_go_s {cp : ByteArray} {anf : ANF.Eval.State} :
    ∀ (ds : List Nat) (sm : StackMap) (tags : List STag) (v0 : Value) (rest : List Value)
      (stk : StackState),
      stk.stack = v0 :: rest →
      StatefulInv cp sm tags anf stk →
      checkDropDepthsPos sm.length ds = true →
      ∃ rest',
        runOps (Lower.removeConsumedAtDepths.go sm ds).1 stk =
          .ok { stk with stack := v0 :: rest' } ∧
        StatefulInv cp (Lower.removeConsumedAtDepths.go sm ds).2
          (applyDropDepthsTags tags ds) anf { stk with stack := v0 :: rest' }
  | [], sm, tags, v0, rest, stk, hStk, hInv, _ => by
      refine ⟨rest, ?_, ?_⟩
      · cases stk; simp only at hStk; subst hStk; simp [Lower.removeConsumedAtDepths.go, runOps]
      · cases stk; simp only at hStk; subst hStk; exact hInv
  | d :: ds, sm, tags, v0, rest, stk, hStk, hInv, hChk => by
      simp only [checkDropDepthsPos, Bool.and_eq_true, decide_eq_true_eq] at hChk
      obtain ⟨⟨hGe1, hLt⟩, hChkRest⟩ := hChk
      have hLenStk : (v0 :: rest).length = sm.length := by rw [← hStk, hInv.lenEq]
      have hInvErase := statefulInv_eraseIdx hInv d hLt
      have hEraseHead : ∃ rest1, stk.stack.eraseIdx d = v0 :: rest1 := by
        cases d with
        | zero => omega
        | succ d' => exact ⟨rest.eraseIdx d', by rw [hStk]; rfl⟩
      obtain ⟨rest1, hEr1⟩ := hEraseHead
      have hStepRun :
          runOps (if d = 0 then [.drop]
                  else if d = 1 then [.nip]
                  else if d = 2 then [.opcode "OP_ROT", .drop]
                  else [.push (.bigint (Int.ofNat d)), .opcode "OP_ROLL", .drop]) stk =
          .ok { stk with stack := v0 :: rest1 } := by
        cases d with
        | zero => omega
        | succ d1 =>
            cases d1 with
            | zero =>
                cases rest with
                | nil => simp at hLenStk; omega
                | cons v1 r1 =>
                    simp only [hStk, List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] at hEr1
                    injection hEr1 with _ hR1; subst hR1
                    cases stk; simp only at hStk; subst hStk
                    simp [runOps, stepNonIf, applyNip]
            | succ d2 =>
                cases d2 with
                | zero =>
                    rcases rest with _ | ⟨v1, _ | ⟨v2, r2⟩⟩ <;> try (simp at hLenStk; omega)
                    simp only [hStk, List.eraseIdx_cons_succ, List.eraseIdx_cons_zero] at hEr1
                    injection hEr1 with _ hR1; subst hR1
                    cases stk; simp only at hStk; subst hStk
                    simp [runOps, stepNonIf, runOpcode, applyRot, applyDrop]
                | succ d3 =>
                    have hNotLe : ¬(rest.length ≤ d3 + 2) := by simp at hLenStk; omega
                    have hErEq : (v0 :: rest).eraseIdx (d3 + 3) = v0 :: rest1 := by rw [← hStk, hEr1]
                    have hNN : ¬((↑d3 + 1 + 1 + 1 : Int) < 0) := by omega
                    have hTN : ((↑d3 + 1 + 1 + 1 : Int)).toNat = d3 + 3 := by omega
                    cases stk; simp only at hStk; subst hStk
                    simp [runOps, stepNonIf, runOpcode, applyRoll, applyDrop,
                      StackState.push, StackState.pop?, asNonNegativeNat?,
                      asInt?, hNN, hTN, hNotLe, hErEq]
      have hLenSm' : (sm.removeAtDepth d).length = sm.length - 1 := by
        rw [removeAtDepth_eq_eraseIdx, List.length_eraseIdx_of_lt hLt]
      have hInv1 : StatefulInv cp (sm.removeAtDepth d) (tags.eraseIdx d) anf
          { stk with stack := v0 :: rest1 } := by
        rw [removeAtDepth_eq_eraseIdx]; simpa [hEr1] using hInvErase
      have hIH := runOps_removeConsumedAtDepths_go_s ds (sm.removeAtDepth d) (tags.eraseIdx d)
        v0 rest1 { stk with stack := v0 :: rest1 } rfl hInv1 (by rw [hLenSm']; exact hChkRest)
      obtain ⟨rest', hRunR, hInvR⟩ := hIH
      refine ⟨rest', ?_, hInvR⟩
      unfold Lower.removeConsumedAtDepths.go
      rw [runOps_append, hStepRun]
      exact hRunR

def statePropDecodedValType (t : ANFType) : ValType :=
  if statePropIsNumeric t then .tInt else .tBytes

def deserializeStateSm (sm : StackMap) (ps : List ANFProperty) : StackMap :=
  ps.foldl (fun m p => m.push p.name) sm

def deserializeStateTags (sm : StackMap) (tags : List STag) : List ANFProperty → List STag
  | [] => tags
  | p :: ps =>
      deserializeStateTags (sm.push p.name) (.prop :: maskPropTags sm tags p.name) ps

def deserializeStateγProp (γProp : List (String × ValType)) : List ANFProperty → List (String × ValType)
  | [] => γProp
  | p :: ps => deserializeStateγProp ((p.name, statePropDecodedValType p.type) :: γProp) ps

theorem typedProp_setProp_cons {γProp : List (String × ValType)} {anf : ANF.Eval.State}
    (hTP : TypedProp γProp anf) (pn : String) (v : Value) (t : ValType)
    (hMatch : valMatchesType v t) :
    TypedProp ((pn, t) :: γProp) (anf.setProp pn v) := by
  intro nm tn ht
  unfold lookupType at ht
  simp only [List.find?_cons] at ht
  by_cases hEq : pn = nm
  · subst hEq
    simp only [beq_self_eq_true, Option.map_some, Option.some.injEq] at ht
    subst ht
    exact ⟨v, lookupProp_setProp_self anf pn v, hMatch⟩
  · have hNe : (pn == nm) = false := beq_false_of_ne hEq
    simp only [hNe] at ht
    obtain ⟨vn, hLn, hMn⟩ := hTP nm tn ht
    exact ⟨vn, by rw [lookupProp_setProp_ne anf pn nm v (Ne.symm hEq)]; exact hLn, hMn⟩

theorem statefulInv_push_prop {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm tags anf stk) (pn : String) (v : Value) :
    StatefulInv cp (sm.push pn) (.prop :: maskPropTags sm tags pn) (anf.setProp pn v) (stk.push v) :=
  statefulInv_push (statefulInv_setProp_only hInv pn v) pn .prop v (by simp [lookupProp_setProp_self])

theorem sStateInv_addBinding_push {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)}
    {sm : StackMap} {tags : List STag} {untouched : List String}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} {stk : StackState}
    (hInv : SStateInv props cp γP γProp sm tags untouched γB anf stk)
    (bn : String) (v : Value) (t : ValType) (hMatch : valMatchesType v t) :
    SStateInv props cp γP γProp (sm.push bn) (.bind :: maskBindTags sm tags bn)
      untouched ((bn, t) :: γB) (anf.addBinding bn v) (stk.push v) :=
  ⟨statefulInv_push_bind hInv.stkInv bn v,
   hInv.altEmpty,
   hInv.propsInv,
   typedBind_addBinding hInv.tBind bn v t hMatch,
   hInv.tParam,
   hInv.tProp⟩

theorem sStateInv_addBinding_noPush {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)}
    {sm : StackMap} {tags : List STag} {untouched : List String}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} {stk : StackState}
    (hInv : SStateInv props cp γP γProp sm tags untouched γB anf stk)
    (bn : String) (v : Value) (t : ValType) (hMatch : valMatchesType v t) :
    SStateInv props cp γP γProp sm (maskBindTags sm tags bn)
      untouched ((bn, t) :: γB) (anf.addBinding bn v) stk :=
  ⟨statefulInv_addBinding_only hInv.stkInv bn v,
   hInv.altEmpty,
   hInv.propsInv,
   typedBind_addBinding hInv.tBind bn v t hMatch,
   hInv.tParam,
   hInv.tProp⟩

theorem sStateInv_addBinding_untyped_noPush {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)}
    {sm : StackMap} {tags : List STag} {untouched : List String}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} {stk : StackState}
    (hInv : SStateInv props cp γP γProp sm tags untouched γB anf stk)
    (bn : String) (v : Value) :
    SStateInv props cp γP γProp sm (maskBindTags sm tags bn)
      untouched (γB.filter (fun kv => kv.1 != bn)) (anf.addBinding bn v) stk :=
  ⟨statefulInv_addBinding_only hInv.stkInv bn v,
   hInv.altEmpty,
   hInv.propsInv,
   typedBind_addBinding_untyped hInv.tBind bn v,
   hInv.tParam,
   hInv.tProp⟩

private theorem setProp_splitFixedStateFields_inv {props : List ANFProperty} {cp : ByteArray}
    {γP : List (String × ValType)} :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (decoded : List (String × Value))
      (sm : StackMap) (tags : List STag) (untouched : List String)
      (γB γProp : List (String × ValType))
      (anf : ANF.Eval.State) (stk : StackState) (rest : List Value),
      (∀ p ∈ ps, ∀ q ∈ props, q.readonly = true → q.name ≠ p.name) →
      ANF.Eval.splitFixedStateFields ps bs = .ok decoded →
      stk.stack = rest →
      SStateInv props cp γP γProp sm tags untouched γB anf stk →
      SStateInv props cp γP (deserializeStateγProp γProp ps)
        (deserializeStateSm sm ps)
        (deserializeStateTags sm tags ps)
        (ps.foldl (fun u p => u.filter (· != p.name)) untouched)
        γB
        (decoded.foldl (fun st kv => st.setProp kv.1 kv.2) anf)
        { stk with stack := (decoded.map Prod.snd).reverse ++ rest }
  | [], bs, decoded, sm, tags, untouched, γB, γProp, anf, stk, rest, _, hDec, hStk, hInv => by
      simp only [ANF.Eval.splitFixedStateFields, Except.ok.injEq] at hDec
      subst hDec
      cases stk; simp only at hStk; subst hStk; exact hInv
  | [p], bs, decoded, sm, tags, untouched, γB, γProp, anf, stk, rest, hNotRO, hDec, hStk, hInv => by
      simp only [ANF.Eval.splitFixedStateFields, Except.ok.injEq] at hDec
      subst hDec
      let val : Value := if statePropIsNumeric p.type then .vBigint (decodeMinimalLE bs) else .vBytes bs
      have hMatch : valMatchesType val (statePropDecodedValType p.type) := by
        dsimp only [val, statePropDecodedValType]
        cases statePropIsNumeric p.type <;> trivial
      have hStkInv := statefulInv_push_prop hInv.stkInv p.name val
      have hP' := propsInv_setProp hInv.propsInv p.name val (hNotRO p (by simp))
      have hTP' := typedProp_setProp_cons hInv.tProp p.name val (statePropDecodedValType p.type) hMatch
      refine ⟨?_, hInv.altEmpty, hP', hInv.tBind, hInv.tParam, hTP'⟩
      simpa [deserializeStateSm, deserializeStateTags, StackState.push, hStk] using hStkInv
  | p :: q :: qs, bs, decoded, sm, tags, untouched, γB, γProp, anf, stk, rest, hNotRO, hDec, hStk, hInv => by
      unfold ANF.Eval.splitFixedStateFields at hDec
      dsimp only at hDec
      by_cases hLt : bs.size < statePropFixedSize p.type
      · simp [hLt] at hDec
      · simp only [hLt, ↓reduceIte] at hDec
        cases hRest : ANF.Eval.splitFixedStateFields (q :: qs) (bs.extract (statePropFixedSize p.type) bs.size) with
        | error e => simp [hRest] at hDec
        | ok more =>
            simp only [hRest, Except.ok.injEq] at hDec
            subst hDec
            let fld := bs.extract 0 (statePropFixedSize p.type)
            let val : Value := if statePropIsNumeric p.type then .vBigint (decodeMinimalLE fld) else .vBytes fld
            have hMatch : valMatchesType val (statePropDecodedValType p.type) := by
              dsimp only [val, statePropDecodedValType]
              cases statePropIsNumeric p.type <;> trivial
            have hInv1 : SStateInv props cp γP ((p.name, statePropDecodedValType p.type) :: γProp)
                (sm.push p.name) (.prop :: maskPropTags sm tags p.name)
                (untouched.filter (· != p.name)) γB (anf.setProp p.name val)
                { stk with stack := val :: rest } := by
              refine ⟨?_, hInv.altEmpty,
                propsInv_setProp hInv.propsInv p.name val (hNotRO p (by simp)),
                hInv.tBind, hInv.tParam,
                typedProp_setProp_cons hInv.tProp p.name val (statePropDecodedValType p.type) hMatch⟩
              simpa [StackState.push, hStk] using statefulInv_push_prop hInv.stkInv p.name val
            have hSub : ∀ r ∈ q :: qs, ∀ s ∈ props, s.readonly = true → s.name ≠ r.name :=
              fun r hr => hNotRO r (List.mem_cons_of_mem p hr)
            have hIH := setProp_splitFixedStateFields_inv (q :: qs)
              (bs.extract (statePropFixedSize p.type) bs.size) more
              (sm.push p.name) (.prop :: maskPropTags sm tags p.name)
              (untouched.filter (· != p.name)) γB ((p.name, statePropDecodedValType p.type) :: γProp)
              (anf.setProp p.name val) { stk with stack := val :: rest } (val :: rest)
              hSub hRest rfl hInv1
            simpa [deserializeStateSm, deserializeStateTags, deserializeStateγProp, List.append_assoc] using hIH

private theorem setProp_splitVarStateFields_inv {props : List ANFProperty} {cp : ByteArray}
    {γP : List (String × ValType)} :
    ∀ (ps : List ANFProperty) (bs : ByteArray) (decoded : List (String × Value))
      (sm : StackMap) (tags : List STag) (untouched : List String)
      (γB γProp : List (String × ValType))
      (anf : ANF.Eval.State) (stk : StackState) (rest : List Value),
      (∀ p ∈ ps, ∀ q ∈ props, q.readonly = true → q.name ≠ p.name) →
      ANF.Eval.splitVarStateFields ps bs = .ok decoded →
      stk.stack = rest →
      SStateInv props cp γP γProp sm tags untouched γB anf stk →
      SStateInv props cp γP (deserializeStateγProp γProp ps)
        (deserializeStateSm sm ps)
        (deserializeStateTags sm tags ps)
        (ps.foldl (fun u p => u.filter (· != p.name)) untouched)
        γB
        (decoded.foldl (fun st kv => st.setProp kv.1 kv.2) anf)
        { stk with stack := (decoded.map Prod.snd).reverse ++ rest }
  | [], bs, decoded, sm, tags, untouched, γB, γProp, anf, stk, rest, _, hDec, hStk, hInv => by
      simp only [ANF.Eval.splitVarStateFields, Except.ok.injEq] at hDec
      subst hDec
      cases stk; simp only at hStk; subst hStk; exact hInv
  | [p], bs, decoded, sm, tags, untouched, γB, γProp, anf, stk, rest, hNotRO, hDec, hStk, hInv => by
      unfold ANF.Eval.splitVarStateFields at hDec
      by_cases hBs : p.type = .byteString
      · simp only [hBs, ↓reduceIte] at hDec
        cases hPD : ANF.Eval.decodePushDataChecked bs with
        | error e => simp [hPD] at hDec
        | ok dr =>
            rcases dr with ⟨data, rem⟩
            simp only [hPD] at hDec
            by_cases hRem : rem.toList ≠ []
            · simp [hRem] at hDec
            · simp only [hRem, ↓reduceIte, Except.ok.injEq] at hDec
              subst hDec
              have hMatch : valMatchesType (.vBytes data) (statePropDecodedValType p.type) := by
                simp [hBs, statePropDecodedValType, statePropIsNumeric, valMatchesType]
              have hStkInv := statefulInv_push_prop hInv.stkInv p.name (.vBytes data)
              have hP' := propsInv_setProp hInv.propsInv p.name (.vBytes data) (hNotRO p (by simp))
              have hTP' := typedProp_setProp_cons hInv.tProp p.name (.vBytes data) (statePropDecodedValType p.type) hMatch
              refine ⟨?_, hInv.altEmpty, hP', hInv.tBind, hInv.tParam, hTP'⟩
              simpa [deserializeStateSm, deserializeStateTags, StackState.push, hStk] using hStkInv
      · simp only [hBs, ↓reduceIte] at hDec
        by_cases hLt : bs.size < statePropFixedSize p.type
        · simp [hLt] at hDec
        · simp only [hLt, ↓reduceIte] at hDec
          by_cases hRem : (bs.extract (statePropFixedSize p.type) bs.size).toList ≠ []
          · simp [hRem] at hDec
          · simp only [hRem, ↓reduceIte, Except.ok.injEq] at hDec
            subst hDec
            let fld := bs.extract 0 (statePropFixedSize p.type)
            let val : Value := if statePropIsNumeric p.type then .vBigint (decodeMinimalLE fld) else .vBytes fld
            have hMatch : valMatchesType val (statePropDecodedValType p.type) := by
              dsimp only [val, statePropDecodedValType]
              cases statePropIsNumeric p.type <;> trivial
            have hStkInv := statefulInv_push_prop hInv.stkInv p.name val
            have hP' := propsInv_setProp hInv.propsInv p.name val (hNotRO p (by simp))
            have hTP' := typedProp_setProp_cons hInv.tProp p.name val (statePropDecodedValType p.type) hMatch
            refine ⟨?_, hInv.altEmpty, hP', hInv.tBind, hInv.tParam, hTP'⟩
            simpa [deserializeStateSm, deserializeStateTags, StackState.push, hStk] using hStkInv
  | p :: q :: qs, bs, decoded, sm, tags, untouched, γB, γProp, anf, stk, rest, hNotRO, hDec, hStk, hInv => by
      unfold ANF.Eval.splitVarStateFields at hDec
      by_cases hBs : p.type = .byteString
      · simp only [hBs, ↓reduceIte] at hDec
        cases hPD : ANF.Eval.decodePushDataChecked bs with
        | error e => simp [hPD] at hDec
        | ok dr =>
            rcases dr with ⟨data, rem⟩
            simp only [hPD] at hDec
            cases hRest : ANF.Eval.splitVarStateFields (q :: qs) rem with
            | error e => simp [hRest] at hDec
            | ok more =>
                simp only [hRest, Except.ok.injEq] at hDec
                subst hDec
                have hMatch : valMatchesType (.vBytes data) (statePropDecodedValType p.type) := by
                  simp [hBs, statePropDecodedValType, statePropIsNumeric, valMatchesType]
                have hInv1 : SStateInv props cp γP ((p.name, statePropDecodedValType p.type) :: γProp)
                    (sm.push p.name) (.prop :: maskPropTags sm tags p.name)
                    (untouched.filter (· != p.name)) γB (anf.setProp p.name (.vBytes data))
                    { stk with stack := .vBytes data :: rest } := by
                  refine ⟨?_, hInv.altEmpty,
                    propsInv_setProp hInv.propsInv p.name (.vBytes data) (hNotRO p (by simp)),
                    hInv.tBind, hInv.tParam,
                    typedProp_setProp_cons hInv.tProp p.name (.vBytes data) (statePropDecodedValType p.type) hMatch⟩
                  simpa [StackState.push, hStk] using statefulInv_push_prop hInv.stkInv p.name (.vBytes data)
                have hSub : ∀ r ∈ q :: qs, ∀ s ∈ props, s.readonly = true → s.name ≠ r.name :=
                  fun r hr => hNotRO r (List.mem_cons_of_mem p hr)
                have hIH := setProp_splitVarStateFields_inv (q :: qs) rem more
                  (sm.push p.name) (.prop :: maskPropTags sm tags p.name)
                  (untouched.filter (· != p.name)) γB ((p.name, statePropDecodedValType p.type) :: γProp)
                  (anf.setProp p.name (.vBytes data)) { stk with stack := .vBytes data :: rest } (.vBytes data :: rest)
                  hSub hRest rfl hInv1
                simpa [deserializeStateSm, deserializeStateTags, deserializeStateγProp, List.append_assoc] using hIH
      · simp only [hBs, ↓reduceIte] at hDec
        by_cases hLt : bs.size < statePropFixedSize p.type
        · simp [hLt] at hDec
        · simp only [hLt, ↓reduceIte] at hDec
          cases hRest : ANF.Eval.splitVarStateFields (q :: qs) (bs.extract (statePropFixedSize p.type) bs.size) with
          | error e => simp [hRest] at hDec
          | ok more =>
              simp only [hRest, Except.ok.injEq] at hDec
              subst hDec
              let fld := bs.extract 0 (statePropFixedSize p.type)
              let val : Value := if statePropIsNumeric p.type then .vBigint (decodeMinimalLE fld) else .vBytes fld
              have hMatch : valMatchesType val (statePropDecodedValType p.type) := by
                dsimp only [val, statePropDecodedValType]
                cases statePropIsNumeric p.type <;> trivial
              have hInv1 : SStateInv props cp γP ((p.name, statePropDecodedValType p.type) :: γProp)
                  (sm.push p.name) (.prop :: maskPropTags sm tags p.name)
                  (untouched.filter (· != p.name)) γB (anf.setProp p.name val)
                  { stk with stack := val :: rest } := by
                refine ⟨?_, hInv.altEmpty,
                  propsInv_setProp hInv.propsInv p.name val (hNotRO p (by simp)),
                  hInv.tBind, hInv.tParam,
                  typedProp_setProp_cons hInv.tProp p.name val (statePropDecodedValType p.type) hMatch⟩
                simpa [StackState.push, hStk] using statefulInv_push_prop hInv.stkInv p.name val
              have hSub : ∀ r ∈ q :: qs, ∀ s ∈ props, s.readonly = true → s.name ≠ r.name :=
                fun r hr => hNotRO r (List.mem_cons_of_mem p hr)
              have hIH := setProp_splitVarStateFields_inv (q :: qs)
                (bs.extract (statePropFixedSize p.type) bs.size) more
                (sm.push p.name) (.prop :: maskPropTags sm tags p.name)
                (untouched.filter (· != p.name)) γB ((p.name, statePropDecodedValType p.type) :: γProp)
                (anf.setProp p.name val) { stk with stack := val :: rest } (val :: rest)
                hSub hRest rfl hInv1
              simpa [deserializeStateSm, deserializeStateTags, deserializeStateγProp, List.append_assoc] using hIH

private theorem noFlatIfTokens_loadRef_of_some {sm : StackMap} {nm : String} {d : Nat}
    (hD : sm.depth? nm = some d) :
    noFlatIfTokens (Lower.loadRef sm nm) = true := by
  unfold Lower.loadRef
  rw [hD]
  match d with
  | 0 => simp [noFlatIfTokens]
  | 1 => simp [noFlatIfTokens]
  | _ + 2 => simp [noFlatIfTokens]

private theorem runOps_loadRef_codePart {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {v0 : Value} {rest : List Value} {dCp : Nat}
    (hInv : StatefulInv cp sm tags anf stk)
    (hD : sm.depth? "_codePart" = some dCp)
    (hTag : tags[dCp]? = some .codePart)
    (hNe0 : dCp ≠ 0)
    (hStk : stk.stack = v0 :: rest) :
    ∀ (sc : ByteArray),
      runOps (Lower.loadRef sm "_codePart") { stk with stack := .vBytes sc :: rest } =
        .ok { stk with stack := .vBytes cp :: .vBytes sc :: rest } := by
  intro sc
  have hSmAt : sm[dCp]? = some (some "_codePart") := (depth?_some_getElem? hD).2
  have hSlot := hInv.slotEq dCp "_codePart" hSmAt
  rw [hTag] at hSlot
  have hStkAt : stk.stack[dCp]? = some (.vBytes cp) := hSlot.2
  rw [hStk] at hStkAt
  unfold Lower.loadRef
  rw [hD]
  cases dCp with
  | zero => exact absurd rfl hNe0
  | succ d' =>
      cases d' with
      | zero =>
          cases rest with
          | nil => simp at hStkAt
          | cons v1 r' =>
              simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hStkAt
              subst hStkAt
              simp [runOps, stepNonIf, applyOver]
      | succ d'' =>
          have hAtNew : ((Value.vBytes sc :: rest)[d'' + 1 + 1]? : Option Value) = some (.vBytes cp) := by
            simpa using hStkAt
          have hLen : ¬(rest.length ≤ d'' + 1) := by
            have h1 := (depth?_some_getElem? hD).1
            have h2 := hInv.lenEq
            rw [hStk] at h2; simp at h2; omega
          simp [runOps, stepNonIf, applyPickStruct, StackState.push, hAtNew, hLen]

/-! ## 4. Stateful Multi-Argument Loader (`checkSArgsLive` & `runOps_loadArgsLive_stateful`) -/

def checkSArgsLive (ci : Nat) (lu : List (String × Nat)) (outerProt allArgs : List String)
    (γB : List (String × ValType)) :
    List String → List ValType → StackMap → List STag → Option (StackMap × List STag)
  | [], [], sm, tags => some (sm, tags)
  | a :: as, t :: ts, sm, tags =>
      match sm.depth? a, lookupType γB a with
      | some d, some ta =>
          if tags[d]? == some .bind && ta == t then
            let c := Lower.operandConsume lu outerProt a allArgs ci
            let (_, sm1) := Lower.loadRefOperand sm a allArgs ci lu outerProt
            let t1 := bringToTopSTags tags d c
            checkSArgsLive ci lu outerProt allArgs γB as ts sm1 t1
          else none
      | _, _ => none
  | _, _, _, _ => none

theorem runOps_loadArgsLive_1 {cp : ByteArray} {ci : Nat} {lu : List (String × Nat)}
    {outerProt : List String} {γB : List (String × ValType)}
    {sm sm' : StackMap} {tags tags' : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {a : String} {t : ValType}
    (hInv : StatefulInv cp sm tags anf stk)
    (hTB : TypedBind γB anf)
    (hChk : checkSArgsLive ci lu outerProt [a] γB [a] [t] sm tags = some (sm', tags')) :
    ∃ v rest,
      ANF.Eval.lookupRef anf a = .ok v ∧
      valMatchesType v t ∧
      sm' = (Lower.lowerArgsLive ci lu outerProt [a] sm [a]).2 ∧
      runOps (Lower.lowerArgsLive ci lu outerProt [a] sm [a]).1 stk =
        .ok { stk with stack := v :: rest } ∧
      StatefulInv cp sm' tags' anf { stk with stack := v :: rest } := by
  unfold checkSArgsLive at hChk
  cases hD : sm.depth? a with
  | none => simp [hD] at hChk
  | some d =>
      cases hTy : lookupType γB a with
      | none => simp [hD, hTy] at hChk
      | some ta =>
          simp only [hD, hTy] at hChk
          by_cases hOk : (tags[d]? == some .bind && ta == t) = true
          · simp only [hOk, ↓reduceIte, checkSArgsLive, Option.some.injEq, Prod.mk.injEq] at hChk
            obtain ⟨rfl, rfl⟩ := hChk
            simp only [Bool.and_eq_true, beq_iff_eq] at hOk
            obtain ⟨hTag, rfl⟩ := hOk
            obtain ⟨v, hLook, hSh, hMatch⟩ := hTB a ta hTy
            let c := Lower.operandConsume lu outerProt a [a] ci
            have hLoad := runOps_loadBind c hInv hD hTag hLook
            refine ⟨v, if c then stk.stack.eraseIdx d else stk.stack, lookupRef_of_lookupBinding hLook hSh, hMatch, ?_, ?_, ?_⟩
            · simp [Lower.lowerArgsLive]
            · simp only [Lower.lowerArgsLive, Lower.loadRefOperand, List.append_nil]
              exact hLoad.1
            · simpa [Lower.loadRefOperand] using hLoad.2.2
          · simp [hOk] at hChk

private theorem bringToTop_preserves_top1_s {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {v0 : Value} {r0 : List Value}
    {nm : String} {d : Nat} {v : Value} (consume : Bool)
    (hInv : StatefulInv cp sm tags anf stk)
    (hStk : stk.stack = v0 :: r0)
    (hD : sm.depth? nm = some d)
    (hTag : tags[d]? = some .bind)
    (hLook : anf.lookupBinding nm = some v)
    (hSafe : consume = false ∨ 1 ≤ d) :
    ∃ r1,
      runOps (Lower.bringToTop sm nm consume).1 stk = .ok { stk with stack := v :: v0 :: r1 } ∧
      StatefulInv cp (Lower.bringToTop sm nm consume).2 (bringToTopSTags tags d consume) anf
        { stk with stack := v :: v0 :: r1 } := by
  have hLoad := runOps_loadBind consume hInv hD hTag hLook
  have hRest : ∃ r1, (if consume then stk.stack.eraseIdx d else stk.stack) = v0 :: r1 := by
    cases consume with
    | false => exact ⟨r0, hStk⟩
    | true =>
        cases d with
        | zero => rcases hSafe with h | h <;> simp at h
        | succ d' => exact ⟨r0.eraseIdx d', by rw [hStk]; rfl⟩
  obtain ⟨r1, hR1⟩ := hRest
  refine ⟨r1, ?_, ?_⟩
  · simpa [hR1] using hLoad.1
  · simpa [hR1] using hLoad.2.2

private theorem bringToTop_preserves_top2_s {cp : ByteArray} {sm : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {v1 v0 : Value} {r0 : List Value}
    {nm : String} {d : Nat} {v : Value} (consume : Bool)
    (hInv : StatefulInv cp sm tags anf stk)
    (hStk : stk.stack = v1 :: v0 :: r0)
    (hD : sm.depth? nm = some d)
    (hTag : tags[d]? = some .bind)
    (hLook : anf.lookupBinding nm = some v)
    (hSafe : consume = false ∨ 2 ≤ d) :
    ∃ r1,
      runOps (Lower.bringToTop sm nm consume).1 stk = .ok { stk with stack := v :: v1 :: v0 :: r1 } ∧
      StatefulInv cp (Lower.bringToTop sm nm consume).2 (bringToTopSTags tags d consume) anf
        { stk with stack := v :: v1 :: v0 :: r1 } := by
  have hLoad := runOps_loadBind consume hInv hD hTag hLook
  have hRest : ∃ r1, (if consume then stk.stack.eraseIdx d else stk.stack) = v1 :: v0 :: r1 := by
    cases consume with
    | false => exact ⟨r0, hStk⟩
    | true =>
        cases d with
        | zero => rcases hSafe with h | h <;> simp at h
        | succ d1 =>
            cases d1 with
            | zero =>
                rcases hSafe with h | h
                · cases h
                · omega
            | succ d2 => exact ⟨r0.eraseIdx d2, by rw [hStk]; rfl⟩
  obtain ⟨r1, hR1⟩ := hRest
  refine ⟨r1, ?_, ?_⟩
  · simpa [hR1] using hLoad.1
  · simpa [hR1] using hLoad.2.2

theorem runOps_loadArgsLive_2 {cp : ByteArray} {ci : Nat} {lu : List (String × Nat)}
    {outerProt : List String} {γB : List (String × ValType)}
    {sm sm' : StackMap} {tags tags' : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {a b : String} {ta tb : ValType}
    (hInv : StatefulInv cp sm tags anf stk)
    (hTB : TypedBind γB anf)
    (hChk : checkSArgsLive ci lu outerProt [a, b] γB [a, b] [ta, tb] sm tags = some (sm', tags')) :
    ∃ va vb rest,
      ANF.Eval.lookupRef anf a = .ok va ∧
      ANF.Eval.lookupRef anf b = .ok vb ∧
      valMatchesType va ta ∧
      valMatchesType vb tb ∧
      sm' = (Lower.lowerArgsLive ci lu outerProt [a, b] sm [a, b]).2 ∧
      runOps (Lower.lowerArgsLive ci lu outerProt [a, b] sm [a, b]).1 stk =
        .ok { stk with stack := vb :: va :: rest } ∧
      StatefulInv cp sm' tags' anf { stk with stack := vb :: va :: rest } := by
  unfold checkSArgsLive at hChk
  cases hDa : sm.depth? a with
  | none => simp [hDa] at hChk
  | some da =>
      cases hTya : lookupType γB a with
      | none => simp [hDa, hTya] at hChk
      | some ta' =>
          simp only [hDa, hTya] at hChk
          by_cases hOka : (tags[da]? == some .bind && ta' == ta) = true
          · simp only [hOka, ↓reduceIte] at hChk
            simp only [Bool.and_eq_true, beq_iff_eq] at hOka
            obtain ⟨hTaga, rfl⟩ := hOka
            let ca := Lower.operandConsume lu outerProt a [a, b] ci
            let sm1 := (Lower.loadRefOperand sm a [a, b] ci lu outerProt).2
            let t1 := bringToTopSTags tags da ca
            unfold checkSArgsLive at hChk
            cases hDb : sm1.depth? b with
            | none => simp [sm1, hDb] at hChk
            | some db =>
                cases hTyb : lookupType γB b with
                | none => simp [sm1, hDb, hTyb] at hChk
                | some tb' =>
                    simp only [sm1, hDb, hTyb] at hChk
                    by_cases hOkb : (t1[db]? == some .bind && tb' == tb) = true
                    · simp only [t1, ca, hOkb, ↓reduceIte, checkSArgsLive, Option.some.injEq, Prod.mk.injEq] at hChk
                      obtain ⟨hSmEq, hTagEq⟩ := hChk
                      subst hSmEq; subst hTagEq
                      simp only [Bool.and_eq_true, beq_iff_eq] at hOkb
                      obtain ⟨hTagb, rfl⟩ := hOkb
                      obtain ⟨va, hLa, hSha, hMa⟩ := hTB a ta' hTya
                      obtain ⟨vb, hLb, hShb, hMb⟩ := hTB b tb' hTyb
                      have hLoad1 := runOps_loadBind ca hInv hDa hTaga hLa
                      let stk1 : StackState := { stk with stack := va :: (if ca then stk.stack.eraseIdx da else stk.stack) }
                      have hSafe : Lower.operandConsume lu outerProt b [a, b] ci = false ∨ 1 ≤ db := by
                        by_cases hab : a = b
                        · subst hab; left
                          unfold Lower.operandConsume
                          have hF : decide (([a, a].filter (· == a)).length ≤ 1) = false := by simp
                          simp
                        · right
                          have ⟨_, hAtB⟩ := depth?_some_getElem? hDb
                          have hSm1Eq : sm1 = some a :: (if ca then sm.eraseIdx da else sm) := hLoad1.2.1
                          cases db with
                          | zero =>
                              rw [hSm1Eq] at hAtB
                              simp only [List.getElem?_cons_zero, Option.some.injEq] at hAtB
                              exact absurd hAtB hab
                          | succ _ => omega
                      obtain ⟨r1, hRun2, hInv2⟩ :=
                        bringToTop_preserves_top1_s (Lower.operandConsume lu outerProt b [a, b] ci)
                          hLoad1.2.2 rfl hDb hTagb hLb hSafe
                      refine ⟨va, vb, r1, lookupRef_of_lookupBinding hLa hSha, lookupRef_of_lookupBinding hLb hShb, hMa, hMb, ?_, ?_, hInv2⟩
                      · simp [Lower.lowerArgsLive]
                      · simp only [Lower.lowerArgsLive, List.append_nil, Lower.loadRefOperand]
                        rw [runOps_append, hLoad1.1]; exact hRun2
                    · simp only [t1, ca, hOkb, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
          · simp [hOka] at hChk

theorem runOps_loadArgsLive_3 {cp : ByteArray} {ci : Nat} {lu : List (String × Nat)}
    {outerProt : List String} {γB : List (String × ValType)}
    {sm sm' : StackMap} {tags tags' : List STag}
    {anf : ANF.Eval.State} {stk : StackState} {a b c : String} {ta tb tc : ValType}
    (hInv : StatefulInv cp sm tags anf stk)
    (hTB : TypedBind γB anf)
    (hChk : checkSArgsLive ci lu outerProt [a, b, c] γB [a, b, c] [ta, tb, tc] sm tags = some (sm', tags')) :
    ∃ va vb vc rest,
      ANF.Eval.lookupRef anf a = .ok va ∧
      ANF.Eval.lookupRef anf b = .ok vb ∧
      ANF.Eval.lookupRef anf c = .ok vc ∧
      valMatchesType va ta ∧
      valMatchesType vb tb ∧
      valMatchesType vc tc ∧
      sm' = (Lower.lowerArgsLive ci lu outerProt [a, b, c] sm [a, b, c]).2 ∧
      runOps (Lower.lowerArgsLive ci lu outerProt [a, b, c] sm [a, b, c]).1 stk =
        .ok { stk with stack := vc :: vb :: va :: rest } ∧
      StatefulInv cp sm' tags' anf { stk with stack := vc :: vb :: va :: rest } := by
  unfold checkSArgsLive at hChk
  cases hDa : sm.depth? a with
  | none => simp [hDa] at hChk
  | some da =>
      cases hTya : lookupType γB a with
      | none => simp [hDa, hTya] at hChk
      | some ta' =>
          simp only [hDa, hTya] at hChk
          by_cases hOka : (tags[da]? == some .bind && ta' == ta) = true
          · simp only [hOka, ↓reduceIte] at hChk
            simp only [Bool.and_eq_true, beq_iff_eq] at hOka
            obtain ⟨hTaga, rfl⟩ := hOka
            let ca := Lower.operandConsume lu outerProt a [a, b, c] ci
            let sm1 := (Lower.loadRefOperand sm a [a, b, c] ci lu outerProt).2
            let t1 := bringToTopSTags tags da ca
            unfold checkSArgsLive at hChk
            cases hDb : sm1.depth? b with
            | none => simp [sm1, hDb] at hChk
            | some db =>
                cases hTyb : lookupType γB b with
                | none => simp [sm1, hDb, hTyb] at hChk
                | some tb' =>
                    simp only [sm1, hDb, hTyb] at hChk
                    by_cases hOkb : (t1[db]? == some .bind && tb' == tb) = true
                    · simp only [t1, ca, hOkb, ↓reduceIte] at hChk
                      simp only [Bool.and_eq_true, beq_iff_eq] at hOkb
                      obtain ⟨hTagb, rfl⟩ := hOkb
                      let cb := Lower.operandConsume lu outerProt b [a, b, c] ci
                      let sm2 := (Lower.loadRefOperand sm1 b [a, b, c] ci lu outerProt).2
                      let t2 := bringToTopSTags t1 db cb
                      unfold checkSArgsLive at hChk
                      cases hDc : sm2.depth? c with
                      | none => simp [sm1, sm2, hDc] at hChk
                      | some dc =>
                          cases hTyc : lookupType γB c with
                          | none => simp [sm1, sm2, hDc, hTyc] at hChk
                          | some tc' =>
                              simp only [sm1, sm2, hDc, hTyc] at hChk
                              by_cases hOkc : (t2[dc]? == some .bind && tc' == tc) = true
                              · simp only [t2, cb, t1, ca, hOkc, ↓reduceIte, checkSArgsLive, Option.some.injEq, Prod.mk.injEq] at hChk
                                obtain ⟨hSmEq, hTagEq⟩ := hChk
                                subst hSmEq; subst hTagEq
                                simp only [Bool.and_eq_true, beq_iff_eq] at hOkc
                                obtain ⟨hTagc, rfl⟩ := hOkc
                                obtain ⟨va, hLa, hSha, hMa⟩ := hTB a ta' hTya
                                obtain ⟨vb, hLb, hShb, hMb⟩ := hTB b tb' hTyb
                                obtain ⟨vc, hLc, hShc, hMc⟩ := hTB c tc' hTyc
                                have hLoad1 := runOps_loadBind ca hInv hDa hTaga hLa
                                have hSafe1 : cb = false ∨ 1 ≤ db := by
                                  by_cases hab : a = b
                                  · subst hab; left
                                    unfold cb Lower.operandConsume
                                    have hLen : ([a, a, c].filter (· == a)).length ≥ 2 := by
                                      simp only [List.filter_cons, beq_self_eq_true, ↓reduceIte, List.length_cons]
                                      cases (c == a) <;> simp <;> omega
                                    have hF : decide (([a, a, c].filter (· == a)).length ≤ 1) = false :=
                                      decide_eq_false (by omega)
                                    simp
                                  · right
                                    have ⟨_, hAtB⟩ := depth?_some_getElem? hDb
                                    have hSm1Eq : sm1 = some a :: (if ca then sm.eraseIdx da else sm) := hLoad1.2.1
                                    cases db with
                                    | zero =>
                                        rw [hSm1Eq] at hAtB
                                        simp only [List.getElem?_cons_zero, Option.some.injEq] at hAtB
                                        exact absurd hAtB hab
                                    | succ _ => omega
                                obtain ⟨r1, hRun2, hInv2⟩ :=
                                  bringToTop_preserves_top1_s cb hLoad1.2.2 rfl hDb hTagb hLb hSafe1
                                have hLoad2 := runOps_loadBind cb hLoad1.2.2 hDb hTagb hLb
                                have hSm2Top0 : sm2[0]? = some (some b) := by
                                  have hE : sm2 = some b :: (if cb then sm1.eraseIdx db else sm1) := hLoad2.2.1
                                  rw [hE]; rfl
                                have hSm2Top1 : sm2[1]? = some (some a) := by
                                  have hE : sm2 = some b :: (if cb then sm1.eraseIdx db else sm1) := hLoad2.2.1
                                  have hSm1Eq : sm1 = some a :: (if ca then sm.eraseIdx da else sm) := hLoad1.2.1
                                  rw [hE]
                                  cases hCb : cb with
                                  | false => rw [hSm1Eq]; rfl
                                  | true =>
                                      rw [hCb] at hSafe1
                                      cases db with
                                      | zero =>
                                          rcases hSafe1 with h | h
                                          · cases h
                                          · omega
                                      | succ db' => rw [hSm1Eq]; rfl
                                have hSafe2 : Lower.operandConsume lu outerProt c [a, b, c] ci = false ∨ 2 ≤ dc := by
                                  by_cases hac : a = c
                                  · subst hac; left
                                    unfold Lower.operandConsume
                                    have hLen : ([a, b, a].filter (· == a)).length ≥ 2 := by
                                      simp only [List.filter_cons, beq_self_eq_true, ↓reduceIte, List.length_cons]
                                      cases (b == a) <;> simp <;> omega
                                    have hF : decide (([a, b, a].filter (· == a)).length ≤ 1) = false :=
                                      decide_eq_false (by omega)
                                    simp
                                  · by_cases hbc : b = c
                                    · subst hbc; left
                                      unfold Lower.operandConsume
                                      have hLen : ([a, b, b].filter (· == b)).length ≥ 2 := by
                                        simp only [List.filter_cons, beq_self_eq_true, ↓reduceIte]
                                        cases (a == b) <;> simp <;> omega
                                      have hF : decide (([a, b, b].filter (· == b)).length ≤ 1) = false :=
                                        decide_eq_false (by omega)
                                      simp [hF]
                                    · right
                                      have ⟨_, hAtC⟩ := depth?_some_getElem? hDc
                                      cases dc with
                                      | zero =>
                                          rw [hSm2Top0, Option.some.injEq, Option.some.injEq] at hAtC
                                          exact absurd hAtC hbc
                                      | succ dc1 =>
                                          cases dc1 with
                                          | zero =>
                                              rw [hSm2Top1, Option.some.injEq, Option.some.injEq] at hAtC
                                              exact absurd hAtC hac
                                          | succ _ => omega
                                obtain ⟨r2, hRun3, hInv3⟩ :=
                                  bringToTop_preserves_top2_s (Lower.operandConsume lu outerProt c [a, b, c] ci)
                                    hInv2 rfl hDc hTagc hLc hSafe2
                                refine ⟨va, vb, vc, r2, lookupRef_of_lookupBinding hLa hSha, lookupRef_of_lookupBinding hLb hShb, lookupRef_of_lookupBinding hLc hShc, hMa, hMb, hMc, ?_, ?_, hInv3⟩
                                · simp [Lower.lowerArgsLive]
                                · simp only [Lower.lowerArgsLive, List.append_nil, Lower.loadRefOperand]
                                  rw [runOps_append, hLoad1.1]; dsimp only
                                  rw [runOps_append, hRun2]; exact hRun3
                              · simp only [t2, cb, t1, ca, hOkc, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
                    · simp only [t1, ca, hOkb, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
          · simp [hOka] at hChk

/-! ## 5. Fast Per-Constructor `lowerValueP` Bridge Lemmas (Stateful & Builtin) -/

theorem lowerValueP_loadProp_some (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn n : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) {d : Nat} (hd : sm.depth? n = some d) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.loadProp n) rawSlots insideBranch arrayElems =
    (let (load, sm1) := Lower.loadRefLiveCopy sm n
     let sm2 := match sm1 with | _ :: rest => some bn :: rest | [] => [some bn]
     (Lower.normalizeRaw (Lower.rawSlotsInScope rawSlots bn) n load, sm2, localBindings)) := by
  unfold Lower.lowerValueP; simp only [hd]; rfl

theorem lowerValueP_loadConst_thisRef (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.loadConst .thisRef) rawSlots insideBranch arrayElems =
    ([.push (.bigint 0)], sm.push bn, localBindings) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_deserializeState (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn pre : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.deserializeState pre) rawSlots insideBranch arrayElems =
    (let p := Lower.lowerDeserializeStateOpsLive sm pre props idx lastUses outerProtected
     (p.1, p.2, localBindings)) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_updateProp_top (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn propName ref : String) (rawSlots : List String)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.updateProp propName ref) rawSlots false arrayElems =
    (let (load, sm1) := Lower.loadRefLive sm ref idx lastUses outerProtected
     let smRenamed := match sm1 with | _ :: rest => some propName :: rest | [] => [some propName]
     let (cleanup, sm2) := Lower.removePropEntryOps smRenamed propName
     (Lower.normalizeRaw (Lower.rawSlotsInScope rawSlots bn) ref load ++ cleanup, sm2, localBindings)) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_updateProp_branch (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn propName ref : String) (rawSlots : List String)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.updateProp propName ref) rawSlots true arrayElems =
    (let (load, sm1) := Lower.loadRefLive sm ref idx lastUses outerProtected
     let smRenamed := match sm1 with | _ :: rest => some propName :: rest | [] => [some propName]
     (Lower.normalizeRaw (Lower.rawSlotsInScope rawSlots bn) ref load ++ [], smRenamed, localBindings)) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_getStateScript (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (stateProt : List String := []) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn .getStateScript rawSlots insideBranch arrayElems stateProt =
    (let gssProt := if stateProt.isEmpty then outerProtected else outerProtected ++ stateProt
     let p := Lower.lowerGetStateScriptOpsLive sm bn props idx lastUses gssProt
     (p.1, p.2, localBindings)) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_addOutput (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn sat : String) (vs : List String) (pre : String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.addOutput sat vs pre) rawSlots insideBranch arrayElems =
    (let p := Lower.lowerAddOutputOpsLive sm bn sat vs props idx lastUses outerProtected
     (p.1, p.2, localBindings)) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_addRawOutput (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn sat scr : String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.addRawOutput sat scr) rawSlots insideBranch arrayElems =
    (let p := Lower.lowerAddRawOutputOpsLive sm bn sat scr idx lastUses outerProtected
     (p.1, p.2, localBindings)) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_addDataOutput (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn sat scr : String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.addDataOutput sat scr) rawSlots insideBranch arrayElems =
    (let p := Lower.lowerAddRawOutputOpsLive sm bn sat scr idx lastUses outerProtected
     (p.1, p.2, localBindings)) := by
  unfold Lower.lowerValueP; rfl

theorem lowerValueP_call_extractor (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn func pre : String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String))
    (hExt : isPreimageExtractor func = true) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call func [pre]) rawSlots insideBranch arrayElems =
    (let (argOps, sm1) := Lower.loadRefLive sm pre idx lastUses outerProtected
     (argOps ++ Lower.extractorBody func, (sm1.popN 1).push bn, localBindings)) := by
  have hFunc :
      func = "extractVersion" ∨ func = "extractHashPrevouts" ∨ func = "extractHashSequence" ∨
      func = "extractOutpoint" ∨ func = "extractOutputHash" ∨ func = "extractHashOutputs" ∨
      func = "extractOutputs" ∨ func = "extractLocktime" ∨ func = "extractNLocktime" ∨
      func = "extractSigHashType" ∨ func = "extractSequence" ∨ func = "extractAmount" ∨
      func = "extractScriptCode" := by
    unfold isPreimageExtractor at hExt
    split at hExt <;> simp_all
  rcases hFunc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    unfold Lower.lowerValueP Lower.isExtractor
    simp only [
      show "extractVersion".startsWith "extract" = true by decide +kernel,
      show "extractHashPrevouts".startsWith "extract" = true by decide +kernel,
      show "extractHashSequence".startsWith "extract" = true by decide +kernel,
      show "extractOutpoint".startsWith "extract" = true by decide +kernel,
      show "extractOutputHash".startsWith "extract" = true by decide +kernel,
      show "extractHashOutputs".startsWith "extract" = true by decide +kernel,
      show "extractOutputs".startsWith "extract" = true by decide +kernel,
      show "extractLocktime".startsWith "extract" = true by decide +kernel,
      show "extractNLocktime".startsWith "extract" = true by decide +kernel,
      show "extractSigHashType".startsWith "extract" = true by decide +kernel,
      show "extractSequence".startsWith "extract" = true by decide +kernel,
      show "extractAmount".startsWith "extract" = true by decide +kernel,
      show "extractScriptCode".startsWith "extract" = true by decide +kernel,
      ↓reduceIte]

theorem lowerValueP_call_buildChangeOutput (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn pkh amount : String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "buildChangeOutput" [pkh, amount]) rawSlots insideBranch arrayElems =
    (let p := Lower.lowerBuildChangeOutputOps sm bn pkh amount idx lastUses outerProtected
     (p.1, p.2, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [show "buildChangeOutput".startsWith "extract" = false by decide +kernel,
    Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_computeStateOutput (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn pre stateBs amt : String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "computeStateOutput" [pre, stateBs, amt]) rawSlots insideBranch arrayElems =
    (let p := Lower.lowerComputeStateOutputOps sm bn pre stateBs amt idx lastUses outerProtected
        (Lower.hasStateSection props)
     (p.1, p.2, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [show "computeStateOutput".startsWith "extract" = false by decide +kernel,
    String.reduceEq, Bool.false_eq_true, ↓reduceIte]

theorem lowerValueP_call_computeStateOutputHash (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn pre stateBs : String)
    (rawSlots : List String) (insideBranch : Bool) (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
      constInts sm bn (.call "computeStateOutputHash" [pre, stateBs]) rawSlots insideBranch arrayElems =
    (let p := Lower.lowerComputeStateOutputHashOps sm bn pre stateBs idx lastUses outerProtected
        (Lower.hasStateSection props)
     (p.1, p.2, localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [show "computeStateOutputHash".startsWith "extract" = false by decide +kernel,
    String.reduceEq, Bool.false_eq_true, ↓reduceIte]

/-! ## 6. Extractor Return Type, Intrinsic Checkers & `callBuiltinStateful?` Alignment -/

def checkBuildChangeOutput (ci : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (γB : List (String × ValType)) (sm : StackMap) (tags : List STag)
    (pkh amount bn : String) : Option (StackMap × List STag) :=
  let allOps := [pkh, amount]
  match (sm.push "_prefix").depth? pkh, lookupType γB pkh with
  | some dpkh, some .tBytes =>
      if (.dead :: tags)[dpkh]? == some .bind then
        let c1 := Lower.operandConsume lu outerProt pkh allOps ci
        let sm2 := (Lower.loadRefOperand (sm.push "_prefix") pkh allOps ci lu outerProt).2
        let t2 := bringToTopSTags (.dead :: tags) dpkh c1
        let smSuf := (sm2.popN 2).push "_acc"
        let tSuf := .dead :: t2.drop 2
        match smSuf.depth? amount, lookupType γB amount with
        | some damt, some .tInt =>
            if tSuf[damt]? == some .bind then
              let c2 := Lower.operandConsume lu outerProt amount allOps ci
              let smTail := (Lower.loadRefOperand smSuf amount allOps ci lu outerProt).2.popN 2
              let t4 := bringToTopSTags tSuf damt c2
              some (smTail.push bn, .bind :: maskBindTags smTail (t4.drop 2) bn)
            else none
        | _, _ => none
      else none
  | _, _ => none

def checkAddRawOutput (ci : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (γB : List (String × ValType)) (sm : StackMap) (tags : List STag)
    (sat scr bn : String) : Option (StackMap × List STag) :=
  let allOps := [sat, scr]
  match sm.depth? scr, lookupType γB scr with
  | some dscr, some .tBytes =>
      if tags[dscr]? == some .bind then
        let c1 := Lower.operandConsume lu outerProt scr allOps ci
        let sm1 := (Lower.loadRefOperand sm scr allOps ci lu outerProt).2
        let t1 := bringToTopSTags tags dscr c1
        let smS3 := (sm1.push "_varint").popN 1
        let tS3 := .dead :: t1.drop 1
        match smS3.depth? sat, lookupType γB sat with
        | some dsat, some .tInt =>
            if tS3[dsat]? == some .bind then
              let c2 := Lower.operandConsume lu outerProt sat allOps ci
              let smTail := (Lower.loadRefOperand smS3 sat allOps ci lu outerProt).2.popN 2
              let t4 := bringToTopSTags tS3 dsat c2
              some (smTail.push bn, .bind :: maskBindTags smTail (t4.drop 2) bn)
            else none
        | _, _ => none
      else none
  | _, _ => none

def checkComputeStateOutput (ci : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (γB : List (String × ValType)) (sm : StackMap) (tags : List STag)
    (preRef stateRef amtRef bn : String) : Option (StackMap × List STag) :=
  let allOps := [preRef, stateRef, amtRef]
  match sm.depth? preRef, lookupType γB preRef with
  | some dPre, some _ =>
      if tags[dPre]? == some .bind then
        let cA := Lower.operandConsume lu outerProt preRef allOps ci
        let smA' := (Lower.loadRefOperand sm preRef allOps ci lu outerProt).2.popN 1
        let tA' := (bringToTopSTags tags dPre cA).drop 1
        match smA'.depth? amtRef, lookupType γB amtRef with
        | some dAmt, some .tInt =>
            if tA'[dAmt]? == some .bind then
              let cB := Lower.operandConsume lu outerProt amtRef allOps ci
              let smB' := (Lower.loadRefOperand smA' amtRef allOps ci lu outerProt).2.popN 1
              let tB' := (bringToTopSTags tA' dAmt cB).drop 1
              match smB'.depth? stateRef, lookupType γB stateRef with
              | some dState, some .tBytes =>
                  if tB'[dState]? == some .bind then
                    let cC := Lower.operandConsume lu outerProt stateRef allOps ci
                    let smC := (Lower.loadRefOperand smB' stateRef allOps ci lu outerProt).2
                    let tC := bringToTopSTags tB' dState cC
                    match smC.depth? "_codePart" with
                    | some dCp =>
                        if tC[dCp]? == some .codePart then
                          let smTail := smC.popN 1
                          some (smTail.push bn, .bind :: maskBindTags smTail (tC.drop 1) bn)
                        else none
                    | none => none
                  else none
              | _, _ => none
            else none
        | _, _ => none
      else none
  | _, _ => none

def checkComputeStateOutputHash (ci : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (γB : List (String × ValType)) (sm : StackMap) (tags : List STag)
    (preRef stateRef bn : String) : Option (StackMap × List STag) :=
  let allOps := [preRef, stateRef]
  match sm.depth? stateRef, lookupType γB stateRef with
  | some dState, some .tBytes =>
      if tags[dState]? == some .bind then
        let cA := Lower.operandConsume lu outerProt stateRef allOps ci
        let smA := (Lower.loadRefOperand sm stateRef allOps ci lu outerProt).2
        let tA := bringToTopSTags tags dState cA
        match smA.depth? preRef, lookupType γB preRef with
        | some dPre, some .tBytes =>
            if tA[dPre]? == some .bind then
              let cB := Lower.operandConsume lu outerProt preRef allOps ci
              let smB' := (Lower.loadRefOperand smA preRef allOps ci lu outerProt).2.popN 1
              let tB' := (bringToTopSTags tA dPre cB).drop 1
              match smB'.depth? "_codePart" with
              | some dCp =>
                  if tB'[dCp]? == some .codePart then
                    let smTail := smB'.popN 1
                    some (smTail.push bn, .bind :: maskBindTags smTail (tB'.drop 1) bn)
                  else none
              | none => none
            else none
        | _, _ => none
      else none
  | _, _ => none

/-- Stateful unary operator result type (Wave 84 / F-0048): extends `unaryOpResultType?`
so `!` also accepts `.tInt` (1-byte mutable `boolean` props decoded via `OP_BIN2NUM`). -/
def unaryOpResultTypeS? (op : String) (to : ValType) : Option ValType :=
  match op, to with
  | "!", .tInt => some .tBool
  | _, _ => unaryOpResultType? op to

theorem step_unaryOp_exec_stateful (op : String) (rt : Option String) (ov : Value)
    (to resT : ValType) (hMo : valMatchesType ov to) (hResT : unaryOpResultTypeS? op to = some resT)
    (stk : StackState) (rest : List Value) (hStk : stk.stack = ov :: rest) :
    ∃ v,
      ANF.Eval.evalUnaryOpStateful op ov rt = .ok v ∧
      runOps [.opcode (Lower.unaryOpcode op)] stk = .ok { stk with stack := v :: rest } ∧
      valMatchesType v resT := by
  unfold unaryOpResultTypeS? at hResT
  by_cases hBangInt : op = "!" ∧ to = .tInt
  · obtain ⟨rfl, rfl⟩ := hBangInt
    simp only [Option.some.injEq] at hResT; subst hResT
    rcases ov with i | _ | _ | _ | _ <;> try exact False.elim hMo
    refine ⟨.vBool (decide (i == 0)), rfl, ?_, trivial⟩
    cases stk; simp only at hStk; subst hStk
    simp [Lower.unaryOpcode, runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push,
      Stack.Eval.asBool?]
  · have hBase : unaryOpResultType? op to = some resT := by
      cases op <;> cases to <;> simp_all
    obtain ⟨v, hAnf, hStkOp, hMv⟩ := step_unaryOp_exec op rt ov to resT hMo hBase stk rest hStk
    exact ⟨v, ANF.Eval.evalUnaryOpStateful_of_evalUnaryOp hAnf, hStkOp, hMv⟩

def checkAddOutput (props : List ANFProperty) (ci : Nat) (lu : List (String × Nat))
    (outerProt : List String) (γB : List (String × ValType))
    (sm : StackMap) (tags : List STag) (sat : String) (vs : List String)
    (bn : String) : Option (StackMap × List STag) :=
  let stateProps := props.filter (fun p => !p.readonly)
  let allOps := sat :: vs
  match sm.depth? "_codePart" with
  | some dCp =>
      if tags[dCp]? == some .codePart then
        let smAcc := ((Lower.bringToTop sm "_codePart" false).2.popN 1).push "_acc"
        let tAcc := .dead :: (bringToTopSTags tags dCp false).drop 1
        match checkAddOutputVals ci lu outerProt allOps γB smAcc tAcc vs stateProps with
        | some (sm3, t3) =>
            let smS5 := (sm3.push "_varint").popN 1
            let tS5 := .dead :: t3.drop 1
            match smS5.depth? sat, lookupType γB sat with
            | some dSat, some .tInt =>
                if tS5[dSat]? == some .bind then
                  let cSat := Lower.operandConsume lu outerProt sat allOps ci
                  let smTail := (Lower.loadRefOperand smS5 sat allOps ci lu outerProt).2.popN 2
                  let t6 := bringToTopSTags tS5 dSat cSat
                  some (smTail.push bn, .bind :: maskBindTags smTail (t6.drop 2) bn)
                else none
            | _, _ => none
        | none => none
      else none
  | none => none

theorem runOps_buildChangeOutput_chk {cp : ByteArray} {sm sm' : StackMap} {tags tags' : List STag}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} {stk : StackState}
    {bn pkh amount : String} {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    (hInv : StatefulInv cp sm tags anf stk)
    (hTB : TypedBind γB anf)
    (hChk : checkBuildChangeOutput ci lu outerProt γB sm tags pkh amount bn = some (sm', tags')) :
    ∃ pkhBs amtI,
      ANF.Eval.lookupRef anf pkh = .ok (.vBytes pkhBs) ∧
      ANF.Eval.lookupRef anf amount = .ok (.vBigint amtI) ∧
      sm' = (Lower.lowerBuildChangeOutputOps sm bn pkh amount ci lu outerProt).2 ∧
      match ANF.Eval.buildChangeOutputChecked pkhBs amtI with
      | .ok outBs =>
          ∃ stk',
            runOps (Lower.lowerBuildChangeOutputOps sm bn pkh amount ci lu outerProt).1 stk = .ok stk' ∧
            stk'.altstack = stk.altstack ∧
            StatefulInv cp sm' tags' (anf.addBinding bn (.vBytes outBs)) stk'
      | .error _ =>
          ∃ e, runOps (Lower.lowerBuildChangeOutputOps sm bn pkh amount ci lu outerProt).1 stk = .error e := by
  unfold checkBuildChangeOutput at hChk
  cases hD1 : (sm.push "_prefix").depth? pkh with | none => simp [hD1] at hChk | some dpkh =>
  cases hT1 : lookupType γB pkh with | none => simp [hD1, hT1] at hChk | some ty1 =>
  cases ty1 with
  | tInt | tBool => simp [hD1, hT1] at hChk
  | tBytes =>
      simp only [hD1, hT1] at hChk
      by_cases hTg1 : ((.dead :: tags)[dpkh]? == some .bind) = true
      · simp only [hTg1, ↓reduceIte] at hChk
        let sm2 := (Lower.loadRefOperand (sm.push "_prefix") pkh [pkh, amount] ci lu outerProt).2
        let t2 := bringToTopSTags (.dead :: tags) dpkh (Lower.operandConsume lu outerProt pkh [pkh, amount] ci)
        cases hD2 : ((sm2.popN 2).push "_acc").depth? amount with | none => simp [sm2, hD2] at hChk | some damt =>
        cases hT2 : lookupType γB amount with | none => simp [sm2, hD2, hT2] at hChk | some ty2 =>
        cases ty2 with
        | tBytes | tBool => simp [sm2, hD2, hT2] at hChk
        | tInt =>
            simp only [sm2, hD2, hT2] at hChk
            by_cases hTg2 : ((.dead :: t2.drop 2)[damt]? == some .bind) = true
            · simp only [t2, hTg2, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨hSmEq, hTagEq⟩ := hChk; subst hSmEq; subst hTagEq
              obtain ⟨vp, hLp, hShp, hMp⟩ := hTB pkh .tBytes hT1
              obtain ⟨va, hLa, hSha, hMa⟩ := hTB amount .tInt hT2
              cases vp with
              | vBytes pkhBs =>
                  cases va with
                  | vBigint amtI =>
                      have hRun := runOps_buildChangeOutput_stateful (bn := bn) hInv hLp hLa hD1 (beq_iff_eq.mp hTg1) hD2 (beq_iff_eq.mp hTg2)
                      have hSmDef : (Lower.lowerBuildChangeOutputOps sm bn pkh amount ci lu outerProt).2 =
                          ((Lower.loadRefOperand ((sm2.popN 2).push "_acc") amount [pkh, amount] ci lu outerProt).2.popN 2).push bn := by
                        unfold Lower.lowerBuildChangeOutputOps
                        dsimp only [sm2]
                        simp only [StackMap.push, StackMap.popN]
                      dsimp only at hRun
                      refine ⟨pkhBs, amtI, lookupRef_of_lookupBinding hLp hShp, lookupRef_of_lookupBinding hLa hSha, hSmDef.symm, ?_⟩
                      simpa [hSmDef] using hRun
                  | vBytes _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMa
              | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMp
            · simp only [t2, hTg2, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
      · simp only [hTg1, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk

theorem runOps_addRawOutput_chk {cp : ByteArray} {sm sm' : StackMap} {tags tags' : List STag}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} {stk : StackState}
    {bn sat scr : String} {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    (hInv : StatefulInv cp sm tags anf stk)
    (hTB : TypedBind γB anf)
    (hChk : checkAddRawOutput ci lu outerProt γB sm tags sat scr bn = some (sm', tags')) :
    ∃ satI scrBs,
      ANF.Eval.lookupRef anf sat = .ok (.vBigint satI) ∧
      ANF.Eval.lookupRef anf scr = .ok (.vBytes scrBs) ∧
      sm' = (lowerAddRawOutputOpsLiveStruct sm bn sat scr ci lu outerProt).2 ∧
      match ANF.Eval.buildRawOutputChecked satI scrBs with
      | .ok outBs =>
          ∃ stk',
            runOps (lowerAddRawOutputOpsLiveStruct sm bn sat scr ci lu outerProt).1 stk = .ok stk' ∧
            stk'.altstack = stk.altstack ∧
            StatefulInv cp sm' tags' (anf.addBinding bn (.vBytes outBs)) stk'
      | .error _ =>
          ∃ e, runOps (lowerAddRawOutputOpsLiveStruct sm bn sat scr ci lu outerProt).1 stk = .error e := by
  unfold checkAddRawOutput at hChk
  cases hD1 : sm.depth? scr with | none => simp [hD1] at hChk | some dscr =>
  cases hT1 : lookupType γB scr with | none => simp [hD1, hT1] at hChk | some ty1 =>
  cases ty1 with
  | tInt | tBool => simp [hD1, hT1] at hChk
  | tBytes =>
      simp only [hD1, hT1] at hChk
      by_cases hTg1 : (tags[dscr]? == some .bind) = true
      · simp only [hTg1, ↓reduceIte] at hChk
        let sm1 := (Lower.loadRefOperand sm scr [sat, scr] ci lu outerProt).2
        let t1 := bringToTopSTags tags dscr (Lower.operandConsume lu outerProt scr [sat, scr] ci)
        cases hD2 : ((sm1.push "_varint").popN 1).depth? sat with | none => simp [sm1, hD2] at hChk | some dsat =>
        cases hT2 : lookupType γB sat with | none => simp [sm1, hD2, hT2] at hChk | some ty2 =>
        cases ty2 with
        | tBytes | tBool => simp [sm1, hD2, hT2] at hChk
        | tInt =>
            simp only [sm1, hD2, hT2] at hChk
            by_cases hTg2 : ((.dead :: t1.drop 1)[dsat]? == some .bind) = true
            · simp only [t1, hTg2, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨hSmEq, hTagEq⟩ := hChk; subst hSmEq; subst hTagEq
              obtain ⟨vs, hLs, hShs, hMs⟩ := hTB scr .tBytes hT1
              obtain ⟨va, hLa, hSha, hMa⟩ := hTB sat .tInt hT2
              cases vs with
              | vBytes scrBs =>
                  cases va with
                  | vBigint satI =>
                      have hRun := runOps_addRawOutput_stateful (bn := bn) hInv hLs hLa hD1 (beq_iff_eq.mp hTg1) hD2 (beq_iff_eq.mp hTg2)
                      exact ⟨satI, scrBs, lookupRef_of_lookupBinding hLa hSha, lookupRef_of_lookupBinding hLs hShs, rfl, hRun⟩
                  | vBytes _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMa
              | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMs
            · simp only [t1, hTg2, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
      · simp only [hTg1, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk

theorem runOps_computeStateOutput_chk {cp : ByteArray} {sm sm' : StackMap} {tags tags' : List STag}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} {stk : StackState}
    {bn preRef stateRef amtRef : String} {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    (hasState : Bool := true)
    (hInv : StatefulInv cp sm tags anf stk)
    (hTB : TypedBind γB anf)
    (hChk : checkComputeStateOutput ci lu outerProt γB sm tags preRef stateRef amtRef bn = some (sm', tags')) :
    ∃ preV stateBs amtI,
      ANF.Eval.lookupRef anf preRef = .ok preV ∧
      ANF.Eval.lookupRef anf stateRef = .ok (.vBytes stateBs) ∧
      ANF.Eval.lookupRef anf amtRef = .ok (.vBigint amtI) ∧
      sm' = (lowerComputeStateOutputOpsStruct sm bn preRef stateRef amtRef ci lu outerProt hasState).2 ∧
      match ANF.Eval.computeStateOutputChecked cp stateBs amtI hasState with
      | .ok outBs =>
          ∃ stk',
            runOps (lowerComputeStateOutputOpsStruct sm bn preRef stateRef amtRef ci lu outerProt hasState).1 stk = .ok stk' ∧
            stk'.altstack = stk.altstack ∧
            StatefulInv cp sm' tags' (anf.addBinding bn (.vBytes outBs)) stk'
      | .error _ =>
          ∃ e, runOps (lowerComputeStateOutputOpsStruct sm bn preRef stateRef amtRef ci lu outerProt hasState).1 stk = .error e := by
  unfold checkComputeStateOutput at hChk
  cases hD1 : sm.depth? preRef with | none => simp [hD1] at hChk | some dPre =>
  cases hT1 : lookupType γB preRef with | none => simp [hD1, hT1] at hChk | some tPre =>
  simp only [hD1, hT1] at hChk
  by_cases hTg1 : (tags[dPre]? == some .bind) = true
  · simp only [hTg1, ↓reduceIte] at hChk
    let allOps := [preRef, stateRef, amtRef]
    let smA' := (Lower.loadRefOperand sm preRef allOps ci lu outerProt).2.popN 1
    let tA' := (bringToTopSTags tags dPre (Lower.operandConsume lu outerProt preRef allOps ci)).drop 1
    cases hD2 : smA'.depth? amtRef with | none => simp [allOps, smA', hD2] at hChk | some dAmt =>
    cases hT2 : lookupType γB amtRef with | none => simp [allOps, smA', hD2, hT2] at hChk | some ty2 =>
    cases ty2 with
    | tBytes | tBool => simp [allOps, smA', hD2, hT2] at hChk
    | tInt =>
        simp only [allOps, smA', hD2, hT2] at hChk
        by_cases hTg2 : (tA'[dAmt]? == some .bind) = true
        · simp only [tA', allOps, hTg2, ↓reduceIte] at hChk
          let smB' := (Lower.loadRefOperand smA' amtRef allOps ci lu outerProt).2.popN 1
          let tB' := (bringToTopSTags tA' dAmt (Lower.operandConsume lu outerProt amtRef allOps ci)).drop 1
          cases hD3 : smB'.depth? stateRef with | none => simp [allOps, smA', smB', hD3] at hChk | some dState =>
          cases hT3 : lookupType γB stateRef with | none => simp [allOps, smA', smB', hD3, hT3] at hChk | some ty3 =>
          cases ty3 with
          | tInt | tBool => simp [allOps, smA', smB', hD3, hT3] at hChk
          | tBytes =>
              simp only [allOps, smA', smB', hD3, hT3] at hChk
              by_cases hTg3 : (tB'[dState]? == some .bind) = true
              · simp only [tB', tA', allOps, hTg3, ↓reduceIte] at hChk
                let smC := (Lower.loadRefOperand smB' stateRef allOps ci lu outerProt).2
                let tC := bringToTopSTags tB' dState (Lower.operandConsume lu outerProt stateRef allOps ci)
                cases hDCp : smC.depth? "_codePart" with | none => simp [allOps, smA', smB', smC, hDCp] at hChk | some dCp =>
                simp only [allOps, smA', smB', smC, hDCp] at hChk
                by_cases hTg4 : (tC[dCp]? == some .codePart) = true
                · simp only [tC, tB', tA', allOps, hTg4, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                  obtain ⟨hSmEq, hTagEq⟩ := hChk; subst hSmEq; subst hTagEq
                  obtain ⟨vPre, hLPre, hShPre, _⟩ := hTB preRef tPre hT1
                  obtain ⟨vAmt, hLAmt, hShAmt, hMAmt⟩ := hTB amtRef .tInt hT2
                  obtain ⟨vSt, hLSt, hShSt, hMSt⟩ := hTB stateRef .tBytes hT3
                  cases vAmt with
                  | vBigint amtI =>
                      cases vSt with
                      | vBytes stateBs =>
                          have hRun := runOps_computeStateOutput_stateful (bn := bn) hasState hInv hLPre hLSt hLAmt
                            hD1 (beq_iff_eq.mp hTg1) hD2 (beq_iff_eq.mp hTg2)
                            hD3 (beq_iff_eq.mp hTg3) hDCp (beq_iff_eq.mp hTg4)
                          have hSmD : (Lower.bringToTop smC "_codePart" false).2 = smC.push "_codePart" := by
                            unfold Lower.bringToTop; rw [hDCp]
                            rcases dCp with _ | _ | _ | _ <;> rfl
                          have hSmDef : (lowerComputeStateOutputOpsStruct sm bn preRef stateRef amtRef ci lu outerProt hasState).2 =
                              (smC.popN 1).push bn := by
                            unfold lowerComputeStateOutputOpsStruct
                            dsimp only [allOps, smA', smB', smC] at hSmD ⊢
                            rw [hSmD]
                            simp only [StackMap.push, StackMap.popN]
                          dsimp only at hRun
                          refine ⟨vPre, stateBs, amtI, lookupRef_of_lookupBinding hLPre hShPre, lookupRef_of_lookupBinding hLSt hShSt, lookupRef_of_lookupBinding hLAmt hShAmt, hSmDef.symm, ?_⟩
                          simpa [hSmDef] using hRun
                      | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMSt
                  | vBytes _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMAmt
                · simp only [tC, tB', tA', allOps, hTg4, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
              · simp only [tB', tA', allOps, hTg3, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
        · simp only [tA', allOps, hTg2, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
  · simp only [hTg1, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk

theorem runOps_computeStateOutputHash_chk {cp : ByteArray} {sm sm' : StackMap} {tags tags' : List STag}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} {stk : StackState}
    {bn preRef stateRef : String} {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    (hasState : Bool := true)
    (hInv : StatefulInv cp sm tags anf stk)
    (hTB : TypedBind γB anf)
    (hChk : checkComputeStateOutputHash ci lu outerProt γB sm tags preRef stateRef bn = some (sm', tags')) :
    ∃ preBs stateBs,
      ANF.Eval.lookupRef anf preRef = .ok (.vBytes preBs) ∧
      ANF.Eval.lookupRef anf stateRef = .ok (.vBytes stateBs) ∧
      sm' = (lowerComputeStateOutputHashOpsStruct sm bn preRef stateRef ci lu outerProt hasState).2 ∧
      match ANF.Eval.computeStateOutputHashChecked cp preBs stateBs hasState with
      | .ok hashBs =>
          ∃ stk',
            runOps (lowerComputeStateOutputHashOpsStruct sm bn preRef stateRef ci lu outerProt hasState).1 stk = .ok stk' ∧
            stk'.altstack = stk.altstack ∧
            StatefulInv cp sm' tags' (anf.addBinding bn (.vBytes hashBs)) stk'
      | .error _ =>
          ∃ e, runOps (lowerComputeStateOutputHashOpsStruct sm bn preRef stateRef ci lu outerProt hasState).1 stk = .error e := by
  unfold checkComputeStateOutputHash at hChk
  cases hD1 : sm.depth? stateRef with | none => simp [hD1] at hChk | some dState =>
  cases hT1 : lookupType γB stateRef with | none => simp [hD1, hT1] at hChk | some ty1 =>
  cases ty1 with
  | tInt | tBool => simp [hD1, hT1] at hChk
  | tBytes =>
      simp only [hD1, hT1] at hChk
      by_cases hTg1 : (tags[dState]? == some .bind) = true
      · simp only [hTg1, ↓reduceIte] at hChk
        let allOps := [preRef, stateRef]
        let smA := (Lower.loadRefOperand sm stateRef allOps ci lu outerProt).2
        let tA := bringToTopSTags tags dState (Lower.operandConsume lu outerProt stateRef allOps ci)
        cases hD2 : smA.depth? preRef with | none => simp [allOps, smA, hD2] at hChk | some dPre =>
        cases hT2 : lookupType γB preRef with | none => simp [allOps, smA, hD2, hT2] at hChk | some ty2 =>
        cases ty2 with
        | tInt | tBool => simp [allOps, smA, hD2, hT2] at hChk
        | tBytes =>
            simp only [allOps, smA, hD2, hT2] at hChk
            by_cases hTg2 : (tA[dPre]? == some .bind) = true
            · simp only [tA, allOps, hTg2, ↓reduceIte] at hChk
              let smB' := (Lower.loadRefOperand smA preRef allOps ci lu outerProt).2.popN 1
              let tB' := (bringToTopSTags tA dPre (Lower.operandConsume lu outerProt preRef allOps ci)).drop 1
              cases hDCp : smB'.depth? "_codePart" with | none => simp [allOps, smA, smB', hDCp] at hChk | some dCp =>
              simp only [allOps, smA, smB', hDCp] at hChk
              by_cases hTg3 : (tB'[dCp]? == some .codePart) = true
              · simp only [tB', tA, allOps, hTg3, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
                obtain ⟨hSmEq, hTagEq⟩ := hChk; subst hSmEq; subst hTagEq
                obtain ⟨vSt, hLSt, hShSt, hMSt⟩ := hTB stateRef .tBytes hT1
                obtain ⟨vPre, hLPre, hShPre, hMPre⟩ := hTB preRef .tBytes hT2
                cases vSt with
                | vBytes stateBs =>
                    cases vPre with
                    | vBytes preBs =>
                        have hRun := runOps_computeStateOutputHash_stateful (bn := bn) hasState hInv hLSt hLPre
                          hD1 (beq_iff_eq.mp hTg1) hD2 (beq_iff_eq.mp hTg2) hDCp (beq_iff_eq.mp hTg3)
                        have hSmDEq : (smB'.push "_amount").popN 1 = smB' := by simp [StackMap.push, StackMap.popN]
                        have hSmE : (Lower.bringToTop smB' "_codePart" false).2 = smB'.push "_codePart" := by
                          unfold Lower.bringToTop; rw [hDCp]
                          rcases dCp with _ | _ | _ | _ <;> rfl
                        have hSmDef : (lowerComputeStateOutputHashOpsStruct sm bn preRef stateRef ci lu outerProt hasState).2 =
                            (smB'.popN 1).push bn := by
                          unfold lowerComputeStateOutputHashOpsStruct
                          dsimp only [allOps, smA, smB'] at hSmDEq hSmE ⊢
                          rw [hSmDEq, hSmE]
                          simp only [StackMap.push, StackMap.popN]
                        dsimp only at hRun
                        refine ⟨preBs, stateBs, lookupRef_of_lookupBinding hLPre hShPre, lookupRef_of_lookupBinding hLSt hShSt, hSmDef.symm, ?_⟩
                        simpa [hSmDef] using hRun
                    | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMPre
                | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMSt
              · simp only [tB', tA, allOps, hTg3, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
            · simp only [tA, allOps, hTg2, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
      · simp only [hTg1, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk

theorem runOps_addOutput_chk {props : List ANFProperty} {cp : ByteArray}
    {sm sm' : StackMap} {tags tags' : List STag}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} {stk : StackState}
    {bn sat : String} {vs : List String} {ci : Nat} {lu : List (String × Nat)} {outerProt : List String}
    (hInv : StatefulInv cp sm tags anf stk)
    (hTB : TypedBind γB anf)
    (hChk : checkAddOutput props ci lu outerProt γB sm tags sat vs bn = some (sm', tags')) :
    ∃ satI argVs,
      ANF.Eval.lookupRef anf sat = .ok (.vBigint satI) ∧
      vs.mapM (ANF.Eval.lookupRef anf) = .ok argVs ∧
      sm' = (lowerAddOutputOpsLiveStruct sm bn sat vs props ci lu outerProt).2 ∧
      match ANF.Eval.serializeAddOutputValsChecked argVs (props.filter (fun p => !p.readonly)) ByteArray.empty with
      | .error _ => ∃ e, runOps (lowerAddOutputOpsLiveStruct sm bn sat vs props ci lu outerProt).1 stk = .error e
      | .ok stateBs =>
          match ANF.Eval.computeStateOutputChecked cp stateBs satI (Lower.hasStateSection props) with
          | .error _ => ∃ e, runOps (lowerAddOutputOpsLiveStruct sm bn sat vs props ci lu outerProt).1 stk = .error e
          | .ok outBs =>
              ∃ stk',
                runOps (lowerAddOutputOpsLiveStruct sm bn sat vs props ci lu outerProt).1 stk = .ok stk' ∧
                stk'.altstack = stk.altstack ∧
                StatefulInv cp sm' tags' (anf.addBinding bn (.vBytes outBs)) stk' := by
  unfold checkAddOutput at hChk
  dsimp only at hChk
  cases hDCp : sm.depth? "_codePart" with | none => simp [hDCp] at hChk | some dCp =>
  simp only [hDCp] at hChk
  by_cases hTCp : (tags[dCp]? == some .codePart) = true
  · simp only [hTCp, ↓reduceIte] at hChk
    let smAcc := ((Lower.bringToTop sm "_codePart" false).2.popN 1).push "_acc"
    let tAcc := .dead :: (bringToTopSTags tags dCp false).drop 1
    cases hVals : checkAddOutputVals ci lu outerProt (sat :: vs) γB smAcc tAcc vs (props.filter (fun p => !p.readonly)) with
    | none => simp only [smAcc, tAcc, hVals] at hChk; cases hChk
    | some r3 =>
        rcases r3 with ⟨sm3, t3⟩
        simp only [smAcc, tAcc, hVals] at hChk
        let smS5 := (sm3.push "_varint").popN 1
        let tS5 := .dead :: t3.drop 1
        cases hDS : smS5.depth? sat with | none => simp [smS5, hDS] at hChk | some dSat =>
        cases hTS : lookupType γB sat with | none => simp [smS5, hDS, hTS] at hChk | some tyS =>
        cases tyS with
        | tBytes | tBool => simp [smS5, hDS, hTS] at hChk
        | tInt =>
            simp only [smS5, hDS, hTS] at hChk
            by_cases hTgS : (tS5[dSat]? == some .bind) = true
            · simp only [tS5, hTgS, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨hSmEq, hTagEq⟩ := hChk; subst hSmEq; subst hTagEq
              obtain ⟨vSat, hLSat, hShSat, hMSat⟩ := hTB sat .tInt hTS
              cases vSat with
              | vBigint satI =>
                  have hRun := runOps_addOutput_stateful (bn := bn) hInv hTB hLSat hDCp (beq_iff_eq.mp hTCp) hVals hDS (beq_iff_eq.mp hTgS)
                  obtain ⟨argVs, hVsL, hBody⟩ := hRun
                  have hSm3 : sm3 = (addOutputStateValuesLiveStruct ci lu outerProt (sat :: vs) smAcc vs (props.filter (fun p => !p.readonly))).2 := by
                    clear hBody hVsL hDS hTgS hLSat hMSat
                    generalize props.filter (fun p => !p.readonly) = ps at hVals ⊢
                    generalize hAO : sat :: vs = allOps at hVals ⊢
                    generalize hSm0 : smAcc = s0 at hVals ⊢
                    generalize hT0 : tAcc = t0 at hVals
                    clear hAO hSm0 hT0
                    induction vs generalizing ps s0 t0 with
                    | nil =>
                        cases ps with
                        | nil => simp only [checkAddOutputVals, Option.some.injEq, Prod.mk.injEq] at hVals; exact hVals.1.symm
                        | cons _ _ => simp [checkAddOutputVals] at hVals
                    | cons v vs ih =>
                        cases ps with
                        | nil => simp [checkAddOutputVals] at hVals
                        | cons p ps =>
                            unfold checkAddOutputVals at hVals
                            split at hVals
                            · simp at hVals
                            · cases hDv : s0.depth? v with | none => simp [hDv] at hVals | some dv =>
                              cases hTv : lookupType γB v with | none => simp [hDv, hTv] at hVals | some tv =>
                              simp only [hDv, hTv] at hVals; split at hVals
                              · exact ih ps _ _ hVals
                              · simp at hVals
                  have hSmDef : (lowerAddOutputOpsLiveStruct sm bn sat vs props ci lu outerProt).2 =
                      ((Lower.loadRefOperand smS5 sat (sat :: vs) ci lu outerProt).2.popN 2).push bn := by
                    unfold lowerAddOutputOpsLiveStruct; simp only [smS5, smAcc, ← hSm3]
                  refine ⟨satI, argVs, lookupRef_of_lookupBinding hLSat hShSat, hVsL, hSmDef.symm, ?_⟩
                  rw [← hSmDef]; exact hBody
              | vBytes _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMSat
            · simp only [tS5, hTgS, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
  · simp only [hTCp, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk

/-! ## 6b. Extractor Return Type & `callBuiltinStateful?` Alignment -/

def extractorRetType (func : String) : ValType :=
  match func with
  | "extractVersion" | "extractLocktime" | "extractNLocktime"
  | "extractSigHashType" | "extractSequence" | "extractAmount" => .tInt
  | _ => .tBytes

theorem evalExtractor?_valMatchesType (func : String) (v res : Value)
    (hExt : isPreimageExtractor func = true)
    (hEval : ANF.Eval.evalExtractor? func [v] = .ok (some res)) :
    valMatchesType res (extractorRetType func) := by
  have hFunc :
      func = "extractVersion" ∨ func = "extractHashPrevouts" ∨
      func = "extractHashSequence" ∨ func = "extractOutpoint" ∨
      func = "extractOutputHash" ∨ func = "extractHashOutputs" ∨
      func = "extractOutputs" ∨ func = "extractLocktime" ∨
      func = "extractNLocktime" ∨ func = "extractSigHashType" ∨
      func = "extractSequence" ∨ func = "extractAmount" ∨
      func = "extractScriptCode" := by
    unfold isPreimageExtractor at hExt
    split at hExt <;> simp_all
  rcases hFunc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    unfold ANF.Eval.evalExtractor? at hEval
    cases hB : ANF.Eval.valueAsBytesNum? v with
    | none => simp [hB] at hEval
    | some pre =>
        simp only [hB] at hEval
        split at hEval
        · simp at hEval
        · simp only [Except.ok.injEq, Option.some.injEq] at hEval
          subst hEval; trivial

theorem callBuiltinStateful?_of_simple (cp : ByteArray) (func : String) (args : List Value)
    (txCtx : ByteArray := ByteArray.empty) {hasState : Bool}
    {sig : List ValType × ValType} (hSig : simpleBuiltinSig? func = some sig) :
    ANF.Eval.callBuiltinStateful? cp func args txCtx hasState = ANF.Eval.callBuiltin? func args txCtx := by
  have hFunc :
      func = "sha256" ∨ func = "ripemd160" ∨ func = "hash160" ∨ func = "hash256" ∨
      func = "checkSig" ∨ func = "cat" ∨ func = "abs" ∨ func = "min" ∨
      func = "max" ∨ func = "within" ∨ func = "bool" ∨ func = "bin2num" ∨
      func = "num2bin" ∨ func = "int2str" ∨ func = "toByteString" ∨
      func = "pack" ∨ func = "unpack" := by
    unfold simpleBuiltinSig? at hSig
    split at hSig <;> simp_all
  rcases hFunc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    unfold ANF.Eval.callBuiltinStateful?
    rw [if_neg (by decide +kernel)]
    rfl

private theorem callBuiltin_substr_eq_tx (bs : ByteArray) (start len : Int) (txCtx : ByteArray) :
    ANF.Eval.callBuiltin? "substr" [.vBytes bs, .vBigint start, .vBigint len] txCtx =
      if start < 0 then .error (.typeError "substr expects non-negative start")
      else if len < 0 then .error (.typeError "substr expects non-negative length")
      else if start.toNat + len.toNat > bs.size then .error (.typeError "substr out of bounds")
      else .ok (some (.vBytes (bs.extract start.toNat (start.toNat + len.toNat)))) :=
  callBuiltin_substr_eq bs start len

private theorem foldl_setProp_txCtx :
    ∀ (xs : List (String × Value)) (s : ANF.Eval.State),
      (xs.foldl (fun st (p : String × Value) => st.setProp p.1 p.2) s).txCtx = s.txCtx
  | [], _ => rfl
  | _ :: rest, _ => foldl_setProp_txCtx rest _

private theorem evalValuePSNoCall_txCtx_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (s s' : ANF.Eval.State) (v : ANFValue) (val : Value)
    (hNN : (match v with | .ifVal _ _ _ _ | .loop _ _ _ _ _ | .methodCall _ _ _ => false | _ => true) = true)
    (h : ANF.Eval.evalValuePSNoCall props uc cp s v = .ok (val, s')) : s'.txCtx = s.txCtx := by
  cases v with
  | ifVal _ _ _ _ | loop _ _ _ _ _ | methodCall _ _ _ => simp at hNN
  | loadParam nm =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases hL : s.lookupParam nm with
      | none => rw [hL] at h; cases h
      | some w => rw [hL] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; rfl
  | loadProp nm =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases hL : s.lookupProp nm with
      | none => rw [hL] at h; cases h
      | some w => rw [hL] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; rfl
  | loadConst c =>
      cases c with
      | int _ | bool _ | bytes _ | thisRef =>
          unfold ANF.Eval.evalValuePSNoCall at h
          injection h with hEq; have := congrArg Prod.snd hEq; subst this; rfl
      | refAlias r =>
          unfold ANF.Eval.evalValuePSNoCall at h
          cases hL : ANF.Eval.lookupRef s r with
          | error _ => rw [hL] at h; cases h
          | ok w => rw [hL] at h; simp only [Bind.bind, Except.bind, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; rfl
  | binOp op l r rt =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s l with | error _ => rw [h1] at h; cases h | ok lv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : ANF.Eval.lookupRef s r with | error _ => rw [h2] at h; cases h | ok rv =>
      rw [h2] at h; dsimp only at h
      cases h3 : ANF.Eval.evalBinOp op lv rv rt with | error _ => rw [h3] at h; cases h | ok res =>
      rw [h3] at h; simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; rfl
  | unaryOp op o rt =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s o with | error _ => rw [h1] at h; cases h | ok ov =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : ANF.Eval.evalUnaryOpStateful op ov rt with | error _ => rw [h2] at h; cases h | ok res =>
      rw [h2] at h; simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; rfl
  | call fn args =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : args.mapM (ANF.Eval.lookupRef s) with | error _ => rw [h1] at h; cases h | ok vs =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : ANF.Eval.callBuiltinStateful? cp fn vs s.txCtx (props.any (fun p => !p.readonly)) with | error _ => rw [h2] at h; cases h | ok opt =>
      rw [h2] at h; dsimp only at h
      cases opt with | none => cases h | some res => injection h with hEq; have := congrArg Prod.snd hEq; subst this; rfl
  | assert ref =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s ref with | error _ => rw [h1] at h; cases h | ok cv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases cv with
      | vBool b => cases b with | false => cases h | true => injection h with hEq; have := congrArg Prod.snd hEq; subst this; rfl
      | _ => cases h
  | updateProp nm ref =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s ref with | error _ => rw [h1] at h; cases h | ok w =>
      rw [h1] at h; simp only [Bind.bind, Except.bind, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨_, rfl⟩; rfl
  | getStateScript =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.serializeStatePropsChecked props s with | error _ => rw [h1] at h; cases h | ok sb =>
      rw [h1] at h; simp only [Bind.bind, Except.bind, Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; rfl
  | checkPreimage pre _ _ =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s pre with | error _ => rw [h1] at h; cases h | ok pv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : pv.asBytes? with | none => rw [h2] at h; cases h | some bs =>
      rw [h2] at h; dsimp only at h
      by_cases hCP : (!ANF.Eval.Crypto.checkPreimageTx s.txCtx bs) = true
      · rw [if_pos hCP] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; rfl
      · rw [if_neg hCP] at h
        cases uc with
        | false => simp only [Bool.false_eq_true, ↓reduceIte] at h; injection h with hEq; have := congrArg Prod.snd hEq; subst this; rfl
        | true =>
            simp only [↓reduceIte] at h
            cases h3 : ANF.Eval.authCodePartChecked props bs cp with
            | error _ => rw [h3] at h; cases h
            | ok _ => rw [h3] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; rfl
  | deserializeState pre =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s pre with | error _ => rw [h1] at h; cases h | ok pv =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : pv.asBytes? with | none => rw [h2] at h; cases h | some bs =>
      rw [h2] at h; dsimp only at h
      cases h3 : ANF.Eval.deserializeStateChecked props uc cp bs with | error _ => rw [h3] at h; cases h | ok dec =>
      rw [h3] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩
      exact foldl_setProp_txCtx _ _
  | addOutput sats sv _ =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s sats with | error _ => rw [h1] at h; cases h | ok satV =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : sv.mapM (ANF.Eval.lookupRef s) with | error _ => rw [h2] at h; cases h | ok svs =>
      rw [h2] at h; dsimp only at h
      cases h3 : ANF.Eval.valueAsNum? satV with | none => rw [h3] at h; cases h | some satI =>
      rw [h3] at h; dsimp only at h
      cases h4 : ANF.Eval.serializeAddOutputValsChecked svs (props.filter (!·.readonly)) ByteArray.empty with | error _ => rw [h4] at h; cases h | ok sb =>
      rw [h4] at h; dsimp only at h
      cases h5 : ANF.Eval.computeStateOutputChecked cp sb satI (props.any (fun p => !p.readonly)) with | error _ => rw [h5] at h; cases h | ok ob =>
      rw [h5] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; rfl
  | addRawOutput sats sb =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s sats with | error _ => rw [h1] at h; cases h | ok satV =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : ANF.Eval.lookupRef s sb with | error _ => rw [h2] at h; cases h | ok scrV =>
      rw [h2] at h; dsimp only at h
      cases h3 : ANF.Eval.valueAsNum? satV with | none => rw [h3] at h; cases h | some satI =>
      cases h4 : ANF.Eval.valueAsBytesNum? scrV with | none => rw [h3, h4] at h; cases h | some scrB =>
      rw [h3, h4] at h; dsimp only at h
      cases h5 : ANF.Eval.buildRawOutputChecked satI scrB with | error _ => rw [h5] at h; cases h | ok ob =>
      rw [h5] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; rfl
  | addDataOutput sats sb =>
      unfold ANF.Eval.evalValuePSNoCall at h
      cases h1 : ANF.Eval.lookupRef s sats with | error _ => rw [h1] at h; cases h | ok satV =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      cases h2 : ANF.Eval.lookupRef s sb with | error _ => rw [h2] at h; cases h | ok scrV =>
      rw [h2] at h; dsimp only at h
      cases h3 : ANF.Eval.valueAsNum? satV with | none => rw [h3] at h; cases h | some satI =>
      cases h4 : ANF.Eval.valueAsBytesNum? scrV with | none => rw [h3, h4] at h; cases h | some scrB =>
      rw [h3, h4] at h; dsimp only at h
      cases h5 : ANF.Eval.buildRawOutputChecked satI scrB with | error _ => rw [h5] at h; cases h | ok ob =>
      rw [h5] at h; simp only [Except.ok.injEq, Prod.mk.injEq] at h; rcases h with ⟨_, rfl⟩; rfl
  | arrayLiteral elems =>
      unfold ANF.Eval.evalValuePSNoCall ANF.Eval.evalValueP at h
      cases h1 : elems.mapM (ANF.Eval.lookupRef s) with | error _ => rw [h1] at h; cases h | ok vs =>
      rw [h1] at h; simp only [Bind.bind, Except.bind] at h
      split at h <;> (injection h with hEq; have := congrArg Prod.snd hEq; subst this; rfl)
  | rawScript _ _ _ =>
      unfold ANF.Eval.evalValuePSNoCall at h
      injection h with hEq; have := congrArg Prod.snd hEq; subst this; rfl

mutual
private theorem evalValuePSFuel_txCtx_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) :
    ∀ (fuel : Nat) (s s' : ANF.Eval.State) (v : ANFValue) (val : Value),
      ANF.Eval.evalValuePSFuel props uc cp fuel methods s v = .ok (val, s') → s'.txCtx = s.txCtx
  | fuel, s, s', .ifVal cond thn els _, val, h => by
      unfold ANF.Eval.evalValuePSFuel at h; simp only [Bind.bind, Except.bind] at h
      cases hC : ANF.Eval.lookupRef s cond with
      | error _ => rw [hC] at h; cases h
      | ok cv =>
          rw [hC] at h
          cases cv with
          | vBool b =>
              cases b with
              | true =>
                  cases hT : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s thn with
                  | error _ => rw [hT] at h; cases h
                  | ok st =>
                      rw [hT] at h
                      have hTx := evalBindingsPSFuel_txCtx_eq props uc cp methods fuel s st thn hT
                      cases hGL : thn.getLast? with
                      | none => simp [hGL] at h; rcases h with ⟨_, rfl⟩; exact hTx
                      | some lb =>
                          simp only [hGL] at h
                          cases hLk : st.lookupBinding lb.name <;> simp [hLk, pure, Except.pure] at h <;>
                            (rcases h with ⟨_, rfl⟩; exact hTx)
              | false =>
                  cases hE : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s els with
                  | error _ => rw [hE] at h; cases h
                  | ok se =>
                      rw [hE] at h
                      have hTx := evalBindingsPSFuel_txCtx_eq props uc cp methods fuel s se els hE
                      cases hGL : els.getLast? with
                      | none => simp [hGL] at h; rcases h with ⟨_, rfl⟩; exact hTx
                      | some lb =>
                          simp only [hGL] at h
                          cases hLk : se.lookupBinding lb.name <;> simp [hLk, pure, Except.pure] at h <;>
                            (rcases h with ⟨_, rfl⟩; exact hTx)
          | _ => cases h
  | fuel, s, s', .loop cnt body iv start step, val, h => by
      unfold ANF.Eval.evalValuePSFuel at h; simp only [Bind.bind, Except.bind] at h
      cases hL : ANF.Eval.runLoopPSFuel props uc cp fuel methods iv body cnt s start step with
      | error _ => rw [hL] at h; cases h
      | ok sl =>
          rw [hL] at h; simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl⟩
          exact runLoopPSFuel_txCtx_eq props uc cp methods fuel iv body cnt s sl start step hL
  | 0, _, _, .methodCall _ _ _, _, h => by unfold ANF.Eval.evalValuePSFuel at h; cases h
  | fuel' + 1, s, s', .methodCall _ method args, val, h => by
      unfold ANF.Eval.evalValuePSFuel at h; simp only [Bind.bind, Except.bind] at h
      cases hM : ANF.Eval.lookupMethod methods method with
      | none => rw [hM] at h; cases h
      | some m =>
          rw [hM] at h; dsimp only at h
          cases hA : ANF.Eval.bindCallArgs s args (m.params.map (·.name)) with
          | error _ => rw [hA] at h; cases h
          | ok bp =>
              rw [hA] at h; dsimp only at h
              cases hB : ANF.Eval.evalBindingsPSFuel props uc cp fuel' methods _ m.body with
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
                          rcases h with ⟨_, rfl⟩; rfl
  | fuel, s, s', .loadParam nm, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.loadParam nm) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .loadProp nm, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.loadProp nm) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .loadConst c, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.loadConst c) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .binOp op l r rt, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.binOp op l r rt) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .unaryOp op o rt, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.unaryOp op o rt) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .call fn args, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.call fn args) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .assert ref, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.assert ref) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .updateProp nm ref, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.updateProp nm ref) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .getStateScript, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' .getStateScript val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .checkPreimage pre fl sig, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.checkPreimage pre fl sig) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .deserializeState pre, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.deserializeState pre) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .addOutput sats sv pre, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.addOutput sats sv pre) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .addRawOutput sats sb, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.addRawOutput sats sb) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .addDataOutput sats sb, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.addDataOutput sats sb) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .arrayLiteral elems, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.arrayLiteral elems) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
  | fuel, s, s', .rawScript bs i o, val, h =>
      evalValuePSNoCall_txCtx_eq props uc cp s s' (.rawScript bs i o) val rfl (by unfold ANF.Eval.evalValuePSFuel at h; exact h)
termination_by fuel _ _ v _ _ => (fuel, sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

private theorem evalBindingsPSFuel_txCtx_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) :
    ∀ (fuel : Nat) (s s' : ANF.Eval.State) (bs : List ANFBinding),
      ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s bs = .ok s' → s'.txCtx = s.txCtx
  | _, s, s', [], h => by rw [ANF.Eval.evalBindingsPSFuel.eq_1] at h; injection h with hEq; subst hEq; rfl
  | fuel, s, s', ⟨nm, val, loc⟩ :: rest, h => by
      rw [ANF.Eval.evalBindingsPSFuel.eq_2] at h; simp only [Bind.bind, Except.bind] at h
      cases hV : ANF.Eval.evalValuePSFuel props uc cp fuel methods s val with
      | error _ => rw [hV] at h; cases h
      | ok p =>
          rw [hV] at h
          have h1 := evalValuePSFuel_txCtx_eq props uc cp methods fuel s p.2 val p.1 hV
          have h2 := evalBindingsPSFuel_txCtx_eq props uc cp methods fuel (p.2.addBinding nm p.1) s' rest h
          exact h2.trans h1
termination_by fuel _ _ bs _ => (fuel, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

private theorem runLoopPSFuel_txCtx_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) :
    ∀ (fuel : Nat) (iv : String) (body : List ANFBinding) (rem : Nat)
      (s s' : ANF.Eval.State) (cur step : Int),
      ANF.Eval.runLoopPSFuel props uc cp fuel methods iv body rem s cur step = .ok s' → s'.txCtx = s.txCtx
  | _, _, _, 0, s, s', _, _, h => by rw [ANF.Eval.runLoopPSFuel.eq_1] at h; injection h with hEq; subst hEq; rfl
  | fuel, iv, body, rem' + 1, s, s', cur, step, h => by
      rw [ANF.Eval.runLoopPSFuel.eq_2] at h; simp only [Bind.bind, Except.bind] at h
      cases hB : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods (s.enterLoopIter iv cur) body with
      | error _ => rw [hB] at h; cases h
      | ok sNext =>
          rw [hB] at h
          have h1 := evalBindingsPSFuel_txCtx_eq props uc cp methods fuel (s.enterLoopIter iv cur) sNext body hB
          have h2 := runLoopPSFuel_txCtx_eq props uc cp methods fuel iv body rem' (sNext.exitLoopIter iv) s' (cur + step) step h
          exact h2.trans h1
termination_by fuel _ body rem _ _ _ _ _ => (fuel, sizeOf body, rem + 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))
end

theorem startsWith_extract_of_isPreimageExtractor {func : String}
    (h : isPreimageExtractor func = true) :
    func.startsWith "extract" = true := by
  have hFunc :
      func = "extractVersion" ∨ func = "extractHashPrevouts" ∨
      func = "extractHashSequence" ∨ func = "extractOutpoint" ∨
      func = "extractOutputHash" ∨ func = "extractHashOutputs" ∨
      func = "extractOutputs" ∨ func = "extractLocktime" ∨
      func = "extractNLocktime" ∨ func = "extractSigHashType" ∨
      func = "extractSequence" ∨ func = "extractAmount" ∨
      func = "extractScriptCode" := by
    unfold isPreimageExtractor at h
    split at h <;> simp_all
  rcases hFunc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    decide +kernel

private theorem checkSArgsLive_length {ci : Nat} {lu : List (String × Nat)}
    {outerProt allOps : List String} {γB : List (String × ValType)} :
    ∀ {xs : List String} {ts : List ValType} {sm sm' : StackMap} {tags tags' : List STag},
      checkSArgsLive ci lu outerProt allOps γB xs ts sm tags = some (sm', tags') →
      xs.length = ts.length
  | [], [], _, _, _, _, _ => rfl
  | [], _ :: _, _, _, _, _, h => by simp [checkSArgsLive] at h
  | _ :: _, [], _, _, _, _, h => by simp [checkSArgsLive] at h
  | x :: xs, t :: ts, sm, sm', tags, tags', h => by
      unfold checkSArgsLive at h
      cases hD : sm.depth? x with | none => simp [hD] at h | some dx =>
      cases hT : lookupType γB x with | none => simp [hD, hT] at h | some tx =>
      simp only [hD, hT] at h; split at h
      · exact congrArg Nat.succ (checkSArgsLive_length h)
      · simp at h

private theorem removePropEntryAux_eq_depth? (propName : String) :
    ∀ (d : Nat) (restSm : StackMap) (restVals : List Value),
      restSm.length = restVals.length →
      match StackMap.depth? restSm propName with
      | none =>
          (Lower.removePropEntryAux propName d restSm).2 = restSm ∧
          removePropValAux propName restSm restVals = restVals
      | some dOld =>
          (Lower.removePropEntryAux propName d restSm).2 = restSm.eraseIdx dOld ∧
          removePropValAux propName restSm restVals = restVals.eraseIdx dOld
  | _, [], [], _ => by simp [StackMap.depth?, Lower.removePropEntryAux, removePropValAux]
  | _, [], _ :: _, h => by simp at h
  | _, _ :: _, [], h => by simp at h
  | d, x :: xs, v :: vs, hLen => by
      have hLen' : xs.length = vs.length := by simp at hLen; exact hLen
      have hDepthCons : StackMap.depth? (x :: xs) propName =
          if x == some propName then some 0 else (StackMap.depth? xs propName).map (· + 1) := by
        simp [StackMap.depth?, List.findIdx?_cons]
      rw [hDepthCons]
      unfold Lower.removePropEntryAux removePropValAux
      by_cases hEq : x = some propName
      · subst hEq
        simp only [beq_self_eq_true, ↓reduceIte, List.eraseIdx_cons_zero]
        split <;> exact ⟨rfl, trivial⟩
      · have hBeq : (x == some propName) = false := beq_false_of_ne hEq
        simp only [hEq, hBeq, Bool.false_eq_true, ↓reduceIte]
        have ih := removePropEntryAux_eq_depth? propName (d + 1) xs vs hLen'
        cases hRec : StackMap.depth? xs propName with
        | none =>
            rw [hRec] at ih
            exact ⟨by simp [ih.1], by simp [ih.2]⟩
        | some d' =>
            rw [hRec] at ih
            exact ⟨by simp [ih.1], by simp [ih.2]⟩

/-! ## 7. Decidable Stateful Body Checker (`checkStatefulBinding` / `checkStatefulBindings`) -/

/-- Matches the exact `shadowRebind = none` condition in `Lower.lowerValueP`'s `.ifVal` arm. -/
private def ifShadowIsNone (els : List ANFBinding) (smBranch smThn : StackMap) : Bool :=
  match els, smThn with
  | [xb], some topName :: _ =>
      !(smThn.length == smBranch.length + 1 &&
        (xb.name = topName && match xb.value with | .loadConst (.bytes ba) => ba.size = 0 | _ => false) &&
        (smBranch.depth? topName).isSome &&
        (Lower.lostNamesMulti smBranch smThn.tail).isEmpty)
  | _, _ => true

def mergeTypeEnv (keys γ1 γ2 : List (String × ValType)) : List (String × ValType) :=
  keys.filterMap fun kv =>
    match lookupType γ1 kv.1, lookupType γ2 kv.1 with
    | some t1, some t2 => if t1 == t2 then some (kv.1, t1) else none
    | _, _ => none

theorem lookupType_mergeTypeEnv : ∀ (keys γ1 γ2 : List (String × ValType)) (nm : String) (t : ValType),
    lookupType (mergeTypeEnv keys γ1 γ2) nm = some t →
    lookupType γ1 nm = some t ∧ lookupType γ2 nm = some t
  | [], _, _, _, _, h => by simp [mergeTypeEnv, lookupType] at h
  | kv :: rest, γ1, γ2, nm, t, h => by
      unfold mergeTypeEnv at h
      simp only [List.filterMap_cons] at h
      cases h1 : lookupType γ1 kv.1 with
      | none =>
          simp only [h1] at h
          exact lookupType_mergeTypeEnv rest γ1 γ2 nm t h
      | some t1 =>
          cases h2 : lookupType γ2 kv.1 with
          | none =>
              simp only [h1, h2] at h
              exact lookupType_mergeTypeEnv rest γ1 γ2 nm t h
          | some t2 =>
              simp only [h1, h2] at h
              by_cases heq : t1 = t2
              · subst heq
                simp only [beq_self_eq_true, ↓reduceIte] at h
                unfold lookupType at h
                simp only [List.find?_cons] at h
                by_cases hnm : kv.1 = nm
                · subst hnm
                  simp only [beq_self_eq_true, Option.map_some, Option.some.injEq] at h
                  subst h; exact ⟨h1, h2⟩
                · simp only [beq_false_of_ne hnm] at h
                  exact lookupType_mergeTypeEnv rest γ1 γ2 nm t h
              · have hbf : (t1 == t2) = false := beq_false_of_ne heq
                simp only [hbf, Bool.false_eq_true, ↓reduceIte] at h
                exact lookupType_mergeTypeEnv rest γ1 γ2 nm t h

theorem typedBind_mergeTypeEnv_left {keys γ1 γ2 : List (String × ValType)} {anf : ANF.Eval.State}
    (hTB : TypedBind γ1 anf) : TypedBind (mergeTypeEnv keys γ1 γ2) anf :=
  fun nm t ht => hTB nm t (lookupType_mergeTypeEnv keys γ1 γ2 nm t ht).1

theorem typedBind_mergeTypeEnv_right {keys γ1 γ2 : List (String × ValType)} {anf : ANF.Eval.State}
    (hTB : TypedBind γ2 anf) : TypedBind (mergeTypeEnv keys γ1 γ2) anf :=
  fun nm t ht => hTB nm t (lookupType_mergeTypeEnv keys γ1 γ2 nm t ht).2

def checkSConstVal (c : ConstValue) : Option ValType :=
  match c with
  | .int _   => some .tInt
  | .bool _  => some .tBool
  | .bytes _ => some .tBytes
  | _        => none

/-! ### Fuel-Indexed No-Prop-Write Check (Nested Private Helpers) -/

mutual
/-- Returns `true` iff `v` (including any inlined private helpers up to `fuel`)
contains no `updateProp` or `deserializeState`. -/
def valueNoPropWriteFuel (methods : List ANFMethod) : Nat → ANFValue → Bool
  | _, .updateProp _ _ | _, .deserializeState _ => false
  | 0, .methodCall _ _ _ => false
  | fuel + 1, .methodCall _ method _ =>
      match ANF.Eval.lookupMethod methods method with
      | some m => !(m.params.any (·.name == "txPreimage")) && bindingsNoPropWriteFuel methods fuel m.body
      | none => false
  | fuel, .ifVal _ thn els _ =>
      bindingsNoPropWriteFuel methods fuel thn && bindingsNoPropWriteFuel methods fuel els
  | fuel, .loop _ body iterVar _ _ =>
      (iterVar != "txPreimage") && bindingsNoPropWriteFuel methods fuel body
  | _, _ => true
termination_by fuel v => (fuel, sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega))

def bindingsNoPropWriteFuel (methods : List ANFMethod) : Nat → List ANFBinding → Bool
  | _, [] => true
  | fuel, ⟨_, bv, _⟩ :: bs =>
      valueNoPropWriteFuel methods fuel bv && bindingsNoPropWriteFuel methods fuel bs
termination_by fuel bs => (fuel, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega))
end

private theorem lookupProp_filter_ne (ps : List (String × Value)) (nm : String)
    (hNe : nm ≠ "txPreimage") :
    (ps.filter (·.fst != "txPreimage")).find? (fun p => p.1 == nm) =
    ps.find? (fun p => p.1 == nm) := by
  induction ps with
  | nil => rfl
  | cons p rest ih =>
      by_cases hKeep : (p.1 != "txPreimage") = true
      · simp only [List.filter_cons, hKeep, ↓reduceIte, List.find?_cons]
        cases (p.1 == nm) <;> simp [ih]
      · have hEqPre : p.1 = "txPreimage" := by
          simp only [bne_iff_ne, ne_eq, Classical.not_not] at hKeep
          exact hKeep
        have hNeNm : (p.1 == nm) = false := beq_false_of_ne (hEqPre ▸ Ne.symm hNe)
        have hKeepF : (p.1 != "txPreimage") = false := Bool.eq_false_iff.mpr hKeep
        simp only [List.filter_cons, hKeepF, Bool.false_eq_true, ↓reduceIte, List.find?_cons, hNeNm]
        exact ih

private theorem bindCallArgs_lookupParam_none (s : ANF.Eval.State) :
    ∀ (args : List String) (pns : List String) (bp : List (String × Value)) (nm : String),
      (!pns.any (· == nm)) = true →
      ANF.Eval.bindCallArgs s args pns = .ok bp →
      (bp.find? (·.1 == nm)).map Prod.snd = none
  | [], _, bp, _, _, hB => by
      simp [ANF.Eval.bindCallArgs] at hB; subst hB; rfl
  | _ :: _, [], bp, _, _, hB => by
      simp [ANF.Eval.bindCallArgs] at hB; subst hB; rfl
  | a :: rargs, p :: rparams, bp, nm, hNo, hB => by
      simp only [List.any_cons, Bool.not_or, Bool.and_eq_true] at hNo
      unfold ANF.Eval.bindCallArgs at hB
      cases hL : ANF.Eval.lookupRef s a with
      | error e => simp [hL, Bind.bind, Except.bind] at hB
      | ok v =>
          simp only [hL, Bind.bind, Except.bind] at hB
          cases hR : ANF.Eval.bindCallArgs s rargs rparams with
          | error e => simp [hR] at hB
          | ok rest =>
              simp only [hR, Pure.pure, Except.pure, Except.ok.injEq] at hB
              subst hB
              have hNe : (p == nm) = false := by
                cases h : (p == nm) <;> simp_all
              simp only [List.find?_cons, hNe]
              exact bindCallArgs_lookupParam_none s rargs rparams rest nm hNo.2 hR

private theorem find?_filter_none_of_none {α : Type} (p q : α → Bool) :
    ∀ (xs : List α), xs.find? p = none → (xs.filter q).find? p = none
  | [], _ => rfl
  | x :: xs, h => by
      simp only [List.find?_cons] at h
      cases hp : p x with
      | true => simp [hp] at h
      | false =>
          simp only [hp] at h
          cases hq : q x with
          | true => simp [hq, hp, find?_filter_none_of_none p q xs h]
          | false => simp [hq, find?_filter_none_of_none p q xs h]

private theorem find?_filter_self_none (nm : String) :
    ∀ (xs : List (String × Value)), (xs.filter (·.1 != nm)).find? (·.1 == nm) = none
  | [] => rfl
  | x :: xs => by
      by_cases h : (x.1 != nm) = true
      · have hEqF : (x.1 == nm) = false := by
          cases h1 : (x.1 == nm) <;> simp_all
        simp [h, hEqF, find?_filter_self_none nm xs]
      · have hF : (x.1 != nm) = false := Bool.eq_false_iff.mpr h
        simp [hF, find?_filter_self_none nm xs]

private theorem foldl_setProp_params (s : ANF.Eval.State) (xs : List (String × Value)) :
    (xs.foldl (fun st (nm, val) => st.setProp nm val) s).params = s.params := by
  induction xs generalizing s with
  | nil => rfl
  | cons kv rest ih => exact ih (s.setProp kv.1 kv.2)

private theorem evalValuePSNoCall_params_eq_nonNest (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (s s' : ANF.Eval.State) (v : ANFValue) (res : Value)
    (hNoIf : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNoLoop : ∀ n b iv st sp, v ≠ .loop n b iv st sp)
    (hEv : ANF.Eval.evalValuePSNoCall props uc cp s v = .ok (res, s')) :
    s'.params = s.params := by
  cases v with
  | ifVal c t e r => exact absurd rfl (hNoIf c t e r)
  | loop n b iv st sp => exact absurd rfl (hNoLoop n b iv st sp)
  | methodCall _ _ _ => simp [ANF.Eval.evalValuePSNoCall] at hEv
  | loadParam name =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h : s.lookupParam name <;> simp [h] at hEv; rw [← hEv.2]
  | loadProp name =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h : s.lookupProp name <;> simp [h] at hEv; rw [← hEv.2]
  | loadConst cv =>
      cases cv with
      | int _ | bool _ | bytes _ | thisRef =>
          unfold ANF.Eval.evalValuePSNoCall at hEv; simp at hEv; rw [← hEv.2]
      | refAlias n =>
          unfold ANF.Eval.evalValuePSNoCall at hEv
          cases h : ANF.Eval.lookupRef s n <;> simp [h, Bind.bind, Except.bind, Pure.pure, Except.pure] at hEv
          rw [← hEv.2]
  | binOp op l r rt =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h1 : ANF.Eval.lookupRef s l with
      | error _ => simp [h1, Bind.bind, Except.bind] at hEv
      | ok lv =>
          simp only [h1, Bind.bind, Except.bind] at hEv
          cases h2 : ANF.Eval.lookupRef s r with
          | error _ => simp [h2] at hEv
          | ok rv =>
              simp only [h2] at hEv
              cases h3 : ANF.Eval.evalBinOp op lv rv rt <;> simp [h3, Pure.pure, Except.pure] at hEv
              rw [← hEv.2]
  | unaryOp op o rt =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h1 : ANF.Eval.lookupRef s o with
      | error _ => simp [h1, Bind.bind, Except.bind] at hEv
      | ok ov =>
          simp only [h1, Bind.bind, Except.bind] at hEv
          cases h2 : ANF.Eval.evalUnaryOpStateful op ov rt <;> simp [h2, Pure.pure, Except.pure] at hEv
          rw [← hEv.2]
  | call func args =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h1 : args.mapM (ANF.Eval.lookupRef s) with
      | error _ => simp [h1, Bind.bind, Except.bind] at hEv
      | ok avs =>
          simp only [h1, Bind.bind, Except.bind] at hEv
          cases h2 : ANF.Eval.callBuiltinStateful? cp func avs s.txCtx (props.any (fun p => !p.readonly)) with
          | error _ => simp [h2] at hEv
          | ok ov =>
              cases ov <;> simp [h2, Pure.pure, Except.pure] at hEv; rw [← hEv.2]
  | assert ref =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases hL : ANF.Eval.lookupRef s ref with
      | error _ => simp [hL, Bind.bind, Except.bind] at hEv
      | ok v => cases v <;> simp [hL, Bind.bind, Except.bind] at hEv; rename_i b; cases b <;> simp [Pure.pure, Except.pure] at hEv; rw [← hEv.2]
  | updateProp nm ref =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h1 : ANF.Eval.lookupRef s ref <;> simp [h1, Bind.bind, Except.bind, Pure.pure, Except.pure] at hEv
      rw [← hEv.2]; rfl
  | getStateScript =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h1 : ANF.Eval.serializeStatePropsChecked props s <;> simp [h1, Bind.bind, Except.bind] at hEv
      rw [← hEv.2]
  | checkPreimage pre _ _ =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h1 : ANF.Eval.lookupRef s pre <;> simp [h1, Bind.bind, Except.bind] at hEv
      rename_i pv; cases h2 : pv.asBytes? <;> simp [h2] at hEv
      rename_i bs
      by_cases hC : ANF.Eval.Crypto.checkPreimageTx s.txCtx bs = true
      · simp [hC] at hEv
        cases uc with
        | false => simp at hEv; rw [← hEv.2]
        | true =>
            simp at hEv
            cases h3 : ANF.Eval.authCodePartChecked props bs cp <;> simp [h3] at hEv
            rw [← hEv.2]
      · simp [hC] at hEv; rw [← hEv.2]
  | deserializeState pre =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h1 : ANF.Eval.lookupRef s pre <;> simp [h1, Bind.bind, Except.bind] at hEv
      rename_i pv; cases h2 : pv.asBytes? <;> simp [h2] at hEv
      rename_i bs
      cases h3 : ANF.Eval.deserializeStateChecked props uc cp bs <;> simp [h3] at hEv
      rw [← hEv.2]; exact foldl_setProp_params s _
  | addOutput sats sv _ =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h1 : ANF.Eval.lookupRef s sats with
      | error _ => simp [h1, Bind.bind, Except.bind] at hEv
      | ok satV =>
          simp only [h1, Bind.bind, Except.bind] at hEv
          cases h2 : sv.mapM (ANF.Eval.lookupRef s) with
          | error _ => simp [h2] at hEv
          | ok svs =>
              simp only [h2] at hEv
              cases h3 : ANF.Eval.valueAsNum? satV with
              | none => simp [h3] at hEv
              | some satI =>
                  simp only [h3] at hEv
                  cases h4 : ANF.Eval.serializeAddOutputValsChecked svs (props.filter fun p => !p.readonly) ByteArray.empty with
                  | error _ => simp [h4] at hEv
                  | ok sb =>
                      simp only [h4] at hEv
                      cases h5 : ANF.Eval.computeStateOutputChecked cp sb satI (props.any (fun p => !p.readonly)) <;> simp [h5] at hEv
                      rw [← hEv.2]
  | addRawOutput sats sb | addDataOutput sats sb =>
      unfold ANF.Eval.evalValuePSNoCall at hEv
      cases h1 : ANF.Eval.lookupRef s sats with
      | error _ => simp [h1, Bind.bind, Except.bind] at hEv
      | ok satV =>
          simp only [h1, Bind.bind, Except.bind] at hEv
          cases h2 : ANF.Eval.lookupRef s sb with
          | error _ => simp [h2] at hEv
          | ok scrV =>
              simp only [h2] at hEv
              cases h3 : ANF.Eval.valueAsNum? satV with
              | none => simp [h3] at hEv
              | some satI =>
                  cases h4 : ANF.Eval.valueAsBytesNum? scrV with
                  | none => simp [h3, h4] at hEv
                  | some scrB =>
                      simp only [h3, h4] at hEv
                      cases h5 : ANF.Eval.buildRawOutputChecked satI scrB <;> simp [h5] at hEv
                      rw [← hEv.2]
  | arrayLiteral elems =>
      unfold ANF.Eval.evalValuePSNoCall ANF.Eval.evalValueP at hEv
      cases h1 : elems.mapM (ANF.Eval.lookupRef s) <;> simp [h1, Bind.bind, Except.bind] at hEv
      split at hEv <;> (simp at hEv; rw [← hEv.2])
  | rawScript _ _ _ =>
      unfold ANF.Eval.evalValuePSNoCall at hEv; simp at hEv; rw [← hEv.2]

mutual
theorem evalValuePSFuel_lookupParam_none (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (nm : String) :
    ∀ (fuel : Nat) (s s' : ANF.Eval.State) (v : ANFValue) (res : Value),
      s.lookupParam nm = none →
      ANF.Eval.evalValuePSFuel props uc cp fuel methods s v = .ok (res, s') →
      s'.lookupParam nm = none
  | fuel, s, s', .ifVal cond thn els _, res, hNone, hEv => by
      unfold ANF.Eval.evalValuePSFuel at hEv
      cases hC : ANF.Eval.lookupRef s cond with
      | error _ => simp [hC, Bind.bind, Except.bind] at hEv
      | ok cv =>
          cases cv with
          | vBigint _ | vBytes _ | vOpaque _ | vThis => simp [hC, Bind.bind, Except.bind] at hEv
          | vBool b =>
              cases b with
              | true =>
                  simp only [hC, Bind.bind, Except.bind] at hEv
                  cases hT : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s thn with
                  | error _ => simp [hT] at hEv
                  | ok s1 =>
                      simp only [hT] at hEv
                      have hS1 : s1 = s' := by
                        cases hLast : thn.getLast? with
                        | none => simp only [hLast, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2
                        | some b0 =>
                            cases hLk : s1.lookupBinding b0.name <;>
                              (simp only [hLast, hLk, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2)
                      subst hS1
                      exact evalBindingsPSFuel_lookupParam_none props uc cp methods nm fuel s s1 thn hNone hT
              | false =>
                  simp only [hC, Bind.bind, Except.bind] at hEv
                  cases hE : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s els with
                  | error _ => simp [hE] at hEv
                  | ok s1 =>
                      simp only [hE] at hEv
                      have hS1 : s1 = s' := by
                        cases hLast : els.getLast? with
                        | none => simp only [hLast, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2
                        | some b0 =>
                            cases hLk : s1.lookupBinding b0.name <;>
                              (simp only [hLast, hLk, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2)
                      subst hS1
                      exact evalBindingsPSFuel_lookupParam_none props uc cp methods nm fuel s s1 els hNone hE
  | fuel, s, s', .loop count body iterVar start step, res, hNone, hEv => by
      unfold ANF.Eval.evalValuePSFuel at hEv
      cases hL : ANF.Eval.runLoopPSFuel props uc cp fuel methods iterVar body count s start step with
      | error _ => simp [hL, Bind.bind, Except.bind] at hEv
      | ok s1 =>
          simp only [hL, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv
          rcases hEv with ⟨_, rfl⟩
          exact runLoopPSFuel_lookupParam_none props uc cp methods nm fuel iterVar body count s s1 start step hNone hL
  | 0, _, _, .methodCall _ _ _, _, _, hEv => by simp [ANF.Eval.evalValuePSFuel] at hEv
  | fuel + 1, s, s', .methodCall _ method args, res, hNone, hEv => by
      unfold ANF.Eval.evalValuePSFuel at hEv
      cases hM : ANF.Eval.lookupMethod methods method with
      | none => simp [hM] at hEv
      | some m =>
          simp only [hM] at hEv
          cases hA : ANF.Eval.bindCallArgs s args (m.params.map (·.name)) with
          | error _ => simp [hA, Bind.bind, Except.bind] at hEv
          | ok bp =>
              simp only [hA, Bind.bind, Except.bind] at hEv
              split at hEv
              · cases hEv
              · rename_i calleeOut _
                cases hL : m.body.getLast? with
                | none => simp [hL] at hEv
                | some b0 =>
                    simp only [hL] at hEv
                    cases hR : calleeOut.lookupBinding b0.name with
                    | none => simp [hR] at hEv
                    | some rv =>
                        simp only [hR, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv
                        rw [← hEv.2]; exact hNone
  | _, s, s', .loadParam _, _, hNone, hEv
  | _, s, s', .loadProp _, _, hNone, hEv
  | _, s, s', .loadConst _, _, hNone, hEv
  | _, s, s', .binOp _ _ _ _, _, hNone, hEv
  | _, s, s', .unaryOp _ _ _, _, hNone, hEv
  | _, s, s', .call _ _, _, hNone, hEv
  | _, s, s', .assert _, _, hNone, hEv
  | _, s, s', .updateProp _ _, _, hNone, hEv
  | _, s, s', .getStateScript, _, hNone, hEv
  | _, s, s', .checkPreimage _ _ _, _, hNone, hEv
  | _, s, s', .deserializeState _, _, hNone, hEv
  | _, s, s', .addOutput _ _ _, _, hNone, hEv
  | _, s, s', .addRawOutput _ _, _, hNone, hEv
  | _, s, s', .addDataOutput _ _, _, hNone, hEv
  | _, s, s', .arrayLiteral _, _, hNone, hEv
  | _, s, s', .rawScript _ _ _, _, hNone, hEv => by
      unfold ANF.Eval.evalValuePSFuel at hEv
      have hP := evalValuePSNoCall_params_eq_nonNest props uc cp s s' _ _
        (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h) hEv
      unfold ANF.Eval.State.lookupParam at hNone ⊢; rw [hP]; exact hNone
termination_by fuel _ _ v _ _ _ => (fuel, sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem evalBindingsPSFuel_lookupParam_none (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (nm : String) :
    ∀ (fuel : Nat) (s s' : ANF.Eval.State) (bs : List ANFBinding),
      s.lookupParam nm = none →
      ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s bs = .ok s' →
      s'.lookupParam nm = none
  | _, s, s', [], hNone, hEv => by
      rw [ANF.Eval.evalBindingsPSFuel.eq_1, Except.ok.injEq] at hEv; subst hEv; exact hNone
  | fuel, s, s', ⟨bn, bv, bl⟩ :: rest, hNone, hEv => by
      rw [ANF.Eval.evalBindingsPSFuel.eq_2] at hEv
      cases hV : ANF.Eval.evalValuePSFuel props uc cp fuel methods s bv with
      | error _ => rw [hV] at hEv; cases hEv
      | ok p =>
          rcases p with ⟨val, s1⟩
          rw [hV] at hEv; simp only [Bind.bind, Except.bind] at hEv
          have h1 := evalValuePSFuel_lookupParam_none props uc cp methods nm fuel s s1 bv val hNone hV
          exact evalBindingsPSFuel_lookupParam_none props uc cp methods nm fuel (s1.addBinding bn val) s' rest h1 hEv
termination_by fuel _ _ bs _ _ => (fuel, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem runLoopPSFuel_lookupParam_none (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (nm : String) :
    ∀ (fuel : Nat) (iterVar : String) (body : List ANFBinding) (rem : Nat)
      (s s' : ANF.Eval.State) (cur step : Int),
      s.lookupParam nm = none →
      ANF.Eval.runLoopPSFuel props uc cp fuel methods iterVar body rem s cur step = .ok s' →
      s'.lookupParam nm = none
  | _, _, _, 0, s, s', _, _, hNone, hEv => by
      unfold ANF.Eval.runLoopPSFuel at hEv; injection hEv with h; subst h; exact hNone
  | fuel, iterVar, body, rem + 1, s, s', cur, step, hNone, hEv => by
      unfold ANF.Eval.runLoopPSFuel at hEv
      cases hB : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods (s.enterLoopIter iterVar cur) body with
      | error _ => simp [hB, Bind.bind, Except.bind] at hEv
      | ok sNext =>
          simp only [hB, Bind.bind, Except.bind] at hEv
          have hFilt : (sNext.exitLoopIter iterVar).lookupParam nm = none := by
            by_cases hEq : iterVar = nm
            · subst hEq
              unfold ANF.Eval.State.exitLoopIter ANF.Eval.State.lookupParam
              rw [find?_filter_self_none iterVar sNext.params]; rfl
            · have hInNone : (s.enterLoopIter iterVar cur).lookupParam nm = none := by
                rw [ANF.Eval.State.lookupParam_enterLoopIter_ne s iterVar nm cur (Ne.symm hEq)]; exact hNone
              have hN := evalBindingsPSFuel_lookupParam_none props uc cp methods nm fuel _ sNext body hInNone hB
              rw [ANF.Eval.State.lookupParam_exitLoopIter_ne sNext iterVar nm (Ne.symm hEq)]; exact hN
          exact runLoopPSFuel_lookupParam_none props uc cp methods nm fuel iterVar body rem
            (sNext.exitLoopIter iterVar) s' (cur + step) step hFilt hEv
termination_by fuel _ body rem _ _ _ _ _ _ => (fuel, sizeOf body, rem)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))
end

mutual
theorem evalValuePSFuel_lookupProp_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (nm : String) :
    ∀ (fuel : Nat) (s s' : ANF.Eval.State) (v : ANFValue) (res : Value),
      (((!props.any (·.name == "txPreimage")) = true) → (s.lookupParam "txPreimage").isSome = true → nm ≠ "txPreimage") →
      valueNoPropWriteFuel methods fuel v = true →
      ANF.Eval.evalValuePSFuel props uc cp fuel methods s v = .ok (res, s') →
      s'.lookupProp nm = s.lookupProp nm
  | fuel, s, s', .ifVal cond thn els _, res, hSafeNm, hNo, hEv => by
      simp only [valueNoPropWriteFuel, Bool.and_eq_true] at hNo
      unfold ANF.Eval.evalValuePSFuel at hEv
      cases hC : ANF.Eval.lookupRef s cond with
      | error e => simp [hC, Bind.bind, Except.bind] at hEv
      | ok cv =>
          cases cv with
          | vBigint _ | vBytes _ | vOpaque _ | vThis => simp [hC, Bind.bind, Except.bind] at hEv
          | vBool b =>
              cases b with
              | true =>
                  simp only [hC, Bind.bind, Except.bind] at hEv
                  cases hT : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s thn with
                  | error e => simp [hT] at hEv
                  | ok s1 =>
                      simp only [hT] at hEv
                      have hS1 : s1 = s' := by
                        cases hLast : thn.getLast? with
                        | none => simp only [hLast, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2
                        | some b0 =>
                            cases hLk : s1.lookupBinding b0.name <;>
                              (simp only [hLast, hLk, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2)
                      subst hS1
                      exact evalBindingsPSFuel_lookupProp_eq props uc cp methods nm fuel s s1 thn hSafeNm hNo.1 hT
              | false =>
                  simp only [hC, Bind.bind, Except.bind] at hEv
                  cases hE : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s els with
                  | error e => simp [hE] at hEv
                  | ok s1 =>
                      simp only [hE] at hEv
                      have hS1 : s1 = s' := by
                        cases hLast : els.getLast? with
                        | none => simp only [hLast, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2
                        | some b0 =>
                            cases hLk : s1.lookupBinding b0.name <;>
                              (simp only [hLast, hLk, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv; exact hEv.2)
                      subst hS1
                      exact evalBindingsPSFuel_lookupProp_eq props uc cp methods nm fuel s s1 els hSafeNm hNo.2 hE
  | fuel, s, s', .loop count body iterVar start step, res, hSafeNm, hNo, hEv => by
      simp only [valueNoPropWriteFuel, Bool.and_eq_true] at hNo
      unfold ANF.Eval.evalValuePSFuel at hEv
      cases hL : ANF.Eval.runLoopPSFuel props uc cp fuel methods iterVar body count s start step with
      | error e => simp [hL, Bind.bind, Except.bind] at hEv
      | ok s1 =>
          simp only [hL, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv
          rcases hEv with ⟨_, rfl⟩
          exact runLoopPSFuel_lookupProp_eq props uc cp methods nm fuel iterVar body count s s1 start step hNo.1 hSafeNm hNo.2 hL
  | 0, _, _, .methodCall _ _ _, _, _, hNo, _ => by simp [valueNoPropWriteFuel] at hNo
  | fuel + 1, s, s', .methodCall obj method args, res, hSafeNm, hNo, hEv => by
      unfold valueNoPropWriteFuel at hNo
      unfold ANF.Eval.evalValuePSFuel at hEv
      cases hM : ANF.Eval.lookupMethod methods method with
      | none => simp [hM] at hNo
      | some m =>
          simp only [hM, Bool.and_eq_true] at hNo
          simp only [hM] at hEv
          obtain ⟨hNoPreP, hNoBody⟩ := hNo
          cases hA : ANF.Eval.bindCallArgs s args (m.params.map (·.name)) with
          | error e => simp [hA, Bind.bind, Except.bind] at hEv
          | ok bp =>
              simp only [hA, Bind.bind, Except.bind] at hEv
              let addedPreProp : Bool := !(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome
              let calleeProps : List (String × Value) :=
                if !(props.any (·.name == "txPreimage")) then
                  match s.lookupParam "txPreimage" with
                  | some preV => ("txPreimage", preV) :: s.props
                  | none => s.props
                else s.props
              let calleeState : ANF.Eval.State := { params := bp, props := calleeProps, outputs := s.outputs, txCtx := s.txCtx }
              have hCalleeNoPre : calleeState.lookupParam "txPreimage" = none := by
                have hMap : (!(m.params.map (·.name)).any (· == "txPreimage")) = true := by
                  simpa [List.any_map] using hNoPreP
                exact bindCallArgs_lookupParam_none s args (m.params.map (·.name)) bp "txPreimage" hMap hA
              have hCalleeSafe : ((!props.any (·.name == "txPreimage")) = true) → (calleeState.lookupParam "txPreimage").isSome = true → nm ≠ "txPreimage" := by
                intro _ hSome; rw [hCalleeNoPre] at hSome; simp at hSome
              have hEv' :
                  (do let calleeOut ← ANF.Eval.evalBindingsPSFuel props uc cp fuel methods calleeState m.body
                      let outProps : List (String × Value) :=
                        if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
                      let sRet : ANF.Eval.State := { s with props := outProps, outputs := calleeOut.outputs }
                      match m.body.getLast? with
                      | some b =>
                          match calleeOut.lookupBinding b.name with
                          | some val => return (val, sRet)
                          | none => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
                      | none => .error (.unsupported s!"method_call: empty callee body {method}")) = .ok (res, s') := hEv
              cases hBody : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods calleeState m.body with
              | error e =>
                  rw [hBody] at hEv'; cases hEv'
              | ok calleeOut =>
                  rw [hBody] at hEv'; dsimp only [Bind.bind, Except.bind] at hEv'
                  have hSR : s' = { s with props := if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props, outputs := calleeOut.outputs } := by
                    cases hLast : m.body.getLast? with
                    | none => simp [hLast] at hEv'
                    | some b0 =>
                        cases hLk : calleeOut.lookupBinding b0.name with
                        | none => simp [hLast, hLk] at hEv'
                        | some val =>
                            simp only [hLast, hLk, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hEv'
                            exact hEv'.2.symm
                  rw [hSR]
                  have hIH := evalBindingsPSFuel_lookupProp_eq props uc cp methods nm fuel calleeState calleeOut m.body hCalleeSafe hNoBody hBody
                  by_cases hAdd : addedPreProp = true
                  · have hEx : (!(props.any (·.name == "txPreimage"))) = true := by
                      simp only [addedPreProp, Bool.and_eq_true] at hAdd; exact hAdd.1
                    have hSome : (s.lookupParam "txPreimage").isSome = true := by
                      simp only [addedPreProp, Bool.and_eq_true] at hAdd; exact hAdd.2
                    have hNe : nm ≠ "txPreimage" := hSafeNm hEx hSome
                    obtain ⟨preV, hPre⟩ := Option.isSome_iff_exists.mp hSome
                    simp only [ANF.Eval.State.lookupProp, hAdd, ↓reduceIte]
                    rw [lookupProp_filter_ne calleeOut.props nm hNe]
                    change calleeOut.lookupProp nm = _
                    rw [hIH]
                    simp only [calleeState, calleeProps, hEx, hPre, ↓reduceIte, ANF.Eval.State.lookupProp,
                      List.find?_cons, beq_false_of_ne (Ne.symm hNe)]
                  · have hAddF : addedPreProp = false := Bool.eq_false_iff.mpr hAdd
                    simp only [ANF.Eval.State.lookupProp, hAddF, Bool.false_eq_true, ↓reduceIte]
                    change calleeOut.lookupProp nm = _
                    rw [hIH]
                    simp only [calleeState, calleeProps, ANF.Eval.State.lookupProp]
                    by_cases hEx : (!(props.any (·.name == "txPreimage"))) = true
                    · cases hPre : s.lookupParam "txPreimage" with
                      | none => simp [hEx]
                      | some preV =>
                          have : addedPreProp = true := by simp [addedPreProp, hEx, hPre]
                          exact absurd this hAdd
                    · have hExF : (!(props.any (·.name == "txPreimage"))) = false := Bool.eq_false_iff.mpr hEx
                      simp [hExF]
  | _, _, _, .updateProp _ _, _, _, hNo, _ => by simp [valueNoPropWriteFuel] at hNo
  | _, _, _, .deserializeState _, _, _, hNo, _ => by simp [valueNoPropWriteFuel] at hNo
  | _, s, s', .loadParam _, _, _, _, hEv
  | _, s, s', .loadProp _, _, _, _, hEv
  | _, s, s', .loadConst _, _, _, _, hEv
  | _, s, s', .binOp _ _ _ _, _, _, _, hEv
  | _, s, s', .unaryOp _ _ _, _, _, _, hEv
  | _, s, s', .call _ _, _, _, _, hEv
  | _, s, s', .assert _, _, _, _, hEv
  | _, s, s', .getStateScript, _, _, _, hEv
  | _, s, s', .checkPreimage _ _ _, _, _, _, hEv
  | _, s, s', .addOutput _ _ _, _, _, _, hEv
  | _, s, s', .addRawOutput _ _, _, _, _, hEv
  | _, s, s', .addDataOutput _ _, _, _, _, hEv
  | _, s, s', .arrayLiteral _, _, _, _, hEv
  | _, s, s', .rawScript _ _ _, _, _, _, hEv => by
      unfold ANF.Eval.evalValuePSFuel at hEv
      have hProps : s'.props = s.props := by
        apply evalValuePSNoCall_props_eq props uc cp s s' _ _ _ hEv
        unfold valueNoPropWrite; rfl
      unfold ANF.Eval.State.lookupProp; rw [hProps]
termination_by fuel _ _ v _ _ _ _ => (fuel, sizeOf v, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem evalBindingsPSFuel_lookupProp_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (nm : String) :
    ∀ (fuel : Nat) (s s' : ANF.Eval.State) (bs : List ANFBinding),
      (((!props.any (·.name == "txPreimage")) = true) → (s.lookupParam "txPreimage").isSome = true → nm ≠ "txPreimage") →
      bindingsNoPropWriteFuel methods fuel bs = true →
      ANF.Eval.evalBindingsPSFuel props uc cp fuel methods s bs = .ok s' →
      s'.lookupProp nm = s.lookupProp nm
  | _, s, s', [], _, _, hEv => by
      rw [ANF.Eval.evalBindingsPSFuel.eq_1, Except.ok.injEq] at hEv; subst hEv; rfl
  | fuel, s, s', ⟨bn, bv, bl⟩ :: rest, hSafeNm, hNo, hEv => by
      simp only [bindingsNoPropWriteFuel, Bool.and_eq_true] at hNo
      rw [ANF.Eval.evalBindingsPSFuel.eq_2] at hEv
      cases hV : ANF.Eval.evalValuePSFuel props uc cp fuel methods s bv with
      | error e => rw [hV] at hEv; cases hEv
      | ok p =>
          rcases p with ⟨val, s1⟩
          rw [hV] at hEv; simp only [Bind.bind, Except.bind] at hEv
          have hSafe1 : ((!props.any (·.name == "txPreimage")) = true) → ((s1.addBinding bn val).lookupParam "txPreimage").isSome = true → nm ≠ "txPreimage" := by
            intro hEx hSome
            by_cases hS : (s.lookupParam "txPreimage").isSome = true
            · exact hSafeNm hEx hS
            · have hSNone : s.lookupParam "txPreimage" = none := by
                cases h : s.lookupParam "txPreimage" <;> simp_all
              have hS1None := evalValuePSFuel_lookupParam_none props uc cp methods "txPreimage" fuel s s1 bv val hSNone hV
              change (s1.lookupParam "txPreimage").isSome = true at hSome
              rw [hS1None] at hSome; simp at hSome
          have h1 := evalValuePSFuel_lookupProp_eq props uc cp methods nm fuel s s1 bv val hSafeNm hNo.1 hV
          have h2 := evalBindingsPSFuel_lookupProp_eq props uc cp methods nm fuel (s1.addBinding bn val) s' rest hSafe1 hNo.2 hEv
          exact h2.trans h1
termination_by fuel _ _ bs _ _ _ => (fuel, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem runLoopPSFuel_lookupProp_eq (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (methods : List ANFMethod) (nm : String) :
    ∀ (fuel : Nat) (iterVar : String) (body : List ANFBinding) (rem : Nat)
      (s s' : ANF.Eval.State) (cur step : Int),
      (iterVar != "txPreimage") = true →
      (((!props.any (·.name == "txPreimage")) = true) → (s.lookupParam "txPreimage").isSome = true → nm ≠ "txPreimage") →
      bindingsNoPropWriteFuel methods fuel body = true →
      ANF.Eval.runLoopPSFuel props uc cp fuel methods iterVar body rem s cur step = .ok s' →
      s'.lookupProp nm = s.lookupProp nm
  | _, _, _, 0, s, s', _, _, _, _, _, hEv => by
      unfold ANF.Eval.runLoopPSFuel at hEv; injection hEv with h; subst h; rfl
  | fuel, iterVar, body, rem + 1, s, s', cur, step, hIvNe, hSafeNm, hNo, hEv => by
      unfold ANF.Eval.runLoopPSFuel at hEv
      have hIvNe' : iterVar ≠ "txPreimage" := by
        simpa [bne_iff_ne] using hIvNe
      cases hB : ANF.Eval.evalBindingsPSFuel props uc cp fuel methods (s.enterLoopIter iterVar cur) body with
      | error e => simp [hB, Bind.bind, Except.bind] at hEv
      | ok sNext =>
          simp only [hB, Bind.bind, Except.bind] at hEv
          have hSafeIn : ((!props.any (·.name == "txPreimage")) = true) →
              ((s.enterLoopIter iterVar cur).lookupParam "txPreimage").isSome = true →
              nm ≠ "txPreimage" := by
            intro hEx hSome
            rw [ANF.Eval.State.lookupParam_enterLoopIter_ne s iterVar "txPreimage" cur (Ne.symm hIvNe')] at hSome
            exact hSafeNm hEx hSome
          have hSafeNext : ((!props.any (·.name == "txPreimage")) = true) →
              ((sNext.exitLoopIter iterVar).lookupParam "txPreimage").isSome = true →
              nm ≠ "txPreimage" := by
            intro hEx hSome
            by_cases hS : (s.lookupParam "txPreimage").isSome = true
            · exact hSafeNm hEx hS
            · have hSNone : s.lookupParam "txPreimage" = none := by
                cases h : s.lookupParam "txPreimage" <;> simp_all
              have hInNone : (s.enterLoopIter iterVar cur).lookupParam "txPreimage" = none := by
                rw [ANF.Eval.State.lookupParam_enterLoopIter_ne s iterVar "txPreimage" cur (Ne.symm hIvNe')]; exact hSNone
              have hN := evalBindingsPSFuel_lookupParam_none props uc cp methods "txPreimage" fuel _ sNext body hInNone hB
              rw [ANF.Eval.State.lookupParam_exitLoopIter_ne sNext iterVar "txPreimage" (Ne.symm hIvNe'), hN] at hSome
              simp at hSome
          have h1 := evalBindingsPSFuel_lookupProp_eq props uc cp methods nm fuel
            (s.enterLoopIter iterVar cur) sNext body hSafeIn hNo hB
          have h2 := runLoopPSFuel_lookupProp_eq props uc cp methods nm fuel iterVar body rem
            (sNext.exitLoopIter iterVar) s' (cur + step) step hIvNe hSafeNext hNo hEv
          exact h2.trans h1
termination_by fuel _ body rem _ _ _ _ _ _ _ _ => (fuel, sizeOf body, rem)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))
end

private def smResultOnTop (sm : StackMap) (lastName : String) : Bool :=
  match sm with
  | some topName :: _ => topName == lastName
  | _ => false

/-- Post-body output construction for stateful private `.methodCall` checking,
factored out of `checkStatefulBinding` so tactic proofs don't trigger `let`/heartbeat
blowup on `Lower.hideCallerSlots`. -/
def checkStatefulMethodCallOut (st : SCheckState) (bn : String) (m : ANFMethod)
    (lastName : String) (tagsTail : List STag) (exposePre : Bool)
    (hiddenNames : List String) (hideSuffix : String)
    (stCalleeOut : SCheckState) (h' : Nat) (retTy : ValType) : Option SCheckState :=
  let tagsTop := stCalleeOut.tags.take h'
  let resultOnTop : Bool := smResultOnTop stCalleeOut.sm lastName
  let smRes := Lower.renameHelperResidue m.name hiddenNames resultOnTop stCalleeOut.sm
  let smBound : StackMap :=
    if resultOnTop then
      match smRes with
      | _ :: rest => some bn :: rest
      | [] => []
    else smRes
  let smFinal : StackMap := Lower.unhideCallerSlots hideSuffix smBound
  let γPropOut := if exposePre then stCalleeOut.γProp.filter (·.1 != "txPreimage") else stCalleeOut.γProp
  if resultOnTop then
    if h' ≥ 1 && stCalleeOut.tags[0]? == some .bind && !(bn.endsWith hideSuffix) then
      let baseTags := (calleeTopToCallerTags tagsTop).drop 1 ++ tagsTail
      some {
        sm := smFinal
        tags := .bind :: maskBindTags (smFinal.drop 1) baseTags bn
        untouched := stCalleeOut.untouched
        γB := (bn, retTy) :: st.γB
        γProp := γPropOut
        localBindings := m.body.map (·.name) }
    else none
  else
    let baseTags := calleeTopToCallerTags tagsTop ++ tagsTail
    some {
      sm := smFinal
      tags := maskBindTags smFinal baseTags bn
      untouched := stCalleeOut.untouched
      γB := (bn, retTy) :: st.γB
      γProp := γPropOut
      localBindings := m.body.map (·.name) }

/-- Post-body tail/property/preimage guard for stateful private `.methodCall`. -/
def checkStatefulMethodCallGuard (progMethods : List ANFMethod) (budget' : Nat)
    (bn : String) (m : ANFMethod) (lastName : String)
    (smTail smTailHidden : StackMap) (tagsTail : List STag) (exposePre : Bool)
    (hiddenNames : List String) (hideSuffix : String)
    (stCalleeOut : SCheckState) (h' : Nat) : Bool :=
  let smTop := stCalleeOut.sm.take h'
  let tagsTop := stCalleeOut.tags.take h'
  let resultOnTop : Bool := smResultOnTop stCalleeOut.sm lastName
  let smRes := Lower.renameHelperResidue m.name hiddenNames resultOnTop stCalleeOut.sm
  let smBound : StackMap :=
    if resultOnTop then
      match smRes with
      | _ :: rest => some bn :: rest
      | [] => []
    else smRes
  let smFinal : StackMap := Lower.unhideCallerSlots hideSuffix smBound
  let tailOk :=
    (stCalleeOut.sm.drop h' == smTailHidden) &&
    (stCalleeOut.tags.drop h' == calleeTailTags exposePre smTail tagsTail) &&
    (smFinal.drop h' == smTail) &&
    ((List.zip (List.zip smTop (smFinal.take h')) tagsTop).all fun p =>
      p.1.1 == p.1.2 || (p.2 != .prop && p.2 != .codePart))
  let propSafe :=
    bindingsNoPropWriteFuel progMethods budget' m.body || tagsTail.all (· != .prop)
  let preOutOk :=
    !exposePre ||
    ((List.zip smTop tagsTop).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) &&
     (List.zip smTail tagsTail).all (fun p => p.1 != some "txPreimage" || p.2 != .prop))
  tailOk && propSafe && preOutOk

/-- Post-body tail/property/preimage guard + output builder for stateful private `.methodCall`. -/
def checkStatefulMethodCallPost (progMethods : List ANFMethod) (budget' : Nat)
    (st : SCheckState) (bn : String) (m : ANFMethod) (lastName : String)
    (smTail smTailHidden : StackMap) (tagsTail : List STag) (exposePre : Bool)
    (hiddenNames : List String) (hideSuffix : String)
    (stCalleeOut : SCheckState) (h' : Nat) (retTy : ValType) : Option SCheckState :=
  if !checkStatefulMethodCallGuard progMethods budget' bn m lastName smTail smTailHidden
        tagsTail exposePre hiddenNames hideSuffix stCalleeOut h' then none
  else checkStatefulMethodCallOut st bn m lastName tagsTail exposePre hiddenNames hideSuffix stCalleeOut h' retTy

private theorem checkStatefulMethodCallPost_eq_some {progMethods : List ANFMethod} {budget' : Nat}
    {st st' : SCheckState} {bn : String} {m : ANFMethod} {lastName : String}
    {smTail smTailHidden : StackMap} {tagsTail : List STag} {exposePre : Bool}
    {hiddenNames : List String} {hideSuffix : String}
    {stCalleeOut : SCheckState} {h' : Nat} {retTy : ValType}
    (h : checkStatefulMethodCallPost progMethods budget' st bn m lastName smTail smTailHidden
          tagsTail exposePre hiddenNames hideSuffix stCalleeOut h' retTy = some st') :
    checkStatefulMethodCallGuard progMethods budget' bn m lastName smTail smTailHidden
      tagsTail exposePre hiddenNames hideSuffix stCalleeOut h' = true ∧
    checkStatefulMethodCallOut st bn m lastName tagsTail exposePre hiddenNames hideSuffix
      stCalleeOut h' retTy = some st' := by
  unfold checkStatefulMethodCallPost at h
  cases hG : checkStatefulMethodCallGuard progMethods budget' bn m lastName smTail smTailHidden
      tagsTail exposePre hiddenNames hideSuffix stCalleeOut h' with
  | false => simp [hG] at h
  | true => simp only [hG, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h; exact ⟨rfl, h⟩

private theorem checkStatefulMethodCallOut_sm_lb {st st' : SCheckState} {bn : String} {m : ANFMethod}
    {lastName : String} {tagsTail : List STag} {exposePre : Bool}
    {hiddenNames : List String} {hideSuffix : String}
    {stCalleeOut : SCheckState} {h' : Nat} {retTy : ValType}
    (h : checkStatefulMethodCallOut st bn m lastName tagsTail exposePre hiddenNames hideSuffix
          stCalleeOut h' retTy = some st') :
    let rTop : Bool := smResultOnTop stCalleeOut.sm lastName
    let smRes := Lower.renameHelperResidue m.name hiddenNames rTop stCalleeOut.sm
    let smBound : StackMap := if rTop then match smRes with | _ :: rest => some bn :: rest | [] => [] else smRes
    Lower.unhideCallerSlots hideSuffix smBound = st'.sm ∧ m.body.map (·.name) = st'.localBindings := by
  unfold checkStatefulMethodCallOut at h
  dsimp only at h ⊢
  cases hRT : smResultOnTop stCalleeOut.sm lastName with
  | true =>
      simp only [hRT, ↓reduceIte] at h ⊢
      split at h
      · simp only [Option.some.injEq] at h; subst h; exact ⟨rfl, rfl⟩
      · cases h
  | false =>
      simp only [hRT, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at h ⊢
      subst h; exact ⟨rfl, rfl⟩

/-- F-0130: a lowered binding, followed in a loop body by the drop of the slots
its rebinding supersedes (`Lower.dropRebindPredecessors`). -/
def rebindStepP (dropRebinds : Bool) (declaredArm : Option Lower.DeclaredArm) (bn : String)
    (res : List StackOp × StackMap × List String) : List StackOp × StackMap × List String :=
  if dropRebinds then
    let r := Lower.dropRebindPredecessors declaredArm bn res.2.1
    (res.1 ++ r.1, r.2, res.2.2)
  else res

/-- The same drop on the abstract state. -/
def rebindDropS (dropRebinds : Bool) (declaredArm : Option Lower.DeclaredArm) (bn : String)
    (st : SCheckState) : SCheckState :=
  if dropRebinds then
    { st with
      sm := (Lower.dropRebindPredecessors declaredArm bn st.sm).2
      tags := dropRebindPredecessorsTags declaredArm bn st.sm st.tags }
  else st

mutual

def checkStatefulBinding (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (constInts : List (String × Int)) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (st : SCheckState) (b : ANFBinding) (stateProt : List String := [])
    (inInlinedHelper : Bool := false)
    (declaredArm : Option Lower.DeclaredArm := none) : Option SCheckState :=
  match b with
  | ⟨bn, val, _⟩ =>
  let sm := st.sm
  let tags := st.tags
  match val with
  | .loadParam n =>
      match sm.depth? n, lookupType γP n with
      | some d, some t =>
          if tags[d]? == some .param then
            let c := !Lower.listContains outerProt n && Lower.isLastUse lu n idx
            let (_, sm1) := Lower.loadRefLiveParam sm n idx lu outerProt
            let t1 := bringToTopSTags tags d c
            let sm2 := match sm1 with | _ :: rest => some bn :: rest | [] => [some bn]
            let t2 := .bind :: maskBindTags (sm1.popN 1) (t1.drop 1) bn
            some { st with sm := sm2, tags := t2, γB := (bn, t) :: st.γB }
          else none
      | _, _ => none
  | .loadProp n =>
      match sm.depth? n with
      | some d =>
          match lookupType st.γProp n with
          | some t =>
              if tags[d]? == some .prop then
                let (_, sm1) := Lower.loadRefLiveCopy sm n
                let t1 := bringToTopSTags tags d false
                let sm2 := match sm1 with | _ :: rest => some bn :: rest | [] => [some bn]
                let t2 := .bind :: maskBindTags (sm1.popN 1) (t1.drop 1) bn
                some { st with sm := sm2, tags := t2, γB := (bn, t) :: st.γB }
              else none
          | none => none
      | none =>
          match props.find? (·.name = n) with
          | some prop =>
              if prop.readonly || st.untouched.contains prop.name then
                match prop.initialValue with
                | some iv =>
                    match checkSConstVal iv with
                    | some t =>
                        some { st with
                          sm := sm.push bn
                          tags := .bind :: maskBindTags sm tags bn
                          γB := (bn, t) :: st.γB }
                    | none => none
                | none =>
                    some { st with
                      sm := sm.push bn
                      tags := .bind :: maskBindTags sm tags bn
                      γB := (bn, .tInt) :: st.γB }
              else none
          | none => none
  | .loadConst (.int _) =>
      some { st with sm := sm.push bn, tags := .bind :: maskBindTags sm tags bn, γB := (bn, .tInt) :: st.γB }
  | .loadConst (.bool _) =>
      some { st with sm := sm.push bn, tags := .bind :: maskBindTags sm tags bn, γB := (bn, .tBool) :: st.γB }
  | .loadConst (.bytes _) =>
      some { st with sm := sm.push bn, tags := .bind :: maskBindTags sm tags bn, γB := (bn, .tBytes) :: st.γB }
  | .loadConst (.refAlias n) =>
      match sm.depth? n, lookupType st.γB n with
      | some d, some t =>
          if tags[d]? == some .bind then
            let c := Lower.listContains st.localBindings n && !Lower.listContains outerProt n && Lower.isLastUse lu n idx
            let (_, sm1) := Lower.bringToTop sm n c
            let t1 := bringToTopSTags tags d c
            let sm2 := match sm1 with | _ :: rest => some bn :: rest | [] => [some bn]
            let t2 := .bind :: maskBindTags (sm1.popN 1) (t1.drop 1) bn
            some { st with sm := sm2, tags := t2, γB := (bn, t) :: st.γB }
          else none
      | _, _ => none
  | .loadConst .thisRef =>
      some { st with
        sm := sm.push bn
        tags := .dead :: maskBindTags sm tags bn
        γB := st.γB.filter (fun kv => kv.1 != bn) }
  | .binOp op l r rt =>
      match sm.depth? l, lookupType st.γB l with
      | some dl, some tl =>
          if tags[dl]? == some .bind then
            let cl := Lower.operandConsume lu outerProt l [l, r] idx
            let (_, sm1) := Lower.loadRefOperand sm l [l, r] idx lu outerProt
            let t1 := bringToTopSTags tags dl cl
            match sm1.depth? r, lookupType st.γB r with
            | some dr, some tr =>
                if t1[dr]? == some .bind then
                  match binOpResultType? op tl tr rt with
                  | some resT =>
                      let cr := Lower.operandConsume lu outerProt r [l, r] idx
                      let (_, sm2) := Lower.loadRefOperand sm1 r [l, r] idx lu outerProt
                      let t2 := bringToTopSTags t1 dr cr
                      some { st with
                        sm := (sm2.popN 2).push bn
                        tags := .bind :: maskBindTags (sm2.popN 2) (t2.drop 2) bn
                        γB := (bn, resT) :: st.γB }
                  | none => none
                else none
            | _, _ => none
          else none
      | _, _ => none
  | .unaryOp op operand _ =>
      match sm.depth? operand, lookupType st.γB operand with
      | some d, some to =>
          if tags[d]? == some .bind then
            match unaryOpResultTypeS? op to with
            | some resT =>
                let c := !Lower.listContains outerProt operand && Lower.isLastUse lu operand idx
                let (_, sm1) := Lower.loadRefLive sm operand idx lu outerProt
                let t1 := bringToTopSTags tags d c
                some { st with
                  sm := (sm1.popN 1).push bn
                  tags := .bind :: maskBindTags (sm1.popN 1) (t1.drop 1) bn
                  γB := (bn, resT) :: st.γB }
            | none => none
          else none
      | _, _ => none
  | .assert ref =>
      match sm.depth? ref, lookupType st.γB ref with
      | some d, some .tBool =>
          if tags[d]? == some .bind then
            let c := !Lower.listContains outerProt ref && Lower.isLastUse lu ref idx
            let (_, sm1) := Lower.loadRefLive sm ref idx lu outerProt
            let t1 := bringToTopSTags tags d c
            some { st with
              sm := sm1.popN 1
              tags := maskBindTags (sm1.popN 1) (t1.drop 1) bn
              γB := (bn, .tBool) :: st.γB }
          else none
      | _, _ => none
  | .deserializeState pre =>
      let stateProps := props.filter (fun p => !p.readonly)
      if stateProps.isEmpty then
        match lookupType st.γB pre with
        | some .tBytes =>
            some { st with
              tags := maskBindTags sm tags bn
              γB := st.γB.filter (fun kv => kv.1 != bn) }
        | _ => none
      else if !(stateProps.all (fun p => isValidStatePropType p.type)) then none
      else
        let allFixed := stateProps.all (fun p => p.type ≠ .byteString)
        match sm.depth? pre, lookupType st.γB pre with
        | some d, some .tBytes =>
            if tags[d]? == some .bind then
              let c := !Lower.listContains outerProt pre && Lower.isLastUse lu pre idx
              let (_, sm1) := Lower.loadRefLive sm pre idx lu outerProt
              let t1 := bringToTopSTags tags d c
              let smPost := sm1.popN 1
              let tPost := t1.drop 1
              if allFixed then
                let smAfter := deserializeStateSm smPost stateProps
                let tAfter := maskBindTags smAfter (deserializeStateTags smPost tPost stateProps) bn
                let unAfter := stateProps.foldl (fun u p => u.filter (· != p.name)) st.untouched
                let γP' := deserializeStateγProp st.γProp stateProps
                some { st with
                  sm := smAfter, tags := tAfter, untouched := unAfter,
                  γB := st.γB.filter (fun kv => kv.1 != bn), γProp := γP' }
              else
                match sm.depth? "_codePart" with
                | none =>
                    if uc then none
                    else
                      some { st with
                        sm := smPost
                        tags := maskBindTags smPost tPost bn
                        γB := st.γB.filter (fun kv => kv.1 != bn) }
                | some _ =>
                    if !uc then none
                    else
                      match sm1.depth? "_codePart" with
                      | some dCp =>
                          if t1[dCp]? == some .codePart then
                            let smAfter := deserializeStateSm smPost stateProps
                            let tAfter := maskBindTags smAfter (deserializeStateTags smPost tPost stateProps) bn
                            let unAfter := stateProps.foldl (fun u p => u.filter (· != p.name)) st.untouched
                            let γP' := deserializeStateγProp st.γProp stateProps
                            some { st with
                              sm := smAfter, tags := tAfter, untouched := unAfter,
                              γB := st.γB.filter (fun kv => kv.1 != bn), γProp := γP' }
                          else none
                      | none => none
            else none
        | _, _ => none
  | .updateProp propName ref =>
      if props.any (fun q => q.readonly && q.name == propName) then none
      else
        match sm.depth? ref, lookupType st.γB ref with
        | some d, some t =>
            if tags[d]? == some .bind then
              let c := !Lower.listContains outerProt ref && Lower.isLastUse lu ref idx
              let (_, sm1) := Lower.loadRefLive sm ref idx lu outerProt
              let t1 := bringToTopSTags tags d c
              let smRenamed := match sm1 with | _ :: rest => some propName :: rest | [] => [some propName]
              let tRenamed := .prop :: maskPropTags (sm1.popN 1) (t1.drop 1) propName
              let (sm2, t2) :=
                match insideBranch with
                | true => (smRenamed, tRenamed)
                | false =>
                    let (_, smC) := Lower.removePropEntryOps smRenamed propName
                    let tC :=
                      match smRenamed with
                      | _ :: rest =>
                          match StackMap.depth? rest propName with
                          | some dOld => .prop :: (tRenamed.drop 1).eraseIdx dOld
                          | none => tRenamed
                      | [] => tRenamed
                    (smC, tC)
              some { st with
                sm := sm2
                tags := maskBindTags sm2 t2 bn
                untouched := st.untouched.filter (· != propName)
                γB := (bn, t) :: st.γB
                γProp := (propName, t) :: st.γProp }
            else none
        | _, _ => none
  | .getStateScript =>
      let gssProt := if stateProt.isEmpty then outerProt else outerProt ++ stateProt
      match checkGetStateScript props st.γProp gssProt sm tags st.untouched bn with
      | some (sm', tags') =>
          some { st with sm := sm', tags := tags', γB := (bn, .tBytes) :: st.γB }
      | none => none
  | .addOutput sat vs _ =>
      match checkAddOutput props idx lu outerProt st.γB sm tags sat vs bn with
      | some (sm', tags') =>
          some { st with sm := sm', tags := tags', γB := (bn, .tBytes) :: st.γB }
      | none => none
  | .addRawOutput sat scr | .addDataOutput sat scr =>
      match checkAddRawOutput idx lu outerProt st.γB sm tags sat scr bn with
      | some (sm', tags') =>
          some { st with sm := sm', tags := tags', γB := (bn, .tBytes) :: st.γB }
      | none => none
  | .call func args =>
      if isPreimageExtractor func then
        match args with
        | [pre] =>
            match sm.depth? pre, lookupType st.γB pre with
            | some d, some .tBytes =>
                if tags[d]? == some .bind then
                  let c := !Lower.listContains outerProt pre && Lower.isLastUse lu pre idx
                  let (_, sm1) := Lower.loadRefLive sm pre idx lu outerProt
                  let t1 := bringToTopSTags tags d c
                  some { st with
                    sm := (sm1.popN 1).push bn
                    tags := .bind :: maskBindTags (sm1.popN 1) (t1.drop 1) bn
                    γB := (bn, extractorRetType func) :: st.γB }
                else none
            | _, _ => none
        | _ => none
      else if func == "buildChangeOutput" then
        match args with
        | [pkh, amount] =>
            match checkBuildChangeOutput idx lu outerProt st.γB sm tags pkh amount bn with
            | some (sm', tags') =>
                some { st with sm := sm', tags := tags', γB := (bn, .tBytes) :: st.γB }
            | none => none
        | _ => none
      else if func == "computeStateOutput" then
        match args with
        | [pre, stateBs, amt] =>
            match checkComputeStateOutput idx lu outerProt st.γB sm tags pre stateBs amt bn with
            | some (sm', tags') =>
                some { st with sm := sm', tags := tags', γB := (bn, .tBytes) :: st.γB }
            | none => none
        | _ => none
      else if func == "computeStateOutputHash" then
        match args with
        | [pre, stateBs] =>
            match checkComputeStateOutputHash idx lu outerProt st.γB sm tags pre stateBs bn with
            | some (sm', tags') =>
                some { st with sm := sm', tags := tags', γB := (bn, .tBytes) :: st.γB }
            | none => none
        | _ => none
      else if func == "len" then
        match args with
        | [arg] =>
            match checkSArgsLive idx lu outerProt [arg] st.γB [arg] [.tBytes] sm tags with
            | some (sm1, t1) =>
                some { st with
                  sm := (sm1.popN 1).push bn
                  tags := .bind :: maskBindTags (sm1.popN 1) (t1.drop 1) bn
                  γB := (bn, .tInt) :: st.γB }
            | none =>
                match checkSArgsLive idx lu outerProt [arg] st.γB [arg] [.tInt] sm tags with
                | some (sm1, t1) =>
                    some { st with
                      sm := (sm1.popN 1).push bn
                      tags := .bind :: maskBindTags (sm1.popN 1) (t1.drop 1) bn
                      γB := (bn, .tInt) :: st.γB }
                | none => none
        | _ => none
      else if func == "substr" then
        match args with
        | [data, start, len] =>
            match sm.depth? data, lookupType st.γB data with
            | some dD, some .tBytes =>
                if tags[dD]? == some .bind then
                  let cD := Lower.operandConsume lu outerProt data [data, start, len] idx
                  let (_, sm1) := Lower.loadRefOperand sm data [data, start, len] idx lu outerProt
                  let t1 := bringToTopSTags tags dD cD
                  match sm1.depth? start, lookupType st.γB start with
                  | some dS, some .tInt =>
                      if t1[dS]? == some .bind then
                        let cS := Lower.operandConsume lu outerProt start [data, start, len] idx
                        let (_, sm2) := Lower.loadRefOperand sm1 start [data, start, len] idx lu outerProt
                        let t2 := bringToTopSTags t1 dS cS
                        let smMid := (sm2.popN 2).push "_substr_right"
                        let tMid := .dead :: t2.drop 2
                        match smMid.depth? len, lookupType st.γB len with
                        | some dL, some .tInt =>
                            if tMid[dL]? == some .bind then
                              let cL := Lower.operandConsume lu outerProt len [data, start, len] idx
                              let (_, sm3) := Lower.loadRefOperand smMid len [data, start, len] idx lu outerProt
                              let t3 := bringToTopSTags tMid dL cL
                              some { st with
                                sm := (sm3.popN 2).push bn
                                tags := .bind :: maskBindTags (sm3.popN 2) (t3.drop 2) bn
                                γB := (bn, .tBytes) :: st.γB }
                            else none
                        | _, _ => none
                      else none
                  | _, _ => none
                else none
            | _, _ => none
        | _ => none
      else
        match simpleBuiltinSig? func with
        | some (argTys, retTy) =>
            match checkSArgsLive idx lu outerProt args st.γB args argTys sm tags with
            | some (sm1, t1) =>
                some { st with
                  sm := (sm1.popN args.length).push bn
                  tags := .bind :: maskBindTags (sm1.popN args.length) (t1.drop args.length) bn
                  γB := (bn, retTy) :: st.γB }
            | none => none
        | none =>
            match checkStatefulPureMath idx lu outerProt st bn func args with
            | some st' => some st'
            | none =>
                match checkStatefulMath idx lu outerProt st bn func args with
                | some st' => some st'
                | none => checkStatefulCrypto idx lu outerProt st bn func args
  | .ifVal cond thn els results =>
      match sm.depth? cond, lookupType st.γB cond with
      | some dC, some .tBool =>
          if tags[dC]? == some .bind then
            let cC := !Lower.listContains outerProt cond && Lower.isLastUse lu cond idx
            let (_, sm1) := Lower.loadRefLive sm cond idx lu outerProt
            let t1 := bringToTopSTags tags dC cC
            let smBranch := sm1.popN 1
            let tBranch := t1.drop 1
            let innerProt :=
              if results.isEmpty then Lower.computeBranchProtected smBranch lu idx outerProt
              else Lower.computeBranchProtected smBranch lu idx outerProt
                    ++ results.filter (fun n => (smBranch.depth? n).isSome)
            let stThnIn : SCheckState := { st with sm := smBranch, tags := tBranch, localBindings := thn.map (·.name) }
            let stElsIn : SCheckState := { st with sm := smBranch, tags := tBranch, localBindings := els.map (·.name) }
            let thnLU := Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn)
            let elsLU := Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els)
            let preIfNames := smBranch.names
            let armDeclared := mkArmDeclared inInlinedHelper smBranch results els declaredArm
            match checkStatefulBindings progMethods props uc γP budget 0 thnLU innerProt constInts true arrayElems stThnIn thn stateProt inInlinedHelper armDeclared,
                  checkStatefulBindings progMethods props uc γP budget 0 elsLU innerProt constInts true arrayElems stElsIn els stateProt inInlinedHelper armDeclared with
            | some stThnBody, some stElsBody =>
                match removeConsumedSTagsGo stThnBody.sm stThnBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stThnBody.sm),
                      removeConsumedSTagsGo stElsBody.sm stElsBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stElsBody.sm) with
                | some (smThn, tThn), some (smEls, tEls) =>
                    let stThn : SCheckState := { stThnBody with sm := smThn, tags := tThn }
                    let stEls : SCheckState := { stElsBody with sm := smEls, tags := tEls }
                    checkStatefulIfValPost smBranch tBranch st stThn stEls bn thn els results props innerProt
                | _, _ => none
            | _, _ => none
          else none
      | _, _ => none
  | .loop count body iterVar _start _step =>
      if γP.any (·.1 == iterVar) then none
      else
        let baseOuterRefs := Lower.bodyOuterRefs body iterVar
        let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods props body iterVar
        let outerRefs :=
          match helperOuterRefs with
          | [] => baseOuterRefs
          | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
        let naturalLU := Lower.extendLastUsesForHelpers progMethods props body (Lower.computeLastUses body)
        let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
        let usedAfterLoop := outerRefs.filter fun r =>
          Lower.listContains outerProt r ||
          match Lower.lastUsesLookup lu r with
          | some idx' => decide (idx' > idx)
          | none      => false
        let finalLU :=
          match usedAfterLoop with
          | [] => naturalLU
          | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
        let loopLocal := st.localBindings ++ body.map (·.name)
        let loopStateProt :=
          if Lower.bindingsHaveGetStateScript body then Lower.mutablePropNames props else []
        match checkStatefulLoopIters progMethods props uc γP budget finalLU nonFinalLU
                loopLocal constInts body iterVar insideBranch arrayElems st count loopStateProt inInlinedHelper declaredArm with
        | none => none
        | some stEnd =>
            some { stEnd with
              tags := maskBindTags stEnd.sm stEnd.tags bn
              γB := (bn, .tBool) :: stEnd.γB
              localBindings := st.localBindings }
  | .methodCall obj method args =>
      match budget with
      | 0 => none
      | budget' + 1 =>
          match Lower.lookupMethod progMethods method with
          | none => none
          | some m =>
              if m.isPublic then none
              else if !distinctNamesH (m.params.map (·.name)) then none
              else if !(Lower.collectRawSlots m.body).isEmpty then none
              else if args.length > m.params.length then none
              else
                match initialParamTypes? m.params, m.body.reverse with
                | some ΓC, lastB :: _ =>
                    let objOpt : Option (StackMap × List STag) :=
                      match sm.depth? obj with
                      | none => some (sm, tags)
                      | some dObj =>
                          if tags[dObj]? == some .dead then
                            some (sm.eraseIdx dObj, tags.eraseIdx dObj)
                          else none
                    match objOpt with
                    | none => none
                    | some (smPostObj, tagsPostObj) =>
                        let ΓCPlaceholder := ΓC.map (fun q => (q.1 ++ "#@arg", q.2))
                        match checkSMethodCallArgs idx lu outerProt args st.γB args ΓCPlaceholder [] smPostObj tagsPostObj with
                        | none => none
                        | some (_pushedPh, smOuter, tagsOuter) =>
                            let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
                            let ((smMut, tagsMut), (smTail, tagsTail)) := splitMutPrefix smOuter tagsOuter
                            let smArgs := (pushedSm ++ smMut) ++ smTail
                            let hideRes := Lower.hideCallerSlots progMethods props m args.length smArgs
                            let smHidden := hideRes.1
                            let hiddenNames := hideRes.2.1
                            let hideSuffix := hideRes.2.2
                            let smOuterHidden := smHidden.drop pushedSm.length
                            let smMutHidden := smOuterHidden.take smMut.length
                            let smTailHidden := smOuterHidden.drop smMut.length
                            let exposePre : Bool :=
                              !(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)
                            let hideOk : Bool :=
                              (smMutHidden == smMut) &&
                              ((List.zip (List.zip smTail smTailHidden) tagsTail).all fun p =>
                                p.1.1 == p.1.2 || p.2 == .bind || p.2 == .dead ||
                                (p.2 == .param && !(exposePre && (p.1.1 == some "txPreimage"))))
                            let exposeOk : Bool :=
                              (!(m.params.any (·.name == "txPreimage"))) &&
                              ((lookupType γP "txPreimage").isNone || (lookupType γP "txPreimage" == some .tBytes)) &&
                              (!exposePre ||
                               (List.zip smOuter tagsOuter).all (fun p => p.1 != some "txPreimage" || p.2 != .prop))
                            if !(exposeOk && hideOk) then none
                            else
                              let helperReads := Lower.helperOuterReads progMethods props m
                              let helperProt :=
                                helperReads.filter fun n =>
                                  match Lower.lastUsesLookup lu n with
                                  | some luIdx => luIdx > idx && (smHidden.depth? n).isSome
                                  | none       => false
                              let bodyOuterProt :=
                                if helperProt.isEmpty then outerProt
                                else outerProt ++ helperProt
                              let innerLocal := m.body.map (·.name)
                              let bodyLU := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                              let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                              let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                              let γPropCallee := if exposePre then ("txPreimage", .tBytes) :: st.γProp else st.γProp
                              let tagsArgs := (List.replicate pushedSm.length .param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail
                              let stCalleeIn : SCheckState :=
                                { sm := smHidden
                                  tags := tagsArgs
                                  untouched := st.untouched
                                  γB := []
                                  γProp := γPropCallee
                                  localBindings := innerLocal }
                              let bodyStateProt :=
                                if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []
                              match checkStatefulBindings progMethods props uc ΓC budget' 0 bodyLU bodyOuterProt
                                      bodyConstInts insideBranch bodyArrayElems stCalleeIn m.body bodyStateProt true none with
                              | none => none
                              | some stCalleeOut =>
                                  let bodyOps := (Lower.lowerBindingsP progMethods props budget' 0 bodyLU bodyOuterProt
                                    innerLocal bodyConstInts smHidden m.body [] insideBranch bodyArrayElems bodyStateProt true none false).1
                                  match structureFlatIfs bodyOps with
                                  | none => none
                                  | some bodyOpsS =>
                                      match opsDepthSafe bodyOpsS (pushedSm.length + smMut.length),
                                            lookupType stCalleeOut.γB lastB.name with
                                      | some h', some retTy =>
                                          checkStatefulMethodCallPost progMethods budget' st bn m lastB.name
                                            smTail smTailHidden tagsTail exposePre hiddenNames hideSuffix
                                            stCalleeOut h' retTy
                                      | _, _ => none
                | _, _ => none
  | _ => none
termination_by (budget, sizeOf b, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def checkStatefulBindings (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt : List String)
    (constInts : List (String × Int)) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (st : SCheckState) (bs : List ANFBinding) (stateProt : List String := [])
    (inInlinedHelper : Bool := false)
    (declaredArm : Option Lower.DeclaredArm := none)
    (dropRebinds : Bool := false) : Option SCheckState :=
  match bs with
  | [] => some st
  | b :: rest =>
      let stateProtHere :=
        if Lower.valueHasGetStateScript b.value then
          Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt
        else []
      match checkStatefulBinding progMethods props uc γP budget idx lu outerProt constInts insideBranch arrayElems st b stateProtHere inInlinedHelper declaredArm with
      | none => none
      | some st0 =>
          let st' := rebindDropS dropRebinds declaredArm b.name st0
          match rest with
          | [] =>
              checkStatefulBindings progMethods props uc γP budget (idx + 1) lu outerProt constInts insideBranch arrayElems st' [] stateProt inInlinedHelper declaredArm dropRebinds
          | b2 :: rest' =>
              match b.value, b2.value with
              | .loadConst (.int di), .call mFunc mArgs =>
                  match checkStatefulMerkle (idx + 1) lu outerProt constInts st' b2.name mFunc mArgs b.name di with
                  | some st20 =>
                      let st2 := rebindDropS dropRebinds declaredArm b2.name st20
                      checkStatefulBindings progMethods props uc γP budget (idx + 2) lu outerProt constInts insideBranch arrayElems st2 rest' stateProt inInlinedHelper declaredArm dropRebinds
                  | none =>
                      checkStatefulBindings progMethods props uc γP budget (idx + 1) lu outerProt constInts insideBranch arrayElems st' (b2 :: rest') stateProt inInlinedHelper declaredArm dropRebinds
              | _, _ =>
                  checkStatefulBindings progMethods props uc γP budget (idx + 1) lu outerProt constInts insideBranch arrayElems st' (b2 :: rest') stateProt inInlinedHelper declaredArm dropRebinds
termination_by (budget, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

def checkStatefulLoopIters (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (γP : List (String × ValType))
    (budget : Nat) (finalLU nonFinalLU : List (String × Nat))
    (loopLocal : List String) (constInts : List (String × Int))
    (body : List ANFBinding) (iterVar : String)
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (st : SCheckState) (rem : Nat) (stateProt : List String := [])
    (inInlinedHelper : Bool := false)
    (declaredArm : Option Lower.DeclaredArm := none) : Option SCheckState :=
  match rem with
  | 0 => some st
  | rem' + 1 =>
      let luIter := if rem' == 0 then finalLU else nonFinalLU
      let shadowed := st.sm.countName iterVar
      let stIter : SCheckState :=
        { st with
          sm := st.sm.push iterVar
          tags := .param :: maskParamTags st.sm st.tags iterVar
          γB := st.γB.filter (fun p => p.1 != iterVar)
          localBindings := loopLocal }
      match checkStatefulBindings progMethods props uc ((iterVar, .tInt) :: γP)
              budget 0 luIter [] constInts insideBranch arrayElems stIter body stateProt inInlinedHelper declaredArm true with
      | none => none
      | some stAfter =>
          let ownSlotLeft : Bool :=
            if inInlinedHelper then decide (stAfter.sm.countName iterVar > shadowed)
            else (stAfter.sm.depth? iterVar).isSome
          let (smClean, tagsClean) :=
            if ownSlotLeft then
              match stAfter.sm.depth? iterVar with
              | some d => (stAfter.sm.removeAtDepth d, stAfter.tags.eraseIdx d)
              | none   => (stAfter.sm, stAfter.tags)
            else (stAfter.sm, stAfter.tags)
          let stClean : SCheckState :=
            { stAfter with
              sm := smClean
              tags := maskParamTags smClean tagsClean iterVar
              γB := stAfter.γB.filter (fun p => p.1 != iterVar) }
          checkStatefulLoopIters progMethods props uc γP budget finalLU nonFinalLU
            loopLocal constInts body iterVar insideBranch arrayElems stClean rem' stateProt inInlinedHelper declaredArm
termination_by (budget, sizeOf body + 1, rem + 1)
decreasing_by all_goals (simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

end

/-! ## 8. Compositional Body Simulation Theorem (`sim_statefulBinding` / `sim_statefulBindings`) -/

private theorem checkDropDepthsPos_length :
    ∀ (ds : List Nat) (sm : StackMap),
      checkDropDepthsPos sm.length ds = true →
      (Lower.removeConsumedAtDepths.go sm ds).2.length = sm.length - ds.length
  | [], sm, _ => by simp [Lower.removeConsumedAtDepths.go]
  | d :: ds, sm, hChk => by
      simp only [checkDropDepthsPos, Bool.and_eq_true, decide_eq_true_eq] at hChk
      obtain ⟨⟨_, hLt⟩, hRest⟩ := hChk
      have hLen1 : (sm.removeAtDepth d).length = sm.length - 1 := by
        rw [removeAtDepth_eq_eraseIdx, List.length_eraseIdx_of_lt hLt]
      unfold Lower.removeConsumedAtDepths.go
      rw [checkDropDepthsPos_length ds (sm.removeAtDepth d) (by rw [hLen1]; exact hRest), hLen1]
      simp only [List.length_cons]; omega

private theorem length_applyDropDepthsTags :
    ∀ (ds : List Nat) (tags : List STag),
      checkDropDepthsPos tags.length ds = true →
      (applyDropDepthsTags tags ds).length = tags.length - ds.length
  | [], tags, _ => by simp [applyDropDepthsTags]
  | d :: ds, tags, hChk => by
      simp only [checkDropDepthsPos, Bool.and_eq_true, decide_eq_true_eq] at hChk
      obtain ⟨⟨_, hLt⟩, hRest⟩ := hChk
      have hLen1 : (tags.eraseIdx d).length = tags.length - 1 := List.length_eraseIdx_of_lt hLt
      unfold applyDropDepthsTags
      rw [length_applyDropDepthsTags ds (tags.eraseIdx d) (by rw [hLen1]; exact hRest), hLen1]
      simp only [List.length_cons]; omega

private theorem evalValuePS_loadParam (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (n : String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.loadParam n) =
      match s.lookupParam n with
      | some v => .ok (v, s)
      | none => .error (.unboundName n) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_loadProp (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (n : String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.loadProp n) =
      match s.lookupProp n with
      | some v => .ok (v, s)
      | none => .error (.unboundProperty n) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_loadConst (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (c : ConstValue) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.loadConst c) =
      match c with
      | .int i => .ok (.vBigint i, s)
      | .bool b => .ok (.vBool b, s)
      | .bytes b => .ok (.vBytes b, s)
      | .refAlias n => do let v ← ANF.Eval.lookupRef s n; return (v, s)
      | .thisRef => .ok (.vThis, s) := by
  cases c <;> unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall <;> rfl

private theorem evalValuePS_binOp (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (op l r : String) (rt : Option String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.binOp op l r rt) =
      (do let lv ← ANF.Eval.lookupRef s l; let rv ← ANF.Eval.lookupRef s r
          let v ← ANF.Eval.evalBinOp op lv rv rt; return (v, s)) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_unaryOp (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (op operand : String) (rt : Option String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.unaryOp op operand rt) =
      (do let ov ← ANF.Eval.lookupRef s operand
          let v ← ANF.Eval.evalUnaryOpStateful op ov rt; return (v, s)) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_assert (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (ref : String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.assert ref) =
      (do let v ← ANF.Eval.lookupRef s ref
          match v with
          | .vBool true => return (.vBool true, s)
          | .vBool false => .error .assertFailed
          | _ => .error (.typeError "assert expects boolean")) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem hasStateSection_eq_any (props : List ANFProperty) :
    Lower.hasStateSection props = props.any (fun p => !p.readonly) := by
  unfold Lower.hasStateSection Lower.mutableProperties
  induction props with
  | nil => rfl
  | cons p ps ih =>
      cases hr : p.readonly <;> simp [hr, ih]

private theorem evalValuePS_call (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (func : String) (args : List String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.call func args) =
      (do let argVals ← args.mapM (ANF.Eval.lookupRef s)
          match ← ANF.Eval.callBuiltinStateful? cp func argVals s.txCtx (props.any (fun p => !p.readonly)) with
          | some v => return (v, s)
          | none => .error (.unsupported s!"call {func}")) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_deserializeState (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (pre : String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.deserializeState pre) =
      (do let pv ← ANF.Eval.lookupRef s pre
          match pv.asBytes? with
          | some bytes =>
              let decoded ← ANF.Eval.deserializeStateChecked props uc cp bytes
              let s' := decoded.foldl (fun st (nm, val) => st.setProp nm val) s
              .ok (.vOpaque ByteArray.empty, s')
          | none => .error (.typeError "deserializeState expects bytes")) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_updateProp (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (name ref : String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.updateProp name ref) =
      (do let v ← ANF.Eval.lookupRef s ref; return (v, s.setProp name v)) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_getStateScript (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s .getStateScript =
      (do let stateBytes ← ANF.Eval.serializeStatePropsChecked props s
          .ok (.vBytes stateBytes, s)) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_addOutput (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (sats : String) (sv : List String) (pre : String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.addOutput sats sv pre) =
      (do let satV ← ANF.Eval.lookupRef s sats
          let svs ← sv.mapM (ANF.Eval.lookupRef s)
          match ANF.Eval.valueAsNum? satV with
          | none => .error (.typeError "addOutput satoshis expects int")
          | some satI =>
              let stateProps := props.filter (fun p => !p.readonly)
              let stateBytes ← ANF.Eval.serializeAddOutputValsChecked svs stateProps ByteArray.empty
              let outBytes ← ANF.Eval.computeStateOutputChecked cp stateBytes satI (props.any (fun p => !p.readonly))
              let s' := { s with outputs := s.outputs ++ [.state satI svs] }
              .ok (.vBytes outBytes, s')) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_addRawOutput (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (sats sb : String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.addRawOutput sats sb) =
      (do let satV ← ANF.Eval.lookupRef s sats
          let scrV ← ANF.Eval.lookupRef s sb
          match ANF.Eval.valueAsNum? satV, ANF.Eval.valueAsBytesNum? scrV with
          | some satI, some scrBytes =>
              let outBytes ← ANF.Eval.buildRawOutputChecked satI scrBytes
              let s' := { s with outputs := s.outputs ++ [.rawScript satI scrBytes] }
              .ok (.vBytes outBytes, s')
          | _, _ => .error (.typeError "addRawOutput expects int and bytes")) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem evalValuePS_addDataOutput (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State) (sats sb : String) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.addDataOutput sats sb) =
      (do let satV ← ANF.Eval.lookupRef s sats
          let scrV ← ANF.Eval.lookupRef s sb
          match ANF.Eval.valueAsNum? satV, ANF.Eval.valueAsBytesNum? scrV with
          | some satI, some scrBytes =>
              let outBytes ← ANF.Eval.buildRawOutputChecked satI scrBytes
              let s' := { s with outputs := s.outputs ++ [.dataOnly satI scrBytes] }
              .ok (.vBytes outBytes, s')
          | _, _ => .error (.typeError "addDataOutput expects int and bytes")) := by
  unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl

private theorem stateProps_not_readonly_name_ne {props : List ANFProperty}
    (hDist : (props.map (·.name)).Nodup) :
    ∀ p ∈ props.filter (fun p => !p.readonly), ∀ q ∈ props, q.readonly = true → q.name ≠ p.name := by
  intro p hp q hq hqRO hEq
  rw [List.mem_filter] at hp
  have hpMem : p ∈ props := hp.1
  have hpMut : p.readonly = false := by simpa using hp.2
  have hSame : ∀ (ps : List ANFProperty), (ps.map (·.name)).Nodup → p ∈ ps → q ∈ ps → q.name = p.name → q = p := by
    intro ps
    induction ps with
    | nil => intro _ h1; cases h1
    | cons x xs ih =>
        intro hd h1 h2 he
        simp only [List.map_cons, List.nodup_cons] at hd
        rcases List.mem_cons.mp h1 with rfl | h1'
        · rcases List.mem_cons.mp h2 with rfl | h2'
          · rfl
          · exfalso; exact hd.1 (List.mem_map.mpr ⟨q, h2', he⟩)
        · rcases List.mem_cons.mp h2 with rfl | h2'
          · exfalso; exact hd.1 (List.mem_map.mpr ⟨p, h1', he.symm⟩)
          · exact ih hd.2 h1' h2' he
  have hEqPQ := hSame props hDist hpMem hq hEq
  subst hEqPQ; rw [hqRO] at hpMut; cases hpMut

private theorem push_rename_top {cp : ByteArray} {sm1 : StackMap} {t1 : List STag}
    {anf : ANF.Eval.State} {stk1 : StackState} {bn : String} {v : Value} {rest : List Value}
    {x : Option String} {r : StackMap}
    (hInv1 : StatefulInv cp sm1 t1 anf stk1)
    (hSm1 : sm1 = x :: r)
    (hStk1 : stk1.stack = v :: rest) :
    StatefulInv cp (some bn :: r)
      (.bind :: maskBindTags (sm1.popN 1) (t1.drop 1) bn)
      (anf.addBinding bn v) stk1 := by
  have hPop := statefulInv_popN hInv1 1
  have hPush := statefulInv_push_bind hPop bn v
  have hStkEq : (({ stk1 with stack := stk1.stack.drop 1 }).push v) = stk1 := by
    cases stk1; simp only at hStk1; subst hStk1; rfl
  rw [hStkEq] at hPush
  simpa [hSm1, StackMap.popN, StackMap.push] using hPush

private theorem statefulInv_rename_dead {cp : ByteArray} {sm1 sm2 : StackMap} {tags : List STag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StatefulInv cp sm1 tags anf stk)
    (hLen : sm2.length = sm1.length)
    (hLive : ∀ (i : Nat), tags[i]? ≠ some STag.dead → sm2[i]? = sm1[i]?) :
    StatefulInv cp sm2 tags anf stk := by
  refine ⟨by rw [hInv.lenEq, hLen], by rw [hInv.tagsLenEq, hLen], ?_, hInv.txCtxEq⟩
  intro i nm hi
  cases hT : tags[i]? with
  | none => simp
  | some t =>
      cases t with
      | dead => simp
      | bind | param | prop | codePart =>
          have hEq := hLive i (by rw [hT]; decide)
          rw [hEq] at hi
          simpa [hT] using hInv.slotEq i nm hi

private theorem zip3_all_getElem? {α β γ : Type} {xs : List α} {ys : List β} {zs : List γ}
    {p : ((α × β) × γ) → Bool}
    (hAll : (List.zip (List.zip xs ys) zs).all p = true)
    {i : Nat} {a : α} {b : β} {c : γ}
    (hX : xs[i]? = some a) (hY : ys[i]? = some b) (hZ : zs[i]? = some c) :
    p ((a, b), c) = true := by
  induction xs generalizing ys zs i with
  | nil => simp at hX
  | cons x xr ih =>
      cases ys with
      | nil => simp at hY
      | cons y yr =>
          cases zs with
          | nil => simp at hZ
          | cons z zr =>
              simp only [List.zip_cons_cons, List.all_cons, Bool.and_eq_true] at hAll
              cases i with
              | zero =>
                  simp only [List.getElem?_cons_zero, Option.some.injEq] at hX hY hZ
                  subst hX; subst hY; subst hZ; exact hAll.1
              | succ i' =>
                  simp only [List.getElem?_cons_succ] at hX hY hZ
                  exact ih hAll.2 hX hY hZ

private theorem renameTopPrefix_append_s :
    ∀ (names : List String) (pre suf : StackMap),
      names.length = pre.length →
      Lower.renameTopPrefix names (pre ++ suf) = names.map some ++ suf
  | [], [], _, _ => rfl
  | [], _ :: _, _, h => by simp at h
  | _ :: _, [], _, h => by simp at h
  | n :: nr, _ :: pr, suf, h => by
      simp only [List.cons_append, Lower.renameTopPrefix, List.map_cons]
      exact congrArg (some n :: ·) (renameTopPrefix_append_s nr pr suf (Nat.succ.inj h))

private theorem hideCallerSlots_split_s (progMethods : List ANFMethod) (props : List ANFProperty)
    (m : ANFMethod) (pre suf : StackMap) :
    let smH := (Lower.hideCallerSlots progMethods props m pre.length (pre ++ suf)).1
    smH = pre ++ smH.drop pre.length ∧ (smH.drop pre.length).length = suf.length :=
  hideCallerSlots_split progMethods props m pre suf

private theorem length_renameHelperResidue_s (methodName : String) (hiddenNames : List String)
    (skipTop : Bool) (sm : StackMap) :
    (Lower.renameHelperResidue methodName hiddenNames skipTop sm).length = sm.length :=
  length_renameHelperResidue methodName hiddenNames skipTop sm

private theorem length_unhideCallerSlots_s (hideSuffix : String) (sm : StackMap) :
    (Lower.unhideCallerSlots hideSuffix sm).length = sm.length :=
  length_unhideCallerSlots hideSuffix sm

private theorem bindCallArgs_rename_zip_s (anf : ANF.Eval.State) :
    ∀ (args pns1 pns2 : List String) (vs : List Value),
      args.length = pns1.length → pns1.length = pns2.length →
      ANF.Eval.bindCallArgs anf args pns1 = .ok (List.zip pns1 vs) →
      ANF.Eval.bindCallArgs anf args pns2 = .ok (List.zip pns2 vs)
  | [], [], [], _, _, _, _ => by simp [ANF.Eval.bindCallArgs]
  | a :: ar, p1 :: p1r, p2 :: p2r, vs, hL1, hL2, hB => by
      cases vs with
      | nil =>
          unfold ANF.Eval.bindCallArgs at hB
          cases hL : ANF.Eval.lookupRef anf a with
          | error _ => simp [hL, Bind.bind, Except.bind] at hB
          | ok v =>
              simp only [hL, Bind.bind, Except.bind] at hB
              cases hR : ANF.Eval.bindCallArgs anf ar p1r with
              | error _ => simp [hR] at hB
              | ok r => simp [hR, Pure.pure, Except.pure] at hB
      | cons v vr =>
          unfold ANF.Eval.bindCallArgs at hB ⊢
          cases hL : ANF.Eval.lookupRef anf a with
          | error _ => simp [hL, Bind.bind, Except.bind] at hB
          | ok v' =>
              simp only [hL, Bind.bind, Except.bind] at hB ⊢
              cases hR : ANF.Eval.bindCallArgs anf ar p1r with
              | error _ => simp [hR] at hB
              | ok r =>
                  simp only [hR, Pure.pure, Except.pure, List.zip_cons_cons, Except.ok.injEq,
                    List.cons.injEq, Prod.mk.injEq] at hB
                  obtain ⟨⟨_, rfl⟩, rfl⟩ := hB
                  rw [bindCallArgs_rename_zip_s anf ar p1r p2r vr (Nat.succ.inj hL1) (Nat.succ.inj hL2) hR]
                  rfl
  | [], _ :: _, _, _, hL1, _, _ => by simp at hL1
  | _ :: _, [], _, _, hL1, _, _ => by simp at hL1
  | _ :: _, _ :: _, [], _, _, hL2, _ => by simp at hL2

private theorem noFlatIfTokens_iterVarCleanup (sm : StackMap) (iterVar : String)
    (inInlinedHelper : Bool) (shadowed : Nat) :
    noFlatIfTokens (Lower.iterVarCleanup sm iterVar inInlinedHelper shadowed).1 = true := by
  unfold Lower.iterVarCleanup; dsimp only
  by_cases hOwn : (if inInlinedHelper then decide (sm.countName iterVar > shadowed) else (sm.depth? iterVar).isSome) = true
  · simp only [hOwn, ↓reduceIte]
    cases sm.depth? iterVar with
    | none => simp [noFlatIfTokens]
    | some d => exact noFlatIfTokens_dropSlotAtDepth sm d
  · simp only [hOwn, Bool.false_eq_true, ↓reduceIte]; simp [noFlatIfTokens]

private theorem checkSMethodCallArgs_length_s (idx : Nat) (lu : List (String × Nat))
    (outerProt allArgs : List String) (γB : List (String × ValType)) :
    ∀ (as : List String) (pts : List (String × ValType))
      (p s : StackMap) (t : List STag) (p' s' : StackMap) (t' : List STag),
      checkSMethodCallArgs idx lu outerProt allArgs γB as pts p s t = some (p', s', t') →
      as.length = pts.length
  | [], [], _, _, _, _, _, _, _ => rfl
  | [], _ :: _, _, _, _, _, _, _, h => by simp [checkSMethodCallArgs] at h
  | _ :: _, [], _, _, _, _, _, _, h => by simp [checkSMethodCallArgs] at h
  | a :: ar, (_, _) :: yr, p, s, t, p', s', t', h => by
      unfold checkSMethodCallArgs at h; dsimp only at h
      cases hd : (p ++ s).depth? a with | none => simp [hd] at h | some d =>
      cases ht : lookupType γB a with | none => simp [hd, ht] at h | some ta =>
      simp only [hd, ht] at h
      split at h
      · split at h
        · exact congrArg Nat.succ (checkSMethodCallArgs_length_s idx lu outerProt allArgs γB ar yr _ _ _ p' s' t' h)
        · cases h
      · cases h

private theorem initialParamTypes?_names_eq :
    ∀ (params : List ANFParam) (Γ : List (String × ValType)),
      initialParamTypes? params = some Γ →
      params.map (·.name) = Γ.map Prod.fst
  | [], Γ, h => by simp [initialParamTypes?] at h; subst h; rfl
  | p :: ps, Γ, h => by
      unfold initialParamTypes? at h
      simp only [List.mapM_cons, Bind.bind, Option.bind] at h
      cases h1 : anfTypeToValType p.type with
      | none => simp [h1] at h
      | some t =>
          simp only [h1, Option.map_some] at h
          cases hr : ps.mapM (fun q => (anfTypeToValType q.type).map (q.name, ·)) with
          | none => simp [hr] at h
          | some gr =>
              simp only [hr, pure, Option.some.injEq] at h; subst h
              simp [initialParamTypes?_names_eq ps gr hr]

private def helperResultOnTopS (revBody : List ANFBinding) (sm : StackMap) : Bool :=
  match revBody, sm with
  | (.mk lastName _ _) :: _, some top :: _ => top == lastName
  | _, _ => false

private theorem lowerValueP_methodCall_some_stateful_eq (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget' idx : Nat) (lu : List (String × Nat))
    (outerProt localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn obj method : String) (args : List String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) (m : ANFMethod)
    (hFind : Lower.lookupMethod progMethods method = some m)
    (hPriv : m.isPublic = false)
    (hNoSurplus : ¬(args.length > m.params.length))
    (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (objDropOps : List StackOp) (smPostObj smArgs smHidden : StackMap)
    (hiddenNames : List String) (hideSuffix : String)
    (bodyOuterProt : List String) (bodyOps : List StackOp) (smAfterBody : StackMap)
    (rTop : Bool)
    (hObj : (match sm.depth? obj with
       | some _ => let (toTop, sm1) := Lower.bringToTop sm obj true; (toTop ++ [StackOp.drop], sm1.popN 1)
       | none   => ([], sm)) = (objDropOps, smPostObj))
    (hSmArgs : Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse
       (Lower.loadAndBindArgsLive idx lu outerProt args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 = smArgs)
    (hHide : Lower.hideCallerSlots progMethods props m args.length smArgs = (smHidden, hiddenNames, hideSuffix))
    (hProt : (let helperProt := (Lower.helperOuterReads progMethods props m).filter fun n =>
         match Lower.lastUsesLookup lu n with
         | some luIdx => luIdx > idx && (smHidden.depth? n).isSome
         | none       => false
       if helperProt.isEmpty then outerProt else outerProt ++ helperProt) = bodyOuterProt)
    (hBody : Lower.lowerBindingsP progMethods props budget' 0
       (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
       bodyOuterProt (m.body.map (fun b => b.name)) (constInts ++ Lower.collectConstInts m.body)
       smHidden m.body (rawSlots ++ Lower.collectRawSlots m.body) insideBranch
       (arrayElems ++ Lower.arrayElemsOf m.body)
       (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else [])
       true none false = (bodyOps, smAfterBody))
    (hRTop : helperResultOnTopS m.body.reverse smAfterBody = rTop) :
    Lower.lowerValueP progMethods props (budget' + 1) idx lu outerProt localBindings
      constInts sm bn (.methodCall obj method args) rawSlots insideBranch arrayElems stateProt
      inInlinedHelper declaredArm =
    (objDropOps ++
       (Lower.loadAndBindArgsLive idx lu outerProt args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).1 ++
       bodyOps,
     Lower.unhideCallerSlots hideSuffix
       (if rTop then
          match Lower.renameHelperResidue m.name hiddenNames rTop smAfterBody with
          | _ :: rest => some bn :: rest
          | [] => []
        else Lower.renameHelperResidue m.name hiddenNames rTop smAfterBody),
     m.body.map (fun b => b.name)) := by
  rw [lowerValueP_methodCall_some_stateful progMethods props budget' idx lu outerProt localBindings
    constInts sm bn obj method args rawSlots insideBranch arrayElems m hFind hPriv hNoSurplus
    stateProt inInlinedHelper declaredArm]
  have hStep1 : ∀ (p : List StackOp × StackMap), p = (objDropOps, smPostObj) →
      (let (a, b) := p
       let paramNames := m.params.map (·.name)
       let placeholderNames := paramNames.map (· ++ "#@arg")
       let (argLoads, smArgsPlaceholder) :=
         Lower.loadAndBindArgsLive idx lu outerProt args b args placeholderNames
       let smArgs0 := Lower.renameTopPrefix (paramNames.take args.length).reverse smArgsPlaceholder
       let (smHidden0, hiddenNames0, hideSuffix0) :=
         Lower.hideCallerSlots progMethods props m args.length smArgs0
       let helperReads := Lower.helperOuterReads progMethods props m
       let helperProt :=
         helperReads.filter fun n =>
           match Lower.lastUsesLookup lu n with
           | some luIdx => luIdx > idx && (smHidden0.depth? n).isSome
           | none       => false
       let bodyOuterProtected :=
         if helperProt.isEmpty then outerProt
         else outerProt ++ helperProt
       let innerLocalBindings := m.body.map (fun b => b.name)
       let bodyLastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
       let bodyConstInts := constInts ++ Lower.collectConstInts m.body
       let bodyRawSlots := rawSlots ++ Lower.collectRawSlots m.body
       let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
       let bodyStateProt :=
         if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []
       let (bodyOps0, smAfterBody0) :=
         Lower.lowerBindingsP progMethods props budget' 0 bodyLastUses bodyOuterProtected
           innerLocalBindings bodyConstInts smHidden0 m.body bodyRawSlots insideBranch
           bodyArrayElems bodyStateProt true none false
       let resultOnTop : Bool := helperResultOnTopS m.body.reverse smAfterBody0
       let smRes := Lower.renameHelperResidue m.name hiddenNames0 resultOnTop smAfterBody0
       let smBound : StackMap :=
         if resultOnTop then
           match smRes with
           | _ :: rest => some bn :: rest
           | [] => []
         else smRes
       let smFinal : StackMap := Lower.unhideCallerSlots hideSuffix0 smBound
       (a ++ argLoads ++ bodyOps0, smFinal, innerLocalBindings)) =
      (objDropOps ++
         (Lower.loadAndBindArgsLive idx lu outerProt args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).1 ++
         bodyOps,
       Lower.unhideCallerSlots hideSuffix
         (if rTop then
            match Lower.renameHelperResidue m.name hiddenNames rTop smAfterBody with
            | _ :: rest => some bn :: rest
            | [] => []
          else Lower.renameHelperResidue m.name hiddenNames rTop smAfterBody),
       m.body.map (fun b => b.name)) := by
    rintro ⟨a, b⟩ hP; simp only [Prod.mk.injEq] at hP; rcases hP with ⟨rfl, rfl⟩
    dsimp only
    rw [hSmArgs, hHide]; dsimp only
    have hProt' := hProt; dsimp only at hProt'
    rw [hProt', hBody]; dsimp only
    rw [hRTop]
  have hMatchEq :
      (match sm.depth? obj with
       | some _ => let (toTop, sm1) := Lower.bringToTop sm obj true; (toTop ++ [StackOp.drop], sm1.popN 1)
       | none   => ([], sm)) = (objDropOps, smPostObj) := hObj
  cases hDO : sm.depth? obj with
  | none =>
      simp only [hDO] at hMatchEq ⊢
      exact hStep1 ([], sm) hMatchEq
  | some dObj =>
      simp only [hDO] at hMatchEq ⊢
      cases hBT : Lower.bringToTop sm obj true with
      | mk toTop sm1 =>
          simp only [hBT] at hMatchEq ⊢
          exact hStep1 (toTop ++ [StackOp.drop], sm1.popN 1) hMatchEq

private theorem noFlatIfTokens_dropRebindGo (name : String) (held : Nat) :
    ∀ (fuel : Nat) (sm : StackMap),
      noFlatIfTokens (Lower.dropRebindPredecessorsGo name held fuel sm).1 = true
  | 0, _ => by simp [Lower.dropRebindPredecessorsGo, noFlatIfTokens]
  | fuel + 1, sm => by
      unfold Lower.dropRebindPredecessorsGo
      split
      · simp [noFlatIfTokens]
      · split
        · split
          · split
            · dsimp only
              rw [noFlatIfTokens_append, noFlatIfTokens_dropSlotAtDepth,
                noFlatIfTokens_dropRebindGo name held fuel]
              rfl
            · simp [noFlatIfTokens]
          · simp [noFlatIfTokens]
        · simp [noFlatIfTokens]

private theorem noFlatIfTokens_dropRebind (declaredArm : Option Lower.DeclaredArm) (name : String)
    (sm : StackMap) :
    noFlatIfTokens (Lower.dropRebindPredecessors declaredArm name sm).1 = true := by
  unfold Lower.dropRebindPredecessors
  cases declaredArm with
  | none => simp [noFlatIfTokens]
  | some arm =>
      dsimp only
      (repeat' split) <;> first
        | exact noFlatIfTokens_dropRebindGo _ _ _ _
        | simp [noFlatIfTokens]

private theorem dropRebindGo_simS {cp : ByteArray} (name : String) (held : Nat) :
    ∀ (fuel : Nat) (sm : StackMap) (tags : List STag) (anf : ANF.Eval.State) (stk : StackState),
      StatefulInv cp sm tags anf stk →
      ∃ xs, runOps (Lower.dropRebindPredecessorsGo name held fuel sm).1 stk = .ok { stk with stack := xs } ∧
        StatefulInv cp (Lower.dropRebindPredecessorsGo name held fuel sm).2
          (dropRebindPredecessorsGoTags name held fuel sm tags) anf { stk with stack := xs }
  | 0, _, _, _, stk, hInv => ⟨stk.stack, Stack.Eval.runOps_nil stk, hInv⟩
  | fuel + 1, sm, tags, anf, stk, hInv => by
      unfold Lower.dropRebindPredecessorsGo dropRebindPredecessorsGoTags
      by_cases hLe : sm.countName name ≤ held
      · simp only [hLe, ↓reduceIte]
        exact ⟨stk.stack, Stack.Eval.runOps_nil stk, hInv⟩
      · simp only [hLe, ↓reduceIte]
        cases sm with
        | nil => exact ⟨stk.stack, Stack.Eval.runOps_nil stk, hInv⟩
        | cons s0 rest =>
            cases s0 with
            | none => exact ⟨stk.stack, Stack.Eval.runOps_nil stk, hInv⟩
            | some top =>
                by_cases hTop : (top == name) = true
                · simp only [hTop, ↓reduceIte]
                  cases hd : Lower.StackMap.depth? rest name with
                  | none => exact ⟨stk.stack, Stack.Eval.runOps_nil stk, hInv⟩
                  | some d' =>
                      have hLt : d' + 1 < (some top :: rest).length := by
                        have := (depth?_some_getElem? hd).1
                        simp; omega
                      have ⟨hRun1, hInv1⟩ := runOps_dropSlotAtDepthS hInv hLt
                      have ⟨xs, hRun2, hInv2⟩ := dropRebindGo_simS name held fuel _ _ anf _ hInv1
                      refine ⟨xs, ?_, hInv2⟩
                      dsimp only
                      rw [Stack.Eval.runOps_append, hRun1]
                      exact hRun2
                · simp only [hTop, Bool.false_eq_true, ↓reduceIte]
                  exact ⟨stk.stack, Stack.Eval.runOps_nil stk, hInv⟩

private theorem dropRebind_simS {cp : ByteArray} (declaredArm : Option Lower.DeclaredArm)
    (name : String) (sm : StackMap) (tags : List STag) (anf : ANF.Eval.State) (stk : StackState)
    (hInv : StatefulInv cp sm tags anf stk) :
    ∃ xs, runOps (Lower.dropRebindPredecessors declaredArm name sm).1 stk = .ok { stk with stack := xs } ∧
      StatefulInv cp (Lower.dropRebindPredecessors declaredArm name sm).2
        (dropRebindPredecessorsTags declaredArm name sm tags) anf { stk with stack := xs } := by
  have hId : ∃ xs, runOps [] stk = .ok { stk with stack := xs } ∧
      StatefulInv cp sm tags anf { stk with stack := xs } :=
    ⟨stk.stack, Stack.Eval.runOps_nil stk, hInv⟩
  unfold Lower.dropRebindPredecessors dropRebindPredecessorsTags
  cases declaredArm with
  | none => exact hId
  | some arm =>
      dsimp only
      by_cases hRes : Lower.listContains arm.results name = true
      · simp only [hRes, ↓reduceIte]; exact hId
      · simp only [hRes, Bool.false_eq_true, ↓reduceIte]
        by_cases hHeld : (arm.parentSm.countName name == 0) = true
        · simp only [hHeld, ↓reduceIte]; exact hId
        · simp only [hHeld, Bool.false_eq_true, ↓reduceIte]
          cases sm with
          | nil => exact hId
          | cons s0 rest =>
              cases s0 with
              | none => exact hId
              | some top =>
                  by_cases hTop : (top == name) = true
                  · simp only [hTop, ↓reduceIte]
                    exact dropRebindGo_simS name _ _ _ tags anf stk hInv
                  · simp only [hTop, Bool.false_eq_true, ↓reduceIte]; exact hId

theorem lowerBindingsP_cons_step (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt localBindings : List String)
    (constInts : List (String × Int)) (sm : StackMap) (bn : String) (bv : ANFValue)
    (bl : Option SourceLoc) (rest : List ANFBinding) (rawSlots : List String)
    (insideBranch : Bool) (arrayElems : List (String × List String)) (stateProt : List String)
    (inInlinedHelper : Bool) (declaredArm : Option Lower.DeclaredArm) (dropRebinds : Bool) :
    Lower.lowerBindingsP progMethods props budget idx lu outerProt localBindings constInts sm
      (⟨bn, bv, bl⟩ :: rest) rawSlots insideBranch arrayElems stateProt inInlinedHelper declaredArm dropRebinds =
    (let s := rebindStepP dropRebinds declaredArm bn
       (Lower.lowerValueP progMethods props budget idx lu outerProt localBindings constInts sm bn bv
         rawSlots insideBranch arrayElems
         (if Lower.valueHasGetStateScript bv then
            Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt else [])
         inInlinedHelper declaredArm)
     let r := Lower.lowerBindingsP progMethods props budget (idx + 1) lu outerProt s.2.2 constInts s.2.1
       rest rawSlots insideBranch arrayElems stateProt inInlinedHelper declaredArm dropRebinds
     (s.1 ++ r.1, r.2)) := by
  conv => lhs; unfold Lower.lowerBindingsP
  cases dropRebinds <;> simp [rebindStepP]

/-- A binding step keeps the map, the local names and the structured ops in step
with the checker when the drop follows it. -/
theorem rebindStep_struct (dropRebinds : Bool) (declaredArm : Option Lower.DeclaredArm) (bn : String)
    {res : List StackOp × StackMap × List String} {st : SCheckState} {opsS : List StackOp}
    (hSm : res.2.1 = st.sm) (hLB : res.2.2 = st.localBindings)
    (hS : structureFlatIfs res.1 = some opsS) :
    (rebindStepP dropRebinds declaredArm bn res).2.1 = (rebindDropS dropRebinds declaredArm bn st).sm ∧
    (rebindStepP dropRebinds declaredArm bn res).2.2 = (rebindDropS dropRebinds declaredArm bn st).localBindings ∧
    ∃ opsS', structureFlatIfs (rebindStepP dropRebinds declaredArm bn res).1 = some opsS' := by
  cases dropRebinds with
  | false => exact ⟨hSm, hLB, opsS, hS⟩
  | true =>
      simp only [rebindStepP, rebindDropS, ↓reduceIte, hSm]
      exact ⟨trivial, hLB, _, structureFlatIfs_append hS
        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_dropRebind declaredArm bn st.sm))⟩

/-- `rebindStep_struct` with the simulation: the drop changes no ANF state. -/
theorem rebindStep_sim {props : List ANFProperty} {cp : ByteArray} {γP : List (String × ValType)}
    (dropRebinds : Bool) (declaredArm : Option Lower.DeclaredArm) (bn : String)
    {res : List StackOp × StackMap × List String} {st : SCheckState} {opsS : List StackOp}
    {anfRes : EvalResult ANF.Eval.State} {stk : StackState}
    (hSm : res.2.1 = st.sm) (hLB : res.2.2 = st.localBindings)
    (hS : structureFlatIfs res.1 = some opsS)
    (hSim : SimResultS props cp γP st anfRes (runOps opsS stk)) :
    (rebindStepP dropRebinds declaredArm bn res).2.1 = (rebindDropS dropRebinds declaredArm bn st).sm ∧
    (rebindStepP dropRebinds declaredArm bn res).2.2 = (rebindDropS dropRebinds declaredArm bn st).localBindings ∧
    ∃ opsS', structureFlatIfs (rebindStepP dropRebinds declaredArm bn res).1 = some opsS' ∧
      SimResultS props cp γP (rebindDropS dropRebinds declaredArm bn st) anfRes (runOps opsS' stk) := by
  cases dropRebinds with
  | false => exact ⟨hSm, hLB, opsS, hS, hSim⟩
  | true =>
      simp only [rebindStepP, rebindDropS, ↓reduceIte, hSm]
      refine ⟨trivial, hLB, _, structureFlatIfs_append hS
        (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_dropRebind declaredArm bn st.sm)), ?_⟩
      rcases hSim with ⟨anf1, stk1, hA, hR, hInv⟩ | ⟨e1, e2, hA, hR⟩
      · have ⟨xs, hRun, hInv'⟩ := dropRebind_simS declaredArm bn st.sm st.tags anf1 stk1 hInv.stkInv
        exact Or.inl ⟨anf1, _, hA, by rw [Stack.Eval.runOps_append, hR]; exact hRun,
          ⟨hInv', hInv.altEmpty, hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩⟩
      · exact Or.inr ⟨e1, e2, hA, by rw [Stack.Eval.runOps_append, hR]⟩

-- Pure static soundness: `checkStatefulBinding` / `checkStatefulBindings` guarantees
-- exact `StackMap` agreement, `localBindings` agreement, and `structureFlatIfs` success
-- for `Lower.lowerValueP` / `Lower.lowerBindingsP`, independently of runtime execution.
set_option maxHeartbeats 400000 in
mutual

theorem lowerStateful_sm_struct_binding (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (st st' : SCheckState) (b : ANFBinding) (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hSp : Lower.valueHasGetStateScript b.value = false → stateProt = [])
    (hChk : checkStatefulBinding progMethods props uc γP budget idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm = some st') :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt st.localBindings
      constInts st.sm b.name b.value [] insideBranch arrayElems stateProt inInlinedHelper declaredArm
    res.2.1 = st'.sm ∧ res.2.2 = st'.localBindings ∧ ∃ opsS, structureFlatIfs res.1 = some opsS := by
  cases b; rename_i bn val loc
  dsimp only
  let localBindings := st.localBindings
  unfold checkStatefulBinding at hChk
  dsimp only [ANFBinding.name, ANFBinding.value] at hSp hChk ⊢
  by_cases hIsNonCF : (match val with | .ifVal _ _ _ _ | .loop _ _ _ _ _ | .methodCall _ _ _ => false | _ => true) = true
  · rw [lowerValueP_nonCF_indep_stateful _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ inInlinedHelper declaredArm (by cases val <;> simp_all)]
    cases val with
  | loadParam n =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hD : st.sm.depth? n with | none => simp [hD] at hChk | some d =>
      cases hTy : lookupType γP n with | none => simp [hD, hTy] at hChk | some t =>
      simp only [hD, hTy] at hChk
      split at hChk
      · simp only [Option.some.injEq] at hChk; subst hChk
        rw [lowerValueP_loadParam]
        exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLiveParam ..)⟩
      · simp at hChk
  | loadProp n =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hD : st.sm.depth? n with
      | some d =>
          simp only [hD] at hChk
          cases hTy : lookupType st.γProp n with | none => simp [hTy] at hChk | some t =>
          simp only [hTy] at hChk
          split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_loadProp_some _ _ _ _ _ _ _ _ _ _ _ _ _ _ hD]
            refine ⟨rfl, rfl, (Lower.loadRefLiveCopy st.sm n).1, ?_⟩
            simp only [Lower.normalizeRaw]
            exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLiveCopy ..)
          · simp at hChk
      | none =>
          simp only [hD] at hChk
          cases hFind : props.find? (·.name = n) with | none => simp [hFind] at hChk | some prop =>
          simp only [hFind] at hChk
          split at hChk
          · cases hIv : prop.initialValue with
            | none =>
                simp only [hIv, Option.some.injEq] at hChk; subst hChk
                rw [lowerValueP_loadProp_none _ _ _ _ _ _ _ _ _ _ _ _ _ _ hD prop hFind, hIv]
                exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])⟩
            | some iv =>
            simp only [hIv] at hChk
            cases hTy : checkSConstVal iv with | none => simp [hTy] at hChk | some t =>
            simp only [hTy, Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_loadProp_none _ _ _ _ _ _ _ _ _ _ _ _ _ _ hD prop hFind, hIv]
            cases iv with
            | int i => exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (by simp [Lower.emitConst, noFlatIfTokens])⟩
            | bool bv => exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (by simp [Lower.emitConst, noFlatIfTokens])⟩
            | bytes bs => exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (by simp [Lower.emitConst, noFlatIfTokens])⟩
            | refAlias _ | thisRef => simp [checkSConstVal] at hTy
          · simp at hChk
  | loadConst c =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases c with
      | int i =>
          simp only [Option.some.injEq] at hChk; subst hChk
          rw [lowerValueP_loadConst_int]
          exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])⟩
      | bool bv =>
          simp only [Option.some.injEq] at hChk; subst hChk
          rw [lowerValueP_loadConst_bool]
          exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])⟩
      | bytes bs =>
          simp only [Option.some.injEq] at hChk; subst hChk
          rw [lowerValueP_loadConst_bytes]
          exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])⟩
      | refAlias n =>
          cases hD : st.sm.depth? n with | none => simp [hD] at hChk | some d =>
          cases hTy : lookupType st.γB n with | none => simp [hD, hTy] at hChk | some t =>
          simp only [hD, hTy] at hChk
          split at hChk
          · simp only [Option.some.injEq] at hChk; subst hChk
            rw [lowerValueP_loadConst_refAlias _ _ _ _ _ _ _ _ _ _ _ _ _ _ hD]
            exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_bringToTop ..)⟩
          · simp at hChk
      | thisRef =>
          simp only [Option.some.injEq] at hChk; subst hChk
          rw [lowerValueP_loadConst_thisRef]
          exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])⟩
  | binOp op l r rt =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hDl : st.sm.depth? l with | none => simp [hDl] at hChk | some dl =>
      cases hTyl : lookupType st.γB l with | none => simp [hDl, hTyl] at hChk | some tl =>
      simp only [hDl, hTyl] at hChk
      split at hChk
      · let sm1 := (Lower.loadRefOperand st.sm l [l, r] idx lu outerProt).2
        cases hDr : sm1.depth? r with | none => simp [sm1, hDr] at hChk | some dr =>
        cases hTyr : lookupType st.γB r with | none => simp [sm1, hDr, hTyr] at hChk | some tr =>
        simp only [sm1, hDr, hTyr] at hChk
        split at hChk
        · cases hRT : binOpResultType? op tl tr rt with | none => simp [hRT] at hChk | some resT =>
          simp only [hRT, Option.some.injEq] at hChk; subst hChk
          rw [lowerValueP_binOp]
          have hBinOp : Lower.binopOpcode op rt ≠ "OP_IF" ∧
              Lower.binopOpcode op rt ≠ "OP_ELSE" ∧ Lower.binopOpcode op rt ≠ "OP_ENDIF" := by
            unfold Lower.binopOpcode; split <;> first | (split <;> decide) | decide
          have hNoIf : noFlatIfTokens
              (((Lower.loadRefOperand st.sm l [l, r] idx lu outerProt).1 ++
                (Lower.loadRefOperand sm1 r [l, r] idx lu outerProt).1) ++
                (if op == "!==" then [.opcode (Lower.binopOpcode op rt)] ++ [.opcode "OP_NOT"]
                 else [.opcode (Lower.binopOpcode op rt)])) = true := by
            rw [noFlatIfTokens_append, noFlatIfTokens_append,
              noFlatIfTokens_loadRefOperand, noFlatIfTokens_loadRefOperand]
            split <;> simp [noFlatIfTokens, hBinOp.1, hBinOp.2.1, hBinOp.2.2]
          exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf⟩
        · simp at hChk
      · simp at hChk
  | unaryOp op operand rt =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hD : st.sm.depth? operand with | none => simp [hD] at hChk | some d =>
      cases hTy : lookupType st.γB operand with | none => simp [hD, hTy] at hChk | some to =>
      simp only [hD, hTy] at hChk
      split at hChk
      · cases hRT : unaryOpResultTypeS? op to with | none => simp [hRT] at hChk | some resT =>
        simp only [hRT, Option.some.injEq] at hChk; subst hChk
        rw [lowerValueP_unaryOp]
        have hUnOp : Lower.unaryOpcode op ≠ "OP_IF" ∧
            Lower.unaryOpcode op ≠ "OP_ELSE" ∧ Lower.unaryOpcode op ≠ "OP_ENDIF" := by
          unfold Lower.unaryOpcode; split <;> decide
        have hNoIf : noFlatIfTokens
            ((Lower.loadRefLive st.sm operand idx lu outerProt).1 ++ [.opcode (Lower.unaryOpcode op)]) = true := by
          rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive]
          simp [noFlatIfTokens, hUnOp.1, hUnOp.2.1, hUnOp.2.2]
        exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf⟩
      · simp at hChk
  | assert ref =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hD : st.sm.depth? ref with | none => simp [hD] at hChk | some d =>
      cases hTy : lookupType st.γB ref with
      | none => simp [hD, hTy] at hChk
      | some tr =>
          cases tr with
          | tInt | tBytes => simp [hD, hTy] at hChk
          | tBool =>
              simp only [hD, hTy] at hChk
              split at hChk
              · simp only [Option.some.injEq] at hChk; subst hChk
                rw [lowerValueP_assert]
                have hNoIf : noFlatIfTokens
                    ((Lower.loadRefLive st.sm ref idx lu outerProt).1 ++ [.opcode "OP_VERIFY"]) = true := by
                  rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive]; simp [noFlatIfTokens]
                exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf⟩
              · simp at hChk
  | deserializeState pre =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      rw [lowerValueP_deserializeState]
      unfold Lower.lowerDeserializeStateOpsLive
      cases hSP : props.filter (fun p => !p.readonly) with
      | nil =>
          simp only [hSP, List.isEmpty_nil, ↓reduceIte] at hChk ⊢
          cases hTy : lookupType st.γB pre with
          | none => simp [hTy] at hChk
          | some __ty => cases __ty with
          | tInt | tBool => simp [hTy] at hChk
          | tBytes =>
              simp only [hTy, Option.some.injEq] at hChk; subst hChk
              exact ⟨rfl, rfl, [], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])⟩
      | cons p0 ps =>
          simp only [hSP, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at hChk ⊢
          cases hVal : (p0 :: ps).all (fun p => isValidStatePropType p.type) with
          | false => simp only [hVal, Bool.not_false, ↓reduceIte] at hChk; cases hChk
          | true =>
              simp only [hVal, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
              cases hD : st.sm.depth? pre with | none => simp [hD] at hChk | some d =>
              cases hTy : lookupType st.γB pre with
              | none => simp [hD, hTy] at hChk
              | some __ty => cases __ty with
              | tInt | tBool => simp [hD, hTy] at hChk
              | tBytes =>
                  simp only [hD, hTy] at hChk
                  split at hChk
                  · cases hAF : (p0 :: ps).all (fun p => p.type ≠ .byteString) with
                    | true =>
                        simp only [hAF, ↓reduceIte, Option.some.injEq] at hChk ⊢
                        subst hChk
                        have hNoIf : noFlatIfTokens
                            ((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++
                              [.push (.bigint 104), .opcode "OP_SPLIT", .nip] ++
                              [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
                              [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
                              [.opcode "OP_SIZE", .push (.bigint (Int.ofNat ((p0 :: ps).foldl (fun acc p => acc + Lower.propTypeFixedSize p.type) 0))),
                               .opcode "OP_SUB", .opcode "OP_SPLIT", .nip] ++
                              Lower.splitFixedStateFieldsOps (p0 :: ps)) = true := by
                          simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefLive,
                            noFlatIfTokens_splitFixedStateFieldsOps]; simp [noFlatIfTokens]
                        exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf⟩
                    | false =>
                        simp only [hAF, Bool.false_eq_true, ↓reduceIte] at hChk ⊢
                        cases hCp0 : st.sm.depth? "_codePart" with
                        | none =>
                            simp only [hCp0] at hChk ⊢
                            cases uc with
                            | true => simp at hChk
                            | false =>
                                simp only [Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk
                                subst hChk
                                have hNoIf : noFlatIfTokens
                                    ((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++
                                      [.push (.bigint 104), .opcode "OP_SPLIT", .nip] ++
                                      [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
                                      [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
                                      [.drop]) = true := by
                                  simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefLive]; simp [noFlatIfTokens]
                                exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf⟩
                        | some _ =>
                            simp only [hCp0] at hChk ⊢
                            cases uc with
                            | false => simp at hChk
                            | true =>
                                simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                                cases hCp1 : (Lower.loadRefLive st.sm pre idx lu outerProt).2.depth? "_codePart" with
                                | none => simp [hCp1] at hChk
                                | some dCp =>
                                    simp only [hCp1] at hChk
                                    split at hChk
                                    · simp only [Option.some.injEq] at hChk; subst hChk
                                      have hPre : noFlatIfTokens
                                          ((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++
                                            [.push (.bigint 104), .opcode "OP_SPLIT", .nip] ++
                                            [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] ++
                                            [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]) = true := by
                                        simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefLive]; simp [noFlatIfTokens]
                                      have hCode : noFlatIfTokens
                                          (Lower.loadRef (Lower.loadRefLive st.sm pre idx lu outerProt).2 "_codePart" ++
                                            [.opcode "OP_SIZE", .nip, .pushCodesepIndex, .opcode "OP_SUB", .opcode "OP_SPLIT", .nip]) = true := by
                                        rw [noFlatIfTokens_append, noFlatIfTokens_loadRef_of_some hCp1]; simp [noFlatIfTokens]
                                      have hS := structureFlatIfs_append
                                        (structureFlatIfs_append
                                          (structureFlatIfs_append
                                            (structureFlatIfs_of_noFlatIfTokens hPre)
                                            structureFlatIfs_varintStripOps)
                                          (structureFlatIfs_of_noFlatIfTokens hCode))
                                        (structureFlatIfs_deserializeVarFields (p0 :: ps))
                                      exact ⟨rfl, rfl, _, hS⟩
                                    · simp at hChk
                  · simp at hChk
  | updateProp propName ref =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      by_cases hRO : props.any (fun q => q.readonly && q.name == propName) = true
      · simp [hRO] at hChk
      · simp only [hRO, Bool.false_eq_true, ↓reduceIte] at hChk
        cases hD : st.sm.depth? ref with | none => simp [hD] at hChk | some d =>
        cases hTy : lookupType st.γB ref with | none => simp [hD, hTy] at hChk | some t =>
        simp only [hD, hTy] at hChk
        by_cases hTag : (st.tags[d]? == some .bind) = true
        · simp only [hTag, ↓reduceIte] at hChk
          cases insideBranch with
          | true =>
              simp only [Option.some.injEq] at hChk; subst hChk
              rw [lowerValueP_updateProp_branch]
              refine ⟨rfl, rfl, (Lower.loadRefLive st.sm ref idx lu outerProt).1, ?_⟩
              simp only [Lower.normalizeRaw, List.append_nil]
              exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLive st.sm ref idx lu outerProt)
          | false =>
              simp only [Option.some.injEq] at hChk; subst hChk
              rw [lowerValueP_updateProp_top]
              refine ⟨rfl, rfl,
                (Lower.loadRefLive st.sm ref idx lu outerProt).1 ++
                 (Lower.removePropEntryOps
                   (match (Lower.loadRefLive st.sm ref idx lu outerProt).2 with
                    | _ :: r => some propName :: r | [] => [some propName]) propName).1, ?_⟩
              simp only [Lower.normalizeRaw]
              have hNoIf : noFlatIfTokens
                  ((Lower.loadRefLive st.sm ref idx lu outerProt).1 ++
                   (Lower.removePropEntryOps
                     (match (Lower.loadRefLive st.sm ref idx lu outerProt).2 with
                      | _ :: r => some propName :: r | [] => [some propName]) propName).1) = true := by
                rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive, noFlatIfTokens_removePropEntryOps]; rfl
              exact structureFlatIfs_of_noFlatIfTokens hNoIf
        · simp [hTag] at hChk
  | getStateScript =>
      let gssProt := if stateProt.isEmpty then outerProt else outerProt ++ stateProt
      cases hG : checkGetStateScript props st.γProp gssProt st.sm st.tags st.untouched bn with
      | none =>
          have hG' := hG; dsimp only [gssProt] at hG'
          rw [hG'] at hChk; cases hChk
      | some resG =>
          rcases resG with ⟨sm', tags'⟩
          have hG' := hG; dsimp only [gssProt] at hG'
          rw [hG'] at hChk
          simp only [Option.some.injEq] at hChk; subst hChk
          rw [lowerValueP_getStateScript (stateProt := stateProt)]
          have hStruct := structureFlatIfs_lowerGetStateScriptOpsLive st.sm bn props idx lu gssProt
          have hSmEq : sm' = (lowerGetStateScriptOpsLiveStruct st.sm bn props gssProt).2 := by
            unfold checkGetStateScript at hG
            unfold lowerGetStateScriptOpsLiveStruct
            cases hSP : props.filter (fun p => !p.readonly) with
            | nil => simp [hSP] at hG; exact hG.1.symm
            | cons first rest =>
                simp only [hSP] at hG ⊢
                have hG' :
                    (match checkGetStateProp gssProt st.sm st.tags st.untouched first with
                     | none => none
                     | some (sm1, t1) =>
                         match checkGetStatePropsRest gssProt st.untouched rest sm1 t1 with
                         | none => none
                         | some (smRest, tRest) =>
                             some (match smRest with | _ :: tl => some bn :: tl | [] => [some bn],
                                   match maskBindTags smRest tRest bn with | _ :: tl => .bind :: tl | [] => [.bind])) = some (sm', tags') := by
                  split at hG
                  · split at hG
                    · simp at hG
                    · exact hG
                  · simpa using hG
                cases hP1 : checkGetStateProp gssProt st.sm st.tags st.untouched first with
                | none => simp [hP1] at hG'
                | some r1 =>
                    rcases r1 with ⟨sm1, t1⟩
                    simp only [hP1] at hG'
                    cases hR : checkGetStatePropsRest gssProt st.untouched rest sm1 t1 with
                    | none => simp [hR] at hG'
                    | some rR =>
                        rcases rR with ⟨smRest, tRest⟩
                        simp only [hR, Option.some.injEq, Prod.mk.injEq] at hG'
                        rw [← hG'.1, foldl_getStateScriptRest]
                        have hSm1 : sm1 = (getStateScriptPropLiveStruct gssProt st.sm first).2 := by
                          unfold checkGetStateProp at hP1
                          split at hP1
                          · simp at hP1
                          · cases hD : st.sm.depth? first.name with
                            | none => simp only [hD] at hP1; split at hP1 <;> simp at hP1; exact hP1.1.symm
                            | some _ => simp only [hD] at hP1; split at hP1 <;> simp at hP1; exact hP1.1.symm
                        have hLenSm : ∀ (qs : List ANFProperty) (s1 s2 : StackMap) (t1 t2 : List STag),
                            checkGetStatePropsRest gssProt st.untouched qs s1 t1 = some (s2, t2) →
                            s2 = (getStateScriptRestStruct gssProt qs s1).2 := by
                          intro qs; induction qs with
                          | nil => intro s1 s2 t1 t2 h; simp only [checkGetStatePropsRest, Option.some.injEq, Prod.mk.injEq] at h; exact h.1.symm
                          | cons q qs ih =>
                              intro s1 s2 t1 t2 h; unfold checkGetStatePropsRest at h
                              cases hq : checkGetStateProp gssProt s1 t1 st.untouched q with
                              | none => simp [hq] at h
                              | some rq =>
                                  rcases rq with ⟨sq, tq⟩; simp only [hq] at h
                                  have hSq : sq = (getStateScriptPropLiveStruct gssProt s1 q).2 := by
                                    unfold checkGetStateProp at hq; split at hq
                                    · simp at hq
                                    · cases hDq : s1.depth? q.name with
                                      | none => simp only [hDq] at hq; split at hq <;> simp at hq; exact hq.1.symm
                                      | some _ => simp only [hDq] at hq; split at hq <;> simp at hq; exact hq.1.symm
                                  rw [ih _ s2 _ t2 h, hSq]; rfl
                        rw [hLenSm rest sm1 smRest t1 tRest hR, hSm1]; rfl
          exact ⟨hStruct.2.trans hSmEq.symm, rfl, _, hStruct.1⟩
  | addOutput sat vs pre =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hA : checkAddOutput props idx lu outerProt st.γB st.sm st.tags sat vs bn with
      | none => simp [hA] at hChk
      | some resA =>
          rcases resA with ⟨sm', tags'⟩
          simp only [hA, Option.some.injEq] at hChk; subst hChk
          rw [lowerValueP_addOutput]
          have hStruct := structureFlatIfs_lowerAddOutputOpsLive st.sm bn sat vs props idx lu outerProt
          have hSmEq : sm' = (lowerAddOutputOpsLiveStruct st.sm bn sat vs props idx lu outerProt).2 := by
            unfold checkAddOutput at hA
            unfold lowerAddOutputOpsLiveStruct
            cases hDc : st.sm.depth? "_codePart" with | none => simp [hDc] at hA | some dc =>
            simp only [hDc] at hA
            split at hA
            · let smAcc := ((Lower.bringToTop st.sm "_codePart" false).2.popN 1).push "_acc"
              let tAcc := .dead :: (bringToTopSTags st.tags dc false).tail
              cases hVs : checkAddOutputVals idx lu outerProt (sat :: vs) st.γB smAcc tAcc vs (props.filter (fun p => !p.readonly)) with
              | none => simp [smAcc, tAcc, List.drop_one, hVs] at hA
              | some r3 =>
                  rcases r3 with ⟨sm3, t3⟩
                  simp only [smAcc, tAcc, List.drop_one, hVs] at hA
                  let smS5 := (sm3.push "_varint").popN 1
                  cases hDS : smS5.depth? sat with | none => simp [smS5, hDS] at hA | some ds =>
                  cases hTS : lookupType st.γB sat with
                  | none => simp [smS5, hDS, hTS] at hA
                  | some __ty => cases __ty with
                  | tBytes | tBool => simp [smS5, hDS, hTS] at hA
                  | tInt =>
                      simp only [smS5, hDS, hTS] at hA
                      split at hA
                      · simp only [Option.some.injEq, Prod.mk.injEq] at hA
                        have hSm3 : sm3 = (addOutputStateValuesLiveStruct idx lu outerProt (sat :: vs) smAcc vs (props.filter (fun p => !p.readonly))).2 := by
                          clear hStruct hA hDS hTS
                          generalize hPs : props.filter (fun p => !p.readonly) = ps at hVs ⊢
                          generalize hAO : sat :: vs = allOps at hVs ⊢
                          generalize hS0 : smAcc = s0 at hVs ⊢
                          generalize hT0 : tAcc = t0 at hVs
                          clear hPs hAO hS0 hT0 hSp hChk hIsNonCF
                          induction vs generalizing ps s0 t0 with
                          | nil =>
                              cases ps with
                              | nil => simp only [checkAddOutputVals, Option.some.injEq, Prod.mk.injEq] at hVs; exact hVs.1.symm
                              | cons _ _ => simp [checkAddOutputVals] at hVs
                          | cons v vs ih =>
                              cases ps with
                              | nil => simp [checkAddOutputVals] at hVs
                              | cons p ps =>
                                  unfold checkAddOutputVals at hVs
                                  split at hVs
                                  · simp at hVs
                                  · cases hDv : s0.depth? v with | none => simp [hDv] at hVs | some dv =>
                                    cases hTv : lookupType st.γB v with | none => simp [hDv, hTv] at hVs | some tv =>
                                    simp only [hDv, hTv] at hVs
                                    split at hVs
                                    · exact ih ps _ _ hVs
                                    · simp at hVs
                        rw [← hA.1]; simp only [smAcc, hSm3]
                      · simp at hA
            · simp at hA
          exact ⟨hStruct.2.trans hSmEq.symm, rfl, _, hStruct.1⟩
  | addRawOutput sat scr =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hA : checkAddRawOutput idx lu outerProt st.γB st.sm st.tags sat scr bn with
      | none => simp [hA] at hChk
      | some resA =>
          rcases resA with ⟨sm', tags'⟩
          simp only [hA, Option.some.injEq] at hChk; subst hChk
          rw [lowerValueP_addRawOutput]
          have hStruct := structureFlatIfs_lowerAddRawOutputOpsLive st.sm bn sat scr idx lu outerProt
          have hSmEq : sm' = (lowerAddRawOutputOpsLiveStruct st.sm bn sat scr idx lu outerProt).2 := by
            unfold checkAddRawOutput at hA; unfold lowerAddRawOutputOpsLiveStruct
            cases hD1 : st.sm.depth? scr with | none => simp [hD1] at hA | some d1 =>
            cases hT1 : lookupType st.γB scr with
            | none => simp [hD1, hT1] at hA
            | some __ty => cases __ty with
            | tInt | tBool => simp [hD1, hT1] at hA
            | tBytes =>
                simp only [hD1, hT1] at hA; split at hA
                · let smS3 := ((Lower.loadRefOperand st.sm scr [sat, scr] idx lu outerProt).2.push "_varint").popN 1
                  cases hD2 : smS3.depth? sat with | none => simp [smS3, hD2] at hA | some d2 =>
                  cases hT2 : lookupType st.γB sat with
                  | none => simp [smS3, hD2, hT2] at hA
                  | some __ty => cases __ty with
                  | tBytes | tBool => simp [smS3, hD2, hT2] at hA
                  | tInt =>
                      simp only [smS3, hD2, hT2] at hA; split at hA
                      · simp only [Option.some.injEq, Prod.mk.injEq] at hA; rw [← hA.1]
                      · simp at hA
                · simp at hA
          exact ⟨hStruct.2.trans hSmEq.symm, rfl, _, hStruct.1⟩
  | addDataOutput sat scr =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hA : checkAddRawOutput idx lu outerProt st.γB st.sm st.tags sat scr bn with
      | none => simp [hA] at hChk
      | some resA =>
          rcases resA with ⟨sm', tags'⟩
          simp only [hA, Option.some.injEq] at hChk; subst hChk
          rw [lowerValueP_addDataOutput]
          have hStruct := structureFlatIfs_lowerAddRawOutputOpsLive st.sm bn sat scr idx lu outerProt
          have hSmEq : sm' = (lowerAddRawOutputOpsLiveStruct st.sm bn sat scr idx lu outerProt).2 := by
            unfold checkAddRawOutput at hA; unfold lowerAddRawOutputOpsLiveStruct
            cases hD1 : st.sm.depth? scr with | none => simp [hD1] at hA | some d1 =>
            cases hT1 : lookupType st.γB scr with
            | none => simp [hD1, hT1] at hA
            | some __ty => cases __ty with
            | tInt | tBool => simp [hD1, hT1] at hA
            | tBytes =>
                simp only [hD1, hT1] at hA; split at hA
                · let smS3 := ((Lower.loadRefOperand st.sm scr [sat, scr] idx lu outerProt).2.push "_varint").popN 1
                  cases hD2 : smS3.depth? sat with | none => simp [smS3, hD2] at hA | some d2 =>
                  cases hT2 : lookupType st.γB sat with
                  | none => simp [smS3, hD2, hT2] at hA
                  | some __ty => cases __ty with
                  | tBytes | tBool => simp [smS3, hD2, hT2] at hA
                  | tInt =>
                      simp only [smS3, hD2, hT2] at hA; split at hA
                      · simp only [Option.some.injEq, Prod.mk.injEq] at hA; rw [← hA.1]
                      · simp at hA
                · simp at hA
          exact ⟨hStruct.2.trans hSmEq.symm, rfl, _, hStruct.1⟩
  | call func args =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      by_cases hExt : isPreimageExtractor func = true
      · simp only [hExt, ↓reduceIte] at hChk
        cases args with
        | cons pre rest =>
            cases rest with
            | nil =>
                cases hD : st.sm.depth? pre with | none => simp [hD] at hChk | some d =>
                cases hTy : lookupType st.γB pre with
                | none => simp [hD, hTy] at hChk
                | some __ty => cases __ty with
                | tInt | tBool => simp [hD, hTy] at hChk
                | tBytes =>
                    simp only [hD, hTy] at hChk; split at hChk
                    · simp only [Option.some.injEq] at hChk; subst hChk
                      rw [lowerValueP_call_extractor _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hExt]
                      have hNoIf : noFlatIfTokens
                          ((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ Lower.extractorBody func) = true := by
                        rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive, noFlatIfTokens_extractorBody func]; rfl
                      exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf⟩
                    · simp at hChk
            | cons _ _ => simp at hChk
        | nil => simp at hChk
      · simp only [hExt] at hChk
        by_cases hBCO : (func == "buildChangeOutput") = true
        · simp only [hBCO, ↓reduceIte] at hChk
          have hFunc : func = "buildChangeOutput" := beq_iff_eq.mp hBCO; subst hFunc
          cases args with
          | cons pkh r1 =>
              cases r1 with
              | cons amount r2 =>
                  cases r2 with
                  | nil =>
                      cases hC : checkBuildChangeOutput idx lu outerProt st.γB st.sm st.tags pkh amount bn with
                      | none => simp [hC] at hChk
                      | some resC =>
                          rcases resC with ⟨sm', tags'⟩
                          simp only [hC, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                          rw [lowerValueP_call_buildChangeOutput]
                          have hSmEq : sm' = (Lower.lowerBuildChangeOutputOps st.sm bn pkh amount idx lu outerProt).2 := by
                            unfold checkBuildChangeOutput at hC; unfold Lower.lowerBuildChangeOutputOps
                            cases hD1 : (st.sm.push "_prefix").depth? pkh with | none => simp [hD1] at hC | some d1 =>
                            cases hT1 : lookupType st.γB pkh with
                            | none => simp [hD1, hT1] at hC
                            | some __ty => cases __ty with
                            | tInt | tBool => simp [hD1, hT1] at hC
                            | tBytes =>
                                simp only [hD1, hT1] at hC; split at hC
                                · let smSuf := ((Lower.loadRefOperand (st.sm.push "_prefix") pkh [pkh, amount] idx lu outerProt).2.popN 2).push "_acc"
                                  cases hD2 : smSuf.depth? amount with | none => simp [smSuf, hD2] at hC | some d2 =>
                                  cases hT2 : lookupType st.γB amount with
                                  | none => simp [smSuf, hD2, hT2] at hC
                                  | some __ty => cases __ty with
                                  | tBytes | tBool => simp [smSuf, hD2, hT2] at hC
                                  | tInt =>
                                      simp only [smSuf, hD2, hT2] at hC; split at hC
                                      · simp only [Option.some.injEq, Prod.mk.injEq] at hC
                                        rw [← hC.1]
                                        simp only [StackMap.push, StackMap.popN]
                                      · simp at hC
                                · simp at hC
                          exact ⟨hSmEq.symm, rfl, _, structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_lowerBuildChangeOutputOps st.sm bn pkh amount idx lu outerProt)⟩
                  | cons _ _ => simp at hChk
              | nil => simp at hChk
          | nil => simp at hChk
        · simp only [hBCO] at hChk
          by_cases hCSO : (func == "computeStateOutput") = true
          · simp only [hCSO, ↓reduceIte] at hChk
            have hFunc : func = "computeStateOutput" := beq_iff_eq.mp hCSO; subst hFunc
            cases args with
            | cons pre r1 =>
                cases r1 with
                | cons stateBs r2 =>
                    cases r2 with
                    | cons amt r3 =>
                        cases r3 with
                        | nil =>
                            cases hC : checkComputeStateOutput idx lu outerProt st.γB st.sm st.tags pre stateBs amt bn with
                            | none => simp [hC] at hChk
                            | some resC =>
                                rcases resC with ⟨sm', tags'⟩
                                simp only [hC, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                rw [lowerValueP_call_computeStateOutput]
                                have hStruct := structureFlatIfs_lowerComputeStateOutputOps st.sm bn pre stateBs amt idx lu outerProt (Lower.hasStateSection props)
                                have hSmEq : sm' = (lowerComputeStateOutputOpsStruct st.sm bn pre stateBs amt idx lu outerProt (Lower.hasStateSection props)).2 := by
                                  unfold checkComputeStateOutput at hC; unfold lowerComputeStateOutputOpsStruct
                                  cases hD1 : st.sm.depth? pre with | none => simp [hD1] at hC | some d1 =>
                                  cases hT1 : lookupType st.γB pre with | none => simp [hD1, hT1] at hC | some _ =>
                                  simp only [hD1, hT1] at hC; split at hC
                                  · let smA' := (Lower.loadRefOperand st.sm pre [pre, stateBs, amt] idx lu outerProt).2.popN 1
                                    cases hD2 : smA'.depth? amt with | none => simp [smA', hD2] at hC | some d2 =>
                                    cases hT2 : lookupType st.γB amt with
                                    | none => simp [smA', hD2, hT2] at hC
                                    | some __ty => cases __ty with
                                    | tBytes | tBool => simp [smA', hD2, hT2] at hC
                                    | tInt =>
                                        simp only [smA', hD2, hT2] at hC; split at hC
                                        · let smB' := (Lower.loadRefOperand smA' amt [pre, stateBs, amt] idx lu outerProt).2.popN 1
                                          cases hD3 : smB'.depth? stateBs with | none => simp [smA', smB', hD3] at hC | some d3 =>
                                          cases hT3 : lookupType st.γB stateBs with
                                          | none => simp [smA', smB', hD3, hT3] at hC
                                          | some __ty => cases __ty with
                                          | tInt | tBool => simp [smA', smB', hD3, hT3] at hC
                                          | tBytes =>
                                              simp only [smA', smB', hD3, hT3] at hC; split at hC
                                              · let smC := (Lower.loadRefOperand smB' stateBs [pre, stateBs, amt] idx lu outerProt).2
                                                cases hDCp : smC.depth? "_codePart" with | none => simp [smA', smB', smC, hDCp] at hC | some dCp =>
                                                simp only [smA', smB', smC, hDCp] at hC; split at hC
                                                · simp only [Option.some.injEq, Prod.mk.injEq] at hC
                                                  have hSmD : (Lower.bringToTop smC "_codePart" false).2 = smC.push "_codePart" := by
                                                    unfold Lower.bringToTop; rw [hDCp]; rcases dCp with _ | _ | _ | _ <;> rfl
                                                  rw [← hC.1]
                                                  dsimp only [smA', smB', smC] at hSmD ⊢
                                                  rw [hSmD]
                                                  simp only [StackMap.push, StackMap.popN]
                                                · simp at hC
                                              · simp at hC
                                        · simp at hC
                                  · simp at hC
                                exact ⟨hStruct.2.trans hSmEq.symm, rfl, _, hStruct.1⟩
                        | cons _ _ => simp at hChk
                    | nil => simp at hChk
                | nil => simp at hChk
            | nil => simp at hChk
          · simp only [hCSO] at hChk
            by_cases hCSOH : (func == "computeStateOutputHash") = true
            · simp only [hCSOH, ↓reduceIte] at hChk
              have hFunc : func = "computeStateOutputHash" := beq_iff_eq.mp hCSOH; subst hFunc
              cases args with
              | cons pre r1 =>
                  cases r1 with
                  | cons stateBs r2 =>
                      cases r2 with
                      | nil =>
                          cases hC : checkComputeStateOutputHash idx lu outerProt st.γB st.sm st.tags pre stateBs bn with
                          | none => simp [hC] at hChk
                          | some resC =>
                              rcases resC with ⟨sm', tags'⟩
                              simp only [hC, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                              rw [lowerValueP_call_computeStateOutputHash]
                              have hStruct := structureFlatIfs_lowerComputeStateOutputHashOps st.sm bn pre stateBs idx lu outerProt (Lower.hasStateSection props)
                              have hSmEq : sm' = (lowerComputeStateOutputHashOpsStruct st.sm bn pre stateBs idx lu outerProt (Lower.hasStateSection props)).2 := by
                                unfold checkComputeStateOutputHash at hC; unfold lowerComputeStateOutputHashOpsStruct
                                cases hD1 : st.sm.depth? stateBs with | none => simp [hD1] at hC | some d1 =>
                                cases hT1 : lookupType st.γB stateBs with
                                | none => simp [hD1, hT1] at hC
                                | some __ty => cases __ty with
                                | tInt | tBool => simp [hD1, hT1] at hC
                                | tBytes =>
                                    simp only [hD1, hT1] at hC; split at hC
                                    · let smA := (Lower.loadRefOperand st.sm stateBs [pre, stateBs] idx lu outerProt).2
                                      cases hD2 : smA.depth? pre with | none => simp [smA, hD2] at hC | some d2 =>
                                      cases hT2 : lookupType st.γB pre with
                                      | none => simp [smA, hD2, hT2] at hC
                                      | some __ty => cases __ty with
                                      | tInt | tBool => simp [smA, hD2, hT2] at hC
                                      | tBytes =>
                                          simp only [smA, hD2, hT2] at hC; split at hC
                                          · let smB' := (Lower.loadRefOperand smA pre [pre, stateBs] idx lu outerProt).2.popN 1
                                            cases hDCp : smB'.depth? "_codePart" with | none => simp [smA, smB', hDCp] at hC | some dCp =>
                                            simp only [smA, smB', hDCp] at hC; split at hC
                                            · simp only [Option.some.injEq, Prod.mk.injEq] at hC
                                              have hSmDEq : (smB'.push "_amount").popN 1 = smB' := by simp [StackMap.push, StackMap.popN]
                                              have hSmE : (Lower.bringToTop smB' "_codePart" false).2 = smB'.push "_codePart" := by
                                                unfold Lower.bringToTop; rw [hDCp]; rcases dCp with _ | _ | _ | _ <;> rfl
                                              rw [← hC.1]
                                              dsimp only [smA, smB'] at hSmDEq hSmE ⊢
                                              rw [hSmDEq, hSmE]
                                              simp only [StackMap.push, StackMap.popN]
                                            · simp at hC
                                          · simp at hC
                                    · simp at hC
                              exact ⟨hStruct.2.trans hSmEq.symm, rfl, _, hStruct.1⟩
                      | cons _ _ => simp at hChk
                  | nil => simp at hChk
              | nil => simp at hChk
            simp only [hCSOH] at hChk
            by_cases hLen : (func == "len") = true
            · simp only [hLen, ↓reduceIte] at hChk
              have hFunc : func = "len" := beq_iff_eq.mp hLen; subst hFunc
              cases args with
              | cons arg r1 =>
                  cases r1 with
                  | nil =>
                      cases hA : checkSArgsLive idx lu outerProt [arg] st.γB [arg] [.tBytes] st.sm st.tags with
                      | none =>
                          simp only [hA] at hChk
                          cases hAi : checkSArgsLive idx lu outerProt [arg] st.γB [arg] [.tInt] st.sm st.tags with
                          | none => simp [hAi] at hChk
                          | some resA =>
                              rcases resA with ⟨sm1, t1⟩
                              simp only [hAi, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                              rw [lowerValueP_call_len]
                              have hSm1 : sm1 = (Lower.lowerArgsLive idx lu outerProt [arg] st.sm [arg]).2 := by
                                unfold checkSArgsLive at hAi
                                cases hD : st.sm.depth? arg with | none => simp [hD] at hAi | some d =>
                                cases hT : lookupType st.γB arg with | none => simp [hD, hT] at hAi | some t =>
                                simp only [hD, hT] at hAi; split at hAi
                                · simp only [checkSArgsLive, Option.some.injEq, Prod.mk.injEq] at hAi
                                  simp [Lower.lowerArgsLive, ← hAi.1]
                                · simp at hAi
                              have hNoIf : noFlatIfTokens
                                  ((Lower.lowerArgsLive idx lu outerProt [arg] st.sm [arg]).1 ++
                                   [.opcode "OP_SIZE", .opcode "OP_NIP"]) = true := by
                                rw [noFlatIfTokens_append, noFlatIfTokens_lowerArgsLive]; simp [noFlatIfTokens]
                              exact ⟨by rw [hSm1], rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf⟩
                      | some resA =>
                          rcases resA with ⟨sm1, t1⟩
                          simp only [hA, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                          rw [lowerValueP_call_len]
                          have hSm1 : sm1 = (Lower.lowerArgsLive idx lu outerProt [arg] st.sm [arg]).2 := by
                            unfold checkSArgsLive at hA
                            cases hD : st.sm.depth? arg with | none => simp [hD] at hA | some d =>
                            cases hT : lookupType st.γB arg with | none => simp [hD, hT] at hA | some t =>
                            simp only [hD, hT] at hA; split at hA
                            · simp only [checkSArgsLive, Option.some.injEq, Prod.mk.injEq] at hA
                              simp [Lower.lowerArgsLive, ← hA.1]
                            · simp at hA
                          have hNoIf : noFlatIfTokens
                              ((Lower.lowerArgsLive idx lu outerProt [arg] st.sm [arg]).1 ++
                               [.opcode "OP_SIZE", .opcode "OP_NIP"]) = true := by
                            rw [noFlatIfTokens_append, noFlatIfTokens_lowerArgsLive]; simp [noFlatIfTokens]
                          exact ⟨by rw [hSm1], rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf⟩
                  | cons _ _ => simp at hChk
              | nil => simp at hChk
            · simp only [hLen] at hChk
              by_cases hSub : (func == "substr") = true
              · simp only [hSub, ↓reduceIte] at hChk
                have hFunc : func = "substr" := beq_iff_eq.mp hSub; subst hFunc
                cases args with
                | cons data r1 =>
                    cases r1 with
                    | cons start r2 =>
                        cases r2 with
                        | cons len r3 =>
                            cases r3 with
                            | nil =>
                                cases hD1 : st.sm.depth? data with | none => simp [hD1] at hChk | some d1 =>
                                cases hT1 : lookupType st.γB data with
                                | none => simp [hD1, hT1] at hChk
                                | some __ty => cases __ty with
                                | tInt | tBool => simp [hD1, hT1] at hChk
                                | tBytes =>
                                    simp only [hD1, hT1, Bool.false_eq_true, ↓reduceIte] at hChk; split at hChk
                                    · let sm1 := (Lower.loadRefOperand st.sm data [data, start, len] idx lu outerProt).2
                                      cases hD2 : sm1.depth? start with | none => simp [sm1, hD2] at hChk | some d2 =>
                                      cases hT2 : lookupType st.γB start with
                                      | none => simp [sm1, hD2, hT2] at hChk
                                      | some __ty => cases __ty with
                                      | tBytes | tBool => simp [sm1, hD2, hT2] at hChk
                                      | tInt =>
                                          simp only [sm1, hD2, hT2] at hChk; split at hChk
                                          · let sm2 := (Lower.loadRefOperand sm1 start [data, start, len] idx lu outerProt).2
                                            let smMid := (sm2.popN 2).push "_substr_right"
                                            cases hD3 : smMid.depth? len with | none => simp [sm1, sm2, smMid, hD3] at hChk | some d3 =>
                                            cases hT3 : lookupType st.γB len with
                                            | none => simp [sm1, sm2, smMid, hD3, hT3] at hChk
                                            | some __ty => cases __ty with
                                            | tBytes | tBool => simp [sm1, sm2, smMid, hD3, hT3] at hChk
                                            | tInt =>
                                                simp only [sm1, sm2, smMid, hD3, hT3] at hChk; split at hChk
                                                · simp only [Option.some.injEq] at hChk; subst hChk
                                                  rw [lowerValueP_call_substr]
                                                  have hNoIf : noFlatIfTokens
                                                      ((Lower.loadRefOperand st.sm data [data, start, len] idx lu outerProt).1 ++
                                                       (Lower.loadRefOperand sm1 start [data, start, len] idx lu outerProt).1 ++
                                                       [.opcode "OP_SPLIT", .nip] ++
                                                       (Lower.loadRefOperand smMid len [data, start, len] idx lu outerProt).1 ++
                                                       [.opcode "OP_SPLIT", .drop]) = true := by
                                                    simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
                                                  exact ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf⟩
                                                · simp at hChk
                                          · simp at hChk
                                    · simp at hChk
                            | cons _ _ => simp at hChk
                        | nil => simp at hChk
                    | nil => simp at hChk
                | nil => simp at hChk
              · simp only [hSub] at hChk
                cases hSig : simpleBuiltinSig? func with
                | none =>
                    simp only [hSig] at hChk
                    cases hPM : checkStatefulPureMath idx lu outerProt st bn func args with
                    | some stPM =>
                        simp only [hPM, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                        exact lowerStateful_sm_struct_pureMath progMethods props budget idx lu outerProt
                          constInts insideBranch arrayElems st stPM bn func args hPM
                    | none =>
                        simp only [hPM, Bool.false_eq_true, ↓reduceIte] at hChk
                        cases hM : checkStatefulMath idx lu outerProt st bn func args with
                        | some stM =>
                            simp only [hM, Option.some.injEq] at hChk; subst hChk
                            exact lowerStateful_sm_struct_math progMethods props budget idx lu outerProt
                              constInts insideBranch arrayElems hM
                        | none =>
                            simp only [hM] at hChk
                            exact lowerStateful_sm_struct_crypto progMethods props budget idx lu outerProt
                              constInts insideBranch arrayElems hChk
                | some sig =>
                    rcases sig with ⟨argTys, retTy⟩
                    simp only [hSig] at hChk
                    cases hA : checkSArgsLive idx lu outerProt args st.γB args argTys st.sm st.tags with
                    | none => simp [hA] at hChk
                    | some resA =>
                        rcases resA with ⟨sm1, t1⟩
                        simp only [hA, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                        rw [lowerValueP_call_simple _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hSig]
                        have hSmEq : ∀ (xs : List String) (ts : List ValType) (s0 s1 : StackMap) (t0 t1 : List STag),
                            checkSArgsLive idx lu outerProt args st.γB xs ts s0 t0 = some (s1, t1) →
                            s1 = (Lower.lowerArgsLive idx lu outerProt args s0 xs).2 := by
                          intro xs; induction xs with
                          | nil =>
                              intro ts s0 s1 t0 t1 h
                              cases ts with
                              | nil => simp only [checkSArgsLive, Option.some.injEq, Prod.mk.injEq] at h; exact h.1.symm
                              | cons _ _ => simp [checkSArgsLive] at h
                          | cons x xs ih =>
                              intro ts s0 s1 t0 t1 h
                              cases ts with
                              | nil => simp [checkSArgsLive] at h
                              | cons ty ts =>
                                  unfold checkSArgsLive at h
                                  cases hDx : s0.depth? x with | none => simp [hDx] at h | some dx =>
                                  cases hTx : lookupType st.γB x with | none => simp [hDx, hTx] at h | some tx =>
                                  simp only [hDx, hTx] at h; split at h
                                  · exact ih ts _ s1 _ t1 h
                                  · simp at h
                        have hNoIfOp : noFlatIfTokens ((Lower.builtinOpcode func).map (.opcode)) = true := by
                          have hFunc :
                              func = "sha256" ∨ func = "ripemd160" ∨ func = "hash160" ∨ func = "hash256" ∨
                              func = "checkSig" ∨ func = "cat" ∨ func = "abs" ∨ func = "min" ∨
                              func = "max" ∨ func = "within" ∨ func = "bool" ∨ func = "bin2num" ∨
                              func = "num2bin" ∨ func = "int2str" ∨ func = "toByteString" ∨
                              func = "pack" ∨ func = "unpack" := by
                            unfold simpleBuiltinSig? at hSig; split at hSig <;> simp_all
                          rcases hFunc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp [noFlatIfTokens, Lower.builtinOpcode]
                        have hNoIf : noFlatIfTokens
                            ((Lower.lowerArgsLive idx lu outerProt args st.sm args).1 ++
                             (Lower.builtinOpcode func).map (.opcode)) = true := by
                          rw [noFlatIfTokens_append, noFlatIfTokens_lowerArgsLive, hNoIfOp]; rfl
                        exact ⟨by rw [hSmEq args argTys st.sm sm1 st.tags t1 hA], rfl, _,
                          structureFlatIfs_of_noFlatIfTokens hNoIf⟩
  | ifVal _ _ _ _ | loop _ _ _ _ _ | methodCall _ _ _ => simp at hIsNonCF
  | arrayLiteral _ | checkPreimage _ _ _ | rawScript _ _ _ =>
      simp at hChk
  · cases val with
    | ifVal cond thn els results =>
        cases hDc : st.sm.depth? cond with | none => simp [hDc] at hChk | some dC =>
        cases hTc : lookupType st.γB cond with
        | none => simp [hDc, hTc] at hChk
        | some __ty => cases __ty with
        | tInt | tBytes => simp [hDc, hTc] at hChk
        | tBool =>
            simp only [hDc, hTc] at hChk
            split at hChk
            · let cC := !Lower.listContains outerProt cond && Lower.isLastUse lu cond idx
              let sm1 := (Lower.loadRefLive st.sm cond idx lu outerProt).2
              let smBranch := sm1.popN 1
              let tBranch := (bringToTopSTags st.tags dC cC).drop 1
              let innerProt :=
                if results.isEmpty then Lower.computeBranchProtected smBranch lu idx outerProt
                else Lower.computeBranchProtected smBranch lu idx outerProt
                      ++ results.filter (fun n => (smBranch.depth? n).isSome)
              let stThnIn : SCheckState := { st with sm := smBranch, tags := tBranch, localBindings := thn.map (·.name) }
              let stElsIn : SCheckState := { st with sm := smBranch, tags := tBranch, localBindings := els.map (·.name) }
              let thnLU := Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn)
              let elsLU := Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els)
              let preIfNames := smBranch.names
              let armDeclared := mkArmDeclared inInlinedHelper smBranch results els declaredArm
              cases hThn : checkStatefulBindings progMethods props uc γP budget 0 thnLU innerProt constInts true arrayElems stThnIn thn stateProt inInlinedHelper armDeclared with
              | none =>
                  have hThn' := hThn
                  dsimp only [cC, sm1, smBranch, tBranch, innerProt, stThnIn, thnLU, preIfNames, armDeclared, ANFBinding.name] at hThn'
                  rw [hThn'] at hChk; simp at hChk
              | some stThnBody =>
                  cases hEls : checkStatefulBindings progMethods props uc γP budget 0 elsLU innerProt constInts true arrayElems stElsIn els stateProt inInlinedHelper armDeclared with
                  | none =>
                      have hThn' := hThn; have hEls' := hEls
                      dsimp only [cC, sm1, smBranch, tBranch, innerProt, stThnIn, stElsIn, thnLU, elsLU, preIfNames, armDeclared, ANFBinding.name] at hThn' hEls'
                      rw [hThn', hEls'] at hChk; simp at hChk
                  | some stElsBody =>
                      have hThn' := hThn; have hEls' := hEls
                      dsimp only [cC, sm1, smBranch, tBranch, innerProt, stThnIn, stElsIn, thnLU, elsLU, preIfNames, armDeclared, ANFBinding.name] at hThn' hEls'
                      rw [hThn', hEls'] at hChk; dsimp only at hChk
                      cases hDrT : removeConsumedSTagsGo stThnBody.sm stThnBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stThnBody.sm) with
                      | none =>
                          have hDrT' := hDrT; dsimp only [preIfNames, smBranch, sm1] at hDrT'
                          rw [hDrT'] at hChk; cases hChk
                      | some pDrT =>
                          rcases pDrT with ⟨smThn, tThn⟩
                          cases hDrE : removeConsumedSTagsGo stElsBody.sm stElsBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stElsBody.sm) with
                          | none =>
                              have hDrT' := hDrT; have hDrE' := hDrE
                              dsimp only [preIfNames, smBranch, sm1] at hDrT' hDrE'
                              rw [hDrT', hDrE'] at hChk; cases hChk
                          | some pDrE =>
                              rcases pDrE with ⟨smEls, tEls⟩
                              have hDrT' := hDrT; have hDrE' := hDrE
                              dsimp only [preIfNames, smBranch, sm1] at hDrT' hDrE'
                              rw [hDrT', hDrE'] at hChk; dsimp only at hChk
                              have ⟨hSmThnBody, thnBodyS, hStructThnBody⟩ :=
                                lowerStateful_sm_struct_bindings progMethods props uc γP budget 0
                                  thnLU innerProt constInts true arrayElems stThnIn stThnBody thn stateProt inInlinedHelper armDeclared false hThn
                              have ⟨hSmElsBody, elsBodyS, hStructElsBody⟩ :=
                                lowerStateful_sm_struct_bindings progMethods props uc γP budget 0
                                  elsLU innerProt constInts true arrayElems stElsIn stElsBody els stateProt inInlinedHelper armDeclared false hEls
                              have hSmThnDr : (Lower.drainBranchPrivateResidue preIfNames stThnBody.sm).2 = smThn :=
                                removeConsumedSTagsGo_sm_eq _ _ _ _ _ hDrT
                              have hSmElsDr : (Lower.drainBranchPrivateResidue preIfNames stElsBody.sm).2 = smEls :=
                                removeConsumedSTagsGo_sm_eq _ _ _ _ _ hDrE
                              have hStructThn := structureFlatIfs_append hStructThnBody
                                (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_removeConsumedAtDepths_go (Lower.drainBranchPrivateResidueDepths preIfNames stThnBody.sm) stThnBody.sm))
                              have hStructEls := structureFlatIfs_append hStructElsBody
                                (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_removeConsumedAtDepths_go (Lower.drainBranchPrivateResidueDepths preIfNames stElsBody.sm) stElsBody.sm))
                              have hThnSmEq : (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 thnLU innerProt stThnIn.localBindings constInts stThnIn.sm thn [] true arrayElems stateProt inInlinedHelper armDeclared).2).2 = smThn := by
                                rw [hSmThnBody]; exact hSmThnDr
                              have hElsSmEq : (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 elsLU innerProt stElsIn.localBindings constInts stElsIn.sm els [] true arrayElems stateProt inInlinedHelper armDeclared).2).2 = smEls := by
                                rw [hSmElsBody]; exact hSmElsDr
                              have hThnStrEq : structureFlatIfs ((Lower.lowerBindingsP progMethods props budget 0 thnLU innerProt stThnIn.localBindings constInts stThnIn.sm thn [] true arrayElems stateProt inInlinedHelper armDeclared).1 ++ (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 thnLU innerProt stThnIn.localBindings constInts stThnIn.sm thn [] true arrayElems stateProt inInlinedHelper armDeclared).2).1) = some (thnBodyS ++ (Lower.drainBranchPrivateResidue preIfNames stThnBody.sm).1) := by
                                rw [hSmThnBody]; exact hStructThn
                              have hElsStrEq : structureFlatIfs ((Lower.lowerBindingsP progMethods props budget 0 elsLU innerProt stElsIn.localBindings constInts stElsIn.sm els [] true arrayElems stateProt inInlinedHelper armDeclared).1 ++ (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 elsLU innerProt stElsIn.localBindings constInts stElsIn.sm els [] true arrayElems stateProt inInlinedHelper armDeclared).2).1) = some (elsBodyS ++ (Lower.drainBranchPrivateResidue preIfNames stElsBody.sm).1) := by
                                rw [hSmElsBody]; exact hStructEls
                              rw [lowerValueP_ifVal (stateProtected := stateProt) (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
                              dsimp only [Lower.rawSlotsInScope, Lower.normalizeRaw, List.contains_nil,
                                Bool.false_eq_true, ↓reduceIte]
                              cases results <;>
                              exact lowerStateful_ifValPost_sm_struct
                                (Lower.loadRefLive st.sm cond idx lu outerProt).1 smBranch tBranch
                                _ _ _ _ st { stThnBody with sm := smThn, tags := tThn } { stElsBody with sm := smEls, tags := tEls } st' bn thn els _ props innerProt
                                (noFlatIfTokens_loadRefLive st.sm cond idx lu outerProt)
                                hThnSmEq hElsSmEq
                                ⟨_, hThnStrEq⟩ ⟨_, hElsStrEq⟩ hChk
            · simp at hChk
    | loop count body iterVar start step =>
        have hSp0 : stateProt = [] := hSp rfl; subst hSp0
        by_cases hIn : (γP.any (·.1 == iterVar)) = true
        · simp [hIn] at hChk
        · have hNoIterB : (γP.any (·.1 == iterVar)) = false := Bool.eq_false_iff.mpr hIn
          simp only [hNoIterB, Bool.false_eq_true, ↓reduceIte] at hChk
          let baseOuterRefs := Lower.bodyOuterRefs body iterVar
          let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods props body iterVar
          let outerRefs :=
            match helperOuterRefs with
            | [] => baseOuterRefs
            | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
          let naturalLU := Lower.extendLastUsesForHelpers progMethods props body (Lower.computeLastUses body)
          let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
          let usedAfterLoop := outerRefs.filter fun r =>
            Lower.listContains outerProt r ||
            match Lower.lastUsesLookup lu r with
            | some idx' => decide (idx' > idx)
            | none      => false
          let finalLU :=
            match usedAfterLoop with
            | [] => naturalLU
            | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
          let loopLocal := st.localBindings ++ body.map (·.name)
          let loopStateProt :=
            if Lower.bindingsHaveGetStateScript body then Lower.mutablePropNames props else []
          cases hLoop : checkStatefulLoopIters progMethods props uc γP budget finalLU nonFinalLU
              loopLocal constInts body iterVar insideBranch arrayElems st count loopStateProt inInlinedHelper declaredArm with
          | none =>
              have hLoop' := hLoop
              dsimp only [baseOuterRefs, helperOuterRefs, outerRefs, naturalLU, nonFinalLU, usedAfterLoop, finalLU, loopLocal, loopStateProt, ANFBinding.name] at hLoop'
              rw [hLoop'] at hChk; cases hChk
          | some stEnd =>
              have hLoop' := hLoop
              dsimp only [baseOuterRefs, helperOuterRefs, outerRefs, naturalLU, nonFinalLU, usedAfterLoop, finalLU, loopLocal, loopStateProt, ANFBinding.name] at hLoop'
              rw [hLoop'] at hChk
              simp only [Option.some.injEq] at hChk; subst hChk
              rw [lowerValueP_loop_stateful (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
              have ⟨hSmEnd, opsS, hStructEnd⟩ :=
                lowerStateful_sm_struct_loopIters progMethods props uc γP budget finalLU nonFinalLU
                  loopLocal constInts body iterVar count insideBranch arrayElems start step st stEnd count loopStateProt inInlinedHelper declaredArm hLoop
              exact ⟨hSmEnd, rfl, opsS, hStructEnd⟩
    | methodCall obj method args =>
        have hSp0 : stateProt = [] := hSp rfl; subst hSp0
        cases budget with
        | zero => simp at hChk
        | succ budget' =>
            cases hFind : Lower.lookupMethod progMethods method with
            | none => simp [hFind] at hChk
            | some m =>
                simp only [hFind] at hChk
                cases hPriv : m.isPublic with
                | true => simp [hPriv] at hChk
                | false =>
                simp only [hPriv, Bool.false_eq_true, ↓reduceIte] at hChk
                by_cases hDistC : distinctNamesH (m.params.map (·.name)) = true
                · simp only [hDistC, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                  by_cases hRawE : (Lower.collectRawSlots m.body).isEmpty = true
                  · simp only [hRawE, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                    have hRawNil : Lower.collectRawSlots m.body = [] := List.isEmpty_iff.mp hRawE
                    by_cases hSurp : args.length > m.params.length
                    · simp [hSurp] at hChk
                    · simp only [hSurp, ↓reduceIte] at hChk
                      cases hΓC : initialParamTypes? m.params with | none => simp [hΓC] at hChk | some ΓC =>
                      cases hRev : m.body.reverse with | nil => simp [hΓC, hRev] at hChk | cons lastB revRest =>
                      simp only [hΓC, hRev] at hChk
                      let objOpt : Option (StackMap × List STag) :=
                        match st.sm.depth? obj with
                        | none => some (st.sm, st.tags)
                        | some dObj => if st.tags[dObj]? == some .dead then some (st.sm.eraseIdx dObj, st.tags.eraseIdx dObj) else none
                      cases hObj : objOpt with
                      | none =>
                          have hObj' := hObj; dsimp only [objOpt] at hObj'
                          rw [hObj'] at hChk; cases hChk
                      | some pObj =>
                      rcases pObj with ⟨smPostObj, tagsPostObj⟩
                      have hObj' := hObj; dsimp only [objOpt] at hObj'
                      rw [hObj'] at hChk; dsimp only at hChk
                      let ΓCPlaceholder := ΓC.map (fun q => (q.1 ++ "#@arg", q.2))
                      cases hArgs : checkSMethodCallArgs idx lu outerProt args st.γB args ΓCPlaceholder [] smPostObj tagsPostObj with
                      | none =>
                          have hArgs' := hArgs; dsimp only [ΓCPlaceholder] at hArgs'
                          rw [hArgs'] at hChk; cases hChk
                      | some pArgs =>
                          rcases pArgs with ⟨pushedPh, smOuter, tagsOuter⟩
                          have hArgs' := hArgs; dsimp only [ΓCPlaceholder] at hArgs'
                          rw [hArgs'] at hChk; dsimp only at hChk
                          let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
                          cases hSplit : splitMutPrefix smOuter tagsOuter with
                          | mk pMut pTail =>
                              rcases pMut with ⟨smMut, tagsMut⟩; rcases pTail with ⟨smTail, tagsTail⟩
                              simp only [hSplit] at hChk
                              let smArgs := (pushedSm ++ smMut) ++ smTail
                              let hideRes := Lower.hideCallerSlots progMethods props m args.length smArgs
                              let smHidden := hideRes.1
                              let hiddenNames := hideRes.2.1
                              let hideSuffix := hideRes.2.2
                              let smOuterHidden := smHidden.drop pushedSm.length
                              let smMutHidden := smOuterHidden.take smMut.length
                              let smTailHidden := smOuterHidden.drop smMut.length
                              let exposePre : Bool :=
                                !(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)
                              let hideOk : Bool :=
                                (smMutHidden == smMut) &&
                                ((List.zip (List.zip smTail smTailHidden) tagsTail).all fun p =>
                                  p.1.1 == p.1.2 || p.2 == .bind || p.2 == .dead ||
                                  (p.2 == .param && !(exposePre && (p.1.1 == some "txPreimage"))))
                              let exposeOk : Bool :=
                                (!(m.params.any (·.name == "txPreimage"))) &&
                                ((lookupType γP "txPreimage").isNone || (lookupType γP "txPreimage" == some .tBytes)) &&
                                (!exposePre ||
                                 (List.zip smOuter tagsOuter).all (fun p => p.1 != some "txPreimage" || p.2 != .prop))
                              by_cases hExpHide : (exposeOk && hideOk) = true
                              · have hExpHide' := hExpHide
                                dsimp only [exposeOk, exposePre, hideOk, smTailHidden, smMutHidden, smOuterHidden, smHidden, hideRes, smArgs, pushedSm] at hExpHide'
                                simp only [hExpHide', Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                                let helperReads := Lower.helperOuterReads progMethods props m
                                let helperProt :=
                                  helperReads.filter fun n =>
                                    match Lower.lastUsesLookup lu n with
                                    | some luIdx => luIdx > idx && (smHidden.depth? n).isSome
                                    | none       => false
                                let bodyOuterProt :=
                                  if helperProt.isEmpty then outerProt
                                  else outerProt ++ helperProt
                                let innerLocal := m.body.map (·.name)
                                let bodyLU := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                                let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                                let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                                let γPropCallee := if exposePre then ("txPreimage", .tBytes) :: st.γProp else st.γProp
                                let tagsArgs := (List.replicate pushedSm.length .param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail
                                let stCalleeIn : SCheckState :=
                                  { sm := smHidden, tags := tagsArgs, untouched := st.untouched,
                                    γB := [], γProp := γPropCallee, localBindings := innerLocal }
                                let bodyStateProt :=
                                  if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []
                                cases hBody : checkStatefulBindings progMethods props uc ΓC budget' 0 bodyLU bodyOuterProt
                                    bodyConstInts insideBranch bodyArrayElems stCalleeIn m.body bodyStateProt true none with
                                | none =>
                                    have hBody' := hBody
                                    dsimp only [helperReads, helperProt, bodyOuterProt, innerLocal, bodyLU, bodyConstInts, bodyArrayElems, γPropCallee, smHidden, hideRes, smArgs, pushedSm, tagsArgs, stCalleeIn, exposePre, bodyStateProt, ANFBinding.name] at hBody'
                                    rw [hBody'] at hChk; cases hChk
                                | some stCalleeOut =>
                                    have hBody' := hBody
                                    dsimp only [helperReads, helperProt, bodyOuterProt, innerLocal, bodyLU, bodyConstInts, bodyArrayElems, γPropCallee, smHidden, hideRes, smArgs, pushedSm, tagsArgs, stCalleeIn, exposePre, bodyStateProt, ANFBinding.name] at hBody'
                                    rw [hBody'] at hChk; dsimp only at hChk
                                    let bodyRes := Lower.lowerBindingsP progMethods props budget' 0 bodyLU bodyOuterProt
                                      innerLocal bodyConstInts smHidden m.body [] insideBranch bodyArrayElems bodyStateProt true none false
                                    cases hStructB : structureFlatIfs bodyRes.1 with
                                    | none =>
                                        have hStructB' := hStructB
                                        dsimp only [bodyRes, helperReads, helperProt, bodyOuterProt, innerLocal, bodyLU, bodyConstInts, bodyArrayElems, smHidden, hideRes, smArgs, pushedSm, bodyStateProt, ANFBinding.name] at hStructB'
                                        rw [hStructB'] at hChk; cases hChk
                                    | some bodyOpsS =>
                                        have hStructB' := hStructB
                                        dsimp only [bodyRes, helperReads, helperProt, bodyOuterProt, innerLocal, bodyLU, bodyConstInts, bodyArrayElems, smHidden, hideRes, smArgs, pushedSm, bodyStateProt, ANFBinding.name] at hStructB'
                                        rw [hStructB'] at hChk; dsimp only at hChk
                                        cases hDep : opsDepthSafe bodyOpsS (pushedSm.length + smMut.length) with
                                        | none =>
                                            have hDep' := hDep; dsimp only [pushedSm] at hDep'
                                            rw [hDep'] at hChk; cases hChk
                                        | some h' =>
                                            cases hLastTy : lookupType stCalleeOut.γB lastB.name with
                                            | none =>
                                                have hDep' := hDep; have hLastTy' := hLastTy
                                                dsimp only [pushedSm] at hDep'
                                                dsimp only [ANFBinding.name] at hLastTy'
                                                rw [hDep', hLastTy'] at hChk; cases hChk
                                            | some retTy =>
                                                have hDep' := hDep; have hLastTy' := hLastTy
                                                dsimp only [pushedSm] at hDep'
                                                dsimp only [ANFBinding.name] at hLastTy'
                                                rw [hDep', hLastTy'] at hChk; dsimp only at hChk
                                                have ⟨_, hOutOnly⟩ := checkStatefulMethodCallPost_eq_some hChk
                                                let rTop : Bool := smResultOnTop stCalleeOut.sm lastB.name
                                                have hObjPair :
                                                    ∃ objDropOps,
                                                      noFlatIfTokens objDropOps = true ∧
                                                      (match st.sm.depth? obj with
                                                       | some _ => let (toTop, sm1) := Lower.bringToTop st.sm obj true; (toTop ++ [StackOp.drop], sm1.popN 1)
                                                       | none   => ([], st.sm)) = (objDropOps, smPostObj) := by
                                                  cases hDO : st.sm.depth? obj with
                                                  | none =>
                                                      simp only [objOpt, hDO, Option.some.injEq, Prod.mk.injEq] at hObj
                                                      exact ⟨[], by simp [noFlatIfTokens], by simp [hObj.1]⟩
                                                  | some dObj =>
                                                      simp only [objOpt, hDO] at hObj
                                                      split at hObj
                                                      · simp only [Option.some.injEq, Prod.mk.injEq] at hObj
                                                        refine ⟨(Lower.bringToTop st.sm obj true).1 ++ [StackOp.drop],
                                                          by simp [noFlatIfTokens_append, noFlatIfTokens_bringToTop, noFlatIfTokens], ?_⟩
                                                        rw [← hObj.1]; dsimp only; congr 1
                                                        have hLt : dObj < st.sm.length := (depth?_some_getElem? hDO).1
                                                        unfold Lower.bringToTop; rw [hDO]
                                                        rcases dObj with _ | _ | _ | d3
                                                        · cases hS : st.sm with | nil => rw [hS] at hLt; simp at hLt | cons _ _ => simp [Lower.StackMap.popN]
                                                        · rcases hS : st.sm with _ | ⟨x0, _ | ⟨x1, xs⟩⟩
                                                          · rw [hS] at hLt; simp at hLt
                                                          · rw [hS] at hLt; simp at hLt
                                                          · simp [Lower.StackMap.popN]
                                                        · simp [Lower.StackMap.push, Lower.StackMap.popN, removeAtDepth_eq_eraseIdx]
                                                        · simp [Lower.StackMap.push, Lower.StackMap.popN, removeAtDepth_eq_eraseIdx]
                                                      · simp at hObj
                                                obtain ⟨objDropOps, hNoObj, hObjPairEq⟩ := hObjPair
                                                have hSpA := splitMutPrefix_append smOuter tagsOuter
                                                rw [hSplit] at hSpA
                                                have hEqP : m.params.map (·.name) = ΓC.map Prod.fst :=
                                                  initialParamTypes?_names_eq m.params ΓC hΓC
                                                have hPhFst : ΓCPlaceholder.map Prod.fst = (m.params.map (·.name)).map (· ++ "#@arg") := by
                                                  rw [hEqP]; simp [ΓCPlaceholder, List.map_map]
                                                have hArgsLen : args.length = ΓC.length := by
                                                  have h1 := checkSMethodCallArgs_length_s idx lu outerProt args st.γB args ΓCPlaceholder [] smPostObj tagsPostObj pushedPh smOuter tagsOuter hArgs
                                                  simpa [ΓCPlaceholder] using h1
                                                have hArgsPhSm :
                                                    (Lower.loadAndBindArgsLive idx lu outerProt args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
                                                    pushedPh ++ smOuter ∧ pushedPh.length = ΓC.length := by
                                                  rw [← hPhFst]
                                                  have hRes : ∀ (as : List String) (pts : List (String × ValType))
                                                      (pSm sOut : StackMap) (tOut : List STag) (pSm' sOut' : StackMap) (tOut' : List STag),
                                                      checkSMethodCallArgs idx lu outerProt args st.γB as pts pSm sOut tOut = some (pSm', sOut', tOut') →
                                                      (Lower.loadAndBindArgsLive idx lu outerProt args (pSm ++ sOut) as (pts.map Prod.fst)).2 = pSm' ++ sOut' ∧
                                                      pSm'.length = pts.length + pSm.length := by
                                                    intro as; induction as with
                                                    | nil =>
                                                        intro pts pSm sOut tOut pSm' sOut' tOut' h
                                                        cases pts with
                                                        | nil => simp only [checkSMethodCallArgs, Option.some.injEq, Prod.mk.injEq] at h; rcases h with ⟨rfl, rfl, rfl⟩; simp [Lower.loadAndBindArgsLive]
                                                        | cons _ _ => simp [checkSMethodCallArgs] at h
                                                    | cons a as ih =>
                                                        intro pts pSm sOut tOut pSm' sOut' tOut' h
                                                        cases pts with
                                                        | nil => simp [checkSMethodCallArgs] at h
                                                        | cons q pts =>
                                                            rcases q with ⟨pn, pt⟩
                                                            unfold checkSMethodCallArgs at h; dsimp only at h
                                                            cases hDa : (pSm ++ sOut).depth? a with | none => simp [hDa] at h | some da =>
                                                            cases hTa : lookupType st.γB a with | none => simp [hDa, hTa] at h | some ta =>
                                                            simp only [hDa, hTa] at h
                                                            split at h
                                                            · rename_i hCond1
                                                              simp only [Bool.and_eq_true, decide_eq_true_eq] at hCond1
                                                              split at h
                                                              · unfold Lower.loadAndBindArgsLive; simp only [List.map_cons]
                                                                have hSm1Cons :
                                                                    ∃ top rest,
                                                                      (Lower.loadRefOperand (pSm ++ sOut) a args idx lu outerProt).2 = top :: rest ∧
                                                                      rest = pSm ++ (if Lower.operandConsume lu outerProt a args idx then sOut.eraseIdx (da - pSm.length) else sOut) := by
                                                                  have hLt : da < (pSm ++ sOut).length := (depth?_some_getElem? hDa).1
                                                                  have hGe : pSm.length ≤ da := hCond1.1
                                                                  have hErAux : ∀ (ps : StackMap) (k : Nat), ps.length ≤ k →
                                                                      (ps ++ sOut).eraseIdx k = ps ++ sOut.eraseIdx (k - ps.length) := by
                                                                    intro ps; induction ps with
                                                                    | nil => intro k _; simp
                                                                    | cons x xs ihx =>
                                                                        intro k hk
                                                                        cases k with
                                                                        | zero => simp at hk
                                                                        | succ k' =>
                                                                            simp only [List.cons_append, List.eraseIdx_cons_succ, List.length_cons] at hk ⊢
                                                                            rw [ihx k' (by omega), Nat.succ_sub_succ_eq_sub]
                                                                  have hEr := hErAux pSm da hGe
                                                                  unfold Lower.loadRefOperand Lower.bringToTop; rw [hDa]
                                                                  cases hC : Lower.operandConsume lu outerProt a args idx with
                                                                  | false => rcases da with _ | _ | _ | _ <;> exact ⟨some a, pSm ++ sOut, rfl, rfl⟩
                                                                  | true =>
                                                                      rcases da with _ | _ | _ | d3
                                                                      · have hPE : pSm = [] := List.eq_nil_of_length_eq_zero (by omega)
                                                                        subst hPE
                                                                        cases hP : sOut with | nil => rw [hP] at hLt; simp at hLt | cons x xs =>
                                                                        exact ⟨x, xs, rfl, by simp⟩
                                                                      · rcases hP : pSm ++ sOut with _ | ⟨x0, _ | ⟨x1, xs⟩⟩
                                                                        · rw [hP] at hLt; simp at hLt
                                                                        · rw [hP] at hLt; simp at hLt
                                                                        · have hEr1 : (x0 :: x1 :: xs).eraseIdx 1 = x0 :: xs := rfl
                                                                          rw [← hP, hEr] at hEr1
                                                                          exact ⟨x1, x0 :: xs, rfl, hEr1.symm⟩
                                                                      · exact ⟨some a, (pSm ++ sOut).removeAtDepth 2, rfl, by rw [removeAtDepth_eq_eraseIdx, hEr]; simp⟩
                                                                      · exact ⟨some a, (pSm ++ sOut).removeAtDepth (d3 + 3), rfl, by rw [removeAtDepth_eq_eraseIdx, hEr]; simp⟩
                                                                rcases hSm1Cons with ⟨top, rest, hSm1Eq, hRestEq⟩
                                                                rw [hSm1Eq, hRestEq]
                                                                have ⟨hR1, hR2⟩ := ih pts (some pn :: pSm) _ _ pSm' sOut' tOut' h
                                                                exact ⟨hR1, by simp at hR2 ⊢; omega⟩
                                                              · simp at h
                                                            · simp at h
                                                  have ⟨hR1, hR2⟩ := hRes args ΓCPlaceholder [] smPostObj tagsPostObj pushedPh smOuter tagsOuter hArgs
                                                  exact ⟨by simpa using hR1, by simpa [ΓCPlaceholder] using hR2⟩
                                                have hTakeAll : (m.params.map (·.name)).take args.length = ΓC.map Prod.fst := by
                                                  rw [hEqP, List.take_of_length_le (by simp [hArgsLen])]
                                                have hSmArgsEq :
                                                    Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse
                                                      (Lower.loadAndBindArgsLive idx lu outerProt args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 = smArgs := by
                                                  rw [hArgsPhSm.1, hTakeAll, renameTopPrefix_append_s _ pushedPh smOuter (by simp [hArgsPhSm.2])]
                                                  simp [smArgs, pushedSm, ← hSpA.1, List.map_reverse, List.append_assoc]
                                                have ⟨hSmBody, bodyOpsS2, hStructB2⟩ :=
                                                  lowerStateful_sm_struct_bindings progMethods props uc ΓC budget' 0 bodyLU bodyOuterProt
                                                    bodyConstInts insideBranch bodyArrayElems stCalleeIn stCalleeOut m.body bodyStateProt true none false hBody
                                                have hBodyPair :
                                                    Lower.lowerBindingsP progMethods props budget' 0
                                                      (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
                                                      bodyOuterProt (m.body.map (·.name)) (constInts ++ Lower.collectConstInts m.body)
                                                      smHidden m.body ([] ++ Lower.collectRawSlots m.body) insideBranch
                                                      (arrayElems ++ Lower.arrayElemsOf m.body)
                                                      (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else [])
                                                      true none false = (bodyRes.1, stCalleeOut.sm) := by
                                                  rw [hRawNil, List.nil_append]
                                                  exact Prod.ext rfl hSmBody
                                                have hRTopDef : helperResultOnTopS m.body.reverse stCalleeOut.sm = rTop := by
                                                  rcases lastB with ⟨lastName, _, _⟩
                                                  dsimp only [rTop]; unfold helperResultOnTopS smResultOnTop
                                                  rw [hRev]
                                                  cases stCalleeOut.sm with | nil => rfl | cons s _ => cases s <;> rfl
                                                rw [lowerValueP_methodCall_some_stateful_eq progMethods props budget' idx lu outerProt
                                                  st.localBindings constInts st.sm bn obj method args [] insideBranch arrayElems m
                                                  hFind hPriv hSurp [] inInlinedHelper declaredArm
                                                  objDropOps smPostObj smArgs smHidden hiddenNames hideSuffix
                                                  bodyOuterProt bodyRes.1 stCalleeOut.sm rTop
                                                  hObjPairEq hSmArgsEq rfl rfl hBodyPair hRTopDef]
                                                have hNoArgs := noFlatIfTokens_loadAndBindArgsLive idx lu outerProt args args ((m.params.map (·.name)).map (· ++ "#@arg")) smPostObj
                                                have hStructAll := structureFlatIfs_append
                                                  (structureFlatIfs_of_noFlatIfTokens hNoObj)
                                                  (structureFlatIfs_append (structureFlatIfs_of_noFlatIfTokens hNoArgs) hStructB2)
                                                have hOutRes := checkStatefulMethodCallOut_sm_lb hOutOnly
                                                exact ⟨hOutRes.1, hOutRes.2, _, by rw [List.append_assoc]; exact hStructAll⟩
                              · have hExpHideF : (exposeOk && hideOk) = false := Bool.eq_false_iff.mpr hExpHide
                                dsimp only [exposeOk, exposePre, hideOk, smTailHidden, smMutHidden, smOuterHidden, smHidden, hideRes, smArgs, pushedSm] at hExpHideF
                                rw [hExpHideF] at hChk; simp at hChk
                  · have hRawF : (Lower.collectRawSlots m.body).isEmpty = false := Bool.eq_false_iff.mpr hRawE
                    rw [hRawF] at hChk; simp at hChk
                · simp [hDistC] at hChk
    | _ => simp at hIsNonCF
termination_by (budget, sizeOf b, 0)
decreasing_by all_goals (simp_wf; subst_vars; simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem lowerStateful_sm_struct_bindings (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (st st' : SCheckState) (bs : List ANFBinding) (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (dropRebinds : Bool := false)
    (hChk : checkStatefulBindings progMethods props uc γP budget idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm dropRebinds = some st') :
    let res := Lower.lowerBindingsP progMethods props budget idx lu outerProt st.localBindings
      constInts st.sm bs [] insideBranch arrayElems stateProt inInlinedHelper declaredArm dropRebinds
    res.2 = st'.sm ∧ ∃ opsS, structureFlatIfs res.1 = some opsS := by
  cases bs with
  | nil =>
      simp only [checkStatefulBindings, Option.some.injEq] at hChk; subst hChk
      unfold Lower.lowerBindingsP
      exact ⟨rfl, [], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])⟩
  | cons b rest =>
      cases b; rename_i bn bv bl
      unfold checkStatefulBindings at hChk
      dsimp only [ANFBinding.value] at hChk
      split at hChk
      · cases hChk
      · rename_i st0 hB
        have ⟨hSm0, hLB0, ops0S, hS0⟩ :=
          lowerStateful_sm_struct_binding progMethods props uc γP budget idx lu outerProt
            constInts insideBranch arrayElems st st0 ⟨bn, bv, bl⟩
            (stateProt := if Lower.valueHasGetStateScript bv then
              Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt else [])
            inInlinedHelper declaredArm
            (fun h => by dsimp only [ANFBinding.value] at h; simp only [h, Bool.false_eq_true, ↓reduceIte]) hB
        dsimp only [ANFBinding.name, ANFBinding.value] at hSm0 hLB0 hS0 hChk
        have ⟨hSm1, hLB1, ops1S, hS1⟩ := rebindStep_struct dropRebinds declaredArm bn hSm0 hLB0 hS0
        generalize rebindDropS dropRebinds declaredArm bn st0 = st1 at hSm1 hLB1 hChk
        cases rest with
        | nil =>
            have ⟨hSm2, ops2S, hS2⟩ :=
              lowerStateful_sm_struct_bindings progMethods props uc γP budget (idx + 1) lu outerProt
                constInts insideBranch arrayElems st1 st' [] stateProt inInlinedHelper declaredArm dropRebinds hChk
            rw [lowerBindingsP_cons_step]
            simp only [hSm1, hLB1]
            exact ⟨hSm2, ops1S ++ ops2S, structureFlatIfs_append hS1 hS2⟩
        | cons b2 rest' =>
            cases b2; rename_i mBn mBv mBl
            dsimp only [ANFBinding.name, ANFBinding.value] at hChk
            have hFallback :
                checkStatefulBindings progMethods props uc γP budget (idx + 1) lu outerProt constInts
                  insideBranch arrayElems st1 (⟨mBn, mBv, mBl⟩ :: rest') stateProt inInlinedHelper declaredArm dropRebinds = some st' →
                let res := Lower.lowerBindingsP progMethods props budget idx lu outerProt st.localBindings
                  constInts st.sm (⟨bn, bv, bl⟩ :: ⟨mBn, mBv, mBl⟩ :: rest') [] insideBranch arrayElems stateProt inInlinedHelper declaredArm dropRebinds
                res.2 = st'.sm ∧ ∃ opsS, structureFlatIfs res.1 = some opsS := by
              intro hRest
              have ⟨hSm2, ops2S, hS2⟩ :=
                lowerStateful_sm_struct_bindings progMethods props uc γP budget (idx + 1) lu outerProt
                  constInts insideBranch arrayElems st1 st' (⟨mBn, mBv, mBl⟩ :: rest') stateProt inInlinedHelper declaredArm dropRebinds hRest
              rw [lowerBindingsP_cons_step]
              simp only [hSm1, hLB1]
              exact ⟨hSm2, ops1S ++ ops2S, structureFlatIfs_append hS1 hS2⟩
            split at hChk
            · rename_i di mFunc mArgs
              cases hMk : checkStatefulMerkle (idx + 1) lu outerProt constInts st1 mBn mFunc mArgs bn di with
              | none =>
                  rw [hMk] at hChk
                  exact hFallback hChk
              | some st20 =>
                  rw [hMk] at hChk; dsimp only at hChk
                  have ⟨hSm20, hLB20, ops20S, hS20⟩ :=
                    lowerStateful_sm_struct_merkle progMethods props budget (idx + 1) lu outerProt
                      constInts insideBranch arrayElems hMk
                  have ⟨hSm2, hLB2, ops2S, hS2⟩ := rebindStep_struct dropRebinds declaredArm mBn hSm20 hLB20 hS20
                  generalize rebindDropS dropRebinds declaredArm mBn st20 = st2 at hSm2 hLB2 hChk
                  have ⟨hSm3, ops3S, hS3⟩ :=
                    lowerStateful_sm_struct_bindings progMethods props uc γP budget (idx + 2) lu outerProt
                      constInts insideBranch arrayElems st2 st' rest' stateProt inInlinedHelper declaredArm dropRebinds hChk
                  rw [lowerBindingsP_cons_step]
                  simp only [Lower.valueHasGetStateScript, Bool.false_eq_true, ↓reduceIte] at hSm1 hLB1 hS1 ⊢
                  simp only [hSm1, hLB1]
                  rw [lowerBindingsP_cons_step]
                  simp only [Lower.valueHasGetStateScript, Bool.false_eq_true, ↓reduceIte]
                  rw [lowerValueP_nonCF_indep_stateful _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ inInlinedHelper declaredArm trivial]
                  simp only [hSm2, hLB2, Nat.add_assoc]
                  exact ⟨hSm3, ops1S ++ (ops2S ++ ops3S),
                    structureFlatIfs_append hS1 (structureFlatIfs_append hS2 hS3)⟩
            · exact hFallback hChk
termination_by (budget, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; subst_vars; simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem lowerStateful_sm_struct_loopIters (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (γP : List (String × ValType))
    (budget : Nat) (finalLU nonFinalLU : List (String × Nat))
    (loopLocal : List String) (constInts : List (String × Int))
    (body : List ANFBinding) (iterVar : String) (totalCount : Nat)
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (start step : Int) (st st' : SCheckState) (rem : Nat) (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hChk : checkStatefulLoopIters progMethods props uc γP budget finalLU nonFinalLU
      loopLocal constInts body iterVar insideBranch arrayElems st rem stateProt inInlinedHelper declaredArm = some st') :
    let res := Lower.lowerLoopItersP progMethods props budget finalLU nonFinalLU
      loopLocal constInts body iterVar totalCount st.sm rem [] insideBranch arrayElems start step stateProt inInlinedHelper declaredArm
    res.2 = st'.sm ∧ ∃ opsS, structureFlatIfs res.1 = some opsS := by
  cases rem with
  | zero =>
      simp only [checkStatefulLoopIters, Option.some.injEq] at hChk; subst hChk
      rw [lowerLoopItersP_zero (stateProt := stateProt) (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
      exact ⟨rfl, [], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])⟩
  | succ rem' =>
      unfold checkStatefulLoopIters at hChk
      dsimp only at hChk
      let luIter := if rem' == 0 then finalLU else nonFinalLU
      let shadowed := st.sm.countName iterVar
      let stIter : SCheckState :=
        { st with sm := st.sm.push iterVar, tags := .param :: maskParamTags st.sm st.tags iterVar, γB := st.γB.filter (fun p => p.1 != iterVar), localBindings := loopLocal }
      cases hB : checkStatefulBindings progMethods props uc ((iterVar, .tInt) :: γP)
          budget 0 luIter [] constInts insideBranch arrayElems stIter body stateProt inInlinedHelper declaredArm true with
      | none =>
          have hB' := hB; dsimp only [luIter, stIter] at hB'; rw [hB'] at hChk; cases hChk
      | some stAfter =>
          have hB' := hB; dsimp only [luIter, stIter] at hB'; rw [hB'] at hChk; dsimp only at hChk
          have ⟨hSmAfter, bodyOpsS, hStructBody⟩ :=
            lowerStateful_sm_struct_bindings progMethods props uc ((iterVar, .tInt) :: γP)
              budget 0 luIter [] constInts insideBranch arrayElems stIter stAfter body stateProt inInlinedHelper declaredArm true hB
          let ownSlotLeft : Bool :=
            if inInlinedHelper then decide (stAfter.sm.countName iterVar > shadowed)
            else (stAfter.sm.depth? iterVar).isSome
          let smClean := (Lower.iterVarCleanup stAfter.sm iterVar inInlinedHelper shadowed).2
          let tagsClean :=
            if ownSlotLeft then
              match stAfter.sm.depth? iterVar with
              | some d => stAfter.tags.eraseIdx d
              | none   => stAfter.tags
            else stAfter.tags
          have hSmCleanEq :
              (if ownSlotLeft then
                 match stAfter.sm.depth? iterVar with
                 | some d => stAfter.sm.removeAtDepth d
                 | none   => stAfter.sm
               else stAfter.sm) = smClean := by
            dsimp only [smClean, ownSlotLeft, Lower.iterVarCleanup]
            by_cases hOwn : (if inInlinedHelper then decide (stAfter.sm.countName iterVar > shadowed) else (stAfter.sm.depth? iterVar).isSome) = true
            · simp only [hOwn, ↓reduceIte]
              cases hD : stAfter.sm.depth? iterVar with
              | none => rfl
              | some d => unfold Lower.dropSlotAtDepth; rcases d with _ | _ | _ <;> rfl
            · simp [hOwn]
          let stClean : SCheckState := { stAfter with sm := smClean, tags := maskParamTags smClean tagsClean iterVar, γB := stAfter.γB.filter (fun p => p.1 != iterVar) }
          have hChk' : checkStatefulLoopIters progMethods props uc γP budget finalLU nonFinalLU
              loopLocal constInts body iterVar insideBranch arrayElems stClean rem' stateProt inInlinedHelper declaredArm = some st' := by
            have hPair :
                (if ownSlotLeft then
                   match stAfter.sm.depth? iterVar with
                   | some d => (stAfter.sm.removeAtDepth d, stAfter.tags.eraseIdx d)
                   | none   => (stAfter.sm, stAfter.tags)
                 else (stAfter.sm, stAfter.tags)) = (smClean, tagsClean) := by
              cases hOwn : ownSlotLeft
              · simp [smClean, tagsClean, hOwn, Lower.iterVarCleanup, ownSlotLeft] at hOwn ⊢
              · dsimp only [smClean, tagsClean]
                have hOwn' : (if inInlinedHelper then decide (stAfter.sm.countName iterVar > shadowed) else (stAfter.sm.depth? iterVar).isSome) = true := hOwn
                simp only [hOwn, ↓reduceIte, Lower.iterVarCleanup, hOwn']
                cases hD : stAfter.sm.depth? iterVar with
                | none => rfl
                | some d => unfold Lower.dropSlotAtDepth; rcases d with _ | _ | _ <;> rfl
            dsimp only [ownSlotLeft, shadowed] at hPair
            rw [hPair] at hChk
            exact hChk
          have ⟨hSmRest, restOpsS, hStructRest⟩ :=
            lowerStateful_sm_struct_loopIters progMethods props uc γP budget finalLU nonFinalLU
              loopLocal constInts body iterVar totalCount insideBranch arrayElems start step stClean st' rem' stateProt inInlinedHelper declaredArm hChk'
          rw [lowerLoopItersP_succ (stateProt := stateProt) (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
          dsimp only
          dsimp only [luIter, stIter] at hSmAfter hStructBody
          simp only [hSmAfter]
          have hNoDrop := noFlatIfTokens_iterVarCleanup stAfter.sm iterVar inInlinedHelper shadowed
          have hStructPush : ∀ i : Int, structureFlatIfs [StackOp.push (.bigint i)] = some [StackOp.push (.bigint i)] :=
            fun i => structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens])
          have hStructDrop := structureFlatIfs_of_noFlatIfTokens hNoDrop
          refine ⟨hSmRest, _, structureFlatIfs_append (structureFlatIfs_append (structureFlatIfs_append (hStructPush _) hStructBody) hStructDrop) hStructRest⟩
termination_by (budget, sizeOf body + 1, rem + 1)
decreasing_by all_goals (simp_wf; subst_vars; simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

end

private theorem sim_statefulBinding_deserializeState (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (cp : ByteArray) (γP : List (String × ValType))
    (hDistProps : (props.map (·.name)).Nodup)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (st st' : SCheckState) (anf : ANF.Eval.State) (stk : StackState)
    (bn : String) (pre : String) (loc : Option SourceLoc)
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk)
    (hChk : checkStatefulBinding progMethods props uc γP budget idx lu outerProt constInts insideBranch arrayElems st ⟨bn, .deserializeState pre, loc⟩ = some st') :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt st.localBindings
      constInts st.sm bn (.deserializeState pre) [] insideBranch arrayElems
    res.2.1 = st'.sm ∧
    res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
      SimResultS props cp γP st'
        (do let (v, s') ← ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf (.deserializeState pre)
            return s'.addBinding bn v)
        (runOps opsS stk) := by
  dsimp only
  let localBindings := st.localBindings
  unfold checkStatefulBinding at hChk
  dsimp only [ANFBinding.name, ANFBinding.value] at hChk ⊢
  have hLow := lowerValueP_deserializeState progMethods props budget idx lu outerProt
    localBindings constInts st.sm bn pre [] insideBranch arrayElems
  rw [hLow]
  unfold Lower.lowerDeserializeStateOpsLive
  cases hSP : props.filter (fun p => !p.readonly) with
  | nil =>
      simp only [hSP, List.isEmpty_nil, ↓reduceIte] at hChk ⊢
      cases hTy : lookupType st.γB pre with
      | none => simp [hTy] at hChk
      | some __ty => cases __ty with
      | tInt | tBool => simp [hTy] at hChk
      | tBytes =>
          simp only [hTy, Option.some.injEq] at hChk; subst hChk
          refine ⟨rfl, rfl, [], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]), Or.inl ?_⟩
          obtain ⟨pv, hLp, hShp, hMp⟩ := hInv.tBind pre .tBytes hTy
          cases pv with
          | vBytes bs =>
              refine ⟨anf.addBinding bn (.vOpaque ByteArray.empty), stk,
                by rw [evalValuePS_deserializeState]; simp [lookupRef_of_lookupBinding hLp hShp, ANF.Eval.Value.asBytes?, ANF.Eval.deserializeStateChecked, ANF.Eval.deserializeFixedStateChecked, hSP, Bind.bind, Except.bind, Pure.pure, Except.pure],
                by simp [runOps],
                sStateInv_addBinding_untyped_noPush hInv bn (.vOpaque ByteArray.empty)⟩
          | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMp
  | cons p0 ps =>
      simp only [hSP, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at hChk ⊢
      cases hVal : (p0 :: ps).all (fun p => isValidStatePropType p.type) with
      | false => simp only [hVal, Bool.not_false, ↓reduceIte] at hChk; cases hChk
      | true =>
          simp only [hVal, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
          cases hD : st.sm.depth? pre with | none => simp [hD] at hChk | some d =>
          cases hTy : lookupType st.γB pre with
          | none => simp [hD, hTy] at hChk
          | some __ty => cases __ty with
          | tInt | tBool => simp [hD, hTy] at hChk
          | tBytes =>
              simp only [hD, hTy] at hChk
              by_cases hTag : (st.tags[d]? == some .bind) = true
              · simp only [hTag, ↓reduceIte] at hChk
                have hTagEq : st.tags[d]? = some .bind := beq_iff_eq.mp hTag
                cases hAF : (p0 :: ps).all (fun p => p.type ≠ .byteString) with
                | true =>
                    simp only [hAF, ↓reduceIte, Option.some.injEq] at hChk ⊢
                    subst hChk
                    let s1 : List StackOp := [.push (.bigint 104), .opcode "OP_SPLIT", .nip]
                    let s2 : List StackOp := [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]
                    let s3 : List StackOp := [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]
                    let stateLen : Nat := (p0 :: ps).foldl (fun acc p => acc + Lower.propTypeFixedSize p.type) 0
                    let s4 : List StackOp := [.opcode "OP_SIZE", .push (.bigint (Int.ofNat stateLen)), .opcode "OP_SUB", .opcode "OP_SPLIT", .nip]
                    let s5 : List StackOp := Lower.splitFixedStateFieldsOps (p0 :: ps)
                    have hNoIf : noFlatIfTokens ((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ s1 ++ s2 ++ s3 ++ s4 ++ s5) = true := by
                      simp only [s1, s2, s3, s4, s5, noFlatIfTokens_append, noFlatIfTokens_loadRefLive,
                        noFlatIfTokens_splitFixedStateFieldsOps]; simp [noFlatIfTokens]
                    refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                    obtain ⟨pv, hLp, hShp, hMp⟩ := hInv.tBind pre .tBytes hTy
                    cases pv with
                    | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMp
                    | vBytes preBs =>
                        let c := !Lower.listContains outerProt pre && Lower.isLastUse lu pre idx
                        have hLoad := runOps_loadBind c hInv.stkInv hD hTagEq hLp
                        let rest1 := if c then stk.stack.eraseIdx d else stk.stack
                        let stk1 : StackState := { stk with stack := .vBytes preBs :: rest1 }
                        have hBody := runOps_deserializeFixedStateBody props (.vBytes preBs) preBs rest1 stk1
                          (by rw [hSP]; simp)
                          rfl
                          rfl
                        have hOpsGroup :
                            (Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ s1 ++ s2 ++ s3 ++ s4 ++ s5 =
                            (Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ (s1 ++ s2 ++ s3 ++ s4 ++ s5) := by
                          simp [List.append_assoc]
                        rw [hOpsGroup, runOps_append]
                        unfold Lower.loadRefLive
                        rw [show (!Lower.listContains outerProt pre && Lower.isLastUse lu pre idx) = c from rfl, hLoad.1]; dsimp only
                        have hLenEq : stateLen = (props.filter (fun p => !p.readonly)).foldl (fun acc p => acc + Lower.propTypeFixedSize p.type) 0 := by
                          rw [hSP]
                        have hS5Eq : s5 = Lower.splitFixedStateFieldsOps (props.filter (fun p => !p.readonly)) := by
                          rw [hSP]
                        have hStateEq : ANF.Eval.deserializeStateChecked props uc cp preBs =
                            ANF.Eval.deserializeFixedStateChecked props preBs := by
                          unfold ANF.Eval.deserializeStateChecked
                          simp only [hSP, hAF, ↓reduceIte]
                        cases hDec : ANF.Eval.deserializeFixedStateChecked props preBs with
                        | error e =>
                            simp only [hDec] at hBody
                            obtain ⟨eStk, hErr⟩ := hBody
                            right
                            refine ⟨e, eStk, ?_, ?_⟩
                            · rw [evalValuePS_deserializeState]
                              simp [lookupRef_of_lookupBinding hLp hShp, ANF.Eval.Value.asBytes?, hStateEq, hDec, Bind.bind, Except.bind]
                            · simpa [s1, s2, s3, s4, hLenEq, hS5Eq, List.append_assoc] using hErr
                        | ok decoded =>
                            simp only [hDec] at hBody
                            left
                            have hPop := statefulInv_popN hLoad.2.2 1
                            have hInvPost : SStateInv props cp γP st.γProp
                                ((Lower.loadRefLive st.sm pre idx lu outerProt).2.popN 1)
                                ((bringToTopSTags st.tags d c).drop 1)
                                st.untouched st.γB anf { stk with stack := rest1 } :=
                              ⟨by simpa [rest1] using hPop, hInv.altEmpty, hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
                            have hSplitDec : ∃ stateBytes, ANF.Eval.splitFixedStateFields (p0 :: ps) stateBytes = .ok decoded := by
                              unfold ANF.Eval.deserializeFixedStateChecked at hDec
                              simp only [hSP] at hDec
                              split at hDec
                              · simp at hDec
                              · split at hDec
                                · simp at hDec
                                · exact ⟨_, hDec⟩
                            obtain ⟨stateBytes, hSD⟩ := hSplitDec
                            have hNotRO : ∀ p ∈ p0 :: ps, ∀ q ∈ props, q.readonly = true → q.name ≠ p.name := by
                              rw [← hSP]; exact stateProps_not_readonly_name_ne hDistProps
                            have hInvDec := setProp_splitFixedStateFields_inv (p0 :: ps) stateBytes decoded
                              ((Lower.loadRefLive st.sm pre idx lu outerProt).2.popN 1)
                              ((bringToTopSTags st.tags d c).drop 1)
                              st.untouched st.γB st.γProp anf { stk with stack := rest1 } rest1
                              hNotRO hSD rfl hInvPost
                            have hInvFinal := sStateInv_addBinding_untyped_noPush hInvDec bn (.vOpaque ByteArray.empty)
                            refine ⟨(decoded.foldl (fun s kv => s.setProp kv.1 kv.2) anf).addBinding bn (.vOpaque ByteArray.empty),
                              { stk with stack := (decoded.map Prod.snd).reverse ++ rest1 },
                              by rw [evalValuePS_deserializeState]; simp [lookupRef_of_lookupBinding hLp hShp, ANF.Eval.Value.asBytes?, hStateEq, hDec, Bind.bind, Except.bind, Pure.pure, Except.pure],
                              by simpa [s1, s2, s3, s4, hLenEq, hS5Eq, stk1, rest1, List.append_assoc] using hBody.2,
                              by simpa [Lower.loadRefLive, c] using hInvFinal⟩
                | false =>
                    simp only [hAF, Bool.false_eq_true, ↓reduceIte] at hChk ⊢
                    cases hCp0 : st.sm.depth? "_codePart" with
                    | none =>
                        simp only [hCp0] at hChk ⊢
                        cases uc with
                        | true => simp at hChk
                        | false =>
                            simp only [Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk
                            subst hChk
                            let s1 : List StackOp := [.push (.bigint 104), .opcode "OP_SPLIT", .nip]
                            let s2 : List StackOp := [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]
                            let s3 : List StackOp := [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]
                            have hNoIf : noFlatIfTokens ((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ s1 ++ s2 ++ s3 ++ [.drop]) = true := by
                              simp only [s1, s2, s3, noFlatIfTokens_append, noFlatIfTokens_loadRefLive]; simp [noFlatIfTokens]
                            refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                            obtain ⟨pv, hLp, hShp, hMp⟩ := hInv.tBind pre .tBytes hTy
                            cases pv with
                            | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMp
                            | vBytes preBs =>
                                let c := !Lower.listContains outerProt pre && Lower.isLastUse lu pre idx
                                have hLoad := runOps_loadBind c hInv.stkInv hD hTagEq hLp
                                let rest1 := if c then stk.stack.eraseIdx d else stk.stack
                                let stk1 : StackState := { stk with stack := .vBytes preBs :: rest1 }
                                have hBody := runOps_deserializeVarStateDropBody props (.vBytes preBs) preBs cp rest1 stk1
                                  (by rw [hSP]; simp) rfl rfl
                                have hOpsGroup :
                                    (Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ s1 ++ s2 ++ s3 ++ [.drop] =
                                    (Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ (s1 ++ s2 ++ s3 ++ [.drop]) := by
                                  simp [List.append_assoc]
                                rw [hOpsGroup, runOps_append]
                                unfold Lower.loadRefLive
                                rw [show (!Lower.listContains outerProt pre && Lower.isLastUse lu pre idx) = c from rfl, hLoad.1]; dsimp only
                                have hStateEq : ANF.Eval.deserializeStateChecked props false cp preBs =
                                    ANF.Eval.deserializeVarStateChecked props false cp preBs := by
                                  unfold ANF.Eval.deserializeStateChecked
                                  simp only [hSP, hAF, Bool.false_eq_true, ↓reduceIte]
                                cases hDec : ANF.Eval.deserializeVarStateChecked props false cp preBs with
                                | error e =>
                                    simp only [hDec] at hBody
                                    obtain ⟨eStk, hErr⟩ := hBody
                                    right
                                    refine ⟨e, eStk, ?_, ?_⟩
                                    · rw [evalValuePS_deserializeState]
                                      simp [lookupRef_of_lookupBinding hLp hShp, ANF.Eval.Value.asBytes?, hStateEq, hDec, Bind.bind, Except.bind]
                                    · simpa [s1, s2, s3, List.append_assoc] using hErr
                                | ok decoded =>
                                    simp only [hDec] at hBody
                                    obtain ⟨hNil, hRun⟩ := hBody
                                    subst hNil
                                    left
                                    have hPop := statefulInv_popN hLoad.2.2 1
                                    have hInvPost : SStateInv props cp γP st.γProp
                                        ((Lower.loadRefLive st.sm pre idx lu outerProt).2.popN 1)
                                        ((bringToTopSTags st.tags d c).drop 1)
                                        st.untouched st.γB anf { stk with stack := rest1 } :=
                                      ⟨by simpa [rest1] using hPop, hInv.altEmpty, hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
                                    have hInvFinal := sStateInv_addBinding_untyped_noPush hInvPost bn (.vOpaque ByteArray.empty)
                                    refine ⟨anf.addBinding bn (.vOpaque ByteArray.empty),
                                      { stk with stack := rest1 },
                                      by rw [evalValuePS_deserializeState]; simp [lookupRef_of_lookupBinding hLp hShp, ANF.Eval.Value.asBytes?, hStateEq, hDec, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                      by simpa [s1, s2, s3, stk1, rest1, List.append_assoc] using hRun,
                                      by simpa [Lower.loadRefLive, c] using hInvFinal⟩
                    | some _ =>
                        simp only [hCp0] at hChk ⊢
                        cases uc with
                        | false => simp at hChk
                        | true =>
                            simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                            cases hCp1 : (Lower.loadRefLive st.sm pre idx lu outerProt).2.depth? "_codePart" with
                            | none => simp [hCp1] at hChk
                            | some dCp =>
                                simp only [hCp1] at hChk
                                by_cases hCpTag : ((bringToTopSTags st.tags d (!Lower.listContains outerProt pre && Lower.isLastUse lu pre idx))[dCp]? == some .codePart) = true
                                · simp only [hCpTag, ↓reduceIte, Option.some.injEq] at hChk
                                  subst hChk
                                  have hCpTagEq : (bringToTopSTags st.tags d (!Lower.listContains outerProt pre && Lower.isLastUse lu pre idx))[dCp]? = some .codePart :=
                                    beq_iff_eq.mp hCpTag
                                  let s1 : List StackOp := [.push (.bigint 104), .opcode "OP_SPLIT", .nip]
                                  let s2 : List StackOp := [.opcode "OP_SIZE", .push (.bigint 44), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]
                                  let s3 : List StackOp := [.opcode "OP_SIZE", .push (.bigint 8), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]
                                  let sm1 := (Lower.loadRefLive st.sm pre idx lu outerProt).2
                                  let sCode : List StackOp :=
                                    Lower.loadRef sm1 "_codePart" ++
                                      [.opcode "OP_SIZE", .nip, .pushCodesepIndex, .opcode "OP_SUB", .opcode "OP_SPLIT", .nip]
                                  have hPreNoIf : noFlatIfTokens ((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ s1 ++ s2 ++ s3) = true := by
                                    simp only [s1, s2, s3, noFlatIfTokens_append, noFlatIfTokens_loadRefLive]; simp [noFlatIfTokens]
                                  have hCodeNoIf : noFlatIfTokens sCode = true := by
                                    dsimp only [sCode, sm1]
                                    rw [noFlatIfTokens_append, noFlatIfTokens_loadRef_of_some hCp1]; simp [noFlatIfTokens]
                                  have hStruct :
                                      structureFlatIfs
                                        ((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ s1 ++ s2 ++ s3 ++
                                          Lower.varintStripOps ++ sCode ++ Lower.deserializeVarFields (p0 :: ps)) =
                                      some (((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ s1 ++ s2 ++ s3) ++
                                        varintStripOpsStruct ++ sCode ++ deserializeVarFieldsStruct (p0 :: ps)) :=
                                    structureFlatIfs_append
                                      (structureFlatIfs_append
                                        (structureFlatIfs_append
                                          (structureFlatIfs_of_noFlatIfTokens hPreNoIf)
                                          structureFlatIfs_varintStripOps)
                                        (structureFlatIfs_of_noFlatIfTokens hCodeNoIf))
                                      (structureFlatIfs_deserializeVarFields (p0 :: ps))
                                  refine ⟨rfl, rfl, _, hStruct, ?_⟩
                                  obtain ⟨pv, hLp, hShp, hMp⟩ := hInv.tBind pre .tBytes hTy
                                  cases pv with
                                  | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMp
                                  | vBytes preBs =>
                                      let c := !Lower.listContains outerProt pre && Lower.isLastUse lu pre idx
                                      have hLoad := runOps_loadBind c hInv.stkInv hD hTagEq hLp
                                      let rest1 := if c then stk.stack.eraseIdx d else stk.stack
                                      let stk1 : StackState := { stk with stack := .vBytes preBs :: rest1 }
                                      have hCpNe0 : dCp ≠ 0 := by
                                        intro h0; subst h0
                                        simp [bringToTopSTags, hTagEq] at hCpTagEq
                                      have hPickCode : ∀ (sc : ByteArray),
                                          runOps (Lower.loadRef sm1 "_codePart") { stk1 with stack := .vBytes sc :: rest1 } =
                                            .ok { stk1 with stack := .vBytes cp :: .vBytes sc :: rest1 } :=
                                        runOps_loadRef_codePart
                                          (by simpa [sm1, Lower.loadRefLive, c, stk1, rest1] using hLoad.2.2)
                                          hCp1 (by simpa [c] using hCpTagEq) hCpNe0 rfl
                                      have hBody := runOps_deserializeVarStateBody sm1 props (.vBytes preBs) preBs cp rest1 stk1
                                        (by rw [hSP]; simp) rfl rfl hPickCode
                                      have hOpsGroup :
                                          (((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ s1 ++ s2 ++ s3) ++
                                            varintStripOpsStruct ++ sCode ++ deserializeVarFieldsStruct (p0 :: ps)) =
                                          (Lower.loadRefLive st.sm pre idx lu outerProt).1 ++
                                            (s1 ++ s2 ++ s3 ++ varintStripOpsStruct ++ sCode ++ deserializeVarFieldsStruct (p0 :: ps)) := by
                                        simp [List.append_assoc]
                                      rw [hOpsGroup, runOps_append]
                                      unfold Lower.loadRefLive
                                      rw [show (!Lower.listContains outerProt pre && Lower.isLastUse lu pre idx) = c from rfl, hLoad.1]; dsimp only
                                      have hStateEq : ANF.Eval.deserializeStateChecked props true cp preBs =
                                          ANF.Eval.deserializeVarStateChecked props true cp preBs := by
                                        unfold ANF.Eval.deserializeStateChecked
                                        simp only [hSP, hAF, Bool.false_eq_true, ↓reduceIte]
                                      have hDFEq : deserializeVarFieldsStruct (p0 :: ps) =
                                          deserializeVarFieldsStruct (props.filter (fun p => !p.readonly)) := by
                                        rw [hSP]
                                      cases hDec : ANF.Eval.deserializeVarStateChecked props true cp preBs with
                                      | error e =>
                                          simp only [hDec] at hBody
                                          obtain ⟨eStk, hErr⟩ := hBody
                                          right
                                          refine ⟨e, eStk, ?_, ?_⟩
                                          · rw [evalValuePS_deserializeState]
                                            simp [lookupRef_of_lookupBinding hLp hShp, ANF.Eval.Value.asBytes?, hStateEq, hDec, Bind.bind, Except.bind]
                                          · simpa [s1, s2, s3, sCode, hDFEq, stk1, rest1, List.append_assoc] using hErr
                                      | ok decoded =>
                                          simp only [hDec] at hBody
                                          left
                                          have hPop := statefulInv_popN hLoad.2.2 1
                                          have hInvPost : SStateInv props cp γP st.γProp
                                              ((Lower.loadRefLive st.sm pre idx lu outerProt).2.popN 1)
                                              ((bringToTopSTags st.tags d c).drop 1)
                                              st.untouched st.γB anf { stk with stack := rest1 } :=
                                            ⟨by simpa [rest1] using hPop, hInv.altEmpty, hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
                                          have hSplitDec : ∃ stateBytes, ANF.Eval.splitVarStateFields (p0 :: ps) stateBytes = .ok decoded := by
                                            unfold ANF.Eval.deserializeVarStateChecked at hDec
                                            simp only [hSP, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hDec
                                            split at hDec
                                            · simp at hDec
                                            · cases hSV : ANF.Eval.stripVarIntChecked (preBs.extract 104 (preBs.size - 52)) with
                                              | error _ => simp [hSV] at hDec
                                              | ok sc =>
                                                  simp only [hSV] at hDec
                                                  split at hDec
                                                  · simp at hDec
                                                  · exact ⟨_, hDec⟩
                                          obtain ⟨stateBytes, hSD⟩ := hSplitDec
                                          have hNotRO : ∀ p ∈ p0 :: ps, ∀ q ∈ props, q.readonly = true → q.name ≠ p.name := by
                                            rw [← hSP]; exact stateProps_not_readonly_name_ne hDistProps
                                          have hInvDec := setProp_splitVarStateFields_inv (p0 :: ps) stateBytes decoded
                                            ((Lower.loadRefLive st.sm pre idx lu outerProt).2.popN 1)
                                            ((bringToTopSTags st.tags d c).drop 1)
                                            st.untouched st.γB st.γProp anf { stk with stack := rest1 } rest1
                                            hNotRO hSD rfl hInvPost
                                          have hInvFinal := sStateInv_addBinding_untyped_noPush hInvDec bn (.vOpaque ByteArray.empty)
                                          refine ⟨(decoded.foldl (fun s kv => s.setProp kv.1 kv.2) anf).addBinding bn (.vOpaque ByteArray.empty),
                                            { stk with stack := (decoded.map Prod.snd).reverse ++ rest1 },
                                            by rw [evalValuePS_deserializeState]; simp [lookupRef_of_lookupBinding hLp hShp, ANF.Eval.Value.asBytes?, hStateEq, hDec, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                            by simpa [s1, s2, s3, sCode, hDFEq, stk1, rest1, List.append_assoc] using hBody.2,
                                            by simpa [Lower.loadRefLive, c] using hInvFinal⟩
                                · simp [hCpTag] at hChk
              · simp [hTag] at hChk

private theorem getLast?_of_reverse_cons {α : Type} {xs : List α} {x : α} {rest : List α}
    (h : xs.reverse = x :: rest) : xs.getLast? = some x := by
  have hRev : xs = rest.reverse ++ [x] := by
    have := congrArg List.reverse h
    simpa using this
  rw [hRev]
  clear h hRev
  induction rest.reverse with
  | nil => rfl
  | cons a as ih =>
      cases as with
      | nil => rfl
      | cons b bs => simpa [List.cons_append] using ih

private theorem evalValuePS_loop (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel : Nat) (methods : List ANFMethod) (s : ANF.Eval.State)
    (count : Nat) (body : List ANFBinding) (iterVar : String) (start step : Int) :
    ANF.Eval.evalValuePSFuel props uc cp fuel methods s (.loop count body iterVar start step) =
      (do let s' ← ANF.Eval.runLoopPSFuel props uc cp fuel methods iterVar body count s start step
          return (.vBool true, s')) := by
  unfold ANF.Eval.evalValuePSFuel; rfl

private theorem evalValuePS_methodCall (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (fuel' : Nat) (methods : List ANFMethod) (s : ANF.Eval.State)
    (obj method : String) (args : List String) :
    ANF.Eval.evalValuePSFuel props uc cp (fuel' + 1) methods s (.methodCall obj method args) =
      (match ANF.Eval.lookupMethod methods method with
       | none => .error (.unsupported s!"method_call: unresolved method {method}")
       | some m => do
           let paramNames := m.params.map (·.name)
           let boundParams ← ANF.Eval.bindCallArgs s args paramNames
           let addedPreProp : Bool :=
             !(props.any (·.name == "txPreimage")) && (s.lookupParam "txPreimage").isSome
           let calleeProps : List (String × Value) :=
             if !(props.any (·.name == "txPreimage")) then
               match s.lookupParam "txPreimage" with
               | some preV => ("txPreimage", preV) :: s.props
               | none => s.props
             else s.props
           let calleeState : ANF.Eval.State :=
             { params := boundParams, props := calleeProps, outputs := s.outputs, txCtx := s.txCtx }
           let calleeOut ← ANF.Eval.evalBindingsPSFuel props uc cp fuel' methods calleeState m.body
           let outProps : List (String × Value) :=
             if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
           let sRet : ANF.Eval.State := { s with props := outProps, outputs := calleeOut.outputs }
           match m.body.getLast? with
           | some b =>
               match calleeOut.lookupBinding b.name with
               | some val => return (val, sRet)
               | none => .error (.unsupported s!"method_call: last binding {b.name} not found in callee {method}")
           | none => .error (.unsupported s!"method_call: empty callee body {method}")) := by
  unfold ANF.Eval.evalValuePSFuel; rfl

private theorem noPreProp_of_zip_all {sm : StackMap} {tags : List STag}
    (hLen : tags.length = sm.length)
    (hAll : (List.zip sm tags).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) = true) :
    ∀ (i : Nat), sm[i]? = some (some "txPreimage") → tags[i]? ≠ some STag.prop := by
  intro i hSm hTg
  have hLtSm : i < sm.length := (List.getElem?_eq_some_iff.mp hSm).1
  have hLtZ : i < (List.zip sm tags).length := by simp [hLen]; exact hLtSm
  have hAtZ : (List.zip sm tags)[i]'hLtZ = (some "txPreimage", STag.prop) := by
    have h1 : (List.zip sm tags)[i]'hLtZ = (sm[i]'hLtSm, tags[i]'(by omega)) := List.getElem_zip
    have hS : sm[i]'hLtSm = some "txPreimage" := Option.some.inj (by rw [← List.getElem?_eq_getElem hLtSm, hSm])
    have hT : tags[i]'(by omega) = STag.prop := Option.some.inj (by rw [← List.getElem?_eq_getElem (by omega), hTg])
    simp [h1, hS, hT]
  have hMem : (some "txPreimage", STag.prop) ∈ List.zip sm tags := hAtZ ▸ List.getElem_mem hLtZ
  have hP := List.all_eq_true.mp hAll _ hMem
  simp at hP

private theorem sStateInv_congr_sm_tags {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)} {sm1 sm2 : StackMap} {tags1 tags2 : List STag}
    {untouched : List String} {γB : List (String × ValType)} {anf : ANF.Eval.State} {stk : StackState}
    (hSm : sm1 = sm2) (hTg : tags1 = tags2)
    (h : SStateInv props cp γP γProp sm1 tags1 untouched γB anf stk) :
    SStateInv props cp γP γProp sm2 tags2 untouched γB anf stk := by
  subst hSm; subst hTg; exact h

set_option maxHeartbeats 400000 in
/-- Factored-out simulation theorem for stateful private `.methodCall` bindings,
parameterized on the inductive `hBodySim` and `hBodyStruct` results for `m.body`. -/
private theorem sim_statefulMethodCall_post
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (cp : ByteArray) (γP : List (String × ValType))
    (budget' idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (inInlinedHelper : Bool) (declaredArm : Option Lower.DeclaredArm)
    (st st' stCalleeOut : SCheckState)
    (anf : ANF.Eval.State) (stk : StackState)
    (bn obj method : String) (args : List String)
    (m : ANFMethod) (ΓC : List (String × ValType))
    (lastB : ANFBinding) (revRest : List ANFBinding)
    (smPostObj pushedPh smOuter smMut smTail : StackMap)
    (tagsPostObj tagsOuter tagsMut tagsTail : List STag)
    (bodyOpsS : List StackOp) (h' : Nat) (retTy : ValType)
    (hFind : Lower.lookupMethod progMethods method = some m)
    (hPriv : m.isPublic = false)
    (hDistC : distinctNamesH (m.params.map (·.name)) = true)
    (hRawNil : Lower.collectRawSlots m.body = [])
    (hNoSurplus : ¬(args.length > m.params.length))
    (hΓC : initialParamTypes? m.params = some ΓC)
    (hRev : m.body.reverse = lastB :: revRest)
    (hObj : (match st.sm.depth? obj with
             | none => some (st.sm, st.tags)
             | some dObj => if st.tags[dObj]? == some .dead then some (st.sm.eraseIdx dObj, st.tags.eraseIdx dObj) else none) =
            some (smPostObj, tagsPostObj))
    (hArgs : checkSMethodCallArgs idx lu outerProt args st.γB args (ΓC.map (fun q => (q.1 ++ "#@arg", q.2))) [] smPostObj tagsPostObj =
            some (pushedPh, smOuter, tagsOuter))
    (hSplit : splitMutPrefix smOuter tagsOuter = ((smMut, tagsMut), (smTail, tagsTail)))
    (hNoPreCallee : (!(m.params.any (·.name == "txPreimage"))) = true)
    (hExpOk : ((lookupType γP "txPreimage").isNone = true ∨ lookupType γP "txPreimage" = some .tBytes) ∧
              (((!(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)) = false) ∨
               (List.zip smOuter tagsOuter).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) = true))
    (hHideOk :
      let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
      let smArgs := (pushedSm ++ smMut) ++ smTail
      let smHidden := (Lower.hideCallerSlots progMethods props m args.length smArgs).1
      let smOuterHidden := smHidden.drop pushedSm.length
      let exposePre : Bool :=
        !(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)
      smOuterHidden.take smMut.length = smMut ∧
      (List.zip (List.zip smTail (smOuterHidden.drop smMut.length)) tagsTail).all (fun p =>
        p.1.1 == p.1.2 || p.2 == .bind || p.2 == .dead ||
        (p.2 == .param && !(exposePre && (p.1.1 == some "txPreimage")))) = true)
    (hSmBody :
      let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
      let smArgs := (pushedSm ++ smMut) ++ smTail
      let smHidden := (Lower.hideCallerSlots progMethods props m args.length smArgs).1
      let helperProt := (Lower.helperOuterReads progMethods props m).filter fun n =>
        match Lower.lastUsesLookup lu n with
        | some luIdx => luIdx > idx && (smHidden.depth? n).isSome
        | none       => false
      let bodyOuterProt := if helperProt.isEmpty then outerProt else outerProt ++ helperProt
      (Lower.lowerBindingsP progMethods props budget' 0
        (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
        bodyOuterProt (m.body.map (·.name)) (constInts ++ Lower.collectConstInts m.body)
        smHidden m.body [] insideBranch (arrayElems ++ Lower.arrayElemsOf m.body)
        (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else [])
        true none false).2 = stCalleeOut.sm)
    (hStructB :
      let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
      let smArgs := (pushedSm ++ smMut) ++ smTail
      let smHidden := (Lower.hideCallerSlots progMethods props m args.length smArgs).1
      let helperProt := (Lower.helperOuterReads progMethods props m).filter fun n =>
        match Lower.lastUsesLookup lu n with
        | some luIdx => luIdx > idx && (smHidden.depth? n).isSome
        | none       => false
      let bodyOuterProt := if helperProt.isEmpty then outerProt else outerProt ++ helperProt
      structureFlatIfs (Lower.lowerBindingsP progMethods props budget' 0
        (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
        bodyOuterProt (m.body.map (·.name)) (constInts ++ Lower.collectConstInts m.body)
        smHidden m.body [] insideBranch (arrayElems ++ Lower.arrayElemsOf m.body)
        (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else [])
        true none false).1 = some bodyOpsS)
    (hDep : opsDepthSafe bodyOpsS ((ΓC.map (fun q => some q.1)).reverse.length + smMut.length) = some h')
    (hLastTy : lookupType stCalleeOut.γB lastB.name = some retTy)
    (hTailSm :
      let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
      let smArgs := (pushedSm ++ smMut) ++ smTail
      let smHidden := (Lower.hideCallerSlots progMethods props m args.length smArgs).1
      stCalleeOut.sm.drop h' = (smHidden.drop pushedSm.length).drop smMut.length)
    (hTailTags : stCalleeOut.tags.drop h' = calleeTailTags (!(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)) smTail tagsTail)
    (hFinalTailSm :
      let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
      let smArgs := (pushedSm ++ smMut) ++ smTail
      let hideRes := Lower.hideCallerSlots progMethods props m args.length smArgs
      let rTop : Bool := match stCalleeOut.sm with | some topName :: _ => topName == lastB.name | _ => false
      let smRes := Lower.renameHelperResidue m.name hideRes.2.1 rTop stCalleeOut.sm
      let smBound := if rTop then match smRes with | _ :: rest => some bn :: rest | [] => [] else smRes
      let smFinal := Lower.unhideCallerSlots hideRes.2.2 smBound
      smFinal.drop h' = smTail ∧
      (List.zip (List.zip (stCalleeOut.sm.take h') (smFinal.take h')) (stCalleeOut.tags.take h')).all (fun p =>
        p.1.1 == p.1.2 || (p.2 != .prop && p.2 != .codePart)) = true)
    (hPropSafe : bindingsNoPropWriteFuel progMethods budget' m.body = true ∨ tagsTail.all (· != .prop) = true)
    (hPreOutOk : (!(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)) = true →
      (List.zip (stCalleeOut.sm.take h') (stCalleeOut.tags.take h')).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) = true ∧
      (List.zip smTail tagsTail).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) = true)
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk)
    (hPreNone : ((!props.any (·.name == "txPreimage")) = true) → lookupType γP "txPreimage" = none → anf.lookupParam "txPreimage" = none)
    (hBodySim : ∀ anfC stkC,
      let exposePre := !(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)
      let γPropCallee := if exposePre then ("txPreimage", .tBytes) :: st.γProp else st.γProp
      let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
      let smArgs := (pushedSm ++ smMut) ++ smTail
      let smHidden := (Lower.hideCallerSlots progMethods props m args.length smArgs).1
      SStateInv props cp ΓC γPropCallee
        smHidden
        ((List.replicate pushedSm.length .param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail)
        st.untouched [] anfC stkC →
      (((!props.any (·.name == "txPreimage")) = true) → lookupType ΓC "txPreimage" = none → anfC.lookupParam "txPreimage" = none) →
      SimResultS props cp ΓC stCalleeOut
        (ANF.Eval.evalBindingsPSFuel props uc cp budget' progMethods anfC m.body)
        (runOps bodyOpsS stkC))
    (hOutCase :
      let exposePre := !(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)
      let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
      let smArgs := (pushedSm ++ smMut) ++ smTail
      let hideRes := Lower.hideCallerSlots progMethods props m args.length smArgs
      checkStatefulMethodCallOut st bn m lastB.name tagsTail exposePre hideRes.2.1 hideRes.2.2 stCalleeOut h' retTy = some st') :
    let res := Lower.lowerValueP progMethods props (budget' + 1) idx lu outerProt st.localBindings
      constInts st.sm bn (.methodCall obj method args) [] insideBranch arrayElems [] inInlinedHelper declaredArm
    res.2.1 = st'.sm ∧
    res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
      SimResultS props cp γP st'
        (do let (v, s') ← ANF.Eval.evalValuePSFuel props uc cp (budget' + 1) progMethods anf (.methodCall obj method args)
            return s'.addBinding bn v)
        (runOps opsS stk) := by
  let exposePre : Bool := !(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)
  let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
  let smArgs := (pushedSm ++ smMut) ++ smTail
  let hideRes := Lower.hideCallerSlots progMethods props m args.length smArgs
  let smHidden := hideRes.1
  let hiddenNames := hideRes.2.1
  let hideSuffix := hideRes.2.2
  let smOuterHidden := smHidden.drop pushedSm.length
  let smTailHidden := smOuterHidden.drop smMut.length
  let helperProt := (Lower.helperOuterReads progMethods props m).filter fun n =>
    match Lower.lastUsesLookup lu n with
    | some luIdx => luIdx > idx && (smHidden.depth? n).isSome
    | none       => false
  let bodyOuterProt := if helperProt.isEmpty then outerProt else outerProt ++ helperProt
  let rTop : Bool := smResultOnTop stCalleeOut.sm lastB.name
  let smRes := Lower.renameHelperResidue m.name hiddenNames rTop stCalleeOut.sm
  let smBound : StackMap := if rTop then match smRes with | _ :: rest => some bn :: rest | [] => [] else smRes
  let smFinal : StackMap := Lower.unhideCallerSlots hideSuffix smBound
  -- Step 1: obj drop execution
  let objDropOps : List StackOp :=
    match st.sm.depth? obj with
    | some _ => (Lower.bringToTop st.sm obj true).1 ++ [StackOp.drop]
    | none => []
  have hObjExec : ∃ stkPostObj,
      (match st.sm.depth? obj with
       | some _ => let (toTop, sm1) := Lower.bringToTop st.sm obj true; (toTop ++ [StackOp.drop], sm1.popN 1)
       | none => ([], st.sm)) = (objDropOps, smPostObj) ∧
      runOps objDropOps stk = .ok stkPostObj ∧
      stkPostObj.altstack = stk.altstack ∧
      StatefulInv cp smPostObj tagsPostObj anf stkPostObj := by
    cases hDO : st.sm.depth? obj with
    | none =>
        simp only [hDO, Option.some.injEq, Prod.mk.injEq] at hObj
        obtain ⟨rfl, rfl⟩ := hObj
        exact ⟨stk, by simp [objDropOps, hDO], by simp [objDropOps, hDO, runOps], rfl, hInv.stkInv⟩
    | some dObj =>
        simp only [hDO] at hObj
        split at hObj
        · simp only [Option.some.injEq, Prod.mk.injEq] at hObj
          obtain ⟨rfl, rfl⟩ := hObj
          have hDrop := runOps_bringToTop_consume_drop hInv.stkInv hDO
          exact ⟨{ stk with stack := stk.stack.eraseIdx dObj },
            by simp only [objDropOps, hDO, hDrop.1],
            by simpa [objDropOps, hDO] using hDrop.2.1, rfl, hDrop.2.2⟩
        · simp at hObj
  obtain ⟨stkPostObj, hObjPairEq, hRunObj, hAltObj, hPostObjInv⟩ := hObjExec
  -- Step 2: argument loading (with placeholder names)
  have hEqNames : m.params.map (·.name) = ΓC.map Prod.fst := initialParamTypes?_names_eq m.params ΓC hΓC
  let ΓCPlaceholder := ΓC.map (fun q => (q.1 ++ "#@arg", q.2))
  have hPhNames : ΓCPlaceholder.map Prod.fst = (m.params.map (·.name)).map (· ++ "#@arg") := by
    rw [hEqNames]; simp [ΓCPlaceholder, List.map_map]
  have hArgsRun := runOps_loadAndBindArgsS idx lu outerProt args cp st.γB anf hInv.tBind
    args ΓCPlaceholder [] smPostObj tagsPostObj [] stkPostObj.stack pushedPh smOuter tagsOuter stkPostObj
    rfl rfl (by cases stkPostObj; exact hPostObjInv) hArgs
  obtain ⟨hArgsSm0, hPushPhEq, argVals, outerVals, hBindArgsPh, hArgLen, hArgMatchPh, hRunArgs, hOuterInv⟩ := hArgsRun
  simp only [List.nil_append, List.append_nil] at hArgsSm0 hPushPhEq hRunArgs
  have hSpA := splitMutPrefix_append smOuter tagsOuter
  rw [hSplit] at hSpA
  obtain ⟨hSmOutEq, hTagsOutEq, hMutLen⟩ := hSpA
  have hArgsLenGC : args.length = ΓC.length := by
    have h1 := checkSMethodCallArgs_length_s idx lu outerProt args st.γB args ΓCPlaceholder [] smPostObj tagsPostObj pushedPh smOuter tagsOuter hArgs
    simpa [ΓCPlaceholder] using h1
  have hArgLenC : argVals.length = ΓC.length := by omega
  have hPushPhLen : pushedPh.length = ΓC.length := by rw [hPushPhEq]; simp [ΓCPlaceholder]
  have hTakeAll : (m.params.map (·.name)).take args.length = ΓC.map Prod.fst := by
    rw [hEqNames, List.take_of_length_le (by simp [hArgsLenGC])]
  have hSmArgsEq :
      Lower.renameTopPrefix ((m.params.map (·.name)).take args.length).reverse
        (Lower.loadAndBindArgsLive idx lu outerProt args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).2 =
      smArgs := by
    rw [← hPhNames, hArgsSm0, hTakeAll, renameTopPrefix_append_s _ pushedPh smOuter (by simp [hPushPhLen])]
    simp [smArgs, pushedSm, ← hSmOutEq, List.map_reverse, List.append_assoc]
  have hBindArgs : ANF.Eval.bindCallArgs anf args (ΓC.map Prod.fst) = .ok (List.zip (ΓC.map Prod.fst) argVals) :=
    bindCallArgs_rename_zip_s anf args (ΓCPlaceholder.map Prod.fst) (ΓC.map Prod.fst) argVals
      (by simp [ΓCPlaceholder, hArgsLenGC]) (by simp [ΓCPlaceholder]) hBindArgsPh
  have hArgMatch : ∀ (i : Nat) (pn : String) (pt : ValType) (v : Value),
      ΓC[i]? = some (pn, pt) → argVals[i]? = some v → valMatchesType v pt := by
    intro i pn pt v hG hV
    have hGPh : ΓCPlaceholder[i]? = some (pn ++ "#@arg", pt) := by
      simp [ΓCPlaceholder, hG]
    exact hArgMatchPh i (pn ++ "#@arg") pt v hGPh hV
  -- Step 3: build callee entry invariant (and transfer smArgs -> smHidden via statefulInv_rename_dead)
  have hDistGC : distinctNamesH (ΓC.map Prod.fst) = true := by rw [← hEqNames]; exact hDistC
  have hPreTy : exposePre = true → lookupType γP "txPreimage" = some .tBytes := by
    intro hEx; simp only [exposePre, Bool.and_eq_true, beq_iff_eq] at hEx; exact hEx.2
  have hExDef : exposePre = (!(props.any (·.name == "txPreimage")) && (anf.lookupParam "txPreimage").isSome) := by
    cases hA : !(props.any (·.name == "txPreimage")) with
    | false => simp [exposePre, hA]
    | true =>
        rcases hExpOk.1 with hNone | hBytes
        · have hN : lookupType γP "txPreimage" = none := Option.isNone_iff_eq_none.mp hNone
          have hLP : anf.lookupParam "txPreimage" = none := hPreNone hA hN
          simp [exposePre, hA, hN, hLP]
        · obtain ⟨preV, hLP, _⟩ := hInv.tParam "txPreimage" .tBytes hBytes
          simp [exposePre, hA, hBytes, hLP]
  have hNoPreOuter : exposePre = true → ∀ (i : Nat), smOuter[i]? = some (some "txPreimage") → tagsOuter[i]? ≠ some STag.prop := by
    intro hEx; rcases hExpOk.2 with hF | hT
    · exact absurd (hF.symm.trans hEx) (by decide)
    · exact noPreProp_of_zip_all hOuterInv.tagsLenEq hT
  have hCalleeInInv := sStateInv_enterCallee (props := props) (cp := cp) (γP := γP) (γProp := st.γProp)
    (exposePre := exposePre) hExDef hPreTy hNoPreOuter hSplit hOuterInv
    hInv.propsInv hInv.tParam hInv.tProp (by rw [hAltObj, hInv.altEmpty])
    hDistGC hArgLenC hArgMatch
  let calleeProps : List (String × Value) :=
    if !(props.any (·.name == "txPreimage")) then
      match anf.lookupParam "txPreimage" with
      | some preV => ("txPreimage", preV) :: anf.props
      | none => anf.props
    else anf.props
  let calleeState : ANF.Eval.State :=
    { params := List.zip (ΓC.map Prod.fst) argVals, props := calleeProps, outputs := anf.outputs, txCtx := anf.txCtx }
  let stkArgs : StackState := { stkPostObj with stack := argVals.reverse ++ outerVals }
  have hHideSplit : smHidden = pushedSm ++ smOuterHidden ∧ smOuterHidden.length = smOuter.length := by
    have hSp := hideCallerSlots_split_s progMethods props m pushedSm smOuter
    have hPushedLen : pushedSm.length = args.length := by simp [pushedSm, hArgsLenGC]
    simpa [smHidden, hideRes, smArgs, smOuterHidden, hPushedLen, ← hSmOutEq, List.append_assoc] using hSp
  have hSmOuterHiddenEq : smOuterHidden = smMut ++ smTailHidden := by
    have h1 : smOuterHidden.take smMut.length = smMut := hHideOk.1
    rw [← h1, List.take_append_drop]
  have hSmHiddenEq : smHidden = (pushedSm ++ smMut) ++ smTailHidden := by
    rw [hHideSplit.1, hSmOuterHiddenEq, List.append_assoc]
  have hTailHiddenLen : smTailHidden.length = smTail.length := by
    have h1 := hHideSplit.2
    rw [← hSmOutEq, List.length_append] at h1
    simp [smTailHidden]; omega
  have hCalleeInInvArgs :
      SStateInv props cp ΓC (if exposePre then ("txPreimage", .tBytes) :: st.γProp else st.γProp)
        ((pushedSm ++ smMut) ++ smTail)
        ((List.replicate pushedSm.length .param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail)
        st.untouched [] calleeState stkArgs := by
    simpa [pushedSm, calleeState, calleeProps, stkArgs] using hCalleeInInv
  have hCalleeInInv' :
      SStateInv props cp ΓC (if exposePre then ("txPreimage", .tBytes) :: st.γProp else st.γProp)
        smHidden
        ((List.replicate pushedSm.length .param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail)
        st.untouched [] calleeState stkArgs := by
    refine ⟨statefulInv_rename_dead hCalleeInInvArgs.stkInv (by rw [hSmHiddenEq]; simp [hTailHiddenLen]) ?_,
      hCalleeInInvArgs.altEmpty, hCalleeInInvArgs.propsInv, hCalleeInInvArgs.tBind,
      hCalleeInInvArgs.tParam, hCalleeInInvArgs.tProp⟩
    intro i hNeDead
    rw [hSmHiddenEq]
    by_cases hLt : i < (pushedSm ++ smMut).length
    · rw [List.getElem?_append_left hLt, List.getElem?_append_left hLt]
    · have hGe : (pushedSm ++ smMut).length ≤ i := by omega
      rw [List.getElem?_append_right hGe, List.getElem?_append_right hGe]
      let j := i - (pushedSm ++ smMut).length
      have hTailTagLen : tagsTail.length = smTail.length := by
        have := hOuterInv.tagsLenEq; rw [← hSmOutEq, ← hTagsOutEq] at this
        simp only [List.length_append] at this; omega
      by_cases hJ : j < smTail.length
      · have hX : smTail[j]? = some (smTail[j]'hJ) := List.getElem?_eq_getElem hJ
        have hJ2 : j < smTailHidden.length := by omega
        have hY : smTailHidden[j]? = some (smTailHidden[j]'hJ2) := List.getElem?_eq_getElem hJ2
        have hJ3 : j < tagsTail.length := by omega
        have hZ : tagsTail[j]? = some (tagsTail[j]'hJ3) := List.getElem?_eq_getElem hJ3
        have hP := zip3_all_getElem? hHideOk.2 hX hY hZ
        have hTagAtI : ((List.replicate pushedSm.length STag.param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail)[i]? =
            (calleeTailTags exposePre smTail tagsTail)[j]? := by
          rw [List.getElem?_append_right (by simp only [List.length_append, List.length_replicate, hMutLen] at hGe ⊢; omega)]
          have : i - (pushedSm.length + tagsMut.length) = j := by simp [j, hMutLen]
          simp [this]
        have hCT : ∀ (sm0 : StackMap) (tg0 : List STag) (k : Nat), tg0.length = sm0.length → k < sm0.length →
            (tg0[k]? = some .bind ∨ tg0[k]? = some .dead ∨
             (tg0[k]? = some .param ∧ (exposePre && (sm0[k]? == some (some "txPreimage"))) = false)) →
            (calleeTailTags exposePre sm0 tg0)[k]? = some .dead := by
          intro sm0; induction sm0 with
          | nil => intro _ _ _ hk _; simp at hk
          | cons s sr ih =>
              intro tg0 k hL hk hBD
              cases tg0 with
              | nil => simp at hL
              | cons t tr =>
                  cases k with
                  | zero =>
                      rcases hBD with h1 | h1 | ⟨h1, h2⟩
                      · simp only [List.getElem?_cons_zero, Option.some.injEq] at h1; subst h1; rfl
                      · simp only [List.getElem?_cons_zero, Option.some.injEq] at h1; subst h1; rfl
                      · simp only [List.getElem?_cons_zero, Option.some.injEq] at h1; subst h1
                        simp only [List.getElem?_cons_zero, Option.some_beq_some] at h2
                        simp only [calleeTailTags, List.getElem?_cons_zero, h2, Bool.false_eq_true, ↓reduceIte]
                  | succ k' => exact ih tr k' (Nat.succ.inj hL) (Nat.lt_of_succ_lt_succ hk) hBD
        have hNotBD : tagsTail[j]'hJ3 ≠ .bind ∧ tagsTail[j]'hJ3 ≠ .dead ∧
            ((tagsTail[j]'hJ3 == .param) && !(exposePre && (smTail[j]'hJ == some "txPreimage"))) = false := by
          refine ⟨?_, ?_, ?_⟩
          · intro hEq; rw [hTagAtI] at hNeDead
            exact hNeDead (hCT smTail tagsTail j hTailTagLen hJ (Or.inl (by rw [hZ, hEq])))
          · intro hEq; rw [hTagAtI] at hNeDead
            exact hNeDead (hCT smTail tagsTail j hTailTagLen hJ (Or.inr (Or.inl (by rw [hZ, hEq]))))
          · cases hPm : (tagsTail[j]'hJ3 == .param) with
            | false => rfl
            | true =>
                cases hEx : (exposePre && (smTail[j]'hJ == some "txPreimage")) with
                | true => rfl
                | false =>
                    exfalso
                    have hEqP : tagsTail[j]'hJ3 = .param := beq_iff_eq.mp hPm
                    have hEx' : (exposePre && (smTail[j]? == some (some "txPreimage"))) = false := by
                      rw [hX]; simpa using hEx
                    rw [hTagAtI] at hNeDead
                    exact hNeDead (hCT smTail tagsTail j hTailTagLen hJ (Or.inr (Or.inr ⟨by rw [hZ, hEqP], hEx'⟩)))
        have hB1 : (tagsTail[j]'hJ3 == .bind) = false := beq_false_of_ne hNotBD.1
        have hB2 : (tagsTail[j]'hJ3 == .dead) = false := beq_false_of_ne hNotBD.2.1
        have hB3 := hNotBD.2.2
        dsimp only [exposePre] at hB3
        simp only [hB1, hB2, hB3, Bool.or_false, beq_iff_eq] at hP
        rw [hX, hY, hP]
      · rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by omega)]
  -- Step 4: structure & lowering rewrite via `lowerValueP_methodCall_some_stateful_eq`
  let bodyRes := Lower.lowerBindingsP progMethods props budget' 0
    (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
    bodyOuterProt (m.body.map (·.name)) (constInts ++ Lower.collectConstInts m.body)
    smHidden m.body [] insideBranch (arrayElems ++ Lower.arrayElemsOf m.body)
    (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else [])
    true none false
  have hBodyPair :
      Lower.lowerBindingsP progMethods props budget' 0
        (Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body))
        bodyOuterProt (m.body.map (·.name)) (constInts ++ Lower.collectConstInts m.body)
        smHidden m.body ([] ++ Lower.collectRawSlots m.body) insideBranch
        (arrayElems ++ Lower.arrayElemsOf m.body)
        (if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else [])
        true none false = (bodyRes.1, stCalleeOut.sm) := by
    rw [hRawNil, List.nil_append]
    exact Prod.ext rfl hSmBody
  have hRTopDef : helperResultOnTopS m.body.reverse stCalleeOut.sm = rTop := by
    rcases lastB with ⟨lastName, _, _⟩
    dsimp only [rTop]; unfold helperResultOnTopS smResultOnTop
    rw [hRev]
    cases stCalleeOut.sm with | nil => rfl | cons s _ => cases s <;> rfl
  rw [lowerValueP_methodCall_some_stateful_eq progMethods props budget' idx lu outerProt
    st.localBindings constInts st.sm bn obj method args [] insideBranch arrayElems m
    hFind hPriv hNoSurplus [] inInlinedHelper declaredArm
    objDropOps smPostObj smArgs smHidden hiddenNames hideSuffix
    bodyOuterProt bodyRes.1 stCalleeOut.sm rTop
    hObjPairEq hSmArgsEq rfl rfl hBodyPair hRTopDef]
  let argLoadOps := (Lower.loadAndBindArgsLive idx lu outerProt args smPostObj args ((m.params.map (·.name)).map (· ++ "#@arg"))).1
  have hNoObj : noFlatIfTokens objDropOps = true := by
    dsimp only [objDropOps]
    cases st.sm.depth? obj with
    | none => simp [noFlatIfTokens]
    | some _ => simp [noFlatIfTokens_append, noFlatIfTokens_bringToTop, noFlatIfTokens]
  have hNoArgs := noFlatIfTokens_loadAndBindArgsLive idx lu outerProt args args ((m.params.map (·.name)).map (· ++ "#@arg")) smPostObj
  have hStructAll : structureFlatIfs (objDropOps ++ argLoadOps ++ bodyRes.1) =
      some (objDropOps ++ argLoadOps ++ bodyOpsS) := by
    have h1 := structureFlatIfs_append (structureFlatIfs_of_noFlatIfTokens hNoObj)
      (structureFlatIfs_append (structureFlatIfs_of_noFlatIfTokens hNoArgs) hStructB)
    rw [List.append_assoc, List.append_assoc]
    exact h1
  have hSmFinalEq : smFinal = st'.sm ∧ m.body.map (·.name) = st'.localBindings :=
    checkStatefulMethodCallOut_sm_lb hOutCase
  have hSmFinalLen : smFinal.length = stCalleeOut.sm.length := by
    rw [length_unhideCallerSlots_s]
    dsimp only [smBound, smRes]
    have hLR := length_renameHelperResidue_s m.name hiddenNames rTop stCalleeOut.sm
    split
    · cases hR : Lower.renameHelperResidue m.name hiddenNames rTop stCalleeOut.sm with
      | nil => rw [hR] at hLR; simpa using hLR
      | cons _ _ => rw [hR] at hLR; simpa using hLR
    · exact hLR
  rcases lastB with ⟨lastName, lastVal, lastLoc⟩
  dsimp only [ANFBinding.name] at hLastTy hOutCase hSmFinalEq hFinalTailSm rTop smRes smBound smFinal ⊢
  refine ⟨hSmFinalEq.1, hSmFinalEq.2, objDropOps ++ argLoadOps ++ bodyOpsS, hStructAll, ?_⟩
  -- Step 5: run objDropOps, argLoadOps, then bodyOpsS
  rw [runOps_append, runOps_append, hRunObj]; dsimp only
  have hRunArgs' : runOps argLoadOps stkPostObj = .ok stkArgs := by
    dsimp only [argLoadOps, stkArgs]; rw [← hPhNames]; exact hRunArgs
  rw [hRunArgs']; dsimp only
  -- Step 6: connect ANF.Eval.evalMethodCallPS to hBodySim
  have hLookAnf : ANF.Eval.lookupMethod progMethods method = some m := by
    have hAux : ∀ ms, Lower.lookupMethod ms method = some m → ANF.Eval.lookupMethod ms method = some m := by
      intro ms; induction ms with
      | nil => intro h; simp [Lower.lookupMethod] at h
      | cons x xs ih =>
          intro h; unfold Lower.lookupMethod at h; unfold ANF.Eval.lookupMethod
          cases hEq : (x.name == method) <;> simp_all
    exact hAux progMethods hFind
  have hBindAnf : ANF.Eval.bindCallArgs anf args (m.params.map (·.name)) = .ok (List.zip (ΓC.map Prod.fst) argVals) := by
    rw [hEqNames]; exact hBindArgs
  have hCalleePreNone : calleeState.lookupParam "txPreimage" = none := by
    have hNoInZip : ∀ (xs : List String) (ys : List Value),
        (!xs.any (· == "txPreimage")) = true →
        ((List.zip xs ys).find? (·.1 == "txPreimage")).map Prod.snd = none := by
      intro xs; induction xs with
      | nil => intro ys _; rfl
      | cons x xs ih =>
          intro ys hNo; cases ys with | nil => rfl | cons y ys =>
          simp only [List.any_cons, Bool.not_or, Bool.and_eq_true] at hNo
          have hNe : (x == "txPreimage") = false := by cases h : (x == "txPreimage") <;> simp_all
          simp only [List.zip_cons_cons, List.find?_cons, hNe]
          exact ih ys hNo.2
    have hMap : (!(ΓC.map Prod.fst).any (· == "txPreimage")) = true := by
      rw [← hEqNames]; simpa [List.any_map] using hNoPreCallee
    exact hNoInZip (ΓC.map Prod.fst) argVals hMap
  rcases hBodySim calleeState stkArgs hCalleeInInv' (fun _ _ => hCalleePreNone) with
    ⟨calleeOut, stkOut, hAnfBody, hStkBody, hCalleeOutInv⟩ | ⟨e1, e2, hErrA, hErrS⟩
  · -- Success branch!
    rw [hStkBody]
    let mutVals := outerVals.take smMut.length
    let tailVals := outerVals.drop smMut.length
    have hOutLen : outerVals.length = smMut.length + smTail.length := by
      rw [hOuterInv.lenEq, ← hSmOutEq, List.length_append]
    have hMutVLen : mutVals.length = smMut.length := by simp [mutVals]; omega
    have hTailVLen : tailVals.length = smTail.length := by simp [tailVals]; omega
    have hStkArgsSplit : stkArgs.stack = (argVals.reverse ++ mutVals) ++ tailVals := by
      simp [stkArgs, mutVals, tailVals, List.append_assoc]
    have hTopInLen : (argVals.reverse ++ mutVals).length = pushedSm.length + smMut.length := by
      simp [pushedSm, hArgLenC, hMutVLen]
    obtain ⟨topVals, hTopVLen, hStkOutSplit⟩ :=
      runOps_frame_of_opsDepthSafe bodyOpsS (pushedSm.length + smMut.length) h'
        (argVals.reverse ++ mutVals) tailVals stkArgs stkOut hDep hTopInLen hStkArgsSplit hStkBody
    have hTailInv : StatefulInv cp smTail tagsTail anf { stkOut with stack := tailVals } := by
      have hTailTagLen : tagsTail.length = smTail.length := by
        have := hOuterInv.tagsLenEq; rw [← hSmOutEq, ← hTagsOutEq] at this
        simp only [List.length_append] at this; omega
      refine ⟨hTailVLen, hTailTagLen, ?_, (evalBindingsPSFuel_txCtx_eq props uc cp progMethods budget' calleeState calleeOut m.body hAnfBody).symm.trans hCalleeOutInv.stkInv.txCtxEq⟩
      intro i nm hi
      have hSmAtO : smOuter[smMut.length + i]? = some (some nm) := by
        rw [← hSmOutEq, List.getElem?_append_right (by omega)]; simpa using hi
      have hTagAtO : tagsOuter[smMut.length + i]? = tagsTail[i]? := by
        rw [← hTagsOutEq, List.getElem?_append_right (by omega)]; simp [hMutLen]
      have hStkAtO : outerVals[smMut.length + i]? = tailVals[i]? := by simp [tailVals, List.getElem?_drop]
      have hSlot := hOuterInv.slotEq (smMut.length + i) nm hSmAtO
      rw [hTagAtO] at hSlot
      simpa [hStkAtO] using hSlot
    have hLenOutSm : stCalleeOut.sm.length = h' + smTail.length := by
      rw [← hCalleeOutInv.stkInv.lenEq, hStkOutSplit, List.length_append, hTopVLen, hTailVLen]
    have hLeSm : h' ≤ stCalleeOut.sm.length := by omega
    have hLeTags : h' ≤ stCalleeOut.tags.length := by rw [hCalleeOutInv.stkInv.tagsLenEq]; omega
    have hSmSplitHidden : stCalleeOut.sm = stCalleeOut.sm.take h' ++ smTailHidden := by
      have hTS : stCalleeOut.sm.drop h' = smTailHidden := hTailSm
      rw [← hTS, List.take_append_drop]
    have hTagsSplit : stCalleeOut.tags = stCalleeOut.tags.take h' ++ calleeTailTags exposePre smTail tagsTail := by
      rw [← hTailTags, List.take_append_drop]
    have hTopSmLen : (stCalleeOut.sm.take h').length = h' := by simp [hLeSm]
    have hTopTagLen : (stCalleeOut.tags.take h').length = (stCalleeOut.sm.take h').length := by
      simp [hLeSm, hLeTags]
    have hCalleeOutInvUnHide :
        StatefulInv cp (stCalleeOut.sm.take h' ++ smTail)
          (stCalleeOut.tags.take h' ++ calleeTailTags exposePre smTail tagsTail) calleeOut stkOut := by
      refine statefulInv_rename_dead (by simpa [← hSmSplitHidden, ← hTagsSplit] using hCalleeOutInv.stkInv)
        (by rw [List.length_append, hTopSmLen]; exact hLenOutSm.symm) ?_
      intro i hNeDead
      conv => rhs; rw [hSmSplitHidden]
      by_cases hLt : i < (stCalleeOut.sm.take h').length
      · rw [List.getElem?_append_left hLt, List.getElem?_append_left hLt]
      · have hGe : (stCalleeOut.sm.take h').length ≤ i := by omega
        rw [List.getElem?_append_right hGe, List.getElem?_append_right hGe]
        let j := i - (stCalleeOut.sm.take h').length
        have hTailTagLen : tagsTail.length = smTail.length := hTailInv.tagsLenEq
        by_cases hJ : j < smTail.length
        · have hX : smTail[j]? = some (smTail[j]'hJ) := List.getElem?_eq_getElem hJ
          have hJ2 : j < smTailHidden.length := by omega
          have hY : smTailHidden[j]? = some (smTailHidden[j]'hJ2) := List.getElem?_eq_getElem hJ2
          have hJ3 : j < tagsTail.length := by omega
          have hZ : tagsTail[j]? = some (tagsTail[j]'hJ3) := List.getElem?_eq_getElem hJ3
          have hP := zip3_all_getElem? hHideOk.2 hX hY hZ
          have hTagAtI : (stCalleeOut.tags.take h' ++ calleeTailTags exposePre smTail tagsTail)[i]? =
              (calleeTailTags exposePre smTail tagsTail)[j]? := by
            rw [List.getElem?_append_right (by rw [hTopTagLen]; omega)]
            simp [j, hTopTagLen]
          have hCT : ∀ (sm0 : StackMap) (tg0 : List STag) (k : Nat), tg0.length = sm0.length → k < sm0.length →
              (tg0[k]? = some .bind ∨ tg0[k]? = some .dead ∨
               (tg0[k]? = some .param ∧ (exposePre && (sm0[k]? == some (some "txPreimage"))) = false)) →
              (calleeTailTags exposePre sm0 tg0)[k]? = some .dead := by
            intro sm0; induction sm0 with
            | nil => intro _ _ _ hk _; simp at hk
            | cons s sr ih =>
                intro tg0 k hL hk hBD
                cases tg0 with | nil => simp at hL | cons t tr =>
                cases k with
                | zero =>
                    rcases hBD with h1 | h1 | ⟨h1, h2⟩
                    · simp only [List.getElem?_cons_zero, Option.some.injEq] at h1; subst h1; rfl
                    · simp only [List.getElem?_cons_zero, Option.some.injEq] at h1; subst h1; rfl
                    · simp only [List.getElem?_cons_zero, Option.some.injEq] at h1; subst h1
                      simp only [List.getElem?_cons_zero, Option.some_beq_some] at h2
                      simp only [calleeTailTags, List.getElem?_cons_zero, h2, Bool.false_eq_true, ↓reduceIte]
                | succ k' => exact ih tr k' (Nat.succ.inj hL) (Nat.lt_of_succ_lt_succ hk) hBD
          have hNotBD : tagsTail[j]'hJ3 ≠ .bind ∧ tagsTail[j]'hJ3 ≠ .dead ∧
              ((tagsTail[j]'hJ3 == .param) && !(exposePre && (smTail[j]'hJ == some "txPreimage"))) = false := by
            refine ⟨?_, ?_, ?_⟩
            · intro hEq; rw [hTagAtI] at hNeDead
              exact hNeDead (hCT smTail tagsTail j hTailTagLen hJ (Or.inl (by rw [hZ, hEq])))
            · intro hEq; rw [hTagAtI] at hNeDead
              exact hNeDead (hCT smTail tagsTail j hTailTagLen hJ (Or.inr (Or.inl (by rw [hZ, hEq]))))
            · cases hPm : (tagsTail[j]'hJ3 == .param) with
              | false => rfl
              | true =>
                  cases hEx : (exposePre && (smTail[j]'hJ == some "txPreimage")) with
                  | true => rfl
                  | false =>
                      exfalso
                      have hEqP : tagsTail[j]'hJ3 = .param := beq_iff_eq.mp hPm
                      have hEx' : (exposePre && (smTail[j]? == some (some "txPreimage"))) = false := by
                        rw [hX]; simpa using hEx
                      rw [hTagAtI] at hNeDead
                      exact hNeDead (hCT smTail tagsTail j hTailTagLen hJ (Or.inr (Or.inr ⟨by rw [hZ, hEqP], hEx'⟩)))
          have hB1 : (tagsTail[j]'hJ3 == .bind) = false := beq_false_of_ne hNotBD.1
          have hB2 : (tagsTail[j]'hJ3 == .dead) = false := beq_false_of_ne hNotBD.2.1
          have hB3 := hNotBD.2.2
          dsimp only [exposePre] at hB3
          simp only [hB1, hB2, hB3, Bool.or_false, beq_iff_eq] at hP
          rw [hX, hY, hP]
        · rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by omega)]
    have hNoPreInProps : exposePre = true → ∀ p ∈ props, p.name ≠ "txPreimage" := by
      intro hEx p hp hEq
      have hAny : props.any (·.name == "txPreimage") = true := List.any_eq_true.mpr ⟨p, hp, beq_iff_eq.mpr hEq⟩
      simp [exposePre, hAny] at hEx
    have hNoPreTopProp : exposePre = true → ∀ (i : Nat), (stCalleeOut.sm.take h')[i]? = some (some "txPreimage") →
        (stCalleeOut.tags.take h')[i]? ≠ some STag.prop := by
      intro hEx; exact noPreProp_of_zip_all hTopTagLen (hPreOutOk hEx).1
    have hNoPreTailProp : exposePre = true → ∀ (i : Nat), smTail[i]? = some (some "txPreimage") →
        tagsTail[i]? ≠ some STag.prop := by
      intro hEx; exact noPreProp_of_zip_all hTailInv.tagsLenEq (hPreOutOk hEx).2
    have hTailPropsAgreed : ∀ (i : Nat) nm, smTail[i]? = some (some nm) → tagsTail[i]? = some STag.prop →
        calleeOut.lookupProp nm = anf.lookupProp nm := by
      intro i nm hSmI hTgI
      rcases hPropSafe with hNoW | hNoP
      · have hSafeNm : ((!props.any (·.name == "txPreimage")) = true) → (calleeState.lookupParam "txPreimage").isSome = true → nm ≠ "txPreimage" := by
          intro _ hSome; rw [hCalleePreNone] at hSome; simp at hSome
        have hPEq := evalBindingsPSFuel_lookupProp_eq props uc cp progMethods nm budget' calleeState calleeOut m.body hSafeNm hNoW hAnfBody
        rw [hPEq]
        by_cases hEx : exposePre = true
        · have hNe : nm ≠ "txPreimage" := fun hEq => hNoPreTailProp hEx i (hEq ▸ hSmI) hTgI
          dsimp only [ANF.Eval.State.lookupProp, calleeState, calleeProps]
          cases !(props.any (·.name == "txPreimage")) <;> cases anf.lookupParam "txPreimage" <;>
            simp [beq_false_of_ne (Ne.symm hNe)]
        · have hExF : exposePre = false := Bool.eq_false_iff.mpr hEx
          have hAndF := hExDef.symm.trans hExF
          dsimp only [ANF.Eval.State.lookupProp, calleeState, calleeProps]
          cases hA : !(props.any (·.name == "txPreimage")) with
          | false => simp
          | true =>
              cases hL : anf.lookupParam "txPreimage" with
              | none => simp
              | some preV => simp [hA, hL] at hAndF
      · have hLtI : i < tagsTail.length := (List.getElem?_eq_some_iff.mp hTgI).1
        have hMem : STag.prop ∈ tagsTail := by
          have := List.getElem_mem hLtI
          have hE : tagsTail[i]'hLtI = STag.prop := Option.some.inj (by rw [← List.getElem?_eq_getElem hLtI, hTgI])
          rwa [hE] at this
        have hBad := List.all_eq_true.mp hNoP STag.prop hMem; simp at hBad
    have hAddedAgree : (!(props.any (·.name == "txPreimage")) && (anf.lookupParam "txPreimage").isSome) = exposePre :=
      hExDef.symm
    have hExitBase0 := sStateInv_exitCalleeBase (props := props) (cp := cp) (γP := γP)
      (γPropCallee := stCalleeOut.γProp) (smCalleeTop := stCalleeOut.sm.take h') (smTail := smTail)
      (tagsCalleeTop := stCalleeOut.tags.take h') (tagsTail := tagsTail)
      (untouchedOut := stCalleeOut.untouched) (γBCaller := st.γB)
      (anfCaller := anf) (calleeOut := calleeOut) (stkOut := stkOut)
      (topVals := topVals) (tailVals := tailVals) (exposePre := exposePre)
      hNoPreInProps (by omega) hTopTagLen hStkOutSplit hTailInv
      hCalleeOutInvUnHide hCalleeOutInv.propsInv hCalleeOutInv.tProp hCalleeOutInv.altEmpty
      hInv.tBind hInv.tParam hNoPreTopProp hNoPreTailProp hTailPropsAgreed hAddedAgree
    -- Transfer `hExitBase0` from `stCalleeOut.sm.take h' ++ smTail` to `smFinal = smFinal.take h' ++ smTail`
    have hSmFinalSplit : smFinal = smFinal.take h' ++ smTail := by
      have hFD : smFinal.drop h' = smTail := hFinalTailSm.1
      rw [← hFD, List.take_append_drop]
    have hExitBaseStk :
        StatefulInv cp smFinal (calleeTopToCallerTags (stCalleeOut.tags.take h') ++ tagsTail)
          { anf with
            props := if !(props.any (·.name == "txPreimage")) && (anf.lookupParam "txPreimage").isSome
              then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
            outputs := calleeOut.outputs } stkOut := by
      refine statefulInv_rename_dead hExitBase0.stkInv (by rw [hSmFinalLen, hLenOutSm, List.length_append, hTopSmLen]) ?_
      intro i hNeDead
      rw [hSmFinalSplit]
      by_cases hLt : i < h'
      · have hLt1 : i < (smFinal.take h').length := by rw [List.length_take, hSmFinalLen]; omega
        have hLt2 : i < (stCalleeOut.sm.take h').length := by rw [hTopSmLen]; exact hLt
        have hLt3 : i < (stCalleeOut.tags.take h').length := by rw [hTopTagLen, hTopSmLen]; exact hLt
        rw [List.getElem?_append_left hLt1, List.getElem?_append_left hLt2]
        have hX : (stCalleeOut.sm.take h')[i]? = some ((stCalleeOut.sm.take h')[i]'hLt2) := List.getElem?_eq_getElem hLt2
        have hY : (smFinal.take h')[i]? = some ((smFinal.take h')[i]'hLt1) := List.getElem?_eq_getElem hLt1
        have hZ : (stCalleeOut.tags.take h')[i]? = some ((stCalleeOut.tags.take h')[i]'hLt3) := List.getElem?_eq_getElem hLt3
        have hP := zip3_all_getElem? hFinalTailSm.2 hX hY hZ
        have hTagI : (calleeTopToCallerTags (stCalleeOut.tags.take h') ++ tagsTail)[i]? =
            (calleeTopToCallerTags (stCalleeOut.tags.take h'))[i]? := by
          rw [List.getElem?_append_left (by rw [length_calleeTopToCallerTags]; exact hLt3)]
        rw [hTagI] at hNeDead
        have hIsPropOrCP : (stCalleeOut.tags.take h')[i]'hLt3 = .prop ∨ (stCalleeOut.tags.take h')[i]'hLt3 = .codePart := by
          have hCt : ∀ (ts : List STag) (k : Nat) (hk : k < ts.length),
              (calleeTopToCallerTags ts)[k]? ≠ some .dead → ts[k]'hk = .prop ∨ ts[k]'hk = .codePart := by
            intro ts; induction ts with
            | nil => intro _ hk _; simp at hk
            | cons t tr ih =>
                intro k hk hN
                cases k with
                | zero => cases t <;> simp [calleeTopToCallerTags] at hN ⊢
                | succ k' => exact ih k' (Nat.lt_of_succ_lt_succ hk) hN
          exact hCt (stCalleeOut.tags.take h') i hLt3 hNeDead
        rcases hIsPropOrCP with hEq | hEq <;> (simp only [hEq, bne_self_eq_false, Bool.false_and, Bool.and_false, Bool.or_false, beq_iff_eq] at hP; rw [hX, hY, hP])
      · have hGe1 : (smFinal.take h').length ≤ i := by rw [List.length_take, hSmFinalLen]; omega
        have hGe2 : (stCalleeOut.sm.take h').length ≤ i := by rw [hTopSmLen]; omega
        rw [List.getElem?_append_right hGe1, List.getElem?_append_right hGe2]
        have hL1 : (smFinal.take h').length = h' := by rw [List.length_take, hSmFinalLen]; omega
        rw [hL1, hTopSmLen]
    have hExitBase : SStateInv props cp γP (if exposePre then stCalleeOut.γProp.filter (·.1 != "txPreimage") else stCalleeOut.γProp)
        smFinal (calleeTopToCallerTags (stCalleeOut.tags.take h') ++ tagsTail)
        stCalleeOut.untouched st.γB
        { anf with
          props := if !(props.any (·.name == "txPreimage")) && (anf.lookupParam "txPreimage").isSome
            then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
          outputs := calleeOut.outputs } stkOut :=
      ⟨hExitBaseStk, hExitBase0.altEmpty, hExitBase0.propsInv, hExitBase0.tBind, hExitBase0.tParam, hExitBase0.tProp⟩
    -- Extract lastB value from calleeOut
    obtain ⟨vRes, hLookRes, _, hMatchRes⟩ := hCalleeOutInv.tBind lastName retTy hLastTy
    have hGetLast : m.body.getLast? = some ⟨lastName, lastVal, lastLoc⟩ := getLast?_of_reverse_cons hRev
    let addedPreProp : Bool := !(props.any (·.name == "txPreimage")) && (anf.lookupParam "txPreimage").isSome
    let outProps := if addedPreProp then calleeOut.props.filter (·.fst != "txPreimage") else calleeOut.props
    let sRet : ANF.Eval.State := { anf with props := outProps, outputs := calleeOut.outputs }
    have hAnfEval :
        (do let (v, s') ← ANF.Eval.evalValuePSFuel props uc cp (budget' + 1) progMethods anf (.methodCall obj method args)
            return s'.addBinding bn v) = .ok (sRet.addBinding bn vRes) := by
      rw [evalValuePS_methodCall]
      simp only [hLookAnf, hBindAnf, Bind.bind, Except.bind]
      dsimp only [calleeState, calleeProps] at hAnfBody
      cases hLP : anf.lookupParam "txPreimage" <;>
        (simp only [hLP] at hAnfBody ⊢; rw [hAnfBody]; simp only [hGetLast, ANFBinding.name, hLookRes, Pure.pure, Except.pure, sRet, outProps, addedPreProp, hLP])
    left
    refine ⟨sRet.addBinding bn vRes, stkOut, hAnfEval, rfl, ?_⟩
    unfold checkStatefulMethodCallOut at hOutCase
    dsimp only at hOutCase
    have hRTopSmEq : smResultOnTop stCalleeOut.sm lastName = rTop := rfl
    rw [hRTopSmEq] at hOutCase
    by_cases hRT : rTop = true
    · simp only [hRT, ↓reduceIte] at hOutCase
      by_cases hA : (decide (h' ≥ 1) && (stCalleeOut.tags[0]? == some .bind) && !(bn.endsWith hideSuffix)) = true
      · have hA' := hA; dsimp only [hideSuffix, hideRes, smArgs, pushedSm] at hA'
        simp only [hA', ↓reduceIte, Option.some.injEq] at hOutCase; subst hOutCase
        simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hA
        obtain ⟨⟨hGe1, hTag0⟩, hNotEndB⟩ := hA
        have hNotEnd : bn.endsWith hideSuffix = false := by simpa using hNotEndB
        cases hOutSm : stCalleeOut.sm with
        | nil => simp [rTop, smResultOnTop, hOutSm] at hRT
        | cons topOpt smAfterRest =>
            cases topOpt with
            | none => simp [rTop, smResultOnTop, hOutSm] at hRT
            | some topName =>
                have hTopEq : topName = lastName := by simp [rTop, smResultOnTop, hOutSm] at hRT; exact hRT
                subst hTopEq
                have hSlot0 := hCalleeOutInv.stkInv.slotEq 0 topName (by simp [hOutSm])
                rw [hTag0, hLookRes] at hSlot0
                cases hStk0 : stkOut.stack with
                | nil => rw [hStk0] at hSlot0; simp at hSlot0
                | cons v0 restStk =>
                    rw [hStk0] at hSlot0
                    simp only [List.getElem?_cons_zero, Option.some.injEq] at hSlot0
                    subst hSlot0
                    have hSmFinalCons : smFinal = some bn :: smFinal.drop 1 := by
                      have hLR := length_renameHelperResidue_s m.name hiddenNames rTop stCalleeOut.sm
                      cases hSR : Lower.renameHelperResidue m.name hiddenNames rTop stCalleeOut.sm with
                      | nil => rw [hSR, hOutSm] at hLR; simp at hLR
                      | cons _ sRest =>
                          simp [smFinal, smBound, smRes, hRT, hSR, Lower.unhideCallerSlots, hNotEnd]
                    have hPopBase := statefulInv_popN hExitBase.stkInv 1
                    have hDrop1Tag : (calleeTopToCallerTags (stCalleeOut.tags.take h') ++ tagsTail).drop 1 =
                        (calleeTopToCallerTags (stCalleeOut.tags.take h')).drop 1 ++ tagsTail := by
                      have hPos : 1 ≤ (calleeTopToCallerTags (stCalleeOut.tags.take h')).length := by
                        rw [length_calleeTopToCallerTags, hTopTagLen, hTopSmLen]; omega
                      rw [List.drop_append_of_le_length hPos]
                    rw [hDrop1Tag, hStk0, hSmFinalCons] at hPopBase
                    simp only [Lower.StackMap.popN, List.drop_succ_cons, List.drop_zero] at hPopBase
                    have hBaseS : SStateInv props cp γP (if exposePre then stCalleeOut.γProp.filter (·.1 != "txPreimage") else stCalleeOut.γProp)
                        (smFinal.drop 1) ((calleeTopToCallerTags (stCalleeOut.tags.take h')).drop 1 ++ tagsTail)
                        stCalleeOut.untouched st.γB sRet { stkOut with stack := restStk } :=
                      ⟨hPopBase, hExitBase.altEmpty, hExitBase.propsInv, hExitBase.tBind, hExitBase.tParam, hExitBase.tProp⟩
                    have hPush := sStateInv_addBinding_push hBaseS bn v0 retTy hMatchRes
                    cases stkOut; simp only at hStk0; subst hStk0
                    have hSmF : Lower.StackMap.push (smFinal.drop 1) bn =
                        Lower.unhideCallerSlots hideSuffix
                          (match Lower.renameHelperResidue m.name hiddenNames true (some topName :: smAfterRest) with
                           | _ :: rest => some bn :: rest | [] => []) := by
                      change some bn :: smFinal.drop 1 = _
                      rw [← hSmFinalCons, ← hOutSm]
                      simp [smFinal, smBound, smRes, hRT]
                    have hSmDropEq : smFinal.drop 1 =
                        (Lower.unhideCallerSlots hideSuffix
                          (match Lower.renameHelperResidue m.name hiddenNames true (some topName :: smAfterRest) with
                           | _ :: rest => some bn :: rest | [] => [])).drop 1 := by
                      have h1 : smFinal =
                          Lower.unhideCallerSlots hideSuffix
                            (match Lower.renameHelperResidue m.name hiddenNames true (some topName :: smAfterRest) with
                             | _ :: rest => some bn :: rest | [] => []) := by
                        rw [← hOutSm]; simp [smFinal, smBound, smRes, hRT]
                      rw [h1]
                    exact sStateInv_congr_sm_tags hSmF (by rw [hSmDropEq]) hPush
      · have hAF : (decide (h' ≥ 1) && (stCalleeOut.tags[0]? == some .bind) && !(bn.endsWith hideSuffix)) = false := Bool.eq_false_iff.mpr hA
        dsimp only [hideSuffix, hideRes, smArgs, pushedSm] at hAF
        simp only [hAF, Bool.false_eq_true, ↓reduceIte] at hOutCase; cases hOutCase
    · have hRTF : rTop = false := Bool.eq_false_iff.mpr hRT
      simp only [hRTF, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hOutCase; subst hOutCase
      have hNoPush := sStateInv_addBinding_noPush hExitBase bn vRes retTy hMatchRes
      have hSmF : smFinal = Lower.unhideCallerSlots hideSuffix (Lower.renameHelperResidue m.name hiddenNames false stCalleeOut.sm) := by
        simp [smFinal, smBound, smRes, hRTF]
      exact sStateInv_congr_sm_tags hSmF (by rw [hSmF]) hNoPush
  · -- Error branch!
    rw [hErrS]; right
    refine ⟨e1, e2, ?_, rfl⟩
    rw [evalValuePS_methodCall]
    simp only [hLookAnf, hBindAnf, Bind.bind, Except.bind]
    dsimp only [calleeState, calleeProps] at hErrA
    cases hLP : anf.lookupParam "txPreimage" <;> (simp only [hLP] at hErrA ⊢; rw [hErrA])

set_option maxHeartbeats 400000 in
/-- Non-control-flow arms of `sim_statefulBinding`, factored out of the `mutual`
block so the recursive control-flow proof stays fast and well under 400k heartbeats. -/
private theorem sim_statefulBinding_nonCF (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (cp : ByteArray) (γP : List (String × ValType))
    (hDistProps : (props.map (·.name)).Nodup)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (st st' : SCheckState) (anf : ANF.Eval.State) (stk : StackState) (b : ANFBinding)
    (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hSp : Lower.valueHasGetStateScript b.value = false → stateProt = [])
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk)
    (hChk : checkStatefulBinding progMethods props uc γP budget idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm = some st')
    (hIsNonCF : (match b.value with | .ifVal _ _ _ _ | .loop _ _ _ _ _ | .methodCall _ _ _ => false | _ => true) = true) :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt st.localBindings
      constInts st.sm b.name b.value [] insideBranch arrayElems stateProt inInlinedHelper declaredArm
    res.2.1 = st'.sm ∧
    res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
      SimResultS props cp γP st'
        (do let (v, s') ← ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf b.value
            return s'.addBinding b.name v)
        (runOps opsS stk) := by
  cases b; rename_i bn val loc
  dsimp only
  let localBindings := st.localBindings
  unfold checkStatefulBinding at hChk
  dsimp only [ANFBinding.name, ANFBinding.value] at hSp hChk hIsNonCF ⊢
  rw [lowerValueP_nonCF_indep_stateful _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ inInlinedHelper declaredArm (by cases val <;> first | trivial | simp at hIsNonCF)]
  cases val with
  | loadParam n =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hD : st.sm.depth? n with
      | none => simp [hD] at hChk
      | some d =>
          cases hTy : lookupType γP n with
          | none => simp [hD, hTy] at hChk
          | some t =>
              simp only [hD, hTy] at hChk
              by_cases hTag : (st.tags[d]? == some .param) = true
              · simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk
                subst hChk
                have hTagEq : st.tags[d]? = some .param := beq_iff_eq.mp hTag
                have hLow := lowerValueP_loadParam progMethods props budget idx lu outerProt
                  localBindings constInts st.sm bn n [] insideBranch arrayElems
                rw [hLow]
                refine ⟨rfl, rfl, (Lower.loadRefLiveParam st.sm n idx lu outerProt).1,
                  structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLiveParam ..), ?_⟩
                obtain ⟨v, hLook, hMatch⟩ := hInv.tParam n t hTy
                let c := !Lower.listContains outerProt n && Lower.isLastUse lu n idx
                have hLoad := runOps_loadParam c hInv.stkInv hD hTagEq hLook
                left
                refine ⟨anf.addBinding bn v,
                  { stk with stack := v :: (if c then stk.stack.eraseIdx d else stk.stack) },
                  by rw [evalValuePS_loadParam]; simp [hLook, Bind.bind, Except.bind, Pure.pure, Except.pure],
                  hLoad.1, ?_⟩
                refine ⟨by simpa [Lower.loadRefLiveParam, c, hLoad.2.1] using push_rename_top (bn := bn) hLoad.2.2 hLoad.2.1 rfl, hInv.altEmpty, hInv.propsInv,
                  typedBind_addBinding hInv.tBind bn v t hMatch, hInv.tParam, hInv.tProp⟩
              · simp [hTag] at hChk
  | loadProp n =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hD : st.sm.depth? n with
      | some d =>
          simp only [hD] at hChk
          cases hTy : lookupType st.γProp n with
          | none => simp [hTy] at hChk
          | some t =>
              simp only [hTy] at hChk
              by_cases hTag : (st.tags[d]? == some .prop) = true
              · simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk
                subst hChk
                have hTagEq : st.tags[d]? = some .prop := beq_iff_eq.mp hTag
                have hLow := lowerValueP_loadProp_some progMethods props budget idx lu outerProt
                  localBindings constInts st.sm bn n [] insideBranch arrayElems hD
                rw [hLow]
                refine ⟨rfl, rfl, (Lower.loadRefLiveCopy st.sm n).1, ?_, ?_⟩
                · simp only [Lower.normalizeRaw]
                  exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLiveCopy ..)
                · obtain ⟨v, hLook, hMatch⟩ := hInv.tProp n t hTy
                  have hLoad := runOps_loadPropSlot false hInv.stkInv hD hTagEq hLook
                  left
                  refine ⟨anf.addBinding bn v, { stk with stack := v :: stk.stack },
                    by rw [evalValuePS_loadProp]; simp [hLook, Bind.bind, Except.bind, Pure.pure, Except.pure],
                    hLoad.1, ?_⟩
                  refine ⟨by simpa [Lower.loadRefLiveCopy, hLoad.2.1] using push_rename_top (bn := bn) hLoad.2.2 hLoad.2.1 rfl, hInv.altEmpty, hInv.propsInv,
                    typedBind_addBinding hInv.tBind bn v t hMatch, hInv.tParam, hInv.tProp⟩
              · simp [hTag] at hChk
      | none =>
          simp only [hD] at hChk
          cases hFind : props.find? (·.name = n) with
          | none => simp [hFind] at hChk
          | some prop =>
              simp only [hFind] at hChk
              by_cases hAllow : (prop.readonly || st.untouched.contains prop.name) = true
              · simp only [hAllow, ↓reduceIte] at hChk
                cases hIv : prop.initialValue with
                | none =>
                    simp only [hIv, Option.some.injEq] at hChk; subst hChk
                    have hLow := lowerValueP_loadProp_none progMethods props budget idx lu
                      outerProt localBindings constInts st.sm bn n [] insideBranch arrayElems
                      hD prop hFind
                    rw [hLow, hIv]
                    have hMem : prop ∈ props := List.mem_of_find?_eq_some hFind
                    have hNameEq : prop.name = n := by simpa using List.find?_some hFind
                    have hCond : prop.readonly = true ∨ prop.name ∈ st.untouched := by
                      simp only [Bool.or_eq_true, List.contains_iff_mem] at hAllow; exact hAllow
                    have hLook : anf.lookupProp n = some (propDefaultVal prop) := by
                      rw [← hNameEq]; exact hInv.propsInv prop hMem hCond
                    refine ⟨rfl, rfl, _,
                      structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]), Or.inl ?_⟩
                    refine ⟨anf.addBinding bn (.vBigint 0), stk.push (.vBigint 0),
                      by rw [evalValuePS_loadProp, hLook]; simp [propDefaultVal, hIv, Bind.bind, Except.bind, Pure.pure, Except.pure],
                      by simp [runOps, stepNonIf],
                      sStateInv_addBinding_push hInv bn (.vBigint 0) .tInt trivial⟩
                | some iv =>
                    simp only [hIv] at hChk
                    cases hTy : checkSConstVal iv with
                    | none => simp [hTy] at hChk
                    | some t =>
                        simp only [hTy, Option.some.injEq] at hChk
                        subst hChk
                        have hLow := lowerValueP_loadProp_none progMethods props budget idx lu
                          outerProt localBindings constInts st.sm bn n [] insideBranch arrayElems
                          hD prop hFind
                        rw [hLow, hIv]
                        have hMem : prop ∈ props := List.mem_of_find?_eq_some hFind
                        have hNameEq : prop.name = n := by simpa using List.find?_some hFind
                        have hCond : prop.readonly = true ∨ prop.name ∈ st.untouched := by
                          simp only [Bool.or_eq_true, List.contains_iff_mem] at hAllow; exact hAllow
                        have hLook : anf.lookupProp n = some (propDefaultVal prop) := by
                          rw [← hNameEq]; exact hInv.propsInv prop hMem hCond
                        cases iv with
                        | int i =>
                            simp only [checkSConstVal, Option.some.injEq] at hTy; subst hTy
                            refine ⟨rfl, rfl, [.push (.bigint i)],
                              structureFlatIfs_of_noFlatIfTokens (by simp [Lower.emitConst, noFlatIfTokens]), Or.inl ?_⟩
                            refine ⟨anf.addBinding bn (.vBigint i), stk.push (.vBigint i),
                              by rw [evalValuePS_loadProp, hLook]; simp [propDefaultVal, hIv, Bind.bind, Except.bind, Pure.pure, Except.pure],
                              by simp [runOps, stepNonIf],
                              sStateInv_addBinding_push hInv bn (.vBigint i) .tInt trivial⟩
                        | bool bv =>
                            simp only [checkSConstVal, Option.some.injEq] at hTy; subst hTy
                            refine ⟨rfl, rfl, [.push (.bool bv)],
                              structureFlatIfs_of_noFlatIfTokens (by simp [Lower.emitConst, noFlatIfTokens]), Or.inl ?_⟩
                            refine ⟨anf.addBinding bn (.vBool bv), stk.push (.vBool bv),
                              by rw [evalValuePS_loadProp, hLook]; simp [propDefaultVal, hIv, Bind.bind, Except.bind, Pure.pure, Except.pure],
                              by simp [runOps, stepNonIf],
                              sStateInv_addBinding_push hInv bn (.vBool bv) .tBool trivial⟩
                        | bytes bs =>
                            simp only [checkSConstVal, Option.some.injEq] at hTy; subst hTy
                            refine ⟨rfl, rfl, [.push (.bytes bs)],
                              structureFlatIfs_of_noFlatIfTokens (by simp [Lower.emitConst, noFlatIfTokens]), Or.inl ?_⟩
                            refine ⟨anf.addBinding bn (.vBytes bs), stk.push (.vBytes bs),
                              by rw [evalValuePS_loadProp, hLook]; simp [propDefaultVal, hIv, Bind.bind, Except.bind, Pure.pure, Except.pure],
                              by simp [runOps, stepNonIf],
                              sStateInv_addBinding_push hInv bn (.vBytes bs) .tBytes trivial⟩
                        | refAlias _ | thisRef => simp [checkSConstVal] at hTy
              · simp only [hAllow] at hChk; cases hChk
  | loadConst c =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases c with
      | int i =>
          simp only [Option.some.injEq] at hChk; subst hChk
          have hLow := lowerValueP_loadConst_int progMethods props budget idx lu outerProt
            localBindings constInts st.sm bn i [] insideBranch arrayElems
          rw [hLow]
          refine ⟨rfl, rfl, [.push (.bigint i)], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]), Or.inl ?_⟩
          exact ⟨anf.addBinding bn (.vBigint i), stk.push (.vBigint i),
            by rw [evalValuePS_loadConst]; rfl,
            by simp [runOps, stepNonIf],
            sStateInv_addBinding_push hInv bn (.vBigint i) .tInt trivial⟩
      | bool bv =>
          simp only [Option.some.injEq] at hChk; subst hChk
          have hLow := lowerValueP_loadConst_bool progMethods props budget idx lu outerProt
            localBindings constInts st.sm bn bv [] insideBranch arrayElems
          rw [hLow]
          refine ⟨rfl, rfl, [.push (.bool bv)], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]), Or.inl ?_⟩
          exact ⟨anf.addBinding bn (.vBool bv), stk.push (.vBool bv),
            by rw [evalValuePS_loadConst]; rfl,
            by simp [runOps, stepNonIf],
            sStateInv_addBinding_push hInv bn (.vBool bv) .tBool trivial⟩
      | bytes bs =>
          simp only [Option.some.injEq] at hChk; subst hChk
          have hLow := lowerValueP_loadConst_bytes progMethods props budget idx lu outerProt
            localBindings constInts st.sm bn bs [] insideBranch arrayElems
          rw [hLow]
          refine ⟨rfl, rfl, [.push (.bytes bs)], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]), Or.inl ?_⟩
          exact ⟨anf.addBinding bn (.vBytes bs), stk.push (.vBytes bs),
            by rw [evalValuePS_loadConst]; rfl,
            by simp [runOps, stepNonIf],
            sStateInv_addBinding_push hInv bn (.vBytes bs) .tBytes trivial⟩
      | refAlias n =>
          cases hD : st.sm.depth? n with
          | none => simp [hD] at hChk
          | some d =>
              cases hTy : lookupType st.γB n with
              | none => simp [hD, hTy] at hChk
              | some t =>
                  simp only [hD, hTy] at hChk
                  by_cases hTag : (st.tags[d]? == some .bind) = true
                  · simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk
                    subst hChk
                    have hTagEq : st.tags[d]? = some .bind := beq_iff_eq.mp hTag
                    have hLow := lowerValueP_loadConst_refAlias progMethods props budget idx lu
                      outerProt localBindings constInts st.sm bn n [] insideBranch arrayElems hD
                    rw [hLow]
                    let c := Lower.listContains localBindings n && !Lower.listContains outerProt n && Lower.isLastUse lu n idx
                    refine ⟨rfl, rfl, (Lower.bringToTop st.sm n c).1,
                      structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_bringToTop ..), ?_⟩
                    obtain ⟨v, hLook, hSh, hMatch⟩ := hInv.tBind n t hTy
                    have hLoad := runOps_loadBind c hInv.stkInv hD hTagEq hLook
                    left
                    refine ⟨anf.addBinding bn v,
                      { stk with stack := v :: (if c then stk.stack.eraseIdx d else stk.stack) },
                      by rw [evalValuePS_loadConst]; simp [lookupRef_of_lookupBinding hLook hSh, Bind.bind, Except.bind, Pure.pure, Except.pure],
                      hLoad.1, ?_⟩
                    refine ⟨by simpa [localBindings, c, hLoad.2.1] using push_rename_top (bn := bn) hLoad.2.2 hLoad.2.1 rfl, hInv.altEmpty, hInv.propsInv,
                      typedBind_addBinding hInv.tBind bn v t hMatch, hInv.tParam, hInv.tProp⟩
                  · simp [hTag] at hChk
      | thisRef =>
          simp only [Option.some.injEq] at hChk; subst hChk
          have hLow := lowerValueP_loadConst_thisRef progMethods props budget idx lu outerProt
            localBindings constInts st.sm bn [] insideBranch arrayElems
          rw [hLow]
          refine ⟨rfl, rfl, [.push (.bigint 0)], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]), Or.inl ?_⟩
          have hNoPush := sStateInv_addBinding_untyped_noPush hInv bn .vThis
          refine ⟨anf.addBinding bn .vThis, stk.push (.vBigint 0),
            by rw [evalValuePS_loadConst]; rfl,
            by simp [runOps, stepNonIf],
            ⟨statefulInv_push_dead hNoPush.stkInv bn (.vBigint 0),
             hNoPush.altEmpty, hNoPush.propsInv, hNoPush.tBind, hNoPush.tParam, hNoPush.tProp⟩⟩
  | binOp op l r rt =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hDl : st.sm.depth? l with
      | none => simp [hDl] at hChk
      | some dl =>
          cases hTyl : lookupType st.γB l with
          | none => simp [hDl, hTyl] at hChk
          | some tl =>
              simp only [hDl, hTyl] at hChk
              by_cases hTagl : (st.tags[dl]? == some .bind) = true
              · simp only [hTagl, ↓reduceIte] at hChk
                have hTaglEq : st.tags[dl]? = some .bind := beq_iff_eq.mp hTagl
                let cl := Lower.operandConsume lu outerProt l [l, r] idx
                let sm1 := (Lower.loadRefOperand st.sm l [l, r] idx lu outerProt).2
                let t1 := bringToTopSTags st.tags dl cl
                cases hDr : sm1.depth? r with
                | none => simp [sm1, hDr] at hChk
                | some dr =>
                    cases hTyr : lookupType st.γB r with
                    | none => simp [sm1, hDr, hTyr] at hChk
                    | some tr =>
                        simp only [sm1, hDr, hTyr] at hChk
                        by_cases hTagr : (t1[dr]? == some .bind) = true
                        · simp only [t1, cl, hTagr, ↓reduceIte] at hChk
                          cases hResT : binOpResultType? op tl tr rt with
                          | none => simp [hResT] at hChk
                          | some resT =>
                              simp only [hResT, Option.some.injEq] at hChk
                              subst hChk
                              have hTagrEq : t1[dr]? = some .bind := beq_iff_eq.mp hTagr
                              have hLow := lowerValueP_binOp progMethods props budget idx lu
                                outerProt localBindings constInts st.sm bn op l r rt [] insideBranch arrayElems
                              rw [hLow]
                              have hNoIfOp : noFlatIfTokens
                                  (if op == "!==" then [.opcode (Lower.binopOpcode op rt), .opcode "OP_NOT"]
                                   else [.opcode (Lower.binopOpcode op rt)]) = true := by
                                have hBinOp : Lower.binopOpcode op rt ≠ "OP_IF" ∧
                                    Lower.binopOpcode op rt ≠ "OP_ELSE" ∧
                                    Lower.binopOpcode op rt ≠ "OP_ENDIF" := by
                                  unfold Lower.binopOpcode
                                  split <;> first | (split <;> decide) | decide
                                split <;> simp [noFlatIfTokens, hBinOp.1, hBinOp.2.1, hBinOp.2.2]
                              have hNoIfAll : noFlatIfTokens
                                  (((Lower.loadRefOperand st.sm l [l, r] idx lu outerProt).1 ++
                                    (Lower.loadRefOperand sm1 r [l, r] idx lu outerProt).1) ++
                                    (if op == "!==" then [.opcode (Lower.binopOpcode op rt)] ++ [.opcode "OP_NOT"]
                                     else [.opcode (Lower.binopOpcode op rt)])) = true := by
                                rw [noFlatIfTokens_append, noFlatIfTokens_append,
                                  noFlatIfTokens_loadRefOperand, noFlatIfTokens_loadRefOperand]
                                simpa using hNoIfOp
                              refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIfAll, ?_⟩
                              have hChk2 : checkSArgsLive idx lu outerProt [l, r] st.γB [l, r] [tl, tr] st.sm st.tags =
                                  some ((Lower.loadRefOperand sm1 r [l, r] idx lu outerProt).2,
                                        bringToTopSTags t1 dr (Lower.operandConsume lu outerProt r [l, r] idx)) := by
                                simp [checkSArgsLive, hDl, hTyl, hTaglEq, sm1, hDr, hTyr, t1, cl, hTagrEq]
                              obtain ⟨lv, rv, rest2, hLl, hLr, hMl, hMr, _, hRunArgs, hInv2⟩ :=
                                runOps_loadArgsLive_2 hInv.stkInv hInv.tBind hChk2
                              have hArgsEq : (Lower.lowerArgsLive idx lu outerProt [l, r] st.sm [l, r]).1 =
                                  (Lower.loadRefOperand st.sm l [l, r] idx lu outerProt).1 ++
                                  (Lower.loadRefOperand sm1 r [l, r] idx lu outerProt).1 := by
                                simp [Lower.lowerArgsLive, sm1]
                              rw [hArgsEq] at hRunArgs
                              have hExec := step_binOp_exec op rt lv rv tl tr resT hMl hMr hResT
                                { stk with stack := rv :: lv :: rest2 } rest2 rfl
                              rw [runOps_append, hRunArgs]; dsimp only
                              rcases hExec with ⟨v, hAnfOp, hStkOp, hMatchV⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                              · left
                                refine ⟨anf.addBinding bn v, { stk with stack := v :: rest2 },
                                  by rw [evalValuePS_binOp]; simp [hLl, hLr, hAnfOp, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                  hStkOp, ?_⟩
                                have hPop := statefulInv_popN hInv2 2
                                have hPush := statefulInv_push_bind hPop bn v
                                refine ⟨by simpa [StackState.push] using hPush, hInv.altEmpty, hInv.propsInv,
                                  typedBind_addBinding hInv.tBind bn v resT hMatchV, hInv.tParam, hInv.tProp⟩
                              · right
                                refine ⟨e1, e2, ?_, hStkErr⟩
                                rw [evalValuePS_binOp]
                                simp [hLl, hLr, hAnfErr, Bind.bind, Except.bind]
                        · simp [t1, cl, hTagr] at hChk
              · simp [hTagl] at hChk
  | unaryOp op operand rt =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hD : st.sm.depth? operand with
      | none => simp [hD] at hChk
      | some d =>
          cases hTy : lookupType st.γB operand with
          | none => simp [hD, hTy] at hChk
          | some to =>
              simp only [hD, hTy] at hChk
              by_cases hTag : (st.tags[d]? == some .bind) = true
              · simp only [hTag, ↓reduceIte] at hChk
                cases hResT : unaryOpResultTypeS? op to with
                | none => simp [hResT] at hChk
                | some resT =>
                    simp only [hResT, Option.some.injEq] at hChk
                    subst hChk
                    have hTagEq : st.tags[d]? = some .bind := beq_iff_eq.mp hTag
                    have hLow := lowerValueP_unaryOp progMethods props budget idx lu outerProt
                      localBindings constInts st.sm bn op operand rt [] insideBranch arrayElems
                    rw [hLow]
                    have hUnOp : Lower.unaryOpcode op ≠ "OP_IF" ∧
                        Lower.unaryOpcode op ≠ "OP_ELSE" ∧ Lower.unaryOpcode op ≠ "OP_ENDIF" := by
                      unfold Lower.unaryOpcode; split <;> decide
                    have hNoIf : noFlatIfTokens
                        ((Lower.loadRefLive st.sm operand idx lu outerProt).1 ++ [.opcode (Lower.unaryOpcode op)]) = true := by
                      rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive]
                      simp [noFlatIfTokens, hUnOp.1, hUnOp.2.1, hUnOp.2.2]
                    refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                    obtain ⟨ov, hLo, hSho, hMo⟩ := hInv.tBind operand to hTy
                    let c := !Lower.listContains outerProt operand && Lower.isLastUse lu operand idx
                    have hLoad := runOps_loadBind c hInv.stkInv hD hTagEq hLo
                    let rest1 := if c then stk.stack.eraseIdx d else stk.stack
                    obtain ⟨v, hAnfOp, hStkOp, hMatchV⟩ :=
                      step_unaryOp_exec_stateful op rt ov to resT hMo hResT { stk with stack := ov :: rest1 } rest1 rfl
                    left
                    refine ⟨anf.addBinding bn v, { stk with stack := v :: rest1 },
                      by rw [evalValuePS_unaryOp]; simp [lookupRef_of_lookupBinding hLo hSho, hAnfOp, Bind.bind, Except.bind, Pure.pure, Except.pure],
                      by rw [runOps_append]; unfold Lower.loadRefLive; rw [show (!Lower.listContains outerProt operand && Lower.isLastUse lu operand idx) = c from rfl, hLoad.1]; exact hStkOp,
                      ?_⟩
                    have hPop := statefulInv_popN hLoad.2.2 1
                    have hPush := statefulInv_push_bind hPop bn v
                    refine ⟨by simpa [rest1, StackState.push] using hPush, hInv.altEmpty, hInv.propsInv,
                      typedBind_addBinding hInv.tBind bn v resT hMatchV, hInv.tParam, hInv.tProp⟩
              · simp [hTag] at hChk
  | assert ref =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hD : st.sm.depth? ref with
      | none => simp [hD] at hChk
      | some d =>
          cases hTy : lookupType st.γB ref with
          | none => simp [hD, hTy] at hChk
          | some tr =>
              cases tr with
              | tInt | tBytes => simp [hD, hTy] at hChk
              | tBool =>
                  simp only [hD, hTy] at hChk
                  by_cases hTag : (st.tags[d]? == some .bind) = true
                  · simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk
                    subst hChk
                    have hTagEq : st.tags[d]? = some .bind := beq_iff_eq.mp hTag
                    have hLow := lowerValueP_assert progMethods props budget idx lu outerProt
                      localBindings constInts st.sm bn ref [] insideBranch arrayElems
                    rw [hLow]
                    have hNoIf : noFlatIfTokens
                        ((Lower.loadRefLive st.sm ref idx lu outerProt).1 ++ [.opcode "OP_VERIFY"]) = true := by
                      rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive]; simp [noFlatIfTokens]
                    refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                    obtain ⟨rv, hLr, hShr, hMr⟩ := hInv.tBind ref .tBool hTy
                    cases rv with
                    | vBigint _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMr
                    | vBool bv =>
                        let c := !Lower.listContains outerProt ref && Lower.isLastUse lu ref idx
                        have hLoad := runOps_loadBind c hInv.stkInv hD hTagEq hLr
                        let rest1 := if c then stk.stack.eraseIdx d else stk.stack
                        rw [runOps_append]
                        unfold Lower.loadRefLive
                        rw [show (!Lower.listContains outerProt ref && Lower.isLastUse lu ref idx) = c from rfl, hLoad.1]; dsimp only
                        cases bv with
                        | true =>
                            left
                            refine ⟨anf.addBinding bn (.vBool true), { stk with stack := rest1 },
                              by rw [evalValuePS_assert]; simp [lookupRef_of_lookupBinding hLr hShr, Bind.bind, Except.bind, Pure.pure, Except.pure],
                              by simp [rest1, runOps, stepNonIf, runOpcode, StackState.pop?, asBool?],
                              ?_⟩
                            have hPop := statefulInv_popN hLoad.2.2 1
                            have hS1 : SStateInv props cp γP st.γProp
                                ((Lower.loadRefLive st.sm ref idx lu outerProt).2.popN 1)
                                ((bringToTopSTags st.tags d c).drop 1) st.untouched st.γB anf { stk with stack := rest1 } :=
                              ⟨by simpa [Lower.loadRefLive, c, rest1] using hPop,
                               hInv.altEmpty, hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
                            exact sStateInv_addBinding_noPush hS1 bn (.vBool true) .tBool trivial
                        | false =>
                            right
                            refine ⟨.assertFailed, .assertFailed,
                              by rw [evalValuePS_assert]; simp [lookupRef_of_lookupBinding hLr hShr, Bind.bind, Except.bind],
                              by simp [runOps, stepNonIf, runOpcode, StackState.pop?, asBool?]⟩
                  · simp [hTag] at hChk
  | deserializeState pre =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      exact sim_statefulBinding_deserializeState progMethods props uc cp γP hDistProps
        budget idx lu outerProt constInts insideBranch arrayElems
        st st' anf stk bn pre loc hInv (by unfold checkStatefulBinding; exact hChk)
  | updateProp propName ref =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      by_cases hRO : props.any (fun q => q.readonly && q.name == propName) = true
      · simp [hRO] at hChk
      · simp only [hRO, Bool.false_eq_true, ↓reduceIte] at hChk
        have hNotRO : ∀ q ∈ props, q.readonly = true → q.name ≠ propName := by
          intro q hq hqRO hEq
          have hAny : props.any (fun q => q.readonly && q.name == propName) = true :=
            List.any_eq_true.mpr ⟨q, hq, by simp [hqRO, hEq]⟩
          exact hRO hAny
        cases hD : st.sm.depth? ref with | none => simp [hD] at hChk | some d =>
        cases hTy : lookupType st.γB ref with | none => simp [hD, hTy] at hChk | some t =>
        simp only [hD, hTy] at hChk
        by_cases hTag : (st.tags[d]? == some .bind) = true
        · simp only [hTag, ↓reduceIte] at hChk
          have hTagEq : st.tags[d]? = some .bind := beq_iff_eq.mp hTag
          let sm1 := (Lower.loadRefLive st.sm ref idx lu outerProt).2
          let smRenamed := match sm1 with | _ :: r => some propName :: r | [] => [some propName]
          cases insideBranch with
          | true =>
              simp only [Option.some.injEq] at hChk
              subst hChk
              have hLow := lowerValueP_updateProp_branch progMethods props budget idx lu outerProt
                localBindings constInts st.sm bn propName ref [] arrayElems
              rw [hLow]
              refine ⟨rfl, rfl, (Lower.loadRefLive st.sm ref idx lu outerProt).1, ?_, Or.inl ?_⟩
              · simp only [Lower.normalizeRaw, List.append_nil]
                exact structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_loadRefLive st.sm ref idx lu outerProt)
              · obtain ⟨v, hLr, hShr, hMr⟩ := hInv.tBind ref t hTy
                let c := !Lower.listContains outerProt ref && Lower.isLastUse lu ref idx
                have hLoad := runOps_loadBind c hInv.stkInv hD hTagEq hLr
                let rest1 := if c then stk.stack.eraseIdx d else stk.stack
                let stk1 : StackState := { stk with stack := v :: rest1 }
                have hPop1 := statefulInv_popN hLoad.2.2 1
                have hPushProp := statefulInv_push_prop hPop1 propName v
                have hSm1C : sm1 = some ref :: (if c then st.sm.eraseIdx d else st.sm) := hLoad.2.1
                let tl0 := if c then st.sm.eraseIdx d else st.sm
                have hInvRen : StatefulInv cp smRenamed
                    (.prop :: maskPropTags (sm1.popN 1) ((bringToTopSTags st.tags d c).drop 1) propName)
                    (anf.setProp propName v) stk1 := by
                  have hSm1Pop : (Lower.bringToTop st.sm ref c).2.popN 1 = tl0 := by
                    rw [hLoad.2.1]; simp [StackMap.popN, tl0]
                  have hP' : StatefulInv cp (some propName :: tl0)
                      (.prop :: maskPropTags tl0 ((bringToTopSTags st.tags d c).drop 1) propName)
                      (anf.setProp propName v) stk1 := by
                    simpa [hSm1Pop, tl0, Lower.loadRefLive, c, rest1, stk1,
                      StackMap.push, StackState.push] using hPushProp
                  simpa [smRenamed, sm1, hSm1C, tl0, StackMap.popN] using hP'
                have hSInv1 : SStateInv props cp γP ((propName, t) :: st.γProp)
                    smRenamed
                    (.prop :: maskPropTags (sm1.popN 1) ((bringToTopSTags st.tags d c).drop 1) propName)
                    (st.untouched.filter (· != propName)) st.γB (anf.setProp propName v) stk1 :=
                  ⟨hInvRen, hInv.altEmpty, propsInv_setProp hInv.propsInv propName v hNotRO,
                   hInv.tBind, hInv.tParam, typedProp_setProp_cons hInv.tProp propName v t hMr⟩
                have hSInv2 := sStateInv_addBinding_noPush hSInv1 bn v t hMr
                refine ⟨(anf.setProp propName v).addBinding bn v, stk1,
                  by rw [evalValuePS_updateProp]; simp [lookupRef_of_lookupBinding hLr hShr, Bind.bind, Except.bind, Pure.pure, Except.pure],
                  by unfold Lower.loadRefLive; rw [show (!Lower.listContains outerProt ref && Lower.isLastUse lu ref idx) = c from rfl]; exact hLoad.1,
                  by simpa [smRenamed, sm1] using hSInv2⟩
          | false =>
              simp only [Option.some.injEq] at hChk
              subst hChk
              have hLow := lowerValueP_updateProp_top progMethods props budget idx lu outerProt
                localBindings constInts st.sm bn propName ref [] arrayElems
              rw [hLow]
              have hNoIf : noFlatIfTokens
                  ((Lower.loadRefLive st.sm ref idx lu outerProt).1 ++ (Lower.removePropEntryOps smRenamed propName).1) = true := by
                rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive, noFlatIfTokens_removePropEntryOps]; rfl
              refine ⟨rfl, rfl, (Lower.loadRefLive st.sm ref idx lu outerProt).1 ++ (Lower.removePropEntryOps smRenamed propName).1, ?_, Or.inl ?_⟩
              · simp only [Lower.normalizeRaw]
                exact structureFlatIfs_of_noFlatIfTokens hNoIf
              · obtain ⟨v, hLr, hShr, hMr⟩ := hInv.tBind ref t hTy
                let c := !Lower.listContains outerProt ref && Lower.isLastUse lu ref idx
                have hLoad := runOps_loadBind c hInv.stkInv hD hTagEq hLr
                let rest1 := if c then stk.stack.eraseIdx d else stk.stack
                let stk1 : StackState := { stk with stack := v :: rest1 }
                have hPop1 := statefulInv_popN hLoad.2.2 1
                have hPushProp := statefulInv_push_prop hPop1 propName v
                have hSm1C : sm1 = some ref :: (if c then st.sm.eraseIdx d else st.sm) := hLoad.2.1
                let tl0 := if c then st.sm.eraseIdx d else st.sm
                have hInvRen : StatefulInv cp smRenamed
                    (.prop :: maskPropTags (sm1.popN 1) ((bringToTopSTags st.tags d c).drop 1) propName)
                    (anf.setProp propName v) stk1 := by
                  have hSm1Pop : (Lower.bringToTop st.sm ref c).2.popN 1 = tl0 := by
                    rw [hLoad.2.1]; simp [StackMap.popN, tl0]
                  have hP' : StatefulInv cp (some propName :: tl0)
                      (.prop :: maskPropTags tl0 ((bringToTopSTags st.tags d c).drop 1) propName)
                      (anf.setProp propName v) stk1 := by
                    simpa [hSm1Pop, tl0, Lower.loadRefLive, c, rest1, stk1,
                      StackMap.push, StackState.push] using hPushProp
                  simpa [smRenamed, sm1, hSm1C, tl0, StackMap.popN] using hP'
                have hLenTl0 : tl0.length = rest1.length := by
                  have hL := hInvRen.lenEq
                  simp [smRenamed, hSm1C, stk1] at hL; exact hL.symm
                have hClean := runOps_removePropEntryOps smRenamed propName (some propName) tl0 v rest1 stk1
                  (by simp [smRenamed, hSm1C, tl0]) hLenTl0 rfl
                dsimp only at hClean
                have hAux := removePropEntryAux_eq_depth? propName 1 tl0 rest1 hLenTl0
                cases hRestD : StackMap.depth? tl0 propName with
                | none =>
                    rw [hRestD] at hAux
                    have hCleanSm : (Lower.removePropEntryOps smRenamed propName).2 = smRenamed := by
                      rw [hClean.1, hAux.1]; simp [smRenamed, hSm1C, tl0]
                    have hCleanRun : runOps (Lower.removePropEntryOps smRenamed propName).1 stk1 = .ok stk1 := by
                      simpa [hAux.2, stk1] using hClean.2.2
                    have hSInv1 : SStateInv props cp γP ((propName, t) :: st.γProp)
                        (Lower.removePropEntryOps smRenamed propName).2
                        (.prop :: maskPropTags (sm1.popN 1) ((bringToTopSTags st.tags d c).drop 1) propName)
                        (st.untouched.filter (· != propName)) st.γB (anf.setProp propName v) stk1 :=
                      ⟨by rw [hCleanSm]; exact hInvRen, hInv.altEmpty, propsInv_setProp hInv.propsInv propName v hNotRO,
                       hInv.tBind, hInv.tParam, typedProp_setProp_cons hInv.tProp propName v t hMr⟩
                    have hSInv2 := sStateInv_addBinding_noPush hSInv1 bn v t hMr
                    refine ⟨(anf.setProp propName v).addBinding bn v, stk1,
                      by rw [evalValuePS_updateProp]; simp [lookupRef_of_lookupBinding hLr hShr, Bind.bind, Except.bind, Pure.pure, Except.pure],
                      by rw [runOps_append]; unfold Lower.loadRefLive; rw [show (!Lower.listContains outerProt ref && Lower.isLastUse lu ref idx) = c from rfl, hLoad.1]; exact hCleanRun,
                      by simpa [smRenamed, sm1, hSm1C, tl0, hRestD] using hSInv2⟩
                | some dOld =>
                    rw [hRestD] at hAux
                    have hLtOld : dOld < tl0.length := (depth?_some_getElem? hRestD).1
                    have hLtRen : dOld + 1 < smRenamed.length := by simp [smRenamed, hSm1C]; omega
                    have hInvEr := statefulInv_eraseIdx hInvRen (dOld + 1) hLtRen
                    have hCleanEq : (Lower.removePropEntryOps smRenamed propName).2 = some propName :: tl0.eraseIdx dOld := by
                      rw [hClean.1, hAux.1]
                    have hCleanRun : runOps (Lower.removePropEntryOps smRenamed propName).1 stk1 =
                        .ok { stk1 with stack := v :: rest1.eraseIdx dOld } := by
                      simpa [hAux.2] using hClean.2.2
                    have hSInv1 : SStateInv props cp γP ((propName, t) :: st.γProp)
                        (Lower.removePropEntryOps smRenamed propName).2
                        (.prop :: (maskPropTags (sm1.popN 1) ((bringToTopSTags st.tags d c).drop 1) propName).eraseIdx dOld)
                        (st.untouched.filter (· != propName)) st.γB (anf.setProp propName v)
                        { stk1 with stack := v :: rest1.eraseIdx dOld } :=
                      ⟨by rw [hCleanEq]; simpa [smRenamed, sm1, hSm1C, tl0, stk1, StackMap.popN] using hInvEr,
                       hInv.altEmpty, propsInv_setProp hInv.propsInv propName v hNotRO,
                       hInv.tBind, hInv.tParam, typedProp_setProp_cons hInv.tProp propName v t hMr⟩
                    have hSInv2 := sStateInv_addBinding_noPush hSInv1 bn v t hMr
                    refine ⟨(anf.setProp propName v).addBinding bn v, { stk1 with stack := v :: rest1.eraseIdx dOld },
                      by rw [evalValuePS_updateProp]; simp [lookupRef_of_lookupBinding hLr hShr, Bind.bind, Except.bind, Pure.pure, Except.pure],
                      by rw [runOps_append]; unfold Lower.loadRefLive; rw [show (!Lower.listContains outerProt ref && Lower.isLastUse lu ref idx) = c from rfl, hLoad.1]; exact hCleanRun,
                      by simpa [smRenamed, sm1, hSm1C, tl0, hRestD] using hSInv2⟩
        · simp [hTag] at hChk
  | getStateScript =>
      let gssProt := if stateProt.isEmpty then outerProt else outerProt ++ stateProt
      cases hG : checkGetStateScript props st.γProp gssProt st.sm st.tags st.untouched bn with
      | none =>
          have hG' := hG; dsimp only [gssProt] at hG'
          rw [hG'] at hChk; cases hChk
      | some resG =>
          rcases resG with ⟨sm', tags'⟩
          have hG' := hG; dsimp only [gssProt] at hG'
          rw [hG'] at hChk
          simp only [Option.some.injEq] at hChk; subst hChk
          have hLow := lowerValueP_getStateScript progMethods props budget idx lu outerProt
            localBindings constInts st.sm bn [] insideBranch arrayElems stateProt
          rw [hLow]
          have hStruct := structureFlatIfs_lowerGetStateScriptOpsLive st.sm bn props idx lu gssProt
          have hRun := runOps_getStateScript_stateful hInv.stkInv hInv.propsInv hInv.tProp hG
          refine ⟨hStruct.2.trans hRun.1.symm, rfl, _, hStruct.1, ?_⟩
          cases hSer : ANF.Eval.serializeStatePropsChecked props anf with
          | error e =>
              have hErr := hRun.2; simp only [hSer] at hErr
              obtain ⟨eStk, hE⟩ := hErr
              right; exact ⟨e, eStk, by rw [evalValuePS_getStateScript]; simp [hSer, Bind.bind, Except.bind], hE⟩
          | ok stateBs =>
              have hOk := hRun.2; simp only [hSer] at hOk
              obtain ⟨stk', hRunStk, hAlt', hInv'⟩ := hOk
              left
              refine ⟨anf.addBinding bn (.vBytes stateBs), stk',
                by rw [evalValuePS_getStateScript]; simp [hSer, Bind.bind, Except.bind, Pure.pure, Except.pure],
                hRunStk,
                ⟨hInv', hAlt'.trans hInv.altEmpty, hInv.propsInv,
                 typedBind_addBinding hInv.tBind bn (.vBytes stateBs) .tBytes trivial,
                 hInv.tParam, hInv.tProp⟩⟩
  | addOutput sat vs pre =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hA : checkAddOutput props idx lu outerProt st.γB st.sm st.tags sat vs bn with
      | none => simp [hA] at hChk
      | some resA =>
          rcases resA with ⟨sm', tags'⟩
          simp only [hA, Option.some.injEq] at hChk; subst hChk
          have hLow := lowerValueP_addOutput progMethods props budget idx lu outerProt
            localBindings constInts st.sm bn sat vs pre [] insideBranch arrayElems
          rw [hLow]
          have hStruct := structureFlatIfs_lowerAddOutputOpsLive st.sm bn sat vs props idx lu outerProt
          have hRun := runOps_addOutput_chk hInv.stkInv hInv.tBind hA
          obtain ⟨satI, argVs, hSatL, hVsL, hSm', hBody⟩ := hRun
          refine ⟨hStruct.2.trans hSm'.symm, rfl, _, hStruct.1, ?_⟩
          cases hSer : ANF.Eval.serializeAddOutputValsChecked argVs (props.filter (fun p => !p.readonly)) ByteArray.empty with
          | error e =>
              simp only [hSer] at hBody
              obtain ⟨eStk, hE⟩ := hBody
              right
              refine ⟨e, eStk, ?_, hE⟩
              rw [evalValuePS_addOutput]
              simp [hSatL, hVsL, ANF.Eval.valueAsNum?, hSer, Bind.bind, Except.bind]
          | ok stateBs =>
              simp only [hSer] at hBody
              have hHasEq := hasStateSection_eq_any props
              cases hOut : ANF.Eval.computeStateOutputChecked cp stateBs satI (Lower.hasStateSection props) with
              | error e =>
                  simp only [hOut] at hBody
                  obtain ⟨eStk, hE⟩ := hBody
                  right
                  refine ⟨e, eStk, ?_, hE⟩
                  rw [evalValuePS_addOutput, ← hHasEq]
                  simp [hSatL, hVsL, ANF.Eval.valueAsNum?, hSer, hOut, Bind.bind, Except.bind]
              | ok outBs =>
                  simp only [hOut] at hBody
                  obtain ⟨stk', hRunStk, hAlt', hInv'⟩ := hBody
                  left
                  refine ⟨({ anf with outputs := anf.outputs ++ [ANF.Eval.Output.state satI argVs] }).addBinding bn (.vBytes outBs), stk',
                    by rw [evalValuePS_addOutput, ← hHasEq]; simp [hSatL, hVsL, ANF.Eval.valueAsNum?, hSer, hOut, Bind.bind, Except.bind, Pure.pure, Except.pure],
                    hRunStk, ?_⟩
                  have hInvOut : StatefulInv cp sm' tags'
                      (({ anf with outputs := anf.outputs ++ [ANF.Eval.Output.state satI argVs] }).addBinding bn (.vBytes outBs)) stk' := by
                    refine ⟨hInv'.lenEq, hInv'.tagsLenEq, fun i nm hi => ?_, hInv'.txCtxEq⟩
                    have hs := hInv'.slotEq i nm hi
                    cases htg : tags'[i]? <;> rw [htg] at hs <;> exact hs
                  refine ⟨hInvOut, hAlt'.trans hInv.altEmpty, hInv.propsInv,
                    typedBind_addBinding hInv.tBind bn (.vBytes outBs) .tBytes trivial,
                    hInv.tParam, hInv.tProp⟩
  | addRawOutput sat scr =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hA : checkAddRawOutput idx lu outerProt st.γB st.sm st.tags sat scr bn with
      | none => simp [hA] at hChk
      | some resA =>
          rcases resA with ⟨sm', tags'⟩
          simp only [hA, Option.some.injEq] at hChk; subst hChk
          have hLow := lowerValueP_addRawOutput progMethods props budget idx lu outerProt
            localBindings constInts st.sm bn sat scr [] insideBranch arrayElems
          rw [hLow]
          have hStruct := structureFlatIfs_lowerAddRawOutputOpsLive st.sm bn sat scr idx lu outerProt
          have hRun := runOps_addRawOutput_chk hInv.stkInv hInv.tBind hA
          obtain ⟨satI, scrBs, hSatL, hScrL, hSm', hBody⟩ := hRun
          refine ⟨hStruct.2.trans hSm'.symm, rfl, _, hStruct.1, ?_⟩
          cases hOut : ANF.Eval.buildRawOutputChecked satI scrBs with
          | error e =>
              simp only [hOut] at hBody
              obtain ⟨eStk, hE⟩ := hBody
              right
              refine ⟨e, eStk, ?_, hE⟩
              rw [evalValuePS_addRawOutput]
              simp [hSatL, hScrL,
                ANF.Eval.valueAsNum?, ANF.Eval.valueAsBytesNum?, hOut, Bind.bind, Except.bind]
          | ok outBs =>
              simp only [hOut] at hBody
              obtain ⟨stk', hRunStk, hAlt', hInv'⟩ := hBody
              left
              refine ⟨({ anf with outputs := anf.outputs ++ [ANF.Eval.Output.rawScript satI scrBs] }).addBinding bn (.vBytes outBs), stk',
                by rw [evalValuePS_addRawOutput]; simp [hSatL, hScrL, ANF.Eval.valueAsNum?, ANF.Eval.valueAsBytesNum?, hOut, Bind.bind, Except.bind, Pure.pure, Except.pure],
                hRunStk, ?_⟩
              have hInvOut : StatefulInv cp sm' tags'
                  (({ anf with outputs := anf.outputs ++ [ANF.Eval.Output.rawScript satI scrBs] }).addBinding bn (.vBytes outBs)) stk' := by
                refine ⟨hInv'.lenEq, hInv'.tagsLenEq, fun i nm hi => ?_, hInv'.txCtxEq⟩
                have hs := hInv'.slotEq i nm hi
                cases htg : tags'[i]? <;> rw [htg] at hs <;> exact hs
              refine ⟨hInvOut, hAlt'.trans hInv.altEmpty, hInv.propsInv,
                typedBind_addBinding hInv.tBind bn (.vBytes outBs) .tBytes trivial,
                hInv.tParam, hInv.tProp⟩
  | addDataOutput sat scr =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      cases hA : checkAddRawOutput idx lu outerProt st.γB st.sm st.tags sat scr bn with
      | none => simp [hA] at hChk
      | some resA =>
          rcases resA with ⟨sm', tags'⟩
          simp only [hA, Option.some.injEq] at hChk; subst hChk
          have hLow := lowerValueP_addDataOutput progMethods props budget idx lu outerProt
            localBindings constInts st.sm bn sat scr [] insideBranch arrayElems
          rw [hLow]
          have hStruct := structureFlatIfs_lowerAddRawOutputOpsLive st.sm bn sat scr idx lu outerProt
          have hRun := runOps_addRawOutput_chk hInv.stkInv hInv.tBind hA
          obtain ⟨satI, scrBs, hSatL, hScrL, hSm', hBody⟩ := hRun
          refine ⟨hStruct.2.trans hSm'.symm, rfl, _, hStruct.1, ?_⟩
          cases hOut : ANF.Eval.buildRawOutputChecked satI scrBs with
          | error e =>
              simp only [hOut] at hBody
              obtain ⟨eStk, hE⟩ := hBody
              right
              refine ⟨e, eStk, ?_, hE⟩
              rw [evalValuePS_addDataOutput]
              simp [hSatL, hScrL,
                ANF.Eval.valueAsNum?, ANF.Eval.valueAsBytesNum?, hOut, Bind.bind, Except.bind]
          | ok outBs =>
              simp only [hOut] at hBody
              obtain ⟨stk', hRunStk, hAlt', hInv'⟩ := hBody
              left
              refine ⟨({ anf with outputs := anf.outputs ++ [ANF.Eval.Output.dataOnly satI scrBs] }).addBinding bn (.vBytes outBs), stk',
                by rw [evalValuePS_addDataOutput]; simp [hSatL, hScrL, ANF.Eval.valueAsNum?, ANF.Eval.valueAsBytesNum?, hOut, Bind.bind, Except.bind, Pure.pure, Except.pure],
                hRunStk, ?_⟩
              have hInvOut : StatefulInv cp sm' tags'
                  (({ anf with outputs := anf.outputs ++ [ANF.Eval.Output.dataOnly satI scrBs] }).addBinding bn (.vBytes outBs)) stk' := by
                refine ⟨hInv'.lenEq, hInv'.tagsLenEq, fun i nm hi => ?_, hInv'.txCtxEq⟩
                have hs := hInv'.slotEq i nm hi
                cases htg : tags'[i]? <;> rw [htg] at hs <;> exact hs
              refine ⟨hInvOut, hAlt'.trans hInv.altEmpty, hInv.propsInv,
                typedBind_addBinding hInv.tBind bn (.vBytes outBs) .tBytes trivial,
                hInv.tParam, hInv.tProp⟩
  | call func args =>
      have hSp0 : stateProt = [] := hSp rfl; subst hSp0
      by_cases hExt : isPreimageExtractor func = true
      · simp only [hExt, ↓reduceIte] at hChk
        cases args with
        | nil => simp at hChk
        | cons pre r1 =>
            cases r1 with
            | cons _ _ => simp at hChk
            | nil =>
                cases hD : st.sm.depth? pre with | none => simp [hD] at hChk | some d =>
                cases hTy : lookupType st.γB pre with
                | none => simp [hD, hTy] at hChk
                | some __ty => cases __ty with
                | tInt | tBool => simp [hD, hTy] at hChk
                | tBytes =>
                    simp only [hD, hTy] at hChk
                    by_cases hTag : (st.tags[d]? == some .bind) = true
                    · simp only [hTag, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                      have hTagEq : st.tags[d]? = some .bind := beq_iff_eq.mp hTag
                      have hLow := lowerValueP_call_extractor progMethods props budget idx lu
                        outerProt localBindings constInts st.sm bn func pre [] insideBranch arrayElems hExt
                      rw [hLow]
                      have hNoIf : noFlatIfTokens
                          ((Lower.loadRefLive st.sm pre idx lu outerProt).1 ++ Lower.extractorBody func) = true := by
                        rw [noFlatIfTokens_append, noFlatIfTokens_loadRefLive, noFlatIfTokens_extractorBody func]; rfl
                      refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                      obtain ⟨pv, hLp, hShp, hMp⟩ := hInv.tBind pre .tBytes hTy
                      cases pv with
                      | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMp
                      | vBytes preBs =>
                          let c := !Lower.listContains outerProt pre && Lower.isLastUse lu pre idx
                          have hLoad := runOps_loadBind c hInv.stkInv hD hTagEq hLp
                          let rest1 := if c then stk.stack.eraseIdx d else stk.stack
                          have hExtRun := runOps_extractorBody func (.vBytes preBs) preBs rest1
                            { stk with stack := .vBytes preBs :: rest1 } hExt rfl rfl
                          rw [runOps_append]
                          unfold Lower.loadRefLive
                          rw [show (!Lower.listContains outerProt pre && Lower.isLastUse lu pre idx) = c from rfl, hLoad.1]; dsimp only
                          have hSW : func.startsWith "extract" = true := startsWith_extract_of_isPreimageExtractor hExt
                          cases hEv : ANF.Eval.evalExtractor? func [.vBytes preBs] with
                          | error e =>
                              simp only [hEv] at hExtRun
                              obtain ⟨eStk, hE⟩ := hExtRun
                              right
                              refine ⟨e, eStk, ?_, hE⟩
                              rw [evalValuePS_call]
                              simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding hLp hShp,
                                ANF.Eval.callBuiltinStateful?, hSW, hEv, Bind.bind, Except.bind, Pure.pure, Except.pure]
                          | ok optRes =>
                              cases optRes with
                              | none => simp only [hEv] at hExtRun
                              | some resV =>
                                  simp only [hEv] at hExtRun
                                  have hMatchV := evalExtractor?_valMatchesType func (.vBytes preBs) resV hExt hEv
                                  left
                                  refine ⟨anf.addBinding bn resV, { stk with stack := resV :: rest1 },
                                    by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding hLp hShp, ANF.Eval.callBuiltinStateful?, hSW, hEv, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                    hExtRun, ?_⟩
                                  have hPop := statefulInv_popN hLoad.2.2 1
                                  have hPush := statefulInv_push_bind hPop bn resV
                                  refine ⟨by simpa [rest1, StackState.push] using hPush, hInv.altEmpty, hInv.propsInv,
                                    typedBind_addBinding hInv.tBind bn resV (extractorRetType func) hMatchV,
                                    hInv.tParam, hInv.tProp⟩
                    · simp [hTag] at hChk
      · simp only [hExt] at hChk
        by_cases hBCO : (func == "buildChangeOutput") = true
        · simp only [hBCO, ↓reduceIte] at hChk
          have hFunc : func = "buildChangeOutput" := beq_iff_eq.mp hBCO; subst hFunc
          cases args with
          | cons pkh r1 =>
              cases r1 with
              | cons amount r2 =>
                  cases r2 with
                  | nil =>
                      cases hC : checkBuildChangeOutput idx lu outerProt st.γB st.sm st.tags pkh amount bn with
                      | none => simp [hC] at hChk
                      | some resC =>
                          rcases resC with ⟨sm', tags'⟩
                          simp only [hC, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                          have hLow := lowerValueP_call_buildChangeOutput progMethods props budget idx lu
                            outerProt localBindings constInts st.sm bn pkh amount [] insideBranch arrayElems
                          rw [hLow]
                          have hRun := runOps_buildChangeOutput_chk hInv.stkInv hInv.tBind hC
                          obtain ⟨pkhBs, amtI, hPkhL, hAmtL, hSm', hBody⟩ := hRun
                          have hNotExtBCO : String.startsWith "buildChangeOutput" "extract" = false := by decide +kernel
                          refine ⟨hSm'.symm, rfl, _,
                            structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_lowerBuildChangeOutputOps st.sm bn pkh amount idx lu outerProt), ?_⟩
                          cases hOut : ANF.Eval.buildChangeOutputChecked pkhBs amtI with
                          | error e =>
                              simp only [hOut] at hBody
                              obtain ⟨eStk, hE⟩ := hBody
                              right
                              refine ⟨e, eStk, ?_, hE⟩
                              rw [evalValuePS_call]
                              simp [List.mapM_cons, List.mapM_nil, hPkhL,
                                hAmtL, ANF.Eval.callBuiltinStateful?,
                                hNotExtBCO, ANF.Eval.valueAsBytesNum?, ANF.Eval.valueAsNum?,
                                hOut, Bind.bind, Except.bind, Pure.pure, Except.pure]
                          | ok outBs =>
                              simp only [hOut] at hBody
                              obtain ⟨stk', hRunStk, hAlt', hInv'⟩ := hBody
                              left
                              refine ⟨anf.addBinding bn (.vBytes outBs), stk',
                                by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, hPkhL, hAmtL, ANF.Eval.callBuiltinStateful?, hNotExtBCO, ANF.Eval.valueAsBytesNum?, ANF.Eval.valueAsNum?, hOut, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                hRunStk,
                                ⟨hInv', hAlt'.trans hInv.altEmpty, hInv.propsInv,
                                 typedBind_addBinding hInv.tBind bn (.vBytes outBs) .tBytes trivial,
                                 hInv.tParam, hInv.tProp⟩⟩
                  | cons _ _ => simp at hChk
              | nil => simp at hChk
          | nil => simp at hChk
        · simp only [hBCO] at hChk
          by_cases hCSO : (func == "computeStateOutput") = true
          · simp only [hCSO, ↓reduceIte] at hChk
            have hFunc : func = "computeStateOutput" := beq_iff_eq.mp hCSO; subst hFunc
            cases args with
            | cons pre r1 =>
                cases r1 with
                | cons stateBs r2 =>
                    cases r2 with
                    | cons amt r3 =>
                        cases r3 with
                        | nil =>
                            cases hC : checkComputeStateOutput idx lu outerProt st.γB st.sm st.tags pre stateBs amt bn with
                            | none => simp [hC] at hChk
                            | some resC =>
                                rcases resC with ⟨sm', tags'⟩
                                simp only [hC, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                have hLow := lowerValueP_call_computeStateOutput progMethods props budget idx lu
                                  outerProt localBindings constInts st.sm bn pre stateBs amt [] insideBranch arrayElems
                                rw [hLow]
                                have hStruct := structureFlatIfs_lowerComputeStateOutputOps st.sm bn pre stateBs amt idx lu outerProt (Lower.hasStateSection props)
                                have hRun := runOps_computeStateOutput_chk (Lower.hasStateSection props) hInv.stkInv hInv.tBind hC
                                obtain ⟨preV, stBs, amtI, hPreL, hStL, hAmtL, hSm', hBody⟩ := hRun
                                have hHasEq := hasStateSection_eq_any props
                                have hNotExtCSO : String.startsWith "computeStateOutput" "extract" = false := by decide +kernel
                                refine ⟨hStruct.2.trans hSm'.symm, rfl, _, hStruct.1, ?_⟩
                                cases hOut : ANF.Eval.computeStateOutputChecked cp stBs amtI (Lower.hasStateSection props) with
                                | error e =>
                                    simp only [hOut] at hBody
                                    obtain ⟨eStk, hE⟩ := hBody
                                    right
                                    refine ⟨e, eStk, ?_, hE⟩
                                    rw [evalValuePS_call, ← hHasEq]
                                    simp [List.mapM_cons, List.mapM_nil, hPreL,
                                      hStL, hAmtL,
                                      ANF.Eval.callBuiltinStateful?, hNotExtCSO,
                                      ANF.Eval.valueAsBytesNum?, ANF.Eval.valueAsNum?,
                                      hOut, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                | ok outBs =>
                                    simp only [hOut] at hBody
                                    obtain ⟨stk', hRunStk, hAlt', hInv'⟩ := hBody
                                    left
                                    refine ⟨anf.addBinding bn (.vBytes outBs), stk',
                                      by rw [evalValuePS_call, ← hHasEq]; simp [List.mapM_cons, List.mapM_nil, hPreL, hStL, hAmtL, ANF.Eval.callBuiltinStateful?, hNotExtCSO, ANF.Eval.valueAsBytesNum?, ANF.Eval.valueAsNum?, hOut, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                      hRunStk,
                                      ⟨hInv', hAlt'.trans hInv.altEmpty, hInv.propsInv,
                                       typedBind_addBinding hInv.tBind bn (.vBytes outBs) .tBytes trivial,
                                       hInv.tParam, hInv.tProp⟩⟩
                        | cons _ _ => simp at hChk
                    | nil => simp at hChk
                | nil => simp at hChk
            | nil => simp at hChk
          · simp only [hCSO] at hChk
            by_cases hCSOH : (func == "computeStateOutputHash") = true
            · simp only [hCSOH, ↓reduceIte] at hChk
              have hFunc : func = "computeStateOutputHash" := beq_iff_eq.mp hCSOH; subst hFunc
              cases args with
              | cons pre r1 =>
                  cases r1 with
                  | cons stateBs r2 =>
                      cases r2 with
                      | nil =>
                          cases hC : checkComputeStateOutputHash idx lu outerProt st.γB st.sm st.tags pre stateBs bn with
                          | none => simp [hC] at hChk
                          | some resC =>
                              rcases resC with ⟨sm', tags'⟩
                              simp only [hC, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                              have hLow := lowerValueP_call_computeStateOutputHash progMethods props budget idx lu
                                outerProt localBindings constInts st.sm bn pre stateBs [] insideBranch arrayElems
                              rw [hLow]
                              have hStruct := structureFlatIfs_lowerComputeStateOutputHashOps st.sm bn pre stateBs idx lu outerProt (Lower.hasStateSection props)
                              have hRun := runOps_computeStateOutputHash_chk (Lower.hasStateSection props) hInv.stkInv hInv.tBind hC
                              obtain ⟨preBs, stBs, hPreL, hStL, hSm', hBody⟩ := hRun
                              have hHasEq := hasStateSection_eq_any props
                              have hNotExtCSOH : String.startsWith "computeStateOutputHash" "extract" = false := by decide +kernel
                              refine ⟨hStruct.2.trans hSm'.symm, rfl, _, hStruct.1, ?_⟩
                              cases hOut : ANF.Eval.computeStateOutputHashChecked cp preBs stBs (Lower.hasStateSection props) with
                              | error e =>
                                  simp only [hOut] at hBody
                                  obtain ⟨eStk, hE⟩ := hBody
                                  right
                                  refine ⟨e, eStk, ?_, hE⟩
                                  rw [evalValuePS_call, ← hHasEq]
                                  simp [List.mapM_cons, List.mapM_nil, hPreL, hStL,
                                    ANF.Eval.callBuiltinStateful?, hNotExtCSOH,
                                    ANF.Eval.valueAsBytesNum?, hOut,
                                    Bind.bind, Except.bind, Pure.pure, Except.pure]
                              | ok hashBs =>
                                  simp only [hOut] at hBody
                                  obtain ⟨stk', hRunStk, hAlt', hInv'⟩ := hBody
                                  left
                                  refine ⟨anf.addBinding bn (.vBytes hashBs), stk',
                                    by rw [evalValuePS_call, ← hHasEq]; simp [List.mapM_cons, List.mapM_nil, hPreL, hStL, ANF.Eval.callBuiltinStateful?, hNotExtCSOH, ANF.Eval.valueAsBytesNum?, hOut, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                    hRunStk,
                                    ⟨hInv', hAlt'.trans hInv.altEmpty, hInv.propsInv,
                                     typedBind_addBinding hInv.tBind bn (.vBytes hashBs) .tBytes trivial,
                                     hInv.tParam, hInv.tProp⟩⟩
                      | cons _ _ => simp at hChk
                  | nil => simp at hChk
              | nil => simp at hChk
            simp only [hCSOH] at hChk
            by_cases hLen : (func == "len") = true
            · simp only [hLen, ↓reduceIte] at hChk
              have hFunc : func = "len" := beq_iff_eq.mp hLen; subst hFunc
              cases args with
              | cons arg r1 =>
                  cases r1 with
                  | nil =>
                      cases hA : checkSArgsLive idx lu outerProt [arg] st.γB [arg] [.tBytes] st.sm st.tags with
                      | none =>
                          simp only [hA] at hChk
                          cases hAi : checkSArgsLive idx lu outerProt [arg] st.γB [arg] [.tInt] st.sm st.tags with
                          | none => simp [hAi] at hChk
                          | some resA =>
                              rcases resA with ⟨sm1, t1⟩
                              simp only [hAi, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                              have hLow := lowerValueP_call_len progMethods props budget idx lu
                                outerProt localBindings constInts st.sm bn arg [] insideBranch arrayElems
                              rw [hLow]
                              obtain ⟨v0, rest1, hLa, hMa, hSm1, hRunA, hInv1⟩ :=
                                runOps_loadArgsLive_1 hInv.stkInv hInv.tBind hAi
                              have hNotExtLen : String.startsWith "len" "extract" = false := by decide +kernel
                              have hNoIf : noFlatIfTokens
                                  ((Lower.lowerArgsLive idx lu outerProt [arg] st.sm [arg]).1 ++
                                   [.opcode "OP_SIZE", .opcode "OP_NIP"]) = true := by
                                rw [noFlatIfTokens_append, noFlatIfTokens_lowerArgsLive]; simp [noFlatIfTokens]
                              refine ⟨by rw [hSm1], rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                              cases v0 with
                              | vBytes _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMa
                              | vBigint i =>
                                  let sz : Int := Int.ofNat (encodeMinimalLE i).size
                                  left
                                  refine ⟨anf.addBinding bn (.vBigint sz),
                                    { stk with stack := .vBigint sz :: rest1 },
                                    by rw [evalValuePS_call]; simp [sz, List.mapM_cons, List.mapM_nil, hLa, ANF.Eval.callBuiltinStateful?, ANF.Eval.valueAsBytesNum?, hNotExtLen, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                    by rw [runOps_append, hRunA]; simp [sz, runOps, stepNonIf, runOpcode, applyNip, StackState.push, Stack.Eval.asBytesNum?_vBigint],
                                    ?_⟩
                                  have hPop := statefulInv_popN hInv1 1
                                  have hPush := statefulInv_push_bind hPop bn (.vBigint sz)
                                  refine ⟨by simpa [StackState.push] using hPush, hInv.altEmpty, hInv.propsInv,
                                    typedBind_addBinding hInv.tBind bn (.vBigint sz) .tInt trivial,
                                    hInv.tParam, hInv.tProp⟩
                      | some resA =>
                          rcases resA with ⟨sm1, t1⟩
                          simp only [hA, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                          have hLow := lowerValueP_call_len progMethods props budget idx lu
                            outerProt localBindings constInts st.sm bn arg [] insideBranch arrayElems
                          rw [hLow]
                          obtain ⟨v0, rest1, hLa, hMa, hSm1, hRunA, hInv1⟩ :=
                            runOps_loadArgsLive_1 hInv.stkInv hInv.tBind hA
                          have hNotExtLen : String.startsWith "len" "extract" = false := by decide +kernel
                          have hNoIf : noFlatIfTokens
                              ((Lower.lowerArgsLive idx lu outerProt [arg] st.sm [arg]).1 ++
                               [.opcode "OP_SIZE", .opcode "OP_NIP"]) = true := by
                            rw [noFlatIfTokens_append, noFlatIfTokens_lowerArgsLive]; simp [noFlatIfTokens]
                          refine ⟨by rw [hSm1], rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                          cases v0 with
                          | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMa
                          | vBytes bs =>
                              left
                              refine ⟨anf.addBinding bn (.vBigint (Int.ofNat bs.size)),
                                { stk with stack := .vBigint (Int.ofNat bs.size) :: rest1 },
                                by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, hLa, ANF.Eval.callBuiltinStateful?, ANF.Eval.valueAsBytesNum?, hNotExtLen, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                by rw [runOps_append, hRunA]; simp [runOps, stepNonIf, runOpcode, applyNip, StackState.push, asBytesNum?, asBytes?],
                                ?_⟩
                              have hPop := statefulInv_popN hInv1 1
                              have hPush := statefulInv_push_bind hPop bn (.vBigint (Int.ofNat bs.size))
                              refine ⟨by simpa [StackState.push] using hPush, hInv.altEmpty, hInv.propsInv,
                                typedBind_addBinding hInv.tBind bn (.vBigint (Int.ofNat bs.size)) .tInt trivial,
                                hInv.tParam, hInv.tProp⟩
                  | cons _ _ => simp at hChk
              | nil => simp at hChk
            · simp only [hLen] at hChk
              by_cases hSub : (func == "substr") = true
              · simp only [hSub, ↓reduceIte] at hChk
                have hFunc : func = "substr" := beq_iff_eq.mp hSub; subst hFunc
                cases args with
                | cons data r1 =>
                    cases r1 with
                    | cons start r2 =>
                        cases r2 with
                        | cons len r3 =>
                            cases r3 with
                            | nil =>
                                cases hD1 : st.sm.depth? data with | none => simp [hD1] at hChk | some d1 =>
                                cases hT1 : lookupType st.γB data with
                                | none => simp [hD1, hT1] at hChk
                                | some __ty => cases __ty with
                                | tInt | tBool => simp [hD1, hT1] at hChk
                                | tBytes =>
                                    simp only [hD1, hT1, Bool.false_eq_true, ↓reduceIte] at hChk
                                    by_cases hTg1 : (st.tags[d1]? == some .bind) = true
                                    · simp only [hTg1, ↓reduceIte] at hChk
                                      have hTg1Eq : st.tags[d1]? = some .bind := beq_iff_eq.mp hTg1
                                      let c1 := Lower.operandConsume lu outerProt data [data, start, len] idx
                                      let sm1 := (Lower.loadRefOperand st.sm data [data, start, len] idx lu outerProt).2
                                      let t1 := bringToTopSTags st.tags d1 c1
                                      cases hD2 : sm1.depth? start with | none => simp [sm1, hD2] at hChk | some d2 =>
                                      cases hT2 : lookupType st.γB start with
                                      | none => simp [sm1, hD2, hT2] at hChk
                                      | some __ty => cases __ty with
                                      | tBytes | tBool => simp [sm1, hD2, hT2] at hChk
                                      | tInt =>
                                          simp only [sm1, hD2, hT2] at hChk
                                          by_cases hTg2 : (t1[d2]? == some .bind) = true
                                          · simp only [t1, c1, hTg2, ↓reduceIte] at hChk
                                            have hTg2Eq : t1[d2]? = some .bind := beq_iff_eq.mp hTg2
                                            let c2 := Lower.operandConsume lu outerProt start [data, start, len] idx
                                            let sm2 := (Lower.loadRefOperand sm1 start [data, start, len] idx lu outerProt).2
                                            let t2 := bringToTopSTags t1 d2 c2
                                            let smMid := (sm2.popN 2).push "_substr_right"
                                            let tMid := .dead :: t2.drop 2
                                            cases hD3 : smMid.depth? len with | none => simp [sm1, sm2, smMid, hD3] at hChk | some d3 =>
                                            cases hT3 : lookupType st.γB len with
                                            | none => simp [sm1, sm2, smMid, hD3, hT3] at hChk
                                            | some __ty => cases __ty with
                                            | tBytes | tBool => simp [sm1, sm2, smMid, hD3, hT3] at hChk
                                            | tInt =>
                                                simp only [sm1, sm2, smMid, hD3, hT3] at hChk
                                                by_cases hTg3 : (tMid[d3]? == some .bind) = true
                                                · simp only [tMid, t2, c2, t1, c1, hTg3, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                                                  have hTg3Eq : tMid[d3]? = some .bind := beq_iff_eq.mp hTg3
                                                  have hLow := lowerValueP_call_substr progMethods props budget idx lu
                                                    outerProt localBindings constInts st.sm bn data start len [] insideBranch arrayElems
                                                  rw [hLow]
                                                  have hNotExtSub : String.startsWith "substr" "extract" = false := by decide +kernel
                                                  have hNoIf : noFlatIfTokens
                                                      ((Lower.loadRefOperand st.sm data [data, start, len] idx lu outerProt).1 ++
                                                       (Lower.loadRefOperand sm1 start [data, start, len] idx lu outerProt).1 ++
                                                       [.opcode "OP_SPLIT", .nip] ++
                                                       (Lower.loadRefOperand smMid len [data, start, len] idx lu outerProt).1 ++
                                                       [.opcode "OP_SPLIT", .drop]) = true := by
                                                    simp only [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand]; simp [noFlatIfTokens]
                                                  refine ⟨rfl, rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                                                  obtain ⟨vD, hLD, hShD, hMD⟩ := hInv.tBind data .tBytes hT1
                                                  obtain ⟨vS, hLS, hShS, hMS⟩ := hInv.tBind start .tInt hT2
                                                  obtain ⟨vL, hLL, hShL, hML⟩ := hInv.tBind len .tInt hT3
                                                  cases vD with | vBigint _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMD | vBytes bs =>
                                                  cases vS with | vBytes _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hMS | vBigint sI =>
                                                  cases vL with | vBytes _ | vBool _ | vOpaque _ | vThis => simp [valMatchesType] at hML | vBigint lI =>
                                                  have hLoad1 := runOps_loadBind c1 hInv.stkInv hD1 hTg1Eq hLD
                                                  have hSafe2 : c2 = false ∨ 1 ≤ d2 := by
                                                    by_cases hEq : data = start
                                                    · subst hEq; left; unfold c2 Lower.operandConsume
                                                      have hLen : ([data, data, len].filter (· == data)).length ≥ 2 := by
                                                        simp only [List.filter_cons, beq_self_eq_true, ↓reduceIte, List.length_cons]
                                                        cases (len == data) <;> simp <;> omega
                                                      have hF : decide (([data, data, len].filter (· == data)).length ≤ 1) = false := decide_eq_false (by omega)
                                                      simp
                                                    · right
                                                      have ⟨_, hAt⟩ := depth?_some_getElem? hD2
                                                      cases d2 with
                                                      | zero =>
                                                          dsimp only [sm1, Lower.loadRefOperand] at hAt
                                                          rw [show Lower.operandConsume lu outerProt data [data, start, len] idx = c1 from rfl, hLoad1.2.1] at hAt
                                                          simp at hAt; exact absurd hAt hEq
                                                      | succ _ => omega
                                                  obtain ⟨r2, hRun2, hInv2⟩ :=
                                                    bringToTop_preserves_top1_s c2 hLoad1.2.2 rfl hD2 hTg2Eq hLS hSafe2
                                                  rw [runOps_append, runOps_append, runOps_append, runOps_append]
                                                  unfold Lower.loadRefOperand
                                                  rw [show Lower.operandConsume lu outerProt data [data, start, len] idx = c1 from rfl, hLoad1.1]; dsimp only
                                                  rw [show Lower.operandConsume lu outerProt start [data, start, len] idx = c2 from rfl, hRun2]; dsimp only
                                                  by_cases hSNeg : sI < 0
                                                  · right
                                                    refine ⟨.typeError "substr expects non-negative start",
                                                      .typeError "OP_SPLIT expects bytes and non-negative index",
                                                      by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding hLD hShD, lookupRef_of_lookupBinding hLS hShS, lookupRef_of_lookupBinding hLL hShL, ANF.Eval.callBuiltinStateful?, hNotExtSub, callBuiltin_substr_eq_tx, hSNeg, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                                      by simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hSNeg]⟩
                                                  · by_cases hSPast : bs.size < sI.toNat
                                                    · right
                                                      have hErrAnf : ∃ e1, (do let v ← ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf (.call "substr" [data, start, len]); return v.2.addBinding bn v.1) = .error e1 := by
                                                        rw [evalValuePS_call]
                                                        simp only [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding hLD hShD, lookupRef_of_lookupBinding hLS hShS, lookupRef_of_lookupBinding hLL hShL, ANF.Eval.callBuiltinStateful?, hNotExtSub, Bool.false_eq_true, ↓reduceIte, callBuiltin_substr_eq_tx, hSNeg, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                        by_cases hLN : lI < 0
                                                        · exact ⟨.typeError "substr expects non-negative length", by simp [hLN]⟩
                                                        · exact ⟨.typeError "substr out of bounds", by simp [hLN, show sI.toNat + lI.toNat > bs.size by omega]⟩
                                                      obtain ⟨e1, hE1⟩ := hErrAnf
                                                      exact ⟨e1, .unsupported "OP_SPLIT: index past end", hE1,
                                                        by simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hSNeg, hSPast]⟩
                                                    · let rightBs := bs.extract sI.toNat bs.size
                                                      have hSp1 : runOps [.opcode "OP_SPLIT", .nip]
                                                          { stk with stack := .vBigint sI :: .vBytes bs :: r2 } =
                                                          .ok { stk with stack := .vBytes rightBs :: r2 } := by
                                                        simp [rightBs, runOps, stepNonIf, runOpcode, popN, applyNip, StackState.push, StackState.pop?, asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hSNeg, hSPast]
                                                      rw [hSp1]; dsimp only
                                                      have hInvMid : StatefulInv cp smMid tMid anf { stk with stack := .vBytes rightBs :: r2 } := by
                                                        have hP := statefulInv_push_dead (statefulInv_popN hInv2 2) "_substr_right" (.vBytes rightBs)
                                                        simpa [smMid, tMid, StackState.push] using hP
                                                      let c3 := Lower.operandConsume lu outerProt len [data, start, len] idx
                                                      have hD3Pos : 1 ≤ d3 := by
                                                        cases d3 with
                                                        | zero => simp [tMid] at hTg3Eq
                                                        | succ _ => omega
                                                      obtain ⟨r3, hRun3, hInv3⟩ :=
                                                        bringToTop_preserves_top1_s c3 hInvMid rfl hD3 hTg3Eq hLL (Or.inr hD3Pos)
                                                      have hRun3' : runOps (Lower.bringToTop smMid len c3).1 { stk with stack := .vBytes rightBs :: r2 } =
                                                          .ok { stk with stack := .vBigint lI :: .vBytes rightBs :: r3 } := hRun3
                                                      have hOp3 : Lower.operandConsume lu outerProt len [data, start, len] idx = c3 := rfl
                                                      simp only [hOp3, smMid, sm2, sm1, Lower.loadRefOperand] at hRun3' ⊢
                                                      rw [hRun3']; dsimp only
                                                      have hRightSz : rightBs.size = bs.size - sI.toNat := by
                                                        have hL : rightBs.size = rightBs.toList.length := (RunarVerification.Crypto.WotsPlusSpec.toList_length _).symm
                                                        rw [hL, RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
                                                        dsimp only [rightBs]
                                                        have hData : (bs.extract sI.toNat bs.size).data = bs.data.extract sI.toNat bs.size := by
                                                          unfold ByteArray.extract ByteArray.copySlice
                                                          simp [show sI.toNat + (bs.size - sI.toNat) = bs.size by omega]
                                                        rw [hData, Array.toList_extract]; unfold List.extract
                                                        rw [List.length_take, List.length_drop, ← RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
                                                            RunarVerification.Crypto.WotsPlusSpec.toList_length]; omega
                                                      by_cases hLNeg : lI < 0
                                                      · right
                                                        refine ⟨.typeError "substr expects non-negative length",
                                                          .typeError "OP_SPLIT expects bytes and non-negative index",
                                                          by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding hLD hShD, lookupRef_of_lookupBinding hLS hShS, lookupRef_of_lookupBinding hLL hShL, ANF.Eval.callBuiltinStateful?, hNotExtSub, callBuiltin_substr_eq_tx, hSNeg, hLNeg, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                                          by simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hLNeg]⟩
                                                      · by_cases hLPast : rightBs.size < lI.toNat
                                                        · right
                                                          have hBound : bs.size < sI.toNat + lI.toNat := by omega
                                                          refine ⟨.typeError "substr out of bounds",
                                                            .unsupported "OP_SPLIT: index past end",
                                                            by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding hLD hShD, lookupRef_of_lookupBinding hLS hShS, lookupRef_of_lookupBinding hLL hShL, ANF.Eval.callBuiltinStateful?, hNotExtSub, callBuiltin_substr_eq_tx, hSNeg, hLNeg, show sI.toNat + lI.toNat > bs.size by omega, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                                            by simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hLNeg, hLPast]⟩
                                                        · have hExEq : rightBs.extract 0 lI.toNat = bs.extract sI.toNat (sI.toNat + lI.toNat) :=
                                                            byteArray_extract_extract_zero bs sI.toNat lI.toNat (by omega)
                                                          have hSp2 : runOps [.opcode "OP_SPLIT", .drop]
                                                              { stk with stack := .vBigint lI :: .vBytes rightBs :: r3 } =
                                                              .ok { stk with stack := .vBytes (bs.extract sI.toNat (sI.toNat + lI.toNat)) :: r3 } := by
                                                            simp [runOps, stepNonIf, runOpcode, popN, applyDrop, StackState.push, StackState.pop?, asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hLNeg, hLPast, hExEq]
                                                          left
                                                          have hNotGt : ¬(sI.toNat + lI.toNat > bs.size) := by omega
                                                          refine ⟨anf.addBinding bn (.vBytes (bs.extract sI.toNat (sI.toNat + lI.toNat))),
                                                            { stk with stack := .vBytes (bs.extract sI.toNat (sI.toNat + lI.toNat)) :: r3 },
                                                            by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, lookupRef_of_lookupBinding hLD hShD, lookupRef_of_lookupBinding hLS hShS, lookupRef_of_lookupBinding hLL hShL, ANF.Eval.callBuiltinStateful?, hNotExtSub, callBuiltin_substr_eq_tx, hSNeg, hLNeg, hNotGt, Bind.bind, Except.bind, Pure.pure, Except.pure],
                                                            hSp2, ?_⟩
                                                          have hPop := statefulInv_popN hInv3 2
                                                          have hPush := statefulInv_push_bind hPop bn (.vBytes (bs.extract sI.toNat (sI.toNat + lI.toNat)))
                                                          refine ⟨by simpa [StackState.push] using hPush, hInv.altEmpty, hInv.propsInv,
                                                            typedBind_addBinding hInv.tBind bn (.vBytes (bs.extract sI.toNat (sI.toNat + lI.toNat))) .tBytes trivial,
                                                            hInv.tParam, hInv.tProp⟩
                                                · simp [tMid, t2, c2, t1, c1, hTg3] at hChk
                                          · simp [t1, c1, hTg2] at hChk
                                    · simp [hTg1] at hChk
                            | cons _ _ => simp at hChk
                        | nil => simp at hChk
                    | nil => simp at hChk
                | nil => simp at hChk
              · simp only [hSub] at hChk
                cases hSig : simpleBuiltinSig? func with
                | none =>
                    simp only [hSig] at hChk
                    have hCallFuelEq : ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf (.call func args) =
                        ANF.Eval.evalValuePS props uc cp progMethods anf (.call func args) := by
                      unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePS ANF.Eval.evalValuePSNoCall; rfl
                    cases hPM : checkStatefulPureMath idx lu outerProt st bn func args with
                    | some stPM =>
                        simp only [hPM, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                        rw [hCallFuelEq]
                        exact sim_statefulBinding_pureMath progMethods props uc cp γP budget idx lu outerProt
                          constInts insideBranch arrayElems st stPM anf stk bn func args hInv hPM
                    | none =>
                        simp only [hPM, Bool.false_eq_true, ↓reduceIte] at hChk
                        cases hM : checkStatefulMath idx lu outerProt st bn func args with
                        | some stM =>
                            simp only [hM, Option.some.injEq] at hChk; subst hChk
                            rw [hCallFuelEq]
                            exact sim_statefulBinding_math progMethods props uc cp γP budget idx lu outerProt
                              constInts insideBranch arrayElems hM hInv
                        | none =>
                            simp only [hM] at hChk
                            rw [hCallFuelEq]
                            exact sim_statefulBinding_crypto progMethods props uc cp γP budget idx lu outerProt
                              constInts insideBranch arrayElems hChk hInv
                | some sig =>
                    rcases sig with ⟨argTys, retTy⟩
                    simp only [hSig] at hChk
                    cases hA : checkSArgsLive idx lu outerProt args st.γB args argTys st.sm st.tags with
                    | none => simp [hA] at hChk
                    | some resA =>
                        rcases resA with ⟨sm1, t1⟩
                        simp only [hA, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk; subst hChk
                        have hLow := lowerValueP_call_simple progMethods props budget idx lu
                          outerProt localBindings constInts st.sm bn func args [] insideBranch arrayElems hSig
                        rw [hLow]
                        have hNoIfOp : noFlatIfTokens ((Lower.builtinOpcode func).map (.opcode)) = true := by
                          have hFunc :
                              func = "sha256" ∨ func = "ripemd160" ∨ func = "hash160" ∨ func = "hash256" ∨
                              func = "checkSig" ∨ func = "cat" ∨ func = "abs" ∨ func = "min" ∨
                              func = "max" ∨ func = "within" ∨ func = "bool" ∨ func = "bin2num" ∨
                              func = "num2bin" ∨ func = "int2str" ∨ func = "toByteString" ∨
                              func = "pack" ∨ func = "unpack" := by
                            unfold simpleBuiltinSig? at hSig; split at hSig <;> simp_all
                          rcases hFunc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp [noFlatIfTokens, Lower.builtinOpcode]
                        have hNoIf : noFlatIfTokens
                            ((Lower.lowerArgsLive idx lu outerProt args st.sm args).1 ++
                             (Lower.builtinOpcode func).map (.opcode)) = true := by
                          rw [noFlatIfTokens_append, noFlatIfTokens_lowerArgsLive, hNoIfOp]; rfl
                        have hArity := simpleBuiltinSig?_arity hSig
                        have hArgsLen := checkSArgsLive_length hA
                        rcases hArity with hAr1 | hAr2 | hAr3
                        · rcases argTys with _ | ⟨t0, _ | _⟩ <;> try (simp at hAr1)
                          rcases args with _ | ⟨a0, _ | _⟩ <;> try (simp at hArgsLen)
                          obtain ⟨v0, rest1, hL0, hM0, hSm1, hRunA, hInv1⟩ :=
                            runOps_loadArgsLive_1 hInv.stkInv hInv.tBind hA
                          refine ⟨by rw [hSm1], rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                          have hExec := step_call_simple_exec func [t0] retTy hSig [v0]
                            (by simpa [StackMatchesTypes] using hM0)
                            { stk with stack := v0 :: rest1 } rest1 (by simp)
                          rw [runOps_append, hRunA]; dsimp only
                          rcases hExec with ⟨v, hAnfOp, hStkOp, hMatchV⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                          · left
                            refine ⟨anf.addBinding bn v, { stk with stack := v :: rest1 },
                              by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, hL0, callBuiltinStateful?_of_simple cp func _ stk.preimage hSig, hInv.stkInv.txCtxEq, hAnfOp, Bind.bind, Except.bind, Pure.pure, Except.pure],
                              hStkOp, ?_⟩
                            have hPop := statefulInv_popN hInv1 1
                            have hPush := statefulInv_push_bind hPop bn v
                            refine ⟨by simpa [StackState.push] using hPush, hInv.altEmpty, hInv.propsInv,
                              typedBind_addBinding hInv.tBind bn v retTy hMatchV, hInv.tParam, hInv.tProp⟩
                          · right
                            refine ⟨e1, e2, ?_, hStkErr⟩
                            rw [evalValuePS_call]
                            simp [List.mapM_cons, List.mapM_nil, hL0,
                              callBuiltinStateful?_of_simple cp func _ stk.preimage hSig, hInv.stkInv.txCtxEq, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                        · rcases argTys with _ | ⟨t0, _ | ⟨t1, _ | _⟩⟩ <;> try (simp at hAr2)
                          rcases args with _ | ⟨a0, _ | ⟨a1, _ | _⟩⟩ <;> try (simp at hArgsLen)
                          obtain ⟨v0, v1, rest2, hL0, hL1, hM0, hM1, hSm1, hRunA, hInv1⟩ :=
                            runOps_loadArgsLive_2 hInv.stkInv hInv.tBind hA
                          refine ⟨by rw [hSm1], rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                          have hExec := step_call_simple_exec func [t0, t1] retTy hSig [v0, v1]
                            ⟨hM0, hM1, trivial⟩ { stk with stack := v1 :: v0 :: rest2 } rest2 (by simp)
                          rw [runOps_append, hRunA]; dsimp only
                          rcases hExec with ⟨v, hAnfOp, hStkOp, hMatchV⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                          · left
                            refine ⟨anf.addBinding bn v, { stk with stack := v :: rest2 },
                              by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, hL0, hL1, callBuiltinStateful?_of_simple cp func _ stk.preimage hSig, hInv.stkInv.txCtxEq, hAnfOp, Bind.bind, Except.bind, Pure.pure, Except.pure],
                              hStkOp, ?_⟩
                            have hPop := statefulInv_popN hInv1 2
                            have hPush := statefulInv_push_bind hPop bn v
                            refine ⟨by simpa [StackState.push] using hPush, hInv.altEmpty, hInv.propsInv,
                              typedBind_addBinding hInv.tBind bn v retTy hMatchV, hInv.tParam, hInv.tProp⟩
                          · right
                            refine ⟨e1, e2, ?_, hStkErr⟩
                            rw [evalValuePS_call]
                            simp [List.mapM_cons, List.mapM_nil, hL0,
                              hL1, callBuiltinStateful?_of_simple cp func _ stk.preimage hSig,
                              hInv.stkInv.txCtxEq, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
                        · rcases argTys with _ | ⟨t0, _ | ⟨t1, _ | ⟨t2, _ | _⟩⟩⟩ <;> try (simp at hAr3)
                          rcases args with _ | ⟨a0, _ | ⟨a1, _ | ⟨a2, _ | _⟩⟩⟩ <;> try (simp at hArgsLen)
                          obtain ⟨v0, v1, v2, rest3, hL0, hL1, hL2, hM0, hM1, hM2, hSm1, hRunA, hInv1⟩ :=
                            runOps_loadArgsLive_3 hInv.stkInv hInv.tBind hA
                          refine ⟨by rw [hSm1], rfl, _, structureFlatIfs_of_noFlatIfTokens hNoIf, ?_⟩
                          have hExec := step_call_simple_exec func [t0, t1, t2] retTy hSig [v0, v1, v2]
                            ⟨hM0, hM1, hM2, trivial⟩ { stk with stack := v2 :: v1 :: v0 :: rest3 } rest3 (by simp)
                          rw [runOps_append, hRunA]; dsimp only
                          rcases hExec with ⟨v, hAnfOp, hStkOp, hMatchV⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                          · left
                            refine ⟨anf.addBinding bn v, { stk with stack := v :: rest3 },
                              by rw [evalValuePS_call]; simp [List.mapM_cons, List.mapM_nil, hL0, hL1, hL2, callBuiltinStateful?_of_simple cp func _ stk.preimage hSig, hInv.stkInv.txCtxEq, hAnfOp, Bind.bind, Except.bind, Pure.pure, Except.pure],
                              hStkOp, ?_⟩
                            have hPop := statefulInv_popN hInv1 3
                            have hPush := statefulInv_push_bind hPop bn v
                            refine ⟨by simpa [StackState.push] using hPush, hInv.altEmpty, hInv.propsInv,
                              typedBind_addBinding hInv.tBind bn v retTy hMatchV, hInv.tParam, hInv.tProp⟩
                          · right
                            refine ⟨e1, e2, ?_, hStkErr⟩
                            rw [evalValuePS_call]
                            simp [List.mapM_cons, List.mapM_nil, hL0,
                              hL1, hL2,
                              callBuiltinStateful?_of_simple cp func _ stk.preimage hSig, hInv.stkInv.txCtxEq, hAnfErr, Bind.bind, Except.bind, Pure.pure, Except.pure]
  | ifVal _ _ _ _ | loop _ _ _ _ _ | methodCall _ _ _ => simp at hIsNonCF
  | arrayLiteral _ | checkPreimage _ _ _ | rawScript _ _ _ =>
      simp at hChk

set_option maxRecDepth 1000 in
set_option maxHeartbeats 400000 in
mutual

theorem sim_statefulBinding (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (cp : ByteArray) (γP : List (String × ValType))
    (hDistProps : (props.map (·.name)).Nodup)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (st st' : SCheckState) (anf : ANF.Eval.State) (stk : StackState) (b : ANFBinding)
    (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hSp : Lower.valueHasGetStateScript b.value = false → stateProt = [])
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk)
    (hPreNone : ((!props.any (·.name == "txPreimage")) = true) → lookupType γP "txPreimage" = none → anf.lookupParam "txPreimage" = none)
    (hChk : checkStatefulBinding progMethods props uc γP budget idx lu outerProt constInts insideBranch arrayElems st b stateProt inInlinedHelper declaredArm = some st') :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt st.localBindings
      constInts st.sm b.name b.value [] insideBranch arrayElems stateProt inInlinedHelper declaredArm
    res.2.1 = st'.sm ∧
    res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
      SimResultS props cp γP st'
        (do let (v, s') ← ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf b.value
            return s'.addBinding b.name v)
        (runOps opsS stk) := by
  by_cases hIsNonCF : (match b.value with | .ifVal _ _ _ _ | .loop _ _ _ _ _ | .methodCall _ _ _ => false | _ => true) = true
  · exact sim_statefulBinding_nonCF progMethods props uc cp γP hDistProps budget idx lu outerProt
      constInts insideBranch arrayElems st st' anf stk b stateProt inInlinedHelper declaredArm
      hSp hInv hChk hIsNonCF
  · cases b; rename_i bn val loc
    dsimp only
    unfold checkStatefulBinding at hChk
    dsimp only [ANFBinding.name, ANFBinding.value] at hSp hChk hIsNonCF ⊢
    cases val with
    | ifVal cond thn els results =>
        cases hDc : st.sm.depth? cond with | none => simp [hDc] at hChk | some dC =>
        cases hTc : lookupType st.γB cond with
        | none => simp [hDc, hTc] at hChk
        | some __ty => cases __ty with
        | tInt | tBytes => simp [hDc, hTc] at hChk
        | tBool =>
            simp only [hDc, hTc] at hChk
            by_cases hTagC : (st.tags[dC]? == some .bind) = true
            · simp only [hTagC, ↓reduceIte] at hChk
              have hTagCEq : st.tags[dC]? = some .bind := beq_iff_eq.mp hTagC
              let cC := !Lower.listContains outerProt cond && Lower.isLastUse lu cond idx
              let sm1 := (Lower.loadRefLive st.sm cond idx lu outerProt).2
              let smBranch := sm1.popN 1
              let tBranch := (bringToTopSTags st.tags dC cC).drop 1
              let innerProt :=
                if results.isEmpty then Lower.computeBranchProtected smBranch lu idx outerProt
                else Lower.computeBranchProtected smBranch lu idx outerProt
                      ++ results.filter (fun n => (smBranch.depth? n).isSome)
              let stThnIn : SCheckState := { st with sm := smBranch, tags := tBranch, localBindings := thn.map (·.name) }
              let stElsIn : SCheckState := { st with sm := smBranch, tags := tBranch, localBindings := els.map (·.name) }
              let thnLU := Lower.extendLastUsesForHelpers progMethods props thn (Lower.computeLastUses thn)
              let elsLU := Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els)
              let preIfNames := smBranch.names
              let armDeclared := mkArmDeclared inInlinedHelper smBranch results els declaredArm
              cases hThn : checkStatefulBindings progMethods props uc γP budget 0 thnLU innerProt constInts true arrayElems stThnIn thn stateProt inInlinedHelper armDeclared with
              | none =>
                  have hThn' := hThn
                  dsimp only [cC, sm1, smBranch, tBranch, innerProt, stThnIn, thnLU, preIfNames, armDeclared, ANFBinding.name] at hThn'
                  rw [hThn'] at hChk; simp at hChk
              | some stThnBody =>
                  cases hEls : checkStatefulBindings progMethods props uc γP budget 0 elsLU innerProt constInts true arrayElems stElsIn els stateProt inInlinedHelper armDeclared with
                  | none =>
                      have hThn' := hThn; have hEls' := hEls
                      dsimp only [cC, sm1, smBranch, tBranch, innerProt, stThnIn, stElsIn, thnLU, elsLU, preIfNames, armDeclared, ANFBinding.name] at hThn' hEls'
                      rw [hThn', hEls'] at hChk; simp at hChk
                  | some stElsBody =>
                      have hThn' := hThn; have hEls' := hEls
                      dsimp only [cC, sm1, smBranch, tBranch, innerProt, stThnIn, stElsIn, thnLU, elsLU, preIfNames, armDeclared, ANFBinding.name] at hThn' hEls'
                      rw [hThn', hEls'] at hChk; dsimp only at hChk
                      cases hDrT : removeConsumedSTagsGo stThnBody.sm stThnBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stThnBody.sm) with
                      | none =>
                          have hDrT' := hDrT; dsimp only [preIfNames, smBranch, sm1] at hDrT'
                          rw [hDrT'] at hChk; cases hChk
                      | some pDrT =>
                          rcases pDrT with ⟨smThn, tThn⟩
                          cases hDrE : removeConsumedSTagsGo stElsBody.sm stElsBody.tags (Lower.drainBranchPrivateResidueDepths preIfNames stElsBody.sm) with
                          | none =>
                              have hDrT' := hDrT; have hDrE' := hDrE
                              dsimp only [preIfNames, smBranch, sm1] at hDrT' hDrE'
                              rw [hDrT', hDrE'] at hChk; cases hChk
                          | some pDrE =>
                              rcases pDrE with ⟨smEls, tEls⟩
                              have hDrT' := hDrT; have hDrE' := hDrE
                              dsimp only [preIfNames, smBranch, sm1] at hDrT' hDrE'
                              rw [hDrT', hDrE'] at hChk; dsimp only at hChk
                              obtain ⟨cv, hLc, hShc, hMc⟩ := hInv.tBind cond .tBool hTc
                              cases cv with
                              | vBigint _ | vBytes _ | vOpaque _ | vThis => simp [valMatchesType] at hMc
                              | vBool condB =>
                                  have hLoadC := runOps_loadBind cC hInv.stkInv hDc hTagCEq hLc
                                  let restC := if cC then stk.stack.eraseIdx dC else stk.stack
                                  let stk1 : StackState := { stk with stack := .vBool condB :: restC }
                                  let stkBranch : StackState := { stk1 with stack := restC }
                                  have hInvBranch : SStateInv props cp γP st.γProp smBranch tBranch st.untouched st.γB anf stkBranch :=
                                    ⟨by simpa [smBranch, tBranch, sm1, restC, stkBranch, stk1] using statefulInv_popN hLoadC.2.2 1,
                                     hInv.altEmpty, hInv.propsInv, hInv.tBind, hInv.tParam, hInv.tProp⟩
                                  have ⟨hSmThnBody, thnBodyS, hStructThnBody, hSimThnBody⟩ :=
                                    sim_statefulBindings progMethods props uc cp γP hDistProps budget 0
                                      thnLU innerProt constInts true arrayElems stThnIn stThnBody anf stkBranch thn stateProt inInlinedHelper armDeclared false hInvBranch hPreNone hThn
                                  have ⟨hSmElsBody, elsBodyS, hStructElsBody, hSimElsBody⟩ :=
                                    sim_statefulBindings progMethods props uc cp γP hDistProps budget 0
                                      elsLU innerProt constInts true arrayElems stElsIn stElsBody anf stkBranch els stateProt inInlinedHelper armDeclared false hInvBranch hPreNone hEls
                                  have hSmThnDr : (Lower.drainBranchPrivateResidue preIfNames stThnBody.sm).2 = smThn :=
                                    removeConsumedSTagsGo_sm_eq _ _ _ _ _ hDrT
                                  have hSmElsDr : (Lower.drainBranchPrivateResidue preIfNames stElsBody.sm).2 = smEls :=
                                    removeConsumedSTagsGo_sm_eq _ _ _ _ _ hDrE
                                  have hStructThn := structureFlatIfs_append hStructThnBody
                                    (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_removeConsumedAtDepths_go (Lower.drainBranchPrivateResidueDepths preIfNames stThnBody.sm) stThnBody.sm))
                                  have hStructEls := structureFlatIfs_append hStructElsBody
                                    (structureFlatIfs_of_noFlatIfTokens (noFlatIfTokens_removeConsumedAtDepths_go (Lower.drainBranchPrivateResidueDepths preIfNames stElsBody.sm) stElsBody.sm))
                                  have hSimThn : SimResultS props cp γP { stThnBody with sm := smThn, tags := tThn }
                                      (ANF.Eval.evalBindingsPSFuel props uc cp budget progMethods anf thn)
                                      (runOps (thnBodyS ++ (Lower.drainBranchPrivateResidue preIfNames stThnBody.sm).1) stkBranch) := by
                                    rw [runOps_append]
                                    rcases hSimThnBody with ⟨anfT, stkT, hAT, hST, hIT⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · rw [hST]; dsimp only
                                      have ⟨_, stkTF, hRunDr, hAltDr, hInvDr⟩ :=
                                        runOps_removeConsumedAtDepthsS_go _ stThnBody.sm stThnBody.tags anfT stkT smThn tThn hIT.stkInv hDrT
                                      exact Or.inl ⟨anfT, stkTF, hAT, hRunDr, ⟨hInvDr, hAltDr.trans hIT.altEmpty, hIT.propsInv, hIT.tBind, hIT.tParam, hIT.tProp⟩⟩
                                    · rw [hSE]; exact Or.inr ⟨e1, e2, hAE, rfl⟩
                                  have hSimEls : SimResultS props cp γP { stElsBody with sm := smEls, tags := tEls }
                                      (ANF.Eval.evalBindingsPSFuel props uc cp budget progMethods anf els)
                                      (runOps (elsBodyS ++ (Lower.drainBranchPrivateResidue preIfNames stElsBody.sm).1) stkBranch) := by
                                    rw [runOps_append]
                                    rcases hSimElsBody with ⟨anfE, stkE, hAE, hSE, hIE⟩ | ⟨e1, e2, hAE, hSE⟩
                                    · rw [hSE]; dsimp only
                                      have ⟨_, stkEF, hRunDr, hAltDr, hInvDr⟩ :=
                                        runOps_removeConsumedAtDepthsS_go _ stElsBody.sm stElsBody.tags anfE stkE smEls tEls hIE.stkInv hDrE
                                      exact Or.inl ⟨anfE, stkEF, hAE, hRunDr, ⟨hInvDr, hAltDr.trans hIE.altEmpty, hIE.propsInv, hIE.tBind, hIE.tParam, hIE.tProp⟩⟩
                                    · rw [hSE]; exact Or.inr ⟨e1, e2, hAE, rfl⟩
                                  have hThnSmEq : (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 thnLU innerProt stThnIn.localBindings constInts stThnIn.sm thn [] true arrayElems stateProt inInlinedHelper armDeclared).2).2 = smThn := by
                                    rw [hSmThnBody]; exact hSmThnDr
                                  have hElsSmEq : (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 elsLU innerProt stElsIn.localBindings constInts stElsIn.sm els [] true arrayElems stateProt inInlinedHelper armDeclared).2).2 = smEls := by
                                    rw [hSmElsBody]; exact hSmElsDr
                                  have hThnStrEq : structureFlatIfs ((Lower.lowerBindingsP progMethods props budget 0 thnLU innerProt stThnIn.localBindings constInts stThnIn.sm thn [] true arrayElems stateProt inInlinedHelper armDeclared).1 ++ (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 thnLU innerProt stThnIn.localBindings constInts stThnIn.sm thn [] true arrayElems stateProt inInlinedHelper armDeclared).2).1) = some (thnBodyS ++ (Lower.drainBranchPrivateResidue preIfNames stThnBody.sm).1) := by
                                    rw [hSmThnBody]; exact hStructThn
                                  have hElsStrEq : structureFlatIfs ((Lower.lowerBindingsP progMethods props budget 0 elsLU innerProt stElsIn.localBindings constInts stElsIn.sm els [] true arrayElems stateProt inInlinedHelper armDeclared).1 ++ (Lower.drainBranchPrivateResidue preIfNames (Lower.lowerBindingsP progMethods props budget 0 elsLU innerProt stElsIn.localBindings constInts stElsIn.sm els [] true arrayElems stateProt inInlinedHelper armDeclared).2).1) = some (elsBodyS ++ (Lower.drainBranchPrivateResidue preIfNames stElsBody.sm).1) := by
                                    rw [hSmElsBody]; exact hStructEls
                                  rw [lowerValueP_ifVal (stateProtected := stateProt) (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
                                  dsimp only [Lower.rawSlotsInScope, Lower.normalizeRaw, List.contains_nil,
                                    Bool.false_eq_true, ↓reduceIte]
                                  have hCondRun : runOps (Lower.loadRefLive st.sm cond idx lu outerProt).1 stk = .ok stk1 := hLoadC.1
                                  cases results <;>
                                  exact sim_statefulIfValPost progMethods props uc cp γP budget
                                    (Lower.loadRefLive st.sm cond idx lu outerProt).1 smBranch tBranch
                                    _ _ _ _ st { stThnBody with sm := smThn, tags := tThn } { stElsBody with sm := smEls, tags := tEls } st' bn cond thn els _ anf stk stk1 condB restC
                                    (noFlatIfTokens_loadRefLive st.sm cond idx lu outerProt)
                                    hLc hShc hCondRun rfl hInv.altEmpty hInvBranch
                                    hThnSmEq hElsSmEq
                                    ⟨_, hThnStrEq, hSimThn⟩
                                    ⟨_, hElsStrEq, hSimEls⟩ innerProt hChk
            · simp [hTagC] at hChk
    | loop count body iterVar start step =>
        have hSp0 : stateProt = [] := hSp rfl; subst hSp0
        by_cases hIn : (γP.any (·.1 == iterVar)) = true
        · simp [hIn] at hChk
        · have hNoIterB : (γP.any (·.1 == iterVar)) = false := Bool.eq_false_iff.mpr hIn
          simp only [hNoIterB, Bool.false_eq_true, ↓reduceIte] at hChk
          have hNoIter : (!γP.any (·.1 == iterVar)) = true := by
            simp [hNoIterB]
          let baseOuterRefs := Lower.bodyOuterRefs body iterVar
          let helperOuterRefs := Lower.bodyHelperOuterRefs progMethods props body iterVar
          let outerRefs :=
            match helperOuterRefs with
            | [] => baseOuterRefs
            | _ :: _ => baseOuterRefs ++ helperOuterRefs.filter (fun r => !Lower.listContains baseOuterRefs r)
          let naturalLU := Lower.extendLastUsesForHelpers progMethods props body (Lower.computeLastUses body)
          let nonFinalLU := Lower.clampLastUsesForOuter naturalLU outerRefs body.length
          let usedAfterLoop := outerRefs.filter fun r =>
            Lower.listContains outerProt r ||
            match Lower.lastUsesLookup lu r with
            | some idx' => decide (idx' > idx)
            | none      => false
          let finalLU :=
            match usedAfterLoop with
            | [] => naturalLU
            | _ :: _ => Lower.clampLastUsesForOuter naturalLU usedAfterLoop body.length
          let loopLocal := st.localBindings ++ body.map (·.name)
          let loopStateProt :=
            if Lower.bindingsHaveGetStateScript body then Lower.mutablePropNames props else []
          cases hLoop : checkStatefulLoopIters progMethods props uc γP budget finalLU nonFinalLU
              loopLocal constInts body iterVar insideBranch arrayElems st count loopStateProt inInlinedHelper declaredArm with
          | none =>
              have hLoop' := hLoop
              dsimp only [baseOuterRefs, helperOuterRefs, outerRefs, naturalLU, nonFinalLU, usedAfterLoop, finalLU, loopLocal, loopStateProt, ANFBinding.name] at hLoop'
              rw [hLoop'] at hChk; cases hChk
          | some stEnd =>
              have hLoop' := hLoop
              dsimp only [baseOuterRefs, helperOuterRefs, outerRefs, naturalLU, nonFinalLU, usedAfterLoop, finalLU, loopLocal, loopStateProt, ANFBinding.name] at hLoop'
              rw [hLoop'] at hChk
              simp only [Option.some.injEq] at hChk; subst hChk
              rw [lowerValueP_loop_stateful (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
              have ⟨hSmEnd, opsS, hStructEnd, hSimEnd⟩ :=
                sim_statefulLoopIters progMethods props uc cp γP hDistProps budget finalLU nonFinalLU
                  loopLocal constInts body iterVar hNoIter count insideBranch arrayElems start step st stEnd anf stk count
                  (Nat.le_refl count) loopStateProt inInlinedHelper declaredArm hInv hPreNone hLoop
              refine ⟨hSmEnd, rfl, opsS, hStructEnd, ?_⟩
              rcases hSimEnd with ⟨anfEnd, stkEnd, hAnfEnd, hStkEnd, hInvEnd⟩ | ⟨e1, e2, hErrA, hErrS⟩
              · left
                have hCur0 : start + Int.ofNat (count - count) * step = start := by simp
                rw [hCur0] at hAnfEnd
                refine ⟨anfEnd.addBinding bn (.vBool true), stkEnd,
                  by rw [evalValuePS_loop]; simp [hAnfEnd, Bind.bind, Except.bind, Pure.pure, Except.pure],
                  hStkEnd, sStateInv_addBinding_noPush hInvEnd bn (.vBool true) .tBool trivial⟩
              · right
                have hCur0 : start + Int.ofNat (count - count) * step = start := by simp
                rw [hCur0] at hErrA
                refine ⟨e1, e2, by rw [evalValuePS_loop]; simp [hErrA, Bind.bind, Except.bind], hErrS⟩
    | methodCall obj method args =>
        have hSp0 : stateProt = [] := hSp rfl; subst hSp0
        cases budget with
        | zero => simp at hChk
        | succ budget' =>
            cases hFind : Lower.lookupMethod progMethods method with
            | none => simp [hFind] at hChk
            | some m =>
                simp only [hFind] at hChk
                cases hPriv : m.isPublic with
                | true => simp [hPriv] at hChk
                | false =>
                simp only [hPriv, Bool.false_eq_true, ↓reduceIte] at hChk
                by_cases hDistC : distinctNamesH (m.params.map (·.name)) = true
                · simp only [hDistC, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                  by_cases hRawE : (Lower.collectRawSlots m.body).isEmpty = true
                  · simp only [hRawE, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                    have hRawNil : Lower.collectRawSlots m.body = [] := List.isEmpty_iff.mp hRawE
                    by_cases hSurp : args.length > m.params.length
                    · simp [hSurp] at hChk
                    · simp only [hSurp, ↓reduceIte] at hChk
                      cases hΓC : initialParamTypes? m.params with | none => simp [hΓC] at hChk | some ΓC =>
                      cases hRev : m.body.reverse with | nil => simp [hΓC, hRev] at hChk | cons lastB revRest =>
                      simp only [hΓC, hRev] at hChk
                      let objOpt : Option (StackMap × List STag) :=
                        match st.sm.depth? obj with
                        | none => some (st.sm, st.tags)
                        | some dObj => if st.tags[dObj]? == some .dead then some (st.sm.eraseIdx dObj, st.tags.eraseIdx dObj) else none
                      cases hObj : objOpt with
                      | none =>
                          have hObj' := hObj; dsimp only [objOpt] at hObj'
                          rw [hObj'] at hChk; cases hChk
                      | some pObj =>
                      rcases pObj with ⟨smPostObj, tagsPostObj⟩
                      have hObj' := hObj; dsimp only [objOpt] at hObj'
                      rw [hObj'] at hChk; dsimp only at hChk
                      let ΓCPlaceholder := ΓC.map (fun q => (q.1 ++ "#@arg", q.2))
                      cases hArgs : checkSMethodCallArgs idx lu outerProt args st.γB args ΓCPlaceholder [] smPostObj tagsPostObj with
                      | none =>
                          have hArgs' := hArgs; dsimp only [ΓCPlaceholder] at hArgs'
                          rw [hArgs'] at hChk; cases hChk
                      | some pArgs =>
                          rcases pArgs with ⟨pushedPh, smOuter, tagsOuter⟩
                          have hArgs' := hArgs; dsimp only [ΓCPlaceholder] at hArgs'
                          rw [hArgs'] at hChk; dsimp only at hChk
                          let pushedSm : StackMap := (ΓC.map (fun q => some q.1)).reverse
                          cases hSplit : splitMutPrefix smOuter tagsOuter with
                          | mk pMut pTail =>
                              rcases pMut with ⟨smMut, tagsMut⟩; rcases pTail with ⟨smTail, tagsTail⟩
                              simp only [hSplit] at hChk
                              let smArgs := (pushedSm ++ smMut) ++ smTail
                              let hideRes := Lower.hideCallerSlots progMethods props m args.length smArgs
                              let smHidden := hideRes.1
                              let hiddenNames := hideRes.2.1
                              let hideSuffix := hideRes.2.2
                              let smOuterHidden := smHidden.drop pushedSm.length
                              let smMutHidden := smOuterHidden.take smMut.length
                              let smTailHidden := smOuterHidden.drop smMut.length
                              let exposePre : Bool :=
                                !(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)
                              let hideOk : Bool :=
                                (smMutHidden == smMut) &&
                                ((List.zip (List.zip smTail smTailHidden) tagsTail).all fun p =>
                                  p.1.1 == p.1.2 || p.2 == .bind || p.2 == .dead ||
                                  (p.2 == .param && !(exposePre && (p.1.1 == some "txPreimage"))))
                              let exposeOk : Bool :=
                                (!(m.params.any (·.name == "txPreimage"))) &&
                                ((lookupType γP "txPreimage").isNone || (lookupType γP "txPreimage" == some .tBytes)) &&
                                (!exposePre ||
                                 (List.zip smOuter tagsOuter).all (fun p => p.1 != some "txPreimage" || p.2 != .prop))
                              by_cases hExpHide : (exposeOk && hideOk) = true
                              · have hExpHide' := hExpHide
                                dsimp only [exposeOk, exposePre, hideOk, smTailHidden, smMutHidden, smOuterHidden, smHidden, hideRes, smArgs, pushedSm] at hExpHide'
                                simp only [hExpHide', Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                                have ⟨hExpOkB, hHideOkB⟩ := (Bool.and_eq_true _ _).mp hExpHide
                                let helperReads := Lower.helperOuterReads progMethods props m
                                let helperProt :=
                                  helperReads.filter fun n =>
                                    match Lower.lastUsesLookup lu n with
                                    | some luIdx => luIdx > idx && (smHidden.depth? n).isSome
                                    | none       => false
                                let bodyOuterProt :=
                                  if helperProt.isEmpty then outerProt
                                  else outerProt ++ helperProt
                                let innerLocal := m.body.map (·.name)
                                let bodyLU := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
                                let bodyConstInts := constInts ++ Lower.collectConstInts m.body
                                let bodyArrayElems := arrayElems ++ Lower.arrayElemsOf m.body
                                let γPropCallee := if exposePre then ("txPreimage", .tBytes) :: st.γProp else st.γProp
                                let tagsArgs := (List.replicate pushedSm.length .param ++ tagsMut) ++ calleeTailTags exposePre smTail tagsTail
                                let stCalleeIn : SCheckState :=
                                  { sm := smHidden, tags := tagsArgs, untouched := st.untouched,
                                    γB := [], γProp := γPropCallee, localBindings := innerLocal }
                                let bodyStateProt :=
                                  if Lower.bindingsHaveGetStateScript m.body then Lower.mutablePropNames props else []
                                cases hBody : checkStatefulBindings progMethods props uc ΓC budget' 0 bodyLU bodyOuterProt
                                    bodyConstInts insideBranch bodyArrayElems stCalleeIn m.body bodyStateProt true none with
                                | none =>
                                    have hBody' := hBody
                                    dsimp only [helperReads, helperProt, bodyOuterProt, innerLocal, bodyLU, bodyConstInts, bodyArrayElems, γPropCallee, smHidden, hideRes, smArgs, pushedSm, tagsArgs, stCalleeIn, exposePre, bodyStateProt, ANFBinding.name] at hBody'
                                    rw [hBody'] at hChk; cases hChk
                                | some stCalleeOut =>
                                    have hBody' := hBody
                                    dsimp only [helperReads, helperProt, bodyOuterProt, innerLocal, bodyLU, bodyConstInts, bodyArrayElems, γPropCallee, smHidden, hideRes, smArgs, pushedSm, tagsArgs, stCalleeIn, exposePre, bodyStateProt, ANFBinding.name] at hBody'
                                    rw [hBody'] at hChk; dsimp only at hChk
                                    let bodyOps := (Lower.lowerBindingsP progMethods props budget' 0 bodyLU bodyOuterProt
                                      innerLocal bodyConstInts smHidden m.body [] insideBranch bodyArrayElems bodyStateProt true none false).1
                                    cases hStructB : structureFlatIfs bodyOps with
                                    | none =>
                                        have hStructB' := hStructB
                                        dsimp only [bodyOps, helperReads, helperProt, bodyOuterProt, innerLocal, bodyLU, bodyConstInts, bodyArrayElems, smHidden, hideRes, smArgs, pushedSm, bodyStateProt, ANFBinding.name] at hStructB'
                                        rw [hStructB'] at hChk; cases hChk
                                    | some bodyOpsS =>
                                        have hStructB' := hStructB
                                        dsimp only [bodyOps, helperReads, helperProt, bodyOuterProt, innerLocal, bodyLU, bodyConstInts, bodyArrayElems, smHidden, hideRes, smArgs, pushedSm, bodyStateProt, ANFBinding.name] at hStructB'
                                        rw [hStructB'] at hChk; dsimp only at hChk
                                        cases hDep : opsDepthSafe bodyOpsS (pushedSm.length + smMut.length) with
                                        | none =>
                                            have hDep' := hDep; dsimp only [pushedSm] at hDep'
                                            rw [hDep'] at hChk; cases hChk
                                        | some h' =>
                                            cases hLastTy : lookupType stCalleeOut.γB lastB.name with
                                            | none =>
                                                have hDep' := hDep; have hLastTy' := hLastTy
                                                dsimp only [pushedSm] at hDep'
                                                dsimp only [ANFBinding.name] at hLastTy'
                                                rw [hDep', hLastTy'] at hChk; cases hChk
                                            | some retTy =>
                                                have hDep' := hDep; have hLastTy' := hLastTy
                                                dsimp only [pushedSm] at hDep'
                                                dsimp only [ANFBinding.name] at hLastTy'
                                                rw [hDep', hLastTy'] at hChk; dsimp only at hChk
                                                have ⟨hGuardB, hOutOnly⟩ := checkStatefulMethodCallPost_eq_some hChk
                                                unfold checkStatefulMethodCallGuard at hGuardB
                                                dsimp only at hGuardB
                                                have hG1 := (Bool.and_eq_true _ _).mp hGuardB
                                                have hG2 := (Bool.and_eq_true _ _).mp hG1.1
                                                have hTailParts := hG2.1
                                                simp only [Bool.and_eq_true, beq_iff_eq] at hTailParts
                                                obtain ⟨⟨⟨hTailSm, hTailTags⟩, hFinDrop⟩, hFinProp⟩ := hTailParts
                                                have hPropSafe : bindingsNoPropWriteFuel progMethods budget' m.body = true ∨ tagsTail.all (· != .prop) = true := by
                                                  simpa [Bool.or_eq_true] using hG2.2
                                                have hPreOutB : exposePre = false ∨
                                                    ((List.zip (stCalleeOut.sm.take h') (stCalleeOut.tags.take h')).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) = true ∧
                                                     (List.zip smTail tagsTail).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) = true) := by
                                                  have h := hG1.2
                                                  simp only [Bool.or_eq_true, Bool.not_eq_true', Bool.and_eq_true] at h
                                                  exact h
                                                have hHideOkPair : smOuterHidden.take smMut.length = smMut ∧
                                                    (List.zip (List.zip smTail (smOuterHidden.drop smMut.length)) tagsTail).all (fun p =>
                                                      p.1.1 == p.1.2 || p.2 == .bind || p.2 == .dead ||
                                                      (p.2 == .param && !((!(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)) && (p.1.1 == some "txPreimage")))) = true := by
                                                  dsimp only [hideOk, exposePre, smMutHidden, smTailHidden] at hHideOkB
                                                  simp only [Bool.and_eq_true, beq_iff_eq] at hHideOkB
                                                  exact hHideOkB
                                                have hExpParts :
                                                    ((!(m.params.any (·.name == "txPreimage"))) = true) ∧
                                                    ((lookupType γP "txPreimage").isNone = true ∨ lookupType γP "txPreimage" = some .tBytes) ∧
                                                    (((!(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)) = false) ∨
                                                     (List.zip smOuter tagsOuter).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) = true) := by
                                                  dsimp only [exposeOk, exposePre] at hExpOkB
                                                  simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', beq_iff_eq] at hExpOkB
                                                  exact ⟨by simp [hExpOkB.1.1], hExpOkB.1.2, hExpOkB.2⟩
                                                have hPreOutOk : (!(props.any (·.name == "txPreimage")) && (lookupType γP "txPreimage" == some .tBytes)) = true →
                                                    (List.zip (stCalleeOut.sm.take h') (stCalleeOut.tags.take h')).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) = true ∧
                                                    (List.zip smTail tagsTail).all (fun p => p.1 != some "txPreimage" || p.2 != .prop) = true := by
                                                  intro hEx; rcases hPreOutB with hF | hT
                                                  · dsimp only [exposePre] at hF; exact absurd (hF.symm.trans hEx) (by decide)
                                                  · exact hT
                                                have ⟨hSmBody, bodyOpsS2, hStructB2⟩ :=
                                                  lowerStateful_sm_struct_bindings progMethods props uc ΓC budget' 0 bodyLU bodyOuterProt
                                                    bodyConstInts insideBranch bodyArrayElems stCalleeIn stCalleeOut m.body bodyStateProt true none false hBody
                                                have hBodySim : ∀ anfC stkC,
                                                    SStateInv props cp ΓC γPropCallee smHidden tagsArgs st.untouched [] anfC stkC →
                                                    (((!props.any (·.name == "txPreimage")) = true) → lookupType ΓC "txPreimage" = none → anfC.lookupParam "txPreimage" = none) →
                                                    SimResultS props cp ΓC stCalleeOut
                                                      (ANF.Eval.evalBindingsPSFuel props uc cp budget' progMethods anfC m.body)
                                                      (runOps bodyOpsS stkC) := by
                                                  intro anfC stkC hInvC hPreC
                                                  have ⟨_, opsS', hS', hSim'⟩ :=
                                                    sim_statefulBindings progMethods props uc cp ΓC hDistProps budget' 0 bodyLU bodyOuterProt
                                                      bodyConstInts insideBranch bodyArrayElems stCalleeIn stCalleeOut anfC stkC m.body bodyStateProt true none false hInvC hPreC hBody
                                                  have hEqOps : opsS' = bodyOpsS := Option.some.inj (hS'.symm.trans hStructB)
                                                  rw [← hEqOps]; exact hSim'
                                                exact sim_statefulMethodCall_post progMethods props uc cp γP budget' idx lu outerProt
                                                  constInts insideBranch arrayElems inInlinedHelper declaredArm st st' stCalleeOut anf stk bn obj method args
                                                  m ΓC lastB revRest smPostObj pushedPh smOuter smMut smTail tagsPostObj tagsOuter tagsMut tagsTail
                                                  bodyOpsS h' retTy hFind hPriv hDistC hRawNil hSurp hΓC hRev hObj hArgs hSplit hExpParts.1 hExpParts.2
                                                  hHideOkPair hSmBody hStructB hDep hLastTy hTailSm hTailTags ⟨hFinDrop, hFinProp⟩
                                                  hPropSafe hPreOutOk hInv hPreNone hBodySim hOutOnly
                              · have hExpHideF : (exposeOk && hideOk) = false := Bool.eq_false_iff.mpr hExpHide
                                dsimp only [exposeOk, exposePre, hideOk, smTailHidden, smMutHidden, smOuterHidden, smHidden, hideRes, smArgs, pushedSm] at hExpHideF
                                rw [hExpHideF] at hChk; simp at hChk
                  · have hRawF : (Lower.collectRawSlots m.body).isEmpty = false := Bool.eq_false_iff.mpr hRawE
                    rw [hRawF] at hChk; simp at hChk
                · simp [hDistC] at hChk
    | _ => simp at hIsNonCF
termination_by (budget, sizeOf b, 0)
decreasing_by all_goals (simp_wf; subst_vars; simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem sim_statefulBindings (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (cp : ByteArray) (γP : List (String × ValType))
    (hDistProps : (props.map (·.name)).Nodup)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (st st' : SCheckState) (anf : ANF.Eval.State) (stk : StackState) (bs : List ANFBinding)
    (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (dropRebinds : Bool := false)
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk)
    (hPreNone : ((!props.any (·.name == "txPreimage")) = true) → lookupType γP "txPreimage" = none → anf.lookupParam "txPreimage" = none)
    (hChk : checkStatefulBindings progMethods props uc γP budget idx lu outerProt constInts insideBranch arrayElems st bs stateProt inInlinedHelper declaredArm dropRebinds = some st') :
    let res := Lower.lowerBindingsP progMethods props budget idx lu outerProt st.localBindings
      constInts st.sm bs [] insideBranch arrayElems stateProt inInlinedHelper declaredArm dropRebinds
    res.2 = st'.sm ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
      SimResultS props cp γP st'
        (ANF.Eval.evalBindingsPSFuel props uc cp budget progMethods anf bs)
        (runOps opsS stk) := by
  cases bs with
  | nil =>
      simp only [checkStatefulBindings, Option.some.injEq] at hChk; subst hChk
      unfold Lower.lowerBindingsP
      refine ⟨rfl, [], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]), Or.inl ?_⟩
      exact ⟨anf, stk, by rw [ANF.Eval.evalBindingsPSFuel.eq_1], by simp [runOps], hInv⟩
  | cons b rest =>
      cases b; rename_i bn bv bl
      unfold checkStatefulBindings at hChk
      dsimp only [ANFBinding.value] at hChk
      split at hChk
      · cases hChk
      · rename_i st0 hB
        have ⟨hSm0, hLB0, ops0S, hS0, hSim0⟩ :=
          sim_statefulBinding progMethods props uc cp γP hDistProps budget idx lu outerProt
            constInts insideBranch arrayElems st st0 anf stk ⟨bn, bv, bl⟩
            (stateProt := if Lower.valueHasGetStateScript bv then
              Lower.stateReadsInBindings progMethods props progMethods.length rest ++ stateProt else [])
            inInlinedHelper declaredArm
            (fun h => by dsimp only [ANFBinding.value] at h; simp only [h, Bool.false_eq_true, ↓reduceIte]) hInv hPreNone hB
        dsimp only [ANFBinding.name, ANFBinding.value] at hSm0 hLB0 hS0 hSim0 hChk
        have ⟨hSm1, hLB1, ops1S, hS1, hSim1⟩ := rebindStep_sim dropRebinds declaredArm bn hSm0 hLB0 hS0 hSim0
        generalize rebindDropS dropRebinds declaredArm bn st0 = st1 at hSm1 hLB1 hSim1 hChk
        cases rest with
        | nil =>
            rw [lowerBindingsP_cons_step]
            simp only [hSm1, hLB1]
            rcases hSim1 with ⟨anf1, stk1, hAnf1, hStk1, hInv1⟩ | ⟨e1, e2, hErrA, hErrS⟩
            · have hPre1 : ((!props.any (·.name == "txPreimage")) = true) → lookupType γP "txPreimage" = none → anf1.lookupParam "txPreimage" = none := by
                intro hEx hN
                cases hV : ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf bv with
                | error _ => simp [hV, Bind.bind, Except.bind] at hAnf1
                | ok p =>
                    rcases p with ⟨v, s1⟩
                    simp only [hV, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq] at hAnf1
                    subst hAnf1
                    exact evalValuePSFuel_lookupParam_none props uc cp progMethods "txPreimage" budget anf s1 bv v (hPreNone hEx hN) hV
              have ⟨hSm2, ops2S, hS2, hSim2⟩ :=
                sim_statefulBindings progMethods props uc cp γP hDistProps budget (idx + 1) lu outerProt
                  constInts insideBranch arrayElems st1 st' anf1 stk1 [] stateProt inInlinedHelper declaredArm dropRebinds hInv1 hPre1 hChk
              refine ⟨hSm2, ops1S ++ ops2S, structureFlatIfs_append hS1 hS2, ?_⟩
              rw [ANF.Eval.evalBindingsPSFuel.eq_2, runOps_append, hStk1]
              dsimp only at hAnf1 ⊢
              cases hV : ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf bv with
              | error e => simp [hV, Bind.bind, Except.bind] at hAnf1
              | ok p =>
                  rcases p with ⟨v, s1⟩
                  simp only [hV, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq] at hAnf1
                  subst hAnf1
                  exact hSim2
            · have ⟨hSm2, ops2S, hS2⟩ :=
                lowerStateful_sm_struct_bindings progMethods props uc γP budget (idx + 1) lu outerProt
                  constInts insideBranch arrayElems st1 st' [] stateProt inInlinedHelper declaredArm dropRebinds hChk
              refine ⟨hSm2, ops1S ++ ops2S, structureFlatIfs_append hS1 hS2, Or.inr ?_⟩
              rw [ANF.Eval.evalBindingsPSFuel.eq_2, runOps_append, hErrS]
              cases hV : ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf bv with
              | error e => exact ⟨e, e2, rfl, rfl⟩
              | ok p =>
                  rcases p with ⟨v, s1⟩
                  simp [hV, Bind.bind, Except.bind, Pure.pure, Except.pure] at hErrA
        | cons b2 rest' =>
            cases b2; rename_i mBn mBv mBl
            dsimp only [ANFBinding.name, ANFBinding.value] at hChk
            have hFallback :
                checkStatefulBindings progMethods props uc γP budget (idx + 1) lu outerProt constInts
                  insideBranch arrayElems st1 (⟨mBn, mBv, mBl⟩ :: rest') stateProt inInlinedHelper declaredArm dropRebinds = some st' →
                let res := Lower.lowerBindingsP progMethods props budget idx lu outerProt st.localBindings
                  constInts st.sm (⟨bn, bv, bl⟩ :: ⟨mBn, mBv, mBl⟩ :: rest') [] insideBranch arrayElems stateProt inInlinedHelper declaredArm dropRebinds
                res.2 = st'.sm ∧
                ∃ opsS, structureFlatIfs res.1 = some opsS ∧
                  SimResultS props cp γP st'
                    (ANF.Eval.evalBindingsPSFuel props uc cp budget progMethods anf (⟨bn, bv, bl⟩ :: ⟨mBn, mBv, mBl⟩ :: rest'))
                    (runOps opsS stk) := by
              intro hRest
              rw [lowerBindingsP_cons_step]
              simp only [hSm1, hLB1]
              rcases hSim1 with ⟨anf1, stk1, hAnf1, hStk1, hInv1⟩ | ⟨e1, e2, hErrA, hErrS⟩
              · have hPre1 : ((!props.any (·.name == "txPreimage")) = true) → lookupType γP "txPreimage" = none → anf1.lookupParam "txPreimage" = none := by
                  intro hEx hN
                  cases hV : ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf bv with
                  | error _ => simp [hV, Bind.bind, Except.bind] at hAnf1
                  | ok p =>
                      rcases p with ⟨v, s1⟩
                      simp only [hV, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq] at hAnf1
                      subst hAnf1
                      exact evalValuePSFuel_lookupParam_none props uc cp progMethods "txPreimage" budget anf s1 bv v (hPreNone hEx hN) hV
                have ⟨hSm2, ops2S, hS2, hSim2⟩ :=
                  sim_statefulBindings progMethods props uc cp γP hDistProps budget (idx + 1) lu outerProt
                    constInts insideBranch arrayElems st1 st' anf1 stk1 (⟨mBn, mBv, mBl⟩ :: rest') stateProt inInlinedHelper declaredArm dropRebinds hInv1 hPre1 hRest
                refine ⟨hSm2, ops1S ++ ops2S, structureFlatIfs_append hS1 hS2, ?_⟩
                rw [ANF.Eval.evalBindingsPSFuel.eq_2, runOps_append, hStk1]
                dsimp only at hAnf1 ⊢
                cases hV : ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf bv with
                | error e => simp [hV, Bind.bind, Except.bind] at hAnf1
                | ok p =>
                    rcases p with ⟨v, s1⟩
                    simp only [hV, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq] at hAnf1
                    subst hAnf1
                    exact hSim2
              · have ⟨hSm2, ops2S, hS2⟩ :=
                  lowerStateful_sm_struct_bindings progMethods props uc γP budget (idx + 1) lu outerProt
                    constInts insideBranch arrayElems st1 st' (⟨mBn, mBv, mBl⟩ :: rest') stateProt inInlinedHelper declaredArm dropRebinds hRest
                refine ⟨hSm2, ops1S ++ ops2S, structureFlatIfs_append hS1 hS2, Or.inr ?_⟩
                rw [ANF.Eval.evalBindingsPSFuel.eq_2, runOps_append, hErrS]
                cases hV : ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf bv with
                | error e => exact ⟨e, e2, rfl, rfl⟩
                | ok p =>
                    rcases p with ⟨v, s1⟩
                    simp [hV, Bind.bind, Except.bind, Pure.pure, Except.pure] at hErrA
            split at hChk
            · rename_i di mFunc mArgs
              cases hMk : checkStatefulMerkle (idx + 1) lu outerProt constInts st1 mBn mFunc mArgs bn di with
              | none =>
                  rw [hMk] at hChk
                  exact hFallback hChk
              | some st20 =>
                  rw [hMk] at hChk; dsimp only at hChk
                  rw [lowerBindingsP_cons_step]
                  simp only [Lower.valueHasGetStateScript, Bool.false_eq_true, ↓reduceIte] at hSm1 hLB1 hS1 ⊢
                  simp only [hSm1, hLB1]
                  rw [lowerBindingsP_cons_step]
                  simp only [Lower.valueHasGetStateScript, Bool.false_eq_true, ↓reduceIte]
                  rw [lowerValueP_nonCF_indep_stateful _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ inInlinedHelper declaredArm trivial]
                  rcases hSim1 with ⟨anf1, stk1, hAnf1, hStk1, hInv1⟩ | ⟨e1, e2, hErrA, hErrS⟩
                  · have hVal1 : ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf (.loadConst (.int di)) =
                        .ok (.vBigint di, anf) := by
                      unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl
                    simp only [hVal1, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq] at hAnf1
                    subst hAnf1
                    have hDepthRes : (anf.addBinding bn (.vBigint di)).resolveRef bn = some (.vBigint di) := by
                      simp [ANF.Eval.State.resolveRef, ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding]
                    have ⟨hSm20, hLB20, ops20S, hS20, hSim20⟩ :=
                      sim_statefulBinding_merkle progMethods props uc cp γP budget (idx + 1) lu outerProt
                        constInts insideBranch arrayElems hDepthRes hMk hInv1
                    have ⟨hSm2, hLB2, ops2S, hS2, hSim2⟩ := rebindStep_sim dropRebinds declaredArm mBn hSm20 hLB20 hS20 hSim20
                    generalize rebindDropS dropRebinds declaredArm mBn st20 = st2 at hSm2 hLB2 hSim2 hChk
                    simp only [hSm2, hLB2, Nat.add_assoc]
                    have hMkCallEq : ANF.Eval.evalValuePSFuel props uc cp budget progMethods (anf.addBinding bn (.vBigint di)) (.call mFunc mArgs) =
                        ANF.Eval.evalValuePS props uc cp progMethods (anf.addBinding bn (.vBigint di)) (.call mFunc mArgs) := by
                      unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePS ANF.Eval.evalValuePSNoCall; rfl
                    rcases hSim2 with ⟨anf2, stk2, hAnf2, hStk2, hInv2⟩ | ⟨e1, e2, hErrA2, hErrS2⟩
                    · have hPre2 : ((!props.any (·.name == "txPreimage")) = true) → lookupType γP "txPreimage" = none → anf2.lookupParam "txPreimage" = none := by
                        intro hEx hN
                        cases hV2 : ANF.Eval.evalValuePS props uc cp progMethods (anf.addBinding bn (.vBigint di)) (.call mFunc mArgs) with
                        | error _ => simp [hV2, Bind.bind, Except.bind] at hAnf2
                        | ok p =>
                            rcases p with ⟨v2, s2⟩
                            simp only [hV2, Bind.bind, Except.bind, Except.ok.injEq] at hAnf2
                            subst hAnf2
                            have hV2' : ANF.Eval.evalValuePSNoCall props uc cp (anf.addBinding bn (.vBigint di)) (.call mFunc mArgs) = .ok (v2, s2) := by
                              unfold ANF.Eval.evalValuePS at hV2; unfold ANF.Eval.evalValuePSNoCall; exact hV2
                            have hP := evalValuePSNoCall_params_eq_nonNest props uc cp (anf.addBinding bn (.vBigint di)) s2 (.call mFunc mArgs) v2
                              (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h) hV2'
                            unfold ANF.Eval.State.lookupParam at hPreNone ⊢
                            simpa [ANF.Eval.State.addBinding, hP] using hPreNone hEx hN
                      have ⟨hSm3, ops3S, hS3, hSim3⟩ :=
                        sim_statefulBindings progMethods props uc cp γP hDistProps budget (idx + 2) lu outerProt
                          constInts insideBranch arrayElems st2 st' anf2 stk2 rest' stateProt inInlinedHelper declaredArm dropRebinds hInv2 hPre2 hChk
                      refine ⟨hSm3, ops1S ++ (ops2S ++ ops3S),
                        structureFlatIfs_append hS1 (structureFlatIfs_append hS2 hS3), ?_⟩
                      rw [ANF.Eval.evalBindingsPSFuel.eq_2, hVal1]; simp only [Bind.bind, Except.bind]
                      rw [ANF.Eval.evalBindingsPSFuel.eq_2, runOps_append, hStk1]; dsimp only
                      rw [runOps_append, hStk2]; dsimp only
                      rw [hMkCallEq]
                      cases hV2 : ANF.Eval.evalValuePS props uc cp progMethods (anf.addBinding bn (.vBigint di)) (.call mFunc mArgs) with
                      | error e => simp [hV2, Bind.bind, Except.bind] at hAnf2
                      | ok p =>
                          rcases p with ⟨v2, s2⟩
                          simp only [hV2, Bind.bind, Except.bind, Except.ok.injEq] at hAnf2
                          subst hAnf2
                          exact hSim3
                    · have ⟨hSm3, ops3S, hS3⟩ :=
                        lowerStateful_sm_struct_bindings progMethods props uc γP budget (idx + 2) lu outerProt
                          constInts insideBranch arrayElems st2 st' rest' stateProt inInlinedHelper declaredArm dropRebinds hChk
                      refine ⟨hSm3, ops1S ++ (ops2S ++ ops3S),
                        structureFlatIfs_append hS1 (structureFlatIfs_append hS2 hS3), Or.inr ?_⟩
                      rw [ANF.Eval.evalBindingsPSFuel.eq_2, hVal1]; simp only [Bind.bind, Except.bind]
                      rw [ANF.Eval.evalBindingsPSFuel.eq_2, runOps_append, hStk1]; dsimp only
                      rw [runOps_append, hErrS2, hMkCallEq]
                      cases hV2 : ANF.Eval.evalValuePS props uc cp progMethods (anf.addBinding bn (.vBigint di)) (.call mFunc mArgs) with
                      | error e => exact ⟨e, e2, rfl, rfl⟩
                      | ok p =>
                          rcases p with ⟨v2, s2⟩
                          simp [hV2, Bind.bind, Except.bind] at hErrA2
                  · have hVal1 : ANF.Eval.evalValuePSFuel props uc cp budget progMethods anf (.loadConst (.int di)) =
                        .ok (.vBigint di, anf) := by
                      unfold ANF.Eval.evalValuePSFuel ANF.Eval.evalValuePSNoCall; rfl
                    simp [hVal1, Bind.bind, Except.bind, Pure.pure, Except.pure] at hErrA
            · exact hFallback hChk
termination_by (budget, sizeOf bs, 0)
decreasing_by all_goals (simp_wf; subst_vars; simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

theorem sim_statefulLoopIters (progMethods : List ANFMethod) (props : List ANFProperty)
    (uc : Bool) (cp : ByteArray) (γP : List (String × ValType))
    (hDistProps : (props.map (·.name)).Nodup)
    (budget : Nat) (finalLU nonFinalLU : List (String × Nat))
    (loopLocal : List String) (constInts : List (String × Int))
    (body : List ANFBinding) (iterVar : String)
    (hNoIter : (!γP.any (·.1 == iterVar)) = true)
    (totalCount : Nat)
    (insideBranch : Bool) (arrayElems : List (String × List String))
    (start step : Int) (st st' : SCheckState) (anf : ANF.Eval.State) (stk : StackState)
    (rem : Nat) (hRemLe : rem ≤ totalCount) (stateProt : List String := [])
    (inInlinedHelper : Bool := false) (declaredArm : Option Lower.DeclaredArm := none)
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk)
    (hPreNone : ((!props.any (·.name == "txPreimage")) = true) → lookupType γP "txPreimage" = none → anf.lookupParam "txPreimage" = none)
    (hChk : checkStatefulLoopIters progMethods props uc γP budget finalLU nonFinalLU
      loopLocal constInts body iterVar insideBranch arrayElems st rem stateProt inInlinedHelper declaredArm = some st') :
    let res := Lower.lowerLoopItersP progMethods props budget finalLU nonFinalLU
      loopLocal constInts body iterVar totalCount st.sm rem [] insideBranch arrayElems start step stateProt inInlinedHelper declaredArm
    res.2 = st'.sm ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
      SimResultS props cp γP st'
        (ANF.Eval.runLoopPSFuel props uc cp budget progMethods iterVar body rem anf (start + Int.ofNat (totalCount - rem) * step) step)
        (runOps opsS stk) := by
  cases rem with
  | zero =>
      simp only [checkStatefulLoopIters, Option.some.injEq] at hChk; subst hChk
      rw [lowerLoopItersP_zero (stateProt := stateProt) (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
      refine ⟨rfl, [], structureFlatIfs_of_noFlatIfTokens (by simp [noFlatIfTokens]), Or.inl ?_⟩
      exact ⟨anf, stk, by unfold ANF.Eval.runLoopPSFuel; rfl, by simp [runOps], hInv⟩
  | succ rem' =>
      unfold checkStatefulLoopIters at hChk
      dsimp only at hChk
      let luIter := if rem' == 0 then finalLU else nonFinalLU
      let shadowed := st.sm.countName iterVar
      let stIter : SCheckState :=
        { st with sm := st.sm.push iterVar, tags := .param :: maskParamTags st.sm st.tags iterVar, γB := st.γB.filter (fun p => p.1 != iterVar), localBindings := loopLocal }
      cases hB : checkStatefulBindings progMethods props uc ((iterVar, .tInt) :: γP)
          budget 0 luIter [] constInts insideBranch arrayElems stIter body stateProt inInlinedHelper declaredArm true with
      | none =>
          have hB' := hB; dsimp only [luIter, stIter] at hB'; rw [hB'] at hChk; cases hChk
      | some stAfter =>
          have hB' := hB; dsimp only [luIter, stIter] at hB'; rw [hB'] at hChk; dsimp only at hChk
          let i : Nat := totalCount - (rem' + 1)
          let cur : Int := start + Int.ofNat i * step
          let iVal : Int := if start == 0 && step == 1 then Int.ofNat i else start + Int.ofNat i * step
          have hIValEq : iVal = cur := iterVal_eq start step i
          have hInvIter : SStateInv props cp ((iterVar, .tInt) :: γP) stIter.γProp stIter.sm stIter.tags
              stIter.untouched stIter.γB (anf.enterLoopIter iterVar cur)
              (stk.push (.vBigint cur)) :=
            sStateInv_push_iterParam hInv iterVar cur
          have hPreIter : ((!props.any (·.name == "txPreimage")) = true) → lookupType ((iterVar, .tInt) :: γP) "txPreimage" = none →
              (anf.enterLoopIter iterVar cur).lookupParam "txPreimage" = none := by
            intro hEx hN
            unfold lookupType at hN
            simp only [List.find?_cons] at hN
            cases hIv : (iterVar == "txPreimage") with
            | true => simp [hIv] at hN
            | false =>
                simp only [hIv] at hN
                have hNe : "txPreimage" ≠ iterVar := Ne.symm (beq_eq_false_iff_ne.mp hIv)
                rw [ANF.Eval.State.lookupParam_enterLoopIter_ne anf iterVar "txPreimage" cur hNe]
                exact hPreNone hEx hN
          have ⟨hSmAfter, bodyOpsS, hStructBody, hSimBody⟩ :=
            sim_statefulBindings progMethods props uc cp ((iterVar, .tInt) :: γP) hDistProps
              budget 0 luIter [] constInts insideBranch arrayElems stIter stAfter
              (anf.enterLoopIter iterVar cur) (stk.push (.vBigint cur)) body stateProt inInlinedHelper declaredArm true hInvIter hPreIter hB
          let ownSlotLeft : Bool :=
            if inInlinedHelper then decide (stAfter.sm.countName iterVar > shadowed)
            else (stAfter.sm.depth? iterVar).isSome
          let smClean := (Lower.iterVarCleanup stAfter.sm iterVar inInlinedHelper shadowed).2
          let tagsClean :=
            if ownSlotLeft then
              match stAfter.sm.depth? iterVar with
              | some d => stAfter.tags.eraseIdx d
              | none   => stAfter.tags
            else stAfter.tags
          have hSmCleanEq :
              (if ownSlotLeft then
                 match stAfter.sm.depth? iterVar with
                 | some d => stAfter.sm.removeAtDepth d
                 | none   => stAfter.sm
               else stAfter.sm) = smClean := by
            dsimp only [smClean, ownSlotLeft, Lower.iterVarCleanup]
            by_cases hOwn : (if inInlinedHelper then decide (stAfter.sm.countName iterVar > shadowed) else (stAfter.sm.depth? iterVar).isSome) = true
            · simp only [hOwn, ↓reduceIte]
              cases hD : stAfter.sm.depth? iterVar with
              | none => rfl
              | some d => unfold Lower.dropSlotAtDepth; rcases d with _ | _ | _ <;> rfl
            · simp [hOwn]
          let stClean : SCheckState := { stAfter with sm := smClean, tags := maskParamTags smClean tagsClean iterVar, γB := stAfter.γB.filter (fun p => p.1 != iterVar) }
          have hChk' : checkStatefulLoopIters progMethods props uc γP budget finalLU nonFinalLU
              loopLocal constInts body iterVar insideBranch arrayElems stClean rem' stateProt inInlinedHelper declaredArm = some st' := by
            have hPair :
                (if ownSlotLeft then
                   match stAfter.sm.depth? iterVar with
                   | some d => (stAfter.sm.removeAtDepth d, stAfter.tags.eraseIdx d)
                   | none   => (stAfter.sm, stAfter.tags)
                 else (stAfter.sm, stAfter.tags)) = (smClean, tagsClean) := by
              cases hOwn : ownSlotLeft
              · simp [smClean, tagsClean, hOwn, Lower.iterVarCleanup, ownSlotLeft] at hOwn ⊢
              · dsimp only [smClean, tagsClean]
                have hOwn' : (if inInlinedHelper then decide (stAfter.sm.countName iterVar > shadowed) else (stAfter.sm.depth? iterVar).isSome) = true := hOwn
                simp only [hOwn, ↓reduceIte, Lower.iterVarCleanup, hOwn']
                cases hD : stAfter.sm.depth? iterVar with
                | none => rfl
                | some d => unfold Lower.dropSlotAtDepth; rcases d with _ | _ | _ <;> rfl
            dsimp only [ownSlotLeft, shadowed] at hPair
            rw [hPair] at hChk
            exact hChk
          have hNoDrop := noFlatIfTokens_iterVarCleanup stAfter.sm iterVar inInlinedHelper shadowed
          have hStructPush := structureFlatIfs_of_noFlatIfTokens (ops := [StackOp.push (.bigint iVal)]) (by simp [noFlatIfTokens])
          have hStructDrop := structureFlatIfs_of_noFlatIfTokens hNoDrop
          rw [lowerLoopItersP_succ (stateProt := stateProt) (inInlinedHelper := inInlinedHelper) (declaredArm := declaredArm)]
          dsimp only
          dsimp only [luIter, stIter] at hSmAfter hStructBody
          simp only [hSmAfter]
          have hRunPush : runOps [StackOp.push (.bigint iVal)] stk = .ok (stk.push (.vBigint cur)) := by
            rw [hIValEq]; simp [runOps, stepNonIf, StackState.push]
          have hNextCur : start + Int.ofNat (totalCount - rem') * step = cur + step := by
            have hSub : totalCount - rem' = i + 1 := by omega
            rw [hSub]; dsimp only [cur]
            have hOf : Int.ofNat (i + 1) = Int.ofNat i + 1 := rfl
            rw [hOf, Int.add_mul, Int.one_mul, Int.add_assoc]
          rcases hSimBody with ⟨anfAfter, stkAfter, hAnfAfter, hStkAfter, hInvAfter⟩ | ⟨e1, e2, hErrA, hErrS⟩
          · -- Clean up iterVar at any depth when ownSlotLeft, then run remaining iterations
            have hCleanRun : ∃ stkClean,
                runOps (Lower.iterVarCleanup stAfter.sm iterVar inInlinedHelper shadowed).1 stkAfter = .ok stkClean ∧
                SStateInv props cp γP stClean.γProp stClean.sm stClean.tags stClean.untouched stClean.γB
                  (anfAfter.exitLoopIter iterVar) stkClean := by
              unfold Lower.iterVarCleanup
              by_cases hOwn : ownSlotLeft = true
              · have hOwn' := hOwn; dsimp only [ownSlotLeft] at hOwn'
                simp only [hOwn', ↓reduceIte]
                cases hD : stAfter.sm.depth? iterVar with
                | none =>
                    have hSmC : smClean = stAfter.sm := by simp [smClean, Lower.iterVarCleanup, hD]
                    have hTgC : tagsClean = stAfter.tags := by simp [tagsClean, hOwn, hD]
                    refine ⟨stkAfter, by simp [runOps], ?_⟩
                    have hStrip := sStateInv_strip_iterParam (by simpa using hNoIter) hInvAfter
                    simpa [stClean, hSmC, hTgC] using hStrip
                | some d =>
                    have hLt : d < stAfter.sm.length := (depth?_some_getElem? hD).1
                    have ⟨hRunDr, hInvDr⟩ := runOps_dropSlotAtDepthS hInvAfter.stkInv hLt
                    have hSmC : smClean = stAfter.sm.removeAtDepth d := by
                      rw [← hSmCleanEq]; simp [hOwn, hD]
                    have hTgC : tagsClean = stAfter.tags.eraseIdx d := by simp [tagsClean, hOwn, hD]
                    refine ⟨{ stkAfter with stack := stkAfter.stack.eraseIdx d }, hRunDr, ?_⟩
                    have hAfterDr : SStateInv props cp ((iterVar, .tInt) :: γP) stAfter.γProp
                        (stAfter.sm.removeAtDepth d) (stAfter.tags.eraseIdx d) stAfter.untouched stAfter.γB anfAfter
                        { stkAfter with stack := stkAfter.stack.eraseIdx d } :=
                      ⟨hInvDr, hInvAfter.altEmpty, hInvAfter.propsInv, hInvAfter.tBind, hInvAfter.tParam, hInvAfter.tProp⟩
                    have hStrip := sStateInv_strip_iterParam (by simpa using hNoIter) hAfterDr
                    simpa [stClean, hSmC, hTgC] using hStrip
              · have hOwnF : ownSlotLeft = false := Bool.eq_false_iff.mpr hOwn
                have hOwn' := hOwnF; dsimp only [ownSlotLeft] at hOwn'
                simp only [hOwn', Bool.false_eq_true, ↓reduceIte]
                have hSmC : smClean = stAfter.sm := by simp [smClean, Lower.iterVarCleanup, hOwn']
                have hTgC : tagsClean = stAfter.tags := by simp [tagsClean, hOwnF]
                refine ⟨stkAfter, by simp [runOps], ?_⟩
                have hStrip := sStateInv_strip_iterParam (by simpa using hNoIter) hInvAfter
                simpa [stClean, hSmC, hTgC] using hStrip
            obtain ⟨stkClean, hRunClean, hInvClean⟩ := hCleanRun
            have hPreClean : ((!props.any (·.name == "txPreimage")) = true) → lookupType γP "txPreimage" = none →
                (anfAfter.exitLoopIter iterVar).lookupParam "txPreimage" = none := by
              intro hEx hN
              by_cases hIvEq : iterVar = "txPreimage"
              · subst hIvEq
                unfold ANF.Eval.State.exitLoopIter ANF.Eval.State.lookupParam
                rw [find?_filter_self_none "txPreimage" anfAfter.params]; rfl
              · have hInNone : (anf.enterLoopIter iterVar cur).lookupParam "txPreimage" = none := by
                  rw [ANF.Eval.State.lookupParam_enterLoopIter_ne anf iterVar "txPreimage" cur (Ne.symm hIvEq)]
                  exact hPreNone hEx hN
                have hNA := evalBindingsPSFuel_lookupParam_none props uc cp progMethods "txPreimage" budget _ anfAfter body hInNone hAnfAfter
                rw [ANF.Eval.State.lookupParam_exitLoopIter_ne anfAfter iterVar "txPreimage" (Ne.symm hIvEq)]
                exact hNA
            have ⟨hSmRest, restOpsS, hStructRest, hSimRest⟩ :=
              sim_statefulLoopIters progMethods props uc cp γP hDistProps budget finalLU nonFinalLU
                loopLocal constInts body iterVar hNoIter totalCount insideBranch arrayElems start step stClean st'
                (anfAfter.exitLoopIter iterVar) stkClean rem' (by omega)
                stateProt inInlinedHelper declaredArm hInvClean hPreClean hChk'
            refine ⟨hSmRest, _, structureFlatIfs_append (structureFlatIfs_append (structureFlatIfs_append hStructPush hStructBody) hStructDrop) hStructRest, ?_⟩
            rw [runOps_append, runOps_append, runOps_append, hRunPush]; dsimp only
            rw [hStkAfter]; dsimp only; rw [hRunClean]; dsimp only
            unfold ANF.Eval.runLoopPSFuel
            simp only [show start + Int.ofNat (totalCount - (rem' + 1)) * step = cur from rfl,
              hAnfAfter, Bind.bind, Except.bind]
            rw [← hNextCur]; exact hSimRest
          · have ⟨hSmRest, restOpsS, hStructRest⟩ :=
              lowerStateful_sm_struct_loopIters progMethods props uc γP budget finalLU nonFinalLU
                loopLocal constInts body iterVar totalCount insideBranch arrayElems start step stClean st' rem' stateProt inInlinedHelper declaredArm hChk'
            refine ⟨hSmRest, _, structureFlatIfs_append (structureFlatIfs_append (structureFlatIfs_append hStructPush hStructBody) hStructDrop) hStructRest, Or.inr ?_⟩
            rw [runOps_append, runOps_append, runOps_append, hRunPush]; dsimp only
            rw [hErrS]
            refine ⟨e1, e2, ?_, rfl⟩
            unfold ANF.Eval.runLoopPSFuel
            simp only [show start + Int.ofNat (totalCount - (rem' + 1)) * step = cur from rfl,
              hErrA, Bind.bind, Except.bind]
termination_by (budget, sizeOf body + 1, rem + 1)
decreasing_by all_goals (simp_wf; subst_vars; simp_wf; first | (apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.left; omega) | (apply Prod.Lex.right; apply Prod.Lex.right; omega))

end

end CompSim
end RunarVerification.Stack

