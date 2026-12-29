import RunarVerification.Stack.CompSim.ControlFlow
import RunarVerification.Stack.CompSim.MerkleMultisig
import RunarVerification.Stack.CompSim.CryptoDispatch

/-!
# Compositional Simulation — Extended Method Checker (`MethodExt`)

Wave 2a lightweight wrapper over `CompSim.ControlFlow` + `CompSim.MerkleMultisig`
that extends `checkCFMethod` / `sim_lowerMethod_cf` with:
* `.arrayLiteral elems` (zero stack ops, tracked in `arrayEnv`),
* `.call "checkMultiSig" [sigsRef, pksRef]` (full-frame `OP_CHECKMULTISIG`),
* `.call "merkleRootSha256" / "merkleRootHash256" [leaf, proof, index, depth]`
  (compile-time `depth` tracked in `constEnv`, full R-120 bounds + arbitrary-depth
  tree walk).

Delegates every other ANF binding (including `binOp`, `unaryOp`, `loadConst`,
`loadParam`, `loadProp`, `assert`, `ifVal`, `loop`, `methodCall`, `split`,
`substr`, `reverseBytes`, etc.) directly to `ControlFlow.checkValueCF` and
`ControlFlow.sim_valueCF`, avoiding any edits to `CFAbstract` or `ControlFlow.lean`.

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf topTruthy scriptAccepts acceptAgrees)
open RunarVerification.Stack.Lower (StackMap)
open RunarVerification.Stack.Merkle

/-! ## Environment Invariants (`ConstEnvAll`, `ArrayEnvAll`) -/

def ConstEnvAll (constEnv : List (String × Int)) (anf : ANF.Eval.State) : Prop :=
  ∀ p ∈ constEnv, anf.resolveRef p.1 = some (.vBigint p.2)

def ArrayEnvAll (arrayEnv : List (String × List String)) (anf : ANF.Eval.State) : Prop :=
  ∀ p ∈ arrayEnv,
    ∃ bs : List ByteArray,
      anf.resolveRef p.1 = some (.vOpaque (ANF.Eval.encodeByteList bs)) ∧
      p.2.mapM (fun e => match anf.resolveRef e with | some (.vBytes b) => some b | _ => none) = some bs

theorem constEnvAll_nil (anf : ANF.Eval.State) : ConstEnvAll [] anf := by
  intro p hp; cases hp

theorem arrayEnvAll_nil (anf : ANF.Eval.State) : ArrayEnvAll [] anf := by
  intro p hp; cases hp

theorem constEnvAll_lookup {constEnv : List (String × Int)} {anf : ANF.Eval.State}
    (hAll : ConstEnvAll constEnv anf) {nm : String} {di : Int}
    (hLk : Lower.constIntsLookup constEnv nm = some di) :
    anf.resolveRef nm = some (.vBigint di) := by
  unfold Lower.constIntsLookup at hLk
  cases hFind : constEnv.find? (fun p => p.1 == nm) with
  | none => simp [hFind] at hLk
  | some p =>
      simp only [hFind, Option.map_some, Option.some.injEq] at hLk
      have hMem := List.mem_of_find?_eq_some hFind
      have hEq : p.1 = nm := beq_iff_eq.mp (by simpa using List.find?_some hFind)
      have hRes := hAll p hMem
      rw [hEq, hLk] at hRes
      exact hRes

theorem arrayEnvAll_lookup {arrayEnv : List (String × List String)} {anf : ANF.Eval.State}
    (hAll : ArrayEnvAll arrayEnv anf) {nm : String} {elems : List String}
    (hLk : Lower.arrayElemsLookup arrayEnv nm = some elems) :
    ∃ bs : List ByteArray,
      anf.resolveRef nm = some (.vOpaque (ANF.Eval.encodeByteList bs)) ∧
      elems.mapM (fun e => match anf.resolveRef e with | some (.vBytes b) => some b | _ => none) = some bs := by
  unfold Lower.arrayElemsLookup at hLk
  cases hFind : arrayEnv.find? (fun p => p.1 == nm) with
  | none => simp [hFind] at hLk
  | some p =>
      simp only [hFind, Option.map_some, Option.some.injEq] at hLk
      have hMem := List.mem_of_find?_eq_some hFind
      have hEq : p.1 = nm := beq_iff_eq.mp (by simpa using List.find?_some hFind)
      have hRes := hAll p hMem
      rw [hEq, hLk] at hRes
      exact hRes

private theorem resolveRef_addBinding_ne_ext (anf : ANF.Eval.State) (bn nm : String) (v : Value)
    (hNe : nm ≠ bn) :
    (anf.addBinding bn v).resolveRef nm = anf.resolveRef nm := by
  unfold ANF.Eval.State.resolveRef
  rw [ANF.Eval.State.shadowedIters_contains_addBinding_ne anf bn nm v hNe]
  have hbeq : (bn == nm) = false := beq_false_of_ne (Ne.symm hNe)
  simp [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding,
        ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp, hbeq]

private theorem resolveRef_addBinding_eq_ext (anf : ANF.Eval.State) (bn : String) (v : Value) :
    (anf.addBinding bn v).resolveRef bn = some v := by
  unfold ANF.Eval.State.resolveRef
  rw [ANF.Eval.State.shadowedIters_contains_addBinding_self]
  simp [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding]

private theorem mapM_bytes_addBinding_of_not_mem (anf : ANF.Eval.State) (bn : String) (v : Value) :
    ∀ (elems : List String), elems.contains bn = false →
      elems.mapM (fun e => match (anf.addBinding bn v).resolveRef e with | some (.vBytes b) => some b | _ => none) =
      elems.mapM (fun e => match anf.resolveRef e with | some (.vBytes b) => some b | _ => none)
  | [], _ => rfl
  | e :: rest, hNot => by
      have hNe : e ≠ bn := by
        intro h; subst h
        have hC : (e :: rest).contains e = true := List.contains_iff_mem.mpr List.mem_cons_self
        rw [hC] at hNot; cases hNot
      have hNotRest : rest.contains bn = false := by
        cases hC : rest.contains bn with
        | false => rfl
        | true =>
            have hMem : bn ∈ rest := List.contains_iff_mem.mp hC
            have hMem2 : (e :: rest).contains bn = true := List.contains_iff_mem.mpr (List.mem_cons_of_mem e hMem)
            rw [hMem2] at hNot; cases hNot
      simp only [List.mapM_cons, resolveRef_addBinding_ne_ext anf bn e v hNe,
                 mapM_bytes_addBinding_of_not_mem anf bn v rest hNotRest]

theorem constEnvAll_addBinding_filter {constEnv : List (String × Int)} {anf : ANF.Eval.State}
    (hAll : ConstEnvAll constEnv anf) (bn : String) (v : Value) :
    ConstEnvAll (constEnv.filter (fun p => p.1 != bn)) (anf.addBinding bn v) := by
  intro p hMem
  simp only [List.mem_filter, bne_iff_ne] at hMem
  rw [resolveRef_addBinding_ne_ext anf bn p.1 v hMem.2]
  exact hAll p hMem.1

theorem arrayEnvAll_addBinding_filter {arrayEnv : List (String × List String)} {anf : ANF.Eval.State}
    (hAll : ArrayEnvAll arrayEnv anf) (bn : String) (v : Value) :
    ArrayEnvAll (arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)) (anf.addBinding bn v) := by
  intro p hMem
  simp only [List.mem_filter, Bool.and_eq_true, bne_iff_ne, Bool.not_eq_true'] at hMem
  obtain ⟨bs, hRes, hElems⟩ := hAll p hMem.1
  refine ⟨bs, ?_, ?_⟩
  · rw [resolveRef_addBinding_ne_ext anf bn p.1 v hMem.2.1]; exact hRes
  · rw [mapM_bytes_addBinding_of_not_mem anf bn v p.2 hMem.2.2]; exact hElems

private theorem lookupType_filter_ne_ext (Γ : List (String × ValType)) (ban nm : String)
    (hNe : nm ≠ ban) :
    lookupType (Γ.filter (fun p => p.1 != ban)) nm = lookupType Γ nm := by
  unfold lookupType; congr 1
  induction Γ with
  | nil => rfl
  | cons p rest ih =>
      rcases p with ⟨k, t⟩
      by_cases hk : k = ban
      · subst hk
        have hbeq : (k == nm) = false := beq_false_of_ne (Ne.symm hNe)
        simp [hbeq, ih]
      · have hbne : (k != ban) = true := bne_iff_ne.mpr hk
        simp only [List.filter_cons, hbne, ↓reduceIte, List.find?_cons]
        by_cases hkm : k = nm
        · subst hkm; simp
        · have hbeq : (k == nm) = false := beq_false_of_ne hkm
          simp [hbeq, ih]

private theorem lookupType_filter_self_ext (Γ : List (String × ValType)) (ban : String) :
    lookupType (Γ.filter (fun p => p.1 != ban)) ban = none := by
  unfold lookupType
  induction Γ with
  | nil => rfl
  | cons p rest _ =>
      rcases p with ⟨k, t⟩
      by_cases hk : k = ban
      · subst hk; simp
      · have hbne : (k != ban) = true := bne_iff_ne.mpr hk
        have hbeq : (k == ban) = false := beq_false_of_ne hk
        simp [hbne, hbeq]

private theorem typedEnv_addBinding_filter_ext {Γ : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedEnv Γ anf) (bn : String) (v : Value) :
    TypedEnv (Γ.filter (fun p => p.1 != bn)) (anf.addBinding bn v) := by
  intro nm t ht
  by_cases hEq : nm = bn
  · subst hEq; rw [lookupType_filter_self_ext] at ht; cases ht
  · rw [lookupType_filter_ne_ext Γ bn nm hEq] at ht
    obtain ⟨v0, hRes, hM⟩ := hT nm t ht
    exact ⟨v0, by rw [resolveRef_addBinding_ne_ext anf bn nm v hEq]; exact hRes, hM⟩

/-! ## `.arrayLiteral` Evaluation Lemma (Zero Edits to `ANF/Eval/Defs.lean`) -/

private theorem encodeByteList_cons_nonempty (b : ByteArray) (rest : List ByteArray) :
    ANF.Eval.encodeByteList (b :: rest) ≠ ByteArray.empty := by
  intro h
  have hDec := congrArg ANF.Eval.decodeByteList? h
  rw [decodeByteList_encodeByteList] at hDec
  have hEmptyL : ByteArray.empty.toList = [] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
  have hEmpty : ANF.Eval.decodeByteList? ByteArray.empty = some [] := by
    unfold ANF.Eval.decodeByteList?; rw [hEmptyL]; rfl
  rw [hEmpty] at hDec
  cases hDec

private theorem encodeByteList_injective {xs ys : List ByteArray}
    (h : ANF.Eval.encodeByteList xs = ANF.Eval.encodeByteList ys) : xs = ys := by
  have hDec := congrArg ANF.Eval.decodeByteList? h
  rw [decodeByteList_encodeByteList, decodeByteList_encodeByteList] at hDec
  exact Option.some.inj hDec

private theorem evalValueP_arrayLiteral_bytes (progMethods : List ANFMethod) (anf : ANF.Eval.State)
    (elems : List String) (bs : List ByteArray)
    (hMap : elems.mapM (ANF.Eval.lookupRef anf) = .ok (bs.map Value.vBytes)) :
    ANF.Eval.evalValueP progMethods anf (.arrayLiteral elems) =
      .ok (.vOpaque (ANF.Eval.encodeByteList bs), anf) := by
  unfold ANF.Eval.evalValueP
  simp only [Bind.bind, Except.bind, hMap]
  clear hMap elems progMethods
  induction bs with
  | nil => rfl
  | cons b1 rest ih =>
      cases rest with
      | nil => rfl
      | cons b2 rest2 =>
          simp only [List.map_cons] at ih ⊢
          split at ih
          · rename_i br hAll
            injection ih with hPair
            have hValEq : Value.vOpaque (ANF.Eval.encodeByteList br) =
                Value.vOpaque (ANF.Eval.encodeByteList (b2 :: rest2)) :=
              congrArg Prod.fst hPair
            injection hValEq with hEncEq
            have hBrEq : br = b2 :: rest2 := encodeByteList_injective hEncEq
            subst hBrEq
            change (match (match some b1, _ with | some b, some bs => some (b :: bs) | _, _ => none) with
              | some bs => Except.ok (Value.vOpaque (ANF.Eval.encodeByteList bs), anf)
              | none => Except.ok (Value.vOpaque ByteArray.empty, anf)) = _
            rw [hAll]
          · injection ih with hPair
            have hValEq : Value.vOpaque ByteArray.empty =
                Value.vOpaque (ANF.Eval.encodeByteList (b2 :: rest2)) :=
              congrArg Prod.fst hPair
            injection hValEq with hEncEq
            exact absurd hEncEq.symm (encodeByteList_cons_nonempty b2 rest2)

/-! ## StackInvLive Helper for Metadata-Only `.arrayLiteral` -/

private theorem maskRef_length_ext : ∀ (sm : StackMap) (tags : List SlotTag) (bn : String),
    tags.length = sm.length → (maskRef sm tags bn).length = sm.length
  | [], [], _, _ => rfl
  | _ :: sm, _ :: tags, bn, h => by
      simp only [maskRef, List.length_cons] at h ⊢
      exact congrArg (· + 1) (maskRef_length_ext sm tags bn (by omega))
  | [], _ :: _, _, h => by simp at h
  | _ :: _, [], _, h => by simp at h

private theorem maskRef_getElem?_ext : ∀ (sm : StackMap) (tags : List SlotTag) (bn : String) (i : Nat),
    tags.length = sm.length →
    (maskRef sm tags bn)[i]? =
      match sm[i]?, tags[i]? with
      | some (some s), some .ref => some (if s == bn then .dead else .ref)
      | _, some t => some t
      | _, none => none
  | [], [], _, i, _ => by simp [maskRef]
  | [], _ :: _, _, _, h => by simp at h
  | _ :: _, [], _, _, h => by simp at h
  | x :: sm, t :: tags, bn, 0, _ => by
      simp only [maskRef, List.getElem?_cons_zero]
      cases x <;> cases t <;> simp
  | x :: sm, t :: tags, bn, i + 1, h => by
      simp only [maskRef, List.getElem?_cons_succ]
      exact maskRef_getElem?_ext sm tags bn i (by simp at h; omega)

private theorem stackInvLive_addBinding_mask {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : StackInvLive sm tags anf stk) (bn : String) (v : Value) :
    StackInvLive sm (maskRef sm tags bn) (anf.addBinding bn v) stk := by
  have hMaskLen : (maskRef sm tags bn).length = sm.length :=
    maskRef_length_ext sm tags bn hInv.tagsLenEq
  refine ⟨hInv.lenEq, hMaskLen, ?_, hInv.txCtxEq⟩
  intro i nm hGet
  have hTagAt := maskRef_getElem?_ext sm tags bn i hInv.tagsLenEq
  rw [hTagAt, hGet]
  cases hT : tags[i]? with
  | none => trivial
  | some t =>
      cases t with
      | dead => trivial
      | param =>
          have hSlot := hInv.slotEq i nm hGet
          rw [hT] at hSlot
          exact hSlot
      | ref =>
          by_cases hEq : nm = bn
          · subst hEq; simp
          · have hbeq : (nm == bn) = false := beq_false_of_ne hEq
            simp only [hbeq, Bool.false_eq_true, ↓reduceIte]
            have hSlot := hInv.slotEq i nm hGet
            rw [hT] at hSlot
            rw [resolveRef_addBinding_ne_ext anf bn nm v hEq]
            exact hSlot

/-! ## Drop-At-Depth Helper (for Merkle `depthArg` slot) -/

private theorem runOps_dropAtDepth_ext {sm : StackMap} {tags : List SlotTag}
    {anf : ANF.Eval.State} {stk : StackState} {nm : String} {d : Nat}
    (hInv : StackInvLive sm tags anf stk) (hd : sm.depth? nm = some d) :
    runOps ((Lower.bringToTop sm nm true).1 ++ [.drop]) stk = .ok { stk with stack := stk.stack.eraseIdx d } ∧
    StackInvLive ((Lower.bringToTop sm nm true).2.popN 1) (tags.eraseIdx d) anf { stk with stack := stk.stack.eraseIdx d } := by
  have ⟨hLt, _⟩ := depth?_some_getElem? hd
  have hLtStk : d < stk.stack.length := by rw [hInv.lenEq]; exact hLt
  have hSmEq : (Lower.bringToTop sm nm true).2.popN 1 = sm.eraseIdx d := by
    unfold Lower.bringToTop; rw [hd]
    cases d with
    | zero =>
        cases sm with
        | nil => simp at hLt
        | cons a sr => simp [StackMap.popN]
    | succ d1 => cases d1 with
      | zero =>
          cases sm with
          | nil => simp at hLt
          | cons a sr => cases sr with
            | nil => simp at hLt
            | cons b sr2 => simp [StackMap.popN]
      | succ d2 => cases d2 with
        | zero => simp [StackMap.popN, StackMap.push, removeAtDepth_eq_eraseIdx]
        | succ d3 => simp [StackMap.popN, StackMap.push, removeAtDepth_eq_eraseIdx]
  constructor
  · unfold Lower.bringToTop; rw [hd]
    cases d with
    | zero =>
        cases hS : stk.stack with
        | nil => simp [hS] at hLtStk
        | cons v0 r => simp [runOps, stepNonIf, Stack.Eval.applyDrop, hS]
    | succ d1 => cases d1 with
      | zero =>
          cases hSm : sm with
          | nil => simp [hSm] at hLt
          | cons a sr => cases sr with
            | nil => simp [hSm] at hLt
            | cons b sr2 =>
                cases hS : stk.stack with
                | nil => simp [hS] at hLtStk
                | cons v0 r1 => cases r1 with
                  | nil => simp [hS] at hLtStk
                  | cons v1 r2 =>
                      rw [Stack.Eval.runOps_append]
                      simp [runOps, stepNonIf, Stack.Eval.applySwap, Stack.Eval.applyDrop, hS]
      | succ d2 => cases d2 with
        | zero =>
            cases hS : stk.stack with
            | nil => simp [hS] at hLtStk
            | cons v0 r1 => cases r1 with
              | nil => simp [hS] at hLtStk
              | cons v1 r2 => cases r2 with
                | nil => simp [hS] at hLtStk
                | cons v2 r3 =>
                    rw [Stack.Eval.runOps_append]
                    simp [runOps, stepNonIf, Stack.Eval.applyRot, Stack.Eval.applyDrop, hS]
        | succ d3 =>
            have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
            rw [Stack.Eval.runOps_append]
            simp [runOps, stepNonIf, Stack.Eval.applyRoll, Stack.Eval.applyDrop, hNotGe]
  · rw [hSmEq]
    simpa [removeAtDepth_eq_eraseIdx] using stackInvLive_eraseIdx hInv d

/-! ## Generic Multi-Operand Loader (`checkTypedArgsExt` / `sim_loadTypedArgsExt`) -/

def checkTypedArgsExt (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    List (String × ValType) → StackMap → StackMap → List SlotTag →
    Option (StackMap × StackMap × List SlotTag)
  | [], pushedSm, smOuter, tagsOuter => some (pushedSm, smOuter, tagsOuter)
  | (a, reqTy) :: ar, pushedSm, smOuter, tagsOuter =>
      let smCur := pushedSm ++ smOuter
      let tagsCur := List.replicate pushedSm.length .ref ++ tagsOuter
      match smCur.depth? a, lookupType Γ a with
      | some d, some ta =>
          let c := Lower.operandConsume lastUses outerProtected a allArgs idx
          if ta == reqTy && tagsCur[d]? == some .ref && !(c && decide (d < pushedSm.length)) then
            let smOuter' := if c then smOuter.eraseIdx (d - pushedSm.length) else smOuter
            let tagsOuter' := if c then tagsOuter.eraseIdx (d - pushedSm.length) else tagsOuter
            checkTypedArgsExt idx lastUses outerProtected allArgs Γ ar
              (some a :: pushedSm) smOuter' tagsOuter'
          else none
      | _, _ => none

private theorem bringToTop_snd_eq_cons_ext (sm : StackMap) (name : String) (d : Nat) (consume : Bool)
    (hd : sm.depth? name = some d) :
    (Lower.bringToTop sm name consume).2 =
      some name :: (if consume then sm.eraseIdx d else sm) := by
  have ⟨hLt, hGet⟩ := depth?_some_getElem? hd
  unfold Lower.bringToTop; rw [hd]
  cases d with
  | zero =>
      cases consume with
      | false => rfl
      | true =>
          cases sm with
          | nil => simp at hLt
          | cons s0 sr =>
              simp only [List.getElem?_cons_zero, Option.some.injEq] at hGet
              subst hGet; simp
  | succ d1 =>
      cases d1 with
      | zero =>
          cases consume with
          | false => rfl
          | true =>
              cases sm with
              | nil => simp at hLt
              | cons s0 sr =>
                  cases sr with
                  | nil => simp at hLt
                  | cons s1 sr2 =>
                      simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGet
                      subst hGet; simp
      | succ d2 =>
          cases d2 with
          | zero =>
              cases consume with
              | false => rfl
              | true => simp [StackMap.push, removeAtDepth_eq_eraseIdx]
          | succ d3 =>
              cases consume with
              | false => rfl
              | true => simp [StackMap.push, removeAtDepth_eq_eraseIdx]

private theorem checkTypedArgsExt_sm (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType)) :
    ∀ (xs : List (String × ValType)) (pSm smO : StackMap) (tO : List SlotTag)
      (pOut smOOut : StackMap) (tOOut : List SlotTag),
      checkTypedArgsExt idx lastUses outerProtected allArgs Γ xs pSm smO tO = some (pOut, smOOut, tOOut) →
      pOut = (xs.map (fun q => some q.1)).reverse ++ pSm ∧
      (Lower.lowerArgsLive idx lastUses outerProtected allArgs (pSm ++ smO) (xs.map Prod.fst)).2 = pOut ++ smOOut
  | [], pSm, smO, tO, pOut, smOOut, tOOut, hC => by
      simp only [checkTypedArgsExt, Option.some.injEq, Prod.mk.injEq] at hC
      obtain ⟨rfl, rfl, rfl⟩ := hC; exact ⟨rfl, rfl⟩
  | (a, ty) :: tl, pSm, smO, tO, pOut, smOOut, tOOut, hC => by
      unfold checkTypedArgsExt at hC
      cases hd1 : (pSm ++ smO).depth? a with
      | none => simp [hd1] at hC
      | some d =>
          cases ht1 : lookupType Γ a with
          | none => simp [hd1, ht1] at hC
          | some ta =>
              simp only [hd1, ht1] at hC
              cases hK : ((ta == ty) && ((List.replicate pSm.length SlotTag.ref ++ tO)[d]? == some .ref) &&
                  !(Lower.operandConsume lastUses outerProtected a allArgs idx && decide (d < pSm.length))) with
              | false => simp only [hK, Bool.false_eq_true, ↓reduceIte] at hC; cases hC
              | true =>
                  simp only [hK, ↓reduceIte] at hC
                  have hNotCLt := (Bool.and_eq_true _ _ |>.mp hK).2
                  let c := Lower.operandConsume lastUses outerProtected a allArgs idx
                  have hStepSm : (Lower.bringToTop (pSm ++ smO) a c).2 =
                      (some a :: pSm) ++ (if c then smO.eraseIdx (d - pSm.length) else smO) := by
                    rw [bringToTop_snd_eq_cons_ext (pSm ++ smO) a d c hd1]
                    cases hc : c with
                    | false => rfl
                    | true =>
                        have hGe : pSm.length ≤ d := by
                          dsimp only [c] at hc; rw [hc] at hNotCLt; simp at hNotCLt; omega
                        simp [List.eraseIdx_append_of_length_le hGe]
                  obtain ⟨hPO, hSO⟩ := checkTypedArgsExt_sm idx lastUses outerProtected allArgs Γ tl
                    (some a :: pSm) _ _ pOut smOOut tOOut hC
                  refine ⟨by rw [hPO]; simp [List.reverse_cons, List.append_assoc], ?_⟩
                  simp only [List.map_cons, Lower.lowerArgsLive, Lower.loadRefOperand]
                  change (Lower.lowerArgsLive idx lastUses outerProtected allArgs
                    (Lower.bringToTop (pSm ++ smO) a c).2 (tl.map Prod.fst)).2 = _
                  rw [hStepSm]; exact hSO

private theorem sim_loadTypedArgsExt (idx : Nat) (lastUses : List (String × Nat))
    (outerProtected allArgs : List String) (Γ : List (String × ValType))
    (anf : ANF.Eval.State) (hT : TypedEnv Γ anf) :
    ∀ (args : List (String × ValType))
      (pushedSm smOuter : StackMap) (tagsOuter : List SlotTag)
      (pushedVals outerVals : List Value) (stk : StackState)
      (pushedOut smOuterOut : StackMap) (tagsOuterOut : List SlotTag),
      pushedVals.length = pushedSm.length →
      (∀ (i : Nat) nm, pushedSm[i]? = some (some nm) → anf.resolveRef nm = pushedVals[i]?) →
      stk.stack = pushedVals ++ outerVals →
      StackInvLive smOuter tagsOuter anf { stk with stack := outerVals } →
      checkTypedArgsExt idx lastUses outerProtected allArgs Γ args pushedSm smOuter tagsOuter =
        some (pushedOut, smOuterOut, tagsOuterOut) →
      ∃ (vals : List Value) (outerValsOut : List Value),
        vals.length = args.length ∧
        (args.map Prod.fst).mapM anf.resolveRef = some vals ∧
        StackMatchesTypes vals (args.map Prod.snd) ∧
        pushedOut = (args.map (fun q => some q.1)).reverse ++ pushedSm ∧
        (Lower.lowerArgsLive idx lastUses outerProtected allArgs (pushedSm ++ smOuter) (args.map Prod.fst)).2 =
          pushedOut ++ smOuterOut ∧
        runOps (Lower.lowerArgsLive idx lastUses outerProtected allArgs (pushedSm ++ smOuter) (args.map Prod.fst)).1 stk =
          .ok { stk with stack := vals.reverse ++ pushedVals ++ outerValsOut } ∧
        StackInvLive smOuterOut tagsOuterOut anf { stk with stack := outerValsOut } ∧
        (∀ (i : Nat) nm, pushedOut[i]? = some (some nm) → anf.resolveRef nm = (vals.reverse ++ pushedVals)[i]?)
  | [], pushedSm, smOuter, tagsOuter, pushedVals, outerVals, stk, pushedOut, smOuterOut, tagsOuterOut,
      _, hPushed, hStk, hInvOuter, hChk => by
      simp only [checkTypedArgsExt, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl, rfl⟩ := hChk
      refine ⟨[], outerVals, rfl, rfl, trivial, rfl, rfl, ?_, hInvOuter, by simpa using hPushed⟩
      cases stk; simp only at hStk; subst hStk
      exact Stack.Eval.runOps_nil _
  | (a, reqTy) :: ar, pushedSm, smOuter, tagsOuter, pushedVals, outerVals, stk,
      pushedOut, smOuterOut, tagsOuterOut, hPLen, hPushed, hStk, hInvOuter, hChk => by
      unfold checkTypedArgsExt at hChk
      cases hd : (pushedSm ++ smOuter).depth? a with
      | none => simp [hd] at hChk
      | some d =>
          cases ht : lookupType Γ a with
          | none => simp [hd, ht] at hChk
          | some ta =>
              simp only [hd, ht] at hChk
              cases hCond : ((ta == reqTy) && ((List.replicate pushedSm.length SlotTag.ref ++ tagsOuter)[d]? == some .ref) &&
                  !(Lower.operandConsume lastUses outerProtected a allArgs idx && decide (d < pushedSm.length))) with
              | false => simp only [hCond, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
              | true =>
                  simp only [hCond, ↓reduceIte] at hChk
                  have hCond1 := (Bool.and_eq_true _ _ |>.mp hCond).1
                  have hNotCLt := (Bool.and_eq_true _ _ |>.mp hCond).2
                  have hTyEq : ta = reqTy := beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hCond1).1
                  subst hTyEq
                  have hTagRef : (List.replicate pushedSm.length SlotTag.ref ++ tagsOuter)[d]? = some .ref :=
                    beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hCond1).2
                  let c := Lower.operandConsume lastUses outerProtected a allArgs idx
                  have hGeOfC : c = true → pushedSm.length ≤ d := by
                    intro hc; dsimp only [c] at hc; rw [hc] at hNotCLt; simp at hNotCLt; omega
                  obtain ⟨va, hResA, hMatchA⟩ := hT a ta ht
                  have hInvCur : StackInvLive (pushedSm ++ smOuter)
                      (List.replicate pushedSm.length .ref ++ tagsOuter) anf stk := by
                    refine ⟨by rw [hStk, List.length_append, List.length_append, hPLen, hInvOuter.lenEq],
                            by simp [hInvOuter.tagsLenEq], ?_, hInvOuter.txCtxEq⟩
                    intro i nm hi
                    by_cases hLt : i < pushedSm.length
                    · have hLtR : i < (List.replicate pushedSm.length SlotTag.ref).length := by simp; omega
                      rw [List.getElem?_append_left hLt] at hi
                      rw [List.getElem?_append_left hLtR, List.getElem?_replicate]
                      simp only [hLt, ↓reduceIte]
                      rw [hStk, List.getElem?_append_left (by omega)]
                      exact (hPushed i nm hi).symm
                    · have hGeI : pushedSm.length ≤ i := by omega
                      have hGeR : (List.replicate pushedSm.length SlotTag.ref).length ≤ i := by simp; omega
                      rw [List.getElem?_append_right hGeI] at hi
                      rw [List.getElem?_append_right hGeR, List.length_replicate]
                      have hSlot := hInvOuter.slotEq (i - pushedSm.length) nm hi
                      rw [hStk, List.getElem?_append_right (by omega), hPLen]
                      exact hSlot
                  let smOuter1 := if c then smOuter.eraseIdx (d - pushedSm.length) else smOuter
                  let tagsOuter1 := if c then tagsOuter.eraseIdx (d - pushedSm.length) else tagsOuter
                  let outerVals1 := if c then outerVals.eraseIdx (d - pushedSm.length) else outerVals
                  have hSm1Eq : (Lower.bringToTop (pushedSm ++ smOuter) a c).2 = (some a :: pushedSm) ++ smOuter1 := by
                    rw [bringToTop_snd_eq_cons_ext (pushedSm ++ smOuter) a d c hd]
                    cases hc : c with
                    | false => simp [smOuter1, hc]
                    | true =>
                        simp only [smOuter1, hc, ↓reduceIte, List.cons_append]
                        congr 1
                        exact List.eraseIdx_append_of_length_le (hGeOfC hc) smOuter
                  obtain ⟨stk1, hRun1, _, _, hAlt1, hPr1, hOut1, hPre1, _⟩ :=
                    runOps_bringToTopLive c hInvCur hd hTagRef (by decide) hResA
                  have hOuterEq : stk1 = { stk with stack := (va :: pushedVals) ++ outerVals1 } := by
                    have hRunEq : stk1.stack = va :: (if c then stk.stack.eraseIdx d else stk.stack) := by
                      have ⟨hDLt, hGetSm⟩ := depth?_some_getElem? hd
                      have hDLtStk : d < stk.stack.length := by rw [hInvCur.lenEq]; exact hDLt
                      have hGetStk : stk.stack[d]? = some va := by
                        have hSlot := hInvCur.slotEq d a hGetSm; rw [hTagRef] at hSlot; rw [hSlot, hResA]
                      have hBang : stk.stack[d]! = va := by
                        rw [List.getElem!_eq_getElem?_getD, hGetStk]; rfl
                      unfold Lower.bringToTop at hRun1; rw [hd] at hRun1
                      cases d with
                      | zero =>
                          cases hS : stk.stack with
                          | nil => simp [hS] at hDLtStk
                          | cons x xs =>
                              simp only [hS, List.getElem?_cons_zero, Option.some.injEq] at hGetStk; subst hGetStk
                              cases hc : c <;> (simp [hc, runOps, stepNonIf, Stack.Eval.applyDup, StackState.push, hS] at hRun1; cases hRun1; simp [hS])
                      | succ d1 => cases d1 with
                        | zero =>
                            cases hSm : pushedSm ++ smOuter with
                            | nil => simp [hSm] at hDLt
                            | cons s0 sr => cases sr with
                              | nil => simp [hSm] at hDLt
                              | cons s1 sr2 =>
                                  rw [hSm] at hRun1
                                  cases hS : stk.stack with
                                  | nil => simp [hS] at hDLtStk
                                  | cons x0 r1 => cases r1 with
                                    | nil => simp [hS] at hDLtStk
                                    | cons x1 r2 =>
                                        simp only [hS, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk; subst hGetStk
                                        cases hc : c <;> (simp [hc, runOps, stepNonIf, Stack.Eval.applySwap, Stack.Eval.applyOver, hS] at hRun1; cases hRun1; simp)
                        | succ d2 => cases d2 with
                          | zero =>
                              cases hS : stk.stack with
                              | nil => simp [hS] at hDLtStk
                              | cons x0 r1 => cases r1 with
                                | nil => simp [hS] at hDLtStk
                                | cons x1 r2 => cases r2 with
                                  | nil => simp [hS] at hDLtStk
                                  | cons x2 r3 =>
                                      simp only [hS, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hGetStk; subst hGetStk
                                      have hNotGe : ¬(2 ≥ stk.stack.length) := by omega
                                      cases hc : c <;> (simp [hc, runOps, stepNonIf, Stack.Eval.applyRot, Stack.Eval.applyPickStruct, StackState.push, hS] at hRun1; cases hRun1; simp)
                          | succ d3 =>
                              have hNotGe : ¬(d3 + 3 ≥ stk.stack.length) := by omega
                              cases hc : c <;> (simp [hc, runOps, stepNonIf, Stack.Eval.applyRoll, Stack.Eval.applyPickStruct, StackState.push, hNotGe, hBang] at hRun1; cases hRun1; simp)
                    cases stk; cases stk1
                    simp only at hAlt1 hPr1 hOut1 hPre1 hRunEq hStk ⊢
                    subst hAlt1; subst hPr1; subst hOut1; subst hPre1
                    congr 1
                    rw [hRunEq, hStk]
                    cases hc : c with
                    | false => simp [outerVals1, hc]
                    | true =>
                        have hGe := hGeOfC hc
                        simp only [outerVals1, hc, ↓reduceIte, List.cons_append]
                        congr 1
                        rw [List.eraseIdx_append_of_length_le (by omega), hPLen]
                  have hInvOuter1 : StackInvLive smOuter1 tagsOuter1 anf { stk with stack := outerVals1 } := by
                    cases hc : c with
                    | false => simpa [smOuter1, tagsOuter1, outerVals1, hc] using hInvOuter
                    | true => simpa [smOuter1, tagsOuter1, outerVals1, hc, removeAtDepth_eq_eraseIdx] using stackInvLive_eraseIdx hInvOuter (d - pushedSm.length)
                  have hPushed1 : ∀ (i : Nat) nm, (some a :: pushedSm)[i]? = some (some nm) →
                      anf.resolveRef nm = (va :: pushedVals)[i]? := by
                    intro i nm hi
                    cases i with
                    | zero =>
                        simp only [List.getElem?_cons_zero, Option.some.injEq] at hi
                        subst hi; exact hResA
                    | succ j => exact hPushed j nm hi
                  obtain ⟨valsR, outerValsOut, hLenR, hMapR, hMatchR, hPushOut, hSmOut, hRunR, hInvOut, hPushRelOut⟩ :=
                    sim_loadTypedArgsExt idx lastUses outerProtected allArgs Γ anf hT
                      ar (some a :: pushedSm) smOuter1 tagsOuter1 (va :: pushedVals) outerVals1
                      { stk with stack := (va :: pushedVals) ++ outerVals1 }
                      pushedOut smOuterOut tagsOuterOut
                      (by simp [hPLen]) hPushed1 rfl hInvOuter1 hChk
                  refine ⟨va :: valsR, outerValsOut, by simp [hLenR], ?_, ⟨hMatchA, hMatchR⟩, ?_, ?_, ?_, hInvOut, ?_⟩
                  · simp [List.mapM_cons, hResA, hMapR, Bind.bind, Option.bind, Pure.pure]
                  · rw [hPushOut]; simp [List.reverse_cons, List.append_assoc]
                  · simp only [List.map_cons, Lower.lowerArgsLive, Lower.loadRefOperand]
                    change (Lower.lowerArgsLive idx lastUses outerProtected allArgs
                      (Lower.bringToTop (pushedSm ++ smOuter) a c).2 (ar.map Prod.fst)).2 = _
                    rw [hSm1Eq]; exact hSmOut
                  · simp only [List.map_cons, Lower.lowerArgsLive, Lower.loadRefOperand]
                    rw [Stack.Eval.runOps_append]
                    change (match runOps (Lower.bringToTop (pushedSm ++ smOuter) a c).1 stk with
                      | Except.error e => Except.error e
                      | Except.ok s' => runOps (Lower.lowerArgsLive idx lastUses outerProtected allArgs
                          (Lower.bringToTop (pushedSm ++ smOuter) a c).2 (ar.map Prod.fst)).1 s') = _
                    rw [hRun1, hOuterEq, hSm1Eq]
                    simpa [List.reverse_cons, List.append_assoc] using hRunR
                  · simpa [List.reverse_cons, List.append_assoc] using hPushRelOut

/-! ## Extended Bindings Checker (`checkStepExt` / `checkBindingsExt`) -/

private def checkAllBytesTypes (Γ : List (String × ValType)) : List String → Bool
  | [] => true
  | e :: rest => (lookupType Γ e == some .tBytes) && checkAllBytesTypes Γ rest

private theorem mapM_bytes_of_checkAllBytesTypes {Γ : List (String × ValType)} {anf : ANF.Eval.State}
    (hT : TypedEnv Γ anf) :
    ∀ (elems : List String), checkAllBytesTypes Γ elems = true →
      ∃ bs : List ByteArray,
        elems.mapM (fun e => match anf.resolveRef e with | some (.vBytes b) => some b | _ => none) = some bs ∧
        elems.mapM (ANF.Eval.lookupRef anf) = .ok (bs.map Value.vBytes)
  | [], _ => ⟨[], rfl, rfl⟩
  | e :: rest, hChk => by
      simp only [checkAllBytesTypes, Bool.and_eq_true, beq_iff_eq] at hChk
      obtain ⟨v, hRes, hMatch⟩ := hT e .tBytes hChk.1
      rcases v with _ | _ | b | _ | _ <;> try exact False.elim hMatch
      obtain ⟨bs, hOpt, hOk⟩ := mapM_bytes_of_checkAllBytesTypes hT rest hChk.2
      refine ⟨b :: bs, ?_, ?_⟩
      · simp [List.mapM_cons, hRes, hOpt, Bind.bind, Option.bind, Pure.pure]
      · simp [List.mapM_cons, ANF.Eval.lookupRef, hRes, hOk, Bind.bind, Except.bind, Pure.pure, Except.pure]

private theorem vals_of_bytes_mapM (anf : ANF.Eval.State) :
    ∀ (elems : List String) (vals : List Value) (bs : List ByteArray),
      elems.mapM anf.resolveRef = some vals →
      elems.mapM (fun e => match anf.resolveRef e with | some (.vBytes b) => some b | _ => none) = some bs →
      vals = bs.map Value.vBytes
  | [], [], [], _, _ => rfl
  | [], _ :: _, _, h1, _ => by simp at h1
  | [], _, _ :: _, _, h2 => by simp at h2
  | e :: er, [], _, h1, _ => by
      simp only [List.mapM_cons, Bind.bind, Option.bind] at h1
      cases hR : anf.resolveRef e with
      | none => simp [hR] at h1
      | some ve =>
          simp only [hR] at h1
          cases hM : er.mapM anf.resolveRef with
          | none => simp [hM] at h1
          | some vr => simp [hM, Pure.pure] at h1
  | e :: er, _, [], _, h2 => by
      simp only [List.mapM_cons, Bind.bind, Option.bind] at h2
      cases hR : anf.resolveRef e with
      | none => simp [hR] at h2
      | some ve =>
          simp only [hR] at h2
          cases ve with
          | vBytes be =>
              cases hM : er.mapM (fun e => match anf.resolveRef e with | some (.vBytes b) => some b | _ => none) with
              | none => simp [hM] at h2
              | some br => simp [hM, Pure.pure] at h2
          | _ => simp at h2
  | e :: er, v :: vr, b :: br, h1, h2 => by
      simp only [List.mapM_cons, Bind.bind, Option.bind] at h1 h2
      cases hR : anf.resolveRef e with
      | none => simp [hR] at h1
      | some ve =>
          simp only [hR] at h1 h2
          cases hM1 : er.mapM anf.resolveRef with
          | none => simp [hM1] at h1
          | some vr' =>
              simp only [hM1, Pure.pure, Option.some.injEq, List.cons.injEq] at h1
              obtain ⟨rfl, rfl⟩ := h1
              cases ve with
              | vBytes be =>
                  cases hM2 : er.mapM (fun e => match anf.resolveRef e with | some (.vBytes b) => some b | _ => none) with
                  | none => simp [hM2] at h2
                  | some br' =>
                      simp only [hM2, Pure.pure, Option.some.injEq, List.cons.injEq] at h2
                      obtain ⟨rfl, rfl⟩ := h2
                      congr 1
                      exact vals_of_bytes_mapM anf er vr' br' hM1 hM2
              | _ => simp at h2

def checkStepExt (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType))
    (constEnv : List (String × Int)) (arrayEnv : List (String × List String))
    (bn : String) (v : ANFValue) :
    Option (CFAbstract × List (String × Int) × List (String × List String)) :=
  match v with
  | .arrayLiteral elems =>
      if !(paramNames.contains bn) && !(elems.contains bn) && checkAllBytesTypes Γ elems then
        let cEnv' := constEnv.filter (fun p => p.1 != bn)
        let aEnv' := (bn, elems) :: arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)
        some (⟨sm, maskRef sm tags bn, Γ.filter (fun p => p.1 != bn), ΓP, localBindings⟩, cEnv', aEnv')
      else none
  | .call func args =>
      if func == "checkMultiSig" then
        match args with
        | [sigsRef, pksRef] =>
            if paramNames.contains bn then none
            else
              match Lower.arrayElemsLookup arrayElems sigsRef,
                    Lower.arrayElemsLookup arrayElems pksRef,
                    Lower.arrayElemsLookup arrayEnv sigsRef,
                    Lower.arrayElemsLookup arrayEnv pksRef with
              | some sigElems, some pkElems, some sigElems', some pkElems' =>
                  if sigElems == sigElems' && pkElems == pkElems' then
                    let msigOps := sigElems ++ pkElems
                    let smPushed0 : StackMap := [none]
                    match checkTypedArgsExt idx lastUses outerProtected msigOps Γ
                            (sigElems.map (·, .tBytes)) smPushed0 sm tags with
                    | none => none
                    | some (smPushed1, smOuter1, tagsOuter1) =>
                        let smPushed2 : StackMap := none :: smPushed1
                        match checkTypedArgsExt idx lastUses outerProtected msigOps Γ
                                (pkElems.map (·, .tBytes)) smPushed2 smOuter1 tagsOuter1 with
                        | none => none
                        | some (_, smOuter2, tagsOuter2) =>
                            let cEnv' := constEnv.filter (fun p => p.1 != bn)
                            let aEnv' := arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)
                            some (⟨smOuter2.push bn, .ref :: maskRef smOuter2 tagsOuter2 bn,
                                   (bn, .tBool) :: Γ, ΓP, localBindings⟩, cEnv', aEnv')
                  else none
              | _, _, _, _ => none
        | _ => none
      else if func == "merkleRootSha256" || func == "merkleRootHash256" then
        match args with
        | [leaf, proof, indexRef, depthArg] =>
            if paramNames.contains bn then none
            else
              match Lower.constIntsLookup constInts depthArg,
                    Lower.constIntsLookup constEnv depthArg with
              | some di, some di' =>
                  if di == di' && decide (1 ≤ di ∧ di ≤ 64) then
                    let (smPostDepth, tagsPostDepth) :=
                      match sm.depth? depthArg with
                      | some dd => (((Lower.bringToTop sm depthArg true).2.popN 1), tags.eraseIdx dd)
                      | none => (sm, tags)
                    let allArgs := [leaf, proof, indexRef, depthArg]
                    match checkTypedArgsExt idx lastUses outerProtected allArgs Γ
                            [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)]
                            [] smPostDepth tagsPostDepth with
                    | none => none
                    | some (_, smOuter, tagsOuter) =>
                        let cEnv' := constEnv.filter (fun p => p.1 != bn)
                        let aEnv' := arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)
                        some (⟨smOuter.push bn, .ref :: maskRef smOuter tagsOuter bn,
                               (bn, .tBytes) :: Γ, ΓP, localBindings⟩, cEnv', aEnv')
                  else none
              | _, _ => none
        | _ => none
      else if func == "verifyRabinSig" then
        match args with
        | [msg, sig, padding, pubKey] =>
            if paramNames.contains bn then none
            else
              let allArgs := [msg, sig, padding, pubKey]
              match checkTypedArgsExt idx lastUses outerProtected allArgs Γ
                      [(msg, .tBytes), (sig, .tBytes), (padding, .tBytes), (pubKey, .tBytes)]
                      [] sm tags with
              | none => none
              | some (_, smOuter, tagsOuter) =>
                  let cEnv' := constEnv.filter (fun p => p.1 != bn)
                  let aEnv' := arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)
                  some (⟨smOuter.push bn, .ref :: maskRef smOuter tagsOuter bn,
                         (bn, .tBool) :: Γ, ΓP, localBindings⟩, cEnv', aEnv')
        | _ => none
      else
        match CryptoDispatch.cryptoBuiltinSig func with
        | some (argTys, retTy) =>
            if paramNames.contains bn || args.length != argTys.length then none
            else
              match checkTypedArgsExt idx lastUses outerProtected args Γ
                      (args.zip argTys) [] sm tags with
              | none => none
              | some (_, smOuter, tagsOuter) =>
                  let cEnv' := constEnv.filter (fun p => p.1 != bn)
                  let aEnv' := arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)
                  some (⟨smOuter.push bn, .ref :: maskRef smOuter tagsOuter bn,
                         (bn, retTy) :: Γ, ΓP, localBindings⟩, cEnv', aEnv')
        | none =>
            match checkValueCF progMethods props paramNames budget idx lastUses outerProtected
                    localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.call func args) with
            | none => none
            | some st1 =>
                let cEnv' := constEnv.filter (fun p => p.1 != bn)
                let aEnv' := arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)
                some (st1, cEnv', aEnv')
  | _ =>
      match checkValueCF progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v with
      | none => none
      | some st1 =>
          match v with
          | .loadConst (.int di) =>
              let cEnv' := (bn, di) :: constEnv.filter (fun p => p.1 != bn)
              let aEnv' := arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)
              some (st1, cEnv', aEnv')
          | .ifVal _ _ _ _ | .loop _ _ _ _ _ | .methodCall _ _ _ =>
              some (st1, [], [])
          | _ =>
              let cEnv' := constEnv.filter (fun p => p.1 != bn)
              let aEnv' := arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)
              some (st1, cEnv', aEnv')

def checkBindingsExt (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType))
    (constEnv : List (String × Int)) (arrayEnv : List (String × List String)) :
    List ANFBinding → Option CFAbstract
  | [] => some ⟨sm, tags, Γ, ΓP, localBindings⟩
  | (.mk bn v _) :: rest =>
      match checkStepExt progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems
              sm tags Γ ΓP constEnv arrayEnv bn v with
      | none => none
      | some (st1, cEnv1, aEnv1) =>
          checkBindingsExt progMethods props paramNames budget (idx + 1) lastUses
            outerProtected st1.lb constInts rawSlots insideBranch arrayElems
            st1.sm st1.tags st1.Γ st1.ΓP cEnv1 aEnv1 rest

/-! ## Step & Bindings Soundness (`sim_stepExt`, `sim_bindingsExt`) -/

private theorem evalValueP_pure_state_eq (progMethods : List ANFMethod) (anf : ANF.Eval.State)
    (v : ANFValue) (val : Value) (s' : ANF.Eval.State)
    (hNotCF : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNotLoop : ∀ c b iv st sp, v ≠ .loop c b iv st sp)
    (hNotMC : ∀ o m a, v ≠ .methodCall o m a)
    (hNotUpd : ∀ n r, v ≠ .updateProp n r)
    (hNotCP : ∀ p f b, v ≠ .checkPreimage p f b)
    (hNotAO : ∀ sat sv pre, v ≠ .addOutput sat sv pre)
    (hNotARO : ∀ sat scr, v ≠ .addRawOutput sat scr)
    (hNotADO : ∀ sat scr, v ≠ .addDataOutput sat scr)
    (hEv : ANF.Eval.evalValueP progMethods anf v = .ok (val, s')) :
    s' = anf := by
  cases v with
  | ifVal c t e r => exact absurd rfl (hNotCF c t e r)
  | loop c b iv st sp => exact absurd rfl (hNotLoop c b iv st sp)
  | methodCall o m a => exact absurd rfl (hNotMC o m a)
  | updateProp n r => exact absurd rfl (hNotUpd n r)
  | checkPreimage p f b => exact absurd rfl (hNotCP p f b)
  | addOutput sat sv pre => exact absurd rfl (hNotAO sat sv pre)
  | addRawOutput sat scr => exact absurd rfl (hNotARO sat scr)
  | addDataOutput sat scr => exact absurd rfl (hNotADO sat scr)
  | loadParam n =>
      unfold ANF.Eval.evalValueP at hEv
      cases h : anf.lookupParam n <;> rw [h] at hEv <;> simp at hEv
      exact hEv.2.symm
  | loadProp n =>
      unfold ANF.Eval.evalValueP at hEv
      cases h : anf.lookupProp n <;> rw [h] at hEv <;> simp at hEv
      exact hEv.2.symm
  | loadConst c =>
      unfold ANF.Eval.evalValueP at hEv
      cases c with
      | refAlias r =>
          simp only [ANF.Eval.lookupRef, Bind.bind, Except.bind, Pure.pure, Except.pure] at hEv
          cases h : anf.resolveRef r <;> rw [h] at hEv <;> simp at hEv
          exact hEv.2.symm
      | _ => simp at hEv; exact hEv.2.symm
  | binOp op l r rt =>
      unfold ANF.Eval.evalValueP at hEv
      simp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at hEv
      cases h1 : ANF.Eval.lookupRef anf l <;> rw [h1] at hEv <;> simp at hEv
      cases h2 : ANF.Eval.lookupRef anf r <;> rw [h2] at hEv <;> simp at hEv
      cases h3 : ANF.Eval.evalBinOp op _ _ rt <;> rw [h3] at hEv <;> simp at hEv
      exact hEv.2.symm
  | unaryOp op operand rt =>
      unfold ANF.Eval.evalValueP at hEv
      simp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at hEv
      cases h1 : ANF.Eval.lookupRef anf operand <;> rw [h1] at hEv <;> simp at hEv
      cases h2 : ANF.Eval.evalUnaryOp op _ rt <;> rw [h2] at hEv <;> simp at hEv
      exact hEv.2.symm
  | call func args =>
      unfold ANF.Eval.evalValueP at hEv
      simp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at hEv
      cases h1 : args.mapM (ANF.Eval.lookupRef anf) <;> rw [h1] at hEv <;> simp at hEv
      cases h2 : ANF.Eval.callBuiltin? func _ anf.txCtx <;> rw [h2] at hEv <;> simp at hEv
      rename_i opt; cases opt <;> simp at hEv
      exact hEv.2.symm
  | assert ref =>
      unfold ANF.Eval.evalValueP at hEv
      simp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at hEv
      cases h1 : ANF.Eval.lookupRef anf ref <;> rw [h1] at hEv <;> simp at hEv
      split at hEv <;> simp at hEv
      exact hEv.2.symm
  | getStateScript =>
      unfold ANF.Eval.evalValueP at hEv; simp at hEv; exact hEv.2.symm
  | deserializeState pre =>
      unfold ANF.Eval.evalValueP at hEv; simp at hEv; exact hEv.2.symm
  | arrayLiteral elems =>
      unfold ANF.Eval.evalValueP at hEv
      simp only [Bind.bind, Except.bind] at hEv
      cases h1 : elems.mapM (ANF.Eval.lookupRef anf) <;> rw [h1] at hEv <;> simp at hEv
      split at hEv <;> simp at hEv <;> exact hEv.2.symm
  | rawScript bytes _ _ =>
      unfold ANF.Eval.evalValueP at hEv; simp at hEv; exact hEv.2.symm

private theorem evalValuePFuel_pure_state_eq (fuel : Nat) (progMethods : List ANFMethod) (anf : ANF.Eval.State)
    (v : ANFValue) (val : Value) (s' : ANF.Eval.State)
    (hNotCF : ∀ c t e r, v ≠ .ifVal c t e r)
    (hNotLoop : ∀ c b iv st sp, v ≠ .loop c b iv st sp)
    (hNotMC : ∀ o m a, v ≠ .methodCall o m a)
    (hNotUpd : ∀ n r, v ≠ .updateProp n r)
    (hNotCP : ∀ p f b, v ≠ .checkPreimage p f b)
    (hNotAO : ∀ sat sv pre, v ≠ .addOutput sat sv pre)
    (hNotARO : ∀ sat scr, v ≠ .addRawOutput sat scr)
    (hNotADO : ∀ sat scr, v ≠ .addDataOutput sat scr)
    (hEv : ANF.Eval.evalValuePFuel fuel progMethods anf v = .ok (val, s')) :
    s' = anf := by
  cases v with
  | ifVal c t e r => exact absurd rfl (hNotCF c t e r)
  | loop c b iv st sp => exact absurd rfl (hNotLoop c b iv st sp)
  | methodCall o m a => exact absurd rfl (hNotMC o m a)
  | _ =>
      rw [evalValuePFuel_eq_evalValueP_leaf fuel progMethods anf _ trivial] at hEv
      exact evalValueP_pure_state_eq progMethods anf _ val s' hNotCF hNotLoop hNotMC hNotUpd hNotCP hNotAO hNotARO hNotADO hEv

private theorem popN_append_left_ext (xs ys : StackMap) :
    (xs ++ ys).popN xs.length = ys := by
  rw [stackMap_popN_eq_drop]; simp

private theorem sim_stepExt (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType))
    (constEnv : List (String × Int)) (arrayEnv : List (String × List String))
    (bn : String) (v : ANFValue)
    (st1 : CFAbstract) (cEnv1 : List (String × Int)) (aEnv1 : List (String × List String))
    (anf : ANF.Eval.State) (stk : StackState)
    (hInv : StackInvLive sm tags anf stk)
    (hT : TypedEnv Γ anf)
    (hP : TypedParams ΓP anf)
    (hProps : PropsMatch props anf)
    (hParams : ParamsBound paramNames anf)
    (hCEnv : ConstEnvAll constEnv anf)
    (hAEnv : ArrayEnvAll arrayEnv anf)
    (hChk : checkStepExt progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems
              sm tags Γ ΓP constEnv arrayEnv bn v = some (st1, cEnv1, aEnv1)) :
    let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                 localBindings constInts sm bn v rawSlots insideBranch arrayElems
    res.2.1 = st1.sm ∧
    res.2.2 = st1.lb ∧
    ((∃ anf' stk',
        (do let (val, s') ← ANF.Eval.evalValuePFuel budget progMethods anf v; return s'.addBinding bn val) = .ok anf' ∧
        runOps res.1 stk = .ok stk' ∧
        StackInvLive st1.sm st1.tags anf' stk' ∧
        TypedEnv st1.Γ anf' ∧
        TypedParams st1.ΓP anf' ∧
        PropsMatch props anf' ∧
        ParamsBound paramNames anf' ∧
        ConstEnvAll cEnv1 anf' ∧
        ArrayEnvAll aEnv1 anf' ∧
        stk'.altstack = stk.altstack ∧
        stk'.props = stk.props ∧
        stk'.outputs = stk.outputs ∧
        stk'.preimage = stk.preimage) ∨
     (∃ e1 e2,
        (do let (val, s') ← ANF.Eval.evalValuePFuel budget progMethods anf v; return s'.addBinding bn val) = .error e1 ∧
        runOps res.1 stk = .error e2)) := by
  -- Helper for delegating to `ControlFlow.sim_valueCF`
  have hDelegate : ∀ (hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
      localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v = some st1),
      (∀ anf', (do let (val, s') ← ANF.Eval.evalValuePFuel budget progMethods anf v; return s'.addBinding bn val) = .ok anf' →
        ConstEnvAll cEnv1 anf' ∧ ArrayEnvAll aEnv1 anf') →
      let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                   localBindings constInts sm bn v rawSlots insideBranch arrayElems
      res.2.1 = st1.sm ∧ res.2.2 = st1.lb ∧
      ((∃ anf' stk',
          (do let (val, s') ← ANF.Eval.evalValuePFuel budget progMethods anf v; return s'.addBinding bn val) = .ok anf' ∧
          runOps res.1 stk = .ok stk' ∧
          StackInvLive st1.sm st1.tags anf' stk' ∧
          TypedEnv st1.Γ anf' ∧ TypedParams st1.ΓP anf' ∧ PropsMatch props anf' ∧ ParamsBound paramNames anf' ∧
          ConstEnvAll cEnv1 anf' ∧ ArrayEnvAll aEnv1 anf' ∧
          stk'.altstack = stk.altstack ∧ stk'.props = stk.props ∧ stk'.outputs = stk.outputs ∧ stk'.preimage = stk.preimage) ∨
       (∃ e1 e2,
          (do let (val, s') ← ANF.Eval.evalValuePFuel budget progMethods anf v; return s'.addBinding bn val) = .error e1 ∧
          runOps res.1 stk = .error e2)) := by
    intro hCF hMeta
    obtain ⟨hSm, hLb, hOut⟩ := sim_valueCF progMethods props paramNames budget idx lastUses outerProtected
      localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn v st1 anf stk
      false none hInv hT hP hProps hParams hCF
    refine ⟨hSm, hLb, ?_⟩
    rcases hOut with ⟨anf', stk', hA, hS, hI', hT', hP', hPr', hPar', hAlt, hPrs, hOut', hPre⟩ | hErr
    · obtain ⟨hC', hA'⟩ := hMeta anf' hA
      exact Or.inl ⟨anf', stk', hA, hS, hI', hT', hP', hPr', hPar', hC', hA', hAlt, hPrs, hOut', hPre⟩
    · exact Or.inr hErr
  have hPureMeta : ∀ (hNoState : ∀ val s', ANF.Eval.evalValuePFuel budget progMethods anf v = .ok (val, s') → s' = anf)
      (hC1 : cEnv1 = constEnv.filter (fun p => p.1 != bn))
      (hA1 : aEnv1 = arrayEnv.filter (fun p => p.1 != bn && !p.2.contains bn)),
      ∀ anf', (do let (val, s') ← ANF.Eval.evalValuePFuel budget progMethods anf v; return s'.addBinding bn val) = .ok anf' →
        ConstEnvAll cEnv1 anf' ∧ ArrayEnvAll aEnv1 anf' := by
    intro hNoState hC1 hA1 anf' hOk
    cases hEv : ANF.Eval.evalValuePFuel budget progMethods anf v with
    | error e => simp [hEv, Bind.bind, Except.bind] at hOk
    | ok pv =>
        rcases pv with ⟨val, s'⟩
        have hs := hNoState val s' hEv; subst hs
        simp only [hEv, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq] at hOk
        subst hOk; rw [hC1, hA1]
        exact ⟨constEnvAll_addBinding_filter hCEnv bn val, arrayEnvAll_addBinding_filter hAEnv bn val⟩
  cases v with
  | arrayLiteral elems =>
      rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial]
      unfold checkStepExt at hChk
      dsimp only at hChk
      cases hCond : (!(paramNames.contains bn) && !(elems.contains bn) && checkAllBytesTypes Γ elems) with
      | false => rw [hCond] at hChk; simp at hChk
      | true =>
          rw [hCond] at hChk
          simp only [↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          have hNotParam : paramNames.contains bn = false :=
            Bool.not_eq_true' _ |>.mp (Bool.and_eq_true _ _ |>.mp (Bool.and_eq_true _ _ |>.mp hCond).1).1
          have hNotInElems : elems.contains bn = false :=
            Bool.not_eq_true' _ |>.mp (Bool.and_eq_true _ _ |>.mp (Bool.and_eq_true _ _ |>.mp hCond).1).2
          have hBytes : checkAllBytesTypes Γ elems = true := (Bool.and_eq_true _ _ |>.mp hCond).2
          rw [lowerValueP_arrayLiteral]
          refine ⟨rfl, rfl, ?_⟩
          obtain ⟨bs, hOpt, hOk⟩ := mapM_bytes_of_checkAllBytesTypes hT elems hBytes
          have hEv := evalValueP_arrayLiteral_bytes progMethods anf elems bs hOk
          left
          refine ⟨anf.addBinding bn (.vOpaque (ANF.Eval.encodeByteList bs)), stk,
            by simp [hEv, Bind.bind, Except.bind, Pure.pure, Except.pure],
            Stack.Eval.runOps_nil stk,
            stackInvLive_addBinding_mask hInv bn _,
            typedEnv_addBinding_filter_ext hT bn _,
            typedParams_addBinding hP bn _,
            propsMatch_addBinding hProps bn _,
            paramsBound_addBinding hParams bn _ (by rw [hNotParam]; rfl),
            constEnvAll_addBinding_filter hCEnv bn _,
            ?_, rfl, rfl, rfl, rfl⟩
          intro p hp
          simp only [List.mem_cons] at hp
          rcases hp with rfl | hIn
          · refine ⟨bs, resolveRef_addBinding_eq_ext anf bn _, ?_⟩
            rw [mapM_bytes_addBinding_of_not_mem anf bn _ elems hNotInElems]
            exact hOpt
          · exact arrayEnvAll_addBinding_filter hAEnv bn _ p hIn
  | call func args =>
      by_cases hCMS : func = "checkMultiSig"
      · subst hCMS
        unfold checkStepExt at hChk
        simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases args with
        | nil => cases hChk
        | cons sigsRef rest1 => cases rest1 with
          | nil => cases hChk
          | cons pksRef rest2 => cases rest2 with
            | cons _ _ => cases hChk
            | nil =>
                cases hPar : paramNames.contains bn with
        | true => rw [hPar] at hChk; simp at hChk
        | false =>
            rw [hPar] at hChk
            simp only [Bool.false_eq_true, ↓reduceIte] at hChk
            cases hS1 : Lower.arrayElemsLookup arrayElems sigsRef with
            | none => rw [hS1] at hChk; simp at hChk
            | some sigElems =>
                cases hP1 : Lower.arrayElemsLookup arrayElems pksRef with
                | none => rw [hS1, hP1] at hChk; simp at hChk
                | some pkElems =>
                    cases hS2 : Lower.arrayElemsLookup arrayEnv sigsRef with
                    | none => rw [hS1, hP1, hS2] at hChk; simp at hChk
                    | some sigElems' =>
                        cases hP2 : Lower.arrayElemsLookup arrayEnv pksRef with
                        | none => rw [hS1, hP1, hS2, hP2] at hChk; simp at hChk
                        | some pkElems' =>
                            rw [hS1, hP1, hS2, hP2] at hChk
                            dsimp only at hChk
                            cases hEq : (sigElems == sigElems' && pkElems == pkElems') with
                            | false => rw [hEq] at hChk; simp at hChk
                            | true =>
                                rw [hEq] at hChk
                                simp only [↓reduceIte] at hChk
                                have hEqS : sigElems = sigElems' := beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hEq).1
                                have hEqP : pkElems = pkElems' := beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hEq).2
                                subst hEqS; subst hEqP
                                let msigOps := sigElems ++ pkElems
                                cases hArg1 : checkTypedArgsExt idx lastUses outerProtected msigOps Γ
                                    (sigElems.map (·, .tBytes)) [none] sm tags with
                                | none =>
                                    dsimp only [msigOps] at hArg1
                                    rw [hArg1] at hChk; cases hChk
                                | some p1 =>
                                    rcases p1 with ⟨smPushed1, smOuter1, tagsOuter1⟩
                                    dsimp only [msigOps] at hArg1
                                    rw [hArg1] at hChk; dsimp only at hChk
                                    cases hArg2 : checkTypedArgsExt idx lastUses outerProtected msigOps Γ
                                        (pkElems.map (·, .tBytes)) (none :: smPushed1) smOuter1 tagsOuter1 with
                                    | none =>
                                        dsimp only [msigOps] at hArg2
                                        rw [hArg2] at hChk; cases hChk
                                    | some p2 =>
                                        rcases p2 with ⟨smPushed2, smOuter2, tagsOuter2⟩
                                        dsimp only [msigOps] at hArg2
                                        rw [hArg2] at hChk
                                        simp only [Option.some.injEq, Prod.mk.injEq] at hChk
                                        obtain ⟨rfl, rfl, rfl⟩ := hChk
                                        rw [lowerValueP_call_checkMultiSig _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hS1 hP1]
                                        unfold Lower.lowerCheckMultiSigOpsLive
                                        obtain ⟨sigBs, hResSigs, hMapSigs⟩ := arrayEnvAll_lookup hAEnv hS2
                                        obtain ⟨pkBs, hResPks, hMapPks⟩ := arrayEnvAll_lookup hAEnv hP2
                                        have hPush0 : runOps [.push (.bigint 0)] stk = .ok (stk.push (.vBigint 0)) := by
                                          simp [runOps, stepNonIf, StackState.push]
                                        obtain ⟨sigVals, outerVals1, hLenS, hMapSV, _, hPush1Eq, hSm1Eq, hRunSigs, hInv1, hPushRel1⟩ :=
                                          sim_loadTypedArgsExt idx lastUses outerProtected msigOps Γ anf hT
                                            (sigElems.map (·, .tBytes)) [none] sm tags [.vBigint 0] stk.stack
                                            (stk.push (.vBigint 0)) smPushed1 smOuter1 tagsOuter1
                                            rfl (fun i _ hi => by cases i <;> simp at hi) (by simp [StackState.push]) (by cases stk; exact hInv) hArg1
                                        have hMapFstS : (sigElems.map (·, ValType.tBytes)).map Prod.fst = sigElems := by simp [Function.comp_def]
                                        rw [hMapFstS] at hMapSV hSm1Eq hRunSigs
                                        have hSigValsEq : sigVals = sigBs.map Value.vBytes :=
                                          vals_of_bytes_mapM anf sigElems sigVals sigBs hMapSV hMapSigs
                                        have hLenSigBs : sigBs.length = sigElems.length := by
                                          have := congrArg List.length hSigValsEq; simp at this hLenS; omega
                                        have hPushNSigs : runOps [.push (.bigint (Int.ofNat sigElems.length))]
                                            { stk with stack := sigVals.reverse ++ [.vBigint 0] ++ outerVals1 } =
                                            .ok { stk with stack := .vBigint (Int.ofNat sigElems.length) :: (sigVals.reverse ++ [.vBigint 0] ++ outerVals1) } := by
                                          simp [runOps, stepNonIf, StackState.push]
                                        have hPushedLen2 : (.vBigint (Int.ofNat sigElems.length) :: (sigVals.reverse ++ [.vBigint 0])).length =
                                            (none :: smPushed1).length := by
                                          rw [hPush1Eq]; simp [hLenS]
                                        have hPushRel2 : ∀ (i : Nat) nm, (none :: smPushed1)[i]? = some (some nm) →
                                            anf.resolveRef nm = (.vBigint (Int.ofNat sigElems.length) :: (sigVals.reverse ++ [.vBigint 0]))[i]? := by
                                          intro i nm hi
                                          cases i with
                                          | zero => simp at hi
                                          | succ j => exact hPushRel1 j nm hi
                                        obtain ⟨pkVals, outerVals2, hLenP, hMapPV, _, hPush2Eq, hSm2Eq, hRunPks, hInv2, _⟩ :=
                                          sim_loadTypedArgsExt idx lastUses outerProtected msigOps Γ anf hT
                                            (pkElems.map (·, .tBytes)) (none :: smPushed1) smOuter1 tagsOuter1
                                            (.vBigint (Int.ofNat sigElems.length) :: (sigVals.reverse ++ [.vBigint 0])) outerVals1
                                            { stk with stack := (.vBigint (Int.ofNat sigElems.length) :: (sigVals.reverse ++ [.vBigint 0])) ++ outerVals1 }
                                            smPushed2 smOuter2 tagsOuter2
                                            hPushedLen2 hPushRel2 rfl hInv1 hArg2
                                        have hMapFstP : (pkElems.map (·, ValType.tBytes)).map Prod.fst = pkElems := by simp [Function.comp_def]
                                        rw [hMapFstP] at hMapPV hSm2Eq hRunPks
                                        have hPkValsEq : pkVals = pkBs.map Value.vBytes :=
                                          vals_of_bytes_mapM anf pkElems pkVals pkBs hMapPV hMapPks
                                        have hLenPkBs : pkBs.length = pkElems.length := by
                                          have := congrArg List.length hPkValsEq; simp at this hLenP; omega
                                        have hSmFinalEq :
                                            (StackMap.popN (none :: (Lower.lowerArgsLive idx lastUses outerProtected msigOps
                                              (none :: (Lower.lowerArgsLive idx lastUses outerProtected msigOps (none :: sm) sigElems).2)
                                              pkElems).2) (1 + sigElems.length + 1 + pkElems.length + 1)).push bn =
                                            smOuter2.push bn := by
                                          have h1 : (Lower.lowerArgsLive idx lastUses outerProtected msigOps (none :: sm) sigElems).2 =
                                              smPushed1 ++ smOuter1 := hSm1Eq
                                          rw [h1]
                                          have h2 : (Lower.lowerArgsLive idx lastUses outerProtected msigOps ((none :: smPushed1) ++ smOuter1) pkElems).2 =
                                              smPushed2 ++ smOuter2 := hSm2Eq
                                          change (StackMap.popN (none :: (Lower.lowerArgsLive idx lastUses outerProtected msigOps ((none :: smPushed1) ++ smOuter1) pkElems).2) _).push bn = _
                                          rw [h2]
                                          have hLenAll : (none :: smPushed2).length = 1 + sigElems.length + 1 + pkElems.length + 1 := by
                                            rw [hPush2Eq, hPush1Eq]; simp; omega
                                          rw [← hLenAll]
                                          have hPop := popN_append_left_ext (none :: smPushed2) smOuter2
                                          simpa [List.cons_append] using congrArg (·.push bn) hPop
                                        refine ⟨by simpa [StackMap.pushAnon, msigOps] using hSmFinalEq, rfl, ?_⟩
                                        have hPreRun :
                                            runOps ([.push (.bigint 0)] ++
                                              (Lower.lowerArgsLive idx lastUses outerProtected msigOps (none :: sm) sigElems).1 ++
                                              [.push (.bigint (Int.ofNat sigElems.length))] ++
                                              (Lower.lowerArgsLive idx lastUses outerProtected msigOps
                                                (none :: (Lower.lowerArgsLive idx lastUses outerProtected msigOps (none :: sm) sigElems).2) pkElems).1 ++
                                              [.push (.bigint (Int.ofNat pkElems.length))]) stk =
                                            .ok { stk with
                                                stack :=
                                                  .vBigint (Int.ofNat pkBs.length) ::
                                                    (pkBs.reverse.map Value.vBytes ++
                                                      .vBigint (Int.ofNat sigBs.length) ::
                                                        (sigBs.reverse.map Value.vBytes ++ .vBigint 0 :: outerVals2)) } := by
                                          rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append,
                                              Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                                          rw [hPush0]; dsimp only
                                          change (match (match (match runOps (Lower.lowerArgsLive idx lastUses outerProtected msigOps ([none] ++ sm) sigElems).1 (stk.push (.vBigint 0)) with
                                            | Except.error e => Except.error e
                                            | Except.ok s' => runOps [.push (.bigint (Int.ofNat sigElems.length))] s') with
                                            | Except.error e => Except.error e
                                            | Except.ok s' => runOps (Lower.lowerArgsLive idx lastUses outerProtected msigOps
                                                (none :: (Lower.lowerArgsLive idx lastUses outerProtected msigOps (none :: sm) sigElems).2) pkElems).1 s') with
                                            | Except.error e => Except.error e
                                            | Except.ok s' => runOps [.push (.bigint (Int.ofNat pkElems.length))] s') = _
                                          rw [hRunSigs]; dsimp only
                                          have hPushNSigs' : runOps [.push (.bigint (Int.ofNat sigElems.length))]
                                              { stk.push (.vBigint 0) with stack := sigVals.reverse ++ [.vBigint 0] ++ outerVals1 } =
                                              .ok { stk with stack := .vBigint (Int.ofNat sigElems.length) :: (sigVals.reverse ++ [.vBigint 0] ++ outerVals1) } := by
                                            simpa [StackState.push] using hPushNSigs
                                          rw [hPushNSigs']; dsimp only
                                          have h1 : (Lower.lowerArgsLive idx lastUses outerProtected msigOps (none :: sm) sigElems).2 =
                                              smPushed1 ++ smOuter1 := hSm1Eq
                                          rw [h1]
                                          have hRunPks' : runOps (Lower.lowerArgsLive idx lastUses outerProtected msigOps (none :: (smPushed1 ++ smOuter1)) pkElems).1
                                              { stk with stack := .vBigint (Int.ofNat sigElems.length) :: (sigVals.reverse ++ [.vBigint 0] ++ outerVals1) } =
                                              .ok { stk with stack := pkVals.reverse ++ (.vBigint (Int.ofNat sigElems.length) :: (sigVals.reverse ++ [.vBigint 0])) ++ outerVals2 } := by
                                            simpa [List.cons_append, List.append_assoc] using hRunPks
                                          rw [hRunPks']; dsimp only
                                          simp only [runOps, stepNonIf, StackState.push, hLenPkBs, hLenSigBs, hPkValsEq, hSigValsEq,
                                                     List.map_reverse, List.cons_append, List.append_assoc, List.nil_append]
                                        have hBody := runOps_checkMultiSig_body sigBs pkBs
                                          { stk with stack :=
                                              .vBigint (Int.ofNat pkBs.length) ::
                                                (pkBs.reverse.map Value.vBytes ++
                                                  .vBigint (Int.ofNat sigBs.length) ::
                                                    (sigBs.reverse.map Value.vBytes ++ .vBigint 0 :: outerVals2)) }
                                          outerVals2 rfl
                                        rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial, evalValueP_call]
                                        rcases hBody with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                        · left
                                          refine ⟨anf.addBinding bn vRes, { stk with stack := vRes :: outerVals2 },
                                            ?_, ?_, ?_,
                                            typedEnv_addBinding hT bn vRes .tBool hMatchRes,
                                            typedParams_addBinding hP bn vRes,
                                            propsMatch_addBinding hProps bn vRes,
                                            paramsBound_addBinding hParams bn vRes (by rw [hPar]; rfl),
                                            constEnvAll_addBinding_filter hCEnv bn vRes,
                                            arrayEnvAll_addBinding_filter hAEnv bn vRes,
                                            rfl, rfl, rfl, rfl⟩
                                          · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResSigs, hResPks, hInv.txCtxEq, hAnfB,
                                                  Bind.bind, Except.bind, Pure.pure, Except.pure]
                                          · dsimp only
                                            rw [Stack.Eval.runOps_append]
                                            change (match runOps _ stk with | Except.error e => Except.error e | Except.ok s' => runOps [.opcode "OP_CHECKMULTISIG"] s') = _
                                            have hPreRun' : runOps ([.push (.bigint 0)] ++
                                                (Lower.lowerArgsLive idx lastUses outerProtected msigOps (sm.pushAnon) sigElems).1 ++
                                                [.push (.bigint (Int.ofNat sigElems.length))] ++
                                                (Lower.lowerArgsLive idx lastUses outerProtected msigOps
                                                  ((Lower.lowerArgsLive idx lastUses outerProtected msigOps (sm.pushAnon) sigElems).2.pushAnon) pkElems).1 ++
                                                [.push (.bigint (Int.ofNat pkElems.length))]) stk = _ := hPreRun
                                            rw [hPreRun']; exact hStkB
                                          · have hMask := stackInvLive_addBinding_mask hInv2 bn vRes
                                            exact stackInvLive_push hMask bn .ref vRes (resolveRef_addBinding_eq_ext anf bn vRes)
                                        · right
                                          refine ⟨e1, e2, ?_, ?_⟩
                                          · simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef, hResSigs, hResPks, hInv.txCtxEq, hAnfErr,
                                                  Bind.bind, Except.bind, Pure.pure, Except.pure]
                                          · dsimp only
                                            rw [Stack.Eval.runOps_append]
                                            have hPreRun' : runOps ([.push (.bigint 0)] ++
                                                (Lower.lowerArgsLive idx lastUses outerProtected msigOps (sm.pushAnon) sigElems).1 ++
                                                [.push (.bigint (Int.ofNat sigElems.length))] ++
                                                (Lower.lowerArgsLive idx lastUses outerProtected msigOps
                                                  ((Lower.lowerArgsLive idx lastUses outerProtected msigOps (sm.pushAnon) sigElems).2.pushAnon) pkElems).1 ++
                                                [.push (.bigint (Int.ofNat pkElems.length))]) stk = _ := hPreRun
                                            rw [hPreRun']; exact hStkErr
      · by_cases hMerkle : func = "merkleRootSha256" ∨ func = "merkleRootHash256"
        · have hCMSF : (func == "checkMultiSig") = false := beq_false_of_ne hCMS
          have hMF : (func == "merkleRootSha256" || func == "merkleRootHash256") = true := by
            rcases hMerkle with rfl | rfl <;> rfl
          unfold checkStepExt at hChk
          simp only [hCMSF, Bool.false_eq_true, ↓reduceIte, hMF] at hChk
          cases args with
          | nil => cases hChk
          | cons leaf r1 => cases r1 with
            | nil => cases hChk
            | cons proof r2 => cases r2 with
              | nil => cases hChk
              | cons indexRef r3 => cases r3 with
                | nil => cases hChk
                | cons depthArg r4 => cases r4 with
                  | cons _ _ => cases hChk
                  | nil =>
                      have hMFunc := hMerkle
                      cases hPar : paramNames.contains bn with
          | true => rw [hPar] at hChk; simp at hChk
          | false =>
              rw [hPar] at hChk
              simp only [Bool.false_eq_true, ↓reduceIte] at hChk
              cases hC1 : Lower.constIntsLookup constInts depthArg with
              | none => rw [hC1] at hChk; simp at hChk
              | some di =>
                  cases hC2 : Lower.constIntsLookup constEnv depthArg with
                  | none => rw [hC1, hC2] at hChk; simp at hChk
                  | some di' =>
                      rw [hC1, hC2] at hChk
                      dsimp only at hChk
                      cases hRng : (di == di' && decide (1 ≤ di ∧ di ≤ 64)) with
                      | false => rw [hRng] at hChk; simp at hChk
                      | true =>
                          rw [hRng] at hChk
                          simp only [↓reduceIte] at hChk
                          have hDiEq : di = di' := beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hRng).1
                          subst hDiEq
                          have hDiBounds : 1 ≤ di ∧ di ≤ 64 := decide_eq_true_eq.mp (Bool.and_eq_true _ _ |>.mp hRng).2
                          have hNotOutRange : ¬(di < 1 ∨ di > 64) := by omega
                          have hResDepth : anf.resolveRef depthArg = some (.vBigint di) := constEnvAll_lookup hCEnv hC2
                          let pDepth :=
                            match sm.depth? depthArg with
                            | some dd => (((Lower.bringToTop sm depthArg true).2.popN 1), tags.eraseIdx dd)
                            | none => (sm, tags)
                          let allArgs := [leaf, proof, indexRef, depthArg]
                          cases hArgs : checkTypedArgsExt idx lastUses outerProtected allArgs Γ
                              [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)]
                              [] pDepth.1 pDepth.2 with
                          | none => simp [pDepth, allArgs, hArgs] at hChk
                          | some pA =>
                              rcases pA with ⟨smPushedA, smOuterA, tagsOuterA⟩
                              simp only [pDepth, allArgs, hArgs, Option.some.injEq, Prod.mk.injEq] at hChk
                              obtain ⟨rfl, rfl, rfl⟩ := hChk
                              rw [lowerValueP_call_merkleRoot _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hMFunc hC1 hNotOutRange]
                              -- Step 1: Drop depthArg slot if present on stack
                              have hDropStep : ∃ stkD,
                                  (match sm.depth? depthArg with
                                   | some _ => ((Lower.bringToTop sm depthArg true).1 ++ [StackOp.drop], (Lower.bringToTop sm depthArg true).2.popN 1)
                                   | none => ([], sm)).2 = pDepth.1 ∧
                                  runOps (match sm.depth? depthArg with
                                   | some _ => ((Lower.bringToTop sm depthArg true).1 ++ [StackOp.drop], (Lower.bringToTop sm depthArg true).2.popN 1)
                                   | none => ([], sm)).1 stk = .ok stkD ∧
                                  StackInvLive pDepth.1 pDepth.2 anf stkD ∧
                                  stkD.altstack = stk.altstack ∧ stkD.props = stk.props ∧
                                  stkD.outputs = stk.outputs ∧ stkD.preimage = stk.preimage := by
                                cases hdd : sm.depth? depthArg with
                                | none =>
                                    refine ⟨stk, by simp [pDepth, hdd], Stack.Eval.runOps_nil stk,
                                            by simpa [pDepth, hdd] using hInv, rfl, rfl, rfl, rfl⟩
                                | some dd =>
                                    obtain ⟨hRunD, hInvD⟩ := runOps_dropAtDepth_ext hInv hdd
                                    exact ⟨{ stk with stack := stk.stack.eraseIdx dd },
                                           by simp [pDepth, hdd], hRunD, by simpa [pDepth, hdd] using hInvD,
                                           rfl, rfl, rfl, rfl⟩
                              obtain ⟨stkD, hSmDEq, hRunD, hInvD, hAltD, hPrD, hOutD, hPreD⟩ := hDropStep
                              -- Step 2: Load [leaf, proof, indexRef] via `sim_loadTypedArgsExt`
                              obtain ⟨valsA, outerValsA, hLenA, hMapA, hMatchA, hPushAEq, hSmAEq, hRunA, hInvA, _⟩ :=
                                sim_loadTypedArgsExt idx lastUses outerProtected allArgs Γ anf hT
                                  [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)]
                                  [] pDepth.1 pDepth.2 [] stkD.stack stkD smPushedA smOuterA tagsOuterA
                                  rfl (fun _ _ hi => by cases hi) rfl hInvD hArgs
                              -- Relate `lowerArgsLive` to the 3 chained `loadRefOperand` calls in `lowerMerkleRootOpsLive`
                              have hThreeOps :
                                  let p1 := Lower.loadRefOperand pDepth.1 leaf allArgs idx lastUses outerProtected
                                  let p2 := Lower.loadRefOperand p1.2 proof allArgs idx lastUses outerProtected
                                  let p3 := Lower.loadRefOperand p2.2 indexRef allArgs idx lastUses outerProtected
                                  (p1.1 ++ p2.1 ++ p3.1, p3.2) =
                                  Lower.lowerArgsLive idx lastUses outerProtected allArgs ([] ++ pDepth.1)
                                    ([(leaf, ValType.tBytes), (proof, ValType.tBytes), (indexRef, ValType.tInt)].map Prod.fst) := by
                                simp [Lower.lowerArgsLive, List.append_assoc]
                              have hSm3Eq :
                                  let smPost := (match sm.depth? depthArg with
                                    | some _ => ((Lower.bringToTop sm depthArg true).1 ++ [StackOp.drop], (Lower.bringToTop sm depthArg true).2.popN 1)
                                    | none => ([], sm)).2
                                  let p1 := Lower.loadRefOperand smPost leaf allArgs idx lastUses outerProtected
                                  let p2 := Lower.loadRefOperand p1.2 proof allArgs idx lastUses outerProtected
                                  let p3 := Lower.loadRefOperand p2.2 indexRef allArgs idx lastUses outerProtected
                                  (p3.2.popN 3).push bn = smOuterA.push bn := by
                                dsimp only; rw [hSmDEq]
                                have hS := congrArg Prod.snd hThreeOps
                                dsimp only at hS; rw [hS, hSmAEq, hPushAEq]
                                have hPop := popN_append_left_ext [some indexRef, some proof, some leaf] smOuterA
                                simpa using congrArg (·.push bn) hPop
                              refine ⟨hSm3Eq, rfl, ?_⟩
                              rcases valsA with _ | ⟨vLeaf, _ | ⟨vProof, _ | ⟨vIdx, _ | _⟩⟩⟩ <;> try (simp at hLenA)
                              rcases vLeaf with _ | _ | bsLeaf | _ | _ <;> try exact False.elim hMatchA.1
                              rcases vProof with _ | _ | bsProof | _ | _ <;> try exact False.elim hMatchA.2.1
                              rcases vIdx with iIdx | _ | _ | _ | _ <;> try exact False.elim hMatchA.2.2.1
                              have hResTri : anf.resolveRef leaf = some (.vBytes bsLeaf) ∧
                                  anf.resolveRef proof = some (.vBytes bsProof) ∧
                                  anf.resolveRef indexRef = some (.vBigint iIdx) := by
                                simp only [List.map_cons, List.map_nil, List.mapM_cons, List.mapM_nil,
                                  Bind.bind, Option.bind, Pure.pure] at hMapA
                                cases h1 : anf.resolveRef leaf with
                                | none => simp [h1] at hMapA
                                | some x1 =>
                                    cases h2 : anf.resolveRef proof with
                                    | none => simp [h1, h2] at hMapA
                                    | some x2 =>
                                        cases h3 : anf.resolveRef indexRef with
                                        | none => simp [h1, h2, h3] at hMapA
                                        | some x3 =>
                                            simp [h1, h2, h3] at hMapA
                                            obtain ⟨rfl, rfl, rfl⟩ := hMapA
                                            exact ⟨rfl, rfl, rfl⟩
                              have hBody := runOps_merkleRootOps_body func hMFunc bsLeaf bsProof iIdx di (by omega)
                                { stkD with stack := .vBigint iIdx :: .vBytes bsProof :: .vBytes bsLeaf :: outerValsA }
                                outerValsA rfl
                              dsimp only at hBody
                              have hRunPre :
                                  let pD := match sm.depth? depthArg with
                                    | some _ => ((Lower.bringToTop sm depthArg true).1 ++ [StackOp.drop], (Lower.bringToTop sm depthArg true).2.popN 1)
                                    | none => ([], sm)
                                  let p1 := Lower.loadRefOperand pD.2 leaf allArgs idx lastUses outerProtected
                                  let p2 := Lower.loadRefOperand p1.2 proof allArgs idx lastUses outerProtected
                                  let p3 := Lower.loadRefOperand p2.2 indexRef allArgs idx lastUses outerProtected
                                  runOps (pD.1 ++ p1.1 ++ p2.1 ++ p3.1) stk =
                                    .ok { stkD with stack := .vBigint iIdx :: .vBytes bsProof :: .vBytes bsLeaf :: outerValsA } := by
                                dsimp only
                                rw [List.append_assoc, List.append_assoc, Stack.Eval.runOps_append, hRunD]
                                dsimp only; rw [hSmDEq]
                                have hOps := congrArg Prod.fst hThreeOps
                                dsimp only at hOps
                                rw [← List.append_assoc, hOps]
                                simpa using hRunA
                              rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial, evalValueP_call]
                              rcases hBody with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                              · left
                                refine ⟨anf.addBinding bn vRes, { stkD with stack := vRes :: outerValsA },
                                  ?_, ?_, ?_,
                                  typedEnv_addBinding hT bn vRes .tBytes hMatchRes,
                                  typedParams_addBinding hP bn vRes,
                                  propsMatch_addBinding hProps bn vRes,
                                  paramsBound_addBinding hParams bn vRes (by rw [hPar]; rfl),
                                  constEnvAll_addBinding_filter hCEnv bn vRes,
                                  arrayEnvAll_addBinding_filter hAEnv bn vRes,
                                  hAltD, hPrD, hOutD, hPreD⟩
                                · have hCBTx : ANF.Eval.callBuiltin? func [.vBytes bsLeaf, .vBytes bsProof, .vBigint iIdx, .vBigint di] anf.txCtx =
                                      ANF.Eval.callBuiltin? func [.vBytes bsLeaf, .vBytes bsProof, .vBigint iIdx, .vBigint di] ByteArray.empty := by
                                    rcases hMFunc with rfl | rfl <;> rfl
                                  simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef,
                                        hResTri.1, hResTri.2.1, hResTri.2.2, hResDepth, hCBTx, hAnfB,
                                        Bind.bind, Except.bind, Pure.pure, Except.pure]
                                · dsimp only
                                  rw [Stack.Eval.runOps_append]
                                  change (match runOps _ stk with
                                    | Except.error e => Except.error e
                                    | Except.ok s' => runOps _ s') = _
                                  erw [hRunPre]; exact hStkB
                                · have hMask := stackInvLive_addBinding_mask hInvA bn vRes
                                  exact stackInvLive_push hMask bn .ref vRes (resolveRef_addBinding_eq_ext anf bn vRes)
                              · right
                                refine ⟨e1, e2, ?_, ?_⟩
                                · have hCBTx : ANF.Eval.callBuiltin? func [.vBytes bsLeaf, .vBytes bsProof, .vBigint iIdx, .vBigint di] anf.txCtx =
                                      ANF.Eval.callBuiltin? func [.vBytes bsLeaf, .vBytes bsProof, .vBigint iIdx, .vBigint di] ByteArray.empty := by
                                    rcases hMFunc with rfl | rfl <;> rfl
                                  simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef,
                                        hResTri.1, hResTri.2.1, hResTri.2.2, hResDepth, hCBTx, hAnfErr,
                                        Bind.bind, Except.bind, Pure.pure, Except.pure]
                                · dsimp only
                                  rw [Stack.Eval.runOps_append]
                                  change (match runOps _ stk with
                                    | Except.error e => Except.error e
                                    | Except.ok s' => runOps _ s') = _
                                  erw [hRunPre]; exact hStkErr
        · -- Check `"verifyRabinSig"` before delegating to `checkValueCF`!
          by_cases hRabin : func = "verifyRabinSig"
          · subst hRabin
            have hCMSF : ("verifyRabinSig" == "checkMultiSig") = false := by decide
            have hMF : ("verifyRabinSig" == "merkleRootSha256" || "verifyRabinSig" == "merkleRootHash256") = false := by decide
            unfold checkStepExt at hChk
            simp only [hCMSF, hMF, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte] at hChk
            cases args with
            | nil => cases hChk
            | cons msg r1 => cases r1 with
              | nil => cases hChk
              | cons sig r2 => cases r2 with
                | nil => cases hChk
                | cons padding r3 => cases r3 with
                  | nil => cases hChk
                  | cons pubKey r4 => cases r4 with
                    | cons _ _ => cases hChk
                    | nil =>
                        cases hPar : paramNames.contains bn with
                        | true => rw [hPar] at hChk; simp at hChk
                        | false =>
                            rw [hPar] at hChk
                            simp only [Bool.false_eq_true, ↓reduceIte] at hChk
                            let allArgs := [msg, sig, padding, pubKey]
                            cases hArgs : checkTypedArgsExt idx lastUses outerProtected allArgs Γ
                                [(msg, .tBytes), (sig, .tBytes), (padding, .tBytes), (pubKey, .tBytes)]
                                [] sm tags with
                            | none =>
                                dsimp only [allArgs] at hArgs
                                rw [hArgs] at hChk; cases hChk
                            | some pA =>
                                rcases pA with ⟨smPA, smOA, tOA⟩
                                dsimp only [allArgs] at hArgs
                                rw [hArgs] at hChk
                                simp only [Option.some.injEq, Prod.mk.injEq] at hChk
                                obtain ⟨rfl, rfl, rfl⟩ := hChk
                                obtain ⟨argVals, outerValsA, hLenA, hMapA, hTypesA, hPushAEq, hSmAEq, hRunA, hInvA, _⟩ :=
                                  sim_loadTypedArgsExt idx lastUses outerProtected allArgs Γ anf hT
                                    [(msg, .tBytes), (sig, .tBytes), (padding, .tBytes), (pubKey, .tBytes)]
                                    [] sm tags [] stk.stack stk smPA smOA tOA
                                    rfl (fun _ _ hi => by cases hi) rfl hInv hArgs
                                rcases argVals with _ | ⟨vMsg, _ | ⟨vSig, _ | ⟨vPad, _ | ⟨vPk, _ | _⟩⟩⟩⟩ <;>
                                  try (simp at hLenA)
                                simp only [List.reverse_cons, List.reverse_nil, List.nil_append,
                                  List.cons_append, List.map_cons, List.map_nil] at hTypesA hPushAEq hSmAEq hRunA hMapA
                                obtain ⟨hTMsg, hTSig, hTPad, hTPk, _⟩ := hTypesA
                                rcases vMsg with _ | _ | bsMsg | _ | _ <;> try exact False.elim hTMsg
                                rcases vSig with _ | _ | bsSig | _ | _ <;> try exact False.elim hTSig
                                rcases vPad with _ | _ | bsPad | _ | _ <;> try exact False.elim hTPad
                                rcases vPk  with _ | _ | bsPk  | _ | _ <;> try exact False.elim hTPk
                                have hFourOps :
                                    (let p1 := Lower.loadRefOperand sm msg allArgs idx lastUses outerProtected
                                     let p2 := Lower.loadRefOperand p1.2 sig allArgs idx lastUses outerProtected
                                     let p3 := Lower.loadRefOperand p2.2 padding allArgs idx lastUses outerProtected
                                     let p4 := Lower.loadRefOperand p3.2 pubKey allArgs idx lastUses outerProtected
                                     (p1.1 ++ p2.1 ++ p3.1 ++ p4.1, p4.2)) =
                                    Lower.lowerArgsLive idx lastUses outerProtected allArgs sm [msg, sig, padding, pubKey] := by
                                  simp [Lower.lowerArgsLive, List.append_assoc]
                                rw [lowerValueP_call_verifyRabinSig]
                                refine ⟨?_, rfl, ?_⟩
                                · dsimp only
                                  have hSm4 := congrArg Prod.snd hFourOps
                                  dsimp only at hSm4
                                  rw [hSm4, hSmAEq, hPushAEq]
                                  simpa using congrArg (·.push bn)
                                    (popN_append_left_ext [some pubKey, some padding, some sig, some msg] smOA)
                                · have hResQuad : anf.resolveRef msg = some (.vBytes bsMsg) ∧
                                      anf.resolveRef sig = some (.vBytes bsSig) ∧
                                      anf.resolveRef padding = some (.vBytes bsPad) ∧
                                      anf.resolveRef pubKey = some (.vBytes bsPk) := by
                                    simp only [List.mapM_cons, List.mapM_nil, Bind.bind, Option.bind,
                                      Pure.pure] at hMapA
                                    cases h1 : anf.resolveRef msg with
                                    | none => simp [h1] at hMapA
                                    | some x1 =>
                                      cases h2 : anf.resolveRef sig with
                                      | none => simp [h1, h2] at hMapA
                                      | some x2 =>
                                        cases h3 : anf.resolveRef padding with
                                        | none => simp [h1, h2, h3] at hMapA
                                        | some x3 =>
                                          cases h4 : anf.resolveRef pubKey with
                                          | none => simp [h1, h2, h3, h4] at hMapA
                                          | some x4 =>
                                              simp [h1, h2, h3, h4] at hMapA
                                              obtain ⟨rfl, rfl, rfl, rfl⟩ := hMapA
                                              exact ⟨rfl, rfl, rfl, rfl⟩
                                  have hBody := runOps_rabinBodyOps_sim bsMsg bsSig bsPad bsPk
                                    { stk with stack := .vBytes bsPk :: .vBytes bsPad :: .vBytes bsSig :: .vBytes bsMsg :: outerValsA }
                                    outerValsA rfl
                                  have hRunPre :
                                      (let p1 := Lower.loadRefOperand sm msg allArgs idx lastUses outerProtected
                                       let p2 := Lower.loadRefOperand p1.2 sig allArgs idx lastUses outerProtected
                                       let p3 := Lower.loadRefOperand p2.2 padding allArgs idx lastUses outerProtected
                                       let p4 := Lower.loadRefOperand p3.2 pubKey allArgs idx lastUses outerProtected
                                       runOps (p1.1 ++ p2.1 ++ p3.1 ++ p4.1) stk) =
                                      .ok { stk with stack := .vBytes bsPk :: .vBytes bsPad :: .vBytes bsSig :: .vBytes bsMsg :: outerValsA } := by
                                    have hOps := congrArg Prod.fst hFourOps
                                    dsimp only at hOps ⊢
                                    rw [hOps]
                                    simpa using hRunA
                                  rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial, evalValueP_call]
                                  rcases hBody with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                  · left
                                    refine ⟨anf.addBinding bn vRes, { stk with stack := vRes :: outerValsA },
                                      ?_, ?_, ?_,
                                      typedEnv_addBinding hT bn vRes .tBool hMatchRes,
                                      typedParams_addBinding hP bn vRes,
                                      propsMatch_addBinding hProps bn vRes,
                                      paramsBound_addBinding hParams bn vRes (by rw [hPar]; rfl),
                                      constEnvAll_addBinding_filter hCEnv bn vRes,
                                      arrayEnvAll_addBinding_filter hAEnv bn vRes,
                                      rfl, rfl, rfl, rfl⟩
                                    · have hCBTx : ANF.Eval.callBuiltin? "verifyRabinSig" [.vBytes bsMsg, .vBytes bsSig, .vBytes bsPad, .vBytes bsPk] anf.txCtx =
                                          ANF.Eval.callBuiltin? "verifyRabinSig" [.vBytes bsMsg, .vBytes bsSig, .vBytes bsPad, .vBytes bsPk] ByteArray.empty := rfl
                                      simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef,
                                            hResQuad.1, hResQuad.2.1, hResQuad.2.2.1, hResQuad.2.2.2, hCBTx, hAnfB,
                                            Bind.bind, Except.bind, Pure.pure, Except.pure]
                                    · dsimp only
                                      rw [Stack.Eval.runOps_append]
                                      change (match runOps _ stk with
                                        | Except.error e => Except.error e
                                        | Except.ok s' => runOps Stack.Rabin.rabinBodyOps s') = _
                                      erw [hRunPre]; exact hStkB
                                    · have hMask := stackInvLive_addBinding_mask hInvA bn vRes
                                      exact stackInvLive_push hMask bn .ref vRes (resolveRef_addBinding_eq_ext anf bn vRes)
                                  · right
                                    refine ⟨e1, e2, ?_, ?_⟩
                                    · have hCBTx : ANF.Eval.callBuiltin? "verifyRabinSig" [.vBytes bsMsg, .vBytes bsSig, .vBytes bsPad, .vBytes bsPk] anf.txCtx =
                                          ANF.Eval.callBuiltin? "verifyRabinSig" [.vBytes bsMsg, .vBytes bsSig, .vBytes bsPad, .vBytes bsPk] ByteArray.empty := rfl
                                      simp [List.mapM, List.mapM.loop, ANF.Eval.lookupRef,
                                            hResQuad.1, hResQuad.2.1, hResQuad.2.2.1, hResQuad.2.2.2, hCBTx, hAnfErr,
                                            Bind.bind, Except.bind, Pure.pure, Except.pure]
                                    · dsimp only
                                      rw [Stack.Eval.runOps_append]
                                      change (match runOps _ stk with
                                        | Except.error e => Except.error e
                                        | Except.ok s' => runOps Stack.Rabin.rabinBodyOps s') = _
                                      erw [hRunPre]; exact hStkErr
          · -- Check BabyBear builtins (`bbField*`, `bbExt4*`) before delegating to `checkValueCF`!
            have hCMSF : (func == "checkMultiSig") = false := beq_false_of_ne hCMS
            have hMF : (func == "merkleRootSha256" || func == "merkleRootHash256") = false := by
              have h1 : (func == "merkleRootSha256") = false := beq_false_of_ne (fun h => hMerkle (Or.inl h))
              have h2 : (func == "merkleRootHash256") = false := beq_false_of_ne (fun h => hMerkle (Or.inr h))
              simp [h1, h2]
            have hRF : (func == "verifyRabinSig") = false := beq_false_of_ne hRabin
            unfold checkStepExt at hChk
            simp only [hCMSF, hMF, hRF, Bool.false_eq_true, ↓reduceIte] at hChk
            cases hCD : CryptoDispatch.cryptoBuiltinSig func with
            | some sig =>
                rcases sig with ⟨argTys, retTy⟩
                rw [hCD] at hChk; dsimp only at hChk
                cases hBad : (paramNames.contains bn || args.length != argTys.length) with
                | true => rw [hBad] at hChk; simp at hChk
                | false =>
                    rw [hBad] at hChk
                    simp only [Bool.false_eq_true, ↓reduceIte] at hChk
                    have hBadParts : paramNames.contains bn = false ∧ args.length = argTys.length := by
                      simp only [Bool.or_eq_false_iff, bne_eq_false_iff_eq] at hBad
                      exact hBad
                    cases hArgs : checkTypedArgsExt idx lastUses outerProtected args Γ
                        (args.zip argTys) [] sm tags with
                    | none => rw [hArgs] at hChk; cases hChk
                    | some pA =>
                        rcases pA with ⟨smPA, smOA, tOA⟩
                        rw [hArgs] at hChk
                        simp only [Option.some.injEq, Prod.mk.injEq] at hChk
                        obtain ⟨rfl, rfl, rfl⟩ := hChk
                        obtain ⟨argVals, outerValsA, hLenA, hMapA, hTypesA, hPushAEq, hSmAEq, hRunA, hInvA, _⟩ :=
                          sim_loadTypedArgsExt idx lastUses outerProtected args Γ anf hT
                            (args.zip argTys) [] sm tags [] stk.stack stk smPA smOA tOA
                            rfl (fun _ _ hi => by cases hi) rfl hInv hArgs
                        have hZipFst : (args.zip argTys).map Prod.fst = args :=
                          List.map_fst_zip (Nat.le_of_eq hBadParts.2)
                        have hZipSnd : (args.zip argTys).map Prod.snd = argTys :=
                          List.map_snd_zip (Nat.le_of_eq hBadParts.2.symm)
                        rw [hZipFst] at hMapA hSmAEq hRunA
                        rw [hZipSnd] at hTypesA
                        simp only [List.append_nil] at hPushAEq
                        have hLenVals : argVals.length = argTys.length := by
                          rw [hLenA, List.length_zip, hBadParts.2, Nat.min_self]
                        have hTysIdx : ∀ i (hi : i < argVals.length), valMatchesType argVals[i] argTys[i]! := by
                          have hAux : ∀ (vs : List Value) (ts : List ValType),
                              StackMatchesTypes vs ts →
                              ∀ i (hi : i < vs.length), valMatchesType vs[i] ts[i]! := by
                            intro vs
                            induction vs with
                            | nil => intro ts _ i hi; simp at hi
                            | cons v vr ih =>
                                intro ts hM i hi
                                cases ts with
                                | nil => exact False.elim hM
                                | cons t tr =>
                                    cases i with
                                    | zero => exact hM.1
                                    | succ i' => exact ih tr hM.2 i' (Nat.lt_of_succ_lt_succ hi)
                          exact hAux argVals argTys hTypesA
                        have hLookupMap : args.mapM (ANF.Eval.lookupRef anf) = .ok argVals := by
                          have hAux : ∀ (xs : List String) (vs : List Value),
                              xs.mapM anf.resolveRef = some vs →
                              xs.mapM (ANF.Eval.lookupRef anf) = .ok vs := by
                            intro xs
                            induction xs with
                            | nil =>
                                intro vs hm
                                simp only [List.mapM_nil, Pure.pure, Option.some.injEq] at hm
                                subst hm; rfl
                            | cons x xr ih =>
                                intro vs hm
                                simp only [List.mapM_cons, Bind.bind, Option.bind] at hm
                                cases hRx : anf.resolveRef x with
                                | none => rw [hRx] at hm; cases hm
                                | some vx =>
                                    rw [hRx] at hm
                                    cases hMr : xr.mapM anf.resolveRef with
                                    | none => rw [hMr] at hm; cases hm
                                    | some vr =>
                                        rw [hMr] at hm
                                        simp only [Pure.pure, Option.some.injEq] at hm
                                        subst hm
                                        simp only [List.mapM_cons, ANF.Eval.lookupRef, hRx, ih vr hMr,
                                          Bind.bind, Except.bind, Pure.pure, Except.pure]
                          exact hAux args argVals hMapA
                        rw [CryptoDispatch.lowerValueP_call_crypto _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hCD hBadParts.2]
                        refine ⟨?_, rfl, ?_⟩
                        · dsimp only
                          rw [show sm = [] ++ sm from rfl, hSmAEq, hPushAEq]
                          have hPLen : ((args.zip argTys).map (fun q => some q.1)).reverse.length = args.length := by
                            simp [List.length_zip, hBadParts.2]
                          have hPop := popN_append_left_ext
                            ((args.zip argTys).map (fun q => some q.1)).reverse smOA
                          rw [hPLen] at hPop
                          exact congrArg (·.push bn) hPop
                        · rw [evalValuePFuel_eq_evalValueP_leaf budget progMethods anf _ trivial, evalValueP_call]
                          have hBody := CryptoDispatch.runOps_cryptoBuiltinBody_sim hCD hLenVals hTysIdx
                            (s0 := { stk with stack := argVals.reverse ++ outerValsA }) (rest := outerValsA) rfl
                          rcases hBody with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                          · left
                            refine ⟨anf.addBinding bn vRes, { stk with stack := vRes :: outerValsA },
                              ?_, ?_, ?_,
                              typedEnv_addBinding hT bn vRes retTy hMatchRes,
                              typedParams_addBinding hP bn vRes,
                              propsMatch_addBinding hProps bn vRes,
                              paramsBound_addBinding hParams bn vRes (by rw [hBadParts.1]; rfl),
                              constEnvAll_addBinding_filter hCEnv bn vRes,
                              arrayEnvAll_addBinding_filter hAEnv bn vRes,
                              rfl, rfl, rfl, rfl⟩
                            · have hCBTx : ANF.Eval.callBuiltin? func argVals anf.txCtx =
                                  ANF.Eval.callBuiltin? func argVals ByteArray.empty := by
                                have h1 : func ≠ "checkSig" := by intro h; subst h; cases hCD
                                have h2 : func ≠ "checkMultiSig" := by intro h; subst h; cases hCD
                                have h3 : func ≠ "checkPreimage" := by intro h; subst h; cases hCD
                                unfold ANF.Eval.callBuiltin?
                                split <;> first | rfl | exact absurd rfl h1 | exact absurd rfl h2 | exact absurd rfl h3
                              simp [hLookupMap, hCBTx, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                            · dsimp only
                              rw [Stack.Eval.runOps_append]
                              change (match runOps (Lower.lowerArgsLive idx lastUses outerProtected args ([] ++ sm) args).1 stk with
                                | Except.error e => Except.error e
                                | Except.ok s' => runOps (CryptoDispatch.cryptoBuiltinBody func) s') = _
                              rw [hRunA]; simpa using hStkB
                            · have hMask := stackInvLive_addBinding_mask hInvA bn vRes
                              exact stackInvLive_push hMask bn .ref vRes (resolveRef_addBinding_eq_ext anf bn vRes)
                          · right
                            refine ⟨e1, e2, ?_, ?_⟩
                            · have hCBTx : ANF.Eval.callBuiltin? func argVals anf.txCtx =
                                  ANF.Eval.callBuiltin? func argVals ByteArray.empty := by
                                have h1 : func ≠ "checkSig" := by intro h; subst h; cases hCD
                                have h2 : func ≠ "checkMultiSig" := by intro h; subst h; cases hCD
                                have h3 : func ≠ "checkPreimage" := by intro h; subst h; cases hCD
                                unfold ANF.Eval.callBuiltin?
                                split <;> first | rfl | exact absurd rfl h1 | exact absurd rfl h2 | exact absurd rfl h3
                              simp [hLookupMap, hCBTx, hAnfErr, Bind.bind, Except.bind]
                            · dsimp only
                              rw [Stack.Eval.runOps_append]
                              change (match runOps (Lower.lowerArgsLive idx lastUses outerProtected args ([] ++ sm) args).1 stk with
                                | Except.error e => Except.error e
                                | Except.ok s' => runOps (CryptoDispatch.cryptoBuiltinBody func) s') = _
                              rw [hRunA]; simpa using hStkErr
            | none =>
                rw [hCD] at hChk
                cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
                    localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.call func args) with
                | none => simp [hCF] at hChk
                | some stCF =>
                    simp only [hCF, Option.some.injEq, Prod.mk.injEq] at hChk
                    obtain ⟨rfl, rfl, rfl⟩ := hChk
                    exact hDelegate hCF (hPureMeta
                      (fun val s' hEv => evalValuePFuel_pure_state_eq budget progMethods anf _ val s'
                        (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h)
                        (by intro _ _ _ h; cases h) (by intro _ _ h; cases h)
                        (by intro _ _ _ h; cases h) (by intro _ _ _ h; cases h)
                        (by intro _ _ h; cases h) (by intro _ _ h; cases h) hEv)
                      rfl rfl)
  | loadConst c =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.loadConst c) with
      | none => simp [hCF] at hChk
      | some stCF =>
          simp only [hCF] at hChk
          cases c with
          | int di =>
              simp only [Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨rfl, rfl, rfl⟩ := hChk
              refine hDelegate hCF (fun anf' hOk => ?_)
              have hEv : ANF.Eval.evalValuePFuel budget progMethods anf (.loadConst (.int di)) = .ok (.vBigint di, anf) := by
                unfold ANF.Eval.evalValuePFuel ANF.Eval.evalValue; rfl
              simp only [hEv, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq] at hOk
              subst hOk
              refine ⟨?_, arrayEnvAll_addBinding_filter hAEnv bn _⟩
              intro p hp
              simp only [List.mem_cons] at hp
              rcases hp with rfl | hIn
              · exact resolveRef_addBinding_eq_ext anf bn _
              · exact constEnvAll_addBinding_filter hCEnv bn _ p hIn
          | bool _ | bytes _ | refAlias _ | thisRef =>
              simp only [Option.some.injEq, Prod.mk.injEq] at hChk
              obtain ⟨rfl, rfl, rfl⟩ := hChk
              exact hDelegate hCF (hPureMeta
                (fun val s' hEv => evalValuePFuel_pure_state_eq budget progMethods anf _ val s'
                  (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h)
                  (by intro _ _ _ h; cases h) (by intro _ _ h; cases h)
                  (by intro _ _ _ h; cases h) (by intro _ _ _ h; cases h)
                  (by intro _ _ h; cases h) (by intro _ _ h; cases h) hEv)
                rfl rfl)
  | ifVal c t e r =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.ifVal c t e r) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact hDelegate hCF (fun anf' _ => ⟨constEnvAll_nil anf', arrayEnvAll_nil anf'⟩)
  | loop c b iv st sp =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.loop c b iv st sp) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact hDelegate hCF (fun anf' _ => ⟨constEnvAll_nil anf', arrayEnvAll_nil anf'⟩)
  | methodCall o m a =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.methodCall o m a) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact hDelegate hCF (fun anf' _ => ⟨constEnvAll_nil anf', arrayEnvAll_nil anf'⟩)
  | loadParam n =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.loadParam n) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact hDelegate hCF (hPureMeta
            (fun val s' hEv => evalValuePFuel_pure_state_eq budget progMethods anf _ val s'
              (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ _ h; cases h)
              (by intro _ _ h; cases h) (by intro _ _ h; cases h) hEv) rfl rfl)
  | loadProp n =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.loadProp n) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact hDelegate hCF (hPureMeta
            (fun val s' hEv => evalValuePFuel_pure_state_eq budget progMethods anf _ val s'
              (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ _ h; cases h)
              (by intro _ _ h; cases h) (by intro _ _ h; cases h) hEv) rfl rfl)
  | binOp op l r rt =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.binOp op l r rt) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact hDelegate hCF (hPureMeta
            (fun val s' hEv => evalValuePFuel_pure_state_eq budget progMethods anf _ val s'
              (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ _ h; cases h)
              (by intro _ _ h; cases h) (by intro _ _ h; cases h) hEv) rfl rfl)
  | unaryOp op operand rt =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.unaryOp op operand rt) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact hDelegate hCF (hPureMeta
            (fun val s' hEv => evalValuePFuel_pure_state_eq budget progMethods anf _ val s'
              (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ _ h; cases h)
              (by intro _ _ h; cases h) (by intro _ _ h; cases h) hEv) rfl rfl)
  | assert ref =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.assert ref) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact hDelegate hCF (hPureMeta
            (fun val s' hEv => evalValuePFuel_pure_state_eq budget progMethods anf _ val s'
              (by intro _ _ _ _ h; cases h) (by intro _ _ _ _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ h; cases h)
              (by intro _ _ _ h; cases h) (by intro _ _ _ h; cases h)
              (by intro _ _ h; cases h) (by intro _ _ h; cases h) hEv) rfl rfl)
  | updateProp n r =>
      unfold checkStepExt at hChk; simp [checkValueCF] at hChk
  | getStateScript =>
      unfold checkStepExt at hChk; simp [checkValueCF] at hChk
  | checkPreimage p f b =>
      unfold checkStepExt at hChk; simp [checkValueCF] at hChk
  | deserializeState pre =>
      unfold checkStepExt at hChk; simp [checkValueCF] at hChk
  | addOutput sat sv pre =>
      unfold checkStepExt at hChk; simp [checkValueCF] at hChk
  | addRawOutput sat scr =>
      unfold checkStepExt at hChk; simp [checkValueCF] at hChk
  | addDataOutput sat scr =>
      unfold checkStepExt at hChk; simp [checkValueCF] at hChk
  | rawScript b s r =>
      unfold checkStepExt at hChk; simp [checkValueCF] at hChk

private theorem lowerValueP_sm_eq_of_checkStepExt (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType))
    (constEnv : List (String × Int)) (arrayEnv : List (String × List String))
    (bn : String) (v : ANFValue)
    (st1 : CFAbstract) (cEnv1 : List (String × Int)) (aEnv1 : List (String × List String))
    (hChk : checkStepExt progMethods props paramNames budget idx lastUses outerProtected
              localBindings constInts rawSlots insideBranch arrayElems
              sm tags Γ ΓP constEnv arrayEnv bn v = some (st1, cEnv1, aEnv1)) :
    let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                 localBindings constInts sm bn v rawSlots insideBranch arrayElems
    res.2.1 = st1.sm ∧ res.2.2 = st1.lb := by
  cases v with
  | arrayLiteral elems =>
      unfold checkStepExt at hChk
      dsimp only at hChk
      cases hCond : (!(paramNames.contains bn) && !(elems.contains bn) && checkAllBytesTypes Γ elems) with
      | false => rw [hCond] at hChk; simp at hChk
      | true =>
          rw [hCond] at hChk
          simp only [↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          rw [lowerValueP_arrayLiteral]; exact ⟨rfl, rfl⟩
  | call func args =>
      by_cases hCMS : func = "checkMultiSig"
      · subst hCMS
        unfold checkStepExt at hChk
        simp only [beq_self_eq_true, ↓reduceIte] at hChk
        cases args with
        | nil => cases hChk
        | cons sigsRef r1 => cases r1 with
          | nil => cases hChk
          | cons pksRef r2 => cases r2 with
            | cons _ _ => cases hChk
            | nil =>
                cases hPar : paramNames.contains bn with
        | true => rw [hPar] at hChk; simp at hChk
        | false =>
            rw [hPar] at hChk
            simp only [Bool.false_eq_true, ↓reduceIte] at hChk
            cases hS1 : Lower.arrayElemsLookup arrayElems sigsRef with
            | none => rw [hS1] at hChk; simp at hChk
            | some sigElems =>
                cases hP1 : Lower.arrayElemsLookup arrayElems pksRef with
                | none => rw [hS1, hP1] at hChk; simp at hChk
                | some pkElems =>
                    cases hS2 : Lower.arrayElemsLookup arrayEnv sigsRef with
                    | none => rw [hS1, hP1, hS2] at hChk; simp at hChk
                    | some sigElems' =>
                        cases hP2 : Lower.arrayElemsLookup arrayEnv pksRef with
                        | none => rw [hS1, hP1, hS2, hP2] at hChk; simp at hChk
                        | some pkElems' =>
                            rw [hS1, hP1, hS2, hP2] at hChk
                            dsimp only at hChk
                            cases hEq : (sigElems == sigElems' && pkElems == pkElems') with
                            | false => rw [hEq] at hChk; simp at hChk
                            | true =>
                                rw [hEq] at hChk
                                simp only [↓reduceIte] at hChk
                                have hEqS : sigElems = sigElems' := beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hEq).1
                                have hEqP : pkElems = pkElems' := beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hEq).2
                                subst hEqS; subst hEqP
                                let msigOps := sigElems ++ pkElems
                                -- Pure stack-map helper for `checkTypedArgsExt`
                                have hSmArgs := checkTypedArgsExt_sm idx lastUses outerProtected msigOps Γ
                                cases hA1 : checkTypedArgsExt idx lastUses outerProtected msigOps Γ
                                    (sigElems.map (·, .tBytes)) [none] sm tags with
                                | none =>
                                    dsimp only [msigOps] at hA1
                                    rw [hA1] at hChk; cases hChk
                                | some p1 =>
                                    rcases p1 with ⟨smP1, smO1, tO1⟩
                                    dsimp only [msigOps] at hA1
                                    rw [hA1] at hChk; dsimp only at hChk
                                    cases hA2 : checkTypedArgsExt idx lastUses outerProtected msigOps Γ
                                        (pkElems.map (·, .tBytes)) (none :: smP1) smO1 tO1 with
                                    | none =>
                                        dsimp only [msigOps] at hA2
                                        rw [hA2] at hChk; cases hChk
                                    | some p2 =>
                                        rcases p2 with ⟨smP2, smO2, tO2⟩
                                        dsimp only [msigOps] at hA2
                                        rw [hA2] at hChk
                                        simp only [Option.some.injEq, Prod.mk.injEq] at hChk
                                        obtain ⟨rfl, rfl, rfl⟩ := hChk
                                        obtain ⟨hP1Eq, hS1Eq⟩ := hSmArgs _ [none] sm tags smP1 smO1 tO1 hA1
                                        obtain ⟨hP2Eq, hS2Eq⟩ := hSmArgs _ (none :: smP1) smO1 tO1 smP2 smO2 tO2 hA2
                                        simp only [List.map_map, Function.comp_def, List.map_id'] at hS1Eq hS2Eq
                                        rw [lowerValueP_call_checkMultiSig _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hS1 hP1]
                                        unfold Lower.lowerCheckMultiSigOpsLive
                                        refine ⟨?_, rfl⟩
                                        dsimp only [StackMap.pushAnon]
                                        have h1 : (Lower.lowerArgsLive idx lastUses outerProtected msigOps (none :: sm) sigElems).2 =
                                            smP1 ++ smO1 := hS1Eq
                                        rw [h1]
                                        have h2 : (Lower.lowerArgsLive idx lastUses outerProtected msigOps ((none :: smP1) ++ smO1) pkElems).2 =
                                            smP2 ++ smO2 := hS2Eq
                                        change (StackMap.popN (none :: (Lower.lowerArgsLive idx lastUses outerProtected msigOps ((none :: smP1) ++ smO1) pkElems).2) _).push bn = _
                                        rw [h2]
                                        have hLenAll : (none :: smP2).length = 1 + sigElems.length + 1 + pkElems.length + 1 := by
                                          rw [hP2Eq, hP1Eq]; simp; omega
                                        rw [← hLenAll]
                                        simpa [List.cons_append] using congrArg (·.push bn) (popN_append_left_ext (none :: smP2) smO2)
      · by_cases hMerkle : func = "merkleRootSha256" ∨ func = "merkleRootHash256"
        · have hCMSF : (func == "checkMultiSig") = false := beq_false_of_ne hCMS
          have hMF : (func == "merkleRootSha256" || func == "merkleRootHash256") = true := by
            rcases hMerkle with rfl | rfl <;> rfl
          unfold checkStepExt at hChk
          simp only [hCMSF, Bool.false_eq_true, ↓reduceIte, hMF] at hChk
          cases args with
          | nil => cases hChk
          | cons leaf r1 => cases r1 with
            | nil => cases hChk
            | cons proof r2 => cases r2 with
              | nil => cases hChk
              | cons indexRef r3 => cases r3 with
                | nil => cases hChk
                | cons depthArg r4 => cases r4 with
                  | cons _ _ => cases hChk
                  | nil =>
                      have hMFunc := hMerkle
                      cases hPar : paramNames.contains bn with
          | true => rw [hPar] at hChk; simp at hChk
          | false =>
              rw [hPar] at hChk
              simp only [Bool.false_eq_true, ↓reduceIte] at hChk
              cases hC1 : Lower.constIntsLookup constInts depthArg with
              | none => rw [hC1] at hChk; simp at hChk
              | some di =>
                  cases hC2 : Lower.constIntsLookup constEnv depthArg with
                  | none => rw [hC1, hC2] at hChk; simp at hChk
                  | some di' =>
                      rw [hC1, hC2] at hChk
                      dsimp only at hChk
                      cases hRng : (di == di' && decide (1 ≤ di ∧ di ≤ 64)) with
                      | false => rw [hRng] at hChk; simp at hChk
                      | true =>
                          rw [hRng] at hChk
                          simp only [↓reduceIte] at hChk
                          have hDiEq : di = di' := beq_iff_eq.mp (Bool.and_eq_true _ _ |>.mp hRng).1
                          subst hDiEq
                          have hDiBounds : 1 ≤ di ∧ di ≤ 64 := decide_eq_true_eq.mp (Bool.and_eq_true _ _ |>.mp hRng).2
                          have hNotOutRange : ¬(di < 1 ∨ di > 64) := by omega
                          let pDepth :=
                            match sm.depth? depthArg with
                            | some dd => (((Lower.bringToTop sm depthArg true).2.popN 1), tags.eraseIdx dd)
                            | none => (sm, tags)
                          let allArgs := [leaf, proof, indexRef, depthArg]
                          have hSmArgs := checkTypedArgsExt_sm idx lastUses outerProtected allArgs Γ
                          cases hArgs : checkTypedArgsExt idx lastUses outerProtected allArgs Γ
                              [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)]
                              [] pDepth.1 pDepth.2 with
                          | none => simp [pDepth, allArgs, hArgs] at hChk
                          | some pA =>
                              rcases pA with ⟨smPA, smOA, tOA⟩
                              simp only [pDepth, allArgs, hArgs, Option.some.injEq, Prod.mk.injEq] at hChk
                              obtain ⟨rfl, rfl, rfl⟩ := hChk
                              obtain ⟨hPAEq, hSAEq⟩ := hSmArgs _ [] pDepth.1 pDepth.2 smPA smOA tOA hArgs
                              rw [lowerValueP_call_merkleRoot _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hMFunc hC1 hNotOutRange]
                              have hSmDEq :
                                  (match sm.depth? depthArg with
                                   | some _ => ((Lower.bringToTop sm depthArg true).1 ++ [StackOp.drop], (Lower.bringToTop sm depthArg true).2.popN 1)
                                   | none => ([], sm)).2 = pDepth.1 := by
                                cases hdd : sm.depth? depthArg <;> simp [pDepth, hdd]
                              refine ⟨?_, rfl⟩
                              dsimp only; erw [hSmDEq]
                              have hThree : (Lower.loadRefOperand (Lower.loadRefOperand (Lower.loadRefOperand pDepth.1 leaf allArgs idx lastUses outerProtected).2 proof allArgs idx lastUses outerProtected).2 indexRef allArgs idx lastUses outerProtected).2 =
                                  (Lower.lowerArgsLive idx lastUses outerProtected allArgs ([] ++ pDepth.1)
                                    ([(leaf, ValType.tBytes), (proof, ValType.tBytes), (indexRef, ValType.tInt)].map Prod.fst)).2 := by
                                simp [Lower.lowerArgsLive]
                              rw [hThree, hSAEq, hPAEq]
                              simpa using congrArg (·.push bn) (popN_append_left_ext [some indexRef, some proof, some leaf] smOA)
        · by_cases hRabin : func = "verifyRabinSig"
          · subst hRabin
            have hCMSF : ("verifyRabinSig" == "checkMultiSig") = false := by decide
            have hMF : ("verifyRabinSig" == "merkleRootSha256" || "verifyRabinSig" == "merkleRootHash256") = false := by decide
            unfold checkStepExt at hChk
            simp only [hCMSF, hMF, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte] at hChk
            cases args with
            | nil => cases hChk
            | cons msg r1 => cases r1 with
              | nil => cases hChk
              | cons sig r2 => cases r2 with
                | nil => cases hChk
                | cons padding r3 => cases r3 with
                  | nil => cases hChk
                  | cons pubKey r4 => cases r4 with
                    | cons _ _ => cases hChk
                    | nil =>
                        cases hPar : paramNames.contains bn with
                        | true => rw [hPar] at hChk; simp at hChk
                        | false =>
                            rw [hPar] at hChk
                            simp only [Bool.false_eq_true, ↓reduceIte] at hChk
                            let allArgs := [msg, sig, padding, pubKey]
                            have hSmArgs := checkTypedArgsExt_sm idx lastUses outerProtected allArgs Γ
                            cases hArgs : checkTypedArgsExt idx lastUses outerProtected allArgs Γ
                                [(msg, .tBytes), (sig, .tBytes), (padding, .tBytes), (pubKey, .tBytes)]
                                [] sm tags with
                            | none => simp [allArgs, hArgs] at hChk
                            | some pA =>
                                rcases pA with ⟨smPA, smOA, tOA⟩
                                simp only [allArgs, hArgs, Option.some.injEq, Prod.mk.injEq] at hChk
                                obtain ⟨rfl, rfl, rfl⟩ := hChk
                                obtain ⟨hPAEq, hSAEq⟩ := hSmArgs _ [] sm tags smPA smOA tOA hArgs
                                rw [lowerValueP_call_verifyRabinSig]
                                refine ⟨?_, rfl⟩
                                dsimp only
                                have hFour : (Lower.loadRefOperand (Lower.loadRefOperand (Lower.loadRefOperand (Lower.loadRefOperand sm msg allArgs idx lastUses outerProtected).2 sig allArgs idx lastUses outerProtected).2 padding allArgs idx lastUses outerProtected).2 pubKey allArgs idx lastUses outerProtected).2 =
                                    (Lower.lowerArgsLive idx lastUses outerProtected allArgs ([] ++ sm)
                                      ([(msg, ValType.tBytes), (sig, ValType.tBytes), (padding, ValType.tBytes), (pubKey, ValType.tBytes)].map Prod.fst)).2 := by
                                  simp [Lower.lowerArgsLive]
                                rw [hFour, hSAEq, hPAEq]
                                simpa using congrArg (·.push bn)
                                  (popN_append_left_ext [some pubKey, some padding, some sig, some msg] smOA)
          · have hCMSF : (func == "checkMultiSig") = false := beq_false_of_ne hCMS
            have hMF : (func == "merkleRootSha256" || func == "merkleRootHash256") = false := by
              have h1 : (func == "merkleRootSha256") = false := beq_false_of_ne (fun h => hMerkle (Or.inl h))
              have h2 : (func == "merkleRootHash256") = false := beq_false_of_ne (fun h => hMerkle (Or.inr h))
              simp [h1, h2]
            have hRF : (func == "verifyRabinSig") = false := beq_false_of_ne hRabin
            unfold checkStepExt at hChk
            simp only [hCMSF, hMF, hRF, Bool.false_eq_true, ↓reduceIte] at hChk
            cases hCD : CryptoDispatch.cryptoBuiltinSig func with
            | some sig =>
                rcases sig with ⟨argTys, retTy⟩
                rw [hCD] at hChk; dsimp only at hChk
                cases hBad : (paramNames.contains bn || args.length != argTys.length) with
                | true => rw [hBad] at hChk; simp at hChk
                | false =>
                    rw [hBad] at hChk
                    simp only [Bool.false_eq_true, ↓reduceIte] at hChk
                    have hBadParts : paramNames.contains bn = false ∧ args.length = argTys.length := by
                      simp only [Bool.or_eq_false_iff, bne_eq_false_iff_eq] at hBad
                      exact hBad
                    have hSmArgs := checkTypedArgsExt_sm idx lastUses outerProtected args Γ
                    cases hArgs : checkTypedArgsExt idx lastUses outerProtected args Γ
                        (args.zip argTys) [] sm tags with
                    | none => rw [hArgs] at hChk; cases hChk
                    | some pA =>
                        rcases pA with ⟨smPA, smOA, tOA⟩
                        rw [hArgs] at hChk
                        simp only [Option.some.injEq, Prod.mk.injEq] at hChk
                        obtain ⟨rfl, rfl, rfl⟩ := hChk
                        obtain ⟨hPAEq, hSAEq⟩ := hSmArgs _ [] sm tags smPA smOA tOA hArgs
                        have hZipFst : (args.zip argTys).map Prod.fst = args :=
                          List.map_fst_zip (Nat.le_of_eq hBadParts.2)
                        rw [hZipFst] at hSAEq
                        simp only [List.append_nil] at hPAEq
                        rw [CryptoDispatch.lowerValueP_call_crypto _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hCD hBadParts.2]
                        refine ⟨?_, rfl⟩
                        dsimp only
                        rw [show sm = [] ++ sm from rfl, hSAEq, hPAEq]
                        have hPLen : ((args.zip argTys).map (fun q => some q.1)).reverse.length = args.length := by
                          simp [List.length_zip, hBadParts.2]
                        have hPop := popN_append_left_ext
                          ((args.zip argTys).map (fun q => some q.1)).reverse smOA
                        rw [hPLen] at hPop
                        exact congrArg (·.push bn) hPop
            | none =>
                rw [hCD] at hChk
                cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
                    localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.call func args) with
                | none => simp [hCF] at hChk
                | some stCF =>
                    simp only [hCF, Option.some.injEq, Prod.mk.injEq] at hChk
                    obtain ⟨rfl, rfl, rfl⟩ := hChk
                    exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
                      outerProtected localBindings constInts rawSlots insideBranch arrayElems
                      sm tags Γ ΓP bn (.call func args) stCF false none hCF
  | loadConst c =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.loadConst c) with
      | none => simp [hCF] at hChk
      | some stCF =>
          simp only [hCF] at hChk
          cases c <;> simp only [Option.some.injEq, Prod.mk.injEq] at hChk <;>
            obtain ⟨rfl, rfl, rfl⟩ := hChk <;>
            exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
              outerProtected localBindings constInts rawSlots insideBranch arrayElems
              sm tags Γ ΓP bn _ stCF false none hCF
  | ifVal c t e r =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.ifVal c t e r) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
            outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn (.ifVal c t e r) stCF false none hCF
  | loop c b iv st sp =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.loop c b iv st sp) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
            outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn (.loop c b iv st sp) stCF false none hCF
  | methodCall o m a =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.methodCall o m a) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
            outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn (.methodCall o m a) stCF false none hCF
  | loadParam n =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.loadParam n) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
            outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn (.loadParam n) stCF false none hCF
  | loadProp n =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.loadProp n) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
            outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn (.loadProp n) stCF false none hCF
  | binOp op l r rt =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.binOp op l r rt) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
            outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn (.binOp op l r rt) stCF false none hCF
  | unaryOp op operand rt =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.unaryOp op operand rt) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
            outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn (.unaryOp op operand rt) stCF false none hCF
  | assert ref =>
      unfold checkStepExt at hChk
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.assert ref) with
      | none => rw [hCF] at hChk; cases hChk
      | some stCF =>
          rw [hCF] at hChk; simp only [Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl, rfl⟩ := hChk
          exact lowerValueP_sm_eq_of_checkCF progMethods props paramNames budget idx lastUses
            outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn (.assert ref) stCF false none hCF
  | updateProp _ _ | getStateScript | checkPreimage _ _ _ | deserializeState _
  | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | rawScript _ _ _ =>
      unfold checkStepExt at hChk; simp [checkValueCF] at hChk

private theorem valueHasGetStateScript_eq_false_of_checkStepExt
    {progMethods : List ANFMethod} {props : List ANFProperty}
    {paramNames : List String} {budget idx : Nat} {lastUses : List (String × Nat)}
    {outerProtected localBindings : List String} {constInts : List (String × Int)}
    {rawSlots : List String} {insideBranch : Bool} {arrayElems : List (String × List String)}
    {sm : StackMap} {tags : List SlotTag} {Γ ΓP : List (String × ValType)}
    {cEnv cEnv1 : List (String × Int)} {aEnv aEnv1 : List (String × List String)}
    {bn : String} {v : ANFValue} {st1 : CFAbstract}
    (h : checkStepExt progMethods props paramNames budget idx lastUses outerProtected
           localBindings constInts rawSlots insideBranch arrayElems
           sm tags Γ ΓP cEnv aEnv bn v = some (st1, cEnv1, aEnv1)) :
    Lower.valueHasGetStateScript v = false := by
  cases v with
  | getStateScript => unfold checkStepExt at h; simp [checkValueCF] at h
  | ifVal cond thn els results =>
      unfold checkStepExt at h
      cases hCF : checkValueCF progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems sm tags Γ ΓP bn (.ifVal cond thn els results) with
      | none => rw [hCF] at h; cases h
      | some stCF =>
          exact valueHasGetStateScript_eq_false_of_checkCF progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP bn false none (.ifVal cond thn els results) stCF hCF
  | _ => rfl

private theorem lowerBindingsP_sm_eq_of_checkExt (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    ∀ (bs : List ANFBinding) (idx : Nat) (localBindings : List String)
      (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType))
      (constEnv : List (String × Int)) (arrayEnv : List (String × List String)) (stOut : CFAbstract),
      checkBindingsExt progMethods props paramNames budget idx lastUses outerProtected
        localBindings constInts rawSlots insideBranch arrayElems
        sm tags Γ ΓP constEnv arrayEnv bs = some stOut →
      (Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
        localBindings constInts sm bs rawSlots insideBranch arrayElems).2 = stOut.sm
  | [], idx, localBindings, sm, tags, Γ, ΓP, cEnv, aEnv, stOut, hChk => by
      simp only [checkBindingsExt, Option.some.injEq] at hChk; subst hChk
      rw [Lower.lowerBindingsP.eq_1]
  | (.mk bn v _) :: rest, idx, localBindings, sm, tags, Γ, ΓP, cEnv, aEnv, stOut, hChk => by
      unfold checkBindingsExt at hChk
      cases h1 : checkStepExt progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems
          sm tags Γ ΓP cEnv aEnv bn v with
      | none => simp [h1] at hChk
      | some p1 =>
          rcases p1 with ⟨st1, cEnv1, aEnv1⟩
          simp only [h1] at hChk
          obtain ⟨hSm1, hLb1⟩ := lowerValueP_sm_eq_of_checkStepExt progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP cEnv aEnv bn v st1 cEnv1 aEnv1 h1
          have hNoGss := valueHasGetStateScript_eq_false_of_checkStepExt h1
          rw [Lower.lowerBindingsP.eq_2]; dsimp only
          simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
          rw [hSm1, hLb1]
          exact lowerBindingsP_sm_eq_of_checkExt progMethods props paramNames budget lastUses
            outerProtected constInts rawSlots insideBranch arrayElems
            rest (idx + 1) st1.lb st1.sm st1.tags st1.Γ st1.ΓP cEnv1 aEnv1 stOut hChk

theorem sim_bindingsExt (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    ∀ (bs : List ANFBinding) (idx : Nat) (localBindings : List String)
      (sm : StackMap) (tags : List SlotTag) (Γ ΓP : List (String × ValType))
      (constEnv : List (String × Int)) (arrayEnv : List (String × List String))
      (stOut : CFAbstract) (anf : ANF.Eval.State) (stk : StackState),
      StackInvLive sm tags anf stk →
      TypedEnv Γ anf →
      TypedParams ΓP anf →
      PropsMatch props anf →
      ParamsBound paramNames anf →
      ConstEnvAll constEnv anf →
      ArrayEnvAll arrayEnv anf →
      checkBindingsExt progMethods props paramNames budget idx lastUses outerProtected
        localBindings constInts rawSlots insideBranch arrayElems
        sm tags Γ ΓP constEnv arrayEnv bs = some stOut →
      let res := Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
                   localBindings constInts sm bs rawSlots insideBranch arrayElems
      res.2 = stOut.sm ∧
      SimOutcomeCF props paramNames stOut stk
        (ANF.Eval.evalBindingsPFuel budget progMethods anf bs)
        (runOps res.1 stk)
  | [], idx, localBindings, sm, tags, Γ, ΓP, cEnv, aEnv, stOut, anf, stk,
      hInv, hT, hP, hProps, hParams, _, _, hChk => by
      simp only [checkBindingsExt, Option.some.injEq] at hChk; subst hChk
      rw [Lower.lowerBindingsP.eq_1, ANF.Eval.evalBindingsPFuel.eq_1]
      exact ⟨rfl, Or.inl ⟨anf, stk, rfl, Stack.Eval.runOps_nil stk, hInv, hT, hP, hProps, hParams,
        rfl, rfl, rfl, rfl⟩⟩
  | (.mk bn v loc) :: rest, idx, localBindings, sm, tags, Γ, ΓP, cEnv, aEnv, stOut, anf, stk,
      hInv, hT, hP, hProps, hParams, hCEnv, hAEnv, hChk => by
      unfold checkBindingsExt at hChk
      cases h1 : checkStepExt progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems
          sm tags Γ ΓP cEnv aEnv bn v with
      | none => simp [h1] at hChk
      | some p1 =>
          rcases p1 with ⟨st1, cEnv1, aEnv1⟩
          simp only [h1] at hChk
          obtain ⟨hSm1, hLb1, hOut1⟩ := sim_stepExt progMethods props paramNames budget idx lastUses
            outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP cEnv aEnv bn v st1 cEnv1 aEnv1 anf stk
            hInv hT hP hProps hParams hCEnv hAEnv h1
          have hNoGss := valueHasGetStateScript_eq_false_of_checkStepExt h1
          rw [Lower.lowerBindingsP.eq_2, ANF.Eval.evalBindingsPFuel.eq_2]
          dsimp only
          simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
          have hRestSm :
              (Lower.lowerBindingsP progMethods props budget (idx + 1) lastUses outerProtected
                (Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
                  constInts sm bn v rawSlots insideBranch arrayElems).2.2 constInts
                (Lower.lowerValueP progMethods props budget idx lastUses outerProtected localBindings
                  constInts sm bn v rawSlots insideBranch arrayElems).2.1 rest rawSlots insideBranch arrayElems).2 =
              stOut.sm := by
            rw [hSm1, hLb1]
            exact lowerBindingsP_sm_eq_of_checkExt progMethods props paramNames budget lastUses
              outerProtected constInts rawSlots insideBranch arrayElems
              rest (idx + 1) st1.lb st1.sm st1.tags st1.Γ st1.ΓP cEnv1 aEnv1 stOut hChk
          refine ⟨hRestSm, ?_⟩
          rcases hOut1 with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, hP1, hPr1, hPar1, hC1, hA1, hAlt1, hProps1, hOut1', hPre1⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
          · obtain ⟨_, hOut2⟩ := sim_bindingsExt progMethods props paramNames budget lastUses
              outerProtected constInts rawSlots insideBranch arrayElems
              rest (idx + 1) st1.lb st1.sm st1.tags st1.Γ st1.ΓP cEnv1 aEnv1 stOut anf1 stk1
              hInv1 hT1 hP1 hPr1 hPar1 hC1 hA1 hChk
            have hAnfEq :
                (do let (val, s') ← ANF.Eval.evalValuePFuel budget progMethods anf v
                    ANF.Eval.evalBindingsPFuel budget progMethods (s'.addBinding bn val) rest) =
                ANF.Eval.evalBindingsPFuel budget progMethods anf1 rest := by
              cases hEv : ANF.Eval.evalValuePFuel budget progMethods anf v with
              | error e => simp [hEv, Bind.bind, Except.bind] at hAnf1
              | ok pv =>
                  rcases pv with ⟨val, s'⟩
                  simp only [hEv, Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq] at hAnf1
                  subst hAnf1; simp [Bind.bind, Except.bind]
            rw [hAnfEq, Stack.Eval.runOps_append, hStk1, hSm1, hLb1]
            rcases hOut2 with ⟨anf2, stk2, hA2, hS2, hInv2, hT2, hP2, hPr2, hPar2, hAlt2, hProps2, hOut2', hPre2⟩ | hErr2
            · left
              exact ⟨anf2, stk2, hA2, hS2, hInv2, hT2, hP2, hPr2, hPar2,
                by rw [hAlt2, hAlt1], by rw [hProps2, hProps1],
                by rw [hOut2', hOut1'], by rw [hPre2, hPre1]⟩
            · exact Or.inr hErr2
          · right
            refine ⟨e1, e2, ?_, ?_⟩
            · cases hEv : ANF.Eval.evalValuePFuel budget progMethods anf v with
              | error e =>
                  simp only [hEv, Bind.bind, Except.bind, Except.error.injEq] at hAnfErr
                  subst hAnfErr; simp [Bind.bind, Except.bind]
              | ok pv =>
                  rcases pv with ⟨val, s'⟩
                  simp [hEv, Bind.bind, Except.bind, Pure.pure, Except.pure] at hAnfErr
            · rw [Stack.Eval.runOps_append, hStkErr]

/-! ## Method-Level Extended Gate & Theorem (`checkExtMethod`, `sim_lowerMethod_ext`) -/

private theorem lowerBindingsP_append_singleton_ext (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (prefixBs : List ANFBinding) (lastB : ANFBinding) :
    ∀ (idx : Nat) (localBindings : List String) (sm : StackMap) (tags : List SlotTag)
      (Γ ΓP : List (String × ValType))
      (constEnv : List (String × Int)) (arrayEnv : List (String × List String))
      (stMid : CFAbstract),
      checkBindingsExt progMethods props paramNames budget idx lastUses outerProtected
        localBindings constInts rawSlots insideBranch arrayElems
        sm tags Γ ΓP constEnv arrayEnv prefixBs = some stMid →
      let r1 := Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
                  localBindings constInts sm prefixBs rawSlots insideBranch arrayElems
      let r2 := Lower.lowerValueP progMethods props budget (idx + prefixBs.length) lastUses
                  outerProtected stMid.lb constInts stMid.sm lastB.name lastB.value
                  rawSlots insideBranch arrayElems
      Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
        localBindings constInts sm (prefixBs ++ [lastB]) rawSlots insideBranch arrayElems =
      (r1.1 ++ r2.1, r2.2.1) := by
  induction prefixBs with
  | nil =>
      intro idx localBindings sm tags Γ ΓP cEnv aEnv stMid hChk
      simp only [checkBindingsExt, Option.some.injEq] at hChk; subst hChk
      rcases lastB with ⟨bn, bv, bloc⟩
      simp only [List.nil_append, List.length_nil, Nat.add_zero]
      rw [Lower.lowerBindingsP.eq_1, Lower.lowerBindingsP.eq_2]; dsimp only
      have hSpNil :
          (if Lower.valueHasGetStateScript bv then
            Lower.stateReadsInBindings progMethods props progMethods.length [] ++ []
           else []) = [] := by
        simp [Lower.stateReadsInBindings]
      rw [hSpNil]
      simp [Lower.lowerBindingsP.eq_1]
      exact ⟨rfl, rfl⟩
  | cons b rest ih =>
      intro idx localBindings sm tags Γ ΓP cEnv aEnv stMid hChk
      rcases b with ⟨bn, bv, bloc⟩
      unfold checkBindingsExt at hChk
      cases h1 : checkStepExt progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems
          sm tags Γ ΓP cEnv aEnv bn bv with
      | none => simp [h1] at hChk
      | some p1 =>
          rcases p1 with ⟨st1, cEnv1, aEnv1⟩
          simp only [h1] at hChk
          obtain ⟨hSm1, hLb1⟩ := lowerValueP_sm_eq_of_checkStepExt progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP cEnv aEnv bn bv st1 cEnv1 aEnv1 h1
          have hNoGss := valueHasGetStateScript_eq_false_of_checkStepExt h1
          have hIH := ih (idx + 1) st1.lb st1.sm st1.tags st1.Γ st1.ΓP cEnv1 aEnv1 stMid hChk
          simp only [List.cons_append, List.length_cons]
          rw [Lower.lowerBindingsP.eq_2, Lower.lowerBindingsP.eq_2]; dsimp only
          simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
          rw [hSm1, hLb1, hIH]
          simp [List.append_assoc, Nat.add_assoc, Nat.add_comm 1 rest.length]

private theorem lowerTerminalBindingsP_append_singleton_ext (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    (prefixBs : List ANFBinding) (lastB : ANFBinding) :
    ∀ (idx : Nat) (localBindings : List String) (sm : StackMap) (tags : List SlotTag)
      (Γ ΓP : List (String × ValType))
      (constEnv : List (String × Int)) (arrayEnv : List (String × List String))
      (stMid : CFAbstract),
      checkBindingsExt progMethods props paramNames budget idx lastUses outerProtected
        localBindings constInts rawSlots insideBranch arrayElems
        sm tags Γ ΓP constEnv arrayEnv prefixBs = some stMid →
      let r1 := Lower.lowerBindingsP progMethods props budget idx lastUses outerProtected
                  localBindings constInts sm prefixBs rawSlots insideBranch arrayElems
      let r2 := Lower.lowerTerminalBindingsP progMethods props budget (idx + prefixBs.length) lastUses
                  outerProtected stMid.lb constInts stMid.sm rawSlots insideBranch arrayElems [lastB]
      Lower.lowerTerminalBindingsP progMethods props budget idx lastUses outerProtected
        localBindings constInts sm rawSlots insideBranch arrayElems (prefixBs ++ [lastB]) =
      (r1.1 ++ r2.1, r2.2) := by
  induction prefixBs with
  | nil =>
      intro idx localBindings sm tags Γ ΓP cEnv aEnv stMid hChk
      simp only [checkBindingsExt, Option.some.injEq] at hChk; subst hChk
      simp only [List.nil_append, List.length_nil, Nat.add_zero]
      rw [Lower.lowerBindingsP.eq_1]; simp
  | cons b rest ih =>
      intro idx localBindings sm tags Γ ΓP cEnv aEnv stMid hChk
      rcases b with ⟨bn, bv, bloc⟩
      unfold checkBindingsExt at hChk
      cases h1 : checkStepExt progMethods props paramNames budget idx lastUses outerProtected
          localBindings constInts rawSlots insideBranch arrayElems
          sm tags Γ ΓP cEnv aEnv bn bv with
      | none => simp [h1] at hChk
      | some p1 =>
          rcases p1 with ⟨st1, cEnv1, aEnv1⟩
          simp only [h1] at hChk
          obtain ⟨hSm1, hLb1⟩ := lowerValueP_sm_eq_of_checkStepExt progMethods props paramNames budget idx
            lastUses outerProtected localBindings constInts rawSlots insideBranch arrayElems
            sm tags Γ ΓP cEnv aEnv bn bv st1 cEnv1 aEnv1 h1
          have hNoGss := valueHasGetStateScript_eq_false_of_checkStepExt h1
          have hIH := ih (idx + 1) st1.lb st1.sm st1.tags st1.Γ st1.ΓP cEnv1 aEnv1 stMid hChk
          simp only [List.cons_append, List.length_cons]
          have hTermCons : ∀ (x : ANFBinding) (xs : List ANFBinding),
              Lower.lowerTerminalBindingsP progMethods props budget idx lastUses outerProtected
                localBindings constInts sm rawSlots insideBranch arrayElems
                (⟨bn, bv, bloc⟩ :: x :: xs) =
              let res := Lower.lowerValueP progMethods props budget idx lastUses outerProtected
                localBindings constInts sm bn bv rawSlots insideBranch arrayElems
              let res' := Lower.lowerTerminalBindingsP progMethods props budget (idx + 1) lastUses
                outerProtected res.2.2 constInts res.2.1 rawSlots insideBranch arrayElems (x :: xs)
              (res.1 ++ res'.1, res'.2) := by
            intro x xs
            conv => lhs; unfold Lower.lowerTerminalBindingsP
            simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
          cases hTail : rest ++ [lastB] with
          | nil => exact absurd hTail (by simp)
          | cons x xs =>
              rw [hTermCons x xs, Lower.lowerBindingsP.eq_2]; dsimp only
              simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
              rw [← hTail, hSm1, hLb1, hIH]
              simp [List.append_assoc, Nat.add_assoc, Nat.add_comm 1 rest.length]

/-- Check one arm of a F-148 terminal `if` (`armPref ++ [assert ref]`), returning
the arm's lowered `StackMap` before per-arm `OP_NIP` cleanup. -/
def checkTerminalAssertArm (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat)
    (outerProtected : List String) (constInts : List (String × Int))
    (arrayElems : List (String × List String))
    (smBranch : StackMap) (tagsBranch : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (cEnv : List (String × Int)) (aEnv : List (String × List String))
    (arm : List ANFBinding) : Option StackMap :=
  match arm.reverse with
  | (.mk bn (.assert ref) _) :: revPref =>
      let armPref := revPref.reverse
      let armLastUses := Lower.extendLastUsesForHelpers progMethods props arm (Lower.computeLastUses arm)
      let armLocal := arm.map (·.name)
      match checkBindingsExt progMethods props paramNames budget 0 armLastUses
              outerProtected armLocal constInts [] true arrayElems
              smBranch tagsBranch Γ ΓP cEnv aEnv armPref with
      | none => none
      | some stArm =>
          match stArm.sm.depth? ref, lookupType stArm.Γ ref with
          | some d, some .tBool =>
              let smOut := (Lower.loadRefLive stArm.sm ref armPref.length armLastUses outerProtected).2
              if !(paramNames.contains bn) && (stArm.tags[d]? == some .ref) &&
                  (Lower.drainBranchPrivateResidueDepths smBranch.names smOut).isEmpty then
                some smOut
              else none
          | _, _ => none
  | _ => none

private theorem checkTerminalAssertArm_sm_drain (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat)
    (outerProtected : List String) (constInts : List (String × Int))
    (arrayElems : List (String × List String))
    (smBranch : StackMap) (tagsBranch : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (cEnv : List (String × Int)) (aEnv : List (String × List String))
    (arm : List ANFBinding) (smArm : StackMap)
    (hArm : checkTerminalAssertArm progMethods props paramNames budget outerProtected constInts
              arrayElems smBranch tagsBranch Γ ΓP cEnv aEnv arm = some smArm) :
    (Lower.lowerTerminalBindingsP progMethods props budget 0
      (Lower.extendLastUsesForHelpers progMethods props arm (Lower.computeLastUses arm))
      outerProtected (arm.map (·.name)) constInts
      smBranch [] true arrayElems arm).2 = smArm ∧
    Lower.drainBranchPrivateResidue smBranch.names smArm = ([], smArm) := by
  unfold checkTerminalAssertArm at hArm
  cases hRev : arm.reverse with
  | nil => simp [hRev] at hArm
  | cons lastB revPref =>
      rcases lastB with ⟨bn, lv, loc⟩
      cases lv with
      | assert ref =>
          simp only [hRev] at hArm
          let armPref := revPref.reverse
          let armLastUses := Lower.extendLastUsesForHelpers progMethods props arm (Lower.computeLastUses arm)
          let armLocal := arm.map (·.name)
          have hArmEq : arm = armPref ++ [⟨bn, .assert ref, loc⟩] := by
            have h1 := congrArg List.reverse hRev
            simp only [List.reverse_reverse, List.reverse_cons] at h1
            exact h1
          cases hPrefChk : checkBindingsExt progMethods props paramNames budget 0 armLastUses
                  outerProtected armLocal constInts [] true arrayElems
                  smBranch tagsBranch Γ ΓP cEnv aEnv armPref with
          | none =>
              have hP' := hPrefChk; simp only [armPref, armLastUses, armLocal] at hP'
              rw [hP'] at hArm; cases hArm
          | some stArm =>
              have hP' := hPrefChk; simp only [armPref, armLastUses, armLocal] at hP'
              rw [hP'] at hArm
              cases hdRef : stArm.sm.depth? ref with
              | none => simp [hdRef] at hArm
              | some dRef =>
                  cases htRef : lookupType stArm.Γ ref with
                  | none => simp [hdRef, htRef] at hArm
                  | some tRef =>
                      cases tRef with
                      | tInt | tBytes => simp [hdRef, htRef] at hArm
                      | tBool =>
                          simp only [hdRef, htRef] at hArm
                          let smOut := (Lower.loadRefLive stArm.sm ref armPref.length armLastUses outerProtected).2
                          cases hCond : (!(paramNames.contains bn) && (stArm.tags[dRef]? == some .ref) &&
                              (Lower.drainBranchPrivateResidueDepths smBranch.names smOut).isEmpty) with
                          | false =>
                              have hC' := hCond; simp only [smOut, armPref, armLastUses] at hC'
                              simp only [hC', Bool.false_eq_true, ↓reduceIte] at hArm; cases hArm
                          | true =>
                              have hC' := hCond; simp only [smOut, armPref, armLastUses] at hC'
                              simp only [hC', ↓reduceIte, Option.some.injEq] at hArm
                              have hDrainEmpty : Lower.drainBranchPrivateResidueDepths smBranch.names smOut = [] := by
                                simp only [Bool.and_eq_true] at hCond; exact List.isEmpty_iff.mp hCond.2
                              have hSplit := lowerTerminalBindingsP_append_singleton_ext progMethods props
                                paramNames budget armLastUses outerProtected constInts [] true arrayElems
                                armPref ⟨bn, .assert ref, loc⟩ 0 armLocal smBranch tagsBranch Γ ΓP cEnv aEnv
                                stArm hPrefChk
                              have hSingle :
                                  Lower.lowerTerminalBindingsP progMethods props budget armPref.length
                                    armLastUses outerProtected stArm.lb constInts stArm.sm [] true arrayElems
                                    [⟨bn, .assert ref, loc⟩] =
                                  Lower.loadRefLive stArm.sm ref armPref.length armLastUses outerProtected := by
                                unfold Lower.lowerTerminalBindingsP Lower.rawSlotsInScope Lower.normalizeRaw; rfl
                              refine ⟨?_, ?_⟩
                              · change (Lower.lowerTerminalBindingsP progMethods props budget 0 armLastUses
                                  outerProtected armLocal constInts smBranch [] true arrayElems arm).2 = smArm
                                rw [hArmEq, hSplit]; simp only [Nat.zero_add, hSingle]; exact hArm
                              · unfold Lower.drainBranchPrivateResidue
                                rw [← hArm]; change (Lower.removeConsumedAtDepths.go smOut (Lower.drainBranchPrivateResidueDepths smBranch.names smOut)) = ([], smOut)
                                rw [hDrainEmpty]; rfl
      | _ => simp [hRev] at hArm

private theorem sim_terminalAssertArm (progMethods : List ANFMethod) (props : List ANFProperty)
    (paramNames : List String) (budget : Nat)
    (outerProtected : List String) (constInts : List (String × Int))
    (arrayElems : List (String × List String))
    (smBranch : StackMap) (tagsBranch : List SlotTag)
    (Γ ΓP : List (String × ValType))
    (cEnv : List (String × Int)) (aEnv : List (String × List String))
    (arm : List ANFBinding) (smArm : StackMap)
    (anfBranch : ANF.Eval.State) (stkBranch : StackState)
    (hInv : StackInvLive smBranch tagsBranch anfBranch stkBranch)
    (hT : TypedEnv Γ anfBranch) (hP : TypedParams ΓP anfBranch)
    (hProps : PropsMatch props anfBranch) (hParams : ParamsBound paramNames anfBranch)
    (hCEnv : ConstEnvAll cEnv anfBranch) (hAEnv : ArrayEnvAll aEnv anfBranch)
    (hArm : checkTerminalAssertArm progMethods props paramNames budget outerProtected constInts
              arrayElems smBranch tagsBranch Γ ΓP cEnv aEnv arm = some smArm) :
    let armRes := Lower.lowerTerminalBindingsP progMethods props budget 0
      (Lower.extendLastUsesForHelpers progMethods props arm (Lower.computeLastUses arm))
      outerProtected (arm.map (·.name)) constInts
      smBranch [] true arrayElems arm
    armRes.2 = smArm ∧
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel budget progMethods anfBranch arm)
      (runOps (armRes.1 ++ List.replicate (armRes.2.length - 1) StackOp.nip) stkBranch) := by
  unfold checkTerminalAssertArm at hArm
  cases hRev : arm.reverse with
  | nil => simp [hRev] at hArm
  | cons lastB revPref =>
      rcases lastB with ⟨bn, lv, loc⟩
      cases lv with
      | assert ref =>
          simp only [hRev] at hArm
          let armPref := revPref.reverse
          let armLastUses := Lower.extendLastUsesForHelpers progMethods props arm (Lower.computeLastUses arm)
          let armLocal := arm.map (·.name)
          have hArmEq : arm = armPref ++ [⟨bn, .assert ref, loc⟩] := by
            have h1 := congrArg List.reverse hRev
            simp only [List.reverse_reverse, List.reverse_cons] at h1
            exact h1
          cases hPrefChk : checkBindingsExt progMethods props paramNames budget 0 armLastUses
                  outerProtected armLocal constInts [] true arrayElems
                  smBranch tagsBranch Γ ΓP cEnv aEnv armPref with
          | none =>
              have hP' := hPrefChk; simp only [armPref, armLastUses, armLocal] at hP'
              rw [hP'] at hArm; cases hArm
          | some stArm =>
              have hP' := hPrefChk; simp only [armPref, armLastUses, armLocal] at hP'
              rw [hP'] at hArm
              cases hdRef : stArm.sm.depth? ref with
              | none => simp [hdRef] at hArm
              | some dRef =>
                  cases htRef : lookupType stArm.Γ ref with
                  | none => simp [hdRef, htRef] at hArm
                  | some tRef =>
                      cases tRef with
                      | tInt | tBytes => simp [hdRef, htRef] at hArm
                      | tBool =>
                          simp only [hdRef, htRef] at hArm
                          let smOut := (Lower.loadRefLive stArm.sm ref armPref.length armLastUses outerProtected).2
                          cases hCond : (!(paramNames.contains bn) && (stArm.tags[dRef]? == some .ref) &&
                              (Lower.drainBranchPrivateResidueDepths smBranch.names smOut).isEmpty) with
                          | false =>
                              have hC' := hCond; simp only [smOut, armPref, armLastUses] at hC'
                              simp only [hC', Bool.false_eq_true, ↓reduceIte] at hArm
                              cases hArm
                          | true =>
                              have hC' := hCond; simp only [smOut, armPref, armLastUses] at hC'
                              simp only [hC', ↓reduceIte, Option.some.injEq] at hArm
                              have hTagRef : stArm.tags[dRef]? = some .ref := by
                                simp only [Bool.and_eq_true, beq_iff_eq] at hCond; exact hCond.1.2
                              obtain ⟨_, hSimRes⟩ := sim_bindingsExt progMethods props paramNames budget
                                armLastUses outerProtected constInts [] true arrayElems
                                armPref 0 armLocal smBranch tagsBranch Γ ΓP cEnv aEnv stArm
                                anfBranch stkBranch hInv hT hP hProps hParams hCEnv hAEnv hPrefChk
                              have hSplit := lowerTerminalBindingsP_append_singleton_ext progMethods props
                                paramNames budget armLastUses outerProtected constInts [] true arrayElems
                                armPref ⟨bn, .assert ref, loc⟩ 0 armLocal smBranch tagsBranch Γ ΓP cEnv aEnv
                                stArm hPrefChk
                              have hSingle :
                                  Lower.lowerTerminalBindingsP progMethods props budget armPref.length
                                    armLastUses outerProtected stArm.lb constInts stArm.sm [] true arrayElems
                                    [⟨bn, .assert ref, loc⟩] =
                                  Lower.loadRefLive stArm.sm ref armPref.length armLastUses outerProtected := by
                                unfold Lower.lowerTerminalBindingsP Lower.rawSlotsInScope Lower.normalizeRaw
                                rfl
                              let rPref := Lower.lowerBindingsP progMethods props budget 0 armLastUses
                                outerProtected armLocal constInts smBranch armPref [] true arrayElems
                              let pRef := Lower.loadRefLive stArm.sm ref armPref.length armLastUses outerProtected
                              have hResEq :
                                  Lower.lowerTerminalBindingsP progMethods props budget 0 armLastUses
                                    outerProtected armLocal constInts smBranch [] true arrayElems arm =
                                  (rPref.1 ++ pRef.1, pRef.2) := by
                                conv => lhs; rw [hArmEq]
                                rw [hSplit]; simp only [Nat.zero_add, hSingle]; rfl
                              dsimp only
                              have hResEq' :
                                  Lower.lowerTerminalBindingsP progMethods props budget 0
                                    (Lower.extendLastUsesForHelpers progMethods props arm (Lower.computeLastUses arm))
                                    outerProtected (arm.map (·.name)) constInts
                                    smBranch [] true arrayElems arm = (rPref.1 ++ pRef.1, pRef.2) := hResEq
                              rw [hResEq']
                              refine ⟨hArm, ?_⟩
                              have hBodyEval :
                                  ANF.Eval.evalBindingsPFuel budget progMethods anfBranch arm =
                                  (do let s1 ← ANF.Eval.evalBindingsPFuel budget progMethods anfBranch armPref
                                      ANF.Eval.evalBindingsPFuel budget progMethods s1 [⟨bn, .assert ref, loc⟩]) := by
                                conv => lhs; rw [hArmEq]
                                exact ANF.Eval.evalBindingsPFuel_append budget progMethods armPref [⟨bn, .assert ref, loc⟩] anfBranch
                              rw [hBodyEval]
                              rcases hSimRes with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, _, _, _, _, _, _, _⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                              · rw [hAnf1]
                                obtain ⟨rv, hResR, hMatchR⟩ := hT1 ref .tBool htRef
                                obtain ⟨stk2, hRunRef, hHead2, _, _, _, _, _, hInv2⟩ :=
                                  runOps_bringToTopLive (!Lower.listContains outerProtected ref && Lower.isLastUse armLastUses ref armPref.length)
                                    hInv1 hdRef hTagRef (by decide) hResR
                                cases hStk2 : stk2.stack with
                                | nil => simp [hStk2] at hHead2
                                | cons vTop below =>
                                    simp only [hStk2, List.head?_cons, Option.some.injEq] at hHead2
                                    subst hHead2
                                    rcases vTop with _ | bv | _ | _ | _ <;> try exact False.elim hMatchR
                                    have hLenBelow : pRef.2.length - 1 ≤ below.length := by
                                      have hL := hInv2.lenEq
                                      rw [hStk2, List.length_cons] at hL
                                      have : pRef.2.length = below.length + 1 := by
                                        simpa [pRef, Lower.loadRefLive] using hL.symm
                                      omega
                                    have hRunPrefRef : runOps (rPref.1 ++ pRef.1) stkBranch = .ok stk2 := by
                                      rw [Stack.Eval.runOps_append, hStk1]
                                      exact hRunRef
                                    have hAcc := scriptAccepts_terminal_assert_nip (rPref.1 ++ pRef.1)
                                      (pRef.2.length - 1) stkBranch stk2 bv below hRunPrefRef hStk2 hLenBelow
                                    unfold acceptAgrees
                                    rw [hAcc]
                                    have hAnfLast :
                                        (do let s1 ← Except.ok anf1
                                            ANF.Eval.evalBindingsPFuel budget progMethods s1 [⟨bn, .assert ref, loc⟩]) =
                                        (if bv then .ok (anf1.addBinding bn (.vBool true)) else .error .assertFailed) := by
                                      simp only [Bind.bind, Except.bind]
                                      rw [ANF.Eval.evalBindingsPFuel.eq_2, evalValuePFuel_eq_evalValueP_leaf _ _ _ _ trivial, evalValueP_assert]
                                      simp only [ANF.Eval.lookupRef, hResR,
                                        Bind.bind, Except.bind, Pure.pure, Except.pure]
                                      cases bv with
                                      | true =>
                                          simp only [↓reduceIte]
                                          rw [ANF.Eval.evalBindingsPFuel.eq_1]
                                      | false => simp
                                    rw [hAnfLast]
                                    cases bv <;> simp [Except.toOption]
                              · unfold acceptAgrees
                                rw [hAnfErr]
                                have hRunErr : runOps ((rPref.1 ++ pRef.1) ++ List.replicate (pRef.2.length - 1) StackOp.nip) stkBranch = .error e2 := by
                                  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStkErr]
                                rw [hRunErr]
                                simp [Bind.bind, Except.bind, Except.toOption]
      | _ => simp [hRev] at hArm

/-- Extended method-level gate covering all `checkCFMethod` contracts PLUS
`.arrayLiteral`, `checkMultiSig`, `merkleRootSha256`, `merkleRootHash256`,
`verifyRabinSig`, F-148 terminal `if/else`, and arbitrary-depth (`≤ defaultInlineBudget`)
private helper chains. -/
def checkExtMethodFuel (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod) : Bool :=
  if !m.isPublic then false
  else if m.params.any (fun q => Lower.shadowsMutableProp props q.name) then false
  else if Lower.bindingsUseCheckPreimage m.body then false
  else if Lower.bindingsUseCodePart m.body then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let paramNames := m.params.map (·.name)
        let sm0 : StackMap := (m.params.map (fun p => some p.name)).reverse
        let tags0 : List SlotTag := List.replicate sm0.length .ref
        let lastUses := Lower.extendLastUsesForHelpers progMethods props m.body (Lower.computeLastUses m.body)
        let localBindings := m.body.map (·.name)
        let constInts := Lower.collectConstInts m.body
        let rawSlots := Lower.collectRawSlots m.body
        let arrayElems := Lower.arrayElemsOf m.body
        if Lower.bodyEndsInIf m.body then
          if !(Lower.bodyEndsInAssert m.body) || !(rawSlots.isEmpty) then false
          else
            match m.body.reverse with
            | (.mk bn (.ifVal cond thn els []) _) :: revPref =>
                let prefixBs := revPref.reverse
                match checkBindingsExt progMethods props paramNames Lower.defaultInlineBudget 0
                        lastUses [] localBindings constInts [] false arrayElems
                        sm0 tags0 Γ0 Γ0 [] [] prefixBs with
                | none => false
                | some stMid =>
                    match stMid.sm.depth? cond, lookupType stMid.Γ cond with
                    | some dC, some .tBool =>
                        if stMid.tags[dC]? != some .ref then false
                        else
                          let consumeC := !Lower.listContains [] cond && Lower.isLastUse lastUses cond prefixBs.length
                          let sm1 := (Lower.loadRefLive stMid.sm cond prefixBs.length lastUses []).2
                          let smBranch := sm1.popN 1
                          let tagsBranch := if consumeC then stMid.tags.eraseIdx dC else stMid.tags
                          let innerProt := Lower.computeBranchProtected smBranch lastUses prefixBs.length []
                          match checkTerminalAssertArm progMethods props paramNames Lower.defaultInlineBudget
                                  innerProt constInts arrayElems smBranch tagsBranch stMid.Γ stMid.ΓP
                                  [] [] thn,
                                checkTerminalAssertArm progMethods props paramNames Lower.defaultInlineBudget
                                  innerProt constInts arrayElems smBranch tagsBranch stMid.Γ stMid.ΓP
                                  [] [] els with
                          | some smThn, some smEls =>
                              let elsOps := (Lower.lowerTerminalBindingsP progMethods props Lower.defaultInlineBudget 0
                                (Lower.extendLastUsesForHelpers progMethods props els (Lower.computeLastUses els))
                                innerProt (els.map (·.name)) constInts
                                smBranch [] true arrayElems els).1
                              let elsFinal := elsOps ++ List.replicate (smEls.length - 1) StackOp.nip
                              let smThnFinal := smThn.take 1
                              let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnFinal)
                              let smPostIf :=
                                if smThnFinal.length > smParentReconciled.length then
                                  smParentReconciled.push bn
                                else
                                  smParentReconciled
                              !(elsFinal.isEmpty) && (smPostIf.length ≤ 1)
                          | _, _ => false
                    | _, _ => false
            | _ => false
        else
          match m.body.reverse with
          | (.mk bn (.assert ref) _) :: revPref =>
              let prefixBs := revPref.reverse
              match checkBindingsExt progMethods props paramNames Lower.defaultInlineBudget 0
                      lastUses [] localBindings constInts rawSlots false arrayElems
                      sm0 tags0 Γ0 Γ0 [] [] prefixBs with
              | none => false
              | some stMid =>
                  match stMid.sm.depth? ref, lookupType stMid.Γ ref with
                  | some d, some .tBool =>
                      !(paramNames.contains bn) && (stMid.tags[d]? == some .ref)
                  | _, _ => false
          | _ => false

/-- Depth-1 wrapper of `checkExtMethodFuel` compatible with the 1-level `ANF.Eval.evalBindingsP`
semantics. -/
def checkExtMethod (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod) : Bool :=
  ANF.Eval.callDepth1Bindings progMethods m.body && checkExtMethodFuel progMethods props m

private theorem initialParamTypes?_mem_ext {params : List ANFParam} {Γ : List (String × ValType)}
    (h : initialParamTypes? params = some Γ) :
    ∀ kv ∈ Γ, kv.1 ∈ params.map (·.name) := by
  induction params generalizing Γ with
  | nil => simp [initialParamTypes?] at h; subst h; intro kv hMem; cases hMem
  | cons p ps ih =>
      unfold initialParamTypes? at h
      simp only [List.mapM_cons, Bind.bind, Option.bind] at h
      cases ht : anfTypeToValType p.type with
      | none => simp [ht] at h
      | some t =>
          simp only [ht, Option.map_some] at h
          cases hRest : List.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) ps with
          | none => simp [hRest] at h
          | some Γr =>
              simp only [hRest, Pure.pure, Option.some.injEq] at h; subst h
              intro kv hMem
              simp only [List.mem_cons, List.map_cons] at hMem ⊢
              rcases hMem with rfl | hIn
              · exact Or.inl rfl
              · exact Or.inr (ih hRest kv hIn)

/-- **Method-level compositional simulation theorem for `checkExtMethodFuel` (arbitrary call depth ≤ `defaultInlineBudget`).** -/
theorem sim_lowerMethod_ext_fuel (p : ANFProgram) (m : ANFMethod)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (Γ0 : List (String × ValType))
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hChk : checkExtMethodFuel p.methods p.properties m = true)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (runOps (Lower.lowerMethod p.methods p.properties m).ops initialStack) := by
  unfold checkExtMethodFuel at hChk
  cases hPub : m.isPublic with
  | false => simp [hPub] at hChk
  | true =>
    simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
    cases hShad : m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name) with
    | true => simp [hShad] at hChk
    | false =>
      simp only [hShad, Bool.false_eq_true, ↓reduceIte] at hChk
      cases hPre : Lower.bindingsUseCheckPreimage m.body with
      | true => simp [hPre] at hChk
      | false =>
        simp only [hPre, Bool.false_eq_true, ↓reduceIte] at hChk
        cases hCP : Lower.bindingsUseCodePart m.body with
        | true => simp [hCP] at hChk
        | false =>
          simp only [hCP, Bool.false_eq_true, ↓reduceIte, hΓ0] at hChk
          cases hEndIf : Lower.bodyEndsInIf m.body with
          | true =>
            simp only [hEndIf, ↓reduceIte] at hChk
            cases hEndsAssert : Lower.bodyEndsInAssert m.body with
            | false => simp [hEndsAssert] at hChk
            | true =>
              cases hRawEmpty : (Lower.collectRawSlots m.body).isEmpty with
              | false =>
                  simp only [hEndsAssert, hRawEmpty, Bool.not_false, Bool.or_true, ↓reduceIte] at hChk
                  cases hChk
              | true =>
                have hRawNil : Lower.collectRawSlots m.body = [] := by
                  cases hR : Lower.collectRawSlots m.body with
                  | nil => rfl
                  | cons _ _ => rw [hR] at hRawEmpty; cases hRawEmpty
                simp only [hEndsAssert, hRawEmpty, Bool.not_true, Bool.or_false,
                  Bool.false_eq_true, ↓reduceIte] at hChk
                cases hRev : m.body.reverse with
                | nil => simp [hRev] at hChk
                | cons lastB revPref =>
                  rcases lastB with ⟨bn, lv, loc⟩
                  cases lv with
                  | ifVal cond thn els results =>
                    cases results with
                    | cons _ _ => simp [hRev] at hChk
                    | nil =>
                      simp only [hRev] at hChk
                      let prefixBs := revPref.reverse
                      have hBodyEq : m.body = prefixBs ++ [⟨bn, .ifVal cond thn els [], loc⟩] := by
                        have h1 := congrArg List.reverse hRev
                        simp only [List.reverse_reverse, List.reverse_cons] at h1
                        exact h1
                      let paramNames := m.params.map (·.name)
                      let sm0 : StackMap := (m.params.map (fun q => some q.name)).reverse
                      let tags0 : List SlotTag := List.replicate sm0.length .ref
                      let lastUses := Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)
                      let localBindings := m.body.map (·.name)
                      let constInts := Lower.collectConstInts m.body
                      let arrayElems := Lower.arrayElemsOf m.body
                      cases hPrefChk : checkBindingsExt p.methods p.properties paramNames
                              Lower.defaultInlineBudget 0 lastUses [] localBindings
                              constInts [] false arrayElems sm0 tags0 Γ0 Γ0 [] [] prefixBs with
                      | none =>
                          have hP' := hPrefChk
                          simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
                            constInts, arrayElems] at hP'
                          rw [hP'] at hChk; cases hChk
                      | some stMid =>
                          have hP' := hPrefChk
                          simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
                            constInts, arrayElems] at hP'
                          rw [hP'] at hChk
                          cases hdC : stMid.sm.depth? cond with
                          | none => simp [hdC] at hChk
                          | some dC =>
                              cases htC : lookupType stMid.Γ cond with
                              | none => simp [hdC, htC] at hChk
                              | some tC =>
                                  cases tC with
                                  | tInt | tBytes => simp [hdC, htC] at hChk
                                  | tBool =>
                                      simp only [hdC, htC] at hChk
                                      cases hTagB : (stMid.tags[dC]? != some .ref) with
                                      | true => simp [hTagB] at hChk
                                      | false =>
                                          have hTagC : stMid.tags[dC]? = some .ref := by
                                            simp only [bne_eq_false_iff_eq] at hTagB; exact hTagB
                                          simp only [hTagB, Bool.false_eq_true, ↓reduceIte] at hChk
                                          let consumeC := !Lower.listContains [] cond && Lower.isLastUse lastUses cond prefixBs.length
                                          let pCond := Lower.loadRefLive stMid.sm cond prefixBs.length lastUses []
                                          let smBranch := pCond.2.popN 1
                                          let tagsBranch := if consumeC then stMid.tags.eraseIdx dC else stMid.tags
                                          let innerProt := Lower.computeBranchProtected smBranch lastUses prefixBs.length []
                                          cases hThnChk : checkTerminalAssertArm p.methods p.properties paramNames
                                                  Lower.defaultInlineBudget innerProt constInts arrayElems
                                                  smBranch tagsBranch stMid.Γ stMid.ΓP [] [] thn with
                                          | none =>
                                              have hT' := hThnChk
                                              simp only [paramNames, lastUses, constInts, arrayElems, prefixBs,
                                                consumeC, pCond, smBranch, tagsBranch, innerProt] at hT'
                                              rw [hT'] at hChk; cases hChk
                                          | some smThn =>
                                              cases hElsChk : checkTerminalAssertArm p.methods p.properties paramNames
                                                      Lower.defaultInlineBudget innerProt constInts arrayElems
                                                      smBranch tagsBranch stMid.Γ stMid.ΓP [] [] els with
                                              | none =>
                                                  have hT' := hThnChk; have hE' := hElsChk
                                                  simp only [paramNames, lastUses, constInts, arrayElems, prefixBs,
                                                    consumeC, pCond, smBranch, tagsBranch, innerProt] at hT' hE'
                                                  rw [hT', hE'] at hChk; cases hChk
                                              | some smEls =>
                                                  have hT' := hThnChk; have hE' := hElsChk
                                                  simp only [paramNames, lastUses, constInts, arrayElems, prefixBs,
                                                    consumeC, pCond, smBranch, tagsBranch, innerProt] at hT' hE'
                                                  rw [hT', hE'] at hChk
                                                  simp only [Bool.and_eq_true, Bool.not_eq_true',
                                                    decide_eq_true_eq] at hChk
                                                  obtain ⟨hElsNonEmpty, hPostLe1⟩ := hChk
                                                  let rPref := Lower.lowerBindingsP p.methods p.properties
                                                    Lower.defaultInlineBudget 0 lastUses [] localBindings
                                                    constInts sm0 prefixBs [] false arrayElems
                                                  let thnRes := Lower.lowerTerminalBindingsP p.methods p.properties
                                                    Lower.defaultInlineBudget 0
                                                    (Lower.extendLastUsesForHelpers p.methods p.properties thn (Lower.computeLastUses thn))
                                                    innerProt (thn.map (·.name)) constInts smBranch [] true arrayElems thn
                                                  let elsRes := Lower.lowerTerminalBindingsP p.methods p.properties
                                                    Lower.defaultInlineBudget 0
                                                    (Lower.extendLastUsesForHelpers p.methods p.properties els (Lower.computeLastUses els))
                                                    innerProt (els.map (·.name)) constInts smBranch [] true arrayElems els
                                                  have ⟨hThnSm0, hThnDrain⟩ := checkTerminalAssertArm_sm_drain p.methods p.properties paramNames
                                                    Lower.defaultInlineBudget innerProt constInts arrayElems smBranch tagsBranch
                                                    stMid.Γ stMid.ΓP [] [] thn smThn hThnChk
                                                  have ⟨hElsSm0, hElsDrain⟩ := checkTerminalAssertArm_sm_drain p.methods p.properties paramNames
                                                    Lower.defaultInlineBudget innerProt constInts arrayElems smBranch tagsBranch
                                                    stMid.Γ stMid.ΓP [] [] els smEls hElsChk
                                                  have hP0 : TypedParams Γ0 initialAnf :=
                                                    typedParams_of_entry hT hParams (initialParamTypes?_mem_ext hΓ0)
                                                  obtain ⟨_, hSimPref⟩ := sim_bindingsExt p.methods p.properties paramNames
                                                    Lower.defaultInlineBudget lastUses [] constInts [] false arrayElems
                                                    prefixBs 0 localBindings sm0 tags0 Γ0 Γ0 [] [] stMid initialAnf initialStack
                                                    (stackInv_to_live hInv) hT hP0 hProps hParams
                                                    (constEnvAll_nil initialAnf) (arrayEnvAll_nil initialAnf) hPrefChk
                                                  have hSplit := lowerTerminalBindingsP_append_singleton_ext p.methods p.properties
                                                    paramNames Lower.defaultInlineBudget lastUses [] constInts [] false arrayElems
                                                    prefixBs ⟨bn, .ifVal cond thn els [], loc⟩ 0 localBindings sm0 tags0
                                                    Γ0 Γ0 [] [] stMid hPrefChk
                                                  have hSingleIf :
                                                      Lower.lowerTerminalBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                        prefixBs.length lastUses [] stMid.lb constInts stMid.sm [] false arrayElems
                                                        [⟨bn, .ifVal cond thn els [], loc⟩] =
                                                      (pCond.1 ++ [.ifOp
                                                         (thnRes.1 ++ List.replicate (thnRes.2.length - 1) StackOp.nip)
                                                         (if (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip).isEmpty
                                                          then none
                                                          else some (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip))],
                                                       let smThnFinal := thnRes.2.take 1
                                                       let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnFinal)
                                                       if smThnFinal.length > smParentReconciled.length then
                                                         smParentReconciled.push bn
                                                       else
                                                         smParentReconciled) := by
                                                    unfold Lower.lowerTerminalBindingsP Lower.rawSlotsInScope Lower.normalizeRaw
                                                    dsimp only
                                                    have hTDr : Lower.drainBranchPrivateResidue smBranch.names thnRes.2 = ([], thnRes.2) := by
                                                      rw [hThnSm0]; exact hThnDrain
                                                    have hEDr : Lower.drainBranchPrivateResidue smBranch.names elsRes.2 = ([], elsRes.2) := by
                                                      rw [hElsSm0]; exact hElsDrain
                                                    change (pCond.1 ++ [.ifOp
                                                        ((thnRes.1 ++ (Lower.drainBranchPrivateResidue smBranch.names thnRes.2).1) ++
                                                          List.replicate ((Lower.drainBranchPrivateResidue smBranch.names thnRes.2).2.length - 1) StackOp.nip)
                                                        (if ((elsRes.1 ++ (Lower.drainBranchPrivateResidue smBranch.names elsRes.2).1) ++
                                                          List.replicate ((Lower.drainBranchPrivateResidue smBranch.names elsRes.2).2.length - 1) StackOp.nip).isEmpty
                                                         then none
                                                         else some ((elsRes.1 ++ (Lower.drainBranchPrivateResidue smBranch.names elsRes.2).1) ++
                                                          List.replicate ((Lower.drainBranchPrivateResidue smBranch.names elsRes.2).2.length - 1) StackOp.nip))],
                                                        let smThnFinal := (Lower.drainBranchPrivateResidue smBranch.names thnRes.2).2.take 1
                                                        let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnFinal)
                                                        if smThnFinal.length > smParentReconciled.length then
                                                          smParentReconciled.push bn
                                                        else smParentReconciled) = _
                                                    rw [hTDr, hEDr]; simp only [List.append_nil]
                                                  -- Evaluate method lowering (`lowerMethodCore`)
                                                  rw [Lower.lowerMethod_of_noShadow p.methods p.properties m hShad]
                                                  unfold Lower.lowerMethodCore
                                                  simp only [hPub, hEndsAssert, hEndIf, hPre, hRawNil,
                                                    Bool.and_true, Bool.true_and, Bool.false_eq_true, ↓reduceIte]
                                                  have hTermBody :
                                                      Lower.lowerTerminalBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                        0 (Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)) [] (m.body.map (·.name))
                                                        (Lower.collectConstInts m.body) (m.params.map (fun x => some x.name)).reverse
                                                        [] false (Lower.arrayElemsOf m.body) m.body =
                                                      (rPref.1 ++ (pCond.1 ++ [.ifOp
                                                         (thnRes.1 ++ List.replicate (thnRes.2.length - 1) StackOp.nip)
                                                         (if (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip).isEmpty
                                                          then none
                                                          else some (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip))]),
                                                       let smThnFinal := thnRes.2.take 1
                                                       let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnFinal)
                                                       if smThnFinal.length > smParentReconciled.length then
                                                         smParentReconciled.push bn
                                                       else
                                                         smParentReconciled) := by
                                                    have hBodyArg := congrArg
                                                      (fun bs => Lower.lowerTerminalBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                        0 lastUses [] localBindings constInts sm0 [] false arrayElems bs)
                                                      hBodyEq
                                                    dsimp only at hBodyArg
                                                    rw [show Lower.lowerTerminalBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                          0 (Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)) [] (m.body.map (·.name))
                                                          (Lower.collectConstInts m.body) (m.params.map (fun x => some x.name)).reverse
                                                          [] false (Lower.arrayElemsOf m.body) m.body =
                                                        Lower.lowerTerminalBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                          0 lastUses [] localBindings constInts sm0 [] false arrayElems m.body from rfl]
                                                    rw [hBodyArg, hSplit]; simp only [Nat.zero_add, hSingleIf]; rfl
                                                  rw [hTermBody]
                                                  dsimp only
                                                  -- Compute `thnRes.2 = smThn` and `elsRes.2 = smEls` once we are in the `ok` prefix case,
                                                  -- or directly note `getLast?` is `some (.ifOp ...)`, so `endsInOpVerify = false`.
                                                  have hLastIf :
                                                      (rPref.1 ++ (pCond.1 ++ [StackOp.ifOp
                                                        (thnRes.1 ++ List.replicate (thnRes.2.length - 1) StackOp.nip)
                                                        (if (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip).isEmpty
                                                         then none
                                                         else some (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip))])).getLast? =
                                                      some (StackOp.ifOp
                                                        (thnRes.1 ++ List.replicate (thnRes.2.length - 1) StackOp.nip)
                                                        (if (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip).isEmpty
                                                         then none
                                                         else some (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip))) := by
                                                    rw [← List.append_assoc, List.getLast?_append]
                                                    rfl
                                                  rw [hLastIf]
                                                  dsimp only
                                                  simp only [Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
                                                  have hBodyEval :
                                                      ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body =
                                                      (do let s1 ← ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf prefixBs
                                                          ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods s1 [⟨bn, .ifVal cond thn els [], loc⟩]) := by
                                                    conv => lhs; rw [hBodyEq]
                                                    exact ANF.Eval.evalBindingsPFuel_append Lower.defaultInlineBudget p.methods prefixBs [⟨bn, .ifVal cond thn els [], loc⟩] initialAnf
                                                  rw [hBodyEval]
                                                  rcases hSimPref with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, hP1, hPr1, hPar1, _, _, _, _⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                                  · rw [hAnf1]
                                                    obtain ⟨cv, hResC, hMatchC⟩ := hT1 cond .tBool htC
                                                    rcases cv with _ | bC | _ | _ | _ <;> try exact False.elim hMatchC
                                                    obtain ⟨stk2, hRunC, hHead2, _, _, _, _, _, hInv2⟩ :=
                                                      runOps_bringToTopLive consumeC hInv1 hdC hTagC (by decide) hResC
                                                    cases hStk2 : stk2.stack with
                                                    | nil => simp [hStk2] at hHead2
                                                    | cons vTop rest2 =>
                                                        simp only [hStk2, List.head?_cons, Option.some.injEq] at hHead2
                                                        subst hHead2
                                                        let stkBranch : StackState := { stk2 with stack := rest2 }
                                                        have hInvBranch : StackInvLive smBranch tagsBranch anf1 stkBranch := by
                                                          have hPop := stackInvLive_popN hInv2 1
                                                          have hTagsEq : (if consumeC then SlotTag.ref :: stMid.tags.eraseIdx dC else SlotTag.ref :: stMid.tags).drop 1 = tagsBranch := by
                                                            dsimp only [tagsBranch]
                                                            cases consumeC <;> rfl
                                                          have hDropStk : { stk2 with stack := stk2.stack.drop 1 } = stkBranch := by
                                                            simp [stkBranch, hStk2]
                                                          rw [hTagsEq, hDropStk] at hPop
                                                          exact hPop
                                                        obtain ⟨hSmThnEq, hAccThn⟩ := sim_terminalAssertArm p.methods p.properties paramNames
                                                          Lower.defaultInlineBudget innerProt constInts arrayElems smBranch tagsBranch
                                                          stMid.Γ stMid.ΓP [] [] thn smThn anf1 stkBranch hInvBranch hT1 hP1 hPr1 hPar1
                                                          (constEnvAll_nil anf1) (arrayEnvAll_nil anf1) hThnChk
                                                        obtain ⟨hSmElsEq, hAccEls⟩ := sim_terminalAssertArm p.methods p.properties paramNames
                                                          Lower.defaultInlineBudget innerProt constInts arrayElems smBranch tagsBranch
                                                          stMid.Γ stMid.ΓP [] [] els smEls anf1 stkBranch hInvBranch hT1 hP1 hPr1 hPar1
                                                          (constEnvAll_nil anf1) (arrayEnvAll_nil anf1) hElsChk
                                                        have hThnSm : thnRes.2 = smThn := hSmThnEq
                                                        have hElsSm : elsRes.2 = smEls := hSmElsEq
                                                        have hNoNip : ¬((let smThnFinal := thnRes.2.take 1
                                                            let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnFinal)
                                                            if smThnFinal.length > smParentReconciled.length then
                                                              smParentReconciled.push bn
                                                            else smParentReconciled).length > 1) := by
                                                          rw [hThnSm]
                                                          dsimp only [smBranch, pCond, prefixBs, lastUses]
                                                          omega
                                                        simp only [decide_eq_false hNoNip, Bool.false_eq_true, ↓reduceIte,
                                                          List.replicate_zero, List.append_nil]
                                                        have hElsNE' : (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip).isEmpty = false := by
                                                          rw [hElsSm]; exact hElsNonEmpty
                                                        rw [hElsNE']
                                                        simp only [Bool.false_eq_true, ↓reduceIte]
                                                        have hRunToIf : runOps (rPref.1 ++ (pCond.1 ++ [.ifOp
                                                            (thnRes.1 ++ List.replicate (thnRes.2.length - 1) StackOp.nip)
                                                            (some (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip))])) initialStack =
                                                          runOps (if bC then thnRes.1 ++ List.replicate (thnRes.2.length - 1) StackOp.nip
                                                                  else elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip) stkBranch := by
                                                          rw [Stack.Eval.runOps_append, hStk1]; dsimp only
                                                          have hRunC' : runOps pCond.1 stk1 = .ok stk2 := hRunC
                                                          rw [Stack.Eval.runOps_append, hRunC']; dsimp only
                                                          conv => lhs; unfold runOps
                                                          simp only [StackState.pop?, hStk2, Stack.Eval.asBool?]
                                                          cases bC with
                                                          | true =>
                                                              simp only [↓reduceIte]
                                                              cases runOps (thnRes.1 ++ List.replicate (thnRes.2.length - 1) StackOp.nip) stkBranch <;> simp [runOps]
                                                          | false =>
                                                              simp only [Bool.false_eq_true, ↓reduceIte]
                                                              cases runOps (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip) stkBranch <;> simp [runOps]
                                                        unfold acceptAgrees
                                                        rw [hRunToIf]
                                                        have hLkC : ANF.Eval.lookupRef anf1 cond = .ok (.vBool bC) := by
                                                          unfold ANF.Eval.lookupRef; rw [hResC]
                                                        have hAnfIsSome :
                                                            (do let s1 ← Except.ok anf1
                                                                ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods s1 [⟨bn, .ifVal cond thn els [], loc⟩]).toOption.isSome =
                                                            (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods anf1 (if bC then thn else els)).toOption.isSome := by
                                                          simp only [Bind.bind, Except.bind]
                                                          rw [ANF.Eval.evalBindingsPFuel.eq_2, evalValuePFuel_ifVal]
                                                          simp only [hLkC, Bind.bind, Except.bind]
                                                          cases bC with
                                                          | true =>
                                                              cases hET : ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods anf1 thn with
                                                              | error e => simp [hET, Except.toOption]
                                                              | ok s' =>
                                                                  cases thn.getLast? with
                                                                  | none => simp [hET, ANF.Eval.evalBindingsPFuel.eq_1, Except.toOption]
                                                                  | some b0 =>
                                                                      cases hB : s'.lookupBinding b0.name <;>
                                                                        simp [hET, hB, Pure.pure, Except.pure, ANF.Eval.evalBindingsPFuel.eq_1, Except.toOption]
                                                          | false =>
                                                              cases hEE : ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods anf1 els with
                                                              | error e => simp [hEE, Except.toOption]
                                                              | ok s' =>
                                                                  cases els.getLast? with
                                                                  | none => simp [hEE, ANF.Eval.evalBindingsPFuel.eq_1, Except.toOption]
                                                                  | some b0 =>
                                                                      cases hB : s'.lookupBinding b0.name <;>
                                                                        simp [hEE, hB, Pure.pure, Except.pure, ANF.Eval.evalBindingsPFuel.eq_1, Except.toOption]
                                                        rw [hAnfIsSome]
                                                        cases bC with
                                                        | true => exact hAccThn
                                                        | false => exact hAccEls
                                                  · unfold acceptAgrees
                                                    rw [hAnfErr]
                                                    have hRunErr : runOps ((rPref.1 ++ (pCond.1 ++ [.ifOp
                                                        (thnRes.1 ++ List.replicate (thnRes.2.length - 1) StackOp.nip)
                                                        (if (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip).isEmpty
                                                         then none
                                                         else some (elsRes.1 ++ List.replicate (elsRes.2.length - 1) StackOp.nip))])) ++
                                                        List.replicate (if decide ((let smThnFinal := thnRes.2.take 1
                                                          let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnFinal)
                                                          if smThnFinal.length > smParentReconciled.length then
                                                            smParentReconciled.push bn
                                                          else smParentReconciled).length > 1) = true then
                                                          (let smThnFinal := thnRes.2.take 1
                                                           let smParentReconciled := Lower.removeNames smBranch (Lower.lostNamesMulti smBranch smThnFinal)
                                                           if smThnFinal.length > smParentReconciled.length then
                                                             smParentReconciled.push bn
                                                           else smParentReconciled).length - 1 else 0) StackOp.nip) initialStack = .error e2 := by
                                                      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStkErr]
                                                    rw [hRunErr]
                                                    simp [Bind.bind, Except.bind, Except.toOption]
                  | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _
                  | call _ _ | methodCall _ _ _ | assert _ | loop _ _ _ _ _
                  | updateProp _ _ | getStateScript | checkPreimage _ _ _ | deserializeState _
                  | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _
                  | rawScript _ _ _ => simp [hRev] at hChk
          | false =>
            simp only [hEndIf, Bool.false_eq_true, ↓reduceIte] at hChk
            cases hRev : m.body.reverse with
              | nil => simp [hRev] at hChk
              | cons lastB revPref =>
                rcases lastB with ⟨bn, lv, loc⟩
                cases lv with
                | assert ref =>
                  simp only [hRev] at hChk
                  let prefixBs := revPref.reverse
                  have hBodyEq : m.body = prefixBs ++ [⟨bn, .assert ref, loc⟩] := by
                    have h1 := congrArg List.reverse hRev
                    simp only [List.reverse_reverse, List.reverse_cons] at h1
                    exact h1
                  let paramNames := m.params.map (·.name)
                  let sm0 : StackMap := (m.params.map (fun q => some q.name)).reverse
                  let tags0 : List SlotTag := List.replicate sm0.length .ref
                  let lastUses := Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)
                  let localBindings := m.body.map (·.name)
                  let constInts := Lower.collectConstInts m.body
                  let rawSlots := Lower.collectRawSlots m.body
                  let arrayElems := Lower.arrayElemsOf m.body
                  cases hPrefChk : checkBindingsExt p.methods p.properties paramNames
                          Lower.defaultInlineBudget 0 lastUses [] localBindings
                          constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 [] [] prefixBs with
                  | none =>
                      have hPrefChk' := hPrefChk
                      simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
                        constInts, rawSlots, arrayElems] at hPrefChk'
                      rw [hPrefChk'] at hChk; cases hChk
                  | some stMid =>
                      have hPrefChk' := hPrefChk
                      simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
                        constInts, rawSlots, arrayElems] at hPrefChk'
                      rw [hPrefChk'] at hChk
                      cases hdRef : stMid.sm.depth? ref with
                      | none => simp [hdRef] at hChk
                      | some dRef =>
                          cases htRef : lookupType stMid.Γ ref with
                          | none => simp [hdRef, htRef] at hChk
                          | some tRef =>
                              cases tRef with
                              | tInt | tBytes => simp [hdRef, htRef] at hChk
                              | tBool =>
                                  simp only [hdRef, htRef, Bool.and_eq_true] at hChk
                                  obtain ⟨_, hTagRefB⟩ := hChk
                                  have hTagRef : stMid.tags[dRef]? = some .ref := beq_iff_eq.mp hTagRefB
                                  have hP0 : TypedParams Γ0 initialAnf :=
                                    typedParams_of_entry hT hParams (initialParamTypes?_mem_ext hΓ0)
                                  obtain ⟨_, hSimRes⟩ := sim_bindingsExt p.methods p.properties paramNames
                                    Lower.defaultInlineBudget lastUses [] constInts rawSlots false arrayElems
                                    prefixBs 0 localBindings sm0 tags0 Γ0 Γ0 [] [] stMid initialAnf initialStack
                                    (stackInv_to_live hInv) hT hP0 hProps hParams
                                    (constEnvAll_nil initialAnf) (arrayEnvAll_nil initialAnf) hPrefChk
                                  have hSplitLower := lowerBindingsP_append_singleton_ext p.methods p.properties
                                    paramNames Lower.defaultInlineBudget lastUses [] constInts
                                    rawSlots false arrayElems prefixBs ⟨bn, .assert ref, loc⟩
                                    0 localBindings sm0 tags0 Γ0 Γ0 [] [] stMid hPrefChk
                                  have hLastLow :
                                      Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget
                                        prefixBs.length lastUses [] stMid.lb
                                        constInts stMid.sm bn (.assert ref)
                                        rawSlots false arrayElems =
                                      let pRef := Lower.loadRefLive stMid.sm ref prefixBs.length lastUses []
                                      (pRef.1 ++ [.opcode "OP_VERIFY"], pRef.2.popN 1, stMid.lb) := by
                                    rw [lowerValueP_assert]
                                  let rPref := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                    0 lastUses [] localBindings constInts sm0 prefixBs
                                    rawSlots false arrayElems
                                  let pRef := Lower.loadRefLive stMid.sm ref prefixBs.length lastUses []
                                  have hRawEq :
                                      Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                        0 lastUses [] localBindings constInts sm0 m.body
                                        rawSlots false arrayElems =
                                      ((rPref.1 ++ pRef.1) ++ [.opcode "OP_VERIFY"], pRef.2.popN 1) := by
                                    have hBodyArg := congrArg
                                      (fun bs => Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                        0 lastUses [] localBindings constInts sm0 bs
                                        rawSlots false arrayElems)
                                      hBodyEq
                                    dsimp only at hBodyArg
                                    rw [hBodyArg, hSplitLower]
                                    dsimp only [ANFBinding.name, ANFBinding.value]
                                    rw [Nat.zero_add, hLastLow]
                                    simp [rPref, pRef, List.append_assoc]
                                  rw [Lower.lowerMethod_of_noShadow p.methods p.properties m hShad]
                                  unfold Lower.lowerMethodCore
                                  have hEndsAssert : Lower.bodyEndsInAssert m.body = true := by
                                    rw [hBodyEq]
                                    induction prefixBs with
                                    | nil => rfl
                                    | cons x xs ih =>
                                        cases xs with
                                        | nil => rcases x with ⟨_, xv, _⟩; cases xv <;> simp [Lower.bodyEndsInAssert]
                                        | cons y ys => simpa [Lower.bodyEndsInAssert] using ih
                                  simp only [hPub, hPre, hEndIf, hEndsAssert, Bool.and_true, Bool.true_and,
                                    Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                                  have hRawEq' :
                                      Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                        0 (Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)) [] (m.body.map (·.name))
                                        (Lower.collectConstInts m.body) (m.params.map (fun x => some x.name)).reverse
                                        m.body (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body) =
                                      ((rPref.1 ++ pRef.1) ++ [.opcode "OP_VERIFY"], pRef.2.popN 1) := hRawEq
                                  rw [hRawEq']
                                  have hLastOp : ((rPref.1 ++ pRef.1) ++ [StackOp.opcode "OP_VERIFY"]).getLast? =
                                      some (.opcode "OP_VERIFY") := by simp
                                  have hDropLast : ((rPref.1 ++ pRef.1) ++ [StackOp.opcode "OP_VERIFY"]).dropLast =
                                      rPref.1 ++ pRef.1 := by simp
                                  have hNipCount :
                                      (if decide ((pRef.2.popN 1).length + 1 > 1) = true then (pRef.2.popN 1).length + 1 - 1 else 0) =
                                      (pRef.2.popN 1).length := by
                                    by_cases h0 : (pRef.2.popN 1).length = 0
                                    · simp [h0]
                                    · have hGt : (pRef.2.popN 1).length + 1 > 1 := by omega
                                      simp [hGt]
                                  dsimp only
                                  rw [hLastOp, hDropLast]
                                  simp only [↓reduceIte, hNipCount]
                                  have hBodyEval :
                                      ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body =
                                      (do let s1 ← ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf prefixBs
                                          ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods s1 [⟨bn, .assert ref, loc⟩]) := by
                                    conv => lhs; rw [hBodyEq]
                                    exact ANF.Eval.evalBindingsPFuel_append Lower.defaultInlineBudget p.methods prefixBs [⟨bn, .assert ref, loc⟩] initialAnf
                                  rw [hBodyEval]
                                  rcases hSimRes with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, _, _, _, _, _, _, _⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                  · rw [hAnf1]
                                    obtain ⟨rv, hResR, hMatchR⟩ := hT1 ref .tBool htRef
                                    obtain ⟨stk2, hRunRef, hHead2, _, _, _, _, _, hInv2⟩ :=
                                      runOps_bringToTopLive (!Lower.listContains [] ref && Lower.isLastUse lastUses ref prefixBs.length)
                                        hInv1 hdRef hTagRef (by decide) hResR
                                    cases hStk2 : stk2.stack with
                                    | nil => simp [hStk2] at hHead2
                                    | cons vTop below =>
                                        simp only [hStk2, List.head?_cons, Option.some.injEq] at hHead2
                                        subst hHead2
                                        rcases vTop with _ | bv | _ | _ | _ <;> try exact False.elim hMatchR
                                        have hLenBelow : (pRef.2.popN 1).length ≤ below.length := by
                                          have hL := hInv2.lenEq
                                          rw [hStk2, List.length_cons] at hL
                                          rw [stackMap_popN_eq_drop, List.length_drop]
                                          change pRef.2.length - 1 ≤ below.length
                                          have : pRef.2.length = below.length + 1 := by
                                            simpa [pRef, Lower.loadRefLive] using hL.symm
                                          omega
                                        have hRunPrefRef : runOps (rPref.1 ++ pRef.1) initialStack = .ok stk2 := by
                                          rw [Stack.Eval.runOps_append, hStk1]
                                          exact hRunRef
                                        have hAcc := scriptAccepts_terminal_assert_nip (rPref.1 ++ pRef.1)
                                          (pRef.2.popN 1).length initialStack stk2 bv below hRunPrefRef hStk2 hLenBelow
                                        unfold acceptAgrees
                                        rw [hAcc]
                                        have hAnfLast :
                                            (do let s1 ← Except.ok anf1
                                                ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods s1 [⟨bn, .assert ref, loc⟩]) =
                                            (if bv then .ok (anf1.addBinding bn (.vBool true)) else .error .assertFailed) := by
                                          simp only [Bind.bind, Except.bind]
                                          rw [ANF.Eval.evalBindingsPFuel.eq_2, evalValuePFuel_eq_evalValueP_leaf _ _ _ _ trivial, evalValueP_assert]
                                          simp only [ANF.Eval.lookupRef, hResR,
                                            Bind.bind, Except.bind, Pure.pure, Except.pure]
                                          cases bv with
                                          | true =>
                                              simp only [↓reduceIte]
                                              rw [ANF.Eval.evalBindingsPFuel.eq_1]
                                          | false => simp
                                        rw [hAnfLast]
                                        cases bv <;> simp [Except.toOption]
                                  · unfold acceptAgrees
                                    rw [hAnfErr]
                                    have hRunErr : runOps ((rPref.1 ++ pRef.1) ++ List.replicate (pRef.2.popN 1).length StackOp.nip) initialStack = .error e2 := by
                                      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStkErr]
                                    rw [hRunErr]
                                    simp [Bind.bind, Except.bind, Except.toOption]
                | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _
                | call _ _ | methodCall _ _ _ | ifVal _ _ _ _ | loop _ _ _ _ _
                | updateProp _ _ | getStateScript | checkPreimage _ _ _ | deserializeState _
                | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _
                | rawScript _ _ _ => simp [hRev] at hChk

/-- **Method-level compositional simulation theorem for `checkExtMethod` (depth-1 `evalBindingsP`).** -/
theorem sim_lowerMethod_ext (p : ANFProgram) (m : ANFMethod)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (Γ0 : List (String × ValType))
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hChk : checkExtMethod p.methods p.properties m = true)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (runOps (Lower.lowerMethod p.methods p.properties m).ops initialStack) := by
  unfold checkExtMethod at hChk
  rw [Bool.and_eq_true] at hChk
  have hSim := sim_lowerMethod_ext_fuel p m initialAnf initialStack Γ0 hΓ0 hChk.2 hInv hT hProps hParams
  have hEq : ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body =
      ANF.Eval.evalBindingsP p.methods initialAnf m.body :=
    ANF.Eval.evalBindingsPFuel_eq_evalBindingsP (Lower.defaultInlineBudget - 1) p.methods initialAnf m.body hChk.1
  rwa [hEq] at hSim

end CompSim
end RunarVerification.Stack
