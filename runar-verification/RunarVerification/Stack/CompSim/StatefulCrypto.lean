import RunarVerification.Stack.CompSim.StatefulHelpers
import RunarVerification.Stack.CompSim.CryptoDispatch
import RunarVerification.Stack.CompSim.MerkleMultisig

/-!
# Compositional Simulation — Stateful Crypto Builtins (`StatefulCrypto`)

Modular stateful checker & simulation soundness for crypto builtins used in
stateful contracts (`StatefulSmartContract`):
* All 12 BabyBear field & ext4 builtins (`bbFieldAdd`, `bbFieldSub`,
  `bbFieldMul`, `bbFieldInv`, `bbExt4Mul0..3`, `bbExt4Inv0..3`),
* Merkle proof verification (`merkleRootSha256`, `merkleRootHash256`) paired
  with its preceding compile-time constant depth binding.

Also provides the general arbitrary-arity stateful argument loader
(`checkSArgsGeneral` / `sim_sArgsGeneral`) reused across Waves 4b–4e.

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.Stack.Lower (StackMap)

/-! ## 1. General Arbitrary-Arity Stateful Argument Loader -/

/-- General stateful argument loader for `Lower.lowerArgsLive` over any list of
`(argName, requiredType)` pairs. Tracks `pushedLen` so that:
* any consuming load (`c = true`) only erases from the outer frame (`d ≥ pushedLen`),
* non-consuming loads (`c = false`) safely handle repeated arguments (e.g. `bbFieldMul(x, x)`). -/
def checkSArgsGeneral (ci : Nat) (lu : List (String × Nat)) (outerProt allArgs : List String)
    (γB : List (String × ValType)) (pushedLen : Nat) :
    List (String × ValType) → StackMap → List STag → Option (StackMap × List STag)
  | [], sm, tags => some (sm, tags)
  | (a, reqTy) :: rest, sm, tags =>
      match sm.depth? a, lookupType γB a with
      | some d, some ty =>
          let c := Lower.operandConsume lu outerProt a allArgs ci
          if (ty == reqTy) && (tags[d]? == some .bind) && (!c || decide (pushedLen ≤ d)) then
            let (_, sm1) := Lower.loadRefOperand sm a allArgs ci lu outerProt
            let t1 := bringToTopSTags tags d c
            checkSArgsGeneral ci lu outerProt allArgs γB (pushedLen + 1) rest sm1 t1
          else none
      | _, _ => none

theorem checkSArgsGeneral_sm_noFlat {ci : Nat} {lu : List (String × Nat)}
    {outerProt allArgs : List String} {γB : List (String × ValType)} :
    ∀ (pushedLen : Nat) (xs : List (String × ValType)) (sm : StackMap) (tags : List STag)
      (sm' : StackMap) (tags' : List STag),
      checkSArgsGeneral ci lu outerProt allArgs γB pushedLen xs sm tags = some (sm', tags') →
      (Lower.lowerArgsLive ci lu outerProt allArgs sm (xs.map Prod.fst)).2 = sm' ∧
      noFlatIfTokens (Lower.lowerArgsLive ci lu outerProt allArgs sm (xs.map Prod.fst)).1 = true
  | _, [], sm, tags, sm', tags', h => by
      simp only [checkSArgsGeneral, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨rfl, by simp [Lower.lowerArgsLive, noFlatIfTokens]⟩
  | pushedLen, (a, reqTy) :: rest, sm, tags, sm', tags', h => by
      unfold checkSArgsGeneral at h
      cases hd : sm.depth? a with
      | none => simp [hd] at h
      | some d =>
          cases ht : lookupType γB a with
          | none => simp [hd, ht] at h
          | some ty =>
              simp only [hd, ht] at h
              split at h
              · obtain ⟨hSm, hNo⟩ := checkSArgsGeneral_sm_noFlat (pushedLen + 1) rest _ _ sm' tags' h
                refine ⟨?_, ?_⟩
                · simpa [Lower.lowerArgsLive, Lower.loadRefOperand] using hSm
                · simp only [List.map_cons, Lower.lowerArgsLive, noFlatIfTokens_append,
                    noFlatIfTokens_loadRefOperand, hNo]; rfl
              · cases h

private theorem sStateInv_of_stkInv {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)} {sm sm' : StackMap} {tags tags' : List STag}
    {untouched : List String} {γB : List (String × ValType)}
    {anf : ANF.Eval.State} {stk stk' : StackState}
    (hInv : SStateInv props cp γP γProp sm tags untouched γB anf stk)
    (hSInv' : StatefulInv cp sm' tags' anf stk')
    (hAlt : stk'.altstack = stk.altstack) :
    SStateInv props cp γP γProp sm' tags' untouched γB anf stk' where
  stkInv := hSInv'
  altEmpty := by rw [hAlt]; exact hInv.altEmpty
  propsInv := hInv.propsInv
  tBind := hInv.tBind
  tParam := hInv.tParam
  tProp := hInv.tProp

private theorem sStateInv_push_bind {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)} {sm : StackMap} {tags : List STag}
    {untouched : List String} {γB : List (String × ValType)}
    {anf : ANF.Eval.State} {stk : StackState}
    (hInv : SStateInv props cp γP γProp sm tags untouched γB anf stk)
    (bn : String) (v : Value) (ty : ValType) (hMatch : valMatchesType v ty) :
    SStateInv props cp γP γProp (sm.push bn) (.bind :: maskBindTags sm tags bn)
      untouched ((bn, ty) :: γB) (anf.addBinding bn v) (stk.push v) where
  stkInv := statefulInv_push_bind hInv.stkInv bn v
  altEmpty := hInv.altEmpty
  propsInv := hInv.propsInv
  tBind := typedBind_addBinding hInv.tBind bn v ty hMatch
  tParam := hInv.tParam
  tProp := hInv.tProp

theorem sim_sArgsGeneral {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)} {untouched : List String}
    {ci : Nat} {lu : List (String × Nat)} {outerProt allArgs : List String}
    {γB : List (String × ValType)} {anf : ANF.Eval.State} :
    ∀ (xs : List (String × ValType)) (pushedVals outerVals : List Value)
      (sm : StackMap) (tags : List STag) (stk : StackState)
      (sm' : StackMap) (tags' : List STag),
      stk.stack = pushedVals ++ outerVals →
      SStateInv props cp γP γProp sm tags untouched γB anf stk →
      checkSArgsGeneral ci lu outerProt allArgs γB pushedVals.length xs sm tags = some (sm', tags') →
      ∃ (vals outerVals' : List Value) (stk' : StackState),
        vals.length = xs.length ∧
        (xs.map Prod.fst).mapM (ANF.Eval.lookupRef anf) = .ok vals ∧
        (∀ i (hi : i < vals.length), valMatchesType vals[i] (xs.map Prod.snd)[i]!) ∧
        runOps (Lower.lowerArgsLive ci lu outerProt allArgs sm (xs.map Prod.fst)).1 stk = .ok stk' ∧
        stk'.stack = vals.reverse ++ pushedVals ++ outerVals' ∧
        stk'.altstack = stk.altstack ∧
        stk'.outputs = stk.outputs ∧
        stk'.props = stk.props ∧
        stk'.preimage = stk.preimage ∧
        SStateInv props cp γP γProp (sm'.popN (xs.length + pushedVals.length))
          (tags'.drop (xs.length + pushedVals.length)) untouched γB anf { stk' with stack := outerVals' }
  | [], pushedVals, outerVals, sm, tags, stk, sm', tags', hStk, hInv, hChk => by
      simp only [checkSArgsGeneral, Option.some.injEq, Prod.mk.injEq] at hChk
      obtain ⟨rfl, rfl⟩ := hChk
      refine ⟨[], outerVals, stk, rfl, rfl, by intro i hi; simp at hi,
        by simp [Lower.lowerArgsLive, Stack.Eval.runOps_nil],
        by simpa using hStk, rfl, rfl, rfl, rfl, ?_⟩
      have hPop := statefulInv_popN hInv.stkInv pushedVals.length
      rw [hStk, List.drop_left] at hPop
      simpa using sStateInv_of_stkInv hInv hPop rfl
  | (a, reqTy) :: rest, pushedVals, outerVals, sm, tags, stk, sm', tags', hStk, hInv, hChk => by
      unfold checkSArgsGeneral at hChk
      cases hd : sm.depth? a with
      | none => simp [hd] at hChk
      | some d =>
          cases ht : lookupType γB a with
          | none => simp [hd, ht] at hChk
          | some ty =>
              simp only [hd, ht] at hChk
              let c := Lower.operandConsume lu outerProt a allArgs ci
              cases hCond : ((ty == reqTy) && (tags[d]? == some .bind) && (!c || decide (pushedVals.length ≤ d))) with
              | false => rw [hCond] at hChk; simp at hChk
              | true =>
                  rw [hCond] at hChk
                  simp only [↓reduceIte] at hChk
                  have hTyEq : ty = reqTy := by
                    simp only [Bool.and_eq_true, beq_iff_eq] at hCond; exact hCond.1.1
                  subst hTyEq
                  have hTagBind : tags[d]? = some .bind := by
                    simp only [Bool.and_eq_true, beq_iff_eq] at hCond; exact hCond.1.2
                  have hCGuard : c = false ∨ pushedVals.length ≤ d := by
                    simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hCond
                    exact hCond.2
                  obtain ⟨va, hBindA, hShA, hMatchA⟩ := hInv.tBind a ty ht
                  have hGetSm : sm[d]? = some (some a) := (depth?_some_getElem? hd).2
                  have hValAtD : stk.stack[d]? = some va := by
                    have hSlot := hInv.stkInv.slotEq d a hGetSm
                    rw [hTagBind] at hSlot
                    rw [hSlot, hBindA]
                  have hResA : anf.resolveRef a = some va := by
                    unfold ANF.Eval.State.resolveRef; rw [hShA]; simp [hBindA]
                  obtain ⟨hRun1, _, hSInv1⟩ :=
                    runOps_bringToTop_stateful c hInv.stkInv hd hValAtD hTagBind
                  let stk1 : StackState :=
                    { stk with stack := va :: (if c then stk.stack.eraseIdx d else stk.stack) }
                  let outerVals1 : List Value :=
                    if c then outerVals.eraseIdx (d - pushedVals.length) else outerVals
                  have hStk1 : stk1.stack = (va :: pushedVals) ++ outerVals1 := by
                    rcases hCGuard with hCF | hLe
                    · simp [stk1, outerVals1, hCF, hStk]
                    · cases hc : c with
                      | false => simp [stk1, outerVals1, hc, hStk]
                      | true =>
                          simp only [stk1, outerVals1, hc, ↓reduceIte, hStk, List.cons_append]
                          congr 1
                          exact List.eraseIdx_append_of_length_le hLe outerVals
                  have hInv1 : SStateInv props cp γP γProp
                      (Lower.loadRefOperand sm a allArgs ci lu outerProt).2
                      (bringToTopSTags tags d c) untouched γB anf stk1 :=
                    sStateInv_of_stkInv hInv hSInv1 rfl
                  obtain ⟨valsR, outerVals', stk', hLenR, hMapR, hTypesR, hRunR, hStk', hAlt', hOut', hPr', hPre', hInvOut⟩ :=
                    sim_sArgsGeneral rest (va :: pushedVals) outerVals1
                      (Lower.loadRefOperand sm a allArgs ci lu outerProt).2
                      (bringToTopSTags tags d c) stk1 sm' tags' hStk1 hInv1 hChk
                  refine ⟨va :: valsR, outerVals', stk', by simp [hLenR], ?_, ?_, ?_, ?_, hAlt', hOut', hPr', hPre', ?_⟩
                  · simp only [List.map_cons, List.mapM_cons, ANF.Eval.lookupRef, hResA, hMapR,
                      Bind.bind, Except.bind, Pure.pure, Except.pure]
                  · intro i hi
                    cases i with
                    | zero => simpa using hMatchA
                    | succ j =>
                        simp only [List.length_cons] at hi
                        simpa using hTypesR j (by omega)
                  · simp only [List.map_cons, Lower.lowerArgsLive, Lower.loadRefOperand]
                    rw [Stack.Eval.runOps_append]
                    change (match runOps (Lower.bringToTop sm a c).1 stk with
                      | Except.error e => Except.error e
                      | Except.ok s' => runOps (Lower.lowerArgsLive ci lu outerProt allArgs
                          (Lower.bringToTop sm a c).2 (rest.map Prod.fst)).1 s') = _
                    rw [hRun1]; exact hRunR
                  · simpa [List.reverse_cons, List.append_assoc] using hStk'
                  · have hAdd : ((a, ty) :: rest).length + pushedVals.length =
                        rest.length + (va :: pushedVals).length := by simp; omega
                    rw [hAdd]; exact hInvOut

/-! ## 2. Stateful Crypto Builtin Checker & Soundness (`CryptoDispatch`) -/

/-- Decidable checker for all registered crypto builtins (`CryptoDispatch`,
covering BabyBear, legacy WOTS+, and subsequent crypto waves) in stateful methods. -/
def checkStatefulCrypto (idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (st : SCheckState) (bn func : String) (args : List String) :
    Option SCheckState :=
  match CryptoDispatch.cryptoBuiltinSig func with
  | none => none
  | some (argTys, retTy) =>
      if args.length != argTys.length then none
      else
        match checkSArgsGeneral idx lu outerProt args st.γB 0 (args.zip argTys) st.sm st.tags with
        | none => none
        | some (sm1, t1) =>
            some { st with
              sm := (sm1.popN args.length).push bn
              tags := .bind :: maskBindTags (sm1.popN args.length) (t1.drop args.length) bn
              γB := (bn, retTy) :: st.γB }

theorem lowerStateful_sm_struct_crypto
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    {st st' : SCheckState} {bn func : String} {args : List String}
    (hChk : checkStatefulCrypto idx lu outerProt st bn func args = some st') :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt
      st.localBindings constInts st.sm bn (.call func args) [] insideBranch arrayElems
    res.2.1 = st'.sm ∧ res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS := by
  unfold checkStatefulCrypto at hChk
  cases hCD : CryptoDispatch.cryptoBuiltinSig func with
  | none => rw [hCD] at hChk; cases hChk
  | some sig =>
      rcases sig with ⟨argTys, retTy⟩
      rw [hCD] at hChk; dsimp only at hChk
      cases hLenB : (args.length != argTys.length) with
      | true => rw [hLenB] at hChk; simp at hChk
      | false =>
          have hLenEq : args.length = argTys.length := by simpa [bne_eq_false_iff_eq] using hLenB
          rw [hLenB] at hChk
          simp only [Bool.false_eq_true, ↓reduceIte] at hChk
          cases hArgs : checkSArgsGeneral idx lu outerProt args st.γB 0 (args.zip argTys) st.sm st.tags with
          | none => rw [hArgs] at hChk; cases hChk
          | some p =>
              rcases p with ⟨sm1, t1⟩
              rw [hArgs] at hChk
              simp only [Option.some.injEq] at hChk; subst hChk
              obtain ⟨hSmArgs, hNoArgs⟩ := checkSArgsGeneral_sm_noFlat 0 (args.zip argTys) st.sm st.tags sm1 t1 hArgs
              have hZipFst : (args.zip argTys).map Prod.fst = args :=
                List.map_fst_zip (Nat.le_of_eq hLenEq)
              rw [hZipFst] at hSmArgs hNoArgs
              rw [CryptoDispatch.lowerValueP_call_crypto _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hCD hLenEq]
              refine ⟨by dsimp only; rw [hSmArgs], rfl,
                (Lower.lowerArgsLive idx lu outerProt args st.sm args).1 ++ CryptoDispatch.cryptoBuiltinBody func, ?_⟩
              apply structureFlatIfs_of_noFlatIfTokens
              rw [noFlatIfTokens_append, hNoArgs, CryptoDispatch.noFlatIfTokens_cryptoBuiltinBody hCD]; rfl

theorem sim_statefulBinding_crypto
    (progMethods : List ANFMethod) (props : List ANFProperty) (usesCode : Bool)
    (cp : ByteArray) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    {st st' : SCheckState} {bn func : String} {args : List String}
    {anf : ANF.Eval.State} {stk : StackState}
    (hChk : checkStatefulCrypto idx lu outerProt st bn func args = some st')
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk) :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt
      st.localBindings constInts st.sm bn (.call func args) [] insideBranch arrayElems
    res.2.1 = st'.sm ∧ res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
    SimResultS props cp γP st'
      (do let (val, s1) ← ANF.Eval.evalValuePS props usesCode cp progMethods anf (.call func args)
          .ok (s1.addBinding bn val))
      (runOps opsS stk) := by
  unfold checkStatefulCrypto at hChk
  cases hCD : CryptoDispatch.cryptoBuiltinSig func with
  | none => rw [hCD] at hChk; cases hChk
  | some sig =>
      rcases sig with ⟨argTys, retTy⟩
      rw [hCD] at hChk; dsimp only at hChk
      cases hLenB : (args.length != argTys.length) with
      | true => rw [hLenB] at hChk; simp at hChk
      | false =>
          have hLenEq : args.length = argTys.length := by simpa [bne_eq_false_iff_eq] using hLenB
          rw [hLenB] at hChk
          simp only [Bool.false_eq_true, ↓reduceIte] at hChk
          cases hArgs : checkSArgsGeneral idx lu outerProt args st.γB 0 (args.zip argTys) st.sm st.tags with
          | none => rw [hArgs] at hChk; cases hChk
          | some p =>
              rcases p with ⟨sm1, t1⟩
              rw [hArgs] at hChk
              simp only [Option.some.injEq] at hChk; subst hChk
              obtain ⟨hSmArgs, hNoArgs⟩ := checkSArgsGeneral_sm_noFlat 0 (args.zip argTys) st.sm st.tags sm1 t1 hArgs
              obtain ⟨argVals, tail, stk1, hLenVals, hMapVals, hTypesVals, hRunArgs, hStk1, _, _, _, _, hInvTail⟩ :=
                sim_sArgsGeneral (args.zip argTys) [] stk.stack st.sm st.tags stk sm1 t1 rfl hInv hArgs
              have hZipFst : (args.zip argTys).map Prod.fst = args :=
                List.map_fst_zip (Nat.le_of_eq hLenEq)
              have hZipSnd : (args.zip argTys).map Prod.snd = argTys :=
                List.map_snd_zip (Nat.le_of_eq hLenEq.symm)
              rw [hZipFst] at hSmArgs hNoArgs hMapVals hRunArgs
              rw [hZipSnd] at hTypesVals
              simp only [List.length_zip, hLenEq, Nat.min_self, List.length_nil, Nat.add_zero, List.append_nil] at hLenVals hStk1 hInvTail
              have hNoAll : noFlatIfTokens
                  ((Lower.lowerArgsLive idx lu outerProt args st.sm args).1 ++ CryptoDispatch.cryptoBuiltinBody func) = true := by
                rw [noFlatIfTokens_append, hNoArgs, CryptoDispatch.noFlatIfTokens_cryptoBuiltinBody hCD]; rfl
              rw [CryptoDispatch.lowerValueP_call_crypto _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hCD hLenEq]
              refine ⟨by dsimp only; rw [hSmArgs], rfl,
                (Lower.lowerArgsLive idx lu outerProt args st.sm args).1 ++ CryptoDispatch.cryptoBuiltinBody func,
                structureFlatIfs_of_noFlatIfTokens hNoAll, ?_⟩
              rw [evalValuePS_call_helper]
              have hCBS : ANF.Eval.callBuiltinStateful? cp func argVals anf.txCtx (props.any (fun p => !p.readonly)) =
                  ANF.Eval.callBuiltin? func argVals ByteArray.empty := by
                rw [ANF.Eval.callBuiltinStateful?_of_not_override (CryptoDispatch.isStatefulBuiltinOverride_false_crypto hCD)]
                have h1 : func ≠ "checkSig" := by intro h; subst h; cases hCD
                have h2 : func ≠ "checkMultiSig" := by intro h; subst h; cases hCD
                have h3 : func ≠ "checkPreimage" := by intro h; subst h; cases hCD
                unfold ANF.Eval.callBuiltin?
                split <;> first | rfl | exact absurd rfl h1 | exact absurd rfl h2 | exact absurd rfl h3
              have hBody := CryptoDispatch.runOps_cryptoBuiltinBody_sim hCD hLenVals hTypesVals
                (s0 := stk1) (rest := tail) hStk1
              rcases hBody with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
              · left
                refine ⟨anf.addBinding bn vRes, { stk1 with stack := vRes :: tail }, ?_, ?_, ?_⟩
                · simp [hMapVals, hCBS, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                · rw [Stack.Eval.runOps_append, hRunArgs]; exact hStkB
                · rw [hLenEq]; exact sStateInv_push_bind hInvTail bn vRes retTy hMatchRes
              · right
                refine ⟨e1, e2, ?_, ?_⟩
                · simp [hMapVals, hCBS, hAnfErr, Bind.bind, Except.bind]
                · rw [Stack.Eval.runOps_append, hRunArgs]; exact hStkErr

/-! ## 3. Stateful Merkle Proof Checker & Soundness (`merkleRootSha256` / `merkleRootHash256`) -/

private theorem noFlatIfTokens_mLevel (i : Nat) (hashOp : String)
    (hH : hashOp = "OP_SHA256" ∨ hashOp = "OP_HASH256") :
    noFlatIfTokens (Stack.Merkle.mLevel i hashOp) = true := by
  have hShift : noFlatIfTokens (Stack.Merkle.mShiftBits i) = true := by
    unfold Stack.Merkle.mShiftBits
    split <;> simp [Stack.Merkle.mPushI, Stack.Merkle.mOpc, noFlatIfTokens]
  rcases hH with rfl | rfl <;>
    simp [Stack.Merkle.mLevel, Stack.Merkle.mPushI, Stack.Merkle.mOpc,
      noFlatIfTokens_append, hShift, noFlatIfTokens]

private theorem noFlatIfTokens_mAllLevelsAux (hashOp : String)
    (hH : hashOp = "OP_SHA256" ∨ hashOp = "OP_HASH256") :
    ∀ (rem i : Nat), noFlatIfTokens (Stack.Merkle.mAllLevelsAux hashOp i rem) = true
  | 0, _ => by simp [Stack.Merkle.mAllLevelsAux, noFlatIfTokens]
  | n + 1, i => by
      simp only [Stack.Merkle.mAllLevelsAux, noFlatIfTokens_append,
        noFlatIfTokens_mLevel i hashOp hH, noFlatIfTokens_mAllLevelsAux hashOp hH n (i + 1)]; rfl

theorem noFlatIfTokens_merkleRootSha256Ops (d : Nat) :
    noFlatIfTokens (Stack.Merkle.merkleRootSha256Ops d) = true := by
  simp only [Stack.Merkle.merkleRootSha256Ops, Stack.Merkle.merkleIndexBound,
    Stack.Merkle.merkleProofEmptyCheck, Stack.Merkle.mAllLevels,
    noFlatIfTokens_append, noFlatIfTokens_mAllLevelsAux "OP_SHA256" (Or.inl rfl)]
  simp [Stack.Merkle.mPushI, Stack.Merkle.mOpc, noFlatIfTokens]

theorem noFlatIfTokens_merkleRootHash256Ops (d : Nat) :
    noFlatIfTokens (Stack.Merkle.merkleRootHash256Ops d) = true := by
  simp only [Stack.Merkle.merkleRootHash256Ops, Stack.Merkle.merkleIndexBound,
    Stack.Merkle.merkleProofEmptyCheck, Stack.Merkle.mAllLevels,
    noFlatIfTokens_append, noFlatIfTokens_mAllLevelsAux "OP_HASH256" (Or.inr rfl)]
  simp [Stack.Merkle.mPushI, Stack.Merkle.mOpc, noFlatIfTokens]

private theorem runOps_dropAtDepth_stateful {props : List ANFProperty} {cp : ByteArray}
    {γP γProp : List (String × ValType)} {sm : StackMap} {tags : List STag}
    {untouched : List String} {γB : List (String × ValType)}
    {anf : ANF.Eval.State} {stk : StackState} {nm : String} {d : Nat}
    (hInv : SStateInv props cp γP γProp sm tags untouched γB anf stk)
    (hd : sm.depth? nm = some d) :
    runOps ((Lower.bringToTop sm nm true).1 ++ [StackOp.drop]) stk =
      .ok { stk with stack := stk.stack.eraseIdx d } ∧
    SStateInv props cp γP γProp ((Lower.bringToTop sm nm true).2.popN 1)
      (tags.eraseIdx d) untouched γB anf { stk with stack := stk.stack.eraseIdx d } := by
  have ⟨hLt, _⟩ := depth?_some_getElem? hd
  have hLtStk : d < stk.stack.length := by rw [hInv.stkInv.lenEq]; exact hLt
  have hLtTags : d < tags.length := by rw [hInv.stkInv.tagsLenEq]; exact hLt
  obtain ⟨v, hVal⟩ : ∃ v, stk.stack[d]? = some v := ⟨stk.stack[d], List.getElem?_eq_getElem hLtStk⟩
  obtain ⟨tg, hTag⟩ : ∃ tg, tags[d]? = some tg := ⟨tags[d], List.getElem?_eq_getElem hLtTags⟩
  obtain ⟨hRunTop, _, hSInvTop⟩ := runOps_bringToTop_stateful true hInv.stkInv hd hVal hTag
  have hPop := statefulInv_popN hSInvTop 1
  simp only [bringToTopSTags, hTag, ↓reduceIte, List.drop_succ_cons, List.drop_zero] at hPop
  refine ⟨?_, sStateInv_of_stkInv hInv hPop rfl⟩
  rw [Stack.Eval.runOps_append, hRunTop]
  simp [runOps, Stack.Eval.stepNonIf, Stack.Eval.applyDrop]

/-- Decidable checker for `merkleRootSha256` / `merkleRootHash256` in stateful
methods when the compile-time depth binding `knownDepthRef = knownDepth` was
just established. -/
def checkStatefulMerkle (idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (st : SCheckState) (bn func : String) (args : List String)
    (knownDepthRef : String) (knownDepth : Int) :
    Option SCheckState :=
  if !(func == "merkleRootSha256" || func == "merkleRootHash256") then none
  else
    match args with
    | [leaf, proof, indexRef, depthArg] =>
        if depthArg != knownDepthRef then none
        else
          match Lower.constIntsLookup constInts depthArg with
          | some di =>
              if di == knownDepth && decide (1 ≤ di ∧ di ≤ 64) then
                let (smPostDepth, tagsPostDepth) :=
                  match st.sm.depth? depthArg with
                  | some dd => ((Lower.bringToTop st.sm depthArg true).2.popN 1, st.tags.eraseIdx dd)
                  | none => (st.sm, st.tags)
                let allArgs := [leaf, proof, indexRef, depthArg]
                match checkSArgsGeneral idx lu outerProt allArgs st.γB 0
                        [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)]
                        smPostDepth tagsPostDepth with
                | none => none
                | some (sm1, t1) =>
                    some { st with
                      sm := (sm1.popN 3).push bn
                      tags := .bind :: maskBindTags (sm1.popN 3) (t1.drop 3) bn
                      γB := (bn, .tBytes) :: st.γB }
              else none
          | none => none
    | _ => none

theorem lowerStateful_sm_struct_merkle
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    {st st' : SCheckState} {bn func : String} {args : List String}
    {knownDepthRef : String} {knownDepth : Int}
    (hChk : checkStatefulMerkle idx lu outerProt constInts st bn func args knownDepthRef knownDepth = some st') :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt
      st.localBindings constInts st.sm bn (.call func args) [] insideBranch arrayElems
    res.2.1 = st'.sm ∧ res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS := by
  unfold checkStatefulMerkle at hChk
  by_cases hMF : (func == "merkleRootSha256" || func == "merkleRootHash256") = true
  · simp only [hMF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
    have hFDisj : func = "merkleRootSha256" ∨ func = "merkleRootHash256" := by
      simpa [Bool.or_eq_true, beq_iff_eq] using hMF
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
                dsimp only at hChk
                cases hRef : (depthArg != knownDepthRef) with
                | true => rw [hRef] at hChk; simp at hChk
                | false =>
                    rw [hRef] at hChk
                    simp only [Bool.false_eq_true, ↓reduceIte] at hChk
                    cases hCI : Lower.constIntsLookup constInts depthArg with
                    | none => rw [hCI] at hChk; cases hChk
                    | some di =>
                        rw [hCI] at hChk; dsimp only at hChk
                        cases hRng : (di == knownDepth && decide (1 ≤ di ∧ di ≤ 64)) with
                        | false => rw [hRng] at hChk; simp at hChk
                        | true =>
                            rw [hRng] at hChk
                            simp only [↓reduceIte] at hChk
                            have hNotOut : ¬ (di < 1 ∨ di > 64) := by
                              simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hRng
                              omega
                            let pDepth :=
                              match st.sm.depth? depthArg with
                              | some dd => ((Lower.bringToTop st.sm depthArg true).2.popN 1, st.tags.eraseIdx dd)
                              | none => (st.sm, st.tags)
                            cases hArgs : checkSArgsGeneral idx lu outerProt [leaf, proof, indexRef, depthArg]
                                st.γB 0 [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)] pDepth.1 pDepth.2 with
                            | none => simp [pDepth, hArgs] at hChk
                            | some pA =>
                                rcases pA with ⟨sm1, t1⟩
                                simp only [pDepth, hArgs, Option.some.injEq] at hChk; subst hChk
                                obtain ⟨hSmArgs, hNoArgs⟩ := checkSArgsGeneral_sm_noFlat 0
                                  [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)] pDepth.1 pDepth.2 sm1 t1 hArgs
                                simp only [List.map_cons, List.map_nil, Lower.lowerArgsLive] at hSmArgs hNoArgs
                                rw [lowerValueP_call_merkleRoot _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ di _ _ _ hFDisj hCI hNotOut]
                                have hBodyNo : noFlatIfTokens
                                    (if func = "merkleRootSha256" then Stack.Merkle.merkleRootSha256Ops di.toNat
                                     else Stack.Merkle.merkleRootHash256Ops di.toNat) = true := by
                                  split
                                  · exact noFlatIfTokens_merkleRootSha256Ops di.toNat
                                  · exact noFlatIfTokens_merkleRootHash256Ops di.toNat
                                cases hD : st.sm.depth? depthArg with
                                | none =>
                                    simp only [pDepth, hD] at hSmArgs ⊢
                                    refine ⟨by rw [hSmArgs], trivial, _, structureFlatIfs_of_noFlatIfTokens ?_⟩
                                    simp [noFlatIfTokens_append, noFlatIfTokens_loadRefOperand, hBodyNo]
                                | some dd =>
                                    simp only [pDepth, hD] at hSmArgs ⊢
                                    refine ⟨by rw [hSmArgs], trivial, _, structureFlatIfs_of_noFlatIfTokens ?_⟩
                                    simp [noFlatIfTokens_append, noFlatIfTokens_bringToTop, noFlatIfTokens,
                                      noFlatIfTokens_loadRefOperand, hBodyNo]
  · simp only [hMF, Bool.not_false, ↓reduceIte] at hChk; cases hChk

theorem sim_statefulBinding_merkle
    (progMethods : List ANFMethod) (props : List ANFProperty) (usesCode : Bool)
    (cp : ByteArray) (γP : List (String × ValType))
    (budget idx : Nat) (lu : List (String × Nat))
    (outerProt : List String) (constInts : List (String × Int))
    (insideBranch : Bool) (arrayElems : List (String × List String))
    {st st' : SCheckState} {bn func : String} {args : List String}
    {knownDepthRef : String} {knownDepth : Int}
    {anf : ANF.Eval.State} {stk : StackState}
    (hDepthRes : anf.resolveRef knownDepthRef = some (.vBigint knownDepth))
    (hChk : checkStatefulMerkle idx lu outerProt constInts st bn func args knownDepthRef knownDepth = some st')
    (hInv : SStateInv props cp γP st.γProp st.sm st.tags st.untouched st.γB anf stk) :
    let res := Lower.lowerValueP progMethods props budget idx lu outerProt
      st.localBindings constInts st.sm bn (.call func args) [] insideBranch arrayElems
    res.2.1 = st'.sm ∧ res.2.2 = st'.localBindings ∧
    ∃ opsS, structureFlatIfs res.1 = some opsS ∧
    SimResultS props cp γP st'
      (do let (val, s1) ← ANF.Eval.evalValuePS props usesCode cp progMethods anf (.call func args)
          .ok (s1.addBinding bn val))
      (runOps opsS stk) := by
  unfold checkStatefulMerkle at hChk
  by_cases hMF : (func == "merkleRootSha256" || func == "merkleRootHash256") = true
  · simp only [hMF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
    have hFDisj : func = "merkleRootSha256" ∨ func = "merkleRootHash256" := by
      simpa [Bool.or_eq_true, beq_iff_eq] using hMF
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
                dsimp only at hChk
                cases hRef : (depthArg != knownDepthRef) with
                | true => rw [hRef] at hChk; simp at hChk
                | false =>
                    have hDepthEq : depthArg = knownDepthRef := by simpa [bne_eq_false_iff_eq] using hRef
                    subst hDepthEq
                    rw [hRef] at hChk
                    simp only [Bool.false_eq_true, ↓reduceIte] at hChk
                    cases hCI : Lower.constIntsLookup constInts depthArg with
                    | none => rw [hCI] at hChk; cases hChk
                    | some di =>
                        rw [hCI] at hChk; dsimp only at hChk
                        cases hRng : (di == knownDepth && decide (1 ≤ di ∧ di ≤ 64)) with
                        | false => rw [hRng] at hChk; simp at hChk
                        | true =>
                            rw [hRng] at hChk
                            simp only [↓reduceIte] at hChk
                            have ⟨hDiEq, hDiLo, hDiHi⟩ : di = knownDepth ∧ 1 ≤ di ∧ di ≤ 64 := by
                              simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hRng
                              exact ⟨hRng.1, hRng.2.1, hRng.2.2⟩
                            subst hDiEq
                            have hNotOut : ¬ (di < 1 ∨ di > 64) := by omega
                            let pDepth :=
                              match st.sm.depth? depthArg with
                              | some dd => ((Lower.bringToTop st.sm depthArg true).2.popN 1, st.tags.eraseIdx dd)
                              | none => (st.sm, st.tags)
                            let dOps : List StackOp :=
                              match st.sm.depth? depthArg with
                              | some _ => (Lower.bringToTop st.sm depthArg true).1 ++ [StackOp.drop]
                              | none => []
                            have hDropStep :
                                ∃ stkPost,
                                  runOps dOps stk = .ok stkPost ∧
                                  SStateInv props cp γP st.γProp pDepth.1 pDepth.2 st.untouched st.γB anf stkPost ∧
                                  noFlatIfTokens dOps = true := by
                              cases hD : st.sm.depth? depthArg with
                              | none =>
                                  exact ⟨stk, by simp [dOps, hD, Stack.Eval.runOps_nil],
                                    by simpa [pDepth, hD] using hInv, by simp [dOps, hD, noFlatIfTokens]⟩
                              | some dd =>
                                  obtain ⟨hRD, hInvD⟩ := runOps_dropAtDepth_stateful hInv hD
                                  refine ⟨{ stk with stack := stk.stack.eraseIdx dd },
                                    by simpa [dOps, hD] using hRD,
                                    by simpa [pDepth, hD] using hInvD, ?_⟩
                                  simp [dOps, hD, noFlatIfTokens_append, noFlatIfTokens_bringToTop, noFlatIfTokens]
                            obtain ⟨stkPost, hRunDrop, hInvPost, hNoDrop⟩ := hDropStep
                            cases hArgs : checkSArgsGeneral idx lu outerProt [leaf, proof, indexRef, depthArg]
                                st.γB 0 [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)] pDepth.1 pDepth.2 with
                            | none => simp [pDepth, hArgs] at hChk
                            | some pA =>
                                rcases pA with ⟨sm1, t1⟩
                                simp only [pDepth, hArgs, Option.some.injEq] at hChk; subst hChk
                                obtain ⟨hSmArgs, hNoArgs⟩ := checkSArgsGeneral_sm_noFlat 0
                                  [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)] pDepth.1 pDepth.2 sm1 t1 hArgs
                                obtain ⟨argVals, tail, stk1, hLenVals, hMapVals, hTypesVals, hRunArgs, hStk1, _, _, _, _, hInvTail⟩ :=
                                  sim_sArgsGeneral [(leaf, .tBytes), (proof, .tBytes), (indexRef, .tInt)]
                                    [] stkPost.stack pDepth.1 pDepth.2 stkPost sm1 t1 rfl hInvPost hArgs
                                rcases argVals with _ | ⟨vLeaf, _ | ⟨vProof, _ | ⟨vIdx, _ | _⟩⟩⟩ <;> try (simp at hLenVals)
                                have hTL : valMatchesType vLeaf .tBytes := hTypesVals 0 (by simp)
                                have hTP : valMatchesType vProof .tBytes := hTypesVals 1 (by simp)
                                have hTI : valMatchesType vIdx .tInt := hTypesVals 2 (by simp)
                                rcases vLeaf with _ | _ | bLeaf | _ | _ <;> try exact False.elim hTL
                                rcases vProof with _ | _ | bProof | _ | _ <;> try exact False.elim hTP
                                rcases vIdx with iIdx | _ | _ | _ | _ <;> try exact False.elim hTI
                                simp only [List.map_cons, List.map_nil, Lower.lowerArgsLive, List.reverse_cons,
                                  List.reverse_nil, List.nil_append, List.cons_append, List.append_nil,
                                  List.length_cons, List.length_nil, Nat.add_zero] at hSmArgs hNoArgs hMapVals hRunArgs hStk1 hInvTail
                                have hMap4 : [leaf, proof, indexRef, depthArg].mapM (ANF.Eval.lookupRef anf) =
                                    .ok [.vBytes bLeaf, .vBytes bProof, .vBigint iIdx, .vBigint di] := by
                                  have hResTri : anf.resolveRef leaf = some (.vBytes bLeaf) ∧
                                      anf.resolveRef proof = some (.vBytes bProof) ∧
                                      anf.resolveRef indexRef = some (.vBigint iIdx) := by
                                    simp only [List.mapM_cons, List.mapM_nil, ANF.Eval.lookupRef,
                                      Bind.bind, Except.bind, Pure.pure, Except.pure] at hMapVals
                                    cases h1 : anf.resolveRef leaf with
                                    | none => simp [h1] at hMapVals
                                    | some x1 =>
                                      cases h2 : anf.resolveRef proof with
                                      | none => simp [h1, h2] at hMapVals
                                      | some x2 =>
                                        cases h3 : anf.resolveRef indexRef with
                                        | none => simp [h1, h2, h3] at hMapVals
                                        | some x3 =>
                                            simp [h1, h2, h3] at hMapVals
                                            obtain ⟨rfl, rfl, rfl⟩ := hMapVals
                                            exact ⟨rfl, rfl, rfl⟩
                                  simp [List.mapM_cons, List.mapM_nil, ANF.Eval.lookupRef,
                                    hResTri.1, hResTri.2.1, hResTri.2.2, hDepthRes,
                                    Bind.bind, Except.bind, Pure.pure, Except.pure]
                                have hBodyNo : noFlatIfTokens
                                    (if func = "merkleRootSha256" then Stack.Merkle.merkleRootSha256Ops di.toNat
                                     else Stack.Merkle.merkleRootHash256Ops di.toNat) = true := by
                                  split
                                  · exact noFlatIfTokens_merkleRootSha256Ops di.toNat
                                  · exact noFlatIfTokens_merkleRootHash256Ops di.toNat
                                rw [lowerValueP_call_merkleRoot _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ di _ _ _ hFDisj hCI hNotOut]
                                dsimp only
                                suffices hMain : ∀ (dO : List StackOp) (smP : StackMap),
                                    dO = dOps → smP = pDepth.1 →
                                    ((Lower.loadRefOperand
                                        (Lower.loadRefOperand
                                          (Lower.loadRefOperand smP leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).2
                                          proof [leaf, proof, indexRef, depthArg] idx lu outerProt).2
                                        indexRef [leaf, proof, indexRef, depthArg] idx lu outerProt).2.popN 3).push bn = (sm1.popN 3).push bn ∧
                                    st.localBindings = st.localBindings ∧
                                    ∃ opsS,
                                      structureFlatIfs (dO ++
                                        (Lower.loadRefOperand smP leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).1 ++
                                        (Lower.loadRefOperand (Lower.loadRefOperand smP leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).2 proof [leaf, proof, indexRef, depthArg] idx lu outerProt).1 ++
                                        (Lower.loadRefOperand (Lower.loadRefOperand (Lower.loadRefOperand smP leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).2 proof [leaf, proof, indexRef, depthArg] idx lu outerProt).2 indexRef [leaf, proof, indexRef, depthArg] idx lu outerProt).1 ++
                                        (if func = "merkleRootSha256" then Stack.Merkle.merkleRootSha256Ops di.toNat
                                         else Stack.Merkle.merkleRootHash256Ops di.toNat)) = some opsS ∧
                                      SimResultS props cp γP
                                        { sm := (sm1.popN 3).push bn
                                          tags := .bind :: maskBindTags (sm1.popN 3) (t1.drop 3) bn
                                          untouched := st.untouched
                                          γB := (bn, .tBytes) :: st.γB
                                          γProp := st.γProp
                                          localBindings := st.localBindings }
                                        (do let (val, s1) ← ANF.Eval.evalValuePS props usesCode cp progMethods anf (.call func [leaf, proof, indexRef, depthArg])
                                            .ok (s1.addBinding bn val))
                                        (runOps opsS stk) from
                                  hMain _ _ (by cases hD : st.sm.depth? depthArg <;> simp [dOps, hD])
                                            (by cases hD : st.sm.depth? depthArg <;> simp [pDepth, hD])
                                rintro _ _ rfl rfl
                                have hNoFull : noFlatIfTokens
                                    (dOps ++
                                      (Lower.loadRefOperand pDepth.1 leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).1 ++
                                      (Lower.loadRefOperand (Lower.loadRefOperand pDepth.1 leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).2 proof [leaf, proof, indexRef, depthArg] idx lu outerProt).1 ++
                                      (Lower.loadRefOperand (Lower.loadRefOperand (Lower.loadRefOperand pDepth.1 leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).2 proof [leaf, proof, indexRef, depthArg] idx lu outerProt).2 indexRef [leaf, proof, indexRef, depthArg] idx lu outerProt).1 ++
                                      (if func = "merkleRootSha256" then Stack.Merkle.merkleRootSha256Ops di.toNat
                                       else Stack.Merkle.merkleRootHash256Ops di.toNat)) = true := by
                                  simp [noFlatIfTokens_append, hNoDrop, hBodyNo, noFlatIfTokens_loadRefOperand]
                                refine ⟨by rw [hSmArgs], rfl, _, structureFlatIfs_of_noFlatIfTokens hNoFull, ?_⟩
                                rw [evalValuePS_call_helper]
                                have hCBS : ANF.Eval.callBuiltinStateful? cp func
                                    [.vBytes bLeaf, .vBytes bProof, .vBigint iIdx, .vBigint di] anf.txCtx (props.any (fun p => !p.readonly)) =
                                    ANF.Eval.callBuiltin? func
                                    [.vBytes bLeaf, .vBytes bProof, .vBigint iIdx, .vBigint di] ByteArray.empty := by
                                  rw [ANF.Eval.callBuiltinStateful?_of_not_override (by rcases hFDisj with rfl | rfl <;> decide +kernel)]
                                  rcases hFDisj with rfl | rfl <;> rfl
                                have hRunPrefix :
                                    runOps (dOps ++
                                      (Lower.loadRefOperand pDepth.1 leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).1 ++
                                      (Lower.loadRefOperand (Lower.loadRefOperand pDepth.1 leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).2 proof [leaf, proof, indexRef, depthArg] idx lu outerProt).1 ++
                                      (Lower.loadRefOperand (Lower.loadRefOperand (Lower.loadRefOperand pDepth.1 leaf [leaf, proof, indexRef, depthArg] idx lu outerProt).2 proof [leaf, proof, indexRef, depthArg] idx lu outerProt).2 indexRef [leaf, proof, indexRef, depthArg] idx lu outerProt).1) stk =
                                    .ok stk1 := by
                                  simp only [List.append_assoc]
                                  rw [Stack.Eval.runOps_append, hRunDrop]
                                  simpa [List.append_assoc] using hRunArgs
                                have hRunBody := runOps_merkleRootOps_body func hFDisj bLeaf bProof iIdx di (by omega) stk1 tail hStk1
                                rcases hRunBody with ⟨vRes, hAnfB, hStkB, hMatchRes⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                · left
                                  refine ⟨anf.addBinding bn vRes, { stk1 with stack := vRes :: tail }, ?_, ?_, ?_⟩
                                  · simp [hMap4, hCBS, hAnfB, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                  · rw [Stack.Eval.runOps_append, hRunPrefix]; exact hStkB
                                  · exact sStateInv_push_bind hInvTail bn vRes .tBytes hMatchRes
                                · right
                                  refine ⟨e1, e2, ?_, ?_⟩
                                  · simp [hMap4, hCBS, hAnfErr, Bind.bind, Except.bind]
                                  · rw [Stack.Eval.runOps_append, hRunPrefix]; exact hStkErr
  · simp only [hMF, Bool.not_false, ↓reduceIte] at hChk; cases hChk

end CompSim
end RunarVerification.Stack
