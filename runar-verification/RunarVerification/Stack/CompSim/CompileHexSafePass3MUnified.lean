/-
  RunarVerification/Stack/CompSim/CompileHexSafePass3MUnified.lean

  Wave 50: Complete Unified Full-Pipeline Capstones Composing:
  - **Pass 3 (Wave 46a):** Arbitrary-depth stateful private-helper typechecking
    (`StatefulPass3MethodsVerify.typecheckSContractStrictM` / `typecheckSMethodStrictM_sound`),
  - **Pass 4:** Verified stateful AST → ANF lowering (`lowerStatefulContract`),
  - **Pass 4.25:** Constant folding + dead-binding pruning (`foldConstantsAndPrune`),
  - **Pass 4.5 (Wave 49):** secp256k1 EC algebraic optimization (`optimizeEcProgram`)
    requiring ONLY the SINGLE remaining textbook hypothesis `Secp256k1GroupOrder`
    (`FIELD_P` prime, `CURVE_N` prime, AND `affineAdd` associativity are all unconditionally
    proven in Waves 49a–49b!),
  - **Pass 5/5.5/6 (Wave 48):** Complete active-pin `Pipeline.compileHexSafe`
    (`CompileHexSafeComplete`: ZERO `hNoPin`, ZERO `hNoGates`, ZERO `hNoHoist`,
    full BIP-62 `MINIMALDATA` + `CLEANSTACK` + `OP_PUSH_TX` low-S + invalid-selector rejection)!

  All headline theorems are `#audit_axioms`-gated (`native_decide in TCB: false`).
  Zero axioms, zero `sorry`, zero `partial def`, zero `native_decide`.
-/

import RunarVerification.Crypto.Secp256k1CurveMathProof
import RunarVerification.Frontend.StatefulPass3MethodsVerify
import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack
namespace CompSim
namespace CompileHexSafePass3MUnified

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.ConstantFold
open RunarVerification.ANF.EcOptimize
open RunarVerification.Crypto.Secp256k1GroupLaw
open RunarVerification.Crypto.Secp256k1CurveMathProof
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Frontend
open RunarVerification.Frontend.Pass3Verify
open RunarVerification.Frontend.StatefulPass3Verify
open RunarVerification.Frontend.StatefulPass3MethodsVerify
open RunarVerification.Script

/-! ## Helpers -/

private theorem lowerStatefulContract_public_filter_pm (c : SContractAST) :
    (lowerStatefulContract c).methods.filter (·.isPublic) =
    (c.methods.filter (·.isPublic)).map (lowerStatefulMethodOf c) := by
  unfold lowerStatefulContract
  have hGo : ∀ (ms : List SMethodAST),
      (ms.map (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods)).filter (·.isPublic) =
      (ms.filter (·.isPublic)).map (lowerStatefulMethodOf c) := by
    intro ms; induction ms with
    | nil => rfl
    | cons x xs ih =>
        simp only [List.map_cons, List.filter_cons]
        have hP : (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods x).isPublic = x.isPublic := rfl
        rw [hP]; cases x.isPublic <;> simp [ih, lowerStatefulMethodOf]
  exact hGo c.methods

private theorem stateful_props_bound_of_typed_pm (c : SContractAST) (initialAnf : ANF.Eval.State)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    ∀ p ∈ c.properties, (initialAnf.lookupProp p.name).isSome = true := by
  intro p hp
  have hLookupSome : ∀ (ps : List ANFProperty), p ∈ ps →
      ∃ τ, lookupTy (statefulPropsToTyCtx ps) p.name = some τ := by
    intro ps; induction ps with
    | nil => intro h; cases h
    | cons q qs ih =>
        intro h
        simp only [statefulPropsToTyCtx, List.map_cons, lookupTy, List.find?_cons]
        by_cases hEq : q.name = p.name
        · refine ⟨statefulPropBaseType q, ?_⟩
          simp [beq_iff_eq.mpr hEq]
        · simp only [beq_false_of_ne hEq]
          rcases List.mem_cons.mp h with rfl | hmem
          · exact absurd rfl hEq
          · exact ih hmem
  obtain ⟨τ, hτ⟩ := hLookupSome c.properties hp
  obtain ⟨v, hv, _⟩ := hTyProps p.name τ hτ
  simp [ANF.Eval.State.lookupProp, hv]

private theorem acceptAgreesClean_of_isSome_eq_pm {α β : Type}
    {r1 : EvalResult α} {r2 : EvalResult β} {rStk : EvalResult StackState}
    (hEq : r1.toOption.isSome = r2.toOption.isSome)
    (hAcc : acceptAgreesClean r2 rStk) :
    acceptAgreesClean r1 rStk := by
  unfold acceptAgreesClean at hAcc ⊢
  rw [hEq]; exact hAcc

/-! ## 1. Single-Method Stateful Complete Capstone (Pass 3M + `Secp256k1GroupOrder` + `CompileHexSafeComplete`) -/

/-- **Wave 50 Headline Theorem 1 (`pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_lowS`):**
End-to-end single-method stateful verification composing:
- Wave 46a arbitrary-depth stateful Pass 3 (`typecheckSContractStrictM`),
- Pass 4 stateful AST→ANF lowering (`lowerStatefulContract`),
- Pass 4.25 constant folding + dead-binding pruning (`foldConstantsAndPrune`),
- Pass 4.5 EC optimization (`optimizeEcProgram`) under ONLY `Secp256k1GroupOrder` (Wave 49!),
- Wave 48 complete active-pin `Pipeline.compileHexSafe` (`checkCompileHexCompleteStateful`:
  ZERO `hNoPin`, ZERO `hNoGates`, ZERO `hNoHoist`, BIP-62 `MINIMALDATA` + `CLEANSTACK` +
  `OP_PUSH_TX` low-S)! -/
theorem pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_lowS
    (c : SContractAST) (m : SMethodAST) (mOpt : ANFMethod) (hex : String)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hOrd : Secp256k1GroupOrder)
    (hNo : NoOpaque64State initialAnf)
    (hNoPreProp : c.properties.any (·.name == "txPreimage") = false)
    (hPass3M : typecheckSContractStrictM c = true)
    (hWF : checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hFoldSafe : checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hVer : checkCompileHexCompleteStateful
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = true)
    (hCompileHex : Pipeline.compileHexSafe
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = .ok hex)
    (hPubOpt : (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
      (·.isPublic) = [mOpt])
    (hSplit : splitStatefulBody mOpt.body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams m) = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) mOpt
      (methodUsesCodePart
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties mOpt)
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) mOpt initialStack)
    (hCodeLen : codePart.size =
      compileHexPinLen (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf
        (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))) = [sm] →
      peelParamGates (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) mOpt sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrictM c m = some Γl' ∧
      ∀ ret s', evalStatefulMethodASTFuel Lower.defaultInlineBudget c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties mOpt)
          codePart m initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) Γl' s') ∧
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (evalStatefulMethodAST c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties mOpt)
          codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hGL := secp256k1GroupLaw_of_groupOrder hOrd
  have hMem : m ∈ c.methods.filter (·.isPublic) := by rw [hPub]; simp
  have hMIn : m ∈ c.methods := (List.mem_filter.mp hMem).1
  have hPubM : m.isPublic = true := (List.mem_filter.mp hMem).2
  have hP3M : (typecheckSMethodStrictM c m Lower.defaultInlineBudget).isSome = true := by
    unfold typecheckSContractStrictM at hPass3M
    rw [hPub] at hPass3M; simpa using hPass3M
  cases hTC : typecheckSMethodStrictM c m Lower.defaultInlineBudget with
  | none => rw [hTC] at hP3M; cases hP3M
  | some Γl' =>
      let pAnf := lowerStatefulContract c
      let pFold := foldConstantsAndPrune pAnf
      let pOpt := optimizeEcProgram pFold
      have hPubAnf : pAnf.methods.filter (·.isPublic) = [lowerStatefulMethodOf c m] := by
        simp only [pAnf, lowerStatefulContract_public_filter_pm, hPub]; rfl
      obtain ⟨mFold, hPubFold, _, hParamsFold, _, hMFold⟩ :=
        foldConstantsAndPrune_single_public pAnf (lowerStatefulMethodOf c m) hFoldSafe hPubAnf
      obtain ⟨mOpt', hPubOpt', _, hParamsOpt, _, _, hEqEcPS⟩ :=
        evalBindingsP_optimizeEcProgram_single_public pFold mFold hGL hEcSafe hPubFold
      rw [hPubOpt] at hPubOpt'
      injection hPubOpt' with hMEq; subst mOpt'
      have hParamsAll : mOpt.params = effectiveStatefulParams m := by
        rw [hParamsOpt, hParamsFold]; rfl
      have hPropsOpt : pOpt.properties = c.properties := by
        rw [optimizeEcProgram_properties pFold hGL hEcSafe, foldConstantsAndPrune_properties pAnf]; rfl
      let uc := methodUsesCodePart pOpt.methods pOpt.properties mOpt
      obtain ⟨bytes, hHex, hMin, hAccOpt, hShape⟩ :=
        compileHexSafe_complete_stateful_acceptAgreesClean_lowS
          pOpt mOpt Γ0 codePart hex sp initialAnf initialStack
          hCompileHex hVer hPubOpt hSplit
          (by rw [hParamsAll]; exact hΓ0) hOracle hEntry hGates hCodeLen hPinTop
      have hPropsB := stateful_props_bound_of_typed_pm c initialAnf hTyProps
      have hAstToAnf := evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq
        c hWF m hMIn hPubM uc codePart initialAnf hPropsB
      have hAnfToFold := evalBindingsPS_foldConstantsAndPrune_isSome_eq
        c.properties uc codePart pAnf (lowerStatefulMethodOf c m) mFold initialAnf hFoldSafe hMFold
      have hFoldToOpt := hEqEcPS c.properties uc codePart initialAnf hNo
      have hAccOpt' : acceptAgreesClean
          (ANF.Eval.evalBindingsPS c.properties uc codePart pOpt.methods initialAnf mOpt.body)
          (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
        simpa only [uc, ← hPropsOpt] using hAccOpt
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckSMethodStrictM_sound c m Lower.defaultInlineBudget uc codePart Γl'
          initialAnf.params initialAnf.props initialAnf.outputs ret s'
          hNoPreProp hTC hTyParams hTyProps hEv⟩,
        bytes, hHex, hMin,
        acceptAgreesClean_of_isSome_eq_pm (by rw [hAstToAnf, hAnfToFold, hFoldToOpt]) hAccOpt',
        hShape⟩

/-! ## 2. Multi-Method Stateful Dispatch Complete Capstone (Pass 3M + `Secp256k1GroupOrder` + `CompileHexSafeComplete`) -/

/-- **Wave 50 Headline Theorem 2 (`pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_lowS`):**
End-to-end multi-method stateful dispatch (including hybrid stateful+stateless contracts!)
composing Wave 46a arbitrary-depth stateful Pass 3 (`typecheckSContractStrictM`) + Pass 4 +
Pass 4.25 + Pass 4.5 (`Secp256k1GroupOrder` ONLY!) + Wave 48 complete active-pin
`Pipeline.compileHexSafe` (`checkCompileHexCompleteStatefulDispatch`: ZERO `hNoPin`,
ZERO `hNoGates`, ZERO `hNoHoist`, `MINIMALDATA` + `CLEANSTACK` + invalid-selector rejection)! -/
theorem pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_lowS
    (c : SContractAST) (hex : String)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hOrd : Secp256k1GroupOrder)
    (hNo : NoOpaque64State initialAnf)
    (hNoPreProp : c.properties.any (·.name == "txPreimage") = false)
    (hPass3M : typecheckSContractStrictM c = true)
    (hWF : checkSContractASTWF c = true)
    (hFoldSafe : checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hVer : checkCompileHexCompleteStatefulDispatch
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = true)
    (hCompileHex : Pipeline.compileHexSafe
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = .ok hex)
    (hSplit : splitStatefulBody
      (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
        (·.isPublic))[sel]'(by
          have hGL := secp256k1GroupLaw_of_groupOrder hOrd
          rw [optimizeEcProgram_public_length _ hGL hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe,
              lowerStatefulContract_public_filter_pm, List.length_map]
          exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes?
      (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)) = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))
      (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
        (·.isPublic))[sel]'(by
          have hGL := secp256k1GroupLaw_of_groupOrder hOrd
          rw [optimizeEcProgram_public_length _ hGL hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe,
              lowerStatefulContract_public_filter_pm, List.length_map]
          exact hSel))
      (methodUsesCodePart
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
        (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
          (·.isPublic))[sel]'(by
            have hGL := secp256k1GroupLaw_of_groupOrder hOrd
            rw [optimizeEcProgram_public_length _ hGL hEcSafe,
                foldConstantsAndPrune_public_length _ hFoldSafe,
                lowerStatefulContract_public_filter_pm, List.length_map]
            exact hSel)))
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))
      (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
        (·.isPublic))[sel]'(by
          have hGL := secp256k1GroupLaw_of_groupOrder hOrd
          rw [optimizeEcProgram_public_length _ hGL hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe,
              lowerStatefulContract_public_filter_pm, List.length_map]
          exact hSel))
      initialStack)
    (hCodeLen : codePart.size =
      compileHexPinLen (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      (Emit.publicMethodsOf
        (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))))[sel]? = some sm →
      peelParamGates (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))
        (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
          (·.isPublic))[sel]'(by
            have hGL := secp256k1GroupLaw_of_groupOrder hOrd
            rw [optimizeEcProgram_public_length _ hGL hEcSafe,
                foldConstantsAndPrune_public_length _ hFoldSafe,
                lowerStatefulContract_public_filter_pm, List.length_map]
            exact hSel)) sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hTyParams : EnvTyped
      (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)))
      initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrictM c ((c.methods.filter (·.isPublic))[sel]'hSel) = some Γl' ∧
      ∀ ret s', evalStatefulMethodASTFuel Lower.defaultInlineBudget c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
            (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
              (·.isPublic))[sel]'(by
                have hGL := secp256k1GroupLaw_of_groupOrder hOrd
                rw [optimizeEcProgram_public_length _ hGL hEcSafe,
                    foldConstantsAndPrune_public_length _ hFoldSafe,
                    lowerStatefulContract_public_filter_pm, List.length_map]
                exact hSel)))
          codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState
          (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)))
          (statefulPropsToTyCtx c.properties) Γl' s') ∧
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (evalStatefulMethodAST c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
            (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
              (·.isPublic))[sel]'(by
                have hGL := secp256k1GroupLaw_of_groupOrder hOrd
                rw [optimizeEcProgram_public_length _ hGL hEcSafe,
                    foldConstantsAndPrune_public_length _ hFoldSafe,
                    lowerStatefulContract_public_filter_pm, List.length_map]
                exact hSel)))
          codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (c.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes
              { st with stack := .vBigint badSel :: st.stack }) = false) := by
  have hGL := secp256k1GroupLaw_of_groupOrder hOrd
  let m := (c.methods.filter (·.isPublic))[sel]'hSel
  have hMem : m ∈ c.methods.filter (·.isPublic) := List.getElem_mem hSel
  have hMIn : m ∈ c.methods := (List.mem_filter.mp hMem).1
  have hPubM : m.isPublic = true := (List.mem_filter.mp hMem).2
  have hP3M : (typecheckSMethodStrictM c m Lower.defaultInlineBudget).isSome = true := by
    unfold typecheckSContractStrictM at hPass3M
    simp only [Bool.and_eq_true, List.all_eq_true] at hPass3M
    exact hPass3M.2 m hMem
  cases hTC : typecheckSMethodStrictM c m Lower.defaultInlineBudget with
  | none => rw [hTC] at hP3M; cases hP3M
  | some Γl' =>
      let pAnf := lowerStatefulContract c
      let pFold := foldConstantsAndPrune pAnf
      let pOpt := optimizeEcProgram pFold
      have hSelAnf : sel < (pAnf.methods.filter (·.isPublic)).length := by
        simp only [pAnf, lowerStatefulContract_public_filter_pm, List.length_map]; exact hSel
      have hSelFold : sel < (pFold.methods.filter (·.isPublic)).length := by
        rw [foldConstantsAndPrune_public_length pAnf hFoldSafe]; exact hSelAnf
      have hSelOpt : sel < (pOpt.methods.filter (·.isPublic)).length := by
        rw [optimizeEcProgram_public_length pFold hGL hEcSafe]; exact hSelFold
      have hGetAnf : (pAnf.methods.filter (·.isPublic))[sel]'hSelAnf = lowerStatefulMethodOf c m := by
        simp only [pAnf, lowerStatefulContract_public_filter_pm, List.getElem_map, m]
      obtain ⟨_, hParamsFold, _, hMFold⟩ := foldConstantsAndPrune_public_getElem pAnf hFoldSafe sel hSelAnf
      obtain ⟨_, hParamsOpt, _, _, hEqEcPS⟩ :=
        evalBindingsP_optimizeEcProgram_public_getElem pFold hGL hEcSafe sel hSelFold
      have hParamsAll : ((pOpt.methods.filter (·.isPublic))[sel]'hSelOpt).params =
          effectiveStatefulParams m := by
        rw [hParamsOpt, hParamsFold, hGetAnf]; rfl
      have hPropsOpt : pOpt.properties = c.properties := by
        rw [optimizeEcProgram_properties pFold hGL hEcSafe, foldConstantsAndPrune_properties pAnf]; rfl
      have hLenEq : (pOpt.methods.filter (·.isPublic)).length = (c.methods.filter (·.isPublic)).length := by
        rw [optimizeEcProgram_public_length pFold hGL hEcSafe,
            foldConstantsAndPrune_public_length pAnf hFoldSafe,
            lowerStatefulContract_public_filter_pm, List.length_map]
      obtain ⟨bytes, hHex, hMin, hAccOpt, hShape, hBadSel⟩ :=
        compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS
          pOpt hex sel hSelOpt Γ0 codePart sp initialAnf initialStack
          hCompileHex hVer hSplit
          (by rw [hParamsAll]; exact hΓ0) hOracle hEntry hGates hCodeLen hPinTop
      let uc := methodUsesCodePart pOpt.methods pOpt.properties
        ((pOpt.methods.filter (·.isPublic))[sel]'hSelOpt)
      have hPropsB := stateful_props_bound_of_typed_pm c initialAnf hTyProps
      have hAstToAnf := evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq
        c hWF m hMIn hPubM uc codePart initialAnf hPropsB
      have hAnfToFold : (ANF.Eval.evalBindingsPS c.properties uc codePart pAnf.methods initialAnf
            (lowerStatefulMethodOf c m).body).toOption.isSome =
          (ANF.Eval.evalBindingsPS c.properties uc codePart pFold.methods initialAnf
            ((pFold.methods.filter (·.isPublic))[sel]'hSelFold).body).toOption.isSome := by
        rw [← hGetAnf]
        exact evalBindingsPS_foldConstantsAndPrune_isSome_eq
          c.properties uc codePart pAnf
          ((pAnf.methods.filter (·.isPublic))[sel]'hSelAnf)
          ((pFold.methods.filter (·.isPublic))[sel]'hSelFold)
          initialAnf hFoldSafe hMFold
      have hFoldToOpt := hEqEcPS c.properties uc codePart initialAnf hNo
      have hAccOpt' : acceptAgreesClean
          (ANF.Eval.evalBindingsPS c.properties uc codePart pOpt.methods initialAnf
            ((pOpt.methods.filter (·.isPublic))[sel]'hSelOpt).body)
          (Pipeline.Soundness.runParsedBytes bytes
            { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
        simpa only [uc, ← hPropsOpt] using hAccOpt
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckSMethodStrictM_sound c m Lower.defaultInlineBudget uc codePart Γl'
          initialAnf.params initialAnf.props initialAnf.outputs ret s'
          hNoPreProp hTC hTyParams hTyProps hEv⟩,
        bytes, hHex, hMin,
        acceptAgreesClean_of_isSome_eq_pm (by rw [hAstToAnf, hAnfToFold, hFoldToOpt]) hAccOpt',
        hShape, fun badSel hBad st => hBadSel badSel (by rw [hLenEq]; exact hBad) st⟩

/-! ## 3. Wave 53a Unconditional Zero-Hypothesis 7-Stage Capstones (ZERO `hOrd` / `hMath` / `hGL`!) -/

/-- **Wave 53a Unconditional Headline Theorem 1 (`pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_unconditional_lowS`):**
Completely eliminates the last residual textbook hypothesis (`Secp256k1GroupOrder`) using
Wave 53a's pure Lean 4 core proof `secp256k1GroupOrder` — ZERO EC hypotheses, ZERO `hNoPin`,
ZERO `hNoGates`, ZERO `hNoHoist`, ZERO compiler axioms, ZERO `native_decide`! -/
theorem pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_unconditional_lowS
    (c : SContractAST) (m : SMethodAST) (mOpt : ANFMethod) (hex : String)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hNo : NoOpaque64State initialAnf)
    (hNoPreProp : c.properties.any (·.name == "txPreimage") = false)
    (hPass3M : typecheckSContractStrictM c = true)
    (hWF : checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hFoldSafe : checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hVer : checkCompileHexCompleteStateful
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = true)
    (hCompileHex : Pipeline.compileHexSafe
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = .ok hex)
    (hPubOpt : (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
      (·.isPublic) = [mOpt])
    (hSplit : splitStatefulBody mOpt.body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams m) = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) mOpt
      (methodUsesCodePart
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties mOpt)
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) mOpt initialStack)
    (hCodeLen : codePart.size =
      compileHexPinLen (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf
        (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))) = [sm] →
      peelParamGates (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) mOpt sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrictM c m = some Γl' ∧
      ∀ ret s', evalStatefulMethodASTFuel Lower.defaultInlineBudget c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties mOpt)
          codePart m initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) Γl' s') ∧
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (evalStatefulMethodAST c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties mOpt)
          codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) :=
  pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_lowS
    c m mOpt hex Γ0 codePart sp initialAnf initialStack
    secp256k1GroupOrder hNo hNoPreProp hPass3M hWF hPub hFoldSafe hEcSafe hVer hCompileHex
    hPubOpt hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop hTyParams hTyProps

/-- **Wave 53a Unconditional Headline Theorem 2 (`pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_unconditional_lowS`):**
Multi-method stateful dispatch version with ZERO EC hypotheses (`secp256k1GroupOrder` discharged
unconditionally in Lean 4 core), ZERO `hNoPin`/`hNoGates`/`hNoHoist`, ZERO compiler axioms,
and ZERO `native_decide`! -/
theorem pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_unconditional_lowS
    (c : SContractAST) (hex : String)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hNo : NoOpaque64State initialAnf)
    (hNoPreProp : c.properties.any (·.name == "txPreimage") = false)
    (hPass3M : typecheckSContractStrictM c = true)
    (hWF : checkSContractASTWF c = true)
    (hFoldSafe : checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hVer : checkCompileHexCompleteStatefulDispatch
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = true)
    (hCompileHex : Pipeline.compileHexSafe
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = .ok hex)
    (hSplit : splitStatefulBody
      (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
        (·.isPublic))[sel]'(by
          rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe,
              lowerStatefulContract_public_filter_pm, List.length_map]
          exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes?
      (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)) = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))
      (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
        (·.isPublic))[sel]'(by
          rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe,
              lowerStatefulContract_public_filter_pm, List.length_map]
          exact hSel))
      (methodUsesCodePart
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
        (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
        (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
          (·.isPublic))[sel]'(by
            rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
                foldConstantsAndPrune_public_length _ hFoldSafe,
                lowerStatefulContract_public_filter_pm, List.length_map]
            exact hSel)))
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))
      (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
        (·.isPublic))[sel]'(by
          rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe,
              lowerStatefulContract_public_filter_pm, List.length_map]
          exact hSel))
      initialStack)
    (hCodeLen : codePart.size =
      compileHexPinLen (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      (Emit.publicMethodsOf
        (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))))[sel]? = some sm →
      peelParamGates (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))
        (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
          (·.isPublic))[sel]'(by
            rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
                foldConstantsAndPrune_public_length _ hFoldSafe,
                lowerStatefulContract_public_filter_pm, List.length_map]
            exact hSel)) sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hTyParams : EnvTyped
      (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)))
      initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrictM c ((c.methods.filter (·.isPublic))[sel]'hSel) = some Γl' ∧
      ∀ ret s', evalStatefulMethodASTFuel Lower.defaultInlineBudget c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
            (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
              (·.isPublic))[sel]'(by
                rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
                    foldConstantsAndPrune_public_length _ hFoldSafe,
                    lowerStatefulContract_public_filter_pm, List.length_map]
                exact hSel)))
          codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState
          (paramsToTyCtx (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)))
          (statefulPropsToTyCtx c.properties) Γl' s') ∧
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (evalStatefulMethodAST c
          (methodUsesCodePart
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods
            (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).properties
            (((optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter
              (·.isPublic))[sel]'(by
                rw [optimizeEcProgram_public_length _ secp256k1GroupLaw_unconditional hEcSafe,
                    foldConstantsAndPrune_public_length _ hFoldSafe,
                    lowerStatefulContract_public_filter_pm, List.length_map]
                exact hSel)))
          codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (c.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes
              { st with stack := .vBigint badSel :: st.stack }) = false) :=
  pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_lowS
    c hex sel hSel Γ0 codePart sp initialAnf initialStack
    secp256k1GroupOrder hNo hNoPreProp hPass3M hWF hFoldSafe hEcSafe hVer hCompileHex
    hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop hTyParams hTyProps

/-! ## 4. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_lowS
#audit_axioms pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_lowS
#audit_axioms pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_unconditional_lowS
#audit_axioms pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_unconditional_lowS

end CompileHexSafePass3MUnified
end CompSim
end RunarVerification.Stack
