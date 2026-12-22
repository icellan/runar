/-
  RunarVerification/Stack/CompSim/CompileHexSafeEcUnified.lean

  Wave 46b: Unified Full-Pipeline Pass 3 → Pass 4 → Pass 4.25 (ConstantFold) →
  Pass 4.5 (EcOptimize via textbook `Secp256k1CurveMath`) → Pass 5/5.5/6
  Full-Wrapper & Active-Pin `Pipeline.compileHexSafe` Capstones!

  Composes Wave 44a (`Secp256k1GroupLaw.secp256k1GroupLaw_of_curveMath`), Wave 44b
  (`CompileHexSafeActivePins.compileHexSafe_activePin_stateful_acceptAgreesClean_lowS`),
  Wave 41 (`CompileHexSafeFullWrappers`), and Wave 40 (`Pass3MethodsVerify`) into
  four zero-axiom, zero-`native_decide`, `#audit_axioms`-gated headline theorems:

  1. `pass3_to_compileHexSafe_foldOn_ecOpt_dispatch_fullWrapper`:
     Stateless multi-method dispatch Pass 3 (`typecheckContractStrictM`) → Pass 4 →
     Pass 4.25 → Pass 4.5 (`Secp256k1CurveMath`) → full-wrapper `compileHexSafe`
     (`MINIMALDATA` + `CLEANSTACK` + invalid-selector rejection, no `hNoGates`/`hNoHoist`).
  2. `pass3_to_compileHexSafe_foldOn_ecOpt_stateful_fullWrapper_lowS`:
     Single-method stateful Pass 3 (`typecheckSContractStrict`) → Pass 4 →
     Pass 4.25 → Pass 4.5 (`Secp256k1CurveMath`) → full-wrapper `compileHexSafe`
     (`OP_PUSH_TX` low-S + `MINIMALDATA` + `CLEANSTACK`).
  3. `pass3_to_compileHexSafe_foldOn_ecOpt_stateful_activePin_lowS`:
     THE ALL-IN-ONE STATEFUL CAPSTONE — Pass 3 → Pass 4 → Pass 4.25 → Pass 4.5
     (`Secp256k1CurveMath`) → active-pin `compileHexSafe` (ZERO `hNoPin`, ZERO `hNoGates`,
     ZERO `hNoHoist`, ZERO EC-implementation assumptions!).
  4. `compileHexSafe_foldOn_ecOpt_statefulDispatch_fullWrapper_lowS`:
     Multi-method stateful dispatch with Pass 4.25 + Pass 4.5 (`Secp256k1CurveMath`) →
     full-wrapper `compileHexSafe` (`OP_PUSH_TX` low-S + `MINIMALDATA` + `CLEANSTACK` +
     invalid-selector rejection).

  Zero axioms, zero `native_decide`, zero `sorry`, zero `partial def`.
-/

import RunarVerification.Crypto.Secp256k1GroupLaw
import RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers
import RunarVerification.Stack.CompSim.CompileHexSafeActivePins
import RunarVerification.Frontend.Pass3MethodsVerify
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack
namespace CompSim
namespace CompileHexSafeEcUnified

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.ConstantFold
open RunarVerification.ANF.EcOptimize
open RunarVerification.Crypto.Secp256k1GroupLaw
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Frontend
open RunarVerification.Frontend.Pass3Verify
open RunarVerification.Frontend.Pass3MethodsVerify
open RunarVerification.Frontend.StatefulPass3Verify
open RunarVerification.Script

/-! ## Helpers -/

private theorem lowerContract_public_filter_u (c : ContractAST) :
    (lowerContract c).methods.filter (·.isPublic) =
    (c.methods.filter (·.isPublic)).map lowerMethod := by
  unfold lowerContract
  have hGo : ∀ (ms : List MethodAST),
      (ms.map lowerMethod).filter (·.isPublic) =
      (ms.filter (·.isPublic)).map lowerMethod := by
    intro ms; induction ms with
    | nil => rfl
    | cons x xs ih =>
        simp only [List.map_cons, List.filter_cons]
        have hP : (lowerMethod x).isPublic = x.isPublic := rfl
        rw [hP]; cases x.isPublic <;> simp [ih]
  exact hGo c.methods

private theorem lowerStatefulContract_public_filter_u (c : SContractAST) :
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

private theorem stateful_props_bound_of_typed (c : SContractAST) (initialAnf : ANF.Eval.State)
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

private theorem acceptAgreesClean_of_isSome_eq {α β : Type}
    {r1 : EvalResult α} {r2 : EvalResult β} {rStk : EvalResult StackState}
    (hEq : r1.toOption.isSome = r2.toOption.isSome)
    (hAcc : acceptAgreesClean r2 rStk) :
    acceptAgreesClean r1 rStk := by
  unfold acceptAgreesClean at hAcc ⊢
  rw [hEq]; exact hAcc

/-! ## 1. Stateless Multi-Method Dispatch: Pass 3 → Pass 4 → Pass 4.25 → Pass 4.5 → `compileHexSafe` -/

/-- **Wave 46 Headline Theorem 1 (Stateless Multi-Method Dispatch Full Pipeline + Pass 4.5):**
From Pass-3 typechecked `ContractAST` (supporting all 80 builtins and arbitrary-depth
private helpers via `Pass3MethodsVerify.typecheckContractStrictM`) through Pass 4
(`lowerContract`), Pass 4.25 (`foldConstantsAndPrune`), Pass 4.5 (`optimizeEcProgram`
justified from pure textbook `Secp256k1CurveMath`), and Pass 5/5.5/6 full-wrapper
`Pipeline.compileHexSafe` (active W3/width gates, hoisted `OP_CODESEPARATOR`, R-010
prologue, BIP-62 `MINIMALDATA`, BIP-62 `CLEANSTACK`, and invalid-selector rejection)! -/
theorem pass3_to_compileHexSafe_foldOn_ecOpt_dispatch_fullWrapper
    (c : ContractAST) (hex : String)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hMath : Secp256k1CurveMath)
    (hPass3 : typecheckContractStrictM c = true)
    (hWF : checkContractASTWF c = true)
    (hNo : NoOpaque64State initialAnf)
    (hFoldSafe : checkFoldPruneSafeB (lowerContract c) = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune (lowerContract c)) = true)
    (hFullVer : checkCompileHexFullWrapperDispatch
      (optimizeEcProgram (foldConstantsAndPrune (lowerContract c))) = true)
    (hCompileHex : Pipeline.compileHexSafe
      (optimizeEcProgram (foldConstantsAndPrune (lowerContract c))) = .ok hex)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue
          (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerContract c)))))
        (Emit.emitFast
          (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerContract c)))))).toList = false)
    (hΓ0 : initialParamTypes? ((c.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch c.properties initialAnf)
    (hParams : ParamsBound (((c.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates (optimizeEcProgram (foldConstantsAndPrune (lowerContract c)))
      (((optimizeEcProgram (foldConstantsAndPrune (lowerContract c))).methods.filter (·.isPublic))[sel]'(by
        have hGL := secp256k1GroupLaw_of_curveMath hMath
        rw [optimizeEcProgram_public_length _ hGL hEcSafe,
            foldConstantsAndPrune_public_length _ hFoldSafe,
            lowerContract_public_filter_u, List.length_map]
        exact hSel))
      initialStack)
    (hD1 : ANF.Eval.callDepth1Bindings (lowerContract c).methods
      (lowerMethod ((c.methods.filter (·.isPublic))[sel]'hSel)).body = true)
    (hTyParams : EnvTyped (paramsToTyCtx ((c.methods.filter (·.isPublic))[sel]'hSel).params) initialAnf.params)
    (hTyProps : EnvTyped (propsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckMethodStrictM c.methods c.properties Lower.defaultInlineBudget
        ((c.methods.filter (·.isPublic))[sel]'hSel) = some Γl' ∧
      ∀ ret s', evalMethodAST Lower.defaultInlineBudget c ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.txCtx = .ok (ret, s') →
        TypedState (paramsToTyCtx ((c.methods.filter (·.isPublic))[sel]'hSel).params)
          (propsToTyCtx c.properties) Γl' s' ∧ ret = none) ∧
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (evalMethodAST Lower.defaultInlineBudget c ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.txCtx)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (c.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  have hGL := secp256k1GroupLaw_of_curveMath hMath
  let m := (c.methods.filter (·.isPublic))[sel]'hSel
  have hMem : m ∈ c.methods.filter (·.isPublic) := List.getElem_mem hSel
  have hMIn : m ∈ c.methods := (List.mem_filter.mp hMem).1
  have hP3M : (typecheckMethodStrictM c.methods c.properties Lower.defaultInlineBudget m).isSome = true := by
    unfold typecheckContractStrictM at hPass3
    exact (List.all_eq_true.mp hPass3) m hMem
  cases hTC : typecheckMethodStrictM c.methods c.properties Lower.defaultInlineBudget m with
  | none => simp [hTC] at hP3M
  | some Γl' =>
      let pAnf := lowerContract c
      let pFold := foldConstantsAndPrune pAnf
      let pOpt := optimizeEcProgram pFold
      have hSelAnf : sel < (pAnf.methods.filter (·.isPublic)).length := by
        simp only [pAnf, lowerContract_public_filter_u, List.length_map]; exact hSel
      have hSelFold : sel < (pFold.methods.filter (·.isPublic)).length := by
        rw [foldConstantsAndPrune_public_length pAnf hFoldSafe]; exact hSelAnf
      have hSelOpt : sel < (pOpt.methods.filter (·.isPublic)).length := by
        rw [optimizeEcProgram_public_length pFold hGL hEcSafe]; exact hSelFold
      have hAnfElem : (pAnf.methods.filter (·.isPublic))[sel]'hSelAnf = lowerMethod m := by
        simp only [pAnf, lowerContract_public_filter_u, List.getElem_map, m]
      have hAnfParams : ((pAnf.methods.filter (·.isPublic))[sel]'hSelAnf).params = m.params := by
        rw [hAnfElem]; rfl
      obtain ⟨_, hParamsFold, _, hMFold⟩ := foldConstantsAndPrune_public_getElem pAnf hFoldSafe sel hSelAnf
      obtain ⟨_, hParamsOpt, _, hEqEcP, _⟩ := evalBindingsP_optimizeEcProgram_public_getElem pFold hGL hEcSafe sel hSelFold
      have hParamsAll : ((pOpt.methods.filter (·.isPublic))[sel]'hSelOpt).params = m.params := by
        rw [hParamsOpt, hParamsFold, hAnfParams]
      have hPropsOpt : PropsMatch pOpt.properties initialAnf := by
        rw [optimizeEcProgram_properties pFold hGL hEcSafe, foldConstantsAndPrune_properties pAnf]
        exact hProps
      obtain ⟨bytes, hHex, hMin, hAccOpt, hShape, hBadSel⟩ :=
        compileHexSafe_fullWrapper_dispatch_acceptAgreesClean
          pOpt hex sel hSelOpt Γ0 initialAnf initialStack
          hCompileHex hFullVer hNoPin
          (by rw [hParamsAll]; exact hΓ0)
          (by rw [hParamsAll]; exact hInv)
          hAlt0 hT hPropsOpt
          (by rw [hParamsAll]; exact hParams)
          hGates
      have hAstToAnf :
          (evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx).toOption.isSome =
          (evalBindingsP pAnf.methods initialAnf ((pAnf.methods.filter (·.isPublic))[sel]'hSelAnf).body).toOption.isSome := by
        rw [hAnfElem]
        have hFuel := evalMethodAST_lowerContract_toOption_isSome_eq c hWF m hMIn Lower.defaultInlineBudget initialAnf
        have hEqP : ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget (lowerContract c).methods initialAnf (lowerMethod m).body =
            ANF.Eval.evalBindingsP (lowerContract c).methods initialAnf (lowerMethod m).body :=
          ANF.Eval.evalBindingsPFuel_eq_evalBindingsP (Lower.defaultInlineBudget - 1)
            (lowerContract c).methods initialAnf (lowerMethod m).body hD1
        rw [hEqP] at hFuel
        exact hFuel
      have hAnfToFold := evalBindingsP_foldConstantsAndPrune_isSome_eq pAnf
        ((pAnf.methods.filter (·.isPublic))[sel]'hSelAnf)
        ((pFold.methods.filter (·.isPublic))[sel]'hSelFold)
        initialAnf hFoldSafe hMFold
      have hFoldToOpt := hEqEcP initialAnf hNo
      have hLenEq : (pOpt.methods.filter (·.isPublic)).length = (c.methods.filter (·.isPublic)).length := by
        rw [optimizeEcProgram_public_length pFold hGL hEcSafe,
            foldConstantsAndPrune_public_length pAnf hFoldSafe,
            lowerContract_public_filter_u, List.length_map]
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckMethodStrictM_sound c m Lower.defaultInlineBudget Γl'
          initialAnf.params initialAnf.props ret s' hTC hTyParams hTyProps hEv⟩,
        bytes, hHex, hMin,
        acceptAgreesClean_of_isSome_eq (by rw [hAstToAnf, hAnfToFold, hFoldToOpt]) hAccOpt,
        hShape, ?_⟩
      intro badSel hBad st
      exact hBadSel badSel (by rw [hLenEq]; exact hBad) st

/-! ## 2. Single-Method Stateful Full-Wrapper: Pass 3 → Pass 4 → Pass 4.25 → Pass 4.5 → `compileHexSafe` -/

/-- **Wave 46 Headline Theorem 2 (Single-Method Stateful Full-Wrapper + Pass 4.25 + Pass 4.5):**
From Pass-3 typechecked `SContractAST` through Pass 4 (`lowerStatefulContract`),
Pass 4.25 (`foldConstantsAndPrune`), Pass 4.5 (`optimizeEcProgram` via `Secp256k1CurveMath`),
and Pass 5/5.5/6 full-wrapper stateful `Pipeline.compileHexSafe` (`OP_PUSH_TX` low-S,
active W3/width gates, hoisted `OP_CODESEPARATOR`, R-010 prologue, `MINIMALDATA`, `CLEANSTACK`). -/
theorem pass3_to_compileHexSafe_foldOn_ecOpt_stateful_fullWrapper_lowS
    (c : SContractAST) (m : SMethodAST) (mOpt : ANFMethod)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (hex : String)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hMath : Secp256k1CurveMath)
    (hPass3 : typecheckSContractStrict c = true)
    (hWF : checkSContractASTWF c = true)
    (hNo : NoOpaque64State initialAnf)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hFoldSafe : checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hPubOpt : (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter (·.isPublic) = [mOpt])
    (hFullVer : checkCompileHexFullWrapperStateful
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = true)
    (hCompileHex : Pipeline.compileHexSafe
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = .ok hex)
    (hSplit : splitStatefulBody mOpt.body = some sp)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue
          (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))))
        (Emit.emitFast
          (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))))).toList = false)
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
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrict c m = some Γl' ∧
      ∀ ret s', evalStatefulMethodAST c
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
  have hGL := secp256k1GroupLaw_of_curveMath hMath
  have hMem : m ∈ c.methods.filter (·.isPublic) := by rw [hPub]; simp
  have hMIn : m ∈ c.methods := (List.mem_filter.mp hMem).1
  have hPubM : m.isPublic = true := (List.mem_filter.mp hMem).2
  have hP3M : (typecheckSMethodStrict c m).isSome = true := by
    unfold typecheckSContractStrict at hPass3
    rw [hPub] at hPass3; simpa using hPass3
  cases hTC : typecheckSMethodStrict c m with
  | none => rw [hTC] at hP3M; cases hP3M
  | some Γl' =>
      let pAnf := lowerStatefulContract c
      let pFold := foldConstantsAndPrune pAnf
      let pOpt := optimizeEcProgram pFold
      have hPubAnf : pAnf.methods.filter (·.isPublic) = [lowerStatefulMethodOf c m] := by
        simp only [pAnf, lowerStatefulContract_public_filter_u, hPub]; rfl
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
        compileHexSafe_fullWrapper_stateful_acceptAgreesClean_lowS
          pOpt mOpt Γ0 codePart hex sp initialAnf initialStack
          hCompileHex hFullVer hPubOpt hSplit hNoPin
          (by rw [hParamsAll]; exact hΓ0) hOracle hEntry hGates
      have hPropsB := stateful_props_bound_of_typed c initialAnf hTyProps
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
        typecheckSMethodStrict_sound c m uc codePart Γl'
          initialAnf.params initialAnf.props initialAnf.outputs ret s' hTC hTyParams hTyProps hEv⟩,
        bytes, hHex, hMin,
        acceptAgreesClean_of_isSome_eq (by rw [hAstToAnf, hAnfToFold, hFoldToOpt]) hAccOpt',
        hShape⟩

/-! ## 3. THE ALL-IN-ONE STATEFUL CAPSTONE (Zero `hNoPin`, Zero `hNoGates`, Zero `hNoHoist`, Textbook `Secp256k1CurveMath`!) -/

/-- **Wave 46 Headline Theorem 3 (THE ALL-IN-ONE STATEFUL CAPSTONE — NO `hNoPin`, NO `hNoGates`,
NO `hNoHoist`, NO EC-Implementation Assumptions!):**
Combines EVERY compiler pass and hardening guarantee from Pass 3 to Pass 6:
- Pass 3 (`typecheckSContractStrict`),
- Pass 4 (`lowerStatefulContract`),
- Pass 4.25 (`foldConstantsAndPrune`),
- Pass 4.5 (`optimizeEcProgram` from pure textbook `Secp256k1CurveMath`),
- Pass 5/5.5/6 (`Pipeline.compileHexSafe` WITH ACTIVE R-095 `_codePart` length pins,
  active W3/width gates, hoisted `OP_CODESEPARATOR`, R-010 prologue, `OP_PUSH_TX` low-S,
  BIP-62 `MINIMALDATA`, and BIP-62 `CLEANSTACK`)! -/
theorem pass3_to_compileHexSafe_foldOn_ecOpt_stateful_activePin_lowS
    (c : SContractAST) (m : SMethodAST) (mOpt : ANFMethod)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (hex : String)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hMath : Secp256k1CurveMath)
    (hPass3 : typecheckSContractStrict c = true)
    (hWF : checkSContractASTWF c = true)
    (hNo : NoOpaque64State initialAnf)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hFoldSafe : checkFoldPruneSafeB (lowerStatefulContract c) = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune (lowerStatefulContract c)) = true)
    (hPubOpt : (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))).methods.filter (·.isPublic) = [mOpt])
    (hVer : checkCompileHexActivePinStateful
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = true)
    (hCompileHex : Pipeline.compileHexSafe
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))) = .ok hex)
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
    (hCodeLen : codePart.size = compileHexPinLen
      (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c))))
    (hPinTop : ∀ sm uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf
        (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerStatefulContract c)))) = [sm] →
      splitAtRawBytes sm.ops = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props) :
    (∃ Γl', typecheckSMethodStrict c m = some Γl' ∧
      ∀ ret s', evalStatefulMethodAST c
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
  have hGL := secp256k1GroupLaw_of_curveMath hMath
  have hMem : m ∈ c.methods.filter (·.isPublic) := by rw [hPub]; simp
  have hMIn : m ∈ c.methods := (List.mem_filter.mp hMem).1
  have hPubM : m.isPublic = true := (List.mem_filter.mp hMem).2
  have hP3M : (typecheckSMethodStrict c m).isSome = true := by
    unfold typecheckSContractStrict at hPass3
    rw [hPub] at hPass3; simpa using hPass3
  cases hTC : typecheckSMethodStrict c m with
  | none => rw [hTC] at hP3M; cases hP3M
  | some Γl' =>
      let pAnf := lowerStatefulContract c
      let pFold := foldConstantsAndPrune pAnf
      let pOpt := optimizeEcProgram pFold
      have hPubAnf : pAnf.methods.filter (·.isPublic) = [lowerStatefulMethodOf c m] := by
        simp only [pAnf, lowerStatefulContract_public_filter_u, hPub]; rfl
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
        compileHexSafe_activePin_stateful_acceptAgreesClean_lowS
          pOpt mOpt Γ0 codePart hex sp initialAnf initialStack
          hCompileHex hVer hPubOpt hSplit
          (by rw [hParamsAll]; exact hΓ0) hOracle hEntry hGates hCodeLen hPinTop
      have hPropsB := stateful_props_bound_of_typed c initialAnf hTyProps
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
        typecheckSMethodStrict_sound c m uc codePart Γl'
          initialAnf.params initialAnf.props initialAnf.outputs ret s' hTC hTyParams hTyProps hEv⟩,
        bytes, hHex, hMin,
        acceptAgreesClean_of_isSome_eq (by rw [hAstToAnf, hAnfToFold, hFoldToOpt]) hAccOpt',
        hShape⟩

/-! ## 4. Multi-Method Stateful Dispatch: Pass 4.25 + Pass 4.5 (`Secp256k1CurveMath`) → `compileHexSafe` -/

/-- **Wave 46 Headline Theorem 4 (Multi-Method Stateful Dispatch + Pass 4.25 + Pass 4.5):**
Full-wrapper `Pipeline.compileHexSafe` for multi-method stateful contracts compiled with
BOTH ConstantFold (Pass 4.25) AND EcOptimize (Pass 4.5 via `Secp256k1CurveMath`),
certifying `MINIMALDATA`, `CLEANSTACK`, `OP_PUSH_TX` low-S, and invalid-selector rejection! -/
theorem compileHexSafe_foldOn_ecOpt_statefulDispatch_fullWrapper_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hMath : Secp256k1CurveMath)
    (hNo : NoOpaque64State initialAnf)
    (hFoldSafe : checkFoldPruneSafeB p = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune p) = true)
    (hFullVer : checkCompileHexFullWrapperStatefulDispatch
      (optimizeEcProgram (foldConstantsAndPrune p)) = true)
    (hCompileHex : Pipeline.compileHexSafe
      (optimizeEcProgram (foldConstantsAndPrune p)) = .ok hex)
    (hSplit : splitStatefulBody
      (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'(by
        have hGL := secp256k1GroupLaw_of_curveMath hMath
        rw [optimizeEcProgram_public_length _ hGL hEcSafe,
            foldConstantsAndPrune_public_length _ hFoldSafe]
        exact hSel)).body = some sp)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue
          (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune p))))
        (Emit.emitFast
          (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune p))))).toList = false)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (optimizeEcProgram (foldConstantsAndPrune p))
      (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'(by
        have hGL := secp256k1GroupLaw_of_curveMath hMath
        rw [optimizeEcProgram_public_length _ hGL hEcSafe,
            foldConstantsAndPrune_public_length _ hFoldSafe]
        exact hSel))
      (methodUsesCodePart (optimizeEcProgram (foldConstantsAndPrune p)).methods
        (optimizeEcProgram (foldConstantsAndPrune p)).properties
        (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'(by
          have hGL := secp256k1GroupLaw_of_curveMath hMath
          rw [optimizeEcProgram_public_length _ hGL hEcSafe,
              foldConstantsAndPrune_public_length _ hFoldSafe]
          exact hSel)))
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates (optimizeEcProgram (foldConstantsAndPrune p))
      (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'(by
        have hGL := secp256k1GroupLaw_of_curveMath hMath
        rw [optimizeEcProgram_public_length _ hGL hEcSafe,
            foldConstantsAndPrune_public_length _ hFoldSafe]
        exact hSel))
      initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart (optimizeEcProgram (foldConstantsAndPrune p)).methods
            (optimizeEcProgram (foldConstantsAndPrune p)).properties
            (((optimizeEcProgram (foldConstantsAndPrune p)).methods.filter (·.isPublic))[sel]'(by
              have hGL := secp256k1GroupLaw_of_curveMath hMath
              rw [optimizeEcProgram_public_length _ hGL hEcSafe,
                  foldConstantsAndPrune_public_length _ hFoldSafe]
              exact hSel)))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  have hGL := secp256k1GroupLaw_of_curveMath hMath
  let pFold := foldConstantsAndPrune p
  let pOpt := optimizeEcProgram pFold
  have hSelFold : sel < (pFold.methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hFoldSafe]; exact hSel
  have hSelOpt : sel < (pOpt.methods.filter (·.isPublic)).length := by
    rw [optimizeEcProgram_public_length pFold hGL hEcSafe]; exact hSelFold
  obtain ⟨_, hParamsFold, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hFoldSafe sel hSel
  obtain ⟨_, hParamsOpt, _, _, hEqEcPS⟩ := evalBindingsP_optimizeEcProgram_public_getElem pFold hGL hEcSafe sel hSelFold
  have hParamsAll : ((pOpt.methods.filter (·.isPublic))[sel]'hSelOpt).params =
      ((p.methods.filter (·.isPublic))[sel]'hSel).params := by
    rw [hParamsOpt, hParamsFold]
  have hPropsOpt : pOpt.properties = p.properties := by
    rw [optimizeEcProgram_properties pFold hGL hEcSafe, foldConstantsAndPrune_properties p]
  have hLenEq : (pOpt.methods.filter (·.isPublic)).length = (p.methods.filter (·.isPublic)).length := by
    rw [optimizeEcProgram_public_length pFold hGL hEcSafe, foldConstantsAndPrune_public_length p hFoldSafe]
  obtain ⟨bytes, hHex, hMin, hAccOpt, hShape, hBadSel⟩ :=
    compileHexSafe_fullWrapper_statefulDispatch_acceptAgreesClean_lowS
      pOpt hex sel hSelOpt Γ0 codePart sp initialAnf initialStack
      hCompileHex hFullVer hSplit hNoPin
      (by rw [hParamsAll]; exact hΓ0) hOracle hEntry hGates
  let uc := methodUsesCodePart pOpt.methods pOpt.properties
    ((pOpt.methods.filter (·.isPublic))[sel]'hSelOpt)
  have hFoldEq := evalBindingsPS_foldConstantsAndPrune_isSome_eq
    p.properties uc codePart p
    ((p.methods.filter (·.isPublic))[sel]'hSel)
    ((pFold.methods.filter (·.isPublic))[sel]'hSelFold)
    initialAnf hFoldSafe hMFold
  have hOptEq := hEqEcPS p.properties uc codePart initialAnf hNo
  have hAccOpt' : acceptAgreesClean
      (ANF.Eval.evalBindingsPS p.properties uc codePart pOpt.methods initialAnf
        ((pOpt.methods.filter (·.isPublic))[sel]'hSelOpt).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
    simpa only [uc, ← hPropsOpt] using hAccOpt
  refine ⟨bytes, hHex, hMin,
    acceptAgreesClean_of_isSome_eq (by rw [hFoldEq, hOptEq]) hAccOpt',
    hShape, ?_⟩
  intro badSel hBad st
  exact hBadSel badSel (by rw [hLenEq]; exact hBad) st

/-! ## 5. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms pass3_to_compileHexSafe_foldOn_ecOpt_dispatch_fullWrapper
#audit_axioms pass3_to_compileHexSafe_foldOn_ecOpt_stateful_fullWrapper_lowS
#audit_axioms pass3_to_compileHexSafe_foldOn_ecOpt_stateful_activePin_lowS
#audit_axioms compileHexSafe_foldOn_ecOpt_statefulDispatch_fullWrapper_lowS

end CompileHexSafeEcUnified
end CompSim
end RunarVerification.Stack
