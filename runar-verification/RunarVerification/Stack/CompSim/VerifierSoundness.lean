import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.Stack.CompSim.BsvConsensusStatic
import RunarVerification.Stack.CompSim.BindingVariantAllProof
import RunarVerification.AxiomAuditCmd

/-!
# Wave 57 (Audit Finding R7): Typed Verifier Evidence & Strict Soundness Theorem

Eliminates the manual string-to-theorem selection gap in `tests/RunarVerify.lean` (R7) by
defining a **typed, kernel-verified evidence enum** (`StrictVerifyKind`) and proving that
whenever `checkStrictVerifyKind` returns `some kind` for an ANF program `p` and compiled
hex string `hex`, the **exact advertised `compileHexSafe` clean-stack consensus theorem**
holds for `(p, hex)`!

Also provides per-method arm classification (`MethodArmKind`, `classifyPublicMethodArms`) so
mixed stateful+stateless multi-method dispatch contracts report the exact applicable theorem
for each public method (`stateful` arm vs `stateless` arm) instead of reporting a single
stateful theorem name for stateless arms!

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace VerifierSoundness

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Script

/-! ## Part 1: Typed Strict-Verifier Evidence Enum & Per-Method Arm Classification -/

/-- Closed enumeration of sound `compileHexSafe` complete-wrapper verification certificates.
Every constructor corresponds 1-to-1 to a kernel-proved `#audit_axioms`-gated theorem in
`CompileHexSafeComplete.lean` — eliminating legacy unproved `hNoPin` fallbacks! -/
inductive StrictVerifyKind where
  | cf
  | cfNestedCall
  | wotsTail
  | rawScript
  | dispatch
  | dispatchNestedCall
  | statefulLowS
  | statefulAll
  | statefulDispatchLowS
  deriving DecidableEq, Repr

/-- Exact Lean theorem name advertised for each `StrictVerifyKind`. -/
def StrictVerifyKind.theoremName : StrictVerifyKind → String
  | .cf                   => "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_cf_acceptAgreesClean"
  | .cfNestedCall         => "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_cf_nestedCall_acceptAgreesClean"
  | .wotsTail             => "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_wotsTail_acceptAgreesClean"
  | .rawScript            => "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_rawScript_acceptAgreesClean"
  | .dispatch             => "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_dispatch_acceptAgreesClean"
  | .dispatchNestedCall   => "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_dispatch_nestedCall_acceptAgreesClean"
  | .statefulLowS         => "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_stateful_acceptAgreesClean_lowS"
  | .statefulAll          => "RunarVerification.Stack.CompSim.BindingVariantAllProof.compileHexSafe_complete_stateful_acceptAgreesClean_all"
  | .statefulDispatchLowS => "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS"

/-- Per-method arm classification for multi-method dispatch reporting (R7). -/
inductive MethodArmKind where
  | statelessSingle
  | statefulSingle
  | dispatchStatelessArm
  | dispatchStatefulArm
  deriving DecidableEq, Repr

def MethodArmKind.asString : MethodArmKind → String
  | .statelessSingle      => "stateless-single"
  | .statefulSingle       => "stateful-single"
  | .dispatchStatelessArm => "dispatch-stateless-arm"
  | .dispatchStatefulArm  => "dispatch-stateful-arm"

/-- Exact theorem name applicable to a specific public method `m` under a `StrictVerifyKind`.
In mixed stateful+stateless multi-method dispatch, stateful arms report
`compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS` while stateless arms
report `compileHexSafe_complete_statefulDispatch_statelessArm_acceptAgreesClean`! -/
def methodApplicableTheorem (kind : StrictVerifyKind) (m : ANFMethod) :
    MethodArmKind × String :=
  match kind with
  | .statefulDispatchLowS =>
      if (splitStatefulBody m.body).isSome then
        (.dispatchStatefulArm,
          "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS")
      else
        (.dispatchStatelessArm,
          "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_statefulDispatch_statelessArm_acceptAgreesClean")
  | .statefulLowS | .statefulAll => (.statefulSingle, kind.theoremName)
  | .dispatch | .dispatchNestedCall => (.dispatchStatelessArm, kind.theoremName)
  | .cf | .cfNestedCall | .wotsTail | .rawScript => (.statelessSingle, kind.theoremName)

/-- Classify every public method in `p` with `(methodName, armKind, applicableTheorem)`. -/
def classifyPublicMethodArms (kind : StrictVerifyKind) (p : ANFProgram) :
    List (String × MethodArmKind × String) :=
  (p.methods.filter (·.isPublic)).map fun m =>
    let (ak, thm) := methodApplicableTheorem kind m
    (m.name, ak, thm)

/-- Decidable strict verifier selector: returns `some kind` ONLY when the exact decidable
gate of the corresponding `CompileHexSafeComplete` theorem passes (NO unproved legacy
`hNoPin` fallbacks!). -/
def checkStrictVerifyKind (p : ANFProgram) : Option StrictVerifyKind :=
  match p.methods.filter (·.isPublic) with
  | [m] =>
      if (splitStatefulBody m.body).isSome then
        if checkCompileHexCompleteStatefulTR p then some .statefulLowS
        else if checkCompileHexCompleteStatefulFor .all p then some .statefulAll
        else none
      else if compSimCFVerifiedB p && checkCompileHexCompleteCF p then some .cf
      else if compSimCFFuelVerifiedB p && checkCompileHexCompleteCF p then some .cfNestedCall
      else if checkCompileHexCompleteWotsTail p then some .wotsTail
      else if checkCompileHexCompleteRawScript p then some .rawScript
      else none
  | ms@(_ :: _ :: _) =>
      let isStateful := ms.any fun m => (splitStatefulBody m.body).isSome
      if isStateful then
        if checkCompileHexCompleteStatefulDispatchTR p then some .statefulDispatchLowS else none
      else if compSimDispatchVerifiedB p && checkCompileHexCompleteDispatch p then some .dispatch
      else if compSimDispatchFuelVerifiedB p && checkCompileHexCompleteDispatch p then some .dispatchNestedCall
      else none
  | [] => none

/-! ## Private Gate Extractors (Cleanly Separate Dependent Index `hSel` from Selector Case Split) -/

private theorem checkStrictVerifyKind_cf_gate (p : ANFProgram) (m : ANFMethod)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSel : checkStrictVerifyKind p = some .cf) :
    compSimCFVerifiedB p = true ∧ checkCompileHexCompleteCF p = true := by
  unfold checkStrictVerifyKind at hSel; rw [hPub] at hSel; dsimp only at hSel
  by_cases hSp : (splitStatefulBody m.body).isSome = true
  · simp only [hSp, ↓reduceIte] at hSel
    split at hSel
    · cases hSel
    · split at hSel <;> cases hSel
  · simp only [hSp, Bool.false_eq_true, ↓reduceIte] at hSel
    by_cases hCF : (compSimCFVerifiedB p && checkCompileHexCompleteCF p) = true
    · exact Bool.and_eq_true _ _ |>.mp hCF
    · simp only [hCF, Bool.false_eq_true, ↓reduceIte] at hSel
      split at hSel <;> try cases hSel
      split at hSel <;> try cases hSel
      split at hSel <;> cases hSel

private theorem checkStrictVerifyKind_cfNestedCall_gate (p : ANFProgram) (m : ANFMethod)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSel : checkStrictVerifyKind p = some .cfNestedCall) :
    compSimCFFuelVerifiedB p = true ∧ checkCompileHexCompleteCF p = true := by
  unfold checkStrictVerifyKind at hSel; rw [hPub] at hSel; dsimp only at hSel
  by_cases hSp : (splitStatefulBody m.body).isSome = true
  · simp only [hSp, ↓reduceIte] at hSel
    split at hSel
    · cases hSel
    · split at hSel <;> cases hSel
  · simp only [hSp, Bool.false_eq_true, ↓reduceIte] at hSel
    by_cases hCF : (compSimCFVerifiedB p && checkCompileHexCompleteCF p) = true
    · simp [hCF] at hSel
    · simp only [hCF, Bool.false_eq_true, ↓reduceIte] at hSel
      by_cases hFuel : (compSimCFFuelVerifiedB p && checkCompileHexCompleteCF p) = true
      · exact Bool.and_eq_true _ _ |>.mp hFuel
      · simp only [hFuel, Bool.false_eq_true, ↓reduceIte] at hSel
        split at hSel <;> try cases hSel
        split at hSel <;> cases hSel

private theorem checkStrictVerifyKind_wotsTail_gate (p : ANFProgram) (m : ANFMethod)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSel : checkStrictVerifyKind p = some .wotsTail) :
    checkCompileHexCompleteWotsTail p = true := by
  unfold checkStrictVerifyKind at hSel; rw [hPub] at hSel; dsimp only at hSel
  by_cases hSp : (splitStatefulBody m.body).isSome = true
  · simp only [hSp, ↓reduceIte] at hSel
    split at hSel
    · cases hSel
    · split at hSel <;> cases hSel
  · simp only [hSp, Bool.false_eq_true, ↓reduceIte] at hSel
    by_cases hCF : (compSimCFVerifiedB p && checkCompileHexCompleteCF p) = true
    · simp [hCF] at hSel
    · simp only [hCF, Bool.false_eq_true, ↓reduceIte] at hSel
      by_cases hFuel : (compSimCFFuelVerifiedB p && checkCompileHexCompleteCF p) = true
      · simp [hFuel] at hSel
      · simp only [hFuel, Bool.false_eq_true, ↓reduceIte] at hSel
        by_cases hWots : checkCompileHexCompleteWotsTail p = true
        · exact hWots
        · simp only [hWots, Bool.false_eq_true, ↓reduceIte] at hSel
          split at hSel <;> cases hSel

private theorem checkStrictVerifyKind_rawScript_gate (p : ANFProgram) (m : ANFMethod)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSel : checkStrictVerifyKind p = some .rawScript) :
    checkCompileHexCompleteRawScript p = true := by
  unfold checkStrictVerifyKind at hSel; rw [hPub] at hSel; dsimp only at hSel
  by_cases hSp : (splitStatefulBody m.body).isSome = true
  · simp only [hSp, ↓reduceIte] at hSel
    split at hSel
    · cases hSel
    · split at hSel <;> cases hSel
  · simp only [hSp, Bool.false_eq_true, ↓reduceIte] at hSel
    by_cases hCF : (compSimCFVerifiedB p && checkCompileHexCompleteCF p) = true
    · simp [hCF] at hSel
    · simp only [hCF, Bool.false_eq_true, ↓reduceIte] at hSel
      by_cases hFuel : (compSimCFFuelVerifiedB p && checkCompileHexCompleteCF p) = true
      · simp [hFuel] at hSel
      · simp only [hFuel, Bool.false_eq_true, ↓reduceIte] at hSel
        by_cases hWots : checkCompileHexCompleteWotsTail p = true
        · simp [hWots] at hSel
        · simp only [hWots, Bool.false_eq_true, ↓reduceIte] at hSel
          by_cases hRaw : checkCompileHexCompleteRawScript p = true
          · exact hRaw
          · simp [hRaw] at hSel

private theorem checkStrictVerifyKind_dispatch_gate (p : ANFProgram)
    (hKind : checkStrictVerifyKind p = some .dispatch) :
    compSimDispatchVerifiedB p = true ∧ checkCompileHexCompleteDispatch p = true := by
  unfold checkStrictVerifyKind at hKind
  cases hPub : p.methods.filter (·.isPublic) with
  | nil => rw [hPub] at hKind; cases hKind
  | cons m0 rest =>
      cases rest with
      | nil =>
          rw [hPub] at hKind; dsimp only at hKind
          split at hKind
          · split at hKind
            · cases hKind
            · split at hKind <;> cases hKind
          · split at hKind
            · cases hKind
            · split at hKind
              · cases hKind
              · split at hKind
                · cases hKind
                · split at hKind <;> cases hKind
      | cons m1 rest2 =>
          rw [hPub] at hKind; dsimp only at hKind
          by_cases hSt : ((m0 :: m1 :: rest2).any fun m => (splitStatefulBody m.body).isSome) = true
          · simp only [hSt, ↓reduceIte] at hKind
            split at hKind <;> cases hKind
          · simp only [hSt, Bool.false_eq_true, ↓reduceIte] at hKind
            by_cases hDisp : (compSimDispatchVerifiedB p && checkCompileHexCompleteDispatch p) = true
            · exact Bool.and_eq_true _ _ |>.mp hDisp
            · simp only [hDisp, Bool.false_eq_true, ↓reduceIte] at hKind
              split at hKind <;> cases hKind

private theorem checkStrictVerifyKind_dispatchNestedCall_gate (p : ANFProgram)
    (hKind : checkStrictVerifyKind p = some .dispatchNestedCall) :
    compSimDispatchFuelVerifiedB p = true ∧ checkCompileHexCompleteDispatch p = true := by
  unfold checkStrictVerifyKind at hKind
  cases hPub : p.methods.filter (·.isPublic) with
  | nil => rw [hPub] at hKind; cases hKind
  | cons m0 rest =>
      cases rest with
      | nil =>
          rw [hPub] at hKind; dsimp only at hKind
          split at hKind
          · split at hKind
            · cases hKind
            · split at hKind <;> cases hKind
          · split at hKind
            · cases hKind
            · split at hKind
              · cases hKind
              · split at hKind
                · cases hKind
                · split at hKind <;> cases hKind
      | cons m1 rest2 =>
          rw [hPub] at hKind; dsimp only at hKind
          by_cases hSt : ((m0 :: m1 :: rest2).any fun m => (splitStatefulBody m.body).isSome) = true
          · simp only [hSt, ↓reduceIte] at hKind
            split at hKind <;> cases hKind
          · simp only [hSt, Bool.false_eq_true, ↓reduceIte] at hKind
            by_cases hDisp : (compSimDispatchVerifiedB p && checkCompileHexCompleteDispatch p) = true
            · simp [hDisp] at hKind
            · simp only [hDisp, Bool.false_eq_true, ↓reduceIte] at hKind
              by_cases hFuel : (compSimDispatchFuelVerifiedB p && checkCompileHexCompleteDispatch p) = true
              · exact Bool.and_eq_true _ _ |>.mp hFuel
              · simp [hFuel] at hKind

private theorem checkStrictVerifyKind_statefulDispatch_gate (p : ANFProgram)
    (hKind : checkStrictVerifyKind p = some .statefulDispatchLowS) :
    checkCompileHexCompleteStatefulDispatch p = true := by
  unfold checkStrictVerifyKind at hKind
  cases hPub : p.methods.filter (·.isPublic) with
  | nil => rw [hPub] at hKind; cases hKind
  | cons m0 rest =>
      cases rest with
      | nil =>
          rw [hPub] at hKind; dsimp only at hKind
          split at hKind
          · split at hKind
            · cases hKind
            · split at hKind <;> cases hKind
          · split at hKind
            · cases hKind
            · split at hKind
              · cases hKind
              · split at hKind
                · cases hKind
                · split at hKind <;> cases hKind
      | cons m1 rest2 =>
          rw [hPub] at hKind; dsimp only at hKind
          by_cases hSt : ((m0 :: m1 :: rest2).any fun m => (splitStatefulBody m.body).isSome) = true
          · simp only [hSt, ↓reduceIte] at hKind
            by_cases hVerTR : checkCompileHexCompleteStatefulDispatchTR p = true
            · rw [← checkCompileHexCompleteStatefulDispatchTR_eq]; exact hVerTR
            · simp [hVerTR] at hKind
          · simp only [hSt, Bool.false_eq_true, ↓reduceIte] at hKind
            split at hKind
            · cases hKind
            · split at hKind <;> cases hKind

/-! ## Part 2: Machine-Checked Verifier Soundness Theorems (R7) -/

/-- **Wave 57 Verifier Soundness 1 (Stateless Single-Method CF):** -/
theorem verifyStrict_cf_sound
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkStrictVerifyKind p = some .cf)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have ⟨hCF, hVer⟩ := checkStrictVerifyKind_cf_gate p m hPub hSel
  exact compileHexSafe_complete_cf_acceptAgreesClean p m Γ0 hex initialAnf initialStack
    hCompileHex hCF hVer hPub hΓ0 hInv hAlt0 hT hProps hParams hGates

/-- **Wave 57 Verifier Soundness 2 (Stateless Single-Method Nested-Call CF):** -/
theorem verifyStrict_cfNestedCall_sound
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkStrictVerifyKind p = some .cfNestedCall)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have ⟨hFuel, hVer⟩ := checkStrictVerifyKind_cfNestedCall_gate p m hPub hSel
  exact compileHexSafe_complete_cf_nestedCall_acceptAgreesClean p m Γ0 hex initialAnf initialStack
    hCompileHex hFuel hVer hPub hΓ0 hInv hAlt0 hT hProps hParams hGates

/-- **Wave 57 Verifier Soundness 3 (RFC 8391 WOTS+ Tail):** -/
theorem verifyStrict_wotsTail_sound
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkStrictVerifyKind p = some .wotsTail)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) :=
  compileHexSafe_complete_wotsTail_acceptAgreesClean hSha32 p m Γ0 hex initialAnf initialStack
    hCompileHex (checkStrictVerifyKind_wotsTail_gate p m hPub hSel) hPub hΓ0 hInv hAlt0 hT hProps
    hParams hGates

/-- **Wave 57 Verifier Soundness 4 (Verbatim `rawScript`):** -/
theorem verifyStrict_rawScript_sound
    (p : ANFProgram) (m : ANFMethod) (hex : String)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkStrictVerifyKind p = some .rawScript)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hLen0 : initialStack.stack.length = m.params.length)
    (hAlt0 : initialStack.altstack = [])
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) :=
  compileHexSafe_complete_rawScript_acceptAgreesClean p m hex initialAnf initialStack
    hCompileHex (checkStrictVerifyKind_rawScript_gate p m hPub hSel) hPub hLen0 hAlt0 hGates

/-- **Wave 57 Verifier Soundness 5 (Multi-Method Stateless Dispatch):** -/
theorem verifyStrict_dispatch_sound
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hKind : checkStrictVerifyKind p = some .dispatch)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have ⟨hDisp, hVer⟩ := checkStrictVerifyKind_dispatch_gate p hKind
  exact compileHexSafe_complete_dispatch_acceptAgreesClean p hex sel hSel Γ0 initialAnf
    initialStack hCompileHex hDisp hVer hΓ0 hInv hAlt0 hT hProps hParams hGates

/-- **Wave 57 Verifier Soundness 6 (Multi-Method Stateless Nested-Call Dispatch):** -/
theorem verifyStrict_dispatchNestedCall_sound
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hKind : checkStrictVerifyKind p = some .dispatchNestedCall)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf
          ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have ⟨hFuel, hVer⟩ := checkStrictVerifyKind_dispatchNestedCall_gate p hKind
  exact compileHexSafe_complete_dispatch_nestedCall_acceptAgreesClean p hex sel hSel Γ0
    initialAnf initialStack hCompileHex hFuel hVer hΓ0 hInv hAlt0 hT hProps hParams hGates

/-- **Wave 57 Verifier Soundness 7 (Single-Method Stateful Active-Pin Low-S):** -/
theorem verifyStrict_statefulLowS_sound
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hKind : checkStrictVerifyKind p = some .statefulLowS)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hCodeLen : codePart.size = compileHexPinLen p)
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf p) = [sm] →
      peelParamGates p m sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  unfold checkStrictVerifyKind at hKind
  rw [hPub] at hKind; dsimp only at hKind
  rw [hSplit] at hKind; dsimp only [Option.isSome] at hKind
  simp only [↓reduceIte] at hKind
  by_cases hVerTR : checkCompileHexCompleteStatefulTR p = true
  · have hVer : checkCompileHexCompleteStateful p = true := by
      rw [← checkCompileHexCompleteStatefulTR_eq]; exact hVerTR
    exact compileHexSafe_complete_stateful_acceptAgreesClean_lowS p m Γ0 codePart hex sp
      initialAnf initialStack hCompileHex hVer hPub hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  · simp only [hVerTR, Bool.false_eq_true, ↓reduceIte] at hKind
    split at hKind <;> cases hKind

/-- **Wave 95 (F7) Verifier Soundness 7b (Single-Method Stateful Active-Pin `@bindingVariant all`):** -/
theorem verifyStrict_statefulAll_sound
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hKind : checkStrictVerifyKind p = some .statefulAll)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : BindingVariantAllProof.PushTxAllOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hCodeLen : codePart.size = compileHexPinLen p)
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf p) = [sm] →
      peelParamGates p m sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (BindingVariantAllProof.pushTxAllOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  unfold checkStrictVerifyKind at hKind
  rw [hPub] at hKind; dsimp only at hKind
  rw [hSplit] at hKind; dsimp only [Option.isSome] at hKind
  simp only [↓reduceIte] at hKind
  by_cases hLow : checkCompileHexCompleteStatefulTR p = true
  · simp [hLow] at hKind
  · simp only [hLow, Bool.false_eq_true, ↓reduceIte] at hKind
    by_cases hAll : checkCompileHexCompleteStatefulFor .all p = true
    · exact BindingVariantAllProof.compileHexSafe_complete_stateful_acceptAgreesClean_all
        p m Γ0 codePart hex sp initialAnf initialStack hCompileHex hAll hPub hSplit hΓ0
        hOracle hEntry hGates hCodeLen hPinTop
    · simp [hAll] at hKind

/-- **Wave 57 Verifier Soundness 8a (Multi-Method Stateful Dispatch Active-Pin Low-S, Stateful Arm):** -/
theorem verifyStrict_statefulDispatchLowS_sound
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hKind : checkStrictVerifyKind p = some .statefulDispatchLowS)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack)
    (hCodeLen : codePart.size = compileHexPinLen p)
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      (Emit.publicMethodsOf (compileHexStackOf p))[sel]? = some sm →
      peelParamGates p ((p.methods.filter (·.isPublic))[sel]'hSel) sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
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
            (Pipeline.Soundness.runParsedBytes bytes
              { st with stack := .vBigint badSel :: st.stack }) = false) :=
  compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS p hex sel hSel
    Γ0 codePart sp initialAnf initialStack hCompileHex
    (checkStrictVerifyKind_statefulDispatch_gate p hKind)
    hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop

/-- **Wave 57 Verifier Soundness 8b (Multi-Method Stateful Dispatch, Stateless Arm):**
Matches `methodApplicableTheorem .statefulDispatchLowS m` when `splitStatefulBody m.body = none`! -/
theorem verifyStrict_statefulDispatch_statelessArm_sound
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hKind : checkStrictVerifyKind p = some .statefulDispatchLowS)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hNoSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = none)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes
              { st with stack := .vBigint badSel :: st.stack }) = false) :=
  compileHexSafe_complete_statefulDispatch_statelessArm_acceptAgreesClean p hex sel
    hSel Γ0 initialAnf initialStack hCompileHex
    (checkStrictVerifyKind_statefulDispatch_gate p hKind)
    hNoSplit hΓ0 hInv hAlt0 hT hProps hParams hGates

/-! ## Part 2b: Wave 67 Direct BSV Consensus (`runBsvConsensusBytes`) Verifier Soundness
(ZERO `BsvConsensusBytesAligned` & ZERO `PushTxOracleConsistent`!) -/

/-- **Wave 67 Verifier Soundness 1B (Single-Method Stateless CF → `runBsvConsensusBytes`, Verify-Only):**
Discharges `runBsvConsensusBytes` directly from `checkStrictVerifyKind = some .cf`,
`AuthBackendTxBound`, and decidable static checks — with ZERO `BsvConsensusBytesAligned`! -/
theorem verifyStrict_cf_bsvConsensus_txBound_verifyOnly_sound
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvConsensusSemantics.BsvExecFlags) (pushTxFlag : UInt8) (targetOff : Nat)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (initAbsStk : List BsvConsensusStatic.AbsSlot)
    (hPG : flags.postGenesis = true)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hPre : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) pushTxFlag)
    (hKind : checkStrictVerifyKind p = some .cf)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hAbsRel : BsvConsensusStatic.AbsStackRel initAbsStk initialStack.stack)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusSemantics.codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hStatic : ∀ bytes sops, hexToBytes hex = some bytes →
      BsvConsensusLifting.parseScriptWithOffsets bytes = .ok sops →
      BsvConsensusStatic.sopsSigOpsAtOffset targetOff sops = true ∧
      BsvConsensusStatic.sopsOnlyVerifySigOps sops = true ∧
      (BsvConsensusStatic.checkBsvStaticSpannedOps sops initAbsStk []).isSome = true) :
    let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (BsvConsensusLifting.runBsvConsensusBytes env bytes initialStack) ∧
      (∀ sFinal, BsvConsensusLifting.runBsvConsensusBytes env bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have ⟨hCF, hVer⟩ := checkStrictVerifyKind_cf_gate p m hPub hKind
  exact BsvConsensusStatic.compileHexSafe_complete_cf_bsvConsensus_txBound_verifyOnly_acceptAgreesClean
    tx inputIdx fullLockingScript ecdsaVerify flags pushTxFlag targetOff p m Γ0 hex initialAnf initialStack
    initAbsStk hPG hNoMinIf hTxBound hPre hCompileHex hCF hVer hPub hΓ0 hInv hAlt0 hT hProps hParams hGates
    hAbsRel hCleanPrefix hStatic

/-- **Wave 67 Verifier Soundness 7B (Single-Method Stateful Low-S + `OP_RETURN <stateTail>` → `runBsvConsensusBytes`, Verify-Only):**
Discharges BOTH `BsvConsensusBytesAligned` AND `PushTxOracleConsistentFor` directly from
`checkStrictVerifyKind = some .statefulLowS`, `AuthBackendTxBound`, `EcdsaVerifySoundForTxHash`,
and decidable static checks! -/
theorem verifyStrict_statefulLowS_bsvConsensus_txBound_verifyOnly_sound
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (fullLockingScript : ByteArray)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvConsensusSemantics.BsvExecFlags) (targetOff : Nat) (realPre : ByteArray)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart stateTail : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (initAbsStk : List BsvConsensusStatic.AbsSlot)
    (hPG : flags.postGenesis = true)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hForkId : (pushTxFlagByte sp.flag &&& 0x40) ≠ 0)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify (pushTxFlagByte sp.flag) (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) (pushTxFlagByte sp.flag) = some realPre)
    (hPre : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (fullLockingScript.extract targetOff fullLockingScript.size) (pushTxFlagByte sp.flag))
    (hKind : checkStrictVerifyKind p = some .statefulLowS)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p m initialStack)
    (hCodeLen : codePart.size = compileHexPinLen p)
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf p) = [sm] →
      peelParamGates p m sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hAbsRel : BsvConsensusStatic.AbsStackRel initAbsStk initialStack.stack)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusSemantics.codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hStatic : ∀ bytes sops, hexToBytes hex = some bytes →
      BsvConsensusLifting.parseScriptWithOffsets bytes = .ok sops →
      BsvConsensusStatic.sopsSigOpsAtOffset targetOff sops = true ∧
      BsvConsensusStatic.sopsOnlyVerifySigOps sops = true ∧
      (BsvConsensusStatic.checkBsvStaticSpannedOps sops initAbsStk []).isSome = true) :
    let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx fullLockingScript ecdsaVerify flags
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
        (BsvConsensusLifting.runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack) ∧
      (∀ sFinal,
        BsvConsensusLifting.runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  unfold checkStrictVerifyKind at hKind
  rw [hPub] at hKind; dsimp only at hKind
  rw [hSplit] at hKind; dsimp only [Option.isSome] at hKind
  simp only [↓reduceIte] at hKind
  by_cases hVerTR : checkCompileHexCompleteStatefulTR p = true
  · have hVer : checkCompileHexCompleteStateful p = true := by
      rw [← checkCompileHexCompleteStatefulTR_eq]; exact hVerTR
    exact BsvConsensusStatic.compileHexSafe_complete_stateful_bsvConsensus_txBound_verifyOnly_acceptAgreesClean_lowS
      tx inputIdx fullLockingScript ecdsaVerify flags targetOff realPre p m Γ0 codePart stateTail hex sp
      initialAnf initialStack initAbsStk hPG hNoMinIf hForkId hEcdsa hTxBound hRealPre hPre hCompileHex hVer hPub
      hSplit hΓ0 hEntry hGates hCodeLen hPinTop hAbsRel hCleanPrefix hStatic
  · simp only [hVerTR, Bool.false_eq_true, ↓reduceIte] at hKind
    split at hKind <;> cases hKind

/-! ## Part 3: Axiom Audit Gates -/

#audit_axioms verifyStrict_cf_sound
#audit_axioms verifyStrict_cfNestedCall_sound
#audit_axioms verifyStrict_wotsTail_sound
#audit_axioms verifyStrict_rawScript_sound
#audit_axioms verifyStrict_dispatch_sound
#audit_axioms verifyStrict_dispatchNestedCall_sound
#audit_axioms verifyStrict_statefulLowS_sound
#audit_axioms verifyStrict_statefulAll_sound
#audit_axioms verifyStrict_statefulDispatchLowS_sound
#audit_axioms verifyStrict_statefulDispatch_statelessArm_sound
#audit_axioms verifyStrict_cf_bsvConsensus_txBound_verifyOnly_sound
#audit_axioms verifyStrict_statefulLowS_bsvConsensus_txBound_verifyOnly_sound

end VerifierSoundness
end CompSim
end RunarVerification.Stack
