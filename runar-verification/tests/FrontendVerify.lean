/-
  tests/FrontendVerify.lean

  Wave 9 + Wave 14: End-to-End Frontend Verification Harness & Pass-3 AST CLI.

  Modes:
    1. Default (no args):
       - Runs Wave 9 concrete 3-way stateless verification:
         `AST.evalMethodAST` == `ANF.evalBindingsPFuel` == `Script.runParsedBytes`
         in BOTH Fold-OFF and Fold-ON across 6 realistic Rúnar AST contracts.
       - Runs Wave 14 stateful AST certification & compilation verification:
         `checkSContractASTWF`, `compSimStatefulLowSVerifiedB` /
         `compSimStatefulDispatchVerifiedB`, `checkFoldPruneSafeB`, and
         `Pipeline.compileSafe` in BOTH Fold-OFF and Fold-ON across 4 realistic
         `StatefulSmartContract` ASTs.
    2. `--ast-json <path> [--stateful] [--fold] [--hex <expectedHex>]`:
       - Decodes a real post-Pass-3 TypeScript compiler AST JSON file (produced
         by `scripts/frontend-ast-bridge.cts`), verifies AST well-formedness,
         lowers via Lean's verified Pass 4 (`lowerContract` / `lowerStatefulContract`),
         optionally runs Pass 4.25 (`foldConstantsAndPrune`), certifies under
         zero-axiom `ast_to_script_*` / `ast_to_script_stateful*` gates, compiles
         to Bitcoin Script bytes, and optionally asserts byte-exact equality with
         `--hex`.
-/

import RunarVerification.Frontend.LowerProof
import RunarVerification.Frontend.StatefulProof
import RunarVerification.Frontend.FullPipelineCapstone
import RunarVerification.Frontend.Pass3Verify
import RunarVerification.Frontend.Pass3MethodsVerify
import RunarVerification.Frontend.StatefulPass3Verify
import RunarVerification.Frontend.StatefulPass3MethodsVerify
import RunarVerification.Frontend.Json
import RunarVerification.ANF.EcOptimize
import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Stack.CompSim.CleanStackParsed
import RunarVerification.Stack.CompSim.CompileHexSafePass3MUnified
import RunarVerification.Stack.CompSim.StatefulConsensusHardening
import RunarVerification.Stack.CompSim.ParametricCtor
import RunarVerification.Stack.CompSim.ParametricCtorStateful
import RunarVerification.Stack.CompSim.ParametricCtorComplete
import RunarVerification.Stack.CompSim.LargeScriptCheckers

open RunarVerification
open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.ANF.ConstantFold
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Frontend
open RunarVerification.Frontend.Json

/-- Wave 94 (F3): Compile-time existence check for EVERY theorem label emitted by `FrontendVerify`. -/
private theorem frontendTheoremExistenceChecks : True := by
  let _ := @RunarVerification.Frontend.ast_to_script_cf_acceptAgrees
  let _ := @RunarVerification.Frontend.ast_to_script_foldOn_cf_acceptAgrees
  let _ := @RunarVerification.Frontend.ast_to_script_dispatch_acceptAgrees
  let _ := @RunarVerification.Frontend.ast_to_script_foldOn_dispatch_acceptAgrees
  let _ := @RunarVerification.Frontend.FullPipelineCapstone.ast_to_script_ecOpt_cf_acceptAgrees
  let _ := @RunarVerification.Frontend.FullPipelineCapstone.ast_to_script_foldOn_ecOpt_cf_acceptAgrees
  let _ := @RunarVerification.Frontend.FullPipelineCapstone.ast_to_script_ecOpt_dispatch_acceptAgrees
  let _ := @RunarVerification.Frontend.FullPipelineCapstone.ast_to_script_foldOn_ecOpt_dispatch_acceptAgrees
  let _ := @RunarVerification.Frontend.ast_to_script_stateful_acceptAgrees_lowS
  let _ := @RunarVerification.Frontend.ast_to_script_foldOn_stateful_acceptAgrees_lowS
  let _ := @RunarVerification.Frontend.ast_to_script_statefulDispatch_acceptAgrees_lowS
  let _ := @RunarVerification.Frontend.ast_to_script_foldOn_statefulDispatch_acceptAgrees_lowS
  let _ := @RunarVerification.Frontend.FullPipelineCapstone.ast_to_script_ecOpt_stateful_acceptAgrees_lowS
  let _ := @RunarVerification.Frontend.FullPipelineCapstone.ast_to_script_ecOpt_statefulDispatch_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafePass3MUnified.pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_unconditional_lowS
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafePass3MUnified.pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_unconditional_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_cf_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_cf_nestedCall_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_dispatch_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_dispatch_nestedCall_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_wotsTail_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_stateful_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_cf_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_cf_nestedCall_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_wotsTail_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_dispatch_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_dispatch_nestedCall_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_stateful_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_stateful_nestedCall_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_statefulDispatch_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.LargeScriptCheckers.checkMinimalDataBytesTR_eq
  let _ := @RunarVerification.Stack.CompSim.LargeScriptCheckers.checkCleanStackBytesTR_eq
  trivial

/-- Wave 107 (Audit F10): Intentional Pass-3 negative-test exemption requires BOTH the explicit
CLI flag `--allow-pass3-negative` AND exact fixture identity (`OversizeBigintShift`), so an
arbitrary contract named `OversizeBigintShift` can never silently bypass strict Pass-3 checks. -/
private def pass3AllowedToFail (allowPass3Negative : Bool) (contractName : String) : Bool :=
  allowPass3Negative && contractName == "OversizeBigintShift"

private def initPropsOf (c : ContractAST) : List (String × Value) :=
  c.properties.filterMap fun prop =>
    match prop.initialValue with
    | some (.int i)   => some (prop.name, .vBigint i)
    | some (.bool b)  => some (prop.name, .vBool b)
    | some (.bytes b) => some (prop.name, .vBytes b)
    | _               => none

private def evalResultAccepts {α : Type} : EvalResult α → Bool
  | .ok _    => true
  | .error _ => false

private def checkSingleWitness
    (label : String) (c : ContractAST) (m : MethodAST)
    (bytesOff bytesOn : ByteArray)
    (params : List (String × Value)) (expected : Bool) : IO Bool := do
  let props := initPropsOf c
  let astRes := evalMethodAST Lower.defaultInlineBudget c m params props
  let astAcc := evalResultAccepts astRes
  let anfState : State := { params := params, props := props }
  let anfRes := evalBindingsPFuel Lower.defaultInlineBudget (lowerContract c).methods anfState (lowerMethod m).body
  let anfAcc := evalResultAccepts anfRes
  let initStack : StackState := { stack := (params.map Prod.snd).reverse, altstack := [] }
  let scOff := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOff initStack)
  let scOn  := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOn initStack)
  if astAcc == expected && anfAcc == expected && scOff == expected && scOn == expected then
    pure true
  else
    IO.println s!"FAIL [{label}]: expected={expected} ast={astAcc} anf={anfAcc} scriptOff={scOff} scriptOn={scOn}"
    pure false

private def checkDispatchWitness
    (label : String) (c : ContractAST) (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (bytesOff bytesOn : ByteArray)
    (params : List (String × Value)) (expected : Bool) : IO Bool := do
  let m := (c.methods.filter (·.isPublic))[sel]'hSel
  let props := initPropsOf c
  let astRes := evalMethodAST Lower.defaultInlineBudget c m params props
  let astAcc := evalResultAccepts astRes
  let anfState : State := { params := params, props := props }
  let anfRes := evalBindingsPFuel Lower.defaultInlineBudget (lowerContract c).methods anfState (lowerMethod m).body
  let anfAcc := evalResultAccepts anfRes
  let initStack : StackState := { stack := .vBigint (Int.ofNat sel) :: (params.map Prod.snd).reverse, altstack := [] }
  let scOff := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOff initStack)
  let scOn  := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOn initStack)
  if astAcc == expected && anfAcc == expected && scOff == expected && scOn == expected then
    pure true
  else
    IO.println s!"FAIL [{label}]: expected={expected} ast={astAcc} anf={anfAcc} scriptOff={scOff} scriptOn={scOn}"
    pure false

private def checkInvalidSelector
    (label : String) (bytesOff bytesOn : ByteArray) (sel : Int) : IO Bool := do
  let initStack : StackState := { stack := [.vBigint sel], altstack := [] }
  let scOff := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOff initStack)
  let scOn  := scriptAccepts (Pipeline.Soundness.runParsedBytes bytesOn initStack)
  if !scOff && !scOn then
    pure true
  else
    IO.println s!"FAIL [{label}]: invalid selector {sel} accepted! scriptOff={scOff} scriptOn={scOn}"
    pure false

private def compilePair (c : ContractAST) (isDispatch : Bool) : IO (Option (ByteArray × ByteArray)) := do
  if !checkContractASTWF c then
    IO.println s!"FAIL [{c.contractName}]: checkContractASTWF = false"
    return none
  let anf := lowerContract c
  let anfFold := foldConstantsAndPrune anf
  let certOff := if isDispatch then compSimDispatchFuelVerifiedB anf else compSimCFFuelVerifiedB anf
  let certOn  := if isDispatch then compSimDispatchFuelVerifiedB anfFold else compSimCFFuelVerifiedB anfFold
  let pruneOk := checkFoldPruneSafeB anf
  if !certOff || !pruneOk || !certOn then
    IO.println s!"FAIL [{c.contractName}]: certOff={certOff} pruneOk={pruneOk} certOn={certOn}"
    return none
  match Pipeline.compileSafe anf, Pipeline.compileSafe anfFold with
  | .ok bOff, .ok bOn =>
      IO.println s!"  [CERT] {c.contractName}: WF=true certOff=true pruneSafe=true certOn=true ({bOff.size}B / {bOn.size}B)"
      return some (bOff, bOn)
  | .error e, _ =>
      IO.println s!"FAIL [{c.contractName}]: compileSafe(off) failed: {repr e}"
      return none
  | _, .error e =>
      IO.println s!"FAIL [{c.contractName}]: compileSafe(on) failed: {repr e}"
      return none

private def compileStatefulPair (c : SContractAST) (isDispatch : Bool) : IO Bool := do
  if !checkSContractASTWF c then
    IO.println s!"FAIL [{c.contractName}]: checkSContractASTWF = false"
    return false
  let anf := lowerStatefulContract c
  let anfFold := foldConstantsAndPrune anf
  let certOff := if isDispatch then compSimStatefulDispatchVerifiedB anf else compSimStatefulLowSVerifiedB anf
  let certOn  := if isDispatch then compSimStatefulDispatchVerifiedB anfFold else compSimStatefulLowSVerifiedB anfFold
  let pruneOk := checkFoldPruneSafeB anf
  if !certOff || !pruneOk || !certOn then
    IO.println s!"FAIL [{c.contractName}]: certOff={certOff} pruneOk={pruneOk} certOn={certOn}"
    return false
  match Pipeline.compileSafe anf, Pipeline.compileSafe anfFold with
  | .ok bOff, .ok bOn =>
      IO.println s!"  [CERT-STATEFUL] {c.contractName}: WF=true certOff=true pruneSafe=true certOn=true ({bOff.size}B / {bOn.size}B)"
      return true
  | .error e, _ =>
      IO.println s!"FAIL [{c.contractName}]: compileSafe(off) failed: {repr e}"
      return false
  | _, .error e =>
      IO.println s!"FAIL [{c.contractName}]: compileSafe(on) failed: {repr e}"
      return false

private def byteToHex2 (b : UInt8) : String :=
  let digits := "0123456789abcdef".toList
  let hi := digits[(b.toNat / 16)]!
  let lo := digits[(b.toNat % 16)]!
  String.ofList [hi, lo]

private def bytesToHexLower (bs : ByteArray) : String :=
  bs.data.foldl (fun acc b => acc ++ byteToHex2 b) ""

private def bindCanonicalCtorPropsAST (c : ContractAST) : ContractAST :=
  { c with
    properties := c.properties.map fun p =>
      match p.initialValue with
      | some _ => p
      | none =>
          if p.readonly then { p with initialValue := CompSim.canonicalConstForType p.type }
          else p }

private def bindCanonicalCtorPropsSAST (c : SContractAST) : SContractAST :=
  { c with
    properties := c.properties.map fun p =>
      match p.initialValue with
      | some _ => p
      | none =>
          if p.readonly then { p with initialValue := CompSim.canonicalConstForType p.type }
          else p }

private def checkStatelessProgramCleanStack (p : ANFProgram) : Bool :=
  let pubs := p.methods.filter (·.isPublic)
  !pubs.isEmpty && pubs.all fun m =>
    CompSim.ConsensusHardening.checkCleanStackOps
      (CompSim.foldPushRollPick (Pipeline.peepholeMethodOps
        (Stack.Lower.lowerMethod p.methods p.properties m).ops))
      m.params.length

private def checkStatefulProgramCleanStack (p : ANFProgram) : Bool :=
  let pubs := p.methods.filter (·.isPublic)
  !pubs.isEmpty && pubs.all fun m =>
    match CompSim.splitStatefulBody m.body with
    | some sp => CompSim.ConsensusHardening.checkStatefulCleanStackMethod p m sp.flag
    | none =>
        CompSim.ConsensusHardening.checkCleanStackOps
          (CompSim.foldPushRollPick (Pipeline.peepholeMethodOps
            (Stack.Lower.lowerMethod p.methods p.properties m).ops))
          m.params.length

/-- Wave 102 (Remaining Gap 1): Universal parametric constructor-template certification
for Pass-3 ASTs with unbound readonly constructor properties (upgrading `FrontendVerify`
from `canonical-ctor` to universal `parametric-ctor` across both Fold-OFF and Fold-ON). -/
private def matchParametricCtorAstTheorem (stateful fold isDispatch ecChanged : Bool)
    (target : ANFProgram) : Option String :=
  if ecChanged then none
  else if stateful then
    if isDispatch then
      if CompSim.ParametricCtorStateful.parametricCtorStatefulDispatchLowSVerifiedB target then
        some (if fold then "parametricCtor_foldOn_statefulDispatch_splice_acceptAgrees_lowS"
              else "parametricCtor_statefulDispatch_splice_acceptAgrees_lowS")
      else if CompSim.ParametricCtorStateful.parametricCtorStatefulDispatchLowSFuelVerifiedB target then
        some (if fold then "parametricCtor_foldOn_statefulDispatch_nestedCall_splice_acceptAgrees_lowS"
              else "parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS")
      else none
    else
      if CompSim.ParametricCtorStateful.parametricCtorStatefulLowSVerifiedB target then
        some (if fold then "parametricCtor_foldOn_stateful_splice_acceptAgrees_lowS"
              else "parametricCtor_stateful_splice_acceptAgrees_lowS")
      else if CompSim.ParametricCtorStateful.parametricCtorStatefulLowSFuelVerifiedB target then
        some (if fold then "parametricCtor_foldOn_stateful_nestedCall_splice_acceptAgrees_lowS"
              else "parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS")
      else none
  else
    if isDispatch then
      if CompSim.ParametricCtor.parametricCtorDispatchVerifiedB target then
        some (if fold then "parametricCtor_foldOn_dispatch_splice_acceptAgrees"
              else "parametricCtor_dispatch_splice_acceptAgrees")
      else if CompSim.ParametricCtor.parametricCtorDispatchFuelVerifiedB target then
        some (if fold then "parametricCtor_foldOn_dispatch_nestedCall_splice_acceptAgrees"
              else "parametricCtor_dispatch_nestedCall_splice_acceptAgrees")
      else none
    else
      if CompSim.ParametricCtor.parametricCtorCFVerifiedB target then
        some (if fold then "parametricCtor_foldOn_cf_splice_acceptAgrees"
              else "parametricCtor_cf_splice_acceptAgrees")
      else if CompSim.ParametricCtor.parametricCtorCFFuelVerifiedB target then
        some (if fold then "parametricCtor_foldOn_cf_nestedCall_splice_acceptAgrees"
              else "parametricCtor_cf_nestedCall_splice_acceptAgrees")
      else if CompSim.ParametricCtorComplete.parametricCtorWotsTailVerifiedB target then
        some (if fold then "parametricCtor_foldOn_wotsTail_splice_acceptAgrees"
              else "parametricCtor_wotsTail_splice_acceptAgrees")
      else none

private def runAstJsonMode (jsonPath : String) (stateful fold allowPass3Negative : Bool) (expectedHex? : Option String) : IO UInt32 := do
  let raw ← IO.FS.readFile jsonPath
  if stateful then
    match SContractAST.fromJsonString raw with
    | .error err =>
        IO.eprintln s!"ERROR decoding stateful AST JSON: {err}"
        return 1
    | .ok c =>
        if !checkSContractASTWF c then
          IO.eprintln s!"FAIL [{c.contractName}]: checkSContractASTWF = false"
          return 1
        let anf := lowerStatefulContract c
        if fold && !checkFoldPruneSafeB anf then
          IO.eprintln s!"FAIL [{c.contractName}]: checkFoldPruneSafeB = false"
          return 1
        let folded := if fold then foldConstantsAndPrune anf else anf
        if !ANF.EcOptimize.checkEcOptSafeB folded then
          IO.eprintln s!"FAIL [{c.contractName}]: checkEcOptSafeB = false"
          return 1
        let target := ANF.EcOptimize.optimizeEcProgram folded
        let ecChanged := !(ANF.EcOptimize.optimizeEcTrace folded).isEmpty
        let pubCount := (target.methods.filter (·.isPublic)).length
        let isDispatch : Bool := decide (pubCount ≥ 2)
        let certDirect :=
          if isDispatch then
            compSimStatefulDispatchVerifiedB target || compSimStatefulDispatchFuelVerifiedB target
          else
            compSimStatefulLowSVerifiedB target || compSimStatefulLowSFuelVerifiedB target
        let (cert, deployMode, certTarget, paramThm?) :=
          if certDirect then (true, "direct", target, none)
          else
            match matchParametricCtorAstTheorem true fold isDispatch ecChanged target with
            | some pThm => (true, "parametric-ctor", target, some pThm)
            | none =>
                let cDep := bindCanonicalCtorPropsSAST c
                let anfDep := lowerStatefulContract cDep
                let foldedDep := if fold then foldConstantsAndPrune anfDep else anfDep
                let targetDep := ANF.EcOptimize.optimizeEcProgram foldedDep
                let okDep :=
                  checkSContractASTWF cDep &&
                  (!fold || checkFoldPruneSafeB anfDep) &&
                  ANF.EcOptimize.checkEcOptSafeB foldedDep &&
                  (if isDispatch then
                    compSimStatefulDispatchVerifiedB targetDep || compSimStatefulDispatchFuelVerifiedB targetDep
                  else
                    compSimStatefulLowSVerifiedB targetDep || compSimStatefulLowSFuelVerifiedB targetDep)
                (okDep, "canonical-ctor", targetDep, none)
        if !cert then
          IO.eprintln s!"FAIL [{c.contractName}]: stateful CompSim certification = false (pubCount={pubCount})"
          return 1
        match Pipeline.compileHexSafe target with
        | .error err =>
            IO.eprintln s!"FAIL [{c.contractName}]: compileHexSafe failed: {repr err}"
            return 1
        | .ok gotHex =>
            let minOk :=
              match ANF.parseHex? gotHex with
              | some bs => CompSim.LargeScriptCheckers.checkMinimalDataBytesTR bs
              | none => false
            if !minOk then
              IO.eprintln s!"FAIL [{c.contractName}]: BIP-62 MINIMALDATA check failed"
              return 1
            let pass3Ok := Frontend.StatefulPass3MethodsVerify.typecheckSContractStrictM c
            if !pass3Ok && !pass3AllowedToFail allowPass3Negative c.contractName then
              IO.eprintln s!"FAIL [{c.contractName}]: stateful Pass-3 strict typecheck failed (pass3=false)"
              return 1
            let cleanOk :=
              if deployMode == "parametric-ctor" then
                match CompSim.ParametricCtorComplete.checkParametricStrictVerifyKind target with
                | some pk => pk.hasCleanStack
                | none => false
              else
                checkStatefulProgramCleanStack certTarget
            if deployMode != "parametric-ctor" && !cleanOk then
              IO.eprintln s!"FAIL [{c.contractName}]: stateful CLEANSTACK check failed"
              return 1
            let nBytes := gotHex.length / 2
            let theoremName :=
              match paramThm? with
              | some pt => pt
              | none =>
                  match fold, ecChanged, isDispatch with
                  | false, false, false => "ast_to_script_stateful_acceptAgrees_lowS"
                  | false, true,  false => "ast_to_script_ecOpt_stateful_acceptAgrees_lowS"
                  | true,  false, false => "ast_to_script_foldOn_stateful_acceptAgrees_lowS"
                  | true,  true,  false => "pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_unconditional_lowS"
                  | false, false, true  => "ast_to_script_statefulDispatch_acceptAgrees_lowS"
                  | false, true,  true  => "ast_to_script_ecOpt_statefulDispatch_acceptAgrees_lowS"
                  | true,  false, true  => "ast_to_script_foldOn_statefulDispatch_acceptAgrees_lowS"
                  | true,  true,  true  => "pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_unconditional_lowS"
            match expectedHex? with
            | some expHex =>
                if gotHex.toLower != expHex.toLower then
                  IO.eprintln s!"FAIL [{c.contractName}]: byte mismatch (lean={nBytes}B, ts={expHex.length / 2}B)"
                  return 1
                IO.println s!"OK [STATEFUL] {c.contractName}: WF=true pass3={pass3Ok} cert=true cleanStack={cleanOk} minimalData=true ({theoremName}, {deployMode}) {nBytes}B [byte-exact]"
                return 0
            | none =>
                IO.println s!"OK [STATEFUL] {c.contractName}: WF=true pass3={pass3Ok} cert=true cleanStack={cleanOk} minimalData=true ({theoremName}, {deployMode}) {nBytes}B"
                return 0
  else
    match ContractAST.fromJsonString raw with
    | .error err =>
        IO.eprintln s!"ERROR decoding stateless AST JSON: {err}"
        return 1
    | .ok c =>
        if !checkContractASTWF c then
          IO.eprintln s!"FAIL [{c.contractName}]: checkContractASTWF = false"
          return 1
        let anf := lowerContract c
        if fold && !checkFoldPruneSafeB anf then
          IO.eprintln s!"FAIL [{c.contractName}]: checkFoldPruneSafeB = false"
          return 1
        let folded := if fold then foldConstantsAndPrune anf else anf
        if !ANF.EcOptimize.checkEcOptSafeB folded then
          IO.eprintln s!"FAIL [{c.contractName}]: checkEcOptSafeB = false"
          return 1
        let target := ANF.EcOptimize.optimizeEcProgram folded
        let ecChanged := !(ANF.EcOptimize.optimizeEcTrace folded).isEmpty
        let pubCount := (target.methods.filter (·.isPublic)).length
        let isDispatch : Bool := decide (pubCount ≥ 2)
        let certDirect :=
          if isDispatch then
            compSimDispatchVerifiedB target || compSimDispatchFuelVerifiedB target
          else
            compSimCFVerifiedB target || compSimCFFuelVerifiedB target || compSimWotsTailVerifiedB target || compSimRawScriptVerifiedB target
        let (cert, deployMode, certTarget, paramThm?) :=
          if certDirect then (true, "direct", target, none)
          else
            match matchParametricCtorAstTheorem false fold isDispatch ecChanged target with
            | some pThm => (true, "parametric-ctor", target, some pThm)
            | none =>
                let cDep := bindCanonicalCtorPropsAST c
                let anfDep := lowerContract cDep
                let foldedDep := if fold then foldConstantsAndPrune anfDep else anfDep
                let targetDep := ANF.EcOptimize.optimizeEcProgram foldedDep
                let okDep :=
                  checkContractASTWF cDep &&
                  (!fold || checkFoldPruneSafeB anfDep) &&
                  ANF.EcOptimize.checkEcOptSafeB foldedDep &&
                  (if isDispatch then
                    compSimDispatchVerifiedB targetDep || compSimDispatchFuelVerifiedB targetDep
                  else
                    compSimCFVerifiedB targetDep || compSimCFFuelVerifiedB targetDep || compSimWotsTailVerifiedB targetDep || compSimRawScriptVerifiedB targetDep)
                (okDep, "canonical-ctor", targetDep, none)
        if !cert then
          IO.eprintln s!"FAIL [{c.contractName}]: stateless CompSim certification = false (pubCount={pubCount})"
          return 1
        match Pipeline.compileHexSafe target with
        | .error err =>
            IO.eprintln s!"FAIL [{c.contractName}]: compileHexSafe failed: {repr err}"
            return 1
        | .ok gotHex =>
            let minOk :=
              match ANF.parseHex? gotHex with
              | some bs => CompSim.LargeScriptCheckers.checkMinimalDataBytesTR bs
              | none => false
            if !minOk then
              IO.eprintln s!"FAIL [{c.contractName}]: BIP-62 MINIMALDATA check failed"
              return 1
            let pass3Ok := Frontend.Pass3MethodsVerify.typecheckContractStrictM c
            if !pass3Ok && !pass3AllowedToFail allowPass3Negative c.contractName then
              IO.eprintln s!"FAIL [{c.contractName}]: stateless Pass-3 strict typecheck failed (pass3=false)"
              return 1
            let cleanOk :=
              if deployMode == "parametric-ctor" then
                match CompSim.ParametricCtorComplete.checkParametricStrictVerifyKind target with
                | some pk => pk.hasCleanStack
                | none => false
              else
                checkStatelessProgramCleanStack certTarget ||
                (match target.methods.filter (·.isPublic), ANF.parseHex? gotHex with
                 | [m], some bs => CompSim.LargeScriptCheckers.checkCleanStackBytesTR bs m.params.length
                 | _, _ => false)
            if deployMode != "parametric-ctor" && !cleanOk then
              IO.eprintln s!"FAIL [{c.contractName}]: stateless CLEANSTACK check failed"
              return 1
            let nBytes := gotHex.length / 2
            let theoremName :=
              match paramThm? with
              | some pt => pt
              | none =>
                  match fold, ecChanged, isDispatch with
                  | false, false, false => "ast_to_script_cf_acceptAgrees"
                  | false, true,  false => "ast_to_script_ecOpt_cf_acceptAgrees"
                  | true,  false, false => "ast_to_script_foldOn_cf_acceptAgrees"
                  | true,  true,  false => "ast_to_script_foldOn_ecOpt_cf_acceptAgrees"
                  | false, false, true  => "ast_to_script_dispatch_acceptAgrees"
                  | false, true,  true  => "ast_to_script_ecOpt_dispatch_acceptAgrees"
                  | true,  false, true  => "ast_to_script_foldOn_dispatch_acceptAgrees"
                  | true,  true,  true  => "ast_to_script_foldOn_ecOpt_dispatch_acceptAgrees"
            match expectedHex? with
            | some expHex =>
                if gotHex.toLower != expHex.toLower then
                  IO.eprintln s!"FAIL [{c.contractName}]: byte mismatch (lean={nBytes}B, ts={expHex.length / 2}B)"
                  IO.eprintln s!"  lean={gotHex.take 200}"
                  IO.eprintln s!"  ts  ={expHex.toLower.take 200}"
                  return 1
                IO.println s!"OK [STATELESS] {c.contractName}: WF=true pass3={pass3Ok} cert=true cleanStack={cleanOk} minimalData=true ({theoremName}, {deployMode}) {nBytes}B [byte-exact]"
                return 0
            | none =>
                IO.println s!"OK [STATELESS] {c.contractName}: WF=true pass3={pass3Ok} cert=true cleanStack={cleanOk} minimalData=true ({theoremName}, {deployMode}) {nBytes}B"
                return 0

private def parseCliArgs : List String → Option String × Bool × Bool × Bool × Option String × Option String
  | [] => (none, false, false, false, none, none)
  | "--ast-json" :: p :: rest =>
      let (_, st, fl, neg, hx, hxf) := parseCliArgs rest
      (some p, st, fl, neg, hx, hxf)
  | "--stateful" :: rest =>
      let (p, _, fl, neg, hx, hxf) := parseCliArgs rest
      (p, true, fl, neg, hx, hxf)
  | "--fold" :: rest =>
      let (p, st, _, neg, hx, hxf) := parseCliArgs rest
      (p, st, true, neg, hx, hxf)
  | "--allow-pass3-negative" :: rest =>
      let (p, st, fl, _, hx, hxf) := parseCliArgs rest
      (p, st, fl, true, hx, hxf)
  | "--hex" :: h :: rest =>
      let (p, st, fl, neg, _, hxf) := parseCliArgs rest
      (p, st, fl, neg, some h, hxf)
  | "--hex-file" :: hf :: rest =>
      let (p, st, fl, neg, hx, _) := parseCliArgs rest
      (p, st, fl, neg, hx, some hf)
  | _ :: rest => parseCliArgs rest

def main (args : List String) : IO UInt32 := do
  let (astJson?, stateful, fold, allowPass3Negative, hex?, hexFile?) := parseCliArgs args
  match astJson? with
  | some p =>
      let resolvedHex? ← match hexFile? with
        | some hf =>
            let contents ← IO.FS.readFile hf
            pure (some contents.trimAscii.toString)
        | none => pure hex?
      return ← runAstJsonMode p stateful fold allowPass3Negative resolvedHex?
  | none => pure ()

  IO.println "=== Wave 9 + Wave 14 Frontend AST -> ANF -> [Fold] -> Script Verification Suite ==="
  let mut passed : Nat := 0
  let mut failed : Nat := 0

  -- 1. AST_P2PKH (symbolic cert + compilation)
  match ← compilePair astP2PKH false with
  | some _ => passed := passed + 1
  | none   => failed := failed + 1

  -- 2. AST_Arithmetic: (a + b) * c > 42
  match ← compilePair astArithmetic false with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      let m := astArithmetic.methods[0]!
      let cases : List (String × Int × Int × Int × Bool) :=
        [ ("arith_accept_48", 5, 3, 6, true)
        , ("arith_accept_43", 43, 0, 1, true)
        , ("arith_reject_42", 4, 3, 6, false)
        , ("arith_reject_neg", -5, 2, 10, false)
        , ("arith_accept_neg_neg", -5, -2, -7, true) ]
      for (nm, a, b, c, exp) in cases do
        let ok ← checkSingleWitness nm astArithmetic m bOff bOn
          [("a", .vBigint a), ("b", .vBigint b), ("c", .vBigint c)] exp
        if ok then passed := passed + 1 else failed := failed + 1

  -- 3. AST_MultiResultIf: flag ? (a+10)+(b+20) : (a-3)+(b*2) == expected
  match ← compilePair astMultiResultIf false with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      let m := astMultiResultIf.methods[0]!
      let cases : List (String × Bool × Int × Int × Int × Bool) :=
        [ ("if_true_accept", true, 5, 7, 42, true)
        , ("if_true_reject", true, 5, 7, 41, false)
        , ("if_false_accept", false, 10, 6, 19, true)
        , ("if_false_reject", false, 10, 6, 20, false)
        , ("if_true_neg_accept", true, -10, -20, 0, true)
        , ("if_false_zero_accept", false, 3, 0, 0, true) ]
      for (nm, fl, a, b, expV, exp) in cases do
        let ok ← checkSingleWitness nm astMultiResultIf m bOff bOn
          [("flag", .vBool fl), ("a", .vBigint a), ("b", .vBigint b), ("expected", .vBigint expV)] exp
        if ok then passed := passed + 1 else failed := failed + 1

  -- 4. AST_BoundedForLoop: init + (0 + 1 + 2 + 3) == expected
  match ← compilePair astBoundedForLoop false with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      let m := astBoundedForLoop.methods[0]!
      let cases : List (String × Int × Int × Bool) :=
        [ ("loop_accept_0", 0, 6, true)
        , ("loop_accept_10", 10, 16, true)
        , ("loop_accept_neg", -6, 0, true)
        , ("loop_reject_wrong", 10, 15, false) ]
      for (nm, initV, expV, exp) in cases do
        let ok ← checkSingleWitness nm astBoundedForLoop m bOff bOn
          [("init", .vBigint initV), ("expected", .vBigint expV)] exp
        if ok then passed := passed + 1 else failed := failed + 1

  -- 5. AST_ChainedHelpers: ((x + 1) * 2) + (bonus ? 5 : 0) == expected
  match ← compilePair astChainedHelpers false with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      let m := (astChainedHelpers.methods.filter (·.isPublic))[0]!
      let cases : List (String × Int × Bool × Int × Bool) :=
        [ ("chain_bonus_true_accept", 4, true, 15, true)
        , ("chain_bonus_true_reject", 4, true, 10, false)
        , ("chain_bonus_false_accept", 4, false, 10, true)
        , ("chain_bonus_false_reject", 4, false, 15, false)
        , ("chain_neg_accept", -3, true, 1, true)
        , ("chain_zero_accept", 0, false, 2, true) ]
      for (nm, x, bonus, expV, exp) in cases do
        let ok ← checkSingleWitness nm astChainedHelpers m bOff bOn
          [("x", .vBigint x), ("bonus", .vBool bonus), ("expected", .vBigint expV)] exp
        if ok then passed := passed + 1 else failed := failed + 1

  -- 6. AST_Dispatch3: 3 public methods + shared `scale(v) = 3*v + 1` + loop + invalid selectors
  match ← compilePair astDispatch3 true with
  | none => failed := failed + 1
  | some (bOff, bOn) =>
      have hLen : (astDispatch3.methods.filter (·.isPublic)).length = 3 := by decide
      let ok0a ← checkDispatchWitness "disp_sum_accept" astDispatch3 0 (by omega) bOff bOn
        [("a", .vBigint 5), ("b", .vBigint 4), ("expected", .vBigint 20)] true
      let ok0b ← checkDispatchWitness "disp_sum_reject" astDispatch3 0 (by omega) bOff bOn
        [("a", .vBigint 5), ("b", .vBigint 4), ("expected", .vBigint 19)] false
      let ok1a ← checkDispatchWitness "disp_diff_accept" astDispatch3 1 (by omega) bOff bOn
        [("a", .vBigint 20), ("b", .vBigint 4), ("expected", .vBigint 7)] true
      let ok1b ← checkDispatchWitness "disp_diff_reject" astDispatch3 1 (by omega) bOff bOn
        [("a", .vBigint 20), ("b", .vBigint 4), ("expected", .vBigint 8)] false
      let ok2a ← checkDispatchWitness "disp_loop_accept" astDispatch3 2 (by omega) bOff bOn
        [("base", .vBigint 3), ("expected", .vBigint 16)] true
      let ok2b ← checkDispatchWitness "disp_loop_reject" astDispatch3 2 (by omega) bOff bOn
        [("base", .vBigint 3), ("expected", .vBigint 15)] false
      let okInv1 ← checkInvalidSelector "disp_inv_neg1" bOff bOn (-1)
      let okInv2 ← checkInvalidSelector "disp_inv_3" bOff bOn 3
      let okInv3 ← checkInvalidSelector "disp_inv_99" bOff bOn 99
      for ok in [ok0a, ok0b, ok1a, ok1b, ok2a, ok2b, okInv1, okInv2, okInv3] do
        if ok then passed := passed + 1 else failed := failed + 1

  -- 7–10. Wave 14 StatefulSmartContract ASTs (Fold-OFF & Fold-ON low-S certification + compile)
  for (sc, isDisp) in
      [ (astStatefulCounterSingle, false)
      , (astStatefulCounterWithChange, false)
      , (astStatefulCounterIf, false)
      , (astStatefulCounterDispatch2, true) ] do
    let ok ← compileStatefulPair sc isDisp
    if ok then passed := passed + 1 else failed := failed + 1

  IO.println s!"=== FrontendVerify Summary: {passed} passed, {failed} failed ==="
  return if failed == 0 then 0 else 1
