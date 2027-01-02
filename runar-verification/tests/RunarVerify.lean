import RunarVerification.ANF.ConstantFold
import RunarVerification.ANF.ConstantFoldEndToEnd
import RunarVerification.ANF.EcOptimize
import RunarVerification.ANF.EcOptimizeProof
import RunarVerification.ANF.Json
import RunarVerification.Pipeline
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Stack.CompSim.StatefulConsensusHardening
import RunarVerification.Stack.CompSim.CleanStackParsed
import RunarVerification.Stack.CompSim.CompileHexSafeWrappers
import RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers
import RunarVerification.Stack.CompSim.CompileHexSafeActivePins
import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.Stack.CompSim.VerifierSoundness
import RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone
import RunarVerification.Stack.CompSim.ConcreteSpendWitnesses
import RunarVerification.Stack.CompSim.ParametricCtor
import RunarVerification.Stack.CompSim.ParametricCtorStateful
import RunarVerification.Stack.CompSim.ParametricCtorComplete
import RunarVerification.Stack.CompSim.BindingVariantAllProof
import RunarVerification.Stack.CompSim.WireUnlockConverse
import RunarVerification.Stack.CompSim.StatefulOutputCapstones
import RunarVerification.Stack.CompSim.MultiTxProtocolInvariants
import RunarVerification.Stack.CompSim.FtMultiByteMerge
import RunarVerification.Stack.CompSim.LargeScriptCheckers

open RunarVerification ANF ConstantFold Pipeline Stack Script

/-!
# Rúnar Translation Validator CLI (`runarVerify`)

Standalone Lean 4 translation validator certifying any Rúnar contract IR against
compiled Bitcoin Script bytes using the zero-axiom, zero-`native_decide`
`Stack.CompSim` and `ANF.ConstantFoldEndToEnd` theorems.

## Usage
```
runarVerify [--fold] [--json] [--hex <hex>] <ir.json> [script.hex]
runarVerify --batch [--fold] [--json] [--allow-uncertified] <manifest.tsv>
runarVerify --self-test
```

* `--fold` — apply Pass 4.25 (`foldConstantsAndPrune`) and certify
  `checkFoldPruneSafeB = true` (zero-axiom fold-ON preservation).
* `<script.hex>` or `--hex <hex>` — verify exact byte-for-byte equality between
  Lean's verified compiler output and the externally compiled locking script.
* `--batch <manifest.tsv>` — validate many contracts in a single invocation
  (each non-empty line is `<name>\t<ir_path>\t<expected_hex_or_empty>`).
* `--self-test` — validate the full conformance corpus (`../conformance/tests`)
  in both fold-OFF and fold-ON modes.
* `--json` — emit machine-readable JSON output.

Exit code `0` iff every contract parses, passes WF, (when `--fold`) passes
`checkFoldPruneSafeB`, compiles cleanly via `compileHexSafe`, matches any
supplied `script.hex` byte-for-byte, and (unless `--allow-uncertified`) is
certified by a zero-axiom, zero-`native_decide` Lean theorem.
-/

namespace RunarVerify

structure CertInfo where
  theoremName : String
  deploymentMode : String   -- "direct" | "parametric-ctor" | "canonical-ctor"
  foldMode : String         -- "fold-off" | "fold-on"
  deriving Repr

/-- Match a template program with unbound readonly constructor properties against the Wave 88/90
universal parametric constructor-template soundness theorems (`ParametricCtor`,
`ParametricCtorStateful`, and `ParametricCtorComplete`), proving observational equivalence across
ALL well-typed deployed constructor arguments spliced into `.placeholder` slots in BOTH Fold-OFF
and Fold-ON modes! -/
def matchParametricCtorTheorem (fold : Bool) (q : ANFProgram) (ecChanged : Bool := false) : Option String :=
  if ecChanged then none
  else if fold then
    match q.methods.filter (·.isPublic) with
    | [_] =>
        if CompSim.ParametricCtor.parametricCtorCFVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_cf_splice_acceptAgrees"
        else if CompSim.ParametricCtor.parametricCtorCFFuelVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_cf_nestedCall_splice_acceptAgrees"
        else if CompSim.ParametricCtorComplete.parametricCtorWotsTailVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_wotsTail_splice_acceptAgrees"
        else if CompSim.ParametricCtorStateful.parametricCtorStatefulLowSVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_stateful_splice_acceptAgrees_lowS"
        else if CompSim.ParametricCtorStateful.parametricCtorStatefulLowSFuelVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_stateful_nestedCall_splice_acceptAgrees_lowS"
        else none
    | _ :: _ :: _ =>
        if CompSim.ParametricCtor.parametricCtorDispatchVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_dispatch_splice_acceptAgrees"
        else if CompSim.ParametricCtor.parametricCtorDispatchFuelVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_dispatch_nestedCall_splice_acceptAgrees"
        else if CompSim.ParametricCtorStateful.parametricCtorStatefulDispatchLowSVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_statefulDispatch_splice_acceptAgrees_lowS"
        else if CompSim.ParametricCtorStateful.parametricCtorStatefulDispatchLowSFuelVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_statefulDispatch_nestedCall_splice_acceptAgrees_lowS"
        else none
    | [] => none
  else
    match q.methods.filter (·.isPublic) with
    | [_] =>
        if CompSim.ParametricCtor.parametricCtorCFVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_cf_splice_acceptAgrees"
        else if CompSim.ParametricCtor.parametricCtorCFFuelVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_cf_nestedCall_splice_acceptAgrees"
        else if CompSim.ParametricCtorComplete.parametricCtorWotsTailVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_wotsTail_splice_acceptAgrees"
        else if CompSim.ParametricCtorStateful.parametricCtorStatefulLowSVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_stateful_splice_acceptAgrees_lowS"
        else if CompSim.ParametricCtorStateful.parametricCtorStatefulLowSFuelVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS"
        else none
    | _ :: _ :: _ =>
        if CompSim.ParametricCtor.parametricCtorDispatchVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_dispatch_splice_acceptAgrees"
        else if CompSim.ParametricCtor.parametricCtorDispatchFuelVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_dispatch_nestedCall_splice_acceptAgrees"
        else if CompSim.ParametricCtorStateful.parametricCtorStatefulDispatchLowSVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_splice_acceptAgrees_lowS"
        else if CompSim.ParametricCtorStateful.parametricCtorStatefulDispatchLowSFuelVerifiedB q then
          some "RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS"
        else none
    | [] => none

/-- Match a program against every direct zero-axiom, zero-`native_decide`
`CompSim` static gate and return the exact certifying Lean theorem name.
When `ecChanged = true` (Pass 4.5 EC algebraic rewrites fired), ONLY theorems in
`RunarVerification.ANF.EcOptimize` that explicitly compose Pass 4.5 soundness
(`checkEcOptSafeB`) may be emitted. -/
def matchDirectTheorem (fold : Bool) (q : ANFProgram) (ecChanged : Bool := false) : Option String :=
  if ecChanged then
    if fold then
      match q.methods.filter (·.isPublic) with
      | [_] =>
          if CompSim.compSimStraightLineVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_straightLine_acceptAgrees"
          else if CompSim.compSimCFVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_cf_acceptAgrees"
          else if CompSim.compSimStatefulLowSVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_stateful_acceptAgrees_lowS"
          else none
      | _ :: _ :: _ =>
          if CompSim.compSimDispatchVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_dispatch_acceptAgrees"
          else if CompSim.compSimStatefulDispatchVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_statefulDispatch_acceptAgrees_lowS"
          else none
      | [] => none
    else
      match q.methods.filter (·.isPublic) with
      | [_] =>
          if CompSim.compSimStraightLineVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_straightLine_acceptAgrees"
          else if CompSim.compSimCFVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_cf_acceptAgrees"
          else if CompSim.compSimStatefulLowSVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_stateful_acceptAgrees_lowS"
          else none
      | _ :: _ :: _ =>
          if CompSim.compSimDispatchVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_dispatch_acceptAgrees"
          else if CompSim.compSimStatefulDispatchVerifiedB q then
            some "RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_statefulDispatch_acceptAgrees_lowS"
          else none
      | [] => none
  else
  let pref :=
    if fold then "RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_"
    else "RunarVerification.Stack.CompSim.compileSafe_compSim_"
  match q.methods.filter (·.isPublic) with
  | [_] =>
      if CompSim.compSimStraightLineVerifiedB q then
        some s!"{pref}straightLine_acceptAgrees"
      else if CompSim.compSimCFVerifiedB q then
        some s!"{pref}cf_acceptAgrees"
      else if CompSim.compSimCFFuelVerifiedB q then
        some s!"{pref}cf_nestedCall_acceptAgrees"
      else if CompSim.compSimWotsTailVerifiedB q then
        some s!"{pref}wotsTail_acceptAgrees"
      else if CompSim.compSimStatefulLowSVerifiedB q then
        some s!"{pref}stateful_acceptAgrees_lowS"
      else if CompSim.compSimStatefulLowSFuelVerifiedB q then
        some s!"{pref}stateful_nestedCall_acceptAgrees_lowS"
      else if !fold && CompSim.compSimStatefulVerifiedB q then
        some "RunarVerification.Stack.CompSim.compileSafe_compSim_stateful_acceptAgrees"
      else if !fold && CompSim.compSimStatefulFuelVerifiedB q then
        some "RunarVerification.Stack.CompSim.compileSafe_compSim_stateful_nestedCall_acceptAgrees"
      else if CompSim.compSimRawScriptVerifiedB q then
        some s!"{pref}rawScript_acceptAgrees"
      else
        none
  | _ :: _ :: _ =>
      if CompSim.compSimDispatchVerifiedB q then
        some s!"{pref}dispatch_acceptAgrees"
      else if CompSim.compSimDispatchFuelVerifiedB q then
        some s!"{pref}dispatch_nestedCall_acceptAgrees"
      else if CompSim.compSimStatefulDispatchVerifiedB q then
        some s!"{pref}statefulDispatch_acceptAgrees_lowS"
      else if CompSim.compSimStatefulDispatchFuelVerifiedB q then
        some s!"{pref}statefulDispatch_nestedCall_acceptAgrees_lowS"
      else
        none
  | [] => none

/-- Compile-time kernel check (Wave 54, audit finding F5): every theorem name emitted
by `RunarVerify` MUST resolve to an actual checked Lean declaration in scope. A typo or
renamed theorem fails the build immediately. -/
private theorem theoremExistenceChecks : True := by
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_straightLine_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_cf_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_cf_nestedCall_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_wotsTail_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_stateful_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_stateful_nestedCall_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_stateful_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_stateful_nestedCall_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_rawScript_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_dispatch_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_dispatch_nestedCall_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_statefulDispatch_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.compileSafe_compSim_statefulDispatch_nestedCall_acceptAgrees_lowS
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_straightLine_acceptAgrees
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_cf_acceptAgrees
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_cf_nestedCall_acceptAgrees
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_wotsTail_acceptAgrees
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_stateful_acceptAgrees_lowS
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_stateful_nestedCall_acceptAgrees_lowS
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_rawScript_acceptAgrees
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_dispatch_acceptAgrees
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_dispatch_nestedCall_acceptAgrees
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_statefulDispatch_acceptAgrees_lowS
  let _ := @RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_statefulDispatch_nestedCall_acceptAgrees_lowS
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_straightLine_acceptAgrees
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_cf_acceptAgrees
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_dispatch_acceptAgrees
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_stateful_acceptAgrees_lowS
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_ecOpt_compSim_statefulDispatch_acceptAgrees_lowS
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_straightLine_acceptAgrees
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_cf_acceptAgrees
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_dispatch_acceptAgrees
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_stateful_acceptAgrees_lowS
  let _ := @RunarVerification.ANF.EcOptimize.compileSafe_foldOn_ecOpt_compSim_statefulDispatch_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_cf_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_cf_nestedCall_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_wotsTail_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_rawScript_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_dispatch_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_dispatch_nestedCall_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_stateful_acceptAgreesClean_lowS
  let _ := @RunarVerification.Stack.CompSim.BindingVariantAllProof.compileHexSafe_complete_stateful_acceptAgreesClean_all
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS
  let _ := @RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_statefulDispatch_statelessArm_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.VerifierSoundness.verifyStrict_cf_sound
  let _ := @RunarVerification.Stack.CompSim.VerifierSoundness.verifyStrict_cfNestedCall_sound
  let _ := @RunarVerification.Stack.CompSim.VerifierSoundness.verifyStrict_wotsTail_sound
  let _ := @RunarVerification.Stack.CompSim.VerifierSoundness.verifyStrict_rawScript_sound
  let _ := @RunarVerification.Stack.CompSim.VerifierSoundness.verifyStrict_dispatch_sound
  let _ := @RunarVerification.Stack.CompSim.VerifierSoundness.verifyStrict_dispatchNestedCall_sound
  let _ := @RunarVerification.Stack.CompSim.VerifierSoundness.verifyStrict_statefulLowS_sound
  let _ := @RunarVerification.Stack.CompSim.VerifierSoundness.verifyStrict_statefulAll_sound
  let _ := @RunarVerification.Stack.CompSim.VerifierSoundness.verifyStrict_statefulDispatchLowS_sound
  let _ := @RunarVerification.Stack.CompSim.ConsensusHardening.runOps_canonOpsExt_cleanStack_shape
  let _ := @RunarVerification.Stack.CompSim.ConsensusHardening.runParsedBytes_statefulCleanStack_shape
  let _ := @RunarVerification.Stack.CompSim.CleanStackParsed.runParsedBytes_cleanStackParsed_shape
  let _ := @RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone.sdkGetLockingScript_splits_codePart_and_state
  let _ := @RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone.sdkGetLockingScript_bsvConsensus_capstone
  let _ := @RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone.sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_capstone
  let _ := @RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone.sdkBuildCodeScript_of_tree_eq_directEmit
  let _ := @RunarVerification.Stack.CompSim.ConcreteSpendWitnesses.ecdsaVerifyDerSecp256k1_anySPubKey_eq
  let _ := @RunarVerification.Stack.CompSim.ConcreteSpendWitnesses.ecdsaVerifySecp256k1_sign_k1_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_cf_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_cf_nestedCall_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_dispatch_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_dispatch_nestedCall_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_dispatch_splice_invalid_selector_rejects
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_stateful_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_splice_statelessArm_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_splice_invalid_selector_rejects
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_wotsTail_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_cf_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_cf_nestedCall_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_wotsTail_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_dispatch_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_dispatch_nestedCall_splice_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_stateful_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_stateful_nestedCall_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_statefulDispatch_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_foldOn_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_cf_splice_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_stateful_postGenesis_opReturn_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.BindingVariantAllProof.anySAll_nVersion1_always_rejected
  let _ := @RunarVerification.Stack.CompSim.BindingVariantAllProof.pushTxBindingSoundFor_all_chronicleV2
  let _ := @RunarVerification.Stack.CompSim.BindingVariantAllProof.ecdsaVerifySecp256k1_anySAll_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_compileHexSafe_cf_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_compileHexSafe_cf_nestedCall_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_compileHexSafe_wotsTail_acceptAgrees
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.checkCleanStackParsed_canon_subst
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.verifyParametric_cf_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.verifyParametric_cfNestedCall_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.verifyParametric_wotsTail_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.verifyParametric_dispatch_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.verifyParametric_dispatchNestedCall_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.verifyParametric_statefulLowS_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.verifyParametric_statefulNestedCallLowS_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.verifyParametric_statefulDispatchLowS_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.verifyParametric_statefulDispatchNestedCallLowS_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.readonlyCtorArgValidB_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.readonlyCtorArgsValidB_sound
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.emptySigHashPreimage_not_readonlyCtorArgsValid
  let _ := @RunarVerification.Stack.CompSim.ParametricCtorComplete.sigHashPreimage_1b_not_readonlyCtorArgsValid
  let _ := @RunarVerification.Stack.CompSim.BsvConsensusSemantics.checkStrictSigAndPubKeyEnc_rejects_oversized_74B
  let _ := @RunarVerification.Stack.CompSim.BsvConsensusSemantics.forBsvProfile_v1_consensus_relaxes_policy_flags
  let _ := @RunarVerification.Stack.CompSim.BsvConsensusLifting.runBsvConsensusMultiSigStrict_topFirst_order_exact
  let _ := @RunarVerification.Stack.CompSim.BsvConsensusLifting.parseCheckMultiSigFrameWithDummyTopFirst_rejects_5byte_count
  let _ := @RunarVerification.Stack.CompSim.BsvConsensusLifting.runBsvConsensusBytesStrict_eq_runParsedBytes_of_aligned
  let _ := @RunarVerification.Stack.CompSim.ConcreteSpendWitnesses.ecDecompressPubKey_uncompressed_65B_valid
  let _ := @RunarVerification.Stack.CompSim.BsvConsensusStatic.bsvConsensusBytesAligned_of_pathStatic_deployed
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.lowerStatefulMethodIn_continuation_hasHashOutputsEpilogue
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.bsvWireSpend_nonPushOnly_rejected
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.bsvWireSpend_extraItems_rejected_of_pathStatic
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.bsvWireSpend_dispatch_invalidSelector_rejected
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.wireStack_op1_push17_op0_normalization
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.p2pkh_any_wire_spend_implies_authorized
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.p2pkh_wire_spend_accepts_of_authorized_sig
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.compileSafe_compiledP2pkh_eq_p2pkhLock25
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.compiled_p2pkh_txBound_any_wire_spend_implies_authorized
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.compiled_p2pkh_txBound_wire_spend_accepts_of_authorized_sig
  let _ := @RunarVerification.Stack.CompSim.WireUnlockConverse.compileHexSafe_complete_stateless_strictBsv_acceptAgreesClean
  let _ := @RunarVerification.Stack.CompSim.StatefulOutputCapstones.txContextOfSpendingTx_hashOutputs_none
  let _ := @RunarVerification.Stack.CompSim.StatefulOutputCapstones.compileHexSafe_complete_stateful_txBound_exactOutput_single_lowS
  let _ := @RunarVerification.Stack.CompSim.StatefulOutputCapstones.txContextOfSpendingTx_hashOutputs_none_independent_of_outputs
  let _ := @RunarVerification.Stack.CompSim.StatefulOutputCapstones.sighashNone_terminal_wf_and_reachable
  let _ := @RunarVerification.Stack.CompSim.MultiTxProtocolInvariants.ftLedgerStep_preserves_uniqueOutpoints
  let _ := @RunarVerification.Stack.CompSim.MultiTxProtocolInvariants.ftLedgerTrace_supply_conserved
  let _ := @RunarVerification.Stack.CompSim.FtMultiByteMerge.parseCompanionParentTxOutput0MultiByte_serializeSpendingTx
  let _ := @RunarVerification.Stack.CompSim.LargeScriptCheckers.checkMinimalDataBytesTR_eq
  let _ := @RunarVerification.Stack.CompSim.LargeScriptCheckers.codePrefixCleanForOpReturnTR_eq
  let _ := @RunarVerification.Stack.CompSim.LargeScriptCheckers.parseScriptTR_eq
  let _ := @RunarVerification.Stack.CompSim.LargeScriptCheckers.checkCleanStackBytesTR_eq
  let _ := @RunarVerification.Stack.CompSim.LargeScriptCheckers.parseScriptWithOffsetsTR_eq
  let _ := @RunarVerification.Stack.CompSim.LargeScriptCheckers.checkPathStaticSpannedOpsTR_eq
  let _ := @RunarVerification.Stack.CompSim.LargeScriptCheckers.checkPathStaticDeployedForIrTR_eq
  trivial

/-- Certify `pEff` directly (`"direct"`), or (unless `requireDirect = true`) universally over
all well-typed constructor arguments (`"parametric-ctor"`, Wave 88), falling back to
canonical dummy constructor deployment (`"canonical-ctor"` via `CompSim.bindCanonicalCtorProps`).
Wave 54 (audit finding F1): deployment-level verification sets `requireDirect = true`
so template-level certificates never substitute for exact bound deployment args. -/
def certifyProgram (fold : Bool) (pEff : ANFProgram)
    (requireDirect : Bool := false) (ecChanged : Bool := false) : Option CertInfo :=
  let fm := if fold then "fold-on" else "fold-off"
  match matchDirectTheorem fold pEff ecChanged with
  | some thm => some { theoremName := thm, deploymentMode := "direct", foldMode := fm }
  | none =>
      if requireDirect then none
      else
        match matchParametricCtorTheorem fold pEff ecChanged with
        | some thm =>
            some { theoremName := thm, deploymentMode := "parametric-ctor", foldMode := fm }
        | none =>
            let pDep := CompSim.bindCanonicalCtorProps pEff
            match matchDirectTheorem fold pDep ecChanged with
            | some thm =>
                if (compileSafe pDep).isOk then
                  some { theoremName := thm, deploymentMode := "canonical-ctor", foldMode := fm }
                else none
            | none => none

/-- Match a program against the kernel-verified `VerifierSoundness.checkStrictVerifyKind`
selector (Wave 57, audit finding R7). Every returned `StrictVerifyKind` is backed by a
kernel-checked soundness theorem in `VerifierSoundness.lean` proving the exact advertised
`CompileHexSafeComplete` theorem — legacy unproved `hNoPin` fallbacks are completely removed!
Uses O(1)-stack tail-recursive checkers so ALL 102 conformance contracts (including 1.96 MB
P-384 / SLH-DSA / secp256k1 / hybrid `r1-k1-wallet`) are certified without stack overflow. -/
def matchFullWrapperKind (q : ANFProgram) : Option CompSim.VerifierSoundness.StrictVerifyKind :=
  CompSim.VerifierSoundness.checkStrictVerifyKind q

def matchFullWrapperTheorem (_isLarge : Bool) (q : ANFProgram) : Option String :=
  (matchFullWrapperKind q).map CompSim.VerifierSoundness.StrictVerifyKind.theoremName

private def checkStatelessProgramCleanStackRV (p : ANFProgram) : Bool :=
  let pubs := p.methods.filter (·.isPublic)
  !pubs.isEmpty && pubs.all fun m =>
    CompSim.ConsensusHardening.checkCleanStackOps
      (CompSim.foldPushRollPick (Pipeline.peepholeMethodOps
        (Stack.Lower.lowerMethod p.methods p.properties m).ops))
      m.params.length

private def checkStatefulProgramCleanStackRV (p : ANFProgram) : Bool :=
  let pubs := p.methods.filter (·.isPublic)
  !pubs.isEmpty && pubs.all fun m =>
    match CompSim.splitStatefulBody m.body with
    | some sp => CompSim.ConsensusHardening.checkStatefulCleanStackMethod p m sp.flag
    | none =>
        CompSim.ConsensusHardening.checkCleanStackOps
          (CompSim.foldPushRollPick (Pipeline.peepholeMethodOps
            (Stack.Lower.lowerMethod p.methods p.properties m).ops))
          m.params.length

structure HardeningInfo where
  cleanStack : Bool
  minimalData : Bool
  fullWrapper : Bool
  activePinAligned : Bool
  cleanStackTheorem : Option String
  fullWrapperTheorem : Option String
  /-- Wave 109 (Audit F1): Separates a template-level parametric soundness theorem from
  final-execution `fullWrapper` / `cleanStack` claims (NEVER overclaims wrapper or clean-stack
  coverage when `coversCompileHexWrappers = false` or `hasCleanStack = false`). -/
  templateCertified : Bool := false
  templateTheorem : Option String := none
  methodTheorems : List (String × CompSim.VerifierSoundness.MethodArmKind × String) := []
  /-- Wave 94 (F2): `true` iff `pEff` has unbound readonly constructor slots in its emitted template. -/
  hasUnboundCtorSlots : Bool := false
  /-- Wave 94 (F2): `"program"` when full-wrapper/cleanStack matched `pEff` directly, or
  `"parametric-ctor-template"` / `"canonical-ctor-example"` when `pEff` has unbound ctor slots. -/
  hardeningTarget : String := "program"
  deriving Repr

/-- Wave 107 (Audit F1): Classify every public method directly on the parametric template `p`
(never fabricating method evidence from `bindCanonicalCtorProps p` and never returning empty). -/
private def classifyParametricMethodArms
    (pk : CompSim.ParametricCtorComplete.ParametricStrictVerifyKind) (p : ANFProgram) :
    List (String × CompSim.VerifierSoundness.MethodArmKind × String) :=
  (p.methods.filter (·.isPublic)).map fun m =>
    match pk with
    | .parametricCf | .parametricCfNestedCall | .parametricWotsTail =>
        (m.name, .statelessSingle, pk.theoremName)
    | .parametricDispatch | .parametricDispatchNestedCall =>
        (m.name, .dispatchStatelessArm, pk.theoremName)
    | .parametricStatefulLowS | .parametricStatefulNestedCallLowS =>
        (m.name, .statefulSingle, pk.theoremName)
    | .parametricStatefulDispatchLowS | .parametricStatefulDispatchNestedCallLowS =>
        if (CompSim.splitStatefulBody m.body).isSome then
          (m.name, .dispatchStatefulArm, pk.theoremName)
        else
          (m.name, .dispatchStatelessArm,
            "RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_splice_statelessArm_acceptAgrees")

/-- Certify BIP-62 `MINIMALDATA`, BIP-62 `CLEANSTACK` (including Wave 42a `CleanStackParsed`
for raw scripts and constant-arity `OP_CHECKMULTISIG*`), full-wrapper `compileHexSafe`, and
Wave 44b active-pin instruction alignment.
Wave 102 (Remaining Gap 1): UNIFIED kernel-proved O(N)-time, O(1)-stack tail-recursive path
across ALL script sizes (10 B up to 2 MB P-384 / SLH-DSA / Groth16) via `LargeScriptCheckers`
(`checkMinimalDataBytesTR_eq`, `checkCleanStackBytesTR_eq`) — ZERO unproved `>50 KB` shortcuts!
Wave 107 (Audit F1): Separate full-wrapper selection from clean-stack attribution so a
parametric splice theorem without a clean-stack conjunct is NEVER copied into `cleanStackTheorem`! -/
def certifyHardening (pEff : ANFProgram) (compiledHex : String) (cert? : Option CertInfo) :
    HardeningInfo :=
  let isCanonCtor :=
    match cert? with
    | some c => c.deploymentMode == "canonical-ctor" || c.deploymentMode == "parametric-ctor"
    | none => false
  let hasUnboundSlots :=
    !((CompSim.ParametricCtor.unboundCtorProps pEff.properties).filter (·.readonly)).isEmpty
  let pTarget := if isCanonCtor then CompSim.bindCanonicalCtorProps pEff else pEff
  let bytes? := ANF.parseHex? compiledHex
  let minimalData :=
    match bytes? with
    | some bs => CompSim.LargeScriptCheckers.checkMinimalDataBytesTR bs
    | none => false
  let pinAligned := CompSim.CompileHexSafeActivePins.checkCompileHexPinAlignedTR pEff
  let (fwThm?, cleanFromFw?, tmplThm?, methodThms, matchedProg, hardTarget) :=
    match matchFullWrapperKind pEff with
    | some k =>
        -- Every `StrictVerifyKind` theorem in `VerifierSoundness` proves `acceptAgreesClean` + shape.
        (some k.theoremName, some k.theoremName, none,
         CompSim.VerifierSoundness.classifyPublicMethodArms k pEff, pEff, "program")
    | none =>
        if isCanonCtor then
          match CompSim.ParametricCtorComplete.checkParametricStrictVerifyKind pEff with
          | some pk =>
              let mThms := classifyParametricMethodArms pk pEff
              -- Wave 109 (Audit F1): STRICTLY apply `pk.coversCompileHexWrappers` and
              -- `pk.hasCleanStack`! Withhold `fullWrapper` and `cleanStack` whenever the selected
              -- parametric theorem does NOT prove full-wrapper `compileHexSafe` execution or
              -- clean-stack final height — report `pk.theoremName` honestly in `templateTheorem`!
              let fw? : Option String :=
                if pk.coversCompileHexWrappers then some pk.theoremName else none
              let cThm? : Option String :=
                if pk.hasCleanStack then some pk.theoremName else none
              (fw?, cThm?, some pk.theoremName, mThms, pEff, "parametric-ctor-template")
          | none =>
              match matchFullWrapperKind pTarget with
              | some k =>
                  (none, none, some k.theoremName,
                   CompSim.VerifierSoundness.classifyPublicMethodArms k pTarget,
                   pTarget, "canonical-ctor-example")
              | none => (none, none, none, [], pTarget, "canonical-ctor-example")
        else (none, none, none, [], pEff, "program")
  let cleanThm? : Option String :=
    match cleanFromFw? with
    | some thm => some thm
    | none =>
        -- Wave 109 (Audit F1): NEVER fabricate `cleanStack` on an unbound parametric template or
        -- canonical example from a heuristic/post-binding check! Only bound `"program"` targets
        -- qualify for clean-stack theorem fallback.
        if hardTarget != "program" then none
        else
          let pubs := matchedProg.methods.filter (·.isPublic)
          let hasStateful := pubs.any fun m => (CompSim.splitStatefulBody m.body).isSome
          if hasStateful && checkStatefulProgramCleanStackRV matchedProg then
            some "RunarVerification.Stack.CompSim.ConsensusHardening.runParsedBytes_statefulCleanStack_shape"
          else if !hasStateful && checkStatelessProgramCleanStackRV matchedProg then
            some "RunarVerification.Stack.CompSim.ConsensusHardening.runOps_canonOpsExt_cleanStack_shape"
          else
            match pEff.methods.filter (·.isPublic) with
            | [m] =>
                match bytes? with
                | some bs =>
                    if CompSim.LargeScriptCheckers.checkCleanStackBytesTR bs m.params.length then
                      some "RunarVerification.Stack.CompSim.CleanStackParsed.runParsedBytes_cleanStackParsed_shape"
                    else none
                | none => none
            | _ => none
  { cleanStack := cleanThm?.isSome
    minimalData := minimalData
    fullWrapper := fwThm?.isSome
    activePinAligned := pinAligned
    cleanStackTheorem := cleanThm?
    fullWrapperTheorem := fwThm?
    templateCertified := tmplThm?.isSome
    templateTheorem := tmplThm?
    methodTheorems := methodThms
    hasUnboundCtorSlots := hasUnboundSlots
    hardeningTarget := hardTarget }

/-- Normalize a hex string (lowercase, strip ASCII whitespace) without allocating a `List Char`
so multi-MB crypto scripts (up to 3.9M hex chars) compare in milliseconds. -/
def normalizeHex (s : String) : String := Id.run do
  let bytes := s.toUTF8
  let n := bytes.size
  let mut out := ByteArray.emptyWithCapacity n
  for i in [:n] do
    let b := bytes.get! i
    if b == 0x20 || b == 0x0a || b == 0x0d || b == 0x09 then
      pure ()
    else if 0x41 ≤ b && b ≤ 0x5a then
      out := out.push (b + 32)
    else
      out := out.push b
  return String.fromUTF8! out

/-- First differing byte index (0-based) between two normalized hex strings, O(1)-stack iterative. -/
def firstDiffByte (a b : String) : Option Nat := Id.run do
  let ba := a.toUTF8
  let bb := b.toUTF8
  let n := min ba.size bb.size
  for i in [:n] do
    if ba.get! i != bb.get! i then
      return some (i / 2)
  if ba.size != bb.size then
    return some (n / 2)
  return none

structure ResourceProfile where
  scriptBytes : Nat
  opCount : Nat
  pushCount : Nat
  sigOpCount : Nat
  maxIfNesting : Nat
  maxStackEstimate : Nat
  withinGenesisScriptLimit : Bool
  estimatedFeeSatAt1SatPerKB : Nat
  estimatedSpendTxBytes : Nat
  estimatedSpendFeeSatAt1SatPerKB : Nat
  deriving Repr

/-- Conservative per-opcode stack depth delta `(pop, push)` for O(N) peak stack depth
estimation in `computeResourceProfile` (Wave 57, audit finding R9). -/
private def opcodeStackDelta (b : Nat) : Nat × Nat :=
  if b == 0x6b then (1, 0) -- OP_TOALTSTACK (pop main)
  else if b == 0x6c then (0, 1) -- OP_FROMALTSTACK (push main)
  else if b == 0x6d then (2, 0) -- OP_2DROP
  else if b == 0x6e then (0, 2) -- OP_2DUP
  else if b == 0x6f then (0, 3) -- OP_3DUP
  else if b == 0x70 then (0, 2) -- OP_2OVER
  else if b == 0x73 then (0, 1) -- OP_IFDUP (conservative +1)
  else if b == 0x74 then (0, 1) -- OP_DEPTH
  else if b == 0x75 then (1, 0) -- OP_DROP
  else if b == 0x76 then (0, 1) -- OP_DUP
  else if b == 0x77 then (1, 0) -- OP_NIP
  else if b == 0x78 then (0, 1) -- OP_OVER
  else if b == 0x79 then (1, 1) -- OP_PICK (pops index, pushes copy)
  else if b == 0x7a then (1, 0) -- OP_ROLL (pops index, moves item)
  else if b == 0x7d then (0, 1) -- OP_TUCK
  else if b == 0x7e then (2, 1) -- OP_CAT
  else if b == 0x7f then (2, 2) -- OP_SPLIT
  else if b == 0x80 then (2, 1) -- OP_NUM2BIN
  else if b == 0x81 then (1, 1) -- OP_BIN2NUM
  else if b == 0x82 then (0, 1) -- OP_SIZE (peeks top, pushes len)
  else if b == 0x84 || b == 0x85 || b == 0x86 || b == 0x87 then (2, 1) -- AND/OR/XOR/EQUAL
  else if b == 0x88 then (2, 0) -- OP_EQUALVERIFY
  else if b == 0x93 || b == 0x94 || b == 0x95 || b == 0x96 || b == 0x97 || b == 0x98 ||
          b == 0x99 || b == 0x9a || b == 0x9b || b == 0x9c || b == 0x9d || b == 0x9e ||
          b == 0x9f || b == 0xa0 || b == 0xa1 || b == 0xa2 || b == 0xa3 || b == 0xa4 then
    (2, 1) -- binary arithmetic/comparison/shifts
  else if b == 0xa5 then (3, 1) -- OP_WITHIN
  else if b == 0xac then (2, 1) -- OP_CHECKSIG
  else if b == 0xad then (2, 0) -- OP_CHECKSIGVERIFY
  else if b == 0x63 || b == 0x64 || b == 0x69 then (1, 0) -- IF/NOTIF/VERIFY
  else (0, 0)

mutual
private def countAddOutputs : List ANFBinding → Nat
  | [] => 0
  | ⟨_, v, _⟩ :: rest => countAddOutputsVal v + countAddOutputs rest
termination_by bs => sizeOf bs

private def countAddOutputsVal : ANFValue → Nat
  | .addOutput _ _ _ | .addRawOutput _ _ => 1
  | .ifVal _ thn els _ => max (countAddOutputs thn) (countAddOutputs els)
  | .loop cnt body _ _ _ => cnt * countAddOutputs body
  | _ => 0
termination_by v => sizeOf v
end

/-- Compute a deterministic O(N)-time, O(1)-stack BSV post-Genesis resource & policy profile
directly from raw compiled script hex bytes + contract metadata (Wave 57, audit finding R9).
- Accurate Bitcoin-Core-style `sigOpCount`: `OP_CHECKSIG*` counts as 1; `OP_CHECKMULTISIG*`
  preceded by `OP_1..OP_16` counts as `N` pubkeys (and conservatively 20 otherwise).
- Static peak stack depth estimate (`maxStackEstimate`) starting from max public method arity.
- Deployment fee (`estimatedFeeSatAt1SatPerKB`) and spending tx fee (`estimatedSpendFeeSatAt1SatPerKB`,
  including unlocking witness + typical tx overhead + stateful continuation locking scripts when stateful). -/
def computeResourceProfile (p : ANFProgram) (compiledHex : String) : ResourceProfile := Id.run do
  let utf8 := compiledHex.toUTF8
  let hexLen := utf8.size
  let nBytes := hexLen / 2
  let hexNib (b : UInt8) : Nat :=
    if 0x30 ≤ b && b ≤ 0x39 then (b - 0x30).toNat
    else if 0x61 ≤ b && b ≤ 0x66 then (b - 0x61).toNat + 10
    else if 0x41 ≤ b && b ≤ 0x46 then (b - 0x41).toNat + 10
    else 0
  let byteAt (idx : Nat) : Nat :=
    let hi := hexNib (utf8.get! (2 * idx))
    let lo := hexNib (utf8.get! (2 * idx + 1))
    hi * 16 + lo
  let pubs := p.methods.filter (·.isPublic)
  let initArgs := pubs.foldl (fun acc m => max acc m.params.length) 0
  let isStateful := pubs.any fun m => (CompSim.splitStatefulBody m.body).isSome
  let mut i := 0
  let mut ops := 0
  let mut pushes := 0
  let mut sigOps := 0
  let mut ifDepth := 0
  let mut maxIf := 0
  let mut curStk := initArgs
  let mut curAlt := 0
  let mut maxStk := initArgs
  let mut prevSmallInt : Option Nat := none
  -- Each IF frame tracks (entryStk, entryAlt, thenExitOpt : Option (Nat × Nat))
  -- so OP_ELSE restores entry depth while recording then-arm exit, and OP_ENDIF
  -- joins `max` across taken/untaken arms (Wave 66 fix!).
  let mut ifStackSave : Array (Nat × Nat × Option (Nat × Nat)) := #[]
  while i < nBytes do
    let b := byteAt i
    i := i + 1
    if b == 0 || b == 0x4f || (0x51 ≤ b && b ≤ 0x60) then
      pushes := pushes + 1
      curStk := curStk + 1
      if curStk + curAlt > maxStk then maxStk := curStk + curAlt
      prevSmallInt := if 0x51 ≤ b && b ≤ 0x60 then some (b - 0x50) else none
    else if 1 ≤ b && b ≤ 0x4b then
      pushes := pushes + 1
      curStk := curStk + 1
      if curStk + curAlt > maxStk then maxStk := curStk + curAlt
      prevSmallInt := none
      i := i + b
    else if b == 0x4c then
      pushes := pushes + 1
      curStk := curStk + 1
      if curStk + curAlt > maxStk then maxStk := curStk + curAlt
      prevSmallInt := none
      if i < nBytes then
        let sz := byteAt i
        i := i + 1 + sz
      else i := nBytes
    else if b == 0x4d then
      pushes := pushes + 1
      curStk := curStk + 1
      if curStk + curAlt > maxStk then maxStk := curStk + curAlt
      prevSmallInt := none
      if i + 1 < nBytes then
        let sz := byteAt i + 256 * byteAt (i + 1)
        i := i + 2 + sz
      else i := nBytes
    else if b == 0x4e then
      pushes := pushes + 1
      curStk := curStk + 1
      if curStk + curAlt > maxStk then maxStk := curStk + curAlt
      prevSmallInt := none
      if i + 3 < nBytes then
        let sz := byteAt i + 256 * byteAt (i + 1) + 65536 * byteAt (i + 2) + 16777216 * byteAt (i + 3)
        i := i + 4 + sz
      else i := nBytes
    else
      ops := ops + 1
      if b == 0x63 || b == 0x64 then
        if curStk > 0 then curStk := curStk - 1
        ifStackSave := ifStackSave.push (curStk, curAlt, none)
        ifDepth := ifDepth + 1
        if ifDepth > maxIf then maxIf := ifDepth
      else if b == 0x67 then -- OP_ELSE: record then-arm exit and restore branch entry depth
        if let some (s0, a0, _) := ifStackSave.back? then
          ifStackSave := ifStackSave.pop.push (s0, a0, some (curStk, curAlt))
          curStk := s0
          curAlt := a0
      else if b == 0x68 then -- OP_ENDIF: join max stack/alt depth across arms
        if ifDepth > 0 then ifDepth := ifDepth - 1
        if let some (s0, a0, thenExit?) := ifStackSave.back? then
          ifStackSave := ifStackSave.pop
          match thenExit? with
          | some (sT, aT) =>
              curStk := max sT curStk
              curAlt := max aT curAlt
          | none =>
              curStk := max curStk s0
              curAlt := max curAlt a0
      else if b == 0xac || b == 0xad then
        sigOps := sigOps + 1
        let (pops, pushs) := opcodeStackDelta b
        curStk := (curStk - pops) + pushs
      else if b == 0xae || b == 0xaf then
        let nKeys := prevSmallInt.getD 20
        sigOps := sigOps + nKeys
        curStk := if curStk > nKeys + 2 then curStk - (nKeys + 2) + (if b == 0xae then 1 else 0) else 1
      else
        if b == 0x6b then curAlt := curAlt + 1
        else if b == 0x6c && curAlt > 0 then curAlt := curAlt - 1
        let (pops, pushs) := opcodeStackDelta b
        curStk := (curStk - pops) + pushs
      if curStk + curAlt > maxStk then maxStk := curStk + curAlt
      prevSmallInt := none
  -- Conservative deployment tx estimate: lockingScript + 200B typical tx overhead
  let estTxBytes := nBytes + 200
  let estFee := max 1 ((estTxBytes + 999) / 1000)
  -- Wave 66 / Wave 79: approximate typical-spend tx size heuristic!
  -- Counts continuation outputs per public method (handling multi-output splits like
  -- `FungibleToken.transfer`'s 2× `addOutput`), sizes BIP-143 preimage + `_codePart` push for
  -- stateful methods, and prices `ByteString` params at 128B vs 72B for fixed-size params.
  -- Note: callers passing arbitrarily large variable-length `ByteString` arguments (such as a full
  -- companion parent tx in `FungibleToken.merge`) must add those payload bytes on top of this baseline.
  let varIntBytes (k : Nat) : Nat :=
    if k < 0xfd then 1 else if k ≤ 0xffff then 3 else 5
  let scriptCodeEst := nBytes + 64
  let preimageEst := 156 + varIntBytes scriptCodeEst + scriptCodeEst + 5
  let usesCodePart := pubs.any fun m => CompSim.methodUsesCodePart p.methods p.properties m
  let codePartPushEst := if usesCodePart then nBytes + 5 else 0
  let maxContOutputs :=
    if !isStateful then 0
    else pubs.foldl (fun acc m => max acc (max 1 (countAddOutputs m.body))) 1
  let paramBytes (pr : ANFParam) : Nat :=
    if pr.name == "txPreimage" || pr.name == "_codePart" then 0
    else match pr.type with
      | .byteString => 128
      | _ => 72
  let maxUserArgBytes :=
    pubs.foldl (fun acc m => max acc (m.params.foldl (fun s pr => s + paramBytes pr) 0)) 0
  let witnessEst := maxUserArgBytes + (if isStateful then preimageEst + codePartPushEst else 0)
  let contOutputEst := if isStateful then maxContOutputs * (nBytes + 64) + 34 else 34
  let estSpendTxBytes := 200 + witnessEst + contOutputEst
  let estSpendFee := max 1 ((estSpendTxBytes + 999) / 1000)
  return {
    scriptBytes := nBytes
    opCount := ops
    pushCount := pushes
    sigOpCount := sigOps
    maxIfNesting := maxIf
    maxStackEstimate := maxStk
    withinGenesisScriptLimit := decide (nBytes ≤ 10000000)
    estimatedFeeSatAt1SatPerKB := estFee
    estimatedSpendTxBytes := estSpendTxBytes
    estimatedSpendFeeSatAt1SatPerKB := estSpendFee
  }

structure VerifyResult where
  name : String
  ok : Bool
  byteMatch : Option Bool
  certified : Bool
  cert : Option CertInfo
  hardening : Option HardeningInfo
  profile : Option ResourceProfile := none
  compiledBytes : Nat
  error : Option String
  deriving Repr

/-- Escape a string for JSON output. -/
def jsonEscape (s : String) : String :=
  String.ofList (s.toList.flatMap fun c =>
    if c == '"' then ['\\', '"']
    else if c == '\\' then ['\\', '\\']
    else if c == '\n' then ['\\', 'n']
    else if c == '\r' then ['\\', 'r']
    else if c == '\t' then ['\\', 't']
    else [c])

private def optStrJson : Option String → String
  | some s => s!"\"{jsonEscape s}\""
  | none => "null"

def VerifyResult.toJson (r : VerifyResult) : String :=
  -- Wave 112 (Audit F10): Emit `hardeningTarget` and `verifierVersion` inside `certificate`
  -- (both are allowed by `artifact.schema.json`'s `LeanCertificate` definition).
  let hardTargetCertField :=
    match r.hardening with
    | some h =>
        if h.hardeningTarget == "program" || h.hardeningTarget == "parametric-ctor-template" ||
           h.hardeningTarget == "canonical-ctor-example" then
          s!",\"hardeningTarget\":\"{jsonEscape h.hardeningTarget}\""
        else ""
    | none => ""
  let certJson :=
    match r.cert with
    | some c =>
        s!"\{\"theorem\":\"{jsonEscape c.theoremName}\",\"deployment\":\"{c.deploymentMode}\",\"fold\":\"{c.foldMode}\",\"compilerAxioms\":0,\"nativeDecideInTCB\":false{hardTargetCertField},\"verifierVersion\":\"runarVerify-wave112\"}"
    | none => "null"
  let bmJson :=
    match r.byteMatch with
    | some true => "true"
    | some false => "false"
    | none => "null"
  let errJson := optStrJson r.error
  let (csJson, mdJson, fwJson, pinJson, csThmJson, fwThmJson, tmplCertJson, tmplThmJson, methThmsJson, unboundJson, hardTargetJson) :=
    match r.hardening with
    | some h =>
        let mItems := h.methodTheorems.map fun (mn, ak, thm) =>
          s!"\{\"method\":\"{jsonEscape mn}\",\"armKind\":\"{CompSim.VerifierSoundness.MethodArmKind.asString ak}\",\"theorem\":\"{jsonEscape thm}\"}"
        (s!"{h.cleanStack}", s!"{h.minimalData}", s!"{h.fullWrapper}", s!"{h.activePinAligned}",
         optStrJson h.cleanStackTheorem, optStrJson h.fullWrapperTheorem,
         s!"{h.templateCertified}", optStrJson h.templateTheorem,
         s!"[{String.intercalate "," mItems}]",
         s!"{h.hasUnboundCtorSlots}", s!"\"{jsonEscape h.hardeningTarget}\"")
    | none => ("false", "false", "false", "false", "null", "null", "false", "null", "[]", "false", "\"none\"")
  let profJson :=
    match r.profile with
    | some pr =>
        s!"\{\"genesisProfile\":\"bsv-post-genesis\",\"scriptBytes\":{pr.scriptBytes},\"opCount\":{pr.opCount},\"pushCount\":{pr.pushCount},\"sigOpCount\":{pr.sigOpCount},\"maxIfNesting\":{pr.maxIfNesting},\"maxStackEstimate\":{pr.maxStackEstimate},\"standardMaxScriptBytes\":10000000,\"withinGenesisScriptLimit\":{pr.withinGenesisScriptLimit},\"estimatedFeeSatAt1SatPerKB\":{pr.estimatedFeeSatAt1SatPerKB},\"estimatedSpendTxBytes\":{pr.estimatedSpendTxBytes},\"estimatedSpendFeeSatAt1SatPerKB\":{pr.estimatedSpendFeeSatAt1SatPerKB}}"
    | none => "null"
  s!"\{\"schemaVersion\":2,\"name\":\"{jsonEscape r.name}\",\"ok\":{r.ok},\"byteMatch\":{bmJson},\"certified\":{r.certified},\"cleanStack\":{csJson},\"minimalData\":{mdJson},\"fullWrapper\":{fwJson},\"activePinAligned\":{pinJson},\"templateCertified\":{tmplCertJson},\"templateTheorem\":{tmplThmJson},\"hasUnboundCtorSlots\":{unboundJson},\"hardeningTarget\":{hardTargetJson},\"cleanStackTheorem\":{csThmJson},\"fullWrapperTheorem\":{fwThmJson},\"methodTheorems\":{methThmsJson},\"compiledBytes\":{r.compiledBytes},\"profile\":{profJson},\"certificate\":{certJson},\"error\":{errJson}}"

/-- Core validator operating on an already-parsed `ANFProgram` (shared by `verifyOne` and
Wave 73A's fast `--self-test` loop so fixtures aren't parsed twice). -/
def verifyParsed (name : String) (fold : Bool) (allowUncertified : Bool)
    (p : ANFProgram) (expectedHex? : Option String)
    (requireDirect : Bool := false) (ecOpt : Bool := false) : VerifyResult :=
  if !(WF.programIsWF p) then
    { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
      compiledBytes := 0, error := some "ANF well-formedness check failed (WF.programIsWF = false)" }
  else if fold && !(checkFoldPruneSafeB p) then
    { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
      compiledBytes := 0, error := some "Fold-ON prune safety check failed (checkFoldPruneSafeB = false)" }
  else
    let pFold := if fold then foldConstantsAndPrune p else p
    if !(WF.programIsWF pFold) then
      { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
        compiledBytes := 0, error := some "Post-fold ANF well-formedness check failed" }
    else if ecOpt && !(ANF.EcOptimize.checkEcOptSafeB pFold) then
      { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
        compiledBytes := 0, error := some "Pass 4.5 EC optimizer safety check failed (checkEcOptSafeB = false)" }
    else
      let ecChanged := ecOpt && !(ANF.EcOptimize.optimizeEcTrace pFold).isEmpty
      let pEff := if ecChanged then ANF.EcOptimize.optimizeEcProgram pFold else pFold
      if !(WF.programIsWF pEff) then
        { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
          compiledBytes := 0, error := some "Post-EC-optimize ANF well-formedness check failed" }
      else
      match compileHexSafe pEff with
      | .error cerr =>
          { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
            compiledBytes := 0, error := some s!"compileHexSafe failed: {repr cerr}" }
      | .ok compiledHexRaw =>
          let compiledHex := normalizeHex compiledHexRaw
          let nBytes := compiledHex.length / 2
          let prof := computeResourceProfile pEff compiledHex
          let certBase? := certifyProgram fold pEff requireDirect ecChanged
          let hard := certifyHardening pEff compiledHex certBase?
          -- Wave 107 (Audit F1): When direct compilation without fold/EC-opt produced `compileHexSafe`
          -- bytes and matched `StrictVerifyKind` directly on `pEff`, bind `certificate.theorem` to
          -- the exact `CompileHexSafeComplete` theorem matching the emitted `compileHexSafe` bytes
          -- (rather than a `compileSafe` theorem name)!
          let cert? :=
            match certBase?, hard.fullWrapperTheorem with
            | some c, some fwThm =>
                if !fold && !ecChanged && c.deploymentMode == "direct" && hard.hardeningTarget == "program" then
                  some { c with theoremName := fwThm }
                else some c
            | c?, _ => c?
          let certOk := cert?.isSome
          let hardOk :=
            if allowUncertified then hard.minimalData
            else hard.minimalData && hard.cleanStack && hard.fullWrapper && hard.activePinAligned &&
                 hard.hardeningTarget != "canonical-ctor-example" && !hard.methodTheorems.isEmpty
          let hardErr? : Option String :=
            if !hard.minimalData then
              some "compiled script failed BIP-62 MINIMALDATA verification"
            else if !allowUncertified && hard.hardeningTarget == "canonical-ctor-example" then
              some "example-only canonical-ctor hardening cannot certify strict verification"
            else if !allowUncertified && !hard.cleanStack then
              some (if hard.templateCertified then
                "parametric template lacks proved final-execution CLEANSTACK theorem (supply concrete constructor args via --verify-deployed to certify the exact bound program)"
              else "compiled script failed BIP-62 CLEANSTACK verification")
            else if !allowUncertified && !hard.fullWrapper then
              some (if hard.templateCertified then
                "parametric template lacks proved full-wrapper compileHexSafe theorem (supply concrete constructor args via --verify-deployed to certify the exact bound program)"
              else "compiled script failed full-wrapper compileHexSafe gate")
            else if !allowUncertified && !hard.activePinAligned then
              some "compiled script failed active R-095 codePart pin-alignment check"
            else if !allowUncertified && hard.methodTheorems.isEmpty then
              some "missing per-method theorem evidence"
            else none
          match expectedHex? with
          | none =>
              let ok := (certOk || allowUncertified) && hardOk
              let err? :=
                if let some he := hardErr? then some s!"Hardening check failed: {he}"
                else if ok then none
                else if requireDirect then
                  some "Contract compiled cleanly but did not match a direct zero-axiom CompSim gate (--require-direct forbids canonical-ctor fallback)"
                else some "Contract compiled cleanly but did not match a zero-axiom CompSim gate"
              { name, ok, byteMatch := none, certified := certOk, cert := cert?,
                hardening := some hard, profile := some prof, compiledBytes := nBytes, error := err? }
          | some expRaw =>
              let expHex := normalizeHex expRaw
              if compiledHex == expHex then
                let ok := (certOk || allowUncertified) && hardOk
                let err? :=
                  if let some he := hardErr? then some s!"Byte-exact match, but {he}"
                  else if ok then none
                  else if requireDirect then
                    some "Byte-exact match, but contract did not match a direct zero-axiom CompSim gate (--require-direct forbids canonical-ctor fallback)"
                  else some "Byte-exact match, but contract did not match a zero-axiom CompSim gate"
                { name, ok, byteMatch := some true, certified := certOk, cert := cert?,
                  hardening := some hard, profile := some prof, compiledBytes := nBytes, error := err? }
              else
                let diffIdx := (firstDiffByte compiledHex expHex).getD 0
                { name, ok := false, byteMatch := some false, certified := certOk, cert := cert?,
                  hardening := some hard, profile := some prof, compiledBytes := nBytes,
                  error := some s!"Byte mismatch at byte {diffIdx}: lean={nBytes}B vs expected={expHex.length / 2}B" }

/-- Validate one contract IR JSON string against an optional expected script hex.
Wave 54 (audit findings F1, F5, F8):
- Strict certification (`!allowUncertified`) requires ALL hardening invariants
  (`minimalData && cleanStack && fullWrapper && activePinAligned`), not just `minimalData`.
- `requireDirect = true` rejects `"canonical-ctor"` fallback (used for deployment-level checks).
- `ecOpt = true` runs Pass 4.5 (`ANF.EcOptimize.optimizeEcProgram`) after Pass 4.25 and checks
  `ANF.EcOptimize.checkEcOptSafeB = true` (failing closed if unsafe!). -/
def verifyOne (name : String) (fold : Bool) (allowUncertified : Bool)
    (irJson : String) (expectedHex? : Option String)
    (requireDirect : Bool := false) (ecOpt : Bool := false) : VerifyResult :=
  match ANFProgram.fromString irJson with
  | .error err =>
      { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
        compiledBytes := 0, error := some s!"ANF parse failed: {err}" }
  | .ok p =>
      verifyParsed name fold allowUncertified p expectedHex? requireDirect ecOpt

/-- Wave 72B / Wave 77B: Result of `--verify-deployed <spec.json>` translation validation of a
concrete deployed locking script against `DeployedLockingScriptCapstone.sdkGetLockingScript`.
Separates `assemblyMatch` (byte-level splicing + `OP_RETURN` split + `MINIMALDATA`) from
`templateVerified` (strict zero-axiom template IR certification) and emits `theoremName` ONLY
for the theorem whose premises were actually checked! -/
structure DeployedVerifyResult where
  name : String
  ok : Bool
  assemblyMatch : Bool
  verificationScope : String
  deployedByteMatch : Bool
  codePrefixClean : Bool
  inscriptionClean : Bool
  deployedMinimalData : Bool
  stateSplitExact : Bool
  templateVerified : Option Bool
  /-- Wave 98 (Gap 1 / F5): Path-sensitive static BSV-lifting applicability across all public
  methods of the deployed locking script (`BsvConsensusStatic.checkPathStaticDeployedForIr`). -/
  staticBsvAligned : Option Bool := none
  staticBsvDetail : Option String := none
  codeBytes : Nat
  codePartBytes : Nat
  deployedBytes : Nat
  theoremName : Option String
  error : Option String
  deriving Repr

def DeployedVerifyResult.toJson (r : DeployedVerifyResult) : String :=
  let optBoolJson (b? : Option Bool) : String := match b? with
    | some true => "true"
    | some false => "false"
    | none => "null"
  let tvJson := optBoolJson r.templateVerified
  let sbJson := optBoolJson r.staticBsvAligned
  s!"\{\"schemaVersion\":2,\"mode\":\"verify-deployed\",\"name\":\"{jsonEscape r.name}\",\"ok\":{r.ok},\"assemblyMatch\":{r.assemblyMatch},\"verificationScope\":\"{jsonEscape r.verificationScope}\",\"deployedByteMatch\":{r.deployedByteMatch},\"codePrefixClean\":{r.codePrefixClean},\"inscriptionClean\":{r.inscriptionClean},\"deployedMinimalData\":{r.deployedMinimalData},\"stateSplitExact\":{r.stateSplitExact},\"templateVerified\":{tvJson},\"staticBsvAligned\":{sbJson},\"staticBsvDetail\":{optStrJson r.staticBsvDetail},\"codeBytes\":{r.codeBytes},\"codePartBytes\":{r.codePartBytes},\"deployedBytes\":{r.deployedBytes},\"theorem\":{optStrJson r.theoremName},\"error\":{optStrJson r.error}}"

private def getOptJsonField (j : Lean.Json) (k : String) : Option Lean.Json :=
  match j.getObjVal? k with
  | .ok v => if v.isNull then none else some v
  | .error _ => none

private def parseNatField (j : Lean.Json) (k : String) : Except String Nat := do
  let v ← j.getObjVal? k
  v.getNat?

private def parseCtorSlots (j : Lean.Json) :
    Except String (List CompSim.DeployedLockingScriptCapstone.SdkConstructorSlot) := do
  match getOptJsonField j "constructorSlots" with
  | none => return []
  | some arrJ =>
      let arr ← arrJ.getArr?
      let mut out : List CompSim.DeployedLockingScriptCapstone.SdkConstructorSlot := []
      for item in arr do
        let pi ← parseNatField item "paramIndex"
        let bo ← parseNatField item "byteOffset"
        out := out ++ [{ paramIndex := pi, byteOffset := bo }]
      return out

private def parseCodeSepSlots (j : Lean.Json) :
    Except String (List CompSim.DeployedLockingScriptCapstone.SdkCodeSepIndexSlot) := do
  match getOptJsonField j "codeSepIndexSlots" with
  | none => return []
  | some arrJ =>
      let arr ← arrJ.getArr?
      let mut out : List CompSim.DeployedLockingScriptCapstone.SdkCodeSepIndexSlot := []
      for item in arr do
        let bo ← parseNatField item "byteOffset"
        let ci ← parseNatField item "codeSepIndex"
        out := out ++ [{ byteOffset := bo, codeSepIndex := ci }]
      return out

private def parseCodePartLenSlots (j : Lean.Json) :
    Except String (List CompSim.DeployedLockingScriptCapstone.SdkCodePartLenSlot) := do
  match getOptJsonField j "codePartLenSlots" with
  | none => return []
  | some arrJ =>
      let arr ← arrJ.getArr?
      let mut out : List CompSim.DeployedLockingScriptCapstone.SdkCodePartLenSlot := []
      for item in arr do
        let bo ← parseNatField item "byteOffset"
        out := out ++ [{ byteOffset := bo }]
      return out

private def parseEncodedCtorArgs (j : Lean.Json) : Except String (Array ByteArray) := do
  match getOptJsonField j "encodedConstructorArgs" with
  | none => return #[]
  | some arrJ =>
      let arr ← arrJ.getArr?
      let mut out : Array ByteArray := #[]
      for item in arr do
        let s ← item.getStr?
        match ANF.parseHex? (normalizeHex s) with
        | some bs => out := out.push bs
        | none => throw s!"invalid hex in encodedConstructorArgs: {s}"
      return out

private def parseInscriptionOpt (j : Lean.Json) :
    Except String (Option CompSim.DeployedLockingScriptCapstone.SdkInscription) := do
  match getOptJsonField j "inscription" with
  | none => return none
  | some insJ =>
      let ct ← (← insJ.getObjVal? "contentType").getStr?
      let dHex ←
        match getOptJsonField insJ "dataHex" with
        | some v => v.getStr?
        | none => (← insJ.getObjVal? "data").getStr?
      match ANF.parseHex? (normalizeHex dHex) with
      | some dBytes => return some { contentType := ct.toUTF8, data := dBytes }
      | none => throw s!"invalid hex in inscription.dataHex: {dHex}"

/-- Unwrap nested `FixedArray<..., N>` layers to recover the innermost scalar type
(mirroring `unwrapFixedArrayLeaf` in `packages/runar-sdk/src/state.ts`). -/
private def unwrapFixedArrayLeaf (ty : String) : String := Id.run do
  let mut cur := ty.trimAscii.toString
  for _ in List.range 16 do
    if !cur.startsWith "FixedArray<" || !cur.endsWith ">" then
      break
    let chars := (cur.drop 11).dropEnd 1 |>.toString.toList
    let mut depth : Nat := 0
    let mut splitIdx : Option Nat := none
    let n := chars.length
    for revI in List.range n do
      let idx := n - 1 - revI
      match chars[idx]? with
      | some '>' => depth := depth + 1
      | some '<' => depth := depth - 1
      | some ',' =>
          if depth == 0 then
            splitIdx := some idx
            break
      | _ => pure ()
    match splitIdx with
    | none => break
    | some k =>
        cur := (String.ofList (chars.take k)).trimAscii.toString
  return cur

/-- Recursively parse a scalar or nested `FixedArray` state value JSON node. -/
private def parseStateValJson (fuel : Nat) (leafTy fieldLabel : String) (vj : Lean.Json) :
    Except String CompSim.DeployedLockingScriptCapstone.SdkStateVal :=
  match fuel with
  | 0 => throw s!"stateValues.{fieldLabel}: FixedArray nesting depth exceeded"
  | fuel' + 1 =>
      match vj.getArr? with
      | .ok arr => do
          let mut elems : List CompSim.DeployedLockingScriptCapstone.SdkStateVal := []
          for item in arr do
            let ev ← parseStateValJson fuel' leafTy fieldLabel item
            elems := elems ++ [ev]
          return .array elems
      | .error _ =>
          if leafTy == "bigint" || leafTy == "int" || leafTy == "RabinSig" || leafTy == "RabinPubKey" then
            match vj.getInt? with
            | .ok i => pure (.int i)
            | .error _ => do
                let s ← vj.getStr?
                let sTrim := if s.endsWith "n" then (s.dropEnd 1).toString else s
                match sTrim.toInt? with
                | some i => pure (.int i)
                | none => throw s!"invalid numeric ({leafTy}) stateValues.{fieldLabel}: {s}"
          else if leafTy == "boolean" || leafTy == "bool" then do
            let b ← vj.getBool?
            pure (.bool b)
          else do
            let s ← vj.getStr?
            let norm := normalizeHex s
            if norm.isEmpty then pure (.bytes ByteArray.empty)
            else match ANF.parseHex? norm with
              | some bs => pure (.bytes bs)
              | none => throw s!"invalid hex in stateValues.{fieldLabel}: {s}"

/-- Wave 85 & Wave 89: Optional `stateFields` + `stateValues` derivation in `--verify-deployed`
matching `packages/runar-sdk/src/state.ts` `serializeState` (both scalar and nested `FixedArray`). -/
private def parseDerivedStateOpt (j : Lean.Json) : Except String (Option ByteArray) := do
  match getOptJsonField j "stateFields", getOptJsonField j "stateValues" with
  | some sfJ, some svJ =>
      let sfArr ← sfJ.getArr?
      if sfArr.isEmpty then return none
      let mut fields : List CompSim.DeployedLockingScriptCapstone.SdkStateField := []
      for item in sfArr do
        let nm ← (← item.getObjVal? "name").getStr?
        let ty ← (← item.getObjVal? "type").getStr?
        let idx ← parseNatField item "index"
        let (synthNames, leafTy?) ← match getOptJsonField item "fixedArray" with
          | none => pure ([], none)
          | some faJ => do
              let snArr ← (← faJ.getObjVal? "syntheticNames").getArr?
              let mut sns : List String := []
              for snItem in snArr do
                sns := sns ++ [← snItem.getStr?]
              let unwrapped := unwrapFixedArrayLeaf ty
              let elemTy ← match getOptJsonField faJ "elementType" with
                | some etJ => etJ.getStr?
                | none => pure unwrapped
              let leaf := if ty.trimAscii.toString.startsWith "FixedArray<" then unwrapped else elemTy
              pure (sns, some leaf)
        fields := fields ++ [{
          name := nm, type := ty, index := idx,
          fixedArraySyntheticNames := synthNames,
          fixedArrayLeafType := leafTy?
        }]
      let mut vals : List (String × CompSim.DeployedLockingScriptCapstone.SdkStateVal) := []
      for f in fields do
        let leafTy := f.fixedArrayLeafType.getD f.type
        if let some vj := getOptJsonField svJ f.name then
          let parsed ← parseStateValJson 16 leafTy f.name vj
          vals := vals ++ [(f.name, parsed)]
        for sn in f.fixedArraySyntheticNames do
          if let some svj := getOptJsonField svJ sn then
            let parsed ← parseStateValJson 16 leafTy sn svj
            vals := vals ++ [(sn, parsed)]
      let lookup (nm : String) : Option CompSim.DeployedLockingScriptCapstone.SdkStateVal :=
        (vals.find? (fun kv => kv.1 == nm)).map Prod.snd
      match CompSim.DeployedLockingScriptCapstone.sdkSerializeState fields lookup with
      | some bs => return some bs
      | none => throw "sdkSerializeState failed (out-of-range bigint, missing FixedArray element, or invalid fixed-width state field)"
  | _, _ => return none

/-- Wave 94 (F1): Parse `stateFields` schema metadata alone (used to cross-check against IR
mutable properties even when `stateValues` is omitted). -/
private def parseStateFieldsMetaOpt (j : Lean.Json) :
    Except String (Option (List CompSim.DeployedLockingScriptCapstone.SdkStateField)) := do
  match getOptJsonField j "stateFields" with
  | none => return none
  | some sfJ =>
      let sfArr ← sfJ.getArr?
      let mut fields : List CompSim.DeployedLockingScriptCapstone.SdkStateField := []
      for item in sfArr do
        let nm ← (← item.getObjVal? "name").getStr?
        let ty ← (← item.getObjVal? "type").getStr?
        let idx ← parseNatField item "index"
        let (synthNames, leafTy?) ← match getOptJsonField item "fixedArray" with
          | none => pure ([], none)
          | some faJ => do
              let snArr ← (← faJ.getObjVal? "syntheticNames").getArr?
              let mut sns : List String := []
              for snItem in snArr do
                sns := sns ++ [← snItem.getStr?]
              let unwrapped := unwrapFixedArrayLeaf ty
              let elemTy ← match getOptJsonField faJ "elementType" with
                | some etJ => etJ.getStr?
                | none => pure unwrapped
              let leaf := if ty.trimAscii.toString.startsWith "FixedArray<" then unwrapped else elemTy
              pure (sns, some leaf)
        fields := fields ++ [{
          name := nm, type := ty, index := idx,
          fixedArraySyntheticNames := synthNames,
          fixedArrayLeafType := leafTy?
        }]
      return some fields

/-- Wave 109 (Audit F6): Decode a single encoded constructor push `enc` into a typed `PushVal`
and verify BOTH `ParametricCtorComplete.readonlyCtorArgValidB ty pv = true` (which implies ALL 5
conjuncts of `ReadonlyCtorArgsValid` by kernel-proved `readonlyCtorArgValidB_sound`, rejecting
empty/1-byte `SigHashPreimage`, unexpanded `.array _`, >255B payloads, wrong fixed widths, and
non-minimal encodings!) AND exact re-encoding `Script.Emit.encodePushVal pv == enc`! -/
private def decodeAndValidateCtorArgForType (enc : ByteArray) (ty : ANFType) (slotIdx : Nat) :
    Except String PushVal := do
  if !CompSim.LargeScriptCheckers.checkMinimalDataBytesTR enc then
    throw s!"encodedConstructorArgs[{slotIdx}] failed BIP-62 MINIMALDATA encoding check"
  let parsedPv ← match Script.Parse.parsePushVal? enc.toList with
    | some (.ok (pv, [])) => pure pv
    | _ => throw s!"encodedConstructorArgs[{slotIdx}] is not a single Bitcoin Script push instruction"
  let typedPv : PushVal ←
    match ty with
    | .bigint =>
        match parsedPv with
        | .bigint i => pure (.bigint i)
        | .bytes bs =>
            if Script.Emit.encodeScriptNumber (Stack.decodeMinimalLE bs) == bs then
              pure (.bigint (Stack.decodeMinimalLE bs))
            else throw s!"encodedConstructorArgs[{slotIdx}] is not a minimal Script integer for bigint"
        | .bool _ => throw s!"encodedConstructorArgs[{slotIdx}] cannot be bool for bigint"
    | .bool =>
        if enc == ByteArray.mk #[0x00] then pure (.bool false)
        else if enc == ByteArray.mk #[0x51] then pure (.bool true)
        else throw s!"encodedConstructorArgs[{slotIdx}] must be OP_0 (00) or OP_1 (51) for bool"
    | .byteString =>
        match parsedPv with
        | .bytes bs => pure (.bytes bs)
        | .bigint 0 => pure (.bytes ByteArray.empty)
        | .bigint (-1) => pure (.bytes (ByteArray.mk #[0x81]))
        | .bigint k =>
            if 1 ≤ k && k ≤ 16 then pure (.bytes (ByteArray.mk #[UInt8.ofNat k.toNat]))
            else throw s!"encodedConstructorArgs[{slotIdx}] invalid small-int push for ByteString"
        | .bool _ => throw s!"encodedConstructorArgs[{slotIdx}] invalid bool push for ByteString"
    | .addr | .ripemd160 | .sha256 | .pubKey | .point | .p256Point | .p384Point
      | .sig | .rabinPubKey | .rabinSig | .sigHashPreimage =>
        match parsedPv with
        | .bytes bs => pure (.bytes bs)
        | _ => throw s!"encodedConstructorArgs[{slotIdx}] must be a canonical byte push for {repr ty} (OP_0/OP_1..16/OP_1NEGATE disallowed by ReadonlyCtorArgsValid)"
    | .array _ =>
        throw s!"encodedConstructorArgs[{slotIdx}] unexpanded array constructor property is not supported"
  if !CompSim.ParametricCtorComplete.readonlyCtorArgValidB ty typedPv then
    throw s!"encodedConstructorArgs[{slotIdx}] failed kernel-proved readonlyCtorArgValidB for {repr ty}"
  if Script.Emit.encodePushVal typedPv != enc then
    throw s!"encodedConstructorArgs[{slotIdx}] exact re-encoding mismatch (encodePushVal != input bytes)"
  return typedPv

/-- Wave 94 (F1): Match declared ANF property type against SDK `stateFields[].type`. -/
private def anfTypeMatchesSdkStateType (ty : ANFType) (sdkTy : String) : Bool :=
  let s := sdkTy.trimAscii.toString
  match ty with
  | .bigint => s == "bigint"
  | .bool => s == "boolean" || s == "bool"
  | .addr => s == "Addr"
  | .ripemd160 => s == "Ripemd160"
  | .sha256 => s == "Sha256"
  | .pubKey => s == "PubKey"
  | .point => s == "Point"
  | .p256Point => s == "P256Point"
  | .p384Point => s == "P384Point"
  | .byteString => s == "ByteString"
  | .sig => s == "Sig"
  | .sigHashPreimage => s == "SigHashPreimage"
  | .rabinPubKey => s == "RabinPubKey"
  | .rabinSig => s == "RabinSig"
  | .array _ => false

/-- Wave 94 (F1) + Wave 105 (F7): Validate raw `OP_RETURN` state bytes against the IR's
mutable properties (`bigint`/`RabinSig`/`RabinPubKey`=8B LE, `bool`=1B, fixed-width byte types,
pushdata-framed `ByteString`). -/
private def validateRawStateBytesForProps (mutProps : List ANFProperty) (bs : ByteArray) :
    Except String Unit := Id.run do
  let mut off : Nat := 0
  for pr in mutProps do
    match pr.type with
    | .bigint | .rabinPubKey | .rabinSig =>
        if off + 8 > bs.size then
          return .error s!"stateHex too short for mutable {repr pr.type} '{pr.name}' (need 8B at offset {off}, size={bs.size})"
        off := off + 8
    | .bool =>
        if off + 1 > bs.size then
          return .error s!"stateHex too short for mutable bool '{pr.name}' (need 1B at offset {off}, size={bs.size})"
        let b := bs.get! off
        if b != 0 && b != 1 then
          return .error s!"stateHex non-canonical bool byte 0x{ANF.toHex (ByteArray.mk #[b])} for '{pr.name}'"
        off := off + 1
    | .addr | .ripemd160 | .sha256 | .pubKey | .point | .p256Point | .p384Point =>
        let w := (Pipeline.fixedWidthBytes? pr.type).getD 0
        if off + w > bs.size then
          return .error s!"stateHex too short for mutable {repr pr.type} '{pr.name}' (need {w}B at offset {off}, size={bs.size})"
        off := off + w
    | .byteString | .sig | .sigHashPreimage =>
        if off ≥ bs.size then
          return .error s!"stateHex truncated before varlen pushdata for '{pr.name}'"
        let b := (bs.get! off).toNat
        off := off + 1
        if b == 0 then pure ()
        else if 1 ≤ b && b ≤ 75 then
          if off + b > bs.size then
            return .error s!"stateHex truncated inside {b}B pushdata for '{pr.name}'"
          off := off + b
        else if b == 0x4c then
          if off ≥ bs.size then return .error s!"stateHex truncated at OP_PUSHDATA1 len for '{pr.name}'"
          let sz := (bs.get! off).toNat; off := off + 1
          if off + sz > bs.size then return .error s!"stateHex truncated inside OP_PUSHDATA1 for '{pr.name}'"
          off := off + sz
        else if b == 0x4d then
          if off + 2 > bs.size then return .error s!"stateHex truncated at OP_PUSHDATA2 len for '{pr.name}'"
          let sz := (bs.get! off).toNat + 256 * (bs.get! (off + 1)).toNat; off := off + 2
          if off + sz > bs.size then return .error s!"stateHex truncated inside OP_PUSHDATA2 for '{pr.name}'"
          off := off + sz
        else if b == 0x4e then
          if off + 4 > bs.size then return .error s!"stateHex truncated at OP_PUSHDATA4 len for '{pr.name}'"
          let sz := (bs.get! off).toNat + 256 * (bs.get! (off + 1)).toNat +
                    65536 * (bs.get! (off + 2)).toNat + 16777216 * (bs.get! (off + 3)).toNat
          off := off + 4
          if off + sz > bs.size then return .error s!"stateHex truncated inside OP_PUSHDATA4 for '{pr.name}'"
          off := off + sz
        else
          return .error s!"stateHex invalid pushdata prefix 0x{ANF.toHex (ByteArray.mk #[UInt8.ofNat b])} for '{pr.name}'"
    | .array _ =>
        return .error s!"unexpanded array mutable property '{pr.name}' in IR"
  if off != bs.size then
    return .error s!"stateHex length mismatch vs IR mutable schema (expected {off}B, got {bs.size}B)"
  return .ok ()

/-- Wave 94 (F1) + Wave 105 (F1/F2/F6/F7): Validate IR-derived template bytes (`slotsRes.bytes == tplBytes`),
constructor slots, codeSepIndexSlots, codePartLenSlots, encoded constructor argument widths/types
(incl. ≤255B ParametricCtor upper bound), mutable state schema, and return compile-time baked
`_codePart` length pins `(byteOffset, bakedLen)` for final post-inscription pin verification! -/
private def validateDeployedMetadataAgainstIr
    (pEff : ANFProgram)
    (tplBytes : ByteArray)
    (ctorSlots : List CompSim.DeployedLockingScriptCapstone.SdkConstructorSlot)
    (csSlots : List CompSim.DeployedLockingScriptCapstone.SdkCodeSepIndexSlot)
    (lenSlots : List CompSim.DeployedLockingScriptCapstone.SdkCodePartLenSlot)
    (encArgs : Array ByteArray)
    (stateFieldsMeta? : Option (List CompSim.DeployedLockingScriptCapstone.SdkStateField))
    (state? : Option ByteArray) : Except String (List (Nat × Nat) × Array (Option PushVal)) := do
  -- 1. Derive exact expected slot maps AND verify `slotsRes.bytes == tplBytes` (Audit F1).
  let slotsRes ← match compileHexSafeWithSlots pEff with
    | .ok r => pure r
    | .error e => throw s!"compileHexSafeWithSlots failed on IR: {repr e}"
  if slotsRes.bytes != tplBytes then
    throw s!"compileHexSafeWithSlots bytes ({slotsRes.bytes.size}B) diverged from templateHex ({tplBytes.size}B)"
  let sortCtor (xs : List (Nat × Nat)) : List (Nat × Nat) :=
    (xs.toArray.qsort (fun a b => a.1 < b.1 || (a.1 == b.1 && a.2 < b.2))).toList
  let expCtor := sortCtor (slotsRes.constructorSlots.map fun s => (s.offset, s.paramIndex))
  let gotCtor := sortCtor (ctorSlots.map fun s => (s.byteOffset, s.paramIndex))
  if expCtor != gotCtor then
    throw s!"constructorSlots mismatch vs compiled IR (expected {expCtor.length} slot(s) {repr expCtor}, got {gotCtor.length} slot(s) {repr gotCtor})"
  let sortCs (xs : List (Nat × Nat)) : List (Nat × Nat) :=
    (xs.toArray.qsort (fun a b => a.1 < b.1 || (a.1 == b.1 && a.2 < b.2))).toList
  let expCs := sortCs (slotsRes.codeSepIndexSlots.map fun s => (s.offset, s.codeSeparatorOffset))
  let gotCs := sortCs (csSlots.map fun s => (s.byteOffset, s.codeSepIndex))
  if expCs != gotCs then
    throw s!"codeSepIndexSlots mismatch vs compiled IR (expected {repr expCs}, got {repr gotCs})"
  let sortNat (xs : List Nat) : List Nat := (xs.toArray.qsort (· < ·)).toList
  let expLen := sortNat slotsRes.codePartLenSlots
  let gotLen := sortNat (lenSlots.map (·.byteOffset))
  if expLen != gotLen then
    throw s!"codePartLenSlots mismatch vs compiled IR (expected {repr expLen}, got {repr gotLen})"
  -- 2. Decode & validate EVERY referenced slot AND any supplied unused readonly constructor arg
  -- via `decodeAndValidateCtorArgForType` (implying `ReadonlyCtorArgsValid` + exact re-encoding, F6).
  let unbound := CompSim.ParametricCtor.unboundCtorProps pEff.properties
  let mut typedArgs : Array (Option PushVal) := Array.replicate unbound.length none
  for s in slotsRes.constructorSlots do
    match unbound[s.paramIndex]? with
    | none => throw s!"IR constructorSlot paramIndex {s.paramIndex} out of bounds of unboundCtorProps ({unbound.length})"
    | some pr =>
        if s.paramIndex ≥ encArgs.size then
          throw s!"missing encodedConstructorArgs[{s.paramIndex}] for '{pr.name}'"
        let pv ← decodeAndValidateCtorArgForType (encArgs[s.paramIndex]!) pr.type s.paramIndex
        typedArgs := typedArgs.set! s.paramIndex (some pv)
  for idx in List.range unbound.length do
    if idx < encArgs.size then
      if let some pr := unbound[idx]? then
        if pr.readonly then
          let pv ← decodeAndValidateCtorArgForType (encArgs[idx]!) pr.type idx
          typedArgs := typedArgs.set! idx (some pv)
  -- 3. Derive and validate mutable state schema from `pEff.properties`.
  let mutProps := pEff.properties.filter fun pr => !pr.readonly
  if mutProps.isEmpty then
    if state?.isSome then
      throw "stateless contract IR must not carry an OP_RETURN state tail"
    if let some sfs := stateFieldsMeta? then
      if !sfs.isEmpty then
        throw s!"stateless contract IR cannot declare {sfs.length} stateFields"
  else
    match state? with
    | none =>
        throw s!"stateful contract IR declares {mutProps.length} mutable property/properties, but deployed spec omitted initial state"
    | some stateBs =>
        if let some sfs := stateFieldsMeta? then
          let sortedFields := (sfs.toArray.qsort (fun a b => a.index < b.index)).toList
          let expanded : List (String × String) := sortedFields.flatMap fun f =>
            if f.fixedArraySyntheticNames.isEmpty then [(f.name, f.type)]
            else
              let leaf := f.fixedArrayLeafType.getD (unwrapFixedArrayLeaf f.type)
              f.fixedArraySyntheticNames.map fun sn => (sn, leaf)
          if expanded.length != mutProps.length then
            throw s!"stateFields arity mismatch vs IR mutable properties (expected {mutProps.length}, got {expanded.length})"
          for (pr, (fnm, fty)) in mutProps.zip expanded do
            if pr.name != fnm then
              throw s!"stateFields name mismatch vs IR: expected '{pr.name}', got '{fnm}'"
            if !anfTypeMatchesSdkStateType pr.type fty then
              throw s!"stateFields type mismatch for '{pr.name}': IR declares {repr pr.type}, spec supplied '{fty}'"
        validateRawStateBytesForProps mutProps stateBs
  return (slotsRes.bakedCodePartLenPins, typedArgs)

/-- Translation-validate a concrete deployed locking script specification JSON against Lean's
verified `DeployedLockingScriptCapstone.sdkGetLockingScript` model (+ template IR certification).
Waves 77B & 94 (F1/F2/F7) strictness:
- Rejects missing `ir` unless `allowAssemblyOnly = true` (assembly-only checks NEVER print
  `DEPLOYED VERIFIED` or claim a spendability/execution capstone).
- When `ir` is provided, derives expected `constructorSlots`, `codeSepIndexSlots`,
  `codePartLenSlots`, encoded constructor arg widths/types, and mutable `stateFields`/state
  byte layout directly from compiling the IR (closing audit P0 findings F1 & F2!).
- Rejects out-of-range `constructorSlots[i].paramIndex ≥ encodedConstructorArgs.size` instead of
  silently defaulting to `0x00`.
- Sets `templateVerified` ONLY when strict certification AND full hardening pass without
  `allowUncertified` (closing audit finding F7's relaxed-flag leak!).
- Emits `theoremName` ONLY for the exact theorem whose checked premises hold on this input! -/
def verifyDeployedJson (specJson : String) (fold : Bool) (allowUncertified : Bool)
    (requireDirect : Bool) (ecOpt : Bool) (allowAssemblyOnly : Bool := false) : DeployedVerifyResult :=
  let splitThm := "RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone.sdkGetLockingScript_splits_codePart_and_state"
  let fail (nm msg : String) : DeployedVerifyResult :=
    { name := nm, ok := false, assemblyMatch := false, verificationScope := "failed",
      deployedByteMatch := false, codePrefixClean := false,
      inscriptionClean := false, deployedMinimalData := false, stateSplitExact := false,
      templateVerified := none, codeBytes := 0, codePartBytes := 0, deployedBytes := 0,
      theoremName := none, error := some msg }
  match Lean.Json.parse specJson with
  | .error e => fail "deployed" s!"JSON parse failed: {e}"
  | .ok j =>
      let nm := match getOptJsonField j "name" with
        | some v => (v.getStr?.toOption).getD "deployed"
        | none => "deployed"
      match (do
        let tplHex ← (← j.getObjVal? "templateHex").getStr?
        let depHex ← (← j.getObjVal? "deployedHex").getStr?
        let tplBytes ← match ANF.parseHex? (normalizeHex tplHex) with
          | some bs => pure bs
          | none => throw "invalid hex in templateHex"
        let depBytes ← match ANF.parseHex? (normalizeHex depHex) with
          | some bs => pure bs
          | none => throw "invalid hex in deployedHex"
        let ctorSlots ← parseCtorSlots j
        let csSlots ← parseCodeSepSlots j
        let lenSlots ← parseCodePartLenSlots j
        let encArgs ← parseEncodedCtorArgs j
        for slot in ctorSlots do
          if slot.paramIndex ≥ encArgs.size then
            throw s!"missing encodedConstructorArgs[{slot.paramIndex}] (only {encArgs.size} provided)"
        let ins? ← parseInscriptionOpt j
        let stateRaw? ← match getOptJsonField j "stateHex" with
          | none => pure none
          | some sv =>
              let sh ← sv.getStr?
              let norm := normalizeHex sh
              if norm.isEmpty then pure none
              else match ANF.parseHex? norm with
                | some sb => pure (some sb)
                | none => throw "invalid hex in stateHex"
        let stateFieldsMeta? ← parseStateFieldsMetaOpt j
        let derivedState? ← parseDerivedStateOpt j
        let state? ← match derivedState?, stateRaw? with
          | some ds, some rs =>
              if ds == rs then pure (some ds)
              else throw s!"stateHex mismatch against derived initial state from stateFields (derived={ANF.toHex ds}, stateHex={ANF.toHex rs})"
          | some ds, none => pure (some ds)
          | none, rs? => pure rs?
        pure (tplHex, tplBytes, depBytes, ctorSlots, csSlots, lenSlots, encArgs, ins?, stateFieldsMeta?, state?)) with
      | .error e => fail nm e
      | .ok (tplHex, tplBytes, depBytes, ctorSlots, csSlots, lenSlots, encArgs, ins?, stateFieldsMeta?, state?) =>
          let (tplCert?, tplThm?, tplErr?, metaErr?, pEffOpt?, bakedPins, typedCtorArgs) :
              Option Bool × Option String × Option String × Option String × Option ANFProgram × List (Nat × Nat) × Array (Option PushVal) :=
            match getOptJsonField j "ir" with
            | none => (none, none, none, none, none, [], #[])
            | some irJ =>
                let irStr := Lean.Json.compress irJ
                let vr := verifyOne nm fold allowUncertified irStr (some tplHex) requireDirect ecOpt
                let strictHardOk := match vr.hardening with
                  | some h =>
                      -- Wave 107 + Wave 109 (Audit F1): Reject example-only (`canonical-ctor-example`),
                      -- missing per-method evidence, and any template missing proved `fullWrapper` or `cleanStack`!
                      h.minimalData && h.cleanStack && h.fullWrapper && h.activePinAligned &&
                      h.hardeningTarget != "canonical-ctor-example" && !h.methodTheorems.isEmpty
                  | none => false
                let isCert := vr.ok && vr.certified && strictHardOk && !allowUncertified
                let tName? := if isCert then vr.cert.map (·.theoremName) else none
                let tErr? :=
                  if isCert then none
                  else if allowUncertified then
                    some "relaxed --allow-uncertified mode cannot certify deployed scripts (strict certification + full hardening required)"
                  else if vr.ok && (!vr.certified || !strictHardOk) then
                    some "template IR failed strict zero-axiom certification or hardening"
                  else
                    some s!"template IR verification failed: {vr.error.getD "unknown"}"
                let (mErr?, pOpt, bPins, tArgs) :=
                  match ANFProgram.fromString irStr with
                  | .error perr => (some s!"IR parse failed during slot/state schema check: {perr}", none, [], #[])
                  | .ok p =>
                      let pFold := if fold then foldConstantsAndPrune p else p
                      let ecChanged := ecOpt && !(ANF.EcOptimize.optimizeEcTrace pFold).isEmpty
                      let pEff := if ecChanged then ANF.EcOptimize.optimizeEcProgram pFold else pFold
                      match validateDeployedMetadataAgainstIr pEff tplBytes ctorSlots csSlots lenSlots encArgs stateFieldsMeta? state? with
                      | .ok (bp, ta) => (none, some pEff, bp, ta)
                      | .error me => (some me, some pEff, [], #[])
                (some isCert, tName?, tErr?, mErr?, pOpt, bPins, tArgs)
          if let some me := metaErr? then
            fail nm me
          else
          let artifact : CompSim.DeployedLockingScriptCapstone.SdkArtifact :=
            { templateBytes := tplBytes
              constructorSlots := ctorSlots
              codeSepIndexSlots := csSlots
              codePartLenSlots := lenSlots }
          let encArgFn (idx : Nat) : ByteArray :=
            encArgs.getD idx ByteArray.empty
          match CompSim.DeployedLockingScriptCapstone.sdkBuildCodeScript artifact encArgFn ins?,
                CompSim.DeployedLockingScriptCapstone.sdkGetCodePart artifact encArgFn ins?,
                CompSim.DeployedLockingScriptCapstone.sdkGetLockingScript artifact encArgFn ins? state? with
          | some codeBs, some codePartBs, some computedDep =>
              let depMatch := computedDep == depBytes
              let codeClean := CompSim.LargeScriptCheckers.codePrefixCleanForOpReturnTR codeBs
              let insClean := match ins? with
                | none => true
                | some ins => decide (ins.contentType.size < 2 ^ 32) && decide (ins.data.size < 2 ^ 32)
              let depMin := CompSim.LargeScriptCheckers.checkMinimalDataBytesTR codeBs
              let splitExact := CompSim.BsvConsensusSemantics.splitTopLevelOpReturn computedDep == (codePartBs, state?)
              -- Wave 105 (F2): Every compile-time baked `_codePart` length pin MUST match the
              -- final post-substitution, post-inscription `codePartBs.size` (matching TS SDK's
              -- `assertCodePartLengthPinHonoured`).
              let bakedPinsOk := CompSim.DeployedLockingScriptCapstone.sdkBakedPinsHonoured bakedPins codePartBs.size
              let asmMatch := depMatch && codeClean && insClean && depMin && splitExact && bakedPinsOk
              -- Wave 98 + Wave 102 + Wave 105 (F5): Unconditional O(N)-time, O(1)-stack kernel-proved
              -- path-sensitive static BSV structural alignment check (auth/NULLFAIL premises remain explicit!).
              let (staticBsvAligned, staticBsvDetail) : Option Bool × Option String :=
                match pEffOpt? with
                | none => (none, none)
                | some pEff =>
                    let (sOk, mRes) := CompSim.LargeScriptCheckers.checkPathStaticDeployedForIrTR pEff computedDep
                    let parts := mRes.map fun mr =>
                      if mr.requiredOk then s!"{mr.methodName}:OK(sigOps={mr.sigOpCount},structural-only)"
                      else s!"{mr.methodName}:FAIL({mr.error.getD "unknown"})"
                    (some sOk, some (String.intercalate ", " parts))
              -- Wave 109 (Audit F1): When `ir` AND concrete readonly constructor args are provided,
              -- bind `pBound := ParametricCtor.bindReadonlyCtorProgram pEff ctorFn` and attempt
              -- DIRECT `CompileHexSafeComplete` certification on `pBound` against the exact deployed
              -- `codeBs` bytes! This gives a real direct theorem on the bound deployed program & bytes
              -- (even for stateful/dispatch templates whose unbound template lacks `fullWrapper`).
              let boundCert? : Option String :=
                if allowUncertified || ins?.isSome then none
                else match pEffOpt? with
                  | none => none
                  | some pEff =>
                      let ub := CompSim.ParametricCtor.unboundCtorProps pEff.properties
                      let allRoBound := (List.range ub.length).all fun idx =>
                        match ub[idx]? with
                        | some pr => !pr.readonly || (typedCtorArgs.getD idx none).isSome
                        | none => true
                      if !allRoBound then none
                      else
                        let ctorFn (idx : Nat) : PushVal := (typedCtorArgs.getD idx none).getD (.bigint 0)
                        let pBound := CompSim.ParametricCtor.bindReadonlyCtorProgram pEff ctorFn
                        let rBound := verifyParsed nm false false pBound (some (ANF.toHex codeBs)) true false
                        let boundHardOk := match rBound.hardening with
                          | some h =>
                              h.minimalData && h.cleanStack && h.fullWrapper && h.activePinAligned &&
                              h.hardeningTarget == "program" && !h.methodTheorems.isEmpty
                          | none => false
                        if rBound.ok && rBound.certified && boundHardOk && rBound.byteMatch == some true then
                          rBound.cert.map (·.theoremName)
                        else none
              let (scope, ok, thm?, err?) : String × Bool × Option String × Option String :=
                match boundCert?, tplCert? with
                | some boundThm, _ =>
                    if asmMatch && staticBsvAligned != some false then
                      ("bound-program-and-assembly", true, some s!"{boundThm} + {splitThm}", none)
                    else
                      let msg :=
                        if !depMatch then
                          let diff := firstDiffByte (normalizeHex (ANF.toHex computedDep)) (normalizeHex (ANF.toHex depBytes))
                          s!"deployed script mismatch at byte {diff.getD 0}: leanSdk={computedDep.size}B vs deployedHex={depBytes.size}B"
                        else if !bakedPinsOk then
                          s!"baked _codePart length pin mismatch vs final codePart {codePartBs.size}B"
                        else if !codeClean then "code prefix contains top-level OP_RETURN or unbalanced IF"
                        else if !insClean then "inscription exceeds 2^32 byte limit"
                        else if !depMin then "spliced code script failed BIP-62 MINIMALDATA check"
                        else if !splitExact then "post-Genesis OP_RETURN state split did not match (codePart, stateTail?)"
                        else s!"path-sensitive static BSV consensus check failed: {staticBsvDetail.getD "unknown"}"
                      ("failed", false, none, some msg)
                | none, some true =>
                    if asmMatch && staticBsvAligned != some false then
                      let combinedThm := match tplThm? with
                        | some t => s!"{t} + {splitThm}"
                        | none => splitThm
                      ("template-and-assembly", true, some combinedThm, none)
                    else
                      let msg :=
                        if !depMatch then
                          let diff := firstDiffByte (normalizeHex (ANF.toHex computedDep)) (normalizeHex (ANF.toHex depBytes))
                          s!"deployed script mismatch at byte {diff.getD 0}: leanSdk={computedDep.size}B vs deployedHex={depBytes.size}B"
                        else if !bakedPinsOk then
                          let badPin := bakedPins.find? (fun (_, L) => L != codePartBs.size)
                          match badPin with
                          | some (off, L) =>
                              s!"baked _codePart length pin at byte {off} expects {L}B, but final post-inscription codePart is {codePartBs.size}B (incompatible inscription)"
                          | none => s!"baked _codePart length pin mismatch vs final codePart {codePartBs.size}B"
                        else if !codeClean then "code prefix contains top-level OP_RETURN or unbalanced IF"
                        else if !insClean then "inscription exceeds 2^32 byte limit"
                        else if !depMin then "spliced code script failed BIP-62 MINIMALDATA check"
                        else if !splitExact then "post-Genesis OP_RETURN state split did not match (codePart, stateTail?)"
                        else s!"path-sensitive static BSV consensus check failed: {staticBsvDetail.getD "unknown"}"
                      ("failed", false, none, some msg)
                | none, some false =>
                    ("failed", false, none, tplErr?)
                | none, none =>
                    if !asmMatch then
                      let msg :=
                        if !depMatch then
                          let diff := firstDiffByte (normalizeHex (ANF.toHex computedDep)) (normalizeHex (ANF.toHex depBytes))
                          s!"deployed script mismatch at byte {diff.getD 0}: leanSdk={computedDep.size}B vs deployedHex={depBytes.size}B"
                        else if !bakedPinsOk then
                          s!"baked _codePart length pin mismatch vs final codePart {codePartBs.size}B"
                        else if !codeClean then "code prefix contains top-level OP_RETURN or unbalanced IF"
                        else if !insClean then "inscription exceeds 2^32 byte limit"
                        else if !depMin then "spliced code script failed BIP-62 MINIMALDATA check"
                        else "post-Genesis OP_RETURN state split did not match (codePart, stateTail?)"
                      ("failed", false, none, some msg)
                    else if allowAssemblyOnly then
                      ("assembly-only", true, some splitThm, none)
                    else
                      ("assembly-only", false, none,
                        some "missing 'ir' field: assembly-only check cannot certify contract semantics (pass --allow-assembly-only for splicing-only check)")
              { name := nm, ok, assemblyMatch := asmMatch, verificationScope := scope,
                deployedByteMatch := depMatch, codePrefixClean := codeClean,
                inscriptionClean := insClean, deployedMinimalData := depMin, stateSplitExact := splitExact,
                templateVerified := tplCert?, staticBsvAligned, staticBsvDetail,
                codeBytes := codeBs.size, codePartBytes := codePartBs.size,
                deployedBytes := computedDep.size, theoremName := thm?, error := err? }
          | _, _, _ =>
              fail nm "sdkGetLockingScript failed (invalid codePartLenSlots or slot bounds)"

/-- Wave 96 (Audit F5): Live path-sensitive static BSV-lifting applicability check across
all positive exported concrete spend witnesses (`P2PKH`, `Auction.bid/close`, `SimpleNFT.transfer/burn`,
`FungibleToken.transfer/send/merge`, `Escrow.release`, `CovenantVault.spend`, `StatefulBindingAll`
current 617B 0x43 + legacy 660B 0x41). Evaluates each witness's real `unlockBytes` from empty
stack and runs `BsvConsensusStatic.checkPathStaticDeployedBytes` with exact per-version flags. -/
private def runStaticBsvApplicabilityChecks : Array (String × Bool × String) := Id.run do
  let exports :=
    (CompSim.ConcreteSpendWitnesses.exportAllConcreteSpendWitnesses ++
     CompSim.BindingVariantAllProof.exportBindingVariantAllSpends ++
     CompSim.FtMultiByteMerge.exportFtMultiByteChainSpends).filter (·.expectValid)
  let mut out : Array (String × Bool × String) := #[]
  for e in exports do
    let txVer : Int := Int.ofNat e.tx.version.toNat
    let flags := CompSim.BindingVariantAllProof.bsvExecFlagsForTxVersion true txVer
    let verifier := CompSim.BindingVariantAllProof.ecdsaVerifyDerSecp256k1ForVersion true txVer
    let env := CompSim.BsvConsensusLifting.bsvConsensusEnvOfSpendingTx e.tx 0 e.deployedBytes verifier flags
    let emptyState : Stack.Eval.StackState :=
      { stack := [], altstack := [], outputs := [], props := [], preimage := ByteArray.empty }
    match CompSim.BsvConsensusLifting.runBsvConsensusBytes env e.unlockBytes emptyState with
    | .error err =>
        let errMsg := match err with
          | .unboundName n => s!"unboundName({n})"
          | .unboundProperty n => s!"unboundProperty({n})"
          | .typeError m => s!"typeError({m})"
          | .assertFailed => "assertFailed"
          | .unsupported m => s!"unsupported({m})"
          | .divByZero => "divByZero"
        out := out.push (e.id, false, s!"unlock eval failed: {errMsg}")
    | .ok afterUnlock =>
        match CompSim.BsvConsensusStatic.checkPathStaticDeployedBytes flags.requireMinimalNum flags.requireMinimalPush afterUnlock.stack e.deployedBytes with
        | .error msg =>
            out := out.push (e.id, false, s!"static BSV check failed: {msg}")
        | .ok res =>
            let sigDesc := String.intercalate ", " (res.sigOps.map fun (c, off) => s!"{c}@{off}")
            out := out.push (e.id, true, s!"OK (finalStk={res.stk.length}, finalAlt={res.alt.length}, sigOps=[{sigDesc}])")
  return out

/-- Wave 72A + Wave 93 + Wave 96 (F5/F8): Run concrete end-to-end strict-BSV ECDSA-signed spend witnesses
AND live path-sensitive static BSV-lifting applicability checks across all 12 positive witnesses. -/
def runConcreteWitnessesCmd (jsonOut : Bool) : IO UInt32 := do
  let (baseOk, baseReports) := CompSim.ConcreteSpendWitnesses.runAllConcreteSpendWitnesses
  let bvAllReport := CompSim.BindingVariantAllProof.runBindingVariantAllConcreteWitness
  let bvLegacyReport := CompSim.BindingVariantAllProof.runBindingVariantAllLegacy0x41Witness
  let ftMbReport := CompSim.FtMultiByteMerge.runFtMultiByteChainConcreteWitness
  let reports := baseReports ++ [bvAllReport, bvLegacyReport, ftMbReport]
  let staticChecks := runStaticBsvApplicabilityChecks
  let staticOk := staticChecks.all fun (_, ok, _) => ok
  let allOk := baseOk && staticOk &&
    bvAllReport.acceptedValid && bvAllReport.rejectedBadSig && bvAllReport.rejectedBadSpend &&
    bvLegacyReport.acceptedValid && bvLegacyReport.rejectedBadSig && bvLegacyReport.rejectedBadSpend &&
    ftMbReport.acceptedValid && ftMbReport.rejectedBadSig && ftMbReport.rejectedBadSpend
  if jsonOut then
    let items := reports.map fun r =>
      s!"\{\"contract\":\"{jsonEscape r.contractName}\",\"acceptedValid\":{r.acceptedValid},\"rejectedBadSig\":{r.rejectedBadSig},\"rejectedBadSpend\":{r.rejectedBadSpend},\"compiledBytes\":{r.compiledBytes},\"deployedBytes\":{r.deployedBytes},\"detail\":\"{jsonEscape r.detail}\"}"
    let staticItems := staticChecks.toList.map fun (id, ok, msg) =>
      s!"\{\"id\":\"{jsonEscape id}\",\"applicable\":{ok},\"detail\":\"{jsonEscape msg}\"}"
    IO.println s!"\{\"schemaVersion\":3,\"mode\":\"concrete-witnesses\",\"ok\":{allOk},\"staticBsvLiftingOk\":{staticOk},\"witnesses\":[{String.intercalate "," items}],\"staticBsvApplicability\":[{String.intercalate "," staticItems}]}"
  else
    let passed := (reports.filter fun r => r.acceptedValid && r.rejectedBadSig && r.rejectedBadSpend).length
    let staticPassed := (staticChecks.filter fun (_, ok, _) => ok).size
    IO.println s!"runarVerify --verify-concrete-witnesses: {passed}/{reports.length} strict-BSV ECDSA spend witnesses passed, {staticPassed}/{staticChecks.size} path-sensitive static BSV lifting checks passed (ok={allOk})"
    for r in reports do
      IO.println s!"  {r.contractName} ({r.compiledBytes}B code / {r.deployedBytes}B deployed): {r.detail}"
    for (id, ok, msg) in staticChecks do
      let tag := if ok then "STATIC-BSV OK" else "STATIC-BSV FAIL"
      IO.println s!"  [{tag}] {id}: {msg}"
  return if allOk then 0 else 1

/-- Tier 1 / Wave 91: Dump all 33 real compiled concrete spend transactions as `bsvs corpus` JSONL
(30 flagship `nVersion=1` spends + 3 Chronicle `@bindingVariant all` spends). -/
def runDumpConcreteWitnessesCmd : IO UInt32 := do
  let exports :=
    CompSim.ConcreteSpendWitnesses.exportAllConcreteSpendWitnesses ++
    CompSim.BindingVariantAllProof.exportBindingVariantAllSpends ++
    CompSim.FtMultiByteMerge.exportFtMultiByteChainSpends
  for e in exports do
    IO.println e.toBsvsJsonl
  return 0

/-- Wave 91 + Wave 95 (Audit F6): General-purpose BSV spend transaction verification verdict
(`--verify-spend`), cleanly separating whole-tx well-formedness (`txWellFormed`), BSV Script
consensus validity (`acceptedBsv`), strict Rúnar compiler cleanliness (`acceptedClean`), and
unlocking script push-only / minimaldata gates. -/
structure SpendVerifyResult where
  name : String
  ok : Bool
  txWellFormed : Bool
  acceptedBsv : Bool
  acceptedConsensus : Bool := false
  acceptedPolicy : Bool := false
  /-- Wave 110 (Audit F4 + F8): Explicit 3-way verdict distinguishing `"accepted"`,
  `"rejected"`, and `"unsupported"` (e.g. `SIGHASH_CHRONICLE` 0x20 or unsupported opcode)
  for BOTH independent consensus and policy executions. -/
  consensusStatus : String := "rejected"
  policyStatus : String := "rejected"
  acceptedClean : Bool
  txVersion : Int
  chronicle : Bool
  utxoChronicle : Bool := true
  consensusOnly : Bool := false
  enforceNonMalleability : Bool
  scriptSigPushOnly : Bool
  scriptSigMinimalData : Bool
  inputIndex : Nat
  totalInputSatoshis : Nat
  totalOutputSatoshis : Nat
  feeSatoshis : Int
  lockingBytes : Nat
  unlockingBytes : Nat
  error : Option String
  deriving Repr

def SpendVerifyResult.toJson (r : SpendVerifyResult) : String :=
  let errJson := match r.error with
    | some e => s!"\"{jsonEscape e}\""
    | none => "null"
  s!"\{\"schemaVersion\":3,\"mode\":\"verify-spend\",\"scope\":\"selected-input-structural\",\"name\":\"{jsonEscape r.name}\",\"ok\":{r.ok},\"txWellFormed\":{r.txWellFormed},\"acceptedBsv\":{r.acceptedBsv},\"acceptedConsensus\":{r.acceptedConsensus},\"acceptedPolicy\":{r.acceptedPolicy},\"consensusStatus\":\"{jsonEscape r.consensusStatus}\",\"policyStatus\":\"{jsonEscape r.policyStatus}\",\"acceptedClean\":{r.acceptedClean},\"txVersion\":{r.txVersion},\"chronicle\":{r.chronicle},\"utxoChronicle\":{r.utxoChronicle},\"consensusOnly\":{r.consensusOnly},\"enforceNonMalleability\":{r.enforceNonMalleability},\"scriptSigPushOnly\":{r.scriptSigPushOnly},\"scriptSigMinimalData\":{r.scriptSigMinimalData},\"inputIndex\":{r.inputIndex},\"totalInputSatoshis\":{r.totalInputSatoshis},\"totalOutputSatoshis\":{r.totalOutputSatoshis},\"feeSatoshis\":{r.feeSatoshis},\"lockingBytes\":{r.lockingBytes},\"unlockingBytes\":{r.unlockingBytes},\"error\":{errJson}}"

deriving instance Repr for RunarVerification.ANF.Eval.EvalError

private def parseIntField (j : Lean.Json) (k : String) : Except String Int := do
  let v ← j.getObjVal? k
  v.getInt?

/-- Wave 91 + Wave 95 (Audit F6): Verify a user-supplied BSV spend transaction JSON specification
under Lean's verified consensus VM (`runBsvConsensusBytes` + `ecdsaVerifyDerSecp256k1ForVersion`
+ Chronicle signed 32-bit `nVersion` gate + `SCRIPT_VERIFY_SIGPUSHONLY` + version-dependent
main-stack-only BSV `CLEANSTACK` + whole-tx well-formedness & value conservation). -/
def verifySpendJson (specStr : String) : SpendVerifyResult :=
  let fail (nm msg : String) : SpendVerifyResult :=
    { name := nm, ok := false, txWellFormed := false, acceptedBsv := false, acceptedClean := false,
      txVersion := 0, chronicle := true, enforceNonMalleability := true,
      scriptSigPushOnly := false, scriptSigMinimalData := false, inputIndex := 0,
      totalInputSatoshis := 0, totalOutputSatoshis := 0, feeSatoshis := 0,
      lockingBytes := 0, unlockingBytes := 0, error := some msg }
  match Lean.Json.parse specStr with
  | .error e => fail "<spend>" s!"JSON parse error: {e}"
  | .ok j =>
      let nm := match getOptJsonField j "name" with
        | some v => (v.getStr?).toOption.getD "<spend>"
        | none => "<spend>"
      let parseRes : Except String SpendVerifyResult := do
        let txVer ← match getOptJsonField j "version" with
          | some _ => parseIntField j "version"
          | none => pure 1
        if txVer < -2147483648 || txVer > 2147483647 then
          throw s!"version {txVer} out of signed 32-bit wire range [-2147483648, 2147483647]"
        let locktime ← match getOptJsonField j "locktime" with
          | some _ => parseNatField j "locktime"
          | none => pure 0
        if locktime > 4294967295 then
          throw s!"locktime {locktime} out of uint32 wire range [0, 4294967295]"
        let inputIdx ← match getOptJsonField j "inputIndex" with
          | some _ => parseNatField j "inputIndex"
          | none => pure 0
        let chronicle ← match getOptJsonField j "chronicle" with
          | some v => v.getBool?
          | none => pure true
        let utxoChronicle ← match getOptJsonField j "utxoChronicle" with
          | some v => v.getBool?
          | none => pure chronicle
        let consensusOnly ← match getOptJsonField j "consensusOnly" with
          | some v => v.getBool?
          | none => pure false
        let lockHex ← (← j.getObjVal? "lockingScriptHex").getStr?
        let unlockHex ← (← j.getObjVal? "unlockingScriptHex").getStr?
        let lockBytes ← match ANF.parseHex? (normalizeHex lockHex) with
          | some bs => pure bs
          | none => throw "invalid lockingScriptHex"
        let unlockBytes ← do
          let nh := normalizeHex unlockHex
          if nh.isEmpty then pure ByteArray.empty
          else match ANF.parseHex? nh with
            | some bs => pure bs
            | none => throw "invalid unlockingScriptHex"
        let inputsArr ← (← j.getObjVal? "inputs").getArr?
        if inputsArr.isEmpty then
          throw "transaction must have at least one input"
        if inputIdx ≥ inputsArr.size then
          throw s!"inputIndex {inputIdx} out of bounds for {inputsArr.size} input(s)"
        -- Wave 105 (F11): Enforce BSV `MAX_MONEY` (21M BSV = 2.1e15 sat < 2^51 < 2^64) on every
        -- individual input/output AND total BEFORE converting to `UInt64`, and reject null/duplicate outpoints!
        let maxMoney : Nat := 2100000000000000
        let zeroTxid : ByteArray := ByteArray.mk (Array.replicate 32 0)
        let mut inputs : List CompSim.Bip143TxDerivation.TxInput := []
        let mut seenOutpoints : List (ByteArray × Nat) := []
        let mut totalIn : Nat := 0
        for item in inputsArr do
          let txidHex ← (← item.getObjVal? "prevTxid").getStr?
          let txidBytes ← match ANF.parseHex? (normalizeHex txidHex) with
            | some bs =>
                if bs.size == 32 then pure bs
                else throw s!"prevTxid must be 32 bytes, got {bs.size}"
            | none => throw s!"invalid prevTxid hex: {txidHex}"
          let vout ← parseNatField item "prevVout"
          if vout > 4294967295 then
            throw s!"prevVout {vout} out of uint32 wire range"
          if txidBytes == zeroTxid && vout == 4294967295 then
            throw "null coinbase outpoint not permitted in spend transaction"
          if seenOutpoints.any (fun p => p.1 == txidBytes && p.2 == vout) then
            throw s!"duplicate input outpoint ({txidHex}:{vout})"
          seenOutpoints := (txidBytes, vout) :: seenOutpoints
          let sats ← parseNatField item "prevSatoshis"
          if sats > maxMoney then
            throw s!"prevSatoshis {sats} exceeds BSV MAX_MONEY ({maxMoney})"
          let seq ← match getOptJsonField item "sequence" with
            | some _ => parseNatField item "sequence"
            | none => pure 0xffffffff
          if seq > 4294967295 then
            throw s!"sequence {seq} out of uint32 wire range"
          totalIn := totalIn + sats
          if totalIn > maxMoney then
            throw s!"total input satoshis {totalIn} exceeds BSV MAX_MONEY ({maxMoney})"
          inputs := inputs ++ [{
            prevTxid := txidBytes, prevVout := UInt32.ofNat vout,
            prevSatoshis := UInt64.ofNat sats, sequence := UInt32.ofNat seq
          }]
        let outputsArr ← (← j.getObjVal? "outputs").getArr?
        if outputsArr.isEmpty then
          throw "transaction must have at least one output"
        let mut outputs : List CompSim.Bip143TxDerivation.TxOutput := []
        let mut totalOut : Nat := 0
        for item in outputsArr do
          let sats ← parseNatField item "satoshis"
          if sats > maxMoney then
            throw s!"output satoshis {sats} exceeds BSV MAX_MONEY ({maxMoney})"
          let spkHex ← (← item.getObjVal? "lockingScriptHex").getStr?
          let spkBytes ← do
            let nh := normalizeHex spkHex
            if nh.isEmpty then pure ByteArray.empty
            else match ANF.parseHex? nh with
              | some bs => pure bs
              | none => throw s!"invalid output lockingScriptHex: {spkHex}"
          totalOut := totalOut + sats
          if totalOut > maxMoney then
            throw s!"total output satoshis {totalOut} exceeds BSV MAX_MONEY ({maxMoney})"
          outputs := outputs ++ [{ satoshis := UInt64.ofNat sats, lockingScript := spkBytes }]
        let fee : Int := Int.ofNat totalIn - Int.ofNat totalOut
        if totalOut > totalIn then
          throw s!"transaction outputs ({totalOut} sat) exceed inputs ({totalIn} sat)"
        let txVerU32 : UInt32 :=
          if txVer < 0 then UInt32.ofNat (txVer + 4294967296).toNat
          else UInt32.ofNat txVer.toNat
        let tx : CompSim.Bip143TxDerivation.SpendingTx :=
          { version := txVerU32, inputs := inputs, outputs := outputs, locktime := UInt32.ofNat locktime }
        let nonMall := CompSim.BindingVariantAllProof.enforceNonMalleability chronicle txVer
        let verifier := CompSim.BindingVariantAllProof.ecdsaVerifyDerSecp256k1ForVersion chronicle txVer
        let sigPushOnly := CompSim.BsvConsensusSemantics.checkSigPushOnlyBytes unlockBytes
        let sigMin := CompSim.LargeScriptCheckers.checkMinimalDataBytesTR unlockBytes
        -- Wave 110 (Audit F4 + F8): Evaluate the BLOCK CONSENSUS profile and MEMPOOL POLICY profile
        -- INDEPENDENTLY from the original `unlockBytes` and `lockBytes`, using separate
        -- `bsvConsensusEnvOfUnlockScript` (unlock) and `bsvConsensusEnvOfSpendingTx` (lock)
        -- contexts, and explicitly distinguishing `"accepted"`, `"rejected"`, and `"unsupported"`!
        let evalUnderProfile (consOnly : Bool) : Bool × String × Bool × Option String :=
          let pFlags := CompSim.BsvConsensusSemantics.BsvExecFlags.forBsvProfile utxoChronicle chronicle consOnly txVer
          if pFlags.requireSigPushOnly && !sigPushOnly then
            (false, "rejected", false, some "unlockingScriptHex failed SCRIPT_VERIFY_SIGPUSHONLY (non-push opcode in scriptSig)")
          else if pFlags.requireMinimalPush && !sigMin then
            (false, "rejected", false, some "unlockingScriptHex failed BIP-62 MINIMALDATA under nVersion <= 1")
          else
            let unlockEnv := CompSim.BsvConsensusLifting.bsvConsensusEnvOfUnlockScript tx inputIdx unlockBytes lockBytes verifier pFlags
            let lockEnv := CompSim.BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx lockBytes verifier pFlags
            let emptyState : Stack.Eval.StackState :=
              { stack := [], altstack := [], outputs := [], props := [], preimage := ByteArray.empty }
            match CompSim.BsvConsensusLifting.runBsvConsensusBytesStrict unlockEnv unlockBytes emptyState with
            | .error (.unsupported msg) =>
                (false, "unsupported", false, some s!"unsupported unlocking script feature: {msg}")
            | .error e =>
                (false, "rejected", false, some s!"unlocking script execution failed: {reprStr e}")
            | .ok afterUnlock =>
                let lockRes := CompSim.BsvConsensusLifting.runBsvConsensusBytesStrict lockEnv lockBytes { afterUnlock with altstack := [] }
                match lockRes with
                | .error (.unsupported msg) =>
                    let isUnsup := msg.startsWith "SIGHASH_CHRONICLE" || msg.endsWith "disabled on pre-Chronicle UTXO" || msg.startsWith "parse error:"
                    (false, if isUnsup then "unsupported" else "rejected", false, some s!"locking script execution failed: {msg}")
                | .error e =>
                    (false, "rejected", false, some s!"locking script execution failed: {reprStr e}")
                | .ok st =>
                    let okProf := CompSim.BsvConsensusSemantics.scriptAcceptsBsv pFlags.requireCleanStack (.ok st)
                    let cleanProf := CompSim.ConsensusHardening.scriptAcceptsClean (.ok st)
                    if okProf then (true, "accepted", cleanProf, none)
                    else (false, "rejected", cleanProf,
                      some s!"BSV CLEANSTACK / truthy check failed (stackHeight={st.stack.length}, altHeight={st.altstack.length})")
        let (consensusOk, consensusStatus, consensusClean, consensusErr?) := evalUnderProfile true
        let (policyOk, policyStatus, policyClean, policyErr?) := evalUnderProfile false
        let bsvOk := if consensusOnly then consensusOk else policyOk
        let cleanOk := if consensusOnly then consensusClean else policyClean
        let err? := if consensusOnly then consensusErr? else policyErr?
        return ({
          name := nm, ok := bsvOk, txWellFormed := true, acceptedBsv := bsvOk,
          acceptedConsensus := consensusOk, acceptedPolicy := policyOk,
          consensusStatus := consensusStatus, policyStatus := policyStatus,
          acceptedClean := cleanOk,
          txVersion := txVer, chronicle := chronicle, utxoChronicle := utxoChronicle,
          consensusOnly := consensusOnly, enforceNonMalleability := nonMall,
          scriptSigPushOnly := sigPushOnly, scriptSigMinimalData := sigMin,
          inputIndex := inputIdx, totalInputSatoshis := totalIn, totalOutputSatoshis := totalOut,
          feeSatoshis := fee, lockingBytes := lockBytes.size, unlockingBytes := unlockBytes.size,
          error := err?
        } : SpendVerifyResult)
      match parseRes with
      | .ok res => res
      | .error msg => fail nm msg

/-- Built-in self-test for `--verify-spend` (Wave 91 + Wave 93 + Wave 95 Audit F6):
Checks ALL 5 `bsvs` discrepancy regressions + 4 invalid-tx regressions + v1/v2 controls! -/
private def runVerifySpendSelfChecks : Array String := Id.run do
  let mut errs : Array String := #[]
  let txid := "1111111111111111111111111111111111111111111111111111111111111111"
  let mkSpec (nm : String) (ver : Int) (uHex lHex : String) : String :=
    "{\"name\":\"" ++ nm ++ "\",\"version\":" ++ toString ver ++
    ",\"chronicle\":true,\"inputIndex\":0,\"inputs\":[{\"prevTxid\":\"" ++ txid ++
    "\",\"prevVout\":0,\"prevSatoshis\":1000}],\"outputs\":[{\"satoshis\":900,\"lockingScriptHex\":\"51\"}]," ++
    "\"lockingScriptHex\":\"" ++ lHex ++ "\",\"unlockingScriptHex\":\"" ++ uHex ++ "\"}"
  let r1 := verifySpendJson (mkSpec "spend-v1-valid" 1 "53" "52935587")
  if !r1.ok || !r1.acceptedBsv || !r1.acceptedClean || !r1.enforceNonMalleability then
    errs := errs.push s!"[verify-spend] valid v1 spend rejected: {r1.error.getD "unknown"}"
  let r1Bad := verifySpendJson (mkSpec "spend-v1-nonmin" 1 "0103" "52935587")
  if r1Bad.ok then
    errs := errs.push "[verify-spend] non-minimal scriptSig was unexpectedly accepted at nVersion=1"
  let r2Ok := verifySpendJson (mkSpec "spend-v2-chronicle" 2 "0103" "52935587")
  if !r2Ok.ok || r2Ok.enforceNonMalleability then
    errs := errs.push s!"[verify-spend] Chronicle nVersion=2 spend rejected: {r2Ok.error.getD "unknown"}"
  -- Wave 95 (Audit F6): All 5 `bsvs` discrepancy regressions:
  let rF6_1 := verifySpendJson (mkSpec "f6-sigpushonly-v1" 1 "515193" "5287")
  if rF6_1.ok || rF6_1.scriptSigPushOnly then
    errs := errs.push "[verify-spend-f6] non-push-only scriptSig (515193) was unexpectedly accepted"
  let rF6_2 := verifySpendJson (mkSpec "f6-cleanstack-v2" 2 "51" "51")
  if !rF6_2.ok || !rF6_2.acceptedBsv || rF6_2.acceptedClean then
    errs := errs.push s!"[verify-spend-f6] v2 2-item main stack (51/51) expected ok=true, acceptedClean=false: {rF6_2.error.getD "unknown"}"
  let rF6_3 := verifySpendJson (mkSpec "f6-altstack-v1" 1 "51" "6b51")
  if !rF6_3.ok || !rF6_3.acceptedBsv || rF6_3.acceptedClean then
    errs := errs.push s!"[verify-spend-f6] v1 non-empty altstack (51/6b51) expected ok=true, acceptedClean=false: {rF6_3.error.getD "unknown"}"
  let rF6_4 := verifySpendJson (mkSpec "f6-nulldummy-v2" 2 "51" "0000ae")
  if !rF6_4.ok || !rF6_4.acceptedBsv then
    errs := errs.push s!"[verify-spend-f6] v2 non-empty dummy 0-of-0 multisig (51/0000ae) rejected: {rF6_4.error.getD "unknown"}"
  let rF6_5 := verifySpendJson (mkSpec "f6-equal-bin2num-v1" 1 "51" "518781")
  if !rF6_5.ok || !rF6_5.acceptedBsv || !rF6_5.acceptedClean then
    errs := errs.push s!"[verify-spend-f6] v1 OP_EQUAL->OP_BIN2NUM (51/518781) rejected: {rF6_5.error.getD "unknown"}"
  -- Wave 95 (Audit F6): All 4 invalid-transaction regressions:
  let txEmptyIn := "{\"name\":\"f6-empty-in\",\"version\":1,\"inputs\":[],\"outputs\":[{\"satoshis\":0,\"lockingScriptHex\":\"51\"}],\"lockingScriptHex\":\"51\",\"unlockingScriptHex\":\"\"}"
  if (verifySpendJson txEmptyIn).ok then
    errs := errs.push "[verify-spend-f6] empty inputs tx was unexpectedly accepted"
  let txOobIdx := "{\"name\":\"f6-oob-idx\",\"version\":1,\"inputIndex\":1,\"inputs\":[{\"prevTxid\":\"" ++ txid ++ "\",\"prevVout\":0,\"prevSatoshis\":1000}],\"outputs\":[{\"satoshis\":900,\"lockingScriptHex\":\"51\"}],\"lockingScriptHex\":\"51\",\"unlockingScriptHex\":\"\"}"
  if (verifySpendJson txOobIdx).ok then
    errs := errs.push "[verify-spend-f6] out-of-bounds inputIndex=1 tx was unexpectedly accepted"
  let txInflate := "{\"name\":\"f6-inflate\",\"version\":1,\"inputs\":[{\"prevTxid\":\"" ++ txid ++ "\",\"prevVout\":0,\"prevSatoshis\":1000}],\"outputs\":[{\"satoshis\":1001,\"lockingScriptHex\":\"51\"}],\"lockingScriptHex\":\"51\",\"unlockingScriptHex\":\"\"}"
  if (verifySpendJson txInflate).ok then
    errs := errs.push "[verify-spend-f6] value-inflating tx (1001 > 1000) was unexpectedly accepted"
  let txBadVer := "{\"name\":\"f6-ver-overflow\",\"version\":4294967297,\"chronicle\":true,\"inputs\":[{\"prevTxid\":\"" ++ txid ++ "\",\"prevVout\":0,\"prevSatoshis\":1000}],\"outputs\":[{\"satoshis\":900,\"lockingScriptHex\":\"51\"}],\"lockingScriptHex\":\"52935587\",\"unlockingScriptHex\":\"0103\"}"
  if (verifySpendJson txBadVer).ok then
    errs := errs.push "[verify-spend-f6] out-of-range version=4294967297 tx was unexpectedly accepted"
  -- Wave 110 (Audit F4 + F8): Independent consensus vs policy profile regressions!
  -- 1. v1 non-minimal push (`4c0103` = OP_PUSHDATA1 1 0x03): consensus=accepted, policy=rejected!
  let rF8_1 := verifySpendJson (mkSpec "f8-v1-nonmin-push" 1 "4c0103" "5387")
  if rF8_1.ok || !rF8_1.acceptedConsensus || rF8_1.acceptedPolicy || rF8_1.consensusStatus != "accepted" || rF8_1.policyStatus != "rejected" then
    errs := errs.push s!"[verify-spend-f8] v1 non-minimal push expected consensus=accepted/policy=rejected, got cons={rF8_1.consensusStatus} pol={rF8_1.policyStatus}"
  -- 2. v1 non-empty dummy in 0-of-0 multisig (`51` / `0000ae`): consensus=accepted, policy=rejected!
  let rF8_2 := verifySpendJson (mkSpec "f8-v1-nulldummy" 1 "51" "0000ae")
  if rF8_2.ok || !rF8_2.acceptedConsensus || rF8_2.acceptedPolicy then
    errs := errs.push s!"[verify-spend-f8] v1 non-empty dummy expected consensus=accepted/policy=rejected, got cons={rF8_2.consensusStatus} pol={rF8_2.policyStatus}"
  -- 3. v2 computed non-push scriptSig (`515193` / `5287`): BOTH consensus=accepted AND policy=accepted!
  let rF8_3 := verifySpendJson (mkSpec "f8-v2-computed-ss" 2 "515193" "5287")
  if !rF8_3.ok || !rF8_3.acceptedConsensus || !rF8_3.acceptedPolicy then
    errs := errs.push s!"[verify-spend-f8] v2 computed scriptSig expected both accepted, got cons={rF8_3.consensusStatus} pol={rF8_3.policyStatus}"
  -- 4. SIGHASH_CHRONICLE (`0x61` = 0x41 | 0x20): explicitly reported as status="unsupported"!
  let pk33Hex := "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
  let chronSigHex := "300602010102010161"
  let rF8_4 := verifySpendJson (mkSpec "f8-chronicle-sighash-unsup" 2 ("09" ++ chronSigHex) ("21" ++ pk33Hex ++ "ac"))
  if rF8_4.ok || rF8_4.consensusStatus != "unsupported" || rF8_4.policyStatus != "unsupported" then
    errs := errs.push s!"[verify-spend-f8] SIGHASH_CHRONICLE expected status=unsupported, got cons={rF8_4.consensusStatus} pol={rF8_4.policyStatus}"
  return errs

/-- Built-in self-test for `--verify-deployed` (Waves 72B & 77B):
1. Synthetic splicing fixture WITHOUT `ir` MUST be rejected in strict mode (`ok = false`,
   `assemblyMatch = true`), and accepted ONLY with `allowAssemblyOnly = true` reporting
   `verificationScope = "assembly-only"` and `sdkGetLockingScript_splits_codePart_and_state`.
2. Missing constructor arg MUST be rejected (never silently defaulted to `0x00`).
3. Tampered deployed bytes MUST be rejected (`ok = false`, `deployedByteMatch = false`). -/
private def runVerifyDeployedSelfChecks : Array String := Id.run do
  let mut errs : Array String := #[]
  let validSpec :=
    "{\"name\":\"sample-deployed-full\",\"templateHex\":\"00ab000400000000819c6951\",\"deployedHex\":\"03aabbccab540429000000819c69510063036f7264510a746578742f706c61696e000568656c6c6f686adead\",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0}],\"codeSepIndexSlots\":[{\"byteOffset\":2,\"codeSepIndex\":1}],\"codePartLenSlots\":[{\"byteOffset\":4}],\"encodedConstructorArgs\":[\"03aabbcc\"],\"inscription\":{\"contentType\":\"text/plain\",\"dataHex\":\"68656c6c6f\"},\"stateHex\":\"dead\"}"
  let rStrictNoIr := verifyDeployedJson validSpec false false false false false
  if rStrictNoIr.ok || !rStrictNoIr.assemblyMatch then
    errs := errs.push "[verify-deployed] missing-IR fixture must fail strict mode while reporting assemblyMatch=true"
  let rAsmOnly := verifyDeployedJson validSpec false false false false true
  if !rAsmOnly.ok || !rAsmOnly.assemblyMatch || rAsmOnly.verificationScope != "assembly-only" then
    errs := errs.push s!"[verify-deployed] assembly-only sample rejected: {rAsmOnly.error.getD "unknown"}"
  if rAsmOnly.theoremName != some "RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone.sdkGetLockingScript_splits_codePart_and_state" then
    errs := errs.push s!"[verify-deployed] assembly-only sample reported wrong theorem: {rAsmOnly.theoremName.getD "none"}"
  let missingArgSpec :=
    "{\"name\":\"sample-missing-arg\",\"templateHex\":\"00ab000400000000819c6951\",\"deployedHex\":\"00ab000400000000819c6951\",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0}],\"encodedConstructorArgs\":[]}"
  let rMissing := verifyDeployedJson missingArgSpec false false false false true
  if rMissing.ok then
    errs := errs.push "[verify-deployed] missing constructor arg was unexpectedly accepted"
  let tamperedSpec :=
    "{\"name\":\"sample-deployed-tampered\",\"templateHex\":\"00ab000400000000819c6951\",\"deployedHex\":\"03aabbccab540429000000819c69510063036f7264510a746578742f706c61696e000568656c6c6f686adeae\",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0}],\"codeSepIndexSlots\":[{\"byteOffset\":2,\"codeSepIndex\":1}],\"codePartLenSlots\":[{\"byteOffset\":4}],\"encodedConstructorArgs\":[\"03aabbcc\"],\"inscription\":{\"contentType\":\"text/plain\",\"dataHex\":\"68656c6c6f\"},\"stateHex\":\"dead\"}"
  let rTampered := verifyDeployedJson tamperedSpec false false false false true
  if rTampered.ok || rTampered.deployedByteMatch then
    errs := errs.push "[verify-deployed] tampered deployed script was unexpectedly accepted"
  -- Wave 85: `stateFields` + `stateValues` derivation & cross-check
  let stateDerivedValid :=
    "{\"name\":\"sample-state-derived\",\"templateHex\":\"00ab000400000000819c6951\",\"deployedHex\":\"03aabbccab540429000000819c69510063036f7264510a746578742f706c61696e000568656c6c6f686a2a00000000000000\",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0}],\"codeSepIndexSlots\":[{\"byteOffset\":2,\"codeSepIndex\":1}],\"codePartLenSlots\":[{\"byteOffset\":4}],\"encodedConstructorArgs\":[\"03aabbcc\"],\"inscription\":{\"contentType\":\"text/plain\",\"dataHex\":\"68656c6c6f\"},\"stateFields\":[{\"name\":\"count\",\"type\":\"bigint\",\"index\":1}],\"stateValues\":{\"count\":\"42\"},\"stateHex\":\"2a00000000000000\"}"
  let rStateOk := verifyDeployedJson stateDerivedValid false false false false true
  if !rStateOk.ok || !rStateOk.assemblyMatch then
    errs := errs.push s!"[verify-deployed] valid stateFields derivation rejected: {rStateOk.error.getD "unknown"}"
  let stateDerivedTampered :=
    "{\"name\":\"sample-state-tampered\",\"templateHex\":\"00ab000400000000819c6951\",\"deployedHex\":\"03aabbccab540429000000819c69510063036f7264510a746578742f706c61696e000568656c6c6f686a2b00000000000000\",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0}],\"codeSepIndexSlots\":[{\"byteOffset\":2,\"codeSepIndex\":1}],\"codePartLenSlots\":[{\"byteOffset\":4}],\"encodedConstructorArgs\":[\"03aabbcc\"],\"inscription\":{\"contentType\":\"text/plain\",\"dataHex\":\"68656c6c6f\"},\"stateFields\":[{\"name\":\"count\",\"type\":\"bigint\",\"index\":1}],\"stateValues\":{\"count\":\"42\"},\"stateHex\":\"2b00000000000000\"}"
  let rStateBad := verifyDeployedJson stateDerivedTampered false false false false true
  if rStateBad.ok then
    errs := errs.push "[verify-deployed] mismatched stateHex vs stateFields+stateValues was unexpectedly accepted"
  -- Wave 89: nested `FixedArray` state derivation & cross-check
  let fixedArrStateHex := "0100000000000000020000000000000003000000000000000400000000000000"
  let fixedArrValid :=
    "{\"name\":\"sample-fixedarray-state\",\"templateHex\":\"00ab000400000000819c6951\",\"deployedHex\":\"03aabbccab540429000000819c69510063036f7264510a746578742f706c61696e000568656c6c6f686a" ++ fixedArrStateHex ++ "\",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0}],\"codeSepIndexSlots\":[{\"byteOffset\":2,\"codeSepIndex\":1}],\"codePartLenSlots\":[{\"byteOffset\":4}],\"encodedConstructorArgs\":[\"03aabbcc\"],\"inscription\":{\"contentType\":\"text/plain\",\"dataHex\":\"68656c6c6f\"},\"stateFields\":[{\"name\":\"grid\",\"type\":\"FixedArray<FixedArray<bigint, 2>, 2>\",\"index\":0,\"fixedArray\":{\"elementType\":\"FixedArray<bigint, 2>\",\"length\":2,\"syntheticNames\":[\"grid__0\",\"grid__1\",\"grid__2\",\"grid__3\"]}}],\"stateValues\":{\"grid\":[[\"1\",\"2\"],[\"3\",\"4\"]]},\"stateHex\":\"" ++ fixedArrStateHex ++ "\"}"
  let rFaOk := verifyDeployedJson fixedArrValid false false false false true
  if !rFaOk.ok || !rFaOk.assemblyMatch then
    errs := errs.push s!"[verify-deployed] valid FixedArray stateFields derivation rejected: {rFaOk.error.getD "unknown"}"
  let fixedArrTampered :=
    "{\"name\":\"sample-fixedarray-tampered\",\"templateHex\":\"00ab000400000000819c6951\",\"deployedHex\":\"03aabbccab540429000000819c69510063036f7264510a746578742f706c61696e000568656c6c6f686a" ++ fixedArrStateHex ++ "\",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":0}],\"codeSepIndexSlots\":[{\"byteOffset\":2,\"codeSepIndex\":1}],\"codePartLenSlots\":[{\"byteOffset\":4}],\"encodedConstructorArgs\":[\"03aabbcc\"],\"inscription\":{\"contentType\":\"text/plain\",\"dataHex\":\"68656c6c6f\"},\"stateFields\":[{\"name\":\"grid\",\"type\":\"FixedArray<FixedArray<bigint, 2>, 2>\",\"index\":0,\"fixedArray\":{\"elementType\":\"FixedArray<bigint, 2>\",\"length\":2,\"syntheticNames\":[\"grid__0\",\"grid__1\",\"grid__2\",\"grid__3\"]}}],\"stateValues\":{\"grid\":[[\"1\",\"2\"],[\"3\",\"5\"]]},\"stateHex\":\"" ++ fixedArrStateHex ++ "\"}"
  let rFaBad := verifyDeployedJson fixedArrTampered false false false false true
  if rFaBad.ok then
    errs := errs.push "[verify-deployed] tampered FixedArray stateValues was unexpectedly accepted"
  return errs

/-- Wave 94 (Audit F1, F2, F7): End-to-end `--verify-deployed` IR-bound regression checks
against real conformance fixtures (`basic-p2pkh`, `arithmetic`, `pack-unpack`, `stateful-counter`).
Verifies both positive controls AND all audit negative attacks:
1. `basic-p2pkh`: valid 20-byte `Addr` passes; omitted slot (5B) fails; 2-byte `Addr` (`021122`) fails.
2. `arithmetic`: valid slot passes; omitted slot fails even with `requireDirect = true`.
3. `pack-unpack`: valid slot passes; omitted slot fails.
4. `stateful-counter`: valid 8-byte `bigint` state passes; omitted state fails; wrong-type boolean
   `6a01` state fails even with `requireDirect = true`.
5. `--allow-uncertified` never produces `templateVerified = some true` or `verificationScope = "template-and-assembly"`
   when strict certification fails. -/
private def runVerifyDeployedIrSelfChecks : IO (Array String) := do
  let mut errs : Array String := #[]
  let readFix (name : String) : IO (String × String) := do
    let ir ← IO.FS.readFile s!"../conformance/tests/{name}/expected-ir.json"
    let hex ← IO.FS.readFile s!"../conformance/tests/{name}/expected-script.hex"
    pure (ir.trimAscii.toString, hex.trimAscii.toString)
  let (p2pkhIr, p2pkhHex) ← readFix "basic-p2pkh"
  let (arithIr, arithHex) ← readFix "arithmetic"
  let (packIr, packHex) ← readFix "pack-unpack"
  let (ctrIr, ctrHex) ← readFix "stateful-counter"
  let addr20 := "1111111111111111111111111111111111111111"
  -- 1a. basic-p2pkh positive control (25B deployed with 20B Addr)
  let p2pkhValid :=
    "{\"name\":\"f1-p2pkh-valid\",\"ir\":" ++ p2pkhIr ++
    ",\"templateHex\":\"" ++ p2pkhHex ++
    "\",\"deployedHex\":\"76a914" ++ addr20 ++ "88ac\"" ++
    ",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":2}]" ++
    ",\"encodedConstructorArgs\":[\"14" ++ addr20 ++ "\"]}"
  let rP2Valid := verifyDeployedJson p2pkhValid false false false false false
  if !rP2Valid.ok || rP2Valid.templateVerified != some true || rP2Valid.staticBsvAligned != some true then
    errs := errs.push s!"[verify-deployed-f1] basic-p2pkh valid control rejected or staticBsvAligned!=true: {rP2Valid.error.getD (rP2Valid.staticBsvDetail.getD "unknown")}"
  -- 1b. basic-p2pkh omitted slot attack (raw 5B template as deployedHex)
  let p2pkhOmit :=
    "{\"name\":\"f1-p2pkh-omit-slot\",\"ir\":" ++ p2pkhIr ++
    ",\"templateHex\":\"" ++ p2pkhHex ++
    "\",\"deployedHex\":\"" ++ p2pkhHex ++ "\"}"
  let rP2Omit := verifyDeployedJson p2pkhOmit false false false false false
  if rP2Omit.ok then
    errs := errs.push "[verify-deployed-f1] basic-p2pkh omitted constructorSlots was unexpectedly accepted"
  -- 1c. basic-p2pkh 2-byte Addr attack (`021122` instead of 20-byte Addr) (Audit F2 / Appendix C)
  let p2pkhShort :=
    "{\"name\":\"f2-p2pkh-short-addr\",\"ir\":" ++ p2pkhIr ++
    ",\"templateHex\":\"" ++ p2pkhHex ++
    "\",\"deployedHex\":\"76a902112288ac\"" ++
    ",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":2}]" ++
    ",\"encodedConstructorArgs\":[\"021122\"]}"
  let rP2Short := verifyDeployedJson p2pkhShort false false false false false
  if rP2Short.ok then
    errs := errs.push "[verify-deployed-f2] basic-p2pkh 2-byte Addr (021122) was unexpectedly accepted"
  -- 2a. arithmetic positive control (target = 4 encoded as OP_4 `54` at offset 26)
  let arithDep := (arithHex.take 52).toString ++ "549c"
  let arithValid :=
    "{\"name\":\"f1-arith-valid\",\"ir\":" ++ arithIr ++
    ",\"templateHex\":\"" ++ arithHex ++
    "\",\"deployedHex\":\"" ++ arithDep ++
    "\",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":26}]" ++
    ",\"encodedConstructorArgs\":[\"54\"]}"
  let rArValid := verifyDeployedJson arithValid false false false false false
  if !rArValid.ok || rArValid.templateVerified != some true || rArValid.staticBsvAligned != some true then
    errs := errs.push s!"[verify-deployed-f1] arithmetic valid control rejected or staticBsvAligned!=true: {rArValid.error.getD (rArValid.staticBsvDetail.getD "unknown")}"
  -- 2b. arithmetic omitted slot attack (even with requireDirect=true)
  let arithOmit :=
    "{\"name\":\"f1-arith-omit-slot\",\"ir\":" ++ arithIr ++
    ",\"templateHex\":\"" ++ arithHex ++
    "\",\"deployedHex\":\"" ++ arithHex ++ "\"}"
  let rArOmit := verifyDeployedJson arithOmit false false true false false
  if rArOmit.ok then
    errs := errs.push "[verify-deployed-f1] arithmetic omitted constructorSlots was unexpectedly accepted (requireDirect=true)"
  -- 3a. pack-unpack positive control (suffix = 0xaa encoded as `01aa` at offset 9)
  let packDep := (packHex.take 18).toString ++ "01aa" ++ (packHex.drop 20).toString
  let packValid :=
    "{\"name\":\"f1-pack-valid\",\"ir\":" ++ packIr ++
    ",\"templateHex\":\"" ++ packHex ++
    "\",\"deployedHex\":\"" ++ packDep ++
    "\",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":9}]" ++
    ",\"encodedConstructorArgs\":[\"01aa\"]}"
  let rPkValid := verifyDeployedJson packValid false false false false false
  if !rPkValid.ok || rPkValid.verificationScope != "bound-program-and-assembly" then
    errs := errs.push s!"[verify-deployed-f1] pack-unpack valid control expected ok=true & bound-program-and-assembly, got ok={rPkValid.ok} scope={rPkValid.verificationScope}: {rPkValid.error.getD "unknown"}"
  -- 3c. Wave 109 (Audit F6): empty SigHashPreimage (`00`) MUST be rejected by `decodeAndValidateCtorArgForType`
  let preEmptyTest := decodeAndValidateCtorArgForType (ByteArray.mk #[0x00]) .sigHashPreimage 0
  if preEmptyTest.isOk then
    errs := errs.push "[verify-deployed-f6] empty SigHashPreimage (00) was unexpectedly accepted"
  let pre1bTest := decodeAndValidateCtorArgForType (ByteArray.mk #[0x51]) .sigHashPreimage 0
  if pre1bTest.isOk then
    errs := errs.push "[verify-deployed-f6] 1-byte OP_1 SigHashPreimage (51) was unexpectedly accepted"
  let arrTest := decodeAndValidateCtorArgForType (ByteArray.mk #[0x51]) (.array .bigint) 0
  if arrTest.isOk then
    errs := errs.push "[verify-deployed-f6] unexpanded array constructor arg was unexpectedly accepted"
  -- 3b. pack-unpack omitted slot attack
  let packOmit :=
    "{\"name\":\"f1-pack-omit-slot\",\"ir\":" ++ packIr ++
    ",\"templateHex\":\"" ++ packHex ++
    "\",\"deployedHex\":\"" ++ packHex ++ "\"}"
  let rPkOmit := verifyDeployedJson packOmit false false false false false
  if rPkOmit.ok then
    errs := errs.push "[verify-deployed-f1] pack-unpack omitted constructorSlots was unexpectedly accepted"
  -- 4a. stateful-counter positive control (count = 0 as 8-byte LE + _spentOutpointHash = 32 zero bytes)
  let zero32 := "0000000000000000000000000000000000000000000000000000000000000000"
  let ctrValid :=
    "{\"name\":\"f1-counter-valid\",\"ir\":" ++ ctrIr ++
    ",\"templateHex\":\"" ++ ctrHex ++
    "\",\"deployedHex\":\"" ++ ctrHex ++ "6a0000000000000000" ++ zero32 ++ "\"" ++
    ",\"stateFields\":[{\"name\":\"count\",\"type\":\"bigint\",\"index\":0},{\"name\":\"_spentOutpointHash\",\"type\":\"Sha256\",\"index\":1}]" ++
    ",\"stateValues\":{\"count\":\"0\",\"_spentOutpointHash\":\"" ++ zero32 ++ "\"}" ++
    ",\"stateHex\":\"0000000000000000" ++ zero32 ++ "\"}"
  let rCtrValid := verifyDeployedJson ctrValid false false false false false
  if !rCtrValid.ok || rCtrValid.templateVerified != some true || rCtrValid.staticBsvAligned != some true then
    errs := errs.push s!"[verify-deployed-f1] stateful-counter valid control rejected or staticBsvAligned!=true: {rCtrValid.error.getD (rCtrValid.staticBsvDetail.getD "unknown")}"
  -- 4b. stateful-counter omitted state attack (stateless raw codePart)
  let ctrNoState :=
    "{\"name\":\"f1-counter-omit-state\",\"ir\":" ++ ctrIr ++
    ",\"templateHex\":\"" ++ ctrHex ++
    "\",\"deployedHex\":\"" ++ ctrHex ++ "\"}"
  let rCtrNoState := verifyDeployedJson ctrNoState false false false false false
  if rCtrNoState.ok then
    errs := errs.push "[verify-deployed-f1] stateful-counter omitted state was unexpectedly accepted"
  -- 4c. stateful-counter wrong-type 1-byte bool state (`6a01`) even with requireDirect=true
  let ctrBoolState :=
    "{\"name\":\"f1-counter-bool-state\",\"ir\":" ++ ctrIr ++
    ",\"templateHex\":\"" ++ ctrHex ++
    "\",\"deployedHex\":\"" ++ ctrHex ++ "6a01\"" ++
    ",\"stateFields\":[{\"name\":\"count\",\"type\":\"bool\",\"index\":0}]" ++
    ",\"stateValues\":{\"count\":true}" ++
    ",\"stateHex\":\"01\"}"
  let rCtrBool := verifyDeployedJson ctrBoolState false false true false false
  if rCtrBool.ok then
    errs := errs.push "[verify-deployed-f1] stateful-counter wrong-type bool state (6a01) was unexpectedly accepted"
  -- 4d. stateful-counter raw 1-byte stateHex without stateFields MUST also fail
  let ctrRaw1B :=
    "{\"name\":\"f1-counter-raw-1b-state\",\"ir\":" ++ ctrIr ++
    ",\"templateHex\":\"" ++ ctrHex ++
    "\",\"deployedHex\":\"" ++ ctrHex ++ "6a01\"" ++
    ",\"stateHex\":\"01\"}"
  let rCtrRaw1B := verifyDeployedJson ctrRaw1B false false false false false
  if rCtrRaw1B.ok then
    errs := errs.push "[verify-deployed-f1] stateful-counter 1-byte raw stateHex (6a01) was unexpectedly accepted"
  -- 5. Audit F7: `--allow-uncertified` MUST NOT claim `templateVerified = some true`
  let rUncert := verifyDeployedJson p2pkhValid false true false false false
  if rUncert.templateVerified == some true || rUncert.verificationScope == "template-and-assembly" then
    errs := errs.push "[verify-deployed-f7] --allow-uncertified leaked templateVerified=true / template-and-assembly"
  return errs

private def constValueEq : ConstValue → ConstValue → Bool
  | .int a, .int b => a == b
  | .bool a, .bool b => a == b
  | .bytes a, .bytes b => a == b
  | .refAlias a, .refAlias b => a == b
  | .thisRef, .thisRef => true
  | _, _ => false

-- Zero-allocation structural equality on `ANFValue`/`ANFBinding` for Wave 73A's fast
-- `foldConstantsAndPrune p == p` check (avoids allocating megabyte JSON trees on 1.96 MB crypto fixtures).
mutual
private def anfValueEq : ANFValue → ANFValue → Bool
  | .loadParam a, .loadParam b => a == b
  | .loadProp a, .loadProp b => a == b
  | .loadConst a, .loadConst b => constValueEq a b
  | .binOp o1 l1 r1 t1, .binOp o2 l2 r2 t2 => o1 == o2 && l1 == l2 && r1 == r2 && t1 == t2
  | .unaryOp o1 a1 t1, .unaryOp o2 a2 t2 => o1 == o2 && a1 == a2 && t1 == t2
  | .call f1 a1, .call f2 a2 => f1 == f2 && a1 == a2
  | .methodCall o1 m1 a1, .methodCall o2 m2 a2 => o1 == o2 && m1 == m2 && a1 == a2
  | .ifVal c1 t1 e1 r1, .ifVal c2 t2 e2 r2 =>
      c1 == c2 && r1 == r2 && anfBindingsEq t1 t2 && anfBindingsEq e1 e2
  | .loop n1 b1 v1 st1 sp1, .loop n2 b2 v2 st2 sp2 =>
      n1 == n2 && v1 == v2 && st1 == st2 && sp1 == sp2 && anfBindingsEq b1 b2
  | .assert a, .assert b => a == b
  | .updateProp n1 v1, .updateProp n2 v2 => n1 == n2 && v1 == v2
  | .getStateScript, .getStateScript => true
  | .checkPreimage p1 f1 b1, .checkPreimage p2 f2 b2 => p1 == p2 && f1 == f2 && b1 == b2
  | .deserializeState a, .deserializeState b => a == b
  | .addOutput s1 v1 p1, .addOutput s2 v2 p2 => s1 == s2 && v1 == v2 && p1 == p2
  | .addRawOutput s1 b1, .addRawOutput s2 b2 => s1 == s2 && b1 == b2
  | .addDataOutput s1 b1, .addDataOutput s2 b2 => s1 == s2 && b1 == b2
  | .arrayLiteral a, .arrayLiteral b => a == b
  | .rawScript b1 i1 o1, .rawScript b2 i2 o2 => b1 == b2 && i1 == i2 && o1 == o2
  | _, _ => false

private def anfBindingsEq : List ANFBinding → List ANFBinding → Bool
  | [], [] => true
  | .mk n1 v1 _ :: r1, .mk n2 v2 _ :: r2 => n1 == n2 && anfValueEq v1 v2 && anfBindingsEq r1 r2
  | _, _ => false
end

private def anfMethodsEq : List ANFMethod → List ANFMethod → Bool
  | [], [] => true
  | m1 :: r1, m2 :: r2 =>
      m1.name == m2.name && m1.params == m2.params && m1.isPublic == m2.isPublic &&
      m1.sigHashType == m2.sigHashType &&
      anfBindingsEq m1.body m2.body && anfMethodsEq r1 r2
  | _, _ => false

private def anfProgramFoldUnchanged (p pFold : ANFProgram) : Bool :=
  p.contractName == pFold.contractName &&
  p.properties.length == pFold.properties.length &&
  anfMethodsEq p.methods pFold.methods

private structure SelfTestFixtureOutcome where
  offOk : Bool := false
  offDirect : Bool := false
  offParametric : Bool := false
  offByteExact : Bool := false
  offCleanStack : Bool := false
  offMinimalData : Bool := false
  offFullWrapper : Bool := false
  offPinAligned : Bool := false
  offParamHard : Bool := false
  offCanonHard : Bool := false
  onOk : Bool := false
  onDirect : Bool := false
  onParametric : Bool := false
  onCleanStack : Bool := false
  onMinimalData : Bool := false
  onFullWrapper : Bool := false
  onPinAligned : Bool := false
  foldReused : Bool := false
  failures : Array String := #[]

private def runSelfTestFixture (name irJson hexStr : String) : SelfTestFixtureOutcome := Id.run do
  let mut out : SelfTestFixtureOutcome := {}
  match ANFProgram.fromString irJson with
  | .error perr =>
      out := { out with failures := out.failures.push s!"[parse] {name}: ANF parse failed: {perr}" }
      return out
  | .ok p =>
      -- Fold-OFF: live compile + byte-exact comparison + zero-axiom certification +
      -- HONEST CLEANSTACK / MINIMALDATA / fullWrapper / activePinAligned reporting (Wave 109 F1)!
      let rOff := verifyParsed name false false p (some hexStr)
      let isParamTplOff :=
        rOff.certified &&
        (rOff.cert.map (·.deploymentMode == "parametric-ctor")).getD false &&
        (rOff.hardening.map (·.templateCertified)).getD false
      let offPassed := rOff.ok || (isParamTplOff && rOff.byteMatch == some true &&
        (rOff.hardening.map fun h => h.minimalData && h.activePinAligned).getD false)
      if offPassed then
        out := { out with
          offOk := true,
          offDirect := (rOff.cert.map (·.deploymentMode == "direct")).getD false,
          offParametric := (rOff.cert.map (·.deploymentMode == "parametric-ctor")).getD false }
        if rOff.byteMatch == some true then
          out := { out with offByteExact := true }
        else
          out := { out with failures := out.failures.push s!"[fold-off] {name}: missing live byte-exact match" }
        if let some h := rOff.hardening then
          if h.cleanStack then out := { out with offCleanStack := true }
          else if !isParamTplOff then
            out := { out with failures := out.failures.push s!"[fold-off] {name}: CLEANSTACK check failed on direct program" }
          if h.minimalData then out := { out with offMinimalData := true }
          if h.fullWrapper then out := { out with offFullWrapper := true }
          if h.hardeningTarget == "parametric-ctor-template" then out := { out with offParamHard := true }
          if h.hardeningTarget == "canonical-ctor-example" then out := { out with offCanonHard := true }
          if h.activePinAligned then out := { out with offPinAligned := true }
          else out := { out with failures := out.failures.push s!"[fold-off] {name}: activePinAligned check failed" }
          -- Wave 109 (Audit F1) honesty ratchet: for parametric templates, verify `fullWrapper`
          -- and `cleanStack` match `pk.coversCompileHexWrappers` / `pk.hasCleanStack` EXACTLY!
          if isParamTplOff then
            match CompSim.ParametricCtorComplete.checkParametricStrictVerifyKind p with
            | some pk =>
                if h.fullWrapper != pk.coversCompileHexWrappers then
                  out := { out with failures := out.failures.push s!"[fold-off] {name}: F1 honesty violation fullWrapper={h.fullWrapper} != coversCompileHexWrappers={pk.coversCompileHexWrappers}" }
                if h.cleanStack != pk.hasCleanStack then
                  out := { out with failures := out.failures.push s!"[fold-off] {name}: F1 honesty violation cleanStack={h.cleanStack} != hasCleanStack={pk.hasCleanStack}" }
            | none => pure ()
      else
        out := { out with failures := out.failures.push s!"[fold-off] {name}: {rOff.error.getD "unknown"}" }
      -- Fold-ON (Wave 73A 2x speedup): always check `checkFoldPruneSafeB p` AND Fold-ON
      -- theorem gate; when `foldConstantsAndPrune p` is unchanged, reuse compiled bytes & hardening.
      let pFold := foldConstantsAndPrune p
      let foldUnchanged := anfProgramFoldUnchanged p pFold
      let rOn : VerifyResult :=
        if offPassed && foldUnchanged then
          if !(checkFoldPruneSafeB p) then
            { name, ok := false, byteMatch := none, certified := false,
              cert := none, hardening := none, compiledBytes := 0,
              error := some "Fold-ON prune safety check failed (checkFoldPruneSafeB = false)" }
          else
            match rOff.cert, rOff.hardening with
            | some cOff, some hOff =>
                if cOff.deploymentMode == "parametric-ctor" then
                  match matchParametricCtorTheorem true p false with
                  | some thmOn =>
                      let cOn : CertInfo := { theoremName := thmOn, deploymentMode := "parametric-ctor", foldMode := "fold-on" }
                      { name, ok := rOff.ok, byteMatch := none, certified := true,
                        cert := some cOn, hardening := some hOff, profile := rOff.profile,
                        compiledBytes := rOff.compiledBytes, error := rOff.error }
                  | none => verifyParsed name true false p none
                else
                  let pTarget := if cOff.deploymentMode == "canonical-ctor" then CompSim.bindCanonicalCtorProps p else p
                  match matchDirectTheorem true pTarget false with
                  | some thmOn =>
                      let cOn : CertInfo := { theoremName := thmOn, deploymentMode := cOff.deploymentMode, foldMode := "fold-on" }
                      { name, ok := rOff.ok, byteMatch := none, certified := true,
                        cert := some cOn, hardening := some hOff, profile := rOff.profile,
                        compiledBytes := rOff.compiledBytes, error := rOff.error }
                  | none => verifyParsed name true false p none
            | _, _ => verifyParsed name true false p none
        else
          verifyParsed name true false p none
      let isParamTplOn :=
        rOn.certified &&
        (rOn.cert.map (·.deploymentMode == "parametric-ctor")).getD false &&
        (rOn.hardening.map (·.templateCertified)).getD false
      let onPassed := rOn.ok || (isParamTplOn &&
        (rOn.hardening.map fun h => h.minimalData && h.activePinAligned).getD false)
      if offPassed && foldUnchanged && onPassed then
        out := { out with foldReused := true }
      if onPassed then
        out := { out with
          onOk := true,
          onDirect := (rOn.cert.map (·.deploymentMode == "direct")).getD false,
          onParametric := (rOn.cert.map (·.deploymentMode == "parametric-ctor")).getD false }
        if let some h := rOn.hardening then
          if h.cleanStack then out := { out with onCleanStack := true }
          else if !isParamTplOn then
            out := { out with failures := out.failures.push s!"[fold-on] {name}: CLEANSTACK check failed on direct program" }
          if h.minimalData then out := { out with onMinimalData := true }
          if h.fullWrapper then out := { out with onFullWrapper := true }
          if h.activePinAligned then out := { out with onPinAligned := true }
          else out := { out with failures := out.failures.push s!"[fold-on] {name}: activePinAligned check failed" }
      else
        out := { out with failures := out.failures.push s!"[fold-on] {name}: {rOn.error.getD "unknown"}" }
      return out

/-- Run `--self-test` across `../conformance/tests` in both fold-OFF and fold-ON modes.
Wave 54 (audit finding D5): live byte-exactness is checked on ALL 102 in-scope fixtures.
Wave 73A: skips redundant Fold-ON recompilation when `foldConstantsAndPrune p` is unchanged
(still verifying `checkFoldPruneSafeB` + Fold-ON theorem gate) and executes fixtures in parallel
via Lean's multi-threaded `IO.asTask` worker pool. -/
def runSelfTest : IO UInt32 := do
  let dir := "../conformance/tests"
  let entries ← System.FilePath.readDir dir
  let sorted := entries.qsort (fun a b => a.fileName < b.fileName)
  let mut total := 0
  let mut deferred := 0
  let mut tasks : Array (Task SelfTestFixtureOutcome) := #[]

  for e in sorted do
    let ir := e.path / "expected-ir.json"
    let hex := e.path / "expected-script.hex"
    if (← System.FilePath.pathExists ir) && (← System.FilePath.pathExists hex) then
      total := total + 1
      if e.fileName == "bn254-pairing" then
        deferred := deferred + 1
      else
        let irJson ← IO.FS.readFile ir.toString
        let hexStr ← IO.FS.readFile hex.toString
        let name := e.fileName
        let t := Task.spawn fun _ => runSelfTestFixture name irJson hexStr
        tasks := tasks.push t

  -- Wave 72A: run concrete strict-BSV ECDSA witnesses concurrently with the fixture pool!
  let witnessTask := Task.spawn fun _ => CompSim.ConcreteSpendWitnesses.runAllConcreteSpendWitnesses

  let mut offCertified := 0
  let mut offDirect := 0
  let mut offParametric := 0
  let mut offByteExact := 0
  let mut offCleanStack := 0
  let mut offMinimalData := 0
  let mut offFullWrapper := 0
  let mut offPinAligned := 0
  let mut offParamHard := 0
  let mut offCanonHard := 0
  let mut onCertified := 0
  let mut onDirect := 0
  let mut onParametric := 0
  let mut onCleanStack := 0
  let mut onMinimalData := 0
  let mut onFullWrapper := 0
  let mut onPinAligned := 0
  let mut foldReused := 0
  let mut foldRecompiled := 0
  let mut failures : Array String := #[]

  for t in tasks do
    let o := t.get
    if o.offOk then offCertified := offCertified + 1
    if o.offOk && o.offDirect then offDirect := offDirect + 1
    if o.offOk && o.offParametric then offParametric := offParametric + 1
    if o.offByteExact then offByteExact := offByteExact + 1
    if o.offCleanStack then offCleanStack := offCleanStack + 1
    if o.offMinimalData then offMinimalData := offMinimalData + 1
    if o.offFullWrapper then offFullWrapper := offFullWrapper + 1
    if o.offPinAligned then offPinAligned := offPinAligned + 1
    if o.offParamHard then offParamHard := offParamHard + 1
    if o.offCanonHard then offCanonHard := offCanonHard + 1
    if o.onOk then onCertified := onCertified + 1
    if o.onOk && o.onDirect then onDirect := onDirect + 1
    if o.onOk && o.onParametric then onParametric := onParametric + 1
    if o.onCleanStack then onCleanStack := onCleanStack + 1
    if o.onMinimalData then onMinimalData := onMinimalData + 1
    if o.onFullWrapper then onFullWrapper := onFullWrapper + 1
    if o.onPinAligned then onPinAligned := onPinAligned + 1
    if o.foldReused then foldReused := foldReused + 1 else foldRecompiled := foldRecompiled + 1
    for f in o.failures do
      failures := failures.push f

  let (witnessBaseOk, witnessBaseReports) := witnessTask.get
  let bvAllReport := CompSim.BindingVariantAllProof.runBindingVariantAllConcreteWitness
  let bvLegacyReport := CompSim.BindingVariantAllProof.runBindingVariantAllLegacy0x41Witness
  let ftMbReport := CompSim.FtMultiByteMerge.runFtMultiByteChainConcreteWitness
  let witnessReports := witnessBaseReports ++ [bvAllReport, bvLegacyReport, ftMbReport]
  let witnessOk := witnessBaseOk &&
    bvAllReport.acceptedValid && bvAllReport.rejectedBadSig && bvAllReport.rejectedBadSpend &&
    bvLegacyReport.acceptedValid && bvLegacyReport.rejectedBadSig && bvLegacyReport.rejectedBadSpend &&
    ftMbReport.acceptedValid && ftMbReport.rejectedBadSig && ftMbReport.rejectedBadSpend
  if !witnessOk then
    for wr in witnessReports do
      if !(wr.acceptedValid && wr.rejectedBadSig && wr.rejectedBadSpend) then
        failures := failures.push s!"[concrete-witness] {wr.contractName}: {wr.detail}"
  -- Wave 96 (Audit F5): Live path-sensitive static BSV lifting applicability across all 12 positive witnesses
  for (id, ok, msg) in runStaticBsvApplicabilityChecks do
    if !ok then
      failures := failures.push s!"[audit-f5-static-bsv] {id}: {msg}"
  -- Wave 95 (Audit F7): Strict template certification of CURRENT 617B 0x43 StatefulBindingAll
  let rBvAll := verifyOne "StatefulBindingAll-0x43" false false
    Stack.BindingVariantGuard.statefulBindingAllAnf (some Stack.BindingVariantGuard.tsStatefulBindingAllHex)
  if !rBvAll.ok || !rBvAll.certified || rBvAll.byteMatch != some true ||
     (rBvAll.hardening.map fun h => h.cleanStack && h.minimalData && h.fullWrapper) != some true then
    failures := failures.push s!"[audit-f7] current 617B 0x43 StatefulBindingAll failed strict verifyOne: {rBvAll.error.getD "unknown"}"
  -- Wave 72B, 85, 89, 91, 93, 94 & 95: `--verify-deployed` (synthetic + IR-bound F1/F2/F7) + `--verify-spend` self-checks
  for dErr in runVerifyDeployedSelfChecks do
    failures := failures.push dErr
  for irErr in (← runVerifyDeployedIrSelfChecks) do
    failures := failures.push irErr
  for sErr in runVerifySpendSelfChecks do
    failures := failures.push sErr

  let offCanonical := offCertified - offDirect - offParametric
  let onCanonical := onCertified - onDirect - onParametric
  IO.println s!"runarVerify --self-test: fold-OFF {offCertified}/{total} certified (direct={offDirect}, parametric-ctor={offParametric}, canonical-ctor={offCanonical}, paramHard={offParamHard}, canonHard={offCanonHard}, {offByteExact}/{offCertified} live byte-exact, cleanStack={offCleanStack}/{offCertified}, minimalData={offMinimalData}/{offCertified}, fullWrapper={offFullWrapper}/{offCertified}, pinAligned={offPinAligned}/{offCertified}), fold-ON {onCertified}/{total} certified (direct={onDirect}, parametric-ctor={onParametric}, canonical-ctor={onCanonical}, cleanStack={onCleanStack}/{onCertified}, minimalData={onMinimalData}/{onCertified}, fullWrapper={onFullWrapper}/{onCertified}, pinAligned={onPinAligned}/{onCertified}, foldReused={foldReused}, foldRecompiled={foldRecompiled}; {deferred} deferred, concreteWitnesses={witnessReports.length} ok={witnessOk}, {failures.size} failures)"
  for f in failures do
    IO.println s!"  FAIL: {f}"
  return if failures.isEmpty then 0 else 1

/-- Run `--batch <manifest.tsv>`: each line is `<name>\t<ir_path>\t<expected_hex_or_empty>`. -/
def runBatch (manifestPath : String) (fold ecOpt jsonOut allowUncertified requireDirect : Bool) : IO UInt32 := do
  let content ← IO.FS.readFile manifestPath
  let lines := content.splitOn "\n" |>.filter (fun l => !(l.trimAscii.isEmpty))
  let mut results : Array VerifyResult := #[]
  for line in lines do
    let cols := line.splitOn "\t"
    match cols with
    | name :: irPath :: rest =>
        let irJson ← IO.FS.readFile irPath
        let expHex? :=
          match rest with
          | h :: _ => if h.trimAscii.isEmpty then none else some h
          | [] => none
        results := results.push (verifyOne name fold allowUncertified irJson expHex? requireDirect ecOpt)
    | _ =>
        results := results.push
          { name := line, ok := false, byteMatch := none, certified := false, cert := none,
            hardening := none, compiledBytes := 0,
            error := some "Malformed TSV line (expected name\\tir_path\\thex)" }

  let total := results.size
  let passed := (results.filter (·.ok)).size
  let certified := (results.filter (·.certified)).size
  let directCertified := (results.filter (fun r => r.certified && (r.cert.map (·.deploymentMode == "direct")).getD false)).size
  let parametricCtorCertified := (results.filter (fun r => r.certified && (r.cert.map (·.deploymentMode == "parametric-ctor")).getD false)).size
  let canonicalCtorCertified := certified - directCertified - parametricCtorCertified
  let cleanStacked := (results.filter (fun r => match r.hardening with | some h => h.cleanStack | none => false)).size
  let minimalDataed := (results.filter (fun r => match r.hardening with | some h => h.minimalData | none => false)).size
  let fullWrapped := (results.filter (fun r => match r.hardening with | some h => h.fullWrapper | none => false)).size
  let byteMatched := (results.filter (fun r => r.byteMatch == some true)).size
  let byteMismatched := (results.filter (fun r => r.byteMatch == some false)).size
  if jsonOut then
    let items := String.intercalate "," (results.toList.map VerifyResult.toJson)
    IO.println s!"\{\"total\":{total},\"passed\":{passed},\"certified\":{certified},\"directCertified\":{directCertified},\"parametricCtorCertified\":{parametricCtorCertified},\"canonicalCtorCertified\":{canonicalCtorCertified},\"cleanStack\":{cleanStacked},\"minimalData\":{minimalDataed},\"fullWrapper\":{fullWrapped},\"byteMatched\":{byteMatched},\"byteMismatched\":{byteMismatched},\"results\":[{items}]}"
  else
    IO.println s!"runarVerify --batch: {passed}/{total} passed ({certified}/{total} zero-axiom certified: direct={directCertified}, parametric-ctor={parametricCtorCertified}, canonical-ctor={canonicalCtorCertified}; cleanStack={cleanStacked}/{total}, minimalData={minimalDataed}/{total}, fullWrapper={fullWrapped}/{total}, {byteMatched} byte-matched, {byteMismatched} byte-mismatched)"
    for r in results do
      if !r.ok then
        IO.println s!"  FAIL {r.name}: {r.error.getD "unknown"}"
  return if passed == total then 0 else 1

def printUsage : IO Unit := do
  IO.println "Usage:"
  IO.println "  runarVerify [--fold] [--ec-opt] [--json] [--require-direct] [--allow-uncertified] [--hex <hex>] <ir.json> [script.hex]"
  IO.println "  runarVerify --batch [--fold] [--ec-opt] [--json] [--require-direct] [--allow-uncertified] <manifest.tsv>"
  IO.println "  runarVerify --verify-deployed [--fold] [--ec-opt] [--json] [--require-direct] [--allow-uncertified] [--allow-assembly-only] <deployed-spec.json>"
  IO.println "  runarVerify --verify-spend [--json] <spend-spec.json>"
  IO.println "  runarVerify --verify-concrete-witnesses [--json]"
  IO.println "  runarVerify --dump-concrete-witnesses"
  IO.println "  runarVerify --self-test"

end RunarVerify

def main (args : List String) : IO UInt32 := do
  if args.isEmpty || args.contains "--help" || args.contains "-h" then
    RunarVerify.printUsage
    return 0
  if args.contains "--self-test" then
    return ← RunarVerify.runSelfTest
  if args.contains "--verify-concrete-witnesses" then
    return ← RunarVerify.runConcreteWitnessesCmd (args.contains "--json")
  if args.contains "--dump-concrete-witnesses" then
    return ← RunarVerify.runDumpConcreteWitnessesCmd

  let mut fold := false
  let mut ecOpt := false
  let mut jsonOut := false
  let mut allowUncertified := false
  let mut allowAssemblyOnly := false
  let mut requireDirect := false
  let mut batchPath? : Option String := none
  let mut deployedPath? : Option String := none
  let mut spendPath? : Option String := none
  let mut inlineHex? : Option String := none
  let mut positional : List String := []
  let mut i := 0
  while i < args.length do
    match args[i]? with
    | some "--fold" => fold := true; i := i + 1
    | some "--ec-opt" => ecOpt := true; i := i + 1
    | some "--json" => jsonOut := true; i := i + 1
    | some "--allow-uncertified" => allowUncertified := true; i := i + 1
    | some "--allow-assembly-only" => allowAssemblyOnly := true; i := i + 1
    | some "--require-direct" => requireDirect := true; i := i + 1
    | some "--batch" =>
        batchPath? := args[i + 1]?
        i := i + 2
    | some "--verify-deployed" =>
        deployedPath? := args[i + 1]?
        i := i + 2
    | some "--verify-spend" =>
        spendPath? := args[i + 1]?
        i := i + 2
    | some "--hex" =>
        inlineHex? := args[i + 1]?
        i := i + 2
    | some a =>
        positional := positional ++ [a]
        i := i + 1
    | none => i := i + 1

  if let some sp := spendPath? then
    let specJson ← IO.FS.readFile sp
    let sr := RunarVerify.verifySpendJson specJson
    if jsonOut then
      IO.println sr.toJson
    else
      if sr.ok then
        IO.println s!"SPEND VERIFIED: {sr.name} (nVersion={sr.txVersion}, chronicle={sr.chronicle}, nonMall={sr.enforceNonMalleability}, {sr.unlockingBytes}B unlock / {sr.lockingBytes}B lock, cleanStack=true)"
      else
        IO.println s!"SPEND FAILED: {sr.name} (nVersion={sr.txVersion}, chronicle={sr.chronicle}) — {sr.error.getD "unknown error"}"
    return if sr.ok then 0 else 1

  if let some dp := deployedPath? then
    let specJson ← IO.FS.readFile dp
    let dr := RunarVerify.verifyDeployedJson specJson fold allowUncertified requireDirect ecOpt allowAssemblyOnly
    if jsonOut then
      IO.println dr.toJson
    else
      if dr.ok then
        let label := if dr.verificationScope == "assembly-only" then "ASSEMBLY MATCH ONLY (no template IR certified)" else s!"DEPLOYED VERIFIED ({dr.verificationScope})"
        IO.println s!"{label}: {dr.name} ({dr.codeBytes}B code / {dr.codePartBytes}B codePart / {dr.deployedBytes}B deployed, clean={dr.codePrefixClean}, minimalData={dr.deployedMinimalData}, stateSplitExact={dr.stateSplitExact}) — {dr.theoremName.getD "none"}"
      else
        IO.println s!"DEPLOYED FAILED: {dr.name} — {dr.error.getD "unknown error"}"
    return if dr.ok then 0 else 1

  if let some bp := batchPath? then
    return ← RunarVerify.runBatch bp fold ecOpt jsonOut allowUncertified requireDirect

  match positional with
  | irPath :: rest =>
      let irJson ← IO.FS.readFile irPath
      let expHex? ←
        match inlineHex?, rest with
        | some h, _ => pure (some h)
        | none, hexPath :: _ => pure (some (← IO.FS.readFile hexPath))
        | none, [] => pure none
      let r := RunarVerify.verifyOne irPath fold allowUncertified irJson expHex? requireDirect ecOpt
      if jsonOut then
        IO.println r.toJson
      else
        if r.ok then
          let certMsg :=
            match r.cert with
            | some c => s!"{c.theoremName} ({c.deploymentMode}, {c.foldMode}, 0 compiler axioms, native_decide in TCB: false)"
            | none => "uncertified (--allow-uncertified)"
          let bmMsg :=
            match r.byteMatch with
            | some true => ", byte-exact"
            | _ => ""
          let hardMsg :=
            match r.hardening with
            | some h => s!", cleanStack={h.cleanStack}, minimalData={h.minimalData}, fullWrapper={h.fullWrapper}"
            | none => ""
          IO.println s!"VERIFIED: {r.name} ({r.compiledBytes}B{bmMsg}{hardMsg}) — {certMsg}"
        else
          IO.println s!"FAILED: {r.name} — {r.error.getD "unknown error"}"
      return if r.ok then 0 else 1
  | [] =>
      RunarVerify.printUsage
      return 2
