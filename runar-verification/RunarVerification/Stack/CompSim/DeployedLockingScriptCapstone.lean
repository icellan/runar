import RunarVerification.Stack.CompSim.DeploymentSplicing
import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.Stack.CompSim.BsvConsensusLifting
import RunarVerification.Stack.CompSim.BsvConsensusStatic
import RunarVerification.Stack.CompSim.StatefulOutputCapstones
import RunarVerification.AxiomAuditCmd

/-!
# Wave 60: Unified Deployed `getLockingScript()` Capstone, Witness Wire-Format Bridge, & Constructive `hPinTop` Discharge (Audit Findings R3, R6, & Deep P1 #3)

Closes the final three audit findings:

1. **Unified Deployed `getLockingScript()` Pipeline Capstone (`R6`):**
   - Models the complete SDK deployment pipeline in `packages/runar-sdk/src/contract.ts`:
     (1) nested constructor-slot splicing (`artifact.constructorSlots`),
     (2) `OP_CODESEPARATOR` index-slot patching (`artifact.codeSepIndexSlots`),
     (3) post-splice R-095 `_codePart` length pin patching (`patchCodePartLenSlots`), and
     (4) optional post-Genesis `OP_RETURN <serializedState>` suffix (`0x6a || state`).
   - **`spliceDeployTemplate_tree_eq_directEmit`** & **`spliceDeployTemplate_tree_minimalData`**:
     Proves byte-for-byte equivalence and BIP-62 `MINIMALDATA` preservation across arbitrary
     nested `.ifOp` trees with BOTH constructor slots and `codeSepIndexSlots`.
   - **`deployedLockingScript_complete_statefulDispatch_bsvConsensus_acceptAgreesClean_lowS`**:
     One unified deployed-script theorem composing `CompileHexSafeComplete`, R-095 active pin
     patching, and post-Genesis `OP_RETURN <stateTail>` directly into `runBsvConsensusBytes`
     with BIP-62 `MINIMALDATA`, `CLEANSTACK`, and invalid-selector rejection.

2. **Witness Wire-Format (`scriptSig`) ↔ `StackInv` & `ParamsSatisfyGates` Correspondence (Deep P1 #3):**
   - Models `RunarContract.buildUnlockingScript` (`encodeSdkUnlockingScript`).
   - **`encodeSdkUnlockingScript_minimalData`**: Every `pushValMinimalSafe` witness list emits
     a BIP-62 `MINIMALDATA`-compliant unlocking script.
   - **`runUnlockingOps_establishes_stackInv_and_gates`**: Executing the unlocking-script push
     ops from an empty stack constructively establishes BOTH `StackInv (initParamStackMap m.params)`
     AND `ParamsSatisfyGates p m` with `altstack = []`.
   - **`unlockingScript_bool_wire_satisfies_gate`**: Explicitly proves that Bitcoin Script wire
     bytes for booleans (`0x00` / `OP_0` → `.vBigint 0`, `0x51` / `OP_1` → `.vBigint 1`) parsed
     via `Script.Parse.parseScript` and executed via `Stack.Eval.runOps` satisfy `ParamSatisfiesGate`
     for `.bool` parameters.

3. **Constructive Discharge of `PinTopIsCodePartLen` (`hPinTop`) from the Emitted `_codePart` Extraction Prefix (`R3`):**
   - **`authHeaderOps_structured_eq`**: Proves that `structureFlatIfs` maps the compiler's actual
     `Lower.emitCodePartAuthentication` header prefix (`[.dup, push 104, OP_SPLIT, .nip, OP_SIZE,
     push 52, OP_SUB, OP_SPLIT, .drop] ++ Lower.varintStripOps`) to `structuredAuthHeaderOps`.
   - **`runOps_structuredAuthHeaderOps_preserves_tail`**: Proves that `structuredAuthHeaderOps`
     ONLY consumes the top preimage copy and pushes one derived item onto `sMid.stack`, preserving
     every deeper stack slot (`s1.stack = sc :: sMid.stack`).
   - **`emittedCodePartAuthPrefix_derives_pinTop`**: Constructively proves `PinTopIsCodePartLen`
     for `structuredAuthHeaderOps ++ [pickAtDepthOp (d + 1), .opcode "OP_SIZE"]` whenever
     `sMid.stack[d]? = some (.vBytes codePart)`!
-/

namespace RunarVerification.Stack
namespace CompSim
namespace DeployedLockingScriptCapstone

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Pipeline
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.DeploymentSplicing
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting
open RunarVerification.Stack.CompSim.BsvConsensusStatic

/-! ## Part 1: Full SDK `getLockingScript()` Pipeline Model & Unified Deployed Capstone (`R6`) -/

/-- Template segment for full SDK `buildCodeScript()` splicing: literal bytes, a constructor
argument slot (`artifact.constructorSlots`), or an `OP_CODESEPARATOR` index slot
(`artifact.codeSepIndexSlots`). -/
inductive DeployTemplatePart where
  | literal (bs : List UInt8)
  | ctorSlot (idx : Nat) (name : String)
  | codeSepSlot (siteIdx : Nat)
  deriving DecidableEq, Repr

/-- Apply constructor argument substitutions AND adjusted `OP_CODESEPARATOR` index substitutions
to a list of `DeployTemplatePart`s (mirroring `RunarContract.buildCodeScript` in
`packages/runar-sdk/src/contract.ts:2667-2721`). -/
def spliceDeployTemplate
    (parts : List DeployTemplatePart)
    (ctorArgs : Nat → PushVal)
    (codeSepVals : Nat → Int) : List UInt8 :=
  (parts.map fun
    | .literal bs => bs
    | .ctorSlot idx _ => (Emit.encodePushVal (ctorArgs idx)).toList
    | .codeSepSlot k => (Emit.encodePushBigInt (codeSepVals k)).toList).flatten

theorem spliceDeployTemplate_append
    (p1 p2 : List DeployTemplatePart) (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) :
    spliceDeployTemplate (p1 ++ p2) ctorArgs codeSepVals =
      spliceDeployTemplate p1 ctorArgs codeSepVals ++
      spliceDeployTemplate p2 ctorArgs codeSepVals := by
  unfold spliceDeployTemplate
  rw [List.map_append, List.flatten_append]

mutual

/-- Substitute BOTH constructor placeholders (`.placeholder idx _`) AND `OP_CODESEPARATOR`
index placeholders (`.pushCodesepIndex`) across arbitrary nested `.ifOp` trees. -/
def substituteDeployOp (ctorArgs : Nat → PushVal) (codeSepVal : Int) : StackOp → StackOp
  | .placeholder idx _ => .push (ctorArgs idx)
  | .pushCodesepIndex => .push (.bigint codeSepVal)
  | .ifOp thn els =>
      .ifOp (substituteDeployOps ctorArgs codeSepVal thn)
        (match els with
         | none => none
         | some elsB => some (substituteDeployOps ctorArgs codeSepVal elsB))
  | op => op

def substituteDeployOps (ctorArgs : Nat → PushVal) (codeSepVal : Int) : List StackOp → List StackOp
  | [] => []
  | op :: rest => substituteDeployOp ctorArgs codeSepVal op :: substituteDeployOps ctorArgs codeSepVal rest

end

mutual

/-- Partition any `StackOp` (arbitrary nested `.ifOp` trees) into `DeployTemplatePart`s
tracking BOTH constructor slots and `OP_CODESEPARATOR` index slots. -/
def opToDeployTemplateParts : StackOp → List DeployTemplatePart
  | .placeholder idx name => [.ctorSlot idx name]
  | .pushCodesepIndex => [.codeSepSlot 0]
  | .ifOp thn els =>
      let elseParts : List DeployTemplatePart :=
        match els with
        | none => []
        | some [] => []
        | some elsB => .literal [0x67] :: opsToDeployTemplateParts elsB
      [.literal [0x63]] ++ opsToDeployTemplateParts thn ++ elseParts ++ [.literal [0x68]]
  | op => [.literal (Emit.emitStackOp op).toList]

def opsToDeployTemplateParts : List StackOp → List DeployTemplatePart
  | [] => []
  | op :: rest => opToDeployTemplateParts op ++ opsToDeployTemplateParts rest

end

private theorem emitOps_cons_toList_deploy (op : StackOp) (rest : List StackOp) :
    (Emit.emitOps (op :: rest)).toList =
      (Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList := by
  have hApp : Emit.emitOps (op :: rest) = Emit.emitStackOp op ++ Emit.emitOps rest := rfl
  rw [hApp, Parse.ByteArray.toList_append]

mutual

theorem spliceDeployTemplate_op_eq_directEmit (ctorArgs : Nat → PushVal) (codeSepVal : Int) :
    (op : StackOp) →
    spliceDeployTemplate (opToDeployTemplateParts op) ctorArgs (fun _ => codeSepVal) =
      (Emit.emitStackOp (substituteDeployOp ctorArgs codeSepVal op)).toList
  | .placeholder idx name => by
      simp [opToDeployTemplateParts, substituteDeployOp, spliceDeployTemplate, Emit.emitStackOp]
  | .pushCodesepIndex => by
      simp [opToDeployTemplateParts, substituteDeployOp, spliceDeployTemplate, Emit.emitStackOp,
        Emit.encodePushVal]
  | .ifOp thn none => by
      have ihThn := spliceDeployTemplate_tree_eq_directEmit ctorArgs codeSepVal thn
      simp only [opToDeployTemplateParts, substituteDeployOp, Emit.emitStackOp]
      rw [spliceDeployTemplate_append, spliceDeployTemplate_append, spliceDeployTemplate_append]
      rw [Parse.ByteArray.toList_append, Parse.ByteArray.toList_append, Parse.ByteArray.toList_append, ihThn]
      simp [spliceDeployTemplate, Parse.ByteArray.toList_eq_data_toList]
  | .ifOp thn (some []) => by
      have ihThn := spliceDeployTemplate_tree_eq_directEmit ctorArgs codeSepVal thn
      simp only [opToDeployTemplateParts, substituteDeployOp, substituteDeployOps, Emit.emitStackOp]
      rw [spliceDeployTemplate_append, spliceDeployTemplate_append, spliceDeployTemplate_append]
      rw [Parse.ByteArray.toList_append, Parse.ByteArray.toList_append, Parse.ByteArray.toList_append, ihThn]
      simp [spliceDeployTemplate, Parse.ByteArray.toList_eq_data_toList]
  | .ifOp thn (some (e :: es)) => by
      have ihThn := spliceDeployTemplate_tree_eq_directEmit ctorArgs codeSepVal thn
      have ihEls := spliceDeployTemplate_tree_eq_directEmit ctorArgs codeSepVal (e :: es)
      simp only [opToDeployTemplateParts, substituteDeployOp, substituteDeployOps, Emit.emitStackOp]
      rw [spliceDeployTemplate_append, spliceDeployTemplate_append, spliceDeployTemplate_append]
      rw [Parse.ByteArray.toList_append, Parse.ByteArray.toList_append,
        Parse.ByteArray.toList_append, Parse.ByteArray.toList_append]
      have hCons : spliceDeployTemplate (.literal [0x67] :: opsToDeployTemplateParts (e :: es))
          ctorArgs (fun _ => codeSepVal) =
          [0x67] ++ spliceDeployTemplate (opsToDeployTemplateParts (e :: es)) ctorArgs (fun _ => codeSepVal) := by
        simp [spliceDeployTemplate]
      rw [hCons, ihThn, ihEls]
      simp [spliceDeployTemplate, substituteDeployOps, Parse.ByteArray.toList_eq_data_toList]
  | .push _ | .dup | .swap | .roll _ | .pick _ | .pickStruct _ | .drop | .nip | .over | .rot | .tuck
    | .opcode _ | .rawBytes _ => by
      simp [opToDeployTemplateParts, substituteDeployOp, spliceDeployTemplate]

/-- **Wave 60 Theorem 1 (Full SDK `buildCodeScript()` Splicing Equivalence, Audit Finding R6):**
For ANY `ops : List StackOp` (arbitrary nested `.ifOp` trees), splicing BOTH constructor
argument slots AND `OP_CODESEPARATOR` index slots produces **byte-for-byte identical** Bitcoin
Script to directly emitting `substituteDeployOps ctorArgs codeSepVal ops`! -/
theorem spliceDeployTemplate_tree_eq_directEmit (ctorArgs : Nat → PushVal) (codeSepVal : Int) :
    (ops : List StackOp) →
    spliceDeployTemplate (opsToDeployTemplateParts ops) ctorArgs (fun _ => codeSepVal) =
      (Emit.emitOps (substituteDeployOps ctorArgs codeSepVal ops)).toList
  | [] => by
      simp [opsToDeployTemplateParts, substituteDeployOps, spliceDeployTemplate,
        Emit.emitOps, Parse.ByteArray.toList_eq_data_toList]
  | op :: rest => by
      simp only [opsToDeployTemplateParts, substituteDeployOps]
      rw [spliceDeployTemplate_append, emitOps_cons_toList_deploy]
      rw [spliceDeployTemplate_op_eq_directEmit ctorArgs codeSepVal op,
          spliceDeployTemplate_tree_eq_directEmit ctorArgs codeSepVal rest]

end

private theorem opMinimalSafe_push_eq (v : PushVal) :
    opMinimalSafe (.push v) = pushValMinimalSafe v := by
  cases v <;> rfl

mutual

theorem substituteDeployOp_minimalSafe (ctorArgs : Nat → PushVal) (codeSepVal : Int)
    (hArgs : ∀ idx, pushValMinimalSafe (ctorArgs idx) = true)
    (hCs : pushValMinimalSafe (.bigint codeSepVal) = true) :
    (op : StackOp) → opMinimalSafe op = true →
    opMinimalSafe (substituteDeployOp ctorArgs codeSepVal op) = true
  | .placeholder idx _, _ => by
      change opMinimalSafe (.push (ctorArgs idx)) = true
      rw [opMinimalSafe_push_eq]; exact hArgs idx
  | .pushCodesepIndex, _ => by
      change opMinimalSafe (.push (.bigint codeSepVal)) = true
      rw [opMinimalSafe_push_eq]; exact hCs
  | .ifOp thn none, hOp => by
      simp only [opMinimalSafe] at hOp
      simp only [substituteDeployOp, opMinimalSafe]
      exact substituteDeployOps_minimalSafe ctorArgs codeSepVal hArgs hCs thn hOp
  | .ifOp thn (some elsB), hOp => by
      simp only [opMinimalSafe, Bool.and_eq_true] at hOp
      simp only [substituteDeployOp, opMinimalSafe, Bool.and_eq_true]
      exact ⟨substituteDeployOps_minimalSafe ctorArgs codeSepVal hArgs hCs thn hOp.1,
        substituteDeployOps_minimalSafe ctorArgs codeSepVal hArgs hCs elsB hOp.2⟩
  | .push _, hOp | .dup, hOp | .swap, hOp | .roll _, hOp | .pick _, hOp | .pickStruct _, hOp
    | .drop, hOp | .nip, hOp | .over, hOp | .rot, hOp | .tuck, hOp
    | .opcode _, hOp | .rawBytes _, hOp => by
      simpa [substituteDeployOp] using hOp

theorem substituteDeployOps_minimalSafe (ctorArgs : Nat → PushVal) (codeSepVal : Int)
    (hArgs : ∀ idx, pushValMinimalSafe (ctorArgs idx) = true)
    (hCs : pushValMinimalSafe (.bigint codeSepVal) = true) :
    (ops : List StackOp) → opsMinimalSafe ops = true →
    opsMinimalSafe (substituteDeployOps ctorArgs codeSepVal ops) = true
  | [], _ => rfl
  | op :: rest, hOps => by
      simp only [opsMinimalSafe, Bool.and_eq_true] at hOps
      simp only [substituteDeployOps, opsMinimalSafe, Bool.and_eq_true]
      exact ⟨substituteDeployOp_minimalSafe ctorArgs codeSepVal hArgs hCs op hOps.1,
        substituteDeployOps_minimalSafe ctorArgs codeSepVal hArgs hCs rest hOps.2⟩

end

/-- **Wave 60 Theorem 2 (Full SDK `buildCodeScript()` BIP-62 `MINIMALDATA` Preservation, R6):**
Splicing both constructor arguments and adjusted `codeSepIndexSlots` into any `opsMinimalSafe`
nested `.ifOp` tree unconditionally preserves BIP-62 `MINIMALDATA`. -/
theorem spliceDeployTemplate_tree_minimalData
    (ops : List StackOp) (ctorArgs : Nat → PushVal) (codeSepVal : Int)
    (hOps : opsMinimalSafe ops = true)
    (hArgs : ∀ idx, pushValMinimalSafe (ctorArgs idx) = true)
    (hCs : pushValMinimalSafe (.bigint codeSepVal) = true) :
    checkMinimalDataBytes
      (spliceDeployTemplate (opsToDeployTemplateParts ops) ctorArgs (fun _ => codeSepVal)) = true := by
  rw [spliceDeployTemplate_tree_eq_directEmit]
  exact emitOps_minimalData _ (substituteDeployOps_minimalSafe ctorArgs codeSepVal hArgs hCs ops hOps)

/-- Assemble the final on-chain locking script returned by `RunarContract.getLockingScript()`
(`codeBytes` + optional `OP_RETURN <stateTail>`). -/
def assembleDeployedLockingScript (codeBytes : ByteArray) (stateTail? : Option ByteArray) : ByteArray :=
  match stateTail? with
  | none => codeBytes
  | some tail => codeBytes ++ ByteArray.mk #[0x6a] ++ tail

/-- **Wave 60 Theorem 3 (Unified Deployed `getLockingScript()` Capstone under Unified BSV Consensus VM, R6):**
Composes `CompileHexSafeComplete` (active R-095 pin patching + W3/`#180` gates + R-010 prologue)
with `assembleDeployedLockingScript` (post-Genesis `OP_RETURN <serializedState>`) directly into
`BsvConsensusLifting.runBsvConsensusBytes`:
- `checkMinimalDataBytes codeBytes.toList = true` (BIP-62 `MINIMALDATA`),
- `acceptAgreesClean` holds directly on the deployed locking script `assembleDeployedLockingScript codeBytes stateTail?`
  under `runBsvConsensusBytes` (post-Genesis `OP_RETURN`, numeric `MINIMALDATA`, `SIGHASH_FORKID`,
  `NULLFAIL`, `NULLDUMMY`, `CLEANSTACK`), AND
- invalid selectors are rejected cleanly on the deployed locking script! -/
theorem deployedLockingScript_complete_statefulDispatch_bsvConsensus_acceptAgreesClean_lowS
    (env : BsvConsensusEnv) (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (stateTail? : Option ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStatefulDispatch p = true)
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
      PinTopIsCodePartLen beforePin codePart sMid)
    (hClean : ∀ codeBytes, hexToBytes hex = some codeBytes →
      codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hAligned : ∀ codeBytes, hexToBytes hex = some codeBytes →
      BsvConsensusBytesAligned env codeBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) :
    ∃ codeBytes : ByteArray,
      hexToBytes hex = some codeBytes ∧
      checkMinimalDataBytes codeBytes.toList = true ∧
      let deployedBytes := assembleDeployedLockingScript codeBytes stateTail?
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (runBsvConsensusBytes env deployedBytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        runBsvConsensusBytes env deployedBytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          BsvConsensusBytesAligned env codeBytes { st with stack := .vBigint badSel :: st.stack } →
          scriptAcceptsClean
            (runBsvConsensusBytes env deployedBytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  obtain ⟨codeBytes, hHex, hMin, hAcc, hShape, hBadSel⟩ :=
    compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS p hex sel hSel Γ0 codePart sp
      initialAnf initialStack hCompileHex hVer hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  have hRunEq : runBsvConsensusBytes env (assembleDeployedLockingScript codeBytes stateTail?)
      { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
      Pipeline.Soundness.runParsedBytes codeBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } := by
    simpa [assembleDeployedLockingScript] using
      runBsvConsensusBytes_eq_runParsedBytes_of_aligned env codeBytes stateTail?
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
        hPG (hClean codeBytes hHex) (hAligned codeBytes hHex)
  refine ⟨codeBytes, hHex, hMin, ?_, ?_, ?_⟩
  · unfold acceptAgreesClean at hAcc ⊢
    rw [hRunEq]; exact hAcc
  · intro sF hOk
    rw [hRunEq] at hOk
    exact hShape sF hOk
  · intro badSel hBad st hBadAl
    have hBadEq : runBsvConsensusBytes env (assembleDeployedLockingScript codeBytes stateTail?)
        { st with stack := .vBigint badSel :: st.stack } =
        Pipeline.Soundness.runParsedBytes codeBytes
          { st with stack := .vBigint badSel :: st.stack } := by
      simpa [assembleDeployedLockingScript] using
        runBsvConsensusBytes_eq_runParsedBytes_of_aligned env codeBytes stateTail?
          { st with stack := .vBigint badSel :: st.stack }
          hPG (hClean codeBytes hHex) hBadAl
    rw [hBadEq]
    exact hBadSel badSel hBad st

/-! ## Part 2: Witness Wire-Format (`scriptSig`) ↔ `StackInv` & `ParamsSatisfyGates` (Deep P1 #3) -/

/-- Convert a `PushVal` into the runtime `Value` placed on the stack by `StackOp.push`. -/
def pushValToValue : PushVal → Value
  | .bigint n => .vBigint n
  | .bool b   => .vBool b
  | .bytes bs => .vBytes bs

/-- Initial `StackMap` layout built by `Stack.Lower` for a method's parameters (`params[0]` at
the bottom, `params[n-1]` at top of stack). -/
def initParamStackMap (params : List ANFParam) : Lower.StackMap :=
  (params.map (fun pr => some pr.name)).reverse

/-- Encode an SDK unlocking script (`RunarContract.buildUnlockingScript`) as push-only ops
followed by an optional method selector push. -/
def sdkUnlockingOps (args : List PushVal) (sel? : Option Nat) : List StackOp :=
  args.map StackOp.push ++
    match sel? with
    | none => []
    | some sel => [.push (.bigint (Int.ofNat sel))]

/-- Serialize an SDK unlocking script to raw Bitcoin Script wire bytes (`scriptSig`). -/
def encodeSdkUnlockingScript (args : List PushVal) (sel? : Option Nat) : ByteArray :=
  Emit.emitOps (sdkUnlockingOps args sel?)

/-- Every `pushValMinimalSafe` argument list (plus optional selector `≥ 0`) produces an
`opsMinimalSafe` unlocking script. -/
theorem sdkUnlockingOps_minimalSafe (args : List PushVal) (sel? : Option Nat)
    (hArgs : ∀ a ∈ args, pushValMinimalSafe a = true)
    (hSel : ∀ s, sel? = some s → pushValMinimalSafe (.bigint (Int.ofNat s)) = true) :
    opsMinimalSafe (sdkUnlockingOps args sel?) = true := by
  have hMap : ∀ (xs : List PushVal), (∀ a ∈ xs, pushValMinimalSafe a = true) →
      opsMinimalSafe (xs.map StackOp.push) = true := by
    intro xs hXs
    induction xs with
    | nil => rfl
    | cons x rest ih =>
        simp only [List.map_cons, opsMinimalSafe, Bool.and_eq_true]
        exact ⟨by rw [opMinimalSafe_push_eq]; exact hXs x (by simp),
               ih (fun a hA => hXs a (by simp [hA]))⟩
  have hApp : ∀ (xs ys : List StackOp),
      opsMinimalSafe xs = true → opsMinimalSafe ys = true → opsMinimalSafe (xs ++ ys) = true := by
    intro xs ys hX hY
    induction xs with
    | nil => simpa using hY
    | cons x rest ih =>
        simp only [List.cons_append, opsMinimalSafe, Bool.and_eq_true] at hX ⊢
        exact ⟨hX.1, ih hX.2⟩
  unfold sdkUnlockingOps
  apply hApp _ _ (hMap args hArgs)
  cases sel? with
  | none => rfl
  | some s =>
      simp only [opsMinimalSafe, Bool.and_true]
      rw [opMinimalSafe_push_eq]
      exact hSel s rfl

/-- **Wave 60 Theorem 4 (SDK Unlocking Script BIP-62 `MINIMALDATA` Theorem, Deep P1 #3):**
Any `pushValMinimalSafe` witness argument list emits a BIP-62 `MINIMALDATA`-compliant
`scriptSig` byte array. -/
theorem encodeSdkUnlockingScript_minimalData (args : List PushVal) (sel? : Option Nat)
    (hArgs : ∀ a ∈ args, pushValMinimalSafe a = true)
    (hSel : ∀ s, sel? = some s → pushValMinimalSafe (.bigint (Int.ofNat s)) = true) :
    checkMinimalDataBytes (encodeSdkUnlockingScript args sel?).toList = true := by
  unfold encodeSdkUnlockingScript
  exact emitOps_minimalData _ (sdkUnlockingOps_minimalSafe args sel? hArgs hSel)

/-- Executing a sequence of push ops `args.map StackOp.push` on any `StackState s` always
succeeds and prepends `(args.map pushValToValue).reverse` onto `s.stack` without touching
`s.altstack`, `s.outputs`, `s.props`, or `s.preimage`. -/
theorem runOps_pushList (args : List PushVal) (s : StackState) :
    runOps (args.map StackOp.push) s =
      .ok { s with stack := (args.map pushValToValue).reverse ++ s.stack } := by
  induction args generalizing s with
  | nil => simp [runOps]
  | cons a rest ih =>
      have hStep : stepNonIf (.push a) s = .ok (s.push (pushValToValue a)) := by
        cases a <;> rfl
      simp only [List.map_cons, runOps, hStep]
      rw [ih]
      simp [StackState.push, List.reverse_cons, List.append_assoc]

/-- **Wave 60 Theorem 5 (Unlocking Script Establishes `StackInv` + `ParamsSatisfyGates`, Deep P1 #3):**
When an SDK unlocking script supplies push arguments `args` matching `m.params` in order
(distinct parameter names, each argument satisfying `ParamSatisfiesGate p m param`), executing
`sdkUnlockingOps args none` from the empty initial stack `{ stack := [], altstack := [], ... }`
constructively establishes:
1. `StackInv (initParamStackMap m.params) initialAnf sUnlock`,
2. `ParamsSatisfyGates p m sUnlock`, AND
3. `sUnlock.altstack = []`! -/
theorem runUnlockingOps_establishes_stackInv_and_gates
    (p : ANFProgram) (m : ANFMethod) (args : List PushVal)
    (initProps : List (String × Value)) (s0 : StackState)
    (hEmpty : s0.stack = [] ∧ s0.altstack = [])
    (hLen : args.length = m.params.length)
    (hDistinct : (m.params.map (·.name)).Nodup)
    (hGateAll : ∀ i (hi : i < m.params.length),
      ParamSatisfiesGate p m (m.params[i]'hi) (pushValToValue (args[i]'(hLen ▸ hi)))) :
    let initialAnf : ANF.Eval.State :=
      { params := (m.params.zip args).map (fun (pr, pv) => (pr.name, pushValToValue pv)),
        props := initProps,
        txCtx := s0.preimage }
    ∃ sUnlock,
      runOps (sdkUnlockingOps args none) s0 = .ok sUnlock ∧
      sUnlock.altstack = [] ∧
      StackInv (initParamStackMap m.params) initialAnf sUnlock ∧
      ParamsSatisfyGates p m sUnlock := by
  let sUnlock : StackState := { s0 with stack := (args.map pushValToValue).reverse }
  have hRun : runOps (sdkUnlockingOps args none) s0 = .ok sUnlock := by
    simp only [sdkUnlockingOps, List.append_nil]
    rw [runOps_pushList, hEmpty.1, List.append_nil]
  have hAtIdx : ∀ i (hi : i < m.params.length),
      sUnlock.stack[m.params.length - 1 - i]? = some (pushValToValue (args[i]'(hLen ▸ hi))) := by
    intro i hi
    have hLenR : (args.map pushValToValue).reverse.length = m.params.length := by
      simp [hLen]
    have hLt : m.params.length - 1 - i < (args.map pushValToValue).reverse.length := by omega
    change ((args.map pushValToValue).reverse)[m.params.length - 1 - i]? = _
    rw [List.getElem?_eq_getElem hLt, List.getElem_reverse]
    simp only [List.length_map, hLen]
    have hIdx : m.params.length - 1 - (m.params.length - 1 - i) = i := by omega
    simp [hIdx]
  have hFindZip : ∀ (ps : List ANFParam) (vs : List PushVal),
      (hL : vs.length = ps.length) → (ps.map (·.name)).Nodup →
      ∀ i (hi : i < ps.length),
        (((ps.zip vs).map (fun (pr, pv) => (pr.name, pushValToValue pv))).find?
          (·.1 == (ps[i]'hi).name)).map Prod.snd = some (pushValToValue (vs[i]'(hL ▸ hi))) := by
    intro ps
    induction ps with
    | nil => intro _ _ _ _ hi; cases hi
    | cons pr rest ih =>
        intro vs hL hNd i hi
        cases vs with
        | nil => simp at hL
        | cons v vrest =>
            have hL' : vrest.length = rest.length := by simpa using hL
            simp only [List.map_cons, List.nodup_cons] at hNd
            cases i with
            | zero =>
                simp [List.zip_cons_cons]
            | succ k =>
                have hk : k < rest.length := by simpa using hi
                have hNe : pr.name ≠ (rest[k]'hk).name := by
                  intro hEq
                  apply hNd.1
                  rw [hEq]
                  exact List.mem_map_of_mem (List.getElem_mem hk)
                have hBeqF : (pr.name == (rest[k]'hk).name) = false := beq_false_of_ne hNe
                simp only [List.zip_cons_cons, List.map_cons, List.find?_cons, hBeqF, List.getElem_cons_succ]
                exact ih vrest hL' hNd.2 k hk
  refine ⟨sUnlock, hRun, hEmpty.2, ?_, ?_⟩
  · constructor
    · change (args.map pushValToValue).reverse.length = (initParamStackMap m.params).length
      unfold initParamStackMap
      simp [hLen]
    · intro j name hSm
      unfold initParamStackMap at hSm
      have hLtJ : j < m.params.length := by
        have := List.getElem?_eq_some_iff.mp hSm
        rcases this with ⟨hL, _⟩
        simpa using hL
      have hGetSm : ((m.params.map (fun pr => some pr.name)).reverse)[j]? =
          some (some (m.params[m.params.length - 1 - j]'(by omega)).name) := by
        have hLtR : j < (m.params.map (fun pr => some pr.name)).reverse.length := by simpa using hLtJ
        rw [List.getElem?_eq_getElem hLtR, List.getElem_reverse]
        simp
      rw [hGetSm] at hSm
      injection hSm with hSome
      injection hSome with hNm
      have hI : m.params.length - 1 - j < m.params.length := by omega
      have hStkJ : sUnlock.stack[j]? = some (pushValToValue (args[m.params.length - 1 - j]'(by omega))) := by
        have hEqJ : m.params.length - 1 - (m.params.length - 1 - j) = j := by omega
        simpa [hEqJ] using hAtIdx (m.params.length - 1 - j) hI
      rw [hStkJ]
      unfold ANF.Eval.State.resolveRef ANF.Eval.State.lookupBinding ANF.Eval.State.lookupParam
      dsimp only
      simp only [List.find?_nil, Option.map_none]
      rw [← hNm, hFindZip m.params args hLen hDistinct (m.params.length - 1 - j) hI]
      rfl
    · rfl
  · intro i hi
    exact ⟨pushValToValue (args[i]'(hLen ▸ hi)), hAtIdx i hi, hGateAll i hi⟩

/-- **Wave 60 Theorem 6 (Bitcoin Wire-Format Boolean Witness ↔ `ParamSatisfiesGate`, Deep P1 #3):**
Explicitly proves on raw Bitcoin Script wire bytes (`encodePushBool b`: `0x51` for `true`,
`0x00` for `false`) that parsing via `Script.Parse.parseScript` and executing via `Stack.Eval.runOps`
places `.vBigint 1` (for `true`) or `.vBigint 0` (for `false`) on top of the stack — BOTH of
which satisfy `ParamSatisfiesGate p m param` for any `.bool` parameter! -/
theorem unlockingScript_bool_wire_satisfies_gate
    (p : ANFProgram) (m : ANFMethod) (param : ANFParam) (b : Bool) (s : StackState)
    (hBool : param.type = .bool) :
    ∃ v,
      Pipeline.Soundness.runParsedBytes (Emit.encodePushBool b) s =
        .ok { s with stack := v :: s.stack } ∧
      ParamSatisfiesGate p m param v := by
  cases b with
  | false =>
      refine ⟨.vBigint 0, ?_, ?_⟩
      · have hP : Parse.parseScript (Emit.encodePushBool false) = .ok [.push (.bigint 0)] := by
          unfold Parse.parseScript Emit.encodePushBool
          rw [Parse.ByteArray.toList_eq_data_toList]
          rfl
        unfold Pipeline.Soundness.runParsedBytes
        rw [hP]
        simp [runOps, stepNonIf, StackState.push]
      · simp [ParamSatisfiesGate, hBool]; intro h; cases h
  | true =>
      refine ⟨.vBigint 1, ?_, ?_⟩
      · have hP : Parse.parseScript (Emit.encodePushBool true) = .ok [.push (.bigint 1)] := by
          unfold Parse.parseScript Emit.encodePushBool
          rw [Parse.ByteArray.toList_eq_data_toList]
          rfl
        unfold Pipeline.Soundness.runParsedBytes
        rw [hP]
        simp [runOps, stepNonIf, StackState.push]
      · simp [ParamSatisfiesGate, hBool]; intro h; cases h

/-! ## Part 3: Constructive Discharge of `PinTopIsCodePartLen` (`hPinTop`) from Emitted `_codePart` Auth Prefix (`R3`) -/

/-- The flat header prefix emitted by `Lower.emitCodePartAuthentication` before `bringToTop`
and `OP_SIZE` (`Lower.lean:2098-2101`). -/
def emittedAuthHeaderFlat : List StackOp :=
  [.dup, .push (.bigint 104), .opcode "OP_SPLIT", .nip,
   .opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]
  ++ Lower.varintStripOps

/-- The structured `.ifOp` form of `emittedAuthHeaderFlat` produced by `structureFlatIfs`. -/
def structuredVarintStripOps : List StackOp :=
  let dropMore (n : Int) : List StackOp := [.push (.bigint n), .opcode "OP_SPLIT", .nip]
  [.push (.bigint 1), .opcode "OP_SPLIT", .swap,
   .push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM",
   .dup, .push (.bigint 253), .opcode "OP_LESSTHAN",
   .ifOp [.drop]
     (some [.dup, .push (.bigint 254), .opcode "OP_NUMEQUAL",
            .ifOp (.drop :: dropMore 4)
              (some [.dup, .push (.bigint 255), .opcode "OP_NUMEQUAL",
                     .ifOp (.drop :: dropMore 8)
                       (some (.drop :: dropMore 2))])])]

def structuredAuthHeaderOps : List StackOp :=
  [.dup, .push (.bigint 104), .opcode "OP_SPLIT", .nip,
   .opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop]
  ++ structuredVarintStripOps

/-- **Wave 60 Theorem 7 (Exact Compiler Match for `_codePart` Auth Header, Audit Finding R3):**
Proves `structureFlatIfs emittedAuthHeaderFlat = some structuredAuthHeaderOps` — tying
`structuredAuthHeaderOps` directly to `Lower.emitCodePartAuthentication`'s actual emitted ops! -/
theorem authHeaderOps_structured_eq :
    structureFlatIfs emittedAuthHeaderFlat = some structuredAuthHeaderOps := by
  simp [structureFlatIfs, structureFlatIfsAux, stackOpsNodeCount,
    emittedAuthHeaderFlat, Lower.varintStripOps,
    structuredAuthHeaderOps, structuredVarintStripOps, String.reduceBEq]

private theorem runOps_structuredVarintStripOps_preserves_tail
    (top : Value) (tail : List Value) (s s' : StackState)
    (hStk : s.stack = top :: tail)
    (hOk : runOps structuredVarintStripOps s = .ok s') :
    ∃ v, s'.stack = v :: tail := by
  cases s with
  | mk stk alt out pr pre =>
      simp only at hStk; subst hStk
      unfold structuredVarintStripOps at hOk
      simp only [runOps, stepNonIf, StackState.push] at hOk
      cases hSp : runOpcode "OP_SPLIT" { stack := .vBigint 1 :: top :: tail, altstack := alt, outputs := out, props := pr, preimage := pre } with
      | error _ => rw [hSp] at hOk; cases hOk
      | ok s1 =>
          rw [hSp] at hOk
          unfold runOpcode at hSp
          have hNat1 : asNonNegativeNatNum? (.vBigint 1) = some 1 := rfl
          simp only [popN, StackState.pop?, hNat1] at hSp
          cases hA : asBytesNum? top with
          | none => simp [hA] at hSp
          | some bs =>
              simp only [hA] at hSp
              by_cases hLt : bs.size < 1
              · simp [hLt] at hSp
              · simp only [hLt, ↓reduceIte, Except.ok.injEq] at hSp
                rw [← hSp] at hOk
                let restV : Value := .vBytes (bs.extract 1 bs.size)
                let fbInt : Int := decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00])
                simp only [applySwap, applyDup, StackState.push, StackState.pop?,
                  runOpcode, popN, liftBytesBin, liftIntBinNum, asBytesNum?, asBytes?, asNum?, asInt?, asBool?] at hOk
                by_cases hLt253 : fbInt < 253
                · have hLt253' : decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00]) < 253 := hLt253
                  simp only [hLt253', decide_true, applyDrop] at hOk
                  injection hOk with hEq; exact ⟨restV, by rw [← hEq]⟩
                · have hLt253' : ¬ decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00]) < 253 := hLt253
                  simp only [hLt253', decide_false] at hOk
                  by_cases hEq254 : fbInt = 254
                  · have hEq254' : decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00]) = 254 := hEq254
                    have hNat4 : asNonNegativeNatNum? (.vBigint 4) = some 4 := rfl
                    simp only [hEq254', decide_true, applyDrop, hNat4] at hOk
                    by_cases hG : (bs.extract 1 bs.size).size < 4
                    · simp only [hG, ↓reduceIte] at hOk; cases hOk
                    · simp only [hG, ↓reduceIte, applyNip, Except.ok.injEq] at hOk
                      exact ⟨_, by rw [← hOk]⟩
                  · have hEq254' : ¬ decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00]) = 254 := hEq254
                    simp only [hEq254', decide_false] at hOk
                    by_cases hEq255 : fbInt = 255
                    · have hEq255' : decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00]) = 255 := hEq255
                      have hNat8 : asNonNegativeNatNum? (.vBigint 8) = some 8 := rfl
                      simp only [hEq255', decide_true, applyDrop, hNat8] at hOk
                      by_cases hG : (bs.extract 1 bs.size).size < 8
                      · simp only [hG, ↓reduceIte] at hOk; cases hOk
                      · simp only [hG, ↓reduceIte, applyNip, Except.ok.injEq] at hOk
                        exact ⟨_, by rw [← hOk]⟩
                    · have hEq255' : ¬ decodeMinimalLE (bs.extract 0 1 ++ ByteArray.mk #[0x00]) = 255 := hEq255
                      have hNat2 : asNonNegativeNatNum? (.vBigint 2) = some 2 := rfl
                      simp only [hEq255', decide_false, applyDrop, hNat2] at hOk
                      by_cases hG : (bs.extract 1 bs.size).size < 2
                      · simp only [hG, ↓reduceIte] at hOk; cases hOk
                      · simp only [hG, ↓reduceIte, applyNip, Except.ok.injEq] at hOk
                        exact ⟨_, by rw [← hOk]⟩

/-- **Wave 60 Theorem 8 (`structuredAuthHeaderOps` Frame Preservation, Audit Finding R3):**
Executing the compiler's actual `_codePart` authentication header prefix on ANY `sMid`
succeeds ONLY by pushing a single derived value (`scriptCode`) onto `sMid.stack`, leaving every
deeper slot (including `_codePart` at depth `d`) completely untouched at depth `d + 1`! -/
theorem runOps_structuredAuthHeaderOps_preserves_tail (sMid s1 : StackState)
    (hOk : runOps structuredAuthHeaderOps sMid = .ok s1) :
    ∃ sc, s1.stack = sc :: sMid.stack := by
  unfold structuredAuthHeaderOps at hOk
  rw [Stack.Eval.runOps_append] at hOk
  cases hPre : runOps [.dup, .push (.bigint 104), .opcode "OP_SPLIT", .nip,
      .opcode "OP_SIZE", .push (.bigint 52), .opcode "OP_SUB", .opcode "OP_SPLIT", .drop] sMid with
  | error _ => rw [hPre] at hOk; cases hOk
  | ok sHdr =>
      rw [hPre] at hOk
      cases sMid with
      | mk stk alt out pr pre =>
          cases stk with
          | nil => simp [runOps, stepNonIf, applyDup] at hPre
          | cons top rest =>
              simp only [runOps, stepNonIf, applyDup, StackState.push] at hPre
              cases hS1 : runOpcode "OP_SPLIT" { stack := .vBigint 104 :: top :: top :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } with
              | error _ => rw [hS1] at hPre; cases hPre
              | ok st1 =>
                  rw [hS1] at hPre
                  unfold runOpcode at hS1
                  have hNat104 : asNonNegativeNatNum? (.vBigint 104) = some 104 := rfl
                  simp only [popN, StackState.pop?, hNat104] at hS1
                  cases hA1 : asBytesNum? top with
                  | none => simp [hA1] at hS1
                  | some bs1 =>
                      simp only [hA1] at hS1
                      by_cases hLt1 : bs1.size < 104
                      · simp [hLt1] at hS1
                      · simp only [hLt1, ↓reduceIte, Except.ok.injEq] at hS1
                        rw [← hS1] at hPre
                        simp only [applyNip, StackState.push, runOpcode, popN, StackState.pop?,
                          liftIntBinNum, asBytesNum?, asBytes?, asNum?, asInt?] at hPre
                        split at hPre
                        · cases hPre
                        · rename_i s2 heq
                          split at heq
                          · split at heq
                            · cases heq
                            · injection heq with hEq2
                              rw [← hEq2] at hPre
                              simp only [applyDrop, Except.ok.injEq] at hPre
                              dsimp only at hOk
                              exact runOps_structuredVarintStripOps_preserves_tail _ (top :: rest) sHdr s1 (by rw [← hPre]) hOk
                          · cases heq

/-- Copy the stack element at depth `d` to the top of stack (`Lower.bringToTop ... false`). -/
def pickAtDepthOp : Nat → StackOp
  | 0 => .dup
  | 1 => .over
  | d => .pick d

theorem runOps_pickAtDepthOp_eq (d : Nat) (v : Value) (s : StackState)
    (hAt : s.stack[d]? = some v) :
    runOps [pickAtDepthOp d] s = .ok { s with stack := v :: s.stack } := by
  cases s with
  | mk stk alt out pr pre =>
      simp only at hAt
      cases d with
      | zero =>
          cases stk with
          | nil => simp at hAt
          | cons a rest =>
              simp only [List.getElem?_cons_zero, Option.some.injEq] at hAt; subst hAt
              simp [pickAtDepthOp, runOps, stepNonIf, applyDup, StackState.push]
      | succ k =>
          cases k with
          | zero =>
              cases stk with
              | nil => simp at hAt
              | cons a rest =>
                  cases rest with
                  | nil => simp at hAt
                  | cons b tail =>
                      simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hAt; subst hAt
                      simp [pickAtDepthOp, runOps, stepNonIf, applyOver]
          | succ m =>
              have hLt : m + 2 < stk.length := (List.getElem?_eq_some_iff.mp hAt).1
              have hNotGe : ¬ (m + 2 ≥ stk.length) := by omega
              have hGetBang : stk[m + 2]! = v := by
                rw [getElem!_pos stk (m + 2) hLt]
                exact (List.getElem?_eq_some_iff.mp hAt).2
              simp [pickAtDepthOp, runOps, stepNonIf, applyPick, StackState.push, hNotGe, hGetBang]

/-- **Wave 60 Theorem 9 (Constructive Derivation of `PinTopIsCodePartLen` from Emitted `_codePart` Auth Prefix, Audit Finding R3):**
Whenever `_codePart` (`codePart : ByteArray`) sits at depth `d` in `sMid.stack`, the compiler's
actual `_codePart` authentication prefix `structuredAuthHeaderOps ++ [pickAtDepthOp (d + 1), .opcode "OP_SIZE"]`
**CONSTRUCTIVELY satisfies `PinTopIsCodePartLen`** — discharging `hPinTop` as a kernel-proved
theorem with ZERO axioms! -/
theorem emittedCodePartAuthPrefix_derives_pinTop
    (d : Nat) (codePart : ByteArray) (sMid : StackState)
    (hCodeAt : sMid.stack[d]? = some (.vBytes codePart)) :
    PinTopIsCodePartLen
      (structuredAuthHeaderOps ++ [pickAtDepthOp (d + 1), .opcode "OP_SIZE"])
      codePart sMid := by
  have hApp : structuredAuthHeaderOps ++ [pickAtDepthOp (d + 1), .opcode "OP_SIZE"] =
      (structuredAuthHeaderOps ++ [pickAtDepthOp (d + 1)]) ++ [.opcode "OP_SIZE"] := by
    simp [List.append_assoc]
  rw [hApp]
  apply pinTopIsCodePartLen_of_opSize
  intro sPre hOk
  rw [Stack.Eval.runOps_append] at hOk
  cases hHdr : runOps structuredAuthHeaderOps sMid with
  | error _ => rw [hHdr] at hOk; cases hOk
  | ok s1 =>
      rw [hHdr] at hOk; dsimp only at hOk
      obtain ⟨sc, hS1Stk⟩ := runOps_structuredAuthHeaderOps_preserves_tail sMid s1 hHdr
      have hAt1 : s1.stack[d + 1]? = some (.vBytes codePart) := by
        rw [hS1Stk, List.getElem?_cons_succ]; exact hCodeAt
      rw [runOps_pickAtDepthOp_eq (d + 1) (.vBytes codePart) s1 hAt1] at hOk
      injection hOk with hEq
      exact ⟨s1.stack, by rw [← hEq]⟩

/-! ## Part 4: Anti-Vacuity Concrete `#guard` Witnesses -/

private def sampleDeployTree : List StackOp :=
  [ .pushCodesepIndex,
    .opcode "OP_DROP",
    .ifOp
      [ .placeholder 0 "pubKeyHash", .opcode "OP_EQUALVERIFY", .opcode "OP_CHECKSIG" ]
      (some [ .placeholder 1 "timeout", .opcode "OP_CHECKLOCKTIMEVERIFY", .opcode "OP_DROP", .push (.bool true) ]) ]

private def sampleCtorArgs : Nat → PushVal
  | 0 => .bytes (ByteArray.mk (Array.replicate 20 0xcd))
  | _ => .bigint 850000

#guard spliceDeployTemplate (opsToDeployTemplateParts sampleDeployTree) sampleCtorArgs (fun _ => 12) ==
  (Emit.emitOps (substituteDeployOps sampleCtorArgs 12 sampleDeployTree)).toList
#guard checkMinimalDataBytes (spliceDeployTemplate (opsToDeployTemplateParts sampleDeployTree) sampleCtorArgs (fun _ => 12)) == true
#guard checkMinimalDataBytes (encodeSdkUnlockingScript [.bytes (ByteArray.mk (Array.replicate 33 0x02)), .bigint 42, .bool true] (some 0)).toList == true

/-! ## Part 5: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms spliceDeployTemplate_tree_eq_directEmit
#audit_axioms spliceDeployTemplate_tree_minimalData
#audit_axioms deployedLockingScript_complete_statefulDispatch_bsvConsensus_acceptAgreesClean_lowS
#audit_axioms encodeSdkUnlockingScript_minimalData
#audit_axioms runUnlockingOps_establishes_stackInv_and_gates
#audit_axioms unlockingScript_bool_wire_satisfies_gate
#audit_axioms authHeaderOps_structured_eq
#audit_axioms runOps_structuredAuthHeaderOps_preserves_tail
#audit_axioms emittedCodePartAuthPrefix_derives_pinTop

/-! ## Part 6 (Wave 70): Per-Slot `codeSepVals` Splicing & Exact `packages/runar-sdk` `getLockingScript()` Proof

Closes the final two external audit findings on deployment-time script assembly:

1. **Per-Slot `codeSepVals : Nat → Int` Tree Splicing (`spliceDeployTemplate_tree_eq_directEmit_perSlot`):**
   Generalizes Wave 60's constant-value splicing theorem to arbitrary per-site `OP_CODESEPARATOR`
   indices (`siteIdx` threaded left-to-right through nested `.ifOp` trees, matching multi-method
   contracts where each public method carries its own distinct adjusted `codeSepIndex`).

2. **Exact Byte-for-Byte Lean Model of `packages/runar-sdk` `getLockingScript()`:**
   Models `packages/runar-sdk/src/contract.ts:232-267,2635-2882` and
   `packages/runar-sdk/src/ordinals/envelope.ts:22-90` verbatim:
   - `sdkEncodePushData` & `sdkBuildInscriptionEnvelope` (`00 63 03 6f7264 51 <ct> 00 <data> 68`)
   - `sdkResolveCodeSepSlotValues` (left-to-right cumulative shift across constructor + earlier codeSep slots)
   - `sdkAdjustCodeSepOffset` (exact post-splice byte offset adjustment)
   - `sdkApplySubstitutions` (descending-offset 1-byte `OP_0` replacement)
   - `sdkPatchCodePartLenSlots` (in-place 4-byte LE replacement at `04 <4 bytes> 81 9c 69`)
   - `sdkBuildCodeScript`, `sdkGetCodePart`, and `sdkGetLockingScript`

3. **Zero-Axiom End-to-End Theorems on the Exact SDK Output:**
   - `sdkBuildInscriptionEnvelope_cleanForOpReturn` & `runBsvConsensusBytes_append_sdkInscriptionEnvelope`:
     proves (with **zero** `hParse` assumption!) that appending ANY `< 2^32`-byte 1sat ordinals
     inscription envelope + optional `OP_RETURN <stateTail>` is an exact no-op under `runBsvConsensusBytes`.
   - `sdkPatchCodePartLenSlots_preserves_size`: proves every 4-byte in-place patch preserves exact script length.
   - `sdkApplySubstitutions_desc_preserves_offset`: proves descending-offset substitution shifts every
     untouched byte at `baseOffset` by `∑_{off < baseOffset} (enc.size - 1)` (exact `sdkAdjustCodeSepOffset` soundness).
   - `sdkGetLockingScript_bsvConsensus_capstone`: executes the EXACT `deployedBytes` returned by
     `sdkGetLockingScript` under `runBsvConsensusBytes env deployedBytes` where
     `env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags` is built
     directly from `deployedBytes`, proving `splitTopLevelOpReturn` state recovery, `acceptAgreesClean`,
     clean-stack shape, and invalid-selector rejection! -/

/-! ### 6.1 Per-Slot `codeSepVals : Nat → Int` Tree Splicing -/

mutual

/-- Partition any `StackOp` into `DeployTemplatePart`s assigning sequential `siteIdx` to each
`.pushCodesepIndex` occurrence left-to-right across arbitrary nested `.ifOp` trees. -/
def opToDeployTemplatePartsIndexed (siteIdx : Nat) : StackOp → List DeployTemplatePart × Nat
  | .placeholder idx name => ([.ctorSlot idx name], siteIdx)
  | .pushCodesepIndex => ([.codeSepSlot siteIdx], siteIdx + 1)
  | .ifOp thn els =>
      let (thnParts, idx1) := opsToDeployTemplatePartsIndexed siteIdx thn
      match els with
      | none => ([.literal [0x63]] ++ thnParts ++ [.literal [0x68]], idx1)
      | some [] => ([.literal [0x63]] ++ thnParts ++ [.literal [0x68]], idx1)
      | some elsB =>
          let (elsParts, idx2) := opsToDeployTemplatePartsIndexed idx1 elsB
          ([.literal [0x63]] ++ thnParts ++ (.literal [0x67] :: elsParts) ++ [.literal [0x68]], idx2)
  | op => ([.literal (Emit.emitStackOp op).toList], siteIdx)

def opsToDeployTemplatePartsIndexed (siteIdx : Nat) : List StackOp → List DeployTemplatePart × Nat
  | [] => ([], siteIdx)
  | op :: rest =>
      let (p1, idx1) := opToDeployTemplatePartsIndexed siteIdx op
      let (p2, idx2) := opsToDeployTemplatePartsIndexed idx1 rest
      (p1 ++ p2, idx2)

end

mutual

/-- Substitute constructor slots and per-site `OP_CODESEPARATOR` index slots left-to-right. -/
def substituteDeployOpIndexed (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (siteIdx : Nat) :
    StackOp → StackOp × Nat
  | .placeholder idx _ => (.push (ctorArgs idx), siteIdx)
  | .pushCodesepIndex => (.push (.bigint (codeSepVals siteIdx)), siteIdx + 1)
  | .ifOp thn els =>
      let (thn', idx1) := substituteDeployOpsIndexed ctorArgs codeSepVals siteIdx thn
      match els with
      | none => (.ifOp thn' none, idx1)
      | some [] => (.ifOp thn' (some []), idx1)
      | some elsB =>
          let (els', idx2) := substituteDeployOpsIndexed ctorArgs codeSepVals idx1 elsB
          (.ifOp thn' (some els'), idx2)
  | op => (op, siteIdx)

def substituteDeployOpsIndexed (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (siteIdx : Nat) :
    List StackOp → List StackOp × Nat
  | [] => ([], siteIdx)
  | op :: rest =>
      let (op', idx1) := substituteDeployOpIndexed ctorArgs codeSepVals siteIdx op
      let (rest', idx2) := substituteDeployOpsIndexed ctorArgs codeSepVals idx1 rest
      (op' :: rest', idx2)

end

mutual

theorem spliceDeployTemplate_op_eq_directEmit_perSlot
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (siteIdx : Nat) :
    (op : StackOp) →
    (opToDeployTemplatePartsIndexed siteIdx op).2 =
      (substituteDeployOpIndexed ctorArgs codeSepVals siteIdx op).2 ∧
    spliceDeployTemplate (opToDeployTemplatePartsIndexed siteIdx op).1 ctorArgs codeSepVals =
      (Emit.emitStackOp (substituteDeployOpIndexed ctorArgs codeSepVals siteIdx op).1).toList
  | .placeholder idx name => by
      simp [opToDeployTemplatePartsIndexed, substituteDeployOpIndexed, spliceDeployTemplate, Emit.emitStackOp]
  | .pushCodesepIndex => by
      simp [opToDeployTemplatePartsIndexed, substituteDeployOpIndexed, spliceDeployTemplate,
        Emit.emitStackOp, Emit.encodePushVal]
  | .ifOp thn none => by
      have ih := spliceDeployTemplate_tree_eq_directEmit_perSlot ctorArgs codeSepVals siteIdx thn
      refine ⟨ih.1, ?_⟩
      simp only [opToDeployTemplatePartsIndexed, substituteDeployOpIndexed, Emit.emitStackOp]
      rw [spliceDeployTemplate_append, spliceDeployTemplate_append]
      rw [Parse.ByteArray.toList_append, Parse.ByteArray.toList_append, ih.2]
      simp [spliceDeployTemplate, Parse.ByteArray.toList_eq_data_toList]
  | .ifOp thn (some []) => by
      have ih := spliceDeployTemplate_tree_eq_directEmit_perSlot ctorArgs codeSepVals siteIdx thn
      refine ⟨ih.1, ?_⟩
      simp only [opToDeployTemplatePartsIndexed, substituteDeployOpIndexed, Emit.emitStackOp]
      rw [spliceDeployTemplate_append, spliceDeployTemplate_append]
      rw [Parse.ByteArray.toList_append, Parse.ByteArray.toList_append, ih.2]
      simp [spliceDeployTemplate, Parse.ByteArray.toList_eq_data_toList]
  | .ifOp thn (some (e :: es)) => by
      have ihT := spliceDeployTemplate_tree_eq_directEmit_perSlot ctorArgs codeSepVals siteIdx thn
      have ihE := spliceDeployTemplate_tree_eq_directEmit_perSlot ctorArgs codeSepVals
        (opsToDeployTemplatePartsIndexed siteIdx thn).2 (e :: es)
      have hSubNonEmpty : ∃ x xs,
          (substituteDeployOpsIndexed ctorArgs codeSepVals
            (substituteDeployOpsIndexed ctorArgs codeSepVals siteIdx thn).2 (e :: es)).1 = x :: xs :=
        ⟨_, _, rfl⟩
      rcases hSubNonEmpty with ⟨x, xs, hXEq⟩
      refine ⟨by simp only [opToDeployTemplatePartsIndexed, substituteDeployOpIndexed, ← ihT.1, ihE.1], ?_⟩
      simp only [opToDeployTemplatePartsIndexed, substituteDeployOpIndexed]
      rw [hXEq]
      simp only [Emit.emitStackOp]
      rw [spliceDeployTemplate_append, spliceDeployTemplate_append, spliceDeployTemplate_append]
      rw [Parse.ByteArray.toList_append, Parse.ByteArray.toList_append,
        Parse.ByteArray.toList_append, Parse.ByteArray.toList_append]
      have hCons : spliceDeployTemplate
          (.literal [0x67] :: (opsToDeployTemplatePartsIndexed (opsToDeployTemplatePartsIndexed siteIdx thn).2 (e :: es)).1)
          ctorArgs codeSepVals =
          [0x67] ++ spliceDeployTemplate
            (opsToDeployTemplatePartsIndexed (opsToDeployTemplatePartsIndexed siteIdx thn).2 (e :: es)).1
            ctorArgs codeSepVals := by
        simp [spliceDeployTemplate]
      rw [hCons, ihT.2, ihE.2, ihT.1, hXEq]
      simp [spliceDeployTemplate, Parse.ByteArray.toList_eq_data_toList]
  | .push _ | .dup | .swap | .roll _ | .pick _ | .pickStruct _ | .drop | .nip | .over | .rot | .tuck
    | .opcode _ | .rawBytes _ => by
      simp [opToDeployTemplatePartsIndexed, substituteDeployOpIndexed, spliceDeployTemplate]

/-- **Wave 70 Theorem 1 (Per-Slot `codeSepVals` Tree Splicing Equivalence):**
For ANY nested `.ifOp` tree `ops`, ANY constructor args `ctorArgs`, and ANY per-site
`codeSepVals : Nat → Int`, left-to-right indexed splicing matches direct emission of
`substituteDeployOpsIndexed ctorArgs codeSepVals siteIdx ops` byte-for-byte! -/
theorem spliceDeployTemplate_tree_eq_directEmit_perSlot
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (siteIdx : Nat) :
    (ops : List StackOp) →
    (opsToDeployTemplatePartsIndexed siteIdx ops).2 =
      (substituteDeployOpsIndexed ctorArgs codeSepVals siteIdx ops).2 ∧
    spliceDeployTemplate (opsToDeployTemplatePartsIndexed siteIdx ops).1 ctorArgs codeSepVals =
      (Emit.emitOps (substituteDeployOpsIndexed ctorArgs codeSepVals siteIdx ops).1).toList
  | [] => by
      simp [opsToDeployTemplatePartsIndexed, substituteDeployOpsIndexed, spliceDeployTemplate,
        Emit.emitOps, Parse.ByteArray.toList_eq_data_toList]
  | op :: rest => by
      have ihOp := spliceDeployTemplate_op_eq_directEmit_perSlot ctorArgs codeSepVals siteIdx op
      have ihRest := spliceDeployTemplate_tree_eq_directEmit_perSlot ctorArgs codeSepVals
        (opToDeployTemplatePartsIndexed siteIdx op).2 rest
      refine ⟨by simp only [opsToDeployTemplatePartsIndexed, substituteDeployOpsIndexed, ← ihOp.1, ihRest.1], ?_⟩
      simp only [opsToDeployTemplatePartsIndexed, substituteDeployOpsIndexed]
      rw [spliceDeployTemplate_append, emitOps_cons_toList_deploy, ihOp.2, ihRest.2, ihOp.1]

end

mutual

theorem substituteDeployOpIndexed_minimalSafe
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (siteIdx : Nat)
    (hArgs : ∀ idx, pushValMinimalSafe (ctorArgs idx) = true)
    (hCs : ∀ k, pushValMinimalSafe (.bigint (codeSepVals k)) = true) :
    (op : StackOp) → opMinimalSafe op = true →
    opMinimalSafe (substituteDeployOpIndexed ctorArgs codeSepVals siteIdx op).1 = true
  | .placeholder idx _, _ => by
      change opMinimalSafe (.push (ctorArgs idx)) = true
      rw [opMinimalSafe_push_eq]; exact hArgs idx
  | .pushCodesepIndex, _ => by
      change opMinimalSafe (.push (.bigint (codeSepVals siteIdx))) = true
      rw [opMinimalSafe_push_eq]; exact hCs siteIdx
  | .ifOp thn none, hOp => by
      simp only [opMinimalSafe] at hOp
      simp only [substituteDeployOpIndexed, opMinimalSafe]
      exact substituteDeployOpsIndexed_minimalSafe ctorArgs codeSepVals siteIdx hArgs hCs thn hOp
  | .ifOp thn (some []), hOp => by
      simp only [opMinimalSafe, opsMinimalSafe, Bool.and_true] at hOp
      simp only [substituteDeployOpIndexed, opMinimalSafe, opsMinimalSafe, Bool.and_true]
      exact substituteDeployOpsIndexed_minimalSafe ctorArgs codeSepVals siteIdx hArgs hCs thn hOp
  | .ifOp thn (some (e :: es)), hOp => by
      simp only [opMinimalSafe, Bool.and_eq_true] at hOp
      simp only [substituteDeployOpIndexed, opMinimalSafe, Bool.and_eq_true]
      exact ⟨substituteDeployOpsIndexed_minimalSafe ctorArgs codeSepVals siteIdx hArgs hCs thn hOp.1,
        substituteDeployOpsIndexed_minimalSafe ctorArgs codeSepVals
          (substituteDeployOpsIndexed ctorArgs codeSepVals siteIdx thn).2 hArgs hCs (e :: es) hOp.2⟩
  | .push _, hOp | .dup, hOp | .swap, hOp | .roll _, hOp | .pick _, hOp | .pickStruct _, hOp
    | .drop, hOp | .nip, hOp | .over, hOp | .rot, hOp | .tuck, hOp
    | .opcode _, hOp | .rawBytes _, hOp => by
      simpa [substituteDeployOpIndexed] using hOp

theorem substituteDeployOpsIndexed_minimalSafe
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (siteIdx : Nat)
    (hArgs : ∀ idx, pushValMinimalSafe (ctorArgs idx) = true)
    (hCs : ∀ k, pushValMinimalSafe (.bigint (codeSepVals k)) = true) :
    (ops : List StackOp) → opsMinimalSafe ops = true →
    opsMinimalSafe (substituteDeployOpsIndexed ctorArgs codeSepVals siteIdx ops).1 = true
  | [], _ => rfl
  | op :: rest, hOps => by
      simp only [opsMinimalSafe, Bool.and_eq_true] at hOps
      simp only [substituteDeployOpsIndexed, opsMinimalSafe, Bool.and_eq_true]
      exact ⟨substituteDeployOpIndexed_minimalSafe ctorArgs codeSepVals siteIdx hArgs hCs op hOps.1,
        substituteDeployOpsIndexed_minimalSafe ctorArgs codeSepVals
          (substituteDeployOpIndexed ctorArgs codeSepVals siteIdx op).2 hArgs hCs rest hOps.2⟩

end

/-- **Wave 70 Theorem 2 (Per-Slot `codeSepVals` BIP-62 `MINIMALDATA` Preservation):** -/
theorem spliceDeployTemplate_tree_minimalData_perSlot
    (ops : List StackOp) (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (siteIdx : Nat)
    (hOps : opsMinimalSafe ops = true)
    (hArgs : ∀ idx, pushValMinimalSafe (ctorArgs idx) = true)
    (hCs : ∀ k, pushValMinimalSafe (.bigint (codeSepVals k)) = true) :
    checkMinimalDataBytes
      (spliceDeployTemplate (opsToDeployTemplatePartsIndexed siteIdx ops).1 ctorArgs codeSepVals) = true := by
  rw [(spliceDeployTemplate_tree_eq_directEmit_perSlot ctorArgs codeSepVals siteIdx ops).2]
  exact emitOps_minimalData _ (substituteDeployOpsIndexed_minimalSafe ctorArgs codeSepVals siteIdx hArgs hCs ops hOps)

/-! ### 6.2 Exact Lean Model of `packages/runar-sdk` `getLockingScript()` -/

/-- Exact mirror of `ConstructorSlot` in `packages/runar-sdk`. -/
structure SdkConstructorSlot where
  paramIndex : Nat
  byteOffset : Nat
  deriving DecidableEq, Repr

/-- Exact mirror of `CodeSepIndexSlot` in `packages/runar-sdk`. -/
structure SdkCodeSepIndexSlot where
  byteOffset : Nat
  codeSepIndex : Nat
  deriving DecidableEq, Repr

/-- Exact mirror of `CodePartLenSlot` in `packages/runar-sdk`. -/
structure SdkCodePartLenSlot where
  byteOffset : Nat
  deriving DecidableEq, Repr

/-- Exact mirror of `Inscription` in `packages/runar-sdk/src/ordinals/types.ts` (UTF-8 `contentType` + raw `data`). -/
structure SdkInscription where
  contentType : ByteArray
  data : ByteArray
  deriving DecidableEq

/-- Exact mirror of the script-assembly fields of `RunarArtifact` in `packages/runar-sdk`. -/
structure SdkArtifact where
  templateBytes : ByteArray
  constructorSlots : List SdkConstructorSlot := []
  codeSepIndexSlots : List SdkCodeSepIndexSlot := []
  codePartLenSlots : List SdkCodePartLenSlot := []
  deriving DecidableEq

/-- Exact mirror of `encodePushData` in `packages/runar-sdk/src/ordinals/envelope.ts:22-40`. -/
def sdkEncodePushData (data : ByteArray) : ByteArray :=
  let len := data.size
  if len == 0 then
    ByteArray.mk #[0x00]
  else if len ≤ 75 then
    ByteArray.mk #[UInt8.ofNat len] ++ data
  else if len ≤ 0xff then
    ByteArray.mk #[0x4c, UInt8.ofNat len] ++ data
  else if len ≤ 0xffff then
    ByteArray.mk #[0x4d, UInt8.ofNat (len % 256), UInt8.ofNat ((len / 256) % 256)] ++ data
  else
    ByteArray.mk #[
      0x4e,
      UInt8.ofNat (len % 256),
      UInt8.ofNat ((len / 256) % 256),
      UInt8.ofNat ((len / 65536) % 256),
      UInt8.ofNat ((len / 16777216) % 256)
    ] ++ data

/-- Exact mirror of `buildInscriptionEnvelope` in `packages/runar-sdk/src/ordinals/envelope.ts:72-90`:
`OP_FALSE (00) OP_IF (63) PUSH("ord") (03 6f7264) OP_1 (51) PUSH(ct) OP_0 (00) PUSH(data) OP_ENDIF (68)`. -/
def sdkBuildInscriptionEnvelope (ins : SdkInscription) : ByteArray :=
  ByteArray.mk #[0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51] ++
  sdkEncodePushData ins.contentType ++
  ByteArray.mk #[0x00] ++
  sdkEncodePushData ins.data ++
  ByteArray.mk #[0x68]

/-- Total insertion sort on a list by an arbitrary `Nat` key (ascending). -/
def insertByAsc {α : Type} (key : α → Nat) (x : α) : List α → List α
  | [] => [x]
  | y :: ys => if key x ≤ key y then x :: y :: ys else y :: insertByAsc key x ys

def sortByAsc {α : Type} (key : α → Nat) : List α → List α
  | [] => []
  | x :: xs => insertByAsc key x (sortByAsc key xs)

/-- Total insertion sort on a list by an arbitrary `Nat` key (descending). -/
def insertByDesc {α : Type} (key : α → Nat) (x : α) : List α → List α
  | [] => [x]
  | y :: ys => if key x ≥ key y then x :: y :: ys else y :: insertByDesc key x ys

def sortByDesc {α : Type} (key : α → Nat) : List α → List α
  | [] => []
  | x :: xs => insertByDesc key x (sortByDesc key xs)

/-- Exact mirror of `RunarContract._resolvedCodeSepSlotValues()` (`packages/runar-sdk/src/contract.ts:2852-2882`). -/
def sdkResolveCodeSepSlotValues
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray) : List (Nat × Nat) :=
  let sorted := sortByAsc (fun s => s.byteOffset) artifact.codeSepIndexSlots
  sorted.foldl (fun acc slot =>
    let ctorShift : Int := artifact.constructorSlots.foldl (fun sh cs =>
      if cs.byteOffset < slot.codeSepIndex then
        sh + ((encodedCtorArgs cs.paramIndex).size : Int) - 1
      else sh) 0
    let prevShift : Int := acc.foldl (fun sh prev =>
      if prev.1 < slot.codeSepIndex then
        sh + ((Emit.encodePushBigInt (Int.ofNat prev.2)).size : Int) - 1
      else sh) 0
    let adjusted := ((slot.codeSepIndex : Int) + ctorShift + prevShift).toNat
    acc ++ [(slot.byteOffset, adjusted)]) []

/-- Exact mirror of `RunarContract.adjustCodeSepOffset()` (`packages/runar-sdk/src/contract.ts:2825-2845`). -/
def sdkAdjustCodeSepOffset
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray) (baseOffset : Nat) : Nat :=
  let ctorShift : Int := artifact.constructorSlots.foldl (fun sh cs =>
    if cs.byteOffset < baseOffset then
      sh + ((encodedCtorArgs cs.paramIndex).size : Int) - 1
    else sh) 0
  let resolved := sdkResolveCodeSepSlotValues artifact encodedCtorArgs
  let csShift : Int := resolved.foldl (fun sh prev =>
    if prev.1 < baseOffset then
      sh + ((Emit.encodePushBigInt (Int.ofNat prev.2)).size : Int) - 1
    else sh) 0
  ((baseOffset : Int) + ctorShift + csShift).toNat

/-- Single 1-byte `OP_0` placeholder replacement at byte offset `off`. -/
def sdkSpliceOne (script : ByteArray) (off : Nat) (encoded : ByteArray) : ByteArray :=
  script.extract 0 off ++ encoded ++ script.extract (off + 1) script.size

/-- Apply a list of `(byteOffset, encoded)` substitutions in descending `byteOffset` order
(exact mirror of `packages/runar-sdk/src/contract.ts:2715-2720`). -/
def sdkApplySubstitutions (templateBytes : ByteArray) (subs : List (Nat × ByteArray)) : ByteArray :=
  (sortByDesc Prod.fst subs).foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) templateBytes

/-- Encode a 32-bit unsigned integer as 4 little-endian bytes (`patchCodePartLenSlots` pin field). -/
def sdkEncodeUInt32LE (n : Nat) : ByteArray :=
  ByteArray.mk #[
    UInt8.ofNat (n % 256),
    UInt8.ofNat ((n / 256) % 256),
    UInt8.ofNat ((n / 65536) % 256),
    UInt8.ofNat ((n / 16777216) % 256)
  ]

/-- Exact mirror of `patchCodePartLenSlots()` (`packages/runar-sdk/src/contract.ts:232-267`). -/
def sdkPatchCodePartLenSlots
    (artifact : SdkArtifact) (spliced : ByteArray)
    (subs : List (Nat × ByteArray)) (codePartLen : Nat) : Option ByteArray :=
  if artifact.codePartLenSlots.isEmpty then
    some spliced
  else if codePartLen > 0x7fffffff then
    none
  else
    let le := sdkEncodeUInt32LE codePartLen
    artifact.codePartLenSlots.foldlM (fun out slot =>
      let off := slot.byteOffset
      if off < 1 || off + 7 > artifact.templateBytes.size then
        none
      else if artifact.templateBytes.extract (off - 1) off != ByteArray.mk #[0x04] ||
              artifact.templateBytes.extract (off + 4) (off + 7) != ByteArray.mk #[0x81, 0x9c, 0x69] then
        none
      else
        let shift : Int := subs.foldl (fun sh s =>
          if s.1 < off then sh + (s.2.size : Int) - 1 else sh) 0
        let atI : Int := (off : Int) + shift
        if atI < 0 || atI.toNat + 4 > out.size then
          none
        else
          let atN := atI.toNat
          some (out.extract 0 atN ++ le ++ out.extract (atN + 4) out.size)) spliced

/-- Exact mirror of `RunarContract.buildCodeScript()` (`packages/runar-sdk/src/contract.ts:2715-2790`,
including F-0141: a `codePartLenSlots`-only artifact still enters the slot-patching path). -/
def sdkBuildCodeScript
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (inscription? : Option SdkInscription) : Option ByteArray :=
  if artifact.constructorSlots.isEmpty && artifact.codeSepIndexSlots.isEmpty &&
     artifact.codePartLenSlots.isEmpty then
    some artifact.templateBytes
  else
    let ctorSubs : List (Nat × ByteArray) :=
      artifact.constructorSlots.map (fun s => (s.byteOffset, encodedCtorArgs s.paramIndex))
    let csSubs : List (Nat × ByteArray) :=
      (sdkResolveCodeSepSlotValues artifact encodedCtorArgs).map
        (fun rs => (rs.1, Emit.encodePushBigInt (Int.ofNat rs.2)))
    let subs := ctorSubs ++ csSubs
    let spliced := sdkApplySubstitutions artifact.templateBytes subs
    let envelopeLen := match inscription? with
      | none => 0
      | some ins => (sdkBuildInscriptionEnvelope ins).size
    sdkPatchCodePartLenSlots artifact spliced subs (spliced.size + envelopeLen)

/-- Exact mirror of `RunarContract.getCodePartHex()` (`packages/runar-sdk/src/contract.ts:2792-2799`). -/
def sdkGetCodePart
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (inscription? : Option SdkInscription) : Option ByteArray := do
  let code ← sdkBuildCodeScript artifact encodedCtorArgs inscription?
  match inscription? with
  | none => some code
  | some ins => some (code ++ sdkBuildInscriptionEnvelope ins)

/-- Exact mirror of `RunarContract.getLockingScript()` (`packages/runar-sdk/src/contract.ts:2635-2661`). -/
def sdkGetLockingScript
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (inscription? : Option SdkInscription) (stateTail? : Option ByteArray) : Option ByteArray := do
  let codePart ← sdkGetCodePart artifact encodedCtorArgs inscription?
  match stateTail? with
  | none => some codePart
  | some tail =>
      if tail.size > 0 then some (codePart ++ ByteArray.mk #[0x6a] ++ tail)
      else some codePart

/-! ### 6.3 Kernel Proofs on `sdkPatchCodePartLenSlots`, `sdkApplySubstitutions`, & `sdkBuildInscriptionEnvelope` -/

/-- **Wave 70 Theorem 3 (`sdkPatchCodePartLenSlots_preserves_size`):**
Every in-place 4-byte `_codePart` length pin patch preserves the exact script byte length
(`out.size = spliced.size`). -/
theorem sdkPatchCodePartLenSlots_preserves_size
    (artifact : SdkArtifact) (spliced out : ByteArray)
    (subs : List (Nat × ByteArray)) (codePartLen : Nat)
    (hPatch : sdkPatchCodePartLenSlots artifact spliced subs codePartLen = some out) :
    out.size = spliced.size := by
  unfold sdkPatchCodePartLenSlots at hPatch
  split at hPatch
  · exact congrArg ByteArray.size (Option.some.inj hPatch).symm
  · split at hPatch
    · cases hPatch
    · let step : ByteArray → SdkCodePartLenSlot → Option ByteArray := fun out slot =>
        let off := slot.byteOffset
        if off < 1 || off + 7 > artifact.templateBytes.size then none
        else if artifact.templateBytes.extract (off - 1) off != ByteArray.mk #[0x04] ||
                artifact.templateBytes.extract (off + 4) (off + 7) != ByteArray.mk #[0x81, 0x9c, 0x69] then none
        else
          let shift : Int := subs.foldl (fun sh s => if s.1 < off then sh + (s.2.size : Int) - 1 else sh) 0
          let atI : Int := (off : Int) + shift
          if atI < 0 || atI.toNat + 4 > out.size then none
          else
            let atN := atI.toNat
            some (out.extract 0 atN ++ sdkEncodeUInt32LE codePartLen ++ out.extract (atN + 4) out.size)
      have hStepSz : ∀ cur slot cur', step cur slot = some cur' → cur'.size = cur.size := by
        intro cur slot cur' hS
        dsimp only [step] at hS
        by_cases h1 : (decide (slot.byteOffset < 1) || decide (slot.byteOffset + 7 > artifact.templateBytes.size)) = true
        · rw [if_pos h1] at hS; cases hS
        · rw [if_neg h1] at hS
          by_cases h2 : (artifact.templateBytes.extract (slot.byteOffset - 1) slot.byteOffset != ByteArray.mk #[0x04] ||
              artifact.templateBytes.extract (slot.byteOffset + 4) (slot.byteOffset + 7) != ByteArray.mk #[0x81, 0x9c, 0x69]) = true
          · rw [if_pos h2] at hS; cases hS
          · rw [if_neg h2] at hS
            let shift : Int := subs.foldl (fun sh s => if s.1 < slot.byteOffset then sh + (s.2.size : Int) - 1 else sh) 0
            let atI : Int := (slot.byteOffset : Int) + shift
            by_cases h3 : (decide (atI < 0) || decide (atI.toNat + 4 > cur.size)) = true
            · rw [if_pos h3] at hS; cases hS
            · rw [if_neg h3] at hS
              have hEq := Option.some.inj hS
              have hLe : atI.toNat + 4 ≤ cur.size := by
                simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at h3; omega
              have hLeSz : (sdkEncodeUInt32LE codePartLen).size = 4 := rfl
              rw [← hEq]; simp only [ByteArray.size_append, ByteArray.size_extract, hLeSz]; omega
      have hFold : ∀ (slots : List SdkCodePartLenSlot) (cur res : ByteArray),
          slots.foldlM step cur = some res → res.size = cur.size := by
        intro slots
        induction slots with
        | nil =>
            intro cur res hF
            simp only [List.foldlM_nil] at hF
            exact congrArg ByteArray.size (Option.some.inj hF).symm
        | cons slot rest ih =>
            intro cur res hF
            simp only [List.foldlM_cons, Bind.bind, Option.bind] at hF
            cases hS : step cur slot with
            | none => rw [hS] at hF; cases hF
            | some cur' =>
                rw [hS] at hF; dsimp only at hF
                exact (ih cur' res hF).trans (hStepSz cur slot cur' hS)
      exact hFold artifact.codePartLenSlots spliced out hPatch

/-- Single-splice size & byte-preservation lemma for descending-offset substitution:
replacing byte `off` (`off < bs.size`) with `enc` (`enc.size ≥ 1`) preserves every byte at `i < off`,
and shifts every byte at `i > off` to `i + (enc.size - 1)`! -/
theorem sdkSpliceOne_size_and_get (bs enc : ByteArray) (off : Nat) (hOff : off < bs.size) (hEnc : 1 ≤ enc.size) :
    (sdkSpliceOne bs off enc).size = bs.size + (enc.size - 1) ∧
    (∀ i (hi : i < off),
      (sdkSpliceOne bs off enc)[i]'(by
        have hS : (sdkSpliceOne bs off enc).size = bs.size + (enc.size - 1) := by
          unfold sdkSpliceOne; simp only [ByteArray.size_append, ByteArray.size_extract]; omega
        omega) = bs[i]'(by omega)) ∧
    (∀ i (_hi1 : off < i) (hi2 : i < bs.size),
      (sdkSpliceOne bs off enc)[i + (enc.size - 1)]'(by
        have hS : (sdkSpliceOne bs off enc).size = bs.size + (enc.size - 1) := by
          unfold sdkSpliceOne; simp only [ByteArray.size_append, ByteArray.size_extract]; omega
        omega) = bs[i]'hi2) := by
  have hSz : (sdkSpliceOne bs off enc).size = bs.size + (enc.size - 1) := by
    unfold sdkSpliceOne; simp only [ByteArray.size_append, ByteArray.size_extract]; omega
  refine ⟨hSz, ?_, ?_⟩
  · intro i hi
    unfold sdkSpliceOne
    have hPfxSz : (bs.extract 0 off).size = off := by simp only [ByteArray.size_extract]; omega
    have hL1 : i < (bs.extract 0 off ++ enc).size := by rw [ByteArray.size_append, hPfxSz]; omega
    have hL2 : i < (bs.extract 0 off).size := by rw [hPfxSz]; exact hi
    rw [ByteArray.getElem_append_left hL1, ByteArray.getElem_append_left hL2, ByteArray.getElem_extract]
    simp
  · intro i hi1 hi2
    unfold sdkSpliceOne
    have hPfxSz : (bs.extract 0 off).size = off := by simp only [ByteArray.size_extract]; omega
    have hL1Sz : (bs.extract 0 off ++ enc).size = off + enc.size := by rw [ByteArray.size_append, hPfxSz]
    have hGe : (bs.extract 0 off ++ enc).size ≤ i + (enc.size - 1) := by rw [hL1Sz]; omega
    rw [ByteArray.getElem_append_right hGe, ByteArray.getElem_extract]
    congr 1; rw [hL1Sz]; omega

/-- **Wave 70 Theorem 4 (`sdkApplySubstitutions_desc_preserves_offset`, `adjustCodeSepOffset` Soundness):**
When `subs` is sorted in strictly descending `byteOffset` order (all `< bs.size`, all `enc.size ≥ 1`),
every untouched byte originally at `baseOffset` (`baseOffset < bs.size`, `baseOffset ∉ subs.map Prod.fst`)
lands at EXACTLY `baseOffset + ∑_{s ∈ subs, s.1 < baseOffset} (s.2.size - 1)` — proving that
`RunarContract.adjustCodeSepOffset` (`contract.ts:2825-2845`) computes the exact post-splice byte offset
of every `OP_CODESEPARATOR`! -/
theorem sdkApplySubstitutions_desc_preserves_offset :
    ∀ (subs : List (Nat × ByteArray)) (bs : ByteArray) (baseOffset : Nat) (hBase : baseOffset < bs.size),
      subs.Pairwise (fun a b => b.1 < a.1) →
      (∀ s ∈ subs, s.1 < bs.size ∧ 1 ≤ s.2.size) →
      (∀ s ∈ subs, s.1 ≠ baseOffset) →
      let shift := subs.foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0
      ∃ (hLt : baseOffset + shift < (subs.foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) bs).size),
        (subs.foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) bs)[baseOffset + shift]'hLt = bs[baseOffset]'hBase
  | [], bs, baseOffset, hBase, _, _, _ => by
      exact ⟨by simpa using hBase, by simp⟩
  | (off, enc) :: rest, bs, baseOffset, hBase, hSorted, hBounds, hNe => by
      have hFoldAdd : ∀ (xs : List (Nat × ByteArray)) (init : Nat),
          xs.foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) init =
            init + xs.foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0 := by
        intro xs
        induction xs with
        | nil => intro init; simp
        | cons x tl ih =>
            intro init
            simp only [List.foldl_cons]
            by_cases hX : x.1 < baseOffset
            · rw [if_pos hX, if_pos hX, ih (init + (x.2.size - 1)), ih (0 + (x.2.size - 1))]; omega
            · rw [if_neg hX, if_neg hX, ih init, ih 0]
      have ⟨hOffLt, hEncGe1⟩ := hBounds (off, enc) (by simp)
      have hOffNe : off ≠ baseOffset := hNe (off, enc) (by simp)
      have ⟨hTailLt, hTailPw⟩ := List.pairwise_cons.mp hSorted
      have ⟨hSz1, hGetLo, hGetHi⟩ := sdkSpliceOne_size_and_get bs enc off hOffLt hEncGe1
      let bs1 := sdkSpliceOne bs off enc
      have hRestBounds : ∀ s ∈ rest, s.1 < bs1.size ∧ 1 ≤ s.2.size := by
        intro s hs
        have ⟨hSLt, hSEnc⟩ := hBounds s (by simp [hs])
        exact ⟨by rw [hSz1]; omega, hSEnc⟩
      have hRestNe : ∀ s ∈ rest, s.1 ≠ baseOffset := fun s hs => hNe s (by simp [hs])
      by_cases hLt : off < baseOffset
      · -- `off < baseOffset`: every `s ∈ rest` has `s.1 < off < baseOffset` AND `baseOffset` already shifted!
        have hBase1 : baseOffset + (enc.size - 1) < bs1.size := by rw [hSz1]; omega
        have hRestNe1 : ∀ s ∈ rest, s.1 ≠ baseOffset + (enc.size - 1) := by
          intro s hs; have := hTailLt s hs; omega
        have hIH := sdkApplySubstitutions_desc_preserves_offset rest bs1 (baseOffset + (enc.size - 1))
          hBase1 hTailPw hRestBounds hRestNe1
        have hSameShift :
            rest.foldl (fun acc s => if s.1 < baseOffset + (enc.size - 1) then acc + (s.2.size - 1) else acc) 0 =
            rest.foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0 := by
          have hGen : ∀ (xs : List (Nat × ByteArray)) (init : Nat),
              (∀ s ∈ xs, s.1 < baseOffset) →
              xs.foldl (fun acc s => if s.1 < baseOffset + (enc.size - 1) then acc + (s.2.size - 1) else acc) init =
              xs.foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) init := by
            intro xs
            induction xs with
            | nil => intro init _; rfl
            | cons x tl ih =>
                intro init hAll
                have hX : x.1 < baseOffset := hAll x (by simp)
                simp only [List.foldl_cons, if_pos (by omega : x.1 < baseOffset + (enc.size - 1)), if_pos hX]
                exact ih _ (fun s hs => hAll s (by simp [hs]))
          exact hGen rest 0 (fun s hs => Nat.lt_trans (hTailLt s hs) hLt)
        obtain ⟨hFinLt, hFinGet⟩ := hIH
        have hShiftEq :
            baseOffset + (((off, enc) :: rest).foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0) =
            baseOffset + (enc.size - 1) +
              rest.foldl (fun acc s => if s.1 < baseOffset + (enc.size - 1) then acc + (s.2.size - 1) else acc) 0 := by
          simp only [List.foldl_cons, if_pos hLt, Nat.zero_add]
          rw [hFoldAdd rest (enc.size - 1), hSameShift]; omega
        have hFinLt' : baseOffset + (((off, enc) :: rest).foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0) <
            (((off, enc) :: rest).foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) bs).size := by
          rw [hShiftEq, List.foldl_cons]; exact hFinLt
        refine ⟨hFinLt', ?_⟩
        have hEq1 : (rest.foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) bs1)[
            baseOffset + (((off, enc) :: rest).foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0)]'hFinLt' =
            (rest.foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) bs1)[
            baseOffset + (enc.size - 1) +
              rest.foldl (fun acc s => if s.1 < baseOffset + (enc.size - 1) then acc + (s.2.size - 1) else acc) 0]'hFinLt := by
          congr 1
        exact hEq1.trans (hFinGet.trans (hGetHi baseOffset hLt hBase))
      · -- `baseOffset < off`: `baseOffset` does NOT move at this step!
        have hGt : baseOffset < off := by omega
        have hBase1 : baseOffset < bs1.size := by rw [hSz1]; omega
        obtain ⟨hFinLt, hFinGet⟩ :=
          sdkApplySubstitutions_desc_preserves_offset rest bs1 baseOffset hBase1 hTailPw hRestBounds hRestNe
        have hShiftEq :
            ((off, enc) :: rest).foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0 =
            rest.foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0 := by
          simp only [List.foldl_cons, if_neg hLt]
        have hFinLt' : baseOffset + (((off, enc) :: rest).foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0) <
            (((off, enc) :: rest).foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) bs).size := by
          rw [hShiftEq, List.foldl_cons]; exact hFinLt
        refine ⟨hFinLt', ?_⟩
        have hEq1 : (rest.foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) bs1)[
            baseOffset + (((off, enc) :: rest).foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0)]'hFinLt' =
            (rest.foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) bs1)[
            baseOffset + rest.foldl (fun acc s => if s.1 < baseOffset then acc + (s.2.size - 1) else acc) 0]'hFinLt := by
          congr 1; rw [hShiftEq]
        exact hEq1.trans (hFinGet.trans (hGetLo baseOffset hGt))

/-! ### 6.4 Unconditional `sdkBuildInscriptionEnvelope` Cleanliness & `runBsvConsensusBytes` No-Op -/

private theorem uint8_ofNat_toNat_d (m : Nat) (h : m < 256) : (UInt8.ofNat m).toNat = m := by
  change m % 2 ^ 8 = m; omega

private theorem codePrefixCleanForOpReturn_append_aux :
    ∀ (n : Nat) (a b : List UInt8) (d : Nat),
      a.length ≤ n →
      codePrefixCleanForOpReturn a d = true →
      codePrefixCleanForOpReturn b 0 = true →
      codePrefixCleanForOpReturn (a ++ b) d = true
  | 0, a, b, d, hLen, hA, hB => by
      cases a with
      | nil =>
          simp only [codePrefixCleanForOpReturn, beq_iff_eq] at hA
          subst hA; simpa using hB
      | cons _ _ => simp at hLen
  | n + 1, a, b, d, hLen, hA, hB => by
      cases a with
      | nil =>
          simp only [codePrefixCleanForOpReturn, beq_iff_eq] at hA
          subst hA; simpa using hB
      | cons x rest =>
          simp only [List.length_cons] at hLen
          simp only [List.cons_append]
          rw [codePrefixCleanForOpReturn.eq_def] at hA ⊢
          dsimp only at hA ⊢
          by_cases h1 : (decide (1 ≤ x.toNat) && decide (x.toNat ≤ 0x4b)) = true
          · rw [if_pos h1] at hA ⊢
            by_cases hG : rest.length ≥ x.toNat
            · rw [if_pos hG] at hA
              have hG2 : (rest ++ b).length ≥ x.toNat := by simp; omega
              rw [if_pos hG2, List.drop_append_of_le_length hG]
              exact codePrefixCleanForOpReturn_append_aux n (rest.drop x.toNat) b d (by simp; omega) hA hB
            · rw [if_neg hG] at hA; cases hA
          · rw [if_neg h1] at hA ⊢
            by_cases h4c : (x.toNat == 0x4c) = true
            · rw [if_pos h4c] at hA ⊢
              cases rest with
              | nil => cases hA
              | cons lenB tail =>
                  simp only [List.cons_append] at hA ⊢
                  by_cases hG : tail.length ≥ lenB.toNat
                  · rw [if_pos hG] at hA
                    have hG2 : (tail ++ b).length ≥ lenB.toNat := by simp; omega
                    rw [if_pos hG2, List.drop_append_of_le_length hG]
                    exact codePrefixCleanForOpReturn_append_aux n (tail.drop lenB.toNat) b d
                      (by simp at hLen ⊢; omega) hA hB
                  · rw [if_neg hG] at hA; cases hA
            · rw [if_neg h4c] at hA ⊢
              by_cases h4d : (x.toNat == 0x4d) = true
              · rw [if_pos h4d] at hA ⊢
                cases rest with
                | nil => cases hA
                | cons lo r1 =>
                    cases r1 with
                    | nil => cases hA
                    | cons hi tail =>
                        simp only [List.cons_append] at hA ⊢
                        by_cases hG : tail.length ≥ lo.toNat + 256 * hi.toNat
                        · rw [if_pos hG] at hA
                          have hG2 : (tail ++ b).length ≥ lo.toNat + 256 * hi.toNat := by simp; omega
                          rw [if_pos hG2, List.drop_append_of_le_length hG]
                          exact codePrefixCleanForOpReturn_append_aux n (tail.drop (lo.toNat + 256 * hi.toNat)) b d
                            (by simp at hLen ⊢; omega) hA hB
                        · rw [if_neg hG] at hA; cases hA
              · rw [if_neg h4d] at hA ⊢
                by_cases h4e : (x.toNat == 0x4e) = true
                · rw [if_pos h4e] at hA ⊢
                  cases rest with
                  | nil => cases hA
                  | cons b0 r1 =>
                      cases r1 with
                      | nil => cases hA
                      | cons b1 r2 =>
                          cases r2 with
                          | nil => cases hA
                          | cons b2 r3 =>
                              cases r3 with
                              | nil => cases hA
                              | cons b3 tail =>
                                  simp only [List.cons_append] at hA ⊢
                                  let sz := b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat
                                  by_cases hG : tail.length ≥ sz
                                  · rw [if_pos hG] at hA
                                    have hG2 : (tail ++ b).length ≥ sz := by simp; omega
                                    rw [if_pos hG2, List.drop_append_of_le_length hG]
                                    exact codePrefixCleanForOpReturn_append_aux n (tail.drop sz) b d
                                      (by simp at hLen ⊢; omega) hA hB
                                  · rw [if_neg hG] at hA; cases hA
                · rw [if_neg h4e] at hA ⊢
                  by_cases h6a : ((x == 0x6a) && (d == 0)) = true
                  · rw [if_pos h6a] at hA; cases hA
                  · rw [if_neg h6a] at hA ⊢
                    by_cases hIf : ((x == 0x63) || (x == 0x64)) = true
                    · rw [if_pos hIf] at hA ⊢
                      exact codePrefixCleanForOpReturn_append_aux n rest b (d + 1) (by omega) hA hB
                    · rw [if_neg hIf] at hA ⊢
                      by_cases hEnd : (x == 0x68) = true
                      · rw [if_pos hEnd] at hA ⊢
                        exact codePrefixCleanForOpReturn_append_aux n rest b (d - 1) (by omega) hA hB
                      · rw [if_neg hEnd] at hA ⊢
                        exact codePrefixCleanForOpReturn_append_aux n rest b d (by omega) hA hB

/-- Concatenating two `codePrefixCleanForOpReturn` byte streams preserves cleanliness! -/
theorem codePrefixCleanForOpReturn_append (a b : List UInt8)
    (hA : codePrefixCleanForOpReturn a 0 = true) (hB : codePrefixCleanForOpReturn b 0 = true) :
    codePrefixCleanForOpReturn (a ++ b) 0 = true :=
  codePrefixCleanForOpReturn_append_aux a.length a b 0 (Nat.le_refl _) hA hB

private theorem sdkEncodePushData_cleanForOpReturn (data : ByteArray) (d : Nat) (rest : List UInt8)
    (hLt : data.size < 2 ^ 32) :
    codePrefixCleanForOpReturn ((sdkEncodePushData data).toList ++ rest) d =
      codePrefixCleanForOpReturn rest d := by
  have hLen : data.toList.length = data.size := by
    rw [Parse.ByteArray.toList_eq_data_toList, Array.length_toList]; rfl
  unfold sdkEncodePushData
  by_cases h0 : data.size = 0
  · simp only [show (data.size == 0) = true from beq_iff_eq.mpr h0, ↓reduceIte,
      Parse.ByteArray.toList_eq_data_toList]
    change codePrefixCleanForOpReturn (0x00 :: rest) d = codePrefixCleanForOpReturn rest d
    rw [codePrefixCleanForOpReturn.eq_def]; rfl
  · simp only [show (data.size == 0) = false from beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte]
    by_cases h75 : data.size ≤ 75
    · rw [if_pos h75, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
      change codePrefixCleanForOpReturn (UInt8.ofNat data.size :: (data.toList ++ rest)) d = _
      rw [codePrefixCleanForOpReturn.eq_def]
      have hB := uint8_ofNat_toNat_d data.size (by omega)
      simp only [hB, show (decide (1 ≤ data.size) && decide (data.size ≤ 0x4b)) = true by
        simp only [Bool.and_eq_true, decide_eq_true_eq]; omega, ↓reduceIte,
        show (data.toList ++ rest).length ≥ data.size by simp [hLen]]
      rw [List.drop_append_of_le_length (by omega), List.drop_eq_nil_of_le (by omega), List.nil_append]
    · rw [if_neg h75]
      by_cases h255 : data.size ≤ 0xff
      · rw [if_pos h255, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
        change codePrefixCleanForOpReturn (0x4c :: UInt8.ofNat data.size :: (data.toList ++ rest)) d = _
        rw [codePrefixCleanForOpReturn.eq_def]
        have hB := uint8_ofNat_toNat_d data.size (by omega)
        simp only [show (0x4c : UInt8).toNat = 0x4c from rfl, hB,
          show (decide (1 ≤ 0x4c) && decide (0x4c ≤ 0x4b)) = false by decide,
          Bool.false_eq_true, ↓reduceIte, beq_self_eq_true,
          show (data.toList ++ rest).length ≥ data.size by simp [hLen]]
        rw [List.drop_append_of_le_length (by omega), List.drop_eq_nil_of_le (by omega), List.nil_append]
      · rw [if_neg h255]
        by_cases h65535 : data.size ≤ 0xffff
        · rw [if_pos h65535, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
          change codePrefixCleanForOpReturn
            (0x4d :: UInt8.ofNat (data.size % 256) :: UInt8.ofNat ((data.size / 256) % 256) :: (data.toList ++ rest)) d = _
          rw [codePrefixCleanForOpReturn.eq_def]
          have hB0 := uint8_ofNat_toNat_d (data.size % 256) (Nat.mod_lt _ (by decide))
          have hB1 := uint8_ofNat_toNat_d ((data.size / 256) % 256) (Nat.mod_lt _ (by decide))
          have hSum : data.size % 256 + 256 * ((data.size / 256) % 256) = data.size := by omega
          simp only [show (0x4d : UInt8).toNat = 0x4d from rfl, hB0, hB1, hSum,
            show (decide (1 ≤ 0x4d) && decide (0x4d ≤ 0x4b)) = false by decide,
            show (0x4d == 0x4c) = false by decide,
            Bool.false_eq_true, ↓reduceIte, beq_self_eq_true,
            show (data.toList ++ rest).length ≥ data.size by simp [hLen]]
          rw [List.drop_append_of_le_length (by omega), List.drop_eq_nil_of_le (by omega), List.nil_append]
        · rw [if_neg h65535, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
          change codePrefixCleanForOpReturn
            (0x4e :: UInt8.ofNat (data.size % 256) :: UInt8.ofNat ((data.size / 256) % 256) ::
              UInt8.ofNat ((data.size / 65536) % 256) :: UInt8.ofNat ((data.size / 16777216) % 256) ::
              (data.toList ++ rest)) d = _
          rw [codePrefixCleanForOpReturn.eq_def]
          have hB0 := uint8_ofNat_toNat_d (data.size % 256) (Nat.mod_lt _ (by decide))
          have hB1 := uint8_ofNat_toNat_d ((data.size / 256) % 256) (Nat.mod_lt _ (by decide))
          have hB2 := uint8_ofNat_toNat_d ((data.size / 65536) % 256) (Nat.mod_lt _ (by decide))
          have hB3 := uint8_ofNat_toNat_d ((data.size / 16777216) % 256) (Nat.mod_lt _ (by decide))
          have hSum : data.size % 256 + 256 * ((data.size / 256) % 256) +
              65536 * ((data.size / 65536) % 256) + 16777216 * ((data.size / 16777216) % 256) = data.size := by omega
          simp only [show (0x4e : UInt8).toNat = 0x4e from rfl, hB0, hB1, hB2, hB3, hSum,
            show (decide (1 ≤ 0x4e) && decide (0x4e ≤ 0x4b)) = false by decide,
            show (0x4e == 0x4c) = false by decide,
            show (0x4e == 0x4d) = false by decide,
            Bool.false_eq_true, ↓reduceIte, beq_self_eq_true,
            show (data.toList ++ rest).length ≥ data.size by simp [hLen]]
          rw [List.drop_append_of_le_length (by omega), List.drop_eq_nil_of_le (by omega), List.nil_append]

/-- **Wave 70 Theorem 5 (`sdkBuildInscriptionEnvelope_cleanForOpReturn`):**
For ANY 1sat ordinals inscription (`contentType.size < 2^32`, `data.size < 2^32`), the envelope
produced by `sdkBuildInscriptionEnvelope` is unconditionally `codePrefixCleanForOpReturn` at depth 0! -/
theorem sdkBuildInscriptionEnvelope_cleanForOpReturn (ins : SdkInscription)
    (hCt : ins.contentType.size < 2 ^ 32) (hData : ins.data.size < 2 ^ 32) :
    codePrefixCleanForOpReturn (sdkBuildInscriptionEnvelope ins).toList 0 = true := by
  unfold sdkBuildInscriptionEnvelope
  simp only [Parse.ByteArray.toList_append, List.append_assoc]
  have hHdr : (ByteArray.mk #[0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51]).toList =
      [0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51] := by rw [Parse.ByteArray.toList_eq_data_toList]
  have hSep : (ByteArray.mk #[0x00]).toList = [0x00] := by rw [Parse.ByteArray.toList_eq_data_toList]
  have hEnd : (ByteArray.mk #[0x68]).toList = [0x68] := by rw [Parse.ByteArray.toList_eq_data_toList]
  rw [hHdr, hSep, hEnd]
  simp only [List.cons_append, List.nil_append]
  have h00 : ∀ xs d, codePrefixCleanForOpReturn (0x00 :: xs) d = codePrefixCleanForOpReturn xs d := by
    intro xs d; rw [codePrefixCleanForOpReturn.eq_def]; simp
  have h63 : ∀ xs d, codePrefixCleanForOpReturn (0x63 :: xs) d = codePrefixCleanForOpReturn xs (d + 1) := by
    intro xs d; rw [codePrefixCleanForOpReturn.eq_def]; simp
  have h03 : ∀ a b c xs d, codePrefixCleanForOpReturn (0x03 :: a :: b :: c :: xs) d = codePrefixCleanForOpReturn xs d := by
    intro a b c xs d; rw [codePrefixCleanForOpReturn.eq_def]; simp
  have h51 : ∀ xs d, codePrefixCleanForOpReturn (0x51 :: xs) d = codePrefixCleanForOpReturn xs d := by
    intro xs d; rw [codePrefixCleanForOpReturn.eq_def]; simp
  have h68 : codePrefixCleanForOpReturn [0x68] 1 = true := by
    rw [codePrefixCleanForOpReturn.eq_def]; simp [codePrefixCleanForOpReturn.eq_def]
  rw [h00, h63, h03, h51, sdkEncodePushData_cleanForOpReturn ins.contentType 1 _ hCt,
    h00, sdkEncodePushData_cleanForOpReturn ins.data 1 _ hData, h68]

private theorem takeBytes_append (n : Nat) (a b data tail : List UInt8)
    (h : Parse.takeBytes n a = .ok (data, tail)) :
    Parse.takeBytes n (a ++ b) = .ok (data, tail ++ b) := by
  induction n generalizing a data tail with
  | zero => cases h; rfl
  | succ n ih =>
      cases a with
      | nil => simp [Parse.takeBytes] at h
      | cons x rest =>
          simp only [List.cons_append, Parse.takeBytes, Bind.bind, Except.bind] at h ⊢
          cases hR : Parse.takeBytes n rest with
          | error e => rw [hR] at h; cases h
          | ok p =>
              rcases p with ⟨d', t'⟩
              rw [hR] at h; cases h
              rw [ih rest d' t' hR]

private theorem parsePushVal?_append (a b : List UInt8) (pv : PushVal) (tail : List UInt8)
    (h : Parse.parsePushVal? a = some (.ok (pv, tail))) :
    Parse.parsePushVal? (a ++ b) = some (.ok (pv, tail ++ b)) := by
  cases a with
  | nil => simp [Parse.parsePushVal?] at h
  | cons x rest =>
      simp only [List.cons_append]
      unfold Parse.parsePushVal? at h ⊢
      dsimp only at h ⊢
      split at h
      · injection h with hOk; injection hOk with hP; injection hP with h1 h2; subst h1; subst h2
        rw [if_pos ‹_›]
      · rw [if_neg ‹_›]
        split at h
        · injection h with hOk; injection hOk with hP; injection hP with h1 h2; subst h1; subst h2
          rw [if_pos ‹_›]
        · rw [if_neg ‹_›]
          split at h
          · injection h with hOk; injection hOk with hP; injection hP with h1 h2; subst h1; subst h2
            rw [if_pos ‹_›]
          · rw [if_neg ‹_›]
            split at h
            · rw [if_pos ‹_›]
              simp only [Option.some.injEq, Bind.bind, Except.bind] at h ⊢
              cases hT : Parse.takeBytes x.toNat rest with
              | error e => rw [hT] at h; cases h
              | ok p =>
                  rcases p with ⟨d, t⟩
                  rw [hT] at h; injection h with hP; injection hP with h1 h2; subst h1; subst h2
                  rw [takeBytes_append x.toNat rest b d t hT]
            · rw [if_neg ‹_›]
              split at h
              · rw [if_pos ‹_›]
                cases rest with
                | nil => simp [Parse.parsePushdata1] at h
                | cons lb tl =>
                    simp only [List.cons_append, Parse.parsePushdata1, Option.some.injEq, Bind.bind, Except.bind] at h ⊢
                    cases hT : Parse.takeBytes lb.toNat tl with
                    | error e => rw [hT] at h; cases h
                    | ok p =>
                        rcases p with ⟨d, t⟩
                        rw [hT] at h; injection h with hP; injection hP with h1 h2; subst h1; subst h2
                        rw [takeBytes_append lb.toNat tl b d t hT]
              · rw [if_neg ‹_›]
                split at h
                · rw [if_pos ‹_›]
                  cases rest with
                  | nil => simp [Parse.parsePushdata2] at h
                  | cons lo r1 =>
                      cases r1 with
                      | nil => simp [Parse.parsePushdata2] at h
                      | cons hi tl =>
                          simp only [List.cons_append, Parse.parsePushdata2, Option.some.injEq, Bind.bind, Except.bind] at h ⊢
                          cases hT : Parse.takeBytes (lo.toNat ||| (hi.toNat <<< 8)) tl with
                          | error e => rw [hT] at h; cases h
                          | ok p =>
                              rcases p with ⟨d, t⟩
                              rw [hT] at h; injection h with hP; injection hP with h1 h2; subst h1; subst h2
                              rw [takeBytes_append _ tl b d t hT]
                · rw [if_neg ‹_›]
                  split at h
                  · rw [if_pos ‹_›]
                    cases rest with
                    | nil => simp [Parse.parsePushdata4] at h
                    | cons b0 r1 =>
                        cases r1 with
                        | nil => simp [Parse.parsePushdata4] at h
                        | cons b1 r2 =>
                            cases r2 with
                            | nil => simp [Parse.parsePushdata4] at h
                            | cons b2 r3 =>
                                cases r3 with
                                | nil => simp [Parse.parsePushdata4] at h
                                | cons b3 tl =>
                                    simp only [List.cons_append, Parse.parsePushdata4, Option.some.injEq, Bind.bind, Except.bind] at h ⊢
                                    cases hT : Parse.takeBytes (b0.toNat ||| (b1.toNat <<< 8) ||| (b2.toNat <<< 16) ||| (b3.toNat <<< 24)) tl with
                                    | error e => rw [hT] at h; cases h
                                    | ok p =>
                                        rcases p with ⟨d, t⟩
                                        rw [hT] at h; injection h with hP; injection hP with h1 h2; subst h1; subst h2
                                        rw [takeBytes_append _ tl b d t hT]
                  · cases h

private theorem parsePushVal?_none_append (x : UInt8) (rest b : List UInt8)
    (h : Parse.parsePushVal? (x :: rest) = none) :
    Parse.parsePushVal? (x :: (rest ++ b)) = none := by
  unfold Parse.parsePushVal? at h ⊢
  dsimp only at h ⊢
  split at h <;> try cases h
  rw [if_neg ‹_›]; split at h <;> try cases h
  rw [if_neg ‹_›]; split at h <;> try cases h
  rw [if_neg ‹_›]; split at h <;> try cases h
  rw [if_neg ‹_›]; split at h <;> try cases h
  rw [if_neg ‹_›]; split at h <;> try cases h
  rw [if_neg ‹_›]; split at h <;> try cases h
  rw [if_neg ‹_›]

private theorem isNonMinimalPushHead_append_of_parsePushVal? (x : UInt8) (rest b : List UInt8)
    (pv : PushVal) (tl : List UInt8)
    (h : Parse.parsePushVal? (x :: rest) = some (.ok (pv, tl))) :
    isNonMinimalPushHead (x :: (rest ++ b)) = isNonMinimalPushHead (x :: rest) := by
  by_cases h01 : x = 0x01
  · subst h01
    cases rest with
    | nil => simp [Parse.parsePushVal?, Parse.takeBytes, bind, Except.bind] at h
    | cons _ _ => rfl
  · by_cases h4c : x = 0x4c
    · subst h4c
      cases rest with
      | nil => simp [Parse.parsePushVal?, Parse.parsePushdata1] at h
      | cons _ _ => rfl
    · by_cases h4d : x = 0x4d
      · subst h4d
        cases rest with
        | nil => simp [Parse.parsePushVal?, Parse.parsePushdata2] at h
        | cons _ r1 =>
            cases r1 with
            | nil => simp [Parse.parsePushVal?, Parse.parsePushdata2] at h
            | cons _ _ => rfl
      · by_cases h4e : x = 0x4e
        · subst h4e
          cases rest with
          | nil => simp [Parse.parsePushVal?, Parse.parsePushdata4] at h
          | cons _ r1 =>
              cases r1 with
              | nil => simp [Parse.parsePushVal?, Parse.parsePushdata4] at h
              | cons _ r2 =>
                  cases r2 with
                  | nil => simp [Parse.parsePushVal?, Parse.parsePushdata4] at h
                  | cons _ r3 =>
                      cases r3 with
                      | nil => simp [Parse.parsePushVal?, Parse.parsePushdata4] at h
                      | cons _ _ => rfl
        · unfold isNonMinimalPushHead
          simp [h01, h4c, h4d, h4e]

private theorem parseStackOpSpannedFuel_mono_append :
    ∀ (fuel fuel' : Nat) (pos : Nat) (a b : List UInt8) (sop : SpannedOp) (pos' : Nat) (tail : List UInt8),
      fuel ≤ fuel' →
      b.head? = some 0x00 →
      parseStackOpSpannedFuel fuel pos a = .ok (sop, pos', tail) →
      parseStackOpSpannedFuel fuel' pos (a ++ b) = .ok (sop, pos', tail ++ b)
  | 0, _, _, _, _, _, _, _, _, _, h => by cases h
  | fuel + 1, fuel' + 1, pos, a, b, sop, pos', tail, hLe, hB0, h => by
      cases a with
      | nil => cases h
      | cons x rest =>
          simp only [List.cons_append]
          unfold parseStackOpSpannedFuel at h ⊢
          cases hPV : Parse.parsePushVal? (x :: rest) with
          | some res =>
              rw [hPV] at h
              cases res with
              | error e => cases h
              | ok pair =>
                  rcases pair with ⟨pv, tl⟩
                  have hPV' := parsePushVal?_append (x :: rest) b pv tl hPV
                  have hNmEq := isNonMinimalPushHead_append_of_parsePushVal? x rest b pv tl hPV
                  simp only [List.cons_append] at hPV'
                  rw [hPV']
                  dsimp only at h ⊢
                  rw [hNmEq]
                  cases tl with
                  | nil =>
                      -- `tl = []`, so `tl ++ b = b` starts with `0x00` (≠ 0x79, 0x7a)!
                      cases b with
                      | nil => simp at hB0
                      | cons b0 bRest =>
                          simp only [List.head?_cons, Option.some.injEq] at hB0; subst hB0
                          simp only [List.nil_append]
                          have hLenEq : (x :: rest).length - ([] : List UInt8).length =
                              (x :: (rest ++ 0x00 :: bRest)).length - (0x00 :: bRest).length := by
                            simp; omega
                          cases pv <;> (
                            simp only [Except.ok.injEq, Prod.mk.injEq] at h ⊢
                            obtain ⟨h1, h2, h3⟩ := h
                            subst h1; subst h2; subst h3
                            rw [← hLenEq]; simp)
                  | cons t0 tRest =>
                      simp only [List.cons_append]
                      have hLen1 : (x :: rest).length - (t0 :: tRest).length =
                          (x :: (rest ++ b)).length - (t0 :: (tRest ++ b)).length := by simp; omega
                      have hLen2 : (x :: rest).length - tRest.length =
                          (x :: (rest ++ b)).length - (tRest ++ b).length := by simp; omega
                      cases pv with
                      | bool _ =>
                          simp only [Except.ok.injEq, Prod.mk.injEq] at h ⊢
                          obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                          exact ⟨by rw [hLen1], by rw [hLen1], rfl⟩
                      | bigint i =>
                          by_cases h7a : t0 = 0x7a
                          · subst h7a
                            by_cases hi : 0 ≤ i
                            · simp only [hi, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h ⊢
                              obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                              exact ⟨by rw [hLen2], by rw [hLen2], rfl⟩
                            · simp only [hi, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h ⊢
                              obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                              exact ⟨by rw [hLen1], by rw [hLen1], rfl⟩
                          · by_cases h79 : t0 = 0x79
                            · subst h79
                              by_cases hi : 0 ≤ i
                              · simp only [hi, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h ⊢
                                obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                                exact ⟨by rw [hLen2], by rw [hLen2], rfl⟩
                              · simp only [hi, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h ⊢
                                obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                                exact ⟨by rw [hLen1], by rw [hLen1], rfl⟩
                            · dsimp only at h ⊢
                              split at h
                              · rename_i hEq; exact absurd (List.cons.inj hEq).1 h7a
                              · rename_i hEq; exact absurd (List.cons.inj hEq).1 h79
                              · rename_i hEq1 _; cases hEq1
                              · rename_i hEq1 _; cases hEq1
                              · simp only [Except.ok.injEq, Prod.mk.injEq] at h
                                obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                                split
                                · rename_i hEq; exact absurd (List.cons.inj hEq).1 h7a
                                · rename_i hEq; exact absurd (List.cons.inj hEq).1 h79
                                · rename_i hEq1 _; cases hEq1
                                · rename_i hEq1 _; cases hEq1
                                · rw [← hLen1]; rfl
                      | bytes payload =>
                          by_cases h7a : t0 = 0x7a
                          · subst h7a
                            by_cases hi : 0 ≤ Parse.decodeScriptNumberL payload.toList
                            · simp only [hi, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h ⊢
                              obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                              exact ⟨by rw [hLen2], by rw [hLen2], rfl⟩
                            · simp only [hi, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h ⊢
                              obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                              exact ⟨by rw [hLen1], by rw [hLen1], rfl⟩
                          · by_cases h79 : t0 = 0x79
                            · subst h79
                              by_cases hi : 0 ≤ Parse.decodeScriptNumberL payload.toList
                              · simp only [hi, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h ⊢
                                obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                                exact ⟨by rw [hLen2], by rw [hLen2], rfl⟩
                              · simp only [hi, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h ⊢
                                obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                                exact ⟨by rw [hLen1], by rw [hLen1], rfl⟩
                            · dsimp only at h ⊢
                              split at h
                              · rename_i hEq1 _; cases hEq1
                              · rename_i hEq1 _; cases hEq1
                              · rename_i hEq; exact absurd (List.cons.inj hEq).1 h7a
                              · rename_i hEq; exact absurd (List.cons.inj hEq).1 h79
                              · simp only [Except.ok.injEq, Prod.mk.injEq] at h
                                obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3
                                split
                                · rename_i hEq1 _; cases hEq1
                                · rename_i hEq1 _; cases hEq1
                                · rename_i hEq; exact absurd (List.cons.inj hEq).1 h7a
                                · rename_i hEq; exact absurd (List.cons.inj hEq).1 h79
                                · rw [← hLen1]; rfl
          | none =>
              rw [hPV] at h; dsimp only at h
              rw [parsePushVal?_none_append x rest b hPV]; dsimp only
              by_cases h63 : x = 0x63
              · rw [if_pos h63] at h ⊢
                cases hT : parseOpsSpannedFuel fuel (pos + 1) rest true with
                | error e => rw [hT] at h; cases h
                | ok rT =>
                    rcases rT with ⟨thn, posThn, afterThn⟩
                    rw [hT] at h; dsimp only at h
                    cases afterThn with
                    | nil => cases h
                    | cons c cs =>
                        by_cases h67 : c = 0x67
                        · subst h67; simp only at h
                          have hT' := parseOpsSpannedFuel_stopTrue_mono_append fuel fuel' (pos + 1) rest b
                            thn posThn (0x67 :: cs) (Nat.le_of_succ_le_succ hLe) hB0 (by simp) hT
                          rw [hT']; simp only [List.cons_append]
                          cases hE : parseOpsSpannedFuel fuel (posThn + 1) cs true with
                          | error e => rw [hE] at h; cases h
                          | ok rE =>
                              rcases rE with ⟨els, posEls, afterEls⟩
                              rw [hE] at h; dsimp only at h
                              cases afterEls with
                              | nil => cases h
                              | cons c2 cs2 =>
                                  by_cases h68 : c2 = 0x68
                                  · subst h68; simp only at h
                                    have hE' := parseOpsSpannedFuel_stopTrue_mono_append fuel fuel' (posThn + 1) cs b
                                      els posEls (0x68 :: cs2) (Nat.le_of_succ_le_succ hLe) hB0 (by simp) hE
                                    rw [hE']; simp only [List.cons_append]
                                    injection h with hP; injection hP with h1 h2; injection h2 with h2 h3
                                    subst h1; subst h2; subst h3; rfl
                                  · split at h
                                    · rename_i hEq; exact absurd (List.cons.inj hEq).1 h68
                                    · cases h
                        · by_cases h68 : c = 0x68
                          · subst h68; simp only at h
                            have hT' := parseOpsSpannedFuel_stopTrue_mono_append fuel fuel' (pos + 1) rest b
                              thn posThn (0x68 :: cs) (Nat.le_of_succ_le_succ hLe) hB0 (by simp) hT
                            rw [hT']; simp only [List.cons_append]
                            injection h with hP; injection hP with h1 h2; injection h2 with h2 h3
                            subst h1; subst h2; subst h3; rfl
                          · split at h
                            · rename_i hEq; exact absurd (List.cons.inj hEq).1 h67
                            · rename_i hEq; exact absurd (List.cons.inj hEq).1 h68
                            · cases h
              · rw [if_neg h63] at h ⊢
                by_cases h64 : x = 0x64
                · rw [if_pos h64] at h ⊢
                  cases hT : parseOpsSpannedFuel fuel (pos + 1) rest true with
                  | error e => rw [hT] at h; cases h
                  | ok rT =>
                      rcases rT with ⟨thn, posThn, afterThn⟩
                      rw [hT] at h; dsimp only at h
                      cases afterThn with
                      | nil => cases h
                      | cons c cs =>
                          by_cases h67 : c = 0x67
                          · subst h67; simp only at h
                            have hT' := parseOpsSpannedFuel_stopTrue_mono_append fuel fuel' (pos + 1) rest b
                              thn posThn (0x67 :: cs) (Nat.le_of_succ_le_succ hLe) hB0 (by simp) hT
                            rw [hT']; simp only [List.cons_append]
                            cases hE : parseOpsSpannedFuel fuel (posThn + 1) cs true with
                            | error e => rw [hE] at h; cases h
                            | ok rE =>
                                rcases rE with ⟨els, posEls, afterEls⟩
                                rw [hE] at h; dsimp only at h
                                cases afterEls with
                                | nil => cases h
                                | cons c2 cs2 =>
                                    by_cases h68 : c2 = 0x68
                                    · subst h68; simp only at h
                                      have hE' := parseOpsSpannedFuel_stopTrue_mono_append fuel fuel' (posThn + 1) cs b
                                        els posEls (0x68 :: cs2) (Nat.le_of_succ_le_succ hLe) hB0 (by simp) hE
                                      rw [hE']; simp only [List.cons_append]
                                      injection h with hP; injection hP with h1 h2; injection h2 with h2 h3
                                      subst h1; subst h2; subst h3; rfl
                                    · split at h
                                      · rename_i hEq; exact absurd (List.cons.inj hEq).1 h68
                                      · cases h
                          · by_cases h68 : c = 0x68
                            · subst h68; simp only at h
                              have hT' := parseOpsSpannedFuel_stopTrue_mono_append fuel fuel' (pos + 1) rest b
                                thn posThn (0x68 :: cs) (Nat.le_of_succ_le_succ hLe) hB0 (by simp) hT
                              rw [hT']; simp only [List.cons_append]
                              injection h with hP; injection hP with h1 h2; injection h2 with h2 h3
                              subst h1; subst h2; subst h3; rfl
                            · split at h
                              · rename_i hEq; exact absurd (List.cons.inj hEq).1 h67
                              · rename_i hEq; exact absurd (List.cons.inj hEq).1 h68
                              · cases h
                · rw [if_neg h64] at h ⊢
                  cases h1 : Parse.parseStackOp1? x with
                  | none => rw [h1] at h; cases h
                  | some op =>
                      rw [h1] at h
                      injection h with hP; injection hP with h1' h2'; injection h2' with h2' h3'
                      subst h1'; subst h2'; subst h3'; rfl
where
  parseOpsSpannedFuel_stopTrue_mono_append :
      ∀ (fuel fuel' : Nat) (pos : Nat) (a b : List UInt8) (sops : List SpannedOp) (pos' : Nat) (tail : List UInt8),
        fuel ≤ fuel' →
        b.head? = some 0x00 →
        tail ≠ [] →
        parseOpsSpannedFuel fuel pos a true = .ok (sops, pos', tail) →
        parseOpsSpannedFuel fuel' pos (a ++ b) true = .ok (sops, pos', tail ++ b)
    | 0, _, _, _, _, _, _, _, _, _, _, h => by cases h
    | fuel + 1, fuel' + 1, pos, a, b, sops, pos', tail, hLe, hB0, hTailNe, h => by
        cases a with
        | nil =>
            simp [parseOpsSpannedFuel] at h
            exact absurd h.2.2 hTailNe
        | cons x rest =>
            simp only [List.cons_append]
            unfold parseOpsSpannedFuel at h ⊢
            by_cases hStop : x = 0x67 ∨ x = 0x68
            · simp only [hStop, true_and, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h ⊢
              obtain ⟨h1, h2, h3⟩ := h; subst h1; subst h2; subst h3; exact ⟨rfl, rfl, rfl⟩
            · simp only [hStop, true_and, ↓reduceIte] at h ⊢
              cases hS : parseStackOpSpannedFuel fuel pos (x :: rest) with
              | error e => rw [hS] at h; cases h
              | ok rS =>
                  rcases rS with ⟨sop, pos1, rest1⟩
                  rw [hS] at h; dsimp only at h
                  have hS' := parseStackOpSpannedFuel_mono_append fuel fuel' pos (x :: rest) b
                    sop pos1 rest1 (Nat.le_of_succ_le_succ hLe) hB0 hS
                  simp only [List.cons_append] at hS'
                  rw [hS']; dsimp only
                  cases hR : parseOpsSpannedFuel fuel pos1 rest1 true with
                  | error e => rw [hR] at h; cases h
                  | ok rR =>
                      rcases rR with ⟨sopsR, pos2, tail2⟩
                      rw [hR] at h; dsimp only at h
                      injection h with hP; injection hP with h1 h2; injection h2 with h2 h3
                      subst h1; subst h2; subst h3
                      have hR' := parseOpsSpannedFuel_stopTrue_mono_append fuel fuel' pos1 rest1 b
                        sopsR pos2 tail2 (Nat.le_of_succ_le_succ hLe) hB0 hTailNe hR
                      rw [hR']

private theorem parseOpsSpannedFuel_false_append :
    ∀ (fuel1 fuel2 : Nat) (pos : Nat) (a b : List UInt8)
      (sopsA sopsB : List SpannedOp) (posA posB : Nat),
      b.head? = some 0x00 →
      parseOpsSpannedFuel fuel1 pos a false = .ok (sopsA, posA, []) →
      (∀ f, fuel2 ≤ f → parseOpsSpannedFuel f posA b false = .ok (sopsB, posB, [])) →
      parseOpsSpannedFuel (fuel1 + fuel2) pos (a ++ b) false = .ok (sopsA ++ sopsB, posB, [])
  | 0, _, _, _, _, _, _, _, _, _, hA, _ => by cases hA
  | fuel1 + 1, fuel2, pos, a, b, sopsA, sopsB, posA, posB, hB0, hA, hB => by
      cases a with
      | nil =>
          simp only [parseOpsSpannedFuel, Except.ok.injEq, Prod.mk.injEq] at hA
          obtain ⟨h1, h2, _⟩ := hA; subst h1; subst h2
          simp only [List.nil_append]
          exact hB (fuel1 + 1 + fuel2) (by omega)
      | cons x rest =>
          simp only [List.cons_append, Nat.succ_add]
          unfold parseOpsSpannedFuel at hA ⊢
          simp only [Bool.false_eq_true, false_and, ↓reduceIte] at hA ⊢
          cases hS : parseStackOpSpannedFuel fuel1 pos (x :: rest) with
          | error e => rw [hS] at hA; cases hA
          | ok rS =>
              rcases rS with ⟨sop, pos1, rest1⟩
              rw [hS] at hA; dsimp only at hA
              cases hR : parseOpsSpannedFuel fuel1 pos1 rest1 false with
              | error e => rw [hR] at hA; cases hA
              | ok rR =>
                  rcases rR with ⟨sopsR, pos2, tail2⟩
                  rw [hR] at hA; dsimp only at hA
                  injection hA with hP; injection hP with h1 h2; injection h2 with h2 h3
                  subst h1; subst h2; subst h3
                  have hS' := parseStackOpSpannedFuel_mono_append fuel1 (fuel1 + fuel2) pos (x :: rest) b
                    sop pos1 rest1 (by omega) hB0 hS
                  simp only [List.cons_append] at hS'
                  rw [hS']; dsimp only
                  have hR' := parseOpsSpannedFuel_false_append fuel1 fuel2 pos1 rest1 b sopsR sopsB pos2 posB hB0 hR hB
                  rw [hR']; rfl

private theorem takeBytes_exact (xs rest : List UInt8) :
    Parse.takeBytes xs.length (xs ++ rest) = .ok (xs, rest) := by
  induction xs with
  | nil => rfl
  | cons x tl ih =>
      simp only [List.length_cons, List.cons_append, Parse.takeBytes, Bind.bind, Except.bind, ih]

private theorem u16_or_shift_eq (n : Nat) (h : n ≤ 0xffff) :
    (n % 256) ||| (((n / 256) % 256) <<< 8) = n := by
  apply Nat.eq_of_testBit_eq; intro i
  rw [Nat.testBit_or, Nat.testBit_shiftLeft, show (256 : Nat) = 2 ^ 8 from rfl,
    Nat.testBit_mod_two_pow, Nat.testBit_mod_two_pow,
    show n / 2 ^ 8 = n >>> 8 from (Nat.shiftRight_eq_div_pow n 8).symm, Nat.testBit_shiftRight]
  by_cases h8 : i < 8
  · simp [h8, show ¬ (8 ≤ i) by omega]
  · by_cases h16 : i < 16
    · have hSub : i - 8 < 8 := by omega
      have hAdd : 8 + (i - 8) = i := by omega
      simp [h8, show 8 ≤ i by omega, hSub, hAdd]
    · have hN : n < 2 ^ i := Nat.lt_of_lt_of_le (by omega : n < 2 ^ 16) (Nat.pow_le_pow_right (by decide) (by omega))
      simp [h8, show ¬ (i - 8 < 8) by omega, Nat.testBit_lt_two_pow hN]

private theorem u32_or_shift_eq (n : Nat) (h : n < 2 ^ 32) :
    (n % 256) ||| (((n / 256) % 256) <<< 8) ||| (((n / 65536) % 256) <<< 16) ||| (((n / 16777216) % 256) <<< 24) = n := by
  apply Nat.eq_of_testBit_eq; intro i
  rw [Nat.testBit_or, Nat.testBit_or, Nat.testBit_or,
    Nat.testBit_shiftLeft, Nat.testBit_shiftLeft, Nat.testBit_shiftLeft,
    show (256 : Nat) = 2 ^ 8 from rfl, show (65536 : Nat) = 2 ^ 16 from rfl, show (16777216 : Nat) = 2 ^ 24 from rfl,
    Nat.testBit_mod_two_pow, Nat.testBit_mod_two_pow, Nat.testBit_mod_two_pow, Nat.testBit_mod_two_pow,
    show n / 2 ^ 8 = n >>> 8 from (Nat.shiftRight_eq_div_pow n 8).symm,
    show n / 2 ^ 16 = n >>> 16 from (Nat.shiftRight_eq_div_pow n 16).symm,
    show n / 2 ^ 24 = n >>> 24 from (Nat.shiftRight_eq_div_pow n 24).symm,
    Nat.testBit_shiftRight, Nat.testBit_shiftRight, Nat.testBit_shiftRight]
  by_cases h8 : i < 8
  · simp [h8, show ¬ (8 ≤ i) by omega, show ¬ (16 ≤ i) by omega, show ¬ (24 ≤ i) by omega]
  · by_cases h16 : i < 16
    · have hS : i - 8 < 8 := by omega
      have hA : 8 + (i - 8) = i := by omega
      simp [h8, show 8 ≤ i by omega, show ¬ (16 ≤ i) by omega, show ¬ (24 ≤ i) by omega, hS, hA]
    · by_cases h24 : i < 24
      · have hS : i - 16 < 8 := by omega
        have hA : 16 + (i - 16) = i := by omega
        simp [h8, show ¬ (i - 8 < 8) by omega, show 16 ≤ i by omega, show ¬ (24 ≤ i) by omega, hS, hA]
      · by_cases h32 : i < 32
        · have hS : i - 24 < 8 := by omega
          have hA : 24 + (i - 24) = i := by omega
          simp [h8, show ¬ (i - 8 < 8) by omega, show ¬ (i - 16 < 8) by omega, show 24 ≤ i by omega, hS, hA]
        · have hN : n < 2 ^ i := Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) (by omega))
          simp [h8, show ¬ (i - 8 < 8) by omega, show ¬ (i - 16 < 8) by omega, show ¬ (i - 24 < 8) by omega,
            Nat.testBit_lt_two_pow hN]

private theorem parsePushVal?_sdkEncodePushData (data : ByteArray) (rest : List UInt8)
    (hLt : data.size < 2 ^ 32) :
    ∃ pv : PushVal,
      Parse.parsePushVal? ((sdkEncodePushData data).toList ++ rest) = some (.ok (pv, rest)) := by
  have hLen : data.toList.length = data.size := by
    rw [Parse.ByteArray.toList_eq_data_toList, Array.length_toList]; rfl
  unfold sdkEncodePushData
  by_cases h0 : data.size = 0
  · simp only [show (data.size == 0) = true from beq_iff_eq.mpr h0, ↓reduceIte,
      Parse.ByteArray.toList_eq_data_toList]
    refine ⟨.bigint 0, ?_⟩
    change Parse.parsePushVal? (0x00 :: rest) = some (.ok (.bigint 0, rest))
    rfl
  · simp only [show (data.size == 0) = false from beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte]
    by_cases h75 : data.size ≤ 75
    · rw [if_pos h75, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
      refine ⟨Parse.decodeLiteralPush data.toList, ?_⟩
      change Parse.parsePushVal? (UInt8.ofNat data.size :: (data.toList ++ rest)) = _
      unfold Parse.parsePushVal?; dsimp only
      have hB := uint8_ofNat_toNat_d data.size (by omega)
      rw [hB, if_neg (by omega), if_neg (by omega), if_neg (by omega), if_pos (by omega)]
      simp only [Option.some.injEq, Bind.bind, Except.bind]
      rw [← hLen, takeBytes_exact]
    · rw [if_neg h75]
      by_cases h255 : data.size ≤ 0xff
      · rw [if_pos h255, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
        refine ⟨Parse.decodeLiteralPush data.toList, ?_⟩
        change Parse.parsePushVal? (0x4c :: UInt8.ofNat data.size :: (data.toList ++ rest)) = _
        unfold Parse.parsePushVal?; dsimp only
        have hB := uint8_ofNat_toNat_d data.size (by omega)
        simp only [show (0x4c : UInt8).toNat = 0x4c from rfl,
          show ¬ (0x4c = 0) by decide, show ¬ (0x4c = 0x4f) by decide,
          show ¬ (0x51 ≤ 0x4c ∧ 0x4c ≤ 0x60) by decide, show ¬ (1 ≤ 0x4c ∧ 0x4c ≤ 0x4b) by decide,
          ↓reduceIte, Parse.parsePushdata1, hB, Option.some.injEq, Bind.bind, Except.bind]
        rw [← hLen, takeBytes_exact]
      · rw [if_neg h255]
        by_cases h65535 : data.size ≤ 0xffff
        · rw [if_pos h65535, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
          refine ⟨Parse.decodeLiteralPush data.toList, ?_⟩
          change Parse.parsePushVal?
            (0x4d :: UInt8.ofNat (data.size % 256) :: UInt8.ofNat ((data.size / 256) % 256) :: (data.toList ++ rest)) = _
          unfold Parse.parsePushVal?; dsimp only
          have hB0 := uint8_ofNat_toNat_d (data.size % 256) (Nat.mod_lt _ (by decide))
          have hB1 := uint8_ofNat_toNat_d ((data.size / 256) % 256) (Nat.mod_lt _ (by decide))
          have hSum : (data.size % 256) ||| (((data.size / 256) % 256) <<< 8) = data.size :=
            u16_or_shift_eq data.size h65535
          simp only [show (0x4d : UInt8).toNat = 0x4d from rfl,
            show ¬ (0x4d = 0) by decide, show ¬ (0x4d = 0x4f) by decide,
            show ¬ (0x51 ≤ 0x4d ∧ 0x4d ≤ 0x60) by decide, show ¬ (1 ≤ 0x4d ∧ 0x4d ≤ 0x4b) by decide,
            show ¬ (0x4d = 0x4c) by decide, ↓reduceIte, Parse.parsePushdata2, hB0, hB1, hSum,
            Option.some.injEq, Bind.bind, Except.bind]
          rw [← hLen, takeBytes_exact]
        · rw [if_neg h65535, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
          refine ⟨Parse.decodeLiteralPush data.toList, ?_⟩
          change Parse.parsePushVal?
            (0x4e :: UInt8.ofNat (data.size % 256) :: UInt8.ofNat ((data.size / 256) % 256) ::
              UInt8.ofNat ((data.size / 65536) % 256) :: UInt8.ofNat ((data.size / 16777216) % 256) ::
              (data.toList ++ rest)) = _
          unfold Parse.parsePushVal?; dsimp only
          have hB0 := uint8_ofNat_toNat_d (data.size % 256) (Nat.mod_lt _ (by decide))
          have hB1 := uint8_ofNat_toNat_d ((data.size / 256) % 256) (Nat.mod_lt _ (by decide))
          have hB2 := uint8_ofNat_toNat_d ((data.size / 65536) % 256) (Nat.mod_lt _ (by decide))
          have hB3 := uint8_ofNat_toNat_d ((data.size / 16777216) % 256) (Nat.mod_lt _ (by decide))
          have hSum : (data.size % 256) ||| (((data.size / 256) % 256) <<< 8) |||
              (((data.size / 65536) % 256) <<< 16) ||| (((data.size / 16777216) % 256) <<< 24) = data.size :=
            u32_or_shift_eq data.size hLt
          simp only [show (0x4e : UInt8).toNat = 0x4e from rfl,
            show ¬ (0x4e = 0) by decide, show ¬ (0x4e = 0x4f) by decide,
            show ¬ (0x51 ≤ 0x4e ∧ 0x4e ≤ 0x60) by decide, show ¬ (1 ≤ 0x4e ∧ 0x4e ≤ 0x4b) by decide,
            show ¬ (0x4e = 0x4c) by decide, show ¬ (0x4e = 0x4d) by decide, ↓reduceIte,
            Parse.parsePushdata4, hB0, hB1, hB2, hB3, hSum,
            Option.some.injEq, Bind.bind, Except.bind]
          rw [← hLen, takeBytes_exact]

private theorem sdkEncodePushData_head_le_4e (data : ByteArray) :
    ∃ b0 rest, (sdkEncodePushData data).toList = b0 :: rest ∧ b0.toNat ≤ 0x4e := by
  unfold sdkEncodePushData
  by_cases h0 : data.size = 0
  · simp only [show (data.size == 0) = true from beq_iff_eq.mpr h0, ↓reduceIte,
      Parse.ByteArray.toList_eq_data_toList]
    exact ⟨0x00, [], rfl, by decide⟩
  · simp only [show (data.size == 0) = false from beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte]
    by_cases h75 : data.size ≤ 75
    · rw [if_pos h75, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
      exact ⟨UInt8.ofNat data.size, data.toList, rfl, by rw [uint8_ofNat_toNat_d _ (by omega)]; omega⟩
    · rw [if_neg h75]
      by_cases h255 : data.size ≤ 0xff
      · rw [if_pos h255, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
        exact ⟨0x4c, UInt8.ofNat data.size :: data.toList, rfl, by decide⟩
      · rw [if_neg h255]
        by_cases h65535 : data.size ≤ 0xffff
        · rw [if_pos h65535, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
          exact ⟨0x4d, _, rfl, by decide⟩
        · rw [if_neg h65535, Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList]
          exact ⟨0x4e, _, rfl, by decide⟩

private theorem parseStackOpSpannedFuel_sdkPush (fuel pos : Nat) (data : ByteArray)
    (nextB : UInt8) (tail : List UInt8)
    (hLt : data.size < 2 ^ 32) (hNe79 : nextB ≠ 0x79) (hNe7a : nextB ≠ 0x7a) :
    ∃ sop pos',
      parseStackOpSpannedFuel (fuel + 1) pos ((sdkEncodePushData data).toList ++ nextB :: tail) =
        .ok (sop, pos', nextB :: tail) := by
  obtain ⟨pv, hPV⟩ := parsePushVal?_sdkEncodePushData data (nextB :: tail) hLt
  obtain ⟨b0, bRest, hEq, _⟩ := sdkEncodePushData_head_le_4e data
  rw [hEq, List.cons_append] at hPV ⊢
  unfold parseStackOpSpannedFuel
  rw [hPV]; dsimp only
  cases pv with
  | bool _ => exact ⟨_, _, rfl⟩
  | bigint _ =>
      split
      · rename_i hC; exact absurd (List.cons.inj hC).1 hNe7a
      · rename_i hC; exact absurd (List.cons.inj hC).1 hNe79
      · rename_i hC _; cases hC
      · rename_i hC _; cases hC
      · exact ⟨_, _, rfl⟩
  | bytes _ =>
      split
      · rename_i hC _; cases hC
      · rename_i hC _; cases hC
      · rename_i hC; exact absurd (List.cons.inj hC).1 hNe7a
      · rename_i hC; exact absurd (List.cons.inj hC).1 hNe79
      · exact ⟨_, _, rfl⟩

private theorem parseOpsSpannedFuel_sdkBuildInscriptionEnvelope
    (ins : SdkInscription) (pos : Nat)
    (hCt : ins.contentType.size < 2 ^ 32) (hData : ins.data.size < 2 ^ 32) :
    ∃ (envBody : List SpannedOp) (endPos : Nat),
      ∀ f, 10 ≤ f →
        parseOpsSpannedFuel f pos (sdkBuildInscriptionEnvelope ins).toList false =
          .ok ([.leaf (.push (.bigint 0)) pos (pos + 1) false, .ifOp envBody none (pos + 1) endPos], endPos, []) := by
  let ctPush := (sdkEncodePushData ins.contentType).toList
  let dPush := (sdkEncodePushData ins.data).toList
  obtain ⟨ctB0, ctRest, hCtEq, hCtLe⟩ := sdkEncodePushData_head_le_4e ins.contentType
  obtain ⟨dB0, dRest, hDEq, hDLe⟩ := sdkEncodePushData_head_le_4e ins.data
  have hCtEq' : ctPush = ctB0 :: ctRest := hCtEq
  have hDEq' : dPush = dB0 :: dRest := hDEq
  have hEnvList : (sdkBuildInscriptionEnvelope ins).toList =
      0x00 :: 0x63 :: 0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68]))) := by
    unfold sdkBuildInscriptionEnvelope
    simp only [Parse.ByteArray.toList_append, List.append_assoc, ctPush, dPush]
    have h1 : (ByteArray.mk #[0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51]).toList =
        [0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51] := by rw [Parse.ByteArray.toList_eq_data_toList]
    have h2 : (ByteArray.mk #[0x00]).toList = [0x00] := by rw [Parse.ByteArray.toList_eq_data_toList]
    have h3 : (ByteArray.mk #[0x68]).toList = [0x68] := by rw [Parse.ByteArray.toList_eq_data_toList]
    rw [h1, h2, h3]; rfl
  obtain ⟨sopCt, posCt, hParseCt⟩ :=
    parseStackOpSpannedFuel_sdkPush 0 (pos + 7) ins.contentType 0x00 (dPush ++ [0x68]) hCt (by decide) (by decide)
  obtain ⟨sopD, posD, hParseD⟩ :=
    parseStackOpSpannedFuel_sdkPush 0 (posCt + 1) ins.data 0x68 [] hData (by decide) (by decide)
  -- The body inside `OP_IF .. OP_ENDIF` is independent of fuel (for `f ≥ 10`)!
  let ordOp : SpannedOp := .leaf (.push (Parse.decodeLiteralPush [0x6f, 0x72, 0x64])) (pos + 2) (pos + 6) false
  let oneOp : SpannedOp := .leaf (.push (.bigint 1)) (pos + 6) (pos + 7) false
  let zeroOp : SpannedOp := .leaf (.push (.bigint 0)) posCt (posCt + 1) false
  refine ⟨[ordOp, oneOp, sopCt, zeroOp, sopD], posD + 1, ?_⟩
  intro f hf
  obtain ⟨k, rfl⟩ : ∃ k, f = k + 10 := ⟨f - 10, by omega⟩
  rw [hEnvList]
  -- Outer op 1: `0x00` followed by `0x63`
  have hStep0 : parseStackOpSpannedFuel (k + 9) pos
      (0x00 :: 0x63 :: 0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) =
      .ok (.leaf (.push (.bigint 0)) pos (pos + 1) false, pos + 1,
           0x63 :: 0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) := by
    unfold parseStackOpSpannedFuel
    have hPV0 : Parse.parsePushVal? (0x00 :: 0x63 :: 0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) =
        some (.ok (.bigint 0, 0x63 :: 0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68]))))) := rfl
    rw [hPV0]; dsimp only
    have hSub : (0x00 :: 0x63 :: 0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))).length -
        (0x63 :: 0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))).length = 1 := by simp
    rw [hSub]; simp [isNonMinimalPushHead]
  -- Inner body inside `0x63`:
  have hIn1 : parseStackOpSpannedFuel (k + 6) (pos + 2)
      (0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) =
      .ok (ordOp, pos + 6, 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) := by
    unfold parseStackOpSpannedFuel
    have hPV1 : Parse.parsePushVal? (0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) =
        some (.ok (Parse.decodeLiteralPush [0x6f, 0x72, 0x64], 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68]))))) := rfl
    rw [hPV1]; dsimp only
    have hSub : (0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))).length -
        (0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))).length = 4 := by simp
    rw [hSub]; simp [ordOp, isNonMinimalPushHead, Nat.add_assoc]
  have hIn2 : parseStackOpSpannedFuel (k + 5) (pos + 6) (0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) =
      .ok (oneOp, pos + 7, ctPush ++ (0x00 :: (dPush ++ [0x68]))) := by
    unfold parseStackOpSpannedFuel
    have hPV2 : Parse.parsePushVal? (0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) =
        some (.ok (.bigint 1, ctPush ++ (0x00 :: (dPush ++ [0x68])))) := rfl
    rw [hPV2]; dsimp only
    rw [hCtEq', List.cons_append]
    have hNe7a : ctB0 ≠ 0x7a := by intro h; rw [h] at hCtLe; exact absurd hCtLe (by decide)
    have hNe79 : ctB0 ≠ 0x79 := by intro h; rw [h] at hCtLe; exact absurd hCtLe (by decide)
    split
    · rename_i hC; exact absurd (List.cons.inj hC).1 hNe7a
    · rename_i hC; exact absurd (List.cons.inj hC).1 hNe79
    · rename_i hC _; cases hC
    · rename_i hC _; cases hC
    · have hSub : (0x51 :: ctB0 :: (ctRest ++ 0x00 :: (dPush ++ [0x68]))).length -
          (ctB0 :: (ctRest ++ 0x00 :: (dPush ++ [0x68]))).length = 1 := by simp
      rw [hSub]; simp [oneOp, isNonMinimalPushHead]
  have hIn3 : parseStackOpSpannedFuel (k + 4) (pos + 7) (ctPush ++ (0x00 :: (dPush ++ [0x68]))) =
      .ok (sopCt, posCt, 0x00 :: (dPush ++ [0x68])) := by
    obtain ⟨pvCt, hPVCt⟩ := parsePushVal?_sdkEncodePushData ins.contentType (0x00 :: (dPush ++ [0x68])) hCt
    have hUnf : ∀ m, parseStackOpSpannedFuel (m + 1) (pos + 7) (ctPush ++ 0x00 :: (dPush ++ [0x68])) =
        parseStackOpSpannedFuel 1 (pos + 7) (ctPush ++ 0x00 :: (dPush ++ [0x68])) := by
      intro m
      rw [hCtEq, List.cons_append] at hPVCt
      rw [hCtEq', List.cons_append]
      unfold parseStackOpSpannedFuel; rw [hPVCt]
    rw [hUnf (k + 3)]; exact hParseCt
  have hIn4 : parseStackOpSpannedFuel (k + 3) posCt (0x00 :: (dPush ++ [0x68])) =
      .ok (zeroOp, posCt + 1, dPush ++ [0x68]) := by
    unfold parseStackOpSpannedFuel
    have hPV4 : Parse.parsePushVal? (0x00 :: (dPush ++ [0x68])) = some (.ok (.bigint 0, dPush ++ [0x68])) := rfl
    rw [hPV4]; dsimp only
    rw [hDEq', List.cons_append]
    have hNe7a : dB0 ≠ 0x7a := by intro h; rw [h] at hDLe; exact absurd hDLe (by decide)
    have hNe79 : dB0 ≠ 0x79 := by intro h; rw [h] at hDLe; exact absurd hDLe (by decide)
    split
    · rename_i hC; exact absurd (List.cons.inj hC).1 hNe7a
    · rename_i hC; exact absurd (List.cons.inj hC).1 hNe79
    · rename_i hC _; cases hC
    · rename_i hC _; cases hC
    · have hSub : (0x00 :: dB0 :: (dRest ++ [0x68])).length - (dB0 :: (dRest ++ [0x68])).length = 1 := by simp
      rw [hSub]; simp [zeroOp, isNonMinimalPushHead]
  have hIn5 : parseStackOpSpannedFuel (k + 2) (posCt + 1) (dPush ++ [0x68]) =
      .ok (sopD, posD, [0x68]) := by
    obtain ⟨pvD, hPVD⟩ := parsePushVal?_sdkEncodePushData ins.data [0x68] hData
    have hUnf : ∀ m, parseStackOpSpannedFuel (m + 1) (posCt + 1) (dPush ++ [0x68]) =
        parseStackOpSpannedFuel 1 (posCt + 1) (dPush ++ [0x68]) := by
      intro m
      rw [hDEq, List.cons_append] at hPVD
      rw [hDEq', List.cons_append]
      unfold parseStackOpSpannedFuel; rw [hPVD]
    rw [hUnf (k + 1)]; exact hParseD
  -- Assemble inner `parseOpsSpannedFuel (k + 7) (pos + 2) ... true`
  have hBody : parseOpsSpannedFuel (k + 7) (pos + 2)
      (0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) true =
      .ok ([ordOp, oneOp, sopCt, zeroOp, sopD], posD, [0x68]) := by
    rw [parseOpsSpannedFuel, if_neg (by decide), hIn1]; dsimp only
    rw [parseOpsSpannedFuel, if_neg (by decide), hIn2]; dsimp only
    rw [hCtEq', List.cons_append] at hIn3 ⊢
    have hCtNotStop : ¬ (true = true ∧ (ctB0 = (0x67 : UInt8) ∨ ctB0 = 0x68)) := by
      rintro ⟨_, h1 | h2⟩
      · rw [h1] at hCtLe; exact absurd hCtLe (by decide)
      · rw [h2] at hCtLe; exact absurd hCtLe (by decide)
    rw [parseOpsSpannedFuel, if_neg hCtNotStop, hIn3]; dsimp only
    rw [parseOpsSpannedFuel, if_neg (by decide), hIn4]; dsimp only
    rw [hDEq', List.cons_append] at hIn5 ⊢
    have hDNotStop : ¬ (true = true ∧ (dB0 = (0x67 : UInt8) ∨ dB0 = 0x68)) := by
      rintro ⟨_, h1 | h2⟩
      · rw [h1] at hDLe; exact absurd hDLe (by decide)
      · rw [h2] at hDLe; exact absurd hDLe (by decide)
    rw [parseOpsSpannedFuel, if_neg hDNotStop, hIn5]; dsimp only
    rw [parseOpsSpannedFuel]; simp
  have hStep1 : parseStackOpSpannedFuel (k + 8) (pos + 1)
      (0x63 :: 0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) =
      .ok (.ifOp [ordOp, oneOp, sopCt, zeroOp, sopD] none (pos + 1) (posD + 1), posD + 1, []) := by
    unfold parseStackOpSpannedFuel
    have hPVIf : Parse.parsePushVal? (0x63 :: 0x03 :: 0x6f :: 0x72 :: 0x64 :: 0x51 :: (ctPush ++ (0x00 :: (dPush ++ [0x68])))) = none := rfl
    rw [hPVIf]; dsimp only; rw [if_pos rfl, hBody]; rfl
  rw [parseOpsSpannedFuel]; simp only [Bool.false_eq_true, false_and, ↓reduceIte, hStep0]
  rw [parseOpsSpannedFuel]; simp only [Bool.false_eq_true, false_and, ↓reduceIte, hStep1]
  rw [parseOpsSpannedFuel]

private theorem runBsvConsensusSpannedOpsAux_halted (env : BsvConsensusEnv)
    (sops : List SpannedOp) (s : StackState) (hH : env.halted = true) :
    runBsvConsensusSpannedOpsAux env sops s = .ok (s, env) := by
  cases sops with
  | nil => rw [runBsvConsensusSpannedOpsAux]
  | cons sop rest =>
      cases sop with
      | ifOp _ _ _ _ => rw [runBsvConsensusSpannedOpsAux, if_pos hH]
      | leaf op _ _ _ =>
          by_cases hCS : op = .opcode "OP_CODESEPARATOR"
          · subst hCS; rw [runBsvConsensusSpannedOpsAux, if_pos hH]
          · rw [runBsvConsensusSpannedOpsAux, if_pos hH]
            exact hCS

private theorem runBsvConsensusSpannedOpsAux_append (env : BsvConsensusEnv) (sops1 sops2 : List SpannedOp) (s : StackState) :
    runBsvConsensusSpannedOpsAux env (sops1 ++ sops2) s =
      match runBsvConsensusSpannedOpsAux env sops1 s with
      | .error e => .error e
      | .ok (s', env') => runBsvConsensusSpannedOpsAux env' sops2 s' := by
  induction sops1 generalizing env s with
  | nil => simp [runBsvConsensusSpannedOpsAux]
  | cons sop rest ih =>
      cases sop with
      | ifOp thn els st en =>
          simp only [List.cons_append]
          rw [runBsvConsensusSpannedOpsAux, runBsvConsensusSpannedOpsAux]
          by_cases hH : env.halted = true
          · rw [if_pos hH, if_pos hH]; dsimp only
            exact (runBsvConsensusSpannedOpsAux_halted env sops2 s hH).symm
          · rw [if_neg hH, if_neg hH]
            cases hPop : s.pop? with
            | none => rfl
            | some p =>
                rcases p with ⟨v, s'⟩; dsimp only
                by_cases hMI : (env.flags.requireMinimalIf && !isMinimalIfVal v) = true
                · rw [if_pos hMI, if_pos hMI]
                · rw [if_neg hMI, if_neg hMI]
                  cases hB : asBool? v with
                  | none => rfl
                  | some b =>
                      cases b with
                      | true =>
                          dsimp only
                          cases hT : runBsvConsensusSpannedOpsAux env thn s' with
                          | error e => rfl
                          | ok rT =>
                              rcases rT with ⟨s'', env''⟩; dsimp only
                              by_cases hH2 : env''.halted = true
                              · rw [if_pos hH2, if_pos hH2]; dsimp only
                                exact (runBsvConsensusSpannedOpsAux_halted env'' sops2 s'' hH2).symm
                              · rw [if_neg hH2, if_neg hH2]; exact ih env'' s''
                      | false =>
                          dsimp only
                          cases els with
                          | none => dsimp only; exact ih env s'
                          | some elsB =>
                              dsimp only
                              cases hE : runBsvConsensusSpannedOpsAux env elsB s' with
                              | error e => rfl
                              | ok rE =>
                                  rcases rE with ⟨s'', env''⟩; dsimp only
                                  by_cases hH2 : env''.halted = true
                                  · rw [if_pos hH2, if_pos hH2]; dsimp only
                                    exact (runBsvConsensusSpannedOpsAux_halted env'' sops2 s'' hH2).symm
                                  · rw [if_neg hH2, if_neg hH2]; exact ih env'' s''
      | leaf op st en nm nmp =>
          simp only [List.cons_append]
          by_cases hCS : op = .opcode "OP_CODESEPARATOR"
          · subst hCS
            rw [runBsvConsensusSpannedOpsAux, runBsvConsensusSpannedOpsAux]
            by_cases hH : env.halted = true
            · rw [if_pos hH, if_pos hH]; dsimp only
              exact (runBsvConsensusSpannedOpsAux_halted env sops2 s hH).symm
            · rw [if_neg hH, if_neg hH]
              by_cases hRet : (env.flags.postGenesis && isOpReturnOp (.opcode "OP_CODESEPARATOR")) = true
              · rw [if_pos hRet, if_pos hRet]; dsimp only
                exact (runBsvConsensusSpannedOpsAux_halted _ sops2 s rfl).symm
              · rw [if_neg hRet, if_neg hRet]
                by_cases hNm : (env.flags.requireMinimalNum && nm) = true
                · rw [if_pos hNm, if_pos hNm]
                · rw [if_neg hNm, if_neg hNm]
                  by_cases hNmp : (env.flags.requireMinimalPush && nmp) = true
                  · rw [if_pos hNmp, if_pos hNmp]
                  · rw [if_neg hNmp, if_neg hNmp]
                    cases hSt : stepBsvConsensusNonIf env (.opcode "OP_CODESEPARATOR") s with
                    | error e => rfl
                    | ok s' => dsimp only; exact ih _ s'
          · rw [runBsvConsensusSpannedOpsAux, runBsvConsensusSpannedOpsAux]
            · by_cases hH : env.halted = true
              · rw [if_pos hH, if_pos hH]; dsimp only
                exact (runBsvConsensusSpannedOpsAux_halted env sops2 s hH).symm
              · rw [if_neg hH, if_neg hH]
                by_cases hRet : (env.flags.postGenesis && isOpReturnOp op) = true
                · rw [if_pos hRet, if_pos hRet]; dsimp only
                  exact (runBsvConsensusSpannedOpsAux_halted _ sops2 s rfl).symm
                · rw [if_neg hRet, if_neg hRet]
                  by_cases hNm : (env.flags.requireMinimalNum && nm) = true
                  · rw [if_pos hNm, if_pos hNm]
                  · rw [if_neg hNm, if_neg hNm]
                    by_cases hNmp : (env.flags.requireMinimalPush && nmp) = true
                    · rw [if_pos hNmp, if_pos hNmp]
                    · rw [if_neg hNmp, if_neg hNmp]
                      cases hSt : stepBsvConsensusNonIf env op s with
                      | error e => rfl
                      | ok s' => dsimp only; exact ih _ s'
            · exact hCS
            · exact hCS

private theorem runBsvConsensusSpannedOpsAux_falseIf_noop
    (env : BsvConsensusEnv) (body : List SpannedOp) (p0 p1 p2 : Nat) (s : StackState) :
    runBsvConsensusSpannedOpsAux env
      [.leaf (.push (.bigint 0)) p0 p1 false false, .ifOp body none p1 p2] s = .ok (s, env) := by
  rw [runBsvConsensusSpannedOpsAux]
  · by_cases hH : env.halted = true
    · rw [if_pos hH]
    · rw [if_neg hH]
      simp only [isOpReturnOp, Bool.and_false, Bool.false_eq_true, ↓reduceIte,
        stepBsvConsensusNonIf, stepNonIf, StackState.push]
      rw [runBsvConsensusSpannedOpsAux]
      simp only [hH, isMinimalIfVal, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte,
        StackState.pop?, asBool?, runBsvConsensusSpannedOpsAux]
      have hDec : decide ((0 : Int) ≠ 0) = false := by decide
      rw [hDec]
  · intro h; cases h

/-- **Wave 70 Theorem 6 (`runBsvConsensusBytes_append_sdkInscriptionEnvelope`, Zero-`hParse` Inscription No-Op):**
For ANY `env` with `postGenesis = true`, ANY `codeBytes` that is `codePrefixCleanForOpReturn` and parses cleanly
under `parseScriptWithOffsets`, ANY 1sat ordinals inscription `ins : SdkInscription` (`< 2^32` bytes),
and ANY `stateTail? : Option ByteArray`, appending `sdkBuildInscriptionEnvelope ins` (plus optional
`OP_RETURN <stateTail>`) leaves `runBsvConsensusBytes env` **bit-for-bit invariant**! -/
theorem runBsvConsensusBytes_append_sdkInscriptionEnvelope
    (env : BsvConsensusEnv) (codeBytes : ByteArray) (ins : SdkInscription) (stateTail? : Option ByteArray)
    (s : StackState)
    (hPG : env.flags.postGenesis = true)
    (hClean : codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hCt : ins.contentType.size < 2 ^ 32) (hData : ins.data.size < 2 ^ 32)
    (sopsCode : List SpannedOp) (hParseCode : parseScriptWithOffsets codeBytes = .ok sopsCode) :
    runBsvConsensusBytes env
      (assembleDeployedLockingScript (codeBytes ++ sdkBuildInscriptionEnvelope ins) stateTail?) s =
      runBsvConsensusBytes env codeBytes s := by
  let envBytes := sdkBuildInscriptionEnvelope ins
  have hEnvClean : codePrefixCleanForOpReturn envBytes.toList 0 = true :=
    sdkBuildInscriptionEnvelope_cleanForOpReturn ins hCt hData
  have hCodePartClean : codePrefixCleanForOpReturn (codeBytes ++ envBytes).toList 0 = true := by
    rw [Parse.ByteArray.toList_append]
    exact codePrefixCleanForOpReturn_append codeBytes.toList envBytes.toList hClean hEnvClean
  have hSplitFull : (splitTopLevelOpReturn (assembleDeployedLockingScript (codeBytes ++ envBytes) stateTail?)).1 =
      codeBytes ++ envBytes := by
    cases stateTail? with
    | none =>
        simpa [assembleDeployedLockingScript] using
          congrArg Prod.fst (splitTopLevelOpReturn_clean_self (codeBytes ++ envBytes) hCodePartClean)
    | some tail =>
        simpa [assembleDeployedLockingScript] using
          congrArg Prod.fst (splitTopLevelOpReturn_append_opReturn (codeBytes ++ envBytes) tail hCodePartClean)
  have hSplitCode : (splitTopLevelOpReturn codeBytes).1 = codeBytes :=
    congrArg Prod.fst (splitTopLevelOpReturn_clean_self codeBytes hClean)
  -- Recover `parseOpsSpannedFuel (codeBytes.toList.length + 1) 0 codeBytes.toList false = .ok (sopsCode, posC, [])`
  unfold parseScriptWithOffsets parseOpsSpanned at hParseCode
  cases hPF : parseOpsSpannedFuel (codeBytes.toList.length + 1) 0 codeBytes.toList false with
  | error e => rw [hPF] at hParseCode; cases hParseCode
  | ok rC =>
      rcases rC with ⟨sopsC, posC, tailC⟩
      rw [hPF] at hParseCode
      cases tailC with
      | cons _ _ => cases hParseCode
      | nil =>
          injection hParseCode with hEqC; subst hEqC
          obtain ⟨envBody, endPos, hParseEnv⟩ := parseOpsSpannedFuel_sdkBuildInscriptionEnvelope ins posC hCt hData
          have hEnvHead : envBytes.toList.head? = some 0x00 := by
            unfold envBytes sdkBuildInscriptionEnvelope
            simp only [Parse.ByteArray.toList_append, List.append_assoc]
            have h1 : (ByteArray.mk #[0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51]).toList =
                [0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51] := by rw [Parse.ByteArray.toList_eq_data_toList]
            rw [h1]; rfl
          have hEnvLenGe10 : 10 ≤ envBytes.toList.length := by
            have hLen : envBytes.toList.length = envBytes.size := by
              rw [Parse.ByteArray.toList_eq_data_toList, Array.length_toList]; rfl
            rw [hLen]
            unfold envBytes sdkBuildInscriptionEnvelope
            have hSz1 : (ByteArray.mk #[0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51]).size = 7 := rfl
            have hSz2 : (ByteArray.mk #[0x00]).size = 1 := rfl
            have hSz3 : (ByteArray.mk #[0x68]).size = 1 := rfl
            have hPos : ∀ d : ByteArray, 1 ≤ (sdkEncodePushData d).size := by
              intro d; unfold sdkEncodePushData; dsimp only
              split
              · change 1 ≤ 1; omega
              · split
                · simp only [ByteArray.size_append]; change 1 ≤ 1 + d.size; omega
                · split
                  · simp only [ByteArray.size_append]; change 1 ≤ 2 + d.size; omega
                  · split
                    · simp only [ByteArray.size_append]; change 1 ≤ 3 + d.size; omega
                    · simp only [ByteArray.size_append]; change 1 ≤ 5 + d.size; omega
            have hP1 := hPos ins.contentType
            have hP2 := hPos ins.data
            simp only [ByteArray.size_append, hSz1, hSz2, hSz3]; omega
          have hParseApp : parseScriptWithOffsets (codeBytes ++ envBytes) =
              .ok (sopsC ++ [.leaf (.push (.bigint 0)) posC (posC + 1) false false, .ifOp envBody none (posC + 1) endPos]) := by
            unfold parseScriptWithOffsets parseOpsSpanned
            rw [Parse.ByteArray.toList_append, List.length_append]
            have hFuelEq : codeBytes.toList.length + envBytes.toList.length + 1 =
                (codeBytes.toList.length + 1) + envBytes.toList.length := by omega
            rw [hFuelEq, parseOpsSpannedFuel_false_append (codeBytes.toList.length + 1) envBytes.toList.length
              0 codeBytes.toList envBytes.toList sopsC _ posC endPos hEnvHead hPF (fun f hf => hParseEnv f (by omega))]
          unfold runBsvConsensusBytes
          rw [if_pos hPG, if_pos hPG, hSplitFull, hSplitCode]; dsimp only
          rw [hParseApp]
          have hParseCode' : parseScriptWithOffsets codeBytes = .ok sopsC := by
            unfold parseScriptWithOffsets parseOpsSpanned; rw [hPF]
          rw [hParseCode']; dsimp only
          unfold runBsvConsensusSpannedOps
          rw [runBsvConsensusSpannedOpsAux_append]
          cases runBsvConsensusSpannedOpsAux { env with halted := false } sopsC s with
          | error e => rfl
          | ok r =>
              rcases r with ⟨s', env'⟩; dsimp only
              rw [runBsvConsensusSpannedOpsAux_falseIf_noop]

/-! ### 6.5 Headline Wave 70 Capstone (`sdkGetLockingScript_bsvConsensus_capstone`) -/

/-- **Wave 70 Theorem 7 (`sdkGetLockingScript_splits_codePart_and_state`):**
For ANY clean `codeBytes` produced by `sdkBuildCodeScript`, optional `< 2^32`-byte inscription
`inscription?`, and optional non-empty `stateTail?`, `splitTopLevelOpReturn` recovers **exactly**
`(codePart, stateTail?)` from the deployed script returned by `sdkGetLockingScript`! -/
theorem sdkGetLockingScript_splits_codePart_and_state
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (inscription? : Option SdkInscription) (stateTail? : Option ByteArray)
    (codeBytes deployedBytes : ByteArray)
    (hBuild : sdkBuildCodeScript artifact encodedCtorArgs inscription? = some codeBytes)
    (hSdk : sdkGetLockingScript artifact encodedCtorArgs inscription? stateTail? = some deployedBytes)
    (hClean : codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hInsBounds : ∀ ins, inscription? = some ins → ins.contentType.size < 2 ^ 32 ∧ ins.data.size < 2 ^ 32)
    (hTailNonEmpty : ∀ tail, stateTail? = some tail → tail.size > 0) :
    let codePart := match inscription? with
      | none => codeBytes
      | some ins => codeBytes ++ sdkBuildInscriptionEnvelope ins
    splitTopLevelOpReturn deployedBytes = (codePart, stateTail?) := by
  have hCP : sdkGetCodePart artifact encodedCtorArgs inscription? =
      some (match inscription? with | none => codeBytes | some ins => codeBytes ++ sdkBuildInscriptionEnvelope ins) := by
    unfold sdkGetCodePart; rw [hBuild]; cases inscription? <;> rfl
  have hCodePartClean : codePrefixCleanForOpReturn
      (match inscription? with | none => codeBytes | some ins => codeBytes ++ sdkBuildInscriptionEnvelope ins).toList 0 = true := by
    cases inscription? with
    | none => exact hClean
    | some ins =>
        have ⟨hCt, hD⟩ := hInsBounds ins rfl
        rw [Parse.ByteArray.toList_append]
        exact codePrefixCleanForOpReturn_append codeBytes.toList (sdkBuildInscriptionEnvelope ins).toList
          hClean (sdkBuildInscriptionEnvelope_cleanForOpReturn ins hCt hD)
  unfold sdkGetLockingScript at hSdk
  rw [hCP] at hSdk
  cases inscription? with
  | none =>
      cases stateTail? with
      | none =>
          have hEq := Option.some.inj hSdk
          rw [← hEq]
          exact splitTopLevelOpReturn_clean_self _ hCodePartClean
      | some tail =>
          have hPos := hTailNonEmpty tail rfl
          simp only [Bind.bind, Option.bind, if_pos hPos] at hSdk
          have hEq := Option.some.inj hSdk
          rw [← hEq]
          exact splitTopLevelOpReturn_append_opReturn _ tail hCodePartClean
  | some ins =>
      cases stateTail? with
      | none =>
          have hEq := Option.some.inj hSdk
          rw [← hEq]
          exact splitTopLevelOpReturn_clean_self _ hCodePartClean
      | some tail =>
          have hPos := hTailNonEmpty tail rfl
          simp only [Bind.bind, Option.bind, if_pos hPos] at hSdk
          have hEq := Option.some.inj hSdk
          rw [← hEq]
          exact splitTopLevelOpReturn_append_opReturn _ tail hCodePartClean

/-- **Wave 70 Headline Capstone (`sdkGetLockingScript_bsvConsensus_capstone`):**
Executes the **EXACT** `deployedBytes` returned by `sdkGetLockingScript` (constructor splicing +
per-slot `codeSepIndexSlots` + in-place `codePartLenSlots` patching + optional 1sat ordinals
inscription envelope + optional post-Genesis `OP_RETURN <stateTail>`) under `runBsvConsensusBytes`
with `env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags` constructed
**directly from `deployedBytes`**:
1. `splitTopLevelOpReturn deployedBytes = (codePart, stateTail?)` (exact on-chain code/state split),
2. `checkMinimalDataBytes codeBytes.toList = true` (BIP-62 `MINIMALDATA`),
3. `acceptAgreesClean` holds directly on `runBsvConsensusBytes env deployedBytes`,
4. Clean-stack shape (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`), AND
5. Invalid method selectors are rejected cleanly directly on `deployedBytes`! -/
theorem sdkGetLockingScript_bsvConsensus_capstone
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (inscription? : Option SdkInscription) (stateTail? : Option ByteArray)
    (deployedBytes : ByteArray)
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPG : flags.postGenesis = true)
    (hSdk : sdkGetLockingScript artifact encodedCtorArgs inscription? stateTail? = some deployedBytes)
    (hInsBounds : ∀ ins, inscription? = some ins → ins.contentType.size < 2 ^ 32 ∧ ins.data.size < 2 ^ 32)
    (hTailNonEmpty : ∀ tail, stateTail? = some tail → tail.size > 0)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hSdkMatchesCompiled : ∀ codeBytes, hexToBytes hex = some codeBytes →
      sdkBuildCodeScript artifact encodedCtorArgs inscription? = some codeBytes)
    (hVer : checkCompileHexCompleteStatefulDispatch p = true)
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
      PinTopIsCodePartLen beforePin codePart sMid)
    (hClean : ∀ codeBytes, hexToBytes hex = some codeBytes →
      codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hParseCode : ∀ codeBytes, hexToBytes hex = some codeBytes →
      ∃ sops, parseScriptWithOffsets codeBytes = .ok sops)
    (hAligned : ∀ codeBytes, hexToBytes hex = some codeBytes →
      BsvConsensusBytesAligned (bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags) codeBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) :
    let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
    ∃ codeBytes : ByteArray,
      hexToBytes hex = some codeBytes ∧
      checkMinimalDataBytes codeBytes.toList = true ∧
      splitTopLevelOpReturn deployedBytes =
        (match inscription? with | none => codeBytes | some ins => codeBytes ++ sdkBuildInscriptionEnvelope ins,
         stateTail?) ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (runBsvConsensusBytes env deployedBytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        runBsvConsensusBytes env deployedBytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          BsvConsensusBytesAligned env codeBytes { st with stack := .vBigint badSel :: st.stack } →
          scriptAcceptsClean
            (runBsvConsensusBytes env deployedBytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
  obtain ⟨codeBytes, hHex, hMin, hAcc, hShape, hBadSel⟩ :=
    compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS p hex sel hSel Γ0 codePart sp
      initialAnf initialStack hCompileHex hVer hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  have hBuild := hSdkMatchesCompiled codeBytes hHex
  have hCleanCB := hClean codeBytes hHex
  obtain ⟨sopsCB, hParseCB⟩ := hParseCode codeBytes hHex
  have hSplitEq := sdkGetLockingScript_splits_codePart_and_state artifact encodedCtorArgs inscription? stateTail?
    codeBytes deployedBytes hBuild hSdk hCleanCB hInsBounds hTailNonEmpty
  -- Helper: `runBsvConsensusBytes env deployedBytes st = Pipeline.Soundness.runParsedBytes codeBytes st`
  have hRunDeployed : ∀ st : StackState,
      BsvConsensusBytesAligned env codeBytes st →
      runBsvConsensusBytes env deployedBytes st = Pipeline.Soundness.runParsedBytes codeBytes st := by
    intro st hAl
    have hCodeEq : runBsvConsensusBytes env codeBytes st = Pipeline.Soundness.runParsedBytes codeBytes st := by
      simpa [assembleDeployedLockingScript] using
        runBsvConsensusBytes_eq_runParsedBytes_of_aligned env codeBytes none st hPG hCleanCB hAl
    have hDecomp : ∀ cp, sdkGetCodePart artifact encodedCtorArgs inscription? = some cp →
        deployedBytes = assembleDeployedLockingScript cp stateTail? := by
      intro cp hCP
      unfold sdkGetLockingScript at hSdk
      rw [hCP] at hSdk
      cases stateTail? with
      | none => exact (Option.some.inj hSdk).symm
      | some tail =>
          have hPos := hTailNonEmpty tail rfl
          simp only [Bind.bind, Option.bind, if_pos hPos] at hSdk
          exact (Option.some.inj hSdk).symm
    cases hIns : inscription? with
    | none =>
        have hCP : sdkGetCodePart artifact encodedCtorArgs none = some codeBytes := by
          unfold sdkGetCodePart; rw [hIns] at hBuild; rw [hBuild]; rfl
        rw [hIns] at hDecomp
        rw [hDecomp codeBytes hCP]
        simpa [assembleDeployedLockingScript] using
          runBsvConsensusBytes_eq_runParsedBytes_of_aligned env codeBytes stateTail? st hPG hCleanCB hAl
    | some ins =>
        have hCP : sdkGetCodePart artifact encodedCtorArgs (some ins) =
            some (codeBytes ++ sdkBuildInscriptionEnvelope ins) := by
          unfold sdkGetCodePart; rw [hIns] at hBuild; rw [hBuild]; rfl
        have ⟨hCt, hD⟩ := hInsBounds ins hIns
        rw [hIns] at hDecomp
        rw [hDecomp (codeBytes ++ sdkBuildInscriptionEnvelope ins) hCP]
        rw [runBsvConsensusBytes_append_sdkInscriptionEnvelope env codeBytes ins stateTail? st hPG hCleanCB hCt hD sopsCB hParseCB]
        exact hCodeEq
  have hMainRun := hRunDeployed { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } (hAligned codeBytes hHex)
  refine ⟨codeBytes, hHex, hMin, hSplitEq, ?_, ?_, ?_⟩
  · unfold acceptAgreesClean at hAcc ⊢
    rw [hMainRun]; exact hAcc
  · intro sF hOk
    rw [hMainRun] at hOk
    exact hShape sF hOk
  · intro badSel hBad st hBadAl
    rw [hRunDeployed _ hBadAl]
    exact hBadSel badSel hBad st

/-! ### 6.6 Wave 70 Concrete Anti-Vacuity `#guard` Witnesses & `#audit_axioms` -/

private def sampleMultiCodeSepTree : List StackOp :=
  [ .pushCodesepIndex,
    .opcode "OP_DROP",
    .ifOp [ .placeholder 0 "a", .pushCodesepIndex, .opcode "OP_DROP" ]
          (some [ .placeholder 1 "b", .pushCodesepIndex, .opcode "OP_DROP" ]) ]

private def samplePerSlotVals : Nat → Int
  | 0 => 7
  | 1 => 42
  | _ => 109

#guard spliceDeployTemplate (opsToDeployTemplatePartsIndexed 0 sampleMultiCodeSepTree).1 sampleCtorArgs samplePerSlotVals ==
  (Emit.emitOps (substituteDeployOpsIndexed sampleCtorArgs samplePerSlotVals 0 sampleMultiCodeSepTree).1).toList
#guard checkMinimalDataBytes
  (spliceDeployTemplate (opsToDeployTemplatePartsIndexed 0 sampleMultiCodeSepTree).1 sampleCtorArgs samplePerSlotVals) == true

private def sampleSdkArtifact : SdkArtifact :=
  { templateBytes := ByteArray.mk #[
      0x00,                   -- byte 0: ctor slot 0 (OP_0 placeholder)
      0xab,                   -- byte 1: OP_CODESEPARATOR (baseOffset 1 -> shifted!)
      0x00,                   -- byte 2: codeSepIndex slot (codeSepIndex = 1)
      0x04, 0x00, 0x00, 0x00, 0x00, 0x81, 0x9c, 0x69, -- bytes 3..10: codePartLenSlot at byteOffset 4
      0x51 ]                  -- byte 11: OP_1
    constructorSlots := [{ paramIndex := 0, byteOffset := 0 }]
    codeSepIndexSlots := [{ byteOffset := 2, codeSepIndex := 1 }]
    codePartLenSlots := [{ byteOffset := 4 }] }

private def sampleEncodedArg : Nat → ByteArray
  | 0 => ByteArray.mk #[0x03, 0xaa, 0xbb, 0xcc] -- 4-byte push (+3 shift!)
  | _ => ByteArray.mk #[0x00]

private def sampleIns : SdkInscription :=
  { contentType := ByteArray.mk #[0x74, 0x65, 0x78, 0x74, 0x2f, 0x70, 0x6c, 0x61, 0x69, 0x6e]
    data := ByteArray.mk #[0x68, 0x65, 0x6c, 0x6c, 0x6f] }

#guard sdkResolveCodeSepSlotValues sampleSdkArtifact sampleEncodedArg == [(2, 4)]
#guard sdkAdjustCodeSepOffset sampleSdkArtifact sampleEncodedArg 1 == 4
-- Byte-for-byte live parity witness against `packages/runar-sdk`'s `RunarContract.getLockingScript()`
-- with constructor arg `aabbcc`, `codeSepIndexSlots`, `codePartLenSlots` (`0x29 = 41 = 15 + 26`), and 1sat inscription.
#guard sdkGetLockingScript sampleSdkArtifact sampleEncodedArg (some sampleIns) none ==
  some (ByteArray.mk #[
    0x03, 0xaa, 0xbb, 0xcc, 0xab, 0x54,
    0x04, 0x29, 0x00, 0x00, 0x00, 0x81, 0x9c, 0x69, 0x51,
    0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51,
    0x0a, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x70, 0x6c, 0x61, 0x69, 0x6e,
    0x00, 0x05, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x68])
#guard sdkGetLockingScript sampleSdkArtifact sampleEncodedArg (some sampleIns) (some (ByteArray.mk #[0xde, 0xad])) ==
  some (ByteArray.mk #[
    0x03, 0xaa, 0xbb, 0xcc, 0xab, 0x54,
    0x04, 0x29, 0x00, 0x00, 0x00, 0x81, 0x9c, 0x69, 0x51,
    0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x51,
    0x0a, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x70, 0x6c, 0x61, 0x69, 0x6e,
    0x00, 0x05, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x68,
    0x6a, 0xde, 0xad])
#guard codePrefixCleanForOpReturn (sdkBuildInscriptionEnvelope sampleIns).toList 0 == true

#audit_axioms spliceDeployTemplate_tree_eq_directEmit_perSlot
#audit_axioms spliceDeployTemplate_tree_minimalData_perSlot
#audit_axioms sdkPatchCodePartLenSlots_preserves_size
#audit_axioms sdkApplySubstitutions_desc_preserves_offset
#audit_axioms codePrefixCleanForOpReturn_append
#audit_axioms sdkBuildInscriptionEnvelope_cleanForOpReturn
#audit_axioms runBsvConsensusBytes_append_sdkInscriptionEnvelope
#audit_axioms sdkGetLockingScript_splits_codePart_and_state
#audit_axioms sdkGetLockingScript_bsvConsensus_capstone

/-! ## Part 7 (Wave 71B): Universal Compiler Template → `sdkBuildCodeScript` Bridge & Zero-Oracle/Zero-Aligned Deployed SDK Capstone -/

/-! ### 7.1 Universal Compiler Template → `sdkApplySubstitutions` / `sdkBuildCodeScript` Bridge -/

/-- Flatten a list of `DeployTemplatePart`s into the raw compiler template `ByteArray`
(each `.ctorSlot` and `.codeSepSlot` occupies a single `0x00` `OP_0` placeholder byte). -/
def templateBytesOfParts : List DeployTemplatePart → ByteArray
  | [] => ByteArray.empty
  | .literal bs :: rest => ByteArray.mk bs.toArray ++ templateBytesOfParts rest
  | .ctorSlot _ _ :: rest => ByteArray.mk #[0x00] ++ templateBytesOfParts rest
  | .codeSepSlot _ :: rest => ByteArray.mk #[0x00] ++ templateBytesOfParts rest

/-- Extract the exact ascending-offset substitution list `(byteOffset, encodedPushBytes)`
for a `DeployTemplatePart` list starting at `off`. -/
def templateSubsOfParts
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (off : Nat) :
    List DeployTemplatePart → List (Nat × ByteArray)
  | [] => []
  | .literal bs :: rest =>
      templateSubsOfParts ctorArgs codeSepVals (off + bs.length) rest
  | .ctorSlot idx _ :: rest =>
      (off, Emit.encodePushVal (ctorArgs idx)) ::
        templateSubsOfParts ctorArgs codeSepVals (off + 1) rest
  | .codeSepSlot k :: rest =>
      (off, Emit.encodePushBigInt (codeSepVals k)) ::
        templateSubsOfParts ctorArgs codeSepVals (off + 1) rest

private theorem byteArray_extract_append_right (pfx sfx : ByteArray) (off : Nat) :
    (pfx ++ sfx).extract 0 (pfx.size + off) = pfx ++ sfx.extract 0 off := by
  apply ByteArray.ext
  apply Array.ext
  · change ((pfx ++ sfx).extract 0 (pfx.size + off)).size = (pfx ++ sfx.extract 0 off).size
    simp only [ByteArray.size_append, ByteArray.size_extract]; omega
  · intro i hi1 hi2
    have hI1 : i < ((pfx ++ sfx).extract 0 (pfx.size + off)).size := hi1
    have hI2 : i < (pfx ++ sfx.extract 0 off).size := hi2
    change ((pfx ++ sfx).extract 0 (pfx.size + off))[i]'hI1 = (pfx ++ sfx.extract 0 off)[i]'hI2
    rw [ByteArray.getElem_extract]
    simp only [Nat.zero_add]
    by_cases hP : i < pfx.size
    · rw [ByteArray.getElem_append_left hP, ByteArray.getElem_append_left hP]
    · have hGe : pfx.size ≤ i := Nat.le_of_not_lt hP
      rw [ByteArray.getElem_append_right hGe, ByteArray.getElem_append_right hGe, ByteArray.getElem_extract]
      simp

private theorem byteArray_extract_append_tail (pfx sfx : ByteArray) (off : Nat) :
    (pfx ++ sfx).extract (pfx.size + off) (pfx ++ sfx).size = sfx.extract off sfx.size := by
  apply ByteArray.ext
  apply Array.ext
  · change ((pfx ++ sfx).extract (pfx.size + off) (pfx ++ sfx).size).size = (sfx.extract off sfx.size).size
    simp only [ByteArray.size_append, ByteArray.size_extract]; omega
  · intro i hi1 hi2
    have hI1 : i < ((pfx ++ sfx).extract (pfx.size + off) (pfx ++ sfx).size).size := hi1
    have hI2 : i < (sfx.extract off sfx.size).size := hi2
    change ((pfx ++ sfx).extract (pfx.size + off) (pfx ++ sfx).size)[i]'hI1 =
      (sfx.extract off sfx.size)[i]'hI2
    rw [ByteArray.getElem_extract, ByteArray.getElem_extract]
    have hGe : pfx.size ≤ pfx.size + off + i := by omega
    rw [ByteArray.getElem_append_right hGe]
    congr 1; omega

private theorem sdkSpliceOne_append_right (pfx sfx enc : ByteArray) (off : Nat) :
    sdkSpliceOne (pfx ++ sfx) (pfx.size + off) enc = pfx ++ sdkSpliceOne sfx off enc := by
  unfold sdkSpliceOne
  rw [byteArray_extract_append_right pfx sfx off]
  have hAdd : pfx.size + off + 1 = pfx.size + (off + 1) := by omega
  rw [hAdd, byteArray_extract_append_tail pfx sfx (off + 1)]
  simp only [ByteArray.append_assoc]

private theorem sdkSpliceFold_map_shift
    (subs : List (Nat × ByteArray)) (pfx sfx : ByteArray) :
    (subs.map (fun s => (pfx.size + s.1, s.2))).foldl
      (fun acc sub => sdkSpliceOne acc sub.1 sub.2) (pfx ++ sfx) =
    pfx ++ subs.foldl (fun acc sub => sdkSpliceOne acc sub.1 sub.2) sfx := by
  induction subs generalizing sfx with
  | nil => rfl
  | cons sub rest ih =>
      simp only [List.map_cons, List.foldl_cons]
      rw [sdkSpliceOne_append_right pfx sfx sub.2 sub.1]
      exact ih (sdkSpliceOne sfx sub.1 sub.2)

private theorem templateSubsOfParts_shift
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (d off : Nat)
    (parts : List DeployTemplatePart) :
    templateSubsOfParts ctorArgs codeSepVals (d + off) parts =
      (templateSubsOfParts ctorArgs codeSepVals off parts).map (fun s => (d + s.1, s.2)) := by
  induction parts generalizing off with
  | nil => rfl
  | cons p rest ih =>
      cases p with
      | literal bs =>
          simp only [templateSubsOfParts]
          have hA : d + off + bs.length = d + (off + bs.length) := by omega
          rw [hA, ih (off + bs.length)]
      | ctorSlot idx nm =>
          simp only [templateSubsOfParts, List.map_cons]
          have hA : d + off + 1 = d + (off + 1) := by omega
          rw [hA, ih (off + 1)]
      | codeSepSlot k =>
          simp only [templateSubsOfParts, List.map_cons]
          have hA : d + off + 1 = d + (off + 1) := by omega
          rw [hA, ih (off + 1)]

private theorem sdkSpliceOne_zero_single (b : UInt8) (rest enc : ByteArray) :
    sdkSpliceOne (ByteArray.mk #[b] ++ rest) 0 enc = enc ++ rest := by
  unfold sdkSpliceOne
  have h0 : (ByteArray.mk #[b] ++ rest).extract 0 0 = ByteArray.empty := by
    apply ByteArray.ext; apply Array.ext <;> simp
  have h1 : (ByteArray.mk #[b] ++ rest).extract 1 (ByteArray.mk #[b] ++ rest).size = rest := by
    have hSz : (ByteArray.mk #[b]).size = 1 := rfl
    have hT := byteArray_extract_append_tail (ByteArray.mk #[b]) rest 0
    simp only [hSz, Nat.add_zero] at hT
    rw [hT]
    apply ByteArray.ext; apply Array.ext
    · simp
    · intro i hi1 hi2
      change (rest.extract 0 rest.size)[i]'hi1 = rest[i]'hi2
      rw [ByteArray.getElem_extract]; simp only [Nat.zero_add]; rfl
  rw [h0, h1]
  have hEmptyL : ∀ a : ByteArray, ByteArray.empty ++ a = a := by
    intro a; apply ByteArray.ext; apply Array.ext
    · simp
    · intro i hi1 hi2
      change (ByteArray.empty ++ a)[i]'hi1 = a[i]'hi2
      rw [ByteArray.getElem_append_right (by simp)]
      simp only [ByteArray.size_empty, Nat.sub_zero]; rfl
  rw [hEmptyL]

private theorem byteArray_mk_append_list (a b : List UInt8) :
    ByteArray.mk a.toArray ++ ByteArray.mk b.toArray = ByteArray.mk (a ++ b).toArray := by
  have hToList : (ByteArray.mk a.toArray ++ ByteArray.mk b.toArray).toList =
      (ByteArray.mk (a ++ b).toArray).toList := by
    rw [Parse.ByteArray.toList_append, Parse.ByteArray.toList_eq_data_toList,
      Parse.ByteArray.toList_eq_data_toList, Parse.ByteArray.toList_eq_data_toList]
  apply ByteArray.ext
  have hArr := congrArg List.toArray hToList
  simp only [Parse.ByteArray.toList_eq_data_toList, Array.toArray_toList] at hArr
  exact hArr

private theorem byteArray_toList_toArray (a : ByteArray) :
    ByteArray.mk a.toList.toArray = a := by
  apply ByteArray.ext
  rw [Parse.ByteArray.toList_eq_data_toList, Array.toArray_toList]

/-- Folding `sdkSpliceOne` over `(templateSubsOfParts ctorArgs codeSepVals 0 parts).reverse`
on `templateBytesOfParts parts` equals `spliceDeployTemplate parts ctorArgs codeSepVals`
**bit-for-bit** for ANY list of `DeployTemplatePart`s! -/
theorem sdkSpliceFold_rev_templateSubsOfParts
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (parts : List DeployTemplatePart) :
    (templateSubsOfParts ctorArgs codeSepVals 0 parts).reverse.foldl
      (fun acc sub => sdkSpliceOne acc sub.1 sub.2) (templateBytesOfParts parts) =
      ByteArray.mk (spliceDeployTemplate parts ctorArgs codeSepVals).toArray := by
  induction parts with
  | nil =>
      apply ByteArray.ext
      rfl
  | cons p rest ih =>
      cases p with
      | literal bs =>
          simp only [templateBytesOfParts, templateSubsOfParts, Nat.zero_add]
          have hSh : templateSubsOfParts ctorArgs codeSepVals (bs.length + 0) rest =
              (templateSubsOfParts ctorArgs codeSepVals 0 rest).map (fun s => (bs.length + s.1, s.2)) :=
            templateSubsOfParts_shift ctorArgs codeSepVals bs.length 0 rest
          rw [show bs.length = bs.length + 0 by omega, hSh, ← List.map_reverse]
          have hPfxSz : (ByteArray.mk bs.toArray).size = bs.length := by
            change bs.toArray.size = bs.length; simp
          rw [← hPfxSz, sdkSpliceFold_map_shift _ (ByteArray.mk bs.toArray) (templateBytesOfParts rest), ih]
          rw [byteArray_mk_append_list]
          simp [spliceDeployTemplate]
      | ctorSlot idx nm =>
          simp only [templateBytesOfParts, templateSubsOfParts, Nat.zero_add, List.reverse_cons, List.foldl_append]
          have hSh : templateSubsOfParts ctorArgs codeSepVals (1 + 0) rest =
              (templateSubsOfParts ctorArgs codeSepVals 0 rest).map (fun s => (1 + s.1, s.2)) :=
            templateSubsOfParts_shift ctorArgs codeSepVals 1 0 rest
          rw [show (1 : Nat) = 1 + 0 by rfl, hSh, ← List.map_reverse]
          have hPfxSz : (ByteArray.mk #[0x00]).size = 1 := rfl
          rw [← hPfxSz, sdkSpliceFold_map_shift _ (ByteArray.mk #[0x00]) (templateBytesOfParts rest), ih]
          simp only [List.foldl_cons, List.foldl_nil]
          rw [sdkSpliceOne_zero_single]
          rw [← byteArray_toList_toArray (Emit.encodePushVal (ctorArgs idx)), byteArray_mk_append_list]
          simp [spliceDeployTemplate]
      | codeSepSlot k =>
          simp only [templateBytesOfParts, templateSubsOfParts, Nat.zero_add, List.reverse_cons, List.foldl_append]
          have hSh : templateSubsOfParts ctorArgs codeSepVals (1 + 0) rest =
              (templateSubsOfParts ctorArgs codeSepVals 0 rest).map (fun s => (1 + s.1, s.2)) :=
            templateSubsOfParts_shift ctorArgs codeSepVals 1 0 rest
          rw [show (1 : Nat) = 1 + 0 by rfl, hSh, ← List.map_reverse]
          have hPfxSz : (ByteArray.mk #[0x00]).size = 1 := rfl
          rw [← hPfxSz, sdkSpliceFold_map_shift _ (ByteArray.mk #[0x00]) (templateBytesOfParts rest), ih]
          simp only [List.foldl_cons, List.foldl_nil]
          rw [sdkSpliceOne_zero_single]
          rw [← byteArray_toList_toArray (Emit.encodePushBigInt (codeSepVals k)), byteArray_mk_append_list]
          simp [spliceDeployTemplate]

private theorem templateSubsOfParts_ge_off
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (off : Nat) (parts : List DeployTemplatePart) :
    ∀ s ∈ templateSubsOfParts ctorArgs codeSepVals off parts, off ≤ s.1 := by
  induction parts generalizing off with
  | nil => intro s hs; cases hs
  | cons p rest ih =>
      intro s hs
      cases p with
      | literal bs =>
          have h := ih (off + bs.length) s hs; omega
      | ctorSlot idx nm =>
          simp only [templateSubsOfParts, List.mem_cons] at hs
          rcases hs with rfl | hs'
          · exact Nat.le_refl _
          · have h := ih (off + 1) s hs'; omega
      | codeSepSlot k =>
          simp only [templateSubsOfParts, List.mem_cons] at hs
          rcases hs with rfl | hs'
          · exact Nat.le_refl _
          · have h := ih (off + 1) s hs'; omega

private theorem templateSubsOfParts_strictAsc
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int) (off : Nat) (parts : List DeployTemplatePart) :
    (templateSubsOfParts ctorArgs codeSepVals off parts).Pairwise (fun a b => a.1 < b.1) := by
  induction parts generalizing off with
  | nil => exact .nil
  | cons p rest ih =>
      cases p with
      | literal bs => exact ih (off + bs.length)
      | ctorSlot idx nm =>
          refine List.pairwise_cons.mpr ⟨?_, ih (off + 1)⟩
          intro b hb
          have h := templateSubsOfParts_ge_off ctorArgs codeSepVals (off + 1) rest b hb
          omega
      | codeSepSlot k =>
          refine List.pairwise_cons.mpr ⟨?_, ih (off + 1)⟩
          intro b hb
          have h := templateSubsOfParts_ge_off ctorArgs codeSepVals (off + 1) rest b hb
          omega

private theorem pairwise_reverse_iff {α : Type} (R : α → α → Prop) (xs : List α) :
    xs.reverse.Pairwise R ↔ xs.Pairwise (fun a b => R b a) := by
  induction xs with
  | nil => simp
  | cons x rest ih =>
      simp [List.reverse_cons, List.pairwise_append, List.pairwise_cons,
        List.mem_reverse, ih, and_comm]

private theorem insertByDesc_perm {α : Type} (key : α → Nat) (x : α) (xs : List α) :
    List.Perm (insertByDesc key x xs) (x :: xs) := by
  induction xs with
  | nil => exact List.Perm.refl _
  | cons y ys ih =>
      unfold insertByDesc
      by_cases h : key x ≥ key y
      · rw [if_pos h]
      · rw [if_neg h]
        exact (List.Perm.cons y ih).trans (List.Perm.swap x y ys)

private theorem sortByDesc_perm {α : Type} (key : α → Nat) (xs : List α) :
    List.Perm (sortByDesc key xs) xs := by
  induction xs with
  | nil => exact List.Perm.refl _
  | cons x xs ih =>
      unfold sortByDesc
      exact (insertByDesc_perm key x _).trans (List.Perm.cons x ih)

private theorem insertByDesc_pairwise {α : Type} (key : α → Nat) (x : α) (xs : List α)
    (hSorted : xs.Pairwise (fun a b => key b ≤ key a)) :
    (insertByDesc key x xs).Pairwise (fun a b => key b ≤ key a) := by
  induction xs with
  | nil => simp [insertByDesc]
  | cons y ys ih =>
      unfold insertByDesc
      have ⟨hYAll, hYs⟩ := List.pairwise_cons.mp hSorted
      by_cases h : key x ≥ key y
      · rw [if_pos h]
        refine List.pairwise_cons.mpr ⟨?_, hSorted⟩
        intro z hz
        simp only [List.mem_cons] at hz
        rcases hz with rfl | hz'
        · exact h
        · exact Nat.le_trans (hYAll z hz') h
      · rw [if_neg h]
        refine List.pairwise_cons.mpr ⟨?_, ih hYs⟩
        intro z hz
        have hMem := (insertByDesc_perm key x ys).subset hz
        simp only [List.mem_cons] at hMem
        rcases hMem with rfl | hz'
        · omega
        · exact hYAll z hz'

private theorem sortByDesc_pairwise {α : Type} (key : α → Nat) (xs : List α) :
    (sortByDesc key xs).Pairwise (fun a b => key b ≤ key a) := by
  induction xs with
  | nil => exact .nil
  | cons x xs ih => exact insertByDesc_pairwise key x _ ih

private theorem eq_of_perm_sorted_strictDesc {α : Type} (key : α → Nat) :
    ∀ (xs ys : List α),
      List.Perm xs ys →
      xs.Pairwise (fun a b => key b ≤ key a) →
      ys.Pairwise (fun a b => key b < key a) →
      xs = ys
  | [], [], _, _, _ => rfl
  | [], _ :: _, hP, _, _ => by cases hP.length_eq
  | _ :: _, [], hP, _, _ => by cases hP.length_eq
  | x :: xs, y :: ys, hP, hX, hY => by
      have ⟨hXAll, hXs⟩ := List.pairwise_cons.mp hX
      have ⟨hYAll, hYs⟩ := List.pairwise_cons.mp hY
      have hXIn : x ∈ y :: ys := hP.subset (by simp)
      have hYIn : y ∈ x :: xs := hP.symm.subset (by simp)
      have hEq : x = y := by
        simp only [List.mem_cons] at hXIn hYIn
        rcases hXIn with rfl | hXInYs
        · rfl
        · rcases hYIn with rfl | hYInXs
          · rfl
          · have h1 : key x < key y := hYAll x hXInYs
            have h2 : key y ≤ key x := hXAll y hYInXs
            omega
      subst hEq
      congr 1
      exact eq_of_perm_sorted_strictDesc key xs ys ((List.perm_cons x).mp hP) hXs hYs

/-- **Wave 71B Theorem 1 (`sdkApplySubstitutions_perm_eq_spliceDeployTemplate`):**
For ANY permutation `subs` of `templateSubsOfParts ctorArgs codeSepVals 0 parts` (including
the SDK's `ctorSubs ++ csSubs` ordering where constructor and `codeSepIndex` slots are interleaved
in the template), `sdkApplySubstitutions (templateBytesOfParts parts) subs` produces **bit-for-bit
identical** bytes to `spliceDeployTemplate parts ctorArgs codeSepVals`! -/
theorem sdkApplySubstitutions_perm_eq_spliceDeployTemplate
    (parts : List DeployTemplatePart) (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int)
    (subs : List (Nat × ByteArray))
    (hPerm : List.Perm subs (templateSubsOfParts ctorArgs codeSepVals 0 parts)) :
    sdkApplySubstitutions (templateBytesOfParts parts) subs =
      ByteArray.mk (spliceDeployTemplate parts ctorArgs codeSepVals).toArray := by
  unfold sdkApplySubstitutions
  have hRevStrict : (templateSubsOfParts ctorArgs codeSepVals 0 parts).reverse.Pairwise (fun a b => b.1 < a.1) :=
    (pairwise_reverse_iff (fun (a b : Nat × ByteArray) => b.1 < a.1) _).mpr
      (templateSubsOfParts_strictAsc ctorArgs codeSepVals 0 parts)
  have hSortPerm : List.Perm (sortByDesc Prod.fst subs)
      (templateSubsOfParts ctorArgs codeSepVals 0 parts).reverse :=
    (sortByDesc_perm Prod.fst subs).trans (hPerm.trans (List.reverse_perm _).symm)
  have hSortEq : sortByDesc Prod.fst subs = (templateSubsOfParts ctorArgs codeSepVals 0 parts).reverse :=
    eq_of_perm_sorted_strictDesc Prod.fst _ _ hSortPerm (sortByDesc_pairwise Prod.fst subs) hRevStrict
  rw [hSortEq]
  exact sdkSpliceFold_rev_templateSubsOfParts ctorArgs codeSepVals parts

/-- **Wave 71B Theorem 2 (`sdkBuildCodeScript_of_tree_eq_directEmit`, Universal Compiler Template → SDK Bridge):**
For ANY arbitrary nested `.ifOp` tree `ops : List StackOp` and ANY `SdkArtifact` whose:
- `templateBytes = templateBytesOfParts (opsToDeployTemplatePartsIndexed 0 ops).1`,
- `codePartLenSlots = []`, and
- `ctorSubs ++ csSubs` is a permutation of `templateSubsOfParts ctorArgs codeSepVals 0 parts`
  (with `codeSepVals` matching `sdkResolveCodeSepSlotValues`),
`sdkBuildCodeScript artifact (fun i => Emit.encodePushVal (ctorArgs i)) inscription?` produces
**bit-for-bit identical bytes** to `Emit.emitOps (substituteDeployOpsIndexed ctorArgs codeSepVals 0 ops).1`
AND unconditionally satisfies BIP-62 `MINIMALDATA` whenever `ops` and all slot values are minimal! -/
theorem sdkBuildCodeScript_of_tree_eq_directEmit
    (ops : List StackOp) (artifact : SdkArtifact)
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int)
    (inscription? : Option SdkInscription)
    (hTemplate : artifact.templateBytes = templateBytesOfParts (opsToDeployTemplatePartsIndexed 0 ops).1)
    (hNoPinSlots : artifact.codePartLenSlots = [])
    (hSubsPerm : List.Perm
      (artifact.constructorSlots.map (fun s => (s.byteOffset, Emit.encodePushVal (ctorArgs s.paramIndex))) ++
       (sdkResolveCodeSepSlotValues artifact (fun i => Emit.encodePushVal (ctorArgs i))).map
         (fun rs => (rs.1, Emit.encodePushBigInt (Int.ofNat rs.2))))
      (templateSubsOfParts ctorArgs codeSepVals 0 (opsToDeployTemplatePartsIndexed 0 ops).1)) :
    sdkBuildCodeScript artifact (fun i => Emit.encodePushVal (ctorArgs i)) inscription? =
      some (Emit.emitOps (substituteDeployOpsIndexed ctorArgs codeSepVals 0 ops).1) ∧
    (opsMinimalSafe ops = true →
      (∀ idx, pushValMinimalSafe (ctorArgs idx) = true) →
      (∀ k, pushValMinimalSafe (.bigint (codeSepVals k)) = true) →
      checkMinimalDataBytes
        (Emit.emitOps (substituteDeployOpsIndexed ctorArgs codeSepVals 0 ops).1).toList = true) := by
  let encArgs := fun i => Emit.encodePushVal (ctorArgs i)
  let parts := (opsToDeployTemplatePartsIndexed 0 ops).1
  let directBytes := Emit.emitOps (substituteDeployOpsIndexed ctorArgs codeSepVals 0 ops).1
  have hSpliceDirect : ByteArray.mk (spliceDeployTemplate parts ctorArgs codeSepVals).toArray = directBytes := by
    rw [(spliceDeployTemplate_tree_eq_directEmit_perSlot ctorArgs codeSepVals 0 ops).2]
    exact byteArray_toList_toArray directBytes
  have hBuildEq : sdkBuildCodeScript artifact encArgs inscription? = some directBytes := by
    unfold sdkBuildCodeScript
    by_cases hEmpty : (artifact.constructorSlots.isEmpty && artifact.codeSepIndexSlots.isEmpty &&
        artifact.codePartLenSlots.isEmpty) = true
    · rw [if_pos hEmpty]
      have hCtorNil : artifact.constructorSlots = [] := by
        simp only [Bool.and_eq_true, List.isEmpty_iff] at hEmpty; exact hEmpty.1.1
      have hCsNil : artifact.codeSepIndexSlots = [] := by
        simp only [Bool.and_eq_true, List.isEmpty_iff] at hEmpty; exact hEmpty.1.2
      have hResNil : sdkResolveCodeSepSlotValues artifact encArgs = [] := by
        unfold sdkResolveCodeSepSlotValues; rw [hCsNil]; rfl
      rw [hCtorNil, hResNil] at hSubsPerm
      have hSubsNil : templateSubsOfParts ctorArgs codeSepVals 0 parts = [] :=
        (List.Perm.nil_eq hSubsPerm).symm
      have hAppEq := sdkApplySubstitutions_perm_eq_spliceDeployTemplate parts ctorArgs codeSepVals [] hSubsPerm
      have hNoOp : sdkApplySubstitutions (templateBytesOfParts parts) [] = templateBytesOfParts parts := rfl
      rw [hTemplate, ← hNoOp, hAppEq, hSpliceDirect]
    · rw [if_neg hEmpty]
      have hPatch : ∀ spliced subs len, sdkPatchCodePartLenSlots artifact spliced subs len = some spliced := by
        intro spliced subs len; unfold sdkPatchCodePartLenSlots; rw [hNoPinSlots]; rfl
      rw [hPatch, hTemplate]
      rw [sdkApplySubstitutions_perm_eq_spliceDeployTemplate parts ctorArgs codeSepVals _ hSubsPerm, hSpliceDirect]
  refine ⟨hBuildEq, ?_⟩
  intro hOps hArgs hCs
  rw [← (spliceDeployTemplate_tree_eq_directEmit_perSlot ctorArgs codeSepVals 0 ops).2]
  exact spliceDeployTemplate_tree_minimalData_perSlot ops ctorArgs codeSepVals 0 hOps hArgs hCs

/-! ### 7.2 Zero-`hOracle`, Zero-`hAligned`, Zero-`hClean`, Zero-`hParseCode` Deployed SDK BSV Consensus Capstone -/

/-- Decidable single-call static verifier discharging `codePrefixCleanForOpReturn`,
`parseScriptWithOffsets`, `sopsSigOpsAtOffset`, `sopsOnlyVerifySigOps`, and
`checkBsvStaticSpannedOps` simultaneously for deployed locking-script code bytes! -/
def checkBsvStaticCodeBytesVerifyOnly
    (targetOff : Nat) (initAbsStk : List AbsSlot) (codeBytes : ByteArray) : Bool :=
  codePrefixCleanForOpReturn codeBytes.toList 0 &&
  match parseScriptWithOffsets codeBytes with
  | .ok sops =>
      sopsSigOpsAtOffset targetOff sops &&
      sopsOnlyVerifySigOps sops &&
      (checkBsvStaticSpannedOps sops initAbsStk []).isSome
  | .error _ => false

/-- **Wave 71B Headline Capstone (`sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_capstone`):**
Discharges ALL FOUR residual operational hypotheses (`hOracle`, `hAligned`, `hClean`, `hParseCode`)
from `sdkGetLockingScript_bsvConsensus_capstone` simultaneously via:
- `AuthBackendTxBound ecdsaVerify` + `EcdsaVerifySoundForAnyS ecdsaVerify (pushTxFlagByte sp.flag)`
  + `serializeBip143Preimage ... = some realPre` (discharging `hOracle` + ECDSA/sighash alignment), AND
- `checkBsvStaticCodeBytesVerifyOnly targetOff initAbsStk codeBytes = true` (decidable static
  checker discharging `hClean`, `hParseCode`, numeric `MINIMALDATA`, `NULLDUMMY`, and sig-op
  `OP_CODESEPARATOR` offset alignment in one shot)! -/
theorem sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_capstone
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (targetOff : Nat) (realPre : ByteArray)
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (inscription? : Option SdkInscription) (stateTail? : Option ByteArray)
    (deployedBytes : ByteArray)
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (initAbsStk : List AbsSlot)
    (hPG : flags.postGenesis = true)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hForkId : (pushTxFlagByte sp.flag &&& 0x40) ≠ 0)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify (pushTxFlagByte sp.flag) (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) = some realPre)
    (hPre : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag))
    (hSdk : sdkGetLockingScript artifact encodedCtorArgs inscription? stateTail? = some deployedBytes)
    (hInsBounds : ∀ ins, inscription? = some ins → ins.contentType.size < 2 ^ 32 ∧ ins.data.size < 2 ^ 32)
    (hTailNonEmpty : ∀ tail, stateTail? = some tail → tail.size > 0)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hSdkMatchesCompiled : ∀ codeBytes, hexToBytes hex = some codeBytes →
      sdkBuildCodeScript artifact encodedCtorArgs inscription? = some codeBytes)
    (hVer : checkCompileHexCompleteStatefulDispatch p = true)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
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
      PinTopIsCodePartLen beforePin codePart sMid)
    (hAbsRel : AbsStackRel initAbsStk (.vBigint (Int.ofNat sel) :: initialStack.stack))
    (hStaticCode : ∀ codeBytes, hexToBytes hex = some codeBytes →
      checkBsvStaticCodeBytesVerifyOnly targetOff initAbsStk codeBytes = true) :
    let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
    ∃ codeBytes : ByteArray,
      hexToBytes hex = some codeBytes ∧
      checkMinimalDataBytes codeBytes.toList = true ∧
      splitTopLevelOpReturn deployedBytes =
        (match inscription? with | none => codeBytes | some ins => codeBytes ++ sdkBuildInscriptionEnvelope ins,
         stateTail?) ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (runBsvConsensusBytes env deployedBytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        runBsvConsensusBytes env deployedBytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          BsvConsensusBytesAligned env codeBytes { st with stack := .vBigint badSel :: st.stack } →
          scriptAcceptsClean
            (runBsvConsensusBytes env deployedBytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  have hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag) := by
    rw [hPre]
    exact (Bip143TxDerivation.pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) realPre
      hForkId hEcdsa hTxBound hRealPre).1
  have hClean : ∀ codeBytes, hexToBytes hex = some codeBytes →
      codePrefixCleanForOpReturn codeBytes.toList 0 = true := by
    intro codeBytes hHex
    have hS := hStaticCode codeBytes hHex
    unfold checkBsvStaticCodeBytesVerifyOnly at hS
    exact (Bool.and_eq_true _ _ |>.mp hS).1
  have hParseCode : ∀ codeBytes, hexToBytes hex = some codeBytes →
      ∃ sops, parseScriptWithOffsets codeBytes = .ok sops := by
    intro codeBytes hHex
    have hS := hStaticCode codeBytes hHex
    unfold checkBsvStaticCodeBytesVerifyOnly at hS
    have hR := (Bool.and_eq_true _ _ |>.mp hS).2
    cases hP : parseScriptWithOffsets codeBytes with
    | error _ => rw [hP] at hR; cases hR
    | ok sops => exact ⟨sops, rfl⟩
  have hAligned : ∀ codeBytes, hexToBytes hex = some codeBytes →
      BsvConsensusBytesAligned (bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags) codeBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } := by
    intro codeBytes hHex
    have hS := hStaticCode codeBytes hHex
    unfold checkBsvStaticCodeBytesVerifyOnly at hS
    have hR := (Bool.and_eq_true _ _ |>.mp hS).2
    refine bsvConsensusBytesAligned_of_static_txBound_verifyOnly
      tx inputIdx deployedBytes ecdsaVerify flags (pushTxFlagByte sp.flag) targetOff codeBytes initAbsStk []
      { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
      hNoMinIf hTxBound hPre ?_ ⟨hAbsRel, by rw [hEntry.altEmpty]; trivial⟩
    intro sops hP
    rw [hP] at hR
    simp only [Bool.and_eq_true] at hR
    exact ⟨hR.1.1, hR.1.2, hR.2⟩
  exact sdkGetLockingScript_bsvConsensus_capstone tx inputIdx ecdsaVerify flags
    artifact encodedCtorArgs inscription? stateTail? deployedBytes
    p hex sel hSel Γ0 codePart sp initialAnf initialStack
    hPG hSdk hInsBounds hTailNonEmpty hCompileHex hSdkMatchesCompiled hVer hSplit hΓ0 hOracle
    hEntry hGates hCodeLen hPinTop hClean hParseCode hAligned

/-! ### 7.3 Wave 71B Concrete Anti-Vacuity `#guard` Witness & `#audit_axioms` -/

#guard sdkApplySubstitutions (templateBytesOfParts (opsToDeployTemplatePartsIndexed 0 sampleMultiCodeSepTree).1)
    (templateSubsOfParts sampleCtorArgs samplePerSlotVals 0 (opsToDeployTemplatePartsIndexed 0 sampleMultiCodeSepTree).1) ==
  Emit.emitOps (substituteDeployOpsIndexed sampleCtorArgs samplePerSlotVals 0 sampleMultiCodeSepTree).1

#audit_axioms sdkSpliceFold_rev_templateSubsOfParts
#audit_axioms sdkApplySubstitutions_perm_eq_spliceDeployTemplate
#audit_axioms sdkBuildCodeScript_of_tree_eq_directEmit
#audit_axioms sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_capstone

/-! ## Part 8 (Wave 76A): Active-Pin SDK Template Bridge & Full Static `badSel` Discharge -/

/-- **Wave 76A + Wave 80 (F-0141) Theorem 1 (`sdkBuildCodeScript_withPinSlots_eq_patchDirectEmit`):**
Unconditional active-pin compiler-template → SDK bridge for ANY arbitrary nested `.ifOp` tree
`ops : List StackOp` and ANY `SdkArtifact` (including `codePartLenSlots`-only artifacts with empty
`constructorSlots` & `codeSepIndexSlots`, F-0141):
- `sdkBuildCodeScript artifact encArgs inscription?` unconditionally equals
  `sdkPatchCodePartLenSlots artifact directBytes subs (directBytes.size + envelopeLen)`
  directly on the compiler-emitted `directBytes := Emit.emitOps (substituteDeployOpsIndexed ...).1`; AND
- Whenever `sdkBuildCodeScript ... = some out`, `out.size = directBytes.size` (exact size
  preservation across arbitrary active 4-byte R-095 pin patches)! -/
theorem sdkBuildCodeScript_withPinSlots_eq_patchDirectEmit
    (ops : List StackOp) (artifact : SdkArtifact)
    (ctorArgs : Nat → PushVal) (codeSepVals : Nat → Int)
    (inscription? : Option SdkInscription)
    (hTemplate : artifact.templateBytes = templateBytesOfParts (opsToDeployTemplatePartsIndexed 0 ops).1)
    (hSubsPerm : List.Perm
      (artifact.constructorSlots.map (fun s => (s.byteOffset, Emit.encodePushVal (ctorArgs s.paramIndex))) ++
       (sdkResolveCodeSepSlotValues artifact (fun i => Emit.encodePushVal (ctorArgs i))).map
         (fun rs => (rs.1, Emit.encodePushBigInt (Int.ofNat rs.2))))
      (templateSubsOfParts ctorArgs codeSepVals 0 (opsToDeployTemplatePartsIndexed 0 ops).1)) :
    let encArgs := fun i => Emit.encodePushVal (ctorArgs i)
    let directBytes := Emit.emitOps (substituteDeployOpsIndexed ctorArgs codeSepVals 0 ops).1
    let subs :=
      artifact.constructorSlots.map (fun s => (s.byteOffset, encArgs s.paramIndex)) ++
      (sdkResolveCodeSepSlotValues artifact encArgs).map (fun rs => (rs.1, Emit.encodePushBigInt (Int.ofNat rs.2)))
    let envelopeLen := match inscription? with
      | none => 0
      | some ins => (sdkBuildInscriptionEnvelope ins).size
    sdkBuildCodeScript artifact encArgs inscription? =
      sdkPatchCodePartLenSlots artifact directBytes subs (directBytes.size + envelopeLen) ∧
    (∀ out, sdkBuildCodeScript artifact encArgs inscription? = some out → out.size = directBytes.size) := by
  dsimp only
  let encArgs := fun i => Emit.encodePushVal (ctorArgs i)
  let parts := (opsToDeployTemplatePartsIndexed 0 ops).1
  let directBytes := Emit.emitOps (substituteDeployOpsIndexed ctorArgs codeSepVals 0 ops).1
  let subs :=
    artifact.constructorSlots.map (fun s => (s.byteOffset, encArgs s.paramIndex)) ++
    (sdkResolveCodeSepSlotValues artifact encArgs).map (fun rs => (rs.1, Emit.encodePushBigInt (Int.ofNat rs.2)))
  let envelopeLen := match inscription? with
    | none => 0
    | some ins => (sdkBuildInscriptionEnvelope ins).size
  have hSpliceDirect : ByteArray.mk (spliceDeployTemplate parts ctorArgs codeSepVals).toArray = directBytes := by
    rw [(spliceDeployTemplate_tree_eq_directEmit_perSlot ctorArgs codeSepVals 0 ops).2]
    exact byteArray_toList_toArray directBytes
  have hSplicedEq : sdkApplySubstitutions artifact.templateBytes subs = directBytes := by
    rw [hTemplate, sdkApplySubstitutions_perm_eq_spliceDeployTemplate parts ctorArgs codeSepVals subs hSubsPerm,
      hSpliceDirect]
  have hEq : sdkBuildCodeScript artifact encArgs inscription? =
      sdkPatchCodePartLenSlots artifact directBytes subs (directBytes.size + envelopeLen) := by
    unfold sdkBuildCodeScript
    by_cases hEmpty : (artifact.constructorSlots.isEmpty && artifact.codeSepIndexSlots.isEmpty &&
        artifact.codePartLenSlots.isEmpty) = true
    · rw [if_pos hEmpty]
      have hCtorNil : artifact.constructorSlots = [] := by
        simp only [Bool.and_eq_true, List.isEmpty_iff] at hEmpty; exact hEmpty.1.1
      have hCsNil : artifact.codeSepIndexSlots = [] := by
        simp only [Bool.and_eq_true, List.isEmpty_iff] at hEmpty; exact hEmpty.1.2
      have hPinNil : artifact.codePartLenSlots = [] := by
        simp only [Bool.and_eq_true, List.isEmpty_iff] at hEmpty; exact hEmpty.2
      have hResNil : sdkResolveCodeSepSlotValues artifact encArgs = [] := by
        unfold sdkResolveCodeSepSlotValues; rw [hCsNil]; rfl
      have hSubsNil : subs = [] := by simp [subs, hCtorNil, hResNil]
      have hNoOp : sdkApplySubstitutions artifact.templateBytes [] = artifact.templateBytes := rfl
      have hPatchNil : sdkPatchCodePartLenSlots artifact directBytes subs (directBytes.size + envelopeLen) =
          some directBytes := by
        unfold sdkPatchCodePartLenSlots; rw [hPinNil]; rfl
      rw [hPatchNil, ← hNoOp, ← hSubsNil, hSplicedEq]
    · rw [if_neg hEmpty]
      change sdkPatchCodePartLenSlots artifact (sdkApplySubstitutions artifact.templateBytes subs) subs
          ((sdkApplySubstitutions artifact.templateBytes subs).size + envelopeLen) =
        sdkPatchCodePartLenSlots artifact directBytes subs (directBytes.size + envelopeLen)
      rw [hSplicedEq]
  refine ⟨hEq, ?_⟩
  intro out hOut
  rw [hEq] at hOut
  exact sdkPatchCodePartLenSlots_preserves_size artifact directBytes out subs (directBytes.size + envelopeLen) hOut

/-- **Wave 76A Theorem 2 (`sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_full_capstone`):**
Strengthens `sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_capstone` by discharging
`BsvConsensusBytesAligned` statically for **BOTH** the valid selector `sel` **AND** EVERY
invalid selector `badSel : Int` (`badSel < 0 ∨ badSel ≥ numMethods`)!
Uses `initAbsStk := .minNum :: initArgsAbsStk`: since EVERY `.vBigint badSel` satisfies
`AbsSlot.minNum` unconditionally, invalid-selector rejection requires **ZERO `BsvConsensusBytesAligned`
premise** (only `AbsStackRel initArgsAbsStk st.stack`, `st.altstack = []`, and tx-bound preimage)! -/
theorem sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_full_capstone
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (targetOff : Nat) (realPre : ByteArray)
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (inscription? : Option SdkInscription) (stateTail? : Option ByteArray)
    (deployedBytes : ByteArray)
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (initArgsAbsStk : List AbsSlot)
    (hPG : flags.postGenesis = true)
    (hNoMinIf : flags.requireMinimalIf = false)
    (hForkId : (pushTxFlagByte sp.flag &&& 0x40) ≠ 0)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify (pushTxFlagByte sp.flag) (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) = some realPre)
    (hPre : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag))
    (hSdk : sdkGetLockingScript artifact encodedCtorArgs inscription? stateTail? = some deployedBytes)
    (hInsBounds : ∀ ins, inscription? = some ins → ins.contentType.size < 2 ^ 32 ∧ ins.data.size < 2 ^ 32)
    (hTailNonEmpty : ∀ tail, stateTail? = some tail → tail.size > 0)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hSdkMatchesCompiled : ∀ codeBytes, hexToBytes hex = some codeBytes →
      sdkBuildCodeScript artifact encodedCtorArgs inscription? = some codeBytes)
    (hVer : checkCompileHexCompleteStatefulDispatch p = true)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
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
      PinTopIsCodePartLen beforePin codePart sMid)
    (hArgsAbsRel : AbsStackRel initArgsAbsStk initialStack.stack)
    (hStaticCode : ∀ codeBytes, hexToBytes hex = some codeBytes →
      checkBsvStaticCodeBytesVerifyOnly targetOff (.minNum :: initArgsAbsStk) codeBytes = true) :
    let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
    ∃ codeBytes : ByteArray,
      hexToBytes hex = some codeBytes ∧
      checkMinimalDataBytes codeBytes.toList = true ∧
      splitTopLevelOpReturn deployedBytes =
        (match inscription? with | none => codeBytes | some ins => codeBytes ++ sdkBuildInscriptionEnvelope ins,
         stateTail?) ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (runBsvConsensusBytes env deployedBytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        runBsvConsensusBytes env deployedBytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          AbsStackRel initArgsAbsStk st.stack →
          st.altstack = [] →
          st.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
            (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) →
          scriptAcceptsClean
            (runBsvConsensusBytes env deployedBytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  have hMainAbsRel : AbsStackRel (.minNum :: initArgsAbsStk) (.vBigint (Int.ofNat sel) :: initialStack.stack) :=
    ⟨rfl, hArgsAbsRel⟩
  obtain ⟨codeBytes, hHex, hMin, hSplitEq, hAcc, hShape, hBadSelAl⟩ :=
    sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_capstone
      tx inputIdx ecdsaVerify flags targetOff realPre
      artifact encodedCtorArgs inscription? stateTail? deployedBytes
      p hex sel hSel Γ0 codePart sp initialAnf initialStack (.minNum :: initArgsAbsStk)
      hPG hNoMinIf hForkId hEcdsa hTxBound hRealPre hPre hSdk hInsBounds hTailNonEmpty
      hCompileHex hSdkMatchesCompiled hVer hSplit hΓ0 hEntry hGates hCodeLen hPinTop
      hMainAbsRel hStaticCode
  refine ⟨codeBytes, hHex, hMin, hSplitEq, hAcc, hShape, ?_⟩
  intro badSel hBad st hStRel hStAlt hStPre
  have hS := hStaticCode codeBytes hHex
  unfold checkBsvStaticCodeBytesVerifyOnly at hS
  have hR := (Bool.and_eq_true _ _ |>.mp hS).2
  have hBadAl : BsvConsensusBytesAligned
      (bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags) codeBytes
      { st with stack := .vBigint badSel :: st.stack } := by
    refine bsvConsensusBytesAligned_of_static_txBound_verifyOnly
      tx inputIdx deployedBytes ecdsaVerify flags (pushTxFlagByte sp.flag) targetOff codeBytes
      (.minNum :: initArgsAbsStk) [] { st with stack := .vBigint badSel :: st.stack }
      hNoMinIf hTxBound hStPre ?_ ⟨⟨rfl, hStRel⟩, by rw [hStAlt]; trivial⟩
    intro sops hP
    rw [hP] at hR
    simp only [Bool.and_eq_true] at hR
    exact ⟨hR.1.1, hR.1.2, hR.2⟩
  exact hBadSelAl badSel hBad st hBadAl

-- Wave 76A concrete `#guard` anti-vacuity witness with active R-095 `codePartLenSlots`:
private def sampleActivePinTree : List StackOp :=
  [ .placeholder 0 "x"
  , .opcode "OP_CODESEPARATOR"
  , .pushCodesepIndex
  , .rawBytes (ByteArray.mk #[0x04, 0x00, 0x00, 0x00, 0x00, 0x81, 0x9c, 0x69])
  , .push (.bigint 1) ]

#guard templateBytesOfParts (opsToDeployTemplatePartsIndexed 0 sampleActivePinTree).1 ==
  sampleSdkArtifact.templateBytes
#guard sdkBuildCodeScript sampleSdkArtifact sampleEncodedArg (some sampleIns) ==
  let directBytes := Emit.emitOps (substituteDeployOpsIndexed (fun _ => .bytes (ByteArray.mk #[0xaa, 0xbb, 0xcc])) (fun _ => 4) 0 sampleActivePinTree).1
  let subs := [(0, sampleEncodedArg 0), (2, Emit.encodePushBigInt 4)]
  sdkPatchCodePartLenSlots sampleSdkArtifact directBytes subs (directBytes.size + (sdkBuildInscriptionEnvelope sampleIns).size)

-- Wave 80 (F-0141): codePartLenSlots-only artifact (empty ctorSlots & codeSepIndexSlots)
private def sampleLenOnlyArtifact : SdkArtifact :=
  { templateBytes := ByteArray.mk #[0x04, 0x00, 0x00, 0x00, 0x00, 0x81, 0x9c, 0x69, 0x51]
  , constructorSlots := []
  , codeSepIndexSlots := []
  , codePartLenSlots := [⟨1⟩] }

#guard sdkBuildCodeScript sampleLenOnlyArtifact (fun _ => ByteArray.empty) none ==
  some (ByteArray.mk #[0x04, 0x09, 0x00, 0x00, 0x00, 0x81, 0x9c, 0x69, 0x51])

/-! ## Part 5 (Waves 85 & 89): SDK Initial State Serialization Model (`packages/runar-sdk/src/state.ts`) -/

/-- State field metadata mirroring `StateField` in `runar-ir-schema` (scalar and `FixedArray`). -/
structure SdkStateField where
  name : String
  type : String
  index : Nat
  fixedArraySyntheticNames : List String := []
  fixedArrayLeafType : Option String := none
  deriving DecidableEq, Repr

/-- Typed initial state value supplied at deployment time (scalar or nested `FixedArray`). -/
inductive SdkStateVal where
  | int (n : Int)
  | bool (b : Bool)
  | bytes (bs : ByteArray)
  | array (elems : List SdkStateVal)

-- Flatten a (possibly nested) `SdkStateVal.array` into a flat list of leaf scalars,
-- mirroring `flattenNested` in `packages/runar-sdk/src/state.ts`.
mutual
def flattenStateVal : SdkStateVal → List SdkStateVal
  | .array elems => flattenStateVals elems
  | v => [v]

def flattenStateVals : List SdkStateVal → List SdkStateVal
  | [] => []
  | x :: xs => flattenStateVal x ++ flattenStateVals xs
end

/-- Fixed raw byte width for fixed-size byte state types, mirroring `STATE_FIELD_WIDTHS`
in `packages/runar-ir-schema`. -/
def sdkRawStateWidth? : String → Option Nat
  | "PubKey" => some 33
  | "Addr" | "Ripemd160" => some 20
  | "Sha256" => some 32
  | "Point" | "P256Point" => some 64
  | "P384Point" => some 96
  | _ => none

/-- Exact 8-byte LE sign-magnitude integer encoder mirroring `encodeNum2Bin(n, 8)` in
`packages/runar-sdk/src/state.ts`. Fails closed if `|n| ≥ 2^63` so an out-of-range
state value can never silently wrap or flip sign on chain. -/
def sdkEncodeNum2Bin8 (n : Int) : Option ByteArray :=
  let limit : Int := 9223372036854775808 -- 2^63
  if n ≥ limit || n ≤ -limit then none
  else
    let neg := n < 0
    let absVal : Nat := n.natAbs
    let b0 : UInt8 := UInt8.ofNat (absVal % 256)
    let b1 : UInt8 := UInt8.ofNat ((absVal / 256) % 256)
    let b2 : UInt8 := UInt8.ofNat ((absVal / 65536) % 256)
    let b3 : UInt8 := UInt8.ofNat ((absVal / 16777216) % 256)
    let b4 : UInt8 := UInt8.ofNat ((absVal / 4294967296) % 256)
    let b5 : UInt8 := UInt8.ofNat ((absVal / 1099511627776) % 256)
    let b6 : UInt8 := UInt8.ofNat ((absVal / 281474976710656) % 256)
    let b7raw : UInt8 := UInt8.ofNat ((absVal / 72057594037927936) % 256)
    let b7 : UInt8 := if neg then b7raw ||| 0x80 else b7raw
    some (ByteArray.mk #[b0, b1, b2, b3, b4, b5, b6, b7])

theorem sdkEncodeNum2Bin8_size (n : Int) (bs : ByteArray)
    (h : sdkEncodeNum2Bin8 n = some bs) : bs.size = 8 := by
  unfold sdkEncodeNum2Bin8 at h
  dsimp only at h
  split at h
  · cases h
  · injection h with hEq; rw [← hEq]; rfl

/-- Variable-length `<len><data>` state-section framing mirroring `encodePushDataState` in
`packages/runar-sdk/src/state.ts` (deliberately NOT MINIMALDATA per #110, matching the
compiler's on-chain state codec). -/
def sdkEncodePushDataState (bs : ByteArray) : ByteArray :=
  let len := bs.size
  if len == 0 then ByteArray.mk #[0x00]
  else if len ≤ 75 then ByteArray.mk #[UInt8.ofNat len] ++ bs
  else if len ≤ 0xff then ByteArray.mk #[0x4c, UInt8.ofNat len] ++ bs
  else if len ≤ 0xffff then
    ByteArray.mk #[0x4d, UInt8.ofNat (len % 256), UInt8.ofNat (len / 256)] ++ bs
  else
    ByteArray.mk #[0x4e,
      UInt8.ofNat (len % 256),
      UInt8.ofNat ((len / 256) % 256),
      UInt8.ofNat ((len / 65536) % 256),
      UInt8.ofNat ((len / 16777216) % 256)] ++ bs

theorem sdkEncodePushDataState_size_pos (bs : ByteArray) :
    (sdkEncodePushDataState bs).size > 0 := by
  unfold sdkEncodePushDataState
  dsimp only
  split
  · decide
  · split
    · rw [ByteArray.size_append]; change (ByteArray.mk #[_]).size + bs.size > 0
      have : (ByteArray.mk #[UInt8.ofNat bs.size]).size = 1 := rfl; omega
    · split
      · rw [ByteArray.size_append]
        have : (ByteArray.mk #[0x4c, UInt8.ofNat bs.size]).size = 2 := rfl; omega
      · split
        · rw [ByteArray.size_append]
          have : (ByteArray.mk #[0x4d, UInt8.ofNat (bs.size % 256), UInt8.ofNat (bs.size / 256)]).size = 3 := rfl; omega
        · rw [ByteArray.size_append]
          have : (ByteArray.mk #[0x4e, UInt8.ofNat (bs.size % 256), UInt8.ofNat (bs.size / 256 % 256),
            UInt8.ofNat (bs.size / 65536 % 256), UInt8.ofNat (bs.size / 16777216 % 256)]).size = 5 := rfl; omega

/-- Wave 105 (F7): Unified numeric state-field predicate matching `ANF.Eval.statePropIsNumeric`,
`Stack.Lower.propTypeFixedSize` (8 bytes), and `packages/runar-sdk/src/state.ts` (`encodeStateValue`).
Mutable `RabinSig` and `RabinPubKey` are fixed 8-byte LE sign-magnitude integers, NOT varlen bytes. -/
def isNumericStateType (ty : String) : Bool :=
  ty == "bigint" || ty == "int" || ty == "RabinSig" || ty == "RabinPubKey"

def isBoolStateType (ty : String) : Bool :=
  ty == "boolean" || ty == "bool"

/-- Encode a single typed scalar state value mirroring `encodeStateValue` in
`packages/runar-sdk/src/state.ts`. Rejects unflattened `.array` values.
Wave 105 (F7): `RabinSig` and `RabinPubKey` use fixed 8-byte `sdkEncodeNum2Bin8` matching
`ANF/Eval/Stateful.lean`, `Stack/Lower.lean`, and `packages/runar-sdk/src/state.ts`. -/
def sdkEncodeStateVal (ty : String) (v : SdkStateVal) : Option ByteArray :=
  match v with
  | .int n => if isNumericStateType ty then sdkEncodeNum2Bin8 n else none
  | .bool b => if isBoolStateType ty then some (ByteArray.mk #[if b then 0x01 else 0x00]) else none
  | .bytes bs =>
      match sdkRawStateWidth? ty with
      | some w => if bs.size == w then some bs else none
      | none =>
          if isNumericStateType ty || isBoolStateType ty then none
          else some (sdkEncodePushDataState bs)
  | .array _ => none

theorem sdkEncodeStateVal_size_pos (ty : String) (v : SdkStateVal) (bs : ByteArray)
    (h : sdkEncodeStateVal ty v = some bs) : bs.size > 0 := by
  cases v with
  | int n =>
      simp only [sdkEncodeStateVal] at h
      split at h
      · rw [sdkEncodeNum2Bin8_size n bs h]; omega
      · cases h
  | bool b =>
      simp only [sdkEncodeStateVal] at h
      split at h
      · injection h with hEq; rw [← hEq]
        cases b <;> decide
      · cases h
  | bytes raw =>
      simp only [sdkEncodeStateVal] at h
      cases hW : sdkRawStateWidth? ty with
      | some w =>
          have hWPos : w > 0 := by
            unfold sdkRawStateWidth? at hW
            split at hW <;> simp at hW <;> omega
          rw [hW] at h
          dsimp only at h
          by_cases hSz : raw.size = w
          · simp only [hSz, beq_self_eq_true, ↓reduceIte, Option.some.injEq] at h
            rw [← h]; omega
          · have hF : (raw.size == w) = false := beq_false_of_ne hSz
            simp [hF] at h
      | none =>
          rw [hW] at h
          dsimp only at h
          split at h
          · cases h
          · injection h with hEq; rw [← hEq]
            exact sdkEncodePushDataState_size_pos raw
  | array _ => simp [sdkEncodeStateVal] at h

/-- Encode the flattened elements of a `FixedArray` state field in synthetic-name order
(matching `packages/runar-sdk/src/state.ts:serializeState`: per-element synthetic scalar
wins over grouped array when both are supplied). -/
def sdkEncodeFixedArrayElems (lookupVal : String → Option SdkStateVal)
    (leafTy : String) (flatFromArr? : Option (List SdkStateVal)) :
    Nat → List String → Option ByteArray
  | _, [] => some ByteArray.empty
  | idx, synthName :: rest => do
      let elem ← match lookupVal synthName with
        | some sv => some sv
        | none => flatFromArr?.bind (fun xs => xs[idx]?)
      let enc ← sdkEncodeStateVal leafTy elem
      let tail ← sdkEncodeFixedArrayElems lookupVal leafTy flatFromArr? (idx + 1) rest
      return enc ++ tail

theorem sdkEncodeFixedArrayElems_size_pos (lookupVal : String → Option SdkStateVal)
    (leafTy : String) (flatFromArr? : Option (List SdkStateVal))
    (idx : Nat) (s0 : String) (rest : List String) (bs : ByteArray)
    (h : sdkEncodeFixedArrayElems lookupVal leafTy flatFromArr? idx (s0 :: rest) = some bs) :
    bs.size > 0 := by
  have hStep : ∀ el,
      (do let enc ← sdkEncodeStateVal leafTy el
          let tail ← sdkEncodeFixedArrayElems lookupVal leafTy flatFromArr? (idx + 1) rest
          return enc ++ tail) = some bs → bs.size > 0 := by
    intro el hB
    simp only [Bind.bind, Option.bind, Pure.pure] at hB
    cases hE : sdkEncodeStateVal leafTy el with
    | none => simp [hE] at hB
    | some enc =>
        cases hT : sdkEncodeFixedArrayElems lookupVal leafTy flatFromArr? (idx + 1) rest with
        | none => simp [hE, hT] at hB
        | some tail =>
            simp only [hE, hT, Option.some.injEq] at hB; subst hB
            have hPos := sdkEncodeStateVal_size_pos leafTy el enc hE
            rw [ByteArray.size_append]; omega
  unfold sdkEncodeFixedArrayElems at h
  cases hL : lookupVal s0 with
  | some el =>
      rw [hL] at h
      exact hStep el h
  | none =>
      rw [hL] at h
      cases hF : flatFromArr?.bind (fun xs => xs[idx]?) with
      | none => rw [hF] at h; cases h
      | some el =>
          rw [hF] at h
          exact hStep el h

/-- Encode one declared `SdkStateField` (scalar or expanded `FixedArray`). -/
def sdkEncodeStateField (lookupVal : String → Option SdkStateVal) (f : SdkStateField) :
    Option ByteArray :=
  match f.fixedArraySyntheticNames with
  | [] => do
      let v ← lookupVal f.name
      sdkEncodeStateVal f.type v
  | names@(_ :: _) =>
      let leafTy := f.fixedArrayLeafType.getD f.type
      let flatFromArr? := match lookupVal f.name with
        | some (.array elems) => some (flattenStateVals elems)
        | _ => none
      sdkEncodeFixedArrayElems lookupVal leafTy flatFromArr? 0 names

theorem sdkEncodeStateField_size_pos (lookupVal : String → Option SdkStateVal)
    (f : SdkStateField) (bs : ByteArray)
    (h : sdkEncodeStateField lookupVal f = some bs) : bs.size > 0 := by
  unfold sdkEncodeStateField at h
  cases hN : f.fixedArraySyntheticNames with
  | nil =>
      rw [hN] at h
      simp only [Bind.bind, Option.bind] at h
      cases hV : lookupVal f.name with
      | none => simp [hV] at h
      | some v => simp only [hV] at h; exact sdkEncodeStateVal_size_pos f.type v bs h
  | cons s0 rest =>
      rw [hN] at h
      exact sdkEncodeFixedArrayElems_size_pos lookupVal (f.fixedArrayLeafType.getD f.type) _ 0 s0 rest bs h

/-- Insertion-sort state fields by `index` ascending (matching `state.ts:serializeState`). -/
def sortStateFieldsByIndex : List SdkStateField → List SdkStateField
  | [] => []
  | f :: rest =>
      let rec ins (x : SdkStateField) : List SdkStateField → List SdkStateField
        | [] => [x]
        | y :: ys => if x.index ≤ y.index then x :: y :: ys else y :: ins x ys
      ins f (sortStateFieldsByIndex rest)

private theorem sortStateFieldsByIndex_ins_length (x : SdkStateField) :
    ∀ xs, (sortStateFieldsByIndex.ins x xs).length = xs.length + 1
  | [] => rfl
  | y :: ys => by
      unfold sortStateFieldsByIndex.ins
      split <;> simp [sortStateFieldsByIndex_ins_length x ys]

theorem sortStateFieldsByIndex_length :
    ∀ fs, (sortStateFieldsByIndex fs).length = fs.length
  | [] => rfl
  | f :: rest => by
      simp [sortStateFieldsByIndex, sortStateFieldsByIndex_ins_length, sortStateFieldsByIndex_length rest]

/-- Serialize an ordered list of state fields (scalar and `FixedArray`) using `lookupVal`,
failing closed if any declared field or array element is missing or fails validation. -/
def sdkSerializeStateSorted (lookupVal : String → Option SdkStateVal) :
    List SdkStateField → Option ByteArray
  | [] => some ByteArray.empty
  | f :: rest => do
      let enc ← sdkEncodeStateField lookupVal f
      let tail ← sdkSerializeStateSorted lookupVal rest
      return enc ++ tail

def sdkSerializeState (fields : List SdkStateField) (lookupVal : String → Option SdkStateVal) :
    Option ByteArray :=
  sdkSerializeStateSorted lookupVal (sortStateFieldsByIndex fields)

theorem sdkSerializeStateSorted_size_pos (lookupVal : String → Option SdkStateVal)
    (f : SdkStateField) (rest : List SdkStateField) (bs : ByteArray)
    (h : sdkSerializeStateSorted lookupVal (f :: rest) = some bs) :
    bs.size > 0 := by
  unfold sdkSerializeStateSorted at h
  simp only [Bind.bind, Option.bind, Pure.pure] at h
  cases hE : sdkEncodeStateField lookupVal f with | none => simp [hE] at h | some enc =>
  cases hT : sdkSerializeStateSorted lookupVal rest with | none => simp [hE, hT] at h | some tail =>
  simp only [hE, hT, Option.some.injEq] at h; subst h
  have hPos := sdkEncodeStateField_size_pos lookupVal f enc hE
  rw [ByteArray.size_append]; omega

theorem sdkSerializeState_size_pos (fields : List SdkStateField)
    (lookupVal : String → Option SdkStateVal) (bs : ByteArray)
    (hNe : fields ≠ []) (h : sdkSerializeState fields lookupVal = some bs) :
    bs.size > 0 := by
  unfold sdkSerializeState at h
  cases hS : sortStateFieldsByIndex fields with
  | nil =>
      have hLen := sortStateFieldsByIndex_length fields
      rw [hS] at hLen
      cases fields with
      | nil => exact absurd rfl hNe
      | cons _ _ => simp at hLen
  | cons f rest =>
      rw [hS] at h
      exact sdkSerializeStateSorted_size_pos lookupVal f rest bs h

/-- **Wave 85 / Wave 89 Theorem (`sdkGetLockingScript_withDerivedState_splits_codePart_and_state`):**
Deriving the initial state tail directly from declared scalar and `FixedArray` `SdkStateField`s
via `sdkSerializeState` (matching `packages/runar-sdk/src/state.ts`) and feeding it into
`sdkGetLockingScript` unconditionally yields a non-empty state tail that splits cleanly at the
top-level `OP_RETURN`! -/
theorem sdkGetLockingScript_withDerivedState_splits_codePart_and_state
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (inscription? : Option SdkInscription)
    (fields : List SdkStateField) (lookupVal : String → Option SdkStateVal)
    (codeBytes stateTail deployedBytes : ByteArray)
    (hFieldsNe : fields ≠ [])
    (hState : sdkSerializeState fields lookupVal = some stateTail)
    (hBuild : sdkBuildCodeScript artifact encodedCtorArgs inscription? = some codeBytes)
    (hSdk : sdkGetLockingScript artifact encodedCtorArgs inscription? (some stateTail) = some deployedBytes)
    (hClean : codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hInsBounds : ∀ ins, inscription? = some ins → ins.contentType.size < 2 ^ 32 ∧ ins.data.size < 2 ^ 32) :
    let codePart := match inscription? with
      | none => codeBytes
      | some ins => codeBytes ++ sdkBuildInscriptionEnvelope ins
    splitTopLevelOpReturn deployedBytes = (codePart, some stateTail) :=
  sdkGetLockingScript_splits_codePart_and_state artifact encodedCtorArgs inscription?
    (some stateTail) codeBytes deployedBytes hBuild hSdk hClean hInsBounds
    (fun tail hEq => by
      injection hEq with hT; subst hT
      exact sdkSerializeState_size_pos fields lookupVal stateTail hFieldsNe hState)

-- Wave 105 (F7 + F2): Unified State Codec Round-Trip Proofs (incl. RabinSig / RabinPubKey)
-- and Baked `_codePart` Length-Pin Inscription Guard.

/-- Decode an 8-byte LE sign-magnitude integer (inverse of `sdkEncodeNum2Bin8`). -/
def sdkDecodeNum2Bin8? (bs : ByteArray) (off : Nat) : Option (Int × Nat) :=
  if off + 8 ≤ bs.size then
    let b0 := (bs.get! off).toNat
    let b1 := (bs.get! (off + 1)).toNat
    let b2 := (bs.get! (off + 2)).toNat
    let b3 := (bs.get! (off + 3)).toNat
    let b4 := (bs.get! (off + 4)).toNat
    let b5 := (bs.get! (off + 5)).toNat
    let b6 := (bs.get! (off + 6)).toNat
    let b7 := (bs.get! (off + 7)).toNat
    let neg := b7 ≥ 128
    let b7mag := if neg then b7 - 128 else b7
    let mag : Nat :=
      b0 + b1 * 256 + b2 * 65536 + b3 * 16777216 +
      b4 * 4294967296 + b5 * 1099511627776 + b6 * 281474976710656 +
      b7mag * 72057594037927936
    let v : Int := if neg then -Int.ofNat mag else Int.ofNat mag
    some (v, off + 8)
  else none

/-- Decode a variable-length pushdata-framed state value (inverse of `sdkEncodePushDataState`). -/
def sdkDecodePushDataState? (bs : ByteArray) (off : Nat) : Option (ByteArray × Nat) :=
  if off < bs.size then
    let b := (bs.get! off).toNat
    if b == 0 then some (ByteArray.empty, off + 1)
    else if 1 ≤ b && b ≤ 75 then
      if off + 1 + b ≤ bs.size then some (bs.extract (off + 1) (off + 1 + b), off + 1 + b)
      else none
    else if b == 0x4c then
      if off + 2 ≤ bs.size then
        let sz := (bs.get! (off + 1)).toNat
        if off + 2 + sz ≤ bs.size then some (bs.extract (off + 2) (off + 2 + sz), off + 2 + sz)
        else none
      else none
    else if b == 0x4d then
      if off + 3 ≤ bs.size then
        let sz := (bs.get! (off + 1)).toNat + 256 * (bs.get! (off + 2)).toNat
        if off + 3 + sz ≤ bs.size then some (bs.extract (off + 3) (off + 3 + sz), off + 3 + sz)
        else none
      else none
    else if b == 0x4e then
      if off + 5 ≤ bs.size then
        let sz := (bs.get! (off + 1)).toNat + 256 * (bs.get! (off + 2)).toNat +
                  65536 * (bs.get! (off + 3)).toNat + 16777216 * (bs.get! (off + 4)).toNat
        if off + 5 + sz ≤ bs.size then some (bs.extract (off + 5) (off + 5 + sz), off + 5 + sz)
        else none
      else none
    else none
  else none

/-- Decode a single scalar state field at `off` in `bs` using the unified ANF/SDK type layout
(`bigint`/`int`/`RabinSig`/`RabinPubKey` = 8B LE sign-magnitude; `boolean`/`bool` = 1B;
fixed-width byte types = raw `w`B; variable-length bytes = pushdata-framed). -/
def sdkDecodeStateVal? (ty : String) (bs : ByteArray) (off : Nat) : Option (SdkStateVal × Nat) :=
  if isNumericStateType ty then
    (sdkDecodeNum2Bin8? bs off).map fun (n, next) => (.int n, next)
  else if isBoolStateType ty then
    if off + 1 ≤ bs.size then
      let b := bs.get! off
      if b == 0x00 then some (.bool false, off + 1)
      else if b == 0x01 then some (.bool true, off + 1)
      else none
    else none
  else
    match sdkRawStateWidth? ty with
    | some w =>
        if off + w ≤ bs.size then some (.bytes (bs.extract off (off + w)), off + w)
        else none
    | none =>
        (sdkDecodePushDataState? bs off).map fun (raw, next) => (.bytes raw, next)

private theorem ba_get!_eq_getElem (bs : ByteArray) (i : Nat) (hi : i < bs.size) :
    bs.get! i = bs[i] := by
  change bs.data[i]! = bs.data[i]
  exact getElem!_pos bs.data i hi

private theorem ba_get_append_left (a b : ByteArray) (k : Nat) (hk : k < a.size) :
    (a ++ b).get! k = a.get! k := by
  have hLt : k < (a ++ b).size := by rw [ByteArray.size_append]; omega
  rw [ba_get!_eq_getElem (a ++ b) k hLt, ba_get!_eq_getElem a k hk]
  exact ByteArray.getElem_append_left hk

private theorem nat_or_128_eq_add (a : Nat) (h : a < 128) : a ||| 128 = a + 128 := by
  have hAll : ∀ x : Fin 128, x.val ||| 128 = x.val + 128 := by decide
  exact hAll ⟨a, h⟩

private theorem ba_get_append_mid (pre mid suf : ByteArray) (k : Nat) (hk : k < mid.size) :
    (pre ++ mid ++ suf).get! (pre.size + k) = mid.get! k := by
  have hLt1 : pre.size + k < (pre ++ mid).size := by rw [ByteArray.size_append]; omega
  have hLt2 : pre.size + k < (pre ++ mid ++ suf).size := by rw [ByteArray.size_append]; omega
  rw [ba_get!_eq_getElem (pre ++ mid ++ suf) (pre.size + k) hLt2,
      ba_get!_eq_getElem mid k hk]
  rw [ByteArray.getElem_append_left hLt1]
  rw [ByteArray.getElem_append_right (Nat.le_add_right pre.size k)]
  simp [Nat.add_sub_cancel_left]

private theorem ba_extract_append_mid (pre mid suf : ByteArray) :
    (pre ++ mid ++ suf).extract pre.size (pre.size + mid.size) = mid := by
  apply ByteArray.ext
  apply Array.ext
  · change ((pre ++ mid ++ suf).extract pre.size (pre.size + mid.size)).size = mid.size
    rw [ByteArray.size_extract, ByteArray.size_append, ByteArray.size_append]; omega
  · intro i hi1 hi2
    have hIMid : i < mid.size := hi2
    have hEx : ((pre ++ mid ++ suf).extract pre.size (pre.size + mid.size))[i]'hi1 =
        (pre ++ mid ++ suf)[pre.size + i]'(by rw [ByteArray.size_append, ByteArray.size_append]; omega) :=
      ByteArray.getElem_extract (b := pre ++ mid ++ suf) (start := pre.size) (stop := pre.size + mid.size) (i := i) hi1
    have hMid := ba_get_append_mid pre mid suf i hIMid
    rw [ba_get!_eq_getElem _ _ (by rw [ByteArray.size_append, ByteArray.size_append]; omega),
        ba_get!_eq_getElem _ _ hIMid] at hMid
    exact hEx.trans hMid

theorem sdkDecodeNum2Bin8?_sdkEncodeNum2Bin8 (n : Int) (enc pre suf : ByteArray)
    (hEnc : sdkEncodeNum2Bin8 n = some enc) :
    sdkDecodeNum2Bin8? (pre ++ enc ++ suf) pre.size = some (n, pre.size + enc.size) := by
  unfold sdkEncodeNum2Bin8 at hEnc
  dsimp only at hEnc
  split at hEnc
  · cases hEnc
  · rename_i hInRange
    injection hEnc with hEq
    subst hEq
    have hAbsLt : n.natAbs < 9223372036854775808 := by
      simp only [Bool.or_eq_true, decide_eq_true_eq] at hInRange
      omega
    let bs8 : ByteArray := ByteArray.mk #[
        UInt8.ofNat (n.natAbs % 256),
        UInt8.ofNat (n.natAbs / 256 % 256),
        UInt8.ofNat (n.natAbs / 65536 % 256),
        UInt8.ofNat (n.natAbs / 16777216 % 256),
        UInt8.ofNat (n.natAbs / 4294967296 % 256),
        UInt8.ofNat (n.natAbs / 1099511627776 % 256),
        UInt8.ofNat (n.natAbs / 281474976710656 % 256),
        if n < 0 then UInt8.ofNat (n.natAbs / 72057594037927936 % 256) ||| 128
        else UInt8.ofNat (n.natAbs / 72057594037927936 % 256)]
    change sdkDecodeNum2Bin8? (pre ++ bs8 ++ suf) pre.size = some (n, pre.size + bs8.size)
    have hSz : bs8.size = 8 := rfl
    unfold sdkDecodeNum2Bin8?
    have hLe : pre.size + 8 ≤ (pre ++ bs8 ++ suf).size := by
      simp only [ByteArray.size_append, hSz]; omega
    simp only [hLe, ↓reduceIte, hSz]
    have hG0 := ba_get_append_mid pre bs8 suf 0 (by rw [hSz]; omega)
    have hG1 := ba_get_append_mid pre bs8 suf 1 (by rw [hSz]; omega)
    have hG2 := ba_get_append_mid pre bs8 suf 2 (by rw [hSz]; omega)
    have hG3 := ba_get_append_mid pre bs8 suf 3 (by rw [hSz]; omega)
    have hG4 := ba_get_append_mid pre bs8 suf 4 (by rw [hSz]; omega)
    have hG5 := ba_get_append_mid pre bs8 suf 5 (by rw [hSz]; omega)
    have hG6 := ba_get_append_mid pre bs8 suf 6 (by rw [hSz]; omega)
    have hG7 := ba_get_append_mid pre bs8 suf 7 (by rw [hSz]; omega)
    simp only [Nat.add_zero] at hG0
    rw [hG0, hG1, hG2, hG3, hG4, hG5, hG6, hG7]
    have hB0 : bs8.get! 0 = UInt8.ofNat (n.natAbs % 256) := rfl
    have hB1 : bs8.get! 1 = UInt8.ofNat (n.natAbs / 256 % 256) := rfl
    have hB2 : bs8.get! 2 = UInt8.ofNat (n.natAbs / 65536 % 256) := rfl
    have hB3 : bs8.get! 3 = UInt8.ofNat (n.natAbs / 16777216 % 256) := rfl
    have hB4 : bs8.get! 4 = UInt8.ofNat (n.natAbs / 4294967296 % 256) := rfl
    have hB5 : bs8.get! 5 = UInt8.ofNat (n.natAbs / 1099511627776 % 256) := rfl
    have hB6 : bs8.get! 6 = UInt8.ofNat (n.natAbs / 281474976710656 % 256) := rfl
    have hB7 : bs8.get! 7 =
        (if n < 0 then UInt8.ofNat (n.natAbs / 72057594037927936 % 256) ||| 128
         else UInt8.ofNat (n.natAbs / 72057594037927936 % 256)) := rfl
    rw [hB0, hB1, hB2, hB3, hB4, hB5, hB6, hB7]
    have hTopLt : n.natAbs / 72057594037927936 < 128 := by omega
    have hTopMod : n.natAbs / 72057594037927936 % 256 = n.natAbs / 72057594037927936 :=
      Nat.mod_eq_of_lt (by omega)
    have hByte0 : (UInt8.ofNat (n.natAbs % 256)).toNat = n.natAbs % 256 := by simp
    have hByte1 : (UInt8.ofNat (n.natAbs / 256 % 256)).toNat = n.natAbs / 256 % 256 := by simp
    have hByte2 : (UInt8.ofNat (n.natAbs / 65536 % 256)).toNat = n.natAbs / 65536 % 256 := by simp
    have hByte3 : (UInt8.ofNat (n.natAbs / 16777216 % 256)).toNat = n.natAbs / 16777216 % 256 := by simp
    have hByte4 : (UInt8.ofNat (n.natAbs / 4294967296 % 256)).toNat = n.natAbs / 4294967296 % 256 := by simp
    have hByte5 : (UInt8.ofNat (n.natAbs / 1099511627776 % 256)).toNat = n.natAbs / 1099511627776 % 256 := by simp
    have hByte6 : (UInt8.ofNat (n.natAbs / 281474976710656 % 256)).toNat = n.natAbs / 281474976710656 % 256 := by simp
    have hRecon :
        n.natAbs % 256 + n.natAbs / 256 % 256 * 256 + n.natAbs / 65536 % 256 * 65536 +
        n.natAbs / 16777216 % 256 * 16777216 + n.natAbs / 4294967296 % 256 * 4294967296 +
        n.natAbs / 1099511627776 % 256 * 1099511627776 +
        n.natAbs / 281474976710656 % 256 * 281474976710656 +
        n.natAbs / 72057594037927936 * 72057594037927936 = n.natAbs := by omega
    by_cases hNeg : n < 0
    · simp only [hNeg, ↓reduceIte]
      have hOr : (UInt8.ofNat (n.natAbs / 72057594037927936 % 256) ||| 128).toNat =
          n.natAbs / 72057594037927936 + 128 := by
        rw [hTopMod, UInt8.toNat_or]
        have hA : (UInt8.ofNat (n.natAbs / 72057594037927936)).toNat = n.natAbs / 72057594037927936 := by
          simp; omega
        rw [hA]
        exact nat_or_128_eq_add _ hTopLt
      simp only [hByte0, hByte1, hByte2, hByte3, hByte4, hByte5, hByte6, hOr]
      have hGe128 : n.natAbs / 72057594037927936 + 128 ≥ 128 := by omega
      simp only [hGe128, ↓reduceIte, Nat.add_sub_cancel]
      rw [hRecon]
      simp only [Option.some.injEq, Prod.mk.injEq, and_true]
      cases n with
      | ofNat k => exact absurd hNeg (Int.not_lt.mpr (Int.ofNat_nonneg k))
      | negSucc k => rfl
    · simp only [hNeg, ↓reduceIte]
      have hByte7 : (UInt8.ofNat (n.natAbs / 72057594037927936 % 256)).toNat =
          n.natAbs / 72057594037927936 := by
        rw [hTopMod]; simp; omega
      simp only [hByte0, hByte1, hByte2, hByte3, hByte4, hByte5, hByte6, hByte7]
      have hNotGe : ¬(n.natAbs / 72057594037927936 ≥ 128) := by omega
      simp only [hNotGe, ↓reduceIte]
      rw [hRecon]
      simp only [Option.some.injEq, Prod.mk.injEq, and_true]
      cases n with
      | ofNat k => rfl
      | negSucc k => exact absurd (Int.negSucc_lt_zero k) hNeg

/-- Wave 105 (F7): Exact scalar state-codec round-trip theorem for ALL fixed-width and
numeric state types (including `bigint`, `RabinSig`, `RabinPubKey`, `boolean`, `PubKey`,
`Addr`, `Ripemd160`, `Sha256`, `Point`, `P256Point`, `P384Point`), plus variable-length
`ByteString`s up to `2^32 - 1` bytes. -/
theorem sdkDecodeStateVal?_sdkEncodeStateVal (ty : String) (v : SdkStateVal)
    (enc pre suf : ByteArray)
    (hBound : ∀ bs, v = .bytes bs → bs.size < 2 ^ 32)
    (hEnc : sdkEncodeStateVal ty v = some enc) :
    sdkDecodeStateVal? ty (pre ++ enc ++ suf) pre.size = some (v, pre.size + enc.size) := by
  cases v with
  | array _ => simp [sdkEncodeStateVal] at hEnc
  | int n =>
      unfold sdkEncodeStateVal at hEnc
      cases hNum : isNumericStateType ty with
      | false => simp [hNum] at hEnc
      | true =>
          simp only [hNum, ↓reduceIte] at hEnc
          unfold sdkDecodeStateVal?
          simp only [hNum, ↓reduceIte]
          rw [sdkDecodeNum2Bin8?_sdkEncodeNum2Bin8 n enc pre suf hEnc]
          rfl
  | bool b =>
      unfold sdkEncodeStateVal at hEnc
      cases hBool : isBoolStateType ty with
      | false => simp [hBool] at hEnc
      | true =>
          simp only [hBool, ↓reduceIte, Option.some.injEq] at hEnc
          subst hEnc
          have hNotNum : isNumericStateType ty = false := by
            unfold isBoolStateType at hBool
            unfold isNumericStateType
            simp only [Bool.or_eq_true, beq_iff_eq] at hBool
            rcases hBool with rfl | rfl <;> decide
          unfold sdkDecodeStateVal?
          simp only [hNotNum, Bool.false_eq_true, ↓reduceIte, hBool]
          have hSz : (ByteArray.mk #[if b then 1 else 0]).size = 1 := rfl
          have hLe : pre.size + 1 ≤ (pre ++ ByteArray.mk #[if b then 1 else 0] ++ suf).size := by
            simp only [ByteArray.size_append, hSz]; omega
          simp only [hLe, ↓reduceIte, hSz]
          have hG0 := ba_get_append_mid pre (ByteArray.mk #[if b then 1 else 0]) suf 0 (by rw [hSz]; omega)
          simp only [Nat.add_zero] at hG0
          rw [hG0]
          cases b <;> rfl
  | bytes raw =>
      have hRawLt : raw.size < 2 ^ 32 := hBound raw rfl
      unfold sdkEncodeStateVal at hEnc
      cases hW : sdkRawStateWidth? ty with
      | some w =>
          rw [hW] at hEnc
          dsimp only at hEnc
          by_cases hEqW : raw.size = w
          · simp only [hEqW, beq_self_eq_true, ↓reduceIte, Option.some.injEq] at hEnc
            subst hEnc
            have hNotNum : isNumericStateType ty = false := by
              unfold sdkRawStateWidth? at hW
              split at hW <;> simp at hW <;> decide
            have hNotBool : isBoolStateType ty = false := by
              unfold sdkRawStateWidth? at hW
              split at hW <;> simp at hW <;> decide
            unfold sdkDecodeStateVal?
            simp only [hNotNum, hNotBool, Bool.false_eq_true, ↓reduceIte, hW]
            have hLe : pre.size + w ≤ (pre ++ raw ++ suf).size := by
              simp only [ByteArray.size_append]; omega
            simp only [hLe, ↓reduceIte]
            rw [← hEqW, ba_extract_append_mid]
          · have hF : (raw.size == w) = false := beq_false_of_ne hEqW
            simp [hF] at hEnc
      | none =>
          rw [hW] at hEnc
          dsimp only at hEnc
          cases hNum : isNumericStateType ty with
          | true => simp [hNum] at hEnc
          | false =>
              cases hBool : isBoolStateType ty with
              | true => simp [hNum, hBool] at hEnc
              | false =>
                  simp only [hNum, hBool, Bool.or_self, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hEnc
                  subst hEnc
                  unfold sdkDecodeStateVal?
                  simp only [hNum, hBool, Bool.false_eq_true, ↓reduceIte, hW]
                  -- Decode pushdata-framed `sdkEncodePushDataState raw`
                  unfold sdkEncodePushDataState sdkDecodePushDataState?
                  by_cases h0 : raw.size = 0
                  · have hRawEmpty : raw = ByteArray.empty := by
                      cases raw with | mk d =>
                      have hD : d = #[] := Array.eq_empty_of_size_eq_zero h0
                      subst hD; rfl
                    subst hRawEmpty
                    have hSz0 : (ByteArray.mk #[0]).size = 1 := rfl
                    have hLt : pre.size < (pre ++ ByteArray.mk #[0] ++ suf).size := by
                      simp only [ByteArray.size_append, hSz0]; omega
                    simp only [ByteArray.size_empty, beq_self_eq_true, ↓reduceIte, hLt]
                    have hG0 := ba_get_append_mid pre (ByteArray.mk #[0]) suf 0 (by decide)
                    simp only [Nat.add_zero] at hG0
                    rw [hG0]
                    rfl
                  · have h0b : (raw.size == 0) = false := beq_false_of_ne h0
                    simp only [h0b, Bool.false_eq_true, ↓reduceIte]
                    by_cases h75 : raw.size ≤ 75
                    · simp only [h75, ↓reduceIte]
                      have hAssoc : pre ++ (ByteArray.mk #[UInt8.ofNat raw.size] ++ raw) ++ suf =
                          (pre ++ ByteArray.mk #[UInt8.ofNat raw.size]) ++ raw ++ suf := by
                        simp [ByteArray.append_assoc]
                      have hSz1 : (ByteArray.mk #[UInt8.ofNat raw.size]).size = 1 := rfl
                      have hLt : pre.size < (pre ++ (ByteArray.mk #[UInt8.ofNat raw.size] ++ raw) ++ suf).size := by
                        simp only [ByteArray.size_append, hSz1]; omega
                      simp only [hLt, ↓reduceIte]
                      have hG0 := ba_get_append_mid pre (ByteArray.mk #[UInt8.ofNat raw.size] ++ raw) suf 0
                        (by simp only [ByteArray.size_append, hSz1]; omega)
                      simp only [Nat.add_zero] at hG0
                      rw [hG0]
                      have hHdr : (ByteArray.mk #[UInt8.ofNat raw.size] ++ raw).get! 0 = UInt8.ofNat raw.size :=
                        ba_get_append_left (ByteArray.mk #[UInt8.ofNat raw.size]) raw 0 (by rw [hSz1]; omega)
                      rw [hHdr]
                      have hToNat : (UInt8.ofNat raw.size).toNat = raw.size := by
                        simp; omega
                      rw [hToNat]
                      have hRange : (raw.size == 0) = false ∧ (1 ≤ raw.size ∧ raw.size ≤ 75) :=
                        ⟨h0b, by omega, h75⟩
                      have hLe : pre.size + 1 + raw.size ≤ (pre ++ (ByteArray.mk #[UInt8.ofNat raw.size] ++ raw) ++ suf).size := by
                        simp only [ByteArray.size_append, hSz1]; omega
                      simp only [hRange.1, Bool.false_eq_true, ↓reduceIte, hRange.2.1, hRange.2.2, hLe]
                      rw [hAssoc]
                      have hPreSz : (pre ++ ByteArray.mk #[UInt8.ofNat raw.size]).size = pre.size + 1 := by
                        simp [ByteArray.size_append, hSz1]
                      rw [← hPreSz, ba_extract_append_mid]
                      simp [hPreSz, ByteArray.size_append, hSz1, Nat.add_assoc]
                    · simp only [h75, ↓reduceIte]
                      by_cases h255 : raw.size ≤ 255
                      · simp only [h255, ↓reduceIte]
                        let hdr : ByteArray := ByteArray.mk #[0x4c, UInt8.ofNat raw.size]
                        change (sdkDecodePushDataState? (pre ++ (hdr ++ raw) ++ suf) pre.size).map (fun x => (SdkStateVal.bytes x.1, x.2)) =
                          some (SdkStateVal.bytes raw, pre.size + (hdr ++ raw).size)
                        unfold sdkDecodePushDataState?
                        have hHdrSz : hdr.size = 2 := rfl
                        have hAssoc : pre ++ (hdr ++ raw) ++ suf = (pre ++ hdr) ++ raw ++ suf := by
                          simp [ByteArray.append_assoc]
                        have hLt : pre.size < (pre ++ (hdr ++ raw) ++ suf).size := by
                          simp only [ByteArray.size_append, hHdrSz]; omega
                        simp only [hLt, ↓reduceIte]
                        have hG0 := ba_get_append_mid pre (hdr ++ raw) suf 0 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                        have hG1 := ba_get_append_mid pre (hdr ++ raw) suf 1 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                        simp only [Nat.add_zero] at hG0
                        rw [hG0, hG1]
                        have hH0 : (hdr ++ raw).get! 0 = 0x4c :=
                          ba_get_append_left hdr raw 0 (by rw [hHdrSz]; omega)
                        have hH1 : (hdr ++ raw).get! 1 = UInt8.ofNat raw.size :=
                          ba_get_append_left hdr raw 1 (by rw [hHdrSz]; omega)
                        rw [hH0, hH1]
                        have hSz1 : (UInt8.ofNat raw.size).toNat = raw.size := by
                          simp; omega
                        have hLe2 : pre.size + 2 ≤ (pre ++ (hdr ++ raw) ++ suf).size := by
                          simp only [ByteArray.size_append, hHdrSz]; omega
                        have hLeTot : pre.size + 2 + raw.size ≤ (pre ++ (hdr ++ raw) ++ suf).size := by
                          simp only [ByteArray.size_append, hHdrSz]; omega
                        simp only [show (0x4c : UInt8).toNat = 76 from rfl, hSz1, hLe2, hLeTot,
                          show ¬(76 == 0) from by decide, show ¬(1 ≤ 76 ∧ 76 ≤ 75) from by decide,
                          show (76 == 0x4c) = true from rfl, ↓reduceIte]
                        rw [hAssoc]
                        have hPreSz : (pre ++ hdr).size = pre.size + 2 := by simp [ByteArray.size_append, hHdrSz]
                        rw [← hPreSz, ba_extract_append_mid]
                        simp [hPreSz, ByteArray.size_append, hHdrSz, Nat.add_assoc]
                      · simp only [h255, ↓reduceIte]
                        by_cases h65535 : raw.size ≤ 65535
                        · simp only [h65535, ↓reduceIte]
                          let hdr : ByteArray := ByteArray.mk #[0x4d, UInt8.ofNat (raw.size % 256), UInt8.ofNat (raw.size / 256)]
                          change (sdkDecodePushDataState? (pre ++ (hdr ++ raw) ++ suf) pre.size).map (fun x => (SdkStateVal.bytes x.1, x.2)) =
                            some (SdkStateVal.bytes raw, pre.size + (hdr ++ raw).size)
                          unfold sdkDecodePushDataState?
                          have hHdrSz : hdr.size = 3 := rfl
                          have hAssoc : pre ++ (hdr ++ raw) ++ suf = (pre ++ hdr) ++ raw ++ suf := by
                            simp [ByteArray.append_assoc]
                          have hLt : pre.size < (pre ++ (hdr ++ raw) ++ suf).size := by
                            simp only [ByteArray.size_append, hHdrSz]; omega
                          simp only [hLt, ↓reduceIte]
                          have hG0 := ba_get_append_mid pre (hdr ++ raw) suf 0 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                          have hG1 := ba_get_append_mid pre (hdr ++ raw) suf 1 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                          have hG2 := ba_get_append_mid pre (hdr ++ raw) suf 2 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                          simp only [Nat.add_zero] at hG0
                          rw [hG0, hG1, hG2]
                          have hH0 : (hdr ++ raw).get! 0 = 0x4d :=
                            ba_get_append_left hdr raw 0 (by rw [hHdrSz]; omega)
                          have hH1 : (hdr ++ raw).get! 1 = UInt8.ofNat (raw.size % 256) :=
                            ba_get_append_left hdr raw 1 (by rw [hHdrSz]; omega)
                          have hH2 : (hdr ++ raw).get! 2 = UInt8.ofNat (raw.size / 256) :=
                            ba_get_append_left hdr raw 2 (by rw [hHdrSz]; omega)
                          rw [hH0, hH1, hH2]
                          have hSzEq : (UInt8.ofNat (raw.size % 256)).toNat + 256 * (UInt8.ofNat (raw.size / 256)).toNat = raw.size := by
                            simp; omega
                          have hLe3 : pre.size + 3 ≤ (pre ++ (hdr ++ raw) ++ suf).size := by
                            simp only [ByteArray.size_append, hHdrSz]; omega
                          have hLeTot : pre.size + 3 + raw.size ≤ (pre ++ (hdr ++ raw) ++ suf).size := by
                            simp only [ByteArray.size_append, hHdrSz]; omega
                          simp only [show (0x4d : UInt8).toNat = 77 from rfl, hSzEq, hLe3, hLeTot,
                            show ¬(77 == 0) from by decide, show ¬(1 ≤ 77 ∧ 77 ≤ 75) from by decide,
                            show (77 == 0x4c) = false from rfl, show (77 == 0x4d) = true from rfl,
                            Bool.false_eq_true, ↓reduceIte]
                          rw [hAssoc]
                          have hPreSz : (pre ++ hdr).size = pre.size + 3 := by simp [ByteArray.size_append, hHdrSz]
                          rw [← hPreSz, ba_extract_append_mid]
                          simp [hPreSz, ByteArray.size_append, hHdrSz, Nat.add_assoc]
                        · simp only [h65535, ↓reduceIte]
                          let hdr : ByteArray := ByteArray.mk #[0x4e,
                            UInt8.ofNat (raw.size % 256),
                            UInt8.ofNat (raw.size / 256 % 256),
                            UInt8.ofNat (raw.size / 65536 % 256),
                            UInt8.ofNat (raw.size / 16777216 % 256)]
                          change (sdkDecodePushDataState? (pre ++ (hdr ++ raw) ++ suf) pre.size).map (fun x => (SdkStateVal.bytes x.1, x.2)) =
                            some (SdkStateVal.bytes raw, pre.size + (hdr ++ raw).size)
                          unfold sdkDecodePushDataState?
                          have hHdrSz : hdr.size = 5 := rfl
                          have hAssoc : pre ++ (hdr ++ raw) ++ suf = (pre ++ hdr) ++ raw ++ suf := by
                            simp [ByteArray.append_assoc]
                          have hLt : pre.size < (pre ++ (hdr ++ raw) ++ suf).size := by
                            simp only [ByteArray.size_append, hHdrSz]; omega
                          simp only [hLt, ↓reduceIte]
                          have hG0 := ba_get_append_mid pre (hdr ++ raw) suf 0 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                          have hG1 := ba_get_append_mid pre (hdr ++ raw) suf 1 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                          have hG2 := ba_get_append_mid pre (hdr ++ raw) suf 2 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                          have hG3 := ba_get_append_mid pre (hdr ++ raw) suf 3 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                          have hG4 := ba_get_append_mid pre (hdr ++ raw) suf 4 (by simp only [ByteArray.size_append, hHdrSz]; omega)
                          simp only [Nat.add_zero] at hG0
                          rw [hG0, hG1, hG2, hG3, hG4]
                          have hH0 : (hdr ++ raw).get! 0 = 0x4e :=
                            ba_get_append_left hdr raw 0 (by rw [hHdrSz]; omega)
                          have hH1 : (hdr ++ raw).get! 1 = UInt8.ofNat (raw.size % 256) :=
                            ba_get_append_left hdr raw 1 (by rw [hHdrSz]; omega)
                          have hH2 : (hdr ++ raw).get! 2 = UInt8.ofNat (raw.size / 256 % 256) :=
                            ba_get_append_left hdr raw 2 (by rw [hHdrSz]; omega)
                          have hH3 : (hdr ++ raw).get! 3 = UInt8.ofNat (raw.size / 65536 % 256) :=
                            ba_get_append_left hdr raw 3 (by rw [hHdrSz]; omega)
                          have hH4 : (hdr ++ raw).get! 4 = UInt8.ofNat (raw.size / 16777216 % 256) :=
                            ba_get_append_left hdr raw 4 (by rw [hHdrSz]; omega)
                          rw [hH0, hH1, hH2, hH3, hH4]
                          have hSzEq :
                              (UInt8.ofNat (raw.size % 256)).toNat +
                              256 * (UInt8.ofNat (raw.size / 256 % 256)).toNat +
                              65536 * (UInt8.ofNat (raw.size / 65536 % 256)).toNat +
                              16777216 * (UInt8.ofNat (raw.size / 16777216 % 256)).toNat = raw.size := by
                            simp; omega
                          have hLe5 : pre.size + 5 ≤ (pre ++ (hdr ++ raw) ++ suf).size := by
                            simp only [ByteArray.size_append, hHdrSz]; omega
                          have hLeTot : pre.size + 5 + raw.size ≤ (pre ++ (hdr ++ raw) ++ suf).size := by
                            simp only [ByteArray.size_append, hHdrSz]; omega
                          simp only [show (0x4e : UInt8).toNat = 78 from rfl, hSzEq, hLe5, hLeTot,
                            show ¬(78 == 0) from by decide, show ¬(1 ≤ 78 ∧ 78 ≤ 75) from by decide,
                            show (78 == 0x4c) = false from rfl, show (78 == 0x4d) = false from rfl,
                            show (78 == 0x4e) = true from rfl, Bool.false_eq_true, ↓reduceIte]
                          rw [hAssoc]
                          have hPreSz : (pre ++ hdr).size = pre.size + 5 := by simp [ByteArray.size_append, hHdrSz]
                          rw [← hPreSz, ba_extract_append_mid]
                          simp [hPreSz, ByteArray.size_append, hHdrSz, Nat.add_assoc]

/-- Wave 105 (F2): Every compile-time baked `_codePart` length pin `(pinOff, bakedLen)` must
equal the exact final post-substitution, post-inscription `codePartBs.size`. -/
def sdkBakedPinsHonoured (bakedPins : List (Nat × Nat)) (codePartSize : Nat) : Bool :=
  bakedPins.all fun (_, bakedLen) => bakedLen == codePartSize

/-- Wave 105 (F2) negative witness: whenever an inscription adds `e > 0` bytes to a contract
carrying an exact baked `_codePart` length pin `L`, `sdkBakedPinsHonoured` provably rejects it
(matching TS SDK's `assertCodePartLengthPinHonoured`). -/
theorem sdkBakedPinsHonoured_rejects_nonempty_inscription (pinOff L e : Nat) (rest : List (Nat × Nat))
    (he : e > 0) :
    sdkBakedPinsHonoured ((pinOff, L) :: rest) (L + e) = false := by
  unfold sdkBakedPinsHonoured
  simp only [List.all_cons, Bool.and_eq_false_iff, beq_eq_false_iff_ne]
  exact Or.inl (by omega)

-- Wave 85, Wave 89 & Wave 105 (F7) concrete `#guard` parity checks against `packages/runar-sdk/src/state.ts`:
#guard sdkEncodeNum2Bin8 42 == some (ByteArray.mk #[0x2a, 0, 0, 0, 0, 0, 0, 0])
#guard sdkEncodeNum2Bin8 (-1) == some (ByteArray.mk #[0x01, 0, 0, 0, 0, 0, 0, 0x80])
#guard sdkEncodeNum2Bin8 9223372036854775808 == none
#guard sdkEncodeNum2Bin8 (-9223372036854775808) == none
#guard sdkEncodeStateVal "RabinSig" (.int 0) == some (ByteArray.mk #[0, 0, 0, 0, 0, 0, 0, 0])
#guard sdkEncodeStateVal "RabinPubKey" (.int 42) == some (ByteArray.mk #[0x2a, 0, 0, 0, 0, 0, 0, 0])
#guard sdkEncodeStateVal "RabinSig" (.bytes (ByteArray.mk #[0])) == none
#guard sdkEncodeStateVal "RabinPubKey" (.bytes (ByteArray.mk #[0])) == none
#guard sdkEncodeStateVal "boolean" (.bool true) == some (ByteArray.mk #[0x01])
#guard sdkEncodeStateVal "boolean" (.bool false) == some (ByteArray.mk #[0x00])
#guard sdkEncodeStateVal "ByteString" (.bytes (ByteArray.mk #[0x05])) == some (ByteArray.mk #[0x01, 0x05])
#guard sdkEncodeStateVal "ByteString" (.bytes ByteArray.empty) == some (ByteArray.mk #[0x00])
#guard sdkSerializeState
    [{ name := "grid", type := "FixedArray<FixedArray<bigint, 2>, 2>", index := 0,
       fixedArraySyntheticNames := ["grid__0", "grid__1", "grid__2", "grid__3"],
       fixedArrayLeafType := some "bigint" }]
    (fun nm => if nm == "grid" then some (.array [.array [.int 1, .int 2], .array [.int 3, .int 4]]) else none) ==
  some (ByteArray.mk #[
    1, 0, 0, 0, 0, 0, 0, 0,
    2, 0, 0, 0, 0, 0, 0, 0,
    3, 0, 0, 0, 0, 0, 0, 0,
    4, 0, 0, 0, 0, 0, 0, 0])
#guard sdkSerializeState
    [{ name := "flags", type := "FixedArray<boolean, 2>", index := 0,
       fixedArraySyntheticNames := ["flags__0", "flags__1"],
       fixedArrayLeafType := some "boolean" }]
    (fun nm =>
      if nm == "flags" then some (.array [.bool false, .bool true])
      else if nm == "flags__0" then some (.bool true)
      else none) ==
  some (ByteArray.mk #[0x01, 0x01])

#audit_axioms sdkBuildCodeScript_withPinSlots_eq_patchDirectEmit
#audit_axioms sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_full_capstone
#audit_axioms sdkEncodeNum2Bin8_size
#audit_axioms sdkEncodeStateField_size_pos
#audit_axioms sdkSerializeState_size_pos
#audit_axioms sdkGetLockingScript_withDerivedState_splits_codePart_and_state
#audit_axioms sdkDecodeNum2Bin8?_sdkEncodeNum2Bin8
#audit_axioms sdkDecodeStateVal?_sdkEncodeStateVal
#audit_axioms sdkBakedPinsHonoured_rejects_nonempty_inscription

end DeployedLockingScriptCapstone
end CompSim
end RunarVerification.Stack
