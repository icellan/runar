import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.Stack.CompSim.Bip143TxDerivation
import RunarVerification.Stack.CompSim.BsvConsensusLifting
import RunarVerification.Stack.CompSim.ShippedContractInvariants
import RunarVerification.AxiomAuditCmd

/-!
# Wave 59: Direct `SpendingTx` Output-Commitment Capstones & Concrete End-to-End Realizability Witnesses (Audit Findings R5 & Deep P1 #4)

Closes **Audit Finding R5** ("Output-commitment-aware stateful capstones not wired into
`CompileHexSafeComplete`") and **Deep Review P1 #4** ("End-to-end concrete `SpendingTx`
realizability witnesses connecting `compileHexSafe`, `deserializeStateChecked`, `addOutput`,
and BIP-143 `hashOutputs`"):

## Main Results (all 0 project axioms, 0 `sorry`, `native_decide in TCB: false`)

1. **BIP-143 `extractHashPrevouts` + `SIGHASH_SINGLE` Output-Commitment Bridges:**
   - `txContextOfSpendingTx_hashPrevouts_all`: Under `SIGHASH_ALL | FORKID` (`0x41`),
     `ctx.hashPrevouts = Crypto.hash256 (serializeAllPrevouts tx.inputs)`.
   - `extractHashPrevouts_buildPreimage`: `pre.extract 4 36 = ctx.hashPrevouts` for every
     `ValidTxContext ctx`.
   - `acceptAgreesWithOutputs_of_tx_single`: `SIGHASH_SINGLE | FORKID` (`0x43`) companion
     to `Bip143TxDerivation.acceptAgreesWithOutputs_of_tx_all` (for contracts like `Auction.bid`).

2. **Direct Output-Commitment Capstones on `CompileHexSafeComplete` (`R5`):**
   - `compileHexSafe_complete_stateful_acceptAgreesCleanWithTxOutputs_all_lowS`:
     Directly wires `CompileHexSafeComplete.compileHexSafe_complete_stateful_acceptAgreesClean_lowS`
     with a concrete `SpendingTx` (`0x41`) — clean script acceptance (both base VM and aligned
     unified `runBsvConsensusBytes`) proves `Crypto.hash256 expectedOutputs = Crypto.hash256 (serializeOutputs tx.outputs)`.
   - `compileHexSafe_complete_statefulDispatch_acceptAgreesCleanWithTxOutputs_all_lowS`:
     Multi-method stateful dispatch (`0x41`) with `CLEANSTACK`, `MINIMALDATA`, invalid-selector
     rejection, aligned `runBsvConsensusBytes`, AND exact `SpendingTx.outputs` hash equality.
   - `compileHexSafe_complete_statefulDispatch_acceptAgreesCleanWithTxOutputs_single_lowS`:
     Multi-method stateful dispatch (`0x43`, `SIGHASH_SINGLE | FORKID`) binding clean acceptance
     directly to `Crypto.hash256 (serializeOutput tx.outputs[inputIdx])`.

3. **Shipped 3-Method `FungibleToken.merge` `SpendingTx` Output & Prevouts Capstone (`R2` + `R5`):**
   - `shippedFt_merge_compileHexSafe_txOutputs_conserved`: Any clean accepted spend of the
     live-compiled 3-method `FungibleToken` contract on selector `2` (`merge`) in a real
     `SpendingTx` (`0x41`) proves:
     - `Crypto.hash256 allPrevouts = Crypto.hash256 (serializeAllPrevouts tx.inputs)`,
     - `slot1 + slot2 = (oldBal + oldMerge) + otherBalance` (exact joint supply conservation), and
     - `Crypto.hash256 (outMerged ++ chgBytes) = Crypto.hash256 (serializeOutputs tx.outputs)`.

4. **4 Concrete End-to-End `SpendingTx` Realizability Witnesses (Deep P1 #4):**
   - `auction_bid_spendingTx_realizable` (`SIGHASH_SINGLE | FORKID = 0x43`)
   - `simpleNft_transfer_spendingTx_realizable` (`SIGHASH_ALL | FORKID = 0x41`)
   - `fungibleToken_transfer_split_spendingTx_realizable` (`SIGHASH_ALL | FORKID = 0x41`, 2-output split + conservation)
   - `fungibleToken_merge_spendingTx_realizable` (`SIGHASH_ALL | FORKID = 0x41`, 2-input merge + companion parent tx)
-/

namespace RunarVerification.Stack
namespace CompSim
namespace StatefulOutputCapstones

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Frontend
open RunarVerification.Pipeline
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.Bip143TxDerivation
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting
open RunarVerification.Stack.CompSim.ShippedContractInvariants

/-! ## Part 1: BIP-143 `hashPrevouts` Extraction & `SIGHASH_SINGLE` Output Bridge -/

/-- Under `SIGHASH_ALL | FORKID` (`0x41`), `txContextOfSpendingTx` sets `ctx.hashPrevouts`
to `Crypto.hash256 (serializeAllPrevouts tx.inputs)`. -/
theorem txContextOfSpendingTx_hashPrevouts_all
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx) :
    ctx.hashPrevouts = ANF.Eval.Crypto.hash256 (serializeAllPrevouts tx.inputs) := by
  unfold txContextOfSpendingTx at hCtx
  rw [hInp] at hCtx
  simp only [Option.some.injEq] at hCtx
  subst hCtx
  dsimp only
  have hACP : ((0x41 : UInt8) &&& 0x80) = 0 := by decide
  rw [hACP]
  simp

/-- BIP-143 `extractHashPrevouts` (`pre.extract 4 36`) on `TxContext.buildPreimage ctx`
equals `ctx.hashPrevouts` whenever `ValidTxContext ctx` holds. -/
theorem extractHashPrevouts_buildPreimage (ctx : TxContext) (hV : ValidTxContext ctx) :
    let pre := TxContext.buildPreimage ctx
    pre.extract 4 36 = ctx.hashPrevouts := by
  have hHP32 : ctx.hashPrevouts.size = 32 := by
    unfold ValidTxContext validTxContextBool at hV
    simp only [Bool.and_eq_true, beq_iff_eq] at hV
    exact hV.1.1.1
  have hVer4 : (encodeUInt32LE ctx.version).size = 4 := rfl
  let restBA :=
    ctx.hashSequence ++ ctx.outpoint ++
    encodeVarInt ctx.scriptCode.size ++ ctx.scriptCode ++
    encodeUInt64LE ctx.amount ++ encodeUInt32LE ctx.sequence ++
    ctx.hashOutputs ++ encodeUInt32LE ctx.locktime ++ encodeUInt32LE ctx.sigHashType
  have hPreEq : TxContext.buildPreimage ctx = encodeUInt32LE ctx.version ++ ctx.hashPrevouts ++ restBA := by
    unfold TxContext.buildPreimage
    simp only [restBA, ByteArray.append_assoc]
  dsimp only
  rw [hPreEq]
  apply ByteArray.ext
  apply Array.ext
  · simp [hVer4, hHP32]
  · intro i hi1 hi2
    have hi : i < ctx.hashPrevouts.size := hi2
    have hSz1 : (encodeUInt32LE ctx.version ++ ctx.hashPrevouts ++ restBA).size ≥ 36 := by
      simp only [ByteArray.size_append, hVer4, hHP32]; omega
    have hGet : ((encodeUInt32LE ctx.version ++ ctx.hashPrevouts ++ restBA).extract 4 36)[i]'hi1 =
        (encodeUInt32LE ctx.version ++ ctx.hashPrevouts ++ restBA)[4 + i]'(by omega) := by
      exact ByteArray.getElem_extract ..
    have hStep1 : (encodeUInt32LE ctx.version ++ ctx.hashPrevouts ++ restBA)[4 + i]'(by omega) =
        (encodeUInt32LE ctx.version ++ ctx.hashPrevouts)[4 + i]'(by
          simp only [ByteArray.size_append, hVer4, hHP32]; omega) := by
      rw [ByteArray.getElem_append_left (by simp only [ByteArray.size_append, hVer4, hHP32]; omega)]
    have hStep2 : (encodeUInt32LE ctx.version ++ ctx.hashPrevouts)[4 + i]'(by
          simp only [ByteArray.size_append, hVer4, hHP32]; omega) = ctx.hashPrevouts[i]'hi := by
      rw [ByteArray.getElem_append_right (by rw [hVer4]; omega)]
      simp [hVer4]
    exact hGet.trans (hStep1.trans hStep2)

/-- `SIGHASH_SINGLE | FORKID` (`0x43`) companion to `acceptAgreesWithOutputs_of_tx_all`:
binds clean script acceptance to `Crypto.hash256 (serializeOutput out)` for `tx.outputs[inputIdx]`. -/
theorem acceptAgreesWithOutputs_of_tx_single
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode expectedOutput : ByteArray)
    (inp : TxInput) (out : TxOutput) (ctx : TxContext)
    (anfRes : ANF.Eval.EvalResult ANF.Eval.State)
    (scriptRes : EvalResult StackState)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOut : tx.outputs[inputIdx]? = some out)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x43 = some ctx)
    (hClean : acceptAgreesClean anfRes scriptRes)
    (hAnfCommit : anfRes.toOption.isSome = true →
      ANF.Eval.Crypto.hash256 expectedOutput =
        (TxContext.buildPreimage ctx).extract
          ((TxContext.buildPreimage ctx).size - 40)
          ((TxContext.buildPreimage ctx).size - 8)) :
    acceptAgreesWithOutputs expectedOutput anfRes scriptRes (TxContext.buildPreimage ctx) ∧
    (scriptAcceptsClean scriptRes = true →
      ANF.Eval.Crypto.hash256 expectedOutput =
        ANF.Eval.Crypto.hash256 (serializeOutput out)) := by
  have hValid := validTxContext_of_spendingTx hHash32 tx inputIdx scriptCode 0x43 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_single tx inputIdx scriptCode inp out ctx hInp hOut hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  have hImp : scriptAcceptsClean scriptRes = true →
      ANF.Eval.Crypto.hash256 expectedOutput =
        (TxContext.buildPreimage ctx).extract
          ((TxContext.buildPreimage ctx).size - 40)
          ((TxContext.buildPreimage ctx).size - 8) := by
    intro hAcc
    have hAnfOk : anfRes.toOption.isSome = true := by
      unfold acceptAgreesClean at hClean
      rw [hClean]; exact hAcc
    exact hAnfCommit hAnfOk
  refine ⟨⟨hClean, hImp⟩, ?_⟩
  intro hAcc
  have h1 := hImp hAcc
  rw [hExt, hOutHash] at h1
  exact h1

/-! ## Part 2: Direct `CompileHexSafeComplete` Output-Commitment Capstones (Audit Finding R5) -/

/-- **Wave 59 Headline Theorem 1 (Single-Method Stateful `compileHexSafe` → `SpendingTx.outputs`, Audit Finding R5):**
Directly integrates `Bip143TxDerivation.acceptAgreesWithOutputs` and `BsvConsensusLifting.runBsvConsensusBytes`
into `CompileHexSafeComplete.compileHexSafe_complete_stateful_acceptAgreesClean_lowS`.
For ANY verified single-method stateful contract `p` compiled via `Pipeline.compileHexSafe`:
- `MINIMALDATA` and `CLEANSTACK` hold unconditionally on the emitted bytes;
- Clean acceptance agrees with ANF evaluation (`acceptAgreesWithOutputs`);
- Under any `SpendingTx` (`SIGHASH_ALL | FORKID = 0x41`), clean acceptance proves
  `Crypto.hash256 expectedOutputs = Crypto.hash256 (serializeOutputs tx.outputs)` —
  BOTH in the base VM (`runParsedBytes`) AND in the unified BSV consensus VM (`runBsvConsensusBytes`)
  with post-Genesis `OP_RETURN <stateTail>` whenever `BsvConsensusBytesAligned` holds! -/
theorem compileHexSafe_complete_stateful_acceptAgreesCleanWithTxOutputs_all_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode expectedOutputs : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStateful p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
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
      PinTopIsCodePartLen beforePin codePart sMid)
    (hAnfCommit :
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body).toOption.isSome = true →
      ANF.Eval.Crypto.hash256 expectedOutputs =
        (TxContext.buildPreimage ctx).extract
          ((TxContext.buildPreimage ctx).size - 40)
          ((TxContext.buildPreimage ctx).size - 8)) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesWithOutputs expectedOutputs
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
          codePart p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack)
        (TxContext.buildPreimage ctx) ∧
      (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initialStack) = true →
        ANF.Eval.Crypto.hash256 expectedOutputs =
          ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) ∧
      (∀ (env : BsvConsensusEnv) (stateTail : ByteArray),
        env.flags.postGenesis = true →
        codePrefixCleanForOpReturn bytes.toList 0 = true →
        BsvConsensusBytesAligned env bytes initialStack →
        scriptAcceptsClean (runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack) = true →
          ANF.Eval.Crypto.hash256 expectedOutputs =
            ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  obtain ⟨bytes, hHex, hMin, hAcc, hShape⟩ :=
    compileHexSafe_complete_stateful_acceptAgreesClean_lowS p m Γ0 codePart hex sp
      initialAnf initialStack hCompileHex hVer hPub hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  obtain ⟨hWithOut, hTxOut⟩ :=
    acceptAgreesWithOutputs_of_tx_all hHash32 tx inputIdx scriptCode expectedOutputs inp ctx _ _
      hInp hTxid hCtx hAcc hAnfCommit
  refine ⟨bytes, hHex, hMin, hWithOut, hTxOut, ?_, hShape⟩
  intro env stateTail hPG hClean hAlign hConsAcc
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned env bytes (some stateTail) initialStack hPG hClean hAlign
  dsimp only at hEq
  rw [hEq] at hConsAcc
  exact hTxOut hConsAcc

/-- **Wave 59 Headline Theorem 2 (Multi-Method Stateful Dispatch `compileHexSafe` → `SpendingTx.outputs`, `0x41`, Audit Finding R5):**
Directly wires `CompileHexSafeComplete.compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS`
to a concrete `SpendingTx` under `SIGHASH_ALL | FORKID` (`0x41`), including unified `runBsvConsensusBytes`
(with post-Genesis `OP_RETURN <stateTail>`), `MINIMALDATA`, `CLEANSTACK`, and invalid-selector rejection. -/
theorem compileHexSafe_complete_statefulDispatch_acceptAgreesCleanWithTxOutputs_all_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode expectedOutputs : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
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
    (hAnfCommit :
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body).toOption.isSome = true →
      ANF.Eval.Crypto.hash256 expectedOutputs =
        (TxContext.buildPreimage ctx).extract
          ((TxContext.buildPreimage ctx).size - 40)
          ((TxContext.buildPreimage ctx).size - 8)) :
    let stSel := { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesWithOutputs expectedOutputs
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes stSel)
        (TxContext.buildPreimage ctx) ∧
      (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes stSel) = true →
        ANF.Eval.Crypto.hash256 expectedOutputs =
          ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) ∧
      (∀ (env : BsvConsensusEnv) (stateTail : ByteArray),
        env.flags.postGenesis = true →
        codePrefixCleanForOpReturn bytes.toList 0 = true →
        BsvConsensusBytesAligned env bytes stSel →
        scriptAcceptsClean (runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) stSel) = true →
          ANF.Eval.Crypto.hash256 expectedOutputs =
            ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes stSel = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes
              { st with stack := .vBigint badSel :: st.stack }) = false) := by
  obtain ⟨bytes, hHex, hMin, hAcc, hShape, hBadSel⟩ :=
    compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS p hex sel hSel Γ0 codePart sp
      initialAnf initialStack hCompileHex hVer hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  obtain ⟨hWithOut, hTxOut⟩ :=
    acceptAgreesWithOutputs_of_tx_all hHash32 tx inputIdx scriptCode expectedOutputs inp ctx _ _
      hInp hTxid hCtx hAcc hAnfCommit
  refine ⟨bytes, hHex, hMin, hWithOut, hTxOut, ?_, hShape, hBadSel⟩
  intro env stateTail hPG hClean hAlign hConsAcc
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned env bytes (some stateTail) _ hPG hClean hAlign
  dsimp only at hEq
  rw [hEq] at hConsAcc
  exact hTxOut hConsAcc

/-- **Wave 59 Headline Theorem 3 (Multi-Method Stateful Dispatch `compileHexSafe` → `SpendingTx.outputs[i]`, `SIGHASH_SINGLE | FORKID = 0x43`, Audit Finding R5):**
`SIGHASH_SINGLE | FORKID` (`0x43`) dispatch capstone matching `Auction.bid` (`sigHashType = 67`). -/
theorem compileHexSafe_complete_statefulDispatch_acceptAgreesCleanWithTxOutputs_single_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode expectedOutput : ByteArray)
    (inp : TxInput) (out : TxOutput) (ctx : TxContext)
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOut : tx.outputs[inputIdx]? = some out)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x43 = some ctx)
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
    (hAnfCommit :
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body).toOption.isSome = true →
      ANF.Eval.Crypto.hash256 expectedOutput =
        (TxContext.buildPreimage ctx).extract
          ((TxContext.buildPreimage ctx).size - 40)
          ((TxContext.buildPreimage ctx).size - 8)) :
    let stSel := { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesWithOutputs expectedOutput
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes stSel)
        (TxContext.buildPreimage ctx) ∧
      (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes stSel) = true →
        ANF.Eval.Crypto.hash256 expectedOutput =
          ANF.Eval.Crypto.hash256 (serializeOutput out)) ∧
      (∀ (env : BsvConsensusEnv) (stateTail : ByteArray),
        env.flags.postGenesis = true →
        codePrefixCleanForOpReturn bytes.toList 0 = true →
        BsvConsensusBytesAligned env bytes stSel →
        scriptAcceptsClean (runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) stSel) = true →
          ANF.Eval.Crypto.hash256 expectedOutput =
            ANF.Eval.Crypto.hash256 (serializeOutput out)) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes stSel = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  obtain ⟨bytes, hHex, hMin, hAcc, hShape, _⟩ :=
    compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS p hex sel hSel Γ0 codePart sp
      initialAnf initialStack hCompileHex hVer hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  obtain ⟨hWithOut, hTxOut⟩ :=
    acceptAgreesWithOutputs_of_tx_single hHash32 tx inputIdx scriptCode expectedOutput inp out ctx _ _
      hInp hOut hTxid hCtx hAcc hAnfCommit
  refine ⟨bytes, hHex, hMin, hWithOut, hTxOut, ?_, hShape⟩
  intro env stateTail hPG hClean hAlign hConsAcc
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned env bytes (some stateTail) _ hPG hClean hAlign
  dsimp only at hEq
  rw [hEq] at hConsAcc
  exact hTxOut hConsAcc

/-! ## Part 3: Shipped 3-Method `FungibleToken.merge` → `SpendingTx` Output & Prevouts Capstone (`R2` + `R5`) -/

/-- **Wave 59 Headline Theorem 4 (Shipped 3-Method `FungibleToken.merge` in a Concrete `SpendingTx`, R2 + R5):**
Any clean accepted spend of the live-compiled 3-method `FungibleToken` contract on selector `2`
(`merge`) against a BIP-143 preimage derived from a concrete `SpendingTx` (`0x41`) proves:
1. `Crypto.hash256 allPrevouts = Crypto.hash256 (serializeAllPrevouts tx.inputs)`,
2. `slot1 + slot2 = (oldBal + oldMerge) + otherBalance` (exact joint balance conservation), AND
3. `Crypto.hash256 (outMerged ++ chgBytes) = Crypto.hash256 (serializeOutputs tx.outputs)`! -/
theorem shippedFt_merge_compileHexSafe_txOutputs_conserved
    (tokenId codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (sig allPrevouts otherParentTx changePkh : ByteArray)
    (otherBalance outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : checkCompileHexCompleteStatefulDispatch (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hCompileHex : Pipeline.compileHexSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok hex)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod) true codePart
      [("sig", .tBytes), ("otherBalance", .tInt), ("allPrevouts", .tBytes),
       ("otherParentTx", .tBytes), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("otherBalance", .vBigint otherBalance),
                   ("allPrevouts", .vBytes allPrevouts), ("otherParentTx", .vBytes otherParentTx),
                   ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount),
                   ("txPreimage", .vBytes (TxContext.buildPreimage ctx))],
        props := initProps }
      initialStack)
    (hGates : ParamsSatisfyGates (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod) initialStack)
    (hCodeLen : codePart.size = compileHexPinLen (lowerStatefulContract (shippedFungibleTokenContract tokenId)))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      (Emit.publicMethodsOf (compileHexStackOf (lowerStatefulContract (shippedFungibleTokenContract tokenId))))[2]? = some sm →
      peelParamGates (lowerStatefulContract (shippedFungibleTokenContract tokenId))
        (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtMergeMethod) sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hPropsBound : ∀ p ∈ (shippedFungibleTokenContract tokenId).properties,
      (ANF.Eval.State.lookupProp
        { params := [("sig", .vBytes sig), ("otherBalance", .vBigint otherBalance),
            ("allPrevouts", .vBytes allPrevouts), ("otherParentTx", .vBytes otherParentTx),
            ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
            ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes (TxContext.buildPreimage ctx))],
          props := initProps } p.name).isSome = true)
    (hTokProp : (initProps.find? (·.1 == "tokenId")).map Prod.snd = some (.vBytes tokenId)) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint 2 :: initialStack.stack }) = true →
        ANF.Eval.Crypto.hash256 allPrevouts = ANF.Eval.Crypto.hash256 (serializeAllPrevouts tx.inputs) ∧
        ∃ (oldOwner : ByteArray) (oldBal oldMerge slot1 slot2 : Int) (stMerged outMerged chgBytes : ByteArray),
          slot1 + slot2 = (oldBal + oldMerge) + otherBalance ∧
          serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint slot1, .vBigint slot2]
            ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly))
            ByteArray.empty = .ok stMerged ∧
          computeStateOutputChecked codePart stMerged outputSatoshis = .ok outMerged ∧
          ANF.Eval.Crypto.hash256 (outMerged ++ chgBytes) =
            ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) := by
  obtain ⟨bytes, hHex, hMin, hSpecImp⟩ :=
    shippedFt_merge_compileHexSafe_clean_implies_spec tokenId codePart hex sp
      sig allPrevouts otherParentTx changePkh (TxContext.buildPreimage ctx)
      otherBalance outputSatoshis changeAmount initProps initialStack
      hWF hVer hCompileHex hSplit hUses hFlag hOracle hEntry hGates hCodeLen hPinTop hPropsBound hTokProp
  have hValid := validTxContext_of_spendingTx hHash32 tx inputIdx scriptCode 0x41 inp ctx hInp hTxid hCtx
  have hPrevHash := txContextOfSpendingTx_hashPrevouts_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtPrev := extractHashPrevouts_buildPreimage ctx hValid
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtOut := extractOutputHash_buildPreimage ctx hValid
  refine ⟨bytes, hHex, hMin, fun hAccept => ?_⟩
  obtain ⟨_, _, _, _, _, _, hHP, _, oldOwner, oldBal, oldMerge, slot1, slot2, stMerged, outMerged, chgBytes,
    _, _, _, _, _, _, hConserve, hSer, hCso, _, hHashOut⟩ := hSpecImp hAccept
  refine ⟨?_, oldOwner, oldBal, oldMerge, slot1, slot2, stMerged, outMerged, chgBytes, hConserve, hSer, hCso, ?_⟩
  · rw [hHP, hExtPrev, hPrevHash]
  · rw [hHashOut, hExtOut, hOutHash]

/-! ## Part 4: Four Concrete End-to-End `SpendingTx` Realizability Witnesses (Deep P1 #4)

Each witness constructs a real `SpendingTx` (`TxInput`, `TxOutput`), live-compiles the actual
shipped contract with `Pipeline.compileHexSafe`, round-trips `deserializeStateChecked` on the
BIP-143 preimage, builds the state/change outputs with `serializeAddOutputValsChecked` +
`computeStateOutputChecked` + `buildChangeOutputChecked`, and verifies that:
- `ValidTxContext ctx` holds,
- the live compiled script passes `checkCompileHexCompleteStatefulDispatchTR`, AND
- `extractOutputHash pre` equals `Crypto.hash256 (serializeOutputs tx.outputs)` (or
  `Crypto.hash256 (serializeOutput out0)` under `SIGHASH_SINGLE | FORKID`). -/

private def witPkA : ByteArray := ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)
private def witPkB : ByteArray := ByteArray.mk (#[0x03] ++ Array.replicate 32 0x22)
private def witChgPkh : ByteArray := ByteArray.mk (Array.replicate 20 0x44)
private def witTokId : ByteArray := ByteArray.mk #[0x54, 0x4f, 0x4b, 0x31]
private def witMeta : ByteArray := ByteArray.mk #[0x4e, 0x46, 0x54, 0x31]
private def witTxid0 : ByteArray := ByteArray.mk (Array.replicate 32 0xaa)
private def witTxid1 : ByteArray := ByteArray.mk (Array.replicate 32 0xbb)

private def p2pkhScriptOf (pkh : ByteArray) : ByteArray :=
  ByteArray.mk #[0x76, 0xa9, 0x14] ++ pkh ++ ByteArray.mk #[0x88, 0xac]

private def compileCodePart (c : SContractAST) : ByteArray :=
  match Pipeline.compileHexSafe (lowerStatefulContract c) with
  | .ok hex => (hexToBytes hex).getD ByteArray.empty
  | .error _ => ByteArray.empty

/-- Witness 1: Shipped `Auction.bid` (`SIGHASH_SINGLE | FORKID = 0x43`).
Wave 66: funded by TWO inputs (10,000 sat contract input + 15,500 sat bidder funding input
= 25,500 sat total in) producing a 25,000 sat continuation output (`oldPot + newBid = 10,000 + 15,000`)
and a 500 sat miner fee — satisfying BOTH Bitcoin value conservation (`totalIn ≥ totalOut`)
AND `ShippedAuctionBidSpec`'s N-027 pot payment requirement (`newPot ≥ oldPot + bidAmount`)! -/
private def w1Contract : SContractAST := shippedAuctionContract witPkA 850000
private def w1CodePart : ByteArray := compileCodePart w1Contract
private def w1InitState : ByteArray :=
  (serializeAddOutputValsChecked [.vBytes witPkA, .vBigint 10000]
    (w1Contract.properties.filter (!·.readonly)) ByteArray.empty).toOption.getD ByteArray.empty
private def w1ScriptCode : ByteArray := w1CodePart ++ ByteArray.mk #[0x6a] ++ w1InitState
private def w1NewState : ByteArray :=
  (serializeAddOutputValsChecked [.vBytes witPkB, .vBigint 15000]
    (w1Contract.properties.filter (!·.readonly)) ByteArray.empty).toOption.getD ByteArray.empty
private def w1Out0 : TxOutput := {
  satoshis := 25000
  lockingScript := w1CodePart ++ ByteArray.mk #[0x6a] ++ w1NewState
}
private def w1Tx : SpendingTx := {
  version := 1
  inputs :=
    [ { prevTxid := witTxid0, prevVout := 0, prevSatoshis := 10000, sequence := 0xfffffffe }
    , { prevTxid := witTxid1, prevVout := 0, prevSatoshis := 15500, sequence := 0xfffffffe } ]
  outputs := [w1Out0]
  locktime := 840000
}
private def w1Ctx : TxContext :=
  (txContextOfSpendingTx w1Tx 0 w1ScriptCode 0x43).getD
    { version := 1, hashPrevouts := zeroHash32, hashSequence := zeroHash32,
      outpoint := ByteArray.empty, inputIndex := 0, scriptCode := ByteArray.empty,
      amount := 0, sequence := 0, hashOutputs := zeroHash32, locktime := 0, sigHashType := 0x43 }

/-- Total satoshis supplied by all inputs of a `SpendingTx`. -/
def totalInputSatoshis (tx : SpendingTx) : Nat :=
  tx.inputs.foldl (fun acc inp => acc + inp.prevSatoshis.toNat) 0

/-- Total satoshis locked by all outputs of a `SpendingTx`. -/
def totalOutputSatoshis (tx : SpendingTx) : Nat :=
  tx.outputs.foldl (fun acc out => acc + out.satoshis.toNat) 0

#guard (Pipeline.compileHexSafe (lowerStatefulContract w1Contract)).isOk == true
#guard checkCompileHexCompleteStatefulDispatchTR (lowerStatefulContract w1Contract) == true
#guard w1CodePart.size == compileHexPinLen (lowerStatefulContract w1Contract)
#guard (txContextOfSpendingTx w1Tx 0 w1ScriptCode 0x43).isSome == true
#guard totalInputSatoshis w1Tx == 25500
#guard totalOutputSatoshis w1Tx == 25000
#guard match deserializeStateChecked w1Contract.properties true w1CodePart (TxContext.buildPreimage w1Ctx) with
  | .ok [("highestBidder", .vBytes b), ("highestBid", .vBigint v)] => b == witPkA && v == 10000
  | _ => false
#guard (computeStateOutputChecked w1CodePart w1NewState 25000).toOption == some (serializeOutput w1Out0)

/-- **Witness Theorem 1 (Realizability of `Auction.bid` on a value-conserving `SpendingTx`, `0x43`):**
Proves non-vacuity of the `SpendingTx` → `TxContext` → `extractOutputHash` → `serializeOutput`
chain on the live-compiled `shippedAuctionContract`, INCLUDING Bitcoin value conservation
(`totalInputSatoshis w1Tx = 25500 ≥ 25000 = totalOutputSatoshis w1Tx`, 500 sat fee) AND
the `ShippedAuctionBidSpec` pot/bid inequalities (`15000 > 10000` and `25000 ≥ 10000 + 15000`). -/
theorem auction_bid_spendingTx_realizable
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32) :
    totalInputSatoshis w1Tx ≥ totalOutputSatoshis w1Tx ∧
    (25000 : Int) ≥ 10000 + 15000 ∧
    (15000 : Int) > 10000 ∧
    ∃ ctx,
      txContextOfSpendingTx w1Tx 0 w1ScriptCode 0x43 = some ctx ∧
      ValidTxContext ctx ∧
      let pre := TxContext.buildPreimage ctx
      pre.extract (pre.size - 40) (pre.size - 8) =
        ANF.Eval.Crypto.hash256 (serializeOutput w1Out0) := by
  have hBal : totalInputSatoshis w1Tx ≥ totalOutputSatoshis w1Tx := by decide
  have hInp : w1Tx.inputs[0]? = some { prevTxid := witTxid0, prevVout := 0, prevSatoshis := 10000, sequence := 0xfffffffe } := rfl
  have hOut : w1Tx.outputs[0]? = some w1Out0 := rfl
  have hTxid : witTxid0.size = 32 := by decide
  cases hC : txContextOfSpendingTx w1Tx 0 w1ScriptCode 0x43 with
  | none =>
      unfold txContextOfSpendingTx at hC
      rw [hInp] at hC; cases hC
  | some ctx =>
      have hV := validTxContext_of_spendingTx hHash32 w1Tx 0 w1ScriptCode 0x43 _ ctx hInp hTxid hC
      have hHO := txContextOfSpendingTx_hashOutputs_single w1Tx 0 w1ScriptCode _ w1Out0 ctx hInp hOut hC
      have hExt := extractOutputHash_buildPreimage ctx hV
      exact ⟨hBal, by omega, by omega, ctx, rfl, hV, by dsimp only; rw [hExt, hHO]⟩

/-- **Wave 66 Negative Witness (`auction_bid_underfunded_impossible`):**
A single-input 10,000 sat transaction producing a 15,000 sat continuation output fails BOTH
Bitcoin transaction value conservation (`10000 < 15000`) AND `ShippedAuctionBidSpec`'s N-027
pot requirement (`15000 < 10000 + 15000`)! -/
theorem auction_bid_underfunded_impossible :
    let badOut : TxOutput := { satoshis := 15000, lockingScript := w1CodePart ++ ByteArray.mk #[0x6a] ++ w1NewState }
    let badTx : SpendingTx :=
      { version := 1
        inputs := [{ prevTxid := witTxid0, prevVout := 0, prevSatoshis := 10000, sequence := 0xfffffffe }]
        outputs := [badOut]
        locktime := 840000 }
    ¬ (totalInputSatoshis badTx ≥ totalOutputSatoshis badTx) ∧
    ¬ ((15000 : Int) ≥ 10000 + 15000) := by
  exact ⟨by decide, by omega⟩

/-- Witness 2: Shipped `SimpleNFT.transfer` (`SIGHASH_ALL | FORKID = 0x41`). -/
private def w2Contract : SContractAST := shippedSimpleNftContract witTokId witMeta
private def w2CodePart : ByteArray := compileCodePart w2Contract
private def w2InitState : ByteArray :=
  (serializeAddOutputValsChecked [.vBytes witPkA]
    (w2Contract.properties.filter (!·.readonly)) ByteArray.empty).toOption.getD ByteArray.empty
private def w2ScriptCode : ByteArray := w2CodePart ++ ByteArray.mk #[0x6a] ++ w2InitState
private def w2NewState : ByteArray :=
  (serializeAddOutputValsChecked [.vBytes witPkB]
    (w2Contract.properties.filter (!·.readonly)) ByteArray.empty).toOption.getD ByteArray.empty
private def w2OutNft : TxOutput := {
  satoshis := 1000
  lockingScript := w2CodePart ++ ByteArray.mk #[0x6a] ++ w2NewState
}
private def w2OutChg : TxOutput := {
  satoshis := 4500
  lockingScript := p2pkhScriptOf witChgPkh
}
private def w2Tx : SpendingTx := {
  version := 1
  inputs := [{ prevTxid := witTxid0, prevVout := 0, prevSatoshis := 6000, sequence := 0xfffffffe }]
  outputs := [w2OutNft, w2OutChg]
  locktime := 0
}
private def w2Ctx : TxContext :=
  (txContextOfSpendingTx w2Tx 0 w2ScriptCode 0x41).getD w1Ctx

#guard (Pipeline.compileHexSafe (lowerStatefulContract w2Contract)).isOk == true
#guard checkCompileHexCompleteStatefulDispatchTR (lowerStatefulContract w2Contract) == true
#guard w2CodePart.size == compileHexPinLen (lowerStatefulContract w2Contract)
#guard match deserializeStateChecked w2Contract.properties true w2CodePart (TxContext.buildPreimage w2Ctx) with
  | .ok [("owner", .vBytes o)] => o == witPkA
  | _ => false
#guard ((do
  let o0 ← computeStateOutputChecked w2CodePart w2NewState 1000
  let o1 ← buildChangeOutputChecked witChgPkh 4500
  pure (o0 ++ o1)).toOption) == some (serializeOutputs w2Tx.outputs)

/-- **Witness Theorem 2 (Realizability of `SimpleNFT.transfer` on a concrete `SpendingTx`, `0x41`):**
Live-compiled `shippedSimpleNftContract` transfers NFT ownership with a P2PKH change output
and exact `extractOutputHash = hash256 (serializeOutputs w2Tx.outputs)`! -/
theorem simpleNft_transfer_spendingTx_realizable
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32) :
    ∃ ctx,
      txContextOfSpendingTx w2Tx 0 w2ScriptCode 0x41 = some ctx ∧
      ValidTxContext ctx ∧
      let pre := TxContext.buildPreimage ctx
      pre.extract (pre.size - 40) (pre.size - 8) =
        ANF.Eval.Crypto.hash256 (serializeOutputs w2Tx.outputs) := by
  have hInp : w2Tx.inputs[0]? = some { prevTxid := witTxid0, prevVout := 0, prevSatoshis := 6000, sequence := 0xfffffffe } := rfl
  have hTxid : witTxid0.size = 32 := by decide
  cases hC : txContextOfSpendingTx w2Tx 0 w2ScriptCode 0x41 with
  | none =>
      unfold txContextOfSpendingTx at hC
      rw [hInp] at hC; cases hC
  | some ctx =>
      have hV := validTxContext_of_spendingTx hHash32 w2Tx 0 w2ScriptCode 0x41 _ ctx hInp hTxid hC
      have hHO := txContextOfSpendingTx_hashOutputs_all w2Tx 0 w2ScriptCode _ ctx hInp hC
      have hExt := extractOutputHash_buildPreimage ctx hV
      exact ⟨ctx, rfl, hV, by dsimp only; rw [hExt, hHO]⟩

/-- Witness 3: Shipped 3-method `FungibleToken.transfer` 2-output partial split (`350 + 650 = 1000`, `0x41`). -/
private def w3Contract : SContractAST := shippedFungibleTokenContract witTokId
private def w3CodePart : ByteArray := compileCodePart w3Contract
private def w3InitState : ByteArray :=
  (serializeAddOutputValsChecked [.vBytes witPkA, .vBigint 1000, .vBigint 0]
    (w3Contract.properties.filter (!·.readonly)) ByteArray.empty).toOption.getD ByteArray.empty
private def w3ScriptCode : ByteArray := w3CodePart ++ ByteArray.mk #[0x6a] ++ w3InitState
private def w3RecipState : ByteArray :=
  (serializeAddOutputValsChecked [.vBytes witPkB, .vBigint 350, .vBigint 0]
    (w3Contract.properties.filter (!·.readonly)) ByteArray.empty).toOption.getD ByteArray.empty
private def w3RemState : ByteArray :=
  (serializeAddOutputValsChecked [.vBytes witPkA, .vBigint 650, .vBigint 0]
    (w3Contract.properties.filter (!·.readonly)) ByteArray.empty).toOption.getD ByteArray.empty
private def w3OutRecip : TxOutput := {
  satoshis := 1000
  lockingScript := w3CodePart ++ ByteArray.mk #[0x6a] ++ w3RecipState
}
private def w3OutRem : TxOutput := {
  satoshis := 1000
  lockingScript := w3CodePart ++ ByteArray.mk #[0x6a] ++ w3RemState
}
private def w3OutChg : TxOutput := {
  satoshis := 7500
  lockingScript := p2pkhScriptOf witChgPkh
}
private def w3Tx : SpendingTx := {
  version := 1
  inputs := [{ prevTxid := witTxid0, prevVout := 0, prevSatoshis := 10000, sequence := 0xfffffffe }]
  outputs := [w3OutRecip, w3OutRem, w3OutChg]
  locktime := 0
}
private def w3Ctx : TxContext :=
  (txContextOfSpendingTx w3Tx 0 w3ScriptCode 0x41).getD w1Ctx

#guard (Pipeline.compileHexSafe (lowerStatefulContract w3Contract)).isOk == true
#guard checkCompileHexCompleteStatefulDispatchTR (lowerStatefulContract w3Contract) == true
#guard w3CodePart.size == compileHexPinLen (lowerStatefulContract w3Contract)
#guard match deserializeStateChecked w3Contract.properties true w3CodePart (TxContext.buildPreimage w3Ctx) with
  | .ok [("owner", .vBytes o), ("balance", .vBigint b), ("mergeBalance", .vBigint mb)] =>
      o == witPkA && b == 1000 && mb == 0
  | _ => false
#guard ((do
  let o0 ← computeStateOutputChecked w3CodePart w3RecipState 1000
  let o1 ← computeStateOutputChecked w3CodePart w3RemState 1000
  let o2 ← buildChangeOutputChecked witChgPkh 7500
  pure (o0 ++ o1 ++ o2)).toOption) == some (serializeOutputs w3Tx.outputs)

/-- **Witness Theorem 3 (Realizability of 3-method `FungibleToken.transfer` 2-output split, `0x41`):**
Live-compiled 3-method `shippedFungibleTokenContract` splits balance `1000 → 350 + 650` across
two continuation UTXOs + P2PKH change with exact BIP-143 `hashOutputs` commitment! -/
theorem fungibleToken_transfer_split_spendingTx_realizable
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32) :
    (350 : Int) + 650 = 1000 ∧
    ∃ ctx,
      txContextOfSpendingTx w3Tx 0 w3ScriptCode 0x41 = some ctx ∧
      ValidTxContext ctx ∧
      let pre := TxContext.buildPreimage ctx
      pre.extract (pre.size - 40) (pre.size - 8) =
        ANF.Eval.Crypto.hash256 (serializeOutputs w3Tx.outputs) := by
  refine ⟨by omega, ?_⟩
  have hInp : w3Tx.inputs[0]? = some { prevTxid := witTxid0, prevVout := 0, prevSatoshis := 10000, sequence := 0xfffffffe } := rfl
  have hTxid : witTxid0.size = 32 := by decide
  cases hC : txContextOfSpendingTx w3Tx 0 w3ScriptCode 0x41 with
  | none =>
      unfold txContextOfSpendingTx at hC
      rw [hInp] at hC; cases hC
  | some ctx =>
      have hV := validTxContext_of_spendingTx hHash32 w3Tx 0 w3ScriptCode 0x41 _ ctx hInp hTxid hC
      have hHO := txContextOfSpendingTx_hashOutputs_all w3Tx 0 w3ScriptCode _ ctx hInp hC
      have hExt := extractOutputHash_buildPreimage ctx hV
      exact ⟨ctx, rfl, hV, by dsimp only; rw [hExt, hHO]⟩

/-- Witness 4: Shipped 3-method `FungibleToken.merge` 2-input merge (`400 + 600 = 1000`, `0x41`). -/
private def w4InitState : ByteArray :=
  (serializeAddOutputValsChecked [.vBytes witPkA, .vBigint 400, .vBigint 0]
    (w3Contract.properties.filter (!·.readonly)) ByteArray.empty).toOption.getD ByteArray.empty
private def w4ScriptCode : ByteArray := w3CodePart ++ ByteArray.mk #[0x6a] ++ w4InitState
private def w4MergedState : ByteArray :=
  (serializeAddOutputValsChecked [.vBytes witPkA, .vBigint 400, .vBigint 600]
    (w3Contract.properties.filter (!·.readonly)) ByteArray.empty).toOption.getD ByteArray.empty
private def w4OutMerged : TxOutput := {
  satoshis := 1000
  lockingScript := w3CodePart ++ ByteArray.mk #[0x6a] ++ w4MergedState
}
private def w4OutChg : TxOutput := {
  satoshis := 8500
  lockingScript := p2pkhScriptOf witChgPkh
}
private def w4Tx : SpendingTx := {
  version := 1
  inputs := [
    { prevTxid := witTxid0, prevVout := 0, prevSatoshis := 5000, sequence := 0xfffffffe },
    { prevTxid := witTxid1, prevVout := 0, prevSatoshis := 5000, sequence := 0xfffffffe }
  ]
  outputs := [w4OutMerged, w4OutChg]
  locktime := 0
}
private def w4Ctx : TxContext :=
  (txContextOfSpendingTx w4Tx 0 w4ScriptCode 0x41).getD w1Ctx

#guard (serializeAllPrevouts w4Tx.inputs).size == 72
#guard match deserializeStateChecked w3Contract.properties true w3CodePart (TxContext.buildPreimage w4Ctx) with
  | .ok [("owner", .vBytes o), ("balance", .vBigint b), ("mergeBalance", .vBigint mb)] =>
      o == witPkA && b == 400 && mb == 0
  | _ => false
#guard ((do
  let o0 ← computeStateOutputChecked w3CodePart w4MergedState 1000
  let o1 ← buildChangeOutputChecked witChgPkh 8500
  pure (o0 ++ o1)).toOption) == some (serializeOutputs w4Tx.outputs)

/-- **Witness Theorem 4 (Realizability of 3-method `FungibleToken.merge` 2-input merge, `0x41`):**
Live-compiled 3-method `shippedFungibleTokenContract` merges two token UTXOs (`400` + `600` = `1000`)
with exact BIP-143 `extractHashPrevouts` (`72`-byte 2-input outpoint list) AND `extractOutputHash`! -/
theorem fungibleToken_merge_spendingTx_realizable
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32) :
    (400 : Int) + 600 = 1000 ∧
    (serializeAllPrevouts w4Tx.inputs).size = 72 ∧
    ∃ ctx,
      txContextOfSpendingTx w4Tx 0 w4ScriptCode 0x41 = some ctx ∧
      ValidTxContext ctx ∧
      let pre := TxContext.buildPreimage ctx
      pre.extract 4 36 = ANF.Eval.Crypto.hash256 (serializeAllPrevouts w4Tx.inputs) ∧
      pre.extract (pre.size - 40) (pre.size - 8) =
        ANF.Eval.Crypto.hash256 (serializeOutputs w4Tx.outputs) := by
  refine ⟨by omega, by decide, ?_⟩
  have hInp : w4Tx.inputs[0]? = some { prevTxid := witTxid0, prevVout := 0, prevSatoshis := 5000, sequence := 0xfffffffe } := rfl
  have hTxid : witTxid0.size = 32 := by decide
  cases hC : txContextOfSpendingTx w4Tx 0 w4ScriptCode 0x41 with
  | none =>
      unfold txContextOfSpendingTx at hC
      rw [hInp] at hC; cases hC
  | some ctx =>
      have hV := validTxContext_of_spendingTx hHash32 w4Tx 0 w4ScriptCode 0x41 _ ctx hInp hTxid hC
      have hHP := txContextOfSpendingTx_hashPrevouts_all w4Tx 0 w4ScriptCode _ ctx hInp hC
      have hExtP := extractHashPrevouts_buildPreimage ctx hV
      have hHO := txContextOfSpendingTx_hashOutputs_all w4Tx 0 w4ScriptCode _ ctx hInp hC
      have hExtO := extractOutputHash_buildPreimage ctx hV
      exact ⟨ctx, rfl, hV, by dsimp only; exact ⟨by rw [hExtP, hHP], by rw [hExtO, hHO]⟩⟩

/-! ## Part 5: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms txContextOfSpendingTx_hashPrevouts_all
#audit_axioms extractHashPrevouts_buildPreimage
#audit_axioms acceptAgreesWithOutputs_of_tx_single
#audit_axioms compileHexSafe_complete_stateful_acceptAgreesCleanWithTxOutputs_all_lowS
#audit_axioms compileHexSafe_complete_statefulDispatch_acceptAgreesCleanWithTxOutputs_all_lowS
#audit_axioms compileHexSafe_complete_statefulDispatch_acceptAgreesCleanWithTxOutputs_single_lowS
#audit_axioms shippedFt_merge_compileHexSafe_txOutputs_conserved
#audit_axioms auction_bid_spendingTx_realizable
#audit_axioms simpleNft_transfer_spendingTx_realizable
#audit_axioms fungibleToken_transfer_split_spendingTx_realizable
#audit_axioms fungibleToken_merge_spendingTx_realizable

end StatefulOutputCapstones
end CompSim
end RunarVerification.Stack
