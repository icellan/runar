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
      otherBalance outputSatoshis changeAmount initProps initialStack ByteArray.empty
      hWF hVer hCompileHex hSplit hUses hFlag hOracle hEntry hGates hCodeLen hPinTop hPropsBound hTokProp
  have hValid := validTxContext_of_spendingTx hHash32 tx inputIdx scriptCode 0x41 inp ctx hInp hTxid hCtx
  have hPrevHash := txContextOfSpendingTx_hashPrevouts_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtPrev := extractHashPrevouts_buildPreimage ctx hValid
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtOut := extractOutputHash_buildPreimage ctx hValid
  refine ⟨bytes, hHex, hMin, fun hAccept => ?_⟩
  obtain ⟨_, _, _, _, _, _, hHP, _, oldOwner, oldBal, oldMerge, slot1, slot2, stMerged, outMerged, chgBytes,
    _, _, _, _, _, _, _, hConserve, hSer, hCso, _, hHashOut⟩ := hSpecImp hAccept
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

/-! ## Part 6 (Wave 68): Syntactic `HashOutputsEpilogue` & Unconditional `hAnfCommit` Discharge -/

/-- Recognized BIP-143 output-hash extractor builtin names in ANF. -/
def isOutputHashExtractor (fn : String) : Bool :=
  fn == "extractOutputHash" || fn == "extractHashOutputs" || fn == "extractOutputs"

/-- Syntactic decomposition of a stateful method body ending with the compiler-injected
`assert(hash256(outRef) === extractOutputHash(txPreimage))` continuation epilogue.
Supports both the frontend-lowered 5-binding tail (with an explicit `loadParam "txPreimage"`
binding) and the direct 4-binding tail referencing `"txPreimage"`. -/
structure HashOutputsEpilogue where
  prefixBindings : List ANFBinding
  outRef : String
  hashVar : String
  hLoc : Option SourceLoc
  preLoad? : Option (String × Option SourceLoc)
  preRef : String
  extFn : String
  extVar : String
  eLoc : Option SourceLoc
  eqVar : String
  eqLoc : Option SourceLoc
  assertVar : String
  aLoc : Option SourceLoc

/-- Reconstruct the exact ANF tail bindings described by a `HashOutputsEpilogue`. -/
def HashOutputsEpilogue.tailBindings (ep : HashOutputsEpilogue) : List ANFBinding :=
  match ep.preLoad? with
  | some (pVar, pLoc) =>
      [ ⟨ep.hashVar,   .call "hash256" [ep.outRef], ep.hLoc⟩
      , ⟨pVar,         .loadParam "txPreimage", pLoc⟩
      , ⟨ep.extVar,    .call ep.extFn [ep.preRef], ep.eLoc⟩
      , ⟨ep.eqVar,     .binOp "===" ep.hashVar ep.extVar (some "bytes"), ep.eqLoc⟩
      , ⟨ep.assertVar, .assert ep.eqVar, ep.aLoc⟩ ]
  | none =>
      [ ⟨ep.hashVar,   .call "hash256" [ep.outRef], ep.hLoc⟩
      , ⟨ep.extVar,    .call ep.extFn [ep.preRef], ep.eLoc⟩
      , ⟨ep.eqVar,     .binOp "===" ep.hashVar ep.extVar (some "bytes"), ep.eqLoc⟩
      , ⟨ep.assertVar, .assert ep.eqVar, ep.aLoc⟩ ]

-- Decidable check that no `loop` binding anywhere in `bs` uses `nm` as its `iterVar`
-- (guaranteed for `"txPreimage"` in every Runar contract).
mutual
def noLoopIterVarVal (nm : String) : ANFValue → Bool
  | .ifVal _ thn els _ => noLoopIterVarBindings nm thn && noLoopIterVarBindings nm els
  | .loop _ body iv _ _ => iv != nm && noLoopIterVarBindings nm body
  | _ => true

def noLoopIterVarBindings (nm : String) : List ANFBinding → Bool
  | [] => true
  | .mk _ v _ :: rest => noLoopIterVarVal nm v && noLoopIterVarBindings nm rest
end

/-- Decidable syntactic recognizer extracting `HashOutputsEpilogue` from the tail of ANY
stateful ANF method body (matching both `lowerStatefulContract` and hand-written ANF). -/
def splitHashOutputsEpilogue (body : List ANFBinding) : Option HashOutputsEpilogue :=
  match body.reverse with
  | bAssert :: bEq :: bExt :: bPre :: bHash :: revPref =>
      match bHash.value, bPre.value, bExt.value, bEq.value, bAssert.value with
      | .call "hash256" [outRef],
        .loadParam "txPreimage",
        .call extFn [preRef],
        .binOp "===" hRef eRef (some "bytes"),
        .assert eqRef =>
          let pref := revPref.reverse
          if isOutputHashExtractor extFn &&
             noLoopIterVarBindings "txPreimage" pref &&
             preRef == bPre.name &&
             hRef == bHash.name &&
             eRef == bExt.name &&
             eqRef == bEq.name &&
             bHash.name != bPre.name &&
             bHash.name != bExt.name &&
             bPre.name != bExt.name then
            some {
              prefixBindings := pref
              outRef := outRef
              hashVar := bHash.name
              hLoc := bHash.sourceLoc
              preLoad? := some (bPre.name, bPre.sourceLoc)
              preRef := bPre.name
              extFn := extFn
              extVar := bExt.name
              eLoc := bExt.sourceLoc
              eqVar := bEq.name
              eqLoc := bEq.sourceLoc
              assertVar := bAssert.name
              aLoc := bAssert.sourceLoc
            }
          else none
      | _, _, _, _, _ =>
          match bPre.value, bExt.value, bEq.value, bAssert.value with
          | .call "hash256" [outRef],
            .call extFn [preRef],
            .binOp "===" hRef eRef (some "bytes"),
            .assert eqRef =>
              let pref := (bHash :: revPref).reverse
              if isOutputHashExtractor extFn &&
                 noLoopIterVarBindings "txPreimage" pref &&
                 preRef == "txPreimage" &&
                 hRef == bPre.name &&
                 eRef == bExt.name &&
                 eqRef == bEq.name &&
                 bPre.name != bExt.name &&
                 bPre.name != "txPreimage" then
                some {
                  prefixBindings := pref
                  outRef := outRef
                  hashVar := bPre.name
                  hLoc := bPre.sourceLoc
                  preLoad? := none
                  preRef := "txPreimage"
                  extFn := extFn
                  extVar := bExt.name
                  eLoc := bExt.sourceLoc
                  eqVar := bEq.name
                  eqLoc := bEq.sourceLoc
                  assertVar := bAssert.name
                  aLoc := bAssert.sourceLoc
                }
              else none
          | _, _, _, _ => none
  | [bAssert, bEq, bExt, bHash] =>
      match bHash.value, bExt.value, bEq.value, bAssert.value with
      | .call "hash256" [outRef],
        .call extFn [preRef],
        .binOp "===" hRef eRef (some "bytes"),
        .assert eqRef =>
          if isOutputHashExtractor extFn &&
             preRef == "txPreimage" &&
             hRef == bHash.name &&
             eRef == bExt.name &&
             eqRef == bEq.name &&
             bHash.name != bExt.name &&
             bHash.name != "txPreimage" then
            some {
              prefixBindings := []
              outRef := outRef
              hashVar := bHash.name
              hLoc := bHash.sourceLoc
              preLoad? := none
              preRef := "txPreimage"
              extFn := extFn
              extVar := bExt.name
              eLoc := bExt.sourceLoc
              eqVar := bEq.name
              eqLoc := bEq.sourceLoc
              assertVar := bAssert.name
              aLoc := bAssert.sourceLoc
            }
          else none
      | _, _, _, _ => none
  | _ => none

-- Concrete `#guard` verification that `splitHashOutputsEpilogue` succeeds on ALL 5 live-lowered
-- shipped continuation methods (`Auction.bid`, `SimpleNFT.transfer`, `FungibleToken.{transfer,send,merge}`):
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w1Contract shippedAuctionBidMethod).body).isSome == true
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w2Contract shippedNftTransferMethod).body).isSome == true
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w3Contract shippedFtTransferMethod).body).isSome == true
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w3Contract shippedFtSendMethod).body).isSome == true
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w3Contract shippedFtMergeMethod).body).isSome == true

private theorem evalBindingsPS_nil
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (s : ANF.Eval.State) :
    ANF.Eval.evalBindingsPS props usesCodePart codePart methods s [] = .ok s := by
  unfold ANF.Eval.evalBindingsPS; rfl

private theorem evalBindingsPS_cons
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (s : ANF.Eval.State) (b : ANFBinding) (rest : List ANFBinding) :
    ANF.Eval.evalBindingsPS props usesCodePart codePart methods s (b :: rest) =
      (do let (v, s') ← ANF.Eval.evalValuePS props usesCodePart codePart methods s b.value
          ANF.Eval.evalBindingsPS props usesCodePart codePart methods (s'.addBinding b.name v) rest) := by
  cases b; conv => lhs; unfold ANF.Eval.evalBindingsPS
  rfl

private theorem evalBindingsPSNoCall_cons
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (s : ANF.Eval.State) (b : ANFBinding) (rest : List ANFBinding) :
    ANF.Eval.evalBindingsPSNoCall props usesCodePart codePart s (b :: rest) =
      (do let (v, s') ← ANF.Eval.evalValuePSNoCall props usesCodePart codePart s b.value
          ANF.Eval.evalBindingsPSNoCall props usesCodePart codePart (s'.addBinding b.name v) rest) := by
  cases b; conv => lhs; unfold ANF.Eval.evalBindingsPSNoCall
  rfl

private theorem evalBindingsPS_append
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (s : ANF.Eval.State) (bs1 bs2 : List ANFBinding) :
    ANF.Eval.evalBindingsPS props usesCodePart codePart methods s (bs1 ++ bs2) =
      (do let s1 ← ANF.Eval.evalBindingsPS props usesCodePart codePart methods s bs1
          ANF.Eval.evalBindingsPS props usesCodePart codePart methods s1 bs2) := by
  induction bs1 generalizing s with
  | nil =>
      rw [List.nil_append, evalBindingsPS_nil]; rfl
  | cons b rest ih =>
      rw [List.cons_append, evalBindingsPS_cons, evalBindingsPS_cons]
      simp only [Bind.bind, Except.bind]
      cases hV : ANF.Eval.evalValuePS props usesCodePart codePart methods s b.value with
      | error e => rfl
      | ok p => exact ih (p.2.addBinding b.name p.1)

private theorem find?_filter_ne (nm iv : String) (ps : List (String × Value)) (hNe : iv ≠ nm) :
    ((ps.filter (·.fst != iv)).find? (·.fst == nm)) = ps.find? (·.fst == nm) := by
  induction ps with
  | nil => rfl
  | cons kv rest ih =>
      by_cases h1 : kv.fst = iv
      · have hF : (kv.fst != iv) = false := by simp [h1]
        have hN : (kv.fst == nm) = false := beq_false_of_ne (by rw [h1]; exact hNe)
        simp [hF, hN, ih]
      · have hT : (kv.fst != iv) = true := bne_iff_ne.mpr h1
        simp only [List.filter_cons, hT, ↓reduceIte, List.find?_cons]
        cases (kv.fst == nm) <;> simp [ih]

private theorem evalBindingsPSNoCall_preserves_lookupParam
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray) (nm : String) :
    ∀ (n : Nat),
      (∀ (s : ANF.Eval.State) (v : ANFValue) (res : Value) (s' : ANF.Eval.State),
        sizeOf v ≤ n →
        noLoopIterVarVal nm v = true →
        ANF.Eval.evalValuePSNoCall props usesCodePart codePart s v = .ok (res, s') →
        s'.lookupParam nm = s.lookupParam nm) ∧
      (∀ (s : ANF.Eval.State) (bs : List ANFBinding) (s' : ANF.Eval.State),
        sizeOf bs ≤ n →
        noLoopIterVarBindings nm bs = true →
        ANF.Eval.evalBindingsPSNoCall props usesCodePart codePart s bs = .ok s' →
        s'.lookupParam nm = s.lookupParam nm) ∧
      (∀ (iv : String) (body : List ANFBinding) (cnt : Nat) (s : ANF.Eval.State) (cur step : Int) (s' : ANF.Eval.State),
        sizeOf body < n →
        iv ≠ nm →
        noLoopIterVarBindings nm body = true →
        ANF.Eval.runLoopPSNoCall props usesCodePart codePart iv body cnt s cur step = .ok s' →
        s'.lookupParam nm = s.lookupParam nm) := by
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  have hB : ∀ (s : ANF.Eval.State) (bs : List ANFBinding) (s' : ANF.Eval.State),
      sizeOf bs ≤ n →
      noLoopIterVarBindings nm bs = true →
      ANF.Eval.evalBindingsPSNoCall props usesCodePart codePart s bs = .ok s' →
      s'.lookupParam nm = s.lookupParam nm := by
    intro s bs s' hSz hNoL hEv
    induction bs generalizing s with
    | nil => unfold ANF.Eval.evalBindingsPSNoCall at hEv; cases hEv; rfl
    | cons b rest ihB =>
        cases b with | mk bName bVal bLoc =>
        simp only [noLoopIterVarBindings, Bool.and_eq_true] at hNoL
        rw [evalBindingsPSNoCall_cons] at hEv
        simp only [ANFBinding.name, ANFBinding.value, Bind.bind, Except.bind] at hEv
        cases hV : ANF.Eval.evalValuePSNoCall props usesCodePart codePart s bVal with
        | error _ => rw [hV] at hEv; cases hEv
        | ok p =>
            rw [hV] at hEv
            have hVLt : sizeOf bVal < n := by
              simp only [List.cons.sizeOf_spec, ANFBinding.mk.sizeOf_spec] at hSz; omega
            have hP1 : p.2.lookupParam nm = s.lookupParam nm := (ih _ hVLt).1 s bVal p.1 p.2 (Nat.le_refl _) hNoL.1 hV
            have hRLt : sizeOf rest ≤ n := by
              simp only [List.cons.sizeOf_spec] at hSz; omega
            have hP2 : s'.lookupParam nm = (p.2.addBinding bName p.1).lookupParam nm := ihB _ hRLt hNoL.2 hEv
            exact hP2.trans hP1
  have hL : ∀ (iv : String) (body : List ANFBinding) (cnt : Nat) (s : ANF.Eval.State) (cur step : Int) (s' : ANF.Eval.State),
      sizeOf body < n →
      iv ≠ nm →
      noLoopIterVarBindings nm body = true →
      ANF.Eval.runLoopPSNoCall props usesCodePart codePart iv body cnt s cur step = .ok s' →
      s'.lookupParam nm = s.lookupParam nm := by
    intro iv body cnt
    induction cnt with
    | zero => intro s _ _ s' _ _ _ h; unfold ANF.Eval.runLoopPSNoCall at h; cases h; rfl
    | succ k ihK =>
        intro s cur step s' hSz hNe hNoL h
        unfold ANF.Eval.runLoopPSNoCall at h
        simp only [Bind.bind, Except.bind] at h
        let withIter : ANF.Eval.State := s.enterLoopIter iv cur
        cases hB1 : ANF.Eval.evalBindingsPSNoCall props usesCodePart codePart withIter body with
        | error _ => rw [hB1] at h; cases h
        | ok sNext =>
            rw [hB1] at h
            have hLkW : withIter.lookupParam nm = s.lookupParam nm :=
              ANF.Eval.State.lookupParam_enterLoopIter_ne s iv nm cur (Ne.symm hNe)
            have hLkN : sNext.lookupParam nm = withIter.lookupParam nm :=
              (ih _ hSz).2.1 withIter body sNext (Nat.le_refl _) hNoL hB1
            have hLkStrip : (sNext.exitLoopIter iv).lookupParam nm = sNext.lookupParam nm :=
              ANF.Eval.State.lookupParam_exitLoopIter_ne sNext iv nm (Ne.symm hNe)
            exact (ihK _ (cur + step) step s' hSz hNe hNoL h).trans (hLkStrip.trans (hLkN.trans hLkW))
  have hV : ∀ (s : ANF.Eval.State) (v : ANFValue) (res : Value) (s' : ANF.Eval.State),
      sizeOf v ≤ n →
      noLoopIterVarVal nm v = true →
      ANF.Eval.evalValuePSNoCall props usesCodePart codePart s v = .ok (res, s') →
      s'.lookupParam nm = s.lookupParam nm := by
    intro s v res s' hSz hNoL h
    cases v with
    | loadParam x =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : s.lookupParam x with | none => rw [h1] at h; cases h | some _ => rw [h1] at h; cases h; rfl
    | loadProp x =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : s.lookupProp x with | none => rw [h1] at h; cases h | some _ => rw [h1] at h; cases h; rfl
    | loadConst c =>
        cases c with
        | int _ | bool _ | bytes _ | thisRef =>
            unfold ANF.Eval.evalValuePSNoCall at h; cases h; rfl
        | refAlias r =>
            unfold ANF.Eval.evalValuePSNoCall at h
            cases h1 : ANF.Eval.lookupRef s r with
            | error _ => rw [h1] at h; cases h
            | ok _ => rw [h1] at h; simp only [Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
    | binOp op l r rt =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.lookupRef s l with | error _ => rw [h1] at h; cases h | ok lv =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h2 : ANF.Eval.lookupRef s r with | error _ => rw [h2] at h; cases h | ok rv =>
        rw [h2] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h3 : ANF.Eval.evalBinOp op lv rv rt with
        | error _ => rw [h3] at h; cases h
        | ok _ => rw [h3] at h; simp only [Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
    | unaryOp op o rt =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.lookupRef s o with | error _ => rw [h1] at h; cases h | ok ov =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h2 : ANF.Eval.evalUnaryOpStateful op ov rt with
        | error _ => rw [h2] at h; cases h
        | ok _ => rw [h2] at h; simp only [Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]
    | call fn args =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : args.mapM (ANF.Eval.lookupRef s) with | error _ => rw [h1] at h; cases h | ok vs =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h2 : ANF.Eval.callBuiltinStateful? codePart fn vs s.txCtx (props.any (fun p => !p.readonly)) with
        | error _ => rw [h2] at h; cases h
        | ok opt =>
            rw [h2] at h; dsimp only [Bind.bind, Except.bind] at h
            cases opt with | none => cases h | some _ => cases h; rfl
    | methodCall _ _ _ => unfold ANF.Eval.evalValuePSNoCall at h; cases h
    | ifVal cond thn els _ =>
        simp only [noLoopIterVarVal, Bool.and_eq_true] at hNoL
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.lookupRef s cond with | error _ => rw [h1] at h; cases h | ok cv =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases cv with
        | vBool b =>
            cases b with
            | true =>
                have hTLt : sizeOf thn < n := by simp only [ANFValue.ifVal.sizeOf_spec] at hSz; omega
                cases hT : ANF.Eval.evalBindingsPSNoCall props usesCodePart codePart s thn with
                | error _ => rw [hT] at h; cases h
                | ok s1 =>
                    rw [hT] at h; dsimp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h
                    have hP1 := (ih _ hTLt).2.1 s thn s1 (Nat.le_refl _) hNoL.1 hT
                    cases hLast : thn.getLast? with
                    | none => rw [hLast] at h; cases h; exact hP1
                    | some lb => rw [hLast] at h; dsimp only at h; cases hLk : s1.lookupBinding lb.name <;> (rw [hLk] at h; cases h; exact hP1)
            | false =>
                have hELt : sizeOf els < n := by simp only [ANFValue.ifVal.sizeOf_spec] at hSz; omega
                cases hE : ANF.Eval.evalBindingsPSNoCall props usesCodePart codePart s els with
                | error _ => rw [hE] at h; cases h
                | ok s1 =>
                    rw [hE] at h; dsimp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h
                    have hP1 := (ih _ hELt).2.1 s els s1 (Nat.le_refl _) hNoL.2 hE
                    cases hLast : els.getLast? with
                    | none => rw [hLast] at h; cases h; exact hP1
                    | some lb => rw [hLast] at h; dsimp only at h; cases hLk : s1.lookupBinding lb.name <;> (rw [hLk] at h; cases h; exact hP1)
        | _ => cases h
    | loop cnt body iv start step =>
        simp only [noLoopIterVarVal, Bool.and_eq_true, bne_iff_ne] at hNoL
        unfold ANF.Eval.evalValuePSNoCall at h
        have hBLt : sizeOf body < n := by simp only [ANFValue.loop.sizeOf_spec] at hSz; omega
        cases hR : ANF.Eval.runLoopPSNoCall props usesCodePart codePart iv body cnt s start step with
        | error _ => rw [hR] at h; cases h
        | ok s1 =>
            rw [hR] at h; simp only [Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
            rw [← h.2]; exact hL iv body cnt s start step s1 hBLt hNoL.1 hNoL.2 hR
    | assert ref =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.lookupRef s ref with | error _ => rw [h1] at h; cases h | ok cv =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases cv with
        | vBool b => cases b with | false => cases h | true => cases h; rfl
        | _ => cases h
    | updateProp _ ref =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.lookupRef s ref with | error _ => rw [h1] at h; cases h | ok _ =>
        rw [h1] at h; simp only [Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h; rw [← h.2]; rfl
    | getStateScript =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.serializeStatePropsChecked props s with | error _ => rw [h1] at h; cases h | ok _ => rw [h1] at h; cases h; rfl
    | checkPreimage pre _ _ =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.lookupRef s pre with | error _ => rw [h1] at h; cases h | ok pv =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h2 : pv.asBytes? with | none => rw [h2] at h; cases h | some bs =>
        rw [h2] at h; dsimp only at h
        by_cases hc : ANF.Eval.Crypto.checkPreimageTx s.txCtx bs = true
        · simp only [hc, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
          cases usesCodePart with
          | false => cases h; rfl
          | true =>
              simp only [↓reduceIte] at h
              cases hA : ANF.Eval.authCodePartChecked props bs codePart with | error _ => rw [hA] at h; cases h | ok _ => rw [hA] at h; cases h; rfl
        · simp only [hc, Bool.not_false, ↓reduceIte] at h; cases h; rfl
    | deserializeState pre =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.lookupRef s pre with | error _ => rw [h1] at h; cases h | ok pv =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h2 : pv.asBytes? with | none => rw [h2] at h; cases h | some bs =>
        rw [h2] at h; dsimp only at h
        cases h3 : ANF.Eval.deserializeStateChecked props usesCodePart codePart bs with
        | error _ => rw [h3] at h; cases h
        | ok dec =>
            rw [h3] at h; dsimp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h
            cases h
            have hFold : ∀ (xs : List (String × Value)) (st : ANF.Eval.State),
                (xs.foldl (fun st (kv : String × Value) => st.setProp kv.1 kv.2) st).lookupParam nm = st.lookupParam nm := by
              intro xs; induction xs with | nil => intro st; rfl | cons kv rest ihF => intro st; exact ihF (st.setProp kv.1 kv.2)
            exact hFold dec s
    | addOutput sats sv _ =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.lookupRef s sats with | error _ => rw [h1] at h; cases h | ok sv0 =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h2 : sv.mapM (ANF.Eval.lookupRef s) with | error _ => rw [h2] at h; cases h | ok svs =>
        rw [h2] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h3 : ANF.Eval.valueAsNum? sv0 with | none => rw [h3] at h; cases h | some satI =>
        rw [h3] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h4 : ANF.Eval.serializeAddOutputValsChecked svs (props.filter (fun p => !p.readonly)) ByteArray.empty with
        | error _ => rw [h4] at h; cases h
        | ok stB =>
            rw [h4] at h; dsimp only [Bind.bind, Except.bind] at h
            cases h5 : ANF.Eval.computeStateOutputChecked codePart stB satI (props.any (fun p => !p.readonly)) with
            | error _ => rw [h5] at h; cases h
            | ok _ => rw [h5] at h; dsimp only [Bind.bind, Except.bind] at h; cases h; rfl
    | addRawOutput sats sb | addDataOutput sats sb =>
        unfold ANF.Eval.evalValuePSNoCall at h
        cases h1 : ANF.Eval.lookupRef s sats with | error _ => rw [h1] at h; cases h | ok sv0 =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h2 : ANF.Eval.lookupRef s sb with | error _ => rw [h2] at h; cases h | ok sb0 =>
        rw [h2] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h3 : ANF.Eval.valueAsNum? sv0 with | none => rw [h3] at h; cases h | some satI =>
        rw [h3] at h
        cases h4 : ANF.Eval.valueAsBytesNum? sb0 with | none => rw [h4] at h; cases h | some scrB =>
        rw [h4] at h; dsimp only [Bind.bind, Except.bind] at h
        cases h5 : ANF.Eval.buildRawOutputChecked satI scrB with
        | error _ => rw [h5] at h; cases h
        | ok _ => rw [h5] at h; dsimp only [Bind.bind, Except.bind] at h; cases h; rfl
    | arrayLiteral elems =>
        unfold ANF.Eval.evalValuePSNoCall ANF.Eval.evalValueP at h
        cases h1 : elems.mapM (ANF.Eval.lookupRef s) with
        | error _ => rw [h1] at h; cases h
        | ok _ => rw [h1] at h; dsimp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h; split at h <;> (cases h; rfl)
    | rawScript _ _ _ =>
        unfold ANF.Eval.evalValuePSNoCall at h; cases h; rfl
  exact ⟨hV, hB, hL⟩

private theorem evalBindingsPS_preserves_lookupParam
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (nm : String) :
    ∀ (n : Nat),
      (∀ (s : ANF.Eval.State) (v : ANFValue) (res : Value) (s' : ANF.Eval.State),
        sizeOf v ≤ n →
        noLoopIterVarVal nm v = true →
        ANF.Eval.evalValuePS props usesCodePart codePart methods s v = .ok (res, s') →
        s'.lookupParam nm = s.lookupParam nm) ∧
      (∀ (s : ANF.Eval.State) (bs : List ANFBinding) (s' : ANF.Eval.State),
        sizeOf bs ≤ n →
        noLoopIterVarBindings nm bs = true →
        ANF.Eval.evalBindingsPS props usesCodePart codePart methods s bs = .ok s' →
        s'.lookupParam nm = s.lookupParam nm) ∧
      (∀ (iv : String) (body : List ANFBinding) (cnt : Nat) (s : ANF.Eval.State) (cur step : Int) (s' : ANF.Eval.State),
        sizeOf body < n →
        iv ≠ nm →
        noLoopIterVarBindings nm body = true →
        ANF.Eval.runLoopPS props usesCodePart codePart methods iv body cnt s cur step = .ok s' →
        s'.lookupParam nm = s.lookupParam nm) := by
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  have hB : ∀ (s : ANF.Eval.State) (bs : List ANFBinding) (s' : ANF.Eval.State),
      sizeOf bs ≤ n →
      noLoopIterVarBindings nm bs = true →
      ANF.Eval.evalBindingsPS props usesCodePart codePart methods s bs = .ok s' →
      s'.lookupParam nm = s.lookupParam nm := by
    intro s bs s' hSz hNoL hEv
    induction bs generalizing s with
    | nil => rw [evalBindingsPS_nil] at hEv; cases hEv; rfl
    | cons b rest ihB =>
        cases b with | mk bName bVal bLoc =>
        simp only [noLoopIterVarBindings, Bool.and_eq_true] at hNoL
        rw [evalBindingsPS_cons] at hEv
        simp only [ANFBinding.name, ANFBinding.value, Bind.bind, Except.bind] at hEv
        cases hV : ANF.Eval.evalValuePS props usesCodePart codePart methods s bVal with
        | error _ => rw [hV] at hEv; cases hEv
        | ok p =>
            rw [hV] at hEv
            have hVLt : sizeOf bVal < n := by
              simp only [List.cons.sizeOf_spec, ANFBinding.mk.sizeOf_spec] at hSz; omega
            have hP1 : p.2.lookupParam nm = s.lookupParam nm := (ih _ hVLt).1 s bVal p.1 p.2 (Nat.le_refl _) hNoL.1 hV
            have hRLt : sizeOf rest ≤ n := by
              simp only [List.cons.sizeOf_spec] at hSz; omega
            have hP2 : s'.lookupParam nm = (p.2.addBinding bName p.1).lookupParam nm := ihB _ hRLt hNoL.2 hEv
            exact hP2.trans hP1
  have hL : ∀ (iv : String) (body : List ANFBinding) (cnt : Nat) (s : ANF.Eval.State) (cur step : Int) (s' : ANF.Eval.State),
      sizeOf body < n →
      iv ≠ nm →
      noLoopIterVarBindings nm body = true →
      ANF.Eval.runLoopPS props usesCodePart codePart methods iv body cnt s cur step = .ok s' →
      s'.lookupParam nm = s.lookupParam nm := by
    intro iv body cnt
    induction cnt with
    | zero => intro s _ _ s' _ _ _ h; unfold ANF.Eval.runLoopPS at h; cases h; rfl
    | succ k ihK =>
        intro s cur step s' hSz hNe hNoL h
        unfold ANF.Eval.runLoopPS at h
        simp only [Bind.bind, Except.bind] at h
        let withIter : ANF.Eval.State := s.enterLoopIter iv cur
        cases hB1 : ANF.Eval.evalBindingsPS props usesCodePart codePart methods withIter body with
        | error _ => rw [hB1] at h; cases h
        | ok sNext =>
            rw [hB1] at h
            have hLkW : withIter.lookupParam nm = s.lookupParam nm :=
              ANF.Eval.State.lookupParam_enterLoopIter_ne s iv nm cur (Ne.symm hNe)
            have hLkN : sNext.lookupParam nm = withIter.lookupParam nm :=
              (ih _ hSz).2.1 withIter body sNext (Nat.le_refl _) hNoL hB1
            have hLkStrip : (sNext.exitLoopIter iv).lookupParam nm = sNext.lookupParam nm :=
              ANF.Eval.State.lookupParam_exitLoopIter_ne sNext iv nm (Ne.symm hNe)
            exact (ihK _ (cur + step) step s' hSz hNe hNoL h).trans (hLkStrip.trans (hLkN.trans hLkW))
  have hV : ∀ (s : ANF.Eval.State) (v : ANFValue) (res : Value) (s' : ANF.Eval.State),
      sizeOf v ≤ n →
      noLoopIterVarVal nm v = true →
      ANF.Eval.evalValuePS props usesCodePart codePart methods s v = .ok (res, s') →
      s'.lookupParam nm = s.lookupParam nm := by
    intro s v res s' hSz hNoL h
    cases v with
    | methodCall obj meth args =>
        unfold ANF.Eval.evalValuePS ANF.Eval.evalMethodCallPS at h
        cases hM : ANF.Eval.lookupMethod methods meth with
        | none => rw [hM] at h; cases h
        | some m =>
            rw [hM] at h; dsimp only at h
            cases hArgs : ANF.Eval.bindCallArgs s args (m.params.map (·.name)) with
            | error _ => rw [hArgs] at h; cases h
            | ok bp =>
                rw [hArgs] at h; dsimp only [Bind.bind, Except.bind] at h
                generalize hBody : ANF.Eval.evalBindingsPSNoCall props usesCodePart codePart _ m.body = bodyRes at h
                cases bodyRes with
                | error _ => cases h
                | ok co =>
                    dsimp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h
                    cases hLast : m.body.getLast? with
                    | none => rw [hLast] at h; cases h
                    | some lb =>
                        rw [hLast] at h; dsimp only at h
                        cases hLk : co.lookupBinding lb.name with
                        | none => rw [hLk] at h; cases h
                        | some _ => rw [hLk] at h; cases h; rfl
    | ifVal cond thn els _ =>
        simp only [noLoopIterVarVal, Bool.and_eq_true] at hNoL
        unfold ANF.Eval.evalValuePS at h
        cases h1 : ANF.Eval.lookupRef s cond with | error _ => rw [h1] at h; cases h | ok cv =>
        rw [h1] at h; dsimp only [Bind.bind, Except.bind] at h
        cases cv with
        | vBool b =>
            cases b with
            | true =>
                have hTLt : sizeOf thn < n := by simp only [ANFValue.ifVal.sizeOf_spec] at hSz; omega
                cases hT : ANF.Eval.evalBindingsPS props usesCodePart codePart methods s thn with
                | error _ => rw [hT] at h; cases h
                | ok s1 =>
                    rw [hT] at h; dsimp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h
                    have hP1 := (ih _ hTLt).2.1 s thn s1 (Nat.le_refl _) hNoL.1 hT
                    cases hLast : thn.getLast? with
                    | none => rw [hLast] at h; cases h; exact hP1
                    | some lb => rw [hLast] at h; dsimp only at h; cases hLk : s1.lookupBinding lb.name <;> (rw [hLk] at h; cases h; exact hP1)
            | false =>
                have hELt : sizeOf els < n := by simp only [ANFValue.ifVal.sizeOf_spec] at hSz; omega
                cases hE : ANF.Eval.evalBindingsPS props usesCodePart codePart methods s els with
                | error _ => rw [hE] at h; cases h
                | ok s1 =>
                    rw [hE] at h; dsimp only [Bind.bind, Except.bind, Pure.pure, Except.pure] at h
                    have hP1 := (ih _ hELt).2.1 s els s1 (Nat.le_refl _) hNoL.2 hE
                    cases hLast : els.getLast? with
                    | none => rw [hLast] at h; cases h; exact hP1
                    | some lb => rw [hLast] at h; dsimp only at h; cases hLk : s1.lookupBinding lb.name <;> (rw [hLk] at h; cases h; exact hP1)
        | _ => cases h
    | loop cnt body iv start step =>
        simp only [noLoopIterVarVal, Bool.and_eq_true, bne_iff_ne] at hNoL
        unfold ANF.Eval.evalValuePS at h
        have hBLt : sizeOf body < n := by simp only [ANFValue.loop.sizeOf_spec] at hSz; omega
        cases hR : ANF.Eval.runLoopPS props usesCodePart codePart methods iv body cnt s start step with
        | error _ => rw [hR] at h; cases h
        | ok s1 =>
            rw [hR] at h; simp only [Bind.bind, Except.bind, Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
            rw [← h.2]; exact hL iv body cnt s start step s1 hBLt hNoL.1 hNoL.2 hR
    | loadParam _ | loadProp _ | loadConst _ | binOp _ _ _ _ | unaryOp _ _ _ | call _ _ | assert _
      | updateProp _ _ | getStateScript | checkPreimage _ _ _ | deserializeState _
      | addOutput _ _ _ | addRawOutput _ _ | addDataOutput _ _ | arrayLiteral _ | rawScript _ _ _ =>
        rw [← ANF.Eval.evalValuePSNoCall_eq_evalValuePS props usesCodePart codePart methods s _ rfl] at h
        exact (evalBindingsPSNoCall_preserves_lookupParam props usesCodePart codePart nm n).1 s _ res s' hSz hNoL h
  exact ⟨hV, hB, hL⟩

private theorem evalBindingsPS_lookupParam_eq
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (nm : String) (s s' : ANF.Eval.State) (bs : List ANFBinding)
    (hNoL : noLoopIterVarBindings nm bs = true)
    (h : ANF.Eval.evalBindingsPS props usesCodePart codePart methods s bs = .ok s') :
    s'.lookupParam nm = s.lookupParam nm :=
  (evalBindingsPS_preserves_lookupParam props usesCodePart codePart methods nm (sizeOf bs)).2.1 s bs s' (Nat.le_refl _) hNoL h

private theorem splitHashOutputsEpilogue_spec (body : List ANFBinding) (ep : HashOutputsEpilogue)
    (h : splitHashOutputsEpilogue body = some ep) :
    body = ep.prefixBindings ++ ep.tailBindings ∧
    isOutputHashExtractor ep.extFn = true ∧
    noLoopIterVarBindings "txPreimage" ep.prefixBindings = true ∧
    ep.hashVar ≠ ep.extVar ∧
    match ep.preLoad? with
    | some (pVar, _) => ep.preRef = pVar ∧ ep.hashVar ≠ pVar ∧ pVar ≠ ep.extVar
    | none => ep.preRef = "txPreimage" ∧ ep.hashVar ≠ "txPreimage" := by
  unfold splitHashOutputsEpilogue at h
  cases hRev : body.reverse with
  | nil => rw [hRev] at h; cases h
  | cons bAssert r1 =>
      rw [hRev] at h
      cases r1 with
      | nil => cases h
      | cons bEq r2 =>
          cases r2 with
          | nil => cases h
          | cons bExt r3 =>
              cases r3 with
              | nil => cases h
              | cons b4 r4 =>
                  cases r4 with
                  | nil =>
                      dsimp only at h
                      split at h
                      · rename_i outRef extFn preRef hRef eRef eqRef hB4 hBExt hBEq hBA
                        split at h
                        · rename_i hCond
                          injection h with hEp; subst hEp
                          simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne] at hCond
                          obtain ⟨⟨⟨⟨⟨⟨hExtOk, hPreEq⟩, hHEq⟩, hEEq⟩, hEqEq⟩, hNe1⟩, hNe2⟩ := hCond
                          have hBodyRev : body = (body.reverse).reverse := (List.reverse_reverse body).symm
                          rw [hRev] at hBodyRev
                          simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.append_assoc,
                            List.singleton_append] at hBodyRev
                          refine ⟨?_, hExtOk, rfl, hNe1, rfl, hNe2⟩
                          rw [hBodyRev]
                          cases b4; cases bExt; cases bEq; cases bAssert
                          simp only [ANFBinding.name, ANFBinding.value, ANFBinding.sourceLoc] at *
                          subst hPreEq; subst hHEq; subst hEEq; subst hEqEq
                          subst hB4; subst hBExt; subst hBEq; subst hBA
                          rfl
                        · cases h
                      · cases h
                  | cons bHash revPref =>
                      dsimp only at h
                      split at h
                      · rename_i outRef extFn preRef hRef eRef eqRef hBH hB4 hBExt hBEq hBA
                        split at h
                        · rename_i hCond
                          injection h with hEp; subst hEp
                          simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne] at hCond
                          obtain ⟨⟨⟨⟨⟨⟨⟨⟨hExtOk, hNoL⟩, hPreEq⟩, hHEq⟩, hEEq⟩, hEqEq⟩, hNe1⟩, hNe2⟩, hNe3⟩ := hCond
                          have hBodyRev : body = (body.reverse).reverse := (List.reverse_reverse body).symm
                          rw [hRev] at hBodyRev
                          simp only [List.reverse_cons, List.append_assoc, List.singleton_append] at hBodyRev
                          refine ⟨?_, hExtOk, hNoL, hNe2, rfl, hNe1, hNe3⟩
                          rw [hBodyRev]
                          cases bHash; cases b4; cases bExt; cases bEq; cases bAssert
                          simp only [ANFBinding.name, ANFBinding.value, ANFBinding.sourceLoc] at *
                          subst hPreEq; subst hHEq; subst hEEq; subst hEqEq
                          subst hBH; subst hB4; subst hBExt; subst hBEq; subst hBA
                          rfl
                        · cases h
                      · split at h
                        · rename_i outRef extFn preRef hRef eRef eqRef hB4 hBExt hBEq hBA
                          split at h
                          · rename_i hCond
                            injection h with hEp; subst hEp
                            simp only [Bool.and_eq_true, beq_iff_eq, bne_iff_ne] at hCond
                            obtain ⟨⟨⟨⟨⟨⟨⟨hExtOk, hNoL⟩, hPreEq⟩, hHEq⟩, hEEq⟩, hEqEq⟩, hNe1⟩, hNe2⟩ := hCond
                            have hBodyRev : body = (body.reverse).reverse := (List.reverse_reverse body).symm
                            rw [hRev] at hBodyRev
                            simp only [List.reverse_cons, List.append_assoc, List.singleton_append] at hBodyRev
                            refine ⟨?_, hExtOk, hNoL, hNe1, rfl, hNe2⟩
                            rw [hBodyRev]
                            cases b4; cases bExt; cases bEq; cases bAssert
                            simp only [ANFBinding.name, ANFBinding.value, ANFBinding.sourceLoc] at *
                            subst hPreEq; subst hHEq; subst hEEq; subst hEqEq
                            subst hB4; subst hBExt; subst hBEq; subst hBA
                            simp only [HashOutputsEpilogue.tailBindings, List.reverse_cons, List.append_assoc,
                              List.cons_append, List.nil_append]
                          · cases h
                        · cases h

private theorem byteArray_eq_of_toList_eq_soc (a b : ByteArray) (h : a.toList = b.toList) : a = b := by
  cases a with | mk da => cases b with | mk db =>
  simp only [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at h
  exact congrArg ByteArray.mk (Array.ext' h)

private theorem callBuiltinStateful?_hash256_eq (cp : ByteArray) (v : Value) (bs : ByteArray) (txCtx : ByteArray) {hs : Bool}
    (hB : v.asBytes? = some bs) :
    ANF.Eval.callBuiltinStateful? cp "hash256" [v] txCtx hs = .ok (some (.vBytes (ANF.Eval.Crypto.hash256 bs))) := by
  cases v with
  | vBytes b | vOpaque b =>
      injection hB with hEq; subst hEq
      unfold ANF.Eval.callBuiltinStateful?
      rw [show ("hash256".startsWith "extract") = false by decide +kernel]
      rfl
  | _ => cases hB

private theorem callBuiltinStateful?_outputHashExt_eq (cp : ByteArray) (fn : String) (pre : ByteArray) (txCtx : ByteArray) {hs : Bool}
    (hFn : isOutputHashExtractor fn = true) :
    ANF.Eval.callBuiltinStateful? cp fn [.vBytes pre] txCtx hs =
      if pre.size < 40 then .error (.unsupported "OP_SPLIT out of bounds")
      else .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
  unfold isOutputHashExtractor at hFn
  simp only [Bool.or_eq_true, beq_iff_eq] at hFn
  rcases hFn with (rfl | rfl) | rfl
  · unfold ANF.Eval.callBuiltinStateful?
    rw [show ("extractOutputHash".startsWith "extract") = true by decide +kernel]
    rfl
  · unfold ANF.Eval.callBuiltinStateful?
    rw [show ("extractHashOutputs".startsWith "extract") = true by decide +kernel]
    rfl
  · unfold ANF.Eval.callBuiltinStateful?
    rw [show ("extractOutputs".startsWith "extract") = true by decide +kernel]
    rfl

/-- **Wave 68 Theorem 1 (Syntactic Discharge of `hAnfCommit`, Closing Deep Review P1 #3):**
Whenever ANY stateful ANF method body ends with the compiler-injected `hashOutputs` epilogue
(`splitHashOutputsEpilogue body = some ep`), successful ANF evaluation **automatically proves**
that the exact byte value `expectedOutputs` computed into `ep.outRef` by `ep.prefixBindings`
satisfies `Crypto.hash256 expectedOutputs = pre.extract (pre.size - 40) (pre.size - 8)` —
requiring **ZERO external `hAnfCommit` hypothesis**! -/
theorem evalBindingsPS_hashOutputsEpilogue_commits
    (props : List ANFProperty) (usesCodePart : Bool) (codePart : ByteArray)
    (methods : List ANFMethod) (initState : ANF.Eval.State)
    (body : List ANFBinding) (ep : HashOutputsEpilogue) (pre : ByteArray)
    (hSplit : splitHashOutputsEpilogue body = some ep)
    (hPreParam : initState.lookupParam "txPreimage" = some (.vBytes pre))
    (hPreNotShadowed : ep.preLoad? = none →
      ∀ sPre, ANF.Eval.evalBindingsPS props usesCodePart codePart methods initState ep.prefixBindings = .ok sPre →
        sPre.lookupBinding "txPreimage" = none)
    (hOk : (ANF.Eval.evalBindingsPS props usesCodePart codePart methods initState body).toOption.isSome = true) :
    ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutputs : ByteArray),
      ANF.Eval.evalBindingsPS props usesCodePart codePart methods initState ep.prefixBindings = .ok sPre ∧
      ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
      outV.asBytes? = some expectedOutputs ∧
      pre.size ≥ 40 ∧
      ANF.Eval.Crypto.hash256 expectedOutputs = pre.extract (pre.size - 40) (pre.size - 8) := by
  obtain ⟨hBodyEq, hExtFn, hNoLoopPre, hHashNeExt, hPreSpec⟩ := splitHashOutputsEpilogue_spec body ep hSplit
  rw [hBodyEq, evalBindingsPS_append] at hOk
  cases hPref : ANF.Eval.evalBindingsPS props usesCodePart codePart methods initState ep.prefixBindings with
  | error _ => simp [hPref, Bind.bind, Except.bind, Except.toOption] at hOk
  | ok sPre =>
      rw [hPref] at hOk; simp only [Bind.bind, Except.bind] at hOk
      have hLkPreParam : sPre.lookupParam "txPreimage" = some (.vBytes pre) :=
        (evalBindingsPS_lookupParam_eq props usesCodePart codePart methods "txPreimage" initState sPre ep.prefixBindings hNoLoopPre hPref).trans hPreParam
      cases hPreLoad : ep.preLoad? with
      | some pPair =>
          rcases pPair with ⟨pVar, pLoc⟩
          rw [hPreLoad] at hPreSpec
          obtain ⟨hPreRefEq, hHashNeP, hPNeExt⟩ := hPreSpec
          unfold HashOutputsEpilogue.tailBindings at hOk
          rw [hPreLoad] at hOk
          rw [evalBindingsPS_cons] at hOk
          simp only [ANFBinding.name, ANFBinding.value, ANF.Eval.evalValuePS, Bind.bind, Except.bind,
            Pure.pure, Except.pure, List.mapM, List.mapM.loop, List.reverse, List.reverseAux] at hOk
          cases hOutLk : ANF.Eval.lookupRef sPre ep.outRef with
          | error _ => rw [hOutLk] at hOk; simp [Except.toOption] at hOk
          | ok outV =>
              rw [hOutLk] at hOk; dsimp only at hOk
              cases hOutBytes : outV.asBytes? with
              | some expectedOutputs =>
                  rw [callBuiltinStateful?_hash256_eq codePart outV expectedOutputs sPre.txCtx hOutBytes] at hOk
                  dsimp only at hOk
                  let s1 := sPre.addBinding ep.hashVar (.vBytes (ANF.Eval.Crypto.hash256 expectedOutputs))
                  change (ANF.Eval.evalBindingsPS props usesCodePart codePart methods s1 _).toOption.isSome = true at hOk
                  rw [evalBindingsPS_cons] at hOk
                  simp only [ANFBinding.name, ANFBinding.value, ANF.Eval.evalValuePS, Bind.bind, Except.bind] at hOk
                  have hLkP1 : s1.lookupParam "txPreimage" = some (.vBytes pre) := hLkPreParam
                  rw [hLkP1] at hOk; dsimp only at hOk
                  let s2 := s1.addBinding pVar (.vBytes pre)
                  change (ANF.Eval.evalBindingsPS props usesCodePart codePart methods s2 _).toOption.isSome = true at hOk
                  rw [evalBindingsPS_cons] at hOk
                  simp only [ANFBinding.name, ANFBinding.value, ANF.Eval.evalValuePS, Bind.bind, Except.bind,
                    Pure.pure, Except.pure, List.mapM, List.mapM.loop, List.reverse, List.reverseAux] at hOk
                  have hLkPre2 : ANF.Eval.lookupRef s2 ep.preRef = .ok (.vBytes pre) := by
                    rw [hPreRefEq]
                    simp [s2, ANF.Eval.lookupRef, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding,
                      ANF.Eval.State.addBinding]
                  rw [hLkPre2] at hOk; dsimp only at hOk
                  rw [callBuiltinStateful?_outputHashExt_eq codePart ep.extFn pre s2.txCtx hExtFn] at hOk
                  by_cases hLt40 : pre.size < 40
                  · simp [hLt40, Except.toOption] at hOk
                  · have hGe40 : pre.size ≥ 40 := Nat.le_of_not_lt hLt40
                    simp only [hLt40, ↓reduceIte] at hOk
                    let extBytes := pre.extract (pre.size - 40) (pre.size - 8)
                    let s3 := s2.addBinding ep.extVar (.vBytes extBytes)
                    change (ANF.Eval.evalBindingsPS props usesCodePart codePart methods s3 _).toOption.isSome = true at hOk
                    rw [evalBindingsPS_cons] at hOk
                    simp only [ANFBinding.name, ANFBinding.value, ANF.Eval.evalValuePS, Bind.bind, Except.bind] at hOk
                    have hLkHash3 : ANF.Eval.lookupRef s3 ep.hashVar = .ok (.vBytes (ANF.Eval.Crypto.hash256 expectedOutputs)) := by
                      have h1 : (ep.extVar == ep.hashVar) = false := beq_false_of_ne hHashNeExt.symm
                      have h2 : (pVar == ep.hashVar) = false := beq_false_of_ne hHashNeP.symm
                      simp [s3, s2, s1, ANF.Eval.lookupRef, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding,
                        ANF.Eval.State.addBinding, h1, h2]
                    have hLkExt3 : ANF.Eval.lookupRef s3 ep.extVar = .ok (.vBytes extBytes) := by
                      simp [s3, ANF.Eval.lookupRef, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding,
                        ANF.Eval.State.addBinding]
                    have hLkEq4 : ∀ eqV, ANF.Eval.lookupRef (s3.addBinding ep.eqVar eqV) ep.eqVar = .ok eqV := by
                      intro eqV
                      simp [ANF.Eval.lookupRef, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding,
                        ANF.Eval.State.addBinding]
                    rw [hLkHash3, hLkExt3] at hOk
                    simp only [ANF.Eval.evalBinOp, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure] at hOk
                    rw [evalBindingsPS_cons] at hOk
                    simp only [ANFBinding.name, ANFBinding.value, ANF.Eval.evalValuePS, Bind.bind, Except.bind,
                      hLkEq4] at hOk
                    cases hDec : decide ((ANF.Eval.Crypto.hash256 expectedOutputs).toList = extBytes.toList) with
                    | false => rw [hDec] at hOk; simp [Except.toOption] at hOk
                    | true =>
                        exact ⟨sPre, outV, expectedOutputs, rfl, hOutLk, hOutBytes, hGe40,
                          byteArray_eq_of_toList_eq_soc _ _ (of_decide_eq_true hDec)⟩
              | none =>
                  cases outV with
                  | vBytes _ | vOpaque _ => cases hOutBytes
                  | vBigint _ | vBool _ | vThis =>
                      unfold ANF.Eval.callBuiltinStateful? at hOk
                      rw [show ("hash256".startsWith "extract") = false by decide +kernel] at hOk
                      simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, Except.toOption] at hOk
      | none =>
          rw [hPreLoad] at hPreSpec
          obtain ⟨hPreRefEq, hHashNePre⟩ := hPreSpec
          have hNoShad := hPreNotShadowed hPreLoad sPre hPref
          unfold HashOutputsEpilogue.tailBindings at hOk
          rw [hPreLoad] at hOk
          rw [evalBindingsPS_cons] at hOk
          simp only [ANFBinding.name, ANFBinding.value, ANF.Eval.evalValuePS, Bind.bind, Except.bind,
            Pure.pure, Except.pure, List.mapM, List.mapM.loop, List.reverse, List.reverseAux] at hOk
          cases hOutLk : ANF.Eval.lookupRef sPre ep.outRef with
          | error _ => rw [hOutLk] at hOk; simp [Except.toOption] at hOk
          | ok outV =>
              rw [hOutLk] at hOk; dsimp only at hOk
              cases hOutBytes : outV.asBytes? with
              | some expectedOutputs =>
                  rw [callBuiltinStateful?_hash256_eq codePart outV expectedOutputs sPre.txCtx hOutBytes] at hOk
                  dsimp only at hOk
                  let s1 := sPre.addBinding ep.hashVar (.vBytes (ANF.Eval.Crypto.hash256 expectedOutputs))
                  change (ANF.Eval.evalBindingsPS props usesCodePart codePart methods s1 _).toOption.isSome = true at hOk
                  rw [evalBindingsPS_cons] at hOk
                  simp only [ANFBinding.name, ANFBinding.value, ANF.Eval.evalValuePS, Bind.bind, Except.bind,
                    Pure.pure, Except.pure, List.mapM, List.mapM.loop, List.reverse, List.reverseAux] at hOk
                  have hLkPre1 : ANF.Eval.lookupRef s1 ep.preRef = .ok (.vBytes pre) := by
                    rw [hPreRefEq]
                    have h1 : (ep.hashVar == "txPreimage") = false := beq_false_of_ne hHashNePre
                    unfold ANF.Eval.lookupRef ANF.Eval.State.resolveRef
                    have hLB1 : s1.lookupBinding "txPreimage" = none := by
                      simp only [s1, ANF.Eval.State.lookupBinding, ANF.Eval.State.addBinding, List.find?_cons, h1]
                      exact hNoShad
                    have hLP1 : s1.lookupParam "txPreimage" = some (.vBytes pre) := hLkPreParam
                    rw [hLB1, hLP1]; cases s1.shadowedIters.contains "txPreimage" <;> rfl
                  rw [hLkPre1] at hOk; dsimp only at hOk
                  rw [callBuiltinStateful?_outputHashExt_eq codePart ep.extFn pre s1.txCtx hExtFn] at hOk
                  by_cases hLt40 : pre.size < 40
                  · simp [hLt40, Except.toOption] at hOk
                  · have hGe40 : pre.size ≥ 40 := Nat.le_of_not_lt hLt40
                    simp only [hLt40, ↓reduceIte] at hOk
                    let extBytes := pre.extract (pre.size - 40) (pre.size - 8)
                    let s2 := s1.addBinding ep.extVar (.vBytes extBytes)
                    change (ANF.Eval.evalBindingsPS props usesCodePart codePart methods s2 _).toOption.isSome = true at hOk
                    rw [evalBindingsPS_cons] at hOk
                    simp only [ANFBinding.name, ANFBinding.value, ANF.Eval.evalValuePS, Bind.bind, Except.bind] at hOk
                    have hLkHash2 : ANF.Eval.lookupRef s2 ep.hashVar = .ok (.vBytes (ANF.Eval.Crypto.hash256 expectedOutputs)) := by
                      have h1 : (ep.extVar == ep.hashVar) = false := beq_false_of_ne hHashNeExt.symm
                      simp [s2, s1, ANF.Eval.lookupRef, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding,
                        ANF.Eval.State.addBinding, h1]
                    have hLkExt2 : ANF.Eval.lookupRef s2 ep.extVar = .ok (.vBytes extBytes) := by
                      simp [s2, ANF.Eval.lookupRef, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding,
                        ANF.Eval.State.addBinding]
                    have hLkEq3 : ∀ eqV, ANF.Eval.lookupRef (s2.addBinding ep.eqVar eqV) ep.eqVar = .ok eqV := by
                      intro eqV
                      simp [ANF.Eval.lookupRef, ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding,
                        ANF.Eval.State.addBinding]
                    rw [hLkHash2, hLkExt2] at hOk
                    simp only [ANF.Eval.evalBinOp, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure] at hOk
                    rw [evalBindingsPS_cons] at hOk
                    simp only [ANFBinding.name, ANFBinding.value, ANF.Eval.evalValuePS, Bind.bind, Except.bind,
                      hLkEq3] at hOk
                    cases hDec : decide ((ANF.Eval.Crypto.hash256 expectedOutputs).toList = extBytes.toList) with
                    | false => rw [hDec] at hOk; simp [Except.toOption] at hOk
                    | true =>
                        exact ⟨sPre, outV, expectedOutputs, rfl, hOutLk, hOutBytes, hGe40,
                          byteArray_eq_of_toList_eq_soc _ _ (of_decide_eq_true hDec)⟩
              | none =>
                  cases outV with
                  | vBytes _ | vOpaque _ => cases hOutBytes
                  | vBigint _ | vBool _ | vThis =>
                      unfold ANF.Eval.callBuiltinStateful? at hOk
                      rw [show ("hash256".startsWith "extract") = false by decide +kernel] at hOk
                      simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, Except.toOption] at hOk

/-! ## Part 7 (Wave 68): Zero-`hAnfCommit`, Single-`SpendingTx`-Bound Generic Capstones -/

/-- **Wave 68 Headline Theorem 1 (Single-Method Stateful `compileHexSafe` → `SpendingTx.outputs`, ZERO `hAnfCommit`, ZERO `PushTxOracleConsistent`):**
Closes Deep Review P1 #3 & Audit High #5 simultaneously:
- NO external `hAnfCommit` hypothesis: discharged syntactically from `splitHashOutputsEpilogue m.body = some ep`!
- NO separate `hHash32` hypothesis: uses unconditional `hash256_size_32_unconditional`!
- NO separate `PushTxOracleConsistent` hypothesis: discharged from `AuthBackendTxBound ecdsaVerify` + `EcdsaVerifySoundForAnyS`!
- Equates `pushTxFlagByte sp.flag = 0x41` with `txContextOfSpendingTx tx inputIdx scriptCode 0x41`, binds
  `initialAnf.lookupParam "txPreimage" = some (.vBytes (TxContext.buildPreimage ctx))`, AND constructs the
  single `BsvConsensusEnv` directly from `(tx, inputIdx, bytes ++ #[0x6a] ++ stateTail)`! -/
theorem compileHexSafe_complete_stateful_txBound_outputs_all_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart stateTail : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (ep : HashOutputsEpilogue)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hFlag : pushTxFlagByte sp.flag = 0x41)
    (hPreKey : initialStack.preimage = encodeTxAuthKey tx inputIdx scriptCode 0x41)
    (hPreParam : initialAnf.lookupParam "txPreimage" = some (.vBytes (TxContext.buildPreimage ctx)))
    (hEp : splitHashOutputsEpilogue m.body = some ep)
    (hPreNotShadowed : ep.preLoad? = none →
      ∀ sPre, ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf ep.prefixBindings = .ok sPre →
        sPre.lookupBinding "txPreimage" = none)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStateful p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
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
      PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      let deployedBytes := bytes ++ ByteArray.mk #[0x6a] ++ stateTail
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initialStack) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutputs : ByteArray),
          ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutputs ∧
          ANF.Eval.Crypto.hash256 expectedOutputs = ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) ∧
      (codePrefixCleanForOpReturn bytes.toList 0 = true →
       BsvConsensusBytesAligned env bytes initialStack →
       scriptAcceptsClean (runBsvConsensusBytes env deployedBytes initialStack) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutputs : ByteArray),
          ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutputs ∧
          ANF.Eval.Crypto.hash256 expectedOutputs = ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) := by
  have hPreSer : serializeBip143Preimage tx inputIdx scriptCode 0x41 = some (TxContext.buildPreimage ctx) := by
    unfold serializeBip143Preimage; rw [hCtx]; rfl
  have hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag) := by
    rw [hPreKey, hFlag]
    exact (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx scriptCode 0x41
      (TxContext.buildPreimage ctx) (by decide) hEcdsa hTxBound hPreSer).1
  obtain ⟨bytes, hHex, hMin, hAcc, _⟩ :=
    compileHexSafe_complete_stateful_acceptAgreesClean_lowS p m Γ0 codePart hex sp
      initialAnf initialStack hCompileHex hVer hPub hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x41 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  have hBase : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initialStack) = true →
      ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutputs : ByteArray),
        ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
          codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
        ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
        outV.asBytes? = some expectedOutputs ∧
        ANF.Eval.Crypto.hash256 expectedOutputs = ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs) := by
    intro hCleanAcc
    have hAnfOk := hAcc.mpr hCleanAcc
    obtain ⟨sPre, outV, expOut, hPref, hLk, hAsB, _, hDigest⟩ :=
      evalBindingsPS_hashOutputsEpilogue_commits p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body ep (TxContext.buildPreimage ctx) hEp hPreParam hPreNotShadowed hAnfOk
    rw [hExt, hOutHash] at hDigest
    exact ⟨sPre, outV, expOut, hPref, hLk, hAsB, hDigest⟩
  refine ⟨bytes, hHex, hMin, hBase, ?_⟩
  intro hClean hAlign hConsAcc
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned
    (bsvConsensusEnvOfSpendingTx tx inputIdx (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) ecdsaVerify flags)
    bytes (some stateTail) initialStack hPG hClean hAlign
  dsimp only at hEq
  rw [hEq] at hConsAcc
  exact hBase hConsAcc

/-- **Wave 68 Headline Theorem 2 (Multi-Method Stateful Dispatch `compileHexSafe` → `SpendingTx.outputs`, `0x41`, ZERO `hAnfCommit`, ZERO `PushTxOracleConsistent`):** -/
theorem compileHexSafe_complete_statefulDispatch_txBound_outputs_all_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart stateTail : ByteArray) (sp : StatefulBodySplit)
    (ep : HashOutputsEpilogue)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hFlag : pushTxFlagByte sp.flag = 0x41)
    (hPreKey : initialStack.preimage = encodeTxAuthKey tx inputIdx scriptCode 0x41)
    (hPreParam : initialAnf.lookupParam "txPreimage" = some (.vBytes (TxContext.buildPreimage ctx)))
    (hEp : splitHashOutputsEpilogue ((p.methods.filter (·.isPublic))[sel]'hSel).body = some ep)
    (hPreNotShadowed : ep.preLoad? = none →
      ∀ sPre, ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ep.prefixBindings = .ok sPre →
        sPre.lookupBinding "txPreimage" = none)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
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
      PinTopIsCodePartLen beforePin codePart sMid) :
    let stSel := { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      let deployedBytes := bytes ++ ByteArray.mk #[0x6a] ++ stateTail
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes stSel) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutputs : ByteArray),
          ANF.Eval.evalBindingsPS p.properties
            (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutputs ∧
          ANF.Eval.Crypto.hash256 expectedOutputs = ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) ∧
      (codePrefixCleanForOpReturn bytes.toList 0 = true →
       BsvConsensusBytesAligned env bytes stSel →
       scriptAcceptsClean (runBsvConsensusBytes env deployedBytes stSel) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutputs : ByteArray),
          ANF.Eval.evalBindingsPS p.properties
            (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutputs ∧
          ANF.Eval.Crypto.hash256 expectedOutputs = ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) := by
  have hPreSer : serializeBip143Preimage tx inputIdx scriptCode 0x41 = some (TxContext.buildPreimage ctx) := by
    unfold serializeBip143Preimage; rw [hCtx]; rfl
  have hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag) := by
    rw [hPreKey, hFlag]
    exact (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx scriptCode 0x41
      (TxContext.buildPreimage ctx) (by decide) hEcdsa hTxBound hPreSer).1
  obtain ⟨bytes, hHex, hMin, hAcc, _, _⟩ :=
    compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS p hex sel hSel Γ0 codePart sp
      initialAnf initialStack hCompileHex hVer hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x41 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  have hBase : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) = true →
      ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutputs : ByteArray),
        ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
        ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
        outV.asBytes? = some expectedOutputs ∧
        ANF.Eval.Crypto.hash256 expectedOutputs = ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs) := by
    intro hCleanAcc
    have hAnfOk := hAcc.mpr hCleanAcc
    obtain ⟨sPre, outV, expOut, hPref, hLk, hAsB, _, hDigest⟩ :=
      evalBindingsPS_hashOutputsEpilogue_commits p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body
        ep (TxContext.buildPreimage ctx) hEp hPreParam hPreNotShadowed hAnfOk
    rw [hExt, hOutHash] at hDigest
    exact ⟨sPre, outV, expOut, hPref, hLk, hAsB, hDigest⟩
  refine ⟨bytes, hHex, hMin, hBase, ?_⟩
  intro hClean hAlign hConsAcc
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned
    (bsvConsensusEnvOfSpendingTx tx inputIdx (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) ecdsaVerify flags)
    bytes (some stateTail) _ hPG hClean hAlign
  dsimp only at hEq
  rw [hEq] at hConsAcc
  exact hBase hConsAcc

/-- **Wave 68 Headline Theorem 3 (Multi-Method Stateful Dispatch `compileHexSafe` → `SpendingTx.outputs[i]`, `0x43` `SIGHASH_SINGLE | FORKID`, ZERO `hAnfCommit`, ZERO `PushTxOracleConsistent`):** -/
theorem compileHexSafe_complete_statefulDispatch_txBound_outputs_single_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart stateTail : ByteArray) (sp : StatefulBodySplit)
    (ep : HashOutputsEpilogue)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (out : TxOutput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x43 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOut : tx.outputs[inputIdx]? = some out)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x43 = some ctx)
    (hFlag : pushTxFlagByte sp.flag = 0x43)
    (hPreKey : initialStack.preimage = encodeTxAuthKey tx inputIdx scriptCode 0x43)
    (hPreParam : initialAnf.lookupParam "txPreimage" = some (.vBytes (TxContext.buildPreimage ctx)))
    (hEp : splitHashOutputsEpilogue ((p.methods.filter (·.isPublic))[sel]'hSel).body = some ep)
    (hPreNotShadowed : ep.preLoad? = none →
      ∀ sPre, ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ep.prefixBindings = .ok sPre →
        sPre.lookupBinding "txPreimage" = none)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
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
      PinTopIsCodePartLen beforePin codePart sMid) :
    let stSel := { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      let deployedBytes := bytes ++ ByteArray.mk #[0x6a] ++ stateTail
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes stSel) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutput : ByteArray),
          ANF.Eval.evalBindingsPS p.properties
            (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutput ∧
          ANF.Eval.Crypto.hash256 expectedOutput = ANF.Eval.Crypto.hash256 (serializeOutput out)) ∧
      (codePrefixCleanForOpReturn bytes.toList 0 = true →
       BsvConsensusBytesAligned env bytes stSel →
       scriptAcceptsClean (runBsvConsensusBytes env deployedBytes stSel) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutput : ByteArray),
          ANF.Eval.evalBindingsPS p.properties
            (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutput ∧
          ANF.Eval.Crypto.hash256 expectedOutput = ANF.Eval.Crypto.hash256 (serializeOutput out)) := by
  have hPreSer : serializeBip143Preimage tx inputIdx scriptCode 0x43 = some (TxContext.buildPreimage ctx) := by
    unfold serializeBip143Preimage; rw [hCtx]; rfl
  have hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag) := by
    rw [hPreKey, hFlag]
    exact (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx scriptCode 0x43
      (TxContext.buildPreimage ctx) (by decide) hEcdsa hTxBound hPreSer).1
  obtain ⟨bytes, hHex, hMin, hAcc, _, _⟩ :=
    compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS p hex sel hSel Γ0 codePart sp
      initialAnf initialStack hCompileHex hVer hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x43 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_single tx inputIdx scriptCode inp out ctx hInp hOut hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  have hBase : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) = true →
      ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutput : ByteArray),
        ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
        ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
        outV.asBytes? = some expectedOutput ∧
        ANF.Eval.Crypto.hash256 expectedOutput = ANF.Eval.Crypto.hash256 (serializeOutput out) := by
    intro hCleanAcc
    have hAnfOk := hAcc.mpr hCleanAcc
    obtain ⟨sPre, outV, expOut, hPref, hLk, hAsB, _, hDigest⟩ :=
      evalBindingsPS_hashOutputsEpilogue_commits p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body
        ep (TxContext.buildPreimage ctx) hEp hPreParam hPreNotShadowed hAnfOk
    rw [hExt, hOutHash] at hDigest
    exact ⟨sPre, outV, expOut, hPref, hLk, hAsB, hDigest⟩
  refine ⟨bytes, hHex, hMin, hBase, ?_⟩
  intro hClean hAlign hConsAcc
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned
    (bsvConsensusEnvOfSpendingTx tx inputIdx (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) ecdsaVerify flags)
    bytes (some stateTail) _ hPG hClean hAlign
  dsimp only at hEq
  rw [hEq] at hConsAcc
  exact hBase hConsAcc

/-! ## Part 8 (Wave 68): Output Serialization Injectivity, Builder Bridges, & State Decoding Roundtrip -/

/-- Explicit, localized double-SHA256 collision-freedom premise (zero project axioms). -/
def Hash256CollisionFreeAt (a b : ByteArray) : Prop :=
  ANF.Eval.Crypto.hash256 a = ANF.Eval.Crypto.hash256 b → a = b

/-- Fixed-width little-endian `Nat` encoder (`k` bytes). -/
def natToFixedLE : Nat → Nat → List UInt8
  | _, 0 => []
  | n, k + 1 => UInt8.ofNat (n % 256) :: natToFixedLE (n / 256) k

private theorem natToFixedLE_length (n k : Nat) : (natToFixedLE n k).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [natToFixedLE, ih]

private theorem decodeMagnitudeLE_natToFixedLE (n k : Nat) :
    decodeMagnitudeLE (natToFixedLE n k) = n % 256 ^ k := by
  induction k generalizing n with
  | zero => simp [natToFixedLE, decodeMagnitudeLE, Nat.mod_one]
  | succ k ih =>
      simp only [natToFixedLE, decodeMagnitudeLE, ih]
      have hMod : (UInt8.ofNat (n % 256)).toNat = n % 256 := by
        show (n % 256) % 256 = n % 256; exact Nat.mod_eq_of_lt (Nat.mod_lt n (by decide))
      rw [hMod, Nat.pow_succ, Nat.mul_comm (256 ^ k) 256, Nat.mod_mul]

private theorem natToFixedLE_inj (n1 n2 k : Nat) (h1 : n1 < 256 ^ k) (h2 : n2 < 256 ^ k)
    (hEq : natToFixedLE n1 k = natToFixedLE n2 k) : n1 = n2 := by
  have hD := congrArg decodeMagnitudeLE hEq
  rw [decodeMagnitudeLE_natToFixedLE, decodeMagnitudeLE_natToFixedLE,
      Nat.mod_eq_of_lt h1, Nat.mod_eq_of_lt h2] at hD
  exact hD

private theorem uint64_shift_and_ff (n : UInt64) (s : Nat) (hs : s < 64) :
    ((n >>> UInt64.ofNat s) &&& 0xff).toUInt8 = UInt8.ofNat ((n.toNat / 2 ^ s) % 256) := by
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_toNat_eq
  change (((n >>> UInt64.ofNat s) &&& 0xff).toNat) % 256 = ((n.toNat / 2 ^ s) % 256) % 256
  have hAnd : ((n >>> UInt64.ofNat s) &&& 0xff).toNat = (n >>> UInt64.ofNat s).toNat % 256 := by
    have h1 : (0xff : UInt64).toNat = 2 ^ 8 - 1 := rfl
    change (n >>> UInt64.ofNat s).toNat &&& (0xff : UInt64).toNat = _
    rw [h1, Nat.and_two_pow_sub_one_eq_mod]
  rw [hAnd]
  have hMod : (n >>> UInt64.ofNat s).toNat % 256 % 256 = (n >>> UInt64.ofNat s).toNat % 256 :=
    Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
  rw [hMod, Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))]
  have hSh : (n >>> UInt64.ofNat s).toNat = n.toNat / 2 ^ s := by
    rw [UInt64.toNat_shiftRight]
    have hS : (UInt64.ofNat s).toNat % 64 = s := by
      have h1 : (UInt64.ofNat s).toNat = s := by
        change s % 2 ^ 64 = s; exact Nat.mod_eq_of_lt (by omega)
      rw [h1, Nat.mod_eq_of_lt hs]
    rw [hS, Nat.shiftRight_eq_div_pow]
  rw [hSh]

private theorem encodeUInt64LE_toList_eq_natToFixedLE (n : UInt64) :
    (encodeUInt64LE n).toList = natToFixedLE n.toNat 8 := by
  unfold encodeUInt64LE
  rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  have h0 : (n &&& 0xff).toUInt8 = UInt8.ofNat (n.toNat % 256) := by
    simpa using uint64_shift_and_ff n 0 (by decide)
  have h8 : ((n >>> 8) &&& 0xff).toUInt8 = UInt8.ofNat ((n.toNat / 256) % 256) := by
    simpa using uint64_shift_and_ff n 8 (by decide)
  have h16 : ((n >>> 16) &&& 0xff).toUInt8 = UInt8.ofNat ((n.toNat / 256 / 256) % 256) := by
    simpa [Nat.div_div_eq_div_mul] using uint64_shift_and_ff n 16 (by decide)
  have h24 : ((n >>> 24) &&& 0xff).toUInt8 = UInt8.ofNat ((n.toNat / 256 / 256 / 256) % 256) := by
    simpa [Nat.div_div_eq_div_mul] using uint64_shift_and_ff n 24 (by decide)
  have h32 : ((n >>> 32) &&& 0xff).toUInt8 = UInt8.ofNat ((n.toNat / 256 / 256 / 256 / 256) % 256) := by
    simpa [Nat.div_div_eq_div_mul] using uint64_shift_and_ff n 32 (by decide)
  have h40 : ((n >>> 40) &&& 0xff).toUInt8 = UInt8.ofNat ((n.toNat / 256 / 256 / 256 / 256 / 256) % 256) := by
    simpa [Nat.div_div_eq_div_mul] using uint64_shift_and_ff n 40 (by decide)
  have h48 : ((n >>> 48) &&& 0xff).toUInt8 = UInt8.ofNat ((n.toNat / 256 / 256 / 256 / 256 / 256 / 256) % 256) := by
    simpa [Nat.div_div_eq_div_mul] using uint64_shift_and_ff n 48 (by decide)
  have h56 : ((n >>> 56) &&& 0xff).toUInt8 = UInt8.ofNat ((n.toNat / 256 / 256 / 256 / 256 / 256 / 256 / 256) % 256) := by
    simpa [Nat.div_div_eq_div_mul] using uint64_shift_and_ff n 56 (by decide)
  simp only [natToFixedLE, h0, h8, h16, h24, h32, h40, h48, h56]

/-- **Wave 68 Injectivity Lemma 1 (`encodeUInt64LE_inj`):** 8-byte little-endian `UInt64` encoding is injective. -/
theorem encodeUInt64LE_inj (a b : UInt64) (h : encodeUInt64LE a = encodeUInt64LE b) : a = b := by
  have hL := congrArg ByteArray.toList h
  rw [encodeUInt64LE_toList_eq_natToFixedLE, encodeUInt64LE_toList_eq_natToFixedLE] at hL
  have hA : a.toNat < 256 ^ 8 := by
    have : (256 : Nat) ^ 8 = 2 ^ 64 := rfl; rw [this]; exact a.toBitVec.isLt
  have hB : b.toNat < 256 ^ 8 := by
    have : (256 : Nat) ^ 8 = 2 ^ 64 := rfl; rw [this]; exact b.toBitVec.isLt
  have hNat : a.toNat = b.toNat := natToFixedLE_inj a.toNat b.toNat 8 hA hB hL
  exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hNat)

private theorem uint8_ofNat_and_255 (m : Nat) :
    UInt8.ofNat m &&& (255 : UInt8) = UInt8.ofNat (m % 256) := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (m % 256) &&& 255 = (m % 256) % 256
  have hAnd : (m % 256) &&& (2 ^ 8 - 1) = (m % 256) % 256 := Nat.and_two_pow_sub_one_eq_mod (m % 256) 8
  exact hAnd

private theorem encodeVarInt_toList_eq (n : Nat) :
    (encodeVarInt n).toList =
      if n < 0xfd then [UInt8.ofNat (n % 256)]
      else if n ≤ 0xffff then 0xfd :: natToFixedLE n 2
      else if n ≤ 0xffffffff then 0xfe :: natToFixedLE n 4
      else 0xff :: natToFixedLE n 8 := by
  unfold encodeVarInt
  split
  · rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    have hE : n.toUInt8 = UInt8.ofNat (n % 256) := by
      apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change n % 256 = (n % 256) % 256; exact (Nat.mod_eq_of_lt (Nat.mod_lt n (by decide))).symm
    simp [hE]
  · split
    · rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
      simp [natToFixedLE, uint8_ofNat_and_255, Nat.shiftRight_eq_div_pow]
    · split
      · rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
        simp [natToFixedLE, uint8_ofNat_and_255, Nat.shiftRight_eq_div_pow, Nat.div_div_eq_div_mul]
      · rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
        simp [natToFixedLE, uint8_ofNat_and_255, Nat.shiftRight_eq_div_pow, Nat.div_div_eq_div_mul]

private theorem list_append_eq_of_length_eq {α : Type} {a1 a2 b1 b2 : List α}
    (hLen : a1.length = a2.length) (hApp : a1 ++ b1 = a2 ++ b2) : a1 = a2 ∧ b1 = b2 := by
  have h1 : a1 = a2 := by
    have := congrArg (List.take a1.length) hApp
    simpa [List.take_left, hLen] using this
  subst h1
  exact ⟨rfl, List.append_cancel_left hApp⟩

/-- **Wave 68 Injectivity Lemma 2 (`encodeVarInt_prefix_inj`):**
Bitcoin CompactSize VarInt encoding is prefix-free and injective on `[0, 2^64)`. -/
theorem encodeVarInt_prefix_inj
    (n1 n2 : Nat) (r1 r2 : ByteArray)
    (hLt1 : n1 < 2 ^ 64) (hLt2 : n2 < 2 ^ 64)
    (h : encodeVarInt n1 ++ r1 = encodeVarInt n2 ++ r2) :
    n1 = n2 ∧ r1 = r2 := by
  have hL := congrArg ByteArray.toList h
  rw [RunarVerification.Script.Parse.ByteArray.toList_append,
      RunarVerification.Script.Parse.ByteArray.toList_append,
      encodeVarInt_toList_eq, encodeVarInt_toList_eq] at hL
  by_cases h1a : n1 < 0xfd <;> by_cases h2a : n2 < 0xfd
  · simp only [h1a, h2a, ↓reduceIte, List.cons_append, List.nil_append, List.cons.injEq] at hL
    have hB := congrArg UInt8.toNat hL.1
    change (n1 % 256) % 256 = (n2 % 256) % 256 at hB
    rw [Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega),
        Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)] at hB
    exact ⟨hB, byteArray_eq_of_toList_eq_soc _ _ hL.2⟩
  · simp only [h1a, h2a, ↓reduceIte] at hL
    split at hL
    · simp only [List.cons_append, List.nil_append, List.cons.injEq] at hL
      have hB := congrArg UInt8.toNat hL.1; change (n1 % 256) % 256 = 253 at hB; omega
    · split at hL
      · simp only [List.cons_append, List.nil_append, List.cons.injEq] at hL
        have hB := congrArg UInt8.toNat hL.1; change (n1 % 256) % 256 = 254 at hB; omega
      · simp only [List.cons_append, List.nil_append, List.cons.injEq] at hL
        have hB := congrArg UInt8.toNat hL.1; change (n1 % 256) % 256 = 255 at hB; omega
  · simp only [h1a, h2a, ↓reduceIte] at hL
    split at hL
    · simp only [List.cons_append, List.nil_append, List.cons.injEq] at hL
      have hB := congrArg UInt8.toNat hL.1; change 253 = (n2 % 256) % 256 at hB; omega
    · split at hL
      · simp only [List.cons_append, List.nil_append, List.cons.injEq] at hL
        have hB := congrArg UInt8.toNat hL.1; change 254 = (n2 % 256) % 256 at hB; omega
      · simp only [List.cons_append, List.nil_append, List.cons.injEq] at hL
        have hB := congrArg UInt8.toNat hL.1; change 255 = (n2 % 256) % 256 at hB; omega
  · simp only [h1a, h2a, ↓reduceIte] at hL
    by_cases h1b : n1 ≤ 0xffff <;> by_cases h2b : n2 ≤ 0xffff
    · simp only [h1b, h2b, ↓reduceIte, List.cons_append, List.cons.injEq] at hL
      obtain ⟨hFix, hR⟩ := list_append_eq_of_length_eq (by simp [natToFixedLE_length]) hL.2
      exact ⟨natToFixedLE_inj n1 n2 2 (by omega) (by omega) hFix, byteArray_eq_of_toList_eq_soc _ _ hR⟩
    · simp only [h1b, h2b, ↓reduceIte] at hL
      split at hL <;> (simp only [List.cons_append, List.cons.injEq] at hL; cases hL.1)
    · simp only [h1b, h2b, ↓reduceIte] at hL
      split at hL <;> (simp only [List.cons_append, List.cons.injEq] at hL; cases hL.1)
    · simp only [h1b, h2b, ↓reduceIte] at hL
      by_cases h1c : n1 ≤ 0xffffffff <;> by_cases h2c : n2 ≤ 0xffffffff
      · simp only [h1c, h2c, ↓reduceIte, List.cons_append, List.cons.injEq] at hL
        obtain ⟨hFix, hR⟩ := list_append_eq_of_length_eq (by simp [natToFixedLE_length]) hL.2
        exact ⟨natToFixedLE_inj n1 n2 4 (by omega) (by omega) hFix, byteArray_eq_of_toList_eq_soc _ _ hR⟩
      · simp only [h1c, h2c, ↓reduceIte, List.cons_append, List.cons.injEq] at hL; cases hL.1
      · simp only [h1c, h2c, ↓reduceIte, List.cons_append, List.cons.injEq] at hL; cases hL.1
      · simp only [h1c, h2c, ↓reduceIte, List.cons_append, List.cons.injEq] at hL
        obtain ⟨hFix, hR⟩ := list_append_eq_of_length_eq (by simp [natToFixedLE_length]) hL.2
        exact ⟨natToFixedLE_inj n1 n2 8 (by omega) (by omega) hFix, byteArray_eq_of_toList_eq_soc _ _ hR⟩

/-- **Wave 68 Injectivity Lemma 3 (`serializeOutput_prefix_inj`):**
Serialized Bitcoin `TxOutput` (`LE8(satoshis) ++ varInt(len) ++ lockingScript`) is prefix-free and injective! -/
theorem serializeOutput_prefix_inj
    (o1 o2 : TxOutput) (r1 r2 : ByteArray)
    (hSz1 : o1.lockingScript.size < 2 ^ 64) (hSz2 : o2.lockingScript.size < 2 ^ 64)
    (h : serializeOutput o1 ++ r1 = serializeOutput o2 ++ r2) :
    o1 = o2 ∧ r1 = r2 := by
  unfold serializeOutput at h
  simp only [ByteArray.append_assoc] at h
  have hL := congrArg ByteArray.toList h
  have hL1 : (encodeUInt64LE o1.satoshis ++ (encodeVarInt o1.lockingScript.size ++ (o1.lockingScript ++ r1))).toList =
      (encodeUInt64LE o1.satoshis).toList ++ (encodeVarInt o1.lockingScript.size ++ (o1.lockingScript ++ r1)).toList :=
    RunarVerification.Script.Parse.ByteArray.toList_append _ _
  have hL2 : (encodeUInt64LE o2.satoshis ++ (encodeVarInt o2.lockingScript.size ++ (o2.lockingScript ++ r2))).toList =
      (encodeUInt64LE o2.satoshis).toList ++ (encodeVarInt o2.lockingScript.size ++ (o2.lockingScript ++ r2)).toList :=
    RunarVerification.Script.Parse.ByteArray.toList_append _ _
  rw [hL1, hL2] at hL
  have hLen8 : (encodeUInt64LE o1.satoshis).toList.length = (encodeUInt64LE o2.satoshis).toList.length := by
    rw [encodeUInt64LE_toList_eq_natToFixedLE, encodeUInt64LE_toList_eq_natToFixedLE,
        natToFixedLE_length, natToFixedLE_length]
  obtain ⟨hSatsL, hAfterSatsL⟩ := list_append_eq_of_length_eq hLen8 hL
  have hSats : o1.satoshis = o2.satoshis :=
    encodeUInt64LE_inj o1.satoshis o2.satoshis (byteArray_eq_of_toList_eq_soc _ _ hSatsL)
  have hAfterSats : encodeVarInt o1.lockingScript.size ++ (o1.lockingScript ++ r1) =
      encodeVarInt o2.lockingScript.size ++ (o2.lockingScript ++ r2) := by
    apply byteArray_eq_of_toList_eq_soc
    simpa [RunarVerification.Script.Parse.ByteArray.toList_append, List.append_assoc] using hAfterSatsL
  obtain ⟨hScrLen, hScrRest⟩ :=
    encodeVarInt_prefix_inj o1.lockingScript.size o2.lockingScript.size
      (o1.lockingScript ++ r1) (o2.lockingScript ++ r2) hSz1 hSz2 hAfterSats
  have hScrRestL := congrArg ByteArray.toList hScrRest
  rw [RunarVerification.Script.Parse.ByteArray.toList_append,
      RunarVerification.Script.Parse.ByteArray.toList_append] at hScrRestL
  have hLenScr : o1.lockingScript.toList.length = o2.lockingScript.toList.length := by
    simp only [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList, Array.length_toList]
    exact hScrLen
  obtain ⟨hScrL, hRemL⟩ := list_append_eq_of_length_eq hLenScr hScrRestL
  have hScr : o1.lockingScript = o2.lockingScript := byteArray_eq_of_toList_eq_soc _ _ hScrL
  cases o1; cases o2; simp only at hSats hScr; subst hSats; subst hScr
  exact ⟨rfl, byteArray_eq_of_toList_eq_soc _ _ hRemL⟩

/-- **Wave 68 Injectivity Lemma 4 (`serializeOutputs_inj`):**
Concatenated output serialization `serializeOutputs : List TxOutput → ByteArray` is globally injective! -/
theorem serializeOutputs_inj
    (os1 os2 : List TxOutput)
    (hSz1 : ∀ o ∈ os1, o.lockingScript.size < 2 ^ 64)
    (hSz2 : ∀ o ∈ os2, o.lockingScript.size < 2 ^ 64)
    (h : serializeOutputs os1 = serializeOutputs os2) :
    os1 = os2 := by
  induction os1 generalizing os2 with
  | nil =>
      cases os2 with
      | nil => rfl
      | cons o2 rest2 =>
          exfalso
          have hSz := congrArg ByteArray.size h
          simp only [serializeOutputs, serializeOutput, ByteArray.size_append] at hSz
          have hEmpty : ByteArray.empty.size = 0 := rfl
          have hU8 : (encodeUInt64LE o2.satoshis).size = 8 := rfl
          rw [hEmpty, hU8] at hSz; omega
  | cons o1 rest1 ih =>
      cases os2 with
      | nil =>
          exfalso
          have hSz := congrArg ByteArray.size h
          simp only [serializeOutputs, serializeOutput, ByteArray.size_append] at hSz
          have hEmpty : ByteArray.empty.size = 0 := rfl
          have hU8 : (encodeUInt64LE o1.satoshis).size = 8 := rfl
          rw [hEmpty, hU8] at hSz; omega
      | cons o2 rest2 =>
          simp only [serializeOutputs] at h
          obtain ⟨hHead, hTail⟩ := serializeOutput_prefix_inj o1 o2 (serializeOutputs rest1) (serializeOutputs rest2)
            (hSz1 o1 (by simp)) (hSz2 o2 (by simp)) h
          subst hHead
          exact congrArg (List.cons o1) (ih rest2
            (fun o ho => hSz1 o (by simp [ho])) (fun o ho => hSz2 o (by simp [ho])) hTail)

private theorem natToFixedLE_eq_absToBytesLE_pad (n k : Nat) (hLt : n < 256 ^ k) :
    natToFixedLE n k = absToBytesLE n ++ List.replicate (k - (absToBytesLE n).length) 0 := by
  induction k generalizing n with
  | zero =>
      have h0 : n = 0 := by simp at hLt; omega
      subst h0; simp [natToFixedLE, absToBytesLE]
  | succ k ih =>
      by_cases h0 : n = 0
      · subst h0
        have hAbs0 : absToBytesLE 0 = [] := by unfold absToBytesLE; simp
        rw [hAbs0]
        simp only [List.length_nil, Nat.sub_zero, List.nil_append, natToFixedLE, Nat.zero_mod, Nat.zero_div]
        have hR : natToFixedLE 0 k = List.replicate k 0 := by
          have := ih 0 (Nat.pow_pos (by decide : 0 < 256))
          simpa [hAbs0] using this
        rw [hR, List.replicate_succ]; rfl
      · have hDivLt : n / 256 < 256 ^ k := by
          rw [Nat.pow_succ, Nat.mul_comm] at hLt
          exact Nat.div_lt_of_lt_mul hLt
        conv => rhs; arg 1; unfold absToBytesLE
        simp only [h0, ↓reduceDIte]
        have hMod : n &&& 0xff = n % 256 := by
          change n &&& (2 ^ 8 - 1) = _; rw [Nat.and_two_pow_sub_one_eq_mod]
        have hSh : n >>> 8 = n / 256 := Nat.shiftRight_eq_div_pow n 8
        have hAbsLen : (absToBytesLE n).length = 1 + (absToBytesLE (n / 256)).length := by
          conv => lhs; arg 1; unfold absToBytesLE
          simp [h0, hSh]; omega
        rw [hAbsLen, hMod, hSh]
        simp only [natToFixedLE, List.cons_append]
        have hSub : k + 1 - (1 + (absToBytesLE (n / 256)).length) = k - (absToBytesLE (n / 256)).length := by omega
        rw [hSub, ih (n / 256) hDivLt]

private theorem absToBytesLE_length_le_of_lt (n k : Nat) (hLt : n < 256 ^ k) :
    (absToBytesLE n).length ≤ k := by
  have h := congrArg List.length (natToFixedLE_eq_absToBytesLE_pad n k hLt)
  rw [natToFixedLE_length, List.length_append] at h; omega

private theorem natToFixedLE_last_lt_128 (n k : Nat) (hk : 0 < k) (hLt : 2 * n < 256 ^ k) :
    ∀ last revBody, (natToFixedLE n k).reverse = last :: revBody → (last &&& 0x80) = 0 := by
  induction k generalizing n with
  | zero => omega
  | succ k ih =>
      intro last revBody hRev
      cases k with
      | zero =>
          simp only [natToFixedLE, List.reverse_cons, List.reverse_nil, List.nil_append, List.cons.injEq] at hRev
          obtain ⟨rfl, _⟩ := hRev
          have hN : n < 128 := by simp at hLt; omega
          have hMod : n % 256 = n := Nat.mod_eq_of_lt (by omega)
          rw [hMod]
          have hFin : ∀ x : Fin 128, (UInt8.ofNat x.val &&& 0x80) = 0 := by decide
          exact hFin ⟨n, hN⟩
      | succ k' =>
          change (UInt8.ofNat (n % 256) :: natToFixedLE (n / 256) (k' + 1)).reverse = last :: revBody at hRev
          rw [List.reverse_cons] at hRev
          cases hSub : (natToFixedLE (n / 256) (k' + 1)).reverse with
          | nil =>
              have := congrArg List.length hSub
              simp [natToFixedLE_length] at this
          | cons b' rb' =>
              rw [hSub, List.cons_append, List.cons.injEq] at hRev
              obtain ⟨rfl, _⟩ := hRev
              have hDivLt : 2 * (n / 256) < 256 ^ (k' + 1) := by
                rw [Nat.pow_succ, Nat.mul_comm] at hLt
                omega
              exact ih (n / 256) (Nat.succ_pos _) hDivLt b' rb' hSub

/-- **Wave 68 Exact `OP_NUM2BIN` Bridge (`num2binEncode?_nat_eq_natToFixedLE`):**
For ANY `n : Nat` and `k > 0` with `2 * n < 256 ^ k` (i.e., `n < 2^(8*k - 1)` so the sign bit fits),
`num2binEncode? (Int.ofNat n) k = some (ByteArray.mk (natToFixedLE n k).toArray)`! -/
theorem num2binEncode?_nat_eq_natToFixedLE (n k : Nat) (hk : 0 < k) (hLt : 2 * n < 256 ^ k) :
    num2binEncode? (Int.ofNat n) k = some (ByteArray.mk (natToFixedLE n k).toArray) := by
  have hLtFull : n < 256 ^ k := by omega
  by_cases h0 : n = 0
  · subst h0
    have hZ : natToFixedLE 0 k = List.replicate k 0 := by
      have := natToFixedLE_eq_absToBytesLE_pad 0 k hLtFull
      have hAbs0 : absToBytesLE 0 = [] := by unfold absToBytesLE; simp
      simpa [hAbs0] using this
    unfold num2binEncode? padToSize
    have h0I : Int.ofNat 0 = (0 : Int) := rfl
    rw [if_pos h0I, hZ]
    apply congrArg some
    apply byteArray_eq_of_toList_eq_soc
    rw [RunarVerification.Script.Parse.ByteArray.toList_append,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    have hEmpS : ByteArray.empty.size = 0 := rfl
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
    simp [hEmpS]
  · have hNeInt : (Int.ofNat n) ≠ 0 := by simp [Int.ofNat_eq_natCast, h0]
    have hNotNeg : ¬ ((Int.ofNat n) < 0) := by simp [Int.ofNat_eq_natCast]
    have hPad := natToFixedLE_eq_absToBytesLE_pad n k hLtFull
    have hAbsLe : (absToBytesLE n).length ≤ k := absToBytesLE_length_le_of_lt n k hLtFull
    cases hRev : (absToBytesLE n).reverse with
    | nil =>
        exfalso
        have hEmp : absToBytesLE n = [] := List.reverse_eq_nil_iff.mp hRev
        conv at hEmp => lhs; unfold absToBytesLE
        simp [h0] at hEmp
    | cons last revBody =>
        have hAbsEq : absToBytesLE n = revBody.reverse ++ [last] := by
          have := congrArg List.reverse hRev
          simpa using this
        have hAbsLen : (absToBytesLE n).length = revBody.length + 1 := by
          rw [hAbsEq]; simp
        by_cases hSign : (last &&& 0x80) ≠ 0
        · -- Sign bit on `last` is set ⇒ `absToBytesLE n` MUST be strictly shorter than `k`!
          have hStrictLt : (absToBytesLE n).length < k :=
            Classical.byContradiction fun hGe => by
              have hEqK : (absToBytesLE n).length = k := by omega
              have hFixEq : natToFixedLE n k = absToBytesLE n := by
                rw [hPad, hEqK, Nat.sub_self]; simp
              have hLast0 := natToFixedLE_last_lt_128 n k hk hLt last revBody (by rw [hFixEq, hRev])
              exact hSign hLast0
          unfold num2binEncode?
          rw [if_neg hNeInt]
          have hEnc : encodeMinimalLE (Int.ofNat n) = ByteArray.mk (revBody.reverse ++ [last, 0x00]).toArray := by
            unfold encodeMinimalLE
            rw [if_neg hNeInt]
            dsimp only
            change (match (absToBytesLE n).reverse with | [] => _ | last :: revBody => _) = _
            rw [hRev]; dsimp only
            rw [if_pos hSign, if_neg hNotNeg]
          dsimp only
          rw [hEnc]
          have hEncSz : (ByteArray.mk (revBody.reverse ++ [last, 0x00]).toArray).size = (absToBytesLE n).length + 1 := by
            simp [ByteArray.size, hAbsLen]
          have hNotGt : ¬ ((ByteArray.mk (revBody.reverse ++ [last, 0x00]).toArray).size > k) := by omega
          rw [if_neg hNotGt]
          have hEncRev : (ByteArray.mk (revBody.reverse ++ [last, 0x00]).toArray).toList.reverse =
              0x00 :: last :: revBody := by
            rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
            simp
          rw [hEncRev]
          dsimp only
          have hMask0 : ((0x00 : UInt8) &&& 0x7f) = 0x00 := rfl
          by_cases hPad0 : k - (ByteArray.mk (revBody.reverse ++ [last, 0x00]).toArray).size = 0
          · rw [if_pos hPad0, if_neg hNotNeg]
            apply congrArg some; apply byteArray_eq_of_toList_eq_soc
            rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
                RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList, hPad]
            have hDiff1 : k - (absToBytesLE n).length = 1 := by omega
            rw [hDiff1, hAbsEq, hMask0]; simp [List.append_assoc]
          · rw [if_neg hPad0, if_neg hNotNeg]
            apply congrArg some; apply byteArray_eq_of_toList_eq_soc
            rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
                RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList, hPad]
            have hDiff : k - (absToBytesLE n).length = 1 + (k - (ByteArray.mk (revBody.reverse ++ [last, 0x00]).toArray).size) := by omega
            have hRep : ∀ m : Nat, m > 0 → (List.replicate m (0 : UInt8)).dropLast ++ [0] = List.replicate m 0 := by
              intro m hm
              cases m with | zero => omega | succ m' =>
              have : List.replicate (m' + 1) (0 : UInt8) = List.replicate m' 0 ++ [0] := List.replicate_succ'
              rw [this, List.dropLast_append_of_ne_nil (by simp)]
              simp
            rw [hDiff, hAbsEq, hMask0]
            simp only [List.reverse_cons, List.append_assoc, List.cons_append, List.nil_append]
            rw [hRep _ (Nat.pos_of_ne_zero hPad0)]
            rw [Nat.add_comm 1, List.replicate_succ]
        · -- Sign bit on `last` is 0
          have hLast0 : (last &&& 0x80) = 0 := Classical.not_not.mp hSign
          have hMaskLast : (last &&& 0x7f) = last := by
            have hFin : ∀ x : Fin 256, (UInt8.ofNat x.val &&& 0x80) = 0 → (UInt8.ofNat x.val &&& 0x7f) = UInt8.ofNat x.val := by decide +kernel
            have hEq : UInt8.ofNat last.toNat = last := UInt8.ofNat_toNat
            rw [← hEq] at hLast0 ⊢
            exact hFin ⟨last.toNat, last.toBitVec.isLt⟩ hLast0
          unfold num2binEncode?
          rw [if_neg hNeInt]
          have hEnc : encodeMinimalLE (Int.ofNat n) = ByteArray.mk (absToBytesLE n).toArray := by
            unfold encodeMinimalLE
            rw [if_neg hNeInt]
            dsimp only
            change (match (absToBytesLE n).reverse with | [] => _ | last :: revBody => _) = _
            rw [hRev]; dsimp only
            rw [if_neg hSign, if_neg hNotNeg]
            rfl
          dsimp only
          rw [hEnc]
          have hEncSz : (ByteArray.mk (absToBytesLE n).toArray).size = (absToBytesLE n).length := by
            simp [ByteArray.size]
          have hNotGt : ¬ ((ByteArray.mk (absToBytesLE n).toArray).size > k) := by omega
          rw [if_neg hNotGt]
          have hEncRev : (ByteArray.mk (absToBytesLE n).toArray).toList.reverse = last :: revBody := by
            rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; exact hRev
          rw [hEncRev]
          dsimp only
          by_cases hPad0 : k - (ByteArray.mk (absToBytesLE n).toArray).size = 0
          · rw [if_pos hPad0, if_neg hNotNeg]
            apply congrArg some; apply byteArray_eq_of_toList_eq_soc
            rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
                RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList, hPad]
            have hDiff0 : k - (absToBytesLE n).length = 0 := by omega
            rw [hDiff0, hAbsEq, hMaskLast]; simp
          · rw [if_neg hPad0, if_neg hNotNeg]
            apply congrArg some; apply byteArray_eq_of_toList_eq_soc
            rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
                RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList, hPad]
            have hRep : ∀ m : Nat, m > 0 → (List.replicate m (0 : UInt8)).dropLast ++ [0] = List.replicate m 0 := by
              intro m hm
              cases m with | zero => omega | succ m' =>
              have : List.replicate (m' + 1) (0 : UInt8) = List.replicate m' 0 ++ [0] := List.replicate_succ'
              rw [this, List.dropLast_append_of_ne_nil (by simp)]
              simp
            have hPosPad : k - (ByteArray.mk (absToBytesLE n).toArray).size > 0 := Nat.pos_of_ne_zero hPad0
            rw [hMaskLast, hEncSz] at *
            rw [hAbsEq] at hPosPad ⊢
            simp only [List.append_assoc]
            rw [hRep _ hPosPad]

/-- Exact equivalence `num2binEncode? (Int.ofNat n.toNat) 8 = some (encodeUInt64LE n)` for `n < 2^63`. -/
theorem num2binEncode8_of_uint64 (n : UInt64) (hLt : n.toNat < 2 ^ 63) :
    num2binEncode? (Int.ofNat n.toNat) 8 = some (encodeUInt64LE n) := by
  rw [num2binEncode?_nat_eq_natToFixedLE n.toNat 8 (by decide) (by omega)]
  apply congrArg some
  apply byteArray_eq_of_toList_eq_soc
  rw [encodeUInt64LE_toList_eq_natToFixedLE,
      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]

private theorem byteArray_extract_mk_toList (xs : List UInt8) (k : Nat) (hk : k ≤ xs.length) :
    ((ByteArray.mk xs.toArray).extract 0 k).toList = xs.take k := by
  have hBA : (ByteArray.mk xs.toArray).extract 0 k = ByteArray.mk (xs.take k).toArray := by
    apply ByteArray.ext; apply Array.ext
    · change ((ByteArray.mk xs.toArray).extract 0 k).size = (xs.take k).length
      simp [ByteArray.size, hk]
    · intro i h1 h2
      have hLtK : i < k := by
        have hSz : (ByteArray.mk (xs.take k).toArray).data.size = k := by simp [hk]
        omega
      have hExt : ((ByteArray.mk xs.toArray).extract 0 k)[i]'h1 =
          (ByteArray.mk xs.toArray)[0 + i]'(by simp [ByteArray.size]; omega) := ByteArray.getElem_extract ..
      exact hExt.trans (by simp [List.getElem_take]; rfl)
  rw [hBA, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]

/-- Exact equivalence `encodeVarIntChecked n = .ok (encodeVarInt n)` for `n < 2^63`. -/
theorem encodeVarIntChecked_eq_encodeVarInt (n : Nat) (hLt : n < 2 ^ 63) :
    ANF.Eval.encodeVarIntChecked n = .ok (encodeVarInt n) := by
  unfold ANF.Eval.encodeVarIntChecked
  by_cases h1 : n < 253
  · rw [if_pos h1, num2binEncode?_nat_eq_natToFixedLE n 2 (by decide) (by omega)]
    apply congrArg Except.ok; apply byteArray_eq_of_toList_eq_soc
    rw [byteArray_extract_mk_toList _ 1 (by simp [natToFixedLE_length]), encodeVarInt_toList_eq]
    simp [h1, natToFixedLE]
  · rw [if_neg h1]
    by_cases h2 : n < 0x10000
    · rw [if_pos h2, num2binEncode?_nat_eq_natToFixedLE n 3 (by decide) (by omega)]
      apply congrArg Except.ok; apply byteArray_eq_of_toList_eq_soc
      rw [RunarVerification.Script.Parse.ByteArray.toList_append,
          RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
          byteArray_extract_mk_toList _ 2 (by simp [natToFixedLE_length]), encodeVarInt_toList_eq]
      have hNot1 : ¬ (n < 0xfd) := h1
      have hLe2 : n ≤ 0xffff := by omega
      simp [hNot1, hLe2, natToFixedLE]
    · rw [if_neg h2]
      by_cases h3 : n < 0x100000000
      · rw [if_pos h3, num2binEncode?_nat_eq_natToFixedLE n 5 (by decide) (by omega)]
        apply congrArg Except.ok; apply byteArray_eq_of_toList_eq_soc
        rw [RunarVerification.Script.Parse.ByteArray.toList_append,
            RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
            byteArray_extract_mk_toList _ 4 (by simp [natToFixedLE_length]), encodeVarInt_toList_eq]
        have hNot1 : ¬ (n < 0xfd) := h1
        have hNot2 : ¬ (n ≤ 0xffff) := by omega
        have hLe3 : n ≤ 0xffffffff := by omega
        simp [hNot1, hNot2, hLe3, natToFixedLE]
      · rw [if_neg h3, num2binEncode?_nat_eq_natToFixedLE n 9 (by decide) (by omega)]
        apply congrArg Except.ok; apply byteArray_eq_of_toList_eq_soc
        rw [RunarVerification.Script.Parse.ByteArray.toList_append,
            RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
            byteArray_extract_mk_toList _ 8 (by simp [natToFixedLE_length]), encodeVarInt_toList_eq]
        have hNot1 : ¬ (n < 0xfd) := h1
        have hNot2 : ¬ (n ≤ 0xffff) := by omega
        have hNot3 : ¬ (n ≤ 0xffffffff) := by omega
        simp [hNot1, hNot2, hNot3, natToFixedLE]

/-- **Wave 68 Exact Output Builder Bridge 1 (`computeStateOutputChecked_eq_serializeOutput`):**
Any succeeding `computeStateOutputChecked codePart stateBytes satoshis` (with `0 ≤ satoshis < 2^63`
and script size `< 2^63`) produces byte-for-byte identical output to `serializeOutput` with
`satoshis := UInt64.ofNat satoshis.toNat` and `lockingScript := codePart ++ #[0x6a] ++ stateBytes`! -/
theorem computeStateOutputChecked_eq_serializeOutput
    (codePart stateBytes outBytes : ByteArray) (satoshis : Int)
    (hNonNeg : 0 ≤ satoshis) (hLt : satoshis < (2 ^ 63 : Nat))
    (hScrLt : (codePart ++ ByteArray.mk #[0x6a] ++ stateBytes).size < 2 ^ 63)
    (hCso : ANF.Eval.computeStateOutputChecked codePart stateBytes satoshis = .ok outBytes) :
    outBytes = serializeOutput {
      satoshis := UInt64.ofNat satoshis.toNat
      lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stateBytes
    } := by
  have hToNatLt : satoshis.toNat < 2 ^ 63 := by omega
  have hU64ToNat : (UInt64.ofNat satoshis.toNat).toNat = satoshis.toNat := by
    change satoshis.toNat % 2 ^ 64 = satoshis.toNat; exact Nat.mod_eq_of_lt (by omega)
  have hSatInt : satoshis = Int.ofNat (UInt64.ofNat satoshis.toNat).toNat := by
    rw [hU64ToNat]; simp only [Int.ofNat_eq_natCast]; omega
  unfold ANF.Eval.computeStateOutputChecked at hCso
  simp only [↓reduceIte] at hCso
  rw [hSatInt, num2binEncode8_of_uint64 (UInt64.ofNat satoshis.toNat) (by omega)] at hCso
  simp only [Bind.bind, Except.bind] at hCso
  rw [encodeVarIntChecked_eq_encodeVarInt _ hScrLt] at hCso
  injection hCso with hEq
  exact hEq.symm

/-- **Wave 68 Exact Output Builder Bridge 2 (`buildChangeOutputChecked_eq_serializeOutput`):**
Any succeeding `buildChangeOutputChecked pkh amount` (with `pkh.size = 20` and `0 ≤ amount < 2^63`)
produces byte-for-byte identical output to `serializeOutput` with `satoshis := UInt64.ofNat amount.toNat`
and `lockingScript := P2PKH(pkh)`! -/
theorem buildChangeOutputChecked_eq_serializeOutput
    (pkh chgBytes : ByteArray) (amount : Int)
    (hPkh : pkh.size = 20) (hNonNeg : 0 ≤ amount) (hLt : amount < (2 ^ 63 : Nat))
    (hChg : ANF.Eval.buildChangeOutputChecked pkh amount = .ok chgBytes) :
    chgBytes = serializeOutput {
      satoshis := UInt64.ofNat amount.toNat
      lockingScript := p2pkhScriptOf pkh
    } := by
  have hToNatLt : amount.toNat < 2 ^ 63 := by omega
  have hU64ToNat : (UInt64.ofNat amount.toNat).toNat = amount.toNat := by
    change amount.toNat % 2 ^ 64 = amount.toNat; exact Nat.mod_eq_of_lt (by omega)
  have hAmtInt : amount = Int.ofNat (UInt64.ofNat amount.toNat).toNat := by
    rw [hU64ToNat]; simp only [Int.ofNat_eq_natCast]; omega
  unfold ANF.Eval.buildChangeOutputChecked at hChg
  rw [hAmtInt, num2binEncode8_of_uint64 (UInt64.ofNat amount.toNat) (by omega)] at hChg
  injection hChg with hEq
  rw [← hEq]
  unfold serializeOutput p2pkhScriptOf
  have hScrSz : (ByteArray.mk #[0x76, 0xa9, 0x14] ++ pkh ++ ByteArray.mk #[0x88, 0xac]).size = 25 := by
    simp [ByteArray.size_append, hPkh]; rfl
  rw [hScrSz]
  have hVi25 : encodeVarInt 25 = ByteArray.mk #[0x19] := by decide
  rw [hVi25]
  apply byteArray_eq_of_toList_eq_soc
  simp [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList, List.append_assoc]

private theorem decodeMagnitudeLE_append (a b : List UInt8) :
    decodeMagnitudeLE (a ++ b) = decodeMagnitudeLE a + 256 ^ a.length * decodeMagnitudeLE b := by
  induction a with
  | nil => simp [decodeMagnitudeLE]
  | cons x xs ih =>
      simp only [List.cons_append, decodeMagnitudeLE, ih, List.length_cons, Nat.pow_succ]
      have hMul : 256 * (decodeMagnitudeLE xs + 256 ^ xs.length * decodeMagnitudeLE b) =
          256 * decodeMagnitudeLE xs + (256 ^ xs.length * 256) * decodeMagnitudeLE b := by
        rw [Nat.mul_add, ← Nat.mul_assoc, Nat.mul_comm 256 (256 ^ xs.length)]
      omega

private theorem decodeMagnitudeLE_replicate_zero (k : Nat) :
    decodeMagnitudeLE (List.replicate k (0 : UInt8)) = 0 := by
  induction k with
  | zero => rfl
  | succ k ih => simp [List.replicate_succ, decodeMagnitudeLE, ih]

private theorem decodeMagnitudeLE_absToBytesLE (n : Nat) :
    decodeMagnitudeLE (absToBytesLE n) = n := by
  refine Nat.strongRecOn n fun m ih => ?_
  by_cases h0 : m = 0
  · subst h0; unfold absToBytesLE; simp [decodeMagnitudeLE]
  · conv => lhs; arg 1; unfold absToBytesLE
    simp only [h0, ↓reduceDIte, decodeMagnitudeLE]
    have hLt : m >>> 8 < m := by
      simpa [Nat.shiftRight_eq_div_pow] using Nat.div_lt_self (Nat.pos_of_ne_zero h0) (by decide : 1 < 2 ^ 8)
    rw [ih _ hLt]
    have hMod : (UInt8.ofNat (m &&& 0xff)).toNat = m % 256 := by
      have hAnd : m &&& 0xff = m % 256 := by
        change m &&& (2 ^ 8 - 1) = _; rw [Nat.and_two_pow_sub_one_eq_mod]
      rw [hAnd]
      show (m % 256) % 256 = m % 256; exact Nat.mod_eq_of_lt (Nat.mod_lt m (by decide))
    rw [hMod, Nat.shiftRight_eq_div_pow]
    omega

/-- **Wave 68 Exact `OP_BIN2NUM` ∘ `OP_NUM2BIN` Roundtrip (`decodeMinimalLE_num2binEncode?`):**
For ANY `n : Int` (positive, zero, or negative) and `target : Nat`, whenever `num2binEncode? n target = some bs`,
`bs.size = target` AND `decodeMinimalLE bs = n`! -/
theorem decodeMinimalLE_num2binEncode? (n : Int) (target : Nat) (bs : ByteArray)
    (h : num2binEncode? n target = some bs) :
    bs.size = target ∧ decodeMinimalLE bs = n := by
  unfold num2binEncode? at h
  by_cases h0 : n = 0
  · subst h0
    simp only [↓reduceIte, Option.some.injEq] at h; subst h
    have hToList : (padToSize ByteArray.empty target).toList = List.replicate target 0 := by
      unfold padToSize
      rw [RunarVerification.Script.Parse.ByteArray.toList_append,
          RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
          RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
      have hEmpS : ByteArray.empty.size = 0 := rfl
      simp [hEmpS]
    refine ⟨by simp [padToSize, ByteArray.size], ?_⟩
    unfold decodeMinimalLE
    rw [hToList]
    cases target with
    | zero => rfl
    | succ k =>
        have hRev : (List.replicate (k + 1) (0 : UInt8)).reverse = 0 :: List.replicate k 0 := by
          rw [List.reverse_replicate]; rfl
        dsimp only
        rw [hRev]
        have hTop0 : ((0 : UInt8) &&& 0x7f) = 0 := rfl
        dsimp only
        rw [List.reverse_replicate, hTop0, decodeMagnitudeLE_append, decodeMagnitudeLE_replicate_zero]
        simp [decodeMagnitudeLE]
  · rw [if_neg h0] at h
    dsimp only at h
    by_cases hGt : (encodeMinimalLE n).size > target
    · rw [if_pos hGt] at h; cases h
    · rw [if_neg hGt] at h
      have hLe : (encodeMinimalLE n).size ≤ target := Nat.le_of_not_lt hGt
      -- Extract the sign-magnitude structure of `encodeMinimalLE n`
      cases hAbsRev : (absToBytesLE n.natAbs).reverse with
      | nil =>
          exfalso
          have hEmp : absToBytesLE n.natAbs = [] := List.reverse_eq_nil_iff.mp hAbsRev
          have hNatNe : n.natAbs ≠ 0 := Int.natAbs_ne_zero.mpr h0
          conv at hEmp => lhs; unfold absToBytesLE
          simp [hNatNe] at hEmp
      | cons aLast aRevBody =>
          have hAbsEq : absToBytesLE n.natAbs = aRevBody.reverse ++ [aLast] := by
            have := congrArg List.reverse hAbsRev; simpa using this
          have hMag : decodeMagnitudeLE (aRevBody.reverse ++ [aLast]) = n.natAbs := by
            rw [← hAbsEq, decodeMagnitudeLE_absToBytesLE]
          -- Helper: sign-byte unmasking for any `b : UInt8` via finite `Fin 256` kernel decision
          have hMask80 : ∀ b : UInt8, ((b ||| 0x80) &&& 0x80) ≠ 0 := by
            intro b
            have hFin : ∀ x : Fin 256, ((UInt8.ofNat x.val ||| 0x80) &&& 0x80) ≠ 0 := by decide +kernel
            have hEq : UInt8.ofNat b.toNat = b := UInt8.ofNat_toNat
            rw [← hEq]; exact hFin ⟨b.toNat, b.toBitVec.isLt⟩
          have hStrip80 : ∀ b : UInt8, ((b &&& 0x7f) ||| 0x80) &&& 0x7f = b &&& 0x7f := by
            intro b
            have hFin : ∀ x : Fin 256, ((UInt8.ofNat x.val &&& 0x7f) ||| 0x80) &&& 0x7f = UInt8.ofNat x.val &&& 0x7f := by decide +kernel
            have hEq : UInt8.ofNat b.toNat = b := UInt8.ofNat_toNat
            rw [← hEq]; exact hFin ⟨b.toNat, b.toBitVec.isLt⟩
          have hFinish : ∀ (body : List UInt8) (stripped : UInt8),
              decodeMagnitudeLE (body ++ [stripped]) = n.natAbs →
              (stripped &&& 0x80) = 0 →
              (encodeMinimalLE n).toList.reverse =
                (if n < 0 then stripped ||| 0x80 else stripped) :: body.reverse →
              bs.size = target ∧ decodeMinimalLE bs = n := by
            intro body stripped hBMag hS0 hEncRev
            have hEncLen : (encodeMinimalLE n).size = body.length + 1 := by
              have h1 : (encodeMinimalLE n).toList.length = (encodeMinimalLE n).toList.reverse.length :=
                (List.length_reverse).symm
              rw [hEncRev] at h1
              simp only [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList, Array.length_toList,
                List.length_cons, List.length_reverse] at h1
              exact h1
            have hStripEq : ((if n < 0 then stripped ||| 0x80 else stripped) &&& 0x7f) = stripped := by
              have hId : (stripped &&& 0x7f) = stripped := by
                have hFin : ∀ x : Fin 256, (UInt8.ofNat x.val &&& 0x80) = 0 → (UInt8.ofNat x.val &&& 0x7f) = UInt8.ofNat x.val := by decide +kernel
                have hEq : UInt8.ofNat stripped.toNat = stripped := UInt8.ofNat_toNat
                rw [← hEq] at hS0 ⊢; exact hFin ⟨stripped.toNat, stripped.toBitVec.isLt⟩ hS0
              by_cases hNeg : n < 0
              · rw [if_pos hNeg, ← hId, hStrip80]
              · rw [if_neg hNeg, hId]
            rw [hEncRev] at h
            dsimp only at h
            rw [List.reverse_reverse, hStripEq] at h
            by_cases hPad0 : target - (encodeMinimalLE n).size = 0
            · rw [if_pos hPad0] at h
              by_cases hNeg : n < 0
              · rw [if_pos hNeg, Option.some.injEq] at h; subst h
                refine ⟨by simp [ByteArray.size]; omega, ?_⟩
                unfold decodeMinimalLE
                rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
                have hTL : (body ++ [stripped ||| 0x80]).toArray.toList = body ++ [stripped ||| 0x80] := rfl
                rw [hTL]
                simp only [List.reverse_append, List.reverse_cons,
                  List.reverse_nil, List.nil_append, List.cons_append, List.reverse_reverse]
                have hS : decide (((stripped ||| 0x80) &&& 0x80) ≠ 0) = true := decide_eq_true (hMask80 stripped)
                have hT : ((stripped ||| 0x80) &&& 0x7f) = stripped := by
                  have := hStripEq; rw [if_pos hNeg] at this; exact this
                rw [hT, hBMag, hS]; rw [if_pos rfl]; omega
              · rw [if_neg hNeg, Option.some.injEq] at h; subst h
                refine ⟨by simp [ByteArray.size]; omega, ?_⟩
                unfold decodeMinimalLE
                rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
                have hTL : (body ++ [stripped]).toArray.toList = body ++ [stripped] := rfl
                rw [hTL]
                simp only [List.reverse_append, List.reverse_cons,
                  List.reverse_nil, List.nil_append, List.cons_append, List.reverse_reverse]
                have hS : decide ((stripped &&& 0x80) ≠ 0) = false := decide_eq_false (by rw [hS0]; simp)
                have hT : (stripped &&& 0x7f) = stripped := by
                  have := hStripEq; rw [if_neg hNeg] at this; exact this
                rw [hT, hBMag, hS]; rw [if_neg Bool.false_ne_true]; omega
            · rw [if_neg hPad0] at h
              injection h with hEq; subst hEq
              have hPadPos : 0 < target - (encodeMinimalLE n).size := Nat.pos_of_ne_zero hPad0
              have hDropLen : (List.replicate (target - (encodeMinimalLE n).size) (0 : UInt8)).dropLast.length =
                  target - (encodeMinimalLE n).size - 1 := by simp
              refine ⟨by
                change (body ++ [stripped] ++ (List.replicate (target - (encodeMinimalLE n).size) 0).dropLast ++
                  [if n < 0 then 0x80 else 0x00]).toArray.size = target
                rw [List.size_toArray]
                simp only [List.length_append, List.length_cons, List.length_nil, hDropLen]
                omega, ?_⟩
              unfold decodeMinimalLE
              rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
              have hTL : (body ++ [stripped] ++ (List.replicate (target - (encodeMinimalLE n).size) 0).dropLast ++
                  [if n < 0 then 0x80 else 0x00]).toArray.toList =
                  body ++ [stripped] ++ (List.replicate (target - (encodeMinimalLE n).size) 0).dropLast ++
                  [if n < 0 then 0x80 else 0x00] := rfl
              rw [hTL]
              simp only [List.reverse_append, List.reverse_cons,
                List.reverse_nil, List.nil_append, List.cons_append, List.reverse_reverse]
              have hDropRep : (List.replicate (target - (encodeMinimalLE n).size) (0 : UInt8)).dropLast =
                  List.replicate (target - (encodeMinimalLE n).size - 1) 0 := by
                cases hP : target - (encodeMinimalLE n).size with
                | zero => omega
                | succ m' =>
                    have : List.replicate (m' + 1) (0 : UInt8) = List.replicate m' 0 ++ [0] := List.replicate_succ'
                    rw [this, List.dropLast_append_of_ne_nil (by simp)]; simp
              by_cases hNeg : n < 0
              · rw [if_pos hNeg]
                have hS : decide (((0x80 : UInt8) &&& 0x80) ≠ 0) = true := by decide
                have hT : ((0x80 : UInt8) &&& 0x7f) = 0 := rfl
                rw [hT, hDropRep, decodeMagnitudeLE_append, decodeMagnitudeLE_append, hBMag,
                    decodeMagnitudeLE_replicate_zero, hS]
                simp [decodeMagnitudeLE]; omega
              · rw [if_neg hNeg]
                have hS : decide (((0x00 : UInt8) &&& 0x80) ≠ 0) = false := by decide
                have hT : ((0x00 : UInt8) &&& 0x7f) = 0 := rfl
                rw [hT, hDropRep, decodeMagnitudeLE_append, decodeMagnitudeLE_append, hBMag,
                    decodeMagnitudeLE_replicate_zero, hS]
                simp [decodeMagnitudeLE]; omega
          -- Dispatch on whether `aLast &&& 0x80 ≠ 0`
          by_cases hSign : (aLast &&& 0x80) ≠ 0
          · apply hFinish (aRevBody.reverse ++ [aLast]) 0x00
            · rw [decodeMagnitudeLE_append, hMag]; simp [decodeMagnitudeLE]
            · rfl
            · unfold encodeMinimalLE
              rw [if_neg h0]
              dsimp only
              rw [hAbsRev]; dsimp only
              rw [if_pos hSign]
              rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
              by_cases hNeg : n < 0 <;> simp [hNeg, List.reverse_append]
          · have hAL0 : (aLast &&& 0x80) = 0 := Classical.not_not.mp hSign
            apply hFinish aRevBody.reverse aLast hMag hAL0
            unfold encodeMinimalLE
            rw [if_neg h0]
            dsimp only
            rw [hAbsRev]; dsimp only
            rw [if_neg hSign]
            by_cases hNeg : n < 0
            · rw [if_pos hNeg, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
              simp [hNeg, List.reverse_append]
            · rw [if_neg hNeg, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
              simp [hNeg, hAbsEq, List.reverse_append]

private theorem serializeAddOutputValsChecked_acc (vs : List Value) (ps : List ANFProperty)
    (acc1 acc2 res : ByteArray)
    (h : ANF.Eval.serializeAddOutputValsChecked vs ps (acc1 ++ acc2) = .ok res) :
    ∃ tail, ANF.Eval.serializeAddOutputValsChecked vs ps acc2 = .ok tail ∧ res = acc1 ++ tail := by
  induction vs generalizing ps acc1 acc2 with
  | nil =>
      simp only [ANF.Eval.serializeAddOutputValsChecked, Except.ok.injEq] at h
      exact ⟨acc2, rfl, h.symm⟩
  | cons v vs ih =>
      cases ps with
      | nil =>
          simp only [ANF.Eval.serializeAddOutputValsChecked, Except.ok.injEq] at h
          exact ⟨acc2, rfl, h.symm⟩
      | cons p ps =>
          simp only [ANF.Eval.serializeAddOutputValsChecked, Bind.bind, Except.bind] at h
          cases hF : ANF.Eval.serializeStateFieldChecked p v with
          | error _ => rw [hF] at h; cases h
          | ok enc =>
              rw [hF] at h; dsimp only at h
              rw [ByteArray.append_assoc] at h
              obtain ⟨tail, hTail, hEq⟩ := ih ps acc1 (acc2 ++ enc) h
              exact ⟨tail, by simp [ANF.Eval.serializeAddOutputValsChecked, hF, Bind.bind, Except.bind, hTail], hEq⟩

private theorem byteArray_empty_append_soc (x : ByteArray) : ByteArray.empty ++ x = x := by
  apply byteArray_eq_of_toList_eq_soc
  rw [RunarVerification.Script.Parse.ByteArray.toList_append]
  have hE : ByteArray.empty.toList = [] := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  rw [hE]; rfl

private theorem byteArray_append_empty_soc (x : ByteArray) : x ++ ByteArray.empty = x := by
  apply byteArray_eq_of_toList_eq_soc
  rw [RunarVerification.Script.Parse.ByteArray.toList_append]
  have hE : ByteArray.empty.toList = [] := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  rw [hE, List.append_nil]

private theorem p2pkhScriptOf_size_25 (pkh : ByteArray) (h : pkh.size = 20) :
    (p2pkhScriptOf pkh).size = 25 := by
  unfold p2pkhScriptOf
  simp only [ByteArray.size_append, h]
  rfl

private theorem byteArray_extract_append_left (a b : ByteArray) :
    (a ++ b).extract 0 a.size = a := by
  apply ByteArray.ext; apply Array.ext
  · change ((a ++ b).extract 0 a.size).size = a.size
    simp [ByteArray.size_append]
  · intro i h1 h2
    have h2' : i < a.size := h2
    have hLt : 0 + i < (a ++ b).size := by rw [ByteArray.size_append]; omega
    have hExt : ((a ++ b).extract 0 a.size)[i]'h1 = (a ++ b)[0 + i]'hLt := ByteArray.getElem_extract ..
    have hApp : (a ++ b)[0 + i]'hLt = a[i]'h2' := by
      simp only [Nat.zero_add]; exact ByteArray.getElem_append_left h2'
    exact hExt.trans hApp

private theorem byteArray_extract_append_middle (a m b : ByteArray) :
    (a ++ m ++ b).extract a.size (a.size + m.size) = m := by
  apply ByteArray.ext; apply Array.ext
  · change ((a ++ m ++ b).extract a.size (a.size + m.size)).size = m.size
    rw [ByteArray.size_extract, ByteArray.size_append, ByteArray.size_append]; omega
  · intro i h1 h2
    have h2' : i < m.size := h2
    have hLt1 : a.size + i < (a ++ m).size := by rw [ByteArray.size_append]; omega
    have hLt2 : a.size + i < (a ++ m ++ b).size := by rw [ByteArray.size_append]; omega
    have hExt : ((a ++ m ++ b).extract a.size (a.size + m.size))[i]'h1 =
        (a ++ m ++ b)[a.size + i]'hLt2 := ByteArray.getElem_extract ..
    have hS1 : (a ++ m ++ b)[a.size + i]'hLt2 = (a ++ m)[a.size + i]'hLt1 :=
      ByteArray.getElem_append_left hLt1
    have hS2 : (a ++ m)[a.size + i]'hLt1 = m[i]'h2' := by
      rw [ByteArray.getElem_append_right (Nat.le_add_right _ _)]
      congr 1; omega
    exact hExt.trans (hS1.trans hS2)

private theorem byteArray_extract_append_right (a b : ByteArray) :
    (a ++ b).extract a.size (a ++ b).size = b := by
  apply ByteArray.ext; apply Array.ext
  · change ((a ++ b).extract a.size (a ++ b).size).size = b.size
    simp [ByteArray.size_append]
  · intro i h1 h2
    have h2' : i < b.size := h2
    have hLt : a.size + i < (a ++ b).size := by rw [ByteArray.size_append]; omega
    have hExt : ((a ++ b).extract a.size (a ++ b).size)[i]'h1 = (a ++ b)[a.size + i]'hLt := ByteArray.getElem_extract ..
    have hApp : (a ++ b)[a.size + i]'hLt = b[i]'h2' := by
      rw [ByteArray.getElem_append_right (Nat.le_add_right _ _)]
      congr 1; omega
    exact hExt.trans hApp

/-- Predicate characterizing fixed-width state fields (`bigint`/`pubKey`/`addr`/`sha256`/etc.)
with matching canonical `Value`s (`vBigint` for numeric, `vBytes` for fixed-width bytes). -/
def FixedStateFieldMatch (p : ANFProperty) (v : Value) : Prop :=
  (ANF.Eval.statePropNeedsWidthCheck p.type = true ∧ ∃ bs, v = .vBytes bs) ∨
  (ANF.Eval.statePropNeedsWidthCheck p.type = false ∧ ANF.Eval.statePropIsNumeric p.type = true ∧
    ∃ i, v = .vBigint i)

/-- **Wave 68 Exact State Roundtrip (`splitFixedStateFields_roundtrip_serializeAddOutputValsChecked`):**
For ANY fixed-width mutable property list `ps` and matching values `vs` (covering `Auction`,
`SimpleNFT`, and `FungibleToken`), decoding the bytes produced by `serializeAddOutputValsChecked`
via `splitFixedStateFields` recovers the exact `(p.name, v)` pairs! -/
theorem splitFixedStateFields_roundtrip_serializeAddOutputValsChecked
    (ps : List ANFProperty) (vs : List Value) (stateBytes : ByteArray)
    (hLen : vs.length = ps.length)
    (hMatch : ∀ i (hi : i < ps.length), FixedStateFieldMatch (ps[i]'hi) (vs[i]'(hLen ▸ hi)))
    (hSer : ANF.Eval.serializeAddOutputValsChecked vs ps ByteArray.empty = .ok stateBytes) :
    ANF.Eval.splitFixedStateFields ps stateBytes = .ok (ps.zip vs |>.map fun (p, v) => (p.name, v)) := by
  induction ps generalizing vs stateBytes with
  | nil =>
      cases vs with
      | nil => simp [ANF.Eval.splitFixedStateFields]
      | cons _ _ => simp at hLen
  | cons p ps ih =>
      cases vs with
      | nil => simp at hLen
      | cons v vs =>
          have hLen' : vs.length = ps.length := by simpa using hLen
          have hM0 : FixedStateFieldMatch p v := hMatch 0 (Nat.zero_lt_succ _)
          have hMRest : ∀ i (hi : i < ps.length), FixedStateFieldMatch (ps[i]'hi) (vs[i]'(hLen' ▸ hi)) :=
            fun i hi => hMatch (i + 1) (Nat.succ_lt_succ hi)
          simp only [ANF.Eval.serializeAddOutputValsChecked, Bind.bind, Except.bind] at hSer
          cases hF : ANF.Eval.serializeStateFieldChecked p v with
          | error _ => rw [hF] at hSer; cases hSer
          | ok enc =>
              rw [hF] at hSer
              dsimp only at hSer
              rw [byteArray_empty_append_soc] at hSer
              have hEncApp : enc = enc ++ ByteArray.empty := (byteArray_append_empty_soc enc).symm
              rw [hEncApp] at hSer
              obtain ⟨tail, hTail, hStEq⟩ := serializeAddOutputValsChecked_acc vs ps enc ByteArray.empty stateBytes hSer
              -- Extract field size & decoding from `hF` and `hM0`
              have hFieldDec : enc.size = ANF.Eval.statePropFixedSize p.type ∧
                  (if ANF.Eval.statePropIsNumeric p.type then Value.vBigint (decodeMinimalLE enc) else Value.vBytes enc) = v := by
                rcases hM0 with ⟨hW, bs, rfl⟩ | ⟨hNW, hNum, i, rfl⟩
                · unfold ANF.Eval.serializeStateFieldChecked at hF
                  simp only [hW, ↓reduceIte, ANF.Eval.valueAsBytesNum?] at hF
                  split at hF
                  · cases hF
                  · rename_i hSzEq
                    injection hF with hE; subst hE
                    have hNotNum : ANF.Eval.statePropIsNumeric p.type = false := by
                      cases hT : p.type <;> simp [hT, ANF.Eval.statePropNeedsWidthCheck, ANF.Eval.statePropIsNumeric] at hW ⊢
                    exact ⟨Classical.not_not.mp hSzEq, by simp [hNotNum]⟩
                · unfold ANF.Eval.serializeStateFieldChecked at hF
                  simp only [hNW, Bool.false_eq_true, ↓reduceIte, hNum, ANF.Eval.valueAsNum?] at hF
                  cases hN2b : num2binEncode? i (ANF.Eval.statePropFixedSize p.type) with
                  | none => rw [hN2b] at hF; cases hF
                  | some b =>
                      rw [hN2b] at hF; injection hF with hE; subst hE
                      obtain ⟨hSz, hDec⟩ := decodeMinimalLE_num2binEncode? i _ b hN2b
                      exact ⟨hSz, by simp [hNum, hDec]⟩
              cases ps with
              | nil =>
                  cases vs with
                  | nil =>
                      simp only [ANF.Eval.serializeAddOutputValsChecked, Except.ok.injEq] at hTail
                      subst hTail
                      have hSt : stateBytes = enc := hStEq.trans hEncApp.symm
                      rw [hSt]
                      simp [ANF.Eval.splitFixedStateFields, hFieldDec.2]
                  | cons _ _ => simp at hLen'
              | cons p2 ps' =>
                  rw [hStEq]
                  unfold ANF.Eval.splitFixedStateFields
                  have hGe : ¬ ((enc ++ tail).size < ANF.Eval.statePropFixedSize p.type) := by
                    rw [ByteArray.size_append, hFieldDec.1]; omega
                  rw [if_neg hGe]
                  have hL : (enc ++ tail).extract 0 (ANF.Eval.statePropFixedSize p.type) = enc := by
                    rw [← hFieldDec.1]; exact byteArray_extract_append_left enc tail
                  have hR : (enc ++ tail).extract (ANF.Eval.statePropFixedSize p.type) (enc ++ tail).size = tail := by
                    rw [← hFieldDec.1]; exact byteArray_extract_append_right enc tail
                  rw [hL, hR]; dsimp only
                  rw [hFieldDec.2, ih vs tail hLen' hMRest hTail]
                  rfl

/-! ## Part 9 (Wave 68): Explicit `tx.outputs[i].satoshis`, `lockingScript` & Decoded State Exports -/

/-- **Wave 68 Shipped Output Export 1 (`Auction.bid`, `SIGHASH_SINGLE | FORKID = 0x43`):**
From `ShippedAuctionBidSpec` + a `SpendingTx` (`0x43`) + `Hash256CollisionFreeAt`, recovers
the EXACT satoshi amount (`out.satoshis.toNat = newAmount.toNat`), N-027 pot growth on
`out.satoshis`, exact `out.lockingScript = codePart ++ #[0x6a] ++ stateBytes`, AND exact
decoded successor state `(highestBidder := bidder, highestBid := bidAmount)`! -/
theorem shippedAuction_bid_txOutput_exact
    (auctioneer codePart sig bidder : ByteArray) (deadline bidAmount newAmount : Int)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (out : TxOutput) (ctx : TxContext)
    (txCtx : ByteArray := ByteArray.empty)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOut : tx.outputs[inputIdx]? = some out)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x43 = some ctx)
    (hSpec : ShippedAuctionBidSpec (shippedAuctionContract auctioneer deadline).properties
      codePart (TxContext.buildPreimage ctx) sig bidder bidAmount newAmount txCtx)
    (hAmtNonNeg : 0 ≤ newAmount) (hAmtLt : newAmount < (2 ^ 63 : Nat))
    (hBidNonNeg : 0 ≤ bidAmount) (hPrevLt : inp.prevSatoshis.toNat < 2 ^ 63)
    (hOutScrLt : out.lockingScript.size < 2 ^ 64)
    (hCodeLt : codePart.size + 42 < 2 ^ 63)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutput out)) :
    out.satoshis.toNat = newAmount.toNat ∧
    out.satoshis.toNat ≥ inp.prevSatoshis.toNat + bidAmount.toNat ∧
    ∃ (oldBidder : ByteArray) (oldBid : Int) (stateBytes : ByteArray),
      deserializeStateChecked (shippedAuctionContract auctioneer deadline).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("highestBidder", .vBytes oldBidder), ("highestBid", .vBigint oldBid)] ∧
      bidAmount > oldBid ∧
      out.lockingScript = codePart ++ ByteArray.mk #[0x6a] ++ stateBytes ∧
      ANF.Eval.splitFixedStateFields
        ((shippedAuctionContract auctioneer deadline).properties.filter (fun p => !p.readonly))
        stateBytes = .ok [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] := by
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x43 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_single tx inputIdx scriptCode inp out ctx hInp hOut hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  obtain ⟨_, _, _, _, hPot, _, oldBidder, oldBid, stateBytes, outBytes, hDec, hGt, hSerProps, hCso, hDigest⟩ := hSpec
  rw [hExt, hOutHash] at hDigest
  -- Convert `serializeStatePropsChecked` to `serializeAddOutputValsChecked`
  have hSerAdd : ANF.Eval.serializeAddOutputValsChecked [.vBytes bidder, .vBigint bidAmount]
      ((shippedAuctionContract auctioneer deadline).properties.filter (fun p => !p.readonly))
      ByteArray.empty = .ok stateBytes := by
    simpa [shippedAuctionContract, ANF.Eval.serializeStatePropsChecked, ANF.Eval.serializeStatePropsChecked.go,
      ANF.Eval.State.lookupProp, ANF.Eval.serializeAddOutputValsChecked, String.reduceBEq, beq_self_eq_true] using hSerProps
  have hStSz : stateBytes.size = 41 := by
    have hFilt : ((shippedAuctionContract auctioneer deadline).properties.filter (fun p => !p.readonly)) =
        [{ name := "highestBidder", type := .pubKey, readonly := false },
         { name := "highestBid", type := .bigint, readonly := false }] := rfl
    rw [hFilt] at hSerAdd
    simp only [ANF.Eval.serializeAddOutputValsChecked, Bind.bind, Except.bind,
      ANF.Eval.serializeStateFieldChecked, ANF.Eval.statePropNeedsWidthCheck, ANF.Eval.statePropIsNumeric,
      ANF.Eval.statePropFixedSize, ANF.Eval.valueAsBytesNum?, ANF.Eval.valueAsNum?, ↓reduceIte] at hSerAdd
    split at hSerAdd
    · cases hSerAdd
    · rename_i hB33
      split at hB33
      · cases hB33
      · rename_i hSzB
        injection hB33 with hVEq; subst hVEq
        cases hN2b : num2binEncode? bidAmount 8 with
        | none => rw [hN2b] at hSerAdd; cases hSerAdd
        | some b8 =>
            rw [hN2b] at hSerAdd; injection hSerAdd with hEq; subst hEq
            have hB8Sz := (decodeMinimalLE_num2binEncode? bidAmount 8 b8 hN2b).1
            simp [ByteArray.size_append, Classical.not_not.mp hSzB, hB8Sz]
  have hScrLt : (codePart ++ ByteArray.mk #[0x6a] ++ stateBytes).size < 2 ^ 63 := by
    simp only [ByteArray.size_append, hStSz]; change codePart.size + 1 + 41 < 2 ^ 63; omega
  have hOutEqBytes : outBytes = serializeOutput (TxOutput.mk (UInt64.ofNat newAmount.toNat)
      (codePart ++ ByteArray.mk #[0x6a] ++ stateBytes)) :=
    computeStateOutputChecked_eq_serializeOutput codePart stateBytes outBytes newAmount hAmtNonNeg hAmtLt hScrLt hCso
  have hBytesEq : outBytes = serializeOutput out := hCF outBytes hDigest
  rw [hOutEqBytes] at hBytesEq
  have hOutStruct : TxOutput.mk (UInt64.ofNat newAmount.toNat)
      (codePart ++ ByteArray.mk #[0x6a] ++ stateBytes) = out := by
    have hApp : serializeOutput (TxOutput.mk (UInt64.ofNat newAmount.toNat)
        (codePart ++ ByteArray.mk #[0x6a] ++ stateBytes)) ++ ByteArray.empty =
        serializeOutput out ++ ByteArray.empty := by rw [hBytesEq]
    exact (serializeOutput_prefix_inj _ out ByteArray.empty ByteArray.empty (by dsimp only; omega) hOutScrLt hApp).1
  have hSatsEq : out.satoshis.toNat = newAmount.toNat := by
    rw [← hOutStruct]
    change newAmount.toNat % 2 ^ 64 = newAmount.toNat; exact Nat.mod_eq_of_lt (by omega)
  -- Extract input amount = `inp.prevSatoshis` from `TxContext.buildPreimage ctx`
  have hAmtSlice : (TxContext.buildPreimage ctx).extract
      ((TxContext.buildPreimage ctx).size - 52) ((TxContext.buildPreimage ctx).size - 44) =
      encodeUInt64LE inp.prevSatoshis := by
    have hCtxAmt : ctx.amount = inp.prevSatoshis := by
      unfold txContextOfSpendingTx at hCtx; rw [hInp] at hCtx
      injection hCtx with hC; rw [← hC]
    have hV : (TxContext.buildPreimage ctx).extract
        ((TxContext.buildPreimage ctx).size - 52) ((TxContext.buildPreimage ctx).size - 44) =
        encodeUInt64LE ctx.amount := by
      unfold ValidTxContext validTxContextBool at hValid
      simp only [Bool.and_eq_true, beq_iff_eq] at hValid
      let pfx := encodeUInt32LE ctx.version ++ ctx.hashPrevouts ++ ctx.hashSequence ++
        ctx.outpoint ++ encodeVarInt ctx.scriptCode.size ++ ctx.scriptCode
      let sfx := encodeUInt32LE ctx.sequence ++ ctx.hashOutputs ++
        encodeUInt32LE ctx.locktime ++ encodeUInt32LE ctx.sigHashType
      have hSfxSz : sfx.size = 44 := by
        simp only [sfx, ByteArray.size_append, encodeUInt32LE, hValid.2]; rfl
      have hAmtSz : (encodeUInt64LE ctx.amount).size = 8 := rfl
      have hPreEq : TxContext.buildPreimage ctx = pfx ++ encodeUInt64LE ctx.amount ++ sfx := by
        unfold TxContext.buildPreimage; simp only [pfx, sfx, ByteArray.append_assoc]
      rw [hPreEq]
      have hTot : (pfx ++ encodeUInt64LE ctx.amount ++ sfx).size = pfx.size + 8 + 44 := by
        simp only [ByteArray.size_append, hAmtSz, hSfxSz]
      have hLo : (pfx ++ encodeUInt64LE ctx.amount ++ sfx).size - 52 = pfx.size := by omega
      have hHi : (pfx ++ encodeUInt64LE ctx.amount ++ sfx).size - 44 = pfx.size + (encodeUInt64LE ctx.amount).size := by
        rw [hTot, hAmtSz]; omega
      rw [hLo, hHi]
      exact byteArray_extract_append_middle pfx (encodeUInt64LE ctx.amount) sfx
    rw [hV, hCtxAmt]
  have hDecAmt : decodeMinimalLE (encodeUInt64LE inp.prevSatoshis) = Int.ofNat inp.prevSatoshis.toNat :=
    (decodeMinimalLE_num2binEncode? _ 8 _ (num2binEncode8_of_uint64 inp.prevSatoshis hPrevLt)).2
  rw [hAmtSlice, hDecAmt] at hPot
  have hPotNat : out.satoshis.toNat ≥ inp.prevSatoshis.toNat + bidAmount.toNat := by
    rw [hSatsEq]; simp only [Int.ofNat_eq_natCast] at hPot; omega
  have hStateDec : ANF.Eval.splitFixedStateFields
      ((shippedAuctionContract auctioneer deadline).properties.filter (fun p => !p.readonly))
      stateBytes = .ok [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] := by
    have hM : ∀ i (hi : i < ((shippedAuctionContract auctioneer deadline).properties.filter (fun p => !p.readonly)).length),
        FixedStateFieldMatch (((shippedAuctionContract auctioneer deadline).properties.filter (fun p => !p.readonly))[i]'hi)
          ([Value.vBytes bidder, Value.vBigint bidAmount][i]'(by simpa [shippedAuctionContract] using hi)) := by
      intro i hi
      rcases i with _ | (_ | k)
      · exact Or.inl ⟨rfl, bidder, rfl⟩
      · exact Or.inr ⟨rfl, rfl, bidAmount, rfl⟩
      · simp [shippedAuctionContract] at hi; omega
    simpa [shippedAuctionContract] using
      splitFixedStateFields_roundtrip_serializeAddOutputValsChecked
        ((shippedAuctionContract auctioneer deadline).properties.filter (fun p => !p.readonly))
        [.vBytes bidder, .vBigint bidAmount] stateBytes rfl hM hSerAdd
  exact ⟨hSatsEq, hPotNat, oldBidder, oldBid, stateBytes, hDec, hGt, by rw [← hOutStruct], hStateDec⟩

/-- **Wave 68 Shipped Output Export 2 (`SimpleNFT.transfer`, `SIGHASH_ALL | FORKID = 0x41`):**
Exports the EXACT `tx.outputs` list (`[nftOut]` or `[nftOut, chgOut]`), exact `satoshis`,
exact `lockingScript`, exact decoded successor owner, and exact P2PKH change output! -/
theorem shippedSimpleNft_transfer_txOutputs_exact
    (tokenId metadata codePart sig newOwner changePkh : ByteArray)
    (outputSatoshis changeAmount : Int)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (txCtx : ByteArray := ByteArray.empty)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hSpec : ShippedNftTransferSpec (shippedSimpleNftContract tokenId metadata).properties
      codePart (TxContext.buildPreimage ctx) sig newOwner changePkh outputSatoshis changeAmount txCtx)
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 34 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    ∃ (oldOwner stateBytes : ByteArray),
      deserializeStateChecked (shippedSimpleNftContract tokenId metadata).properties true codePart
        (TxContext.buildPreimage ctx) = .ok [("owner", .vBytes oldOwner)] ∧
      ANF.Eval.splitFixedStateFields
        ((shippedSimpleNftContract tokenId metadata).properties.filter (fun p => !p.readonly))
        stateBytes = .ok [("owner", .vBytes newOwner)] ∧
      let nftOut : TxOutput := {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stateBytes
      }
      if changeAmount > 0 then
        tx.outputs = [nftOut, { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }]
      else
        tx.outputs = [nftOut] := by
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x41 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  obtain ⟨_, _, _, hSatsGe, oldOwner, stateBytes, outBytes, chgBytes, hDec, _, hSer, hCso, hChgSpec, hDigest⟩ := hSpec
  rw [hExt, hOutHash] at hDigest
  have hStSz : stateBytes.size = 33 := by
    have hFilt : ((shippedSimpleNftContract tokenId metadata).properties.filter (fun p => !p.readonly)) =
        [{ name := "owner", type := .pubKey, readonly := false }] := rfl
    rw [hFilt] at hSer
    simp only [ANF.Eval.serializeAddOutputValsChecked, Bind.bind, Except.bind,
      ANF.Eval.serializeStateFieldChecked, ANF.Eval.statePropNeedsWidthCheck,
      ANF.Eval.statePropFixedSize, ANF.Eval.valueAsBytesNum?, ↓reduceIte] at hSer
    split at hSer
    · cases hSer
    · rename_i h33
      split at h33
      · cases h33
      · rename_i hSz33
        injection h33 with hVEq; subst hVEq
        injection hSer with hEq; subst hEq
        simp [Classical.not_not.mp hSz33]
  have hScrLt : (codePart ++ ByteArray.mk #[0x6a] ++ stateBytes).size < 2 ^ 63 := by
    simp only [ByteArray.size_append, hStSz]; change codePart.size + 1 + 33 < 2 ^ 63; omega
  have hOutEq := computeStateOutputChecked_eq_serializeOutput codePart stateBytes outBytes outputSatoshis
    (by omega) hOutLt hScrLt hCso
  have hStateDec : ANF.Eval.splitFixedStateFields
      ((shippedSimpleNftContract tokenId metadata).properties.filter (fun p => !p.readonly))
      stateBytes = .ok [("owner", .vBytes newOwner)] := by
    have hM : ∀ i (hi : i < ((shippedSimpleNftContract tokenId metadata).properties.filter (fun p => !p.readonly)).length),
        FixedStateFieldMatch (((shippedSimpleNftContract tokenId metadata).properties.filter (fun p => !p.readonly))[i]'hi)
          ([Value.vBytes newOwner][i]'(by simpa [shippedSimpleNftContract] using hi)) := by
      intro i hi; rcases i with _ | k
      · exact Or.inl ⟨rfl, newOwner, rfl⟩
      · simp [shippedSimpleNftContract] at hi
    simpa [shippedSimpleNftContract] using
      splitFixedStateFields_roundtrip_serializeAddOutputValsChecked
        ((shippedSimpleNftContract tokenId metadata).properties.filter (fun p => !p.readonly))
        [.vBytes newOwner] stateBytes rfl hM hSer
  have hBytesEq := hCF (outBytes ++ chgBytes) hDigest
  refine ⟨oldOwner, stateBytes, hDec, hStateDec, ?_⟩
  by_cases hPos : changeAmount > 0
  · rw [if_pos hPos]
    have hChgOk : buildChangeOutputChecked changePkh changeAmount = .ok chgBytes := by
      rcases hChgSpec with ⟨h0, _⟩ | ⟨_, hOk⟩
      · omega
      · exact hOk
    have hChgEq := buildChangeOutputChecked_eq_serializeOutput changePkh chgBytes changeAmount
      hPkh20 (by omega) hChgLt hChgOk
    have hSer2 : outBytes ++ chgBytes = serializeOutputs
        [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stateBytes },
         { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }] := by
      rw [hOutEq, hChgEq]; simp only [serializeOutputs, byteArray_append_empty_soc]
    rw [hSer2] at hBytesEq
    exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · dsimp only; omega
      · dsimp only; rw [p2pkhScriptOf_size_25 changePkh hPkh20]; decide) hTxOutLt hBytesEq).symm
  · rw [if_neg hPos]
    have hChgEmpty : chgBytes = ByteArray.empty := by
      rcases hChgSpec with ⟨_, hE⟩ | ⟨hNe, _⟩
      · exact hE
      · omega
    have hSer1 : outBytes ++ chgBytes = serializeOutputs
        [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stateBytes }] := by
      rw [hOutEq, hChgEmpty]; simp only [serializeOutputs]
    rw [hSer1] at hBytesEq
    exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ho; subst ho; dsimp only; omega) hTxOutLt hBytesEq).symm

/-- Helper: 3-field `FungibleToken` state size (`33 + 8 + 8 = 49`) & exact `splitFixedStateFields` roundtrip. -/
private theorem ftState_size_and_roundtrip (tokenId owner : ByteArray) (bal mrg : Int) (stBytes : ByteArray)
    (hSer : ANF.Eval.serializeAddOutputValsChecked [.vBytes owner, .vBigint bal, .vBigint mrg]
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) ByteArray.empty = .ok stBytes) :
    stBytes.size = 49 ∧
    ANF.Eval.splitFixedStateFields
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stBytes =
      .ok [("owner", .vBytes owner), ("balance", .vBigint bal), ("mergeBalance", .vBigint mrg)] := by
  have hSz : stBytes.size = 49 := by
    have hFilt : ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) =
        [{ name := "owner", type := .pubKey, readonly := false },
         { name := "balance", type := .bigint, readonly := false },
         { name := "mergeBalance", type := .bigint, readonly := false }] := rfl
    rw [hFilt] at hSer
    simp only [ANF.Eval.serializeAddOutputValsChecked, Bind.bind, Except.bind,
      ANF.Eval.serializeStateFieldChecked, ANF.Eval.statePropNeedsWidthCheck, ANF.Eval.statePropIsNumeric,
      ANF.Eval.statePropFixedSize, ANF.Eval.valueAsBytesNum?, ANF.Eval.valueAsNum?, ↓reduceIte] at hSer
    split at hSer
    · cases hSer
    · rename_i h33
      split at h33
      · cases h33
      · rename_i hSz33
        injection h33 with hVEq; subst hVEq
        cases hB1 : num2binEncode? bal 8 with
        | none => rw [hB1] at hSer; cases hSer
        | some b1 =>
            rw [hB1] at hSer
            cases hB2 : num2binEncode? mrg 8 with
            | none => rw [hB2] at hSer; cases hSer
            | some b2 =>
                rw [hB2] at hSer; injection hSer with hEq; subst hEq
                have hS1 := (decodeMinimalLE_num2binEncode? bal 8 b1 hB1).1
                have hS2 := (decodeMinimalLE_num2binEncode? mrg 8 b2 hB2).1
                simp [ByteArray.size_append, Classical.not_not.mp hSz33, hS1, hS2]
  have hDec : ANF.Eval.splitFixedStateFields
      ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stBytes =
      .ok [("owner", .vBytes owner), ("balance", .vBigint bal), ("mergeBalance", .vBigint mrg)] := by
    have hM : ∀ i (hi : i < ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)).length),
        FixedStateFieldMatch (((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly))[i]'hi)
          ([Value.vBytes owner, Value.vBigint bal, Value.vBigint mrg][i]'(by simpa [shippedFungibleTokenContract] using hi)) := by
      intro i hi; rcases i with _ | (_ | (_ | k))
      · exact Or.inl ⟨rfl, owner, rfl⟩
      · exact Or.inr ⟨rfl, rfl, bal, rfl⟩
      · exact Or.inr ⟨rfl, rfl, mrg, rfl⟩
      · simp [shippedFungibleTokenContract] at hi; omega
    simpa [shippedFungibleTokenContract] using
      splitFixedStateFields_roundtrip_serializeAddOutputValsChecked
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly))
        [.vBytes owner, .vBigint bal, .vBigint mrg] stBytes rfl hM hSer
  exact ⟨hSz, hDec⟩

/-- **Wave 68 Shipped Output Export 3 (`FungibleToken.send`, `SIGHASH_ALL | FORKID = 0x41`):**
Exports exact `tx.outputs`, `satoshis`, `lockingScript`, decoded `(to, oldBal + oldMerge, 0)` state, and change! -/
theorem shippedFt_send_txOutputs_exact
    (tokenId codePart sig to changePkh : ByteArray) (outputSatoshis changeAmount : Int)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (txCtx : ByteArray := ByteArray.empty)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hSpec : ShippedFtSendSpec (shippedFungibleTokenContract tokenId).properties
      codePart (TxContext.buildPreimage ctx) sig to changePkh outputSatoshis changeAmount txCtx)
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 50 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    ∃ (oldOwner : ByteArray) (oldBal oldMerge : Int) (stBytes : ByteArray),
      deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBal), ("mergeBalance", .vBigint oldMerge)] ∧
      ANF.Eval.splitFixedStateFields
        ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stBytes =
        .ok [("owner", .vBytes to), ("balance", .vBigint (oldBal + oldMerge)), ("mergeBalance", .vBigint 0)] ∧
      let ftOut : TxOutput := {
        satoshis := UInt64.ofNat outputSatoshis.toNat
        lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stBytes
      }
      if changeAmount > 0 then
        tx.outputs = [ftOut, { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }]
      else
        tx.outputs = [ftOut] := by
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x41 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  obtain ⟨_, _, _, hSatsGe, oldOwner, oldBal, oldMerge, stBytes, outBytes, chgBytes, hDec, _, hSer, hCso, hChgSpec, hDigest⟩ := hSpec
  rw [hExt, hOutHash] at hDigest
  obtain ⟨hStSz, hStDec⟩ := ftState_size_and_roundtrip tokenId to (oldBal + oldMerge) 0 stBytes hSer
  have hScrLt : (codePart ++ ByteArray.mk #[0x6a] ++ stBytes).size < 2 ^ 63 := by
    simp only [ByteArray.size_append, hStSz]; change codePart.size + 1 + 49 < 2 ^ 63; omega
  have hOutEq := computeStateOutputChecked_eq_serializeOutput codePart stBytes outBytes outputSatoshis
    (by omega) hOutLt hScrLt hCso
  have hBytesEq := hCF (outBytes ++ chgBytes) hDigest
  refine ⟨oldOwner, oldBal, oldMerge, stBytes, hDec, hStDec, ?_⟩
  by_cases hPos : changeAmount > 0
  · rw [if_pos hPos]
    have hChgOk : buildChangeOutputChecked changePkh changeAmount = .ok chgBytes := by
      rcases hChgSpec with ⟨h0, _⟩ | ⟨_, hOk⟩
      · omega
      · exact hOk
    have hChgEq := buildChangeOutputChecked_eq_serializeOutput changePkh chgBytes changeAmount hPkh20 (by omega) hChgLt hChgOk
    have hSer2 : outBytes ++ chgBytes = serializeOutputs
        [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stBytes },
         { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }] := by
      rw [hOutEq, hChgEq]; simp only [serializeOutputs, byteArray_append_empty_soc]
    rw [hSer2] at hBytesEq
    exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · dsimp only; omega
      · dsimp only; rw [p2pkhScriptOf_size_25 changePkh hPkh20]; decide) hTxOutLt hBytesEq).symm
  · rw [if_neg hPos]
    have hChgEmpty : chgBytes = ByteArray.empty := by
      rcases hChgSpec with ⟨_, hE⟩ | ⟨hNe, _⟩
      · exact hE
      · omega
    have hSer1 : outBytes ++ chgBytes = serializeOutputs
        [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stBytes }] := by
      rw [hOutEq, hChgEmpty]; simp only [serializeOutputs]
    rw [hSer1] at hBytesEq
    exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ho; subst ho; dsimp only; omega) hTxOutLt hBytesEq).symm

/-- **Wave 68 Shipped Output Export 4 (`FungibleToken.transfer`, 1-out full & 2-out split, `0x41`):**
Exports exact `tx.outputs` (`[outRecip]` / `[outRecip, chg]` / `[outRecip, outRem]` / `[outRecip, outRem, chg]`),
exact `satoshis`, exact `lockingScript`, exact decoded states, AND supply conservation! -/
theorem shippedFt_transfer_txOutputs_exact
    (tokenId codePart sig to changePkh : ByteArray) (amount outputSatoshis changeAmount : Int)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (txCtx : ByteArray := ByteArray.empty)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hSpec : ShippedFtTransferSpec (shippedFungibleTokenContract tokenId).properties
      codePart (TxContext.buildPreimage ctx) sig to changePkh amount outputSatoshis changeAmount txCtx)
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 50 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    ∃ (oldOwner : ByteArray) (oldBal oldMerge : Int),
      deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
        (TxContext.buildPreimage ctx) =
        .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBal), ("mergeBalance", .vBigint oldMerge)] ∧
      0 < amount ∧ amount ≤ oldBal + oldMerge ∧
      ((amount = oldBal + oldMerge ∧
        ∃ stRecip : ByteArray,
          ANF.Eval.splitFixedStateFields
            ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stRecip =
            .ok [("owner", .vBytes to), ("balance", .vBigint amount), ("mergeBalance", .vBigint 0)] ∧
          let oRecip : TxOutput := { satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRecip }
          if changeAmount > 0 then
            tx.outputs = [oRecip, { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }]
          else
            tx.outputs = [oRecip]) ∨
       (amount < oldBal + oldMerge ∧
        ∃ stRecip stRem : ByteArray,
          ANF.Eval.splitFixedStateFields
            ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stRecip =
            .ok [("owner", .vBytes to), ("balance", .vBigint amount), ("mergeBalance", .vBigint 0)] ∧
          ANF.Eval.splitFixedStateFields
            ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stRem =
            .ok [("owner", .vBytes oldOwner), ("balance", .vBigint (oldBal + oldMerge - amount)), ("mergeBalance", .vBigint 0)] ∧
          let oRecip : TxOutput := { satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRecip }
          let oRem : TxOutput := { satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRem }
          if changeAmount > 0 then
            tx.outputs = [oRecip, oRem, { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }]
          else
            tx.outputs = [oRecip, oRem])) := by
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x41 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  obtain ⟨_, _, _, hSatsGe, hAmtPos, oldOwner, oldBal, oldMerge, stRecip, outRecip, chgBytes,
    hDec, _, hAmtLe, hSer1, hCso1, hChgSpec, hBranch⟩ := hSpec
  obtain ⟨hSz1, hDec1⟩ := ftState_size_and_roundtrip tokenId to amount 0 stRecip hSer1
  have hScrLt1 : (codePart ++ ByteArray.mk #[0x6a] ++ stRecip).size < 2 ^ 63 := by
    simp only [ByteArray.size_append, hSz1]; change codePart.size + 1 + 49 < 2 ^ 63; omega
  have hOutEq1 := computeStateOutputChecked_eq_serializeOutput codePart stRecip outRecip outputSatoshis
    (by omega) hOutLt hScrLt1 hCso1
  refine ⟨oldOwner, oldBal, oldMerge, hDec, hAmtPos, hAmtLe, ?_⟩
  rcases hBranch with ⟨hFull, hDigest⟩ | ⟨hSplit, stRem, outRem, hSer2, hCso2, _, hDigest⟩
  · left
    rw [hExt, hOutHash] at hDigest
    have hBytesEq := hCF (outRecip ++ chgBytes) hDigest
    refine ⟨hFull, stRecip, hDec1, ?_⟩
    by_cases hPos : changeAmount > 0
    · rw [if_pos hPos]
      have hChgOk : buildChangeOutputChecked changePkh changeAmount = .ok chgBytes := by
        rcases hChgSpec with ⟨h0, _⟩ | ⟨_, hOk⟩
        · omega
        · exact hOk
      have hChgEq := buildChangeOutputChecked_eq_serializeOutput changePkh chgBytes changeAmount hPkh20 (by omega) hChgLt hChgOk
      have hS : outRecip ++ chgBytes = serializeOutputs
          [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRecip },
           { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }] := by
        rw [hOutEq1, hChgEq]; simp only [serializeOutputs, byteArray_append_empty_soc]
      rw [hS] at hBytesEq
      exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
        simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl
        · dsimp only; omega
        · dsimp only; rw [p2pkhScriptOf_size_25 changePkh hPkh20]; decide) hTxOutLt hBytesEq).symm
    · rw [if_neg hPos]
      have hChgEmpty : chgBytes = ByteArray.empty := by
        rcases hChgSpec with ⟨_, hE⟩ | ⟨hNe, _⟩
        · exact hE
        · omega
      have hS : outRecip ++ chgBytes = serializeOutputs
          [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRecip }] := by
        rw [hOutEq1, hChgEmpty]; simp only [serializeOutputs]
      rw [hS] at hBytesEq
      exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
        simp only [List.mem_cons, List.not_mem_nil, or_false] at ho; subst ho; dsimp only; omega) hTxOutLt hBytesEq).symm
  · right
    rw [hExt, hOutHash] at hDigest
    obtain ⟨hSz2, hDec2⟩ := ftState_size_and_roundtrip tokenId oldOwner (oldBal + oldMerge - amount) 0 stRem hSer2
    have hScrLt2 : (codePart ++ ByteArray.mk #[0x6a] ++ stRem).size < 2 ^ 63 := by
      simp only [ByteArray.size_append, hSz2]; change codePart.size + 1 + 49 < 2 ^ 63; omega
    have hOutEq2 := computeStateOutputChecked_eq_serializeOutput codePart stRem outRem outputSatoshis
      (by omega) hOutLt hScrLt2 hCso2
    have hBytesEq := hCF (outRecip ++ outRem ++ chgBytes) hDigest
    refine ⟨hSplit, stRecip, stRem, hDec1, hDec2, ?_⟩
    by_cases hPos : changeAmount > 0
    · rw [if_pos hPos]
      have hChgOk : buildChangeOutputChecked changePkh changeAmount = .ok chgBytes := by
        rcases hChgSpec with ⟨h0, _⟩ | ⟨_, hOk⟩
        · omega
        · exact hOk
      have hChgEq := buildChangeOutputChecked_eq_serializeOutput changePkh chgBytes changeAmount hPkh20 (by omega) hChgLt hChgOk
      have hS : outRecip ++ outRem ++ chgBytes = serializeOutputs
          [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRecip },
           { satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRem },
           { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }] := by
        rw [hOutEq1, hOutEq2, hChgEq]
        simp only [serializeOutputs, byteArray_append_empty_soc, ByteArray.append_assoc]
      rw [hS] at hBytesEq
      exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
        simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl | rfl
        · dsimp only; omega
        · dsimp only; omega
        · dsimp only; rw [p2pkhScriptOf_size_25 changePkh hPkh20]; decide) hTxOutLt hBytesEq).symm
    · rw [if_neg hPos]
      have hChgEmpty : chgBytes = ByteArray.empty := by
        rcases hChgSpec with ⟨_, hE⟩ | ⟨hNe, _⟩
        · exact hE
        · omega
      have hS : outRecip ++ outRem ++ chgBytes = serializeOutputs
          [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRecip },
           { satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stRem }] := by
        rw [hOutEq1, hOutEq2, hChgEmpty]
        simp only [serializeOutputs, byteArray_append_empty_soc, ByteArray.append_assoc]
      rw [hS] at hBytesEq
      exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
        simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
        rcases ho with rfl | rfl <;> (dsimp only; omega)) hTxOutLt hBytesEq).symm

/-- **Wave 68 Shipped Output Export 5 (`FungibleToken.merge` on `compileHexSafe` + `scriptAcceptsClean`, Closing Audit High #2 Bullet 2):**
Upgrades `shippedFt_merge_compileHexSafe_txOutputs_conserved` so that clean acceptance on the
live-compiled 3-method `FungibleToken` contract preserves:
1. Input state decoding equation (`deserializeStateChecked ... = .ok [oldOwner, oldBal, oldMerge]`),
2. Exact prevouts hash equality (`hash256 allPrevouts = hash256 (serializeAllPrevouts tx.inputs)`),
3. Exact joint supply conservation (`slot1 + slot2 = (oldBal + oldMerge) + otherBalance`),
4. Exact decoded merged output state (`splitFixedStateFields ... stMerged = .ok [oldOwner, slot1, slot2]`), AND
5. Exact `tx.outputs` list (`[mergedOut]` or `[mergedOut, chgOut]`) with exact `satoshis`, `lockingScript`, and `P2PKH(changePkh)` change! -/
theorem shippedFt_merge_compileHexSafe_txOutputs_exact
    (tokenId codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (sig allPrevouts otherParentTx changePkh : ByteArray)
    (otherBalance outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (txCtx : ByteArray := ByteArray.empty)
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
    (hOracle : PushTxOracleConsistentFor txCtx 65)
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
        props := initProps, txCtx := txCtx }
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
          props := initProps, txCtx := txCtx } p.name).isSome = true)
    (hTokProp : (initProps.find? (·.1 == "tokenId")).map Prod.snd = some (.vBytes tokenId))
    (hOutLt : outputSatoshis < (2 ^ 63 : Nat))
    (hChgNonNeg : 0 ≤ changeAmount) (hChgLt : changeAmount < (2 ^ 63 : Nat)) (hPkh20 : changePkh.size = 20)
    (hCodeLt : codePart.size + 50 < 2 ^ 63)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint 2 :: initialStack.stack }) = true →
        ANF.Eval.Crypto.hash256 allPrevouts = ANF.Eval.Crypto.hash256 (serializeAllPrevouts tx.inputs) ∧
        ∃ (oldOwner : ByteArray) (oldBal oldMerge slot1 slot2 : Int) (stMerged : ByteArray),
          deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart
            (TxContext.buildPreimage ctx) =
            .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBal), ("mergeBalance", .vBigint oldMerge)] ∧
          slot1 + slot2 = (oldBal + oldMerge) + otherBalance ∧
          ANF.Eval.splitFixedStateFields
            ((shippedFungibleTokenContract tokenId).properties.filter (fun p => !p.readonly)) stMerged =
            .ok [("owner", .vBytes oldOwner), ("balance", .vBigint slot1), ("mergeBalance", .vBigint slot2)] ∧
          let mergedOut : TxOutput := {
            satoshis := UInt64.ofNat outputSatoshis.toNat
            lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stMerged
          }
          if changeAmount > 0 then
            tx.outputs = [mergedOut, { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }]
          else
            tx.outputs = [mergedOut]) := by
  obtain ⟨bytes, hHex, hMin, hSpecImp⟩ :=
    shippedFt_merge_compileHexSafe_clean_implies_spec tokenId codePart hex sp
      sig allPrevouts otherParentTx changePkh (TxContext.buildPreimage ctx)
      otherBalance outputSatoshis changeAmount initProps initialStack txCtx
      hWF hVer hCompileHex hSplit hUses hFlag hOracle hEntry hGates hCodeLen hPinTop hPropsBound hTokProp
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x41 inp ctx hInp hTxid hCtx
  have hPrevHash := txContextOfSpendingTx_hashPrevouts_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtPrev := extractHashPrevouts_buildPreimage ctx hValid
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExtOut := extractOutputHash_buildPreimage ctx hValid
  refine ⟨bytes, hHex, hMin, fun hAccept => ?_⟩
  obtain ⟨_, _, _, hSatsGe, _, _, hHP, _, oldOwner, oldBal, oldMerge, slot1, slot2, stMerged, outMerged, chgBytes,
    hDec, _, _, _, _, _, _, hConserve, hSer, hCso, hChgSpec, hHashOut⟩ := hSpecImp hAccept
  rw [hExtOut, hOutHash] at hHashOut
  obtain ⟨hStSz, hStDec⟩ := ftState_size_and_roundtrip tokenId oldOwner slot1 slot2 stMerged hSer
  have hScrLt : (codePart ++ ByteArray.mk #[0x6a] ++ stMerged).size < 2 ^ 63 := by
    simp only [ByteArray.size_append, hStSz]; change codePart.size + 1 + 49 < 2 ^ 63; omega
  have hOutEq := computeStateOutputChecked_eq_serializeOutput codePart stMerged outMerged outputSatoshis
    (by omega) hOutLt hScrLt hCso
  have hBytesEq := hCF (outMerged ++ chgBytes) hHashOut
  refine ⟨by rw [hHP, hExtPrev, hPrevHash], oldOwner, oldBal, oldMerge, slot1, slot2, stMerged, hDec, hConserve, hStDec, ?_⟩
  by_cases hPos : changeAmount > 0
  · rw [if_pos hPos]
    have hChgOk : buildChangeOutputChecked changePkh changeAmount = .ok chgBytes := by
      rcases hChgSpec with ⟨h0, _⟩ | ⟨_, hOk⟩
      · omega
      · exact hOk
    have hChgEq := buildChangeOutputChecked_eq_serializeOutput changePkh chgBytes changeAmount hPkh20 (by omega) hChgLt hChgOk
    have hSer2 : outMerged ++ chgBytes = serializeOutputs
        [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stMerged },
         { satoshis := UInt64.ofNat changeAmount.toNat, lockingScript := p2pkhScriptOf changePkh }] := by
      rw [hOutEq, hChgEq]; simp only [serializeOutputs, byteArray_append_empty_soc]
    rw [hSer2] at hBytesEq
    exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ho
      rcases ho with rfl | rfl
      · dsimp only; omega
      · dsimp only; rw [p2pkhScriptOf_size_25 changePkh hPkh20]; decide) hTxOutLt hBytesEq).symm
  · rw [if_neg hPos]
    have hChgEmpty : chgBytes = ByteArray.empty := by
      rcases hChgSpec with ⟨_, hE⟩ | ⟨hNe, _⟩
      · exact hE
      · omega
    have hSer1 : outMerged ++ chgBytes = serializeOutputs
        [{ satoshis := UInt64.ofNat outputSatoshis.toNat, lockingScript := codePart ++ ByteArray.mk #[0x6a] ++ stMerged }] := by
      rw [hOutEq, hChgEmpty]; simp only [serializeOutputs]
    rw [hSer1] at hBytesEq
    exact (serializeOutputs_inj _ tx.outputs (fun o ho => by
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ho; subst ho; dsimp only; omega) hTxOutLt hBytesEq).symm

/-! ## Part 10 (Wave 97, Deep-#3): Generic `tx.outputs` & Explicit `tx.outputs[i].satoshis` Capstones + Compiler-Epilogue Coverage

Closes Deep Review P1 #3 ("The general output theorem still assumes the commitment / does not
record `tx.outputs[i].satoshis` equalities in the conclusion"):
- **`txOutputs_exact_with_satoshis_of_hashOutputs_eq`**: Under explicit `Hash256CollisionFreeAt`,
  lifts ANY `hash256 expectedOutputs = hash256 (serializeOutputs tx.outputs)` where
  `expectedOutputs = serializeOutputs expectedList` directly to **`tx.outputs = expectedList`**
  AND per-index **`tx.outputs[i]? = some expectedList[i] ∧ (tx.outputs[i]?.map (·.satoshis)) = some expectedList[i].satoshis`**!
- **`compileHexSafe_complete_stateful_txBound_exactOutputs_all_lowS`**,
  **`compileHexSafe_complete_statefulDispatch_txBound_exactOutputs_all_lowS`**, and
  **`compileHexSafe_complete_statefulDispatch_txBound_exactOutput_single_lowS`**:
  Generic zero-`hAnfCommit`, zero-`PushTxOracleConsistentFor` capstones exporting BOTH exact
  `tx.outputs` AND explicit `tx.outputs[i].satoshis` equalities (in BOTH `runParsedBytes` and
  `runBsvConsensusBytes`)!
- Concrete `#guard` verification that `splitHashOutputsEpilogue` matches EVERY compiler-emitted
  stateful continuation method across ALL 4 shipped stateful contracts (`Auction.bid` `autoSingleForkId`,
  `SimpleNFT.transfer` `autoMultiOutput`, `FungibleToken.{transfer,send,merge}` `autoMultiOutput`). -/

/-- **Wave 97 Bridge (`txOutputs_exact_with_satoshis_of_hashOutputs_eq`):**
From a `hash256` output-commitment equality plus `expectedOutputs = serializeOutputs expectedList`
and explicit `Hash256CollisionFreeAt`, recovers BOTH `tx.outputs = expectedList` AND explicit
per-index `tx.outputs[i].satoshis` equalities for EVERY output index `i`! -/
theorem txOutputs_exact_with_satoshis_of_hashOutputs_eq
    (tx : SpendingTx) (expectedOutputs : ByteArray) (expectedList : List TxOutput)
    (hSer : expectedOutputs = serializeOutputs expectedList)
    (hExpLt : ∀ o ∈ expectedList, o.lockingScript.size < 2 ^ 64)
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : Hash256CollisionFreeAt expectedOutputs (serializeOutputs tx.outputs))
    (hDigest : ANF.Eval.Crypto.hash256 expectedOutputs = ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) :
    tx.outputs = expectedList ∧
    ∀ i (hi : i < expectedList.length),
      tx.outputs[i]? = some (expectedList[i]'hi) ∧
      (tx.outputs[i]?.map (·.satoshis)) = some (expectedList[i]'hi).satoshis := by
  have hBytes : expectedOutputs = serializeOutputs tx.outputs := hCF hDigest
  rw [hSer] at hBytes
  have hList : tx.outputs = expectedList := (serializeOutputs_inj expectedList tx.outputs hExpLt hTxOutLt hBytes).symm
  refine ⟨hList, fun i hi => ?_⟩
  rw [hList, List.getElem?_eq_getElem hi]
  exact ⟨rfl, rfl⟩

/-- **Wave 97 Generic Capstone 1 (Single-Method Stateful `compileHexSafe` → Exact `tx.outputs` + Per-Output `satoshis`, ZERO `hAnfCommit`, ZERO `PushTxOracleConsistent`, Deep-#3):** -/
theorem compileHexSafe_complete_stateful_txBound_exactOutputs_all_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart stateTail : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (ep : HashOutputsEpilogue)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hFlag : pushTxFlagByte sp.flag = 0x41)
    (hPreKey : initialStack.preimage = encodeTxAuthKey tx inputIdx scriptCode 0x41)
    (hPreParam : initialAnf.lookupParam "txPreimage" = some (.vBytes (TxContext.buildPreimage ctx)))
    (hEp : splitHashOutputsEpilogue m.body = some ep)
    (hPreNotShadowed : ep.preLoad? = none →
      ∀ sPre, ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf ep.prefixBindings = .ok sPre →
        sPre.lookupBinding "txPreimage" = none)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStateful p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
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
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      let deployedBytes := bytes ++ ByteArray.mk #[0x6a] ++ stateTail
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      (codePrefixCleanForOpReturn bytes.toList 0 = true →
       BsvConsensusBytesAligned env bytes initialStack →
       scriptAcceptsClean (runBsvConsensusBytes env deployedBytes initialStack) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutputs : ByteArray),
          ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutputs ∧
          expectedOutputs = serializeOutputs tx.outputs ∧
          (∀ expectedList : List TxOutput,
            expectedOutputs = serializeOutputs expectedList →
            (∀ o ∈ expectedList, o.lockingScript.size < 2 ^ 64) →
            tx.outputs = expectedList ∧
            ∀ i (hi : i < expectedList.length),
              tx.outputs[i]? = some (expectedList[i]'hi) ∧
              (tx.outputs[i]?.map (·.satoshis)) = some (expectedList[i]'hi).satoshis)) := by
  obtain ⟨bytes, hHex, hMin, _, hCons⟩ :=
    compileHexSafe_complete_stateful_txBound_outputs_all_lowS
      p m Γ0 codePart stateTail hex sp ep initialAnf initialStack tx inputIdx scriptCode inp ctx
      ecdsaVerify flags hPG hEcdsa hTxBound hInp hTxid hCtx hFlag hPreKey hPreParam hEp hPreNotShadowed
      hCompileHex hVer hPub hSplit hΓ0 hEntry hGates hCodeLen hPinTop
  refine ⟨bytes, hHex, hMin, fun hClean hAlign hAcc => ?_⟩
  obtain ⟨sPre, outV, expectedOutputs, hPref, hLk, hAsB, hDigest⟩ := hCons hClean hAlign hAcc
  refine ⟨sPre, outV, expectedOutputs, hPref, hLk, hAsB, hCF expectedOutputs hDigest, fun expectedList hSer hExpLt => ?_⟩
  exact txOutputs_exact_with_satoshis_of_hashOutputs_eq tx expectedOutputs expectedList hSer hExpLt hTxOutLt (hCF expectedOutputs) hDigest

/-- **Wave 97 Generic Capstone 2 (Multi-Method Stateful Dispatch `compileHexSafe` → Exact `tx.outputs` + Per-Output `satoshis`, `0x41`, ZERO `hAnfCommit`, ZERO `PushTxOracleConsistent`, Deep-#3):** -/
theorem compileHexSafe_complete_statefulDispatch_txBound_exactOutputs_all_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart stateTail : ByteArray) (sp : StatefulBodySplit)
    (ep : HashOutputsEpilogue)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x41 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hFlag : pushTxFlagByte sp.flag = 0x41)
    (hPreKey : initialStack.preimage = encodeTxAuthKey tx inputIdx scriptCode 0x41)
    (hPreParam : initialAnf.lookupParam "txPreimage" = some (.vBytes (TxContext.buildPreimage ctx)))
    (hEp : splitHashOutputsEpilogue ((p.methods.filter (·.isPublic))[sel]'hSel).body = some ep)
    (hPreNotShadowed : ep.preLoad? = none →
      ∀ sPre, ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ep.prefixBindings = .ok sPre →
        sPre.lookupBinding "txPreimage" = none)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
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
    (hTxOutLt : ∀ o ∈ tx.outputs, o.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutputs tx.outputs)) :
    let stSel := { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      let deployedBytes := bytes ++ ByteArray.mk #[0x6a] ++ stateTail
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      (codePrefixCleanForOpReturn bytes.toList 0 = true →
       BsvConsensusBytesAligned env bytes stSel →
       scriptAcceptsClean (runBsvConsensusBytes env deployedBytes stSel) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutputs : ByteArray),
          ANF.Eval.evalBindingsPS p.properties
            (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutputs ∧
          expectedOutputs = serializeOutputs tx.outputs ∧
          (∀ expectedList : List TxOutput,
            expectedOutputs = serializeOutputs expectedList →
            (∀ o ∈ expectedList, o.lockingScript.size < 2 ^ 64) →
            tx.outputs = expectedList ∧
            ∀ i (hi : i < expectedList.length),
              tx.outputs[i]? = some (expectedList[i]'hi) ∧
              (tx.outputs[i]?.map (·.satoshis)) = some (expectedList[i]'hi).satoshis)) := by
  obtain ⟨bytes, hHex, hMin, _, hCons⟩ :=
    compileHexSafe_complete_statefulDispatch_txBound_outputs_all_lowS
      p hex sel hSel Γ0 codePart stateTail sp ep initialAnf initialStack tx inputIdx scriptCode inp ctx
      ecdsaVerify flags hPG hEcdsa hTxBound hInp hTxid hCtx hFlag hPreKey hPreParam hEp hPreNotShadowed
      hCompileHex hVer hSplit hΓ0 hEntry hGates hCodeLen hPinTop
  refine ⟨bytes, hHex, hMin, fun hClean hAlign hAcc => ?_⟩
  obtain ⟨sPre, outV, expectedOutputs, hPref, hLk, hAsB, hDigest⟩ := hCons hClean hAlign hAcc
  refine ⟨sPre, outV, expectedOutputs, hPref, hLk, hAsB, hCF expectedOutputs hDigest, fun expectedList hSer hExpLt => ?_⟩
  exact txOutputs_exact_with_satoshis_of_hashOutputs_eq tx expectedOutputs expectedList hSer hExpLt hTxOutLt (hCF expectedOutputs) hDigest

/-- **Wave 97 Generic Capstone 3 (Multi-Method Stateful Dispatch `compileHexSafe` → Exact `tx.outputs[inputIdx]` + `out.satoshis`, `0x43` `SIGHASH_SINGLE | FORKID`, ZERO `hAnfCommit`, ZERO `PushTxOracleConsistent`, Deep-#3):** -/
theorem compileHexSafe_complete_statefulDispatch_txBound_exactOutput_single_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart stateTail : ByteArray) (sp : StatefulBodySplit)
    (ep : HashOutputsEpilogue)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (out : TxOutput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x43 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOut : tx.outputs[inputIdx]? = some out)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x43 = some ctx)
    (hFlag : pushTxFlagByte sp.flag = 0x43)
    (hPreKey : initialStack.preimage = encodeTxAuthKey tx inputIdx scriptCode 0x43)
    (hPreParam : initialAnf.lookupParam "txPreimage" = some (.vBytes (TxContext.buildPreimage ctx)))
    (hEp : splitHashOutputsEpilogue ((p.methods.filter (·.isPublic))[sel]'hSel).body = some ep)
    (hPreNotShadowed : ep.preLoad? = none →
      ∀ sPre, ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ep.prefixBindings = .ok sPre →
        sPre.lookupBinding "txPreimage" = none)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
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
    (hOutScrLt : out.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutput out)) :
    let stSel := { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      let deployedBytes := bytes ++ ByteArray.mk #[0x6a] ++ stateTail
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      (codePrefixCleanForOpReturn bytes.toList 0 = true →
       BsvConsensusBytesAligned env bytes stSel →
       scriptAcceptsClean (runBsvConsensusBytes env deployedBytes stSel) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutput : ByteArray),
          ANF.Eval.evalBindingsPS p.properties
            (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutput ∧
          expectedOutput = serializeOutput out ∧
          (∀ expectedOut : TxOutput,
            expectedOutput = serializeOutput expectedOut →
            expectedOut.lockingScript.size < 2 ^ 64 →
            out = expectedOut ∧ out.satoshis = expectedOut.satoshis)) := by
  obtain ⟨bytes, hHex, hMin, _, hCons⟩ :=
    compileHexSafe_complete_statefulDispatch_txBound_outputs_single_lowS
      p hex sel hSel Γ0 codePart stateTail sp ep initialAnf initialStack tx inputIdx scriptCode inp out ctx
      ecdsaVerify flags hPG hEcdsa hTxBound hInp hOut hTxid hCtx hFlag hPreKey hPreParam hEp hPreNotShadowed
      hCompileHex hVer hSplit hΓ0 hEntry hGates hCodeLen hPinTop
  refine ⟨bytes, hHex, hMin, fun hClean hAlign hAcc => ?_⟩
  obtain ⟨sPre, outV, expectedOutput, hPref, hLk, hAsB, hDigest⟩ := hCons hClean hAlign hAcc
  have hBytes : expectedOutput = serializeOutput out := hCF expectedOutput hDigest
  refine ⟨sPre, outV, expectedOutput, hPref, hLk, hAsB, hBytes, fun expectedOut hSer hExpLt => ?_⟩
  rw [hSer] at hBytes
  have hApp : serializeOutput expectedOut ++ ByteArray.empty = serializeOutput out ++ ByteArray.empty := by
    rw [hBytes]
  have hEq := (serializeOutput_prefix_inj expectedOut out ByteArray.empty ByteArray.empty hExpLt hOutScrLt hApp).1
  exact ⟨hEq.symm, congrArg TxOutput.satoshis hEq.symm⟩

/-- **Wave 108 (Audit F9 — Explicit `SIGHASH_NONE | FORKID` (`0x42`) Commitment Lemma):**
Proves that `SIGHASH_NONE | FORKID` (`0x42`) commits `hashOutputs = zeroHash32` (zero transaction
outputs committed), complementing `ALL` (`0x41`) and `SINGLE` (`0x43`). -/
theorem txContextOfSpendingTx_hashOutputs_none
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x42 = some ctx) :
    ctx.hashOutputs = zeroHash32 := by
  unfold txContextOfSpendingTx at hCtx
  rw [hInp] at hCtx
  have hEq := Option.some.inj hCtx
  rw [← hEq]
  rfl

/-- **Wave 108 Generic Capstone 4 (Audit F9 — Single-Method Stateful `compileHexSafe` → Exact
`tx.outputs[inputIdx]` + `out.satoshis` under `0x43` `SIGHASH_SINGLE | FORKID`):**
Explicitly proves that under `0x43` ONLY `tx.outputs[inputIdx]` is committed (and equals
`expectedOut` with exact `out.satoshis`). -/
theorem compileHexSafe_complete_stateful_txBound_exactOutput_single_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart stateTail : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (ep : HashOutputsEpilogue)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (out : TxOutput) (ctx : TxContext)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (hPG : flags.postGenesis = true)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify 0x43 (ANF.Eval.Crypto.hash256 (TxContext.buildPreimage ctx)))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOut : tx.outputs[inputIdx]? = some out)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x43 = some ctx)
    (hFlag : pushTxFlagByte sp.flag = 0x43)
    (hPreKey : initialStack.preimage = encodeTxAuthKey tx inputIdx scriptCode 0x43)
    (hPreParam : initialAnf.lookupParam "txPreimage" = some (.vBytes (TxContext.buildPreimage ctx)))
    (hEp : splitHashOutputsEpilogue m.body = some ep)
    (hPreNotShadowed : ep.preLoad? = none →
      ∀ sPre, ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf ep.prefixBindings = .ok sPre →
        sPre.lookupBinding "txPreimage" = none)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : checkCompileHexCompleteStateful p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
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
    (hOutScrLt : out.lockingScript.size < 2 ^ 64)
    (hCF : ∀ a, Hash256CollisionFreeAt a (serializeOutput out)) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      let deployedBytes := bytes ++ ByteArray.mk #[0x6a] ++ stateTail
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      (codePrefixCleanForOpReturn bytes.toList 0 = true →
       BsvConsensusBytesAligned env bytes initialStack →
       scriptAcceptsClean (runBsvConsensusBytes env deployedBytes initialStack) = true →
        ∃ (sPre : ANF.Eval.State) (outV : Value) (expectedOutput : ByteArray),
          ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
            codePart p.methods initialAnf ep.prefixBindings = .ok sPre ∧
          ANF.Eval.lookupRef sPre ep.outRef = .ok outV ∧
          outV.asBytes? = some expectedOutput ∧
          expectedOutput = serializeOutput out ∧
          (∀ expectedOut : TxOutput,
            expectedOutput = serializeOutput expectedOut →
            expectedOut.lockingScript.size < 2 ^ 64 →
            out = expectedOut ∧ out.satoshis = expectedOut.satoshis)) := by
  have hPreSer : serializeBip143Preimage tx inputIdx scriptCode 0x43 = some (TxContext.buildPreimage ctx) := by
    unfold serializeBip143Preimage; rw [hCtx]; rfl
  have hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag) := by
    rw [hPreKey, hFlag]
    exact (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx scriptCode 0x43
      (TxContext.buildPreimage ctx) (by decide) hEcdsa hTxBound hPreSer).1
  obtain ⟨bytes, hHex, hMin, hAcc, _⟩ :=
    compileHexSafe_complete_stateful_acceptAgreesClean_lowS p m Γ0 codePart hex sp
      initialAnf initialStack hCompileHex hVer hPub hSplit hΓ0 hOracle hEntry hGates hCodeLen hPinTop
  have hValid := validTxContext_of_spendingTx hash256_size_32_unconditional tx inputIdx scriptCode 0x43 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_single tx inputIdx scriptCode inp out ctx hInp hOut hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  refine ⟨bytes, hHex, hMin, fun hClean hAlign hConsAcc => ?_⟩
  have hEq := runBsvConsensusBytes_eq_runParsedBytes_of_aligned
    (bsvConsensusEnvOfSpendingTx tx inputIdx (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) ecdsaVerify flags)
    bytes (some stateTail) initialStack hPG hClean hAlign
  dsimp only at hEq
  rw [hEq] at hConsAcc
  have hAnfOk := hAcc.mpr hConsAcc
  obtain ⟨sPre, outV, expectedOutput, hPref, hLk, hAsB, _, hDigest⟩ :=
    evalBindingsPS_hashOutputsEpilogue_commits p.properties (methodUsesCodePart p.methods p.properties m)
      codePart p.methods initialAnf m.body ep (TxContext.buildPreimage ctx) hEp hPreParam hPreNotShadowed hAnfOk
  rw [hExt, hOutHash] at hDigest
  have hBytes : expectedOutput = serializeOutput out := hCF expectedOutput hDigest
  refine ⟨sPre, outV, expectedOutput, hPref, hLk, hAsB, hBytes, fun expectedOut hSer hExpLt => ?_⟩
  rw [hSer] at hBytes
  have hApp : serializeOutput expectedOut ++ ByteArray.empty = serializeOutput out ++ ByteArray.empty := by
    rw [hBytes]
  have hEqOut := (serializeOutput_prefix_inj expectedOut out ByteArray.empty ByteArray.empty hExpLt hOutScrLt hApp).1
  exact ⟨hEqOut.symm, congrArg TxOutput.satoshis hEqOut.symm⟩

/-- **Wave 111B (Audit F9 — Honest `SIGHASH_NONE | FORKID` (`0x42`) Output-Non-Interference Theorem):**
Proves that under `SIGHASH_NONE | FORKID` (`0x42`), replacing `tx.outputs` with ANY two arbitrary
output lists `outs1` and `outs2` produces the **EXACT SAME** `TxContext` (with `hashOutputs = zeroHash32`)
and the **EXACT SAME** serialized BIP-143 preimage — proving mathematically that `SIGHASH_NONE`
commits ZERO transaction outputs (unlike the vacuous continuation-epilogue formulation removed in Wave 111B)! -/
theorem txContextOfSpendingTx_hashOutputs_none_independent_of_outputs
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (outs1 outs2 : List TxOutput) :
    txContextOfSpendingTx { tx with outputs := outs1 } inputIdx scriptCode 0x42 =
      txContextOfSpendingTx { tx with outputs := outs2 } inputIdx scriptCode 0x42 ∧
    serializeBip143Preimage { tx with outputs := outs1 } inputIdx scriptCode 0x42 =
      serializeBip143Preimage { tx with outputs := outs2 } inputIdx scriptCode 0x42 := by
  have hCtxEq : txContextOfSpendingTx { tx with outputs := outs1 } inputIdx scriptCode 0x42 =
      txContextOfSpendingTx { tx with outputs := outs2 } inputIdx scriptCode 0x42 := by
    cases tx with
    | mk ver ins outs lt =>
      unfold txContextOfSpendingTx
      dsimp only
      cases ins[inputIdx]? with
      | none => rfl
      | some inp =>
          have hB : ((0x42 : UInt8) &&& 0x1f) = 2 := by decide
          have hA : ((0x42 : UInt8) &&& 0x80) = 0 := by decide
          have hNe2 : ((2 : UInt8) != 2) = false := by decide
          have hEq3 : ((2 : UInt8) == 3) = false := by decide
          simp only [hB, hA, hNe2, hEq3, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
  exact ⟨hCtxEq, by unfold serializeBip143Preimage; rw [hCtxEq]⟩

/-- Concrete WF-valid terminal (non-continuation) `SIGHASH_NONE | FORKID` (`0x42`) stateful contract:
verifies `checkPreimage` with `0x42` and enforces `extractLocktime(txPreimage) >= 100` without
creating state continuations or reading `extractOutputHash`. -/
def sampleSighashNoneTerminalProgram : ANFProgram := {
  contractName := "SighashNoneTerminal"
  properties := []
  methods :=
    [ { name := "closeNone"
        params := [{ name := "txPreimage", type := .sigHashPreimage }]
        isPublic := true
        sigHashType := some 0x42
        body :=
          [ .mk "t0" (.loadParam "txPreimage")
          , .mk "t1" (.checkPreimage "t0" (some 0x42) .lowS)
          , .mk "t2" (.assert "t1")
          , .mk "t3" (.loadParam "txPreimage")
          , .mk "t4" (.call "extractLocktime" ["t3"])
          , .mk "t5" (.loadConst (.int 100))
          , .mk "t6" (.binOp ">=" "t4" "t5" none)
          , .mk "t7" (.assert "t6") ] } ]
}

#guard ANF.WF.programIsWF sampleSighashNoneTerminalProgram == true
#guard (Pipeline.compileSafe sampleSighashNoneTerminalProgram).isOk == true

/-- **Wave 111B (Audit F9 — Honest Non-Vacuous `SIGHASH_NONE | FORKID` Terminal Witness):**
Proves that `sampleSighashNoneTerminalProgram` is:
1. Accepted by `WF.sighashModeUsageOK` as a terminal (`needsContinuation = false`) `0x42` method
   (and rejected if `needsContinuation = true`, confirming `WF` forbids `SIGHASH_NONE` continuations!),
2. Verified by `#guard` to pass BOTH `WF.programIsWF` and `Pipeline.compileSafe`, AND
3. Spendable under **ARBITRARY** transaction output lists `outs : List TxOutput` (yielding the exact
   same BIP-143 preimage with `ctx.hashOutputs = zeroHash32` regardless of `outs`)! -/
theorem sighashNone_terminal_wf_and_reachable :
    ANF.WF.sighashModeUsageOK true { checkPreimageFlags := [0x42] } false 0x42 = true ∧
    ANF.WF.sighashModeUsageOK true { checkPreimageFlags := [0x42] } true 0x42 = false ∧
    ∀ (outs1 outs2 : List TxOutput),
      let baseTx : SpendingTx := {
        version := 1
        inputs := [{ prevTxid := witTxid0, prevVout := 0, prevSatoshis := 5000, sequence := 0xfffffffe }]
        outputs := []
        locktime := 150
      }
      let sc := (Pipeline.compileSafe sampleSighashNoneTerminalProgram).toOption.getD ByteArray.empty
      ∃ ctx,
        txContextOfSpendingTx { baseTx with outputs := outs1 } 0 sc 0x42 = some ctx ∧
        txContextOfSpendingTx { baseTx with outputs := outs2 } 0 sc 0x42 = some ctx ∧
        ctx.hashOutputs = zeroHash32 ∧
        serializeBip143Preimage { baseTx with outputs := outs1 } 0 sc 0x42 =
          serializeBip143Preimage { baseTx with outputs := outs2 } 0 sc 0x42 := by
  refine ⟨rfl, rfl, fun outs1 outs2 => ?_⟩
  let baseTx : SpendingTx := {
    version := 1
    inputs := [{ prevTxid := witTxid0, prevVout := 0, prevSatoshis := 5000, sequence := 0xfffffffe }]
    outputs := []
    locktime := 150
  }
  let sc := (Pipeline.compileSafe sampleSighashNoneTerminalProgram).toOption.getD ByteArray.empty
  obtain ⟨hCtxEq, hPreEq⟩ := txContextOfSpendingTx_hashOutputs_none_independent_of_outputs baseTx 0 sc outs1 outs2
  have hInp : ({ baseTx with outputs := outs1 } : SpendingTx).inputs[0]? =
      some { prevTxid := witTxid0, prevVout := 0, prevSatoshis := 5000, sequence := 0xfffffffe } := rfl
  cases hC : txContextOfSpendingTx { baseTx with outputs := outs1 } 0 sc 0x42 with
  | none =>
      unfold txContextOfSpendingTx at hC
      rw [hInp] at hC; cases hC
  | some ctx =>
      have hHO := txContextOfSpendingTx_hashOutputs_none { baseTx with outputs := outs1 } 0 sc _ ctx hInp hC
      exact ⟨ctx, hC, hCtxEq.symm.trans hC, hHO, hPreEq⟩

-- Wave 97 (Deep-#3): Concrete `#guard` verification that `splitHashOutputsEpilogue` matches
-- EVERY compiler-emitted stateful continuation method across all 4 shipped stateful contracts
-- (`autoSingleForkId`, `autoWithChange`, and multi-output `addOutput` `autoMultiOutput`):
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w1Contract shippedAuctionBidMethod).body).isSome == true
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w2Contract shippedNftTransferMethod).body).isSome == true
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w3Contract shippedFtTransferMethod).body).isSome == true
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w3Contract shippedFtSendMethod).body).isSome == true
#guard (splitHashOutputsEpilogue (lowerStatefulMethodOf w3Contract shippedFtMergeMethod).body).isSome == true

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
-- Wave 68 zero-axiom audits:
#audit_axioms evalBindingsPS_hashOutputsEpilogue_commits
#audit_axioms compileHexSafe_complete_stateful_txBound_outputs_all_lowS
#audit_axioms compileHexSafe_complete_statefulDispatch_txBound_outputs_all_lowS
#audit_axioms compileHexSafe_complete_statefulDispatch_txBound_outputs_single_lowS
#audit_axioms encodeUInt64LE_inj
#audit_axioms encodeVarInt_prefix_inj
#audit_axioms serializeOutput_prefix_inj
#audit_axioms serializeOutputs_inj
#audit_axioms num2binEncode?_nat_eq_natToFixedLE
#audit_axioms encodeVarIntChecked_eq_encodeVarInt
#audit_axioms computeStateOutputChecked_eq_serializeOutput
#audit_axioms buildChangeOutputChecked_eq_serializeOutput
#audit_axioms decodeMinimalLE_num2binEncode?
#audit_axioms splitFixedStateFields_roundtrip_serializeAddOutputValsChecked
#audit_axioms shippedAuction_bid_txOutput_exact
#audit_axioms shippedSimpleNft_transfer_txOutputs_exact
#audit_axioms shippedFt_send_txOutputs_exact
#audit_axioms shippedFt_transfer_txOutputs_exact
#audit_axioms shippedFt_merge_compileHexSafe_txOutputs_exact
-- Wave 97 (Deep-#3) zero-axiom audits:
#audit_axioms txOutputs_exact_with_satoshis_of_hashOutputs_eq
#audit_axioms compileHexSafe_complete_stateful_txBound_exactOutputs_all_lowS
#audit_axioms compileHexSafe_complete_statefulDispatch_txBound_exactOutputs_all_lowS
#audit_axioms compileHexSafe_complete_statefulDispatch_txBound_exactOutput_single_lowS
-- Wave 108/111B (Audit F9) zero-axiom audits:
#audit_axioms txContextOfSpendingTx_hashOutputs_none
#audit_axioms compileHexSafe_complete_stateful_txBound_exactOutput_single_lowS
#audit_axioms txContextOfSpendingTx_hashOutputs_none_independent_of_outputs
#audit_axioms sighashNone_terminal_wf_and_reachable

end StatefulOutputCapstones
end CompSim
end RunarVerification.Stack
