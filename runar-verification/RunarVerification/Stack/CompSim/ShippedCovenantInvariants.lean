import RunarVerification.Stack.CompSim.BsvConsensusLifting
import RunarVerification.Stack.CompSim.BsvConsensusStatic
import RunarVerification.Stack.CompSim.Bip143TxDerivation
import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone
import RunarVerification.AxiomAuditCmd

/-!
# Wave 64a: Shipped Covenant Invariants (`Escrow`, `CovenantVault`, `CrossCovenantRef`, `OrdinalNFT` / `BSV21Token`)

Zero-compiler-axiom, zero-`sorry`, zero-`native_decide` formal security proofs connecting four
additional shipped Rúnar production contracts directly to **`Pipeline.compileHexSafe`**,
**`runBsvConsensusBytes`** (BIP-62 `MINIMALDATA` + `CLEANSTACK` + `SIGHASH_FORKID` + `NULLFAIL`),
and concrete **`SpendingTx`** transaction commitments:

1. **Shipped `Escrow` (`examples/ts/escrow/Escrow.runar.ts`, `conformance/tests/escrow/expected-ir.json`):**
   - Two public methods: `release(sellerSig, arbiterSig)` (`sel = 0`) and `refund(buyerSig, arbiterSig)` (`sel = 1`).
   - Exact biconditional specs on `Pipeline.compileHexSafe` + `runBsvConsensusBytes`:
     - `release` accepts iff `checkSig sellerSig seller = true ∧ checkSig arbiterSig arbiter = true`.
     - `refund` accepts iff `checkSig buyerSig buyer = true ∧ checkSig arbiterSig arbiter = true`.
     - **No unilateral spend (`shippedEscrow_arbiter_required`):** without a valid `arbiter` signature,
       neither `release` nor `refund` can ever accept.

2. **Shipped `CovenantVault` (`examples/ts/covenant-vault/CovenantVault.runar.ts`, `conformance/tests/covenant-vault/expected-ir.json`):**
   - Single public method `spend(sig, txPreimage)` enforcing owner `checkSig`, `checkPreimage`
     (`OP_PUSH_TX`), and `hash256(num2bin(minAmount, 8) ++ 0x1976a914 ++ recipient ++ 0x88ac) = extractOutputHash(txPreimage)`.
   - Lifted onto `Pipeline.compileHexSafe` + `runBsvConsensusBytes` (`shippedCovenantVault_compileHexSafe_bsvConsensus_implies_spec`)
     and bridged directly to a live `SpendingTx` under `SIGHASH_ALL | FORKID`
     (`shippedCovenantVault_spendingTx_output_commitment`): any accepted spend binds
     `Crypto.hash256 expectedP2pkhOutput = Crypto.hash256 (serializeOutputs tx.outputs)`.

3. **Shipped `CrossCovenantRef` (`examples/ts/cross-covenant/CrossCovenantRef.runar.ts`, `conformance/tests/cross-covenant/expected-ir.json`):**
   - Two sig-free public methods: `verifyAndExtract(referencedOutput, expectedStateRoot, stateRootOffset)`
     (`sel = 0`) and `verifyAndExtractNumeric(referencedOutput, expectedValue, valueOffset, valueLen)` (`sel = 1`).
   - Lifted onto `Pipeline.compileHexSafe` + `runBsvConsensusBytes` proving BOTH hash authenticity
     (`Crypto.hash256 referencedOutput = sourceScriptHash`) AND exact byte-slice / script-number extraction!

4. **Shipped `OrdinalNFT` / `BSV21Token` (`examples/ts/ordinal-nft/OrdinalNFT.runar.ts`, `examples/ts/bsv21-token/BSV21Token.runar.ts`):**
   - Models the exact `1sat` Ordinals / BSV-21 inscription envelope
     `OP_FALSE OP_IF "ord" OP_1 <contentType> OP_0 <payload> OP_ENDIF` appended to a P2PKH locking script.
   - Proves BIP-62 `MINIMALDATA` preservation (`ordinalP2PKH_withInscription_minimalData`),
     dead-code envelope semantics (`runOps_ordinalInscriptionEnvelope_noop`), and exact
     `runBsvConsensusBytes` + `CLEANSTACK` biconditional equivalence
     (`ordinalP2PKH_withInscription_bsvConsensus_iff`): appending any inscription envelope
     never bypasses or alters the P2PKH spending condition (`hash160 pk = pubKeyHash ∧ checkSig sig pk = true`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ShippedCovenantInvariants

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Script.Parse
open RunarVerification.Pipeline
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CleanStackParsed
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting
open RunarVerification.Stack.CompSim.Bip143TxDerivation

private theorem byteArray_toList_eq_iff_sc (a b : ByteArray) :
    a.toList = b.toList ↔ a = b := by
  constructor
  · intro h
    rw [byteArray_toList_eq_data_toList, byteArray_toList_eq_data_toList] at h
    cases a; cases b
    simp only at h
    congr
    exact Array.ext' h
  · intro h; subst h; rfl

private theorem toOption_isSome_eq_isOk_sc {ε α : Type} (e : Except ε α) :
    (Except.toOption e).isSome = e.isOk := by
  cases e <;> rfl

/-! ## Part 1: Shipped `Escrow` (`release` + `refund`) -/

def shippedEscrowReleaseMethod : ANFMethod :=
  { name := "release"
    params := [ { name := "sellerSig", type := .sig }, { name := "arbiterSig", type := .sig } ]
    body :=
      [ ⟨"t0", .loadParam "sellerSig", none⟩
      , ⟨"t1", .loadProp "seller", none⟩
      , ⟨"t2", .call "checkSig" ["t0", "t1"], none⟩
      , ⟨"t3", .assert "t2", none⟩
      , ⟨"t4", .loadParam "arbiterSig", none⟩
      , ⟨"t5", .loadProp "arbiter", none⟩
      , ⟨"t6", .call "checkSig" ["t4", "t5"], none⟩
      , ⟨"t7", .assert "t6", none⟩ ]
    isPublic := true }

def shippedEscrowRefundMethod : ANFMethod :=
  { name := "refund"
    params := [ { name := "buyerSig", type := .sig }, { name := "arbiterSig", type := .sig } ]
    body :=
      [ ⟨"t0", .loadParam "buyerSig", none⟩
      , ⟨"t1", .loadProp "buyer", none⟩
      , ⟨"t2", .call "checkSig" ["t0", "t1"], none⟩
      , ⟨"t3", .assert "t2", none⟩
      , ⟨"t4", .loadParam "arbiterSig", none⟩
      , ⟨"t5", .loadProp "arbiter", none⟩
      , ⟨"t6", .call "checkSig" ["t4", "t5"], none⟩
      , ⟨"t7", .assert "t6", none⟩ ]
    isPublic := true }

/-- Exact ANF IR of shipped `examples/ts/escrow/Escrow.runar.ts`
(matching `conformance/tests/escrow/expected-ir.json`) with deployed constructor pubkeys. -/
def shippedEscrowProg (buyer seller arbiter : ByteArray) : ANFProgram :=
  { contractName := "Escrow"
    properties :=
      [ { name := "buyer", type := .pubKey, readonly := true, initialValue := some (.bytes buyer) }
      , { name := "seller", type := .pubKey, readonly := true, initialValue := some (.bytes seller) }
      , { name := "arbiter", type := .pubKey, readonly := true, initialValue := some (.bytes arbiter) } ]
    methods := [shippedEscrowReleaseMethod, shippedEscrowRefundMethod] }

/-- Exact ANF semantics of `Escrow.release`: succeeds iff BOTH seller and arbiter sign. -/
theorem shippedEscrow_release_anf_iff
    (buyer seller arbiter sellerSig arbiterSig : ByteArray) :
    (ANF.Eval.evalBindingsP (shippedEscrowProg buyer seller arbiter).methods
      { params := [("sellerSig", .vBytes sellerSig), ("arbiterSig", .vBytes arbiterSig)]
        props := [("buyer", .vBytes buyer), ("seller", .vBytes seller), ("arbiter", .vBytes arbiter)] }
      shippedEscrowReleaseMethod.body).isOk = true ↔
      (Crypto.checkSig sellerSig seller = true ∧ Crypto.checkSig arbiterSig arbiter = true) := by
  simp only [shippedEscrowProg, shippedEscrowReleaseMethod, ANF.Eval.evalBindingsP,
    ANF.Eval.evalValueP, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.resolveRef, ANF.Eval.State.addBinding,
    ANF.Eval.lookupRef, ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?,
    List.find?, List.filter_nil, List.contains_nil, Bool.false_eq_true, ↓reduceIte,
    List.mapM, List.mapM.loop, List.reverse, List.reverseAux,
    Option.map, Bind.bind, Except.bind, Pure.pure, Except.pure,
    String.reduceBEq, beq_self_eq_true]
  cases h1 : Crypto.checkSigTx ByteArray.empty sellerSig seller <;>
    cases h2 : Crypto.checkSigTx ByteArray.empty arbiterSig arbiter <;>
    simp [h1, h2, Crypto.checkSig, Except.isOk, Except.toBool]

/-- Exact ANF semantics of `Escrow.refund`: succeeds iff BOTH buyer and arbiter sign. -/
theorem shippedEscrow_refund_anf_iff
    (buyer seller arbiter buyerSig arbiterSig : ByteArray) :
    (ANF.Eval.evalBindingsP (shippedEscrowProg buyer seller arbiter).methods
      { params := [("buyerSig", .vBytes buyerSig), ("arbiterSig", .vBytes arbiterSig)]
        props := [("buyer", .vBytes buyer), ("seller", .vBytes seller), ("arbiter", .vBytes arbiter)] }
      shippedEscrowRefundMethod.body).isOk = true ↔
      (Crypto.checkSig buyerSig buyer = true ∧ Crypto.checkSig arbiterSig arbiter = true) := by
  simp only [shippedEscrowProg, shippedEscrowRefundMethod, ANF.Eval.evalBindingsP,
    ANF.Eval.evalValueP, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.resolveRef, ANF.Eval.State.addBinding,
    ANF.Eval.lookupRef, ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?,
    List.find?, List.filter_nil, List.contains_nil, Bool.false_eq_true, ↓reduceIte,
    List.mapM, List.mapM.loop, List.reverse, List.reverseAux,
    Option.map, Bind.bind, Except.bind, Pure.pure, Except.pure,
    String.reduceBEq, beq_self_eq_true]
  cases h1 : Crypto.checkSigTx ByteArray.empty buyerSig buyer <;>
    cases h2 : Crypto.checkSigTx ByteArray.empty arbiterSig arbiter <;>
    simp [h1, h2, Crypto.checkSig, Except.isOk, Except.toBool]

/-- **Wave 64a Theorem 1a (Shipped `Escrow.release` on `compileHexSafe` + `runBsvConsensusBytes`):** -/
theorem shippedEscrow_release_compileHexSafe_bsvConsensus_iff
    (env : BsvConsensusEnv)
    (buyer seller arbiter sellerSig arbiterSig : ByteArray) (hex : String)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe (shippedEscrowProg buyer seller arbiter) = .ok hex)
    (hDisp : compSimDispatchVerifiedB (shippedEscrowProg buyer seller arbiter) = true)
    (hVer : checkCompileHexCompleteDispatch (shippedEscrowProg buyer seller arbiter) = true)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusBytesAligned env bytes
        { stack := [.vBigint 0, .vBytes arbiterSig, .vBytes sellerSig], altstack := [] }) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (scriptAcceptsClean (runBsvConsensusBytes env bytes
        { stack := [.vBigint 0, .vBytes arbiterSig, .vBytes sellerSig], altstack := [] }) = true ↔
        (Crypto.checkSig sellerSig seller = true ∧ Crypto.checkSig arbiterSig arbiter = true)) := by
  let p := shippedEscrowProg buyer seller arbiter
  let initAnf : ANF.Eval.State :=
    { params := [("sellerSig", .vBytes sellerSig), ("arbiterSig", .vBytes arbiterSig)]
      props := [("buyer", .vBytes buyer), ("seller", .vBytes seller), ("arbiter", .vBytes arbiter)] }
  let initStk : StackState := { stack := [.vBytes arbiterSig, .vBytes sellerSig], altstack := [] }
  have hSel : 0 < (p.methods.filter (·.isPublic)).length := by simp [p, shippedEscrowProg, shippedEscrowReleaseMethod, shippedEscrowRefundMethod]
  have hInv : StackInv (((p.methods.filter (·.isPublic))[0]'hSel).params.map (fun q => some q.name)).reverse
      initAnf initStk := by
    refine ⟨rfl, fun i name hi => ?_, rfl⟩
    rcases i with _ | (_ | _)
    · change ([some "arbiterSig", some "sellerSig"] : List (Option String))[0]? = some (some name) at hi
      cases hi; rfl
    · change ([some "arbiterSig", some "sellerSig"] : List (Option String))[1]? = some (some name) at hi
      cases hi; rfl
    · change ([some "arbiterSig", some "sellerSig"] : List (Option String))[_ + 2]? = some (some name) at hi
      simp at hi
  have hT : TypedEnv [("sellerSig", .tBytes), ("arbiterSig", .tBytes)] initAnf := by
    intro x ty hF
    unfold lookupType at hF
    by_cases h1 : x = "sellerSig"
    · subst h1; simp only [List.find?, beq_self_eq_true, Option.map, Option.some.injEq] at hF
      subst hF; exact ⟨.vBytes sellerSig, rfl, trivial⟩
    · have h1f : ("sellerSig" == x) = false := beq_false_of_ne (Ne.symm h1)
      by_cases h2 : x = "arbiterSig"
      · subst h2; simp only [List.find?, h1f, beq_self_eq_true, Option.map, Option.some.injEq] at hF
        subst hF; exact ⟨.vBytes arbiterSig, rfl, trivial⟩
      · have h2f : ("arbiterSig" == x) = false := beq_false_of_ne (Ne.symm h2)
        simp [List.find?, h1f, h2f] at hF
  have hProps : PropsMatch p.properties initAnf := by
    intro n prop hF
    simp only [p, shippedEscrowProg, List.find?] at hF
    by_cases h1 : n = "buyer"
    · subst h1; simp only [decide_true, Option.some.injEq] at hF; subst hF
      exact ⟨.vBytes buyer, rfl, rfl⟩
    · have h1f : decide ("buyer" = n) = false := decide_eq_false (Ne.symm h1)
      by_cases h2 : n = "seller"
      · subst h2; simp only [h1f, decide_true, Option.some.injEq] at hF; subst hF
        exact ⟨.vBytes seller, rfl, rfl⟩
      · have h2f : decide ("seller" = n) = false := decide_eq_false (Ne.symm h2)
        by_cases h3 : n = "arbiter"
        · subst h3; simp only [h1f, h2f, decide_true, Option.some.injEq] at hF; subst hF
          exact ⟨.vBytes arbiter, rfl, rfl⟩
        · have h3f : decide ("arbiter" = n) = false := decide_eq_false (Ne.symm h3)
          simp [h1f, h2f, h3f] at hF
  have hParams : ParamsBound (((p.methods.filter (·.isPublic))[0]'hSel).params.map (·.name)) initAnf := by
    intro name hMem
    change name ∈ ["sellerSig", "arbiterSig"] at hMem
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hMem
    rcases hMem with rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[0]'hSel) initStk := by
    intro idx hi
    rcases idx with _ | (_ | k)
    · exact ⟨.vBytes sellerSig, rfl, by
        simp [p, shippedEscrowProg, shippedEscrowReleaseMethod, shippedEscrowRefundMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · exact ⟨.vBytes arbiterSig, rfl, by
        simp [p, shippedEscrowProg, shippedEscrowReleaseMethod, shippedEscrowRefundMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · change k + 2 < 2 at hi; omega
  obtain ⟨bytes, hHex, hMin, hAcc, _⟩ :=
    compileHexSafe_complete_dispatch_bsvConsensus_acceptAgreesClean env p hex 0 hSel
      [("sellerSig", .tBytes), ("arbiterSig", .tBytes)] initAnf initStk
      hPG hCompileHex hDisp hVer rfl hInv rfl hT hProps hParams hGates hCleanPrefix hAligned
  refine ⟨bytes, hHex, hMin, ?_⟩
  unfold acceptAgreesClean at hAcc
  rw [toOption_isSome_eq_isOk_sc] at hAcc
  exact hAcc.symm.trans (shippedEscrow_release_anf_iff buyer seller arbiter sellerSig arbiterSig)

/-- **Wave 64a Theorem 1b (Shipped `Escrow.refund` on `compileHexSafe` + `runBsvConsensusBytes`):** -/
theorem shippedEscrow_refund_compileHexSafe_bsvConsensus_iff
    (env : BsvConsensusEnv)
    (buyer seller arbiter buyerSig arbiterSig : ByteArray) (hex : String)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe (shippedEscrowProg buyer seller arbiter) = .ok hex)
    (hDisp : compSimDispatchVerifiedB (shippedEscrowProg buyer seller arbiter) = true)
    (hVer : checkCompileHexCompleteDispatch (shippedEscrowProg buyer seller arbiter) = true)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusBytesAligned env bytes
        { stack := [.vBigint 1, .vBytes arbiterSig, .vBytes buyerSig], altstack := [] }) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (scriptAcceptsClean (runBsvConsensusBytes env bytes
        { stack := [.vBigint 1, .vBytes arbiterSig, .vBytes buyerSig], altstack := [] }) = true ↔
        (Crypto.checkSig buyerSig buyer = true ∧ Crypto.checkSig arbiterSig arbiter = true)) := by
  let p := shippedEscrowProg buyer seller arbiter
  let initAnf : ANF.Eval.State :=
    { params := [("buyerSig", .vBytes buyerSig), ("arbiterSig", .vBytes arbiterSig)]
      props := [("buyer", .vBytes buyer), ("seller", .vBytes seller), ("arbiter", .vBytes arbiter)] }
  let initStk : StackState := { stack := [.vBytes arbiterSig, .vBytes buyerSig], altstack := [] }
  have hSel : 1 < (p.methods.filter (·.isPublic)).length := by simp [p, shippedEscrowProg, shippedEscrowReleaseMethod, shippedEscrowRefundMethod]
  have hInv : StackInv (((p.methods.filter (·.isPublic))[1]'hSel).params.map (fun q => some q.name)).reverse
      initAnf initStk := by
    refine ⟨rfl, fun i name hi => ?_, rfl⟩
    rcases i with _ | (_ | _)
    · change ([some "arbiterSig", some "buyerSig"] : List (Option String))[0]? = some (some name) at hi
      cases hi; rfl
    · change ([some "arbiterSig", some "buyerSig"] : List (Option String))[1]? = some (some name) at hi
      cases hi; rfl
    · change ([some "arbiterSig", some "buyerSig"] : List (Option String))[_ + 2]? = some (some name) at hi
      simp at hi
  have hT : TypedEnv [("buyerSig", .tBytes), ("arbiterSig", .tBytes)] initAnf := by
    intro x ty hF
    unfold lookupType at hF
    by_cases h1 : x = "buyerSig"
    · subst h1; simp only [List.find?, beq_self_eq_true, Option.map, Option.some.injEq] at hF
      subst hF; exact ⟨.vBytes buyerSig, rfl, trivial⟩
    · have h1f : ("buyerSig" == x) = false := beq_false_of_ne (Ne.symm h1)
      by_cases h2 : x = "arbiterSig"
      · subst h2; simp only [List.find?, h1f, beq_self_eq_true, Option.map, Option.some.injEq] at hF
        subst hF; exact ⟨.vBytes arbiterSig, rfl, trivial⟩
      · have h2f : ("arbiterSig" == x) = false := beq_false_of_ne (Ne.symm h2)
        simp [List.find?, h1f, h2f] at hF
  have hProps : PropsMatch p.properties initAnf := by
    intro n prop hF
    simp only [p, shippedEscrowProg, List.find?] at hF
    by_cases h1 : n = "buyer"
    · subst h1; simp only [decide_true, Option.some.injEq] at hF; subst hF
      exact ⟨.vBytes buyer, rfl, rfl⟩
    · have h1f : decide ("buyer" = n) = false := decide_eq_false (Ne.symm h1)
      by_cases h2 : n = "seller"
      · subst h2; simp only [h1f, decide_true, Option.some.injEq] at hF; subst hF
        exact ⟨.vBytes seller, rfl, rfl⟩
      · have h2f : decide ("seller" = n) = false := decide_eq_false (Ne.symm h2)
        by_cases h3 : n = "arbiter"
        · subst h3; simp only [h1f, h2f, decide_true, Option.some.injEq] at hF; subst hF
          exact ⟨.vBytes arbiter, rfl, rfl⟩
        · have h3f : decide ("arbiter" = n) = false := decide_eq_false (Ne.symm h3)
          simp [h1f, h2f, h3f] at hF
  have hParams : ParamsBound (((p.methods.filter (·.isPublic))[1]'hSel).params.map (·.name)) initAnf := by
    intro name hMem
    change name ∈ ["buyerSig", "arbiterSig"] at hMem
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hMem
    rcases hMem with rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[1]'hSel) initStk := by
    intro idx hi
    rcases idx with _ | (_ | k)
    · exact ⟨.vBytes buyerSig, rfl, by
        simp [p, shippedEscrowProg, shippedEscrowReleaseMethod, shippedEscrowRefundMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · exact ⟨.vBytes arbiterSig, rfl, by
        simp [p, shippedEscrowProg, shippedEscrowReleaseMethod, shippedEscrowRefundMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · change k + 2 < 2 at hi; omega
  obtain ⟨bytes, hHex, hMin, hAcc, _⟩ :=
    compileHexSafe_complete_dispatch_bsvConsensus_acceptAgreesClean env p hex 1 hSel
      [("buyerSig", .tBytes), ("arbiterSig", .tBytes)] initAnf initStk
      hPG hCompileHex hDisp hVer rfl hInv rfl hT hProps hParams hGates hCleanPrefix hAligned
  refine ⟨bytes, hHex, hMin, ?_⟩
  unfold acceptAgreesClean at hAcc
  rw [toOption_isSome_eq_isOk_sc] at hAcc
  exact hAcc.symm.trans (shippedEscrow_refund_anf_iff buyer seller arbiter buyerSig arbiterSig)

/-- **Wave 64a Theorem 1c (No Unilateral Escrow Spend):**
If the arbiter has NOT signed (`Crypto.checkSig arbiterSig arbiter = false`), NEITHER `release`
NOR `refund` can accept on the compiled `Escrow` locking script! -/
theorem shippedEscrow_arbiter_required
    (env : BsvConsensusEnv)
    (buyer seller arbiter partySig arbiterSig : ByteArray) (hex : String) (isRefund : Bool)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe (shippedEscrowProg buyer seller arbiter) = .ok hex)
    (hDisp : compSimDispatchVerifiedB (shippedEscrowProg buyer seller arbiter) = true)
    (hVer : checkCompileHexCompleteDispatch (shippedEscrowProg buyer seller arbiter) = true)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hNoArb : Crypto.checkSig arbiterSig arbiter = false)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusBytesAligned env bytes
        { stack := [.vBigint (if isRefund then 1 else 0), .vBytes arbiterSig, .vBytes partySig], altstack := [] }) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean (runBsvConsensusBytes env bytes
        { stack := [.vBigint (if isRefund then 1 else 0), .vBytes arbiterSig, .vBytes partySig], altstack := [] }) = false := by
  cases isRefund with
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hAligned ⊢
      obtain ⟨bytes, hHex, _, hIff⟩ :=
        shippedEscrow_release_compileHexSafe_bsvConsensus_iff env buyer seller arbiter partySig arbiterSig hex
          hPG hCompileHex hDisp hVer hCleanPrefix hAligned
      refine ⟨bytes, hHex, ?_⟩
      cases hA : scriptAcceptsClean (runBsvConsensusBytes env bytes
          { stack := [.vBigint 0, .vBytes arbiterSig, .vBytes partySig], altstack := [] }) with
      | false => rfl
      | true =>
          have hSpec := hIff.mp hA
          rw [hNoArb] at hSpec; cases hSpec.2
  | true =>
      simp only [↓reduceIte] at hAligned ⊢
      obtain ⟨bytes, hHex, _, hIff⟩ :=
        shippedEscrow_refund_compileHexSafe_bsvConsensus_iff env buyer seller arbiter partySig arbiterSig hex
          hPG hCompileHex hDisp hVer hCleanPrefix hAligned
      refine ⟨bytes, hHex, ?_⟩
      cases hA : scriptAcceptsClean (runBsvConsensusBytes env bytes
          { stack := [.vBigint 1, .vBytes arbiterSig, .vBytes partySig], altstack := [] }) with
      | false => rfl
      | true =>
          have hSpec := hIff.mp hA
          rw [hNoArb] at hSpec; cases hSpec.2

/-! ## Part 2: Shipped `CovenantVault` (`spend` + `SpendingTx` Output Commitment) -/

/-- Expected serialized P2PKH output bytes for `(minAmount, recipient)` matching
`examples/ts/covenant-vault/CovenantVault.runar.ts`:
`num2bin(minAmount, 8) ++ 0x1976a914 ++ recipient ++ 0x88ac`. -/
def covenantVaultExpectedOutput? (recipient : ByteArray) (minAmount : Int) : Option ByteArray :=
  match RunarVerification.Stack.num2binEncode? minAmount 8 with
  | some amt8 =>
      some (amt8 ++ (ByteArray.mk #[0x19, 0x76, 0xa9, 0x14] ++ recipient ++ ByteArray.mk #[0x88, 0xac]))
  | none => none

/-- Independent semantic specification of shipped `CovenantVault.spend`:
1. Valid owner ECDSA signature (`Crypto.checkSig sig owner = true`),
2. Valid BIP-143 preimage (`Crypto.checkPreimage pre = true`, `pre.size ≥ 40`),
3. Exact serialized P2PKH output `expectedOutput` for `(minAmount, recipient)` whose double-SHA256
   matches `extractOutputHash pre` (`pre.extract (pre.size - 40) (pre.size - 8)`). -/
def ShippedCovenantVaultSpec
    (owner recipient : ByteArray) (minAmount : Int) (sig pre : ByteArray)
    (txCtx : ByteArray := ByteArray.empty) : Prop :=
  Crypto.checkSigTx txCtx sig owner = true ∧
  Crypto.checkPreimageTx txCtx pre = true ∧
  pre.size ≥ 40 ∧
  ∃ outBytes : ByteArray,
    covenantVaultExpectedOutput? recipient minAmount = some outBytes ∧
    Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8)

def shippedCovenantVaultSpendMethod : ANFMethod :=
  { name := "spend"
    params := [ { name := "sig", type := .sig }, { name := "txPreimage", type := .sigHashPreimage } ]
    body :=
      [ ⟨"t0", .loadParam "sig", none⟩
      , ⟨"t1", .loadProp "owner", none⟩
      , ⟨"t2", .call "checkSig" ["t0", "t1"], none⟩
      , ⟨"t3", .assert "t2", none⟩
      , ⟨"t4", .loadParam "txPreimage", none⟩
      , ⟨"t5", .checkPreimage "t4" none .lowS, none⟩
      , ⟨"t6", .assert "t5", none⟩
      , ⟨"t7", .loadConst (.bytes (ByteArray.mk #[0x19, 0x76, 0xa9, 0x14])), none⟩
      , ⟨"t8", .loadProp "recipient", none⟩
      , ⟨"t9", .call "cat" ["t7", "t8"], none⟩
      , ⟨"t10", .loadConst (.bytes (ByteArray.mk #[0x88, 0xac])), none⟩
      , ⟨"t11", .call "cat" ["t9", "t10"], none⟩
      , ⟨"p2pkhScript", .loadConst (.refAlias "t11"), none⟩
      , ⟨"t12", .loadProp "minAmount", none⟩
      , ⟨"t13", .loadConst (.int 8), none⟩
      , ⟨"t14", .call "num2bin" ["t12", "t13"], none⟩
      , ⟨"t15", .call "cat" ["t14", "p2pkhScript"], none⟩
      , ⟨"expectedOutput", .loadConst (.refAlias "t15"), none⟩
      , ⟨"t16", .call "hash256" ["expectedOutput"], none⟩
      , ⟨"t17", .loadParam "txPreimage", none⟩
      , ⟨"t18", .call "extractOutputHash" ["t17"], none⟩
      , ⟨"t19", .binOp "===" "t16" "t18" (some "bytes"), none⟩
      , ⟨"t20", .assert "t19", none⟩ ]
    isPublic := true }

/-- Exact ANF IR of shipped `examples/ts/covenant-vault/CovenantVault.runar.ts`
(matching `conformance/tests/covenant-vault/expected-ir.json`) with deployed constructor args. -/
def shippedCovenantVaultProg (owner recipient : ByteArray) (minAmount : Int) : ANFProgram :=
  { contractName := "CovenantVault"
    properties :=
      [ { name := "owner", type := .pubKey, readonly := true, initialValue := some (.bytes owner) }
      , { name := "recipient", type := .addr, readonly := true, initialValue := some (.bytes recipient) }
      , { name := "minAmount", type := .bigint, readonly := true, initialValue := some (.int minAmount) } ]
    methods := [shippedCovenantVaultSpendMethod] }

private theorem callBuiltin?_hash256_eq (a : ByteArray) :
    ANF.Eval.callBuiltin? "hash256" [.vBytes a] = .ok (some (.vBytes (Crypto.hash256 a))) := rfl

private theorem callBuiltin?_bin2num_eq (bs : ByteArray) :
    ANF.Eval.callBuiltin? "bin2num" [.vBytes bs] =
      .ok (some (.vBigint (RunarVerification.Stack.decodeMinimalLE bs))) := rfl

private theorem callBuiltinStateful?_checkSig_eq
    (cp : ByteArray) (sig pk txCtx : ByteArray) {hs : Bool} :
    ANF.Eval.callBuiltinStateful? cp "checkSig" [.vBytes sig, .vBytes pk] txCtx hs =
      .ok (some (.vBool (Crypto.checkSigTx txCtx sig pk))) := by
  unfold ANF.Eval.callBuiltinStateful?
  rw [show ("checkSig".startsWith "extract") = false by decide +kernel]
  rfl

private theorem callBuiltinStateful?_cat_eq
    (cp : ByteArray) (a b txCtx : ByteArray) {hs : Bool} :
    ANF.Eval.callBuiltinStateful? cp "cat" [.vBytes a, .vBytes b] txCtx hs =
      .ok (some (.vBytes (a ++ b))) := rfl

private theorem callBuiltinStateful?_hash256_eq
    (cp : ByteArray) (a txCtx : ByteArray) {hs : Bool} :
    ANF.Eval.callBuiltinStateful? cp "hash256" [.vBytes a] txCtx hs =
      .ok (some (.vBytes (Crypto.hash256 a))) := by
  unfold ANF.Eval.callBuiltinStateful?
  rw [show ("hash256".startsWith "extract") = false by decide +kernel]
  rfl

private theorem callBuiltinStateful?_num2bin8_eq
    (cp : ByteArray) (n : Int) (txCtx : ByteArray) {hs : Bool} :
    ANF.Eval.callBuiltinStateful? cp "num2bin" [.vBigint n, .vBigint 8] txCtx hs =
      match RunarVerification.Stack.num2binEncode? n 8 with
      | some out => .ok (some (.vBytes out))
      | none => .error (.typeError "num2bin value does not fit byte length") := by
  unfold ANF.Eval.callBuiltinStateful?
  rw [show ("num2bin".startsWith "extract") = false by decide +kernel]
  rfl

private theorem callBuiltinStateful?_extractOutputHash_eq
    (cp : ByteArray) (pre txCtx : ByteArray) {hs : Bool} :
    ANF.Eval.callBuiltinStateful? cp "extractOutputHash" [.vBytes pre] txCtx hs =
      if pre.size < 40 then .error (.unsupported "OP_SPLIT out of bounds")
      else .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
  unfold ANF.Eval.callBuiltinStateful?
  rw [show ("extractOutputHash".startsWith "extract") = true by decide +kernel]
  rfl

private theorem callBuiltin?_substr_eq (bs : ByteArray) (start len : Int) :
    ANF.Eval.callBuiltin? "substr" [.vBytes bs, .vBigint start, .vBigint len] =
      (if start < 0 then .error (.typeError "substr expects non-negative start")
       else if len < 0 then .error (.typeError "substr expects non-negative length")
       else if start.toNat + len.toNat > bs.size then .error (.typeError "substr out of bounds")
       else .ok (some (.vBytes (bs.extract start.toNat (start.toNat + len.toNat))))) := by
  cases start with
  | negSucc n =>
      have h1 : Int.negSucc n < 0 := Int.negSucc_lt_zero n
      simp only [h1, ↓reduceIte]
      cases n <;> rfl
  | ofNat n =>
      have h1 : ¬(Int.ofNat n < 0) := Int.not_lt.mpr (Int.natCast_nonneg n)
      cases len with
      | negSucc m =>
          have h2 : Int.negSucc m < 0 := Int.negSucc_lt_zero m
          simp only [h1, h2, ↓reduceIte]
          cases m <;> rfl
      | ofNat m =>
          have h2 : ¬(Int.ofNat m < 0) := Int.not_lt.mpr (Int.natCast_nonneg m)
          simp only [h1, h2, ↓reduceIte]
          rfl

/-- Exact ANF soundness of `CovenantVault.spend` (parameterized by per-transaction `txCtx`). -/
theorem shippedCovenantVault_anf_ok_implies_spec
    (owner recipient codePart sig pre : ByteArray) (minAmount : Int)
    (txCtx : ByteArray := ByteArray.empty)
    (hOk : (ANF.Eval.evalBindingsPS
      (shippedCovenantVaultProg owner recipient minAmount).properties
      false codePart
      (shippedCovenantVaultProg owner recipient minAmount).methods
      { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)]
        props := [("owner", .vBytes owner), ("recipient", .vBytes recipient), ("minAmount", .vBigint minAmount)]
        txCtx := txCtx }
      shippedCovenantVaultSpendMethod.body).isOk = true) :
    ShippedCovenantVaultSpec owner recipient minAmount sig pre txCtx := by
  simp only [shippedCovenantVaultProg, shippedCovenantVaultSpendMethod, ANF.Eval.evalBindingsPS,
    ANF.Eval.evalValuePS, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.resolveRef, ANF.Eval.State.addBinding,
    ANF.Eval.lookupRef, ANF.Eval.Value.asBytes?, ANF.Eval.evalBinOp,
    callBuiltinStateful?_checkSig_eq,
    List.find?, List.filter_nil, List.contains_nil, Bool.false_eq_true, ↓reduceIte,
    List.mapM, List.mapM.loop, List.reverse, List.reverseAux,
    Option.map, HOrElse.hOrElse, OrElse.orElse, Option.orElse,
    Bind.bind, Except.bind, Pure.pure, Except.pure,
    String.reduceBEq, beq_self_eq_true] at hOk
  cases hSig : Crypto.checkSigTx txCtx sig owner
  · rw [hSig] at hOk; simp [Except.isOk, Except.toBool] at hOk
  · rw [hSig] at hOk
    simp only [List.find?, List.filter_nil, List.contains_nil, String.reduceBEq, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte] at hOk
    cases hPre : Crypto.checkPreimageTx txCtx pre
    · rw [hPre] at hOk; simp [Except.isOk, Except.toBool] at hOk
    · rw [hPre] at hOk
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hOk
      cases hCast : Eval.castToBoolBytes pre
      · rw [hCast] at hOk; simp [Except.isOk, Except.toBool] at hOk
      · rw [hCast] at hOk
        simp only [List.find?, List.filter_nil, List.contains_nil, Bool.false_eq_true, ↓reduceIte,
          callBuiltinStateful?_cat_eq, callBuiltinStateful?_num2bin8_eq,
          String.reduceBEq, beq_self_eq_true] at hOk
        cases hN2b : RunarVerification.Stack.num2binEncode? minAmount 8 with
        | none => rw [hN2b] at hOk; simp [Except.isOk, Except.toBool] at hOk
        | some amt8 =>
            rw [hN2b] at hOk
            simp only [List.find?, List.filter_nil, List.contains_nil, Bool.false_eq_true, ↓reduceIte,
              callBuiltinStateful?_cat_eq, callBuiltinStateful?_hash256_eq,
              callBuiltinStateful?_extractOutputHash_eq,
              String.reduceBEq, beq_self_eq_true] at hOk
            by_cases hLt40 : pre.size < 40
            · simp [hLt40, Except.isOk, Except.toBool] at hOk
            · have hGe40 : pre.size ≥ 40 := Nat.le_of_not_lt hLt40
              simp only [hLt40, ↓reduceIte, List.find?, List.filter_nil, List.contains_nil,
                Bool.false_eq_true, String.reduceBEq, beq_self_eq_true] at hOk
              let outBytes := amt8 ++ (ByteArray.mk #[0x19, 0x76, 0xa9, 0x14] ++ recipient ++ ByteArray.mk #[0x88, 0xac])
              cases hEq : decide ((Crypto.hash256 outBytes).toList = (pre.extract (pre.size - 40) (pre.size - 8)).toList)
              · rw [hEq] at hOk; simp [Except.isOk, Except.toBool] at hOk
              · refine ⟨hSig, hPre, hGe40, outBytes, ?_, (byteArray_toList_eq_iff_sc _ _).mp (of_decide_eq_true hEq)⟩
                simp [covenantVaultExpectedOutput?, hN2b, outBytes]

/-- **Wave 64a / Wave 76B Theorem 2a (Shipped `CovenantVault.spend` on `compileHexSafe` + `runBsvConsensusBytes`,
per-transaction `PushTxOracleConsistentFor`):** -/
theorem shippedCovenantVault_compileHexSafe_bsvConsensus_implies_spec
    (env : BsvConsensusEnv)
    (owner recipient codePart stateTail sig pre : ByteArray) (minAmount : Int)
    (hex : String) (sp : StatefulBodySplit) (initialStack : StackState)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe (shippedCovenantVaultProg owner recipient minAmount) = .ok hex)
    (hVer : checkCompileHexCompleteStateful (shippedCovenantVaultProg owner recipient minAmount) = true)
    (hSplit : splitStatefulBody shippedCovenantVaultSpendMethod.body = some sp)
    (hUses : methodUsesCodePart (shippedCovenantVaultProg owner recipient minAmount).methods
      (shippedCovenantVaultProg owner recipient minAmount).properties
      shippedCovenantVaultSpendMethod = false)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (shippedCovenantVaultProg owner recipient minAmount)
      shippedCovenantVaultSpendMethod
      (methodUsesCodePart (shippedCovenantVaultProg owner recipient minAmount).methods
        (shippedCovenantVaultProg owner recipient minAmount).properties
        shippedCovenantVaultSpendMethod)
      codePart [("sig", .tBytes), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)]
        props := [("owner", .vBytes owner), ("recipient", .vBytes recipient), ("minAmount", .vBigint minAmount)]
        txCtx := initialStack.preimage }
      initialStack)
    (hGates : ParamsSatisfyGates (shippedCovenantVaultProg owner recipient minAmount)
      shippedCovenantVaultSpendMethod initialStack)
    (hCodeLen : codePart.size = compileHexPinLen (shippedCovenantVaultProg owner recipient minAmount))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf (shippedCovenantVaultProg owner recipient minAmount)) = [sm] →
      peelParamGates (shippedCovenantVaultProg owner recipient minAmount)
        shippedCovenantVaultSpendMethod sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes → BsvConsensusBytesAligned env bytes initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (scriptAcceptsClean (runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack) = true →
        ShippedCovenantVaultSpec owner recipient minAmount sig pre initialStack.preimage) := by
  let p := shippedCovenantVaultProg owner recipient minAmount
  have hPub : p.methods.filter (·.isPublic) = [shippedCovenantVaultSpendMethod] := rfl
  obtain ⟨bytes, hHex, hMin, hAcc, _⟩ :=
    compileHexSafe_complete_stateful_bsvConsensus_acceptAgreesClean_lowS env p shippedCovenantVaultSpendMethod
      [("sig", .tBytes), ("txPreimage", .tBytes)] codePart stateTail hex sp
      { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)]
        props := [("owner", .vBytes owner), ("recipient", .vBytes recipient), ("minAmount", .vBigint minAmount)]
        txCtx := initialStack.preimage }
      initialStack hPG hCompileHex hVer hPub hSplit rfl hOracle hEntry hGates hCodeLen hPinTop hCleanPrefix hAligned
  refine ⟨bytes, hHex, hMin, fun hAccept => ?_⟩
  unfold acceptAgreesClean at hAcc
  rw [toOption_isSome_eq_isOk_sc] at hAcc
  have hOk := hAcc.mpr hAccept
  rw [hUses] at hOk
  exact shippedCovenantVault_anf_ok_implies_spec owner recipient codePart sig pre minAmount initialStack.preimage hOk

/-- **Wave 76B Theorem 2a' (Zero-Oracle Tx-Bound `CovenantVault.spend` Capstone):**
Eliminates `PushTxOracleConsistent` / `PushTxOracleConsistentFor` completely by deriving
preimage binding directly from `AuthBackendTxBound ecdsaVerify` +
`EcdsaVerifySoundForAnyS ecdsaVerify (pushTxFlagByte sp.flag)` + a concrete BIP-143 `SpendingTx`! -/
theorem shippedCovenantVault_compileHexSafe_bsvConsensus_txBound_implies_spec
    (tx : SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) (flags : BsvExecFlags)
    (prevScriptCode realPre : ByteArray)
    (owner recipient codePart stateTail sig pre : ByteArray) (minAmount : Int)
    (hex : String) (sp : StatefulBodySplit) (initialStack : StackState)
    (hPG : flags.postGenesis = true)
    (hForkId : (pushTxFlagByte sp.flag &&& 0x40) ≠ 0)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify (pushTxFlagByte sp.flag) (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hRealPre : serializeBip143Preimage tx inputIdx prevScriptCode (pushTxFlagByte sp.flag) = some realPre)
    (hPreCtx : initialStack.preimage = encodeTxAuthKey tx inputIdx prevScriptCode (pushTxFlagByte sp.flag))
    (hCompileHex : Pipeline.compileHexSafe (shippedCovenantVaultProg owner recipient minAmount) = .ok hex)
    (hVer : checkCompileHexCompleteStateful (shippedCovenantVaultProg owner recipient minAmount) = true)
    (hSplit : splitStatefulBody shippedCovenantVaultSpendMethod.body = some sp)
    (hUses : methodUsesCodePart (shippedCovenantVaultProg owner recipient minAmount).methods
      (shippedCovenantVaultProg owner recipient minAmount).properties
      shippedCovenantVaultSpendMethod = false)
    (hEntry : StatefulEntryInv (shippedCovenantVaultProg owner recipient minAmount)
      shippedCovenantVaultSpendMethod
      (methodUsesCodePart (shippedCovenantVaultProg owner recipient minAmount).methods
        (shippedCovenantVaultProg owner recipient minAmount).properties
        shippedCovenantVaultSpendMethod)
      codePart [("sig", .tBytes), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)]
        props := [("owner", .vBytes owner), ("recipient", .vBytes recipient), ("minAmount", .vBigint minAmount)]
        txCtx := initialStack.preimage }
      initialStack)
    (hGates : ParamsSatisfyGates (shippedCovenantVaultProg owner recipient minAmount)
      shippedCovenantVaultSpendMethod initialStack)
    (hCodeLen : codePart.size = compileHexPinLen (shippedCovenantVaultProg owner recipient minAmount))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf (shippedCovenantVaultProg owner recipient minAmount)) = [sm] →
      peelParamGates (shippedCovenantVaultProg owner recipient minAmount)
        shippedCovenantVaultSpendMethod sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusBytesAligned
        (bsvConsensusEnvOfSpendingTx tx inputIdx (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) ecdsaVerify flags)
        bytes initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) ecdsaVerify flags
      (scriptAcceptsClean (runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack) = true →
        ShippedCovenantVaultSpec owner recipient minAmount sig pre initialStack.preimage) := by
  have hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag) := by
    rw [hPreCtx]
    exact (pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx prevScriptCode
      (pushTxFlagByte sp.flag) realPre hForkId hEcdsa hTxBound hRealPre).1
  let p := shippedCovenantVaultProg owner recipient minAmount
  have hPub : p.methods.filter (·.isPublic) = [shippedCovenantVaultSpendMethod] := rfl
  obtain ⟨bytes, hHex, hMin, hAcc, _⟩ :=
    compileHexSafe_complete_stateful_acceptAgreesClean_lowS p shippedCovenantVaultSpendMethod
      [("sig", .tBytes), ("txPreimage", .tBytes)] codePart hex sp
      { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)]
        props := [("owner", .vBytes owner), ("recipient", .vBytes recipient), ("minAmount", .vBigint minAmount)]
        txCtx := initialStack.preimage }
      initialStack hCompileHex hVer hPub hSplit rfl hOracle hEntry hGates hCodeLen hPinTop
  refine ⟨bytes, hHex, hMin, fun hAccept => ?_⟩
  let env := bsvConsensusEnvOfSpendingTx tx inputIdx (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) ecdsaVerify flags
  have hRunEq : runBsvConsensusBytes env (bytes ++ ByteArray.mk #[0x6a] ++ stateTail) initialStack =
      Pipeline.Soundness.runParsedBytes bytes initialStack := by
    exact runBsvConsensusBytes_eq_runParsedBytes_of_aligned env bytes (some stateTail) initialStack
      hPG (hCleanPrefix bytes hHex) (hAligned bytes hHex)
  rw [hRunEq] at hAccept
  unfold acceptAgreesClean at hAcc
  rw [toOption_isSome_eq_isOk_sc] at hAcc
  have hOk := hAcc.mpr hAccept
  rw [hUses] at hOk
  exact shippedCovenantVault_anf_ok_implies_spec owner recipient codePart sig pre minAmount initialStack.preimage hOk

/-- **Wave 64a / Wave 76B Theorem 2b (`CovenantVault` Live `SpendingTx` Output Commitment):**
Whenever `ShippedCovenantVaultSpec` holds (for any `txCtx`) on a BIP-143 `SIGHASH_ALL | FORKID`
(`0x41`) preimage derived from a concrete `SpendingTx`, the spending transaction's serialized
outputs hash directly equals the double-SHA256 of the enforced `(minAmount, P2PKH(recipient))` output! -/
theorem shippedCovenantVault_spendingTx_output_commitment
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32)
    (owner recipient prevScriptCode sig : ByteArray) (minAmount : Int)
    (tx : SpendingTx) (inputIdx : Nat) (inp : TxInput) (ctx : TxContext)
    (txCtx : ByteArray := ByteArray.empty)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx prevScriptCode 0x41 = some ctx)
    (hSpec : ShippedCovenantVaultSpec owner recipient minAmount sig (TxContext.buildPreimage ctx) txCtx) :
    Crypto.checkSigTx txCtx sig owner = true ∧
    ∃ outBytes : ByteArray,
      covenantVaultExpectedOutput? recipient minAmount = some outBytes ∧
      Crypto.hash256 outBytes = Crypto.hash256 (serializeOutputs tx.outputs) := by
  have hV : ValidTxContext ctx :=
    validTxContext_of_spendingTx hHash32 tx inputIdx prevScriptCode 0x41 inp ctx hInp hTxid hCtx
  have hExt : (TxContext.buildPreimage ctx).extract
      ((TxContext.buildPreimage ctx).size - 40) ((TxContext.buildPreimage ctx).size - 8) = ctx.hashOutputs :=
    extractOutputHash_buildPreimage ctx hV
  have hAll : ctx.hashOutputs = Crypto.hash256 (serializeOutputs tx.outputs) :=
    txContextOfSpendingTx_hashOutputs_all tx inputIdx prevScriptCode inp ctx hInp hCtx
  obtain ⟨hSig, _, _, outBytes, hOut, hHash⟩ := hSpec
  exact ⟨hSig, outBytes, hOut, by rw [hHash, hExt, hAll]⟩

/-! ## Part 3: Shipped `CrossCovenantRef` (`verifyAndExtract` + `verifyAndExtractNumeric`) -/

def shippedCrossCovenantExtractMethod : ANFMethod :=
  { name := "verifyAndExtract"
    params :=
      [ { name := "referencedOutput", type := .byteString }
      , { name := "expectedStateRoot", type := .byteString }
      , { name := "stateRootOffset", type := .bigint } ]
    body :=
      [ ⟨"t0", .loadParam "referencedOutput", none⟩
      , ⟨"t1", .call "hash256" ["t0"], none⟩
      , ⟨"outputHash", .loadConst (.refAlias "t1"), none⟩
      , ⟨"t2", .loadProp "sourceScriptHash", none⟩
      , ⟨"t3", .binOp "===" "outputHash" "t2" (some "bytes"), none⟩
      , ⟨"t4", .assert "t3", none⟩
      , ⟨"t5", .loadParam "referencedOutput", none⟩
      , ⟨"t6", .loadParam "stateRootOffset", none⟩
      , ⟨"t7", .loadConst (.int 32), none⟩
      , ⟨"t8", .call "substr" ["t5", "t6", "t7"], none⟩
      , ⟨"stateRoot", .loadConst (.refAlias "t8"), none⟩
      , ⟨"t9", .loadParam "expectedStateRoot", none⟩
      , ⟨"t10", .binOp "===" "stateRoot" "t9" (some "bytes"), none⟩
      , ⟨"t11", .assert "t10", none⟩ ]
    isPublic := true }

def shippedCrossCovenantNumericMethod : ANFMethod :=
  { name := "verifyAndExtractNumeric"
    params :=
      [ { name := "referencedOutput", type := .byteString }
      , { name := "expectedValue", type := .bigint }
      , { name := "valueOffset", type := .bigint }
      , { name := "valueLen", type := .bigint } ]
    body :=
      [ ⟨"t0", .loadParam "referencedOutput", none⟩
      , ⟨"t1", .call "hash256" ["t0"], none⟩
      , ⟨"outputHash", .loadConst (.refAlias "t1"), none⟩
      , ⟨"t2", .loadProp "sourceScriptHash", none⟩
      , ⟨"t3", .binOp "===" "outputHash" "t2" (some "bytes"), none⟩
      , ⟨"t4", .assert "t3", none⟩
      , ⟨"t5", .loadParam "referencedOutput", none⟩
      , ⟨"t6", .loadParam "valueOffset", none⟩
      , ⟨"t7", .loadParam "valueLen", none⟩
      , ⟨"t8", .call "substr" ["t5", "t6", "t7"], none⟩
      , ⟨"valueBytes", .loadConst (.refAlias "t8"), none⟩
      , ⟨"t9", .call "bin2num" ["valueBytes"], none⟩
      , ⟨"value", .loadConst (.refAlias "t9"), none⟩
      , ⟨"t10", .loadParam "expectedValue", none⟩
      , ⟨"t11", .binOp "===" "value" "t10" none, none⟩
      , ⟨"t12", .assert "t11", none⟩ ]
    isPublic := true }

/-- Exact ANF IR of shipped `examples/ts/cross-covenant/CrossCovenantRef.runar.ts`
(matching `conformance/tests/cross-covenant/expected-ir.json`) with deployed `sourceScriptHash`. -/
def shippedCrossCovenantRefProg (sourceScriptHash : ByteArray) : ANFProgram :=
  { contractName := "CrossCovenantRef"
    properties :=
      [ { name := "sourceScriptHash", type := .sha256, readonly := true,
          initialValue := some (.bytes sourceScriptHash) } ]
    methods := [shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod] }

/-- Independent semantic spec of `CrossCovenantRef.verifyAndExtract`: -/
def ShippedCrossCovenantExtractSpec
    (sourceScriptHash referencedOutput expectedStateRoot : ByteArray) (stateRootOffset : Int) : Prop :=
  Crypto.hash256 referencedOutput = sourceScriptHash ∧
  0 ≤ stateRootOffset ∧
  stateRootOffset.toNat + 32 ≤ referencedOutput.size ∧
  referencedOutput.extract stateRootOffset.toNat (stateRootOffset.toNat + 32) = expectedStateRoot

/-- Independent semantic spec of `CrossCovenantRef.verifyAndExtractNumeric`: -/
def ShippedCrossCovenantNumericSpec
    (sourceScriptHash referencedOutput : ByteArray) (expectedValue valueOffset valueLen : Int) : Prop :=
  Crypto.hash256 referencedOutput = sourceScriptHash ∧
  0 ≤ valueOffset ∧
  0 ≤ valueLen ∧
  valueOffset.toNat + valueLen.toNat ≤ referencedOutput.size ∧
  Stack.decodeMinimalLE (referencedOutput.extract valueOffset.toNat (valueOffset.toNat + valueLen.toNat)) =
    expectedValue

theorem shippedCrossCovenantRef_verifyAndExtract_anf_iff
    (sourceScriptHash referencedOutput expectedStateRoot : ByteArray) (stateRootOffset : Int) :
    (ANF.Eval.evalBindingsP (shippedCrossCovenantRefProg sourceScriptHash).methods
      { params := [("referencedOutput", .vBytes referencedOutput),
                   ("expectedStateRoot", .vBytes expectedStateRoot),
                   ("stateRootOffset", .vBigint stateRootOffset)]
        props := [("sourceScriptHash", .vBytes sourceScriptHash)] }
      shippedCrossCovenantExtractMethod.body).isOk = true ↔
      ShippedCrossCovenantExtractSpec sourceScriptHash referencedOutput expectedStateRoot stateRootOffset := by
  simp only [shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, ANF.Eval.evalBindingsP,
    ANF.Eval.evalValueP, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.resolveRef, ANF.Eval.State.addBinding,
    ANF.Eval.lookupRef, callBuiltin?_hash256_eq, ANF.Eval.Value.asBytes?,
    ANF.Eval.evalBinOp, List.find?, List.filter_nil, List.contains_nil,
    Bool.false_eq_true, ↓reduceIte, List.mapM, List.mapM.loop,
    List.reverse, List.reverseAux, Option.map, HOrElse.hOrElse, OrElse.orElse, Option.orElse,
    Bind.bind, Except.bind, Pure.pure, Except.pure,
    String.reduceBEq, beq_self_eq_true]
  unfold ShippedCrossCovenantExtractSpec
  by_cases hH : (Crypto.hash256 referencedOutput).toList = sourceScriptHash.toList
  · have hH' : Crypto.hash256 referencedOutput = sourceScriptHash := (byteArray_toList_eq_iff_sc _ _).mp hH
    simp only [hH, decide_true, List.find?, List.filter_nil, List.contains_nil,
      Bool.false_eq_true, ↓reduceIte, callBuiltin?_substr_eq, String.reduceBEq, beq_self_eq_true]
    by_cases hNeg : stateRootOffset < 0
    · have hNotGe : ¬(0 ≤ stateRootOffset) := by omega
      simp [hNeg, hNotGe, Except.isOk, Except.toBool]
    · have hGe : 0 ≤ stateRootOffset := by omega
      have hNeg32 : ¬((32 : Int) < 0) := by omega
      simp only [hNeg, hNeg32, ↓reduceIte]
      have hToNat32 : (32 : Int).toNat = 32 := rfl
      rw [hToNat32]
      by_cases hOob : stateRootOffset.toNat + 32 > referencedOutput.size
      · have hNotLe : ¬(stateRootOffset.toNat + 32 ≤ referencedOutput.size) := by omega
        simp [hOob, hNotLe, Except.isOk, Except.toBool]
      · have hLe : stateRootOffset.toNat + 32 ≤ referencedOutput.size := by omega
        simp only [hOob, ↓reduceIte, List.find?, List.filter_nil, List.contains_nil,
          Bool.false_eq_true, String.reduceBEq, beq_self_eq_true]
        by_cases hEx : (referencedOutput.extract stateRootOffset.toNat (stateRootOffset.toNat + 32)).toList =
            expectedStateRoot.toList
        · have hEx' := (byteArray_toList_eq_iff_sc _ _).mp hEx
          simp [hH', hGe, hLe, hEx', Except.isOk, Except.toBool]
        · have hExNe : referencedOutput.extract stateRootOffset.toNat (stateRootOffset.toNat + 32) ≠ expectedStateRoot :=
            fun h => hEx (by rw [h])
          simp [hEx, hExNe, Except.isOk, Except.toBool]
  · have hHNe : Crypto.hash256 referencedOutput ≠ sourceScriptHash := fun h => hH (by rw [h])
    simp [hH, hHNe, Except.isOk, Except.toBool]

theorem shippedCrossCovenantRef_verifyAndExtractNumeric_anf_iff
    (sourceScriptHash referencedOutput : ByteArray) (expectedValue valueOffset valueLen : Int) :
    (ANF.Eval.evalBindingsP (shippedCrossCovenantRefProg sourceScriptHash).methods
      { params := [("referencedOutput", .vBytes referencedOutput),
                   ("expectedValue", .vBigint expectedValue),
                   ("valueOffset", .vBigint valueOffset),
                   ("valueLen", .vBigint valueLen)]
        props := [("sourceScriptHash", .vBytes sourceScriptHash)] }
      shippedCrossCovenantNumericMethod.body).isOk = true ↔
      ShippedCrossCovenantNumericSpec sourceScriptHash referencedOutput expectedValue valueOffset valueLen := by
  simp only [shippedCrossCovenantRefProg, shippedCrossCovenantNumericMethod, ANF.Eval.evalBindingsP,
    ANF.Eval.evalValueP, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.resolveRef, ANF.Eval.State.addBinding,
    ANF.Eval.lookupRef, callBuiltin?_hash256_eq,
    ANF.Eval.Value.asBytes?, ANF.Eval.evalBinOp, List.find?, List.filter_nil, List.contains_nil,
    Bool.false_eq_true, ↓reduceIte, List.mapM, List.mapM.loop,
    List.reverse, List.reverseAux, Option.map, HOrElse.hOrElse, OrElse.orElse, Option.orElse,
    Bind.bind, Except.bind, Pure.pure, Except.pure,
    String.reduceBEq, beq_self_eq_true]
  unfold ShippedCrossCovenantNumericSpec
  by_cases hH : (Crypto.hash256 referencedOutput).toList = sourceScriptHash.toList
  · have hH' : Crypto.hash256 referencedOutput = sourceScriptHash := (byteArray_toList_eq_iff_sc _ _).mp hH
    simp only [hH, decide_true, List.find?, List.filter_nil, List.contains_nil,
      Bool.false_eq_true, ↓reduceIte, callBuiltin?_substr_eq, String.reduceBEq, beq_self_eq_true]
    by_cases hNeg1 : valueOffset < 0
    · have hNotGe : ¬(0 ≤ valueOffset) := by omega
      simp [hNeg1, hNotGe, Except.isOk, Except.toBool]
    · have hGe1 : 0 ≤ valueOffset := by omega
      by_cases hNeg2 : valueLen < 0
      · have hNotGe : ¬(0 ≤ valueLen) := by omega
        simp [hNeg1, hNeg2, hNotGe, Except.isOk, Except.toBool]
      · have hGe2 : 0 ≤ valueLen := by omega
        simp only [hNeg1, hNeg2, ↓reduceIte]
        by_cases hOob : valueOffset.toNat + valueLen.toNat > referencedOutput.size
        · have hNotLe : ¬(valueOffset.toNat + valueLen.toNat ≤ referencedOutput.size) := by omega
          simp [hOob, hNotLe, Except.isOk, Except.toBool]
        · have hLe : valueOffset.toNat + valueLen.toNat ≤ referencedOutput.size := by omega
          simp only [hOob, ↓reduceIte, List.find?, List.filter_nil, List.contains_nil,
            Bool.false_eq_true, callBuiltin?_bin2num_eq, String.reduceBEq, beq_self_eq_true]
          by_cases hEq : Stack.decodeMinimalLE (referencedOutput.extract valueOffset.toNat (valueOffset.toNat + valueLen.toNat)) = expectedValue
          · simp [hEq, hH', hGe1, hGe2, hLe, Except.isOk, Except.toBool]
          · simp [hEq, Except.isOk, Except.toBool]
  · have hHNe : Crypto.hash256 referencedOutput ≠ sourceScriptHash := fun h => hH (by rw [h])
    simp [hH, hHNe, Except.isOk, Except.toBool]

/-- **Wave 64a Theorem 3a (`CrossCovenantRef.verifyAndExtract` on `compileHexSafe` + `runBsvConsensusBytes`):** -/
theorem shippedCrossCovenantRef_verifyAndExtract_compileHexSafe_bsvConsensus_iff
    (env : BsvConsensusEnv)
    (sourceScriptHash referencedOutput expectedStateRoot : ByteArray) (stateRootOffset : Int) (hex : String)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe (shippedCrossCovenantRefProg sourceScriptHash) = .ok hex)
    (hDisp : compSimDispatchVerifiedB (shippedCrossCovenantRefProg sourceScriptHash) = true)
    (hVer : checkCompileHexCompleteDispatch (shippedCrossCovenantRefProg sourceScriptHash) = true)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusBytesAligned env bytes
        { stack := [.vBigint 0, .vBigint stateRootOffset, .vBytes expectedStateRoot, .vBytes referencedOutput],
          altstack := [] }) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (scriptAcceptsClean (runBsvConsensusBytes env bytes
        { stack := [.vBigint 0, .vBigint stateRootOffset, .vBytes expectedStateRoot, .vBytes referencedOutput],
          altstack := [] }) = true ↔
        ShippedCrossCovenantExtractSpec sourceScriptHash referencedOutput expectedStateRoot stateRootOffset) := by
  let p := shippedCrossCovenantRefProg sourceScriptHash
  let initAnf : ANF.Eval.State :=
    { params := [("referencedOutput", .vBytes referencedOutput),
                 ("expectedStateRoot", .vBytes expectedStateRoot),
                 ("stateRootOffset", .vBigint stateRootOffset)]
      props := [("sourceScriptHash", .vBytes sourceScriptHash)] }
  let initStk : StackState :=
    { stack := [.vBigint stateRootOffset, .vBytes expectedStateRoot, .vBytes referencedOutput], altstack := [] }
  have hSel : 0 < (p.methods.filter (·.isPublic)).length := by
    simp [p, shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod]
  have hInv : StackInv (((p.methods.filter (·.isPublic))[0]'hSel).params.map (fun q => some q.name)).reverse
      initAnf initStk := by
    refine ⟨rfl, fun i name hi => ?_, rfl⟩
    rcases i with _ | (_ | (_ | _))
    · change ([some "stateRootOffset", some "expectedStateRoot", some "referencedOutput"] : List (Option String))[0]? = some (some name) at hi
      cases hi; rfl
    · change ([some "stateRootOffset", some "expectedStateRoot", some "referencedOutput"] : List (Option String))[1]? = some (some name) at hi
      cases hi; rfl
    · change ([some "stateRootOffset", some "expectedStateRoot", some "referencedOutput"] : List (Option String))[2]? = some (some name) at hi
      cases hi; rfl
    · change ([some "stateRootOffset", some "expectedStateRoot", some "referencedOutput"] : List (Option String))[_ + 3]? = some (some name) at hi
      simp at hi
  have hT : TypedEnv [("referencedOutput", .tBytes), ("expectedStateRoot", .tBytes), ("stateRootOffset", .tInt)] initAnf := by
    intro x ty hF
    unfold lookupType at hF
    by_cases h1 : x = "referencedOutput"
    · subst h1; simp only [List.find?, beq_self_eq_true, Option.map, Option.some.injEq] at hF
      subst hF; exact ⟨.vBytes referencedOutput, rfl, trivial⟩
    · have h1f : ("referencedOutput" == x) = false := beq_false_of_ne (Ne.symm h1)
      by_cases h2 : x = "expectedStateRoot"
      · subst h2; simp only [List.find?, h1f, beq_self_eq_true, Option.map, Option.some.injEq] at hF
        subst hF; exact ⟨.vBytes expectedStateRoot, rfl, trivial⟩
      · have h2f : ("expectedStateRoot" == x) = false := beq_false_of_ne (Ne.symm h2)
        by_cases h3 : x = "stateRootOffset"
        · subst h3; simp only [List.find?, h1f, h2f, beq_self_eq_true, Option.map, Option.some.injEq] at hF
          subst hF; exact ⟨.vBigint stateRootOffset, rfl, trivial⟩
        · have h3f : ("stateRootOffset" == x) = false := beq_false_of_ne (Ne.symm h3)
          simp [List.find?, h1f, h2f, h3f] at hF
  have hProps : PropsMatch p.properties initAnf := by
    intro n prop hF
    simp only [p, shippedCrossCovenantRefProg, List.find?] at hF
    by_cases h1 : n = "sourceScriptHash"
    · subst h1; simp only [decide_true, Option.some.injEq] at hF; subst hF
      exact ⟨.vBytes sourceScriptHash, rfl, rfl⟩
    · have h1f : decide ("sourceScriptHash" = n) = false := decide_eq_false (Ne.symm h1)
      simp [h1f] at hF
  have hParams : ParamsBound (((p.methods.filter (·.isPublic))[0]'hSel).params.map (·.name)) initAnf := by
    intro name hMem
    change name ∈ ["referencedOutput", "expectedStateRoot", "stateRootOffset"] at hMem
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hMem
    rcases hMem with rfl | rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[0]'hSel) initStk := by
    intro idx hi
    rcases idx with _ | (_ | (_ | k))
    · exact ⟨.vBytes referencedOutput, rfl, by
        simp [p, shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · exact ⟨.vBytes expectedStateRoot, rfl, by
        simp [p, shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · exact ⟨.vBigint stateRootOffset, rfl, by
        simp [p, shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · change k + 3 < 3 at hi; omega
  obtain ⟨bytes, hHex, hMin, hAcc, _⟩ :=
    compileHexSafe_complete_dispatch_bsvConsensus_acceptAgreesClean env p hex 0 hSel
      [("referencedOutput", .tBytes), ("expectedStateRoot", .tBytes), ("stateRootOffset", .tInt)]
      initAnf initStk hPG hCompileHex hDisp hVer rfl hInv rfl hT hProps hParams hGates hCleanPrefix hAligned
  refine ⟨bytes, hHex, hMin, ?_⟩
  unfold acceptAgreesClean at hAcc
  rw [toOption_isSome_eq_isOk_sc] at hAcc
  exact hAcc.symm.trans (shippedCrossCovenantRef_verifyAndExtract_anf_iff sourceScriptHash referencedOutput expectedStateRoot stateRootOffset)

/-- **Wave 64a Theorem 3b (`CrossCovenantRef.verifyAndExtractNumeric` on `compileHexSafe` + `runBsvConsensusBytes`):** -/
theorem shippedCrossCovenantRef_verifyAndExtractNumeric_compileHexSafe_bsvConsensus_iff
    (env : BsvConsensusEnv)
    (sourceScriptHash referencedOutput : ByteArray) (expectedValue valueOffset valueLen : Int) (hex : String)
    (hPG : env.flags.postGenesis = true)
    (hCompileHex : Pipeline.compileHexSafe (shippedCrossCovenantRefProg sourceScriptHash) = .ok hex)
    (hDisp : compSimDispatchVerifiedB (shippedCrossCovenantRefProg sourceScriptHash) = true)
    (hVer : checkCompileHexCompleteDispatch (shippedCrossCovenantRefProg sourceScriptHash) = true)
    (hCleanPrefix : ∀ bytes, hexToBytes hex = some bytes → codePrefixCleanForOpReturn bytes.toList 0 = true)
    (hAligned : ∀ bytes, hexToBytes hex = some bytes →
      BsvConsensusBytesAligned env bytes
        { stack := [.vBigint 1, .vBigint valueLen, .vBigint valueOffset, .vBigint expectedValue, .vBytes referencedOutput],
          altstack := [] }) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (scriptAcceptsClean (runBsvConsensusBytes env bytes
        { stack := [.vBigint 1, .vBigint valueLen, .vBigint valueOffset, .vBigint expectedValue, .vBytes referencedOutput],
          altstack := [] }) = true ↔
        ShippedCrossCovenantNumericSpec sourceScriptHash referencedOutput expectedValue valueOffset valueLen) := by
  let p := shippedCrossCovenantRefProg sourceScriptHash
  let initAnf : ANF.Eval.State :=
    { params := [("referencedOutput", .vBytes referencedOutput),
                 ("expectedValue", .vBigint expectedValue),
                 ("valueOffset", .vBigint valueOffset),
                 ("valueLen", .vBigint valueLen)]
      props := [("sourceScriptHash", .vBytes sourceScriptHash)] }
  let initStk : StackState :=
    { stack := [.vBigint valueLen, .vBigint valueOffset, .vBigint expectedValue, .vBytes referencedOutput], altstack := [] }
  have hSel : 1 < (p.methods.filter (·.isPublic)).length := by
    simp [p, shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod]
  have hInv : StackInv (((p.methods.filter (·.isPublic))[1]'hSel).params.map (fun q => some q.name)).reverse
      initAnf initStk := by
    refine ⟨rfl, fun i name hi => ?_, rfl⟩
    rcases i with _ | (_ | (_ | (_ | _)))
    · change ([some "valueLen", some "valueOffset", some "expectedValue", some "referencedOutput"] : List (Option String))[0]? = some (some name) at hi
      cases hi; rfl
    · change ([some "valueLen", some "valueOffset", some "expectedValue", some "referencedOutput"] : List (Option String))[1]? = some (some name) at hi
      cases hi; rfl
    · change ([some "valueLen", some "valueOffset", some "expectedValue", some "referencedOutput"] : List (Option String))[2]? = some (some name) at hi
      cases hi; rfl
    · change ([some "valueLen", some "valueOffset", some "expectedValue", some "referencedOutput"] : List (Option String))[3]? = some (some name) at hi
      cases hi; rfl
    · change ([some "valueLen", some "valueOffset", some "expectedValue", some "referencedOutput"] : List (Option String))[_ + 4]? = some (some name) at hi
      simp at hi
  have hT : TypedEnv [("referencedOutput", .tBytes), ("expectedValue", .tInt), ("valueOffset", .tInt), ("valueLen", .tInt)] initAnf := by
    intro x ty hF
    unfold lookupType at hF
    by_cases h1 : x = "referencedOutput"
    · subst h1; simp only [List.find?, beq_self_eq_true, Option.map, Option.some.injEq] at hF
      subst hF; exact ⟨.vBytes referencedOutput, rfl, trivial⟩
    · have h1f : ("referencedOutput" == x) = false := beq_false_of_ne (Ne.symm h1)
      by_cases h2 : x = "expectedValue"
      · subst h2; simp only [List.find?, h1f, beq_self_eq_true, Option.map, Option.some.injEq] at hF
        subst hF; exact ⟨.vBigint expectedValue, rfl, trivial⟩
      · have h2f : ("expectedValue" == x) = false := beq_false_of_ne (Ne.symm h2)
        by_cases h3 : x = "valueOffset"
        · subst h3; simp only [List.find?, h1f, h2f, beq_self_eq_true, Option.map, Option.some.injEq] at hF
          subst hF; exact ⟨.vBigint valueOffset, rfl, trivial⟩
        · have h3f : ("valueOffset" == x) = false := beq_false_of_ne (Ne.symm h3)
          by_cases h4 : x = "valueLen"
          · subst h4; simp only [List.find?, h1f, h2f, h3f, beq_self_eq_true, Option.map, Option.some.injEq] at hF
            subst hF; exact ⟨.vBigint valueLen, rfl, trivial⟩
          · have h4f : ("valueLen" == x) = false := beq_false_of_ne (Ne.symm h4)
            simp [List.find?, h1f, h2f, h3f, h4f] at hF
  have hProps : PropsMatch p.properties initAnf := by
    intro n prop hF
    simp only [p, shippedCrossCovenantRefProg, List.find?] at hF
    by_cases h1 : n = "sourceScriptHash"
    · subst h1; simp only [decide_true, Option.some.injEq] at hF; subst hF
      exact ⟨.vBytes sourceScriptHash, rfl, rfl⟩
    · have h1f : decide ("sourceScriptHash" = n) = false := decide_eq_false (Ne.symm h1)
      simp [h1f] at hF
  have hParams : ParamsBound (((p.methods.filter (·.isPublic))[1]'hSel).params.map (·.name)) initAnf := by
    intro name hMem
    change name ∈ ["referencedOutput", "expectedValue", "valueOffset", "valueLen"] at hMem
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hMem
    rcases hMem with rfl | rfl | rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[1]'hSel) initStk := by
    intro idx hi
    rcases idx with _ | (_ | (_ | (_ | k)))
    · exact ⟨.vBytes referencedOutput, rfl, by
        simp [p, shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · exact ⟨.vBigint expectedValue, rfl, by
        simp [p, shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · exact ⟨.vBigint valueOffset, rfl, by
        simp [p, shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · exact ⟨.vBigint valueLen, rfl, by
        simp [p, shippedCrossCovenantRefProg, shippedCrossCovenantExtractMethod, shippedCrossCovenantNumericMethod,
          ParamSatisfiesGate, Pipeline.paramWidthGate?, Pipeline.fixedWidthBytes?]
        intro h; cases h⟩
    · change k + 4 < 4 at hi; omega
  obtain ⟨bytes, hHex, hMin, hAcc, _⟩ :=
    compileHexSafe_complete_dispatch_bsvConsensus_acceptAgreesClean env p hex 1 hSel
      [("referencedOutput", .tBytes), ("expectedValue", .tInt), ("valueOffset", .tInt), ("valueLen", .tInt)]
      initAnf initStk hPG hCompileHex hDisp hVer rfl hInv rfl hT hProps hParams hGates hCleanPrefix hAligned
  refine ⟨bytes, hHex, hMin, ?_⟩
  unfold acceptAgreesClean at hAcc
  rw [toOption_isSome_eq_isOk_sc] at hAcc
  exact hAcc.symm.trans (shippedCrossCovenantRef_verifyAndExtractNumeric_anf_iff sourceScriptHash referencedOutput expectedValue valueOffset valueLen)

/-! ## Part 4: Shipped `OrdinalNFT` & `BSV21Token` (Inscription-Envelope-Preserving P2PKH) -/

/-- Exact 1sat Ordinals / BSV-21 inscription envelope ops injected by `RunarContract.withInscription()`:
`OP_0 OP_IF <"ord"> OP_1 <contentType> OP_0 <payload> OP_ENDIF`. -/
def ordinalInscriptionEnvelopeOps (contentType payload : ByteArray) : List StackOp :=
  [ .push (.bigint 0)
  , .ifOp
      [ .push (.bytes (ByteArray.mk #[0x6f, 0x72, 0x64])) -- "ord"
      , .push (.bigint 1)
      , .push (.bytes contentType)
      , .push (.bigint 0)
      , .push (.bytes payload) ]
      none ]

/-- Canonical P2PKH locking ops (`OrdinalNFT` & `BSV21Token`):
`OP_DUP OP_HASH160 <pubKeyHash> OP_EQUALVERIFY OP_CHECKSIG`. -/
def ordinalP2PKHOps (pubKeyHash : ByteArray) : List StackOp :=
  [ .dup
  , .opcode "OP_HASH160"
  , .push (.bytes pubKeyHash)
  , .opcode "OP_EQUALVERIFY"
  , .opcode "OP_CHECKSIG" ]

/-- Full deployed `OrdinalNFT` / `BSV21Token` locking script ops (P2PKH + inscription envelope). -/
def ordinalP2PKHWithInscriptionOps (pubKeyHash contentType payload : ByteArray) : List StackOp :=
  ordinalP2PKHOps pubKeyHash ++ ordinalInscriptionEnvelopeOps contentType payload

/-- Executing ANY `OP_0 OP_IF <envBody> OP_ENDIF` envelope from ANY stack state is an exact no-op
(leaves both `stack` and `altstack` bit-for-bit unchanged)! -/
theorem runOps_falseIfEnvelope_noop
    (envBody : List StackOp) (s : StackState) :
    runOps ([.push (.bigint 0), .ifOp envBody none]) s = .ok s := by
  simp [runOps, Eval.stepNonIf, StackState.push, StackState.pop?, Eval.asBool?]

/-- Executing a 1sat Ordinals / BSV-21 inscription envelope from ANY stack state is an exact no-op
(leaves both `stack` and `altstack` bit-for-bit unchanged)! -/
theorem runOps_ordinalInscriptionEnvelope_noop
    (contentType payload : ByteArray) (s : StackState) :
    runOps (ordinalInscriptionEnvelopeOps contentType payload) s = .ok s :=
  runOps_falseIfEnvelope_noop _ s

private theorem opMinimalSafe_hash160 : opMinimalSafe (.opcode "OP_HASH160") = true := by decide
private theorem opMinimalSafe_equalverify : opMinimalSafe (.opcode "OP_EQUALVERIFY") = true := by decide
private theorem opMinimalSafe_checksig : opMinimalSafe (.opcode "OP_CHECKSIG") = true := by decide
private theorem opMinimalSafe_ord : opMinimalSafe (.push (.bytes (ByteArray.mk #[0x6f, 0x72, 0x64]))) = true := by decide
private theorem opMinimalSafe_zero : opMinimalSafe (.push (.bigint 0)) = true := by decide
private theorem opMinimalSafe_one : opMinimalSafe (.push (.bigint 1)) = true := by decide +kernel

/-- Every `OrdinalNFT` / `BSV21Token` locking script with any inscription envelope whose push values
satisfy `pushValMinimalSafe` emits strictly BIP-62 `MINIMALDATA`-compliant wire bytes! -/
theorem ordinalP2PKH_withInscription_minimalData
    (pubKeyHash contentType payload : ByteArray)
    (hPkh : pushValMinimalSafe (.bytes pubKeyHash) = true)
    (hCt : pushValMinimalSafe (.bytes contentType) = true)
    (hPay : pushValMinimalSafe (.bytes payload) = true) :
    checkMinimalDataBytes (Emit.emitOps (ordinalP2PKHWithInscriptionOps pubKeyHash contentType payload)).toList = true := by
  apply emitOps_minimalData
  have hPkh' : opMinimalSafe (.push (.bytes pubKeyHash)) = true := hPkh
  have hCt' : opMinimalSafe (.push (.bytes contentType)) = true := hCt
  have hPay' : opMinimalSafe (.push (.bytes payload)) = true := hPay
  unfold ordinalP2PKHWithInscriptionOps ordinalP2PKHOps ordinalInscriptionEnvelopeOps
  simp only [List.cons_append, List.nil_append, opsMinimalSafe]
  rw [show opMinimalSafe (.ifOp
      [ .push (.bytes (ByteArray.mk #[0x6f, 0x72, 0x64]))
      , .push (.bigint 1)
      , .push (.bytes contentType)
      , .push (.bigint 0)
      , .push (.bytes payload) ] none) = opsMinimalSafe
      [ .push (.bytes (ByteArray.mk #[0x6f, 0x72, 0x64]))
      , .push (.bigint 1)
      , .push (.bytes contentType)
      , .push (.bigint 0)
      , .push (.bytes payload) ] from rfl]
  simp only [opsMinimalSafe]
  rw [opMinimalSafe_hash160, opMinimalSafe_equalverify, opMinimalSafe_checksig,
    opMinimalSafe_ord, opMinimalSafe_zero, opMinimalSafe_one, hPkh', hCt', hPay']
  rfl

/-- **Wave 64a Theorem 4 (Shipped `OrdinalNFT` / `BSV21Token` Inscription-Preserving P2PKH on `runBsvConsensusBytes`):**
For ANY deployed `OrdinalNFT` / `BSV21Token` locking script (`P2PKH ++ OP_0 OP_IF <envBody> OP_ENDIF`),
the emitted wire bytes are strictly BIP-62 `MINIMALDATA`-compliant and post-Genesis BSV consensus
accepts cleanly iff `hash160(pk) = pubKeyHash ∧ checkSig(sig, pk) = true`, regardless of the
inscription `contentType` and `payload`! -/
theorem ordinalP2PKH_withInscription_bsvConsensus_iff
    (env : BsvConsensusEnv)
    (pubKeyHash contentType payload sig pk : ByteArray)
    (envBody : List StackOp)
    (hPG : env.flags.postGenesis = true)
    (hPkh : pushValMinimalSafe (.bytes pubKeyHash) = true)
    (hCt : pushValMinimalSafe (.bytes contentType) = true)
    (hPay : pushValMinimalSafe (.bytes payload) = true)
    (hParse : Parse.parseScript (Emit.emitOps (ordinalP2PKHWithInscriptionOps pubKeyHash contentType payload)) =
      .ok (ordinalP2PKHOps pubKeyHash ++ [.push (.bigint 0), .ifOp envBody none]))
    (hClean : codePrefixCleanForOpReturn
      (Emit.emitOps (ordinalP2PKHWithInscriptionOps pubKeyHash contentType payload)).toList 0 = true)
    (hAligned : BsvConsensusBytesAligned env
      (Emit.emitOps (ordinalP2PKHWithInscriptionOps pubKeyHash contentType payload))
      { stack := [.vBytes pk, .vBytes sig], altstack := [] }) :
    let wireBytes := Emit.emitOps (ordinalP2PKHWithInscriptionOps pubKeyHash contentType payload)
    checkMinimalDataBytes wireBytes.toList = true ∧
    (scriptAcceptsClean (runBsvConsensusBytes env wireBytes
      { stack := [.vBytes pk, .vBytes sig], altstack := [] }) = true ↔
      (Crypto.hash160 pk = pubKeyHash ∧ Crypto.checkSig sig pk = true)) := by
  have hMin := ordinalP2PKH_withInscription_minimalData pubKeyHash contentType payload hPkh hCt hPay
  refine ⟨hMin, ?_⟩
  let wireBytes := Emit.emitOps (ordinalP2PKHWithInscriptionOps pubKeyHash contentType payload)
  have hEqBsv := runBsvConsensusBytes_eq_runParsedBytes_of_aligned env wireBytes none
    { stack := [.vBytes pk, .vBytes sig], altstack := [] } hPG hClean hAligned
  change scriptAcceptsClean (runBsvConsensusBytes env wireBytes
      { stack := [.vBytes pk, .vBytes sig], altstack := [] }) = true ↔ _
  rw [hEqBsv]
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse]
  dsimp only
  have hAppend := runOps_append (ordinalP2PKHOps pubKeyHash) ([.push (.bigint 0), .ifOp envBody none])
    { stack := [.vBytes pk, .vBytes sig], altstack := [] }
  rw [hAppend]
  have hP2 : runOps (ordinalP2PKHOps pubKeyHash) { stack := [.vBytes pk, .vBytes sig], altstack := [] } =
      if (Crypto.hash160 pk).toList = pubKeyHash.toList then
        .ok { stack := [.vBool (Crypto.checkSig sig pk)], altstack := [] }
      else
        .error .assertFailed := by
    simp only [ordinalP2PKHOps, runOps, Eval.stepNonIf, Eval.applyDup, Eval.runOpcode,
      Eval.liftBytesNumUnary, Eval.asBytesNum?, StackState.pop?, StackState.push,
      Eval.popN, Eval.asBytes?]
    by_cases hH : (Crypto.hash160 pk).toList = pubKeyHash.toList
    · simp [hH, Crypto.checkSig]
    · simp [hH]
  rw [hP2]
  by_cases hH : (Crypto.hash160 pk).toList = pubKeyHash.toList
  · have hH' : Crypto.hash160 pk = pubKeyHash := (byteArray_toList_eq_iff_sc _ _).mp hH
    simp only [hH, ↓reduceIte, runOps_falseIfEnvelope_noop]
    cases hCs : Crypto.checkSig sig pk <;>
      simp [scriptAcceptsClean, topTruthy, Eval.asBool?, hH']
  · have hHNe : Crypto.hash160 pk ≠ pubKeyHash := fun h => hH (by rw [h])
    simp [hH, hHNe, scriptAcceptsClean]

/-! ## Part 5: Concrete Kernel `#guard` Certification Witnesses (Anti-Vacuity) -/

private def samplePk33 (b : UInt8) : ByteArray := ByteArray.mk (Array.replicate 33 b)
private def sampleHash20 (b : UInt8) : ByteArray := ByteArray.mk (Array.replicate 20 b)
private def sampleHash32 (b : UInt8) : ByteArray := ByteArray.mk (Array.replicate 32 b)

-- Escrow passes BOTH compSimDispatchVerifiedB and checkCompileHexCompleteDispatch and compiles cleanly:
#guard compSimDispatchVerifiedB (shippedEscrowProg (samplePk33 0x02) (samplePk33 0x03) (samplePk33 0x04)) == true
#guard checkCompileHexCompleteDispatch (shippedEscrowProg (samplePk33 0x02) (samplePk33 0x03) (samplePk33 0x04)) == true
#guard (Pipeline.compileHexSafe (shippedEscrowProg (samplePk33 0x02) (samplePk33 0x03) (samplePk33 0x04))).isOk == true

-- CovenantVault passes checkCompileHexCompleteStateful and compiles cleanly:
#guard checkCompileHexCompleteStateful (shippedCovenantVaultProg (samplePk33 0x02) (sampleHash20 0x11) 1000) == true
#guard (Pipeline.compileHexSafe (shippedCovenantVaultProg (samplePk33 0x02) (sampleHash20 0x11) 1000)).isOk == true

-- CrossCovenantRef passes BOTH compSimDispatchVerifiedB and checkCompileHexCompleteDispatch and compiles cleanly:
#guard compSimDispatchVerifiedB (shippedCrossCovenantRefProg (sampleHash32 0xaa)) == true
#guard checkCompileHexCompleteDispatch (shippedCrossCovenantRefProg (sampleHash32 0xaa)) == true
#guard (Pipeline.compileHexSafe (shippedCrossCovenantRefProg (sampleHash32 0xaa))).isOk == true

-- OrdinalNFT / BSV21Token with inscription envelope has clean OP_RETURN prefix and exact P2PKH+envelope parse:
private def sampleCt : ByteArray := ByteArray.mk #[0x74, 0x65, 0x78, 0x74, 0x2f, 0x70, 0x6c, 0x61, 0x69, 0x6e] -- "text/plain"
private def samplePayload : ByteArray := ByteArray.mk #[0x68, 0x65, 0x6c, 0x6c, 0x6f] -- "hello"
#guard codePrefixCleanForOpReturn
  (Emit.emitOps (ordinalP2PKHWithInscriptionOps (sampleHash20 0x11) sampleCt samplePayload)).toList 0 == true
#guard match Parse.parseScript (Emit.emitOps (ordinalP2PKHWithInscriptionOps (sampleHash20 0x11) sampleCt samplePayload)) with
  | .ok [.dup, .opcode "OP_HASH160", .push (.bytes pkh), .opcode "OP_EQUALVERIFY",
         .opcode "OP_CHECKSIG", .push (.bigint 0), .ifOp _ none] =>
      pkh.toList == (sampleHash20 0x11).toList
  | _ => false

/-! ## Part 6: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms shippedEscrow_release_compileHexSafe_bsvConsensus_iff
#audit_axioms shippedEscrow_refund_compileHexSafe_bsvConsensus_iff
#audit_axioms shippedEscrow_arbiter_required
#audit_axioms shippedCovenantVault_compileHexSafe_bsvConsensus_implies_spec
#audit_axioms shippedCovenantVault_compileHexSafe_bsvConsensus_txBound_implies_spec
#audit_axioms shippedCovenantVault_spendingTx_output_commitment
#audit_axioms shippedCrossCovenantRef_verifyAndExtract_compileHexSafe_bsvConsensus_iff
#audit_axioms shippedCrossCovenantRef_verifyAndExtractNumeric_compileHexSafe_bsvConsensus_iff
#audit_axioms ordinalP2PKH_withInscription_minimalData
#audit_axioms ordinalP2PKH_withInscription_bsvConsensus_iff

end ShippedCovenantInvariants
end CompSim
end RunarVerification.Stack
