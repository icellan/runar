/-
  RunarVerification/Stack/CompSim/StatefulCorpusInvariants.lean

  Wave 42b: Universal Compiled-Byte Security Invariants for HTLC Dispatch,
  Multi-Method Stateful Counter Dispatch (`increment` / `decrement` with Underflow
  Guard), & Full Pass-3 + `CLEANSTACK` + `MINIMALDATA` `HybridP256Wallet` Capstone.

  Proves directly over verified compiled Bitcoin Script bytes (under BIP-62
  `CLEANSTACK` + `MINIMALDATA`, with ZERO new axioms, ZERO `sorry`, ZERO
  `native_decide`, every headline theorem `#audit_axioms`-gated with
  `native_decide in TCB: false`):

  1. **Universal HTLC (Hash-Time-Locked Contract) Dispatch Security Invariants:**
     Parameterized over ALL `(hashLock receiverPk senderPk : ByteArray)` and ALL
     `(deadline : Int)`:
     - `htlc_universal_pass3_wellTyped` & `htlc_universal_wf`
     - `htlc_compiled_invalid_selector_cleanRejects` (every `sel < 0 ∨ sel ≥ 2` rejected)
     - `htlc_compiled_sel0_cleanAccept_iff_preimage_and_receiver`:
       `scriptAcceptsClean = true ↔ sha256(preimage) = hashLock ∧ checkSig(sig, receiverPk) = true`
     - `htlc_compiled_sel1_cleanAccept_iff_timelock_and_sender`:
       `scriptAcceptsClean = true ↔ locktime ≥ deadline ∧ checkSig(sig, senderPk) = true`

  2. **Universal Multi-Method Stateful Counter Dispatch Covenant Invariants
     (`astStatefulCounterDispatch2`: `increment` / `decrement`):**
     - `statefulCounterDispatch_pass3_wellTyped` & `statefulCounterDispatch_wf`
     - `statefulCounterDispatch_invalid_selector_cleanRejects` (every `sel < 0 ∨ sel ≥ 2` rejected)
     - `statefulCounterDispatch_increment_compiled_cleanAccept_implies_monotone`:
       `sel = 0` clean acceptance on compiled bytes implies `OP_PUSH_TX` (`SINGLE|FORKID`),
       F-024 value preservation, deserialized `oldCount`, and committed continuation state
       `oldCount + 1 > oldCount`.
     - `statefulCounterDispatch_decrement_compiled_cleanAccept_implies_positive_and_decremented`:
       `sel = 1` clean acceptance on compiled bytes implies `OP_PUSH_TX` (`SINGLE|FORKID`),
       F-024 value preservation, **no-underflow guard (`oldCount > 0`)**, and committed
       continuation state `oldCount - 1` with `0 ≤ oldCount - 1 < oldCount`!

  3. **Universal `HybridP256Wallet` Full Pass-3 + `CLEANSTACK` + `MINIMALDATA` Capstone:**
     - `hybridP256Wallet_full_pass3_cleanStack_minimalData_capstone`:
       Unifies Pass-3 soundness, BIP-62 `MINIMALDATA`, BIP-62 `CLEANSTACK` dual-layer
       authorization equivalence, and broken-P256 rejection for ALL `(ecdsaPkh, p256Pkh)`.
-/

import RunarVerification.Frontend.Pass3Verify
import RunarVerification.Frontend.StatefulPass3Verify
import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Stack.CompSim.StatefulConsensusHardening
import RunarVerification.Stack.CompSim.Bip143TxDerivation
import RunarVerification.Stack.CompSim.ProductionInvariants
import RunarVerification.Stack.CompSim.CorpusInvariantBindings
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack.CompSim.StatefulCorpusInvariants

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.ProductionInvariants
open RunarVerification.Stack.CompSim.CorpusInvariantBindings
open RunarVerification.Frontend
open RunarVerification.Frontend.Pass3Verify
open RunarVerification.Frontend.StatefulPass3Verify

private theorem toOption_isSome_eq_isOk_sci {ε α : Type} (e : Except ε α) :
    (Except.toOption e).isSome = e.isOk := by
  cases e <;> rfl

private theorem byteArray_toList_eq_iff_sci (a b : ByteArray) :
    a.toList = b.toList ↔ a = b := by
  constructor
  · intro h
    rw [byteArray_toList_eq_data_toList, byteArray_toList_eq_data_toList] at h
    cases a; cases b
    simp only at h
    congr 1
    exact Array.ext' h
  · intro h; subst h; rfl

/-! ## 1. Universal HTLC (Hash-Time-Locked Contract) Dispatch Security Invariants -/

/-- `sel = 0`: Receiver claims by revealing the SHA-256 preimage and signing. -/
def htlcClaimMethod : MethodAST :=
  { name := "claim"
    params := [{ name := "preimage", type := .byteString }, { name := "sig", type := .sig }]
    body :=
      [ .assert (.binOp "===" (.call "sha256" [.var "preimage"]) (.prop "hashLock") (some "bytes"))
      , .assert (.call "checkSig" [.var "sig", .prop "receiverPk"]) ]
    isPublic := true }

/-- `sel = 1`: Sender reclaims after the timelock deadline with a valid signature. -/
def htlcRefundMethod : MethodAST :=
  { name := "refund"
    params := [{ name := "sig", type := .sig }, { name := "locktime", type := .bigint }]
    body :=
      [ .assert (.binOp ">=" (.var "locktime") (.prop "deadline") (some "bigint"))
      , .assert (.call "checkSig" [.var "sig", .prop "senderPk"]) ]
    isPublic := true }

/-- Universal 2-method Hash-Time-Locked Contract (HTLC) AST parameterized by ANY
`(hashLock, receiverPk, senderPk : ByteArray)` and ANY `(deadline : Int)`. -/
def htlcContract (hashLock receiverPk senderPk : ByteArray) (deadline : Int) : ContractAST :=
  { contractName := "VerifiedHTLC"
    properties :=
      [ { name := "hashLock", type := .sha256, readonly := true,
          initialValue := some (.bytes hashLock) }
      , { name := "receiverPk", type := .pubKey, readonly := true,
          initialValue := some (.bytes receiverPk) }
      , { name := "senderPk", type := .pubKey, readonly := true,
          initialValue := some (.bytes senderPk) }
      , { name := "deadline", type := .bigint, readonly := true,
          initialValue := some (.int deadline) } ]
    methods := [htlcClaimMethod, htlcRefundMethod] }

theorem htlc_universal_pass3_wellTyped (hashLock receiverPk senderPk : ByteArray) (deadline : Int) :
    typecheckContractStrict (htlcContract hashLock receiverPk senderPk deadline) = true := by
  simp only [typecheckContractStrict, typecheckMethodStrict, htlcContract,
    htlcClaimMethod, htlcRefundMethod,
    paramsToTyCtx, propsToTyCtx, anfTypeToBaseType, List.filter, List.all, List.map,
    typecheckStmtsStrict, typecheckStmtStrict, typecheckExpr,
    lookupTy, List.find?, Option.map, String.reduceBEq,
    typecheckBinOp, Option.isSome, Bool.and_true]
  decide +kernel

theorem htlc_universal_wf (hashLock receiverPk senderPk : ByteArray) (deadline : Int) :
    checkContractASTWF (htlcContract hashLock receiverPk senderPk deadline) = true := by
  simp only [checkContractASTWF, checkMethodASTWF, checkStmtsWF, checkExprWF,
    htlcContract, htlcClaimMethod, htlcRefundMethod,
    List.all, List.map, List.eraseDups, List.length,
    Bool.and_true, ↓reduceIte]
  decide +kernel

private theorem htlc_claim_ast_ok_iff
    (hashLock receiverPk senderPk preimage sig : ByteArray) (deadline : Int) :
    (evalMethodAST Lower.defaultInlineBudget (htlcContract hashLock receiverPk senderPk deadline)
      htlcClaimMethod
      [("preimage", .vBytes preimage), ("sig", .vBytes sig)]
      [("hashLock", .vBytes hashLock), ("receiverPk", .vBytes receiverPk),
       ("senderPk", .vBytes senderPk), ("deadline", .vBigint deadline)]).isOk = true ↔
    (Crypto.sha256 preimage = hashLock ∧ Crypto.checkSig sig receiverPk = true) := by
  have hCall1 : callBuiltin? "sha256" [.vBytes preimage] = .ok (some (.vBytes (Crypto.sha256 preimage))) := rfl
  have hBin1 : evalBinOp "===" (.vBytes (Crypto.sha256 preimage)) (.vBytes hashLock) (some "bytes") =
      .ok (.vBool (decide ((Crypto.sha256 preimage).toList = hashLock.toList))) := rfl
  have hCall2 : callBuiltin? "checkSig" [.vBytes sig, .vBytes receiverPk] =
      .ok (some (.vBool (Crypto.checkSig sig receiverPk))) := rfl
  unfold evalMethodAST htlcContract htlcClaimMethod
  dsimp only
  simp only [evalStmtsFuel, evalStmtFuel, evalExprFuel, evalExprsFuel,
    ASTState.lookupLocal, ASTState.lookupParam, ASTState.lookupProp,
    List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
  rw [hCall1]; dsimp only
  rw [hBin1]; dsimp only
  cases hHash : decide ((Crypto.sha256 preimage).toList = hashLock.toList)
  · simp only [decide_eq_false_iff_not] at hHash
    simp only [Except.isOk, Except.toBool, Bool.false_eq_true, false_iff, not_and]
    intro hEq _; exact hHash ((byteArray_toList_eq_iff_sci _ _).mpr hEq)
  · simp only [decide_eq_true_eq] at hHash
    have hEq : Crypto.sha256 preimage = hashLock := (byteArray_toList_eq_iff_sci _ _).mp hHash
    simp only [List.find?, String.reduceBEq]
    rw [hCall2]; dsimp only
    cases hSig : Crypto.checkSig sig receiverPk <;> simp [hEq, Except.isOk, Except.toBool]

private theorem htlc_refund_ast_ok_iff
    (hashLock receiverPk senderPk sig : ByteArray) (deadline locktime : Int) :
    (evalMethodAST Lower.defaultInlineBudget (htlcContract hashLock receiverPk senderPk deadline)
      htlcRefundMethod
      [("sig", .vBytes sig), ("locktime", .vBigint locktime)]
      [("hashLock", .vBytes hashLock), ("receiverPk", .vBytes receiverPk),
       ("senderPk", .vBytes senderPk), ("deadline", .vBigint deadline)]).isOk = true ↔
    (locktime ≥ deadline ∧ Crypto.checkSig sig senderPk = true) := by
  have hBin1 : evalBinOp ">=" (.vBigint locktime) (.vBigint deadline) (some "bigint") =
      .ok (.vBool (decide (locktime ≥ deadline))) := rfl
  have hCall2 : callBuiltin? "checkSig" [.vBytes sig, .vBytes senderPk] =
      .ok (some (.vBool (Crypto.checkSig sig senderPk))) := rfl
  unfold evalMethodAST htlcContract htlcRefundMethod
  dsimp only
  simp only [evalStmtsFuel, evalStmtFuel, evalExprFuel, evalExprsFuel,
    ASTState.lookupLocal, ASTState.lookupParam, ASTState.lookupProp,
    List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
  rw [hBin1]; dsimp only
  cases hGe : decide (locktime ≥ deadline)
  · simp only [decide_eq_false_iff_not] at hGe
    simp only [Except.isOk, Except.toBool, Bool.false_eq_true, false_iff, not_and]
    intro h _; exact hGe h
  · simp only [decide_eq_true_eq] at hGe
    simp only [List.find?, String.reduceBEq]
    rw [hCall2]; dsimp only
    cases hSig : Crypto.checkSig sig senderPk <;> simp [hGe, Except.isOk, Except.toBool]

/-- **Wave 42b Headline Theorem 1 (HTLC Out-of-Range Selector Clean Rejection):**
For ANY `(hashLock, receiverPk, senderPk, deadline)` and ANY selector `sel < 0 ∨ sel ≥ 2`,
the compiled HTLC Bitcoin Script cleanly rejects under BIP-62 `CLEANSTACK`! -/
theorem htlc_compiled_invalid_selector_cleanRejects
    (hashLock receiverPk senderPk : ByteArray) (deadline : Int)
    (bytes : ByteArray) (sel : Int) (hOut : sel < 0 ∨ sel ≥ 2)
    (st : StackState)
    (hVer : compSimDispatchVerifiedB (lowerContract (htlcContract hashLock receiverPk senderPk deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerContract (htlcContract hashLock receiverPk senderPk deadline)) = .ok bytes) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes { st with stack := .vBigint sel :: st.stack }) = false := by
  have hLen : ((lowerContract (htlcContract hashLock receiverPk senderPk deadline)).methods.filter (·.isPublic)).length = 2 := rfl
  exact compileSafe_compSim_dispatch_invalid_selector_cleanRejects
    (lowerContract (htlcContract hashLock receiverPk senderPk deadline))
    bytes sel (by rw [hLen]; exact hOut) st hVer hComp

/-- **Wave 42b Headline Theorem 2 (HTLC Selector 0 `claim` Compiled-Byte Security Invariant):**
For ANY `(hashLock, receiverPk, senderPk, deadline)`, ANY compiled HTLC locking script `bytes`,
and ANY witness `(preimage, sig)`:
`scriptAcceptsClean (runParsedBytes bytes ⟨[.vBigint 0, .vBytes sig, .vBytes preimage], []⟩) = true`
**if and only if** `sha256(preimage) = hashLock ∧ checkSig(sig, receiverPk) = true`! -/
theorem htlc_compiled_sel0_cleanAccept_iff_preimage_and_receiver
    (hashLock receiverPk senderPk : ByteArray) (deadline : Int)
    (bytes preimage sig : ByteArray)
    (hVer : compSimDispatchVerifiedB (lowerContract (htlcContract hashLock receiverPk senderPk deadline)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod
          (lowerContract (htlcContract hashLock receiverPk senderPk deadline)).methods
          (lowerContract (htlcContract hashLock receiverPk senderPk deadline)).properties
          (lowerMethod htlcClaimMethod)).ops)) 2 = true)
    (hComp : Pipeline.compileSafe (lowerContract (htlcContract hashLock receiverPk senderPk deadline)) = .ok bytes) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBigint 0, .vBytes sig, .vBytes preimage], altstack := [] }) = true ↔
    (Crypto.sha256 preimage = hashLock ∧ Crypto.checkSig sig receiverPk = true) := by
  let c := htlcContract hashLock receiverPk senderPk deadline
  let anf := lowerContract c
  let initAnf : ANF.Eval.State :=
    { params := [("preimage", .vBytes preimage), ("sig", .vBytes sig)]
      props := [("hashLock", .vBytes hashLock), ("receiverPk", .vBytes receiverPk),
                ("senderPk", .vBytes senderPk), ("deadline", .vBigint deadline)] }
  let initStack : StackState := { stack := [.vBytes sig, .vBytes preimage], altstack := [] }
  have hWF : checkContractASTWF c = true := htlc_universal_wf hashLock receiverPk senderPk deadline
  have hSel : 0 < (anf.methods.filter (·.isPublic)).length := Nat.zero_lt_two
  have hInv : StackInv ([some "preimage", some "sig"]).reverse initAnf initStack := by
    refine ⟨rfl, ?_, rfl⟩
    intro i name hi
    cases i with
    | zero =>
        change some (some "sig") = some (some name) at hi
        injection hi with h1; injection h1 with h2; subst h2; rfl
    | succ j =>
        cases j with
        | zero =>
            change some (some "preimage") = some (some name) at hi
            injection hi with h1; injection h1 with h2; subst h2; rfl
        | succ k => simp at hi
  have hT : TypedEnv [("preimage", .tBytes), ("sig", .tBytes)] initAnf := by
    intro nm τ ht
    simp only [lookupType, List.find?] at ht
    split at ht
    · rename_i hEq
      have hNm : nm = "preimage" := (beq_iff_eq.mp hEq).symm
      subst hNm; cases ht; exact ⟨.vBytes preimage, rfl, trivial⟩
    · split at ht
      · rename_i hEq2
        have hNm : nm = "sig" := (beq_iff_eq.mp hEq2).symm
        subst hNm; cases ht; exact ⟨.vBytes sig, rfl, trivial⟩
      · simp at ht
  have hProps : PropsMatch anf.properties initAnf := by
    intro n prop hp
    change ([ { name := "hashLock", type := .sha256, readonly := true, initialValue := some (.bytes hashLock) }
            , { name := "receiverPk", type := .pubKey, readonly := true, initialValue := some (.bytes receiverPk) }
            , { name := "senderPk", type := .pubKey, readonly := true, initialValue := some (.bytes senderPk) }
            , { name := "deadline", type := .bigint, readonly := true, initialValue := some (.int deadline) } ] : List ANFProperty).find? (·.name = n) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i h1; have hN : n = "hashLock" := (decide_eq_true_eq.mp h1).symm; subst hN; cases hp; exact ⟨.vBytes hashLock, rfl, rfl⟩
    · split at hp
      · rename_i h2; have hN : n = "receiverPk" := (decide_eq_true_eq.mp h2).symm; subst hN; cases hp; exact ⟨.vBytes receiverPk, rfl, rfl⟩
      · split at hp
        · rename_i h3; have hN : n = "senderPk" := (decide_eq_true_eq.mp h3).symm; subst hN; cases hp; exact ⟨.vBytes senderPk, rfl, rfl⟩
        · split at hp
          · rename_i h4; have hN : n = "deadline" := (decide_eq_true_eq.mp h4).symm; subst hN; cases hp; exact ⟨.vBigint deadline, rfl, rfl⟩
          · simp at hp
  have hParams : ParamsBound ["preimage", "sig"] initAnf := by
    intro nm hnm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hnm
    rcases hnm with rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hCompRes := compileSafe_compSim_dispatch_cleanStack_acceptAgrees
    anf bytes 0 hSel [("preimage", .tBytes), ("sig", .tBytes)] initAnf initStack
    hVer hComp hClean rfl hInv rfl hT hProps hParams
  have hAgr := hCompRes.1
  unfold acceptAgreesClean at hAgr
  have hGet0 : (anf.methods.filter (·.isPublic))[0]'hSel = lowerMethod htlcClaimMethod := rfl
  rw [hGet0] at hAgr
  have hAstToAnf := evalMethodAST_lowerContract_toOption_isSome_eq c hWF htlcClaimMethod (by simp [c, htlcContract])
    Lower.defaultInlineBudget initAnf
  have hD1 : ANF.Eval.callDepth1Bindings anf.methods (lowerMethod htlcClaimMethod).body = true := rfl
  have hFuelEq : ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget anf.methods initAnf (lowerMethod htlcClaimMethod).body =
      ANF.Eval.evalBindingsP anf.methods initAnf (lowerMethod htlcClaimMethod).body :=
    ANF.Eval.evalBindingsPFuel_eq_evalBindingsP (Lower.defaultInlineBudget - 1) anf.methods initAnf (lowerMethod htlcClaimMethod).body hD1
  rw [hFuelEq] at hAstToAnf
  dsimp only [anf, initStack] at hAgr
  rw [← hAstToAnf, toOption_isSome_eq_isOk_sci] at hAgr
  exact hAgr.symm.trans (htlc_claim_ast_ok_iff hashLock receiverPk senderPk preimage sig deadline)

/-- **Wave 42b Headline Theorem 3 (HTLC Selector 1 `refund` Compiled-Byte Security Invariant):**
For ANY `(hashLock, receiverPk, senderPk, deadline)`, ANY compiled HTLC locking script `bytes`,
and ANY witness `(sig, locktime)`:
`scriptAcceptsClean (runParsedBytes bytes ⟨[.vBigint 1, .vBigint locktime, .vBytes sig], []⟩) = true`
**if and only if** `locktime ≥ deadline ∧ checkSig(sig, senderPk) = true`! -/
theorem htlc_compiled_sel1_cleanAccept_iff_timelock_and_sender
    (hashLock receiverPk senderPk : ByteArray) (deadline : Int)
    (bytes sig : ByteArray) (locktime : Int)
    (hVer : compSimDispatchVerifiedB (lowerContract (htlcContract hashLock receiverPk senderPk deadline)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod
          (lowerContract (htlcContract hashLock receiverPk senderPk deadline)).methods
          (lowerContract (htlcContract hashLock receiverPk senderPk deadline)).properties
          (lowerMethod htlcRefundMethod)).ops)) 2 = true)
    (hComp : Pipeline.compileSafe (lowerContract (htlcContract hashLock receiverPk senderPk deadline)) = .ok bytes) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBigint 1, .vBigint locktime, .vBytes sig], altstack := [] }) = true ↔
    (locktime ≥ deadline ∧ Crypto.checkSig sig senderPk = true) := by
  let c := htlcContract hashLock receiverPk senderPk deadline
  let anf := lowerContract c
  let initAnf : ANF.Eval.State :=
    { params := [("sig", .vBytes sig), ("locktime", .vBigint locktime)]
      props := [("hashLock", .vBytes hashLock), ("receiverPk", .vBytes receiverPk),
                ("senderPk", .vBytes senderPk), ("deadline", .vBigint deadline)] }
  let initStack : StackState := { stack := [.vBigint locktime, .vBytes sig], altstack := [] }
  have hWF : checkContractASTWF c = true := htlc_universal_wf hashLock receiverPk senderPk deadline
  have hSel : 1 < (anf.methods.filter (·.isPublic)).length := Nat.one_lt_two
  have hInv : StackInv ([some "sig", some "locktime"]).reverse initAnf initStack := by
    refine ⟨rfl, ?_, rfl⟩
    intro i name hi
    cases i with
    | zero =>
        change some (some "locktime") = some (some name) at hi
        injection hi with h1; injection h1 with h2; subst h2; rfl
    | succ j =>
        cases j with
        | zero =>
            change some (some "sig") = some (some name) at hi
            injection hi with h1; injection h1 with h2; subst h2; rfl
        | succ k => simp at hi
  have hT : TypedEnv [("sig", .tBytes), ("locktime", .tInt)] initAnf := by
    intro nm τ ht
    simp only [lookupType, List.find?] at ht
    split at ht
    · rename_i hEq
      have hNm : nm = "sig" := (beq_iff_eq.mp hEq).symm
      subst hNm; cases ht; exact ⟨.vBytes sig, rfl, trivial⟩
    · split at ht
      · rename_i hEq2
        have hNm : nm = "locktime" := (beq_iff_eq.mp hEq2).symm
        subst hNm; cases ht; exact ⟨.vBigint locktime, rfl, trivial⟩
      · simp at ht
  have hProps : PropsMatch anf.properties initAnf := by
    intro n prop hp
    change ([ { name := "hashLock", type := .sha256, readonly := true, initialValue := some (.bytes hashLock) }
            , { name := "receiverPk", type := .pubKey, readonly := true, initialValue := some (.bytes receiverPk) }
            , { name := "senderPk", type := .pubKey, readonly := true, initialValue := some (.bytes senderPk) }
            , { name := "deadline", type := .bigint, readonly := true, initialValue := some (.int deadline) } ] : List ANFProperty).find? (·.name = n) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i h1; have hN : n = "hashLock" := (decide_eq_true_eq.mp h1).symm; subst hN; cases hp; exact ⟨.vBytes hashLock, rfl, rfl⟩
    · split at hp
      · rename_i h2; have hN : n = "receiverPk" := (decide_eq_true_eq.mp h2).symm; subst hN; cases hp; exact ⟨.vBytes receiverPk, rfl, rfl⟩
      · split at hp
        · rename_i h3; have hN : n = "senderPk" := (decide_eq_true_eq.mp h3).symm; subst hN; cases hp; exact ⟨.vBytes senderPk, rfl, rfl⟩
        · split at hp
          · rename_i h4; have hN : n = "deadline" := (decide_eq_true_eq.mp h4).symm; subst hN; cases hp; exact ⟨.vBigint deadline, rfl, rfl⟩
          · simp at hp
  have hParams : ParamsBound ["sig", "locktime"] initAnf := by
    intro nm hnm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hnm
    rcases hnm with rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hCompRes := compileSafe_compSim_dispatch_cleanStack_acceptAgrees
    anf bytes 1 hSel [("sig", .tBytes), ("locktime", .tInt)] initAnf initStack
    hVer hComp hClean rfl hInv rfl hT hProps hParams
  have hAgr := hCompRes.1
  unfold acceptAgreesClean at hAgr
  have hGet1 : (anf.methods.filter (·.isPublic))[1]'hSel = lowerMethod htlcRefundMethod := rfl
  rw [hGet1] at hAgr
  have hAstToAnf := evalMethodAST_lowerContract_toOption_isSome_eq c hWF htlcRefundMethod (by simp [c, htlcContract])
    Lower.defaultInlineBudget initAnf
  have hD1 : ANF.Eval.callDepth1Bindings anf.methods (lowerMethod htlcRefundMethod).body = true := rfl
  have hFuelEq : ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget anf.methods initAnf (lowerMethod htlcRefundMethod).body =
      ANF.Eval.evalBindingsP anf.methods initAnf (lowerMethod htlcRefundMethod).body :=
    ANF.Eval.evalBindingsPFuel_eq_evalBindingsP (Lower.defaultInlineBudget - 1) anf.methods initAnf (lowerMethod htlcRefundMethod).body hD1
  rw [hFuelEq] at hAstToAnf
  dsimp only [anf, initStack] at hAgr
  rw [← hAstToAnf, toOption_isSome_eq_isOk_sci] at hAgr
  exact hAgr.symm.trans (htlc_refund_ast_ok_iff hashLock receiverPk senderPk sig deadline locktime)

private def htlcSampleHash : ByteArray := ByteArray.mk (Array.replicate 32 0xaa)
private def htlcSampleRecv : ByteArray := ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)
private def htlcSampleSend : ByteArray := ByteArray.mk (#[0x03] ++ Array.replicate 32 0x22)

-- Anti-vacuity `#guard` witnesses confirming every HTLC precondition + BIP-62 `MINIMALDATA`:
#guard compSimDispatchVerifiedB (lowerContract (htlcContract htlcSampleHash htlcSampleRecv htlcSampleSend 850000)) == true
#guard checkCleanStackOps
  (foldPushRollPick (Pipeline.peepholeMethodOps
    (Lower.lowerMethod
      (lowerContract (htlcContract htlcSampleHash htlcSampleRecv htlcSampleSend 850000)).methods
      (lowerContract (htlcContract htlcSampleHash htlcSampleRecv htlcSampleSend 850000)).properties
      (lowerMethod htlcClaimMethod)).ops)) 2 == true
#guard checkCleanStackOps
  (foldPushRollPick (Pipeline.peepholeMethodOps
    (Lower.lowerMethod
      (lowerContract (htlcContract htlcSampleHash htlcSampleRecv htlcSampleSend 850000)).methods
      (lowerContract (htlcContract htlcSampleHash htlcSampleRecv htlcSampleSend 850000)).properties
      (lowerMethod htlcRefundMethod)).ops)) 2 == true
#guard match Pipeline.compileSafe (lowerContract (htlcContract htlcSampleHash htlcSampleRecv htlcSampleSend 850000)) with
  | .ok bs => checkMinimalDataBytes bs.toList
  | .error _ => false

/-! ## 2. Universal Multi-Method Stateful Counter Dispatch (`increment` / `decrement`) Covenant Invariants -/

def counterDispIncMethod : SMethodAST :=
  { name := "increment"
    params := []
    body := [.updateProp "count" (.binOp "+" (.prop "count") (.intLit 1) (some "bigint"))]
    isPublic := true
    continuation := .autoSingleForkId }

def counterDispDecMethod : SMethodAST :=
  { name := "decrement"
    params := []
    body :=
      [ .assert (.binOp ">" (.prop "count") (.intLit 0) (some "bigint"))
      , .updateProp "count" (.binOp "-" (.prop "count") (.intLit 1) (some "bigint")) ]
    isPublic := true
    continuation := .autoSingleForkId }

/-- **Wave 42b Headline Theorem 4 (Stateful Counter Dispatch Out-of-Range Selector Clean Rejection):** -/
theorem statefulCounterDispatch_invalid_selector_cleanRejects
    (bytes : ByteArray) (sel : Int) (hOut : sel < 0 ∨ sel ≥ 2) (st : StackState)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract astStatefulCounterDispatch2) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract astStatefulCounterDispatch2) = .ok bytes) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes { st with stack := .vBigint sel :: st.stack }) = false := by
  have hLen : ((lowerStatefulContract astStatefulCounterDispatch2).methods.filter (·.isPublic)).length = 2 := rfl
  exact compileSafe_compSim_statefulDispatch_invalid_selector_cleanRejects
    (lowerStatefulContract astStatefulCounterDispatch2) bytes sel (by rw [hLen]; exact hOut) st hVer hComp

private theorem statefulCounterDispatch_precheck_extract
    (codePart pre : ByteArray) (newAmount : Int) (initProps : List (String × Value))
    (nextStmt : SStmt) (restStmts : List SStmt) (txCtx : ByteArray := ByteArray.empty)
    (hOk :
      (evalSStmts astStatefulCounterDispatch2.properties true codePart astStatefulCounterDispatch2.methods
        { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
          props := initProps, locals := [], outputs := [], txCtx := txCtx }
        ([ .assert (.checkPreimage (.var "txPreimage") (some 67))
         , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))
         , .deserializeState (.var "txPreimage") ] ++ (nextStmt :: restStmts))).isOk = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimageTx txCtx pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    ∃ oldCount : Int,
      deserializeStateChecked astStatefulCounterDispatch2.properties true codePart pre =
        .ok [("count", .vBigint oldCount)] ∧
      (evalSStmts astStatefulCounterDispatch2.properties true codePart astStatefulCounterDispatch2.methods
        ({ params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
           props := initProps, locals := [], outputs := [], txCtx := txCtx : SASTState }.setProp "count" (.vBigint oldCount))
        (nextStmt :: restStmts)).isOk = true := by
  let props := astStatefulCounterDispatch2.properties
  have hHS : (props.any (fun p => !p.readonly)) = true := rfl
  let ms := astStatefulCounterDispatch2.methods
  let s0 : SASTState :=
    { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
      props := initProps, locals := [], outputs := [], txCtx := txCtx }
  change (evalSStmts props true codePart ms s0
    ([ .assert (.checkPreimage (.var "txPreimage") (some 67))
     , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))
     , .deserializeState (.var "txPreimage") ] ++ (nextStmt :: restStmts))).isOk = true at hOk
  -- Step 1: assert(checkPreimage(txPreimage))
  simp only [List.cons_append, List.nil_append] at hOk
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart ms s0 (.assert (.checkPreimage (.var "txPreimage") (some 67))) with
  | error e => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      have hPreCheck : pre.size ≥ 156 ∧ Crypto.checkPreimageTx txCtx pre = true ∧ p1.2 = s0 := by
        simp only [evalSStmt, evalSExpr, s0, SASTState.lookupLocal, SASTState.lookupParam,
          List.find?, Option.map, String.reduceBEq, Value.asBytes?, Bind.bind, Except.bind] at hSt1
        cases hCP : Crypto.checkPreimageTx txCtx pre
        · simp [hCP] at hSt1
        · simp only [hCP, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hSt1
          cases hAuth : authCodePartChecked props pre codePart with
          | error e => simp [hAuth] at hSt1
          | ok _ =>
              have hSz156 : pre.size ≥ 156 := by
                cases Nat.lt_or_ge pre.size 156 with
                | inl hLt =>
                    unfold authCodePartChecked at hAuth
                    simp [hLt, Bind.bind, Except.bind] at hAuth
                | inr hGe => exact hGe
              simp only [hAuth] at hSt1
              cases hCast : Stack.Eval.castToBoolBytes pre
              · simp [hCast] at hSt1
              · simp [hCast] at hSt1; exact ⟨hSz156, rfl, by rw [← hSt1]⟩
      obtain ⟨hSz156, hCheckPre, hS1Eq⟩ := hPreCheck
      rw [hS1Eq] at hOk
      -- Step 2: assert(extractSigHashType(txPreimage) === 67)
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart ms s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))) with
      | error e => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          have hCallSH : callBuiltinStateful? codePart "extractSigHashType" [.vBytes pre] s0.txCtx =
              .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size)))) := by
            have hNotLt : ¬ (pre.size < 4) := by omega
            have hStarts : ("extractSigHashType" : String).startsWith "extract" = true := by decide +kernel
            unfold callBuiltinStateful?
            rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
          have hSH : unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧ p2.2 = s0 := by
            have hHS : (props.any (fun p => !p.readonly)) = true := rfl
            simp only [evalSStmt, evalSExpr, evalSExprs, s0, SASTState.lookupLocal, SASTState.lookupParam,
              List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hSt2
            rw [hCallSH] at hSt2; dsimp only at hSt2
            have hBinEq : evalBinOp "===" (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size)))
                (.vBigint 67) none =
                .ok (.vBool (decide (unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67))) := rfl
            rw [hBinEq] at hSt2; dsimp only at hSt2
            cases hEq67 : decide (unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67)
            · rw [hEq67] at hSt2; cases hSt2
            · rw [hEq67] at hSt2; simp only [Except.ok.injEq] at hSt2
              exact ⟨of_decide_eq_true hEq67, by rw [← hSt2]⟩
          obtain ⟨hSH67, hS2Eq⟩ := hSH
          rw [hS2Eq] at hOk
          -- Step 3: deserializeState
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart ms s0 (.deserializeState (.var "txPreimage")) with
          | error e => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              have hDeser : ∃ decoded,
                  deserializeStateChecked props true codePart pre = .ok decoded ∧
                  p3.2 = decoded.foldl (fun st (nm, val) => st.setProp nm val) s0 := by
                simp only [evalSStmt, evalSExpr, s0, SASTState.lookupLocal, SASTState.lookupParam,
                  List.find?, Option.map, String.reduceBEq, Value.asBytes?, Bind.bind, Except.bind] at hSt3
                cases hD : deserializeStateChecked props true codePart pre with
                | error e => rw [hD] at hSt3; cases hSt3
                | ok dec => rw [hD] at hSt3; simp only [Except.ok.injEq] at hSt3; exact ⟨dec, rfl, by rw [← hSt3]⟩
              obtain ⟨decoded, hDecEq, hS3Eq⟩ := hDeser
              have hDecShape : ∃ oldCount : Int, decoded = [("count", .vBigint oldCount)] := by
                have hFixed : deserializeStateChecked props true codePart pre =
                    deserializeFixedStateChecked props pre := rfl
                rw [hFixed] at hDecEq
                have hNotLt156 : ¬ (pre.size < 156) := by omega
                unfold deserializeFixedStateChecked at hDecEq
                simp only [props, astStatefulCounterDispatch2, List.filter, Bool.not_false,
                  hNotLt156, ↓reduceIte, List.foldl, statePropFixedSize, Nat.zero_add] at hDecEq
                split at hDecEq
                · cases hDecEq
                · simp only [splitFixedStateFields, statePropIsNumeric, ↓reduceIte, Except.ok.injEq] at hDecEq
                  exact ⟨_, hDecEq.symm⟩
              obtain ⟨oldCount, rfl⟩ := hDecShape
              rw [hS3Eq] at hOk
              exact ⟨hSz156, hCheckPre, hSH67, oldCount, hDecEq, hOk⟩

private theorem statefulCounterDispatch_epilogue_extract
    (codePart pre : ByteArray) (newAmount newCount : Int) (sAfter : SASTState)
    (hSz156 : pre.size ≥ 156)
    (hPar1 : sAfter.lookupParam "txPreimage" = some (.vBytes pre))
    (hPar2 : sAfter.lookupParam "_newAmount" = some (.vBigint newAmount))
    (hLocEmpty : sAfter.locals = [])
    (hPropsCanon : sAfter.toPropsOnlyAnf = { props := [("count", .vBigint newCount)] })
    (hOk :
      (evalSStmts astStatefulCounterDispatch2.properties true codePart astStatefulCounterDispatch2.methods sAfter
        [ .varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])
        , .assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt") none)
        , .varDecl "___ep_stScr" .getStateScript
        , .varDecl "___ep_stOut" (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])
        , .assert (.binOp "===" (.call "hash256" [.var "___ep_stOut"]) (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ]).isOk = true) :
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (stateBytes outBytes : ByteArray),
      serializeStatePropsChecked astStatefulCounterDispatch2.properties { props := [("count", .vBigint newCount)] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
  let props := astStatefulCounterDispatch2.properties
  have hHS : (props.any (fun p => !p.readonly)) = true := rfl
  let ms := astStatefulCounterDispatch2.methods
  change (evalSStmts props true codePart ms sAfter _).isOk = true at hOk
  have hLocNone : ∀ nm, sAfter.lookupLocal nm = none := by
    intro nm; simp [SASTState.lookupLocal, hLocEmpty]
  -- Epilogue 1: varDecl "___ep_inAmt" (extractAmount(txPreimage))
  rw [evalSStmts.eq_3] at hOk
  have hCallA : callBuiltinStateful? codePart "extractAmount" [.vBytes pre] sAfter.txCtx =
      .ok (some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
    have hNotLt : ¬ (pre.size < 52) := by omega
    have hStarts : ("extractAmount" : String).startsWith "extract" = true := by decide +kernel
    unfold callBuiltinStateful?; rw [hStarts]
    simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
  have hSt5 : evalSStmt props true codePart ms sAfter
      (.varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])) =
      .ok (none, sAfter.setLocal "___ep_inAmt" (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
    simp only [evalSStmt, evalSExpr, evalSExprs, hLocNone, hPar1, Bind.bind, Except.bind, hHS]
    rw [hCallA]
  simp only [hSt5, Bind.bind, Except.bind] at hOk
  let s5 := sAfter.setLocal "___ep_inAmt" (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))
  change (evalSStmts props true codePart ms s5 _).isOk = true at hOk
  -- Epilogue 2: assert(_newAmount >= ___ep_inAmt)
  rw [evalSStmts.eq_3] at hOk
  cases hSt6 : evalSStmt props true codePart ms s5
      (.assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))) with
  | error e => simp [hSt6, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p6 =>
      simp only [hSt6, Bind.bind, Except.bind] at hOk
      have hAmtGe : newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧ p6.2 = s5 := by
        have hGe : evalBinOp ">=" (.vBigint newAmount)
            (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)))) none =
            .ok (.vBool (decide (newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := rfl
        have hL1 : s5.lookupLocal "_newAmount" = none := by
          simp [s5, SASTState.setLocal, SASTState.lookupLocal, hLocEmpty]
        have hP1 : s5.lookupParam "_newAmount" = some (.vBigint newAmount) := hPar2
        have hL2 : s5.lookupLocal "___ep_inAmt" = some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)))) := by
          simp [s5, SASTState.setLocal, SASTState.lookupLocal]
        simp only [evalSStmt, evalSExpr, hL1, hP1, hL2, Bind.bind, Except.bind] at hSt6
        rw [hGe] at hSt6; dsimp only at hSt6
        cases hCmp : decide (newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)))
        · rw [hCmp] at hSt6; cases hSt6
        · rw [hCmp] at hSt6; simp only [Except.ok.injEq] at hSt6
          exact ⟨of_decide_eq_true hCmp, by rw [← hSt6]⟩
      obtain ⟨hNewAmtGe, hS6Eq⟩ := hAmtGe
      rw [hS6Eq] at hOk
      -- Epilogue 3: varDecl "___ep_stScr" getStateScript
      rw [evalSStmts.eq_3] at hOk
      cases hSt7 : evalSStmt props true codePart ms s5 (.varDecl "___ep_stScr" .getStateScript) with
      | error e => simp [hSt7, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p7 =>
          simp only [hSt7, Bind.bind, Except.bind] at hOk
          have hScr : ∃ stateBytes,
              serializeStatePropsChecked props { props := [("count", .vBigint newCount)] } = .ok stateBytes ∧
              p7.2 = s5.setLocal "___ep_stScr" (.vBytes stateBytes) := by
            simp only [evalSStmt, evalSExpr, Bind.bind, Except.bind] at hSt7
            have hToP : s5.toPropsOnlyAnf = { props := [("count", .vBigint newCount)] } := hPropsCanon
            rw [hToP] at hSt7
            cases hSer : serializeStatePropsChecked props { props := [("count", .vBigint newCount)] } with
            | error e => rw [hSer] at hSt7; cases hSt7
            | ok sb => rw [hSer] at hSt7; simp only [Except.ok.injEq] at hSt7; exact ⟨sb, rfl, by rw [← hSt7]⟩
          obtain ⟨stateBytes, hSerEq, hS7Eq⟩ := hScr
          rw [hS7Eq] at hOk
          let s7 := s5.setLocal "___ep_stScr" (.vBytes stateBytes)
          change (evalSStmts props true codePart ms s7 _).isOk = true at hOk
          -- Epilogue 4: varDecl "___ep_stOut" (computeStateOutput(...))
          rw [evalSStmts.eq_3] at hOk
          cases hSt8 : evalSStmt props true codePart ms s7
              (.varDecl "___ep_stOut" (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])) with
          | error e => simp [hSt8, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p8 =>
              simp only [hSt8, Bind.bind, Except.bind] at hOk
              have hCallCSO :
                  callBuiltinStateful? codePart "computeStateOutput" [.vBytes pre, .vBytes stateBytes, .vBigint newAmount] s7.txCtx =
                  (do let ob ← computeStateOutputChecked codePart stateBytes newAmount; Except.ok (some (.vBytes ob))) := by
                have hNotStarts : ("computeStateOutput" : String).startsWith "extract" = false := by decide +kernel
                unfold callBuiltinStateful?; rw [hNotStarts]; rfl
              have hOut : ∃ outBytes,
                  computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
                  p8.2 = s7.setLocal "___ep_stOut" (.vBytes outBytes) := by
                have hLPre : s7.lookupLocal "txPreimage" = none := by
                  simp [s7, s5, SASTState.setLocal, SASTState.lookupLocal, hLocEmpty]
                have hPPre : s7.lookupParam "txPreimage" = some (.vBytes pre) := hPar1
                have hLScr : s7.lookupLocal "___ep_stScr" = some (.vBytes stateBytes) := by
                  simp [s7, SASTState.setLocal, SASTState.lookupLocal]
                have hLAmt : s7.lookupLocal "_newAmount" = none := by
                  simp [s7, s5, SASTState.setLocal, SASTState.lookupLocal, hLocEmpty]
                have hPAmt : s7.lookupParam "_newAmount" = some (.vBigint newAmount) := hPar2
                simp only [evalSStmt, evalSExpr, evalSExprs, hLPre, hPPre, hLScr, hLAmt, hPAmt, Bind.bind, Except.bind, hHS] at hSt8
                rw [hCallCSO] at hSt8; dsimp only [Bind.bind, Except.bind] at hSt8
                cases hCSO : computeStateOutputChecked codePart stateBytes newAmount with
                | error e => rw [hCSO] at hSt8; cases hSt8
                | ok ob => rw [hCSO] at hSt8; simp only [Except.ok.injEq] at hSt8; exact ⟨ob, rfl, by rw [← hSt8]⟩
              obtain ⟨outBytes, hOutEq, hS8Eq⟩ := hOut
              rw [hS8Eq] at hOk
              let s8 := s7.setLocal "___ep_stOut" (.vBytes outBytes)
              change (evalSStmts props true codePart ms s8 _).isOk = true at hOk
              -- Epilogue 5: assert(hash256(___ep_stOut) === extractOutputHash(txPreimage))
              rw [evalSStmts.eq_2] at hOk
              have hCallH : callBuiltinStateful? codePart "hash256" [.vBytes outBytes] s8.txCtx =
                  .ok (some (.vBytes (Crypto.hash256 outBytes))) := by
                have hNotStarts : ("hash256" : String).startsWith "extract" = false := by decide +kernel
                unfold callBuiltinStateful?; rw [hNotStarts]; rfl
              have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] s8.txCtx =
                  .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
                have hNotLt : ¬ (pre.size < 40) := by omega
                have hStarts : ("extractOutputHash" : String).startsWith "extract" = true := by decide +kernel
                unfold callBuiltinStateful?; rw [hStarts]
                simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
              have hBinH : evalBinOp "===" (.vBytes (Crypto.hash256 outBytes))
                  (.vBytes (pre.extract (pre.size - 40) (pre.size - 8))) (some "bytes") =
                  .ok (.vBool (decide ((Crypto.hash256 outBytes).toList = (pre.extract (pre.size - 40) (pre.size - 8)).toList))) := rfl
              have hLOut : s8.lookupLocal "___ep_stOut" = some (.vBytes outBytes) := by
                simp [s8, SASTState.setLocal, SASTState.lookupLocal]
              have hLPre8 : s8.lookupLocal "txPreimage" = none := by
                simp [s8, s7, s5, SASTState.setLocal, SASTState.lookupLocal, hLocEmpty]
              have hPPre8 : s8.lookupParam "txPreimage" = some (.vBytes pre) := hPar1
              simp only [evalSStmt, evalSExpr, evalSExprs, hLOut, hLPre8, hPPre8, Bind.bind, Except.bind, hHS] at hOk
              rw [hCallH] at hOk; dsimp only at hOk
              rw [hCallOH] at hOk; dsimp only at hOk
              rw [hBinH] at hOk; dsimp only at hOk
              cases hEqH : decide ((Crypto.hash256 outBytes).toList = (pre.extract (pre.size - 40) (pre.size - 8)).toList)
              · rw [hEqH] at hOk; cases hOk
              · exact ⟨hNewAmtGe, stateBytes, outBytes, hSerEq, hOutEq,
                  (byteArray_toList_eq_iff_sci _ _).mp (of_decide_eq_true hEqH)⟩

/-- **Wave 42b / Wave 76B Headline Theorem 5 (Stateful Counter Dispatch Selector 0 `increment` Covenant Invariant,
per-transaction `PushTxOracleConsistentFor`):**
Directly over compiled multi-method Bitcoin Script bytes under BIP-62 `CLEANSTACK` (`OP_PUSH_TX` Low-S):
Every accepted `sel = 0` (`increment`) spend enforces `OP_PUSH_TX` (`SINGLE|FORKID`), F-024 value
preservation, and strict monotone transition `oldCount ↦ oldCount + 1` (`oldCount + 1 > oldCount`)! -/
theorem statefulCounterDispatch_increment_compiled_cleanAccept_implies_monotone
    (codePart bytes pre : ByteArray) (newAmount : Int) (sp : StatefulBodySplit)
    (initCount : Int) (initialStack : StackState)
    (hWF : checkSContractASTWF astStatefulCounterDispatch2 = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract astStatefulCounterDispatch2) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod).body = some sp)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hClean : checkStatefulCleanStackMethod
      (lowerStatefulContract astStatefulCounterDispatch2)
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod) sp.flag = true)
    (hUses : methodUsesCodePart
      (lowerStatefulContract astStatefulCounterDispatch2).methods
      astStatefulCounterDispatch2.properties
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract astStatefulCounterDispatch2) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage 67)
    (hEntry : StatefulEntryInv
      (lowerStatefulContract astStatefulCounterDispatch2)
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod)
      true codePart
      [("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := [("count", .vBigint initCount)],
        txCtx := initialStack.preimage }
      initialStack)
    (hAccept : scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimageTx initialStack.preimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldCount : Int) (stateBytes outBytes : ByteArray),
      deserializeStateChecked astStatefulCounterDispatch2.properties true codePart pre =
        .ok [("count", .vBigint oldCount)] ∧
      serializeStatePropsChecked astStatefulCounterDispatch2.properties
        { props := [("count", .vBigint (oldCount + 1))] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) ∧
      oldCount + 1 > oldCount := by
  let p := lowerStatefulContract astStatefulCounterDispatch2
  let initAnf : ANF.Eval.State :=
    { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
      props := [("count", .vBigint initCount)],
      txCtx := initialStack.preimage }
  have hSel : 0 < (p.methods.filter (·.isPublic)).length := Nat.zero_lt_two
  have hGet0 : (p.methods.filter (·.isPublic))[0]'hSel =
      lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod := rfl
  have hPropsB : ∀ pr ∈ astStatefulCounterDispatch2.properties, (initAnf.lookupProp pr.name).isSome = true := by
    intro pr hMem; simp [astStatefulCounterDispatch2] at hMem; subst hMem; rfl
  have hUsesP : methodUsesCodePart p.methods p.properties
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod) = true := hUses
  have hMain := compileSafe_compSim_statefulDispatch_cleanStack_lowS p bytes 0 hSel
    [("_newAmount", .tInt), ("txPreimage", .tBytes)] codePart sp initAnf initialStack
    hVer hComp (by rw [hGet0]; exact hSplit) (by rw [hGet0]; exact hClean) rfl
    (by rw [hFlag]; exact hOracle) (by rw [hGet0, hUsesP]; exact hEntry)
  have hAgr := hMain.1
  unfold acceptAgreesClean at hAgr
  rw [hGet0, hUsesP] at hAgr
  dsimp only [p] at hAgr
  have hPropsDef : (lowerStatefulContract astStatefulCounterDispatch2).properties = astStatefulCounterDispatch2.properties := rfl
  rw [hPropsDef] at hAgr
  have hLift := evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq
    astStatefulCounterDispatch2 hWF counterDispIncMethod
    List.mem_cons_self rfl true codePart initAnf hPropsB
  rw [← hLift, toOption_isSome_eq_isOk_sci] at hAgr
  have hAstOk :
      (evalStatefulMethodAST astStatefulCounterDispatch2 true codePart counterDispIncMethod
        [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
        [("count", .vBigint initCount)] [] initialStack.preimage).isOk = true :=
    hAgr.mpr hAccept
  obtain ⟨hSz156, hCP, hSH67, oldCount, hDecEq, hRest⟩ :=
    statefulCounterDispatch_precheck_extract codePart pre newAmount [("count", .vBigint initCount)] _ _ initialStack.preimage hAstOk
  let s3 := ({ params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
               props := [("count", .vBigint initCount)], locals := [], outputs := [],
               txCtx := initialStack.preimage : SASTState }.setProp "count" (.vBigint oldCount))
  have hEpEq : statefulContinuationEpilogue false [] [] false =
      [ .varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])
      , .assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt") none)
      , .varDecl "___ep_stScr" .getStateScript
      , .varDecl "___ep_stOut" (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])
      , .assert (.binOp "===" (.call "hash256" [.var "___ep_stOut"]) (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  change (evalSStmts astStatefulCounterDispatch2.properties true codePart astStatefulCounterDispatch2.methods s3
      (.updateProp "count" (.binOp "+" (.prop "count") (.intLit 1) (some "bigint")) ::
        statefulContinuationEpilogue false [] [] false)).isOk = true at hRest
  rw [hEpEq, evalSStmts.eq_3] at hRest
  have hUpd : evalSStmt astStatefulCounterDispatch2.properties true codePart astStatefulCounterDispatch2.methods s3
      (.updateProp "count" (.binOp "+" (.prop "count") (.intLit 1) (some "bigint"))) =
      .ok (none, s3.setProp "count" (.vBigint (oldCount + 1))) := by
    have hLk : s3.lookupProp "count" = some (.vBigint oldCount) := rfl
    have hAdd : evalBinOp "+" (.vBigint oldCount) (.vBigint 1) (some "bigint") = .ok (.vBigint (oldCount + 1)) := rfl
    simp only [evalSStmt, evalSExpr, hLk, hAdd, Bind.bind, Except.bind]
  simp only [hUpd, Bind.bind, Except.bind] at hRest
  let s4 := s3.setProp "count" (.vBigint (oldCount + 1))
  have hPropsCanon : s4.toPropsOnlyAnf = { props := [("count", .vBigint (oldCount + 1))] } := rfl
  obtain ⟨hAmtGe, stateBytes, outBytes, hSer, hOut, hHash⟩ :=
    statefulCounterDispatch_epilogue_extract codePart pre newAmount (oldCount + 1) s4
      hSz156 rfl rfl rfl hPropsCanon hRest
  exact ⟨hSz156, hCP, hSH67, hAmtGe, oldCount, stateBytes, outBytes, hDecEq, hSer, hOut, hHash, by omega⟩

/-- **Wave 76B Corollary 5' (Zero-Oracle Tx-Bound Stateful Counter `increment` Invariant):**
Derives `PushTxOracleConsistentFor` directly from `AuthBackendTxBound ecdsaVerify` +
`EcdsaVerifySoundForAnyS ecdsaVerify 67` + a concrete BIP-143 `SpendingTx`! -/
theorem statefulCounterDispatch_increment_txBound_implies_monotone
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (prevScriptCode realPre : ByteArray)
    (codePart bytes pre : ByteArray) (newAmount : Int) (sp : StatefulBodySplit)
    (initCount : Int) (initialStack : StackState)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify 67 (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx prevScriptCode 67 = some realPre)
    (hPreCtx : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx prevScriptCode 67)
    (hWF : checkSContractASTWF astStatefulCounterDispatch2 = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract astStatefulCounterDispatch2) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod).body = some sp)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hClean : checkStatefulCleanStackMethod
      (lowerStatefulContract astStatefulCounterDispatch2)
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod) sp.flag = true)
    (hUses : methodUsesCodePart
      (lowerStatefulContract astStatefulCounterDispatch2).methods
      astStatefulCounterDispatch2.properties
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract astStatefulCounterDispatch2) = .ok bytes)
    (hEntry : StatefulEntryInv
      (lowerStatefulContract astStatefulCounterDispatch2)
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod)
      true codePart
      [("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := [("count", .vBigint initCount)],
        txCtx := initialStack.preimage }
      initialStack)
    (hAccept : scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimageTx initialStack.preimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldCount : Int) (stateBytes outBytes : ByteArray),
      deserializeStateChecked astStatefulCounterDispatch2.properties true codePart pre =
        .ok [("count", .vBigint oldCount)] ∧
      serializeStatePropsChecked astStatefulCounterDispatch2.properties
        { props := [("count", .vBigint (oldCount + 1))] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) ∧
      oldCount + 1 > oldCount := by
  have hOracle : PushTxOracleConsistentFor initialStack.preimage 67 := by
    rw [hPreCtx]
    exact (Bip143TxDerivation.pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx prevScriptCode
      67 realPre (by decide) hEcdsa hTxBound hRealPre).1
  exact statefulCounterDispatch_increment_compiled_cleanAccept_implies_monotone
    codePart bytes pre newAmount sp initCount initialStack
    hWF hVer hSplit hFlag hClean hUses hComp hOracle hEntry hAccept

/-- **Wave 42b / Wave 76B Headline Theorem 6 (Stateful Counter Dispatch Selector 1 `decrement` No-Underflow
Covenant Invariant, per-transaction `PushTxOracleConsistentFor`):**
Directly over compiled multi-method Bitcoin Script bytes under BIP-62 `CLEANSTACK` (`OP_PUSH_TX` Low-S):
Every accepted `sel = 1` (`decrement`) spend enforces `OP_PUSH_TX` (`SINGLE|FORKID`), F-024 value
preservation, **strict positivity (`oldCount > 0` — no counter underflow!)**, and committed
continuation state `oldCount - 1` (`0 ≤ oldCount - 1 < oldCount`)! -/
theorem statefulCounterDispatch_decrement_compiled_cleanAccept_implies_positive_and_decremented
    (codePart bytes pre : ByteArray) (newAmount : Int) (sp : StatefulBodySplit)
    (initCount : Int) (initialStack : StackState)
    (hWF : checkSContractASTWF astStatefulCounterDispatch2 = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract astStatefulCounterDispatch2) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod).body = some sp)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hClean : checkStatefulCleanStackMethod
      (lowerStatefulContract astStatefulCounterDispatch2)
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod) sp.flag = true)
    (hUses : methodUsesCodePart
      (lowerStatefulContract astStatefulCounterDispatch2).methods
      astStatefulCounterDispatch2.properties
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract astStatefulCounterDispatch2) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage 67)
    (hEntry : StatefulEntryInv
      (lowerStatefulContract astStatefulCounterDispatch2)
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod)
      true codePart
      [("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := [("count", .vBigint initCount)],
        txCtx := initialStack.preimage }
      initialStack)
    (hAccept : scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimageTx initialStack.preimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldCount : Int) (stateBytes outBytes : ByteArray),
      oldCount > 0 ∧
      deserializeStateChecked astStatefulCounterDispatch2.properties true codePart pre =
        .ok [("count", .vBigint oldCount)] ∧
      serializeStatePropsChecked astStatefulCounterDispatch2.properties
        { props := [("count", .vBigint (oldCount - 1))] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) ∧
      0 ≤ oldCount - 1 ∧ oldCount - 1 < oldCount := by
  let p := lowerStatefulContract astStatefulCounterDispatch2
  let initAnf : ANF.Eval.State :=
    { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
      props := [("count", .vBigint initCount)],
      txCtx := initialStack.preimage }
  have hSel : 1 < (p.methods.filter (·.isPublic)).length := Nat.one_lt_two
  have hGet1 : (p.methods.filter (·.isPublic))[1]'hSel =
      lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod := rfl
  have hPropsB : ∀ pr ∈ astStatefulCounterDispatch2.properties, (initAnf.lookupProp pr.name).isSome = true := by
    intro pr hMem; simp [astStatefulCounterDispatch2] at hMem; subst hMem; rfl
  have hUsesP : methodUsesCodePart p.methods p.properties
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod) = true := hUses
  have hMain := compileSafe_compSim_statefulDispatch_cleanStack_lowS p bytes 1 hSel
    [("_newAmount", .tInt), ("txPreimage", .tBytes)] codePart sp initAnf initialStack
    hVer hComp (by rw [hGet1]; exact hSplit) (by rw [hGet1]; exact hClean) rfl
    (by rw [hFlag]; exact hOracle) (by rw [hGet1, hUsesP]; exact hEntry)
  have hAgr := hMain.1
  unfold acceptAgreesClean at hAgr
  rw [hGet1, hUsesP] at hAgr
  dsimp only [p] at hAgr
  have hPropsDef : (lowerStatefulContract astStatefulCounterDispatch2).properties = astStatefulCounterDispatch2.properties := rfl
  rw [hPropsDef] at hAgr
  have hLift := evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq
    astStatefulCounterDispatch2 hWF counterDispDecMethod
    (List.mem_cons_of_mem _ List.mem_cons_self) rfl true codePart initAnf hPropsB
  rw [← hLift, toOption_isSome_eq_isOk_sci] at hAgr
  have hAstOk :
      (evalStatefulMethodAST astStatefulCounterDispatch2 true codePart counterDispDecMethod
        [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
        [("count", .vBigint initCount)] [] initialStack.preimage).isOk = true :=
    hAgr.mpr hAccept
  obtain ⟨hSz156, hCP, hSH67, oldCount, hDecEq, hRest⟩ :=
    statefulCounterDispatch_precheck_extract codePart pre newAmount [("count", .vBigint initCount)] _ _ initialStack.preimage hAstOk
  let s3 := ({ params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
               props := [("count", .vBigint initCount)], locals := [], outputs := [],
               txCtx := initialStack.preimage : SASTState }.setProp "count" (.vBigint oldCount))
  have hEpEq : statefulContinuationEpilogue false [] [] false =
      [ .varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])
      , .assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt") none)
      , .varDecl "___ep_stScr" .getStateScript
      , .varDecl "___ep_stOut" (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])
      , .assert (.binOp "===" (.call "hash256" [.var "___ep_stOut"]) (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  change (evalSStmts astStatefulCounterDispatch2.properties true codePart astStatefulCounterDispatch2.methods s3
      (.assert (.binOp ">" (.prop "count") (.intLit 0) (some "bigint")) ::
        .updateProp "count" (.binOp "-" (.prop "count") (.intLit 1) (some "bigint")) ::
        statefulContinuationEpilogue false [] [] false)).isOk = true at hRest
  rw [hEpEq] at hRest
  -- Step 4a: assert(this.count > 0)
  rw [evalSStmts.eq_3] at hRest
  cases hGtStmt : evalSStmt astStatefulCounterDispatch2.properties true codePart astStatefulCounterDispatch2.methods s3
      (.assert (.binOp ">" (.prop "count") (.intLit 0) (some "bigint"))) with
  | error e => simp [hGtStmt, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hRest
  | ok pGt =>
      simp only [hGtStmt, Bind.bind, Except.bind] at hRest
      have hGtPos : oldCount > 0 ∧ pGt.2 = s3 := by
        have hLk : s3.lookupProp "count" = some (.vBigint oldCount) := rfl
        have hGtBin : evalBinOp ">" (.vBigint oldCount) (.vBigint 0) (some "bigint") =
            .ok (.vBool (decide (oldCount > 0))) := rfl
        simp only [evalSStmt, evalSExpr, hLk, hGtBin, Bind.bind, Except.bind] at hGtStmt
        cases hCmp : decide (oldCount > 0)
        · rw [hCmp] at hGtStmt; cases hGtStmt
        · rw [hCmp] at hGtStmt; simp only [Except.ok.injEq] at hGtStmt
          exact ⟨of_decide_eq_true hCmp, by rw [← hGtStmt]⟩
      obtain ⟨hPos, hS3Eq⟩ := hGtPos
      rw [hS3Eq] at hRest
      -- Step 4b: updateProp "count" (count - 1)
      rw [evalSStmts.eq_3] at hRest
      have hUpd : evalSStmt astStatefulCounterDispatch2.properties true codePart astStatefulCounterDispatch2.methods s3
          (.updateProp "count" (.binOp "-" (.prop "count") (.intLit 1) (some "bigint"))) =
          .ok (none, s3.setProp "count" (.vBigint (oldCount - 1))) := by
        have hLk : s3.lookupProp "count" = some (.vBigint oldCount) := rfl
        have hSub : evalBinOp "-" (.vBigint oldCount) (.vBigint 1) (some "bigint") = .ok (.vBigint (oldCount - 1)) := rfl
        simp only [evalSStmt, evalSExpr, hLk, hSub, Bind.bind, Except.bind]
      simp only [hUpd, Bind.bind, Except.bind] at hRest
      let s4 := s3.setProp "count" (.vBigint (oldCount - 1))
      have hPropsCanon : s4.toPropsOnlyAnf = { props := [("count", .vBigint (oldCount - 1))] } := rfl
      obtain ⟨hAmtGe, stateBytes, outBytes, hSer, hOut, hHash⟩ :=
        statefulCounterDispatch_epilogue_extract codePart pre newAmount (oldCount - 1) s4
          hSz156 rfl rfl rfl hPropsCanon hRest
      exact ⟨hSz156, hCP, hSH67, hAmtGe, oldCount, stateBytes, outBytes, hPos, hDecEq, hSer, hOut, hHash, by omega, by omega⟩

/-- **Wave 76B Corollary 6' (Zero-Oracle Tx-Bound Stateful Counter `decrement` No-Underflow Invariant):**
Derives `PushTxOracleConsistentFor` directly from `AuthBackendTxBound ecdsaVerify` +
`EcdsaVerifySoundForAnyS ecdsaVerify 67` + a concrete BIP-143 `SpendingTx`! -/
theorem statefulCounterDispatch_decrement_txBound_implies_positive_and_decremented
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat) (prevScriptCode realPre : ByteArray)
    (codePart bytes pre : ByteArray) (newAmount : Int) (sp : StatefulBodySplit)
    (initCount : Int) (initialStack : StackState)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify 67 (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx prevScriptCode 67 = some realPre)
    (hPreCtx : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx prevScriptCode 67)
    (hWF : checkSContractASTWF astStatefulCounterDispatch2 = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract astStatefulCounterDispatch2) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod).body = some sp)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hClean : checkStatefulCleanStackMethod
      (lowerStatefulContract astStatefulCounterDispatch2)
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod) sp.flag = true)
    (hUses : methodUsesCodePart
      (lowerStatefulContract astStatefulCounterDispatch2).methods
      astStatefulCounterDispatch2.properties
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract astStatefulCounterDispatch2) = .ok bytes)
    (hEntry : StatefulEntryInv
      (lowerStatefulContract astStatefulCounterDispatch2)
      (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod)
      true codePart
      [("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := [("count", .vBigint initCount)],
        txCtx := initialStack.preimage }
      initialStack)
    (hAccept : scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimageTx initialStack.preimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldCount : Int) (stateBytes outBytes : ByteArray),
      oldCount > 0 ∧
      deserializeStateChecked astStatefulCounterDispatch2.properties true codePart pre =
        .ok [("count", .vBigint oldCount)] ∧
      serializeStatePropsChecked astStatefulCounterDispatch2.properties
        { props := [("count", .vBigint (oldCount - 1))] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) ∧
      0 ≤ oldCount - 1 ∧ oldCount - 1 < oldCount := by
  have hOracle : PushTxOracleConsistentFor initialStack.preimage 67 := by
    rw [hPreCtx]
    exact (Bip143TxDerivation.pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx prevScriptCode
      67 realPre (by decide) hEcdsa hTxBound hRealPre).1
  exact statefulCounterDispatch_decrement_compiled_cleanAccept_implies_positive_and_decremented
    codePart bytes pre newAmount sp initCount initialStack
    hWF hVer hSplit hFlag hClean hUses hComp hOracle hEntry hAccept

-- Anti-vacuity `#guard` witnesses for `astStatefulCounterDispatch2`:
#guard checkSContractASTWF astStatefulCounterDispatch2 == true
#guard typecheckSContractStrict astStatefulCounterDispatch2 == true
#guard compSimStatefulDispatchVerifiedB (lowerStatefulContract astStatefulCounterDispatch2) == true
#guard match splitStatefulBody (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod).body with
  | some sp =>
      pushTxFlagByte sp.flag == 67 &&
      checkStatefulCleanStackMethod
        (lowerStatefulContract astStatefulCounterDispatch2)
        (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispIncMethod) sp.flag
  | none => false
#guard match splitStatefulBody (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod).body with
  | some sp =>
      pushTxFlagByte sp.flag == 67 &&
      checkStatefulCleanStackMethod
        (lowerStatefulContract astStatefulCounterDispatch2)
        (lowerStatefulMethodOf astStatefulCounterDispatch2 counterDispDecMethod) sp.flag
  | none => false
#guard match Pipeline.compileSafe (lowerStatefulContract astStatefulCounterDispatch2) with
  | .ok bs => checkMinimalDataBytes bs.toList
  | .error _ => false

/-! ## 3. Universal `HybridP256Wallet` Full Pass-3 + `CLEANSTACK` + `MINIMALDATA` Capstone -/

theorem hybridP256Wallet_universal_wf (ecdsaPkh p256Pkh : ByteArray) :
    checkContractASTWF (hybridP256WalletContract ecdsaPkh p256Pkh) = true := by
  simp only [checkContractASTWF, checkMethodASTWF, checkStmtsWF, checkExprWF,
    hybridP256WalletContract, hybridP256SpendMethod,
    List.all, List.map, List.eraseDups, List.length,
    Bool.and_true, ↓reduceIte]
  decide +kernel

/-- **Wave 42b Headline Theorem 7 (Universal `HybridP256Wallet` Full-Stack Defense-in-Depth Capstone):**
For ANY `(ecdsaPkh, p256Pkh : ByteArray)`, simultaneously proves:
1. Universal Pass-3 strict type soundness (`typecheckContractStrict = true`),
2. BIP-62 `MINIMALDATA` on the exact compiled locking script bytes,
3. BIP-62 `CLEANSTACK` dual-layer authorization equivalence (`hash160(pubKey) = ecdsaPkh ∧
   checkSig(sig, pubKey) = true ∧ hash160(p256PubKey) = p256Pkh ∧ verifyECDSA_P256(p256Sig, p256PubKey, sig) = true`), AND
4. Defense-in-depth rejection when P-256 verification fails even with valid secp256k1! -/
theorem hybridP256Wallet_full_pass3_cleanStack_minimalData_capstone
    (ecdsaPkh p256Pkh bytes : ByteArray)
    (hVer : compSimCFVerifiedB (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod
          (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)).methods
          (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)).properties
          (lowerMethod hybridP256SpendMethod)).ops)) 4 = true)
    (hMin : programMinimalSafe (Pipeline.peepholeProgram (Lower.lower (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)))) = true)
    (hComp : Pipeline.compileSafe (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)) = .ok bytes) :
    typecheckContractStrict (hybridP256WalletContract ecdsaPkh p256Pkh) = true ∧
    checkMinimalDataBytes bytes.toList = true ∧
    (∀ (p256Sig p256PubKey sig pubKey : ByteArray), (Crypto.sha256 sig).size ≥ 32 →
      (scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes
          { stack := [.vBytes pubKey, .vBytes sig, .vBytes p256PubKey, .vBytes p256Sig], altstack := [] }) = true ↔
        (Crypto.hash160 pubKey = ecdsaPkh ∧
         Crypto.checkSig sig pubKey = true ∧
         Crypto.hash160 p256PubKey = p256Pkh ∧
         Crypto.verifyECDSA_P256 p256Sig p256PubKey sig = true))) ∧
    (∀ (p256Sig p256PubKey sig pubKey : ByteArray), (Crypto.sha256 sig).size ≥ 32 →
      Crypto.verifyECDSA_P256 p256Sig p256PubKey sig = false →
      scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes
          { stack := [.vBytes pubKey, .vBytes sig, .vBytes p256PubKey, .vBytes p256Sig], altstack := [] }) = false) := by
  have hWF := hybridP256Wallet_universal_wf ecdsaPkh p256Pkh
  refine ⟨hybridP256Wallet_universal_pass3_wellTyped ecdsaPkh p256Pkh,
    compileSafe_minimalData _ bytes hComp hMin, ?_, ?_⟩
  · intro p256Sig p256PubKey sig pubKey hSha32
    exact hybrid_p256_wallet_compiled_cleanAccept_iff_dual_authorized
      ecdsaPkh p256Pkh bytes p256Sig p256PubKey sig pubKey hWF hVer hClean hComp hSha32
  · intro p256Sig p256PubKey sig pubKey hSha32 hBad
    exact hybrid_p256_wallet_rejects_broken_p256
      ecdsaPkh p256Pkh bytes p256Sig p256PubKey sig pubKey hWF hVer hClean hComp hSha32 hBad

/-! ## 4. Automated Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms htlc_universal_pass3_wellTyped
#audit_axioms htlc_universal_wf
#audit_axioms htlc_compiled_invalid_selector_cleanRejects
#audit_axioms htlc_compiled_sel0_cleanAccept_iff_preimage_and_receiver
#audit_axioms htlc_compiled_sel1_cleanAccept_iff_timelock_and_sender
#audit_axioms statefulCounterDispatch_invalid_selector_cleanRejects
#audit_axioms statefulCounterDispatch_increment_compiled_cleanAccept_implies_monotone
#audit_axioms statefulCounterDispatch_increment_txBound_implies_monotone
#audit_axioms statefulCounterDispatch_decrement_compiled_cleanAccept_implies_positive_and_decremented
#audit_axioms statefulCounterDispatch_decrement_txBound_implies_positive_and_decremented
#audit_axioms hybridP256Wallet_universal_wf
#audit_axioms hybridP256Wallet_full_pass3_cleanStack_minimalData_capstone

end RunarVerification.Stack.CompSim.StatefulCorpusInvariants
