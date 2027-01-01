import RunarVerification.Stack.CompSim.ProductionInvariants
import RunarVerification.Stack.CompSim.Bip143TxDerivation
import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.AxiomAuditCmd

/-!
# Wave 56 / Wave 59: Shipped Production Contract Invariants with Independent Specifications (Audit Findings F7, R2)

Zero-compiler-axiom, zero-`sorry`, zero-`native_decide` formal proofs connecting the **exact
shipped multi-method production contracts** (`examples/ts/auction/Auction.runar.ts`,
`examples/ts/token-nft/NFTExample.runar.ts`, and `examples/ts/token-ft/FungibleTokenExample.runar.ts`
— matching `conformance/tests/{auction,token-nft,token-ft}/expected-ir.json`) to **independent
transaction-level semantic specifications** (stated directly over BIP-143 preimage fields,
deserialized state, signatures, and serialized outputs — NOT sharing `expandStatefulBodyWith`!).

Closes every F7 & R2 divergence between legacy `ProductionInvariants.lean` and shipped examples:

1. **Shipped `Auction` (`shippedAuctionContract` — 2 methods: `bid` + `close`):**
   - Properties: `readonly auctioneer: PubKey`, `highestBidder: PubKey`, `highestBid: bigint`,
     `readonly deadline: bigint`.
   - `bid(sig, bidder, bidAmount)` (`sel = 0`, `SIGHASH_SINGLE | FORKID = 67`):
     - Proves `checkSig sig bidder = true`, `bidAmount > oldBid`, **N-027 pot payment
       `newAmount ≥ extractAmount pre + bidAmount`** (omitted in legacy `VerifiedAuction`),
       NO bogus `locktime < deadline` check, updated state `(bidder, bidAmount)`, and exact
       `hash256(computeStateOutput) = extractOutputHash pre`.
   - `close(sig)` (`sel = 1`, `SIGHASH_ALL | FORKID = 65`, terminal):
     - Proves `checkSig sig auctioneer = true`, **`extractLocktime pre ≥ deadline`**,
       **`extractLocktime pre < 500000000`**, **`extractSequence pre ≠ 0xffffffff`**,
       and terminal spend (no continuation output enforced by the contract).

2. **Shipped `SimpleNFT` (`shippedSimpleNftContract` — 2 methods: `transfer` + `burn`):**
   - Properties: `owner: PubKey`, `readonly tokenId: ByteString`, `readonly metadata: ByteString`.
   - `transfer(sig, newOwner, outputSatoshis)` (`sel = 0`, `SIGHASH_ALL | FORKID = 65`):
     - Proves `checkSig sig oldOwner = true`, `outputSatoshis ≥ 1`, explicit
       `addOutput(outputSatoshis, [newOwner])` plus optional P2PKH change output committed to
       `extractOutputHash pre` under `65`.
   - `burn(sig)` (`sel = 1`, `SIGHASH_ALL | FORKID = 65`, terminal):
     - Proves valid preimage under `65` and current-owner authorization (`checkSig sig oldOwner = true`),
       with no continuation output enforced by the contract (spending transaction outputs are unconstrained
       by the contract, matching `examples/ts/token-nft/NFTExample.runar.ts`).

3. **Shipped `FungibleToken` (`shippedFungibleTokenContract` — exact 3-method dispatcher: `transfer` + `send` + `merge`, Wave 59 R2):**
   - Properties: `owner: PubKey`, `balance: bigint`, `mergeBalance: bigint`, `readonly tokenId: ByteString`.
   - `transfer(sig, to, amount, outputSatoshis)` (`sel = 0`, `SIGHASH_ALL | FORKID = 65`):
     - Covers **BOTH** full-balance 1-output (`amount = oldBalance + oldMergeBalance`) AND
       partial-split 2-output (`amount < oldBalance + oldMergeBalance`) branches via conditional
       `addOutput` (`ifOutput`) with exact token supply conservation!
   - `send(sig, to, outputSatoshis)` (`sel = 1`, `SIGHASH_ALL | FORKID = 65`):
     - Proves `checkSig sig oldOwner = true`, `outputSatoshis ≥ 1`, and full-balance
       (`oldBalance + oldMergeBalance`) single-output ownership transfer under `65`!
   - `merge(sig, otherBalance, allPrevouts, otherParentTx, outputSatoshis)` (`sel = 2`, `SIGHASH_ALL | FORKID = 65`):
     - Proves owner authorization, `outputSatoshis ≥ 1`, `otherBalance ≥ 0`, `tokenId.size > 0`,
       `hash256(allPrevouts) = extractHashPrevouts pre`, `allPrevouts.size ≥ 72`, outpoint positioning
       (`myOutpoint = firstOutpoint ∨ myOutpoint = secondOutpoint`), companion parent tx verification
       (`companionVout = 0`, `hash256(otherParentTx) = companionTxid`, companion code-prefix match,
       `otherPrimary + otherMerge = otherBalance`), and **exact joint input/output balance conservation**
       across both outpoint orderings (`(oldBal + oldMerge) + otherBalance`) committed under `65`!

All 7 shipped method invariants are ALSO lifted directly onto **`Pipeline.compileHexSafe` +
BIP-62 `scriptAcceptsClean` (`CLEANSTACK` + `MINIMALDATA`)** via `CompileHexSafeComplete`!
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ShippedContractInvariants

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Frontend
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.ProductionInvariants
open RunarVerification.Stack.CompSim.Bip143TxDerivation

/-! ## Shared Small Helpers -/

private theorem toOption_isSome_eq_isOk_s {ε α : Type} (e : Except ε α) :
    (Except.toOption e).isSome = e.isOk := by
  cases e <;> rfl

private theorem byteArray_toList_eq_iff_s (a b : ByteArray) :
    a.toList = b.toList ↔ a = b := by
  constructor
  · intro h
    rw [byteArray_toList_eq_data_toList, byteArray_toList_eq_data_toList] at h
    cases a; cases b
    simp only at h
    congr
    exact Array.ext' h
  · intro h; subst h; rfl

private theorem step1_checkPreimage_s (props : List ANFProperty)
    (codePart pre : ByteArray) (flag : Option Nat) (sMethods : List SMethodAST)
    (s0 : SASTState) (p1 : Option Value × SASTState)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt1 : evalSStmt props true codePart sMethods s0
      (.assert (.checkPreimage (.var "txPreimage") flag)) = .ok p1) :
    pre.size ≥ 156 ∧ Crypto.checkPreimageTx s0.txCtx pre = true ∧ p1.2 = s0 := by
  simp only [evalSStmt, evalSExpr, hLoc, hPar, Value.asBytes?, Bind.bind, Except.bind] at hSt1
  cases hC : Crypto.checkPreimageTx s0.txCtx pre
  · simp [hC] at hSt1
  · simp only [hC, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hSt1
    cases hAuth : authCodePartChecked props pre codePart with
    | error _ => simp [hAuth] at hSt1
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

private theorem step1_checkPreimage_noCP_s (props : List ANFProperty)
    (codePart pre : ByteArray) (flag : Option Nat) (sMethods : List SMethodAST)
    (s0 : SASTState) (p1 : Option Value × SASTState)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt1 : evalSStmt props false codePart sMethods s0
      (.assert (.checkPreimage (.var "txPreimage") flag)) = .ok p1) :
    Crypto.checkPreimageTx s0.txCtx pre = true ∧ p1.2 = s0 := by
  simp only [evalSStmt, evalSExpr, hLoc, hPar, Value.asBytes?, Bind.bind, Except.bind] at hSt1
  cases hC : Crypto.checkPreimageTx s0.txCtx pre
  · simp [hC] at hSt1
  · simp only [hC, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hSt1
    cases hCast : Stack.Eval.castToBoolBytes pre
    · simp [hCast] at hSt1
    · simp [hCast] at hSt1; exact ⟨rfl, by rw [← hSt1]⟩

private theorem callBuiltin_checkSig (codePart sig pk : ByteArray) :
    ∀ txCtx hs, callBuiltinStateful? codePart "checkSig" [.vBytes sig, .vBytes pk] txCtx hs =
      .ok (some (.vBool (Crypto.checkSigTx txCtx sig pk))) := by
  intro txCtx hs
  have hNS : ("checkSig" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful?; rw [hNS]; rfl

private theorem callBuiltin_cat (codePart a b : ByteArray) :
    ∀ txCtx hs, callBuiltinStateful? codePart "cat" [.vBytes a, .vBytes b] txCtx hs =
      .ok (some (.vBytes (a ++ b))) := by
  intro txCtx hs
  have hNS : ("cat" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful?; rw [hNS]; rfl

private theorem callBuiltin_hash256 (codePart a : ByteArray) :
    ∀ txCtx hs, callBuiltinStateful? codePart "hash256" [.vBytes a] txCtx hs =
      .ok (some (.vBytes (Crypto.hash256 a))) := by
  intro txCtx hs
  have hNS : ("hash256" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful?; rw [hNS]; rfl

private theorem find?_filter_ne (ps : List (String × Value)) (k1 k2 : String) (hNe : k1 ≠ k2) :
    (ps.filter (·.fst != k1)).find? (·.fst == k2) = ps.find? (·.fst == k2) := by
  induction ps with
  | nil => rfl
  | cons kv rest ih =>
      simp only [List.filter_cons]
      by_cases hEq : (kv.fst == k2) = true
      · have hNe1 : (kv.fst != k1) = true := by
          have h1 : kv.fst = k2 := beq_iff_eq.mp hEq
          simp [bne, h1, hNe.symm]
        simp [hNe1, hEq]
      · have hEqF : (kv.fst == k2) = false := Bool.eq_false_iff.mpr hEq
        cases (kv.fst != k1) <;> simp [hEqF, ih]

private theorem step2_sighash_s (props : List ANFProperty) (usesCP : Bool)
    (codePart pre : ByteArray) (flagVal : Int) (sMethods : List SMethodAST)
    (s0 : SASTState) (p2 : Option Value × SASTState)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt2 : evalSStmt props usesCP codePart sMethods s0
      (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit flagVal))) = .ok p2) :
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = flagVal ∧ p2.2 = s0 := by
  by_cases hLt : pre.size < 4
  · have hStarts : ("extractSigHashType" : String).startsWith "extract" = true := by decide +kernel
    simp only [evalSStmt, evalSExpr, evalSExprs, hLoc, hPar, callBuiltinStateful?, hStarts,
      ↓reduceIte, evalExtractor?, valueAsBytesNum?, hLt, Bind.bind, Except.bind] at hSt2
    cases hSt2
  · have hCallSH : callBuiltinStateful? codePart "extractSigHashType" [.vBytes pre] s0.txCtx (props.any (fun p => !p.readonly)) =
        .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size)))) := by
      have hStarts : ("extractSigHashType" : String).startsWith "extract" = true := by decide +kernel
      unfold callBuiltinStateful?
      rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hLt, ↓reduceIte]
    simp only [evalSStmt, evalSExpr, evalSExprs, hLoc, hPar, Bind.bind, Except.bind] at hSt2
    rw [hCallSH] at hSt2; dsimp only at hSt2
    have hBinSH : evalBinOp "===" (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size)))
        (.vBigint flagVal) none =
        .ok (.vBool (decide (unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = flagVal))) := rfl
    rw [hBinSH] at hSt2; dsimp only at hSt2
    cases hEqSH : decide (unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = flagVal)
    · rw [hEqSH] at hSt2; cases hSt2
    · rw [hEqSH] at hSt2; simp only [Except.ok.injEq] at hSt2
      exact ⟨of_decide_eq_true hEqSH, by rw [← hSt2]⟩

private theorem step3_deserialize_s (props : List ANFProperty) (usesCP : Bool)
    (codePart pre : ByteArray) (sMethods : List SMethodAST)
    (s0 : SASTState) (p3 : Option Value × SASTState)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt3 : evalSStmt props usesCP codePart sMethods s0 (.deserializeState (.var "txPreimage")) = .ok p3) :
    ∃ decoded, deserializeStateChecked props usesCP codePart pre = .ok decoded ∧
      p3.2 = decoded.foldl (fun st (nm, val) => st.setProp nm val) s0 := by
  simp only [evalSStmt, evalSExpr, hLoc, hPar, Value.asBytes?, Bind.bind, Except.bind] at hSt3
  cases hD : deserializeStateChecked props usesCP codePart pre with
  | error _ => rw [hD] at hSt3; cases hSt3
  | ok dec => rw [hD] at hSt3; simp only [Except.ok.injEq] at hSt3; exact ⟨dec, rfl, by rw [← hSt3]⟩

private theorem step_change_epilogue_ok
    (props : List ANFProperty) (codePart pre changePkh accBytes : ByteArray)
    (changeAmount : Int) (sMethods : List SMethodAST) (s : SASTState) (accExpr : SExpr)
    (hLkCP : s.lookupLocal "_changePKH" = none ∧ s.lookupParam "_changePKH" = some (.vBytes changePkh))
    (hLkCA : s.lookupLocal "_changeAmount" = none ∧ s.lookupParam "_changeAmount" = some (.vBigint changeAmount))
    (hLkPre : s.lookupLocal "txPreimage" = none ∧ s.lookupParam "txPreimage" = some (.vBytes pre))
    (hSz156 : pre.size ≥ 156)
    (hAccEval : ∀ (chgBytes : ByteArray),
      evalSExpr props true codePart sMethods
        (((s.setLocal "___ep_chgPKH" (.vBytes changePkh)).setLocal "___ep_chgAmt" (.vBigint changeAmount)).setLocal
          "___ep_chgOut" (.vBytes chgBytes)) accExpr = .ok (.vBytes accBytes))
    (hOk : (evalSStmts props true codePart sMethods s
      [ .varDecl "___ep_chgPKH" (.var "_changePKH")
      , .varDecl "___ep_chgAmt" (.var "_changeAmount")
      , .varDecl "___ep_chgOut"
          (.ternary
            (.binOp "!==" (.var "___ep_chgAmt") (.intLit 0))
            (.call "buildChangeOutput" [.var "___ep_chgPKH", .var "___ep_chgAmt"])
            (.bytesLit ByteArray.empty))
      , .assert
          (.binOp "==="
            (.call "hash256" [.call "cat" [accExpr, .var "___ep_chgOut"]])
            (.call "extractOutputHash" [.var "txPreimage"])
            (some "bytes")) ]).isOk = true) :
    ∃ chgBytes : ByteArray,
      ((changeAmount = 0 ∧ chgBytes = ByteArray.empty) ∨
       (changeAmount ≠ 0 ∧ buildChangeOutputChecked changePkh changeAmount = .ok chgBytes)) ∧
      Crypto.hash256 (accBytes ++ chgBytes) = pre.extract (pre.size - 40) (pre.size - 8) := by
  -- Step 1: ___ep_chgPKH = _changePKH
  rw [evalSStmts.eq_3] at hOk
  have h1 : evalSStmt props true codePart sMethods s (.varDecl "___ep_chgPKH" (.var "_changePKH")) =
      .ok (none, s.setLocal "___ep_chgPKH" (.vBytes changePkh)) := by
    simp only [evalSStmt, evalSExpr, hLkCP.1, hLkCP.2, Bind.bind, Except.bind]
  rw [h1] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
  let s1 := s.setLocal "___ep_chgPKH" (.vBytes changePkh)
  change (evalSStmts props true codePart sMethods s1 _).isOk = true at hOk
  -- Step 2: ___ep_chgAmt = _changeAmount
  rw [evalSStmts.eq_3] at hOk
  have h2 : evalSStmt props true codePart sMethods s1 (.varDecl "___ep_chgAmt" (.var "_changeAmount")) =
      .ok (none, s1.setLocal "___ep_chgAmt" (.vBigint changeAmount)) := by
    have hL1 : s1.lookupLocal "_changeAmount" = none := by
      simp only [s1, SASTState.setLocal, SASTState.lookupLocal, List.find?_cons, String.reduceBEq]
      exact hLkCA.1
    have hP1 : s1.lookupParam "_changeAmount" = some (.vBigint changeAmount) := hLkCA.2
    simp only [evalSStmt, evalSExpr, hL1, hP1, Bind.bind, Except.bind]
  rw [h2] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
  let s2 := s1.setLocal "___ep_chgAmt" (.vBigint changeAmount)
  change (evalSStmts props true codePart sMethods s2 _).isOk = true at hOk
  -- Step 3: ___ep_chgOut = (___ep_chgAmt !== 0) ? buildChangeOutput(...) : empty
  rw [evalSStmts.eq_3] at hOk
  cases h3 : evalSStmt props true codePart sMethods s2
      (.varDecl "___ep_chgOut"
        (.ternary
          (.binOp "!==" (.var "___ep_chgAmt") (.intLit 0))
          (.call "buildChangeOutput" [.var "___ep_chgPKH", .var "___ep_chgAmt"])
          (.bytesLit ByteArray.empty))) with
  | error _ => simp [h3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p3 =>
      simp only [h3, Bind.bind, Except.bind] at hOk
      have hChg : ∃ chgBytes : ByteArray,
          ((changeAmount = 0 ∧ chgBytes = ByteArray.empty) ∨
           (changeAmount ≠ 0 ∧ buildChangeOutputChecked changePkh changeAmount = .ok chgBytes)) ∧
          p3.2 = s2.setLocal "___ep_chgOut" (.vBytes chgBytes) := by
        have hLkCA2 : s2.lookupLocal "___ep_chgAmt" = some (.vBigint changeAmount) := rfl
        have hLkCP2 : s2.lookupLocal "___ep_chgPKH" = some (.vBytes changePkh) := by
          simp [s2, s1, SASTState.setLocal, SASTState.lookupLocal, List.find?, String.reduceBEq]
        simp only [evalSStmt, evalSExpr, hLkCA2, evalBinOp, Pure.pure, Except.pure,
          Bind.bind, Except.bind] at h3
        by_cases hZero : changeAmount = 0
        · have hNeF : (!decide (changeAmount = 0)) = false := by simp [hZero]
          simp only [hNeF, Except.ok.injEq] at h3
          exact ⟨ByteArray.empty, Or.inl ⟨hZero, rfl⟩, by rw [← h3]⟩
        · have hNeT : (!decide (changeAmount = 0)) = true := by simp [hZero]
          cases hB : buildChangeOutputChecked changePkh changeAmount with
          | error e =>
              have hCallBCO : callBuiltinStateful? codePart "buildChangeOutput"
                  [.vBytes changePkh, .vBigint changeAmount] s2.txCtx (props.any (fun p => !p.readonly)) = .error e := by
                have hNS : ("buildChangeOutput" : String).startsWith "extract" = false := by decide +kernel
                unfold callBuiltinStateful?
                rw [hNS]
                simp [valueAsBytesNum?, valueAsNum?, hB, Bind.bind, Except.bind]
              simp only [hNeT, evalSExprs, evalSExpr, hLkCP2, hLkCA2, hCallBCO,
                Bind.bind, Except.bind] at h3
              cases h3
          | ok chgB =>
              have hCallBCO : callBuiltinStateful? codePart "buildChangeOutput"
                  [.vBytes changePkh, .vBigint changeAmount] s2.txCtx (props.any (fun p => !p.readonly)) = .ok (some (.vBytes chgB)) := by
                have hNS : ("buildChangeOutput" : String).startsWith "extract" = false := by decide +kernel
                unfold callBuiltinStateful?
                rw [hNS]
                simp [valueAsBytesNum?, valueAsNum?, hB, Bind.bind, Except.bind]
              simp only [hNeT, evalSExprs, evalSExpr, hLkCP2, hLkCA2, hCallBCO,
                Bind.bind, Except.bind, Except.ok.injEq] at h3
              exact ⟨chgB, Or.inr ⟨hZero, rfl⟩, by rw [← h3]⟩
      obtain ⟨chgBytes, hChgSpec, hS3Eq⟩ := hChg
      rw [hS3Eq] at hOk
      let s3 := s2.setLocal "___ep_chgOut" (.vBytes chgBytes)
      change (evalSStmts props true codePart sMethods s3 _).isOk = true at hOk
      -- Step 4: assert(hash256(cat(accExpr, ___ep_chgOut)) === extractOutputHash(txPreimage))
      rw [evalSStmts.eq_2] at hOk
      cases h4 : evalSStmt props true codePart sMethods s3
          (.assert
            (.binOp "==="
              (.call "hash256" [.call "cat" [accExpr, .var "___ep_chgOut"]])
              (.call "extractOutputHash" [.var "txPreimage"])
              (some "bytes"))) with
      | error _ => rw [h4] at hOk; cases hOk
      | ok _ =>
          have hLkCO3 : s3.lookupLocal "___ep_chgOut" = some (.vBytes chgBytes) := rfl
          have hLkPre3L : s3.lookupLocal "txPreimage" = none := by
            simp only [s3, s2, s1, SASTState.setLocal, SASTState.lookupLocal, List.find?_cons, String.reduceBEq]
            exact hLkPre.1
          have hLkPre3P : s3.lookupParam "txPreimage" = some (.vBytes pre) := hLkPre.2
          have hAcc3 : evalSExpr props true codePart sMethods s3 accExpr = .ok (.vBytes accBytes) :=
            hAccEval chgBytes
          have hCallCat := callBuiltin_cat codePart accBytes chgBytes s3.txCtx (props.any (fun p => !p.readonly))
          have hCallH256 := callBuiltin_hash256 codePart (accBytes ++ chgBytes) s3.txCtx (props.any (fun p => !p.readonly))
          have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] s3.txCtx (props.any (fun p => !p.readonly)) =
              .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
            have hNotLt : ¬ (pre.size < 40) := by omega
            have hStarts : ("extractOutputHash" : String).startsWith "extract" = true := by decide +kernel
            unfold callBuiltinStateful?
            rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
          simp only [evalSStmt, evalSExpr, evalSExprs, hAcc3, hLkCO3, hLkPre3L, hLkPre3P,
            hCallCat, hCallH256, hCallOH,
            Bind.bind, Except.bind] at h4
          have hBinEq : evalBinOp "===" (.vBytes (Crypto.hash256 (accBytes ++ chgBytes)))
              (.vBytes (pre.extract (pre.size - 40) (pre.size - 8))) (some "bytes") =
              .ok (.vBool (decide ((Crypto.hash256 (accBytes ++ chgBytes)).toList =
                (pre.extract (pre.size - 40) (pre.size - 8)).toList))) := rfl
          rw [hBinEq] at h4; dsimp only at h4
          cases hEqH : decide ((Crypto.hash256 (accBytes ++ chgBytes)).toList =
              (pre.extract (pre.size - 40) (pre.size - 8)).toList)
          · rw [hEqH] at h4; cases h4
          · exact ⟨chgBytes, hChgSpec, (byteArray_toList_eq_iff_s _ _).mp (of_decide_eq_true hEqH)⟩

/-! ## Part 1: Shipped `Auction` (`examples/ts/auction/Auction.runar.ts`) -/

/-- Independent semantic specification of shipped `Auction.bid` (NOT derived from `expandStatefulBodyWith`):
- Valid preimage (`SIGHASH_SINGLE | FORKID = 67`) and `bidder` signature
- Strictly higher bid (`bidAmount > oldBid`)
- **N-027 pot payment enforcement**: `newAmount ≥ extractAmount pre + bidAmount`
- No bogus `locktime < deadline` check (matching shipped `Auction.runar.ts`!)
- Single continuation output carrying `(bidder, bidAmount)` committed to `extractOutputHash pre` -/
def ShippedAuctionBidSpec
    (props : List ANFProperty) (codePart pre sig bidder : ByteArray)
    (bidAmount newAmount : Int) (txCtx : ByteArray := ByteArray.empty) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimageTx txCtx pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
  Crypto.checkSigTx txCtx sig bidder = true ∧
  newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) + bidAmount ∧
  newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
  ∃ (oldBidder : ByteArray) (oldBid : Int) (stateBytes outBytes : ByteArray),
    deserializeStateChecked props true codePart pre =
      .ok [("highestBidder", .vBytes oldBidder), ("highestBid", .vBigint oldBid)] ∧
    bidAmount > oldBid ∧
    serializeStatePropsChecked props
      { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } = .ok stateBytes ∧
    computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
    Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8)

/-- Independent semantic specification of shipped `Auction.close` (NOT derived from `expandStatefulBodyWith`):
- Valid preimage (`SIGHASH_ALL | FORKID = 65`)
- Authorized by readonly `auctioneer` (`checkSigTx txCtx sig auctioneer = true`)
- Deadline reached (`extractLocktime pre ≥ deadline`), block-height locktime (`< 500000000`),
  and non-final sequence (`extractSequence pre ≠ 0xffffffff`)
- Terminal spend (no continuation output required) -/
def ShippedAuctionCloseSpec
    (auctioneer : ByteArray) (deadline : Int) (pre sig : ByteArray)
    (txCtx : ByteArray := ByteArray.empty) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimageTx txCtx pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  Crypto.checkSigTx txCtx sig auctioneer = true ∧
  unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) ≥ deadline ∧
  unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) < 500000000 ∧
  unsignedSliceInt (pre.extract (pre.size - 44) (pre.size - 40)) ≠ 4294967295

/-- Shipped `Auction.bid` matching `examples/ts/auction/Auction.runar.ts` &
`conformance/tests/auction/expected-ir.json` (`SIGHASH_SINGLE | FORKID = 67`, N-027 pot payment). -/
def shippedAuctionBidMethod : SMethodAST :=
  { name := "bid"
    params :=
      [ { name := "sig", type := .sig }
      , { name := "bidder", type := .pubKey }
      , { name := "bidAmount", type := .bigint } ]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .var "bidder"])
      , .assert (.binOp ">" (.var "bidAmount") (.prop "highestBid"))
      , .assert (.binOp ">=" (.var "_newAmount")
          (.binOp "+" (.call "extractAmount" [.var "txPreimage"]) (.var "bidAmount")))
      , .updateProp "highestBidder" (.var "bidder")
      , .updateProp "highestBid" (.var "bidAmount") ]
    isPublic := true
    continuation := .autoSingleForkId }

/-- Shipped `Auction.close` matching `examples/ts/auction/Auction.runar.ts` &
`conformance/tests/auction/expected-ir.json` (`SIGHASH_ALL | FORKID = 65`, terminal). -/
def shippedAuctionCloseMethod : SMethodAST :=
  { name := "close"
    params := [{ name := "sig", type := .sig }]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .prop "auctioneer"])
      , .assert (.binOp ">=" (.call "extractLocktime" [.var "txPreimage"]) (.prop "deadline"))
      , .assert (.binOp "<" (.call "extractLocktime" [.var "txPreimage"]) (.intLit 500000000))
      , .assert (.binOp "!==" (.call "extractSequence" [.var "txPreimage"]) (.intLit 4294967295)) ]
    isPublic := true
    continuation := .autoTerminal }

/-- Shipped multi-method `Auction` contract matching `examples/ts/auction/Auction.runar.ts`. -/
def shippedAuctionContract (auctioneer : ByteArray) (deadline : Int) : SContractAST :=
  { contractName := "Auction"
    properties :=
      [ { name := "auctioneer", type := .pubKey, readonly := true,
          initialValue := some (.bytes auctioneer) }
      , { name := "highestBidder", type := .pubKey, readonly := false }
      , { name := "highestBid", type := .bigint, readonly := false }
      , { name := "deadline", type := .bigint, readonly := true,
          initialValue := some (.int deadline) } ]
    methods := [shippedAuctionBidMethod, shippedAuctionCloseMethod] }

private theorem deserializeFixed_shippedAuction_shape
    (auctioneer : ByteArray) (deadline : Int) (codePart pre : ByteArray) (usesCP : Bool)
    (decoded : List (String × Value))
    (hSz156 : pre.size ≥ 156)
    (hDec : deserializeStateChecked (shippedAuctionContract auctioneer deadline).properties usesCP codePart pre = .ok decoded) :
    ∃ (oldBidder : ByteArray) (oldBid : Int),
      decoded = [("highestBidder", .vBytes oldBidder), ("highestBid", .vBigint oldBid)] := by
  have hFixed : deserializeStateChecked (shippedAuctionContract auctioneer deadline).properties usesCP codePart pre =
      deserializeFixedStateChecked (shippedAuctionContract auctioneer deadline).properties pre := by
    cases usesCP <;> rfl
  rw [hFixed] at hDec
  have hNotLt156 : ¬ (pre.size < 156) := by omega
  unfold deserializeFixedStateChecked at hDec
  simp only [shippedAuctionContract, List.filter, Bool.not_false, Bool.not_true, hNotLt156, ↓reduceIte,
    List.foldl, statePropFixedSize, Nat.zero_add] at hDec
  split at hDec
  · cases hDec
  · unfold splitFixedStateFields at hDec
    dsimp only [statePropFixedSize, statePropIsNumeric] at hDec
    split at hDec
    · cases hDec
    · simp only [splitFixedStateFields, statePropIsNumeric, Bool.false_eq_true, ↓reduceIte,
        Except.ok.injEq] at hDec
      subst hDec
      exact ⟨_, _, rfl⟩

/-- **Wave 56 Theorem 1a (Shipped `Auction.bid`, `sel = 0`, Audit Finding F7):**
Universal over ALL `auctioneer`, `deadline`, `codePart`, `sig`, `bidder`, `bidAmount`, `newAmount`,
`pre`: any accepted spend of the compiled multi-method `Auction` Bitcoin Script on selector `0`
satisfies the independent specification `ShippedAuctionBidSpec` (including N-027 pot payment!). -/
theorem shippedAuction_bid_compiled_accept_implies_spec
    (auctioneer : ByteArray) (deadline : Int) (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig bidder pre : ByteArray) (bidAmount newAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (txCtx : ByteArray := ByteArray.empty)
    (hWF : checkSContractASTWF (shippedAuctionContract auctioneer deadline) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedAuctionContract auctioneer deadline)).methods
      (shippedAuctionContract auctioneer deadline).properties
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hOracle : PushTxOracleConsistentFor txCtx 67)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedAuctionContract auctioneer deadline))
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod) true codePart
      [("sig", .tBytes), ("bidder", .tBytes), ("bidAmount", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
                   ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := initProps, txCtx := txCtx }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true) :
    ShippedAuctionBidSpec (shippedAuctionContract auctioneer deadline).properties
      codePart pre sig bidder bidAmount newAmount txCtx := by
  let c := shippedAuctionContract auctioneer deadline
  have hSel : 0 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedAuctionContract, shippedAuctionBidMethod, shippedAuctionCloseMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[0]'hSel)) = true := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 0 hSel
    [("sig", .tBytes), ("bidder", .tBytes), ("bidAmount", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
                 ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
      props := initProps, txCtx := txCtx }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c true codePart shippedAuctionBidMethod
      [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
       ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      initProps [] txCtx).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
                 ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [], txCtx := txCtx }
  have hExp : expandStatefulBodyWith sMethods shippedAuctionBidMethod =
      [ .assert (.checkPreimage (.var "txPreimage") (some 67))
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .var "bidder"])
      , .assert (.binOp ">" (.var "bidAmount") (.prop "highestBid"))
      , .assert (.binOp ">=" (.var "_newAmount")
          (.binOp "+" (.call "extractAmount" [.var "txPreimage"]) (.var "bidAmount")))
      , .updateProp "highestBidder" (.var "bidder")
      , .updateProp "highestBid" (.var "bidAmount")
      , .varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])
      , .assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))
      , .varDecl "___ep_stScr" .getStateScript
      , .varDecl "___ep_stOut"
          (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])
      , .assert (.binOp "===" (.call "hash256" [.var "___ep_stOut"])
          (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBodyWith sMethods shippedAuctionBidMethod)).isOk = true at hOk
  rw [hExp] at hOk
  -- Step 1: checkPreimage
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") (some 67))) with
  | error _ => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hSz156, hCheckPre, hS1Eq⟩ := step1_checkPreimage_s props codePart pre (some 67) sMethods s0 p1 rfl rfl hSt1
      rw [hS1Eq] at hOk
      -- Step 2: extractSigHashType === 67
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))) with
      | error _ => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSH67, hS2Eq⟩ := step2_sighash_s props true codePart pre 67 sMethods s0 p2 rfl rfl hSt2
          rw [hS2Eq] at hOk
          -- Step 3: deserializeState
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error _ => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              obtain ⟨decoded, hDecRaw, hS3Eq⟩ := step3_deserialize_s props true codePart pre sMethods s0 p3 rfl rfl hSt3
              obtain ⟨oldBidder, oldBid, hDecShape⟩ := deserializeFixed_shippedAuction_shape auctioneer deadline codePart pre true decoded hSz156 hDecRaw
              subst hDecShape
              rw [hS3Eq] at hOk
              let s3 := (s0.setProp "highestBidder" (.vBytes oldBidder)).setProp "highestBid" (.vBigint oldBid)
              change (evalSStmts props true codePart sMethods s3 _).isOk = true at hOk
              -- Step 4: checkSig(sig, bidder)
              rw [evalSStmts.eq_3] at hOk
              cases hSt4 : evalSStmt props true codePart sMethods s3 (.assert (.call "checkSig" [.var "sig", .var "bidder"])) with
              | error _ => simp [hSt4, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p4 =>
                  simp only [hSt4, Bind.bind, Except.bind] at hOk
                  have hSigOk : Crypto.checkSigTx txCtx sig bidder = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig bidder
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    have hLkBid : s3.lookupLocal "bidder" = none ∧ s3.lookupParam "bidder" = some (.vBytes bidder) := ⟨rfl, rfl⟩
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkBid.1, hLkBid.2,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSigTx s3.txCtx sig bidder
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨hCs, by rw [← hSt4]⟩
                  rw [hSigOk.2] at hOk
                  -- Step 5: bidAmount > this.highestBid
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt5 : evalSStmt props true codePart sMethods s3
                      (.assert (.binOp ">" (.var "bidAmount") (.prop "highestBid"))) with
                  | error _ => simp [hSt5, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p5 =>
                      simp only [hSt5, Bind.bind, Except.bind] at hOk
                      have hGtOk : bidAmount > oldBid ∧ p5.2 = s3 := by
                        have hLkBA : s3.lookupLocal "bidAmount" = none ∧ s3.lookupParam "bidAmount" = some (.vBigint bidAmount) := ⟨rfl, rfl⟩
                        have hLkHB : s3.lookupProp "highestBid" = some (.vBigint oldBid) := by
                          simp [s3, SASTState.setProp, SASTState.lookupProp]
                        simp only [evalSStmt, evalSExpr, hLkBA.1, hLkBA.2, hLkHB,
                          evalBinOp, Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt5
                        cases hG : decide (bidAmount > oldBid)
                        · rw [hG] at hSt5; cases hSt5
                        · rw [hG] at hSt5; simp only [Except.ok.injEq] at hSt5
                          exact ⟨of_decide_eq_true hG, by rw [← hSt5]⟩
                      rw [hGtOk.2] at hOk
                      -- Step 6: _newAmount >= extractAmount(txPreimage) + bidAmount (N-027!)
                      rw [evalSStmts.eq_3] at hOk
                      have hCallEA : ∀ txCtx hs, callBuiltinStateful? codePart "extractAmount" [.vBytes pre] txCtx hs =
                          .ok (some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                        intro txCtx hs
                        have hNotLt52 : ¬ (pre.size < 52) := by omega
                        have hStarts : ("extractAmount" : String).startsWith "extract" = true := by decide +kernel
                        unfold callBuiltinStateful?
                        rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt52, ↓reduceIte]
                      cases hSt6 : evalSStmt props true codePart sMethods s3
                          (.assert (.binOp ">=" (.var "_newAmount")
                            (.binOp "+" (.call "extractAmount" [.var "txPreimage"]) (.var "bidAmount")))) with
                      | error _ => simp [hSt6, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p6 =>
                          simp only [hSt6, Bind.bind, Except.bind] at hOk
                          have hPotOk : newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) + bidAmount ∧
                              p6.2 = s3 := by
                            have hLkNA : s3.lookupLocal "_newAmount" = none ∧ s3.lookupParam "_newAmount" = some (.vBigint newAmount) := ⟨rfl, rfl⟩
                            have hLkPre : s3.lookupLocal "txPreimage" = none ∧ s3.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                            have hLkBA : s3.lookupLocal "bidAmount" = none ∧ s3.lookupParam "bidAmount" = some (.vBigint bidAmount) := ⟨rfl, rfl⟩
                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkNA.1, hLkNA.2, hLkPre.1, hLkPre.2,
                              hLkBA.1, hLkBA.2, hCallEA, evalBinOp, Pure.pure, Except.pure,
                              Bind.bind, Except.bind] at hSt6
                            cases hP : decide (newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) + bidAmount)
                            · rw [hP] at hSt6; cases hSt6
                            · rw [hP] at hSt6; simp only [Except.ok.injEq] at hSt6
                              exact ⟨of_decide_eq_true hP, by rw [← hSt6]⟩
                          rw [hPotOk.2] at hOk
                          -- Step 7-8: updateProp highestBidder & highestBid
                          rw [evalSStmts.eq_3] at hOk
                          have hSt7 : evalSStmt props true codePart sMethods s3 (.updateProp "highestBidder" (.var "bidder")) =
                              .ok (none, s3.setProp "highestBidder" (.vBytes bidder)) := by
                            have hLk : s3.lookupLocal "bidder" = none ∧ s3.lookupParam "bidder" = some (.vBytes bidder) := ⟨rfl, rfl⟩
                            simp only [evalSStmt, evalSExpr, hLk.1, hLk.2, Bind.bind, Except.bind]
                          rw [hSt7] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                          let s7 := s3.setProp "highestBidder" (.vBytes bidder)
                          change (evalSStmts props true codePart sMethods s7 _).isOk = true at hOk
                          rw [evalSStmts.eq_3] at hOk
                          have hSt8 : evalSStmt props true codePart sMethods s7 (.updateProp "highestBid" (.var "bidAmount")) =
                              .ok (none, s7.setProp "highestBid" (.vBigint bidAmount)) := by
                            have hLk : s7.lookupLocal "bidAmount" = none ∧ s7.lookupParam "bidAmount" = some (.vBigint bidAmount) := ⟨rfl, rfl⟩
                            simp only [evalSStmt, evalSExpr, hLk.1, hLk.2, Bind.bind, Except.bind]
                          rw [hSt8] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                          let s8 := s7.setProp "highestBid" (.vBigint bidAmount)
                          change (evalSStmts props true codePart sMethods s8 _).isOk = true at hOk
                          -- Step 9: ___ep_inAmt = extractAmount(txPreimage)
                          rw [evalSStmts.eq_3] at hOk
                          have hSt9 : evalSStmt props true codePart sMethods s8 (.varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])) =
                              .ok (none, s8.setLocal "___ep_inAmt" (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                            have hLk : s8.lookupLocal "txPreimage" = none ∧ s8.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                            simp only [evalSStmt, evalSExpr, evalSExprs, hLk.1, hLk.2, hCallEA, Bind.bind, Except.bind]
                          rw [hSt9] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                          let s9 := s8.setLocal "___ep_inAmt" (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))
                          change (evalSStmts props true codePart sMethods s9 _).isOk = true at hOk
                          -- Step 10: _newAmount >= ___ep_inAmt
                          rw [evalSStmts.eq_3] at hOk
                          cases hSt10 : evalSStmt props true codePart sMethods s9
                              (.assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))) with
                          | error _ => simp [hSt10, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                          | ok p10 =>
                              simp only [hSt10, Bind.bind, Except.bind] at hOk
                              have hAmtOk : newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧ p10.2 = s9 := by
                                have hLkNA : s9.lookupLocal "_newAmount" = none ∧ s9.lookupParam "_newAmount" = some (.vBigint newAmount) := ⟨rfl, rfl⟩
                                have hLkIA : s9.lookupLocal "___ep_inAmt" = some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)))) := rfl
                                simp only [evalSStmt, evalSExpr, hLkNA.1, hLkNA.2, hLkIA, evalBinOp,
                                  Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt10
                                cases hA : decide (newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)))
                                · rw [hA] at hSt10; cases hSt10
                                · rw [hA] at hSt10; simp only [Except.ok.injEq] at hSt10
                                  exact ⟨of_decide_eq_true hA, by rw [← hSt10]⟩
                              rw [hAmtOk.2] at hOk
                              -- Step 11: ___ep_stScr = getStateScript
                              rw [evalSStmts.eq_3] at hOk
                              cases hSt11 : evalSStmt props true codePart sMethods s9 (.varDecl "___ep_stScr" .getStateScript) with
                              | error _ => simp [hSt11, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                              | ok p11 =>
                                  simp only [hSt11, Bind.bind, Except.bind] at hOk
                                  have hSerOk : ∃ stateBytes,
                                      serializeStatePropsChecked props { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } = .ok stateBytes ∧
                                      p11.2 = s9.setLocal "___ep_stScr" (.vBytes stateBytes) := by
                                    simp only [evalSStmt, evalSExpr, SASTState.toPropsOnlyAnf, Bind.bind, Except.bind] at hSt11
                                    have hSerEq : serializeStatePropsChecked props { props := s9.props } =
                                        serializeStatePropsChecked props { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } := by
                                      unfold serializeStatePropsChecked
                                      simp only [props, c, shippedAuctionContract, List.filter, Bool.not_false, Bool.not_true]
                                      have hHB1 : State.lookupProp { props := s9.props } "highestBidder" = some (.vBytes bidder) := by
                                        simp [s9, s8, s7, SASTState.setLocal, SASTState.setProp, State.lookupProp, List.find?, String.reduceBEq]
                                      have hHB2 : State.lookupProp { props := s9.props } "highestBid" = some (.vBigint bidAmount) := by
                                        simp [s9, s8, s7, SASTState.setLocal, SASTState.setProp, State.lookupProp]
                                      have hClean1 : State.lookupProp { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } "highestBidder" = some (.vBytes bidder) := rfl
                                      have hClean2 : State.lookupProp { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } "highestBid" = some (.vBigint bidAmount) := rfl
                                      simp [serializeStatePropsChecked.go, hHB1, hHB2, hClean1, hClean2]
                                    rw [hSerEq] at hSt11
                                    cases hS : serializeStatePropsChecked props { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } with
                                    | error _ => rw [hS] at hSt11; cases hSt11
                                    | ok sb => rw [hS] at hSt11; simp only [Except.ok.injEq] at hSt11; exact ⟨sb, rfl, by rw [← hSt11]⟩
                                  obtain ⟨stateBytes, hSerEq, hS11Eq⟩ := hSerOk
                                  rw [hS11Eq] at hOk
                                  let s11 := s9.setLocal "___ep_stScr" (.vBytes stateBytes)
                                  change (evalSStmts props true codePart sMethods s11 _).isOk = true at hOk
                                  -- Step 12: ___ep_stOut = computeStateOutput(...)
                                  rw [evalSStmts.eq_3] at hOk
                                  cases hSt12 : evalSStmt props true codePart sMethods s11
                                      (.varDecl "___ep_stOut" (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])) with
                                  | error _ => simp [hSt12, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                                  | ok p12 =>
                                      simp only [hSt12, Bind.bind, Except.bind] at hOk
                                      have hCsoOk : ∃ outBytes, computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
                                          p12.2 = s11.setLocal "___ep_stOut" (.vBytes outBytes) := by
                                        have hLkPre : s11.lookupLocal "txPreimage" = none ∧ s11.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                                        have hLkScr : s11.lookupLocal "___ep_stScr" = some (.vBytes stateBytes) := rfl
                                        have hLkNA : s11.lookupLocal "_newAmount" = none ∧ s11.lookupParam "_newAmount" = some (.vBigint newAmount) := ⟨rfl, rfl⟩
                                        have hNS : ("computeStateOutput" : String).startsWith "extract" = false := by decide +kernel
                                        have hHS : (props.any (fun p => !p.readonly)) = true := rfl
                                        simp only [evalSStmt, evalSExpr, evalSExprs, hLkPre.1, hLkPre.2, hLkScr,
                                          hLkNA.1, hLkNA.2, callBuiltinStateful?, hNS, hHS, Bool.false_eq_true, ↓reduceIte,
                                          valueAsBytesNum?, valueAsNum?, Bind.bind, Except.bind] at hSt12
                                        cases hC : computeStateOutputChecked codePart stateBytes newAmount with
                                        | error _ => rw [hC] at hSt12; cases hSt12
                                        | ok ob => rw [hC] at hSt12; simp only [Except.ok.injEq] at hSt12; exact ⟨ob, rfl, by rw [← hSt12]⟩
                                      obtain ⟨outBytes, hCsoEq, hS12Eq⟩ := hCsoOk
                                      rw [hS12Eq] at hOk
                                      let s12 := s11.setLocal "___ep_stOut" (.vBytes outBytes)
                                      change (evalSStmts props true codePart sMethods s12 _).isOk = true at hOk
                                      -- Step 13: assert(hash256(___ep_stOut) === extractOutputHash(txPreimage))
                                      rw [evalSStmts.eq_2] at hOk
                                      cases hSt13 : evalSStmt props true codePart sMethods s12
                                          (.assert (.binOp "===" (.call "hash256" [.var "___ep_stOut"])
                                            (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes"))) with
                                      | error _ => rw [hSt13] at hOk; cases hOk
                                      | ok _ =>
                                          have hLkOut : s12.lookupLocal "___ep_stOut" = some (.vBytes outBytes) := rfl
                                          have hLkPre : s12.lookupLocal "txPreimage" = none ∧ s12.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                                          have hCallH256 := callBuiltin_hash256 codePart outBytes
                                          have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] s12.txCtx (props.any (fun p => !p.readonly)) =
                                              .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
                                            have hNotLt : ¬ (pre.size < 40) := by omega
                                            have hStarts : ("extractOutputHash" : String).startsWith "extract" = true := by decide +kernel
                                            unfold callBuiltinStateful?
                                            rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
                                          simp only [evalSStmt, evalSExpr, evalSExprs, hLkOut, hLkPre.1, hLkPre.2,
                                            hCallH256, hCallOH, Bind.bind, Except.bind] at hSt13
                                          have hBinEq : evalBinOp "===" (.vBytes (Crypto.hash256 outBytes))
                                              (.vBytes (pre.extract (pre.size - 40) (pre.size - 8))) (some "bytes") =
                                              .ok (.vBool (decide ((Crypto.hash256 outBytes).toList =
                                                (pre.extract (pre.size - 40) (pre.size - 8)).toList))) := rfl
                                          rw [hBinEq] at hSt13; dsimp only at hSt13
                                          cases hEqH : decide ((Crypto.hash256 outBytes).toList =
                                              (pre.extract (pre.size - 40) (pre.size - 8)).toList)
                                          · rw [hEqH] at hSt13; cases hSt13
                                          · exact ⟨hSz156, hCheckPre, hSH67, hSigOk.1, hPotOk.1, hAmtOk.1,
                                              oldBidder, oldBid, stateBytes, outBytes, hDecRaw, hGtOk.1,
                                              hSerEq, hCsoEq, (byteArray_toList_eq_iff_s _ _).mp (of_decide_eq_true hEqH)⟩

/-- **Wave 56 Theorem 1b (Shipped `Auction.close`, `sel = 1`, terminal, Audit Finding F7):**
Universal over ALL `auctioneer`, `deadline`, `codePart`, `sig`, `pre`: any accepted terminal spend
of the compiled multi-method `Auction` Bitcoin Script on selector `1` satisfies the independent
specification `ShippedAuctionCloseSpec` (`auctioneer` sig + `locktime ≥ deadline` +
`locktime < 500000000` + `sequence ≠ 0xffffffff`). -/
theorem shippedAuction_close_compiled_accept_implies_spec
    (auctioneer : ByteArray) (deadline : Int) (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig pre : ByteArray) (initProps : List (String × Value)) (initialStack : StackState)
    (txCtx : ByteArray := ByteArray.empty)
    (hWF : checkSContractASTWF (shippedAuctionContract auctioneer deadline) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedAuctionContract auctioneer deadline)).methods
      (shippedAuctionContract auctioneer deadline).properties
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) = false)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistentFor txCtx 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedAuctionContract auctioneer deadline))
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) false codePart
      [("sig", .tBytes), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)], props := initProps, txCtx := txCtx }
      initialStack)
    (hAuctProp : (initProps.find? (·.1 == "auctioneer")).map Prod.snd = some (.vBytes auctioneer))
    (hDeadProp : (initProps.find? (·.1 == "deadline")).map Prod.snd = some (.vBigint deadline))
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true) :
    ShippedAuctionCloseSpec auctioneer deadline pre sig txCtx := by
  let c := shippedAuctionContract auctioneer deadline
  have hSel : 1 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedAuctionContract, shippedAuctionBidMethod, shippedAuctionCloseMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[1]'hSel)) = false := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 1 hSel
    [("sig", .tBytes), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)], props := initProps, txCtx := txCtx }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c false codePart shippedAuctionCloseMethod
      [("sig", .vBytes sig), ("txPreimage", .vBytes pre)] initProps [] txCtx).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [], txCtx := txCtx }
  have hExp : expandStatefulBodyWith sMethods shippedAuctionCloseMethod =
      [ .assert (.checkPreimage (.var "txPreimage") none)
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .prop "auctioneer"])
      , .assert (.binOp ">=" (.call "extractLocktime" [.var "txPreimage"]) (.prop "deadline"))
      , .assert (.binOp "<" (.call "extractLocktime" [.var "txPreimage"]) (.intLit 500000000))
      , .assert (.binOp "!==" (.call "extractSequence" [.var "txPreimage"]) (.intLit 4294967295)) ] := rfl
  change (evalSStmts props false codePart sMethods s0 (expandStatefulBodyWith sMethods shippedAuctionCloseMethod)).isOk = true at hOk
  rw [hExp] at hOk
  -- Step 1: checkPreimage
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props false codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") none)) with
  | error _ => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hCheckPre, hS1Eq⟩ := step1_checkPreimage_noCP_s props codePart pre none sMethods s0 p1 rfl rfl hSt1
      rw [hS1Eq] at hOk
      -- Step 2: extractSigHashType === 65
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props false codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))) with
      | error _ => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSH65, hS2Eq⟩ := step2_sighash_s props false codePart pre 65 sMethods s0 p2 rfl rfl hSt2
          rw [hS2Eq] at hOk
          -- Step 3: deserializeState
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props false codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error _ => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              obtain ⟨decoded, hDecRaw, hS3Eq⟩ := step3_deserialize_s props false codePart pre sMethods s0 p3 rfl rfl hSt3
              have hSz156 : pre.size ≥ 156 := by
                have hF : deserializeStateChecked props false codePart pre = deserializeFixedStateChecked props pre := rfl
                rw [hF] at hDecRaw
                unfold deserializeFixedStateChecked at hDecRaw
                by_cases hLt : pre.size < 156
                · simp only [props, c, shippedAuctionContract, List.filter, Bool.not_false, Bool.not_true,
                    hLt, ↓reduceIte] at hDecRaw
                  cases hDecRaw
                · omega
              obtain ⟨oldBidder, oldBid, hDecEq⟩ :=
                deserializeFixed_shippedAuction_shape auctioneer deadline codePart pre false decoded hSz156 hDecRaw
              subst hDecEq
              rw [hS3Eq] at hOk
              let s3 := (s0.setProp "highestBidder" (.vBytes oldBidder)).setProp "highestBid" (.vBigint oldBid)
              have hLkAuct : s3.lookupProp "auctioneer" = some (.vBytes auctioneer) := by
                simp only [s3, s0, SASTState.setProp, SASTState.lookupProp, List.find?_cons, String.reduceBEq]
                rw [find?_filter_ne _ "highestBid" "auctioneer" (by decide)]
                simp only [List.find?_cons, String.reduceBEq]
                rw [find?_filter_ne _ "highestBidder" "auctioneer" (by decide)]
                exact hAuctProp
              have hLkDead : s3.lookupProp "deadline" = some (.vBigint deadline) := by
                simp only [s3, s0, SASTState.setProp, SASTState.lookupProp, List.find?_cons, String.reduceBEq]
                rw [find?_filter_ne _ "highestBid" "deadline" (by decide)]
                simp only [List.find?_cons, String.reduceBEq]
                rw [find?_filter_ne _ "highestBidder" "deadline" (by decide)]
                exact hDeadProp
              change (evalSStmts props false codePart sMethods s3 _).isOk = true at hOk
              -- Step 4: checkSig(sig, this.auctioneer)
              rw [evalSStmts.eq_3] at hOk
              cases hSt4 : evalSStmt props false codePart sMethods s3 (.assert (.call "checkSig" [.var "sig", .prop "auctioneer"])) with
              | error _ => simp [hSt4, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p4 =>
                  simp only [hSt4, Bind.bind, Except.bind] at hOk
                  have hSigOk : Crypto.checkSigTx txCtx sig auctioneer = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig auctioneer
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkAuct,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSigTx s3.txCtx sig auctioneer
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨hCs, by rw [← hSt4]⟩
                  rw [hSigOk.2] at hOk
                  have hCallLT : callBuiltinStateful? codePart "extractLocktime" [.vBytes pre] s3.txCtx (props.any (fun p => !p.readonly)) =
                      .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4))))) := by
                    have hNotLt : ¬ (pre.size < 8) := by omega
                    have hStarts : ("extractLocktime" : String).startsWith "extract" = true := by decide +kernel
                    unfold callBuiltinStateful?
                    rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
                  -- Step 5: extractLocktime(txPreimage) >= this.deadline
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt5 : evalSStmt props false codePart sMethods s3
                      (.assert (.binOp ">=" (.call "extractLocktime" [.var "txPreimage"]) (.prop "deadline"))) with
                  | error _ => simp [hSt5, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p5 =>
                      simp only [hSt5, Bind.bind, Except.bind] at hOk
                      have hGeOk : unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) ≥ deadline ∧ p5.2 = s3 := by
                        have hLkPre : s3.lookupLocal "txPreimage" = none ∧ s3.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                        simp only [evalSStmt, evalSExpr, evalSExprs, hLkPre.1, hLkPre.2, hLkDead,
                          hCallLT, evalBinOp, Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt5
                        cases hG : decide (unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) ≥ deadline)
                        · rw [hG] at hSt5; cases hSt5
                        · rw [hG] at hSt5; simp only [Except.ok.injEq] at hSt5
                          exact ⟨of_decide_eq_true hG, by rw [← hSt5]⟩
                      rw [hGeOk.2] at hOk
                      -- Step 6: extractLocktime(txPreimage) < 500000000
                      rw [evalSStmts.eq_3] at hOk
                      cases hSt6 : evalSStmt props false codePart sMethods s3
                          (.assert (.binOp "<" (.call "extractLocktime" [.var "txPreimage"]) (.intLit 500000000))) with
                      | error _ => simp [hSt6, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p6 =>
                          simp only [hSt6, Bind.bind, Except.bind] at hOk
                          have hLtOk : unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) < 500000000 ∧ p6.2 = s3 := by
                            have hLkPre : s3.lookupLocal "txPreimage" = none ∧ s3.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkPre.1, hLkPre.2,
                              hCallLT, evalBinOp, Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt6
                            cases hL : decide (unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) < 500000000)
                            · rw [hL] at hSt6; cases hSt6
                            · rw [hL] at hSt6; simp only [Except.ok.injEq] at hSt6
                              exact ⟨of_decide_eq_true hL, by rw [← hSt6]⟩
                          rw [hLtOk.2] at hOk
                          -- Step 7: extractSequence(txPreimage) !== 0xffffffff
                          rw [evalSStmts.eq_2] at hOk
                          cases hSt7 : evalSStmt props false codePart sMethods s3
                              (.assert (.binOp "!==" (.call "extractSequence" [.var "txPreimage"]) (.intLit 4294967295))) with
                          | error _ => rw [hSt7] at hOk; cases hOk
                          | ok _ =>
                              have hCallSeq : callBuiltinStateful? codePart "extractSequence" [.vBytes pre] s3.txCtx (props.any (fun p => !p.readonly)) =
                                  .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 44) (pre.size - 40))))) := by
                                have hNotLt : ¬ (pre.size < 44) := by omega
                                have hStarts : ("extractSequence" : String).startsWith "extract" = true := by decide +kernel
                                unfold callBuiltinStateful?
                                rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
                              have hLkPre : s3.lookupLocal "txPreimage" = none ∧ s3.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                              simp only [evalSStmt, evalSExpr, evalSExprs, hLkPre.1, hLkPre.2,
                                hCallSeq, evalBinOp, Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt7
                              cases hNe : (!decide (unsignedSliceInt (pre.extract (pre.size - 44) (pre.size - 40)) = 4294967295))
                              · rw [hNe] at hSt7; cases hSt7
                              · have hSeqNe : unsignedSliceInt (pre.extract (pre.size - 44) (pre.size - 40)) ≠ 4294967295 := by
                                  intro hEq
                                  simp [hEq] at hNe
                                exact ⟨hSz156, hCheckPre, hSH65, hSigOk.1, hGeOk.1, hLtOk.1, hSeqNe⟩

/-! ## Part 2: Shipped `SimpleNFT` (`examples/ts/token-nft/NFTExample.runar.ts`) -/

/-- Independent semantic specification of shipped `SimpleNFT.transfer` (`SIGHASH_ALL | FORKID = 65`):
- Valid preimage (`65`), owner authorization (`checkSig sig oldOwner = true`), `outputSatoshis ≥ 1`
- Explicit `addOutput(outputSatoshis, [newOwner])` + optional P2PKH change output committed to `extractOutputHash pre` -/
def ShippedNftTransferSpec
    (props : List ANFProperty) (codePart pre sig newOwner changePkh : ByteArray)
    (outputSatoshis changeAmount : Int) (txCtx : ByteArray := ByteArray.empty) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimageTx txCtx pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  outputSatoshis ≥ 1 ∧
  ∃ (oldOwner stateBytes outBytes chgBytes : ByteArray),
    deserializeStateChecked props true codePart pre = .ok [("owner", .vBytes oldOwner)] ∧
    Crypto.checkSigTx txCtx sig oldOwner = true ∧
    serializeAddOutputValsChecked [.vBytes newOwner] (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stateBytes ∧
    computeStateOutputChecked codePart stateBytes outputSatoshis = .ok outBytes ∧
    ((changeAmount = 0 ∧ chgBytes = ByteArray.empty) ∨
     (changeAmount ≠ 0 ∧ buildChangeOutputChecked changePkh changeAmount = .ok chgBytes)) ∧
    Crypto.hash256 (outBytes ++ chgBytes) = pre.extract (pre.size - 40) (pre.size - 8)

/-- Independent semantic specification of shipped `SimpleNFT.burn` (`SIGHASH_ALL | FORKID = 65`, terminal):
- Valid preimage (`65`), owner authorization (`checkSigTx txCtx sig oldOwner = true`), no continuation output -/
def ShippedNftBurnSpec (props : List ANFProperty) (codePart pre sig : ByteArray)
    (txCtx : ByteArray := ByteArray.empty) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimageTx txCtx pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  ∃ oldOwner : ByteArray,
    deserializeStateChecked props false codePart pre = .ok [("owner", .vBytes oldOwner)] ∧
    Crypto.checkSigTx txCtx sig oldOwner = true

/-- Shipped `SimpleNFT.transfer` matching `examples/ts/token-nft/NFTExample.runar.ts`. -/
def shippedNftTransferMethod : SMethodAST :=
  { name := "transfer"
    params :=
      [ { name := "sig", type := .sig }
      , { name := "newOwner", type := .pubKey }
      , { name := "outputSatoshis", type := .bigint } ]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))
      , .addOutput (.var "outputSatoshis") [.var "newOwner"] none ]
    isPublic := true
    continuation := .autoMultiOutput }

/-- Shipped `SimpleNFT.burn` matching `examples/ts/token-nft/NFTExample.runar.ts`. -/
def shippedNftBurnMethod : SMethodAST :=
  { name := "burn"
    params := [{ name := "sig", type := .sig }]
    body := [.assert (.call "checkSig" [.var "sig", .prop "owner"])]
    isPublic := true
    continuation := .autoTerminal }

/-- Shipped multi-method `SimpleNFT` contract matching `examples/ts/token-nft/NFTExample.runar.ts`. -/
def shippedSimpleNftContract (tokenId metadata : ByteArray) : SContractAST :=
  { contractName := "SimpleNFT"
    properties :=
      [ { name := "owner", type := .pubKey, readonly := false }
      , { name := "tokenId", type := .byteString, readonly := true,
          initialValue := some (.bytes tokenId) }
      , { name := "metadata", type := .byteString, readonly := true,
          initialValue := some (.bytes metadata) } ]
    methods := [shippedNftTransferMethod, shippedNftBurnMethod] }

private theorem deserializeFixed_shippedNft_shape
    (tokenId metadata codePart pre : ByteArray) (usesCP : Bool)
    (decoded : List (String × Value))
    (hSz156 : pre.size ≥ 156)
    (hDec : deserializeStateChecked (shippedSimpleNftContract tokenId metadata).properties usesCP codePart pre = .ok decoded) :
    ∃ oldOwner : ByteArray, decoded = [("owner", .vBytes oldOwner)] := by
  have hFixed : deserializeStateChecked (shippedSimpleNftContract tokenId metadata).properties usesCP codePart pre =
      deserializeFixedStateChecked (shippedSimpleNftContract tokenId metadata).properties pre := by
    cases usesCP <;> rfl
  rw [hFixed] at hDec
  have hNotLt156 : ¬ (pre.size < 156) := by omega
  unfold deserializeFixedStateChecked at hDec
  simp only [shippedSimpleNftContract, List.filter, Bool.not_false, Bool.not_true, hNotLt156, ↓reduceIte,
    List.foldl, statePropFixedSize, Nat.zero_add] at hDec
  split at hDec
  · cases hDec
  · simp only [splitFixedStateFields, statePropIsNumeric, Bool.false_eq_true, ↓reduceIte,
      Except.ok.injEq] at hDec
    exact ⟨_, hDec.symm⟩

/-- **Wave 56 Theorem 2a (Shipped `SimpleNFT.transfer`, `sel = 0`, Audit Finding F7):**
Universal over ALL `tokenId`, `metadata`, `codePart`, `sig`, `newOwner`, `outputSatoshis`,
`changePkh`, `changeAmount`, `pre`: any accepted spend of compiled multi-method `SimpleNFT`
on selector `0` satisfies `ShippedNftTransferSpec`. -/
theorem shippedSimpleNft_transfer_compiled_accept_implies_spec
    (tokenId metadata codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig newOwner changePkh pre : ByteArray) (outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (txCtx : ByteArray := ByteArray.empty)
    (hWF : checkSContractASTWF (shippedSimpleNftContract tokenId metadata) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftTransferMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)).methods
      (shippedSimpleNftContract tokenId metadata).properties
      (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftTransferMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistentFor txCtx 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedSimpleNftContract tokenId metadata))
      (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftTransferMethod) true codePart
      [("sig", .tBytes), ("newOwner", .tBytes), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("newOwner", .vBytes newOwner), ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
        props := initProps, txCtx := txCtx }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true) :
    ShippedNftTransferSpec (shippedSimpleNftContract tokenId metadata).properties
      codePart pre sig newOwner changePkh outputSatoshis changeAmount txCtx := by
  let c := shippedSimpleNftContract tokenId metadata
  have hSel : 0 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedSimpleNftContract, shippedNftTransferMethod, shippedNftBurnMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[0]'hSel)) = true := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 0 hSel
    [("sig", .tBytes), ("newOwner", .tBytes), ("outputSatoshis", .tInt),
     ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("newOwner", .vBytes newOwner), ("outputSatoshis", .vBigint outputSatoshis),
                 ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
      props := initProps, txCtx := txCtx }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c true codePart shippedNftTransferMethod
      [("sig", .vBytes sig), ("newOwner", .vBytes newOwner), ("outputSatoshis", .vBigint outputSatoshis),
       ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      initProps [] txCtx).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("newOwner", .vBytes newOwner), ("outputSatoshis", .vBigint outputSatoshis),
                 ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [], txCtx := txCtx }
  have hExp : expandStatefulBodyWith sMethods shippedNftTransferMethod =
      [ .assert (.checkPreimage (.var "txPreimage") none)
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))
      , .addOutput (.var "outputSatoshis") [.var "newOwner"] (some "___ep_out_0")
      , .varDecl "___ep_chgPKH" (.var "_changePKH")
      , .varDecl "___ep_chgAmt" (.var "_changeAmount")
      , .varDecl "___ep_chgOut"
          (.ternary
            (.binOp "!==" (.var "___ep_chgAmt") (.intLit 0))
            (.call "buildChangeOutput" [.var "___ep_chgPKH", .var "___ep_chgAmt"])
            (.bytesLit ByteArray.empty))
      , .assert (.binOp "==="
          (.call "hash256" [.call "cat" [.var "___ep_out_0", .var "___ep_chgOut"]])
          (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBodyWith sMethods shippedNftTransferMethod)).isOk = true at hOk
  rw [hExp] at hOk
  -- Step 1: checkPreimage
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") none)) with
  | error _ => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hSz156, hCheckPre, hS1Eq⟩ := step1_checkPreimage_s props codePart pre none sMethods s0 p1 rfl rfl hSt1
      rw [hS1Eq] at hOk
      -- Step 2: sighash === 65
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))) with
      | error _ => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSH65, hS2Eq⟩ := step2_sighash_s props true codePart pre 65 sMethods s0 p2 rfl rfl hSt2
          rw [hS2Eq] at hOk
          -- Step 3: deserializeState
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error _ => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              obtain ⟨decoded, hDecRaw, hS3Eq⟩ := step3_deserialize_s props true codePart pre sMethods s0 p3 rfl rfl hSt3
              obtain ⟨oldOwner, hDecShape⟩ := deserializeFixed_shippedNft_shape tokenId metadata codePart pre true decoded hSz156 hDecRaw
              subst hDecShape
              rw [hS3Eq] at hOk
              let s3 := s0.setProp "owner" (.vBytes oldOwner)
              change (evalSStmts props true codePart sMethods s3 _).isOk = true at hOk
              -- Step 4: checkSig(sig, this.owner)
              rw [evalSStmts.eq_3] at hOk
              cases hSt4 : evalSStmt props true codePart sMethods s3 (.assert (.call "checkSig" [.var "sig", .prop "owner"])) with
              | error _ => simp [hSt4, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p4 =>
                  simp only [hSt4, Bind.bind, Except.bind] at hOk
                  have hSigOk : Crypto.checkSigTx txCtx sig oldOwner = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig oldOwner
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    have hLkOwn : s3.lookupProp "owner" = some (.vBytes oldOwner) := by
                      simp [s3, SASTState.setProp, SASTState.lookupProp]
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkOwn,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSigTx s3.txCtx sig oldOwner
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨hCs, by rw [← hSt4]⟩
                  rw [hSigOk.2] at hOk
                  -- Step 5: outputSatoshis >= 1
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt5 : evalSStmt props true codePart sMethods s3
                      (.assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))) with
                  | error _ => simp [hSt5, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p5 =>
                      simp only [hSt5, Bind.bind, Except.bind] at hOk
                      have hSatsOk : outputSatoshis ≥ 1 ∧ p5.2 = s3 := by
                        have hLkOS : s3.lookupLocal "outputSatoshis" = none ∧ s3.lookupParam "outputSatoshis" = some (.vBigint outputSatoshis) := ⟨rfl, rfl⟩
                        simp only [evalSStmt, evalSExpr, hLkOS.1, hLkOS.2, evalBinOp,
                          Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt5
                        cases hG : decide (outputSatoshis ≥ 1)
                        · rw [hG] at hSt5; cases hSt5
                        · rw [hG] at hSt5; simp only [Except.ok.injEq] at hSt5
                          exact ⟨of_decide_eq_true hG, by rw [← hSt5]⟩
                      rw [hSatsOk.2] at hOk
                      -- Step 6: addOutput(outputSatoshis, [newOwner]) -> ___ep_out_0
                      rw [evalSStmts.eq_3] at hOk
                      cases hSt6 : evalSStmt props true codePart sMethods s3
                          (.addOutput (.var "outputSatoshis") [.var "newOwner"] (some "___ep_out_0")) with
                      | error _ => simp [hSt6, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p6 =>
                          simp only [hSt6, Bind.bind, Except.bind] at hOk
                          have hOutOk : ∃ stateBytes outBytes,
                              serializeAddOutputValsChecked [.vBytes newOwner] (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stateBytes ∧
                              computeStateOutputChecked codePart stateBytes outputSatoshis = .ok outBytes ∧
                              p6.2 = ({ s3 with outputs := s3.outputs ++ [Output.state outputSatoshis [.vBytes newOwner]] }).setLocal
                                "___ep_out_0" (.vBytes outBytes) := by
                            have hLkOS : s3.lookupLocal "outputSatoshis" = none ∧ s3.lookupParam "outputSatoshis" = some (.vBigint outputSatoshis) := ⟨rfl, rfl⟩
                            have hLkNO : s3.lookupLocal "newOwner" = none ∧ s3.lookupParam "newOwner" = some (.vBytes newOwner) := ⟨rfl, rfl⟩
                            have hHS : (props.any (fun p => !p.readonly)) = true := rfl
                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkOS.1, hLkOS.2, hLkNO.1, hLkNO.2,
                              valueAsNum?, hHS, Bind.bind, Except.bind] at hSt6
                            cases hSer : serializeAddOutputValsChecked [.vBytes newOwner] (props.filter (fun p => !p.readonly)) ByteArray.empty with
                            | error _ => rw [hSer] at hSt6; cases hSt6
                            | ok sb =>
                                rw [hSer] at hSt6; dsimp only at hSt6
                                cases hCso : computeStateOutputChecked codePart sb outputSatoshis with
                                | error _ => rw [hCso] at hSt6; cases hSt6
                                | ok ob => rw [hCso] at hSt6; simp only [Except.ok.injEq] at hSt6; exact ⟨sb, ob, rfl, hCso, by rw [← hSt6]⟩
                          obtain ⟨stateBytes, outBytes, hSerEq, hCsoEq, hS6Eq⟩ := hOutOk
                          rw [hS6Eq] at hOk
                          let s6 := ({ s3 with outputs := s3.outputs ++ [Output.state outputSatoshis [.vBytes newOwner]] }).setLocal
                            "___ep_out_0" (.vBytes outBytes)
                          change (evalSStmts props true codePart sMethods s6 _).isOk = true at hOk
                          -- Steps 7-10: change epilogue + hash256 === extractOutputHash
                          obtain ⟨chgBytes, hChgSpec, hHashEq⟩ :=
                            step_change_epilogue_ok props codePart pre changePkh outBytes changeAmount sMethods s6
                              (.var "___ep_out_0") ⟨rfl, rfl⟩ ⟨rfl, rfl⟩ ⟨rfl, rfl⟩ hSz156
                              (fun chgB => by
                                simp [evalSExpr, s6, SASTState.setLocal, SASTState.lookupLocal, List.find?, String.reduceBEq])
                              hOk
                          exact ⟨hSz156, hCheckPre, hSH65, hSatsOk.1,
                            oldOwner, stateBytes, outBytes, chgBytes, hDecRaw, hSigOk.1,
                            hSerEq, hCsoEq, hChgSpec, hHashEq⟩

/-- **Wave 56 Theorem 2b (Shipped `SimpleNFT.burn`, `sel = 1`, terminal, Audit Finding F7):**
Universal over ALL `tokenId`, `metadata`, `codePart`, `sig`, `pre`: any accepted terminal spend
of compiled multi-method `SimpleNFT` on selector `1` satisfies `ShippedNftBurnSpec`. -/
theorem shippedSimpleNft_burn_compiled_accept_implies_spec
    (tokenId metadata codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig pre : ByteArray) (initProps : List (String × Value)) (initialStack : StackState)
    (txCtx : ByteArray := ByteArray.empty)
    (hWF : checkSContractASTWF (shippedSimpleNftContract tokenId metadata) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftBurnMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)).methods
      (shippedSimpleNftContract tokenId metadata).properties
      (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftBurnMethod) = false)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistentFor txCtx 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedSimpleNftContract tokenId metadata))
      (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftBurnMethod) false codePart
      [("sig", .tBytes), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)], props := initProps, txCtx := txCtx }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true) :
    ShippedNftBurnSpec (shippedSimpleNftContract tokenId metadata).properties codePart pre sig txCtx := by
  let c := shippedSimpleNftContract tokenId metadata
  have hSel : 1 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedSimpleNftContract, shippedNftTransferMethod, shippedNftBurnMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[1]'hSel)) = false := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 1 hSel
    [("sig", .tBytes), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)], props := initProps, txCtx := txCtx }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c false codePart shippedNftBurnMethod
      [("sig", .vBytes sig), ("txPreimage", .vBytes pre)] initProps [] txCtx).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [], txCtx := txCtx }
  have hExp : expandStatefulBodyWith sMethods shippedNftBurnMethod =
      [ .assert (.checkPreimage (.var "txPreimage") none)
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .prop "owner"]) ] := rfl
  change (evalSStmts props false codePart sMethods s0 (expandStatefulBodyWith sMethods shippedNftBurnMethod)).isOk = true at hOk
  rw [hExp] at hOk
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props false codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") none)) with
  | error _ => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hCheckPre, hS1Eq⟩ := step1_checkPreimage_noCP_s props codePart pre none sMethods s0 p1 rfl rfl hSt1
      rw [hS1Eq] at hOk
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props false codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))) with
      | error _ => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSH65, hS2Eq⟩ := step2_sighash_s props false codePart pre 65 sMethods s0 p2 rfl rfl hSt2
          rw [hS2Eq] at hOk
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props false codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error _ => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              obtain ⟨decoded, hDecRaw, hS3Eq⟩ := step3_deserialize_s props false codePart pre sMethods s0 p3 rfl rfl hSt3
              have hSz156 : pre.size ≥ 156 := by
                have hF : deserializeStateChecked props false codePart pre = deserializeFixedStateChecked props pre := rfl
                rw [hF] at hDecRaw
                unfold deserializeFixedStateChecked at hDecRaw
                by_cases hLt : pre.size < 156
                · simp only [props, c, shippedSimpleNftContract, List.filter, Bool.not_false, Bool.not_true,
                    hLt, ↓reduceIte] at hDecRaw
                  cases hDecRaw
                · omega
              obtain ⟨oldOwner, hDecShape⟩ := deserializeFixed_shippedNft_shape tokenId metadata codePart pre false decoded hSz156 hDecRaw
              subst hDecShape
              rw [hS3Eq] at hOk
              let s3 := s0.setProp "owner" (.vBytes oldOwner)
              change (evalSStmts props false codePart sMethods s3 _).isOk = true at hOk
              rw [evalSStmts.eq_2] at hOk
              cases hSt4 : evalSStmt props false codePart sMethods s3 (.assert (.call "checkSig" [.var "sig", .prop "owner"])) with
              | error _ => rw [hSt4] at hOk; cases hOk
              | ok _ =>
                  have hCallSig := callBuiltin_checkSig codePart sig oldOwner
                  have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                  have hLkOwn : s3.lookupProp "owner" = some (.vBytes oldOwner) := by
                    simp [s3, SASTState.setProp, SASTState.lookupProp]
                  simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkOwn,
                    hCallSig, Bind.bind, Except.bind] at hSt4
                  cases hCs : Crypto.checkSigTx s3.txCtx sig oldOwner
                  · rw [hCs] at hSt4; cases hSt4
                  · exact ⟨hSz156, hCheckPre, hSH65, oldOwner, hDecRaw, hCs⟩

/-! ## Part 3: Shipped `FungibleToken` (`examples/ts/token-ft/FungibleTokenExample.runar.ts`) -/

/-- Independent semantic specification of shipped `FungibleToken.send` (`SIGHASH_ALL | FORKID = 65`):
- Valid preimage (`65`), owner authorization, `outputSatoshis ≥ 1`
- Full-balance single output `(to, oldBalance + oldMergeBalance, 0)` + optional P2PKH change committed under `65` -/
def ShippedFtSendSpec
    (props : List ANFProperty) (codePart pre sig to changePkh : ByteArray)
    (outputSatoshis changeAmount : Int) (txCtx : ByteArray := ByteArray.empty) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimageTx txCtx pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  outputSatoshis ≥ 1 ∧
  ∃ (oldOwner : ByteArray) (oldBal oldMerge : Int) (stBytes outBytes chgBytes : ByteArray),
    deserializeStateChecked props true codePart pre =
      .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBal), ("mergeBalance", .vBigint oldMerge)] ∧
    Crypto.checkSigTx txCtx sig oldOwner = true ∧
    serializeAddOutputValsChecked [.vBytes to, .vBigint (oldBal + oldMerge), .vBigint 0]
      (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stBytes ∧
    computeStateOutputChecked codePart stBytes outputSatoshis = .ok outBytes ∧
    ((changeAmount = 0 ∧ chgBytes = ByteArray.empty) ∨
     (changeAmount ≠ 0 ∧ buildChangeOutputChecked changePkh changeAmount = .ok chgBytes)) ∧
    Crypto.hash256 (outBytes ++ chgBytes) = pre.extract (pre.size - 40) (pre.size - 8)

/-- Independent semantic specification of shipped `FungibleToken.transfer` (`SIGHASH_ALL | FORKID = 65`):
Covers **BOTH** full-balance 1-output (`amount = oldBal + oldMerge`) AND partial-split 2-output
(`amount < oldBal + oldMerge`) paths with exact supply conservation! -/
def ShippedFtTransferSpec
    (props : List ANFProperty) (codePart pre sig to changePkh : ByteArray)
    (amount outputSatoshis changeAmount : Int) (txCtx : ByteArray := ByteArray.empty) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimageTx txCtx pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  outputSatoshis ≥ 1 ∧
  amount > 0 ∧
  ∃ (oldOwner : ByteArray) (oldBal oldMerge : Int) (stRecip outRecip chgBytes : ByteArray),
    deserializeStateChecked props true codePart pre =
      .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBal), ("mergeBalance", .vBigint oldMerge)] ∧
    Crypto.checkSigTx txCtx sig oldOwner = true ∧
    amount ≤ oldBal + oldMerge ∧
    serializeAddOutputValsChecked [.vBytes to, .vBigint amount, .vBigint 0]
      (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stRecip ∧
    computeStateOutputChecked codePart stRecip outputSatoshis = .ok outRecip ∧
    ((changeAmount = 0 ∧ chgBytes = ByteArray.empty) ∨
     (changeAmount ≠ 0 ∧ buildChangeOutputChecked changePkh changeAmount = .ok chgBytes)) ∧
    ((amount = oldBal + oldMerge ∧
      Crypto.hash256 (outRecip ++ chgBytes) = pre.extract (pre.size - 40) (pre.size - 8)) ∨
     (amount < oldBal + oldMerge ∧
      ∃ (stRem outRem : ByteArray),
        serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBal + oldMerge - amount), .vBigint 0]
          (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stRem ∧
        computeStateOutputChecked codePart stRem outputSatoshis = .ok outRem ∧
        amount + (oldBal + oldMerge - amount) = oldBal + oldMerge ∧
        Crypto.hash256 (outRecip ++ outRem ++ chgBytes) = pre.extract (pre.size - 40) (pre.size - 8)))

/-- Shipped `FungibleToken.transfer` matching `examples/ts/token-ft/FungibleTokenExample.runar.ts`
(both 1-output full transfer AND 2-output partial split!). -/
def shippedFtTransferMethod : SMethodAST :=
  { name := "transfer"
    params :=
      [ { name := "sig", type := .sig }
      , { name := "to", type := .pubKey }
      , { name := "amount", type := .bigint }
      , { name := "outputSatoshis", type := .bigint } ]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))
      , .varDecl "totalBalance" (.binOp "+" (.prop "balance") (.prop "mergeBalance"))
      , .assert (.binOp ">" (.var "amount") (.intLit 0))
      , .assert (.binOp "<=" (.var "amount") (.var "totalBalance"))
      , .addOutput (.var "outputSatoshis") [.var "to", .var "amount", .intLit 0] none
      , .ifStmt (.binOp "<" (.var "amount") (.var "totalBalance"))
          [.addOutput (.var "outputSatoshis")
            [.prop "owner", .binOp "-" (.var "totalBalance") (.var "amount"), .intLit 0] none]
          [] ]
    isPublic := true
    continuation := .autoMultiOutput }

/-- Single input-skip step of `FungibleToken.merge`'s on-chain raw-transaction walker
(Wave 103 / F-0229: `inCount ∈ {1,2,3}`, BOTH 1-byte `< 253` AND 3-byte `0xfd` uint16 LE
`253..65535` `scriptSig` varints, matching shipped `examples/*/token-ft/FungibleTokenExample.runar.*`). -/
def ftWalkerSkipInput (tx : ByteArray) (inCount idx off : Nat) : Option Nat :=
  if idx < inCount then
    if off + 37 > tx.size then none
    else
      let sl0 := decodeMinimalLE (tx.extract (off + 36) (off + 37) ++ ByteArray.mk #[0x00])
      if sl0 < 0 || sl0 > 253 then none
      else if sl0 == 253 then
        if off + 39 > tx.size then none
        else
          let sl2 := decodeMinimalLE (tx.extract (off + 37) (off + 39) ++ ByteArray.mk #[0x00])
          if sl2 < 253 then none
          else some (off + 2 + 36 + 1 + sl2.toNat + 4)
      else some (off + 36 + 1 + sl0.toNat + 4)
  else some off

/-- Pure Bitcoin wire-format companion output-`vout` (`vout ∈ {0, 1}`) locking-script extractor
matching shipped `FungibleToken.merge`'s on-chain `walkerStmts` byte-for-byte (`1 ≤ inCount ≤ 3`,
`< 65536`-byte 1-byte or `0xfd` scriptSigs, `outCount > vout`, optional output-0 skip when
`vout = 1`, and target `0xfd` varint locking script of length `> 49`). -/
def parseCompanionParentTxOutput (tx : ByteArray) (vout : Nat) : Option ByteArray :=
  if vout > 1 then none
  else if 5 > tx.size then none
  else
    let inCountI := decodeMinimalLE (tx.extract 4 5 ++ ByteArray.mk #[0x00])
    if inCountI < 1 || inCountI > 3 then none
    else
      let inCount := inCountI.toNat
      match ftWalkerSkipInput tx inCount 0 5 with
      | none => none
      | some off1 =>
        match ftWalkerSkipInput tx inCount 1 off1 with
        | none => none
        | some off2 =>
          match ftWalkerSkipInput tx inCount 2 off2 with
          | none => none
          | some off3 =>
            if off3 + 1 > tx.size then none
            else
              let outMarker := decodeMinimalLE (tx.extract off3 (off3 + 1) ++ ByteArray.mk #[0x00])
              let outPair : Option (Int × Nat) :=
                if outMarker == 253 then
                  if off3 + 3 > tx.size then none
                  else
                    let c := decodeMinimalLE (tx.extract (off3 + 1) (off3 + 3) ++ ByteArray.mk #[0x00])
                    if c < 253 then none else some (c, 3)
                else if outMarker == 254 then
                  if off3 + 5 > tx.size then none
                  else
                    let c := decodeMinimalLE (tx.extract (off3 + 1) (off3 + 5) ++ ByteArray.mk #[0x00])
                    if c ≤ 65535 then none else some (c, 5)
                else if outMarker == 255 then
                  if off3 + 9 > tx.size then none
                  else
                    let c := decodeMinimalLE (tx.extract (off3 + 1) (off3 + 9) ++ ByteArray.mk #[0x00])
                    if c ≤ 4294967295 then none else some (c, 9)
                else some (outMarker, 1)
              match outPair with
              | none => none
              | some (outCount, outCountSize) =>
                if outCount ≤ (vout : Int) then none
                else
                  let offOut0 := off3 + outCountSize
                  let offTargetOpt : Option Nat :=
                    if vout == 1 then
                      if offOut0 + 9 > tx.size then none
                      else
                        let rMarker := decodeMinimalLE (tx.extract (offOut0 + 8) (offOut0 + 9) ++ ByteArray.mk #[0x00])
                        if rMarker != 253 then none
                        else if offOut0 + 11 > tx.size then none
                        else
                          let rLenI := decodeMinimalLE (tx.extract (offOut0 + 9) (offOut0 + 11) ++ ByteArray.mk #[0x00])
                          if rLenI < 0 then none
                          else some (offOut0 + 11 + rLenI.toNat)
                    else some offOut0
                  match offTargetOpt with
                  | none => none
                  | some offOut =>
                    if offOut + 9 > tx.size then none
                    else
                      let marker := decodeMinimalLE (tx.extract (offOut + 8) (offOut + 9) ++ ByteArray.mk #[0x00])
                      if marker != 253 then none
                      else if offOut + 11 > tx.size then none
                      else
                        let scriptLenI := decodeMinimalLE (tx.extract (offOut + 9) (offOut + 11) ++ ByteArray.mk #[0x00])
                        if scriptLenI < 0 then none
                        else
                          let scriptLen := scriptLenI.toNat
                          let scriptStart := offOut + 11
                          if tx.size < scriptStart + scriptLen then none
                          else if scriptLen ≤ 49 then none
                          else some (tx.extract scriptStart (scriptStart + scriptLen))

/-- Output-0 specialization of `parseCompanionParentTxOutput` (now supporting `0xfd` `< 65536B`
companion parent inputs!). -/
def parseCompanionParentTxOutput0 (tx : ByteArray) : Option ByteArray :=
  parseCompanionParentTxOutput tx 0

/-- **Wave 69 + Wave 103 Companion Parent-Tx Specification (`CompanionParentOutputSpec`):**
Captures the exact assertions verified by shipped `FungibleToken.merge`'s on-chain raw-tx walker:
1. `parseCompanionParentTxOutput otherParentTx vout = some companionScript` (`vout ∈ {0, 1}`,
   supporting 1-byte AND `0xfd` `< 65536B` scriptSigs) with `companionScript.size > 49`,
2. `companionScript` begins with the 2-byte `OP_NOP OP_CODESEPARATOR` (`0x61ab` = `43873` LE)
   prologue so an arbitrary 2-byte prefix cannot bypass execution,
3. `companionScript` shares the exact code-part body prefix (contract bytecode + `tokenId`) with
   `extractScriptCode pre`, AND
4. The two trailing 8-byte little-endian balance slots of `companionScript` sum to `otherBalance`! -/
def CompanionParentOutputSpec (pre otherParentTx : ByteArray) (vout : Nat) (otherBalance : Int) : Prop :=
  ∃ companionScript : ByteArray,
    parseCompanionParentTxOutput otherParentTx vout = some companionScript ∧
    companionScript.size > 49 ∧
    decodeMinimalLE (companionScript.extract 0 2 ++ ByteArray.mk #[0x00]) = 43873 ∧
    let sc := pre.extract 104 (pre.size - 52)
    sc.size > 52 ∧
    decodeMinimalLE (sc.extract 0 1 ++ ByteArray.mk #[0x00]) = 253 ∧
    let myBody := sc.extract 3 sc.size
    let compBody := companionScript.extract 2 companionScript.size
    myBody.size = compBody.size ∧
    myBody.extract 0 (myBody.size - 49) = compBody.extract 0 (compBody.size - 49) ∧
    decodeMinimalLE (companionScript.extract (companionScript.size - 16) (companionScript.size - 8) ++ ByteArray.mk #[0x00]) +
    decodeMinimalLE (companionScript.extract (companionScript.size - 8) companionScript.size ++ ByteArray.mk #[0x00]) =
      otherBalance

abbrev CompanionParentOutput0Spec (pre otherParentTx : ByteArray) (otherBalance : Int) : Prop :=
  CompanionParentOutputSpec pre otherParentTx 0 otherBalance

/-- Independent semantic specification of shipped `FungibleToken.merge` (`SIGHASH_ALL | FORKID = 65`,
Wave 59 R2 + Wave 69 + Wave 103 F-0229 `0xfd` multi-byte varint & `vout ∈ {0, 1}` companion walker):
- Valid preimage (`65`), owner authorization (`checkSig sig oldOwner = true`), `outputSatoshis ≥ 1`,
  `otherBalance ≥ 0`, `tokenId.size > 0`
- `allPrevouts` bound to transaction via `Crypto.hash256 allPrevouts = extractHashPrevouts pre`
  and `allPrevouts.size ≥ 72` (at least 2 inputs)
- Current input outpoint (`extractOutpoint pre`) is either `firstOutpoint = allPrevouts[0..36]` or
  `secondOutpoint = allPrevouts[36..72]`, and the companion outpoint is the other of those two
- Companion outpoint has `vout ≤ 1` (`0` or `1`) and `Crypto.hash256 otherParentTx = companionTxid`
- **`CompanionParentOutputSpec pre otherParentTx companionVout.toNat otherBalance` (Wave 69 + Wave 103):**
  Companion output locking script parses cleanly from `otherParentTx` (1..3 inputs with `< 65536B`
  1-byte or `0xfd` scriptSigs, `0xfd` locking script `> 49B`, `0x61ab` prologue), shares the exact
  code prefix with `extractScriptCode pre`, and has state-tail balances summing to `otherBalance`!
- Single merged continuation output `[oldOwner, slot1, slot2]` preserving **exact joint
  input/output balance conservation** `slot1 + slot2 = (oldBal + oldMerge) + otherBalance`
  and committing `outMerged ++ chgBytes` to `extractOutputHash pre` under `65`! -/
def ShippedFtMergeSpec
    (props : List ANFProperty) (tokenId codePart pre sig allPrevouts otherParentTx changePkh : ByteArray)
    (otherBalance outputSatoshis changeAmount : Int) (txCtx : ByteArray := ByteArray.empty) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimageTx txCtx pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  outputSatoshis ≥ 1 ∧
  otherBalance ≥ 0 ∧
  tokenId.size > 0 ∧
  Crypto.hash256 allPrevouts = pre.extract 4 36 ∧
  allPrevouts.size ≥ 72 ∧
  ∃ (oldOwner : ByteArray) (oldBal oldMerge : Int)
    (slot1 slot2 : Int) (stMerged outMerged chgBytes : ByteArray),
    deserializeStateChecked props true codePart pre =
      .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBal), ("mergeBalance", .vBigint oldMerge)] ∧
    Crypto.checkSigTx txCtx sig oldOwner = true ∧
    let myOutpoint := pre.extract 68 104
    let firstOutpoint := allPrevouts.extract 0 36
    let secondOutpoint := allPrevouts.extract 36 72
    let companionOutpoint := if myOutpoint = firstOutpoint then secondOutpoint else firstOutpoint
    let companionVout := decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00])
    (myOutpoint = firstOutpoint ∨ myOutpoint = secondOutpoint) ∧
    companionVout ≤ 1 ∧
    Crypto.hash256 otherParentTx = companionOutpoint.extract 0 32 ∧
    CompanionParentOutputSpec pre otherParentTx companionVout.toNat otherBalance ∧
    ((myOutpoint = firstOutpoint ∧ slot1 = oldBal + oldMerge ∧ slot2 = otherBalance) ∨
     (myOutpoint ≠ firstOutpoint ∧ myOutpoint = secondOutpoint ∧ slot1 = otherBalance ∧ slot2 = oldBal + oldMerge)) ∧
    slot1 + slot2 = (oldBal + oldMerge) + otherBalance ∧
    serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint slot1, .vBigint slot2]
      (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stMerged ∧
    computeStateOutputChecked codePart stMerged outputSatoshis = .ok outMerged ∧
    ((changeAmount = 0 ∧ chgBytes = ByteArray.empty) ∨
     (changeAmount ≠ 0 ∧ buildChangeOutputChecked changePkh changeAmount = .ok chgBytes)) ∧
    Crypto.hash256 (outMerged ++ chgBytes) = pre.extract (pre.size - 40) (pre.size - 8)

/-- Shipped `FungibleToken.send` matching `examples/ts/token-ft/FungibleTokenExample.runar.ts`. -/
def shippedFtSendMethod : SMethodAST :=
  { name := "send"
    params :=
      [ { name := "sig", type := .sig }
      , { name := "to", type := .pubKey }
      , { name := "outputSatoshis", type := .bigint } ]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))
      , .addOutput (.var "outputSatoshis")
          [.var "to", .binOp "+" (.prop "balance") (.prop "mergeBalance"), .intLit 0] none ]
    isPublic := true
    continuation := .autoMultiOutput }

/-- Shipped `FungibleToken.merge` matching `examples/ts/token-ft/FungibleTokenExample.runar.ts:125-257`
(exact 3rd public method of the shipped `token-ft` contract, Wave 59 R2 + Wave 103 F-0229
`0xfd` multi-byte varint + `vout ≤ 1` + `0x61ab` prologue). -/
def shippedFtMergeMethod : SMethodAST :=
  let u8At (e : SExpr) (off : SExpr) : SExpr :=
    .call "bin2num" [.call "cat" [.call "substr" [e, off, .intLit 1], .var "pad00"]]
  let u16At (e : SExpr) (off : SExpr) : SExpr :=
    .call "bin2num" [.call "cat" [.call "substr" [e, off, .intLit 2], .var "pad00"]]
  let u32At (e : SExpr) (off : SExpr) : SExpr :=
    .call "bin2num" [.call "cat" [.call "substr" [e, off, .intLit 4], .var "pad00"]]
  let u64At (e : SExpr) (off : SExpr) : SExpr :=
    .call "bin2num" [.call "cat" [.call "substr" [e, off, .intLit 8], .var "pad00"]]
  let skipInput (idx : Int) : SStmt :=
    .ifStmt (.binOp "<" (.intLit idx) (.var "inCount"))
      [ .varDecl s!"sl_{idx}" (u8At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 36)))
      , .assert (.binOp "<=" (.var s!"sl_{idx}") (.intLit 253))
      , .ifStmt (.binOp "===" (.var s!"sl_{idx}") (.intLit 253))
          [ .assign s!"sl_{idx}" (u16At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 37)))
          , .assert (.binOp ">=" (.var s!"sl_{idx}") (.intLit 253))
          , .assign "off" (.binOp "+" (.var "off") (.intLit 2)) ]
          []
      , .assign "off" (.binOp "+" (.binOp "+" (.binOp "+" (.binOp "+" (.var "off") (.intLit 36)) (.intLit 1)) (.var s!"sl_{idx}")) (.intLit 4)) ]
      []
  { name := "merge"
    params :=
      [ { name := "sig", type := .sig }
      , { name := "otherBalance", type := .bigint }
      , { name := "allPrevouts", type := .byteString }
      , { name := "otherParentTx", type := .byteString }
      , { name := "outputSatoshis", type := .bigint } ]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))
      , .assert (.binOp ">=" (.var "otherBalance") (.intLit 0))
      , .assert (.binOp ">" (.call "len" [.prop "tokenId"]) (.intLit 0))
      , .varDecl "pad00" (.call "num2bin" [.intLit 0, .intLit 1])
      , .assert (.binOp "===" (.call "hash256" [.var "allPrevouts"])
          (.call "extractHashPrevouts" [.var "txPreimage"]) (some "bytes"))
      , .assert (.binOp ">=" (.call "len" [.var "allPrevouts"]) (.intLit 72))
      , .varDecl "myOutpoint" (.call "extractOutpoint" [.var "txPreimage"])
      , .varDecl "firstOutpoint" (.call "substr" [.var "allPrevouts", .intLit 0, .intLit 36])
      , .varDecl "secondOutpoint" (.call "substr" [.var "allPrevouts", .intLit 36, .intLit 36])
      , .varDecl "companionOutpoint" (.var "firstOutpoint")
      , .ifStmt (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
          [ .assign "companionOutpoint" (.var "secondOutpoint") ]
          [ .assert (.binOp "===" (.var "myOutpoint") (.var "secondOutpoint") (some "bytes")) ]
      , .varDecl "companionTxid" (.call "substr" [.var "companionOutpoint", .intLit 0, .intLit 32])
      , .varDecl "companionVout" (u32At (.var "companionOutpoint") (.intLit 32))
      , .assert (.binOp "<=" (.var "companionVout") (.intLit 1))
      , .assert (.binOp "===" (.call "hash256" [.var "otherParentTx"]) (.var "companionTxid") (some "bytes"))
      , .varDecl "inCount" (u8At (.var "otherParentTx") (.intLit 4))
      , .assert (.binOp ">=" (.var "inCount") (.intLit 1))
      , .assert (.binOp "<=" (.var "inCount") (.intLit 3))
      , .varDecl "off" (.intLit 5)
      , skipInput 0
      , skipInput 1
      , skipInput 2
      , .varDecl "outCountMarker" (u8At (.var "otherParentTx") (.var "off"))
      , .varDecl "outCount" (.var "outCountMarker")
      , .varDecl "outCountSize" (.intLit 1)
      , .ifStmt (.binOp "===" (.var "outCountMarker") (.intLit 253))
          [ .assign "outCount" (u16At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 1)))
          , .assert (.binOp ">=" (.var "outCount") (.intLit 253))
          , .assign "outCountSize" (.intLit 3) ]
          []
      , .ifStmt (.binOp "===" (.var "outCountMarker") (.intLit 254))
          [ .assign "outCount" (u32At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 1)))
          , .assert (.binOp ">" (.var "outCount") (.intLit 65535))
          , .assign "outCountSize" (.intLit 5) ]
          []
      , .ifStmt (.binOp "===" (.var "outCountMarker") (.intLit 255))
          [ .assign "outCount" (u64At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 1)))
          , .assert (.binOp ">" (.var "outCount") (.intLit 4294967295))
          , .assign "outCountSize" (.intLit 9) ]
          []
      , .assert (.binOp ">" (.var "outCount") (.var "companionVout"))
      , .assign "off" (.binOp "+" (.var "off") (.var "outCountSize"))
      , .ifStmt (.binOp "===" (.var "companionVout") (.intLit 1))
          [ .varDecl "recipientMarker" (u8At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 8)))
          , .assert (.binOp "===" (.var "recipientMarker") (.intLit 253))
          , .varDecl "recipientLen" (u16At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 9)))
          , .assign "off" (.binOp "+" (.binOp "+" (.var "off") (.intLit 11)) (.var "recipientLen")) ]
          []
      , .varDecl "marker" (u8At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 8)))
      , .assert (.binOp "===" (.var "marker") (.intLit 253))
      , .varDecl "scriptLen" (u16At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 9)))
      , .varDecl "scriptStart" (.binOp "+" (.var "off") (.intLit 11))
      , .assert (.binOp ">=" (.call "len" [.var "otherParentTx"]) (.binOp "+" (.var "scriptStart") (.var "scriptLen")))
      , .varDecl "companionScript" (.call "substr" [.var "otherParentTx", .var "scriptStart", .var "scriptLen"])
      , .assert (.binOp ">" (.var "scriptLen") (.intLit 49))
      , .varDecl "prologue" (u16At (.var "companionScript") (.intLit 0))
      , .assert (.binOp "===" (.var "prologue") (.intLit 43873))
      , .varDecl "sc" (.call "extractScriptCode" [.var "txPreimage"])
      , .varDecl "scMarker" (u8At (.var "sc") (.intLit 0))
      , .assert (.binOp "===" (.var "scMarker") (.intLit 253))
      , .varDecl "myBody" (.call "substr" [.var "sc", .intLit 3, .binOp "-" (.call "len" [.var "sc"]) (.intLit 3)])
      , .varDecl "companionBody" (.call "substr" [.var "companionScript", .intLit 2, .binOp "-" (.var "scriptLen") (.intLit 2)])
      , .assert (.binOp "===" (.call "len" [.var "myBody"]) (.call "len" [.var "companionBody"]))
      , .assert (.binOp ">" (.call "len" [.var "myBody"]) (.intLit 49))
      , .assert (.binOp "==="
          (.call "substr" [.var "myBody", .intLit 0, .binOp "-" (.call "len" [.var "myBody"]) (.intLit 49)])
          (.call "substr" [.var "companionBody", .intLit 0, .binOp "-" (.call "len" [.var "companionBody"]) (.intLit 49)])
          (some "bytes"))
      , .varDecl "otherPrimary" (u64At (.var "companionScript") (.binOp "-" (.var "scriptLen") (.intLit 16)))
      , .varDecl "otherMerge" (u64At (.var "companionScript") (.binOp "-" (.var "scriptLen") (.intLit 8)))
      , .assert (.binOp "===" (.binOp "+" (.var "otherPrimary") (.var "otherMerge")) (.var "otherBalance"))
      , .varDecl "myBalance" (.binOp "+" (.prop "balance") (.prop "mergeBalance"))
      , .ifStmt (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
          [ .addOutput (.var "outputSatoshis") [.prop "owner", .var "myBalance", .var "otherBalance"] none ]
          [ .addOutput (.var "outputSatoshis") [.prop "owner", .var "otherBalance", .var "myBalance"] none ] ]
    isPublic := true
    continuation := .autoMultiOutput }

/-- Shipped 3-method `FungibleToken` contract matching `examples/ts/token-ft/FungibleTokenExample.runar.ts`
and `conformance/tests/token-ft/expected-ir.json` (`[transfer, send, merge]`). -/
def shippedFungibleTokenContract (tokenId : ByteArray) : SContractAST :=
  { contractName := "FungibleToken"
    properties :=
      [ { name := "owner", type := .pubKey, readonly := false }
      , { name := "balance", type := .bigint, readonly := false }
      , { name := "mergeBalance", type := .bigint, readonly := false }
      , { name := "tokenId", type := .byteString, readonly := true,
          initialValue := some (.bytes tokenId) } ]
    methods := [shippedFtTransferMethod, shippedFtSendMethod, shippedFtMergeMethod] }

private theorem deserializeFixed_shippedFt_shape
    (tokenId codePart pre : ByteArray) (decoded : List (String × Value))
    (hSz156 : pre.size ≥ 156)
    (hDec : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart pre = .ok decoded) :
    ∃ (oldOwner : ByteArray) (oldBal oldMerge : Int),
      decoded = [("owner", .vBytes oldOwner), ("balance", .vBigint oldBal), ("mergeBalance", .vBigint oldMerge)] := by
  have hFixed : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart pre =
      deserializeFixedStateChecked (shippedFungibleTokenContract tokenId).properties pre := rfl
  rw [hFixed] at hDec
  have hNotLt156 : ¬ (pre.size < 156) := by omega
  unfold deserializeFixedStateChecked at hDec
  simp only [shippedFungibleTokenContract, List.filter, Bool.not_false, Bool.not_true, hNotLt156, ↓reduceIte,
    List.foldl, statePropFixedSize, Nat.zero_add] at hDec
  split at hDec
  · cases hDec
  · unfold splitFixedStateFields at hDec
    dsimp only [statePropFixedSize, statePropIsNumeric] at hDec
    split at hDec
    · cases hDec
    · split at hDec
      · cases hDec
      · rename_i rest2 hS2
        simp only [Except.ok.injEq] at hDec
        unfold splitFixedStateFields at hS2
        dsimp only [statePropFixedSize, statePropIsNumeric] at hS2
        split at hS2
        · cases hS2
        · simp only [splitFixedStateFields, statePropIsNumeric, ↓reduceIte,
            Except.ok.injEq] at hS2
          subst hS2
          subst hDec
          exact ⟨_, _, _, rfl⟩

/-- **Wave 56 Theorem 3a (Shipped `FungibleToken.send`, `sel = 1`, Audit Finding F7):**
Universal over ALL `tokenId`, `codePart`, `sig`, `to`, `outputSatoshis`, `changePkh`,
`changeAmount`, `pre`: any accepted spend of compiled multi-method `FungibleToken` on selector `1`
satisfies `ShippedFtSendSpec`. -/
theorem shippedFt_send_compiled_accept_implies_spec
    (tokenId codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig to changePkh pre : ByteArray) (outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (txCtx : ByteArray := ByteArray.empty)
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistentFor txCtx 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod) true codePart
      [("sig", .tBytes), ("to", .tBytes), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
        props := initProps, txCtx := txCtx }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true) :
    ShippedFtSendSpec (shippedFungibleTokenContract tokenId).properties
      codePart pre sig to changePkh outputSatoshis changeAmount txCtx := by
  let c := shippedFungibleTokenContract tokenId
  have hSel : 1 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedFungibleTokenContract, shippedFtTransferMethod, shippedFtSendMethod, shippedFtMergeMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[1]'hSel)) = true := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 1 hSel
    [("sig", .tBytes), ("to", .tBytes), ("outputSatoshis", .tInt),
     ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
                 ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
      props := initProps, txCtx := txCtx }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c true codePart shippedFtSendMethod
      [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
       ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      initProps [] txCtx).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
                 ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [], txCtx := txCtx }
  have hExp : expandStatefulBodyWith sMethods shippedFtSendMethod =
      [ .assert (.checkPreimage (.var "txPreimage") none)
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))
      , .addOutput (.var "outputSatoshis")
          [.var "to", .binOp "+" (.prop "balance") (.prop "mergeBalance"), .intLit 0] (some "___ep_out_0")
      , .varDecl "___ep_chgPKH" (.var "_changePKH")
      , .varDecl "___ep_chgAmt" (.var "_changeAmount")
      , .varDecl "___ep_chgOut"
          (.ternary
            (.binOp "!==" (.var "___ep_chgAmt") (.intLit 0))
            (.call "buildChangeOutput" [.var "___ep_chgPKH", .var "___ep_chgAmt"])
            (.bytesLit ByteArray.empty))
      , .assert (.binOp "==="
          (.call "hash256" [.call "cat" [.var "___ep_out_0", .var "___ep_chgOut"]])
          (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBodyWith sMethods shippedFtSendMethod)).isOk = true at hOk
  rw [hExp] at hOk
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") none)) with
  | error _ => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hSz156, hCheckPre, hS1Eq⟩ := step1_checkPreimage_s props codePart pre none sMethods s0 p1 rfl rfl hSt1
      rw [hS1Eq] at hOk
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))) with
      | error _ => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSH65, hS2Eq⟩ := step2_sighash_s props true codePart pre 65 sMethods s0 p2 rfl rfl hSt2
          rw [hS2Eq] at hOk
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error _ => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              obtain ⟨decoded, hDecRaw, hS3Eq⟩ := step3_deserialize_s props true codePart pre sMethods s0 p3 rfl rfl hSt3
              obtain ⟨oldOwner, oldBal, oldMerge, hDecShape⟩ := deserializeFixed_shippedFt_shape tokenId codePart pre decoded hSz156 hDecRaw
              subst hDecShape
              rw [hS3Eq] at hOk
              let s3 := ((s0.setProp "owner" (.vBytes oldOwner)).setProp "balance" (.vBigint oldBal)).setProp "mergeBalance" (.vBigint oldMerge)
              have hLkOwn : s3.lookupProp "owner" = some (.vBytes oldOwner) := by
                simp [s3, SASTState.setProp, SASTState.lookupProp, List.find?, String.reduceBEq]
              have hLkBal : s3.lookupProp "balance" = some (.vBigint oldBal) := by
                simp [s3, SASTState.setProp, SASTState.lookupProp, List.find?, String.reduceBEq]
              have hLkMrg : s3.lookupProp "mergeBalance" = some (.vBigint oldMerge) := by
                simp [s3, SASTState.setProp, SASTState.lookupProp]
              change (evalSStmts props true codePart sMethods s3 _).isOk = true at hOk
              -- Step 4: checkSig
              rw [evalSStmts.eq_3] at hOk
              cases hSt4 : evalSStmt props true codePart sMethods s3 (.assert (.call "checkSig" [.var "sig", .prop "owner"])) with
              | error _ => simp [hSt4, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p4 =>
                  simp only [hSt4, Bind.bind, Except.bind] at hOk
                  have hSigOk : Crypto.checkSigTx txCtx sig oldOwner = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig oldOwner
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkOwn,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSigTx s3.txCtx sig oldOwner
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨hCs, by rw [← hSt4]⟩
                  rw [hSigOk.2] at hOk
                  -- Step 5: outputSatoshis >= 1
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt5 : evalSStmt props true codePart sMethods s3
                      (.assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))) with
                  | error _ => simp [hSt5, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p5 =>
                      simp only [hSt5, Bind.bind, Except.bind] at hOk
                      have hSatsOk : outputSatoshis ≥ 1 ∧ p5.2 = s3 := by
                        have hLkOS : s3.lookupLocal "outputSatoshis" = none ∧ s3.lookupParam "outputSatoshis" = some (.vBigint outputSatoshis) := ⟨rfl, rfl⟩
                        simp only [evalSStmt, evalSExpr, hLkOS.1, hLkOS.2, evalBinOp,
                          Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt5
                        cases hG : decide (outputSatoshis ≥ 1)
                        · rw [hG] at hSt5; cases hSt5
                        · rw [hG] at hSt5; simp only [Except.ok.injEq] at hSt5
                          exact ⟨of_decide_eq_true hG, by rw [← hSt5]⟩
                      rw [hSatsOk.2] at hOk
                      -- Step 6: addOutput(outputSatoshis, [to, balance + mergeBalance, 0]) -> ___ep_out_0
                      rw [evalSStmts.eq_3] at hOk
                      cases hSt6 : evalSStmt props true codePart sMethods s3
                          (.addOutput (.var "outputSatoshis")
                            [.var "to", .binOp "+" (.prop "balance") (.prop "mergeBalance"), .intLit 0]
                            (some "___ep_out_0")) with
                      | error _ => simp [hSt6, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p6 =>
                          simp only [hSt6, Bind.bind, Except.bind] at hOk
                          have hOutOk : ∃ stBytes outBytes,
                              serializeAddOutputValsChecked [.vBytes to, .vBigint (oldBal + oldMerge), .vBigint 0]
                                (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stBytes ∧
                              computeStateOutputChecked codePart stBytes outputSatoshis = .ok outBytes ∧
                              p6.2 = ({ s3 with outputs := s3.outputs ++ [Output.state outputSatoshis [.vBytes to, .vBigint (oldBal + oldMerge), .vBigint 0]] }).setLocal
                                "___ep_out_0" (.vBytes outBytes) := by
                            have hLkOS : s3.lookupLocal "outputSatoshis" = none ∧ s3.lookupParam "outputSatoshis" = some (.vBigint outputSatoshis) := ⟨rfl, rfl⟩
                            have hLkTo : s3.lookupLocal "to" = none ∧ s3.lookupParam "to" = some (.vBytes to) := ⟨rfl, rfl⟩
                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkOS.1, hLkOS.2, hLkTo.1, hLkTo.2,
                              hLkBal, hLkMrg, evalBinOp, valueAsNum?, Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt6
                            cases hSer : serializeAddOutputValsChecked [.vBytes to, .vBigint (oldBal + oldMerge), .vBigint 0]
                                (props.filter (fun p => !p.readonly)) ByteArray.empty with
                            | error _ => rw [hSer] at hSt6; cases hSt6
                            | ok sb =>
                                have hHS : (props.any (fun p => !p.readonly)) = true := rfl
                                rw [hSer, hHS] at hSt6; dsimp only at hSt6
                                cases hCso : computeStateOutputChecked codePart sb outputSatoshis with
                                | error _ => rw [hCso] at hSt6; cases hSt6
                                | ok ob => rw [hCso] at hSt6; simp only [Except.ok.injEq] at hSt6; exact ⟨sb, ob, rfl, hCso, by rw [← hSt6]⟩
                          obtain ⟨stBytes, outBytes, hSerEq, hCsoEq, hS6Eq⟩ := hOutOk
                          rw [hS6Eq] at hOk
                          let s6 := ({ s3 with outputs := s3.outputs ++ [Output.state outputSatoshis [.vBytes to, .vBigint (oldBal + oldMerge), .vBigint 0]] }).setLocal
                            "___ep_out_0" (.vBytes outBytes)
                          change (evalSStmts props true codePart sMethods s6 _).isOk = true at hOk
                          obtain ⟨chgBytes, hChgSpec, hHashEq⟩ :=
                            step_change_epilogue_ok props codePart pre changePkh outBytes changeAmount sMethods s6
                              (.var "___ep_out_0") ⟨rfl, rfl⟩ ⟨rfl, rfl⟩ ⟨rfl, rfl⟩ hSz156
                              (fun chgB => by
                                simp [evalSExpr, s6, SASTState.setLocal, SASTState.lookupLocal, List.find?, String.reduceBEq])
                              hOk
                          exact ⟨hSz156, hCheckPre, hSH65, hSatsOk.1,
                            oldOwner, oldBal, oldMerge, stBytes, outBytes, chgBytes,
                            hDecRaw, hSigOk.1, hSerEq, hCsoEq, hChgSpec, hHashEq⟩

/-- **Wave 56 Theorem 3b (Shipped `FungibleToken.transfer`, `sel = 0`, 1-output + 2-output, Audit Finding F7):**
Universal over ALL `tokenId`, `codePart`, `sig`, `to`, `amount`, `outputSatoshis`, `changePkh`,
`changeAmount`, `pre`: any accepted spend of compiled multi-method `FungibleToken` on selector `0`
satisfies `ShippedFtTransferSpec` (covering BOTH 1-output full transfer AND 2-output partial split
with exact token supply conservation!). -/
theorem shippedFt_transfer_compiled_accept_implies_spec
    (tokenId codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig to changePkh pre : ByteArray) (amount outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (txCtx : ByteArray := ByteArray.empty)
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistentFor txCtx 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod) true codePart
      [("sig", .tBytes), ("to", .tBytes), ("amount", .tInt), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                   ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
                   ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
        props := initProps, txCtx := txCtx }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true) :
    ShippedFtTransferSpec (shippedFungibleTokenContract tokenId).properties
      codePart pre sig to changePkh amount outputSatoshis changeAmount txCtx := by
  let c := shippedFungibleTokenContract tokenId
  have hSel : 0 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedFungibleTokenContract, shippedFtTransferMethod, shippedFtSendMethod, shippedFtMergeMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[0]'hSel)) = true := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 0 hSel
    [("sig", .tBytes), ("to", .tBytes), ("amount", .tInt), ("outputSatoshis", .tInt),
     ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                 ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
                 ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
      props := initProps, txCtx := txCtx }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c true codePart shippedFtTransferMethod
      [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
       ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
       ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      initProps [] txCtx).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                 ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
                 ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [], txCtx := txCtx }
  have hExp : expandStatefulBodyWith sMethods shippedFtTransferMethod =
      [ .assert (.checkPreimage (.var "txPreimage") none)
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))
      , .varDecl "totalBalance" (.binOp "+" (.prop "balance") (.prop "mergeBalance"))
      , .assert (.binOp ">" (.var "amount") (.intLit 0))
      , .assert (.binOp "<=" (.var "amount") (.var "totalBalance"))
      , .addOutput (.var "outputSatoshis") [.var "to", .var "amount", .intLit 0] (some "___ep_out_0")
      , .ifOutput (.binOp "<" (.var "amount") (.var "totalBalance"))
          [.addOutput (.var "outputSatoshis")
            [.prop "owner", .binOp "-" (.var "totalBalance") (.var "amount"), .intLit 0] none]
          [] "___ep_out_1"
      , .varDecl "___ep_chgPKH" (.var "_changePKH")
      , .varDecl "___ep_chgAmt" (.var "_changeAmount")
      , .varDecl "___ep_chgOut"
          (.ternary
            (.binOp "!==" (.var "___ep_chgAmt") (.intLit 0))
            (.call "buildChangeOutput" [.var "___ep_chgPKH", .var "___ep_chgAmt"])
            (.bytesLit ByteArray.empty))
      , .assert (.binOp "==="
          (.call "hash256" [.call "cat" [.call "cat" [.var "___ep_out_0", .var "___ep_out_1"], .var "___ep_chgOut"]])
          (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBodyWith sMethods shippedFtTransferMethod)).isOk = true at hOk
  rw [hExp] at hOk
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") none)) with
  | error _ => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hSz156, hCheckPre, hS1Eq⟩ := step1_checkPreimage_s props codePart pre none sMethods s0 p1 rfl rfl hSt1
      rw [hS1Eq] at hOk
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))) with
      | error _ => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSH65, hS2Eq⟩ := step2_sighash_s props true codePart pre 65 sMethods s0 p2 rfl rfl hSt2
          rw [hS2Eq] at hOk
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error _ => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              obtain ⟨decoded, hDecRaw, hS3Eq⟩ := step3_deserialize_s props true codePart pre sMethods s0 p3 rfl rfl hSt3
              obtain ⟨oldOwner, oldBal, oldMerge, hDecShape⟩ := deserializeFixed_shippedFt_shape tokenId codePart pre decoded hSz156 hDecRaw
              subst hDecShape
              rw [hS3Eq] at hOk
              let s3 := ((s0.setProp "owner" (.vBytes oldOwner)).setProp "balance" (.vBigint oldBal)).setProp "mergeBalance" (.vBigint oldMerge)
              have hLkOwn : s3.lookupProp "owner" = some (.vBytes oldOwner) := by
                simp [s3, SASTState.setProp, SASTState.lookupProp, List.find?, String.reduceBEq]
              have hLkBal : s3.lookupProp "balance" = some (.vBigint oldBal) := by
                simp [s3, SASTState.setProp, SASTState.lookupProp, List.find?, String.reduceBEq]
              have hLkMrg : s3.lookupProp "mergeBalance" = some (.vBigint oldMerge) := by
                simp [s3, SASTState.setProp, SASTState.lookupProp]
              change (evalSStmts props true codePart sMethods s3 _).isOk = true at hOk
              -- Step 4: checkSig
              rw [evalSStmts.eq_3] at hOk
              cases hSt4 : evalSStmt props true codePart sMethods s3 (.assert (.call "checkSig" [.var "sig", .prop "owner"])) with
              | error _ => simp [hSt4, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p4 =>
                  simp only [hSt4, Bind.bind, Except.bind] at hOk
                  have hSigOk : Crypto.checkSigTx txCtx sig oldOwner = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig oldOwner
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkOwn,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSigTx s3.txCtx sig oldOwner
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨hCs, by rw [← hSt4]⟩
                  rw [hSigOk.2] at hOk
                  -- Step 5: outputSatoshis >= 1
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt5 : evalSStmt props true codePart sMethods s3
                      (.assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))) with
                  | error _ => simp [hSt5, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p5 =>
                      simp only [hSt5, Bind.bind, Except.bind] at hOk
                      have hSatsOk : outputSatoshis ≥ 1 ∧ p5.2 = s3 := by
                        have hLkOS : s3.lookupLocal "outputSatoshis" = none ∧ s3.lookupParam "outputSatoshis" = some (.vBigint outputSatoshis) := ⟨rfl, rfl⟩
                        simp only [evalSStmt, evalSExpr, hLkOS.1, hLkOS.2, evalBinOp,
                          Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt5
                        cases hG : decide (outputSatoshis ≥ 1)
                        · rw [hG] at hSt5; cases hSt5
                        · rw [hG] at hSt5; simp only [Except.ok.injEq] at hSt5
                          exact ⟨of_decide_eq_true hG, by rw [← hSt5]⟩
                      rw [hSatsOk.2] at hOk
                      -- Step 6: varDecl totalBalance = balance + mergeBalance
                      rw [evalSStmts.eq_3] at hOk
                      have hSt6 : evalSStmt props true codePart sMethods s3
                          (.varDecl "totalBalance" (.binOp "+" (.prop "balance") (.prop "mergeBalance"))) =
                          .ok (none, s3.setLocal "totalBalance" (.vBigint (oldBal + oldMerge))) := by
                        simp only [evalSStmt, evalSExpr, hLkBal, hLkMrg, evalBinOp, Bind.bind, Except.bind]
                        rfl
                      rw [hSt6] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                      let s6 := s3.setLocal "totalBalance" (.vBigint (oldBal + oldMerge))
                      change (evalSStmts props true codePart sMethods s6 _).isOk = true at hOk
                      -- Step 7: amount > 0
                      rw [evalSStmts.eq_3] at hOk
                      cases hSt7 : evalSStmt props true codePart sMethods s6
                          (.assert (.binOp ">" (.var "amount") (.intLit 0))) with
                      | error _ => simp [hSt7, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p7 =>
                          simp only [hSt7, Bind.bind, Except.bind] at hOk
                          have hPosOk : amount > 0 ∧ p7.2 = s6 := by
                            have hLkAmt : s6.lookupLocal "amount" = none ∧ s6.lookupParam "amount" = some (.vBigint amount) := ⟨rfl, rfl⟩
                            simp only [evalSStmt, evalSExpr, hLkAmt.1, hLkAmt.2, evalBinOp,
                              Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt7
                            cases hG : decide (amount > 0)
                            · rw [hG] at hSt7; cases hSt7
                            · rw [hG] at hSt7; simp only [Except.ok.injEq] at hSt7
                              exact ⟨of_decide_eq_true hG, by rw [← hSt7]⟩
                          rw [hPosOk.2] at hOk
                          -- Step 8: amount <= totalBalance
                          rw [evalSStmts.eq_3] at hOk
                          cases hSt8 : evalSStmt props true codePart sMethods s6
                              (.assert (.binOp "<=" (.var "amount") (.var "totalBalance"))) with
                          | error _ => simp [hSt8, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                          | ok p8 =>
                              simp only [hSt8, Bind.bind, Except.bind] at hOk
                              have hLeOk : amount ≤ oldBal + oldMerge ∧ p8.2 = s6 := by
                                have hLkAmt : s6.lookupLocal "amount" = none ∧ s6.lookupParam "amount" = some (.vBigint amount) := ⟨rfl, rfl⟩
                                have hLkTB : s6.lookupLocal "totalBalance" = some (.vBigint (oldBal + oldMerge)) := rfl
                                simp only [evalSStmt, evalSExpr, hLkAmt.1, hLkAmt.2, hLkTB, evalBinOp,
                                  Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt8
                                cases hL : decide (amount ≤ oldBal + oldMerge)
                                · rw [hL] at hSt8; cases hSt8
                                · rw [hL] at hSt8; simp only [Except.ok.injEq] at hSt8
                                  exact ⟨of_decide_eq_true hL, by rw [← hSt8]⟩
                              rw [hLeOk.2] at hOk
                              -- Step 9: addOutput(outputSatoshis, [to, amount, 0]) -> ___ep_out_0
                              rw [evalSStmts.eq_3] at hOk
                              cases hSt9 : evalSStmt props true codePart sMethods s6
                                  (.addOutput (.var "outputSatoshis") [.var "to", .var "amount", .intLit 0] (some "___ep_out_0")) with
                              | error _ => simp [hSt9, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                              | ok p9 =>
                                  simp only [hSt9, Bind.bind, Except.bind] at hOk
                                  have hOut0 : ∃ stRecip outRecip,
                                      serializeAddOutputValsChecked [.vBytes to, .vBigint amount, .vBigint 0]
                                        (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stRecip ∧
                                      computeStateOutputChecked codePart stRecip outputSatoshis = .ok outRecip ∧
                                      p9.2 = ({ s6 with outputs := s6.outputs ++ [Output.state outputSatoshis [.vBytes to, .vBigint amount, .vBigint 0]] }).setLocal
                                        "___ep_out_0" (.vBytes outRecip) := by
                                    have hLkOS : s6.lookupLocal "outputSatoshis" = none ∧ s6.lookupParam "outputSatoshis" = some (.vBigint outputSatoshis) := ⟨rfl, rfl⟩
                                    have hLkTo : s6.lookupLocal "to" = none ∧ s6.lookupParam "to" = some (.vBytes to) := ⟨rfl, rfl⟩
                                    have hLkAmt : s6.lookupLocal "amount" = none ∧ s6.lookupParam "amount" = some (.vBigint amount) := ⟨rfl, rfl⟩
                                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkOS.1, hLkOS.2, hLkTo.1, hLkTo.2,
                                      hLkAmt.1, hLkAmt.2, valueAsNum?, Bind.bind, Except.bind] at hSt9
                                    cases hSer : serializeAddOutputValsChecked [.vBytes to, .vBigint amount, .vBigint 0]
                                        (props.filter (fun p => !p.readonly)) ByteArray.empty with
                                    | error _ => rw [hSer] at hSt9; cases hSt9
                                    | ok sb =>
                                        have hHS : (props.any (fun p => !p.readonly)) = true := rfl
                                        rw [hSer, hHS] at hSt9; dsimp only at hSt9
                                        cases hCso : computeStateOutputChecked codePart sb outputSatoshis with
                                        | error _ => rw [hCso] at hSt9; cases hSt9
                                        | ok ob => rw [hCso] at hSt9; simp only [Except.ok.injEq] at hSt9; exact ⟨sb, ob, rfl, hCso, by rw [← hSt9]⟩
                                  obtain ⟨stRecip, outRecip, hSer0Eq, hCso0Eq, hS9Eq⟩ := hOut0
                                  rw [hS9Eq] at hOk
                                  let s9 := ({ s6 with outputs := s6.outputs ++ [Output.state outputSatoshis [.vBytes to, .vBigint amount, .vBigint 0]] }).setLocal
                                    "___ep_out_0" (.vBytes outRecip)
                                  change (evalSStmts props true codePart sMethods s9 _).isOk = true at hOk
                                  -- Step 10: ifOutput (amount < totalBalance) [addOutput ...] [] "___ep_out_1"
                                  rw [evalSStmts.eq_3] at hOk
                                  cases hSt10 : evalSStmt props true codePart sMethods s9
                                      (.ifOutput (.binOp "<" (.var "amount") (.var "totalBalance"))
                                        [.addOutput (.var "outputSatoshis")
                                          [.prop "owner", .binOp "-" (.var "totalBalance") (.var "amount"), .intLit 0] none]
                                        [] "___ep_out_1") with
                                  | error _ => simp [hSt10, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                                  | ok p10 =>
                                      simp only [hSt10, Bind.bind, Except.bind] at hOk
                                      have hLkAmt9 : s9.lookupLocal "amount" = none ∧ s9.lookupParam "amount" = some (.vBigint amount) := ⟨rfl, rfl⟩
                                      have hLkTB9 : s9.lookupLocal "totalBalance" = some (.vBigint (oldBal + oldMerge)) := by
                                        simp [s9, s6, SASTState.setLocal, SASTState.lookupLocal, List.find?, String.reduceBEq]
                                      have hCond9 : evalSExpr props true codePart sMethods s9
                                          (.binOp "<" (.var "amount") (.var "totalBalance")) =
                                          .ok (.vBool (decide (amount < oldBal + oldMerge))) := by
                                        simp only [evalSExpr, hLkAmt9.1, hLkAmt9.2, hLkTB9, evalBinOp, Bind.bind, Except.bind]
                                        rfl
                                      by_cases hLt : amount < oldBal + oldMerge
                                      · -- 2-output partial-split path (`amount < oldBal + oldMerge`)
                                        have hOut1 : ∃ stRem outRem,
                                            serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBal + oldMerge - amount), .vBigint 0]
                                              (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stRem ∧
                                            computeStateOutputChecked codePart stRem outputSatoshis = .ok outRem ∧
                                            p10.2 = ({ s9 with outputs := s9.outputs ++ [Output.state outputSatoshis [.vBytes oldOwner, .vBigint (oldBal + oldMerge - amount), .vBigint 0]] }).setLocal
                                              "___ep_out_1" (.vBytes outRem) := by
                                          have hLkOS9 : s9.lookupLocal "outputSatoshis" = none ∧ s9.lookupParam "outputSatoshis" = some (.vBigint outputSatoshis) := ⟨rfl, rfl⟩
                                          have hLkOwn9 : s9.lookupProp "owner" = some (.vBytes oldOwner) := hLkOwn
                                          have hDecT : decide (amount < oldBal + oldMerge) = true := decide_eq_true hLt
                                          simp only [evalSStmt, hCond9, hDecT, Bind.bind, Except.bind] at hSt10
                                          rw [evalSStmts.eq_2] at hSt10
                                          simp only [evalSStmt, evalSExpr, evalSExprs, hLkOS9.1, hLkOS9.2, hLkOwn9,
                                            hLkTB9, hLkAmt9.1, hLkAmt9.2, evalBinOp, valueAsNum?,
                                            Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt10
                                          cases hSer1 : serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBal + oldMerge - amount), .vBigint 0]
                                              (props.filter (fun p => !p.readonly)) ByteArray.empty with
                                          | error _ => rw [hSer1] at hSt10; cases hSt10
                                          | ok sr =>
                                              have hHS : (props.any (fun p => !p.readonly)) = true := rfl
                                              rw [hSer1, hHS] at hSt10; dsimp only at hSt10
                                              cases hCso1 : computeStateOutputChecked codePart sr outputSatoshis with
                                              | error _ => rw [hCso1] at hSt10; cases hSt10
                                              | ok or1 =>
                                                  rw [hCso1] at hSt10
                                                  have hHas : hasAnyOutputSStmts
                                                      [.addOutput (.var "outputSatoshis")
                                                        [.prop "owner", .binOp "-" (.var "totalBalance") (.var "amount"), .intLit 0] none] = true := rfl
                                                  simp only [hHas, ↓reduceIte, Option.getD_some,
                                                    SASTState.restoreScope, Except.ok.injEq] at hSt10
                                                  exact ⟨sr, or1, rfl, hCso1, by rw [← hSt10]; rfl⟩
                                        obtain ⟨stRem, outRem, hSer1Eq, hCso1Eq, hS10Eq⟩ := hOut1
                                        rw [hS10Eq] at hOk
                                        let s10 := ({ s9 with outputs := s9.outputs ++ [Output.state outputSatoshis [.vBytes oldOwner, .vBigint (oldBal + oldMerge - amount), .vBigint 0]] }).setLocal
                                          "___ep_out_1" (.vBytes outRem)
                                        change (evalSStmts props true codePart sMethods s10 _).isOk = true at hOk
                                        obtain ⟨chgBytes, hChgSpec, hHashEq⟩ :=
                                          step_change_epilogue_ok props codePart pre changePkh (outRecip ++ outRem) changeAmount sMethods s10
                                            (.call "cat" [.var "___ep_out_0", .var "___ep_out_1"]) ⟨rfl, rfl⟩ ⟨rfl, rfl⟩ ⟨rfl, rfl⟩ hSz156
                                            (fun chgB => by
                                              have hCallCat := callBuiltin_cat codePart outRecip outRem
                                              simp [evalSExpr, evalSExprs, s10, s9, SASTState.setLocal, SASTState.lookupLocal,
                                                List.find?, String.reduceBEq, hCallCat, Bind.bind, Except.bind])
                                            hOk
                                        exact ⟨hSz156, hCheckPre, hSH65, hSatsOk.1, hPosOk.1,
                                          oldOwner, oldBal, oldMerge, stRecip, outRecip, chgBytes,
                                          hDecRaw, hSigOk.1, hLeOk.1, hSer0Eq, hCso0Eq, hChgSpec,
                                          Or.inr ⟨hLt, stRem, outRem, hSer1Eq, hCso1Eq, by omega, hHashEq⟩⟩
                                      · -- 1-output full-balance path (`amount = oldBal + oldMerge`)
                                        have hEqBal : amount = oldBal + oldMerge := by omega
                                        have hDecF : decide (amount < oldBal + oldMerge) = false := decide_eq_false hLt
                                        have hS10Eq : p10.2 = s9.setLocal "___ep_out_1" (.vBytes ByteArray.empty) := by
                                          simp only [evalSStmt, hCond9, hDecF, evalSStmts.eq_1,
                                            hasAnyOutputSStmts, SASTState.restoreScope,
                                            Bind.bind, Except.bind, Except.ok.injEq] at hSt10
                                          rw [← hSt10]; rfl
                                        rw [hS10Eq] at hOk
                                        let s10 := s9.setLocal "___ep_out_1" (.vBytes ByteArray.empty)
                                        change (evalSStmts props true codePart sMethods s10 _).isOk = true at hOk
                                        obtain ⟨chgBytes, hChgSpec, hHashEq⟩ :=
                                          step_change_epilogue_ok props codePart pre changePkh (outRecip ++ ByteArray.empty) changeAmount sMethods s10
                                            (.call "cat" [.var "___ep_out_0", .var "___ep_out_1"]) ⟨rfl, rfl⟩ ⟨rfl, rfl⟩ ⟨rfl, rfl⟩ hSz156
                                            (fun chgB => by
                                              have hCallCat := callBuiltin_cat codePart outRecip ByteArray.empty
                                              simp [evalSExpr, evalSExprs, s10, s9, SASTState.setLocal, SASTState.lookupLocal,
                                                List.find?, String.reduceBEq, hCallCat, Bind.bind, Except.bind])
                                            hOk
                                        rw [ByteArray.append_empty] at hHashEq
                                        exact ⟨hSz156, hCheckPre, hSH65, hSatsOk.1, hPosOk.1,
                                          oldOwner, oldBal, oldMerge, stRecip, outRecip, chgBytes,
                                          hDecRaw, hSigOk.1, hLeOk.1, hSer0Eq, hCso0Eq, hChgSpec,
                                          Or.inl ⟨hEqBal, hHashEq⟩⟩

/-! ### Wave 59 (Audit Finding R2): Shipped `FungibleToken.merge` (`sel = 2`) & `compileHexSafe` Clean-Stack Upgrades -/

/-- Decidable check that a statement list touches ONLY pure local variables disjoint from `protectedLocals`
(no property updates, no deserialization, no outputs, no method calls). -/
private def stmtsPreservePropsAndLocals (protectedLocals : List String) : List SStmt → Bool
  | [] => true
  | s :: rest =>
      (match s with
       | .assert e => noMethodCallSExpr e
       | .exprStmt e => noMethodCallSExpr e
       | .varDecl nm e => !protectedLocals.contains nm && noMethodCallSExpr e
       | .assign nm e => !protectedLocals.contains nm && noMethodCallSExpr e
       | .ifStmt c thn els =>
           noMethodCallSExpr c &&
           stmtsPreservePropsAndLocals protectedLocals thn &&
           stmtsPreservePropsAndLocals protectedLocals els
       | _ => false) &&
      stmtsPreservePropsAndLocals protectedLocals rest
termination_by ss => sizeOf ss
decreasing_by
  all_goals simp_wf; omega

private theorem lookupLocal_setLocal_ne (s : SASTState) (k1 k2 : String) (v : Value)
    (hNe : k1 ≠ k2) :
    (s.setLocal k1 v).lookupLocal k2 = s.lookupLocal k2 := by
  unfold SASTState.setLocal SASTState.lookupLocal
  simp only [List.find?_cons]
  have hB : (k1 == k2) = false := beq_false_of_ne hNe
  rw [hB]

private theorem lookupProp_setProp_ne (s : SASTState) (k1 k2 : String) (v : Value)
    (hNe : k1 ≠ k2) :
    (s.setProp k1 v).lookupProp k2 = s.lookupProp k2 := by
  have hGo : ∀ (ps : List (String × Value)),
      (ps.filter (fun kv => kv.1 != k1)).find? (·.1 == k2) = ps.find? (·.1 == k2) := by
    intro ps
    induction ps with
    | nil => rfl
    | cons kv rest ih =>
        simp only [List.filter_cons, List.find?_cons]
        by_cases h1 : (kv.1 != k1) = true
        · rw [h1]; simp only [↓reduceIte, List.find?_cons]
          cases (kv.1 == k2) <;> simp [ih]
        · have h1F : (kv.1 != k1) = false := Bool.eq_false_iff.mpr h1
          have hEq1 : kv.1 = k1 := by
            simp only [bne_eq_false_iff_eq] at h1F; exact h1F
          have hNe2 : (kv.1 == k2) = false := by
            rw [hEq1]; exact beq_false_of_ne hNe
          rw [h1F, hNe2]; simp [ih]
  unfold SASTState.setProp SASTState.lookupProp
  simp only [List.find?_cons]
  have hB : (k1 == k2) = false := beq_false_of_ne hNe
  rw [hB, hGo]

private theorem restoreScope_preserves_local_of_preserved
    (s2 s : SASTState) (nm : String)
    (hEq : s2.lookupLocal nm = s.lookupLocal nm) :
    (SASTState.restoreScope s2 s).lookupLocal nm = s.lookupLocal nm := by
  have hGo : ∀ (ls : List (String × Value)) (keep : Bool),
      (s.lookupLocal nm).isSome = keep →
      (ls.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.1 == nm) =
      if keep then ls.find? (·.1 == nm) else none := by
    intro ls keep hKeep
    induction ls with
    | nil => cases keep <;> rfl
    | cons kv rest ih =>
        simp only [List.filter_cons, List.find?_cons]
        by_cases hM : (kv.1 == nm) = true
        · have hNm : kv.1 = nm := beq_iff_eq.mp hM
          subst hNm
          rw [hKeep]
          cases keep <;> simp [ih]
        · have hMF : (kv.1 == nm) = false := Bool.eq_false_iff.mpr hM
          cases (s.lookupLocal kv.1).isSome <;> simp [hMF, ih]
  cases hL : s.lookupLocal nm with
  | none =>
      change ((s2.locals.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.1 == nm)).map Prod.snd = none
      rw [hGo s2.locals false (by simp [hL])]
      rfl
  | some v =>
      change ((s2.locals.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.1 == nm)).map Prod.snd = some v
      rw [hGo s2.locals true (by simp [hL])]
      exact hEq.trans hL

private theorem evalSStmts_preserve_props_and_locals
    (props : List ANFProperty) (usesCP : Bool) (codePart : ByteArray)
    (sMethods : List SMethodAST) (protectedLocals : List String) :
    ∀ (ss : List SStmt) (s s' : SASTState) (ret : Option Value),
      stmtsPreservePropsAndLocals protectedLocals ss = true →
      evalSStmts props usesCP codePart sMethods s ss = .ok (ret, s') →
      s'.params = s.params ∧ s'.props = s.props ∧ s'.outputs = s.outputs ∧
      (∀ nm, protectedLocals.contains nm = true → s'.lookupLocal nm = s.lookupLocal nm) := by
  intro ss
  suffices h : ∀ (n : Nat) (ss : List SStmt) (s s' : SASTState) (ret : Option Value),
      sizeOf ss ≤ n →
      stmtsPreservePropsAndLocals protectedLocals ss = true →
      evalSStmts props usesCP codePart sMethods s ss = .ok (ret, s') →
      s'.params = s.params ∧ s'.props = s.props ∧ s'.outputs = s.outputs ∧
      (∀ nm, protectedLocals.contains nm = true → s'.lookupLocal nm = s.lookupLocal nm) by
    exact fun s s' ret hP hEv => h (sizeOf ss) ss s s' ret (Nat.le_refl _) hP hEv
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro ss s s' ret hSz hP hEv
  cases ss with
  | nil =>
      rw [evalSStmts.eq_1] at hEv; injection hEv with hEq
      have hS : s' = s := by cases hEq; rfl
      subst hS; exact ⟨rfl, rfl, rfl, fun _ _ => rfl⟩
  | cons st rest =>
      unfold stmtsPreservePropsAndLocals at hP
      simp only [Bool.and_eq_true] at hP
      have hRestLt : sizeOf rest < n := by
        simp only [List.cons.sizeOf_spec] at hSz; omega
      have hOne : ∀ (s1 : SASTState) (r1 : Option Value),
          evalSStmt props usesCP codePart sMethods s st = .ok (r1, s1) →
          s1.params = s.params ∧ s1.props = s.props ∧ s1.outputs = s.outputs ∧
          (∀ nm, protectedLocals.contains nm = true → s1.lookupLocal nm = s.lookupLocal nm) := by
        intro s1 r1 hStEv
        have hStP := hP.1
        cases st with
        | assert e =>
            unfold evalSStmt at hStEv
            cases hE : evalSExpr props usesCP codePart sMethods s e with
            | error _ => rw [hE] at hStEv; cases hStEv
            | ok v =>
                rw [hE] at hStEv; dsimp only [Bind.bind, Except.bind] at hStEv
                cases v with
                | vBool b =>
                    cases b with
                    | false => cases hStEv
                    | true =>
                        injection hStEv with hEq; have hS : s1 = s := by cases hEq; rfl
                        subst hS; exact ⟨rfl, rfl, rfl, fun _ _ => rfl⟩
                | vBigint _ | vBytes _ | vOpaque _ | vThis => cases hStEv
        | exprStmt e =>
            unfold evalSStmt at hStEv
            cases hE : evalSExpr props usesCP codePart sMethods s e with
            | error _ => rw [hE] at hStEv; cases hStEv
            | ok _ =>
                rw [hE] at hStEv; dsimp only [Bind.bind, Except.bind] at hStEv
                injection hStEv with hEq; have hS : s1 = s := by cases hEq; rfl
                subst hS; exact ⟨rfl, rfl, rfl, fun _ _ => rfl⟩
        | varDecl nm e =>
            simp only [Bool.and_eq_true, Bool.not_eq_true'] at hStP
            unfold evalSStmt at hStEv
            cases hE : evalSExpr props usesCP codePart sMethods s e with
            | error _ => rw [hE] at hStEv; cases hStEv
            | ok v =>
                rw [hE] at hStEv; dsimp only [Bind.bind, Except.bind] at hStEv
                injection hStEv with hEq; have hS : s1 = s.setLocal nm v := by cases hEq; rfl
                subst hS
                refine ⟨rfl, rfl, rfl, fun k hK => ?_⟩
                have hNe : nm ≠ k := fun hEq => by subst hEq; rw [hK] at hStP; cases hStP.1
                exact lookupLocal_setLocal_ne s nm k v hNe
        | assign nm e =>
            simp only [Bool.and_eq_true, Bool.not_eq_true'] at hStP
            unfold evalSStmt at hStEv
            cases hE : evalSExpr props usesCP codePart sMethods s e with
            | error _ => rw [hE] at hStEv; cases hStEv
            | ok v =>
                rw [hE] at hStEv; dsimp only [Bind.bind, Except.bind] at hStEv
                injection hStEv with hEq; have hS : s1 = s.setLocal nm v := by cases hEq; rfl
                subst hS
                refine ⟨rfl, rfl, rfl, fun k hK => ?_⟩
                have hNe : nm ≠ k := fun hEq => by subst hEq; rw [hK] at hStP; cases hStP.1
                exact lookupLocal_setLocal_ne s nm k v hNe
        | ifStmt c thn els =>
            simp only [Bool.and_eq_true] at hStP
            have hThnLt : sizeOf thn < n := by
              simp only [List.cons.sizeOf_spec, SStmt.ifStmt.sizeOf_spec] at hSz; omega
            have hElsLt : sizeOf els < n := by
              simp only [List.cons.sizeOf_spec, SStmt.ifStmt.sizeOf_spec] at hSz; omega
            unfold evalSStmt at hStEv
            cases hE : evalSExpr props usesCP codePart sMethods s c with
            | error _ => rw [hE] at hStEv; cases hStEv
            | ok v =>
                rw [hE] at hStEv; dsimp only [Bind.bind, Except.bind] at hStEv
                cases v with
                | vBool b =>
                    cases b with
                    | true =>
                        cases hT : evalSStmts props usesCP codePart sMethods s thn with
                        | error _ => rw [hT] at hStEv; cases hStEv
                        | ok pair =>
                            rw [hT] at hStEv; dsimp only [Bind.bind, Except.bind] at hStEv
                            injection hStEv with hEq
                            have hS : s1 = SASTState.restoreScope pair.2 s := by cases hEq; rfl
                            subst hS
                            obtain ⟨hPa, hPr, hOu, hLo⟩ := ih _ hThnLt thn s pair.2 pair.1 (Nat.le_refl _) hStP.1.2 hT
                            exact ⟨hPa, hPr, hOu, fun k hK => restoreScope_preserves_local_of_preserved pair.2 s k (hLo k hK)⟩
                    | false =>
                        cases hF : evalSStmts props usesCP codePart sMethods s els with
                        | error _ => rw [hF] at hStEv; cases hStEv
                        | ok pair =>
                            rw [hF] at hStEv; dsimp only [Bind.bind, Except.bind] at hStEv
                            injection hStEv with hEq
                            have hS : s1 = SASTState.restoreScope pair.2 s := by cases hEq; rfl
                            subst hS
                            obtain ⟨hPa, hPr, hOu, hLo⟩ := ih _ hElsLt els s pair.2 pair.1 (Nat.le_refl _) hStP.2 hF
                            exact ⟨hPa, hPr, hOu, fun k hK => restoreScope_preserves_local_of_preserved pair.2 s k (hLo k hK)⟩
                | vBigint _ | vBytes _ | vOpaque _ | vThis => cases hStEv
        | updateProp _ _ | deserializeState _ | addOutput _ _ _ | addRawOutput _ _ _
        | addDataOutput _ _ _ | ifOutput _ _ _ _ | forLoop _ _ _ _ _ | callMethod _ _
        | returnStmt _ => cases hStP
      cases rest with
      | nil =>
          rw [evalSStmts.eq_2] at hEv
          exact hOne s' ret hEv
      | cons st2 rest2 =>
          rw [evalSStmts.eq_3] at hEv
          cases hSt1 : evalSStmt props usesCP codePart sMethods s st with
          | error _ => rw [hSt1] at hEv; cases hEv
          | ok p1 =>
              rw [hSt1] at hEv; dsimp only [Bind.bind, Except.bind] at hEv
              obtain ⟨hPa1, hPr1, hOu1, hLo1⟩ := hOne p1.2 p1.1 hSt1
              obtain ⟨hPa2, hPr2, hOu2, hLo2⟩ := ih _ hRestLt (st2 :: rest2) p1.2 s' ret (Nat.le_refl _) hP.2 hEv
              exact ⟨hPa2.trans hPa1, hPr2.trans hPr1, hOu2.trans hOu1,
                     fun k hK => (hLo2 k hK).trans (hLo1 k hK)⟩

private theorem evalSStmts_append_ok
    (props : List ANFProperty) (usesCP : Bool) (codePart : ByteArray) (sMethods : List SMethodAST) :
    ∀ (xs ys : List SStmt) (s : SASTState) (ret : Option Value) (s' : SASTState),
      xs ≠ [] → ys ≠ [] →
      evalSStmts props usesCP codePart sMethods s (xs ++ ys) = .ok (ret, s') →
      ∃ r1 s1, evalSStmts props usesCP codePart sMethods s xs = .ok (r1, s1) ∧
        evalSStmts props usesCP codePart sMethods s1 ys = .ok (ret, s')
  | [], _, _, _, _, hNe, _, _ => absurd rfl hNe
  | [x], y :: ys, s, ret, s', _, _, hEv => by
      simp only [List.cons_append, List.nil_append] at hEv
      rw [evalSStmts.eq_3] at hEv
      cases h1 : evalSStmt props usesCP codePart sMethods s x with
      | error _ => rw [h1] at hEv; cases hEv
      | ok p1 =>
          rw [h1] at hEv; dsimp only [Bind.bind, Except.bind] at hEv
          exact ⟨p1.1, p1.2, by rw [evalSStmts.eq_2]; exact h1, hEv⟩
  | x1 :: x2 :: xs, ys, s, ret, s', _, hYs, hEv => by
      simp only [List.cons_append] at hEv
      rw [evalSStmts.eq_3] at hEv
      cases h1 : evalSStmt props usesCP codePart sMethods s x1 with
      | error _ => rw [h1] at hEv; cases hEv
      | ok p1 =>
          rw [h1] at hEv; dsimp only [Bind.bind, Except.bind] at hEv
          obtain ⟨r2, s2, hX2, hY⟩ := evalSStmts_append_ok props usesCP codePart sMethods (x2 :: xs) ys p1.2 ret s' (by simp) hYs hEv
          exact ⟨r2, s2, by rw [evalSStmts.eq_3, h1]; exact hX2, hY⟩

private theorem evalSStmt_extractHashPrevouts (codePart pre : ByteArray) (hSz : pre.size ≥ 156) :
    ∀ txCtx hs, callBuiltinStateful? codePart "extractHashPrevouts" [.vBytes pre] txCtx hs =
      .ok (some (.vBytes (pre.extract 4 36))) := by
  intro txCtx hs
  have hNotLt : ¬ (pre.size < 36) := by omega
  have hStarts : ("extractHashPrevouts" : String).startsWith "extract" = true := by decide +kernel
  unfold callBuiltinStateful?; rw [hStarts]
  simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]

private theorem evalSStmt_extractOutpoint (codePart pre : ByteArray) (hSz : pre.size ≥ 156) :
    ∀ txCtx hs, callBuiltinStateful? codePart "extractOutpoint" [.vBytes pre] txCtx hs =
      .ok (some (.vBytes (pre.extract 68 104))) := by
  intro txCtx hs
  have hNotLt : ¬ (pre.size < 104) := by omega
  have hStarts : ("extractOutpoint" : String).startsWith "extract" = true := by decide +kernel
  unfold callBuiltinStateful?; rw [hStarts]
  simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]

private theorem callBuiltin_len (codePart bs : ByteArray) :
    ∀ txCtx hs, callBuiltinStateful? codePart "len" [.vBytes bs] txCtx hs = .ok (some (.vBigint (bs.size : Int))) := by
  intro txCtx hs
  have hNS : ("len" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful?; rw [hNS]; rfl

private theorem callBuiltin_substr (codePart bs : ByteArray) (start len : Nat) (hBound : start + len ≤ bs.size) :
    ∀ txCtx hs, callBuiltinStateful? codePart "substr" [.vBytes bs, .vBigint (start : Int), .vBigint (len : Int)] txCtx hs =
      .ok (some (.vBytes (bs.extract start (start + len)))) := by
  intro txCtx hs
  have hNS : ("substr" : String).startsWith "extract" = false := by decide +kernel
  have hNotOob : ¬ (start + len > bs.size) := Nat.not_lt.mpr hBound
  unfold callBuiltinStateful?
  rw [hNS]
  change (if start + len > bs.size then Except.error (EvalError.typeError "substr out of bounds")
          else Except.ok (some (Value.vBytes (bs.extract start (start + len))))) = _
  rw [if_neg hNotOob]

private theorem callBuiltin_num2bin_0_1 (codePart : ByteArray) :
    ∀ txCtx hs, callBuiltinStateful? codePart "num2bin" [.vBigint 0, .vBigint 1] txCtx hs =
      .ok (some (.vBytes (ByteArray.mk #[0x00]))) := by
  intro txCtx hs
  have hNS : ("num2bin" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful?; rw [hNS]; rfl

private theorem callBuiltin_bin2num (codePart bs : ByteArray) :
    ∀ txCtx hs, callBuiltinStateful? codePart "bin2num" [.vBytes bs] txCtx hs =
      .ok (some (.vBigint (decodeMinimalLE bs))) := by
  intro txCtx hs
  have hNS : ("bin2num" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful?; rw [hNS]; rfl

private theorem callBuiltin_cat_s (codePart a b : ByteArray) :
    ∀ txCtx hs, callBuiltinStateful? codePart "cat" [.vBytes a, .vBytes b] txCtx hs =
      .ok (some (.vBytes (a ++ b))) := by
  intro txCtx hs
  have hNS : ("cat" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful?; rw [hNS]; rfl

private theorem callBuiltin_extractScriptCode_s (codePart pre : ByteArray) (hSz : pre.size ≥ 156) :
    ∀ txCtx hs, callBuiltinStateful? codePart "extractScriptCode" [.vBytes pre] txCtx hs =
      .ok (some (.vBytes (pre.extract 104 (pre.size - 52)))) := by
  intro txCtx hs
  have hNotLt : ¬ (pre.size < 156) := by omega
  have hStarts : ("extractScriptCode" : String).startsWith "extract" = true := by decide +kernel
  unfold callBuiltinStateful?; rw [hStarts]
  simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]

private theorem callBuiltin_substr_ok_s (codePart bs : ByteArray) (st ln : Int) (txCtx : ByteArray) {hs : Bool} (v : Value)
    (h : callBuiltinStateful? codePart "substr" [.vBytes bs, .vBigint st, .vBigint ln] txCtx hs = .ok (some v)) :
    0 ≤ st ∧ 0 ≤ ln ∧ st.toNat + ln.toNat ≤ bs.size ∧
    v = .vBytes (bs.extract st.toNat (st.toNat + ln.toNat)) := by
  have hNS : ("substr" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful? at h; rw [hNS] at h
  cases st with
  | negSucc k =>
      cases k <;> (
        change Except.error (EvalError.typeError "substr expects non-negative start") = Except.ok (some v) at h
        cases h)
  | ofNat stN =>
      cases ln with
      | negSucc j =>
          cases j <;> (
            change Except.error (EvalError.typeError "substr expects non-negative length") = Except.ok (some v) at h
            cases h)
      | ofNat lnN =>
          change (if stN + lnN > bs.size then Except.error (EvalError.typeError "substr out of bounds")
                  else Except.ok (some (Value.vBytes (bs.extract stN (stN + lnN))))) = Except.ok (some v) at h
          by_cases hOob : stN + lnN > bs.size
          · rw [if_pos hOob] at h; cases h
          · rw [if_neg hOob] at h
            injection h with hOpt; injection hOpt with hV
            exact ⟨Int.natCast_nonneg _, Int.natCast_nonneg _, Nat.le_of_not_lt hOob, hV.symm⟩

private theorem decodeMinimalLE_append_zero_nonNeg (bs : ByteArray) :
    0 ≤ decodeMinimalLE (bs ++ ByteArray.mk #[0x00]) := by
  unfold decodeMinimalLE
  rw [RunarVerification.Script.Parse.ByteArray.toList_append,
      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  have hZ : (ByteArray.mk #[0x00]).data.toList = [0x00] := rfl
  rw [hZ]
  dsimp only
  rw [List.reverse_append]
  have hS0 : decide ((0x00 : UInt8) &&& 0x80 ≠ 0) = false := by decide
  simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append, hS0,
    Bool.false_eq_true, ↓reduceIte]
  exact Int.natCast_nonneg _

private theorem restoreScope_lookupLocal_of_isSome
    (s2 s : SASTState) (nm : String) (hSome : (s.lookupLocal nm).isSome = true) :
    (SASTState.restoreScope s2 s).lookupLocal nm = s2.lookupLocal nm := by
  have hGo : ∀ (ls : List (String × Value)),
      (ls.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.1 == nm) = ls.find? (·.1 == nm) := by
    intro ls
    induction ls with
    | nil => rfl
    | cons kv rest ih =>
        simp only [List.filter_cons, List.find?_cons]
        by_cases hM : (kv.1 == nm) = true
        · have hNm : kv.1 = nm := beq_iff_eq.mp hM
          subst hNm; rw [hSome]; simp
        · have hMF : (kv.1 == nm) = false := Bool.eq_false_iff.mpr hM
          cases (s.lookupLocal kv.1).isSome <;> simp [hMF, ih]
  change ((s2.locals.filter (fun kv => (s.lookupLocal kv.1).isSome)).find? (·.1 == nm)).map Prod.snd = _
  rw [hGo s2.locals]
  rfl

private theorem evalSExpr_uAt_ok
    (props : List ANFProperty) (usesCP : Bool) (codePart : ByteArray) (sMethods : List SMethodAST)
    (s : SASTState) (eBs eOff : SExpr) (bs : ByteArray) (off len : Nat) (v : Value)
    (hBs : evalSExpr props usesCP codePart sMethods s eBs = .ok (.vBytes bs))
    (hOff : evalSExpr props usesCP codePart sMethods s eOff = .ok (.vBigint (off : Int)))
    (hPad : s.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])))
    (hEv : evalSExpr props usesCP codePart sMethods s
      (.call "bin2num" [.call "cat" [.call "substr" [eBs, eOff, .intLit (len : Int)], .var "pad00"]]) = .ok v) :
    off + len ≤ bs.size ∧
    v = .vBigint (decodeMinimalLE (bs.extract off (off + len) ++ ByteArray.mk #[0x00])) := by
  simp only [evalSExpr, evalSExprs, hBs, hOff, hPad, Bind.bind, Except.bind] at hEv
  cases hSub : callBuiltinStateful? codePart "substr" [.vBytes bs, .vBigint (off : Int), .vBigint (len : Int)] s.txCtx (props.any (fun p => !p.readonly)) with
  | error _ => rw [hSub] at hEv; cases hEv
  | ok opt =>
      rw [hSub] at hEv; dsimp only at hEv
      cases opt with
      | none => cases hEv
      | some sv =>
          obtain ⟨_, _, hBound, hSV⟩ := callBuiltin_substr_ok_s codePart bs off len s.txCtx sv hSub
          subst hSV
          simp only [Int.toNat_natCast] at hBound hEv
          rw [callBuiltin_cat_s] at hEv; dsimp only at hEv
          rw [callBuiltin_bin2num] at hEv; dsimp only at hEv
          injection hEv with hV
          exact ⟨hBound, hV.symm⟩

private theorem evalSStmt_ftSkipInput_ok
    (props : List ANFProperty) (codePart otherParentTx : ByteArray) (sMethods : List SMethodAST)
    (s : SASTState) (inCount idx off : Nat) (cvVal : Int) (res : Option Value × SASTState)
    (hSlNe : ∀ x ∈ ["pad00", "inCount", "off", "companionVout", "otherParentTx", "otherBalance", "txPreimage"],
      s!"sl_{idx}" ≠ x)
    (hPad : s.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])))
    (hInC : s.lookupLocal "inCount" = some (.vBigint (inCount : Int)))
    (hOff : s.lookupLocal "off" = some (.vBigint (off : Int)))
    (hCV : s.lookupLocal "companionVout" = some (.vBigint cvVal))
    (hOpt : s.lookupLocal "otherParentTx" = none ∧ s.lookupParam "otherParentTx" = some (.vBytes otherParentTx))
    (hOB : s.lookupLocal "otherBalance" = none)
    (hPre : s.lookupLocal "txPreimage" = none)
    (hSt : evalSStmt props true codePart sMethods s
      (.ifStmt (.binOp "<" (.intLit (idx : Int)) (.var "inCount"))
        [ .varDecl s!"sl_{idx}" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 36), .intLit 1], .var "pad00"]])
        , .assert (.binOp "<=" (.var s!"sl_{idx}") (.intLit 253))
        , .ifStmt (.binOp "===" (.var s!"sl_{idx}") (.intLit 253))
            [ .assign s!"sl_{idx}" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 37), .intLit 2], .var "pad00"]])
            , .assert (.binOp ">=" (.var s!"sl_{idx}") (.intLit 253))
            , .assign "off" (.binOp "+" (.var "off") (.intLit 2)) ]
            []
        , .assign "off" (.binOp "+" (.binOp "+" (.binOp "+" (.binOp "+" (.var "off") (.intLit 36)) (.intLit 1)) (.var s!"sl_{idx}")) (.intLit 4)) ]
        []) = .ok res) :
    ∃ off' : Nat,
      ftWalkerSkipInput otherParentTx inCount idx off = some off' ∧
      res.2.params = s.params ∧
      res.2.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) ∧
      res.2.lookupLocal "inCount" = some (.vBigint (inCount : Int)) ∧
      res.2.lookupLocal "off" = some (.vBigint (off' : Int)) ∧
      res.2.lookupLocal "companionVout" = some (.vBigint cvVal) ∧
      res.2.lookupLocal "otherParentTx" = none ∧
      res.2.lookupLocal "otherBalance" = none ∧
      res.2.lookupLocal "txPreimage" = none := by
  have hCond : evalSExpr props true codePart sMethods s (.binOp "<" (.intLit (idx : Int)) (.var "inCount")) =
      .ok (.vBool (decide ((idx : Int) < (inCount : Int)))) := by
    simp only [evalSExpr, hInC, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
  unfold evalSStmt at hSt; rw [hCond] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
  by_cases hLt : idx < inCount
  · have hDT : decide ((idx : Int) < (inCount : Int)) = true := decide_eq_true (by omega)
    rw [hDT] at hSt; dsimp only at hSt
    rw [evalSStmts.eq_3] at hSt
    cases hS1 : evalSStmt props true codePart sMethods s
        (.varDecl s!"sl_{idx}" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 36), .intLit 1], .var "pad00"]])) with
    | error _ => rw [hS1] at hSt; cases hSt
    | ok p1 =>
        rw [hS1] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
        unfold evalSStmt at hS1
        cases hU : evalSExpr props true codePart sMethods s
            (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 36), .intLit 1], .var "pad00"]]) with
        | error _ => rw [hU] at hS1; cases hS1
        | ok slV =>
            rw [hU] at hS1; injection hS1 with hP1
            have hEOff : evalSExpr props true codePart sMethods s (.binOp "+" (.var "off") (.intLit 36)) =
                .ok (.vBigint ((off + 36 : Nat) : Int)) := by
              simp only [evalSExpr, hOff, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
              rfl
            have hEBs : evalSExpr props true codePart sMethods s (.var "otherParentTx") = .ok (.vBytes otherParentTx) := by
              simp only [evalSExpr, hOpt.1, hOpt.2]
            obtain ⟨hBound, hSlEq⟩ := evalSExpr_uAt_ok props true codePart sMethods s _ _ otherParentTx (off + 36) 1 slV hEBs hEOff hPad hU
            subst hSlEq
            let sl0 := decodeMinimalLE (otherParentTx.extract (off + 36) (off + 36 + 1) ++ ByteArray.mk #[0x00])
            have hSlNN : 0 ≤ sl0 := decodeMinimalLE_append_zero_nonNeg _
            let s1 := s.setLocal s!"sl_{idx}" (.vBigint sl0)
            have hP1S : p1.2 = s1 := by rw [← hP1]
            rw [hP1S] at hSt
            rw [evalSStmts.eq_3] at hSt
            have hLkSl : s1.lookupLocal s!"sl_{idx}" = some (.vBigint sl0) := by
              simp [s1, SASTState.setLocal, SASTState.lookupLocal]
            have hLkOff1 : s1.lookupLocal "off" = some (.vBigint (off : Int)) := by
              rw [lookupLocal_setLocal_ne _ _ _ _ (hSlNe "off" (by simp))]; exact hOff
            have hLkPad1 : s1.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
              rw [lookupLocal_setLocal_ne _ _ _ _ (hSlNe "pad00" (by simp))]; exact hPad
            have hLkInC1 : s1.lookupLocal "inCount" = some (.vBigint (inCount : Int)) := by
              rw [lookupLocal_setLocal_ne _ _ _ _ (hSlNe "inCount" (by simp))]; exact hInC
            have hLkCV1 : s1.lookupLocal "companionVout" = some (.vBigint cvVal) := by
              rw [lookupLocal_setLocal_ne _ _ _ _ (hSlNe "companionVout" (by simp))]; exact hCV
            have hLkOpt1 : s1.lookupLocal "otherParentTx" = none := by
              rw [lookupLocal_setLocal_ne _ _ _ _ (hSlNe "otherParentTx" (by simp))]; exact hOpt.1
            have hLkOB1 : s1.lookupLocal "otherBalance" = none := by
              rw [lookupLocal_setLocal_ne _ _ _ _ (hSlNe "otherBalance" (by simp))]; exact hOB
            have hLkPre1 : s1.lookupLocal "txPreimage" = none := by
              rw [lookupLocal_setLocal_ne _ _ _ _ (hSlNe "txPreimage" (by simp))]; exact hPre
            have hAsst : evalSStmt props true codePart sMethods s1
                (.assert (.binOp "<=" (.var s!"sl_{idx}") (.intLit 253))) =
                if decide (sl0 ≤ 253) then .ok (none, s1) else .error .assertFailed := by
              simp only [evalSStmt, evalSExpr, hLkSl, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
              cases decide (sl0 ≤ 253) <;> rfl
            rw [hAsst] at hSt
            by_cases hSlLe : sl0 ≤ 253
            · rw [decide_eq_true hSlLe, if_pos rfl] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
              rw [evalSStmts.eq_3] at hSt
              cases hInner : evalSStmt props true codePart sMethods s1
                  (.ifStmt (.binOp "===" (.var s!"sl_{idx}") (.intLit 253))
                    [ .assign s!"sl_{idx}" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 37), .intLit 2], .var "pad00"]])
                    , .assert (.binOp ">=" (.var s!"sl_{idx}") (.intLit 253))
                    , .assign "off" (.binOp "+" (.var "off") (.intLit 2)) ]
                    []) with
              | error _ => rw [hInner] at hSt; cases hSt
              | ok pIn =>
                  rw [hInner] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
                  have hCondIn : evalSExpr props true codePart sMethods s1 (.binOp "===" (.var s!"sl_{idx}") (.intLit 253)) =
                      .ok (.vBool (decide (sl0 = 253))) := by
                    simp only [evalSExpr, hLkSl, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                  unfold evalSStmt at hInner; rw [hCondIn] at hInner; dsimp only [Bind.bind, Except.bind] at hInner
                  by_cases hEq253 : sl0 = 253
                  · rw [decide_eq_true hEq253] at hInner; dsimp only at hInner
                    rw [evalSStmts.eq_3] at hInner
                    cases hA1 : evalSStmt props true codePart sMethods s1
                        (.assign s!"sl_{idx}" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 37), .intLit 2], .var "pad00"]])) with
                    | error _ => rw [hA1] at hInner; cases hInner
                    | ok q1 =>
                        rw [hA1] at hInner; dsimp only [Bind.bind, Except.bind] at hInner
                        unfold evalSStmt at hA1
                        cases hU2 : evalSExpr props true codePart sMethods s1
                            (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 37), .intLit 2], .var "pad00"]]) with
                        | error _ => rw [hU2] at hA1; cases hA1
                        | ok sl2V =>
                            rw [hU2] at hA1; injection hA1 with hQ1
                            have hEOff37 : evalSExpr props true codePart sMethods s1 (.binOp "+" (.var "off") (.intLit 37)) =
                                .ok (.vBigint ((off + 37 : Nat) : Int)) := by
                              simp only [evalSExpr, hLkOff1, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                              rfl
                            have hEBs1 : evalSExpr props true codePart sMethods s1 (.var "otherParentTx") = .ok (.vBytes otherParentTx) := by
                              have hP1 : s1.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := hOpt.2
                              simp only [evalSExpr, hLkOpt1, hP1]
                            obtain ⟨hBd39, hSl2Eq⟩ := evalSExpr_uAt_ok props true codePart sMethods s1 _ _ otherParentTx (off + 37) 2 sl2V hEBs1 hEOff37 hLkPad1 hU2
                            subst hSl2Eq
                            let sl2 := decodeMinimalLE (otherParentTx.extract (off + 37) (off + 37 + 2) ++ ByteArray.mk #[0x00])
                            let s2 := s1.setLocal s!"sl_{idx}" (.vBigint sl2)
                            have hQ1S : q1.2 = s2 := by rw [← hQ1]
                            rw [hQ1S] at hInner
                            rw [evalSStmts.eq_3] at hInner
                            have hLkSl2 : s2.lookupLocal s!"sl_{idx}" = some (.vBigint sl2) := by
                              simp [s2, SASTState.setLocal, SASTState.lookupLocal]
                            have hAsst2 : evalSStmt props true codePart sMethods s2
                                (.assert (.binOp ">=" (.var s!"sl_{idx}") (.intLit 253))) =
                                if decide (sl2 ≥ 253) then .ok (none, s2) else .error .assertFailed := by
                              simp only [evalSStmt, evalSExpr, hLkSl2, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                              cases decide (sl2 ≥ 253) <;> rfl
                            rw [hAsst2] at hInner
                            by_cases hSl2Ge : sl2 ≥ 253
                            · rw [decide_eq_true hSl2Ge, if_pos rfl] at hInner; dsimp only [Bind.bind, Except.bind] at hInner
                              rw [evalSStmts.eq_2] at hInner
                              have hLkOff2 : s2.lookupLocal "off" = some (.vBigint (off : Int)) := by
                                rw [lookupLocal_setLocal_ne _ _ _ _ (hSlNe "off" (by simp))]; exact hLkOff1
                              have hAsOff2 : evalSStmt props true codePart sMethods s2
                                  (.assign "off" (.binOp "+" (.var "off") (.intLit 2))) =
                                  .ok (none, s2.setLocal "off" (.vBigint ((off + 2 : Nat) : Int))) := by
                                simp only [evalSStmt, evalSExpr, hLkOff2, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                rfl
                              rw [hAsOff2] at hInner; dsimp only [Bind.bind, Except.bind] at hInner
                              injection hInner with hPIn
                              have hPInS : pIn.2 = SASTState.restoreScope (s2.setLocal "off" (.vBigint ((off + 2 : Nat) : Int))) s1 := by
                                rw [← hPIn]
                              have hLkOffIn : pIn.2.lookupLocal "off" = some (.vBigint ((off + 2 : Nat) : Int)) := by
                                rw [hPInS, restoreScope_lookupLocal_of_isSome _ s1 "off" (by simp [hLkOff1])]
                                simp [SASTState.setLocal, SASTState.lookupLocal]
                              have hLkSlIn : pIn.2.lookupLocal s!"sl_{idx}" = some (.vBigint sl2) := by
                                rw [hPInS, restoreScope_lookupLocal_of_isSome _ s1 s!"sl_{idx}" (by rw [hLkSl]; rfl),
                                    lookupLocal_setLocal_ne _ _ _ _ (Ne.symm (hSlNe "off" (by simp)))]
                                exact hLkSl2
                              rw [evalSStmts.eq_2] at hSt
                              let off' : Nat := off + 2 + 36 + 1 + sl2.toNat + 4
                              have hAssign : evalSStmt props true codePart sMethods pIn.2
                                  (.assign "off" (.binOp "+" (.binOp "+" (.binOp "+" (.binOp "+" (.var "off") (.intLit 36)) (.intLit 1)) (.var s!"sl_{idx}")) (.intLit 4))) =
                                  .ok (none, pIn.2.setLocal "off" (.vBigint (off' : Int))) := by
                                simp only [evalSStmt, evalSExpr, hLkOffIn, hLkSlIn, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                have hAr : ((off + 2 : Nat) : Int) + 36 + 1 + sl2 + 4 = (off' : Int) := by simp only [off']; omega
                                rw [hAr]
                              rw [hAssign] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
                              injection hSt with hRes
                              have hResS : res.2 = SASTState.restoreScope (pIn.2.setLocal "off" (.vBigint (off' : Int))) s := by
                                rw [← hRes]
                              refine ⟨off', ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
                              · unfold ftWalkerSkipInput
                                have hNotGt37 : ¬ (off + 37 > otherParentTx.size) := by omega
                                have hNotGt39 : ¬ (off + 39 > otherParentTx.size) := by omega
                                simp only [hLt, ↓reduceIte, hNotGt37]
                                have hSlDef : decodeMinimalLE (otherParentTx.extract (off + 36) (off + 37) ++ ByteArray.mk #[0x00]) = sl0 := rfl
                                have hSl2Def : decodeMinimalLE (otherParentTx.extract (off + 37) (off + 39) ++ ByteArray.mk #[0x00]) = sl2 := rfl
                                rw [hSlDef]
                                simp only [show (decide (sl0 < 0) || decide (sl0 > 253)) = false by
                                  simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega,
                                  show (sl0 == 253) = true from beq_iff_eq.mpr hEq253,
                                  Bool.false_eq_true, ↓reduceIte, hNotGt39, hSl2Def,
                                  show ¬ (sl2 < 253) by omega]
                                rfl
                              · rw [hResS]; change pIn.2.params = s.params; rw [hPInS]; rfl
                              · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "pad00" (by simp [hPad]),
                                    lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS,
                                    restoreScope_lookupLocal_of_isSome _ s1 "pad00" (by simp [hLkPad1]),
                                    lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                    lookupLocal_setLocal_ne _ _ _ _ (hSlNe "pad00" (by simp))]; exact hLkPad1
                              · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "inCount" (by simp [hInC]),
                                    lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS,
                                    restoreScope_lookupLocal_of_isSome _ s1 "inCount" (by simp [hLkInC1]),
                                    lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                    lookupLocal_setLocal_ne _ _ _ _ (hSlNe "inCount" (by simp))]; exact hLkInC1
                              · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "off" (by simp [hOff])]
                                simp [SASTState.setLocal, SASTState.lookupLocal]
                              · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "companionVout" (by simp [hCV]),
                                    lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS,
                                    restoreScope_lookupLocal_of_isSome _ s1 "companionVout" (by simp [hLkCV1]),
                                    lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                    lookupLocal_setLocal_ne _ _ _ _ (hSlNe "companionVout" (by simp))]; exact hLkCV1
                              · rw [hResS]; exact restoreScope_preserves_local_of_preserved _ s "otherParentTx"
                                  (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS]
                                      exact (restoreScope_preserves_local_of_preserved _ s1 "otherParentTx"
                                        (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                lookupLocal_setLocal_ne _ _ _ _ (hSlNe "otherParentTx" (by simp))])).trans
                                        (lookupLocal_setLocal_ne _ _ _ _ (hSlNe "otherParentTx" (by simp)))) |>.trans hOpt.1
                              · rw [hResS]; exact restoreScope_preserves_local_of_preserved _ s "otherBalance"
                                  (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS]
                                      exact (restoreScope_preserves_local_of_preserved _ s1 "otherBalance"
                                        (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                lookupLocal_setLocal_ne _ _ _ _ (hSlNe "otherBalance" (by simp))])).trans
                                        (lookupLocal_setLocal_ne _ _ _ _ (hSlNe "otherBalance" (by simp)))) |>.trans hOB
                              · rw [hResS]; exact restoreScope_preserves_local_of_preserved _ s "txPreimage"
                                  (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS]
                                      exact (restoreScope_preserves_local_of_preserved _ s1 "txPreimage"
                                        (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                lookupLocal_setLocal_ne _ _ _ _ (hSlNe "txPreimage" (by simp))])).trans
                                        (lookupLocal_setLocal_ne _ _ _ _ (hSlNe "txPreimage" (by simp)))) |>.trans hPre
                            · rw [decide_eq_false hSl2Ge] at hInner; simp [Bind.bind, Except.bind] at hInner
                  · rw [decide_eq_false hEq253] at hInner; dsimp only at hInner
                    rw [evalSStmts.eq_1] at hInner; dsimp only [Bind.bind, Except.bind] at hInner
                    injection hInner with hPIn
                    have hPInS : pIn.2 = SASTState.restoreScope s1 s1 := by rw [← hPIn]
                    have hLkOffIn : pIn.2.lookupLocal "off" = some (.vBigint (off : Int)) := by
                      rw [hPInS, restoreScope_preserves_local_of_preserved s1 s1 "off" rfl]; exact hLkOff1
                    have hLkSlIn : pIn.2.lookupLocal s!"sl_{idx}" = some (.vBigint sl0) := by
                      rw [hPInS, restoreScope_preserves_local_of_preserved s1 s1 s!"sl_{idx}" rfl]; exact hLkSl
                    rw [evalSStmts.eq_2] at hSt
                    let off' : Nat := off + 36 + 1 + sl0.toNat + 4
                    have hAssign : evalSStmt props true codePart sMethods pIn.2
                        (.assign "off" (.binOp "+" (.binOp "+" (.binOp "+" (.binOp "+" (.var "off") (.intLit 36)) (.intLit 1)) (.var s!"sl_{idx}")) (.intLit 4))) =
                        .ok (none, pIn.2.setLocal "off" (.vBigint (off' : Int))) := by
                      simp only [evalSStmt, evalSExpr, hLkOffIn, hLkSlIn, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                      have hAr : (off : Int) + 36 + 1 + sl0 + 4 = (off' : Int) := by simp only [off']; omega
                      rw [hAr]
                    rw [hAssign] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
                    injection hSt with hRes
                    have hResS : res.2 = SASTState.restoreScope (pIn.2.setLocal "off" (.vBigint (off' : Int))) s := by
                      rw [← hRes]
                    refine ⟨off', ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
                    · unfold ftWalkerSkipInput
                      have hNotGt37 : ¬ (off + 37 > otherParentTx.size) := by omega
                      simp only [hLt, ↓reduceIte, hNotGt37]
                      have hSlDef : decodeMinimalLE (otherParentTx.extract (off + 36) (off + 37) ++ ByteArray.mk #[0x00]) = sl0 := rfl
                      rw [hSlDef]
                      simp only [show (decide (sl0 < 0) || decide (sl0 > 253)) = false by
                        simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega,
                        show (sl0 == 253) = false from beq_false_of_ne hEq253,
                        Bool.false_eq_true, ↓reduceIte]
                      rfl
                    · rw [hResS]; change pIn.2.params = s.params; rw [hPInS]; rfl
                    · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "pad00" (by simp [hPad]),
                          lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS,
                          restoreScope_preserves_local_of_preserved s1 s1 "pad00" rfl]; exact hLkPad1
                    · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "inCount" (by simp [hInC]),
                          lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS,
                          restoreScope_preserves_local_of_preserved s1 s1 "inCount" rfl]; exact hLkInC1
                    · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "off" (by simp [hOff])]
                      simp [SASTState.setLocal, SASTState.lookupLocal]
                    · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "companionVout" (by simp [hCV]),
                          lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS,
                          restoreScope_preserves_local_of_preserved s1 s1 "companionVout" rfl]; exact hLkCV1
                    · rw [hResS]; exact restoreScope_preserves_local_of_preserved _ s "otherParentTx"
                        (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS,
                                restoreScope_preserves_local_of_preserved s1 s1 "otherParentTx" rfl]
                            exact lookupLocal_setLocal_ne _ _ _ _ (hSlNe "otherParentTx" (by simp))) |>.trans hOpt.1
                    · rw [hResS]; exact restoreScope_preserves_local_of_preserved _ s "otherBalance"
                        (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS,
                                restoreScope_preserves_local_of_preserved s1 s1 "otherBalance" rfl]
                            exact lookupLocal_setLocal_ne _ _ _ _ (hSlNe "otherBalance" (by simp))) |>.trans hOB
                    · rw [hResS]; exact restoreScope_preserves_local_of_preserved _ s "txPreimage"
                        (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), hPInS,
                                restoreScope_preserves_local_of_preserved s1 s1 "txPreimage" rfl]
                            exact lookupLocal_setLocal_ne _ _ _ _ (hSlNe "txPreimage" (by simp))) |>.trans hPre
            · rw [decide_eq_false hSlLe] at hSt; simp [Bind.bind, Except.bind] at hSt
  · have hDF : decide ((idx : Int) < (inCount : Int)) = false := decide_eq_false (by omega)
    rw [hDF] at hSt; dsimp only at hSt
    rw [evalSStmts.eq_1] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
    injection hSt with hRes
    have hResS : res.2 = SASTState.restoreScope s s := by rw [← hRes]
    refine ⟨off, by unfold ftWalkerSkipInput; rw [if_neg hLt], by rw [hResS]; rfl, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "pad00" rfl]; exact hPad
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "inCount" rfl]; exact hInC
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "off" rfl]; exact hOff
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "companionVout" rfl]; exact hCV
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "otherParentTx" rfl]; exact hOpt.1
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "otherBalance" rfl]; exact hOB
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "txPreimage" rfl]; exact hPre

private theorem evalSStmt_ftSkipOutput0_ok
    (props : List ANFProperty) (codePart otherParentTx : ByteArray)
    (sMethods : List SMethodAST) (s : SASTState) (companionVout off0 : Nat)
    (res : Option Value × SASTState)
    (hPad : s.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])))
    (hOff : s.lookupLocal "off" = some (.vBigint (off0 : Int)))
    (hCV : s.lookupLocal "companionVout" = some (.vBigint (companionVout : Int)))
    (hOpt : s.lookupLocal "otherParentTx" = none ∧ s.lookupParam "otherParentTx" = some (.vBytes otherParentTx))
    (hOB : s.lookupLocal "otherBalance" = none)
    (hPre : s.lookupLocal "txPreimage" = none)
    (hSt : evalSStmt props true codePart sMethods s
      (.ifStmt (.binOp "===" (.var "companionVout") (.intLit 1))
        [ .varDecl "recipientMarker" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 8), .intLit 1], .var "pad00"]])
        , .assert (.binOp "===" (.var "recipientMarker") (.intLit 253))
        , .varDecl "recipientLen" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 9), .intLit 2], .var "pad00"]])
        , .assign "off" (.binOp "+" (.binOp "+" (.var "off") (.intLit 11)) (.var "recipientLen")) ]
        []) = .ok res) :
    ∃ off' : Nat,
      (if companionVout == 1 then
        if off0 + 9 > otherParentTx.size then none
        else
          let rMarker := decodeMinimalLE (otherParentTx.extract (off0 + 8) (off0 + 9) ++ ByteArray.mk #[0x00])
          if rMarker != 253 then none
          else if off0 + 11 > otherParentTx.size then none
          else
            let rLenI := decodeMinimalLE (otherParentTx.extract (off0 + 9) (off0 + 11) ++ ByteArray.mk #[0x00])
            if rLenI < 0 then none
            else some (off0 + 11 + rLenI.toNat)
      else some off0) = some off' ∧
      res.2.params = s.params ∧
      res.2.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) ∧
      res.2.lookupLocal "off" = some (.vBigint (off' : Int)) ∧
      res.2.lookupLocal "otherParentTx" = none ∧
      res.2.lookupLocal "otherBalance" = none ∧
      res.2.lookupLocal "txPreimage" = none := by
  have hCond : evalSExpr props true codePart sMethods s (.binOp "===" (.var "companionVout") (.intLit 1)) =
      .ok (.vBool (decide ((companionVout : Int) = 1))) := by
    simp only [evalSExpr, hCV, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
  unfold evalSStmt at hSt; rw [hCond] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
  by_cases hV1 : companionVout = 1
  · have hDT : decide ((companionVout : Int) = 1) = true := decide_eq_true (by omega)
    rw [hDT] at hSt; dsimp only at hSt
    rw [evalSStmts.eq_3] at hSt
    cases hS1 : evalSStmt props true codePart sMethods s _ with
    | error _ => rw [hS1] at hSt; cases hSt
    | ok p1 =>
        rw [hS1] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
        unfold evalSStmt at hS1
        cases hU1 : evalSExpr props true codePart sMethods s _ with
        | error _ => rw [hU1] at hS1; cases hS1
        | ok rmV =>
            rw [hU1] at hS1; injection hS1 with hP1
            have hEOff8 : evalSExpr props true codePart sMethods s (.binOp "+" (.var "off") (.intLit 8)) =
                .ok (.vBigint ((off0 + 8 : Nat) : Int)) := by
              simp only [evalSExpr, hOff, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]; rfl
            have hEBs : evalSExpr props true codePart sMethods s (.var "otherParentTx") = .ok (.vBytes otherParentTx) := by
              simp only [evalSExpr, hOpt.1, hOpt.2]
            obtain ⟨hBd9, hRmEq⟩ := evalSExpr_uAt_ok props true codePart sMethods s _ _ otherParentTx (off0 + 8) 1 rmV hEBs hEOff8 hPad hU1
            subst hRmEq
            let rMk := decodeMinimalLE (otherParentTx.extract (off0 + 8) (off0 + 8 + 1) ++ ByteArray.mk #[0x00])
            let s1 := s.setLocal "recipientMarker" (.vBigint rMk)
            have hP1S : p1.2 = s1 := by rw [← hP1]
            rw [hP1S] at hSt
            rw [evalSStmts.eq_3] at hSt
            have hLkRM : s1.lookupLocal "recipientMarker" = some (.vBigint rMk) := by
              simp [s1, SASTState.setLocal, SASTState.lookupLocal]
            have hAsst : evalSStmt props true codePart sMethods s1 (.assert (.binOp "===" (.var "recipientMarker") (.intLit 253))) =
                if decide (rMk = 253) then .ok (none, s1) else .error .assertFailed := by
              simp only [evalSStmt, evalSExpr, hLkRM, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
              cases decide (rMk = 253) <;> rfl
            rw [hAsst] at hSt
            by_cases hRM253 : rMk = 253
            · rw [decide_eq_true hRM253, if_pos rfl] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
              rw [evalSStmts.eq_3] at hSt
              cases hS3 : evalSStmt props true codePart sMethods s1 _ with
              | error _ => rw [hS3] at hSt; cases hSt
              | ok p3 =>
                  rw [hS3] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
                  unfold evalSStmt at hS3
                  cases hU3 : evalSExpr props true codePart sMethods s1 _ with
                  | error _ => rw [hU3] at hS3; cases hS3
                  | ok rlV =>
                      rw [hU3] at hS3; injection hS3 with hP3
                      have hOff1 : s1.lookupLocal "off" = some (.vBigint (off0 : Int)) := by
                        rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOff
                      have hPad1 : s1.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                        rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPad
                      have hOpt1 : s1.lookupLocal "otherParentTx" = none := by
                        rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOpt.1
                      have hEOff9 : evalSExpr props true codePart sMethods s1 (.binOp "+" (.var "off") (.intLit 9)) =
                          .ok (.vBigint ((off0 + 9 : Nat) : Int)) := by
                        simp only [evalSExpr, hOff1, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]; rfl
                      have hEBs1 : evalSExpr props true codePart sMethods s1 (.var "otherParentTx") = .ok (.vBytes otherParentTx) := by
                        have hP1 : s1.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := hOpt.2
                        simp only [evalSExpr, hOpt1, hP1]
                      obtain ⟨hBd11, hRlEq⟩ := evalSExpr_uAt_ok props true codePart sMethods s1 _ _ otherParentTx (off0 + 9) 2 rlV hEBs1 hEOff9 hPad1 hU3
                      subst hRlEq
                      let rLenI := decodeMinimalLE (otherParentTx.extract (off0 + 9) (off0 + 9 + 2) ++ ByteArray.mk #[0x00])
                      have hRLNN : 0 ≤ rLenI := decodeMinimalLE_append_zero_nonNeg _
                      let s3 := s1.setLocal "recipientLen" (.vBigint rLenI)
                      have hP3S : p3.2 = s3 := by rw [← hP3]
                      rw [hP3S] at hSt
                      rw [evalSStmts.eq_2] at hSt
                      have hOff3 : s3.lookupLocal "off" = some (.vBigint (off0 : Int)) := by
                        rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOff1
                      have hRL3 : s3.lookupLocal "recipientLen" = some (.vBigint rLenI) := by
                        simp [s3, SASTState.setLocal, SASTState.lookupLocal]
                      let off' : Nat := off0 + 11 + rLenI.toNat
                      have hAssign : evalSStmt props true codePart sMethods s3
                          (.assign "off" (.binOp "+" (.binOp "+" (.var "off") (.intLit 11)) (.var "recipientLen"))) =
                          .ok (none, s3.setLocal "off" (.vBigint (off' : Int))) := by
                        simp only [evalSStmt, evalSExpr, hOff3, hRL3, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                        have hAr : (off0 : Int) + 11 + rLenI = (off' : Int) := by simp only [off']; omega
                        rw [hAr]
                      rw [hAssign] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
                      injection hSt with hRes
                      have hResS : res.2 = SASTState.restoreScope (s3.setLocal "off" (.vBigint (off' : Int))) s := by
                        rw [← hRes]
                      refine ⟨off', ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
                      · simp only [show (companionVout == 1) = true from beq_iff_eq.mpr hV1, ↓reduceIte,
                          show ¬ (off0 + 9 > otherParentTx.size) by omega,
                          show ¬ (off0 + 11 > otherParentTx.size) by omega]
                        have hRMDef : decodeMinimalLE (otherParentTx.extract (off0 + 8) (off0 + 9) ++ ByteArray.mk #[0x00]) = rMk := rfl
                        have hRLDef : decodeMinimalLE (otherParentTx.extract (off0 + 9) (off0 + 11) ++ ByteArray.mk #[0x00]) = rLenI := rfl
                        rw [hRMDef]
                        simp only [show (rMk != 253) = false by simp [hRM253], Bool.false_eq_true, ↓reduceIte,
                          hRLDef, show ¬ (rLenI < 0) by omega]
                        rfl
                      · rw [hResS]; rfl
                      · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "pad00" (by simp [hPad]),
                            lookupLocal_setLocal_ne _ _ _ _ (by decide),
                            lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPad1
                      · rw [hResS, restoreScope_lookupLocal_of_isSome _ s "off" (by simp [hOff])]
                        simp [SASTState.setLocal, SASTState.lookupLocal]
                      · rw [hResS]; exact restoreScope_preserves_local_of_preserved _ s "otherParentTx"
                          (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                  lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                  lookupLocal_setLocal_ne _ _ _ _ (by decide)]) |>.trans hOpt.1
                      · rw [hResS]; exact restoreScope_preserves_local_of_preserved _ s "otherBalance"
                          (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                  lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                  lookupLocal_setLocal_ne _ _ _ _ (by decide)]) |>.trans hOB
                      · rw [hResS]; exact restoreScope_preserves_local_of_preserved _ s "txPreimage"
                          (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                  lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                  lookupLocal_setLocal_ne _ _ _ _ (by decide)]) |>.trans hPre
            · rw [decide_eq_false hRM253] at hSt; simp [Bind.bind, Except.bind] at hSt
  · have hDF : decide ((companionVout : Int) = 1) = false := decide_eq_false (by omega)
    rw [hDF] at hSt; dsimp only at hSt
    rw [evalSStmts.eq_1] at hSt; dsimp only [Bind.bind, Except.bind] at hSt
    injection hSt with hRes
    have hResS : res.2 = SASTState.restoreScope s s := by rw [← hRes]
    refine ⟨off0, by simp [show (companionVout == 1) = false from beq_false_of_ne hV1],
      by rw [hResS]; rfl, ?_, ?_, ?_, ?_, ?_⟩
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "pad00" rfl]; exact hPad
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "off" rfl]; exact hOff
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "otherParentTx" rfl]; exact hOpt.1
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "otherBalance" rfl]; exact hOB
    · rw [hResS, restoreScope_preserves_local_of_preserved s s "txPreimage" rfl]; exact hPre

private theorem walkerStmts_ok_implies_companionSpec
    (props : List ANFProperty) (codePart pre otherParentTx : ByteArray)
    (companionVout : Nat) (otherBalance : Int)
    (sMethods : List SMethodAST) (sMid1 sAfterWalk : SASTState) (retW : Option Value)
    (hPreSz : pre.size ≥ 156)
    (hCVLe1 : companionVout ≤ 1)
    (hCV : sMid1.lookupLocal "companionVout" = some (.vBigint (companionVout : Int)))
    (hPad : sMid1.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])))
    (hOpt : sMid1.lookupLocal "otherParentTx" = none ∧ sMid1.lookupParam "otherParentTx" = some (.vBytes otherParentTx))
    (hOB : sMid1.lookupLocal "otherBalance" = none ∧ sMid1.lookupParam "otherBalance" = some (.vBigint otherBalance))
    (hPre : sMid1.lookupLocal "txPreimage" = none ∧ sMid1.lookupParam "txPreimage" = some (.vBytes pre))
    (hWalkEv : evalSStmts props true codePart sMethods sMid1 ((shippedFtMergeMethod.body.drop 16).take 36) =
      .ok (retW, sAfterWalk)) :
    CompanionParentOutputSpec pre otherParentTx companionVout otherBalance := by
  -- Decompose `walkerStmts` cleanly step by step using `evalSStmts.eq_3`
  simp only [shippedFtMergeMethod, List.drop, List.take] at hWalkEv
  -- 1. inCount := u8At(otherParentTx, 4)
  rw [evalSStmts.eq_3] at hWalkEv
  cases hSt1 : evalSStmt props true codePart sMethods sMid1 _ with
  | error _ => rw [hSt1] at hWalkEv; cases hWalkEv
  | ok p1 =>
      rw [hSt1] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
      unfold evalSStmt at hSt1
      cases hU1 : evalSExpr props true codePart sMethods sMid1 _ with
      | error _ => rw [hU1] at hSt1; cases hSt1
      | ok inCV =>
          rw [hU1] at hSt1; injection hSt1 with hP1
          obtain ⟨hB5, hInCV⟩ := evalSExpr_uAt_ok props true codePart sMethods sMid1 _ _ otherParentTx 4 1 inCV
            (by simp [evalSExpr, hOpt.1, hOpt.2]) rfl hPad hU1
          subst hInCV
          let inCountI := decodeMinimalLE (otherParentTx.extract 4 5 ++ ByteArray.mk #[0x00])
          have hInCNN : 0 ≤ inCountI := decodeMinimalLE_append_zero_nonNeg _
          let s1 := sMid1.setLocal "inCount" (.vBigint inCountI)
          have hP1S : p1.2 = s1 := by rw [← hP1]
          rw [hP1S] at hWalkEv
          -- 2. assert(inCount >= 1)
          rw [evalSStmts.eq_3] at hWalkEv
          have hLkIC1 : s1.lookupLocal "inCount" = some (.vBigint inCountI) := by simp [s1, SASTState.setLocal, SASTState.lookupLocal]
          have hSt2 : evalSStmt props true codePart sMethods s1 (.assert (.binOp ">=" (.var "inCount") (.intLit 1))) =
              if decide (inCountI ≥ 1) then .ok (none, s1) else .error .assertFailed := by
            simp only [evalSStmt, evalSExpr, hLkIC1, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
            cases decide (inCountI ≥ 1) <;> rfl
          rw [hSt2] at hWalkEv
          by_cases hICGe1 : inCountI ≥ 1
          · rw [decide_eq_true hICGe1, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
            -- 3. assert(inCount <= 3)
            rw [evalSStmts.eq_3] at hWalkEv
            have hSt3 : evalSStmt props true codePart sMethods s1 (.assert (.binOp "<=" (.var "inCount") (.intLit 3))) =
                if decide (inCountI ≤ 3) then .ok (none, s1) else .error .assertFailed := by
              simp only [evalSStmt, evalSExpr, hLkIC1, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
              cases decide (inCountI ≤ 3) <;> rfl
            rw [hSt3] at hWalkEv
            by_cases hICLe3 : inCountI ≤ 3
            · rw [decide_eq_true hICLe3, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
              let inCount := inCountI.toNat
              have hInCEq : (inCount : Int) = inCountI := by omega
              -- 4. off := 5
              rw [evalSStmts.eq_3] at hWalkEv
              have hSt4 : evalSStmt props true codePart sMethods s1 (.varDecl "off" (.intLit 5)) =
                  .ok (none, s1.setLocal "off" (.vBigint 5)) := by simp [evalSStmt, evalSExpr, Bind.bind, Except.bind]
              rw [hSt4] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
              let s4 := s1.setLocal "off" (.vBigint 5)
              have hPad4 : s4.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPad
              have hIC4 : s4.lookupLocal "inCount" = some (.vBigint (inCount : Int)) := by
                rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), hInCEq]; exact hLkIC1
              have hOff4 : s4.lookupLocal "off" = some (.vBigint (5 : Nat)) := by simp [s4, SASTState.setLocal, SASTState.lookupLocal]
              have hOpt4 : s4.lookupLocal "otherParentTx" = none ∧ s4.lookupParam "otherParentTx" = some (.vBytes otherParentTx) :=
                ⟨by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOpt.1, hOpt.2⟩
              have hOB4 : s4.lookupLocal "otherBalance" = none := by
                rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOB.1
              have hCV4 : s4.lookupLocal "companionVout" = some (.vBigint (companionVout : Int)) := by
                rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hCV
              have hPre4 : s4.lookupLocal "txPreimage" = none := by
                rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPre.1
              -- 5..7. skipInput 0, skipInput 1, skipInput 2
              rw [evalSStmts.eq_3] at hWalkEv
              cases hSk0 : evalSStmt props true codePart sMethods s4 _ with
              | error _ => rw [hSk0] at hWalkEv; cases hWalkEv
              | ok pSk0 =>
                  rw [hSk0] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                  obtain ⟨off1, hSkip0, hPar0, hPad0, hIC0, hOff0, hCV0, hOpt0, hOB0, hPre0⟩ :=
                    evalSStmt_ftSkipInput_ok props codePart otherParentTx sMethods s4 inCount 0 5 (companionVout : Int) pSk0
                      (by decide) hPad4 hIC4 hOff4 hCV4 hOpt4 hOB4 hPre4 hSk0
                  have hOptP0 : pSk0.2.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                    unfold SASTState.lookupParam; rw [hPar0]; exact hOpt.2
                  rw [evalSStmts.eq_3] at hWalkEv
                  cases hSk1 : evalSStmt props true codePart sMethods pSk0.2 _ with
                  | error _ => rw [hSk1] at hWalkEv; cases hWalkEv
                  | ok pSk1 =>
                      rw [hSk1] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                      obtain ⟨off2, hSkip1, hPar1, hPad1, hIC1, hOff1, hCV1, hOpt1, hOB1, hPre1⟩ :=
                        evalSStmt_ftSkipInput_ok props codePart otherParentTx sMethods pSk0.2 inCount 1 off1 (companionVout : Int) pSk1
                          (by decide) hPad0 hIC0 hOff0 hCV0 ⟨hOpt0, hOptP0⟩ hOB0 hPre0 hSk1
                      have hOptP1 : pSk1.2.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                        unfold SASTState.lookupParam; rw [hPar1]; exact hOptP0
                      rw [evalSStmts.eq_3] at hWalkEv
                      cases hSk2 : evalSStmt props true codePart sMethods pSk1.2 _ with
                      | error _ => rw [hSk2] at hWalkEv; cases hWalkEv
                      | ok pSk2 =>
                          rw [hSk2] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                          obtain ⟨off3, hSkip2, hPar2, hPad2, _, hOff2, hCV2, hOpt2, hOB2, hPre2⟩ :=
                            evalSStmt_ftSkipInput_ok props codePart otherParentTx sMethods pSk1.2 inCount 2 off2 (companionVout : Int) pSk2
                              (by decide) hPad1 hIC1 hOff1 hCV1 ⟨hOpt1, hOptP1⟩ hOB1 hPre1 hSk2
                          have hParAll : pSk2.2.params = sMid1.params := by rw [hPar2, hPar1, hPar0]; rfl
                          have hOptP2 : pSk2.2.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                            unfold SASTState.lookupParam; rw [hParAll]; exact hOpt.2
                          have hOBP2 : pSk2.2.lookupParam "otherBalance" = some (.vBigint otherBalance) := by
                            unfold SASTState.lookupParam; rw [hParAll]; exact hOB.2
                          have hPreP2 : pSk2.2.lookupParam "txPreimage" = some (.vBytes pre) := by
                            unfold SASTState.lookupParam; rw [hParAll]; exact hPre.2
                          -- 8..10. outCountMarker, outCount, outCountSize
                          rw [evalSStmts.eq_3] at hWalkEv
                          cases hSt8 : evalSStmt props true codePart sMethods pSk2.2 _ with
                          | error _ => rw [hSt8] at hWalkEv; cases hWalkEv
                          | ok p8 =>
                              rw [hSt8] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                              unfold evalSStmt at hSt8
                              cases hU8 : evalSExpr props true codePart sMethods pSk2.2 _ with
                              | error _ => rw [hU8] at hSt8; cases hSt8
                              | ok omV =>
                                  rw [hU8] at hSt8; injection hSt8 with hP8
                                  obtain ⟨hBOff3, hOmV⟩ := evalSExpr_uAt_ok props true codePart sMethods pSk2.2 _ _ otherParentTx off3 1 omV
                                    (by simp [evalSExpr, hOpt2, hOptP2]) (by simp [evalSExpr, hOff2]) hPad2 hU8
                                  subst hOmV
                                  let outMarker := decodeMinimalLE (otherParentTx.extract off3 (off3 + 1) ++ ByteArray.mk #[0x00])
                                  let s8 := pSk2.2.setLocal "outCountMarker" (.vBigint outMarker)
                                  have hP8S : p8.2 = s8 := by rw [← hP8]
                                  rw [hP8S] at hWalkEv
                                  rw [evalSStmts.eq_3] at hWalkEv
                                  have hSt9 : evalSStmt props true codePart sMethods s8 (.varDecl "outCount" (.var "outCountMarker")) =
                                      .ok (none, s8.setLocal "outCount" (.vBigint outMarker)) := by
                                    simp [evalSStmt, evalSExpr, s8, SASTState.setLocal, SASTState.lookupLocal, Bind.bind, Except.bind]
                                  rw [hSt9] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                  rw [evalSStmts.eq_3] at hWalkEv
                                  let s10 := (s8.setLocal "outCount" (.vBigint outMarker)).setLocal "outCountSize" (.vBigint 1)
                                  have hSt10 : evalSStmt props true codePart sMethods (s8.setLocal "outCount" (.vBigint outMarker))
                                      (.varDecl "outCountSize" (.intLit 1)) = .ok (none, s10) := by
                                    simp [evalSStmt, evalSExpr, s10, Bind.bind, Except.bind]
                                  rw [hSt10] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                  -- 11..13. 3 mutually exclusive varint branches for `outMarker ∈ {253, 254, 255}`
                                  have hLk10 : s10.lookupLocal "outCountMarker" = some (.vBigint outMarker) ∧
                                      s10.lookupLocal "outCount" = some (.vBigint outMarker) ∧
                                      s10.lookupLocal "outCountSize" = some (.vBigint 1) ∧
                                      s10.lookupLocal "off" = some (.vBigint (off3 : Int)) ∧
                                      s10.lookupLocal "companionVout" = some (.vBigint (companionVout : Int)) ∧
                                      s10.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) ∧
                                      s10.lookupLocal "otherParentTx" = none ∧
                                      s10.lookupLocal "otherBalance" = none ∧
                                      s10.lookupLocal "txPreimage" = none := by
                                    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
                                    · rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                      simp [s8, SASTState.setLocal, SASTState.lookupLocal]
                                    · rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                      simp [SASTState.setLocal, SASTState.lookupLocal]
                                    · simp [s10, SASTState.setLocal, SASTState.lookupLocal]
                                    · rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                          lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOff2
                                    · rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                          lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hCV2
                                    · rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                          lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPad2
                                    · rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                          lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOpt2
                                    · rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                          lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOB2
                                    · rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                          lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPre2
                                  -- Helper for each of the 3 mutually exclusive outCountMarker branches:
                                  have hOutBranch : ∀ (st : SASTState) (mVal : Int) (lenB : Nat) (szVal : Nat) (cmpOp : String) (boundVal : Int)
                                      (curC : Int) (curSz : Nat) (pOut : Option Value × SASTState),
                                      st.params = sMid1.params →
                                      st.lookupLocal "outCountMarker" = some (.vBigint outMarker) →
                                      st.lookupLocal "outCount" = some (.vBigint curC) →
                                      st.lookupLocal "outCountSize" = some (.vBigint (curSz : Int)) →
                                      st.lookupLocal "off" = some (.vBigint (off3 : Int)) →
                                      st.lookupLocal "companionVout" = some (.vBigint (companionVout : Int)) →
                                      st.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) →
                                      st.lookupLocal "otherParentTx" = none →
                                      st.lookupLocal "otherBalance" = none →
                                      st.lookupLocal "txPreimage" = none →
                                      (cmpOp = ">=" ∨ cmpOp = ">") →
                                      evalSStmt props true codePart sMethods st
                                        (.ifStmt (.binOp "===" (.var "outCountMarker") (.intLit mVal))
                                          [ .assign "outCount" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 1), .intLit (lenB : Int)], .var "pad00"]])
                                          , .assert (.binOp cmpOp (.var "outCount") (.intLit boundVal))
                                          , .assign "outCountSize" (.intLit (szVal : Int)) ]
                                          []) = .ok pOut →
                                      ∃ (newC : Int) (newSz : Nat),
                                        (if outMarker = mVal then
                                          off3 + 1 + lenB ≤ otherParentTx.size ∧
                                          newC = decodeMinimalLE (otherParentTx.extract (off3 + 1) (off3 + 1 + lenB) ++ ByteArray.mk #[0x00]) ∧
                                          (if cmpOp = ">=" then newC ≥ boundVal else newC > boundVal) ∧
                                          newSz = szVal
                                        else newC = curC ∧ newSz = curSz) ∧
                                        pOut.2.params = sMid1.params ∧
                                        pOut.2.lookupLocal "outCountMarker" = some (.vBigint outMarker) ∧
                                        pOut.2.lookupLocal "outCount" = some (.vBigint newC) ∧
                                        pOut.2.lookupLocal "outCountSize" = some (.vBigint (newSz : Int)) ∧
                                        pOut.2.lookupLocal "off" = some (.vBigint (off3 : Int)) ∧
                                        pOut.2.lookupLocal "companionVout" = some (.vBigint (companionVout : Int)) ∧
                                        pOut.2.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) ∧
                                        pOut.2.lookupLocal "otherParentTx" = none ∧
                                        pOut.2.lookupLocal "otherBalance" = none ∧
                                        pOut.2.lookupLocal "txPreimage" = none := by
                                    intro st mVal lenB szVal cmpOp boundVal curC curSz pOut
                                      hP hOM hOC hOS hOF hCVs hPd hOT hOBs hPr hCmp hEv
                                    have hC : evalSExpr props true codePart sMethods st (.binOp "===" (.var "outCountMarker") (.intLit mVal)) =
                                        .ok (.vBool (decide (outMarker = mVal))) := by
                                      simp only [evalSExpr, hOM, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                    unfold evalSStmt at hEv; rw [hC] at hEv; dsimp only [Bind.bind, Except.bind] at hEv
                                    by_cases hEqM : outMarker = mVal
                                    · rw [decide_eq_true hEqM] at hEv; dsimp only at hEv
                                      rw [evalSStmts.eq_3] at hEv
                                      cases hA1 : evalSStmt props true codePart sMethods st _ with
                                      | error _ => rw [hA1] at hEv; cases hEv
                                      | ok q1 =>
                                          rw [hA1] at hEv; dsimp only [Bind.bind, Except.bind] at hEv
                                          unfold evalSStmt at hA1
                                          cases hU : evalSExpr props true codePart sMethods st _ with
                                          | error _ => rw [hU] at hA1; cases hA1
                                          | ok cV =>
                                              rw [hU] at hA1; injection hA1 with hQ1
                                              have hEOff : evalSExpr props true codePart sMethods st (.binOp "+" (.var "off") (.intLit 1)) =
                                                  .ok (.vBigint ((off3 + 1 : Nat) : Int)) := by
                                                simp only [evalSExpr, hOF, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                congr 2
                                              have hEBs : evalSExpr props true codePart sMethods st (.var "otherParentTx") = .ok (.vBytes otherParentTx) := by
                                                have hP' : st.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                                                  unfold SASTState.lookupParam; rw [hP]; exact hOpt.2
                                                simp only [evalSExpr, hOT, hP']
                                              obtain ⟨hBd, hCVu⟩ := evalSExpr_uAt_ok props true codePart sMethods st _ _ otherParentTx (off3 + 1) lenB cV hEBs hEOff hPd hU
                                              subst hCVu
                                              let newC := decodeMinimalLE (otherParentTx.extract (off3 + 1) (off3 + 1 + lenB) ++ ByteArray.mk #[0x00])
                                              have hQ1S : q1.2 = st.setLocal "outCount" (.vBigint newC) := by rw [← hQ1]
                                              rw [hQ1S] at hEv
                                              rw [evalSStmts.eq_3] at hEv
                                              have hLkNC : (st.setLocal "outCount" (.vBigint newC)).lookupLocal "outCount" = some (.vBigint newC) := by
                                                simp [SASTState.setLocal, SASTState.lookupLocal]
                                              have hCmpOk : (if cmpOp = ">=" then newC ≥ boundVal else newC > boundVal) ∧
                                                  evalSStmt props true codePart sMethods (st.setLocal "outCount" (.vBigint newC))
                                                    (.assert (.binOp cmpOp (.var "outCount") (.intLit boundVal))) =
                                                    .ok (none, st.setLocal "outCount" (.vBigint newC)) := by
                                                rcases hCmp with rfl | rfl
                                                · have hA2 : evalSStmt props true codePart sMethods (st.setLocal "outCount" (.vBigint newC))
                                                      (.assert (.binOp ">=" (.var "outCount") (.intLit boundVal))) =
                                                      if decide (newC ≥ boundVal) then .ok (none, st.setLocal "outCount" (.vBigint newC)) else .error .assertFailed := by
                                                    simp only [evalSStmt, evalSExpr, hLkNC, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                    cases decide (newC ≥ boundVal) <;> rfl
                                                  rw [hA2] at hEv
                                                  by_cases hG : newC ≥ boundVal
                                                  · exact ⟨by simp [hG], by rw [hA2, decide_eq_true hG]; rfl⟩
                                                  · rw [decide_eq_false hG] at hEv; simp [Bind.bind, Except.bind] at hEv
                                                · have hA2 : evalSStmt props true codePart sMethods (st.setLocal "outCount" (.vBigint newC))
                                                      (.assert (.binOp ">" (.var "outCount") (.intLit boundVal))) =
                                                      if decide (newC > boundVal) then .ok (none, st.setLocal "outCount" (.vBigint newC)) else .error .assertFailed := by
                                                    simp only [evalSStmt, evalSExpr, hLkNC, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                    cases decide (newC > boundVal) <;> rfl
                                                  rw [hA2] at hEv
                                                  by_cases hG : newC > boundVal
                                                  · exact ⟨by simp [hG], by rw [hA2, decide_eq_true hG]; rfl⟩
                                                  · rw [decide_eq_false hG] at hEv; simp [Bind.bind, Except.bind] at hEv
                                              rw [hCmpOk.2] at hEv; dsimp only [Bind.bind, Except.bind] at hEv
                                              rw [evalSStmts.eq_2] at hEv
                                              have hA3 : evalSStmt props true codePart sMethods (st.setLocal "outCount" (.vBigint newC))
                                                  (.assign "outCountSize" (.intLit (szVal : Int))) =
                                                  .ok (none, (st.setLocal "outCount" (.vBigint newC)).setLocal "outCountSize" (.vBigint (szVal : Int))) := by
                                                simp [evalSStmt, evalSExpr, Bind.bind, Except.bind]
                                              rw [hA3] at hEv; dsimp only [Bind.bind, Except.bind] at hEv
                                              injection hEv with hOutEq
                                              have hOS2 : pOut.2 = SASTState.restoreScope ((st.setLocal "outCount" (.vBigint newC)).setLocal "outCountSize" (.vBigint (szVal : Int))) st := by
                                                rw [← hOutEq]
                                              refine ⟨newC, szVal, by rw [if_pos hEqM]; exact ⟨hBd, rfl, hCmpOk.1, rfl⟩,
                                                by rw [hOS2]; exact hP, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
                                              · rw [hOS2, restoreScope_lookupLocal_of_isSome _ st "outCountMarker" (by simp [hOM]),
                                                    lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOM
                                              · rw [hOS2, restoreScope_lookupLocal_of_isSome _ st "outCount" (by simp [hOC]),
                                                    lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hLkNC
                                              · rw [hOS2, restoreScope_lookupLocal_of_isSome _ st "outCountSize" (by simp [hOS])]
                                                simp [SASTState.setLocal, SASTState.lookupLocal]
                                              · rw [hOS2, restoreScope_lookupLocal_of_isSome _ st "off" (by simp [hOF]),
                                                    lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOF
                                              · rw [hOS2, restoreScope_lookupLocal_of_isSome _ st "companionVout" (by simp [hCVs]),
                                                    lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hCVs
                                              · rw [hOS2, restoreScope_lookupLocal_of_isSome _ st "pad00" (by simp [hPd]),
                                                    lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPd
                                              · rw [hOS2]; exact (restoreScope_preserves_local_of_preserved _ st "otherParentTx"
                                                  (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)])).trans hOT
                                              · rw [hOS2]; exact (restoreScope_preserves_local_of_preserved _ st "otherBalance"
                                                  (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)])).trans hOBs
                                              · rw [hOS2]; exact (restoreScope_preserves_local_of_preserved _ st "txPreimage"
                                                  (by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)])).trans hPr
                                    · rw [decide_eq_false hEqM] at hEv; dsimp only at hEv
                                      rw [evalSStmts.eq_1] at hEv; dsimp only [Bind.bind, Except.bind] at hEv
                                      injection hEv with hOutEq
                                      have hOS2 : pOut.2 = SASTState.restoreScope st st := by rw [← hOutEq]
                                      refine ⟨curC, curSz, by rw [if_neg hEqM]; exact ⟨rfl, rfl⟩,
                                        by rw [hOS2]; exact hP, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
                                      · rw [hOS2, restoreScope_preserves_local_of_preserved st st _ rfl]; exact hOM
                                      · rw [hOS2, restoreScope_preserves_local_of_preserved st st _ rfl]; exact hOC
                                      · rw [hOS2, restoreScope_preserves_local_of_preserved st st _ rfl]; exact hOS
                                      · rw [hOS2, restoreScope_preserves_local_of_preserved st st _ rfl]; exact hOF
                                      · rw [hOS2, restoreScope_preserves_local_of_preserved st st _ rfl]; exact hCVs
                                      · rw [hOS2, restoreScope_preserves_local_of_preserved st st _ rfl]; exact hPd
                                      · rw [hOS2, restoreScope_preserves_local_of_preserved st st _ rfl]; exact hOT
                                      · rw [hOS2, restoreScope_preserves_local_of_preserved st st _ rfl]; exact hOBs
                                      · rw [hOS2, restoreScope_preserves_local_of_preserved st st _ rfl]; exact hPr
                                  -- Apply `hOutBranch` to 253, 254, 255
                                  rw [evalSStmts.eq_3] at hWalkEv
                                  cases hOB1 : evalSStmt props true codePart sMethods s10 _ with
                                  | error _ => rw [hOB1] at hWalkEv; cases hWalkEv
                                  | ok pOB1 =>
                                      rw [hOB1] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                      obtain ⟨c1, sz1, hBr1, hP11, hOM1, hOC1, hOS1, hOF1, hCVb1, hPd1, hOT1, hOBs1, hPr1⟩ :=
                                        hOutBranch s10 253 2 3 ">=" 253 outMarker 1 pOB1 hParAll
                                          hLk10.1 hLk10.2.1 hLk10.2.2.1 hLk10.2.2.2.1 hLk10.2.2.2.2.1 hLk10.2.2.2.2.2.1
                                          hLk10.2.2.2.2.2.2.1 hLk10.2.2.2.2.2.2.2.1 hLk10.2.2.2.2.2.2.2.2 (Or.inl rfl) hOB1
                                      rw [evalSStmts.eq_3] at hWalkEv
                                      cases hOB2 : evalSStmt props true codePart sMethods pOB1.2 _ with
                                      | error _ => rw [hOB2] at hWalkEv; cases hWalkEv
                                      | ok pOB2 =>
                                          rw [hOB2] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                          obtain ⟨c2, sz2, hBr2, hP12, hOM2, hOC2, hOS2, hOF2, hCVb2, hPd2, hOT2, hOBs2, hPr2⟩ :=
                                            hOutBranch pOB1.2 254 4 5 ">" 65535 c1 sz1 pOB2 hP11
                                              hOM1 hOC1 hOS1 hOF1 hCVb1 hPd1 hOT1 hOBs1 hPr1 (Or.inr rfl) hOB2
                                          rw [evalSStmts.eq_3] at hWalkEv
                                          cases hOB3 : evalSStmt props true codePart sMethods pOB2.2 _ with
                                          | error _ => rw [hOB3] at hWalkEv; cases hWalkEv
                                          | ok pOB3 =>
                                              rw [hOB3] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                              obtain ⟨outCount, outCountSize, hBr3, hP13, _, hOC3, hOS3, hOF3, hCVb3, hPd3, hOT3, hOBs3, hPr3⟩ :=
                                                hOutBranch pOB2.2 255 8 9 ">" 4294967295 c2 sz2 pOB3 hP12
                                                  hOM2 hOC2 hOS2 hOF2 hCVb2 hPd2 hOT2 hOBs2 hPr2 (Or.inr rfl) hOB3
                                              -- 14. assert(outCount > companionVout)
                                              rw [evalSStmts.eq_3] at hWalkEv
                                              have hSt14 : evalSStmt props true codePart sMethods pOB3.2 (.assert (.binOp ">" (.var "outCount") (.var "companionVout"))) =
                                                  if decide (outCount > (companionVout : Int)) then .ok (none, pOB3.2) else .error .assertFailed := by
                                                simp only [evalSStmt, evalSExpr, hOC3, hCVb3, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                cases decide (outCount > (companionVout : Int)) <;> rfl
                                              rw [hSt14] at hWalkEv
                                              by_cases hOCGe1 : outCount > (companionVout : Int)
                                              · rw [decide_eq_true hOCGe1, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                -- 15. off := off + outCountSize
                                                rw [evalSStmts.eq_3] at hWalkEv
                                                let offOut0 := off3 + outCountSize
                                                have hSt15 : evalSStmt props true codePart sMethods pOB3.2 (.assign "off" (.binOp "+" (.var "off") (.var "outCountSize"))) =
                                                    .ok (none, pOB3.2.setLocal "off" (.vBigint (offOut0 : Int))) := by
                                                  simp only [evalSStmt, evalSExpr, hOF3, hOS3, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                  congr 3
                                                rw [hSt15] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                let s15a := pOB3.2.setLocal "off" (.vBigint (offOut0 : Int))
                                                have hPd15a : s15a.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                  rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPd3
                                                have hOT15a : s15a.lookupLocal "otherParentTx" = none := by
                                                  rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOT3
                                                have hOB15a : s15a.lookupLocal "otherBalance" = none := by
                                                  rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOBs3
                                                have hPr15a : s15a.lookupLocal "txPreimage" = none := by
                                                  rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPr3
                                                have hCV15a : s15a.lookupLocal "companionVout" = some (.vBigint (companionVout : Int)) := by
                                                  rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hCVb3
                                                have hOF15a : s15a.lookupLocal "off" = some (.vBigint (offOut0 : Int)) := by
                                                  simp [s15a, SASTState.setLocal, SASTState.lookupLocal]
                                                have hOptP15a : s15a.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                                                  unfold SASTState.lookupParam; change (pOB3.2.params.find? _).map _ = _; rw [hP13]; exact hOpt.2
                                                -- 15b. if (companionVout === 1) skip output 0
                                                rw [evalSStmts.eq_3] at hWalkEv
                                                have hSkOut0Ex : ∃ pSkO0, evalSStmt props true codePart sMethods s15a
                                                    (.ifStmt (.binOp "===" (.var "companionVout") (.intLit 1))
                                                      [ .varDecl "recipientMarker" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 8), .intLit 1], .var "pad00"]])
                                                      , .assert (.binOp "===" (.var "recipientMarker") (.intLit 253))
                                                      , .varDecl "recipientLen" (.call "bin2num" [.call "cat" [.call "substr" [.var "otherParentTx", .binOp "+" (.var "off") (.intLit 9), .intLit 2], .var "pad00"]])
                                                      , .assign "off" (.binOp "+" (.binOp "+" (.var "off") (.intLit 11)) (.var "recipientLen")) ] []) = .ok pSkO0 := by
                                                  cases h : evalSStmt props true codePart sMethods s15a _ with
                                                  | error _ => rw [h] at hWalkEv; cases hWalkEv
                                                  | ok p => exact ⟨p, rfl⟩
                                                obtain ⟨pSkO0, hSkOut0⟩ := hSkOut0Ex
                                                rw [hSkOut0] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                obtain ⟨offOut, hOffTgt, hP15', hPd15, hOF15, hOT15, hOB15, hPr15⟩ :=
                                                  evalSStmt_ftSkipOutput0_ok props codePart otherParentTx sMethods s15a companionVout offOut0 pSkO0
                                                    hPd15a hOF15a hCV15a ⟨hOT15a, hOptP15a⟩ hOB15a hPr15a hSkOut0
                                                let s15 := pSkO0.2
                                                have hP15 : s15.params = sMid1.params := by rw [hP15']; exact hP13
                                                -- 16. marker := u8At(otherParentTx, off + 8)
                                                rw [evalSStmts.eq_3] at hWalkEv
                                                cases hSt16 : evalSStmt props true codePart sMethods s15 _ with
                                                | error _ => rw [hSt16] at hWalkEv; cases hWalkEv
                                                | ok p16 =>
                                                    rw [hSt16] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                    unfold evalSStmt at hSt16
                                                    cases hU16 : evalSExpr props true codePart sMethods s15 _ with
                                                    | error _ => rw [hU16] at hSt16; cases hSt16
                                                    | ok mkV =>
                                                        rw [hU16] at hSt16; injection hSt16 with hP16
                                                        have hEOff16 : evalSExpr props true codePart sMethods s15 (.binOp "+" (.var "off") (.intLit 8)) =
                                                            .ok (.vBigint ((offOut + 8 : Nat) : Int)) := by
                                                          simp only [evalSExpr, s15, hOF15, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                          congr 2
                                                        have hEBs15 : evalSExpr props true codePart sMethods s15 (.var "otherParentTx") = .ok (.vBytes otherParentTx) := by
                                                          have hP' : s15.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                                                            unfold SASTState.lookupParam; rw [hP15]; exact hOpt.2
                                                          simp only [evalSExpr, s15, hOT15, hP']
                                                        obtain ⟨hBMk, hMkV⟩ := evalSExpr_uAt_ok props true codePart sMethods s15 _ _ otherParentTx (offOut + 8) 1 mkV hEBs15 hEOff16 hPd15 hU16
                                                        subst hMkV
                                                        let mkI := decodeMinimalLE (otherParentTx.extract (offOut + 8) (offOut + 8 + 1) ++ ByteArray.mk #[0x00])
                                                        let s16 := s15.setLocal "marker" (.vBigint mkI)
                                                        have hP16S : p16.2 = s16 := by rw [← hP16]
                                                        rw [hP16S] at hWalkEv
                                                        -- 17. assert(marker === 253)
                                                        rw [evalSStmts.eq_3] at hWalkEv
                                                        have hLkMk : s16.lookupLocal "marker" = some (.vBigint mkI) := by simp [s16, SASTState.setLocal, SASTState.lookupLocal]
                                                        have hSt17 : evalSStmt props true codePart sMethods s16 (.assert (.binOp "===" (.var "marker") (.intLit 253))) =
                                                            if decide (mkI = 253) then .ok (none, s16) else .error .assertFailed := by
                                                          simp only [evalSStmt, evalSExpr, hLkMk, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                          cases decide (mkI = 253) <;> rfl
                                                        rw [hSt17] at hWalkEv
                                                        by_cases hMk253 : mkI = 253
                                                        · rw [decide_eq_true hMk253, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                          -- 18. scriptLen := u16At(otherParentTx, off + 9)
                                                          rw [evalSStmts.eq_3] at hWalkEv
                                                          cases hSt18 : evalSStmt props true codePart sMethods s16 _ with
                                                          | error _ => rw [hSt18] at hWalkEv; cases hWalkEv
                                                          | ok p18 =>
                                                              rw [hSt18] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                              unfold evalSStmt at hSt18
                                                              cases hU18 : evalSExpr props true codePart sMethods s16 _ with
                                                              | error _ => rw [hU18] at hSt18; cases hSt18
                                                              | ok slV =>
                                                                  rw [hU18] at hSt18; injection hSt18 with hP18
                                                                  have hOF16 : s16.lookupLocal "off" = some (.vBigint (offOut : Int)) := by
                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOF15
                                                                  have hPd16 : s16.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPd15
                                                                  have hOT16 : s16.lookupLocal "otherParentTx" = none := by
                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOT15
                                                                  have hEOff18 : evalSExpr props true codePart sMethods s16 (.binOp "+" (.var "off") (.intLit 9)) =
                                                                      .ok (.vBigint ((offOut + 9 : Nat) : Int)) := by
                                                                    simp only [evalSExpr, hOF16, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                    congr 2
                                                                  have hEBs16 : evalSExpr props true codePart sMethods s16 (.var "otherParentTx") = .ok (.vBytes otherParentTx) := by
                                                                    have hP' : s16.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                                                                      unfold SASTState.lookupParam; change (s15.params.find? _).map _ = _; rw [hP15]; exact hOpt.2
                                                                    simp only [evalSExpr, hOT16, hP']
                                                                  obtain ⟨hBSl, hSlV⟩ := evalSExpr_uAt_ok props true codePart sMethods s16 _ _ otherParentTx (offOut + 9) 2 slV hEBs16 hEOff18 hPd16 hU18
                                                                  subst hSlV
                                                                  let scriptLenI := decodeMinimalLE (otherParentTx.extract (offOut + 9) (offOut + 9 + 2) ++ ByteArray.mk #[0x00])
                                                                  have hSlNN : 0 ≤ scriptLenI := decodeMinimalLE_append_zero_nonNeg _
                                                                  let scriptLen := scriptLenI.toNat
                                                                  have hSlEq : (scriptLen : Int) = scriptLenI := by omega
                                                                  let s18 := s16.setLocal "scriptLen" (.vBigint scriptLenI)
                                                                  have hP18S : p18.2 = s18 := by rw [← hP18]
                                                                  rw [hP18S] at hWalkEv
                                                                  -- 19. scriptStart := off + 11
                                                                  rw [evalSStmts.eq_3] at hWalkEv
                                                                  let scriptStart := offOut + 11
                                                                  have hOF18 : s18.lookupLocal "off" = some (.vBigint (offOut : Int)) := by
                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOF16
                                                                  have hSt19 : evalSStmt props true codePart sMethods s18 (.varDecl "scriptStart" (.binOp "+" (.var "off") (.intLit 11))) =
                                                                      .ok (none, s18.setLocal "scriptStart" (.vBigint (scriptStart : Int))) := by
                                                                    simp only [evalSStmt, evalSExpr, hOF18, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                    congr 3
                                                                  rw [hSt19] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                  let s19 := s18.setLocal "scriptStart" (.vBigint (scriptStart : Int))
                                                                  have hSL19 : s19.lookupLocal "scriptLen" = some (.vBigint (scriptLen : Int)) := by
                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), hSlEq]; simp [s18, SASTState.setLocal, SASTState.lookupLocal]
                                                                  have hSS19 : s19.lookupLocal "scriptStart" = some (.vBigint (scriptStart : Int)) := by
                                                                    simp [s19, SASTState.setLocal, SASTState.lookupLocal]
                                                                  have hOT19 : s19.lookupLocal "otherParentTx" = none := by
                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOT16
                                                                  have hPd19 : s19.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPd16
                                                                  have hOB19 : s19.lookupLocal "otherBalance" = none := by
                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                                        lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOB15
                                                                  have hPr19 : s19.lookupLocal "txPreimage" = none := by
                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                                        lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPr15
                                                                  have hOptP19 : s19.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                                                                    unfold SASTState.lookupParam; change (s15.params.find? _).map _ = _; rw [hP15]; exact hOpt.2
                                                                  -- 20. assert(len(otherParentTx) >= scriptStart + scriptLen)
                                                                  rw [evalSStmts.eq_3] at hWalkEv
                                                                  have hSt20 : evalSStmt props true codePart sMethods s19
                                                                      (.assert (.binOp ">=" (.call "len" [.var "otherParentTx"]) (.binOp "+" (.var "scriptStart") (.var "scriptLen")))) =
                                                                      if decide ((otherParentTx.size : Int) ≥ (scriptStart : Int) + (scriptLen : Int)) then .ok (none, s19) else .error .assertFailed := by
                                                                    simp only [evalSStmt, evalSExpr, evalSExprs, hOT19, hOptP19, hSS19, hSL19,
                                                                      callBuiltin_len, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                    cases decide ((otherParentTx.size : Int) ≥ (scriptStart : Int) + (scriptLen : Int)) <;> rfl
                                                                  rw [hSt20] at hWalkEv
                                                                  by_cases hLenGe : (otherParentTx.size : Int) ≥ (scriptStart : Int) + (scriptLen : Int)
                                                                  · rw [decide_eq_true hLenGe, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                    -- 21. companionScript := substr(otherParentTx, scriptStart, scriptLen)
                                                                    rw [evalSStmts.eq_3] at hWalkEv
                                                                    let compScr := otherParentTx.extract scriptStart (scriptStart + scriptLen)
                                                                    have hCSBound : scriptStart + scriptLen ≤ otherParentTx.size := by omega
                                                                    have hCSSz : compScr.size = scriptLen := by
                                                                      simp only [compScr, ByteArray.size_extract]; omega
                                                                    have hSt21 : evalSStmt props true codePart sMethods s19
                                                                        (.varDecl "companionScript" (.call "substr" [.var "otherParentTx", .var "scriptStart", .var "scriptLen"])) =
                                                                        .ok (none, s19.setLocal "companionScript" (.vBytes compScr)) := by
                                                                      simp only [evalSStmt, evalSExpr, evalSExprs, hOT19, hOptP19, hSS19, hSL19,
                                                                        callBuiltin_substr codePart otherParentTx scriptStart scriptLen hCSBound,
                                                                        Bind.bind, Except.bind]
                                                                      rfl
                                                                    rw [hSt21] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                    let s21 := s19.setLocal "companionScript" (.vBytes compScr)
                                                                    have hSL21 : s21.lookupLocal "scriptLen" = some (.vBigint (scriptLen : Int)) := by
                                                                      rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hSL19
                                                                    -- 22. assert(scriptLen > 49)
                                                                    rw [evalSStmts.eq_3] at hWalkEv
                                                                    have hSt22 : evalSStmt props true codePart sMethods s21 (.assert (.binOp ">" (.var "scriptLen") (.intLit 49))) =
                                                                        if decide ((scriptLen : Int) > 49) then .ok (none, s21) else .error .assertFailed := by
                                                                      simp only [evalSStmt, evalSExpr, hSL21, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                      cases decide ((scriptLen : Int) > 49) <;> rfl
                                                                    rw [hSt22] at hWalkEv
                                                                    by_cases hSlGt49 : (scriptLen : Int) > 49
                                                                    · rw [decide_eq_true hSlGt49, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                      -- 22b. prologue := u16At(companionScript, 0); assert(prologue === 43873)
                                                                      rw [evalSStmts.eq_3] at hWalkEv
                                                                      have hCS21 : s21.lookupLocal "companionScript" = some (.vBytes compScr) := by
                                                                        simp [s21, SASTState.setLocal, SASTState.lookupLocal]
                                                                      have hPd21 : s21.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                                        rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPd19
                                                                      let prologueI := decodeMinimalLE (compScr.extract 0 2 ++ ByteArray.mk #[0x00])
                                                                      have hSt22b : evalSStmt props true codePart sMethods s21
                                                                          (.varDecl "prologue" (.call "bin2num" [.call "cat" [.call "substr" [.var "companionScript", .intLit 0, .intLit 2], .var "pad00"]])) =
                                                                          .ok (none, s21.setLocal "prologue" (.vBigint prologueI)) := by
                                                                        simp only [evalSStmt, evalSExpr, evalSExprs, hCS21, hPd21, Bind.bind, Except.bind]
                                                                        have hLit0 : (0 : Int) = ((0 : Nat) : Int) := rfl
                                                                        have hLit2 : (2 : Int) = ((2 : Nat) : Int) := rfl
                                                                        rw [hLit0, hLit2, callBuiltin_substr codePart compScr 0 2 (by omega)]
                                                                        dsimp only; rw [callBuiltin_cat_s]; dsimp only; rw [callBuiltin_bin2num]
                                                                      rw [hSt22b] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                      let s22 := s21.setLocal "prologue" (.vBigint prologueI)
                                                                      rw [evalSStmts.eq_3] at hWalkEv
                                                                      have hLkPr22 : s22.lookupLocal "prologue" = some (.vBigint prologueI) := by
                                                                        simp [s22, SASTState.setLocal, SASTState.lookupLocal]
                                                                      have hSt22c : evalSStmt props true codePart sMethods s22
                                                                          (.assert (.binOp "===" (.var "prologue") (.intLit 43873))) =
                                                                          if decide (prologueI = 43873) then .ok (none, s22) else .error .assertFailed := by
                                                                        simp only [evalSStmt, evalSExpr, hLkPr22, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                        cases decide (prologueI = 43873) <;> rfl
                                                                      rw [hSt22c] at hWalkEv
                                                                      have hProlEq : prologueI = 43873 := by
                                                                        by_cases h : prologueI = 43873
                                                                        · exact h
                                                                        · rw [decide_eq_false h] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
                                                                      rw [decide_eq_true hProlEq, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                      -- 23. sc := extractScriptCode(txPreimage)
                                                                      rw [evalSStmts.eq_3] at hWalkEv
                                                                      let sc := pre.extract 104 (pre.size - 52)
                                                                      have hPr22 : s22.lookupLocal "txPreimage" = none := by
                                                                        rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPr19
                                                                      have hPrP22 : s22.lookupParam "txPreimage" = some (.vBytes pre) := by
                                                                        unfold SASTState.lookupParam; change (s15.params.find? _).map _ = _; rw [hP15]; exact hPre.2
                                                                      have hSt23 : evalSStmt props true codePart sMethods s22 (.varDecl "sc" (.call "extractScriptCode" [.var "txPreimage"])) =
                                                                          .ok (none, s22.setLocal "sc" (.vBytes sc)) := by
                                                                        simp only [evalSStmt, evalSExpr, evalSExprs, hPr22, hPrP22,
                                                                          callBuiltin_extractScriptCode_s codePart pre hPreSz,
                                                                          Bind.bind, Except.bind]
                                                                        rfl
                                                                      rw [hSt23] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                      let s23 := s22.setLocal "sc" (.vBytes sc)
                                                                      have hPd23 : s23.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                                        rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPd21
                                                                      -- 24. scMarker := u8At(sc, 0)
                                                                      rw [evalSStmts.eq_3] at hWalkEv
                                                                      cases hSt24 : evalSStmt props true codePart sMethods s23 _ with
                                                                      | error _ => rw [hSt24] at hWalkEv; cases hWalkEv
                                                                      | ok p24 =>
                                                                          rw [hSt24] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                          unfold evalSStmt at hSt24
                                                                          cases hU24 : evalSExpr props true codePart sMethods s23 _ with
                                                                          | error _ => rw [hU24] at hSt24; cases hSt24
                                                                          | ok scMkV =>
                                                                              rw [hU24] at hSt24; injection hSt24 with hP24
                                                                              obtain ⟨_, hScMkV⟩ := evalSExpr_uAt_ok props true codePart sMethods s23 _ _ sc 0 1 scMkV
                                                                                (by simp [evalSExpr, s23, SASTState.setLocal, SASTState.lookupLocal]) rfl hPd23 hU24
                                                                              subst hScMkV
                                                                              let scMk := decodeMinimalLE (sc.extract 0 1 ++ ByteArray.mk #[0x00])
                                                                              let s24 := s23.setLocal "scMarker" (.vBigint scMk)
                                                                              have hP24S : p24.2 = s24 := by rw [← hP24]
                                                                              rw [hP24S] at hWalkEv
                                                                              -- 25. assert(scMarker === 253)
                                                                              rw [evalSStmts.eq_3] at hWalkEv
                                                                              have hLkScMk : s24.lookupLocal "scMarker" = some (.vBigint scMk) := by simp [s24, SASTState.setLocal, SASTState.lookupLocal]
                                                                              have hSt25 : evalSStmt props true codePart sMethods s24 (.assert (.binOp "===" (.var "scMarker") (.intLit 253))) =
                                                                                  if decide (scMk = 253) then .ok (none, s24) else .error .assertFailed := by
                                                                                simp only [evalSStmt, evalSExpr, hLkScMk, evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                cases decide (scMk = 253) <;> rfl
                                                                              rw [hSt25] at hWalkEv
                                                                              by_cases hSc253 : scMk = 253
                                                                              · rw [decide_eq_true hSc253, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                                -- 26. myBody := substr(sc, 3, len(sc) - 3)
                                                                                rw [evalSStmts.eq_3] at hWalkEv
                                                                                cases hSt26 : evalSStmt props true codePart sMethods s24 _ with
                                                                                | error _ => rw [hSt26] at hWalkEv; cases hWalkEv
                                                                                | ok p26 =>
                                                                                    rw [hSt26] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                                    have hLkSc24 : s24.lookupLocal "sc" = some (.vBytes sc) := by
                                                                                      rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; simp [s23, SASTState.setLocal, SASTState.lookupLocal]
                                                                                    unfold evalSStmt at hSt26
                                                                                    simp only [evalSExpr, evalSExprs, hLkSc24, callBuiltin_len, evalBinOp,
                                                                                      Bind.bind, Except.bind, Pure.pure, Except.pure] at hSt26
                                                                                    cases hSub26 : callBuiltinStateful? codePart "substr" [.vBytes sc, .vBigint 3, .vBigint ((sc.size : Int) - 3)] s24.txCtx (props.any (fun p => !p.readonly)) with
                                                                                    | error _ => rw [hSub26] at hSt26; cases hSt26
                                                                                    | ok opt26 =>
                                                                                        rw [hSub26] at hSt26; dsimp only at hSt26
                                                                                        cases opt26 with
                                                                                        | none => cases hSt26
                                                                                        | some mbV =>
                                                                                            obtain ⟨_, hScGe3, _, hMbV⟩ := callBuiltin_substr_ok_s codePart sc 3 ((sc.size : Int) - 3) s24.txCtx mbV hSub26
                                                                                            subst hMbV; injection hSt26 with hP26
                                                                                            have hMbEnd : (3 : Int).toNat + ((sc.size : Int) - 3).toNat = sc.size := by omega
                                                                                            let myBody := sc.extract 3 sc.size
                                                                                            have hMbEq : sc.extract (3 : Int).toNat ((3 : Int).toNat + ((sc.size : Int) - 3).toNat) = myBody := by
                                                                                              simp only [myBody, hMbEnd]; rfl
                                                                                            let s26 := s24.setLocal "myBody" (.vBytes myBody)
                                                                                            have hP26S : p26.2 = s26 := by rw [← hP26, hMbEq]
                                                                                            rw [hP26S] at hWalkEv
                                                                                            -- 27. companionBody := substr(companionScript, 2, scriptLen - 2)
                                                                                            rw [evalSStmts.eq_3] at hWalkEv
                                                                                            have hCS26 : s26.lookupLocal "companionScript" = some (.vBytes compScr) := by
                                                                                              rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                                                                  lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hCS21
                                                                                            have hSL26 : s26.lookupLocal "scriptLen" = some (.vBigint (scriptLen : Int)) := by
                                                                                              rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                                                                  lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hSL21
                                                                                            let compBody := compScr.extract 2 compScr.size
                                                                                            have hSt27 : evalSStmt props true codePart sMethods s26
                                                                                                (.varDecl "companionBody" (.call "substr" [.var "companionScript", .intLit 2, .binOp "-" (.var "scriptLen") (.intLit 2)])) =
                                                                                                .ok (none, s26.setLocal "companionBody" (.vBytes compBody)) := by
                                                                                              simp only [evalSStmt, evalSExpr, evalSExprs, hCS26, hSL26, evalBinOp,
                                                                                                Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                              have hSubC : ((scriptLen : Int) - 2) = ((scriptLen - 2 : Nat) : Int) := by omega
                                                                                              have hLit2 : (2 : Int) = ((2 : Nat) : Int) := rfl
                                                                                              rw [hSubC, hLit2, callBuiltin_substr codePart compScr 2 (scriptLen - 2) (by omega)]
                                                                                              have hEndC : 2 + (scriptLen - 2) = compScr.size := by omega
                                                                                              rw [hEndC]
                                                                                            rw [hSt27] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                                            let s27 := s26.setLocal "companionBody" (.vBytes compBody)
                                                                                            have hMB27 : s27.lookupLocal "myBody" = some (.vBytes myBody) := by
                                                                                              rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; simp [s26, SASTState.setLocal, SASTState.lookupLocal]
                                                                                            have hCB27 : s27.lookupLocal "companionBody" = some (.vBytes compBody) := by
                                                                                              simp [s27, SASTState.setLocal, SASTState.lookupLocal]
                                                                                            -- 28. assert(len(myBody) === len(companionBody))
                                                                                            rw [evalSStmts.eq_3] at hWalkEv
                                                                                            have hSt28 : evalSStmt props true codePart sMethods s27
                                                                                                (.assert (.binOp "===" (.call "len" [.var "myBody"]) (.call "len" [.var "companionBody"]))) =
                                                                                                if decide ((myBody.size : Int) = (compBody.size : Int)) then .ok (none, s27) else .error .assertFailed := by
                                                                                              simp only [evalSStmt, evalSExpr, evalSExprs, hMB27, hCB27, callBuiltin_len,
                                                                                                evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                              cases decide ((myBody.size : Int) = (compBody.size : Int)) <;> rfl
                                                                                            rw [hSt28] at hWalkEv
                                                                                            by_cases hBodyLenEq : (myBody.size : Int) = (compBody.size : Int)
                                                                                            · rw [decide_eq_true hBodyLenEq, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                                              -- 29. assert(len(myBody) > 49)
                                                                                              rw [evalSStmts.eq_3] at hWalkEv
                                                                                              have hSt29 : evalSStmt props true codePart sMethods s27
                                                                                                  (.assert (.binOp ">" (.call "len" [.var "myBody"]) (.intLit 49))) =
                                                                                                  if decide ((myBody.size : Int) > 49) then .ok (none, s27) else .error .assertFailed := by
                                                                                                simp only [evalSStmt, evalSExpr, evalSExprs, hMB27, callBuiltin_len,
                                                                                                  evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                                cases decide ((myBody.size : Int) > 49) <;> rfl
                                                                                              rw [hSt29] at hWalkEv
                                                                                              by_cases hMbGt49 : (myBody.size : Int) > 49
                                                                                              · rw [decide_eq_true hMbGt49, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                                                have hMbNatGt49 : myBody.size > 49 := by omega
                                                                                                have hCbNatEq : myBody.size = compBody.size := by omega
                                                                                                -- 30. assert(substr(myBody, 0, len(myBody)-49) === substr(companionBody, 0, len(companionBody)-49))
                                                                                                rw [evalSStmts.eq_3] at hWalkEv
                                                                                                have hSt30 : evalSStmt props true codePart sMethods s27
                                                                                                    (.assert (.binOp "==="
                                                                                                      (.call "substr" [.var "myBody", .intLit 0, .binOp "-" (.call "len" [.var "myBody"]) (.intLit 49)])
                                                                                                      (.call "substr" [.var "companionBody", .intLit 0, .binOp "-" (.call "len" [.var "companionBody"]) (.intLit 49)])
                                                                                                      (some "bytes"))) =
                                                                                                    if decide ((myBody.extract 0 (myBody.size - 49)).toList = (compBody.extract 0 (compBody.size - 49)).toList) then
                                                                                                      .ok (none, s27) else .error .assertFailed := by
                                                                                                  simp only [evalSStmt, evalSExpr, evalSExprs, hMB27, hCB27, callBuiltin_len,
                                                                                                    evalBinOp, Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                                  have hMSub : ((myBody.size : Int) - 49) = ((myBody.size - 49 : Nat) : Int) := by omega
                                                                                                  have hCSub : ((compBody.size : Int) - 49) = ((compBody.size - 49 : Nat) : Int) := by omega
                                                                                                  have hLit0 : (0 : Int) = ((0 : Nat) : Int) := rfl
                                                                                                  rw [hMSub, hCSub, hLit0,
                                                                                                      callBuiltin_substr codePart myBody 0 (myBody.size - 49) (by omega),
                                                                                                      callBuiltin_substr codePart compBody 0 (compBody.size - 49) (by omega)]
                                                                                                  simp only [Nat.zero_add, Value.asBytes?]
                                                                                                  cases decide ((myBody.extract 0 (myBody.size - 49)).toList = (compBody.extract 0 (compBody.size - 49)).toList) <;> rfl
                                                                                                rw [hSt30] at hWalkEv
                                                                                                by_cases hPfxMatch : (myBody.extract 0 (myBody.size - 49)).toList = (compBody.extract 0 (compBody.size - 49)).toList
                                                                                                · rw [decide_eq_true hPfxMatch, if_pos rfl] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                                                  -- 31..33. otherPrimary, otherMerge, assert(otherPrimary + otherMerge === otherBalance)
                                                                                                  have hCS27 : s27.lookupLocal "companionScript" = some (.vBytes compScr) := by
                                                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hCS26
                                                                                                  have hSL27 : s27.lookupLocal "scriptLen" = some (.vBigint (scriptLen : Int)) := by
                                                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hSL26
                                                                                                  have hPd27 : s27.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                                                                        lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPd23
                                                                                                  have hOB27 : s27.lookupLocal "otherBalance" = none := by
                                                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                                                                        lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                                                                        lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOB19
                                                                                                  have hOBP27 : s27.lookupParam "otherBalance" = some (.vBigint otherBalance) := by
                                                                                                    unfold SASTState.lookupParam; change (s15.params.find? _).map _ = _; rw [hP15]; exact hOB.2
                                                                                                  rw [evalSStmts.eq_3] at hWalkEv
                                                                                                  let otherPrimary := decodeMinimalLE (compScr.extract (compScr.size - 16) (compScr.size - 8) ++ ByteArray.mk #[0x00])
                                                                                                  have hSt31 : evalSStmt props true codePart sMethods s27
                                                                                                      (.varDecl "otherPrimary" (.call "bin2num" [.call "cat" [.call "substr" [.var "companionScript", .binOp "-" (.var "scriptLen") (.intLit 16), .intLit 8], .var "pad00"]])) =
                                                                                                      .ok (none, s27.setLocal "otherPrimary" (.vBigint otherPrimary)) := by
                                                                                                    simp only [evalSStmt, evalSExpr, evalSExprs, hCS27, hSL27, hPd27, evalBinOp,
                                                                                                      Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                                    have hSub16 : ((scriptLen : Int) - 16) = ((compScr.size - 16 : Nat) : Int) := by omega
                                                                                                    have hLit8 : (8 : Int) = ((8 : Nat) : Int) := rfl
                                                                                                    rw [hSub16, hLit8, callBuiltin_substr codePart compScr (compScr.size - 16) 8 (by omega)]
                                                                                                    dsimp only; rw [callBuiltin_cat_s]; dsimp only; rw [callBuiltin_bin2num]
                                                                                                    have hEnd8 : compScr.size - 16 + 8 = compScr.size - 8 := by omega
                                                                                                    rw [hEnd8]
                                                                                                  rw [hSt31] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                                                  let s31 := s27.setLocal "otherPrimary" (.vBigint otherPrimary)
                                                                                                  have hCS31 : s31.lookupLocal "companionScript" = some (.vBytes compScr) := by
                                                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hCS27
                                                                                                  have hSL31 : s31.lookupLocal "scriptLen" = some (.vBigint (scriptLen : Int)) := by
                                                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hSL27
                                                                                                  have hPd31 : s31.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hPd27
                                                                                                  rw [evalSStmts.eq_3] at hWalkEv
                                                                                                  let otherMerge := decodeMinimalLE (compScr.extract (compScr.size - 8) compScr.size ++ ByteArray.mk #[0x00])
                                                                                                  have hSt32 : evalSStmt props true codePart sMethods s31
                                                                                                      (.varDecl "otherMerge" (.call "bin2num" [.call "cat" [.call "substr" [.var "companionScript", .binOp "-" (.var "scriptLen") (.intLit 8), .intLit 8], .var "pad00"]])) =
                                                                                                      .ok (none, s31.setLocal "otherMerge" (.vBigint otherMerge)) := by
                                                                                                    simp only [evalSStmt, evalSExpr, evalSExprs, hCS31, hSL31, hPd31, evalBinOp,
                                                                                                      Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                                    have hSub8 : ((scriptLen : Int) - 8) = ((compScr.size - 8 : Nat) : Int) := by omega
                                                                                                    have hLit8 : (8 : Int) = ((8 : Nat) : Int) := rfl
                                                                                                    rw [hSub8, hLit8, callBuiltin_substr codePart compScr (compScr.size - 8) 8 (by omega)]
                                                                                                    dsimp only; rw [callBuiltin_cat_s]; dsimp only; rw [callBuiltin_bin2num]
                                                                                                    have hEnd0 : compScr.size - 8 + 8 = compScr.size := by omega
                                                                                                    rw [hEnd0]
                                                                                                  rw [hSt32] at hWalkEv; dsimp only [Bind.bind, Except.bind] at hWalkEv
                                                                                                  let s32 := s31.setLocal "otherMerge" (.vBigint otherMerge)
                                                                                                  change evalSStmts props true codePart sMethods s32 _ = _ at hWalkEv
                                                                                                  rw [evalSStmts.eq_2] at hWalkEv
                                                                                                  have hOP32 : s32.lookupLocal "otherPrimary" = some (.vBigint otherPrimary) := by
                                                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; simp [s31, SASTState.setLocal, SASTState.lookupLocal]
                                                                                                  have hOM32 : s32.lookupLocal "otherMerge" = some (.vBigint otherMerge) := by
                                                                                                    simp [s32, SASTState.setLocal, SASTState.lookupLocal]
                                                                                                  have hOB32 : s32.lookupLocal "otherBalance" = none := by
                                                                                                    rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hOB27
                                                                                                  have hOBP32 : s32.lookupParam "otherBalance" = some (.vBigint otherBalance) := hOBP27
                                                                                                  simp only [evalSStmt, evalSExpr, hOP32, hOM32, hOB32, hOBP32, evalBinOp,
                                                                                                    Bind.bind, Except.bind, Pure.pure, Except.pure] at hWalkEv
                                                                                                  cases hSumEq : decide (otherPrimary + otherMerge = otherBalance) with
                                                                                                  | false => rw [hSumEq] at hWalkEv; cases hWalkEv
                                                                                                  | true =>
                                                                                                      -- Assemble `parseCompanionParentTxOutput otherParentTx companionVout = some compScr`!
                                                                                                      have hParse : parseCompanionParentTxOutput otherParentTx companionVout = some compScr := by
                                                                                                        unfold parseCompanionParentTxOutput
                                                                                                        have hNotGtV1 : ¬ (companionVout > 1) := by omega
                                                                                                        have hNotGt5 : ¬ (5 > otherParentTx.size) := by omega
                                                                                                        have hICOk : (decide (inCountI < 1) || decide (inCountI > 3)) = false := by
                                                                                                          simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]; omega
                                                                                                        have hNotGtO3 : ¬ (off3 + 1 > otherParentTx.size) := by omega
                                                                                                        have hSk0 : ftWalkerSkipInput otherParentTx (decodeMinimalLE (otherParentTx.extract 4 5 ++ ByteArray.mk #[0x00])).toNat 0 5 = some off1 := hSkip0
                                                                                                        have hSk1 : ftWalkerSkipInput otherParentTx (decodeMinimalLE (otherParentTx.extract 4 5 ++ ByteArray.mk #[0x00])).toNat 1 off1 = some off2 := hSkip1
                                                                                                        have hSk2 : ftWalkerSkipInput otherParentTx (decodeMinimalLE (otherParentTx.extract 4 5 ++ ByteArray.mk #[0x00])).toNat 2 off2 = some off3 := hSkip2
                                                                                                        rw [if_neg hNotGtV1, if_neg hNotGt5]
                                                                                                        change (if (decide (inCountI < 1) || decide (inCountI > 3)) = true then none else _) = _
                                                                                                        rw [hICOk]; simp only [Bool.false_eq_true, ↓reduceIte]
                                                                                                        rw [hSk0]; dsimp only
                                                                                                        rw [hSk1]; dsimp only
                                                                                                        rw [hSk2]; dsimp only
                                                                                                        rw [if_neg hNotGtO3]
                                                                                                        -- Match the 4 outMarker branches with `hBr1`, `hBr2`, `hBr3`
                                                                                                        have hOutPair :
                                                                                                            (if outMarker == 253 then
                                                                                                              if off3 + 3 > otherParentTx.size then none
                                                                                                              else
                                                                                                                let c := decodeMinimalLE (otherParentTx.extract (off3 + 1) (off3 + 3) ++ ByteArray.mk #[0x00])
                                                                                                                if c < 253 then none else some (c, 3)
                                                                                                            else if outMarker == 254 then
                                                                                                              if off3 + 5 > otherParentTx.size then none
                                                                                                              else
                                                                                                                let c := decodeMinimalLE (otherParentTx.extract (off3 + 1) (off3 + 5) ++ ByteArray.mk #[0x00])
                                                                                                                if c ≤ 65535 then none else some (c, 5)
                                                                                                            else if outMarker == 255 then
                                                                                                              if off3 + 9 > otherParentTx.size then none
                                                                                                              else
                                                                                                                let c := decodeMinimalLE (otherParentTx.extract (off3 + 1) (off3 + 9) ++ ByteArray.mk #[0x00])
                                                                                                                if c ≤ 4294967295 then none else some (c, 9)
                                                                                                            else some (outMarker, 1)) = some (outCount, outCountSize) := by
                                                                                                          by_cases hM253 : outMarker = 253
                                                                                                          · rw [if_pos hM253] at hBr1; rw [if_neg (by omega)] at hBr2; rw [if_neg (by omega)] at hBr3
                                                                                                            obtain ⟨hBd1, hC1, hG1, hSz1⟩ := hBr1
                                                                                                            obtain ⟨rfl, rfl⟩ := hBr3
                                                                                                            obtain ⟨rfl, rfl⟩ := hBr2
                                                                                                            have hE3 : off3 + 1 + 2 = off3 + 3 := by omega
                                                                                                            rw [hE3] at hC1
                                                                                                            subst hC1; subst hSz1
                                                                                                            simp only [show (outMarker == 253) = true from beq_iff_eq.mpr hM253, ↓reduceIte,
                                                                                                              show ¬ (off3 + 3 > otherParentTx.size) by omega]
                                                                                                            have hNotLt : ¬ (decodeMinimalLE (otherParentTx.extract (off3 + 1) (off3 + 3) ++ ByteArray.mk #[0x00]) < 253) := by
                                                                                                              simp only [↓reduceIte] at hG1; omega
                                                                                                            rw [if_neg hNotLt]
                                                                                                          · rw [if_neg hM253] at hBr1
                                                                                                            obtain ⟨rfl, rfl⟩ := hBr1
                                                                                                            by_cases hM254 : outMarker = 254
                                                                                                            · rw [if_pos hM254] at hBr2; rw [if_neg (by omega)] at hBr3
                                                                                                              obtain ⟨hBd2, hC2, hG2, hSz2⟩ := hBr2
                                                                                                              obtain ⟨rfl, rfl⟩ := hBr3
                                                                                                              have hE5 : off3 + 1 + 4 = off3 + 5 := by omega
                                                                                                              rw [hE5] at hC2
                                                                                                              subst hC2; subst hSz2
                                                                                                              simp only [show (outMarker == 253) = false from beq_false_of_ne hM253,
                                                                                                                show (outMarker == 254) = true from beq_iff_eq.mpr hM254,
                                                                                                                Bool.false_eq_true, ↓reduceIte, show ¬ (off3 + 5 > otherParentTx.size) by omega]
                                                                                                              have hNotLe : ¬ (decodeMinimalLE (otherParentTx.extract (off3 + 1) (off3 + 5) ++ ByteArray.mk #[0x00]) ≤ 65535) := by
                                                                                                                simp only [show (">" = ">=") = False by decide, ↓reduceIte] at hG2; omega
                                                                                                              rw [if_neg hNotLe]
                                                                                                            · rw [if_neg hM254] at hBr2
                                                                                                              obtain ⟨rfl, rfl⟩ := hBr2
                                                                                                              by_cases hM255 : outMarker = 255
                                                                                                              · rw [if_pos hM255] at hBr3
                                                                                                                obtain ⟨hBd3, hC3, hG3, hSz3⟩ := hBr3
                                                                                                                have hE9 : off3 + 1 + 8 = off3 + 9 := by omega
                                                                                                                rw [hE9] at hC3
                                                                                                                subst hC3; subst hSz3
                                                                                                                simp only [show (outMarker == 253) = false from beq_false_of_ne hM253,
                                                                                                                  show (outMarker == 254) = false from beq_false_of_ne hM254,
                                                                                                                  show (outMarker == 255) = true from beq_iff_eq.mpr hM255,
                                                                                                                  Bool.false_eq_true, ↓reduceIte, show ¬ (off3 + 9 > otherParentTx.size) by omega]
                                                                                                                have hNotLe : ¬ (decodeMinimalLE (otherParentTx.extract (off3 + 1) (off3 + 9) ++ ByteArray.mk #[0x00]) ≤ 4294967295) := by
                                                                                                                  simp only [show (">" = ">=") = False by decide, ↓reduceIte] at hG3; omega
                                                                                                                rw [if_neg hNotLe]
                                                                                                              · rw [if_neg hM255] at hBr3
                                                                                                                obtain ⟨rfl, rfl⟩ := hBr3
                                                                                                                simp only [show (outMarker == 253) = false from beq_false_of_ne hM253,
                                                                                                                  show (outMarker == 254) = false from beq_false_of_ne hM254,
                                                                                                                  show (outMarker == 255) = false from beq_false_of_ne hM255,
                                                                                                                  Bool.false_eq_true, ↓reduceIte]
                                                                                                        dsimp only [outMarker] at hOutPair
                                                                                                        rw [hOutPair]; dsimp only
                                                                                                        have hNotOcLe : ¬ (outCount ≤ (companionVout : Int)) := by omega
                                                                                                        have hNotGt9 : ¬ (offOut + 9 > otherParentTx.size) := by omega
                                                                                                        have hNotGt11 : ¬ (offOut + 11 > otherParentTx.size) := by omega
                                                                                                        have hNotSlNeg : ¬ (scriptLenI < 0) := by omega
                                                                                                        have hNotSzLt : ¬ (otherParentTx.size < scriptStart + scriptLen) := by omega
                                                                                                        have hNotSlLe49 : ¬ (scriptLen ≤ 49) := by omega
                                                                                                        have hMkF : (mkI != 253) = false := by simp [hMk253]
                                                                                                        rw [if_neg hNotOcLe]
                                                                                                        change (match (if companionVout == 1 then _ else some offOut0) with | none => none | some _ => _) = _
                                                                                                        rw [hOffTgt]; dsimp only
                                                                                                        change (if offOut + 9 > otherParentTx.size then none else _) = _
                                                                                                        rw [if_neg hNotGt9]
                                                                                                        change (if (mkI != 253) = true then none else _) = _
                                                                                                        rw [hMkF]; simp only [Bool.false_eq_true, ↓reduceIte]
                                                                                                        change (if offOut + 11 > otherParentTx.size then none else _) = _
                                                                                                        rw [if_neg hNotGt11]
                                                                                                        change (if scriptLenI < 0 then none else _) = _
                                                                                                        rw [if_neg hNotSlNeg]
                                                                                                        change (if otherParentTx.size < scriptStart + scriptLen then none else _) = _
                                                                                                        rw [if_neg hNotSzLt, if_neg hNotSlLe49]
                                                                                                      have hScSzGt52 : sc.size > 52 := by
                                                                                                        have hMbSz : myBody.size = sc.size - 3 := by
                                                                                                          simp only [myBody, ByteArray.size_extract]; omega
                                                                                                        omega
                                                                                                      exact ⟨compScr, hParse, by omega, hProlEq, hScSzGt52, hSc253, hCbNatEq,
                                                                                                        (byteArray_toList_eq_iff_s _ _).mp hPfxMatch,
                                                                                                        of_decide_eq_true hSumEq⟩
                                                                                                · rw [decide_eq_false hPfxMatch] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
                                                                                              · rw [decide_eq_false hMbGt49] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
                                                                                            · rw [decide_eq_false hBodyLenEq] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
                                                                              · rw [decide_eq_false hSc253] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
                                                                    · rw [decide_eq_false hSlGt49] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
                                                                  · rw [decide_eq_false hLenGe] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
                                                        · rw [decide_eq_false hMk253] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
                                              · rw [decide_eq_false hOCGe1] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
            · rw [decide_eq_false hICLe3] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv
          · rw [decide_eq_false hICGe1] at hWalkEv; simp [Bind.bind, Except.bind] at hWalkEv

/-- Core AST-level proof of `ShippedFtMergeSpec` for `shippedFungibleTokenContract.merge` (`sel = 2`),
reused by BOTH `shippedFt_merge_compiled_accept_implies_spec` (`compileSafe`) and
`shippedFt_merge_compileHexSafe_clean_implies_spec` (`compileHexSafe` + `scriptAcceptsClean`). -/
private theorem shippedFt_merge_ast_ok_implies_spec
    (tokenId codePart pre sig allPrevouts otherParentTx changePkh : ByteArray)
    (otherBalance outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (txCtx : ByteArray := ByteArray.empty)
    (hTokProp : (initProps.find? (·.1 == "tokenId")).map Prod.snd = some (.vBytes tokenId))
    (hOk : (evalStatefulMethodAST (shippedFungibleTokenContract tokenId) true codePart shippedFtMergeMethod
      [("sig", .vBytes sig), ("otherBalance", .vBigint otherBalance),
       ("allPrevouts", .vBytes allPrevouts), ("otherParentTx", .vBytes otherParentTx),
       ("outputSatoshis", .vBigint outputSatoshis),
       ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount),
       ("txPreimage", .vBytes pre)] initProps [] txCtx).isOk = true) :
    ShippedFtMergeSpec (shippedFungibleTokenContract tokenId).properties
      tokenId codePart pre sig allPrevouts otherParentTx changePkh
      otherBalance outputSatoshis changeAmount txCtx := by
  let c := shippedFungibleTokenContract tokenId
  let props := c.properties
  let sMethods := c.methods
  let params0 : List (String × Value) :=
    [("sig", .vBytes sig), ("otherBalance", .vBigint otherBalance),
     ("allPrevouts", .vBytes allPrevouts), ("otherParentTx", .vBytes otherParentTx),
     ("outputSatoshis", .vBigint outputSatoshis),
     ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount),
     ("txPreimage", .vBytes pre)]
  let s0 : SASTState := { params := params0, props := initProps, locals := [], outputs := [], txCtx := txCtx }
  -- Decompose expanded `merge` into (prologue + header checks 1..16) ++ (parent-tx walker) ++ (balance + output + epilogue)
  let tailStart : List SStmt :=
    [ .varDecl "myBalance" (.binOp "+" (.prop "balance") (.prop "mergeBalance"))
    , .ifOutput (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
        [ .addOutput (.var "outputSatoshis") [.prop "owner", .var "myBalance", .var "otherBalance"] none ]
        [ .addOutput (.var "outputSatoshis") [.prop "owner", .var "otherBalance", .var "myBalance"] none ]
        "___ep_out_0"
    , .varDecl "___ep_chgPKH" (.var "_changePKH")
    , .varDecl "___ep_chgAmt" (.var "_changeAmount")
    , .varDecl "___ep_chgOut"
        (.ternary
          (.binOp "!==" (.var "___ep_chgAmt") (.intLit 0))
          (.call "buildChangeOutput" [.var "___ep_chgPKH", .var "___ep_chgAmt"])
          (.bytesLit ByteArray.empty))
    , .assert (.binOp "==="
        (.call "hash256" [.call "cat" [.var "___ep_out_0", .var "___ep_chgOut"]])
        (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ]
  let walkerStmts : List SStmt := (shippedFtMergeMethod.body.drop 16).take 36
  have hWalkPreserve : stmtsPreservePropsAndLocals ["myOutpoint", "firstOutpoint"] walkerStmts = true := by
    decide +kernel
  have hExpDecomp : expandStatefulBodyWith sMethods shippedFtMergeMethod =
      ([ .assert (.checkPreimage (.var "txPreimage") none)
       , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
       , .deserializeState (.var "txPreimage") ] ++ shippedFtMergeMethod.body.take 16) ++
      (walkerStmts ++ tailStart) := rfl
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBodyWith sMethods shippedFtMergeMethod)).isOk = true at hOk
  rw [hExpDecomp] at hOk
  cases hRes : evalSStmts props true codePart sMethods s0
      (([ .assert (.checkPreimage (.var "txPreimage") none)
        , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
        , .deserializeState (.var "txPreimage") ] ++ shippedFtMergeMethod.body.take 16) ++
       (walkerStmts ++ tailStart)) with
  | error _ => rw [hRes] at hOk; cases hOk
  | ok finalP =>
      obtain ⟨_, sMid1, hPrefix, hRest1⟩ :=
        evalSStmts_append_ok props true codePart sMethods _ (walkerStmts ++ tailStart) s0 finalP.1 finalP.2
          (by simp) (by simp [walkerStmts, tailStart]) hRes
      obtain ⟨_, sAfterWalk, hWalkEv, hTailEv⟩ :=
        evalSStmts_append_ok props true codePart sMethods walkerStmts tailStart sMid1 finalP.1 finalP.2
          (by decide) (by simp [tailStart]) hRest1
      obtain ⟨hWParams, hWProps, hWOuts, hWLocs⟩ :=
        evalSStmts_preserve_props_and_locals props true codePart sMethods ["myOutpoint", "firstOutpoint"]
          walkerStmts sMid1 sAfterWalk _ hWalkPreserve hWalkEv
      -- Step through the 19-statement prefix (prologue + auth + prevouts + outpoint + companion txid/vout)!
      have hPreOk : (evalSStmts props true codePart sMethods s0
          ([ .assert (.checkPreimage (.var "txPreimage") none)
           , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
           , .deserializeState (.var "txPreimage") ] ++ shippedFtMergeMethod.body.take 16)).isOk = true := by
        rw [hPrefix]; rfl
      -- Step 1..3: checkPreimage, sighash=65, deserializeState
      simp only [List.cons_append, List.nil_append, List.take, shippedFtMergeMethod] at hPrefix
      rw [evalSStmts.eq_3] at hPrefix
      cases hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") none)) with
      | error _ => rw [hSt1] at hPrefix; cases hPrefix
      | ok p1 =>
          rw [hSt1] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
          obtain ⟨hSz156, hCheckPre, hS1Eq⟩ := step1_checkPreimage_s props codePart pre none sMethods s0 p1 rfl rfl hSt1
          rw [hS1Eq] at hPrefix
          rw [evalSStmts.eq_3] at hPrefix
          cases hSt2 : evalSStmt props true codePart sMethods s0
              (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))) with
          | error _ => rw [hSt2] at hPrefix; cases hPrefix
          | ok p2 =>
              rw [hSt2] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
              obtain ⟨hSH65, hS2Eq⟩ := step2_sighash_s props true codePart pre 65 sMethods s0 p2 rfl rfl hSt2
              rw [hS2Eq] at hPrefix
              rw [evalSStmts.eq_3] at hPrefix
              cases hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
              | error _ => rw [hSt3] at hPrefix; cases hPrefix
              | ok p3 =>
                  rw [hSt3] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                  obtain ⟨decoded, hDecRaw, hS3Eq⟩ := step3_deserialize_s props true codePart pre sMethods s0 p3 rfl rfl hSt3
                  obtain ⟨oldOwner, oldBal, oldMerge, hDecShape⟩ :=
                    deserializeFixed_shippedFt_shape tokenId codePart pre decoded hSz156 hDecRaw
                  subst hDecShape
                  rw [hS3Eq] at hPrefix
                  let s3 := ((s0.setProp "owner" (.vBytes oldOwner)).setProp "balance" (.vBigint oldBal)).setProp "mergeBalance" (.vBigint oldMerge)
                  have hLkOwn : s3.lookupProp "owner" = some (.vBytes oldOwner) := by
                    simp [s3, SASTState.setProp, SASTState.lookupProp, String.reduceBEq]
                  have hLkBal : s3.lookupProp "balance" = some (.vBigint oldBal) := by
                    simp [s3, SASTState.setProp, SASTState.lookupProp, String.reduceBEq]
                  have hLkMrg : s3.lookupProp "mergeBalance" = some (.vBigint oldMerge) := by
                    simp [s3, SASTState.setProp, SASTState.lookupProp]
                  have hLkTok : s3.lookupProp "tokenId" = some (.vBytes tokenId) := by
                    dsimp only [s3]
                    rw [lookupProp_setProp_ne _ _ _ _ (by decide),
                        lookupProp_setProp_ne _ _ _ _ (by decide),
                        lookupProp_setProp_ne _ _ _ _ (by decide)]
                    exact hTokProp
                  -- Step 4: checkSig(sig, owner)
                  change evalSStmts props true codePart sMethods s3 _ = _ at hPrefix
                  rw [evalSStmts.eq_3] at hPrefix
                  cases hSt4 : evalSStmt props true codePart sMethods s3 (.assert (.call "checkSig" [.var "sig", .prop "owner"])) with
                  | error _ => rw [hSt4] at hPrefix; cases hPrefix
                  | ok p4 =>
                      rw [hSt4] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                      have hSigOk : Crypto.checkSigTx txCtx sig oldOwner = true ∧ p4.2 = s3 := by
                        have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                        have hCallSig := callBuiltin_checkSig codePart sig oldOwner
                        simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2,
                          hLkOwn, hCallSig, Bind.bind, Except.bind] at hSt4
                        cases hCs : Crypto.checkSigTx s3.txCtx sig oldOwner
                        · rw [hCs] at hSt4; cases hSt4
                        · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨hCs, by rw [← hSt4]⟩
                      rw [hSigOk.2] at hPrefix
                      -- Step 5: outputSatoshis >= 1
                      rw [evalSStmts.eq_3] at hPrefix
                      cases hSt5 : evalSStmt props true codePart sMethods s3
                          (.assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))) with
                      | error _ => rw [hSt5] at hPrefix; cases hPrefix
                      | ok p5 =>
                          rw [hSt5] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                          have hSatsOk : outputSatoshis ≥ 1 ∧ p5.2 = s3 := by
                            have hLkOS : s3.lookupLocal "outputSatoshis" = none ∧ s3.lookupParam "outputSatoshis" = some (.vBigint outputSatoshis) := ⟨rfl, rfl⟩
                            simp only [evalSStmt, evalSExpr, hLkOS.1, hLkOS.2, evalBinOp,
                              Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt5
                            cases hG : decide (outputSatoshis ≥ 1)
                            · rw [hG] at hSt5; cases hSt5
                            · rw [hG] at hSt5; simp only [Except.ok.injEq] at hSt5
                              exact ⟨of_decide_eq_true hG, by rw [← hSt5]⟩
                          rw [hSatsOk.2] at hPrefix
                          -- Step 6: otherBalance >= 0
                          rw [evalSStmts.eq_3] at hPrefix
                          cases hSt6 : evalSStmt props true codePart sMethods s3
                              (.assert (.binOp ">=" (.var "otherBalance") (.intLit 0))) with
                          | error _ => rw [hSt6] at hPrefix; cases hPrefix
                          | ok p6 =>
                              rw [hSt6] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                              have hOBOk : otherBalance ≥ 0 ∧ p6.2 = s3 := by
                                have hLkOB : s3.lookupLocal "otherBalance" = none ∧ s3.lookupParam "otherBalance" = some (.vBigint otherBalance) := ⟨rfl, rfl⟩
                                simp only [evalSStmt, evalSExpr, hLkOB.1, hLkOB.2, evalBinOp,
                                  Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt6
                                cases hG : decide (otherBalance ≥ 0)
                                · rw [hG] at hSt6; cases hSt6
                                · rw [hG] at hSt6; simp only [Except.ok.injEq] at hSt6
                                  exact ⟨of_decide_eq_true hG, by rw [← hSt6]⟩
                              rw [hOBOk.2] at hPrefix
                              -- Step 7: len(tokenId) > 0
                              rw [evalSStmts.eq_3] at hPrefix
                              cases hSt7 : evalSStmt props true codePart sMethods s3
                                  (.assert (.binOp ">" (.call "len" [.prop "tokenId"]) (.intLit 0))) with
                              | error _ => rw [hSt7] at hPrefix; cases hPrefix
                              | ok p7 =>
                                  rw [hSt7] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                  have hTokOk : tokenId.size > 0 ∧ p7.2 = s3 := by
                                    have hCL := callBuiltin_len codePart tokenId
                                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkTok, hCL, evalBinOp,
                                      Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt7
                                    cases hG : decide ((tokenId.size : Int) > 0)
                                    · rw [hG] at hSt7; cases hSt7
                                    · rw [hG] at hSt7; simp only [Except.ok.injEq] at hSt7
                                      exact ⟨by have := of_decide_eq_true hG; omega, by rw [← hSt7]⟩
                                  rw [hTokOk.2] at hPrefix
                                  -- Step 8: varDecl pad00 = num2bin(0, 1)
                                  rw [evalSStmts.eq_3] at hPrefix
                                  have hSt8 : evalSStmt props true codePart sMethods s3
                                      (.varDecl "pad00" (.call "num2bin" [.intLit 0, .intLit 1])) =
                                      .ok (none, s3.setLocal "pad00" (.vBytes (ByteArray.mk #[0x00]))) := by
                                    have hN2B := callBuiltin_num2bin_0_1 codePart
                                    simp only [evalSStmt, evalSExpr, evalSExprs, hN2B, Bind.bind, Except.bind]
                                  rw [hSt8] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                  let s8 := s3.setLocal "pad00" (.vBytes (ByteArray.mk #[0x00]))
                                  -- Step 9: assert(hash256(allPrevouts) === extractHashPrevouts(txPreimage))
                                  rw [evalSStmts.eq_3] at hPrefix
                                  cases hSt9 : evalSStmt props true codePart sMethods s8
                                      (.assert (.binOp "===" (.call "hash256" [.var "allPrevouts"])
                                        (.call "extractHashPrevouts" [.var "txPreimage"]) (some "bytes"))) with
                                  | error _ => rw [hSt9] at hPrefix; cases hPrefix
                                  | ok p9 =>
                                      rw [hSt9] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                      have hHPOk : Crypto.hash256 allPrevouts = pre.extract 4 36 ∧ p9.2 = s8 := by
                                        have hLkAP : s8.lookupLocal "allPrevouts" = none ∧ s8.lookupParam "allPrevouts" = some (.vBytes allPrevouts) := ⟨rfl, rfl⟩
                                        have hLkPre : s8.lookupLocal "txPreimage" = none ∧ s8.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                                        have hH256 := callBuiltin_hash256 codePart allPrevouts
                                        have hEHP := evalSStmt_extractHashPrevouts codePart pre hSz156
                                        simp only [evalSStmt, evalSExpr, evalSExprs, hLkAP.1, hLkAP.2, hLkPre.1, hLkPre.2,
                                          hH256, hEHP, Bind.bind, Except.bind] at hSt9
                                        have hBinEq : evalBinOp "===" (.vBytes (Crypto.hash256 allPrevouts))
                                            (.vBytes (pre.extract 4 36)) (some "bytes") =
                                            .ok (.vBool (decide ((Crypto.hash256 allPrevouts).toList = (pre.extract 4 36).toList))) := rfl
                                        rw [hBinEq] at hSt9; dsimp only at hSt9
                                        cases hEqH : decide ((Crypto.hash256 allPrevouts).toList = (pre.extract 4 36).toList)
                                        · rw [hEqH] at hSt9; cases hSt9
                                        · rw [hEqH] at hSt9; simp only [Except.ok.injEq] at hSt9
                                          exact ⟨(byteArray_toList_eq_iff_s _ _).mp (of_decide_eq_true hEqH), by rw [← hSt9]⟩
                                      rw [hHPOk.2] at hPrefix
                                      -- Step 10: assert(len(allPrevouts) >= 72)
                                      rw [evalSStmts.eq_3] at hPrefix
                                      cases hSt10 : evalSStmt props true codePart sMethods s8
                                          (.assert (.binOp ">=" (.call "len" [.var "allPrevouts"]) (.intLit 72))) with
                                      | error _ => rw [hSt10] at hPrefix; cases hPrefix
                                      | ok p10 =>
                                          rw [hSt10] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                          have hLen72 : allPrevouts.size ≥ 72 ∧ p10.2 = s8 := by
                                            have hLkAP : s8.lookupLocal "allPrevouts" = none ∧ s8.lookupParam "allPrevouts" = some (.vBytes allPrevouts) := ⟨rfl, rfl⟩
                                            have hCL := callBuiltin_len codePart allPrevouts
                                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkAP.1, hLkAP.2, hCL, evalBinOp,
                                              Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt10
                                            cases hG : decide ((allPrevouts.size : Int) ≥ 72)
                                            · rw [hG] at hSt10; cases hSt10
                                            · rw [hG] at hSt10; simp only [Except.ok.injEq] at hSt10
                                              exact ⟨by have := of_decide_eq_true hG; omega, by rw [← hSt10]⟩
                                          rw [hLen72.2] at hPrefix
                                          -- Step 11..13: myOutpoint, firstOutpoint, secondOutpoint
                                          let myOutpoint := pre.extract 68 104
                                          let firstOutpoint := allPrevouts.extract 0 36
                                          let secondOutpoint := allPrevouts.extract 36 72
                                          rw [evalSStmts.eq_3] at hPrefix
                                          have hSt11 : evalSStmt props true codePart sMethods s8
                                              (.varDecl "myOutpoint" (.call "extractOutpoint" [.var "txPreimage"])) =
                                              .ok (none, s8.setLocal "myOutpoint" (.vBytes myOutpoint)) := by
                                            have hEO := evalSStmt_extractOutpoint codePart pre hSz156
                                            have hLkPre : s8.lookupLocal "txPreimage" = none ∧ s8.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkPre.1, hLkPre.2, hEO, Bind.bind, Except.bind]; rfl
                                          rw [hSt11] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                          let s11 := s8.setLocal "myOutpoint" (.vBytes myOutpoint)
                                          rw [evalSStmts.eq_3] at hPrefix
                                          have hSt12 : evalSStmt props true codePart sMethods s11
                                              (.varDecl "firstOutpoint" (.call "substr" [.var "allPrevouts", .intLit 0, .intLit 36])) =
                                              .ok (none, s11.setLocal "firstOutpoint" (.vBytes firstOutpoint)) := by
                                            have hSub : ∀ txCtx hs, callBuiltinStateful? codePart "substr" [.vBytes allPrevouts, .vBigint 0, .vBigint 36] txCtx hs =
                                                .ok (some (.vBytes (allPrevouts.extract 0 36))) :=
                                              callBuiltin_substr codePart allPrevouts 0 36 (by omega)
                                            have hLkAP : s11.lookupLocal "allPrevouts" = none ∧ s11.lookupParam "allPrevouts" = some (.vBytes allPrevouts) := ⟨rfl, rfl⟩
                                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkAP.1, hLkAP.2, hSub, Bind.bind, Except.bind]; rfl
                                          rw [hSt12] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                          let s12 := s11.setLocal "firstOutpoint" (.vBytes firstOutpoint)
                                          rw [evalSStmts.eq_3] at hPrefix
                                          have hSt13 : evalSStmt props true codePart sMethods s12
                                              (.varDecl "secondOutpoint" (.call "substr" [.var "allPrevouts", .intLit 36, .intLit 36])) =
                                              .ok (none, s12.setLocal "secondOutpoint" (.vBytes secondOutpoint)) := by
                                            have hSub : ∀ txCtx hs, callBuiltinStateful? codePart "substr" [.vBytes allPrevouts, .vBigint 36, .vBigint 36] txCtx hs =
                                                .ok (some (.vBytes (allPrevouts.extract 36 72))) :=
                                              callBuiltin_substr codePart allPrevouts 36 36 (by omega)
                                            have hLkAP : s12.lookupLocal "allPrevouts" = none ∧ s12.lookupParam "allPrevouts" = some (.vBytes allPrevouts) := ⟨rfl, rfl⟩
                                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkAP.1, hLkAP.2, hSub, Bind.bind, Except.bind]; rfl
                                          rw [hSt13] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                          let s13 := s12.setLocal "secondOutpoint" (.vBytes secondOutpoint)
                                          -- Step 14: companionOutpoint = firstOutpoint
                                          rw [evalSStmts.eq_3] at hPrefix
                                          have hSt14 : evalSStmt props true codePart sMethods s13
                                              (.varDecl "companionOutpoint" (.var "firstOutpoint")) =
                                              .ok (none, s13.setLocal "companionOutpoint" (.vBytes firstOutpoint)) := by
                                            have hLkFO : s13.lookupLocal "firstOutpoint" = some (.vBytes firstOutpoint) := by
                                              simp [s13, s12, SASTState.setLocal, SASTState.lookupLocal, String.reduceBEq]
                                            simp only [evalSStmt, evalSExpr, hLkFO, Bind.bind, Except.bind]
                                          rw [hSt14] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                          let s14 := s13.setLocal "companionOutpoint" (.vBytes firstOutpoint)
                                          -- Step 15: if (myOutpoint === firstOutpoint) { companionOutpoint = secondOutpoint } else { assert(myOutpoint === secondOutpoint) }
                                          rw [evalSStmts.eq_3] at hPrefix
                                          cases hSt15 : evalSStmt props true codePart sMethods s14
                                              (.ifStmt (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
                                                [ .assign "companionOutpoint" (.var "secondOutpoint") ]
                                                [ .assert (.binOp "===" (.var "myOutpoint") (.var "secondOutpoint") (some "bytes")) ]) with
                                          | error _ => rw [hSt15] at hPrefix; cases hPrefix
                                          | ok p15 =>
                                              rw [hSt15] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                              let companionOutpoint := if myOutpoint = firstOutpoint then secondOutpoint else firstOutpoint
                                              have hCompPos :
                                                  (myOutpoint = firstOutpoint ∨ myOutpoint = secondOutpoint) ∧
                                                  p15.2.params = s14.params ∧ p15.2.props = s14.props ∧ p15.2.outputs = s14.outputs ∧
                                                  p15.2.lookupLocal "myOutpoint" = some (.vBytes myOutpoint) ∧
                                                  p15.2.lookupLocal "firstOutpoint" = some (.vBytes firstOutpoint) ∧
                                                  p15.2.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) ∧
                                                  p15.2.lookupLocal "companionOutpoint" = some (.vBytes companionOutpoint) := by
                                                have hLkMO : s14.lookupLocal "myOutpoint" = some (.vBytes myOutpoint) := by
                                                  simp [s14, s13, s12, s11, SASTState.setLocal, SASTState.lookupLocal, String.reduceBEq]
                                                have hLkFO : s14.lookupLocal "firstOutpoint" = some (.vBytes firstOutpoint) := by
                                                  simp [s14, s13, s12, SASTState.setLocal, SASTState.lookupLocal, String.reduceBEq]
                                                have hLkSO : s14.lookupLocal "secondOutpoint" = some (.vBytes secondOutpoint) := by
                                                  simp [s14, s13, SASTState.setLocal, SASTState.lookupLocal, String.reduceBEq]
                                                have hLkPad : s14.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                  simp [s14, s13, s12, s11, s8, SASTState.setLocal, SASTState.lookupLocal, String.reduceBEq]
                                                have hLkCO : s14.lookupLocal "companionOutpoint" = some (.vBytes firstOutpoint) := by
                                                  simp [s14, SASTState.setLocal, SASTState.lookupLocal]
                                                unfold evalSStmt at hSt15
                                                simp only [evalSExpr, hLkMO, hLkFO, Bind.bind, Except.bind] at hSt15
                                                have hBin1 : evalBinOp "===" (.vBytes myOutpoint) (.vBytes firstOutpoint) (some "bytes") =
                                                    .ok (.vBool (decide (myOutpoint.toList = firstOutpoint.toList))) := rfl
                                                rw [hBin1] at hSt15; dsimp only at hSt15
                                                by_cases hEq1 : myOutpoint = firstOutpoint
                                                · have hDT : decide (myOutpoint.toList = firstOutpoint.toList) = true :=
                                                    decide_eq_true ((byteArray_toList_eq_iff_s _ _).mpr hEq1)
                                                  rw [hDT] at hSt15; dsimp only at hSt15
                                                  rw [evalSStmts.eq_2] at hSt15
                                                  simp only [evalSStmt, evalSExpr, hLkSO, Bind.bind, Except.bind, Except.ok.injEq] at hSt15
                                                  have hP15Eq : p15.2 = SASTState.restoreScope (s14.setLocal "companionOutpoint" (.vBytes secondOutpoint)) s14 := by
                                                    rw [← hSt15]
                                                  rw [hP15Eq]
                                                  refine ⟨Or.inl hEq1, rfl, rfl, rfl, ?_, ?_, ?_, ?_⟩
                                                  · rw [restoreScope_preserves_local_of_preserved _ s14 "myOutpoint" (lookupLocal_setLocal_ne s14 "companionOutpoint" "myOutpoint" _ (by decide))]; exact hLkMO
                                                  · rw [restoreScope_preserves_local_of_preserved _ s14 "firstOutpoint" (lookupLocal_setLocal_ne s14 "companionOutpoint" "firstOutpoint" _ (by decide))]; exact hLkFO
                                                  · rw [restoreScope_preserves_local_of_preserved _ s14 "pad00" (lookupLocal_setLocal_ne s14 "companionOutpoint" "pad00" _ (by decide))]; exact hLkPad
                                                  · simp [companionOutpoint, hEq1, s14, SASTState.restoreScope, SASTState.setLocal, SASTState.lookupLocal]
                                                · have hDF : decide (myOutpoint.toList = firstOutpoint.toList) = false :=
                                                    decide_eq_false (fun h => hEq1 ((byteArray_toList_eq_iff_s _ _).mp h))
                                                  rw [hDF] at hSt15; dsimp only at hSt15
                                                  rw [evalSStmts.eq_2] at hSt15
                                                  simp only [evalSStmt, evalSExpr, hLkMO, hLkSO, Bind.bind, Except.bind] at hSt15
                                                  have hBin2 : evalBinOp "===" (.vBytes myOutpoint) (.vBytes secondOutpoint) (some "bytes") =
                                                      .ok (.vBool (decide (myOutpoint.toList = secondOutpoint.toList))) := rfl
                                                  rw [hBin2] at hSt15; dsimp only at hSt15
                                                  cases hEq2 : decide (myOutpoint.toList = secondOutpoint.toList)
                                                  · rw [hEq2] at hSt15; cases hSt15
                                                  · rw [hEq2] at hSt15; simp only [Except.ok.injEq] at hSt15
                                                    have hP15Eq : p15.2 = SASTState.restoreScope s14 s14 := by rw [← hSt15]
                                                    rw [hP15Eq]
                                                    refine ⟨Or.inr ((byteArray_toList_eq_iff_s _ _).mp (of_decide_eq_true hEq2)), rfl, rfl, rfl, ?_, ?_, ?_, ?_⟩
                                                    · rw [restoreScope_preserves_local_of_preserved s14 s14 "myOutpoint" rfl]; exact hLkMO
                                                    · rw [restoreScope_preserves_local_of_preserved s14 s14 "firstOutpoint" rfl]; exact hLkFO
                                                    · rw [restoreScope_preserves_local_of_preserved s14 s14 "pad00" rfl]; exact hLkPad
                                                    · simp only [companionOutpoint, hEq1, ↓reduceIte]
                                                      rw [restoreScope_preserves_local_of_preserved s14 s14 "companionOutpoint" rfl]; exact hLkCO
                                              obtain ⟨hMyPos, hP15Par, hP15Prop, hP15Out, hP15MO, hP15FO, hP15Pad, hP15CO⟩ := hCompPos
                                              have hCompSz : companionOutpoint.size = 36 := by
                                                dsimp only [companionOutpoint, firstOutpoint, secondOutpoint]
                                                split <;> simp [ByteArray.size_extract] <;> omega
                                              -- Step 16..19: companionTxid, companionVout, assert(companionVout === 0), assert(hash256(otherParentTx) === companionTxid)
                                              rw [evalSStmts.eq_3] at hPrefix
                                              have hSt16 : evalSStmt props true codePart sMethods p15.2
                                                  (.varDecl "companionTxid" (.call "substr" [.var "companionOutpoint", .intLit 0, .intLit 32])) =
                                                  .ok (none, p15.2.setLocal "companionTxid" (.vBytes (companionOutpoint.extract 0 32))) := by
                                                have hSub : ∀ txCtx hs, callBuiltinStateful? codePart "substr" [.vBytes companionOutpoint, .vBigint 0, .vBigint 32] txCtx hs =
                                                    .ok (some (.vBytes (companionOutpoint.extract 0 32))) :=
                                                  callBuiltin_substr codePart companionOutpoint 0 32 (by omega)
                                                simp only [evalSStmt, evalSExpr, evalSExprs, hP15CO, hSub, Bind.bind, Except.bind]
                                              rw [hSt16] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                              let s16 := p15.2.setLocal "companionTxid" (.vBytes (companionOutpoint.extract 0 32))
                                              rw [evalSStmts.eq_3] at hPrefix
                                              have hSt17 : evalSStmt props true codePart sMethods s16
                                                  (.varDecl "companionVout" (.call "bin2num" [.call "cat" [.call "substr" [.var "companionOutpoint", .intLit 32, .intLit 4], .var "pad00"]])) =
                                                  .ok (none, s16.setLocal "companionVout" (.vBigint (decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00])))) := by
                                                have hLkCO16 : s16.lookupLocal "companionOutpoint" = some (.vBytes companionOutpoint) := by
                                                  rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hP15CO
                                                have hLkPad16 : s16.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                  rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hP15Pad
                                                have hSub : ∀ txCtx hs, callBuiltinStateful? codePart "substr" [.vBytes companionOutpoint, .vBigint 32, .vBigint 4] txCtx hs =
                                                    .ok (some (.vBytes (companionOutpoint.extract 32 36))) :=
                                                  callBuiltin_substr codePart companionOutpoint 32 4 (by omega)
                                                have hCat := callBuiltin_cat codePart (companionOutpoint.extract 32 36) (ByteArray.mk #[0x00])
                                                have hB2N := callBuiltin_bin2num codePart (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00])
                                                simp only [evalSStmt, evalSExpr, evalSExprs, hLkCO16, hLkPad16, hSub, hCat, hB2N, Bind.bind, Except.bind]
                                              rw [hSt17] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                              let s17 := s16.setLocal "companionVout" (.vBigint (decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00])))
                                              rw [evalSStmts.eq_3] at hPrefix
                                              cases hSt18 : evalSStmt props true codePart sMethods s17
                                                  (.assert (.binOp "<=" (.var "companionVout") (.intLit 1))) with
                                              | error _ => rw [hSt18] at hPrefix; cases hPrefix
                                              | ok p18 =>
                                                  rw [hSt18] at hPrefix; dsimp only [Bind.bind, Except.bind] at hPrefix
                                                  have hVout0 : decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00]) ≤ 1 ∧ p18.2 = s17 := by
                                                    have hLkV : s17.lookupLocal "companionVout" = some (.vBigint (decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00]))) := by
                                                      simp [s17, SASTState.setLocal, SASTState.lookupLocal]
                                                    simp only [evalSStmt, evalSExpr, hLkV, evalBinOp, Pure.pure, Except.pure, Bind.bind, Except.bind] at hSt18
                                                    cases hZ : decide (decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00]) ≤ 1)
                                                    · rw [hZ] at hSt18; cases hSt18
                                                    · rw [hZ] at hSt18; simp only [Except.ok.injEq] at hSt18
                                                      exact ⟨of_decide_eq_true hZ, by rw [← hSt18]⟩
                                                  rw [hVout0.2] at hPrefix
                                                  rw [evalSStmts.eq_2] at hPrefix
                                                  have hParentHash : Crypto.hash256 otherParentTx = companionOutpoint.extract 0 32 ∧ sMid1 = s17 := by
                                                    have hLkOPT : s17.lookupLocal "otherParentTx" = none ∧ s17.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                                                      refine ⟨?_, ?_⟩
                                                      · rw [lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                        have h14 : s14.lookupLocal "otherParentTx" = none := rfl
                                                        have hEq15 : p15.2.lookupLocal "otherParentTx" = none := by
                                                          have hP := hSt15
                                                          have hPres := evalSStmts_preserve_props_and_locals props true codePart sMethods ["otherParentTx"]
                                                            [.ifStmt (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
                                                              [ .assign "companionOutpoint" (.var "secondOutpoint") ]
                                                              [ .assert (.binOp "===" (.var "myOutpoint") (.var "secondOutpoint") (some "bytes")) ]]
                                                            s14 p15.2 p15.1 (by decide +kernel) (by rw [evalSStmts.eq_2]; exact hSt15)
                                                          rw [hPres.2.2.2 "otherParentTx" (by decide)]; exact h14
                                                        exact hEq15
                                                      · change (p15.2.params.find? (·.1 == "otherParentTx")).map Prod.snd = _
                                                        rw [hP15Par]; rfl
                                                    have hLkCT : s17.lookupLocal "companionTxid" = some (.vBytes (companionOutpoint.extract 0 32)) := by
                                                      rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                      simp [s16, SASTState.setLocal, SASTState.lookupLocal]
                                                    have hH256 := callBuiltin_hash256 codePart otherParentTx
                                                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkOPT.1, hLkOPT.2, hLkCT, hH256, Bind.bind, Except.bind] at hPrefix
                                                    have hBinEq : evalBinOp "===" (.vBytes (Crypto.hash256 otherParentTx))
                                                        (.vBytes (companionOutpoint.extract 0 32)) (some "bytes") =
                                                        .ok (.vBool (decide ((Crypto.hash256 otherParentTx).toList = (companionOutpoint.extract 0 32).toList))) := rfl
                                                    rw [hBinEq] at hPrefix; dsimp only at hPrefix
                                                    cases hEqH : decide ((Crypto.hash256 otherParentTx).toList = (companionOutpoint.extract 0 32).toList)
                                                    · rw [hEqH] at hPrefix; cases hPrefix
                                                    · rw [hEqH] at hPrefix; simp only [Except.ok.injEq, Prod.mk.injEq] at hPrefix
                                                      exact ⟨(byteArray_toList_eq_iff_s _ _).mp (of_decide_eq_true hEqH), hPrefix.2.symm⟩
                                                  obtain ⟨hParentEq, hSMid1Eq⟩ := hParentHash
                                                  -- Wave 69 + Wave 103: Extract `CompanionParentOutputSpec` from `walkerStmts` (`hWalkEv`)!
                                                  have hCVNN : 0 ≤ decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00]) :=
                                                    decodeMinimalLE_append_zero_nonNeg _
                                                  have hCompSpec : CompanionParentOutputSpec pre otherParentTx
                                                      (decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00])).toNat otherBalance := by
                                                    have hCVToNat : ((decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00])).toNat : Int) =
                                                        decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00]) := Int.toNat_of_nonneg hCVNN
                                                    have hCVM1 : sMid1.lookupLocal "companionVout" =
                                                        some (.vBigint ((decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00])).toNat : Int)) := by
                                                      rw [hCVToNat, hSMid1Eq]; simp [s17, SASTState.setLocal, SASTState.lookupLocal]
                                                    have hPadM1 : sMid1.lookupLocal "pad00" = some (.vBytes (ByteArray.mk #[0x00])) := by
                                                      rw [hSMid1Eq, lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                          lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hP15Pad
                                                    have hP15Pres := evalSStmts_preserve_props_and_locals props true codePart sMethods
                                                      ["otherParentTx", "otherBalance", "txPreimage"]
                                                      [.ifStmt (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
                                                        [ .assign "companionOutpoint" (.var "secondOutpoint") ]
                                                        [ .assert (.binOp "===" (.var "myOutpoint") (.var "secondOutpoint") (some "bytes")) ]]
                                                      s14 p15.2 p15.1 (by decide +kernel) (by rw [evalSStmts.eq_2]; exact hSt15)
                                                    have hOptM1 : sMid1.lookupLocal "otherParentTx" = none ∧ sMid1.lookupParam "otherParentTx" = some (.vBytes otherParentTx) := by
                                                      refine ⟨?_, ?_⟩
                                                      · rw [hSMid1Eq, lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                            hP15Pres.2.2.2 "otherParentTx" (by decide)]; rfl
                                                      · unfold SASTState.lookupParam; rw [hSMid1Eq]; change (p15.2.params.find? _).map _ = _; rw [hP15Par]; rfl
                                                    have hOBM1 : sMid1.lookupLocal "otherBalance" = none ∧ sMid1.lookupParam "otherBalance" = some (.vBigint otherBalance) := by
                                                      refine ⟨?_, ?_⟩
                                                      · rw [hSMid1Eq, lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                            hP15Pres.2.2.2 "otherBalance" (by decide)]; rfl
                                                      · unfold SASTState.lookupParam; rw [hSMid1Eq]; change (p15.2.params.find? _).map _ = _; rw [hP15Par]; rfl
                                                    have hPreM1 : sMid1.lookupLocal "txPreimage" = none ∧ sMid1.lookupParam "txPreimage" = some (.vBytes pre) := by
                                                      refine ⟨?_, ?_⟩
                                                      · rw [hSMid1Eq, lookupLocal_setLocal_ne _ _ _ _ (by decide), lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                            hP15Pres.2.2.2 "txPreimage" (by decide)]; rfl
                                                      · unfold SASTState.lookupParam; rw [hSMid1Eq]; change (p15.2.params.find? _).map _ = _; rw [hP15Par]; rfl
                                                    exact walkerStmts_ok_implies_companionSpec props codePart pre otherParentTx
                                                      (decodeMinimalLE (companionOutpoint.extract 32 36 ++ ByteArray.mk #[0x00])).toNat otherBalance
                                                      sMethods sMid1 sAfterWalk _ hSz156 (by omega) hCVM1 hPadM1 hOptM1 hOBM1 hPreM1 hWalkEv
                                                  -- Now transport `props`, `params`, `myOutpoint`, `firstOutpoint` across `walkerStmts` into `tailStart`!
                                                  have hAWParams : sAfterWalk.params = params0 := by
                                                    rw [hWParams, hSMid1Eq]; exact hP15Par
                                                  have hAWProps : sAfterWalk.props = s3.props := by
                                                    rw [hWProps, hSMid1Eq]; exact hP15Prop
                                                  have hAWMO : sAfterWalk.lookupLocal "myOutpoint" = some (.vBytes myOutpoint) := by
                                                    rw [hWLocs "myOutpoint" (by decide), hSMid1Eq,
                                                        lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                        lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                    exact hP15MO
                                                  have hAWFO : sAfterWalk.lookupLocal "firstOutpoint" = some (.vBytes firstOutpoint) := by
                                                    rw [hWLocs "firstOutpoint" (by decide), hSMid1Eq,
                                                        lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                        lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                    exact hP15FO
                                                  have hAWLkOwn : sAfterWalk.lookupProp "owner" = some (.vBytes oldOwner) := by
                                                    unfold SASTState.lookupProp; rw [hAWProps]; exact hLkOwn
                                                  have hAWLkBal : sAfterWalk.lookupProp "balance" = some (.vBigint oldBal) := by
                                                    unfold SASTState.lookupProp; rw [hAWProps]; exact hLkBal
                                                  have hAWLkMrg : sAfterWalk.lookupProp "mergeBalance" = some (.vBigint oldMerge) := by
                                                    unfold SASTState.lookupProp; rw [hAWProps]; exact hLkMrg
                                                  -- Step through `tailStart`: myBalance, ifOutput, change epilogue!
                                                  have hTailOk : (evalSStmts props true codePart sMethods sAfterWalk tailStart).isOk = true := by
                                                    rw [hTailEv]; rfl
                                                  dsimp only [tailStart] at hTailOk
                                                  rw [evalSStmts.eq_3] at hTailOk
                                                  have hStBal : evalSStmt props true codePart sMethods sAfterWalk
                                                      (.varDecl "myBalance" (.binOp "+" (.prop "balance") (.prop "mergeBalance"))) =
                                                      .ok (none, sAfterWalk.setLocal "myBalance" (.vBigint (oldBal + oldMerge))) := by
                                                    simp only [evalSStmt, evalSExpr, hAWLkBal, hAWLkMrg, evalBinOp, Bind.bind, Except.bind]; rfl
                                                  rw [hStBal] at hTailOk; dsimp only [Bind.bind, Except.bind] at hTailOk
                                                  let sMB := sAfterWalk.setLocal "myBalance" (.vBigint (oldBal + oldMerge))
                                                  change (evalSStmts props true codePart sMethods sMB _).isOk = true at hTailOk
                                                  -- Helper for parameters absent from locals in `sMB`
                                                  have hParamNoLoc : ∀ nm,
                                                      ["outputSatoshis", "otherBalance", "_changePKH", "_changeAmount", "txPreimage"].contains nm = true →
                                                      sAfterWalk.lookupLocal nm = none := by
                                                    intro nm hIn
                                                    have hWalkP : stmtsPreservePropsAndLocals
                                                        ["outputSatoshis", "otherBalance", "_changePKH", "_changeAmount", "txPreimage"]
                                                        walkerStmts = true := by decide +kernel
                                                    have h1 := (evalSStmts_preserve_props_and_locals props true codePart sMethods _
                                                      walkerStmts sMid1 sAfterWalk _ hWalkP hWalkEv).2.2.2 nm hIn
                                                    rw [h1, hSMid1Eq]
                                                    have hNe1 : "companionVout" ≠ nm := by
                                                      intro h; subst h; simp at hIn
                                                    have hNe2 : "companionTxid" ≠ nm := by
                                                      intro h; subst h; simp at hIn
                                                    rw [lookupLocal_setLocal_ne _ _ _ _ hNe1, lookupLocal_setLocal_ne _ _ _ _ hNe2]
                                                    have hP15 := (evalSStmts_preserve_props_and_locals props true codePart sMethods _
                                                      [.ifStmt (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
                                                        [ .assign "companionOutpoint" (.var "secondOutpoint") ]
                                                        [ .assert (.binOp "===" (.var "myOutpoint") (.var "secondOutpoint") (some "bytes")) ]]
                                                      s14 p15.2 p15.1 (by decide +kernel) (by rw [evalSStmts.eq_2]; exact hSt15)).2.2.2 nm hIn
                                                    rw [hP15]
                                                    have hNe3 : "companionOutpoint" ≠ nm := by intro h; subst h; simp at hIn
                                                    have hNe4 : "secondOutpoint" ≠ nm := by intro h; subst h; simp at hIn
                                                    have hNe5 : "firstOutpoint" ≠ nm := by intro h; subst h; simp at hIn
                                                    have hNe6 : "myOutpoint" ≠ nm := by intro h; subst h; simp at hIn
                                                    have hNe7 : "pad00" ≠ nm := by intro h; subst h; simp at hIn
                                                    rw [lookupLocal_setLocal_ne _ _ _ _ hNe3,
                                                        lookupLocal_setLocal_ne _ _ _ _ hNe4,
                                                        lookupLocal_setLocal_ne _ _ _ _ hNe5,
                                                        lookupLocal_setLocal_ne _ _ _ _ hNe6,
                                                        lookupLocal_setLocal_ne _ _ _ _ hNe7]
                                                    rfl
                                                  -- Step `ifOutput`: branches on `myOutpoint === firstOutpoint`
                                                  rw [evalSStmts.eq_3] at hTailOk
                                                  cases hStOut : evalSStmt props true codePart sMethods sMB
                                                      (.ifOutput (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
                                                        [ .addOutput (.var "outputSatoshis") [.prop "owner", .var "myBalance", .var "otherBalance"] none ]
                                                        [ .addOutput (.var "outputSatoshis") [.prop "owner", .var "otherBalance", .var "myBalance"] none ]
                                                        "___ep_out_0") with
                                                  | error _ => simp [hStOut, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hTailOk
                                                  | ok pOut =>
                                                      simp only [hStOut, Bind.bind, Except.bind] at hTailOk
                                                      have hLkMO_MB : sMB.lookupLocal "myOutpoint" = some (.vBytes myOutpoint) := by
                                                        rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hAWMO
                                                      have hLkFO_MB : sMB.lookupLocal "firstOutpoint" = some (.vBytes firstOutpoint) := by
                                                        rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hAWFO
                                                      have hLkOS_MB : sMB.lookupLocal "outputSatoshis" = none ∧ sMB.lookupParam "outputSatoshis" = some (.vBigint outputSatoshis) := by
                                                        refine ⟨by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hParamNoLoc "outputSatoshis" (by decide), ?_⟩
                                                        unfold SASTState.lookupParam; simp only [sMB, SASTState.setLocal, hAWParams]; rfl
                                                      have hLkOB_MB : sMB.lookupLocal "otherBalance" = none ∧ sMB.lookupParam "otherBalance" = some (.vBigint otherBalance) := by
                                                        refine ⟨by rw [lookupLocal_setLocal_ne _ _ _ _ (by decide)]; exact hParamNoLoc "otherBalance" (by decide), ?_⟩
                                                        unfold SASTState.lookupParam; simp only [sMB, SASTState.setLocal, hAWParams]; rfl
                                                      have hLkMB_MB : sMB.lookupLocal "myBalance" = some (.vBigint (oldBal + oldMerge)) := by
                                                        simp [sMB, SASTState.setLocal, SASTState.lookupLocal]
                                                      have hLkOwn_MB : sMB.lookupProp "owner" = some (.vBytes oldOwner) := hAWLkOwn
                                                      have hCondMB : evalSExpr props true codePart sMethods sMB
                                                          (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes")) =
                                                          .ok (.vBool (decide (myOutpoint.toList = firstOutpoint.toList))) := by
                                                        simp only [evalSExpr, hLkMO_MB, hLkFO_MB, Bind.bind, Except.bind]; rfl
                                                      let slot1 : Int := if myOutpoint = firstOutpoint then oldBal + oldMerge else otherBalance
                                                      let slot2 : Int := if myOutpoint = firstOutpoint then otherBalance else oldBal + oldMerge
                                                      have hOutRes : ∃ stMerged outMerged,
                                                          serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint slot1, .vBigint slot2]
                                                            (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stMerged ∧
                                                          computeStateOutputChecked codePart stMerged outputSatoshis = .ok outMerged ∧
                                                          pOut.2.params = params0 ∧
                                                          pOut.2.lookupLocal "___ep_out_0" = some (.vBytes outMerged) ∧
                                                          pOut.2.lookupLocal "_changePKH" = none ∧
                                                          pOut.2.lookupLocal "_changeAmount" = none ∧
                                                          pOut.2.lookupLocal "txPreimage" = none := by
                                                        by_cases hEq1 : myOutpoint = firstOutpoint
                                                        · have hDT : decide (myOutpoint.toList = firstOutpoint.toList) = true :=
                                                            decide_eq_true ((byteArray_toList_eq_iff_s _ _).mpr hEq1)
                                                          simp only [evalSStmt, hCondMB, hDT, Bind.bind, Except.bind] at hStOut
                                                          rw [evalSStmts.eq_2] at hStOut
                                                          simp only [evalSStmt, evalSExpr, evalSExprs, hLkOS_MB.1, hLkOS_MB.2,
                                                            hLkOwn_MB, hLkMB_MB, hLkOB_MB.1, hLkOB_MB.2, valueAsNum?,
                                                            Bind.bind, Except.bind] at hStOut
                                                          cases hSer : serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBal + oldMerge), .vBigint otherBalance]
                                                              (props.filter (fun p => !p.readonly)) ByteArray.empty with
                                                          | error _ => rw [hSer] at hStOut; cases hStOut
                                                          | ok sb =>
                                                              have hHS : (props.any (fun p => !p.readonly)) = true := rfl
                                                              rw [hSer, hHS] at hStOut; dsimp only at hStOut
                                                              cases hCso : computeStateOutputChecked codePart sb outputSatoshis with
                                                              | error _ => rw [hCso] at hStOut; cases hStOut
                                                              | ok ob =>
                                                                  rw [hCso] at hStOut
                                                                  have hHas : hasAnyOutputSStmts
                                                                      [.addOutput (.var "outputSatoshis") [.prop "owner", .var "myBalance", .var "otherBalance"] none] = true := rfl
                                                                  simp only [hHas, ↓reduceIte, Option.getD_some, Except.ok.injEq] at hStOut
                                                                  have hPOutEq : pOut.2 = (SASTState.restoreScope { sMB with outputs := sMB.outputs ++ [Output.state outputSatoshis [.vBytes oldOwner, .vBigint (oldBal + oldMerge), .vBigint otherBalance]] } sMB).setLocal "___ep_out_0" (.vBytes ob) := by
                                                                    rw [← hStOut]
                                                                  refine ⟨sb, ob, by simp [slot1, slot2, hEq1, hSer], hCso, ?_, ?_, ?_, ?_, ?_⟩
                                                                  · rw [hPOutEq]; exact hAWParams
                                                                  · rw [hPOutEq]; simp [SASTState.setLocal, SASTState.lookupLocal]
                                                                  · rw [hPOutEq, lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                                    exact (restoreScope_preserves_local_of_preserved _ sMB "_changePKH" rfl).trans
                                                                      ((lookupLocal_setLocal_ne _ _ _ _ (by decide)).trans (hParamNoLoc "_changePKH" (by decide)))
                                                                  · rw [hPOutEq, lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                                    exact (restoreScope_preserves_local_of_preserved _ sMB "_changeAmount" rfl).trans
                                                                      ((lookupLocal_setLocal_ne _ _ _ _ (by decide)).trans (hParamNoLoc "_changeAmount" (by decide)))
                                                                  · rw [hPOutEq, lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                                    exact (restoreScope_preserves_local_of_preserved _ sMB "txPreimage" rfl).trans
                                                                      ((lookupLocal_setLocal_ne _ _ _ _ (by decide)).trans (hParamNoLoc "txPreimage" (by decide)))
                                                        · have hDF : decide (myOutpoint.toList = firstOutpoint.toList) = false :=
                                                            decide_eq_false (fun h => hEq1 ((byteArray_toList_eq_iff_s _ _).mp h))
                                                          simp only [evalSStmt, hCondMB, hDF, Bind.bind, Except.bind] at hStOut
                                                          rw [evalSStmts.eq_2] at hStOut
                                                          simp only [evalSStmt, evalSExpr, evalSExprs, hLkOS_MB.1, hLkOS_MB.2,
                                                            hLkOwn_MB, hLkMB_MB, hLkOB_MB.1, hLkOB_MB.2, valueAsNum?,
                                                            Bind.bind, Except.bind] at hStOut
                                                          cases hSer : serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint otherBalance, .vBigint (oldBal + oldMerge)]
                                                              (props.filter (fun p => !p.readonly)) ByteArray.empty with
                                                          | error _ => rw [hSer] at hStOut; cases hStOut
                                                          | ok sb =>
                                                              have hHS : (props.any (fun p => !p.readonly)) = true := rfl
                                                              rw [hSer, hHS] at hStOut; dsimp only at hStOut
                                                              cases hCso : computeStateOutputChecked codePart sb outputSatoshis with
                                                              | error _ => rw [hCso] at hStOut; cases hStOut
                                                              | ok ob =>
                                                                  rw [hCso] at hStOut
                                                                  have hHas : hasAnyOutputSStmts
                                                                      [.addOutput (.var "outputSatoshis") [.prop "owner", .var "otherBalance", .var "myBalance"] none] = true := rfl
                                                                  simp only [hHas, ↓reduceIte, Option.getD_some, Except.ok.injEq] at hStOut
                                                                  have hPOutEq : pOut.2 = (SASTState.restoreScope { sMB with outputs := sMB.outputs ++ [Output.state outputSatoshis [.vBytes oldOwner, .vBigint otherBalance, .vBigint (oldBal + oldMerge)]] } sMB).setLocal "___ep_out_0" (.vBytes ob) := by
                                                                    rw [← hStOut]
                                                                  refine ⟨sb, ob, by simp [slot1, slot2, hEq1, hSer], hCso, ?_, ?_, ?_, ?_, ?_⟩
                                                                  · rw [hPOutEq]; exact hAWParams
                                                                  · rw [hPOutEq]; simp [SASTState.setLocal, SASTState.lookupLocal]
                                                                  · rw [hPOutEq, lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                                    exact (restoreScope_preserves_local_of_preserved _ sMB "_changePKH" rfl).trans
                                                                      ((lookupLocal_setLocal_ne _ _ _ _ (by decide)).trans (hParamNoLoc "_changePKH" (by decide)))
                                                                  · rw [hPOutEq, lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                                    exact (restoreScope_preserves_local_of_preserved _ sMB "_changeAmount" rfl).trans
                                                                      ((lookupLocal_setLocal_ne _ _ _ _ (by decide)).trans (hParamNoLoc "_changeAmount" (by decide)))
                                                                  · rw [hPOutEq, lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                                    exact (restoreScope_preserves_local_of_preserved _ sMB "txPreimage" rfl).trans
                                                                      ((lookupLocal_setLocal_ne _ _ _ _ (by decide)).trans (hParamNoLoc "txPreimage" (by decide)))
                                                      obtain ⟨stMerged, outMerged, hSerM, hCsoM, hPOPar, hPOOut0, hPOChgP, hPOChgA, hPOPre⟩ := hOutRes
                                                      obtain ⟨chgBytes, hChgSpec, hHashEq⟩ :=
                                                        step_change_epilogue_ok props codePart pre changePkh outMerged changeAmount sMethods pOut.2
                                                          (.var "___ep_out_0")
                                                          ⟨hPOChgP, by unfold SASTState.lookupParam; rw [hPOPar]; rfl⟩
                                                          ⟨hPOChgA, by unfold SASTState.lookupParam; rw [hPOPar]; rfl⟩
                                                          ⟨hPOPre, by unfold SASTState.lookupParam; rw [hPOPar]; rfl⟩
                                                          hSz156
                                                          (fun chgB => by
                                                            have hLkOut0 : ((((pOut.2.setLocal "___ep_chgPKH" (.vBytes changePkh)).setLocal "___ep_chgAmt" (.vBigint changeAmount)).setLocal "___ep_chgOut" (.vBytes chgB)).lookupLocal "___ep_out_0") = some (.vBytes outMerged) := by
                                                              rw [lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                                  lookupLocal_setLocal_ne _ _ _ _ (by decide),
                                                                  lookupLocal_setLocal_ne _ _ _ _ (by decide)]
                                                              exact hPOOut0
                                                            simp [evalSExpr, hLkOut0])
                                                          hTailOk
                                                      have hSlotsOrd :
                                                          (myOutpoint = firstOutpoint ∧ slot1 = oldBal + oldMerge ∧ slot2 = otherBalance) ∨
                                                          (myOutpoint ≠ firstOutpoint ∧ myOutpoint = secondOutpoint ∧ slot1 = otherBalance ∧ slot2 = oldBal + oldMerge) := by
                                                        by_cases hEq1 : myOutpoint = firstOutpoint
                                                        · exact Or.inl ⟨hEq1, by simp [slot1, hEq1], by simp [slot2, hEq1]⟩
                                                        · rcases hMyPos with h1 | h2
                                                          · exact absurd h1 hEq1
                                                          · exact Or.inr ⟨hEq1, h2, by simp [slot1, hEq1], by simp [slot2, hEq1]⟩
                                                      have hConserve : slot1 + slot2 = (oldBal + oldMerge) + otherBalance := by
                                                        rcases hSlotsOrd with ⟨_, h1, h2⟩ | ⟨_, _, h1, h2⟩ <;> rw [h1, h2] <;> omega
                                                      exact ⟨hSz156, hCheckPre, hSH65, hSatsOk.1, hOBOk.1, hTokOk.1,
                                                        hHPOk.1, hLen72.1,
                                                        oldOwner, oldBal, oldMerge, slot1, slot2, stMerged, outMerged, chgBytes,
                                                        hDecRaw, hSigOk.1, hMyPos, hVout0.1, hParentEq, hCompSpec, hSlotsOrd, hConserve,
                                                        hSerM, hCsoM, hChgSpec, hHashEq⟩

/-- **Wave 59 Theorem 3c (Shipped `FungibleToken.merge`, `sel = 2`, Audit Finding R2):**
Universal over ALL `tokenId`, `codePart`, `sig`, `otherBalance`, `allPrevouts`, `otherParentTx`,
`outputSatoshis`, `changePkh`, `changeAmount`, `pre`: any accepted spend of the compiled 3-method
`FungibleToken` Bitcoin Script on selector `2` satisfies `ShippedFtMergeSpec` — including
companion outpoint & parent-tx verification and **exact joint input/output balance conservation**! -/
theorem shippedFt_merge_compiled_accept_implies_spec
    (tokenId codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig allPrevouts otherParentTx changePkh pre : ByteArray)
    (otherBalance outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (txCtx : ByteArray := ByteArray.empty)
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok bytes)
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
                   ("txPreimage", .vBytes pre)],
        props := initProps, txCtx := txCtx }
      initialStack)
    (hTokProp : (initProps.find? (·.1 == "tokenId")).map Prod.snd = some (.vBytes tokenId))
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 2 :: initialStack.stack }) = true) :
    ShippedFtMergeSpec (shippedFungibleTokenContract tokenId).properties
      tokenId codePart pre sig allPrevouts otherParentTx changePkh
      otherBalance outputSatoshis changeAmount txCtx := by
  let c := shippedFungibleTokenContract tokenId
  have hSel : 2 < (c.methods.filter (·.isPublic)).length := by
    simp [c, shippedFungibleTokenContract, shippedFtTransferMethod, shippedFtSendMethod, shippedFtMergeMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[2]'hSel)) = true := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 2 hSel
    [("sig", .tBytes), ("otherBalance", .tInt), ("allPrevouts", .tBytes),
     ("otherParentTx", .tBytes), ("outputSatoshis", .tInt),
     ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("otherBalance", .vBigint otherBalance),
                 ("allPrevouts", .vBytes allPrevouts), ("otherParentTx", .vBytes otherParentTx),
                 ("outputSatoshis", .vBigint outputSatoshis),
                 ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount),
                 ("txPreimage", .vBytes pre)],
      props := initProps, txCtx := txCtx }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  exact shippedFt_merge_ast_ok_implies_spec tokenId codePart pre sig allPrevouts otherParentTx
    changePkh otherBalance outputSatoshis changeAmount initProps txCtx hTokProp (hMain.mpr hAccept)

/-- **Wave 59 `compileHexSafe` + `scriptAcceptsClean` Bridge for Shipped Contracts (Audit Finding R2):**
Upgrades any `evalStatefulMethodAST` specification theorem directly onto `Pipeline.compileHexSafe`
deployment hex bytes + BIP-62 `scriptAcceptsClean` (`CLEANSTACK` + `MINIMALDATA`), covering active
parameter gates, hoisted `OP_CODESEPARATOR`, R-010 prologue, and active R-095 `_codePart` pins! -/
theorem compileHexSafe_statefulDispatch_clean_implies_ast_ok
    (c : SContractAST) (hex : String)
    (sel : Nat) (hSel : sel < (c.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hWF : checkSContractASTWF c = true)
    (hVer : checkCompileHexCompleteStatefulDispatch (lowerStatefulContract c) = true)
    (hCompileHex : Pipeline.compileHexSafe (lowerStatefulContract c) = .ok hex)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)).body = some sp)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams ((c.methods.filter (·.isPublic))[sel]'hSel)) = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract c)
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel))
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties
        (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)))
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates (lowerStatefulContract c)
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)) initialStack)
    (hCodeLen : codePart.size = compileHexPinLen (lowerStatefulContract c))
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      (Emit.publicMethodsOf (compileHexStackOf (lowerStatefulContract c)))[sel]? = some sm →
      peelParamGates (lowerStatefulContract c)
        (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)) sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hPropsBound : ∀ p ∈ c.properties, (initialAnf.lookupProp p.name).isSome = true) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) = true →
       (evalStatefulMethodAST c
          (methodUsesCodePart (lowerStatefulContract c).methods c.properties
            (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)))
          codePart ((c.methods.filter (·.isPublic))[sel]'hSel)
          initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx).isOk = true) := by
  let p0 := lowerStatefulContract c
  have hPubFilter : p0.methods.filter (·.isPublic) =
      (c.methods.filter (·.isPublic)).map (lowerStatefulMethodOf c) := by
    unfold p0 lowerStatefulContract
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
  have hSel0 : sel < (p0.methods.filter (·.isPublic)).length := by
    rw [hPubFilter, List.length_map]; exact hSel
  have hGet0 : (p0.methods.filter (·.isPublic))[sel]'hSel0 =
      lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel) := by
    simp only [hPubFilter, List.getElem_map]
  obtain ⟨bytes, hHex, hMin, hClean, _, _⟩ :=
    compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS
      p0 hex sel hSel0 Γ0 codePart sp initialAnf initialStack
      hCompileHex hVer (by rw [hGet0]; exact hSplit) (by rw [hGet0]; exact hΓ0)
      hOracle (by rw [hGet0]; exact hEntry) (by rw [hGet0]; exact hGates)
      hCodeLen (fun sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid hSm hPeel =>
        hPinTop sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid hSm (by rw [← hGet0]; exact hPeel))
  refine ⟨bytes, hHex, hMin, fun hAccClean => ?_⟩
  unfold acceptAgreesClean at hClean
  have hAnfSome : (ANF.Eval.evalBindingsPS p0.properties
      (methodUsesCodePart p0.methods p0.properties ((p0.methods.filter (·.isPublic))[sel]'hSel0))
      codePart p0.methods initialAnf ((p0.methods.filter (·.isPublic))[sel]'hSel0).body).toOption.isSome = true :=
    hClean.mpr hAccClean
  have hPubMem : (c.methods.filter (·.isPublic))[sel]'hSel ∈ c.methods.filter (·.isPublic) := List.getElem_mem hSel
  have hAstEq := evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF
    ((c.methods.filter (·.isPublic))[sel]'hSel)
    (List.mem_filter.mp hPubMem).1 (List.mem_filter.mp hPubMem).2
    (methodUsesCodePart p0.methods c.properties (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[sel]'hSel)))
    codePart initialAnf hPropsBound
  rw [← toOption_isSome_eq_isOk_s, hAstEq]
  simpa only [p0, hGet0] using hAnfSome

/-- **Wave 59 `compileHexSafe` + `scriptAcceptsClean` Shipped `FungibleToken.merge` Theorem (Audit Finding R2):**
End-to-end guarantee directly on `Pipeline.compileHexSafe` hex bytes + BIP-62 `MINIMALDATA` +
`scriptAcceptsClean` (`CLEANSTACK`) for the 3-method `shippedFungibleTokenContract`! -/
theorem shippedFt_merge_compileHexSafe_clean_implies_spec
    (tokenId codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (sig allPrevouts otherParentTx changePkh pre : ByteArray)
    (otherBalance outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (txCtx : ByteArray := ByteArray.empty)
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
                   ("txPreimage", .vBytes pre)],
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
      (ANF.Eval.State.lookupProp { params := [("sig", .vBytes sig), ("otherBalance", .vBigint otherBalance),
        ("allPrevouts", .vBytes allPrevouts), ("otherParentTx", .vBytes otherParentTx),
        ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
        ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)], props := initProps, txCtx := txCtx } p.name).isSome = true)
    (hTokProp : (initProps.find? (·.1 == "tokenId")).map Prod.snd = some (.vBytes tokenId)) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint 2 :: initialStack.stack }) = true →
       ShippedFtMergeSpec (shippedFungibleTokenContract tokenId).properties
         tokenId codePart pre sig allPrevouts otherParentTx changePkh
         otherBalance outputSatoshis changeAmount txCtx) := by
  let c := shippedFungibleTokenContract tokenId
  have hSel : 2 < (c.methods.filter (·.isPublic)).length := by
    simp [c, shippedFungibleTokenContract, shippedFtTransferMethod, shippedFtSendMethod, shippedFtMergeMethod]
  obtain ⟨bytes, hHex, hMin, hImp⟩ :=
    compileHexSafe_statefulDispatch_clean_implies_ast_ok c hex 2 hSel
      [("sig", .tBytes), ("otherBalance", .tInt), ("allPrevouts", .tBytes),
       ("otherParentTx", .tBytes), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      codePart sp
      { params := [("sig", .vBytes sig), ("otherBalance", .vBigint otherBalance),
                   ("allPrevouts", .vBytes allPrevouts), ("otherParentTx", .vBytes otherParentTx),
                   ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount),
                   ("txPreimage", .vBytes pre)],
        props := initProps, txCtx := txCtx }
      initialStack hWF hVer hCompileHex hSplit rfl (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle)
      (by rw [show methodUsesCodePart (lowerStatefulContract c).methods c.properties
        (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[2]'hSel)) = true from hUses]; exact hEntry)
      hGates hCodeLen hPinTop hPropsBound
  refine ⟨bytes, hHex, hMin, fun hClean => ?_⟩
  have hOk := hImp hClean
  rw [show methodUsesCodePart (lowerStatefulContract c).methods c.properties
    (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[2]'hSel)) = true from hUses] at hOk
  exact shippedFt_merge_ast_ok_implies_spec tokenId codePart pre sig allPrevouts otherParentTx
    changePkh otherBalance outputSatoshis changeAmount initProps txCtx hTokProp hOk

/-! ## Part 4: Concrete Anti-Vacuity Compilation, Gate, & BIP-143 Spendability `#guard` Suite -/

private def samplePk33A : ByteArray := ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)
private def samplePk33B : ByteArray := ByteArray.mk (#[0x03] ++ Array.replicate 32 0x22)
private def sampleTokenId : ByteArray := ByteArray.mk (Array.replicate 32 0xab)
private def sampleMetadata : ByteArray := ByteArray.mk #[0x6e, 0x66, 0x74]

-- 1. All 3 exact shipped multi-method contracts pass `checkSContractASTWF`,
--    `compSimStatefulDispatchVerifiedB`, AND `Pipeline.compileSafe`!
#guard checkSContractASTWF (shippedAuctionContract samplePk33A 1000) == true
#guard compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract samplePk33A 1000)) == true
#guard (Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract samplePk33A 1000))).isOk == true

#guard checkSContractASTWF (shippedSimpleNftContract sampleTokenId sampleMetadata) == true
#guard compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedSimpleNftContract sampleTokenId sampleMetadata)) == true
#guard (Pipeline.compileSafe (lowerStatefulContract (shippedSimpleNftContract sampleTokenId sampleMetadata))).isOk == true

#guard checkSContractASTWF (shippedFungibleTokenContract sampleTokenId) == true
#guard compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract sampleTokenId)) == true
#guard (Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract sampleTokenId))).isOk == true

-- 2. Verify `methodUsesCodePart` and sighash flags (`67` for Auction.bid, `65` for Auction.close / SimpleNFT / FungibleToken):
#guard methodUsesCodePart
  (lowerStatefulContract (shippedAuctionContract samplePk33A 1000)).methods
  (shippedAuctionContract samplePk33A 1000).properties
  (lowerStatefulMethodOf (shippedAuctionContract samplePk33A 1000) shippedAuctionBidMethod) == true

#guard methodUsesCodePart
  (lowerStatefulContract (shippedAuctionContract samplePk33A 1000)).methods
  (shippedAuctionContract samplePk33A 1000).properties
  (lowerStatefulMethodOf (shippedAuctionContract samplePk33A 1000) shippedAuctionCloseMethod) == false

#guard methodUsesCodePart
  (lowerStatefulContract (shippedSimpleNftContract sampleTokenId sampleMetadata)).methods
  (shippedSimpleNftContract sampleTokenId sampleMetadata).properties
  (lowerStatefulMethodOf (shippedSimpleNftContract sampleTokenId sampleMetadata) shippedNftTransferMethod) == true

#guard methodUsesCodePart
  (lowerStatefulContract (shippedSimpleNftContract sampleTokenId sampleMetadata)).methods
  (shippedSimpleNftContract sampleTokenId sampleMetadata).properties
  (lowerStatefulMethodOf (shippedSimpleNftContract sampleTokenId sampleMetadata) shippedNftBurnMethod) == false

#guard methodUsesCodePart
  (lowerStatefulContract (shippedFungibleTokenContract sampleTokenId)).methods
  (shippedFungibleTokenContract sampleTokenId).properties
  (lowerStatefulMethodOf (shippedFungibleTokenContract sampleTokenId) shippedFtTransferMethod) == true

#guard methodUsesCodePart
  (lowerStatefulContract (shippedFungibleTokenContract sampleTokenId)).methods
  (shippedFungibleTokenContract sampleTokenId).properties
  (lowerStatefulMethodOf (shippedFungibleTokenContract sampleTokenId) shippedFtSendMethod) == true

#guard methodUsesCodePart
  (lowerStatefulContract (shippedFungibleTokenContract sampleTokenId)).methods
  (shippedFungibleTokenContract sampleTokenId).properties
  (lowerStatefulMethodOf (shippedFungibleTokenContract sampleTokenId) shippedFtMergeMethod) == true

-- 3. Wave 59 (R2): All 3 shipped contracts (including 3-method FungibleToken) pass FULL
--    `checkCompileHexCompleteStatefulDispatchTR` and `Pipeline.compileHexSafe`!
#guard checkCompileHexCompleteStatefulDispatchTR (lowerStatefulContract (shippedAuctionContract samplePk33A 1000)) == true
#guard (Pipeline.compileHexSafe (lowerStatefulContract (shippedAuctionContract samplePk33A 1000))).isOk == true

#guard checkCompileHexCompleteStatefulDispatchTR (lowerStatefulContract (shippedSimpleNftContract sampleTokenId sampleMetadata)) == true
#guard (Pipeline.compileHexSafe (lowerStatefulContract (shippedSimpleNftContract sampleTokenId sampleMetadata))).isOk == true

#guard checkCompileHexCompleteStatefulDispatchTR (lowerStatefulContract (shippedFungibleTokenContract sampleTokenId)) == true
#guard (Pipeline.compileHexSafe (lowerStatefulContract (shippedFungibleTokenContract sampleTokenId))).isOk == true

/-! ## Part 5: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms shippedAuction_bid_compiled_accept_implies_spec
#audit_axioms shippedAuction_close_compiled_accept_implies_spec
#audit_axioms shippedSimpleNft_transfer_compiled_accept_implies_spec
#audit_axioms shippedSimpleNft_burn_compiled_accept_implies_spec
#audit_axioms shippedFt_send_compiled_accept_implies_spec
#audit_axioms shippedFt_transfer_compiled_accept_implies_spec
#audit_axioms shippedFt_merge_compiled_accept_implies_spec
#audit_axioms compileHexSafe_statefulDispatch_clean_implies_ast_ok
#audit_axioms shippedFt_merge_compileHexSafe_clean_implies_spec

end ShippedContractInvariants
end CompSim
end RunarVerification.Stack
