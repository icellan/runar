import RunarVerification.Stack.CompSim.ProductionInvariants
import RunarVerification.Stack.CompSim.Bip143TxDerivation
import RunarVerification.AxiomAuditCmd

/-!
# Wave 56: Shipped Production Contract Invariants with Independent Specifications (Audit Finding F7)

Zero-compiler-axiom, zero-`sorry`, zero-`native_decide` formal proofs connecting the **exact
shipped multi-method production contracts** (`examples/ts/auction/Auction.runar.ts`,
`examples/ts/token-nft/NFTExample.runar.ts`, and `examples/ts/token-ft/FungibleTokenExample.runar.ts`
— matching `conformance/tests/{auction,token-nft,token-ft}/expected-ir.json`) to **independent
transaction-level semantic specifications** (stated directly over BIP-143 preimage fields,
deserialized state, signatures, and serialized outputs — NOT sharing `expandStatefulBodyWith`!).

Closes every F7 divergence between legacy `ProductionInvariants.lean` and shipped examples:

1. **Shipped `Auction` (`shippedAuctionContract` — `bid` + `close`):**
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
       and terminal spend (no continuation output required).

2. **Shipped `SimpleNFT` (`shippedSimpleNftContract` — `transfer` + `burn`):**
   - Properties: `owner: PubKey`, `readonly tokenId: ByteString`, `readonly metadata: ByteString`.
   - `transfer(sig, newOwner, outputSatoshis)` (`sel = 0`, `SIGHASH_ALL | FORKID = 65`):
     - Proves `checkSig sig oldOwner = true`, `outputSatoshis ≥ 1`, explicit
       `addOutput(outputSatoshis, [newOwner])` plus optional P2PKH change output committed to
       `extractOutputHash pre` under `65`.
   - `burn(sig)` (`sel = 1`, `SIGHASH_ALL | FORKID = 65`, terminal):
     - Proves `checkSig sig oldOwner = true` and terminal burn (no continuation output).

3. **Shipped `FungibleToken` (`shippedFungibleTokenContract` — `transfer` + `send`):**
   - Properties: `owner: PubKey`, `balance: bigint`, `mergeBalance: bigint`, `readonly tokenId: ByteString`.
   - `transfer(sig, to, amount, outputSatoshis)` (`sel = 0`, `SIGHASH_ALL | FORKID = 65`):
     - Covers **BOTH** full-balance 1-output (`amount = oldBalance + oldMergeBalance`) AND
       partial-split 2-output (`amount < oldBalance + oldMergeBalance`) branches via conditional
       `addOutput` (`ifOutput`)!
     - Proves `checkSig sig oldOwner = true`, `outputSatoshis ≥ 1`,
       `0 < amount ≤ oldBalance + oldMergeBalance`, exact `SIGHASH_ALL | FORKID` output
       commitment, and **exact token supply conservation** across both 1-output and 2-output paths!
   - `send(sig, to, outputSatoshis)` (`sel = 1`, `SIGHASH_ALL | FORKID = 65`):
     - Proves `checkSig sig oldOwner = true`, `outputSatoshis ≥ 1`, and full-balance
       (`oldBalance + oldMergeBalance`) single-output ownership transfer under `65`!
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
    pre.size ≥ 156 ∧ Crypto.checkPreimage pre = true ∧ p1.2 = s0 := by
  simp only [evalSStmt, evalSExpr, hLoc, hPar, Value.asBytes?, Bind.bind, Except.bind] at hSt1
  cases hC : Crypto.checkPreimage pre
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
    Crypto.checkPreimage pre = true ∧ p1.2 = s0 := by
  simp only [evalSStmt, evalSExpr, hLoc, hPar, Value.asBytes?, Bind.bind, Except.bind] at hSt1
  cases hC : Crypto.checkPreimage pre
  · simp [hC] at hSt1
  · simp only [hC, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hSt1
    cases hCast : Stack.Eval.castToBoolBytes pre
    · simp [hCast] at hSt1
    · simp [hCast] at hSt1; exact ⟨rfl, by rw [← hSt1]⟩

private theorem callBuiltin_checkSig (codePart sig pk : ByteArray) :
    callBuiltinStateful? codePart "checkSig" [.vBytes sig, .vBytes pk] =
      .ok (some (.vBool (Crypto.checkSig sig pk))) := by
  have hNS : ("checkSig" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful?; rw [hNS]; rfl

private theorem callBuiltin_cat (codePart a b : ByteArray) :
    callBuiltinStateful? codePart "cat" [.vBytes a, .vBytes b] =
      .ok (some (.vBytes (a ++ b))) := by
  have hNS : ("cat" : String).startsWith "extract" = false := by decide +kernel
  unfold callBuiltinStateful?; rw [hNS]; rfl

private theorem callBuiltin_hash256 (codePart a : ByteArray) :
    callBuiltinStateful? codePart "hash256" [.vBytes a] =
      .ok (some (.vBytes (Crypto.hash256 a))) := by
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
  · have hCallSH : callBuiltinStateful? codePart "extractSigHashType" [.vBytes pre] =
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
                  [.vBytes changePkh, .vBigint changeAmount] = .error e := by
                have hNS : ("buildChangeOutput" : String).startsWith "extract" = false := by decide +kernel
                unfold callBuiltinStateful?
                rw [hNS]
                simp [valueAsBytesNum?, valueAsNum?, hB, Bind.bind, Except.bind]
              simp only [hNeT, evalSExprs, evalSExpr, hLkCP2, hLkCA2, hCallBCO,
                Bind.bind, Except.bind] at h3
              cases h3
          | ok chgB =>
              have hCallBCO : callBuiltinStateful? codePart "buildChangeOutput"
                  [.vBytes changePkh, .vBigint changeAmount] = .ok (some (.vBytes chgB)) := by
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
          have hCallCat := callBuiltin_cat codePart accBytes chgBytes
          have hCallH256 := callBuiltin_hash256 codePart (accBytes ++ chgBytes)
          have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] =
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
    (bidAmount newAmount : Int) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimage pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
  Crypto.checkSig sig bidder = true ∧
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
- Authorized by readonly `auctioneer` (`checkSig sig auctioneer = true`)
- Deadline reached (`extractLocktime pre ≥ deadline`), block-height locktime (`< 500000000`),
  and non-final sequence (`extractSequence pre ≠ 0xffffffff`)
- Terminal spend (no continuation output required) -/
def ShippedAuctionCloseSpec
    (auctioneer : ByteArray) (deadline : Int) (pre sig : ByteArray) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimage pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  Crypto.checkSig sig auctioneer = true ∧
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
    (hWF : checkSContractASTWF (shippedAuctionContract auctioneer deadline) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedAuctionContract auctioneer deadline)).methods
      (shippedAuctionContract auctioneer deadline).properties
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hOracle : PushTxOracleConsistent 67)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedAuctionContract auctioneer deadline))
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod) true codePart
      [("sig", .tBytes), ("bidder", .tBytes), ("bidAmount", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
                   ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true) :
    ShippedAuctionBidSpec (shippedAuctionContract auctioneer deadline).properties
      codePart pre sig bidder bidAmount newAmount := by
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
      props := initProps }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c true codePart shippedAuctionBidMethod
      [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
       ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      initProps []).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
                 ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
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
                  have hSigOk : Crypto.checkSig sig bidder = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig bidder
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    have hLkBid : s3.lookupLocal "bidder" = none ∧ s3.lookupParam "bidder" = some (.vBytes bidder) := ⟨rfl, rfl⟩
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkBid.1, hLkBid.2,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSig sig bidder
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨rfl, by rw [← hSt4]⟩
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
                      have hCallEA : callBuiltinStateful? codePart "extractAmount" [.vBytes pre] =
                          .ok (some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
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
                                        simp only [evalSStmt, evalSExpr, evalSExprs, hLkPre.1, hLkPre.2, hLkScr,
                                          hLkNA.1, hLkNA.2, callBuiltinStateful?, hNS, Bool.false_eq_true, ↓reduceIte,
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
                                          have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] =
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
    (hWF : checkSContractASTWF (shippedAuctionContract auctioneer deadline) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedAuctionContract auctioneer deadline)).methods
      (shippedAuctionContract auctioneer deadline).properties
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) = false)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedAuctionContract auctioneer deadline))
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) false codePart
      [("sig", .tBytes), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)], props := initProps }
      initialStack)
    (hAuctProp : (initProps.find? (·.1 == "auctioneer")).map Prod.snd = some (.vBytes auctioneer))
    (hDeadProp : (initProps.find? (·.1 == "deadline")).map Prod.snd = some (.vBigint deadline))
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true) :
    ShippedAuctionCloseSpec auctioneer deadline pre sig := by
  let c := shippedAuctionContract auctioneer deadline
  have hSel : 1 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedAuctionContract, shippedAuctionBidMethod, shippedAuctionCloseMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[1]'hSel)) = false := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 1 hSel
    [("sig", .tBytes), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)], props := initProps }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c false codePart shippedAuctionCloseMethod
      [("sig", .vBytes sig), ("txPreimage", .vBytes pre)] initProps []).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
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
                  have hSigOk : Crypto.checkSig sig auctioneer = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig auctioneer
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkAuct,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSig sig auctioneer
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨rfl, by rw [← hSt4]⟩
                  rw [hSigOk.2] at hOk
                  have hCallLT : callBuiltinStateful? codePart "extractLocktime" [.vBytes pre] =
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
                              have hCallSeq : callBuiltinStateful? codePart "extractSequence" [.vBytes pre] =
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
    (outputSatoshis changeAmount : Int) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimage pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  outputSatoshis ≥ 1 ∧
  ∃ (oldOwner stateBytes outBytes chgBytes : ByteArray),
    deserializeStateChecked props true codePart pre = .ok [("owner", .vBytes oldOwner)] ∧
    Crypto.checkSig sig oldOwner = true ∧
    serializeAddOutputValsChecked [.vBytes newOwner] (props.filter (fun p => !p.readonly)) ByteArray.empty = .ok stateBytes ∧
    computeStateOutputChecked codePart stateBytes outputSatoshis = .ok outBytes ∧
    ((changeAmount = 0 ∧ chgBytes = ByteArray.empty) ∨
     (changeAmount ≠ 0 ∧ buildChangeOutputChecked changePkh changeAmount = .ok chgBytes)) ∧
    Crypto.hash256 (outBytes ++ chgBytes) = pre.extract (pre.size - 40) (pre.size - 8)

/-- Independent semantic specification of shipped `SimpleNFT.burn` (`SIGHASH_ALL | FORKID = 65`, terminal):
- Valid preimage (`65`), owner authorization (`checkSig sig oldOwner = true`), no continuation output -/
def ShippedNftBurnSpec (props : List ANFProperty) (codePart pre sig : ByteArray) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimage pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  ∃ oldOwner : ByteArray,
    deserializeStateChecked props false codePart pre = .ok [("owner", .vBytes oldOwner)] ∧
    Crypto.checkSig sig oldOwner = true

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
    (hWF : checkSContractASTWF (shippedSimpleNftContract tokenId metadata) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftTransferMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)).methods
      (shippedSimpleNftContract tokenId metadata).properties
      (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftTransferMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedSimpleNftContract tokenId metadata))
      (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftTransferMethod) true codePart
      [("sig", .tBytes), ("newOwner", .tBytes), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("newOwner", .vBytes newOwner), ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true) :
    ShippedNftTransferSpec (shippedSimpleNftContract tokenId metadata).properties
      codePart pre sig newOwner changePkh outputSatoshis changeAmount := by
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
      props := initProps }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c true codePart shippedNftTransferMethod
      [("sig", .vBytes sig), ("newOwner", .vBytes newOwner), ("outputSatoshis", .vBigint outputSatoshis),
       ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      initProps []).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("newOwner", .vBytes newOwner), ("outputSatoshis", .vBigint outputSatoshis),
                 ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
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
                  have hSigOk : Crypto.checkSig sig oldOwner = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig oldOwner
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    have hLkOwn : s3.lookupProp "owner" = some (.vBytes oldOwner) := by
                      simp [s3, SASTState.setProp, SASTState.lookupProp]
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkOwn,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSig sig oldOwner
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨rfl, by rw [← hSt4]⟩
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
                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkOS.1, hLkOS.2, hLkNO.1, hLkNO.2,
                              valueAsNum?, Bind.bind, Except.bind] at hSt6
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
    (hWF : checkSContractASTWF (shippedSimpleNftContract tokenId metadata) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftBurnMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedSimpleNftContract tokenId metadata)).methods
      (shippedSimpleNftContract tokenId metadata).properties
      (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftBurnMethod) = false)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedSimpleNftContract tokenId metadata))
      (lowerStatefulMethodOf (shippedSimpleNftContract tokenId metadata) shippedNftBurnMethod) false codePart
      [("sig", .tBytes), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)], props := initProps }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true) :
    ShippedNftBurnSpec (shippedSimpleNftContract tokenId metadata).properties codePart pre sig := by
  let c := shippedSimpleNftContract tokenId metadata
  have hSel : 1 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedSimpleNftContract, shippedNftTransferMethod, shippedNftBurnMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[1]'hSel)) = false := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 1 hSel
    [("sig", .tBytes), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)], props := initProps }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c false codePart shippedNftBurnMethod
      [("sig", .vBytes sig), ("txPreimage", .vBytes pre)] initProps []).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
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
                  cases hCs : Crypto.checkSig sig oldOwner
                  · rw [hCs] at hSt4; cases hSt4
                  · exact ⟨hSz156, hCheckPre, hSH65, oldOwner, hDecRaw, hCs⟩

/-! ## Part 3: Shipped `FungibleToken` (`examples/ts/token-ft/FungibleTokenExample.runar.ts`) -/

/-- Independent semantic specification of shipped `FungibleToken.send` (`SIGHASH_ALL | FORKID = 65`):
- Valid preimage (`65`), owner authorization, `outputSatoshis ≥ 1`
- Full-balance single output `(to, oldBalance + oldMergeBalance, 0)` + optional P2PKH change committed under `65` -/
def ShippedFtSendSpec
    (props : List ANFProperty) (codePart pre sig to changePkh : ByteArray)
    (outputSatoshis changeAmount : Int) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimage pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  outputSatoshis ≥ 1 ∧
  ∃ (oldOwner : ByteArray) (oldBal oldMerge : Int) (stBytes outBytes chgBytes : ByteArray),
    deserializeStateChecked props true codePart pre =
      .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBal), ("mergeBalance", .vBigint oldMerge)] ∧
    Crypto.checkSig sig oldOwner = true ∧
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
    (amount outputSatoshis changeAmount : Int) : Prop :=
  pre.size ≥ 156 ∧
  Crypto.checkPreimage pre = true ∧
  unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
  outputSatoshis ≥ 1 ∧
  amount > 0 ∧
  ∃ (oldOwner : ByteArray) (oldBal oldMerge : Int) (stRecip outRecip chgBytes : ByteArray),
    deserializeStateChecked props true codePart pre =
      .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBal), ("mergeBalance", .vBigint oldMerge)] ∧
    Crypto.checkSig sig oldOwner = true ∧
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

/-- Shipped multi-method `FungibleToken` contract matching `examples/ts/token-ft/FungibleTokenExample.runar.ts`. -/
def shippedFungibleTokenContract (tokenId : ByteArray) : SContractAST :=
  { contractName := "FungibleToken"
    properties :=
      [ { name := "owner", type := .pubKey, readonly := false }
      , { name := "balance", type := .bigint, readonly := false }
      , { name := "mergeBalance", type := .bigint, readonly := false }
      , { name := "tokenId", type := .byteString, readonly := true,
          initialValue := some (.bytes tokenId) } ]
    methods := [shippedFtTransferMethod, shippedFtSendMethod] }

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
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod) true codePart
      [("sig", .tBytes), ("to", .tBytes), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true) :
    ShippedFtSendSpec (shippedFungibleTokenContract tokenId).properties
      codePart pre sig to changePkh outputSatoshis changeAmount := by
  let c := shippedFungibleTokenContract tokenId
  have hSel : 1 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedFungibleTokenContract, shippedFtTransferMethod, shippedFtSendMethod]
  have hUses' : methodUsesCodePart (lowerStatefulContract c).methods c.properties
      (lowerStatefulMethodOf c ((c.methods.filter (·.isPublic))[1]'hSel)) = true := hUses
  have hMain := ast_to_script_statefulDispatch_acceptAgrees_lowS
    c bytes 1 hSel
    [("sig", .tBytes), ("to", .tBytes), ("outputSatoshis", .tInt),
     ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
    codePart sp
    { params := [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
                 ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
      props := initProps }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c true codePart shippedFtSendMethod
      [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
       ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      initProps []).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
                 ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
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
                  have hSigOk : Crypto.checkSig sig oldOwner = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig oldOwner
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkOwn,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSig sig oldOwner
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨rfl, by rw [← hSt4]⟩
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
                                rw [hSer] at hSt6; dsimp only at hSt6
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
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtTransferMethod) true codePart
      [("sig", .tBytes), ("to", .tBytes), ("amount", .tInt), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                   ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
                   ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true) :
    ShippedFtTransferSpec (shippedFungibleTokenContract tokenId).properties
      codePart pre sig to changePkh amount outputSatoshis changeAmount := by
  let c := shippedFungibleTokenContract tokenId
  have hSel : 0 < (c.methods.filter (·.isPublic)).length := by simp [c, shippedFungibleTokenContract, shippedFtTransferMethod, shippedFtSendMethod]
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
      props := initProps }
    initialStack
    hWF hVer hComp hSplit rfl (by rw [hFlag]; exact hOracle) (by rw [hUses']; exact hEntry)
  unfold acceptAgrees at hMain
  rw [hUses', toOption_isSome_eq_isOk_s] at hMain
  have hOk : (evalStatefulMethodAST c true codePart shippedFtTransferMethod
      [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
       ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
       ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      initProps []).isOk = true := hMain.mpr hAccept
  let props := c.properties
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                 ("outputSatoshis", .vBigint outputSatoshis), ("_changePKH", .vBytes changePkh),
                 ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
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
                  have hSigOk : Crypto.checkSig sig oldOwner = true ∧ p4.2 = s3 := by
                    have hCallSig := callBuiltin_checkSig codePart sig oldOwner
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkOwn,
                      hCallSig, Bind.bind, Except.bind] at hSt4
                    cases hCs : Crypto.checkSig sig oldOwner
                    · rw [hCs] at hSt4; cases hSt4
                    · rw [hCs] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨rfl, by rw [← hSt4]⟩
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
                                        rw [hSer] at hSt9; dsimp only at hSt9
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
                                              rw [hSer1] at hSt10; dsimp only at hSt10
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

/-! ## Part 5: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms shippedAuction_bid_compiled_accept_implies_spec
#audit_axioms shippedAuction_close_compiled_accept_implies_spec
#audit_axioms shippedSimpleNft_transfer_compiled_accept_implies_spec
#audit_axioms shippedSimpleNft_burn_compiled_accept_implies_spec
#audit_axioms shippedFt_send_compiled_accept_implies_spec
#audit_axioms shippedFt_transfer_compiled_accept_implies_spec

end ShippedContractInvariants
end CompSim
end RunarVerification.Stack
