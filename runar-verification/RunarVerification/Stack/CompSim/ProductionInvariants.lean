import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Stack.CompSim.StatefulConsensusHardening
import RunarVerification.AxiomAuditCmd

/-!
# Wave 30: Production Contract Security Invariants Over Verified Compiled Bitcoin Script Bytes

Machine-checked, **zero-compiler-axiom**, **zero-`sorry`**, **zero-`native_decide`**
formal proofs of domain security invariants directly over verified compiled Bitcoin Script
bytes (under BIP-62 `CLEANSTACK` + `MINIMALDATA`) for Rúnar's 4 flagship production
contract families:

1. **Hybrid secp256k1 + NIST P-256 Dual-Layer Wallet (`hybrid_p256_wallet_*`):**
   Universal over ALL `(ecdsaPkh, p256Pkh : ByteArray)`. Proves that a spend of the
   compiled locking script succeeds under BIP-62 `CLEANSTACK` **if and only if** BOTH:
   - `hash160(pubKey) = ecdsaPkh ∧ checkSig(sig, pubKey) = true` (secp256k1 tx binding), AND
   - `hash160(p256PubKey) = p256Pkh ∧ verifyECDSA_P256(p256Sig, p256PubKey, sig) = true`
     (NIST P-256 authorization over the exact secp256k1 signature bytes).
   Corollaries prove that breaking ONLY secp256k1 OR ONLY P-256 cannot spend funds.

2. **Stateful `TokenNFT` Owner-Only Transfer & Uniqueness (`tokenNft_compiled_cleanAccept_implies_owner_transfer`):**
   Universal over ALL `codePart`, `pre`, `newAmount`, `sig`, `newOwner`. Proves directly
   over the compiled locking script bytes under `CLEANSTACK` that every accepted spend:
   - Verifies `OP_PUSH_TX` (`checkPreimage pre = true`) locked to `SIGHASH_SINGLE|FORKID` (67),
   - Preserves satoshi value (`newAmount ≥ extractAmount pre`),
   - Deserializes input state to `[("owner", oldOwner)]` and enforces **`checkSig sig oldOwner = true`**,
   - Commits `hashOutputs` to the single unique continuation state `[("owner", newOwner)]`.

3. **Stateful `Auction` Monotone-Bid & Deadline Enforcement (`auction_bid_compiled_cleanAccept_implies_monotone_bid_and_deadline`):**
   Universal over ALL `deadline`, `codePart`, `pre`, `newAmount`, `sig`, `bidder`, `bidAmount`.
   Proves directly over the compiled locking script bytes under `CLEANSTACK` that every accepted bid:
   - Verifies `OP_PUSH_TX` (`SINGLE|FORKID`) & bidder ECDSA signature (`checkSig sig bidder = true`),
   - Deserializes input `(oldBidder, oldBid)` and enforces **strict monotone bidding (`bidAmount > oldBid`)**,
   - Enforces **strict deadline (`extractLocktime pre < deadline`)**,
   - Commits `hashOutputs` to exact post-state `[("highestBidder", bidder), ("highestBid", bidAmount)]`.

4. **Stateful `TokenFT` Supply Conservation & Owner-Auth (`tokenFt_split_compiled_cleanAccept_implies_supply_conservation`):**
   Universal over ALL `codePart`, `pre`, `sig`, `to`, `amount`, `outSats`. Proves directly
   over the compiled multi-output locking script bytes under `CLEANSTACK` that every accepted
   2-output split spend:
   - Verifies `OP_PUSH_TX` (`SINGLE|FORKID`) and owner ECDSA signature (`checkSig sig oldOwner = true`),
   - Enforces `outSats ≥ 1 ∧ 0 < amount ∧ amount < oldBalance`,
   - Commits `hashOutputs` to `hash256(outRecipient ++ outChange)` encoding `(to, amount)` and
     `(oldOwner, oldBalance - amount)` with **exact supply conservation (`amount + (oldBalance - amount) = oldBalance`)** —
     proving no token inflation / no mint-from-nothing!

All headline theorems are gated by `#audit_axioms` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack.CompSim.ProductionInvariants

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Frontend

private theorem toOption_isSome_eq_isOk {ε α : Type} (e : Except ε α) :
    (Except.toOption e).isSome = e.isOk := by
  cases e <;> rfl

private theorem byteArray_toList_eq_iff (a b : ByteArray) :
    a.toList = b.toList ↔ a = b := by
  constructor
  · intro h
    rw [byteArray_toList_eq_data_toList, byteArray_toList_eq_data_toList] at h
    cases a; cases b
    simp only at h
    congr
    exact Array.ext' h
  · intro h; subst h; rfl

/-! ## 1. Universal Hybrid secp256k1 + NIST P-256 Dual-Layer Wallet -/

def hybridP256SpendMethod : MethodAST :=
  { name := "spend"
    params :=
      [ { name := "p256Sig", type := .byteString }
      , { name := "p256PubKey", type := .byteString }
      , { name := "sig", type := .sig }
      , { name := "pubKey", type := .pubKey } ]
    body :=
      [ .assert (.binOp "===" (.call "hash160" [.var "pubKey"]) (.prop "ecdsaPubKeyHash") (some "bytes"))
      , .assert (.call "checkSig" [.var "sig", .var "pubKey"])
      , .assert (.binOp "===" (.call "hash160" [.var "p256PubKey"]) (.prop "p256PubKeyHash") (some "bytes"))
      , .assert (.call "verifyECDSA_P256" [.var "sig", .var "p256Sig", .var "p256PubKey"]) ]
    isPublic := true }

def hybridP256WalletContract (ecdsaPkh p256Pkh : ByteArray) : ContractAST :=
  { contractName := "VerifiedHybridP256Wallet"
    properties :=
      [ { name := "ecdsaPubKeyHash", type := .addr, readonly := true,
          initialValue := some (.bytes ecdsaPkh) }
      , { name := "p256PubKeyHash", type := .byteString, readonly := true,
          initialValue := some (.bytes p256Pkh) } ]
    methods := [hybridP256SpendMethod] }

private theorem callBuiltin?_verifyECDSA_P256 (msg sig pk : ByteArray)
    (hSha32 : (Crypto.sha256 msg).size ≥ 32) :
    callBuiltin? "verifyECDSA_P256" [.vBytes msg, .vBytes sig, .vBytes pk] =
      .ok (some (.vBool (Crypto.verifyECDSA_P256 sig pk msg))) := by
  simp [callBuiltin?, Value.asBytes?, pure, Except.pure, hSha32]

private theorem hybridP256_ast_eval_isOk_iff
    (ecdsaPkh p256Pkh p256Sig p256PubKey sig pubKey : ByteArray)
    (hSha32 : (Crypto.sha256 sig).size ≥ 32) :
    (evalMethodAST Lower.defaultInlineBudget (hybridP256WalletContract ecdsaPkh p256Pkh)
      hybridP256SpendMethod
      [("p256Sig", .vBytes p256Sig), ("p256PubKey", .vBytes p256PubKey),
       ("sig", .vBytes sig), ("pubKey", .vBytes pubKey)]
      [("ecdsaPubKeyHash", .vBytes ecdsaPkh), ("p256PubKeyHash", .vBytes p256Pkh)]).isOk = true ↔
    (Crypto.hash160 pubKey = ecdsaPkh ∧
     Crypto.checkSig sig pubKey = true ∧
     Crypto.hash160 p256PubKey = p256Pkh ∧
     Crypto.verifyECDSA_P256 p256Sig p256PubKey sig = true) := by
  let c := hybridP256WalletContract ecdsaPkh p256Pkh
  let s0 : ASTState :=
    { params := [("p256Sig", .vBytes p256Sig), ("p256PubKey", .vBytes p256PubKey),
                 ("sig", .vBytes sig), ("pubKey", .vBytes pubKey)]
      props := [("ecdsaPubKeyHash", .vBytes ecdsaPkh), ("p256PubKeyHash", .vBytes p256Pkh)]
      locals := [] }
  have hCall1 : callBuiltin? "hash160" [.vBytes pubKey] = .ok (some (.vBytes (Crypto.hash160 pubKey))) := rfl
  have hCall2 : callBuiltin? "checkSig" [.vBytes sig, .vBytes pubKey] =
      .ok (some (.vBool (Crypto.checkSig sig pubKey))) := rfl
  have hCall3 : callBuiltin? "hash160" [.vBytes p256PubKey] = .ok (some (.vBytes (Crypto.hash160 p256PubKey))) := rfl
  have hCall4 := callBuiltin?_verifyECDSA_P256 sig p256Sig p256PubKey hSha32
  have hBin1 : evalBinOp "===" (.vBytes (Crypto.hash160 pubKey)) (.vBytes ecdsaPkh) (some "bytes") =
      .ok (.vBool (decide ((Crypto.hash160 pubKey).toList = ecdsaPkh.toList))) := rfl
  have hBin2 : evalBinOp "===" (.vBytes (Crypto.hash160 p256PubKey)) (.vBytes p256Pkh) (some "bytes") =
      .ok (.vBool (decide ((Crypto.hash160 p256PubKey).toList = p256Pkh.toList))) := rfl
  have hSt1 : evalStmtFuel c.methods Lower.defaultInlineBudget s0
      (.assert (.binOp "===" (.call "hash160" [.var "pubKey"]) (.prop "ecdsaPubKeyHash") (some "bytes"))) =
      if decide ((Crypto.hash160 pubKey).toList = ecdsaPkh.toList) then .ok (none, s0) else .error .assertFailed := by
    simp only [evalStmtFuel, evalExprFuel, evalExprsFuel,
      ASTState.lookupLocal, ASTState.lookupParam, ASTState.lookupProp,
      s0, List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
    rw [hCall1]; dsimp only
    rw [hBin1]; dsimp only
    cases decide ((Crypto.hash160 pubKey).toList = ecdsaPkh.toList) <;> rfl
  have hSt2 : evalStmtFuel c.methods Lower.defaultInlineBudget s0
      (.assert (.call "checkSig" [.var "sig", .var "pubKey"])) =
      if Crypto.checkSig sig pubKey then .ok (none, s0) else .error .assertFailed := by
    simp only [evalStmtFuel, evalExprFuel, evalExprsFuel,
      ASTState.lookupLocal, ASTState.lookupParam,
      s0, List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
    rw [hCall2]; dsimp only
    cases Crypto.checkSig sig pubKey <;> rfl
  have hSt3 : evalStmtFuel c.methods Lower.defaultInlineBudget s0
      (.assert (.binOp "===" (.call "hash160" [.var "p256PubKey"]) (.prop "p256PubKeyHash") (some "bytes"))) =
      if decide ((Crypto.hash160 p256PubKey).toList = p256Pkh.toList) then .ok (none, s0) else .error .assertFailed := by
    simp only [evalStmtFuel, evalExprFuel, evalExprsFuel,
      ASTState.lookupLocal, ASTState.lookupParam, ASTState.lookupProp,
      s0, List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
    rw [hCall3]; dsimp only
    rw [hBin2]; dsimp only
    cases decide ((Crypto.hash160 p256PubKey).toList = p256Pkh.toList) <;> rfl
  have hSt4 : evalStmtFuel c.methods Lower.defaultInlineBudget s0
      (.assert (.call "verifyECDSA_P256" [.var "sig", .var "p256Sig", .var "p256PubKey"])) =
      if Crypto.verifyECDSA_P256 p256Sig p256PubKey sig then .ok (none, s0) else .error .assertFailed := by
    simp only [evalStmtFuel, evalExprFuel, evalExprsFuel,
      ASTState.lookupLocal, ASTState.lookupParam,
      s0, List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
    rw [hCall4]
    generalize Crypto.verifyECDSA_P256 p256Sig p256PubKey sig = okP256
    cases okP256 <;> rfl
  change (evalStmtsFuel c.methods Lower.defaultInlineBudget s0 hybridP256SpendMethod.body).isOk = true ↔ _
  dsimp only [hybridP256SpendMethod]
  rw [evalStmtsFuel, hSt1]
  cases hH1 : decide ((Crypto.hash160 pubKey).toList = ecdsaPkh.toList) with
  | false =>
      have hNe : Crypto.hash160 pubKey ≠ ecdsaPkh := fun h => by rw [h] at hH1; simp at hH1
      simp [Bind.bind, Except.bind, Except.isOk, Except.toBool, hNe]
  | true =>
      have hEq1 : Crypto.hash160 pubKey = ecdsaPkh :=
        (byteArray_toList_eq_iff _ _).mp (of_decide_eq_true hH1)
      simp only [↓reduceIte, Bind.bind, Except.bind]
      rw [evalStmtsFuel, hSt2]
      cases hCs : Crypto.checkSig sig pubKey with
      | false => simp [Bind.bind, Except.bind, Except.isOk, Except.toBool, hEq1]
      | true =>
          simp only [↓reduceIte, Bind.bind, Except.bind]
          rw [evalStmtsFuel, hSt3]
          cases hH2 : decide ((Crypto.hash160 p256PubKey).toList = p256Pkh.toList) with
          | false =>
              have hNe2 : Crypto.hash160 p256PubKey ≠ p256Pkh := fun h => by rw [h] at hH2; simp at hH2
              simp [Bind.bind, Except.bind, Except.isOk, Except.toBool, hEq1, hNe2]
          | true =>
              have hEq2 : Crypto.hash160 p256PubKey = p256Pkh :=
                (byteArray_toList_eq_iff _ _).mp (of_decide_eq_true hH2)
              simp only [↓reduceIte, Bind.bind, Except.bind]
              rw [evalStmtsFuel, hSt4]
              generalize Crypto.verifyECDSA_P256 p256Sig p256PubKey sig = okP256
              cases okP256 <;> simp [Except.isOk, Except.toBool, hEq1, hEq2]

/-- **Wave 30 Headline Theorem 1 (Hybrid secp256k1 + NIST P-256 Dual-Layer Wallet Authorization):**
For EVERY `(ecdsaPkh, p256Pkh)`, EVERY compiled locking script `bytes` of
`hybridP256WalletContract ecdsaPkh p256Pkh`, and EVERY witness `(p256Sig, p256PubKey, sig, pubKey)`,
the compiled Bitcoin Script accepts under BIP-62 `CLEANSTACK` **if and only if** BOTH
secp256k1 (`hash160` + `OP_CHECKSIG`) AND NIST P-256 (`hash160` + `verifyECDSA_P256` over `sig`)
verify! -/
theorem hybrid_p256_wallet_compiled_cleanAccept_iff_dual_authorized
    (ecdsaPkh p256Pkh bytes p256Sig p256PubKey sig pubKey : ByteArray)
    (hWF : checkContractASTWF (hybridP256WalletContract ecdsaPkh p256Pkh) = true)
    (hVer : compSimCFVerifiedB (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)).methods
          (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)).properties
          (lowerMethod hybridP256SpendMethod)).ops))
      hybridP256SpendMethod.params.length = true)
    (hComp : Pipeline.compileSafe (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)) = .ok bytes)
    (hSha32 : (Crypto.sha256 sig).size ≥ 32) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes pubKey, .vBytes sig, .vBytes p256PubKey, .vBytes p256Sig], altstack := [] }) = true ↔
    (Crypto.hash160 pubKey = ecdsaPkh ∧
     Crypto.checkSig sig pubKey = true ∧
     Crypto.hash160 p256PubKey = p256Pkh ∧
     Crypto.verifyECDSA_P256 p256Sig p256PubKey sig = true) := by
  let c := hybridP256WalletContract ecdsaPkh p256Pkh
  let Γ0 : List (String × ValType) :=
    [("p256Sig", .tBytes), ("p256PubKey", .tBytes), ("sig", .tBytes), ("pubKey", .tBytes)]
  let initAnf : State :=
    { params := [("p256Sig", .vBytes p256Sig), ("p256PubKey", .vBytes p256PubKey),
                 ("sig", .vBytes sig), ("pubKey", .vBytes pubKey)]
      props := [("ecdsaPubKeyHash", .vBytes ecdsaPkh), ("p256PubKeyHash", .vBytes p256Pkh)] }
  let initStk : StackState :=
    { stack := [.vBytes pubKey, .vBytes sig, .vBytes p256PubKey, .vBytes p256Sig], altstack := [] }
  have hPub : c.methods.filter (·.isPublic) = [hybridP256SpendMethod] := rfl
  have hΓ0 : initialParamTypes? (lowerMethod hybridP256SpendMethod).params = some Γ0 := rfl
  have hInv : StackInv ((lowerMethod hybridP256SpendMethod).params.map (fun q => some q.name)).reverse
      initAnf initStk := by
    refine ⟨rfl, ?_, rfl⟩
    intro i name hi
    cases i with
    | zero =>
        change some (some "pubKey") = some (some name) at hi
        injection hi with h1; injection h1 with h2; subst h2; rfl
    | succ j => cases j with
      | zero =>
          change some (some "sig") = some (some name) at hi
          injection hi with h1; injection h1 with h2; subst h2; rfl
      | succ k => cases k with
        | zero =>
            change some (some "p256PubKey") = some (some name) at hi
            injection hi with h1; injection h1 with h2; subst h2; rfl
        | succ l => cases l with
          | zero =>
              change some (some "p256Sig") = some (some name) at hi
              injection hi with h1; injection h1 with h2; subst h2; rfl
          | succ m => simp [lowerMethod, hybridP256SpendMethod] at hi
  have hT : TypedEnv Γ0 initAnf := by
    intro nm t ht
    simp only [Γ0, lookupType, List.find?] at ht
    split at ht
    · rename_i hEq
      have hNm : nm = "p256Sig" := (beq_iff_eq.mp hEq).symm
      subst hNm; cases ht
      exact ⟨.vBytes p256Sig, rfl, trivial⟩
    · split at ht
      · rename_i hEq
        have hNm : nm = "p256PubKey" := (beq_iff_eq.mp hEq).symm
        subst hNm; cases ht
        exact ⟨.vBytes p256PubKey, rfl, trivial⟩
      · split at ht
        · rename_i hEq
          have hNm : nm = "sig" := (beq_iff_eq.mp hEq).symm
          subst hNm; cases ht
          exact ⟨.vBytes sig, rfl, trivial⟩
        · split at ht
          · rename_i hEq
            have hNm : nm = "pubKey" := (beq_iff_eq.mp hEq).symm
            subst hNm; cases ht
            exact ⟨.vBytes pubKey, rfl, trivial⟩
          · simp at ht
  have hProps : PropsMatch c.properties initAnf := by
    intro n prop hp
    change ([({ name := "ecdsaPubKeyHash", type := .addr, readonly := true,
                initialValue := some (.bytes ecdsaPkh) } : ANFProperty),
             ({ name := "p256PubKeyHash", type := .byteString, readonly := true,
                initialValue := some (.bytes p256Pkh) } : ANFProperty)].find? (·.name = n)) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i hEq
      have hN : n = "ecdsaPubKeyHash" := (decide_eq_true_eq.mp hEq).symm
      subst hN; cases hp
      exact ⟨.vBytes ecdsaPkh, rfl, rfl⟩
    · split at hp
      · rename_i hEq
        have hN : n = "p256PubKeyHash" := (decide_eq_true_eq.mp hEq).symm
        subst hN; cases hp
        exact ⟨.vBytes p256Pkh, rfl, rfl⟩
      · simp at hp
  have hParams : ParamsBound (hybridP256SpendMethod.params.map (·.name)) initAnf := by
    intro nm hnm
    change nm ∈ ["p256Sig", "p256PubKey", "sig", "pubKey"] at hnm
    simp at hnm
    rcases hnm with rfl | rfl | rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hAgrees :=
    (ast_to_script_cf_cleanStack_acceptAgrees c hybridP256SpendMethod Γ0 bytes initAnf initStk
      hWF hPub hVer hClean hΓ0 hComp hInv rfl hT hProps hParams).1
  unfold acceptAgreesClean at hAgrees
  rw [toOption_isSome_eq_isOk] at hAgrees
  rw [← hAgrees]
  exact hybridP256_ast_eval_isOk_iff ecdsaPkh p256Pkh p256Sig p256PubKey sig pubKey hSha32

/-- Defense-in-depth corollary: even if secp256k1 is forged, an invalid P-256 signature
is unconditionally rejected by the compiled Bitcoin Script under BIP-62 `CLEANSTACK`. -/
theorem hybrid_p256_wallet_rejects_broken_p256
    (ecdsaPkh p256Pkh bytes p256Sig p256PubKey sig pubKey : ByteArray)
    (hWF : checkContractASTWF (hybridP256WalletContract ecdsaPkh p256Pkh) = true)
    (hVer : compSimCFVerifiedB (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)).methods
          (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)).properties
          (lowerMethod hybridP256SpendMethod)).ops))
      hybridP256SpendMethod.params.length = true)
    (hComp : Pipeline.compileSafe (lowerContract (hybridP256WalletContract ecdsaPkh p256Pkh)) = .ok bytes)
    (hSha32 : (Crypto.sha256 sig).size ≥ 32)
    (hBadP256 : Crypto.verifyECDSA_P256 p256Sig p256PubKey sig = false) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes pubKey, .vBytes sig, .vBytes p256PubKey, .vBytes p256Sig], altstack := [] }) = false := by
  cases hAcc : scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes pubKey, .vBytes sig, .vBytes p256PubKey, .vBytes p256Sig], altstack := [] }) with
  | false => rfl
  | true =>
      have ⟨_, _, _, hOk⟩ :=
        (hybrid_p256_wallet_compiled_cleanAccept_iff_dual_authorized
          ecdsaPkh p256Pkh bytes p256Sig p256PubKey sig pubKey hWF hVer hClean hComp hSha32).mp hAcc
      rw [hBadP256] at hOk; cases hOk

/-! ## Shared Stateful Prologue Helpers (`checkPreimage` + `extractSigHashType === 67`) -/

private theorem serializeStatePropsChecked_congr (props : List ANFProperty)
    (s1 s2 : ANF.Eval.State)
    (hAgree : ∀ p ∈ props.filter (fun p => !p.readonly), s1.lookupProp p.name = s2.lookupProp p.name) :
    serializeStatePropsChecked props s1 = serializeStatePropsChecked props s2 := by
  unfold serializeStatePropsChecked
  suffices ∀ (ps : List ANFProperty) (acc : ByteArray),
      (∀ p ∈ ps, s1.lookupProp p.name = s2.lookupProp p.name) →
      serializeStatePropsChecked.go s1 acc ps = serializeStatePropsChecked.go s2 acc ps from
    this _ _ hAgree
  intro ps
  induction ps with
  | nil => intro _ _; rfl
  | cons p rest ih =>
      intro acc hA
      simp only [serializeStatePropsChecked.go, hA p (List.mem_cons_self ..)]
      cases serializeStateFieldChecked p _ with
      | error e => rfl
      | ok enc => exact ih _ (fun q hq => hA q (List.mem_cons_of_mem _ hq))

private theorem lookupProp_setProp_ne (s : SASTState) (k nm : String) (v : Value) (hne : k ≠ nm) :
    (s.setProp k v).lookupProp nm = s.lookupProp nm := by
  unfold SASTState.setProp SASTState.lookupProp
  have hbeq : (k == nm) = false := beq_false_of_ne hne
  simp only [List.find?_cons, hbeq]
  suffices h : (s.props.filter (·.fst != k)).find? (·.fst == nm) = s.props.find? (·.fst == nm) by
    rw [h]
  induction s.props with
  | nil => rfl
  | cons kv ks ih =>
      rw [List.filter_cons, List.find?_cons]
      cases hEq : (kv.fst == nm) with
      | true =>
          have hK : kv.fst = nm := eq_of_beq hEq
          have hBne : (kv.fst != k) = true := by
            rw [hK]; exact bne_iff_ne.mpr (fun h => hne h.symm)
          simp [hBne, hEq]
      | false =>
          cases hBne : (kv.fst != k) with
          | true => simp [hEq, ih]
          | false => simp [ih]

private theorem step1_checkPreimage_flag_ok (props : List ANFProperty) (codePart pre : ByteArray)
    (flag : Option Nat) (sMethods : List SMethodAST) (s0 : SASTState) (p1 : Option Value × SASTState)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") flag)) = .ok p1) :
    pre.size ≥ 156 ∧ Crypto.checkPreimageTx s0.txCtx pre = true ∧ p1.2 = s0 := by
  simp only [evalSStmt, evalSExpr, hLoc, hPar, Value.asBytes?, Bind.bind, Except.bind] at hSt1
  cases hCP : Crypto.checkPreimageTx s0.txCtx pre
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

private theorem step1_checkPreimage_ok (props : List ANFProperty) (codePart pre : ByteArray)
    (sMethods : List SMethodAST) (s0 : SASTState) (p1 : Option Value × SASTState)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") (some 67))) = .ok p1) :
    pre.size ≥ 156 ∧ Crypto.checkPreimageTx s0.txCtx pre = true ∧ p1.2 = s0 :=
  step1_checkPreimage_flag_ok props codePart pre (some 67) sMethods s0 p1 hLoc hPar hSt1

private theorem step2_sighash_ok (props : List ANFProperty) (codePart pre : ByteArray)
    (flagVal : Int) (sMethods : List SMethodAST) (s0 : SASTState) (p2 : Option Value × SASTState)
    (hSz156 : pre.size ≥ 156)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt2 : evalSStmt props true codePart sMethods s0
      (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit flagVal))) = .ok p2) :
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = flagVal ∧ p2.2 = s0 := by
  have hCallSH : callBuiltinStateful? codePart "extractSigHashType" [.vBytes pre] s0.txCtx (props.any (fun p => !p.readonly)) =
      .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size)))) := by
    have hNotLt : ¬ (pre.size < 4) := by omega
    have hStarts : ("extractSigHashType" : String).startsWith "extract" = true := by decide +kernel
    unfold callBuiltinStateful?
    rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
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

private theorem step2_sighash67_ok (props : List ANFProperty) (codePart pre : ByteArray)
    (sMethods : List SMethodAST) (s0 : SASTState) (p2 : Option Value × SASTState)
    (hSz156 : pre.size ≥ 156)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt2 : evalSStmt props true codePart sMethods s0
      (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))) = .ok p2) :
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧ p2.2 = s0 :=
  step2_sighash_ok props codePart pre 67 sMethods s0 p2 hSz156 hLoc hPar hSt2

/-! ## 2. Stateful `TokenNFT` Owner-Only Transfer & State Commitment Invariant -/

def tokenNftTransferMethod : SMethodAST :=
  { name := "transfer"
    params := [{ name := "sig", type := .sig }, { name := "newOwner", type := .pubKey }]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .updateProp "owner" (.var "newOwner") ]
    isPublic := true
    continuation := .autoSingleForkId }

def tokenNftContract : SContractAST :=
  { contractName := "VerifiedTokenNFT"
    properties :=
      [ { name := "owner", type := .pubKey, readonly := false } ]
    methods := [tokenNftTransferMethod] }

private theorem deserializeFixed_singlePubKey_shape
    (codePart pre : ByteArray) (decoded : List (String × Value))
    (hSz156 : pre.size ≥ 156)
    (hDec : deserializeStateChecked tokenNftContract.properties true codePart pre = .ok decoded) :
    ∃ oldOwner : ByteArray, decoded = [("owner", .vBytes oldOwner)] := by
  have hFixed : deserializeStateChecked tokenNftContract.properties true codePart pre =
      deserializeFixedStateChecked tokenNftContract.properties pre := rfl
  rw [hFixed] at hDec
  have hNotLt156 : ¬ (pre.size < 156) := by omega
  unfold deserializeFixedStateChecked at hDec
  simp only [tokenNftContract, List.filter, Bool.not_false, hNotLt156, ↓reduceIte,
    List.foldl, statePropFixedSize, Nat.zero_add] at hDec
  split at hDec
  · cases hDec
  · simp only [splitFixedStateFields, statePropIsNumeric, Bool.false_eq_true, ↓reduceIte,
      Except.ok.injEq] at hDec
    exact ⟨_, hDec.symm⟩

private theorem tokenNft_ast_accept_implies
    (codePart pre sig newOwner : ByteArray) (newAmount : Int) (initProps : List (String × Value))
    (hOk : (evalStatefulMethodAST tokenNftContract true codePart tokenNftTransferMethod
      [("sig", .vBytes sig), ("newOwner", .vBytes newOwner),
       ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      initProps).isOk = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldOwner stateBytes outBytes : ByteArray),
      deserializeStateChecked tokenNftContract.properties true codePart pre =
        .ok [("owner", .vBytes oldOwner)] ∧
      Crypto.checkSig sig oldOwner = true ∧
      serializeStatePropsChecked tokenNftContract.properties
        { props := [("owner", .vBytes newOwner)] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
  let props := tokenNftContract.properties
  have hHS : (props.any (fun p => !p.readonly)) = true := rfl
  let sMethods := tokenNftContract.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("newOwner", .vBytes newOwner),
                 ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
  have hExp : expandStatefulBody tokenNftTransferMethod =
      [ .assert (.checkPreimage (.var "txPreimage") (some 67))
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .updateProp "owner" (.var "newOwner")
      , .varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])
      , .assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))
      , .varDecl "___ep_stScr" .getStateScript
      , .varDecl "___ep_stOut"
          (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])
      , .assert (.binOp "===" (.call "hash256" [.var "___ep_stOut"])
          (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBody tokenNftTransferMethod)).isOk = true at hOk
  rw [hExp] at hOk
  -- Step 1: assert(checkPreimage(txPreimage, 67))
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") (some 67))) with
  | error e => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hSz156, hCheckPre, hS1Eq⟩ :=
        step1_checkPreimage_ok props codePart pre sMethods s0 p1 rfl rfl hSt1
      rw [hS1Eq] at hOk
      -- Step 2: assert(extractSigHashType(txPreimage) === 67)
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))) with
      | error e => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSH67, hS2Eq⟩ :=
            step2_sighash67_ok props codePart pre sMethods s0 p2 hSz156 rfl rfl hSt2
          rw [hS2Eq] at hOk
          -- Step 3: deserializeState(txPreimage)
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error e => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              have hDecRaw : ∃ decoded, deserializeStateChecked props true codePart pre = .ok decoded ∧
                  p3.2 = decoded.foldl (fun st (nm, val) => st.setProp nm val) s0 := by
                simp only [evalSStmt, evalSExpr, s0, SASTState.lookupLocal, SASTState.lookupParam,
                  List.find?, Option.map, String.reduceBEq, Value.asBytes?, Bind.bind, Except.bind] at hSt3
                cases hD : deserializeStateChecked props true codePart pre with
                | error e => rw [hD] at hSt3; cases hSt3
                | ok dec => rw [hD] at hSt3; simp only [Except.ok.injEq] at hSt3; exact ⟨dec, rfl, by rw [← hSt3]⟩
              obtain ⟨decoded, hDecRawEq, hS3Eq⟩ := hDecRaw
              obtain ⟨oldOwner, hDecShape⟩ := deserializeFixed_singlePubKey_shape codePart pre decoded hSz156 hDecRawEq
              subst hDecShape
              rw [hS3Eq] at hOk
              let s3 := s0.setProp "owner" (.vBytes oldOwner)
              change (evalSStmts props true codePart sMethods s3 _).isOk = true at hOk
              -- Step 4: assert(checkSig(sig, this.owner))
              rw [evalSStmts.eq_3] at hOk
              cases hSt4 : evalSStmt props true codePart sMethods s3
                  (.assert (.call "checkSig" [.var "sig", .prop "owner"])) with
              | error e => simp [hSt4, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p4 =>
                  simp only [hSt4, Bind.bind, Except.bind] at hOk
                  have hCallCS : callBuiltinStateful? codePart "checkSig" [.vBytes sig, .vBytes oldOwner] =
                      .ok (some (.vBool (Crypto.checkSig sig oldOwner))) := by
                    have hNS : ("checkSig" : String).startsWith "extract" = false := by decide +kernel
                    unfold callBuiltinStateful?; rw [hNS]; rfl
                  have hAuth : Crypto.checkSig sig oldOwner = true ∧ p4.2 = s3 := by
                    simp only [evalSStmt, evalSExpr, evalSExprs, s3, s0, SASTState.setProp,
                      SASTState.lookupLocal, SASTState.lookupParam, SASTState.lookupProp,
                      List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hSt4
                    rw [hCallCS] at hSt4; dsimp only at hSt4
                    cases hC : Crypto.checkSig sig oldOwner with
                    | false => rw [hC] at hSt4; cases hSt4
                    | true => rw [hC] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨rfl, by rw [← hSt4]; rfl⟩
                  obtain ⟨hSigOk, hS4Eq⟩ := hAuth
                  rw [hS4Eq] at hOk
                  -- Step 5: updateProp "owner" (.var "newOwner")
                  rw [evalSStmts.eq_3] at hOk
                  have hSt5 : evalSStmt props true codePart sMethods s3 (.updateProp "owner" (.var "newOwner")) =
                      .ok (none, s3.setProp "owner" (.vBytes newOwner)) := by
                    simp only [evalSStmt, evalSExpr, s3, s0, SASTState.setProp,
                      SASTState.lookupLocal, SASTState.lookupParam,
                      List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
                  rw [hSt5] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                  let s5 := s3.setProp "owner" (.vBytes newOwner)
                  -- Step 6: varDecl "___ep_inAmt" (extractAmount(txPreimage))
                  rw [evalSStmts.eq_3] at hOk
                  have hNotLt52 : ¬ (pre.size < 52) := by omega
                  have hCallAmt : callBuiltinStateful? codePart "extractAmount" [.vBytes pre] =
                      .ok (some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                    have hStarts : ("extractAmount" : String).startsWith "extract" = true := by decide +kernel
                    unfold callBuiltinStateful?
                    rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt52, ↓reduceIte]
                  have hSt6 : evalSStmt props true codePart sMethods s5
                      (.varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])) =
                      .ok (none, s5.setLocal "___ep_inAmt"
                        (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                    simp only [evalSStmt, evalSExpr, evalSExprs, s5, s3, s0, SASTState.setProp,
                      SASTState.lookupLocal, SASTState.lookupParam,
                      List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS]
                    rw [hCallAmt]
                  rw [hSt6] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                  let s6 := s5.setLocal "___ep_inAmt"
                    (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))
                  change (evalSStmts props true codePart sMethods s6 _).isOk = true at hOk
                  -- Step 7: assert(_newAmount >= ___ep_inAmt)
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt7 : evalSStmt props true codePart sMethods s6
                      (.assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))) with
                  | error e => simp [hSt7, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p7 =>
                      simp only [hSt7, Bind.bind, Except.bind] at hOk
                      have hAmtOk : newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧ p7.2 = s6 := by
                        simp only [evalSStmt, evalSExpr, s6, s5, s3, s0, SASTState.setLocal, SASTState.setProp,
                          SASTState.lookupLocal, SASTState.lookupParam,
                          List.find?, Option.map, String.reduceBEq, evalBinOp, Pure.pure, Except.pure,
                          Bind.bind, Except.bind] at hSt7
                        cases hGe : decide (newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))) with
                        | false => rw [hGe] at hSt7; cases hSt7
                        | true => rw [hGe] at hSt7; simp only [Except.ok.injEq] at hSt7; exact ⟨of_decide_eq_true hGe, by rw [← hSt7]; rfl⟩
                      obtain ⟨hNewAmtGe, hS7Eq⟩ := hAmtOk
                      rw [hS7Eq] at hOk
                      -- Step 8: varDecl "___ep_stScr" getStateScript
                      rw [evalSStmts.eq_3] at hOk
                      cases hSt8 : evalSStmt props true codePart sMethods s6 (.varDecl "___ep_stScr" .getStateScript) with
                      | error e => simp [hSt8, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p8 =>
                          simp only [hSt8, Bind.bind, Except.bind] at hOk
                          have hScr : ∃ stateBytes,
                              serializeStatePropsChecked props s6.toPropsOnlyAnf = .ok stateBytes ∧
                              p8.2 = s6.setLocal "___ep_stScr" (.vBytes stateBytes) := by
                            simp only [evalSStmt, evalSExpr, Bind.bind, Except.bind] at hSt8
                            cases hSer : serializeStatePropsChecked props s6.toPropsOnlyAnf with
                            | error e => rw [hSer] at hSt8; cases hSt8
                            | ok sb => rw [hSer] at hSt8; simp only [Except.ok.injEq] at hSt8; exact ⟨sb, rfl, by rw [← hSt8]⟩
                          obtain ⟨stateBytes, hSerEq, hS8Eq⟩ := hScr
                          have hSerCanon :
                              serializeStatePropsChecked props { props := [("owner", .vBytes newOwner)] } = .ok stateBytes := by
                            exact hSerEq
                          rw [hS8Eq] at hOk
                          let s8 := s6.setLocal "___ep_stScr" (.vBytes stateBytes)
                          change (evalSStmts props true codePart sMethods s8 _).isOk = true at hOk
                          -- Step 9: varDecl "___ep_stOut" (computeStateOutput(...))
                          rw [evalSStmts.eq_3] at hOk
                          cases hSt9 : evalSStmt props true codePart sMethods s8
                              (.varDecl "___ep_stOut"
                                (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])) with
                          | error e => simp [hSt9, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                          | ok p9 =>
                              simp only [hSt9, Bind.bind, Except.bind] at hOk
                              have hCallCSO :
                                  callBuiltinStateful? codePart "computeStateOutput"
                                    [.vBytes pre, .vBytes stateBytes, .vBigint newAmount] =
                                  (do let ob ← computeStateOutputChecked codePart stateBytes newAmount
                                      Except.ok (some (.vBytes ob))) := by
                                have hNS : ("computeStateOutput" : String).startsWith "extract" = false := by decide +kernel
                                unfold callBuiltinStateful?; rw [hNS]; rfl
                              have hOut : ∃ outBytes,
                                  computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
                                  p9.2 = s8.setLocal "___ep_stOut" (.vBytes outBytes) := by
                                simp only [evalSStmt, evalSExpr, evalSExprs, s8, s6, s5, s3, s0,
                                  SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, SASTState.lookupParam,
                                  List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hSt9
                                rw [hCallCSO] at hSt9; dsimp only [Bind.bind, Except.bind] at hSt9
                                cases hCSO : computeStateOutputChecked codePart stateBytes newAmount with
                                | error e => rw [hCSO] at hSt9; cases hSt9
                                | ok ob => rw [hCSO] at hSt9; injection hSt9 with hEq; exact ⟨ob, rfl, by rw [← hEq]; rfl⟩
                              obtain ⟨outBytes, hOutEq, hS9Eq⟩ := hOut
                              rw [hS9Eq] at hOk
                              let s9 := s8.setLocal "___ep_stOut" (.vBytes outBytes)
                              -- Step 10: assert(hash256(___ep_stOut) === extractOutputHash(txPreimage))
                              rw [evalSStmts.eq_2] at hOk
                              have hCallH : callBuiltinStateful? codePart "hash256" [.vBytes outBytes] =
                                  .ok (some (.vBytes (Crypto.hash256 outBytes))) := by
                                have hNS : ("hash256" : String).startsWith "extract" = false := by decide +kernel
                                unfold callBuiltinStateful?; rw [hNS]; rfl
                              have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] =
                                  .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
                                have hNotLt40 : ¬ (pre.size < 40) := by omega
                                have hStarts : ("extractOutputHash" : String).startsWith "extract" = true := by decide +kernel
                                unfold callBuiltinStateful?
                                rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt40, ↓reduceIte]
                              have hBinH : evalBinOp "===" (.vBytes (Crypto.hash256 outBytes))
                                  (.vBytes (pre.extract (pre.size - 40) (pre.size - 8))) (some "bytes") =
                                  .ok (.vBool (decide ((Crypto.hash256 outBytes).toList =
                                    (pre.extract (pre.size - 40) (pre.size - 8)).toList))) := rfl
                              have hHashMatch : Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
                                simp only [evalSStmt, evalSExpr, evalSExprs, s8, s6, s5, s3, s0,
                                  SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, SASTState.lookupParam,
                                  List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hOk
                                rw [hCallH] at hOk; dsimp only at hOk
                                rw [hCallOH] at hOk; dsimp only at hOk
                                rw [hBinH] at hOk; dsimp only at hOk
                                cases hEqH : decide ((Crypto.hash256 outBytes).toList =
                                    (pre.extract (pre.size - 40) (pre.size - 8)).toList)
                                · rw [hEqH] at hOk; cases hOk
                                · exact (byteArray_toList_eq_iff _ _).mp (of_decide_eq_true hEqH)
                              exact ⟨hSz156, hCheckPre, hSH67, hNewAmtGe, oldOwner, stateBytes, outBytes,
                                     hDecRawEq, hSigOk, hSerCanon, hOutEq, hHashMatch⟩

/-- **Wave 30 Headline Theorem 2 (`TokenNFT` Owner-Only Transfer & State Commitment Invariant):**
Directly on verified compiled Bitcoin Script bytes of `tokenNftContract` under BIP-62
`CLEANSTACK` + `MINIMALDATA`: every accepted spend proves `OP_PUSH_TX` (`SINGLE|FORKID`),
F-024 value preservation, **current owner's valid ECDSA signature**, and exact single-output
continuation transferring `owner ↦ newOwner`! -/
theorem tokenNft_compiled_cleanAccept_implies_owner_transfer
    (codePart bytes pre sig newOwner : ByteArray) (newAmount : Int) (sp : StatefulBodySplit)
    (initProps : List (String × Value)) (initialStack : StackState)
    (hWF : checkSContractASTWF tokenNftContract = true)
    (hVer : compSimStatefulLowSVerifiedB (lowerStatefulContract tokenNftContract) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf tokenNftContract tokenNftTransferMethod).body = some sp)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hClean : checkStatefulCleanStackMethod
      (lowerStatefulContract tokenNftContract)
      (lowerStatefulMethodOf tokenNftContract tokenNftTransferMethod) sp.flag = true)
    (hUses : methodUsesCodePart
      (lowerStatefulContract tokenNftContract).methods
      tokenNftContract.properties
      (lowerStatefulMethodOf tokenNftContract tokenNftTransferMethod) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract tokenNftContract) = .ok bytes)
    (hOracle : PushTxOracleConsistent 67)
    (hEntry : StatefulEntryInv
      (lowerStatefulContract tokenNftContract)
      (lowerStatefulMethodOf tokenNftContract tokenNftTransferMethod)
      true codePart
      [("sig", .tBytes), ("newOwner", .tBytes), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("newOwner", .vBytes newOwner),
                   ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initialStack) = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldOwner stateBytes outBytes : ByteArray),
      deserializeStateChecked tokenNftContract.properties true codePart pre =
        .ok [("owner", .vBytes oldOwner)] ∧
      Crypto.checkSig sig oldOwner = true ∧
      serializeStatePropsChecked tokenNftContract.properties
        { props := [("owner", .vBytes newOwner)] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
  have hMain :=
    ast_to_script_stateful_cleanStack_lowS
      tokenNftContract tokenNftTransferMethod
      [("sig", .tBytes), ("newOwner", .tBytes), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      codePart bytes sp
      { params := [("sig", .vBytes sig), ("newOwner", .vBytes newOwner),
                   ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack
      hWF rfl hVer hSplit hClean rfl hComp
      (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle)
      (by rw [hUses]; exact hEntry)
  have hAgrees := hMain.1
  unfold acceptAgreesClean at hAgrees
  rw [hUses, toOption_isSome_eq_isOk] at hAgrees
  have hAstOk : (evalStatefulMethodAST tokenNftContract true codePart tokenNftTransferMethod
      [("sig", .vBytes sig), ("newOwner", .vBytes newOwner),
       ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      initProps).isOk = true :=
    hAgrees.mpr hAccept
  exact tokenNft_ast_accept_implies codePart pre sig newOwner newAmount initProps hAstOk

/-! ## 3. Stateful `Auction` Monotone-Bid & Deadline Enforcement Invariant -/

def auctionBidMethod : SMethodAST :=
  { name := "bid"
    params :=
      [ { name := "sig", type := .sig }
      , { name := "bidder", type := .pubKey }
      , { name := "bidAmount", type := .bigint } ]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .var "bidder"])
      , .assert (.binOp ">" (.var "bidAmount") (.prop "highestBid"))
      , .assert (.binOp "<" (.call "extractLocktime" [.var "txPreimage"]) (.prop "deadline"))
      , .updateProp "highestBidder" (.var "bidder")
      , .updateProp "highestBid" (.var "bidAmount") ]
    isPublic := true
    continuation := .autoSingleForkId }

def auctionContract (deadline : Int) : SContractAST :=
  { contractName := "VerifiedAuction"
    properties :=
      [ { name := "highestBidder", type := .pubKey, readonly := false }
      , { name := "highestBid", type := .bigint, readonly := false }
      , { name := "deadline", type := .bigint, readonly := true,
          initialValue := some (.int deadline) } ]
    methods := [auctionBidMethod] }

private theorem deserializeFixed_auction_shape
    (deadline : Int) (codePart pre : ByteArray) (decoded : List (String × Value))
    (hSz156 : pre.size ≥ 156)
    (hDec : deserializeStateChecked (auctionContract deadline).properties true codePart pre = .ok decoded) :
    ∃ (oldBidder : ByteArray) (oldBid : Int),
      decoded = [("highestBidder", .vBytes oldBidder), ("highestBid", .vBigint oldBid)] := by
  have hFixed : deserializeStateChecked (auctionContract deadline).properties true codePart pre =
      deserializeFixedStateChecked (auctionContract deadline).properties pre := rfl
  rw [hFixed] at hDec
  have hNotLt156 : ¬ (pre.size < 156) := by omega
  unfold deserializeFixedStateChecked at hDec
  simp only [auctionContract, List.filter, Bool.not_false, Bool.not_true, hNotLt156, ↓reduceIte,
    List.foldl, statePropFixedSize, Nat.zero_add] at hDec
  split at hDec
  · cases hDec
  · unfold splitFixedStateFields at hDec
    dsimp only [statePropFixedSize, statePropIsNumeric] at hDec
    split at hDec
    · cases hDec
    · simp only [splitFixedStateFields, statePropIsNumeric, Bool.false_eq_true, ↓reduceIte,
        Except.ok.injEq] at hDec
      exact ⟨_, _, hDec.symm⟩

private theorem auction_ast_accept_implies
    (deadline : Int) (codePart pre sig bidder : ByteArray) (bidAmount newAmount : Int)
    (initProps : List (String × Value))
    (hDeadlineProp : (initProps.find? (·.fst == "deadline")).map Prod.snd = some (.vBigint deadline))
    (hOk : (evalStatefulMethodAST (auctionContract deadline) true codePart auctionBidMethod
      [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
       ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      initProps).isOk = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    Crypto.checkSig sig bidder = true ∧
    unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) < deadline ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldBidder : ByteArray) (oldBid : Int) (stateBytes outBytes : ByteArray),
      deserializeStateChecked (auctionContract deadline).properties true codePart pre =
        .ok [("highestBidder", .vBytes oldBidder), ("highestBid", .vBigint oldBid)] ∧
      bidAmount > oldBid ∧
      serializeStatePropsChecked (auctionContract deadline).properties
        { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
  let props := (auctionContract deadline).properties
  have hHS : (props.any (fun p => !p.readonly)) = true := rfl
  let sMethods := (auctionContract deadline).methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
                 ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
  have hExp : expandStatefulBody auctionBidMethod =
      [ .assert (.checkPreimage (.var "txPreimage") (some 67))
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .var "bidder"])
      , .assert (.binOp ">" (.var "bidAmount") (.prop "highestBid"))
      , .assert (.binOp "<" (.call "extractLocktime" [.var "txPreimage"]) (.prop "deadline"))
      , .updateProp "highestBidder" (.var "bidder")
      , .updateProp "highestBid" (.var "bidAmount")
      , .varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])
      , .assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))
      , .varDecl "___ep_stScr" .getStateScript
      , .varDecl "___ep_stOut"
          (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])
      , .assert (.binOp "===" (.call "hash256" [.var "___ep_stOut"])
          (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBody auctionBidMethod)).isOk = true at hOk
  rw [hExp] at hOk
  -- Step 1: checkPreimage
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") (some 67))) with
  | error e => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hSz156, hCheckPre, hS1Eq⟩ :=
        step1_checkPreimage_ok props codePart pre sMethods s0 p1 rfl rfl hSt1
      rw [hS1Eq] at hOk
      -- Step 2: extractSigHashType === 67
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))) with
      | error e => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSH67, hS2Eq⟩ :=
            step2_sighash67_ok props codePart pre sMethods s0 p2 hSz156 rfl rfl hSt2
          rw [hS2Eq] at hOk
          -- Step 3: deserializeState
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error e => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              have hDecRaw : ∃ decoded, deserializeStateChecked props true codePart pre = .ok decoded ∧
                  p3.2 = decoded.foldl (fun st (nm, val) => st.setProp nm val) s0 := by
                simp only [evalSStmt, evalSExpr, s0, SASTState.lookupLocal, SASTState.lookupParam,
                  List.find?, Option.map, String.reduceBEq, Value.asBytes?, Bind.bind, Except.bind] at hSt3
                cases hD : deserializeStateChecked props true codePart pre with
                | error e => rw [hD] at hSt3; cases hSt3
                | ok dec => rw [hD] at hSt3; simp only [Except.ok.injEq] at hSt3; exact ⟨dec, rfl, by rw [← hSt3]⟩
              obtain ⟨decoded, hDecRawEq, hS3Eq⟩ := hDecRaw
              obtain ⟨oldBidder, oldBid, hDecShape⟩ := deserializeFixed_auction_shape deadline codePart pre decoded hSz156 hDecRawEq
              subst hDecShape
              rw [hS3Eq] at hOk
              let s3 := (s0.setProp "highestBidder" (.vBytes oldBidder)).setProp "highestBid" (.vBigint oldBid)
              change (evalSStmts props true codePart sMethods s3 _).isOk = true at hOk
              -- Step 4: assert(checkSig(sig, bidder))
              rw [evalSStmts.eq_3] at hOk
              cases hSt4 : evalSStmt props true codePart sMethods s3
                  (.assert (.call "checkSig" [.var "sig", .var "bidder"])) with
              | error e => simp [hSt4, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p4 =>
                  simp only [hSt4, Bind.bind, Except.bind] at hOk
                  have hCallCS : callBuiltinStateful? codePart "checkSig" [.vBytes sig, .vBytes bidder] =
                      .ok (some (.vBool (Crypto.checkSig sig bidder))) := by
                    have hNS : ("checkSig" : String).startsWith "extract" = false := by decide +kernel
                    unfold callBuiltinStateful?; rw [hNS]; rfl
                  have hAuth : Crypto.checkSig sig bidder = true ∧ p4.2 = s3 := by
                    simp only [evalSStmt, evalSExpr, evalSExprs, s3, s0, SASTState.setProp,
                      SASTState.lookupLocal, SASTState.lookupParam,
                      List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hSt4
                    rw [hCallCS] at hSt4; dsimp only at hSt4
                    cases hC : Crypto.checkSig sig bidder with
                    | false => rw [hC] at hSt4; cases hSt4
                    | true => rw [hC] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨rfl, by rw [← hSt4]; rfl⟩
                  obtain ⟨hSigOk, hS4Eq⟩ := hAuth
                  rw [hS4Eq] at hOk
                  -- Step 5: assert(bidAmount > this.highestBid)
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt5 : evalSStmt props true codePart sMethods s3
                      (.assert (.binOp ">" (.var "bidAmount") (.prop "highestBid"))) with
                  | error e => simp [hSt5, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p5 =>
                      simp only [hSt5, Bind.bind, Except.bind] at hOk
                      have hBidGt : bidAmount > oldBid ∧ p5.2 = s3 := by
                        simp only [evalSStmt, evalSExpr, s3, s0, SASTState.setProp,
                          SASTState.lookupLocal, SASTState.lookupParam, SASTState.lookupProp,
                          List.find?, Option.map, String.reduceBEq, evalBinOp, Pure.pure, Except.pure,
                          Bind.bind, Except.bind] at hSt5
                        cases hGt : decide (bidAmount > oldBid) with
                        | false => rw [hGt] at hSt5; cases hSt5
                        | true => rw [hGt] at hSt5; simp only [Except.ok.injEq] at hSt5; exact ⟨of_decide_eq_true hGt, by rw [← hSt5]; rfl⟩
                      obtain ⟨hBidGtOk, hS5Eq⟩ := hBidGt
                      rw [hS5Eq] at hOk
                      -- Step 6: assert(extractLocktime(txPreimage) < this.deadline)
                      rw [evalSStmts.eq_3] at hOk
                      cases hSt6 : evalSStmt props true codePart sMethods s3
                          (.assert (.binOp "<" (.call "extractLocktime" [.var "txPreimage"]) (.prop "deadline"))) with
                      | error e => simp [hSt6, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p6 =>
                          simp only [hSt6, Bind.bind, Except.bind] at hOk
                          have hCallLT : callBuiltinStateful? codePart "extractLocktime" [.vBytes pre] s3.txCtx =
                              .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4))))) := by
                            have hNotLt8 : ¬ (pre.size < 8) := by omega
                            have hStarts : ("extractLocktime" : String).startsWith "extract" = true := by decide +kernel
                            unfold callBuiltinStateful?
                            rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt8, ↓reduceIte]
                          have hS3Deadline : s3.lookupProp "deadline" = some (.vBigint deadline) := by
                            dsimp only [s3]
                            rw [lookupProp_setProp_ne _ "highestBid" "deadline" _ (by decide),
                                lookupProp_setProp_ne _ "highestBidder" "deadline" _ (by decide)]
                            exact hDeadlineProp
                          have hDL : unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) < deadline ∧ p6.2 = s3 := by
                            have hLkPre : s3.lookupLocal "txPreimage" = none ∧ s3.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkPre.1, hLkPre.2, hS3Deadline,
                              Bind.bind, Except.bind, hHS] at hSt6
                            rw [hCallLT] at hSt6
                            simp only [evalBinOp, Pure.pure, Except.pure] at hSt6
                            cases hLt : decide (unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) < deadline) with
                            | false => rw [hLt] at hSt6; cases hSt6
                            | true => rw [hLt] at hSt6; simp only [Except.ok.injEq] at hSt6; exact ⟨of_decide_eq_true hLt, by rw [← hSt6]⟩
                          obtain ⟨hDeadlineOk, hS6Eq⟩ := hDL
                          rw [hS6Eq] at hOk
                          -- Step 7 & 8: updateProp highestBidder & highestBid
                          rw [evalSStmts.eq_3] at hOk
                          have hSt7 : evalSStmt props true codePart sMethods s3 (.updateProp "highestBidder" (.var "bidder")) =
                              .ok (none, s3.setProp "highestBidder" (.vBytes bidder)) := by
                            simp only [evalSStmt, evalSExpr, s3, s0, SASTState.setProp,
                              SASTState.lookupLocal, SASTState.lookupParam,
                              List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
                          rw [hSt7] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                          let s7 := s3.setProp "highestBidder" (.vBytes bidder)
                          rw [evalSStmts.eq_3] at hOk
                          have hSt8 : evalSStmt props true codePart sMethods s7 (.updateProp "highestBid" (.var "bidAmount")) =
                              .ok (none, s7.setProp "highestBid" (.vBigint bidAmount)) := by
                            simp only [evalSStmt, evalSExpr, s7, s3, s0, SASTState.setProp,
                              SASTState.lookupLocal, SASTState.lookupParam,
                              List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
                          rw [hSt8] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                          let s8 := s7.setProp "highestBid" (.vBigint bidAmount)
                          -- Step 9: ___ep_inAmt
                          rw [evalSStmts.eq_3] at hOk
                          have hNotLt52 : ¬ (pre.size < 52) := by omega
                          have hCallAmt : callBuiltinStateful? codePart "extractAmount" [.vBytes pre] =
                              .ok (some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                            have hStarts : ("extractAmount" : String).startsWith "extract" = true := by decide +kernel
                            unfold callBuiltinStateful?
                            rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt52, ↓reduceIte]
                          have hSt9 : evalSStmt props true codePart sMethods s8
                              (.varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])) =
                              .ok (none, s8.setLocal "___ep_inAmt"
                                (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                            simp only [evalSStmt, evalSExpr, evalSExprs, s8, s7, s3, s0, SASTState.setProp,
                              SASTState.lookupLocal, SASTState.lookupParam,
                              List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS]
                            rw [hCallAmt]
                          rw [hSt9] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                          let s9 := s8.setLocal "___ep_inAmt"
                            (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))
                          change (evalSStmts props true codePart sMethods s9 _).isOk = true at hOk
                          -- Step 10: assert(_newAmount >= ___ep_inAmt)
                          rw [evalSStmts.eq_3] at hOk
                          cases hSt10 : evalSStmt props true codePart sMethods s9
                              (.assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))) with
                          | error e => simp [hSt10, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                          | ok p10 =>
                              simp only [hSt10, Bind.bind, Except.bind] at hOk
                              have hAmtOk : newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧ p10.2 = s9 := by
                                simp only [evalSStmt, evalSExpr, s9, s8, s7, s3, s0, SASTState.setLocal, SASTState.setProp,
                                  SASTState.lookupLocal, SASTState.lookupParam,
                                  List.find?, Option.map, String.reduceBEq, evalBinOp, Pure.pure, Except.pure,
                                  Bind.bind, Except.bind] at hSt10
                                cases hGe : decide (newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))) with
                                | false => rw [hGe] at hSt10; cases hSt10
                                | true => rw [hGe] at hSt10; simp only [Except.ok.injEq] at hSt10; exact ⟨of_decide_eq_true hGe, by rw [← hSt10]; rfl⟩
                              obtain ⟨hNewAmtGe, hS10Eq⟩ := hAmtOk
                              rw [hS10Eq] at hOk
                              -- Step 11: ___ep_stScr
                              rw [evalSStmts.eq_3] at hOk
                              cases hSt11 : evalSStmt props true codePart sMethods s9 (.varDecl "___ep_stScr" .getStateScript) with
                              | error e => simp [hSt11, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                              | ok p11 =>
                                  simp only [hSt11, Bind.bind, Except.bind] at hOk
                                  have hScr : ∃ stateBytes,
                                      serializeStatePropsChecked props s9.toPropsOnlyAnf = .ok stateBytes ∧
                                      p11.2 = s9.setLocal "___ep_stScr" (.vBytes stateBytes) := by
                                    simp only [evalSStmt, evalSExpr, Bind.bind, Except.bind] at hSt11
                                    cases hSer : serializeStatePropsChecked props s9.toPropsOnlyAnf with
                                    | error e => rw [hSer] at hSt11; cases hSt11
                                    | ok sb => rw [hSer] at hSt11; simp only [Except.ok.injEq] at hSt11; exact ⟨sb, rfl, by rw [← hSt11]⟩
                                  obtain ⟨stateBytes, hSerEq, hS11Eq⟩ := hScr
                                  have hSerCanon :
                                      serializeStatePropsChecked props
                                        { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } = .ok stateBytes := by
                                    have hLk1 : s9.toPropsOnlyAnf.lookupProp "highestBidder" = some (.vBytes bidder) := by
                                      change s8.lookupProp "highestBidder" = some (.vBytes bidder)
                                      dsimp only [s8]
                                      rw [lookupProp_setProp_ne _ "highestBid" "highestBidder" _ (by decide)]
                                      rfl
                                    have hLk2 : s9.toPropsOnlyAnf.lookupProp "highestBid" = some (.vBigint bidAmount) := rfl
                                    have hEqSer : serializeStatePropsChecked props s9.toPropsOnlyAnf =
                                        serializeStatePropsChecked props
                                          { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } := by
                                      apply serializeStatePropsChecked_congr
                                      intro p hp
                                      simp only [props, auctionContract, List.filter, Bool.not_false, Bool.not_true,
                                        List.mem_cons, List.not_mem_nil, or_false] at hp
                                      rcases hp with rfl | rfl
                                      · exact hLk1
                                      · exact hLk2
                                    rw [← hEqSer]; exact hSerEq
                                  rw [hS11Eq] at hOk
                                  let s11 := s9.setLocal "___ep_stScr" (.vBytes stateBytes)
                                  change (evalSStmts props true codePart sMethods s11 _).isOk = true at hOk
                                  -- Step 12: ___ep_stOut
                                  rw [evalSStmts.eq_3] at hOk
                                  cases hSt12 : evalSStmt props true codePart sMethods s11
                                      (.varDecl "___ep_stOut"
                                        (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])) with
                                  | error e => simp [hSt12, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                                  | ok p12 =>
                                      simp only [hSt12, Bind.bind, Except.bind] at hOk
                                      have hCallCSO :
                                          callBuiltinStateful? codePart "computeStateOutput"
                                            [.vBytes pre, .vBytes stateBytes, .vBigint newAmount] =
                                          (do let ob ← computeStateOutputChecked codePart stateBytes newAmount
                                              Except.ok (some (.vBytes ob))) := by
                                        have hNS : ("computeStateOutput" : String).startsWith "extract" = false := by decide +kernel
                                        unfold callBuiltinStateful?; rw [hNS]; rfl
                                      have hOut : ∃ outBytes,
                                          computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
                                          p12.2 = s11.setLocal "___ep_stOut" (.vBytes outBytes) := by
                                        simp only [evalSStmt, evalSExpr, evalSExprs, s11, s9, s8, s7, s3, s0,
                                          SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, SASTState.lookupParam,
                                          List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hSt12
                                        rw [hCallCSO] at hSt12; dsimp only [Bind.bind, Except.bind] at hSt12
                                        cases hCSO : computeStateOutputChecked codePart stateBytes newAmount with
                                        | error e => rw [hCSO] at hSt12; cases hSt12
                                        | ok ob => rw [hCSO] at hSt12; injection hSt12 with hEq; exact ⟨ob, rfl, by rw [← hEq]; rfl⟩
                                      obtain ⟨outBytes, hOutEq, hS12Eq⟩ := hOut
                                      rw [hS12Eq] at hOk
                                      let s12 := s11.setLocal "___ep_stOut" (.vBytes outBytes)
                                      -- Step 13: hash256(___ep_stOut) === extractOutputHash
                                      rw [evalSStmts.eq_2] at hOk
                                      have hCallH : callBuiltinStateful? codePart "hash256" [.vBytes outBytes] =
                                          .ok (some (.vBytes (Crypto.hash256 outBytes))) := by
                                        have hNS : ("hash256" : String).startsWith "extract" = false := by decide +kernel
                                        unfold callBuiltinStateful?; rw [hNS]; rfl
                                      have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] =
                                          .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
                                        have hNotLt40 : ¬ (pre.size < 40) := by omega
                                        have hStarts : ("extractOutputHash" : String).startsWith "extract" = true := by decide +kernel
                                        unfold callBuiltinStateful?
                                        rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt40, ↓reduceIte]
                                      have hBinH : evalBinOp "===" (.vBytes (Crypto.hash256 outBytes))
                                          (.vBytes (pre.extract (pre.size - 40) (pre.size - 8))) (some "bytes") =
                                          .ok (.vBool (decide ((Crypto.hash256 outBytes).toList =
                                            (pre.extract (pre.size - 40) (pre.size - 8)).toList))) := rfl
                                      have hHashMatch : Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
                                        simp only [evalSStmt, evalSExpr, evalSExprs, s11, s9, s8, s7, s3, s0,
                                          SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, SASTState.lookupParam,
                                          List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hOk
                                        rw [hCallH] at hOk; dsimp only at hOk
                                        rw [hCallOH] at hOk; dsimp only at hOk
                                        rw [hBinH] at hOk; dsimp only at hOk
                                        cases hEqH : decide ((Crypto.hash256 outBytes).toList =
                                            (pre.extract (pre.size - 40) (pre.size - 8)).toList)
                                        · rw [hEqH] at hOk; cases hOk
                                        · exact (byteArray_toList_eq_iff _ _).mp (of_decide_eq_true hEqH)
                                      exact ⟨hSz156, hCheckPre, hSH67, hSigOk, hDeadlineOk, hNewAmtGe,
                                             oldBidder, oldBid, stateBytes, outBytes,
                                             hDecRawEq, hBidGtOk, hSerCanon, hOutEq, hHashMatch⟩

/-- **Wave 30 Headline Theorem 3 (`Auction` Monotone-Bid & Deadline Enforcement Invariant):**
Directly on verified compiled Bitcoin Script bytes of `auctionContract deadline` under BIP-62
`CLEANSTACK` + `MINIMALDATA`: every accepted bid proves `OP_PUSH_TX` (`SINGLE|FORKID`),
bidder ECDSA signature, **strict monotone bid increase (`bidAmount > oldBid`)**,
**strict deadline (`extractLocktime pre < deadline`)**, F-024 value preservation, and exact
continuation state commitment `(highestBidder, highestBid) ↦ (bidder, bidAmount)`! -/
theorem auction_bid_compiled_cleanAccept_implies_monotone_bid_and_deadline
    (deadline : Int) (codePart bytes pre sig bidder : ByteArray) (bidAmount newAmount : Int)
    (sp : StatefulBodySplit) (initProps : List (String × Value)) (initialStack : StackState)
    (hWF : checkSContractASTWF (auctionContract deadline) = true)
    (hVer : compSimStatefulLowSVerifiedB (lowerStatefulContract (auctionContract deadline)) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (auctionContract deadline) auctionBidMethod).body = some sp)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hClean : checkStatefulCleanStackMethod
      (lowerStatefulContract (auctionContract deadline))
      (lowerStatefulMethodOf (auctionContract deadline) auctionBidMethod) sp.flag = true)
    (hUses : methodUsesCodePart
      (lowerStatefulContract (auctionContract deadline)).methods
      (auctionContract deadline).properties
      (lowerStatefulMethodOf (auctionContract deadline) auctionBidMethod) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (auctionContract deadline)) = .ok bytes)
    (hOracle : PushTxOracleConsistent 67)
    (hEntry : StatefulEntryInv
      (lowerStatefulContract (auctionContract deadline))
      (lowerStatefulMethodOf (auctionContract deadline) auctionBidMethod)
      true codePart
      [("sig", .tBytes), ("bidder", .tBytes), ("bidAmount", .tInt),
       ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
                   ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initialStack) = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    Crypto.checkSig sig bidder = true ∧
    unsignedSliceInt (pre.extract (pre.size - 8) (pre.size - 4)) < deadline ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldBidder : ByteArray) (oldBid : Int) (stateBytes outBytes : ByteArray),
      deserializeStateChecked (auctionContract deadline).properties true codePart pre =
        .ok [("highestBidder", .vBytes oldBidder), ("highestBid", .vBigint oldBid)] ∧
      bidAmount > oldBid ∧
      serializeStatePropsChecked (auctionContract deadline).properties
        { props := [("highestBidder", .vBytes bidder), ("highestBid", .vBigint bidAmount)] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
  have hDeadlineProp : (initProps.find? (·.fst == "deadline")).map Prod.snd = some (.vBigint deadline) := by
    have hMem : ({ name := "deadline", type := .bigint, readonly := true,
                   initialValue := some (.int deadline) } : ANFProperty) ∈
        (lowerStatefulContract (auctionContract deadline)).properties := by
      simp [lowerStatefulContract, auctionContract]
    have hLk := hEntry.propsInv _ hMem (Or.inl rfl)
    simpa [State.lookupProp, propDefaultVal] using hLk
  have hMain :=
    ast_to_script_stateful_cleanStack_lowS
      (auctionContract deadline) auctionBidMethod
      [("sig", .tBytes), ("bidder", .tBytes), ("bidAmount", .tInt),
       ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      codePart bytes sp
      { params := [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
                   ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack
      hWF rfl hVer hSplit hClean rfl hComp
      (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle)
      (by rw [hUses]; exact hEntry)
  have hAgrees := hMain.1
  unfold acceptAgreesClean at hAgrees
  rw [hUses, toOption_isSome_eq_isOk] at hAgrees
  have hAstOk : (evalStatefulMethodAST (auctionContract deadline) true codePart auctionBidMethod
      [("sig", .vBytes sig), ("bidder", .vBytes bidder), ("bidAmount", .vBigint bidAmount),
       ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      initProps).isOk = true :=
    hAgrees.mpr hAccept
  exact auction_ast_accept_implies deadline codePart pre sig bidder bidAmount newAmount initProps hDeadlineProp hAstOk

/-! ## 4. Stateful `TokenFT` Multi-Output Supply-Conservation & Owner-Auth Invariant (`SIGHASH_ALL | FORKID`)

Wave 54 (audit finding F2): `tokenFtSplitMethod` uses `.autoMultiOutput`
(`SIGHASH_ALL | FORKID`, `0x41 = 65`) — NOT `.autoMultiOutputSingle` (`0x43 = 67`) —
matching real BSV BIP-143 semantics where `hashOutputs` commits to ALL transaction
outputs (`outRecip ++ outChange [++ p2pkhChangeOut]`) and matching the production
TypeScript sighash validator and `conformance/tests/token-ft/expected-ir.json`.
We prove BOTH soundness (every clean-accepting spend conserves token supply under
`SIGHASH_ALL | FORKID`) AND constructive spendability (an explicit witness theorem
proving that any valid 2-output `SIGHASH_ALL | FORKID` split transaction cleanly
accepts, plus concrete byte-level BIP-143 `#guard` witnesses). -/

def tokenFtSplitMethod : SMethodAST :=
  { name := "transferSplit"
    params :=
      [ { name := "sig", type := .sig }
      , { name := "to", type := .pubKey }
      , { name := "amount", type := .bigint }
      , { name := "outSats", type := .bigint } ]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outSats") (.intLit 1))
      , .assert (.binOp ">" (.var "amount") (.intLit 0))
      , .assert (.binOp "<" (.var "amount") (.prop "balance"))
      , .addOutput (.var "outSats") [.var "to", .var "amount"]
      , .addOutput (.var "outSats") [.prop "owner", .binOp "-" (.prop "balance") (.var "amount")] ]
    isPublic := true
    continuation := .autoMultiOutput }

def tokenFtSplitContract : SContractAST :=
  { contractName := "VerifiedTokenFTSplit"
    properties :=
      [ { name := "owner", type := .pubKey, readonly := false }
      , { name := "balance", type := .bigint, readonly := false } ]
    methods := [tokenFtSplitMethod] }

private theorem deserializeFixed_tokenFt_shape
    (codePart pre : ByteArray) (decoded : List (String × Value))
    (hSz156 : pre.size ≥ 156)
    (hDec : deserializeStateChecked tokenFtSplitContract.properties true codePart pre = .ok decoded) :
    ∃ (oldOwner : ByteArray) (oldBalance : Int),
      decoded = [("owner", .vBytes oldOwner), ("balance", .vBigint oldBalance)] := by
  have hFixed : deserializeStateChecked tokenFtSplitContract.properties true codePart pre =
      deserializeFixedStateChecked tokenFtSplitContract.properties pre := rfl
  rw [hFixed] at hDec
  have hNotLt156 : ¬ (pre.size < 156) := by omega
  unfold deserializeFixedStateChecked at hDec
  simp only [tokenFtSplitContract, List.filter, Bool.not_false, hNotLt156, ↓reduceIte,
    List.foldl, statePropFixedSize, Nat.zero_add] at hDec
  split at hDec
  · cases hDec
  · unfold splitFixedStateFields at hDec
    dsimp only [statePropFixedSize, statePropIsNumeric] at hDec
    split at hDec
    · cases hDec
    · simp only [splitFixedStateFields, statePropIsNumeric, Bool.false_eq_true, ↓reduceIte,
        Except.ok.injEq] at hDec
      exact ⟨_, _, hDec.symm⟩

private theorem tokenFt_split_ast_accept_implies
    (codePart pre sig to changePkh : ByteArray) (amount outSats changeAmount : Int)
    (initProps : List (String × Value))
    (hOk : (evalStatefulMethodAST tokenFtSplitContract true codePart tokenFtSplitMethod
      [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
       ("outSats", .vBigint outSats), ("_changePKH", .vBytes changePkh),
       ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      initProps).isOk = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
    outSats ≥ 1 ∧
    amount > 0 ∧
    ∃ (oldOwner : ByteArray) (oldBalance : Int)
      (stRecip stChange outRecip outChange : ByteArray),
      deserializeStateChecked tokenFtSplitContract.properties true codePart pre =
        .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBalance)] ∧
      Crypto.checkSig sig oldOwner = true ∧
      amount < oldBalance ∧
      amount + (oldBalance - amount) = oldBalance ∧
      serializeAddOutputValsChecked [.vBytes to, .vBigint amount]
        tokenFtSplitContract.properties ByteArray.empty = .ok stRecip ∧
      computeStateOutputChecked codePart stRecip outSats = .ok outRecip ∧
      serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBalance - amount)]
        tokenFtSplitContract.properties ByteArray.empty = .ok stChange ∧
      computeStateOutputChecked codePart stChange outSats = .ok outChange ∧
      ((changeAmount = 0 ∧
          Crypto.hash256 (outRecip ++ outChange) = pre.extract (pre.size - 40) (pre.size - 8)) ∨
       (changeAmount ≠ 0 ∧ ∃ chgOut : ByteArray,
          buildChangeOutputChecked changePkh changeAmount = .ok chgOut ∧
          Crypto.hash256 ((outRecip ++ outChange) ++ chgOut) =
            pre.extract (pre.size - 40) (pre.size - 8))) := by
  let props := tokenFtSplitContract.properties
  have hHS : (props.any (fun p => !p.readonly)) = true := rfl
  let sMethods := tokenFtSplitContract.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                 ("outSats", .vBigint outSats), ("_changePKH", .vBytes changePkh),
                 ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
  have hExp : expandStatefulBody tokenFtSplitMethod =
      [ .assert (.checkPreimage (.var "txPreimage") none)
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outSats") (.intLit 1))
      , .assert (.binOp ">" (.var "amount") (.intLit 0))
      , .assert (.binOp "<" (.var "amount") (.prop "balance"))
      , .addOutput (.var "outSats") [.var "to", .var "amount"] (some "___ep_out_0")
      , .addOutput (.var "outSats") [.prop "owner", .binOp "-" (.prop "balance") (.var "amount")] (some "___ep_out_1")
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
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBody tokenFtSplitMethod)).isOk = true at hOk
  rw [hExp] at hOk
  -- Step 1: checkPreimage (SIGHASH_ALL | FORKID = 65)
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") none)) with
  | error e => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hSz156, hCheckPre, hS1Eq⟩ :=
        step1_checkPreimage_flag_ok props codePart pre none sMethods s0 p1 rfl rfl hSt1
      rw [hS1Eq] at hOk
      -- Step 2: extractSigHashType === 65 (SIGHASH_ALL | FORKID)
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))) with
      | error e => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSH65, hS2Eq⟩ :=
            step2_sighash_ok props codePart pre 65 sMethods s0 p2 hSz156 rfl rfl hSt2
          rw [hS2Eq] at hOk
          -- Step 3: deserializeState
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error e => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              have hDecRaw : ∃ decoded, deserializeStateChecked props true codePart pre = .ok decoded ∧
                  p3.2 = decoded.foldl (fun st (nm, val) => st.setProp nm val) s0 := by
                simp only [evalSStmt, evalSExpr, s0, SASTState.lookupLocal, SASTState.lookupParam,
                  List.find?, Option.map, String.reduceBEq, Value.asBytes?, Bind.bind, Except.bind] at hSt3
                cases hD : deserializeStateChecked props true codePart pre with
                | error e => rw [hD] at hSt3; cases hSt3
                | ok dec => rw [hD] at hSt3; simp only [Except.ok.injEq] at hSt3; exact ⟨dec, rfl, by rw [← hSt3]⟩
              obtain ⟨decoded, hDecRawEq, hS3Eq⟩ := hDecRaw
              obtain ⟨oldOwner, oldBalance, hDecShape⟩ := deserializeFixed_tokenFt_shape codePart pre decoded hSz156 hDecRawEq
              subst hDecShape
              rw [hS3Eq] at hOk
              let s3 := (s0.setProp "owner" (.vBytes oldOwner)).setProp "balance" (.vBigint oldBalance)
              have hLkOwner : s3.lookupProp "owner" = some (.vBytes oldOwner) := by
                simp [s3, SASTState.setProp, SASTState.lookupProp, List.find?, String.reduceBEq]
              have hLkBal : s3.lookupProp "balance" = some (.vBigint oldBalance) := by
                simp [s3, SASTState.setProp, SASTState.lookupProp]
              change (evalSStmts props true codePart sMethods s3 _).isOk = true at hOk
              -- Step 4: assert(checkSig(sig, this.owner))
              rw [evalSStmts.eq_3] at hOk
              cases hSt4 : evalSStmt props true codePart sMethods s3
                  (.assert (.call "checkSig" [.var "sig", .prop "owner"])) with
              | error e => simp [hSt4, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p4 =>
                  simp only [hSt4, Bind.bind, Except.bind] at hOk
                  have hCallCS : callBuiltinStateful? codePart "checkSig" [.vBytes sig, .vBytes oldOwner] s3.txCtx =
                      .ok (some (.vBool (Crypto.checkSig sig oldOwner))) := by
                    have hNS : ("checkSig" : String).startsWith "extract" = false := by decide +kernel
                    unfold callBuiltinStateful?; rw [hNS]; rfl
                  have hAuth : Crypto.checkSig sig oldOwner = true ∧ p4.2 = s3 := by
                    have hLkSig : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLkSig.1, hLkSig.2, hLkOwner,
                      Bind.bind, Except.bind, hHS] at hSt4
                    rw [hCallCS] at hSt4; dsimp only at hSt4
                    cases hC : Crypto.checkSig sig oldOwner with
                    | false => rw [hC] at hSt4; cases hSt4
                    | true => rw [hC] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨rfl, by rw [← hSt4]⟩
                  obtain ⟨hSigOk, hS4Eq⟩ := hAuth
                  rw [hS4Eq] at hOk
                  -- Step 5: assert(outSats >= 1)
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt5 : evalSStmt props true codePart sMethods s3
                      (.assert (.binOp ">=" (.var "outSats") (.intLit 1))) with
                  | error e => simp [hSt5, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p5 =>
                      simp only [hSt5, Bind.bind, Except.bind] at hOk
                      have hSats : outSats ≥ 1 ∧ p5.2 = s3 := by
                        simp only [evalSStmt, evalSExpr, s3, s0, SASTState.setProp,
                          SASTState.lookupLocal, SASTState.lookupParam,
                          List.find?, Option.map, String.reduceBEq, evalBinOp, Pure.pure, Except.pure,
                          Bind.bind, Except.bind] at hSt5
                        cases hG : decide (outSats ≥ 1) with
                        | false => rw [hG] at hSt5; cases hSt5
                        | true => rw [hG] at hSt5; simp only [Except.ok.injEq] at hSt5; exact ⟨of_decide_eq_true hG, by rw [← hSt5]; rfl⟩
                      obtain ⟨hSatsOk, hS5Eq⟩ := hSats
                      rw [hS5Eq] at hOk
                      -- Step 6: assert(amount > 0)
                      rw [evalSStmts.eq_3] at hOk
                      cases hSt6 : evalSStmt props true codePart sMethods s3
                          (.assert (.binOp ">" (.var "amount") (.intLit 0))) with
                      | error e => simp [hSt6, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p6 =>
                          simp only [hSt6, Bind.bind, Except.bind] at hOk
                          have hPos : amount > 0 ∧ p6.2 = s3 := by
                            simp only [evalSStmt, evalSExpr, s3, s0, SASTState.setProp,
                              SASTState.lookupLocal, SASTState.lookupParam,
                              List.find?, Option.map, String.reduceBEq, evalBinOp, Pure.pure, Except.pure,
                              Bind.bind, Except.bind] at hSt6
                            cases hG : decide (amount > 0) with
                            | false => rw [hG] at hSt6; cases hSt6
                            | true => rw [hG] at hSt6; simp only [Except.ok.injEq] at hSt6; exact ⟨of_decide_eq_true hG, by rw [← hSt6]; rfl⟩
                          obtain ⟨hPosOk, hS6Eq⟩ := hPos
                          rw [hS6Eq] at hOk
                          -- Step 7: assert(amount < this.balance)
                          rw [evalSStmts.eq_3] at hOk
                          cases hSt7 : evalSStmt props true codePart sMethods s3
                              (.assert (.binOp "<" (.var "amount") (.prop "balance"))) with
                          | error e => simp [hSt7, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                          | ok p7 =>
                              simp only [hSt7, Bind.bind, Except.bind] at hOk
                              have hLtBal : amount < oldBalance ∧ p7.2 = s3 := by
                                simp only [evalSStmt, evalSExpr, s3, s0, SASTState.setProp,
                                  SASTState.lookupLocal, SASTState.lookupParam, SASTState.lookupProp,
                                  List.find?, Option.map, String.reduceBEq, evalBinOp, Pure.pure, Except.pure,
                                  Bind.bind, Except.bind] at hSt7
                                cases hG : decide (amount < oldBalance) with
                                | false => rw [hG] at hSt7; cases hSt7
                                | true => rw [hG] at hSt7; simp only [Except.ok.injEq] at hSt7; exact ⟨of_decide_eq_true hG, by rw [← hSt7]; rfl⟩
                              obtain ⟨hLtBalOk, hS7Eq⟩ := hLtBal
                              rw [hS7Eq] at hOk
                              -- Step 8: addOutput(outSats, [to, amount]) -> ___ep_out_0
                              rw [evalSStmts.eq_3] at hOk
                              cases hSt8 : evalSStmt props true codePart sMethods s3
                                  (.addOutput (.var "outSats") [.var "to", .var "amount"] (some "___ep_out_0")) with
                              | error e => simp [hSt8, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                              | ok p8 =>
                                  simp only [hSt8, Bind.bind, Except.bind] at hOk
                                  have hOut0 : ∃ stRecip outRecip,
                                      serializeAddOutputValsChecked [.vBytes to, .vBigint amount] props ByteArray.empty = .ok stRecip ∧
                                      computeStateOutputChecked codePart stRecip outSats = .ok outRecip ∧
                                      p8.2 = ({ s3 with outputs := s3.outputs ++ [Output.state outSats [.vBytes to, .vBigint amount]] }).setLocal
                                        "___ep_out_0" (.vBytes outRecip) := by
                                    simp only [evalSStmt, evalSExpr, evalSExprs, s3, s0, SASTState.setProp,
                                      SASTState.lookupLocal, SASTState.lookupParam,
                                      List.find?, Option.map, String.reduceBEq, valueAsNum?,
                                      Bind.bind, Except.bind] at hSt8
                                    have hFilt : List.filter (fun p => !p.readonly) props = props := rfl
                                    rw [hFilt, hHS] at hSt8
                                    cases hSer0 : serializeAddOutputValsChecked [.vBytes to, .vBigint amount] props ByteArray.empty with
                                    | error e => rw [hSer0] at hSt8; cases hSt8
                                    | ok sr =>
                                        rw [hSer0] at hSt8; dsimp only at hSt8
                                        cases hCso0 : computeStateOutputChecked codePart sr outSats with
                                        | error e => rw [hCso0] at hSt8; cases hSt8
                                        | ok or0 =>
                                            rw [hCso0] at hSt8; simp only [Except.ok.injEq] at hSt8
                                            exact ⟨sr, or0, rfl, hCso0, by rw [← hSt8]; rfl⟩
                                  obtain ⟨stRecip, outRecip, hSer0Eq, hCso0Eq, hS8Eq⟩ := hOut0
                                  rw [hS8Eq] at hOk
                                  let s8 := ({ s3 with outputs := s3.outputs ++ [Output.state outSats [.vBytes to, .vBigint amount]] }).setLocal
                                    "___ep_out_0" (.vBytes outRecip)
                                  change (evalSStmts props true codePart sMethods s8 _).isOk = true at hOk
                                  -- Step 9: addOutput(outSats, [this.owner, this.balance - amount]) -> ___ep_out_1
                                  rw [evalSStmts.eq_3] at hOk
                                  cases hSt9 : evalSStmt props true codePart sMethods s8
                                      (.addOutput (.var "outSats")
                                        [.prop "owner", .binOp "-" (.prop "balance") (.var "amount")]
                                        (some "___ep_out_1")) with
                                  | error e => simp [hSt9, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                                  | ok p9 =>
                                      simp only [hSt9, Bind.bind, Except.bind] at hOk
                                      have hOut1 : ∃ stChange outChange,
                                          serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBalance - amount)] props ByteArray.empty = .ok stChange ∧
                                          computeStateOutputChecked codePart stChange outSats = .ok outChange ∧
                                          p9.2 = ({ s8 with outputs := s8.outputs ++ [Output.state outSats [.vBytes oldOwner, .vBigint (oldBalance - amount)]] }).setLocal
                                            "___ep_out_1" (.vBytes outChange) := by
                                        have hS8Owner : s8.lookupProp "owner" = some (.vBytes oldOwner) := hLkOwner
                                        have hS8Bal : s8.lookupProp "balance" = some (.vBigint oldBalance) := hLkBal
                                        have hS8Sats : s8.lookupLocal "outSats" = none ∧ s8.lookupParam "outSats" = some (.vBigint outSats) := ⟨rfl, rfl⟩
                                        have hS8Amt : s8.lookupLocal "amount" = none ∧ s8.lookupParam "amount" = some (.vBigint amount) := ⟨rfl, rfl⟩
                                        simp only [evalSStmt, evalSExpr, evalSExprs,
                                          hS8Owner, hS8Bal, hS8Sats.1, hS8Sats.2, hS8Amt.1, hS8Amt.2,
                                          valueAsNum?, evalBinOp, Pure.pure, Except.pure,
                                          Bind.bind, Except.bind] at hSt9
                                        have hFilt : List.filter (fun p => !p.readonly) props = props := rfl
                                        rw [hFilt, hHS] at hSt9
                                        cases hSer1 : serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBalance - amount)] props ByteArray.empty with
                                        | error e => rw [hSer1] at hSt9; cases hSt9
                                        | ok sc =>
                                            rw [hSer1] at hSt9; dsimp only at hSt9
                                            cases hCso1 : computeStateOutputChecked codePart sc outSats with
                                            | error e => rw [hCso1] at hSt9; cases hSt9
                                            | ok oc =>
                                                rw [hCso1] at hSt9; simp only [Except.ok.injEq] at hSt9
                                                exact ⟨sc, oc, rfl, hCso1, by rw [← hSt9]⟩
                                      obtain ⟨stChange, outChange, hSer1Eq, hCso1Eq, hS9Eq⟩ := hOut1
                                      rw [hS9Eq] at hOk
                                      let s9 := ({ s8 with outputs := s8.outputs ++ [Output.state outSats [.vBytes oldOwner, .vBigint (oldBalance - amount)]] }).setLocal
                                        "___ep_out_1" (.vBytes outChange)
                                      change (evalSStmts props true codePart sMethods s9 _).isOk = true at hOk
                                      -- Step 10: ___ep_chgPKH = _changePKH
                                      rw [evalSStmts.eq_3] at hOk
                                      have hSt10 : evalSStmt props true codePart sMethods s9
                                          (.varDecl "___ep_chgPKH" (.var "_changePKH")) =
                                          .ok (none, s9.setLocal "___ep_chgPKH" (.vBytes changePkh)) := by
                                        have hLkCP : s9.lookupLocal "_changePKH" = none ∧ s9.lookupParam "_changePKH" = some (.vBytes changePkh) := ⟨rfl, rfl⟩
                                        simp only [evalSStmt, evalSExpr, hLkCP.1, hLkCP.2, Bind.bind, Except.bind]
                                      rw [hSt10] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                                      let s10 := s9.setLocal "___ep_chgPKH" (.vBytes changePkh)
                                      change (evalSStmts props true codePart sMethods s10 _).isOk = true at hOk
                                      -- Step 11: ___ep_chgAmt = _changeAmount
                                      rw [evalSStmts.eq_3] at hOk
                                      have hSt11 : evalSStmt props true codePart sMethods s10
                                          (.varDecl "___ep_chgAmt" (.var "_changeAmount")) =
                                          .ok (none, s10.setLocal "___ep_chgAmt" (.vBigint changeAmount)) := by
                                        have hLkCA : s10.lookupLocal "_changeAmount" = none ∧ s10.lookupParam "_changeAmount" = some (.vBigint changeAmount) := ⟨rfl, rfl⟩
                                        simp only [evalSStmt, evalSExpr, hLkCA.1, hLkCA.2, Bind.bind, Except.bind]
                                      rw [hSt11] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                                      let s11 := s10.setLocal "___ep_chgAmt" (.vBigint changeAmount)
                                      change (evalSStmts props true codePart sMethods s11 _).isOk = true at hOk
                                      -- Step 12: ___ep_chgOut = (___ep_chgAmt !== 0) ? buildChangeOutput(___ep_chgPKH, ___ep_chgAmt) : empty
                                      rw [evalSStmts.eq_3] at hOk
                                      cases hSt12 : evalSStmt props true codePart sMethods s11
                                          (.varDecl "___ep_chgOut"
                                            (.ternary
                                              (.binOp "!==" (.var "___ep_chgAmt") (.intLit 0))
                                              (.call "buildChangeOutput" [.var "___ep_chgPKH", .var "___ep_chgAmt"])
                                              (.bytesLit ByteArray.empty))) with
                                      | error e => simp [hSt12, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                                      | ok p12 =>
                                          simp only [hSt12, Bind.bind, Except.bind] at hOk
                                          have hChgOut : ∃ chgBytes : ByteArray,
                                              ((changeAmount = 0 ∧ chgBytes = ByteArray.empty) ∨
                                               (changeAmount ≠ 0 ∧ buildChangeOutputChecked changePkh changeAmount = .ok chgBytes)) ∧
                                              p12.2 = s11.setLocal "___ep_chgOut" (.vBytes chgBytes) := by
                                            have hLkCA11 : s11.lookupLocal "___ep_chgAmt" = some (.vBigint changeAmount) := rfl
                                            have hLkCP11 : s11.lookupLocal "___ep_chgPKH" = some (.vBytes changePkh) := by
                                              simp [s11, s10, SASTState.setLocal, SASTState.lookupLocal, List.find?, String.reduceBEq]
                                            simp only [evalSStmt, evalSExpr, hLkCA11, evalBinOp, Pure.pure, Except.pure,
                                              Bind.bind, Except.bind] at hSt12
                                            by_cases hZero : changeAmount = 0
                                            · have hNeF : (!decide (changeAmount = 0)) = false := by simp [hZero]
                                              simp only [hNeF, Except.ok.injEq] at hSt12
                                              exact ⟨ByteArray.empty, Or.inl ⟨hZero, rfl⟩, by rw [← hSt12]⟩
                                            · have hNeT : (!decide (changeAmount = 0)) = true := by simp [hZero]
                                              cases hB : buildChangeOutputChecked changePkh changeAmount with
                                              | error e =>
                                                  have hCallBCO : callBuiltinStateful? codePart "buildChangeOutput"
                                                      [.vBytes changePkh, .vBigint changeAmount] s11.txCtx = .error e := by
                                                    have hNS : ("buildChangeOutput" : String).startsWith "extract" = false := by decide +kernel
                                                    unfold callBuiltinStateful?
                                                    rw [hNS]; simp only [Bool.false_eq_true, ↓reduceIte, valueAsBytesNum?, valueAsNum?,
                                                      Bind.bind, Except.bind, hB]
                                                  simp [hNeT, evalSExpr, evalSExprs, hLkCP11, hLkCA11, hCallBCO, hHS,
                                                    Bind.bind, Except.bind] at hSt12
                                              | ok cb =>
                                                  have hCallBCO : callBuiltinStateful? codePart "buildChangeOutput"
                                                      [.vBytes changePkh, .vBigint changeAmount] s11.txCtx = .ok (some (.vBytes cb)) := by
                                                    have hNS : ("buildChangeOutput" : String).startsWith "extract" = false := by decide +kernel
                                                    unfold callBuiltinStateful?
                                                    rw [hNS]; simp only [Bool.false_eq_true, ↓reduceIte, valueAsBytesNum?, valueAsNum?,
                                                      Bind.bind, Except.bind, hB]
                                                  simp only [hNeT, evalSExpr, evalSExprs, hLkCP11, hLkCA11, hCallBCO, hHS,
                                                    Bind.bind, Except.bind, Except.ok.injEq] at hSt12
                                                  exact ⟨cb, Or.inr ⟨hZero, rfl⟩, by rw [← hSt12]⟩
                                          obtain ⟨chgBytes, hChgSpec, hS12Eq⟩ := hChgOut
                                          rw [hS12Eq] at hOk
                                          let s12 := s11.setLocal "___ep_chgOut" (.vBytes chgBytes)
                                          change (evalSStmts props true codePart sMethods s12 _).isOk = true at hOk
                                          -- Step 13: assert(hash256(cat(cat(___ep_out_0, ___ep_out_1), ___ep_chgOut)) === extractOutputHash(txPreimage))
                                          rw [evalSStmts.eq_2] at hOk
                                          have hCallCat1 : callBuiltinStateful? codePart "cat" [.vBytes outRecip, .vBytes outChange] s12.txCtx =
                                              .ok (some (.vBytes (outRecip ++ outChange))) := by
                                            have hNS : ("cat" : String).startsWith "extract" = false := by decide +kernel
                                            unfold callBuiltinStateful?; rw [hNS]; rfl
                                          have hCallCat2 : callBuiltinStateful? codePart "cat" [.vBytes (outRecip ++ outChange), .vBytes chgBytes] s12.txCtx =
                                              .ok (some (.vBytes ((outRecip ++ outChange) ++ chgBytes))) := by
                                            have hNS : ("cat" : String).startsWith "extract" = false := by decide +kernel
                                            unfold callBuiltinStateful?; rw [hNS]; rfl
                                          have hCallH : callBuiltinStateful? codePart "hash256" [.vBytes ((outRecip ++ outChange) ++ chgBytes)] s12.txCtx =
                                              .ok (some (.vBytes (Crypto.hash256 ((outRecip ++ outChange) ++ chgBytes)))) := by
                                            have hNS : ("hash256" : String).startsWith "extract" = false := by decide +kernel
                                            unfold callBuiltinStateful?; rw [hNS]; rfl
                                          have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] s12.txCtx =
                                              .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
                                            have hNotLt40 : ¬ (pre.size < 40) := by omega
                                            have hStarts : ("extractOutputHash" : String).startsWith "extract" = true := by decide +kernel
                                            unfold callBuiltinStateful?
                                            rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt40, ↓reduceIte]
                                          have hBinH : evalBinOp "===" (.vBytes (Crypto.hash256 ((outRecip ++ outChange) ++ chgBytes)))
                                              (.vBytes (pre.extract (pre.size - 40) (pre.size - 8))) (some "bytes") =
                                              .ok (.vBool (decide ((Crypto.hash256 ((outRecip ++ outChange) ++ chgBytes)).toList =
                                                (pre.extract (pre.size - 40) (pre.size - 8)).toList))) := rfl
                                          have hHashMatch : Crypto.hash256 ((outRecip ++ outChange) ++ chgBytes) =
                                              pre.extract (pre.size - 40) (pre.size - 8) := by
                                            have hLkO0 : s12.lookupLocal "___ep_out_0" = some (.vBytes outRecip) := by
                                              simp [s12, s11, s10, s9, s8, SASTState.setLocal, SASTState.lookupLocal, List.find?, String.reduceBEq]
                                            have hLkO1 : s12.lookupLocal "___ep_out_1" = some (.vBytes outChange) := by
                                              simp [s12, s11, s10, s9, s8, SASTState.setLocal, SASTState.lookupLocal, List.find?, String.reduceBEq]
                                            have hLkCO : s12.lookupLocal "___ep_chgOut" = some (.vBytes chgBytes) := rfl
                                            have hLkPre : s12.lookupLocal "txPreimage" = none ∧ s12.lookupParam "txPreimage" = some (.vBytes pre) := by
                                              constructor
                                              · simp [s12, s11, s10, s9, s8, s3, s0, SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, List.find?, String.reduceBEq]
                                              · rfl
                                            simp only [evalSStmt, evalSExpr, evalSExprs, hLkO0, hLkO1, hLkCO, hLkPre.1, hLkPre.2, hHS,
                                              Bind.bind, Except.bind] at hOk
                                            rw [hCallCat1] at hOk; dsimp only at hOk
                                            rw [hCallCat2] at hOk; dsimp only at hOk
                                            rw [hCallH] at hOk; dsimp only at hOk
                                            rw [hCallOH] at hOk; dsimp only at hOk
                                            rw [hBinH] at hOk; dsimp only at hOk
                                            cases hEqH : decide ((Crypto.hash256 ((outRecip ++ outChange) ++ chgBytes)).toList =
                                                (pre.extract (pre.size - 40) (pre.size - 8)).toList)
                                            · rw [hEqH] at hOk; cases hOk
                                            · exact (byteArray_toList_eq_iff _ _).mp (of_decide_eq_true hEqH)
                                          have hChgFinal :
                                              (changeAmount = 0 ∧
                                                Crypto.hash256 (outRecip ++ outChange) = pre.extract (pre.size - 40) (pre.size - 8)) ∨
                                              (changeAmount ≠ 0 ∧ ∃ chgOut : ByteArray,
                                                buildChangeOutputChecked changePkh changeAmount = .ok chgOut ∧
                                                Crypto.hash256 ((outRecip ++ outChange) ++ chgOut) =
                                                  pre.extract (pre.size - 40) (pre.size - 8)) := by
                                            rcases hChgSpec with ⟨hZ, hE⟩ | ⟨hNZ, hB⟩
                                            · left; subst hE
                                              rw [ByteArray.append_empty] at hHashMatch
                                              exact ⟨hZ, hHashMatch⟩
                                            · right; exact ⟨hNZ, chgBytes, hB, hHashMatch⟩
                                          exact ⟨hSz156, hCheckPre, hSH65, hSatsOk, hPosOk,
                                                 oldOwner, oldBalance, stRecip, stChange, outRecip, outChange,
                                                 hDecRawEq, hSigOk, hLtBalOk, by omega,
                                                 hSer0Eq, hCso0Eq, hSer1Eq, hCso1Eq, hChgFinal⟩

/-- **Wave 54 Constructive Spendability Lemma (F2 — Non-Vacuity):**
Any valid 2-output `SIGHASH_ALL | FORKID` (`0x41 = 65`) split transaction (`changeAmount = 0`,
`hashOutputs = hash256 (outRecip ++ outChange)`) makes `evalStatefulMethodAST` succeed! -/
private theorem tokenFt_split_ast_accepts_witness
    (codePart pre sig oldOwner to changePkh stRecip stChange outRecip outChange : ByteArray)
    (oldBalance amount outSats : Int) (initProps : List (String × Value))
    (hSz156 : pre.size ≥ 156)
    (hCheckPre : Crypto.checkPreimage pre = true)
    (hAuth : authCodePartChecked tokenFtSplitContract.properties pre codePart = .ok ())
    (hCastPre : Stack.Eval.castToBoolBytes pre = true)
    (hSH65 : unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65)
    (hDec : deserializeStateChecked tokenFtSplitContract.properties true codePart pre =
      .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBalance)])
    (hSig : Crypto.checkSig sig oldOwner = true)
    (hSats : outSats ≥ 1)
    (hPos : amount > 0)
    (hLt : amount < oldBalance)
    (hSer0 : serializeAddOutputValsChecked [.vBytes to, .vBigint amount]
      tokenFtSplitContract.properties ByteArray.empty = .ok stRecip)
    (hCso0 : computeStateOutputChecked codePart stRecip outSats = .ok outRecip)
    (hSer1 : serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBalance - amount)]
      tokenFtSplitContract.properties ByteArray.empty = .ok stChange)
    (hCso1 : computeStateOutputChecked codePart stChange outSats = .ok outChange)
    (hHash : Crypto.hash256 (outRecip ++ outChange) = pre.extract (pre.size - 40) (pre.size - 8)) :
    (evalStatefulMethodAST tokenFtSplitContract true codePart tokenFtSplitMethod
      [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
       ("outSats", .vBigint outSats), ("_changePKH", .vBytes changePkh),
       ("_changeAmount", .vBigint 0), ("txPreimage", .vBytes pre)]
      initProps).isOk = true := by
  let props := tokenFtSplitContract.properties
  have hHS : (props.any (fun p => !p.readonly)) = true := rfl
  let sMethods := tokenFtSplitContract.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                 ("outSats", .vBigint outSats), ("_changePKH", .vBytes changePkh),
                 ("_changeAmount", .vBigint 0), ("txPreimage", .vBytes pre)]
      props := initProps, locals := [], outputs := [] }
  have hExp : expandStatefulBody tokenFtSplitMethod =
      [ .assert (.checkPreimage (.var "txPreimage") none)
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outSats") (.intLit 1))
      , .assert (.binOp ">" (.var "amount") (.intLit 0))
      , .assert (.binOp "<" (.var "amount") (.prop "balance"))
      , .addOutput (.var "outSats") [.var "to", .var "amount"] (some "___ep_out_0")
      , .addOutput (.var "outSats") [.prop "owner", .binOp "-" (.prop "balance") (.var "amount")] (some "___ep_out_1")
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
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBody tokenFtSplitMethod)).isOk = true
  rw [hExp]
  have hNotLt4 : ¬ (pre.size < 4) := by omega
  have hNotLt40 : ¬ (pre.size < 40) := by omega
  have hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") none)) = .ok (none, s0) := by
    have hLkPre : s0.lookupLocal "txPreimage" = none ∧ s0.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
    have hCP0 : Crypto.checkPreimageTx s0.txCtx pre = true := hCheckPre
    simp only [evalSStmt, evalSExpr, hLkPre.1, hLkPre.2, Value.asBytes?,
      hCP0, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Bind.bind, Except.bind]
    rw [hAuth]; simp only [hCastPre]
  have hSt2 : evalSStmt props true codePart sMethods s0
      (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 65))) = .ok (none, s0) := by
    have hLkPre : s0.lookupLocal "txPreimage" = none ∧ s0.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
    have hCallSH : callBuiltinStateful? codePart "extractSigHashType" [.vBytes pre] s0.txCtx =
        .ok (some (.vBigint 65)) := by
      have hStarts : ("extractSigHashType" : String).startsWith "extract" = true := by decide +kernel
      unfold callBuiltinStateful?; rw [hStarts]
      simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt4, hSH65]
    simp only [evalSStmt, evalSExpr, evalSExprs, hLkPre.1, hLkPre.2, hHS,
      hCallSH, evalBinOp, Pure.pure, Except.pure, Bind.bind, Except.bind, decide_true]
  let s3 := (s0.setProp "owner" (.vBytes oldOwner)).setProp "balance" (.vBigint oldBalance)
  have hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) = .ok (none, s3) := by
    have hLkPre : s0.lookupLocal "txPreimage" = none ∧ s0.lookupParam "txPreimage" = some (.vBytes pre) := ⟨rfl, rfl⟩
    simp only [evalSStmt, evalSExpr, hLkPre.1, hLkPre.2, Value.asBytes?, Bind.bind, Except.bind]
    rw [hDec]; rfl
  have hSt4 : evalSStmt props true codePart sMethods s3 (.assert (.call "checkSig" [.var "sig", .prop "owner"])) = .ok (none, s3) := by
    have hCallCS : callBuiltinStateful? codePart "checkSig" [.vBytes sig, .vBytes oldOwner] s3.txCtx = .ok (some (.vBool true)) := by
      have hNS : ("checkSig" : String).startsWith "extract" = false := by decide +kernel
      unfold callBuiltinStateful?; rw [hNS]
      show Except.ok (some (Value.vBool (Crypto.checkSig sig oldOwner))) = _
      rw [hSig]
    have hLkO : s3.lookupProp "owner" = some (.vBytes oldOwner) := by
      simp [s3, SASTState.setProp, SASTState.lookupProp, List.find?, String.reduceBEq]
    have hLkS : s3.lookupLocal "sig" = none ∧ s3.lookupParam "sig" = some (.vBytes sig) := ⟨rfl, rfl⟩
    simp only [evalSStmt, evalSExpr, evalSExprs, hLkO, hLkS.1, hLkS.2, hHS, hCallCS, Bind.bind, Except.bind]
  have hSt5 : evalSStmt props true codePart sMethods s3 (.assert (.binOp ">=" (.var "outSats") (.intLit 1))) = .ok (none, s3) := by
    have hG : decide (outSats ≥ 1) = true := decide_eq_true hSats
    have hLk : s3.lookupLocal "outSats" = none ∧ s3.lookupParam "outSats" = some (.vBigint outSats) := ⟨rfl, rfl⟩
    simp only [evalSStmt, evalSExpr, hLk.1, hLk.2, evalBinOp, Pure.pure, Except.pure, hG, Bind.bind, Except.bind]
  have hSt6 : evalSStmt props true codePart sMethods s3 (.assert (.binOp ">" (.var "amount") (.intLit 0))) = .ok (none, s3) := by
    have hG : decide (amount > 0) = true := decide_eq_true hPos
    have hLk : s3.lookupLocal "amount" = none ∧ s3.lookupParam "amount" = some (.vBigint amount) := ⟨rfl, rfl⟩
    simp only [evalSStmt, evalSExpr, hLk.1, hLk.2, evalBinOp, Pure.pure, Except.pure, hG, Bind.bind, Except.bind]
  have hSt7 : evalSStmt props true codePart sMethods s3 (.assert (.binOp "<" (.var "amount") (.prop "balance"))) = .ok (none, s3) := by
    have hG : decide (amount < oldBalance) = true := decide_eq_true hLt
    have hLkA : s3.lookupLocal "amount" = none ∧ s3.lookupParam "amount" = some (.vBigint amount) := ⟨rfl, rfl⟩
    have hLkB : s3.lookupProp "balance" = some (.vBigint oldBalance) := by
      simp [s3, SASTState.setProp, SASTState.lookupProp]
    simp only [evalSStmt, evalSExpr, hLkA.1, hLkA.2, hLkB, evalBinOp, Pure.pure, Except.pure, hG, Bind.bind, Except.bind]
  let s8 := ({ s3 with outputs := s3.outputs ++ [Output.state outSats [.vBytes to, .vBigint amount]] }).setLocal
    "___ep_out_0" (.vBytes outRecip)
  have hSt8 : evalSStmt props true codePart sMethods s3
      (.addOutput (.var "outSats") [.var "to", .var "amount"] (some "___ep_out_0")) = .ok (some (.vBytes outRecip), s8) := by
    have hFilt : List.filter (fun p => !p.readonly) props = props := rfl
    have hLkS : s3.lookupLocal "outSats" = none ∧ s3.lookupParam "outSats" = some (.vBigint outSats) := ⟨rfl, rfl⟩
    have hLkT : s3.lookupLocal "to" = none ∧ s3.lookupParam "to" = some (.vBytes to) := ⟨rfl, rfl⟩
    have hLkA : s3.lookupLocal "amount" = none ∧ s3.lookupParam "amount" = some (.vBigint amount) := ⟨rfl, rfl⟩
    simp only [evalSStmt, evalSExpr, evalSExprs, hLkS.1, hLkS.2, hLkT.1, hLkT.2, hLkA.1, hLkA.2,
      valueAsNum?, hFilt, hHS, Bind.bind, Except.bind]
    rw [hSer0]; dsimp only; rw [hCso0]
  let s9 := ({ s8 with outputs := s8.outputs ++ [Output.state outSats [.vBytes oldOwner, .vBigint (oldBalance - amount)]] }).setLocal
    "___ep_out_1" (.vBytes outChange)
  have hSt9 : evalSStmt props true codePart sMethods s8
      (.addOutput (.var "outSats") [.prop "owner", .binOp "-" (.prop "balance") (.var "amount")] (some "___ep_out_1")) = .ok (some (.vBytes outChange), s9) := by
    have hFilt : List.filter (fun p => !p.readonly) props = props := rfl
    have hLkO : s8.lookupProp "owner" = some (.vBytes oldOwner) := by
      simp [s8, s3, SASTState.setLocal, SASTState.setProp, SASTState.lookupProp, List.find?, String.reduceBEq]
    have hLkB : s8.lookupProp "balance" = some (.vBigint oldBalance) := by
      simp [s8, s3, SASTState.setLocal, SASTState.setProp, SASTState.lookupProp]
    have hLkSats : s8.lookupLocal "outSats" = none ∧ s8.lookupParam "outSats" = some (.vBigint outSats) := ⟨rfl, rfl⟩
    have hLkAmt : s8.lookupLocal "amount" = none ∧ s8.lookupParam "amount" = some (.vBigint amount) := ⟨rfl, rfl⟩
    simp only [evalSStmt, evalSExpr, evalSExprs, hLkO, hLkB, hLkSats.1, hLkSats.2, hLkAmt.1, hLkAmt.2,
      valueAsNum?, evalBinOp, Pure.pure, Except.pure, hFilt, hHS, Bind.bind, Except.bind]
    rw [hSer1]; dsimp only; rw [hCso1]
  let s10 := s9.setLocal "___ep_chgPKH" (.vBytes changePkh)
  have hSt10 : evalSStmt props true codePart sMethods s9 (.varDecl "___ep_chgPKH" (.var "_changePKH")) = .ok (none, s10) := by
    have hLk : s9.lookupLocal "_changePKH" = none ∧ s9.lookupParam "_changePKH" = some (.vBytes changePkh) := ⟨rfl, rfl⟩
    simp only [evalSStmt, evalSExpr, hLk.1, hLk.2, Bind.bind, Except.bind]; rfl
  let s11 := s10.setLocal "___ep_chgAmt" (.vBigint 0)
  have hSt11 : evalSStmt props true codePart sMethods s10 (.varDecl "___ep_chgAmt" (.var "_changeAmount")) = .ok (none, s11) := by
    have hLk : s10.lookupLocal "_changeAmount" = none ∧ s10.lookupParam "_changeAmount" = some (.vBigint 0) := ⟨rfl, rfl⟩
    simp only [evalSStmt, evalSExpr, hLk.1, hLk.2, Bind.bind, Except.bind]; rfl
  let s12 := s11.setLocal "___ep_chgOut" (.vBytes ByteArray.empty)
  have hSt12 : evalSStmt props true codePart sMethods s11
      (.varDecl "___ep_chgOut"
        (.ternary (.binOp "!==" (.var "___ep_chgAmt") (.intLit 0))
          (.call "buildChangeOutput" [.var "___ep_chgPKH", .var "___ep_chgAmt"])
          (.bytesLit ByteArray.empty))) = .ok (none, s12) := by
    have hLk : s11.lookupLocal "___ep_chgAmt" = some (.vBigint 0) := rfl
    simp only [evalSStmt, evalSExpr, hLk, evalBinOp, Pure.pure, Except.pure, Bind.bind, Except.bind]
    rfl
  have hSt13 : evalSStmt props true codePart sMethods s12
      (.assert (.binOp "==="
        (.call "hash256" [.call "cat" [.call "cat" [.var "___ep_out_0", .var "___ep_out_1"], .var "___ep_chgOut"]])
        (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes"))) = .ok (none, s12) := by
    have hLkO0 : s12.lookupLocal "___ep_out_0" = some (.vBytes outRecip) := by
      simp [s12, s11, s10, s9, s8, SASTState.setLocal, SASTState.lookupLocal, List.find?, String.reduceBEq]
    have hLkO1 : s12.lookupLocal "___ep_out_1" = some (.vBytes outChange) := by
      simp [s12, s11, s10, s9, s8, SASTState.setLocal, SASTState.lookupLocal, List.find?, String.reduceBEq]
    have hLkCO : s12.lookupLocal "___ep_chgOut" = some (.vBytes ByteArray.empty) := rfl
    have hLkPre : s12.lookupLocal "txPreimage" = none ∧ s12.lookupParam "txPreimage" = some (.vBytes pre) := by
      constructor
      · simp [s12, s11, s10, s9, s8, s3, s0, SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, List.find?, String.reduceBEq]
      · rfl
    have hCallCat1 : callBuiltinStateful? codePart "cat" [.vBytes outRecip, .vBytes outChange] s12.txCtx =
        .ok (some (.vBytes (outRecip ++ outChange))) := by
      have hNS : ("cat" : String).startsWith "extract" = false := by decide +kernel
      unfold callBuiltinStateful?; rw [hNS]; rfl
    have hCallCat2 : callBuiltinStateful? codePart "cat" [.vBytes (outRecip ++ outChange), .vBytes ByteArray.empty] s12.txCtx =
        .ok (some (.vBytes (outRecip ++ outChange))) := by
      have hNS : ("cat" : String).startsWith "extract" = false := by decide +kernel
      unfold callBuiltinStateful?; rw [hNS]
      show Except.ok (some (Value.vBytes ((outRecip ++ outChange) ++ ByteArray.empty))) = _
      rw [ByteArray.append_empty]
    have hCallH : callBuiltinStateful? codePart "hash256" [.vBytes (outRecip ++ outChange)] s12.txCtx =
        .ok (some (.vBytes (Crypto.hash256 (outRecip ++ outChange)))) := by
      have hNS : ("hash256" : String).startsWith "extract" = false := by decide +kernel
      unfold callBuiltinStateful?; rw [hNS]; rfl
    have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] s12.txCtx =
        .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
      have hStarts : ("extractOutputHash" : String).startsWith "extract" = true := by decide +kernel
      unfold callBuiltinStateful?; rw [hStarts]
      simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt40]
    simp only [evalSStmt, evalSExpr, evalSExprs, hLkO0, hLkO1, hLkCO, hLkPre.1, hLkPre.2, hHS,
      hCallCat1, hCallCat2, hCallH, hCallOH, evalBinOp, Value.asBytes?, Pure.pure, Except.pure,
      hHash, decide_true, Bind.bind, Except.bind]
  simp only [evalSStmts.eq_3, evalSStmts.eq_2, hSt1, hSt2, hSt3, hSt4, hSt5, hSt6, hSt7,
    hSt8, hSt9, hSt10, hSt11, hSt12, hSt13, Bind.bind, Except.bind, Except.isOk, Except.toBool]

/-- **Wave 30 / Wave 54 Headline Theorem 4 (`TokenFT` Supply Conservation & Owner-Auth Invariant under `SIGHASH_ALL | FORKID`):**
Directly on verified compiled Bitcoin Script bytes of `tokenFtSplitContract` under BIP-62
`CLEANSTACK` + `MINIMALDATA`: every accepted 2-output split spend proves `OP_PUSH_TX` under
**`SIGHASH_ALL | FORKID` (`0x41 = 65`)** (committing to ALL transaction outputs in BIP-143),
current owner's valid ECDSA signature, positive non-dust output satoshis (`outSats ≥ 1`),
strict bounds `0 < amount < oldBalance`, AND **exact token supply conservation
(`amount + (oldBalance - amount) = oldBalance`)** committed to `hashOutputs` via
`hash256(outRecip ++ outChange)` (when `changeAmount = 0`) or
`hash256(outRecip ++ outChange ++ chgOut)` (when `changeAmount ≠ 0`)! -/
theorem tokenFt_split_compiled_cleanAccept_implies_supply_conservation
    (codePart bytes pre sig to changePkh : ByteArray) (amount outSats changeAmount : Int)
    (sp : StatefulBodySplit) (initProps : List (String × Value)) (initialStack : StackState)
    (hWF : checkSContractASTWF tokenFtSplitContract = true)
    (hVer : compSimStatefulLowSVerifiedB (lowerStatefulContract tokenFtSplitContract) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod).body = some sp)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hClean : checkStatefulCleanStackMethod
      (lowerStatefulContract tokenFtSplitContract)
      (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod) sp.flag = true)
    (hUses : methodUsesCodePart
      (lowerStatefulContract tokenFtSplitContract).methods
      tokenFtSplitContract.properties
      (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract tokenFtSplitContract) = .ok bytes)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv
      (lowerStatefulContract tokenFtSplitContract)
      (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod)
      true codePart
      [("sig", .tBytes), ("to", .tBytes), ("amount", .tInt), ("outSats", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                   ("outSats", .vBigint outSats), ("_changePKH", .vBytes changePkh),
                   ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initialStack) = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65 ∧
    outSats ≥ 1 ∧
    amount > 0 ∧
    ∃ (oldOwner : ByteArray) (oldBalance : Int)
      (stRecip stChange outRecip outChange : ByteArray),
      deserializeStateChecked tokenFtSplitContract.properties true codePart pre =
        .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBalance)] ∧
      Crypto.checkSig sig oldOwner = true ∧
      amount < oldBalance ∧
      amount + (oldBalance - amount) = oldBalance ∧
      serializeAddOutputValsChecked [.vBytes to, .vBigint amount]
        tokenFtSplitContract.properties ByteArray.empty = .ok stRecip ∧
      computeStateOutputChecked codePart stRecip outSats = .ok outRecip ∧
      serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBalance - amount)]
        tokenFtSplitContract.properties ByteArray.empty = .ok stChange ∧
      computeStateOutputChecked codePart stChange outSats = .ok outChange ∧
      ((changeAmount = 0 ∧
          Crypto.hash256 (outRecip ++ outChange) = pre.extract (pre.size - 40) (pre.size - 8)) ∨
       (changeAmount ≠ 0 ∧ ∃ chgOut : ByteArray,
          buildChangeOutputChecked changePkh changeAmount = .ok chgOut ∧
          Crypto.hash256 ((outRecip ++ outChange) ++ chgOut) =
            pre.extract (pre.size - 40) (pre.size - 8))) := by
  have hMain :=
    ast_to_script_stateful_cleanStack_lowS
      tokenFtSplitContract tokenFtSplitMethod
      [("sig", .tBytes), ("to", .tBytes), ("amount", .tInt), ("outSats", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      codePart bytes sp
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                   ("outSats", .vBigint outSats), ("_changePKH", .vBytes changePkh),
                   ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack
      hWF rfl hVer hSplit hClean rfl hComp
      (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle)
      (by rw [hUses]; exact hEntry)
  have hAgrees := hMain.1
  unfold acceptAgreesClean at hAgrees
  rw [hUses, toOption_isSome_eq_isOk] at hAgrees
  have hAstOk : (evalStatefulMethodAST tokenFtSplitContract true codePart tokenFtSplitMethod
      [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
       ("outSats", .vBigint outSats), ("_changePKH", .vBytes changePkh),
       ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)]
      initProps).isOk = true :=
    hAgrees.mpr hAccept
  exact tokenFt_split_ast_accept_implies codePart pre sig to changePkh amount outSats changeAmount initProps hAstOk

/-- **Wave 54 Headline Theorem 4b (`TokenFT` Constructive Spendability — Audit Finding F2):**
Proves non-vacuity directly on the compiled Bitcoin Script bytes: for ANY valid 2-output
`SIGHASH_ALL | FORKID` (`0x41 = 65`) split transaction (`changeAmount = 0`,
`hashOutputs = hash256 (outRecip ++ outChange)`), the compiled `tokenFtSplitContract`
Bitcoin Script **actually accepts cleanly** (`scriptAcceptsClean = true`). -/
theorem tokenFt_split_compiled_accepts_realizable_witness
    (codePart bytes pre sig oldOwner to changePkh stRecip stChange outRecip outChange : ByteArray)
    (oldBalance amount outSats : Int) (sp : StatefulBodySplit)
    (initProps : List (String × Value)) (initialStack : StackState)
    (hWF : checkSContractASTWF tokenFtSplitContract = true)
    (hVer : compSimStatefulLowSVerifiedB (lowerStatefulContract tokenFtSplitContract) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod).body = some sp)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hClean : checkStatefulCleanStackMethod
      (lowerStatefulContract tokenFtSplitContract)
      (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod) sp.flag = true)
    (hUses : methodUsesCodePart
      (lowerStatefulContract tokenFtSplitContract).methods
      tokenFtSplitContract.properties
      (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract tokenFtSplitContract) = .ok bytes)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv
      (lowerStatefulContract tokenFtSplitContract)
      (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod)
      true codePart
      [("sig", .tBytes), ("to", .tBytes), ("amount", .tInt), ("outSats", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                   ("outSats", .vBigint outSats), ("_changePKH", .vBytes changePkh),
                   ("_changeAmount", .vBigint 0), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hSz156 : pre.size ≥ 156)
    (hCheckPre : Crypto.checkPreimage pre = true)
    (hAuth : authCodePartChecked tokenFtSplitContract.properties pre codePart = .ok ())
    (hCastPre : Stack.Eval.castToBoolBytes pre = true)
    (hSH65 : unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 65)
    (hDec : deserializeStateChecked tokenFtSplitContract.properties true codePart pre =
      .ok [("owner", .vBytes oldOwner), ("balance", .vBigint oldBalance)])
    (hSig : Crypto.checkSig sig oldOwner = true)
    (hSats : outSats ≥ 1)
    (hPos : amount > 0)
    (hLt : amount < oldBalance)
    (hSer0 : serializeAddOutputValsChecked [.vBytes to, .vBigint amount]
      tokenFtSplitContract.properties ByteArray.empty = .ok stRecip)
    (hCso0 : computeStateOutputChecked codePart stRecip outSats = .ok outRecip)
    (hSer1 : serializeAddOutputValsChecked [.vBytes oldOwner, .vBigint (oldBalance - amount)]
      tokenFtSplitContract.properties ByteArray.empty = .ok stChange)
    (hCso1 : computeStateOutputChecked codePart stChange outSats = .ok outChange)
    (hHash : Crypto.hash256 (outRecip ++ outChange) = pre.extract (pre.size - 40) (pre.size - 8)) :
    scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initialStack) = true := by
  have hMain :=
    ast_to_script_stateful_cleanStack_lowS
      tokenFtSplitContract tokenFtSplitMethod
      [("sig", .tBytes), ("to", .tBytes), ("amount", .tInt), ("outSats", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      codePart bytes sp
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("amount", .vBigint amount),
                   ("outSats", .vBigint outSats), ("_changePKH", .vBytes changePkh),
                   ("_changeAmount", .vBigint 0), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack
      hWF rfl hVer hSplit hClean rfl hComp
      (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle)
      (by rw [hUses]; exact hEntry)
  have hAgrees := hMain.1
  unfold acceptAgreesClean at hAgrees
  rw [hUses, toOption_isSome_eq_isOk] at hAgrees
  exact hAgrees.mp
    (tokenFt_split_ast_accepts_witness codePart pre sig oldOwner to changePkh
      stRecip stChange outRecip outChange oldBalance amount outSats initProps
      hSz156 hCheckPre hAuth hCastPre hSH65 hDec hSig hSats hPos hLt
      hSer0 hCso0 hSer1 hCso1 hHash)

/-! ## 5. `#audit_axioms` Gates & Compile-Time Anti-Vacuity `#guard` Witnesses -/

#audit_axioms hybrid_p256_wallet_compiled_cleanAccept_iff_dual_authorized
#audit_axioms hybrid_p256_wallet_rejects_broken_p256
#audit_axioms tokenNft_compiled_cleanAccept_implies_owner_transfer
#audit_axioms auction_bid_compiled_cleanAccept_implies_monotone_bid_and_deadline
#audit_axioms tokenFt_split_compiled_cleanAccept_implies_supply_conservation
#audit_axioms tokenFt_split_compiled_accepts_realizable_witness

-- Anti-vacuity witness 1: Hybrid P-256 + secp256k1 wallet passes AST WF + CompSim
private def sampleEcdsaPkh : ByteArray := ByteArray.mk (Array.replicate 20 0x11)
private def sampleP256Pkh  : ByteArray := ByteArray.mk (Array.replicate 20 0x22)
#guard checkContractASTWF (hybridP256WalletContract sampleEcdsaPkh sampleP256Pkh) == true
#guard compSimCFVerifiedB (lowerContract (hybridP256WalletContract sampleEcdsaPkh sampleP256Pkh)) == true

-- Anti-vacuity witness 2: TokenNFT passes AST WF + CompSim + CLEANSTACK + compileSafe + MINIMALDATA
#guard checkSContractASTWF tokenNftContract == true
#guard compSimStatefulLowSVerifiedB (lowerStatefulContract tokenNftContract) == true
#guard (splitStatefulBody (lowerStatefulMethodOf tokenNftContract tokenNftTransferMethod).body).isSome == true
#guard
  match splitStatefulBody (lowerStatefulMethodOf tokenNftContract tokenNftTransferMethod).body with
  | some sp =>
      pushTxFlagByte sp.flag == 67 &&
      checkStatefulCleanStackMethod (lowerStatefulContract tokenNftContract)
        (lowerStatefulMethodOf tokenNftContract tokenNftTransferMethod) sp.flag
  | none => false
#guard methodUsesCodePart (lowerStatefulContract tokenNftContract).methods
  tokenNftContract.properties (lowerStatefulMethodOf tokenNftContract tokenNftTransferMethod) == true
#guard
  match Pipeline.compileSafe (lowerStatefulContract tokenNftContract) with
  | .ok bs => checkMinimalDataBytes bs.toList
  | .error _ => false

-- Anti-vacuity witness 3: Auction (deadline = 850000) passes AST WF + CompSim + CLEANSTACK + compileSafe + MINIMALDATA
#guard checkSContractASTWF (auctionContract 850000) == true
#guard compSimStatefulLowSVerifiedB (lowerStatefulContract (auctionContract 850000)) == true
#guard
  match splitStatefulBody (lowerStatefulMethodOf (auctionContract 850000) auctionBidMethod).body with
  | some sp =>
      pushTxFlagByte sp.flag == 67 &&
      checkStatefulCleanStackMethod (lowerStatefulContract (auctionContract 850000))
        (lowerStatefulMethodOf (auctionContract 850000) auctionBidMethod) sp.flag
  | none => false
#guard methodUsesCodePart (lowerStatefulContract (auctionContract 850000)).methods
  (auctionContract 850000).properties (lowerStatefulMethodOf (auctionContract 850000) auctionBidMethod) == true
#guard
  match Pipeline.compileSafe (lowerStatefulContract (auctionContract 850000)) with
  | .ok bs => checkMinimalDataBytes bs.toList
  | .error _ => false

-- Anti-vacuity witness 4 (Wave 54, F2): TokenFT 2-output split passes AST WF + CompSim + CLEANSTACK +
-- compileSafe + MINIMALDATA under SIGHASH_ALL | FORKID (0x41 = 65), PLUS concrete byte-level BIP-143
-- 2-output split witness checking authCodePart, deserializeState, output serialization, and hashOutputs!
#guard checkSContractASTWF tokenFtSplitContract == true
#guard compSimStatefulLowSVerifiedB (lowerStatefulContract tokenFtSplitContract) == true
#guard
  match splitStatefulBody (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod).body with
  | some sp =>
      pushTxFlagByte sp.flag == 65 &&
      checkStatefulCleanStackMethod (lowerStatefulContract tokenFtSplitContract)
        (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod) sp.flag
  | none => false
#guard methodUsesCodePart (lowerStatefulContract tokenFtSplitContract).methods
  tokenFtSplitContract.properties (lowerStatefulMethodOf tokenFtSplitContract tokenFtSplitMethod) == true
#guard
  match Pipeline.compileSafe (lowerStatefulContract tokenFtSplitContract) with
  | .ok bs => checkMinimalDataBytes bs.toList
  | .error _ => false

-- Concrete byte-level BIP-143 SIGHASH_ALL|FORKID (65) 2-output TokenFT split witness:
-- oldBalance = 1000, amount = 300 -> recip = 300, change = 700 (300 + 700 = 1000).
private def sampleFtOldOwner : ByteArray := ByteArray.mk (Array.replicate 33 0x02)
private def sampleFtTo       : ByteArray := ByteArray.mk (Array.replicate 33 0x03)
private def sampleFtBody     : ByteArray := ByteArray.mk #[0x51, 0x51]
private def sampleFtCodePart : ByteArray := ByteArray.mk #[0x61, 0xab] ++ sampleFtBody
private def sampleFtPreimage : ByteArray :=
  let initState :=
    match serializeAddOutputValsChecked [.vBytes sampleFtOldOwner, .vBigint 1000]
      tokenFtSplitContract.properties ByteArray.empty with
    | .ok s => s
    | .error _ => ByteArray.empty
  let scriptCode := sampleFtBody ++ ByteArray.mk #[0x6a] ++ initState
  let scLen := ByteArray.mk #[scriptCode.size.toUInt8]
  let outRecip :=
    match serializeAddOutputValsChecked [.vBytes sampleFtTo, .vBigint 300]
      tokenFtSplitContract.properties ByteArray.empty with
    | .ok sr =>
        match computeStateOutputChecked sampleFtCodePart sr 1000 with
        | .ok o => o
        | .error _ => ByteArray.empty
    | .error _ => ByteArray.empty
  let outChange :=
    match serializeAddOutputValsChecked [.vBytes sampleFtOldOwner, .vBigint 700]
      tokenFtSplitContract.properties ByteArray.empty with
    | .ok sc =>
        match computeStateOutputChecked sampleFtCodePart sc 1000 with
        | .ok o => o
        | .error _ => ByteArray.empty
    | .error _ => ByteArray.empty
  let hashOutputs := Crypto.hash256 (outRecip ++ outChange)
  -- BIP-143 layout: nVersion(4) || hashPrevouts(32) || hashSequence(32) || outpoint(36) = 104B
  --   || varint(scriptCode) || scriptCode || amount(8) || nSequence(4) || hashOutputs(32) || nLockTime(4) || sighashType(4 = 0x41000000 = 65)
  let prefix104 := ByteArray.mk (#[0x01, 0x00, 0x00, 0x00] ++ Array.replicate 100 0x00)
  let amt8 := ByteArray.mk #[0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
  let seq4 := ByteArray.mk #[0xff, 0xff, 0xff, 0xff]
  let lock4 := ByteArray.mk #[0x00, 0x00, 0x00, 0x00]
  let sh4 := ByteArray.mk #[0x41, 0x00, 0x00, 0x00]
  prefix104 ++ scLen ++ scriptCode ++ amt8 ++ seq4 ++ hashOutputs ++ lock4 ++ sh4

#guard sampleFtPreimage.size ≥ 156
#guard Stack.Eval.castToBoolBytes sampleFtPreimage == true
#guard unsignedSliceInt (sampleFtPreimage.extract (sampleFtPreimage.size - 4) sampleFtPreimage.size) == 65
#guard
  match authCodePartChecked tokenFtSplitContract.properties sampleFtPreimage sampleFtCodePart with
  | .ok () => true
  | .error _ => false
#guard
  match deserializeStateChecked tokenFtSplitContract.properties true sampleFtCodePart sampleFtPreimage with
  | .ok [("owner", .vBytes o), ("balance", .vBigint b)] =>
      o.toList == sampleFtOldOwner.toList && b == 1000
  | _ => false
#guard
  match serializeAddOutputValsChecked [.vBytes sampleFtTo, .vBigint 300]
      tokenFtSplitContract.properties ByteArray.empty,
    serializeAddOutputValsChecked [.vBytes sampleFtOldOwner, .vBigint 700]
      tokenFtSplitContract.properties ByteArray.empty with
  | .ok sr, .ok sc =>
      match computeStateOutputChecked sampleFtCodePart sr 1000,
        computeStateOutputChecked sampleFtCodePart sc 1000 with
      | .ok outR, .ok outC =>
          (Crypto.hash256 (outR ++ outC)).toList ==
            (sampleFtPreimage.extract (sampleFtPreimage.size - 40) (sampleFtPreimage.size - 8)).toList
      | _, _ => false
  | _, _ => false

end RunarVerification.Stack.CompSim.ProductionInvariants
