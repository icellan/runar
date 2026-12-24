import RunarVerification.Crypto.Secp256k1Ecdsa
import RunarVerification.Stack.CompSim.BsvConsensusLifting
import RunarVerification.Stack.CompSim.ShippedContractInvariants
import RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone
import RunarVerification.AxiomAuditCmd

/-!
# Wave 72A: Concrete End-to-End ECDSA-Signed Spend Witnesses under Strict BSV Consensus VM

Provides:
1. **General secp256k1 Compressed-PubKey DER Verifier (`ecdsaVerifyDerSecp256k1`) &
   Deterministic Low-S Signer (`signSecp256k1Der`):**
   - Decompresses arbitrary 33-byte SEC compressed secp256k1 public keys (`0x02`/`0x03 || x`)
     using `y = (x³ + 7)^((p + 1) / 4) mod p`, parses strict DER `(r, s)` via `parseDerSigRS`,
     and verifies `ecdsaVerifySecp256k1 r s pt (beUnsignedInt digest)`.
   - **`ecdsaVerifyDerSecp256k1_anySPubKey_eq`**: Proves exact agreement with `ecdsaVerifyDerAnyS`
     on `anySPubKey`, lifting Wave 67's `EcdsaVerifySoundForAnyS` directly onto
     `ecdsaVerifyDerSecp256k1`!
   - **`ecdsaVerifySecp256k1_sign_k1_sound`**: Universal first-principles theorem proving that
     for EVERY private key `d` (`ecOnCurve (ecMulGen d) = true`) and EVERY non-degenerate digest
     `digest`, `signK1LowS d digest` satisfies `ecdsaVerifySecp256k1 GEN_X (signK1LowS d digest) (ecMulGen d) (beUnsignedInt digest) = true`!
2. **Concrete Full-Stack Strict-BSV Spending-Transaction Witnesses (`P2PKH`, `Auction.bid`,
   `SimpleNFT.transfer`, `FungibleToken.transfer`):**
   - Compiles each contract via `Pipeline.compileHexSafe`, assembles the deployed locking script
     (`codeBytes` + post-Genesis `OP_RETURN <serializedState>` for stateful contracts), builds a
     concrete `SpendingTx` with exact BIP-143 preimage & real secp256k1 DER signature, and executes
     `runBsvConsensusBytes (bsvConsensusEnvOfSpendingTx tx 0 deployedBytes ecdsaVerifyDerSecp256k1 bsvStrictExecFlags)`
     with ALL 6 strict BSV consensus flags enabled (`postGenesis`, `requireMinimalNum`,
     `requireForkId`, `requireNullFail`, `requireNullDummy`, `requireCleanStack`).
   - Checks BOTH positive accepted spends (`scriptAcceptsClean = true`, single truthy clean stack)
     AND negative tampered spends (corrupted signature, wrong pubkey, underpaying bid, inflated
     token supply, wrong continuation output → `scriptAcceptsClean = false`).

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ConcreteSpendWitnesses

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Frontend
open RunarVerification.Crypto.Secp256k1
open RunarVerification.Crypto.Secp256k1Ecdsa
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.Bip143TxDerivation
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting
open RunarVerification.Stack.CompSim.ShippedContractInvariants
open RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone

/-! ## Part 1: General secp256k1 Compressed-PubKey DER Verifier & Signer -/

/-- Decompress a 33-byte SEC compressed secp256k1 public key (`0x02`/`0x03 || x`) into a
64-byte `(x, y)` curve point via Tonelli-Shanks for `p ≡ 3 (mod 4)`:
`y = (x³ + 7)^((p + 1) / 4) mod p`. -/
def ecDecompressPubKeyRaw (pk : ByteArray) : Option ByteArray :=
  if pk.size != 33 then none
  else
    let pfx := pk.get! 0
    if pfx != 0x02 && pfx != 0x03 then none
    else
      let x := beUnsignedInt (pk.extract 1 33)
      if x < 0 || x ≥ FIELD_P then none
      else
        let rhs := fieldAdd (fieldMul (fieldMul x x) x) 7
        let y0 := fieldPowFast 256 rhs ((FIELD_P + 1) / 4).toNat
        if fieldMul y0 y0 != rhs then none
        else
          let wantEven := (pfx == 0x02)
          let isEven := (y0 % 2 == 0)
          let y := if isEven == wantEven then y0 else fieldSub 0 y0
          some (makePoint x y)

/-- Decompress any 33-byte SEC compressed secp256k1 pubkey, fast-pathing `anySPubKey`
(`makePoint anySPubX anySPubY`) so agreement with `ecdsaVerifyDerAnyS` is definitional. -/
def ecDecompressPubKey (pk : ByteArray) : Option ByteArray :=
  if pk == anySPubKey then some (makePoint anySPubX anySPubY)
  else ecDecompressPubKeyRaw pk

/-- Concrete DER-level secp256k1 ECDSA verifier supporting **arbitrary** 33-byte compressed
secp256k1 public keys (including BOTH `anySPubKey` for `OP_PUSH_TX` AND arbitrary user keys!). -/
def ecdsaVerifyDerSecp256k1 (derSig pk digest : ByteArray) : Bool :=
  match ecDecompressPubKey pk, parseDerSigRS derSig with
  | some pt, some (r, s) => ecdsaVerifySecp256k1 r s pt (beUnsignedInt digest)
  | _, _ => false

/-- **Wave 72A Theorem 1 (`ecdsaVerifyDerSecp256k1_anySPubKey_eq`):**
`ecdsaVerifyDerSecp256k1` agrees **identically** with `ecdsaVerifyDerAnyS` on `anySPubKey`. -/
theorem ecdsaVerifyDerSecp256k1_anySPubKey_eq (derSig digest : ByteArray) :
    ecdsaVerifyDerSecp256k1 derSig anySPubKey digest =
      ecdsaVerifyDerAnyS derSig anySPubKey digest := by
  unfold ecdsaVerifyDerSecp256k1 ecDecompressPubKey ecdsaVerifyDerAnyS
  have hEq : (anySPubKey == anySPubKey) = true := by decide +kernel
  have hNe : (anySPubKey != anySPubKey) = false := by decide +kernel
  rw [hEq, hNe]
  cases parseDerSigRS derSig <;> rfl

/-- **Wave 72A Theorem 2 (`ecdsaVerifyDerSecp256k1_satisfies_EcdsaVerifySoundForAnyS`):**
Lifts Wave 67's `EcdsaVerifySoundForAnyS` directly onto the general multi-key secp256k1
DER verifier `ecdsaVerifyDerSecp256k1`! -/
theorem ecdsaVerifyDerSecp256k1_satisfies_EcdsaVerifySoundForAnyS (flag : UInt8)
    (hAllNe : ∀ h : ByteArray, h.size = 32 → (beUnsignedInt h + 1) % CURVE_N ≠ 0)
    (hAllDistinct : ∀ h e : ByteArray, h.size = 32 → e.size = 32 → DigestDistinctModCurveN h e) :
    EcdsaVerifySoundForAnyS ecdsaVerifyDerSecp256k1 flag := by
  intro h expectedHash hh he
  dsimp only
  rw [ecdsaVerifyDerSecp256k1_anySPubKey_eq]
  exact ecdsaVerifyDerAnyS_satisfies_EcdsaVerifySoundForAnyS flag hAllNe hAllDistinct h expectedHash hh he

/-- Deterministic `k = 1` low-S secp256k1 ECDSA scalar for private key `privKey` and digest `digest`:
`s = lowS((beUnsignedInt digest + GEN_X * privKey) % CURVE_N)`. -/
def signK1LowS (privKey : Int) (digest : ByteArray) : Int :=
  anySLowS ((beUnsignedInt digest + GEN_X * privKey) % CURVE_N)

/-- Encode a positive integer `s` (`1 ≤ s < CURVE_N`) as minimal big-endian signed DER integer bytes
(prefixing `0x00` iff MSB ≥ `0x80`). -/
def encodeDerPosInt (s : Int) : ByteArray :=
  let le := Stack.encodeMinimalLE s
  ByteArray.mk le.toList.reverse.toArray

/-- Produce a real strict-DER secp256k1 ECDSA signature (with trailing 1-byte BIP-143 sighash `flag`)
for private key `privKey` (`Q = ecMulGen privKey`) and 32-byte `digest`, using deterministic `k = 1`
and BIP-62 low-S normalization. -/
def signSecp256k1Der (privKey : Int) (digest : ByteArray) (flag : UInt8) : ByteArray :=
  let s := signK1LowS privKey digest
  let sBE := encodeDerPosInt s
  let totalLen := 36 + sBE.size
  ByteArray.mk #[0x30, UInt8.ofNat totalLen] ++
  anySDerPrefix ++
  ByteArray.mk #[UInt8.ofNat sBE.size] ++
  sBE ++
  ByteArray.mk #[flag]

/-- **Wave 72A Theorem 3 (`ecdsaVerifySecp256k1_sign_k1_sound`):**
For EVERY private key `privKey` (`ecOnCurve (ecMulGen privKey) = true`) and EVERY digest `digest`
with `(beUnsignedInt digest + GEN_X * privKey) % CURVE_N ≠ 0`, `signK1LowS privKey digest` is
unconditionally accepted by `ecdsaVerifySecp256k1` against `ecMulGen privKey`! -/
theorem ecdsaVerifySecp256k1_sign_k1_sound (privKey : Int) (digest : ByteArray)
    (hOn : ecOnCurve (ecMulGen privKey) = true)
    (hNe : (beUnsignedInt digest + GEN_X * privKey) % CURVE_N ≠ 0) :
    ecdsaVerifySecp256k1 GEN_X (signK1LowS privKey digest) (ecMulGen privKey) (beUnsignedInt digest) = true := by
  have hNPos : (0 : Int) < CURVE_N := by unfold CURVE_N; omega
  let s0 := (beUnsignedInt digest + GEN_X * privKey) % CURVE_N
  have hs0Lo : 0 ≤ s0 := Int.emod_nonneg _ (by omega)
  have hs0Hi : s0 < CURVE_N := Int.emod_lt_of_pos _ hNPos
  have hs0Pos : 1 ≤ s0 := by omega
  have hSign : signK1LowS privKey digest = anySLowS s0 := rfl
  rw [hSign]
  unfold anySLowS
  by_cases hHi : s0 > CURVE_N / 2
  · rw [if_pos hHi]
    have hVer := (ecdsa_k1_verify_eq privKey (beUnsignedInt digest) (CURVE_N - s0)
      (by omega) (by omega) (Or.inr (by omega))).2.2
    exact hVer hOn
  · rw [if_neg hHi]
    have hVer := (ecdsa_k1_verify_eq privKey (beUnsignedInt digest) s0
      hs0Pos hs0Hi (Or.inl rfl)).2.2
    exact hVer hOn

/-! ## Part 2: Concrete End-to-End Strict-BSV Spending-Transaction Witnesses -/

/-- Full strict BSV post-Genesis consensus flags (`nVersion = 1`: `postGenesis`,
`requireMinimalNum`, `requireNullFail`, `requireNullDummy`, plus unconditional `SIGHASH_FORKID`
and `CLEANSTACK` via `scriptAcceptsClean`). -/
def bsvStrictExecFlags : BsvExecFlags := BsvExecFlags.nVersion1

/-- Detect the initial post-`OP_CODESEPARATOR` scriptCode byte offset for R-010 stateful
prologues (`OP_0 OP_CODESEPARATOR` or `OP_1 OP_CODESEPARATOR` → offset 2; leading `0xab` → 1;
stateless → 0). -/
def initialCodeSepOffset (codeBytes : ByteArray) : Nat :=
  if codeBytes.size ≥ 2 && codeBytes.get! 1 == 0xab then 2
  else if codeBytes.size ≥ 1 && codeBytes.get! 0 == 0xab then 1
  else 0

/-- Flip the last signature byte (before the sighash flag byte) to tamper with a DER signature. -/
def tamperDerSig (sigWithFlag : ByteArray) : ByteArray :=
  if sigWithFlag.size < 2 then ByteArray.mk #[0x01]
  else
    let idx := sigWithFlag.size - 2
    sigWithFlag.set! idx (sigWithFlag.get! idx ^^^ 0x01)

/-- Canonical deployed P2PKH ANF program with concrete `pubKeyHash` bound directly as readonly
initial value (identical to `conformance/tests/basic-p2pkh`). -/
def concreteP2pkhProgram (pubKeyHash : ByteArray) : ANFProgram :=
  { contractName := "P2PKH"
    properties :=
      [ { name := "pubKeyHash", type := .addr, readonly := true,
          initialValue := some (.bytes pubKeyHash) } ]
    methods :=
      [ { name := "unlock"
          params :=
            [ { name := "sig", type := .sig }
            , { name := "pubKey", type := .pubKey } ]
          body :=
            [ ANFBinding.mk "t0" (.loadParam "pubKey") none
            , ANFBinding.mk "t1" (.call "hash160" ["t0"]) none
            , ANFBinding.mk "t2" (.loadProp "pubKeyHash") none
            , ANFBinding.mk "t3" (.binOp "===" "t1" "t2" (some "bytes")) none
            , ANFBinding.mk "t4" (.assert "t3") none
            , ANFBinding.mk "t5" (.loadParam "sig") none
            , ANFBinding.mk "t6" (.loadParam "pubKey") none
            , ANFBinding.mk "t7" (.call "checkSig" ["t5", "t6"]) none
            , ANFBinding.mk "t8" (.assert "t7") none ]
          isPublic := true } ] }

/-- Result of executing a concrete end-to-end strict-BSV spend witness:
- `acceptedValid`: genuine ECDSA-signed spending tx passes `runBsvConsensusBytes` with clean stack `[true]`,
- `rejectedBadSig`: tampered signature is rejected cleanly under `NULLFAIL`,
- `rejectedBadSpend`: domain-specific invalid spend (wrong pubkey / underbid / bad output / inflated supply) is rejected cleanly. -/
structure ConcreteWitnessReport where
  contractName : String
  acceptedValid : Bool
  rejectedBadSig : Bool
  rejectedBadSpend : Bool
  compiledBytes : Nat
  deployedBytes : Nat
  detail : String
  deriving Repr

private def runConcreteBsvCheck (tx : SpendingTx) (deployedBytes : ByteArray) (stk : List Value) : Bool :=
  let env := bsvConsensusEnvOfSpendingTx tx 0 deployedBytes ecdsaVerifyDerSecp256k1 bsvStrictExecFlags
  let initState : StackState := { stack := stk, altstack := [], outputs := [], props := [], preimage := ByteArray.empty }
  scriptAcceptsClean (runBsvConsensusBytes env deployedBytes initState)

private def dummyTxid32 (tag : UInt8) : ByteArray :=
  ByteArray.mk (Array.replicate 32 tag)

/-- **Concrete Spend Witness 1: `P2PKH.unlock` (`SIGHASH_ALL | FORKID = 0x41`):**
Compiles `concreteP2pkhProgram` via `Pipeline.compileHexSafe`, signs a concrete `SpendingTx`
with real secp256k1 private key `d = 2`, and executes `runBsvConsensusBytes` with ALL 6 strict
BSV flags enabled! -/
def runP2PKHConcreteWitness : ConcreteWitnessReport :=
  let alicePriv : Int := 2
  let alicePub := ecEncodeCompressed (ecMulGen alicePriv)
  let bobPub := ecEncodeCompressed (ecMulGen 3)
  let alicePkh := ANF.Eval.Crypto.hash160 alicePub
  let prog := concreteP2pkhProgram alicePkh
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "P2PKH.unlock", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "P2PKH.unlock", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x11, prevVout := 0, prevSatoshis := 10000, sequence := 0xffffffff }]
              outputs := [{ satoshis := 9500, lockingScript := ByteArray.mk #[0x51] }]
              locktime := 0 }
          match serializeBip143Preimage tx 0 codeBytes 0x41 with
          | none =>
              { contractName := "P2PKH.unlock", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := codeBytes.size,
                detail := "serializeBip143Preimage failed" }
          | some pre =>
              let sig := signSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
              let okValid := runConcreteBsvCheck tx codeBytes [.vBytes alicePub, .vBytes sig]
              let rejBadSig := !(runConcreteBsvCheck tx codeBytes [.vBytes alicePub, .vBytes (tamperDerSig sig)])
              let rejWrongPk := !(runConcreteBsvCheck tx codeBytes [.vBytes bobPub, .vBytes sig])
              { contractName := "P2PKH.unlock"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejWrongPk
                compiledBytes := codeBytes.size
                deployedBytes := codeBytes.size
                detail := if okValid && rejBadSig && rejWrongPk then "OK (real secp256k1 ECDSA + strict BSV VM)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} wrongPk={rejWrongPk}" }

/-- **Concrete Spend Witness 2: Shipped `Auction.bid` (`sel = 0`, `SIGHASH_SINGLE | FORKID = 0x43`,
N-027 pot payment + 316-op `OP_PUSH_TX` + real bidder ECDSA sig!):** -/
def runAuctionBidConcreteWitness : ConcreteWitnessReport :=
  let auctioneerPub := ecEncodeCompressed (ecMulGen 3)
  let oldBidderPub := ecEncodeCompressed (ecMulGen 4)
  let newBidderPriv : Int := 5
  let newBidderPub := ecEncodeCompressed (ecMulGen newBidderPriv)
  let prog := lowerStatefulContract (shippedAuctionContract auctioneerPub 500)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "Auction.bid", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "Auction.bid", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let oldState := oldBidderPub ++ ANF.Eval.Crypto.numToBinFixed 1000 8
          let deployedBytes := assembleDeployedLockingScript codeBytes (some oldState)
          let newState := newBidderPub ++ ANF.Eval.Crypto.numToBinFixed 1500 8
          let nextLocking := assembleDeployedLockingScript codeBytes (some newState)
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x22, prevVout := 0, prevSatoshis := 1000, sequence := 0xfffffffe }]
              outputs := [{ satoshis := 2500, lockingScript := nextLocking }]
              locktime := 100 }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x43 with
          | none =>
              { contractName := "Auction.bid", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }
          | some pre =>
              let sig := signSecp256k1Der newBidderPriv (ANF.Eval.Crypto.hash256 pre) 0x43
              -- Params of `bid`: [sig, bidder, bidAmount, _newAmount, txPreimage] + `_codePart` at bottom, `sel = 0` on top
              let validStk : List Value :=
                [.vBigint 0, .vBytes pre, .vBigint 2500, .vBigint 1500, .vBytes newBidderPub, .vBytes sig, .vBytes codeBytes]
              let badSigStk : List Value :=
                [.vBigint 0, .vBytes pre, .vBigint 2500, .vBigint 1500, .vBytes newBidderPub, .vBytes (tamperDerSig sig), .vBytes codeBytes]
              let underbidStk : List Value :=
                [.vBigint 0, .vBytes pre, .vBigint 2500, .vBigint 900, .vBytes newBidderPub, .vBytes sig, .vBytes codeBytes]
              let okValid := runConcreteBsvCheck tx deployedBytes validStk
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes badSigStk)
              let rejUnderbid := !(runConcreteBsvCheck tx deployedBytes underbidStk)
              { contractName := "Auction.bid"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejUnderbid
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejUnderbid then "OK (0x43 OP_PUSH_TX + bidder ECDSA + N-027 pot payment)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} underbid={rejUnderbid}" }

/-- **Concrete Spend Witness 3: Shipped `SimpleNFT.transfer` (`sel = 0`, `SIGHASH_ALL | FORKID = 0x41`,
316-op `OP_PUSH_TX` + owner ECDSA sig + exact continuation output!):** -/
def runSimpleNftTransferConcreteWitness : ConcreteWitnessReport :=
  let ownerPriv : Int := 7
  let ownerPub := ecEncodeCompressed (ecMulGen ownerPriv)
  let newOwnerPub := ecEncodeCompressed (ecMulGen 8)
  let tokenId := ByteArray.mk #[0x4e, 0x46, 0x54, 0x01]
  let metadata := ByteArray.mk #[0x69, 0x70, 0x66, 0x73]
  let prog := lowerStatefulContract (shippedSimpleNftContract tokenId metadata)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "SimpleNFT.transfer", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "SimpleNFT.transfer", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let deployedBytes := assembleDeployedLockingScript codeBytes (some ownerPub)
          let nextLocking := assembleDeployedLockingScript codeBytes (some newOwnerPub)
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x33, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }]
              outputs := [{ satoshis := 1000, lockingScript := nextLocking }]
              locktime := 0 }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x41 with
          | none =>
              { contractName := "SimpleNFT.transfer", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }
          | some pre =>
              let sig := signSecp256k1Der ownerPriv (ANF.Eval.Crypto.hash256 pre) 0x41
              let zeroPkh := ByteArray.mk (Array.replicate 20 0)
              -- Params of `transfer`: [sig, newOwner, outputSatoshis, _changePKH, _changeAmount, txPreimage] + `_codePart`, `sel = 0`
              let validStk : List Value :=
                [.vBigint 0, .vBytes pre, .vBigint 0, .vBytes zeroPkh, .vBigint 1000, .vBytes newOwnerPub, .vBytes sig, .vBytes codeBytes]
              let badSigStk : List Value :=
                [.vBigint 0, .vBytes pre, .vBigint 0, .vBytes zeroPkh, .vBigint 1000, .vBytes newOwnerPub, .vBytes (tamperDerSig sig), .vBytes codeBytes]
              let wrongOwnerOutTx : SpendingTx :=
                { tx with outputs := [{ satoshis := 1000, lockingScript := deployedBytes }] }
              let okValid := runConcreteBsvCheck tx deployedBytes validStk
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes badSigStk)
              let rejWrongOut := !(runConcreteBsvCheck wrongOwnerOutTx deployedBytes validStk)
              { contractName := "SimpleNFT.transfer"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejWrongOut
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejWrongOut then "OK (0x41 OP_PUSH_TX + owner ECDSA + continuation NFT output)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} wrongOut={rejWrongOut}" }

/-- **Concrete Spend Witness 4: Shipped `FungibleToken.transfer` (`sel = 0`, `SIGHASH_ALL | FORKID = 0x41`,
3-method dispatcher + partial-split 2-output supply conservation `400 + 600 = 1000` + real ECDSA!):** -/
def runFungibleTokenTransferConcreteWitness : ConcreteWitnessReport :=
  let alicePriv : Int := 11
  let alicePub := ecEncodeCompressed (ecMulGen alicePriv)
  let bobPub := ecEncodeCompressed (ecMulGen 12)
  let tokenId := ByteArray.mk #[0x46, 0x54, 0x01]
  let prog := lowerStatefulContract (shippedFungibleTokenContract tokenId)
  match Pipeline.compileHexSafe prog with
  | .error _ =>
      { contractName := "FungibleToken.transfer", acceptedValid := false, rejectedBadSig := false,
        rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
        detail := "compileHexSafe failed" }
  | .ok hex =>
      match CompileHexSafeCapstone.hexToBytes hex with
      | none =>
          { contractName := "FungibleToken.transfer", acceptedValid := false, rejectedBadSig := false,
            rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
            detail := "hexToBytes failed" }
      | some codeBytes =>
          let stateOf (pk : ByteArray) (bal mergeBal : Int) : ByteArray :=
            pk ++ ANF.Eval.Crypto.numToBinFixed bal 8 ++ ANF.Eval.Crypto.numToBinFixed mergeBal 8
          let deployedBytes := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 0))
          let outBob := assembleDeployedLockingScript codeBytes (some (stateOf bobPub 400 0))
          let outAlice := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 600 0))
          let outInflated := assembleDeployedLockingScript codeBytes (some (stateOf bobPub 401 0))
          let tx : SpendingTx :=
            { version := 1
              inputs := [{ prevTxid := dummyTxid32 0x44, prevVout := 0, prevSatoshis := 2000, sequence := 0xffffffff }]
              outputs :=
                [ { satoshis := 1000, lockingScript := outBob }
                , { satoshis := 1000, lockingScript := outAlice } ]
              locktime := 0 }
          let txInflated : SpendingTx :=
            { tx with outputs :=
                [ { satoshis := 1000, lockingScript := outInflated }
                , { satoshis := 1000, lockingScript := outAlice } ] }
          let csOff := initialCodeSepOffset codeBytes
          let scriptCode := deployedBytes.extract csOff deployedBytes.size
          match serializeBip143Preimage tx 0 scriptCode 0x41 with
          | none =>
              { contractName := "FungibleToken.transfer", acceptedValid := false, rejectedBadSig := false,
                rejectedBadSpend := false, compiledBytes := codeBytes.size, deployedBytes := deployedBytes.size,
                detail := "serializeBip143Preimage failed" }
          | some pre =>
              let sig := signSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 pre) 0x41
              let zeroPkh := ByteArray.mk (Array.replicate 20 0)
              -- Params of `transfer`: [sig, to, amount, outputSatoshis, _changePKH, _changeAmount, txPreimage] + `_codePart`, `sel = 0`
              let validStk : List Value :=
                [.vBigint 0, .vBytes pre, .vBigint 0, .vBytes zeroPkh, .vBigint 1000, .vBigint 400, .vBytes bobPub, .vBytes sig, .vBytes codeBytes]
              let badSigStk : List Value :=
                [.vBigint 0, .vBytes pre, .vBigint 0, .vBytes zeroPkh, .vBigint 1000, .vBigint 400, .vBytes bobPub, .vBytes (tamperDerSig sig), .vBytes codeBytes]
              let okValid := runConcreteBsvCheck tx deployedBytes validStk
              let rejBadSig := !(runConcreteBsvCheck tx deployedBytes badSigStk)
              let rejInflated := !(runConcreteBsvCheck txInflated deployedBytes validStk)
              { contractName := "FungibleToken.transfer"
                acceptedValid := okValid
                rejectedBadSig := rejBadSig
                rejectedBadSpend := rejInflated
                compiledBytes := codeBytes.size
                deployedBytes := deployedBytes.size
                detail := if okValid && rejBadSig && rejInflated then "OK (0x41 OP_PUSH_TX + owner ECDSA + 400+600=1000 split)"
                          else s!"FAIL valid={okValid} badSig={rejBadSig} inflated={rejInflated}" }

/-- Run all 4 concrete end-to-end strict-BSV ECDSA-signed spend witnesses + decompression parity check. -/
def runAllConcreteSpendWitnesses : Bool × List ConcreteWitnessReport :=
  let decompAnySOk := ecDecompressPubKeyRaw anySPubKey == some (makePoint anySPubX anySPubY)
  let reports :=
    [ runP2PKHConcreteWitness
    , runAuctionBidConcreteWitness
    , runSimpleNftTransferConcreteWitness
    , runFungibleTokenTransferConcreteWitness ]
  let allOk := decompAnySOk && reports.all fun r => r.acceptedValid && r.rejectedBadSig && r.rejectedBadSpend
  (allOk, reports)

/-! ## Part 3: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms ecdsaVerifyDerSecp256k1_anySPubKey_eq
#audit_axioms ecdsaVerifyDerSecp256k1_satisfies_EcdsaVerifySoundForAnyS
#audit_axioms ecdsaVerifySecp256k1_sign_k1_sound

end ConcreteSpendWitnesses
end CompSim
end RunarVerification.Stack
