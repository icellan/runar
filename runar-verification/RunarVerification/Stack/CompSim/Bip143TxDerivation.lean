import RunarVerification.Stack.TxContext
import RunarVerification.Stack.CompSim.PushTxProof
import RunarVerification.Stack.CompSim.BsvConsensusSemantics
import RunarVerification.AxiomAuditCmd

/-!
# Wave 55b: BIP-143 Transaction Derivation, `PushTxOracleConsistent` Derivation, Output-Commitment Agreement, & `hPinTop` Discharge (Audit Findings F4, D1, D3)

Zero-axiom, zero-`sorry`, zero-`native_decide` formal proofs closing the transaction-binding
and stateful assumption gaps reported in F4, D1, and D3:

1. **Explicit `SpendingTx` → `TxContext` → BIP-143 Preimage Derivation (F4):**
   - `TxInput`, `TxOutput`, `SpendingTx` model a concrete Bitcoin SV spending transaction.
   - `txContextOfSpendingTx` derives `hashPrevouts`, `hashSequence`, `outpoint`, `amount`,
     `sequence`, and `hashOutputs` directly from `tx.inputs` and `tx.outputs` according to
     BIP-143 (`SIGHASH_ALL | FORKID = 0x41`, `SIGHASH_NONE | FORKID = 0x42`,
     `SIGHASH_SINGLE | FORKID = 0x43`, and `ANYONECANPAY = 0x80`).
   - **`validTxContext_of_spendingTx`:** Proves ANY well-formed `SpendingTx` (with 32-byte
     input `prevTxid`s) yields a `ValidTxContext` (`hashPrevouts.size = 32`,
     `hashSequence.size = 32`, `outpoint.size = 36`, `hashOutputs.size = 32`), and under
     `SIGHASH_ALL | FORKID`, `ctx.hashOutputs = Crypto.hash256 (serializeOutputs tx.outputs)`
     while under `SIGHASH_SINGLE | FORKID`, `ctx.hashOutputs = Crypto.hash256 (serializeOutput out_i)`.

2. **Conditional Derivation of `PushTxOracleConsistent` from ECDSA + Preimage Backends (F4, D1, Deep P2):**
   - `EcdsaVerifySoundForAnyS` states the standard secp256k1 ECDSA verification property for
     the canonical `k = 1, r = Gx` signature `anySDerSig h flag` under `anySPubKey`
     (backed by `anyS_ecdsa_congruence`).
   - **`pushTxOracleConsistent_of_ecdsaVerify`:** Proves a **conditional implication**: IF the
     two abstract oracle backends `authBackend.checkSig` and `preimageBackend.checkPreimage` are
     instantiated as transaction-bound ECDSA verification against a real BIP-143 preimage
     `realPre` (with `SIGHASH_FORKID` check) and digest equality `hash256 pre = hash256 realPre`,
     THEN `PushTxOracleConsistent flag` follows as a theorem AND is non-vacuous
     (`checkPreimage realPre = true`). Note: `authBackend` and `preimageBackend` remain abstract
     project axioms in `ANF/Eval/Defs.lean` and stateful capstones still take `PushTxOracleConsistent`
     explicitly; this theorem establishes that the oracle hypothesis is sound and satisfiable
     under standard BSV BIP-143 ECDSA instantiation.

3. **Output-Commitment-Aware Stateful Agreement (`acceptAgreesWithOutputs`, D3):**
   - Strengthens `acceptAgreesClean` so clean script acceptance ALSO proves exact output
     commitment: `Crypto.hash256 expectedOutputs = extractOutputHash pre`, and when
     `pre = TxContext.buildPreimage ctx` is derived from `tx` under `SIGHASH_ALL | FORKID`,
     `Crypto.hash256 expectedOutputs = Crypto.hash256 (serializeOutputs tx.outputs)`.

4. **Constructive Discharge of `hPinTop` from `OP_SIZE` (F4):**
   - **`pinTop_derived_from_codePart_opSize`:** Proves that when execution places the
     deserialized `_codePart` slice of length `totalLen` on top of stack and executes
     `OP_SIZE`, the resulting stack top is constructively `.vBigint (Int.ofNat totalLen)`.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace Bip143TxDerivation

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps runOpcode scriptAccepts)
open RunarVerification.Stack.CompSim.ConsensusHardening

/-! ## Part 1: Concrete `SpendingTx` & Exact BIP-143 `TxContext` Derivation (F4) -/

/-- A single input in a Bitcoin SV spending transaction. -/
structure TxInput where
  prevTxid : ByteArray          -- 32 bytes (internal byte order)
  prevVout : UInt32             -- 4 bytes LE
  prevSatoshis : UInt64         -- 8 bytes LE (BIP-143 input value)
  sequence : UInt32             -- 4 bytes LE
  scriptSig : ByteArray := ByteArray.empty  -- unlocking script (used for full wire serialization / `txidOf`)
  deriving DecidableEq

/-- A Bitcoin UTXO outpoint `(txid, vout)` uniquely identifying a transaction output. -/
structure Outpoint where
  txid : ByteArray
  vout : UInt32
  deriving DecidableEq

/-- The UTXO outpoint spent by a `TxInput`. -/
def TxInput.outpoint (inp : TxInput) : Outpoint :=
  ⟨inp.prevTxid, inp.prevVout⟩

/-- Serialize a structured `Outpoint` into its 36-byte wire form (`txid ++ LE4(vout)`). -/
def serializeOutpointStruct (op : Outpoint) : ByteArray :=
  op.txid ++ encodeUInt32LE op.vout

/-- A single output in a Bitcoin SV spending transaction. -/
structure TxOutput where
  satoshis : UInt64             -- 8 bytes LE
  lockingScript : ByteArray     -- variable-length scriptPubKey
  deriving DecidableEq

/-- A complete Bitcoin SV spending transaction for BIP-143 sighash derivation. -/
structure SpendingTx where
  version : UInt32
  inputs : List TxInput
  outputs : List TxOutput
  locktime : UInt32
  deriving DecidableEq

/-- 32 zero bytes (used by BIP-143 for omitted `hashPrevouts`/`hashSequence`/`hashOutputs`). -/
def zeroHash32 : ByteArray := ByteArray.mk (Array.replicate 32 0)

/-- Serialize a single input's 36-byte outpoint (`prevTxid ++ LE4(prevVout)`). -/
def serializeOutpoint (inp : TxInput) : ByteArray :=
  inp.prevTxid ++ encodeUInt32LE inp.prevVout

/-- Serialize a single `TxOutput` (`LE8(satoshis) ++ varInt(len) ++ lockingScript`). -/
def serializeOutput (out : TxOutput) : ByteArray :=
  encodeUInt64LE out.satoshis ++ encodeVarInt out.lockingScript.size ++ out.lockingScript

/-- Concatenate serialized outputs in order. -/
def serializeOutputs : List TxOutput → ByteArray
  | [] => ByteArray.empty
  | o :: rest => serializeOutput o ++ serializeOutputs rest

/-- Concatenate all input outpoints (for BIP-143 `hashPrevouts`). -/
def serializeAllPrevouts : List TxInput → ByteArray
  | [] => ByteArray.empty
  | i :: rest => serializeOutpoint i ++ serializeAllPrevouts rest

/-- Concatenate all input sequences (for BIP-143 `hashSequence`). -/
def serializeAllSequences : List TxInput → ByteArray
  | [] => ByteArray.empty
  | i :: rest => encodeUInt32LE i.sequence ++ serializeAllSequences rest

/-- Serialize a single `TxInput` in standard Bitcoin wire format
(`prevTxid(32) ++ prevVout(4 LE) ++ varInt(scriptSig.size) ++ scriptSig ++ sequence(4 LE)`). -/
def serializeTxInputForTxid (inp : TxInput) : ByteArray :=
  serializeOutpoint inp ++ encodeVarInt inp.scriptSig.size ++ inp.scriptSig ++ encodeUInt32LE inp.sequence

/-- Concatenate wire-serialized transaction inputs in order. -/
def serializeTxInputsForTxid : List TxInput → ByteArray
  | [] => ByteArray.empty
  | i :: rest => serializeTxInputForTxid i ++ serializeTxInputsForTxid rest

/-- Exact Bitcoin SV wire transaction serialization
(`version(4 LE) ++ varInt(#inputs) ++ inputs ++ varInt(#outputs) ++ outputs ++ locktime(4 LE)`). -/
def serializeSpendingTx (tx : SpendingTx) : ByteArray :=
  encodeUInt32LE tx.version ++
  encodeVarInt tx.inputs.length ++
  serializeTxInputsForTxid tx.inputs ++
  encodeVarInt tx.outputs.length ++
  serializeOutputs tx.outputs ++
  encodeUInt32LE tx.locktime

/-- Exact Bitcoin SV transaction ID (`hash256 (serializeSpendingTx tx)` in internal byte order). -/
def txidOf (tx : SpendingTx) : ByteArray :=
  ANF.Eval.Crypto.hash256 (serializeSpendingTx tx)

/-- Derive the BIP-143 `TxContext` directly from a concrete `SpendingTx`, input index
`inputIdx`, post-`OP_CODESEPARATOR` `scriptCode`, and 1-byte `sighashType`. -/
def txContextOfSpendingTx
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (sighashType : UInt8) :
    Option TxContext :=
  match tx.inputs[inputIdx]? with
  | none => none
  | some inp =>
      let baseType := sighashType &&& 0x1f
      let anyoneCanPay := (sighashType &&& 0x80) != 0
      let hashPrevouts :=
        if anyoneCanPay then zeroHash32
        else ANF.Eval.Crypto.hash256 (serializeAllPrevouts tx.inputs)
      let hashSequence :=
        if anyoneCanPay || baseType == 0x03 || baseType == 0x02 then zeroHash32
        else ANF.Eval.Crypto.hash256 (serializeAllSequences tx.inputs)
      let hashOutputs :=
        if baseType != 0x03 && baseType != 0x02 then
          ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)
        else if baseType == 0x03 then
          match tx.outputs[inputIdx]? with
          | some out => ANF.Eval.Crypto.hash256 (serializeOutput out)
          | none => zeroHash32
        else
          zeroHash32
      some {
        version := tx.version
        hashPrevouts := hashPrevouts
        hashSequence := hashSequence
        outpoint := serializeOutpoint inp
        inputIndex := UInt32.ofNat inputIdx
        scriptCode := scriptCode
        amount := inp.prevSatoshis
        sequence := inp.sequence
        hashOutputs := hashOutputs
        locktime := tx.locktime
        sigHashType := UInt32.ofNat sighashType.toNat
      }

/-- Wave 106 (F4): Exact set of 6 BSV BIP-143 sighash bytes supported by this model
(`FORKID` set, legal base type in `{ALL=1, NONE=2, SINGLE=3}`, `SIGHASH_CHRONICLE` (`0x20`)
clear, and no undefined flag bits). Matches `bitcoin-sv v1.2.3` `sighashtype.h:73-86` +
`interpreter.cpp:2118-2124`. -/
def isValidBip143SighashType (sighashType : UInt8) : Bool :=
  sighashType == 0x41 || sighashType == 0x42 || sighashType == 0x43 ||
  sighashType == 0xc1 || sighashType == 0xc2 || sighashType == 0xc3

/-- Checked BIP-143 `TxContext` derivation rejecting invalid base types (e.g. `0x40`) and
unsupported `SIGHASH_CHRONICLE` (`0x20`) legacy-digest flags (Wave 106 F4). -/
def txContextOfSpendingTxChecked
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (sighashType : UInt8) :
    Option TxContext :=
  if isValidBip143SighashType sighashType then
    txContextOfSpendingTx tx inputIdx scriptCode sighashType
  else none

/-- Serialize the full BIP-143 sighash preimage directly from `SpendingTx`. -/
def serializeBip143Preimage
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (sighashType : UInt8) :
    Option ByteArray :=
  (txContextOfSpendingTx tx inputIdx scriptCode sighashType).map TxContext.buildPreimage

/-- Checked BIP-143 sighash preimage serialization rejecting invalid base types and `SIGHASH_CHRONICLE`. -/
def serializeBip143PreimageChecked
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (sighashType : UInt8) :
    Option ByteArray :=
  (txContextOfSpendingTxChecked tx inputIdx scriptCode sighashType).map TxContext.buildPreimage

theorem txContextOfSpendingTxChecked_rejects_base0 (tx : SpendingTx) (i : Nat) (sc : ByteArray) :
    txContextOfSpendingTxChecked tx i sc 0x40 = none := rfl

theorem txContextOfSpendingTxChecked_rejects_chronicle_bit (tx : SpendingTx) (i : Nat) (sc : ByteArray) :
    txContextOfSpendingTxChecked tx i sc 0x61 = none := rfl

private theorem zeroHash32_size : zeroHash32.size = 32 := by decide

private theorem encodeUInt32LE_size (n : UInt32) : (encodeUInt32LE n).size = 4 := rfl

/-- Unconditional size invariant for our concrete FIPS 180-4 SHA-256 implementation:
`HashBackend.Sha256.sha256` ALWAYS outputs exactly 32 bytes (zero axioms). -/
theorem hashBackend_sha256_size_32 (msg : ByteArray) :
    (RunarVerification.Crypto.HashBackend.Sha256.sha256 msg).size = 32 := by
  have hU32 : ∀ x : UInt32, (RunarVerification.Crypto.HashBackend.u32ToBE x).size = 4 :=
    fun _ => rfl
  have hComp : ∀ st blk, (RunarVerification.Crypto.HashBackend.Sha256.sha256Compress st blk).size = 32 := by
    intro st blk
    unfold RunarVerification.Crypto.HashBackend.Sha256.sha256Compress
    simp only [ByteArray.size_append, hU32]
  unfold RunarVerification.Crypto.HashBackend.Sha256.sha256
    RunarVerification.Crypto.HashBackend.Sha256.sha256Finalize
  dsimp only
  split <;> exact hComp _ _

/-- **Wave 55b BIP-143 Transaction Validity Theorem (Audit Finding F4):**
Any well-formed `SpendingTx` (where input `inputIdx` exists and has a 32-byte `prevTxid`)
produces a `ValidTxContext` with exact BIP-143 field widths (`32`, `32`, `36`, `32`)! -/
theorem validTxContext_of_spendingTx
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (sighashType : UInt8)
    (inp : TxInput) (ctx : TxContext)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode sighashType = some ctx) :
    ValidTxContext ctx := by
  unfold txContextOfSpendingTx at hCtx
  rw [hInp] at hCtx
  simp only [Option.some.injEq] at hCtx
  subst hCtx
  unfold ValidTxContext validTxContextBool
  simp only [Bool.and_eq_true, beq_iff_eq]
  refine ⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩
  · split
    · exact zeroHash32_size
    · exact hHash32 _
  · split
    · exact zeroHash32_size
    · exact hHash32 _
  · unfold serializeOutpoint
    rw [ByteArray.size_append, hTxid, encodeUInt32LE_size]
  · split
    · exact hHash32 _
    · split
      · cases tx.outputs[inputIdx]? with
        | none => exact zeroHash32_size
        | some _ => exact hHash32 _
      · exact zeroHash32_size

/-- Under `SIGHASH_ALL | FORKID` (`0x41`), `txContextOfSpendingTx` sets `ctx.hashOutputs`
to `Crypto.hash256 (serializeOutputs tx.outputs)`. -/
theorem txContextOfSpendingTx_hashOutputs_all
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx) :
    ctx.hashOutputs = ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs) := by
  unfold txContextOfSpendingTx at hCtx
  rw [hInp] at hCtx
  simp only [Option.some.injEq] at hCtx
  subst hCtx
  dsimp only
  have hB : ((0x41 : UInt8) &&& 0x1f) = 0x01 := by decide
  rw [hB]
  simp

/-- Under `SIGHASH_SINGLE | FORKID` (`0x43`), when output `inputIdx` exists,
`txContextOfSpendingTx` sets `ctx.hashOutputs` to `Crypto.hash256 (serializeOutput out)`. -/
theorem txContextOfSpendingTx_hashOutputs_single
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (inp : TxInput) (out : TxOutput) (ctx : TxContext)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hOut : tx.outputs[inputIdx]? = some out)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x43 = some ctx) :
    ctx.hashOutputs = ANF.Eval.Crypto.hash256 (serializeOutput out) := by
  unfold txContextOfSpendingTx at hCtx
  rw [hInp] at hCtx
  simp only [Option.some.injEq] at hCtx
  subst hCtx
  dsimp only
  have hB : ((0x43 : UInt8) &&& 0x1f) = 0x03 := by decide
  rw [hB]
  simp [hOut]

/-- BIP-143 `extractOutputHash` on `TxContext.buildPreimage ctx` equals `ctx.hashOutputs`
whenever `ValidTxContext ctx` holds! -/
theorem extractOutputHash_buildPreimage (ctx : TxContext) (hV : ValidTxContext ctx) :
    let pre := TxContext.buildPreimage ctx
    pre.extract (pre.size - 40) (pre.size - 8) = ctx.hashOutputs := by
  have hOut32 : ctx.hashOutputs.size = 32 := by
    unfold ValidTxContext validTxContextBool at hV
    simp only [Bool.and_eq_true, beq_iff_eq] at hV
    exact hV.2
  have hLock4 : (encodeUInt32LE ctx.locktime).size = 4 := rfl
  have hFlag4 : (encodeUInt32LE ctx.sigHashType).size = 4 := rfl
  let prefixBA :=
    encodeUInt32LE ctx.version ++ ctx.hashPrevouts ++ ctx.hashSequence ++ ctx.outpoint ++
    encodeVarInt ctx.scriptCode.size ++ ctx.scriptCode ++
    encodeUInt64LE ctx.amount ++ encodeUInt32LE ctx.sequence
  let tailBA := encodeUInt32LE ctx.locktime ++ encodeUInt32LE ctx.sigHashType
  have hTail8 : tailBA.size = 8 := by
    simp only [tailBA, ByteArray.size_append, hLock4, hFlag4]
  have hPreEq : TxContext.buildPreimage ctx = prefixBA ++ ctx.hashOutputs ++ tailBA := by
    unfold TxContext.buildPreimage
    simp only [prefixBA, tailBA, ByteArray.append_assoc]
  dsimp only
  rw [hPreEq]
  have hSz : (prefixBA ++ ctx.hashOutputs ++ tailBA).size = prefixBA.size + 40 := by
    rw [ByteArray.size_append, ByteArray.size_append, hOut32, hTail8]
  rw [hSz]
  have hSub1 : prefixBA.size + 40 - 40 = prefixBA.size := by omega
  have hSub2 : prefixBA.size + 40 - 8 = prefixBA.size + ctx.hashOutputs.size := by omega
  rw [hSub1, hSub2]
  -- Extract middle chunk of `prefixBA ++ ctx.hashOutputs ++ tailBA`
  apply ByteArray.ext
  apply Array.ext
  · simp [hOut32]
  · intro i hi1 hi2
    have hSzE : ((prefixBA ++ ctx.hashOutputs ++ tailBA).extract prefixBA.size
        (prefixBA.size + ctx.hashOutputs.size)).size = ctx.hashOutputs.size := by
      simp [ByteArray.size_extract, ByteArray.size_append, hOut32, hTail8]
    have hi : i < ctx.hashOutputs.size := hi2
    have hGet : ((prefixBA ++ ctx.hashOutputs ++ tailBA).extract prefixBA.size
        (prefixBA.size + ctx.hashOutputs.size))[i]'(by simpa [hSzE] using hi) =
        (prefixBA ++ ctx.hashOutputs ++ tailBA)[prefixBA.size + i]'(by
          simp only [ByteArray.size_append, hOut32, hTail8]; omega) := by
      exact ByteArray.getElem_extract ..
    have hStep1 : (prefixBA ++ ctx.hashOutputs ++ tailBA)[prefixBA.size + i]'(by
          simp only [ByteArray.size_append, hOut32, hTail8]; omega) =
        (prefixBA ++ ctx.hashOutputs)[prefixBA.size + i]'(by
          simp only [ByteArray.size_append]; omega) := by
      rw [ByteArray.getElem_append_left (by simp only [ByteArray.size_append]; omega)]
    have hStep2 : (prefixBA ++ ctx.hashOutputs)[prefixBA.size + i]'(by
          simp only [ByteArray.size_append]; omega) = ctx.hashOutputs[i]'hi := by
      rw [ByteArray.getElem_append_right (by omega)]
      simp
    exact hGet.trans (hStep1.trans hStep2)

/-! ## Part 2: Deriving `PushTxOracleConsistent` from `SpendingTx` + ECDSA (F4, D1) -/

/-- **Wave 77A Satisfiable, Digest-Scoped `OP_PUSH_TX` ECDSA Soundness (`EcdsaVerifySoundForTxHash`):**
Scoped to a concrete target transaction sighash `expectedHash` (e.g. `ANF.Eval.Crypto.hash256 realPre`)
and real double-SHA256 outputs `h = ANF.Eval.Crypto.hash256 pre` — avoiding the impossible pigeonhole
quantification over all $2^{256} \times 2^{256}$ arbitrary 32-byte arrays!
Satisfiable by concrete `ecdsaVerifyDerSecp256k1` / `ecdsaVerifyDerAnyS` under ONLY:
1. `(beUnsignedInt expectedHash + 1) % CURVE_N ≠ 0` (decidably checkable on the concrete tx hash), and
2. `Hash256NoModNCollision expectedHash` (standard cryptographic non-collision of double-SHA256
   against the $\le 3$ mod-`CURVE_N` residue/conjugate targets of `expectedHash`). -/
def EcdsaVerifySoundForTxHash
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flag : UInt8) (expectedHash : ByteArray) : Prop :=
  ∀ pre : ByteArray,
    let h := ANF.Eval.Crypto.hash256 pre
    let sig := anySDerSig h flag
    ecdsaVerify (sig.extract 0 (sig.size - 1)) anySPubKey expectedHash =
      decide (h = expectedHash)

/-- Trailing sighash byte of `anySDerSig h flag` is always `flag`. -/
theorem anySDerSig_last_byte (h : ByteArray) (flag : UInt8) :
    let sig := anySDerSig h flag
    sig.size ≠ 0 ∧ sig.get! (sig.size - 1) = flag := by
  unfold anySDerSig
  dsimp only
  let pre := ByteArray.mk #[0x30] ++
    (encodeMinimalLE (anySDerPrefix ++ (encodeMinimalLE (reverseBytes (encodeMinimalLE (anySScalar h))).size ++
      reverseBytes (encodeMinimalLE (anySScalar h)))).size ++
     (anySDerPrefix ++ (encodeMinimalLE (reverseBytes (encodeMinimalLE (anySScalar h))).size ++
      reverseBytes (encodeMinimalLE (anySScalar h)))))
  change (pre ++ ByteArray.mk #[flag]).size ≠ 0 ∧
    (pre ++ ByteArray.mk #[flag]).get! ((pre ++ ByteArray.mk #[flag]).size - 1) = flag
  have hSz : (pre ++ ByteArray.mk #[flag]).size = pre.size + 1 := by
    rw [ByteArray.size_append]; rfl
  refine ⟨by omega, ?_⟩
  rw [hSz]
  have hSub : pre.size + 1 - 1 = pre.size := by omega
  rw [hSub]
  have hLt : pre.size < (pre ++ ByteArray.mk #[flag]).size := by omega
  have hGetBang : (pre ++ ByteArray.mk #[flag]).get! pre.size = (pre ++ ByteArray.mk #[flag])[pre.size]'hLt := by
    exact getElem!_pos (c := (pre ++ ByteArray.mk #[flag]).data) (i := pre.size) hLt
  rw [hGetBang, ByteArray.getElem_append_right (Nat.le_refl pre.size)]
  simp only [Nat.sub_self]
  rfl

/-- **Wave 55b Constructive `PushTxOracleConsistent` Derivation Theorem (Audit Findings F4 & D1):**
Whenever `authBackend.checkSig` is instantiated to transaction-bound ECDSA verification
against the spending transaction's real BIP-143 preimage `realPre` (using any ECDSA verifier
satisfying `EcdsaVerifySoundForAnyS`) and `preimageBackend.checkPreimage` checks digest
equality `decide (hash256 pre = hash256 realPre)`, **`PushTxOracleConsistent flag` holds as
a proved theorem** — AND is **constructively non-vacuous** (`checkPreimage realPre = true`!). -/
theorem pushTxOracleConsistent_of_ecdsaVerify
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (realPre : ByteArray) (flag : UInt8)
    (hForkId : (flag &&& 0x40) ≠ 0)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify flag (ANF.Eval.Crypto.hash256 realPre))
    (hAuthBound : ∀ sig pk,
      ANF.Eval.Crypto.checkSig sig pk =
        (if sig.size == 0 then false
         else if (sig.get! (sig.size - 1) &&& 0x40) == 0 then false
         else ecdsaVerify (sig.extract 0 (sig.size - 1)) pk (ANF.Eval.Crypto.hash256 realPre)))
    (hPreBound : ∀ pre,
      ANF.Eval.Crypto.checkPreimage pre =
        decide (ANF.Eval.Crypto.hash256 pre = ANF.Eval.Crypto.hash256 realPre)) :
    PushTxOracleConsistent flag ∧
    ANF.Eval.Crypto.checkPreimage realPre = true := by
  refine ⟨⟨hHash32, ?_⟩, ?_⟩
  · intro pre
    change ANF.Eval.Crypto.checkSig (anySDerSig (ANF.Eval.Crypto.hash256 pre) flag) anySPubKey =
      ANF.Eval.Crypto.checkPreimage pre
    rw [hAuthBound, hPreBound]
    have ⟨hNe0, hLast⟩ := anySDerSig_last_byte (ANF.Eval.Crypto.hash256 pre) flag
    have hNeB : ((anySDerSig (ANF.Eval.Crypto.hash256 pre) flag).size == 0) = false :=
      beq_false_of_ne hNe0
    have hForkB : ((flag &&& 0x40) == 0) = false := beq_false_of_ne hForkId
    simp only [hNeB, Bool.false_eq_true, ↓reduceIte, hLast, hForkB]
    exact hEcdsa pre
  · rw [hPreBound]; simp

/-! ## Part 2b: Wave 67 Transaction-Indexed Auth/Preimage Keys & Multi-Tx Non-Contradiction -/

/-- Self-delimiting LEB128 natural-number encoder (unconditional roundtrip for all `n : Nat`). -/
def encodeNatList (n : Nat) : List UInt8 :=
  if h : n < 128 then [UInt8.ofNat n]
  else UInt8.ofNat (128 + n % 128) :: encodeNatList (n / 128)
termination_by n

/-- Exact left-inverse decoder for `encodeNatList`. -/
def decodeNatList : List UInt8 → Option (Nat × List UInt8)
  | [] => none
  | b :: rest =>
      if b.toNat < 128 then some (b.toNat, rest)
      else
        match decodeNatList rest with
        | some (hi, rem) => some ((b.toNat - 128) + 128 * hi, rem)
        | none => none

theorem decodeNatList_encodeNatList (n : Nat) (rest : List UInt8) :
    decodeNatList (encodeNatList n ++ rest) = some (n, rest) := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
      unfold encodeNatList
      by_cases h : n < 128
      · simp only [h, ↓reduceDIte, List.cons_append, List.nil_append, decodeNatList]
        have hTo : (UInt8.ofNat n).toNat = n := by
          show n % 256 = n; exact Nat.mod_eq_of_lt (by omega)
        simp [hTo, h]
      · simp only [h, ↓reduceDIte, List.cons_append, decodeNatList]
        have hMod : 128 + n % 128 < 256 := by omega
        have hTo : (UInt8.ofNat (128 + n % 128)).toNat = 128 + n % 128 := by
          show (128 + n % 128) % 256 = 128 + n % 128; exact Nat.mod_eq_of_lt hMod
        have hNotLt : ¬((UInt8.ofNat (128 + n % 128)).toNat < 128) := by omega
        simp only [hNotLt, ↓reduceIte]
        rw [ih (n / 128) (by omega)]
        dsimp only
        have hEq : ((UInt8.ofNat (128 + n % 128)).toNat - 128) + 128 * (n / 128) = n := by omega
        rw [hEq]

def encodeBytesList (b : ByteArray) : List UInt8 :=
  encodeNatList b.size ++ b.toList

def decodeBytesList (bs : List UInt8) : Option (ByteArray × List UInt8) :=
  match decodeNatList bs with
  | none => none
  | some (len, rest) =>
      if rest.length < len then none
      else some (ByteArray.mk (rest.take len).toArray, rest.drop len)

theorem decodeBytesList_encodeBytesList (b : ByteArray) (rest : List UInt8) :
    decodeBytesList (encodeBytesList b ++ rest) = some (b, rest) := by
  unfold encodeBytesList decodeBytesList
  rw [List.append_assoc, decodeNatList_encodeNatList]
  dsimp only
  have hLen : b.toList.length = b.size := by
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]; rfl
  have hNotLt : ¬((b.toList ++ rest).length < b.size) := by
    simp only [List.length_append, hLen]; omega
  simp only [hNotLt, ↓reduceIte]
  have hTake : (b.toList ++ rest).take b.size = b.toList := by
    rw [← hLen, List.take_left]
  have hDrop : (b.toList ++ rest).drop b.size = rest := by
    rw [← hLen, List.drop_left]
  rw [hTake, hDrop]
  have hMk : ByteArray.mk b.toList.toArray = b := by
    cases b with | mk arr => rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  rw [hMk]

def encodeUInt32NatList (u : UInt32) : List UInt8 := encodeNatList u.toNat
def decodeUInt32NatList (bs : List UInt8) : Option (UInt32 × List UInt8) :=
  (decodeNatList bs).map fun (n, rem) => (UInt32.ofNat n, rem)

theorem decodeUInt32NatList_encode (u : UInt32) (rest : List UInt8) :
    decodeUInt32NatList (encodeUInt32NatList u ++ rest) = some (u, rest) := by
  unfold encodeUInt32NatList decodeUInt32NatList
  rw [decodeNatList_encodeNatList]
  simp [UInt32.ofNat_toNat]

def encodeUInt64NatList (u : UInt64) : List UInt8 := encodeNatList u.toNat
def decodeUInt64NatList (bs : List UInt8) : Option (UInt64 × List UInt8) :=
  (decodeNatList bs).map fun (n, rem) => (UInt64.ofNat n, rem)

theorem decodeUInt64NatList_encode (u : UInt64) (rest : List UInt8) :
    decodeUInt64NatList (encodeUInt64NatList u ++ rest) = some (u, rest) := by
  unfold encodeUInt64NatList decodeUInt64NatList
  rw [decodeNatList_encodeNatList]
  simp [UInt64.ofNat_toNat]

def encodeTxInputList (inp : TxInput) : List UInt8 :=
  encodeBytesList inp.prevTxid ++ encodeUInt32NatList inp.prevVout ++
  encodeUInt64NatList inp.prevSatoshis ++ encodeUInt32NatList inp.sequence ++
  encodeBytesList inp.scriptSig

def decodeTxInputList (bs : List UInt8) : Option (TxInput × List UInt8) := do
  let (txid, r1) ← decodeBytesList bs
  let (vout, r2) ← decodeUInt32NatList r1
  let (sats, r3) ← decodeUInt64NatList r2
  let (seq, r4) ← decodeUInt32NatList r3
  let (ssig, r5) ← decodeBytesList r4
  return ({ prevTxid := txid, prevVout := vout, prevSatoshis := sats, sequence := seq, scriptSig := ssig }, r5)

theorem decodeTxInputList_encode (inp : TxInput) (rest : List UInt8) :
    decodeTxInputList (encodeTxInputList inp ++ rest) = some (inp, rest) := by
  cases inp with
  | mk txid vout sats seq ssig =>
      unfold encodeTxInputList decodeTxInputList
      simp only [List.append_assoc, Bind.bind, Option.bind, Pure.pure,
        decodeBytesList_encodeBytesList, decodeUInt32NatList_encode, decodeUInt64NatList_encode]

def encodeTxOutputList (out : TxOutput) : List UInt8 :=
  encodeUInt64NatList out.satoshis ++ encodeBytesList out.lockingScript

def decodeTxOutputList (bs : List UInt8) : Option (TxOutput × List UInt8) := do
  let (sats, r1) ← decodeUInt64NatList bs
  let (scr, r2) ← decodeBytesList r1
  return ({ satoshis := sats, lockingScript := scr }, r2)

theorem decodeTxOutputList_encode (out : TxOutput) (rest : List UInt8) :
    decodeTxOutputList (encodeTxOutputList out ++ rest) = some (out, rest) := by
  cases out with
  | mk sats scr =>
      unfold encodeTxOutputList decodeTxOutputList
      simp only [List.append_assoc, Bind.bind, Option.bind, Pure.pure,
        decodeUInt64NatList_encode, decodeBytesList_encodeBytesList]

def encodeListAux {α : Type} (enc : α → List UInt8) : List α → List UInt8
  | [] => []
  | x :: xs => enc x ++ encodeListAux enc xs

def decodeListN {α : Type} (dec : List UInt8 → Option (α × List UInt8)) :
    Nat → List UInt8 → Option (List α × List UInt8)
  | 0, bs => some ([], bs)
  | n + 1, bs => do
      let (x, r1) ← dec bs
      let (xs, r2) ← decodeListN dec n r1
      return (x :: xs, r2)

theorem decodeListN_encodeListAux {α : Type} (enc : α → List UInt8)
    (dec : List UInt8 → Option (α × List UInt8))
    (hRT : ∀ x rest, dec (enc x ++ rest) = some (x, rest)) :
    ∀ (xs : List α) (rest : List UInt8),
      decodeListN dec xs.length (encodeListAux enc xs ++ rest) = some (xs, rest)
  | [], rest => rfl
  | x :: xs, rest => by
      simp only [List.length_cons, encodeListAux, List.append_assoc, decodeListN,
        Bind.bind, Option.bind, Pure.pure, hRT,
        decodeListN_encodeListAux enc dec hRT xs rest]

def encodeListBytes {α : Type} (enc : α → List UInt8) (xs : List α) : List UInt8 :=
  encodeNatList xs.length ++ encodeListAux enc xs

def decodeListBytes {α : Type} (dec : List UInt8 → Option (α × List UInt8)) (bs : List UInt8) :
    Option (List α × List UInt8) := do
  let (n, r1) ← decodeNatList bs
  decodeListN dec n r1

theorem decodeListBytes_encode {α : Type} (enc : α → List UInt8)
    (dec : List UInt8 → Option (α × List UInt8))
    (hRT : ∀ x rest, dec (enc x ++ rest) = some (x, rest))
    (xs : List α) (rest : List UInt8) :
    decodeListBytes dec (encodeListBytes enc xs ++ rest) = some (xs, rest) := by
  unfold encodeListBytes decodeListBytes
  rw [List.append_assoc]
  simp only [Bind.bind, Option.bind, decodeNatList_encodeNatList]
  exact decodeListN_encodeListAux enc dec hRT xs rest

/-- Canonical injective encoding of a transaction authentication context
`(tx, inputIdx, scriptCode, pushTxFlag)` into the `ByteArray` key carried by
`ANF.Eval.State.txCtx` and `StackState.preimage`. -/
def encodeTxAuthKey (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (pushTxFlag : UInt8 := 0x41) : ByteArray :=
  ByteArray.mk (
    ([0x52, 0x54, 0x58, 0x31] : List UInt8) ++
    encodeUInt32NatList tx.version ++
    encodeListBytes encodeTxInputList tx.inputs ++
    encodeListBytes encodeTxOutputList tx.outputs ++
    encodeUInt32NatList tx.locktime ++
    encodeNatList inputIdx ++
    encodeBytesList scriptCode ++
    [pushTxFlag]
  ).toArray

/-- Exact left-inverse decoder for `encodeTxAuthKey`. -/
def decodeTxAuthKey? (key : ByteArray) : Option (SpendingTx × Nat × ByteArray × UInt8) :=
  match key.toList with
  | 0x52 :: 0x54 :: 0x58 :: 0x31 :: r0 => do
      let (ver, r1) ← decodeUInt32NatList r0
      let (inps, r2) ← decodeListBytes decodeTxInputList r1
      let (outs, r3) ← decodeListBytes decodeTxOutputList r2
      let (lt, r4) ← decodeUInt32NatList r3
      let (idx, r5) ← decodeNatList r4
      let (sc, r6) ← decodeBytesList r5
      match r6 with
      | [flag] =>
          return ({ version := ver, inputs := inps, outputs := outs, locktime := lt }, idx, sc, flag)
      | _ => none
  | _ => none

/-- **Unconditional Left-Inverse Theorem (`decodeTxAuthKey?_encodeTxAuthKey`):**
Every `(tx, inputIdx, scriptCode, pushTxFlag)` round-trips losslessly through `encodeTxAuthKey` /
`decodeTxAuthKey?` with ZERO size or well-formedness restrictions. -/
theorem decodeTxAuthKey?_encodeTxAuthKey (tx : SpendingTx) (inputIdx : Nat)
    (scriptCode : ByteArray) (pushTxFlag : UInt8) :
    decodeTxAuthKey? (encodeTxAuthKey tx inputIdx scriptCode pushTxFlag) =
      some (tx, inputIdx, scriptCode, pushTxFlag) := by
  cases tx with
  | mk ver inps outs lt =>
      unfold encodeTxAuthKey decodeTxAuthKey?
      rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
      simp only [List.cons_append, List.nil_append, List.append_assoc,
        Bind.bind, Option.bind, Pure.pure,
        decodeUInt32NatList_encode,
        decodeListBytes_encode encodeTxInputList decodeTxInputList decodeTxInputList_encode,
        decodeListBytes_encode encodeTxOutputList decodeTxOutputList decodeTxOutputList_encode,
        decodeNatList_encodeNatList,
        decodeBytesList_encodeBytesList]

/-- Injectivity of `encodeTxAuthKey`: distinct transaction contexts produce distinct keys. -/
theorem encodeTxAuthKey_inj {tx1 tx2 : SpendingTx} {i1 i2 : Nat} {sc1 sc2 : ByteArray}
    {f1 f2 : UInt8}
    (hEq : encodeTxAuthKey tx1 i1 sc1 f1 = encodeTxAuthKey tx2 i2 sc2 f2) :
    tx1 = tx2 ∧ i1 = i2 ∧ sc1 = sc2 ∧ f1 = f2 := by
  have h := congrArg decodeTxAuthKey? hEq
  rw [decodeTxAuthKey?_encodeTxAuthKey, decodeTxAuthKey?_encodeTxAuthKey] at h
  simp only [Option.some.injEq, Prod.mk.injEq] at h
  exact h

/-- Transaction-bound single-signature verifier matching `BsvConsensusLifting.txBoundVerifyOneSig`:
extracts the trailing sighash flag from `sig`, requires `SIGHASH_FORKID` (`0x40`), derives the
BIP-143 sighash from `(tx, inputIdx, scriptCode, sigFlag)`, and invokes `ecdsaVerify`. -/
def txBoundVerifySigAt
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray)
    (sig pk : ByteArray) : Bool :=
  if sig.size == 0 then false
  else
    let sighashType := sig.get! (sig.size - 1)
    if (sighashType &&& 0x40) == 0 then false
    else
      match serializeBip143Preimage tx inputIdx scriptCode sighashType with
      | some pre => ecdsaVerify (sig.extract 0 (sig.size - 1)) pk (ANF.Eval.Crypto.hash256 pre)
      | none => false

/-- Transaction-bound ordered `OP_CHECKMULTISIG` matcher matching `BsvConsensusLifting.txBoundMatchMultiSig`. -/
def txBoundMatchMultiSigAt
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) :
    List ByteArray → List ByteArray → Bool
  | [], _ => true
  | _ :: _, [] => false
  | sig :: restSigs, pk :: restPks =>
      if restSigs.length + 1 > restPks.length + 1 then false
      else if txBoundVerifySigAt ecdsaVerify tx inputIdx scriptCode sig pk then
        txBoundMatchMultiSigAt ecdsaVerify tx inputIdx scriptCode restSigs restPks
      else
        txBoundMatchMultiSigAt ecdsaVerify tx inputIdx scriptCode (sig :: restSigs) restPks

/-- **Wave 67 Universal Multi-Transaction Backend Specification (`AuthBackendTxBound`):**
Instantiates `checkSigTx`, `checkMultiSigTx`, and `checkPreimageTx` simultaneously for
**ALL** transactions `(tx, inputIdx, scriptCode, pushTxFlag)` via `decodeTxAuthKey?`.
Unlike a single-transaction global predicate on `checkSig`, `AuthBackendTxBound ecdsaVerify`
is simultaneously satisfiable across arbitrarily many distinct transactions `txA ≠ txB` with
ZERO quantifier conflict! -/
structure AuthBackendTxBound (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool) : Prop where
  checkSigTx_eq : ∀ txCtx sig pk,
    ANF.Eval.Crypto.checkSigTx txCtx sig pk =
      match decodeTxAuthKey? txCtx with
      | some (tx, inputIdx, scriptCode, _pushTxFlag) =>
          txBoundVerifySigAt ecdsaVerify tx inputIdx scriptCode sig pk
      | none => false
  checkMultiSigTx_eq : ∀ txCtx sigs pks,
    ANF.Eval.Crypto.checkMultiSigTx txCtx sigs pks =
      match decodeTxAuthKey? txCtx with
      | some (tx, inputIdx, scriptCode, _pushTxFlag) =>
          txBoundMatchMultiSigAt ecdsaVerify tx inputIdx scriptCode sigs pks
      | none => false
  checkPreimageTx_eq : ∀ txCtx pre,
    ANF.Eval.Crypto.checkPreimageTx txCtx pre =
      match decodeTxAuthKey? txCtx with
      | some (tx, inputIdx, scriptCode, pushTxFlag) =>
          match serializeBip143Preimage tx inputIdx scriptCode pushTxFlag with
          | some realPre => decide (ANF.Eval.Crypto.hash256 pre = ANF.Eval.Crypto.hash256 realPre)
          | none => false
      | none => false

private theorem sha256_eq_hashBackend_sha256 :
    ANF.Eval.Crypto.hashBackend.sha256 = RunarVerification.Crypto.HashBackend.Sha256.sha256 := by
  unfold ANF.Eval.Crypto.hashBackend
  rfl

/-- Unconditional 32-byte digest length for `ANF.Eval.Crypto.hash256` (zero axioms). -/
theorem hash256_size_32_unconditional (b : ByteArray) :
    (ANF.Eval.Crypto.hash256 b).size = 32 := by
  unfold ANF.Eval.Crypto.hash256 ANF.Eval.Crypto.sha256
  rw [sha256_eq_hashBackend_sha256]
  exact hashBackend_sha256_size_32 _

/-- **Wave 67 / Wave 77A Universal Tx-Indexed `PushTxOracleConsistentFor` Derivation:**
From `AuthBackendTxBound ecdsaVerify` and digest-scoped `EcdsaVerifySoundForTxHash ecdsaVerify flag (hash256 realPre)`,
**EVERY** well-formed `(tx, inputIdx, scriptCode, flag)` satisfies
`PushTxOracleConsistentFor (encodeTxAuthKey tx inputIdx scriptCode flag) flag` AND
`checkPreimageTx (encodeTxAuthKey tx inputIdx scriptCode flag) realPre = true`! -/
theorem pushTxOracleConsistentFor_of_txBound
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode : ByteArray) (flag : UInt8)
    (realPre : ByteArray)
    (hForkId : (flag &&& 0x40) ≠ 0)
    (hEcdsa : EcdsaVerifySoundForTxHash ecdsaVerify flag (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hRealPre : serializeBip143Preimage tx inputIdx scriptCode flag = some realPre) :
    PushTxOracleConsistentFor (encodeTxAuthKey tx inputIdx scriptCode flag) flag ∧
    ANF.Eval.Crypto.checkPreimageTx (encodeTxAuthKey tx inputIdx scriptCode flag) realPre = true := by
  let key := encodeTxAuthKey tx inputIdx scriptCode flag
  refine ⟨⟨hash256_size_32_unconditional, ?_⟩, ?_⟩
  · intro pre
    rw [hTxBound.checkSigTx_eq, hTxBound.checkPreimageTx_eq, decodeTxAuthKey?_encodeTxAuthKey]
    dsimp only
    unfold txBoundVerifySigAt
    have ⟨hNe0, hLast⟩ := anySDerSig_last_byte (ANF.Eval.Crypto.hash256 pre) flag
    have hNeB : ((anySDerSig (ANF.Eval.Crypto.hash256 pre) flag).size == 0) = false :=
      beq_false_of_ne hNe0
    have hForkB : ((flag &&& 0x40) == 0) = false := beq_false_of_ne hForkId
    simp only [hNeB, Bool.false_eq_true, ↓reduceIte, hLast, hForkB, hRealPre]
    exact hEcdsa pre
  · rw [hTxBound.checkPreimageTx_eq, decodeTxAuthKey?_encodeTxAuthKey]
    simp [hRealPre]

/-- **Wave 67 / Wave 77A Simultaneous Multi-Transaction Non-Contradiction Theorem:**
Under a **SINGLE** `AuthBackendTxBound ecdsaVerify`, two distinct transactions `txA` and `txB`
(whose BIP-143 preimages have distinct double-SHA256 digests) BOTH simultaneously satisfy
`PushTxOracleConsistentFor`, accept their own preimage, and reject the other's preimage —
eliminating the global-backend quantifier conflict across multi-transaction protocols! -/
theorem authBackendTxBound_multiTx_distinct_noncontradictory
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (txA txB : SpendingTx) (idxA idxB : Nat) (scA scB : ByteArray) (flagA flagB : UInt8)
    (preA preB : ByteArray)
    (hForkA : (flagA &&& 0x40) ≠ 0) (hForkB : (flagB &&& 0x40) ≠ 0)
    (hEcdsaA : EcdsaVerifySoundForTxHash ecdsaVerify flagA (ANF.Eval.Crypto.hash256 preA))
    (hEcdsaB : EcdsaVerifySoundForTxHash ecdsaVerify flagB (ANF.Eval.Crypto.hash256 preB))
    (hTxBound : AuthBackendTxBound ecdsaVerify)
    (hPreA : serializeBip143Preimage txA idxA scA flagA = some preA)
    (hPreB : serializeBip143Preimage txB idxB scB flagB = some preB)
    (hDiffHash : ANF.Eval.Crypto.hash256 preA ≠ ANF.Eval.Crypto.hash256 preB) :
    let keyA := encodeTxAuthKey txA idxA scA flagA
    let keyB := encodeTxAuthKey txB idxB scB flagB
    PushTxOracleConsistentFor keyA flagA ∧
    PushTxOracleConsistentFor keyB flagB ∧
    ANF.Eval.Crypto.checkPreimageTx keyA preA = true ∧
    ANF.Eval.Crypto.checkPreimageTx keyB preB = true ∧
    ANF.Eval.Crypto.checkPreimageTx keyA preB = false ∧
    ANF.Eval.Crypto.checkPreimageTx keyB preA = false := by
  have ⟨hOA, hAccA⟩ := pushTxOracleConsistentFor_of_txBound ecdsaVerify txA idxA scA flagA preA
    hForkA hEcdsaA hTxBound hPreA
  have ⟨hOB, hAccB⟩ := pushTxOracleConsistentFor_of_txBound ecdsaVerify txB idxB scB flagB preB
    hForkB hEcdsaB hTxBound hPreB
  refine ⟨hOA, hOB, hAccA, hAccB, ?_, ?_⟩
  · rw [hTxBound.checkPreimageTx_eq, decodeTxAuthKey?_encodeTxAuthKey]
    simp only [hPreA, decide_eq_false_iff_not]
    exact fun h => hDiffHash h.symm
  · rw [hTxBound.checkPreimageTx_eq, decodeTxAuthKey?_encodeTxAuthKey]
    simp only [hPreB, decide_eq_false_iff_not]
    exact hDiffHash

/-! ## Part 3: Output-Commitment-Aware Stateful Agreement (`acceptAgreesWithOutputs`, D3) -/

/-- Strengthened stateful agreement relation (Audit Finding D3): requires BOTH exact
clean-stack consensus acceptance agreement (`acceptAgreesClean`) AND that any accepted
spend commits `expectedOutputs` to the BIP-143 `extractOutputHash` of `preimage`! -/
def acceptAgreesWithOutputs
    (expectedOutputs : ByteArray)
    (anfRes : ANF.Eval.EvalResult ANF.Eval.State)
    (scriptRes : EvalResult StackState)
    (preimage : ByteArray) : Prop :=
  acceptAgreesClean anfRes scriptRes ∧
  (scriptAcceptsClean scriptRes = true →
    ANF.Eval.Crypto.hash256 expectedOutputs =
      preimage.extract (preimage.size - 40) (preimage.size - 8))

/-- **Wave 55b Output-Commitment Lifting Theorem (Audit Finding D3):**
Whenever clean script acceptance agrees with ANF evaluation AND ANF acceptance enforces
`hash256(expectedOutputs) = extractOutputHash(pre)`, `acceptAgreesWithOutputs` holds — and
when `pre` is derived from a real `SpendingTx` under `SIGHASH_ALL | FORKID`, clean script
acceptance proves `hash256(expectedOutputs) = hash256(serializeOutputs tx.outputs)`! -/
theorem acceptAgreesWithOutputs_of_tx_all
    (hHash32 : ∀ b, (ANF.Eval.Crypto.hash256 b).size = 32)
    (tx : SpendingTx) (inputIdx : Nat) (scriptCode expectedOutputs : ByteArray)
    (inp : TxInput) (ctx : TxContext)
    (anfRes : ANF.Eval.EvalResult ANF.Eval.State)
    (scriptRes : EvalResult StackState)
    (hInp : tx.inputs[inputIdx]? = some inp)
    (hTxid : inp.prevTxid.size = 32)
    (hCtx : txContextOfSpendingTx tx inputIdx scriptCode 0x41 = some ctx)
    (hClean : acceptAgreesClean anfRes scriptRes)
    (hAnfCommit : anfRes.toOption.isSome = true →
      ANF.Eval.Crypto.hash256 expectedOutputs =
        (TxContext.buildPreimage ctx).extract
          ((TxContext.buildPreimage ctx).size - 40)
          ((TxContext.buildPreimage ctx).size - 8)) :
    acceptAgreesWithOutputs expectedOutputs anfRes scriptRes (TxContext.buildPreimage ctx) ∧
    (scriptAcceptsClean scriptRes = true →
      ANF.Eval.Crypto.hash256 expectedOutputs =
        ANF.Eval.Crypto.hash256 (serializeOutputs tx.outputs)) := by
  have hValid := validTxContext_of_spendingTx hHash32 tx inputIdx scriptCode 0x41 inp ctx hInp hTxid hCtx
  have hOutHash := txContextOfSpendingTx_hashOutputs_all tx inputIdx scriptCode inp ctx hInp hCtx
  have hExt := extractOutputHash_buildPreimage ctx hValid
  have hImp : scriptAcceptsClean scriptRes = true →
      ANF.Eval.Crypto.hash256 expectedOutputs =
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

/-! ## Part 4: Constructive Discharge of `hPinTop` from `OP_SIZE` (F4) -/

/-- **Wave 55b Constructive `hPinTop` Discharge Theorem (Audit Finding F4):**
Whenever execution places the extracted `_codePart` slice of length `totalLen` on top of
the stack and runs `OP_SIZE`, the resulting stack top is `.vBigint (Int.ofNat totalLen)` —
directly discharging the `hPinTop` premise of `CompileHexSafeComplete`'s active-pin capstones! -/
theorem pinTop_derived_from_codePart_opSize
    (codePart : ByteArray) (totalLen : Nat) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes codePart :: rest)
    (hLen : codePart.size = totalLen) :
    runOpcode "OP_SIZE" s = .ok { s with stack := .vBigint (Int.ofNat totalLen) :: .vBytes codePart :: rest } := by
  cases s with
  | mk stk alt out pr pre =>
      simp only at hStk; subst hStk
      simp only [runOpcode, Stack.Eval.asBytesNum?, Stack.Eval.asBytes?, StackState.push, hLen]
      rfl

/-! ## Part 5: Concrete BIP-143 Transaction `#guard` Witnesses -/

private def sampleTxInput : TxInput := {
  prevTxid := ByteArray.mk (Array.replicate 32 0xaa)
  prevVout := 0
  prevSatoshis := 50000
  sequence := 0xfffffffe
}

private def sampleTxOut0 : TxOutput := {
  satoshis := 30000
  lockingScript := ByteArray.mk #[0x76, 0xa9, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x88, 0xac]
}

private def sampleTxOut1 : TxOutput := {
  satoshis := 19000
  lockingScript := ByteArray.mk #[0x76, 0xa9, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x88, 0xac]
}

private def sampleSpendingTx : SpendingTx := {
  version := 1
  inputs := [sampleTxInput]
  outputs := [sampleTxOut0, sampleTxOut1]
  locktime := 850000
}

private def sampleScriptCode : ByteArray := ByteArray.mk #[0x51]

#guard match txContextOfSpendingTx sampleSpendingTx 0 sampleScriptCode 0x41 with
  | some ctx => validTxContextBool ctx
  | none => false

#guard match serializeBip143Preimage sampleSpendingTx 0 sampleScriptCode 0x41 with
  | some pre =>
      pre.extract (pre.size - 40) (pre.size - 8) ==
        ANF.Eval.Crypto.hash256 (serializeOutputs sampleSpendingTx.outputs)
  | none => false

#guard match serializeBip143Preimage sampleSpendingTx 0 sampleScriptCode 0x43 with
  | some pre =>
      pre.extract (pre.size - 40) (pre.size - 8) ==
        ANF.Eval.Crypto.hash256 (serializeOutput sampleTxOut0)
  | none => false

#guard decodeTxAuthKey? (encodeTxAuthKey sampleSpendingTx 0 sampleScriptCode 0x41) ==
  some (sampleSpendingTx, 0, sampleScriptCode, 0x41)

/-! ## Part 5b (Wave 69): `Outpoint` / `txidOf` / Preimage Outpoint & Prevouts Lemmas -/

/-- `txidOf tx` is unconditionally 32 bytes (zero axioms). -/
theorem txidOf_size (tx : SpendingTx) : (txidOf tx).size = 32 :=
  hash256_size_32_unconditional (serializeSpendingTx tx)

private theorem uint32_byte_toNat (x k : UInt32) (hk : k.toNat < 32) :
    (((x >>> k) &&& 0xff).toUInt8).toNat = (x.toNat / 2 ^ k.toNat) % 256 := by
  have hMod32 : k.toNat % 32 = k.toNat := Nat.mod_eq_of_lt hk
  have hSh : (x >>> k).toNat = x.toNat / 2 ^ k.toNat := by
    rw [UInt32.toNat_shiftRight, hMod32, Nat.shiftRight_eq_div_pow]
  have hAnd : ((x >>> k) &&& 0xff).toNat = (x.toNat / 2 ^ k.toNat) % 256 := by
    rw [UInt32.toNat_and, hSh]
    change (x.toNat / 2 ^ k.toNat) &&& (2 ^ 8 - 1) = _
    rw [Nat.and_two_pow_sub_one_eq_mod]
  rw [UInt32.toNat_toUInt8, hAnd]
  exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))

/-- 4-byte little-endian `encodeUInt32LE` is injective. -/
theorem encodeUInt32LE_inj {a b : UInt32} (h : encodeUInt32LE a = encodeUInt32LE b) : a = b := by
  have hL : (encodeUInt32LE a).toList = (encodeUInt32LE b).toList := congrArg ByteArray.toList h
  unfold encodeUInt32LE at hL
  rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
      RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at hL
  simp only [List.cons.injEq, and_true] at hL
  obtain ⟨h0, h1, h2, h3⟩ := hL
  have hn0 : a.toNat % 256 = b.toNat % 256 := by
    have hA : (a &&& 0xff).toUInt8.toNat = a.toNat % 256 := by
      have := uint32_byte_toNat a 0 (by decide)
      simpa using this
    have hB : (b &&& 0xff).toUInt8.toNat = b.toNat % 256 := by
      have := uint32_byte_toNat b 0 (by decide)
      simpa using this
    rw [← hA, ← hB, h0]
  have hn1 : (a.toNat / 256) % 256 = (b.toNat / 256) % 256 := by
    have hA := uint32_byte_toNat a 8 (by decide)
    have hB := uint32_byte_toNat b 8 (by decide)
    have hN := congrArg UInt8.toNat h1
    rw [hA, hB] at hN; exact hN
  have hn2 : (a.toNat / 65536) % 256 = (b.toNat / 65536) % 256 := by
    have hA := uint32_byte_toNat a 16 (by decide)
    have hB := uint32_byte_toNat b 16 (by decide)
    have hN := congrArg UInt8.toNat h2
    rw [hA, hB] at hN; exact hN
  have hn3 : (a.toNat / 16777216) % 256 = (b.toNat / 16777216) % 256 := by
    have hA := uint32_byte_toNat a 24 (by decide)
    have hB := uint32_byte_toNat b 24 (by decide)
    have hN := congrArg UInt8.toNat h3
    rw [hA, hB] at hN; exact hN
  have haLt : a.toNat < 2 ^ 32 := a.toBitVec.isLt
  have hbLt : b.toNat < 2 ^ 32 := b.toBitVec.isLt
  have hNat : a.toNat = b.toNat := by omega
  have hA : UInt32.ofNat a.toNat = a := UInt32.ofNat_toNat
  have hB : UInt32.ofNat b.toNat = b := UInt32.ofNat_toNat
  rw [← hA, ← hB, hNat]

private theorem byteArray_empty_append_bip (x : ByteArray) : ByteArray.empty ++ x = x := by
  cases x with | mk d =>
  have hL : (ByteArray.empty ++ ByteArray.mk d).data.toList = d.toList := by
    have hApp := RunarVerification.Script.Parse.ByteArray.toList_append ByteArray.empty (ByteArray.mk d)
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at hApp
    have hE : ByteArray.empty.data.toList = [] := rfl
    rw [hE, List.nil_append] at hApp
    exact hApp
  exact congrArg ByteArray.mk (Array.ext' hL)

private theorem byteArray_append_empty_bip (x : ByteArray) : x ++ ByteArray.empty = x := by
  cases x with | mk d =>
  have hL : (ByteArray.mk d ++ ByteArray.empty).data.toList = d.toList := by
    have hApp := RunarVerification.Script.Parse.ByteArray.toList_append (ByteArray.mk d) ByteArray.empty
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at hApp
    have hE : ByteArray.empty.data.toList = [] := rfl
    rw [hE, List.append_nil] at hApp
    exact hApp
  exact congrArg ByteArray.mk (Array.ext' hL)

private theorem byteArray_append_eq_of_size_eq_bip {a1 b1 a2 b2 : ByteArray}
    (hSz : a1.size = a2.size) (hEq : a1 ++ b1 = a2 ++ b2) : a1 = a2 ∧ b1 = b2 := by
  have hL : (a1 ++ b1).toList = (a2 ++ b2).toList := congrArg ByteArray.toList hEq
  rw [RunarVerification.Script.Parse.ByteArray.toList_append,
      RunarVerification.Script.Parse.ByteArray.toList_append] at hL
  have hLen : a1.toList.length = a2.toList.length := by
    simp only [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList, Array.length_toList]
    exact hSz
  obtain ⟨hAL, hBL⟩ := List.append_inj hL hLen
  have hExt : ∀ x y : ByteArray, x.toList = y.toList → x = y := by
    intro x y hXY
    cases x with | mk dx => cases y with | mk dy =>
    simp only [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at hXY
    exact congrArg ByteArray.mk (Array.ext' hXY)
  exact ⟨hExt _ _ hAL, hExt _ _ hBL⟩

/-- Outpoint serialization is injective on 32-byte `txid`s. -/
theorem serializeOutpointStruct_inj {a b : Outpoint}
    (ha : a.txid.size = 32) (hb : b.txid.size = 32)
    (hEq : serializeOutpointStruct a = serializeOutpointStruct b) : a = b := by
  unfold serializeOutpointStruct at hEq
  obtain ⟨hTx, hV⟩ := byteArray_append_eq_of_size_eq_bip (ha.trans hb.symm) hEq
  have hVEq := encodeUInt32LE_inj hV
  cases a; cases b; simp only at hTx hVEq; subst hTx; subst hVEq; rfl

theorem serializeOutpoint_eq_struct (inp : TxInput) :
    serializeOutpoint inp = serializeOutpointStruct inp.outpoint := rfl

theorem serializeOutpoint_inj {a b : TxInput}
    (ha : a.prevTxid.size = 32) (hb : b.prevTxid.size = 32)
    (hEq : serializeOutpoint a = serializeOutpoint b) : a.outpoint = b.outpoint :=
  serializeOutpointStruct_inj ha hb hEq

private theorem byteArray_extract_mid_bip (a m b : ByteArray) :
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

/-- BIP-143 `extractOutpoint` (`pre.extract 68 104`) on `TxContext.buildPreimage ctx`
equals `ctx.outpoint` whenever `ValidTxContext ctx` holds! -/
theorem extractOutpoint_buildPreimage (ctx : TxContext) (hV : ValidTxContext ctx) :
    (TxContext.buildPreimage ctx).extract 68 104 = ctx.outpoint := by
  unfold ValidTxContext validTxContextBool at hV
  simp only [Bool.and_eq_true, beq_iff_eq] at hV
  obtain ⟨⟨⟨hHP, hHS⟩, hOP⟩, _⟩ := hV
  let pfx := encodeUInt32LE ctx.version ++ ctx.hashPrevouts ++ ctx.hashSequence
  let sfx := encodeVarInt ctx.scriptCode.size ++ ctx.scriptCode ++
    encodeUInt64LE ctx.amount ++ encodeUInt32LE ctx.sequence ++
    ctx.hashOutputs ++ encodeUInt32LE ctx.locktime ++ encodeUInt32LE ctx.sigHashType
  have hPfxSz : pfx.size = 68 := by
    simp only [pfx, ByteArray.size_append, encodeUInt32LE_size, hHP, hHS]
  have hPreEq : TxContext.buildPreimage ctx = pfx ++ ctx.outpoint ++ sfx := by
    unfold TxContext.buildPreimage; simp only [pfx, sfx, ByteArray.append_assoc]
  rw [hPreEq]
  have h1 : (68 : Nat) = pfx.size := hPfxSz.symm
  have h2 : (104 : Nat) = pfx.size + ctx.outpoint.size := by rw [hPfxSz, hOP]
  rw [h1, h2]
  exact byteArray_extract_mid_bip pfx ctx.outpoint sfx

/-- For any 2-input list `[i0, i1]` with 32-byte `prevTxid`s, `serializeAllPrevouts [i0, i1]`
has exact slices `[0..36] = serializeOutpoint i0` and `[36..72] = serializeOutpoint i1`! -/
theorem serializeAllPrevouts_extract_pair (i0 i1 : TxInput)
    (h0 : i0.prevTxid.size = 32) (h1 : i1.prevTxid.size = 32) :
    (serializeAllPrevouts [i0, i1]).extract 0 36 = serializeOutpoint i0 ∧
    (serializeAllPrevouts [i0, i1]).extract 36 72 = serializeOutpoint i1 := by
  have hS0 : (serializeOutpoint i0).size = 36 := by
    unfold serializeOutpoint; rw [ByteArray.size_append, h0, encodeUInt32LE_size]
  have hS1 : (serializeOutpoint i1).size = 36 := by
    unfold serializeOutpoint; rw [ByteArray.size_append, h1, encodeUInt32LE_size]
  have hEq : serializeAllPrevouts [i0, i1] =
      serializeOutpoint i0 ++ serializeOutpoint i1 ++ ByteArray.empty := by
    simp only [serializeAllPrevouts, ByteArray.append_assoc]
  have hEq0 : serializeAllPrevouts [i0, i1] =
      ByteArray.empty ++ serializeOutpoint i0 ++ (serializeOutpoint i1 ++ ByteArray.empty) := by
    simp only [serializeAllPrevouts, byteArray_empty_append_bip]
  refine ⟨?_, ?_⟩
  · rw [hEq0]
    have hE : ByteArray.empty.size = 0 := rfl
    have hA : (0 : Nat) = ByteArray.empty.size := rfl
    have hB : (36 : Nat) = ByteArray.empty.size + (serializeOutpoint i0).size := by rw [hE, hS0]
    rw [hA, hB]
    exact byteArray_extract_mid_bip ByteArray.empty (serializeOutpoint i0) (serializeOutpoint i1 ++ ByteArray.empty)
  · rw [hEq]
    have hA : (36 : Nat) = (serializeOutpoint i0).size := hS0.symm
    have hB : (72 : Nat) = (serializeOutpoint i0).size + (serializeOutpoint i1).size := by rw [hS0, hS1]
    rw [hA, hB]
    exact byteArray_extract_mid_bip (serializeOutpoint i0) (serializeOutpoint i1) ByteArray.empty

/-- Extracting the 32-byte txid (`[0..32]`) and 4-byte vout (`[32..36]`) from `serializeOutpointStruct op`. -/
theorem serializeOutpointStruct_extracts (op : Outpoint) (hTx : op.txid.size = 32) :
    (serializeOutpointStruct op).extract 0 32 = op.txid ∧
    (serializeOutpointStruct op).extract 32 36 = encodeUInt32LE op.vout := by
  have hV4 : (encodeUInt32LE op.vout).size = 4 := rfl
  refine ⟨?_, ?_⟩
  · have hEq : serializeOutpointStruct op = ByteArray.empty ++ op.txid ++ encodeUInt32LE op.vout := by
      unfold serializeOutpointStruct; rw [byteArray_empty_append_bip]
    rw [hEq]
    have hA : (0 : Nat) = ByteArray.empty.size := rfl
    have hB : (32 : Nat) = ByteArray.empty.size + op.txid.size := by rw [hTx]; rfl
    rw [hA, hB]
    exact byteArray_extract_mid_bip ByteArray.empty op.txid (encodeUInt32LE op.vout)
  · have hEq : serializeOutpointStruct op = op.txid ++ encodeUInt32LE op.vout ++ ByteArray.empty := by
      unfold serializeOutpointStruct; rw [byteArray_append_empty_bip]
    rw [hEq]
    have hA : (32 : Nat) = op.txid.size := hTx.symm
    have hB : (36 : Nat) = op.txid.size + (encodeUInt32LE op.vout).size := by rw [hTx, hV4]
    rw [hA, hB]
    exact byteArray_extract_mid_bip op.txid (encodeUInt32LE op.vout) ByteArray.empty

/-! ## Part 6: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms hashBackend_sha256_size_32
#audit_axioms validTxContext_of_spendingTx
#audit_axioms txContextOfSpendingTx_hashOutputs_all
#audit_axioms txContextOfSpendingTx_hashOutputs_single
#audit_axioms extractOutputHash_buildPreimage
#audit_axioms pushTxOracleConsistent_of_ecdsaVerify
#audit_axioms decodeTxAuthKey?_encodeTxAuthKey
#audit_axioms encodeTxAuthKey_inj
#audit_axioms pushTxOracleConsistentFor_of_txBound
#audit_axioms authBackendTxBound_multiTx_distinct_noncontradictory
#audit_axioms acceptAgreesWithOutputs_of_tx_all
#audit_axioms pinTop_derived_from_codePart_opSize
#audit_axioms txidOf_size
#audit_axioms encodeUInt32LE_inj
#audit_axioms serializeOutpointStruct_inj
#audit_axioms serializeOutpoint_inj
#audit_axioms extractOutpoint_buildPreimage
#audit_axioms serializeAllPrevouts_extract_pair
#audit_axioms serializeOutpointStruct_extracts

end Bip143TxDerivation
end CompSim
end RunarVerification.Stack
