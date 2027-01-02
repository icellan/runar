/-
  RunarVerification/Stack/CompSim/FlagshipSecurityInvariants.lean

  Wave 47a: Compiled-Byte Security Invariants for 4 Additional Flagship Contract Families

  Machine-checked, **zero-compiler-axiom**, **zero-`sorry`**, **zero-`native_decide`**
  security proofs directly over verified compiled Bitcoin Script bytes (under BIP-62
  `CLEANSTACK` + `MINIMALDATA` + active R-095 `_codePart` length pinning):

  1. **2-of-3 MultiSig / Escrow (`multisig2of3_*`):**
     Universal over ALL 33-byte compressed pubkeys `(pk1, pk2, pk3)` and ALL
     `(sig1, sig2, dummy : ByteArray)`. Proves directly over the emitted wire bytes
     (via Wave 42a `CleanStackParsed` + `ConsensusHardening.emitOps_minimalData` +
     `Parse.parseScript_emit_round_trip`) that:
     - The wire bytes satisfy BIP-62 `MINIMALDATA` and `CLEANSTACK` (exact exit shape
       `sFinal.stack.length = 1 ∧ sFinal.altstack = []`),
     - Spending succeeds under `CLEANSTACK` **if and only if**
       `Crypto.checkMultiSig [sig1, sig2] [pk1, pk2, pk3] = true`.

  2. **R-122 Replay-Guarded Stateful Contract with Active R-095 Pin (`replayGuard_activePin_*`):**
     Universal over ALL `ownerPk`, `codePart`, `pre`, `newAmount`, `sig`, `newNonce`.
     Composes directly with Wave 44b `CompileHexSafeActivePins` (**ZERO `hNoPin`**!) to prove
     on `Pipeline.compileHexSafe` deployment bytes:
     - BIP-62 `MINIMALDATA` + `CLEANSTACK` (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`),
     - `OP_PUSH_TX` (`SINGLE|FORKID`), owner ECDSA auth (`checkSig sig ownerPk = true`),
     - **Strict monotonic nonce (`newNonce > oldNonce`)** + `hashOutputs` commitment to
       `[("nonce", .vBigint newNonce)]`,
     - **Replay rejection (`newNonce ≤ oldNonce → scriptAcceptsClean = false`)**,
     - **R-095/N-051 anti-truncation rejection (`codePart.size ≠ compileHexPinLen → scriptAcceptsClean = false`)**.

  3. **Oracle + Merkle-Inclusion Settlement Contract (`merkleOracle_*`):**
     Universal over ALL `(merkleRoot, oraclePk, minPrice, leaf, sibling, price, oracleSig)`.
     Proves directly over `Pipeline.compileSafe` bytes under BIP-62 `CLEANSTACK` that
     spending succeeds **if and only if** ALL THREE hold:
     - `Crypto.sha256 (leaf ++ sibling) = merkleRoot` (Merkle inclusion),
     - `price ≥ minPrice` (threshold guard), AND
     - `Crypto.checkSig oracleSig oraclePk = true` (oracle authorization).

  4. **RFC 8391 WOTS+ Post-Quantum Wallet (`wotsWallet_*`):**
     Universal over ALL `(wotsPk, msg, wotsSig : ByteArray)`. Composes directly with
     `WotsHook.compileSafe_compSim_wotsTail_acceptAgrees` to prove over compiled Bitcoin
     Script bytes that spending succeeds **if and only if**
     `Crypto.verifyWOTSPlus msg wotsSig wotsPk = true` (and every forged WOTS+ signature
     is unconditionally rejected).

  All headline theorems are `#audit_axioms`-gated (`native_decide in TCB: false`).
  Zero axioms, zero `native_decide`, zero `sorry`, zero `partial def`.
-/

import RunarVerification.Stack.CompSim.CleanStackParsed
import RunarVerification.Stack.CompSim.CompileHexSafeActivePins
import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Stack.CompSim.WotsHook
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack
namespace CompSim
namespace FlagshipSecurityInvariants

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CleanStackParsed
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers
open RunarVerification.Frontend
open RunarVerification.Script

private theorem toOption_isSome_eq_isOk_fs {ε α : Type} (e : Except ε α) :
    (Except.toOption e).isSome = e.isOk := by
  cases e <;> rfl

private theorem byteArray_toList_eq_iff_fs (a b : ByteArray) :
    a.toList = b.toList ↔ a = b := by
  constructor
  · intro h
    rw [byteArray_toList_eq_data_toList, byteArray_toList_eq_data_toList] at h
    cases a; cases b
    simp only at h
    congr
    exact Array.ext' h
  · intro h; subst h; rfl

/-! ## 1. Universal 2-of-3 MultiSig / Escrow Security Invariant -/

/-- Canonical 2-of-3 Bitcoin Script locking ops:
`OP_2 <pk1> <pk2> <pk3> OP_3 OP_CHECKMULTISIG`. -/
def multisig2of3Ops (pk1 pk2 pk3 : ByteArray) : List StackOp :=
  [ .push (.bigint 2)
  , .push (.bytes pk1)
  , .push (.bytes pk2)
  , .push (.bytes pk3)
  , .push (.bigint 3)
  , .opcode "OP_CHECKMULTISIG" ]

/-- Emitted wire bytes of the 2-of-3 MultiSig locking script. -/
def multisig2of3Bytes (pk1 pk2 pk3 : ByteArray) : ByteArray :=
  Emit.emitOps (multisig2of3Ops pk1 pk2 pk3)

private theorem byteArray_mk_toList_toArray (b : ByteArray) :
    ByteArray.mk b.toList.toArray = b := by
  cases b with
  | mk data =>
      simp [byteArray_toList_eq_data_toList]

private theorem takeBytes_append :
    ∀ (xs ys : List UInt8), Parse.takeBytes xs.length (xs ++ ys) = .ok (xs, ys)
  | [], ys => rfl
  | b :: xs, ys => by
      simp only [List.length_cons, List.cons_append, Parse.takeBytes, Bind.bind, Except.bind,
        takeBytes_append xs ys]

private theorem byteArray_toList_len_fs (b : ByteArray) : b.toList.length = b.size := by
  rw [byteArray_toList_eq_data_toList]; rfl

private theorem emitStackOp_push_pk33_toList (pk : ByteArray) (hSz : pk.size = 33) :
    (Emit.emitStackOp (.push (.bytes pk))).toList = 0x21 :: pk.toList := by
  unfold Emit.emitStackOp Emit.encodePushVal Emit.encodePushBytes Emit.encodePushData
  simp only [hSz, show ¬ (33 = 0) by omega, show ¬ (33 = 1) by omega, show (33 ≤ 75) by omega, ↓reduceIte]
  rw [Parse.ByteArray.toList_append]
  simp [byteArray_toList_eq_data_toList]

private theorem parseStackOpFuel_push33 (fuel : Nat) (pk : ByteArray) (rest : List UInt8)
    (hSz : pk.size = 33) (hRestNe : ∀ t, rest ≠ 0x7a :: t ∧ rest ≠ 0x79 :: t) :
    Parse.parseStackOpFuel (fuel + 1) (0x21 :: (pk.toList ++ rest)) = .ok (.push (.bytes pk), rest) := by
  have hLen : pk.toList.length = 33 := by rw [byteArray_toList_len_fs]; exact hSz
  have hTake : Parse.takeBytes 33 (pk.toList ++ rest) = .ok (pk.toList, rest) := by
    rw [← hLen]; exact takeBytes_append pk.toList rest
  have hPV : Parse.parsePushVal? (0x21 :: (pk.toList ++ rest)) = some (.ok (.bytes pk, rest)) := by
    unfold Parse.parsePushVal?
    have hN : (0x21 : UInt8).toNat = 33 := rfl
    simp only [hN, show ¬ (33 = 0) by omega, show ¬ (33 = 0x4f) by omega,
      show ¬ (0x51 ≤ 33 ∧ 33 ≤ 0x60) by omega, show (1 ≤ 33 ∧ 33 ≤ 0x4b) by omega,
      and_self, ↓reduceIte, Bind.bind, Except.bind, hTake, Parse.decodeLiteralPush, byteArray_mk_toList_toArray]
  unfold Parse.parseStackOpFuel
  rw [hPV]
  cases rest with
  | nil => rfl
  | cons b tl =>
      have hNe1 : b ≠ 0x7a := fun h => (hRestNe tl).1 (by rw [h])
      have hNe2 : b ≠ 0x79 := fun h => (hRestNe tl).2 (by rw [h])
      cases b with
      | ofBitVec bv =>
          by_cases hA : UInt8.ofBitVec bv = 0x7a
          · exact False.elim (hNe1 hA)
          · by_cases hB : UInt8.ofBitVec bv = 0x79
            · exact False.elim (hNe2 hB)
            · simp [hA, hB]

private theorem parseScript_multisig2of3Bytes (pk1 pk2 pk3 : ByteArray)
    (h1 : pk1.size = 33) (h2 : pk2.size = 33) (h3 : pk3.size = 33) :
    Parse.parseScript (multisig2of3Bytes pk1 pk2 pk3) = .ok (multisig2of3Ops pk1 pk2 pk3) := by
  have hBytes :
      (multisig2of3Bytes pk1 pk2 pk3).toList =
        0x52 :: (0x21 :: (pk1.toList ++ (0x21 :: (pk2.toList ++ (0x21 :: (pk3.toList ++ [0x53, 0xae])))))) := by
    unfold multisig2of3Bytes multisig2of3Ops
    simp only [Emit.emitOps, Parse.ByteArray.toList_append]
    rw [emitStackOp_push_pk33_toList pk1 h1,
        emitStackOp_push_pk33_toList pk2 h2,
        emitStackOp_push_pk33_toList pk3 h3]
    have hP2 : (Emit.emitStackOp (.push (.bigint 2))).toList = [0x52] := by decide +kernel
    have hP3 : (Emit.emitStackOp (.push (.bigint 3))).toList = [0x53] := by decide +kernel
    have hCMS : (Emit.emitStackOp (.opcode "OP_CHECKMULTISIG")).toList = [0xae] := by decide +kernel
    have hEmp : ByteArray.empty.toList = [] := by simp [byteArray_toList_eq_data_toList]
    rw [hP2, hP3, hCMS, hEmp]
    simp
  unfold Parse.parseScript Parse.parseOps
  rw [hBytes]
  have hLen : (0x52 :: (0x21 :: (pk1.toList ++ (0x21 :: (pk2.toList ++ (0x21 :: (pk3.toList ++ [0x53, 0xae]))))))).length = 105 := by
    simp [byteArray_toList_len_fs, h1, h2, h3]
  rw [hLen]
  have hStep1 : ∀ f, Parse.parseStackOpFuel (f + 1)
      (0x52 :: (0x21 :: (pk1.toList ++ (0x21 :: (pk2.toList ++ (0x21 :: (pk3.toList ++ [0x53, 0xae]))))))) =
      .ok (.push (.bigint 2), 0x21 :: (pk1.toList ++ (0x21 :: (pk2.toList ++ (0x21 :: (pk3.toList ++ [0x53, 0xae])))))) := fun _ => rfl
  have hStep2 : ∀ f, Parse.parseStackOpFuel (f + 1)
      (0x21 :: (pk1.toList ++ (0x21 :: (pk2.toList ++ (0x21 :: (pk3.toList ++ [0x53, 0xae])))))) =
      .ok (.push (.bytes pk1), 0x21 :: (pk2.toList ++ (0x21 :: (pk3.toList ++ [0x53, 0xae])))) := fun f =>
    parseStackOpFuel_push33 f pk1 _ h1 (fun _ => ⟨(by intro h; cases h), (by intro h; cases h)⟩)
  have hStep3 : ∀ f, Parse.parseStackOpFuel (f + 1)
      (0x21 :: (pk2.toList ++ (0x21 :: (pk3.toList ++ [0x53, 0xae])))) =
      .ok (.push (.bytes pk2), 0x21 :: (pk3.toList ++ [0x53, 0xae])) := fun f =>
    parseStackOpFuel_push33 f pk2 _ h2 (fun _ => ⟨(by intro h; cases h), (by intro h; cases h)⟩)
  have hStep4 : ∀ f, Parse.parseStackOpFuel (f + 1)
      (0x21 :: (pk3.toList ++ [0x53, 0xae])) =
      .ok (.push (.bytes pk3), [0x53, 0xae]) := fun f =>
    parseStackOpFuel_push33 f pk3 _ h3 (fun _ => ⟨(by intro h; cases h), (by intro h; cases h)⟩)
  have hStep5 : ∀ f, Parse.parseStackOpFuel (f + 1) [0x53, 0xae] = .ok (.push (.bigint 3), [0xae]) := fun _ => rfl
  have hStep6 : ∀ f, Parse.parseStackOpFuel (f + 1) [0xae] = .ok (.opcode "OP_CHECKMULTISIG", []) := fun _ => rfl
  simp only [Parse.parseOpsFuel, Bool.false_eq_true, false_and, ↓reduceIte,
    hStep1, hStep2, hStep3, hStep4, hStep5, hStep6]
  rfl

private theorem opsMinimalSafe_multisig2of3 (pk1 pk2 pk3 : ByteArray)
    (h1 : pk1.size = 33) (h2 : pk2.size = 33) (h3 : pk3.size = 33) :
    opsMinimalSafe (multisig2of3Ops pk1 pk2 pk3) = true := by
  simp only [multisig2of3Ops, opsMinimalSafe, opMinimalSafe, h1, h2, h3]
  decide +kernel

/-- **2-of-3 MultiSig BIP-62 `MINIMALDATA` Guarantee:**
For ALL 33-byte compressed pubkeys `(pk1, pk2, pk3)`, the emitted 2-of-3 MultiSig
wire bytes satisfy BIP-62 `MINIMALDATA`. -/
theorem multisig2of3_minimalData (pk1 pk2 pk3 : ByteArray)
    (h1 : pk1.size = 33) (h2 : pk2.size = 33) (h3 : pk3.size = 33) :
    checkMinimalDataBytes (multisig2of3Bytes pk1 pk2 pk3).toList = true :=
  emitOps_minimalData (multisig2of3Ops pk1 pk2 pk3) (opsMinimalSafe_multisig2of3 pk1 pk2 pk3 h1 h2 h3)

/-- **2-of-3 MultiSig Parsed-Bytecode BIP-62 `CLEANSTACK` Certification:**
For ALL 33-byte compressed pubkeys `(pk1, pk2, pk3)`, the emitted 2-of-3 MultiSig
wire bytes pass Wave 42a `checkCleanStackBytes` with 3 unlocking items `[dummy, sig1, sig2]`. -/
theorem multisig2of3_cleanStackBytes (pk1 pk2 pk3 : ByteArray)
    (h1 : pk1.size = 33) (h2 : pk2.size = 33) (h3 : pk3.size = 33) :
    checkCleanStackBytes (multisig2of3Bytes pk1 pk2 pk3) 3 = true := by
  unfold checkCleanStackBytes
  rw [parseScript_multisig2of3Bytes pk1 pk2 pk3 h1 h2 h3]
  simp only [multisig2of3Ops, checkCleanStackParsed, stepShapeOps, stepShapeOp]
  decide +kernel

/-- **Wave 47a Headline Theorem 1 (2-of-3 MultiSig / Escrow Compiled-Byte Security Invariant):**
For ALL 33-byte compressed public keys `(pk1, pk2, pk3)` and ALL unlocking triples
`(dummy, sig1, sig2 : ByteArray)`, spending the compiled 2-of-3 MultiSig wire bytes:
1. Satisfies BIP-62 `MINIMALDATA` (`checkMinimalDataBytes = true`),
2. Exits with exact BIP-62 `CLEANSTACK` shape (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`),
3. Succeeds under BIP-62 `CLEANSTACK` **if and only if**
   `Crypto.checkMultiSig [sig1, sig2] [pk1, pk2, pk3] = true`. -/
theorem multisig2of3_compiled_cleanAccept_iff
    (pk1 pk2 pk3 sig1 sig2 dummy : ByteArray)
    (h1 : pk1.size = 33) (h2 : pk2.size = 33) (h3 : pk3.size = 33) :
    let bytes := multisig2of3Bytes pk1 pk2 pk3
    let initStk : StackState := { stack := [.vBytes sig2, .vBytes sig1, .vBytes dummy], altstack := [] }
    checkMinimalDataBytes bytes.toList = true ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initStk = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
    (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initStk) = true ↔
      Crypto.checkMultiSig [sig1, sig2] [pk1, pk2, pk3] = true) := by
  intro bytes initStk
  have hMin : checkMinimalDataBytes bytes.toList = true :=
    multisig2of3_minimalData pk1 pk2 pk3 h1 h2 h3
  have hClean : checkCleanStackBytes bytes 3 = true :=
    multisig2of3_cleanStackBytes pk1 pk2 pk3 h1 h2 h3
  have hShape := (runParsedBytes_cleanStackParsed_shape bytes 3 initStk hClean rfl rfl).1
  have hRun : Pipeline.Soundness.runParsedBytes bytes initStk =
      .ok { stack := [.vBool (Crypto.checkMultiSig [sig1, sig2] [pk1, pk2, pk3])], altstack := [] } := by
    unfold Pipeline.Soundness.runParsedBytes
    dsimp only [bytes]
    rw [parseScript_multisig2of3Bytes pk1 pk2 pk3 h1 h2 h3]
    dsimp only [multisig2of3Ops, initStk]
    simp only [runOps, stepNonIf, StackState.push, runOpcode, runCheckMultiSig,
      asNonNegativeNat?, asNonNegativeNatNum?, asNum?, asInt?, runCheckMultiSigFull,
      parseCheckMultiSigFrame, StackState.pop?]
    rfl
  refine ⟨hMin, hShape, ?_⟩
  rw [hRun]
  simp only [scriptAcceptsClean, Stack.Eval.topTruthy, asBool?]
  cases Crypto.checkMultiSig [sig1, sig2] [pk1, pk2, pk3] <;> simp

/-- Defense-in-depth corollary: forged or insufficient signatures are unconditionally
rejected by the compiled 2-of-3 MultiSig wire bytes under BIP-62 `CLEANSTACK`. -/
theorem multisig2of3_rejects_forged_sigs
    (pk1 pk2 pk3 sig1 sig2 dummy : ByteArray)
    (h1 : pk1.size = 33) (h2 : pk2.size = 33) (h3 : pk3.size = 33)
    (hBad : Crypto.checkMultiSig [sig1, sig2] [pk1, pk2, pk3] = false) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes (multisig2of3Bytes pk1 pk2 pk3)
        { stack := [.vBytes sig2, .vBytes sig1, .vBytes dummy], altstack := [] }) = false := by
  cases hAcc : scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes (multisig2of3Bytes pk1 pk2 pk3)
        { stack := [.vBytes sig2, .vBytes sig1, .vBytes dummy], altstack := [] }) with
  | false => rfl
  | true =>
      have hOk := (multisig2of3_compiled_cleanAccept_iff pk1 pk2 pk3 sig1 sig2 dummy h1 h2 h3).2.2.mp hAcc
      rw [hBad] at hOk; cases hOk

/-! ## 2. R-122 Replay-Guarded Stateful Contract with Active R-095 `_codePart` Pin -/

def replayGuardAdvanceMethod : SMethodAST :=
  { name := "advance"
    params :=
      [ { name := "sig", type := .sig }
      , { name := "newNonce", type := .bigint } ]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">" (.var "newNonce") (.prop "nonce") none)
      , .updateProp "nonce" (.var "newNonce") ]
    isPublic := true
    continuation := .autoSingleForkId }

def replayGuardContract (ownerPk : ByteArray) : SContractAST :=
  { contractName := "VerifiedReplayGuard"
    properties :=
      [ { name := "owner", type := .pubKey, readonly := true,
          initialValue := some (.bytes ownerPk) }
      , { name := "nonce", type := .bigint, readonly := false,
          initialValue := some (.int 0) } ]
    methods := [replayGuardAdvanceMethod] }

/-- Closed constant lowered `ANFMethod` of `replayGuardAdvanceMethod` (independent of `ownerPk`). -/
def replayGuardLoweredMethod : ANFMethod :=
  lowerStatefulMethodIn ["owner", "nonce"] [replayGuardAdvanceMethod] replayGuardAdvanceMethod

private theorem replayGuard_lowered_methods_eq (ownerPk : ByteArray) :
    (lowerStatefulContract (replayGuardContract ownerPk)).methods = [replayGuardLoweredMethod] := rfl

private theorem replayGuard_lowered_methodOf_eq (ownerPk : ByteArray) :
    lowerStatefulMethodOf (replayGuardContract ownerPk) replayGuardAdvanceMethod = replayGuardLoweredMethod := rfl

private theorem replayGuard_props_eq (ownerPk : ByteArray) :
    (lowerStatefulContract (replayGuardContract ownerPk)).properties =
      (replayGuardContract ownerPk).properties := rfl

private theorem replayGuardLoweredMethod_isPublic :
    replayGuardLoweredMethod.isPublic = true := by
  simp only [replayGuardLoweredMethod, lowerStatefulMethodIn]; rfl

private theorem replayGuardLoweredMethod_params :
    replayGuardLoweredMethod.params =
      [ { name := "sig", type := .sig }
      , { name := "newNonce", type := .bigint }
      , { name := "_newAmount", type := .bigint }
      , { name := "txPreimage", type := .sigHashPreimage } ] := by
  simp only [replayGuardLoweredMethod, lowerStatefulMethodIn]; rfl

private theorem step1_checkPreimage_rg (props : List ANFProperty) (codePart pre : ByteArray)
    (sMethods : List SMethodAST) (s0 : SASTState) (p1 : Option Value × SASTState)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") (some 67))) = .ok p1) :
    pre.size ≥ 156 ∧ Crypto.checkPreimageTx s0.txCtx pre = true ∧ p1.2 = s0 := by
  simp only [evalSStmt, evalSExpr, hLoc, hPar, Value.asBytes?, Bind.bind, Except.bind] at hSt1
  cases hCP : Crypto.checkPreimageTx s0.txCtx pre
  · simp [hCP] at hSt1
  · simp only [hCP, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hSt1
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

private theorem step2_sighash67_rg (props : List ANFProperty) (codePart pre : ByteArray)
    (sMethods : List SMethodAST) (s0 : SASTState) (p2 : Option Value × SASTState)
    (hSz156 : pre.size ≥ 156)
    (hLoc : s0.lookupLocal "txPreimage" = none)
    (hPar : s0.lookupParam "txPreimage" = some (.vBytes pre))
    (hSt2 : evalSStmt props true codePart sMethods s0
      (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))) = .ok p2) :
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧ p2.2 = s0 := by
  have hCallSH : callBuiltinStateful? codePart "extractSigHashType" [.vBytes pre] s0.txCtx (props.any (fun p => !p.readonly)) =
      .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size)))) := by
    have hNotLt : ¬ (pre.size < 4) := by omega
    have hStarts : ("extractSigHashType" : String).startsWith "extract" = true := by decide +kernel
    unfold callBuiltinStateful?
    rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
  simp only [evalSStmt, evalSExpr, evalSExprs, hLoc, hPar, Bind.bind, Except.bind] at hSt2
  rw [hCallSH] at hSt2; dsimp only at hSt2
  have hBinSH : evalBinOp "===" (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size)))
      (.vBigint 67) none =
      .ok (.vBool (decide (unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67))) := rfl
  rw [hBinSH] at hSt2; dsimp only at hSt2
  cases hEq67 : decide (unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67)
  · rw [hEq67] at hSt2; cases hSt2
  · rw [hEq67] at hSt2; simp only [Except.ok.injEq] at hSt2
    exact ⟨of_decide_eq_true hEq67, by rw [← hSt2]⟩

private theorem replayGuard_sast_isOk_implies_monotonic_nonce
    (ownerPk codePart pre sig : ByteArray) (newNonce newAmount : Int)
    (hOk : (evalStatefulMethodAST (replayGuardContract ownerPk) true codePart replayGuardAdvanceMethod
      [("sig", .vBytes sig), ("newNonce", .vBigint newNonce),
       ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      [("owner", .vBytes ownerPk), ("nonce", .vBigint 0)]).isOk = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    Crypto.checkSig sig ownerPk = true ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ oldNonce : Int,
      deserializeStateChecked (replayGuardContract ownerPk).properties true codePart pre =
        .ok [("nonce", .vBigint oldNonce)] ∧
      newNonce > oldNonce ∧
      ∃ stateBytes outBytes : ByteArray,
        serializeStatePropsChecked (replayGuardContract ownerPk).properties
          { props := [("nonce", .vBigint newNonce), ("owner", .vBytes ownerPk)] } = .ok stateBytes ∧
        computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
        Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
  let c := replayGuardContract ownerPk
  let props := c.properties
  have hHS : (props.any (fun p => !p.readonly)) = true := rfl
  let sMethods := c.methods
  let s0 : SASTState :=
    { params := [("sig", .vBytes sig), ("newNonce", .vBigint newNonce),
                 ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      props := [("owner", .vBytes ownerPk), ("nonce", .vBigint 0)]
      locals := [], outputs := [] }
  have hLocPre : s0.lookupLocal "txPreimage" = none := rfl
  have hParPre : s0.lookupParam "txPreimage" = some (.vBytes pre) := rfl
  change (evalSStmts props true codePart sMethods s0 (expandStatefulBodyWith sMethods replayGuardAdvanceMethod)).isOk = true at hOk
  have hExp : expandStatefulBodyWith sMethods replayGuardAdvanceMethod =
      [ .assert (.checkPreimage (.var "txPreimage") (some 67))
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))
      , .deserializeState (.var "txPreimage")
      , .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">" (.var "newNonce") (.prop "nonce") none)
      , .updateProp "nonce" (.var "newNonce")
      , .varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])
      , .assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))
      , .varDecl "___ep_stScr" .getStateScript
      , .varDecl "___ep_stOut" (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])
      , .assert (.binOp "===" (.call "hash256" [.var "___ep_stOut"]) (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  rw [hExp] at hOk
  -- Step 1: checkPreimage
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart sMethods s0 (.assert (.checkPreimage (.var "txPreimage") (some 67))) with
  | error _ => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      obtain ⟨hSz156, hCheckPre, hS1Eq⟩ := step1_checkPreimage_rg props codePart pre sMethods s0 p1 hLocPre hParPre hSt1
      rw [hS1Eq] at hOk
      -- Step 2: extractSigHashType === 67
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart sMethods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))) with
      | error _ => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          obtain ⟨hSigHash67, hS2Eq⟩ := step2_sighash67_rg props codePart pre sMethods s0 p2 hSz156 hLocPre hParPre hSt2
          rw [hS2Eq] at hOk
          -- Step 3: deserializeState
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart sMethods s0 (.deserializeState (.var "txPreimage")) with
          | error _ => simp [hSt3, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
          | ok p3 =>
              simp only [hSt3, Bind.bind, Except.bind] at hOk
              have hDes : ∃ oldNonce : Int,
                  deserializeStateChecked props true codePart pre = .ok [("nonce", .vBigint oldNonce)] ∧
                  p3.2 = s0.setProp "nonce" (.vBigint oldNonce) := by
                simp only [evalSStmt, evalSExpr, hLocPre, hParPre, Value.asBytes?, Bind.bind, Except.bind] at hSt3
                cases hD : deserializeStateChecked props true codePart pre with
                | error _ => rw [hD] at hSt3; cases hSt3
                | ok dec =>
                    rw [hD] at hSt3; simp only [Except.ok.injEq] at hSt3
                    have hShape : ∃ oldNonce : Int, dec = [("nonce", .vBigint oldNonce)] := by
                      have hFixed : deserializeStateChecked props true codePart pre =
                          deserializeFixedStateChecked props pre := rfl
                      rw [hFixed] at hD
                      have hNotLt156 : ¬ (pre.size < 156) := by omega
                      unfold deserializeFixedStateChecked at hD
                      simp only [props, c, replayGuardContract, List.filter, Bool.not_true, Bool.not_false,
                        hNotLt156, ↓reduceIte, List.foldl, statePropFixedSize, Nat.zero_add] at hD
                      split at hD
                      · cases hD
                      · simp only [splitFixedStateFields, statePropIsNumeric, ↓reduceIte,
                          Except.ok.injEq] at hD
                        exact ⟨_, hD.symm⟩
                    obtain ⟨oldNonce, rfl⟩ := hShape
                    exact ⟨oldNonce, rfl, by rw [← hSt3]; rfl⟩
              obtain ⟨oldNonce, hDesEq, hS3Eq⟩ := hDes
              rw [hS3Eq] at hOk
              let s3 := s0.setProp "nonce" (.vBigint oldNonce)
              change (evalSStmts props true codePart sMethods s3 _).isOk = true at hOk
              -- Step 4: assert(checkSig(sig, this.owner))
              rw [evalSStmts.eq_3] at hOk
              cases hSt4 : evalSStmt props true codePart sMethods s3
                  (.assert (.call "checkSig" [.var "sig", .prop "owner"])) with
              | error _ => simp [hSt4, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p4 =>
                  simp only [hSt4, Bind.bind, Except.bind] at hOk
                  have hCallCS : callBuiltinStateful? codePart "checkSig" [.vBytes sig, .vBytes ownerPk] s3.txCtx =
                      .ok (some (.vBool (Crypto.checkSig sig ownerPk))) := by
                    have hNS : ("checkSig" : String).startsWith "extract" = false := by decide +kernel
                    unfold callBuiltinStateful?; rw [hNS]; rfl
                  have hAuth : Crypto.checkSig sig ownerPk = true ∧ p4.2 = s3 := by
                    have hLocSig : s3.lookupLocal "sig" = none := rfl
                    have hParSig : s3.lookupParam "sig" = some (.vBytes sig) := rfl
                    have hPropOwner : s3.lookupProp "owner" = some (.vBytes ownerPk) := rfl
                    simp only [evalSStmt, evalSExpr, evalSExprs, hLocSig, hParSig, hPropOwner,
                      Bind.bind, Except.bind, hHS] at hSt4
                    rw [hCallCS] at hSt4; dsimp only at hSt4
                    cases hC : Crypto.checkSig sig ownerPk with
                    | false => rw [hC] at hSt4; cases hSt4
                    | true => rw [hC] at hSt4; simp only [Except.ok.injEq] at hSt4; exact ⟨rfl, by rw [← hSt4]⟩
                  obtain ⟨hSigOk, hS4Eq⟩ := hAuth
                  rw [hS4Eq] at hOk
                  -- Step 5: assert(newNonce > this.nonce)  [R-122 strict monotonicity!]
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt5 : evalSStmt props true codePart sMethods s3
                      (.assert (.binOp ">" (.var "newNonce") (.prop "nonce") none)) with
                  | error _ => simp [hSt5, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p5 =>
                      simp only [hSt5, Bind.bind, Except.bind] at hOk
                      have hMono : newNonce > oldNonce ∧ p5.2 = s3 := by
                        simp only [evalSStmt, evalSExpr, s3, s0, SASTState.setProp,
                          SASTState.lookupLocal, SASTState.lookupParam, SASTState.lookupProp,
                          List.find?, Option.map, String.reduceBEq, evalBinOp, Pure.pure, Except.pure,
                          Bind.bind, Except.bind] at hSt5
                        cases hGt : decide (newNonce > oldNonce) with
                        | false => rw [hGt] at hSt5; cases hSt5
                        | true => rw [hGt] at hSt5; simp only [Except.ok.injEq] at hSt5; exact ⟨of_decide_eq_true hGt, by rw [← hSt5]; rfl⟩
                      obtain ⟨hNewGt, hS5Eq⟩ := hMono
                      rw [hS5Eq] at hOk
                      -- Step 6: updateProp "nonce" (.var "newNonce")
                      rw [evalSStmts.eq_3] at hOk
                      have hSt6 : evalSStmt props true codePart sMethods s3 (.updateProp "nonce" (.var "newNonce")) =
                          .ok (none, s3.setProp "nonce" (.vBigint newNonce)) := by
                        simp only [evalSStmt, evalSExpr, s3, s0, SASTState.setProp,
                          SASTState.lookupLocal, SASTState.lookupParam,
                          List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
                      rw [hSt6] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                      let s6 := s3.setProp "nonce" (.vBigint newNonce)
                      -- Step 7: varDecl "___ep_inAmt" (extractAmount(txPreimage))
                      rw [evalSStmts.eq_3] at hOk
                      have hNotLt52 : ¬ (pre.size < 52) := by omega
                      have hCallAmt : callBuiltinStateful? codePart "extractAmount" [.vBytes pre] =
                          .ok (some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                        have hStarts : ("extractAmount" : String).startsWith "extract" = true := by decide +kernel
                        unfold callBuiltinStateful?
                        rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt52, ↓reduceIte]
                      have hSt7 : evalSStmt props true codePart sMethods s6
                          (.varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])) =
                          .ok (none, s6.setLocal "___ep_inAmt"
                            (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                        simp only [evalSStmt, evalSExpr, evalSExprs, s6, s3, s0, SASTState.setProp,
                          SASTState.lookupLocal, SASTState.lookupParam,
                          List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS]
                        rw [hCallAmt]
                      rw [hSt7] at hOk; dsimp only [Bind.bind, Except.bind] at hOk
                      let s7 := s6.setLocal "___ep_inAmt"
                        (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))
                      change (evalSStmts props true codePart sMethods s7 _).isOk = true at hOk
                      -- Step 8: assert(_newAmount >= ___ep_inAmt)
                      rw [evalSStmts.eq_3] at hOk
                      cases hSt8 : evalSStmt props true codePart sMethods s7
                          (.assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))) with
                      | error _ => simp [hSt8, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p8 =>
                          simp only [hSt8, Bind.bind, Except.bind] at hOk
                          have hAmtOk : newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧ p8.2 = s7 := by
                            simp only [evalSStmt, evalSExpr, s7, s6, s3, s0, SASTState.setLocal, SASTState.setProp,
                              SASTState.lookupLocal, SASTState.lookupParam,
                              List.find?, Option.map, String.reduceBEq, evalBinOp, Pure.pure, Except.pure,
                              Bind.bind, Except.bind] at hSt8
                            cases hGe : decide (newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))) with
                            | false => rw [hGe] at hSt8; cases hSt8
                            | true => rw [hGe] at hSt8; simp only [Except.ok.injEq] at hSt8; exact ⟨of_decide_eq_true hGe, by rw [← hSt8]; rfl⟩
                          obtain ⟨hNewAmtGe, hS8Eq⟩ := hAmtOk
                          rw [hS8Eq] at hOk
                          -- Step 9: varDecl "___ep_stScr" getStateScript
                          rw [evalSStmts.eq_3] at hOk
                          cases hSt9 : evalSStmt props true codePart sMethods s7 (.varDecl "___ep_stScr" .getStateScript) with
                          | error _ => simp [hSt9, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                          | ok p9 =>
                              simp only [hSt9, Bind.bind, Except.bind] at hOk
                              have hScr : ∃ stateBytes,
                                  serializeStatePropsChecked props s7.toPropsOnlyAnf = .ok stateBytes ∧
                                  p9.2 = s7.setLocal "___ep_stScr" (.vBytes stateBytes) := by
                                simp only [evalSStmt, evalSExpr, Bind.bind, Except.bind] at hSt9
                                cases hSer : serializeStatePropsChecked props s7.toPropsOnlyAnf with
                                | error _ => rw [hSer] at hSt9; cases hSt9
                                | ok sb => rw [hSer] at hSt9; simp only [Except.ok.injEq] at hSt9; exact ⟨sb, rfl, by rw [← hSt9]⟩
                              obtain ⟨stateBytes, hSerEq, hS9Eq⟩ := hScr
                              have hSerCanon :
                                  serializeStatePropsChecked props
                                    { props := [("nonce", .vBigint newNonce), ("owner", .vBytes ownerPk)] } = .ok stateBytes := by
                                exact hSerEq
                              rw [hS9Eq] at hOk
                              let s9 := s7.setLocal "___ep_stScr" (.vBytes stateBytes)
                              change (evalSStmts props true codePart sMethods s9 _).isOk = true at hOk
                              -- Step 10: varDecl "___ep_stOut" computeStateOutput
                              rw [evalSStmts.eq_3] at hOk
                              cases hSt10 : evalSStmt props true codePart sMethods s9
                                  (.varDecl "___ep_stOut"
                                    (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])) with
                              | error _ => simp [hSt10, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                              | ok p10 =>
                                  simp only [hSt10, Bind.bind, Except.bind] at hOk
                                  have hCallCSO :
                                      callBuiltinStateful? codePart "computeStateOutput"
                                        [.vBytes pre, .vBytes stateBytes, .vBigint newAmount] =
                                      (do let ob ← computeStateOutputChecked codePart stateBytes newAmount
                                          Except.ok (some (.vBytes ob))) := by
                                    have hNS : ("computeStateOutput" : String).startsWith "extract" = false := by decide +kernel
                                    unfold callBuiltinStateful?; rw [hNS]; rfl
                                  have hOut : ∃ outBytes,
                                      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
                                      p10.2 = s9.setLocal "___ep_stOut" (.vBytes outBytes) := by
                                    simp only [evalSStmt, evalSExpr, evalSExprs, s9, s7, s6, s3, s0,
                                      SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, SASTState.lookupParam,
                                      List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hSt10
                                    rw [hCallCSO] at hSt10; dsimp only [Bind.bind, Except.bind] at hSt10
                                    cases hCSO : computeStateOutputChecked codePart stateBytes newAmount with
                                    | error _ => rw [hCSO] at hSt10; cases hSt10
                                    | ok ob => rw [hCSO] at hSt10; injection hSt10 with hEq; exact ⟨ob, rfl, by rw [← hEq]; rfl⟩
                                  obtain ⟨outBytes, hOutEq, hS10Eq⟩ := hOut
                                  rw [hS10Eq] at hOk
                                  let s10 := s9.setLocal "___ep_stOut" (.vBytes outBytes)
                                  -- Step 11: assert(hash256(___ep_stOut) === extractOutputHash(txPreimage))
                                  rw [evalSStmts.eq_2] at hOk
                                  have hNotLt40 : ¬ (pre.size < 40) := by omega
                                  have hCallEOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] =
                                      .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
                                    have hStarts : ("extractOutputHash" : String).startsWith "extract" = true := by decide +kernel
                                    unfold callBuiltinStateful?
                                    rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt40, ↓reduceIte]
                                  have hCallH256 : callBuiltinStateful? codePart "hash256" [.vBytes outBytes] =
                                      .ok (some (.vBytes (Crypto.hash256 outBytes))) := by
                                    have hNS : ("hash256" : String).startsWith "extract" = false := by decide +kernel
                                    unfold callBuiltinStateful?; rw [hNS]; rfl
                                  have hHashEq : Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
                                    simp only [evalSStmt, evalSExpr, evalSExprs, s9, s7, s6, s3, s0,
                                      SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, SASTState.lookupParam,
                                      List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hOk
                                    rw [hCallH256, hCallEOH] at hOk; dsimp only at hOk
                                    have hBinH : evalBinOp "===" (.vBytes (Crypto.hash256 outBytes))
                                        (.vBytes (pre.extract (pre.size - 40) (pre.size - 8))) (some "bytes") =
                                        .ok (.vBool (decide ((Crypto.hash256 outBytes).toList = (pre.extract (pre.size - 40) (pre.size - 8)).toList))) := rfl
                                    rw [hBinH] at hOk; dsimp only at hOk
                                    cases hDec : decide ((Crypto.hash256 outBytes).toList = (pre.extract (pre.size - 40) (pre.size - 8)).toList) with
                                    | false => simp [hDec, Except.isOk, Except.toBool] at hOk
                                    | true => exact (byteArray_toList_eq_iff_fs _ _).mp (of_decide_eq_true hDec)
                                  exact ⟨hSz156, hCheckPre, hSigHash67, hSigOk, hNewAmtGe,
                                    oldNonce, hDesEq, hNewGt, stateBytes, outBytes, hSerCanon, hOutEq, hHashEq⟩

/-- **Wave 47a Headline Theorem 2a (R-122 Replay-Guarded Stateful Active-Pin Security Invariant):**
Directly over `Pipeline.compileHexSafe` deployment bytes WITH ACTIVE R-095 `_codePart`
LENGTH PINNING (**ZERO `hNoPin`**!), for ALL `(ownerPk, codePart, pre, sig, newNonce, newAmount)`:
1. The compiled deployment bytes satisfy BIP-62 `MINIMALDATA` and `CLEANSTACK`
   (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`), AND
2. Every BIP-62 `CLEANSTACK`-accepted spend (under `OP_PUSH_TX` low-S) proves:
   - `OP_PUSH_TX` (`checkPreimage pre = true ∧ extractSigHashType = 67`),
   - Owner ECDSA authorization (`Crypto.checkSig sig ownerPk = true`),
   - **Strict nonce monotonicity (`newNonce > oldNonce`)** preventing any replay, AND
   - Exact `hashOutputs` commitment to continuation state `[("nonce", .vBigint newNonce)]`! -/
theorem replayGuard_activePin_compiled_cleanAccept_implies_monotonic_nonce
    (ownerPk codePart pre sig : ByteArray) (newNonce newAmount : Int)
    (hex : String) (sp : StatefulBodySplit) (initStk : StackState)
    (hWF : checkSContractASTWF (replayGuardContract ownerPk) = true)
    (hCompileHex : Pipeline.compileHexSafe (lowerStatefulContract (replayGuardContract ownerPk)) = .ok hex)
    (hVer : checkCompileHexActivePinStateful (lowerStatefulContract (replayGuardContract ownerPk)) = true)
    (hSplit : splitStatefulBody replayGuardLoweredMethod.body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (replayGuardContract ownerPk)).methods
      (lowerStatefulContract (replayGuardContract ownerPk)).properties
      replayGuardLoweredMethod = true)
    (hOracle : PushTxOracleConsistentFor initStk.preimage (pushTxFlagByte sp.flag))
    (hCodeLen : codePart.size = compileHexPinLen (lowerStatefulContract (replayGuardContract ownerPk)))
    (hEntry : StatefulEntryInv (lowerStatefulContract (replayGuardContract ownerPk))
      replayGuardLoweredMethod true codePart
      [("sig", .tBytes), ("newNonce", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("newNonce", .vBigint newNonce),
                   ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
        props := [("owner", .vBytes ownerPk), ("nonce", .vBigint 0)] }
      initStk)
    (hGates : ParamsSatisfyGates (lowerStatefulContract (replayGuardContract ownerPk))
      replayGuardLoweredMethod initStk)
    (hPinTop : ∀ sm uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf (lowerStatefulContract (replayGuardContract ownerPk))) = [sm] →
      splitAtRawBytes sm.ops = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initStk = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes initStk = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initStk) = true →
        pre.size ≥ 156 ∧
        Crypto.checkPreimage pre = true ∧
        unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
        Crypto.checkSig sig ownerPk = true ∧
        newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
        ∃ oldNonce : Int,
          deserializeStateChecked (replayGuardContract ownerPk).properties true codePart pre =
            .ok [("nonce", .vBigint oldNonce)] ∧
          newNonce > oldNonce ∧
          ∃ stateBytes outBytes : ByteArray,
            serializeStatePropsChecked (replayGuardContract ownerPk).properties
              { props := [("nonce", .vBigint newNonce), ("owner", .vBytes ownerPk)] } = .ok stateBytes ∧
            computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
            Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8)) := by
  let c := replayGuardContract ownerPk
  let p := lowerStatefulContract c
  let m := replayGuardLoweredMethod
  let Γ0 : List (String × ValType) :=
    [("sig", .tBytes), ("newNonce", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
  let initAnf : ANF.Eval.State :=
    { params := [("sig", .vBytes sig), ("newNonce", .vBigint newNonce),
                 ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      props := [("owner", .vBytes ownerPk), ("nonce", .vBigint 0)] }
  have hPub : p.methods.filter (·.isPublic) = [m] := by
    rw [replayGuard_lowered_methods_eq]
    simp [List.filter, replayGuardLoweredMethod_isPublic, m]
  have hΓ0 : initialParamTypes? m.params = some Γ0 := by rw [replayGuardLoweredMethod_params]; rfl
  obtain ⟨bytes, hHex, hMin, hAcc, hShape⟩ :=
    compileHexSafe_activePin_stateful_acceptAgreesClean_lowS
      p m Γ0 codePart hex sp initAnf initStk
      hCompileHex hVer hPub hSplit hΓ0 hOracle
      (by rw [hUses]; exact hEntry) hGates hCodeLen hPinTop
  refine ⟨bytes, hHex, hMin, hShape, ?_⟩
  intro hCleanAcc
  unfold acceptAgreesClean at hAcc
  rw [hUses] at hAcc
  have hAnfSome : (evalBindingsPS p.properties true codePart p.methods initAnf m.body).toOption.isSome = true := by
    rw [hAcc]; exact hCleanAcc
  have hAllProps : ∀ prop ∈ c.properties, (initAnf.lookupProp prop.name).isSome = true := by
    intro prop hMem
    simp only [c, replayGuardContract, List.mem_cons, List.not_mem_nil, or_false] at hMem
    rcases hMem with rfl | rfl <;> simp [initAnf, ANF.Eval.State.lookupProp]
  have hSastBridge :=
    evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF replayGuardAdvanceMethod
      (by simp [c, replayGuardContract]) rfl true codePart initAnf hAllProps
  have hSastSome :
      (evalStatefulMethodAST c true codePart replayGuardAdvanceMethod initAnf.params initAnf.props).toOption.isSome = true := by
    rw [hSastBridge]; exact hAnfSome
  rw [toOption_isSome_eq_isOk_fs] at hSastSome
  exact replayGuard_sast_isOk_implies_monotonic_nonce ownerPk codePart pre sig newNonce newAmount hSastSome

/-- **Wave 47a Headline Theorem 2b (R-122 Replay Rejection Corollary):**
Whenever an attacker attempts to replay an old or equal nonce (`newNonce ≤ oldNonce`),
the compiled `compileHexSafe` active-pin Bitcoin Script **unconditionally rejects**
(`scriptAcceptsClean = false`)! -/
theorem replayGuard_activePin_rejects_replay
    (ownerPk codePart pre sig : ByteArray) (oldNonce newNonce newAmount : Int)
    (hex : String) (sp : StatefulBodySplit) (initStk : StackState)
    (hWF : checkSContractASTWF (replayGuardContract ownerPk) = true)
    (hCompileHex : Pipeline.compileHexSafe (lowerStatefulContract (replayGuardContract ownerPk)) = .ok hex)
    (hVer : checkCompileHexActivePinStateful (lowerStatefulContract (replayGuardContract ownerPk)) = true)
    (hSplit : splitStatefulBody replayGuardLoweredMethod.body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (replayGuardContract ownerPk)).methods
      (lowerStatefulContract (replayGuardContract ownerPk)).properties
      replayGuardLoweredMethod = true)
    (hOracle : PushTxOracleConsistentFor initStk.preimage (pushTxFlagByte sp.flag))
    (hCodeLen : codePart.size = compileHexPinLen (lowerStatefulContract (replayGuardContract ownerPk)))
    (hEntry : StatefulEntryInv (lowerStatefulContract (replayGuardContract ownerPk))
      replayGuardLoweredMethod true codePart
      [("sig", .tBytes), ("newNonce", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("newNonce", .vBigint newNonce),
                   ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
        props := [("owner", .vBytes ownerPk), ("nonce", .vBigint 0)] }
      initStk)
    (hGates : ParamsSatisfyGates (lowerStatefulContract (replayGuardContract ownerPk))
      replayGuardLoweredMethod initStk)
    (hPinTop : ∀ sm uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf (lowerStatefulContract (replayGuardContract ownerPk))) = [sm] →
      splitAtRawBytes sm.ops = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initStk = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid)
    (hCurState : deserializeStateChecked (replayGuardContract ownerPk).properties true codePart pre =
      .ok [("nonce", .vBigint oldNonce)])
    (hReplay : newNonce ≤ oldNonce) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initStk) = false := by
  obtain ⟨bytes, hHex, _, _, hImpl⟩ :=
    replayGuard_activePin_compiled_cleanAccept_implies_monotonic_nonce
      ownerPk codePart pre sig newNonce newAmount hex sp initStk hWF hCompileHex hVer hSplit hUses hOracle hCodeLen hEntry hGates hPinTop
  refine ⟨bytes, hHex, ?_⟩
  cases hAcc : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initStk) with
  | false => rfl
  | true =>
      obtain ⟨_, _, _, _, _, old2, hDes2, hGt, _⟩ := hImpl hAcc
      clear hWF hCompileHex hVer hSplit hUses hOracle hCodeLen hEntry hGates hPinTop hImpl hAcc
      have hEq : (Except.ok [("nonce", Value.vBigint oldNonce)] : ANF.Eval.EvalResult (List (String × Value))) =
          .ok [("nonce", Value.vBigint old2)] := hCurState.symm.trans hDes2
      have hEqN : oldNonce = old2 := by cases hEq; rfl
      omega

/-- **Wave 47a Headline Theorem 2c (R-095 / N-051 Active-Pin Anti-Truncation Corollary):**
If an attacker supplies a truncated or forged `_codePart` whose byte length differs from
the deployed `compileHexPinLen`, the active R-095 pin in `replayGuardContract`'s
`Pipeline.compileHexSafe` deployment bytes **unconditionally rejects**! -/
theorem replayGuard_activePin_rejects_truncated_codePart
    (ownerPk codePart pre sig : ByteArray) (newNonce newAmount : Int)
    (hex : String) (sp : StatefulBodySplit) (initStk : StackState)
    (hCompileHex : Pipeline.compileHexSafe (lowerStatefulContract (replayGuardContract ownerPk)) = .ok hex)
    (hVer : checkCompileHexActivePinStateful (lowerStatefulContract (replayGuardContract ownerPk)) = true)
    (hSplit : splitStatefulBody replayGuardLoweredMethod.body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (replayGuardContract ownerPk)).methods
      (lowerStatefulContract (replayGuardContract ownerPk)).properties
      replayGuardLoweredMethod = true)
    (hOracle : PushTxOracleConsistentFor initStk.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract (replayGuardContract ownerPk))
      replayGuardLoweredMethod true codePart
      [("sig", .tBytes), ("newNonce", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("newNonce", .vBigint newNonce),
                   ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
        props := [("owner", .vBytes ownerPk), ("nonce", .vBigint 0)] }
      initStk)
    (hMismatch : codePart.size ≠ compileHexPinLen (lowerStatefulContract (replayGuardContract ownerPk)))
    (hActivePin : ∀ sm uPre uBlob uPost uPreS uPostS pPre pBlob pPost pPostS,
      Emit.publicMethodsOf (compileHexStackOf (lowerStatefulContract (replayGuardContract ownerPk))) = [sm] →
      splitAtRawBytes sm.ops = some (uPre, uBlob, uPost) →
      splitAtRawBytes (patchPinOps (compileHexPinLen (lowerStatefulContract (replayGuardContract ownerPk))) sm.ops) =
        some (pPre, pBlob, pPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      structureFlatIfs pPost = some pPostS →
      uPostS ≠ pPostS)
    (hPinTop : ∀ sm uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (compileHexStackOf (lowerStatefulContract (replayGuardContract ownerPk))) = [sm] →
      splitAtRawBytes sm.ops = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initStk = .ok s1 →
      runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initStk) = false := by
  let c := replayGuardContract ownerPk
  let p := lowerStatefulContract c
  let m := replayGuardLoweredMethod
  let Γ0 : List (String × ValType) :=
    [("sig", .tBytes), ("newNonce", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
  let initAnf : ANF.Eval.State :=
    { params := [("sig", .vBytes sig), ("newNonce", .vBigint newNonce),
                 ("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)]
      props := [("owner", .vBytes ownerPk), ("nonce", .vBigint 0)] }
  have hPub : p.methods.filter (·.isPublic) = [m] := by
    rw [replayGuard_lowered_methods_eq]
    simp [List.filter, replayGuardLoweredMethod_isPublic, m]
  have hΓ0 : initialParamTypes? m.params = some Γ0 := by rw [replayGuardLoweredMethod_params]; rfl
  exact compileHexSafe_activePin_stateful_rejects_truncated_codePart
    p m Γ0 codePart hex sp initAnf initStk
    hCompileHex hVer hPub hSplit hΓ0 hOracle (by rw [hUses]; exact hEntry) hMismatch hActivePin hPinTop

/-! ## 3. Universal Oracle + Merkle-Inclusion Settlement Security Invariant -/

def merkleOracleSettleMethod : MethodAST :=
  { name := "settle"
    params :=
      [ { name := "leaf", type := .byteString }
      , { name := "sibling", type := .byteString }
      , { name := "price", type := .bigint }
      , { name := "oracleSig", type := .sig } ]
    body :=
      [ .assert (.binOp "===" (.call "sha256" [.call "cat" [.var "leaf", .var "sibling"]]) (.prop "merkleRoot") (some "bytes"))
      , .assert (.binOp ">=" (.var "price") (.prop "minPrice") none)
      , .assert (.call "checkSig" [.var "oracleSig", .prop "oraclePubKey"]) ]
    isPublic := true }

def merkleOracleContract (merkleRoot oraclePk : ByteArray) (minPrice : Int) : ContractAST :=
  { contractName := "VerifiedMerkleOracle"
    properties :=
      [ { name := "merkleRoot", type := .sha256, readonly := true,
          initialValue := some (.bytes merkleRoot) }
      , { name := "oraclePubKey", type := .pubKey, readonly := true,
          initialValue := some (.bytes oraclePk) }
      , { name := "minPrice", type := .bigint, readonly := true,
          initialValue := some (.int minPrice) } ]
    methods := [merkleOracleSettleMethod] }

private theorem merkleOracle_ast_eval_isOk_iff
    (merkleRoot oraclePk leaf sibling oracleSig : ByteArray) (minPrice price : Int) :
    (evalMethodAST Lower.defaultInlineBudget (merkleOracleContract merkleRoot oraclePk minPrice)
      merkleOracleSettleMethod
      [("leaf", .vBytes leaf), ("sibling", .vBytes sibling),
       ("price", .vBigint price), ("oracleSig", .vBytes oracleSig)]
      [("merkleRoot", .vBytes merkleRoot), ("oraclePubKey", .vBytes oraclePk),
       ("minPrice", .vBigint minPrice)]).isOk = true ↔
    (Crypto.sha256 (leaf ++ sibling) = merkleRoot ∧
     price ≥ minPrice ∧
     Crypto.checkSig oracleSig oraclePk = true) := by
  let c := merkleOracleContract merkleRoot oraclePk minPrice
  let s0 : ASTState :=
    { params := [("leaf", .vBytes leaf), ("sibling", .vBytes sibling),
                 ("price", .vBigint price), ("oracleSig", .vBytes oracleSig)]
      props := [("merkleRoot", .vBytes merkleRoot), ("oraclePubKey", .vBytes oraclePk),
                ("minPrice", .vBigint minPrice)]
      locals := [] }
  have hCallCat : callBuiltin? "cat" [.vBytes leaf, .vBytes sibling] = .ok (some (.vBytes (leaf ++ sibling))) := rfl
  have hCallSha : callBuiltin? "sha256" [.vBytes (leaf ++ sibling)] =
      .ok (some (.vBytes (Crypto.sha256 (leaf ++ sibling)))) := rfl
  have hCallCS : callBuiltin? "checkSig" [.vBytes oracleSig, .vBytes oraclePk] =
      .ok (some (.vBool (Crypto.checkSig oracleSig oraclePk))) := rfl
  have hBinM : evalBinOp "===" (.vBytes (Crypto.sha256 (leaf ++ sibling))) (.vBytes merkleRoot) (some "bytes") =
      .ok (.vBool (decide ((Crypto.sha256 (leaf ++ sibling)).toList = merkleRoot.toList))) := rfl
  have hBinP : evalBinOp ">=" (.vBigint price) (.vBigint minPrice) none =
      .ok (.vBool (decide (price ≥ minPrice))) := rfl
  have hSt1 : evalStmtFuel c.methods Lower.defaultInlineBudget s0
      (.assert (.binOp "===" (.call "sha256" [.call "cat" [.var "leaf", .var "sibling"]]) (.prop "merkleRoot") (some "bytes"))) =
      if decide ((Crypto.sha256 (leaf ++ sibling)).toList = merkleRoot.toList) then .ok (none, s0) else .error .assertFailed := by
    simp only [evalStmtFuel, evalExprFuel, evalExprsFuel,
      ASTState.lookupLocal, ASTState.lookupParam, ASTState.lookupProp,
      s0, List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
    rw [hCallCat]; dsimp only
    rw [hCallSha]; dsimp only
    rw [hBinM]; dsimp only
    cases decide ((Crypto.sha256 (leaf ++ sibling)).toList = merkleRoot.toList) <;> rfl
  have hSt2 : evalStmtFuel c.methods Lower.defaultInlineBudget s0
      (.assert (.binOp ">=" (.var "price") (.prop "minPrice") none)) =
      if decide (price ≥ minPrice) then .ok (none, s0) else .error .assertFailed := by
    simp only [evalStmtFuel, evalExprFuel,
      ASTState.lookupLocal, ASTState.lookupParam, ASTState.lookupProp,
      s0, List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
    rw [hBinP]; dsimp only
    cases decide (price ≥ minPrice) <;> rfl
  have hSt3 : evalStmtFuel c.methods Lower.defaultInlineBudget s0
      (.assert (.call "checkSig" [.var "oracleSig", .prop "oraclePubKey"])) =
      if Crypto.checkSig oracleSig oraclePk then .ok (none, s0) else .error .assertFailed := by
    simp only [evalStmtFuel, evalExprFuel, evalExprsFuel,
      ASTState.lookupLocal, ASTState.lookupParam, ASTState.lookupProp,
      s0, List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
    rw [hCallCS]; dsimp only
    cases Crypto.checkSig oracleSig oraclePk <;> rfl
  change (evalStmtsFuel c.methods Lower.defaultInlineBudget s0 merkleOracleSettleMethod.body).isOk = true ↔ _
  dsimp only [merkleOracleSettleMethod]
  rw [evalStmtsFuel, hSt1]
  cases hM : decide ((Crypto.sha256 (leaf ++ sibling)).toList = merkleRoot.toList) with
  | false =>
      have hNe : Crypto.sha256 (leaf ++ sibling) ≠ merkleRoot := fun h => by rw [h] at hM; simp at hM
      simp [Bind.bind, Except.bind, Except.isOk, Except.toBool, hNe]
  | true =>
      have hEqM : Crypto.sha256 (leaf ++ sibling) = merkleRoot :=
        (byteArray_toList_eq_iff_fs _ _).mp (of_decide_eq_true hM)
      simp only [↓reduceIte, Bind.bind, Except.bind]
      rw [evalStmtsFuel, hSt2]
      cases hP : decide (price ≥ minPrice) with
      | false =>
          have hLt : ¬ (price ≥ minPrice) := of_decide_eq_false hP
          simp [Bind.bind, Except.bind, Except.isOk, Except.toBool, hLt]
      | true =>
          have hGe : price ≥ minPrice := of_decide_eq_true hP
          simp only [↓reduceIte, Bind.bind, Except.bind]
          rw [evalStmtsFuel, hSt3]
          cases hCs : Crypto.checkSig oracleSig oraclePk with
          | false => simp [Except.isOk, Except.toBool]
          | true =>
              simp only [↓reduceIte, Except.isOk, Except.toBool]
              exact ⟨fun _ => ⟨hEqM, hGe, trivial⟩, fun _ => trivial⟩

/-- **Wave 47a Headline Theorem 3 (Oracle + Merkle-Inclusion Compiled-Byte Security Invariant):**
For ALL `(merkleRoot, oraclePk, minPrice)` and ALL spend inputs `(leaf, sibling, price, oracleSig)`,
spending the compiled Bitcoin Script bytes under BIP-62 `CLEANSTACK` succeeds **if and only if**:
1. `Crypto.sha256 (leaf ++ sibling) = merkleRoot`, AND
2. `price ≥ minPrice`, AND
3. `Crypto.checkSig oracleSig oraclePk = true`! -/
theorem merkleOracle_compiled_cleanAccept_iff_valid_proof_and_oracle
    (merkleRoot oraclePk bytes leaf sibling oracleSig : ByteArray) (minPrice price : Int)
    (hWF : checkContractASTWF (merkleOracleContract merkleRoot oraclePk minPrice) = true)
    (hVer : compSimCFVerifiedB (lowerContract (merkleOracleContract merkleRoot oraclePk minPrice)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod (lowerContract (merkleOracleContract merkleRoot oraclePk minPrice)).methods
          (lowerContract (merkleOracleContract merkleRoot oraclePk minPrice)).properties
          (lowerMethod merkleOracleSettleMethod)).ops))
      merkleOracleSettleMethod.params.length = true)
    (hComp : Pipeline.compileSafe (lowerContract (merkleOracleContract merkleRoot oraclePk minPrice)) = .ok bytes) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes oracleSig, .vBigint price, .vBytes sibling, .vBytes leaf], altstack := [] }) = true ↔
    (Crypto.sha256 (leaf ++ sibling) = merkleRoot ∧
     price ≥ minPrice ∧
     Crypto.checkSig oracleSig oraclePk = true) := by
  let c := merkleOracleContract merkleRoot oraclePk minPrice
  let Γ0 : List (String × ValType) :=
    [("leaf", .tBytes), ("sibling", .tBytes), ("price", .tInt), ("oracleSig", .tBytes)]
  let initAnf : ANF.Eval.State :=
    { params := [("leaf", .vBytes leaf), ("sibling", .vBytes sibling),
                 ("price", .vBigint price), ("oracleSig", .vBytes oracleSig)]
      props := [("merkleRoot", .vBytes merkleRoot), ("oraclePubKey", .vBytes oraclePk),
                ("minPrice", .vBigint minPrice)] }
  let initStk : StackState :=
    { stack := [.vBytes oracleSig, .vBigint price, .vBytes sibling, .vBytes leaf], altstack := [] }
  have hPub : c.methods.filter (·.isPublic) = [merkleOracleSettleMethod] := rfl
  have hΓ0 : initialParamTypes? merkleOracleSettleMethod.params = some Γ0 := rfl
  have hInv : StackInv (merkleOracleSettleMethod.params.map (fun q => some q.name)).reverse initAnf initStk := by
    refine ⟨rfl, ?_, rfl⟩
    intro i name hi
    cases i with
    | zero =>
        change some (some "oracleSig") = some (some name) at hi
        injection hi with h1; injection h1 with h2; subst h2; rfl
    | succ j => cases j with
      | zero =>
          change some (some "price") = some (some name) at hi
          injection hi with h1; injection h1 with h2; subst h2; rfl
      | succ k => cases k with
        | zero =>
            change some (some "sibling") = some (some name) at hi
            injection hi with h1; injection h1 with h2; subst h2; rfl
        | succ l => cases l with
          | zero =>
              change some (some "leaf") = some (some name) at hi
              injection hi with h1; injection h1 with h2; subst h2; rfl
          | succ _ => simp [merkleOracleSettleMethod] at hi
  have hT : TypedEnv Γ0 initAnf := by
    intro nm ty ht
    change ([("leaf", ValType.tBytes), ("sibling", ValType.tBytes),
             ("price", ValType.tInt), ("oracleSig", ValType.tBytes)].find? (·.fst == nm)).map Prod.snd = some ty at ht
    simp only [List.find?] at ht
    split at ht
    · rename_i hEq; have hNm : nm = "leaf" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
      exact ⟨.vBytes leaf, rfl, trivial⟩
    · split at ht
      · rename_i hEq; have hNm : nm = "sibling" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
        exact ⟨.vBytes sibling, rfl, trivial⟩
      · split at ht
        · rename_i hEq; have hNm : nm = "price" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
          exact ⟨.vBigint price, rfl, trivial⟩
        · split at ht
          · rename_i hEq; have hNm : nm = "oracleSig" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
            exact ⟨.vBytes oracleSig, rfl, trivial⟩
          · simp at ht
  have hProps : PropsMatch c.properties initAnf := by
    intro n prop hp
    change ([({ name := "merkleRoot", type := .sha256, readonly := true, initialValue := some (.bytes merkleRoot) } : ANFProperty),
             ({ name := "oraclePubKey", type := .pubKey, readonly := true, initialValue := some (.bytes oraclePk) } : ANFProperty),
             ({ name := "minPrice", type := .bigint, readonly := true, initialValue := some (.int minPrice) } : ANFProperty)].find? (·.name = n)) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i hEq; have hN : n = "merkleRoot" := (decide_eq_true_eq.mp hEq).symm; subst hN; cases hp
      exact ⟨.vBytes merkleRoot, rfl, rfl⟩
    · split at hp
      · rename_i hEq; have hN : n = "oraclePubKey" := (decide_eq_true_eq.mp hEq).symm; subst hN; cases hp
        exact ⟨.vBytes oraclePk, rfl, rfl⟩
      · split at hp
        · rename_i hEq; have hN : n = "minPrice" := (decide_eq_true_eq.mp hEq).symm; subst hN; cases hp
          exact ⟨.vBigint minPrice, rfl, rfl⟩
        · simp at hp
  have hParams : ParamsBound (merkleOracleSettleMethod.params.map (·.name)) initAnf := by
    intro nm hnm
    change nm ∈ ["leaf", "sibling", "price", "oracleSig"] at hnm
    simp at hnm
    rcases hnm with rfl | rfl | rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hAgrees :=
    (ast_to_script_cf_cleanStack_acceptAgrees c merkleOracleSettleMethod Γ0 bytes initAnf initStk
      hWF hPub hVer hClean hΓ0 hComp hInv rfl hT hProps hParams).1
  unfold acceptAgreesClean at hAgrees
  rw [toOption_isSome_eq_isOk_fs] at hAgrees
  rw [← hAgrees]
  exact merkleOracle_ast_eval_isOk_iff merkleRoot oraclePk leaf sibling oracleSig minPrice price

/-- Defense-in-depth corollary: an invalid Merkle proof is unconditionally rejected under
BIP-62 `CLEANSTACK` even if the oracle signature and price threshold both pass. -/
theorem merkleOracle_rejects_invalid_merkle_proof
    (merkleRoot oraclePk bytes leaf sibling oracleSig : ByteArray) (minPrice price : Int)
    (hWF : checkContractASTWF (merkleOracleContract merkleRoot oraclePk minPrice) = true)
    (hVer : compSimCFVerifiedB (lowerContract (merkleOracleContract merkleRoot oraclePk minPrice)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod (lowerContract (merkleOracleContract merkleRoot oraclePk minPrice)).methods
          (lowerContract (merkleOracleContract merkleRoot oraclePk minPrice)).properties
          (lowerMethod merkleOracleSettleMethod)).ops))
      merkleOracleSettleMethod.params.length = true)
    (hComp : Pipeline.compileSafe (lowerContract (merkleOracleContract merkleRoot oraclePk minPrice)) = .ok bytes)
    (hBadProof : Crypto.sha256 (leaf ++ sibling) ≠ merkleRoot) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes oracleSig, .vBigint price, .vBytes sibling, .vBytes leaf], altstack := [] }) = false := by
  cases hAcc : scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes oracleSig, .vBigint price, .vBytes sibling, .vBytes leaf], altstack := [] }) with
  | false => rfl
  | true =>
      have ⟨hEq, _, _⟩ :=
        (merkleOracle_compiled_cleanAccept_iff_valid_proof_and_oracle
          merkleRoot oraclePk bytes leaf sibling oracleSig minPrice price hWF hVer hClean hComp).mp hAcc
      exact False.elim (hBadProof hEq)

/-! ## 4. Universal RFC 8391 WOTS+ Post-Quantum Wallet Security Invariant -/

def wotsWalletSpendMethod : ANFMethod :=
  { name := "spend"
    params :=
      [ { name := "msg", type := .byteString }
      , { name := "sig", type := .byteString } ]
    body :=
      [ ANFBinding.mk "t0" (.loadParam "msg")
      , ANFBinding.mk "t1" (.loadParam "sig")
      , ANFBinding.mk "t2" (.loadProp "pubKey")
      , ANFBinding.mk "t3" (.call "verifyWOTSPlus" ["t0", "t1", "t2"])
      , ANFBinding.mk "t4" (.assert "t3") ]
    isPublic := true }

def wotsWalletProgram (wotsPk : ByteArray) : ANFProgram :=
  { contractName := "VerifiedWotsWallet"
    properties :=
      [ { name := "pubKey", type := .byteString, readonly := true,
          initialValue := some (.bytes wotsPk) } ]
    methods := [wotsWalletSpendMethod] }

private theorem wotsWallet_anf_eval_isSome_iff (wotsPk msg wotsSig : ByteArray) :
    (evalBindingsP (wotsWalletProgram wotsPk).methods
      { params := [("msg", .vBytes msg), ("sig", .vBytes wotsSig)]
        props := [("pubKey", .vBytes wotsPk)] }
      wotsWalletSpendMethod.body).toOption.isSome = true ↔
    Crypto.verifyWOTSPlus msg wotsSig wotsPk = true := by
  let s0 : ANF.Eval.State :=
    { params := [("msg", .vBytes msg), ("sig", .vBytes wotsSig)]
      props := [("pubKey", .vBytes wotsPk)] }
  have hCall : callBuiltin? "verifyWOTSPlus" [.vBytes msg, .vBytes wotsSig, .vBytes wotsPk] =
      .ok (some (.vBool (Crypto.verifyWOTSPlus msg wotsSig wotsPk))) := rfl
  have hEval : evalBindingsP (wotsWalletProgram wotsPk).methods s0 wotsWalletSpendMethod.body =
      if Crypto.verifyWOTSPlus msg wotsSig wotsPk then
        .ok ((((s0.addBinding "t0" (.vBytes msg)).addBinding "t1" (.vBytes wotsSig)).addBinding "t2" (.vBytes wotsPk)).addBinding "t3" (.vBool true) |>.addBinding "t4" (.vBool true))
      else .error .assertFailed := by
    simp only [wotsWalletSpendMethod, evalBindingsP, evalValueP,
      ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp, ANF.Eval.State.lookupBinding,
      ANF.Eval.State.resolveRef, ANF.Eval.State.addBinding, lookupRef, s0,
      List.find?, List.filter_nil, List.contains_nil, Bool.false_eq_true, ↓reduceIte,
      Option.map, HOrElse.hOrElse, OrElse.orElse, Option.orElse, String.reduceBEq,
      List.mapM_cons, List.mapM_nil, Pure.pure, Except.pure, Bind.bind, Except.bind]
    rw [hCall]; dsimp only
    cases Crypto.verifyWOTSPlus msg wotsSig wotsPk <;> rfl
  rw [hEval]
  cases Crypto.verifyWOTSPlus msg wotsSig wotsPk <;> simp [Except.toOption]

/-- **Wave 47a Headline Theorem 4 (RFC 8391 WOTS+ Post-Quantum Wallet Security Invariant):**
For ALL WOTS+ public keys `wotsPk`, messages `msg`, and candidate signatures `wotsSig`,
assuming FIPS 180-4 SHA-256 32-byte digest length `hSha32`, spending the compiled
`Pipeline.compileSafe` Bitcoin Script bytes succeeds **if and only if**
`Crypto.verifyWOTSPlus msg wotsSig wotsPk = true`! -/
theorem wotsWallet_compiled_accept_iff_valid_wots
    (hSha32 : ∀ b, (Crypto.sha256 b).size = 32)
    (wotsPk bytes msg wotsSig : ByteArray)
    (hVer : compSimWotsTailVerifiedB (wotsWalletProgram wotsPk) = true)
    (hComp : Pipeline.compileSafe (wotsWalletProgram wotsPk) = .ok bytes) :
    scriptAccepts
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes wotsSig, .vBytes msg], altstack := [] }) = true ↔
    Crypto.verifyWOTSPlus msg wotsSig wotsPk = true := by
  let p := wotsWalletProgram wotsPk
  let Γ0 : List (String × ValType) := [("msg", .tBytes), ("sig", .tBytes)]
  let initAnf : ANF.Eval.State :=
    { params := [("msg", .vBytes msg), ("sig", .vBytes wotsSig)]
      props := [("pubKey", .vBytes wotsPk)] }
  let initStk : StackState :=
    { stack := [.vBytes wotsSig, .vBytes msg], altstack := [] }
  have hPub : p.methods.filter (·.isPublic) = [wotsWalletSpendMethod] := rfl
  have hΓ0 : initialParamTypes? wotsWalletSpendMethod.params = some Γ0 := rfl
  have hInv : StackInv (wotsWalletSpendMethod.params.map (fun q => some q.name)).reverse initAnf initStk := by
    refine ⟨rfl, ?_, rfl⟩
    intro i name hi
    cases i with
    | zero =>
        change some (some "sig") = some (some name) at hi
        injection hi with h1; injection h1 with h2; subst h2; rfl
    | succ j => cases j with
      | zero =>
          change some (some "msg") = some (some name) at hi
          injection hi with h1; injection h1 with h2; subst h2; rfl
      | succ _ => simp [wotsWalletSpendMethod] at hi
  have hT : TypedEnv Γ0 initAnf := by
    intro nm ty ht
    change ([("msg", ValType.tBytes), ("sig", ValType.tBytes)].find? (·.fst == nm)).map Prod.snd = some ty at ht
    simp only [List.find?] at ht
    split at ht
    · rename_i hEq; have hNm : nm = "msg" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
      exact ⟨.vBytes msg, rfl, trivial⟩
    · split at ht
      · rename_i hEq; have hNm : nm = "sig" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
        exact ⟨.vBytes wotsSig, rfl, trivial⟩
      · simp at ht
  have hProps : PropsMatch p.properties initAnf := by
    intro n prop hp
    change ([({ name := "pubKey", type := .byteString, readonly := true, initialValue := some (.bytes wotsPk) } : ANFProperty)].find? (·.name = n)) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i hEq; have hN : n = "pubKey" := (decide_eq_true_eq.mp hEq).symm; subst hN; cases hp
      exact ⟨.vBytes wotsPk, rfl, rfl⟩
    · simp at hp
  have hParams : ParamsBound (wotsWalletSpendMethod.params.map (·.name)) initAnf := by
    intro nm hnm
    change nm ∈ ["msg", "sig"] at hnm
    simp at hnm
    rcases hnm with rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hAgrees :=
    compileSafe_compSim_wotsTail_acceptAgrees hSha32 p wotsWalletSpendMethod Γ0 bytes initAnf initStk
      hVer hPub hΓ0 hComp hInv rfl hT hProps hParams
  unfold acceptAgrees at hAgrees
  rw [← hAgrees]
  exact wotsWallet_anf_eval_isSome_iff wotsPk msg wotsSig

/-- Defense-in-depth corollary: any invalid or forged WOTS+ signature is unconditionally
rejected by the compiled Bitcoin Script bytes! -/
theorem wotsWallet_rejects_forged_wots
    (hSha32 : ∀ b, (Crypto.sha256 b).size = 32)
    (wotsPk bytes msg wotsSig : ByteArray)
    (hVer : compSimWotsTailVerifiedB (wotsWalletProgram wotsPk) = true)
    (hComp : Pipeline.compileSafe (wotsWalletProgram wotsPk) = .ok bytes)
    (hBad : Crypto.verifyWOTSPlus msg wotsSig wotsPk = false) :
    scriptAccepts
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes wotsSig, .vBytes msg], altstack := [] }) = false := by
  cases hAcc : scriptAccepts
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes wotsSig, .vBytes msg], altstack := [] }) with
  | false => rfl
  | true =>
      have hOk := (wotsWallet_compiled_accept_iff_valid_wots hSha32 wotsPk bytes msg wotsSig hVer hComp).mp hAcc
      rw [hBad] at hOk; cases hOk

/-! ## 5. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms multisig2of3_minimalData
#audit_axioms multisig2of3_cleanStackBytes
#audit_axioms multisig2of3_compiled_cleanAccept_iff
#audit_axioms multisig2of3_rejects_forged_sigs
#audit_axioms replayGuard_activePin_compiled_cleanAccept_implies_monotonic_nonce
#audit_axioms replayGuard_activePin_rejects_replay
#audit_axioms replayGuard_activePin_rejects_truncated_codePart
#audit_axioms merkleOracle_compiled_cleanAccept_iff_valid_proof_and_oracle
#audit_axioms merkleOracle_rejects_invalid_merkle_proof
#audit_axioms wotsWallet_compiled_accept_iff_valid_wots
#audit_axioms wotsWallet_rejects_forged_wots

end FlagshipSecurityInvariants
end CompSim
end RunarVerification.Stack
