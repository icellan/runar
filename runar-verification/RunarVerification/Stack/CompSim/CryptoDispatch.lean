import RunarVerification.Stack.CompSim.BabyBearProof
import RunarVerification.Stack.CompSim.WotsProof
import RunarVerification.Stack.CompSim.Blake3Proof
import RunarVerification.Stack.CompSim.Sha256Proof
import RunarVerification.Stack.CompSim.EcProof
import RunarVerification.Stack.CompSim.NistEcProof
import RunarVerification.Stack.CompSim.SlhDsaTopProof

/-!
# Compositional Simulation — Unified Crypto Builtin Dispatch (`CryptoDispatch`)

Single extensible registry mapping pure/R-checked crypto builtins to their:
* argument & return `ValType` signature (`cryptoBuiltinSig`),
* emitted `StackOp` body (`cryptoBuiltinBody`),
* `noFlatIfTokens` preservation,
* `isStatefulBuiltinOverride = false`,
* `Lower.lowerValueP` lowering equation (`lowerValueP_call_crypto`),
* unified `ANF.Eval.callBuiltin?` ↔ `Stack.Eval.runOps` simulation theorem
  (`runOps_cryptoBuiltinBody_sim`).

Wired once into `MethodExt` (stateless) and `StatefulCrypto` / `StatefulBody`
(stateful), so new crypto tracks only add an arm here without touching the
method or stateful-body proofs.

Currently covers:
* Wave 4b: all 12 BabyBear field & ext4 builtins (`BabyBearProof`),
* Wave 4c: legacy WOTS+ verifier `verifyWOTS` (`WotsProof`),
* Wave 4d: `sha256Compress`, `sha256Finalize` (`Sha256Proof`) and
  `blake3Compress`, `blake3Hash` (`Blake3Proof`),
* Wave 4e-1: all 10 secp256k1 EC builtins (`EcProof`),
* Wave 4e-2: all 14 NIST P-256 & P-384 EC & ECDSA builtins (`NistEcProof`),
* Wave 4e-3: all 6 FIPS 205 SHA-2 SLH-DSA builtins (`SlhDsaProof` + `SlhDsaTopProof`).

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace CryptoDispatch

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.Stack.Lower (StackMap)

/-! ## `noFlatIfTokens` for BLAKE3 bodies -/

private theorem noFlatIfTokens_b3Roll (d : Nat) : noFlatIfTokens (Blake3.b3Roll d) = true := by
  unfold Blake3.b3Roll
  split <;> simp [Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3Pick (d : Nat) : noFlatIfTokens (Blake3.b3Pick d) = true := by
  unfold Blake3.b3Pick
  split <;> simp [Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3ReverseBytes4 : noFlatIfTokens Blake3.b3ReverseBytes4 = true := by
  simp [Blake3.b3ReverseBytes4, Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3Le2Num : noFlatIfTokens Blake3.b3Le2Num = true := by
  simp [Blake3.b3Le2Num, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3Num2Le : noFlatIfTokens Blake3.b3Num2Le = true := by
  simp [Blake3.b3Num2Le, Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3Add32 : noFlatIfTokens Blake3.b3Add32 = true := by
  simp [Blake3.b3Add32, noFlatIfTokens_append, noFlatIfTokens_b3Le2Num, noFlatIfTokens_b3Num2Le,
    Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3AddNAux : ∀ n, noFlatIfTokens (Blake3.b3AddNAux n) = true
  | 0 => by simp [Blake3.b3AddNAux, noFlatIfTokens]
  | n + 1 => by
      simp [Blake3.b3AddNAux, noFlatIfTokens_append, noFlatIfTokens_b3Le2Num,
        noFlatIfTokens_b3AddNAux n, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3AddN (n : Nat) : noFlatIfTokens (Blake3.b3AddN n) = true := by
  unfold Blake3.b3AddN
  split
  · simp [noFlatIfTokens]
  · simp [noFlatIfTokens_append, noFlatIfTokens_b3Le2Num, noFlatIfTokens_b3AddNAux,
      noFlatIfTokens_b3Num2Le, noFlatIfTokens]

private theorem noFlatIfTokens_b3RotrBE (n : Nat) : noFlatIfTokens (Blake3.b3RotrBE n) = true := by
  simp [Blake3.b3RotrBE, Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3Rotr16LE : noFlatIfTokens Blake3.b3Rotr16LE = true := by
  simp [Blake3.b3Rotr16LE, Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3Rotr8LE : noFlatIfTokens Blake3.b3Rotr8LE = true := by
  simp [Blake3.b3Rotr8LE, Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3RotrLEGeneral (n : Nat) :
    noFlatIfTokens (Blake3.b3RotrLEGeneral n) = true := by
  simp [Blake3.b3RotrLEGeneral, noFlatIfTokens_append, noFlatIfTokens_b3ReverseBytes4,
    noFlatIfTokens_b3RotrBE, noFlatIfTokens]

private theorem noFlatIfTokens_b3EmitHalfG (rotD rotB : Nat) :
    noFlatIfTokens (Blake3.b3EmitHalfG rotD rotB) = true := by
  unfold Blake3.b3EmitHalfG
  have hRot : noFlatIfTokens (if rotD = 16 then Blake3.b3Rotr16LE
      else if rotD = 8 then Blake3.b3Rotr8LE else Blake3.b3RotrLEGeneral rotD) = true := by
    split
    · exact noFlatIfTokens_b3Rotr16LE
    · split
      · exact noFlatIfTokens_b3Rotr8LE
      · exact noFlatIfTokens_b3RotrLEGeneral rotD
  simp [noFlatIfTokens_append, noFlatIfTokens_b3Pick, noFlatIfTokens_b3Roll,
    noFlatIfTokens_b3AddN, noFlatIfTokens_b3Add32, noFlatIfTokens_b3RotrLEGeneral,
    hRot, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3EmitG : noFlatIfTokens Blake3.b3EmitG = true := by
  simp [Blake3.b3EmitG, noFlatIfTokens_append, noFlatIfTokens_b3Pick, noFlatIfTokens_b3Roll,
    noFlatIfTokens_b3EmitHalfG, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3EmitGCall (t : Blake3.StateTracker) (ai bi ci di mx my : Nat) :
    noFlatIfTokens (Blake3.b3EmitGCall t ai bi ci di mx my).1 = true := by
  simp [Blake3.b3EmitGCall, noFlatIfTokens_append, noFlatIfTokens_b3Roll, noFlatIfTokens_b3Pick,
    noFlatIfTokens_b3EmitG, noFlatIfTokens]

private theorem noFlatIfTokens_b3EmitRound (t : Blake3.StateTracker) (s : Array Nat) :
    noFlatIfTokens (Blake3.b3EmitRound t s).1 = true := by
  simp [Blake3.b3EmitRound, noFlatIfTokens_append, noFlatIfTokens_b3EmitGCall, noFlatIfTokens]

private theorem noFlatIfTokens_b3EmitAllRoundsAux (sched : Array (Array Nat)) :
    ∀ r n t ops, noFlatIfTokens ops = true →
      noFlatIfTokens (Blake3.b3EmitAllRoundsAux sched r n t ops).1 = true
  | _, 0, _, _, hOps => by simpa [Blake3.b3EmitAllRoundsAux] using hOps
  | r, n + 1, t, ops, hOps => by
      simp only [Blake3.b3EmitAllRoundsAux]
      exact noFlatIfTokens_b3EmitAllRoundsAux sched (r + 1) n _ _
        (by rw [noFlatIfTokens_append, hOps, noFlatIfTokens_b3EmitRound]; rfl)

private theorem noFlatIfTokens_b3CanonicalReorderAux :
    ∀ i n t ops, noFlatIfTokens ops = true →
      noFlatIfTokens (Blake3.b3CanonicalReorderAux i n t ops).1 = true
  | _, 0, _, _, hOps => by simpa [Blake3.b3CanonicalReorderAux] using hOps
  | i, n + 1, t, ops, hOps => by
      simp only [Blake3.b3CanonicalReorderAux]
      exact noFlatIfTokens_b3CanonicalReorderAux (i + 1) n _ _
        (by rw [noFlatIfTokens_append, hOps]
            simp [Blake3.b3CanonicalReorderStep, noFlatIfTokens_append, noFlatIfTokens_b3Roll,
              Blake3.b3Opc, noFlatIfTokens])

private theorem noFlatIfTokens_b3BeWordsToLEAux1 : ∀ n, noFlatIfTokens (Blake3.b3BeWordsToLEAux1 n) = true
  | 0 => by simp [Blake3.b3BeWordsToLEAux1, noFlatIfTokens]
  | n + 1 => by
      simp [Blake3.b3BeWordsToLEAux1, noFlatIfTokens_append, noFlatIfTokens_b3ReverseBytes4,
        noFlatIfTokens_b3BeWordsToLEAux1 n, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3BeWordsToLEAux2 : ∀ n, noFlatIfTokens (Blake3.b3BeWordsToLEAux2 n) = true
  | 0 => by simp [Blake3.b3BeWordsToLEAux2, noFlatIfTokens]
  | n + 1 => by
      simp [Blake3.b3BeWordsToLEAux2, noFlatIfTokens_append, noFlatIfTokens_b3BeWordsToLEAux2 n,
        Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3Split4N : ∀ n, noFlatIfTokens (Blake3.b3Split4N n) = true
  | 0 => by simp [Blake3.b3Split4N, noFlatIfTokens]
  | n + 1 => by
      simp [Blake3.b3Split4N, noFlatIfTokens_append, noFlatIfTokens_b3Split4N n,
        Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3FromAltN : ∀ n, noFlatIfTokens (Blake3.b3FromAltN n) = true
  | 0 => by simp [Blake3.b3FromAltN, noFlatIfTokens]
  | n + 1 => by
      simp [Blake3.b3FromAltN, noFlatIfTokens_append, noFlatIfTokens_b3FromAltN n,
        Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3XorPairsAux : ∀ i n, noFlatIfTokens (Blake3.b3XorPairsAux i n) = true
  | _, 0 => by simp [Blake3.b3XorPairsAux, noFlatIfTokens]
  | i, n + 1 => by
      simp [Blake3.b3XorPairsAux, noFlatIfTokens_append, noFlatIfTokens_b3Roll,
        noFlatIfTokens_b3XorPairsAux (i + 1) n, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3PackOutputAux : ∀ n, noFlatIfTokens (Blake3.b3PackOutputAux n) = true
  | 0 => by simp [Blake3.b3PackOutputAux, noFlatIfTokens]
  | n + 1 => by
      simp [Blake3.b3PackOutputAux, noFlatIfTokens_append, noFlatIfTokens_b3ReverseBytes4,
        noFlatIfTokens_b3PackOutputAux n, Blake3.b3Opc, noFlatIfTokens]

private theorem noFlatIfTokens_b3DropMessageWords : ∀ n, noFlatIfTokens (Blake3.b3DropMessageWords n) = true
  | 0 => by simp [Blake3.b3DropMessageWords, noFlatIfTokens]
  | n + 1 => by
      simp [Blake3.b3DropMessageWords, noFlatIfTokens_append, noFlatIfTokens_b3DropMessageWords n,
        noFlatIfTokens]

private theorem noFlatIfTokens_b3CompressOpsGen (fromAlt guardOp : Bool) :
    noFlatIfTokens (Blake3.b3CompressOpsGen fromAlt guardOp) = true := by
  unfold Blake3.b3CompressOpsGen Blake3.b3EmitAllRounds
    Blake3.b3CanonicalReorder Blake3.b3XorPairs Blake3.b3PackOutput Blake3.b3IVPushes
  dsimp only
  have hAllR : noFlatIfTokens (Blake3.b3EmitAllRoundsAux Blake3.b3ComputeMsgSchedule 0 7 Blake3.b3InitTracker []).1 = true :=
    noFlatIfTokens_b3EmitAllRoundsAux _ 0 7 _ [] (by simp [noFlatIfTokens])
  have hReord : ∀ t, noFlatIfTokens (Blake3.b3CanonicalReorderAux 0 16 t []).1 = true :=
    fun t => noFlatIfTokens_b3CanonicalReorderAux 0 16 t [] (by simp [noFlatIfTokens])
  cases fromAlt <;> cases guardOp <;>
    simp [noFlatIfTokens_append, noFlatIfTokens_b3Split4N, noFlatIfTokens_b3Roll,
      Blake3.b3BeWordsToLE, noFlatIfTokens_b3BeWordsToLEAux1, noFlatIfTokens_b3BeWordsToLEAux2,
      hAllR, hReord, noFlatIfTokens_b3FromAltN,
      noFlatIfTokens_b3XorPairsAux, noFlatIfTokens_b3PackOutputAux,
      noFlatIfTokens_b3DropMessageWords, noFlatIfTokens_b3ReverseBytes4,
      Blake3.b3PushU32LE, Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

theorem noFlatIfTokens_b3CompressOps : noFlatIfTokens Blake3.b3CompressOps = true :=
  noFlatIfTokens_b3CompressOpsGen false true

theorem noFlatIfTokens_b3HashOps : noFlatIfTokens Blake3.b3HashOps = true := by
  unfold Blake3.b3HashOps Blake3.b3CompressOpsHash
  simp [noFlatIfTokens_append, noFlatIfTokens_b3CompressOpsGen,
    Blake3.b3PushI, Blake3.b3Opc, noFlatIfTokens]

/-! ## Lowering & override helpers for Wave 4d builtins -/

private theorem lowerValueP_call_sha256Compress (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : StackMap) (bn state block : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call "sha256Compress" [state, block]) rawSlots insideBranch arrayElems =
      let (argOps, sm2) := Lower.lowerArgsLive idx lu outerProt [state, block] sm [state, block]
      (argOps ++ Lower.shaEmitCompress, (sm2.popN 2).push bn, lb) := by
  have hExt : ("sha256Compress" : String).startsWith "extract" = false := by decide +kernel
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [hExt, String.reduceEq, decide_false, Bool.or_false, Bool.false_eq_true, ↓reduceIte]
  simp only [Lower.lowerSha256CompressOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]

private theorem lowerValueP_call_sha256Finalize (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : StackMap) (bn state rem bits : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call "sha256Finalize" [state, rem, bits]) rawSlots insideBranch arrayElems =
      let (argOps, sm3) := Lower.lowerArgsLive idx lu outerProt [state, rem, bits] sm [state, rem, bits]
      (argOps ++ Lower.shaEmitFinalize, (sm3.popN 3).push bn, lb) := by
  have hExt : ("sha256Finalize" : String).startsWith "extract" = false := by decide +kernel
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [hExt, String.reduceEq, decide_false, Bool.or_false, Bool.false_eq_true, ↓reduceIte]
  simp only [Lower.lowerSha256FinalizeOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]

private theorem lowerValueP_call_blake3Compress (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : StackMap) (bn cv block : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call "blake3Compress" [cv, block]) rawSlots insideBranch arrayElems =
      let (argOps, sm2) := Lower.lowerArgsLive idx lu outerProt [cv, block] sm [cv, block]
      (argOps ++ Blake3.b3CompressOps, (sm2.popN 2).push bn, lb) := by
  have hExt : ("blake3Compress" : String).startsWith "extract" = false := by decide +kernel
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [hExt, String.reduceEq, decide_false, Bool.or_false, Bool.false_eq_true, ↓reduceIte]
  simp only [Lower.lowerBlake3CompressOpsLive, Lower.lowerArgsLive, List.append_nil, List.append_assoc]

private theorem lowerValueP_call_blake3Hash (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : StackMap) (bn msg : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call "blake3Hash" [msg]) rawSlots insideBranch arrayElems =
      let (argOps, sm1) := Lower.lowerArgsLive idx lu outerProt [msg] sm [msg]
      (argOps ++ Blake3.b3HashOps, (sm1.popN 1).push bn, lb) := by
  have hExt : ("blake3Hash" : String).startsWith "extract" = false := by decide +kernel
  unfold Lower.lowerValueP Lower.isExtractor
  simp only [hExt, String.reduceEq, decide_false, Bool.or_false, Bool.false_eq_true, ↓reduceIte]
  have hLoad : Lower.loadRefOperand sm msg [msg] idx lu outerProt =
      Lower.loadRefLive sm msg idx lu outerProt := by
    unfold Lower.loadRefOperand Lower.loadRefLive
    rw [Lower.operandConsume_eq_of_unique lu outerProt msg [msg] idx (by simp)]
  simp only [Lower.lowerBlake3HashOpsLive, Lower.lowerArgsLive, hLoad, List.append_nil]

/-! ## Wave 4e-1: secp256k1 EC builtin dispatch helpers -/

private def ecBuiltinSig : String → Option (List ValType × ValType)
  | "ecAdd"              => some ([.tBytes, .tBytes], .tBytes)
  | "ecMul"              => some ([.tBytes, .tInt], .tBytes)
  | "ecMulGen"           => some ([.tInt], .tBytes)
  | "ecNegate"           => some ([.tBytes], .tBytes)
  | "ecOnCurve"          => some ([.tBytes], .tBool)
  | "ecModReduce"        => some ([.tInt, .tInt], .tInt)
  | "ecEncodeCompressed" => some ([.tBytes], .tBytes)
  | "ecMakePoint"        => some ([.tInt, .tInt], .tBytes)
  | "ecPointX"           => some ([.tBytes], .tInt)
  | "ecPointY"           => some ([.tBytes], .tInt)
  | _                    => none

private def ecBuiltinBody : String → List StackOp
  | "ecAdd"              => Ec.emitEcAdd
  | "ecMul"              => Ec.emitEcMul
  | "ecMulGen"           => Ec.emitEcMulGen
  | "ecNegate"           => Ec.emitEcNegate
  | "ecOnCurve"          => Ec.emitEcOnCurve
  | "ecModReduce"        => Ec.emitEcModReduce
  | "ecEncodeCompressed" => Ec.emitEcEncodeCompressed
  | "ecMakePoint"        => Ec.emitEcMakePoint
  | "ecPointX"           => Ec.emitEcPointX
  | "ecPointY"           => Ec.emitEcPointY
  | _                    => []

private theorem noFlatIfTokens_ecBuiltinBody {func : String} {argTys : List ValType} {retTy : ValType}
    (h : ecBuiltinSig func = some (argTys, retTy)) :
    noFlatIfTokens (ecBuiltinBody func) = true := by
  unfold ecBuiltinSig at h
  split at h <;> try cases h
  · exact EcProof.noFlatIfTokens_emitEcAdd
  · exact EcProof.noFlatIfTokens_emitEcMul
  · exact EcProof.noFlatIfTokens_emitEcMulGen
  · exact EcProof.noFlatIfTokens_emitEcNegate
  · exact EcProof.noFlatIfTokens_emitEcOnCurve
  · exact EcProof.noFlatIfTokens_emitEcModReduce
  · exact EcProof.noFlatIfTokens_emitEcEncodeCompressed
  · exact EcProof.noFlatIfTokens_emitEcMakePoint
  · exact EcProof.noFlatIfTokens_emitEcPointX
  · exact EcProof.noFlatIfTokens_emitEcPointY

private theorem isStatefulBuiltinOverride_false_ec {func : String} {argTys : List ValType} {retTy : ValType}
    (h : ecBuiltinSig func = some (argTys, retTy)) :
    ANF.Eval.isStatefulBuiltinOverride func = false := by
  unfold ecBuiltinSig at h
  split at h <;> try cases h
  all_goals decide +kernel

private theorem isExtractor_false_ec {func : String} {argTys : List ValType} {retTy : ValType}
    (h : ecBuiltinSig func = some (argTys, retTy)) :
    Lower.isExtractor func = false := by
  unfold ecBuiltinSig at h
  split at h <;> try cases h
  all_goals decide +kernel

private theorem lowerValueP_call_ec (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : StackMap) (bn func : String)
    (args : List String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    {argTys : List ValType} {retTy : ValType}
    (h : ecBuiltinSig func = some (argTys, retTy)) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call func args) rawSlots insideBranch arrayElems =
      let (argOps, sm1) := Lower.lowerArgsLive idx lu outerProt args sm args
      (argOps ++ ecBuiltinBody func, (sm1.popN args.length).push bn, lb) := by
  have hExt := isExtractor_false_ec h
  unfold ecBuiltinSig at h
  split at h <;> try cases h
  all_goals
    unfold Lower.lowerValueP Lower.lowerEcBuiltinOpsLive ecBuiltinBody
    simp only [hExt, String.reduceEq, decide_false, decide_true,
      Bool.or_false, Bool.or_true, Bool.false_eq_true, ↓reduceIte]

private theorem runOps_ecBuiltinBody_sim {func : String} {argTys : List ValType} {retTy : ValType}
    {argVals rest : List Value} {s0 : StackState}
    (hSig : ecBuiltinSig func = some (argTys, retTy))
    (hLen : argVals.length = argTys.length)
    (hTys : ∀ i (hi : i < argVals.length), valMatchesType argVals[i] argTys[i]!)
    (hStk : s0.stack = argVals.reverse ++ rest) :
    (∃ vRes, ANF.Eval.callBuiltin? func argVals = .ok (some vRes) ∧
             runOps (ecBuiltinBody func) s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes retTy) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func argVals = .error e1 ∧
              runOps (ecBuiltinBody func) s0 = .error e2) := by
  unfold ecBuiltinSig at hSig
  split at hSig <;> try cases hSig
  · rcases argVals with _ | ⟨paV, _ | ⟨pbV, _ | _⟩⟩ <;> try (simp at hLen)
    have hA := hTys 0 (by simp); have hB := hTys 1 (by simp)
    cases paV <;> try (simp [valMatchesType] at hA)
    cases pbV <;> try (simp [valMatchesType] at hB)
    exact EcProof.runOps_emitEcAdd_sim s0 _ _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | ⟨kV, _ | _⟩⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp); have hK := hTys 1 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    cases kV <;> try (simp [valMatchesType] at hK)
    exact EcProof.runOps_emitEcMul_sim s0 _ _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨kV, _ | _⟩ <;> try (simp at hLen)
    have hK := hTys 0 (by simp)
    cases kV <;> try (simp [valMatchesType] at hK)
    exact EcProof.runOps_emitEcMulGen_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact EcProof.runOps_emitEcNegate_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact EcProof.runOps_emitEcOnCurve_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨aV, _ | ⟨mV, _ | _⟩⟩ <;> try (simp at hLen)
    have hA := hTys 0 (by simp); have hM := hTys 1 (by simp)
    cases aV <;> try (simp [valMatchesType] at hA)
    cases mV <;> try (simp [valMatchesType] at hM)
    exact EcProof.runOps_emitEcModReduce_sim s0 _ _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact EcProof.runOps_emitEcEncodeCompressed_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨xV, _ | ⟨yV, _ | _⟩⟩ <;> try (simp at hLen)
    have hX := hTys 0 (by simp); have hY := hTys 1 (by simp)
    cases xV <;> try (simp [valMatchesType] at hX)
    cases yV <;> try (simp [valMatchesType] at hY)
    exact EcProof.runOps_emitEcMakePoint_sim s0 _ _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact EcProof.runOps_emitEcPointX_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact EcProof.runOps_emitEcPointY_sim s0 _ rest (by simpa using hStk)

/-! ## Wave 4e-2: NIST P-256 & P-384 EC & ECDSA builtin dispatch helpers -/

private def nistEcBuiltinSig : String → Option (List ValType × ValType)
  | "p256Add"              => some ([.tBytes, .tBytes], .tBytes)
  | "p256Mul"              => some ([.tBytes, .tInt], .tBytes)
  | "p256MulGen"           => some ([.tInt], .tBytes)
  | "p256Negate"           => some ([.tBytes], .tBytes)
  | "p256OnCurve"          => some ([.tBytes], .tBool)
  | "p256EncodeCompressed" => some ([.tBytes], .tBytes)
  | "verifyECDSA_P256"     => some ([.tBytes, .tBytes, .tBytes], .tBool)
  | "p384Add"              => some ([.tBytes, .tBytes], .tBytes)
  | "p384Mul"              => some ([.tBytes, .tInt], .tBytes)
  | "p384MulGen"           => some ([.tInt], .tBytes)
  | "p384Negate"           => some ([.tBytes], .tBytes)
  | "p384OnCurve"          => some ([.tBytes], .tBool)
  | "p384EncodeCompressed" => some ([.tBytes], .tBytes)
  | "verifyECDSA_P384"     => some ([.tBytes, .tBytes, .tBytes], .tBool)
  | _                      => none

private def nistEcBuiltinBody : String → List StackOp
  | "p256Add"              => P256P384.emitP256Add
  | "p256Mul"              => P256P384.emitP256Mul
  | "p256MulGen"           => P256P384.emitP256MulGen
  | "p256Negate"           => P256P384.emitP256Negate
  | "p256OnCurve"          => P256P384.emitP256OnCurve
  | "p256EncodeCompressed" => P256P384.emitP256EncodeCompressed
  | "verifyECDSA_P256"     => P256P384.emitVerifyECDSA_P256
  | "p384Add"              => P256P384.emitP384Add
  | "p384Mul"              => P256P384.emitP384Mul
  | "p384MulGen"           => P256P384.emitP384MulGen
  | "p384Negate"           => P256P384.emitP384Negate
  | "p384OnCurve"          => P256P384.emitP384OnCurve
  | "p384EncodeCompressed" => P256P384.emitP384EncodeCompressed
  | "verifyECDSA_P384"     => P256P384.emitVerifyECDSA_P384
  | _                      => []

private theorem noFlatIfTokens_nistEcBuiltinBody {func : String} {argTys : List ValType} {retTy : ValType}
    (h : nistEcBuiltinSig func = some (argTys, retTy)) :
    noFlatIfTokens (nistEcBuiltinBody func) = true := by
  unfold nistEcBuiltinSig at h
  split at h <;> try cases h
  · exact NistEcProof.noFlatIfTokens_emitP256Add
  · exact NistEcProof.noFlatIfTokens_emitP256Mul
  · exact NistEcProof.noFlatIfTokens_emitP256MulGen
  · exact NistEcProof.noFlatIfTokens_emitP256Negate
  · exact NistEcProof.noFlatIfTokens_emitP256OnCurve
  · exact NistEcProof.noFlatIfTokens_emitP256EncodeCompressed
  · exact NistEcProof.noFlatIfTokens_emitVerifyECDSA_P256
  · exact NistEcProof.noFlatIfTokens_emitP384Add
  · exact NistEcProof.noFlatIfTokens_emitP384Mul
  · exact NistEcProof.noFlatIfTokens_emitP384MulGen
  · exact NistEcProof.noFlatIfTokens_emitP384Negate
  · exact NistEcProof.noFlatIfTokens_emitP384OnCurve
  · exact NistEcProof.noFlatIfTokens_emitP384EncodeCompressed
  · exact NistEcProof.noFlatIfTokens_emitVerifyECDSA_P384

private theorem isStatefulBuiltinOverride_false_nistEc {func : String} {argTys : List ValType} {retTy : ValType}
    (h : nistEcBuiltinSig func = some (argTys, retTy)) :
    ANF.Eval.isStatefulBuiltinOverride func = false := by
  unfold nistEcBuiltinSig at h
  split at h <;> try cases h
  all_goals decide +kernel

private theorem isExtractor_false_nistEc {func : String} {argTys : List ValType} {retTy : ValType}
    (h : nistEcBuiltinSig func = some (argTys, retTy)) :
    Lower.isExtractor func = false := by
  unfold nistEcBuiltinSig at h
  split at h <;> try cases h
  all_goals decide +kernel

private theorem lowerValueP_call_nistEc (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : StackMap) (bn func : String)
    (args : List String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    {argTys : List ValType} {retTy : ValType}
    (h : nistEcBuiltinSig func = some (argTys, retTy)) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call func args) rawSlots insideBranch arrayElems =
      let (argOps, sm1) := Lower.lowerArgsLive idx lu outerProt args sm args
      (argOps ++ nistEcBuiltinBody func, (sm1.popN args.length).push bn, lb) := by
  have hExt := isExtractor_false_nistEc h
  unfold nistEcBuiltinSig at h
  split at h <;> try cases h
  all_goals
    unfold Lower.lowerValueP Lower.lowerP256P384BuiltinOpsLive nistEcBuiltinBody
    simp only [hExt, String.reduceEq, decide_false, decide_true,
      Bool.or_false, Bool.or_true, Bool.false_eq_true, ↓reduceIte]

private theorem runOps_nistEcBuiltinBody_sim {func : String} {argTys : List ValType} {retTy : ValType}
    {argVals rest : List Value} {s0 : StackState}
    (hSig : nistEcBuiltinSig func = some (argTys, retTy))
    (hLen : argVals.length = argTys.length)
    (hTys : ∀ i (hi : i < argVals.length), valMatchesType argVals[i] argTys[i]!)
    (hStk : s0.stack = argVals.reverse ++ rest) :
    (∃ vRes, ANF.Eval.callBuiltin? func argVals = .ok (some vRes) ∧
             runOps (nistEcBuiltinBody func) s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes retTy) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func argVals = .error e1 ∧
              runOps (nistEcBuiltinBody func) s0 = .error e2) := by
  unfold nistEcBuiltinSig at hSig
  split at hSig <;> try cases hSig
  · rcases argVals with _ | ⟨paV, _ | ⟨pbV, _ | _⟩⟩ <;> try (simp at hLen)
    have hA := hTys 0 (by simp); have hB := hTys 1 (by simp)
    cases paV <;> try (simp [valMatchesType] at hA)
    cases pbV <;> try (simp [valMatchesType] at hB)
    exact NistEcProof.runOps_emitP256Add_sim s0 _ _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | ⟨kV, _ | _⟩⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp); have hK := hTys 1 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    cases kV <;> try (simp [valMatchesType] at hK)
    exact NistEcProof.runOps_emitP256Mul_sim s0 _ _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨kV, _ | _⟩ <;> try (simp at hLen)
    have hK := hTys 0 (by simp)
    cases kV <;> try (simp [valMatchesType] at hK)
    exact NistEcProof.runOps_emitP256MulGen_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact NistEcProof.runOps_emitP256Negate_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact NistEcProof.runOps_emitP256OnCurve_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact NistEcProof.runOps_emitP256EncodeCompressed_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨msgV, _ | ⟨sigV, _ | ⟨pkV, _ | _⟩⟩⟩ <;> try (simp at hLen)
    have hM := hTys 0 (by simp); have hS := hTys 1 (by simp); have hPk := hTys 2 (by simp)
    cases msgV <;> try (simp [valMatchesType] at hM)
    cases sigV <;> try (simp [valMatchesType] at hS)
    cases pkV <;> try (simp [valMatchesType] at hPk)
    exact NistEcProof.runOps_emitVerifyECDSA_P256_sim s0 _ _ _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨paV, _ | ⟨pbV, _ | _⟩⟩ <;> try (simp at hLen)
    have hA := hTys 0 (by simp); have hB := hTys 1 (by simp)
    cases paV <;> try (simp [valMatchesType] at hA)
    cases pbV <;> try (simp [valMatchesType] at hB)
    exact NistEcProof.runOps_emitP384Add_sim s0 _ _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | ⟨kV, _ | _⟩⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp); have hK := hTys 1 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    cases kV <;> try (simp [valMatchesType] at hK)
    exact NistEcProof.runOps_emitP384Mul_sim s0 _ _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨kV, _ | _⟩ <;> try (simp at hLen)
    have hK := hTys 0 (by simp)
    cases kV <;> try (simp [valMatchesType] at hK)
    exact NistEcProof.runOps_emitP384MulGen_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact NistEcProof.runOps_emitP384Negate_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact NistEcProof.runOps_emitP384OnCurve_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨ptV, _ | _⟩ <;> try (simp at hLen)
    have hP := hTys 0 (by simp)
    cases ptV <;> try (simp [valMatchesType] at hP)
    exact NistEcProof.runOps_emitP384EncodeCompressed_sim s0 _ rest (by simpa using hStk)
  · rcases argVals with _ | ⟨msgV, _ | ⟨sigV, _ | ⟨pkV, _ | _⟩⟩⟩ <;> try (simp at hLen)
    have hM := hTys 0 (by simp); have hS := hTys 1 (by simp); have hPk := hTys 2 (by simp)
    cases msgV <;> try (simp [valMatchesType] at hM)
    cases sigV <;> try (simp [valMatchesType] at hS)
    cases pkV <;> try (simp [valMatchesType] at hPk)
    exact NistEcProof.runOps_emitVerifyECDSA_P384_sim s0 _ _ _ rest (by simpa using hStk)

/-! ## Unified Registry -/

/-- Argument types and return type for each registered crypto builtin. -/
def cryptoBuiltinSig (func : String) : Option (List ValType × ValType) :=
  if func == "verifyWOTS" then
    some ([.tBytes, .tBytes, .tBytes], .tBool)
  else if func == "sha256Compress" then
    some ([.tBytes, .tBytes], .tBytes)
  else if func == "sha256Finalize" then
    some ([.tBytes, .tBytes, .tInt], .tBytes)
  else if func == "blake3Compress" then
    some ([.tBytes, .tBytes], .tBytes)
  else if func == "blake3Hash" then
    some ([.tBytes], .tBytes)
  else
    match ecBuiltinSig func with
    | some sig => some sig
    | none =>
      match nistEcBuiltinSig func with
      | some sig => some sig
      | none =>
        match SlhDsaTopProof.slhDsaBuiltinSig func with
        | some sig => some sig
        | none =>
          match BabyBearProof.babyBearArity func with
          | some k => some (List.replicate k .tInt, .tInt)
          | none   => none

/-- Stack-IR body emitted after loading arguments via `Lower.lowerArgsLive`. -/
def cryptoBuiltinBody (func : String) : List StackOp :=
  if func == "verifyWOTS" then
    Stack.Wots.wotsBodyOps
  else if func == "sha256Compress" then
    Lower.shaEmitCompress
  else if func == "sha256Finalize" then
    Lower.shaEmitFinalize
  else if func == "blake3Compress" then
    Blake3.b3CompressOps
  else if func == "blake3Hash" then
    Blake3.b3HashOps
  else
    match ecBuiltinSig func with
    | some _ => ecBuiltinBody func
    | none =>
      match nistEcBuiltinSig func with
      | some _ => nistEcBuiltinBody func
      | none =>
        match SlhDsaTopProof.slhDsaBuiltinSig func with
        | some _ => SlhDsaTopProof.slhDsaBuiltinBody func
        | none   => BabyBearProof.babyBearBody func

theorem noFlatIfTokens_cryptoBuiltinBody {func : String} {argTys : List ValType} {retTy : ValType}
    (h : cryptoBuiltinSig func = some (argTys, retTy)) :
    noFlatIfTokens (cryptoBuiltinBody func) = true := by
  unfold cryptoBuiltinSig at h
  unfold cryptoBuiltinBody
  split at h
  · rename_i hc; rw [if_pos hc]; exact WotsProof.noFlatIfTokens_wotsBodyOps
  · rename_i hc; rw [if_neg hc]
    split at h
    · rename_i hc2; rw [if_pos hc2]; exact Sha256Proof.noFlatIfTokens_shaEmitCompress
    · rename_i hc2; rw [if_neg hc2]
      split at h
      · rename_i hc3; rw [if_pos hc3]; exact Sha256Proof.noFlatIfTokens_shaEmitFinalize
      · rename_i hc3; rw [if_neg hc3]
        split at h
        · rename_i hc4; rw [if_pos hc4]; exact noFlatIfTokens_b3CompressOps
        · rename_i hc4; rw [if_neg hc4]
          split at h
          · rename_i hc5; rw [if_pos hc5]; exact noFlatIfTokens_b3HashOps
          · rename_i hc5; rw [if_neg hc5]
            cases hEc : ecBuiltinSig func with
            | some sig =>
                rw [hEc] at h
                simp only [Option.some.injEq] at h; subst h
                exact noFlatIfTokens_ecBuiltinBody hEc
            | none =>
                rw [hEc] at h
                cases hNist : nistEcBuiltinSig func with
                | some sig =>
                    rw [hNist] at h
                    simp only [Option.some.injEq] at h; subst h
                    exact noFlatIfTokens_nistEcBuiltinBody hNist
                | none =>
                    rw [hNist] at h
                    cases hSlh : SlhDsaTopProof.slhDsaBuiltinSig func with
                    | some sig =>
                        rw [hSlh] at h
                        simp only [Option.some.injEq] at h; subst h
                        exact SlhDsaTopProof.noFlatIfTokens_slhDsaBuiltinBody hSlh
                    | none =>
                        rw [hSlh] at h
                        cases hBB : BabyBearProof.babyBearArity func with
                        | none => rw [hBB] at h; cases h
                        | some k => exact BabyBearProof.noFlatIfTokens_babyBearBody hBB

theorem isStatefulBuiltinOverride_false_crypto {func : String} {argTys : List ValType} {retTy : ValType}
    (h : cryptoBuiltinSig func = some (argTys, retTy)) :
    ANF.Eval.isStatefulBuiltinOverride func = false := by
  unfold cryptoBuiltinSig at h
  split at h
  · rename_i hc; have hEq : func = "verifyWOTS" := beq_iff_eq.mp hc; subst hEq
    exact WotsProof.isStatefulBuiltinOverride_false_verifyWOTS
  · split at h
    · rename_i hc; have hEq : func = "sha256Compress" := beq_iff_eq.mp hc; subst hEq; decide +kernel
    · split at h
      · rename_i hc; have hEq : func = "sha256Finalize" := beq_iff_eq.mp hc; subst hEq; decide +kernel
      · split at h
        · rename_i hc; have hEq : func = "blake3Compress" := beq_iff_eq.mp hc; subst hEq; decide +kernel
        · split at h
          · rename_i hc; have hEq : func = "blake3Hash" := beq_iff_eq.mp hc; subst hEq; decide +kernel
          · cases hEc : ecBuiltinSig func with
            | some sig =>
                rw [hEc] at h
                simp only [Option.some.injEq] at h; subst h
                exact isStatefulBuiltinOverride_false_ec hEc
            | none =>
                rw [hEc] at h
                cases hNist : nistEcBuiltinSig func with
                | some sig =>
                    rw [hNist] at h
                    simp only [Option.some.injEq] at h; subst h
                    exact isStatefulBuiltinOverride_false_nistEc hNist
                | none =>
                    rw [hNist] at h
                    cases hSlh : SlhDsaTopProof.slhDsaBuiltinSig func with
                    | some sig =>
                        rw [hSlh] at h
                        simp only [Option.some.injEq] at h; subst h
                        exact SlhDsaTopProof.isStatefulBuiltinOverride_false_slhDsa hSlh
                    | none =>
                        rw [hSlh] at h
                        cases hBB : BabyBearProof.babyBearArity func with
                        | none => rw [hBB] at h; cases h
                        | some k => exact BabyBearProof.isStatefulBuiltinOverride_false_of_babyBear hBB

theorem lowerValueP_call_crypto (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lu : List (String × Nat)) (outerProt lb : List String)
    (constInts : List (String × Int)) (sm : StackMap) (bn func : String)
    (args : List String) (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String))
    {argTys : List ValType} {retTy : ValType}
    (h : cryptoBuiltinSig func = some (argTys, retTy))
    (hLen : args.length = argTys.length) :
    Lower.lowerValueP progMethods props budget idx lu outerProt lb constInts sm bn
      (.call func args) rawSlots insideBranch arrayElems =
      let (argOps, sm1) := Lower.lowerArgsLive idx lu outerProt args sm args
      (argOps ++ cryptoBuiltinBody func, (sm1.popN args.length).push bn, lb) := by
  unfold cryptoBuiltinSig at h
  unfold cryptoBuiltinBody
  split at h
  · rename_i hc; rw [if_pos hc]
    simp only [Option.some.injEq, Prod.mk.injEq] at h; obtain ⟨rfl, rfl⟩ := h
    have hEq : func = "verifyWOTS" := beq_iff_eq.mp hc; subst hEq
    rcases args with _ | ⟨msg, _ | ⟨sig, _ | ⟨pk, _ | _⟩⟩⟩ <;> try (simp at hLen)
    exact WotsProof.lowerValueP_call_verifyWOTS progMethods props budget idx lu outerProt lb
      constInts sm bn msg sig pk rawSlots insideBranch arrayElems
  · rename_i hc; rw [if_neg hc]
    split at h
    · rename_i hc2; rw [if_pos hc2]
      simp only [Option.some.injEq, Prod.mk.injEq] at h; obtain ⟨rfl, rfl⟩ := h
      have hEq : func = "sha256Compress" := beq_iff_eq.mp hc2; subst hEq
      rcases args with _ | ⟨st, _ | ⟨blk, _ | _⟩⟩ <;> try (simp at hLen)
      exact lowerValueP_call_sha256Compress progMethods props budget idx lu outerProt lb
        constInts sm bn st blk rawSlots insideBranch arrayElems
    · rename_i hc2; rw [if_neg hc2]
      split at h
      · rename_i hc3; rw [if_pos hc3]
        simp only [Option.some.injEq, Prod.mk.injEq] at h; obtain ⟨rfl, rfl⟩ := h
        have hEq : func = "sha256Finalize" := beq_iff_eq.mp hc3; subst hEq
        rcases args with _ | ⟨st, _ | ⟨rem, _ | ⟨bits, _ | _⟩⟩⟩ <;> try (simp at hLen)
        exact lowerValueP_call_sha256Finalize progMethods props budget idx lu outerProt lb
          constInts sm bn st rem bits rawSlots insideBranch arrayElems
      · rename_i hc3; rw [if_neg hc3]
        split at h
        · rename_i hc4; rw [if_pos hc4]
          simp only [Option.some.injEq, Prod.mk.injEq] at h; obtain ⟨rfl, rfl⟩ := h
          have hEq : func = "blake3Compress" := beq_iff_eq.mp hc4; subst hEq
          rcases args with _ | ⟨cv, _ | ⟨blk, _ | _⟩⟩ <;> try (simp at hLen)
          exact lowerValueP_call_blake3Compress progMethods props budget idx lu outerProt lb
            constInts sm bn cv blk rawSlots insideBranch arrayElems
        · rename_i hc4; rw [if_neg hc4]
          split at h
          · rename_i hc5; rw [if_pos hc5]
            simp only [Option.some.injEq, Prod.mk.injEq] at h; obtain ⟨rfl, rfl⟩ := h
            have hEq : func = "blake3Hash" := beq_iff_eq.mp hc5; subst hEq
            rcases args with _ | ⟨msg, _ | _⟩ <;> try (simp at hLen)
            exact lowerValueP_call_blake3Hash progMethods props budget idx lu outerProt lb
              constInts sm bn msg rawSlots insideBranch arrayElems
          · rename_i hc5; rw [if_neg hc5]
            cases hEc : ecBuiltinSig func with
            | some sig =>
                rw [hEc] at h
                simp only [Option.some.injEq] at h; subst h
                exact lowerValueP_call_ec progMethods props budget idx lu outerProt lb
                  constInts sm bn func args rawSlots insideBranch arrayElems hEc
            | none =>
                rw [hEc] at h
                cases hNist : nistEcBuiltinSig func with
                | some sig =>
                    rw [hNist] at h
                    simp only [Option.some.injEq] at h; subst h
                    exact lowerValueP_call_nistEc progMethods props budget idx lu outerProt lb
                      constInts sm bn func args rawSlots insideBranch arrayElems hNist
                | none =>
                    rw [hNist] at h
                    cases hSlh : SlhDsaTopProof.slhDsaBuiltinSig func with
                    | some sig =>
                        rw [hSlh] at h
                        simp only [Option.some.injEq] at h; subst h
                        exact SlhDsaTopProof.lowerValueP_call_slhDsa progMethods props budget idx lu outerProt lb
                          constInts sm bn func args rawSlots insideBranch arrayElems hSlh hLen
                    | none =>
                        rw [hSlh] at h
                        cases hBB : BabyBearProof.babyBearArity func with
                        | none => rw [hBB] at h; cases h
                        | some k =>
                            rw [BabyBearProof.lowerValueP_call_babyBear _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hBB,
                                BabyBearProof.lowerBabyBearBuiltinOpsLive_eq]

private theorem allInts_of_replicate {argVals : List Value} {k : Nat}
    (hLen : argVals.length = k)
    (hTy : ∀ i (hi : i < argVals.length), valMatchesType argVals[i] (List.replicate k ValType.tInt)[i]!) :
    ∀ v ∈ argVals, valMatchesType v .tInt := by
  intro v hv
  obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hv
  have h1 := hTy i hi
  have hi2 : i < (List.replicate k ValType.tInt).length := by simp; omega
  rw [getElem!_pos (List.replicate k ValType.tInt) i hi2, List.getElem_replicate] at h1
  exact h1

private theorem liftSimBytes {r1 : Except EvalError (Option Value)} {r2 : Except EvalError StackState}
    {s0 : StackState} {rest : List Value}
    (h : (∃ v, r1 = .ok (some v) ∧ r2 = .ok { s0 with stack := v :: rest } ∧
            (match v with | .vBytes _ => True | _ => False)) ∨
         (∃ e1 e2, r1 = .error e1 ∧ r2 = .error e2)) :
    (∃ v, r1 = .ok (some v) ∧ r2 = .ok { s0 with stack := v :: rest } ∧ valMatchesType v .tBytes) ∨
    (∃ e1 e2, r1 = .error e1 ∧ r2 = .error e2) := by
  rcases h with ⟨v, h1, h2, hv⟩ | hErr
  · exact Or.inl ⟨v, h1, h2, by cases v <;> simp [valMatchesType] at hv ⊢⟩
  · exact Or.inr hErr

theorem runOps_cryptoBuiltinBody_sim {func : String} {argTys : List ValType} {retTy : ValType}
    {argVals rest : List Value} {s0 : StackState}
    (hSig : cryptoBuiltinSig func = some (argTys, retTy))
    (hLen : argVals.length = argTys.length)
    (hTys : ∀ i (hi : i < argVals.length), valMatchesType argVals[i] argTys[i]!)
    (hStk : s0.stack = argVals.reverse ++ rest) :
    (∃ vRes, ANF.Eval.callBuiltin? func argVals = .ok (some vRes) ∧
             runOps (cryptoBuiltinBody func) s0 = .ok { s0 with stack := vRes :: rest } ∧
             valMatchesType vRes retTy) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? func argVals = .error e1 ∧
              runOps (cryptoBuiltinBody func) s0 = .error e2) := by
  unfold cryptoBuiltinSig at hSig
  unfold cryptoBuiltinBody
  split at hSig
  · rename_i hc; rw [if_pos hc]
    simp only [Option.some.injEq, Prod.mk.injEq] at hSig; obtain ⟨rfl, rfl⟩ := hSig
    have hEq : func = "verifyWOTS" := beq_iff_eq.mp hc; subst hEq
    rcases argVals with _ | ⟨msgV, _ | ⟨sigV, _ | ⟨pkV, _ | _⟩⟩⟩ <;> try (simp at hLen)
    have hMsg : valMatchesType msgV .tBytes := hTys 0 (by simp)
    have hSigV : valMatchesType sigV .tBytes := hTys 1 (by simp)
    have hPk : valMatchesType pkV .tBytes := hTys 2 (by simp)
    have hStk' : s0.stack = pkV :: sigV :: msgV :: rest := by simpa using hStk
    exact WotsProof.runOps_wotsBodyOps_sim hMsg hSigV hPk hStk'
  · rename_i hc; rw [if_neg hc]
    split at hSig
    · rename_i hc2; rw [if_pos hc2]
      simp only [Option.some.injEq, Prod.mk.injEq] at hSig; obtain ⟨rfl, rfl⟩ := hSig
      have hEq : func = "sha256Compress" := beq_iff_eq.mp hc2; subst hEq
      rcases argVals with _ | ⟨stV, _ | ⟨blkV, _ | _⟩⟩ <;> try (simp at hLen)
      have hSt := hTys 0 (by simp); have hBlk := hTys 1 (by simp)
      cases stV <;> try (simp [valMatchesType] at hSt)
      cases blkV <;> try (simp [valMatchesType] at hBlk)
      rename_i st blk
      have hStk' : s0.stack = .vBytes blk :: .vBytes st :: rest := by simpa using hStk
      exact liftSimBytes (Sha256Proof.runOps_shaEmitCompress_sim s0 st blk rest hStk')
    · rename_i hc2; rw [if_neg hc2]
      split at hSig
      · rename_i hc3; rw [if_pos hc3]
        simp only [Option.some.injEq, Prod.mk.injEq] at hSig; obtain ⟨rfl, rfl⟩ := hSig
        have hEq : func = "sha256Finalize" := beq_iff_eq.mp hc3; subst hEq
        rcases argVals with _ | ⟨stV, _ | ⟨remV, _ | ⟨bitsV, _ | _⟩⟩⟩ <;> try (simp at hLen)
        have hSt := hTys 0 (by simp); have hRem := hTys 1 (by simp); have hBits := hTys 2 (by simp)
        cases stV <;> try (simp [valMatchesType] at hSt)
        cases remV <;> try (simp [valMatchesType] at hRem)
        cases bitsV <;> try (simp [valMatchesType] at hBits)
        rename_i st rem bits
        have hStk' : s0.stack = .vBigint bits :: .vBytes rem :: .vBytes st :: rest := by simpa using hStk
        exact liftSimBytes (Sha256Proof.runOps_shaEmitFinalize_sim s0 st rem bits rest hStk')
      · rename_i hc3; rw [if_neg hc3]
        split at hSig
        · rename_i hc4; rw [if_pos hc4]
          simp only [Option.some.injEq, Prod.mk.injEq] at hSig; obtain ⟨rfl, rfl⟩ := hSig
          have hEq : func = "blake3Compress" := beq_iff_eq.mp hc4; subst hEq
          rcases argVals with _ | ⟨cvV, _ | ⟨blkV, _ | _⟩⟩ <;> try (simp at hLen)
          have hCv := hTys 0 (by simp); have hBlk := hTys 1 (by simp)
          cases cvV <;> try (simp [valMatchesType] at hCv)
          cases blkV <;> try (simp [valMatchesType] at hBlk)
          rename_i cv blk
          have hStk' : s0.stack = .vBytes blk :: .vBytes cv :: rest := by simpa using hStk
          exact liftSimBytes (Blake3Proof.runOps_b3CompressOps_sim s0 cv blk rest hStk')
        · rename_i hc4; rw [if_neg hc4]
          split at hSig
          · rename_i hc5; rw [if_pos hc5]
            simp only [Option.some.injEq, Prod.mk.injEq] at hSig; obtain ⟨rfl, rfl⟩ := hSig
            have hEq : func = "blake3Hash" := beq_iff_eq.mp hc5; subst hEq
            rcases argVals with _ | ⟨msgV, _ | _⟩ <;> try (simp at hLen)
            have hMsg := hTys 0 (by simp)
            cases msgV <;> try (simp [valMatchesType] at hMsg)
            rename_i msg
            have hStk' : s0.stack = .vBytes msg :: rest := by simpa using hStk
            exact liftSimBytes (Blake3Proof.runOps_b3HashOps_sim s0 msg rest hStk')
          · rename_i hc5; rw [if_neg hc5]
            cases hEc : ecBuiltinSig func with
            | some sig =>
                rw [hEc] at hSig
                simp only [Option.some.injEq] at hSig; subst hSig
                exact runOps_ecBuiltinBody_sim hEc hLen hTys hStk
            | none =>
                rw [hEc] at hSig
                cases hNist : nistEcBuiltinSig func with
                | some sig =>
                    rw [hNist] at hSig
                    simp only [Option.some.injEq] at hSig; subst hSig
                    exact runOps_nistEcBuiltinBody_sim hNist hLen hTys hStk
                | none =>
                    rw [hNist] at hSig
                    cases hSlh : SlhDsaTopProof.slhDsaBuiltinSig func with
                    | some sig =>
                        rw [hSlh] at hSig
                        simp only [Option.some.injEq] at hSig; subst hSig
                        exact SlhDsaTopProof.runOps_slhDsaBuiltinBody_sim hSlh hLen hTys hStk
                    | none =>
                        rw [hSlh] at hSig
                        cases hBB : BabyBearProof.babyBearArity func with
                        | none => rw [hBB] at hSig; cases hSig
                        | some k =>
                            rw [hBB] at hSig
                            simp only [Option.some.injEq, Prod.mk.injEq] at hSig
                            obtain ⟨rfl, rfl⟩ := hSig
                            have hLenK : argVals.length = k := by simpa using hLen
                            have hAllInts := allInts_of_replicate hLenK hTys
                            exact BabyBearProof.runOps_babyBearBody_sim hBB hLenK hAllInts hStk

end CryptoDispatch
end CompSim
end RunarVerification.Stack
