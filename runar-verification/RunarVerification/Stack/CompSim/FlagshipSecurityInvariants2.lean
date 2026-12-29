/-
  RunarVerification/Stack/CompSim/FlagshipSecurityInvariants2.lean

  Wave 51: Compiled-Byte Security Invariants for 4 Additional Flagship Crypto Contract Families

  Machine-checked, **zero-compiler-axiom**, **zero-`sorry`**, **zero-`native_decide`**
  security proofs directly over `Pipeline.compileHexSafe` deployment bytes (under BIP-62
  `MINIMALDATA` + BIP-62 `CLEANSTACK` + exact positive iff + unconditional negative
  forgery rejection), composing directly with Wave 48's `CompileHexSafeComplete`:

  1. **FIPS 205 SLH-DSA-SHA2-128s Post-Quantum Wallet (`slhDsaWallet_*`):**
     Universal over ALL `(slhPk, msg, sig : ByteArray)`. Proves on compiled deployment
     bytes (`MINIMALDATA` + `CLEANSTACK`):
     - Spending succeeds under `CLEANSTACK` **if and only if**
       `Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params128s msg sig slhPk = some true`.
     - Every forged or malformed SLH-DSA signature (`slhDsaVerifyEval? ≠ some true`) is
       unconditionally rejected (`scriptAcceptsClean = false`).

  2. **Schnorr Zero-Knowledge Proof (`schnorrZkp_*`):**
     Universal over ALL `(pubKey, rPoint : ByteArray)` and `(s, e : Int)`. Verifies the
     secp256k1 Schnorr ZKP equation `ecMulGen s = ecAdd rPoint (ecMul pubKey e)` on
     compiled deployment bytes (`MINIMALDATA` + `CLEANSTACK`):
     - Spending succeeds under `CLEANSTACK` **if and only if**
       `ecMulValid pubKey ∧ ecAddValid rPoint (Crypto.ecMul pubKey e) ∧ Crypto.ecMulGen s = ecAddDirect rPoint (Crypto.ecMul pubKey e)`.
     - Every invalid proof or off-curve key is unconditionally rejected.

  3. **Rabin Signature Oracle (`rabinOracle_*`):**
     Universal over ALL `(rabinPk, msg, sig, pad : ByteArray)` (plus unconditional concrete
     kernel `#guard` certifying `compSimCFVerifiedB = true` and `checkCompileHexCompleteCF = true`).
     Proves on compiled deployment bytes (`MINIMALDATA` + `CLEANSTACK`):
     - Spending succeeds under `CLEANSTACK` **if and only if** ALL FOUR consensus/security
       invariants hold simultaneously:
       - `0 ≤ padI ∧ padI < 65536` (BUG-010 padding range gate),
       - `sigI < pkI` (F-368 reduced signature gate),
       - `pkI ≠ 0` (nonzero modulus),
       - `Crypto.verifyRabinSig msg sig pad rabinPk = true`.
     - Forged signatures, out-of-range padding (`padI ≥ 65536`), and unreduced signatures
       (`sigI ≥ pkI`) are all unconditionally rejected.

  4. **NIST P-384 CNSA Wallet (`p384Wallet_*`):**
     Universal over ALL `(p384Pk, msg, sig : ByteArray)`. Proves on compiled deployment
     bytes (`MINIMALDATA` + `CLEANSTACK`):
     - Spending succeeds under `CLEANSTACK` **if and only if**
       `(Crypto.sha256 msg).size ≥ 32 ∧ Crypto.verifyECDSA_P384 sig p384Pk msg = true`.
     - Every forged NIST P-384 ECDSA signature is unconditionally rejected.

  All headline theorems are `#audit_axioms`-gated (`native_decide in TCB: false`).
  Zero axioms, zero `sorry`, zero `partial def`, zero `native_decide`.
-/

import RunarVerification.Stack.CompSim.CompileHexSafeComplete
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack
namespace CompSim
namespace FlagshipSecurityInvariants2

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Crypto.Secp256k1
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Script

/-! ## Shared Helpers -/

private theorem toOption_isSome_eq_isOk_f2 {ε α : Type} (e : Except ε α) :
    (Except.toOption e).isSome = e.isOk := by
  cases e <;> rfl

private theorem acceptAgreesClean_iff_f2 {α : Type}
    {rAnf : EvalResult α} {rStk : EvalResult StackState}
    (hAcc : acceptAgreesClean rAnf rStk) :
    scriptAcceptsClean rStk = true ↔ rAnf.isOk = true := by
  unfold acceptAgreesClean at hAcc
  rw [toOption_isSome_eq_isOk_f2] at hAcc
  rw [← hAcc]

private theorem byteArray_toList_eq_iff_f2 (a b : ByteArray) :
    a.toList = b.toList ↔ a = b := by
  constructor
  · intro h
    rw [byteArray_toList_eq_data_toList, byteArray_toList_eq_data_toList] at h
    cases a; cases b
    simp only at h
    congr
    exact Array.ext' h
  · intro h; subst h; rfl

/-! ## 1. FIPS 205 SLH-DSA-SHA2-128s Post-Quantum Wallet Security Invariant -/

/-- Canonical FIPS 205 SLH-DSA-SHA2-128s post-quantum wallet contract parameterized by
any deployed public key `slhPk : ByteArray`. -/
def slhDsaWalletMethod : ANFMethod :=
  { name := "spend"
    params :=
      [ { name := "msg", type := .byteString }
      , { name := "sig", type := .byteString } ]
    body :=
      [ ⟨"t0", .loadParam "msg", none⟩
      , ⟨"t1", .loadParam "sig", none⟩
      , ⟨"t2", .loadProp "pubkey", none⟩
      , ⟨"t3", .call "verifySLHDSA_SHA2_128s" ["t0", "t1", "t2"], none⟩
      , ⟨"t4", .assert "t3", none⟩ ]
    isPublic := true }

def slhDsaWalletProgram (slhPk : ByteArray) : ANFProgram :=
  { contractName := "SlhDsaWallet"
    properties := [{ name := "pubkey", type := .byteString, readonly := true, initialValue := some (.bytes slhPk) }]
    methods := [slhDsaWalletMethod] }

private def slhDsaInitialAnf (slhPk msg sig : ByteArray) : ANF.Eval.State :=
  { params := [("msg", .vBytes msg), ("sig", .vBytes sig)]
    props := [("pubkey", .vBytes slhPk)] }

private def slhDsaInitialStack (msg sig : ByteArray) : StackState :=
  { stack := [.vBytes sig, .vBytes msg], altstack := [] }

private theorem slhDsaWallet_eval_isOk_iff (slhPk msg sig : ByteArray) :
    (ANF.Eval.evalBindingsP (slhDsaWalletProgram slhPk).methods
      (slhDsaInitialAnf slhPk msg sig) slhDsaWalletMethod.body).isOk = true ↔
    Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params128s msg sig slhPk = some true := by
  have hCall : ANF.Eval.callBuiltin? "verifySLHDSA_SHA2_128s" [.vBytes msg, .vBytes sig, .vBytes slhPk] =
      match Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params128s msg sig slhPk with
      | some b => .ok (some (.vBool b))
      | none => .error .assertFailed := rfl
  simp only [slhDsaWalletMethod, slhDsaInitialAnf,
    ANF.Eval.evalBindingsP, ANF.Eval.evalValueP, ANF.Eval.lookupRef,
    ANF.Eval.State.addBinding, ANF.Eval.State.resolveRef,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    HOrElse.hOrElse, OrElse.orElse, Option.orElse,
    List.mapM_cons, List.mapM_nil, List.find?, List.filter_nil, List.contains_nil,
    Bool.false_eq_true, ↓reduceIte, Option.map, String.reduceBEq,
    Bind.bind, Except.bind, Pure.pure, Except.pure]
  rw [hCall]
  cases Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params128s msg sig slhPk with
  | none => simp [Except.isOk, Except.toBool]
  | some b =>
      cases b <;> simp [Except.isOk, Except.toBool]

/-- **Wave 51 Headline Theorem 1a (FIPS 205 SLH-DSA-SHA2-128s Wallet Compiled-Byte Security Iff):**
Universal over ALL `slhPk msg sig : ByteArray`. Directly on `Pipeline.compileHexSafe`
deployment bytes: BIP-62 `MINIMALDATA`, BIP-62 `CLEANSTACK`, and spending succeeds
**if and only if** `slhDsaVerifyEval? params128s msg sig slhPk = some true`! -/
theorem slhDsaWallet_compileHexSafe_iff
    (slhPk msg sig : ByteArray) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe (slhDsaWalletProgram slhPk) = .ok hex)
    (hCF : compSimCFVerifiedB (slhDsaWalletProgram slhPk) = true)
    (hVer : checkCompileHexCompleteCF (slhDsaWalletProgram slhPk) = true) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes (slhDsaInitialStack msg sig) = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (scriptAcceptsClean
          (Pipeline.Soundness.runParsedBytes bytes (slhDsaInitialStack msg sig)) = true ↔
        Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params128s msg sig slhPk = some true) := by
  have hPub : (slhDsaWalletProgram slhPk).methods.filter (·.isPublic) = [slhDsaWalletMethod] := rfl
  have hΓ0 : initialParamTypes? slhDsaWalletMethod.params =
      some [("msg", .tBytes), ("sig", .tBytes)] := rfl
  have hInv : StackInv (slhDsaWalletMethod.params.map (fun q => some q.name)).reverse
      (slhDsaInitialAnf slhPk msg sig) (slhDsaInitialStack msg sig) := by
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
      | succ _ => simp [slhDsaWalletMethod] at hi
  have hT : TypedEnv [("msg", .tBytes), ("sig", .tBytes)] (slhDsaInitialAnf slhPk msg sig) := by
    intro nm τ ht
    change ([("msg", ValType.tBytes), ("sig", ValType.tBytes)].find? (·.fst == nm)).map Prod.snd = some τ at ht
    simp only [List.find?] at ht
    split at ht
    · rename_i hEq; have hNm : nm = "msg" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
      exact ⟨.vBytes msg, rfl, trivial⟩
    · split at ht
      · rename_i hEq; have hNm : nm = "sig" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
        exact ⟨.vBytes sig, rfl, trivial⟩
      · simp at ht
  have hProps : PropsMatch (slhDsaWalletProgram slhPk).properties (slhDsaInitialAnf slhPk msg sig) := by
    intro n prop hp
    change ([({ name := "pubkey", type := .byteString, readonly := true,
                initialValue := some (.bytes slhPk) } : ANFProperty)].find? (·.name = n)) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i hEq; have hN : n = "pubkey" := (decide_eq_true_eq.mp hEq).symm; subst hN; cases hp
      exact ⟨.vBytes slhPk, rfl, rfl⟩
    · simp at hp
  have hParams : ParamsBound (slhDsaWalletMethod.params.map (·.name)) (slhDsaInitialAnf slhPk msg sig) := by
    intro nm hnm
    change nm ∈ ["msg", "sig"] at hnm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hnm
    rcases hnm with rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hGates : ParamsSatisfyGates (slhDsaWalletProgram slhPk) slhDsaWalletMethod (slhDsaInitialStack msg sig) := by
    intro i hi
    match i with
    | 0 => exact ⟨.vBytes msg, rfl, trivial⟩
    | 1 => exact ⟨.vBytes sig, rfl, trivial⟩
    | _ + 2 => simp [slhDsaWalletMethod] at hi; omega
  obtain ⟨bytes, hHex, hMin, hAcc, hShape⟩ :=
    compileHexSafe_complete_cf_acceptAgreesClean
      (slhDsaWalletProgram slhPk) slhDsaWalletMethod [("msg", .tBytes), ("sig", .tBytes)]
      hex (slhDsaInitialAnf slhPk msg sig) (slhDsaInitialStack msg sig)
      hCompileHex hCF hVer hPub hΓ0 hInv rfl hT hProps hParams hGates
  exact ⟨bytes, hHex, hMin, hShape,
    (acceptAgreesClean_iff_f2 hAcc).trans (slhDsaWallet_eval_isOk_iff slhPk msg sig)⟩

/-- **Wave 51 Headline Theorem 1b (SLH-DSA Forgery Rejection):**
Any forged or malformed SLH-DSA signature (`slhDsaVerifyEval? ≠ some true`) is
unconditionally rejected by the compiled Bitcoin Script bytes under `CLEANSTACK`! -/
theorem slhDsaWallet_rejects_forgery
    (slhPk msg sig : ByteArray) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe (slhDsaWalletProgram slhPk) = .ok hex)
    (hCF : compSimCFVerifiedB (slhDsaWalletProgram slhPk) = true)
    (hVer : checkCompileHexCompleteCF (slhDsaWalletProgram slhPk) = true)
    (hForge : Crypto.SlhDsa.slhDsaVerifyEval? Crypto.SlhDsa.params128s msg sig slhPk ≠ some true) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes (slhDsaInitialStack msg sig)) = false := by
  obtain ⟨bytes, hHex, _, _, hIff⟩ := slhDsaWallet_compileHexSafe_iff slhPk msg sig hex hCompileHex hCF hVer
  refine ⟨bytes, hHex, ?_⟩
  cases hR : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes (slhDsaInitialStack msg sig)) with
  | false => rfl
  | true => exact False.elim (hForge (hIff.mp hR))

/-! ## 2. Schnorr Zero-Knowledge Proof Compiled-Byte Security Invariant -/

/-- Canonical secp256k1 Schnorr ZKP verifier contract checking
`ecMulGen s == ecAdd rPoint (ecMul pubKey e)` on compiled Bitcoin Script bytes! -/
def schnorrZkpMethod : ANFMethod :=
  { name := "verify"
    params :=
      [ { name := "rPoint", type := .byteString }
      , { name := "s", type := .bigint }
      , { name := "e", type := .bigint } ]
    body :=
      [ ⟨"t0", .loadParam "s", none⟩
      , ⟨"t1", .call "ecMulGen" ["t0"], none⟩
      , ⟨"t2", .loadParam "rPoint", none⟩
      , ⟨"t3", .loadProp "pubKey", none⟩
      , ⟨"t4", .loadParam "e", none⟩
      , ⟨"t5", .call "ecMul" ["t3", "t4"], none⟩
      , ⟨"t6", .call "ecAdd" ["t2", "t5"], none⟩
      , ⟨"t7", .binOp "===" "t1" "t6" (some "bytes"), none⟩
      , ⟨"t8", .assert "t7", none⟩ ]
    isPublic := true }

def schnorrZkpProgram (pubKey : ByteArray) : ANFProgram :=
  { contractName := "SchnorrZKP"
    properties := [{ name := "pubKey", type := .byteString, readonly := true, initialValue := some (.bytes pubKey) }]
    methods := [schnorrZkpMethod] }

private def schnorrInitialAnf (pubKey rPoint : ByteArray) (s e : Int) : ANF.Eval.State :=
  { params := [("rPoint", .vBytes rPoint), ("s", .vBigint s), ("e", .vBigint e)]
    props := [("pubKey", .vBytes pubKey)] }

private def schnorrInitialStack (rPoint : ByteArray) (s e : Int) : StackState :=
  { stack := [.vBigint e, .vBigint s, .vBytes rPoint], altstack := [] }

private theorem schnorrZkp_eval_isOk_iff (pubKey rPoint : ByteArray) (s e : Int) :
    (ANF.Eval.evalBindingsP (schnorrZkpProgram pubKey).methods
      (schnorrInitialAnf pubKey rPoint s e) schnorrZkpMethod.body).isOk = true ↔
    (ecMulValid pubKey = true ∧
     ecAddValid rPoint (Crypto.ecMul pubKey e) = true ∧
     Crypto.ecMulGen s = ecAddDirect rPoint (Crypto.ecMul pubKey e)) := by
  have hGen : ANF.Eval.callBuiltin? "ecMulGen" [.vBigint s] =
      .ok (some (.vBytes (Crypto.ecMulGen s))) := rfl
  have hMul : ANF.Eval.callBuiltin? "ecMul" [.vBytes pubKey, .vBigint e] =
      if ecMulValid pubKey then .ok (some (.vBytes (Crypto.ecMul pubKey e)))
      else .error .assertFailed := rfl
  have hAdd : ANF.Eval.callBuiltin? "ecAdd" [.vBytes rPoint, .vBytes (Crypto.ecMul pubKey e)] =
      if ecAddValid rPoint (Crypto.ecMul pubKey e) then
        .ok (some (.vBytes (ecAddDirect rPoint (Crypto.ecMul pubKey e))))
      else .error .assertFailed := rfl
  simp only [schnorrZkpMethod, schnorrInitialAnf,
    ANF.Eval.evalBindingsP, ANF.Eval.evalValueP, ANF.Eval.lookupRef,
    ANF.Eval.State.addBinding, ANF.Eval.State.resolveRef,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    HOrElse.hOrElse, OrElse.orElse, Option.orElse,
    List.mapM_cons, List.mapM_nil, List.find?, List.filter_nil, List.contains_nil,
    Bool.false_eq_true, ↓reduceIte, Option.map, String.reduceBEq,
    Bind.bind, Except.bind, Pure.pure, Except.pure, hGen, hMul]
  cases hMulV : ecMulValid pubKey with
  | false => simp [Except.isOk, Except.toBool]
  | true =>
      simp only [↓reduceIte, List.find?, List.filter_nil, List.contains_nil,
        Bool.false_eq_true, String.reduceBEq, hAdd]
      cases hAddV : ecAddValid rPoint (Crypto.ecMul pubKey e) with
      | false => simp [Except.isOk, Except.toBool]
      | true =>
          simp only [↓reduceIte, List.find?, List.filter_nil, List.contains_nil,
            Bool.false_eq_true, String.reduceBEq, ANF.Eval.evalBinOp,
            ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, true_and]
          cases hEq : decide ((Crypto.ecMulGen s).toList = (ecAddDirect rPoint (Crypto.ecMul pubKey e)).toList) with
          | false =>
              simp only [Except.isOk, Except.toBool, Bool.false_eq_true, false_iff]
              intro hE
              have hL : (Crypto.ecMulGen s).toList = (ecAddDirect rPoint (Crypto.ecMul pubKey e)).toList :=
                (byteArray_toList_eq_iff_f2 _ _).mpr hE
              rw [decide_eq_true hL] at hEq; cases hEq
          | true =>
              simp only [Except.isOk, Except.toBool, true_iff]
              exact (byteArray_toList_eq_iff_f2 _ _).mp (of_decide_eq_true hEq)

/-- **Wave 51 Headline Theorem 2a (Schnorr ZKP Compiled-Byte Security Iff):**
Universal over ALL `pubKey rPoint : ByteArray` and `s e : Int`. Directly on
`Pipeline.compileHexSafe` deployment bytes: BIP-62 `MINIMALDATA`, BIP-62 `CLEANSTACK`,
and verification succeeds **if and only if** `pubKey` is valid, `rPoint` + `e·pubKey` is
valid, and `s·G = rPoint + e·pubKey`! -/
theorem schnorrZkp_compileHexSafe_iff
    (pubKey rPoint : ByteArray) (s e : Int) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe (schnorrZkpProgram pubKey) = .ok hex)
    (hCF : compSimCFVerifiedB (schnorrZkpProgram pubKey) = true)
    (hVer : checkCompileHexCompleteCF (schnorrZkpProgram pubKey) = true) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes (schnorrInitialStack rPoint s e) = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (scriptAcceptsClean
          (Pipeline.Soundness.runParsedBytes bytes (schnorrInitialStack rPoint s e)) = true ↔
        (ecMulValid pubKey = true ∧
         ecAddValid rPoint (Crypto.ecMul pubKey e) = true ∧
         Crypto.ecMulGen s = ecAddDirect rPoint (Crypto.ecMul pubKey e))) := by
  have hPub : (schnorrZkpProgram pubKey).methods.filter (·.isPublic) = [schnorrZkpMethod] := rfl
  have hΓ0 : initialParamTypes? schnorrZkpMethod.params =
      some [("rPoint", .tBytes), ("s", .tInt), ("e", .tInt)] := rfl
  have hInv : StackInv (schnorrZkpMethod.params.map (fun q => some q.name)).reverse
      (schnorrInitialAnf pubKey rPoint s e) (schnorrInitialStack rPoint s e) := by
    refine ⟨rfl, ?_, rfl⟩
    intro i name hi
    cases i with
    | zero =>
        change some (some "e") = some (some name) at hi
        injection hi with h1; injection h1 with h2; subst h2; rfl
    | succ j => cases j with
      | zero =>
          change some (some "s") = some (some name) at hi
          injection hi with h1; injection h1 with h2; subst h2; rfl
      | succ k => cases k with
        | zero =>
            change some (some "rPoint") = some (some name) at hi
            injection hi with h1; injection h1 with h2; subst h2; rfl
        | succ _ => simp [schnorrZkpMethod] at hi
  have hT : TypedEnv [("rPoint", .tBytes), ("s", .tInt), ("e", .tInt)]
      (schnorrInitialAnf pubKey rPoint s e) := by
    intro nm τ ht
    change ([("rPoint", ValType.tBytes), ("s", ValType.tInt), ("e", ValType.tInt)].find? (·.fst == nm)).map Prod.snd = some τ at ht
    simp only [List.find?] at ht
    split at ht
    · rename_i hEq; have hNm : nm = "rPoint" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
      exact ⟨.vBytes rPoint, rfl, trivial⟩
    · split at ht
      · rename_i hEq; have hNm : nm = "s" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
        exact ⟨.vBigint s, rfl, trivial⟩
      · split at ht
        · rename_i hEq; have hNm : nm = "e" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
          exact ⟨.vBigint e, rfl, trivial⟩
        · simp at ht
  have hProps : PropsMatch (schnorrZkpProgram pubKey).properties (schnorrInitialAnf pubKey rPoint s e) := by
    intro n prop hp
    change ([({ name := "pubKey", type := .byteString, readonly := true,
                initialValue := some (.bytes pubKey) } : ANFProperty)].find? (·.name = n)) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i hEq; have hN : n = "pubKey" := (decide_eq_true_eq.mp hEq).symm; subst hN; cases hp
      exact ⟨.vBytes pubKey, rfl, rfl⟩
    · simp at hp
  have hParams : ParamsBound (schnorrZkpMethod.params.map (·.name)) (schnorrInitialAnf pubKey rPoint s e) := by
    intro nm hnm
    change nm ∈ ["rPoint", "s", "e"] at hnm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hnm
    rcases hnm with rfl | rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hGates : ParamsSatisfyGates (schnorrZkpProgram pubKey) schnorrZkpMethod (schnorrInitialStack rPoint s e) := by
    intro i hi
    match i with
    | 0 => exact ⟨.vBytes rPoint, rfl, trivial⟩
    | 1 => exact ⟨.vBigint s, rfl, trivial⟩
    | 2 => exact ⟨.vBigint e, rfl, trivial⟩
    | _ + 3 => simp [schnorrZkpMethod] at hi; omega
  obtain ⟨bytes, hHex, hMin, hAcc, hShape⟩ :=
    compileHexSafe_complete_cf_acceptAgreesClean
      (schnorrZkpProgram pubKey) schnorrZkpMethod [("rPoint", .tBytes), ("s", .tInt), ("e", .tInt)]
      hex (schnorrInitialAnf pubKey rPoint s e) (schnorrInitialStack rPoint s e)
      hCompileHex hCF hVer hPub hΓ0 hInv rfl hT hProps hParams hGates
  exact ⟨bytes, hHex, hMin, hShape,
    (acceptAgreesClean_iff_f2 hAcc).trans (schnorrZkp_eval_isOk_iff pubKey rPoint s e)⟩

/-- **Wave 51 Headline Theorem 2b (Schnorr ZKP Invalid Proof Rejection):**
Any forged Schnorr proof (`ecMulGen s ≠ ecAddDirect rPoint (ecMul pubKey e)`) is
unconditionally rejected by the compiled Bitcoin Script bytes under `CLEANSTACK`! -/
theorem schnorrZkp_rejects_bad_proof
    (pubKey rPoint : ByteArray) (s e : Int) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe (schnorrZkpProgram pubKey) = .ok hex)
    (hCF : compSimCFVerifiedB (schnorrZkpProgram pubKey) = true)
    (hVer : checkCompileHexCompleteCF (schnorrZkpProgram pubKey) = true)
    (hBad : Crypto.ecMulGen s ≠ ecAddDirect rPoint (Crypto.ecMul pubKey e)) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes (schnorrInitialStack rPoint s e)) = false := by
  obtain ⟨bytes, hHex, _, _, hIff⟩ := schnorrZkp_compileHexSafe_iff pubKey rPoint s e hex hCompileHex hCF hVer
  refine ⟨bytes, hHex, ?_⟩
  cases hR : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes (schnorrInitialStack rPoint s e)) with
  | false => rfl
  | true => exact False.elim (hBad (hIff.mp hR).2.2)

/-! ## 3. Rabin Signature Oracle Compiled-Byte Security Invariant -/

/-- Canonical Rabin Signature Oracle contract parameterized by any Rabin modulus
`rabinPk : ByteArray`. -/
def rabinOracleMethod : ANFMethod :=
  { name := "verify"
    params :=
      [ { name := "msg", type := .byteString }
      , { name := "sig", type := .byteString }
      , { name := "padding", type := .byteString } ]
    body :=
      [ ⟨"t0", .loadParam "msg", none⟩
      , ⟨"t1", .loadParam "sig", none⟩
      , ⟨"t2", .loadParam "padding", none⟩
      , ⟨"t3", .loadProp "rabinPubKey", none⟩
      , ⟨"t4", .call "verifyRabinSig" ["t0", "t1", "t2", "t3"], none⟩
      , ⟨"t5", .assert "t4", none⟩ ]
    isPublic := true }

def rabinOracleProgram (rabinPk : ByteArray) : ANFProgram :=
  { contractName := "RabinOracle"
    properties := [{ name := "rabinPubKey", type := .byteString, readonly := true, initialValue := some (.bytes rabinPk) }]
    methods := [rabinOracleMethod] }

-- Concrete kernel anti-vacuity `#guard`: Rabin Oracle passes BOTH `compSimCFVerifiedB` AND
-- `checkCompileHexCompleteCF` unconditionally in the Lean kernel (0 axioms, 0 `native_decide`)!
private def sampleRabinPk : ByteArray := ByteArray.mk #[0x0f, 0x01]
#guard compSimCFVerifiedB (rabinOracleProgram sampleRabinPk) == true
#guard checkCompileHexCompleteCF (rabinOracleProgram sampleRabinPk) == true

private def rabinInitialAnf (rabinPk msg sig pad : ByteArray) : ANF.Eval.State :=
  { params := [("msg", .vBytes msg), ("sig", .vBytes sig), ("padding", .vBytes pad)]
    props := [("rabinPubKey", .vBytes rabinPk)] }

private def rabinInitialStack (msg sig pad : ByteArray) : StackState :=
  { stack := [.vBytes pad, .vBytes sig, .vBytes msg], altstack := [] }

private theorem rabinOracle_eval_isOk_iff (rabinPk msg sig pad : ByteArray) :
    let pkI  := Stack.decodeMinimalLE (rabinPk ++ ByteArray.mk #[0x00])
    let padI := Stack.decodeMinimalLE (pad ++ ByteArray.mk #[0x00])
    let sigI := Stack.decodeMinimalLE (sig ++ ByteArray.mk #[0x00])
    (ANF.Eval.evalBindingsP (rabinOracleProgram rabinPk).methods
      (rabinInitialAnf rabinPk msg sig pad) rabinOracleMethod.body).isOk = true ↔
    (0 ≤ padI ∧ padI < 65536 ∧ sigI < pkI ∧ pkI ≠ 0 ∧ Crypto.verifyRabinSig msg sig pad rabinPk = true) := by
  intro pkI padI sigI
  have hCall : ANF.Eval.callBuiltin? "verifyRabinSig" [.vBytes msg, .vBytes sig, .vBytes pad, .vBytes rabinPk] =
      (if !(0 ≤ padI ∧ padI < 65536) then .error .assertFailed
       else if !(sigI < pkI) then .error .assertFailed
       else if pkI == 0 then .error .divByZero
       else .ok (some (.vBool (Crypto.verifyRabinSig msg sig pad rabinPk)))) := by
    simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, Pure.pure, Except.pure, pkI, padI, sigI]
  simp only [rabinOracleMethod, rabinInitialAnf,
    ANF.Eval.evalBindingsP, ANF.Eval.evalValueP, ANF.Eval.lookupRef,
    ANF.Eval.State.addBinding, ANF.Eval.State.resolveRef,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    HOrElse.hOrElse, OrElse.orElse, Option.orElse,
    List.mapM_cons, List.mapM_nil, List.find?, List.filter_nil, List.contains_nil,
    Bool.false_eq_true, ↓reduceIte, Option.map, String.reduceBEq,
    Bind.bind, Except.bind, Pure.pure, Except.pure]
  rw [hCall]
  by_cases hPad : 0 ≤ padI ∧ padI < 65536
  · simp only [decide_eq_true hPad, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases hSig : sigI < pkI
    · simp only [decide_eq_true hSig, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases hPk0 : pkI = 0
      · simp [hPk0, Except.isOk, Except.toBool]
      · have hB : (pkI == 0) = false := beq_false_of_ne hPk0
        simp only [hB, Bool.false_eq_true, ↓reduceIte, hPad, hSig, hPk0, ne_eq, not_false_eq_true, true_and]
        cases Crypto.verifyRabinSig msg sig pad rabinPk <;> simp [Except.isOk, Except.toBool]
    · simp only [decide_eq_false hSig, Bool.not_false, ↓reduceIte,
        Except.isOk, Except.toBool, Bool.false_eq_true, false_iff]
      intro h; exact hSig h.2.2.1
  · simp only [decide_eq_false hPad, Bool.not_false, ↓reduceIte,
      Except.isOk, Except.toBool, Bool.false_eq_true, false_iff]
    intro h; exact hPad ⟨h.1, h.2.1⟩

/-- **Wave 51 Headline Theorem 3a (Rabin Signature Oracle Compiled-Byte Security Iff):**
Universal over ALL `(rabinPk, msg, sig, pad : ByteArray)`. Directly on `Pipeline.compileHexSafe`
deployment bytes: BIP-62 `MINIMALDATA`, BIP-62 `CLEANSTACK`, BUG-010 padding range gate,
F-368 reduced-signature gate, and exact Rabin verification iff! -/
theorem rabinOracle_compileHexSafe_iff
    (rabinPk msg sig pad : ByteArray) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe (rabinOracleProgram rabinPk) = .ok hex)
    (hCF : compSimCFVerifiedB (rabinOracleProgram rabinPk) = true)
    (hVer : checkCompileHexCompleteCF (rabinOracleProgram rabinPk) = true) :
    let pkI  := Stack.decodeMinimalLE (rabinPk ++ ByteArray.mk #[0x00])
    let padI := Stack.decodeMinimalLE (pad ++ ByteArray.mk #[0x00])
    let sigI := Stack.decodeMinimalLE (sig ++ ByteArray.mk #[0x00])
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes (rabinInitialStack msg sig pad) = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (scriptAcceptsClean
          (Pipeline.Soundness.runParsedBytes bytes (rabinInitialStack msg sig pad)) = true ↔
        (0 ≤ padI ∧ padI < 65536 ∧ sigI < pkI ∧ pkI ≠ 0 ∧ Crypto.verifyRabinSig msg sig pad rabinPk = true)) := by
  have hPub : (rabinOracleProgram rabinPk).methods.filter (·.isPublic) = [rabinOracleMethod] := rfl
  have hΓ0 : initialParamTypes? rabinOracleMethod.params =
      some [("msg", .tBytes), ("sig", .tBytes), ("padding", .tBytes)] := rfl
  have hInv : StackInv (rabinOracleMethod.params.map (fun q => some q.name)).reverse
      (rabinInitialAnf rabinPk msg sig pad) (rabinInitialStack msg sig pad) := by
    refine ⟨rfl, ?_, rfl⟩
    intro i name hi
    cases i with
    | zero =>
        change some (some "padding") = some (some name) at hi
        injection hi with h1; injection h1 with h2; subst h2; rfl
    | succ j => cases j with
      | zero =>
          change some (some "sig") = some (some name) at hi
          injection hi with h1; injection h1 with h2; subst h2; rfl
      | succ k => cases k with
        | zero =>
            change some (some "msg") = some (some name) at hi
            injection hi with h1; injection h1 with h2; subst h2; rfl
        | succ _ => simp [rabinOracleMethod] at hi
  have hT : TypedEnv [("msg", .tBytes), ("sig", .tBytes), ("padding", .tBytes)]
      (rabinInitialAnf rabinPk msg sig pad) := by
    intro nm τ ht
    change ([("msg", ValType.tBytes), ("sig", ValType.tBytes), ("padding", ValType.tBytes)].find? (·.fst == nm)).map Prod.snd = some τ at ht
    simp only [List.find?] at ht
    split at ht
    · rename_i hEq; have hNm : nm = "msg" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
      exact ⟨.vBytes msg, rfl, trivial⟩
    · split at ht
      · rename_i hEq; have hNm : nm = "sig" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
        exact ⟨.vBytes sig, rfl, trivial⟩
      · split at ht
        · rename_i hEq; have hNm : nm = "padding" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
          exact ⟨.vBytes pad, rfl, trivial⟩
        · simp at ht
  have hProps : PropsMatch (rabinOracleProgram rabinPk).properties (rabinInitialAnf rabinPk msg sig pad) := by
    intro n prop hp
    change ([({ name := "rabinPubKey", type := .byteString, readonly := true,
                initialValue := some (.bytes rabinPk) } : ANFProperty)].find? (·.name = n)) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i hEq; have hN : n = "rabinPubKey" := (decide_eq_true_eq.mp hEq).symm; subst hN; cases hp
      exact ⟨.vBytes rabinPk, rfl, rfl⟩
    · simp at hp
  have hParams : ParamsBound (rabinOracleMethod.params.map (·.name)) (rabinInitialAnf rabinPk msg sig pad) := by
    intro nm hnm
    change nm ∈ ["msg", "sig", "padding"] at hnm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hnm
    rcases hnm with rfl | rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hGates : ParamsSatisfyGates (rabinOracleProgram rabinPk) rabinOracleMethod (rabinInitialStack msg sig pad) := by
    intro i hi
    match i with
    | 0 => exact ⟨.vBytes msg, rfl, trivial⟩
    | 1 => exact ⟨.vBytes sig, rfl, trivial⟩
    | 2 => exact ⟨.vBytes pad, rfl, trivial⟩
    | _ + 3 => simp [rabinOracleMethod] at hi; omega
  obtain ⟨bytes, hHex, hMin, hAcc, hShape⟩ :=
    compileHexSafe_complete_cf_acceptAgreesClean
      (rabinOracleProgram rabinPk) rabinOracleMethod [("msg", .tBytes), ("sig", .tBytes), ("padding", .tBytes)]
      hex (rabinInitialAnf rabinPk msg sig pad) (rabinInitialStack msg sig pad)
      hCompileHex hCF hVer hPub hΓ0 hInv rfl hT hProps hParams hGates
  exact ⟨bytes, hHex, hMin, hShape,
    (acceptAgreesClean_iff_f2 hAcc).trans (rabinOracle_eval_isOk_iff rabinPk msg sig pad)⟩

/-- **Wave 51 Headline Theorem 3b (Rabin Oracle Forgery / Unreduced Sig / Padding Overflow Rejection):**
Unconditionally rejects ANY forged Rabin signature, ANY unreduced signature (`sigI ≥ pkI`,
F-368), AND ANY out-of-range padding (`padI ≥ 65536`, BUG-010) on compiled Bitcoin Script bytes! -/
theorem rabinOracle_rejects_forgery_or_bad_bounds
    (rabinPk msg sig pad : ByteArray) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe (rabinOracleProgram rabinPk) = .ok hex)
    (hCF : compSimCFVerifiedB (rabinOracleProgram rabinPk) = true)
    (hVer : checkCompileHexCompleteCF (rabinOracleProgram rabinPk) = true)
    (hBad : Crypto.verifyRabinSig msg sig pad rabinPk = false ∨
            Stack.decodeMinimalLE (pad ++ ByteArray.mk #[0x00]) ≥ 65536 ∨
            Stack.decodeMinimalLE (sig ++ ByteArray.mk #[0x00]) ≥
              Stack.decodeMinimalLE (rabinPk ++ ByteArray.mk #[0x00])) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes (rabinInitialStack msg sig pad)) = false := by
  obtain ⟨bytes, hHex, _, _, hIff⟩ := rabinOracle_compileHexSafe_iff rabinPk msg sig pad hex hCompileHex hCF hVer
  refine ⟨bytes, hHex, ?_⟩
  cases hR : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes (rabinInitialStack msg sig pad)) with
  | false => rfl
  | true =>
      have hOk := hIff.mp hR
      rcases hBad with hF | hPad | hSig
      · rw [hF] at hOk; cases hOk.2.2.2.2
      · omega
      · omega

/-! ## 4. NIST P-384 CNSA Wallet Compiled-Byte Security Invariant -/

/-- Canonical NIST P-384 CNSA wallet contract parameterized by any deployed P-384 public key
`p384Pk : ByteArray`. -/
def p384WalletMethod : ANFMethod :=
  { name := "spend"
    params :=
      [ { name := "msg", type := .byteString }
      , { name := "sig", type := .byteString } ]
    body :=
      [ ⟨"t0", .loadParam "msg", none⟩
      , ⟨"t1", .loadParam "sig", none⟩
      , ⟨"t2", .loadProp "p384PubKey", none⟩
      , ⟨"t3", .call "verifyECDSA_P384" ["t0", "t1", "t2"], none⟩
      , ⟨"t4", .assert "t3", none⟩ ]
    isPublic := true }

def p384WalletProgram (p384Pk : ByteArray) : ANFProgram :=
  { contractName := "P384Wallet"
    properties := [{ name := "p384PubKey", type := .byteString, readonly := true, initialValue := some (.bytes p384Pk) }]
    methods := [p384WalletMethod] }

private def p384InitialAnf (p384Pk msg sig : ByteArray) : ANF.Eval.State :=
  { params := [("msg", .vBytes msg), ("sig", .vBytes sig)]
    props := [("p384PubKey", .vBytes p384Pk)] }

private def p384InitialStack (msg sig : ByteArray) : StackState :=
  { stack := [.vBytes sig, .vBytes msg], altstack := [] }

private theorem callBuiltin_verifyECDSA_P384_ok (p384Pk msg sig : ByteArray)
    (hSz : (Crypto.sha256 msg).size ≥ 32) :
    ANF.Eval.callBuiltin? "verifyECDSA_P384" [.vBytes msg, .vBytes sig, .vBytes p384Pk] =
      .ok (some (.vBool (Crypto.verifyECDSA_P384 sig p384Pk msg))) := by
  simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, pure, Except.pure, hSz]

private theorem callBuiltin_verifyECDSA_P384_err (p384Pk msg sig : ByteArray)
    (hSz : ¬ ((Crypto.sha256 msg).size ≥ 32)) :
    ANF.Eval.callBuiltin? "verifyECDSA_P384" [.vBytes msg, .vBytes sig, .vBytes p384Pk] =
      .error .assertFailed := by
  simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hSz]

private theorem p384Wallet_eval_isOk_of_call_ok (p384Pk msg sig : ByteArray) (b : Bool)
    (hCall : ANF.Eval.callBuiltin? "verifyECDSA_P384" [.vBytes msg, .vBytes sig, .vBytes p384Pk] =
      .ok (some (.vBool b))) :
    (ANF.Eval.evalBindingsP (p384WalletProgram p384Pk).methods
      (p384InitialAnf p384Pk msg sig) p384WalletMethod.body).isOk = b := by
  simp only [p384WalletMethod, p384InitialAnf,
    ANF.Eval.evalBindingsP, ANF.Eval.evalValueP, ANF.Eval.lookupRef,
    ANF.Eval.State.addBinding, ANF.Eval.State.resolveRef,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    HOrElse.hOrElse, OrElse.orElse, Option.orElse,
    List.mapM_cons, List.mapM_nil, List.find?, List.filter_nil, List.contains_nil,
    Bool.false_eq_true, ↓reduceIte, Option.map, String.reduceBEq,
    Bind.bind, Except.bind, Pure.pure, Except.pure, hCall]
  cases b <;> rfl

private theorem p384Wallet_eval_isOk_of_call_err (p384Pk msg sig : ByteArray) (e : ANF.Eval.EvalError)
    (hCall : ANF.Eval.callBuiltin? "verifyECDSA_P384" [.vBytes msg, .vBytes sig, .vBytes p384Pk] =
      .error e) :
    (ANF.Eval.evalBindingsP (p384WalletProgram p384Pk).methods
      (p384InitialAnf p384Pk msg sig) p384WalletMethod.body).isOk = false := by
  simp only [p384WalletMethod, p384InitialAnf,
    ANF.Eval.evalBindingsP, ANF.Eval.evalValueP, ANF.Eval.lookupRef,
    ANF.Eval.State.addBinding, ANF.Eval.State.resolveRef,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp,
    HOrElse.hOrElse, OrElse.orElse, Option.orElse,
    List.mapM_cons, List.mapM_nil, List.find?, List.filter_nil, List.contains_nil,
    Bool.false_eq_true, ↓reduceIte, Option.map, String.reduceBEq,
    Bind.bind, Except.bind, Pure.pure, Except.pure, hCall]
  rfl

private theorem p384Wallet_eval_isOk_iff (p384Pk msg sig : ByteArray) :
    (ANF.Eval.evalBindingsP (p384WalletProgram p384Pk).methods
      (p384InitialAnf p384Pk msg sig) p384WalletMethod.body).isOk = true ↔
    ((Crypto.sha256 msg).size ≥ 32 ∧ Crypto.verifyECDSA_P384 sig p384Pk msg = true) := by
  by_cases hSz : (Crypto.sha256 msg).size ≥ 32
  · rw [p384Wallet_eval_isOk_of_call_ok p384Pk msg sig (Crypto.verifyECDSA_P384 sig p384Pk msg)
          (callBuiltin_verifyECDSA_P384_ok p384Pk msg sig hSz)]
    simp [hSz]
  · rw [p384Wallet_eval_isOk_of_call_err p384Pk msg sig .assertFailed
          (callBuiltin_verifyECDSA_P384_err p384Pk msg sig hSz)]
    simp [hSz]

/-- **Wave 51 Headline Theorem 4a (NIST P-384 CNSA Wallet Compiled-Byte Security Iff):**
Universal over ALL `p384Pk msg sig : ByteArray`. Directly on `Pipeline.compileHexSafe`
deployment bytes: BIP-62 `MINIMALDATA`, BIP-62 `CLEANSTACK`, and spending succeeds
**if and only if** `Crypto.verifyECDSA_P384 sig p384Pk msg = true` (with 32-byte SHA-256 digest)! -/
theorem p384Wallet_compileHexSafe_iff
    (p384Pk msg sig : ByteArray) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe (p384WalletProgram p384Pk) = .ok hex)
    (hCF : compSimCFVerifiedB (p384WalletProgram p384Pk) = true)
    (hVer : checkCompileHexCompleteCF (p384WalletProgram p384Pk) = true) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes (p384InitialStack msg sig) = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (scriptAcceptsClean
          (Pipeline.Soundness.runParsedBytes bytes (p384InitialStack msg sig)) = true ↔
        ((Crypto.sha256 msg).size ≥ 32 ∧ Crypto.verifyECDSA_P384 sig p384Pk msg = true)) := by
  have hPub : (p384WalletProgram p384Pk).methods.filter (·.isPublic) = [p384WalletMethod] := rfl
  have hΓ0 : initialParamTypes? p384WalletMethod.params =
      some [("msg", .tBytes), ("sig", .tBytes)] := rfl
  have hInv : StackInv (p384WalletMethod.params.map (fun q => some q.name)).reverse
      (p384InitialAnf p384Pk msg sig) (p384InitialStack msg sig) := by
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
      | succ _ => simp [p384WalletMethod] at hi
  have hT : TypedEnv [("msg", .tBytes), ("sig", .tBytes)] (p384InitialAnf p384Pk msg sig) := by
    intro nm τ ht
    change ([("msg", ValType.tBytes), ("sig", ValType.tBytes)].find? (·.fst == nm)).map Prod.snd = some τ at ht
    simp only [List.find?] at ht
    split at ht
    · rename_i hEq; have hNm : nm = "msg" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
      exact ⟨.vBytes msg, rfl, trivial⟩
    · split at ht
      · rename_i hEq; have hNm : nm = "sig" := (beq_iff_eq.mp hEq).symm; subst hNm; cases ht
        exact ⟨.vBytes sig, rfl, trivial⟩
      · simp at ht
  have hProps : PropsMatch (p384WalletProgram p384Pk).properties (p384InitialAnf p384Pk msg sig) := by
    intro n prop hp
    change ([({ name := "p384PubKey", type := .byteString, readonly := true,
                initialValue := some (.bytes p384Pk) } : ANFProperty)].find? (·.name = n)) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i hEq; have hN : n = "p384PubKey" := (decide_eq_true_eq.mp hEq).symm; subst hN; cases hp
      exact ⟨.vBytes p384Pk, rfl, rfl⟩
    · simp at hp
  have hParams : ParamsBound (p384WalletMethod.params.map (·.name)) (p384InitialAnf p384Pk msg sig) := by
    intro nm hnm
    change nm ∈ ["msg", "sig"] at hnm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hnm
    rcases hnm with rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hGates : ParamsSatisfyGates (p384WalletProgram p384Pk) p384WalletMethod (p384InitialStack msg sig) := by
    intro i hi
    match i with
    | 0 => exact ⟨.vBytes msg, rfl, trivial⟩
    | 1 => exact ⟨.vBytes sig, rfl, trivial⟩
    | _ + 2 => simp [p384WalletMethod] at hi; omega
  obtain ⟨bytes, hHex, hMin, hAcc, hShape⟩ :=
    compileHexSafe_complete_cf_acceptAgreesClean
      (p384WalletProgram p384Pk) p384WalletMethod [("msg", .tBytes), ("sig", .tBytes)]
      hex (p384InitialAnf p384Pk msg sig) (p384InitialStack msg sig)
      hCompileHex hCF hVer hPub hΓ0 hInv rfl hT hProps hParams hGates
  exact ⟨bytes, hHex, hMin, hShape,
    (acceptAgreesClean_iff_f2 hAcc).trans (p384Wallet_eval_isOk_iff p384Pk msg sig)⟩

/-- **Wave 51 Headline Theorem 4b (NIST P-384 Forgery Rejection):**
Any forged P-384 ECDSA signature (`Crypto.verifyECDSA_P384 sig p384Pk msg = false`) is
unconditionally rejected by the compiled Bitcoin Script bytes under `CLEANSTACK`! -/
theorem p384Wallet_rejects_forgery
    (p384Pk msg sig : ByteArray) (hex : String)
    (hCompileHex : Pipeline.compileHexSafe (p384WalletProgram p384Pk) = .ok hex)
    (hCF : compSimCFVerifiedB (p384WalletProgram p384Pk) = true)
    (hVer : checkCompileHexCompleteCF (p384WalletProgram p384Pk) = true)
    (hForge : Crypto.verifyECDSA_P384 sig p384Pk msg = false) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes (p384InitialStack msg sig)) = false := by
  obtain ⟨bytes, hHex, _, _, hIff⟩ := p384Wallet_compileHexSafe_iff p384Pk msg sig hex hCompileHex hCF hVer
  refine ⟨bytes, hHex, ?_⟩
  cases hR : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes (p384InitialStack msg sig)) with
  | false => rfl
  | true =>
      have hOk := (hIff.mp hR).2
      rw [hForge] at hOk; cases hOk

/-! ## 5. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms slhDsaWallet_compileHexSafe_iff
#audit_axioms slhDsaWallet_rejects_forgery
#audit_axioms schnorrZkp_compileHexSafe_iff
#audit_axioms schnorrZkp_rejects_bad_proof
#audit_axioms rabinOracle_compileHexSafe_iff
#audit_axioms rabinOracle_rejects_forgery_or_bad_bounds
#audit_axioms p384Wallet_compileHexSafe_iff
#audit_axioms p384Wallet_rejects_forgery

end FlagshipSecurityInvariants2
end CompSim
end RunarVerification.Stack
