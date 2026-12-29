import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Stack.CompSim.StatefulConsensusHardening
import RunarVerification.AxiomAuditCmd

/-!
# Wave 27: Contract-Level Security Invariants Proven Directly Over Compiled Bitcoin Script Bytes

Machine-checked, **zero-compiler-axiom**, **zero-`sorry`**, **zero-`native_decide`**
formal proofs of **contract-level safety invariants directly on the compiled Bitcoin
Script byte sequences** (under BIP-62 `CLEANSTACK` + `MINIMALDATA`):

1. **Universal P2PKH Authorization Invariant (`p2pkh_compiled_cleanAccept_iff_authorized`):**
   For **every** public-key hash `pkh : ByteArray`, every compiled locking script `bytes`
   produced by `Pipeline.compileSafe (lowerContract (p2pkhContract pkh)) = .ok bytes`
   passing the verified certificate checks, and **every** witness `(sig, pubKey : ByteArray)`:
   * `scriptAcceptsClean (runParsedBytes bytes ⟨[.vBytes pubKey, .vBytes sig], []⟩) = true`
     **if and only if** `Crypto.hash160 pubKey = pkh ∧ Crypto.checkSig sig pubKey = true`.
   * Corollaries `p2pkh_compiled_rejects_wrong_pubkey` and `p2pkh_compiled_rejects_bad_sig`.
   * Compile-time `#guard` witnesses confirm every precondition + BIP-62 `MINIMALDATA` on
     the concrete 20-byte `p2pkhSampleHash` instance.

2. **Universal Multi-Method Dual-Key Escrow Dispatch Invariants (`dualAuth_*`):**
   For **every** pair of public keys `(ownerKey, backupKey : ByteArray)`, every compiled
   locking script `bytes` of `dualAuthContract ownerKey backupKey`, and **every** witness `sig`:
   * `dualAuth_invalid_selector_cleanRejects`: Every out-of-range selector
     `sel < 0 ∨ sel ≥ 2` is rejected under BIP-62 `CLEANSTACK` (`= false`).
   * `dualAuth_sel0_cleanAccept_iff_owner`: Selector `0` accepts `sig` under `CLEANSTACK`
     **if and only if** `Crypto.checkSig sig ownerKey = true`.
   * `dualAuth_sel1_cleanAccept_iff_backup`: Selector `1` accepts `sig` under `CLEANSTACK`
     **if and only if** `Crypto.checkSig sig backupKey = true`.
   * Compile-time `#guard` witnesses confirm every precondition + BIP-62 `MINIMALDATA` on
     the concrete 33-byte `dualAuthSampleOwner` / `dualAuthSampleBackup` instance.

3. **Stateful Counter Monotonicity & Covenant Transition Invariant (`counter_compiled_cleanAccept_implies_monotonic_transition`):**
   For `Frontend.astStatefulCounterSingle` (`count : bigint`, `@sighash SINGLE|FORKID`,
   `public increment() { this.count = this.count + 1n; }`) compiled to `bytes`:
   Under `PushTxOracleConsistent 67`, for **every** `codePart`, **every** spending preimage
   `pre`, **every** `newAmount`, and **every** initial stack satisfying `StatefulEntryInv`,
   acceptance by the compiled Bitcoin Script bytes under BIP-62 `CLEANSTACK` implies:
   1. **OP_PUSH_TX preimage validity:** `Crypto.checkPreimage pre = true`
   2. **Sighash lock (`SINGLE|FORKID`):** `Crypto.extractSigHashType pre = 67`
   3. **F-024 value preservation:** `newAmount ≥ Crypto.extractAmount pre`
   4. **Strict monotonic state transition (`count ↦ count + 1`):** the input state
      deserializes to some `oldCount : Int`, the post-state encodes `oldCount + 1`
      (`oldCount + 1 > oldCount`), and `Crypto.hash256 outBytes = Crypto.extractOutputHash pre`
      for `outBytes := computeStateOutputChecked codePart stateBytes newAmount`!

All headline theorems are gated by `#audit_axioms` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack.CompSim.ContractInvariants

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

/-! ## 1. Universal P2PKH Authorization Invariant Over Compiled Bitcoin Script Bytes -/

/-- The public `unlock` method of a standard P2PKH contract. -/
def p2pkhUnlockMethod : MethodAST :=
  { name := "unlock"
    params := [{ name := "sig", type := .sig }, { name := "pubKey", type := .pubKey }]
    body :=
      [ .assert (.binOp "===" (.call "hash160" [.var "pubKey"]) (.prop "pubKeyHash") (some "bytes"))
      , .assert (.call "checkSig" [.var "sig", .var "pubKey"]) ]
    isPublic := true }

/-- Core AST of a standard P2PKH contract parameterized by ANY expected 20-byte `pkh`. -/
def p2pkhContract (pkh : ByteArray) : ContractAST :=
  { contractName := "VerifiedP2PKH"
    properties :=
      [ { name := "pubKeyHash", type := .ripemd160, readonly := true,
          initialValue := some (.bytes pkh) } ]
    methods := [p2pkhUnlockMethod] }

private theorem byteArray_toList_eq_iff (a b : ByteArray) :
    a.toList = b.toList ↔ a = b := by
  constructor
  · intro h
    rw [byteArray_toList_eq_data_toList, byteArray_toList_eq_data_toList] at h
    cases a; cases b
    simp only at h
    congr 1
    exact Array.ext' h
  · intro h; subst h; rfl

private theorem p2pkh_ast_eval_ok_iff (pkh sig pubKey : ByteArray) :
    (evalMethodAST Lower.defaultInlineBudget (p2pkhContract pkh) p2pkhUnlockMethod
      [("sig", .vBytes sig), ("pubKey", .vBytes pubKey)]
      [("pubKeyHash", .vBytes pkh)]).isOk = true ↔
    (Crypto.hash160 pubKey = pkh ∧ Crypto.checkSig sig pubKey = true) := by
  have hCall1 : callBuiltin? "hash160" [.vBytes pubKey] = .ok (some (.vBytes (Crypto.hash160 pubKey))) := rfl
  have hBin1 : evalBinOp "===" (.vBytes (Crypto.hash160 pubKey)) (.vBytes pkh) (some "bytes") =
      .ok (.vBool (decide ((Crypto.hash160 pubKey).toList = pkh.toList))) := rfl
  have hCall2 : callBuiltin? "checkSig" [.vBytes sig, .vBytes pubKey] =
      .ok (some (.vBool (Crypto.checkSig sig pubKey))) := rfl
  unfold evalMethodAST p2pkhContract p2pkhUnlockMethod
  dsimp only
  simp only [evalStmtsFuel, evalStmtFuel, evalExprFuel, evalExprsFuel,
    ASTState.lookupLocal, ASTState.lookupParam, ASTState.lookupProp,
    List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind]
  rw [hCall1]; dsimp only
  rw [hBin1]; dsimp only
  cases hHash : decide ((Crypto.hash160 pubKey).toList = pkh.toList)
  · simp only [decide_eq_false_iff_not] at hHash
    simp only [Except.isOk, Except.toBool, Bool.false_eq_true, false_iff, not_and]
    intro hEq _; exact hHash ((byteArray_toList_eq_iff _ _).mpr hEq)
  · simp only [decide_eq_true_eq] at hHash
    have hEq : Crypto.hash160 pubKey = pkh := (byteArray_toList_eq_iff _ _).mp hHash
    simp only [List.find?, String.reduceBEq]
    rw [hCall2]; dsimp only
    cases hSig : Crypto.checkSig sig pubKey <;> simp [hEq, Except.isOk, Except.toBool]

/-- **Wave 27 Headline Theorem 1 (Universal P2PKH Authorization Invariant Over Compiled Bitcoin Script Bytes):**
For ANY expected `pkh : ByteArray`, ANY compiled locking script `bytes` emitted by
`Pipeline.compileSafe (lowerContract (p2pkhContract pkh)) = .ok bytes` passing the verified
certificate checks, and ANY witness `(sig, pubKey : ByteArray)`, the compiled Bitcoin Script
bytes accept under BIP-62 `CLEANSTACK` (`scriptAcceptsClean = true`) **if and only if**
`Crypto.hash160 pubKey = pkh ∧ Crypto.checkSig sig pubKey = true`. -/
theorem p2pkh_compiled_cleanAccept_iff_authorized
    (pkh bytes sig pubKey : ByteArray)
    (hWF : checkContractASTWF (p2pkhContract pkh) = true)
    (hVer : compSimCFFuelVerifiedB (lowerContract (p2pkhContract pkh)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod (lowerContract (p2pkhContract pkh)).methods
          (lowerContract (p2pkhContract pkh)).properties
          (lowerMethod p2pkhUnlockMethod)).ops))
      p2pkhUnlockMethod.params.length = true)
    (hComp : Pipeline.compileSafe (lowerContract (p2pkhContract pkh)) = .ok bytes) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes pubKey, .vBytes sig], altstack := [] }) = true ↔
    (Crypto.hash160 pubKey = pkh ∧ Crypto.checkSig sig pubKey = true) := by
  let initAnf : ANF.Eval.State :=
    { params := [("sig", .vBytes sig), ("pubKey", .vBytes pubKey)],
      props := [("pubKeyHash", .vBytes pkh)] }
  let initStk : StackState := { stack := [.vBytes pubKey, .vBytes sig], altstack := [] }
  have hInv : StackInv (p2pkhUnlockMethod.params.map (fun q => some q.name)).reverse initAnf initStk := by
    refine ⟨rfl, ?_, rfl⟩
    intro i name hi
    cases i with
    | zero =>
        change some (some "pubKey") = some (some name) at hi
        injection hi with h1; injection h1 with h2; subst h2; rfl
    | succ j =>
        cases j with
        | zero =>
            change some (some "sig") = some (some name) at hi
            injection hi with h1; injection h1 with h2; subst h2; rfl
        | succ k => simp [p2pkhUnlockMethod] at hi
  have hT : TypedEnv [("sig", .tBytes), ("pubKey", .tBytes)] initAnf := by
    intro nm t ht
    simp only [lookupType, List.find?] at ht
    split at ht
    · rename_i hEq
      have hNm : nm = "sig" := (beq_iff_eq.mp hEq).symm
      subst hNm; cases ht
      exact ⟨.vBytes sig, rfl, trivial⟩
    · split at ht
      · rename_i hEq2
        have hNm : nm = "pubKey" := (beq_iff_eq.mp hEq2).symm
        subst hNm; cases ht
        exact ⟨.vBytes pubKey, rfl, trivial⟩
      · simp at ht
  have hProps : PropsMatch (p2pkhContract pkh).properties initAnf := by
    intro n prop hp
    change ([({ name := "pubKeyHash", type := .ripemd160, readonly := true,
                initialValue := some (.bytes pkh) } : ANFProperty)].find? (·.name = n)) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i hEq
      have hN : n = "pubKeyHash" := (decide_eq_true_eq.mp hEq).symm
      subst hN; cases hp
      exact ⟨.vBytes pkh, rfl, rfl⟩
    · simp at hp
  have hParams : ParamsBound (p2pkhUnlockMethod.params.map (·.name)) initAnf := by
    intro nm hnm
    change nm ∈ ["sig", "pubKey"] at hnm
    simp at hnm
    rcases hnm with rfl | rfl <;> exact ⟨rfl, rfl⟩
  have hMain :=
    ast_to_script_cf_cleanStack_acceptAgrees (p2pkhContract pkh) p2pkhUnlockMethod
      [("sig", .tBytes), ("pubKey", .tBytes)] bytes initAnf initStk
      hWF rfl hVer hClean rfl hComp hInv rfl hT hProps hParams
  have hAgr := hMain.1
  unfold acceptAgreesClean at hAgr
  rw [toOption_isSome_eq_isOk] at hAgr
  rw [← hAgr]
  exact p2pkh_ast_eval_ok_iff pkh sig pubKey

/-- Corollary: any public key whose `hash160` does not match `pkh` is rejected by the
compiled P2PKH Bitcoin Script bytes under BIP-62 `CLEANSTACK`. -/
theorem p2pkh_compiled_rejects_wrong_pubkey
    (pkh bytes sig pubKey : ByteArray)
    (hWF : checkContractASTWF (p2pkhContract pkh) = true)
    (hVer : compSimCFFuelVerifiedB (lowerContract (p2pkhContract pkh)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod (lowerContract (p2pkhContract pkh)).methods
          (lowerContract (p2pkhContract pkh)).properties
          (lowerMethod p2pkhUnlockMethod)).ops))
      p2pkhUnlockMethod.params.length = true)
    (hComp : Pipeline.compileSafe (lowerContract (p2pkhContract pkh)) = .ok bytes)
    (hNe : Crypto.hash160 pubKey ≠ pkh) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes pubKey, .vBytes sig], altstack := [] }) = false := by
  cases h : scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes pubKey, .vBytes sig], altstack := [] })
  · rfl
  · exact absurd ((p2pkh_compiled_cleanAccept_iff_authorized pkh bytes sig pubKey hWF hVer hClean hComp).mp h).1 hNe

/-- Corollary: any invalid signature is rejected by the compiled P2PKH Bitcoin Script bytes
under BIP-62 `CLEANSTACK`. -/
theorem p2pkh_compiled_rejects_bad_sig
    (pkh bytes sig pubKey : ByteArray)
    (hWF : checkContractASTWF (p2pkhContract pkh) = true)
    (hVer : compSimCFFuelVerifiedB (lowerContract (p2pkhContract pkh)) = true)
    (hClean : checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps
        (Lower.lowerMethod (lowerContract (p2pkhContract pkh)).methods
          (lowerContract (p2pkhContract pkh)).properties
          (lowerMethod p2pkhUnlockMethod)).ops))
      p2pkhUnlockMethod.params.length = true)
    (hComp : Pipeline.compileSafe (lowerContract (p2pkhContract pkh)) = .ok bytes)
    (hBad : Crypto.checkSig sig pubKey = false) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes pubKey, .vBytes sig], altstack := [] }) = false := by
  cases h : scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBytes pubKey, .vBytes sig], altstack := [] })
  · rfl
  · have hSig := ((p2pkh_compiled_cleanAccept_iff_authorized pkh bytes sig pubKey hWF hVer hClean hComp).mp h).2
    rw [hBad] at hSig; cases hSig

/-- Concrete 20-byte sample hash witnessing all preconditions of Theorem 1 via `#guard`. -/
def p2pkhSampleHash : ByteArray :=
  ByteArray.mk (Array.replicate 20 0x42)

#guard checkContractASTWF (p2pkhContract p2pkhSampleHash) == true
#guard compSimCFFuelVerifiedB (lowerContract (p2pkhContract p2pkhSampleHash)) == true
#guard checkCleanStackOps
  (foldPushRollPick (Pipeline.peepholeMethodOps
    (Lower.lowerMethod (lowerContract (p2pkhContract p2pkhSampleHash)).methods
      (lowerContract (p2pkhContract p2pkhSampleHash)).properties
      (lowerMethod p2pkhUnlockMethod)).ops))
  p2pkhUnlockMethod.params.length == true
#guard match Pipeline.compileSafe (lowerContract (p2pkhContract p2pkhSampleHash)) with
  | .ok bs => checkMinimalDataBytes bs.toList
  | .error _ => false

/-! ## 2. Universal Multi-Method Dual-Key Escrow Dispatch Invariants Over Compiled Script Bytes -/

/-- 2-method dual-key contract parameterized by ANY `(ownerKey, backupKey : ByteArray)`. -/
def dualAuthContract (ownerKey backupKey : ByteArray) : ContractAST :=
  { contractName := "VerifiedDualAuth"
    properties :=
      [ { name := "owner", type := .pubKey, readonly := true, initialValue := some (.bytes ownerKey) }
      , { name := "backup", type := .pubKey, readonly := true, initialValue := some (.bytes backupKey) } ]
    methods :=
      [ { name := "spendOwner"
          params := [{ name := "sig", type := .sig }]
          body := [.assert (.call "checkSig" [.var "sig", .prop "owner"])]
          isPublic := true }
      , { name := "spendBackup"
          params := [{ name := "sig", type := .sig }]
          body := [.assert (.call "checkSig" [.var "sig", .prop "backup"])]
          isPublic := true } ] }

/-- Lowered ANF program for `dualAuthContract`. -/
def dualAuthAnf (ownerKey backupKey : ByteArray) : ANFProgram :=
  lowerContract (dualAuthContract ownerKey backupKey)

private theorem dualAuth_pub_len (ownerKey backupKey : ByteArray) :
    ((dualAuthAnf ownerKey backupKey).methods.filter (·.isPublic)).length = 2 := rfl

/-- **Wave 27 Headline Theorem 2a (Universal Multi-Method Dispatch Selector Safety):**
For ANY `(ownerKey, backupKey)` and ANY compiled locking script `bytes` of
`dualAuthContract ownerKey backupKey`, every out-of-range method selector (`sel < 0 ∨ sel ≥ 2`)
is rejected under BIP-62 `CLEANSTACK`. -/
theorem dualAuth_invalid_selector_cleanRejects
    (ownerKey backupKey bytes : ByteArray)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ 2) (restStack : StackState)
    (hVer : compSimDispatchVerifiedB (dualAuthAnf ownerKey backupKey) = true)
    (hComp : Pipeline.compileSafe (dualAuthAnf ownerKey backupKey) = .ok bytes) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { restStack with stack := .vBigint sel :: restStack.stack }) = false := by
  exact compileSafe_compSim_dispatch_invalid_selector_cleanRejects
    (dualAuthAnf ownerKey backupKey) bytes sel
    (by rw [dualAuth_pub_len]; exact hOut) restStack hVer hComp

private theorem dualAuth_eval0_iff (ownerKey backupKey sig : ByteArray) :
    (evalBindingsP (dualAuthAnf ownerKey backupKey).methods
      { params := [("sig", .vBytes sig)],
        props := [("owner", .vBytes ownerKey), ("backup", .vBytes backupKey)] }
      (((dualAuthAnf ownerKey backupKey).methods.filter (·.isPublic))[0]'(by rw [dualAuth_pub_len]; omega)).body).isOk = true ↔
    Crypto.checkSig sig ownerKey = true := by
  have hBody :
      (((dualAuthAnf ownerKey backupKey).methods.filter (·.isPublic))[0]'(by rw [dualAuth_pub_len]; omega)).body =
      [ ⟨"t0", .loadParam "sig", none⟩
      , ⟨"t1", .loadProp "owner", none⟩
      , ⟨"t2", .call "checkSig" ["t0", "t1"], none⟩
      , ⟨"t3", .assert "t2", none⟩ ] := rfl
  have hCall : callBuiltin? "checkSig" [.vBytes sig, .vBytes ownerKey] =
      .ok (some (.vBool (Crypto.checkSig sig ownerKey))) := rfl
  rw [hBody]
  simp only [evalBindingsP, evalValueP, lookupRef, List.mapM, List.mapM.loop, List.reverse, List.reverseAux,
    ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp, ANF.Eval.State.resolveRef,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.addBinding,
    List.find?, List.filter_nil, List.contains_nil, Bool.false_eq_true, ↓reduceIte,
    Option.map, HOrElse.hOrElse, OrElse.orElse, Option.orElse, String.reduceBEq,
    Bind.bind, Except.bind, Pure.pure, Except.pure]
  rw [hCall]
  cases Crypto.checkSig sig ownerKey <;> simp [Except.isOk, Except.toBool]

private theorem dualAuth_eval1_iff (ownerKey backupKey sig : ByteArray) :
    (evalBindingsP (dualAuthAnf ownerKey backupKey).methods
      { params := [("sig", .vBytes sig)],
        props := [("owner", .vBytes ownerKey), ("backup", .vBytes backupKey)] }
      (((dualAuthAnf ownerKey backupKey).methods.filter (·.isPublic))[1]'(by rw [dualAuth_pub_len]; omega)).body).isOk = true ↔
    Crypto.checkSig sig backupKey = true := by
  have hBody :
      (((dualAuthAnf ownerKey backupKey).methods.filter (·.isPublic))[1]'(by rw [dualAuth_pub_len]; omega)).body =
      [ ⟨"t0", .loadParam "sig", none⟩
      , ⟨"t1", .loadProp "backup", none⟩
      , ⟨"t2", .call "checkSig" ["t0", "t1"], none⟩
      , ⟨"t3", .assert "t2", none⟩ ] := rfl
  have hCall : callBuiltin? "checkSig" [.vBytes sig, .vBytes backupKey] =
      .ok (some (.vBool (Crypto.checkSig sig backupKey))) := rfl
  rw [hBody]
  simp only [evalBindingsP, evalValueP, lookupRef, List.mapM, List.mapM.loop, List.reverse, List.reverseAux,
    ANF.Eval.State.lookupParam, ANF.Eval.State.lookupProp, ANF.Eval.State.resolveRef,
    ANF.Eval.State.lookupBinding, ANF.Eval.State.addBinding,
    List.find?, List.filter_nil, List.contains_nil, Bool.false_eq_true, ↓reduceIte,
    Option.map, HOrElse.hOrElse, OrElse.orElse, Option.orElse, String.reduceBEq,
    Bind.bind, Except.bind, Pure.pure, Except.pure]
  rw [hCall]
  cases Crypto.checkSig sig backupKey <;> simp [Except.isOk, Except.toBool]

private theorem dualAuth_shared_invs (ownerKey backupKey sig : ByteArray) :
    let initAnf : ANF.Eval.State :=
      { params := [("sig", .vBytes sig)],
        props := [("owner", .vBytes ownerKey), ("backup", .vBytes backupKey)] }
    let initStk : StackState := { stack := [.vBytes sig], altstack := [] }
    StackInv [some "sig"] initAnf initStk ∧
    TypedEnv [("sig", .tBytes)] initAnf ∧
    PropsMatch (dualAuthAnf ownerKey backupKey).properties initAnf ∧
    ParamsBound ["sig"] initAnf := by
  refine ⟨⟨rfl, ?_, rfl⟩, ?_, ?_, ?_⟩
  · intro i name hi
    cases i with
    | zero =>
        change some (some "sig") = some (some name) at hi
        injection hi with h1; injection h1 with h2; subst h2; rfl
    | succ k => simp at hi
  · intro nm t ht
    simp only [lookupType, List.find?] at ht
    split at ht
    · rename_i hEq
      have hNm : nm = "sig" := (beq_iff_eq.mp hEq).symm
      subst hNm; cases ht
      exact ⟨.vBytes sig, rfl, trivial⟩
    · simp at ht
  · intro n prop hp
    change ([({ name := "owner", type := .pubKey, readonly := true, initialValue := some (.bytes ownerKey) } : ANFProperty),
             ({ name := "backup", type := .pubKey, readonly := true, initialValue := some (.bytes backupKey) } : ANFProperty)].find?
              (·.name = n)) = some prop at hp
    simp only [List.find?] at hp
    split at hp
    · rename_i hEq
      have hN : n = "owner" := (decide_eq_true_eq.mp hEq).symm
      subst hN; cases hp
      exact ⟨.vBytes ownerKey, rfl, rfl⟩
    · split at hp
      · rename_i hEq2
        have hN : n = "backup" := (decide_eq_true_eq.mp hEq2).symm
        subst hN; cases hp
        exact ⟨.vBytes backupKey, rfl, rfl⟩
      · simp at hp
  · intro nm hnm
    simp at hnm; subst hnm; exact ⟨rfl, rfl⟩

/-- **Wave 27 Headline Theorem 2b (Selector `0` Enforces Owner Authorization Over Compiled Script Bytes):**
With method selector `0` on top of witness `sig`, the compiled locking script `bytes`
accepts under BIP-62 `CLEANSTACK` **if and only if** `Crypto.checkSig sig ownerKey = true`. -/
theorem dualAuth_sel0_cleanAccept_iff_owner
    (ownerKey backupKey bytes sig : ByteArray)
    (hVer : compSimDispatchVerifiedB (dualAuthAnf ownerKey backupKey) = true)
    (hComp : Pipeline.compileSafe (dualAuthAnf ownerKey backupKey) = .ok bytes)
    (hClean0 :
      let m := ((dualAuthAnf ownerKey backupKey).methods.filter (·.isPublic))[0]'(by rw [dualAuth_pub_len]; omega)
      checkCleanStackOps
        (foldPushRollPick (Pipeline.peepholeMethodOps
          (Lower.lowerMethod (dualAuthAnf ownerKey backupKey).methods
            (dualAuthAnf ownerKey backupKey).properties m).ops))
        m.params.length = true) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBigint 0, .vBytes sig], altstack := [] }) = true ↔
    Crypto.checkSig sig ownerKey = true := by
  let initAnf : ANF.Eval.State :=
    { params := [("sig", .vBytes sig)],
      props := [("owner", .vBytes ownerKey), ("backup", .vBytes backupKey)] }
  let initStk : StackState := { stack := [.vBytes sig], altstack := [] }
  obtain ⟨hInv, hT, hProps, hParams⟩ := dualAuth_shared_invs ownerKey backupKey sig
  have hMain :=
    compileSafe_compSim_dispatch_cleanStack_acceptAgrees
      (dualAuthAnf ownerKey backupKey) bytes 0 (by rw [dualAuth_pub_len]; omega)
      [("sig", .tBytes)] initAnf initStk hVer hComp hClean0 rfl hInv rfl hT hProps hParams
  have hAgr := hMain.1
  unfold acceptAgreesClean at hAgr
  rw [toOption_isSome_eq_isOk] at hAgr
  dsimp only [initStk] at hAgr
  have hZero : Int.ofNat 0 = (0 : Int) := rfl
  rw [hZero] at hAgr
  rw [← hAgr]
  exact dualAuth_eval0_iff ownerKey backupKey sig

/-- **Wave 27 Headline Theorem 2c (Selector `1` Enforces Backup Authorization Over Compiled Script Bytes):**
With method selector `1` on top of witness `sig`, the compiled locking script `bytes`
accepts under BIP-62 `CLEANSTACK` **if and only if** `Crypto.checkSig sig backupKey = true`. -/
theorem dualAuth_sel1_cleanAccept_iff_backup
    (ownerKey backupKey bytes sig : ByteArray)
    (hVer : compSimDispatchVerifiedB (dualAuthAnf ownerKey backupKey) = true)
    (hComp : Pipeline.compileSafe (dualAuthAnf ownerKey backupKey) = .ok bytes)
    (hClean1 :
      let m := ((dualAuthAnf ownerKey backupKey).methods.filter (·.isPublic))[1]'(by rw [dualAuth_pub_len]; omega)
      checkCleanStackOps
        (foldPushRollPick (Pipeline.peepholeMethodOps
          (Lower.lowerMethod (dualAuthAnf ownerKey backupKey).methods
            (dualAuthAnf ownerKey backupKey).properties m).ops))
        m.params.length = true) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { stack := [.vBigint 1, .vBytes sig], altstack := [] }) = true ↔
    Crypto.checkSig sig backupKey = true := by
  let initAnf : ANF.Eval.State :=
    { params := [("sig", .vBytes sig)],
      props := [("owner", .vBytes ownerKey), ("backup", .vBytes backupKey)] }
  let initStk : StackState := { stack := [.vBytes sig], altstack := [] }
  obtain ⟨hInv, hT, hProps, hParams⟩ := dualAuth_shared_invs ownerKey backupKey sig
  have hMain :=
    compileSafe_compSim_dispatch_cleanStack_acceptAgrees
      (dualAuthAnf ownerKey backupKey) bytes 1 (by rw [dualAuth_pub_len]; omega)
      [("sig", .tBytes)] initAnf initStk hVer hComp hClean1 rfl hInv rfl hT hProps hParams
  have hAgr := hMain.1
  unfold acceptAgreesClean at hAgr
  rw [toOption_isSome_eq_isOk] at hAgr
  dsimp only [initStk] at hAgr
  have hOne : Int.ofNat 1 = (1 : Int) := rfl
  rw [hOne] at hAgr
  rw [← hAgr]
  exact dualAuth_eval1_iff ownerKey backupKey sig

/-- Concrete 33-byte sample keys witnessing all preconditions of Theorems 2a–2c via `#guard`. -/
def dualAuthSampleOwner : ByteArray :=
  ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)

def dualAuthSampleBackup : ByteArray :=
  ByteArray.mk (#[0x03] ++ Array.replicate 32 0x22)

#guard compSimDispatchVerifiedB (dualAuthAnf dualAuthSampleOwner dualAuthSampleBackup) == true
#guard match Pipeline.compileSafe (dualAuthAnf dualAuthSampleOwner dualAuthSampleBackup) with
  | .ok bs => checkMinimalDataBytes bs.toList
  | .error _ => false
#guard
  let p := dualAuthAnf dualAuthSampleOwner dualAuthSampleBackup
  let pubs := p.methods.filter (·.isPublic)
  pubs.all fun m =>
    checkCleanStackOps
      (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))
      m.params.length

/-! ## 3. Stateful Counter Monotonicity & Covenant Transition Invariant Over Compiled Script Bytes -/

/-- The single public `increment` method of `astStatefulCounterSingle`. -/
def counterIncrementMethod : SMethodAST :=
  { name := "increment"
    params := []
    body := [.updateProp "count" (.binOp "+" (.prop "count") (.intLit 1) (some "bigint"))]
    isPublic := true
    continuation := .autoSingleForkId }

/-- Extract the four covenant invariants directly from an accepting AST evaluation of
`astStatefulCounterSingle.increment`. -/
private theorem counter_ast_accept_implies_invariants
    (codePart pre : ByteArray) (newAmount : Int) (initProps : List (String × Value))
    (hOk : (evalStatefulMethodAST astStatefulCounterSingle true codePart counterIncrementMethod
      [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)] initProps []).isOk = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldCount : Int) (stateBytes outBytes : ByteArray),
      deserializeStateChecked astStatefulCounterSingle.properties true codePart pre =
        .ok [("count", .vBigint oldCount)] ∧
      serializeStatePropsChecked astStatefulCounterSingle.properties
        { props := [("count", .vBigint (oldCount + 1))] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) ∧
      oldCount + 1 > oldCount := by
  let props := astStatefulCounterSingle.properties
  have hHS : (props.any (fun p => !p.readonly)) = true := rfl
  let s0 : SASTState :=
    { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
      props := initProps, locals := [], outputs := [] }
  have hExp : expandStatefulBody counterIncrementMethod =
      [ .assert (.checkPreimage (.var "txPreimage") (some 67))
      , .assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))
      , .deserializeState (.var "txPreimage")
      , .updateProp "count" (.binOp "+" (.prop "count") (.intLit 1) (some "bigint"))
      , .varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])
      , .assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))
      , .varDecl "___ep_stScr" .getStateScript
      , .varDecl "___ep_stOut"
          (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])
      , .assert (.binOp "===" (.call "hash256" [.var "___ep_stOut"])
          (.call "extractOutputHash" [.var "txPreimage"]) (some "bytes")) ] := rfl
  change (evalSStmts props true codePart astStatefulCounterSingle.methods s0
      (expandStatefulBody counterIncrementMethod)).isOk = true at hOk
  rw [hExp] at hOk
  -- Step 1: checkPreimage (gives `Crypto.checkPreimage pre = true` and `pre.size ≥ 156`)
  rw [evalSStmts.eq_3] at hOk
  cases hSt1 : evalSStmt props true codePart astStatefulCounterSingle.methods s0 (.assert (.checkPreimage (.var "txPreimage") (some 67))) with
  | error e => simp [hSt1, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
  | ok p1 =>
      simp only [hSt1, Bind.bind, Except.bind] at hOk
      have hPreCheck : pre.size ≥ 156 ∧ Crypto.checkPreimage pre = true ∧ p1.2 = s0 := by
        simp only [evalSStmt, evalSExpr, s0, SASTState.lookupLocal, SASTState.lookupParam,
          List.find?, Option.map, String.reduceBEq, Value.asBytes?, Bind.bind, Except.bind] at hSt1
        have hCPDef : Crypto.checkPreimageTx ByteArray.empty pre = Crypto.checkPreimage pre := rfl
        rw [hCPDef] at hSt1
        cases hCP : Crypto.checkPreimage pre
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
      -- Step 2: extractSigHashType === 67
      rw [evalSStmts.eq_3] at hOk
      cases hSt2 : evalSStmt props true codePart astStatefulCounterSingle.methods s0
          (.assert (.binOp "===" (.call "extractSigHashType" [.var "txPreimage"]) (.intLit 67))) with
      | error e => simp [hSt2, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
      | ok p2 =>
          simp only [hSt2, Bind.bind, Except.bind] at hOk
          have hCallSH : callBuiltinStateful? codePart "extractSigHashType" [.vBytes pre] =
              .ok (some (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size)))) := by
            have hNotLt : ¬ (pre.size < 4) := by omega
            have hStarts : ("extractSigHashType" : String).startsWith "extract" = true := by decide +kernel
            unfold callBuiltinStateful?
            rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
          have hSigHash : unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧ p2.2 = s0 := by
            simp only [evalSStmt, evalSExpr, evalSExprs, s0, SASTState.lookupLocal, SASTState.lookupParam,
              List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hSt2
            rw [hCallSH] at hSt2; dsimp only at hSt2
            have hBinSH : evalBinOp "===" (.vBigint (unsignedSliceInt (pre.extract (pre.size - 4) pre.size)))
                (.vBigint 67) none =
                .ok (.vBool (decide (unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67))) := rfl
            rw [hBinSH] at hSt2; dsimp only at hSt2
            cases hEqSH : decide (unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67)
            · rw [hEqSH] at hSt2; cases hSt2
            · rw [hEqSH] at hSt2; simp only [Except.ok.injEq] at hSt2
              exact ⟨of_decide_eq_true hEqSH, by rw [← hSt2]⟩
          obtain ⟨hSH67, hS2Eq⟩ := hSigHash
          rw [hS2Eq] at hOk
          -- Step 3: deserializeState
          rw [evalSStmts.eq_3] at hOk
          cases hSt3 : evalSStmt props true codePart astStatefulCounterSingle.methods s0 (.deserializeState (.var "txPreimage")) with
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
                simp only [props, astStatefulCounterSingle, List.filter, Bool.not_false,
                  hNotLt156, ↓reduceIte, List.foldl, statePropFixedSize, Nat.zero_add] at hDecEq
                split at hDecEq
                · cases hDecEq
                · simp only [splitFixedStateFields, statePropIsNumeric, ↓reduceIte, Except.ok.injEq] at hDecEq
                  exact ⟨_, hDecEq.symm⟩
              obtain ⟨oldCount, rfl⟩ := hDecShape
              rw [hS3Eq] at hOk
              -- Step 4: updateProp "count" (prop "count" + 1)
              let s3 := s0.setProp "count" (.vBigint oldCount)
              have hS3Def : [("count", .vBigint oldCount)].foldl (fun st (nm, val) => st.setProp nm val) s0 = s3 := rfl
              rw [hS3Def] at hOk
              rw [evalSStmts.eq_3] at hOk
              have hSt4 : evalSStmt props true codePart astStatefulCounterSingle.methods s3
                  (.updateProp "count" (.binOp "+" (.prop "count") (.intLit 1) (some "bigint"))) =
                  .ok (none, s3.setProp "count" (.vBigint (oldCount + 1))) := by
                have hLk : s3.lookupProp "count" = some (.vBigint oldCount) := rfl
                have hAdd : evalBinOp "+" (.vBigint oldCount) (.vBigint 1) (some "bigint") =
                    .ok (.vBigint (oldCount + 1)) := rfl
                simp only [evalSStmt, evalSExpr, hLk, hAdd, Bind.bind, Except.bind]
              simp only [hSt4, Bind.bind, Except.bind] at hOk
              let s4 := s3.setProp "count" (.vBigint (oldCount + 1))
              change (evalSStmts props true codePart astStatefulCounterSingle.methods s4 _).isOk = true at hOk
              -- Step 5: varDecl "___ep_inAmt" (extractAmount(txPreimage))
              rw [evalSStmts.eq_3] at hOk
              have hCallA : callBuiltinStateful? codePart "extractAmount" [.vBytes pre] =
                  .ok (some (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                have hNotLt : ¬ (pre.size < 52) := by omega
                have hStarts : ("extractAmount" : String).startsWith "extract" = true := by decide +kernel
                unfold callBuiltinStateful?
                rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
              have hSt5 : evalSStmt props true codePart astStatefulCounterSingle.methods s4
                  (.varDecl "___ep_inAmt" (.call "extractAmount" [.var "txPreimage"])) =
                  .ok (none, s4.setLocal "___ep_inAmt" (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := by
                simp only [evalSStmt, evalSExpr, evalSExprs, s4, s3, s0, SASTState.setProp,
                  SASTState.lookupLocal, SASTState.lookupParam,
                  List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS]
                rw [hCallA]
              simp only [hSt5, Bind.bind, Except.bind] at hOk
              let s5 := s4.setLocal "___ep_inAmt" (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))
              change (evalSStmts props true codePart astStatefulCounterSingle.methods s5 _).isOk = true at hOk
              -- Step 6: assert(_newAmount >= ___ep_inAmt)
              rw [evalSStmts.eq_3] at hOk
              cases hSt6 : evalSStmt props true codePart astStatefulCounterSingle.methods s5
                  (.assert (.binOp ">=" (.var "_newAmount") (.var "___ep_inAmt"))) with
              | error e => simp [hSt6, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
              | ok p6 =>
                  simp only [hSt6, Bind.bind, Except.bind] at hOk
                  have hAmtGe : newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧ p6.2 = s5 := by
                    have hGe : evalBinOp ">=" (.vBigint newAmount)
                        (.vBigint (decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)))) none =
                        .ok (.vBool (decide (newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))))) := rfl
                    simp only [evalSStmt, evalSExpr, s5, s4, s3, s0, SASTState.setLocal, SASTState.setProp,
                      SASTState.lookupLocal, SASTState.lookupParam,
                      List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind] at hSt6
                    rw [hGe] at hSt6; dsimp only at hSt6
                    cases hCmp : decide (newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)))
                    · rw [hCmp] at hSt6; cases hSt6
                    · rw [hCmp] at hSt6; simp only [Except.ok.injEq] at hSt6
                      exact ⟨of_decide_eq_true hCmp, by rw [← hSt6]; rfl⟩
                  obtain ⟨hNewAmtGe, hS6Eq⟩ := hAmtGe
                  rw [hS6Eq] at hOk
                  -- Step 7: varDecl "___ep_stScr" getStateScript
                  rw [evalSStmts.eq_3] at hOk
                  cases hSt7 : evalSStmt props true codePart astStatefulCounterSingle.methods s5 (.varDecl "___ep_stScr" .getStateScript) with
                  | error e => simp [hSt7, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                  | ok p7 =>
                      simp only [hSt7, Bind.bind, Except.bind] at hOk
                      have hScr : ∃ stateBytes,
                          serializeStatePropsChecked props s5.toPropsOnlyAnf = .ok stateBytes ∧
                          p7.2 = s5.setLocal "___ep_stScr" (.vBytes stateBytes) := by
                        simp only [evalSStmt, evalSExpr, Bind.bind, Except.bind] at hSt7
                        cases hSer : serializeStatePropsChecked props s5.toPropsOnlyAnf with
                        | error e => rw [hSer] at hSt7; cases hSt7
                        | ok sb => rw [hSer] at hSt7; simp only [Except.ok.injEq] at hSt7; exact ⟨sb, rfl, by rw [← hSt7]⟩
                      obtain ⟨stateBytes, hSerEq, hS7Eq⟩ := hScr
                      have hSerCanon :
                          serializeStatePropsChecked props { props := [("count", .vBigint (oldCount + 1))] } = .ok stateBytes := by
                        exact hSerEq
                      rw [hS7Eq] at hOk
                      let s7 := s5.setLocal "___ep_stScr" (.vBytes stateBytes)
                      change (evalSStmts props true codePart astStatefulCounterSingle.methods s7 _).isOk = true at hOk
                      -- Step 8: varDecl "___ep_stOut" (computeStateOutput(txPreimage, ___ep_stScr, _newAmount))
                      rw [evalSStmts.eq_3] at hOk
                      cases hSt8 : evalSStmt props true codePart astStatefulCounterSingle.methods s7
                          (.varDecl "___ep_stOut"
                            (.call "computeStateOutput" [.var "txPreimage", .var "___ep_stScr", .var "_newAmount"])) with
                      | error e => simp [hSt8, Bind.bind, Except.bind, Except.isOk, Except.toBool] at hOk
                      | ok p8 =>
                          simp only [hSt8, Bind.bind, Except.bind] at hOk
                          have hCallCSO :
                              callBuiltinStateful? codePart "computeStateOutput"
                                [.vBytes pre, .vBytes stateBytes, .vBigint newAmount] =
                              (do let ob ← computeStateOutputChecked codePart stateBytes newAmount
                                  Except.ok (some (.vBytes ob))) := by
                            have hNotStarts : ("computeStateOutput" : String).startsWith "extract" = false := by decide +kernel
                            unfold callBuiltinStateful?
                            rw [hNotStarts]; rfl
                          have hOut : ∃ outBytes,
                              computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
                              p8.2 = s7.setLocal "___ep_stOut" (.vBytes outBytes) := by
                            simp only [evalSStmt, evalSExpr, evalSExprs, s7, s5, s4, s3, s0,
                              SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, SASTState.lookupParam,
                              List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hSt8
                            rw [hCallCSO] at hSt8; dsimp only [Bind.bind, Except.bind] at hSt8
                            cases hCSO : computeStateOutputChecked codePart stateBytes newAmount with
                            | error e => rw [hCSO] at hSt8; cases hSt8
                            | ok ob => rw [hCSO] at hSt8; simp only [Except.ok.injEq] at hSt8; exact ⟨ob, rfl, by rw [← hSt8]; rfl⟩
                          obtain ⟨outBytes, hOutEq, hS8Eq⟩ := hOut
                          rw [hS8Eq] at hOk
                          let s8 := s7.setLocal "___ep_stOut" (.vBytes outBytes)
                          change (evalSStmts props true codePart astStatefulCounterSingle.methods s8 _).isOk = true at hOk
                          -- Step 9: assert(hash256(___ep_stOut) === extractOutputHash(txPreimage))
                          rw [evalSStmts.eq_2] at hOk
                          have hCallH : callBuiltinStateful? codePart "hash256" [.vBytes outBytes] =
                              .ok (some (.vBytes (Crypto.hash256 outBytes))) := by
                            have hNotStarts : ("hash256" : String).startsWith "extract" = false := by decide +kernel
                            unfold callBuiltinStateful?
                            rw [hNotStarts]; rfl
                          have hCallOH : callBuiltinStateful? codePart "extractOutputHash" [.vBytes pre] =
                              .ok (some (.vBytes (pre.extract (pre.size - 40) (pre.size - 8)))) := by
                            have hNotLt : ¬ (pre.size < 40) := by omega
                            have hStarts : ("extractOutputHash" : String).startsWith "extract" = true := by decide +kernel
                            unfold callBuiltinStateful?
                            rw [hStarts]; simp only [↓reduceIte, evalExtractor?, valueAsBytesNum?, hNotLt, ↓reduceIte]
                          have hBinH : evalBinOp "===" (.vBytes (Crypto.hash256 outBytes))
                              (.vBytes (pre.extract (pre.size - 40) (pre.size - 8))) (some "bytes") =
                              .ok (.vBool (decide ((Crypto.hash256 outBytes).toList = (pre.extract (pre.size - 40) (pre.size - 8)).toList))) := rfl
                          have hHashMatch : Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) := by
                            simp only [evalSStmt, evalSExpr, evalSExprs, s8, s7, s5, s4, s3, s0,
                              SASTState.setLocal, SASTState.setProp, SASTState.lookupLocal, SASTState.lookupParam,
                              List.find?, Option.map, String.reduceBEq, Bind.bind, Except.bind, hHS] at hOk
                            rw [hCallH] at hOk; dsimp only at hOk
                            rw [hCallOH] at hOk; dsimp only at hOk
                            rw [hBinH] at hOk; dsimp only at hOk
                            cases hEqH : decide ((Crypto.hash256 outBytes).toList = (pre.extract (pre.size - 40) (pre.size - 8)).toList)
                            · rw [hEqH] at hOk; cases hOk
                            · exact (byteArray_toList_eq_iff _ _).mp (of_decide_eq_true hEqH)
                          exact ⟨hSz156, hCheckPre, hSH67, hNewAmtGe, oldCount, stateBytes, outBytes,
                                 hDecEq, hSerCanon, hOutEq, hHashMatch, by omega⟩

/-- **Wave 27 Headline Theorem 3 (Stateful Counter Monotonicity & Covenant Transition Invariant Over Compiled Script Bytes):**
For ANY compiled locking script `bytes` of `astStatefulCounterSingle`, ANY `codePart`,
ANY spending preimage `pre`, ANY `_newAmount`, and ANY initial state satisfying
`StatefulEntryInv` with `PushTxOracleConsistent 67`, whenever the compiled Bitcoin Script
bytes accept under BIP-62 `CLEANSTACK` (`scriptAcceptsClean = true`):
1. `pre.size ≥ 156` and `Crypto.checkPreimage pre = true` (OP_PUSH_TX preimage verified),
2. `unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67` (`SIGHASH_SINGLE|FORKID` locked),
3. `newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44))` (F-024 value preservation), AND
4. The input state deserializes to some `oldCount : Int`, and the transaction's committed
   `hashOutputs` (`pre.extract (pre.size - 40) (pre.size - 8)`) equals
   `hash256(computeStateOutput(codePart, encode(oldCount + 1), newAmount))`
   with `oldCount + 1 > oldCount` (strict monotonic counter increment)! -/
theorem counter_compiled_cleanAccept_implies_monotonic_transition
    (codePart bytes pre : ByteArray) (newAmount : Int) (sp : StatefulBodySplit)
    (initProps : List (String × Value)) (initialStack : StackState)
    (hWF : checkSContractASTWF astStatefulCounterSingle = true)
    (hVer : compSimStatefulLowSVerifiedB (lowerStatefulContract astStatefulCounterSingle) = true)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf astStatefulCounterSingle counterIncrementMethod).body = some sp)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hClean : checkStatefulCleanStackMethod
      (lowerStatefulContract astStatefulCounterSingle)
      (lowerStatefulMethodOf astStatefulCounterSingle counterIncrementMethod) sp.flag = true)
    (hUses : methodUsesCodePart
      (lowerStatefulContract astStatefulCounterSingle).methods
      astStatefulCounterSingle.properties
      (lowerStatefulMethodOf astStatefulCounterSingle counterIncrementMethod) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract astStatefulCounterSingle) = .ok bytes)
    (hOracle : PushTxOracleConsistent 67)
    (hEntry : StatefulEntryInv
      (lowerStatefulContract astStatefulCounterSingle)
      (lowerStatefulMethodOf astStatefulCounterSingle counterIncrementMethod)
      true codePart
      [("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes initialStack) = true) :
    pre.size ≥ 156 ∧
    Crypto.checkPreimage pre = true ∧
    unsignedSliceInt (pre.extract (pre.size - 4) pre.size) = 67 ∧
    newAmount ≥ decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) ∧
    ∃ (oldCount : Int) (stateBytes outBytes : ByteArray),
      deserializeStateChecked astStatefulCounterSingle.properties true codePart pre =
        .ok [("count", .vBigint oldCount)] ∧
      serializeStatePropsChecked astStatefulCounterSingle.properties
        { props := [("count", .vBigint (oldCount + 1))] } = .ok stateBytes ∧
      computeStateOutputChecked codePart stateBytes newAmount = .ok outBytes ∧
      Crypto.hash256 outBytes = pre.extract (pre.size - 40) (pre.size - 8) ∧
      oldCount + 1 > oldCount := by
  have hMain :=
    ast_to_script_stateful_cleanStack_lowS
      astStatefulCounterSingle counterIncrementMethod
      [("_newAmount", .tInt), ("txPreimage", .tBytes)]
      codePart bytes sp
      { params := [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack
      hWF rfl hVer hSplit hClean rfl hComp
      (by rw [← hEntry.stkInv.txCtxEq, hFlag]; exact hOracle)
      (by rw [hUses]; exact hEntry)
  have hAgr := hMain.1
  unfold acceptAgreesClean at hAgr
  rw [hUses, toOption_isSome_eq_isOk] at hAgr
  have hAstOk :
      (evalStatefulMethodAST astStatefulCounterSingle true codePart counterIncrementMethod
        [("_newAmount", .vBigint newAmount), ("txPreimage", .vBytes pre)] initProps []).isOk = true := by
    exact hAgr.mpr hAccept
  exact counter_ast_accept_implies_invariants codePart pre newAmount initProps hAstOk

-- Compile-time `#guard` witnesses confirming all preconditions + BIP-62 `MINIMALDATA` for
-- `astStatefulCounterSingle`.
#guard checkSContractASTWF astStatefulCounterSingle == true
#guard compSimStatefulLowSVerifiedB (lowerStatefulContract astStatefulCounterSingle) == true
#guard methodUsesCodePart
  (lowerStatefulContract astStatefulCounterSingle).methods
  astStatefulCounterSingle.properties
  (lowerStatefulMethodOf astStatefulCounterSingle counterIncrementMethod) == true
#guard match splitStatefulBody (lowerStatefulMethodOf astStatefulCounterSingle counterIncrementMethod).body with
  | some sp =>
      pushTxFlagByte sp.flag == 67 &&
      checkStatefulCleanStackMethod
        (lowerStatefulContract astStatefulCounterSingle)
        (lowerStatefulMethodOf astStatefulCounterSingle counterIncrementMethod) sp.flag
  | none => false
#guard match Pipeline.compileSafe (lowerStatefulContract astStatefulCounterSingle) with
  | .ok bs => checkMinimalDataBytes bs.toList
  | .error _ => false

/-! ## 4. Automated Axiom Audits (`native_decide in TCB: false`) -/

#audit_axioms p2pkh_compiled_cleanAccept_iff_authorized
#audit_axioms p2pkh_compiled_rejects_wrong_pubkey
#audit_axioms p2pkh_compiled_rejects_bad_sig
#audit_axioms dualAuth_invalid_selector_cleanRejects
#audit_axioms dualAuth_sel0_cleanAccept_iff_owner
#audit_axioms dualAuth_sel1_cleanAccept_iff_backup
#audit_axioms counter_compiled_cleanAccept_implies_monotonic_transition

end RunarVerification.Stack.CompSim.ContractInvariants
