import RunarVerification.Pipeline.ConsumeArithUpdate

namespace RunarVerification
namespace Pipeline
namespace Soundness

open RunarVerification.ANF
open RunarVerification.Stack
open RunarVerification.Script
open RunarVerification.ANF.Eval (State EvalResult EvalError)
open RunarVerification.Stack.Eval (StackState runOps runMethod
  scriptAccepts topTruthy acceptAgrees)

/-! ## crypto_call peel-off — single-hash-call method consume theorem

Peels the single-`sha256`/`hash160`-call method fragment off the residual
`crypto_call` fallback. The body is one `bn = func(param)` call whose param is
consumed (RAW = the bare `[OP_SHA256]` / `[OP_HASH160]`, both M4-allowlisted);
the substrate lives in `Stack/AgreesHashCall.lean`. Composes the same
M2∘M3∘M4 spine as `methodCall_consume` with `RAW = [opcode]`. The arg's
bytes-typing at entry is supplied by the keyed `hHashCallFrag` omnibus premise
(vacuous on non-hash bodies, like `hMathByteFrag`), so NO new axiom and NO
`crypto_call` axiom appear in the discharged fragment. -/

/-- The 4-pass peephole pipeline is the identity on any single-opcode method
body: every fusion pass needs ≥2 ops, so a singleton `[.opcode op]` is stable. -/
theorem peepholeMethodOps_single_opcode (op : String) :
    peepholeMethodOps [StackOp.opcode op] = [StackOp.opcode op] := by
  unfold peepholeMethodOps
  have hNoIf : Peephole.noIfOp [StackOp.opcode op] := by simp [Peephole.noIfOp]
  rw [Peephole.peepholePassAll_eq_flat_of_noIfOp _ hNoIf]
  have hFlat : Peephole.peepholePassAllFlat [StackOp.opcode op] = [StackOp.opcode op] := by
    simp [Peephole.peepholePassAllFlat, Peephole.passAllInner15, Peephole.passStage4, Peephole.passStage3, Peephole.passStage2, Peephole.passStage1, Peephole.applyEqualVerifyFuse,
      Peephole.applyCheckSigVerifyFuse, Peephole.applyNumEqualVerifyFuse,
      Peephole.applyZeroNumEqual, Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse, Peephole.applyDoubleDrop,
      Peephole.applyDoubleOver, Peephole.applyDoubleNot, Peephole.applyDoubleNegate,
      Peephole.applyOneSub, Peephole.applyOneAdd, Peephole.applySubZero,
      Peephole.applyAddZero, Peephole.applyPushPushMul, Peephole.applyPushPushSub,
      Peephole.applyPushPushAdd, Peephole.applyDoubleSwap, Peephole.applyDupDrop,
      Peephole.applyDropAfterPush]
  rw [hFlat, Peephole.peepholePostFold_eq_applyPushOne_of_noIfOp _ hNoIf]
  have hPost : Peephole.applyPushOneSub (Peephole.applyPushOneAdd [StackOp.opcode op])
      = [StackOp.opcode op] := by
    simp [Peephole.applyPushOneAdd, Peephole.applyPushOneSub]
  rw [hPost, Peephole.peepholeChainFold_eq_self_of_noIfOp_pushFree _ hNoIf
        (by simp [Peephole.pushFree]),
    Peephole.peepholeRollPickFold_eq_self_of_noIfOp_flatNoop _ hNoIf
        (by simp [Peephole.rollPickFoldFlatNoop, Peephole.rollPickFoldOpNoop])]

/-- **Func-agnostic consume core.** Given the method's RAW reduction to a single
allowlisted opcode and the M2 success agreement, the full pipeline is
observationally correct. The no-implicit-pass facts are derived from the
call-body shape; `hNoCodeArg` (the call is not a state-output builder) and
`hEmit` (the opcode is push-emittable) are func-specific and supplied by the
concrete wrappers. -/
theorem hashCall_consume_core
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray) (op : String)
    (bn arg func : String) (src : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hBody : anfM.body = [ANFBinding.mk bn (.call func [arg]) src])
    (hRaw : Agrees.lowerMethodUserRawOps p.methods p.properties anfM = [StackOp.opcode op])
    (hNoCodeArg : Lower.bindingsUseCodePart anfM.body = false)
    (hEmit : Parse.areRunarEmittablePushBool [StackOp.opcode op] = true)
    (hM2 : successAgrees
        (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
        (runOps [StackOp.opcode op] initialStack)) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hUnique :
      ∀ m'', m'' ∈ p.methods → m''.isPublic = true →
        (m''.name == anfM.name) = true → m'' = anfM :=
    unique_public_of_filter_singleton p anfM hSinglePublic
  have hNoPreimage : Lower.bindingsUseCheckPreimage anfM.body = false := by
    rw [hBody]; simp [Lower.bindingsUseCheckPreimage]
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false := hNoCodeArg
  have hNoDeserialize : Lower.bindingsUseDeserializeState anfM.body = false := by
    rw [hBody]; simp [Lower.bindingsUseDeserializeState]
  have hNoTerminalAssert : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBody]; simp [Lower.bodyEndsInAssert]
  have hM2Method :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
        (runMethod (Lower.lower p) anfM.name initialStack) := by
    have hRunEq :
        runMethod (Lower.lower p) anfM.name initialStack
          = runOps (Agrees.lowerMethodUserRawOps p.methods p.properties anfM) initialStack := by
      have hP : p = { contractName := p.contractName, properties := p.properties, methods := p.methods } := rfl
      rw [hP]
      exact Agrees.runMethod_lower_public_unique_no_post_eq_userRaw
        p.contractName p.properties p.methods anfM initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
    rw [hRunEq, hRaw]; exact hM2
  obtain ⟨hPubSingleton, _hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hPeepedOpsImg : (peepholedLoweredMethod p anfM).ops = [StackOp.opcode op] := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = [StackOp.opcode op]
    rw [Agrees.lowerMethod_ops_eq_userRaw_no_implicits_no_post
          p.methods p.properties anfM hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize,
        hRaw, peepholeMethodOps_single_opcode]
  have hEmitPush : Parse.AreRunarEmittablePush (peepholedLoweredMethod p anfM).ops := by
    show Parse.areRunarEmittablePushBool (peepholedLoweredMethod p anfM).ops = true
    rw [hPeepedOpsImg]; exact hEmit
  have hM4 :
      runParsedBytes bytes initialStack = runOps [StackOp.opcode op] initialStack := by
    have hEq :
        runParsedBytes bytes initialStack
          = runOps (peepholedLoweredMethod p anfM).ops initialStack :=
      compileSafe_single_public_runOps_eq_push p bytes (peepholedLoweredMethod p anfM)
        initialStack hSafe hPubSingleton hEmitPush
    rw [hEq, hPeepedOpsImg]
  have hParsed :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runParsedBytes bytes initialStack) := by
    rw [hM4]
    have hMethodEq :
        runMethod (Lower.lower p) anfM.name initialStack = runOps [StackOp.opcode op] initialStack := by
      have hRunEq :
          runMethod (Lower.lower p) anfM.name initialStack
            = runOps (Agrees.lowerMethodUserRawOps p.methods p.properties anfM) initialStack := by
        have hP : p = { contractName := p.contractName, properties := p.properties, methods := p.methods } := rfl
        rw [hP]
        exact Agrees.runMethod_lower_public_unique_no_post_eq_userRaw
          p.contractName p.properties p.methods anfM initialStack hMem hPublic hUnique
          hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
      rw [hRunEq, hRaw]
    rw [hMethodEq]; exact successAgrees_refl _
  exact successAgrees_trans _ _ _ hM2Method hParsed

/-- **sha256 single-call consume (completion-bit leg).** Discharges the
omnibus obligation for a single-public `h(x) = sha256(x)` method, given the
bytes-typed entry fragment. (2026-06-11: PRIVATE leg; headline is the
`acceptAgrees` restatement below.) -/
private theorem hashCall_consume_sha256_completion
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (bn arg : String) (src : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : (anfM.params.map (fun p => some p.name)).reverse = ([arg] : Lower.StackMap))
    (hBody : anfM.body = [ANFBinding.mk bn (.call "sha256" [arg]) src])
    (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: rest)
    (hLen : argBytes.size ≤ 520) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hRaw := RunarVerification.Stack.AgreesHashCall.lowerMethodUserRawOps_single_sha256
    p.methods p.properties anfM bn arg src hParams hBody
  have hM2 : successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runOps [StackOp.opcode "OP_SHA256"] initialStack) := by
    rw [hBody]
    exact RunarVerification.Stack.AgreesHashCall.hashCall_M2_sha256
      p.methods initialAnf initialStack bn arg src argBytes rest hArg hStk hLen
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false := by
    rw [hBody]; simp [Lower.bindingsUseCodePart]
  exact hashCall_consume_core p anfM bytes "OP_SHA256" bn arg "sha256" src
    hMem hPublic hSafe initialAnf initialStack hSinglePublic hName hBody hRaw
    hNoCode (by rfl) hM2

/-- **sha256 single-call consume (HEADLINE, acceptance bit).** Restated over
`acceptAgrees` (2026-06-11 truthy-top success-bit repair). The fragment is
VALUE-terminated (the digest bytes land on top). Under the VM's `asBool?` a
NONEMPTY byte string is truthy, so the truthiness fact is morally automatic
for a 32-byte digest — but the hash backends are OPAQUE in-model (no
digest-size axiom), so it is carried as the keyed `hTopTruthy` premise
(FLAGGED: new hypothesis vs. the completion-era statement; discharged per
fixture by `native_decide` on the concrete run). -/
theorem hashCall_consume_sha256
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (bn arg : String) (src : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : (anfM.params.map (fun p => some p.name)).reverse = ([arg] : Lower.StackMap))
    (hBody : anfM.body = [ANFBinding.mk bn (.call "sha256" [arg]) src])
    (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: rest)
    (hLen : argBytes.size ≤ 520)
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := hashCall_consume_sha256_completion
    p anfM bytes bn arg src hMem hPublic hSafe initialAnf initialStack
    hSinglePublic hName hParams hBody argBytes rest hArg hStk hLen
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBody]; simp [Lower.bodyEndsInAssert]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)

/-- **hash160 single-call consume (completion-bit leg).** -/
private theorem hashCall_consume_hash160_completion
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (bn arg : String) (src : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : (anfM.params.map (fun p => some p.name)).reverse = ([arg] : Lower.StackMap))
    (hBody : anfM.body = [ANFBinding.mk bn (.call "hash160" [arg]) src])
    (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: rest)
    (hLen : argBytes.size ≤ 520) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hRaw := RunarVerification.Stack.AgreesHashCall.lowerMethodUserRawOps_single_hash160
    p.methods p.properties anfM bn arg src hParams hBody
  have hM2 : successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runOps [StackOp.opcode "OP_HASH160"] initialStack) := by
    rw [hBody]
    exact RunarVerification.Stack.AgreesHashCall.hashCall_M2_hash160
      p.methods initialAnf initialStack bn arg src argBytes rest hArg hStk hLen
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false := by
    rw [hBody]; simp [Lower.bindingsUseCodePart]
  exact hashCall_consume_core p anfM bytes "OP_HASH160" bn arg "hash160" src
    hMem hPublic hSafe initialAnf initialStack hSinglePublic hName hBody hRaw
    hNoCode (by rfl) hM2

/-- **hash160 single-call consume (HEADLINE, acceptance bit).** See the
sha256 peer for the truthiness-premise rationale. -/
theorem hashCall_consume_hash160
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (bn arg : String) (src : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : (anfM.params.map (fun p => some p.name)).reverse = ([arg] : Lower.StackMap))
    (hBody : anfM.body = [ANFBinding.mk bn (.call "hash160" [arg]) src])
    (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: rest)
    (hLen : argBytes.size ≤ 520)
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := hashCall_consume_hash160_completion
    p anfM bytes bn arg src hMem hPublic hSafe initialAnf initialStack
    hSinglePublic hName hParams hBody argBytes rest hArg hStk hLen
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBody]; simp [Lower.bodyEndsInAssert]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)

/-- **hash256 single-call consume (completion-bit leg).** PROVE-002 peer of the
sha256/hash160 legs.  `OP_HASH256` (byte 0xaa) is allowlisted in
`isAllowedOpcodeName`, so the bare `[OP_HASH256]` RAW round-trips at M4. -/
private theorem hashCall_consume_hash256_completion
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (bn arg : String) (src : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : (anfM.params.map (fun p => some p.name)).reverse = ([arg] : Lower.StackMap))
    (hBody : anfM.body = [ANFBinding.mk bn (.call "hash256" [arg]) src])
    (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: rest)
    (hLen : argBytes.size ≤ 520) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hRaw := RunarVerification.Stack.AgreesHashCall.lowerMethodUserRawOps_single_hash256
    p.methods p.properties anfM bn arg src hParams hBody
  have hM2 : successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runOps [StackOp.opcode "OP_HASH256"] initialStack) := by
    rw [hBody]
    exact RunarVerification.Stack.AgreesHashCall.hashCall_M2_hash256
      p.methods initialAnf initialStack bn arg src argBytes rest hArg hStk hLen
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false := by
    rw [hBody]; simp [Lower.bindingsUseCodePart]
  exact hashCall_consume_core p anfM bytes "OP_HASH256" bn arg "hash256" src
    hMem hPublic hSafe initialAnf initialStack hSinglePublic hName hBody hRaw
    hNoCode (by rfl) hM2

/-- **hash256 single-call consume (HEADLINE, acceptance bit).** See the sha256
peer for the truthiness-premise rationale. -/
theorem hashCall_consume_hash256
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (bn arg : String) (src : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : (anfM.params.map (fun p => some p.name)).reverse = ([arg] : Lower.StackMap))
    (hBody : anfM.body = [ANFBinding.mk bn (.call "hash256" [arg]) src])
    (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: rest)
    (hLen : argBytes.size ≤ 520)
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := hashCall_consume_hash256_completion
    p anfM bytes bn arg src hMem hPublic hSafe initialAnf initialStack
    hSinglePublic hName hParams hBody argBytes rest hArg hStk hLen
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBody]; simp [Lower.bodyEndsInAssert]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)

/-! ### MANDATORY smoke: the hash-call consume theorem fires

The canonical single-public sha256 contract `H` with public `h(x) = sha256(x)`,
fired end-to-end through `hashCall_consume_sha256`: `compileSafe` accepts it, and
on a concrete bytes entry (`x ↦ #[01,02,03]`, the same bytes on the deployed
stack) the ANF eval and the deployed-bytes run AGREE on their success bit.
Anti-vacuous — the fragment is reachable and the consume theorem is non-trivially
applicable (the `compileSafe` success bit is the only `native_decide`, on the
deployed bytes; the agreement fires on the shared backend's success bit). -/

private def hashSmokeProg : ANFProgram :=
  { contractName := "H", properties := [],
    methods := [RunarVerification.Stack.AgreesHashCall.smokeMethod] }

private def hashSmokeAnf : State :=
  { (default : State) with bindings := [("x", .vBytes (ByteArray.mk #[1, 2, 3]))] }

private def hashSmokeStk : StackState :=
  { (default : StackState) with stack := [.vBytes (ByteArray.mk #[1, 2, 3])] }

/-- SMOKE — `hashCall_consume_sha256` fires on the canonical sha256 contract
(RESTATED on the acceptance bit 2026-06-11). The digest-truthiness fact is
carried as the hypothesis `hTopTruthy`: the hash backends are OPAQUE
in-model (`native_decide` cannot evaluate `Crypto.sha256`, and no
digest-size axiom exists), so the smoke cannot decide the final top's
truthiness — in reality a sha256 digest is 32 nonempty bytes, truthy under
`asBool?`. The fragment's REACHABILITY (compileSafe succeeds) remains
unconditional. -/
theorem smoke_hashCall_consume_fires
    (hTopTruthy : ∀ bytes s, compileSafe hashSmokeProg = .ok bytes →
        runParsedBytes bytes hashSmokeStk = .ok s →
        topTruthy s.stack = true) :
    ∃ bytes, compileSafe hashSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP hashSmokeProg.methods hashSmokeAnf
          RunarVerification.Stack.AgreesHashCall.smokeMethod.body)
        (runParsedBytes bytes hashSmokeStk) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe hashSmokeProg = .ok b := by
    have h : (compileSafe hashSmokeProg).toOption.isSome = true := by native_decide
    cases hc : compileSafe hashSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  exact hashCall_consume_sha256 hashSmokeProg
    RunarVerification.Stack.AgreesHashCall.smokeMethod bytes "c0" "x" none
    (by simp [hashSmokeProg]) rfl hSafe hashSmokeAnf hashSmokeStk rfl (by decide)
    rfl rfl (ByteArray.mk #[1, 2, 3]) [] rfl rfl (by decide)
    (fun _ s hRun => hTopTruthy bytes s hSafe hRun)

/-! ## crypto_call peel-off (WIDENED 2026-06-11) — hash-then-assert consume theorem

The PRODUCTION hash shape (the validator requires public methods to end in
`assert`): the hash-lock `unlock(expected, x) { d := func(x); ok := (d ===
expected); assert ok }` with `func ∈ {sha256, hash160}`.  The method lowers
to `AgreesHashCall.hashAssertOps op = [op, .swap, OP_EQUAL]` (terminal
`OP_VERIFY` elided), and the deployed run's ACCEPTANCE bit is the equality
verdict itself — the SAME `decide ((H x).toList = expected.toList)` the ANF
side's `===`/`assert` computes (`Stack/AgreesHashCall.lean` Part 8b: the two
sides go through the same decidable `ByteArray.toList` equality, same
orientation).  Because the body is ASSERT-terminated, the consume theorem
needs NO digest-truthiness hypothesis (contrast the value-terminated bare
single-call fragment): on a failing entry the ANF eval errors AND the bytes
run completes with `false` on top — REJECTED, agreeing. -/

/-- The 4-pass peephole pipeline is the identity on the elided hash-lock ops
(sha256): no fusable adjacency (`OP_EQUAL` is followed by nothing — the
`OP_VERIFY` that `applyEqualVerifyFuse` would fuse with was elided). -/
theorem peepholeMethodOps_hashAssert_sha256 :
    peepholeMethodOps (AgreesHashCall.hashAssertOps "OP_SHA256")
      = AgreesHashCall.hashAssertOps "OP_SHA256" := by
  unfold peepholeMethodOps
  have hNoIf : Peephole.noIfOp (AgreesHashCall.hashAssertOps "OP_SHA256") := by
    simp [AgreesHashCall.hashAssertOps, Peephole.noIfOp]
  rw [Peephole.peepholePassAll_eq_flat_of_noIfOp _ hNoIf]
  have hFlat : Peephole.peepholePassAllFlat (AgreesHashCall.hashAssertOps "OP_SHA256")
      = AgreesHashCall.hashAssertOps "OP_SHA256" := by
    simp +decide [AgreesHashCall.hashAssertOps, Peephole.peepholePassAllFlat, Peephole.passAllInner15, Peephole.passStage4, Peephole.passStage3, Peephole.passStage2, Peephole.passStage1,
      Peephole.applyEqualVerifyFuse, Peephole.applyCheckSigVerifyFuse,
      Peephole.applyNumEqualVerifyFuse, Peephole.applyZeroNumEqual,
      Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse, Peephole.applyDoubleDrop, Peephole.applyDoubleOver,
      Peephole.applyDoubleNot, Peephole.applyDoubleNegate, Peephole.applyOneSub,
      Peephole.applyOneAdd, Peephole.applySubZero, Peephole.applyAddZero,
      Peephole.applyPushPushMul, Peephole.applyPushPushSub, Peephole.applyPushPushAdd,
      Peephole.applyDoubleSwap, Peephole.applyDupDrop, Peephole.applyDropAfterPush]
  rw [hFlat, Peephole.peepholePostFold_eq_applyPushOne_of_noIfOp _ hNoIf]
  have hPost : Peephole.applyPushOneSub
      (Peephole.applyPushOneAdd (AgreesHashCall.hashAssertOps "OP_SHA256"))
      = AgreesHashCall.hashAssertOps "OP_SHA256" := by
    simp +decide [AgreesHashCall.hashAssertOps, Peephole.applyPushOneAdd,
      Peephole.applyPushOneSub]
  rw [hPost,
    Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ hNoIf (by
      simp +decide [AgreesHashCall.hashAssertOps,
        Peephole.applyPushAddPushAdd, Peephole.applyPushAddPushSub]),
    Peephole.peepholeRollPickFold_eq_self_of_noIfOp_flatNoop _ hNoIf (by
      simp +decide [AgreesHashCall.hashAssertOps,
        Peephole.rollPickFoldFlatNoop, Peephole.rollPickFoldOpNoop])]

/-- Peephole identity on the elided hash-lock ops (hash160). -/
theorem peepholeMethodOps_hashAssert_hash160 :
    peepholeMethodOps (AgreesHashCall.hashAssertOps "OP_HASH160")
      = AgreesHashCall.hashAssertOps "OP_HASH160" := by
  unfold peepholeMethodOps
  have hNoIf : Peephole.noIfOp (AgreesHashCall.hashAssertOps "OP_HASH160") := by
    simp [AgreesHashCall.hashAssertOps, Peephole.noIfOp]
  rw [Peephole.peepholePassAll_eq_flat_of_noIfOp _ hNoIf]
  have hFlat : Peephole.peepholePassAllFlat (AgreesHashCall.hashAssertOps "OP_HASH160")
      = AgreesHashCall.hashAssertOps "OP_HASH160" := by
    simp +decide [AgreesHashCall.hashAssertOps, Peephole.peepholePassAllFlat, Peephole.passAllInner15, Peephole.passStage4, Peephole.passStage3, Peephole.passStage2, Peephole.passStage1,
      Peephole.applyEqualVerifyFuse, Peephole.applyCheckSigVerifyFuse,
      Peephole.applyNumEqualVerifyFuse, Peephole.applyZeroNumEqual,
      Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse, Peephole.applyDoubleDrop, Peephole.applyDoubleOver,
      Peephole.applyDoubleNot, Peephole.applyDoubleNegate, Peephole.applyOneSub,
      Peephole.applyOneAdd, Peephole.applySubZero, Peephole.applyAddZero,
      Peephole.applyPushPushMul, Peephole.applyPushPushSub, Peephole.applyPushPushAdd,
      Peephole.applyDoubleSwap, Peephole.applyDupDrop, Peephole.applyDropAfterPush]
  rw [hFlat, Peephole.peepholePostFold_eq_applyPushOne_of_noIfOp _ hNoIf]
  have hPost : Peephole.applyPushOneSub
      (Peephole.applyPushOneAdd (AgreesHashCall.hashAssertOps "OP_HASH160"))
      = AgreesHashCall.hashAssertOps "OP_HASH160" := by
    simp +decide [AgreesHashCall.hashAssertOps, Peephole.applyPushOneAdd,
      Peephole.applyPushOneSub]
  rw [hPost,
    Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ hNoIf (by
      simp +decide [AgreesHashCall.hashAssertOps,
        Peephole.applyPushAddPushAdd, Peephole.applyPushAddPushSub]),
    Peephole.peepholeRollPickFold_eq_self_of_noIfOp_flatNoop _ hNoIf (by
      simp +decide [AgreesHashCall.hashAssertOps,
        Peephole.rollPickFoldFlatNoop, Peephole.rollPickFoldOpNoop])]

/-- **Hash-then-assert consume core (func-agnostic).**  Composes the ANF and
Stack equality-verdict walks with the method-level lowering reduction, the
peephole identity, and the push round-trip M4.  The acceptance bits on both
sides ARE the same verdict, so the conclusion is `acceptAgrees` with NO
truthiness hypothesis. -/
theorem hashAssert_consume_core
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (d ok anm arg expected func op : String) (tyE tyA : ANFType)
    (s1 s2 s3 : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : anfM.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA])
    (hBody : anfM.body
      = AgreesHashCall.hashAssertBody d ok anm arg expected func s1 s2 s3)
    (hNames : AgreesHashCall.hashAssertNamesOk d ok arg expected = true)
    (hFunc : func = "sha256" ∨ func = "hash160")
    (digest argBytes expBytes : ByteArray)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hExp : initialAnf.resolveRef expected = some (.vBytes expBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: .vBytes expBytes :: rest)
    (hCallEval : RunarVerification.ANF.Eval.evalValue initialAnf (.call func [arg])
      = .ok (.vBytes digest, initialAnf))
    (hHashStep : runOps [.opcode op] initialStack
      = .ok { initialStack with
          stack := .vBytes digest :: .vBytes expBytes :: rest })
    (hPeep : peepholeMethodOps (AgreesHashCall.hashAssertOps op)
      = AgreesHashCall.hashAssertOps op)
    (hEmit : Parse.areRunarEmittablePushBool (AgreesHashCall.hashAssertOps op) = true)
    (hCallWit : Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget 0
        [(ok, 2), (expected, 1), (d, 1), (arg, 0)]
        [] [d, ok, anm]
        (Lower.collectConstInts
          (AgreesHashCall.hashAssertBody d ok anm arg expected func s1 s2 s3))
        [arg, expected] d (.call func [arg])
      = ([StackOp.opcode op], ([d, expected] : Stack.Lower.StackMap), [d, ok, anm])) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  -- ANF side: success bit = the equality verdict.
  have hANF : (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome
      = decide (digest.toList = expBytes.toList) := by
    rw [hBody]
    exact AgreesHashCall.evalBindingsP_hashAssert_isSome_eq p.methods initialAnf
      d ok anm arg expected func s1 s2 s3 digest expBytes hNames hCallEval hExp
  -- Method lowering: the elided 3-op fragment.
  have hOps : (Lower.lowerMethod p.methods p.properties anfM).ops
      = AgreesHashCall.hashAssertOps op :=
    AgreesHashCall.lowerMethod_ops_hashAssert p.methods p.properties anfM
      d ok anm arg expected func op tyE tyA s1 s2 s3
      hParams hBody hPublic hNames hFunc hCallWit
  obtain ⟨hPubSingleton, _hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hPeeped : (peepholedLoweredMethod p anfM).ops
      = AgreesHashCall.hashAssertOps op := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = _
    rw [hOps]
    exact hPeep
  -- M4: the deployed bytes replay the elided fragment.
  have hM4 : runParsedBytes bytes initialStack
      = runOps (AgreesHashCall.hashAssertOps op) initialStack := by
    have hEmitPush : Parse.AreRunarEmittablePush (peepholedLoweredMethod p anfM).ops := by
      show Parse.areRunarEmittablePushBool (peepholedLoweredMethod p anfM).ops = true
      rw [hPeeped]
      exact hEmit
    have hEq := compileSafe_single_public_runOps_eq_push p bytes
      (peepholedLoweredMethod p anfM) initialStack hSafe hPubSingleton hEmitPush
    rw [hEq, hPeeped]
  -- Stack side: acceptance bit = the SAME verdict.
  have hStack : scriptAccepts (runOps (AgreesHashCall.hashAssertOps op) initialStack)
      = decide (digest.toList = expBytes.toList) :=
    AgreesHashCall.runOps_hashAssertOps_scriptAccepts initialStack op
      argBytes digest expBytes rest hStk hHashStep
  show (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome
      ↔ scriptAccepts (runParsedBytes bytes initialStack) = true
  rw [hM4, hANF, hStack]

/-- **sha256 hash-lock consume (HEADLINE, acceptance bit, NO truthiness
hypothesis).**  Discharges the omnibus obligation for the production-shaped
single-public `unlock(expected, x) { d := sha256(x); ok := d === expected;
assert ok }` method, given the bytes-typed entry fragment. -/
theorem hashAssert_consume_sha256
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (d ok anm arg expected : String) (tyE tyA : ANFType)
    (s1 s2 s3 : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : anfM.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA])
    (hBody : anfM.body
      = AgreesHashCall.hashAssertBody d ok anm arg expected "sha256" s1 s2 s3)
    (hNames : AgreesHashCall.hashAssertNamesOk d ok arg expected = true)
    (argBytes expBytes : ByteArray)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hExp : initialAnf.resolveRef expected = some (.vBytes expBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: .vBytes expBytes :: rest)
    (hLen : argBytes.size ≤ 520) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hStkEq : initialStack.stack
      = .vBytes argBytes :: (.vBytes expBytes :: rest) := hStk
  exact hashAssert_consume_core p anfM bytes d ok anm arg expected "sha256"
    "OP_SHA256" tyE tyA s1 s2 s3 hMem hPublic hSafe initialAnf initialStack
    hSinglePublic hName hParams hBody hNames (Or.inl rfl)
    (RunarVerification.ANF.Eval.Crypto.sha256 argBytes) argBytes expBytes rest
    hExp hStk
    (AgreesHashCall.evalValue_call_sha256_eq_local initialAnf arg argBytes hArg)
    (Stack.HashOps.runOps_sha256Ops_eq initialStack argBytes
      (.vBytes expBytes :: rest) hStkEq hLen)
    peepholeMethodOps_hashAssert_sha256 (by rfl)
    (AgreesHashCall.lowerValueP_call_sha256_consume_d0_full p.methods p.properties
      Lower.defaultInlineBudget 0 [(ok, 2), (expected, 1), (d, 1), (arg, 0)]
      [d, ok, anm] (Lower.collectConstInts
        (AgreesHashCall.hashAssertBody d ok anm arg expected "sha256" s1 s2 s3))
      d arg [expected]
      (AgreesHashCall.hashAssert_arg_consume_fact d ok arg expected hNames))

/-- **hash160 hash-lock consume (HEADLINE, acceptance bit, NO truthiness
hypothesis).** -/
theorem hashAssert_consume_hash160
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (d ok anm arg expected : String) (tyE tyA : ANFType)
    (s1 s2 s3 : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : anfM.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA])
    (hBody : anfM.body
      = AgreesHashCall.hashAssertBody d ok anm arg expected "hash160" s1 s2 s3)
    (hNames : AgreesHashCall.hashAssertNamesOk d ok arg expected = true)
    (argBytes expBytes : ByteArray)
    (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hExp : initialAnf.resolveRef expected = some (.vBytes expBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: .vBytes expBytes :: rest)
    (hLen : argBytes.size ≤ 520) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hStkEq : initialStack.stack
      = .vBytes argBytes :: (.vBytes expBytes :: rest) := hStk
  exact hashAssert_consume_core p anfM bytes d ok anm arg expected "hash160"
    "OP_HASH160" tyE tyA s1 s2 s3 hMem hPublic hSafe initialAnf initialStack
    hSinglePublic hName hParams hBody hNames (Or.inr rfl)
    (RunarVerification.ANF.Eval.Crypto.hash160 argBytes) argBytes expBytes rest
    hExp hStk
    (AgreesHashCall.evalValue_call_hash160_eq_local initialAnf arg argBytes hArg)
    (Stack.HashOps.runOps_hash160Ops_eq initialStack argBytes
      (.vBytes expBytes :: rest) hStkEq hLen)
    peepholeMethodOps_hashAssert_hash160 (by rfl)
    (AgreesHashCall.lowerValueP_call_hash160_consume_d0_full p.methods p.properties
      Lower.defaultInlineBudget 0 [(ok, 2), (expected, 1), (d, 1), (arg, 0)]
      [d, ok, anm] (Lower.collectConstInts
        (AgreesHashCall.hashAssertBody d ok anm arg expected "hash160" s1 s2 s3))
      d arg [expected]
      (AgreesHashCall.hashAssert_arg_consume_fact d ok arg expected hNames))

/-! ### MANDATORY smoke: the hash-then-assert consume theorem fires

The canonical hash-lock `HL` with public `unlock(expected, x)`, fired
end-to-end through `hashAssert_consume_sha256`: `compileSafe` accepts it, and
on a concrete bytes entry the ANF eval and the deployed-bytes run AGREE on
the acceptance bit — UNCONDITIONALLY (no truthiness hypothesis: both bits ARE
the same symbolic equality verdict `decide ((sha256 [1,2,3]).toList =
[4,5].toList)`, which the agreement never needs to evaluate). -/

private def hashAssertSmokeProg : ANFProgram :=
  { contractName := "HL", properties := [],
    methods := [AgreesHashCall.hashAssertSmokeMethod] }

private def hashAssertSmokeAnf : State :=
  { (default : State) with
    bindings := [("x", .vBytes (ByteArray.mk #[1, 2, 3])),
                 ("expected", .vBytes (ByteArray.mk #[4, 5]))] }

private def hashAssertSmokeStk : StackState :=
  { (default : StackState) with
    stack := [.vBytes (ByteArray.mk #[1, 2, 3]),
              .vBytes (ByteArray.mk #[4, 5])] }

/-- SMOKE — `hashAssert_consume_sha256` fires on the canonical hash-lock with
NO hypotheses at all (the assert-terminated agreement is unconditional). -/
theorem smoke_hashAssert_consume_fires :
    ∃ bytes, compileSafe hashAssertSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP hashAssertSmokeProg.methods
          hashAssertSmokeAnf AgreesHashCall.hashAssertSmokeMethod.body)
        (runParsedBytes bytes hashAssertSmokeStk) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe hashAssertSmokeProg = .ok b := by
    have h : (compileSafe hashAssertSmokeProg).toOption.isSome = true := by
      native_decide
    cases hc : compileSafe hashAssertSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  exact hashAssert_consume_sha256 hashAssertSmokeProg
    AgreesHashCall.hashAssertSmokeMethod bytes "d" "ok" "a0" "x" "expected"
    .byteString .byteString none none none
    (by simp [hashAssertSmokeProg]) rfl hSafe
    hashAssertSmokeAnf hashAssertSmokeStk rfl (by decide) rfl rfl (by decide)
    (ByteArray.mk #[1, 2, 3]) (ByteArray.mk #[4, 5]) [] rfl rfl rfl (by decide)

/-! ## crypto_call peel-off (WIDENED 2026-06-11) — 2-chain consume theorem

W2: `h(x) { d1 := f1(x); d2 := f2(d1) }` with the peephole-stable pairs
`(f1, f2) ∈ {(sha256, hash160), (hash160, sha256), (hash160, hash160)}`
(the fusing `(sha256, sha256)` pair is excluded by the classifier — see
`AgreesHashCall` Part 9).  VALUE-terminated, so the acceptance bit needs the
keyed `hValueTruthy` truthiness premise (the final digest is backend-opaque;
no digest-size axiom exists), exactly like the bare single-call fragment. -/

/-- Factored peephole-identity spine: the 4-pass pipeline is the identity on
any if-free op list on which each flat pass is the identity. -/
private theorem peepholeMethodOps_eq_self_of_passes
    (ops : List StackOp)
    (hNoIf : Peephole.noIfOp ops)
    (hFlat : Peephole.peepholePassAllFlat ops = ops)
    (hPost : Peephole.applyPushOneSub (Peephole.applyPushOneAdd ops) = ops)
    (hChain : Peephole.applyPushAddPushSub (Peephole.applyPushAddPushAdd ops) = ops)
    (hRoll : Peephole.rollPickFoldFlatNoop ops) :
    peepholeMethodOps ops = ops := by
  unfold peepholeMethodOps
  rw [Peephole.peepholePassAll_eq_flat_of_noIfOp _ hNoIf, hFlat,
      Peephole.peepholePostFold_eq_applyPushOne_of_noIfOp _ hNoIf, hPost,
      Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ hNoIf hChain,
      Peephole.peepholeRollPickFold_eq_self_of_noIfOp_flatNoop _ hNoIf hRoll]

/-- Peephole identity on `[OP_SHA256, OP_HASH160]`. -/
theorem peepholeMethodOps_hashChain_sha256_hash160 :
    peepholeMethodOps (AgreesHashCall.hashChainOps "OP_SHA256" "OP_HASH160")
      = AgreesHashCall.hashChainOps "OP_SHA256" "OP_HASH160" :=
  peepholeMethodOps_eq_self_of_passes _
    (by simp [AgreesHashCall.hashChainOps, Peephole.noIfOp])
    (by simp +decide [AgreesHashCall.hashChainOps, Peephole.peepholePassAllFlat, Peephole.passAllInner15, Peephole.passStage4, Peephole.passStage3, Peephole.passStage2, Peephole.passStage1,
      Peephole.applyEqualVerifyFuse, Peephole.applyCheckSigVerifyFuse,
      Peephole.applyNumEqualVerifyFuse, Peephole.applyZeroNumEqual,
      Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse, Peephole.applyDoubleDrop, Peephole.applyDoubleOver,
      Peephole.applyDoubleNot, Peephole.applyDoubleNegate, Peephole.applyOneSub,
      Peephole.applyOneAdd, Peephole.applySubZero, Peephole.applyAddZero,
      Peephole.applyPushPushMul, Peephole.applyPushPushSub, Peephole.applyPushPushAdd,
      Peephole.applyDoubleSwap, Peephole.applyDupDrop, Peephole.applyDropAfterPush])
    (by simp +decide [AgreesHashCall.hashChainOps, Peephole.applyPushOneAdd,
      Peephole.applyPushOneSub])
    (by simp +decide [AgreesHashCall.hashChainOps,
      Peephole.applyPushAddPushAdd, Peephole.applyPushAddPushSub])
    (by simp +decide [AgreesHashCall.hashChainOps,
      Peephole.rollPickFoldFlatNoop, Peephole.rollPickFoldOpNoop])

/-- Peephole identity on `[OP_HASH160, OP_SHA256]`. -/
theorem peepholeMethodOps_hashChain_hash160_sha256 :
    peepholeMethodOps (AgreesHashCall.hashChainOps "OP_HASH160" "OP_SHA256")
      = AgreesHashCall.hashChainOps "OP_HASH160" "OP_SHA256" :=
  peepholeMethodOps_eq_self_of_passes _
    (by simp [AgreesHashCall.hashChainOps, Peephole.noIfOp])
    (by simp +decide [AgreesHashCall.hashChainOps, Peephole.peepholePassAllFlat, Peephole.passAllInner15, Peephole.passStage4, Peephole.passStage3, Peephole.passStage2, Peephole.passStage1,
      Peephole.applyEqualVerifyFuse, Peephole.applyCheckSigVerifyFuse,
      Peephole.applyNumEqualVerifyFuse, Peephole.applyZeroNumEqual,
      Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse, Peephole.applyDoubleDrop, Peephole.applyDoubleOver,
      Peephole.applyDoubleNot, Peephole.applyDoubleNegate, Peephole.applyOneSub,
      Peephole.applyOneAdd, Peephole.applySubZero, Peephole.applyAddZero,
      Peephole.applyPushPushMul, Peephole.applyPushPushSub, Peephole.applyPushPushAdd,
      Peephole.applyDoubleSwap, Peephole.applyDupDrop, Peephole.applyDropAfterPush])
    (by simp +decide [AgreesHashCall.hashChainOps, Peephole.applyPushOneAdd,
      Peephole.applyPushOneSub])
    (by simp +decide [AgreesHashCall.hashChainOps,
      Peephole.applyPushAddPushAdd, Peephole.applyPushAddPushSub])
    (by simp +decide [AgreesHashCall.hashChainOps,
      Peephole.rollPickFoldFlatNoop, Peephole.rollPickFoldOpNoop])

/-- Peephole identity on `[OP_HASH160, OP_HASH160]`. -/
theorem peepholeMethodOps_hashChain_hash160_hash160 :
    peepholeMethodOps (AgreesHashCall.hashChainOps "OP_HASH160" "OP_HASH160")
      = AgreesHashCall.hashChainOps "OP_HASH160" "OP_HASH160" :=
  peepholeMethodOps_eq_self_of_passes _
    (by simp [AgreesHashCall.hashChainOps, Peephole.noIfOp])
    (by simp +decide [AgreesHashCall.hashChainOps, Peephole.peepholePassAllFlat, Peephole.passAllInner15, Peephole.passStage4, Peephole.passStage3, Peephole.passStage2, Peephole.passStage1,
      Peephole.applyEqualVerifyFuse, Peephole.applyCheckSigVerifyFuse,
      Peephole.applyNumEqualVerifyFuse, Peephole.applyZeroNumEqual,
      Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse, Peephole.applyDoubleDrop, Peephole.applyDoubleOver,
      Peephole.applyDoubleNot, Peephole.applyDoubleNegate, Peephole.applyOneSub,
      Peephole.applyOneAdd, Peephole.applySubZero, Peephole.applyAddZero,
      Peephole.applyPushPushMul, Peephole.applyPushPushSub, Peephole.applyPushPushAdd,
      Peephole.applyDoubleSwap, Peephole.applyDupDrop, Peephole.applyDropAfterPush])
    (by simp +decide [AgreesHashCall.hashChainOps, Peephole.applyPushOneAdd,
      Peephole.applyPushOneSub])
    (by simp +decide [AgreesHashCall.hashChainOps,
      Peephole.applyPushAddPushAdd, Peephole.applyPushAddPushSub])
    (by simp +decide [AgreesHashCall.hashChainOps,
      Peephole.rollPickFoldFlatNoop, Peephole.rollPickFoldOpNoop])

/-- **Peephole FUSION image on `[OP_SHA256, OP_SHA256]`.**  Unlike the three
peephole-stable pairs, the `(sha256, sha256)` chain ops do NOT survive: the
flat pass's `applyDoubleSha256` rewrites `[OP_SHA256, OP_SHA256]` to the single
`[OP_HASH256]`, on which the three remaining passes are the identity (same
single-opcode reduction as `peepholeMethodOps_single_opcode`).  Sound — the VM
identity `hash256 = sha256 ∘ sha256` (`Stack.HashOps.hash256_eq_double_sha256`)
links the two images at runtime. -/
theorem peepholeMethodOps_hashChain_sha256_sha256 :
    peepholeMethodOps (AgreesHashCall.hashChainOps "OP_SHA256" "OP_SHA256")
      = [StackOp.opcode "OP_HASH256"] := by
  unfold peepholeMethodOps
  have hNoIf : Peephole.noIfOp (AgreesHashCall.hashChainOps "OP_SHA256" "OP_SHA256") := by
    simp [AgreesHashCall.hashChainOps, Peephole.noIfOp]
  rw [Peephole.peepholePassAll_eq_flat_of_noIfOp _ hNoIf]
  -- The flat pass FUSES the double-sha256 to a single OP_HASH256.
  have hFlat : Peephole.peepholePassAllFlat
      (AgreesHashCall.hashChainOps "OP_SHA256" "OP_SHA256")
      = [StackOp.opcode "OP_HASH256"] := by
    simp +decide [AgreesHashCall.hashChainOps, Peephole.peepholePassAllFlat, Peephole.passAllInner15, Peephole.passStage4, Peephole.passStage3, Peephole.passStage2, Peephole.passStage1,
      Peephole.applyEqualVerifyFuse, Peephole.applyCheckSigVerifyFuse,
      Peephole.applyNumEqualVerifyFuse, Peephole.applyZeroNumEqual,
      Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse, Peephole.applyDoubleDrop, Peephole.applyDoubleOver,
      Peephole.applyDoubleNot, Peephole.applyDoubleNegate, Peephole.applyOneSub,
      Peephole.applyOneAdd, Peephole.applySubZero, Peephole.applyAddZero,
      Peephole.applyPushPushMul, Peephole.applyPushPushSub, Peephole.applyPushPushAdd,
      Peephole.applyDoubleSwap, Peephole.applyDupDrop, Peephole.applyDropAfterPush]
  rw [hFlat]
  -- The remaining three passes are the identity on the single OP_HASH256.
  have hNoIf256 : Peephole.noIfOp [StackOp.opcode "OP_HASH256"] := by
    simp [Peephole.noIfOp]
  rw [Peephole.peepholePostFold_eq_applyPushOne_of_noIfOp _ hNoIf256]
  have hPost : Peephole.applyPushOneSub
      (Peephole.applyPushOneAdd [StackOp.opcode "OP_HASH256"])
      = [StackOp.opcode "OP_HASH256"] := by
    simp [Peephole.applyPushOneAdd, Peephole.applyPushOneSub]
  rw [hPost, Peephole.peepholeChainFold_eq_self_of_noIfOp_pushFree _ hNoIf256
        (by simp [Peephole.pushFree]),
    Peephole.peepholeRollPickFold_eq_self_of_noIfOp_flatNoop _ hNoIf256
        (by simp [Peephole.rollPickFoldFlatNoop, Peephole.rollPickFoldOpNoop])]

/-- **2-chain consume core (func-agnostic).**  Composes the always-completing
ANF and Stack walks with the method-level lowering reduction, the peephole
identity, and the push round-trip M4.  VALUE-terminated, so the acceptance
restatement consumes the keyed truthiness premise. -/
theorem hashChain_consume_core
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (d1 d2 arg f1 f2 op1 op2 : String) (ty : ANFType)
    (s1 s2 : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : anfM.params = [ANFParam.mk arg ty])
    (hBody : anfM.body = AgreesHashCall.hashChainBody d1 d2 arg f1 f2 s1 s2)
    (hNe : d1 ≠ arg)
    (hFuncs : AgreesHashCall.hashChainFuncsOk f1 f2 = true)
    (dg1 dg2 : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hCall1 : RunarVerification.ANF.Eval.evalValue initialAnf (.call f1 [arg])
      = .ok (.vBytes dg1, initialAnf))
    (hCall2 : RunarVerification.ANF.Eval.evalValue
        (initialAnf.addBinding d1 (.vBytes dg1)) (.call f2 [d1])
      = .ok (.vBytes dg2, initialAnf.addBinding d1 (.vBytes dg1)))
    (hStep1 : runOps [.opcode op1] initialStack
      = .ok { initialStack with stack := .vBytes dg1 :: rest })
    (hStep2 : runOps [.opcode op2]
        { initialStack with stack := .vBytes dg1 :: rest }
      = .ok { initialStack with stack := .vBytes dg2 :: rest })
    (hPeep : peepholeMethodOps (AgreesHashCall.hashChainOps op1 op2)
      = AgreesHashCall.hashChainOps op1 op2)
    (hEmit : Parse.areRunarEmittablePushBool
      (AgreesHashCall.hashChainOps op1 op2) = true)
    (hCallWit1 : Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget 0
        [(d1, 1), (arg, 0)] [] [d1, d2]
        (Lower.collectConstInts (AgreesHashCall.hashChainBody d1 d2 arg f1 f2 s1 s2))
        [arg] d1 (.call f1 [arg])
      = ([StackOp.opcode op1], ([d1] : Stack.Lower.StackMap), [d1, d2]))
    (hCallWit2 : Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget 1
        [(d1, 1), (arg, 0)] [] [d1, d2]
        (Lower.collectConstInts (AgreesHashCall.hashChainBody d1 d2 arg f1 f2 s1 s2))
        [d1] d2 (.call f2 [d1])
      = ([StackOp.opcode op2], ([d2] : Stack.Lower.StackMap), [d1, d2]))
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hANF : (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome = true := by
    rw [hBody]
    exact AgreesHashCall.evalBindingsP_hashChain_isSome p.methods initialAnf
      d1 d2 arg f1 f2 s1 s2 dg1 dg2 hCall1 hCall2
  have hOps : (Lower.lowerMethod p.methods p.properties anfM).ops
      = AgreesHashCall.hashChainOps op1 op2 :=
    AgreesHashCall.lowerMethod_ops_hashChain p.methods p.properties anfM
      d1 d2 arg f1 f2 op1 op2 ty s1 s2 hParams hBody hPublic hNe hFuncs
      hCallWit1 hCallWit2
  obtain ⟨hPubSingleton, _hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hPeeped : (peepholedLoweredMethod p anfM).ops
      = AgreesHashCall.hashChainOps op1 op2 := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = _
    rw [hOps]
    exact hPeep
  have hM4 : runParsedBytes bytes initialStack
      = runOps (AgreesHashCall.hashChainOps op1 op2) initialStack := by
    have hEmitPush : Parse.AreRunarEmittablePush (peepholedLoweredMethod p anfM).ops := by
      show Parse.areRunarEmittablePushBool (peepholedLoweredMethod p anfM).ops = true
      rw [hPeeped]
      exact hEmit
    have hEq := compileSafe_single_public_runOps_eq_push p bytes
      (peepholedLoweredMethod p anfM) initialStack hSafe hPubSingleton hEmitPush
    rw [hEq, hPeeped]
  have hStackRun : runOps (AgreesHashCall.hashChainOps op1 op2) initialStack
      = .ok { initialStack with stack := .vBytes dg2 :: rest } :=
    AgreesHashCall.runOps_hashChainOps_ok initialStack op1 op2 dg1 dg2 rest
      hStep1 hStep2
  have hCompletion :
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
        anfM.body).toOption.isSome
      ↔ (runParsedBytes bytes initialStack).toOption.isSome := by
    rw [hANF, hM4, hStackRun]
    simp [Except.toOption]
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBody]; simp [AgreesHashCall.hashChainBody, Lower.bodyEndsInAssert]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hCompletion (hTopTruthy hNoTA)

/-- **2-chain consume core — FUSING `(sha256, sha256)` pair.**  Sibling of
`hashChain_consume_core` for the one pair whose lowered ops do NOT survive the
peephole: `lowerMethod` still emits `hashChainOps "OP_SHA256" "OP_SHA256"`
(pre-peephole, shared), but the peephole stage FUSES it to `[OP_HASH256]`
(`peepholeMethodOps_hashChain_sha256_sha256`).  The M4 round-trip and M2 walk
are therefore over `[OP_HASH256]`, whose digest `hash256 arg = sha256 (sha256
arg)` matches the ANF body's `d2`.  VALUE-terminated. -/
theorem hashChain_consume_sha256d_core
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (d1 d2 arg : String) (ty : ANFType)
    (s1 s2 : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : anfM.params = [ANFParam.mk arg ty])
    (hBody : anfM.body = AgreesHashCall.hashChainBody d1 d2 arg "sha256" "sha256" s1 s2)
    (hNe : d1 ≠ arg)
    (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: rest)
    (hLen : argBytes.size ≤ 520)
    (hCallWit1 : Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget 0
        [(d1, 1), (arg, 0)] [] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "sha256" "sha256" s1 s2))
        [arg] d1 (.call "sha256" [arg])
      = ([StackOp.opcode "OP_SHA256"], ([d1] : Stack.Lower.StackMap), [d1, d2]))
    (hCallWit2 : Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget 1
        [(d1, 1), (arg, 0)] [] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "sha256" "sha256" s1 s2))
        [d1] d2 (.call "sha256" [d1])
      = ([StackOp.opcode "OP_SHA256"], ([d2] : Stack.Lower.StackMap), [d1, d2]))
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hFuncs : AgreesHashCall.hashChainFuncsOk "sha256" "sha256" = true := by decide
  have hD1Self : (initialAnf.addBinding d1
      (.vBytes (RunarVerification.ANF.Eval.Crypto.sha256 argBytes))).resolveRef d1
      = some (.vBytes (RunarVerification.ANF.Eval.Crypto.sha256 argBytes)) :=
    RunarVerification.ANF.WellTyped.resolveRef_addBinding_self initialAnf d1 _
  -- ANF: both sha256 calls complete; the body's d2 = sha256 (sha256 argBytes).
  have hCall1 : RunarVerification.ANF.Eval.evalValue initialAnf (.call "sha256" [arg])
      = .ok (.vBytes (RunarVerification.ANF.Eval.Crypto.sha256 argBytes), initialAnf) :=
    AgreesHashCall.evalValue_call_sha256_eq_local initialAnf arg argBytes hArg
  have hCall2 : RunarVerification.ANF.Eval.evalValue
      (initialAnf.addBinding d1
        (.vBytes (RunarVerification.ANF.Eval.Crypto.sha256 argBytes))) (.call "sha256" [d1])
      = .ok (.vBytes (RunarVerification.ANF.Eval.Crypto.sha256
          (RunarVerification.ANF.Eval.Crypto.sha256 argBytes)),
        initialAnf.addBinding d1
          (.vBytes (RunarVerification.ANF.Eval.Crypto.sha256 argBytes))) :=
    AgreesHashCall.evalValue_call_sha256_eq_local _ d1 _ hD1Self
  have hANF : (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome = true := by
    rw [hBody]
    exact AgreesHashCall.evalBindingsP_hashChain_isSome p.methods initialAnf
      d1 d2 arg "sha256" "sha256" s1 s2 _ _ hCall1 hCall2
  -- Lowering (pre-peephole, shared) reduces to the bare 2-opcode double-sha256.
  have hOps : (Lower.lowerMethod p.methods p.properties anfM).ops
      = AgreesHashCall.hashChainOps "OP_SHA256" "OP_SHA256" :=
    AgreesHashCall.lowerMethod_ops_hashChain p.methods p.properties anfM
      d1 d2 arg "sha256" "sha256" "OP_SHA256" "OP_SHA256" ty s1 s2 hParams hBody hPublic
      hNe hFuncs hCallWit1 hCallWit2
  obtain ⟨hPubSingleton, _hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  -- Peephole FUSES the lowered ops to a single OP_HASH256.
  have hPeeped : (peepholedLoweredMethod p anfM).ops = [StackOp.opcode "OP_HASH256"] := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = _
    rw [hOps]
    exact peepholeMethodOps_hashChain_sha256_sha256
  -- M4: parsed bytes run as the fused [OP_HASH256].
  have hM4 : runParsedBytes bytes initialStack
      = runOps [StackOp.opcode "OP_HASH256"] initialStack := by
    have hEmitPush : Parse.AreRunarEmittablePush (peepholedLoweredMethod p anfM).ops := by
      show Parse.areRunarEmittablePushBool (peepholedLoweredMethod p anfM).ops = true
      rw [hPeeped]; decide
    have hEq := compileSafe_single_public_runOps_eq_push p bytes
      (peepholedLoweredMethod p anfM) initialStack hSafe hPubSingleton hEmitPush
    rw [hEq, hPeeped]
  -- M2: the fused op produces hash256 argBytes = sha256 (sha256 argBytes).
  have hStackRun : runOps [StackOp.opcode "OP_HASH256"] initialStack
      = .ok { initialStack with
          stack := .vBytes (RunarVerification.ANF.Eval.Crypto.sha256
            (RunarVerification.ANF.Eval.Crypto.sha256 argBytes)) :: rest } :=
    Stack.HashOps.runOps_hash256Ops_eq_composition initialStack argBytes rest hStk hLen
  have hCompletion :
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
        anfM.body).toOption.isSome
      ↔ (runParsedBytes bytes initialStack).toOption.isSome := by
    rw [hANF, hM4, hStackRun]
    simp [Except.toOption]
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBody]; simp [AgreesHashCall.hashChainBody, Lower.bodyEndsInAssert]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hCompletion (hTopTruthy hNoTA)

/-- **2-chain consume (HEADLINE, acceptance bit).**  One theorem over the
four admissible pairs (`hashChainFuncsOk`); the digest truthiness is carried
by the keyed `hTopTruthy` premise (the body is VALUE-terminated and the hash
backends are opaque — same regime as the bare single-call theorems).  Three
pairs are peephole-stable; `(sha256, sha256)` FUSES to `[OP_HASH256]` and is
discharged by `hashChain_consume_sha256d_core`. -/
theorem hashChain_consume
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (d1 d2 arg f1 f2 : String) (ty : ANFType) (s1 s2 : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : anfM.params = [ANFParam.mk arg ty])
    (hBody : anfM.body = AgreesHashCall.hashChainBody d1 d2 arg f1 f2 s1 s2)
    (hNe : d1 ≠ arg)
    (hFuncs : AgreesHashCall.hashChainFuncsOk f1 f2 = true)
    (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArg : initialAnf.resolveRef arg = some (.vBytes argBytes))
    (hStk : initialStack.stack = .vBytes argBytes :: rest)
    (hLen : argBytes.size ≤ 520)
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hF : (f1 = "sha256" ∧ f2 = "hash160") ∨ (f1 = "hash160" ∧ f2 = "sha256")
      ∨ (f1 = "hash160" ∧ f2 = "hash160") ∨ (f1 = "sha256" ∧ f2 = "sha256") := by
    have h := hFuncs
    simp only [AgreesHashCall.hashChainFuncsOk, Bool.or_eq_true,
      Bool.and_eq_true, beq_iff_eq] at h
    rcases h with ((h | h) | h) | h
    · exact Or.inl h
    · exact Or.inr (Or.inl h)
    · exact Or.inr (Or.inr (Or.inl h))
    · exact Or.inr (Or.inr (Or.inr h))
  have hD1Self : (initialAnf.addBinding d1
      (.vBytes (RunarVerification.ANF.Eval.Crypto.sha256 argBytes))).resolveRef d1
      = some (.vBytes (RunarVerification.ANF.Eval.Crypto.sha256 argBytes)) :=
    RunarVerification.ANF.WellTyped.resolveRef_addBinding_self initialAnf d1 _
  have hD1Self160 : (initialAnf.addBinding d1
      (.vBytes (RunarVerification.ANF.Eval.Crypto.hash160 argBytes))).resolveRef d1
      = some (.vBytes (RunarVerification.ANF.Eval.Crypto.hash160 argBytes)) :=
    RunarVerification.ANF.WellTyped.resolveRef_addBinding_self initialAnf d1 _
  rcases hF with ⟨hF1, hF2⟩ | ⟨hF1, hF2⟩ | ⟨hF1, hF2⟩ | ⟨hF1, hF2⟩ <;>
    subst hF1 <;> subst hF2
  · -- (sha256, hash160)
    exact hashChain_consume_core p anfM bytes d1 d2 arg "sha256" "hash160"
      "OP_SHA256" "OP_HASH160" ty s1 s2 hMem hPublic hSafe initialAnf initialStack
      hSinglePublic hName hParams hBody hNe hFuncs
      (RunarVerification.ANF.Eval.Crypto.sha256 argBytes)
      (RunarVerification.ANF.Eval.Crypto.hash160
        (RunarVerification.ANF.Eval.Crypto.sha256 argBytes)) rest
      (AgreesHashCall.evalValue_call_sha256_eq_local initialAnf arg argBytes hArg)
      (AgreesHashCall.evalValue_call_hash160_eq_local _ d1 _ hD1Self)
      (Stack.HashOps.runOps_sha256Ops_eq initialStack argBytes rest hStk hLen)
      (AgreesHashCall.runOps_hash160_step_nosize _ _ rest rfl)
      peepholeMethodOps_hashChain_sha256_hash160 (by rfl)
      (AgreesHashCall.lowerValueP_call_sha256_consume_d0_full p.methods p.properties
        Lower.defaultInlineBudget 0 [(d1, 1), (arg, 0)] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "sha256" "hash160" s1 s2))
        d1 arg [] (AgreesHashCall.hashChain_arg_consume_fact d1 arg hNe))
      (AgreesHashCall.lowerValueP_call_hash160_consume_d0_full p.methods p.properties
        Lower.defaultInlineBudget 1 [(d1, 1), (arg, 0)] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "sha256" "hash160" s1 s2))
        d2 d1 [] (AgreesHashCall.hashChain_d1_consume_fact d1 arg))
      hTopTruthy
  · -- (hash160, sha256)
    exact hashChain_consume_core p anfM bytes d1 d2 arg "hash160" "sha256"
      "OP_HASH160" "OP_SHA256" ty s1 s2 hMem hPublic hSafe initialAnf initialStack
      hSinglePublic hName hParams hBody hNe hFuncs
      (RunarVerification.ANF.Eval.Crypto.hash160 argBytes)
      (RunarVerification.ANF.Eval.Crypto.sha256
        (RunarVerification.ANF.Eval.Crypto.hash160 argBytes)) rest
      (AgreesHashCall.evalValue_call_hash160_eq_local initialAnf arg argBytes hArg)
      (AgreesHashCall.evalValue_call_sha256_eq_local _ d1 _ hD1Self160)
      (Stack.HashOps.runOps_hash160Ops_eq initialStack argBytes rest hStk hLen)
      (AgreesHashCall.runOps_sha256_step_nosize _ _ rest rfl)
      peepholeMethodOps_hashChain_hash160_sha256 (by rfl)
      (AgreesHashCall.lowerValueP_call_hash160_consume_d0_full p.methods p.properties
        Lower.defaultInlineBudget 0 [(d1, 1), (arg, 0)] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "hash160" "sha256" s1 s2))
        d1 arg [] (AgreesHashCall.hashChain_arg_consume_fact d1 arg hNe))
      (AgreesHashCall.lowerValueP_call_sha256_consume_d0_full p.methods p.properties
        Lower.defaultInlineBudget 1 [(d1, 1), (arg, 0)] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "hash160" "sha256" s1 s2))
        d2 d1 [] (AgreesHashCall.hashChain_d1_consume_fact d1 arg))
      hTopTruthy
  · -- (hash160, hash160)
    exact hashChain_consume_core p anfM bytes d1 d2 arg "hash160" "hash160"
      "OP_HASH160" "OP_HASH160" ty s1 s2 hMem hPublic hSafe initialAnf initialStack
      hSinglePublic hName hParams hBody hNe hFuncs
      (RunarVerification.ANF.Eval.Crypto.hash160 argBytes)
      (RunarVerification.ANF.Eval.Crypto.hash160
        (RunarVerification.ANF.Eval.Crypto.hash160 argBytes)) rest
      (AgreesHashCall.evalValue_call_hash160_eq_local initialAnf arg argBytes hArg)
      (AgreesHashCall.evalValue_call_hash160_eq_local _ d1 _ hD1Self160)
      (Stack.HashOps.runOps_hash160Ops_eq initialStack argBytes rest hStk hLen)
      (AgreesHashCall.runOps_hash160_step_nosize _ _ rest rfl)
      peepholeMethodOps_hashChain_hash160_hash160 (by rfl)
      (AgreesHashCall.lowerValueP_call_hash160_consume_d0_full p.methods p.properties
        Lower.defaultInlineBudget 0 [(d1, 1), (arg, 0)] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "hash160" "hash160" s1 s2))
        d1 arg [] (AgreesHashCall.hashChain_arg_consume_fact d1 arg hNe))
      (AgreesHashCall.lowerValueP_call_hash160_consume_d0_full p.methods p.properties
        Lower.defaultInlineBudget 1 [(d1, 1), (arg, 0)] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "hash160" "hash160" s1 s2))
        d2 d1 [] (AgreesHashCall.hashChain_d1_consume_fact d1 arg))
      hTopTruthy
  · -- (sha256, sha256) — FUSES to [OP_HASH256]; sibling fused core.
    exact hashChain_consume_sha256d_core p anfM bytes d1 d2 arg ty s1 s2
      hMem hPublic hSafe initialAnf initialStack hSinglePublic hName hParams hBody hNe
      argBytes rest hArg hStk hLen
      (AgreesHashCall.lowerValueP_call_sha256_consume_d0_full p.methods p.properties
        Lower.defaultInlineBudget 0 [(d1, 1), (arg, 0)] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "sha256" "sha256" s1 s2))
        d1 arg [] (AgreesHashCall.hashChain_arg_consume_fact d1 arg hNe))
      (AgreesHashCall.lowerValueP_call_sha256_consume_d0_full p.methods p.properties
        Lower.defaultInlineBudget 1 [(d1, 1), (arg, 0)] [d1, d2]
        (Lower.collectConstInts
          (AgreesHashCall.hashChainBody d1 d2 arg "sha256" "sha256" s1 s2))
        d2 d1 [] (AgreesHashCall.hashChain_d1_consume_fact d1 arg))
      hTopTruthy

/-! ### MANDATORY smoke: the 2-chain consume theorem fires

Like the bare single-call smoke, the digest-truthiness fact is carried as a
hypothesis (the hash backends are OPAQUE — no digest-size axiom);
reachability (`compileSafe` accepts) stays unconditional. -/

private def hashChainSmokeProg : ANFProgram :=
  { contractName := "HC", properties := [],
    methods := [AgreesHashCall.hashChainSmokeMethod] }

private def hashChainSmokeAnf : State :=
  { (default : State) with
    bindings := [("x", .vBytes (ByteArray.mk #[1, 2, 3]))] }

private def hashChainSmokeStk : StackState :=
  { (default : StackState) with
    stack := [.vBytes (ByteArray.mk #[1, 2, 3])] }

/-- SMOKE — `hashChain_consume` fires on the canonical sha256→hash160 chain. -/
theorem smoke_hashChain_consume_fires
    (hTopTruthy : ∀ bytes s, compileSafe hashChainSmokeProg = .ok bytes →
        runParsedBytes bytes hashChainSmokeStk = .ok s →
        topTruthy s.stack = true) :
    ∃ bytes, compileSafe hashChainSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP hashChainSmokeProg.methods
          hashChainSmokeAnf AgreesHashCall.hashChainSmokeMethod.body)
        (runParsedBytes bytes hashChainSmokeStk) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe hashChainSmokeProg = .ok b := by
    have h : (compileSafe hashChainSmokeProg).toOption.isSome = true := by
      native_decide
    cases hc : compileSafe hashChainSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  exact hashChain_consume hashChainSmokeProg
    AgreesHashCall.hashChainSmokeMethod bytes "d1" "d2" "x" "sha256" "hash160"
    .byteString none none
    (by simp [hashChainSmokeProg]) rfl hSafe
    hashChainSmokeAnf hashChainSmokeStk rfl (by decide) rfl rfl (by decide)
    (by decide) (ByteArray.mk #[1, 2, 3]) [] rfl rfl (by decide)
    (fun _ s hRun => hTopTruthy bytes s hSafe hRun)

/-- The FUSING `(sha256, sha256)` 2-chain method `h(x){d1:=sha256(x); d2:=sha256(d1)}`. -/
private def hashChainSha256dSmokeMethod : ANFMethod :=
  { AgreesHashCall.hashChainSmokeMethod with
    body := AgreesHashCall.hashChainBody "d1" "d2" "x" "sha256" "sha256" none none }

private def hashChainSha256dSmokeProg : ANFProgram :=
  { contractName := "HCD", properties := [], methods := [hashChainSha256dSmokeMethod] }

/-- SMOKE — `hashChain_consume` fires on the FUSING sha256→sha256 chain (the
new `(sha256, sha256)` coverage; the peephole fuses to `[OP_HASH256]`). -/
theorem smoke_hashChain_consume_fires_sha256d
    (hTopTruthy : ∀ bytes s, compileSafe hashChainSha256dSmokeProg = .ok bytes →
        runParsedBytes bytes hashChainSmokeStk = .ok s →
        topTruthy s.stack = true) :
    ∃ bytes, compileSafe hashChainSha256dSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP hashChainSha256dSmokeProg.methods
          hashChainSmokeAnf hashChainSha256dSmokeMethod.body)
        (runParsedBytes bytes hashChainSmokeStk) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe hashChainSha256dSmokeProg = .ok b := by
    have h : (compileSafe hashChainSha256dSmokeProg).toOption.isSome = true := by
      native_decide
    cases hc : compileSafe hashChainSha256dSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  exact hashChain_consume hashChainSha256dSmokeProg
    hashChainSha256dSmokeMethod bytes "d1" "d2" "x" "sha256" "sha256"
    .byteString none none
    (by simp [hashChainSha256dSmokeProg]) rfl hSafe
    hashChainSmokeAnf hashChainSmokeStk rfl (by decide) rfl rfl (by decide)
    (by decide) (ByteArray.mk #[1, 2, 3]) [] rfl rfl (by decide)
    (fun _ s hRun => hTopTruthy bytes s hSafe hRun)

/-! ## Stateful sub-omnibus retirement — the canonical stateful consume theorem

Discharges the stateful family's omnibus branch for the CANONICAL stateful
fragment: a single-public, single-param method whose body is exactly the
auto-injected gated prologue `_cp0 := check_preimage pre ; assert _cp0`
(decided by `AgreesStateful.statefulConsumeShapeBool`).  The whole method
lowers to the CONSTANT `[OP_CODESEPARATOR, .swap, .push G, OP_CHECKSIGVERIFY]`
(`AgreesStateful.lowerMethod_ops_statefulPrologue`), whose Stack success bit
is the AUTH backend's verdict (`runOps_statefulPrologueOps_isSome`); the ANF
success bit is the PREIMAGE backend's verdict
(`StatefulBridge.gatedStatefulPrologue_isSome_eq`); the two agree via the
per-deployment sig-provenance hypothesis `hSig` carried by the keyed
`hStatefulFrag` premise (TIGHTENED 2026-06-10 — previously a universal
bridge axiom that forced `authBackend.checkSig` constant; the surviving
axiom `StatefulBridge.exists_checkSig_witness_under_validTxContext` only
asserts a witness EXISTS per valid context, and powers the smoke).  No
sub-omnibus axiom appears in the discharge. -/

/-- The 4-pass peephole pipeline is the identity on the constant stateful
prologue ops (BUG-100: `OP_CODESEPARATOR` followed by the opaque 422-byte
`.rawBytes` binding blob — a hard peephole barrier, no fusable adjacency). -/
theorem peepholeMethodOps_statefulPrologue :
    peepholeMethodOps AgreesStateful.statefulPrologueOps
      = AgreesStateful.statefulPrologueOps := by
  unfold peepholeMethodOps
  have hNoIf : Peephole.noIfOp AgreesStateful.statefulPrologueOps := by
    simp [AgreesStateful.statefulPrologueOps, Peephole.noIfOp]
  rw [Peephole.peepholePassAll_eq_flat_of_noIfOp _ hNoIf]
  have hFlat : Peephole.peepholePassAllFlat AgreesStateful.statefulPrologueOps
      = AgreesStateful.statefulPrologueOps := by
    simp +decide [AgreesStateful.statefulPrologueOps,
      Peephole.peepholePassAllFlat, Peephole.passAllInner15, Peephole.passStage4, Peephole.passStage3, Peephole.passStage2, Peephole.passStage1, Peephole.applyEqualVerifyFuse,
      Peephole.applyCheckSigVerifyFuse, Peephole.applyNumEqualVerifyFuse,
      Peephole.applyZeroNumEqual, Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse,
      Peephole.applyDoubleDrop, Peephole.applyDoubleOver, Peephole.applyDoubleNot,
      Peephole.applyDoubleNegate, Peephole.applyOneSub, Peephole.applyOneAdd,
      Peephole.applySubZero, Peephole.applyAddZero, Peephole.applyPushPushMul,
      Peephole.applyPushPushSub, Peephole.applyPushPushAdd,
      Peephole.applyDoubleSwap, Peephole.applyDupDrop, Peephole.applyDropAfterPush]
  rw [hFlat, Peephole.peepholePostFold_eq_applyPushOne_of_noIfOp _ hNoIf]
  have hPost : Peephole.applyPushOneSub
      (Peephole.applyPushOneAdd AgreesStateful.statefulPrologueOps)
      = AgreesStateful.statefulPrologueOps := by
    simp +decide [AgreesStateful.statefulPrologueOps, Peephole.applyPushOneAdd,
      Peephole.applyPushOneSub]
  rw [hPost,
    Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ hNoIf (by
      simp +decide [AgreesStateful.statefulPrologueOps,
        Peephole.applyPushAddPushAdd, Peephole.applyPushAddPushSub]),
    Peephole.peepholeRollPickFold_eq_self_of_noIfOp_flatNoop _ hNoIf (by
      simp +decide [AgreesStateful.statefulPrologueOps,
        Peephole.rollPickFoldFlatNoop, Peephole.rollPickFoldOpNoop])]

/-- Helper for the stateful acceptance bit: the 4-byte LE encoding has
size 4 (definitional). -/
private theorem encodeUInt32LE_size (n : UInt32) :
    (Stack.encodeUInt32LE n).size = 4 := rfl

/-- The BIP-143 preimage is never empty (its first field is the 4-byte LE
version). Discharges the nonemptiness premise of
`AgreesStateful.runOps_statefulPrologueOps_scriptAccepts` — the preimage
bytes left on top of the accepted prologue run are truthy under `asBool?`. -/
private theorem buildPreimage_size_pos (ctx : Stack.TxContext) :
    0 < (Stack.TxContext.buildPreimage ctx).size := by
  unfold Stack.TxContext.buildPreimage
  simp only [ByteArray.size_append, encodeUInt32LE_size]
  omega

/-- **Canonical stateful consume theorem (the stateful sub-omnibus
discharge — HEADLINE, acceptance bit).**

RESTATED over `acceptAgrees` (2026-06-11 truthy-top success-bit repair)
with NO new hypothesis: this is the one discharged family that is
ASSERT-terminated (the gated prologue ends in `assert _cp0`, lowered to
the fused `OP_CHECKSIGVERIFY` — the verify survives fusion, so the run
ERRORS on a bad witness, and on success the nonempty preimage bytes are
left on top, truthy under `asBool?` via `buildPreimage_size_pos`).

The bit chain is direct (no runMethod leg needed): the ANF side is
`Crypto.checkPreimage preimage` (gated prologue), the Stack ACCEPTANCE
side is `authBackend.checkSig sigV G`
(`AgreesStateful.runOps_statefulPrologueOps_scriptAccepts`, constant
prologue ops, M3 peephole-identity, M4 concrete parse round-trip), and
the per-deployment sig-provenance hypothesis `hSig` (the spender's
`_opPushTxSig` witness verifies against the synthetic key exactly when
the preimage backend accepts — discharged per fixture by the conformance
harness, and for the smoke by the witness
`StatefulBridge.exists_checkSig_witness_under_validTxContext` provides)
equates the two. -/
theorem compileSafe_observational_correct_stateful_consume
    (hOracle : Stack.CompSim.PushTxOracleConsistent 0x41)
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (_hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (pre : String) (ty : ANFType)
    (hParams : anfM.params = [ANFParam.mk pre ty])
    (hBody : anfM.body = StatefulBridge.gatedStatefulPrologueBody pre)
    (hne1 : pre ≠ "_cp0") (hneCode : pre ≠ "_codePart")
    (ctx : TxContext) (preimage : ByteArray)
    (rest : List RunarVerification.ANF.Eval.Value)
    (_hValid : ValidTxContext ctx)
    (hPreLink : preimage = TxContext.buildPreimage ctx)
    (hAnfPre : initialAnf.resolveRef pre = some (.vBytes preimage))
    (hStk : initialStack.stack = .vBytes preimage :: rest) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  -- BUG-100 / Wave 5b: no spender-witness signature; the 422-byte low-S
  -- OP_PUSH_TX binding blob is verified directly under `hOracle`.
  have hANF : (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome
      = RunarVerification.ANF.Eval.Crypto.checkPreimage preimage := by
    rw [hBody]
    exact StatefulBridge.gatedStatefulPrologue_isSome_eq p.methods initialAnf
      pre preimage hAnfPre
  obtain ⟨hPubSingleton, _hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hOps : (Lower.lowerMethod p.methods p.properties anfM).ops
      = AgreesStateful.statefulPrologueOps :=
    AgreesStateful.lowerMethod_ops_statefulPrologue p.methods p.properties anfM
      pre ty hParams hBody hPublic hne1 hneCode
  have hPeeped : (peepholedLoweredMethod p anfM).ops
      = AgreesStateful.statefulPrologueOps := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = _
    rw [hOps]
    exact peepholeMethodOps_statefulPrologue
  have hM4 : runParsedBytes bytes initialStack
      = runOps AgreesStateful.statefulPrologueParsedOps initialStack := by
    have hBytes := compileSafe_ok_implies_emitFast p bytes hSafe
    rw [hBytes]
    unfold runParsedBytes RunarVerification.Script.Emit.emitFast
    rw [hPubSingleton]
    simp only
    rw [hPeeped, AgreesStateful.parseScript_emitOpsFast_statefulPrologue]
  have hPreSize : 0 < preimage.size := by
    rw [hPreLink]; exact buildPreimage_size_pos ctx
  have hStack : scriptAccepts (runOps AgreesStateful.statefulPrologueParsedOps initialStack)
      = RunarVerification.ANF.Eval.Crypto.checkPreimage preimage :=
    AgreesStateful.runOps_statefulPrologueOps_scriptAccepts
      hOracle initialStack preimage rest hStk hPreSize
  show (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome
      ↔ scriptAccepts (runParsedBytes bytes initialStack) = true
  rw [hM4, hANF, hStack]

/-! ### MANDATORY smoke: the stateful consume theorem fires

The canonical single-public stateful contract `S` with public `verify(pre)`
whose body is the auto-injected gated prologue, fired end-to-end:
`compileSafe` accepts it, and on the sample BIP-143 context's canonical
preimage (the same bytes threaded on the ANF param and the deployed stack)
the ANF eval and the deployed-bytes run AGREE on their success bit (both are
the SAME backend verdict, via the bridge). -/

private def stSmokeProg : ANFProgram :=
  { contractName := "S", properties := [],
    methods := [AgreesStateful.smokeMethod] }

private def stSmokePreimage : ByteArray :=
  Stack.TxContext.buildPreimage Stack.TxContext.sampleCtx

private def stSmokeAnf : State := { params := [("pre", .vBytes stSmokePreimage)] }

/-- The deployed method-entry stack: just the preimage (BUG-100 — no
spender-supplied witness signature). -/
private def stSmokeStk : StackState :=
  { stack := [.vBytes stSmokePreimage] }

/-- SMOKE — `compileSafe` accepts the canonical stateful contract and the
consume theorem fires on the sample-context entry. The binding is enforced by
the deployed blob (no witness on the stack). -/
theorem smoke_stateful_consume_fires
    (hOracle : Stack.CompSim.PushTxOracleConsistent 0x41) :
    ∃ bytes, compileSafe stSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP stSmokeProg.methods stSmokeAnf
          AgreesStateful.smokeMethod.body)
        (runParsedBytes bytes stSmokeStk) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe stSmokeProg = .ok b := by
    have h : (compileSafe stSmokeProg).toOption.isSome = true := by native_decide
    cases hc : compileSafe stSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  exact compileSafe_observational_correct_stateful_consume
    hOracle stSmokeProg AgreesStateful.smokeMethod bytes
    (by simp [stSmokeProg]) rfl hSafe stSmokeAnf stSmokeStk rfl (by decide)
    "pre" .byteString rfl rfl (by decide) (by decide)
    Stack.TxContext.sampleCtx stSmokePreimage []
    RunarVerification.Stack.ValidTxContext.sampleCtx_valid rfl rfl rfl

/-! ## Stateful WIDENED fragment — prologue + state-output epilogue (2026-06-11)

The discharged stateful surface widens from the bare gated prologue to the
composed prologue+epilogue shape `AgreesStateful.statefulFullBody`
(decided by `AgreesStateful.statefulFullConsumeShapeBool`): a single-public
3-param method over a one-mutable-bigint-prop contract whose body is the
auto-injected entry wrapper followed by the canonical one-state-value
`add_output` continuation.  The whole method lowers to the CONSTANT
`AgreesStateful.statefulFullOps`; its deployed bytes parse to the
structurally distinct `statefulFullParsedOps` (flat varint `OP_IF`s
reconstruct as `.ifOp`s; int pushes above OP_16 come back as byte pushes —
handled by the consensus CScriptNum coercion `Eval.asNum?` on
`OP_LESSTHAN`).  No sub-omnibus axiom appears in the discharge. -/

private def rollPickFoldOpNoopB : StackOp → Bool
  | .roll 0 | .roll 1 | .roll 2 | .pick 0 | .pick 1 => false
  | _ => true

private theorem rollPickFoldOpNoop_of_b (op : StackOp)
    (h : rollPickFoldOpNoopB op = true) :
    Peephole.rollPickFoldOpNoop op ∨ op = .rot := by
  cases op with
  | roll n =>
      cases n with
      | zero => simp [rollPickFoldOpNoopB] at h
      | succ n1 =>
        cases n1 with
        | zero => simp [rollPickFoldOpNoopB] at h
        | succ n2 =>
          cases n2 with
          | zero => simp [rollPickFoldOpNoopB] at h
          | succ _ => simp [Peephole.rollPickFoldOpNoop]
  | pick n =>
      cases n with
      | zero => simp [rollPickFoldOpNoopB] at h
      | succ n1 =>
        cases n1 with
        | zero => simp [rollPickFoldOpNoopB] at h
        | succ _ => simp [Peephole.rollPickFoldOpNoop]
  | rot => exact Or.inr rfl
  | _ => simp [Peephole.rollPickFoldOpNoop]

set_option maxRecDepth 8192 in
/-- The 4-pass peephole pipeline is the identity on the composed constant
ops (the flat `OP_IF` chain is named-opcode-only, so `noIfOp` holds and
no fusable adjacency exists). -/
theorem peepholeMethodOps_statefulFull :
    peepholeMethodOps AgreesStateful.statefulFullOps
      = AgreesStateful.statefulFullOps := by
  unfold peepholeMethodOps
  have hNoIf : Peephole.noIfOp AgreesStateful.statefulFullOps := by
    native_decide
  rw [Peephole.peepholePassAll_eq_flat_of_noIfOp _ hNoIf]
  have hFlat : Peephole.peepholePassAllFlat AgreesStateful.statefulFullOps
      = AgreesStateful.statefulFullOps := by
    with_unfolding_all rfl
  rw [hFlat, Peephole.peepholePostFold_eq_applyPushOne_of_noIfOp _ hNoIf]
  have hPost : Peephole.applyPushOneSub
      (Peephole.applyPushOneAdd AgreesStateful.statefulFullOps)
      = AgreesStateful.statefulFullOps := by
    with_unfolding_all rfl
  have hRollB : AgreesStateful.statefulFullOps.all rollPickFoldOpNoopB = true := by
    native_decide
  have hRoll : ∀ op, op ∈ AgreesStateful.statefulFullOps →
      Peephole.rollPickFoldOpNoop op ∨ op = .rot := by
    intro op hop
    exact rollPickFoldOpNoop_of_b op ((List.all_eq_true.mp hRollB) op hop)
  -- N-376: the ops carry `.rot`s but no `[rot, rot, rot]` run.
  have hRot3 : Peephole.applyRot3Elim AgreesStateful.statefulFullOps
      = AgreesStateful.statefulFullOps := by
    with_unfolding_all rfl
  rw [hPost,
    Peephole.peepholeChainFold_eq_self_of_noIfOp_stepId _ hNoIf (by
      with_unfolding_all rfl),
    Peephole.peepholeRollPickFold_eq_self_of_noIfOp_rotOK _ hNoIf hRoll hRot3]

/-- **Widened stateful consume theorem (prologue + state-output epilogue,
acceptance bit).**

For a single-public method in the WIDENED canonical fragment, under the
valid-BIP-143-context entry bundle (preimage param = the canonical
preimage, runtime stack `[pre, stateVal, sats, sig, codePart]`, the
`num2binEncode?` readiness facts for the three serialized numbers, the
`codePart` size bound selecting the 1-byte-varint branch) and the
per-deployment sig-provenance hypothesis `hSig`, the ANF eval and the
deployed-bytes run AGREE on the consensus acceptance bit — both are the
preimage/auth verdict.  On acceptance the deployed run leaves the
serialized next-state output bytes on top (truthy); the ANF run appends
the SAME `Output.state` record (`AgreesD2.statefulEpilogue_outputs_agree`
pins the byte-identity of the appended record). -/
theorem compileSafe_observational_correct_statefulFull_consume
    (hOracle : Stack.CompSim.PushTxOracleConsistent 0x41)
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (_hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (pre sats stateVal pn : String) (tyS tyV tyP : ANFType)
    (hParams : anfM.params
        = [ANFParam.mk sats tyS, ANFParam.mk stateVal tyV, ANFParam.mk pre tyP])
    (hBody : anfM.body = AgreesStateful.statefulFullBody pre sats stateVal)
    (hProps : p.properties.filter (fun pp => !pp.readonly)
        = [{ name := pn, type := .bigint, readonly := false }])
    (hNames : AgreesStateful.statefulFullNamesOk pre sats stateVal = true)
    (ctx : TxContext) (preimage cpV : ByteArray)
    (svV satsV : Int)
    (sv8 sats8 vi : ByteArray)
    (_hValid : ValidTxContext ctx)
    (hPreLink : preimage = TxContext.buildPreimage ctx)
    (hAnfPre : initialAnf.resolveRef pre = some (.vBytes preimage))
    (hAnfSats : initialAnf.resolveRef sats = some (.vBigint satsV))
    (hAnfSv : initialAnf.resolveRef stateVal = some (.vBigint svV))
    (hStk : initialStack.stack = [.vBytes preimage, .vBigint svV, .vBigint satsV, .vBytes cpV])
    (hAlt : initialStack.altstack = [])
    (hAuth : RunarVerification.ANF.Eval.authCodePartChecked AgreesStateful.statefulFullProps1 preimage cpV = .ok ())
    (hSv : Stack.num2binEncode? svV 8 = some sv8)
    (hSats : Stack.num2binEncode? satsV 8 = some sats8)
    (hVi : RunarVerification.ANF.Eval.encodeVarIntChecked (AgreesStateful.epiAcc cpV sv8).size = .ok vi) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  obtain ⟨hPE, hPC, _hPv1, _hPso, _hPO, hPcp,
    hSE, hSC, hS2, _hSso, _hSO, hSCp, hSA,
    hVE, hVC, hV2, _hVso, _hVO, hVCp, hVA,
    hPS, hPV, hSV⟩ := AgreesStateful.statefulFullNamesOk_unpack pre sats stateVal hNames
  have hANF : (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome
      = RunarVerification.ANF.Eval.Crypto.checkPreimage preimage := by
    rw [hBody]
    exact AgreesStateful.evalBindingsP_statefulFull_isSome_eq p.methods initialAnf
      pre sats stateVal preimage satsV (.vBigint svV)
      hAnfPre hAnfSats hAnfSv hSC hS2 hVC hV2
  obtain ⟨hPubSingleton, _hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hOps : (Lower.lowerMethod p.methods p.properties anfM).ops
      = AgreesStateful.statefulFullOps :=
    AgreesStateful.lowerMethod_ops_statefulFull p.methods p.properties anfM
      pre sats stateVal pn tyS tyV tyP hParams hBody hPublic hProps
      hPE hPS hPV hPC hSE hVE hSV hSC hVC hVCp hSCp hPcp hVA hSA
  have hPeeped : (peepholedLoweredMethod p anfM).ops
      = AgreesStateful.statefulFullOps := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = _
    rw [hOps]
    exact peepholeMethodOps_statefulFull
  have hM4 : runParsedBytes bytes initialStack
      = runOps AgreesStateful.statefulFullParsedOps initialStack := by
    have hBytes := compileSafe_ok_implies_emitFast p bytes hSafe
    rw [hBytes]
    unfold runParsedBytes RunarVerification.Script.Emit.emitFast
    rw [hPubSingleton]
    simp only
    rw [hPeeped, AgreesStateful.parseScript_emitOpsFast_statefulFull]
  have hPreSize : 0 < preimage.size := by
    rw [hPreLink]; exact buildPreimage_size_pos ctx
  have hStack : scriptAccepts
      (runOps AgreesStateful.statefulFullParsedOps initialStack)
      = RunarVerification.ANF.Eval.Crypto.checkPreimage preimage :=
    AgreesStateful.runOps_statefulFullParsedOps_scriptAccepts
      hOracle initialStack preimage cpV svV satsV sv8 sats8 vi
      hStk hAlt hPreSize hAuth hSv hSats hVi
  show (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome
      ↔ scriptAccepts (runParsedBytes bytes initialStack) = true
  rw [hM4, hANF, hStack]

/-! ### MANDATORY smoke: the WIDENED stateful consume theorem fires

The canonical widened stateful contract `SF` (one mutable bigint prop,
public `verify(sats, stateVal, pre)` with the composed body), fired
end-to-end: `compileSafe` accepts it, and on a valid BIP-143 context whose
`scriptCode` authentically pins `_codePart` (`OP_NOP OP_CODESEPARATOR ++ codeBody ++ OP_RETURN ++ state8`),
the ANF eval and the deployed-bytes run AGREE on the acceptance bit with zero axioms. -/

private def stfSmokeProg : ANFProgram :=
  { contractName := "SF",
    properties := AgreesStateful.smokeFullProps,
    methods := [AgreesStateful.smokeFullMethod] }

private def stfSmokeCp : ByteArray :=
  ByteArray.mk #[0x61, 0xab, 0xaa, 0xbb, 0xcc]

private def stfSmokeCtx : Stack.TxContext :=
  { Stack.TxContext.sampleCtx with
    scriptCode := ByteArray.mk #[0xaa, 0xbb, 0xcc, 0x6a, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00] }

private def stfSmokePreimage : ByteArray :=
  Stack.TxContext.buildPreimage stfSmokeCtx

private def stfSmokeAnf : State :=
  { params := [("sats", .vBigint 1000), ("stateVal", .vBigint 7),
               ("pre", .vBytes stfSmokePreimage)] }

private def stfSmokeStk : StackState :=
  { stack := [.vBytes stfSmokePreimage, .vBigint 7, .vBigint 1000,
              .vBytes stfSmokeCp] }

private theorem except_ok_of_toOption_eq {ε α : Type} (e : Except ε α) (a : α)
    (h : e.toOption = some a) : e = .ok a := by
  cases e with
  | ok x => simp [Except.toOption] at h; rw [h]
  | error _ => simp [Except.toOption] at h

/-- SMOKE — `compileSafe` accepts the widened stateful contract and the
zero-axiom consume theorem fires on a valid `_codePart`-authenticated entry. -/
theorem smoke_statefulFull_consume_fires
    (hOracle : Stack.CompSim.PushTxOracleConsistent 0x41) :
    ∃ bytes, compileSafe stfSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP stfSmokeProg.methods stfSmokeAnf
          AgreesStateful.smokeFullMethod.body)
        (runParsedBytes bytes stfSmokeStk) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe stfSmokeProg = .ok b := by
    have h : (compileSafe stfSmokeProg).toOption.isSome = true := by native_decide
    cases hc : compileSafe stfSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  exact compileSafe_observational_correct_statefulFull_consume
    hOracle stfSmokeProg AgreesStateful.smokeFullMethod bytes
    (by simp [stfSmokeProg]) rfl hSafe stfSmokeAnf stfSmokeStk rfl (by decide)
    "pre" "sats" "stateVal" "count" .bigint .bigint .byteString rfl rfl
    rfl (by native_decide)
    stfSmokeCtx stfSmokePreimage stfSmokeCp
    7 1000
    (ByteArray.mk #[0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    (ByteArray.mk #[0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    (ByteArray.mk #[0x0e])
    (by unfold ValidTxContext; decide) rfl rfl rfl rfl rfl rfl
    (except_ok_of_toOption_eq _ () (by native_decide))
    (by native_decide) (by native_decide)
    (except_ok_of_toOption_eq _ _ (by native_decide))

/-! ## Dispatch sub-omnibus retirement — the multi-public passthrough consume

Discharges the dispatch family's omnibus branch for the CANONICAL
multi-public fragment: 2–17 public methods, EACH a non-constructor-named
single-param passthrough (`m(x) { return x; }`-shaped, body one `loadParam`),
decided by `dispatchConsumeShapeBool`.  Every method lowers to the EMPTY op
list (the param is consumed in place), so the deployed script is the bare
Merkle dispatch chain; the wave-69 theorem
`merkle_dispatch_selection_correct` then gives the parsed-bytes run as
`runOps [] (witness-popped stack) = .ok`, and the ANF side succeeds when the
selected method's param resolves.  No sub-omnibus axiom appears. -/

/-- One dispatch-passthrough method: not constructor-named, single param,
body exactly one `loadParam` of that param. -/
def dispatchPassthroughMethodBool (m : ANFMethod) : Bool :=
  (m.name != "constructor") &&
  match m.params, m.body with
  | [prm], [ANFBinding.mk _ (.loadParam x) _] => prm.name == x
  | _, _ => false

/-- Decides the canonical multi-public dispatch consume fragment: 2–17
public methods, all passthroughs. -/
def dispatchConsumeShapeBool (p : ANFProgram) : Bool :=
  let pubs := p.methods.filter (·.isPublic)
  decide (2 ≤ pubs.length) && decide (pubs.length ≤ 17) &&
  pubs.all dispatchPassthroughMethodBool

theorem dispatchPassthroughMethodBool_extract (m : ANFMethod)
    (h : dispatchPassthroughMethodBool m = true) :
    m.name ≠ "constructor" ∧
    ∃ (x bn : String) (ty : ANFType) (src : Option SourceLoc),
      m.params = [ANFParam.mk x ty] ∧
      m.body = [ANFBinding.mk bn (.loadParam x) src] := by
  unfold dispatchPassthroughMethodBool at h
  obtain ⟨hName, hShape⟩ := Bool.and_eq_true_iff.mp h
  refine ⟨bne_iff_ne.mp hName, ?_⟩
  split at hShape
  case _ =>
    rename_i prm bn x src hP hB
    have hx : x = prm.name := (beq_iff_eq.mp hShape).symm
    subst hx
    exact ⟨prm.name, bn, prm.type, src, by rw [hP], by rw [hB]⟩
  next => exact absurd hShape (by decide)

theorem dispatchConsumeShapeBool_extract (p : ANFProgram)
    (h : dispatchConsumeShapeBool p = true) :
    2 ≤ (p.methods.filter (·.isPublic)).length ∧
    (p.methods.filter (·.isPublic)).length ≤ 17 ∧
    (∀ m ∈ p.methods.filter (·.isPublic), m.name ≠ "constructor") ∧
    (∀ m ∈ p.methods.filter (·.isPublic),
      ∃ (x bn : String) (ty : ANFType) (src : Option SourceLoc),
        m.params = [ANFParam.mk x ty] ∧
        m.body = [ANFBinding.mk bn (.loadParam x) src]) := by
  unfold dispatchConsumeShapeBool at h
  simp only [Bool.and_eq_true_iff, decide_eq_true_eq, List.all_eq_true] at h
  obtain ⟨⟨h2, h17⟩, hAll⟩ := h
  exact ⟨h2, h17,
    fun m hm => (dispatchPassthroughMethodBool_extract m (hAll m hm)).1,
    fun m hm => (dispatchPassthroughMethodBool_extract m (hAll m hm)).2⟩

/-- A passthrough method lowers to the EMPTY op list: its single use of the
param is a depth-0 last-use, so the liveness loader consumes it in place. -/
theorem lowerMethod_ops_passthrough
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (anfM : ANFMethod) (x bn : String) (ty : ANFType) (src : Option SourceLoc)
    (hParams : anfM.params = [ANFParam.mk x ty])
    (hBody : anfM.body = [ANFBinding.mk bn (.loadParam x) src])
    (hPub : anfM.isPublic = true) :
    (Lower.lowerMethod progMethods props anfM).ops = [] := by
  -- N-007: the body never deserializes state, so the parameter shadow-rename
  -- is the identity and `lowerMethod` is `lowerMethodCore`.
  rw [Lower.lowerMethod_of_noDeserialize progMethods props anfM (by
    rw [hBody]; simp [Lower.bindingsUseDeserializeState])]
  unfold Lower.lowerMethodCore
  rw [hParams, hBody, hPub]
  have hWit : Lower.lowerValueP progMethods props Lower.defaultInlineBudget 0
      (Lower.computeLastUses [ANFBinding.mk bn (.loadParam x) src]) [] [bn]
      (Lower.collectConstInts [ANFBinding.mk bn (.loadParam x) src])
      [x] bn (.loadParam x)
      = ([], ([bn] : Stack.Lower.StackMap), [bn]) := by
    unfold Lower.lowerValueP
    simp [Lower.loadRefLiveParam, Lower.bringToTop, Lower.StackMap.depth?,
      Lower.isLastUse, Lower.lastUsesLookup, Lower.listContains,
      List.findIdx?, List.findIdx?.go, Lower.computeLastUses,
      Lower.computeLastUses.go, Lower.collectRefs, Lower.lastUsesUpdate]
  simp only [List.map_cons, List.map_nil, List.reverse_cons, List.reverse_nil,
    List.nil_append, ANFBinding.name]
  have hUsesPre : Lower.bindingsUseCheckPreimage
      [ANFBinding.mk bn (.loadParam x) src] = false := by
    simp [Lower.bindingsUseCheckPreimage]
  have hEnds : Lower.bodyEndsInAssert [ANFBinding.mk bn (.loadParam x) src] = false := by
    simp [Lower.bodyEndsInAssert]
  have hNoDeser : Lower.bindingsUseDeserializeState
      [ANFBinding.mk bn (.loadParam x) src] = false := by
    simp [Lower.bindingsUseDeserializeState]
  rw [hUsesPre]
  simp only [Bool.false_eq_true, if_false]
  -- NEW-004: a single `loadParam` marks no raw slot.
  rw [show Lower.collectRawSlots [ANFBinding.mk bn (.loadParam x) src] = [] from by
        simp [Lower.collectRawSlots, Lower.collectRawSlotsGo, Lower.rawResultValue]]
  -- …and no `array_literal` binding either.
  rw [show Lower.arrayElemsOf [ANFBinding.mk bn (.loadParam x) src] = [] from by
        simp [Lower.arrayElemsOf]]
  rw [Lower.lowerBindingsP.eq_def]
  simp only [hWit]
  rw [Lower.lowerBindingsP.eq_def]
  simp [hEnds, hNoDeser]

/-- The passthrough ANF body succeeds when the param resolves. -/
theorem evalBindingsP_passthrough_isSome
    (progMethods : List ANFMethod) (s : State)
    (bn x : String) (src : Option SourceLoc) (v : RunarVerification.ANF.Eval.Value)
    (hx : s.lookupParam x = some v) :
    (RunarVerification.ANF.Eval.evalBindingsP progMethods s
      [ANFBinding.mk bn (.loadParam x) src]).toOption.isSome = true := by
  unfold RunarVerification.ANF.Eval.evalBindingsP RunarVerification.ANF.Eval.evalValueP
  simp [hx, bind, Except.bind, RunarVerification.ANF.Eval.evalBindingsP, Except.toOption]

private theorem filter_isPublic_map_peeped
    (p : ANFProgram) :
    ∀ (ms : List ANFMethod),
      (∀ m ∈ ms, m.name ≠ "constructor") →
      (ms.map (peepholedLoweredMethod p)).filter Emit.isPublicStackMethod
        = ms.map (peepholedLoweredMethod p)
  | [], _ => rfl
  | m :: rest, hNames => by
      have hmName : m.name ≠ "constructor" := hNames m (List.mem_cons_self ..)
      have hIsPub : Emit.isPublicStackMethod (peepholedLoweredMethod p m) = true := by
        unfold Emit.isPublicStackMethod
        have hN : (peepholedLoweredMethod p m).name = m.name :=
          Lower.lowerMethod_name p.methods p.properties m
        rw [hN]
        exact bne_iff_ne.mpr hmName
      simp only [List.map_cons, List.filter, hIsPub]
      rw [filter_isPublic_map_peeped p rest
            (fun m' hm' => hNames m' (List.mem_cons_of_mem _ hm'))]

/-- **Multi-public shape.**  The post-peephole public-method list is exactly
the per-method image of the ANF public filter (when no public method is
constructor-named). The multi-method peer of
`peepholeProgram_single_public_shape`. -/
theorem peepholeProgram_multi_public_shape
    (p : ANFProgram)
    (hNames : ∀ m ∈ p.methods.filter (·.isPublic), m.name ≠ "constructor") :
    Emit.publicMethodsOf (peepholeProgram (Lower.lower p))
      = (p.methods.filter (·.isPublic)).map (peepholedLoweredMethod p) := by
  have hPeepMethods :
      (peepholeProgram (Lower.lower p)).methods
        = (p.methods.filter (·.isPublic)).map (peepholedLoweredMethod p) := by
    show ((p.methods.filter (·.isPublic)).map
        (Lower.lowerMethod p.methods p.properties)).map
        (fun mm => { mm with ops := peepholeMethodOps mm.ops }) = _
    rw [List.map_map]
    rfl
  unfold Emit.publicMethodsOf
  rw [hPeepMethods]
  exact filter_isPublic_map_peeped p (p.methods.filter (·.isPublic)) hNames

/-- **Canonical dispatch consume theorem (the dispatch sub-omnibus
discharge).**  Composes the wave-69 `merkle_dispatch_selection_correct`
(the deployed dispatch chain selects branch `i` and discards the witness)
with the passthrough lowering (`ops = []`, run `.ok`) and the ANF-side
param resolution. -/
theorem dispatch_consume_completion
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (_hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (i : Nat) (rest : List RunarVerification.ANF.Eval.Value)
    (hIdx : (p.methods.filter (·.isPublic))[i]? = some anfM)
    (hWitness : initialStack.stack = .vBigint (Int.ofNat i) :: rest)
    (hNames : ∀ m ∈ p.methods.filter (·.isPublic), m.name ≠ "constructor")
    (hAllPass : ∀ m ∈ p.methods.filter (·.isPublic),
        ∃ (x bn : String) (ty : ANFType) (src : Option SourceLoc),
          m.params = [ANFParam.mk x ty] ∧
          m.body = [ANFBinding.mk bn (.loadParam x) src])
    (hLen2 : 2 ≤ (p.methods.filter (·.isPublic)).length)
    (hLen17 : (p.methods.filter (·.isPublic)).length ≤ 17)
    (x bn : String) (ty : ANFType) (src : Option SourceLoc)
    (_hParams : anfM.params = [ANFParam.mk x ty])
    (hBody : anfM.body = [ANFBinding.mk bn (.loadParam x) src])
    (v : RunarVerification.ANF.Eval.Value)
    (hX : initialAnf.lookupParam x = some v) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hANF : (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome = true := by
    rw [hBody]
    exact evalBindingsP_passthrough_isSome p.methods initialAnf bn x src v hX
  have hShape := peepholeProgram_multi_public_shape p hNames
  have hPeepNil : peepholeMethodOps ([] : List StackOp) = [] := by
    unfold peepholeMethodOps
    have hNoIfNil : Peephole.noIfOp ([] : List StackOp) := by simp [Peephole.noIfOp]
    have h1 : Peephole.peepholePassAll [] = ([] : List StackOp) := by
      rw [Peephole.peepholePassAll_eq_flat_of_noIfOp [] hNoIfNil,
          Peephole.peepholePassAllFlat_eq_outer_inner, Peephole.passAllInner15_def,
          Peephole.passStage4_def, Peephole.passStage3_def,
          Peephole.passStage2_def, Peephole.passStage1_def]; rfl
    rw [h1, Peephole.peepholePostFold_nil, Peephole.peepholeChainFold_nil,
      Peephole.peepholeRollPickFold_nil]
  have hOpsNil : ∀ m ∈ p.methods.filter (·.isPublic),
      (peepholedLoweredMethod p m).ops = [] := by
    intro m hm
    obtain ⟨x', bn', ty', src', hP', hB'⟩ := hAllPass m hm
    have hPub' : m.isPublic = true := by
      have := (List.mem_filter.mp hm).2
      simpa using this
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops = []
    rw [lowerMethod_ops_passthrough p.methods p.properties m x' bn' ty' src'
          hP' hB' hPub', hPeepNil]
  have hIdxPeep :
      (Emit.publicMethodsOf (peepholeProgram (Lower.lower p)))[i]?
        = some (peepholedLoweredMethod p anfM) := by
    rw [hShape, List.getElem?_map, hIdx]; rfl
  have hSelOps : (peepholedLoweredMethod p anfM).ops = [] :=
    hOpsNil anfM (List.mem_of_getElem? hIdx)
  have hAllEmit : ∀ m' ∈ Emit.publicMethodsOf (peepholeProgram (Lower.lower p)),
      Parse.AreRunarEmittable m'.ops := by
    intro m' hm'
    rw [hShape] at hm'
    obtain ⟨m, hm, rfl⟩ := List.mem_map.mp hm'
    rw [hOpsNil m hm]
    exact .nil
  have hLen2' : 2 ≤ (Emit.publicMethodsOf (peepholeProgram (Lower.lower p))).length := by
    rw [hShape, List.length_map]; exact hLen2
  have hLen17' : (Emit.publicMethodsOf (peepholeProgram (Lower.lower p))).length ≤ 17 := by
    rw [hShape, List.length_map]; exact hLen17
  have hSel := merkle_dispatch_selection_correct p bytes
    (peepholedLoweredMethod p anfM) initialStack i rest hSafe hIdxPeep hWitness
    (by rw [hSelOps]; exact .nil) hAllEmit hLen2' hLen17'
  have hStack : (runParsedBytes bytes initialStack).toOption.isSome = true := by
    rw [hSel, hSelOps, RunarVerification.Stack.Eval.runOps_nil]
    rfl
  show (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
      anfM.body).toOption.isSome
      ↔ (runParsedBytes bytes initialStack).toOption.isSome
  rw [hANF, hStack]

/-- **Dispatch consume theorem (HEADLINE, acceptance bit).** The wave-69/70
discharge restated over `acceptAgrees` (2026-06-11 truthy-top success-bit
repair). The passthrough fragment is VALUE-terminated (every method's body
is one `loadParam`; after the Merkle dispatch chain pops the selector, the
caller's param value heads the stack), so the restatement carries the keyed
truthiness premise `hTopTruthy` (FLAGGED: new hypothesis vs. the
completion-era statement; required — passing through `0` completes but is
NOT accepted). -/
theorem compileSafe_observational_correct_dispatch_consume
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (i : Nat) (rest : List RunarVerification.ANF.Eval.Value)
    (hIdx : (p.methods.filter (·.isPublic))[i]? = some anfM)
    (hWitness : initialStack.stack = .vBigint (Int.ofNat i) :: rest)
    (hNames : ∀ m ∈ p.methods.filter (·.isPublic), m.name ≠ "constructor")
    (hAllPass : ∀ m ∈ p.methods.filter (·.isPublic),
        ∃ (x bn : String) (ty : ANFType) (src : Option SourceLoc),
          m.params = [ANFParam.mk x ty] ∧
          m.body = [ANFBinding.mk bn (.loadParam x) src])
    (hLen2 : 2 ≤ (p.methods.filter (·.isPublic)).length)
    (hLen17 : (p.methods.filter (·.isPublic)).length ≤ 17)
    (x bn : String) (ty : ANFType) (src : Option SourceLoc)
    (hParams : anfM.params = [ANFParam.mk x ty])
    (hBody : anfM.body = [ANFBinding.mk bn (.loadParam x) src])
    (v : RunarVerification.ANF.Eval.Value)
    (hX : initialAnf.lookupParam x = some v)
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := dispatch_consume_completion
    p anfM bytes hPublic hSafe initialAnf initialStack i rest
    hIdx hWitness hNames hAllPass hLen2 hLen17 x bn ty src hParams hBody v hX
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBody]; simp [Lower.bodyEndsInAssert]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)

/-! ### MANDATORY smoke: the dispatch consume theorem fires

The canonical 2-method passthrough contract `D` (`ma(x){return x}`,
`mb(y){return y}`), fired end-to-end with selector `0` choosing `ma`:
`compileSafe` accepts it (deploying the bare 2-branch Merkle dispatch
chain), and on a concrete entry (`x ↦ 7` on the ANF side, witness `0` over
`7` on the deployed stack) the ANF eval and the deployed-bytes run AGREE on
their success bit. -/

private def dpSmokeA : ANFMethod :=
  { name := "ma", params := [ANFParam.mk "x" .bigint],
    body := [ANFBinding.mk "t0" (.loadParam "x") none], isPublic := true }

private def dpSmokeB : ANFMethod :=
  { name := "mb", params := [ANFParam.mk "y" .bigint],
    body := [ANFBinding.mk "t0" (.loadParam "y") none], isPublic := true }

private def dpSmokeProg : ANFProgram :=
  { contractName := "D", properties := [], methods := [dpSmokeA, dpSmokeB] }

private def dpSmokeAnf : State := { params := [("x", .vBigint 7)] }

private def dpSmokeStk : StackState := { stack := [.vBigint 0, .vBigint 7] }

/-- The deployed dispatch smoke bytes are ACCEPTED on the concrete entry
(selector `0` over passthrough value `7` — the `7` heads the final stack,
truthy). -/
private theorem dpSmoke_accepted :
    (match compileSafe dpSmokeProg with
     | .ok bytes => scriptAccepts (runParsedBytes bytes dpSmokeStk)
     | .error _ => false) = true := by
  native_decide

/-- SMOKE — `compileSafe` accepts the canonical 2-passthrough contract and
the dispatch consume theorem fires with selector 0 (RESTATED on the
acceptance bit 2026-06-11). -/
theorem smoke_dispatch_consume_fires :
    ∃ bytes, compileSafe dpSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP dpSmokeProg.methods dpSmokeAnf
          dpSmokeA.body)
        (runParsedBytes bytes dpSmokeStk) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe dpSmokeProg = .ok b := by
    have h : (compileSafe dpSmokeProg).toOption.isSome = true := by native_decide
    cases hc : compileSafe dpSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  have hAccept := dpSmoke_accepted
  rw [hSafe] at hAccept
  exact compileSafe_observational_correct_dispatch_consume
    dpSmokeProg dpSmokeA bytes rfl hSafe dpSmokeAnf dpSmokeStk 0 [.vBigint 7]
    (by rfl) (by rfl)
    (by intro m hm
        simp only [dpSmokeProg, List.filter] at hm
        rcases List.mem_cons.mp hm with h | h
        · subst h; decide
        · rcases List.mem_cons.mp h with h2 | h2
          · subst h2; decide
          · exact absurd h2 (by simp))
    (by intro m hm
        simp only [dpSmokeProg, List.filter] at hm
        rcases List.mem_cons.mp hm with h | h
        · subst h; exact ⟨"x", "t0", .bigint, none, rfl, rfl⟩
        · rcases List.mem_cons.mp h with h2 | h2
          · subst h2; exact ⟨"y", "t0", .bigint, none, rfl, rfl⟩
          · exact absurd h2 (by simp))
    (by decide) (by decide)
    "x" "t0" .bigint none rfl rfl (.vBigint 7) rfl
    (fun _ => Stack.Eval.truthy_of_scriptAccepts hAccept)


end Soundness
end Pipeline
end RunarVerification
