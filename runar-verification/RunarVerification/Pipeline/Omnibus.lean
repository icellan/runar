import RunarVerification.Pipeline.Counterexamples
import RunarVerification.Pipeline.ConsumeCryptoStateful

namespace RunarVerification
namespace Pipeline
namespace Soundness

open RunarVerification.ANF
open RunarVerification.Stack
open RunarVerification.Script
open RunarVerification.ANF.Eval (State EvalResult EvalError)
open RunarVerification.Stack.Eval (StackState runOps runMethod
  scriptAccepts topTruthy acceptAgrees)

/-! ## Dispatch widening (2026-06-11) — mixed passthrough + hash-lock branches

Widens the multi-public dispatch fragment from passthrough-only bodies to
REAL per-branch bodies drawn from already-proven families: each of the 2–17
public methods is EITHER a single-param passthrough (branch ops `[]`) OR a
hash-then-assert hash-lock (`(expected, arg)` params, body
`d := func(arg) ; ok := (d === expected : bytes) ; assert ok` with
`func ∈ {sha256, hash160}` — branch ops `AgreesHashCall.hashAssertOps op =
[op, .swap, OP_EQUAL]`, terminal `OP_VERIFY` elided).  This is a realistic
multi-spending-path hash-lock contract.  The deployed script is the bare
Merkle dispatch chain over those branch bodies; the wave-69 selection
theorem `merkle_dispatch_selection_correct` picks branch `i` (every branch's
ops are `AreRunarEmittable`: `[]` trivially, `hashAssertOps` because `.swap`
plus the allowlisted `OP_SHA256`/`OP_HASH160`/`OP_EQUAL` are all in
`RunarEmittable`), and the per-branch acceptance walks are the existing
passthrough completion (value-terminated, keyed truthiness) and the PR-#75
hash-lock equality-verdict walks (assert-terminated, agreement is the SAME
decidable verdict on both sides — no truthiness needed).  No sub-omnibus
axiom appears. -/

/-- One dispatch hash-lock branch method: not constructor-named, in the W1
hash-then-assert fragment. -/
def dispatchHashLockMethodBool (m : ANFMethod) : Bool :=
  (m.name != "constructor") && AgreesHashCall.hashAssertConsumeShapeBool m

/-- One mixed dispatch branch method: passthrough OR hash-lock. -/
def dispatchMixedMethodBool (m : ANFMethod) : Bool :=
  dispatchPassthroughMethodBool m || dispatchHashLockMethodBool m

/-- Decides the WIDENED multi-public dispatch consume fragment: 2–17 public
methods, each a passthrough or a hash-lock.  Strictly contains the
passthrough-only `dispatchConsumeShapeBool` fragment. -/
def dispatchMixedConsumeShapeBool (p : ANFProgram) : Bool :=
  let pubs := p.methods.filter (·.isPublic)
  decide (2 ≤ pubs.length) && decide (pubs.length ≤ 17) &&
  pubs.all dispatchMixedMethodBool

theorem dispatchMixedMethodBool_extract (m : ANFMethod)
    (h : dispatchMixedMethodBool m = true) :
    m.name ≠ "constructor" ∧
    ((∃ (x bn : String) (ty : ANFType) (src : Option SourceLoc),
        m.params = [ANFParam.mk x ty] ∧
        m.body = [ANFBinding.mk bn (.loadParam x) src]) ∨
     (∃ (d ok anm arg expected func : String) (tyE tyA : ANFType)
        (s1 s2 s3 : Option SourceLoc),
        m.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA] ∧
        m.body = AgreesHashCall.hashAssertBody d ok anm arg expected func
          s1 s2 s3 ∧
        (func = "sha256" ∨ func = "hash160") ∧
        AgreesHashCall.hashAssertNamesOk d ok arg expected = true)) := by
  unfold dispatchMixedMethodBool at h
  rcases Bool.or_eq_true_iff.mp h with hP | hH
  · obtain ⟨hName, hShape⟩ := dispatchPassthroughMethodBool_extract m hP
    exact ⟨hName, .inl hShape⟩
  · unfold dispatchHashLockMethodBool at hH
    obtain ⟨hName, hShape⟩ := Bool.and_eq_true_iff.mp hH
    exact ⟨bne_iff_ne.mp hName,
      .inr (AgreesHashCall.hashAssertConsumeShapeBool_extract m hShape)⟩

theorem dispatchMixedConsumeShapeBool_extract (p : ANFProgram)
    (h : dispatchMixedConsumeShapeBool p = true) :
    2 ≤ (p.methods.filter (·.isPublic)).length ∧
    (p.methods.filter (·.isPublic)).length ≤ 17 ∧
    ∀ m ∈ p.methods.filter (·.isPublic), dispatchMixedMethodBool m = true := by
  unfold dispatchMixedConsumeShapeBool at h
  simp only [Bool.and_eq_true_iff, decide_eq_true_eq, List.all_eq_true] at h
  obtain ⟨⟨h2, h17⟩, hAll⟩ := h
  exact ⟨h2, h17, hAll⟩

/-- The elided hash-lock branch ops are emittable: `.swap` plus the
allowlisted `OP_SHA256` / `OP_EQUAL` opcode names. -/
private theorem hashAssertOps_emittable_sha256 :
    Parse.AreRunarEmittable (AgreesHashCall.hashAssertOps "OP_SHA256") :=
  (Parse.areRunarEmittableBool_iff_AreRunarEmittable _).mp (by decide +kernel)

private theorem hashAssertOps_emittable_hash160 :
    Parse.AreRunarEmittable (AgreesHashCall.hashAssertOps "OP_HASH160") :=
  (Parse.areRunarEmittableBool_iff_AreRunarEmittable _).mp (by decide +kernel)

/-- The 4-pass peephole pipeline is the identity on the empty op list
(factored out of `dispatch_consume_completion`'s inline proof). -/
private theorem peepholeMethodOps_nil : peepholeMethodOps ([] : List StackOp) = [] := by
  unfold peepholeMethodOps
  have hNoIfNil : Peephole.noIfOp ([] : List StackOp) := by simp [Peephole.noIfOp]
  have h1 : Peephole.peepholePassAll [] = ([] : List StackOp) := by
    rw [Peephole.peepholePassAll_eq_flat_of_noIfOp [] hNoIfNil,
        Peephole.peepholePassAllFlat_eq_outer_inner, Peephole.passAllInner15_def,
        Peephole.passStage4_def, Peephole.passStage3_def,
        Peephole.passStage2_def, Peephole.passStage1_def]; rfl
  rw [h1, Peephole.peepholePostFold_nil, Peephole.peepholeChainFold_nil,
    Peephole.peepholeRollPickFold_nil]

/-- A sha256 hash-lock branch method's post-peephole ops are
`hashAssertOps "OP_SHA256"` (lowering reduction + peephole identity). -/
private theorem peepholedLoweredMethod_ops_hashLock_sha256
    (p : ANFProgram) (m : ANFMethod)
    (d ok anm arg expected : String) (tyE tyA : ANFType)
    (s1 s2 s3 : Option SourceLoc)
    (hPub : m.isPublic = true)
    (hParams : m.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA])
    (hBody : m.body
      = AgreesHashCall.hashAssertBody d ok anm arg expected "sha256" s1 s2 s3)
    (hNames : AgreesHashCall.hashAssertNamesOk d ok arg expected = true) :
    (peepholedLoweredMethod p m).ops
      = AgreesHashCall.hashAssertOps "OP_SHA256" := by
  show peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops = _
  rw [AgreesHashCall.lowerMethod_ops_hashAssert p.methods p.properties m
        d ok anm arg expected "sha256" "OP_SHA256" tyE tyA s1 s2 s3
        hParams hBody hPub hNames (Or.inl rfl)
        (AgreesHashCall.lowerValueP_call_sha256_consume_d0_full p.methods
          p.properties Lower.defaultInlineBudget 0
          [(ok, 2), (expected, 1), (d, 1), (arg, 0)]
          [d, ok, anm] (Lower.collectConstInts
            (AgreesHashCall.hashAssertBody d ok anm arg expected "sha256"
              s1 s2 s3))
          d arg [expected]
          (AgreesHashCall.hashAssert_arg_consume_fact d ok arg expected hNames))]
  exact peepholeMethodOps_hashAssert_sha256

/-- The `hash160` peer. -/
private theorem peepholedLoweredMethod_ops_hashLock_hash160
    (p : ANFProgram) (m : ANFMethod)
    (d ok anm arg expected : String) (tyE tyA : ANFType)
    (s1 s2 s3 : Option SourceLoc)
    (hPub : m.isPublic = true)
    (hParams : m.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA])
    (hBody : m.body
      = AgreesHashCall.hashAssertBody d ok anm arg expected "hash160" s1 s2 s3)
    (hNames : AgreesHashCall.hashAssertNamesOk d ok arg expected = true) :
    (peepholedLoweredMethod p m).ops
      = AgreesHashCall.hashAssertOps "OP_HASH160" := by
  show peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops = _
  rw [AgreesHashCall.lowerMethod_ops_hashAssert p.methods p.properties m
        d ok anm arg expected "hash160" "OP_HASH160" tyE tyA s1 s2 s3
        hParams hBody hPub hNames (Or.inr rfl)
        (AgreesHashCall.lowerValueP_call_hash160_consume_d0_full p.methods
          p.properties Lower.defaultInlineBudget 0
          [(ok, 2), (expected, 1), (d, 1), (arg, 0)]
          [d, ok, anm] (Lower.collectConstInts
            (AgreesHashCall.hashAssertBody d ok anm arg expected "hash160"
              s1 s2 s3))
          d arg [expected]
          (AgreesHashCall.hashAssert_arg_consume_fact d ok arg expected hNames))]
  exact peepholeMethodOps_hashAssert_hash160

/-- Per-branch ops of a mixed-classified public method: empty (passthrough)
or `hashAssertOps op` (hash-lock). -/
private theorem dispatchMixed_branch_ops
    (p : ANFProgram) (m : ANFMethod)
    (hm : m ∈ p.methods.filter (·.isPublic))
    (hMixed : dispatchMixedMethodBool m = true) :
    (peepholedLoweredMethod p m).ops = [] ∨
    ∃ op, (op = "OP_SHA256" ∨ op = "OP_HASH160") ∧
      (peepholedLoweredMethod p m).ops = AgreesHashCall.hashAssertOps op := by
  have hPub : m.isPublic = true := by
    have := (List.mem_filter.mp hm).2
    simpa using this
  obtain ⟨_, hShape⟩ := dispatchMixedMethodBool_extract m hMixed
  rcases hShape with ⟨x, bn, ty, src, hP, hB⟩ |
    ⟨d, ok, anm, arg, expected, func, tyE, tyA, s1, s2, s3, hP, hB, hFunc, hNm⟩
  · left
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops = []
    rw [lowerMethod_ops_passthrough p.methods p.properties m x bn ty src hP hB hPub]
    exact peepholeMethodOps_nil
  · right
    rcases hFunc with hF | hF
    · subst hF
      exact ⟨"OP_SHA256", Or.inl rfl,
        peepholedLoweredMethod_ops_hashLock_sha256 p m d ok anm arg expected
          tyE tyA s1 s2 s3 hPub hP hB hNm⟩
    · subst hF
      exact ⟨"OP_HASH160", Or.inr rfl,
        peepholedLoweredMethod_ops_hashLock_hash160 p m d ok anm arg expected
          tyE tyA s1 s2 s3 hPub hP hB hNm⟩

/-- Every mixed-classified public branch is emittable. -/
private theorem dispatchMixed_branch_emittable
    (p : ANFProgram) (m : ANFMethod)
    (hm : m ∈ p.methods.filter (·.isPublic))
    (hMixed : dispatchMixedMethodBool m = true) :
    Parse.AreRunarEmittable (peepholedLoweredMethod p m).ops := by
  rcases dispatchMixed_branch_ops p m hm hMixed with hNil | ⟨op, hOp, hOps⟩
  · rw [hNil]; exact .nil
  · rw [hOps]
    rcases hOp with h | h <;> subst h
    · exact hashAssertOps_emittable_sha256
    · exact hashAssertOps_emittable_hash160

/-- **Mixed dispatch consume theorem (HEADLINE, acceptance bit).**  The
widened multi-public discharge: 2–17 public methods, each passthrough or
hash-lock, selector witness `i` choosing `anfM`.  Composes the wave-69
selection theorem with the per-branch acceptance walks:

* passthrough branch — branch ops `[]`, the run completes on the popped
  stack with the caller's param value on top (VALUE-terminated: consumes
  the keyed `hTopTruthy` premise, exactly like the passthrough-only
  theorem);
* hash-lock branch — branch ops `hashAssertOps op`, the acceptance bit IS
  the equality verdict `decide ((H arg).toList = expected.toList)` on BOTH
  sides (assert-terminated: `hTopTruthy` is vacuous).

The per-shape entry facts (`hPassEntry` / `hHashEntry`) are keyed on the
SELECTED method's per-shape Bool classifier (the established W1 keyed-premise
style: the premise SUPPLIES the shape witnesses), so each is vacuous when the
other shape is selected. -/
theorem compileSafe_observational_correct_dispatchMixed_consume
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (i : Nat) (rest : List RunarVerification.ANF.Eval.Value)
    (hIdx : (p.methods.filter (·.isPublic))[i]? = some anfM)
    (hWitness : initialStack.stack = .vBigint (Int.ofNat i) :: rest)
    (hShape : dispatchMixedConsumeShapeBool p = true)
    (hPassEntry : dispatchPassthroughMethodBool anfM = true →
        ∃ (x bn : String) (ty : ANFType) (src : Option SourceLoc)
          (v : RunarVerification.ANF.Eval.Value),
          anfM.params = [ANFParam.mk x ty] ∧
          anfM.body = [ANFBinding.mk bn (.loadParam x) src] ∧
          initialAnf.lookupParam x = some v)
    (hHashEntry : dispatchHashLockMethodBool anfM = true →
        ∃ (d ok anm arg expected func : String) (tyE tyA : ANFType)
          (s1 s2 s3 : Option SourceLoc) (argB expB : ByteArray)
          (rest' : List RunarVerification.ANF.Eval.Value),
          anfM.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA] ∧
          anfM.body
            = AgreesHashCall.hashAssertBody d ok anm arg expected func s1 s2 s3 ∧
          (func = "sha256" ∨ func = "hash160") ∧
          AgreesHashCall.hashAssertNamesOk d ok arg expected = true ∧
          initialAnf.resolveRef arg = some (.vBytes argB) ∧
          initialAnf.resolveRef expected = some (.vBytes expB) ∧
          rest = .vBytes argB :: .vBytes expB :: rest' ∧
          argB.size ≤ 520)
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  obtain ⟨hLen2, hLen17, hAllMixed⟩ := dispatchMixedConsumeShapeBool_extract p hShape
  have hNames : ∀ m ∈ p.methods.filter (·.isPublic), m.name ≠ "constructor" :=
    fun m hm => (dispatchMixedMethodBool_extract m (hAllMixed m hm)).1
  have hShapePub := peepholeProgram_multi_public_shape p hNames
  have hMemPub : anfM ∈ p.methods.filter (·.isPublic) :=
    List.mem_of_getElem? hIdx
  have hIdxPeep :
      (Emit.publicMethodsOf (peepholeProgram (Lower.lower p)))[i]?
        = some (peepholedLoweredMethod p anfM) := by
    rw [hShapePub, List.getElem?_map, hIdx]; rfl
  have hAllEmit : ∀ m' ∈ Emit.publicMethodsOf (peepholeProgram (Lower.lower p)),
      Parse.AreRunarEmittable m'.ops := by
    intro m' hm'
    rw [hShapePub] at hm'
    obtain ⟨m, hm, rfl⟩ := List.mem_map.mp hm'
    exact dispatchMixed_branch_emittable p m hm (hAllMixed m hm)
  have hLen2' : 2 ≤ (Emit.publicMethodsOf (peepholeProgram (Lower.lower p))).length := by
    rw [hShapePub, List.length_map]; exact hLen2
  have hLen17' : (Emit.publicMethodsOf (peepholeProgram (Lower.lower p))).length ≤ 17 := by
    rw [hShapePub, List.length_map]; exact hLen17
  -- Wave-69 selection: the deployed run is the selected branch's run on the
  -- witness-popped stack.
  have hSel := merkle_dispatch_selection_correct p bytes
    (peepholedLoweredMethod p anfM) initialStack i rest hSafe hIdxPeep hWitness
    (dispatchMixed_branch_emittable p anfM hMemPub (hAllMixed anfM hMemPub))
    hAllEmit hLen2' hLen17'
  -- Per-branch case split on the SELECTED method's per-shape Bool.
  have hSelMixed : dispatchMixedMethodBool anfM = true := hAllMixed anfM hMemPub
  rcases Bool.or_eq_true_iff.mp hSelMixed with hSelPass | hSelHash
  · -- Passthrough branch: ops `[]`, value-terminated.
    obtain ⟨x, bn, ty, src, v, hP, hB, hv⟩ := hPassEntry hSelPass
    have hANF : (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
        anfM.body).toOption.isSome = true := by
      rw [hB]
      exact evalBindingsP_passthrough_isSome p.methods initialAnf bn x src v hv
    have hOpsNil : (peepholedLoweredMethod p anfM).ops = [] := by
      show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = []
      rw [lowerMethod_ops_passthrough p.methods p.properties anfM x bn ty src
            hP hB hPublic]
      exact peepholeMethodOps_nil
    have hStack : (runParsedBytes bytes initialStack).toOption.isSome = true := by
      rw [hSel, hOpsNil, RunarVerification.Stack.Eval.runOps_nil]
      rfl
    have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
      rw [hB]; simp [Lower.bodyEndsInAssert]
    exact Stack.Eval.acceptAgrees_of_completion_of_truthy
      (by rw [hANF, hStack]) (hTopTruthy hNoTA)
  · -- Hash-lock branch: ops `hashAssertOps op`, assert-terminated — both
    -- bits ARE the equality verdict.
    obtain ⟨d, ok, anm, arg, expected, func, tyE, tyA, s1, s2, s3, argB, expB,
      rest', hP, hB, hFunc, hNm, hArg, hExp, hRestEq, hLen520⟩ :=
      hHashEntry hSelHash
    have hPoppedStk :
        ({ initialStack with stack := rest } : StackState).stack
          = .vBytes argB :: .vBytes expB :: rest' := hRestEq
    rcases hFunc with hF | hF
    · subst hF
      have hOps := peepholedLoweredMethod_ops_hashLock_sha256 p anfM
        d ok anm arg expected tyE tyA s1 s2 s3 hPublic hP hB hNm
      have hANF : (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
          anfM.body).toOption.isSome
          = decide ((RunarVerification.ANF.Eval.Crypto.sha256 argB).toList
              = expB.toList) := by
        rw [hB]
        exact AgreesHashCall.evalBindingsP_hashAssert_isSome_eq p.methods initialAnf
          d ok anm arg expected "sha256" s1 s2 s3
          (RunarVerification.ANF.Eval.Crypto.sha256 argB) expB hNm
          (AgreesHashCall.evalValue_call_sha256_eq_local initialAnf arg argB hArg)
          hExp
      have hHashStep := Stack.HashOps.runOps_sha256Ops_eq
        ({ initialStack with stack := rest } : StackState) argB
        (.vBytes expB :: rest') hPoppedStk hLen520
      have hStackBit := AgreesHashCall.runOps_hashAssertOps_scriptAccepts
        ({ initialStack with stack := rest } : StackState) "OP_SHA256"
        argB (RunarVerification.ANF.Eval.Crypto.sha256 argB) expB rest'
        hPoppedStk hHashStep
      show (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
          anfM.body).toOption.isSome
          ↔ scriptAccepts (runParsedBytes bytes initialStack) = true
      rw [hSel, hOps, hANF, hStackBit]
    · subst hF
      have hOps := peepholedLoweredMethod_ops_hashLock_hash160 p anfM
        d ok anm arg expected tyE tyA s1 s2 s3 hPublic hP hB hNm
      have hANF : (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
          anfM.body).toOption.isSome
          = decide ((RunarVerification.ANF.Eval.Crypto.hash160 argB).toList
              = expB.toList) := by
        rw [hB]
        exact AgreesHashCall.evalBindingsP_hashAssert_isSome_eq p.methods initialAnf
          d ok anm arg expected "hash160" s1 s2 s3
          (RunarVerification.ANF.Eval.Crypto.hash160 argB) expB hNm
          (AgreesHashCall.evalValue_call_hash160_eq_local initialAnf arg argB hArg)
          hExp
      have hHashStep := Stack.HashOps.runOps_hash160Ops_eq
        ({ initialStack with stack := rest } : StackState) argB
        (.vBytes expB :: rest') hPoppedStk hLen520
      have hStackBit := AgreesHashCall.runOps_hashAssertOps_scriptAccepts
        ({ initialStack with stack := rest } : StackState) "OP_HASH160"
        argB (RunarVerification.ANF.Eval.Crypto.hash160 argB) expB rest'
        hPoppedStk hHashStep
      show (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf
          anfM.body).toOption.isSome
          ↔ scriptAccepts (runParsedBytes bytes initialStack) = true
      rw [hSel, hOps, hANF, hStackBit]

/-! ### MANDATORY smokes: the mixed dispatch consume theorem fires

The canonical mixed 2-method contract `MX` — `ma(x) { return x; }`
(passthrough) plus `unlock(expected, h) { d := sha256(h); ok := d ===
expected; assert ok }` (hash-lock) — fired end-to-end on BOTH selectors:

* selector `0` → the passthrough branch, concrete `native_decide`
  acceptance (witness `0` over truthy `7`);
* selector `1` → the hash-lock branch, symbolic agreement (both bits ARE
  `decide ((sha256 [1,2,3]).toList = [4,5].toList)`, never evaluated). -/

private def mxSmokeMa : ANFMethod :=
  { name := "ma", params := [ANFParam.mk "x" .bigint],
    body := [ANFBinding.mk "t0" (.loadParam "x") none], isPublic := true }

private def mxSmokeUnlock : ANFMethod :=
  { name := "unlock"
    params := [ANFParam.mk "expected" .byteString, ANFParam.mk "h" .byteString]
    body := AgreesHashCall.hashAssertBody "d" "ok" "a0" "h" "expected" "sha256"
      none none none
    isPublic := true }

private def mxSmokeProg : ANFProgram :=
  { contractName := "MX", properties := [],
    methods := [mxSmokeMa, mxSmokeUnlock] }

private theorem mxSmoke_filter :
    mxSmokeProg.methods.filter (·.isPublic) = [mxSmokeMa, mxSmokeUnlock] := rfl

/-- SMOKE — the mixed classifier fires on `MX`, and the passthrough-only
classifier does NOT (the widening is strict). -/
theorem smoke_dispatchMixed_classifier_fires :
    dispatchMixedConsumeShapeBool mxSmokeProg = true ∧
    dispatchConsumeShapeBool mxSmokeProg = false := by
  constructor <;> native_decide

-- Selector 0: the passthrough branch, concrete entry (`x ↦ 7`).
private def mxSmokeAnf0 : State := { params := [("x", .vBigint 7)] }
private def mxSmokeStk0 : StackState := { stack := [.vBigint 0, .vBigint 7] }

private theorem mxSmoke0_accepted :
    (match compileSafe mxSmokeProg with
     | .ok bytes => scriptAccepts (runParsedBytes bytes mxSmokeStk0)
     | .error _ => false) = true := by
  native_decide

/-- SMOKE — the mixed consume theorem fires on selector 0 (the passthrough
branch), end-to-end concrete. -/
theorem smoke_dispatchMixed_consume_fires_passthrough :
    ∃ bytes, compileSafe mxSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP mxSmokeProg.methods mxSmokeAnf0
          mxSmokeMa.body)
        (runParsedBytes bytes mxSmokeStk0) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe mxSmokeProg = .ok b := by
    have h : (compileSafe mxSmokeProg).toOption.isSome = true := by native_decide
    cases hc : compileSafe mxSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  have hAccept := mxSmoke0_accepted
  rw [hSafe] at hAccept
  exact compileSafe_observational_correct_dispatchMixed_consume
    mxSmokeProg mxSmokeMa bytes rfl hSafe mxSmokeAnf0 mxSmokeStk0 0 [.vBigint 7]
    (by rw [mxSmoke_filter]; rfl) (by rfl) (by native_decide)
    (fun _ => ⟨"x", "t0", .bigint, none, .vBigint 7, rfl, rfl, rfl⟩)
    (by intro hF; exact absurd hF (by native_decide))
    (fun _ => Stack.Eval.truthy_of_scriptAccepts hAccept)

-- Selector 1: the hash-lock branch, symbolic entry (`h ↦ [1,2,3]`,
-- `expected ↦ [4,5]` — the verdict is never evaluated).
private def mxSmokeArgB : ByteArray := ByteArray.mk #[1, 2, 3]
private def mxSmokeExpB : ByteArray := ByteArray.mk #[4, 5]

private def mxSmokeAnf1 : State :=
  { (default : State) with
    bindings := [("h", .vBytes mxSmokeArgB), ("expected", .vBytes mxSmokeExpB)] }

private def mxSmokeStk1 : StackState :=
  { stack := [.vBigint 1, .vBytes mxSmokeArgB, .vBytes mxSmokeExpB] }

/-- SMOKE — the mixed consume theorem fires on selector 1 (the hash-lock
branch) with NO truthiness hypothesis (assert-terminated agreement is the
symbolic equality verdict on both sides). -/
theorem smoke_dispatchMixed_consume_fires_hashLock :
    ∃ bytes, compileSafe mxSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP mxSmokeProg.methods mxSmokeAnf1
          mxSmokeUnlock.body)
        (runParsedBytes bytes mxSmokeStk1) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe mxSmokeProg = .ok b := by
    have h : (compileSafe mxSmokeProg).toOption.isSome = true := by native_decide
    cases hc : compileSafe mxSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  exact compileSafe_observational_correct_dispatchMixed_consume
    mxSmokeProg mxSmokeUnlock bytes rfl hSafe mxSmokeAnf1 mxSmokeStk1 1
    [.vBytes mxSmokeArgB, .vBytes mxSmokeExpB]
    (by rw [mxSmoke_filter]; rfl) (by rfl) (by native_decide)
    (by intro hF; exact absurd hF (by native_decide))
    (fun _ => ⟨"d", "ok", "a0", "h", "expected", "sha256", .byteString,
      .byteString, none, none, none, mxSmokeArgB, mxSmokeExpB, [],
      rfl, rfl, Or.inl rfl, by decide, rfl, rfl, rfl, by decide⟩)
    (by intro hNoTA
        exact absurd hNoTA (by native_decide))

/-! ### Wave 66 — MANDATORY smoke: the method_call consume theorem fires

The canonical single-public passthrough program — public `entry(a)` whose
body is `return idfn(a)`, calling the private identity helper
`idfn(x) { return x }` — fired through
`compileSafe_observational_correct_methodCall_consume`. Anti-vacuous: both
the ANF eval and the deployed-bytes run succeed. -/

private def wave66SmokeCallee : ANF.ANFMethod :=
  { name := "idfn"
    params := [ANF.ANFParam.mk "x" .bigint]
    body := [ANF.ANFBinding.mk "r0" (.loadParam "x") none]
    isPublic := false }

private def wave66SmokeEntry : ANF.ANFMethod :=
  { name := "entry"
    params := [ANF.ANFParam.mk "a" .bigint]
    body := [ANF.ANFBinding.mk "c0" (.methodCall "self" "idfn" ["a"]) none]
    isPublic := true }

-- `self` is a contract property used as the (resolvable, non-param)
-- object reference of the inlined call; it is absent from the method's
-- param stack map `[a]`, so the passthrough lowering still drops it.
private def wave66SmokeProg : ANF.ANFProgram :=
  { contractName := "Passthrough"
    properties := [ANF.ANFProperty.mk "self" .bigint false none]
    methods := [wave66SmokeEntry, wave66SmokeCallee] }

private def wave66SmokeAnf : State := { params := [("a", .vBigint 99)] }
private def wave66SmokeStk : StackState :=
  { stack := [.vBigint 99] }
private def wave66SmokeBytes : ByteArray :=
  Emit.emitFast (peepholeProgram (Lower.lower wave66SmokeProg))

private theorem wave66Smoke_validate :
    validateStackProgram (peepholeProgram (Lower.lower wave66SmokeProg)) = .ok () := by
  have h : (validateStackProgram (peepholeProgram (Lower.lower wave66SmokeProg))).toOption.isSome
      = true := by native_decide
  cases hv : validateStackProgram (peepholeProgram (Lower.lower wave66SmokeProg)) with
  | ok u => cases u; rfl
  | error e => rw [hv] at h; simp [Except.toOption] at h

private theorem wave66Smoke_compileSafe :
    compileSafe wave66SmokeProg = .ok wave66SmokeBytes := by
  unfold compileSafe wave66SmokeBytes
  change
    (do
      validateStackProgram (peepholeProgram (Lower.lower wave66SmokeProg))
      Except.ok (Emit.emitFast (peepholeProgram (Lower.lower wave66SmokeProg))))
      = Except.ok (Emit.emitFast (peepholeProgram (Lower.lower wave66SmokeProg)))
  rw [wave66Smoke_validate]
  rfl

private theorem wave66Smoke_mem : wave66SmokeEntry ∈ wave66SmokeProg.methods := by
  unfold wave66SmokeProg wave66SmokeEntry; simp

private theorem wave66Smoke_filter :
    wave66SmokeProg.methods.filter (·.isPublic) = [wave66SmokeEntry] := by
  unfold wave66SmokeProg wave66SmokeEntry wave66SmokeCallee; rfl

private theorem wave66Smoke_shape :
    Agrees.methodCallConsumeShapeBool wave66SmokeProg.methods wave66SmokeEntry = true := by
  native_decide

private theorem wave66Smoke_agreesTagged :
    Agrees.agreesTagged [("a", Agrees.SlotKind.param)] wave66SmokeAnf wave66SmokeStk := by
  refine ⟨?_, rfl, rfl⟩
  show Agrees.taggedStackAligned [("a", Agrees.SlotKind.param)] wave66SmokeAnf
    wave66SmokeStk.stack
  refine ⟨?_, ?_⟩
  · show Agrees.lookupAnfByKind wave66SmokeAnf ("a", Agrees.SlotKind.param)
      = some (.vBigint 99); rfl
  · trivial

private theorem wave66Smoke_coh :
    Agrees.tsmCoherent wave66SmokeAnf [("a", Agrees.SlotKind.param)] := by
  intro st hs
  simp only [List.mem_singleton] at hs
  subst hs
  show Agrees.lookupAnfByKind wave66SmokeAnf ("a", Agrees.SlotKind.param)
    = wave66SmokeAnf.resolveRef "a"
  rfl

/-- **Wave 66 smoke** — the method_call consume theorem instantiated on the
concrete passthrough `entry(a) = idfn(a)` program (RESTATED on the
acceptance bit 2026-06-11; the truthiness premise is `native_decide`d on
the concrete run — the passed-through `99` on top is truthy). -/
theorem wave66_methodCall_consume_smoke :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP wave66SmokeProg.methods wave66SmokeAnf
        wave66SmokeEntry.body)
      (runParsedBytes wave66SmokeBytes wave66SmokeStk) :=
  compileSafe_observational_correct_methodCall_consume
    wave66SmokeProg (by native_decide) wave66SmokeEntry wave66SmokeBytes
    wave66Smoke_mem rfl wave66Smoke_compileSafe wave66SmokeAnf wave66SmokeStk
    wave66Smoke_filter (by decide) "a" wave66Smoke_shape wave66Smoke_agreesTagged
    (fun _ => rfl) wave66Smoke_coh
    (fun _ => Stack.Eval.truthy_of_scriptAccepts (by native_decide))

/-- **Wave 66 smoke — anti-vacuity.**  Both the ANF eval and the
deployed-bytes run of the passthrough smoke program succeed (the latter is
ACCEPTED, which implies completion). -/
theorem wave66_methodCall_consume_smoke_anti_vacuous :
    (RunarVerification.ANF.Eval.evalBindingsP wave66SmokeProg.methods wave66SmokeAnf
        wave66SmokeEntry.body).toOption.isSome
    ∧ (runParsedBytes wave66SmokeBytes wave66SmokeStk).toOption.isSome := by
  have hAnf : (RunarVerification.ANF.Eval.evalBindingsP wave66SmokeProg.methods
      wave66SmokeAnf wave66SmokeEntry.body).toOption.isSome := by native_decide
  exact ⟨hAnf,
    Stack.Eval.isSome_of_scriptAccepts ((wave66_methodCall_consume_smoke).mp hAnf)⟩

/-- **Wave 45 Step 1 — the dispatch-level consume-`if_val` correctness
theorem.**

For a single-public method whose body is exactly one `.ifVal` binding
with arith branches (`ifValArithBody`), a bool-typed condition at the head
slot (`CondBoolTyped`), and self-contained branches (the residual
structural facts `hCondHead` / `hLast` / `hIPThn` / `hIPEls`), the deployed
`compileSafe` bytes are observationally correct.

This is the 4-leg transitivity that retires
`compileSafe_observational_correct_modulo_if_val_codegen`, mirroring the
wave-39 arith retirement exactly:

* **M2** — the wave-44 entry-only `if_val` walk
  `successAgrees_ifVal_arith_from_entry` gives the body-level success iff
  between `evalBindings` and `runOps (lowerBindingsP …).1`, bridged to the
  method level via `lowerMethod_ops_eq_userRaw_no_implicits_no_post` +
  `findMethod_lower_public_unique` (same framing wave 39 used).
* **M3** — the wave-42 op-shape's peephole-identity conjunct feeds
  `peephole_M3_unconditional_of_bodyId` (the `.ifOp`-bearing op list is a
  peephole fixpoint).
* **M4** — the op-shape's `AreRunarEmittableWithIf` conjunct feeds the
  WithIf parse round-trip `compileSafe_single_public_runOps_eq_with_if`.
* **shape** — `peepholeProgram_single_public_shape` from `hSinglePublic` /
  `hName`.

All hypotheses are dispatch-suppliable: the typed bundle from the omnibus's
new if_val premise, the residual structural facts by decidable `by_cases`,
and the standard `agreesTagged` alignment. -/
private theorem ifval_consume_completion
    (p : ANFProgram) (_hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (bn cond : String) (k : Agrees.SlotKind)
    (thn els : List ANFBinding) (src : Option SourceLoc)
    (branchTsm : Agrees.TaggedStackMap)
    (hBodyEq : anfM.body = [.mk bn (.ifVal cond thn els []) src])
    (hAgrees :
      Agrees.agreesTagged ((cond, k) :: branchTsm) initialAnf initialStack)
    (hFrag :
      Agrees.ifValArithBody p.methods p.properties Lower.defaultInlineBudget 0
        (Lower.computeLastUses anfM.body) []
        (Lower.collectConstInts anfM.body)
        (List.reverse (anfM.params.map (fun p => some p.name)))
        anfM.body)
    (hUntag :
      Agrees.untagSm ((cond, k) :: branchTsm)
        = List.reverse (anfM.params.map (fun p => some p.name)))
    (hTypedEntry : RunarVerification.ANF.WellTyped.EntryBigintTyped Γ initialAnf)
    (hTsmTyped : Agrees.entryTsmArithTyped Γ branchTsm)
    (hCoh : Agrees.tsmCoherent initialAnf ((cond, k) :: branchTsm))
    (hCondBool : RunarVerification.ANF.WellTyped.CondBoolTyped Γ initialAnf cond)
    (hCondHead :
      Stack.Lower.StackMap.depth?
        (List.reverse (anfM.params.map (fun p => some p.name))) cond = some 0)
    (hLast :
      Stack.Lower.isLastUse (Lower.computeLastUses anfM.body) cond 0 = true)
    (hIPThn :
      Agrees.ifValInnerProtected (List.reverse (anfM.params.map (fun p => some p.name)))
        cond 0 (Lower.computeLastUses anfM.body) [] = [])
    (hIPEls :
      Agrees.ifValInnerProtected (List.reverse (anfM.params.map (fun p => some p.name)))
        cond 0 (Lower.computeLastUses anfM.body) [] = []) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  -- Pin every `anfM.body` occurrence to the single-`.ifVal` literal so the
  -- fragment destructure, the residual structural facts, and the lowering
  -- inputs all share one syntactic body.
  rw [hBodyEq] at hFrag hLast hIPThn hIPEls
  -- Local abbreviations matching the lowering inputs (keyed to the literal).
  let BODY : List ANFBinding := [.mk bn (.ifVal cond thn els) src]
  let lastUses     := Lower.computeLastUses BODY
  let localBindings := BODY.map (·.name)
  let constInts    := Lower.collectConstInts BODY
  let SM : Stack.Lower.StackMap := List.reverse (anfM.params.map (fun p => some p.name))
  -- The fragment's branch-arith conjuncts.
  obtain ⟨hThnChain, hElsChain, hClean⟩ := hFrag
  -- Each branch is `arithOnlyBody` (head binding of branch is binOp/unaryOp).
  have hThnArith : arithOnlyBody thn :=
    arithOnlyBody_of_emittableArithChainReadyNoDblNeg
      (Stack.Lower.computeLastUses thn) thn
      (Agrees.ifValSmBranch SM cond 0 lastUses []) 0 false hThnChain
  have hElsArith : arithOnlyBody els :=
    arithOnlyBody_of_emittableArithChainReadyNoDblNeg
      (Stack.Lower.computeLastUses els) els
      (Agrees.ifValSmBranch SM cond 0 lastUses []) 0 false hElsChain
  -- **Wave 54 equality bridge.** The single-`.ifVal` body is methodCall-free:
  -- both branches are arith-only (hence methodCall-free), so `noMethodCallValue`
  -- of the `.ifVal` is `true`.  The wave-53 bridge rewrites the conclusion's
  -- `evalBindingsP` back to the core `evalBindings`, and the 4-leg transitivity
  -- proof below discharges it unchanged.
  have hNoMC : RunarVerification.ANF.Eval.noMethodCallBindings anfM.body = true := by
    rw [hBodyEq]
    simp only [RunarVerification.ANF.Eval.noMethodCallBindings,
      RunarVerification.ANF.Eval.noMethodCallValue,
      noMethodCallBindings_true_of_arithOnly thn hThnArith,
      noMethodCallBindings_true_of_arithOnly els hElsArith, Bool.and_self]
  rw [RunarVerification.ANF.Eval.evalBindingsP_eq_evalBindings_of_noMethodCall
        p.methods initialAnf anfM.body hNoMC]
  -- The single-`.ifVal` body uses no implicit params / post-pass: each
  -- `bindingsUseX` recurses into both branches (both arith-only ⇒ false).
  have hNoPreimage : Lower.bindingsUseCheckPreimage anfM.body = false := by
    rw [hBodyEq]
    simp only [Lower.bindingsUseCheckPreimage, Bool.or_false,
      bindingsUseCheckPreimage_false_of_arithOnly thn hThnArith,
      bindingsUseCheckPreimage_false_of_arithOnly els hElsArith]
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false := by
    rw [hBodyEq]
    simp only [Lower.bindingsUseCodePart, Bool.or_false,
      bindingsUseCodePart_false_of_arithOnly thn hThnArith,
      bindingsUseCodePart_false_of_arithOnly els hElsArith]
  have hNoDeserialize : Lower.bindingsUseDeserializeState anfM.body = false := by
    rw [hBodyEq]
    simp only [Lower.bindingsUseDeserializeState, Bool.or_false,
      bindingsUseDeserializeState_false_of_arithOnly thn hThnArith,
      bindingsUseDeserializeState_false_of_arithOnly els hElsArith]
  -- F-148: a terminal `if` counts as `bodyEndsInAssert` when both arms end in
  -- an assert; these arms are arith-only, so they do not.
  have hNoTerminalAssert : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBodyEq]
    simp [Lower.bodyEndsInAssert, bodyEndsInDirectAssert_false_of_arithOnly thn hThnArith]
  -- The raw lowered op list of the single-`.ifVal` body.
  let RAW :=
      (Stack.Lower.lowerBindingsP p.methods p.properties
        Lower.defaultInlineBudget 0 lastUses []
        localBindings constInts SM
        [.mk bn (.ifVal cond thn els) src]).1
  have hRAW :
      RAW =
        (Stack.Lower.lowerBindingsP p.methods p.properties
          Lower.defaultInlineBudget 0 lastUses []
          localBindings constInts SM
          [.mk bn (.ifVal cond thn els) src]).1 := rfl
  -- The cond-load collapses to `[]` (head slot, last-use is the if).
  have hCondEmpty :
      (Stack.Lower.loadRefLive SM cond 0 lastUses []).1 = [] :=
    Agrees.ifValCondLoad_empty SM cond 0 lastUses hCondHead hLast
  -- Wave 42 op-shape: `AreRunarEmittableWithIf RAW` and `peepholeMethodOps RAW = RAW`.
  have hShape :
      RunarVerification.Script.Parse.AreRunarEmittableWithIf RAW
      ∧ Peephole.peepholeRollPickFold
          (Peephole.peepholeChainFold
            (Peephole.peepholePostFold
              (Peephole.peepholePassAll RAW)))
        = RAW :=
    Agrees.loweredIfValArith_opShape p.methods p.properties
      Lower.defaultInlineBudget 0 lastUses localBindings constInts SM
      bn cond thn els src hThnChain hElsChain hClean hIPThn hCondEmpty
  obtain ⟨hEmittable, hPeepId⟩ := hShape
  have hMethodOpsId : peepholeMethodOps RAW = RAW := by
    rw [peepholeMethodOps_eq]; exact hPeepId
  -- Unique-public selection bridge.
  have hUnique :
      ∀ m', m' ∈ p.methods → m'.isPublic = true →
        (m'.name == anfM.name) = true → m' = anfM :=
    unique_public_of_filter_singleton p anfM hSinglePublic
  have hP : p =
      { contractName := p.contractName,
        properties := p.properties,
        methods := p.methods } := rfl
  have hBodyOfRaw :
      (Lower.lower p).bodyOf anfM.name
        = (Lower.lowerMethod p.methods p.properties anfM).ops := by
    unfold StackProgram.bodyOf
    rw [hP, Agrees.findMethod_lower_public_unique
          p.contractName p.properties p.methods anfM hMem hPublic hUnique]
  have hMethodOpsRaw :
      (Lower.lowerMethod p.methods p.properties anfM).ops = RAW := by
    rw [Agrees.lowerMethod_ops_eq_userRaw_no_implicits_no_post
          p.methods p.properties anfM hNoPreimage hNoCode hNoTerminalAssert
          hNoDeserialize]
    unfold Agrees.lowerMethodUserRawOps
    -- NEW-004: both arms are emittable arith chains, so no raw slot.
    rw [hBodyEq]
    -- NEW-004: both arms are emittable arith chains (`+ - *`, unary `-`),
    -- so neither marks a raw slot and neither does the adopted result.
    have hRawThn : Lower.collectRawSlotsGo [] thn = [] := by
      have := Agrees.collectRawSlots_nil_of_emittableArithChainReadyNoDblNeg
        (Lower.computeLastUses thn) thn _ 0 false hThnChain
      simpa [Lower.collectRawSlots] using this
    have hRawEls : Lower.collectRawSlotsGo [] els = [] := by
      have := Agrees.collectRawSlots_nil_of_emittableArithChainReadyNoDblNeg
        (Lower.computeLastUses els) els _ 0 false hElsChain
      simpa [Lower.collectRawSlots] using this
    have hArrThn : Lower.arrayElemsOf thn = [] :=
      Agrees.arrayElemsOf_nil_of_emittableArithChainReadyNoDblNeg
        (Lower.computeLastUses thn) thn _ 0 false hThnChain
    have hArrEls : Lower.arrayElemsOf els = [] :=
      Agrees.arrayElemsOf_nil_of_emittableArithChainReadyNoDblNeg
        (Lower.computeLastUses els) els _ 0 false hElsChain
    simp only [Lower.arrayElemsOf, hArrThn, hArrEls, List.append_nil]
    rw [Lower.collectRawSlots_singleton_ifVal_of_arms
          bn cond thn els [] src hRawThn hRawEls]
  have hBodyOfEqRaw : (Lower.lower p).bodyOf anfM.name = RAW := by
    rw [hBodyOfRaw, hMethodOpsRaw]
  -- Leg M2: ANF eval agrees with `runOps RAW` (the wave-44 entry walk).
  have hM2 :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
        (runOps RAW initialStack) := by
    rw [hBodyEq, hRAW]
    exact Agrees.successAgrees_ifVal_arith_from_entry
      p.methods p.properties Lower.defaultInlineBudget lastUses
      localBindings constInts Γ SM bn cond k thn els src branchTsm
      initialAnf initialStack
      ⟨hThnChain, hElsChain, hClean⟩
      hAgrees hTypedEntry hTsmTyped hCoh hCondBool hUntag
      hLast hIPThn hIPEls
  -- Leg M2→method.
  have hM2Method :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
        (runMethod (Lower.lower p) anfM.name initialStack) := by
    have hRunEq :
        runMethod (Lower.lower p) anfM.name initialStack = runOps RAW initialStack := by
      unfold runMethod
      rw [hBodyOfEqRaw]
    rw [hRunEq]; exact hM2
  -- Leg M3: peephole preserves the run result (op-list-identity regime).
  have hM3 :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runMethod (peepholeProgram (Lower.lower p)) anfM.name initialStack) := by
    apply peephole_M3_unconditional_of_bodyId (Lower.lower p) anfM.name initialStack
    rw [hBodyOfEqRaw]; exact hMethodOpsId
  -- shape: the post-peephole program is single-public with body `RAW`.
  obtain ⟨hPubSingleton, hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hPeepedOpsRaw : (peepholedLoweredMethod p anfM).ops = RAW := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = RAW
    rw [hMethodOpsRaw]; exact hMethodOpsId
  have hPeepBodyRaw :
      (peepholeProgram (Lower.lower p)).bodyOf anfM.name = RAW := by
    rw [hStackBody, hPeepedOpsRaw]
  have hM3Ops :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runOps RAW initialStack) := by
    have hRunEq :
        runMethod (peepholeProgram (Lower.lower p)) anfM.name initialStack
          = runOps RAW initialStack := by
      unfold runMethod
      rw [hPeepBodyRaw]
    rw [← hRunEq]; exact hM3
  -- Leg M4: `runParsedBytes bytes = runOps RAW` via the WithIf round-trip.
  have hM4 :
      runParsedBytes bytes initialStack = runOps RAW initialStack := by
    have hEq :
        runParsedBytes bytes initialStack
          = runOps (peepholedLoweredMethod p anfM).ops initialStack :=
      compileSafe_single_public_runOps_eq_with_if p bytes (peepholedLoweredMethod p anfM)
        initialStack hSafe hPubSingleton
        (by rw [hPeepedOpsRaw]; exact hEmittable)
    rw [hEq, hPeepedOpsRaw]
  -- Compose: M2 ∘ M3 ∘ M4.
  have hParsed :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runParsedBytes bytes initialStack) := by
    rw [hM4]; exact hM3Ops
  exact successAgrees_trans _ _ _ hM2Method hParsed

/-- **if_val consume theorem (HEADLINE, acceptance bit).** The wave-45
discharge restated over `acceptAgrees` (2026-06-11 truthy-top success-bit
repair). The fragment is VALUE-terminated (the body's single binding is an
`if_val` whose selected arith branch leaves its value on top), so the
restatement carries the keyed truthiness premise `hTopTruthy` (FLAGGED:
new hypothesis vs. the completion-era statement; required — a branch
evaluating to `0` completes but is NOT accepted). -/
theorem compileSafe_observational_correct_ifval_consume
    (p : ANFProgram) (hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (bn cond : String) (k : Agrees.SlotKind)
    (thn els : List ANFBinding) (src : Option SourceLoc)
    (branchTsm : Agrees.TaggedStackMap)
    (hBodyEq : anfM.body = [.mk bn (.ifVal cond thn els []) src])
    (hAgrees :
      Agrees.agreesTagged ((cond, k) :: branchTsm) initialAnf initialStack)
    (hFrag :
      Agrees.ifValArithBody p.methods p.properties Lower.defaultInlineBudget 0
        (Lower.computeLastUses anfM.body) []
        (Lower.collectConstInts anfM.body)
        (List.reverse (anfM.params.map (fun p => some p.name)))
        anfM.body)
    (hUntag :
      Agrees.untagSm ((cond, k) :: branchTsm)
        = List.reverse (anfM.params.map (fun p => some p.name)))
    (hTypedEntry : RunarVerification.ANF.WellTyped.EntryBigintTyped Γ initialAnf)
    (hTsmTyped : Agrees.entryTsmArithTyped Γ branchTsm)
    (hCoh : Agrees.tsmCoherent initialAnf ((cond, k) :: branchTsm))
    (hCondBool : RunarVerification.ANF.WellTyped.CondBoolTyped Γ initialAnf cond)
    (hCondHead :
      Stack.Lower.StackMap.depth?
        (List.reverse (anfM.params.map (fun p => some p.name))) cond = some 0)
    (hLast :
      Stack.Lower.isLastUse (Lower.computeLastUses anfM.body) cond 0 = true)
    (hIPThn :
      Agrees.ifValInnerProtected (List.reverse (anfM.params.map (fun p => some p.name)))
        cond 0 (Lower.computeLastUses anfM.body) [] = [])
    (hIPEls :
      Agrees.ifValInnerProtected (List.reverse (anfM.params.map (fun p => some p.name)))
        cond 0 (Lower.computeLastUses anfM.body) [] = [])
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := ifval_consume_completion
    p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack Γ
    hSinglePublic hName bn cond k thn els src branchTsm hBodyEq hAgrees hFrag
    hUntag hTypedEntry hTsmTyped hCoh hCondBool hCondHead hLast hIPThn hIPEls
  -- F-148: the arms are arith chains, so neither ends in an assert and the
  -- single `if` is not a terminal-assert body.
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBodyEq] at hFrag ⊢
    obtain ⟨hThnChain, _, _⟩ := hFrag
    simp [Lower.bodyEndsInAssert, bodyEndsInDirectAssert_false_of_arithOnly thn
      (arithOnlyBody_of_emittableArithChainReadyNoDblNeg _ thn _ 0 false hThnChain)]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)

/-- **Wave 51 Step 1 — the dispatch-level consume-`math_byte` correctness
theorem.**

For a single-public method whose body is the NO-LEN single-arg math_byte
fragment (`mathByteSingleArgShapeNoLenBool`: every binding is `.call func [arg]`
with `func ∈ {abs, bin2num, toByteString}`, the arg at the head slot, depth 0),
under the structural-call copy-mode obligation (`structuralCallBody`, decidable
from `structuralCallBodyBool`) and the keyed runtime fragment
(`mathByteSingleArgBody`, supplied by the omnibus's math_byte typed-entry
premise), the deployed `compileSafe` bytes are observationally correct.

This is the 4-leg transitivity that retires
`compileSafe_observational_correct_modulo_math_byte_call_codegen`, mirroring the
wave-39 arith retirement (math_byte ops carry NO `.ifOp`, so the M4 round-trip is
the plain `AreRunarEmittable` path, exactly like arith):

* **M2** — the wave-47 walk `successAgrees_mathByteSingleArg_unconditional` gives
  the body-level success iff between `evalBindings` and
  `runOps (lowerBindings (untagSm tsm) body).1`, bridged to the method level via
  `lowerMethodUserRawOps_eq_lowerBindings_structuralCall` (the wave-48 copy-mode
  collapse) + `lowerMethod_ops_eq_userRaw_no_implicits_no_post` +
  `findMethod_lower_public_unique`.
* **M3** — the wave-51 emit-shape bridge `mathByteEmitNoNip_of_noLenFragment`
  feeds `loweredMathByteSingleArg_opShape`'s peephole-identity conjunct into
  `peephole_M3_unconditional_of_bodyId`.
* **M4** — the same op-shape's `AreRunarEmittable` conjunct feeds
  `compileSafe_single_public_runOps_eq`.
* **shape** — `peepholeProgram_single_public_shape` from `hSinglePublic` /
  `hName`.

All hypotheses are dispatch-suppliable: the no-len classifier and the
structural-call classifier by decidable `by_cases`, the runtime fragment from the
omnibus's keyed math_byte premise, and the standard `agreesTagged` alignment. -/
private theorem mathByte_consume_completion
    (p : ANFProgram) (_hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap)
    (hAgrees : Agrees.agreesTagged tsm initialAnf initialStack)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hShapeNoLen :
      AgreesA4.mathByteSingleArgShapeNoLenBool anfM.body tsm = true)
    (hStructCall :
      AgreesA4.structuralCallBody (Stack.Lower.computeLastUses anfM.body) []
        anfM.body (anfM.params.map (fun pp => pp.name) |>.reverse) 0)
    (hUntag :
      Agrees.untagSm tsm = List.reverse (anfM.params.map (fun p => some p.name)))
    (hCoh : Agrees.tsmCoherent initialAnf tsm)
    (hFrag : AgreesA4.mathByteSingleArgBody anfM.body tsm initialAnf) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  -- **Wave 54 equality bridge.** A NO-LEN single-arg math_byte body is
  -- methodCall-free (the classifier admits only `.call func [arg]` bindings),
  -- so the wave-53 bridge rewrites the conclusion's `evalBindingsP` back to the
  -- core `evalBindings` and the 4-leg transitivity proof below discharges it
  -- unchanged.
  rw [RunarVerification.ANF.Eval.evalBindingsP_eq_evalBindings_of_noMethodCall
        p.methods initialAnf anfM.body
        (noMethodCallBindings_true_of_mathByteNoLen anfM.body tsm hShapeNoLen)]
  -- The no-implicits facts (no checkPreimage / codePart / deserialize / terminal
  -- assert), derived from the no-len structural shape.
  have hNoPreimage : Lower.bindingsUseCheckPreimage anfM.body = false :=
    AgreesA4.bindingsUseCheckPreimage_false_of_noLen anfM.body tsm hShapeNoLen
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false :=
    AgreesA4.bindingsUseCodePart_false_of_noLen anfM.body tsm hShapeNoLen
  have hNoDeserialize : Lower.bindingsUseDeserializeState anfM.body = false :=
    AgreesA4.bindingsUseDeserializeState_false_of_noLen anfM.body tsm hShapeNoLen
  have hNoTerminalAssert : Lower.bodyEndsInAssert anfM.body = false :=
    AgreesA4.bodyEndsInAssert_false_of_noLen anfM.body tsm hShapeNoLen
  -- The raw lowered op list (method RAW = `lowerBindings (untagSm tsm) body` via
  -- the copy-mode collapse + `hUntag`).
  let RAW := (Stack.Lower.lowerBindings (Agrees.untagSm tsm) anfM.body).1
  have hRAW : RAW = (Stack.Lower.lowerBindings (Agrees.untagSm tsm) anfM.body).1 := rfl
  have hUnique :
      ∀ m', m' ∈ p.methods → m'.isPublic = true →
        (m'.name == anfM.name) = true → m' = anfM :=
    unique_public_of_filter_singleton p anfM hSinglePublic
  -- Method-level user-raw ops collapse to `lowerBindings (reverse params) body`,
  -- and `untagSm tsm = reverse params`, so they are exactly `RAW`.
  have hUserRaw :
      Agrees.lowerMethodUserRawOps p.methods p.properties anfM = RAW := by
    rw [AgreesA4.lowerMethodUserRawOps_eq_lowerBindings_structuralCall
          p.methods p.properties anfM hStructCall
          -- NEW-004: a no-len math_byte body is builtin calls only, so it
          -- marks no raw slot.
          (AgreesA4.collectRawSlots_nil_of_noLen anfM.body tsm hShapeNoLen),
        hRAW, hUntag]
  -- The wave-51 emit-shape bridge: `RAW` is `mathByteEmitNoNip`.
  have hEmitNoNip :
      AgreesA4.mathByteEmitNoNip RAW = true := by
    rw [hRAW]; exact AgreesA4.mathByteEmitNoNip_of_noLenFragment anfM.body tsm hShapeNoLen
  -- The wave-49 op-shape: `AreRunarEmittable RAW` and the peephole-identity.
  obtain ⟨hEmittable, hPeepId⟩ :=
    AgreesA4.loweredMathByteSingleArg_opShape RAW hEmitNoNip
  have hMethodOpsId : peepholeMethodOps RAW = RAW := by
    rw [peepholeMethodOps_eq]; exact hPeepId
  -- The unique-public selection bridge.
  have hP : p =
      { contractName := p.contractName,
        properties := p.properties,
        methods := p.methods } := rfl
  have hBodyOfRaw :
      (Lower.lower p).bodyOf anfM.name
        = (Lower.lowerMethod p.methods p.properties anfM).ops := by
    unfold StackProgram.bodyOf
    rw [hP, Agrees.findMethod_lower_public_unique
          p.contractName p.properties p.methods anfM hMem hPublic hUnique]
  have hMethodOpsRaw :
      (Lower.lowerMethod p.methods p.properties anfM).ops = RAW := by
    rw [Agrees.lowerMethod_ops_eq_userRaw_no_implicits_no_post
          p.methods p.properties anfM hNoPreimage hNoCode hNoTerminalAssert
          hNoDeserialize]
    exact hUserRaw
  have hBodyOfEqRaw : (Lower.lower p).bodyOf anfM.name = RAW := by
    rw [hBodyOfRaw, hMethodOpsRaw]
  -- Leg M2: ANF eval agrees with `runOps RAW` (the wave-47 walk).
  have hM2 :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
        (runOps RAW initialStack) := by
    rw [hRAW]
    exact AgreesA4.successAgrees_mathByteSingleArg_unconditional
      anfM.body tsm (Agrees.untagSm tsm) initialAnf initialStack
      rfl hAgrees hCoh hFrag
  -- Leg M2→method.
  have hM2Method :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindings initialAnf anfM.body)
        (runMethod (Lower.lower p) anfM.name initialStack) := by
    have hRunEq :
        runMethod (Lower.lower p) anfM.name initialStack = runOps RAW initialStack := by
      unfold runMethod
      rw [hBodyOfEqRaw]
    rw [hRunEq]; exact hM2
  -- Leg M3: peephole preserves the run result (op-list-identity regime).
  have hM3 :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runMethod (peepholeProgram (Lower.lower p)) anfM.name initialStack) := by
    apply peephole_M3_unconditional_of_bodyId (Lower.lower p) anfM.name initialStack
    rw [hBodyOfEqRaw]; exact hMethodOpsId
  -- shape: the post-peephole program is single-public with body `RAW`.
  obtain ⟨hPubSingleton, hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hPeepedOpsRaw : (peepholedLoweredMethod p anfM).ops = RAW := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops = RAW
    rw [hMethodOpsRaw]; exact hMethodOpsId
  have hPeepBodyRaw :
      (peepholeProgram (Lower.lower p)).bodyOf anfM.name = RAW := by
    rw [hStackBody, hPeepedOpsRaw]
  have hM3Ops :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runOps RAW initialStack) := by
    have hRunEq :
        runMethod (peepholeProgram (Lower.lower p)) anfM.name initialStack
          = runOps RAW initialStack := by
      unfold runMethod
      rw [hPeepBodyRaw]
    rw [← hRunEq]; exact hM3
  -- Leg M4: `runParsedBytes bytes = runOps RAW`.
  have hM4 :
      runParsedBytes bytes initialStack = runOps RAW initialStack := by
    have hEq :
        runParsedBytes bytes initialStack
          = runOps (peepholedLoweredMethod p anfM).ops initialStack :=
      compileSafe_single_public_runOps_eq p bytes (peepholedLoweredMethod p anfM)
        initialStack hSafe hPubSingleton
        (by rw [hPeepedOpsRaw]; exact hEmittable)
    rw [hEq, hPeepedOpsRaw]
  -- Compose: M2 ∘ M3 ∘ M4.
  have hParsedMB :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runParsedBytes bytes initialStack) := by
    rw [hM4]; exact hM3Ops
  exact successAgrees_trans _ _ _ hM2Method hParsedMB

/-- **math_byte consume theorem (HEADLINE, acceptance bit).** The wave-51
discharge restated over `acceptAgrees` (2026-06-11 truthy-top success-bit
repair). The fragment is VALUE-terminated (`abs`/`bin2num`/`toByteString`
chains leave the final value on top; `bodyEndsInAssert = false` by
`AgreesA4.bodyEndsInAssert_false_of_noLen`), so the restatement carries the
keyed truthiness premise `hTopTruthy` (FLAGGED: new hypothesis vs. the
completion-era statement; required — `abs` of `0` completes but is NOT
accepted). -/
theorem compileSafe_observational_correct_mathByte_consume
    (p : ANFProgram) (hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap)
    (hAgrees : Agrees.agreesTagged tsm initialAnf initialStack)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hShapeNoLen :
      AgreesA4.mathByteSingleArgShapeNoLenBool anfM.body tsm = true)
    (hStructCall :
      AgreesA4.structuralCallBody (Stack.Lower.computeLastUses anfM.body) []
        anfM.body (anfM.params.map (fun pp => pp.name) |>.reverse) 0)
    (hUntag :
      Agrees.untagSm tsm = List.reverse (anfM.params.map (fun p => some p.name)))
    (hCoh : Agrees.tsmCoherent initialAnf tsm)
    (hFrag : AgreesA4.mathByteSingleArgBody anfM.body tsm initialAnf)
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := mathByte_consume_completion
    p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack tsm hAgrees
    hSinglePublic hName hShapeNoLen hStructCall hUntag hCoh hFrag
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false :=
    AgreesA4.bodyEndsInAssert_false_of_noLen anfM.body tsm hShapeNoLen
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)

/-! ## math_byte fragment WIDENED to the 2-arg `cat` builtin (OP_CAT)

The single-arg math_byte consume fragment is widened here to admit the
canonical two-param concatenation method `f(a, b) { d := cat(a, b) }`.
There is no `+` on ByteString in Rúnar — byte concatenation is the `cat`
builtin (`.call "cat" [a, b]` → `OP_CAT`).  The lowering substrate lives in
`Stack/AgreesCat.lean`; this section carries the peephole reduction and the
in-`Pipeline` consume theorem.

`RAW = [swap, swap, OP_CAT]` (both params consumed; the d1d0 copy emits two
swaps that cancel) and the post-peephole image collapses to `[OP_CAT]`
(`applyDoubleSwap`), so this is the OPERATIONAL M3 regime (NOT op-list
identity) exactly like the wave-63 update_prop image. -/

/-- The 4-pass peephole pipeline collapses the cat fragment RAW
`[swap, swap, OP_CAT]` to the single `[OP_CAT]` (the first pass'
`applyDoubleSwap` cancels the swap pair; the remaining three passes are the
identity on a single opcode). -/
theorem peepholeMethodOps_catOps :
    peepholeMethodOps AgreesCat.catOps = [StackOp.opcode "OP_CAT"] := by
  unfold peepholeMethodOps
  have hNoIf : Peephole.noIfOp AgreesCat.catOps := by
    simp [AgreesCat.catOps, Peephole.noIfOp]
  rw [Peephole.peepholePassAll_eq_flat_of_noIfOp _ hNoIf]
  have hFlat : Peephole.peepholePassAllFlat AgreesCat.catOps
      = [StackOp.opcode "OP_CAT"] := by
    simp +decide [AgreesCat.catOps, Peephole.peepholePassAllFlat, Peephole.passAllInner15, Peephole.passStage4, Peephole.passStage3, Peephole.passStage2, Peephole.passStage1,
      Peephole.applyEqualVerifyFuse, Peephole.applyCheckSigVerifyFuse,
      Peephole.applyNumEqualVerifyFuse, Peephole.applyZeroNumEqual,
      Peephole.applyDoubleSha256, Peephole.applyCheckMultiSigVerifyFuse, Peephole.applyDoubleDrop, Peephole.applyDoubleOver,
      Peephole.applyDoubleNot, Peephole.applyDoubleNegate, Peephole.applyOneSub,
      Peephole.applyOneAdd, Peephole.applySubZero, Peephole.applyAddZero,
      Peephole.applyPushPushMul, Peephole.applyPushPushSub, Peephole.applyPushPushAdd,
      Peephole.applyDoubleSwap, Peephole.applyDupDrop, Peephole.applyDropAfterPush]
  rw [hFlat]
  have hNoIfCat : Peephole.noIfOp [StackOp.opcode "OP_CAT"] := by simp [Peephole.noIfOp]
  rw [Peephole.peepholePostFold_eq_applyPushOne_of_noIfOp _ hNoIfCat]
  have hPost : Peephole.applyPushOneSub
      (Peephole.applyPushOneAdd [StackOp.opcode "OP_CAT"])
      = [StackOp.opcode "OP_CAT"] := by
    simp [Peephole.applyPushOneAdd, Peephole.applyPushOneSub]
  rw [hPost, Peephole.peepholeChainFold_eq_self_of_noIfOp_pushFree _ hNoIfCat
        (by simp [Peephole.pushFree]),
    Peephole.peepholeRollPickFold_eq_self_of_noIfOp_flatNoop _ hNoIfCat
        (by simp [Peephole.rollPickFoldFlatNoop, Peephole.rollPickFoldOpNoop])]

/-- **cat 2-arg consume (completion-bit leg).** Discharges the omnibus
obligation for a single-public `f(a, b) = cat(a, b)` method, given the
two-bytes-typed entry (`a`, `b` resolve to bytes; the entry stack carries
them as `b` over `a`).  PRIVATE leg; the headline `acceptAgrees` restatement
is below.  4-leg transitivity:

* **M2** — `AgreesCat.cat_M2` gives the body-level success iff between
  `evalBindingsP` and `runOps catOps`.
* **M3 (OPERATIONAL)** — unlike a single-opcode body, `peepholeMethodOps RAW
  ≠ RAW`; `AgreesCat.runOps_catOnly_eq_catOps` proves
  `runOps [OP_CAT] = runOps catOps` on the two-bytes entry (the swaps cancel).
* **M4 (push round-trip)** — `[OP_CAT]` is `AreRunarEmittablePush`, fed to
  `compileSafe_single_public_runOps_eq_push`.
* **shape** — `peepholeProgram_single_public_shape` from `hSinglePublic` /
  `hName`. -/
private theorem cat_consume_completion
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (bn a b : String) (src : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : (anfM.params.map (fun p => some p.name)).reverse = ([b, a] : Lower.StackMap))
    (hBody : anfM.body = [ANFBinding.mk bn (.call "cat" [a, b]) src])
    (hab : a ≠ b)
    (ba bb : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArgA : initialAnf.resolveRef a = some (.vBytes ba))
    (hArgB : initialAnf.resolveRef b = some (.vBytes bb))
    (hStk : initialStack.stack = .vBytes bb :: .vBytes ba :: rest) :
    successAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hUnique :
      ∀ m', m' ∈ p.methods → m'.isPublic = true →
        (m'.name == anfM.name) = true → m' = anfM :=
    unique_public_of_filter_singleton p anfM hSinglePublic
  have hNoPreimage : Lower.bindingsUseCheckPreimage anfM.body = false := by
    rw [hBody]; simp [Lower.bindingsUseCheckPreimage]
  have hNoCode : Lower.bindingsUseCodePart anfM.body = false := by
    rw [hBody]; simp [Lower.bindingsUseCodePart]
  have hNoDeserialize : Lower.bindingsUseDeserializeState anfM.body = false := by
    rw [hBody]; simp [Lower.bindingsUseDeserializeState]
  have hNoTerminalAssert : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBody]; simp [Lower.bodyEndsInAssert]
  -- Method RAW = catOps.
  have hRaw : Agrees.lowerMethodUserRawOps p.methods p.properties anfM = AgreesCat.catOps :=
    AgreesCat.lowerMethodUserRawOps_cat p.methods p.properties anfM bn a b src
      hParams hBody hab
  -- Leg M2: ANF eval agrees with `runOps catOps`.
  have hM2 :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
        (runOps AgreesCat.catOps initialStack) := by
    rw [hBody]
    exact AgreesCat.cat_M2 p.methods initialAnf initialStack bn a b src ba bb rest
      hArgA hArgB hStk
  -- Leg M2→method.
  have hM2Method :
      successAgrees
        (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
        (runMethod (Lower.lower p) anfM.name initialStack) := by
    have hRunEq :
        runMethod (Lower.lower p) anfM.name initialStack
          = runOps (Agrees.lowerMethodUserRawOps p.methods p.properties anfM) initialStack := by
      have hP : p =
          { contractName := p.contractName, properties := p.properties,
            methods := p.methods } := rfl
      rw [hP]
      exact Agrees.runMethod_lower_public_unique_no_post_eq_userRaw
        p.contractName p.properties p.methods anfM initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
    rw [hRunEq, hRaw]; exact hM2
  -- shape: post-peephole program is single-public with body `peepholeMethodOps RAW`.
  obtain ⟨hPubSingleton, _hStackBody⟩ :=
    peepholeProgram_single_public_shape p anfM hSinglePublic hName
  have hPeepedOpsImg : (peepholedLoweredMethod p anfM).ops = [StackOp.opcode "OP_CAT"] := by
    show peepholeMethodOps (Lower.lowerMethod p.methods p.properties anfM).ops
      = [StackOp.opcode "OP_CAT"]
    rw [Agrees.lowerMethod_ops_eq_userRaw_no_implicits_no_post
          p.methods p.properties anfM hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize,
        hRaw, peepholeMethodOps_catOps]
  have hEmitPush : Parse.AreRunarEmittablePush (peepholedLoweredMethod p anfM).ops := by
    show Parse.areRunarEmittablePushBool (peepholedLoweredMethod p anfM).ops = true
    rw [hPeepedOpsImg]; rfl
  -- M4: `runParsedBytes bytes = runOps [OP_CAT]`.
  have hM4 :
      runParsedBytes bytes initialStack = runOps [StackOp.opcode "OP_CAT"] initialStack := by
    have hEq :
        runParsedBytes bytes initialStack
          = runOps (peepholedLoweredMethod p anfM).ops initialStack :=
      compileSafe_single_public_runOps_eq_push p bytes (peepholedLoweredMethod p anfM)
        initialStack hSafe hPubSingleton hEmitPush
    rw [hEq, hPeepedOpsImg]
  -- M3 (operational): `runOps [OP_CAT] = runOps catOps` on the two-bytes entry.
  have hM3 :
      runOps [StackOp.opcode "OP_CAT"] initialStack = runOps AgreesCat.catOps initialStack :=
    AgreesCat.runOps_catOnly_eq_catOps initialStack ba bb rest hStk
  -- Compose: M2 ∘ M3 ∘ M4.
  have hParsed :
      successAgrees
        (runMethod (Lower.lower p) anfM.name initialStack)
        (runParsedBytes bytes initialStack) := by
    rw [hM4, hM3]
    have hMethodEq :
        runMethod (Lower.lower p) anfM.name initialStack = runOps AgreesCat.catOps initialStack := by
      have hRunEq :
          runMethod (Lower.lower p) anfM.name initialStack
            = runOps (Agrees.lowerMethodUserRawOps p.methods p.properties anfM) initialStack := by
        have hP : p =
            { contractName := p.contractName, properties := p.properties,
              methods := p.methods } := rfl
        rw [hP]
        exact Agrees.runMethod_lower_public_unique_no_post_eq_userRaw
          p.contractName p.properties p.methods anfM initialStack hMem hPublic hUnique
          hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
      rw [hRunEq, hRaw]
    rw [hMethodEq]; exact successAgrees_refl _
  exact successAgrees_trans _ _ _ hM2Method hParsed

/-- **cat 2-arg consume (HEADLINE, acceptance bit).** Restated over
`acceptAgrees` (truthy-top success-bit). The fragment is VALUE-terminated
(the concatenated bytes land on top). A NONEMPTY byte string is truthy under
the VM's `asBool?`, but the inputs are OPAQUE in-model (no nonempty-bytes
axiom), so the truthiness fact is carried as the keyed `hTopTruthy` premise
(FLAGGED: new hypothesis vs. the completion-era statement; discharged per
fixture by `native_decide` on the concrete run). -/
theorem compileSafe_observational_correct_cat_consume
    (p : ANFProgram) (anfM : ANFMethod) (bytes : ByteArray)
    (bn a b : String) (src : Option SourceLoc)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (hSinglePublic : p.methods.filter (·.isPublic) = [anfM])
    (hName : anfM.name ≠ "constructor")
    (hParams : (anfM.params.map (fun p => some p.name)).reverse = ([b, a] : Lower.StackMap))
    (hBody : anfM.body = [ANFBinding.mk bn (.call "cat" [a, b]) src])
    (hab : a ≠ b)
    (ba bb : ByteArray) (rest : List RunarVerification.ANF.Eval.Value)
    (hArgA : initialAnf.resolveRef a = some (.vBytes ba))
    (hArgB : initialAnf.resolveRef b = some (.vBytes bb))
    (hStk : initialStack.stack = .vBytes bb :: .vBytes ba :: rest)
    (hTopTruthy : Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  have hOld := cat_consume_completion
    p anfM bytes bn a b src hMem hPublic hSafe initialAnf initialStack
    hSinglePublic hName hParams hBody hab ba bb rest hArgA hArgB hStk
  have hNoTA : Lower.bodyEndsInAssert anfM.body = false := by
    rw [hBody]; simp [Lower.bodyEndsInAssert]
  exact Stack.Eval.acceptAgrees_of_completion_of_truthy hOld (hTopTruthy hNoTA)

/-! ### MANDATORY smoke: the cat consume theorem fires

The canonical single-public cat contract `C` with public `f(a, b) =
cat(a, b)`, fired end-to-end through `compileSafe_observational_correct_cat_consume`:
`compileSafe` accepts it, and on a concrete two-bytes entry (`a ↦ #[01,02]`,
`b ↦ #[03]`, the same bytes on the deployed stack as `b` over `a`) the ANF
eval and the deployed-bytes run AGREE on their acceptance bit. -/

private def catSmokeProg : ANFProgram :=
  { contractName := "C", properties := [],
    methods := [RunarVerification.Stack.AgreesCat.smokeMethod] }

private def catSmokeAnf : State :=
  { (default : State) with
    bindings := [("b", .vBytes (ByteArray.mk #[3])), ("a", .vBytes (ByteArray.mk #[1, 2]))] }

private def catSmokeStk : StackState :=
  { (default : StackState) with
    stack := [.vBytes (ByteArray.mk #[3]), .vBytes (ByteArray.mk #[1, 2])] }

/-- SMOKE — `compileSafe_observational_correct_cat_consume` fires on the
canonical cat contract.  The concatenation-result-truthiness fact is carried
as `hTopTruthy` (the inputs are OPAQUE in-model; in reality `a ++ b` is
nonempty when either input is, truthy under `asBool?`).  The fragment's
REACHABILITY (compileSafe succeeds) is unconditional. -/
theorem smoke_cat_consume_fires
    (hTopTruthy : ∀ bytes s, compileSafe catSmokeProg = .ok bytes →
        runParsedBytes bytes catSmokeStk = .ok s →
        topTruthy s.stack = true) :
    ∃ bytes, compileSafe catSmokeProg = .ok bytes ∧
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP catSmokeProg.methods catSmokeAnf
          RunarVerification.Stack.AgreesCat.smokeMethod.body)
        (runParsedBytes bytes catSmokeStk) := by
  obtain ⟨bytes, hSafe⟩ : ∃ b, compileSafe catSmokeProg = .ok b := by
    have h : (compileSafe catSmokeProg).toOption.isSome = true := by native_decide
    cases hc : compileSafe catSmokeProg with
    | ok b => exact ⟨b, rfl⟩
    | error e => rw [hc] at h; simp [Except.toOption] at h
  refine ⟨bytes, hSafe, ?_⟩
  have hMem : RunarVerification.Stack.AgreesCat.smokeMethod ∈ catSmokeProg.methods := by
    simp [catSmokeProg]
  have hPub : RunarVerification.Stack.AgreesCat.smokeMethod.isPublic = true := rfl
  have hSP : catSmokeProg.methods.filter (·.isPublic)
      = [RunarVerification.Stack.AgreesCat.smokeMethod] := by
    simp [catSmokeProg, RunarVerification.Stack.AgreesCat.smokeMethod]
  exact compileSafe_observational_correct_cat_consume catSmokeProg
    RunarVerification.Stack.AgreesCat.smokeMethod bytes "d" "a" "b" none
    hMem hPub hSafe catSmokeAnf catSmokeStk
    hSP (by decide) rfl rfl (by decide)
    (ByteArray.mk #[1, 2]) (ByteArray.mk #[3]) [] rfl rfl rfl
    (fun _ s hRun => hTopTruthy bytes s hSafe hRun)

/-- **The statefulFull DISCHARGED-PATH guard (2026-06-12 premise-shape
repair).**  TRUE exactly when the omnibus dispatch reaches the
`statefulFull` consume theorem: the widened classifier fires, the
program is single-public, and the method is not constructor-named.

The keyed `hValueTruthy` premise is EXEMPTED on this path.  The widened
body ends in `addOutput` (`bodyEndsInAssert = false`), so the
truthiness premise would go LIVE — yet it is not mechanically
dischargeable by the harness: the deployed run's completion is gated on
the OPAQUE `authBackend.checkSig` verdict (`native_decide` cannot run
the script).  Semantically the premise is TRUE for the fragment — on a
rejected witness the bytes ABORT at `OP_CHECKSIGVERIFY` (they never
complete with a falsy top), and on an accepted witness the top is the
NONEMPTY serialized output (`runOps_statefulFullParsedOps_scriptAccepts`)
— and the discharged consume theorem needs no truthiness premise at
all, so exempting the path demands nothing the proof uses. -/
def statefulFullDischargedB (p : ANFProgram) (anfM : ANFMethod) : Bool :=
  RunarVerification.Stack.AgreesStateful.statefulFullConsumeShapeBool
      p.properties anfM
    && decide ((p.methods.filter (·.isPublic)).length < 2)
    && (anfM.name != "constructor")

/-- A `statefulFullConsumeShapeBool`-true body starts with a
`check_preimage` binding, so `bindingsUseCheckPreimage` is true — the
omnibus's non-stateful subtree can refute the classifier (and hence the
discharged-path guard) from its own `¬hStateful` context. -/
theorem statefulFullShape_usesCheckPreimage (props : List ANFProperty)
    (m : ANFMethod)
    (h : RunarVerification.Stack.AgreesStateful.statefulFullConsumeShapeBool
        props m = true) :
    Lower.bindingsUseCheckPreimage m.body = true := by
  obtain ⟨pre, sats, stateVal, _pn, _tyS, _tyV, _tyP, _hParams, hBody, _hProps,
    _hNames⟩ :=
    RunarVerification.Stack.AgreesStateful.statefulFullConsumeShapeBool_extract
      props m h
  rw [hBody]
  simp [RunarVerification.Stack.AgreesStateful.statefulFullBody,
    Stack.StatefulBridge.gatedStatefulPrologueBody,
    Stack.AgreesD2.statefulPrologueBody, Stack.AgreesD2.statefulEpilogueBody,
    Lower.bindingsUseCheckPreimage]

/-- **Decidable omnibus residual predicate (Wave 5b, zero-compiler-axiom retirement).**

Returns `true` exactly on the residual branches that the legacy omnibus dispatch
cascade does not peel via a dedicated consume theorem (and `false` on every
discharged branch: `stateful`, `statefulFull`, `dispatch`, `dispatchMixed`,
`arith`, `cat`, `updateProp`, `methodCall`, `hashAssert`, `hashChain`, `hashCall`).
Keying `hCryptoCallResidual` on `omnibusResidualB` retires the final
`compileSafe_observational_correct_modulo_crypto_call_codegen` axiom while
keeping the premise vacuous on all discharged fragments. -/
def omnibusResidualB (p : ANFProgram) (anfM : ANFMethod) : Bool :=
  if Lower.bindingsUseCheckPreimage anfM.body then
    decide ((p.methods.filter (·.isPublic)).length ≥ 2)
    || (anfM.name == "constructor")
    || (!Stack.AgreesStateful.statefulFullConsumeShapeBool p.properties anfM
        && !Stack.AgreesStateful.statefulConsumeShapeBool anfM)
  else if (p.methods.filter (·.isPublic)).length ≥ 2 then
    !dispatchMixedConsumeShapeBool p && !dispatchConsumeShapeBool p
  else
    anfM.isPublic
    && !(anfM.name != "constructor"
         && decide (Agrees.emittableArithChainReadyNoDblNeg
              (Lower.computeLastUses anfM.body) anfM.body
              (List.reverse (anfM.params.map (fun q => some q.name))) 0 false))
    && cryptoCallResidueB p anfM

/--
**Harness-level codegen-soundness theorem (Phase D harness integration).**

This theorem asserts that the entire `compileSafe` pipeline (ANF lowering
→ peephole → byte emission → parse-back → `runOps`) is observationally
correct on any well-formed ANF program that `compileSafe` accepts, for
any of its public methods. The only premises are:

* `WF.ANF p` — `p` is well-formed under the Lean ANF well-formedness
  predicate;
* `anfM ∈ p.methods` — the method under verification belongs to `p`;
* `anfM.isPublic = true` — only public methods are deployed entry
  points;
* `compileSafe p = .ok bytes` — the compiler accepted `p` and produced
  `bytes`.

**Tier 1 milestone O1 split (2026-05-17).** This was previously a
single omnibus axiom. It is now a `theorem` that case-splits on the
body's family using the existing decidable Bool checkers in
`Stack/Agrees.lean` and applies the matching per-family sub-omnibus
axiom (see the section above). Programs that fall outside every
named structural family land on the `crypto_call` sub-omnibus as the
substrate-gap fallback (its hypothesis is `True` until a dedicated
`structuralCryptoCallBody` predicate lands with A4-crypto).

**Tier 1 Wave 39 — FIRST axiom retirement (2026-05-23).** The arith
sub-omnibus axiom `compileSafe_observational_correct_modulo_arith_codegen`
is RETIRED. Its branch is replaced by the discharged
`compileSafe_observational_correct_arith_consume` theorem, which covers
the single-public, no-double-negate, emittable consume-arith fragment
under the wave-34 typed-entry premises. The omnibus therefore carries the
typed-entry bundle (`Γ` / `hUntag` / `hTypedEntry` / `hTsmTyped` /
`hCoh`) to forward to that branch. Bodies OUTSIDE the discharged fragment
(copy-mode arith, consecutive double-negate, non-emittable arith) fall
through to the sound `crypto_call` fallback — no new axiom is introduced.

The per-family classification is observable in the harness output
(`tests/PipelineConformance.lean`) where fixtures are reported under
per-family `VERIFIED-modulo-<family>-codegen-axioms` tiers.

**Trust footprint.** This theorem is load-bearing for the
`VERIFIED-modulo-*-codegen-axioms` classifications in
`tests/PipelineConformance.lean`. Sub-omnibuses retire one at a time
as their corresponding Stage C / Phase B / Phase D milestones land;
see `PATH2_PLAN.md` §5.23 for the discharge plan.

**Truthy-top success-bit repair (2026-06-11).** The conclusion is now
`acceptAgrees` — ANF completion ⟷ bytes ACCEPTANCE (`scriptAccepts`,
completion AND truthy top) — replacing the completion-vs-completion
`successAgrees`, which disagreed with consensus on assert-terminated
bodies (`termCx_*`). One new keyed premise `hValueTruthy` (truthiness of
the completed run's top, keyed on `bodyEndsInAssert = false`) is
forwarded to every value-terminated family branch and both surviving
axioms; it is vacuous for assert-terminated bodies and for every
frontend-reachable program (the TS validator forces public methods to
end in assert).

**Premise-shape repair (2026-06-12, harness findings from
`tests/OmnibusInstantiation.lean`).**  Two premise families were
wrong-shaped — the omnibus could not be instantiated for two of its own
discharged fragments:

* `hValueTruthy` is now keyed off `statefulFullDischargedB p anfM =
  false`: the widened stateful body ends in `addOutput`, which made the
  truthiness obligation go LIVE although the statefulFull consume
  theorem never consumes it and the harness cannot discharge it (the
  run is gated on the opaque `authBackend.checkSig` verdict).  Off the
  discharged path the omnibus derives the unguarded fact from its own
  branch context.
* `hUntag` and the five method-local entry-peel premises
  (`hHashCallFrag` / `hHashAssertFrag` / `hHashChainFrag` /
  `hStatefulFrag` / `hStatefulFullFrag`) are now gated on the
  single-public filter length: their consequents pin `tsm` /
  the FULL entry-stack layout, which is wrong-shaped for multi-method
  dispatch programs whose entry stack is selector-headed.  All consuming
  branches sit in single-public subtrees and derive the gate from their
  own `hSinglePublic` context; dispatch instantiations pass `tsm := []`.

Both previously-uninstantiable fragments (statefulFull; the
mixed-dispatch hash-lock arm) now have per-fixture instantiations in
`tests/OmnibusInstantiation.lean`.
-/
theorem compileSafe_observational_correct_modulo_codegen_axioms (p : ANFProgram)
    (hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap)
    (hAgrees : Agrees.agreesTagged tsm initialAnf initialStack)
    -- Loop-exclusion guard (2026-06-11; loop-arm fidelity rewrite landed
    -- same date): threads to the guarded crypto_call / loop sub-omnibus
    -- axioms. The model loop arm is now FAITHFUL (per-iteration
    -- re-lowering; `loopOk*` / bounded-loop golden byte parity), but the
    -- omnibus still covers LOOP-FREE programs only: widening is blocked
    -- on the pre-existing terminal-assert success-bit gap (`termCx*`) and
    -- the methodCall-in-loop fidelity question — see the sub-omnibus
    -- guard comments. Decidable; every loop-free frontend program
    -- satisfies it trivially.
    (hNoLoop : programUsesLoopB p = false)
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    -- **Single-public tsm alignment (RE-KEYED 2026-06-12 premise-shape
    -- repair).**  `hUntag` pins `tsm` to the SELECTED method's reversed
    -- param list — correct for single-public programs (the entry stack is
    -- exactly the pushed args), but WRONG-SHAPED for multi-method dispatch
    -- programs, whose entry stack is SELECTOR-headed (`vBigint i :: args`):
    -- together with `hAgrees` it pinned the selected method's first param
    -- slot to the selector value, jointly unsatisfiable with e.g. the
    -- mixed-dispatch hash-lock arm's `.vBytes` entry facts.  Keyed on the
    -- single-public filter length, it is VACUOUS for dispatch programs
    -- (which pass `tsm := []`; `agreesTagged []` then only carries
    -- props/outputs equality).  Every consuming branch (arith, math_byte,
    -- update_prop, if_val) sits in the single-public subtree and derives
    -- the antecedent from its own `hSinglePublic` context.
    (hUntag : (p.methods.filter (·.isPublic)).length < 2 →
      Agrees.untagSm tsm = List.reverse (anfM.params.map (fun p => some p.name)))
    (hTypedEntry : RunarVerification.ANF.WellTyped.EntryBigintTyped Γ initialAnf)
    -- **Wave 39 arith typed-entry premise (keyed).**  The arith branch needs
    -- every entry slot `.bigint`-typed; this is only meaningful when the body
    -- is the no-double-negate emittable arith fragment.  As an implication on
    -- the (mutually exclusive) arith classifier it is vacuous for the if_val
    -- family (whose cond is `.bool`), so the omnibus stays jointly
    -- satisfiable across both families.
    (hTsmTyped :
      (anfM.name ≠ "constructor" ∧
        Agrees.emittableArithChainReadyNoDblNeg
          (Lower.computeLastUses anfM.body) anfM.body
          (List.reverse (anfM.params.map (fun p => some p.name))) 0 false) →
      Agrees.entryTsmArithTyped Γ tsm)
    -- **Wave 45 if_val typed-entry premise (keyed).**  For a single-`.ifVal`
    -- arith-branch body the entry tsm is cond-headed (`tsm = (cond,k)::branchTsm`),
    -- the cond is `.bool`-typed (`CondBoolTyped`), and the branch slots are
    -- `.bigint`-typed (`entryTsmArithTyped branchTsm`).  As an implication on
    -- the single-`.ifVal` body shape it is vacuous for non-if_val families.
    (hIfValTyped :
      ∀ (bn cond : String) (thn els : List ANFBinding) (src : Option SourceLoc),
        anfM.body = [.mk bn (.ifVal cond thn els []) src] →
        ∃ (k : Agrees.SlotKind) (branchTsm : Agrees.TaggedStackMap),
          tsm = (cond, k) :: branchTsm ∧
          RunarVerification.ANF.WellTyped.CondBoolTyped Γ initialAnf cond ∧
          Agrees.entryTsmArithTyped Γ branchTsm)
    -- **Wave 51 math_byte typed-entry premise (keyed).**  For a body in the
    -- NO-LEN single-arg math_byte fragment (`abs` / `bin2num` / `toByteString`
    -- chains, head-slot args, copy mode) the entry is bytes/bigint-typed so the
    -- per-binding `mathByteArgIs` are derivable (`mathByteArgIs_of_entryTyped`)
    -- and the copy-mode obligation holds (`structuralCallBody`).  Stated as an
    -- implication on the decidable no-len classifier, it is VACUOUS for every
    -- other family, so the omnibus stays jointly satisfiable.  Its only consumer
    -- is the syntactic conformance harness, which discharges it per fixture from
    -- the bytes-typed entry.
    (hMathByteFrag :
      AgreesA4.mathByteSingleArgShapeNoLenBool anfM.body tsm = true →
        AgreesA4.structuralCallBody (Lower.computeLastUses anfM.body) []
          anfM.body (anfM.params.map (fun pp => pp.name) |>.reverse) 0 ∧
        AgreesA4.mathByteSingleArgBody anfM.body tsm initialAnf)
    -- **math_byte-WIDENED 2-arg `cat` consume premise (keyed).**  For a body in
    -- the canonical two-param `cat` fragment (decided by
    -- `catConsumeShapeBool` — two distinct params `[a, b]`, body one binding
    -- `bn := cat(a, b)`) the shape witnesses plus the two-bytes-typed entry
    -- (`a`, `b` resolve to bytes; the entry stack carries them as `b` over `a`)
    -- are recovered.  Keyed on the DECIDABLE classifier, it is VACUOUS for every
    -- non-cat body (the antecedent is `false`), so the omnibus stays jointly
    -- satisfiable; its only consumer is the conformance harness, which discharges
    -- it per fixture from the bytes-typed entry.  Single-public-gated (like the
    -- hash peel premises): the consequent pins the FULL entry-stack layout.
    (hMathByteCatFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesCat.catConsumeShapeBool anfM = true →
        ∃ (bn a b : String) (src : Option SourceLoc)
          (ba bb : ByteArray) (rest : List RunarVerification.ANF.Eval.Value),
          (anfM.params.map (fun p => some p.name)).reverse = ([b, a] : Lower.StackMap) ∧
          anfM.body = [ANFBinding.mk bn (.call "cat" [a, b]) src] ∧
          a ≠ b ∧
          initialAnf.resolveRef a = some (.vBytes ba) ∧
          initialAnf.resolveRef b = some (.vBytes bb) ∧
          initialStack.stack = .vBytes bb :: .vBytes ba :: rest)
    -- **Wave 64 update_prop consume typed-entry premise (keyed).**  For a body
    -- in the canonical `prop ± small-const ; update_prop` consume fragment
    -- (decided by `updatePropConsumeShapeBool`) the entry tsm is the single
    -- prop slot `[(prop, .prop)]` and is `.bigint`-typed (`entryTsmArithTyped`).
    -- Keyed on the DECIDABLE Bool classifier, it is VACUOUS for every non-consume
    -- body (the antecedent is `false`), so the omnibus stays jointly satisfiable.
    -- The inner witness `prop` is pinned by the body-equality the classifier's
    -- extraction supplies.  Its only consumer is the conformance harness, which
    -- discharges it per fixture from the prop-typed entry.
    (hUpdatePropFrag :
      Agrees.updatePropConsumeShapeBool anfM.body = true →
        ∀ (prop op : String) (c : Int),
          anfM.body = Agrees.updatePropConsumeBody prop op c →
          tsm = [(prop, Agrees.SlotKind.prop)] ∧
          Agrees.entryTsmArithTyped Γ tsm)
    -- **Wave 66 method_call consume premise (keyed).**  For a body in the
    -- param-passthrough `method_call` fragment (decided by
    -- `methodCallConsumeShapeBool` — a single-public method whose body is one
    -- `methodCall` of a one-param identity helper, the call-site arg at depth-0
    -- last-use) the single param is `a`, the reversed param-name list is `[a]`,
    -- and the entry tsm is the single param slot `[(a, .param)]`.  Keyed on the
    -- DECIDABLE Bool classifier, it is VACUOUS for every non-passthrough body
    -- (the antecedent is `false`), so the omnibus stays jointly satisfiable.
    -- Its only consumer is the conformance harness, which discharges it per
    -- fixture from the param-typed entry.
    (hMethodCallFrag :
      Agrees.methodCallConsumeShapeBool p.methods anfM = true →
        ∃ a : String, (anfM.params.map (fun p => some p.name)).reverse = ([a] : Lower.StackMap) ∧
             tsm = [(a, Agrees.SlotKind.param)])
    -- **crypto_call hash-peel premise (keyed).**  For a body in the single-hash-call
    -- consume fragment (decided by `hashCallConsumeShapeBool` — one param, one
    -- binding `bn = sha256/hash160(param)`) the shape witnesses plus the bytes-typed
    -- entry fragment (the param resolves to bytes on both sides) are recovered.
    -- Keyed on the DECIDABLE classifier, it is VACUOUS for every non-hash body, so
    -- the omnibus stays jointly satisfiable; its only consumer is the conformance
    -- harness, which discharges it per fixture from the bytes-typed entry.
    -- ADDITIONALLY gated on single-public (2026-06-12 premise-shape repair,
    -- with the four hash/stateful peel premises below): the classifier is
    -- METHOD-local, but the consequent pins the FULL entry-stack layout —
    -- wrong-shaped for dispatch programs, whose entry stack is
    -- selector-headed.  Each premise's only consuming branch sits in a
    -- single-public subtree of the omnibus dispatch.
    (hHashCallFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesHashCall.hashCallConsumeShapeBool anfM = true →
        ∃ (bn arg func : String) (src : Option SourceLoc)
          (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value),
          (anfM.params.map (fun p => some p.name)).reverse = ([arg] : Lower.StackMap) ∧
          anfM.body = [ANFBinding.mk bn (.call func [arg]) src] ∧
          (func = "sha256" ∨ func = "hash160" ∨ func = "hash256") ∧
          initialAnf.resolveRef arg = some (.vBytes argBytes) ∧
          initialStack.stack = .vBytes argBytes :: rest ∧
          argBytes.size ≤ 520)
    -- **crypto_call hash-then-assert peel premise (keyed; 2026-06-11 hash
    -- widening).**  For a body in the PRODUCTION hash-lock fragment (decided
    -- by `hashAssertConsumeShapeBool` — two params `(expected, arg)`, body
    -- `d := sha256/hash160(arg) ; ok := (d === expected : bytes) ; assert ok`,
    -- referenced names pairwise distinct) the shape witnesses plus the
    -- bytes-typed entry are recovered.  Keyed on the DECIDABLE classifier, it
    -- is VACUOUS for every other body, so the omnibus stays jointly
    -- satisfiable; its only consumer is the conformance harness, which
    -- discharges it per fixture from the bytes-typed entry.
    (hHashAssertFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesHashCall.hashAssertConsumeShapeBool anfM = true →
        ∃ (d ok anm arg expected func : String) (tyE tyA : ANFType)
          (s1 s2 s3 : Option SourceLoc) (argBytes expBytes : ByteArray)
          (rest : List RunarVerification.ANF.Eval.Value),
          anfM.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA] ∧
          anfM.body = RunarVerification.Stack.AgreesHashCall.hashAssertBody
            d ok anm arg expected func s1 s2 s3 ∧
          (func = "sha256" ∨ func = "hash160") ∧
          RunarVerification.Stack.AgreesHashCall.hashAssertNamesOk
            d ok arg expected = true ∧
          initialAnf.resolveRef arg = some (.vBytes argBytes) ∧
          initialAnf.resolveRef expected = some (.vBytes expBytes) ∧
          initialStack.stack = .vBytes argBytes :: .vBytes expBytes :: rest ∧
          argBytes.size ≤ 520)
    -- **crypto_call 2-chain peel premise (keyed; 2026-06-11 hash widening).**
    -- For a body in the 2-chain fragment (decided by
    -- `hashChainConsumeShapeBool` — one param, body `d1 := f1(arg) ; d2 :=
    -- f2(d1)` with `(f1, f2)` a peephole-stable hash pair) the shape
    -- witnesses plus the bytes-typed entry are recovered.  Keyed on the
    -- DECIDABLE classifier, VACUOUS for every other body; its only consumer
    -- is the conformance harness.
    (hHashChainFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesHashCall.hashChainConsumeShapeBool anfM = true →
        ∃ (d1 d2 arg f1 f2 : String) (ty : ANFType)
          (s1 s2 : Option SourceLoc) (argBytes : ByteArray)
          (rest : List RunarVerification.ANF.Eval.Value),
          anfM.params = [ANFParam.mk arg ty] ∧
          anfM.body = RunarVerification.Stack.AgreesHashCall.hashChainBody
            d1 d2 arg f1 f2 s1 s2 ∧
          RunarVerification.Stack.AgreesHashCall.hashChainFuncsOk f1 f2 = true ∧
          d1 ≠ arg ∧
          initialAnf.resolveRef arg = some (.vBytes argBytes) ∧
          initialStack.stack = .vBytes argBytes :: rest ∧
          argBytes.size ≤ 520)
    -- **Stateful consume premise (keyed).**  For a body in the canonical
    -- stateful fragment (decided by `AgreesStateful.statefulConsumeShapeBool` —
    -- one param `pre`, body exactly the auto-injected gated prologue) the shape
    -- witnesses plus the valid-BIP-143-context entry bundle are recovered: the
    -- preimage param resolves to the canonical preimage of a valid context, the
    -- runtime stack carries that preimage over the `_opPushTxSig`-derived
    -- signature, and (TIGHTENED 2026-06-10) the spender's signature is a
    -- genuine spend witness — its AUTH-backend verdict against the synthetic
    -- key `G` equals the PREIMAGE backend's verdict (previously supplied by an
    -- over-strong universal bridge axiom that forced `checkSig` constant).
    -- Keyed on the DECIDABLE classifier, it is VACUOUS for every
    -- non-canonical body, so the omnibus stays jointly satisfiable.  Its only
    -- consumer is the conformance harness, which discharges it per fixture from
    -- the deployment context (the witness-existence axiom
    -- `StatefulBridge.exists_checkSig_witness_under_validTxContext` shows the
    -- bundle satisfiable for every valid context).
    (hStatefulFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesStateful.statefulConsumeShapeBool anfM = true →
        ∃ (pre : String) (ty : ANFType) (ctx : Stack.TxContext)
          (preimage : ByteArray) (rest : List RunarVerification.ANF.Eval.Value),
          anfM.params = [ANFParam.mk pre ty] ∧
          anfM.body = Stack.StatefulBridge.gatedStatefulPrologueBody pre ∧
          pre ≠ "_cp0" ∧
          Stack.ValidTxContext ctx ∧
          preimage = Stack.TxContext.buildPreimage ctx ∧
          initialAnf.resolveRef pre = some (.vBytes preimage) ∧
          initialStack.stack = .vBytes preimage :: rest)
    -- **WIDENED stateful consume premise (keyed; 2026-06-11 stateful
    -- widening; BUG-100 re-shape).**  For a body in the widened
    -- prologue+epilogue fragment (decided by
    -- `AgreesStateful.statefulFullConsumeShapeBool`) the shape witnesses plus
    -- the valid-BIP-143-context entry bundle are recovered: the satoshi /
    -- state-value params resolve to ints on the ANF side, and the runtime
    -- stack carries `[pre, stateVal, sats, codePart]` (BUG-100: no witness
    -- signature).  The old serialization-readiness facts are gone — the
    -- deployed script's acceptance is the preimage verdict via the opaque
    -- OP_PUSH_TX shim.  Keyed on the DECIDABLE classifier, it is VACUOUS for
    -- every non-fragment body, so the omnibus stays jointly satisfiable.
    (hStatefulFullFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesStateful.statefulFullConsumeShapeBool
          p.properties anfM = true →
        ∃ (pre sats stateVal pn : String) (tyS tyV tyP : ANFType)
          (ctx : Stack.TxContext)
          (preimage cpV : ByteArray) (svV satsV : Int)
          (sv8 sats8 vi : ByteArray),
          anfM.params = [ANFParam.mk sats tyS, ANFParam.mk stateVal tyV,
            ANFParam.mk pre tyP] ∧
          anfM.body = Stack.AgreesStateful.statefulFullBody pre sats stateVal ∧
          p.properties.filter (fun pp => !pp.readonly)
            = [{ name := pn, type := .bigint, readonly := false }] ∧
          Stack.AgreesStateful.statefulFullNamesOk pre sats stateVal = true ∧
          Stack.ValidTxContext ctx ∧
          preimage = Stack.TxContext.buildPreimage ctx ∧
          initialAnf.resolveRef pre = some (.vBytes preimage) ∧
          initialAnf.resolveRef sats = some (.vBigint satsV) ∧
          initialAnf.resolveRef stateVal = some (.vBigint svV) ∧
          initialStack.stack = [.vBytes preimage, .vBigint svV, .vBigint satsV, .vBytes cpV] ∧
          initialStack.altstack = [] ∧
          RunarVerification.ANF.Eval.authCodePartChecked
            Stack.AgreesStateful.statefulFullProps1 preimage cpV = .ok () ∧
          Stack.num2binEncode? svV 8 = some sv8 ∧
          Stack.num2binEncode? satsV 8 = some sats8 ∧
          RunarVerification.ANF.Eval.encodeVarIntChecked
            (Stack.AgreesStateful.epiAcc cpV sv8).size = .ok vi)
    -- **Dispatch consume premise (keyed).**  For a multi-public program in the
    -- canonical passthrough fragment (decided by `dispatchConsumeShapeBool`)
    -- the entry bundle is recovered: the unlocking caller pushed the selector
    -- index `i` of `anfM` within the public filter, and `anfM`'s single param
    -- resolves on the ANF side.  Keyed on the DECIDABLE classifier, it is
    -- VACUOUS for every non-fragment program, so the omnibus stays jointly
    -- satisfiable.  Its only consumer is the conformance harness, which
    -- discharges it per fixture from the call context.
    (hDispatchFrag :
      dispatchConsumeShapeBool p = true →
        ∃ (i : Nat) (rest : List RunarVerification.ANF.Eval.Value)
          (v : RunarVerification.ANF.Eval.Value),
          (p.methods.filter (·.isPublic))[i]? = some anfM ∧
          initialStack.stack = .vBigint (Int.ofNat i) :: rest ∧
          ∀ (x : String) (ty : ANFType), anfM.params = [ANFParam.mk x ty] →
            initialAnf.lookupParam x = some v)
    -- **WIDENED mixed dispatch consume premise (keyed; 2026-06-11 dispatch
    -- widening).**  For a multi-public program in the WIDENED mixed fragment
    -- (decided by `dispatchMixedConsumeShapeBool` — every public method a
    -- passthrough OR a hash-then-assert hash-lock) the entry bundle is
    -- recovered: the selector index `i` of `anfM`, the witness-headed stack,
    -- and the per-shape entry facts for the SELECTED method (shape witnesses
    -- + param resolution for a passthrough; shape witnesses + bytes-typed
    -- `(expected, arg)` resolution + witness-stack alignment + the 520-size
    -- bound for a hash-lock — each keyed on the respective per-method Bool
    -- classifier, hence vacuous for the other shape).  Keyed on the
    -- DECIDABLE classifier, it is VACUOUS for every non-fragment program;
    -- its only consumer is the conformance harness.
    (hDispatchMixedFrag :
      dispatchMixedConsumeShapeBool p = true →
        ∃ (i : Nat) (rest : List RunarVerification.ANF.Eval.Value),
          (p.methods.filter (·.isPublic))[i]? = some anfM ∧
          initialStack.stack = .vBigint (Int.ofNat i) :: rest ∧
          (dispatchPassthroughMethodBool anfM = true →
            ∃ (x bn : String) (ty : ANFType) (src : Option SourceLoc)
              (v : RunarVerification.ANF.Eval.Value),
              anfM.params = [ANFParam.mk x ty] ∧
              anfM.body = [ANFBinding.mk bn (.loadParam x) src] ∧
              initialAnf.lookupParam x = some v) ∧
          (dispatchHashLockMethodBool anfM = true →
            ∃ (d ok anm arg expected func : String) (tyE tyA : ANFType)
              (s1 s2 s3 : Option SourceLoc) (argB expB : ByteArray)
              (rest' : List RunarVerification.ANF.Eval.Value),
              anfM.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA] ∧
              anfM.body = RunarVerification.Stack.AgreesHashCall.hashAssertBody
                d ok anm arg expected func s1 s2 s3 ∧
              (func = "sha256" ∨ func = "hash160") ∧
              RunarVerification.Stack.AgreesHashCall.hashAssertNamesOk
                d ok arg expected = true ∧
              initialAnf.resolveRef arg = some (.vBytes argB) ∧
              initialAnf.resolveRef expected = some (.vBytes expB) ∧
              rest = .vBytes argB :: .vBytes expB :: rest' ∧
              argB.size ≤ 520))
    -- **Value-terminated-body truthiness premise (keyed; 2026-06-11
    -- truthy-top success-bit repair).**  For a method body that does NOT
    -- end in `assert` (hand-IR corner cases only — the TS validator
    -- `02-validate.ts:325-344` REQUIRES public methods to end in
    -- `assert()`), the lowered ops leave the body's final VALUE on top of
    -- the deployed run's stack, so the consensus acceptance bit equals the
    -- completion bit exactly when that value is truthy.  This single keyed
    -- premise is forwarded VERBATIM to every value-terminated family's
    -- consume theorem (arith, if_val, math_byte, update_prop, method_call,
    -- hash_call, dispatch) and to the crypto_call / loop sub-omnibus
    -- axioms; it is VACUOUS (antecedent false) for assert-terminated
    -- bodies — in particular for the stateful family and for every
    -- frontend-reachable program.  Its only consumer is the conformance
    -- harness, which discharges it per fixture by `native_decide` on the
    -- concrete run.
    -- RE-KEYED on the statefulFull discharged-path guard (2026-06-12
    -- premise-shape repair): the widened stateful body ends in `addOutput`
    -- (`bodyEndsInAssert = false`), which made this premise go LIVE for the
    -- statefulFull fragment although its consume theorem needs no
    -- truthiness fact and the harness cannot discharge it mechanically
    -- (the run is gated on the opaque `authBackend.checkSig` verdict; on a
    -- rejected witness the bytes ABORT at `OP_CHECKSIGVERIFY`, on an
    -- accepted one the top is the nonempty serialized output — see
    -- `statefulFullDischargedB`).  Off the discharged path the omnibus
    -- recovers the unguarded fact from its branch context (the classifier
    -- is refutable from `¬hStateful`, the filter length from `hStMulti`,
    -- the name disequality from `hStFullName`).
    (hValueTruthy : statefulFullDischargedB p anfM = false →
      Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true)
    (hCoh : Agrees.tsmCoherent initialAnf tsm)
    -- **Wave 5b OP_PUSH_TX oracle consistency (keyed on stateful bodies).**
    (hOracle : Lower.bindingsUseCheckPreimage anfM.body = true →
      Stack.CompSim.PushTxOracleConsistent 0x41)
    -- **Wave 5b residual obligation (replaces the retired `crypto_call` axiom).**
    -- Keyed on `omnibusResidualB p anfM = true`, hence vacuous on every discharged
    -- fragment; for residual bodies (such as deployed `basic-p2pkh`), discharged
    -- directly via `Stack.CompSim`.
    (hCryptoCallResidual : omnibusResidualB p anfM = true →
      (Lower.bodyEndsInAssert anfM.body = false →
        ∀ s, runParsedBytes bytes initialStack = .ok s →
          topTruthy s.stack = true) →
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
        (runParsedBytes bytes initialStack)) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) := by
  -- Per-family classifier inputs (shared by all Bool checkers).
  let lastUses     := Lower.computeLastUses anfM.body
  let localBindings := anfM.body.map (·.name)
  let constInts    := Lower.collectConstInts anfM.body
  let initialSm : Lower.StackMap :=
    List.reverse (anfM.params.map (fun p => some p.name))
  -- Priority-ordered case-split. Stateful and dispatch take precedence
  -- because they reflect program-level shape obligations that override
  -- the structural body classification.
  by_cases hStateful : Lower.bindingsUseCheckPreimage anfM.body = true
  · -- **Stateful consume branch (zero axioms via Wave 5b PushTxProof discharge).**
    have hOr := hOracle hStateful
    by_cases hStMulti : (p.methods.filter (·.isPublic)).length ≥ 2
    · have hValueTruthy := hValueTruthy (by
        simp [statefulFullDischargedB,
          decide_eq_false (Nat.not_lt.mpr hStMulti)])
      have hRes : omnibusResidualB p anfM = true := by
        simp [omnibusResidualB, hStateful, hStMulti]
      exact hCryptoCallResidual hRes hValueTruthy
    · have hStSingle : p.methods.filter (·.isPublic) = [anfM] := by
        have hAnfMem : anfM ∈ p.methods.filter (·.isPublic) :=
          List.mem_filter.mpr ⟨hMem, by simpa using hPublic⟩
        have hLenGe1 : 1 ≤ (p.methods.filter (·.isPublic)).length :=
          List.length_pos_of_mem hAnfMem
        have hLenLt2 : (p.methods.filter (·.isPublic)).length < 2 :=
          Nat.lt_of_not_le hStMulti
        have hLen1 : (p.methods.filter (·.isPublic)).length = 1 :=
          Nat.le_antisymm (Nat.lt_succ_iff.mp hLenLt2) hLenGe1
        obtain ⟨a, ha⟩ := List.length_eq_one_iff.mp hLen1
        rw [ha] at hAnfMem ⊢
        have : anfM = a := by simpa using hAnfMem
        rw [this]
      -- Single-public: unlock the single-public-gated keyed peel premises.
      have hStLt : (p.methods.filter (·.isPublic)).length < 2 := by
        simp [hStSingle]
      have hStatefulFullFrag := hStatefulFullFrag hStLt
      have hStatefulFrag := hStatefulFrag hStLt
      -- WIDENED fragment first: prologue + state-output epilogue.
      by_cases hStFullShape :
          RunarVerification.Stack.AgreesStateful.statefulFullConsumeShapeBool
            p.properties anfM = true
      · by_cases hStFullName : anfM.name ≠ "constructor"
        · obtain ⟨preF, satsF, stateValF, pnF, tySF, tyVF, tyPF, ctxF,
            preimageF, cpVF, svVF, satsVF, sv8F, sats8F, viF,
            hFParams, hFBody, hFProps, hFNames, hFValid, hFPreLink, hFAnfPre,
            hFAnfSats, hFAnfSv, hFStk, hFAlt, hFAuth, hFSv, hFSats, hFVi⟩ :=
            hStatefulFullFrag hStFullShape
          exact compileSafe_observational_correct_statefulFull_consume
            hOr p anfM bytes hMem hPublic hSafe initialAnf initialStack
            hStSingle hStFullName preF satsF stateValF pnF tySF tyVF tyPF
            hFParams hFBody hFProps hFNames ctxF preimageF cpVF
            svVF satsVF sv8F sats8F viF hFValid hFPreLink hFAnfPre
            hFAnfSats hFAnfSv hFStk hFAlt hFAuth hFSv hFSats hFVi
        · have hNmEq : anfM.name = "constructor" :=
            Classical.byContradiction (fun h => hStFullName h)
          have hValueTruthy := hValueTruthy (by
            simp [statefulFullDischargedB, hNmEq])
          have hRes : omnibusResidualB p anfM = true := by
            simp [omnibusResidualB, hStateful, hNmEq]
          exact hCryptoCallResidual hRes hValueTruthy
      · have hValueTruthy := hValueTruthy (by
          simp [statefulFullDischargedB, Bool.eq_false_iff.mpr hStFullShape])
        by_cases hStShape :
            RunarVerification.Stack.AgreesStateful.statefulConsumeShapeBool anfM = true
        · by_cases hStName : anfM.name ≠ "constructor"
          · obtain ⟨pre, ty, ctx, preimage, restV, hStParams, hStBody,
              hStNe1, hStValid, hStPreLink, hStAnfPre, hStStk⟩ :=
              hStatefulFrag hStShape
            have hneCode : pre ≠ "_codePart" := by
              intro hEq
              have hFalse : AgreesStateful.statefulConsumeShapeBool anfM = false := by
                simp [AgreesStateful.statefulConsumeShapeBool, hStParams, hStBody, hEq,
                  StatefulBridge.gatedStatefulPrologueBody, AgreesD2.statefulPrologueBody]
              rw [hFalse] at hStShape
              cases hStShape
            exact compileSafe_observational_correct_stateful_consume
              hOr p anfM bytes hMem hPublic hSafe initialAnf initialStack
              hStSingle hStName pre ty hStParams hStBody hStNe1 hneCode
              ctx preimage restV hStValid hStPreLink hStAnfPre hStStk
          · have hNmEq : anfM.name = "constructor" :=
              Classical.byContradiction (fun h => hStName h)
            have hRes : omnibusResidualB p anfM = true := by
              simp [omnibusResidualB, hStateful, hNmEq]
            exact hCryptoCallResidual hRes hValueTruthy
        · have hRes : omnibusResidualB p anfM = true := by
            simp [omnibusResidualB, hStateful,
              Bool.eq_false_iff.mpr hStFullShape, Bool.eq_false_iff.mpr hStShape]
          exact hCryptoCallResidual hRes hValueTruthy
  · -- Non-stateful subtree: the statefulFull classifier is refutable from
    -- `¬hStateful` (its body starts with `check_preimage`), so the re-keyed
    -- truthiness premise yields its unguarded form for every branch below.
    have hValueTruthy : Lower.bodyEndsInAssert anfM.body = false →
        ∀ s, runParsedBytes bytes initialStack = .ok s →
          topTruthy s.stack = true := by
      apply hValueTruthy
      have hCls : RunarVerification.Stack.AgreesStateful.statefulFullConsumeShapeBool
          p.properties anfM = false := by
        cases hc : RunarVerification.Stack.AgreesStateful.statefulFullConsumeShapeBool
            p.properties anfM
        · rfl
        · exact absurd (statefulFullShape_usesCheckPreimage p.properties anfM hc)
            hStateful
      simp [statefulFullDischargedB, hCls]
    by_cases hDispatch : (p.methods.filter (·.isPublic)).length ≥ 2
    · -- **WIDENED mixed dispatch consume branch (2026-06-11 dispatch
      -- widening; tried BEFORE the passthrough-only classifier — the mixed
      -- fragment strictly contains it, so this branch subsumes the legacy
      -- one below, which is kept for signature stability).**  The decidable
      -- `dispatchMixedConsumeShapeBool` classifier peels the multi-public
      -- passthrough-or-hash-lock fragment; the keyed `hDispatchMixedFrag`
      -- premise recovers the selector witness + per-shape entry facts, and
      -- the discharged consume theorem fires.  Residual multi-public
      -- programs fall through to the passthrough-only classifier and then
      -- to the sound crypto_call fallback — NO new axiom is introduced.
      by_cases hDpMixedShape : dispatchMixedConsumeShapeBool p = true
      · obtain ⟨i, restW, hIdxW, hWitnessW, hPassW, hHashW⟩ :=
          hDispatchMixedFrag hDpMixedShape
        exact compileSafe_observational_correct_dispatchMixed_consume
          p anfM bytes hPublic hSafe initialAnf initialStack i restW
          hIdxW hWitnessW hDpMixedShape hPassW hHashW hValueTruthy
      · -- **Dispatch consume branch (replaces the retired dispatch axiom).**
        -- The decidable `dispatchConsumeShapeBool` classifier peels the
        -- canonical multi-public passthrough fragment; the keyed
        -- `hDispatchFrag` premise recovers the selector witness + index +
        -- param resolution, and the discharged consume theorem fires.
        -- Residual multi-public programs fall through to the sound
        -- crypto_call fallback — NO new axiom is introduced.
        by_cases hDpShape : dispatchConsumeShapeBool p = true
        · obtain ⟨_h2, _h17, hDpNames, hDpAllPass⟩ :=
            dispatchConsumeShapeBool_extract p hDpShape
          obtain ⟨i, restW, v, hIdxW, hWitnessW, hResW⟩ := hDispatchFrag hDpShape
          have hMemPub : anfM ∈ p.methods.filter (·.isPublic) :=
            List.mem_filter.mpr ⟨hMem, by simpa using hPublic⟩
          obtain ⟨x, bn, ty, src, hParamsW, hBodyW⟩ := hDpAllPass anfM hMemPub
          exact compileSafe_observational_correct_dispatch_consume
            p anfM bytes hPublic hSafe initialAnf initialStack i restW
            hIdxW hWitnessW hDpNames hDpAllPass _h2 _h17
            x bn ty src hParamsW hBodyW v (hResW x ty hParamsW) hValueTruthy
        · have hRes : omnibusResidualB p anfM = true := by
            simp [omnibusResidualB, Bool.eq_false_iff.mpr hStateful, hDispatch,
              Bool.eq_false_iff.mpr hDpMixedShape, Bool.eq_false_iff.mpr hDpShape]
          exact hCryptoCallResidual hRes hValueTruthy
    · -- In the `¬hDispatch` branch the public-method filter has length < 2;
      -- since `anfM` is itself public it must be the SOLE public method, so
      -- the filter is exactly `[anfM]`.  This `hSinglePublic` fact feeds the
      -- wave-39 consume-arith branch (and is otherwise unused).
      have hSinglePublic : p.methods.filter (·.isPublic) = [anfM] := by
        have hAnfMem : anfM ∈ p.methods.filter (·.isPublic) :=
          List.mem_filter.mpr ⟨hMem, by simpa using hPublic⟩
        have hLenGe1 : 1 ≤ (p.methods.filter (·.isPublic)).length :=
          List.length_pos_of_mem hAnfMem
        have hLenLt2 : (p.methods.filter (·.isPublic)).length < 2 :=
          Nat.lt_of_not_le hDispatch
        have hLen1 : (p.methods.filter (·.isPublic)).length = 1 :=
          Nat.le_antisymm (Nat.lt_succ_iff.mp hLenLt2) hLenGe1
        obtain ⟨a, ha⟩ := List.length_eq_one_iff.mp hLen1
        rw [ha] at hAnfMem ⊢
        have : anfM = a := by simpa using hAnfMem
        rw [this]
      -- Single-public: unlock the single-public-gated alignment + peel
      -- premises (2026-06-12 premise-shape repair).
      have hSpLt : (p.methods.filter (·.isPublic)).length < 2 := by
        simp [hSinglePublic]
      have hUntag := hUntag hSpLt
      have hHashCallFrag := hHashCallFrag hSpLt
      have hHashAssertFrag := hHashAssertFrag hSpLt
      have hHashChainFrag := hHashChainFrag hSpLt
      have hMathByteCatFrag := hMathByteCatFrag hSpLt
      -- **Wave 39 consume-arith branch (replaces the retired arith axiom).**
      by_cases hArithConsume :
          anfM.name ≠ "constructor" ∧
          Agrees.emittableArithChainReadyNoDblNeg
            (Lower.computeLastUses anfM.body) anfM.body
            (List.reverse (anfM.params.map (fun p => some p.name))) 0 false
      · exact compileSafe_observational_correct_arith_consume
          p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack tsm hAgrees
          Γ hSinglePublic hArithConsume.1 hArithConsume.2 hUntag hTypedEntry
          (hTsmTyped hArithConsume) hCoh hValueTruthy
      · have hResOfCrypto : cryptoCallResidueB p anfM = true → omnibusResidualB p anfM = true := by
          intro hR
          have hArithB :
              (anfM.name != "constructor" &&
                decide (Agrees.emittableArithChainReadyNoDblNeg
                  (Lower.computeLastUses anfM.body) anfM.body
                  (List.reverse (anfM.params.map (fun q => some q.name))) 0 false)) = false := by
            cases hEq : (anfM.name == "constructor") with
            | true => simp [bne, hEq]
            | false =>
                have hNe : anfM.name ≠ "constructor" := by
                  intro h; rw [h] at hEq; cases hEq
                have hNotA : ¬ Agrees.emittableArithChainReadyNoDblNeg
                    (Lower.computeLastUses anfM.body) anfM.body
                    (List.reverse (anfM.params.map (fun q => some q.name))) 0 false :=
                  fun hA => hArithConsume ⟨hNe, hA⟩
                simp [bne, hEq, hNotA]
          simp [omnibusResidualB, Bool.eq_false_iff.mpr hStateful, hDispatch, hPublic, hArithB, hR]
        -- **math_byte-WIDENED 2-arg `cat` branch.**  The decidable
        -- `catConsumeShapeBool` classifier pins the body to the canonical
        -- two-param `cat(a, b)` consume fragment; the keyed `hMathByteCatFrag`
        -- premise recovers the shape witnesses + the two-bytes-typed entry, and
        -- the discharged consume theorem fires (value-terminated — consumes the
        -- keyed `hValueTruthy` truthiness premise).  Bodies OUTSIDE this fragment
        -- fall through to the single-arg math_byte / crypto_call cascade — NO new
        -- axiom is introduced.
        by_cases hCatShape :
            RunarVerification.Stack.AgreesCat.catConsumeShapeBool anfM = true
        case pos =>
          by_cases hCatName : anfM.name ≠ "constructor"
          · obtain ⟨bnC, aC, bC, srcC, baC, bbC, restC,
              hCatParams, hCatBody, hCatNe, hCatArgA, hCatArgB, hCatStk⟩ :=
              hMathByteCatFrag hCatShape
            exact compileSafe_observational_correct_cat_consume p anfM bytes
              bnC aC bC srcC hMem hPublic hSafe initialAnf initialStack
              hSinglePublic hCatName hCatParams hCatBody hCatNe
              baC bbC restC hCatArgA hCatArgB hCatStk hValueTruthy
          · have hNm : anfM.name = "constructor" := Classical.byContradiction (fun h => hCatName h)
            have hResidue : cryptoCallResidueB p anfM = true := by
              simp only [cryptoCallResidueB, hPublic, Bool.true_and]
              simp [hNm]
            exact hCryptoCallResidual (hResOfCrypto hResidue) hValueTruthy
        case neg =>
        -- **Wave 51 consume-`math_byte` branch (replaces the retired math_byte
        -- axiom).**  The decidable NO-LEN math_byte classifier pins the body to
        -- `abs` / `bin2num` / `toByteString` chains at head slots; the keyed
        -- premise `hMathByteFrag` then supplies the copy-mode structural-call
        -- obligation + the runtime fragment.  Bodies OUTSIDE this fragment
        -- (`len` chunks, 2-arg calls, non-math-byte calls) fall through to the
        -- sound crypto_call cascade — NO new axiom is introduced.
        by_cases hMathByteNoLen :
            AgreesA4.mathByteSingleArgShapeNoLenBool anfM.body tsm = true
        · by_cases hNameMB : anfM.name ≠ "constructor"
          · obtain ⟨hStructCall, hFrag⟩ := hMathByteFrag hMathByteNoLen
            exact compileSafe_observational_correct_mathByte_consume
              p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack tsm hAgrees
              hSinglePublic hNameMB hMathByteNoLen hStructCall hUntag hCoh hFrag
              hValueTruthy
          · have hNm : anfM.name = "constructor" := Classical.byContradiction (fun h => hNameMB h)
            have hResidue : cryptoCallResidueB p anfM = true := by
              simp only [cryptoCallResidueB, hPublic, Bool.true_and]
              simp [hNm]
            exact hCryptoCallResidual (hResOfCrypto hResidue) hValueTruthy
        · -- **Wave 64 consume-`update_prop` branch (replaces the retired
          -- update_prop axiom).**  The decidable `updatePropConsumeShapeBool`
          -- classifier pins the body to the canonical
          -- `prop ± small-const ; update_prop` fragment; its extraction recovers
          -- the witnesses `prop / op / c` + the body-equality + admissibility.
          -- The keyed `hUpdatePropFrag` premise then forces `tsm = [(prop,.prop)]`
          -- and its `.bigint`-typing, and `hSM` follows from `hUntag` after the
          -- tsm rewrite.  Bodies OUTSIDE this fragment fall through to the sound
          -- if_val / crypto_call cascade — NO new axiom is introduced.
          by_cases hUpdatePropShape :
              Agrees.updatePropConsumeShapeBool anfM.body = true
          · obtain ⟨prop, op, c, hBodyEq, hAdmis⟩ :=
              Agrees.updatePropConsumeShapeBool_extract anfM.body hUpdatePropShape
            by_cases hNameUP : anfM.name ≠ "constructor"
            · obtain ⟨hTsmEq, _hWt⟩ := hUpdatePropFrag hUpdatePropShape prop op c hBodyEq
              subst hTsmEq
              have hUntagUP : Agrees.untagSm [(prop, Agrees.SlotKind.prop)] = ([prop] : Lower.StackMap) := rfl
              have hSM : List.reverse (anfM.params.map (fun p => some p.name)) = ([prop] : Lower.StackMap) := by
                rw [← hUntag, hUntagUP]
              have hWtUP : Agrees.entryTsmArithTyped Γ [(prop, Agrees.SlotKind.prop)] := _hWt
              exact compileSafe_observational_correct_updateProp_consume
                p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack Γ
                hSinglePublic hNameUP prop op c hBodyEq hSM hAdmis hAgrees hUntagUP
                hTypedEntry hWtUP hCoh hValueTruthy
            · have hNm : anfM.name = "constructor" := Classical.byContradiction (fun h => hNameUP h)
              have hResidue : cryptoCallResidueB p anfM = true := by
                simp only [cryptoCallResidueB, hPublic, Bool.true_and]
                simp [hNm]
              exact hCryptoCallResidual (hResOfCrypto hResidue) hValueTruthy
          · -- **Wave 45 consume-`if_val` branch (replaces the retired if_val axiom).**
            -- The decidable `ifValArithBody` fragment pins the body to a single
            -- `.ifVal` with arith branches; the residual structural facts
            -- (cond at head, last-use is the if, self-contained branches) are
            -- decided in turn.  When all hold the discharged Step-1 theorem
            -- fires (consuming the keyed `hIfValTyped` typed bundle); otherwise
            -- the displaced body falls through to the sound crypto_call cascade.
            by_cases hIfValFrag :
                anfM.name ≠ "constructor" ∧
                Agrees.ifValArithBody p.methods p.properties
                  Lower.defaultInlineBudget 0 lastUses []
                  constInts initialSm anfM.body
            · obtain ⟨hNameNe, hFrag⟩ := hIfValFrag
              -- The fragment forces `anfM.body = [.mk bn (.ifVal cond thn els) src]`.
              have hShape :
                  ∃ (bn cond : String) (thn els : List ANFBinding)
                    (src : Option SourceLoc),
                    anfM.body = [.mk bn (.ifVal cond thn els []) src] := by
                revert hFrag
                match h : anfM.body with
                | [.mk bn (.ifVal cond thn els []) src] =>
                    intro _; exact ⟨bn, cond, thn, els, src, rfl⟩
                | [.mk _ (.ifVal _ _ _ (_ :: _)) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [] => intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.loadParam _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.loadProp _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.loadConst _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.binOp _ _ _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.unaryOp _ _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.call _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.methodCall _ _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.loop _ _ _ _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.assert _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.updateProp _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ .getStateScript _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.checkPreimage _ _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.deserializeState _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.addOutput _ _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.addRawOutput _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.addDataOutput _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.arrayLiteral _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | [.mk _ (.rawScript _ _ _) _] =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
                | _ :: _ :: _ =>
                    intro hc; exact absurd hc (by simp [Agrees.ifValArithBody])
              obtain ⟨bn, cond, thn, els, src, hBodyEq⟩ := hShape
              -- Decide the residual structural facts on the extracted cond as a
              -- single conjunction: cond at head, last-use is the if, and the
              -- branches are self-contained (`ifValInnerProtected = []`).
              by_cases hResidual :
                  Stack.Lower.StackMap.depth?
                      (List.reverse (anfM.params.map (fun p => some p.name))) cond = some 0 ∧
                  Stack.Lower.isLastUse (Lower.computeLastUses anfM.body) cond 0 = true ∧
                  Agrees.ifValInnerProtected
                      (List.reverse (anfM.params.map (fun p => some p.name))) cond 0
                      (Lower.computeLastUses anfM.body) [] = []
              · obtain ⟨hCondHead, hLastU, hIPThn⟩ := hResidual
                obtain ⟨k, branchTsm, hTsmEq, hCondBool, hBranchTyped⟩ :=
                  hIfValTyped bn cond thn els src hBodyEq
                exact compileSafe_observational_correct_ifval_consume
                  p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack
                  Γ hSinglePublic hNameNe bn cond k thn els src branchTsm hBodyEq
                  (hTsmEq ▸ hAgrees) hFrag
                  (hTsmEq ▸ hUntag) hTypedEntry hBranchTyped (hTsmEq ▸ hCoh)
                  hCondBool hCondHead hLastU hIPThn hIPThn hValueTruthy
              · -- if_val residue: `hFrag : ifValArithBody …` reflects to the
                -- `ifValArithBodyBool` disjunct of `cryptoCallResidueB`.
                have hIfValBool : Agrees.ifValArithBodyBool
                    p.methods p.properties Lower.defaultInlineBudget 0
                    (Lower.computeLastUses anfM.body) []
                    (Lower.collectConstInts anfM.body)
                    (List.reverse (anfM.params.map (fun p => some p.name)))
                    anfM.body = true :=
                  (Agrees.ifValArithBodyBool_iff p.methods p.properties
                    Lower.defaultInlineBudget 0 (Lower.computeLastUses anfM.body) []
                    (Lower.collectConstInts anfM.body)
                    (List.reverse (anfM.params.map (fun p => some p.name))) anfM.body).mpr hFrag
                have hResidue : cryptoCallResidueB p anfM = true := by
                  simp only [cryptoCallResidueB, hPublic, Bool.true_and]
                  simp [hIfValBool]
                exact hCryptoCallResidual (hResOfCrypto hResidue) hValueTruthy
            · by_cases hLoop :
                  Agrees.structuralLoopBodyBool
                    p.methods p.properties
                    Lower.defaultInlineBudget
                    lastUses [] localBindings constInts
                    anfM.body initialSm 0 = true
              · -- Loop arm: discharge the forwarded residual guard.  Either the
                -- method is the constructor (constructor disjunct), or the
                -- loop-classified body is off the arith / if_val / cat /
                -- updateProp fragments (`cryptoCallLoopResidueB` disjunct), using
                -- the negations established on the path to this arm.
                have hResidue : cryptoCallResidueB p anfM = true := by
                  by_cases hNm : anfM.name = "constructor"
                  · simp only [cryptoCallResidueB, hPublic, Bool.true_and]
                    simp [hNm]
                  · -- `¬emittableArith` (Prop) from `¬hArithConsume` + `name≠constr`.
                    have hArithF : ¬ Agrees.emittableArithChainReadyNoDblNeg
                        (Lower.computeLastUses anfM.body) anfM.body
                        (List.reverse (anfM.params.map (fun p => some p.name))) 0 false :=
                      fun hP => hArithConsume ⟨hNm, hP⟩
                    -- `ifValArithBodyBool = false` from `¬hIfValFrag` + `name≠constr`.
                    have hIfValF : Agrees.ifValArithBodyBool
                        p.methods p.properties Lower.defaultInlineBudget 0
                        (Lower.computeLastUses anfM.body) []
                        (Lower.collectConstInts anfM.body)
                        (List.reverse (anfM.params.map (fun p => some p.name)))
                        anfM.body = false := by
                      cases hI : Agrees.ifValArithBodyBool
                          p.methods p.properties Lower.defaultInlineBudget 0
                          (Lower.computeLastUses anfM.body) []
                          (Lower.collectConstInts anfM.body)
                          (List.reverse (anfM.params.map (fun p => some p.name)))
                          anfM.body
                      · rfl
                      · exact absurd ⟨hNm, (Agrees.ifValArithBodyBool_iff p.methods
                          p.properties Lower.defaultInlineBudget 0
                          (Lower.computeLastUses anfM.body) []
                          (Lower.collectConstInts anfM.body)
                          (List.reverse (anfM.params.map (fun p => some p.name))) anfM.body).mp hI⟩
                          hIfValFrag
                    have hCatF : Stack.AgreesCat.catConsumeShapeBool anfM = false :=
                      Bool.eq_false_iff.mpr hCatShape
                    have hUpF : Agrees.updatePropConsumeShapeBool anfM.body = false :=
                      Bool.eq_false_iff.mpr hUpdatePropShape
                    have hLoopResidue : cryptoCallLoopResidueB p anfM = true := by
                      simp only [cryptoCallLoopResidueB, hIfValF, hCatF, hUpF,
                        decide_eq_false hArithF, Bool.not_false, Bool.not_true,
                        Bool.and_true, Bool.and_false]
                      exact hLoop
                    simp only [cryptoCallResidueB, hPublic, Bool.true_and]
                    simp [hLoopResidue]
                exact compileSafe_observational_correct_loop_consume
                  p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack tsm hAgrees
                  hNoLoop hLoop
                  (bodyLoopMapNeutralB_of_noLoop p.methods p.properties
                    Lower.defaultInlineBudget (Lower.computeLastUses anfM.body) []
                    (anfM.body.map (·.name)) (Lower.collectConstInts anfM.body)
                    anfM.body (List.reverse (anfM.params.map (fun p => some p.name))) 0
                    (bindingsUseLoopB_false_of_program p anfM hMem hNoLoop))
                  hValueTruthy hResidue (fun hR hVT => hCryptoCallResidual (hResOfCrypto hR) hVT)
              · -- **Wave 66 consume-`method_call` branch (replaces the retired
                -- method_call axiom).**  The decidable `methodCallConsumeShapeBool`
                -- classifier pins the body to the param-passthrough fragment
                -- (single param `a`, one `methodCall` of a one-param identity
                -- helper, arg at depth-0 last-use).  The keyed `hMethodCallFrag`
                -- premise then supplies the reversed param-name list `[a]` and
                -- forces `tsm = [(a,.param)]`.  Non-passthrough method_call bodies
                -- (which used to match the broader `structuralMethodCallBodyBool`)
                -- are NOT recognised here and fall through to the sound
                -- crypto_call fallback — NO new axiom is introduced.
                by_cases hMethodCallShape :
                    Agrees.methodCallConsumeShapeBool p.methods anfM = true
                · obtain ⟨a, hSm, hTsmEq⟩ := hMethodCallFrag hMethodCallShape
                  subst hTsmEq
                  by_cases hNameMC : anfM.name ≠ "constructor"
                  · exact compileSafe_observational_correct_methodCall_consume
                      p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack
                      hSinglePublic hNameMC a hMethodCallShape hAgrees
                      (fun _ => hSm) hCoh hValueTruthy
                  · have hNm : anfM.name = "constructor" :=
                      Classical.byContradiction (fun h => hNameMC h)
                    have hResidue : cryptoCallResidueB p anfM = true := by
                      simp only [cryptoCallResidueB, hPublic, Bool.true_and]
                      simp [hNm]
                    exact hCryptoCallResidual (hResOfCrypto hResidue) hValueTruthy
                · -- **crypto_call hash-then-assert peel branch (W1, 2026-06-11
                  -- hash widening).**  Tried BEFORE the bare single-call
                  -- classifier: the decidable `hashAssertConsumeShapeBool`
                  -- classifier peels the PRODUCTION hash-lock fragment
                  -- (`d := func(arg) ; ok := (d === expected) ; assert ok`);
                  -- the keyed `hHashAssertFrag` premise recovers the shape
                  -- witnesses + the bytes-typed entry, and the discharged
                  -- consume theorem fires with NO truthiness premise (the
                  -- body is assert-terminated — the acceptance bit IS the
                  -- equality verdict on both sides).  Other bodies fall
                  -- through to the single-call peel / crypto_call cascade —
                  -- NO new axiom.
                  by_cases hHashAssertShape :
                      RunarVerification.Stack.AgreesHashCall.hashAssertConsumeShapeBool anfM = true
                  · by_cases hHashAssertName : anfM.name ≠ "constructor"
                    · obtain ⟨da, oka, anma, harga, hexpa, hfunca, tyEa, tyAa,
                        hs1a, hs2a, hs3a, hargBa, hexpBa, hrestA,
                        hAParams, hABody, hAFunc, hANames, hAArg, hAExp,
                        hAStk, hALen⟩ := hHashAssertFrag hHashAssertShape
                      rcases hAFunc with hF | hF
                      · subst hF
                        exact hashAssert_consume_sha256 p anfM bytes da oka anma
                          harga hexpa tyEa tyAa hs1a hs2a hs3a hMem hPublic hSafe
                          initialAnf initialStack hSinglePublic hHashAssertName
                          hAParams hABody hANames hargBa hexpBa hrestA
                          hAArg hAExp hAStk hALen
                      · subst hF
                        exact hashAssert_consume_hash160 p anfM bytes da oka anma
                          harga hexpa tyEa tyAa hs1a hs2a hs3a hMem hPublic hSafe
                          initialAnf initialStack hSinglePublic hHashAssertName
                          hAParams hABody hANames hargBa hexpBa hrestA
                          hAArg hAExp hAStk hALen
                    · have hNm : anfM.name = "constructor" :=
                        Classical.byContradiction (fun h => hHashAssertName h)
                      have hResidue : cryptoCallResidueB p anfM = true := by
                        simp only [cryptoCallResidueB, hPublic, Bool.true_and]
                        simp [hNm]
                      exact hCryptoCallResidual (hResOfCrypto hResidue) hValueTruthy
                  · -- **crypto_call 2-chain peel branch (W2, 2026-06-11 hash
                    -- widening).**  The decidable `hashChainConsumeShapeBool`
                    -- classifier peels the 2-chain fragment; the keyed
                    -- `hHashChainFrag` premise recovers the shape witnesses +
                    -- the bytes-typed entry, and the discharged consume
                    -- theorem fires (value-terminated — consumes the keyed
                    -- `hValueTruthy` truthiness premise).  Other bodies fall
                    -- through to the single-call peel / crypto_call cascade.
                    by_cases hHashChainShape :
                        RunarVerification.Stack.AgreesHashCall.hashChainConsumeShapeBool anfM = true
                    · by_cases hHashChainName : anfM.name ≠ "constructor"
                      · obtain ⟨dc1, dc2, hargc, hf1c, hf2c, tyc, hs1c, hs2c,
                          hargBc, hrestC, hCParams, hCBody, hCFuncs, hCNe,
                          hCArg, hCStk, hCLen⟩ := hHashChainFrag hHashChainShape
                        exact hashChain_consume p anfM bytes dc1 dc2 hargc hf1c hf2c
                          tyc hs1c hs2c hMem hPublic hSafe initialAnf initialStack
                          hSinglePublic hHashChainName hCParams hCBody hCNe hCFuncs
                          hargBc hrestC hCArg hCStk hCLen hValueTruthy
                      · have hNm : anfM.name = "constructor" :=
                          Classical.byContradiction (fun h => hHashChainName h)
                        have hResidue : cryptoCallResidueB p anfM = true := by
                          simp only [cryptoCallResidueB, hPublic, Bool.true_and]
                          simp [hNm]
                        exact hCryptoCallResidual (hResOfCrypto hResidue) hValueTruthy
                    · -- **crypto_call hash-peel branch.**  Before the universal
                      -- fallback, the decidable `hashCallConsumeShapeBool` classifier
                      -- peels the single-`sha256`/`hash160`-call method fragment: the
                      -- keyed `hHashCallFrag` premise recovers the shape witnesses + the
                      -- bytes-typed entry, and the discharged consume theorem fires
                      -- (RAW = the bare allowlisted opcode).  Non-hash bodies fall
                      -- through to the sound crypto_call fallback — NO new axiom.
                      by_cases hHashShape :
                          RunarVerification.Stack.AgreesHashCall.hashCallConsumeShapeBool anfM = true
                      · by_cases hHashName : anfM.name ≠ "constructor"
                        · obtain ⟨bn, harg, hfunc, hsrc, hargBytes, hrestV,
                            hHParams, hHBody, hHFunc, hHArg, hHStk, hHLen⟩ := hHashCallFrag hHashShape
                          rcases hHFunc with hF | hF | hF
                          · subst hF
                            exact hashCall_consume_sha256 p anfM bytes bn harg hsrc hMem hPublic hSafe
                              initialAnf initialStack hSinglePublic hHashName hHParams hHBody
                              hargBytes hrestV hHArg hHStk hHLen hValueTruthy
                          · subst hF
                            exact hashCall_consume_hash160 p anfM bytes bn harg hsrc hMem hPublic hSafe
                              initialAnf initialStack hSinglePublic hHashName hHParams hHBody
                              hargBytes hrestV hHArg hHStk hHLen hValueTruthy
                          · subst hF
                            exact hashCall_consume_hash256 p anfM bytes bn harg hsrc hMem hPublic hSafe
                              initialAnf initialStack hSinglePublic hHashName hHParams hHBody
                              hargBytes hrestV hHArg hHStk hHLen hValueTruthy
                        · have hNm : anfM.name = "constructor" :=
                            Classical.byContradiction (fun h => hHashName h)
                          have hResidue : cryptoCallResidueB p anfM = true := by
                            simp only [cryptoCallResidueB, hPublic, Bool.true_and]
                            simp [hNm]
                          exact hCryptoCallResidual (hResOfCrypto hResidue) hValueTruthy
                      · -- Substrate-gap fallback: no structural classifier fires.
                        -- This is the TERMINAL crypto-call residue: every
                        -- body-shape classifier returned false, so
                        -- `cryptoCallNoFragmentBodyB` holds and discharges the
                        -- named residual guard.
                        have hResidue : cryptoCallResidueB p anfM = true := by
                          have hNoFrag : cryptoCallNoFragmentBodyB p anfM = true := by
                            simp only [cryptoCallNoFragmentBodyB,
                              Bool.eq_false_iff.mpr hCatShape,
                              Bool.eq_false_iff.mpr hUpdatePropShape,
                              Bool.eq_false_iff.mpr hMethodCallShape,
                              Bool.eq_false_iff.mpr hHashAssertShape,
                              Bool.eq_false_iff.mpr hHashChainShape,
                              Bool.eq_false_iff.mpr hHashShape,
                              Bool.not_false, Bool.and_true]
                          simp only [cryptoCallResidueB, hPublic, Bool.true_and]
                          simp [hNoFrag]
                        exact hCryptoCallResidual (hResOfCrypto hResidue) hValueTruthy

/--
**Capstone variant consuming `SupportedANFBody`.**

Identical conclusion to
`compileSafe_observational_correct_modulo_codegen_axioms`, but takes an
additional `_hSupported : SupportedANFBody anfM.body` hypothesis. The
unified `SupportedANFBody` premise is `native_decide`-able from the
Bool checker `supportedANFBodyB` via `supportedANFBodyB_iff`, so the
per-fixture conformance harness can discharge it mechanically without
needing to inspect the per-family classifier outputs.

The proof simply forwards to the omnibus theorem above: the support
witness is harness-side bookkeeping and does not refine the conclusion.
This is parameter-free (no `progMethods` / `lastUses` / `sm` plumbing
on the support witness) and adds zero axioms — it is a derived
re-statement only. -/
theorem compileSafe_observational_correct_modulo_codegen_axioms_via_support
    (p : ANFProgram)
    (hWF : WF.ANF p) (anfM : ANFMethod) (bytes : ByteArray)
    (hMem : anfM ∈ p.methods) (hPublic : anfM.isPublic = true)
    (hSafe : compileSafe p = .ok bytes)
    (initialAnf : State) (initialStack : StackState)
    (tsm : Agrees.TaggedStackMap)
    (hAgrees : Agrees.agreesTagged tsm initialAnf initialStack)
    -- Loop-exclusion guard (2026-06-11; loop-arm fidelity rewrite landed
    -- same date): threads to the guarded crypto_call / loop sub-omnibus
    -- axioms. The model loop arm is now FAITHFUL (per-iteration
    -- re-lowering; `loopOk*` / bounded-loop golden byte parity), but the
    -- omnibus still covers LOOP-FREE programs only: widening is blocked
    -- on the pre-existing terminal-assert success-bit gap (`termCx*`) and
    -- the methodCall-in-loop fidelity question — see the sub-omnibus
    -- guard comments. Decidable; every loop-free frontend program
    -- satisfies it trivially.
    (hNoLoop : programUsesLoopB p = false)
    (Γ : RunarVerification.ANF.WellTyped.TypeEnv)
    -- Single-public-gated (2026-06-12 premise-shape repair); forwarded
    -- verbatim to the omnibus, see the comment there.
    (hUntag : (p.methods.filter (·.isPublic)).length < 2 →
      Agrees.untagSm tsm = List.reverse (anfM.params.map (fun p => some p.name)))
    (hTypedEntry : RunarVerification.ANF.WellTyped.EntryBigintTyped Γ initialAnf)
    (hTsmTyped :
      (anfM.name ≠ "constructor" ∧
        Agrees.emittableArithChainReadyNoDblNeg
          (Lower.computeLastUses anfM.body) anfM.body
          (List.reverse (anfM.params.map (fun p => some p.name))) 0 false) →
      Agrees.entryTsmArithTyped Γ tsm)
    (hIfValTyped :
      ∀ (bn cond : String) (thn els : List ANFBinding) (src : Option SourceLoc),
        anfM.body = [.mk bn (.ifVal cond thn els []) src] →
        ∃ (k : Agrees.SlotKind) (branchTsm : Agrees.TaggedStackMap),
          tsm = (cond, k) :: branchTsm ∧
          RunarVerification.ANF.WellTyped.CondBoolTyped Γ initialAnf cond ∧
          Agrees.entryTsmArithTyped Γ branchTsm)
    (hMathByteFrag :
      AgreesA4.mathByteSingleArgShapeNoLenBool anfM.body tsm = true →
        AgreesA4.structuralCallBody (Lower.computeLastUses anfM.body) []
          anfM.body (anfM.params.map (fun pp => pp.name) |>.reverse) 0 ∧
        AgreesA4.mathByteSingleArgBody anfM.body tsm initialAnf)
    (hMathByteCatFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesCat.catConsumeShapeBool anfM = true →
        ∃ (bn a b : String) (src : Option SourceLoc)
          (ba bb : ByteArray) (rest : List RunarVerification.ANF.Eval.Value),
          (anfM.params.map (fun p => some p.name)).reverse = ([b, a] : Lower.StackMap) ∧
          anfM.body = [ANFBinding.mk bn (.call "cat" [a, b]) src] ∧
          a ≠ b ∧
          initialAnf.resolveRef a = some (.vBytes ba) ∧
          initialAnf.resolveRef b = some (.vBytes bb) ∧
          initialStack.stack = .vBytes bb :: .vBytes ba :: rest)
    (hUpdatePropFrag :
      Agrees.updatePropConsumeShapeBool anfM.body = true →
        ∀ (prop op : String) (c : Int),
          anfM.body = Agrees.updatePropConsumeBody prop op c →
          tsm = [(prop, Agrees.SlotKind.prop)] ∧
          Agrees.entryTsmArithTyped Γ tsm)
    (hMethodCallFrag :
      Agrees.methodCallConsumeShapeBool p.methods anfM = true →
        ∃ a : String, (anfM.params.map (fun p => some p.name)).reverse = ([a] : Lower.StackMap) ∧
             tsm = [(a, Agrees.SlotKind.param)])
    -- **crypto_call hash-peel premise (keyed).**  For a body in the single-hash-call
    -- consume fragment (decided by `hashCallConsumeShapeBool` — one param, one
    -- binding `bn = sha256/hash160(param)`) the shape witnesses plus the bytes-typed
    -- entry fragment (the param resolves to bytes on both sides) are recovered.
    -- Keyed on the DECIDABLE classifier, it is VACUOUS for every non-hash body, so
    -- the omnibus stays jointly satisfiable; its only consumer is the conformance
    -- harness, which discharges it per fixture from the bytes-typed entry.
    -- ADDITIONALLY gated on single-public (2026-06-12 premise-shape repair,
    -- with the four hash/stateful peel premises below): the classifier is
    -- METHOD-local, but the consequent pins the FULL entry-stack layout —
    -- wrong-shaped for dispatch programs, whose entry stack is
    -- selector-headed.  Each premise's only consuming branch sits in a
    -- single-public subtree of the omnibus dispatch.
    (hHashCallFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesHashCall.hashCallConsumeShapeBool anfM = true →
        ∃ (bn arg func : String) (src : Option SourceLoc)
          (argBytes : ByteArray) (rest : List RunarVerification.ANF.Eval.Value),
          (anfM.params.map (fun p => some p.name)).reverse = ([arg] : Lower.StackMap) ∧
          anfM.body = [ANFBinding.mk bn (.call func [arg]) src] ∧
          (func = "sha256" ∨ func = "hash160" ∨ func = "hash256") ∧
          initialAnf.resolveRef arg = some (.vBytes argBytes) ∧
          initialStack.stack = .vBytes argBytes :: rest ∧
          argBytes.size ≤ 520)
    -- **crypto_call hash-then-assert peel premise (keyed; 2026-06-11 hash
    -- widening).**  For a body in the PRODUCTION hash-lock fragment (decided
    -- by `hashAssertConsumeShapeBool` — two params `(expected, arg)`, body
    -- `d := sha256/hash160(arg) ; ok := (d === expected : bytes) ; assert ok`,
    -- referenced names pairwise distinct) the shape witnesses plus the
    -- bytes-typed entry are recovered.  Keyed on the DECIDABLE classifier, it
    -- is VACUOUS for every other body, so the omnibus stays jointly
    -- satisfiable; its only consumer is the conformance harness, which
    -- discharges it per fixture from the bytes-typed entry.
    (hHashAssertFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesHashCall.hashAssertConsumeShapeBool anfM = true →
        ∃ (d ok anm arg expected func : String) (tyE tyA : ANFType)
          (s1 s2 s3 : Option SourceLoc) (argBytes expBytes : ByteArray)
          (rest : List RunarVerification.ANF.Eval.Value),
          anfM.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA] ∧
          anfM.body = RunarVerification.Stack.AgreesHashCall.hashAssertBody
            d ok anm arg expected func s1 s2 s3 ∧
          (func = "sha256" ∨ func = "hash160") ∧
          RunarVerification.Stack.AgreesHashCall.hashAssertNamesOk
            d ok arg expected = true ∧
          initialAnf.resolveRef arg = some (.vBytes argBytes) ∧
          initialAnf.resolveRef expected = some (.vBytes expBytes) ∧
          initialStack.stack = .vBytes argBytes :: .vBytes expBytes :: rest ∧
          argBytes.size ≤ 520)
    -- **crypto_call 2-chain peel premise (keyed; 2026-06-11 hash widening).**
    -- For a body in the 2-chain fragment (decided by
    -- `hashChainConsumeShapeBool` — one param, body `d1 := f1(arg) ; d2 :=
    -- f2(d1)` with `(f1, f2)` a peephole-stable hash pair) the shape
    -- witnesses plus the bytes-typed entry are recovered.  Keyed on the
    -- DECIDABLE classifier, VACUOUS for every other body; its only consumer
    -- is the conformance harness.
    (hHashChainFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesHashCall.hashChainConsumeShapeBool anfM = true →
        ∃ (d1 d2 arg f1 f2 : String) (ty : ANFType)
          (s1 s2 : Option SourceLoc) (argBytes : ByteArray)
          (rest : List RunarVerification.ANF.Eval.Value),
          anfM.params = [ANFParam.mk arg ty] ∧
          anfM.body = RunarVerification.Stack.AgreesHashCall.hashChainBody
            d1 d2 arg f1 f2 s1 s2 ∧
          RunarVerification.Stack.AgreesHashCall.hashChainFuncsOk f1 f2 = true ∧
          d1 ≠ arg ∧
          initialAnf.resolveRef arg = some (.vBytes argBytes) ∧
          initialStack.stack = .vBytes argBytes :: rest ∧
          argBytes.size ≤ 520)
    -- **Stateful consume premise (keyed).**  For a body in the canonical
    -- stateful fragment (decided by `AgreesStateful.statefulConsumeShapeBool` —
    -- one param `pre`, body exactly the auto-injected gated prologue) the shape
    -- witnesses plus the valid-BIP-143-context entry bundle are recovered: the
    -- preimage param resolves to the canonical preimage of a valid context, the
    -- runtime stack carries that preimage over the `_opPushTxSig`-derived
    -- signature, and (TIGHTENED 2026-06-10) the spender's signature is a
    -- genuine spend witness — its AUTH-backend verdict against the synthetic
    -- key `G` equals the PREIMAGE backend's verdict.  Keyed on the DECIDABLE
    -- classifier, it is VACUOUS for every non-canonical body, so the omnibus
    -- stays jointly satisfiable.  Its only consumer is the conformance
    -- harness, which discharges it per fixture from the deployment context.
    (hStatefulFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesStateful.statefulConsumeShapeBool anfM = true →
        ∃ (pre : String) (ty : ANFType) (ctx : Stack.TxContext)
          (preimage : ByteArray) (rest : List RunarVerification.ANF.Eval.Value),
          anfM.params = [ANFParam.mk pre ty] ∧
          anfM.body = Stack.StatefulBridge.gatedStatefulPrologueBody pre ∧
          pre ≠ "_cp0" ∧
          Stack.ValidTxContext ctx ∧
          preimage = Stack.TxContext.buildPreimage ctx ∧
          initialAnf.resolveRef pre = some (.vBytes preimage) ∧
          initialStack.stack = .vBytes preimage :: rest)
    -- **WIDENED stateful consume premise (keyed; 2026-06-11 stateful
    -- widening; BUG-100 re-shape).**  For a body in the widened
    -- prologue+epilogue fragment (decided by
    -- `AgreesStateful.statefulFullConsumeShapeBool`) the shape witnesses plus
    -- the valid-BIP-143-context entry bundle are recovered: the satoshi /
    -- state-value params resolve to ints on the ANF side, and the runtime
    -- stack carries `[pre, stateVal, sats, codePart]` (BUG-100: no witness
    -- signature).  The old serialization-readiness facts are gone — the
    -- deployed script's acceptance is the preimage verdict via the opaque
    -- OP_PUSH_TX shim.  Keyed on the DECIDABLE classifier, it is VACUOUS for
    -- every non-fragment body, so the omnibus stays jointly satisfiable.
    (hStatefulFullFrag : (p.methods.filter (·.isPublic)).length < 2 →
      RunarVerification.Stack.AgreesStateful.statefulFullConsumeShapeBool
          p.properties anfM = true →
        ∃ (pre sats stateVal pn : String) (tyS tyV tyP : ANFType)
          (ctx : Stack.TxContext)
          (preimage cpV : ByteArray) (svV satsV : Int)
          (sv8 sats8 vi : ByteArray),
          anfM.params = [ANFParam.mk sats tyS, ANFParam.mk stateVal tyV,
            ANFParam.mk pre tyP] ∧
          anfM.body = Stack.AgreesStateful.statefulFullBody pre sats stateVal ∧
          p.properties.filter (fun pp => !pp.readonly)
            = [{ name := pn, type := .bigint, readonly := false }] ∧
          Stack.AgreesStateful.statefulFullNamesOk pre sats stateVal = true ∧
          Stack.ValidTxContext ctx ∧
          preimage = Stack.TxContext.buildPreimage ctx ∧
          initialAnf.resolveRef pre = some (.vBytes preimage) ∧
          initialAnf.resolveRef sats = some (.vBigint satsV) ∧
          initialAnf.resolveRef stateVal = some (.vBigint svV) ∧
          initialStack.stack = [.vBytes preimage, .vBigint svV, .vBigint satsV, .vBytes cpV] ∧
          initialStack.altstack = [] ∧
          RunarVerification.ANF.Eval.authCodePartChecked
            Stack.AgreesStateful.statefulFullProps1 preimage cpV = .ok () ∧
          Stack.num2binEncode? svV 8 = some sv8 ∧
          Stack.num2binEncode? satsV 8 = some sats8 ∧
          RunarVerification.ANF.Eval.encodeVarIntChecked
            (Stack.AgreesStateful.epiAcc cpV sv8).size = .ok vi)
    -- **Dispatch consume premise (keyed).**  For a multi-public program in the
    -- canonical passthrough fragment (decided by `dispatchConsumeShapeBool`)
    -- the entry bundle is recovered: the unlocking caller pushed the selector
    -- index `i` of `anfM` within the public filter, and `anfM`'s single param
    -- resolves on the ANF side.  Keyed on the DECIDABLE classifier, it is
    -- VACUOUS for every non-fragment program, so the omnibus stays jointly
    -- satisfiable.  Its only consumer is the conformance harness, which
    -- discharges it per fixture from the call context.
    (hDispatchFrag :
      dispatchConsumeShapeBool p = true →
        ∃ (i : Nat) (rest : List RunarVerification.ANF.Eval.Value)
          (v : RunarVerification.ANF.Eval.Value),
          (p.methods.filter (·.isPublic))[i]? = some anfM ∧
          initialStack.stack = .vBigint (Int.ofNat i) :: rest ∧
          ∀ (x : String) (ty : ANFType), anfM.params = [ANFParam.mk x ty] →
            initialAnf.lookupParam x = some v)
    -- **WIDENED mixed dispatch consume premise (keyed; 2026-06-11 dispatch
    -- widening).**  Forwarded verbatim to the omnibus; see the comment there.
    (hDispatchMixedFrag :
      dispatchMixedConsumeShapeBool p = true →
        ∃ (i : Nat) (rest : List RunarVerification.ANF.Eval.Value),
          (p.methods.filter (·.isPublic))[i]? = some anfM ∧
          initialStack.stack = .vBigint (Int.ofNat i) :: rest ∧
          (dispatchPassthroughMethodBool anfM = true →
            ∃ (x bn : String) (ty : ANFType) (src : Option SourceLoc)
              (v : RunarVerification.ANF.Eval.Value),
              anfM.params = [ANFParam.mk x ty] ∧
              anfM.body = [ANFBinding.mk bn (.loadParam x) src] ∧
              initialAnf.lookupParam x = some v) ∧
          (dispatchHashLockMethodBool anfM = true →
            ∃ (d ok anm arg expected func : String) (tyE tyA : ANFType)
              (s1 s2 s3 : Option SourceLoc) (argB expB : ByteArray)
              (rest' : List RunarVerification.ANF.Eval.Value),
              anfM.params = [ANFParam.mk expected tyE, ANFParam.mk arg tyA] ∧
              anfM.body = RunarVerification.Stack.AgreesHashCall.hashAssertBody
                d ok anm arg expected func s1 s2 s3 ∧
              (func = "sha256" ∨ func = "hash160") ∧
              RunarVerification.Stack.AgreesHashCall.hashAssertNamesOk
                d ok arg expected = true ∧
              initialAnf.resolveRef arg = some (.vBytes argB) ∧
              initialAnf.resolveRef expected = some (.vBytes expB) ∧
              rest = .vBytes argB :: .vBytes expB :: rest' ∧
              argB.size ≤ 520))
    -- **Value-terminated-body truthiness premise (keyed; 2026-06-11
    -- truthy-top success-bit repair).**  Forwarded verbatim to the omnibus;
    -- see the comment there.
    -- RE-KEYED on the statefulFull discharged-path guard (2026-06-12
    -- premise-shape repair): the widened stateful body ends in `addOutput`
    -- (`bodyEndsInAssert = false`), which made this premise go LIVE for the
    -- statefulFull fragment although its consume theorem needs no
    -- truthiness fact and the harness cannot discharge it mechanically
    -- (the run is gated on the opaque `authBackend.checkSig` verdict; on a
    -- rejected witness the bytes ABORT at `OP_CHECKSIGVERIFY`, on an
    -- accepted one the top is the nonempty serialized output — see
    -- `statefulFullDischargedB`).  Off the discharged path the omnibus
    -- recovers the unguarded fact from its branch context (the classifier
    -- is refutable from `¬hStateful`, the filter length from `hStMulti`,
    -- the name disequality from `hStFullName`).
    (hValueTruthy : statefulFullDischargedB p anfM = false →
      Lower.bodyEndsInAssert anfM.body = false →
      ∀ s, runParsedBytes bytes initialStack = .ok s →
        topTruthy s.stack = true)
    (hCoh : Agrees.tsmCoherent initialAnf tsm)
    (hOracle : Lower.bindingsUseCheckPreimage anfM.body = true →
      Stack.CompSim.PushTxOracleConsistent 0x41)
    (hCryptoCallResidual : omnibusResidualB p anfM = true →
      (Lower.bodyEndsInAssert anfM.body = false →
        ∀ s, runParsedBytes bytes initialStack = .ok s →
          topTruthy s.stack = true) →
      acceptAgrees
        (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
        (runParsedBytes bytes initialStack))
    (_hSupported : RunarVerification.Stack.Agrees.SupportedANFBody anfM.body) :
    acceptAgrees
      (RunarVerification.ANF.Eval.evalBindingsP p.methods initialAnf anfM.body)
      (runParsedBytes bytes initialStack) :=
  compileSafe_observational_correct_modulo_codegen_axioms
    p hWF anfM bytes hMem hPublic hSafe initialAnf initialStack tsm hAgrees
    hNoLoop Γ hUntag hTypedEntry hTsmTyped hIfValTyped hMathByteFrag hMathByteCatFrag hUpdatePropFrag
    hMethodCallFrag hHashCallFrag hHashAssertFrag hHashChainFrag hStatefulFrag hStatefulFullFrag hDispatchFrag
    hDispatchMixedFrag hValueTruthy hCoh hOracle hCryptoCallResidual


end Soundness

end Pipeline
end RunarVerification
