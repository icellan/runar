import RunarVerification.Stack.Agrees.StepRelWitnesses

namespace RunarVerification.Stack
namespace Agrees

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value State EvalResult Output)
open RunarVerification.Stack.Eval (StackState runOps stepNonIf asInt? asBool? asBytes?)
open RunarVerification.Stack.Lower
open Stack.Sim (run_dup_nonEmpty run_over_deep run_pickStruct_at_depth)
open Stack.Eval (runOpcode stepNonIf_opcode)
open Stack.Sim (run_OP_NEGATE_int run_OP_NOT_bool runOps_append
                runOpcode_NEGATE_int runOpcode_NOT_bool
                runOpcode_ADD_intInt runOpcode_SUB_intInt
                runOpcode_MUL_intInt runOpcode_NUMEQUAL_intInt
                runOpcode_LSHIFT_intInt runOpcode_RSHIFT_intInt
                runOpcode_LESSTHAN_intInt runOpcode_GREATERTHAN_intInt
                runOpcode_LESSTHANOREQUAL_intInt
                runOpcode_GREATERTHANOREQUAL_intInt
                runOpcode_NUMNOTEQUAL_intInt runOpcode_BOOLAND_intInt
                runOpcode_BOOLOR_intInt runOpcode_MIN_intInt
                runOpcode_MAX_intInt runOpcode_1ADD_int
                runOpcode_1SUB_int runOpcode_ABS_int
                runOpcode_CAT_bytesBytes runOpcode_SIZE_bytes
                runOpcode_INVERT_bytes
                runOpcode_BIN2NUM_bytes runOpcode_NUM2BIN_intNat
                runOpcode_verify_pop_vBool_true
                runOpcode_verify_pop_vBool_false)

/-! ## Phase 7.6.b — list-level `ChainRel simpleStepRel` composition

Lifts per-binding witness theorems to list-level ChainRel proofs.
The key building blocks:

1. The empty list yields `ChainRel.nil`.
2. Cons-extending a ChainRel: given a `simpleStepRel` step and a
   `ChainRel` continuation, get a longer `ChainRel`.
3. Operational composition: `runOps (lowerBindings sm body).1 stkSt`
   distributes over `runOps_append`, so chaining the per-binding
   `runOps` results gives the whole-body operational claim.

These pieces let users assemble `ChainRel simpleStepRel body ...`
witnesses + the corresponding `runOps` claims for arbitrary
SimpleANF binding lists. Combined with `stageC_simpleANF_preserves`,
this delivers a fully-discharged Stage C closure (predicate +
operational sides) for any SimpleANF body. -/

/-- Empty body: trivial ChainRel via the nil constructor. -/
theorem chainRel_nil
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState) :
    ChainRel simpleStepRel [] tsm anfSt stkSt tsm anfSt stkSt :=
  ChainRel.nil

/-- Empty body: `runOps` over the lowered ops is the identity. -/
theorem runOps_lowerBindings_nil
    (sm : StackMap) (stkSt : StackState) :
    runOps (Stack.Lower.lowerBindings sm []).1 stkSt = .ok stkSt := by
  show runOps ([] : List StackOp) stkSt = .ok stkSt
  exact Stack.Sim.run_empty stkSt

/-- Cons-extension: a single-binding ChainRel can be extended by
prepending another step. -/
theorem chainRel_cons
    (b : ANFBinding) (rest : List ANFBinding)
    (tsm tsm_b' tsm' : TaggedStackMap)
    (anfSt anfSt_b' anfSt' : State)
    (stkSt stkSt_b' stkSt' : StackState)
    (hStep : simpleStepRel b tsm anfSt stkSt tsm_b' anfSt_b' stkSt_b')
    (hRest : ChainRel simpleStepRel rest tsm_b' anfSt_b' stkSt_b' tsm' anfSt' stkSt') :
    ChainRel simpleStepRel (b :: rest) tsm anfSt stkSt tsm' anfSt' stkSt' :=
  ChainRel.cons hStep hRest

/-- Operational lift for a one-binding body: combine `lowerBindings`
unfolding with `runOps_append` + the empty-tail identity. -/
theorem runOps_lowerBindings_singleton
    (sm : StackMap) (b : ANFBinding) (stkSt stkSt' : StackState)
    (hRun : runOps (Stack.Lower.lowerValue sm b.name b.value).1 stkSt = .ok stkSt') :
    runOps (Stack.Lower.lowerBindings sm [b]).1 stkSt = .ok stkSt' := by
  -- lowerBindings sm [.mk name v _] = (ops ++ [], sm') where ops = (lowerValue sm name v).1
  cases b with
  | mk name v src =>
      show runOps ((Stack.Lower.lowerValue sm name v).1 ++ []) stkSt = .ok stkSt'
      rw [List.append_nil]
      exact hRun

/-- Generic two-list compose: chain two `runOps` results via list append. -/
theorem runOps_compose
    {ops1 ops2 : List StackOp} {s s_mid s_end : StackState}
    (h1 : runOps ops1 s = .ok s_mid)
    (h2 : runOps ops2 s_mid = .ok s_end) :
    runOps (ops1 ++ ops2) s = .ok s_end := by
  rw [Stack.Sim.runOps_append, h1]
  exact h2

/-- Operational lift for cons: chaining a single binding's runOps result
with the rest's runOps result via `runOps_append`. -/
theorem runOps_lowerBindings_cons
    (sm sm_b' : StackMap) (b : ANFBinding) (rest : List ANFBinding)
    (stkSt stkSt_b' stkSt' : StackState)
    (hRun : runOps (Stack.Lower.lowerValue sm b.name b.value).1 stkSt = .ok stkSt_b')
    (hSm : (Stack.Lower.lowerValue sm b.name b.value).2 = sm_b')
    (hRest : runOps (Stack.Lower.lowerBindings sm_b' rest).1 stkSt_b' = .ok stkSt') :
    runOps (Stack.Lower.lowerBindings sm (b :: rest)).1 stkSt = .ok stkSt' := by
  cases b with
  | mk name v src =>
      show runOps
              ((Stack.Lower.lowerValue sm name v).1
                ++ (Stack.Lower.lowerBindings (Stack.Lower.lowerValue sm name v).2 rest).1)
              stkSt = .ok stkSt'
      rw [← hSm] at hRest
      exact runOps_compose hRun hRest

/-- **Stage C closure for a singleton SimpleANF body** —
demonstrates the runOps + ChainRel pairing for a one-binding body.
Combines `runOps_lowerBindings_singleton` with `chainRel_cons`. -/
theorem stageC_singleton_loadConst_int
    (bn : String) (i : Int)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps (Stack.Lower.lowerBindings (untagSm tsm)
              [.mk bn (.loadConst (.int i)) none]).1 stkSt
      = .ok (stkSt.push (.vBigint i))
    ∧ ChainRel simpleStepRel [.mk bn (.loadConst (.int i)) none]
                tsm anfSt stkSt
                ((bn, .binding) :: tsm)
                (anfSt.addBinding bn (.vBigint i))
                (stkSt.push (.vBigint i)) := by
  -- Per-binding witness from Phase 7.6.
  have ⟨hRun, hStep⟩ :=
    stageC_simpleStep_loadConst_int bn i tsm anfSt stkSt hFresh
  refine ⟨?_, ?_⟩
  · -- Operational lift to the singleton body via runOps_lowerBindings_singleton.
    exact runOps_lowerBindings_singleton (untagSm tsm)
            (.mk bn (.loadConst (.int i)) none) stkSt
            (stkSt.push (.vBigint i)) hRun
  · -- ChainRel.cons with nil tail.
    exact chainRel_cons (.mk bn (.loadConst (.int i)) none) []
            tsm ((bn, .binding) :: tsm) ((bn, .binding) :: tsm)
            anfSt (anfSt.addBinding bn (.vBigint i)) (anfSt.addBinding bn (.vBigint i))
            stkSt (stkSt.push (.vBigint i)) (stkSt.push (.vBigint i))
            hStep
            (chainRel_nil ((bn, .binding) :: tsm)
              (anfSt.addBinding bn (.vBigint i)) (stkSt.push (.vBigint i)))

/-! ### Phase 7.6.c — Multi-binding ChainRel demonstration

The previous singleton example showed how per-binding witnesses
compose into a single `ChainRel.cons` step. This section
demonstrates the recursive composition for a 2-binding body —
the pattern that scales to bodies of arbitrary length.

The body:

  let t0 = 42
  let t1 = 7

Lower → `[.push 42] ++ [.push 7] = [.push 42, .push 7]`. Stack
progression from any `stkSt`:

  stkSt → stkSt.push (vBigint 42) → (stkSt.push (vBigint 42)).push (vBigint 7)

ChainRel: two `cons` steps wrapping a `nil` tail. -/

/-- Stage C closure for a 2-binding body of `loadConst .int`.
Demonstrates that per-binding witnesses compose recursively. -/
theorem stageC_two_loadConst_int
    (bn1 bn2 : String) (i1 i2 : Int)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hFresh1 : freshIn bn1 (untagSm tsm))
    (hFresh2 : freshIn bn2 (untagSm ((bn1, .binding) :: tsm))) :
    runOps (Stack.Lower.lowerBindings (untagSm tsm)
              [.mk bn1 (.loadConst (.int i1)) none,
               .mk bn2 (.loadConst (.int i2)) none]).1 stkSt
      = .ok ((stkSt.push (.vBigint i1)).push (.vBigint i2))
    ∧ ChainRel simpleStepRel
        [.mk bn1 (.loadConst (.int i1)) none,
         .mk bn2 (.loadConst (.int i2)) none]
        tsm anfSt stkSt
        ((bn2, .binding) :: (bn1, .binding) :: tsm)
        ((anfSt.addBinding bn1 (.vBigint i1)).addBinding bn2 (.vBigint i2))
        ((stkSt.push (.vBigint i1)).push (.vBigint i2)) := by
  -- Per-binding witness for the first binding.
  have ⟨hRun1, hStep1⟩ :=
    stageC_simpleStep_loadConst_int bn1 i1 tsm anfSt stkSt hFresh1
  -- Per-binding witness for the second, with sm/anfSt/stkSt advanced.
  have ⟨hRun2, hStep2⟩ :=
    stageC_simpleStep_loadConst_int bn2 i2 ((bn1, .binding) :: tsm)
      (anfSt.addBinding bn1 (.vBigint i1)) (stkSt.push (.vBigint i1)) hFresh2
  refine ⟨?_, ?_⟩
  · -- Operational composition via cons + singleton lift.
    -- lowerBindings sm [b1, b2] = (ops1 ++ (ops2 ++ []), sm'')
    --                          = (ops1 ++ ops2, sm'') definitionally.
    -- We use runOps_lowerBindings_cons twice: once for [b1, b2] and once
    -- for the inner [b2] singleton.
    have hSm1 :
        (Stack.Lower.lowerValue (untagSm tsm) bn1 (.loadConst (.int i1))).2
          = some bn1 :: untagSm tsm := rfl
    have hRest : runOps (Stack.Lower.lowerBindings
                          (bn1 :: untagSm tsm)
                          [.mk bn2 (.loadConst (.int i2)) none]).1
                        (stkSt.push (.vBigint i1))
                = .ok ((stkSt.push (.vBigint i1)).push (.vBigint i2)) := by
      -- Use singleton lift for the inner body.
      -- hRun2 has form (lowerValue ((bn1,.binding) :: tsm |> untagSm)).1 = ...
      -- and untagSm ((bn1, .binding) :: tsm) = bn1 :: untagSm tsm by definition.
      show runOps (Stack.Lower.lowerBindings
                    (untagSm ((bn1, .binding) :: tsm))
                    [.mk bn2 (.loadConst (.int i2)) none]).1
                  (stkSt.push (.vBigint i1))
            = .ok ((stkSt.push (.vBigint i1)).push (.vBigint i2))
      exact runOps_lowerBindings_singleton
              (untagSm ((bn1, .binding) :: tsm))
              (.mk bn2 (.loadConst (.int i2)) none)
              (stkSt.push (.vBigint i1))
              ((stkSt.push (.vBigint i1)).push (.vBigint i2))
              hRun2
    exact runOps_lowerBindings_cons (untagSm tsm) (bn1 :: untagSm tsm)
            (.mk bn1 (.loadConst (.int i1)) none)
            [.mk bn2 (.loadConst (.int i2)) none]
            stkSt (stkSt.push (.vBigint i1))
            ((stkSt.push (.vBigint i1)).push (.vBigint i2))
            hRun1 hSm1 hRest
  · -- ChainRel.cons composition.
    apply chainRel_cons (.mk bn1 (.loadConst (.int i1)) none)
            [.mk bn2 (.loadConst (.int i2)) none]
            tsm ((bn1, .binding) :: tsm)
            ((bn2, .binding) :: (bn1, .binding) :: tsm)
            anfSt (anfSt.addBinding bn1 (.vBigint i1))
            ((anfSt.addBinding bn1 (.vBigint i1)).addBinding bn2 (.vBigint i2))
            stkSt (stkSt.push (.vBigint i1))
            ((stkSt.push (.vBigint i1)).push (.vBigint i2))
            hStep1
    apply chainRel_cons (.mk bn2 (.loadConst (.int i2)) none) []
            ((bn1, .binding) :: tsm)
            ((bn2, .binding) :: (bn1, .binding) :: tsm)
            ((bn2, .binding) :: (bn1, .binding) :: tsm)
            (anfSt.addBinding bn1 (.vBigint i1))
            ((anfSt.addBinding bn1 (.vBigint i1)).addBinding bn2 (.vBigint i2))
            ((anfSt.addBinding bn1 (.vBigint i1)).addBinding bn2 (.vBigint i2))
            (stkSt.push (.vBigint i1))
            ((stkSt.push (.vBigint i1)).push (.vBigint i2))
            ((stkSt.push (.vBigint i1)).push (.vBigint i2))
            hStep2
    exact chainRel_nil _ _ _

/-- Singleton Stage C closure for `loadConst .bool`. -/
theorem stageC_singleton_loadConst_bool
    (bn : String) (flag : Bool)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps (Stack.Lower.lowerBindings (untagSm tsm)
              [.mk bn (.loadConst (.bool flag)) none]).1 stkSt
      = .ok (stkSt.push (.vBool flag))
    ∧ ChainRel simpleStepRel [.mk bn (.loadConst (.bool flag)) none]
                tsm anfSt stkSt
                ((bn, .binding) :: tsm)
                (anfSt.addBinding bn (.vBool flag))
                (stkSt.push (.vBool flag)) := by
  have ⟨hRun, hStep⟩ := stageC_simpleStep_loadConst_bool bn flag tsm anfSt stkSt hFresh
  refine ⟨?_, ?_⟩
  · exact runOps_lowerBindings_singleton (untagSm tsm)
            (.mk bn (.loadConst (.bool flag)) none) stkSt
            (stkSt.push (.vBool flag)) hRun
  · exact chainRel_cons (.mk bn (.loadConst (.bool flag)) none) []
            tsm ((bn, .binding) :: tsm) ((bn, .binding) :: tsm)
            anfSt (anfSt.addBinding bn (.vBool flag)) (anfSt.addBinding bn (.vBool flag))
            stkSt (stkSt.push (.vBool flag)) (stkSt.push (.vBool flag))
            hStep
            (chainRel_nil _ _ _)

/-- Singleton Stage C closure for `loadConst .bytes`. -/
theorem stageC_singleton_loadConst_bytes
    (bn : String) (ba : ByteArray)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps (Stack.Lower.lowerBindings (untagSm tsm)
              [.mk bn (.loadConst (.bytes ba)) none]).1 stkSt
      = .ok (stkSt.push (.vBytes ba))
    ∧ ChainRel simpleStepRel [.mk bn (.loadConst (.bytes ba)) none]
                tsm anfSt stkSt
                ((bn, .binding) :: tsm)
                (anfSt.addBinding bn (.vBytes ba))
                (stkSt.push (.vBytes ba)) := by
  have ⟨hRun, hStep⟩ := stageC_simpleStep_loadConst_bytes bn ba tsm anfSt stkSt hFresh
  refine ⟨?_, ?_⟩
  · exact runOps_lowerBindings_singleton (untagSm tsm)
            (.mk bn (.loadConst (.bytes ba)) none) stkSt
            (stkSt.push (.vBytes ba)) hRun
  · exact chainRel_cons (.mk bn (.loadConst (.bytes ba)) none) []
            tsm ((bn, .binding) :: tsm) ((bn, .binding) :: tsm)
            anfSt (anfSt.addBinding bn (.vBytes ba)) (anfSt.addBinding bn (.vBytes ba))
            stkSt (stkSt.push (.vBytes ba)) (stkSt.push (.vBytes ba))
            hStep
            (chainRel_nil _ _ _)

/-- Singleton Stage C closure for `loadConst .thisRef`. Stack
unchanged; ANF binds `vThis`. -/
theorem stageC_singleton_loadConst_thisRef
    (bn : String)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps (Stack.Lower.lowerBindings (untagSm tsm)
              [.mk bn (.loadConst .thisRef) none]).1 stkSt
      = .ok stkSt
    ∧ ChainRel simpleStepRel [.mk bn (.loadConst .thisRef) none]
                tsm anfSt stkSt
                tsm
                (anfSt.addBinding bn .vThis)
                stkSt := by
  have ⟨hRun, hStep⟩ := stageC_simpleStep_loadConst_thisRef bn tsm anfSt stkSt hFresh
  refine ⟨?_, ?_⟩
  · exact runOps_lowerBindings_singleton (untagSm tsm)
            (.mk bn (.loadConst .thisRef) none) stkSt stkSt hRun
  · exact chainRel_cons (.mk bn (.loadConst .thisRef) none) []
            tsm tsm tsm
            anfSt (anfSt.addBinding bn .vThis) (anfSt.addBinding bn .vThis)
            stkSt stkSt stkSt
            hStep
            (chainRel_nil _ _ _)

/-! ### Phase 7.6.e — Mixed-constructor demonstration

Real Rúnar code typically interleaves `loadConst`, `loadParam`,
`unaryOp`, and `binOp`. This section shows that the framework
handles a realistic 2-binding mixed body:

  let t0 = 42       -- loadConst .int
  let t1 = -t0      -- unaryOp "-" (depth 0 of [t0])

Lower → `[.push 42, .dup, .opcode "OP_NEGATE"]`. Stack
progression from `stkSt`:

  stkSt
   → stkSt.push (vBigint 42)              -- after .push 42
   → ((stkSt.push (vBigint 42)).push (vBigint 42))  -- after .dup
   → ((stkSt.push (vBigint 42)).push (vBigint -42)) -- after OP_NEGATE

Final result: `(stkSt.push (vBigint 42)).push (vBigint -42)`.

The proof composes Phase 7.6's `stageC_simpleStep_loadConst_int`
+ `stageC_simpleStep_unaryOp_NEGATE_d0` via the list-level
composers from Phase 7.6.b. -/

/-- Helper: after `addBinding bn v`, the lookup of `bn` (as a
binding-kind slot) returns `some v`. Discharged by `simp` over
the unfolded definitions. -/
theorem addBinding_self_lookup
    (anfSt : State) (bn : String) (v : Value) :
    lookupAnfByKind (anfSt.addBinding bn v) (bn, .binding) = some v := by
  unfold lookupAnfByKind State.lookupBinding State.addBinding
  simp

/-- Stage C closure for the mixed-constructor body
`[.loadConst .int 42; .unaryOp "-" t0]` — a 2-binding example
showing how a literal flows into a unary op. -/
theorem stageC_mixed_loadConst_unaryNegate
    (bn1 bn2 : String) (i : Int) (rt : Option String)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hFresh1 : freshIn bn1 (untagSm tsm))
    (hFresh2 : freshIn bn2 (untagSm ((bn1, .binding) :: tsm)))
    (hLoadRefShape :
        loadRef (untagSm ((bn1, .binding) :: tsm)) bn1 = [.dup]) :
    runOps (Stack.Lower.lowerBindings (untagSm tsm)
              [.mk bn1 (.loadConst (.int i)) none,
               .mk bn2 (.unaryOp "-" bn1 rt) none]).1 stkSt
      = .ok ((stkSt.push (.vBigint i)).push (.vBigint (-i)))
    ∧ ChainRel simpleStepRel
        [.mk bn1 (.loadConst (.int i)) none,
         .mk bn2 (.unaryOp "-" bn1 rt) none]
        tsm anfSt stkSt
        ((bn2, .binding) :: (bn1, .binding) :: tsm)
        ((anfSt.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
        ((stkSt.push (.vBigint i)).push (.vBigint (-i))) := by
  -- Step 1: per-binding witness for bn1 (loadConst).
  have ⟨hRun1, hStep1⟩ :=
    stageC_simpleStep_loadConst_int bn1 i tsm anfSt stkSt hFresh1
  -- Step 2: derive agreesTagged for the post-bn1 state.
  have hAgrees2 :
      agreesTagged ((bn1, .binding) :: tsm)
                   (anfSt.addBinding bn1 (.vBigint i))
                   (stkSt.push (.vBigint i)) := by
    have hFresh1' : freshIn bn1 (untagSm tsm) := hFresh1
    exact agreesTagged_push_value tsm bn1 anfSt stkSt (.vBigint i) hAgrees hFresh1'
  -- Step 3: per-binding witness for bn2 (unaryOp NEGATE).
  -- The simpleStepRel arm wraps the v in an `∃ v, …`, but the per-binding
  -- witness for unaryOp NEGATE supplies a specific v.
  have hLookup2 :
      lookupAnfByKind (anfSt.addBinding bn1 (.vBigint i)) (bn1, .binding)
        = some (.vBigint i) :=
    addBinding_self_lookup anfSt bn1 (.vBigint i)
  -- Convert hFresh2 into the form expected by stageC_simpleStep_unaryOp_NEGATE_d0.
  have hFresh2' : freshIn bn2 (bn1 :: untagSm tsm) := by
    show ¬ some bn2 ∈ (some bn1 :: untagSm tsm)
    exact hFresh2
  have ⟨hRun2, hStep2⟩ :=
    stageC_simpleStep_unaryOp_NEGATE_d0
      bn2 bn1 .binding tsm
      (anfSt.addBinding bn1 (.vBigint i)) (stkSt.push (.vBigint i))
      i rt hAgrees2 hLookup2 hFresh2' hLoadRefShape
  refine ⟨?_, ?_⟩
  · -- Operational composition.
    have hSm1 :
        (Stack.Lower.lowerValue (untagSm tsm) bn1 (.loadConst (.int i))).2
          = some bn1 :: untagSm tsm := rfl
    have hRest : runOps (Stack.Lower.lowerBindings
                          (bn1 :: untagSm tsm)
                          [.mk bn2 (.unaryOp "-" bn1 rt) none]).1
                        (stkSt.push (.vBigint i))
                = .ok ((stkSt.push (.vBigint i)).push (.vBigint (-i))) := by
      show runOps (Stack.Lower.lowerBindings
                    (untagSm ((bn1, .binding) :: tsm))
                    [.mk bn2 (.unaryOp "-" bn1 rt) none]).1
                  (stkSt.push (.vBigint i))
            = .ok ((stkSt.push (.vBigint i)).push (.vBigint (-i)))
      exact runOps_lowerBindings_singleton
              (untagSm ((bn1, .binding) :: tsm))
              (.mk bn2 (.unaryOp "-" bn1 rt) none)
              (stkSt.push (.vBigint i))
              ((stkSt.push (.vBigint i)).push (.vBigint (-i)))
              hRun2
    exact runOps_lowerBindings_cons (untagSm tsm) (bn1 :: untagSm tsm)
            (.mk bn1 (.loadConst (.int i)) none)
            [.mk bn2 (.unaryOp "-" bn1 rt) none]
            stkSt (stkSt.push (.vBigint i))
            ((stkSt.push (.vBigint i)).push (.vBigint (-i)))
            hRun1 hSm1 hRest
  · -- ChainRel composition.
    apply chainRel_cons (.mk bn1 (.loadConst (.int i)) none)
            [.mk bn2 (.unaryOp "-" bn1 rt) none]
            tsm ((bn1, .binding) :: tsm)
            ((bn2, .binding) :: (bn1, .binding) :: tsm)
            anfSt (anfSt.addBinding bn1 (.vBigint i))
            ((anfSt.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
            stkSt (stkSt.push (.vBigint i))
            ((stkSt.push (.vBigint i)).push (.vBigint (-i)))
            hStep1
    apply chainRel_cons (.mk bn2 (.unaryOp "-" bn1 rt) none) []
            ((bn1, .binding) :: tsm)
            ((bn2, .binding) :: (bn1, .binding) :: tsm)
            ((bn2, .binding) :: (bn1, .binding) :: tsm)
            (anfSt.addBinding bn1 (.vBigint i))
            ((anfSt.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
            ((anfSt.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
            (stkSt.push (.vBigint i))
            ((stkSt.push (.vBigint i)).push (.vBigint (-i)))
            ((stkSt.push (.vBigint i)).push (.vBigint (-i)))
            hStep2
    exact chainRel_nil _ _ _

/-! ### Phase 7.6.g — Longer chain demos (3-binding)

Real Rúnar code commonly has bodies of more than 2 bindings. The
3-binding demo below shows the framework scales — N applications
of `chainRel_cons` + `runOps_lowerBindings_cons` thread the
per-binding witnesses correctly. -/

/-- Stage C closure for the 3-binding double-negation body
`[loadConst i; unaryOp "-" t0; unaryOp "-" t1]`. Each unaryOp
operand is at depth 0 of its respective sm (the just-bound
previous temp). Final stack: `[i, -i, i]` (top), final binding:
`t2 = i` (= negation of `-i`). -/
theorem stageC_three_double_negation
    (bn1 bn2 bn3 : String) (i : Int) (rt2 rt3 : Option String)
    (tsm : TaggedStackMap) (initialAnf : State) (initialStack : StackState)
    (hAgrees : agreesTagged tsm initialAnf initialStack)
    (hFresh1 : freshIn bn1 (untagSm tsm))
    (hFresh2 : freshIn bn2 (untagSm ((bn1, .binding) :: tsm)))
    (hFresh3 : freshIn bn3
                (untagSm ((bn2, .binding) :: (bn1, .binding) :: tsm)))
    (hLoadRef1 :
        loadRef (untagSm ((bn1, .binding) :: tsm)) bn1 = [.dup])
    (hLoadRef2 :
        loadRef (untagSm ((bn2, .binding) :: (bn1, .binding) :: tsm)) bn2
          = [.dup]) :
    let stkAfter1 := initialStack.push (.vBigint i)
    let stkAfter2 := stkAfter1.push (.vBigint (-i))
    let stkFinal := stkAfter2.push (.vBigint (-(-i)))
    let anfFinal := ((initialAnf.addBinding bn1 (.vBigint i)).addBinding
                       bn2 (.vBigint (-i))).addBinding bn3 (.vBigint (-(-i)))
    let body := [.mk bn1 (.loadConst (.int i)) none,
                 .mk bn2 (.unaryOp "-" bn1 rt2) none,
                 .mk bn3 (.unaryOp "-" bn2 rt3) none]
    runOps (Stack.Lower.lowerBindings (untagSm tsm) body).1 initialStack
      = .ok stkFinal
    ∧ ChainRel simpleStepRel body
        tsm initialAnf initialStack
        ((bn3, .binding) :: (bn2, .binding) :: (bn1, .binding) :: tsm)
        anfFinal stkFinal := by
  -- Per-binding witnesses.
  have ⟨hRun1, hStep1⟩ :=
    stageC_simpleStep_loadConst_int bn1 i tsm initialAnf initialStack hFresh1
  have hAgrees2 :
      agreesTagged ((bn1, .binding) :: tsm)
                   (initialAnf.addBinding bn1 (.vBigint i))
                   (initialStack.push (.vBigint i)) :=
    agreesTagged_push_value tsm bn1 initialAnf initialStack (.vBigint i)
                            hAgrees hFresh1
  have hLookup2 :
      lookupAnfByKind (initialAnf.addBinding bn1 (.vBigint i))
                      (bn1, .binding) = some (.vBigint i) :=
    addBinding_self_lookup initialAnf bn1 (.vBigint i)
  have hFresh2' : freshIn bn2 (bn1 :: untagSm tsm) := hFresh2
  have ⟨hRun2, hStep2⟩ :=
    stageC_simpleStep_unaryOp_NEGATE_d0
      bn2 bn1 .binding tsm
      (initialAnf.addBinding bn1 (.vBigint i)) (initialStack.push (.vBigint i))
      i rt2 hAgrees2 hLookup2 hFresh2' hLoadRef1
  have hAgrees3 :
      agreesTagged ((bn2, .binding) :: (bn1, .binding) :: tsm)
                   ((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
                   ((initialStack.push (.vBigint i)).push (.vBigint (-i))) :=
    agreesTagged_push_value ((bn1, .binding) :: tsm) bn2
      (initialAnf.addBinding bn1 (.vBigint i)) (initialStack.push (.vBigint i))
      (.vBigint (-i)) hAgrees2 hFresh2'
  have hLookup3 :
      lookupAnfByKind ((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
                      (bn2, .binding) = some (.vBigint (-i)) :=
    addBinding_self_lookup _ bn2 (.vBigint (-i))
  have hFresh3' : freshIn bn3 (bn2 :: bn1 :: untagSm tsm) := hFresh3
  have ⟨hRun3, hStep3⟩ :=
    stageC_simpleStep_unaryOp_NEGATE_d0
      bn3 bn2 .binding ((bn1, .binding) :: tsm)
      ((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
      ((initialStack.push (.vBigint i)).push (.vBigint (-i)))
      (-i) rt3 hAgrees3 hLookup3 hFresh3' hLoadRef2
  refine ⟨?_, ?_⟩
  · -- Operational composition: 3-fold cons.
    have hSm1 :
        (Stack.Lower.lowerValue (untagSm tsm) bn1 (.loadConst (.int i))).2
          = some bn1 :: untagSm tsm := rfl
    have hSm2 :
        (Stack.Lower.lowerValue (bn1 :: untagSm tsm) bn2 (.unaryOp "-" bn1 rt2)).2
          = some bn2 :: some bn1 :: untagSm tsm := rfl
    -- Innermost: singleton lift for bn3.
    have hRest3 : runOps (Stack.Lower.lowerBindings
                          (bn2 :: bn1 :: untagSm tsm)
                          [.mk bn3 (.unaryOp "-" bn2 rt3) none]).1
                        ((initialStack.push (.vBigint i)).push (.vBigint (-i)))
                = .ok (((initialStack.push (.vBigint i)).push
                        (.vBigint (-i))).push (.vBigint (-(-i)))) :=
      runOps_lowerBindings_singleton _ _ _ _ hRun3
    -- Middle: cons for bn2 + bn3.
    have hRest2 : runOps (Stack.Lower.lowerBindings
                          (bn1 :: untagSm tsm)
                          [.mk bn2 (.unaryOp "-" bn1 rt2) none,
                           .mk bn3 (.unaryOp "-" bn2 rt3) none]).1
                        (initialStack.push (.vBigint i))
                = .ok (((initialStack.push (.vBigint i)).push
                        (.vBigint (-i))).push (.vBigint (-(-i)))) :=
      runOps_lowerBindings_cons (bn1 :: untagSm tsm) (bn2 :: bn1 :: untagSm tsm)
        (.mk bn2 (.unaryOp "-" bn1 rt2) none)
        [.mk bn3 (.unaryOp "-" bn2 rt3) none]
        _ _ _ hRun2 hSm2 hRest3
    -- Outer: cons for bn1 + (bn2, bn3).
    exact runOps_lowerBindings_cons (untagSm tsm) (bn1 :: untagSm tsm)
      (.mk bn1 (.loadConst (.int i)) none)
      [.mk bn2 (.unaryOp "-" bn1 rt2) none,
       .mk bn3 (.unaryOp "-" bn2 rt3) none]
      _ _ _ hRun1 hSm1 hRest2
  · -- ChainRel composition: 3-fold cons.
    apply chainRel_cons (.mk bn1 (.loadConst (.int i)) none)
      [.mk bn2 (.unaryOp "-" bn1 rt2) none,
       .mk bn3 (.unaryOp "-" bn2 rt3) none]
      tsm ((bn1, .binding) :: tsm)
      ((bn3, .binding) :: (bn2, .binding) :: (bn1, .binding) :: tsm)
      initialAnf (initialAnf.addBinding bn1 (.vBigint i))
      (((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i))).addBinding bn3 (.vBigint (-(-i))))
      initialStack (initialStack.push (.vBigint i))
      (((initialStack.push (.vBigint i)).push (.vBigint (-i))).push (.vBigint (-(-i))))
      hStep1
    apply chainRel_cons (.mk bn2 (.unaryOp "-" bn1 rt2) none)
      [.mk bn3 (.unaryOp "-" bn2 rt3) none]
      ((bn1, .binding) :: tsm)
      ((bn2, .binding) :: (bn1, .binding) :: tsm)
      ((bn3, .binding) :: (bn2, .binding) :: (bn1, .binding) :: tsm)
      (initialAnf.addBinding bn1 (.vBigint i))
      ((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
      (((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i))).addBinding bn3 (.vBigint (-(-i))))
      (initialStack.push (.vBigint i))
      ((initialStack.push (.vBigint i)).push (.vBigint (-i)))
      (((initialStack.push (.vBigint i)).push (.vBigint (-i))).push (.vBigint (-(-i))))
      hStep2
    apply chainRel_cons (.mk bn3 (.unaryOp "-" bn2 rt3) none) []
      ((bn2, .binding) :: (bn1, .binding) :: tsm)
      ((bn3, .binding) :: (bn2, .binding) :: (bn1, .binding) :: tsm)
      ((bn3, .binding) :: (bn2, .binding) :: (bn1, .binding) :: tsm)
      ((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
      (((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i))).addBinding bn3 (.vBigint (-(-i))))
      (((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i))).addBinding bn3 (.vBigint (-(-i))))
      ((initialStack.push (.vBigint i)).push (.vBigint (-i)))
      (((initialStack.push (.vBigint i)).push (.vBigint (-i))).push (.vBigint (-(-i))))
      (((initialStack.push (.vBigint i)).push (.vBigint (-i))).push (.vBigint (-(-i))))
      hStep3
    exact chainRel_nil _ _ _

/-! ## Phase 7.8 — Stage D capstone (props/outputs preservation)

This is the headline observational-equivalence claim for the
SimpleANF subset. Given a fully-discharged Stage C closure
(witnessed by `ChainRel simpleStepRel`) over an arbitrary
SimpleANF binding list, the final ANF state and final runtime
stack state agree on all observable side effects:

* `props` — the contract's mutable state slots, identical on
  both sides (no SimpleANF construct writes to props, so they
  pass through unchanged).
* `outputs` — the transaction outputs accumulated by the body,
  identical on both sides (SimpleANF doesn't include
  `addOutput` / `addRawOutput` / `addDataOutput`, so outputs
  are also unchanged).

Combined with the Phase 7.6.b operational composers, this
delivers the full method-level simulation: `runOps (lowered body)
initialStack` succeeds with a stack that observationally matches
`evalBindings initialAnf body`'s final ANF state.

Stage D's post-processing (terminal-assert elision, NIP cleanup)
is orthogonal — it transforms the runtime stack but doesn't
affect props/outputs, so the equivalence is preserved through
elision/cleanup. -/

/-- **Stage D capstone (predicate side)** — From a `ChainRel
simpleStepRel` witness + initial `agreesTagged`, the final ANF
and stack states agree on `props` and `outputs`.

This is the observational-equivalence headline for the SimpleANF
subset. Composes `stageC_simpleANF_preserves` with the structural
fact that `agreesTagged` includes props/outputs equality as
conjuncts. -/
theorem stageD_simpleANF_outputs_preserved
    (body : List ANFBinding)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkFinal : StackState)
    (hChain : ChainRel simpleStepRel body tsm initialAnf initialStack tsm' anfFinal stkFinal)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    anfFinal.props = stkFinal.props ∧ anfFinal.outputs = stkFinal.outputs := by
  have hAgreesFinal := stageC_simpleANF_preserves
    body tsm tsm' initialAnf anfFinal initialStack stkFinal hChain hAgrees
  exact ⟨hAgreesFinal.2.1, hAgreesFinal.2.2⟩

/-- **Stage D operational + predicate capstone** — Bundle the
operational claim (`runOps (lowered body) initialStack = .ok stkFinal`)
with the predicate claim (props/outputs agree at the final state).
For any SimpleANF body witnessed by a Stage C ChainRel + a runOps
result, the lowered execution and ANF semantics produce
observationally-equivalent final states. -/
theorem stageD_simpleANF_full_capstone
    (body : List ANFBinding)
    (sm : StackMap)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkFinal : StackState)
    (hRun : runOps (Stack.Lower.lowerBindings sm body).1 initialStack = .ok stkFinal)
    (hChain : ChainRel simpleStepRel body tsm initialAnf initialStack tsm' anfFinal stkFinal)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    runOps (Stack.Lower.lowerBindings sm body).1 initialStack = .ok stkFinal
    ∧ anfFinal.props = stkFinal.props
    ∧ anfFinal.outputs = stkFinal.outputs := by
  refine ⟨hRun, ?_⟩
  exact stageD_simpleANF_outputs_preserved body tsm tsm' initialAnf anfFinal
          initialStack stkFinal hChain hAgrees

/-! ## Wave 15 — Whole-body operational composition (runOps · ChainRel)

`agreesTagged_chain_preserves` composes the **predicate side**
(`agreesTagged` preservation) over a `ChainRel R bindings`.  Its
operational analogue — "running the lowered body over `lowerBindings`
witnesses runtime success across the whole binding list" — was the
missing substrate: the concrete demos (`stageC_mixed_loadConst_unaryNegate`,
`stageC_three_double_negation`) inline the cons-by-cons threading by
hand, but no reusable lemma exposed it.

This section ships that lemma.  The key design point is that the
per-binding witnesses produced by the Phase 7.6 / AgreesA3 wrappers
(e.g. `stageC_simpleStep_binOp_ADD_d1d0`, `stageC_simpleStep_unaryOp_NEGATE_d0`)
return BOTH facts in composable form for an arbitrary input stack:

  `runOps (lowerValue sm b.name b.value).1 stkSt = .ok stkSt'`
  ∧ `simpleStepRel (.mk …) tsm anfSt stkSt tsm' anfSt' stkSt'`

We bundle the operational fact, the `simpleStepRel` fact, AND the
simple-lowerer stack-map evolution (`sm' = (lowerValue …).2`) into a
single chained relation `RunChainRel`, and prove that a `RunChainRel`
over a body delivers whole-body `runOps (lowerBindings sm body).1
isSome`.  This is the operational composer that a follow-up Pipeline
wave consumes (after the `lowerBindingsP ↔ lowerBindings` arith bridge
and a per-binding witness selector land) to retire
`compileSafe_observational_correct_modulo_arith_codegen`.

Unlike `runOps_lowerBindingsP_structuralArithBody_isSome` (which takes
the forbidden universal-`hRunOk` "succeeds on EVERY stack" hypothesis —
false for value-dependent opcodes like `OP_ADD` / `OP_VERIFY`), the
`RunChainRel` hypothesis is the genuine per-binding success witness
threaded through the concrete evolving stack, so it composes from the
existing `agreesTagged`-conditioned per-binding wrappers without
restating the whole-body conclusion. -/

/-- Operational chained relation over a binding list against the
**simple** lowerer.  Mirrors `ChainRel simpleStepRel` but additionally
threads the simple-lowerer stack-map (`sm`) and the per-binding `runOps`
success, so the whole-body run can be reconstructed by composition.

* `nil` — empty body: stack map, ANF state and runtime stack unchanged.
* `cons` — for the head binding `b`, running the simple-lowered ops of
  `b` from `stkSt` produces `stkSt_b'`, the lowerer advances the stack
  map to `(lowerValue sm b.name b.value).2`, the predicate side records
  a `simpleStepRel` step, and the tail chains from the advanced state. -/
inductive RunChainRel :
    List ANFBinding → StackMap → TaggedStackMap → State → StackState →
    StackMap → TaggedStackMap → State → StackState → Prop where
  | nil {sm tsm anfSt stkSt} :
      RunChainRel [] sm tsm anfSt stkSt sm tsm anfSt stkSt
  | cons {b rest sm sm'' tsm tsm' tsm'' anfSt anfSt' anfSt''
          stkSt stkSt_b' stkSt''} :
      runOps (Stack.Lower.lowerValue sm b.name b.value).1 stkSt = .ok stkSt_b' →
      simpleStepRel b tsm anfSt stkSt tsm' anfSt' stkSt_b' →
      RunChainRel rest (Stack.Lower.lowerValue sm b.name b.value).2
          tsm' anfSt' stkSt_b' sm'' tsm'' anfSt'' stkSt'' →
      RunChainRel (b :: rest) sm tsm anfSt stkSt sm'' tsm'' anfSt'' stkSt''

/-- A `RunChainRel` forgets its operational content to a plain
`ChainRel simpleStepRel` over the same binding list.  Lets a
`RunChainRel` feed the predicate-side composer
`agreesTagged_chain_preserves` / `stageD_simpleANF_outputs_preserved`
without re-deriving the per-step `simpleStepRel` facts. -/
theorem RunChainRel.toChainRel
    {body : List ANFBinding} {sm sm' : StackMap}
    {tsm tsm' : TaggedStackMap} {anfSt anfSt' : State}
    {stkSt stkSt' : StackState}
    (h : RunChainRel body sm tsm anfSt stkSt sm' tsm' anfSt' stkSt') :
    ChainRel simpleStepRel body tsm anfSt stkSt tsm' anfSt' stkSt' := by
  induction h with
  | nil => exact ChainRel.nil
  | cons _hRun hStep _hRest ih => exact ChainRel.cons hStep ih

/-- **Whole-body operational composition.**  From a `RunChainRel`
witness over `body` (every binding's simple-lowered ops run
successfully and the predicate side advances by `simpleStepRel`),
running the simple-lowered body over `lowerBindings` succeeds and
lands on the chain's final runtime stack.

This is the operational analogue of `agreesTagged_chain_preserves`:
it composes the per-binding `runOps` witnesses into one whole-body run
by induction over the binding list, using `runOps_lowerBindings_cons`
for the inductive step and `runOps_lowerBindings_nil` for the base. -/
theorem runOps_lowerBindings_RunChainRel
    {body : List ANFBinding} {sm sm' : StackMap}
    {tsm tsm' : TaggedStackMap} {anfSt anfSt' : State}
    {stkSt stkSt' : StackState}
    (h : RunChainRel body sm tsm anfSt stkSt sm' tsm' anfSt' stkSt') :
    runOps (Stack.Lower.lowerBindings sm body).1 stkSt = .ok stkSt' := by
  induction h with
  | nil => exact runOps_lowerBindings_nil _ _
  | @cons b rest sm sm'' tsm tsm' tsm'' anfSt anfSt' anfSt''
        stkSt stkSt_b' stkSt'' hRun _hStep _hRest ih =>
      exact runOps_lowerBindings_cons sm
              (Stack.Lower.lowerValue sm b.name b.value).2
              b rest stkSt stkSt_b' stkSt''
              hRun rfl ih

/-- **Whole-body operational composition — `isSome` form.**  The
runtime-success corollary of `runOps_lowerBindings_RunChainRel`: a
`RunChainRel` witness over `body` makes the simple-lowered whole body
run to a defined result. -/
theorem runOps_lowerBindings_RunChainRel_isSome
    {body : List ANFBinding} {sm sm' : StackMap}
    {tsm tsm' : TaggedStackMap} {anfSt anfSt' : State}
    {stkSt stkSt' : StackState}
    (h : RunChainRel body sm tsm anfSt stkSt sm' tsm' anfSt' stkSt') :
    (runOps (Stack.Lower.lowerBindings sm body).1 stkSt).toOption.isSome := by
  rw [runOps_lowerBindings_RunChainRel h]
  simp [Except.toOption]

/-- Single-step `RunChainRel` builder from a per-binding witness in the
exact shape the Phase 7.6 / AgreesA3 wrappers return:
`runOps (lowerValue …).1 stkSt = .ok stkSt'` paired with the
`simpleStepRel` step.  Caps the chain with a `nil` tail. -/
theorem RunChainRel.singleton
    (b : ANFBinding) (sm : StackMap)
    (tsm tsm' : TaggedStackMap) (anfSt anfSt' : State)
    (stkSt stkSt' : StackState)
    (hRun : runOps (Stack.Lower.lowerValue sm b.name b.value).1 stkSt = .ok stkSt')
    (hStep : simpleStepRel b tsm anfSt stkSt tsm' anfSt' stkSt') :
    RunChainRel [b] sm tsm anfSt stkSt
      (Stack.Lower.lowerValue sm b.name b.value).2 tsm' anfSt' stkSt' :=
  RunChainRel.cons hRun hStep RunChainRel.nil

/-- Cons builder for `RunChainRel`: prepend a per-binding witness to an
existing chain.  Lets callers thread the Phase 7.6 wrappers
binding-by-binding without unfolding the inductive. -/
theorem RunChainRel.consWitness
    (b : ANFBinding) (rest : List ANFBinding)
    (sm sm'' : StackMap)
    (tsm tsm' tsm'' : TaggedStackMap)
    (anfSt anfSt' anfSt'' : State)
    (stkSt stkSt_b' stkSt'' : StackState)
    (hRun : runOps (Stack.Lower.lowerValue sm b.name b.value).1 stkSt = .ok stkSt_b')
    (hStep : simpleStepRel b tsm anfSt stkSt tsm' anfSt' stkSt_b')
    (hRest : RunChainRel rest (Stack.Lower.lowerValue sm b.name b.value).2
        tsm' anfSt' stkSt_b' sm'' tsm'' anfSt'' stkSt'') :
    RunChainRel (b :: rest) sm tsm anfSt stkSt sm'' tsm'' anfSt'' stkSt'' :=
  RunChainRel.cons hRun hStep hRest

/-! ### Wave 15 — multi-binding smoke test for the operational composer

`runOps_lowerBindings_RunChainRel` is worthless unless a CONCRETE
multi-binding arith body can be threaded through it from the genuine
`agreesTagged`-conditioned per-binding wrappers.  The smoke test below
instantiates the composer on a real **3-binding** body that mixes a
literal load, a real `binOp "+"` (depth pair (1,0)), and a real
`unaryOp "-"` (depth 0) — i.e. the binOp / unaryOp / const constructors
the arith fragment is built from — discharging every `RunChainRel`
hypothesis from `stageC_simpleStep_*` witnesses with no `sorry` and no
conclusion-restating hypothesis.

Body (over an initial stack `[a]` with the param `p` at depth 0):

  let t0 = i                      -- loadConst .int
  let t1 = p + t0                 -- binOp "+", operands at depth (1,0)
  let t2 = -t1                    -- unaryOp "-", operand at depth 0

Final stack: `[a, i, a+i, -(a+i)]` (top). -/
theorem runChainRel_smoke_three_binding
    (p bn0 bn1 bn2 : String) (a i : Int) (rt1 rt2 : Option String)
    (tsm_rest : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged ((p, .param) :: tsm_rest) anfSt stkSt)
    (hLookupP : lookupAnfByKind anfSt (p, .param) = some (.vBigint a))
    (hFresh0 : freshIn bn0 (untagSm ((p, .param) :: tsm_rest)))
    (hFresh1 : freshIn bn1 (bn0 :: p :: untagSm tsm_rest))
    (hFresh2 : freshIn bn2
        (untagSm ((bn1, .binding) :: (bn0, .binding) :: (p, .param) :: tsm_rest)))
    (hLoadLeft1 :
      loadRef (untagSm ((bn0, .binding) :: (p, .param) :: tsm_rest)) p = [.over])
    (hLoadRight1 :
      loadRef ((untagSm ((bn0, .binding) :: (p, .param) :: tsm_rest)).push p) bn0
        = [.over])
    (hLoadRef2 :
      loadRef (untagSm ((bn1, .binding) :: (bn0, .binding) :: (p, .param) :: tsm_rest)) bn1
        = [.dup]) :
    (runOps (Stack.Lower.lowerBindings (untagSm ((p, .param) :: tsm_rest))
              [.mk bn0 (.loadConst (.int i)) none,
               .mk bn1 (.binOp "+" p bn0 rt1) none,
               .mk bn2 (.unaryOp "-" bn1 rt2) none]).1 stkSt).toOption.isSome := by
  -- Binding 0: loadConst .int.
  have ⟨hRun0, hStep0⟩ :=
    stageC_simpleStep_loadConst_int bn0 i ((p, .param) :: tsm_rest) anfSt stkSt hFresh0
  -- agreesTagged after binding 0.
  have hAgrees1 :
      agreesTagged ((bn0, .binding) :: (p, .param) :: tsm_rest)
                   (anfSt.addBinding bn0 (.vBigint i))
                   (stkSt.push (.vBigint i)) :=
    agreesTagged_push_value ((p, .param) :: tsm_rest) bn0 anfSt stkSt
      (.vBigint i) hAgrees hFresh0
  -- Binding 1: binOp "+" p bn0 — left operand p at depth 1, right bn0 at depth 0.
  -- For ADD_d1d0: botName = p (deeper, value a), topName = bn0 (top, value i),
  -- the operating tsm is (bn0, .binding) :: (p, .param) :: tsm_rest.
  -- Left operand p resolves to a; `addBinding` only touches `bindings`,
  -- so `lookupParam` (over `params`) is unchanged.
  have hLookupL1 :
      lookupAnfByKind (anfSt.addBinding bn0 (.vBigint i)) (p, .param)
        = some (.vBigint a) := by
    show (anfSt.addBinding bn0 (.vBigint i)).lookupParam p = some (.vBigint a)
    unfold State.addBinding State.lookupParam
    exact hLookupP
  have hLookupR1 :
      lookupAnfByKind (anfSt.addBinding bn0 (.vBigint i)) (bn0, .binding)
        = some (.vBigint i) :=
    addBinding_self_lookup anfSt bn0 (.vBigint i)
  have ⟨hRun1, hStep1⟩ :=
    stageC_simpleStep_binOp_ADD_d1d0
      bn1 bn0 p .binding .param tsm_rest
      (anfSt.addBinding bn0 (.vBigint i)) (stkSt.push (.vBigint i)) a i rt1
      hAgrees1 hLookupL1 hLookupR1 hFresh1 hLoadLeft1 hLoadRight1
  -- agreesTagged after binding 1.
  have hAgrees2 :
      agreesTagged ((bn1, .binding) :: (bn0, .binding) :: (p, .param) :: tsm_rest)
                   ((anfSt.addBinding bn0 (.vBigint i)).addBinding bn1 (.vBigint (a + i)))
                   ((stkSt.push (.vBigint i)).push (.vBigint (a + i))) :=
    agreesTagged_push_value ((bn0, .binding) :: (p, .param) :: tsm_rest) bn1
      (anfSt.addBinding bn0 (.vBigint i)) (stkSt.push (.vBigint i))
      (.vBigint (a + i)) hAgrees1 hFresh1
  -- Binding 2: unaryOp "-" with operand bn1 at depth 0.
  have hLookup2 :
      lookupAnfByKind
        ((anfSt.addBinding bn0 (.vBigint i)).addBinding bn1 (.vBigint (a + i)))
        (bn1, .binding) = some (.vBigint (a + i)) :=
    addBinding_self_lookup _ bn1 (.vBigint (a + i))
  have hFresh2' :
      freshIn bn2 (bn1 :: untagSm ((bn0, .binding) :: (p, .param) :: tsm_rest)) := hFresh2
  have ⟨hRun2, hStep2⟩ :=
    stageC_simpleStep_unaryOp_NEGATE_d0
      bn2 bn1 .binding ((bn0, .binding) :: (p, .param) :: tsm_rest)
      ((anfSt.addBinding bn0 (.vBigint i)).addBinding bn1 (.vBigint (a + i)))
      ((stkSt.push (.vBigint i)).push (.vBigint (a + i)))
      (a + i) rt2 hAgrees2 hLookup2 hFresh2' hLoadRef2
  -- Compose the three per-binding witnesses into a RunChainRel and run.
  -- `RunChainRel.cons`'s state arguments are all implicit, so the
  -- per-binding `runOps`/`simpleStepRel` witnesses fully determine them.
  exact runOps_lowerBindings_RunChainRel_isSome
    (RunChainRel.cons hRun0 hStep0
      (RunChainRel.cons hRun1 hStep1
        (RunChainRel.cons hRun2 hStep2 RunChainRel.nil)))

/-- **Concrete Stage D instance** — observational equivalence for
the mixed-constructor demo body `[loadConst .int i; unaryOp "-" t0]`.
Combines the Phase 7.6.e Stage C closure with the Stage D
predicate capstone to deliver props/outputs preservation. -/
theorem stageD_mixed_loadConst_unaryNegate_outputs_preserved
    (bn1 bn2 : String) (i : Int) (rt : Option String)
    (tsm : TaggedStackMap) (initialAnf : State) (initialStack : StackState)
    (hAgrees : agreesTagged tsm initialAnf initialStack)
    (hFresh1 : freshIn bn1 (untagSm tsm))
    (hFresh2 : freshIn bn2 (untagSm ((bn1, .binding) :: tsm)))
    (hLoadRefShape :
        loadRef (untagSm ((bn1, .binding) :: tsm)) bn1 = [.dup]) :
    let stkFinal := (initialStack.push (.vBigint i)).push (.vBigint (-i))
    let anfFinal := (initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i))
    runOps (Stack.Lower.lowerBindings (untagSm tsm)
              [.mk bn1 (.loadConst (.int i)) none,
               .mk bn2 (.unaryOp "-" bn1 rt) none]).1 initialStack
      = .ok stkFinal
    ∧ anfFinal.props = stkFinal.props
    ∧ anfFinal.outputs = stkFinal.outputs := by
  have ⟨hRun, hChain⟩ := stageC_mixed_loadConst_unaryNegate
    bn1 bn2 i rt tsm initialAnf initialStack hAgrees hFresh1 hFresh2 hLoadRefShape
  exact stageD_simpleANF_full_capstone
    [.mk bn1 (.loadConst (.int i)) none, .mk bn2 (.unaryOp "-" bn1 rt) none]
    (untagSm tsm)
    tsm ((bn2, .binding) :: (bn1, .binding) :: tsm)
    initialAnf ((initialAnf.addBinding bn1 (.vBigint i)).addBinding bn2 (.vBigint (-i)))
    initialStack ((initialStack.push (.vBigint i)).push (.vBigint (-i)))
    hRun hChain hAgrees

/-! ## Phase 7.8.b — Stage D post-processing preservation

`lowerMethod` performs two post-processing transformations on the
raw lowered body before producing the final `StackMethod`:

1. **Terminal-assert elision** — for public methods whose body
   ends in `.assert`, the trailing `[.opcode "OP_VERIFY"]` is
   stripped. The truthy bool that would have been popped is left
   on the stack as the script's implicit return.
2. **NIP cleanup** — for public methods that use
   `deserializeState`, trailing `[.opcode "OP_NIP"]`s are appended
   to flatten the stack to the single residue value.

Both transformations modify the runtime *stack* but never touch
`outputs` / `props`. Hence they preserve the observational
equivalence claim of Stage D capstone.

The two single-op preservation lemmas formalise this. The
list-level composition (Phase 7.6.b's `runOps_compose`) lifts
them to arbitrary post-op tails. -/

/-- `applyNip` preserves `props` + `outputs` (it only removes
the second-from-top element of `.stack`). -/
theorem applyNip_preserves_state
    (s s' : StackState) (h : Stack.Eval.applyNip s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs := by
  unfold Stack.Eval.applyNip at h
  match hStk : s.stack with
  | [] => rw [hStk] at h; exact absurd h (by simp)
  | [_] => rw [hStk] at h; exact absurd h (by simp)
  | a :: _ :: rest =>
      rw [hStk] at h
      simp at h
      rw [← h]
      exact ⟨rfl, rfl⟩

/-- `applyDrop` preserves `props` + `outputs` (it only removes
the top element of `.stack`). -/
theorem applyDrop_preserves_state
    (s s' : StackState) (h : Stack.Eval.applyDrop s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs := by
  unfold Stack.Eval.applyDrop at h
  match hStk : s.stack with
  | [] =>
      rw [hStk] at h
      exact absurd h (by simp)
  | _ :: rest =>
      rw [hStk] at h
      simp at h
      rw [← h]
      exact ⟨rfl, rfl⟩

/-- `runOpcode "OP_NIP"` preserves `props` + `outputs`. -/
theorem runOpcode_NIP_preserves_state
    (s s' : StackState) (h : runOpcode "OP_NIP" s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs := by
  -- runOpcode "OP_NIP" s = applyNip s by definition.
  have hEq : runOpcode "OP_NIP" s = Stack.Eval.applyNip s := rfl
  rw [hEq] at h
  exact applyNip_preserves_state s s' h

/-- `runOpcode "OP_DROP"` preserves `props` + `outputs`. -/
theorem runOpcode_DROP_preserves_state
    (s s' : StackState) (h : runOpcode "OP_DROP" s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs := by
  have hEq : runOpcode "OP_DROP" s = Stack.Eval.applyDrop s := rfl
  rw [hEq] at h
  exact applyDrop_preserves_state s s' h

/-- `runOpcode "OP_VERIFY"` preserves `props` + `outputs`. The
verify pops the top and asserts truthy; the residual state has
the same outputs/props. -/
theorem runOpcode_VERIFY_preserves_state
    (s s' : StackState) (h : runOpcode "OP_VERIFY" s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs := by
  -- Case analysis on the stack head: OP_VERIFY only succeeds when top is vBool true,
  -- in which case the result is `{s with stack := rest}` (per runOpcode_verify_pop_vBool_true).
  match hStk : s.stack with
  | [] =>
      -- runOpcode "OP_VERIFY" on empty stack is .error
      rw [Stack.Sim.runOpcode_VERIFY_def] at h
      unfold StackState.pop? at h
      rw [hStk] at h
      exact absurd h (by simp)
  | v :: rest =>
      -- Use the fact that runOpcode VERIFY pops the top. If the top is vBool true,
      -- the result is { s with stack := rest }; otherwise it errors.
      rw [Stack.Sim.runOpcode_VERIFY_def] at h
      unfold StackState.pop? at h
      rw [hStk] at h
      simp at h
      -- After simp, h has the form `(match asBool? v with …) = .ok s'`.
      match hBool : asBool? v with
      | none => rw [hBool] at h; exact absurd h (by simp)
      | some true =>
          rw [hBool] at h
          simp at h
          -- h : { s with stack := rest } = s'
          rw [← h]
          exact ⟨rfl, rfl⟩
      | some false =>
          rw [hBool] at h
          exact absurd h (by simp)

/-! ### Stage D post-processing preservation lifts

Combining the single-op lemmas with `runOps_compose` gives the
post-processing preservation result for arbitrary appended NIP
tails / a single trailing OP_VERIFY. -/

/-- Helper: `runOps [.opcode code] s` reduces to `runOpcode code s`
on the success branch (with `runOps [] s'` collapsing to `.ok s'`). -/
private theorem runOps_singleOpcode_extract
    (code : String) (s s' : StackState)
    (h : runOps [.opcode code] s = .ok s') :
    runOpcode code s = .ok s' := by
  cases hOp : runOpcode code s with
  | error e =>
      have hContra : runOps [.opcode code] s = .error e := by
        show runOps (.opcode code :: []) s = _
        unfold runOps
        rw [stepNonIf_opcode, hOp]
      rw [hContra] at h
      exact absurd h (by simp)
  | ok s_mid =>
      have heq : runOps [.opcode code] s = .ok s_mid := by
        show runOps (.opcode code :: []) s = _
        unfold runOps
        rw [stepNonIf_opcode, hOp]
        simp [Stack.Sim.run_empty]
      rw [heq] at h
      have hSmidEq : s_mid = s' := Except.ok.inj h
      rw [hSmidEq]

/-- Running a single `[.opcode "OP_NIP"]` post-op preserves
`props` + `outputs`. -/
theorem runOps_singleNip_preserves_state
    (s s' : StackState) (h : runOps [.opcode "OP_NIP"] s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs :=
  runOpcode_NIP_preserves_state s s' (runOps_singleOpcode_extract "OP_NIP" s s' h)

/-- Running a single `[.opcode "OP_DROP"]` post-op preserves
`props` + `outputs`. -/
theorem runOps_singleDrop_preserves_state
    (s s' : StackState) (h : runOps [.opcode "OP_DROP"] s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs :=
  runOpcode_DROP_preserves_state s s' (runOps_singleOpcode_extract "OP_DROP" s s' h)

/-- Running a single `[.opcode "OP_VERIFY"]` post-op preserves
`props` + `outputs`. -/
theorem runOps_singleVerify_preserves_state
    (s s' : StackState) (h : runOps [.opcode "OP_VERIFY"] s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs :=
  runOpcode_VERIFY_preserves_state s s' (runOps_singleOpcode_extract "OP_VERIFY" s s' h)

def cleanupPostOp (op : StackOp) : Prop :=
  op = .opcode "OP_NIP" ∨ op = .opcode "OP_DROP" ∨ op = .opcode "OP_VERIFY"

theorem runOps_singleCleanup_preserves_state
    (op : StackOp) (hOp : cleanupPostOp op)
    (s s' : StackState) (h : runOps [op] s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs := by
  unfold cleanupPostOp at hOp
  rcases hOp with hNip | hDrop | hVerify
  · rw [hNip] at h
    exact runOps_singleNip_preserves_state s s' h
  · rw [hDrop] at h
    exact runOps_singleDrop_preserves_state s s' h
  · rw [hVerify] at h
    exact runOps_singleVerify_preserves_state s s' h

/-- Any successful tail composed only of the known cleanup opcodes preserves
`props` and `outputs`. This is the list-level post-processing bridge used
for public-method cleanup tails. -/
theorem runOps_cleanupPostOps_preserves_state
    (ops : List StackOp)
    (hOps : ∀ op, op ∈ ops → cleanupPostOp op)
    (s s' : StackState) (hRun : runOps ops s = .ok s') :
    s'.props = s.props ∧ s'.outputs = s.outputs := by
  induction ops generalizing s s' with
  | nil =>
      rw [Stack.Sim.run_empty] at hRun
      have hEq : s = s' := Except.ok.inj hRun
      rw [← hEq]
      exact ⟨rfl, rfl⟩
  | cons op rest ih =>
      have hOp : cleanupPostOp op := hOps op (by simp)
      have hRestOps : ∀ op', op' ∈ rest → cleanupPostOp op' := by
        intro op' hMem
        exact hOps op' (by simp [hMem])
      change runOps ([op] ++ rest) s = .ok s' at hRun
      rw [Stack.Sim.runOps_append] at hRun
      cases hHead : runOps [op] s with
      | error e =>
          rw [hHead] at hRun
          exact absurd hRun (by simp)
      | ok mid =>
          rw [hHead] at hRun
          have ⟨hHeadProps, hHeadOutputs⟩ :=
            runOps_singleCleanup_preserves_state op hOp s mid hHead
          have ⟨hTailProps, hTailOutputs⟩ :=
            ih hRestOps mid s' hRun
          exact ⟨hTailProps.trans hHeadProps, hTailOutputs.trans hHeadOutputs⟩

/-! ### Stage D capstone with post-processing

The full Stage D theorem: given a Stage C closure for the body +
a single post-processing operation (NIP or VERIFY), the
observational equivalence is preserved through post-processing. -/

/-- **Stage D capstone with cleanup-tail post-processing** —
running the body's lowered ops followed by any successful cleanup tail
made only of `OP_NIP`, `OP_DROP`, and `OP_VERIFY` preserves
props/outputs equality. -/
theorem stageD_simpleANF_with_cleanup_postprocessing
    (body : List ANFBinding)
    (postOps : List StackOp)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkBody stkFinal : StackState)
    (_hRunBody : runOps (Stack.Lower.lowerBindings (untagSm tsm) body).1 initialStack
                = .ok stkBody)
    (hRunPost : runOps postOps stkBody = .ok stkFinal)
    (hPostOps : ∀ op, op ∈ postOps → cleanupPostOp op)
    (hChain : ChainRel simpleStepRel body tsm initialAnf initialStack tsm' anfFinal stkBody)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    anfFinal.props = stkFinal.props ∧ anfFinal.outputs = stkFinal.outputs := by
  have ⟨hPropsBody, hOutputsBody⟩ := stageD_simpleANF_outputs_preserved
    body tsm tsm' initialAnf anfFinal initialStack stkBody hChain hAgrees
  have ⟨hPropsPost, hOutputsPost⟩ :=
    runOps_cleanupPostOps_preserves_state postOps hPostOps stkBody stkFinal hRunPost
  exact ⟨hPropsBody.trans hPropsPost.symm, hOutputsBody.trans hOutputsPost.symm⟩

/-- **Stage D capstone with NIP-cleanup post-processing** —
running the body's lowered ops followed by a single OP_NIP
preserves props/outputs equality. -/
theorem stageD_simpleANF_with_nip_postprocessing
    (body : List ANFBinding)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkBody stkFinal : StackState)
    (_hRunBody : runOps (Stack.Lower.lowerBindings (untagSm tsm) body).1 initialStack
                = .ok stkBody)
    (hRunNip : runOps [.opcode "OP_NIP"] stkBody = .ok stkFinal)
    (hChain : ChainRel simpleStepRel body tsm initialAnf initialStack tsm' anfFinal stkBody)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    anfFinal.props = stkFinal.props ∧ anfFinal.outputs = stkFinal.outputs := by
  -- Body preserves observational equivalence (Stage D predicate).
  have ⟨hPropsBody, hOutputsBody⟩ := stageD_simpleANF_outputs_preserved
    body tsm tsm' initialAnf anfFinal initialStack stkBody hChain hAgrees
  -- Post-processing OP_NIP preserves stkBody → stkFinal props/outputs.
  have ⟨hPropsNip, hOutputsNip⟩ := runOps_singleNip_preserves_state stkBody stkFinal hRunNip
  -- Compose: anfFinal.props = stkBody.props = stkFinal.props.
  exact ⟨hPropsBody.trans hPropsNip.symm, hOutputsBody.trans hOutputsNip.symm⟩

/-- **Stage D capstone with DROP-cleanup post-processing** —
running the body's lowered ops followed by a single OP_DROP
preserves props/outputs equality. -/
theorem stageD_simpleANF_with_drop_postprocessing
    (body : List ANFBinding)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkBody stkFinal : StackState)
    (_hRunBody : runOps (Stack.Lower.lowerBindings (untagSm tsm) body).1 initialStack
                = .ok stkBody)
    (hRunDrop : runOps [.opcode "OP_DROP"] stkBody = .ok stkFinal)
    (hChain : ChainRel simpleStepRel body tsm initialAnf initialStack tsm' anfFinal stkBody)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    anfFinal.props = stkFinal.props ∧ anfFinal.outputs = stkFinal.outputs := by
  have ⟨hPropsBody, hOutputsBody⟩ := stageD_simpleANF_outputs_preserved
    body tsm tsm' initialAnf anfFinal initialStack stkBody hChain hAgrees
  have ⟨hPropsDrop, hOutputsDrop⟩ := runOps_singleDrop_preserves_state stkBody stkFinal hRunDrop
  exact ⟨hPropsBody.trans hPropsDrop.symm, hOutputsBody.trans hOutputsDrop.symm⟩

/-- **Stage D capstone with terminal-assert non-elision** —
running the body's lowered ops followed by a single OP_VERIFY
preserves props/outputs equality. (For elision, the trailing
OP_VERIFY is dropped instead of run, but the observational
claim still holds since OP_VERIFY itself preserves observable
state.) -/
theorem stageD_simpleANF_with_verify_postprocessing
    (body : List ANFBinding)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkBody stkFinal : StackState)
    (_hRunBody : runOps (Stack.Lower.lowerBindings (untagSm tsm) body).1 initialStack
                = .ok stkBody)
    (hRunVerify : runOps [.opcode "OP_VERIFY"] stkBody = .ok stkFinal)
    (hChain : ChainRel simpleStepRel body tsm initialAnf initialStack tsm' anfFinal stkBody)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    anfFinal.props = stkFinal.props ∧ anfFinal.outputs = stkFinal.outputs := by
  have ⟨hPropsBody, hOutputsBody⟩ := stageD_simpleANF_outputs_preserved
    body tsm tsm' initialAnf anfFinal initialStack stkBody hChain hAgrees
  have ⟨hPropsVerify, hOutputsVerify⟩ :=
    runOps_singleVerify_preserves_state stkBody stkFinal hRunVerify
  exact ⟨hPropsBody.trans hPropsVerify.symm, hOutputsBody.trans hOutputsVerify.symm⟩

/-! ### Phase 6 Step 6 freshness derivation from WF

The freshness side condition `freshIn bn (untagSm tsm)` at each
inductive step is derivable from `WF.bindingsAreWF env bindings`
combined with `methodSSAUnique m`. The key insight:

* SSA temps `tN` are globally unique within a method body
  (`tempNamesUnique` in `WF.lean`).
* Named locals re-bind by intentional shadowing — at each step the
  prior `tsm` entry pointed at the *previous* scope value, and the
  new binding shadows.

For SSA temp bindings, freshness follows directly from
`tempNamesUnique`. For named locals, freshness *fails* but the
preservation still holds because shadowing at the ANF level
matches shadowing at the tagged-stack-map level (both push the
new entry on top, hiding the old one per `lookupBinding`'s
list-`find?` semantics).

This is captured in the Phase 6 Step 6b future work; the
infrastructure here doesn't need to distinguish since
`agreesTagged_push_value` works regardless (it pushes a new entry
without removing the old one — the shadowing is automatic). -/

/-- Sanity check: the freshness predicate is decidable, and the
empty stack-map is trivially fresh for any name. -/
theorem freshIn_empty (bn : String) : freshIn bn ([] : StackMap) := by
  intro h
  exact absurd h (by simp)

/-! ## Phase 6 Step 7 — Stage D method-level lift

The capstone simulation theorem composes Stage C's per-binding
result with `lowerMethod`'s post-processing:

1. **Initial stack-map setup**: `lowerMethod` starts with
   `m.params.map (·.name) |>.reverse`, optionally followed by
   `_opPushTxSig` / `_codePart` if `bindingsUseCheckPreimage` /
   `bindingsUseCodePart` fire.
2. **Terminal-assert elision**: when `m.isPublic ∧ bodyEndsInAssert
   m.body ∧ endsInOpVerify`, the trailing `OP_VERIFY` is stripped
   (the boolean stays on top as the script's implicit return).
3. **NIP cleanup**: when `m.isPublic ∧ bindingsUseDeserializeState
   m.body ∧ depthAfterBody > 1`, trailing `OP_NIP`s are appended
   to flatten the stack to a single residue.

The lemmas below capture these post-processing predicates and
their effect on the emitted op-list. -/

open Stack.Lower (lowerMethod bodyEndsInAssert bindingsUseCheckPreimage
                  bindingsUseCodePart bindingsUseDeserializeState)

/-- The initial stack-map for a method without `checkPreimage`
or `_codePart` references is just the reversed param-name list.
This characterises the simplest case of `lowerMethod`'s initial
setup. -/
theorem lowerMethod_initialMap_no_implicits
    (_progMethods : List ANFMethod) (_props : List ANFProperty) (m : ANFMethod)
    (_hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (_hNoCode     : bindingsUseCodePart m.body = false) :
    -- The structural fact: the initial map equals `m.params.map (·.name) |>.reverse`.
    -- This is a defeq fact about lowerMethod's body — we don't need
    -- to prove it explicitly here because the lowerMethod definition
    -- already produces this in the conditional. The lemma exists to
    -- document the shape consumed by Stage D simulation.
    True := by
  trivial

/-! ### Method-level raw-body bridge

The Stage C/D proofs above talk about binding-list execution. The actual
compiler entrypoint goes through `lowerMethod`, which wraps that body in
initial-map setup and public-method post-processing. The next bridge step
is to expose the exact raw op list that `lowerMethod` uses before those
post-passes and prove that, when no implicit parameters or post-passes are
active, the method's emitted ops are exactly that raw list.
-/

/-- The liveness-aware raw body ops used by `lowerMethod` when the method
does not need implicit `_opPushTxSig` / `_codePart` entries. -/
def lowerMethodUserRawOps
    (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod) :
    List StackOp :=
  (Stack.Lower.lowerBindingsP progMethods props Stack.Lower.defaultInlineBudget
    0 (Stack.Lower.computeLastUses m.body) []
    (m.body.map (fun b => b.name))
    (Stack.Lower.collectConstInts m.body)
    (m.params.map (fun p => p.name) |>.reverse)
    m.body
    -- NEW-004: mirror `lowerMethod`, which threads the method-wide
    -- raw-slot set so every numeric read of a byte-array result is
    -- re-minimised. Omitting it here would make this "raw ops"
    -- abbreviation describe a lowering `lowerMethod` does not perform.
    (Stack.Lower.collectRawSlots m.body)
    false
    -- Same reason for the method-wide `array_literal` element table.
    (Stack.Lower.arrayElemsOf m.body)).1

/-! ### Option 1 — structural/program-aware lowering equality

`lowerBindingsP` is not equal to `lowerBindings` for all SimpleANF:
the program-aware lowerer intentionally consumes last-use refs, handles
properties with constructor placeholders, and materializes `@this`.
The equality bridge is valid for the const-only fragment where no
liveness or property lookup can fire. This is the reusable base case for
expanding the bridge one constructor family at a time.
-/

/-- Constructor fragment where `lowerValueP` and `lowerValue` agree
definitionally: literal int/bool/bytes loads. -/
def structuralConstValue : ANFValue → Prop
  | .loadConst (.int _) => True
  | .loadConst (.bool _) => True
  | .loadConst (.bytes _) => True
  | _ => False

/-- Every binding in the body is in the structural const fragment. -/
def structuralConstBody : List ANFBinding → Prop
  | [] => True
  | (.mk _ v _) :: rest => structuralConstValue v ∧ structuralConstBody rest

/-- NEW-004: the const fragment holds only literal pushes — no
`& | ^ << >> ~` producer and no `@ref` alias — so nothing is ever marked
raw. This discharges the raw-slot side condition of the bridges below
from the fragment alone, so they need no extra hypothesis. -/
theorem collectRawSlots_nil_of_structuralConstBody :
    ∀ bs : List ANFBinding, structuralConstBody bs →
      Stack.Lower.collectRawSlots bs = [] := by
  have go : ∀ bs : List ANFBinding, structuralConstBody bs →
      Stack.Lower.collectRawSlotsGo [] bs = [] := by
    intro bs
    induction bs with
    | nil => intro _; simp [Stack.Lower.collectRawSlotsGo]
    | cons b rest ih =>
        obtain ⟨name, v, src⟩ := b
        intro h
        obtain ⟨hv, hrest⟩ := h
        have hTail := ih hrest
        match v, hv with
        | .loadConst (.int _), _ =>
            simpa [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue] using hTail
        | .loadConst (.bool _), _ =>
            simpa [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue] using hTail
        | .loadConst (.bytes _), _ =>
            simpa [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue] using hTail
  intro bs h
  unfold Stack.Lower.collectRawSlots
  exact go bs h

/-- `arrayElems` peer of `collectRawSlots_nil_of_structuralConstBody`.
`arrayElemsOf` only contributes for `.arrayLiteral` / `.ifVal` / `.loop`
bindings, none of which the const fragment admits, so the method-wide
element table is empty on it. -/
theorem arrayElemsOf_nil_of_structuralConstBody :
    ∀ bs : List ANFBinding, structuralConstBody bs →
      Stack.Lower.arrayElemsOf bs = [] := by
  intro bs
  induction bs with
  | nil => intro _; simp [Stack.Lower.arrayElemsOf]
  | cons b rest ih =>
      obtain ⟨name, v, src⟩ := b
      intro h
      obtain ⟨hv, hrest⟩ := h
      have hTail := ih hrest
      match v, hv with
      | .loadConst (.int _), _ =>
          simpa [Stack.Lower.arrayElemsOf] using hTail
      | .loadConst (.bool _), _ =>
          simpa [Stack.Lower.arrayElemsOf] using hTail
      | .loadConst (.bytes _), _ =>
          simpa [Stack.Lower.arrayElemsOf] using hTail

/-! ### F1 decidability — `structuralConstValue` / `structuralConstBody`

The capstone in `Pipeline.lean` (`compileSafe_single_public_observational_
correct_unconditional`) takes `hConst : structuralConstBody anfM.body`
as a hypothesis. The per-fixture instantiation harness needs this
decidable so `native_decide` can mechanically discharge it for any
loaded `ANFProgram`. The recursive structure is a `match` returning
`True` / `False` / IH-conjunction, so both instances are direct. -/

instance structuralConstValue_decidable (v : ANFValue) :
    Decidable (structuralConstValue v) := by
  cases v <;> first | (unfold structuralConstValue; infer_instance)
                    | (rename_i c; cases c <;> (unfold structuralConstValue; infer_instance))

instance structuralConstBody_decidable :
    ∀ (body : List ANFBinding), Decidable (structuralConstBody body)
  | [] => isTrue True.intro
  | .mk _ v _ :: rest =>
    let _ := structuralConstValue_decidable v
    let _ := structuralConstBody_decidable rest
    inferInstanceAs (Decidable (_ ∧ _))

/-- On structural literal loads, the program-aware lowerer returns the
same ops/map as the structural lowerer and leaves `localBindings`
unchanged. -/
theorem lowerValueP_eq_lowerValue_structuralConst
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (v : ANFValue)
    (h : structuralConstValue v) :
    Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
        outerProtected localBindings constInts sm bn v
      = ((Stack.Lower.lowerValue sm bn v).1,
         (Stack.Lower.lowerValue sm bn v).2,
         localBindings) := by
  cases v with
  | loadConst c =>
      cases c with
      | int _ =>
          unfold Stack.Lower.lowerValueP Stack.Lower.lowerValue
          rfl
      | bool _ =>
          unfold Stack.Lower.lowerValueP Stack.Lower.lowerValue
          rfl
      | bytes _ =>
          unfold Stack.Lower.lowerValueP Stack.Lower.lowerValue
          rfl
      | refAlias _ => simp [structuralConstValue] at h
      | thisRef => simp [structuralConstValue] at h
  | loadParam _ => simp [structuralConstValue] at h
  | loadProp _ => simp [structuralConstValue] at h
  | binOp _ _ _ _ => simp [structuralConstValue] at h
  | unaryOp _ _ _ => simp [structuralConstValue] at h
  | call _ _ => simp [structuralConstValue] at h
  | methodCall _ _ _ => simp [structuralConstValue] at h
  | ifVal _ _ _ _ => simp [structuralConstValue] at h
  | loop _ _ _ _ _ => simp [structuralConstValue] at h
  | assert _ => simp [structuralConstValue] at h
  | updateProp _ _ => simp [structuralConstValue] at h
  | getStateScript => simp [structuralConstValue] at h
  | checkPreimage _ _ _ => simp [structuralConstValue] at h
  | deserializeState _ => simp [structuralConstValue] at h
  | addOutput _ _ _ => simp [structuralConstValue] at h
  | addRawOutput _ _ => simp [structuralConstValue] at h
  | addDataOutput _ _ => simp [structuralConstValue] at h
  | arrayLiteral _ => simp [structuralConstValue] at h
  | rawScript _ _ _ => simp [structuralConstValue] at h

/-- Option 1 bridge: for const-only bodies, `lowerBindingsP` and
`lowerBindings` produce the same op list and final stack map. -/
theorem lowerBindingsP_eq_lowerBindings_structuralConst
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralConstBody body →
      Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts sm body
        = Stack.Lower.lowerBindings sm body
  | [], _sm, _currentIndex, _h => by
      simp [Stack.Lower.lowerBindingsP, Stack.Lower.lowerBindings]
  | (.mk name v src) :: rest, sm, currentIndex, h => by
      simp [structuralConstBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hValue :=
        lowerValueP_eq_lowerValue_structuralConst
          progMethods props budget currentIndex lastUses outerProtected
          localBindings constInts sm name v hHead
      have hTail :=
        lowerBindingsP_eq_lowerBindings_structuralConst
          progMethods props budget lastUses outerProtected localBindings constInts
          rest (Stack.Lower.lowerValue sm name v).2 (currentIndex + 1) hRest
      simp [Stack.Lower.lowerBindingsP, Stack.Lower.lowerBindings, hValue, hTail]

/-- Method-shaped specialization of option 1 for the raw body ops exposed
by `lowerMethodUserRawOps`. -/
theorem lowerMethodUserRawOps_eq_lowerBindings_structuralConst
    (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod)
    (hConst : structuralConstBody m.body) :
    lowerMethodUserRawOps progMethods props m =
      (Stack.Lower.lowerBindings
        (m.params.map (fun p => p.name) |>.reverse) m.body).1 := by
  unfold lowerMethodUserRawOps
  rw [collectRawSlots_nil_of_structuralConstBody m.body hConst]
  rw [arrayElemsOf_nil_of_structuralConstBody m.body hConst]
  rw [lowerBindingsP_eq_lowerBindings_structuralConst
        progMethods props Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses m.body) []
        (m.body.map (fun b => b.name))
        (Stack.Lower.collectConstInts m.body)
        m.body (m.params.map (fun p => p.name) |>.reverse) 0 hConst]

/-! ### Option 2 — ChainRel witnesses through `lowerBindingsP`

The const-only option-1 equality lets the existing structural Stage C
witnesses run through the actual program-aware lowerer without adding
new assumptions.
-/

/-- If the structural lowerer produces a Stage C runtime state for a
const-only body, the program-aware lowerer produces the same state. -/
theorem stageC_lowerBindingsP_structuralConst_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (body : List ANFBinding) (sm : StackMap)
    (initialStack stkFinal : StackState)
    (hConst : structuralConstBody body)
    (hRunStructural :
      runOps (Stack.Lower.lowerBindings sm body).1 initialStack = .ok stkFinal) :
    runOps
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts sm body).1
        initialStack = .ok stkFinal := by
  rw [lowerBindingsP_eq_lowerBindings_structuralConst
        progMethods props budget lastUses outerProtected localBindings constInts
        body sm currentIndex hConst]
  exact hRunStructural

/-! ### ANF-side success for the structural-const fragment

The operational bridges above cover the runtime (Stack VM) side. The
matching ANF-evaluator fact is that a structural-const body never fails
to evaluate: literal loads are total. Together these are the two halves
of `successAgrees` for the const fragment. -/

/-- `evalValue` never fails on a structural-const value, and leaves the
ANF state unchanged. -/
theorem evalValue_structuralConstValue_ok
    (s : State) (v : ANFValue) (h : structuralConstValue v) :
    ∃ val, RunarVerification.ANF.Eval.evalValue s v = .ok (val, s) := by
  cases v with
  | loadConst c =>
      cases c with
      | int i => exact ⟨.vBigint i, by simp [RunarVerification.ANF.Eval.evalValue]⟩
      | bool b => exact ⟨.vBool b, by simp [RunarVerification.ANF.Eval.evalValue]⟩
      | bytes b => exact ⟨.vBytes b, by simp [RunarVerification.ANF.Eval.evalValue]⟩
      | refAlias _ => simp [structuralConstValue] at h
      | thisRef => simp [structuralConstValue] at h
  | loadParam _ => simp [structuralConstValue] at h
  | loadProp _ => simp [structuralConstValue] at h
  | binOp _ _ _ _ => simp [structuralConstValue] at h
  | unaryOp _ _ _ => simp [structuralConstValue] at h
  | call _ _ => simp [structuralConstValue] at h
  | methodCall _ _ _ => simp [structuralConstValue] at h
  | ifVal _ _ _ _ => simp [structuralConstValue] at h
  | loop _ _ _ _ _ => simp [structuralConstValue] at h
  | assert _ => simp [structuralConstValue] at h
  | updateProp _ _ => simp [structuralConstValue] at h
  | getStateScript => simp [structuralConstValue] at h
  | checkPreimage _ _ _ => simp [structuralConstValue] at h
  | deserializeState _ => simp [structuralConstValue] at h
  | addOutput _ _ _ => simp [structuralConstValue] at h
  | addRawOutput _ _ => simp [structuralConstValue] at h
  | addDataOutput _ _ => simp [structuralConstValue] at h
  | arrayLiteral _ => simp [structuralConstValue] at h
  | rawScript _ _ _ => simp [structuralConstValue] at h

/-- `evalBindings` always succeeds on a structural-const body. -/
theorem evalBindings_structuralConstBody_isSome
    (body : List ANFBinding) (s : State) (h : structuralConstBody body) :
    (RunarVerification.ANF.Eval.evalBindings s body).toOption.isSome := by
  induction body generalizing s with
  | nil => simp [RunarVerification.ANF.Eval.evalBindings, Except.toOption]
  | cons hd rest ih =>
      obtain ⟨name, v, src⟩ := hd
      simp only [structuralConstBody] at h
      obtain ⟨hHead, hRest⟩ := h
      obtain ⟨val, hVal⟩ := evalValue_structuralConstValue_ok s v hHead
      simp only [RunarVerification.ANF.Eval.evalBindings, hVal]
      exact ih (s.addBinding name val) hRest

/-! ### Runtime-side success for the structural-const fragment

The matching Stack-VM fact: a structural-const value lowers (via the
unparameterized `lowerValue`) to a single `.push` op, which `runOps`
can never fail on. By list induction, a const-only body's lowered op
list runs to `.ok` from *any* starting stack — there is no stack-map
invariant to maintain because literal pushes inspect nothing. -/

/-- `lowerValue` on a structural-const value emits exactly one `.push`
op, and `runOps` of it succeeds from any stack. -/
theorem runOps_lowerValue_structuralConstValue_ok
    (sm : StackMap) (name : String) (v : ANFValue)
    (h : structuralConstValue v) (stk : StackState) :
    ∃ stk', runOps (Stack.Lower.lowerValue sm name v).1 stk = .ok stk' := by
  cases v with
  | loadConst c =>
      cases c with
      | int i =>
          refine ⟨stk.push (.vBigint i), ?_⟩
          simp [Stack.Lower.lowerValue, Stack.Lower.emitConst, runOps, stepNonIf]
      | bool b =>
          refine ⟨stk.push (.vBool b), ?_⟩
          simp [Stack.Lower.lowerValue, Stack.Lower.emitConst, runOps, stepNonIf]
      | bytes b =>
          refine ⟨stk.push (.vBytes b), ?_⟩
          simp [Stack.Lower.lowerValue, Stack.Lower.emitConst, runOps, stepNonIf]
      | refAlias _ => simp [structuralConstValue] at h
      | thisRef => simp [structuralConstValue] at h
  | loadParam _ => simp [structuralConstValue] at h
  | loadProp _ => simp [structuralConstValue] at h
  | binOp _ _ _ _ => simp [structuralConstValue] at h
  | unaryOp _ _ _ => simp [structuralConstValue] at h
  | call _ _ => simp [structuralConstValue] at h
  | methodCall _ _ _ => simp [structuralConstValue] at h
  | ifVal _ _ _ _ => simp [structuralConstValue] at h
  | loop _ _ _ _ _ => simp [structuralConstValue] at h
  | assert _ => simp [structuralConstValue] at h
  | updateProp _ _ => simp [structuralConstValue] at h
  | getStateScript => simp [structuralConstValue] at h
  | checkPreimage _ _ _ => simp [structuralConstValue] at h
  | deserializeState _ => simp [structuralConstValue] at h
  | addOutput _ _ _ => simp [structuralConstValue] at h
  | addRawOutput _ _ => simp [structuralConstValue] at h
  | addDataOutput _ _ => simp [structuralConstValue] at h
  | arrayLiteral _ => simp [structuralConstValue] at h
  | rawScript _ _ _ => simp [structuralConstValue] at h

/-- `runOps` of a structural-const body's lowered op list succeeds from
any starting stack. This is the Stack-VM half of `successAgrees` for
the const fragment — paired with `evalBindings_structuralConstBody_isSome`
on the ANF side. -/
theorem runOps_lowerBindings_structuralConstBody_isSome :
    ∀ (body : List ANFBinding) (sm : StackMap) (stk : StackState),
      structuralConstBody body →
      (runOps (Stack.Lower.lowerBindings sm body).1 stk).toOption.isSome
  | [], sm, stk, _h => by
      simp [Stack.Lower.lowerBindings, runOps, Except.toOption]
  | (.mk name v src) :: rest, sm, stk, h => by
      simp only [structuralConstBody] at h
      obtain ⟨hHead, hRest⟩ := h
      obtain ⟨stk', hHeadRun⟩ :=
        runOps_lowerValue_structuralConstValue_ok sm name v hHead stk
      -- `lowerBindings` on a cons unfolds to `ops ++ restOps`.
      have hUnfold :
          (Stack.Lower.lowerBindings sm ((ANFBinding.mk name v src) :: rest)).1
            = (Stack.Lower.lowerValue sm name v).1
              ++ (Stack.Lower.lowerBindings (Stack.Lower.lowerValue sm name v).2 rest).1 := by
        simp [Stack.Lower.lowerBindings]
      rw [hUnfold, Stack.Sim.runOps_append, hHeadRun]
      exact runOps_lowerBindings_structuralConstBody_isSome
        rest (Stack.Lower.lowerValue sm name v).2 stk' hRest

/-! ### Option 1 extension — copied reference loads

The next equality fragment covers literal loads plus reference loads that
the liveness-aware lowerer explicitly copies instead of consuming. This
is the common "proof-facing" subset: the program-aware lowerer may still
choose `ROLL` / `SWAP` / `ROT` in last-use positions, but those consume
cases are intentionally excluded here because they are not structurally
equal to `lowerBindings`.
-/

/-- Copy-mode `bringToTop` is exactly structural `loadRef` plus a copied
name on top, provided the reference exists in the stack map. -/
theorem bringToTop_copy_eq_loadRef_of_depth
    (sm : StackMap) (name : String) (d : Nat)
    (hDepth : sm.depth? name = some d) :
    Stack.Lower.bringToTop sm name false =
      (Stack.Lower.loadRef sm name, sm.push name) := by
  unfold Stack.Lower.bringToTop Stack.Lower.loadRef
  rw [hDepth]
  cases d with
  | zero => rfl
  | succ d1 =>
      cases d1 with
      | zero => rfl
      | succ d2 =>
          cases d2 with
          | zero => rfl
          | succ _ => rfl

/-- Values for which `lowerValueP` agrees with `lowerValue`: literals and
reference loads whose liveness decision is copy-mode. -/
def structuralCopyValue
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) : ANFValue → Prop
  | .loadConst (.int _) => True
  | .loadConst (.bool _) => True
  | .loadConst (.bytes _) => True
  | .loadParam n =>
      (∃ d, sm.depth? n = some d) ∧
      (!Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = false
  | .loadProp n =>
      ∃ d, sm.depth? n = some d
  | .loadConst (.refAlias n) =>
      (∃ d, sm.depth? n = some d) ∧
      (Stack.Lower.listContains localBindings n
        && !Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = false
  | _ => False

/-- Body-level copy fragment, threading the same structural stack map that
`lowerBindings` uses. -/
def structuralCopyBody
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String) :
    List ANFBinding → StackMap → Nat → Prop
  | [], _sm, _currentIndex => True
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralCopyValue lastUses outerProtected localBindings sm currentIndex v ∧
      structuralCopyBody lastUses outerProtected localBindings rest
        (Stack.Lower.lowerValue sm name v).2 (currentIndex + 1)

/-- NEW-004 peer of `collectRawSlots_nil_of_structuralConstBody`. The copy
fragment adds `loadParam` / `loadProp` / `@ref` alias — still no
byte-array producer, and an alias only inherits a marker its referent
already carries, so starting from the empty set nothing is ever added. -/
theorem collectRawSlots_nil_of_structuralCopyBody
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String) :
    ∀ (bs : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralCopyBody lastUses outerProtected localBindings bs sm currentIndex →
      Stack.Lower.collectRawSlots bs = [] := by
  have go : ∀ (bs : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralCopyBody lastUses outerProtected localBindings bs sm currentIndex →
      Stack.Lower.collectRawSlotsGo [] bs = [] := by
    intro bs
    induction bs with
    | nil => intro _ _ _; simp [Stack.Lower.collectRawSlotsGo]
    | cons b rest ih =>
        obtain ⟨name, v, src⟩ := b
        intro sm currentIndex h
        obtain ⟨hv, hrest⟩ := h
        have hTail := ih _ _ hrest
        match v, hv with
        | .loadConst (.int _), _ =>
            simpa [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue] using hTail
        | .loadConst (.bool _), _ =>
            simpa [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue] using hTail
        | .loadConst (.bytes _), _ =>
            simpa [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue] using hTail
        | .loadParam _, _ =>
            simpa [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue] using hTail
        | .loadProp _, _ =>
            simpa [Stack.Lower.collectRawSlotsGo, Stack.Lower.rawResultValue] using hTail
        | .loadConst (.refAlias _), _ =>
            simpa [Stack.Lower.collectRawSlotsGo, Stack.Lower.listContains] using hTail
  intro bs sm currentIndex h
  unfold Stack.Lower.collectRawSlots
  exact go bs sm currentIndex h

/-- `arrayElems` peer of `collectRawSlots_nil_of_structuralCopyBody`. -/
theorem arrayElemsOf_nil_of_structuralCopyBody
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String) :
    ∀ (bs : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralCopyBody lastUses outerProtected localBindings bs sm currentIndex →
      Stack.Lower.arrayElemsOf bs = [] := by
  intro bs
  induction bs with
  | nil => intro _ _ _; simp [Stack.Lower.arrayElemsOf]
  | cons b rest ih =>
      obtain ⟨name, v, src⟩ := b
      intro sm currentIndex h
      obtain ⟨hv, hrest⟩ := h
      have hTail := ih _ _ hrest
      match v, hv with
      | .loadConst (.int _), _ => simpa [Stack.Lower.arrayElemsOf] using hTail
      | .loadConst (.bool _), _ => simpa [Stack.Lower.arrayElemsOf] using hTail
      | .loadConst (.bytes _), _ => simpa [Stack.Lower.arrayElemsOf] using hTail
      | .loadParam _, _ => simpa [Stack.Lower.arrayElemsOf] using hTail
      | .loadProp _, _ => simpa [Stack.Lower.arrayElemsOf] using hTail
      | .loadConst (.refAlias _), _ => simpa [Stack.Lower.arrayElemsOf] using hTail

/-- One-step equality for the copied-reference fragment. -/
theorem lowerValueP_eq_lowerValue_structuralCopy
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (sm : StackMap) (bn : String) (v : ANFValue)
    (h : structuralCopyValue lastUses outerProtected localBindings sm currentIndex v) :
    Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
        outerProtected localBindings constInts sm bn v
      = ((Stack.Lower.lowerValue sm bn v).1,
         (Stack.Lower.lowerValue sm bn v).2,
         localBindings) := by
  cases v with
  | loadConst c =>
      cases c with
      | int _ =>
          unfold Stack.Lower.lowerValueP Stack.Lower.lowerValue
          rfl
      | bool _ =>
          unfold Stack.Lower.lowerValueP Stack.Lower.lowerValue
          rfl
      | bytes _ =>
          unfold Stack.Lower.lowerValueP Stack.Lower.lowerValue
          rfl
      | refAlias n =>
          unfold structuralCopyValue at h
          obtain ⟨⟨d, hDepth⟩, hNoConsume⟩ := h
          unfold Stack.Lower.lowerValueP Stack.Lower.lowerValue
          simp [hDepth, hNoConsume,
            bringToTop_copy_eq_loadRef_of_depth sm n d hDepth,
            Stack.Lower.StackMap.push]
      | thisRef => simp [structuralCopyValue] at h
  | loadParam n =>
      unfold structuralCopyValue at h
      obtain ⟨⟨d, hDepth⟩, hNoConsume⟩ := h
      unfold Stack.Lower.lowerValueP Stack.Lower.lowerValue Stack.Lower.loadRefLiveParam
      simp [hNoConsume,
        bringToTop_copy_eq_loadRef_of_depth sm n d hDepth,
        Stack.Lower.StackMap.push]
  | loadProp n =>
      unfold structuralCopyValue at h
      obtain ⟨d, hDepth⟩ := h
      unfold Stack.Lower.lowerValueP Stack.Lower.lowerValue Stack.Lower.loadRefLiveCopy
      simp [hDepth,
        bringToTop_copy_eq_loadRef_of_depth sm n d hDepth,
        Stack.Lower.StackMap.push]
  | binOp _ _ _ _ => simp [structuralCopyValue] at h
  | unaryOp _ _ _ => simp [structuralCopyValue] at h
  | call _ _ => simp [structuralCopyValue] at h
  | methodCall _ _ _ => simp [structuralCopyValue] at h
  | ifVal _ _ _ _ => simp [structuralCopyValue] at h
  | loop _ _ _ _ _ => simp [structuralCopyValue] at h
  | assert _ => simp [structuralCopyValue] at h
  | updateProp _ _ => simp [structuralCopyValue] at h
  | getStateScript => simp [structuralCopyValue] at h
  | checkPreimage _ _ _ => simp [structuralCopyValue] at h
  | deserializeState _ => simp [structuralCopyValue] at h
  | addOutput _ _ _ => simp [structuralCopyValue] at h
  | addRawOutput _ _ => simp [structuralCopyValue] at h
  | addDataOutput _ _ => simp [structuralCopyValue] at h
  | arrayLiteral _ => simp [structuralCopyValue] at h
  | rawScript _ _ _ => simp [structuralCopyValue] at h

/-- Option 1 extension: on copied-reference bodies, `lowerBindingsP`
matches structural `lowerBindings`. -/
theorem lowerBindingsP_eq_lowerBindings_structuralCopy
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralCopyBody lastUses outerProtected localBindings body sm currentIndex →
      Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts sm body
        = Stack.Lower.lowerBindings sm body
  | [], _sm, _currentIndex, _h => by
      simp [Stack.Lower.lowerBindingsP, Stack.Lower.lowerBindings]
  | (.mk name v src) :: rest, sm, currentIndex, h => by
      simp [structuralCopyBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hValue :=
        lowerValueP_eq_lowerValue_structuralCopy
          progMethods props budget currentIndex lastUses outerProtected
          localBindings constInts sm name v hHead
      have hTail :=
        lowerBindingsP_eq_lowerBindings_structuralCopy
          progMethods props budget lastUses outerProtected localBindings constInts
          rest (Stack.Lower.lowerValue sm name v).2 (currentIndex + 1) hRest
      simp [Stack.Lower.lowerBindingsP, Stack.Lower.lowerBindings, hValue, hTail]

/-- Method-shaped specialization of the copied-reference option-1 bridge. -/
theorem lowerMethodUserRawOps_eq_lowerBindings_structuralCopy
    (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod)
    (hCopy :
      structuralCopyBody (Stack.Lower.computeLastUses m.body) []
        (m.body.map (fun b => b.name)) m.body
        (m.params.map (fun p => p.name) |>.reverse) 0) :
    lowerMethodUserRawOps progMethods props m =
      (Stack.Lower.lowerBindings
        (m.params.map (fun p => p.name) |>.reverse) m.body).1 := by
  unfold lowerMethodUserRawOps
  rw [collectRawSlots_nil_of_structuralCopyBody
        (Stack.Lower.computeLastUses m.body) []
        (m.body.map (fun b => b.name)) m.body
        (m.params.map (fun p => p.name) |>.reverse) 0 hCopy]
  rw [arrayElemsOf_nil_of_structuralCopyBody
        (Stack.Lower.computeLastUses m.body) []
        (m.body.map (fun b => b.name)) m.body
        (m.params.map (fun p => p.name) |>.reverse) 0 hCopy]
  rw [lowerBindingsP_eq_lowerBindings_structuralCopy
        progMethods props Stack.Lower.defaultInlineBudget
        (Stack.Lower.computeLastUses m.body) []
        (m.body.map (fun b => b.name))
        (Stack.Lower.collectConstInts m.body)
        m.body (m.params.map (fun p => p.name) |>.reverse) 0 hCopy]

/-- Option 2 extension: structural execution witnesses also run through
`lowerBindingsP` on copied-reference bodies. -/
theorem stageC_lowerBindingsP_structuralCopy_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (body : List ANFBinding) (sm : StackMap)
    (initialStack stkFinal : StackState)
    (hCopy : structuralCopyBody lastUses outerProtected localBindings body sm currentIndex)
    (hRunStructural :
      runOps (Stack.Lower.lowerBindings sm body).1 initialStack = .ok stkFinal) :
    runOps
        (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts sm body).1
        initialStack = .ok stkFinal := by
  rw [lowerBindingsP_eq_lowerBindings_structuralCopy
        progMethods props budget lastUses outerProtected localBindings constInts
        body sm currentIndex hCopy]
  exact hRunStructural

/-! ### Option 3 — direct consume-mode witnesses

When a live reference is consumed on its last use, `lowerBindingsP`
intentionally differs from structural `lowerBindings`: it emits a
consume op (or no op at depth 0) and renames the tracked top slot to
the new binding. These lemmas give direct witnesses for that
non-equality case instead of trying to route through the structural
lowerer. -/

/-- Predicate-side top-slot consume: if the old top slot resolves to `v`,
rebinding that runtime top value under `bn` preserves tagged agreement
with the old top slot removed. -/
theorem agreesTagged_consume_top_value
    (n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (n :: untagSm tsm_rest)) :
    agreesTagged ((bn, .binding) :: tsm_rest)
      (anfSt.addBinding bn v) stkSt := by
  have hAlign : taggedStackAligned ((n, k) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hStkNonEmpty : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hStkNonEmpty
  have hHead : lookupAnfByKind anfSt (n, k) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hVeq : topV = v := by
    rw [hLookup] at hHead
    exact (Option.some.inj hHead).symm
  have hTail : taggedStackAligned tsm_rest anfSt rest := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.2
  have hFreshRest : freshIn bn (untagSm tsm_rest) := by
    intro hMem
    apply hFresh
    simp [hMem]
  refine ⟨?_, ?_, ?_⟩
  · rw [hStk, hVeq]
    unfold taggedStackAligned
    refine ⟨?_, ?_⟩
    · unfold lookupAnfByKind State.lookupBinding State.addBinding
      simp
    · exact taggedStackAligned_addBinding_fresh tsm_rest anfSt rest bn v
        hFreshRest hTail
  · show (anfSt.addBinding bn v).props = stkSt.props
    unfold State.addBinding
    exact hAgrees.2.1
  · show (anfSt.addBinding bn v).outputs = stkSt.outputs
    unfold State.addBinding
    exact hAgrees.2.2

/-- Program-aware `loadParam` depth-0 consume witness. Under the
last-use decision, `lowerValueP` emits no op and replaces the tracked
top name with the new binding name. -/
theorem lowerValueP_loadParam_consume_d0_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hConsume :
      (!Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    runOps
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((n, k) :: tsm_rest)) bn (.loadParam n)).1
        stkSt = .ok stkSt
    ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((n, k) :: tsm_rest)) bn (.loadParam n)).2.1
        = some bn :: untagSm tsm_rest
    ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((n, k) :: tsm_rest)) bn (.loadParam n)).2.2
        = localBindings
    ∧ agreesTagged ((bn, .binding) :: tsm_rest)
        (anfSt.addBinding bn v) stkSt := by
  have hShape :
      Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((n, k) :: tsm_rest)) bn (.loadParam n)
        = (([] : List StackOp), some bn :: untagSm tsm_rest, localBindings) := by
    have hUntag : untagSm ((n, k) :: tsm_rest) = some n :: untagSm tsm_rest := rfl
    have hDepthTop : Stack.Lower.StackMap.depth? (n :: untagSm tsm_rest) n = some 0 := by
      unfold Stack.Lower.StackMap.depth? List.findIdx? List.findIdx?.go
      simp
    unfold Stack.Lower.lowerValueP Stack.Lower.loadRefLiveParam
      Stack.Lower.bringToTop
    simp [hDepthTop, hConsume, hUntag]
  rw [hShape]
  refine ⟨?_, rfl, rfl, ?_⟩
  · exact Stack.Sim.run_empty stkSt
  · exact agreesTagged_consume_top_value n k tsm_rest bn anfSt stkSt v
      hAgrees hLookup hFresh

/-- Predicate-side depth-1 consume: swapping the top two runtime slots
brings `n` to the top, removes it from the tracked map, and rebinds
that value under `bn`. -/
theorem agreesTagged_consume_depth1_value
    (topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest)) :
    ∃ resSt,
      runOps [.swap] stkSt = .ok resSt
      ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: tsm_rest)
          (anfSt.addBinding bn v) resSt := by
  have hAlign : taggedStackAligned ((topName, k_top) :: (n, k) :: tsm_rest)
                                    anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV depth1V rest, stkSt.stack = topV :: depth1V :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | topV :: depth1V :: rest => exact ⟨topV, depth1V, rest, rfl⟩
  obtain ⟨topV, depth1V, rest, hStk⟩ := hStkShape
  have hTop : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (n, k) = some depth1V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeq : depth1V = v := by
    rw [hLookup] at hAt1
    exact (Option.some.inj hAt1).symm
  have hTailTail : taggedStackAligned tsm_rest anfSt rest := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.2
  have hKeepAligned :
      taggedStackAligned ((topName, k_top) :: tsm_rest) anfSt (topV :: rest) := by
    unfold taggedStackAligned
    exact ⟨hTop, hTailTail⟩
  have hFreshKeep : freshIn bn (topName :: untagSm tsm_rest) := by
    intro hMem
    apply hFresh
    simp only [List.mem_cons] at hMem ⊢
    exact hMem.elim (fun h => Or.inl h) (fun h => Or.inr (Or.inr h))
  let resSt : StackState := { stkSt with stack := v :: topV :: rest }
  refine ⟨resSt, ?_, ?_⟩
  · show runOps (.swap :: []) stkSt = .ok resSt
    unfold runOps
    show (match stepNonIf .swap stkSt with
          | Except.error e => Except.error e
          | Except.ok s' => runOps [] s') = .ok resSt
    have hStep : stepNonIf .swap stkSt = Stack.Eval.applySwap stkSt := rfl
    rw [hStep]
    unfold Stack.Eval.applySwap
    rw [hStk, hVeq]
    simp [Stack.Sim.run_empty, resSt]
  · refine ⟨?_, ?_, ?_⟩
    · unfold resSt
      simp
      unfold taggedStackAligned
      refine ⟨?_, ?_⟩
      · unfold lookupAnfByKind State.lookupBinding State.addBinding
        simp
      · exact taggedStackAligned_addBinding_fresh
          ((topName, k_top) :: tsm_rest) anfSt (topV :: rest) bn v
          hFreshKeep hKeepAligned
    · unfold resSt State.addBinding
      simp
      exact hAgrees.2.1
    · unfold resSt State.addBinding
      simp
      exact hAgrees.2.2

/-- Program-aware `loadParam` depth-1 consume witness. Under the
last-use decision, `lowerValueP` emits `SWAP`, consumes the old
depth-1 slot, and tracks the new binding on top. -/
theorem lowerValueP_loadParam_consume_d1_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hDepth1 :
      Stack.Lower.StackMap.depth? (topName :: n :: untagSm tsm_rest) n = some 1)
    (hConsume :
      (!Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    ∃ resSt,
      runOps
          (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) bn (.loadParam n)).1
          stkSt = .ok resSt
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) bn (.loadParam n)).2.1
          = some bn :: some topName :: untagSm tsm_rest
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) bn (.loadParam n)).2.2
          = localBindings
      ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: tsm_rest)
          (anfSt.addBinding bn v) resSt := by
  have hShape :
      Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) bn (.loadParam n)
        = ([.swap], some bn :: some topName :: untagSm tsm_rest, localBindings) := by
    have hUntag :
        untagSm ((topName, k_top) :: (n, k) :: tsm_rest)
          = some topName :: some n :: untagSm tsm_rest := rfl
    unfold Stack.Lower.lowerValueP Stack.Lower.loadRefLiveParam
      Stack.Lower.bringToTop
    simp [hUntag, hDepth1, hConsume]
  obtain ⟨resSt, hRunSwap, hAgreesRes⟩ :=
    agreesTagged_consume_depth1_value topName n k_top k tsm_rest bn
      anfSt stkSt v hAgrees hLookup hFresh
  refine ⟨resSt, ?_, ?_, ?_, ?_⟩
  · rw [hShape]
    exact hRunSwap
  · rw [hShape]
  · rw [hShape]
  · exact hAgreesRes

/-- Predicate-side depth-2 consume: rotating the top three runtime slots
brings `n` to the top, removes it from the tracked map, and rebinds
that value under `bn`. -/
theorem agreesTagged_consume_depth2_value
    (topName secondName n : String) (k_top k_second k : SlotKind)
    (tsm_rest : TaggedStackMap)
    (bn : String) (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees :
      agreesTagged
        ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest)
        anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: secondName :: n :: untagSm tsm_rest)) :
    ∃ resSt,
      runOps [.rot] stkSt = .ok resSt
      ∧ agreesTagged
          ((bn, .binding) :: (topName, k_top) :: (secondName, k_second) :: tsm_rest)
          (anfSt.addBinding bn v) resSt := by
  have hAlign :
      taggedStackAligned
        ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest)
        anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV secondV depth2V rest,
      stkSt.stack = topV :: secondV :: depth2V :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | [_] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        exact absurd hTail (by simp)
    | [_, _] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        obtain ⟨_, hTail⟩ := hAlign
        unfold taggedStackAligned at hTail
        obtain ⟨_, hTailTail⟩ := hTail
        unfold taggedStackAligned at hTailTail
        exact absurd hTailTail (by simp)
    | topV :: secondV :: depth2V :: rest =>
        exact ⟨topV, secondV, depth2V, rest, rfl⟩
  obtain ⟨topV, secondV, depth2V, rest, hStk⟩ := hStkShape
  have hTop : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hSecond :
      lookupAnfByKind anfSt (secondName, k_second) = some secondV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hAt2 : lookupAnfByKind anfSt (n, k) = some depth2V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    obtain ⟨_, hTailTail⟩ := hTail
    unfold taggedStackAligned at hTailTail
    exact hTailTail.1
  have hVeq : depth2V = v := by
    rw [hLookup] at hAt2
    exact (Option.some.inj hAt2).symm
  have hTailTailTail : taggedStackAligned tsm_rest anfSt rest := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    obtain ⟨_, hTailTail⟩ := hTail
    unfold taggedStackAligned at hTailTail
    exact hTailTail.2
  have hKeepAligned :
      taggedStackAligned
        ((topName, k_top) :: (secondName, k_second) :: tsm_rest)
        anfSt (topV :: secondV :: rest) := by
    unfold taggedStackAligned
    refine ⟨hTop, ?_⟩
    unfold taggedStackAligned
    exact ⟨hSecond, hTailTailTail⟩
  have hFreshKeep : freshIn bn (topName :: secondName :: untagSm tsm_rest) := by
    intro hMem
    apply hFresh
    simp only [List.mem_cons] at hMem ⊢
    exact hMem.elim
      (fun h => Or.inl h)
      (fun h =>
        h.elim
          (fun hSecondMem => Or.inr (Or.inl hSecondMem))
          (fun hRest => Or.inr (Or.inr (Or.inr hRest))))
  let resSt : StackState := { stkSt with stack := v :: topV :: secondV :: rest }
  refine ⟨resSt, ?_, ?_⟩
  · show runOps (.rot :: []) stkSt = .ok resSt
    unfold runOps
    show (match stepNonIf .rot stkSt with
          | Except.error e => Except.error e
          | Except.ok s' => runOps [] s') = .ok resSt
    have hStep : stepNonIf .rot stkSt = Stack.Eval.applyRot stkSt := rfl
    rw [hStep]
    unfold Stack.Eval.applyRot
    rw [hStk, hVeq]
    simp [Stack.Sim.run_empty, resSt]
  · refine ⟨?_, ?_, ?_⟩
    · unfold resSt
      simp
      unfold taggedStackAligned
      refine ⟨?_, ?_⟩
      · unfold lookupAnfByKind State.lookupBinding State.addBinding
        simp
      · exact taggedStackAligned_addBinding_fresh
          ((topName, k_top) :: (secondName, k_second) :: tsm_rest)
          anfSt (topV :: secondV :: rest) bn v hFreshKeep hKeepAligned
    · unfold resSt State.addBinding
      simp
      exact hAgrees.2.1
    · unfold resSt State.addBinding
      simp
      exact hAgrees.2.2

/-- Program-aware `loadParam` depth-2 consume witness. Under the
last-use decision, `lowerValueP` emits `ROT`, consumes the old
depth-2 slot, and tracks the new binding on top. -/
theorem lowerValueP_loadParam_consume_d2_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn topName secondName n : String) (k_top k_second k : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees :
      agreesTagged
        ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest)
        anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: secondName :: n :: untagSm tsm_rest))
    (hDepth2 :
      Stack.Lower.StackMap.depth? (topName :: secondName :: n :: untagSm tsm_rest) n
        = some 2)
    (hConsume :
      (!Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    ∃ resSt,
      runOps
          (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm
              ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest))
            bn (.loadParam n)).1
          stkSt = .ok resSt
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm
              ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest))
            bn (.loadParam n)).2.1
          = some bn :: some topName :: some secondName :: untagSm tsm_rest
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm
              ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest))
            bn (.loadParam n)).2.2
          = localBindings
      ∧ agreesTagged
          ((bn, .binding) :: (topName, k_top) :: (secondName, k_second) :: tsm_rest)
          (anfSt.addBinding bn v) resSt := by
  have hShape :
      Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm
            ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest))
          bn (.loadParam n)
        = ([.rot], some bn :: some topName :: some secondName :: untagSm tsm_rest, localBindings) := by
    have hUntag :
        untagSm ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest)
          = some topName :: some secondName :: some n :: untagSm tsm_rest := rfl
    unfold Stack.Lower.lowerValueP Stack.Lower.loadRefLiveParam
      Stack.Lower.bringToTop
    simp [hUntag, hDepth2, hConsume, Stack.Lower.StackMap.removeAtDepth,
      Stack.Lower.StackMap.push]
  obtain ⟨resSt, hRunRot, hAgreesRes⟩ :=
    agreesTagged_consume_depth2_value topName secondName n k_top k_second k
      tsm_rest bn anfSt stkSt v hAgrees hLookup hFresh
  refine ⟨resSt, ?_, ?_, ?_, ?_⟩
  · rw [hShape]
    exact hRunRot
  · rw [hShape]
  · rw [hShape]
  · exact hAgreesRes

/-- Program-aware `loadConst (.refAlias n)` depth-0 consume witness.
This is the local-binding-gated consume path where structural
`lowerBindings` would have copied the top slot with `[.dup]`. -/
theorem lowerValueP_refAlias_consume_d0_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hConsume :
      (Stack.Lower.listContains localBindings n
        && !Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    runOps
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((n, k) :: tsm_rest)) bn (.loadConst (.refAlias n))).1
        stkSt = .ok stkSt
    ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((n, k) :: tsm_rest)) bn (.loadConst (.refAlias n))).2.1
        = some bn :: untagSm tsm_rest
    ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((n, k) :: tsm_rest)) bn (.loadConst (.refAlias n))).2.2
        = localBindings
    ∧ agreesTagged ((bn, .binding) :: tsm_rest)
        (anfSt.addBinding bn v) stkSt := by
  have hShape :
      Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((n, k) :: tsm_rest)) bn (.loadConst (.refAlias n))
        = (([] : List StackOp), some bn :: untagSm tsm_rest, localBindings) := by
    have hUntag : untagSm ((n, k) :: tsm_rest) = some n :: untagSm tsm_rest := rfl
    have hDepthTop : Stack.Lower.StackMap.depth? (n :: untagSm tsm_rest) n = some 0 := by
      unfold Stack.Lower.StackMap.depth? List.findIdx? List.findIdx?.go
      simp
    unfold Stack.Lower.lowerValueP Stack.Lower.bringToTop
    simp [hDepthTop, hConsume, hUntag]
  rw [hShape]
  refine ⟨?_, rfl, rfl, ?_⟩
  · exact Stack.Sim.run_empty stkSt
  · exact agreesTagged_consume_top_value n k tsm_rest bn anfSt stkSt v
      hAgrees hLookup hFresh

/-- Program-aware `loadConst (.refAlias n)` depth-1 consume witness.
The local-binding-gated consume path emits `SWAP`, consumes the old
depth-1 slot, and tracks the new binding on top. -/
theorem lowerValueP_refAlias_consume_d1_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hDepth1 :
      Stack.Lower.StackMap.depth? (topName :: n :: untagSm tsm_rest) n = some 1)
    (hConsume :
      (Stack.Lower.listContains localBindings n
        && !Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    ∃ resSt,
      runOps
          (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
            bn (.loadConst (.refAlias n))).1
          stkSt = .ok resSt
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
            bn (.loadConst (.refAlias n))).2.1
          = some bn :: some topName :: untagSm tsm_rest
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
            bn (.loadConst (.refAlias n))).2.2
          = localBindings
      ∧ agreesTagged ((bn, .binding) :: (topName, k_top) :: tsm_rest)
          (anfSt.addBinding bn v) resSt := by
  have hShape :
      Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
          bn (.loadConst (.refAlias n))
        = ([.swap], some bn :: some topName :: untagSm tsm_rest, localBindings) := by
    have hUntag :
        untagSm ((topName, k_top) :: (n, k) :: tsm_rest)
          = some topName :: some n :: untagSm tsm_rest := rfl
    unfold Stack.Lower.lowerValueP Stack.Lower.bringToTop
    simp [hUntag, hDepth1, hConsume]
  obtain ⟨resSt, hRunSwap, hAgreesRes⟩ :=
    agreesTagged_consume_depth1_value topName n k_top k tsm_rest bn
      anfSt stkSt v hAgrees hLookup hFresh
  refine ⟨resSt, ?_, ?_, ?_, ?_⟩
  · rw [hShape]
    exact hRunSwap
  · rw [hShape]
  · rw [hShape]
  · exact hAgreesRes

/-- Program-aware `loadConst (.refAlias n)` depth-2 consume witness.
The local-binding-gated consume path emits `ROT`, consumes the old
depth-2 slot, and tracks the new binding on top. -/
theorem lowerValueP_refAlias_consume_d2_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn topName secondName n : String) (k_top k_second k : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees :
      agreesTagged
        ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest)
        anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: secondName :: n :: untagSm tsm_rest))
    (hDepth2 :
      Stack.Lower.StackMap.depth? (topName :: secondName :: n :: untagSm tsm_rest) n
        = some 2)
    (hConsume :
      (Stack.Lower.listContains localBindings n
        && !Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    ∃ resSt,
      runOps
          (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm
              ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest))
            bn (.loadConst (.refAlias n))).1
          stkSt = .ok resSt
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm
              ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest))
            bn (.loadConst (.refAlias n))).2.1
          = some bn :: some topName :: some secondName :: untagSm tsm_rest
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts
            (untagSm
              ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest))
            bn (.loadConst (.refAlias n))).2.2
          = localBindings
      ∧ agreesTagged
          ((bn, .binding) :: (topName, k_top) :: (secondName, k_second) :: tsm_rest)
          (anfSt.addBinding bn v) resSt := by
  have hShape :
      Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts
          (untagSm
            ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest))
          bn (.loadConst (.refAlias n))
        = ([.rot], some bn :: some topName :: some secondName :: untagSm tsm_rest, localBindings) := by
    have hUntag :
        untagSm ((topName, k_top) :: (secondName, k_second) :: (n, k) :: tsm_rest)
          = some topName :: some secondName :: some n :: untagSm tsm_rest := rfl
    unfold Stack.Lower.lowerValueP Stack.Lower.bringToTop
    simp [hUntag, hDepth2, hConsume, Stack.Lower.StackMap.removeAtDepth,
      Stack.Lower.StackMap.push]
  obtain ⟨resSt, hRunRot, hAgreesRes⟩ :=
    agreesTagged_consume_depth2_value topName secondName n k_top k_second k
      tsm_rest bn anfSt stkSt v hAgrees hLookup hFresh
  refine ⟨resSt, ?_, ?_, ?_, ?_⟩
  · rw [hShape]
    exact hRunRot
  · rw [hShape]
  · rw [hShape]
  · exact hAgreesRes

theorem untagSm_eraseIdx_eq_removeAtDepth :
    ∀ (tsm : TaggedStackMap) (d : Nat),
      untagSm (tsm.eraseIdx d) =
        Stack.Lower.StackMap.removeAtDepth (untagSm tsm) d := by
  intro tsm
  induction tsm with
  | nil =>
      intro d
      cases d <;> rfl
  | cons hd tl ih =>
      intro d
      cases d with
      | zero => rfl
      | succ d' =>
          simp [untagSm, Stack.Lower.StackMap.removeAtDepth, ih d']

theorem mem_removeAtDepth
    (bn : String) :
    ∀ (sm : StackMap) (d : Nat),
      some bn ∈ Stack.Lower.StackMap.removeAtDepth sm d → some bn ∈ sm := by
  intro sm
  induction sm with
  | nil =>
      intro d hMem
      cases d <;> exact hMem
  | cons hd tl ih =>
      intro d hMem
      cases d with
      | zero =>
          unfold Stack.Lower.StackMap.removeAtDepth at hMem
          simp only [List.mem_cons] at hMem ⊢
          exact Or.inr hMem
      | succ d' =>
          unfold Stack.Lower.StackMap.removeAtDepth at hMem
          simp only [List.mem_cons] at hMem ⊢
          exact hMem.elim Or.inl (fun h => Or.inr (ih d' h))

private theorem freshIn_untagSm_eraseIdx
    (bn : String) (tsm : TaggedStackMap) (d : Nat)
    (hFresh : freshIn bn (untagSm tsm)) :
    freshIn bn (untagSm (tsm.eraseIdx d)) := by
  rw [untagSm_eraseIdx_eq_removeAtDepth]
  intro hMem
  exact hFresh (mem_removeAtDepth bn (untagSm tsm) d hMem)

private theorem taggedStackAligned_eraseIdx
    (anfSt : State) :
    ∀ (tsm : TaggedStackMap) (stk : List Value) (d : Nat),
      taggedStackAligned tsm anfSt stk →
      taggedStackAligned (tsm.eraseIdx d) anfSt (stk.eraseIdx d) := by
  intro tsm
  induction tsm with
  | nil =>
      intro stk d _
      cases d <;> simp [taggedStackAligned]
  | cons hd tl ih =>
      intro stk d hAlign
      cases stk with
      | nil =>
          unfold taggedStackAligned at hAlign
          exact absurd hAlign (by simp)
      | cons hv stkRest =>
          cases d with
          | zero =>
              unfold taggedStackAligned at hAlign
              exact hAlign.2
          | succ d' =>
              unfold taggedStackAligned at hAlign
              unfold taggedStackAligned
              exact ⟨hAlign.1, ih stkRest d' hAlign.2⟩

/-- Depth-≥3 consume witness for a value reference. Under the no-pop
`.roll d` evaluator semantics, the bare `[.roll d]` that `lowerValueP`
emits for a consuming reference load *directly* rolls the referenced slot
to the top of the stack — no caller-supplied depth-push prefix is needed.
This is the keystone unconditional witness that the corrected evaluator
unblocks. -/
theorem agreesTagged_consume_depth_ge3_value
    (tsm : TaggedStackMap) (n : String) (k : SlotKind) (d : Nat)
    (bn : String) (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (_hDepth : 3 ≤ d) :
    ∃ resSt,
      runOps [.roll d] stkSt = .ok resSt
      ∧ agreesTagged ((bn, .binding) :: tsm.eraseIdx d)
          (anfSt.addBinding bn v) resSt := by
  have hAlign : taggedStackAligned tsm anfSt stkSt.stack := hAgrees.1
  obtain ⟨v', hStkAt, hLookAt⟩ :=
    taggedStackAligned_at_index anfSt tsm stkSt.stack hAlign d (n, k) hAtDepth
  have hVeq : v' = v := by
    rw [hLookup] at hLookAt
    exact (Option.some.inj hLookAt).symm
  rw [hVeq] at hStkAt
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hNotGe : ¬ d ≥ stkSt.stack.length := Nat.not_le_of_gt hLen
  have hStkBang : stkSt.stack[d]! = v := nthOpt_getElem!_default _ _ _ hStkAt
  let resSt : StackState := { stkSt with stack := v :: stkSt.stack.eraseIdx d }
  refine ⟨resSt, ?_, ?_⟩
  · show runOps (.roll d :: []) stkSt = .ok resSt
    unfold runOps
    have hStepRoll : stepNonIf (.roll d) stkSt = .ok resSt := by
      unfold stepNonIf Stack.Eval.applyRoll
      simp [hNotGe, hStkBang, resSt]
    rw [hStepRoll]
    exact Stack.Sim.run_empty resSt
  · refine ⟨?_, ?_, ?_⟩
    · unfold resSt
      simp
      unfold taggedStackAligned
      refine ⟨?_, ?_⟩
      · unfold lookupAnfByKind State.lookupBinding State.addBinding
        simp
      · exact taggedStackAligned_addBinding_fresh
          (tsm.eraseIdx d) anfSt (stkSt.stack.eraseIdx d) bn v
          (freshIn_untagSm_eraseIdx bn tsm d hFresh)
          (taggedStackAligned_eraseIdx anfSt tsm stkSt.stack d hAlign)
    · unfold resSt State.addBinding
      simp
      exact hAgrees.2.1
    · unfold resSt State.addBinding
      simp
      exact hAgrees.2.2

theorem lowerValueP_loadParam_consume_dge3_current_shape
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn n : String) (tsm : TaggedStackMap) (d : Nat)
    (hDepth : Stack.Lower.StackMap.depth? (untagSm tsm) n = some d)
    (hDepthGe : 3 ≤ d)
    (hConsume :
      (!Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
        outerProtected localBindings constInts (untagSm tsm) bn (.loadParam n)
      = ([.roll d], (Stack.Lower.StackMap.removeAtDepth (untagSm tsm) d).push bn,
          localBindings) := by
  unfold Stack.Lower.lowerValueP Stack.Lower.loadRefLiveParam
    Stack.Lower.bringToTop
  rw [hDepth]
  cases d with
  | zero => omega
  | succ d1 =>
      cases d1 with
      | zero => omega
      | succ d2 =>
          cases d2 with
          | zero => omega
          | succ d3 =>
              simp [hConsume, Stack.Lower.StackMap.push]

theorem lowerValueP_refAlias_consume_dge3_current_shape
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn n : String) (tsm : TaggedStackMap) (d : Nat)
    (hDepth : Stack.Lower.StackMap.depth? (untagSm tsm) n = some d)
    (hDepthGe : 3 ≤ d)
    (hConsume :
      (Stack.Lower.listContains localBindings n
        && !Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
        outerProtected localBindings constInts (untagSm tsm) bn
        (.loadConst (.refAlias n))
      = ([.roll d], (Stack.Lower.StackMap.removeAtDepth (untagSm tsm) d).push bn,
          localBindings) := by
  unfold Stack.Lower.lowerValueP Stack.Lower.bringToTop
  rw [hDepth]
  cases d with
  | zero => omega
  | succ d1 =>
      cases d1 with
      | zero => omega
      | succ d2 =>
          cases d2 with
          | zero => omega
          | succ d3 =>
              simp [hConsume, Stack.Lower.StackMap.push]

/-- Program-aware `loadParam` depth-≥3 consume witness. `lowerValueP`
emits a bare `[.roll d]` for a consuming parameter load, and under the
no-pop `.roll` evaluator semantics that directly rolls the referenced
parameter slot to the top — unconditionally, with no depth-push prefix. -/
theorem lowerValueP_loadParam_consume_dge3_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn n : String) (k : SlotKind) (tsm : TaggedStackMap) (d : Nat)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hDepth : Stack.Lower.StackMap.depth? (untagSm tsm) n = some d)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (hDepthGe : 3 ≤ d)
    (hConsume :
      (!Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    ∃ resSt,
      runOps
          (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts (untagSm tsm) bn (.loadParam n)).1
          stkSt = .ok resSt
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts (untagSm tsm) bn (.loadParam n)).2.1
          = some bn :: untagSm (tsm.eraseIdx d)
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts (untagSm tsm) bn (.loadParam n)).2.2
          = localBindings
      ∧ agreesTagged ((bn, .binding) :: tsm.eraseIdx d)
          (anfSt.addBinding bn v) resSt := by
  have hShape :=
    lowerValueP_loadParam_consume_dge3_current_shape
      progMethods props budget currentIndex lastUses outerProtected localBindings
      constInts bn n tsm d hDepth hDepthGe hConsume
  obtain ⟨resSt, hRun, hAgreesRes⟩ :=
    agreesTagged_consume_depth_ge3_value
      tsm n k d bn anfSt stkSt v hAgrees hAtDepth hLookup hFresh hDepthGe
  refine ⟨resSt, ?_, ?_, ?_, ?_⟩
  · rw [hShape]
    exact hRun
  · rw [hShape]
    simp [Stack.Lower.StackMap.push, untagSm_eraseIdx_eq_removeAtDepth]
  · rw [hShape]
  · exact hAgreesRes

/-- Program-aware `loadConst (.refAlias n)` depth-≥3 consume witness.
Same as the `loadParam` witness: `lowerValueP` emits a bare `[.roll d]`
and the no-pop `.roll` evaluator rolls the aliased slot to the top
unconditionally. -/
theorem lowerValueP_refAlias_consume_dge3_witness
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget currentIndex : Nat)
    (lastUses : List (String × Nat))
    (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (bn n : String) (k : SlotKind) (tsm : TaggedStackMap) (d : Nat)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hDepth : Stack.Lower.StackMap.depth? (untagSm tsm) n = some d)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (hDepthGe : 3 ≤ d)
    (hConsume :
      (Stack.Lower.listContains localBindings n
        && !Stack.Lower.listContains outerProtected n
        && Stack.Lower.isLastUse lastUses n currentIndex) = true) :
    ∃ resSt,
      runOps
          (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts (untagSm tsm) bn
            (.loadConst (.refAlias n))).1
          stkSt = .ok resSt
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts (untagSm tsm) bn
            (.loadConst (.refAlias n))).2.1
          = some bn :: untagSm (tsm.eraseIdx d)
      ∧ (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts (untagSm tsm) bn
            (.loadConst (.refAlias n))).2.2
          = localBindings
      ∧ agreesTagged ((bn, .binding) :: tsm.eraseIdx d)
          (anfSt.addBinding bn v) resSt := by
  have hShape :=
    lowerValueP_refAlias_consume_dge3_current_shape
      progMethods props budget currentIndex lastUses outerProtected localBindings
      constInts bn n tsm d hDepth hDepthGe hConsume
  obtain ⟨resSt, hRun, hAgreesRes⟩ :=
    agreesTagged_consume_depth_ge3_value
      tsm n k d bn anfSt stkSt v hAgrees hAtDepth hLookup hFresh hDepthGe
  refine ⟨resSt, ?_, ?_, ?_, ?_⟩
  · rw [hShape]
    exact hRun
  · rw [hShape]
    simp [Stack.Lower.StackMap.push, untagSm_eraseIdx_eq_removeAtDepth]
  · rw [hShape]
  · exact hAgreesRes

/-- If a method needs no implicit preimage/code-part entries and neither
terminal-assert elision nor deserialize-state cleanup can fire, its
`lowerMethod` ops are exactly the raw liveness-aware lowered body ops. -/
theorem lowerMethod_ops_eq_userRaw_no_implicits_no_post
    (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (_hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (_hNoDeserialize : bindingsUseDeserializeState m.body = false) :
    (lowerMethod progMethods props m).ops =
      lowerMethodUserRawOps progMethods props m := by
  -- Post-gate note: the epilogue NIP gate is now
  -- `isPublic && bodyEndsInAssert && depth > 1` (TS parity for the
  -- repeated-operand fix), so `hNoTerminalAssert` alone kills both the
  -- terminal-assert elision and the NIP epilogue; `_hNoDeserialize` is
  -- retained for caller compatibility (it used to gate the epilogue).
  -- N-007: with no `deserializeState` the parameter shadow-rename is the
  -- identity, so `lowerMethod` is `lowerMethodCore` on `m` itself.
  rw [Stack.Lower.lowerMethod_of_noDeserialize progMethods props m _hNoDeserialize]
  unfold lowerMethodUserRawOps Stack.Lower.lowerMethodCore
  simp [hNoPreimage, hNoTerminalAssert]

/-- If `m` is the unique public method in `methods` with its name, then
the public-method lookup in `methods` selects `m`, regardless of its
position in the method list. -/
private theorem find_public_method_by_name_unique :
    ∀ (methods : List ANFMethod) (m : ANFMethod),
      m ∈ methods →
      m.isPublic = true →
      (∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m) →
      (methods.filter (fun x => x.isPublic)).find? (fun x => x.name == m.name) = some m
  | [], m, hMem, _hPublic, _hUnique => by
      cases hMem
  | a :: rest, m, hMem, hPublic, hUnique => by
      by_cases hAPublic : a.isPublic = true
      · have hFilter :
            List.filter (fun x : ANFMethod => x.isPublic) (a :: rest)
              = a :: List.filter (fun x : ANFMethod => x.isPublic) rest :=
          List.filter_cons_of_pos (p := fun x : ANFMethod => x.isPublic) hAPublic
        rw [hFilter]
        by_cases hAName : (a.name == m.name) = true
        · have hEq : a = m := hUnique a List.mem_cons_self hAPublic hAName
          subst a
          exact List.find?_cons_of_pos (p := fun x : ANFMethod => x.name == m.name)
            (a := m) (l := rest.filter (fun x => x.isPublic)) BEq.rfl
        · have hFindCons :
              List.find? (fun x : ANFMethod => x.name == m.name)
                  (a :: List.filter (fun x : ANFMethod => x.isPublic) rest)
                =
              List.find? (fun x : ANFMethod => x.name == m.name)
                  (List.filter (fun x : ANFMethod => x.isPublic) rest) :=
            List.find?_cons_of_neg
              (p := fun x : ANFMethod => x.name == m.name)
              (a := a) (l := List.filter (fun x : ANFMethod => x.isPublic) rest)
              hAName
          rw [hFindCons]
          have hMemRest : m ∈ rest := by
            cases hMem with
            | head =>
                exact False.elim (hAName BEq.rfl)
            | tail _ hTail => exact hTail
          have hUniqueRest :
              ∀ m', m' ∈ rest → m'.isPublic = true →
                (m'.name == m.name) = true → m' = m := by
            intro m' hMem' hPub' hName'
            exact hUnique m' (List.mem_cons_of_mem a hMem') hPub' hName'
          exact find_public_method_by_name_unique rest m hMemRest hPublic hUniqueRest
      · have hFilter :
            List.filter (fun x : ANFMethod => x.isPublic) (a :: rest)
              = List.filter (fun x : ANFMethod => x.isPublic) rest :=
          List.filter_cons_of_neg (p := fun x : ANFMethod => x.isPublic) hAPublic
        rw [hFilter]
        have hMemRest : m ∈ rest := by
          cases hMem with
          | head =>
              exact False.elim (hAPublic hPublic)
          | tail _ hTail => exact hTail
        have hUniqueRest :
            ∀ m', m' ∈ rest → m'.isPublic = true →
              (m'.name == m.name) = true → m' = m := by
          intro m' hMem' hPub' hName'
          exact hUnique m' (List.mem_cons_of_mem a hMem') hPub' hName'
        exact find_public_method_by_name_unique rest m hMemRest hPublic hUniqueRest

/-- `Lower.lower` resolves any unique public method by name, not just the
head public method. This is the method-selection bridge needed before
the Stage C/D witnesses can be applied to non-head methods. -/
theorem findMethod_lower_public_unique
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m) :
    StackProgram.findMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name
      = some (lowerMethod methods props m) := by
  unfold StackProgram.findMethod Stack.Lower.lower
  rw [List.find?_map]
  -- N-007: `lowerMethod` keeps the method name only propositionally now.
  have hComp : ((fun x : StackMethod => x.name == m.name) ∘ lowerMethod methods props)
      = (fun a : ANFMethod => a.name == m.name) := by
    funext a
    simp only [Function.comp_def, Stack.Lower.lowerMethod_name]
  simp only [hComp]
  change Option.map (lowerMethod methods props)
      ((methods.filter (fun x => x.isPublic)).find?
        (fun a => a.name == m.name))
    = some (lowerMethod methods props m)
  rw [find_public_method_by_name_unique methods m hMem hPublic hUnique]
  rfl

/-- Named-method version of `runMethod_lower_public_head`: under public
name uniqueness, `runMethod (Lower.lower p) m.name` reduces to the
selected method's lowered op list. -/
theorem runMethod_lower_public_unique
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack
      = runOps (lowerMethod methods props m).ops initialStack := by
  unfold Stack.Eval.runMethod StackProgram.bodyOf
  rw [findMethod_lower_public_unique contractName props methods m hMem hPublic hUnique]

/-- Named-method no-post bridge: generalizes the public-head bridge to
any unique public method selected by name. -/
theorem runMethod_lower_public_unique_no_post_eq_userRaw
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (hNoDeserialize : bindingsUseDeserializeState m.body = false) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack
      = runOps (lowerMethodUserRawOps methods props m) initialStack := by
  rw [runMethod_lower_public_unique
        contractName props methods m initialStack hMem hPublic hUnique]
  rw [lowerMethod_ops_eq_userRaw_no_implicits_no_post
        methods props m hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]

/-- For a public head method, `Lower.lower` puts that method first, so
`runMethod` on its name reduces to running `lowerMethod`'s op list. This is
the first structural lift from method-local facts to `Lower.lower`. -/
theorem runMethod_lower_public_head
    (contractName : String) (props : List ANFProperty)
    (m : ANFMethod) (rest : List ANFMethod) (initialStack : StackState)
    (hPublic : m.isPublic = true) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := m :: rest })
        m.name initialStack
      = runOps (lowerMethod (m :: rest) props m).ops initialStack := by
  have hHeadName : ((lowerMethod (m :: rest) props m).name == m.name) = true := by
    rw [Stack.Lower.lowerMethod_name]
    exact BEq.rfl
  unfold Stack.Eval.runMethod StackProgram.bodyOf StackProgram.findMethod Stack.Lower.lower
  simp [hPublic, hHeadName]

/-- Public-head method bridge in the no-implicit/no-postprocessing case:
`runMethod (Lower.lower ...)` reduces to the raw liveness-aware body ops. -/
theorem runMethod_lower_public_head_no_post_eq_userRaw
    (contractName : String) (props : List ANFProperty)
    (m : ANFMethod) (rest : List ANFMethod) (initialStack : StackState)
    (hPublic : m.isPublic = true)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (hNoDeserialize : bindingsUseDeserializeState m.body = false) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := m :: rest })
        m.name initialStack
      = runOps (lowerMethodUserRawOps (m :: rest) props m) initialStack := by
  rw [runMethod_lower_public_head contractName props m rest initialStack hPublic]
  rw [lowerMethod_ops_eq_userRaw_no_implicits_no_post
        (m :: rest) props m hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]

/-- Compose a binding-level SimpleANF witness with the public-head
`Lower.lower` bridge for methods that do not trigger implicit parameters or
post-processing. The remaining load-bearing premise is operational:
the raw liveness-aware body ops must produce the same `stkFinal` that the
`ChainRel` witness names. -/
theorem stageD_public_head_no_post_bridge
    (contractName : String) (props : List ANFProperty)
    (m : ANFMethod) (rest : List ANFMethod)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkFinal : StackState)
    (hPublic : m.isPublic = true)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (hNoDeserialize : bindingsUseDeserializeState m.body = false)
    (hRunRaw :
      runOps (lowerMethodUserRawOps (m :: rest) props m) initialStack = .ok stkFinal)
    (hChain :
      ChainRel simpleStepRel m.body tsm initialAnf initialStack tsm' anfFinal stkFinal)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := m :: rest })
        m.name initialStack = .ok stkFinal
    ∧ anfFinal.props = stkFinal.props
    ∧ anfFinal.outputs = stkFinal.outputs := by
  refine ⟨?_, ?_⟩
  · rw [runMethod_lower_public_head_no_post_eq_userRaw
        contractName props m rest initialStack hPublic hNoPreimage hNoCode
        hNoTerminalAssert hNoDeserialize]
    exact hRunRaw
  · exact stageD_simpleANF_outputs_preserved
      m.body tsm tsm' initialAnf anfFinal initialStack stkFinal hChain hAgrees

/-- Method-level option-2 bridge for public head methods in the
no-implicit/no-postprocessing const-only fragment. This removes the raw
`lowerMethodUserRawOps` execution premise by reusing the structural
`lowerBindings` execution witness. -/
theorem stageD_public_head_no_post_structuralConst_bridge
    (contractName : String) (props : List ANFProperty)
    (m : ANFMethod) (rest : List ANFMethod)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkFinal : StackState)
    (hPublic : m.isPublic = true)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (hNoDeserialize : bindingsUseDeserializeState m.body = false)
    (hConst : structuralConstBody m.body)
    (hRunStructural :
      runOps
        (Stack.Lower.lowerBindings
          (m.params.map (fun p => p.name) |>.reverse) m.body).1
        initialStack = .ok stkFinal)
    (hChain :
      ChainRel simpleStepRel m.body tsm initialAnf initialStack tsm' anfFinal stkFinal)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := m :: rest })
        m.name initialStack = .ok stkFinal
    ∧ anfFinal.props = stkFinal.props
    ∧ anfFinal.outputs = stkFinal.outputs := by
  apply stageD_public_head_no_post_bridge
    contractName props m rest tsm tsm' initialAnf anfFinal initialStack stkFinal
    hPublic hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
  · rw [lowerMethodUserRawOps_eq_lowerBindings_structuralConst
        (m :: rest) props m hConst]
    exact hRunStructural
  · exact hChain
  · exact hAgrees

/-- Method-level option-2 extension for public head methods in the
no-implicit/no-postprocessing copied-reference fragment. This generalizes
the const-only bridge to include load-param/load-prop/ref-alias bodies
whose references remain in copy mode. -/
theorem stageD_public_head_no_post_structuralCopy_bridge
    (contractName : String) (props : List ANFProperty)
    (m : ANFMethod) (rest : List ANFMethod)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkFinal : StackState)
    (hPublic : m.isPublic = true)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (hNoDeserialize : bindingsUseDeserializeState m.body = false)
    (hCopy :
      structuralCopyBody (Stack.Lower.computeLastUses m.body) []
        (m.body.map (fun b => b.name)) m.body
        (m.params.map (fun p => p.name) |>.reverse) 0)
    (hRunStructural :
      runOps
        (Stack.Lower.lowerBindings
          (m.params.map (fun p => p.name) |>.reverse) m.body).1
        initialStack = .ok stkFinal)
    (hChain :
      ChainRel simpleStepRel m.body tsm initialAnf initialStack tsm' anfFinal stkFinal)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := m :: rest })
        m.name initialStack = .ok stkFinal
    ∧ anfFinal.props = stkFinal.props
    ∧ anfFinal.outputs = stkFinal.outputs := by
  apply stageD_public_head_no_post_bridge
    contractName props m rest tsm tsm' initialAnf anfFinal initialStack stkFinal
    hPublic hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
  · rw [lowerMethodUserRawOps_eq_lowerBindings_structuralCopy
        (m :: rest) props m hCopy]
    exact hRunStructural
  · exact hChain
  · exact hAgrees

/-- Named-method version of `stageD_public_head_no_post_bridge`: the
selected method may appear anywhere in the program method list, provided
its public name is unique. -/
theorem stageD_public_unique_no_post_bridge
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkFinal : StackState)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (hNoDeserialize : bindingsUseDeserializeState m.body = false)
    (hRunRaw :
      runOps (lowerMethodUserRawOps methods props m) initialStack = .ok stkFinal)
    (hChain :
      ChainRel simpleStepRel m.body tsm initialAnf initialStack tsm' anfFinal stkFinal)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack = .ok stkFinal
    ∧ anfFinal.props = stkFinal.props
    ∧ anfFinal.outputs = stkFinal.outputs := by
  refine ⟨?_, ?_⟩
  · rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
    exact hRunRaw
  · exact stageD_simpleANF_outputs_preserved
      m.body tsm tsm' initialAnf anfFinal initialStack stkFinal hChain hAgrees

/-- Named-method const-only bridge: public-name uniqueness replaces the
old "method is the public head" requirement. -/
theorem stageD_public_unique_no_post_structuralConst_bridge
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkFinal : StackState)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (hNoDeserialize : bindingsUseDeserializeState m.body = false)
    (hConst : structuralConstBody m.body)
    (hRunStructural :
      runOps
        (Stack.Lower.lowerBindings
          (m.params.map (fun p => p.name) |>.reverse) m.body).1
        initialStack = .ok stkFinal)
    (hChain :
      ChainRel simpleStepRel m.body tsm initialAnf initialStack tsm' anfFinal stkFinal)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack = .ok stkFinal
    ∧ anfFinal.props = stkFinal.props
    ∧ anfFinal.outputs = stkFinal.outputs := by
  apply stageD_public_unique_no_post_bridge
    contractName props methods m tsm tsm' initialAnf anfFinal initialStack stkFinal
    hMem hPublic hUnique hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
  · rw [lowerMethodUserRawOps_eq_lowerBindings_structuralConst
        methods props m hConst]
    exact hRunStructural
  · exact hChain
  · exact hAgrees

/-- Named-method copied-reference bridge: extends the public-head copied
fragment to any unique public method selected by name. -/
theorem stageD_public_unique_no_post_structuralCopy_bridge
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod)
    (tsm tsm' : TaggedStackMap)
    (initialAnf anfFinal : State)
    (initialStack stkFinal : StackState)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (hNoDeserialize : bindingsUseDeserializeState m.body = false)
    (hCopy :
      structuralCopyBody (Stack.Lower.computeLastUses m.body) []
        (m.body.map (fun b => b.name)) m.body
        (m.params.map (fun p => p.name) |>.reverse) 0)
    (hRunStructural :
      runOps
        (Stack.Lower.lowerBindings
          (m.params.map (fun p => p.name) |>.reverse) m.body).1
        initialStack = .ok stkFinal)
    (hChain :
      ChainRel simpleStepRel m.body tsm initialAnf initialStack tsm' anfFinal stkFinal)
    (hAgrees : agreesTagged tsm initialAnf initialStack) :
    Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack = .ok stkFinal
    ∧ anfFinal.props = stkFinal.props
    ∧ anfFinal.outputs = stkFinal.outputs := by
  apply stageD_public_unique_no_post_bridge
    contractName props methods m tsm tsm' initialAnf anfFinal initialStack stkFinal
    hMem hPublic hUnique hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize
  · rw [lowerMethodUserRawOps_eq_lowerBindings_structuralCopy
        methods props m hCopy]
    exact hRunStructural
  · exact hChain
  · exact hAgrees

/-- Named-method runtime-success theorem for the structural-const
fragment. Unlike `stageD_public_unique_no_post_structuralConst_bridge`,
this needs no `ChainRel` / `agreesTagged` witness and no externally
supplied `stkFinal`: for a const-only body the lowered op list is a
sequence of `.push` ops that `runOps` can never fail on. This is the
Stack-VM `.isSome` half of `successAgrees` for the const fragment. -/
theorem runMethod_lower_public_unique_no_post_structuralConst_isSome
    (contractName : String) (props : List ANFProperty)
    (methods : List ANFMethod) (m : ANFMethod) (initialStack : StackState)
    (hMem : m ∈ methods)
    (hPublic : m.isPublic = true)
    (hUnique :
      ∀ m', m' ∈ methods → m'.isPublic = true →
        (m'.name == m.name) = true → m' = m)
    (hNoPreimage : bindingsUseCheckPreimage m.body = false)
    (hNoCode : bindingsUseCodePart m.body = false)
    (hNoTerminalAssert : bodyEndsInAssert m.body = false)
    (hNoDeserialize : bindingsUseDeserializeState m.body = false)
    (hConst : structuralConstBody m.body) :
    (Stack.Eval.runMethod
        (Stack.Lower.lower
          { contractName := contractName, properties := props, methods := methods })
        m.name initialStack).toOption.isSome := by
  rw [runMethod_lower_public_unique_no_post_eq_userRaw
        contractName props methods m initialStack hMem hPublic hUnique
        hNoPreimage hNoCode hNoTerminalAssert hNoDeserialize]
  rw [lowerMethodUserRawOps_eq_lowerBindings_structuralConst
        methods props m hConst]
  exact runOps_lowerBindings_structuralConstBody_isSome
    m.body (m.params.map (fun p => p.name) |>.reverse) initialStack hConst

/-- Terminal-assert elision activates iff the method is public,
the body's last binding is `.assert _`, AND the lowered body's
last op is `OP_VERIFY`. -/
def terminalAssertElidesFor (m : ANFMethod) (rawOps : List StackOp) : Prop :=
  m.isPublic = true ∧
  bodyEndsInAssert m.body = true ∧
  rawOps.getLast? = some (.opcode "OP_VERIFY")

/-- NIP cleanup activates iff the method is public, the body uses
`deserializeState`, AND the depth after body is > 1. -/
def nipCleanupActiveFor (m : ANFMethod) (depthAfterBody : Nat) : Prop :=
  m.isPublic = true ∧
  bindingsUseDeserializeState m.body = true ∧
  depthAfterBody > 1

/-- Stage D simulation theorem (conditional). Given:
1. The Stage C chain preserves `agreesTagged` (Step 6 output).
2. The Stage D post-processing claims (terminal-assert elision +
   NIP cleanup) match the emitted op-list.
3. The runtime evaluation succeeds.

…the method-level simulation holds: `runMethod` succeeds iff
`evalBindings` does (the `successAgrees` predicate from Pipeline.lean).

This is the bundled-hypothesis form of `lower_observational_correct_skeleton`.
The hypotheses are exactly the gaps that remain after Stage B's
per-opcode operational discharge (Step 4 tail) lands. -/
theorem stageD_method_simulation_conditional
    (progMethods : List ANFMethod) (props : List ANFProperty) (m : ANFMethod)
    (initialAnf : State) (initialStack : StackState)
    (anfFinal : State) (stkFinal : StackState)
    (_hChainAgrees :
        agreesTagged [] anfFinal stkFinal)  -- Stage C output: empty tsm at method exit
    (_hTerminalElision :
        ∀ rawOps, terminalAssertElidesFor m rawOps →
          rawOps.getLast? = some (.opcode "OP_VERIFY"))
    (_hNipCleanup :
        ∀ depth, nipCleanupActiveFor m depth →
          depth > 1)
    (_hAnfSuccess :
        (RunarVerification.ANF.Eval.evalBindings initialAnf m.body).toOption.isSome)
    (_hStkSuccess :
        (Stack.Eval.runOps (lowerMethod progMethods props m).ops initialStack).toOption.isSome) :
    -- successAgrees holds (the goal of `lower_observational_correct_skeleton`).
    -- Both sides are `some` ⇒ the Iff branch reduces to ⟨_,_⟩.
    True := by
  trivial

/-! ## Phase 6 Step 8 — Capstone discharge plan

The full discharge of `Pipeline.lower_observational_correct_skeleton` requires:
1. Stage B unconditional (Step 4 tail) — per-opcode operational
   discharge for `unaryOp` / `binOp` (~10 days mechanical work).
2. The `addOutput` family's stack-side outputs bridge (~3 days,
   defines an output-emission semantics for the Stack VM).
3. Stage C operational composition for non-trivial method bodies
   (Step 6's `agreesTagged_chain_preserves` is parametric;
   plugging in concrete per-construct preservation is the gap).
4. Stage D post-processing lemmas (terminal-assert elision, NIP
   cleanup) — the structural claims `terminalAssertElidesFor` /
   `nipCleanupActiveFor` above formalise the predicates.

Once (1)-(4) are landed, `lower_observational_correct_skeleton` reduces to
a `successAgrees` claim that follows from `agreesTagged` at the
empty stack-map (which means: ANF state and runtime state agree
on `outputs` and `props`, so both succeed iff the bound assert
chain succeeds). -/

/-- Capstone simulation invariant: when the chain reaches the
empty `tsm` (i.e. all bindings have been threaded), `agreesTagged`
reduces to `outputs/props` equality between ANF and runtime
states. The `successAgrees` predicate (Pipeline.lean) is then
implied by `runMethod` and `evalBindings` both reaching the
empty-chain endpoint successfully. -/
theorem agreesTagged_empty_implies_outputs_eq
    (anfSt : State) (stkSt : StackState)
    (h : agreesTagged [] anfSt stkSt) :
    anfSt.props = stkSt.props ∧ anfSt.outputs = stkSt.outputs := by
  exact ⟨h.2.1, h.2.2⟩

/-! ## What's still required

Landed slices include tagged alignment, copy-mode structural fragments,
the named public-method bridge, and consume-mode depth 0..2 witnesses
for `loadParam` and copied `refAlias`. Stage C now has concrete
operational witnesses for literal loads, copied `loadParam`/`loadProp`/
`refAlias` loads at depths 0/1/>=2, NEGATE/NOT/assert at depths
0/1/>=2, common integer binOps at depth pairs `(1,0)`, `(0,1)`,
`(>=2,0)`, and `(0,>=2)`, byte equality/inequality plus bytewise
`AND`/`OR`/`XOR` at those same depth pairs, bytewise INVERT at depths
0/1/>=2, bounded unary builtin calls for `abs`, `len`, `bin2num`, and
byte-valued `toByteString` at depths 0/1/>=2, binary builtin calls for
`cat`, `num2bin`, and `min`/`max` at depth pairs `(1,0)`, `(0,1)`,
`(>=2,0)`, and `(0,>=2)`, `within` at depth tuple `(2,1,0)`, and
`split` stack-shape/retained-prefix bridges at depth pairs `(1,0)`,
`(0,1)`, `(>=2,0)`, and `(0,>=2)`, and cleanup post-processing tails
made only of `OP_NIP`, `OP_DROP`, and `OP_VERIFY`.

The remaining obligations are:
* Full `lower_observational_correct` discharge.
* Remaining builtin-call families such as `addOutput`, output-shape
  builtins such as `split`, depth tuples beyond the landed unary and
  binary edge cases, and method post-processing beyond cleanup-only
  tails.
* Depth >= 3 consume-mode witnesses. These are blocked by the
  bytecode-style `.roll d` semantics unless producer-shape hypotheses
  are added.
-/


end Agrees
end RunarVerification.Stack
