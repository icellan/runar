import RunarVerification.Stack.Agrees.Core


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

/-! ## Phase 7.6 — Operational discharge (per-binding witness for `simpleStepRel`)

For each constructor in the SimpleANF subset, we prove a per-binding
"witness" theorem of the form

  let (ops, _) := lowerValue (untagSm tsm) bn value
  runOps ops stkSt = .ok stkSt' ∧
  simpleStepRel ⟨bn, value, none⟩ tsm anfSt stkSt
                tsm' (anfSt.addBinding bn val) stkSt'

i.e. running the lowered ops produces a runtime state that, paired
with the natural ANF post-state (anfSt + new binding), satisfies
`simpleStepRel`. Combined with the predicate-side
`simpleStepRel_preserves` and the chain-induction
`agreesTagged_chain_preserves`, these witnesses discharge Stage C
for SimpleANF binding lists on the runtime side.

The ANF-side witness (`evalValue anfSt value = .ok (val, anfSt)`)
is provable but requires deriving equation lemmas for the recursive
`evalValue` / `evalBindings` definitions — deferred to a future
"evalValue equation-lemma" pass that doesn't change the trust surface.

The list-level discharge (`runOps (lowerBindings sm body).1 stkSt`
witnesses `ChainRel simpleStepRel body ...`) follows by structural
induction on the body; we ship the per-constructor witnesses here
and the list-level composition as future work. -/

open Stack.Lower (lowerValue emitConst)

/-- Operational discharge for `loadConst .int`. -/
theorem stageC_simpleStep_loadConst_int
    (bn : String) (i : Int)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps (lowerValue (untagSm tsm) bn (.loadConst (.int i))).1 stkSt
      = .ok (stkSt.push (.vBigint i))
    ∧ simpleStepRel (.mk bn (.loadConst (.int i)) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBigint i))
                    (stkSt.push (.vBigint i)) := by
  refine ⟨?_, ?_⟩
  · show runOps [.push (.bigint i)] stkSt = .ok (stkSt.push (.vBigint i))
    exact Stack.Sim.run_push_bigint stkSt i
  · show freshIn bn (untagSm tsm) ∧
         (((bn, .binding) :: tsm) = (bn, .binding) :: tsm) ∧
         (anfSt.addBinding bn (.vBigint i) = anfSt.addBinding bn (.vBigint i)) ∧
         (stkSt.push (.vBigint i) = stkSt.push (.vBigint i))
    exact ⟨hFresh, rfl, rfl, rfl⟩

/-- Operational discharge for `loadConst .bool`. -/
theorem stageC_simpleStep_loadConst_bool
    (bn : String) (flag : Bool)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps (lowerValue (untagSm tsm) bn (.loadConst (.bool flag))).1 stkSt
      = .ok (stkSt.push (.vBool flag))
    ∧ simpleStepRel (.mk bn (.loadConst (.bool flag)) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBool flag))
                    (stkSt.push (.vBool flag)) := by
  refine ⟨?_, ?_⟩
  · show runOps [.push (.bool flag)] stkSt = .ok (stkSt.push (.vBool flag))
    exact Stack.Sim.run_push_bool stkSt flag
  · show freshIn bn (untagSm tsm) ∧
         (((bn, .binding) :: tsm) = (bn, .binding) :: tsm) ∧
         (anfSt.addBinding bn (.vBool flag) = anfSt.addBinding bn (.vBool flag)) ∧
         (stkSt.push (.vBool flag) = stkSt.push (.vBool flag))
    exact ⟨hFresh, rfl, rfl, rfl⟩

/-- Operational discharge for `loadConst .bytes`. -/
theorem stageC_simpleStep_loadConst_bytes
    (bn : String) (ba : ByteArray)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps (lowerValue (untagSm tsm) bn (.loadConst (.bytes ba))).1 stkSt
      = .ok (stkSt.push (.vBytes ba))
    ∧ simpleStepRel (.mk bn (.loadConst (.bytes ba)) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBytes ba))
                    (stkSt.push (.vBytes ba)) := by
  refine ⟨?_, ?_⟩
  · show runOps [.push (.bytes ba)] stkSt = .ok (stkSt.push (.vBytes ba))
    exact Stack.Sim.run_push_bytes stkSt ba
  · show freshIn bn (untagSm tsm) ∧
         (((bn, .binding) :: tsm) = (bn, .binding) :: tsm) ∧
         (anfSt.addBinding bn (.vBytes ba) = anfSt.addBinding bn (.vBytes ba)) ∧
         (stkSt.push (.vBytes ba) = stkSt.push (.vBytes ba))
    exact ⟨hFresh, rfl, rfl, rfl⟩

/-- Operational discharge for `loadConst .thisRef`. Stack unchanged;
ANF binds the synthetic `vThis` value. -/
theorem stageC_simpleStep_loadConst_thisRef
    (bn : String)
    (tsm : TaggedStackMap) (anfSt : State) (stkSt : StackState)
    (hFresh : freshIn bn (untagSm tsm)) :
    runOps (lowerValue (untagSm tsm) bn (.loadConst .thisRef)).1 stkSt = .ok stkSt
    ∧ simpleStepRel (.mk bn (.loadConst .thisRef) none) tsm anfSt stkSt
                    tsm
                    (anfSt.addBinding bn .vThis)
                    stkSt := by
  refine ⟨?_, ?_⟩
  · show runOps ([] : List StackOp) stkSt = .ok stkSt
    exact Stack.Sim.run_empty stkSt
  · show freshIn bn (untagSm tsm) ∧
         (tsm = tsm) ∧
         (anfSt.addBinding bn .vThis = anfSt.addBinding bn .vThis) ∧
         (stkSt = stkSt)
    exact ⟨hFresh, rfl, rfl, rfl⟩

/-! ### Phase 7.6 — Operational discharge for `loadParam` / `loadProp` /
`loadConst .refAlias` (depth-0 case)

Each emits `loadRef sm name`, which dispatches by depth. The
depth-0 case (n at top of sm) emits `[.dup]` — the most common
case in real code (just-bound temps used immediately by the next
binding). Uses `run_dup_nonEmpty` for the operational step and
`agreesTagged`-derived alignment to identify the loaded value. -/

private theorem loadRef_d0_op_run
    (n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (loadRef (untagSm ((n, k) :: tsm_rest)) n) stkSt = .ok (stkSt.push v) := by
  rw [hLoadRefShape]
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
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hVeq : topV = v := by
    rw [hLookup] at hHead; exact (Option.some.inj hHead).symm
  rw [← hVeq]
  exact Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk

/-- Operational discharge for `loadParam n` at depth 0. -/
theorem stageC_simpleStep_loadParam_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.loadParam n)).1 stkSt
      = .ok (stkSt.push v)
    ∧ simpleStepRel (.mk bn (.loadParam n) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn v)
                    (stkSt.push v) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm ((n, k) :: tsm_rest)) n) stkSt = .ok (stkSt.push v)
    exact loadRef_d0_op_run n k tsm_rest anfSt stkSt v hAgrees hLookup hLoadRefShape
  · refine ⟨?_, v, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `loadProp n` at depth 0. -/
theorem stageC_simpleStep_loadProp_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.loadProp n)).1 stkSt
      = .ok (stkSt.push v)
    ∧ simpleStepRel (.mk bn (.loadProp n) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn v)
                    (stkSt.push v) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm ((n, k) :: tsm_rest)) n) stkSt = .ok (stkSt.push v)
    exact loadRef_d0_op_run n k tsm_rest anfSt stkSt v hAgrees hLookup hLoadRefShape
  · refine ⟨?_, v, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `loadConst (.refAlias n)` at depth 0. -/
theorem stageC_simpleStep_loadConst_refAlias_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.loadConst (.refAlias n))).1 stkSt
      = .ok (stkSt.push v)
    ∧ simpleStepRel (.mk bn (.loadConst (.refAlias n)) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn v)
                    (stkSt.push v) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm ((n, k) :: tsm_rest)) n) stkSt = .ok (stkSt.push v)
    exact loadRef_d0_op_run n k tsm_rest anfSt stkSt v hAgrees hLookup hLoadRefShape
  · refine ⟨?_, v, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-! ### Phase 7.6 — Operational discharge for `unaryOp` (depth 0)

For `unaryOp op operand _` with operand at depth 0, the lowered
ops are `[.dup, .opcode <unaryOpcode op>]`. Stack progression:
`[v, ...]` → `[v, v, ...]` → `[op(v), v, ...]`. The discharge
chains `run_dup_nonEmpty` (load) with the per-opcode reduction. -/

private theorem runOps_loadThen_INVERT
    (loadOps : List StackOp) (stkSt : StackState) (b : ByteArray)
    (hLoadRun : runOps loadOps stkSt = .ok (stkSt.push (.vBytes b))) :
    runOps (loadOps ++ [.opcode "OP_INVERT"]) stkSt =
      .ok (stkSt.push (.vBytes (Stack.Eval.invertBytes b))) := by
  have hOpStk : (stkSt.push (.vBytes b)).stack = .vBytes b :: stkSt.stack := by
    unfold StackState.push
    rfl
  have hOp :
      runOpcode "OP_INVERT" (stkSt.push (.vBytes b)) =
        .ok ({stkSt.push (.vBytes b) with stack := stkSt.stack}.push
          (.vBytes (Stack.Eval.invertBytes b))) :=
    Stack.Sim.runOpcode_INVERT_bytes (stkSt.push (.vBytes b)) b stkSt.stack hOpStk
  have hPostEq :
      ({stkSt.push (.vBytes b) with stack := stkSt.stack}.push
        (.vBytes (Stack.Eval.invertBytes b)))
      = stkSt.push (.vBytes (Stack.Eval.invertBytes b)) := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOp
  exact runOps_loadThenOpcode_unconditional loadOps "OP_INVERT" stkSt
    (stkSt.push (.vBytes b))
    (stkSt.push (.vBytes (Stack.Eval.invertBytes b))) hLoadRun hOp

private theorem runOps_loadThen_BIN2NUM
    (loadOps : List StackOp) (stkSt : StackState) (b : ByteArray)
    (hLoadRun : runOps loadOps stkSt = .ok (stkSt.push (.vBytes b))) :
    runOps (loadOps ++ [.opcode "OP_BIN2NUM"]) stkSt =
      .ok (stkSt.push (.vBigint (decodeMinimalLE b))) := by
  have hOpStk : (stkSt.push (.vBytes b)).stack = .vBytes b :: stkSt.stack := by
    unfold StackState.push
    rfl
  have hOp :
      runOpcode "OP_BIN2NUM" (stkSt.push (.vBytes b)) =
        .ok ({stkSt.push (.vBytes b) with stack := stkSt.stack}.push
          (.vBigint (decodeMinimalLE b))) :=
    Stack.Sim.runOpcode_BIN2NUM_bytes (stkSt.push (.vBytes b)) b stkSt.stack hOpStk
  have hPostEq :
      ({stkSt.push (.vBytes b) with stack := stkSt.stack}.push
        (.vBigint (decodeMinimalLE b)))
      = stkSt.push (.vBigint (decodeMinimalLE b)) := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOp
  exact runOps_loadThenOpcode_unconditional loadOps "OP_BIN2NUM" stkSt
    (stkSt.push (.vBytes b))
    (stkSt.push (.vBigint (decodeMinimalLE b))) hLoadRun hOp

private theorem runOps_loadThen_ABS
    (loadOps : List StackOp) (stkSt : StackState) (i : Int)
    (hLoadRun : runOps loadOps stkSt = .ok (stkSt.push (.vBigint i))) :
    runOps (loadOps ++ [.opcode "OP_ABS"]) stkSt =
      .ok (stkSt.push (.vBigint i.natAbs)) := by
  have hOpStk : (stkSt.push (.vBigint i)).stack = .vBigint i :: stkSt.stack := by
    unfold StackState.push
    rfl
  have hOp :
      runOpcode "OP_ABS" (stkSt.push (.vBigint i)) =
        .ok ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push
          (.vBigint i.natAbs)) :=
    Stack.Sim.runOpcode_ABS_int (stkSt.push (.vBigint i)) i stkSt.stack hOpStk
  have hPostEq :
      ({stkSt.push (.vBigint i) with stack := stkSt.stack}.push (.vBigint i.natAbs))
      = stkSt.push (.vBigint i.natAbs) := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOp
  exact runOps_loadThenOpcode_unconditional loadOps "OP_ABS" stkSt
    (stkSt.push (.vBigint i)) (stkSt.push (.vBigint i.natAbs)) hLoadRun hOp

private theorem runOps_loadThen_SIZE_NIP
    (loadOps : List StackOp) (stkSt : StackState) (b : ByteArray)
    (hLoadRun : runOps loadOps stkSt = .ok (stkSt.push (.vBytes b))) :
    runOps (loadOps ++ [.opcode "OP_SIZE", .opcode "OP_NIP"]) stkSt =
      .ok (stkSt.push (.vBigint b.size)) := by
  have hLoadedStk : (stkSt.push (.vBytes b)).stack = .vBytes b :: stkSt.stack := by
    unfold StackState.push
    rfl
  have hSize :
      runOpcode "OP_SIZE" (stkSt.push (.vBytes b)) =
        .ok ((stkSt.push (.vBytes b)).push (.vBigint b.size)) :=
    Stack.Sim.runOpcode_SIZE_bytes (stkSt.push (.vBytes b)) b stkSt.stack hLoadedStk
  have hRunSize :
      runOps (loadOps ++ [.opcode "OP_SIZE"]) stkSt =
        .ok ((stkSt.push (.vBytes b)).push (.vBigint b.size)) :=
    runOps_loadThenOpcode_unconditional loadOps "OP_SIZE" stkSt
      (stkSt.push (.vBytes b))
      ((stkSt.push (.vBytes b)).push (.vBigint b.size))
      hLoadRun hSize
  let midSt : StackState := (stkSt.push (.vBytes b)).push (.vBigint b.size)
  have hMidStk :
      midSt.stack = .vBigint b.size :: .vBytes b :: stkSt.stack := by
    unfold midSt StackState.push
    rfl
  have hNip :
      runOpcode "OP_NIP" midSt =
        .ok { midSt with stack := .vBigint b.size :: stkSt.stack } :=
    Stack.Sim.runOpcode_NIP_deep midSt (.vBigint b.size) (.vBytes b) stkSt.stack hMidStk
  have hPostEq :
      { midSt with stack := .vBigint b.size :: stkSt.stack }
        = stkSt.push (.vBigint b.size) := by
    unfold midSt StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hNip
  have hSeq := runOps_loadThenOpcode_unconditional
    (loadOps ++ [.opcode "OP_SIZE"]) "OP_NIP" stkSt midSt
    (stkSt.push (.vBigint b.size)) hRunSize hNip
  simpa [List.append_assoc] using hSeq

/-- Operational discharge for `unaryOp "-" operand _` at depth 0
(emits `[.dup, .opcode "OP_NEGATE"]`). -/
theorem stageC_simpleStep_unaryOp_NEGATE_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (i : Int) (rt : Option String)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.unaryOp "-" n rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (-i)))
    ∧ simpleStepRel (.mk bn (.unaryOp "-" n rt) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBigint (-i)))
                    (stkSt.push (.vBigint (-i))) := by
  refine ⟨?_, ?_⟩
  · -- lowerValue for unaryOp emits `loadRef sm n ++ [.opcode <unaryOpcode op>]`.
    -- For op = "-", unaryOpcode = "OP_NEGATE".
    show runOps (loadRef (untagSm ((n, k) :: tsm_rest)) n ++ [.opcode "OP_NEGATE"]) stkSt
       = .ok (stkSt.push (.vBigint (-i)))
    -- Use the unconditional unaryOp NEGATE depth-0 lemma which already
    -- chains load + opcode and yields the post-state directly.
    have h := agreesTagged_unaryOp_NEGATE_d0_unconditional
                n k tsm_rest bn anfSt stkSt i hAgrees hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · refine ⟨?_, (.vBigint (-i)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `unaryOp "!" operand _` at depth 0
(emits `[.dup, .opcode "OP_NOT"]`). -/
theorem stageC_simpleStep_unaryOp_NOT_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : Bool) (rt : Option String)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool b))
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.unaryOp "!" n rt)).1 stkSt
      = .ok (stkSt.push (.vBool (!b)))
    ∧ simpleStepRel (.mk bn (.unaryOp "!" n rt) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBool (!b)))
                    (stkSt.push (.vBool (!b))) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm ((n, k) :: tsm_rest)) n ++ [.opcode "OP_NOT"]) stkSt
       = .ok (stkSt.push (.vBool (!b)))
    have h := agreesTagged_unaryOp_NOT_d0_unconditional
                n k tsm_rest bn anfSt stkSt b hAgrees hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · refine ⟨?_, (.vBool (!b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `unaryOp "~" operand _` at depth 0. -/
theorem stageC_simpleStep_unaryOp_INVERT_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray) (rt : Option String)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.unaryOp "~" n rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.Eval.invertBytes b)))
    ∧ simpleStepRel (.mk bn (.unaryOp "~" n rt) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBytes (Stack.Eval.invertBytes b)))
                    (stkSt.push (.vBytes (Stack.Eval.invertBytes b))) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm ((n, k) :: tsm_rest)) n ++ [.opcode "OP_INVERT"]) stkSt
       = .ok (stkSt.push (.vBytes (Stack.Eval.invertBytes b)))
    exact runOps_loadThen_INVERT
      (loadRef (untagSm ((n, k) :: tsm_rest)) n) stkSt b
      (loadRef_d0_op_run n k tsm_rest anfSt stkSt (.vBytes b)
        hAgrees hLookup hLoadRefShape)
  · refine ⟨?_, (.vBytes (Stack.Eval.invertBytes b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-! ### Phase 7.6 — Operational discharge for bounded builtins -/

/-- Operational discharge for builtin `abs(operand)` at depth 0
(emits `[.dup, .opcode "OP_ABS"]`). This is the first call-site witness
for the simple builtins whose ANF evaluator and stack opcode semantics
are both concrete. -/
theorem stageC_simpleStep_call_abs_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.call "abs" [n])).1 stkSt
      = .ok (stkSt.push (.vBigint i.natAbs))
    ∧ simpleStepRel (.mk bn (.call "abs" [n]) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBigint i.natAbs))
                    (stkSt.push (.vBigint i.natAbs)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.call "abs" [n])).1 =
          loadRef (untagSm ((n, k) :: tsm_rest)) n ++ [.opcode "OP_ABS"] := by
      simp [lowerValue, Stack.Sim.lowerArgs_singleton_fst, Stack.Lower.builtinOpcode]
    rw [hLower]
    have h := agreesTagged_unaryOp_ABS_d0_unconditional
                n k tsm_rest bn anfSt stkSt i hAgrees hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · refine ⟨?_, (.vBigint i.natAbs), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `len(operand)` at depth 0
(emits `[.dup, .opcode "OP_SIZE", .opcode "OP_NIP"]`). -/
theorem stageC_simpleStep_call_len_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.call "len" [n])).1 stkSt
      = .ok (stkSt.push (.vBigint b.size))
    ∧ simpleStepRel (.mk bn (.call "len" [n]) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBigint b.size))
                    (stkSt.push (.vBigint b.size)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.call "len" [n])).1 =
          loadRef (untagSm ((n, k) :: tsm_rest)) n
            ++ [.opcode "OP_SIZE", .opcode "OP_NIP"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_len (untagSm ((n, k) :: tsm_rest)) bn n)
    rw [hLower, hLoadRefShape]
    have hAlign : taggedStackAligned ((n, k) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
    have hStkShape : ∃ rest, stkSt.stack = .vBytes b :: rest := by
      match hCases : stkSt.stack with
      | [] =>
          rw [hCases] at hAlign
          unfold taggedStackAligned at hAlign
          exact absurd hAlign (by simp)
      | topV :: rest =>
          have hAt0 : lookupAnfByKind anfSt (n, k) = some topV := by
            rw [hCases] at hAlign
            unfold taggedStackAligned at hAlign
            exact hAlign.1
          have hVeq : topV = .vBytes b := by
            rw [hLookup] at hAt0
            exact (Option.some.inj hAt0).symm
          exact ⟨rest, by
            rw [hVeq]⟩
    obtain ⟨rest, hStk⟩ := hStkShape
    have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBytes b)) :=
      Stack.Sim.run_dup_nonEmpty stkSt (.vBytes b) rest hStk
    have hDupStk : (stkSt.push (.vBytes b)).stack = .vBytes b :: stkSt.stack := by
      unfold StackState.push
      rfl
    have hSize :
        runOpcode "OP_SIZE" (stkSt.push (.vBytes b)) =
          .ok ((stkSt.push (.vBytes b)).push (.vBigint b.size)) :=
      Stack.Sim.runOpcode_SIZE_bytes (stkSt.push (.vBytes b)) b stkSt.stack hDupStk
    have hRunSize :
        runOps ([.dup] ++ [.opcode "OP_SIZE"]) stkSt =
          .ok ((stkSt.push (.vBytes b)).push (.vBigint b.size)) :=
      runOps_loadThenOpcode_unconditional [.dup] "OP_SIZE" stkSt
        (stkSt.push (.vBytes b))
        ((stkSt.push (.vBytes b)).push (.vBigint b.size))
        hDup hSize
    have hRunSize' :
        runOps [.dup, .opcode "OP_SIZE"] stkSt =
          .ok ((stkSt.push (.vBytes b)).push (.vBigint b.size)) := by
      simpa using hRunSize
    let midSt : StackState := (stkSt.push (.vBytes b)).push (.vBigint b.size)
    have hMidStk :
        midSt.stack = .vBigint b.size :: .vBytes b :: stkSt.stack := by
      unfold midSt StackState.push
      rfl
    have hNip :
        runOpcode "OP_NIP" midSt =
          .ok { midSt with stack := .vBigint b.size :: stkSt.stack } :=
      Stack.Sim.runOpcode_NIP_deep midSt (.vBigint b.size) (.vBytes b) stkSt.stack hMidStk
    have hPostEq :
        { midSt with stack := .vBigint b.size :: stkSt.stack }
          = stkSt.push (.vBigint b.size) := by
      unfold midSt StackState.push
      cases stkSt
      simp
    rw [hPostEq] at hNip
    show runOps ([.dup, .opcode "OP_SIZE"] ++ [.opcode "OP_NIP"]) stkSt =
      .ok (stkSt.push (.vBigint b.size))
    exact runOps_loadThenOpcode_unconditional
      [.dup, .opcode "OP_SIZE"] "OP_NIP" stkSt midSt
      (stkSt.push (.vBigint b.size)) hRunSize' hNip
  · refine ⟨?_, (.vBigint b.size), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `bin2num(operand)` at depth 0. -/
theorem stageC_simpleStep_call_bin2num_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.call "bin2num" [n])).1 stkSt
      = .ok (stkSt.push (.vBigint (decodeMinimalLE b)))
    ∧ simpleStepRel (.mk bn (.call "bin2num" [n]) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBigint (decodeMinimalLE b)))
                    (stkSt.push (.vBigint (decodeMinimalLE b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.call "bin2num" [n])).1 =
          loadRef (untagSm ((n, k) :: tsm_rest)) n ++ [.opcode "OP_BIN2NUM"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_bin2num (untagSm ((n, k) :: tsm_rest)) bn n)
    rw [hLower]
    exact runOps_loadThen_BIN2NUM
      (loadRef (untagSm ((n, k) :: tsm_rest)) n) stkSt b
      (loadRef_d0_op_run n k tsm_rest anfSt stkSt (.vBytes b)
        hAgrees hLookup hLoadRefShape)
  · refine ⟨?_, (.vBigint (decodeMinimalLE b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `toByteString(operand)` at depth 0
when the operand is already byte-valued. -/
theorem stageC_simpleStep_call_toByteString_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.call "toByteString" [n])).1 stkSt
      = .ok (stkSt.push (.vBytes b))
    ∧ simpleStepRel (.mk bn (.call "toByteString" [n]) none)
                    ((n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBytes b))
                    (stkSt.push (.vBytes b)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.call "toByteString" [n])).1 =
          loadRef (untagSm ((n, k) :: tsm_rest)) n :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_toByteString (untagSm ((n, k) :: tsm_rest)) bn n)
    rw [hLower]
    exact loadRef_d0_op_run n k tsm_rest anfSt stkSt (.vBytes b)
      hAgrees hLookup hLoadRefShape
  · refine ⟨?_, (.vBytes b), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `min(left, right)` when `left` is at
depth 1 and `right` is at depth 0. -/
theorem stageC_simpleStep_call_min_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "min" [botName, topName])).1 stkSt
      = .ok (stkSt.push (.vBigint (min a b)))
    ∧ simpleStepRel (.mk bn (.call "min" [botName, topName]) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (min a b)))
        (stkSt.push (.vBigint (min a b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "min" [botName, topName])).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_MIN"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_min
          (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn botName topName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hAlign :
        taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                           anfSt stkSt.stack := hAgrees.1
    have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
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
      | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
    obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
    have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
      rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
    have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
      rw [hStk] at hAlign
      unfold taggedStackAligned at hAlign
      obtain ⟨_, hTail⟩ := hAlign
      unfold taggedStackAligned at hTail
      exact hTail.1
    have hVeqR : topV = .vBigint b := by
      rw [hLookupR] at hAt0; exact (Option.some.inj hAt0).symm
    have hVeqL : botV = .vBigint a := by
      rw [hLookupL] at hAt1; exact (Option.some.inj hAt1).symm
    have hOver1 : runOps [.over] stkSt = .ok (stkSt.push (.vBigint a)) := by
      have h := Stack.Sim.run_over_deep stkSt topV botV rest hStk
      rw [hVeqL] at h; exact h
    have hStk1 : (stkSt.push (.vBigint a)).stack
                  = .vBigint a :: topV :: botV :: rest := by
      unfold StackState.push; rw [hStk]
    have hOver2 :
        runOps [.over] (stkSt.push (.vBigint a))
        = .ok ((stkSt.push (.vBigint a)).push topV) :=
      Stack.Sim.run_over_deep (stkSt.push (.vBigint a))
        (.vBigint a) topV (botV :: rest) hStk1
    have hRunBoth : runOps [.over, .over] stkSt
        = .ok ((stkSt.push (.vBigint a)).push topV) := by
      show runOps ([.over] ++ [.over]) stkSt = _
      rw [runOps_append, hOver1]
      exact hOver2
    have hMidStk0 : ((stkSt.push (.vBigint a)).push topV).stack
                  = topV :: .vBigint a :: stkSt.stack := by
      unfold StackState.push; simp
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack
                  = .vBigint b :: .vBigint a :: stkSt.stack := by
      rw [hMidStk0, hVeqR]
    have hOpRun :
        runOpcode "OP_MIN" ((stkSt.push (.vBigint a)).push topV)
        = .ok ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
              (.vBigint (min a b))) :=
      Stack.Sim.runOpcode_MIN_intInt
        ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk
    have hPostEq :
        ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
            (.vBigint (min a b)))
        = stkSt.push (.vBigint (min a b)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOpRun
    show runOps ([.over, .over] ++ [.opcode "OP_MIN"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over, .over] "OP_MIN" stkSt
            ((stkSt.push (.vBigint a)).push topV) (stkSt.push (.vBigint (min a b)))
            hRunBoth hOpRun
  · refine ⟨?_, (.vBigint (min a b)), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `max(left, right)` when `left` is at
depth 1 and `right` is at depth 0. -/
theorem stageC_simpleStep_call_max_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "max" [botName, topName])).1 stkSt
      = .ok (stkSt.push (.vBigint (max a b)))
    ∧ simpleStepRel (.mk bn (.call "max" [botName, topName]) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (max a b)))
        (stkSt.push (.vBigint (max a b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "max" [botName, topName])).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_MAX"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_max
          (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn botName topName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hAlign :
        taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                           anfSt stkSt.stack := hAgrees.1
    have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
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
      | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
    obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
    have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
      rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
    have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
      rw [hStk] at hAlign
      unfold taggedStackAligned at hAlign
      obtain ⟨_, hTail⟩ := hAlign
      unfold taggedStackAligned at hTail
      exact hTail.1
    have hVeqR : topV = .vBigint b := by
      rw [hLookupR] at hAt0; exact (Option.some.inj hAt0).symm
    have hVeqL : botV = .vBigint a := by
      rw [hLookupL] at hAt1; exact (Option.some.inj hAt1).symm
    have hOver1 : runOps [.over] stkSt = .ok (stkSt.push (.vBigint a)) := by
      have h := Stack.Sim.run_over_deep stkSt topV botV rest hStk
      rw [hVeqL] at h; exact h
    have hStk1 : (stkSt.push (.vBigint a)).stack
                  = .vBigint a :: topV :: botV :: rest := by
      unfold StackState.push; rw [hStk]
    have hOver2 :
        runOps [.over] (stkSt.push (.vBigint a))
        = .ok ((stkSt.push (.vBigint a)).push topV) :=
      Stack.Sim.run_over_deep (stkSt.push (.vBigint a))
        (.vBigint a) topV (botV :: rest) hStk1
    have hRunBoth : runOps [.over, .over] stkSt
        = .ok ((stkSt.push (.vBigint a)).push topV) := by
      show runOps ([.over] ++ [.over]) stkSt = _
      rw [runOps_append, hOver1]
      exact hOver2
    have hMidStk0 : ((stkSt.push (.vBigint a)).push topV).stack
                  = topV :: .vBigint a :: stkSt.stack := by
      unfold StackState.push; simp
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack
                  = .vBigint b :: .vBigint a :: stkSt.stack := by
      rw [hMidStk0, hVeqR]
    have hOpRun :
        runOpcode "OP_MAX" ((stkSt.push (.vBigint a)).push topV)
        = .ok ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
              (.vBigint (max a b))) :=
      Stack.Sim.runOpcode_MAX_intInt
        ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk
    have hPostEq :
        ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push
            (.vBigint (max a b)))
        = stkSt.push (.vBigint (max a b)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOpRun
    show runOps ([.over, .over] ++ [.opcode "OP_MAX"]) stkSt = _
    exact runOps_loadThenOpcode_unconditional [.over, .over] "OP_MAX" stkSt
            ((stkSt.push (.vBigint a)).push topV) (stkSt.push (.vBigint (max a b)))
            hRunBoth hOpRun
  · refine ⟨?_, (.vBigint (max a b)), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `within(x, lo, hi)` when `hi`,
`lo`, and `x` occupy depths 0, 1, and 2 respectively. The three argument
loads are all structural depth-2 picks after each previous argument copy
has been pushed. -/
theorem stageC_simpleStep_call_within_d2d1d0
    (bn topName midName botName : String) (k_top k_mid k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (x lo hi : Int)
    (hAgrees :
      agreesTagged ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest)
        anfSt stkSt)
    (hLookupX : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint x))
    (hLookupLo : lookupAnfByKind anfSt (midName, k_mid) = some (.vBigint lo))
    (hLookupHi : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint hi))
    (hFresh : freshIn bn (topName :: midName :: botName :: untagSm tsm_rest))
    (hLoadXShape :
      loadRef
        (untagSm ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest))
        botName = [.pickStruct 2])
    (hLoadLoShape :
      loadRef
        ((untagSm
          ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest)).push
          botName)
        midName = [.pickStruct 2])
    (hLoadHiShape :
      loadRef
        (((untagSm
          ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest)).push
          botName).push midName)
        topName = [.pickStruct 2]) :
    runOps
        (lowerValue
          (untagSm ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest))
          bn (.call "within" [botName, midName, topName])).1 stkSt
      = .ok (stkSt.push (.vBool (decide (lo ≤ x ∧ x < hi))))
    ∧ simpleStepRel (.mk bn (.call "within" [botName, midName, topName]) none)
        ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (lo ≤ x ∧ x < hi))))
        (stkSt.push (.vBool (decide (lo ≤ x ∧ x < hi)))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue
          (untagSm ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest))
          bn (.call "within" [botName, midName, topName])).1 =
        loadRef
          (untagSm ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest))
          botName
          ++ loadRef
            ((untagSm
              ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest)).push
              botName)
            midName
          ++ loadRef
            (((untagSm
              ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest)).push
              botName).push midName)
            topName
          ++ [.opcode "OP_WITHIN"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_within
          (untagSm ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest))
          bn botName midName topName)
    rw [hLower, hLoadXShape, hLoadLoShape, hLoadHiShape]
    have hAlign :
        taggedStackAligned
          ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest)
          anfSt stkSt.stack := hAgrees.1
    have hStkShape : ∃ topV midV botV rest, stkSt.stack = topV :: midV :: botV :: rest := by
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
          obtain ⟨_, hTail1⟩ := hAlign
          unfold taggedStackAligned at hTail1
          obtain ⟨_, hTail2⟩ := hTail1
          unfold taggedStackAligned at hTail2
          exact absurd hTail2 (by simp)
      | topV :: midV :: botV :: rest => exact ⟨topV, midV, botV, rest, rfl⟩
    obtain ⟨topV, midV, botV, rest, hStk⟩ := hStkShape
    have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
      rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
    have hAt1 : lookupAnfByKind anfSt (midName, k_mid) = some midV := by
      rw [hStk] at hAlign
      unfold taggedStackAligned at hAlign
      obtain ⟨_, hTail⟩ := hAlign
      unfold taggedStackAligned at hTail
      exact hTail.1
    have hAt2 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
      rw [hStk] at hAlign
      unfold taggedStackAligned at hAlign
      obtain ⟨_, hTail1⟩ := hAlign
      unfold taggedStackAligned at hTail1
      obtain ⟨_, hTail2⟩ := hTail1
      unfold taggedStackAligned at hTail2
      exact hTail2.1
    have hVeqHi : topV = .vBigint hi := by
      rw [hLookupHi] at hAt0; exact (Option.some.inj hAt0).symm
    have hVeqLo : midV = .vBigint lo := by
      rw [hLookupLo] at hAt1; exact (Option.some.inj hAt1).symm
    have hVeqX : botV = .vBigint x := by
      rw [hLookupX] at hAt2; exact (Option.some.inj hAt2).symm
    have hLen1 : 2 < stkSt.stack.length := by
      rw [hStk]; simp
    have hPickAtX : stkSt.stack[2]! = .vBigint x := by
      rw [hStk, hVeqX]; simp
    have hPick1 : runOps [.pickStruct 2] stkSt = .ok (stkSt.push (.vBigint x)) :=
      Stack.Sim.run_pickStruct_at_depth stkSt 2 (.vBigint x) hLen1 hPickAtX
    have hStk1 : (stkSt.push (.vBigint x)).stack =
        .vBigint x :: topV :: midV :: botV :: rest := by
      unfold StackState.push
      rw [hStk]
    have hLen2 : 2 < (stkSt.push (.vBigint x)).stack.length := by
      rw [hStk1]; simp
    have hPickAtLo : (stkSt.push (.vBigint x)).stack[2]! = .vBigint lo := by
      rw [hStk1, hVeqLo]; simp
    have hPick2 :
        runOps [.pickStruct 2] (stkSt.push (.vBigint x)) =
          .ok ((stkSt.push (.vBigint x)).push (.vBigint lo)) :=
      Stack.Sim.run_pickStruct_at_depth
        (stkSt.push (.vBigint x)) 2 (.vBigint lo) hLen2 hPickAtLo
    have hStk2 : ((stkSt.push (.vBigint x)).push (.vBigint lo)).stack =
        .vBigint lo :: .vBigint x :: topV :: midV :: botV :: rest := by
      unfold StackState.push
      rw [hStk]
    have hLen3 : 2 < ((stkSt.push (.vBigint x)).push (.vBigint lo)).stack.length := by
      rw [hStk2]; simp
    have hPickAtHi :
        ((stkSt.push (.vBigint x)).push (.vBigint lo)).stack[2]! = .vBigint hi := by
      rw [hStk2, hVeqHi]; simp
    have hPick3 :
        runOps [.pickStruct 2] ((stkSt.push (.vBigint x)).push (.vBigint lo)) =
          .ok (((stkSt.push (.vBigint x)).push (.vBigint lo)).push (.vBigint hi)) :=
      Stack.Sim.run_pickStruct_at_depth
        ((stkSt.push (.vBigint x)).push (.vBigint lo)) 2 (.vBigint hi) hLen3 hPickAtHi
    have hRunLoads :
        runOps [.pickStruct 2, .pickStruct 2, .pickStruct 2] stkSt =
          .ok (((stkSt.push (.vBigint x)).push (.vBigint lo)).push (.vBigint hi)) := by
      show runOps ([.pickStruct 2] ++ [.pickStruct 2, .pickStruct 2]) stkSt = _
      rw [runOps_append, hPick1]
      show runOps ([.pickStruct 2] ++ [.pickStruct 2]) (stkSt.push (.vBigint x)) = _
      rw [runOps_append, hPick2]
      exact hPick3
    have hMidStk :
        (((stkSt.push (.vBigint x)).push (.vBigint lo)).push (.vBigint hi)).stack =
          .vBigint hi :: .vBigint lo :: .vBigint x :: stkSt.stack := by
      unfold StackState.push
      simp
    have hOpRun :
        runOpcode "OP_WITHIN"
          (((stkSt.push (.vBigint x)).push (.vBigint lo)).push (.vBigint hi))
        = .ok
            ({(((stkSt.push (.vBigint x)).push (.vBigint lo)).push (.vBigint hi))
                with stack := stkSt.stack}.push
              (.vBool (decide (lo ≤ x ∧ x < hi)))) :=
      Stack.Sim.runOpcode_WITHIN_intIntInt
        (((stkSt.push (.vBigint x)).push (.vBigint lo)).push (.vBigint hi))
        x lo hi stkSt.stack hMidStk
    have hPostEq :
        ({(((stkSt.push (.vBigint x)).push (.vBigint lo)).push (.vBigint hi))
            with stack := stkSt.stack}.push
          (.vBool (decide (lo ≤ x ∧ x < hi))))
        = stkSt.push (.vBool (decide (lo ≤ x ∧ x < hi))) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hOpRun
    show runOps ([.pickStruct 2, .pickStruct 2, .pickStruct 2] ++ [.opcode "OP_WITHIN"])
        stkSt = _
    exact runOps_loadThenOpcode_unconditional
      [.pickStruct 2, .pickStruct 2, .pickStruct 2] "OP_WITHIN" stkSt
      (((stkSt.push (.vBigint x)).push (.vBigint lo)).push (.vBigint hi))
      (stkSt.push (.vBool (decide (lo ≤ x ∧ x < hi))))
      hRunLoads hOpRun
  · refine ⟨?_, (.vBool (decide (lo ≤ x ∧ x < hi))), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (midName, k_mid) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-! ### Phase 7.6 — Operational discharge for `assert` (depth 0)

For `assert n` with operand at depth 0 (vBool true), the lowered
ops are `[.dup, .opcode "OP_VERIFY"]`. The depth-0 unconditional
Stage B lemma already chains load + opcode and yields the
post-state. -/

/-- Operational discharge for `assert n` at depth 0 (vBool true). -/
theorem stageC_simpleStep_assert_d0
    (bn n : String) (k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged ((n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool true))
    (hFresh : freshIn bn (n :: untagSm tsm_rest))
    (hLoadRefShape : loadRef (untagSm ((n, k) :: tsm_rest)) n = [.dup]) :
    runOps (lowerValue (untagSm ((n, k) :: tsm_rest)) bn (.assert n)).1 stkSt = .ok stkSt
    ∧ simpleStepRel (.mk bn (.assert n) none) ((n, k) :: tsm_rest) anfSt stkSt
                    ((n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBool true))
                    stkSt := by
  refine ⟨?_, ?_⟩
  · -- lowerValue for assert emits `loadRef sm n ++ [.opcode "OP_VERIFY"]`,
    -- with sm unchanged (assert returns the input sm, not sm.push bn).
    show runOps (loadRef (untagSm ((n, k) :: tsm_rest)) n ++ [.opcode "OP_VERIFY"]) stkSt
       = .ok stkSt
    have h := agreesTagged_assert_d0_unconditional
                n k tsm_rest bn anfSt stkSt hAgrees hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · show freshIn bn (untagSm ((n, k) :: tsm_rest)) ∧
         (((n, k) :: tsm_rest) = (n, k) :: tsm_rest) ∧
         (anfSt.addBinding bn (.vBool true) = anfSt.addBinding bn (.vBool true)) ∧
         (stkSt = stkSt)
    refine ⟨?_, rfl, rfl, rfl⟩
    unfold untagSm
    exact hFresh

/-! ### Phase 7.6.d — Operational discharge for `loadParam` / `loadProp` /
`loadConst .refAlias` (depth-1 case)

When the operand is at depth 1 of `sm`, `loadRef` emits `[.over]`
which copies depth-1 to top. Uses `run_over_deep` for the
operational step + alignment to identify the loaded value. -/

private theorem loadRef_d1_op_run
    (topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n) stkSt
      = .ok (stkSt.push v) := by
  rw [hLoadRefShape]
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
  have hAt1 : lookupAnfByKind anfSt (n, k) = some depth1V := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeq : depth1V = v := by
    rw [hLookup] at hAt1; exact (Option.some.inj hAt1).symm
  rw [← hVeq]
  exact Stack.Sim.run_over_deep stkSt topV depth1V rest hStk

/-- Operational discharge for `loadParam n` at depth 1. -/
theorem stageC_simpleStep_loadParam_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.loadParam n)).1 stkSt
      = .ok (stkSt.push v)
    ∧ simpleStepRel (.mk bn (.loadParam n) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn v)
                    (stkSt.push v) := by
  refine ⟨?_, ?_⟩
  · show runOps
            (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n) stkSt
          = .ok (stkSt.push v)
    exact loadRef_d1_op_run topName n k_top k tsm_rest anfSt stkSt v hAgrees hLookup hLoadRefShape
  · refine ⟨?_, v, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `loadProp n` at depth 1. -/
theorem stageC_simpleStep_loadProp_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.loadProp n)).1 stkSt
      = .ok (stkSt.push v)
    ∧ simpleStepRel (.mk bn (.loadProp n) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn v)
                    (stkSt.push v) := by
  refine ⟨?_, ?_⟩
  · show runOps
            (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n) stkSt
          = .ok (stkSt.push v)
    exact loadRef_d1_op_run topName n k_top k tsm_rest anfSt stkSt v hAgrees hLookup hLoadRefShape
  · refine ⟨?_, v, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `loadConst (.refAlias n)` at depth 1. -/
theorem stageC_simpleStep_loadConst_refAlias_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.loadConst (.refAlias n))).1 stkSt
      = .ok (stkSt.push v)
    ∧ simpleStepRel (.mk bn (.loadConst (.refAlias n)) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn v)
                    (stkSt.push v) := by
  refine ⟨?_, ?_⟩
  · show runOps
            (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n) stkSt
          = .ok (stkSt.push v)
    exact loadRef_d1_op_run topName n k_top k tsm_rest anfSt stkSt v hAgrees hLookup hLoadRefShape
  · refine ⟨?_, v, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `abs(operand)` at depth 1. -/
theorem stageC_simpleStep_call_abs_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.call "abs" [n])).1 stkSt
      = .ok (stkSt.push (.vBigint i.natAbs))
    ∧ simpleStepRel (.mk bn (.call "abs" [n]) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBigint i.natAbs))
                    (stkSt.push (.vBigint i.natAbs)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
          bn (.call "abs" [n])).1 =
          loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n
            ++ [.opcode "OP_ABS"] := by
      simp [lowerValue, Stack.Sim.lowerArgs_singleton_fst, Stack.Lower.builtinOpcode]
    rw [hLower]
    exact runOps_loadThen_ABS
      (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n) stkSt i
      (loadRef_d1_op_run topName n k_top k tsm_rest anfSt stkSt (.vBigint i)
        hAgrees hLookup hLoadRefShape)
  · refine ⟨?_, (.vBigint i.natAbs), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `len(operand)` at depth 1. -/
theorem stageC_simpleStep_call_len_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.call "len" [n])).1 stkSt
      = .ok (stkSt.push (.vBigint b.size))
    ∧ simpleStepRel (.mk bn (.call "len" [n]) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBigint b.size))
                    (stkSt.push (.vBigint b.size)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
          bn (.call "len" [n])).1 =
          loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n
            ++ [.opcode "OP_SIZE", .opcode "OP_NIP"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_len (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) bn n)
    rw [hLower]
    exact runOps_loadThen_SIZE_NIP
      (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n) stkSt b
      (loadRef_d1_op_run topName n k_top k tsm_rest anfSt stkSt (.vBytes b)
        hAgrees hLookup hLoadRefShape)
  · refine ⟨?_, (.vBigint b.size), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `bin2num(operand)` at depth 1. -/
theorem stageC_simpleStep_call_bin2num_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.call "bin2num" [n])).1 stkSt
      = .ok (stkSt.push (.vBigint (decodeMinimalLE b)))
    ∧ simpleStepRel (.mk bn (.call "bin2num" [n]) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBigint (decodeMinimalLE b)))
                    (stkSt.push (.vBigint (decodeMinimalLE b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
          bn (.call "bin2num" [n])).1 =
          loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n
            ++ [.opcode "OP_BIN2NUM"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_bin2num
          (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) bn n)
    rw [hLower]
    exact runOps_loadThen_BIN2NUM
      (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n) stkSt b
      (loadRef_d1_op_run topName n k_top k tsm_rest anfSt stkSt (.vBytes b)
        hAgrees hLookup hLoadRefShape)
  · refine ⟨?_, (.vBigint (decodeMinimalLE b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `toByteString(operand)` at depth 1
when the operand is already byte-valued. -/
theorem stageC_simpleStep_call_toByteString_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.call "toByteString" [n])).1 stkSt
      = .ok (stkSt.push (.vBytes b))
    ∧ simpleStepRel (.mk bn (.call "toByteString" [n]) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBytes b))
                    (stkSt.push (.vBytes b)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
          bn (.call "toByteString" [n])).1 =
          loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_toByteString
          (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) bn n)
    rw [hLower]
    exact loadRef_d1_op_run topName n k_top k tsm_rest anfSt stkSt (.vBytes b)
      hAgrees hLookup hLoadRefShape
  · refine ⟨?_, (.vBytes b), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `unaryOp "-" operand _` at depth 1. -/
theorem stageC_simpleStep_unaryOp_NEGATE_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (i : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.unaryOp "-" n rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (-i)))
    ∧ simpleStepRel (.mk bn (.unaryOp "-" n rt) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBigint (-i)))
                    (stkSt.push (.vBigint (-i))) := by
  refine ⟨?_, ?_⟩
  · show runOps
            (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n
              ++ [.opcode "OP_NEGATE"]) stkSt
          = .ok (stkSt.push (.vBigint (-i)))
    have h := agreesTagged_unaryOp_NEGATE_d1_unconditional
                topName n k_top k tsm_rest bn anfSt stkSt i hAgrees hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · refine ⟨?_, (.vBigint (-i)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `unaryOp "!" operand _` at depth 1. -/
theorem stageC_simpleStep_unaryOp_NOT_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : Bool) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool b))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.unaryOp "!" n rt)).1 stkSt
      = .ok (stkSt.push (.vBool (!b)))
    ∧ simpleStepRel (.mk bn (.unaryOp "!" n rt) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBool (!b)))
                    (stkSt.push (.vBool (!b))) := by
  refine ⟨?_, ?_⟩
  · show runOps
            (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n
              ++ [.opcode "OP_NOT"]) stkSt
          = .ok (stkSt.push (.vBool (!b)))
    have h := agreesTagged_unaryOp_NOT_d1_unconditional
                topName n k_top k tsm_rest bn anfSt stkSt b hAgrees hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · refine ⟨?_, (.vBool (!b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `unaryOp "~" operand _` at depth 1. -/
theorem stageC_simpleStep_unaryOp_INVERT_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.unaryOp "~" n rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.Eval.invertBytes b)))
    ∧ simpleStepRel (.mk bn (.unaryOp "~" n rt) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((bn, .binding) :: (topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBytes (Stack.Eval.invertBytes b)))
                    (stkSt.push (.vBytes (Stack.Eval.invertBytes b))) := by
  refine ⟨?_, ?_⟩
  · show runOps
            (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n
              ++ [.opcode "OP_INVERT"]) stkSt
          = .ok (stkSt.push (.vBytes (Stack.Eval.invertBytes b)))
    exact runOps_loadThen_INVERT
      (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n)
      stkSt b
      (loadRef_d1_op_run topName n k_top k tsm_rest anfSt stkSt (.vBytes b)
        hAgrees hLookup hLoadRefShape)
  · refine ⟨?_, (.vBytes (Stack.Eval.invertBytes b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `assert n` at depth 1 (vBool true). -/
theorem stageC_simpleStep_assert_d1
    (bn topName n : String) (k_top k : SlotKind) (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt)
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool true))
    (hFresh : freshIn bn (topName :: n :: untagSm tsm_rest))
    (hLoadRefShape :
        loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n = [.over]) :
    runOps (lowerValue (untagSm ((topName, k_top) :: (n, k) :: tsm_rest))
                       bn (.assert n)).1 stkSt = .ok stkSt
    ∧ simpleStepRel (.mk bn (.assert n) none)
                    ((topName, k_top) :: (n, k) :: tsm_rest) anfSt stkSt
                    ((topName, k_top) :: (n, k) :: tsm_rest)
                    (anfSt.addBinding bn (.vBool true))
                    stkSt := by
  refine ⟨?_, ?_⟩
  · show runOps
            (loadRef (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) n
              ++ [.opcode "OP_VERIFY"]) stkSt = .ok stkSt
    have h := agreesTagged_assert_d1_unconditional
                topName n k_top k tsm_rest bn anfSt stkSt hAgrees hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · show freshIn bn (untagSm ((topName, k_top) :: (n, k) :: tsm_rest)) ∧
         (((topName, k_top) :: (n, k) :: tsm_rest)
            = (topName, k_top) :: (n, k) :: tsm_rest) ∧
         (anfSt.addBinding bn (.vBool true) = anfSt.addBinding bn (.vBool true)) ∧
         (stkSt = stkSt)
    refine ⟨?_, rfl, rfl, rfl⟩
    unfold untagSm
    exact hFresh

/-! ### Phase 7.6.f — Operational discharge for depth ≥ 2

When the operand is at structural depth `d ≥ 2`, `loadRef` emits
`[.pickStruct d]`. Uses `run_pickStruct_at_depth` for the load
step + `taggedStackAligned_at_index` to identify the loaded value
at depth `d`. Each lemma is parameterised by an
`nthOpt d tsm = some (n, k)` witness. -/

private theorem loadRef_dge2_op_run
    (tsm : TaggedStackMap) (n : String) (k : SlotKind) (d : Nat)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (loadRef (untagSm tsm) n) stkSt = .ok (stkSt.push v) := by
  rw [hLoadRefShape]
  have hAlign : taggedStackAligned tsm anfSt stkSt.stack := hAgrees.1
  obtain ⟨v', hStkAt, hLookAt⟩ :=
    taggedStackAligned_at_index anfSt tsm stkSt.stack hAlign d (n, k) hAtDepth
  have hVeq : v' = v := by
    rw [hLookup] at hLookAt; exact (Option.some.inj hLookAt).symm
  rw [hVeq] at hStkAt
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = v := nthOpt_getElem!_default _ _ _ hStkAt
  exact Stack.Sim.run_pickStruct_at_depth stkSt d v hLen hStkBang

/-- Operational discharge for `loadParam n` at depth ≥ 2. -/
theorem stageC_simpleStep_loadParam_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.loadParam n)).1 stkSt
      = .ok (stkSt.push v)
    ∧ simpleStepRel (.mk bn (.loadParam n) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn v)
                    (stkSt.push v) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm tsm) n) stkSt = .ok (stkSt.push v)
    exact loadRef_dge2_op_run tsm n k d anfSt stkSt v hAgrees hAtDepth hLookup hLoadRefShape
  · exact ⟨hFresh, v, rfl, rfl, rfl⟩

/-- Operational discharge for `loadProp n` at depth ≥ 2. -/
theorem stageC_simpleStep_loadProp_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.loadProp n)).1 stkSt
      = .ok (stkSt.push v)
    ∧ simpleStepRel (.mk bn (.loadProp n) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn v)
                    (stkSt.push v) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm tsm) n) stkSt = .ok (stkSt.push v)
    exact loadRef_dge2_op_run tsm n k d anfSt stkSt v hAgrees hAtDepth hLookup hLoadRefShape
  · exact ⟨hFresh, v, rfl, rfl, rfl⟩

/-- Operational discharge for `loadConst (.refAlias n)` at depth ≥ 2. -/
theorem stageC_simpleStep_loadConst_refAlias_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (v : Value)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some v)
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.loadConst (.refAlias n))).1 stkSt
      = .ok (stkSt.push v)
    ∧ simpleStepRel (.mk bn (.loadConst (.refAlias n)) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn v)
                    (stkSt.push v) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm tsm) n) stkSt = .ok (stkSt.push v)
    exact loadRef_dge2_op_run tsm n k d anfSt stkSt v hAgrees hAtDepth hLookup hLoadRefShape
  · exact ⟨hFresh, v, rfl, rfl, rfl⟩

/-- Operational discharge for builtin `abs(operand)` at depth >= 2. -/
theorem stageC_simpleStep_call_abs_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (i : Int)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.call "abs" [n])).1 stkSt
      = .ok (stkSt.push (.vBigint i.natAbs))
    ∧ simpleStepRel (.mk bn (.call "abs" [n]) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBigint i.natAbs))
                    (stkSt.push (.vBigint i.natAbs)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm tsm) bn (.call "abs" [n])).1 =
          loadRef (untagSm tsm) n ++ [.opcode "OP_ABS"] := by
      simp [lowerValue, Stack.Sim.lowerArgs_singleton_fst, Stack.Lower.builtinOpcode]
    rw [hLower]
    exact runOps_loadThen_ABS (loadRef (untagSm tsm) n) stkSt i
      (loadRef_dge2_op_run tsm n k d anfSt stkSt (.vBigint i)
        hAgrees hAtDepth hLookup hLoadRefShape)
  · exact ⟨hFresh, (.vBigint i.natAbs), rfl, rfl, rfl⟩

/-- Operational discharge for builtin `len(operand)` at depth >= 2. -/
theorem stageC_simpleStep_call_len_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.call "len" [n])).1 stkSt
      = .ok (stkSt.push (.vBigint b.size))
    ∧ simpleStepRel (.mk bn (.call "len" [n]) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBigint b.size))
                    (stkSt.push (.vBigint b.size)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm tsm) bn (.call "len" [n])).1 =
          loadRef (untagSm tsm) n ++ [.opcode "OP_SIZE", .opcode "OP_NIP"] :=
      congrArg Prod.fst (Stack.Sim.lower_call_len (untagSm tsm) bn n)
    rw [hLower]
    exact runOps_loadThen_SIZE_NIP (loadRef (untagSm tsm) n) stkSt b
      (loadRef_dge2_op_run tsm n k d anfSt stkSt (.vBytes b)
        hAgrees hAtDepth hLookup hLoadRefShape)
  · exact ⟨hFresh, (.vBigint b.size), rfl, rfl, rfl⟩

/-- Operational discharge for builtin `bin2num(operand)` at depth >= 2. -/
theorem stageC_simpleStep_call_bin2num_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.call "bin2num" [n])).1 stkSt
      = .ok (stkSt.push (.vBigint (decodeMinimalLE b)))
    ∧ simpleStepRel (.mk bn (.call "bin2num" [n]) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBigint (decodeMinimalLE b)))
                    (stkSt.push (.vBigint (decodeMinimalLE b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm tsm) bn (.call "bin2num" [n])).1 =
          loadRef (untagSm tsm) n ++ [.opcode "OP_BIN2NUM"] :=
      congrArg Prod.fst (Stack.Sim.lower_call_bin2num (untagSm tsm) bn n)
    rw [hLower]
    exact runOps_loadThen_BIN2NUM (loadRef (untagSm tsm) n) stkSt b
      (loadRef_dge2_op_run tsm n k d anfSt stkSt (.vBytes b)
        hAgrees hAtDepth hLookup hLoadRefShape)
  · exact ⟨hFresh, (.vBigint (decodeMinimalLE b)), rfl, rfl, rfl⟩

/-- Operational discharge for builtin `toByteString(operand)` at depth ≥ 2
when the operand is already byte-valued. -/
theorem stageC_simpleStep_call_toByteString_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.call "toByteString" [n])).1 stkSt
      = .ok (stkSt.push (.vBytes b))
    ∧ simpleStepRel (.mk bn (.call "toByteString" [n]) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBytes b))
                    (stkSt.push (.vBytes b)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm tsm) bn (.call "toByteString" [n])).1 =
          loadRef (untagSm tsm) n :=
      congrArg Prod.fst (Stack.Sim.lower_call_toByteString (untagSm tsm) bn n)
    rw [hLower]
    exact loadRef_dge2_op_run tsm n k d anfSt stkSt (.vBytes b)
      hAgrees hAtDepth hLookup hLoadRefShape
  · exact ⟨hFresh, (.vBytes b), rfl, rfl, rfl⟩

/-- Operational discharge for `unaryOp "-" operand _` at depth ≥ 2. -/
theorem stageC_simpleStep_unaryOp_NEGATE_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (i : Int) (rt : Option String)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBigint i))
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.unaryOp "-" n rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (-i)))
    ∧ simpleStepRel (.mk bn (.unaryOp "-" n rt) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBigint (-i)))
                    (stkSt.push (.vBigint (-i))) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm tsm) n ++ [.opcode "OP_NEGATE"]) stkSt
       = .ok (stkSt.push (.vBigint (-i)))
    have h := agreesTagged_unaryOp_NEGATE_dge2_unconditional
                tsm n k d bn anfSt stkSt i hAgrees hAtDepth hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · exact ⟨hFresh, (.vBigint (-i)), rfl, rfl, rfl⟩

/-- Operational discharge for `unaryOp "!" operand _` at depth ≥ 2. -/
theorem stageC_simpleStep_unaryOp_NOT_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : Bool) (rt : Option String)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool b))
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.unaryOp "!" n rt)).1 stkSt
      = .ok (stkSt.push (.vBool (!b)))
    ∧ simpleStepRel (.mk bn (.unaryOp "!" n rt) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBool (!b)))
                    (stkSt.push (.vBool (!b))) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm tsm) n ++ [.opcode "OP_NOT"]) stkSt
       = .ok (stkSt.push (.vBool (!b)))
    have h := agreesTagged_unaryOp_NOT_dge2_unconditional
                tsm n k d bn anfSt stkSt b hAgrees hAtDepth hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · exact ⟨hFresh, (.vBool (!b)), rfl, rfl, rfl⟩

/-- Operational discharge for `unaryOp "~" operand _` at depth ≥ 2. -/
theorem stageC_simpleStep_unaryOp_INVERT_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (b : ByteArray) (rt : Option String)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBytes b))
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.unaryOp "~" n rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.Eval.invertBytes b)))
    ∧ simpleStepRel (.mk bn (.unaryOp "~" n rt) none) tsm anfSt stkSt
                    ((bn, .binding) :: tsm)
                    (anfSt.addBinding bn (.vBytes (Stack.Eval.invertBytes b)))
                    (stkSt.push (.vBytes (Stack.Eval.invertBytes b))) := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm tsm) n ++ [.opcode "OP_INVERT"]) stkSt
       = .ok (stkSt.push (.vBytes (Stack.Eval.invertBytes b)))
    exact runOps_loadThen_INVERT
      (loadRef (untagSm tsm) n) stkSt b
      (loadRef_dge2_op_run tsm n k d anfSt stkSt (.vBytes b)
        hAgrees hAtDepth hLookup hLoadRefShape)
  · exact ⟨hFresh, (.vBytes (Stack.Eval.invertBytes b)), rfl, rfl, rfl⟩

/-- Operational discharge for `assert n` at depth ≥ 2 (vBool true). -/
theorem stageC_simpleStep_assert_dge2
    (bn n : String) (k : SlotKind) (d : Nat) (tsm : TaggedStackMap)
    (anfSt : State) (stkSt : StackState)
    (hAgrees : agreesTagged tsm anfSt stkSt)
    (hAtDepth : nthOpt d tsm = some (n, k))
    (hLookup : lookupAnfByKind anfSt (n, k) = some (.vBool true))
    (hFresh : freshIn bn (untagSm tsm))
    (hLoadRefShape : loadRef (untagSm tsm) n = [.pickStruct d]) :
    runOps (lowerValue (untagSm tsm) bn (.assert n)).1 stkSt = .ok stkSt
    ∧ simpleStepRel (.mk bn (.assert n) none) tsm anfSt stkSt
                    tsm
                    (anfSt.addBinding bn (.vBool true))
                    stkSt := by
  refine ⟨?_, ?_⟩
  · show runOps (loadRef (untagSm tsm) n ++ [.opcode "OP_VERIFY"]) stkSt = .ok stkSt
    have h := agreesTagged_assert_dge2_unconditional
                tsm n k d bn anfSt stkSt hAgrees hAtDepth hLookup hFresh
    rw [hLoadRefShape]
    exact h.1
  · exact ⟨hFresh, rfl, rfl, rfl⟩

/-! ### Phase 7.6.g — Operational discharge for `binOp` at depth pair `(1, 0)`

The Stage B lemmas above already prove the concrete load/opcode
execution for the common binary shape where the left operand is one
slot below the right operand. The Stage C witnesses below connect
those operational results to `simpleStepRel`.
-/

theorem runOps_two_over_intOpcode_d1d0
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (opcode : String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hOpcode :
      ∀ topV,
        topV = .vBigint b →
        runOpcode opcode ((stkSt.push (.vBigint a)).push topV)
          = .ok ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push out)) :
    runOps [.over, .over, .opcode opcode] stkSt = .ok (stkSt.push out) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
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
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqR : topV = .vBigint b := by
    rw [hLookupR] at hAt0; exact (Option.some.inj hAt0).symm
  have hVeqL : botV = .vBigint a := by
    rw [hLookupL] at hAt1; exact (Option.some.inj hAt1).symm
  have hOver1 : runOps [.over] stkSt = .ok (stkSt.push (.vBigint a)) := by
    have h := Stack.Sim.run_over_deep stkSt topV botV rest hStk
    rw [hVeqL] at h; exact h
  have hStk1 : (stkSt.push (.vBigint a)).stack
                = .vBigint a :: topV :: botV :: rest := by
    unfold StackState.push; rw [hStk]
  have hOver2 :
      runOps [.over] (stkSt.push (.vBigint a))
      = .ok ((stkSt.push (.vBigint a)).push topV) :=
    Stack.Sim.run_over_deep (stkSt.push (.vBigint a))
      (.vBigint a) topV (botV :: rest) hStk1
  have hRunBoth : runOps [.over, .over] stkSt
      = .ok ((stkSt.push (.vBigint a)).push topV) := by
    show runOps ([.over] ++ [.over]) stkSt = _
    rw [runOps_append, hOver1]
    exact hOver2
  have hOpRun := hOpcode topV hVeqR
  have hPostEq :
      ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push out)
      = stkSt.push out := by
    unfold StackState.push; cases stkSt; simp
  rw [hPostEq] at hOpRun
  show runOps ([.over, .over] ++ [.opcode opcode]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.over, .over] opcode stkSt
          ((stkSt.push (.vBigint a)).push topV) (stkSt.push out)
          hRunBoth hOpRun

private theorem stageC_simpleStep_binOp_d1d0_core
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (op opcode : String) (rt : Option String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over])
    (hLower :
      (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        bn (.binOp op botName topName rt)).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode opcode])
    (hOpcode :
      ∀ topV,
        topV = .vBigint b →
        runOpcode opcode ((stkSt.push (.vBigint a)).push topV)
          = .ok ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push out)) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp op botName topName rt)).1 stkSt
      = .ok (stkSt.push out)
    ∧ simpleStepRel (.mk bn (.binOp op botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn out)
        (stkSt.push out) := by
  refine ⟨?_, ?_⟩
  · rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_two_over_intOpcode_d1d0
      topName botName k_top k_bot tsm_rest anfSt stkSt a b opcode out
      hAgrees hLookupL hLookupR hOpcode
  · refine ⟨?_, out, rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

private theorem runOps_dup_pickStruct2_intOpcode_d0d1
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (opcode : String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hOpcode :
      ∀ rightV,
        rightV = .vBigint b →
        runOpcode opcode ((stkSt.push (.vBigint a)).push rightV)
          = .ok ({((stkSt.push (.vBigint a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps [.dup, .pickStruct 2, .opcode opcode] stkSt = .ok (stkSt.push out) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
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
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqL : topV = .vBigint a := by
    rw [hLookupL] at hAt0; exact (Option.some.inj hAt0).symm
  have hVeqR : botV = .vBigint b := by
    rw [hLookupR] at hAt1; exact (Option.some.inj hAt1).symm
  have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBigint a)) := by
    have h := Stack.Sim.run_dup_nonEmpty stkSt topV (botV :: rest) hStk
    rw [hVeqL] at h
    exact h
  have hStk1 : (stkSt.push (.vBigint a)).stack =
      .vBigint a :: topV :: botV :: rest := by
    unfold StackState.push
    rw [hStk]
  have hLen : 2 < (stkSt.push (.vBigint a)).stack.length := by
    rw [hStk1]
    simp
  have hAt : (stkSt.push (.vBigint a)).stack[2]! = botV := by
    rw [hStk1]
    simp
  have hPick :
      runOps [.pickStruct 2] (stkSt.push (.vBigint a))
      = .ok ((stkSt.push (.vBigint a)).push botV) :=
    Stack.Sim.run_pickStruct_at_depth (stkSt.push (.vBigint a)) 2 botV hLen hAt
  have hRunBoth : runOps [.dup, .pickStruct 2] stkSt
      = .ok ((stkSt.push (.vBigint a)).push botV) := by
    show runOps ([.dup] ++ [.pickStruct 2]) stkSt = _
    rw [runOps_append, hDup]
    exact hPick
  have hOpRun := hOpcode botV hVeqR
  have hPostEq :
      ({((stkSt.push (.vBigint a)).push botV) with stack := stkSt.stack}.push out)
      = stkSt.push out := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.dup, .pickStruct 2] ++ [.opcode opcode]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.dup, .pickStruct 2] opcode stkSt
          ((stkSt.push (.vBigint a)).push botV) (stkSt.push out)
          hRunBoth hOpRun

theorem stageC_simpleStep_binOp_d0d1_core
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (op opcode : String) (rt : Option String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2])
    (hLower :
      (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        bn (.binOp op topName botName rt)).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
              botName
          ++ [.opcode opcode])
    (hOpcode :
      ∀ rightV,
        rightV = .vBigint b →
        runOpcode opcode ((stkSt.push (.vBigint a)).push rightV)
          = .ok ({((stkSt.push (.vBigint a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp op topName botName rt)).1 stkSt
      = .ok (stkSt.push out)
    ∧ simpleStepRel (.mk bn (.binOp op topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn out)
        (stkSt.push out) := by
  refine ⟨?_, ?_⟩
  · rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStruct2_intOpcode_d0d1
      topName botName k_top k_bot tsm_rest anfSt stkSt a b opcode out
      hAgrees hLookupL hLookupR hOpcode
  · refine ⟨?_, out, rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `min(left, right)` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_call_min_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "min" [topName, botName])).1 stkSt
      = .ok (stkSt.push (.vBigint (min a b)))
    ∧ simpleStepRel (.mk bn (.call "min" [topName, botName]) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (min a b)))
        (stkSt.push (.vBigint (min a b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "min" [topName, botName])).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
              botName
          ++ [.opcode "OP_MIN"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_min
          (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn topName botName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStruct2_intOpcode_d0d1
      topName botName k_top k_bot tsm_rest anfSt stkSt a b
      "OP_MIN" (.vBigint (min a b)) hAgrees hLookupL hLookupR
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
            .vBigint b :: .vBigint a :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_MIN_intInt
          ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBigint (min a b)), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `max(left, right)` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_call_max_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "max" [topName, botName])).1 stkSt
      = .ok (stkSt.push (.vBigint (max a b)))
    ∧ simpleStepRel (.mk bn (.call "max" [topName, botName]) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (max a b)))
        (stkSt.push (.vBigint (max a b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "max" [topName, botName])).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
              botName
          ++ [.opcode "OP_MAX"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_max
          (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn topName botName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStruct2_intOpcode_d0d1
      topName botName k_top k_bot tsm_rest anfSt stkSt a b
      "OP_MAX" (.vBigint (max a b)) hAgrees hLookupL hLookupR
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
            .vBigint b :: .vBigint a :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_MAX_intInt
          ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBigint (max a b)), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

private theorem runOps_dup_pickStructSucc_intOpcode_d0_dge2
    (topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (d : Nat) (opcode : String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hOpcode :
      ∀ rightV,
        rightV = .vBigint b →
        runOpcode opcode ((stkSt.push (.vBigint a)).push rightV)
          = .ok ({((stkSt.push (.vBigint a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps [.dup, .pickStruct (d + 1), .opcode opcode] stkSt = .ok (stkSt.push out) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hTopShape : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hTopShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hVeqL : topV = .vBigint a := by
    rw [hLookupL] at hAt0
    exact (Option.some.inj hAt0).symm
  obtain ⟨rightV, hStkAt, hRightAt⟩ :=
    taggedStackAligned_at_index anfSt ((topName, k_top) :: tsm_rest)
      stkSt.stack hAlign d (rightName, k_right) hAtDepth
  have hVeqR : rightV = .vBigint b := by
    rw [hLookupR] at hRightAt
    exact (Option.some.inj hRightAt).symm
  have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBigint a)) := by
    have h := Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk
    rw [hVeqL] at h
    exact h
  have hPushedNth :
      nthOpt (d + 1) (stkSt.push (.vBigint a)).stack = some rightV := by
    unfold StackState.push
    rw [nthOpt_succ_cons]
    exact hStkAt
  have hLen : d + 1 < (stkSt.push (.vBigint a)).stack.length :=
    nthOpt_lt_length _ _ _ hPushedNth
  have hAt : (stkSt.push (.vBigint a)).stack[d + 1]! = rightV :=
    nthOpt_getElem!_default _ _ _ hPushedNth
  have hPick :
      runOps [.pickStruct (d + 1)] (stkSt.push (.vBigint a))
      = .ok ((stkSt.push (.vBigint a)).push (.vBigint b)) := by
    have h := Stack.Sim.run_pickStruct_at_depth
      (stkSt.push (.vBigint a)) (d + 1) rightV hLen hAt
    rw [hVeqR] at h
    exact h
  have hRunBoth : runOps [.dup, .pickStruct (d + 1)] stkSt
      = .ok ((stkSt.push (.vBigint a)).push (.vBigint b)) := by
    show runOps ([.dup] ++ [.pickStruct (d + 1)]) stkSt = _
    rw [runOps_append, hDup]
    exact hPick
  have hOpRun := hOpcode (.vBigint b) rfl
  have hPostEq :
      ({((stkSt.push (.vBigint a)).push (.vBigint b)) with stack := stkSt.stack}.push out)
      = stkSt.push out := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.dup, .pickStruct (d + 1)] ++ [.opcode opcode]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.dup, .pickStruct (d + 1)] opcode stkSt
          ((stkSt.push (.vBigint a)).push (.vBigint b)) (stkSt.push out)
          hRunBoth hOpRun

theorem stageC_simpleStep_binOp_d0_dge2_core
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (d : Nat) (op opcode : String) (rt : Option String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)])
    (hLower :
      (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
        bn (.binOp op topName rightName rt)).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName
          ++ [.opcode opcode])
    (hOpcode :
      ∀ rightV,
        rightV = .vBigint b →
        runOpcode opcode ((stkSt.push (.vBigint a)).push rightV)
          = .ok ({((stkSt.push (.vBigint a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp op topName rightName rt)).1 stkSt
      = .ok (stkSt.push out)
    ∧ simpleStepRel (.mk bn (.binOp op topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn out)
        (stkSt.push out) := by
  refine ⟨?_, ?_⟩
  · rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStructSucc_intOpcode_d0_dge2
      topName rightName k_top k_right tsm_rest anfSt stkSt a b d opcode out
      hAgrees hAtDepth hLookupL hLookupR hOpcode
  · refine ⟨?_, out, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

private theorem runOps_dup_pickStructSucc_bytesOpcode_d0_dge2
    (topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (d : Nat) (opcode : String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBytes b))
    (hOpcode :
      ∀ rightV,
        rightV = .vBytes b →
        runOpcode opcode ((stkSt.push (.vBytes a)).push rightV)
          = .ok ({((stkSt.push (.vBytes a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps [.dup, .pickStruct (d + 1), .opcode opcode] stkSt = .ok (stkSt.push out) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hTopShape : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hTopShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hVeqL : topV = .vBytes a := by
    rw [hLookupL] at hAt0
    exact (Option.some.inj hAt0).symm
  obtain ⟨rightV, hStkAt, hRightAt⟩ :=
    taggedStackAligned_at_index anfSt ((topName, k_top) :: tsm_rest)
      stkSt.stack hAlign d (rightName, k_right) hAtDepth
  have hVeqR : rightV = .vBytes b := by
    rw [hLookupR] at hRightAt
    exact (Option.some.inj hRightAt).symm
  have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBytes a)) := by
    have h := Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk
    rw [hVeqL] at h
    exact h
  have hPushedNth :
      nthOpt (d + 1) (stkSt.push (.vBytes a)).stack = some rightV := by
    unfold StackState.push
    rw [nthOpt_succ_cons]
    exact hStkAt
  have hLen : d + 1 < (stkSt.push (.vBytes a)).stack.length :=
    nthOpt_lt_length _ _ _ hPushedNth
  have hAt : (stkSt.push (.vBytes a)).stack[d + 1]! = rightV :=
    nthOpt_getElem!_default _ _ _ hPushedNth
  have hPick :
      runOps [.pickStruct (d + 1)] (stkSt.push (.vBytes a))
      = .ok ((stkSt.push (.vBytes a)).push (.vBytes b)) := by
    have h := Stack.Sim.run_pickStruct_at_depth
      (stkSt.push (.vBytes a)) (d + 1) rightV hLen hAt
    rw [hVeqR] at h
    exact h
  have hRunBoth : runOps [.dup, .pickStruct (d + 1)] stkSt
      = .ok ((stkSt.push (.vBytes a)).push (.vBytes b)) := by
    show runOps ([.dup] ++ [.pickStruct (d + 1)]) stkSt = _
    rw [runOps_append, hDup]
    exact hPick
  have hOpRun := hOpcode (.vBytes b) rfl
  have hPostEq :
      ({((stkSt.push (.vBytes a)).push (.vBytes b)) with stack := stkSt.stack}.push out)
      = stkSt.push out := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.dup, .pickStruct (d + 1)] ++ [.opcode opcode]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.dup, .pickStruct (d + 1)] opcode stkSt
          ((stkSt.push (.vBytes a)).push (.vBytes b)) (stkSt.push out)
          hRunBoth hOpRun

theorem stageC_simpleStep_binOp_bytes_d0_dge2_core
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (d : Nat) (op opcode : String) (rt : Option String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)])
    (hLower :
      (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
        bn (.binOp op topName rightName rt)).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName
          ++ [.opcode opcode])
    (hOpcode :
      ∀ rightV,
        rightV = .vBytes b →
        runOpcode opcode ((stkSt.push (.vBytes a)).push rightV)
          = .ok ({((stkSt.push (.vBytes a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp op topName rightName rt)).1 stkSt
      = .ok (stkSt.push out)
    ∧ simpleStepRel (.mk bn (.binOp op topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn out)
        (stkSt.push out) := by
  refine ⟨?_, ?_⟩
  · rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStructSucc_bytesOpcode_d0_dge2
      topName rightName k_top k_right tsm_rest anfSt stkSt a b d opcode out
      hAgrees hAtDepth hLookupL hLookupR hOpcode
  · refine ⟨?_, out, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

private theorem runOps_dup_pickStruct2_bytesOpcode_d0d1
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (opcode : String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes b))
    (hOpcode :
      ∀ rightV,
        rightV = .vBytes b →
        runOpcode opcode ((stkSt.push (.vBytes a)).push rightV)
          = .ok ({((stkSt.push (.vBytes a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps [.dup, .pickStruct 2, .opcode opcode] stkSt = .ok (stkSt.push out) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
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
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqL : topV = .vBytes a := by
    rw [hLookupL] at hAt0; exact (Option.some.inj hAt0).symm
  have hVeqR : botV = .vBytes b := by
    rw [hLookupR] at hAt1; exact (Option.some.inj hAt1).symm
  have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBytes a)) := by
    have h := Stack.Sim.run_dup_nonEmpty stkSt topV (botV :: rest) hStk
    rw [hVeqL] at h
    exact h
  have hStk1 : (stkSt.push (.vBytes a)).stack =
      .vBytes a :: topV :: botV :: rest := by
    unfold StackState.push
    rw [hStk]
  have hLen : 2 < (stkSt.push (.vBytes a)).stack.length := by
    rw [hStk1]
    simp
  have hAt : (stkSt.push (.vBytes a)).stack[2]! = botV := by
    rw [hStk1]
    simp
  have hPick :
      runOps [.pickStruct 2] (stkSt.push (.vBytes a))
      = .ok ((stkSt.push (.vBytes a)).push botV) :=
    Stack.Sim.run_pickStruct_at_depth (stkSt.push (.vBytes a)) 2 botV hLen hAt
  have hRunBoth : runOps [.dup, .pickStruct 2] stkSt
      = .ok ((stkSt.push (.vBytes a)).push botV) := by
    show runOps ([.dup] ++ [.pickStruct 2]) stkSt = _
    rw [runOps_append, hDup]
    exact hPick
  have hOpRun := hOpcode botV hVeqR
  have hPostEq :
      ({((stkSt.push (.vBytes a)).push botV) with stack := stkSt.stack}.push out)
      = stkSt.push out := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.dup, .pickStruct 2] ++ [.opcode opcode]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.dup, .pickStruct 2] opcode stkSt
          ((stkSt.push (.vBytes a)).push botV) (stkSt.push out)
          hRunBoth hOpRun

theorem stageC_simpleStep_binOp_bytes_d0d1_core
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (op opcode : String) (rt : Option String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2])
    (hLower :
      (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        bn (.binOp op topName botName rt)).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
              botName
          ++ [.opcode opcode])
    (hOpcode :
      ∀ rightV,
        rightV = .vBytes b →
        runOpcode opcode ((stkSt.push (.vBytes a)).push rightV)
          = .ok ({((stkSt.push (.vBytes a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp op topName botName rt)).1 stkSt
      = .ok (stkSt.push out)
    ∧ simpleStepRel (.mk bn (.binOp op topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn out)
        (stkSt.push out) := by
  refine ⟨?_, ?_⟩
  · rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStruct2_bytesOpcode_d0d1
      topName botName k_top k_bot tsm_rest anfSt stkSt a b opcode out
      hAgrees hLookupL hLookupR hOpcode
  · refine ⟨?_, out, rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

private theorem runOps_pickStruct_over_intOpcode_dge2_d0
    (topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (d : Nat) (opcode : String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hOpcode :
      ∀ rightV,
        rightV = .vBigint b →
        runOpcode opcode ((stkSt.push (.vBigint a)).push rightV)
          = .ok ({((stkSt.push (.vBigint a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps [.pickStruct d, .over, .opcode opcode] stkSt = .ok (stkSt.push out) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hTopShape : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hTopShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hVeqR : topV = .vBigint b := by
    rw [hLookupR] at hAt0
    exact (Option.some.inj hAt0).symm
  obtain ⟨leftV, hStkAt, hLeftAt⟩ :=
    taggedStackAligned_at_index anfSt ((topName, k_top) :: tsm_rest)
      stkSt.stack hAlign d (leftName, k_left) hAtDepth
  have hVeqL : leftV = .vBigint a := by
    rw [hLookupL] at hLeftAt
    exact (Option.some.inj hLeftAt).symm
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = leftV :=
    nthOpt_getElem!_default _ _ _ hStkAt
  have hPick :
      runOps [.pickStruct d] stkSt = .ok (stkSt.push (.vBigint a)) := by
    have h := Stack.Sim.run_pickStruct_at_depth stkSt d leftV hLen hStkBang
    rw [hVeqL] at h
    exact h
  have hStk1 : (stkSt.push (.vBigint a)).stack = .vBigint a :: topV :: rest := by
    unfold StackState.push
    rw [hStk]
  have hOver :
      runOps [.over] (stkSt.push (.vBigint a))
      = .ok ((stkSt.push (.vBigint a)).push topV) :=
    Stack.Sim.run_over_deep (stkSt.push (.vBigint a))
      (.vBigint a) topV rest hStk1
  have hRunBoth : runOps [.pickStruct d, .over] stkSt
      = .ok ((stkSt.push (.vBigint a)).push topV) := by
    show runOps ([.pickStruct d] ++ [.over]) stkSt = _
    rw [runOps_append, hPick]
    exact hOver
  have hOpRun := hOpcode topV hVeqR
  have hPostEq :
      ({((stkSt.push (.vBigint a)).push topV) with stack := stkSt.stack}.push out)
      = stkSt.push out := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.pickStruct d, .over] ++ [.opcode opcode]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.pickStruct d, .over] opcode stkSt
          ((stkSt.push (.vBigint a)).push topV) (stkSt.push out)
          hRunBoth hOpRun

theorem stageC_simpleStep_binOp_dge2_d0_core
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (d : Nat) (op opcode : String) (rt : Option String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over])
    (hLower :
      (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
        bn (.binOp op leftName topName rt)).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName
          ++ [.opcode opcode])
    (hOpcode :
      ∀ rightV,
        rightV = .vBigint b →
        runOpcode opcode ((stkSt.push (.vBigint a)).push rightV)
          = .ok ({((stkSt.push (.vBigint a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp op leftName topName rt)).1 stkSt
      = .ok (stkSt.push out)
    ∧ simpleStepRel (.mk bn (.binOp op leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn out)
        (stkSt.push out) := by
  refine ⟨?_, ?_⟩
  · rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_pickStruct_over_intOpcode_dge2_d0
      topName leftName k_top k_left tsm_rest anfSt stkSt a b d opcode out
      hAgrees hAtDepth hLookupL hLookupR hOpcode
  · refine ⟨?_, out, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `min(left, right)` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_call_min_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName =
        [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "min" [leftName, topName])).1 stkSt
      = .ok (stkSt.push (.vBigint (min a b)))
    ∧ simpleStepRel (.mk bn (.call "min" [leftName, topName]) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (min a b)))
        (stkSt.push (.vBigint (min a b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "min" [leftName, topName])).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName
          ++ [.opcode "OP_MIN"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_min
          (untagSm ((topName, k_top) :: tsm_rest)) bn leftName topName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_pickStruct_over_intOpcode_dge2_d0
      topName leftName k_top k_left tsm_rest anfSt stkSt a b d "OP_MIN"
      (.vBigint (min a b)) hAgrees hAtDepth hLookupL hLookupR
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
            .vBigint b :: .vBigint a :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_MIN_intInt
          ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBigint (min a b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `min(left, right)` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_call_min_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "min" [topName, rightName])).1 stkSt
      = .ok (stkSt.push (.vBigint (min a b)))
    ∧ simpleStepRel (.mk bn (.call "min" [topName, rightName]) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (min a b)))
        (stkSt.push (.vBigint (min a b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "min" [topName, rightName])).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName
          ++ [.opcode "OP_MIN"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_min
          (untagSm ((topName, k_top) :: tsm_rest)) bn topName rightName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStructSucc_intOpcode_d0_dge2
      topName rightName k_top k_right tsm_rest anfSt stkSt a b d "OP_MIN"
      (.vBigint (min a b)) hAgrees hAtDepth hLookupL hLookupR
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
            .vBigint b :: .vBigint a :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_MIN_intInt
          ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBigint (min a b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `max(left, right)` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_call_max_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName =
        [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "max" [leftName, topName])).1 stkSt
      = .ok (stkSt.push (.vBigint (max a b)))
    ∧ simpleStepRel (.mk bn (.call "max" [leftName, topName]) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (max a b)))
        (stkSt.push (.vBigint (max a b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "max" [leftName, topName])).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName
          ++ [.opcode "OP_MAX"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_max
          (untagSm ((topName, k_top) :: tsm_rest)) bn leftName topName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_pickStruct_over_intOpcode_dge2_d0
      topName leftName k_top k_left tsm_rest anfSt stkSt a b d "OP_MAX"
      (.vBigint (max a b)) hAgrees hAtDepth hLookupL hLookupR
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
            .vBigint b :: .vBigint a :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_MAX_intInt
          ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBigint (max a b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `max(left, right)` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_call_max_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "max" [topName, rightName])).1 stkSt
      = .ok (stkSt.push (.vBigint (max a b)))
    ∧ simpleStepRel (.mk bn (.call "max" [topName, rightName]) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (max a b)))
        (stkSt.push (.vBigint (max a b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "max" [topName, rightName])).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName
          ++ [.opcode "OP_MAX"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_max
          (untagSm ((topName, k_top) :: tsm_rest)) bn topName rightName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStructSucc_intOpcode_d0_dge2
      topName rightName k_top k_right tsm_rest anfSt stkSt a b d "OP_MAX"
      (.vBigint (max a b)) hAgrees hAtDepth hLookupL hLookupR
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
            .vBigint b :: .vBigint a :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_MAX_intInt
          ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBigint (max a b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

private theorem runOps_pickStruct_over_bytesOpcode_dge2_d0
    (topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (d : Nat) (opcode : String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hOpcode :
      ∀ rightV,
        rightV = .vBytes b →
        runOpcode opcode ((stkSt.push (.vBytes a)).push rightV)
          = .ok ({((stkSt.push (.vBytes a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps [.pickStruct d, .over, .opcode opcode] stkSt = .ok (stkSt.push out) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hTopShape : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hTopShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hVeqR : topV = .vBytes b := by
    rw [hLookupR] at hAt0
    exact (Option.some.inj hAt0).symm
  obtain ⟨leftV, hStkAt, hLeftAt⟩ :=
    taggedStackAligned_at_index anfSt ((topName, k_top) :: tsm_rest)
      stkSt.stack hAlign d (leftName, k_left) hAtDepth
  have hVeqL : leftV = .vBytes a := by
    rw [hLookupL] at hLeftAt
    exact (Option.some.inj hLeftAt).symm
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = leftV :=
    nthOpt_getElem!_default _ _ _ hStkAt
  have hPick :
      runOps [.pickStruct d] stkSt = .ok (stkSt.push (.vBytes a)) := by
    have h := Stack.Sim.run_pickStruct_at_depth stkSt d leftV hLen hStkBang
    rw [hVeqL] at h
    exact h
  have hStk1 : (stkSt.push (.vBytes a)).stack = .vBytes a :: topV :: rest := by
    unfold StackState.push
    rw [hStk]
  have hOver :
      runOps [.over] (stkSt.push (.vBytes a))
      = .ok ((stkSt.push (.vBytes a)).push topV) :=
    Stack.Sim.run_over_deep (stkSt.push (.vBytes a))
      (.vBytes a) topV rest hStk1
  have hRunBoth : runOps [.pickStruct d, .over] stkSt
      = .ok ((stkSt.push (.vBytes a)).push topV) := by
    show runOps ([.pickStruct d] ++ [.over]) stkSt = _
    rw [runOps_append, hPick]
    exact hOver
  have hOpRun := hOpcode topV hVeqR
  have hPostEq :
      ({((stkSt.push (.vBytes a)).push topV) with stack := stkSt.stack}.push out)
      = stkSt.push out := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.pickStruct d, .over] ++ [.opcode opcode]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.pickStruct d, .over] opcode stkSt
          ((stkSt.push (.vBytes a)).push topV) (stkSt.push out)
          hRunBoth hOpRun

theorem stageC_simpleStep_binOp_bytes_dge2_d0_core
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (d : Nat) (op opcode : String) (rt : Option String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over])
    (hLower :
      (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
        bn (.binOp op leftName topName rt)).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName
          ++ [.opcode opcode])
    (hOpcode :
      ∀ rightV,
        rightV = .vBytes b →
        runOpcode opcode ((stkSt.push (.vBytes a)).push rightV)
          = .ok ({((stkSt.push (.vBytes a)).push rightV) with stack := stkSt.stack}.push out)) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp op leftName topName rt)).1 stkSt
      = .ok (stkSt.push out)
    ∧ simpleStepRel (.mk bn (.binOp op leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn out)
        (stkSt.push out) := by
  refine ⟨?_, ?_⟩
  · rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_pickStruct_over_bytesOpcode_dge2_d0
      topName leftName k_top k_left tsm_rest anfSt stkSt a b d opcode out
      hAgrees hAtDepth hLookupL hLookupR hOpcode
  · refine ⟨?_, out, rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

private theorem runOps_two_over_bytesOpcode_d1d0
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (opcode : String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hOpcode :
      ∀ topV,
        topV = .vBytes b →
        runOpcode opcode ((stkSt.push (.vBytes a)).push topV)
          = .ok ({((stkSt.push (.vBytes a)).push topV) with stack := stkSt.stack}.push out)) :
    runOps [.over, .over, .opcode opcode] stkSt = .ok (stkSt.push out) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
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
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqR : topV = .vBytes b := by
    rw [hLookupR] at hAt0; exact (Option.some.inj hAt0).symm
  have hVeqL : botV = .vBytes a := by
    rw [hLookupL] at hAt1; exact (Option.some.inj hAt1).symm
  have hOver1 : runOps [.over] stkSt = .ok (stkSt.push (.vBytes a)) := by
    have h := Stack.Sim.run_over_deep stkSt topV botV rest hStk
    rw [hVeqL] at h; exact h
  have hStk1 : (stkSt.push (.vBytes a)).stack
                = .vBytes a :: topV :: botV :: rest := by
    unfold StackState.push; rw [hStk]
  have hOver2 :
      runOps [.over] (stkSt.push (.vBytes a))
      = .ok ((stkSt.push (.vBytes a)).push topV) :=
    Stack.Sim.run_over_deep (stkSt.push (.vBytes a))
      (.vBytes a) topV (botV :: rest) hStk1
  have hRunBoth : runOps [.over, .over] stkSt
      = .ok ((stkSt.push (.vBytes a)).push topV) := by
    show runOps ([.over] ++ [.over]) stkSt = _
    rw [runOps_append, hOver1]
    exact hOver2
  have hOpRun := hOpcode topV hVeqR
  have hPostEq :
      ({((stkSt.push (.vBytes a)).push topV) with stack := stkSt.stack}.push out)
      = stkSt.push out := by
    unfold StackState.push; cases stkSt; simp
  rw [hPostEq] at hOpRun
  show runOps ([.over, .over] ++ [.opcode opcode]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.over, .over] opcode stkSt
          ((stkSt.push (.vBytes a)).push topV) (stkSt.push out)
          hRunBoth hOpRun

/-- Operational stack-shape theorem for builtin `split(data, index)` at
the common depth pair `(data depth 1, index depth 0)`.

This intentionally stops short of `simpleStepRel`: Script `OP_SPLIT`
leaves both pieces on the stack (top = suffix, next = prefix), while the
current Stage C relation models one new named binding. The theorem pins
down the VM behavior that the next relation extension must consume. -/
theorem runOps_two_over_split_d1d0_stack_shape
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupData : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (topName, k_top) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size) :
    runOps [.over, .over, .opcode "OP_SPLIT"] stkSt =
      .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size))) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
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
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign; unfold taggedStackAligned at hAlign; exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqR : topV = .vBigint (idx : Int) := by
    rw [hLookupIndex] at hAt0; exact (Option.some.inj hAt0).symm
  have hVeqL : botV = .vBytes bs := by
    rw [hLookupData] at hAt1; exact (Option.some.inj hAt1).symm
  have hOver1 : runOps [.over] stkSt = .ok (stkSt.push (.vBytes bs)) := by
    have h := Stack.Sim.run_over_deep stkSt topV botV rest hStk
    rw [hVeqL] at h; exact h
  have hStk1 : (stkSt.push (.vBytes bs)).stack
                = .vBytes bs :: topV :: botV :: rest := by
    unfold StackState.push; rw [hStk]
  have hOver2 :
      runOps [.over] (stkSt.push (.vBytes bs))
      = .ok ((stkSt.push (.vBytes bs)).push topV) :=
    Stack.Sim.run_over_deep (stkSt.push (.vBytes bs))
      (.vBytes bs) topV (botV :: rest) hStk1
  have hRunBoth : runOps [.over, .over] stkSt
      = .ok ((stkSt.push (.vBytes bs)).push topV) := by
    show runOps ([.over] ++ [.over]) stkSt = _
    rw [runOps_append, hOver1]
    exact hOver2
  have hMidStk : ((stkSt.push (.vBytes bs)).push topV).stack =
      .vBigint (idx : Int) :: .vBytes bs :: stkSt.stack := by
    unfold StackState.push
    rw [hVeqR]
  have hOpRun := Stack.Sim.runOpcode_SPLIT_bytesNat
    ((stkSt.push (.vBytes bs)).push topV) bs idx stkSt.stack hMidStk hLe
  have hPostEq :
      (({((stkSt.push (.vBytes bs)).push topV) with stack := stkSt.stack}.push
          (.vBytes (bs.extract 0 idx))).push (.vBytes (bs.extract idx bs.size)))
      = ((stkSt.push (.vBytes (bs.extract 0 idx))).push
          (.vBytes (bs.extract idx bs.size))) := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.over, .over] ++ [.opcode "OP_SPLIT"]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.over, .over] "OP_SPLIT" stkSt
          ((stkSt.push (.vBytes bs)).push topV)
          ((stkSt.push (.vBytes (bs.extract 0 idx))).push
            (.vBytes (bs.extract idx bs.size)))
          hRunBoth hOpRun

/-- Operational stack-shape theorem for builtin `split(data, index)` at
the depth pair `(data depth 0, index depth 1)`.

As with the `(1,0)` theorem, this records the exact VM stack shape rather
than forcing it through `simpleStepRel`: `OP_SPLIT` keeps the unnamed
prefix below the named suffix result. -/
theorem runOps_dup_pickStruct2_split_d0d1_stack_shape
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupData : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (botName, k_bot) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size) :
    runOps [.dup, .pickStruct 2, .opcode "OP_SPLIT"] stkSt =
      .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size))) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt stkSt.stack := hAgrees.1
  have hStkShape : ∃ topV botV rest, stkSt.stack = topV :: botV :: rest := by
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
    | topV :: botV :: rest => exact ⟨topV, botV, rest, rfl⟩
  obtain ⟨topV, botV, rest, hStk⟩ := hStkShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hAt1 : lookupAnfByKind anfSt (botName, k_bot) = some botV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    obtain ⟨_, hTail⟩ := hAlign
    unfold taggedStackAligned at hTail
    exact hTail.1
  have hVeqData : topV = .vBytes bs := by
    rw [hLookupData] at hAt0
    exact (Option.some.inj hAt0).symm
  have hVeqIndex : botV = .vBigint (idx : Int) := by
    rw [hLookupIndex] at hAt1
    exact (Option.some.inj hAt1).symm
  have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBytes bs)) := by
    have h := Stack.Sim.run_dup_nonEmpty stkSt topV (botV :: rest) hStk
    rw [hVeqData] at h
    exact h
  have hStk1 : (stkSt.push (.vBytes bs)).stack =
      .vBytes bs :: topV :: botV :: rest := by
    unfold StackState.push
    rw [hStk]
  have hLen : 2 < (stkSt.push (.vBytes bs)).stack.length := by
    rw [hStk1]
    simp
  have hAt : (stkSt.push (.vBytes bs)).stack[2]! = botV := by
    rw [hStk1]
    simp
  have hPick :
      runOps [.pickStruct 2] (stkSt.push (.vBytes bs))
      = .ok ((stkSt.push (.vBytes bs)).push botV) :=
    Stack.Sim.run_pickStruct_at_depth (stkSt.push (.vBytes bs)) 2 botV hLen hAt
  have hRunBoth : runOps [.dup, .pickStruct 2] stkSt
      = .ok ((stkSt.push (.vBytes bs)).push botV) := by
    show runOps ([.dup] ++ [.pickStruct 2]) stkSt = _
    rw [runOps_append, hDup]
    exact hPick
  have hMidStk : ((stkSt.push (.vBytes bs)).push botV).stack =
      .vBigint (idx : Int) :: .vBytes bs :: stkSt.stack := by
    unfold StackState.push
    rw [hVeqIndex]
  have hOpRun := Stack.Sim.runOpcode_SPLIT_bytesNat
    ((stkSt.push (.vBytes bs)).push botV) bs idx stkSt.stack hMidStk hLe
  have hPostEq :
      (({((stkSt.push (.vBytes bs)).push botV) with stack := stkSt.stack}.push
          (.vBytes (bs.extract 0 idx))).push (.vBytes (bs.extract idx bs.size)))
      = ((stkSt.push (.vBytes (bs.extract 0 idx))).push
          (.vBytes (bs.extract idx bs.size))) := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.dup, .pickStruct 2] ++ [.opcode "OP_SPLIT"]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.dup, .pickStruct 2] "OP_SPLIT" stkSt
          ((stkSt.push (.vBytes bs)).push botV)
          ((stkSt.push (.vBytes (bs.extract 0 idx))).push
            (.vBytes (bs.extract idx bs.size)))
          hRunBoth hOpRun

/-- Operational stack-shape theorem for builtin `split(data, index)` at
the depth pair `(data depth >= 2, index depth 0)`.

As with the low-depth split theorems, this records the exact VM stack:
the named suffix result is on top and the unnamed prefix is retained
below it. -/
theorem runOps_pickStruct_over_split_dge2_d0_stack_shape
    (topName dataName : String) (k_top k_data : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (dataName, k_data))
    (hLookupData : lookupAnfByKind anfSt (dataName, k_data) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (topName, k_top) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size) :
    runOps [.pickStruct d, .over, .opcode "OP_SPLIT"] stkSt =
      .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size))) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hTopShape : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hTopShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hVeqIndex : topV = .vBigint (idx : Int) := by
    rw [hLookupIndex] at hAt0
    exact (Option.some.inj hAt0).symm
  obtain ⟨dataV, hStkAt, hDataAt⟩ :=
    taggedStackAligned_at_index anfSt ((topName, k_top) :: tsm_rest)
      stkSt.stack hAlign d (dataName, k_data) hAtDepth
  have hVeqData : dataV = .vBytes bs := by
    rw [hLookupData] at hDataAt
    exact (Option.some.inj hDataAt).symm
  have hLen : d < stkSt.stack.length := nthOpt_lt_length _ _ _ hStkAt
  have hStkBang : stkSt.stack[d]! = dataV :=
    nthOpt_getElem!_default _ _ _ hStkAt
  have hPick :
      runOps [.pickStruct d] stkSt = .ok (stkSt.push (.vBytes bs)) := by
    have h := Stack.Sim.run_pickStruct_at_depth stkSt d dataV hLen hStkBang
    rw [hVeqData] at h
    exact h
  have hStk1 : (stkSt.push (.vBytes bs)).stack = .vBytes bs :: topV :: rest := by
    unfold StackState.push
    rw [hStk]
  have hOver :
      runOps [.over] (stkSt.push (.vBytes bs))
      = .ok ((stkSt.push (.vBytes bs)).push topV) :=
    Stack.Sim.run_over_deep (stkSt.push (.vBytes bs))
      (.vBytes bs) topV rest hStk1
  have hRunBoth : runOps [.pickStruct d, .over] stkSt
      = .ok ((stkSt.push (.vBytes bs)).push topV) := by
    show runOps ([.pickStruct d] ++ [.over]) stkSt = _
    rw [runOps_append, hPick]
    exact hOver
  have hMidStk : ((stkSt.push (.vBytes bs)).push topV).stack =
      .vBigint (idx : Int) :: .vBytes bs :: stkSt.stack := by
    unfold StackState.push
    rw [hVeqIndex]
  have hOpRun := Stack.Sim.runOpcode_SPLIT_bytesNat
    ((stkSt.push (.vBytes bs)).push topV) bs idx stkSt.stack hMidStk hLe
  have hPostEq :
      (({((stkSt.push (.vBytes bs)).push topV) with stack := stkSt.stack}.push
          (.vBytes (bs.extract 0 idx))).push (.vBytes (bs.extract idx bs.size)))
      = ((stkSt.push (.vBytes (bs.extract 0 idx))).push
          (.vBytes (bs.extract idx bs.size))) := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.pickStruct d, .over] ++ [.opcode "OP_SPLIT"]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.pickStruct d, .over] "OP_SPLIT" stkSt
          ((stkSt.push (.vBytes bs)).push topV)
          ((stkSt.push (.vBytes (bs.extract 0 idx))).push
            (.vBytes (bs.extract idx bs.size)))
          hRunBoth hOpRun

/-- Operational stack-shape theorem for builtin `split(data, index)` at
the depth pair `(data depth 0, index depth >= 2)`.

After copying the top data argument, the index is one slot deeper than
it was in the original tracked stack, hence the second load uses
`pickStruct (d + 1)`. As with the other split-shape theorems, `OP_SPLIT`
leaves the unnamed prefix below the named suffix result. -/
theorem runOps_dup_pickStructSucc_split_d0_dge2_stack_shape
    (topName indexName : String) (k_top k_index : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (indexName, k_index))
    (hLookupData : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (indexName, k_index) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size) :
    runOps [.dup, .pickStruct (d + 1), .opcode "OP_SPLIT"] stkSt =
      .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size))) := by
  have hAlign :
      taggedStackAligned ((topName, k_top) :: tsm_rest) anfSt stkSt.stack := hAgrees.1
  have hTopShape : ∃ topV rest, stkSt.stack = topV :: rest := by
    match hCases : stkSt.stack with
    | [] =>
        rw [hCases] at hAlign
        unfold taggedStackAligned at hAlign
        exact absurd hAlign (by simp)
    | topV :: rest => exact ⟨topV, rest, rfl⟩
  obtain ⟨topV, rest, hStk⟩ := hTopShape
  have hAt0 : lookupAnfByKind anfSt (topName, k_top) = some topV := by
    rw [hStk] at hAlign
    unfold taggedStackAligned at hAlign
    exact hAlign.1
  have hVeqData : topV = .vBytes bs := by
    rw [hLookupData] at hAt0
    exact (Option.some.inj hAt0).symm
  obtain ⟨indexV, hStkAt, hIndexAt⟩ :=
    taggedStackAligned_at_index anfSt ((topName, k_top) :: tsm_rest)
      stkSt.stack hAlign d (indexName, k_index) hAtDepth
  have hVeqIndex : indexV = .vBigint (idx : Int) := by
    rw [hLookupIndex] at hIndexAt
    exact (Option.some.inj hIndexAt).symm
  have hDup : runOps [.dup] stkSt = .ok (stkSt.push (.vBytes bs)) := by
    have h := Stack.Sim.run_dup_nonEmpty stkSt topV rest hStk
    rw [hVeqData] at h
    exact h
  have hPushedNth :
      nthOpt (d + 1) (stkSt.push (.vBytes bs)).stack = some indexV := by
    unfold StackState.push
    rw [nthOpt_succ_cons]
    exact hStkAt
  have hLen : d + 1 < (stkSt.push (.vBytes bs)).stack.length :=
    nthOpt_lt_length _ _ _ hPushedNth
  have hAt : (stkSt.push (.vBytes bs)).stack[d + 1]! = indexV :=
    nthOpt_getElem!_default _ _ _ hPushedNth
  have hPick :
      runOps [.pickStruct (d + 1)] (stkSt.push (.vBytes bs))
      = .ok ((stkSt.push (.vBytes bs)).push (.vBigint (idx : Int))) := by
    have h := Stack.Sim.run_pickStruct_at_depth
      (stkSt.push (.vBytes bs)) (d + 1) indexV hLen hAt
    rw [hVeqIndex] at h
    exact h
  have hRunBoth : runOps [.dup, .pickStruct (d + 1)] stkSt
      = .ok ((stkSt.push (.vBytes bs)).push (.vBigint (idx : Int))) := by
    show runOps ([.dup] ++ [.pickStruct (d + 1)]) stkSt = _
    rw [runOps_append, hDup]
    exact hPick
  have hMidStk : ((stkSt.push (.vBytes bs)).push (.vBigint (idx : Int))).stack =
      .vBigint (idx : Int) :: .vBytes bs :: stkSt.stack := by
    unfold StackState.push
    cases stkSt
    simp
  have hOpRun := Stack.Sim.runOpcode_SPLIT_bytesNat
    ((stkSt.push (.vBytes bs)).push (.vBigint (idx : Int)))
    bs idx stkSt.stack hMidStk hLe
  have hPostEq :
      (({((stkSt.push (.vBytes bs)).push (.vBigint (idx : Int))) with
          stack := stkSt.stack}.push (.vBytes (bs.extract 0 idx))).push
          (.vBytes (bs.extract idx bs.size)))
      = ((stkSt.push (.vBytes (bs.extract 0 idx))).push
          (.vBytes (bs.extract idx bs.size))) := by
    unfold StackState.push
    cases stkSt
    simp
  rw [hPostEq] at hOpRun
  show runOps ([.dup, .pickStruct (d + 1)] ++ [.opcode "OP_SPLIT"]) stkSt = _
  exact runOps_loadThenOpcode_unconditional
          [.dup, .pickStruct (d + 1)] "OP_SPLIT" stkSt
          ((stkSt.push (.vBytes bs)).push (.vBigint (idx : Int)))
          ((stkSt.push (.vBytes (bs.extract 0 idx))).push
            (.vBytes (bs.extract idx bs.size)))
          hRunBoth hOpRun

private theorem stageC_simpleStep_binOp_bytes_d1d0_core
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (op opcode : String) (rt : Option String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over])
    (hLower :
      (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        bn (.binOp op botName topName rt)).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode opcode])
    (hOpcode :
      ∀ topV,
        topV = .vBytes b →
        runOpcode opcode ((stkSt.push (.vBytes a)).push topV)
          = .ok ({((stkSt.push (.vBytes a)).push topV) with stack := stkSt.stack}.push out)) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp op botName topName rt)).1 stkSt
      = .ok (stkSt.push out)
    ∧ simpleStepRel (.mk bn (.binOp op botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn out)
        (stkSt.push out) := by
  refine ⟨?_, ?_⟩
  · rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_two_over_bytesOpcode_d1d0
      topName botName k_top k_bot tsm_rest anfSt stkSt a b opcode out
      hAgrees hLookupL hLookupR hOpcode
  · refine ⟨?_, out, rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `binOp "+" left right _` when `left` is at
depth 1 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_ADD_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "+" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a + b)))
    ∧ simpleStepRel (.mk bn (.binOp "+" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a + b)))
        (stkSt.push (.vBigint (a + b))) := by
  refine ⟨?_, ?_⟩
  · show runOps
        (loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_ADD"]) stkSt
        = .ok (stkSt.push (.vBigint (a + b)))
    have h := agreesTagged_binOp_ADD_d1d0_unconditional
      topName botName k_top k_bot tsm_rest bn anfSt stkSt a b
      hAgrees hLookupL hLookupR hFresh
    rw [hLoadLeftShape, hLoadRightShape]
    exact h.1
  · refine ⟨?_, (.vBigint (a + b)), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `binOp "+" left right _` when `left` is at
depth 0 and `right` is at depth 1. This covers the alternate common
binary load shape `[.dup, .pickStruct 2, OP_ADD]`. -/
theorem stageC_simpleStep_binOp_ADD_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "+" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a + b)))
    ∧ simpleStepRel (.mk bn (.binOp "+" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a + b)))
        (stkSt.push (.vBigint (a + b))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "+") (opcode := "OP_ADD") (rt := rt) (out := .vBigint (a + b))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_ADD_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "-" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_SUB_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "-" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a - b)))
    ∧ simpleStepRel (.mk bn (.binOp "-" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a - b)))
        (stkSt.push (.vBigint (a - b))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "-") (opcode := "OP_SUB") (rt := rt) (out := .vBigint (a - b))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_SUB_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "*" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_MUL_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "*" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a * b)))
    ∧ simpleStepRel (.mk bn (.binOp "*" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a * b)))
        (stkSt.push (.vBigint (a * b))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "*") (opcode := "OP_MUL") (rt := rt) (out := .vBigint (a * b))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_MUL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "/" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_DIV_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "/" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a / b)))
    ∧ simpleStepRel (.mk bn (.binOp "/" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a / b)))
        (stkSt.push (.vBigint (a / b))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "/") (opcode := "OP_DIV") (rt := rt) (out := .vBigint (a / b))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_DIV_intInt_nonzero
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk hNonzero

/-- Operational discharge for `binOp "%" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_MOD_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "%" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a % b)))
    ∧ simpleStepRel (.mk bn (.binOp "%" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a % b)))
        (stkSt.push (.vBigint (a % b))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "%") (opcode := "OP_MOD") (rt := rt) (out := .vBigint (a % b))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_MOD_intInt_nonzero
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk hNonzero

/-- Operational discharge for numeric `binOp "===" left right none` when
`left` is at depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_NUMEQUAL_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "===" topName botName none)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a = b))))
    ∧ simpleStepRel (.mk bn (.binOp "===" topName botName none) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a = b))))
        (stkSt.push (.vBool (decide (a = b)))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "===") (opcode := "OP_NUMEQUAL") (rt := none)
    (out := .vBool (decide (a = b)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_NUMEQUAL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "<" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_LESSTHAN_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "<" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a < b))))
    ∧ simpleStepRel (.mk bn (.binOp "<" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a < b))))
        (stkSt.push (.vBool (decide (a < b)))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "<") (opcode := "OP_LESSTHAN") (rt := rt)
    (out := .vBool (decide (a < b)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_LESSTHAN_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "<=" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_LESSTHANOREQUAL_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "<=" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≤ b))))
    ∧ simpleStepRel (.mk bn (.binOp "<=" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≤ b))))
        (stkSt.push (.vBool (decide (a ≤ b)))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "<=") (opcode := "OP_LESSTHANOREQUAL") (rt := rt)
    (out := .vBool (decide (a ≤ b)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_LESSTHANOREQUAL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp ">" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_GREATERTHAN_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp ">" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a > b))))
    ∧ simpleStepRel (.mk bn (.binOp ">" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a > b))))
        (stkSt.push (.vBool (decide (a > b)))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := ">") (opcode := "OP_GREATERTHAN") (rt := rt)
    (out := .vBool (decide (a > b)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_GREATERTHAN_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp ">=" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_GREATERTHANOREQUAL_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp ">=" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≥ b))))
    ∧ simpleStepRel (.mk bn (.binOp ">=" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≥ b))))
        (stkSt.push (.vBool (decide (a ≥ b)))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := ">=") (opcode := "OP_GREATERTHANOREQUAL") (rt := rt)
    (out := .vBool (decide (a ≥ b)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_GREATERTHANOREQUAL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for numeric `binOp "!==" left right none` when
`left` is at depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_NUMNOTEQUAL_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "!==" topName botName none)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ b))))
    ∧ simpleStepRel (.mk bn (.binOp "!==" topName botName none) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ b))))
        (stkSt.push (.vBool (decide (a ≠ b)))) := by
  -- Issue #116: numeric `!==` now lowers to the 2-opcode tail
  -- `[OP_NUMEQUAL, OP_NOT]` (mirroring the byte-equality path
  -- `stageC_simpleStep_binOp_BYTES_NOTEQUAL_d0d1`). `OP_NUMEQUAL` yields
  -- `decide (a = b)`, `OP_NOT` inverts it to `!decide (a = b) = decide (a ≠ b)`.
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "!==" topName botName none)).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
              botName
          ++ [.opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT"] := by rfl
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hEqRun :
        runOps [.dup, .pickStruct 2, .opcode "OP_NUMEQUAL"] stkSt =
          .ok (stkSt.push (.vBool (decide (a = b)))) :=
      runOps_dup_pickStruct2_intOpcode_d0d1
        topName botName k_top k_bot tsm_rest anfSt stkSt a b "OP_NUMEQUAL"
        (.vBool (decide (a = b))) hAgrees hLookupL hLookupR
        (by
          intro rightV hRight
          have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
              .vBigint b :: .vBigint a :: stkSt.stack := by
            unfold StackState.push
            rw [hRight]
          exact Stack.Sim.runOpcode_NUMEQUAL_intInt
            ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk)
    have hNotStk : (stkSt.push (.vBool (decide (a = b)))).stack =
        .vBool (decide (a = b)) :: stkSt.stack := by unfold StackState.push; rfl
    have hNot :
        runOpcode "OP_NOT" (stkSt.push (.vBool (decide (a = b)))) =
          .ok ({stkSt.push (.vBool (decide (a = b))) with stack := stkSt.stack}.push
              (.vBool (!decide (a = b)))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool (decide (a = b))))
        (decide (a = b)) stkSt.stack hNotStk
    have hPostEq :
        ({stkSt.push (.vBool (decide (a = b))) with stack := stkSt.stack}.push
            (.vBool (!decide (a = b))))
          = stkSt.push (.vBool (decide (a ≠ b))) := by
      have hval : (!decide (a = b)) = decide (a ≠ b) := by
        by_cases h : a = b <;> simp [h]
      rw [hval]; unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hNot
    show runOps ([.dup, .pickStruct 2, .opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT"]) stkSt =
      .ok (stkSt.push (.vBool (decide (a ≠ b))))
    exact runOps_loadThenOpcode_unconditional
      [.dup, .pickStruct 2, .opcode "OP_NUMEQUAL"] "OP_NOT" stkSt
      (stkSt.push (.vBool (decide (a = b)))) (stkSt.push (.vBool (decide (a ≠ b))))
      hEqRun hNot
  · refine ⟨?_, (.vBool (decide (a ≠ b))), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `binOp "&&" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_BOOLAND_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "&&" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0))))
    ∧ simpleStepRel (.mk bn (.binOp "&&" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ 0 ∧ b ≠ 0))))
        (stkSt.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "&&") (opcode := "OP_BOOLAND") (rt := rt)
    (out := .vBool (decide (a ≠ 0 ∧ b ≠ 0)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_BOOLAND_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "||" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_BOOLOR_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "||" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0))))
    ∧ simpleStepRel (.mk bn (.binOp "||" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ 0 ∨ b ≠ 0))))
        (stkSt.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "||") (opcode := "OP_BOOLOR") (rt := rt)
    (out := .vBool (decide (a ≠ 0 ∨ b ≠ 0)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_BOOLOR_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "<<" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_LSHIFT_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "<<" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
    ∧ simpleStepRel (.mk bn (.binOp "<<" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
        (stkSt.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := "<<") (opcode := "OP_LSHIFT") (rt := rt)
    (out := .vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_LSHIFT_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp ">>" left right _` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_RSHIFT_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp ">>" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
    ∧ simpleStepRel (.mk bn (.binOp ">>" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
        (stkSt.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
  apply stageC_simpleStep_binOp_d0d1_core
    (op := ">>") (opcode := "OP_RSHIFT") (rt := rt)
    (out := .vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_RSHIFT_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "+" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_ADD_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "+" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a + b)))
    ∧ simpleStepRel (.mk bn (.binOp "+" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a + b)))
        (stkSt.push (.vBigint (a + b))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "+") (opcode := "OP_ADD") (rt := rt) (out := .vBigint (a + b))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_ADD_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "-" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_SUB_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "-" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a - b)))
    ∧ simpleStepRel (.mk bn (.binOp "-" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a - b)))
        (stkSt.push (.vBigint (a - b))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "-") (opcode := "OP_SUB") (rt := rt) (out := .vBigint (a - b))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_SUB_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "*" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_MUL_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "*" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a * b)))
    ∧ simpleStepRel (.mk bn (.binOp "*" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a * b)))
        (stkSt.push (.vBigint (a * b))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "*") (opcode := "OP_MUL") (rt := rt) (out := .vBigint (a * b))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_MUL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "/" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_DIV_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "/" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a / b)))
    ∧ simpleStepRel (.mk bn (.binOp "/" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a / b)))
        (stkSt.push (.vBigint (a / b))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "/") (opcode := "OP_DIV") (rt := rt) (out := .vBigint (a / b))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_DIV_intInt_nonzero
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk hNonzero

/-- Operational discharge for `binOp "%" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_MOD_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "%" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a % b)))
    ∧ simpleStepRel (.mk bn (.binOp "%" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a % b)))
        (stkSt.push (.vBigint (a % b))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "%") (opcode := "OP_MOD") (rt := rt) (out := .vBigint (a % b))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_MOD_intInt_nonzero
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk hNonzero

/-- Operational discharge for numeric `binOp "===" left right none` when
`left` is at depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_NUMEQUAL_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "===" topName rightName none)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a = b))))
    ∧ simpleStepRel (.mk bn (.binOp "===" topName rightName none) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a = b))))
        (stkSt.push (.vBool (decide (a = b)))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "===") (opcode := "OP_NUMEQUAL") (rt := none)
    (out := .vBool (decide (a = b)))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_NUMEQUAL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "<" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_LESSTHAN_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "<" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a < b))))
    ∧ simpleStepRel (.mk bn (.binOp "<" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a < b))))
        (stkSt.push (.vBool (decide (a < b)))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "<") (opcode := "OP_LESSTHAN") (rt := rt)
    (out := .vBool (decide (a < b)))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_LESSTHAN_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "<=" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_LESSTHANOREQUAL_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "<=" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≤ b))))
    ∧ simpleStepRel (.mk bn (.binOp "<=" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≤ b))))
        (stkSt.push (.vBool (decide (a ≤ b)))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "<=") (opcode := "OP_LESSTHANOREQUAL") (rt := rt)
    (out := .vBool (decide (a ≤ b)))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_LESSTHANOREQUAL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp ">" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_GREATERTHAN_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp ">" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a > b))))
    ∧ simpleStepRel (.mk bn (.binOp ">" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a > b))))
        (stkSt.push (.vBool (decide (a > b)))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := ">") (opcode := "OP_GREATERTHAN") (rt := rt)
    (out := .vBool (decide (a > b)))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_GREATERTHAN_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp ">=" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_GREATERTHANOREQUAL_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp ">=" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≥ b))))
    ∧ simpleStepRel (.mk bn (.binOp ">=" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≥ b))))
        (stkSt.push (.vBool (decide (a ≥ b)))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := ">=") (opcode := "OP_GREATERTHANOREQUAL") (rt := rt)
    (out := .vBool (decide (a ≥ b)))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_GREATERTHANOREQUAL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for numeric `binOp "!==" left right none` when
`left` is at depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_NUMNOTEQUAL_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "!==" topName rightName none)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ b))))
    ∧ simpleStepRel (.mk bn (.binOp "!==" topName rightName none) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ b))))
        (stkSt.push (.vBool (decide (a ≠ b)))) := by
  -- Issue #116: numeric `!==` 2-opcode tail (see NUMNOTEQUAL_d0d1).
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "!==" topName rightName none)).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName
          ++ [.opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT"] := by rfl
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hEqRun :
        runOps [.dup, .pickStruct (d + 1), .opcode "OP_NUMEQUAL"] stkSt =
          .ok (stkSt.push (.vBool (decide (a = b)))) :=
      runOps_dup_pickStructSucc_intOpcode_d0_dge2
        topName rightName k_top k_right tsm_rest anfSt stkSt a b d "OP_NUMEQUAL"
        (.vBool (decide (a = b))) hAgrees hAtDepth hLookupL hLookupR
        (by
          intro rightV hRight
          have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
              .vBigint b :: .vBigint a :: stkSt.stack := by
            unfold StackState.push
            rw [hRight]
          exact Stack.Sim.runOpcode_NUMEQUAL_intInt
            ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk)
    have hNotStk : (stkSt.push (.vBool (decide (a = b)))).stack =
        .vBool (decide (a = b)) :: stkSt.stack := by unfold StackState.push; rfl
    have hNot :
        runOpcode "OP_NOT" (stkSt.push (.vBool (decide (a = b)))) =
          .ok ({stkSt.push (.vBool (decide (a = b))) with stack := stkSt.stack}.push
              (.vBool (!decide (a = b)))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool (decide (a = b))))
        (decide (a = b)) stkSt.stack hNotStk
    have hPostEq :
        ({stkSt.push (.vBool (decide (a = b))) with stack := stkSt.stack}.push
            (.vBool (!decide (a = b))))
          = stkSt.push (.vBool (decide (a ≠ b))) := by
      have hval : (!decide (a = b)) = decide (a ≠ b) := by
        by_cases h : a = b <;> simp [h]
      rw [hval]; unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hNot
    show runOps ([.dup, .pickStruct (d + 1), .opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT"]) stkSt =
      .ok (stkSt.push (.vBool (decide (a ≠ b))))
    exact runOps_loadThenOpcode_unconditional
      [.dup, .pickStruct (d + 1), .opcode "OP_NUMEQUAL"] "OP_NOT" stkSt
      (stkSt.push (.vBool (decide (a = b)))) (stkSt.push (.vBool (decide (a ≠ b))))
      hEqRun hNot
  · refine ⟨?_, (.vBool (decide (a ≠ b))), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `binOp "&&" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_BOOLAND_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "&&" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0))))
    ∧ simpleStepRel (.mk bn (.binOp "&&" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ 0 ∧ b ≠ 0))))
        (stkSt.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "&&") (opcode := "OP_BOOLAND") (rt := rt)
    (out := .vBool (decide (a ≠ 0 ∧ b ≠ 0)))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_BOOLAND_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "||" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_BOOLOR_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "||" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0))))
    ∧ simpleStepRel (.mk bn (.binOp "||" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ 0 ∨ b ≠ 0))))
        (stkSt.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "||") (opcode := "OP_BOOLOR") (rt := rt)
    (out := .vBool (decide (a ≠ 0 ∨ b ≠ 0)))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_BOOLOR_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "<<" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_LSHIFT_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "<<" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
    ∧ simpleStepRel (.mk bn (.binOp "<<" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
        (stkSt.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := "<<") (opcode := "OP_LSHIFT") (rt := rt)
    (out := .vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_LSHIFT_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp ">>" left right _` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_RSHIFT_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp ">>" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
    ∧ simpleStepRel (.mk bn (.binOp ">>" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
        (stkSt.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
  apply stageC_simpleStep_binOp_d0_dge2_core
    (op := ">>") (opcode := "OP_RSHIFT") (rt := rt)
    (out := .vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_RSHIFT_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "+" left right _` when `left` is at
depth ≥ 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_ADD_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "+" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a + b)))
    ∧ simpleStepRel (.mk bn (.binOp "+" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a + b)))
        (stkSt.push (.vBigint (a + b))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "+") (opcode := "OP_ADD") (rt := rt) (out := .vBigint (a + b))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_ADD_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "-" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_SUB_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "-" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a - b)))
    ∧ simpleStepRel (.mk bn (.binOp "-" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a - b)))
        (stkSt.push (.vBigint (a - b))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "-") (opcode := "OP_SUB") (rt := rt) (out := .vBigint (a - b))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_SUB_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "*" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_MUL_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "*" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a * b)))
    ∧ simpleStepRel (.mk bn (.binOp "*" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a * b)))
        (stkSt.push (.vBigint (a * b))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "*") (opcode := "OP_MUL") (rt := rt) (out := .vBigint (a * b))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_MUL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "/" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_DIV_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "/" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a / b)))
    ∧ simpleStepRel (.mk bn (.binOp "/" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a / b)))
        (stkSt.push (.vBigint (a / b))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "/") (opcode := "OP_DIV") (rt := rt) (out := .vBigint (a / b))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_DIV_intInt_nonzero
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk hNonzero

/-- Operational discharge for `binOp "%" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_MOD_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "%" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a % b)))
    ∧ simpleStepRel (.mk bn (.binOp "%" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a % b)))
        (stkSt.push (.vBigint (a % b))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "%") (opcode := "OP_MOD") (rt := rt) (out := .vBigint (a % b))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_MOD_intInt_nonzero
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk hNonzero

/-- Operational discharge for numeric `binOp "===" left right none` when
`left` is at depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_NUMEQUAL_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "===" leftName topName none)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a = b))))
    ∧ simpleStepRel (.mk bn (.binOp "===" leftName topName none) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a = b))))
        (stkSt.push (.vBool (decide (a = b)))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "===") (opcode := "OP_NUMEQUAL") (rt := none)
    (out := .vBool (decide (a = b)))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_NUMEQUAL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "<" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_LESSTHAN_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "<" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a < b))))
    ∧ simpleStepRel (.mk bn (.binOp "<" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a < b))))
        (stkSt.push (.vBool (decide (a < b)))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "<") (opcode := "OP_LESSTHAN") (rt := rt)
    (out := .vBool (decide (a < b)))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_LESSTHAN_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "<=" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_LESSTHANOREQUAL_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "<=" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≤ b))))
    ∧ simpleStepRel (.mk bn (.binOp "<=" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≤ b))))
        (stkSt.push (.vBool (decide (a ≤ b)))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "<=") (opcode := "OP_LESSTHANOREQUAL") (rt := rt)
    (out := .vBool (decide (a ≤ b)))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_LESSTHANOREQUAL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp ">" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_GREATERTHAN_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp ">" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a > b))))
    ∧ simpleStepRel (.mk bn (.binOp ">" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a > b))))
        (stkSt.push (.vBool (decide (a > b)))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := ">") (opcode := "OP_GREATERTHAN") (rt := rt)
    (out := .vBool (decide (a > b)))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_GREATERTHAN_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp ">=" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_GREATERTHANOREQUAL_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp ">=" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≥ b))))
    ∧ simpleStepRel (.mk bn (.binOp ">=" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≥ b))))
        (stkSt.push (.vBool (decide (a ≥ b)))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := ">=") (opcode := "OP_GREATERTHANOREQUAL") (rt := rt)
    (out := .vBool (decide (a ≥ b)))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_GREATERTHANOREQUAL_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for numeric `binOp "!==" left right none` when
`left` is at depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_NUMNOTEQUAL_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "!==" leftName topName none)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ b))))
    ∧ simpleStepRel (.mk bn (.binOp "!==" leftName topName none) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ b))))
        (stkSt.push (.vBool (decide (a ≠ b)))) := by
  -- Issue #116: numeric `!==` 2-opcode tail (see NUMNOTEQUAL_d0d1).
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "!==" leftName topName none)).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName
          ++ [.opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT"] := by rfl
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hEqRun :
        runOps [.pickStruct d, .over, .opcode "OP_NUMEQUAL"] stkSt =
          .ok (stkSt.push (.vBool (decide (a = b)))) :=
      runOps_pickStruct_over_intOpcode_dge2_d0
        topName leftName k_top k_left tsm_rest anfSt stkSt a b d "OP_NUMEQUAL"
        (.vBool (decide (a = b))) hAgrees hAtDepth hLookupL hLookupR
        (by
          intro rightV hRight
          have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
              .vBigint b :: .vBigint a :: stkSt.stack := by
            unfold StackState.push
            rw [hRight]
          exact Stack.Sim.runOpcode_NUMEQUAL_intInt
            ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk)
    have hNotStk : (stkSt.push (.vBool (decide (a = b)))).stack =
        .vBool (decide (a = b)) :: stkSt.stack := by unfold StackState.push; rfl
    have hNot :
        runOpcode "OP_NOT" (stkSt.push (.vBool (decide (a = b)))) =
          .ok ({stkSt.push (.vBool (decide (a = b))) with stack := stkSt.stack}.push
              (.vBool (!decide (a = b)))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool (decide (a = b))))
        (decide (a = b)) stkSt.stack hNotStk
    have hPostEq :
        ({stkSt.push (.vBool (decide (a = b))) with stack := stkSt.stack}.push
            (.vBool (!decide (a = b))))
          = stkSt.push (.vBool (decide (a ≠ b))) := by
      have hval : (!decide (a = b)) = decide (a ≠ b) := by
        by_cases h : a = b <;> simp [h]
      rw [hval]; unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hNot
    show runOps ([.pickStruct d, .over, .opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT"]) stkSt =
      .ok (stkSt.push (.vBool (decide (a ≠ b))))
    exact runOps_loadThenOpcode_unconditional
      [.pickStruct d, .over, .opcode "OP_NUMEQUAL"] "OP_NOT" stkSt
      (stkSt.push (.vBool (decide (a = b)))) (stkSt.push (.vBool (decide (a ≠ b))))
      hEqRun hNot
  · refine ⟨?_, (.vBool (decide (a ≠ b))), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `binOp "&&" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_BOOLAND_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "&&" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0))))
    ∧ simpleStepRel (.mk bn (.binOp "&&" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ 0 ∧ b ≠ 0))))
        (stkSt.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "&&") (opcode := "OP_BOOLAND") (rt := rt)
    (out := .vBool (decide (a ≠ 0 ∧ b ≠ 0)))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_BOOLAND_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "||" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_BOOLOR_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "||" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0))))
    ∧ simpleStepRel (.mk bn (.binOp "||" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ 0 ∨ b ≠ 0))))
        (stkSt.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "||") (opcode := "OP_BOOLOR") (rt := rt)
    (out := .vBool (decide (a ≠ 0 ∨ b ≠ 0)))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_BOOLOR_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp "<<" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_LSHIFT_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "<<" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
    ∧ simpleStepRel (.mk bn (.binOp "<<" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
        (stkSt.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := "<<") (opcode := "OP_LSHIFT") (rt := rt)
    (out := .vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_LSHIFT_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for `binOp ">>" left right _` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_RSHIFT_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (d : Nat) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp ">>" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
    ∧ simpleStepRel (.mk bn (.binOp ">>" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
        (stkSt.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
  apply stageC_simpleStep_binOp_dge2_d0_core
    (op := ">>") (opcode := "OP_RSHIFT") (rt := rt)
    (out := .vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBigint a)).push rightV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_RSHIFT_intInt
      ((stkSt.push (.vBigint a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for byte `binOp "===" left right (some "bytes")`
when `left` is at depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_BYTES_EQUAL_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "===" leftName topName (some "bytes"))).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a.toList = b.toList))))
    ∧ simpleStepRel (.mk bn (.binOp "===" leftName topName (some "bytes")) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a.toList = b.toList))))
        (stkSt.push (.vBool (decide (a.toList = b.toList)))) := by
  apply stageC_simpleStep_binOp_bytes_dge2_d0_core
    (op := "===") (opcode := "OP_EQUAL") (rt := some "bytes")
    (out := .vBool (decide (a.toList = b.toList)))
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_EQUAL_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for byte `binOp "!==" left right (some "bytes")`
when `left` is at depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_BYTES_NOTEQUAL_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "!==" leftName topName (some "bytes"))).1 stkSt
      = .ok (stkSt.push (.vBool (!(decide (a.toList = b.toList)))))
    ∧ simpleStepRel (.mk bn (.binOp "!==" leftName topName (some "bytes")) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (!(decide (a.toList = b.toList)))))
        (stkSt.push (.vBool (!(decide (a.toList = b.toList))))) := by
  let eqv : Bool := decide (a.toList = b.toList)
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "!==" leftName topName (some "bytes"))).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName
          ++ [.opcode "OP_EQUAL"] ++ [.opcode "OP_NOT"] := by
      rfl
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hEqRun :
        runOps [.pickStruct d, .over, .opcode "OP_EQUAL"] stkSt =
          .ok (stkSt.push (.vBool eqv)) := by
      unfold eqv
      exact runOps_pickStruct_over_bytesOpcode_dge2_d0
        topName leftName k_top k_left tsm_rest anfSt stkSt a b d "OP_EQUAL"
        (.vBool (decide (a.toList = b.toList)))
        hAgrees hAtDepth hLookupL hLookupR
        (by
          intro rightV hRight
          have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
              .vBytes b :: .vBytes a :: stkSt.stack := by
            unfold StackState.push
            rw [hRight]
          exact Stack.Sim.runOpcode_EQUAL_bytesBytes
            ((stkSt.push (.vBytes a)).push rightV) a b stkSt.stack hMidStk)
    have hNotStk : (stkSt.push (.vBool eqv)).stack = .vBool eqv :: stkSt.stack := by
      unfold StackState.push
      rfl
    have hNot :
        runOpcode "OP_NOT" (stkSt.push (.vBool eqv)) =
          .ok ({stkSt.push (.vBool eqv) with stack := stkSt.stack}.push (.vBool (!eqv))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool eqv)) eqv stkSt.stack hNotStk
    have hPostEq :
        ({stkSt.push (.vBool eqv) with stack := stkSt.stack}.push (.vBool (!eqv)))
          = stkSt.push (.vBool (!eqv)) := by
      unfold StackState.push
      cases stkSt
      simp
    rw [hPostEq] at hNot
    show runOps ([.pickStruct d, .over, .opcode "OP_EQUAL"] ++ [.opcode "OP_NOT"]) stkSt =
      .ok (stkSt.push (.vBool (!eqv)))
    exact runOps_loadThenOpcode_unconditional
      [.pickStruct d, .over, .opcode "OP_EQUAL"] "OP_NOT" stkSt
      (stkSt.push (.vBool eqv)) (stkSt.push (.vBool (!eqv))) hEqRun hNot
  · refine ⟨?_, (.vBool (!(decide (a.toList = b.toList)))), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

theorem stageC_simpleStep_binOp_AND_bytes_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (d : Nat)
    (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x &&& y) a b = some out)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "&" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "&" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_dge2_d0_core
    (op := "&") (opcode := "OP_AND") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_AND_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b out stkSt.stack hMidStk hZip

theorem stageC_simpleStep_binOp_OR_bytes_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (d : Nat)
    (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x ||| y) a b = some out)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "|" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "|" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_dge2_d0_core
    (op := "|") (opcode := "OP_OR") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_OR_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b out stkSt.stack hMidStk hZip

theorem stageC_simpleStep_binOp_XOR_bytes_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (d : Nat)
    (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x ^^^ y) a b = some out)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "^" leftName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "^" leftName topName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_dge2_d0_core
    (op := "^") (opcode := "OP_XOR") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (leftName := leftName)
    (k_top := k_top) (k_left := k_left) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_XOR_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b out stkSt.stack hMidStk hZip

/-- Operational discharge for byte `binOp "===" left right (some "bytes")`
when `left` is at depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_BYTES_EQUAL_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "===" topName rightName (some "bytes"))).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a.toList = b.toList))))
    ∧ simpleStepRel (.mk bn (.binOp "===" topName rightName (some "bytes")) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a.toList = b.toList))))
        (stkSt.push (.vBool (decide (a.toList = b.toList)))) := by
  apply stageC_simpleStep_binOp_bytes_d0_dge2_core
    (op := "===") (opcode := "OP_EQUAL") (rt := some "bytes")
    (out := .vBool (decide (a.toList = b.toList)))
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_EQUAL_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for byte `binOp "!==" left right (some "bytes")`
when `left` is at depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_binOp_BYTES_NOTEQUAL_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "!==" topName rightName (some "bytes"))).1 stkSt
      = .ok (stkSt.push (.vBool (!(decide (a.toList = b.toList)))))
    ∧ simpleStepRel (.mk bn (.binOp "!==" topName rightName (some "bytes")) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (!(decide (a.toList = b.toList)))))
        (stkSt.push (.vBool (!(decide (a.toList = b.toList))))) := by
  let eqv : Bool := decide (a.toList = b.toList)
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "!==" topName rightName (some "bytes"))).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName
          ++ [.opcode "OP_EQUAL"] ++ [.opcode "OP_NOT"] := by
      rfl
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hEqRun :
        runOps [.dup, .pickStruct (d + 1), .opcode "OP_EQUAL"] stkSt =
          .ok (stkSt.push (.vBool eqv)) := by
      unfold eqv
      exact runOps_dup_pickStructSucc_bytesOpcode_d0_dge2
        topName rightName k_top k_right tsm_rest anfSt stkSt a b d "OP_EQUAL"
        (.vBool (decide (a.toList = b.toList)))
        hAgrees hAtDepth hLookupL hLookupR
        (by
          intro rightV hRight
          have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
              .vBytes b :: .vBytes a :: stkSt.stack := by
            unfold StackState.push
            rw [hRight]
          exact Stack.Sim.runOpcode_EQUAL_bytesBytes
            ((stkSt.push (.vBytes a)).push rightV) a b stkSt.stack hMidStk)
    have hNotStk : (stkSt.push (.vBool eqv)).stack = .vBool eqv :: stkSt.stack := by
      unfold StackState.push
      rfl
    have hNot :
        runOpcode "OP_NOT" (stkSt.push (.vBool eqv)) =
          .ok ({stkSt.push (.vBool eqv) with stack := stkSt.stack}.push (.vBool (!eqv))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool eqv)) eqv stkSt.stack hNotStk
    have hPostEq :
        ({stkSt.push (.vBool eqv) with stack := stkSt.stack}.push (.vBool (!eqv)))
          = stkSt.push (.vBool (!eqv)) := by
      unfold StackState.push
      cases stkSt
      simp
    rw [hPostEq] at hNot
    show runOps ([.dup, .pickStruct (d + 1), .opcode "OP_EQUAL"] ++ [.opcode "OP_NOT"]) stkSt =
      .ok (stkSt.push (.vBool (!eqv)))
    exact runOps_loadThenOpcode_unconditional
      [.dup, .pickStruct (d + 1), .opcode "OP_EQUAL"] "OP_NOT" stkSt
      (stkSt.push (.vBool eqv)) (stkSt.push (.vBool (!eqv))) hEqRun hNot
  · refine ⟨?_, (.vBool (!(decide (a.toList = b.toList)))), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

theorem stageC_simpleStep_binOp_AND_bytes_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (d : Nat)
    (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x &&& y) a b = some out)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "&" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "&" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_d0_dge2_core
    (op := "&") (opcode := "OP_AND") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_AND_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b out stkSt.stack hMidStk hZip

theorem stageC_simpleStep_binOp_OR_bytes_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (d : Nat)
    (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x ||| y) a b = some out)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "|" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "|" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_d0_dge2_core
    (op := "|") (opcode := "OP_OR") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_OR_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b out stkSt.stack hMidStk hZip

theorem stageC_simpleStep_binOp_XOR_bytes_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (d : Nat)
    (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x ^^^ y) a b = some out)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.binOp "^" topName rightName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "^" topName rightName rt) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_d0_dge2_core
    (op := "^") (opcode := "OP_XOR") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (rightName := rightName)
    (k_top := k_top) (k_right := k_right) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b) (d := d)
    hAgrees hAtDepth hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_XOR_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b out stkSt.stack hMidStk hZip

/-- Operational discharge for `binOp "-" left right _` when `left` is at
depth 1 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_SUB_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "-" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a - b)))
    ∧ simpleStepRel (.mk bn (.binOp "-" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a - b)))
        (stkSt.push (.vBigint (a - b))) := by
  refine ⟨?_, ?_⟩
  · show runOps
        (loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_SUB"]) stkSt
        = .ok (stkSt.push (.vBigint (a - b)))
    have h := agreesTagged_binOp_SUB_d1d0_unconditional
      topName botName k_top k_bot tsm_rest bn anfSt stkSt a b
      hAgrees hLookupL hLookupR hFresh
    rw [hLoadLeftShape, hLoadRightShape]
    exact h.1
  · refine ⟨?_, (.vBigint (a - b)), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for `binOp "*" left right _` when `left` is at
depth 1 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_MUL_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "*" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a * b)))
    ∧ simpleStepRel (.mk bn (.binOp "*" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a * b)))
        (stkSt.push (.vBigint (a * b))) := by
  refine ⟨?_, ?_⟩
  · show runOps
        (loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_MUL"]) stkSt
        = .ok (stkSt.push (.vBigint (a * b)))
    have h := agreesTagged_binOp_MUL_d1d0_unconditional
      topName botName k_top k_bot tsm_rest bn anfSt stkSt a b
      hAgrees hLookupL hLookupR hFresh
    rw [hLoadLeftShape, hLoadRightShape]
    exact h.1
  · refine ⟨?_, (.vBigint (a * b)), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for numeric `binOp "===" left right none` when
`left` is at depth 1 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_NUMEQUAL_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "===" botName topName none)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a = b))))
    ∧ simpleStepRel (.mk bn (.binOp "===" botName topName none) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a = b))))
        (stkSt.push (.vBool (decide (a = b)))) := by
  refine ⟨?_, ?_⟩
  · show runOps
        (loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_NUMEQUAL"]) stkSt
        = .ok (stkSt.push (.vBool (decide (a = b))))
    have h := agreesTagged_binOp_NUMEQUAL_d1d0_unconditional
      topName botName k_top k_bot tsm_rest bn anfSt stkSt a b
      hAgrees hLookupL hLookupR hFresh
    rw [hLoadLeftShape, hLoadRightShape]
    exact h.1
  · refine ⟨?_, (.vBool (decide (a = b))), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

theorem stageC_simpleStep_binOp_DIV_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "/" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a / b)))
    ∧ simpleStepRel (.mk bn (.binOp "/" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a / b)))
        (stkSt.push (.vBigint (a / b))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := "/") (opcode := "OP_DIV") (rt := rt) (out := .vBigint (a / b))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_DIV_intInt_nonzero
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk hNonzero

theorem stageC_simpleStep_binOp_MOD_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hNonzero : b ≠ 0)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "%" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBigint (a % b)))
    ∧ simpleStepRel (.mk bn (.binOp "%" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBigint (a % b)))
        (stkSt.push (.vBigint (a % b))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := "%") (opcode := "OP_MOD") (rt := rt) (out := .vBigint (a % b))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_MOD_intInt_nonzero
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk hNonzero

theorem stageC_simpleStep_binOp_LESSTHAN_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "<" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a < b))))
    ∧ simpleStepRel (.mk bn (.binOp "<" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a < b))))
        (stkSt.push (.vBool (decide (a < b)))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := "<") (opcode := "OP_LESSTHAN") (rt := rt) (out := .vBool (decide (a < b)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_LESSTHAN_intInt
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk

theorem stageC_simpleStep_binOp_LESSTHANOREQUAL_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "<=" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≤ b))))
    ∧ simpleStepRel (.mk bn (.binOp "<=" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≤ b))))
        (stkSt.push (.vBool (decide (a ≤ b)))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := "<=") (opcode := "OP_LESSTHANOREQUAL") (rt := rt) (out := .vBool (decide (a ≤ b)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_LESSTHANOREQUAL_intInt
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk

theorem stageC_simpleStep_binOp_GREATERTHAN_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp ">" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a > b))))
    ∧ simpleStepRel (.mk bn (.binOp ">" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a > b))))
        (stkSt.push (.vBool (decide (a > b)))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := ">") (opcode := "OP_GREATERTHAN") (rt := rt) (out := .vBool (decide (a > b)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_GREATERTHAN_intInt
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk

theorem stageC_simpleStep_binOp_GREATERTHANOREQUAL_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp ">=" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≥ b))))
    ∧ simpleStepRel (.mk bn (.binOp ">=" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≥ b))))
        (stkSt.push (.vBool (decide (a ≥ b)))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := ">=") (opcode := "OP_GREATERTHANOREQUAL") (rt := rt) (out := .vBool (decide (a ≥ b)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_GREATERTHANOREQUAL_intInt
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk

theorem stageC_simpleStep_binOp_NUMNOTEQUAL_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "!==" botName topName none)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ b))))
    ∧ simpleStepRel (.mk bn (.binOp "!==" botName topName none) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ b))))
        (stkSt.push (.vBool (decide (a ≠ b)))) := by
  -- Issue #116: numeric `!==` 2-opcode tail (see NUMNOTEQUAL_d0d1).
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "!==" botName topName none)).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT"] := by rfl
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hEqRun :
        runOps [.over, .over, .opcode "OP_NUMEQUAL"] stkSt =
          .ok (stkSt.push (.vBool (decide (a = b)))) :=
      runOps_two_over_intOpcode_d1d0
        topName botName k_top k_bot tsm_rest anfSt stkSt a b "OP_NUMEQUAL"
        (.vBool (decide (a = b))) hAgrees hLookupL hLookupR
        (by
          intro topV hTop
          have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
              .vBigint b :: .vBigint a :: stkSt.stack := by
            unfold StackState.push
            rw [hTop]
          exact Stack.Sim.runOpcode_NUMEQUAL_intInt
            ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk)
    have hNotStk : (stkSt.push (.vBool (decide (a = b)))).stack =
        .vBool (decide (a = b)) :: stkSt.stack := by unfold StackState.push; rfl
    have hNot :
        runOpcode "OP_NOT" (stkSt.push (.vBool (decide (a = b)))) =
          .ok ({stkSt.push (.vBool (decide (a = b))) with stack := stkSt.stack}.push
              (.vBool (!decide (a = b)))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool (decide (a = b))))
        (decide (a = b)) stkSt.stack hNotStk
    have hPostEq :
        ({stkSt.push (.vBool (decide (a = b))) with stack := stkSt.stack}.push
            (.vBool (!decide (a = b))))
          = stkSt.push (.vBool (decide (a ≠ b))) := by
      have hval : (!decide (a = b)) = decide (a ≠ b) := by
        by_cases h : a = b <;> simp [h]
      rw [hval]; unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hNot
    show runOps ([.over, .over, .opcode "OP_NUMEQUAL"] ++ [.opcode "OP_NOT"]) stkSt =
      .ok (stkSt.push (.vBool (decide (a ≠ b))))
    exact runOps_loadThenOpcode_unconditional
      [.over, .over, .opcode "OP_NUMEQUAL"] "OP_NOT" stkSt
      (stkSt.push (.vBool (decide (a = b)))) (stkSt.push (.vBool (decide (a ≠ b))))
      hEqRun hNot
  · refine ⟨?_, (.vBool (decide (a ≠ b))), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

theorem stageC_simpleStep_binOp_BOOLAND_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "&&" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0))))
    ∧ simpleStepRel (.mk bn (.binOp "&&" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ 0 ∧ b ≠ 0))))
        (stkSt.push (.vBool (decide (a ≠ 0 ∧ b ≠ 0)))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := "&&") (opcode := "OP_BOOLAND") (rt := rt)
    (out := .vBool (decide (a ≠ 0 ∧ b ≠ 0)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_BOOLAND_intInt
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk

theorem stageC_simpleStep_binOp_BOOLOR_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "||" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0))))
    ∧ simpleStepRel (.mk bn (.binOp "||" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a ≠ 0 ∨ b ≠ 0))))
        (stkSt.push (.vBool (decide (a ≠ 0 ∨ b ≠ 0)))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := "||") (opcode := "OP_BOOLOR") (rt := rt)
    (out := .vBool (decide (a ≠ 0 ∨ b ≠ 0)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_BOOLOR_intInt
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk

theorem stageC_simpleStep_binOp_LSHIFT_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "<<" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
    ∧ simpleStepRel (.mk bn (.binOp "<<" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
        (stkSt.push (.vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := "<<") (opcode := "OP_LSHIFT") (rt := rt)
    (out := .vBytes (Stack.lshiftBytes (Stack.encodeMinimalLE a) b.toNat))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_LSHIFT_intInt
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk

theorem stageC_simpleStep_binOp_RSHIFT_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp ">>" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
    ∧ simpleStepRel (.mk bn (.binOp ">>" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat)))
        (stkSt.push (.vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))) := by
  apply stageC_simpleStep_binOp_d1d0_core
    (op := ">>") (opcode := "OP_RSHIFT") (rt := rt)
    (out := .vBytes (Stack.rshiftBytes (Stack.encodeMinimalLE a) b.toNat))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBigint a)).push topV).stack =
        .vBigint b :: .vBigint a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_RSHIFT_intInt
      ((stkSt.push (.vBigint a)).push topV) a b stkSt.stack hMidStk

/-- Operational discharge for byte `binOp "===" left right (some "bytes")`
when `left` is at depth 1 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_BYTES_EQUAL_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "===" botName topName (some "bytes"))).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a.toList = b.toList))))
    ∧ simpleStepRel (.mk bn (.binOp "===" botName topName (some "bytes")) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a.toList = b.toList))))
        (stkSt.push (.vBool (decide (a.toList = b.toList)))) := by
  apply stageC_simpleStep_binOp_bytes_d1d0_core
    (op := "===") (opcode := "OP_EQUAL") (rt := some "bytes")
    (out := .vBool (decide (a.toList = b.toList)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBytes a)).push topV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_EQUAL_bytesBytes
      ((stkSt.push (.vBytes a)).push topV) a b stkSt.stack hMidStk

/-- Operational discharge for byte `binOp "!==" left right (some "bytes")`
when `left` is at depth 1 and `right` is at depth 0. -/
theorem stageC_simpleStep_binOp_BYTES_NOTEQUAL_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "!==" botName topName (some "bytes"))).1 stkSt
      = .ok (stkSt.push (.vBool (!(decide (a.toList = b.toList)))))
    ∧ simpleStepRel (.mk bn (.binOp "!==" botName topName (some "bytes")) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (!(decide (a.toList = b.toList)))))
        (stkSt.push (.vBool (!(decide (a.toList = b.toList))))) := by
  let eqv : Bool := decide (a.toList = b.toList)
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "!==" botName topName (some "bytes"))).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_EQUAL"] ++ [.opcode "OP_NOT"] := by
      rfl
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hEqRun :
        runOps [.over, .over, .opcode "OP_EQUAL"] stkSt =
          .ok (stkSt.push (.vBool eqv)) := by
      unfold eqv
      exact runOps_two_over_bytesOpcode_d1d0
        topName botName k_top k_bot tsm_rest anfSt stkSt a b "OP_EQUAL"
        (.vBool (decide (a.toList = b.toList)))
        hAgrees hLookupL hLookupR
        (by
          intro topV hTop
          have hMidStk : ((stkSt.push (.vBytes a)).push topV).stack =
              .vBytes b :: .vBytes a :: stkSt.stack := by
            unfold StackState.push
            rw [hTop]
          exact Stack.Sim.runOpcode_EQUAL_bytesBytes
            ((stkSt.push (.vBytes a)).push topV) a b stkSt.stack hMidStk)
    have hNotStk : (stkSt.push (.vBool eqv)).stack = .vBool eqv :: stkSt.stack := by
      unfold StackState.push
      rfl
    have hNot :
        runOpcode "OP_NOT" (stkSt.push (.vBool eqv)) =
          .ok ({stkSt.push (.vBool eqv) with stack := stkSt.stack}.push (.vBool (!eqv))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool eqv)) eqv stkSt.stack hNotStk
    have hPostEq :
        ({stkSt.push (.vBool eqv) with stack := stkSt.stack}.push (.vBool (!eqv)))
          = stkSt.push (.vBool (!eqv)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hNot
    show runOps ([.over, .over, .opcode "OP_EQUAL"] ++ [.opcode "OP_NOT"]) stkSt =
      .ok (stkSt.push (.vBool (!eqv)))
    exact runOps_loadThenOpcode_unconditional
      [.over, .over, .opcode "OP_EQUAL"] "OP_NOT" stkSt
      (stkSt.push (.vBool eqv)) (stkSt.push (.vBool (!eqv))) hEqRun hNot
  · refine ⟨?_, (.vBool (!(decide (a.toList = b.toList)))), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for byte `binOp "===" left right (some "bytes")`
when `left` is at depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_BYTES_EQUAL_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "===" topName botName (some "bytes"))).1 stkSt
      = .ok (stkSt.push (.vBool (decide (a.toList = b.toList))))
    ∧ simpleStepRel (.mk bn (.binOp "===" topName botName (some "bytes")) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (decide (a.toList = b.toList))))
        (stkSt.push (.vBool (decide (a.toList = b.toList)))) := by
  apply stageC_simpleStep_binOp_bytes_d0d1_core
    (op := "===") (opcode := "OP_EQUAL") (rt := some "bytes")
    (out := .vBool (decide (a.toList = b.toList)))
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_EQUAL_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b stkSt.stack hMidStk

/-- Operational discharge for byte `binOp "!==" left right (some "bytes")`
when `left` is at depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_binOp_BYTES_NOTEQUAL_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "!==" topName botName (some "bytes"))).1 stkSt
      = .ok (stkSt.push (.vBool (!(decide (a.toList = b.toList)))))
    ∧ simpleStepRel (.mk bn (.binOp "!==" topName botName (some "bytes")) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBool (!(decide (a.toList = b.toList)))))
        (stkSt.push (.vBool (!(decide (a.toList = b.toList))))) := by
  let eqv : Bool := decide (a.toList = b.toList)
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "!==" topName botName (some "bytes"))).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
              botName
          ++ [.opcode "OP_EQUAL"] ++ [.opcode "OP_NOT"] := by
      rfl
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    have hEqRun :
        runOps [.dup, .pickStruct 2, .opcode "OP_EQUAL"] stkSt =
          .ok (stkSt.push (.vBool eqv)) := by
      unfold eqv
      exact runOps_dup_pickStruct2_bytesOpcode_d0d1
        topName botName k_top k_bot tsm_rest anfSt stkSt a b "OP_EQUAL"
        (.vBool (decide (a.toList = b.toList)))
        hAgrees hLookupL hLookupR
        (by
          intro rightV hRight
          have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
              .vBytes b :: .vBytes a :: stkSt.stack := by
            unfold StackState.push
            rw [hRight]
          exact Stack.Sim.runOpcode_EQUAL_bytesBytes
            ((stkSt.push (.vBytes a)).push rightV) a b stkSt.stack hMidStk)
    have hNotStk : (stkSt.push (.vBool eqv)).stack = .vBool eqv :: stkSt.stack := by
      unfold StackState.push
      rfl
    have hNot :
        runOpcode "OP_NOT" (stkSt.push (.vBool eqv)) =
          .ok ({stkSt.push (.vBool eqv) with stack := stkSt.stack}.push (.vBool (!eqv))) :=
      Stack.Sim.runOpcode_NOT_bool (stkSt.push (.vBool eqv)) eqv stkSt.stack hNotStk
    have hPostEq :
        ({stkSt.push (.vBool eqv) with stack := stkSt.stack}.push (.vBool (!eqv)))
          = stkSt.push (.vBool (!eqv)) := by
      unfold StackState.push; cases stkSt; simp
    rw [hPostEq] at hNot
    show runOps ([.dup, .pickStruct 2, .opcode "OP_EQUAL"] ++ [.opcode "OP_NOT"]) stkSt =
      .ok (stkSt.push (.vBool (!eqv)))
    exact runOps_loadThenOpcode_unconditional
      [.dup, .pickStruct 2, .opcode "OP_EQUAL"] "OP_NOT" stkSt
      (stkSt.push (.vBool eqv)) (stkSt.push (.vBool (!eqv))) hEqRun hNot
  · refine ⟨?_, (.vBool (!(decide (a.toList = b.toList)))), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

theorem stageC_simpleStep_binOp_AND_bytes_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x &&& y) a b = some out)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "&" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "&" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_d0d1_core
    (op := "&") (opcode := "OP_AND") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_AND_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b out stkSt.stack hMidStk hZip

theorem stageC_simpleStep_binOp_OR_bytes_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x ||| y) a b = some out)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "|" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "|" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_d0d1_core
    (op := "|") (opcode := "OP_OR") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_OR_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b out stkSt.stack hMidStk hZip

theorem stageC_simpleStep_binOp_XOR_bytes_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x ^^^ y) a b = some out)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "^" topName botName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "^" topName botName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_d0d1_core
    (op := "^") (opcode := "OP_XOR") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro rightV hRight
    have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hRight]
    exact Stack.Sim.runOpcode_XOR_bytesBytes
      ((stkSt.push (.vBytes a)).push rightV) a b out stkSt.stack hMidStk hZip

theorem stageC_simpleStep_binOp_AND_bytes_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x &&& y) a b = some out)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "&" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "&" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_d1d0_core
    (op := "&") (opcode := "OP_AND") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBytes a)).push topV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_AND_bytesBytes
      ((stkSt.push (.vBytes a)).push topV) a b out stkSt.stack hMidStk hZip

theorem stageC_simpleStep_binOp_OR_bytes_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x ||| y) a b = some out)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "|" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "|" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_d1d0_core
    (op := "|") (opcode := "OP_OR") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBytes a)).push topV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_OR_bytesBytes
      ((stkSt.push (.vBytes a)).push topV) a b out stkSt.stack hMidStk hZip

theorem stageC_simpleStep_binOp_XOR_bytes_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b out : ByteArray) (rt : Option String)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hZip : zipBytesWith? (fun x y => x ^^^ y) a b = some out)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.binOp "^" botName topName rt)).1 stkSt
      = .ok (stkSt.push (.vBytes out))
    ∧ simpleStepRel (.mk bn (.binOp "^" botName topName rt) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes out))
        (stkSt.push (.vBytes out)) := by
  apply stageC_simpleStep_binOp_bytes_d1d0_core
    (op := "^") (opcode := "OP_XOR") (rt := rt) (out := .vBytes out)
    (bn := bn) (topName := topName) (botName := botName)
    (k_top := k_top) (k_bot := k_bot) (tsm_rest := tsm_rest)
    (anfSt := anfSt) (stkSt := stkSt) (a := a) (b := b)
    hAgrees hLookupL hLookupR hFresh hLoadLeftShape hLoadRightShape
  · rfl
  · intro topV hTop
    have hMidStk : ((stkSt.push (.vBytes a)).push topV).stack =
        .vBytes b :: .vBytes a :: stkSt.stack := by
      unfold StackState.push
      rw [hTop]
    exact Stack.Sim.runOpcode_XOR_bytesBytes
      ((stkSt.push (.vBytes a)).push topV) a b out stkSt.stack hMidStk hZip

/-- Operational discharge for builtin `cat(left, right)` when `left` is at
depth 1 and `right` is at depth 0. -/
theorem stageC_simpleStep_call_cat_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "cat" [botName, topName])).1 stkSt
      = .ok (stkSt.push (.vBytes (a ++ b)))
    ∧ simpleStepRel (.mk bn (.call "cat" [botName, topName]) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (a ++ b)))
        (stkSt.push (.vBytes (a ++ b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "cat" [botName, topName])).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_CAT"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_cat
          (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn botName topName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_two_over_bytesOpcode_d1d0
      topName botName k_top k_bot tsm_rest anfSt stkSt a b "OP_CAT"
      (.vBytes (a ++ b)) hAgrees hLookupL hLookupR
      (by
        intro topV hTop
        have hMidStk : ((stkSt.push (.vBytes a)).push topV).stack =
            .vBytes b :: .vBytes a :: stkSt.stack := by
          unfold StackState.push
          rw [hTop]
        exact Stack.Sim.runOpcode_CAT_bytesBytes
          ((stkSt.push (.vBytes a)).push topV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBytes (a ++ b)), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `cat(left, right)` when `left` is at
depth 0 and `right` is at depth 1. -/
theorem stageC_simpleStep_call_cat_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "cat" [topName, botName])).1 stkSt
      = .ok (stkSt.push (.vBytes (a ++ b)))
    ∧ simpleStepRel (.mk bn (.call "cat" [topName, botName]) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (a ++ b)))
        (stkSt.push (.vBytes (a ++ b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "cat" [topName, botName])).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
              botName
          ++ [.opcode "OP_CAT"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_cat
          (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn topName botName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStruct2_bytesOpcode_d0d1
      topName botName k_top k_bot tsm_rest anfSt stkSt a b "OP_CAT"
      (.vBytes (a ++ b)) hAgrees hLookupL hLookupR
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
            .vBytes b :: .vBytes a :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_CAT_bytesBytes
          ((stkSt.push (.vBytes a)).push rightV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBytes (a ++ b)), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `cat(left, right)` when `left` is at
depth >= 2 and `right` is at depth 0. -/
theorem stageC_simpleStep_call_cat_dge2_d0
    (bn topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName = [.pickStruct d])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName =
        [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "cat" [leftName, topName])).1 stkSt
      = .ok (stkSt.push (.vBytes (a ++ b)))
    ∧ simpleStepRel (.mk bn (.call "cat" [leftName, topName]) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (a ++ b)))
        (stkSt.push (.vBytes (a ++ b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "cat" [leftName, topName])).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) leftName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push leftName) topName
          ++ [.opcode "OP_CAT"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_cat
          (untagSm ((topName, k_top) :: tsm_rest)) bn leftName topName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_pickStruct_over_bytesOpcode_dge2_d0
      topName leftName k_top k_left tsm_rest anfSt stkSt a b d "OP_CAT"
      (.vBytes (a ++ b)) hAgrees hAtDepth hLookupL hLookupR
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
            .vBytes b :: .vBytes a :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_CAT_bytesBytes
          ((stkSt.push (.vBytes a)).push rightV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBytes (a ++ b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `cat(left, right)` when `left` is at
depth 0 and `right` is at depth >= 2. -/
theorem stageC_simpleStep_call_cat_d0_dge2
    (bn topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : ByteArray) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBytes b))
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadLeftShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadRightShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "cat" [topName, rightName])).1 stkSt
      = .ok (stkSt.push (.vBytes (a ++ b)))
    ∧ simpleStepRel (.mk bn (.call "cat" [topName, rightName]) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (a ++ b)))
        (stkSt.push (.vBytes (a ++ b))) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "cat" [topName, rightName])).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) rightName
          ++ [.opcode "OP_CAT"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_cat
          (untagSm ((topName, k_top) :: tsm_rest)) bn topName rightName)
    rw [hLower, hLoadLeftShape, hLoadRightShape]
    exact runOps_dup_pickStructSucc_bytesOpcode_d0_dge2
      topName rightName k_top k_right tsm_rest anfSt stkSt a b d "OP_CAT"
      (.vBytes (a ++ b)) hAgrees hAtDepth hLookupL hLookupR
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBytes a)).push rightV).stack =
            .vBytes b :: .vBytes a :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_CAT_bytesBytes
          ((stkSt.push (.vBytes a)).push rightV) a b stkSt.stack hMidStk)
  · refine ⟨?_, (.vBytes (a ++ b)), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational stack-shape discharge for builtin `split(data, index)` when
`data` is at depth 1 and `index` is at depth 0.

The result is the exact Script stack: suffix on top and prefix below it.
It is deliberately not a `simpleStepRel` witness until Stage C can model
the unnamed prefix item retained by `OP_SPLIT`. -/
theorem stageC_run_call_split_d1d0_stack_shape
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupData : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (topName, k_top) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size)
    (hLoadDataShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadIndexShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "split" [botName, topName])).1 stkSt
      = .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size))) := by
  have hLower :
      (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        bn (.call "split" [botName, topName])).1 =
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        ++ loadRef
            ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
            topName
        ++ [.opcode "OP_SPLIT"] :=
    congrArg Prod.fst
      (Stack.Sim.lower_call_split
        (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        bn botName topName)
  rw [hLower, hLoadDataShape, hLoadIndexShape]
  exact runOps_two_over_split_d1d0_stack_shape
    topName botName k_top k_bot tsm_rest anfSt stkSt bs idx
    hAgrees hLookupData hLookupIndex hLe

/-- Split bridge for the current Stage C relation gap: the lowered
`split(data, index)` execution has suffix on top and an unnamed prefix
retained directly below it. This packages the existing VM stack-shape
theorem with a retained-prefix agreement predicate instead of forcing it
through `simpleStepRel`, which only models one pushed binding. -/
theorem stageC_call_split_d1d0_retainedPrefix
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupData : lookupAnfByKind anfSt (botName, k_bot) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (topName, k_top) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadDataShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadIndexShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "split" [botName, topName])).1 stkSt
      = .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size)))
    ∧ agreesTaggedWithRetainedPrefix
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (bs.extract idx bs.size)))
        ((stkSt.push (.vBytes (bs.extract 0 idx))).push
          (.vBytes (bs.extract idx bs.size)))
        (.vBytes (bs.extract 0 idx)) := by
  refine ⟨?_, ?_⟩
  · exact stageC_run_call_split_d1d0_stack_shape
      bn topName botName k_top k_bot tsm_rest anfSt stkSt bs idx
      hAgrees hLookupData hLookupIndex hLe hLoadDataShape hLoadIndexShape
  · exact agreesTagged_push_with_retained_prefix
      ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
      bn anfSt stkSt (.vBytes (bs.extract 0 idx))
      (.vBytes (bs.extract idx bs.size)) hAgrees
      (by
        show freshIn bn (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        unfold untagSm
        exact hFresh)

/-- Operational stack-shape discharge for builtin `split(data, index)` when
`data` is at depth 0 and `index` is at depth 1. -/
theorem stageC_run_call_split_d0d1_stack_shape
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupData : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (botName, k_bot) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size)
    (hLoadDataShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadIndexShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "split" [topName, botName])).1 stkSt
      = .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size))) := by
  have hLower :
      (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        bn (.call "split" [topName, botName])).1 =
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        ++ loadRef
            ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
            botName
        ++ [.opcode "OP_SPLIT"] :=
    congrArg Prod.fst
      (Stack.Sim.lower_call_split
        (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        bn topName botName)
  rw [hLower, hLoadDataShape, hLoadIndexShape]
  exact runOps_dup_pickStruct2_split_d0d1_stack_shape
    topName botName k_top k_bot tsm_rest anfSt stkSt bs idx
    hAgrees hLookupData hLookupIndex hLe

/-- Retained-prefix bridge for builtin `split(data, index)` when `data` is
at depth 0 and `index` is at depth 1. The named ANF result tracks the
suffix on top; the prefix remains as an unnamed stack item below it. -/
theorem stageC_call_split_d0d1_retainedPrefix
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupData : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (botName, k_bot) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadDataShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadIndexShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "split" [topName, botName])).1 stkSt
      = .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size)))
    ∧ agreesTaggedWithRetainedPrefix
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (bs.extract idx bs.size)))
        ((stkSt.push (.vBytes (bs.extract 0 idx))).push
          (.vBytes (bs.extract idx bs.size)))
        (.vBytes (bs.extract 0 idx)) := by
  refine ⟨?_, ?_⟩
  · exact stageC_run_call_split_d0d1_stack_shape
      bn topName botName k_top k_bot tsm_rest anfSt stkSt bs idx
      hAgrees hLookupData hLookupIndex hLe hLoadDataShape hLoadIndexShape
  · exact agreesTagged_push_with_retained_prefix
      ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
      bn anfSt stkSt (.vBytes (bs.extract 0 idx))
      (.vBytes (bs.extract idx bs.size)) hAgrees
      (by
        show freshIn bn (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
        unfold untagSm
        exact hFresh)

/-- Operational stack-shape discharge for builtin `split(data, index)` when
`data` is at depth >= 2 and `index` is at depth 0. -/
theorem stageC_run_call_split_dge2_d0_stack_shape
    (bn topName dataName : String) (k_top k_data : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (dataName, k_data))
    (hLookupData : lookupAnfByKind anfSt (dataName, k_data) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (topName, k_top) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size)
    (hLoadDataShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) dataName = [.pickStruct d])
    (hLoadIndexShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push dataName) topName =
        [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "split" [dataName, topName])).1 stkSt
      = .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size))) := by
  have hLower :
      (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
        bn (.call "split" [dataName, topName])).1 =
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) dataName
        ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push dataName) topName
        ++ [.opcode "OP_SPLIT"] :=
    congrArg Prod.fst
      (Stack.Sim.lower_call_split
        (untagSm ((topName, k_top) :: tsm_rest)) bn dataName topName)
  rw [hLower, hLoadDataShape, hLoadIndexShape]
  exact runOps_pickStruct_over_split_dge2_d0_stack_shape
    topName dataName k_top k_data tsm_rest anfSt stkSt bs idx d
    hAgrees hAtDepth hLookupData hLookupIndex hLe

/-- Retained-prefix bridge for builtin `split(data, index)` when `data` is
at depth >= 2 and `index` is at depth 0. -/
theorem stageC_call_split_dge2_d0_retainedPrefix
    (bn topName dataName : String) (k_top k_data : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (dataName, k_data))
    (hLookupData : lookupAnfByKind anfSt (dataName, k_data) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (topName, k_top) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadDataShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) dataName = [.pickStruct d])
    (hLoadIndexShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push dataName) topName =
        [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "split" [dataName, topName])).1 stkSt
      = .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size)))
    ∧ agreesTaggedWithRetainedPrefix
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (bs.extract idx bs.size)))
        ((stkSt.push (.vBytes (bs.extract 0 idx))).push
          (.vBytes (bs.extract idx bs.size)))
        (.vBytes (bs.extract 0 idx)) := by
  refine ⟨?_, ?_⟩
  · exact stageC_run_call_split_dge2_d0_stack_shape
      bn topName dataName k_top k_data tsm_rest anfSt stkSt bs idx d
      hAgrees hAtDepth hLookupData hLookupIndex hLe hLoadDataShape hLoadIndexShape
  · exact agreesTagged_push_with_retained_prefix
      ((topName, k_top) :: tsm_rest)
      bn anfSt stkSt (.vBytes (bs.extract 0 idx))
      (.vBytes (bs.extract idx bs.size)) hAgrees
      (by
        show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
        unfold untagSm
        exact hFresh)

/-- Operational stack-shape discharge for builtin `split(data, index)` when
`data` is at depth 0 and `index` is at depth >= 2. -/
theorem stageC_run_call_split_d0_dge2_stack_shape
    (bn topName indexName : String) (k_top k_index : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (indexName, k_index))
    (hLookupData : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (indexName, k_index) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size)
    (hLoadDataShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadIndexShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) indexName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "split" [topName, indexName])).1 stkSt
      = .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size))) := by
  have hLower :
      (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
        bn (.call "split" [topName, indexName])).1 =
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName
        ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) indexName
        ++ [.opcode "OP_SPLIT"] :=
    congrArg Prod.fst
      (Stack.Sim.lower_call_split
        (untagSm ((topName, k_top) :: tsm_rest)) bn topName indexName)
  rw [hLower, hLoadDataShape, hLoadIndexShape]
  exact runOps_dup_pickStructSucc_split_d0_dge2_stack_shape
    topName indexName k_top k_index tsm_rest anfSt stkSt bs idx d
    hAgrees hAtDepth hLookupData hLookupIndex hLe

/-- Retained-prefix bridge for builtin `split(data, index)` when `data` is
at depth 0 and `index` is at depth >= 2. -/
theorem stageC_call_split_d0_dge2_retainedPrefix
    (bn topName indexName : String) (k_top k_index : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (bs : ByteArray) (idx d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (indexName, k_index))
    (hLookupData : lookupAnfByKind anfSt (topName, k_top) = some (.vBytes bs))
    (hLookupIndex : lookupAnfByKind anfSt (indexName, k_index) =
      some (.vBigint (idx : Int)))
    (hLe : idx ≤ bs.size)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadDataShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadIndexShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) indexName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "split" [topName, indexName])).1 stkSt
      = .ok ((stkSt.push (.vBytes (bs.extract 0 idx))).push
        (.vBytes (bs.extract idx bs.size)))
    ∧ agreesTaggedWithRetainedPrefix
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes (bs.extract idx bs.size)))
        ((stkSt.push (.vBytes (bs.extract 0 idx))).push
          (.vBytes (bs.extract idx bs.size)))
        (.vBytes (bs.extract 0 idx)) := by
  refine ⟨?_, ?_⟩
  · exact stageC_run_call_split_d0_dge2_stack_shape
      bn topName indexName k_top k_index tsm_rest anfSt stkSt bs idx d
      hAgrees hAtDepth hLookupData hLookupIndex hLe hLoadDataShape hLoadIndexShape
  · exact agreesTagged_push_with_retained_prefix
      ((topName, k_top) :: tsm_rest)
      bn anfSt stkSt (.vBytes (bs.extract 0 idx))
      (.vBytes (bs.extract idx bs.size)) hAgrees
      (by
        show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
        unfold untagSm
        exact hFresh)

/-- Operational discharge for builtin `num2bin(value, size)` when `value`
is at depth 1 and `size` is at depth 0. -/
theorem stageC_simpleStep_call_num2bin_d1d0
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (n : Int) (size : Nat) (encoded : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupN : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint n))
    (hLookupSize : lookupAnfByKind anfSt (topName, k_top) =
      some (.vBigint (Int.ofNat size)))
    (hEnc : num2binEncode? n size = some encoded)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadValueShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
        = [.over])
    (hLoadSizeShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
          topName
        = [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "num2bin" [botName, topName])).1 stkSt
      = .ok (stkSt.push (.vBytes encoded))
    ∧ simpleStepRel (.mk bn (.call "num2bin" [botName, topName]) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes encoded))
        (stkSt.push (.vBytes encoded)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "num2bin" [botName, topName])).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) botName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push botName)
              topName
          ++ [.opcode "OP_NUM2BIN"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_num2bin
          (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn botName topName)
    rw [hLower, hLoadValueShape, hLoadSizeShape]
    exact runOps_two_over_intOpcode_d1d0
      topName botName k_top k_bot tsm_rest anfSt stkSt n (Int.ofNat size)
      "OP_NUM2BIN" (.vBytes encoded) hAgrees hLookupN hLookupSize
      (by
        intro topV hTop
        have hMidStk : ((stkSt.push (.vBigint n)).push topV).stack =
            .vBigint (Int.ofNat size) :: .vBigint n :: stkSt.stack := by
          unfold StackState.push
          rw [hTop]
        exact Stack.Sim.runOpcode_NUM2BIN_intNat
          ((stkSt.push (.vBigint n)).push topV) n size encoded stkSt.stack hMidStk hEnc)
  · refine ⟨?_, (.vBytes encoded), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `num2bin(value, size)` when `value`
is at depth 0 and `size` is at depth 1. -/
theorem stageC_simpleStep_call_num2bin_d0d1
    (bn topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (n : Int) (size : Nat) (encoded : ByteArray)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupN : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint n))
    (hLookupSize : lookupAnfByKind anfSt (botName, k_bot) =
      some (.vBigint (Int.ofNat size)))
    (hEnc : num2binEncode? n size = some encoded)
    (hFresh : freshIn bn (topName :: botName :: untagSm tsm_rest))
    (hLoadValueShape :
      loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
        = [.dup])
    (hLoadSizeShape :
      loadRef ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
          botName
        = [.pickStruct 2]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "num2bin" [topName, botName])).1 stkSt
      = .ok (stkSt.push (.vBytes encoded))
    ∧ simpleStepRel (.mk bn (.call "num2bin" [topName, botName]) none)
        ((topName, k_top) :: (botName, k_bot) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: (botName, k_bot) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes encoded))
        (stkSt.push (.vBytes encoded)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn (.call "num2bin" [topName, botName])).1 =
        loadRef (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)) topName
          ++ loadRef
              ((untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest)).push topName)
              botName
          ++ [.opcode "OP_NUM2BIN"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_num2bin
          (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
          bn topName botName)
    rw [hLower, hLoadValueShape, hLoadSizeShape]
    exact runOps_dup_pickStruct2_intOpcode_d0d1
      topName botName k_top k_bot tsm_rest anfSt stkSt n (Int.ofNat size)
      "OP_NUM2BIN" (.vBytes encoded) hAgrees hLookupN hLookupSize
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBigint n)).push rightV).stack =
            .vBigint (Int.ofNat size) :: .vBigint n :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_NUM2BIN_intNat
          ((stkSt.push (.vBigint n)).push rightV) n size encoded stkSt.stack hMidStk hEnc)
  · refine ⟨?_, (.vBytes encoded), rfl, rfl, rfl⟩
    show freshIn bn
      (untagSm ((topName, k_top) :: (botName, k_bot) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `num2bin(value, size)` when `value`
is at depth >= 2 and `size` is at depth 0. -/
theorem stageC_simpleStep_call_num2bin_dge2_d0
    (bn topName valueName : String) (k_top k_value : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (n : Int) (size : Nat)
    (encoded : ByteArray) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (valueName, k_value))
    (hLookupN : lookupAnfByKind anfSt (valueName, k_value) = some (.vBigint n))
    (hLookupSize : lookupAnfByKind anfSt (topName, k_top) =
      some (.vBigint (Int.ofNat size)))
    (hEnc : num2binEncode? n size = some encoded)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadValueShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) valueName = [.pickStruct d])
    (hLoadSizeShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push valueName) topName =
        [.over]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "num2bin" [valueName, topName])).1 stkSt
      = .ok (stkSt.push (.vBytes encoded))
    ∧ simpleStepRel (.mk bn (.call "num2bin" [valueName, topName]) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes encoded))
        (stkSt.push (.vBytes encoded)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "num2bin" [valueName, topName])).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) valueName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push valueName) topName
          ++ [.opcode "OP_NUM2BIN"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_num2bin
          (untagSm ((topName, k_top) :: tsm_rest)) bn valueName topName)
    rw [hLower, hLoadValueShape, hLoadSizeShape]
    exact runOps_pickStruct_over_intOpcode_dge2_d0
      topName valueName k_top k_value tsm_rest anfSt stkSt n (Int.ofNat size) d
      "OP_NUM2BIN" (.vBytes encoded) hAgrees hAtDepth hLookupN hLookupSize
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBigint n)).push rightV).stack =
            .vBigint (Int.ofNat size) :: .vBigint n :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_NUM2BIN_intNat
          ((stkSt.push (.vBigint n)).push rightV) n size encoded stkSt.stack hMidStk hEnc)
  · refine ⟨?_, (.vBytes encoded), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh

/-- Operational discharge for builtin `num2bin(value, size)` when `value`
is at depth 0 and `size` is at depth >= 2. -/
theorem stageC_simpleStep_call_num2bin_d0_dge2
    (bn topName sizeName : String) (k_top k_size : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (n : Int) (size : Nat)
    (encoded : ByteArray) (d : Nat)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (sizeName, k_size))
    (hLookupN : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint n))
    (hLookupSize : lookupAnfByKind anfSt (sizeName, k_size) =
      some (.vBigint (Int.ofNat size)))
    (hEnc : num2binEncode? n size = some encoded)
    (hFresh : freshIn bn (topName :: untagSm tsm_rest))
    (hLoadValueShape :
      loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName = [.dup])
    (hLoadSizeShape :
      loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) sizeName =
        [.pickStruct (d + 1)]) :
    runOps
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "num2bin" [topName, sizeName])).1 stkSt
      = .ok (stkSt.push (.vBytes encoded))
    ∧ simpleStepRel (.mk bn (.call "num2bin" [topName, sizeName]) none)
        ((topName, k_top) :: tsm_rest) anfSt stkSt
        ((bn, .binding) :: (topName, k_top) :: tsm_rest)
        (anfSt.addBinding bn (.vBytes encoded))
        (stkSt.push (.vBytes encoded)) := by
  refine ⟨?_, ?_⟩
  · have hLower :
        (lowerValue (untagSm ((topName, k_top) :: tsm_rest))
          bn (.call "num2bin" [topName, sizeName])).1 =
        loadRef (untagSm ((topName, k_top) :: tsm_rest)) topName
          ++ loadRef ((untagSm ((topName, k_top) :: tsm_rest)).push topName) sizeName
          ++ [.opcode "OP_NUM2BIN"] :=
      congrArg Prod.fst
        (Stack.Sim.lower_call_num2bin
          (untagSm ((topName, k_top) :: tsm_rest)) bn topName sizeName)
    rw [hLower, hLoadValueShape, hLoadSizeShape]
    exact runOps_dup_pickStructSucc_intOpcode_d0_dge2
      topName sizeName k_top k_size tsm_rest anfSt stkSt n (Int.ofNat size) d
      "OP_NUM2BIN" (.vBytes encoded) hAgrees hAtDepth hLookupN hLookupSize
      (by
        intro rightV hRight
        have hMidStk : ((stkSt.push (.vBigint n)).push rightV).stack =
            .vBigint (Int.ofNat size) :: .vBigint n :: stkSt.stack := by
          unfold StackState.push
          rw [hRight]
        exact Stack.Sim.runOpcode_NUM2BIN_intNat
          ((stkSt.push (.vBigint n)).push rightV) n size encoded stkSt.stack hMidStk hEnc)
  · refine ⟨?_, (.vBytes encoded), rfl, rfl, rfl⟩
    show freshIn bn (untagSm ((topName, k_top) :: tsm_rest))
    unfold untagSm
    exact hFresh



end Agrees
end RunarVerification.Stack
