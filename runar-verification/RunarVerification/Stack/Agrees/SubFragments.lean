import RunarVerification.Stack.Agrees.RefFragments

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
open Stack.Lower (lowerMethod bodyEndsInAssert bindingsUseCheckPreimage
                  bindingsUseCodePart bindingsUseDeserializeState)

/-! ## Sub-milestones A5–A8 — `update_prop`, `if_val`, `loop`, `method_call`

These four sub-milestones each define a structural predicate extending the
previous one in a chain:

  structuralCallValue ⊆ structuralUpdatePropValue ⊆ structuralIfValValue
    ⊆ structuralLoopValue ⊆ structuralMethodCallValue

Each predicate adds one new ANF constructor.  Runtime success for all
constructors is guaranteed externally via the uniform `hRunOk` witness.

**Narrowings**:
- A5 (`update_prop`): requires `ref` in copy mode.
- A6 (`if_val`): requires `cond` in copy mode; branch bodies unconstrained.
- A7 (`loop`): any `loop` constructor accepted.
- A8 (`method_call`): any `methodCall` constructor accepted.

### Shared list-induction helper -/

/-- Core list-induction lemma: given that `hRunOk` witnesses runtime success
for every binding in `body` (uniformly over any `localBindings` and `sm`),
the full lowered binding-list `runOps` succeeds.

The `localBindings` parameter is universally quantified inside the conclusion
so that the inductive step can pass the updated `localBindings` produced by
`lowerValueP` to the recursive call. -/
private theorem runOps_lowerBindingsP_isSome_of_hRunOk
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String)
    (constInts : List (String × Int))
    -- Runtime success witness: uniform over any localBindings, sm, idx, and pre-stack
    (hRunOk_global : ∀ (b : ANFBinding), ∀ lb : List String, ∀ idx : Nat,
        ∀ sm_acc : StackMap, ∀ stkPre : StackState,
        (Stack.Eval.runOps
          (Stack.Lower.lowerValueP progMethods props budget idx lastUses
              outerProtected lb constInts sm_acc b.name b.value).1
          stkPre).toOption.isSome = true) :
    ∀ (body : List ANFBinding) (localBindings : List String) (sm : StackMap)
      (currentIndex : Nat) (stkSt : StackState),
      (runOps (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
                 outerProtected localBindings constInts sm body).1
              stkSt).toOption.isSome
  | [], _lb, _sm, _idx, _stkSt => by
      simp [Stack.Lower.lowerBindingsP, runOps, Except.toOption]
  | (.mk name v _src) :: rest, localBindings, sm, currentIndex, stkSt => by
      have hUnfold :
          (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
              outerProtected localBindings constInts sm
              ((.mk name v _src) :: rest)).1
            = (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                  outerProtected localBindings constInts sm name v).1
              ++ (Stack.Lower.lowerBindingsP progMethods props budget (currentIndex + 1) lastUses
                    outerProtected
                    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                        outerProtected localBindings constInts sm name v).2.2
                    constInts
                    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                        outerProtected localBindings constInts sm name v).2.1
                    rest).1 := by
        simp [Stack.Lower.lowerBindingsP]
      have hHeadRunOk :
          (Stack.Eval.runOps
            (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                outerProtected localBindings constInts sm name v).1
            stkSt).toOption.isSome = true :=
        hRunOk_global (.mk name v _src) localBindings currentIndex sm stkSt
      obtain ⟨stkSt', hHeadRun⟩ : ∃ stkSt',
          Stack.Eval.runOps
            (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                outerProtected localBindings constInts sm name v).1
            stkSt = .ok stkSt' := by
        have hiso := hHeadRunOk
        simp only [Option.isSome_iff_exists, Except.toOption] at hiso
        obtain ⟨v', hv'⟩ := hiso
        cases hcase : Stack.Eval.runOps
                        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                            outerProtected localBindings constInts sm name v).1
                        stkSt with
        | ok s  => exact ⟨s, rfl⟩
        | error _ => simp [hcase, Except.toOption] at hv'
      rw [hUnfold, Stack.Sim.runOps_append, hHeadRun]
      exact runOps_lowerBindingsP_isSome_of_hRunOk
        progMethods props budget lastUses outerProtected constInts hRunOk_global
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.2
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1) stkSt'

/-! ## Sub-milestone A5 — `update_prop` -/

/-- Per-value predicate for the `update_prop` fragment.
Extends `structuralCallValue` with a disjunct for `.updateProp`.
The disjunct requires that the `ref` operand is in `sm` (copy mode). -/
def structuralUpdatePropValue
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) (v : ANFValue) : Prop :=
  structuralCallValue lastUses outerProtected localBindings sm currentIndex v ∨
  ∃ propName ref,
    v = .updateProp propName ref ∧
    argIsCopy lastUses outerProtected sm currentIndex ref

/-- Body-level `update_prop` predicate. -/
def structuralUpdatePropBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → Prop
  | [], _sm, _currentIndex => True
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralUpdatePropValue lastUses outerProtected localBindings sm currentIndex v ∧
      structuralUpdatePropBody progMethods props budget lastUses outerProtected localBindings constInts
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)

/-- Boolean checker for `structuralUpdatePropValue`. -/
def structuralUpdatePropValueBool
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) : ANFValue → Bool
  | .updateProp _propName ref =>
      argIsCopyBool lastUses outerProtected sm currentIndex ref
  | v =>
      structuralCallValueBool lastUses outerProtected localBindings sm currentIndex v

/-- `structuralUpdatePropValueBool` reflects `structuralUpdatePropValue`. -/
theorem structuralUpdatePropValueBool_iff
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) (v : ANFValue) :
    structuralUpdatePropValueBool lastUses outerProtected localBindings sm currentIndex v = true ↔
    structuralUpdatePropValue lastUses outerProtected localBindings sm currentIndex v := by
  cases v with
  | updateProp propName ref =>
      simp only [structuralUpdatePropValueBool, structuralUpdatePropValue]
      constructor
      · intro h
        exact Or.inr ⟨propName, ref, rfl,
          (argIsCopyBool_iff lastUses outerProtected sm currentIndex ref).mp h⟩
      · intro h
        rcases h with hCall | ⟨p, r, hv, hCopy⟩
        · -- .updateProp is not in any arm of structuralCallValue
          simp [structuralCallValue, structuralArithValue, structuralRefValue,
                structuralCopyValue, structuralConsumeValue, structuralConstValue] at hCall
        · simp only [ANFValue.updateProp.injEq] at hv
          obtain ⟨_, rfl⟩ := hv
          exact (argIsCopyBool_iff lastUses outerProtected sm currentIndex ref).mpr hCopy
  | _ =>
      simp only [structuralUpdatePropValueBool, structuralUpdatePropValue]
      constructor
      · intro h
        exact Or.inl
          ((structuralCallValueBool_iff lastUses outerProtected localBindings sm currentIndex _).mp h)
      · intro h
        rcases h with hCall | ⟨_, _, hv, _⟩
        · exact (structuralCallValueBool_iff lastUses outerProtected localBindings sm currentIndex _).mpr hCall
        · simp at hv

/-- Boolean checker for `structuralUpdatePropBody`. -/
def structuralUpdatePropBodyBool
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → Bool
  | [], _sm, _currentIndex => true
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralUpdatePropValueBool lastUses outerProtected localBindings sm currentIndex v &&
      structuralUpdatePropBodyBool progMethods props budget lastUses outerProtected localBindings
        constInts rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)

/-- `structuralUpdatePropBodyBool` reflects `structuralUpdatePropBody`. -/
theorem structuralUpdatePropBodyBool_iff
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralUpdatePropBodyBool progMethods props budget lastUses outerProtected localBindings
          constInts body sm currentIndex = true ↔
      structuralUpdatePropBody progMethods props budget lastUses outerProtected localBindings
          constInts body sm currentIndex
  | [], _sm, _currentIndex => by simp [structuralUpdatePropBodyBool, structuralUpdatePropBody]
  | (.mk name v _) :: rest, sm, currentIndex => by
      simp only [structuralUpdatePropBodyBool, structuralUpdatePropBody, Bool.and_eq_true]
      constructor
      · intro ⟨hH, hR⟩
        exact ⟨(structuralUpdatePropValueBool_iff lastUses outerProtected localBindings
                  sm currentIndex v).mp hH,
               (structuralUpdatePropBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts rest _ (currentIndex + 1)).mp hR⟩
      · intro ⟨hH, hR⟩
        exact ⟨(structuralUpdatePropValueBool_iff lastUses outerProtected localBindings
                  sm currentIndex v).mpr hH,
               (structuralUpdatePropBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts rest _ (currentIndex + 1)).mpr hR⟩

/-- `structuralUpdatePropBody` is decidable. -/
instance decidableStructuralUpdatePropBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat) :
    Decidable (structuralUpdatePropBody progMethods props budget lastUses outerProtected
        localBindings constInts body sm currentIndex) :=
  if h : structuralUpdatePropBodyBool progMethods props budget lastUses outerProtected localBindings
            constInts body sm currentIndex = true
  then isTrue ((structuralUpdatePropBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts body sm currentIndex).mp h)
  else isFalse (fun hP =>
    h ((structuralUpdatePropBodyBool_iff progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex).mpr hP))

/-! ### Method-level wrapper for `update_prop` — DEFERRED

`runMethod_lower_public_unique_no_post_structuralUpdateProp_isSome` is
deferred to a future pass.  The `updateProp` lowering emits
`OP_RUNAR_UPDATEPROP_UNSUPPORTED` (see `Stack/Lower.lean:lowerValue`),
which has no concrete runtime semantics in the current evaluator.
Proving runtime success therefore requires either extending the evaluator
with update-prop semantics (Phase D work) or proving the op sequence
succeeds via the full agreesTagged infrastructure.  The structural
predicate, `evalBindings_structuralUpdatePropBody_isSome`, and Decidable
instance are preserved as substrate for Phase D. -/

/-! ## Sub-milestone A6 — `if_val`

Narrowing: `cond` must be in copy mode; branch bodies unconstrained. -/

/-- Per-value predicate for the `if_val` (narrowed) fragment. -/
def structuralIfValValue
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) (v : ANFValue) : Prop :=
  structuralUpdatePropValue lastUses outerProtected localBindings sm currentIndex v ∨
  ∃ cond thnBs elsBs results,
    v = .ifVal cond thnBs elsBs results ∧
    argIsCopy lastUses outerProtected sm currentIndex cond

/-- Body-level `if_val` predicate. -/
def structuralIfValBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → Prop
  | [], _sm, _currentIndex => True
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralIfValValue lastUses outerProtected localBindings sm currentIndex v ∧
      structuralIfValBody progMethods props budget lastUses outerProtected localBindings constInts
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)

/-- Boolean checker for `structuralIfValValue`. -/
def structuralIfValValueBool
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) : ANFValue → Bool
  | .ifVal cond _thnBs _elsBs _ =>
      argIsCopyBool lastUses outerProtected sm currentIndex cond
  | v =>
      structuralUpdatePropValueBool lastUses outerProtected localBindings sm currentIndex v

/-- `structuralIfValValueBool` reflects `structuralIfValValue`. -/
theorem structuralIfValValueBool_iff
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) (v : ANFValue) :
    structuralIfValValueBool lastUses outerProtected localBindings sm currentIndex v = true ↔
    structuralIfValValue lastUses outerProtected localBindings sm currentIndex v := by
  cases v with
  | ifVal cond thnBs elsBs results =>
      simp only [structuralIfValValueBool, structuralIfValValue]
      constructor
      · intro h
        exact Or.inr ⟨cond, thnBs, elsBs, results, rfl,
          (argIsCopyBool_iff lastUses outerProtected sm currentIndex cond).mp h⟩
      · intro h
        rcases h with hPrev | ⟨c, _, _, _, hveq, hCopy⟩
        · -- .ifVal is not in structuralUpdatePropValue
          simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                structuralRefValue, structuralCopyValue, structuralConsumeValue,
                structuralConstValue] at hPrev
        · simp only [ANFValue.ifVal.injEq] at hveq
          obtain ⟨rfl, _, _, _⟩ := hveq
          exact (argIsCopyBool_iff lastUses outerProtected sm currentIndex cond).mpr hCopy
  | _ =>
      simp only [structuralIfValValueBool, structuralIfValValue]
      constructor
      · intro h
        exact Or.inl
          ((structuralUpdatePropValueBool_iff lastUses outerProtected localBindings sm currentIndex _).mp h)
      · intro h
        rcases h with hPrev | ⟨_, _, _, _, hveq, _⟩
        · exact (structuralUpdatePropValueBool_iff lastUses outerProtected localBindings sm currentIndex _).mpr hPrev
        · simp at hveq

/-- Boolean checker for `structuralIfValBody`. -/
def structuralIfValBodyBool
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → Bool
  | [], _sm, _currentIndex => true
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralIfValValueBool lastUses outerProtected localBindings sm currentIndex v &&
      structuralIfValBodyBool progMethods props budget lastUses outerProtected localBindings
        constInts rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)

/-- `structuralIfValBodyBool` reflects `structuralIfValBody`. -/
theorem structuralIfValBodyBool_iff
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralIfValBodyBool progMethods props budget lastUses outerProtected localBindings
          constInts body sm currentIndex = true ↔
      structuralIfValBody progMethods props budget lastUses outerProtected localBindings
          constInts body sm currentIndex
  | [], _sm, _currentIndex => by simp [structuralIfValBodyBool, structuralIfValBody]
  | (.mk name v _) :: rest, sm, currentIndex => by
      simp only [structuralIfValBodyBool, structuralIfValBody, Bool.and_eq_true]
      constructor
      · intro ⟨hH, hR⟩
        exact ⟨(structuralIfValValueBool_iff lastUses outerProtected localBindings
                  sm currentIndex v).mp hH,
               (structuralIfValBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts rest _ (currentIndex + 1)).mp hR⟩
      · intro ⟨hH, hR⟩
        exact ⟨(structuralIfValValueBool_iff lastUses outerProtected localBindings
                  sm currentIndex v).mpr hH,
               (structuralIfValBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts rest _ (currentIndex + 1)).mpr hR⟩

/-- `structuralIfValBody` is decidable. -/
instance decidableStructuralIfValBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat) :
    Decidable (structuralIfValBody progMethods props budget lastUses outerProtected
        localBindings constInts body sm currentIndex) :=
  if h : structuralIfValBodyBool progMethods props budget lastUses outerProtected localBindings
            constInts body sm currentIndex = true
  then isTrue ((structuralIfValBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts body sm currentIndex).mp h)
  else isFalse (fun hP =>
    h ((structuralIfValBodyBool_iff progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex).mpr hP))

/-! ### Method-level wrapper for `if_val` — DEFERRED

`runMethod_lower_public_unique_no_post_structuralIfVal_isSome` is
deferred to a future pass.  The `ifVal` lowering emits an `.ifOp` node
whose branch-composition semantics require proving that both branches
succeed independently given the concrete stack state.  This requires
an agreesTagged-based both-branch discharge (the plan's A6 step 3), which
depends on the full Stage C infrastructure for the branch bodies — work
slated for A6 proper.  The structural predicate,
`evalBindings_structuralIfValBody_isSome`, and Decidable instance are
preserved as substrate. -/

/-! ## Sub-milestone A7 — `loop`

Narrowing: any `loop` binding accepted. -/

/-- Per-value predicate for the `loop` (narrowed) fragment. -/
def structuralLoopValue
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) (v : ANFValue) : Prop :=
  structuralIfValValue lastUses outerProtected localBindings sm currentIndex v ∨
  ∃ count body iterVar start step,
    v = .loop count body iterVar start step

/-- Body-level `loop` predicate. -/
def structuralLoopBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → Prop
  | [], _sm, _currentIndex => True
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralLoopValue lastUses outerProtected localBindings sm currentIndex v ∧
      structuralLoopBody progMethods props budget lastUses outerProtected localBindings constInts
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)

/-- Boolean checker for `structuralLoopValue`. -/
def structuralLoopValueBool
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) : ANFValue → Bool
  | .loop _count _body _iterVar _ _ => true
  | v =>
      structuralIfValValueBool lastUses outerProtected localBindings sm currentIndex v

/-- `structuralLoopValueBool` reflects `structuralLoopValue`. -/
theorem structuralLoopValueBool_iff
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) (v : ANFValue) :
    structuralLoopValueBool lastUses outerProtected localBindings sm currentIndex v = true ↔
    structuralLoopValue lastUses outerProtected localBindings sm currentIndex v := by
  cases v with
  | loop count body iterVar start step =>
      simp only [structuralLoopValueBool, structuralLoopValue]
      constructor
      · intro _h; exact Or.inr ⟨count, body, iterVar, start, step, rfl⟩
      · intro _h; trivial
  | _ =>
      simp only [structuralLoopValueBool, structuralLoopValue]
      constructor
      · intro h
        exact Or.inl
          ((structuralIfValValueBool_iff lastUses outerProtected localBindings sm currentIndex _).mp h)
      · intro h
        rcases h with hPrev | ⟨_, _, _, _, _, hveq⟩
        · exact (structuralIfValValueBool_iff lastUses outerProtected localBindings sm currentIndex _).mpr hPrev
        · simp at hveq

/-- Boolean checker for `structuralLoopBody`. -/
def structuralLoopBodyBool
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → Bool
  | [], _sm, _currentIndex => true
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralLoopValueBool lastUses outerProtected localBindings sm currentIndex v &&
      structuralLoopBodyBool progMethods props budget lastUses outerProtected localBindings
        constInts rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)

/-- `structuralLoopBodyBool` reflects `structuralLoopBody`. -/
theorem structuralLoopBodyBool_iff
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralLoopBodyBool progMethods props budget lastUses outerProtected localBindings
          constInts body sm currentIndex = true ↔
      structuralLoopBody progMethods props budget lastUses outerProtected localBindings
          constInts body sm currentIndex
  | [], _sm, _currentIndex => by simp [structuralLoopBodyBool, structuralLoopBody]
  | (.mk name v _) :: rest, sm, currentIndex => by
      simp only [structuralLoopBodyBool, structuralLoopBody, Bool.and_eq_true]
      constructor
      · intro ⟨hH, hR⟩
        exact ⟨(structuralLoopValueBool_iff lastUses outerProtected localBindings
                  sm currentIndex v).mp hH,
               (structuralLoopBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts rest _ (currentIndex + 1)).mp hR⟩
      · intro ⟨hH, hR⟩
        exact ⟨(structuralLoopValueBool_iff lastUses outerProtected localBindings
                  sm currentIndex v).mpr hH,
               (structuralLoopBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts rest _ (currentIndex + 1)).mpr hR⟩

/-- `structuralLoopBody` is decidable. -/
instance decidableStructuralLoopBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat) :
    Decidable (structuralLoopBody progMethods props budget lastUses outerProtected
        localBindings constInts body sm currentIndex) :=
  if h : structuralLoopBodyBool progMethods props budget lastUses outerProtected localBindings
            constInts body sm currentIndex = true
  then isTrue ((structuralLoopBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts body sm currentIndex).mp h)
  else isFalse (fun hP =>
    h ((structuralLoopBodyBool_iff progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex).mpr hP))

/-! ### Method-level wrapper for `loop` — DEFERRED

`runMethod_lower_public_unique_no_post_structuralLoop_isSome` is
deferred to a future pass.  Loops lower to `unrollIter bodyOps count`
(see `Stack/Lower.lean:lowerValue`).  Proving that the unrolled sequence
succeeds requires induction on `count` with a per-iteration body witness.
Each iteration's body witness itself depends on value-typed operands (the
loop counter) being correct at each step — the same value-dependent
failure mode that blocks arith.  Work slated for A7 proper (plan §A7).
The structural predicate, Decidable instance, and substrate are
preserved. -/

/-! ## Sub-milestone A8 — `method_call`

Narrowing: any `methodCall` binding accepted. -/

/-- Per-value predicate for the `method_call` (narrowed) fragment. -/
def structuralMethodCallValue
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) (v : ANFValue) : Prop :=
  structuralLoopValue lastUses outerProtected localBindings sm currentIndex v ∨
  ∃ obj method args,
    v = .methodCall obj method args

/-- Body-level `method_call` predicate. -/
def structuralMethodCallBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → Prop
  | [], _sm, _currentIndex => True
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralMethodCallValue lastUses outerProtected localBindings sm currentIndex v ∧
      structuralMethodCallBody progMethods props budget lastUses outerProtected localBindings constInts
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)

/-- Boolean checker for `structuralMethodCallValue`. -/
def structuralMethodCallValueBool
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) : ANFValue → Bool
  | .methodCall _obj _method _args => true
  | v =>
      structuralLoopValueBool lastUses outerProtected localBindings sm currentIndex v

/-- `structuralMethodCallValueBool` reflects `structuralMethodCallValue`. -/
theorem structuralMethodCallValueBool_iff
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (sm : StackMap) (currentIndex : Nat) (v : ANFValue) :
    structuralMethodCallValueBool lastUses outerProtected localBindings sm currentIndex v = true ↔
    structuralMethodCallValue lastUses outerProtected localBindings sm currentIndex v := by
  cases v with
  | methodCall obj method args =>
      simp only [structuralMethodCallValueBool, structuralMethodCallValue]
      constructor
      · intro _h; exact Or.inr ⟨obj, method, args, rfl⟩
      · intro _h; trivial
  | _ =>
      simp only [structuralMethodCallValueBool, structuralMethodCallValue]
      constructor
      · intro h
        exact Or.inl
          ((structuralLoopValueBool_iff lastUses outerProtected localBindings sm currentIndex _).mp h)
      · intro h
        rcases h with hPrev | ⟨_, _, _, hveq⟩
        · exact (structuralLoopValueBool_iff lastUses outerProtected localBindings sm currentIndex _).mpr hPrev
        · simp at hveq

/-- Boolean checker for `structuralMethodCallBody`. -/
def structuralMethodCallBodyBool
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → Bool
  | [], _sm, _currentIndex => true
  | (.mk name v _) :: rest, sm, currentIndex =>
      structuralMethodCallValueBool lastUses outerProtected localBindings sm currentIndex v &&
      structuralMethodCallBodyBool progMethods props budget lastUses outerProtected localBindings
        constInts rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)

/-- `structuralMethodCallBodyBool` reflects `structuralMethodCallBody`. -/
theorem structuralMethodCallBodyBool_iff
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralMethodCallBodyBool progMethods props budget lastUses outerProtected localBindings
          constInts body sm currentIndex = true ↔
      structuralMethodCallBody progMethods props budget lastUses outerProtected localBindings
          constInts body sm currentIndex
  | [], _sm, _currentIndex => by simp [structuralMethodCallBodyBool, structuralMethodCallBody]
  | (.mk name v _) :: rest, sm, currentIndex => by
      simp only [structuralMethodCallBodyBool, structuralMethodCallBody, Bool.and_eq_true]
      constructor
      · intro ⟨hH, hR⟩
        exact ⟨(structuralMethodCallValueBool_iff lastUses outerProtected localBindings
                  sm currentIndex v).mp hH,
               (structuralMethodCallBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts rest _ (currentIndex + 1)).mp hR⟩
      · intro ⟨hH, hR⟩
        exact ⟨(structuralMethodCallValueBool_iff lastUses outerProtected localBindings
                  sm currentIndex v).mpr hH,
               (structuralMethodCallBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts rest _ (currentIndex + 1)).mpr hR⟩

/-- `structuralMethodCallBody` is decidable. -/
instance decidableStructuralMethodCallBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int))
    (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat) :
    Decidable (structuralMethodCallBody progMethods props budget lastUses outerProtected
        localBindings constInts body sm currentIndex) :=
  if h : structuralMethodCallBodyBool progMethods props budget lastUses outerProtected localBindings
            constInts body sm currentIndex = true
  then isTrue ((structuralMethodCallBodyBool_iff progMethods props budget lastUses outerProtected
                  localBindings constInts body sm currentIndex).mp h)
  else isFalse (fun hP =>
    h ((structuralMethodCallBodyBool_iff progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex).mpr hP))

/-! ### Method-level wrapper for `method_call` — DEFERRED

`runMethod_lower_public_unique_no_post_structuralMethodCall_isSome` is
deferred to a future pass.  The `methodCall` lowering either inlines the
callee body (budget > 0) or emits `OP_RUNAR_METHODCALL_NOPROG` (budget =
0).  In the inlining case, proving runtime success reduces to the same
problem for the inlined body — which may itself contain arith ops or
further method calls.  This requires the full recursive-body witness
infrastructure planned for A8.  The structural predicate, Decidable
instance, and substrate are preserved as scaffolding. -/

/-! ## Path 2 Tier 1 wave 3 — shared substrate widening

This section adds helpers that unblock follow-up Stage C wrappers
(`Stack/AgreesA3.lean` Tier 2 binOp, `Stack/AgreesA5.lean` Tier 3b,
`Stack/AgreesA6.lean` multi-binding chains). The helpers are
input-side per §2.1 and are proved against the existing `agreesTagged`
state invariant — no `hRunOk` / `hSimulates` hypotheses are used.

### Helper 1 — `runOps_two_swap_intOpcode_d1d0_consume`

When a `binOp op botName topName rt` lowers under consume-mode for
*both* operands at the depth pair `(1, 0)` (i.e. `l = botName` at
depth 1, `r = topName` at depth 0, both on last-use), the program-
aware lowerer emits `[.swap, .swap, .opcode]`. The two `swap` ops
cancel as a runtime no-op on any stack of length ≥ 2, so the opcode
fires against the *original* top-two values exactly as in the
copy-mode case. This helper is the operational analogue of
`runOps_two_over_intOpcode_d1d0` (the copy-mode peer above) for the
consume-mode load prefix.

The proof structure is symmetric to `runOps_two_over_intOpcode_d1d0`:
extract the two top values via `taggedStackAligned`, derive `topV =
.vBigint b` / `botV = .vBigint a` via the lookups, run the two
`applySwap`s sequentially to restore the original stack, then apply
the opcode hypothesis at the (now original) stack. -/

private theorem runOps_two_swap_intOpcode_d1d0_consume
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState)
    (opcode : String) (out : Value)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hOpcode :
      runOpcode opcode stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out)) :
    runOps [.swap, .swap, .opcode opcode] stkSt
      = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out) := by
  -- The two-swap composition is a runtime no-op on any state whose
  -- stack has length ≥ 2. We unpack the stack shape via `taggedStackAligned`,
  -- then run the two `.swap` ops sequentially.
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
  -- Two-swap is identity on a length-≥2 stack. We use the single-step
  -- helper `Stack.Sim.run_empty` plus direct unfolding of `runOps`.
  have hSwap1 :
      runOps [.swap] stkSt
        = .ok ({ stack := botV :: topV :: rest
                 altstack := stkSt.altstack
                 outputs := stkSt.outputs
                 props := stkSt.props
                 preimage := stkSt.preimage } : StackState) := by
    show runOps (.swap :: []) _ = _
    unfold runOps
    have hStep : stepNonIf .swap stkSt = Stack.Eval.applySwap stkSt := rfl
    rw [hStep]
    unfold Stack.Eval.applySwap
    rw [hStk]
    simp [Stack.Sim.run_empty]
  let mid : StackState :=
    { stack := botV :: topV :: rest
      altstack := stkSt.altstack
      outputs := stkSt.outputs
      props := stkSt.props
      preimage := stkSt.preimage }
  have hSwap2 : runOps [.swap] mid = .ok stkSt := by
    show runOps (.swap :: []) _ = _
    unfold runOps
    have hStep : stepNonIf .swap mid = Stack.Eval.applySwap mid := rfl
    rw [hStep]
    unfold Stack.Eval.applySwap
    show (match Except.ok ({ mid with stack := topV :: botV :: rest } : StackState) with
          | Except.error e => Except.error e
          | Except.ok s' => runOps [] s') = _
    -- Show ({ mid with stack := topV :: botV :: rest }) = stkSt.
    have hMidEq : ({ mid with stack := topV :: botV :: rest } : StackState) = stkSt := by
      show ({ stack := topV :: botV :: rest
              altstack := stkSt.altstack
              outputs := stkSt.outputs
              props := stkSt.props
              preimage := stkSt.preimage } : StackState) = stkSt
      cases hcases : stkSt
      rw [hcases] at hStk
      simp only at hStk
      subst hStk
      rfl
    rw [hMidEq]
    simp [Stack.Sim.run_empty]
  have hTwoSwap : runOps [.swap, .swap] stkSt = .ok stkSt := by
    show runOps ([.swap] ++ [.swap]) stkSt = _
    rw [runOps_append, hSwap1]
    exact hSwap2
  -- Append the opcode using the generic load-then-opcode lemma.
  show runOps ([.swap, .swap] ++ [.opcode opcode]) stkSt = _
  exact runOps_loadThenOpcode_unconditional [.swap, .swap] opcode stkSt
          stkSt _ hTwoSwap hOpcode

/-- **Stage C consume-mode binOp witness at depth pair (1, 0).**

Operational runtime-success witness for a `binOp op botName topName rt`
where both operands are consumed on their last use at depths 1 and 0
respectively. The program-aware lowerer emits
`[.swap, .swap, .opcode]` for this shape; the helper packages the
runtime-success arm and the post-state equation.

The helper takes `hLowerOps` as an *input-side* fact about the lowerer's
output (callers supply it by `rfl` once the `lowerValueP` reduction is
in scope). This avoids hard-wiring the consume bridges from
`Stack/AgreesA3.lean`; downstream wave-3 callers compose against this
helper by supplying the consume-mode `loadRefLive` reductions inline.

**Note on `simpleStepRel`.** The `simpleStepRel.binOp` arm above
predicts the post-state shape `stkSt' = stkSt.push v` and `tsm' =
(bn, .binding) :: tsm` (prepended to the *input* `tsm`). The
consume-mode load prefix drops the consumed slot from `tsm` (post-tsm
is `(bn, .binding) :: (botName, k_bot) :: tsm_rest`) and replaces the
top two runtime values with one (post-stack is `(stkSt with stack :=
stkSt.stack.tail.tail).push out`). Neither shape matches
`simpleStepRel`'s `.binOp` arm, so this helper exposes the
**operational** witness only — Stage C composition into a chain
witness requires a parallel predicate (deferred per the §2.4 file
isolation guideline). -/
theorem stageC_simpleStep_binOp_d1d0_consume_core
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (opcode : String) (out : Value)
    (ops : List StackOp)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (_hLookupL : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint a))
    (_hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hLowerOps : ops = [.swap, .swap, .opcode opcode])
    (hOpcode :
      runOpcode opcode stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out)) :
    runOps ops stkSt
      = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out) := by
  rw [hLowerOps]
  exact runOps_two_swap_intOpcode_d1d0_consume
    topName botName k_top k_bot tsm_rest anfSt stkSt opcode out
    hAgrees hOpcode

/-! ### Wave 11 — additional consume-mode binOp depth pairs

Wave 10's A3 closure landed the d1d0 consume substrate
(`stageC_simpleStep_binOp_d1d0_consume_core` + 12 binop wrappers).
The remaining last-use-friendly depth pairs — (0, 1), (d≥2, 0),
(0, d≥2) — also fire in the program-aware lowerer when both operands
are at their natural last-use. We add operational substrate (no
predicate-side `simpleStepRel` discharge, mirroring the d1d0 helper)
for each.

**Stack shapes in consume mode (left = `l`, right = `r`):**

| depth pair (d_l, d_r) | lowered ops              | post-load stack (top → bottom)        |
|-----------------------|--------------------------|----------------------------------------|
| (1, 0) [wave 10]      | `[.swap, .swap]`         | `r_v :: l_v :: rest`  (identity)       |
| (0, 1) [wave 11]      | `[.swap]`                | `r_v :: l_v :: rest`  (swap top two)   |
| (d≥2, 0) [wave 11]    | `[.rot/roll d, .swap]`   | `r_v :: l_v :: (eraseIdx d).tail`      |
| (0, d≥2) [wave 11]    | `[.rot/roll d]`          | `r_v :: l_v :: (eraseIdx d).tail`      |

In all three new cases the opcode sees `r_v` on top and `l_v` at
depth 1, then pops 2 / pushes 1, leaving `out :: <rest tail>`. The
"rest tail" depends on the original stack shape:

* d0d1 / d1d0 (net stack delta −1): `stkSt.stack.tail.tail`.
* dge2_d0 / d0_dge2 (net stack delta −1): `(stkSt.stack.eraseIdx d).tail`.
  `eraseIdx d` removes the depth-`d` slot (one element); one further
  `.tail` removes the original top. The d-load prefix moves the
  depth-`d` value to the top WITHOUT removing anything else, then the
  opcode pops 2 / pushes 1 for net delta −1.

Callers supply `hOpcode` against the **specific** post-load runtime
state. The opcode hypothesis is specialised to the exact stack shape
the post-load state has, so callers can discharge it directly via the
per-opcode `runOpcode_*_intInt` simulation lemmas. -/

/-- **Stage C consume-mode binOp witness at depth pair (0, 1).**

`binOp op topName botName rt` with `l = topName` at depth 0 and
`r = botName` at depth 1, both consumed on last use. Lowerer emits
`[.swap, .opcode opcode]`. The single swap brings botV (right-arg)
to the top and pushes topV (left-arg) down to depth 1, exactly the
ordering the opcode expects.

Conclusion shape mirrors `stageC_simpleStep_binOp_d1d0_consume_core`:
the chunk's post-state is `({stkSt with stack := stkSt.stack.tail.tail}.push out)`.
The hOpcode hypothesis runs against the post-swap state because the
single swap is NOT an identity (unlike d1d0's two swaps).

Like d1d0, this helper exposes only the **operational** witness —
`simpleStepRel` cannot match the consume-mode tsm shape, so Stage C
predicate-side composition is deferred per the §2.4 file isolation
guideline. -/
theorem stageC_simpleStep_binOp_d0d1_consume_core
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (opcode : String) (out : Value)
    (ops : List StackOp)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b))
    (hLowerOps : ops = [.swap, .opcode opcode])
    (hOpcode :
      ∀ (rest : List Value),
        stkSt.stack = .vBigint a :: .vBigint b :: rest →
        runOpcode opcode
            ({stkSt with stack := .vBigint b :: .vBigint a :: rest})
          = .ok ({stkSt with stack := rest}.push out)) :
    runOps ops stkSt
      = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out) := by
  rw [hLowerOps]
  -- Extract the top-two values from `taggedStackAligned`.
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
  -- The alignment + lookups pin the top two values to `.vBigint a` and
  -- `.vBigint b`. Top of stack matches `(topName, k_top)` (depth 0).
  have hAlignStk :
      taggedStackAligned ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                         anfSt (topV :: botV :: rest) := by
    rw [← hStk]; exact hAlign
  unfold taggedStackAligned at hAlignStk
  obtain ⟨hHeadTop, hRestAlign⟩ := hAlignStk
  unfold taggedStackAligned at hRestAlign
  obtain ⟨hHeadBot, _⟩ := hRestAlign
  -- `lookupAnfByKind anfSt (topName, k_top) = some topV` AND `= some (.vBigint a)`
  have hTopEq : topV = .vBigint a := by
    have : some topV = some (.vBigint a) := hHeadTop.symm.trans hLookupL
    exact Option.some.inj this
  have hBotEq : botV = .vBigint b := by
    have : some botV = some (.vBigint b) := hHeadBot.symm.trans hLookupR
    exact Option.some.inj this
  -- Rewrite the stack shape into the `.vBigint`-prefixed form.
  have hStk' : stkSt.stack = .vBigint a :: .vBigint b :: rest := by
    rw [hStk, hTopEq, hBotEq]
  -- After the single swap, runtime is
  -- `{stkSt with stack := .vBigint b :: .vBigint a :: rest}`.
  let stkPost : StackState :=
    {stkSt with stack := .vBigint b :: .vBigint a :: rest}
  have hSwap : runOps [.swap] stkSt = .ok stkPost := by
    show runOps (.swap :: []) _ = _
    unfold runOps
    rw [Stack.Eval.stepNonIf_swap]
    unfold Stack.Eval.applySwap
    rw [hStk']
    simp [Stack.Sim.run_empty, stkPost]
  -- Discharge the opcode step using the specialised hOpcode hypothesis.
  have hOpRun :
      runOpcode opcode stkPost
        = .ok ({stkSt with stack := rest}.push out) :=
    hOpcode rest hStk'
  -- The conclusion's `stkSt.stack.tail.tail` equals `rest`.
  have hTailTail : stkSt.stack.tail.tail = rest := by rw [hStk']; rfl
  show runOps ([.swap] ++ [.opcode opcode]) stkSt
    = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push out)
  rw [hTailTail]
  exact runOps_loadThenOpcode_unconditional [.swap] opcode stkSt
          stkPost _ hSwap hOpRun

/-- **Stage C consume-mode binOp witness at depth pair (d ≥ 2, 0).**

`binOp op leftName topName rt` with `l = leftName` at depth `d ≥ 2`
and `r = topName` at depth 0, both consumed on last use. Lowerer
emits `[.rot, .swap, .opcode opcode]` (when d = 2) or
`[.roll d, .swap, .opcode opcode]` (when d ≥ 3). After the load
prefix, runtime stack is `topV :: leftV :: (stkSt.stack with depth-d
slot removed via eraseIdx d).tail.tail`; opcode pops 2 / pushes 1.

The post-state is captured generically as `{stkSt with stack :=
post}.push out`, where `post = (stkSt.stack.eraseIdx d).tail.tail`.

Callers supply `hOpcode` against the post-load runtime state, parameterised
by `stkPost` to permit either the d=2 (`rot`) or d≥3 (`roll`) load
prefix. -/
theorem stageC_simpleStep_binOp_dge2_d0_consume_core
    (topName leftName : String) (k_top k_left : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (d : Nat) (opcode : String) (out : Value)
    (loadOps : List StackOp) (ops : List StackOp)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (leftName, k_left))
    (_hd2 : 2 ≤ d)
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b))
    (hLowerOps : ops = loadOps ++ [.opcode opcode])
    /- Post-load runtime: `.vBigint b :: .vBigint a :: (eraseIdx d).tail`.
       Caller discharges this against `applyRot` (when d = 2 and
       `loadOps = [.rot, .swap]`) or `applyRoll d` (when d ≥ 3 and
       `loadOps = [.roll d, .swap]`) using the lookups + depth-aligned
       stack-shape extraction. The substrate composes it with the
       opcode step. -/
    (hLoadRun :
      runOps loadOps stkSt
        = .ok ({stkSt with
                stack :=
                  .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx d).tail}))
    (hOpcode :
      runOpcode opcode
          ({stkSt with
            stack :=
              .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx d).tail})
        = .ok ({stkSt with
                stack := (stkSt.stack.eraseIdx d).tail}.push out)) :
    runOps ops stkSt
      = .ok ({stkSt with
              stack := (stkSt.stack.eraseIdx d).tail}.push out) := by
  rw [hLowerOps]
  -- Keep `hAgrees`, `hAtDepth`, and the lookups mentioned so the API
  -- contract is non-vacuous (they pin the lookup shape that the caller
  -- relies on to build `hLoadRun` / `hOpcode`).
  have _hAlignKeep : taggedStackAligned ((topName, k_top) :: tsm_rest)
                                          anfSt stkSt.stack := hAgrees.1
  have _hAtKeep : nthOpt d ((topName, k_top) :: tsm_rest)
                     = some (leftName, k_left) := hAtDepth
  have _hLkLKeep : lookupAnfByKind anfSt (leftName, k_left)
                     = some (.vBigint a) := hLookupL
  have _hLkRKeep : lookupAnfByKind anfSt (topName, k_top)
                     = some (.vBigint b) := hLookupR
  exact runOps_loadThenOpcode_unconditional loadOps opcode stkSt _ _
          hLoadRun hOpcode

/-- **Stage C consume-mode binOp witness at depth pair (0, d ≥ 2).**

`binOp op topName rightName rt` with `l = topName` at depth 0 and
`r = rightName` at depth `d ≥ 2`, both consumed on last use. Lowerer
emits `[.rot, .opcode opcode]` (when d = 2) or
`[.roll d, .opcode opcode]` (when d ≥ 3) — the depth-0 consume is a
no-op, then the depth-d consume brings right-arg to the top.

Post-load runtime: `rV :: topV :: (rest with rV erased)`. Opcode then
pops 2 / pushes 1.

The post-state uses the same `(stkSt.stack.eraseIdx d).tail.tail`-
plus-`push out` shape as dge2_d0; callers supply the loadOps + an
hOpcode against the post-load state. -/
theorem stageC_simpleStep_binOp_d0_dge2_consume_core
    (topName rightName : String) (k_top k_right : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (d : Nat) (opcode : String) (out : Value)
    (loadOps : List StackOp) (ops : List StackOp)
    (hAgrees : agreesTagged ((topName, k_top) :: tsm_rest) anfSt stkSt)
    (hAtDepth : nthOpt d ((topName, k_top) :: tsm_rest) = some (rightName, k_right))
    (_hd2 : 2 ≤ d)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b))
    (hLowerOps : ops = loadOps ++ [.opcode opcode])
    /- Post-load runtime: `.vBigint b :: .vBigint a :: (eraseIdx d).tail`.
       Caller discharges this against `applyRot` (when d = 2 and
       `loadOps = [.rot]`) or `applyRoll d` (when d ≥ 3 and
       `loadOps = [.roll d]`). No swap is needed in this depth pair —
       the depth-`d` element lands on top directly with the depth-0
       element falling to position 1. -/
    (hLoadRun :
      runOps loadOps stkSt
        = .ok ({stkSt with
                stack :=
                  .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx d).tail}))
    (hOpcode :
      runOpcode opcode
          ({stkSt with
            stack :=
              .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx d).tail})
        = .ok ({stkSt with
                stack := (stkSt.stack.eraseIdx d).tail}.push out)) :
    runOps ops stkSt
      = .ok ({stkSt with
              stack := (stkSt.stack.eraseIdx d).tail}.push out) := by
  rw [hLowerOps]
  have _hAlignKeep : taggedStackAligned ((topName, k_top) :: tsm_rest)
                                          anfSt stkSt.stack := hAgrees.1
  have _hAtKeep : nthOpt d ((topName, k_top) :: tsm_rest)
                     = some (rightName, k_right) := hAtDepth
  have _hLkLKeep : lookupAnfByKind anfSt (topName, k_top)
                     = some (.vBigint a) := hLookupL
  have _hLkRKeep : lookupAnfByKind anfSt (rightName, k_right)
                     = some (.vBigint b) := hLookupR
  exact runOps_loadThenOpcode_unconditional loadOps opcode stkSt _ _
          hLoadRun hOpcode

/-! ### Wave 11b — smoke tests (consumability proofs)

The substrates above must not be vacuously true. Each smoke test below
discharges all of the substrate's hypotheses for OP_ADD with concrete
shape and proves the substrate's conclusion goes through end-to-end.

If a smoke test would fail to compile, the corresponding substrate is
not consumable and would need further revision. -/

/-- Smoke test for `stageC_simpleStep_binOp_d0d1_consume_core` with
`OP_ADD`. We exhibit the substrate's hypotheses (lookups + agreesTagged)
as inputs and discharge `hOpcode` via `runOpcode_ADD_intInt`. -/
private theorem _smokeTest_stageC_d0d1_consume_OP_ADD
    (topName botName : String) (k_top k_bot : SlotKind)
    (tsm_rest : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (hAgrees : agreesTagged ((topName, k_top) :: (botName, k_bot) :: tsm_rest)
                             anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (botName, k_bot) = some (.vBigint b)) :
    runOps [.swap, .opcode "OP_ADD"] stkSt
      = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push
               (.vBigint (a + b))) := by
  refine stageC_simpleStep_binOp_d0d1_consume_core
    topName botName k_top k_bot tsm_rest anfSt stkSt a b
    "OP_ADD" (.vBigint (a + b))
    [.swap, .opcode "OP_ADD"]
    hAgrees hLookupL hLookupR rfl ?_
  intro rest hStk
  -- The post-swap state has stack `.vBigint b :: .vBigint a :: rest`.
  -- Apply `runOpcode_ADD_intInt` against that exact shape.
  exact Stack.Sim.runOpcode_ADD_intInt
    ({stkSt with stack := .vBigint b :: .vBigint a :: rest}) a b rest rfl

/-- Smoke test for `stageC_simpleStep_binOp_dge2_d0_consume_core` with
`OP_ADD` at `d = 2`. We exhibit a concrete depth-2 stack shape (top is
`leftName`'s "wrong-tier" position — depth-0 corresponds to `topName`
which is `r`; depth-2 corresponds to `leftName` which is `l`), then
discharge `hLoadRun` against `applyRot ∘ applySwap` and `hOpcode`
against `runOpcode_ADD_intInt`. -/
private theorem _smokeTest_stageC_dge2_d0_consume_OP_ADD_d2
    (topName midName leftName : String)
    (k_top k_mid k_left : SlotKind)
    (tsm_rest' : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (midV : Value) (rest : List Value)
    (hStk : stkSt.stack = .vBigint b :: midV :: .vBigint a :: rest)
    (hAgrees :
      agreesTagged
        ((topName, k_top) :: (midName, k_mid) :: (leftName, k_left) :: tsm_rest')
        anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (leftName, k_left) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint b)) :
    runOps ([.rot, .swap] ++ [.opcode "OP_ADD"]) stkSt
      = .ok ({stkSt with
              stack := (stkSt.stack.eraseIdx 2).tail}.push (.vBigint (a + b))) := by
  -- `nthOpt 2 (top :: mid :: left :: _) = some (left, k_left)`.
  have hAt :
      nthOpt 2 ((topName, k_top) :: (midName, k_mid) ::
                (leftName, k_left) :: tsm_rest')
        = some (leftName, k_left) := rfl
  -- `(eraseIdx 2 stkSt.stack).tail = midV :: rest`.
  have hErase : (stkSt.stack.eraseIdx 2).tail = midV :: rest := by
    rw [hStk]
    rfl
  -- Build `hLoadRun`: running `[.rot, .swap]` on `stkSt` yields the
  -- post-load shape `.vBigint b :: .vBigint a :: midV :: rest`.
  have hLoadRun :
      runOps [.rot, .swap] stkSt
        = .ok ({stkSt with
                stack := .vBigint b :: .vBigint a :: midV :: rest}) := by
    simp [runOps, stepNonIf, Stack.Eval.applyRot, Stack.Eval.applySwap, hStk]
  -- Rewrite `hLoadRun`'s RHS into the substrate's expected shape.
  have hLoadRun' :
      runOps [.rot, .swap] stkSt
        = .ok ({stkSt with
                stack :=
                  .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx 2).tail}) := by
    rw [hLoadRun, hErase]
  -- Discharge `hOpcode` via `runOpcode_ADD_intInt`.
  have hOpcode :
      runOpcode "OP_ADD"
          ({stkSt with
            stack :=
              .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx 2).tail})
        = .ok ({stkSt with
                stack := (stkSt.stack.eraseIdx 2).tail}.push
                  (.vBigint (a + b))) :=
    Stack.Sim.runOpcode_ADD_intInt
      ({stkSt with
        stack := .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx 2).tail})
      a b ((stkSt.stack.eraseIdx 2).tail) rfl
  exact stageC_simpleStep_binOp_dge2_d0_consume_core
    topName leftName k_top k_left
    ((midName, k_mid) :: (leftName, k_left) :: tsm_rest')
    anfSt stkSt a b 2 "OP_ADD" (.vBigint (a + b))
    [.rot, .swap] ([.rot, .swap] ++ [.opcode "OP_ADD"])
    hAgrees hAt (by decide) hLookupL hLookupR rfl hLoadRun' hOpcode

/-- Smoke test for `stageC_simpleStep_binOp_d0_dge2_consume_core` with
`OP_ADD` at `d = 2`. Lowering is `[.rot]` (no swap — depth-0 element
goes from top to depth-1 naturally when depth-2 element rotates up). -/
private theorem _smokeTest_stageC_d0_dge2_consume_OP_ADD_d2
    (topName midName rightName : String)
    (k_top k_mid k_right : SlotKind)
    (tsm_rest' : TaggedStackMap)
    (anfSt : State) (stkSt : StackState) (a b : Int)
    (midV : Value) (rest : List Value)
    (hStk : stkSt.stack = .vBigint a :: midV :: .vBigint b :: rest)
    (hAgrees :
      agreesTagged
        ((topName, k_top) :: (midName, k_mid) :: (rightName, k_right) :: tsm_rest')
        anfSt stkSt)
    (hLookupL : lookupAnfByKind anfSt (topName, k_top) = some (.vBigint a))
    (hLookupR : lookupAnfByKind anfSt (rightName, k_right) = some (.vBigint b)) :
    runOps ([.rot] ++ [.opcode "OP_ADD"]) stkSt
      = .ok ({stkSt with
              stack := (stkSt.stack.eraseIdx 2).tail}.push (.vBigint (a + b))) := by
  have hAt :
      nthOpt 2 ((topName, k_top) :: (midName, k_mid) ::
                (rightName, k_right) :: tsm_rest')
        = some (rightName, k_right) := rfl
  have hErase : (stkSt.stack.eraseIdx 2).tail = midV :: rest := by
    rw [hStk]
    rfl
  -- Build `hLoadRun`: running `[.rot]` yields the post-load shape
  -- `.vBigint b :: .vBigint a :: midV :: rest`.
  have hLoadRun :
      runOps [.rot] stkSt
        = .ok ({stkSt with
                stack := .vBigint b :: .vBigint a :: midV :: rest}) := by
    simp [runOps, stepNonIf, Stack.Eval.applyRot, hStk]
  have hLoadRun' :
      runOps [.rot] stkSt
        = .ok ({stkSt with
                stack :=
                  .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx 2).tail}) := by
    rw [hLoadRun, hErase]
  have hOpcode :
      runOpcode "OP_ADD"
          ({stkSt with
            stack :=
              .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx 2).tail})
        = .ok ({stkSt with
                stack := (stkSt.stack.eraseIdx 2).tail}.push
                  (.vBigint (a + b))) :=
    Stack.Sim.runOpcode_ADD_intInt
      ({stkSt with
        stack := .vBigint b :: .vBigint a :: (stkSt.stack.eraseIdx 2).tail})
      a b ((stkSt.stack.eraseIdx 2).tail) rfl
  exact stageC_simpleStep_binOp_d0_dge2_consume_core
    topName rightName k_top k_right
    ((midName, k_mid) :: (rightName, k_right) :: tsm_rest')
    anfSt stkSt a b 2 "OP_ADD" (.vBigint (a + b))
    [.rot] ([.rot] ++ [.opcode "OP_ADD"])
    hAgrees hAt (by decide) hLookupL hLookupR rfl hLoadRun' hOpcode

/-! ### Helper 2 — `taggedStackAlignedAt`: depth-d' runtime/stack-map alignment

This predicate captures the runtime/stack-map alignment fact needed by
`Stack/AgreesA5.lean` Tier 3b for the `[.push d', OP_ROLL, .drop]`
cleanup at depth `d' ≥ 2`.

Concretely: given a tagged stack-map `tsm` and a name `propName`
appearing at *some* index `d'` in `tsm`, `taggedStackAlignedAt tsm
anfSt stk propName d'` asserts that
* the prefix of `tsm` before `propName` agrees with the matching
  prefix of `stk` (kind-appropriate lookups);
* the entry at index `d'` is `propName` and the runtime value at
  position `d'` resolves to the same value via `lookupAnfByKind`;
* the suffix of `tsm` past index `d'` agrees with the matching suffix
  of `stk`.

This is intentionally weaker than `taggedStackAligned tsm anfSt stk`
applied to the entire map — it only constrains the alignment at a
single distinguished position. The Tier 3b cleanup needs exactly this
single-point fact to discharge the `OP_ROLL` runtime success at
position `d'`.

For now we expose only the predicate + a destructor lemma that
extracts the runtime value at the target depth. Downstream Tier 3b
callers can then use `applyRoll_at` / `applyDrop_at` style operational
lemmas (which already exist in `Stack/Eval.lean`) against the
extracted value. -/

/-- Depth-`d`-pinned tagged alignment. The slot `(name, k)` sits at
position `d` in `tsm` and a matching value sits at position `d` of the
runtime stack. The remainder of the alignment (prefix + suffix) is
witnessed by ordinary `taggedStackAligned` over the surrounding tsm
slices. -/
def taggedStackAlignedAt
    (tsm : TaggedStackMap) (anfSt : State) (stk : List Value)
    (name : String) (k : SlotKind) (d : Nat) : Prop :=
  ∃ tsmPre tsmSuf stkPre stkSuf v,
    tsm = tsmPre ++ (name, k) :: tsmSuf ∧
    stk = stkPre ++ v :: stkSuf ∧
    tsmPre.length = d ∧
    stkPre.length = d ∧
    lookupAnfByKind anfSt (name, k) = some v ∧
    taggedStackAligned tsmPre anfSt stkPre ∧
    taggedStackAligned tsmSuf anfSt stkSuf

/-- A full `taggedStackAligned` witness specialises to
`taggedStackAlignedAt` at every position where `tsm` carries an entry.

This is the introduction direction we need to bridge from the existing
`agreesTagged` invariant to the new single-point alignment. The proof
proceeds by induction on the prefix list `tsmPre`. -/
theorem taggedStackAlignedAt_of_taggedStackAligned :
    ∀ (tsmPre : TaggedStackMap) (tsmSuf : TaggedStackMap)
      (anfSt : State) (stk : List Value) (name : String) (k : SlotKind),
      taggedStackAligned (tsmPre ++ (name, k) :: tsmSuf) anfSt stk →
      taggedStackAlignedAt (tsmPre ++ (name, k) :: tsmSuf) anfSt stk
        name k tsmPre.length
  | [], tsmSuf, anfSt, stk, name, k, hAlign => by
    -- Prefix empty: read off head of stk.
    cases stk with
    | nil =>
      simp at hAlign
      unfold taggedStackAligned at hAlign
      exact absurd hAlign (by simp)
    | cons v stkSuf =>
      simp at hAlign
      unfold taggedStackAligned at hAlign
      obtain ⟨hHead, hTail⟩ := hAlign
      refine ⟨[], tsmSuf, [], stkSuf, v, ?_, ?_, rfl, rfl, hHead, ?_, hTail⟩
      · simp
      · simp
      · unfold taggedStackAligned; trivial
  | hd :: tl, tsmSuf, anfSt, stk, name, k, hAlign => by
    -- Prefix non-empty: peel one and recurse.
    cases stk with
    | nil =>
      simp at hAlign
      unfold taggedStackAligned at hAlign
      exact absurd hAlign (by simp)
    | cons stkHd stkTl =>
      have hAlign' : taggedStackAligned (hd :: tl ++ (name, k) :: tsmSuf)
                                          anfSt (stkHd :: stkTl) := hAlign
      have hAlign'' : taggedStackAligned ((hd :: (tl ++ (name, k) :: tsmSuf)))
                                          anfSt (stkHd :: stkTl) := by
        simp at hAlign'
        exact hAlign'
      unfold taggedStackAligned at hAlign''
      obtain ⟨hHd, hTlAlign⟩ := hAlign''
      have hIH := taggedStackAlignedAt_of_taggedStackAligned
                    tl tsmSuf anfSt stkTl name k hTlAlign
      obtain ⟨tsmPre', tsmSuf', stkPre', stkSuf', v, hTsm', hStk', hLen1', hLen2',
              hLookup, hPreAlign, hSufAlign⟩ := hIH
      refine ⟨hd :: tsmPre', tsmSuf', stkHd :: stkPre', stkSuf', v,
              ?_, ?_, ?_, ?_, hLookup, ?_, hSufAlign⟩
      · -- (hd :: tl) ++ (name, k) :: tsmSuf = (hd :: tsmPre') ++ (name, k) :: tsmSuf'
        have : tl ++ (name, k) :: tsmSuf = tsmPre' ++ (name, k) :: tsmSuf' := hTsm'
        simp [this]
      · -- stkHd :: stkTl = (stkHd :: stkPre') ++ v :: stkSuf'
        have : stkTl = stkPre' ++ v :: stkSuf' := hStk'
        simp [this]
      · simp [hLen1']
      · simp [hLen2']
      · unfold taggedStackAligned
        exact ⟨hHd, hPreAlign⟩

/-- Destructor: from `taggedStackAlignedAt tsm anfSt stk name k d` extract
the runtime value sitting at runtime position `d` of `stk`, together
with the fact that it equals `lookupAnfByKind anfSt (name, k)`.

This is the form Tier 3b consumes: the `OP_ROLL` runtime-success
discharge needs `stk.length > d` and the value at position `d`. -/
theorem taggedStackAlignedAt_value
    (tsm : TaggedStackMap) (anfSt : State) (stk : List Value)
    (name : String) (k : SlotKind) (d : Nat)
    (hAt : taggedStackAlignedAt tsm anfSt stk name k d) :
    ∃ v, lookupAnfByKind anfSt (name, k) = some v ∧
         d < stk.length ∧
         stk[d]! = v := by
  obtain ⟨tsmPre, tsmSuf, stkPre, stkSuf, v, _, hStk, _, hLenPre, hLookup,
          _, _⟩ := hAt
  refine ⟨v, hLookup, ?_, ?_⟩
  · rw [hStk]
    simp [List.length_append, hLenPre]
  · -- stk[d]! where stk = stkPre ++ v :: stkSuf with stkPre.length = d.
    -- Use the fact that for stkPre.length = d, (stkPre ++ v :: _)[d]! = v.
    have hLenEq : stkPre.length = d := hLenPre
    -- (stkPre ++ v :: stkSuf)[d]! = v when stkPre.length = d.
    -- Prove via an auxiliary lemma form that doesn't capture outer hypotheses.
    have hStkAt :
        ∀ (xs : List Value) (n : Nat) (w : Value) (suf : List Value),
          xs.length = n → (xs ++ w :: suf)[n]! = w := by
      intro xs n w suf hLen
      induction xs generalizing n with
      | nil =>
        cases hLen
        simp
      | cons _hd tl ih =>
        cases n with
        | zero => simp at hLen
        | succ n' =>
          have hTlLen : tl.length = n' := by simpa using hLen
          simp only [List.cons_append, List.getElem!_cons_succ]
          exact ih n' hTlLen
    rw [hStk]
    exact hStkAt stkPre d v stkSuf hLenEq

/-! ### Helper 3 — `stackEquivModuloIntermediates`: stack equivalence at the
top of stack only, modulo intermediate stack values

This predicate captures stack-state equivalence at the `bn`-binding's
top-of-stack slot while ignoring intermediate stack values stacked
beneath it. It is the substrate that unblocks `Stack/AgreesA6.lean`'s
multi-binding-chain widening for `if_val`: when both `then` and `else`
branches are `structuralConstBody` chains ending in the **same**
terminal `.loadConst c` binding, the chosen branch pushes
`constToValue c` on top regardless of which branch ran, but the
intermediate (non-terminal) const bindings push additional values
that have no slot in the outer `tsm` (cf. the wave 2 obstacle report
in `Stack/AgreesA6.lean` Tier 2).

Definition shape (head + all non-stack metadata fields):

* `s1.stack.head? = s2.stack.head?` — the outer `bn`-binding's value
  agrees.
* `s1.altstack = s2.altstack` — the auxiliary stack is untouched by
  const bodies.
* `s1.outputs = s2.outputs` — no `addOutput`/`addRawOutput` in const
  bodies.
* `s1.props = s2.props` — no `update_prop` in const bodies.
* `s1.preimage = s2.preimage` — the BIP-143 preimage is opaque/threaded.

This is intentionally weaker than literal `StackState` equality (the
two states may have arbitrarily different stack tails / lengths) but
strong enough to power the A6 multi-binding-chain widening: downstream
callers establish `stackEquivModuloIntermediates stk' (stkSt.push v)`
where `v = constToValue (last branch binding's const)`. -/
def stackEquivModuloIntermediates (s1 s2 : StackState) : Prop :=
  s1.stack.head? = s2.stack.head? ∧
  s1.altstack = s2.altstack ∧
  s1.outputs = s2.outputs ∧
  s1.props = s2.props ∧
  s1.preimage = s2.preimage

/-- Reflexivity: any state is equivalent to itself modulo intermediates. -/
@[simp] theorem stackEquivModuloIntermediates_refl (s : StackState) :
    stackEquivModuloIntermediates s s :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

/-- Symmetry: the equivalence relation is symmetric. -/
theorem stackEquivModuloIntermediates_symm
    {s1 s2 : StackState} (h : stackEquivModuloIntermediates s1 s2) :
    stackEquivModuloIntermediates s2 s1 :=
  ⟨h.1.symm, h.2.1.symm, h.2.2.1.symm, h.2.2.2.1.symm, h.2.2.2.2.symm⟩

/-- Transitivity. -/
theorem stackEquivModuloIntermediates_trans
    {s1 s2 s3 : StackState}
    (h12 : stackEquivModuloIntermediates s1 s2)
    (h23 : stackEquivModuloIntermediates s2 s3) :
    stackEquivModuloIntermediates s1 s3 :=
  ⟨h12.1.trans h23.1, h12.2.1.trans h23.2.1,
   h12.2.2.1.trans h23.2.2.1, h12.2.2.2.1.trans h23.2.2.2.1,
   h12.2.2.2.2.trans h23.2.2.2.2⟩

/-! ## §5.21 — `SupportedANFBody` predicate

The inductive **shape** predicate that unifies the per-family
structural fragments landed in waves 1–5 (A3 arith, A4 calls, A5
update-prop, A6 if_val, A7 loop, A8 method_call) plus the const /
ref base. It is the predicate the widened single- and multi-method
capstones in `Pipeline.lean` (deferred follow-up) will consume in
place of the narrower `structuralRefBody` premise.

### Design

`SupportedANFBody` is a *parameter-free* predicate on
`List ANFBinding` — it depends only on the AST shape, not on the
lowering state (`StackMap`, `lastUses`, `outerProtected`, etc.).
This is critical for two reasons:

1. The per-fixture instantiation harness can discharge
   `SupportedANFBody anfM.body` mechanically via `native_decide`.
2. The lowering-state threading is internal to each per-family
   body predicate (`structuralRefBody`, `structuralArithBody`, …).
   The capstone widening (deferred to a follow-up agent) takes
   `SupportedANFBody` as a hypothesis and reconstructs the
   threading-aware predicates on demand.

The per-value **shape** predicates below name the constructor
families recognised at each tier. They are intentionally simple
matches on the `ANFValue` head — every `lastUses` / `outerProtected`
/ `localBindings` / `sm` / `currentIndex` side-condition from the
threaded variants is dropped here; the capstone reconstructs the
side-conditions internally using the lowering pipeline. -/

/-- Const-shape: `loadConst` of a literal (int, bool, bytes). The
parameter-free analogue of `structuralConstValue`. -/
def supportedConstShape : ANFValue → Bool
  | .loadConst (.int _)   => true
  | .loadConst (.bool _)  => true
  | .loadConst (.bytes _) => true
  | _                     => false

/-- Ref-shape: `loadParam`, `loadProp`, or `loadConst (.refAlias …)` /
`loadConst .thisRef`. These are the values handled by the union of
copy-mode and consume-mode in `structuralRefValue`. -/
def supportedRefShape : ANFValue → Bool
  | .loadParam _              => true
  | .loadProp _               => true
  | .loadConst (.refAlias _)  => true
  | .loadConst .thisRef       => true
  | _                         => false

/-- Arith-shape: `binOp` / `unaryOp` / `assert`. Extends
`structuralArithValue` minus the proved-opcode side-condition (the
capstone re-checks via `isProvedBinOpKind` / `isProvedUnaryOpKind`). -/
def supportedArithShape : ANFValue → Bool
  | .binOp _ _ _ _    => true
  | .unaryOp _ _ _    => true
  | .assert _         => true
  | _                 => false

/-- Call-shape: built-in / framework `call`. -/
def supportedCallShape : ANFValue → Bool
  | .call _ _ => true
  | _         => false

/-- UpdateProp-shape: writes to a (mutable) property slot. -/
def supportedUpdatePropShape : ANFValue → Bool
  | .updateProp _ _ => true
  | _               => false

/-- IfVal-shape: `ifVal cond thn els` head. The sub-bodies'
recursive support is recorded by the inductive constructor below
(`SupportedANFBody.ifVal`), not by this Bool checker. -/
def supportedIfValShape : ANFValue → Bool
  | .ifVal _ _ _ _ => true
  | _            => false

/-- Loop-shape: any `loop count body iterVar` head. As with
`ifVal`, the body's recursive support is recorded by the inductive
constructor. -/
def supportedLoopShape : ANFValue → Bool
  | .loop _ _ _ _ _ => true
  | _           => false

/-- MethodCall-shape: any `methodCall obj method args` head. -/
def supportedMethodCallShape : ANFValue → Bool
  | .methodCall _ _ _ => true
  | _                 => false

/-- The inductive `SupportedANFBody` predicate. Each constructor
corresponds to a Stage C family discharged in waves 1–5 (or the
const / ref base that was already in `Path 1`). The `ifVal` and
`loop` constructors recursively require their sub-bodies to be in
`SupportedANFBody` — strict positivity is satisfied because
`SupportedANFBody` appears only in positive-recursive hypothesis
positions of the constructors. -/
inductive SupportedANFBody : List ANFBinding → Prop where
  | nil :
      SupportedANFBody []
  | refValue (name : String) (v : ANFValue) (src : Option SourceLoc)
      (rest : List ANFBinding)
      (hShape : supportedRefShape v = true)
      (hRest : SupportedANFBody rest) :
      SupportedANFBody (.mk name v src :: rest)
  | constValue (name : String) (v : ANFValue) (src : Option SourceLoc)
      (rest : List ANFBinding)
      (hShape : supportedConstShape v = true)
      (hRest : SupportedANFBody rest) :
      SupportedANFBody (.mk name v src :: rest)
  | arithValue (name : String) (v : ANFValue) (src : Option SourceLoc)
      (rest : List ANFBinding)
      (hShape : supportedArithShape v = true)
      (hRest : SupportedANFBody rest) :
      SupportedANFBody (.mk name v src :: rest)
  | callValue (name : String) (v : ANFValue) (src : Option SourceLoc)
      (rest : List ANFBinding)
      (hShape : supportedCallShape v = true)
      (hRest : SupportedANFBody rest) :
      SupportedANFBody (.mk name v src :: rest)
  | updatePropValue (name : String) (v : ANFValue) (src : Option SourceLoc)
      (rest : List ANFBinding)
      (hShape : supportedUpdatePropShape v = true)
      (hRest : SupportedANFBody rest) :
      SupportedANFBody (.mk name v src :: rest)
  | ifValValue (name : String) (cond : TempRef)
      (thn els : List ANFBinding) (results : List String)
      (src : Option SourceLoc)
      (rest : List ANFBinding)
      (hThen : SupportedANFBody thn)
      (hElse : SupportedANFBody els)
      (hRest : SupportedANFBody rest) :
      SupportedANFBody (.mk name (.ifVal cond thn els results) src :: rest)
  | loopValue (name : String) (count : Nat) (loopBody : List ANFBinding)
      (iterVar : String) (src : Option SourceLoc)
      (rest : List ANFBinding)
      (hBody : SupportedANFBody loopBody)
      (hRest : SupportedANFBody rest)
      (start : Int := 0) (step : Int := 1) :
      SupportedANFBody (.mk name (.loop count loopBody iterVar start step) src :: rest)
  | methodCallValue (name : String) (v : ANFValue) (src : Option SourceLoc)
      (rest : List ANFBinding)
      (hShape : supportedMethodCallShape v = true)
      (hRest : SupportedANFBody rest) :
      SupportedANFBody (.mk name v src :: rest)

/-! ### Bool checker for `SupportedANFBody`

The Bool checker `supportedANFBodyB` is a single recursive function
on the body list (with structural recursion through `ifVal` /
`loop` sub-bodies via `sizeOf` decreases). It returns `true` iff
each binding's head matches one of the family shapes AND the
recursive sub-bodies (where applicable) are themselves supported.

We use `decide` on a binding-counting auxiliary to convince Lean
of termination on the recursive sub-bodies (`thn` / `els` /
`loopBody` are strict sub-trees of the current head's value, so
`sizeOf` strictly decreases). -/

/-- Head-shape Bool checker on a single `ANFValue`: dispatches by
constructor head into the per-family `supported*Shape` Bool checkers
**without** recursing into `ifVal` / `loop` sub-bodies. The recursive
case for sub-bodies is handled by `supportedANFBodyB` below in
combination with `supportedANFHead`. Splitting the head-shape from the
body recursion lets the iff lemma case-split via `cases v` cleanly,
matching the pattern in `Stack/AgreesA6.lean`'s
`structuralConstBodyB_iff`. -/
def supportedANFHead : ANFValue → Bool
  | v =>
      supportedConstShape v ||
      supportedRefShape v ||
      supportedArithShape v ||
      supportedCallShape v ||
      supportedUpdatePropShape v ||
      supportedMethodCallShape v

/-- Recursive Bool checker on `List ANFBinding`: each binding's value
either matches a non-recursive head (via `supportedANFHead`), or its
`ifVal` / `loop` sub-bodies are themselves supported. Termination
uses the AST's built-in `sizeOf` measure (sub-bodies are strictly
smaller than the enclosing binding list). -/
def supportedANFBodyB : List ANFBinding → Bool
  | [] => true
  | (.mk _ (.ifVal _ thn els _) _) :: rest =>
      supportedANFBodyB thn && supportedANFBodyB els && supportedANFBodyB rest
  | (.mk _ (.loop _ loopBody _ _ _) _) :: rest =>
      supportedANFBodyB loopBody && supportedANFBodyB rest
  | (.mk _ v _) :: rest =>
      supportedANFHead v && supportedANFBodyB rest
termination_by xs => sizeOf xs

/-- Helper: inversion when the head is `.ifVal cond thn els`. -/
private theorem SupportedANFBody_ifVal_inv
    (name : String) (cond : TempRef)
    (thn els : List ANFBinding) (results : List String)
    (src : Option SourceLoc)
    (rest : List ANFBinding)
    (h : SupportedANFBody (.mk name (.ifVal cond thn els results) src :: rest)) :
    SupportedANFBody thn ∧ SupportedANFBody els ∧ SupportedANFBody rest := by
  cases h with
  | refValue _ _ _ _ hShape _ => simp [supportedRefShape] at hShape
  | constValue _ _ _ _ hShape _ => simp [supportedConstShape] at hShape
  | arithValue _ _ _ _ hShape _ => simp [supportedArithShape] at hShape
  | callValue _ _ _ _ hShape _ => simp [supportedCallShape] at hShape
  | updatePropValue _ _ _ _ hShape _ => simp [supportedUpdatePropShape] at hShape
  | ifValValue _ _ _ _ _ _ _ hThn hEls hRest => exact ⟨hThn, hEls, hRest⟩
  | methodCallValue _ _ _ _ hShape _ => simp [supportedMethodCallShape] at hShape

/-- Helper: inversion when the head is `.loop count body iterVar`. -/
private theorem SupportedANFBody_loop_inv
    (name : String) (count : Nat) (loopBody : List ANFBinding)
    (iterVar : String) (start : Int) (step : Int) (src : Option SourceLoc)
    (rest : List ANFBinding)
    (h : SupportedANFBody (.mk name (.loop count loopBody iterVar start step) src :: rest)) :
    SupportedANFBody loopBody ∧ SupportedANFBody rest := by
  cases h with
  | refValue _ _ _ _ hShape _ => simp [supportedRefShape] at hShape
  | constValue _ _ _ _ hShape _ => simp [supportedConstShape] at hShape
  | arithValue _ _ _ _ hShape _ => simp [supportedArithShape] at hShape
  | callValue _ _ _ _ hShape _ => simp [supportedCallShape] at hShape
  | updatePropValue _ _ _ _ hShape _ => simp [supportedUpdatePropShape] at hShape
  | loopValue _ _ _ _ _ _ hBody hRest _ _ => exact ⟨hBody, hRest⟩
  | methodCallValue _ _ _ _ hShape _ => simp [supportedMethodCallShape] at hShape

/-- Helper: inversion when the head is non-recursive (anything but `ifVal`
or `loop`). Yields the per-family shape witness and a recursive support
witness for the tail. -/
private theorem SupportedANFBody_nonrec_inv
    (name : String) (v : ANFValue) (src : Option SourceLoc)
    (rest : List ANFBinding)
    (h : SupportedANFBody (.mk name v src :: rest))
    (hNotIfVal : ∀ cond thn els results, v ≠ .ifVal cond thn els results)
    (hNotLoop : ∀ count body iterVar start step, v ≠ .loop count body iterVar start step) :
    supportedANFHead v = true ∧ SupportedANFBody rest := by
  cases h with
  | refValue _ _ _ _ hShape hRest =>
      refine ⟨?_, hRest⟩; simp [supportedANFHead, hShape]
  | constValue _ _ _ _ hShape hRest =>
      refine ⟨?_, hRest⟩; simp [supportedANFHead, hShape]
  | arithValue _ _ _ _ hShape hRest =>
      refine ⟨?_, hRest⟩; simp [supportedANFHead, hShape]
  | callValue _ _ _ _ hShape hRest =>
      refine ⟨?_, hRest⟩; simp [supportedANFHead, hShape]
  | updatePropValue _ _ _ _ hShape hRest =>
      refine ⟨?_, hRest⟩; simp [supportedANFHead, hShape]
  | ifValValue _ cond thn els results _ _ _ _ _ =>
      exact absurd rfl (hNotIfVal cond thn els results)
  | loopValue _ count loopBody iterVar _ _ _ _ start step =>
      exact absurd rfl (hNotLoop count loopBody iterVar start step)
  | methodCallValue _ _ _ _ hShape hRest =>
      refine ⟨?_, hRest⟩; simp [supportedANFHead, hShape]

/-- `supportedANFBodyB` reflects `SupportedANFBody`. -/
theorem supportedANFBodyB_iff :
    ∀ (body : List ANFBinding),
      supportedANFBodyB body = true ↔ SupportedANFBody body
  | [] => by
      constructor
      · intro _; exact SupportedANFBody.nil
      · intro _
        show supportedANFBodyB [] = true
        unfold supportedANFBodyB
        rfl
  | (.mk name v src) :: rest => by
      -- Dispatch on v's constructor head. We rely on `supportedANFBodyB`'s
      -- pattern-matching equations: the ifVal / loop arms unfold to the
      -- recursive form, every other arm unfolds via the catch-all to
      -- `supportedANFHead v && supportedANFBodyB rest`.
      cases v with
      | ifVal cond thn els results =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          constructor
          · rintro ⟨⟨hThn, hEls⟩, hRest⟩
            exact SupportedANFBody.ifValValue name cond thn els results src rest
                    ((supportedANFBodyB_iff thn).mp hThn)
                    ((supportedANFBodyB_iff els).mp hEls)
                    ((supportedANFBodyB_iff rest).mp hRest)
          · intro h
            obtain ⟨hThn, hEls, hRest⟩ :=
              SupportedANFBody_ifVal_inv name cond thn els results src rest h
            exact ⟨⟨(supportedANFBodyB_iff _).mpr hThn,
                    (supportedANFBodyB_iff _).mpr hEls⟩,
                   (supportedANFBodyB_iff _).mpr hRest⟩
      | loop count loopBody iterVar start step =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          constructor
          · rintro ⟨hBody, hRest⟩
            exact SupportedANFBody.loopValue name count loopBody iterVar src
                    rest
                    ((supportedANFBodyB_iff loopBody).mp hBody)
                    ((supportedANFBodyB_iff rest).mp hRest)
                    start step
          · intro h
            obtain ⟨hBody, hRest⟩ :=
              SupportedANFBody_loop_inv name count loopBody iterVar start step src rest h
            exact ⟨(supportedANFBodyB_iff _).mpr hBody,
                   (supportedANFBodyB_iff rest).mpr hRest⟩
      | loadParam n =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
          · exact SupportedANFBody.refValue name _ src rest
                    (by simp [supportedANFHead, supportedRefShape] at hH; simp [supportedRefShape])
                    ((supportedANFBodyB_iff rest).mp hR)
          · cases h with
            | refValue _ _ _ _ hShape hRest =>
                refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                simp [supportedANFHead, hShape]
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | loadProp n =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
          · exact SupportedANFBody.refValue name _ src rest
                    (by simp [supportedRefShape])
                    ((supportedANFBodyB_iff rest).mp hR)
          · cases h with
            | refValue _ _ _ _ hShape hRest =>
                refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                simp [supportedANFHead, hShape]
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | loadConst c =>
          cases c with
          | int n =>
              simp only [supportedANFBodyB, Bool.and_eq_true]
              refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
              · exact SupportedANFBody.constValue name _ src rest
                        (by simp [supportedConstShape])
                        ((supportedANFBodyB_iff rest).mp hR)
              · cases h with
                | constValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | refValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | arithValue _ _ _ _ hShape _ =>
                    simp [supportedArithShape] at hShape
                | callValue _ _ _ _ hShape _ =>
                    simp [supportedCallShape] at hShape
                | updatePropValue _ _ _ _ hShape _ =>
                    simp [supportedUpdatePropShape] at hShape
                | methodCallValue _ _ _ _ hShape _ =>
                    simp [supportedMethodCallShape] at hShape
          | bool b =>
              simp only [supportedANFBodyB, Bool.and_eq_true]
              refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
              · exact SupportedANFBody.constValue name _ src rest
                        (by simp [supportedConstShape])
                        ((supportedANFBodyB_iff rest).mp hR)
              · cases h with
                | constValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | refValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | arithValue _ _ _ _ hShape _ =>
                    simp [supportedArithShape] at hShape
                | callValue _ _ _ _ hShape _ =>
                    simp [supportedCallShape] at hShape
                | updatePropValue _ _ _ _ hShape _ =>
                    simp [supportedUpdatePropShape] at hShape
                | methodCallValue _ _ _ _ hShape _ =>
                    simp [supportedMethodCallShape] at hShape
          | bytes bs =>
              simp only [supportedANFBodyB, Bool.and_eq_true]
              refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
              · exact SupportedANFBody.constValue name _ src rest
                        (by simp [supportedConstShape])
                        ((supportedANFBodyB_iff rest).mp hR)
              · cases h with
                | constValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | refValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | arithValue _ _ _ _ hShape _ =>
                    simp [supportedArithShape] at hShape
                | callValue _ _ _ _ hShape _ =>
                    simp [supportedCallShape] at hShape
                | updatePropValue _ _ _ _ hShape _ =>
                    simp [supportedUpdatePropShape] at hShape
                | methodCallValue _ _ _ _ hShape _ =>
                    simp [supportedMethodCallShape] at hShape
          | refAlias _ =>
              simp only [supportedANFBodyB, Bool.and_eq_true]
              refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
              · exact SupportedANFBody.refValue name _ src rest
                        (by simp [supportedRefShape])
                        ((supportedANFBodyB_iff rest).mp hR)
              · cases h with
                | constValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | refValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | arithValue _ _ _ _ hShape _ =>
                    simp [supportedArithShape] at hShape
                | callValue _ _ _ _ hShape _ =>
                    simp [supportedCallShape] at hShape
                | updatePropValue _ _ _ _ hShape _ =>
                    simp [supportedUpdatePropShape] at hShape
                | methodCallValue _ _ _ _ hShape _ =>
                    simp [supportedMethodCallShape] at hShape
          | thisRef =>
              simp only [supportedANFBodyB, Bool.and_eq_true]
              refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
              · exact SupportedANFBody.refValue name _ src rest
                        (by simp [supportedRefShape])
                        ((supportedANFBodyB_iff rest).mp hR)
              · cases h with
                | constValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | refValue _ _ _ _ hShape hRest =>
                    refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                    simp [supportedANFHead, hShape]
                | arithValue _ _ _ _ hShape _ =>
                    simp [supportedArithShape] at hShape
                | callValue _ _ _ _ hShape _ =>
                    simp [supportedCallShape] at hShape
                | updatePropValue _ _ _ _ hShape _ =>
                    simp [supportedUpdatePropShape] at hShape
                | methodCallValue _ _ _ _ hShape _ =>
                    simp [supportedMethodCallShape] at hShape
      | binOp op l r rt =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
          · exact SupportedANFBody.arithValue name _ src rest
                    (by simp [supportedArithShape])
                    ((supportedANFBodyB_iff rest).mp hR)
          · cases h with
            | arithValue _ _ _ _ hShape hRest =>
                refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                simp [supportedANFHead, hShape]
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | unaryOp op operand rt =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
          · exact SupportedANFBody.arithValue name _ src rest
                    (by simp [supportedArithShape])
                    ((supportedANFBodyB_iff rest).mp hR)
          · cases h with
            | arithValue _ _ _ _ hShape hRest =>
                refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                simp [supportedANFHead, hShape]
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | assert operand =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
          · exact SupportedANFBody.arithValue name _ src rest
                    (by simp [supportedArithShape])
                    ((supportedANFBodyB_iff rest).mp hR)
          · cases h with
            | arithValue _ _ _ _ hShape hRest =>
                refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                simp [supportedANFHead, hShape]
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | call func args =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
          · exact SupportedANFBody.callValue name _ src rest
                    (by simp [supportedCallShape])
                    ((supportedANFBodyB_iff rest).mp hR)
          · cases h with
            | callValue _ _ _ _ hShape hRest =>
                refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                simp [supportedANFHead, hShape]
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | methodCall obj method args =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
          · exact SupportedANFBody.methodCallValue name _ src rest
                    (by simp [supportedMethodCallShape])
                    ((supportedANFBodyB_iff rest).mp hR)
          · cases h with
            | methodCallValue _ _ _ _ hShape hRest =>
                refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                simp [supportedANFHead, hShape]
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
      | updateProp p ref =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, hR⟩ => ?_, fun h => ?_⟩
          · exact SupportedANFBody.updatePropValue name _ src rest
                    (by simp [supportedUpdatePropShape])
                    ((supportedANFBodyB_iff rest).mp hR)
          · cases h with
            | updatePropValue _ _ _ _ hShape hRest =>
                refine ⟨?_, (supportedANFBodyB_iff rest).mpr hRest⟩
                simp [supportedANFHead, hShape]
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | getStateScript =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, _⟩ => ?_, fun h => ?_⟩
          · simp [supportedANFHead, supportedConstShape, supportedRefShape,
                  supportedArithShape, supportedCallShape,
                  supportedUpdatePropShape, supportedMethodCallShape] at hH
          · cases h with
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | checkPreimage _ _ _ =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, _⟩ => ?_, fun h => ?_⟩
          · simp [supportedANFHead, supportedConstShape, supportedRefShape,
                  supportedArithShape, supportedCallShape,
                  supportedUpdatePropShape, supportedMethodCallShape] at hH
          · cases h with
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | deserializeState _ =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, _⟩ => ?_, fun h => ?_⟩
          · simp [supportedANFHead, supportedConstShape, supportedRefShape,
                  supportedArithShape, supportedCallShape,
                  supportedUpdatePropShape, supportedMethodCallShape] at hH
          · cases h with
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | addOutput _ _ _ =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, _⟩ => ?_, fun h => ?_⟩
          · simp [supportedANFHead, supportedConstShape, supportedRefShape,
                  supportedArithShape, supportedCallShape,
                  supportedUpdatePropShape, supportedMethodCallShape] at hH
          · cases h with
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | addRawOutput _ _ =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, _⟩ => ?_, fun h => ?_⟩
          · simp [supportedANFHead, supportedConstShape, supportedRefShape,
                  supportedArithShape, supportedCallShape,
                  supportedUpdatePropShape, supportedMethodCallShape] at hH
          · cases h with
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | addDataOutput _ _ =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, _⟩ => ?_, fun h => ?_⟩
          · simp [supportedANFHead, supportedConstShape, supportedRefShape,
                  supportedArithShape, supportedCallShape,
                  supportedUpdatePropShape, supportedMethodCallShape] at hH
          · cases h with
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | arrayLiteral _ =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, _⟩ => ?_, fun h => ?_⟩
          · simp [supportedANFHead, supportedConstShape, supportedRefShape,
                  supportedArithShape, supportedCallShape,
                  supportedUpdatePropShape, supportedMethodCallShape] at hH
          · cases h with
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
      | rawScript _ _ _ =>
          simp only [supportedANFBodyB, Bool.and_eq_true]
          refine ⟨fun ⟨hH, _⟩ => ?_, fun h => ?_⟩
          · simp [supportedANFHead, supportedConstShape, supportedRefShape,
                  supportedArithShape, supportedCallShape,
                  supportedUpdatePropShape, supportedMethodCallShape] at hH
          · cases h with
            | refValue _ _ _ _ hShape _ =>
                simp [supportedRefShape] at hShape
            | constValue _ _ _ _ hShape _ =>
                simp [supportedConstShape] at hShape
            | arithValue _ _ _ _ hShape _ =>
                simp [supportedArithShape] at hShape
            | callValue _ _ _ _ hShape _ =>
                simp [supportedCallShape] at hShape
            | updatePropValue _ _ _ _ hShape _ =>
                simp [supportedUpdatePropShape] at hShape
            | methodCallValue _ _ _ _ hShape _ =>
                simp [supportedMethodCallShape] at hShape
termination_by body => sizeOf body

/-- `SupportedANFBody` is decidable: the Bool checker decides. -/
instance instDecidableSupportedANFBody (body : List ANFBinding) :
    Decidable (SupportedANFBody body) :=
  if h : supportedANFBodyB body = true then
    isTrue ((supportedANFBodyB_iff body).mp h)
  else
    isFalse (fun hP => h ((supportedANFBodyB_iff body).mpr hP))

/-! ### Family-inclusion lemmas

For each per-family body predicate already landed in waves 1–5,
show the fragment it recognises is contained in `SupportedANFBody`.
These bridges let the deferred capstone widening route a fixture
classified as in family `X` into the unified `SupportedANFBody`
premise.

The proofs go by induction on the body list. Each existing
per-family `Body` predicate has the shape
`(.mk name v _) :: rest ↦ familyValue v ∧ familyBody rest …`, so
the induction step needs only to show (a) the head's shape is in
the corresponding `supported*Shape`, and (b) the tail satisfies
`SupportedANFBody` by IH. -/

/-- The `structuralConstBody` fragment is contained in
`SupportedANFBody`. -/
theorem SupportedANFBody_of_structuralConstBody :
    ∀ (body : List ANFBinding),
      structuralConstBody body → SupportedANFBody body
  | [], _h => SupportedANFBody.nil
  | (.mk name v src) :: rest, h => by
      simp only [structuralConstBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hRestS : SupportedANFBody rest :=
        SupportedANFBody_of_structuralConstBody rest hRest
      -- `hHead : structuralConstValue v`; pull out the literal-load shape.
      have hShape : supportedConstShape v = true := by
        cases v with
        | loadConst c =>
            cases c with
            | int _ => simp [supportedConstShape]
            | bool _ => simp [supportedConstShape]
            | bytes _ => simp [supportedConstShape]
            | refAlias _ => simp [structuralConstValue] at hHead
            | thisRef => simp [structuralConstValue] at hHead
        | loadParam _ => simp [structuralConstValue] at hHead
        | loadProp _ => simp [structuralConstValue] at hHead
        | binOp _ _ _ _ => simp [structuralConstValue] at hHead
        | unaryOp _ _ _ => simp [structuralConstValue] at hHead
        | call _ _ => simp [structuralConstValue] at hHead
        | methodCall _ _ _ => simp [structuralConstValue] at hHead
        | ifVal _ _ _ _ => simp [structuralConstValue] at hHead
        | loop _ _ _ _ _ => simp [structuralConstValue] at hHead
        | assert _ => simp [structuralConstValue] at hHead
        | updateProp _ _ => simp [structuralConstValue] at hHead
        | getStateScript => simp [structuralConstValue] at hHead
        | checkPreimage _ _ _ => simp [structuralConstValue] at hHead
        | deserializeState _ => simp [structuralConstValue] at hHead
        | addOutput _ _ _ => simp [structuralConstValue] at hHead
        | addRawOutput _ _ => simp [structuralConstValue] at hHead
        | addDataOutput _ _ => simp [structuralConstValue] at hHead
        | arrayLiteral _ => simp [structuralConstValue] at hHead
        | rawScript _ _ _ => simp [structuralConstValue] at hHead
      exact SupportedANFBody.constValue name v src rest hShape hRestS

/-- The `structuralRefBody` fragment is contained in
`SupportedANFBody`. The proof inspects each head value's
`structuralRefValue` witness and chooses the matching constructor
(`refValue` for `loadParam` / `loadProp` / ref-alias / thisRef,
`constValue` for literal loads — both shapes are admissible by
`structuralCopyValue`). -/
theorem SupportedANFBody_of_structuralRefBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralRefBody progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex →
      SupportedANFBody body
  | [], _sm, _idx, _h => SupportedANFBody.nil
  | (.mk name v src) :: rest, sm, currentIndex, h => by
      simp only [structuralRefBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hRestS : SupportedANFBody rest :=
        SupportedANFBody_of_structuralRefBody progMethods props budget lastUses
          outerProtected localBindings constInts rest _ (currentIndex + 1) hRest
      -- structuralRefValue = structuralCopyValue ∨ structuralConsumeValue.
      -- Both fragments classify v as one of: literal load (const), loadParam,
      -- loadProp, loadConst .refAlias, loadConst .thisRef. We dispatch on v.
      cases v with
      | loadConst c =>
          cases c with
          | int _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bool _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bytes _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | refAlias _ =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
          | thisRef =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
      | loadParam _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | loadProp _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | binOp _ _ _ _ =>
          -- structuralRefValue rejects binOp: only copy / consume of load*.
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | unaryOp _ _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | call _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | methodCall _ _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | ifVal _ _ _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | loop _ _ _ _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | assert _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | updateProp _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | getStateScript =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | checkPreimage _ _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | deserializeState _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | addOutput _ _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | addRawOutput _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | addDataOutput _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | arrayLiteral _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | rawScript _ _ _ =>
          exact absurd hHead (by
            simp [structuralRefValue, structuralCopyValue, structuralConsumeValue])

/-- The `structuralArithBody` fragment is contained in `SupportedANFBody`.
The proof dispatches on the head value's constructor: ref-shape heads
(literal loads, `loadParam`, `loadProp`, ref-aliases) land on
`SupportedANFBody.constValue` / `refValue`; `binOp` / `unaryOp` /
`assert` heads land on `SupportedANFBody.arithValue`. All other
constructors are vacuously rejected by `structuralArithValue`. -/
theorem SupportedANFBody_of_structuralArithBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralArithBody progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex →
      SupportedANFBody body
  | [], _sm, _idx, _h => SupportedANFBody.nil
  | (.mk name v src) :: rest, sm, currentIndex, h => by
      simp only [structuralArithBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hRestS : SupportedANFBody rest :=
        SupportedANFBody_of_structuralArithBody progMethods props budget lastUses
          outerProtected localBindings constInts rest _ (currentIndex + 1) hRest
      cases v with
      | loadConst c =>
          cases c with
          | int _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bool _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bytes _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | refAlias _ =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
          | thisRef =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
      | loadParam _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | loadProp _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | binOp _ _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | unaryOp _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | assert _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | call _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | methodCall _ _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | ifVal _ _ _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | loop _ _ _ _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | updateProp _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | getStateScript =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | checkPreimage _ _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | deserializeState _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addOutput _ _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addRawOutput _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addDataOutput _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | arrayLiteral _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | rawScript _ _ _ =>
          exact absurd hHead (by
            simp [structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])

/-- The `structuralCallBody` fragment is contained in `SupportedANFBody`.
Adds the `call` head to the arith dispatch (`callValue` constructor);
all other shapes follow the same per-shape pattern as the arith lemma. -/
theorem SupportedANFBody_of_structuralCallBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralCallBody progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex →
      SupportedANFBody body
  | [], _sm, _idx, _h => SupportedANFBody.nil
  | (.mk name v src) :: rest, sm, currentIndex, h => by
      simp only [structuralCallBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hRestS : SupportedANFBody rest :=
        SupportedANFBody_of_structuralCallBody progMethods props budget lastUses
          outerProtected localBindings constInts rest _ (currentIndex + 1) hRest
      cases v with
      | loadConst c =>
          cases c with
          | int _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bool _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bytes _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | refAlias _ =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
          | thisRef =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
      | loadParam _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | loadProp _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | binOp _ _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | unaryOp _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | assert _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | call _ _ =>
          exact SupportedANFBody.callValue name _ src rest
                  (by simp [supportedCallShape]) hRestS
      | methodCall _ _ _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | ifVal _ _ _ _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | loop _ _ _ _ _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | updateProp _ _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | getStateScript =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | checkPreimage _ _ _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | deserializeState _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addOutput _ _ _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addRawOutput _ _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addDataOutput _ _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | arrayLiteral _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | rawScript _ _ _ =>
          exact absurd hHead (by
            simp [structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])

/-- The `structuralUpdatePropBody` fragment is contained in
`SupportedANFBody`. Extends the call dispatch with the `updateProp`
head (→ `updatePropValue` constructor). -/
theorem SupportedANFBody_of_structuralUpdatePropBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat),
      structuralUpdatePropBody progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex →
      SupportedANFBody body
  | [], _sm, _idx, _h => SupportedANFBody.nil
  | (.mk name v src) :: rest, sm, currentIndex, h => by
      simp only [structuralUpdatePropBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hRestS : SupportedANFBody rest :=
        SupportedANFBody_of_structuralUpdatePropBody progMethods props budget lastUses
          outerProtected localBindings constInts rest _ (currentIndex + 1) hRest
      cases v with
      | loadConst c =>
          cases c with
          | int _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bool _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bytes _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | refAlias _ =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
          | thisRef =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
      | loadParam _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | loadProp _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | binOp _ _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | unaryOp _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | assert _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | call _ _ =>
          exact SupportedANFBody.callValue name _ src rest
                  (by simp [supportedCallShape]) hRestS
      | updateProp _ _ =>
          exact SupportedANFBody.updatePropValue name _ src rest
                  (by simp [supportedUpdatePropShape]) hRestS
      | methodCall _ _ _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | ifVal _ _ _ _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | loop _ _ _ _ _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | getStateScript =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | checkPreimage _ _ _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | deserializeState _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | addOutput _ _ _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | addRawOutput _ _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | addDataOutput _ _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | arrayLiteral _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | rawScript _ _ _ =>
          exact absurd hHead (by
            simp [structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])

/-- The `structuralIfValBody` fragment is contained in `SupportedANFBody`,
provided the caller discharges `SupportedANFBody` on each `ifVal`
binding's sub-bodies (`thn` / `els`). The `structuralIfValBody` predicate
itself does NOT recursively claim sub-body support — only the head's
copy-of-cond shape — so the lemma takes that recursion as an explicit
hypothesis `hSubBodies`. Typical callers discharge `hSubBodies` via
`supportedANFBodyB_iff` + `native_decide` on each sub-body. -/
theorem SupportedANFBody_of_structuralIfValBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat)
      (_hSubBodies :
        ∀ name cond thn els results src,
          ANFBinding.mk name (.ifVal cond thn els results) src ∈ body →
            SupportedANFBody thn ∧ SupportedANFBody els),
      structuralIfValBody progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex →
      SupportedANFBody body
  | [], _sm, _idx, _hSub, _h => SupportedANFBody.nil
  | (.mk name v src) :: rest, sm, currentIndex, hSub, h => by
      simp only [structuralIfValBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hSubRest :
          ∀ n c t e r s, ANFBinding.mk n (.ifVal c t e r) s ∈ rest →
            SupportedANFBody t ∧ SupportedANFBody e := by
        intro n c t e r s hMem
        exact hSub n c t e r s (List.mem_cons_of_mem _ hMem)
      have hRestS : SupportedANFBody rest :=
        SupportedANFBody_of_structuralIfValBody progMethods props budget lastUses
          outerProtected localBindings constInts rest _ (currentIndex + 1) hSubRest hRest
      cases v with
      | loadConst c =>
          cases c with
          | int _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bool _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bytes _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | refAlias _ =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
          | thisRef =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
      | loadParam _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | loadProp _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | binOp _ _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | unaryOp _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | assert _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | call _ _ =>
          exact SupportedANFBody.callValue name _ src rest
                  (by simp [supportedCallShape]) hRestS
      | updateProp _ _ =>
          exact SupportedANFBody.updatePropValue name _ src rest
                  (by simp [supportedUpdatePropShape]) hRestS
      | ifVal cond thn els results =>
          have hHere : SupportedANFBody thn ∧ SupportedANFBody els :=
            hSub name cond thn els results src List.mem_cons_self
          exact SupportedANFBody.ifValValue name cond thn els results src rest
                  hHere.1 hHere.2 hRestS
      | methodCall _ _ _ =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | loop _ _ _ _ _ =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | getStateScript =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | checkPreimage _ _ _ =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | deserializeState _ =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addOutput _ _ _ =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addRawOutput _ _ =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addDataOutput _ _ =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | arrayLiteral _ =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | rawScript _ _ _ =>
          exact absurd hHead (by
            simp [structuralIfValValue, structuralUpdatePropValue, structuralCallValue,
                  structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])

/-- The `structuralLoopBody` fragment is contained in `SupportedANFBody`,
provided the caller discharges `SupportedANFBody` on each `ifVal` /
`loop` binding's sub-bodies. As with `structuralIfValBody`, the
predicate carries no sub-body claim by itself, so both recursive
families are taken as explicit hypotheses. -/
theorem SupportedANFBody_of_structuralLoopBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat)
      (_hSubIf :
        ∀ name cond thn els results src,
          ANFBinding.mk name (.ifVal cond thn els results) src ∈ body →
            SupportedANFBody thn ∧ SupportedANFBody els)
      (_hSubLoop :
        ∀ name count loopBody iterVar start step src,
          ANFBinding.mk name (.loop count loopBody iterVar start step) src ∈ body →
            SupportedANFBody loopBody),
      structuralLoopBody progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex →
      SupportedANFBody body
  | [], _sm, _idx, _hIf, _hLoop, _h => SupportedANFBody.nil
  | (.mk name v src) :: rest, sm, currentIndex, hIf, hLoop, h => by
      simp only [structuralLoopBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hIfRest :
          ∀ n c t e r s, ANFBinding.mk n (.ifVal c t e r) s ∈ rest →
            SupportedANFBody t ∧ SupportedANFBody e := by
        intro n c t e r s hMem
        exact hIf n c t e r s (List.mem_cons_of_mem _ hMem)
      have hLoopRest :
          ∀ n cnt lb iv st sp s, ANFBinding.mk n (.loop cnt lb iv st sp) s ∈ rest →
            SupportedANFBody lb := by
        intro n cnt lb iv st sp s hMem
        exact hLoop n cnt lb iv st sp s (List.mem_cons_of_mem _ hMem)
      have hRestS : SupportedANFBody rest :=
        SupportedANFBody_of_structuralLoopBody progMethods props budget lastUses
          outerProtected localBindings constInts rest _ (currentIndex + 1)
          hIfRest hLoopRest hRest
      cases v with
      | loadConst c =>
          cases c with
          | int _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bool _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bytes _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | refAlias _ =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
          | thisRef =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
      | loadParam _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | loadProp _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | binOp _ _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | unaryOp _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | assert _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | call _ _ =>
          exact SupportedANFBody.callValue name _ src rest
                  (by simp [supportedCallShape]) hRestS
      | updateProp _ _ =>
          exact SupportedANFBody.updatePropValue name _ src rest
                  (by simp [supportedUpdatePropShape]) hRestS
      | ifVal cond thn els results =>
          have hHere : SupportedANFBody thn ∧ SupportedANFBody els :=
            hIf name cond thn els results src List.mem_cons_self
          exact SupportedANFBody.ifValValue name cond thn els results src rest
                  hHere.1 hHere.2 hRestS
      | loop count loopBody iterVar start step =>
          have hHere : SupportedANFBody loopBody :=
            hLoop name count loopBody iterVar start step src List.mem_cons_self
          exact SupportedANFBody.loopValue name count loopBody iterVar src rest
                  hHere hRestS start step
      | methodCall _ _ _ =>
          exact absurd hHead (by
            simp [structuralLoopValue, structuralIfValValue, structuralUpdatePropValue,
                  structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | getStateScript =>
          exact absurd hHead (by
            simp [structuralLoopValue, structuralIfValValue, structuralUpdatePropValue,
                  structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | checkPreimage _ _ _ =>
          exact absurd hHead (by
            simp [structuralLoopValue, structuralIfValValue, structuralUpdatePropValue,
                  structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | deserializeState _ =>
          exact absurd hHead (by
            simp [structuralLoopValue, structuralIfValValue, structuralUpdatePropValue,
                  structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addOutput _ _ _ =>
          exact absurd hHead (by
            simp [structuralLoopValue, structuralIfValValue, structuralUpdatePropValue,
                  structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addRawOutput _ _ =>
          exact absurd hHead (by
            simp [structuralLoopValue, structuralIfValValue, structuralUpdatePropValue,
                  structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | addDataOutput _ _ =>
          exact absurd hHead (by
            simp [structuralLoopValue, structuralIfValValue, structuralUpdatePropValue,
                  structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | arrayLiteral _ =>
          exact absurd hHead (by
            simp [structuralLoopValue, structuralIfValValue, structuralUpdatePropValue,
                  structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])
      | rawScript _ _ _ =>
          exact absurd hHead (by
            simp [structuralLoopValue, structuralIfValValue, structuralUpdatePropValue,
                  structuralCallValue, structuralArithValue, structuralRefValue,
                  structuralCopyValue, structuralConsumeValue])

/-- The `structuralMethodCallBody` fragment is contained in
`SupportedANFBody`, provided the caller discharges `SupportedANFBody`
on each `ifVal` / `loop` binding's sub-bodies. Adds the `methodCall`
head to the loop dispatch (→ `methodCallValue` constructor). -/
theorem SupportedANFBody_of_structuralMethodCallBody
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected localBindings : List String)
    (constInts : List (String × Int)) :
    ∀ (body : List ANFBinding) (sm : StackMap) (currentIndex : Nat)
      (_hSubIf :
        ∀ name cond thn els results src,
          ANFBinding.mk name (.ifVal cond thn els results) src ∈ body →
            SupportedANFBody thn ∧ SupportedANFBody els)
      (_hSubLoop :
        ∀ name count loopBody iterVar start step src,
          ANFBinding.mk name (.loop count loopBody iterVar start step) src ∈ body →
            SupportedANFBody loopBody),
      structuralMethodCallBody progMethods props budget lastUses outerProtected
          localBindings constInts body sm currentIndex →
      SupportedANFBody body
  | [], _sm, _idx, _hIf, _hLoop, _h => SupportedANFBody.nil
  | (.mk name v src) :: rest, sm, currentIndex, hIf, hLoop, h => by
      simp only [structuralMethodCallBody] at h
      obtain ⟨hHead, hRest⟩ := h
      have hIfRest :
          ∀ n c t e r s, ANFBinding.mk n (.ifVal c t e r) s ∈ rest →
            SupportedANFBody t ∧ SupportedANFBody e := by
        intro n c t e r s hMem
        exact hIf n c t e r s (List.mem_cons_of_mem _ hMem)
      have hLoopRest :
          ∀ n cnt lb iv st sp s, ANFBinding.mk n (.loop cnt lb iv st sp) s ∈ rest →
            SupportedANFBody lb := by
        intro n cnt lb iv st sp s hMem
        exact hLoop n cnt lb iv st sp s (List.mem_cons_of_mem _ hMem)
      have hRestS : SupportedANFBody rest :=
        SupportedANFBody_of_structuralMethodCallBody progMethods props budget lastUses
          outerProtected localBindings constInts rest _ (currentIndex + 1)
          hIfRest hLoopRest hRest
      cases v with
      | loadConst c =>
          cases c with
          | int _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bool _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | bytes _ =>
              exact SupportedANFBody.constValue name _ src rest
                      (by simp [supportedConstShape]) hRestS
          | refAlias _ =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
          | thisRef =>
              exact SupportedANFBody.refValue name _ src rest
                      (by simp [supportedRefShape]) hRestS
      | loadParam _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | loadProp _ =>
          exact SupportedANFBody.refValue name _ src rest
                  (by simp [supportedRefShape]) hRestS
      | binOp _ _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | unaryOp _ _ _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | assert _ =>
          exact SupportedANFBody.arithValue name _ src rest
                  (by simp [supportedArithShape]) hRestS
      | call _ _ =>
          exact SupportedANFBody.callValue name _ src rest
                  (by simp [supportedCallShape]) hRestS
      | updateProp _ _ =>
          exact SupportedANFBody.updatePropValue name _ src rest
                  (by simp [supportedUpdatePropShape]) hRestS
      | ifVal cond thn els results =>
          have hHere : SupportedANFBody thn ∧ SupportedANFBody els :=
            hIf name cond thn els results src List.mem_cons_self
          exact SupportedANFBody.ifValValue name cond thn els results src rest
                  hHere.1 hHere.2 hRestS
      | loop count loopBody iterVar start step =>
          have hHere : SupportedANFBody loopBody :=
            hLoop name count loopBody iterVar start step src List.mem_cons_self
          exact SupportedANFBody.loopValue name count loopBody iterVar src rest
                  hHere hRestS start step
      | methodCall _ _ _ =>
          exact SupportedANFBody.methodCallValue name _ src rest
                  (by simp [supportedMethodCallShape]) hRestS
      | getStateScript =>
          exact absurd hHead (by
            simp [structuralMethodCallValue, structuralLoopValue, structuralIfValValue,
                  structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | checkPreimage _ _ _ =>
          exact absurd hHead (by
            simp [structuralMethodCallValue, structuralLoopValue, structuralIfValValue,
                  structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | deserializeState _ =>
          exact absurd hHead (by
            simp [structuralMethodCallValue, structuralLoopValue, structuralIfValValue,
                  structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | addOutput _ _ _ =>
          exact absurd hHead (by
            simp [structuralMethodCallValue, structuralLoopValue, structuralIfValValue,
                  structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | addRawOutput _ _ =>
          exact absurd hHead (by
            simp [structuralMethodCallValue, structuralLoopValue, structuralIfValValue,
                  structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | addDataOutput _ _ =>
          exact absurd hHead (by
            simp [structuralMethodCallValue, structuralLoopValue, structuralIfValValue,
                  structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | arrayLiteral _ =>
          exact absurd hHead (by
            simp [structuralMethodCallValue, structuralLoopValue, structuralIfValValue,
                  structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])
      | rawScript _ _ _ =>
          exact absurd hHead (by
            simp [structuralMethodCallValue, structuralLoopValue, structuralIfValValue,
                  structuralUpdatePropValue, structuralCallValue, structuralArithValue,
                  structuralRefValue, structuralCopyValue, structuralConsumeValue])


/-! ## Path 2 Tier 1 Wave 13 — A6 ifVal clean-shape substrate

`lowerValueP_ifVal_clean_shape` rewrites the `.ifVal` arm of `lowerValueP`
into the clean `cond-load ++ [ifOp thn-ops (some els-ops)]` form, under an
explicit `ifValCleanShape` precondition that rules out BOTH cleanup paths of
the arm (`Stack/Lower.lean:3349-3507`):

* the **shadow-rebind synthesis** path (`Lower.lean:3396-3449`), excluded by
  `2 ≤ els.length` — the shadowRebind match only fires for `els = []` /
  `els = [b]`; and
* the **asymmetric-consumption cleanup** path (`Lower.lean:3450-3507`),
  excluded by the two `ifValDrops … = []` conjuncts plus the depth-balance
  equality, which together force `dropsForEls = dropsForThn = []`, both
  `removeConsumedAtDepths` cleanups empty, and the empty-bytes balance push
  to vanish.

Downstream A6 consumer waves can `rw [lowerValueP_ifVal_clean_shape …]` to
expose the two branch `lowerBindingsP` op-lists directly inside an `.ifOp`,
then compose the wave-11 `runOps_lowerBindingsP_structuralConsumeBody_*`
metadata-preservation lemmas on each branch.  The trailing `example` is the
consumability smoke test: a concrete two-binding-branch `.ifVal` whose
`ifValCleanShape` is discharged structurally, yielding the clean form. -/

/-- `ifValDrops smBranch refSm otherSm` mirrors the in-arm `parentInBoth`
helper of `lowerValueP`'s `.ifVal` arm (`Stack/Lower.lean:3468-3475`):
the parent-scope refs (folded over `smBranch`) that `otherSm` gave up MORE
often than `refSm` did — counted by multiplicity since NEW-018, not by set
membership, so a name the parent holds twice is seen as consumed when the LIVE
slot goes even though the dead residue keeps the name present. When both `ifValDrops smBranch smEls smThn` and
`ifValDrops smBranch smThn smEls` are empty, neither branch consumed a
parent slot the other kept, so the asymmetric-consumption cleanup path
(ROLL+DROP injection) does not fire. -/
def ifValDrops (smBranch refSm otherSm : StackMap) : List String :=
  Stack.Lower.consumedNamesMulti smBranch refSm otherSm

/-- `removeConsumedAtDepths sm []` is the identity (no names ⇒ no ops). -/
theorem removeConsumedAtDepths_nil (sm : StackMap) :
    Stack.Lower.removeConsumedAtDepths sm [] = ([], sm) := rfl

/-- Branch stackmap after peeling the cond: the parent map with the cond
top consumed. Names the `smBranch` intermediate of the `.ifVal` arm. -/
abbrev ifValSmBranch (sm : StackMap) (cond : String) (currentIndex : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String) : StackMap :=
  (Stack.Lower.loadRefLive sm cond currentIndex lastUses outerProtected).2.popN 1

/-- The protected-ref set the `.ifVal` arm computes for each branch. -/
abbrev ifValInnerProtected (sm : StackMap) (cond : String) (currentIndex : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String) : List String :=
  Stack.Lower.computeBranchProtected (ifValSmBranch sm cond currentIndex lastUses outerProtected)
    lastUses currentIndex outerProtected

/-- Result of lowering the THEN branch exactly as the `.ifVal` arm does. -/
abbrev ifValThnRes (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (sm : StackMap) (cond : String) (thn : List ANFBinding) : List StackOp × StackMap :=
  Stack.Lower.lowerBindingsP progMethods props budget 0 (Stack.Lower.computeLastUses thn)
    (ifValInnerProtected sm cond currentIndex lastUses outerProtected)
    (List.map (fun b => b.name) thn) constInts
    (ifValSmBranch sm cond currentIndex lastUses outerProtected) thn [] true

/-- Result of lowering the ELSE branch exactly as the `.ifVal` arm does. -/
abbrev ifValElsRes (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (sm : StackMap) (cond : String) (els : List ANFBinding) : List StackOp × StackMap :=
  Stack.Lower.lowerBindingsP progMethods props budget 0 (Stack.Lower.computeLastUses els)
    (ifValInnerProtected sm cond currentIndex lastUses outerProtected)
    (List.map (fun b => b.name) els) constInts
    (ifValSmBranch sm cond currentIndex lastUses outerProtected) els [] true

/-- Issue #150: on a flag-free THEN body, the arm's `insideBranch = true`
lowering coincides with the default `false` lowering. Every lemma in the
corpus stated at the default therefore keeps applying under an `.ifVal`
arm, for exactly the bodies those lemmas admit. -/
theorem ifValThnRes_eq_default
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (sm : StackMap) (cond : String) (thn : List ANFBinding)
    (h : insideBranchFreeBodyB thn = true) :
    ifValThnRes progMethods props budget currentIndex lastUses outerProtected
        constInts sm cond thn
      = Stack.Lower.lowerBindingsP progMethods props budget 0
          (Stack.Lower.computeLastUses thn)
          (ifValInnerProtected sm cond currentIndex lastUses outerProtected)
          (List.map (fun b => b.name) thn) constInts
          (ifValSmBranch sm cond currentIndex lastUses outerProtected) thn :=
  lowerBindingsP_insideBranch_irrelevant progMethods props budget
    (Stack.Lower.computeLastUses thn)
    (ifValInnerProtected sm cond currentIndex lastUses outerProtected)
    constInts [] true thn (List.map (fun b => b.name) thn)
    (ifValSmBranch sm cond currentIndex lastUses outerProtected) 0 h

/-- ELSE-branch peer of `ifValThnRes_eq_default`. -/
theorem ifValElsRes_eq_default
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (sm : StackMap) (cond : String) (els : List ANFBinding)
    (h : insideBranchFreeBodyB els = true) :
    ifValElsRes progMethods props budget currentIndex lastUses outerProtected
        constInts sm cond els
      = Stack.Lower.lowerBindingsP progMethods props budget 0
          (Stack.Lower.computeLastUses els)
          (ifValInnerProtected sm cond currentIndex lastUses outerProtected)
          (List.map (fun b => b.name) els) constInts
          (ifValSmBranch sm cond currentIndex lastUses outerProtected) els :=
  lowerBindingsP_insideBranch_irrelevant progMethods props budget
    (Stack.Lower.computeLastUses els)
    (ifValInnerProtected sm cond currentIndex lastUses outerProtected)
    constInts [] true els (List.map (fun b => b.name) els)
    (ifValSmBranch sm cond currentIndex lastUses outerProtected) 0 h

/-- The parent map the `.ifVal` arm reconciles to: the post-cond-pop parent
minus the names the THEN arm gave up. Names the `smParentReconciled`
intermediate, which is what `restoreInheritedLayout` is handed. -/
abbrev ifValParentReconciled (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget : Nat) (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (sm : StackMap) (cond : String) (thn : List ANFBinding) : StackMap :=
  Stack.Lower.removeNames (ifValSmBranch sm cond currentIndex lastUses outerProtected)
    (Stack.Lower.consumedNames (ifValSmBranch sm cond currentIndex lastUses outerProtected)
      (ifValThnRes progMethods props budget currentIndex lastUses outerProtected
        constInts sm cond thn).2)

/-- **Clean-path precondition for the `lowerValueP` `.ifVal` arm.**

Holds exactly when the lowering takes the "clean" path — neither the
shadow-rebind synthesis (`Stack/Lower.lean:3396-3449`) nor the
asymmetric-consumption cleanup (`Stack/Lower.lean:3450-3507`) injects
extra cleanup ops, and the branches are depth-balanced with a non-empty
else.  Each conjunct rules out one cleanup trigger:

* `2 ≤ els.length` — the ELSE has at least two bindings, so the
  shadow-rebind match's `[]` / `[b]` arms cannot fire ⇒ `shadowRebind = none`.
* `ifValDrops smBranch smEls smThn = []` — ELSE consumed no parent slot
  that THEN kept ⇒ `dropsForEls = []`.
* `ifValDrops smBranch smThn smEls = []` — THEN consumed no parent slot
  that ELSE kept ⇒ `dropsForThn = []`.
* `smThn.length = smEls.length` — branches are depth-balanced ⇒ no
  empty-bytes balance push.
* `elsOps ≠ []` — the lowered ELSE is non-empty ⇒ `elseOpt = some elsOps`. -/
def ifValCleanShape (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected : List String) (constInts : List (String × Int))
    (sm : StackMap) (cond : String) (thn els : List ANFBinding) : Prop :=
  2 ≤ els.length ∧
  ifValDrops (ifValSmBranch sm cond currentIndex lastUses outerProtected)
      (ifValElsRes progMethods props budget currentIndex lastUses outerProtected constInts sm cond els).2
      (ifValThnRes progMethods props budget currentIndex lastUses outerProtected constInts sm cond thn).2 = [] ∧
  ifValDrops (ifValSmBranch sm cond currentIndex lastUses outerProtected)
      (ifValThnRes progMethods props budget currentIndex lastUses outerProtected constInts sm cond thn).2
      (ifValElsRes progMethods props budget currentIndex lastUses outerProtected constInts sm cond els).2 = [] ∧
  (ifValThnRes progMethods props budget currentIndex lastUses outerProtected constInts sm cond thn).2.length
    = (ifValElsRes progMethods props budget currentIndex lastUses outerProtected constInts sm cond els).2.length ∧
  (ifValElsRes progMethods props budget currentIndex lastUses outerProtected constInts sm cond els).1 ≠ []

/-- **Clean-shape lemma for the `lowerValueP` `.ifVal` arm.**  Under
`ifValCleanShape`, the lowered op-list of `.ifVal cond thn els` is exactly
the cond-load ops followed by a single `ifOp` carrying the two branch
op-lists (with a `some`-else). -/
theorem lowerValueP_ifVal_clean_shape
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (currentIndex : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bindingName : String)
    (cond : String) (thn els : List ANFBinding)
    (hClean : ifValCleanShape progMethods props budget currentIndex lastUses
                outerProtected constInts sm cond thn els) :
    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
        outerProtected localBindings constInts sm bindingName (.ifVal cond thn els)).1
      = (Stack.Lower.loadRefLive sm cond currentIndex lastUses outerProtected).1
          ++ [StackOp.ifOp
                (ifValThnRes progMethods props budget currentIndex lastUses
                  outerProtected constInts sm cond thn).1
                (some (ifValElsRes progMethods props budget currentIndex lastUses
                  outerProtected constInts sm cond els).1)] := by
  obtain ⟨hElsLen, hDropsEls, hDropsThn, hDepth, hElsNonEmpty⟩ := hClean
  obtain ⟨b1, b2, rest, hElsForm⟩ : ∃ b1 b2 rest, els = b1 :: b2 :: rest := by
    match els, hElsLen with
    | b1 :: b2 :: rest, _ => exact ⟨b1, b2, rest, rfl⟩
  subst hElsForm
  unfold Stack.Lower.lowerValueP
  cases hLR : Stack.Lower.loadRefLive sm cond currentIndex lastUses outerProtected with
  | mk condOps sm1 =>
    simp only [ifValThnRes, ifValElsRes, ifValSmBranch, ifValInnerProtected,
      ifValParentReconciled, hLR]
      at hDropsEls hDropsThn hDepth hElsNonEmpty ⊢
    generalize hRemEls :
      Stack.Lower.removeConsumedAtDepths
        (Stack.Lower.lowerBindingsP progMethods props budget 0
          (Stack.Lower.computeLastUses (b1 :: b2 :: rest))
          (Stack.Lower.computeBranchProtected (sm1.popN 1) lastUses currentIndex outerProtected)
          (List.map (fun b => b.name) (b1 :: b2 :: rest)) constInts (sm1.popN 1) (b1 :: b2 :: rest) [] true).2 _ = remEls
    generalize hRemThn :
      Stack.Lower.removeConsumedAtDepths
        (Stack.Lower.lowerBindingsP progMethods props budget 0 (Stack.Lower.computeLastUses thn)
          (Stack.Lower.computeBranchProtected (sm1.popN 1) lastUses currentIndex outerProtected)
          (List.map (fun b => b.name) thn) constInts (sm1.popN 1) thn [] true).2 _ = remThn
    have hEemEls : remEls = ([],
        (Stack.Lower.lowerBindingsP progMethods props budget 0
          (Stack.Lower.computeLastUses (b1 :: b2 :: rest))
          (Stack.Lower.computeBranchProtected (sm1.popN 1) lastUses currentIndex outerProtected)
          (List.map (fun b => b.name) (b1 :: b2 :: rest)) constInts (sm1.popN 1) (b1 :: b2 :: rest) [] true).2) := by
      rw [← hRemEls]
      show Stack.Lower.removeConsumedAtDepths _ (ifValDrops (sm1.popN 1) _ _) = _
      rw [hDropsEls]; rfl
    have hEemThn : remThn = ([],
        (Stack.Lower.lowerBindingsP progMethods props budget 0 (Stack.Lower.computeLastUses thn)
          (Stack.Lower.computeBranchProtected (sm1.popN 1) lastUses currentIndex outerProtected)
          (List.map (fun b => b.name) thn) constInts (sm1.popN 1) thn [] true).2) := by
      rw [← hRemThn]
      show Stack.Lower.removeConsumedAtDepths _ (ifValDrops (sm1.popN 1) _ _) = _
      rw [hDropsThn]; rfl
    rw [hEemEls, hEemThn]
    simp only []
    -- Issue #150: the arms agree in depth (`hDepth`), so `padArm` owes neither
    -- of them a slot. Was `rw [if_neg (by omega), if_neg (by omega)]` when the
    -- depth balance was a two-armed `if` instead of the reference's `while`.
    rw [Stack.Lower.padArm_of_eq hDepth _ _, Stack.Lower.padArm_of_eq hDepth.symm _ _]
    simp only [List.append_nil]
    rw [if_neg (by simpa using hElsNonEmpty)]
    -- Issue #149: the arms emit nothing — the reference repairs the layout in
    -- the PARENT via `sinkResultBlock`, so both arm op-lists are `[]` by
    -- definition; the `append_nil` above already discharged them.
    -- NEW-004: no raw slots in scope, so the cond load is not re-minimised.
    simp only [Stack.Lower.rawSlotsInScope_nil, Stack.Lower.normalizeRaw_nil]

/-! ### Smoke test (consumability proof) -/

private def smokeCleanSm : StackMap := ["c"]
private def smokeCleanBr : List ANFBinding :=
  [ANFBinding.mk "v1" (.loadConst (.int 9)) none,
   ANFBinding.mk "v2" (.loadConst (.int 9)) none]
private def smokeCleanLU : List (String × Nat) := [("c", 0)]

/-- The smoke fixture's `if` consumes its only parent slot (the cond), so the
parent's post-`if` model is empty and issue #149's layout reconcile has nothing
to sort. -/
private theorem smokeCleanParentReconciled_nil :
    ifValParentReconciled [] [] 8 0 smokeCleanLU [] [] smokeCleanSm "c" smokeCleanBr = [] := by
  have hb : ifValSmBranch smokeCleanSm "c" 0 smokeCleanLU [] = [] := by
    unfold ifValSmBranch Stack.Lower.loadRefLive smokeCleanSm smokeCleanLU
    decide
  unfold ifValParentReconciled
  rw [hb]
  rfl

/-- Consumability smoke test: `lowerValueP_ifVal_clean_shape` applies to a
concrete two-binding-branch `.ifVal`, with `ifValCleanShape` discharged
structurally (no `native_decide`), yielding the clean cond-load ++ ifOp form. -/
example :
    (Stack.Lower.lowerValueP [] [] 8 0 smokeCleanLU [] [] [] smokeCleanSm "ifres"
        (.ifVal "c" smokeCleanBr smokeCleanBr)).1
      = (Stack.Lower.loadRefLive smokeCleanSm "c" 0 smokeCleanLU []).1
          ++ [StackOp.ifOp
                (ifValThnRes [] [] 8 0 smokeCleanLU [] [] smokeCleanSm "c" smokeCleanBr).1
                (some (ifValElsRes [] [] 8 0 smokeCleanLU [] [] smokeCleanSm "c" smokeCleanBr).1)] := by
  apply lowerValueP_ifVal_clean_shape
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · decide
  · show ifValDrops (ifValSmBranch smokeCleanSm "c" 0 smokeCleanLU []) _ _ = []
    have hb : ifValSmBranch smokeCleanSm "c" 0 smokeCleanLU [] = [] := by
      unfold ifValSmBranch Stack.Lower.loadRefLive smokeCleanSm smokeCleanLU
      decide
    rw [hb]; rfl
  · show ifValDrops (ifValSmBranch smokeCleanSm "c" 0 smokeCleanLU []) _ _ = []
    have hb : ifValSmBranch smokeCleanSm "c" 0 smokeCleanLU [] = [] := by
      unfold ifValSmBranch Stack.Lower.loadRefLive smokeCleanSm smokeCleanLU
      decide
    rw [hb]; rfl
  · rfl
  · show (ifValElsRes [] [] 8 0 smokeCleanLU [] [] smokeCleanSm "c" smokeCleanBr).1 ≠ []
    unfold ifValElsRes smokeCleanBr
    unfold Stack.Lower.lowerBindingsP
    unfold Stack.Lower.lowerValueP
    simp only [Stack.Lower.emitConst]
    exact (by decide)


/-! ## Wave 18 — consume-mode whole-body operational-chain composer

Wave 15's `RunChainRel` composes per-binding operational witnesses over
the **simple** lowerer (`lowerBindings`) in **copy mode**: each binding
pushes its result and the stack map grows monotonically via `push`.
Wave 17 proved that copy-mode whole-body composition is vacuous at the
method level — real method lowering (`lowerMethodUserRawOps` →
`lowerBindingsP` with `outerProtected = []`) runs in **consume mode**:
each operand at its last use is consumed (the `loadRefLive` consume flag
= `isLastUse`).  No real method body satisfies the copy-mode predicate.

This wave builds the consume-mode peer.  Structural differences from
wave 15:

* It runs `lowerBindingsP` (the program-aware lowerer method lowering
  actually uses) — NOT `lowerBindings`.  No copy bridge is needed; the
  composer works directly on the consume-mode lowering output.
* The stack map evolves as the lowerer's **actual** `(lowerValueP …).2.1`
  projection (shrink-then-grow: `removeAtDepth`/`popN` at the consumed
  operands' depths, then `push` of the result), not push-only.  The
  composer threads this projection opaquely — the same
  "narrow-structural-predicate" technique already used by
  `structuralConsumeBody` — so no closed-form sm-update is required.
* It threads `currentIndex + 1` and the lowerer's `(lowerValueP …).2.2`
  (`localBindings'`) through the recursion, matching `lowerBindingsP`'s
  cons arm.

The per-binding consume-mode operational witnesses already exist
(waves 10–14): `stageC_simpleStep_binOp_d1d0_consume_core`,
`…_d0d1_…`, `…_dge2_d0_…`, `…_d0_dge2_…` for binOp depth pairs, plus
the literal-const and depth-0 unary paths (the latter discharged from
`run_OP_NEGATE_int`).  The composer's `cons` arm carries the
**operational** fact only — `runOps (lowerValueP …).1 stkSt = .ok
stkSt_b'` — because the consume-mode tsm/stack shapes do not match
`simpleStepRel` (the singletons document this explicitly).  The
predicate side is left to the wave-19 capstone.

The smoke test at the end of this section is the GO/NO-GO deliverable:
it instantiates the composer on a CONCRETE 3-binding consume-mode arith
body lowered with `outerProtected = []` (the real method-lowering
setting) — the thing wave 17 could not do in copy mode. -/

/-- Operational chained relation over a binding list against the
**program-aware** lowerer (`lowerBindingsP`) in **consume mode**.

The fixed lowering context `(progMethods, props, budget, lastUses,
outerProtected, constInts)` is shared by every step.  The relation is
indexed by the evolving `(body, sm, currentIndex, localBindings, stkSt)`
state and the final `(sm', stkSt')`.

* `nil` — empty body: stack map and runtime stack unchanged.
* `cons` — for the head binding `b = .mk name v _`, running the
  consume-mode-lowered ops of `b` from `stkSt` produces `stkSt_b'`; the
  lowerer advances the stack map to `(lowerValueP … sm name v).2.1` and
  the local-bindings set to `(lowerValueP … sm name v).2.2`; the tail
  chains from the advanced state at `currentIndex + 1`. -/
inductive RunChainRelP
    (progMethods : List ANFMethod) (props : List ANFProperty) (budget : Nat)
    (lastUses : List (String × Nat)) (outerProtected : List String)
    (constInts : List (String × Int)) :
    List ANFBinding → StackMap → Nat → List String → StackState →
    StackMap → StackState → Prop where
  | nil {sm currentIndex localBindings stkSt} :
      RunChainRelP progMethods props budget lastUses outerProtected constInts
        [] sm currentIndex localBindings stkSt sm stkSt
  | cons {name v src rest sm currentIndex localBindings stkSt stkSt_b' sm'' stkSt''} :
      runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                outerProtected localBindings constInts sm name v).1 stkSt = .ok stkSt_b' →
      RunChainRelP progMethods props budget lastUses outerProtected constInts
        rest
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.1
        (currentIndex + 1)
        (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
            outerProtected localBindings constInts sm name v).2.2
        stkSt_b' sm'' stkSt'' →
      RunChainRelP progMethods props budget lastUses outerProtected constInts
        (.mk name v src :: rest) sm currentIndex localBindings stkSt sm'' stkSt''

/-- **Whole-body consume-mode operational composition.**  From a
`RunChainRelP` witness over `body` (every binding's consume-mode-lowered
ops run successfully and the stack map / local bindings advance via the
lowerer's own projections), running the program-aware-lowered body over
`lowerBindingsP` succeeds and lands on the chain's final runtime stack.

This is the consume-mode analogue of
`runOps_lowerBindings_RunChainRel`: it composes the per-binding `runOps`
witnesses into one whole-body run by induction over the binding list,
using the `lowerBindingsP` cons unfold (`ops ++ ops'`) + `runOps_append`
for the inductive step and the empty-op-list identity for the base. -/
theorem runOps_lowerBindingsP_RunChainRelP
    {progMethods : List ANFMethod} {props : List ANFProperty} {budget : Nat}
    {lastUses : List (String × Nat)} {outerProtected : List String}
    {constInts : List (String × Int)}
    {body : List ANFBinding} {sm sm' : StackMap} {currentIndex : Nat}
    {localBindings : List String} {stkSt stkSt' : StackState}
    (h : RunChainRelP progMethods props budget lastUses outerProtected constInts
          body sm currentIndex localBindings stkSt sm' stkSt') :
    runOps (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
              outerProtected localBindings constInts sm body).1 stkSt = .ok stkSt' := by
  induction h with
  | @nil sm0 currentIndex0 localBindings0 stkSt0 =>
      have hNilOps :
          (Stack.Lower.lowerBindingsP progMethods props budget currentIndex0 lastUses
              outerProtected localBindings0 constInts sm0 ([] : List ANFBinding)).1
            = ([] : List StackOp) := by
        simp [Stack.Lower.lowerBindingsP]
      rw [hNilOps]
      exact Stack.Sim.run_empty _
  | @cons name v src rest sm currentIndex localBindings stkSt stkSt_b' sm'' stkSt''
        hHeadRun _hRest ih =>
      have hUnfold :
          (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
              outerProtected localBindings constInts sm (.mk name v src :: rest)).1
            = (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                  outerProtected localBindings constInts sm name v).1
              ++ (Stack.Lower.lowerBindingsP progMethods props budget (currentIndex + 1) lastUses
                    outerProtected
                    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                        outerProtected localBindings constInts sm name v).2.2
                    constInts
                    (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                        outerProtected localBindings constInts sm name v).2.1
                    rest).1 := by
        simp [Stack.Lower.lowerBindingsP]
      rw [hUnfold, Stack.Sim.runOps_append, hHeadRun]
      exact ih

/-- **Whole-body consume-mode operational composition — `isSome` form.**
The runtime-success corollary of `runOps_lowerBindingsP_RunChainRelP`: a
`RunChainRelP` witness over `body` makes the consume-mode-lowered whole
body run to a defined result.

This is the consume-mode peer of
`runOps_lowerBindings_RunChainRel_isSome` and the
non-conclusion-restating replacement for the wave-9
`runOps_lowerBindingsP_structuralArithBody_isSome` (which carried a
forbidden universal `hRunOk` "succeeds on EVERY stack" hypothesis):
here the per-binding `runOps` success is supplied by genuine consume-mode
witnesses threaded through the concrete evolving stack, so the conclusion
is DERIVED, not restated. -/
theorem runOps_lowerBindingsP_RunChainRelP_isSome
    {progMethods : List ANFMethod} {props : List ANFProperty} {budget : Nat}
    {lastUses : List (String × Nat)} {outerProtected : List String}
    {constInts : List (String × Int)}
    {body : List ANFBinding} {sm sm' : StackMap} {currentIndex : Nat}
    {localBindings : List String} {stkSt stkSt' : StackState}
    (h : RunChainRelP progMethods props budget lastUses outerProtected constInts
          body sm currentIndex localBindings stkSt sm' stkSt') :
    (runOps (Stack.Lower.lowerBindingsP progMethods props budget currentIndex lastUses
              outerProtected localBindings constInts sm body).1 stkSt).toOption.isSome := by
  rw [runOps_lowerBindingsP_RunChainRelP h]
  simp [Except.toOption]

/-- Single-step `RunChainRelP` builder from a per-binding consume-mode
operational witness.  Caps the chain with a `nil` tail. -/
theorem RunChainRelP.singleton
    {progMethods : List ANFMethod} {props : List ANFProperty} {budget : Nat}
    {lastUses : List (String × Nat)} {outerProtected : List String}
    {constInts : List (String × Int)}
    (name : String) (v : ANFValue) (src : Option SourceLoc)
    (sm : StackMap) (currentIndex : Nat) (localBindings : List String)
    (stkSt stkSt' : StackState)
    (hRun : runOps (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
                      outerProtected localBindings constInts sm name v).1 stkSt = .ok stkSt') :
    RunChainRelP progMethods props budget lastUses outerProtected constInts
      [.mk name v src] sm currentIndex localBindings stkSt
      (Stack.Lower.lowerValueP progMethods props budget currentIndex lastUses
          outerProtected localBindings constInts sm name v).2.1 stkSt' :=
  RunChainRelP.cons hRun RunChainRelP.nil

/-! ### Wave 18 — consume-mode method-shaped smoke test (GO/NO-GO)

`runOps_lowerBindingsP_RunChainRelP_isSome` is worthless unless a
CONCRETE method-shaped (consume-mode, `outerProtected = []`) ≥3-binding
arith body can be threaded through it from the genuine per-binding
consume witnesses — the exact thing wave 17 could NOT do in copy mode.

The body (over an initial stack `[p0, p1, p2]` with the three params at
depths 0/1/2, each used exactly once → consumed on its last use):

  let t0 = p0 + p1                -- binOp "+", consume (l@0, r@1): `[.swap, OP_ADD]`
  let t1 = t0 - p2                -- binOp "-", consume (l@0, r@1): `[.swap, OP_SUB]`
  let t2 = -t1                    -- unaryOp "-", consume @0:        `[OP_NEGATE]`

Lowered with `outerProtected = []`.  `lastUses` marks each operand's
final-read index so `loadRefLive` consumes (SWAP / no-op) rather than
copies.  Each per-binding `runOps` fact is discharged from the matching
`stageC_simpleStep_binOp_d0d1_consume_core` witness (the two binOps) or
`run_OP_NEGATE_int` (the unary step), then composed via
`RunChainRelP.cons`.

The whole point: this proves consume-mode chaining CLOSES on a real
method-shaped body.  The depth-shift bookkeeping (each binding's
operands sit at SHIFTED depths after the previous consume) is discharged
by rewriting each step's `(lowerValueP …).2.1` projection to the
concrete post-step stack map, so the next binding's witness sees the
right depths. -/

/-- Concrete consume-mode arith body for the smoke test:
`[t0 = p0 + p1; t1 = t0 - p2; t2 = -t1]`. -/
private def wave18SmokeBody : List ANFBinding :=
  [ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none,
   ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
   ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]

/-- Last-use map for `wave18SmokeBody`: `p0`/`p1` last read at index 0
(the `p0 + p1` step), `p2`/`t0` at index 1 (the `t0 - p2` step), `t1` at
index 2 (the `-t1` step). -/
private def wave18SmokeLU : List (String × Nat) :=
  [("p0", 0), ("p1", 0), ("p2", 1), ("t0", 1), ("t1", 2)]

/-- Smoke test for the wave-18 consume-mode composer.

A concrete 3-binding consume-mode arith body, lowered with
`outerProtected = []` and a `lastUses` map that forces consumption on
every operand's final read, runs to a defined result.  Each per-binding
`runOps` fact is supplied by genuine consume-mode witnesses
(`stageC_simpleStep_binOp_d0d1_consume_core` + `run_OP_NEGATE_int`); the
composer chains them and `runOps_lowerBindingsP_RunChainRelP_isSome`
discharges whole-body runtime success.

`agreesTagged` + the param/binding lookups at each step are taken as
hypotheses — they are genuine facts about a real consume body, not the
forbidden conclusion-restating `hRunOk` — and the body-level runtime
success is DERIVED from them via the composer.

The initial stack-map is `["p0", "p1", "p2"]` and the runtime stack
carries the matching `agreesTagged` values `a :: b :: c :: rest`.  This
is the method-shaped instantiation wave 17 could not produce in copy
mode. -/
theorem wave18_consume_chain_smoke
    (anfSt : State) (stkSt : StackState) (a b c : Int) (rest : List Value)
    (tsm_rest : TaggedStackMap)
    (hStk : stkSt.stack = .vBigint a :: .vBigint b :: .vBigint c :: rest)
    -- Step 0 inputs: agreesTagged on the initial param stack-map.
    (hAgrees0 : agreesTagged
        (("p0", .param) :: ("p1", .param) :: ("p2", .param) :: tsm_rest) anfSt stkSt)
    (hLookupP0 : lookupAnfByKind anfSt ("p0", .param) = some (.vBigint a))
    (hLookupP1 : lookupAnfByKind anfSt ("p1", .param) = some (.vBigint b))
    -- Step 1 inputs: agreesTagged after binding 0 (t0 on top, p2 below).
    (anfSt1 : State)
    (hAgrees1 : agreesTagged
        (("t0", .binding) :: ("p2", .param) :: tsm_rest) anfSt1
        ({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest}))
    (hLookupT0 : lookupAnfByKind anfSt1 ("t0", .binding) = some (.vBigint (a + b)))
    (hLookupP2 : lookupAnfByKind anfSt1 ("p2", .param) = some (.vBigint c)) :
    (runOps (Stack.Lower.lowerBindingsP ([] : List ANFMethod) ([] : List ANFProperty) 64 0
              wave18SmokeLU [] [] ([] : List (String × Int)) ["p0", "p1", "p2"]
              wave18SmokeBody).1 stkSt).toOption.isSome := by
  -- ===== Binding 0: t0 = p0 + p1, d0d1 consume → [.swap, OP_ADD] =====
  have hOps0 :
      (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 0
          wave18SmokeLU [] [] ([] : List (String × Int)) ["p0", "p1", "p2"] "t0"
          (.binOp "+" "p0" "p1" none)).1 = [.swap, .opcode "OP_ADD"] := by
    unfold Stack.Lower.lowerValueP; simp only []
    unfold Stack.Lower.loadRefOperand Stack.Lower.operandConsume
      Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
      wave18SmokeLU Stack.Lower.isLastUse Stack.Lower.listContains Stack.Lower.binopOpcode
    rfl
  have hSm0 :
      (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 0
          wave18SmokeLU [] [] ([] : List (String × Int)) ["p0", "p1", "p2"] "t0"
          (.binOp "+" "p0" "p1" none)).2.1 = (["t0", "p2"] : Stack.Lower.StackMap) := by
    unfold Stack.Lower.lowerValueP; simp only []
    unfold Stack.Lower.loadRefOperand Stack.Lower.operandConsume
      Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
      Stack.Lower.StackMap.popN Stack.Lower.StackMap.push wave18SmokeLU
      Stack.Lower.isLastUse Stack.Lower.listContains
    rfl
  have hLB0 :
      (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 0
          wave18SmokeLU [] [] ([] : List (String × Int)) ["p0", "p1", "p2"] "t0"
          (.binOp "+" "p0" "p1" none)).2.2 = [] := by
    unfold Stack.Lower.lowerValueP; simp only []
  -- Run binding 0 via the d0d1 consume singleton, then normalise the
  -- post-state (the singleton's tail.tail-then-push shape equals the
  -- explicit record update by hStk).
  have hRun0Raw :
      runOps [.swap, .opcode "OP_ADD"] stkSt
        = .ok ({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint (a + b))) := by
    refine stageC_simpleStep_binOp_d0d1_consume_core
      "p0" "p1" .param .param (("p2", .param) :: tsm_rest) anfSt stkSt a b
      "OP_ADD" (.vBigint (a + b)) [.swap, .opcode "OP_ADD"]
      hAgrees0 hLookupP0 hLookupP1 rfl ?_
    intro restStk hStkEq
    exact Stack.Sim.runOpcode_ADD_intInt
      ({stkSt with stack := .vBigint b :: .vBigint a :: restStk}) a b restStk rfl
  have hRun0 :
      runOps (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 0
          wave18SmokeLU [] [] ([] : List (String × Int)) ["p0", "p1", "p2"] "t0"
          (.binOp "+" "p0" "p1" none)).1 stkSt
        = .ok ({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest}) := by
    rw [hOps0, hRun0Raw]
    have hEq :
        ({stkSt with stack := stkSt.stack.tail.tail}.push (.vBigint (a + b)))
          = ({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest} : StackState) := by
      rw [hStk]; rfl
    rw [hEq]
  -- ===== Binding 1: t1 = t0 - p2, d0d1 consume → [.swap, OP_SUB] =====
  have hOps1 :
      (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 1
          wave18SmokeLU [] [] ([] : List (String × Int)) ["t0", "p2"] "t1"
          (.binOp "-" "t0" "p2" none)).1 = [.swap, .opcode "OP_SUB"] := by
    unfold Stack.Lower.lowerValueP; simp only []
    unfold Stack.Lower.loadRefOperand Stack.Lower.operandConsume
      Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
      wave18SmokeLU Stack.Lower.isLastUse Stack.Lower.listContains Stack.Lower.binopOpcode
    rfl
  have hSm1 :
      (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 1
          wave18SmokeLU [] [] ([] : List (String × Int)) ["t0", "p2"] "t1"
          (.binOp "-" "t0" "p2" none)).2.1 = (["t1"] : Stack.Lower.StackMap) := by
    unfold Stack.Lower.lowerValueP; simp only []
    unfold Stack.Lower.loadRefOperand Stack.Lower.operandConsume
      Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
      Stack.Lower.StackMap.popN Stack.Lower.StackMap.push wave18SmokeLU
      Stack.Lower.isLastUse Stack.Lower.listContains
    rfl
  have hLB1 :
      (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 1
          wave18SmokeLU [] [] ([] : List (String × Int)) ["t0", "p2"] "t1"
          (.binOp "-" "t0" "p2" none)).2.2 = [] := by
    unfold Stack.Lower.lowerValueP; simp only []
  have hStk1 :
      ({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest} : StackState).stack
        = .vBigint (a + b) :: .vBigint c :: rest := rfl
  have hRun1Raw :
      runOps [.swap, .opcode "OP_SUB"]
          ({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest})
        = .ok ({({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest}) with
                stack :=
                  ({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest}).stack.tail.tail}.push
                  (.vBigint ((a + b) - c))) := by
    refine stageC_simpleStep_binOp_d0d1_consume_core
      "t0" "p2" .binding .param tsm_rest anfSt1
      ({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest}) (a + b) c
      "OP_SUB" (.vBigint ((a + b) - c)) [.swap, .opcode "OP_SUB"]
      hAgrees1 hLookupT0 hLookupP2 rfl ?_
    intro restStk hStkEq
    exact Stack.Sim.runOpcode_SUB_intInt
      ({({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest}) with
        stack := .vBigint c :: .vBigint (a + b) :: restStk}) (a + b) c restStk rfl
  have hRun1 :
      runOps (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 1
          wave18SmokeLU [] [] ([] : List (String × Int)) ["t0", "p2"] "t1"
          (.binOp "-" "t0" "p2" none)).1
          ({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest})
        = .ok ({stkSt with stack := .vBigint ((a + b) - c) :: rest}) := by
    rw [hOps1, hRun1Raw]; rfl
  -- ===== Binding 2: t2 = -t1, depth-0 unary consume → [OP_NEGATE] =====
  have hOps2 :
      (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 2
          wave18SmokeLU [] [] ([] : List (String × Int)) ["t1"] "t2"
          (.unaryOp "-" "t1" none)).1 = [.opcode "OP_NEGATE"] := by
    unfold Stack.Lower.lowerValueP; simp only []
    unfold Stack.Lower.loadRefLive Stack.Lower.bringToTop Stack.Lower.StackMap.depth?
      wave18SmokeLU Stack.Lower.isLastUse Stack.Lower.listContains Stack.Lower.unaryOpcode
    rfl
  have hStk2 :
      ({stkSt with stack := .vBigint ((a + b) - c) :: rest} : StackState).stack
        = .vBigint ((a + b) - c) :: rest := rfl
  have hRun2Raw :
      runOps [.opcode "OP_NEGATE"]
          ({stkSt with stack := .vBigint ((a + b) - c) :: rest})
        = .ok (({({stkSt with stack := .vBigint ((a + b) - c) :: rest}) with
                  stack := rest}).push (.vBigint (-((a + b) - c)))) :=
    Stack.Sim.run_OP_NEGATE_int
      ({stkSt with stack := .vBigint ((a + b) - c) :: rest}) ((a + b) - c) rest hStk2
  have hRun2 :
      runOps (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 2
          wave18SmokeLU [] [] ([] : List (String × Int)) ["t1"] "t2"
          (.unaryOp "-" "t1" none)).1
          ({stkSt with stack := .vBigint ((a + b) - c) :: rest})
        = .ok ({stkSt with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    rw [hOps2, hRun2Raw]; rfl
  -- ===== Compose via RunChainRelP, threading the .2.1/.2.2 projections. =====
  -- Build the chain bottom-up.  The tail relations are stated at the
  -- lowerer's own projections; we rewrite each via hSm*/hLB* so the next
  -- binding's witness applies at the concrete shifted stack map.
  have chain1 :
      RunChainRelP ([] : List ANFMethod) ([] : List ANFProperty) 64 wave18SmokeLU [] []
        [ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
         ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none]
        ["t0", "p2"] 1 []
        ({stkSt with stack := .vBigint (a + b) :: .vBigint c :: rest})
        (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 2
            wave18SmokeLU [] [] ([] : List (String × Int)) ["t1"] "t2"
            (.unaryOp "-" "t1" none)).2.1
        ({stkSt with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    refine RunChainRelP.cons hRun1 ?_
    rw [hSm1, hLB1]
    exact RunChainRelP.cons hRun2 RunChainRelP.nil
  have chain0 :
      RunChainRelP ([] : List ANFMethod) ([] : List ANFProperty) 64 wave18SmokeLU [] []
        wave18SmokeBody
        ["p0", "p1", "p2"] 0 [] stkSt
        (Stack.Lower.lowerValueP ([] : List ANFMethod) ([] : List ANFProperty) 64 2
            wave18SmokeLU [] [] ([] : List (String × Int)) ["t1"] "t2"
            (.unaryOp "-" "t1" none)).2.1
        ({stkSt with stack := .vBigint (-((a + b) - c)) :: rest}) := by
    show RunChainRelP _ _ _ _ _ _
      (ANFBinding.mk "t0" (.binOp "+" "p0" "p1" none) none ::
        [ANFBinding.mk "t1" (.binOp "-" "t0" "p2" none) none,
         ANFBinding.mk "t2" (.unaryOp "-" "t1" none) none])
      _ _ _ _ _ _
    refine RunChainRelP.cons hRun0 ?_
    rw [hSm0, hLB0]
    exact chain1
  exact runOps_lowerBindingsP_RunChainRelP_isSome chain0

end Agrees
end RunarVerification.Stack
