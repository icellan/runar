/-
  RunarVerification/Stack/CompSim/CompileHexSafeWrappers.lean

  Wave 37: Unified Full-Wrapper `Pipeline.compileHexSafe` Capstone
  (Eliminating `hNoGates` and `hNoHoist` Side Restrictions!)

  Prior capstones in `CompileHexSafeCapstone.lean` required `hNoGates` (no boolean/width
  parameter gates) and `hNoHoist` (no hoisted `OP_CODESEPARATOR` stripping).
  This module lifts BOTH restrictions for single-method contracts:

  1. **`runOps_stripCodeSeparators_eq`**: proves `Lower.stripCodeSeparators` (used by
     `Lower.applyHoistedCodeSeparator`) is an EXACT operational identity on `runOps`
     across arbitrary nested `.ifOp` blocks and arbitrary `StackState`.
  2. **`runOps_paramGatesForMethod_eq_ok` & `runOps_paramGatesForMethod_rejects_violation`**:
     proves that `Pipeline.paramGatesForMethod p m` (W3 boolean domain gates + #180/#213
     fixed-width byte gates in declaration order):
     * executes as the exact `StackState` identity on every valid witness (`ParamsSatisfyGates`),
     * aborts immediately with `.error .assertFailed` on any non-canonical boolean or
       wrong-width witness.
  3. **`compileHexSafe_fullWrapper_cf_acceptAgreesClean`** (NO `hNoGates`, NO `hNoHoist`!):
     proves BIP-62 `MINIMALDATA` + exact BIP-62 `CLEANSTACK` observational agreement
     for `Pipeline.compileHexSafe p = .ok hex` directly across active parameter gates,
     hoisted `OP_CODESEPARATOR`, peephole optimization, and R-010 prologue!
  4. **`compileHexSafe_fullWrapper_cf_rejects_bad_gate`** (NO `hNoGates`, NO `hNoHoist`!):
     proves any witness violating a boolean or width parameter gate is cleanly rejected
     (`scriptAcceptsClean = false`) by the exact `Pipeline.compileHexSafe` output bytes.

  All headline theorems are `#audit_axioms`-gated (`native_decide in TCB: false`).
-/

import RunarVerification.Stack.CompSim.CompileHexSafeCapstone
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack
namespace CompSim
namespace CompileHexSafeWrappers

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState stepNonIf runOps scriptAccepts acceptAgrees)
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Pipeline

/-! ## 1. Exact Operational Identity of `Lower.stripCodeSeparators` -/

private theorem stepNonIf_codesep (s : StackState) :
    stepNonIf (.opcode "OP_CODESEPARATOR") s = .ok s := rfl

private theorem list_sizeOf_lt_ifOp_none (thn rest : List StackOp) :
    sizeOf thn < sizeOf (StackOp.ifOp thn none :: rest) := by
  simp only [List.cons.sizeOf_spec, StackOp.ifOp.sizeOf_spec, Option.none.sizeOf_spec]
  omega

private theorem list_sizeOf_lt_ifOp_some_thn (thn els rest : List StackOp) :
    sizeOf thn < sizeOf (StackOp.ifOp thn (some els) :: rest) := by
  simp only [List.cons.sizeOf_spec, StackOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec]
  omega

private theorem list_sizeOf_lt_ifOp_some_els (thn els rest : List StackOp) :
    sizeOf els < sizeOf (StackOp.ifOp thn (some els) :: rest) := by
  simp only [List.cons.sizeOf_spec, StackOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec]
  omega

private theorem list_sizeOf_lt_cons (op : StackOp) (rest : List StackOp) :
    sizeOf rest < sizeOf (op :: rest) := by
  simp only [List.cons.sizeOf_spec]
  omega

/-- **Hoisted `OP_CODESEPARATOR` Stripping Exact Operational Identity:**
For EVERY op list `ops` (including arbitrary nested `.ifOp` blocks) and EVERY `StackState` `s`,
`Lower.stripCodeSeparators ops` produces the **EXACT SAME** `EvalResult StackState` as `ops`! -/
theorem runOps_stripCodeSeparators_eq (ops : List StackOp) (s : StackState) :
    runOps (Lower.stripCodeSeparators ops) s = runOps ops s := by
  cases ops with
  | nil => unfold Lower.stripCodeSeparators; rfl
  | cons op rest =>
      cases op with
      | opcode name =>
          by_cases hCS : name = "OP_CODESEPARATOR"
          · subst hCS
            unfold Lower.stripCodeSeparators
            rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_CODESEPARATOR") rest s
                  (fun _ _ h => StackOp.noConfusion h), stepNonIf_codesep]
            exact runOps_stripCodeSeparators_eq rest s
          · have hStrip : Lower.stripCodeSeparators (.opcode name :: rest) =
                .opcode name :: Lower.stripCodeSeparators rest := by
              rw [Lower.stripCodeSeparators.eq_def]
              split
              · rename_i hEq; cases hEq
              · rename_i hEq; injection hEq with hOp _; injection hOp with hNm; exact absurd hNm hCS
              · rename_i hEq; cases hEq
              · rename_i hEq; cases hEq
              · rename_i hEq; cases hEq; rfl
            rw [hStrip]
            rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode name) _ s (fun _ _ h => StackOp.noConfusion h),
                Stack.Eval.runOps_cons_nonIf_eq (.opcode name) _ s (fun _ _ h => StackOp.noConfusion h)]
            cases stepNonIf (.opcode name) s with
            | error e => rfl
            | ok s' => exact runOps_stripCodeSeparators_eq rest s'
      | ifOp thn elsOpt =>
          cases elsOpt with
          | none =>
              have hStrip : Lower.stripCodeSeparators (.ifOp thn none :: rest) =
                  .ifOp (Lower.stripCodeSeparators thn) none :: Lower.stripCodeSeparators rest := by
                simp [Lower.stripCodeSeparators]
              rw [hStrip, Stack.Eval.runOps.eq_2, Stack.Eval.runOps.eq_2]
              cases s.pop? with
              | none => rfl
              | some p =>
                  rcases p with ⟨v, s'⟩
                  dsimp only
                  cases Stack.Eval.asBool? v with
                  | none => rfl
                  | some cond =>
                      cases cond with
                      | false => exact runOps_stripCodeSeparators_eq rest s'
                      | true =>
                          rw [runOps_stripCodeSeparators_eq thn s']
                          cases runOps thn s' with
                          | error e => rfl
                          | ok s'' => exact runOps_stripCodeSeparators_eq rest s''
          | some els =>
              have hStrip : Lower.stripCodeSeparators (.ifOp thn (some els) :: rest) =
                  .ifOp (Lower.stripCodeSeparators thn) (some (Lower.stripCodeSeparators els)) ::
                    Lower.stripCodeSeparators rest := by
                simp [Lower.stripCodeSeparators]
              rw [hStrip, Stack.Eval.runOps.eq_2, Stack.Eval.runOps.eq_2]
              cases s.pop? with
              | none => rfl
              | some p =>
                  rcases p with ⟨v, s'⟩
                  dsimp only
                  cases Stack.Eval.asBool? v with
                  | none => rfl
                  | some cond =>
                      cases cond with
                      | false =>
                          rw [runOps_stripCodeSeparators_eq els s']
                          cases runOps els s' with
                          | error e => rfl
                          | ok s'' => exact runOps_stripCodeSeparators_eq rest s''
                      | true =>
                          rw [runOps_stripCodeSeparators_eq thn s']
                          cases runOps thn s' with
                          | error e => rfl
                          | ok s'' => exact runOps_stripCodeSeparators_eq rest s''
      | push _ | dup | swap | nip | over | rot | tuck | drop | roll _ | pick _ | pickStruct _ | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          simp only [Lower.stripCodeSeparators]
          rw [Stack.Eval.runOps_cons_nonIf_eq _ _ s (fun _ _ h => StackOp.noConfusion h),
              Stack.Eval.runOps_cons_nonIf_eq _ _ s (fun _ _ h => StackOp.noConfusion h)]
          cases stepNonIf _ s with
          | error e => rfl
          | ok s' => exact runOps_stripCodeSeparators_eq rest s'
termination_by sizeOf ops
decreasing_by
  all_goals first
    | exact list_sizeOf_lt_cons _ rest
    | exact list_sizeOf_lt_ifOp_none thn rest
    | exact list_sizeOf_lt_ifOp_some_thn thn els rest
    | exact list_sizeOf_lt_ifOp_some_els thn els rest

/-! ## 2. Exact Semantics of `Pipeline.paramGatesForMethod` -/

/-- Single parameter gate satisfaction predicate:
* `bool` params must hold a canonical boolean (`.vBool _`, `.vBigint 0`/`1`, or `.vBytes []`/`[0x01]`).
* Width-gated params (`paramWidthGate? p m param = some w`) must hold `.vBytes bs` with `bs.size = w`.
* Un-gated params are unconstrained. -/
def ParamSatisfiesGate (p : ANFProgram) (m : ANFMethod) (param : ANFParam) (v : Value) : Prop :=
  if param.type == .bool then
    (∃ b, v = .vBool b) ∨ v = .vBigint 0 ∨ v = .vBigint 1 ∨
      (∃ bs, v = .vBytes bs ∧ (bs.toList = [] ∨ bs.toList = [0x01]))
  else
    match Pipeline.paramWidthGate? p m param with
    | some w => ∃ bs, v = .vBytes bs ∧ bs.size = w
    | none   => True

/-- Every parameter `i` of public method `m` sits at stack depth `m.params.length - 1 - i`
and satisfies its W3 boolean or #180/#213 width gate. -/
def ParamsSatisfyGates (p : ANFProgram) (m : ANFMethod) (s : StackState) : Prop :=
  ∀ i (hi : i < m.params.length),
    ∃ v, s.stack[m.params.length - 1 - i]? = some v ∧
      ParamSatisfiesGate p m (m.params[i]'hi) v

private def singleParamGateOps (p : ANFProgram) (m : ANFMethod) (n i : Nat) : List StackOp :=
  match m.params[i]? with
  | some param =>
      if param.type == .bool then
        Pipeline.booleanParamGateOps (n - 1 - i)
      else match Pipeline.paramWidthGate? p m param with
        | some w => Pipeline.widthParamGateOps (n - 1 - i) w
        | none => []
  | none => []

private theorem runOps_singleParamGateOps_ok
    (p : ANFProgram) (m : ANFMethod) (s : StackState) (i : Nat) (hi : i < m.params.length)
    (hSat : ∃ v, s.stack[m.params.length - 1 - i]? = some v ∧
      ParamSatisfiesGate p m (m.params[i]'hi) v) :
    runOps (singleParamGateOps p m m.params.length i) s = .ok s := by
  obtain ⟨v, hAt, hGate⟩ := hSat
  unfold singleParamGateOps
  rw [List.getElem?_eq_getElem hi]
  dsimp only
  unfold ParamSatisfiesGate at hGate
  by_cases hBool : (m.params[i]'hi).type == .bool
  · simp only [hBool, ↓reduceIte] at hGate ⊢
    rcases hGate with ⟨b, rfl⟩ | rfl | rfl | ⟨bs, rfl, hBs⟩
    · exact booleanParamGateOps_sound_vBool _ s b hAt
    · rw [booleanParamGateOps_sound_vBigint _ s 0 hAt]; simp
    · rw [booleanParamGateOps_sound_vBigint _ s 1 hAt]; simp
    · rw [booleanParamGateOps_sound_vBytes _ s bs hAt, if_pos hBs]
  · simp only [hBool, Bool.false_eq_true, ↓reduceIte] at hGate ⊢
    cases hW : Pipeline.paramWidthGate? p m (m.params[i]'hi) with
    | none => exact Stack.Eval.runOps_nil s
    | some w =>
        rw [hW] at hGate
        obtain ⟨bs, rfl, hSz⟩ := hGate
        rw [widthParamGateOps_sound_vBytes _ w s bs hAt, if_pos hSz]

private theorem foldl_singleParamGateOps_eq
    (p : ANFProgram) (m : ANFMethod) (n : Nat) :
    ∀ (idxs : List Nat) (acc : List StackOp),
      idxs.foldl (init := acc) (fun a i =>
        match m.params[i]? with
        | some param =>
            if param.type == .bool then a ++ Pipeline.booleanParamGateOps (n - 1 - i)
            else match Pipeline.paramWidthGate? p m param with
              | some w => a ++ Pipeline.widthParamGateOps (n - 1 - i) w
              | none => a
        | none => a) =
      acc ++ (idxs.map (singleParamGateOps p m n)).flatten := by
  intro idxs
  induction idxs with
  | nil => intro acc; simp
  | cons i rest ih =>
      intro acc
      simp only [List.foldl_cons, List.map_cons, List.flatten_cons]
      rw [ih]
      unfold singleParamGateOps
      cases m.params[i]? with
      | none => simp
      | some param =>
          by_cases hB : (param.type == .bool) = true
          · simp [hB, List.append_assoc]
          · have hBf : (param.type == .bool) = false := Bool.eq_false_iff.mpr hB
            simp only [hBf, Bool.false_eq_true, ↓reduceIte]
            cases Pipeline.paramWidthGate? p m param <;> simp [List.append_assoc]

private theorem runOps_flatten_ok (s : StackState) :
    ∀ (gs : List (List StackOp)),
      (∀ g ∈ gs, runOps g s = .ok s) →
      runOps gs.flatten s = .ok s
  | [], _ => Stack.Eval.runOps_nil s
  | g :: rest, h => by
      simp only [List.flatten_cons]
      rw [Stack.Eval.runOps_append, h g (.head _)]
      exact runOps_flatten_ok s rest (fun g' hg' => h g' (.tail _ hg'))

/-- **`Pipeline.paramGatesForMethod` Exact Identity Theorem:**
Whenever `ParamsSatisfyGates p m s` holds on entry state `s`, executing the full
parameter-gate prefix `Pipeline.paramGatesForMethod p m` succeeds as the **exact
`StackState` identity** (`runOps (paramGatesForMethod p m) s = .ok s`)! -/
theorem runOps_paramGatesForMethod_eq_ok
    (p : ANFProgram) (m : ANFMethod) (s : StackState)
    (hSat : ParamsSatisfyGates p m s) :
    runOps (Pipeline.paramGatesForMethod p m) s = .ok s := by
  by_cases hPub : m.isPublic = true
  · have hEq : Pipeline.paramGatesForMethod p m =
        ((List.range m.params.length).map (singleParamGateOps p m m.params.length)).flatten := by
      unfold Pipeline.paramGatesForMethod
      simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      have hF := foldl_singleParamGateOps_eq p m m.params.length (List.range m.params.length) []
      simpa using hF
    rw [hEq]
    exact runOps_flatten_ok s _ (fun g hg => by
      rw [List.mem_map] at hg
      obtain ⟨i, hiMem, rfl⟩ := hg
      have hi : i < m.params.length := List.mem_range.mp hiMem
      exact runOps_singleParamGateOps_ok p m s i hi (hSat i hi))
  · unfold Pipeline.paramGatesForMethod
    have hPf : m.isPublic = false := Bool.eq_false_iff.mpr hPub
    simp only [hPf, Bool.not_false, ↓reduceIte]
    exact Stack.Eval.runOps_nil s

/-- **Parameter-Gate Violation Rejection Predicate:**
Parameter `k` of public method `m` fails its W3 boolean or #180/#213 width gate
on entry state `s`. -/
def ParamViolatesGate (p : ANFProgram) (m : ANFMethod) (k : Nat) (hk : k < m.params.length)
    (s : StackState) : Prop :=
  let param := m.params[k]'hk
  let d := m.params.length - 1 - k
  if param.type == .bool then
    (∃ n, s.stack[d]? = some (.vBigint n) ∧ n ≠ 0 ∧ n ≠ 1) ∨
    (∃ bs, s.stack[d]? = some (.vBytes bs) ∧ bs.toList ≠ [] ∧ bs.toList ≠ [0x01])
  else
    match Pipeline.paramWidthGate? p m param with
    | some w => ∃ bs, s.stack[d]? = some (.vBytes bs) ∧ bs.size ≠ w
    | none   => False

private theorem runOps_singleParamGateOps_err
    (p : ANFProgram) (m : ANFMethod) (s : StackState) (k : Nat) (hk : k < m.params.length)
    (hViol : ParamViolatesGate p m k hk s) :
    runOps (singleParamGateOps p m m.params.length k) s = .error .assertFailed := by
  unfold singleParamGateOps
  unfold ParamViolatesGate at hViol
  rw [List.getElem?_eq_getElem hk]
  dsimp only at hViol ⊢
  by_cases hBool : (m.params[k]'hk).type == .bool
  · simp only [hBool, ↓reduceIte] at hViol ⊢
    rcases hViol with ⟨n, hAt, hNe0, hNe1⟩ | ⟨bs, hAt, hNe0, hNe1⟩
    · rw [booleanParamGateOps_sound_vBigint _ s n hAt]
      have hNot : ¬(n = 0 ∨ n = 1) := fun h => h.elim hNe0 hNe1
      simp [hNot]
    · exact booleanParamGateOps_rejects_nonCanonical_bytes _ s bs hAt hNe0 hNe1
  · simp only [hBool, Bool.false_eq_true, ↓reduceIte] at hViol ⊢
    cases hW : Pipeline.paramWidthGate? p m (m.params[k]'hk) with
    | none => rw [hW] at hViol; exact hViol.elim
    | some w =>
        rw [hW] at hViol
        obtain ⟨bs, hAt, hNe⟩ := hViol
        rw [widthParamGateOps_sound_vBytes _ w s bs hAt]
        simp [hNe]

/-- **`Pipeline.paramGatesForMethod` Fail-Closed Rejection Theorem:**
If parameter `k` violates its boolean or width gate (while earlier gates `i < k` pass),
executing `paramGatesForMethod p m ++ bodyOps` aborts immediately with `.error .assertFailed`! -/
theorem runOps_paramGatesForMethod_rejects_violation
    (p : ANFProgram) (m : ANFMethod) (bodyOps : List StackOp) (s : StackState)
    (hPub : m.isPublic = true)
    (k : Nat) (hk : k < m.params.length)
    (hPrev : ∀ i (hi : i < k),
      ∃ v, s.stack[m.params.length - 1 - i]? = some v ∧
        ParamSatisfiesGate p m (m.params[i]'(Nat.lt_trans hi hk)) v)
    (hViol : ParamViolatesGate p m k hk s) :
    runOps (Pipeline.paramGatesForMethod p m ++ bodyOps) s = .error .assertFailed := by
  have hF : Pipeline.paramGatesForMethod p m =
      ((List.range m.params.length).map (singleParamGateOps p m m.params.length)).flatten := by
    unfold Pipeline.paramGatesForMethod
    simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hG := foldl_singleParamGateOps_eq p m m.params.length (List.range m.params.length) []
    simpa using hG
  rw [hF]
  have hRangeSplit : List.range m.params.length =
      List.range k ++ k :: (List.range (m.params.length - k - 1)).map (fun j => k + 1 + j) := by
    have hEqLen : m.params.length = k + (1 + (m.params.length - k - 1)) := by omega
    conv => lhs; rw [hEqLen, List.range_add]
    congr 1
    rw [List.range_add]
    simp [List.range_one, Nat.add_assoc]
  rw [hRangeSplit, List.map_append, List.map_cons, List.flatten_append, List.flatten_cons]
  rw [List.append_assoc, Stack.Eval.runOps_append]
  have hPreOk : runOps ((List.range k).map (singleParamGateOps p m m.params.length)).flatten s = .ok s :=
    runOps_flatten_ok s _ (fun g hg => by
      rw [List.mem_map] at hg
      obtain ⟨i, hiMem, rfl⟩ := hg
      have hiK : i < k := List.mem_range.mp hiMem
      exact runOps_singleParamGateOps_ok p m s i (Nat.lt_trans hiK hk) (hPrev i hiK))
  rw [hPreOk]; dsimp only
  rw [List.append_assoc, Stack.Eval.runOps_append]
  rw [runOps_singleParamGateOps_err p m s k hk hViol]

/-! ## 3. Unified Full-Wrapper `Pipeline.compileHexSafe` Capstone (NO `hNoGates`, NO `hNoHoist`!) -/

/-- Exact post-wrapper `StackProgram` produced inside `Pipeline.compileHexSafe`. -/
def compileHexStackOf (p : ANFProgram) : StackProgram :=
  let lowered := Lower.lower p
  let hasGates := p.methods.any fun m => !(Pipeline.paramGatesForMethod p m).isEmpty
  let hasHoist := lowered.methods.any (·.needsCodeSeparator)
  if !hasGates && !hasHoist then
    Pipeline.peepholeProgram lowered
  else
    let gated := Pipeline.applyParamGates p lowered
    Pipeline.peepholeProgram
      { gated with methods := Lower.applyHoistedCodeSeparator gated.methods }

/-- Exact post-gate, post-hoist, pre-peephole ops for single public method `m`. -/
def fullWrapperRawOps (p : ANFProgram) (m : ANFMethod) : List StackOp :=
  let lowered := Lower.lower p
  let baseOps := (Lower.lowerMethod p.methods p.properties m).ops
  let hasGates := p.methods.any fun m' => !(Pipeline.paramGatesForMethod p m').isEmpty
  let hasHoist := lowered.methods.any (·.needsCodeSeparator)
  if !hasGates && !hasHoist then
    baseOps
  else
    let gatedOps := Pipeline.paramGatesForMethod p m ++ baseOps
    if lowered.methods.any (·.needsCodeSeparator) then
      Lower.stripCodeSeparators gatedOps
    else
      gatedOps

private def pushValEqW : PushVal → PushVal → Bool
  | .bigint a, .bigint b => a == b
  | .bool a, .bool b => a == b
  | .bytes a, .bytes b => a.data == b.data
  | _, _ => false

private theorem pushValEqW_sound {a b : PushVal} (h : pushValEqW a b = true) : a = b := by
  cases a <;> cases b <;> simp [pushValEqW] at h
  · exact congrArg PushVal.bigint h
  · exact congrArg PushVal.bool h
  · rename_i ba bb
    cases ba; cases bb
    exact congrArg (PushVal.bytes ∘ ByteArray.mk) h

mutual
private def stackOpEqW (a b : StackOp) : Bool :=
  match a with
  | .push pa => match b with | .push pb => pushValEqW pa pb | _ => false
  | .dup => match b with | .dup => true | _ => false
  | .swap => match b with | .swap => true | _ => false
  | .nip => match b with | .nip => true | _ => false
  | .over => match b with | .over => true | _ => false
  | .rot => match b with | .rot => true | _ => false
  | .tuck => match b with | .tuck => true | _ => false
  | .drop => match b with | .drop => true | _ => false
  | .roll da => match b with | .roll db => da == db | _ => false
  | .pick da => match b with | .pick db => da == db | _ => false
  | .pickStruct da => match b with | .pickStruct db => da == db | _ => false
  | .opcode na => match b with | .opcode nb => na == nb | _ => false
  | .ifOp t1 e1 =>
      match b with
      | .ifOp t2 e2 =>
          stackOpsEqW t1 t2 &&
          match e1, e2 with
          | none, none => true
          | some x, some y => stackOpsEqW x y
          | _, _ => false
      | _ => false
  | .placeholder i1 n1 => match b with | .placeholder i2 n2 => i1 == i2 && n1 == n2 | _ => false
  | .pushCodesepIndex => match b with | .pushCodesepIndex => true | _ => false
  | .rawBytes ba => match b with | .rawBytes bb => ba.data == bb.data | _ => false

private def stackOpsEqW : List StackOp → List StackOp → Bool
  | [], [] => true
  | a :: as, b :: bs => stackOpEqW a b && stackOpsEqW as bs
  | _, _ => false
end

private theorem stackOpEqW_sound_of_list (a : StackOp)
    (hList : ∀ xs ys, sizeOf xs < sizeOf a → stackOpsEqW xs ys = true → xs = ys)
    (b : StackOp) (h : stackOpEqW a b = true) : a = b := by
  cases a with
  | push pa =>
      cases b <;> unfold stackOpEqW at h <;> try cases h
      exact congrArg StackOp.push (pushValEqW_sound h)
  | dup | swap | nip | over | rot | tuck | drop | pushCodesepIndex =>
      cases b <;> unfold stackOpEqW at h <;> try cases h
      rfl
  | roll d =>
      cases b <;> unfold stackOpEqW at h <;> try cases h
      exact congrArg StackOp.roll (beq_iff_eq.mp h)
  | pick d =>
      cases b <;> unfold stackOpEqW at h <;> try cases h
      exact congrArg StackOp.pick (beq_iff_eq.mp h)
  | pickStruct d =>
      cases b <;> unfold stackOpEqW at h <;> try cases h
      exact congrArg StackOp.pickStruct (beq_iff_eq.mp h)
  | opcode nm =>
      cases b <;> unfold stackOpEqW at h <;> try cases h
      exact congrArg StackOp.opcode (beq_iff_eq.mp h)
  | placeholder i nm =>
      cases b <;> unfold stackOpEqW at h <;> try cases h
      simp only [Bool.and_eq_true, beq_iff_eq] at h; rw [h.1, h.2]
  | rawBytes ba =>
      cases b <;> unfold stackOpEqW at h <;> try cases h
      rename_i bb; cases ba; cases bb; exact congrArg (StackOp.rawBytes ∘ ByteArray.mk) (beq_iff_eq.mp h)
  | ifOp t1 e1 =>
      cases b <;> unfold stackOpEqW at h <;> try cases h
      rename_i t2 e2
      simp only [Bool.and_eq_true] at h
      have hLtT : sizeOf t1 < sizeOf (StackOp.ifOp t1 e1) := by
        simp only [StackOp.ifOp.sizeOf_spec]; omega
      have hT := hList t1 t2 hLtT h.1
      cases e1 with
      | none =>
          cases e2 with
          | none => rw [hT]
          | some _ => cases h.2
      | some els1 =>
          cases e2 with
          | none => cases h.2
          | some els2 =>
              have hLtE : sizeOf els1 < sizeOf (StackOp.ifOp t1 (some els1)) := by
                simp only [StackOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec]; omega
              rw [hT, hList els1 els2 hLtE h.2]

private theorem stackOpsEqW_sound (xs ys : List StackOp) (h : stackOpsEqW xs ys = true) : xs = ys := by
  refine Nat.strongRecOn (motive := fun k => ∀ xs ys, sizeOf xs = k → stackOpsEqW xs ys = true → xs = ys)
    (sizeOf xs) ?_ xs ys rfl h
  intro k ih xs ys hSz hEq
  cases xs with
  | nil => cases ys <;> simp [stackOpsEqW] at hEq; rfl
  | cons a as =>
      cases ys with
      | nil => simp [stackOpsEqW] at hEq
      | cons b bs =>
          simp only [stackOpsEqW, Bool.and_eq_true] at hEq
          have hLtA : sizeOf a < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
          have hLtAs : sizeOf as < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
          have hHead := stackOpEqW_sound_of_list (a := a)
            (fun u v hu hv => ih (sizeOf u) (Nat.lt_trans hu hLtA) u v rfl hv) b hEq.1
          have hTail := ih (sizeOf as) hLtAs as bs rfl hEq.2
          rw [hHead, hTail]

/-- Decidable full-wrapper verifier for single-public-method `Pipeline.compileHexSafe`:
checks the ACTUAL post-wrapper (gates + hoisted `OP_CODESEPARATOR` + peephole) method ops
for peephole soundness, emit/parse round-trip, BIP-62 `CLEANSTACK`, and BIP-62 `MINIMALDATA`! -/
def checkCompileHexFullWrapperCF (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        if m.name == "constructor" then false
        else if !distinctNames (m.params.map (·.name)) then false
        else if !checkExtMethod p.methods p.properties m then false
        else
          match initialParamTypes? m.params with
          | none => false
          | some Γ0 =>
              let stack := compileHexStackOf p
              match stack.methods with
              | [sm] =>
                  let rawOps := fullWrapperRawOps p m
                  let finalOps := Pipeline.peepholeMethodOps rawOps
                  let foldedOps := foldPushRollPick finalOps
                  let peepOK :=
                    stackOpsEqW finalOps rawOps ||
                    peepholeIfTypesOK rawOps (Γ0.map Prod.snd).reverse
                  (sm.name != "constructor") &&
                  stackOpsEqW sm.ops finalOps &&
                  peepOK &&
                  compEmittableOpsExt foldedOps &&
                  (checkCanonOps foldedOps (List.replicate m.params.length .exact) []).isSome &&
                  checkCleanStackOps foldedOps m.params.length &&
                  programMinimalSafe stack
              | _ => false
    | _ => false

private theorem compileHexSafe_extract_bytes
    (p : ANFProgram) (hex : String)
    (hHex : Pipeline.compileHexSafe p = .ok hex)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))).toList = false) :
    hexToBytes hex = some
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))) := by
  unfold Pipeline.compileHexSafe at hHex
  dsimp only [Bind.bind, Except.bind] at hHex
  cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
  | error e => rw [hVal] at hHex; cases hHex
  | ok u =>
      rw [hVal] at hHex
      change Except.ok (Emit.bytesToHex (Pipeline.patchCodePartLenPins
        (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
          (Emit.emitFast (compileHexStackOf p)))
        (Pipeline.pinCodePartLength (compileHexStackOf p) p.properties).2
        (Pipeline.pinCodePartLength (compileHexStackOf p) p.properties).1)) = Except.ok hex at hHex
      rw [patchCodePartLenPins_eq_self_of_noPin _ _ _ hNoPin] at hHex
      injection hHex with hEq
      rw [← hEq, hexToBytes_bytesToHex]

private theorem fullWrapperRawOps_runOps_eq
    (p : ANFProgram) (m : ANFMethod) (s : StackState)
    (hSat : ParamsSatisfyGates p m s) :
    runOps (fullWrapperRawOps p m) s =
      runOps (Lower.lowerMethod p.methods p.properties m).ops s := by
  unfold fullWrapperRawOps
  dsimp only
  split
  · rfl
  · split
    · rw [runOps_stripCodeSeparators_eq, Stack.Eval.runOps_append,
        runOps_paramGatesForMethod_eq_ok p m s hSat]
    · rw [Stack.Eval.runOps_append, runOps_paramGatesForMethod_eq_ok p m s hSat]

/-- **Wave 37 Headline Theorem 1 (Unified Full-Wrapper `Pipeline.compileHexSafe` Capstone —
NO `hNoGates`, NO `hNoHoist`!):**
For ANY single-public-method contract `p` accepted by `checkCompileHexFullWrapperCF` —
**including contracts with active W3 boolean parameter gates, #180/#213 fixed-width
parameter gates, hoisted `OP_CODESEPARATOR`, and R-010 prologue** — compiling via
`Pipeline.compileHexSafe p = .ok hex` yields deployment bytes `bytes` satisfying:
1. Exact hex decode (`hexToBytes hex = some bytes`),
2. **BIP-62 `MINIMALDATA`** (`checkMinimalDataBytes bytes.toList = true`),
3. **BIP-62 `CLEANSTACK` Observational Agreement** between ANF evaluation and
   `runParsedBytes bytes initialStack` on every gate-satisfying typed witness, and
4. Exact clean-stack height (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`)! -/
theorem compileHexSafe_fullWrapper_cf_acceptAgreesClean
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (hex : String)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hFullVer : checkCompileHexFullWrapperCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))).toList = false)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  -- 1. Unpack `checkCompileHexFullWrapperCF`.
  unfold checkCompileHexFullWrapperCF at hFullVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hFullVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hFullVer
      cases hCtor : (m.name == "constructor") with
      | true => simp [hCtor] at hFullVer
      | false =>
          simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hFullVer
          cases hDist : distinctNames (m.params.map (·.name)) with
          | false => simp [hDist] at hFullVer
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hFullVer
              cases hExt : checkExtMethod p.methods p.properties m with
              | false => simp [hExt] at hFullVer
              | true =>
                  simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hFullVer
                  cases hMs : (compileHexStackOf p).methods with
                  | nil => simp [hMs] at hFullVer
                  | cons sm rest =>
                      cases rest with
                      | cons _ _ => simp [hMs] at hFullVer
                      | nil =>
                          simp only [hMs, Bool.and_eq_true, Bool.or_eq_true] at hFullVer
                          obtain ⟨⟨⟨⟨⟨⟨hNotCtor, hOpsEqB⟩, hPeepOK⟩, hEmitOK⟩, hCanonSome⟩, hClean⟩, hMinSafe⟩ := hFullVer
                          let stack := compileHexStackOf p
                          let rawOps := fullWrapperRawOps p m
                          let finalOps := Pipeline.peepholeMethodOps rawOps
                          let foldedOps := foldPushRollPick finalOps
                          have hSmOps : sm.ops = finalOps := stackOpsEqW_sound sm.ops finalOps hOpsEqB
                          -- 2. Extract decoded bytes & prove BIP-62 MINIMALDATA.
                          let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
                          have hHexEq : hexToBytes hex = some bytes :=
                            compileHexSafe_extract_bytes p hex hCompileHex hNoPin
                          have hMinBytes : checkMinimalDataBytes bytes.toList = true :=
                            compileHexSafe_prePatch_minimalData stack hMinSafe
                          -- 3. Emit/parse round-trip on single-method `stack`.
                          have hEmitSingle : Emit.emitFast stack = Emit.emitOpsFast finalOps := by
                            unfold Emit.emitFast Emit.publicMethodsOf Emit.isPublicStackMethod
                            have hFilt : (stack.methods.filter (fun m => m.name != "constructor")) = [sm] := by
                              change ((compileHexStackOf p).methods.filter _) = [sm]
                              rw [hMs]
                              simp [hNotCtor]
                            rw [hFilt]; dsimp only; rw [hSmOps]
                          have hParse : Parse.parseScript (Emit.emitFast stack) = .ok (canonOpsExt foldedOps) := by
                            rw [hEmitSingle, ← emitOpsFast_foldPushRollPick finalOps]
                            exact parseScript_emitOpsFast_of_compEmittableExt foldedOps hEmitOK
                          -- 4. Run equivalence: parsed bytes ↔ foldedOps ↔ finalOps ↔ rawOps ↔ loweredOps.
                          have hStkLen : initialStack.stack.length = m.params.length := by
                            have hL := hInv.1
                            simp at hL; omega
                          have hCleanEq : scriptAcceptsClean (runOps (canonOpsExt foldedOps) initialStack) =
                              scriptAccepts (runOps (canonOpsExt foldedOps) initialStack) :=
                            scriptAcceptsClean_canonOpsExt_eq foldedOps m.params.length initialStack hClean hStkLen hAlt0
                          have hCanonEq : scriptAccepts (runOps (canonOpsExt foldedOps) initialStack) =
                              scriptAccepts (runOps foldedOps initialStack) := by
                            cases hC : checkCanonOps foldedOps (List.replicate m.params.length .exact) [] with
                            | none => rw [hC] at hCanonSome; cases hCanonSome
                            | some res =>
                                rcases res with ⟨tags', altTags'⟩
                                have hRel0 : CanonStateRel (List.replicate m.params.length .exact) [] initialStack initialStack := by
                                  refine ⟨?_, ?_, rfl, rfl, rfl⟩
                                  · rw [← hStkLen]
                                    clear hStkLen hCleanEq hC hCanonSome hClean hEmitOK hPeepOK hOpsEqB hNotCtor hMs hExt hDist hCtor hWF
                                    induction initialStack.stack with
                                    | nil => trivial
                                    | cons _ xs ih => exact ⟨rfl, ih⟩
                                  · simp [hAlt0, CanonListRel]
                                have hR := runOps_canonOpsExt_of_checkCanonOps foldedOps
                                  (List.replicate m.params.length .exact) [] tags' altTags'
                                  initialStack initialStack hC hRel0
                                cases hP1 : runOps (canonOpsExt foldedOps) initialStack <;>
                                  cases hO1 : runOps foldedOps initialStack
                                · rfl
                                · rw [hP1, hO1] at hR; exact False.elim hR
                                · rw [hP1, hO1] at hR; exact False.elim hR
                                · rename_i sP sO
                                  rw [hP1, hO1] at hR
                                  have hTop : Stack.Eval.topTruthy sP.stack = Stack.Eval.topTruthy sO.stack := by
                                    obtain ⟨hStkR, _⟩ := hR
                                    cases tags' with
                                    | nil =>
                                        cases h1 : sP.stack <;> cases h2 : sO.stack <;>
                                          simp [CanonListRel, h1, h2] at hStkR ⊢
                                    | cons t ts =>
                                        cases h1 : sP.stack with
                                        | nil => simp [CanonListRel, h1] at hStkR
                                        | cons vP rP =>
                                            cases h2 : sO.stack with
                                            | nil => simp [CanonListRel, h1, h2] at hStkR
                                            | cons vO rO =>
                                                simp only [CanonListRel, h1, h2] at hStkR
                                                simp only [Stack.Eval.topTruthy_cons, asBool?_eq_of_canonValRel hStkR.1]
                                  simp [scriptAccepts, hTop]
                          have hFoldEq : runOps foldedOps initialStack = runOps finalOps initialStack :=
                            runOps_foldPushRollPick finalOps initialStack
                          have hPeepEq : runOps finalOps initialStack = runOps rawOps initialStack := by
                            rcases hPeepOK with hNoop | hTyOK
                            · rw [stackOpsEqW_sound finalOps rawOps hNoop]
                            · have hMatch0 := stackMatchesTypes_of_entry m.params Γ0 initialAnf initialStack
                                hΓ0 hDist hInv hT
                              exact peepholeMethodOps_runOps_eq_of_ifTypesOK rawOps (Γ0.map Prod.snd).reverse
                                initialStack hMatch0 hAlt0 hTyOK
                          have hRawEq : runOps rawOps initialStack =
                              runOps (Lower.lowerMethod p.methods p.properties m).ops initialStack :=
                            fullWrapperRawOps_runOps_eq p m initialStack hGates
                          -- 5. Compose with `sim_lowerMethod_ext`!
                          have hSim := sim_lowerMethod_ext p m initialAnf initialStack Γ0
                            hΓ0 hExt hInv hT hProps hParams
                          refine ⟨bytes, hHexEq, hMinBytes, ?_, ?_⟩
                          · unfold acceptAgreesClean
                            rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
                            unfold Pipeline.Soundness.runParsedBytes
                            rw [hParse]; dsimp only
                            rw [hCleanEq, hCanonEq, hFoldEq, hPeepEq, hRawEq]
                            exact hSim
                          · intro sFinal hRun
                            rw [r010CodeSeparatorPrologue_runParsedBytes_eq] at hRun
                            unfold Pipeline.Soundness.runParsedBytes at hRun
                            rw [hParse] at hRun; dsimp only at hRun
                            exact runOps_canonOpsExt_cleanStack_shape foldedOps m.params.length
                              initialStack sFinal hClean hStkLen hAlt0 hRun

/-- **Wave 37 Headline Theorem 2 (Unified Full-Wrapper Gate Rejection — NO `hNoGates`, NO `hNoHoist`!):**
For ANY single-public-method contract `p` accepted by `checkCompileHexFullWrapperCF` whose
entry gates are active (`hasGates = true` or `hasHoist = true`) and preserved by peephole
(`peepholeMethodOps rawOps = rawOps`), ANY witness violating ANY boolean (W3) or fixed-width
(#180/#213) parameter gate is **cleanly rejected** (`scriptAcceptsClean = false`) by the
exact `Pipeline.compileHexSafe p = .ok hex` deployment bytes! -/
theorem compileHexSafe_fullWrapper_cf_rejects_bad_gate
    (p : ANFProgram) (m : ANFMethod) (hex : String) (badStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hFullVer : checkCompileHexFullWrapperCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hActive : (p.methods.any fun m' => !(Pipeline.paramGatesForMethod p m').isEmpty) = true)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))).toList = false)
    (hPeepId : Pipeline.peepholeMethodOps (fullWrapperRawOps p m) = fullWrapperRawOps p m)
    (hLen : badStack.stack.length = m.params.length) (hAlt : badStack.altstack = [])
    (k : Nat) (hk : k < m.params.length)
    (hPrev : ∀ i (hi : i < k),
      ∃ v, badStack.stack[m.params.length - 1 - i]? = some v ∧
        ParamSatisfiesGate p m (m.params[i]'(Nat.lt_trans hi hk)) v)
    (hViol : ParamViolatesGate p m k hk badStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes badStack) = false := by
  unfold checkCompileHexFullWrapperCF at hFullVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hFullVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hFullVer
      cases hCtor : (m.name == "constructor") with
      | true => simp [hCtor] at hFullVer
      | false =>
          simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hFullVer
          cases hDist : distinctNames (m.params.map (·.name)) with
          | false => simp [hDist] at hFullVer
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hFullVer
              cases hExt : checkExtMethod p.methods p.properties m with
              | false => simp [hExt] at hFullVer
              | true =>
                  simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hFullVer
                  cases hΓ : initialParamTypes? m.params with
                  | none => simp [hΓ] at hFullVer
                  | some Γ0 =>
                      simp only [hΓ] at hFullVer
                      cases hMs : (compileHexStackOf p).methods with
                      | nil => simp [hMs] at hFullVer
                      | cons sm rest =>
                          cases rest with
                          | cons _ _ => simp [hMs] at hFullVer
                          | nil =>
                              simp only [hMs, Bool.and_eq_true, Bool.or_eq_true] at hFullVer
                              obtain ⟨⟨⟨⟨⟨⟨hNotCtor, hOpsEqB⟩, _⟩, hEmitOK⟩, hCanonSome⟩, _⟩, _⟩ := hFullVer
                              let stack := compileHexStackOf p
                              let rawOps := fullWrapperRawOps p m
                              let finalOps := Pipeline.peepholeMethodOps rawOps
                              let foldedOps := foldPushRollPick finalOps
                              have hSmOps : sm.ops = finalOps := stackOpsEqW_sound sm.ops finalOps hOpsEqB
                              let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
                              have hHexEq : hexToBytes hex = some bytes :=
                                compileHexSafe_extract_bytes p hex hCompileHex hNoPin
                              have hEmitSingle : Emit.emitFast stack = Emit.emitOpsFast finalOps := by
                                unfold Emit.emitFast Emit.publicMethodsOf Emit.isPublicStackMethod
                                have hFilt : (stack.methods.filter (fun m => m.name != "constructor")) = [sm] := by
                                  change ((compileHexStackOf p).methods.filter _) = [sm]
                                  rw [hMs]; simp [hNotCtor]
                                rw [hFilt]; dsimp only; rw [hSmOps]
                              have hParse : Parse.parseScript (Emit.emitFast stack) = .ok (canonOpsExt foldedOps) := by
                                rw [hEmitSingle, ← emitOpsFast_foldPushRollPick finalOps]
                                exact parseScript_emitOpsFast_of_compEmittableExt foldedOps hEmitOK
                              have hPubM : m.isPublic = true := by
                                have hMem : m ∈ p.methods.filter (·.isPublic) := by rw [hPub]; simp
                                exact (List.mem_filter.mp hMem).2
                              have hRawErr : runOps rawOps badStack = .error .assertFailed := by
                                unfold rawOps fullWrapperRawOps
                                dsimp only
                                rw [hActive]
                                simp only [Bool.not_true, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
                                split
                                · rw [runOps_stripCodeSeparators_eq]
                                  exact runOps_paramGatesForMethod_rejects_violation p m _ badStack hPubM k hk hPrev hViol
                                · exact runOps_paramGatesForMethod_rejects_violation p m _ badStack hPubM k hk hPrev hViol
                              have hFoldErr : runOps foldedOps badStack = .error .assertFailed := by
                                rw [runOps_foldPushRollPick, show finalOps = rawOps from hPeepId, hRawErr]
                              refine ⟨bytes, hHexEq, ?_⟩
                              rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
                              unfold Pipeline.Soundness.runParsedBytes
                              rw [hParse]; dsimp only
                              cases hC : checkCanonOps foldedOps (List.replicate m.params.length .exact) [] with
                              | none => rw [hC] at hCanonSome; cases hCanonSome
                              | some res =>
                                  rcases res with ⟨tags', altTags'⟩
                                  have hRel0 : CanonStateRel (List.replicate m.params.length .exact) [] badStack badStack := by
                                    refine ⟨?_, ?_, rfl, rfl, rfl⟩
                                    · rw [← hLen]
                                      clear hLen hAlt hC hCanonSome hFoldErr hRawErr hEmitOK hOpsEqB hNotCtor hMs hΓ hExt hDist hCtor hWF hPubM
                                      induction badStack.stack with
                                      | nil => trivial
                                      | cons _ xs ih => exact ⟨rfl, ih⟩
                                    · rw [hAlt]; trivial
                                  have hR := runOps_canonOpsExt_of_checkCanonOps foldedOps
                                    (List.replicate m.params.length .exact) [] tags' altTags'
                                    badStack badStack hC hRel0
                                  rw [hFoldErr] at hR
                                  cases hExec : runOps (canonOpsExt foldedOps) badStack with
                                  | error e => rfl
                                  | ok sFinal => rw [hExec] at hR; exact False.elim hR

/-! ## 4. Anti-Vacuity Kernel `#guard` Witnesses (Active Boolean & Width Param Gates!) -/

/-- W3 Boolean-gated contract (`flag : Bool` triggers active `booleanParamGateOps` in `compileHexSafe`!). -/
private def sampleBoolGatedAnf : ANFProgram :=
  { contractName := "BoolGatedCapstone"
    properties := []
    methods :=
      [ { name := "check"
          params := [{ name := "flag", type := .bool }]
          body :=
            [ ANFBinding.mk "t0" (.loadParam "flag") none
            , ANFBinding.mk "t1" (.assert "t0") none ]
          isPublic := true } ] }

/-- #180/#213 Width-gated contract (`digest : Sha256` triggers active 32-byte `widthParamGateOps`!). -/
private def sampleWidthGatedAnf : ANFProgram :=
  { contractName := "WidthGatedCapstone"
    properties :=
      [ { name := "expected", type := .sha256, readonly := true,
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 32 0xab))) } ]
    methods :=
      [ { name := "check"
          params := [{ name := "digest", type := .sha256 }]
          body :=
            [ ANFBinding.mk "t0" (.loadParam "digest") none
            , ANFBinding.mk "t1" (.loadProp "expected") none
            , ANFBinding.mk "t2" (.binOp "===" "t0" "t1" (some "bytes")) none
            , ANFBinding.mk "t3" (.assert "t2") none ]
          isPublic := true } ] }

-- Verify BOTH contracts have ACTIVE param gates (where `hNoGates` would be FALSE!)
-- yet pass `checkCompileHexFullWrapperCF`, `compileHexSafe`, and `MINIMALDATA`:
#guard (sampleBoolGatedAnf.methods.any fun m => !(Pipeline.paramGatesForMethod sampleBoolGatedAnf m).isEmpty) == true
#guard checkCompileHexFullWrapperCF sampleBoolGatedAnf == true
#guard (Pipeline.compileHexSafe sampleBoolGatedAnf).isOk == true

#guard (sampleWidthGatedAnf.methods.any fun m => !(Pipeline.paramGatesForMethod sampleWidthGatedAnf m).isEmpty) == true
#guard checkCompileHexFullWrapperCF sampleWidthGatedAnf == true
#guard (Pipeline.compileHexSafe sampleWidthGatedAnf).isOk == true

/-! ## 5. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms runOps_stripCodeSeparators_eq
#audit_axioms runOps_paramGatesForMethod_eq_ok
#audit_axioms runOps_paramGatesForMethod_rejects_violation
#audit_axioms compileHexSafe_fullWrapper_cf_acceptAgreesClean
#audit_axioms compileHexSafe_fullWrapper_cf_rejects_bad_gate

end CompileHexSafeWrappers
end CompSim
end RunarVerification.Stack
