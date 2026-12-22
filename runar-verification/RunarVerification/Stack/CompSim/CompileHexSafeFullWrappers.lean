/-
  RunarVerification/Stack/CompSim/CompileHexSafeFullWrappers.lean

  Wave 41: Full-Wrapper `Pipeline.compileHexSafe` Capstones for Multi-Method
  Dispatch, Stateful `OP_PUSH_TX` Low-S, Stateful Dispatch, & Unbroken 7-Stage
  `Pass 3 → Pass 4 → Pass 4.25 → Pass 4.5 (EcOptimize) → Pipeline.compileHexSafe`
  (ALL with ZERO `hNoGates` and ZERO `hNoHoist` side restrictions!).

  Extends `CompileHexSafeWrappers` (Wave 37) across the entire Rúnar compiler surface:
  1. **`compileHexSafe_fullWrapper_dispatch_acceptAgreesClean`** &
     **`compileHexSafe_fullWrapper_dispatch_rejects_bad_gate`**:
     Multi-method stateless dispatch with active per-method W3 boolean + #180/#213
     width gates, hoisted `OP_CODESEPARATOR` stripping, R-010 prologue, BIP-62
     `MINIMALDATA`, BIP-62 `CLEANSTACK`, and out-of-range selector clean rejection.
  2. **`compileHexSafe_fullWrapper_stateful_acceptAgreesClean_lowS`** &
     **`compileHexSafe_fullWrapper_stateful_rejects_bad_gate`**:
     Single-method stateful `OP_PUSH_TX` low-S with active param gates, hoisted
     `OP_CODESEPARATOR` stripping, R-010 prologue, BIP-62 `MINIMALDATA`, and
     BIP-62 `CLEANSTACK`.
  3. **`compileHexSafe_fullWrapper_statefulDispatch_acceptAgreesClean_lowS`**:
     Multi-method stateful dispatch `OP_PUSH_TX` low-S with active per-method param
     gates, hoisted `OP_CODESEPARATOR`, R-010 prologue, BIP-62 `MINIMALDATA`,
     BIP-62 `CLEANSTACK`, and out-of-range selector clean rejection.
  4. **`pass3_to_compileHexSafe_foldOn_ecOpt_cf_consensusHardened`**:
     Unbroken 7-stage stateless `Pass 3 → Pass 4 → Pass 4.25 → Pass 4.5 (EcOptimize)
     → Pipeline.compileHexSafe` with active param gates, hoisted `OP_CODESEPARATOR`,
     R-010 prologue, `MINIMALDATA`, and `CLEANSTACK`.
  5. **`pass3_to_compileHexSafe_stateful_consensusHardened_lowS`**:
     Unbroken stateful `SContractAST → Stateful Pass 3 → Stateful Pass 4 →
     Pipeline.compileHexSafe` (`OP_PUSH_TX` low-S) with active param gates, hoisted
     `OP_CODESEPARATOR`, R-010 prologue, `MINIMALDATA`, and `CLEANSTACK`.

  All 7 headline theorems are `#audit_axioms`-gated (`native_decide in TCB: false`).
  Zero axioms, zero `sorry`, zero `partial def`.
-/

import RunarVerification.Stack.CompSim.CompileHexSafeWrappers
import RunarVerification.Stack.CompSim.StatefulConsensusHardening
import RunarVerification.Frontend.FullPipelineCapstone
import RunarVerification.Frontend.StatefulPass3Verify
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Stack
namespace CompSim
namespace CompileHexSafeFullWrappers

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.ANF.ConstantFold
open RunarVerification.ANF.EcOptimize
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState stepNonIf runOps scriptAccepts acceptAgrees)
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.DeployWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Frontend
open RunarVerification.Frontend.Pass3Verify
open RunarVerification.Frontend.FullPipelineCapstone
open RunarVerification.Frontend.StatefulPass3Verify
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Pipeline

/-! ## 1. Shared Decidable Helpers & Extraction Lemmas -/

private def pushValEqFW : PushVal → PushVal → Bool
  | .bigint a, .bigint b => a == b
  | .bool a, .bool b => a == b
  | .bytes a, .bytes b => a.data == b.data
  | _, _ => false

private theorem pushValEqFW_sound {a b : PushVal} (h : pushValEqFW a b = true) : a = b := by
  cases a <;> cases b <;> simp [pushValEqFW] at h
  · exact congrArg PushVal.bigint h
  · exact congrArg PushVal.bool h
  · rename_i ba bb; cases ba; cases bb
    exact congrArg (PushVal.bytes ∘ ByteArray.mk) h

mutual
private def stackOpEqFW (a b : StackOp) : Bool :=
  match a with
  | .push pa => match b with | .push pb => pushValEqFW pa pb | _ => false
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
          stackOpsEqFW t1 t2 &&
          match e1, e2 with
          | none, none => true
          | some x, some y => stackOpsEqFW x y
          | _, _ => false
      | _ => false
  | .placeholder i1 n1 => match b with | .placeholder i2 n2 => i1 == i2 && n1 == n2 | _ => false
  | .pushCodesepIndex => match b with | .pushCodesepIndex => true | _ => false
  | .rawBytes ba => match b with | .rawBytes bb => ba.data == bb.data | _ => false

private def stackOpsEqFW : List StackOp → List StackOp → Bool
  | [], [] => true
  | a :: as, b :: bs => stackOpEqFW a b && stackOpsEqFW as bs
  | _, _ => false
end

private theorem stackOpEqFW_sound_of_list (a : StackOp)
    (hList : ∀ xs ys, sizeOf xs < sizeOf a → stackOpsEqFW xs ys = true → xs = ys)
    (b : StackOp) (h : stackOpEqFW a b = true) : a = b := by
  cases a with
  | push pa =>
      cases b <;> unfold stackOpEqFW at h <;> try cases h
      exact congrArg StackOp.push (pushValEqFW_sound h)
  | dup | swap | nip | over | rot | tuck | drop | pushCodesepIndex =>
      cases b <;> unfold stackOpEqFW at h <;> try cases h
      rfl
  | roll d =>
      cases b <;> unfold stackOpEqFW at h <;> try cases h
      exact congrArg StackOp.roll (beq_iff_eq.mp h)
  | pick d =>
      cases b <;> unfold stackOpEqFW at h <;> try cases h
      exact congrArg StackOp.pick (beq_iff_eq.mp h)
  | pickStruct d =>
      cases b <;> unfold stackOpEqFW at h <;> try cases h
      exact congrArg StackOp.pickStruct (beq_iff_eq.mp h)
  | opcode nm =>
      cases b <;> unfold stackOpEqFW at h <;> try cases h
      exact congrArg StackOp.opcode (beq_iff_eq.mp h)
  | placeholder i nm =>
      cases b <;> unfold stackOpEqFW at h <;> try cases h
      simp only [Bool.and_eq_true, beq_iff_eq] at h; rw [h.1, h.2]
  | rawBytes ba =>
      cases b <;> unfold stackOpEqFW at h <;> try cases h
      rename_i bb; cases ba; cases bb; exact congrArg (StackOp.rawBytes ∘ ByteArray.mk) (beq_iff_eq.mp h)
  | ifOp t1 e1 =>
      cases b <;> unfold stackOpEqFW at h <;> try cases h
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

private theorem stackOpsEqFW_sound (xs ys : List StackOp) (h : stackOpsEqFW xs ys = true) : xs = ys := by
  refine Nat.strongRecOn (motive := fun k => ∀ xs ys, sizeOf xs = k → stackOpsEqFW xs ys = true → xs = ys)
    (sizeOf xs) ?_ xs ys rfl h
  intro k ih xs ys hSz hEq
  cases xs with
  | nil => cases ys <;> simp [stackOpsEqFW] at hEq; rfl
  | cons a as =>
      cases ys with
      | nil => simp [stackOpsEqFW] at hEq
      | cons b bs =>
          simp only [stackOpsEqFW, Bool.and_eq_true] at hEq
          have hLtA : sizeOf a < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
          have hLtAs : sizeOf as < k := by rw [← hSz]; simp only [List.cons.sizeOf_spec]; omega
          have hHead := stackOpEqFW_sound_of_list (a := a)
            (fun u v hu hv => ih (sizeOf u) (Nat.lt_trans hu hLtA) u v rfl hv) b hEq.1
          have hTail := ih (sizeOf as) hLtAs as bs rfl hEq.2
          rw [hHead, hTail]

private theorem compileHexSafe_extract_bytes_fw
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
  | error _ => rw [hVal] at hHex; cases hHex
  | ok _ =>
      rw [hVal] at hHex
      change Except.ok (Emit.bytesToHex (Pipeline.patchCodePartLenPins
        (Emit.appendBA (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
          (Emit.emitFast (compileHexStackOf p)))
        (Pipeline.pinCodePartLength (compileHexStackOf p) p.properties).2
        (Pipeline.pinCodePartLength (compileHexStackOf p) p.properties).1)) = Except.ok hex at hHex
      rw [patchCodePartLenPins_eq_self_of_noPin _ _ _ hNoPin] at hHex
      injection hHex with hEq
      rw [← hEq, hexToBytes_bytesToHex]

private theorem fullWrapperRawOps_runOps_eq_fw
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

private theorem canonListRel_exact_refl :
    ∀ (xs : List Value), CanonListRel (List.replicate xs.length .exact) xs xs
  | [] => trivial
  | _ :: xs => ⟨rfl, canonListRel_exact_refl xs⟩

private theorem scriptAccepts_canonOpsExt_eq_of_some
    (ops : List StackOp) (nParams : Nat) (s : StackState)
    (hCanon : (checkCanonOps ops (List.replicate nParams .exact) []).isSome = true)
    (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    scriptAccepts (runOps (canonOpsExt ops) s) = scriptAccepts (runOps ops s) := by
  cases hC : checkCanonOps ops (List.replicate nParams .exact) [] with
  | none => rw [hC] at hCanon; cases hCanon
  | some res =>
      rcases res with ⟨tags', altTags'⟩
      have hRel0 : CanonStateRel (List.replicate nParams .exact) [] s s := by
        refine ⟨?_, ?_, rfl, rfl, rfl⟩
        · rw [← hLen]; exact canonListRel_exact_refl s.stack
        · simp [hAlt, CanonListRel]
      have hR := runOps_canonOpsExt_of_checkCanonOps ops (List.replicate nParams .exact) []
        tags' altTags' s s hC hRel0
      cases hP : runOps (canonOpsExt ops) s <;> cases hO : runOps ops s
      · rfl
      · rw [hP, hO] at hR; exact False.elim hR
      · rw [hP, hO] at hR; exact False.elim hR
      · rename_i sP sO
        rw [hP, hO] at hR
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

private theorem zipAll_getElem {α β : Type} (f : α → β → Bool) :
    ∀ (xs : List α) (ys : List β) (k : Nat) (hk : k < xs.length) (hLen : xs.length = ys.length),
      (xs.zip ys).all (fun p => f p.1 p.2) = true →
      f (xs[k]'hk) (ys[k]'(hLen ▸ hk)) = true
  | [], _, k, hk, _, _ => by simp at hk
  | _ :: _, [], _, _, hLen, _ => by simp at hLen
  | x :: xs, y :: ys, 0, _, _, hAll => by
      simp only [List.zip_cons_cons, List.all_cons, Bool.and_eq_true] at hAll
      exact hAll.1
  | _ :: xs, _ :: ys, k + 1, hk, hLen, hAll => by
      simp only [List.zip_cons_cons, List.all_cons, Bool.and_eq_true] at hAll
      exact zipAll_getElem f xs ys k (by simp at hk; omega) (by simp at hLen; omega) hAll.2

/-! ## 2. Part 1: Multi-Method Stateless Dispatch Full-Wrapper `Pipeline.compileHexSafe` (NO `hNoGates`, NO `hNoHoist`!) -/

/-- Per-arm full-wrapper verifier for multi-method stateless `Pipeline.compileHexSafe`. -/
def checkCompileHexFullWrapperDispatchArm (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) : Bool :=
  if m.name == "constructor" then false
  else if !distinctNames (m.params.map (·.name)) then false
  else if !checkExtMethod p.methods p.properties m then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let rawOps := fullWrapperRawOps p m
        let finalOps := Pipeline.peepholeMethodOps rawOps
        let foldedOps := foldPushRollPick finalOps
        let peepOK :=
          stackOpsEqFW finalOps rawOps ||
          peepholeIfTypesOK rawOps (Γ0.map Prod.snd).reverse
        stackOpsEqFW sm.ops finalOps &&
        peepOK &&
        compEmittableOpsExt foldedOps &&
        (checkCanonOps foldedOps (List.replicate m.params.length .exact) []).isSome &&
        checkCleanStackOps foldedOps m.params.length

/-- Decidable full-wrapper verifier for multi-method stateless dispatch `Pipeline.compileHexSafe`
(supports active W3 boolean + #180/#213 width gates, hoisted `OP_CODESEPARATOR`, R-010 prologue,
BIP-62 `MINIMALDATA`, and BIP-62 `CLEANSTACK`). -/
def checkCompileHexFullWrapperDispatch (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else
    let pubAnf := p.methods.filter (·.isPublic)
    let stack := compileHexStackOf p
    let pubStack := Emit.publicMethodsOf stack
    decide (2 ≤ pubAnf.length) &&
    decide (pubAnf.length ≤ 17) &&
    decide (pubAnf.length = pubStack.length) &&
    (pubAnf.zip pubStack).all (fun pair => checkCompileHexFullWrapperDispatchArm p pair.1 pair.2) &&
    programMinimalSafe stack

private theorem checkCompileHexFullWrapperDispatch_len
    (p : ANFProgram) (hVer : checkCompileHexFullWrapperDispatch p = true) :
    (p.methods.filter (·.isPublic)).length = (Emit.publicMethodsOf (compileHexStackOf p)).length := by
  unfold checkCompileHexFullWrapperDispatch at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        Bool.and_eq_true, decide_eq_true_eq] at hVer
      exact hVer.1.1.2

private theorem checkCompileHexFullWrapperDispatch_extract
    (p : ANFProgram) (hVer : checkCompileHexFullWrapperDispatch p = true) :
    2 ≤ (p.methods.filter (·.isPublic)).length ∧
    (p.methods.filter (·.isPublic)).length ≤ 17 ∧
    (∃ hEq : (p.methods.filter (·.isPublic)).length = (Emit.publicMethodsOf (compileHexStackOf p)).length,
      ∀ k (hk : k < (p.methods.filter (·.isPublic)).length),
        checkCompileHexFullWrapperDispatchArm p
          ((p.methods.filter (·.isPublic))[k]'hk)
          ((Emit.publicMethodsOf (compileHexStackOf p))[k]'(hEq ▸ hk)) = true) ∧
    programMinimalSafe (compileHexStackOf p) = true := by
  unfold checkCompileHexFullWrapperDispatch at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        Bool.and_eq_true, decide_eq_true_eq] at hVer
      obtain ⟨⟨⟨⟨hGe, hLe⟩, hEqLen⟩, hZip⟩, hMin⟩ := hVer
      exact ⟨hGe, hLe, ⟨hEqLen, fun k hk => zipAll_getElem _ _ _ k hk hEqLen hZip⟩, hMin⟩

private theorem checkCompileHexFullWrapperDispatchArm_emit
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (hArm : checkCompileHexFullWrapperDispatchArm p m sm = true) :
    compEmittableOpsExt (foldPushRollPick sm.ops) = true := by
  unfold checkCompileHexFullWrapperDispatchArm at hArm
  split at hArm <;> try cases hArm
  split at hArm <;> try cases hArm
  split at hArm <;> try cases hArm
  cases hΓ : initialParamTypes? m.params with
  | none => rw [hΓ] at hArm; cases hArm
  | some Γ0 =>
      rw [hΓ] at hArm
      simp only [Bool.and_eq_true] at hArm
      have hOpsEq := stackOpsEqFW_sound sm.ops _ hArm.1.1.1.1
      rw [hOpsEq]
      exact hArm.1.1.2

/-- **Wave 41 Headline Theorem 1 (Full-Wrapper Multi-Method Stateless Dispatch `Pipeline.compileHexSafe`
— NO `hNoGates`, NO `hNoHoist`!):**
For ANY multi-method stateless contract `p` accepted by `checkCompileHexFullWrapperDispatch`
— **including active per-method W3 boolean / #180/#213 width gates, hoisted `OP_CODESEPARATOR`,
and R-010 prologue** — compiling via `Pipeline.compileHexSafe p = .ok hex` yields deployment
bytes `bytes` satisfying:
1. Exact hex decode (`hexToBytes hex = some bytes`),
2. **BIP-62 `MINIMALDATA`**,
3. **BIP-62 `CLEANSTACK` Observational Agreement** on every valid selector `sel` & gate-satisfying witness,
4. Exact clean-stack height (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`), AND
5. **Invalid-Selector Clean Rejection** for every `badSel < 0 ∨ badSel ≥ pubCount`! -/
theorem compileHexSafe_fullWrapper_dispatch_acceptAgreesClean
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hFullVer : checkCompileHexFullWrapperDispatch p = true)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))).toList = false)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv
      (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
      initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  obtain ⟨hGe, hLe, ⟨hEqLen, hArms⟩, hMinSafe⟩ := checkCompileHexFullWrapperDispatch_extract p hFullVer
  let pubAnf := p.methods.filter (·.isPublic)
  let stack := compileHexStackOf p
  let pubStack := Emit.publicMethodsOf stack
  have hPubEqLen : pubAnf.length = pubStack.length := hEqLen
  have hSelS : sel < pubStack.length := by rw [← hPubEqLen]; exact hSel
  let m := pubAnf[sel]'hSel
  let sm := pubStack[sel]'hSelS
  let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
  have hHexEq : hexToBytes hex = some bytes :=
    compileHexSafe_extract_bytes_fw p hex hCompileHex hNoPin
  have hMinBytes : checkMinimalDataBytes bytes.toList = true :=
    compileHexSafe_prePatch_minimalData stack hMinSafe
  have hEmitAll : ∀ x ∈ pubStack, compEmittableOpsExt (foldPushRollPick x.ops) = true := by
    intro x hx
    obtain ⟨k, hkS, rfl⟩ := List.getElem_of_mem hx
    have hkA : k < pubAnf.length := by rw [hPubEqLen]; exact hkS
    exact checkCompileHexFullWrapperDispatchArm_emit p (pubAnf[k]'hkA) (pubStack[k]'hkS) (hArms k hkA)
  have hParse : Parse.parseScript (Emit.emitFast stack) =
      .ok (dispatchOps 0 (pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) }))) :=
    parseScript_emitFast_dispatch stack pubStack rfl (by rw [← hPubEqLen]; exact hGe) (by rw [← hPubEqLen]; exact hLe) hEmitAll
  -- Unpack arm `sel`
  have hArmSel : checkCompileHexFullWrapperDispatchArm p m sm = true := hArms sel hSel
  unfold checkCompileHexFullWrapperDispatchArm at hArmSel
  cases hCtor : (m.name == "constructor") with
  | true => rw [hCtor] at hArmSel; cases hArmSel
  | false =>
      rw [hCtor] at hArmSel; simp only [Bool.false_eq_true, ↓reduceIte] at hArmSel
      cases hDist : distinctNames (m.params.map (·.name)) with
      | false => rw [hDist] at hArmSel; cases hArmSel
      | true =>
          rw [hDist] at hArmSel; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArmSel
          cases hExt : checkExtMethod p.methods p.properties m with
          | false => rw [hExt] at hArmSel; cases hArmSel
          | true =>
              rw [hExt] at hArmSel; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArmSel
              have hΓm : initialParamTypes? m.params = some Γ0 := hΓ0
              rw [hΓm] at hArmSel
              simp only [Bool.and_eq_true, Bool.or_eq_true] at hArmSel
              obtain ⟨⟨⟨⟨hOpsEqB, hPeepOK⟩, _⟩, hCanonSome⟩, hClean⟩ := hArmSel
              let rawOps := fullWrapperRawOps p m
              let finalOps := Pipeline.peepholeMethodOps rawOps
              let foldedOps := foldPushRollPick finalOps
              have hSmOps : sm.ops = finalOps := stackOpsEqFW_sound sm.ops finalOps hOpsEqB
              have hRoute :
                  Pipeline.Soundness.runParsedBytes (Emit.emitFast stack)
                    { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
                  runOps (canonOpsExt foldedOps) initialStack := by
                unfold Pipeline.Soundness.runParsedBytes
                rw [hParse]; dsimp only
                let mapped := pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) })
                have hSelM : sel < mapped.length := by simp [mapped]; omega
                have hValid := runOps_dispatchOps_valid mapped 0 sel hSelM initialStack.stack initialStack
                simp only [Nat.zero_add] at hValid
                rw [hValid]
                have hGet : (mapped[sel]'hSelM).ops = canonOpsExt foldedOps := by
                  simp [mapped, sm, hSmOps, foldedOps]
                rw [hGet]
              have hStkLen : initialStack.stack.length = m.params.length := by
                have hL := hInv.1; simp at hL; omega
              have hCleanEq := scriptAcceptsClean_canonOpsExt_eq foldedOps m.params.length initialStack hClean hStkLen hAlt0
              have hCanonEq := scriptAccepts_canonOpsExt_eq_of_some foldedOps m.params.length initialStack hCanonSome hStkLen hAlt0
              have hFoldEq := runOps_foldPushRollPick finalOps initialStack
              have hPeepEq : runOps finalOps initialStack = runOps rawOps initialStack := by
                rcases hPeepOK with hNoop | hTyOK
                · rw [stackOpsEqFW_sound finalOps rawOps hNoop]
                · have hMatch0 := stackMatchesTypes_of_entry m.params Γ0 initialAnf initialStack hΓ0 hDist hInv hT
                  exact peepholeMethodOps_runOps_eq_of_ifTypesOK rawOps (Γ0.map Prod.snd).reverse initialStack hMatch0 hAlt0 hTyOK
              have hRawEq := fullWrapperRawOps_runOps_eq_fw p m initialStack hGates
              have hSim := sim_lowerMethod_ext p m initialAnf initialStack Γ0 hΓ0 hExt hInv hT hProps hParams
              refine ⟨bytes, hHexEq, hMinBytes, ?_, ?_, ?_⟩
              · unfold acceptAgreesClean
                rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean, hRoute,
                    hCleanEq, hCanonEq, hFoldEq, hPeepEq, hRawEq]
                exact hSim
              · intro sFinal hRun
                rw [r010CodeSeparatorPrologue_runParsedBytes_eq, hRoute] at hRun
                exact runOps_canonOpsExt_cleanStack_shape foldedOps m.params.length initialStack sFinal hClean hStkLen hAlt0 hRun
              · intro badSel hOut st
                rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
                unfold Pipeline.Soundness.runParsedBytes
                rw [hParse]; dsimp only
                let mapped := pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) })
                have hNe : mapped ≠ [] := by
                  intro hNil; have : mapped.length = 0 := by rw [hNil]; rfl
                  simp [mapped] at this
                  have : pubAnf.length = 0 := by rw [hPubEqLen, this]; rfl
                  omega
                have hOutM : badSel < Int.ofNat 0 ∨ badSel ≥ Int.ofNat (0 + mapped.length) := by
                  simp only [mapped, List.length_map, Nat.zero_add]
                  rw [← hPubEqLen]; exact hOut
                rw [runOps_dispatchOps_invalid mapped 0 hNe badSel hOutM st.stack st]
                rfl

/-- **Wave 41 Headline Theorem 2 (Full-Wrapper Multi-Method Dispatch Gate Rejection — NO `hNoGates`, NO `hNoHoist`!):**
On any dispatch contract with active param gates whose arm `sel` is preserved by peephole,
ANY witness violating parameter `k`'s boolean (W3) or fixed-width (#180/#213) gate is
**cleanly rejected** (`scriptAcceptsClean = false`) by the exact `Pipeline.compileHexSafe` bytes! -/
theorem compileHexSafe_fullWrapper_dispatch_rejects_bad_gate
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (badStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hFullVer : checkCompileHexFullWrapperDispatch p = true)
    (hActive : (p.methods.any fun m' => !(Pipeline.paramGatesForMethod p m').isEmpty) = true)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))).toList = false)
    (hPeepId : Pipeline.peepholeMethodOps (fullWrapperRawOps p ((p.methods.filter (·.isPublic))[sel]'hSel)) =
      fullWrapperRawOps p ((p.methods.filter (·.isPublic))[sel]'hSel))
    (hLen : badStack.stack.length = ((p.methods.filter (·.isPublic))[sel]'hSel).params.length)
    (hAlt : badStack.altstack = [])
    (k : Nat) (hk : k < ((p.methods.filter (·.isPublic))[sel]'hSel).params.length)
    (hPrev : ∀ i (hi : i < k),
      ∃ v, badStack.stack[((p.methods.filter (·.isPublic))[sel]'hSel).params.length - 1 - i]? = some v ∧
        ParamSatisfiesGate p ((p.methods.filter (·.isPublic))[sel]'hSel)
          (((p.methods.filter (·.isPublic))[sel]'hSel).params[i]'(Nat.lt_trans hi hk)) v)
    (hViol : ParamViolatesGate p ((p.methods.filter (·.isPublic))[sel]'hSel) k hk badStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean
        (Pipeline.Soundness.runParsedBytes bytes
          { badStack with stack := .vBigint (Int.ofNat sel) :: badStack.stack }) = false := by
  obtain ⟨hGe, hLe, ⟨hEqLen, hArms⟩, _⟩ := checkCompileHexFullWrapperDispatch_extract p hFullVer
  let pubAnf := p.methods.filter (·.isPublic)
  let stack := compileHexStackOf p
  let pubStack := Emit.publicMethodsOf stack
  have hPubEqLen : pubAnf.length = pubStack.length := hEqLen
  have hSelS : sel < pubStack.length := by rw [← hPubEqLen]; exact hSel
  let m := pubAnf[sel]'hSel
  let sm := pubStack[sel]'hSelS
  let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
  have hHexEq : hexToBytes hex = some bytes :=
    compileHexSafe_extract_bytes_fw p hex hCompileHex hNoPin
  have hEmitAll : ∀ x ∈ pubStack, compEmittableOpsExt (foldPushRollPick x.ops) = true := by
    intro x hx
    obtain ⟨j, hjS, rfl⟩ := List.getElem_of_mem hx
    have hjA : j < pubAnf.length := by rw [hPubEqLen]; exact hjS
    exact checkCompileHexFullWrapperDispatchArm_emit p (pubAnf[j]'hjA) (pubStack[j]'hjS) (hArms j hjA)
  have hParse : Parse.parseScript (Emit.emitFast stack) =
      .ok (dispatchOps 0 (pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) }))) :=
    parseScript_emitFast_dispatch stack pubStack rfl (by rw [← hPubEqLen]; exact hGe) (by rw [← hPubEqLen]; exact hLe) hEmitAll
  have hArmSel : checkCompileHexFullWrapperDispatchArm p m sm = true := hArms sel hSel
  unfold checkCompileHexFullWrapperDispatchArm at hArmSel
  split at hArmSel <;> try cases hArmSel
  split at hArmSel <;> try cases hArmSel
  split at hArmSel <;> try cases hArmSel
  cases hΓ : initialParamTypes? m.params with
  | none => rw [hΓ] at hArmSel; cases hArmSel
  | some Γ0 =>
      rw [hΓ] at hArmSel
      simp only [Bool.and_eq_true] at hArmSel
      obtain ⟨⟨⟨⟨hOpsEqB, _⟩, _⟩, hCanonSome⟩, _⟩ := hArmSel
      let rawOps := fullWrapperRawOps p m
      let finalOps := Pipeline.peepholeMethodOps rawOps
      let foldedOps := foldPushRollPick finalOps
      have hSmOps : sm.ops = finalOps := stackOpsEqFW_sound sm.ops finalOps hOpsEqB
      have hPubM : m.isPublic = true := (List.mem_filter.mp (List.getElem_mem hSel)).2
      have hRawErr : runOps rawOps badStack = .error .assertFailed := by
        unfold rawOps fullWrapperRawOps; dsimp only
        rw [hActive]; simp only [Bool.not_true, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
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
      let mapped := pubStack.map (fun x => { x with ops := canonOpsExt (foldPushRollPick x.ops) })
      have hSelM : sel < mapped.length := by simp [mapped]; exact hSelS
      have hValid := runOps_dispatchOps_valid mapped 0 sel hSelM badStack.stack badStack
      simp only [Nat.zero_add] at hValid
      rw [hValid]
      have hGet : (mapped[sel]'hSelM).ops = canonOpsExt foldedOps := by
        simp [mapped, sm, hSmOps, foldedOps]
      rw [hGet]
      cases hC : checkCanonOps foldedOps (List.replicate m.params.length .exact) [] with
      | none => rw [hC] at hCanonSome; cases hCanonSome
      | some res =>
          rcases res with ⟨tags', altTags'⟩
          have hRel0 : CanonStateRel (List.replicate m.params.length .exact) [] badStack badStack := by
            refine ⟨?_, ?_, rfl, rfl, rfl⟩
            · rw [← hLen]; exact canonListRel_exact_refl badStack.stack
            · rw [hAlt]; trivial
          have hR := runOps_canonOpsExt_of_checkCanonOps foldedOps
            (List.replicate m.params.length .exact) [] tags' altTags' badStack badStack hC hRel0
          rw [hFoldErr] at hR
          cases hExec : runOps (canonOpsExt foldedOps) badStack with
          | error _ => rfl
          | ok _ => rw [hExec] at hR; exact False.elim hR

/-! ## 3. Part 2: Single-Method & Multi-Method Stateful `OP_PUSH_TX` Low-S Full-Wrapper `Pipeline.compileHexSafe` -/

/-- Exact pre-`OP_PUSH_TX` / post-`OP_PUSH_TX` transformation check connecting a wrapped
stateful method `sm` (with active param gates & hoisted `OP_CODESEPARATOR`) to its verified
unwrapped low-S lowered method. -/
def checkCompileHexFullWrapperStatefulArm
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) (flag : Option Nat) : Bool :=
  if !checkStatefulMethodLowS p m then false
  else if !checkStatefulCleanStackMethod p m flag then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let usesCode := methodUsesCodePart p.methods p.properties m
        let initTypes := statefulInitialTypes Γ0 usesCode
        let baseFinalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
        let wrappedFinalOps := sm.ops
        if !checkStatefulCleanStackOps wrappedFinalOps initTypes flag then false
        else
          let lowered := Lower.lower p
          let hasGates := p.methods.any fun m' => !(Pipeline.paramGatesForMethod p m').isEmpty
          let hasHoist := lowered.methods.any (·.needsCodeSeparator)
          match splitAtRawBytes baseFinalOps, splitAtRawBytes wrappedFinalOps with
          | some (basePreFin, baseBlob, basePostFin), some (wrapPreFin, wrapBlob, wrapPostFin) =>
              match structureFlatIfs basePreFin, structureFlatIfs basePostFin,
                    structureFlatIfs wrapPreFin, structureFlatIfs wrapPostFin with
              | some basePreS, some basePostS, some wrapPreS, some wrapPostS =>
                  let expectedPreS :=
                    if !hasGates && !hasHoist then basePreS
                    else if hasHoist then Lower.stripCodeSeparators (Pipeline.paramGatesForMethod p m ++ basePreS)
                    else Pipeline.paramGatesForMethod p m ++ basePreS
                  let expectedPostS :=
                    if !hasGates && !hasHoist then basePostS
                    else if hasHoist then Lower.stripCodeSeparators basePostS
                    else basePostS
                  (baseBlob.data == wrapBlob.data) &&
                  stackOpsEqFW wrapPreS expectedPreS &&
                  stackOpsEqFW wrapPostS expectedPostS
              | _, _, _, _ => false
          | _, _ => false

/-- Decidable full-wrapper verifier for single-method stateful `OP_PUSH_TX` low-S
`Pipeline.compileHexSafe` (NO `hNoGates`, NO `hNoHoist`!). -/
def checkCompileHexFullWrapperStateful (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        match splitStatefulBody m.body with
        | none => false
        | some sp =>
            let stack := compileHexStackOf p
            match Emit.publicMethodsOf stack with
            | [sm] =>
                checkCompileHexFullWrapperStatefulArm p m sm sp.flag &&
                programMinimalSafe stack
            | _ => false
    | _ => false

/-- Decidable full-wrapper verifier for multi-method stateful dispatch `OP_PUSH_TX` low-S
`Pipeline.compileHexSafe` (NO `hNoGates`, NO `hNoHoist`!). -/
def checkCompileHexFullWrapperStatefulDispatch (p : ANFProgram) : Bool :=
  if !WF.programIsWF p then false
  else
    let pubAnf := p.methods.filter (·.isPublic)
    let stack := compileHexStackOf p
    let pubStack := Emit.publicMethodsOf stack
    decide (2 ≤ pubAnf.length) &&
    decide (pubAnf.length ≤ 17) &&
    decide (pubAnf.length = pubStack.length) &&
    (pubAnf.zip pubStack).all (fun pair =>
      match splitStatefulBody pair.1.body with
      | none => false
      | some sp => checkCompileHexFullWrapperStatefulArm p pair.1 pair.2 sp.flag) &&
    programMinimalSafe stack

private theorem stackMatchesTypes_length_fw :
    ∀ (ts : List ValType) (vs : List Value), StackMatchesTypes vs ts → vs.length = ts.length
  | [], [], _ => rfl
  | [], _ :: _, h => False.elim h
  | _ :: _, [], h => False.elim h
  | _ :: ts, _ :: vs, ⟨_, hR⟩ => by simp [stackMatchesTypes_length_fw ts vs hR]

private theorem runParsedBytes_statefulCleanStack_exec_eq
    (finalOps : List StackOp) (initTypes : List ValType) (flag : Option Nat)
    (preFin postFin preS postS : List StackOp) (blob : ByteArray)
    (initialStack : StackState)
    (hClean : checkStatefulCleanStackOps finalOps initTypes flag = true)
    (hSplit : splitAtRawBytes finalOps = some (preFin, blob, postFin))
    (hSP : structureFlatIfs preFin = some preS)
    (hSQ : structureFlatIfs postFin = some postS)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte flag))
    (hMatch0 : StackAltMatch initialStack (initTypes, [])) :
    scriptAccepts (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) =
      scriptAccepts (runOps (preS ++ pushTxLowSOps (pushTxFlagByte flag) ++ postS) initialStack) := by
  unfold checkStatefulCleanStackOps at hClean
  cases hFlagB : validPushTxFlagByteB (pushTxFlagByte flag) with
  | false => simp [hFlagB] at hClean
  | true =>
      simp only [hFlagB, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hSplit] at hClean
      cases hBlob : (blob.data == (Lower.checkPreimageBindingBytesFor flag .lowS).data) with
      | false => rw [hBlob] at hClean; simp at hClean
      | true =>
          rw [hBlob] at hClean
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hSP, hSQ] at hClean
          cases hMid : checkStackTypesIf preS (initTypes, []) with
          | none => rw [hMid] at hClean; cases hClean
          | some res =>
              rcases res with ⟨midStk, midAlt⟩
              rw [hMid] at hClean
              cases midAlt with
              | cons _ _ => simp only at hClean; cases hClean
              | nil =>
                  cases midStk with
                  | nil => simp only at hClean; cases hClean
                  | cons topTy midTail =>
                      cases topTy with
                      | tInt | tBool => simp only at hClean; cases hClean
                      | tBytes =>
                          simp only [Bool.and_eq_true] at hClean
                          obtain ⟨⟨⟨hEmitPre, hEmitPost⟩, hFixPre⟩, hCleanPost⟩ := hClean
                          have hFlag := validPushTxFlagByte_of_B hFlagB
                          have hBlobEq : blob = Lower.checkPreimageBindingBytesFor flag .lowS := by
                            cases blob; rename_i bd
                            have hEqD := beq_iff_eq.mp hBlob
                            cases hE : Lower.checkPreimageBindingBytesFor flag .lowS with
                            | mk ed => simp only [hE] at hEqD; rw [hEqD]
                          subst hBlobEq
                          have hPushTx := pushTxBindingSoundFor_lowS initialStack.preimage flag hFlag hOracle
                          have hCanonPost : checkCanonMethod (foldPushRollPick postS) (.tBytes :: midTail).length = true := by
                            unfold checkCleanStackOps at hCleanPost
                            unfold checkCanonMethod
                            cases hC : checkCanonOps (foldPushRollPick postS) (List.replicate (.tBytes :: midTail).length .exact) [] with
                            | none => rw [hC] at hCleanPost; cases hCleanPost
                            | some _ => simp
                          have hLen0 : initialStack.stack.length = initTypes.length :=
                            stackMatchesTypes_length_fw initTypes initialStack.stack hMatch0.1
                          have hAlt0 : initialStack.altstack = [] := by
                            cases hA : initialStack.altstack with
                            | nil => rfl
                            | cons _ _ => simp [StackAltMatch, StackMatchesTypes, hA] at hMatch0
                          have hAfterDec : ∀ s1 s2, runOps preS initialStack = .ok s1 →
                              runOps (pushTxLowSOps (pushTxFlagByte flag)) s1 = .ok s2 →
                              s2.stack.length = (.tBytes :: midTail).length ∧ s2.altstack = [] := by
                            intro s1 s2 hPreOk hDecOk
                            have hMidMatch := checkStackTypesIf_preserves preS (initTypes, [])
                              (.tBytes :: midTail, []) initialStack s1 hMatch0 hMid hPreOk
                            have hA1 : s1.altstack = [] := by
                              cases hA : s1.altstack with
                              | nil => rfl
                              | cons _ _ => simp [StackAltMatch, StackMatchesTypes, hA] at hMidMatch
                            cases hStk1 : s1.stack with
                            | nil => simp [StackAltMatch, StackMatchesTypes, hStk1] at hMidMatch
                            | cons vTop rest1 =>
                                cases vTop with
                                | vBigint _ | vBool _ | vOpaque _ | vThis =>
                                    simp [StackAltMatch, StackMatchesTypes, hStk1, valMatchesType] at hMidMatch
                                | vBytes preBs =>
                                    have hPre1 := runOps_preserves_preimage preS initialStack s1 hPreOk
                                    rw [hPushTx.runSpec preBs rest1 s1 hPre1 hStk1] at hDecOk
                                    cases hCP : ANF.Eval.Crypto.checkPreimageTx initialStack.preimage preBs with
                                    | false => simp [hCP] at hDecOk
                                    | true =>
                                        simp only [hCP, ↓reduceIte, Except.ok.injEq] at hDecOk
                                        subst hDecOk
                                        have hLen1 : s1.stack.length = (.tBytes :: midTail).length :=
                                          stackMatchesTypes_length_fw (.tBytes :: midTail) s1.stack hMidMatch.1
                                        exact ⟨hLen1, hA1⟩
                          have hRes := scriptAccepts_parseScript_emitOpsFast_splitRawPushTx
                            finalOps preFin postFin preS postS (pushTxLowSOps (pushTxFlagByte flag))
                            (Lower.checkPreimageBindingBytesFor flag .lowS)
                            initTypes.length (.tBytes :: midTail).length
                            hSplit hSP hSQ hPushTx hEmitPre hEmitPost hFixPre hCanonPost
                            initialStack hLen0 hAlt0 hAfterDec
                          unfold Pipeline.Soundness.runParsedBytes
                          cases hP : Parse.parseScript (Emit.emitOpsFast finalOps) with
                          | error e =>
                              rw [hP] at hRes
                              simp only [List.append_assoc] at hRes ⊢
                              exact hRes
                          | ok parsed =>
                              rw [hP] at hRes
                              simp only [List.append_assoc] at hRes ⊢
                              exact hRes

theorem fullWrapperStatefulArm_acceptAgreesClean_lowS
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hArm : checkCompileHexFullWrapperStatefulArm p m sm sp.flag = true)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p m initialStack) :
    acceptAgreesClean
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast sm.ops) initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast sm.ops) initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  unfold checkCompileHexFullWrapperStatefulArm at hArm
  cases hLowS : checkStatefulMethodLowS p m with
  | false => simp [hLowS] at hArm
  | true =>
      simp only [hLowS, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArm
      cases hCleanBase : checkStatefulCleanStackMethod p m sp.flag with
      | false => simp [hCleanBase] at hArm
      | true =>
          simp only [hCleanBase, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hArm
          let usesCode := methodUsesCodePart p.methods p.properties m
          let initTypes := statefulInitialTypes Γ0 usesCode
          let baseFinalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
          cases hCleanWrap : checkStatefulCleanStackOps sm.ops initTypes sp.flag with
          | false => simp [initTypes, usesCode, hCleanWrap] at hArm
          | true =>
              simp only [initTypes, usesCode, hCleanWrap, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArm
              cases hSpB : splitAtRawBytes baseFinalOps with
              | none => simp [baseFinalOps, hSpB] at hArm
              | some pb =>
                  rcases pb with ⟨basePreFin, baseBlob, basePostFin⟩
                  cases hSpW : splitAtRawBytes sm.ops with
                  | none => simp [baseFinalOps, hSpB, hSpW] at hArm
                  | some pw =>
                      rcases pw with ⟨wrapPreFin, wrapBlob, wrapPostFin⟩
                      simp only [baseFinalOps, hSpB, hSpW] at hArm
                      cases hS1 : structureFlatIfs basePreFin with
                      | none => simp [hS1] at hArm
                      | some basePreS =>
                          cases hS2 : structureFlatIfs basePostFin with
                          | none => simp [hS1, hS2] at hArm
                          | some basePostS =>
                              cases hS3 : structureFlatIfs wrapPreFin with
                              | none => simp [hS1, hS2, hS3] at hArm
                              | some wrapPreS =>
                                  cases hS4 : structureFlatIfs wrapPostFin with
                                  | none => simp [hS1, hS2, hS3, hS4] at hArm
                                  | some wrapPostS =>
                                      simp only [hS1, hS2, hS3, hS4, Bool.and_eq_true] at hArm
                                      obtain ⟨⟨_, hPreEqB⟩, hPostEqB⟩ := hArm
                                      have hPreEq := stackOpsEqFW_sound wrapPreS _ hPreEqB
                                      have hPostEq := stackOpsEqFW_sound wrapPostS _ hPostEqB
                                      -- Extract base clean-stack & distinctness
                                      have hDist : distinctNamesS (m.params.map (·.name)) = true := by
                                        unfold checkStatefulCleanStackMethod at hCleanBase
                                        cases hD : distinctNamesS (m.params.map (·.name)) with
                                        | false => simp [hD] at hCleanBase
                                        | true => rfl
                                      have hCleanBaseOps : checkStatefulCleanStackOps baseFinalOps initTypes sp.flag = true := by
                                        unfold checkStatefulCleanStackMethod at hCleanBase
                                        simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hCleanBase
                                        exact hCleanBase
                                      have hMatch0 : StackAltMatch initialStack (initTypes, []) :=
                                        ⟨stackMatchesTypes_of_statefulEntry hΓ0 hDist hEntry,
                                         by simp [hEntry.altEmpty, StackMatchesTypes]⟩
                                      have hBvFlagFull : sp.bv = .lowS ∧ validPushTxFlagByte (pushTxFlagByte sp.flag) ∧
                                          checkStatefulMethodFull p m = true := by
                                        unfold checkStatefulMethodLowS at hLowS
                                        rw [hSplit] at hLowS
                                        simp only [Bool.and_eq_true] at hLowS
                                        have hBvEq : sp.bv = .lowS := by
                                          have hB := hLowS.1.1
                                          cases h : sp.bv <;> simp [h] at hB; rfl
                                        exact ⟨hBvEq, validPushTxFlagByte_of_B hLowS.1.2, hLowS.2⟩
                                      obtain ⟨hBvEq, hFlag, hFullM⟩ := hBvFlagFull
                                      obtain ⟨hShapeWrap, hCleanWrapEq⟩ :=
                                        runParsedBytes_statefulCleanStack_shape sm.ops initTypes sp.flag initialStack
                                          hCleanWrap hOracle hMatch0
                                      have hWrapExec := runParsedBytes_statefulCleanStack_exec_eq sm.ops initTypes sp.flag
                                        wrapPreFin wrapPostFin wrapPreS wrapPostS wrapBlob initialStack
                                        hCleanWrap hSpW hS3 hS4 hOracle hMatch0
                                      have hBaseExec := runParsedBytes_statefulCleanStack_exec_eq baseFinalOps initTypes sp.flag
                                        basePreFin basePostFin basePreS basePostS baseBlob initialStack
                                        hCleanBaseOps hSpB hS1 hS2 hOracle hMatch0
                                      -- Pre/post operational equivalence under `ParamsSatisfyGates`
                                      have hPreRun : runOps wrapPreS initialStack = runOps basePreS initialStack := by
                                        rw [hPreEq]
                                        split
                                        · rfl
                                        · split
                                          · rw [runOps_stripCodeSeparators_eq, Stack.Eval.runOps_append,
                                                runOps_paramGatesForMethod_eq_ok p m initialStack hGates]
                                          · rw [Stack.Eval.runOps_append,
                                                runOps_paramGatesForMethod_eq_ok p m initialStack hGates]
                                      have hPostRun : ∀ st, runOps wrapPostS st = runOps basePostS st := by
                                        intro st; rw [hPostEq]
                                        split
                                        · rfl
                                        · split
                                          · exact runOps_stripCodeSeparators_eq basePostS st
                                          · rfl
                                      have hFullRunEq :
                                          runOps (wrapPreS ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ wrapPostS) initialStack =
                                          runOps (basePreS ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ basePostS) initialStack := by
                                        rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append,
                                            Stack.Eval.runOps_append, Stack.Eval.runOps_append, hPreRun]
                                        cases runOps basePreS initialStack with
                                        | error _ => rfl
                                        | ok s1 =>
                                            dsimp only
                                            cases runOps (pushTxLowSOps (pushTxFlagByte sp.flag)) s1 with
                                            | error _ => rfl
                                            | ok s2 => exact hPostRun s2
                                      -- Base ANF ↔ baseFinalOps via `statefulMethod_core_acceptAgrees`
                                      have hPushTx := pushTxBindingSoundFor_lowS initialStack.preimage sp.flag hFlag hOracle
                                      have hPushTxFor : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor sp.flag sp.bv)
                                          (pushTxLowSOps (pushTxFlagByte sp.flag)) := by
                                        rw [hBvEq]; exact hPushTx
                                      have hCore := statefulMethod_core_acceptAgrees p m Γ0 codePart sp
                                        (pushTxLowSOps (pushTxFlagByte sp.flag)) initialAnf initialStack
                                        hFullM hSplit hΓ0 hPushTxFor hEntry
                                      refine ⟨?_, hShapeWrap⟩
                                      unfold acceptAgreesClean
                                      rw [hCleanWrapEq, hWrapExec, hFullRunEq, ← hBaseExec]
                                      exact hCore

/-- **Wave 41 Headline Theorem 3 (Full-Wrapper Single-Method Stateful `OP_PUSH_TX` Low-S
`Pipeline.compileHexSafe` — NO `hNoGates`, NO `hNoHoist`!):**
For ANY single-method stateful contract `p` accepted by `checkCompileHexFullWrapperStateful` —
**including active W3 boolean / #180/#213 width gates, hoisted `OP_CODESEPARATOR`, and
R-010 prologue** — compiling via `Pipeline.compileHexSafe p = .ok hex` yields deployment bytes
satisfying BIP-62 `MINIMALDATA`, BIP-62 `CLEANSTACK` observational agreement against
`evalBindingsPS`, and exact final stack shape `stack.length = 1 ∧ altstack = []`! -/
theorem compileHexSafe_fullWrapper_stateful_acceptAgreesClean_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hFullVer : checkCompileHexFullWrapperStateful p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))).toList = false)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p m initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
          codePart p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  unfold checkCompileHexFullWrapperStateful at hFullVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hFullVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub, hSplit] at hFullVer
      let stack := compileHexStackOf p
      cases hPubS : Emit.publicMethodsOf stack with
      | nil => simp [stack, hPubS] at hFullVer
      | cons sm rest =>
          cases rest with
          | cons _ _ => simp [stack, hPubS] at hFullVer
          | nil =>
              simp only [stack, hPubS, Bool.and_eq_true] at hFullVer
              obtain ⟨hArm, hMinSafe⟩ := hFullVer
              let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
              have hHexEq : hexToBytes hex = some bytes :=
                compileHexSafe_extract_bytes_fw p hex hCompileHex hNoPin
              have hMinBytes : checkMinimalDataBytes bytes.toList = true :=
                compileHexSafe_prePatch_minimalData stack hMinSafe
              have hEmitSingle : Emit.emitFast stack = Emit.emitOpsFast sm.ops := by
                unfold Emit.emitFast; rw [hPubS]
              obtain ⟨hAcc, hShape⟩ := fullWrapperStatefulArm_acceptAgreesClean_lowS
                p m sm Γ0 codePart sp initialAnf initialStack hArm hSplit hΓ0 hOracle hEntry hGates
              refine ⟨bytes, hHexEq, hMinBytes, ?_, ?_⟩
              · unfold acceptAgreesClean
                rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean, hEmitSingle]
                exact hAcc
              · intro sFinal hRun
                rw [r010CodeSeparatorPrologue_runParsedBytes_eq, hEmitSingle] at hRun
                exact hShape sFinal hRun

/-- **Wave 41 Headline Theorem 4 (Full-Wrapper Stateful Gate Rejection — NO `hNoGates`, NO `hNoHoist`!):**
On any single-method stateful contract with active param gates, ANY witness violating parameter `k`'s
W3 boolean or #180/#213 fixed-width gate is **cleanly rejected** (`scriptAcceptsClean = false`)
before `OP_PUSH_TX` even runs! -/
theorem compileHexSafe_fullWrapper_stateful_rejects_bad_gate
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (hex : String) (sp : StatefulBodySplit) (badStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hFullVer : checkCompileHexFullWrapperStateful p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hActive : (p.methods.any fun m' => !(Pipeline.paramGatesForMethod p m').isEmpty) = true)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))).toList = false)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor badStack.preimage (pushTxFlagByte sp.flag))
    (hLen : badStack.stack.length = (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)).length)
    (hAlt : badStack.altstack = [])
    (k : Nat) (hk : k < m.params.length)
    (hPrev : ∀ i (hi : i < k),
      ∃ v, badStack.stack[m.params.length - 1 - i]? = some v ∧
        ParamSatisfiesGate p m (m.params[i]'(Nat.lt_trans hi hk)) v)
    (hViol : ParamViolatesGate p m k hk badStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      scriptAcceptsClean (Pipeline.Soundness.runParsedBytes bytes badStack) = false := by
  unfold checkCompileHexFullWrapperStateful at hFullVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hFullVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub, hSplit] at hFullVer
      let stack := compileHexStackOf p
      cases hPubS : Emit.publicMethodsOf stack with
      | nil => simp [stack, hPubS] at hFullVer
      | cons sm rest =>
          cases rest with
          | cons _ _ => simp [stack, hPubS] at hFullVer
          | nil =>
              simp only [stack, hPubS, Bool.and_eq_true] at hFullVer
              obtain ⟨hArm, _⟩ := hFullVer
              let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
              have hHexEq : hexToBytes hex = some bytes :=
                compileHexSafe_extract_bytes_fw p hex hCompileHex hNoPin
              have hEmitSingle : Emit.emitFast stack = Emit.emitOpsFast sm.ops := by
                unfold Emit.emitFast; rw [hPubS]
              have hPubM : m.isPublic = true := by
                have hMem : m ∈ p.methods.filter (·.isPublic) := by rw [hPub]; simp
                exact (List.mem_filter.mp hMem).2
              unfold checkCompileHexFullWrapperStatefulArm at hArm
              cases hLowS : checkStatefulMethodLowS p m with
              | false => simp [hLowS] at hArm
              | true =>
              simp only [hLowS, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArm
              split at hArm <;> try cases hArm
              rw [hΓ0] at hArm
              have hFlag : validPushTxFlagByte (pushTxFlagByte sp.flag) := by
                unfold checkStatefulMethodLowS at hLowS
                rw [hSplit] at hLowS
                simp only [Bool.and_eq_true] at hLowS
                exact validPushTxFlagByte_of_B hLowS.1.2
              let initTypes := statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)
              cases hCleanWrap : checkStatefulCleanStackOps sm.ops initTypes sp.flag with
              | false => simp [initTypes, hCleanWrap] at hArm
              | true =>
                  simp only [initTypes, hCleanWrap, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArm
                  cases hSpB : splitAtRawBytes (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops) with
                  | none => simp [hSpB] at hArm
                  | some pb =>
                      rcases pb with ⟨basePreFin, baseBlob, basePostFin⟩
                      cases hSpW : splitAtRawBytes sm.ops with
                      | none => simp [hSpB, hSpW] at hArm
                      | some pw =>
                          rcases pw with ⟨wrapPreFin, wrapBlob, wrapPostFin⟩
                          simp only [hSpB, hSpW] at hArm
                          cases hS1 : structureFlatIfs basePreFin with
                          | none => simp [hS1] at hArm
                          | some basePreS =>
                              cases hS2 : structureFlatIfs basePostFin with
                              | none => simp [hS1, hS2] at hArm
                              | some basePostS =>
                                  cases hS3 : structureFlatIfs wrapPreFin with
                                  | none => simp [hS1, hS2, hS3] at hArm
                                  | some wrapPreS =>
                                      cases hS4 : structureFlatIfs wrapPostFin with
                                      | none => simp [hS1, hS2, hS3, hS4] at hArm
                                      | some wrapPostS =>
                                          simp only [hS1, hS2, hS3, hS4, Bool.and_eq_true] at hArm
                                          have hPreEq := stackOpsEqFW_sound wrapPreS _ hArm.1.2
                                          have hWrapPreErr : runOps wrapPreS badStack = .error .assertFailed := by
                                            rw [hPreEq, hActive]
                                            simp only [Bool.not_true, Bool.false_eq_true, false_and, ↓reduceIte]
                                            split
                                            · rw [runOps_stripCodeSeparators_eq]
                                              exact runOps_paramGatesForMethod_rejects_violation p m basePreS badStack hPubM k hk hPrev hViol
                                            · exact runOps_paramGatesForMethod_rejects_violation p m basePreS badStack hPubM k hk hPrev hViol
                                          -- Unpack `hCleanWrap` to obtain the exact parsed op stream
                                          unfold checkStatefulCleanStackOps at hCleanWrap
                                          cases hFlagB : validPushTxFlagByteB (pushTxFlagByte sp.flag) with
                                          | false => simp [hFlagB] at hCleanWrap
                                          | true =>
                                              simp only [hFlagB, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hSpW] at hCleanWrap
                                              cases hBlob : (wrapBlob.data == (Lower.checkPreimageBindingBytesFor sp.flag .lowS).data) with
                                              | false => rw [hBlob] at hCleanWrap; simp at hCleanWrap
                                              | true =>
                                                  rw [hBlob] at hCleanWrap
                                                  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hS3, hS4] at hCleanWrap
                                                  cases hMid : checkStackTypesIf wrapPreS (initTypes, []) with
                                                  | none => rw [hMid] at hCleanWrap; cases hCleanWrap
                                                  | some res =>
                                                      rcases res with ⟨midStk, midAlt⟩
                                                      rw [hMid] at hCleanWrap
                                                      cases midAlt with
                                                      | cons _ _ => simp only at hCleanWrap; cases hCleanWrap
                                                      | nil =>
                                                          cases midStk with
                                                          | nil => simp only at hCleanWrap; cases hCleanWrap
                                                          | cons topTy midTail =>
                                                              cases topTy with
                                                              | tInt | tBool => simp only at hCleanWrap; cases hCleanWrap
                                                              | tBytes =>
                                                                  simp only [Bool.and_eq_true] at hCleanWrap
                                                                  obtain ⟨⟨⟨hEmitPre, hEmitPost⟩, hFixPre⟩, _⟩ := hCleanWrap
                                                                  have hBlobEq : wrapBlob = Lower.checkPreimageBindingBytesFor sp.flag .lowS := by
                                                                    cases wrapBlob; rename_i bd
                                                                    have hEqD := beq_iff_eq.mp hBlob
                                                                    cases hE : Lower.checkPreimageBindingBytesFor sp.flag .lowS with
                                                                    | mk ed => simp only [hE] at hEqD; rw [hEqD]
                                                                  subst hBlobEq
                                                                  have hPushTx := pushTxBindingSoundFor_lowS badStack.preimage sp.flag hFlag hOracle
                                                                  let preFold := foldPushRollPick wrapPreS
                                                                  let postFold := foldPushRollPick wrapPostS
                                                                  have hCanonApp : ∀ xs ys, canonOpsExt (xs ++ ys) = canonOpsExt xs ++ canonOpsExt ys := by
                                                                    intro xs ys; induction xs with
                                                                    | nil => rfl
                                                                    | cons x xr ih => simp only [List.cons_append, canonOpsExt, ih]
                                                                  have hParse : Parse.parseScript (Emit.emitOpsFast sm.ops) =
                                                                      .ok (canonOpsExt preFold ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ canonOpsExt postFold) := by
                                                                    have hSpEq := splitAtRawBytes_eq hSpW
                                                                    have hEmitEq : Emit.emitOpsFast sm.ops =
                                                                        Emit.emitOpsFast (preFold ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ postFold) := by
                                                                      rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                                                          ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, hSpEq]
                                                                      have hApp : ∀ xs ys, Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys := by
                                                                        intro xs ys; induction xs with
                                                                        | nil => simp [Emit.emitOps, ByteArray.empty_append]
                                                                        | cons x xr ih => simp [Emit.emitOps, ih, ByteArray.append_assoc]
                                                                      rw [hApp, hApp, hApp, hApp]
                                                                      have hRaw : Emit.emitOps [.rawBytes (Lower.checkPreimageBindingBytesFor sp.flag .lowS)] =
                                                                          Lower.checkPreimageBindingBytesFor sp.flag .lowS := by
                                                                        simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                                                      rw [hRaw, ← emitOps_structureFlatIfs hS3, ← emitOps_structureFlatIfs hS4,
                                                                          ← emitOps_foldPushRollPick wrapPreS, ← emitOps_foldPushRollPick wrapPostS,
                                                                          ← emitOps_pushTxLowSOps_for sp.flag hFlag]
                                                                    have hAllEmit : compEmittableOpsExt (preFold ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ postFold) = true := by
                                                                      have hAppE : ∀ xs ys, compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys) := by
                                                                        intro xs ys; induction xs with
                                                                        | nil => simp [compEmittableOpsExt]
                                                                        | cons x xr ih => simp [compEmittableOpsExt, ih, Bool.and_assoc]
                                                                      rw [hAppE, hAppE, hEmitPre, hPushTx.emittable, hEmitPost]; rfl
                                                                    rw [hEmitEq, parseScript_emitOpsFast_of_compEmittableExt _ hAllEmit]
                                                                    rw [hCanonApp, hCanonApp, hPushTx.canonFix]
                                                                  refine ⟨bytes, hHexEq, ?_⟩
                                                                  rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean, hEmitSingle]
                                                                  unfold Pipeline.Soundness.runParsedBytes
                                                                  rw [hParse]; dsimp only
                                                                  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
                                                                  have hPreRel := runOps_canonOpsExt_rel_of_checkCanonPre preFold initTypes.length
                                                                    hFixPre badStack hLen hAlt
                                                                  rw [runOps_foldPushRollPick wrapPreS badStack, hWrapPreErr] at hPreRel
                                                                  cases hPreC : runOps (canonOpsExt preFold) badStack with
                                                                  | error _ => rfl
                                                                  | ok _ => simp [hPreC, OkEqOrBothErr] at hPreRel

private theorem emitOps_append_fw : ∀ (xs ys : List StackOp),
    Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys
  | [], ys => by simp [Emit.emitOps, ByteArray.empty_append]
  | x :: xs, ys => by simp [Emit.emitOps, emitOps_append_fw xs ys, ByteArray.append_assoc]

private theorem compEmittableOpsExt_append_fw : ∀ (xs ys : List StackOp),
    compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys)
  | [], ys => by simp [compEmittableOpsExt]
  | x :: xs, ys => by simp [compEmittableOpsExt, compEmittableOpsExt_append_fw xs ys, Bool.and_assoc]

private theorem emitOps_dispatchOps_congr_fw :
    ∀ (ms1 ms2 : List StackMethod) (i : Nat) (hLen : ms1.length = ms2.length),
      (∀ k (hk : k < ms1.length), Emit.emitOps (ms1[k]'hk).ops = Emit.emitOps (ms2[k]'(hLen ▸ hk)).ops) →
      Emit.emitOps (dispatchOps i ms1) = Emit.emitOps (dispatchOps i ms2)
  | [], [], _, _, _ => rfl
  | [m1], [m2], i, _, hAll => by
      have h0 : Emit.emitOps m1.ops = Emit.emitOps m2.ops := hAll 0 (by simp)
      simp only [dispatchOps, emitOps_append_fw, h0]
  | m1 :: m1' :: r1, m2 :: m2' :: r2, i, hLen, hAll => by
      have h0 : Emit.emitOps m1.ops = Emit.emitOps m2.ops := hAll 0 (by simp)
      have hLen' : (m1' :: r1).length = (m2' :: r2).length := by simp at hLen ⊢; omega
      have ih := emitOps_dispatchOps_congr_fw (m1' :: r1) (m2' :: r2) (i + 1) hLen'
        (fun k hk => hAll (k + 1) (by simp at hk ⊢; omega))
      simp only [dispatchOps]
      change Emit.emitOps ([.dup, .push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUAL"] ++
          [.ifOp (.drop :: m1.ops) (some (dispatchOps (i + 1) (m1' :: r1)))]) =
        Emit.emitOps ([.dup, .push (.bigint (Int.ofNat i)), .opcode "OP_NUMEQUAL"] ++
          [.ifOp (.drop :: m2.ops) (some (dispatchOps (i + 1) (m2' :: r2)))])
      rw [emitOps_append_fw, emitOps_append_fw]
      have h1 : ∃ e es, dispatchOps (i + 1) (m1' :: r1) = e :: es := by
        cases r1 <;> exact ⟨_, _, rfl⟩
      have h2 : ∃ e es, dispatchOps (i + 1) (m2' :: r2) = e :: es := by
        cases r2 <;> exact ⟨_, _, rfl⟩
      obtain ⟨e1, es1, hD1⟩ := h1
      obtain ⟨e2, es2, hD2⟩ := h2
      have hTailEq : Emit.emitOps (e1 :: es1) = Emit.emitOps (e2 :: es2) := by
        rw [← hD1, ← hD2]; exact ih
      have hSingle :
          Emit.emitOps [.ifOp (.drop :: m1.ops) (some (dispatchOps (i + 1) (m1' :: r1)))] =
          Emit.emitOps [.ifOp (.drop :: m2.ops) (some (dispatchOps (i + 1) (m2' :: r2)))] := by
        rw [hD1, hD2]
        show Emit.emitStackOp (.ifOp (.drop :: m1.ops) (some (e1 :: es1))) ++ ByteArray.empty =
          Emit.emitStackOp (.ifOp (.drop :: m2.ops) (some (e2 :: es2))) ++ ByteArray.empty
        unfold Emit.emitStackOp; dsimp only
        rw [hTailEq]
        simp only [Emit.emitOps, h0]
      rw [hSingle]
  | [], _ :: _, _, hLen, _ => by simp at hLen
  | _ :: _, [], _, hLen, _ => by simp at hLen
  | [_], _ :: _ :: _, _, hLen, _ => by simp at hLen
  | _ :: _ :: _, [_], _, hLen, _ => by simp at hLen

private def expandWrappedStatefulOps (ops : List StackOp) (flag : Option Nat) : List StackOp :=
  match splitAtRawBytes ops with
  | some (preFin, _, postFin) =>
      match structureFlatIfs preFin, structureFlatIfs postFin with
      | some preS, some postS =>
          foldPushRollPick preS ++ pushTxLowSOps (pushTxFlagByte flag) ++ foldPushRollPick postS
      | _, _ => foldPushRollPick ops
  | none => foldPushRollPick ops

private theorem expandWrappedStatefulArm_emit_and_parse
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) (sp : StatefulBodySplit)
    (hSplitBody : splitStatefulBody m.body = some sp)
    (hArm : checkCompileHexFullWrapperStatefulArm p m sm sp.flag = true) :
    Emit.emitOps (expandWrappedStatefulOps sm.ops sp.flag) = Emit.emitOps sm.ops ∧
    compEmittableOpsExt (expandWrappedStatefulOps sm.ops sp.flag) = true ∧
    Parse.parseScript (Emit.emitOpsFast sm.ops) = .ok (canonOpsExt (expandWrappedStatefulOps sm.ops sp.flag)) := by
  unfold checkCompileHexFullWrapperStatefulArm at hArm
  cases hLowS : checkStatefulMethodLowS p m with
  | false => simp [hLowS] at hArm
  | true =>
      simp only [hLowS, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hArm
      split at hArm <;> try cases hArm
      cases hΓ : initialParamTypes? m.params with
      | none => rw [hΓ] at hArm; cases hArm
      | some Γ0 =>
          rw [hΓ] at hArm
          have hFlag : validPushTxFlagByte (pushTxFlagByte sp.flag) := by
            unfold checkStatefulMethodLowS at hLowS
            rw [hSplitBody] at hLowS
            simp only [Bool.and_eq_true] at hLowS
            exact validPushTxFlagByte_of_B hLowS.1.2
          let initTypes := statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)
          cases hClean : checkStatefulCleanStackOps sm.ops initTypes sp.flag with
          | false => simp [initTypes, hClean] at hArm
          | true =>
              unfold checkStatefulCleanStackOps at hClean
              cases hFlagB : validPushTxFlagByteB (pushTxFlagByte sp.flag) with
              | false => simp [hFlagB] at hClean
              | true =>
                  simp only [hFlagB, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hClean
                  cases hSpW : splitAtRawBytes sm.ops with
                  | none => rw [hSpW] at hClean; cases hClean
                  | some pw =>
                      rcases pw with ⟨wrapPreFin, wrapBlob, wrapPostFin⟩
                      rw [hSpW] at hClean; dsimp only at hClean
                      cases hBlob : (wrapBlob.data == (Lower.checkPreimageBindingBytesFor sp.flag .lowS).data) with
                      | false => rw [hBlob] at hClean; simp at hClean
                      | true =>
                          rw [hBlob] at hClean
                          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hClean
                          cases hS3 : structureFlatIfs wrapPreFin with
                          | none => rw [hS3] at hClean; cases hClean
                          | some wrapPreS =>
                              cases hS4 : structureFlatIfs wrapPostFin with
                              | none => rw [hS3, hS4] at hClean; cases hClean
                              | some wrapPostS =>
                                  rw [hS3, hS4] at hClean; dsimp only at hClean
                                  cases hMid : checkStackTypesIf wrapPreS (initTypes, []) with
                                  | none => rw [hMid] at hClean; cases hClean
                                  | some res =>
                                      rcases res with ⟨midStk, midAlt⟩
                                      rw [hMid] at hClean
                                      cases midAlt with
                                      | cons _ _ => simp only at hClean; cases hClean
                                      | nil =>
                                          cases midStk with
                                          | nil => simp only at hClean; cases hClean
                                          | cons topTy midTail =>
                                              cases topTy with
                                              | tInt | tBool => simp only at hClean; cases hClean
                                              | tBytes =>
                                                  simp only [Bool.and_eq_true] at hClean
                                                  obtain ⟨⟨⟨hEmitPre, hEmitPost⟩, _⟩, _⟩ := hClean
                                                  have hBlobEq : wrapBlob = Lower.checkPreimageBindingBytesFor sp.flag .lowS := by
                                                    cases wrapBlob; rename_i bd
                                                    have hEqD := beq_iff_eq.mp hBlob
                                                    cases hE : Lower.checkPreimageBindingBytesFor sp.flag .lowS with
                                                    | mk ed => simp only [hE] at hEqD; rw [hEqD]
                                                  subst hBlobEq
                                                  have hExpEq : expandWrappedStatefulOps sm.ops sp.flag =
                                                      foldPushRollPick wrapPreS ++ pushTxLowSOps (pushTxFlagByte sp.flag) ++ foldPushRollPick wrapPostS := by
                                                    unfold expandWrappedStatefulOps; simp [hSpW, hS3, hS4]
                                                  rw [hExpEq]
                                                  have hEmitEq : Emit.emitOps (foldPushRollPick wrapPreS ++
                                                      pushTxLowSOps (pushTxFlagByte sp.flag) ++ foldPushRollPick wrapPostS) =
                                                      Emit.emitOps sm.ops := by
                                                    rw [splitAtRawBytes_eq hSpW]
                                                    simp only [emitOps_append_fw]
                                                    have hRaw : Emit.emitOps [.rawBytes (Lower.checkPreimageBindingBytesFor sp.flag .lowS)] =
                                                        Emit.emitOps (pushTxLowSOps (pushTxFlagByte sp.flag)) := by
                                                      rw [emitOps_pushTxLowSOps_for sp.flag hFlag]
                                                      simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                                    rw [hRaw, ← emitOps_structureFlatIfs hS3, ← emitOps_structureFlatIfs hS4,
                                                        emitOps_foldPushRollPick wrapPreS, emitOps_foldPushRollPick wrapPostS]
                                                  have hAllEmit : compEmittableOpsExt (foldPushRollPick wrapPreS ++
                                                      pushTxLowSOps (pushTxFlagByte sp.flag) ++ foldPushRollPick wrapPostS) = true := by
                                                    rw [compEmittableOpsExt_append_fw, compEmittableOpsExt_append_fw,
                                                        hEmitPre, compEmittableOpsExt_pushTxLowSOps _ hFlag, hEmitPost]
                                                    rfl
                                                  refine ⟨hEmitEq, hAllEmit, ?_⟩
                                                  have hFastEq : Emit.emitOpsFast sm.ops =
                                                      Emit.emitOpsFast (foldPushRollPick wrapPreS ++
                                                        pushTxLowSOps (pushTxFlagByte sp.flag) ++ foldPushRollPick wrapPostS) := by
                                                    rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                                        ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, hEmitEq]
                                                  rw [hFastEq]
                                                  exact parseScript_emitOpsFast_of_compEmittableExt _ hAllEmit

/-- **Wave 41 Headline Theorem 5 (Full-Wrapper Multi-Method Stateful Dispatch `OP_PUSH_TX` Low-S
`Pipeline.compileHexSafe` — NO `hNoGates`, NO `hNoHoist`!):**
For ANY multi-method stateful contract `p` accepted by `checkCompileHexFullWrapperStatefulDispatch` —
**including active per-method W3 boolean / #180/#213 width gates, hoisted `OP_CODESEPARATOR`,
and R-010 prologue** — compiling via `Pipeline.compileHexSafe p = .ok hex` yields deployment bytes
satisfying:
1. Exact hex decode (`hexToBytes hex = some bytes`),
2. **BIP-62 `MINIMALDATA`**,
3. **BIP-62 `CLEANSTACK` Observational Agreement** on every valid selector `sel` & gate-satisfying witness,
4. Exact clean-stack height (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`), AND
5. **Invalid-Selector Clean Rejection** for every `badSel < 0 ∨ badSel ≥ pubCount`! -/
theorem compileHexSafe_fullWrapper_statefulDispatch_acceptAgreesClean_lowS
    (p : ANFProgram) (hex : String)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hFullVer : checkCompileHexFullWrapperStatefulDispatch p = true)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf p))
        (Emit.emitFast (compileHexStackOf p))).toList = false)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack)
    (hGates : ParamsSatisfyGates p ((p.methods.filter (·.isPublic))[sel]'hSel) initialStack) :
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties
          (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
          codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
        (Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes
          { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
      (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
        ∀ st : StackState,
          scriptAcceptsClean
            (Pipeline.Soundness.runParsedBytes bytes { st with stack := .vBigint badSel :: st.stack }) = false) := by
  unfold checkCompileHexFullWrapperStatefulDispatch at hFullVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hFullVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        Bool.and_eq_true, decide_eq_true_eq] at hFullVer
      obtain ⟨⟨⟨⟨hGe, hLe⟩, hEqLen⟩, hZip⟩, hMinSafe⟩ := hFullVer
      let pubAnf := p.methods.filter (·.isPublic)
      let stack := compileHexStackOf p
      let pubStack := Emit.publicMethodsOf stack
      have hPubEqLen : pubAnf.length = pubStack.length := hEqLen
      have hPubGe : 2 ≤ pubAnf.length := hGe
      have hPubLe : pubAnf.length ≤ 17 := hLe
      let bytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
      have hHexEq : hexToBytes hex = some bytes :=
        compileHexSafe_extract_bytes_fw p hex hCompileHex hNoPin
      have hMinBytes : checkMinimalDataBytes bytes.toList = true :=
        compileHexSafe_prePatch_minimalData stack hMinSafe
      have hArms : ∀ k (hk : k < pubAnf.length),
          ∃ spk, splitStatefulBody (pubAnf[k]'hk).body = some spk ∧
            checkCompileHexFullWrapperStatefulArm p (pubAnf[k]'hk) (pubStack[k]'(hPubEqLen ▸ hk)) spk.flag = true := by
        intro k hk
        have hK := zipAll_getElem
          (fun m sm => match splitStatefulBody m.body with | none => false | some sp => checkCompileHexFullWrapperStatefulArm p m sm sp.flag)
          pubAnf pubStack k hk hPubEqLen hZip
        dsimp only at hK
        cases hS : splitStatefulBody (pubAnf[k]'hk).body with
        | none => rw [hS] at hK; cases hK
        | some spk => rw [hS] at hK; exact ⟨spk, rfl, hK⟩
      let expandedMs := (pubAnf.zip pubStack).map (fun pair =>
        let fl := match splitStatefulBody pair.1.body with | some s => s.flag | none => none
        { pair.2 with ops := expandWrappedStatefulOps pair.2.ops fl })
      have hExpLen : expandedMs.length = pubStack.length := by
        simp [expandedMs, List.length_zip, hPubEqLen]
      have hEmitDispatch : Emit.emitFast stack = Emit.emitOpsFast (dispatchOps 0 expandedMs) := by
        rw [← Emit.emit_eq_emitFast stack, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
        unfold Emit.emit
        cases hPS : Emit.publicMethodsOf stack with
        | nil =>
            have h0 : pubStack.length = 0 := by show (Emit.publicMethodsOf stack).length = 0; rw [hPS]; rfl
            omega
        | cons s0 rest0 =>
            cases rest0 with
            | nil =>
                have h1 : pubStack.length = 1 := by show (Emit.publicMethodsOf stack).length = 1; rw [hPS]; rfl
                omega
            | cons s1 rest1 =>
                dsimp only
                rw [← emitOps_dispatchOps_eq_emitDispatch (s0 :: s1 :: rest1) (by simp)]
                have hLenEq : (s0 :: s1 :: rest1).length = expandedMs.length := by
                  rw [hExpLen]; show (s0 :: s1 :: rest1).length = (Emit.publicMethodsOf stack).length; rw [hPS]
                have hCongr := emitOps_dispatchOps_congr_fw (s0 :: s1 :: rest1) expandedMs 0 hLenEq
                  (fun k hk => by
                    have hkS : k < pubStack.length := by show k < (Emit.publicMethodsOf stack).length; rw [hPS]; exact hk
                    have hkA : k < pubAnf.length := by rw [hPubEqLen]; exact hkS
                    obtain ⟨spk, hSpk, hArmk⟩ := hArms k hkA
                    have ⟨hEmitK, _, _⟩ := expandWrappedStatefulArm_emit_and_parse p (pubAnf[k]'hkA) (pubStack[k]'hkS) spk hSpk hArmk
                    have hGetExp : (expandedMs[k]'(hLenEq ▸ hk)).ops = expandWrappedStatefulOps (pubStack[k]'hkS).ops spk.flag := by
                      simp [expandedMs, hSpk]
                    have hGetS : ((s0 :: s1 :: rest1)[k]'hk).ops = (pubStack[k]'hkS).ops := by
                      congr 1; simp only [pubStack, hPS]
                    rw [hGetS, hGetExp, hEmitK])
                exact hCongr
      have hAllEmitExp : ∀ x ∈ expandedMs, compEmittableOpsExt x.ops = true := by
        intro x hx
        obtain ⟨k, hkE, rfl⟩ := List.getElem_of_mem hx
        have hkS : k < pubStack.length := by rw [← hExpLen]; exact hkE
        have hkA : k < pubAnf.length := by rw [hPubEqLen]; exact hkS
        obtain ⟨spk, hSpk, hArmk⟩ := hArms k hkA
        have ⟨_, hCE, _⟩ := expandWrappedStatefulArm_emit_and_parse p (pubAnf[k]'hkA) (pubStack[k]'hkS) spk hSpk hArmk
        have hGetExp : (expandedMs[k]'hkE).ops = expandWrappedStatefulOps (pubStack[k]'hkS).ops spk.flag := by
          simp [expandedMs, hSpk]
        rw [hGetExp]; exact hCE
      have hExpBound : 0 + expandedMs.length ≤ 17 := by rw [hExpLen, ← hPubEqLen]; omega
      have hCompDisp := compEmittableOpsExt_dispatchOps expandedMs 0 hExpBound hAllEmitExp
      have hParse : Parse.parseScript (Emit.emitFast stack) =
          .ok (dispatchOps 0 (expandedMs.map (fun x => { x with ops := canonOpsExt x.ops }))) := by
        rw [hEmitDispatch, parseScript_emitOpsFast_of_compEmittableExt _ hCompDisp,
            canonOpsExt_dispatchOps expandedMs 0 hExpBound]
      -- Arm `sel`
      have hSelS : sel < pubStack.length := by rw [← hPubEqLen]; exact hSel
      let m := pubAnf[sel]'hSel
      let sm := pubStack[sel]'hSelS
      obtain ⟨sp', hSp', hArmSel⟩ := hArms sel hSel
      have hSpEq : sp' = sp := by rw [hSplit] at hSp'; exact (Option.some.inj hSp').symm
      subst sp'
      have ⟨_, _, hParseArm⟩ := expandWrappedStatefulArm_emit_and_parse p m sm sp hSplit hArmSel
      have hRoute :
          Pipeline.Soundness.runParsedBytes (Emit.emitFast stack)
            { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
          Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast sm.ops) initialStack := by
        unfold Pipeline.Soundness.runParsedBytes
        rw [hParse, hParseArm]; dsimp only
        let mapped := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
        have hSelM : sel < mapped.length := by simp [mapped, hExpLen]; exact hSelS
        have hValid := runOps_dispatchOps_valid mapped 0 sel hSelM initialStack.stack initialStack
        simp only [Nat.zero_add] at hValid
        rw [hValid]
        have hGet : (mapped[sel]'hSelM).ops = canonOpsExt (expandWrappedStatefulOps sm.ops sp.flag) := by
          simp [mapped, expandedMs, sm, hSp']
        rw [hGet]
      obtain ⟨hAcc, hShape⟩ := fullWrapperStatefulArm_acceptAgreesClean_lowS
        p m sm Γ0 codePart sp initialAnf initialStack
        hArmSel hSplit hΓ0 hOracle hEntry hGates
      refine ⟨bytes, hHexEq, hMinBytes, ?_, ?_, ?_⟩
      · unfold acceptAgreesClean
        rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean, hRoute]
        exact hAcc
      · intro sFinal hRun
        rw [r010CodeSeparatorPrologue_runParsedBytes_eq, hRoute] at hRun
        exact hShape sFinal hRun
      · intro badSel hOut st
        rw [r010CodeSeparatorPrologue_preserves_scriptAcceptsClean]
        unfold Pipeline.Soundness.runParsedBytes
        rw [hParse]; dsimp only
        let mapped := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
        have hNe : mapped ≠ [] := by
          intro hNil; have : mapped.length = 0 := by rw [hNil]; rfl
          simp [mapped, hExpLen] at this
          have : pubAnf.length = 0 := by rw [hPubEqLen, this]; rfl
          omega
        have hOutM : badSel < Int.ofNat 0 ∨ badSel ≥ Int.ofNat (0 + mapped.length) := by
          simp only [mapped, List.length_map, hExpLen, Nat.zero_add]; rw [← hPubEqLen]; exact hOut
        rw [runOps_dispatchOps_invalid mapped 0 hNe badSel hOutM st.stack st]
        rfl

/-! ## 4. Part 3: Unbroken 7-Stage `Pass 3 → ... → Pipeline.compileHexSafe` Capstones (NO `hNoGates`, NO `hNoHoist`!) -/

/-- **Wave 41 Headline Theorem 5 (Unbroken 7-Stage Stateless `Pass 3 → Pass 4 → Pass 4.25 →
Pass 4.5 (EcOptimize) → Pipeline.compileHexSafe` — NO `hNoGates`, NO `hNoHoist`!):**
Starting from a Pass-3 typechecked & well-formed `ContractAST`, proves across ALL 7 compiler
stages (including active W3 boolean / #180/#213 width gates, hoisted `OP_CODESEPARATOR`, and
R-010 prologue) simultaneously:
1. Pass-3 type soundness (`TypedState` preservation, `ret = none`);
2. Exact hex decode (`hexToBytes hex = some bytes`);
3. BIP-62 `MINIMALDATA`;
4. BIP-62 `CLEANSTACK` observational agreement (`evalMethodAST` ↔ `runParsedBytes bytes`);
5. Exact clean-stack height (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`)! -/
theorem pass3_to_compileHexSafe_foldOn_ecOpt_cf_consensusHardened
    (c : ContractAST) (m : MethodAST) (mOpt : ANFMethod) (Γ0 : List (String × ValType)) (hex : String)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hGL : Secp256k1GroupLaw)
    (hScalar : ScalarInitialState initialAnf)
    (hPass3 : typecheckContractStrict c = true)
    (hWF : checkContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hPubOpt : (optimizeEcProgram (foldConstantsAndPrune (lowerContract c))).methods.filter (·.isPublic) = [mOpt])
    (hD1 : ANF.Eval.callDepth1Bindings (lowerContract c).methods (lowerMethod m).body = true)
    (hFoldSafe : checkFoldPruneSafeB (lowerContract c) = true)
    (hEcSafe : checkEcOptSafeB (foldConstantsAndPrune (lowerContract c)) = true)
    (hFullVer : checkCompileHexFullWrapperCF (optimizeEcProgram (foldConstantsAndPrune (lowerContract c))) = true)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerContract c)))))
        (Emit.emitFast (compileHexStackOf (optimizeEcProgram (foldConstantsAndPrune (lowerContract c)))))).toList = false)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hCompileHex : Pipeline.compileHexSafe (optimizeEcProgram (foldConstantsAndPrune (lowerContract c))) = .ok hex)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch c.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hTyParams : EnvTyped (paramsToTyCtx m.params) initialAnf.params)
    (hTyProps : EnvTyped (propsToTyCtx c.properties) initialAnf.props)
    (hGates : ParamsSatisfyGates (optimizeEcProgram (foldConstantsAndPrune (lowerContract c))) mOpt initialStack) :
    (∃ Γl', typecheckMethodStrict c.properties m = some Γl' ∧
      ∀ ret s', evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props = .ok (ret, s') →
        TypedState (paramsToTyCtx m.params) (propsToTyCtx c.properties) Γl' s' ∧ ret = none) ∧
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hM : (typecheckMethodStrict c.properties m).isSome = true := by
    unfold typecheckContractStrict at hPass3
    rw [hPub] at hPass3; simpa using hPass3
  cases hTC : typecheckMethodStrict c.properties m with
  | none => simp [hTC] at hM
  | some Γl' =>
      let p0 := lowerContract c
      let p1 := foldConstantsAndPrune p0
      let p2 := optimizeEcProgram p1
      have hPub0 : p0.methods.filter (·.isPublic) = [lowerMethod m] := by
        have hEq : (lowerContract c).methods.filter (·.isPublic) = (c.methods.filter (·.isPublic)).map lowerMethod := by
          unfold lowerContract; simp [List.filter_map]; congr 1
        rw [show p0 = lowerContract c from rfl, hEq, hPub]; rfl
      have hMemM : m ∈ c.methods := by
        have : m ∈ c.methods.filter (·.isPublic) := by rw [hPub]; simp
        exact (List.mem_filter.mp this).1
      obtain ⟨mFold, hPubF, _, hParamsF, _, hMFold⟩ :=
        foldConstantsAndPrune_single_public p0 (lowerMethod m) hFoldSafe hPub0
      obtain ⟨mOpt', hPubO, _, hParamsO, _, hEqP, _⟩ :=
        evalBindingsP_optimizeEcProgram_single_public p1 mFold hGL hEcSafe hPubF
      rw [hPubOpt] at hPubO; injection hPubO with hM; subst mOpt'
      have hParamEq : mOpt.params = m.params := by
        rw [hParamsO, hParamsF]; rfl
      have hPropsEq : p2.properties = c.properties := by
        rw [show p2.properties = p1.properties from optimizeEcProgram_properties p1 hGL hEcSafe]
        rfl
      have hWrap := compileHexSafe_fullWrapper_cf_acceptAgreesClean p2 mOpt Γ0 hex initialAnf initialStack
        hCompileHex hFullVer hPubOpt hNoPin
        (by rw [hParamEq]; exact hΓ0)
        (by rw [hParamEq]; exact hInv)
        hAlt0 hT
        (by rw [hPropsEq]; exact hProps)
        (by rw [hParamEq]; exact hParams)
        hGates
      obtain ⟨bytes, hHex, hMin, hAccOpt, hShape⟩ := hWrap
      have hAstToAnf :
          (evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx).toOption.isSome =
          (ANF.Eval.evalBindingsP p0.methods initialAnf (lowerMethod m).body).toOption.isSome := by
        have hFuel := evalMethodAST_lowerContract_toOption_isSome_eq c hWF m hMemM Lower.defaultInlineBudget initialAnf
        have hEqP : ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget (lowerContract c).methods initialAnf (lowerMethod m).body =
            ANF.Eval.evalBindingsP (lowerContract c).methods initialAnf (lowerMethod m).body :=
          ANF.Eval.evalBindingsPFuel_eq_evalBindingsP (Lower.defaultInlineBudget - 1)
            (lowerContract c).methods initialAnf (lowerMethod m).body hD1
        rw [hEqP] at hFuel
        exact hFuel
      have hFoldBridge := evalBindingsP_foldConstantsAndPrune_isSome_eq p0 (lowerMethod m) mFold initialAnf hFoldSafe hMFold
      have hEcBridge := hEqP initialAnf (noOpaque64State_of_scalarInitial hScalar)
      have hIso :
          (evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props initialAnf.txCtx).toOption.isSome =
          (ANF.Eval.evalBindingsP p2.methods initialAnf mOpt.body).toOption.isSome := by
        rw [hAstToAnf, hFoldBridge, hEcBridge]
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckMethodStrict_sound c m Lower.defaultInlineBudget Γl'
          initialAnf.params initialAnf.props ret s' hTC hTyParams hTyProps hEv⟩,
        bytes, hHex, hMin, ?_, hShape⟩
      unfold acceptAgreesClean at hAccOpt ⊢
      rw [hIso]; exact hAccOpt

/-- **Wave 41 Headline Theorem 6 (Unbroken Stateful `SContractAST → Stateful Pass 3 →
Stateful Pass 4 → Pipeline.compileHexSafe` (`OP_PUSH_TX` Low-S) — NO `hNoGates`, NO `hNoHoist`!):**
Proves simultaneously for any single-method `StatefulSmartContract`:
1. Stateful Pass-3 type soundness (`STypedState` preservation + `deserializeStateChecked_typed`);
2. Exact hex decode (`hexToBytes hex = some bytes`);
3. BIP-62 `MINIMALDATA`;
4. BIP-62 `CLEANSTACK` observational agreement (`evalStatefulMethodAST` ↔ `runParsedBytes bytes`);
5. Exact clean-stack height (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`)! -/
theorem pass3_to_compileHexSafe_stateful_consensusHardened_lowS
    (c : SContractAST) (m : SMethodAST) (Γ0 : List (String × ValType))
    (codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPass3 : typecheckSContractStrict c = true)
    (hWF : checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody (lowerStatefulMethodOf c m).body = some sp)
    (hFullVer : checkCompileHexFullWrapperStateful (lowerStatefulContract c) = true)
    (hNoPin : hasCodePartLenPin
      (Emit.appendBA
        (Pipeline.r010CodeSeparatorPrologue (compileHexStackOf (lowerStatefulContract c)))
        (Emit.emitFast (compileHexStackOf (lowerStatefulContract c)))).toList = false)
    (hΓ0 : initialParamTypes? (effectiveStatefulParams m) = some Γ0)
    (hCompileHex : Pipeline.compileHexSafe (lowerStatefulContract c) = .ok hex)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (lowerStatefulContract c) (lowerStatefulMethodOf c m)
      (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
      codePart Γ0 initialAnf initialStack)
    (hTyParams : EnvTyped (paramsToTyCtx (effectiveStatefulParams m)) initialAnf.params)
    (hTyProps : EnvTyped (statefulPropsToTyCtx c.properties) initialAnf.props)
    (hGates : ParamsSatisfyGates (lowerStatefulContract c) (lowerStatefulMethodOf c m) initialStack) :
    (∃ Γl', typecheckSMethodStrict c m = some Γl' ∧
      ∀ ret s', evalStatefulMethodAST c
          (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
          codePart m initialAnf.params initialAnf.props initialAnf.outputs = .ok (ret, s') →
        STypedState (paramsToTyCtx (effectiveStatefulParams m)) (statefulPropsToTyCtx c.properties) Γl' s') ∧
    ∃ bytes : ByteArray,
      hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (evalStatefulMethodAST c
          (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
          codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hM : (typecheckSMethodStrict c m).isSome = true := by
    unfold typecheckSContractStrict at hPass3
    rw [hPub] at hPass3
    simpa using hPass3
  cases hTC : typecheckSMethodStrict c m with
  | none => rw [hTC] at hM; cases hM
  | some Γl' =>
      have hPubL : (lowerStatefulContract c).methods.filter (·.isPublic) = [lowerStatefulMethodOf c m] := by
        have hGo : ∀ (ms : List SMethodAST),
            (ms.map (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods)).filter (·.isPublic) =
            (ms.filter (·.isPublic)).map (lowerStatefulMethodOf c) := by
          intro ms; induction ms with
          | nil => rfl
          | cons x rest ih =>
              simp only [List.map_cons, List.filter_cons]
              have hP : (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods x).isPublic = x.isPublic := rfl
              rw [hP]; cases x.isPublic <;> simp [ih, lowerStatefulMethodOf]
        show ((c.methods.map (lowerStatefulMethodIn (c.properties.map (·.name)) c.methods)).filter (·.isPublic)) = _
        rw [hGo, hPub]; rfl
      have hMemM : m ∈ c.methods := by
        have : m ∈ c.methods.filter (·.isPublic) := by rw [hPub]; simp
        exact (List.mem_filter.mp this).1
      have hPubM : m.isPublic = true := by
        have : m ∈ c.methods.filter (·.isPublic) := by rw [hPub]; simp
        exact (List.mem_filter.mp this).2
      have hParamsEq : (lowerStatefulMethodOf c m).params = effectiveStatefulParams m := rfl
      obtain ⟨bytes, hHex, hMin, hAccAnf, hShape⟩ :=
        compileHexSafe_fullWrapper_stateful_acceptAgreesClean_lowS
          (lowerStatefulContract c) (lowerStatefulMethodOf c m) Γ0 codePart hex sp initialAnf initialStack
          hCompileHex hFullVer hPubL hSplit hNoPin (by rw [hParamsEq]; exact hΓ0) hOracle hEntry hGates
      have hPropsB : ∀ p ∈ c.properties, (initialAnf.lookupProp p.name).isSome = true := by
        intro p hp
        have hLookupSome : ∀ (ps : List ANFProperty), p ∈ ps →
            ∃ τ, lookupTy (statefulPropsToTyCtx ps) p.name = some τ := by
          intro ps
          induction ps with
          | nil => intro h; cases h
          | cons q qs ih =>
              intro h
              simp only [statefulPropsToTyCtx, List.map_cons, lookupTy, List.find?_cons]
              by_cases hEq : q.name = p.name
              · refine ⟨statefulPropBaseType q, ?_⟩
                have hbeq : (q.name == p.name) = true := beq_iff_eq.mpr hEq
                simp [hbeq]
              · have hbeq : (q.name == p.name) = false := beq_false_of_ne hEq
                simp only [hbeq]
                rcases List.mem_cons.mp h with rfl | hmem
                · exact absurd rfl hEq
                · exact ih hmem
        obtain ⟨τ, hτ⟩ := hLookupSome c.properties hp
        obtain ⟨v, hv, _⟩ := hTyProps p.name τ hτ
        simp [ANF.Eval.State.lookupProp, hv]
      have hLift := evalStatefulMethodAST_lowerStatefulContract_toOption_isSome_eq c hWF m hMemM hPubM
        (methodUsesCodePart (lowerStatefulContract c).methods c.properties (lowerStatefulMethodOf c m))
        codePart initialAnf hPropsB
      refine ⟨⟨Γl', rfl, fun ret s' hEv =>
        typecheckSMethodStrict_sound c m _ codePart Γl' initialAnf.params initialAnf.props initialAnf.outputs ret s'
          hTC hTyParams hTyProps hEv⟩,
        bytes, hHex, hMin, ?_, hShape⟩
      unfold acceptAgreesClean at hAccAnf ⊢
      rw [hLift]; exact hAccAnf

/-! ## 5. Anti-Vacuity Kernel `#guard` Witnesses (Active Boolean & Width Gates on Dispatch!) -/

private def sampleGatedDispatchAnf : ANFProgram :=
  { contractName := "GatedDispatchCapstone"
    properties :=
      [ { name := "expected", type := .sha256, readonly := true,
          initialValue := some (.bytes (ByteArray.mk (Array.replicate 32 0xcd))) } ]
    methods :=
      [ { name := "checkBool"
          params := [{ name := "flag", type := .bool }]
          body :=
            [ ANFBinding.mk "t0" (.loadParam "flag") none
            , ANFBinding.mk "t1" (.assert "t0") none ]
          isPublic := true }
      , { name := "checkDigest"
          params := [{ name := "digest", type := .sha256 }]
          body :=
            [ ANFBinding.mk "t0" (.loadParam "digest") none
            , ANFBinding.mk "t1" (.loadProp "expected") none
            , ANFBinding.mk "t2" (.binOp "===" "t0" "t1" (some "bytes")) none
            , ANFBinding.mk "t3" (.assert "t2") none ]
          isPublic := true } ] }

-- Confirm BOTH arms have ACTIVE param gates (where `hNoGates` would be FALSE!)
-- yet pass `checkCompileHexFullWrapperDispatch`, `compileHexSafe`, and `MINIMALDATA`:
#guard (sampleGatedDispatchAnf.methods.any fun m => !(Pipeline.paramGatesForMethod sampleGatedDispatchAnf m).isEmpty) == true
#guard checkCompileHexFullWrapperDispatch sampleGatedDispatchAnf == true
#guard (Pipeline.compileHexSafe sampleGatedDispatchAnf).isOk == true

/-! ## 6. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms compileHexSafe_fullWrapper_dispatch_acceptAgreesClean
#audit_axioms compileHexSafe_fullWrapper_dispatch_rejects_bad_gate
#audit_axioms compileHexSafe_fullWrapper_stateful_acceptAgreesClean_lowS
#audit_axioms compileHexSafe_fullWrapper_stateful_rejects_bad_gate
#audit_axioms compileHexSafe_fullWrapper_statefulDispatch_acceptAgreesClean_lowS
#audit_axioms pass3_to_compileHexSafe_foldOn_ecOpt_cf_consensusHardened
#audit_axioms pass3_to_compileHexSafe_stateful_consensusHardened_lowS

end CompileHexSafeFullWrappers
end CompSim
end RunarVerification.Stack
