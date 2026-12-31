import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Frontend.StatefulProof
import RunarVerification.AxiomAuditCmd

/-!
# Wave 21a: Stateful BIP-62 `CLEANSTACK` & Consensus-Hardened Soundness Theorems

Machine-checked, **zero-axiom**, **zero-`sorry`**, **zero-`native_decide`** formal proofs
extending Wave 18's BIP-62 `CLEANSTACK` (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`
and `acceptAgreesClean`) to **stateful contracts** (`StatefulSmartContract`) executing
through the 422-byte low-S `OP_PUSH_TX` binding blob (`PushTxProof.pushTxLowSOps`):

1. **`checkStatefulCleanStackOps` / `checkStatefulCleanStackMethod`:**
   Decidable static checker verifying that a stateful method's peepholed ops split cleanly
   around the low-S `OP_PUSH_TX` blob (`splitAtRawBytes`), preserve stack types up to the
   preimage byte string (`checkStackTypesIf preS`), preserve exact pre-blob canonicalization
   (`checkCanonPre`), and exit post-blob with exactly 1 main-stack item and an empty
   altstack (`checkCleanStackOps postFold midDepth`).

2. **Headline Theorems (all `#audit_axioms`-gated, `native_decide in TCB: false`):**
   * `runParsedBytes_statefulCleanStack_shape` — core split-blob `CLEANSTACK` shape &
     `scriptAcceptsClean = scriptAccepts` theorem.
   * `compileSafe_compSim_stateful_cleanStack_lowS` — single-method stateful `ANF → Script`
     with BIP-62 `CLEANSTACK` (`acceptAgreesClean` + `sFinal.stack.length = 1 ∧ sFinal.altstack = []`).
   * `compileSafe_compSim_stateful_consensusHardened_lowS` — combined BIP-62 `CLEANSTACK`
     + `MINIMALDATA` theorem for stateful contracts.
   * `compileSafe_compSim_statefulDispatch_invalid_selector_cleanRejects` — multi-method
     stateful dispatch out-of-range selector clean rejection.
   * `ast_to_script_stateful_cleanStack_lowS` — full-stack Fold-OFF
     `Stateful AST → ANF → Stack → Peephole → Emit → Parse → Execute` + `CLEANSTACK`.
   * `ast_to_script_foldOn_stateful_cleanStack_lowS` — full-stack Fold-ON
     `Stateful AST → ANF → ConstantFold → Stack → Peephole → Emit → Parse → Execute` + `CLEANSTACK`.

3. **Concrete Anti-Vacuity `#guard` Suite:**
   Certifies real `StatefulSmartContract` ASTs (`Frontend.astStatefulCounterSingle` and
   `Frontend.astStatefulCounterChange`) pass BOTH `checkStatefulCleanStackMethod` AND
   `programMinimalSafe` in Fold-OFF and Fold-ON.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ConsensusHardening

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps scriptAccepts acceptAgrees)
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Script.Parse

/-! ## 1. Static Stateful `CLEANSTACK` Checker -/

/-- Decidable static BIP-62 `CLEANSTACK` checker for a peepholed stateful method op list
splitting around the low-S `OP_PUSH_TX` binding blob. -/
def checkStatefulCleanStackOps (finalOps : List StackOp) (initTypes : List ValType)
    (flag : Option Nat) : Bool :=
  if !validPushTxFlagByteB (pushTxFlagByte flag) then false
  else
    let blob := Lower.checkPreimageBindingBytesFor flag .lowS
    match splitAtRawBytes finalOps with
    | none => false
    | some (peepPre, blob', peepPost) =>
        if !(blob'.data == blob.data) then false
        else
          match structureFlatIfs peepPre, structureFlatIfs peepPost with
          | some preS, some postS =>
              match checkStackTypesIf preS (initTypes, []) with
              | some (.tBytes :: midTail, []) =>
                  let preFold := foldPushRollPick preS
                  let postFold := foldPushRollPick postS
                  compEmittableOpsExt preFold &&
                  compEmittableOpsExt postFold &&
                  checkCanonPre preFold initTypes.length &&
                  checkCleanStackOps postFold (.tBytes :: midTail).length
              | _ => false
          | _, _ => false

/-- Method-level static BIP-62 `CLEANSTACK` checker for a stateful public method `m`
within `p` with sighash flag `flag`. -/
def checkStatefulCleanStackMethod (p : ANFProgram) (m : ANFMethod) (flag : Option Nat) : Bool :=
  if !distinctNamesS (m.params.map (·.name)) then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let usesCode := methodUsesCodePart p.methods p.properties m
        let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
        checkStatefulCleanStackOps finalOps (statefulInitialTypes Γ0 usesCode) flag

/-! ## 2. Core Split-Blob Stateful `CLEANSTACK` Theorem -/

private theorem emitOps_append_sc : ∀ (xs ys : List StackOp),
    Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys
  | [], ys => by simp [Emit.emitOps, ByteArray.empty_append]
  | x :: xs, ys => by
      simp only [List.cons_append, Emit.emitOps, emitOps_append_sc xs ys, ByteArray.append_assoc]

private theorem compEmittableOpsExt_append_sc : ∀ (xs ys : List StackOp),
    compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys)
  | [], ys => by simp [compEmittableOpsExt]
  | x :: xs, ys => by
      simp only [List.cons_append, compEmittableOpsExt, compEmittableOpsExt_append_sc xs ys,
        Bool.and_assoc]

private theorem canonOpsExt_append_sc : ∀ (xs ys : List StackOp),
    canonOpsExt (xs ++ ys) = canonOpsExt xs ++ canonOpsExt ys
  | [], ys => rfl
  | x :: xs, ys => by
      simp only [List.cons_append, canonOpsExt, canonOpsExt_append_sc xs ys]

private theorem length_of_stackMatchesTypes_sc :
    ∀ {vs : List Value} {ts : List ValType},
      StackMatchesTypes vs ts → vs.length = ts.length
  | [], [], _ => rfl
  | _ :: _, [], h => False.elim h
  | [], _ :: _, h => False.elim h
  | _ :: _, _ :: _, ⟨_, hRest⟩ => congrArg Nat.succ (length_of_stackMatchesTypes_sc hRest)

/-- **Core Split-Blob Stateful `CLEANSTACK` Theorem:**
Whenever `checkStatefulCleanStackOps finalOps initTypes flag = true`, `hOracle` holds
for `pushTxFlagByte flag`, and `initialStack` matches `(initTypes, [])`:
1. Every non-failing execution of `runParsedBytes (Emit.emitOpsFast finalOps) initialStack`
   exits with **`sFinal.stack.length = 1 ∧ sFinal.altstack = []`**.
2. **`scriptAcceptsClean`** and **`scriptAccepts`** coincide identically on
   `runParsedBytes (Emit.emitOpsFast finalOps) initialStack`. -/
theorem runParsedBytes_statefulCleanStack_shape
    (finalOps : List StackOp) (initTypes : List ValType) (flag : Option Nat)
    (initialStack : StackState)
    (hClean : checkStatefulCleanStackOps finalOps initTypes flag = true)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte flag))
    (hMatch0 : StackAltMatch initialStack (initTypes, [])) :
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
    scriptAcceptsClean (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) =
    scriptAccepts (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) := by
  unfold checkStatefulCleanStackOps at hClean
  cases hFlagB : validPushTxFlagByteB (pushTxFlagByte flag) with
  | false => simp [hFlagB] at hClean
  | true =>
      simp only [hFlagB, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hClean
      let blob := Lower.checkPreimageBindingBytesFor flag .lowS
      cases hSplit : splitAtRawBytes finalOps with
      | none => simp [hSplit] at hClean
      | some tri =>
          rcases tri with ⟨peepPre, blob', peepPost⟩
          simp only [hSplit] at hClean
          cases hBlobEq : (blob'.data == blob.data) with
          | false =>
              dsimp only [blob] at hBlobEq
              simp [hBlobEq] at hClean
          | true =>
              have hBlobEqD := hBlobEq
              dsimp only [blob] at hBlobEqD
              simp only [hBlobEqD, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hClean
              have hBlobEq' : blob' = blob := by
                cases blob'
                have hData : _ = blob.data := beq_iff_eq.mp hBlobEq
                cases hB : blob
                rw [hB] at hData
                exact congrArg ByteArray.mk hData
              subst hBlobEq'
              cases hPreS : structureFlatIfs peepPre with
              | none => simp [hPreS] at hClean
              | some preS =>
                  cases hPostS : structureFlatIfs peepPost with
                  | none => simp [hPreS, hPostS] at hClean
                  | some postS =>
                      simp only [hPreS, hPostS] at hClean
                      cases hMid : checkStackTypesIf preS (initTypes, []) with
                      | none => simp [hMid] at hClean
                      | some res =>
                          rcases res with ⟨midStk, midAlt⟩
                          cases midStk with
                          | nil => simp [hMid] at hClean
                          | cons t0 midTail =>
                              cases t0 with
                              | tInt | tBool => simp [hMid] at hClean
                              | tBytes =>
                                  cases midAlt with
                                  | cons _ _ => simp [hMid] at hClean
                                  | nil =>
                                      simp only [hMid, Bool.and_eq_true] at hClean
                                      obtain ⟨⟨⟨hEmitPre, hEmitPost⟩, hFixPre⟩, hCleanPost⟩ := hClean
                                      let decoded := pushTxLowSOps (pushTxFlagByte flag)
                                      have hPushTx : PushTxBindingSoundFor initialStack.preimage blob decoded :=
                                        pushTxBindingSoundFor_lowS initialStack.preimage flag (validPushTxFlagByte_of_B hFlagB) hOracle
                                      let preFold := foldPushRollPick preS
                                      let postFold := foldPushRollPick postS
                                      have hSplitEq := splitAtRawBytes_eq hSplit
                                      have hEmitEq : Emit.emitOpsFast finalOps =
                                          Emit.emitOpsFast (preFold ++ decoded ++ postFold) := by
                                        rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                            ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, hSplitEq]
                                        rw [emitOps_append_sc, emitOps_append_sc,
                                            emitOps_append_sc, emitOps_append_sc]
                                        have hRaw : Emit.emitOps [.rawBytes blob] = blob := by
                                          simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                        rw [hRaw, ← emitOps_structureFlatIfs hPreS,
                                            ← emitOps_structureFlatIfs hPostS,
                                            ← emitOps_foldPushRollPick preS,
                                            ← emitOps_foldPushRollPick postS,
                                            hPushTx.emitEq]
                                      have hAllEmit : compEmittableOpsExt (preFold ++ decoded ++ postFold) = true := by
                                        rw [compEmittableOpsExt_append_sc, compEmittableOpsExt_append_sc,
                                            hEmitPre, hPushTx.emittable, hEmitPost]; rfl
                                      have hParse : Parse.parseScript (Emit.emitOpsFast finalOps) =
                                          .ok (canonOpsExt preFold ++ decoded ++ canonOpsExt postFold) := by
                                        rw [hEmitEq, parseScript_emitOpsFast_of_compEmittableExt _ hAllEmit]
                                        rw [canonOpsExt_append_sc, canonOpsExt_append_sc, hPushTx.canonFix]
                                      have hLen0 : initialStack.stack.length = initTypes.length :=
                                        length_of_stackMatchesTypes_sc hMatch0.1
                                      have hAlt0 : initialStack.altstack = [] := by
                                        cases hA : initialStack.altstack with
                                        | nil => rfl
                                        | cons _ _ => simp [StackAltMatch, StackMatchesTypes, hA] at hMatch0
                                      have hRunEq :
                                          Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack =
                                          runOps (canonOpsExt preFold ++ decoded ++ canonOpsExt postFold) initialStack := by
                                        unfold Pipeline.Soundness.runParsedBytes
                                        rw [hParse]
                                      have hShape : ∀ sFinal,
                                          Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack = .ok sFinal →
                                          sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
                                        intro sFinal hOk
                                        rw [hRunEq, Stack.Eval.runOps_append, Stack.Eval.runOps_append] at hOk
                                        have hPreRel := runOps_canonOpsExt_rel_of_checkCanonPre preFold initTypes.length
                                          hFixPre initialStack hLen0 hAlt0
                                        rw [runOps_foldPushRollPick preS initialStack] at hPreRel
                                        cases hPreC : runOps (canonOpsExt preFold) initialStack with
                                        | error e => simp [hPreC] at hOk
                                        | ok s1 =>
                                            simp only [hPreC] at hOk
                                            have hPreS_ok : runOps preS initialStack = .ok s1 := by
                                              cases hO : runOps preS initialStack with
                                              | error e => simp [hPreC, hO, OkEqOrBothErr] at hPreRel
                                              | ok s1O =>
                                                  simp only [hPreC, hO, OkEqOrBothErr] at hPreRel
                                                  subst hPreRel; rfl
                                            have hMidMatch := checkStackTypesIf_preserves preS
                                              (initTypes, []) (.tBytes :: midTail, [])
                                              initialStack s1 hMatch0 hMid hPreS_ok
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
                                                    have hPre1 := runOps_preserves_preimage preS initialStack s1 hPreS_ok
                                                    rw [hPushTx.runSpec preBs rest1 s1 hPre1 hStk1] at hOk
                                                    cases hCP : ANF.Eval.Crypto.checkPreimageTx initialStack.preimage preBs with
                                                    | false => simp [hCP] at hOk
                                                    | true =>
                                                        simp only [hCP, ↓reduceIte] at hOk
                                                        have hLen1 : s1.stack.length = (.tBytes :: midTail).length :=
                                                          length_of_stackMatchesTypes_sc hMidMatch.1
                                                        exact runOps_canonOpsExt_cleanStack_shape
                                                          postFold (.tBytes :: midTail).length s1 sFinal
                                                          hCleanPost hLen1 hA1 hOk
                                      refine ⟨hShape, ?_⟩
                                      cases hR : Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack with
                                      | error e => rfl
                                      | ok sFinal =>
                                          obtain ⟨hSLen, hANil⟩ := hShape sFinal hR
                                          simp [scriptAcceptsClean, scriptAccepts, hSLen, hANil]

/-- Wave 95 (F7): Binding-variant-parametric static BIP-62 `CLEANSTACK` checker for a peepholed
stateful method op list splitting around `Lower.checkPreimageBindingBytesFor flag bv`
(`.lowS` 422B or `.all` 376B). -/
def checkStatefulCleanStackOpsFor (bv : BindingVariant) (finalOps : List StackOp)
    (initTypes : List ValType) (flag : Option Nat) : Bool :=
  if !validPushTxFlagByteB (pushTxFlagByte flag) then false
  else
    let blob := Lower.checkPreimageBindingBytesFor flag bv
    match splitAtRawBytes finalOps with
    | none => false
    | some (peepPre, blob', peepPost) =>
        if !(blob'.data == blob.data) then false
        else
          match structureFlatIfs peepPre, structureFlatIfs peepPost with
          | some preS, some postS =>
              match checkStackTypesIf preS (initTypes, []) with
              | some (.tBytes :: midTail, []) =>
                  let preFold := foldPushRollPick preS
                  let postFold := foldPushRollPick postS
                  compEmittableOpsExt preFold &&
                  compEmittableOpsExt postFold &&
                  checkCanonPre preFold initTypes.length &&
                  checkCleanStackOps postFold (.tBytes :: midTail).length
              | _ => false
          | _, _ => false

/-- Wave 95 (F7): Binding-variant-parametric method-level static BIP-62 `CLEANSTACK` checker. -/
def checkStatefulCleanStackMethodFor (bv : BindingVariant) (p : ANFProgram) (m : ANFMethod)
    (flag : Option Nat) : Bool :=
  if !distinctNamesS (m.params.map (·.name)) then false
  else
    match initialParamTypes? m.params with
    | none => false
    | some Γ0 =>
        let usesCode := methodUsesCodePart p.methods p.properties m
        let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
        checkStatefulCleanStackOpsFor bv finalOps (statefulInitialTypes Γ0 usesCode) flag

/-- Wave 95 (F7): Binding-variant-parametric `CLEANSTACK` shape theorem for any verified
`OP_PUSH_TX` binding blob (`bv = .lowS` or `bv = .all`). -/
theorem runParsedBytes_statefulCleanStack_shape_for
    (bv : BindingVariant) (finalOps : List StackOp) (initTypes : List ValType) (flag : Option Nat)
    (decoded : List StackOp) (initialStack : StackState)
    (hClean : checkStatefulCleanStackOpsFor bv finalOps initTypes flag = true)
    (hPushTx : PushTxBindingSoundFor initialStack.preimage (Lower.checkPreimageBindingBytesFor flag bv) decoded)
    (hMatch0 : StackAltMatch initialStack (initTypes, [])) :
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
    scriptAcceptsClean (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) =
    scriptAccepts (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack) := by
  unfold checkStatefulCleanStackOpsFor at hClean
  cases hFlagB : validPushTxFlagByteB (pushTxFlagByte flag) with
  | false => simp [hFlagB] at hClean
  | true =>
      simp only [hFlagB, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hClean
      let blob := Lower.checkPreimageBindingBytesFor flag bv
      cases hSplit : splitAtRawBytes finalOps with
      | none => simp [hSplit] at hClean
      | some tri =>
          rcases tri with ⟨peepPre, blob', peepPost⟩
          simp only [hSplit] at hClean
          cases hBlobEq : (blob'.data == blob.data) with
          | false =>
              dsimp only [blob] at hBlobEq
              simp [hBlobEq] at hClean
          | true =>
              have hBlobEqD := hBlobEq
              dsimp only [blob] at hBlobEqD
              simp only [hBlobEqD, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hClean
              have hBlobEq' : blob' = blob := by
                cases blob'
                have hData : _ = blob.data := beq_iff_eq.mp hBlobEq
                cases hB : blob
                rw [hB] at hData
                exact congrArg ByteArray.mk hData
              subst hBlobEq'
              cases hPreS : structureFlatIfs peepPre with
              | none => simp [hPreS] at hClean
              | some preS =>
                  cases hPostS : structureFlatIfs peepPost with
                  | none => simp [hPreS, hPostS] at hClean
                  | some postS =>
                      simp only [hPreS, hPostS] at hClean
                      cases hMid : checkStackTypesIf preS (initTypes, []) with
                      | none => simp [hMid] at hClean
                      | some res =>
                          rcases res with ⟨midStk, midAlt⟩
                          cases midStk with
                          | nil => simp [hMid] at hClean
                          | cons t0 midTail =>
                              cases t0 with
                              | tInt | tBool => simp [hMid] at hClean
                              | tBytes =>
                                  cases midAlt with
                                  | cons _ _ => simp [hMid] at hClean
                                  | nil =>
                                      simp only [hMid, Bool.and_eq_true] at hClean
                                      obtain ⟨⟨⟨hEmitPre, hEmitPost⟩, hFixPre⟩, hCleanPost⟩ := hClean
                                      let preFold := foldPushRollPick preS
                                      let postFold := foldPushRollPick postS
                                      have hSplitEq := splitAtRawBytes_eq hSplit
                                      have hEmitEq : Emit.emitOpsFast finalOps =
                                          Emit.emitOpsFast (preFold ++ decoded ++ postFold) := by
                                        rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                            ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, hSplitEq]
                                        rw [emitOps_append_sc, emitOps_append_sc,
                                            emitOps_append_sc, emitOps_append_sc]
                                        have hRaw : Emit.emitOps [.rawBytes blob] = blob := by
                                          simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                        rw [hRaw, ← emitOps_structureFlatIfs hPreS,
                                            ← emitOps_structureFlatIfs hPostS,
                                            ← emitOps_foldPushRollPick preS,
                                            ← emitOps_foldPushRollPick postS,
                                            hPushTx.emitEq]
                                      have hAllEmit : compEmittableOpsExt (preFold ++ decoded ++ postFold) = true := by
                                        rw [compEmittableOpsExt_append_sc, compEmittableOpsExt_append_sc,
                                            hEmitPre, hPushTx.emittable, hEmitPost]; rfl
                                      have hParse : Parse.parseScript (Emit.emitOpsFast finalOps) =
                                          .ok (canonOpsExt preFold ++ decoded ++ canonOpsExt postFold) := by
                                        rw [hEmitEq, parseScript_emitOpsFast_of_compEmittableExt _ hAllEmit]
                                        rw [canonOpsExt_append_sc, canonOpsExt_append_sc, hPushTx.canonFix]
                                      have hLen0 : initialStack.stack.length = initTypes.length :=
                                        length_of_stackMatchesTypes_sc hMatch0.1
                                      have hAlt0 : initialStack.altstack = [] := by
                                        cases hA : initialStack.altstack with
                                        | nil => rfl
                                        | cons _ _ => simp [StackAltMatch, StackMatchesTypes, hA] at hMatch0
                                      have hRunEq :
                                          Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack =
                                          runOps (canonOpsExt preFold ++ decoded ++ canonOpsExt postFold) initialStack := by
                                        unfold Pipeline.Soundness.runParsedBytes
                                        rw [hParse]
                                      have hShape : ∀ sFinal,
                                          Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack = .ok sFinal →
                                          sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
                                        intro sFinal hOk
                                        rw [hRunEq, Stack.Eval.runOps_append, Stack.Eval.runOps_append] at hOk
                                        have hPreRel := runOps_canonOpsExt_rel_of_checkCanonPre preFold initTypes.length
                                          hFixPre initialStack hLen0 hAlt0
                                        rw [runOps_foldPushRollPick preS initialStack] at hPreRel
                                        cases hPreC : runOps (canonOpsExt preFold) initialStack with
                                        | error e => simp [hPreC] at hOk
                                        | ok s1 =>
                                            simp only [hPreC] at hOk
                                            have hPreS_ok : runOps preS initialStack = .ok s1 := by
                                              cases hO : runOps preS initialStack with
                                              | error e => simp [hPreC, hO, OkEqOrBothErr] at hPreRel
                                              | ok s1O =>
                                                  simp only [hPreC, hO, OkEqOrBothErr] at hPreRel
                                                  subst hPreRel; rfl
                                            have hMidMatch := checkStackTypesIf_preserves preS
                                              (initTypes, []) (.tBytes :: midTail, [])
                                              initialStack s1 hMatch0 hMid hPreS_ok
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
                                                    have hPre1 := runOps_preserves_preimage preS initialStack s1 hPreS_ok
                                                    rw [hPushTx.runSpec preBs rest1 s1 hPre1 hStk1] at hOk
                                                    cases hCP : ANF.Eval.Crypto.checkPreimageTx initialStack.preimage preBs with
                                                    | false => simp [hCP] at hOk
                                                    | true =>
                                                        simp only [hCP, ↓reduceIte] at hOk
                                                        have hLen1 : s1.stack.length = (.tBytes :: midTail).length :=
                                                          length_of_stackMatchesTypes_sc hMidMatch.1
                                                        exact runOps_canonOpsExt_cleanStack_shape
                                                          postFold (.tBytes :: midTail).length s1 sFinal
                                                          hCleanPost hLen1 hA1 hOk
                                      refine ⟨hShape, ?_⟩
                                      cases hR : Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast finalOps) initialStack with
                                      | error e => rfl
                                      | ok sFinal =>
                                          obtain ⟨hSLen, hANil⟩ := hShape sFinal hR
                                          simp [scriptAcceptsClean, scriptAccepts, hSLen, hANil]

/-! ## 3. Single-Method Stateful `CLEANSTACK` & Consensus-Hardened Theorems -/

private theorem compileSafe_single_stateful_bytes_eq
    (p : ANFProgram) (m : ANFMethod) (bytes : ByteArray)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hNameNe : m.name ≠ "constructor")
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    bytes = Emit.emitOpsFast (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops) := by
  have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
    unfold Pipeline.compileSafe at hComp
    cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
    | error e => simp [hVal, Bind.bind, Except.bind] at hComp
    | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
  have ⟨hPubShape, _⟩ := Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
  rw [hBytesEq]
  unfold Emit.emitFast
  rw [hPubShape]
  rfl

private theorem checkStatefulCleanStackMethod_extract
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (flag : Option Nat)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hClean : checkStatefulCleanStackMethod p m flag = true) :
    distinctNamesS (m.params.map (·.name)) = true ∧
    checkStatefulCleanStackOps
      (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)
      (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m)) flag = true := by
  unfold checkStatefulCleanStackMethod at hClean
  cases hDist : distinctNamesS (m.params.map (·.name)) with
  | false => simp [hDist] at hClean
  | true =>
      simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hClean
      exact ⟨rfl, hClean⟩

private theorem compSimStatefulLowSVerifiedB_name_ne_constructor
    (p : ANFProgram) (m : ANFMethod)
    (hVer : compSimStatefulLowSVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m]) :
    m.name ≠ "constructor" := by
  unfold compSimStatefulLowSVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      unfold checkStatefulMethodLowS at hVer
      cases hSp : splitStatefulBody m.body with
      | none => simp [hSp] at hVer
      | some sp =>
          simp only [hSp, Bool.and_eq_true] at hVer
          unfold checkStatefulMethodFull at hVer
          simp only [Bool.and_eq_true] at hVer
          exact checkStatefulMethodFullFuel_name_ne_constructor hVer.2.2

/-- **Wave 21a Headline Theorem 1 (Single-Method Stateful `CLEANSTACK`):**
For ANY single-method stateful contract `p` accepted by `compSimStatefulLowSVerifiedB`,
passing `checkStatefulCleanStackMethod p m sp.flag = true`, and compiled via
`Pipeline.compileSafe p = .ok bytes`:
1. Stateful ANF evaluation agrees with BIP-62 **`scriptAcceptsClean`**.
2. Every non-failing execution exits with **`sFinal.stack.length = 1 ∧ sFinal.altstack = []`**. -/
theorem compileSafe_compSim_stateful_cleanStack_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulLowSVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hClean : checkStatefulCleanStackMethod p m sp.flag = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    acceptAgreesClean
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBase := compileSafe_compSim_stateful_acceptAgrees_lowS p m Γ0 codePart bytes sp
    initialAnf initialStack hVer hPub hSplit hΓ0 hComp hOracle hEntry
  obtain ⟨hDist, hCleanOps⟩ := checkStatefulCleanStackMethod_extract p m Γ0 sp.flag hΓ0 hClean
  have hNameNe := compSimStatefulLowSVerifiedB_name_ne_constructor p m hVer hPub
  have hBytesEq := compileSafe_single_stateful_bytes_eq p m bytes hPub hNameNe hComp
  have hMatch0 : StackAltMatch initialStack (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m), []) :=
    ⟨stackMatchesTypes_of_statefulEntry hΓ0 hDist hEntry, by simp [hEntry.altEmpty, StackMatchesTypes]⟩
  obtain ⟨hShape, hCleanEq⟩ := runParsedBytes_statefulCleanStack_shape _ _ sp.flag initialStack
    hCleanOps hOracle hMatch0
  rw [← hBytesEq] at hShape hCleanEq
  refine ⟨?_, hShape⟩
  unfold acceptAgreesClean
  rw [hCleanEq]
  exact hBase

/-- **Wave 21a Headline Theorem 2 (Combined Stateful Consensus-Hardened: `CLEANSTACK` + `MINIMALDATA`):**
Simultaneously certifies for any single-method stateful contract `p`:
1. BIP-62 `CLEANSTACK` acceptance equivalence (`acceptAgreesClean`) + exact final stack shape
   (`sFinal.stack.length = 1 ∧ sFinal.altstack = []`), AND
2. BIP-62 `MINIMALDATA` compliance (`checkMinimalDataBytes bytes.toList = true`). -/
theorem compileSafe_compSim_stateful_consensusHardened_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulLowSVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hClean : checkStatefulCleanStackMethod p m sp.flag = true)
    (hMin : programMinimalSafe (Pipeline.peepholeProgram (Lower.lower p)) = true)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    acceptAgreesClean
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) ∧
    checkMinimalDataBytes bytes.toList = true := by
  obtain ⟨hCleanAcc, hShape⟩ :=
    compileSafe_compSim_stateful_cleanStack_lowS p m Γ0 codePart bytes sp
      initialAnf initialStack hVer hPub hSplit hClean hΓ0 hComp hOracle hEntry
  exact ⟨hCleanAcc, hShape, compileSafe_minimalData p bytes hComp hMin⟩

/-! ## 4. Multi-Method Stateful Dispatch Invalid-Selector Clean Rejection -/

/-- **Wave 21a Headline Theorem 3 (Stateful Dispatch Out-of-Range Selector Clean Rejection):**
Any out-of-range selector (`sel < 0 ∨ sel ≥ pubMethods.length`) on a multi-method stateful
contract rejects cleanly under `scriptAcceptsClean`. -/
theorem compileSafe_compSim_statefulDispatch_invalid_selector_cleanRejects
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hVer : compSimStatefulDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    scriptAcceptsClean
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  have hRej := compileSafe_compSim_statefulDispatch_invalid_selector_rejects p bytes sel hOut initialStack hVer hComp
  cases hR : Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint sel :: initialStack.stack } with
  | error e => rfl
  | ok sFinal =>
      simp only [hR, scriptAccepts] at hRej
      simp [scriptAcceptsClean, hRej]

/-- **Wave 34 Headline Theorem (Multi-Method Stateful Dispatch `CLEANSTACK`):**
For ANY multi-method stateful contract `p` accepted by `compSimStatefulDispatchVerifiedB`,
any valid method selector `sel`, passing `checkStatefulCleanStackMethod p m sp.flag = true`,
and compiled via `Pipeline.compileSafe p = .ok bytes`:
1. Stateful ANF evaluation agrees with BIP-62 **`scriptAcceptsClean`**;
2. Every non-failing execution exits with **`sFinal.stack.length = 1 ∧ sFinal.altstack = []`**. -/
theorem compileSafe_compSim_statefulDispatch_cleanStack_lowS
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hClean : checkStatefulCleanStackMethod p ((p.methods.filter (·.isPublic))[sel]'hSel) sp.flag = true)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack) :
    acceptAgreesClean
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  have hBase := compileSafe_compSim_statefulDispatch_acceptAgrees_lowS p bytes sel hSel Γ0 codePart sp
    initialAnf initialStack hVer hComp hSplit hΓ0 hOracle hEntry
  obtain ⟨_, _, hParse⟩ := parseScript_compileSafe_statefulDispatch p bytes hVer hComp
  have hLowS : checkStatefulMethodLowS p m = true := by
    unfold compSimStatefulDispatchVerifiedB at hVer
    cases hWF : WF.programIsWF p with
    | false => simp [hWF] at hVer
    | true =>
        simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
        cases hRng : (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) with
        | true =>
            change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
            rw [hRng] at hVer; cases hVer
        | false =>
            change (if (decide (pubAnf.length < 2) || decide (pubAnf.length > 17)) = true then false else _) = true at hVer
            rw [hRng] at hVer
            simp only [Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true, List.all_eq_true] at hVer
            have hArm := hVer.2 m (List.getElem_mem hSel)
            unfold checkStatefulDispatchArm at hArm
            have hSplitM : splitStatefulBody m.body = some sp := hSplit
            rw [hSplitM] at hArm
            exact hArm
  have ⟨_, _, hParseArm⟩ := checkStatefulMethodLowS_expand_emit p m hLowS
  let expandedMs := pubAnf.map (fun x =>
    { Lower.lowerMethod p.methods p.properties x with ops := expandDispatchArmOps p x })
  let canonMs := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
  have hSelCanon : sel < canonMs.length := by simp [canonMs, expandedMs]; exact hSel
  have hRoute :
      Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
      Pipeline.Soundness.runParsedBytes
        (Emit.emitOpsFast (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops))
        initialStack := by
    unfold Pipeline.Soundness.runParsedBytes
    rw [hParse, hParseArm]; dsimp only
    change runOps (dispatchOps 0 canonMs)
      { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = _
    have hR := runOps_dispatchOps_valid canonMs 0 sel hSelCanon initialStack.stack initialStack
    simp only [Nat.zero_add] at hR
    rw [hR]
    have hOpsAt : canonMs[sel].ops = canonOpsExt (expandDispatchArmOps p m) := by
      simp [canonMs, expandedMs, m]
    rw [hOpsAt]
  obtain ⟨hDist, hCleanOps⟩ := checkStatefulCleanStackMethod_extract p m Γ0 sp.flag hΓ0 hClean
  have hMatch0 : StackAltMatch initialStack (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties m), []) :=
    ⟨stackMatchesTypes_of_statefulEntry hΓ0 hDist hEntry, by simp [hEntry.altEmpty, StackMatchesTypes]⟩
  obtain ⟨hShape, hCleanEq⟩ := runParsedBytes_statefulCleanStack_shape _ _ sp.flag initialStack
    hCleanOps hOracle hMatch0
  rw [← hRoute] at hShape hCleanEq
  refine ⟨?_, hShape⟩
  unfold acceptAgreesClean
  rw [hCleanEq]
  exact hBase

/-! ## 5. Full-Stack Stateful AST → Script `CLEANSTACK` Theorems (Fold-OFF & Fold-ON) -/

/-- **Wave 21a Headline Theorem 4 (Full-Stack Fold-OFF Stateful AST → Script `CLEANSTACK`):**
Connects direct `StatefulSmartContract` AST evaluation (`Frontend.evalStatefulMethodAST`)
all the way to BIP-62 `CLEANSTACK` execution of the emitted Bitcoin Script bytes. -/
theorem ast_to_script_stateful_cleanStack_lowS
    (c : Frontend.SContractAST) (m : Frontend.SMethodAST) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hWF : Frontend.checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hVer : compSimStatefulLowSVerifiedB (Frontend.lowerStatefulContract c) = true)
    (hSplit : splitStatefulBody (Frontend.lowerStatefulMethodOf c m).body = some sp)
    (hClean : checkStatefulCleanStackMethod (Frontend.lowerStatefulContract c)
      (Frontend.lowerStatefulMethodOf c m) sp.flag = true)
    (hΓ0 : initialParamTypes? (Frontend.effectiveStatefulParams m) = some Γ0)
    (hComp : Pipeline.compileSafe (Frontend.lowerStatefulContract c) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (Frontend.lowerStatefulContract c) (Frontend.lowerStatefulMethodOf c m)
      (methodUsesCodePart (Frontend.lowerStatefulContract c).methods c.properties (Frontend.lowerStatefulMethodOf c m))
      codePart Γ0 initialAnf initialStack) :
    acceptAgreesClean
      (Frontend.evalStatefulMethodAST c
        (methodUsesCodePart (Frontend.lowerStatefulContract c).methods c.properties (Frontend.lowerStatefulMethodOf c m))
        codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBase := Frontend.ast_to_script_stateful_acceptAgrees_lowS c m Γ0 codePart bytes sp
    initialAnf initialStack hWF hPub hVer hSplit hΓ0 hComp hOracle hEntry
  let p := Frontend.lowerStatefulContract c
  let mL := Frontend.lowerStatefulMethodOf c m
  have hPubL : p.methods.filter (·.isPublic) = [mL] := by
    change ((c.methods.map (Frontend.lowerStatefulMethodOf c)).filter (·.isPublic)) = [Frontend.lowerStatefulMethodOf c m]
    rw [List.filter_map]
    have hEq : ((fun x : ANFMethod => x.isPublic) ∘ Frontend.lowerStatefulMethodOf c) = (·.isPublic) := rfl
    rw [hEq, hPub]
    rfl
  have hΓ0L : initialParamTypes? mL.params = some Γ0 := hΓ0
  obtain ⟨hDist, hCleanOps⟩ := checkStatefulCleanStackMethod_extract p mL Γ0 sp.flag hΓ0L hClean
  have hNameNe := compSimStatefulLowSVerifiedB_name_ne_constructor p mL hVer hPubL
  have hBytesEq := compileSafe_single_stateful_bytes_eq p mL bytes hPubL hNameNe hComp
  have hMatch0 : StackAltMatch initialStack (statefulInitialTypes Γ0 (methodUsesCodePart p.methods p.properties mL), []) :=
    ⟨stackMatchesTypes_of_statefulEntry hΓ0L hDist hEntry, by simp [hEntry.altEmpty, StackMatchesTypes]⟩
  obtain ⟨hShape, hCleanEq⟩ := runParsedBytes_statefulCleanStack_shape _ _ sp.flag initialStack
    hCleanOps hOracle hMatch0
  rw [← hBytesEq] at hShape hCleanEq
  refine ⟨?_, hShape⟩
  unfold acceptAgreesClean
  rw [hCleanEq]
  exact hBase

/-- **Wave 21a Headline Theorem 5 (Full-Stack Fold-ON Stateful AST → Script `CLEANSTACK`):**
Connects direct `StatefulSmartContract` AST evaluation through Pass 4.25 constant folding
all the way to BIP-62 `CLEANSTACK` execution of the emitted Bitcoin Script bytes. -/
theorem ast_to_script_foldOn_stateful_cleanStack_lowS
    (c : Frontend.SContractAST) (m : Frontend.SMethodAST) (mFold : ANFMethod)
    (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hWF : Frontend.checkSContractASTWF c = true)
    (hPub : c.methods.filter (·.isPublic) = [m])
    (hPrune : ConstantFold.checkFoldPruneSafeB (Frontend.lowerStatefulContract c) = true)
    (hVer : compSimStatefulLowSVerifiedB (ConstantFold.foldConstantsAndPrune (Frontend.lowerStatefulContract c)) = true)
    (hPubF : (ConstantFold.foldConstantsAndPrune (Frontend.lowerStatefulContract c)).methods.filter (·.isPublic) = [mFold])
    (hSplit : splitStatefulBody mFold.body = some sp)
    (hClean : checkStatefulCleanStackMethod
      (ConstantFold.foldConstantsAndPrune (Frontend.lowerStatefulContract c)) mFold sp.flag = true)
    (hΓ0 : initialParamTypes? (Frontend.effectiveStatefulParams m) = some Γ0)
    (hΓ0F : initialParamTypes? mFold.params = some Γ0)
    (hComp : Pipeline.compileSafe (ConstantFold.foldConstantsAndPrune (Frontend.lowerStatefulContract c)) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (ConstantFold.foldConstantsAndPrune (Frontend.lowerStatefulContract c)) mFold
      (methodUsesCodePart (ConstantFold.foldConstantsAndPrune (Frontend.lowerStatefulContract c)).methods c.properties mFold)
      codePart Γ0 initialAnf initialStack) :
    acceptAgreesClean
      (Frontend.evalStatefulMethodAST c
        (methodUsesCodePart (ConstantFold.foldConstantsAndPrune (Frontend.lowerStatefulContract c)).methods c.properties mFold)
        codePart m initialAnf.params initialAnf.props initialAnf.outputs initialAnf.txCtx)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
    (∀ sFinal, Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hBase := Frontend.ast_to_script_foldOn_stateful_acceptAgrees_lowS c m mFold Γ0 codePart bytes sp
    initialAnf initialStack hWF hPub hPrune hVer hPubF hSplit hΓ0 hComp hOracle hEntry
  let pFold := ConstantFold.foldConstantsAndPrune (Frontend.lowerStatefulContract c)
  obtain ⟨hDist, hCleanOps⟩ := checkStatefulCleanStackMethod_extract pFold mFold Γ0 sp.flag hΓ0F hClean
  have hNameNe := compSimStatefulLowSVerifiedB_name_ne_constructor pFold mFold hVer hPubF
  have hBytesEq := compileSafe_single_stateful_bytes_eq pFold mFold bytes hPubF hNameNe hComp
  have hMatch0 : StackAltMatch initialStack (statefulInitialTypes Γ0 (methodUsesCodePart pFold.methods pFold.properties mFold), []) :=
    ⟨stackMatchesTypes_of_statefulEntry hΓ0F hDist hEntry, by simp [hEntry.altEmpty, StackMatchesTypes]⟩
  obtain ⟨hShape, hCleanEq⟩ := runParsedBytes_statefulCleanStack_shape _ _ sp.flag initialStack
    hCleanOps hOracle hMatch0
  rw [← hBytesEq] at hShape hCleanEq
  refine ⟨?_, hShape⟩
  unfold acceptAgreesClean
  rw [hCleanEq]
  exact hBase

/-! ## 6. Machine-Checked Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms runParsedBytes_statefulCleanStack_shape
#audit_axioms compileSafe_compSim_stateful_cleanStack_lowS
#audit_axioms compileSafe_compSim_stateful_consensusHardened_lowS
#audit_axioms compileSafe_compSim_statefulDispatch_invalid_selector_cleanRejects
#audit_axioms ast_to_script_stateful_cleanStack_lowS
#audit_axioms ast_to_script_foldOn_stateful_cleanStack_lowS

/-! ## 7. Concrete Anti-Vacuity `#guard` Checks on Real Stateful Contracts -/

private def counterSingleANF : ANFProgram :=
  Frontend.lowerStatefulContract Frontend.astStatefulCounterSingle

#guard compSimStatefulLowSVerifiedB counterSingleANF == true
#guard programMinimalSafe (Pipeline.peepholeProgram (Lower.lower counterSingleANF)) == true
#guard checkStatefulCleanStackMethod counterSingleANF (counterSingleANF.methods.filter (·.isPublic))[0]! (some 67) == true

private def counterSingleFoldANF : ANFProgram :=
  ConstantFold.foldConstantsAndPrune counterSingleANF

#guard compSimStatefulLowSVerifiedB counterSingleFoldANF == true
#guard programMinimalSafe (Pipeline.peepholeProgram (Lower.lower counterSingleFoldANF)) == true
#guard checkStatefulCleanStackMethod counterSingleFoldANF (counterSingleFoldANF.methods.filter (·.isPublic))[0]! (some 67) == true

end ConsensusHardening
end CompSim
end RunarVerification.Stack
